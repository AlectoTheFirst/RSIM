//! The SSH host key pins of the inventory devices in the newest snapshot of
//! the store, and the requests of a pin replacement. The tests with a
//! database need `RSIM_TEST_DATABASE_URL`; with it unset they print that they
//! are skipped and pass.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_api::inventory::InventoryHandle;
use rsim_inventory::{
    CreateTokenInput, Db, PutUserInput, TIER_ADMIN, TIER_CHANGE_ASSESSOR, TIER_MCP_ACCESS,
    TIER_READ_ALL, TIER_SRE, TIER_SUPERUSER, TOKEN_PREFIX, TOKEN_SCOPES, hash_password, new_secret,
};
use rsim_store::{DeviceUpdate, HostKeyPin, Keys, Store};
use serde_json::{Value, json};

use rsim_test_support::fixture_store;

const PORT: u16 = 8787;
const T0: u64 = 1_700_000_000_000;

fn call(s: &State, token: &str, method: &str, path: &str, body: Option<Value>) -> Response {
    let r = Request {
        method: method.into(),
        path: path.into(),
        query: Vec::new(),
        headers: BTreeMap::from([
            ("host".to_string(), format!("127.0.0.1:{PORT}")),
            ("authorization".to_string(), format!("Bearer {token}")),
        ]),
        body: body.map(|b| b.to_string().into_bytes()).unwrap_or_default(),
        peer: None,
    };
    handle(s, &r)
}

fn json(r: &Response) -> Value {
    serde_json::from_slice(&r.body)
        .unwrap_or_else(|e| panic!("{e}: {:?}", String::from_utf8_lossy(&r.body)))
}

fn pin(address: &str, fingerprint: &str) -> HostKeyPin {
    HostKeyPin {
        address: address.into(),
        port: 22,
        key_type: "ssh-ed25519".into(),
        fingerprint: fingerprint.into(),
    }
}

fn update(device: &str, vendor: &str, time: u64, pin: Option<HostKeyPin>) -> DeviceUpdate {
    DeviceUpdate {
        device: device.into(),
        vendor: vendor.into(),
        collected_at: time,
        sections: Vec::new(),
        tables: Default::default(),
        management_address: None,
        ssh_host_key: pin,
        other_names: Vec::new(),
        ha: rsim_store::HaSetting::None,
    }
}

/// A data folder with 2 snapshots. The pin of `r1` changes in the second
/// snapshot, `r2` has no pin and the UniFi site `u1` has a pin.
#[allow(clippy::disallowed_methods)]
fn pinned_store(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let (hash, wrap) = (fixture_store::random(), fixture_store::random());
    std::fs::write(
        dir.join("keys"),
        format!("{}\n{}\n", hex(&hash), hex(&wrap)),
    )
    .unwrap();
    let store = Store::open(dir.join("store"), Keys::new(hash, wrap)).unwrap();
    let (old, new, site) = (
        pin("192.0.2.1", "SHA256:old"),
        pin("192.0.2.1", "SHA256:new"),
        pin("192.0.2.5", "SHA256:site"),
    );
    let mut c = store.begin(T0).unwrap();
    c.add(update("r1", "vyos", T0, Some(old))).unwrap();
    c.add(update("r2", "vyos", T0, None)).unwrap();
    c.add(update("u1", "unifi", T0, Some(site))).unwrap();
    c.prepare().unwrap().unwrap().publish().unwrap();
    let t1 = T0 + 1000;
    let mut c = store.begin(t1).unwrap();
    c.add(update("r1", "vyos", t1, Some(new))).unwrap();
    c.prepare().unwrap().unwrap().publish().unwrap();
    dir
}

/// A server with the store of `dir`, the inventory database of a test, the
/// API tokens of its admin with all token scopes and with
/// `rsim.twin.tables` only, and the runtime of its connection.
#[allow(clippy::type_complexity)]
fn with_db(
    name: &str,
    dir: &Path,
) -> Option<(State, Arc<Db>, String, String, tokio::runtime::Runtime)> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let db = Arc::new(rt.block_on(rsim_inventory::test_database(name))?);
    let (all, tables) = rt.block_on(async {
        let (password, _) = rsim_inventory::new_secret("").unwrap();
        let hash = rsim_inventory::hash_password(&password).unwrap();
        let (_, session) = rsim_inventory::new_secret("").unwrap();
        let admin = db
            .setup("admin", &hash, &session, "127.0.0.1")
            .await
            .unwrap();
        let mut tokens = Vec::new();
        for (name, scopes) in [
            ("all", rsim_inventory::TOKEN_SCOPES.to_vec()),
            ("tables", vec!["rsim.twin.tables"]),
        ] {
            let (text, th) = rsim_inventory::new_secret(rsim_inventory::TOKEN_PREFIX).unwrap();
            let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
            db.create_token(
                &admin,
                &rsim_inventory::CreateTokenInput {
                    name,
                    scopes: &scopes,
                    allowed_tables: None,
                    expires_days: None,
                    token_hash: &th,
                },
            )
            .await
            .unwrap();
            tokens.push(text);
        }
        (tokens.remove(0), tokens.remove(0))
    });
    let s = State::new(Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: Some(dir.display().to_string()),
        allow_origins: vec![],
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    })
    .with_inventory(InventoryHandle::new(db.clone(), rt.handle().clone()));
    Some((s, db, all, tables, rt))
}

/// A session and a token with all delegable scopes of the same user.
fn tier_credentials(db: &Db, rt: &tokio::runtime::Runtime, tier: &str) -> (String, String) {
    rt.block_on(async {
        let (password, _) = new_secret("").unwrap();
        let hash = hash_password(&password).unwrap();
        let user = format!("user-{tier}");
        db.put_user(
            "admin",
            &user,
            &PutUserInput {
                tier: Some(tier),
                manage_own_api_keys: Some(true),
                disabled: false,
                password_hash: Some(&hash),
            },
        )
        .await
        .unwrap();
        let account = db.account(&user).await.unwrap().unwrap();
        let p = db
            .principal_for_session(account.user_id)
            .await
            .unwrap()
            .unwrap();
        let scopes: Vec<String> = p
            .scopes
            .iter()
            .filter(|s| TOKEN_SCOPES.contains(&s.as_str()))
            .cloned()
            .collect();
        let (text, th) = new_secret(TOKEN_PREFIX).unwrap();
        let (session, hash) = new_secret("").unwrap();
        db.start_session(account.user_id, &user, &hash, "127.0.0.1")
            .await
            .unwrap();
        db.create_token(
            &p,
            &CreateTokenInput {
                name: tier,
                scopes: &scopes,
                allowed_tables: None,
                expires_days: None,
                token_hash: &th,
            },
        )
        .await
        .unwrap();
        (session, text)
    })
}

#[test]
fn the_openapi_document_has_the_ssh_pin_route() {
    let doc = rsim_api::openapi::document();
    let get = &doc["paths"]["/v1/inventory/ssh-pins"]["get"];
    assert_eq!(get["operationId"], "listSshPins");
    assert_eq!(get["security"][0]["session"][0], "rsim.inventory.read");
    assert_eq!(get["security"][1]["token"][0], "rsim.inventory.read");
    assert_eq!(
        doc["components"]["schemas"]["SshPinsOut"]["properties"]["pins"]["items"]["$ref"],
        "#/components/schemas/SshPin"
    );
}

#[test]
fn the_openapi_document_has_the_pin_replacement_route() {
    let doc = rsim_api::openapi::document();
    let post = &doc["paths"]["/v1/inventory/devices/{device}/replace-pin"]["post"];
    assert_eq!(post["operationId"], "replacePin");
    assert_eq!(post["security"][0]["session"][0], "rsim.inventory.pins");
    assert_eq!(post["security"][1]["token"][0], "rsim.inventory.pins");
    assert_eq!(
        post["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/PinReplacementOut"
    );
}

#[test]
fn a_pin_replacement_needs_the_scope_pins_of_its_tier() {
    let dir = pinned_store("rsim-api-replace-pin");
    let Some((s, db, all, tables, rt)) = with_db("api_replace_pin", &dir) else {
        return;
    };
    let put = |path: &str, body: Value| {
        let r = call(&s, &all, "PUT", path, Some(body));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    };
    put("/v1/inventory/groups/core", json!({"vendor": "vyos"}));
    put("/v1/inventory/groups/sites", json!({"vendor": "unifi"}));
    put(
        "/v1/inventory/devices/r1",
        json!({"group": "core", "address": "192.0.2.1"}),
    );
    put(
        "/v1/inventory/devices/u1",
        json!({"group": "sites", "address": "192.0.2.5"}),
    );
    let replace = |token: &str, device: &str| {
        call(
            &s,
            token,
            "POST",
            &format!("/v1/inventory/devices/{device}/replace-pin"),
            None,
        )
    };

    let session_replace = |session: &str, device: &str| {
        handle(
            &s,
            &Request {
                method: "POST".into(),
                path: format!("/v1/inventory/devices/{device}/replace-pin"),
                headers: BTreeMap::from([
                    ("host".into(), format!("127.0.0.1:{PORT}")),
                    ("origin".into(), format!("http://127.0.0.1:{PORT}")),
                    (
                        "cookie".into(),
                        format!("{}={session}", rsim_api::auth::COOKIE_HTTP),
                    ),
                ]),
                ..Request::default()
            },
        )
    };
    for tier in [TIER_ADMIN, TIER_SUPERUSER, TIER_CHANGE_ASSESSOR, TIER_SRE] {
        let (session, token) = tier_credentials(&db, &rt, tier);
        assert_eq!(replace(&token, "r1").status, 403, "{tier}");
        let r = session_replace(&session, "r1");
        if matches!(tier, TIER_CHANGE_ASSESSOR | TIER_SRE) {
            assert_eq!(r.status, 403, "{tier}");
            continue;
        }
        assert_eq!(
            r.status,
            200,
            "{tier}: {}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(json(&r), json!({"device": "r1"}), "{tier}");
        let invalid = session_replace(&session, "u1");
        assert_eq!(invalid.status, 422);
        assert_eq!(json(&invalid)["code"], "invalid_record");
        let absent = session_replace(&session, "r9");
        assert_eq!(absent.status, 404);
        assert_eq!(json(&absent)["code"], "not_found");
    }
    assert_eq!(
        rt.block_on(db.take_pin_replacement_requests()).unwrap(),
        ["r1"]
    );

    for token in [
        tier_credentials(&db, &rt, TIER_READ_ALL).1,
        tier_credentials(&db, &rt, TIER_MCP_ACCESS).1,
        tables,
    ] {
        let r = replace(&token, "r1");
        assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
        let v = json(&r);
        assert_eq!(v["code"], "forbidden");
        assert!(
            v["detail"]
                .as_str()
                .unwrap()
                .contains("rsim.inventory.pins"),
            "{v}"
        );
    }
    assert!(
        rt.block_on(db.take_pin_replacement_requests())
            .unwrap()
            .is_empty()
    );

    for device in ["r1", "u1", "r9"] {
        assert_eq!(replace(&all, device).status, 403);
    }

    // A token with only rsim.inventory.write must not bypass the pins or
    // collect gates using percent-encoded path keywords.
    let write_only = rt.block_on(async {
        let account = db.account("admin").await.unwrap().unwrap();
        let admin = db
            .principal_for_session(account.user_id)
            .await
            .unwrap()
            .unwrap();
        let (text, th) = new_secret(TOKEN_PREFIX).unwrap();
        let scopes = vec!["rsim.inventory.write".to_string()];
        db.create_token(
            &admin,
            &CreateTokenInput {
                name: "write-only",
                scopes: &scopes,
                allowed_tables: None,
                expires_days: None,
                token_hash: &th,
            },
        )
        .await
        .unwrap();
        text
    });
    for (path, expected_scope) in [
        (
            "/v1/inventory/devices/r1/replace%2Dpin",
            "rsim.inventory.pins",
        ),
        (
            "/v1/inventory/devices/r1/c%6Fllect",
            "rsim.inventory.collect",
        ),
        (
            "/v1/inventory/groups/core/c%6Fllect",
            "rsim.inventory.collect",
        ),
    ] {
        let r = call(&s, &write_only, "POST", path, None);
        assert_eq!(
            r.status,
            403,
            "{path}: {}",
            String::from_utf8_lossy(&r.body)
        );
        let v = json(&r);
        assert_eq!(v["code"], "forbidden", "{path}: {v}");
        assert!(
            v["detail"].as_str().unwrap().contains(expected_scope),
            "{path}: {v}"
        );
    }
    assert!(
        rt.block_on(db.take_pin_replacement_requests())
            .unwrap()
            .is_empty()
    );
    let bad = call(&s, &all, "GET", "/v1/inventory/devices/r%ZZ", None);
    assert_eq!(bad.status, 400, "{}", String::from_utf8_lossy(&bad.body));
}

#[test]
fn the_ssh_pins_are_the_pins_of_the_newest_snapshot() {
    let dir = pinned_store("rsim-api-ssh-pins");
    let Some((s, _db, all, tables, _rt)) = with_db("api_ssh_pins", &dir) else {
        return;
    };
    let put = |path: &str, body: Value| {
        let r = call(&s, &all, "PUT", path, Some(body));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    };
    put("/v1/inventory/groups/core", json!({"vendor": "vyos"}));
    put("/v1/inventory/groups/sites", json!({"vendor": "unifi"}));
    for (d, group, address) in [
        ("r1", "core", "192.0.2.1"),
        ("r2", "core", "192.0.2.2"),
        ("r3", "core", "192.0.2.3"),
        ("u1", "sites", "192.0.2.5"),
    ] {
        put(
            &format!("/v1/inventory/devices/{d}"),
            json!({"group": group, "address": address}),
        );
    }

    let r = call(&s, &all, "GET", "/v1/inventory/ssh-pins", None);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = json(&r);
    assert_eq!(v["version"], 6);
    assert_eq!(
        v["pins"],
        json!([{
            "device": "r1",
            "address": "192.0.2.1",
            "port": 22,
            "key_type": "ssh-ed25519",
            "fingerprint": "SHA256:new",
            "snapshot": rsim_contract::twin::snapshot_name(T0 + 1000),
        }])
    );

    let r = call(&s, &tables, "GET", "/v1/inventory/ssh-pins", None);
    assert_eq!(r.status, 403);
    let v = json(&r);
    assert_eq!(v["code"], "forbidden");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .contains("rsim.inventory.read"),
        "{v}"
    );
}
