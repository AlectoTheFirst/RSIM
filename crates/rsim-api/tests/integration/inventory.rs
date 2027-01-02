//! The inventory routes. The tests with a database need
//! `RSIM_TEST_DATABASE_URL`; with it unset they print that they are skipped
//! and pass.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_api::inventory::InventoryHandle;
use serde_json::{Value, json};

const PORT: u16 = 8787;

thread_local! {
    /// The API token of the admin of the database of the test on this
    /// thread, which `call` sends.
    static TOKEN: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

fn state() -> State {
    State::new(Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: None,
        allow_origins: vec![],
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    })
}

fn call(s: &State, method: &str, path: &str, body: Option<Value>) -> Response {
    let (path, q) = path.split_once('?').unwrap_or((path, ""));
    let mut r = Request {
        method: method.into(),
        path: path.into(),
        query: q
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (k.to_string(), v.to_string())
            })
            .collect(),
        headers: BTreeMap::from([("host".to_string(), format!("127.0.0.1:{PORT}"))]),
        body: body.map(|b| b.to_string().into_bytes()).unwrap_or_default(),
        peer: None,
    };
    if let Some(t) = TOKEN.with(|t| t.borrow().clone()) {
        r.headers
            .insert("authorization".into(), format!("Bearer {t}"));
    }
    handle(s, &r)
}

fn json(r: &Response) -> Value {
    serde_json::from_slice(&r.body)
        .unwrap_or_else(|e| panic!("{e}: {:?}", String::from_utf8_lossy(&r.body)))
}

/// A server with the inventory database of a test, and the runtime of its
/// connection.
fn with_db(name: &str) -> Option<(State, tokio::runtime::Runtime)> {
    with_db_key(name, None)
}

/// A server with the inventory database of a test and, if given, the
/// secret key of the managed credentials.
fn with_db_key(name: &str, key: Option<&str>) -> Option<(State, tokio::runtime::Runtime)> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let db = rt.block_on(rsim_inventory::test_database(name))?;
    let token = rt.block_on(async {
        let (password, _) = rsim_inventory::new_secret("").unwrap();
        let hash = rsim_inventory::hash_password(&password).unwrap();
        let (_, session) = rsim_inventory::new_secret("").unwrap();
        let admin = db
            .setup("admin", &hash, &session, "127.0.0.1")
            .await
            .unwrap();
        let (text, th) = rsim_inventory::new_secret(rsim_inventory::TOKEN_PREFIX).unwrap();
        let scopes: Vec<String> = rsim_inventory::TOKEN_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        db.create_token(
            &admin,
            &rsim_inventory::CreateTokenInput {
                name: "test",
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
    TOKEN.with(|t| *t.borrow_mut() = Some(token));
    let mut h = InventoryHandle::new(Arc::new(db), rt.handle().clone());
    if let Some(k) = key {
        h = h.with_secret_key(rsim_inventory::SecretKey::parse(k).unwrap());
    }
    let s = state().with_inventory(h);
    Some((s, rt))
}

fn a_server_with_no_inventory_says_so() {
    let r = call(&state(), "GET", "/v1/inventory/devices", None);
    assert_eq!(r.status, 404);
    assert_eq!(json(&r)["code"], "no_inventory");
}

#[test]
fn the_vendors_with_a_collector_need_no_database() {
    crate::cases::check!(
        the_vendors_with_a_collector_need_no_database_case,
        a_server_with_no_inventory_says_so,
    );
}

fn the_vendors_with_a_collector_need_no_database_case() {
    let r = call(&state(), "GET", "/v1/inventory/vendors", None);
    assert_eq!(r.status, 200);
    let v = json(&r);
    let words: Vec<(&str, &str)> = v["vendors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["vendor"].as_str().unwrap(),
                x["transport"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        words,
        [
            ("equinix", "https"),
            ("infrahub", "https"),
            ("iosxe", "ssh"),
            ("iosxr", "ssh"),
            ("nxos", "ssh"),
            ("pve", "https"),
            ("unifi", "https"),
            ("velocloud", "https"),
            ("vyos", "ssh"),
        ]
    );
    let r = call(&state(), "PUT", "/v1/inventory/vendors", Some(json!({})));
    assert_eq!(r.status, 405);
}

#[test]
fn the_openapi_document_has_the_inventory_routes() {
    let doc = rsim_api::openapi::document();
    crate::cases::run(&[
        ("the_openapi_document_has_the_inventory_routes", &|| {
            the_openapi_document_has_the_inventory_routes_in(&doc)
        }),
        ("the_openapi_document_has_the_site_routes", &|| {
            the_openapi_document_has_the_site_routes_in(&doc)
        }),
        (
            "the_openapi_document_has_the_ignored_device_routes",
            &|| the_openapi_document_has_the_ignored_device_routes_in(&doc),
        ),
        ("the_openapi_document_has_the_ssh_pin_route", &|| {
            the_openapi_document_has_the_ssh_pin_route_in(&doc)
        }),
        (
            "the_openapi_document_has_the_pin_replacement_route",
            &|| the_openapi_document_has_the_pin_replacement_route_in(&doc),
        ),
    ]);
}

fn the_openapi_document_has_the_inventory_routes_in(doc: &Value) {
    let paths = &doc["paths"];
    let collection = &paths["/v1/inventory/collection"]["put"];
    assert_eq!(
        collection["security"][0]["session"][0],
        "rsim.inventory.write"
    );
    assert_eq!(
        collection["security"][1]["token"][0],
        "rsim.inventory.write"
    );
    assert!(paths["/v1/inventory/devices"]["get"].is_object());
    assert!(paths["/v1/inventory/vendors"]["get"].is_object());
    let put = &paths["/v1/inventory/devices/{device}"]["put"];
    assert_eq!(put["security"][0]["session"][0], "rsim.inventory.write");
    assert_eq!(put["security"][1]["token"][0], "rsim.inventory.write");
    assert!(put["requestBody"].is_object());
    assert!(paths["/v1/inventory/audit"]["get"].is_object());
    assert!(
        paths["/v1/inventory/bindings/fabric-ports/{account}/{fabric_port}"]["delete"].is_object()
    );
}

#[test]
fn the_history_setting_reads_and_writes_with_its_range() {
    let Some((s, _rt)) = with_db("api_collection") else {
        return;
    };
    let r = call(&s, "GET", "/v1/inventory/collection", None);
    assert_eq!(r.status, 200);
    assert_eq!(
        json(&r),
        json!({"version": 0, "collection": {"history_days": 30}})
    );
    let body = |days: u64| Some(json!({ "history_days": days }));
    let r = call(&s, "PUT", "/v1/inventory/collection", body(7));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(json(&r)["version"], 1);
    let inv = json(&call(&s, "GET", "/v1/inventory", None));
    assert_eq!(inv["collection"]["history_days"], 7);
    for days in [0, 3651] {
        let r = call(&s, "PUT", "/v1/inventory/collection", body(days));
        assert_eq!(r.status, 422, "{days}");
    }
    let r = call(&s, "DELETE", "/v1/inventory/collection", None);
    assert_eq!(r.status, 405);
}

#[test]
fn the_inventory_routes_write_with_an_audit_and_resolve_the_devices() {
    let Some((s, _rt)) = with_db("api_inventory_routes") else {
        return;
    };
    let ok = |r: Response| {
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        json(&r)
    };
    ok(call(
        &s,
        "PUT",
        "/v1/inventory/credentials/vyos",
        Some(json!({"source": "env", "key": "VYOS"})),
    ));
    ok(call(
        &s,
        "PUT",
        "/v1/inventory/routes/direct",
        Some(json!({})),
    ));
    ok(call(
        &s,
        "PUT",
        "/v1/inventory/groups/core",
        Some(
            json!({"vendor": "vyos", "settings": {"credential": "vyos", "capture_bgp": "all", "timeout_seconds": 90}}),
        ),
    ));
    let w = ok(call(
        &s,
        "PUT",
        "/v1/inventory/devices/r1",
        Some(
            json!({"group": "core", "address": "192.0.2.1", "site": "ams", "settings": {"route": "direct", "timeout_seconds": 120}}),
        ),
    ));
    assert_eq!(w["version"], 4);

    let d = ok(call(&s, "GET", "/v1/inventory/devices/r1", None));
    assert_eq!(d["vendor"], "vyos");
    assert_eq!(
        d["settings"]["timeout_seconds"],
        json!({"value": 120, "origin": "device"})
    );
    assert_eq!(
        d["settings"]["capture_bgp"],
        json!({"value": "all", "origin": "group"})
    );
    assert_eq!(
        d["settings"]["retries"],
        json!({"value": 0, "origin": "default"})
    );
    assert_eq!(
        d["settings"]["ha"],
        json!({"value": "none", "origin": "default"})
    );
    let all = ok(call(&s, "GET", "/v1/inventory/devices", None));
    assert_eq!(all["version"], 4);
    assert_eq!(all["devices"].as_array().unwrap().len(), 1);

    let audit = ok(call(&s, "GET", "/v1/inventory/audit?limit=2", None));
    let records = audit["records"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["actor"], "admin");
    assert_eq!(records[0]["kind"], "device");
    assert_eq!(records[0]["action"], "create");
    assert_eq!(records[0]["new"]["address"], "192.0.2.1");
    let next = audit["next_before"].as_i64().unwrap();
    let rest = ok(call(
        &s,
        "GET",
        &format!("/v1/inventory/audit?before={next}"),
        None,
    ));
    assert_eq!(rest["records"].as_array().unwrap().len(), 2);
    assert_eq!(records[1]["id"], next);
    assert!(rest.get("next_before").is_none());
    let mut previous = i64::MAX;
    let all_records = records.iter().chain(rest["records"].as_array().unwrap());
    for (record, (version, kind, key)) in all_records.zip([
        (4, "device", "r1"),
        (3, "group", "core"),
        (2, "route", "direct"),
        (1, "credential", "vyos"),
    ]) {
        let id = record["id"].as_i64().unwrap();
        assert!(id > 0 && id < previous, "{record}");
        previous = id;
        assert_eq!(record["version"], version);
        assert_eq!(record["kind"], kind);
        assert_eq!(record["key"], key);
        assert_eq!(record["action"], "create");
        assert_eq!(record["actor"], "admin");
    }

    let used = call(&s, "DELETE", "/v1/inventory/groups/core", None);
    assert_eq!(used.status, 409);
    assert_eq!(json(&used)["code"], "conflict");
    let bad = call(
        &s,
        "PUT",
        "/v1/inventory/devices/r2",
        Some(json!({"group": "core", "address": "192.0.2.2", "settings": {"timeout_seconds": 0}})),
    );
    assert_eq!(bad.status, 422);
    let mismatch = call(
        &s,
        "PUT",
        "/v1/inventory/devices/r2",
        Some(json!({"name": "r3", "group": "core", "address": "192.0.2.2"})),
    );
    assert_eq!(mismatch.status, 422);
    let unknown_field = call(
        &s,
        "PUT",
        "/v1/inventory/devices/r2",
        Some(json!({"group": "core", "address": "192.0.2.2", "password": "x"})),
    );
    assert_eq!(unknown_field.status, 422);
    let login = call(
        &s,
        "PUT",
        "/v1/inventory/routes/p",
        Some(json!({"proxy": "http://u:p@192.0.2.9:3128"})),
    );
    assert_eq!(login.status, 422);
    assert_eq!(
        call(&s, "GET", "/v1/inventory/devices/nope", None).status,
        404
    );
    assert_eq!(
        call(&s, "POST", "/v1/inventory/devices/r1", None).status,
        405
    );

    assert_eq!(ok(call(&s, "GET", "/v1/inventory/devices", None)), all);
    assert_eq!(
        ok(call(&s, "GET", "/v1/inventory/audit?limit=2", None)),
        audit
    );
    let w = ok(call(&s, "DELETE", "/v1/inventory/devices/r1", None));
    assert_eq!(w["version"], 5);
    let inv = ok(call(&s, "GET", "/v1/inventory", None));
    assert_eq!(inv["version"], 5);
    assert!(inv["devices"].as_array().unwrap().is_empty());
}

#[test]
fn the_bindings_routes_take_their_keys_from_the_path() {
    let Some((s, _rt)) = with_db("api_inventory_bindings") else {
        return;
    };
    let put = |path: &str, body: Value| {
        let r = call(&s, "PUT", path, Some(body));
        assert_eq!(
            r.status,
            200,
            "{path}: {}",
            String::from_utf8_lossy(&r.body)
        );
    };
    put("/v1/inventory/groups/eq", json!({"vendor": "equinix"}));
    put("/v1/inventory/groups/core", json!({"vendor": "vyos"}));
    put(
        "/v1/inventory/devices/equinix-main",
        json!({"group": "eq", "address": "api.equinix.com"}),
    );
    put(
        "/v1/inventory/devices/r1",
        json!({"group": "core", "address": "192.0.2.1"}),
    );
    put(
        "/v1/inventory/bindings/fabric-ports/equinix-main/port-1",
        json!({"device": "r1", "port": "eth1"}),
    );
    put(
        "/v1/inventory/bindings/edge-devices/equinix-main/ne-1",
        json!({"device": "r1"}),
    );
    let b = json(&call(&s, "GET", "/v1/inventory/bindings", None));
    assert_eq!(
        b["bindings"]["fabric_ports"][0],
        json!({"account": "equinix-main", "fabric_port": "port-1", "device": "r1", "port": "eth1"})
    );
    let edges = json!([{"account":"equinix-main","edge_device":"ne-1","device":"r1"}]);
    assert_eq!(b["bindings"]["edge_devices"], edges);
    assert_eq!(b["bindings"]["fabric_ports"].as_array().unwrap().len(), 1);
    assert_eq!(
        call(
            &s,
            "DELETE",
            "/v1/inventory/bindings/fabric-ports/equinix-main/port-1",
            None
        )
        .status,
        200
    );
    assert_eq!(
        call(
            &s,
            "DELETE",
            "/v1/inventory/bindings/fabric-ports/equinix-main/port-1",
            None
        )
        .status,
        404
    );
    let remaining = json(&call(&s, "GET", "/v1/inventory/bindings", None));
    assert_eq!(remaining["bindings"]["edge_devices"], edges);
    assert_eq!(remaining["bindings"]["fabric_ports"], json!([]));
}

#[test]
fn a_managed_secret_goes_in_and_no_answer_gives_it_back() {
    let key = rsim_inventory::SecretKey::generate().unwrap();
    let Some((s, _rt)) = with_db_key("a_managed_secret_goes_in", Some(&key)) else {
        return;
    };
    let r = call(&s, "GET", "/v1/inventory/secret-key", None);
    assert_eq!(r.status, 200);
    let k = json(&r);
    assert_eq!(k, json!({"present": true}));
    assert!(!String::from_utf8_lossy(&r.body).contains(&key));

    let plain = "s3cret-value-8841";
    let safe = |r: &Response| {
        let text = String::from_utf8_lossy(&r.body);
        for marker in [plain, "second-secret", key.as_str()] {
            assert!(!text.contains(marker), "secret in response");
        }
    };
    let r = call(
        &s,
        "PUT",
        "/v1/inventory/credentials/lab",
        Some(
            json!({"source": "managed", "kind": "password", "user": "ro",
                    "secret": {"value": plain}}),
        ),
    );
    safe(&r);
    assert_eq!(r.status, 200);
    assert_eq!(json(&r), json!({"version":1}));

    let stored =
        json(&call(&s, "GET", "/v1/inventory/credentials", None))["credentials"][0].clone();
    assert_eq!(
        stored,
        json!({"name": "lab", "source": "managed", "kind": "password", "user": "ro",
               "secret_revision": 1})
    );

    // The stored record with one edited field keeps the secret.
    let mut edited = stored.clone();
    edited["description"] = json!("lab routers");
    let r = call(&s, "PUT", "/v1/inventory/credentials/lab", Some(edited));
    safe(&r);
    assert_eq!(r.status, 200);
    assert_eq!(json(&r), json!({"version":2}));
    let c = json(&call(&s, "GET", "/v1/inventory/credentials", None))["credentials"][0].clone();
    assert_eq!(c["secret_revision"], 1);
    assert_eq!(c["description"], "lab routers");

    // A new secret increases the revision.
    let mut next = c.clone();
    next["secret"] = json!({"value": "second-secret"});
    let r = call(&s, "PUT", "/v1/inventory/credentials/lab", Some(next));
    safe(&r);
    assert_eq!(r.status, 200);
    assert_eq!(json(&r), json!({"version":3}));
    let c = json(&call(&s, "GET", "/v1/inventory/credentials", None))["credentials"][0].clone();
    assert_eq!(c["secret_revision"], 2);

    for path in [
        "/v1/inventory",
        "/v1/inventory/credentials",
        "/v1/inventory/audit",
        "/v1/inventory/devices",
    ] {
        let r = call(&s, "GET", path, None);
        assert_eq!(r.status, 200, "{path}");
        let text = String::from_utf8_lossy(&r.body);
        assert!(
            !text.contains(plain) && !text.contains("second-secret"),
            "{path}: {text}"
        );
    }

    // A secret of an env credential, a private key that is not one, and a
    // passphrase of a password are refused.
    for body in [
        json!({"source": "env", "key": "LAB", "secret": {"value": plain}}),
        json!({"source": "managed", "kind": "ssh-key", "user": "ro", "secret": {"value": plain}}),
        json!({"source": "managed", "kind": "password", "user": "ro",
               "secret": {"value": plain, "passphrase": "second-secret"}}),
        json!({"source": "managed", "kind": "api-key", "user": "ro", "secret": {"value": plain}}),
        json!({"source": "managed", "kind": "api-key"}),
    ] {
        let r = call(
            &s,
            "PUT",
            "/v1/inventory/credentials/other",
            Some(body.clone()),
        );
        safe(&r);
        assert_eq!(
            r.status,
            422,
            "{body}: {}",
            String::from_utf8_lossy(&r.body)
        );
    }
}

#[test]
fn a_server_with_no_secret_key_refuses_a_secret() {
    let Some((s, _rt)) = with_db("a_server_with_no_secret_key") else {
        return;
    };
    let r = call(&s, "GET", "/v1/inventory/secret-key", None);
    assert_eq!(json(&r), json!({"present": false}));
    let r = call(
        &s,
        "PUT",
        "/v1/inventory/credentials/lab",
        Some(json!({"source": "managed", "kind": "api-key", "secret": {"value": "k"}})),
    );
    assert_eq!(r.status, 409);
    assert_eq!(json(&r)["code"], "no_secret_key");
    let r = call(
        &s,
        "PUT",
        "/v1/inventory/credentials/lab",
        Some(json!({"source": "env", "key": "LAB"})),
    );
    assert_eq!(r.status, 200);
}

#[test]
fn collect_now_requests_a_device_or_the_devices_of_a_group() {
    let Some((s, db, rt)) = with_shared_db("api_collect_now") else {
        return;
    };
    let ok = |r: Response| {
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        json(&r)
    };
    ok(call(
        &s,
        "PUT",
        "/v1/inventory/credentials/vyos",
        Some(json!({"source": "env", "key": "VYOS"})),
    ));
    ok(call(
        &s,
        "PUT",
        "/v1/inventory/groups/core",
        Some(json!({"vendor": "vyos", "settings": {"credential": "vyos", "collection": "manual"}})),
    ));
    for d in ["r1", "r2"] {
        ok(call(
            &s,
            "PUT",
            &format!("/v1/inventory/devices/{d}"),
            Some(json!({"group": "core", "address": "192.0.2.1"})),
        ));
    }
    let d = ok(call(&s, "GET", "/v1/inventory/devices/r1", None));
    assert_eq!(
        d["settings"]["collection"],
        json!({"value": "manual", "origin": "group"})
    );
    let one = ok(call(&s, "POST", "/v1/inventory/devices/r2/collect", None));
    assert_eq!(one, json!({"devices": ["r2"]}));
    assert_eq!(rt.block_on(db.take_collection_requests()).unwrap(), ["r2"]);
    let all = ok(call(&s, "POST", "/v1/inventory/groups/core/collect", None));
    assert_eq!(all, json!({"devices": ["r1", "r2"]}));
    assert_eq!(
        rt.block_on(db.take_collection_requests()).unwrap(),
        ["r1", "r2"]
    );
    assert_eq!(
        call(&s, "POST", "/v1/inventory/devices/r9/collect", None).status,
        404
    );
    assert_eq!(
        call(&s, "GET", "/v1/inventory/devices/r1/collect", None).status,
        405
    );
    assert!(
        rt.block_on(db.take_collection_requests())
            .unwrap()
            .is_empty()
    );
}

/// A server with the inventory database of a test, that database and the
/// runtime of its connection. `call` sends the API token of its admin.
fn with_shared_db(name: &str) -> Option<(State, Arc<rsim_inventory::Db>, tokio::runtime::Runtime)> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let db = Arc::new(rt.block_on(rsim_inventory::test_database(name))?);
    let token = rt.block_on(async {
        let (password, _) = rsim_inventory::new_secret("").unwrap();
        let hash = rsim_inventory::hash_password(&password).unwrap();
        let (_, session) = rsim_inventory::new_secret("").unwrap();
        let admin = db
            .setup("admin", &hash, &session, "127.0.0.1")
            .await
            .unwrap();
        let (text, th) = rsim_inventory::new_secret(rsim_inventory::TOKEN_PREFIX).unwrap();
        let scopes: Vec<String> = rsim_inventory::TOKEN_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        db.create_token(
            &admin,
            &rsim_inventory::CreateTokenInput {
                name: "test",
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
    TOKEN.with(|t| *t.borrow_mut() = Some(token));
    let s = state().with_inventory(InventoryHandle::new(db.clone(), rt.handle().clone()));
    Some((s, db, rt))
}

fn the_openapi_document_has_the_site_routes_in(doc: &Value) {
    let paths = &doc["paths"];
    let scope = |path: &str, method: &str| paths[path][method]["security"][0]["session"][0].clone();
    assert_eq!(scope("/v1/inventory/sites", "get"), "rsim.inventory.read");
    assert_eq!(
        scope("/v1/inventory/sites/{site}", "put"),
        "rsim.inventory.write"
    );
    assert_eq!(
        scope("/v1/inventory/sites/{site}", "delete"),
        "rsim.inventory.write"
    );
    assert_eq!(
        scope("/v1/inventory/devices/{device}/import-sites", "post"),
        "rsim.inventory.write"
    );
    let schemas = &doc["components"]["schemas"];
    assert_eq!(
        schemas["Inventory"]["properties"]["sites"]["items"]["$ref"],
        "#/components/schemas/Site"
    );
    assert_eq!(
        schemas["Inventory"]["properties"]["devices"]["items"]["$ref"],
        "#/components/schemas/Device"
    );
    assert_eq!(
        schemas["Device"]["properties"]["site_source"]["readOnly"],
        true
    );
    let put = &paths["/v1/inventory/devices/{device}"]["put"];
    assert_eq!(
        put["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/Device"
    );
}

#[test]
fn the_site_routes_write_a_manual_site_with_an_audit() {
    let Some((s, _rt)) = with_db("api_site_routes") else {
        return;
    };
    let ok = |r: Response| {
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        json(&r)
    };
    assert_eq!(
        ok(call(&s, "GET", "/v1/inventory/sites", None)),
        json!({"version": 0, "sites": []})
    );
    let body = json!({
        "display_name": "KTW-1", "region": "EMEA", "region_code": "emea",
        "country": "Poland", "country_code": "pl", "timezone": "Europe/Warsaw",
        "metro": "Katowice", "metro_code": "ktw"
    });
    let w = ok(call(
        &s,
        "PUT",
        "/v1/inventory/sites/ktw-1",
        Some(body.clone()),
    ));
    assert_eq!(w["version"], 1);
    let mut stored = body;
    stored["name"] = json!("ktw-1");
    stored["source"] = json!("manual");
    assert_eq!(
        ok(call(&s, "GET", "/v1/inventory/sites", None)),
        json!({"version": 1, "sites": [stored]})
    );
    let inv = ok(call(&s, "GET", "/v1/inventory", None));
    assert_eq!(inv["sites"], json!([stored]));

    let audit = ok(call(&s, "GET", "/v1/inventory/audit?limit=1", None));
    let record = &audit["records"][0];
    assert_eq!(record["actor"], "admin");
    assert_eq!(record["kind"], "site");
    assert_eq!(record["key"], "ktw-1");
    assert_eq!(record["action"], "create");
    assert_eq!(record["new"]["display_name"], "KTW-1");

    // The stored record is a PUT body that changes nothing.
    let w = ok(call(
        &s,
        "PUT",
        "/v1/inventory/sites/ktw-1",
        Some(stored.clone()),
    ));
    assert_eq!(w["version"], 1);

    let mismatch = call(
        &s,
        "PUT",
        "/v1/inventory/sites/ktw-1",
        Some(json!({"name": "fra-1"})),
    );
    assert_eq!(mismatch.status, 422);
    assert_eq!(json(&mismatch)["code"], "invalid_body");
    let unknown_field = call(
        &s,
        "PUT",
        "/v1/inventory/sites/ktw-1",
        Some(json!({"racks": 4})),
    );
    assert_eq!(unknown_field.status, 422);
    assert_eq!(json(&unknown_field)["code"], "invalid_body");
    let space = call(&s, "PUT", "/v1/inventory/sites/a%20b", Some(json!({})));
    assert_eq!(space.status, 422);
    assert_eq!(json(&space)["code"], "invalid_record");
    for (method, path) in [
        ("PUT", "/v1/inventory/sites"),
        ("GET", "/v1/inventory/sites/ktw-1"),
        ("POST", "/v1/inventory/sites/ktw-1"),
    ] {
        let body = (method != "GET").then(|| json!({}));
        assert_eq!(call(&s, method, path, body).status, 405, "{method} {path}");
    }

    let w = ok(call(&s, "DELETE", "/v1/inventory/sites/ktw-1", None));
    assert_eq!(w["version"], 2);
    assert_eq!(
        ok(call(&s, "GET", "/v1/inventory/sites", None)),
        json!({"version": 2, "sites": []})
    );
    let gone = call(&s, "DELETE", "/v1/inventory/sites/ktw-1", None);
    assert_eq!(gone.status, 404);
    assert_eq!(json(&gone)["code"], "not_found");
}

#[test]
fn the_inventory_gives_the_sites_and_the_site_source_of_each_device() {
    let Some((s, db, rt)) = with_shared_db("api_site_sources") else {
        return;
    };
    let ok = |r: Response| {
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        json(&r)
    };
    let inventory = || ok(call(&s, "GET", "/v1/inventory", None));
    ok(call(
        &s,
        "PUT",
        "/v1/inventory/groups/core",
        Some(json!({"vendor": "vyos"})),
    ));
    ok(call(
        &s,
        "PUT",
        "/v1/inventory/devices/r1",
        Some(json!({"group": "core", "address": "192.0.2.1", "site": "ams"})),
    ));
    ok(call(
        &s,
        "PUT",
        "/v1/inventory/devices/r2",
        Some(json!({"group": "core", "address": "192.0.2.2"})),
    ));
    let inv = inventory();
    assert_eq!(inv["version"], 3);
    assert_eq!(inv["sites"], json!([]));
    assert_eq!(inv["devices"][0]["name"], "r1");
    assert_eq!(inv["devices"][0]["site_source"], "manual");
    assert_eq!(inv["devices"][1]["name"], "r2");
    assert!(inv["devices"][1].get("site_source").is_none());

    // The site import of the Infrahub device `ih` writes a site and places r2.
    let ih = rsim_inventory::infrahub_site_source("ih");
    let site = rsim_inventory::Site {
        display_name: Some("KTW-1".into()),
        source: ih.clone(),
        ..rsim_inventory::Site::manual("ktw-1")
    };
    let place = rsim_inventory::Change::PlaceDevice {
        device: "r2".into(),
        site: "ktw-1".into(),
        location: Some("Katowice, pl (Poland)".into()),
        source: ih.clone(),
    };
    let changes = [rsim_inventory::Change::PutSite(site), place];
    assert_eq!(rt.block_on(db.apply(&ih, &changes)).unwrap(), 4);
    let inv = inventory();
    assert_eq!(inv["version"], 4);
    assert_eq!(
        inv["sites"],
        json!([{"name": "ktw-1", "display_name": "KTW-1", "source": ih}])
    );
    let r2 = inv["devices"][1].clone();
    assert_eq!(r2["site"], "ktw-1");
    assert_eq!(r2["site_source"], ih.as_str());
    assert_eq!(inv["devices"][0]["site_source"], "manual");

    // A device of the inventory is a PUT body that changes nothing.
    let w = ok(call(
        &s,
        "PUT",
        "/v1/inventory/devices/r2",
        Some(r2.clone()),
    ));
    assert_eq!(w["version"], 4);
    assert_eq!(inventory()["devices"][1]["site_source"], ih.as_str());

    // A PUT that changes the site sets the source `manual`, with each
    // `site_source` of the body.
    let mut moved = r2;
    moved["site"] = json!("ams");
    let w = ok(call(&s, "PUT", "/v1/inventory/devices/r2", Some(moved)));
    assert_eq!(w["version"], 5);
    assert_eq!(inventory()["devices"][1]["site_source"], "manual");

    // A PUT of an imported site sets the source `manual`.
    let imported = inv["sites"][0].clone();
    let w = ok(call(&s, "PUT", "/v1/inventory/sites/ktw-1", Some(imported)));
    assert_eq!(w["version"], 6);
    let sites = ok(call(&s, "GET", "/v1/inventory/sites", None));
    assert_eq!(
        sites,
        json!({"version": 6, "sites": [
            {"name": "ktw-1", "display_name": "KTW-1", "source": "manual"}
        ]})
    );
}

#[test]
fn a_site_import_is_requested_for_an_infrahub_device() {
    let Some((s, db, rt)) = with_shared_db("api_site_import") else {
        return;
    };
    let ok = |r: Response| {
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        json(&r)
    };
    let requests = || rt.block_on(db.take_site_import_requests()).unwrap();
    for (group, vendor) in [("sot", "infrahub"), ("core", "vyos")] {
        ok(call(
            &s,
            "PUT",
            &format!("/v1/inventory/groups/{group}"),
            Some(json!({ "vendor": vendor })),
        ));
    }
    ok(call(
        &s,
        "PUT",
        "/v1/inventory/devices/ih",
        Some(json!({"group": "sot", "address": "infrahub.example.net"})),
    ));
    ok(call(
        &s,
        "PUT",
        "/v1/inventory/devices/r1",
        Some(json!({"group": "core", "address": "192.0.2.1"})),
    ));
    let path = "/v1/inventory/devices/ih/import-sites";
    assert_eq!(ok(call(&s, "POST", path, None)), json!({"device": "ih"}));
    assert_eq!(ok(call(&s, "POST", path, None)), json!({"device": "ih"}));
    assert_eq!(requests(), ["ih"]);

    let other = call(&s, "POST", "/v1/inventory/devices/r1/import-sites", None);
    assert_eq!(other.status, 422);
    assert_eq!(json(&other)["code"], "invalid_record");
    let unknown = call(&s, "POST", "/v1/inventory/devices/r9/import-sites", None);
    assert_eq!(unknown.status, 404);
    assert_eq!(json(&unknown)["code"], "not_found");
    assert_eq!(call(&s, "GET", path, None).status, 405);
    assert!(requests().is_empty());
}

fn the_openapi_document_has_the_ignored_device_routes_in(doc: &Value) {
    let paths = &doc["paths"];
    let scope = |path: &str, method: &str| paths[path][method]["security"][0]["session"][0].clone();
    assert_eq!(
        scope("/v1/inventory/ignored-devices", "get"),
        "rsim.inventory.read"
    );
    assert_eq!(
        scope("/v1/inventory/ignored-devices/{device}", "put"),
        "rsim.inventory.write"
    );
    assert_eq!(
        scope("/v1/inventory/ignored-devices/{device}", "delete"),
        "rsim.inventory.write"
    );
    let schemas = &doc["components"]["schemas"];
    assert_eq!(
        schemas["IgnoredDevicesOut"]["properties"]["devices"]["items"]["$ref"],
        "#/components/schemas/IgnoredDevice"
    );
}

#[test]
fn the_ignored_device_routes_add_list_and_remove_a_name_with_an_audit() {
    let Some((s, db, rt)) = with_shared_db("api_ignored_devices") else {
        return;
    };
    let ok = |r: Response| {
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        json(&r)
    };
    let names = |v: &Value| -> Vec<(String, String)> {
        v["devices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| {
                (
                    d["name"].as_str().unwrap().to_string(),
                    d["actor"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };
    let path = "/v1/inventory/ignored-devices";
    assert_eq!(
        ok(call(&s, "GET", path, None)),
        json!({"version": 0, "devices": []})
    );

    let w = ok(call(&s, "PUT", "/v1/inventory/ignored-devices/ap-7", None));
    assert_eq!(w["version"], 1);
    let list = ok(call(&s, "GET", path, None));
    assert_eq!(list["version"], 1);
    assert_eq!(names(&list), [("ap-7".to_string(), "admin".to_string())]);
    assert!(list["devices"][0]["at"].as_str().unwrap().ends_with('Z'));
    let audit = ok(call(&s, "GET", "/v1/inventory/audit?limit=1", None));
    let record = &audit["records"][0];
    assert_eq!(record["actor"], "admin");
    assert_eq!(record["kind"], "ignored_device");
    assert_eq!(record["key"], "ap-7");
    assert_eq!(record["action"], "create");

    // A second ignore writes nothing.
    let w = ok(call(&s, "PUT", "/v1/inventory/ignored-devices/ap-7", None));
    assert_eq!(w["version"], 1);
    let space = call(&s, "PUT", "/v1/inventory/ignored-devices/a%20b", None);
    assert_eq!(space.status, 422);
    assert_eq!(json(&space)["code"], "invalid_record");
    for (method, p) in [
        ("PUT", "/v1/inventory/ignored-devices"),
        ("GET", "/v1/inventory/ignored-devices/ap-7"),
        ("POST", "/v1/inventory/ignored-devices/ap-7"),
    ] {
        assert_eq!(call(&s, method, p, None).status, 405, "{method} {p}");
    }

    // A token with only the read scope lists the names and cannot write.
    let reader = rt.block_on(async {
        let account = db.account("admin").await.unwrap().unwrap();
        let admin = db
            .principal_for_session(account.user_id)
            .await
            .unwrap()
            .unwrap();
        let (text, th) = rsim_inventory::new_secret(rsim_inventory::TOKEN_PREFIX).unwrap();
        db.create_token(
            &admin,
            &rsim_inventory::CreateTokenInput {
                name: "reader",
                scopes: &["rsim.inventory.read".to_string()],
                allowed_tables: None,
                expires_days: None,
                token_hash: &th,
            },
        )
        .await
        .unwrap();
        text
    });
    let writer = TOKEN.with(|t| t.replace(Some(reader)));
    assert_eq!(names(&ok(call(&s, "GET", path, None))).len(), 1);
    for method in ["PUT", "DELETE"] {
        let r = call(&s, method, "/v1/inventory/ignored-devices/cam-2", None);
        assert_eq!(r.status, 403, "{method}");
        assert_eq!(json(&r)["code"], "forbidden");
    }
    TOKEN.with(|t| *t.borrow_mut() = writer);

    let w = ok(call(
        &s,
        "DELETE",
        "/v1/inventory/ignored-devices/ap-7",
        None,
    ));
    assert_eq!(w["version"], 2);
    assert_eq!(
        ok(call(&s, "GET", path, None)),
        json!({"version": 2, "devices": []})
    );
    let audit = ok(call(&s, "GET", "/v1/inventory/audit?limit=1", None));
    let record = &audit["records"][0];
    assert_eq!(record["kind"], "ignored_device");
    assert_eq!(record["key"], "ap-7");
    assert_eq!(record["action"], "delete");
    assert_eq!(record["old"]["actor"], "admin");
    let gone = call(&s, "DELETE", "/v1/inventory/ignored-devices/ap-7", None);
    assert_eq!(gone.status, 404);
    assert_eq!(json(&gone)["code"], "not_found");
}

#[test]
fn a_group_of_twenty_thousand_devices_fits_the_collection_deadline() {
    let Some((s, db, rt)) = with_shared_db("api_collect_large") else {
        return;
    };
    for (path, body) in [
        ("credentials/vyos", json!({"source":"env","key":"VYOS"})),
        (
            "groups/core",
            json!({"vendor":"vyos","settings":{"credential":"vyos","collection":"manual"}}),
        ),
    ] {
        assert_eq!(
            call(&s, "PUT", &format!("/v1/inventory/{path}"), Some(body)).status,
            200
        );
    }
    rt.block_on(async {
        let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
        let mut config: tokio_postgres::Config = url.parse().unwrap();
        config.options(format!(
            "-c search_path=t_api_collect_large_{}",
            std::process::id()
        ));
        let (client, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        client
            .batch_execute(
                "INSERT INTO devices (name, device_group, address)
            SELECT 'n'||lpad(i::text,5,'0'), 'core', '192.0.2.2' FROM generate_series(1,20000) i",
            )
            .await
            .unwrap();
    });
    let started = std::time::Instant::now();
    let response = call(&s, "POST", "/v1/inventory/groups/core/collect", None);
    eprintln!("collection group POST {:?}", started.elapsed());
    assert_eq!(response.status, 200);
    let queued = rt.block_on(db.take_collection_requests()).unwrap();
    assert_eq!(queued.len(), 20_000);
    assert_eq!(json(&response)["devices"], json!(queued));
}

fn the_openapi_document_has_the_ssh_pin_route_in(doc: &Value) {
    let get = &doc["paths"]["/v1/inventory/ssh-pins"]["get"];
    assert_eq!(get["operationId"], "listSshPins");
    assert_eq!(get["security"][0]["session"][0], "rsim.inventory.read");
    assert_eq!(get["security"][1]["token"][0], "rsim.inventory.read");
    assert_eq!(
        doc["components"]["schemas"]["SshPinsOut"]["properties"]["pins"]["items"]["$ref"],
        "#/components/schemas/SshPin"
    );
}

fn the_openapi_document_has_the_pin_replacement_route_in(doc: &Value) {
    let post = &doc["paths"]["/v1/inventory/devices/{device}/replace-pin"]["post"];
    assert_eq!(post["operationId"], "replacePin");
    assert_eq!(post["security"][0]["session"][0], "rsim.inventory.pins");
    assert_eq!(post["security"][1]["token"][0], "rsim.inventory.pins");
    assert_eq!(
        post["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/PinReplacementOut"
    );
}
