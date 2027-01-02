//! The drafts of the REST API: the private scenarios of one user, their
//! twins, the limit of drafts and the promotion to a shared scenario.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsim_api::drafts::Drafts;
use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_cli::scenarios::{MemoryStore, Scenarios};
use rsim_contract::scenario::ScenarioOrigin;
use serde_json::{Value, json};

use rsim_test_support::fixture_store;

const PORT: u16 = 8787;
const HOST: &str = "127.0.0.1:8787";
const ORIGIN: &str = "http://127.0.0.1:8787";

fn test_password() -> String {
    rsim_inventory::new_secret("").unwrap().0
}

/// A data folder with the triangle store.
#[allow(clippy::disallowed_methods)]
fn data(tag: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rsim-api-drafts-{tag}"));
    let _ = std::fs::remove_dir_all(&root);
    let data = root.join("data");
    fixture_store::write_triangle(&data);
    data
}

fn settings(data: &Path) -> Settings {
    Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: Some(data.display().to_string()),
        allow_origins: Vec::new(),
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    }
}

/// A server with no sign-in, with the scenarios and the drafts in memory.
fn memory_state(data: &Path) -> State {
    State::new(settings(data))
        .with_scenarios(Scenarios::memory())
        .with_drafts(Drafts::Memory(MemoryStore::with_origin(
            ScenarioOrigin::Draft,
        )))
}

fn call(
    s: &State,
    method: &str,
    path: &str,
    body: Option<&Value>,
    token: Option<&str>,
) -> Response {
    let (path, q) = path.split_once('?').unwrap_or((path, ""));
    let mut headers = BTreeMap::from([("host".to_string(), HOST.to_string())]);
    if let Some(t) = token {
        headers.insert("authorization".into(), format!("Bearer {t}"));
    }
    let r = Request {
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
        headers,
        body: body.map(|b| b.to_string().into_bytes()).unwrap_or_default(),
        peer: Some([127, 0, 0, 1].into()),
    };
    handle(s, &r)
}

fn expect(r: Response, status: u16) -> Value {
    assert_eq!(r.status, status, "{}", String::from_utf8_lossy(&r.body));
    if r.body.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&r.body).unwrap()
}

fn layer(kind: &str, text: &str) -> Value {
    json!({"edits": [{"kind": kind, "text": text}]})
}

/// The devices of the one path of the test query on a twin.
fn path_devices(s: &State, twin: &str, token: Option<&str>) -> Vec<String> {
    super::scenarios::triangle_paths(twin, |destination| {
        let body = super::scenarios::triangle_query(destination);
        let r = call(
            s,
            "POST",
            &format!("/v1/twins/{twin}/queries"),
            Some(&body),
            token,
        );
        assert_eq!(r.status, 303, "{}", String::from_utf8_lossy(&r.body));
        let location = r.header("location").unwrap();
        assert!(
            location.starts_with(&format!("/v1/twins/{twin}/queries/")),
            "{location}"
        );
        expect(
            call(s, "GET", &format!("{location}?form=full"), None, token),
            200,
        )
    })
    .0
}

#[test]
fn a_disabled_draft_retains_its_revision_in_blast_preview_and_execution() {
    let folder = data("disabled-sweep");
    let s = memory_state(&folder);
    let post = |path: &str, body: &Value| call(&s, "POST", path, Some(body), None);
    let mut inactive = layer("state", "device-down r3");
    inactive["enabled"] = json!(false);
    let draft = expect(post("/v1/drafts", &json!({"layer":inactive})), 201);
    let id = draft["twin"]["id"].as_str().unwrap();
    let expected = json!({"scenario":draft["scenario"],"origin":"draft","revision":"r2",
        "layers_total":1,"disabled_layers":[1]});
    let mut body = json!({"ingress":"r1/Ethernet1/3", "source.ip":"203.0.113.10",
        "destination.ip":"203.0.113.74","network.transport":"tcp","destination.port":"22"});
    let radius = expect(post(&format!("/v1/twins/{id}/blast-radius"), &body), 200);
    assert_eq!(radius["scenario_view"], expected);
    assert_eq!(radius["twin"], draft["twin"]);
    assert_eq!(radius["changed_total"], 0);
    body["depth"] = json!(3);
    for preview in [true, false] {
        body["preview"] = json!(preview);
        let sweep = expect(post(&format!("/v1/twins/{id}/sweep"), &body), 200);
        assert_eq!(sweep["scenario_view"], expected);
        assert_eq!(sweep["twin"], draft["twin"]);
        if preview {
            assert_eq!(sweep["combinations"], 1);
            assert!(sweep.get("completion").is_none());
            assert_eq!(sweep["members"], json!([]));
        } else {
            assert_eq!(sweep["members"].as_array().unwrap().len(), 1);
            assert_eq!(
                sweep["members"][0]["layers"],
                json!([
                    "link-down r1:Ethernet1/1",
                    "link-down r1:Ethernet1/2",
                    "link-down r2:Ethernet1/2"
                ])
            );
            assert_eq!(
                sweep["completion"],
                json!({"requested":1,"completed":1,"incomplete":0,"refused":0})
            );
        }
    }
}

#[test]
fn a_draft_takes_each_edit_kind_answers_queries_and_is_removed() {
    let data = data("memory");
    let s = memory_state(&data);
    let post = |path: &str, body: &Value| call(&s, "POST", path, Some(body), None);
    let get = |path: &str| call(&s, "GET", path, None, None);

    let first = json!({"layer": layer("state", "link-down r1:Ethernet1/1")});
    let r = post("/v1/drafts", &first);
    let location = r.header("location").unwrap().to_string();
    let d = expect(r, 201);
    let id = d["scenario"].as_str().unwrap().to_string();
    assert!(rsim_contract::scenario::is_draft_name(&id), "{id}");
    assert_eq!(location, format!("/v1/drafts/{id}"));
    assert_eq!(
        (&d["origin"], &d["revision"]),
        (&json!("draft"), &json!("r2"))
    );
    assert_eq!(d["base_state"], "current");
    let twin = d["twin"]["id"].as_str().unwrap().to_string();
    assert_eq!(path_devices(&s, &twin, None), ["r1", "r3", "r2"]);

    let mut edits = vec![first["layer"]["edits"].clone()];
    for l in [
        layer("state", "device-down r3"),
        layer("semantic", "ospf-cost r1:Ethernet1/2 100"),
        layer("macro", "drain-device r2"),
        json!({"edits": [{
            "kind": "merge-snippet",
            "device": "r1",
            "section": "config",
            "text": "interface Ethernet1/1\n  description drained\n"
        }]}),
    ] {
        let path = format!("/v1/drafts/{id}/layers");
        expect(post(&path, &l), 201);
        edits.push(l["edits"].clone());
    }
    let d = expect(get(&format!("/v1/drafts/{id}")), 200);
    assert_eq!(d["layers"].as_array().unwrap().len(), 5);
    let list = expect(get("/v1/drafts"), 200);
    assert_eq!(list["scenarios"][0]["scenario"], id);
    assert_eq!(expect(get("/v1/scenarios"), 200)["scenarios"], json!([]));

    let spec = expect(get(&format!("/v1/drafts/{id}/export")), 200);
    assert_eq!(spec["name"], id);
    assert_eq!(spec["layers"].as_array().unwrap().len(), 5);
    for (i, (edit, title)) in edits
        .iter()
        .zip([
            "link-down r1:Ethernet1/1",
            "device-down r3",
            "ospf-cost r1:Ethernet1/2 100",
            "drain-device r2",
            "merge-snippet r1/config dc6172564f6c81962696a7cfc161eb655fc6b9a40caa53704741256bc7922550",
        ])
        .enumerate()
    {
        assert_eq!(spec["layers"][i]["edits"], *edit, "export layer {i}");
        assert_eq!(d["layers"][i]["edits"], json!([title]), "layer {i}");
    }
    let bad = call(
        &s,
        "PATCH",
        &format!("/v1/drafts/{id}"),
        Some(&json!({"rename": "x"})),
        None,
    );
    assert_eq!(expect(bad, 422)["code"], "invalid_query");

    // A first layer that the base refuses leaves no draft.
    let refused = post(
        "/v1/drafts",
        &json!({"layer": layer("state", "device-down r9")}),
    );
    assert_eq!(expect(refused, 409)["code"], "layer_conflict");
    assert_eq!(
        expect(get("/v1/drafts"), 200)["scenarios"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let r = call(&s, "DELETE", &format!("/v1/drafts/{id}"), None, None);
    assert_eq!(r.status, 204);
    assert_eq!(
        expect(get(&format!("/v1/drafts/{id}")), 404)["code"],
        "unknown_scenario"
    );
    let r = get(&format!("/v1/twins/{twin}/tables/devices/rows"));
    assert_eq!(expect(r, 404)["code"], "unknown_twin");
    assert_eq!(expect(get("/v1/drafts/x"), 404)["code"], "unknown_scenario");
}

#[test]
fn a_user_has_at_most_8_drafts_and_a_promotion_makes_a_shared_scenario() {
    let data = data("limit");
    let s = memory_state(&data);
    let post = |path: &str, body: &Value| call(&s, "POST", path, Some(body), None);
    let mut ids = Vec::new();
    for _ in 0..8 {
        let d = expect(post("/v1/drafts", &json!({})), 201);
        ids.push(d["scenario"].as_str().unwrap().to_string());
    }
    let ninth = post("/v1/drafts", &json!({}));
    assert_eq!(expect(ninth, 409)["code"], "draft_limit");

    let path = format!("/v1/drafts/{}/promote", ids[0]);
    let taken = post(&path, &json!({"name": "d-0123456789abcdef"}));
    assert_eq!(expect(taken, 422)["code"], "invalid_query");
    let r = post(&path, &json!({"name": "wan1"}));
    assert_eq!(r.header("location"), Some("/v1/scenarios/wan1"));
    let o = expect(r, 201);
    assert_eq!(o["scenario"], "wan1");
    assert!(o.get("origin").is_none());
    let gone = call(&s, "GET", &format!("/v1/drafts/{}", ids[0]), None, None);
    assert_eq!(gone.status, 404);
    expect(post("/v1/drafts", &json!({})), 201);

    // A draft that copies a shared scenario.
    expect(
        post(
            "/v1/scenarios/wan1/layers",
            &layer("state", "link-down r1:Ethernet1/1"),
        ),
        201,
    );
    let r = call(&s, "DELETE", &format!("/v1/drafts/{}", ids[1]), None, None);
    assert_eq!(r.status, 204);
    let copy = expect(post("/v1/drafts", &json!({"clone_from": "wan1"})), 201);
    assert_eq!(copy["layers"].as_array().unwrap().len(), 1);
    assert_eq!(copy["origin"], "draft");
}

fn with_db(name: &str, data: &Path) -> Option<(State, tokio::runtime::Runtime)> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let db = rt.block_on(rsim_inventory::test_database(name))?;
    let store = rsim_api::whatif_store::PgScenarioStore::new(&db, rt.handle().clone());
    let s = State::new(settings(data))
        .with_inventory(rsim_api::inventory::InventoryHandle::new(
            Arc::new(db),
            rt.handle().clone(),
        ))
        .with_scenarios(Scenarios::with_store(Arc::new(store.clone())))
        .with_drafts(Drafts::Database(store));
    Some((s, rt))
}

fn send_cookie(s: &State, method: &str, path: &str, body: &Value, cookie: &str) -> Response {
    let mut headers = BTreeMap::from([
        ("host".to_string(), HOST.to_string()),
        ("origin".to_string(), ORIGIN.to_string()),
        ("cookie".to_string(), cookie.to_string()),
    ]);
    headers.insert("content-type".into(), "application/json".into());
    handle(
        s,
        &Request {
            method: method.into(),
            path: path.into(),
            query: Vec::new(),
            headers,
            body: body.to_string().into_bytes(),
            peer: Some([127, 0, 0, 1].into()),
        },
    )
}

fn session(r: &Response) -> String {
    assert!(r.status < 300, "{}", String::from_utf8_lossy(&r.body));
    r.header("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

/// An API token of a new user with the scopes `scopes`.
fn user_token(s: &State, admin: &str, name: &str, scopes: &[&str]) -> String {
    let password = test_password();
    let tier = format!("{name}-tier");
    let r = send_cookie(
        s,
        "PUT",
        &format!("/v1/admin/tiers/{tier}"),
        &json!({"scopes": scopes, "default_own_tokens": true}),
        admin,
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let r = send_cookie(
        s,
        "PUT",
        &format!("/v1/admin/users/{name}"),
        &json!({"tier": tier, "password": password, "manage_own_api_keys": true}),
        admin,
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let login = send_cookie(
        s,
        "POST",
        "/v1/auth/login",
        &json!({"name": name, "password": password}),
        "",
    );
    let c = session(&login);
    let token_scopes: Vec<&str> = scopes
        .iter()
        .copied()
        .filter(|s| *s != "rsim.tokens.own")
        .collect();
    let r = send_cookie(
        s,
        "POST",
        "/v1/auth/tokens",
        &json!({"name": "t", "scopes": token_scopes}),
        &c,
    );
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    expect(r, 201)["token"].as_str().unwrap().to_string()
}

#[test]
fn a_draft_is_private_to_its_user_and_a_promotion_needs_the_write_scope() {
    let data = data("pg");
    let Some((s, _rt)) = with_db("api_drafts", &data) else {
        return;
    };
    let setup = send_cookie(
        &s,
        "POST",
        "/v1/auth/setup",
        &json!({"name": "admin", "password": test_password()}),
        "",
    );
    let admin = session(&setup);
    let read = [
        "rsim.whatif.read",
        "rsim.twin.query",
        "rsim.twin.tables",
        "rsim.tokens.own",
    ];
    let a = user_token(&s, &admin, "ann", &read);
    let b = user_token(&s, &admin, "bob", &read);
    let mut write = read.to_vec();
    write.push("rsim.whatif.write");
    let w = user_token(&s, &admin, "wes", &write);

    let first = json!({"layer": layer("state", "link-down r1:Ethernet1/1")});
    let d = expect(call(&s, "POST", "/v1/drafts", Some(&first), Some(&a)), 201);
    let id = d["scenario"].as_str().unwrap().to_string();
    let twin = d["twin"]["id"].as_str().unwrap().to_string();
    assert_eq!(d["origin"], "draft");
    assert_eq!(path_devices(&s, &twin, Some(&a)), ["r1", "r3", "r2"]);
    let path = format!("/v1/drafts/{id}");
    assert_eq!(call(&s, "GET", &path, None, Some(&a)).status, 200);

    // Another user sees no draft and no twin of the draft.
    for (m, p) in [
        ("GET", path.clone()),
        ("DELETE", path.clone()),
        ("GET", format!("{path}/export")),
    ] {
        let r = call(&s, m, &p, None, Some(&b));
        assert_eq!(expect(r, 404)["code"], "unknown_scenario", "{m} {p}");
    }
    let l = layer("state", "device-down r3");
    let r = call(&s, "POST", &format!("{path}/layers"), Some(&l), Some(&b));
    assert_eq!(r.status, 404);
    let r = call(
        &s,
        "GET",
        &format!("/v1/twins/{twin}/tables/devices/rows"),
        None,
        Some(&b),
    );
    assert_eq!(expect(r, 404)["code"], "unknown_twin");
    let list = expect(call(&s, "GET", "/v1/drafts", None, Some(&b)), 200);
    assert_eq!(list["scenarios"], json!([]));
    assert_eq!(
        expect(call(&s, "GET", "/v1/scenarios", None, Some(&a)), 200)["scenarios"],
        json!([])
    );

    // A promotion needs rsim.whatif.write.
    let body = json!({"name": "wan1"});
    let r = call(
        &s,
        "POST",
        &format!("{path}/promote"),
        Some(&body),
        Some(&a),
    );
    assert_eq!(expect(r, 403)["code"], "forbidden");
    let wd = expect(call(&s, "POST", "/v1/drafts", Some(&first), Some(&w)), 201);
    let wid = wd["scenario"].as_str().unwrap();
    let r = call(
        &s,
        "POST",
        &format!("/v1/drafts/{id}/promote"),
        Some(&body),
        Some(&w),
    );
    assert_eq!(r.status, 404);
    let r = call(
        &s,
        "POST",
        &format!("/v1/drafts/{wid}/promote"),
        Some(&body),
        Some(&w),
    );
    let o = expect(r, 201);
    assert_eq!(o["scenario"], "wan1");
    assert_eq!(o["layers"].as_array().unwrap().len(), 1);
    let shared = expect(call(&s, "GET", "/v1/scenarios", None, Some(&a)), 200);
    assert_eq!(shared["scenarios"][0]["scenario"], "wan1");

    // The limit of drafts of one user.
    for _ in 0..7 {
        expect(
            call(&s, "POST", "/v1/drafts", Some(&json!({})), Some(&a)),
            201,
        );
    }
    let r = call(&s, "POST", "/v1/drafts", Some(&json!({})), Some(&a));
    assert_eq!(expect(r, 409)["code"], "draft_limit");
    expect(
        call(&s, "POST", "/v1/drafts", Some(&json!({})), Some(&b)),
        201,
    );
}

/// A paused model build must not pin the scenario connection or a row.
#[test]
fn validation_releases_the_connection_and_cannot_overwrite_a_concurrent_revision() {
    use rsim_api::whatif_store::PgScenarioStore;
    use rsim_cli::scenarios::{File, ScenarioStore};
    use rsim_contract::error::ErrorCode;
    use std::sync::{Barrier, mpsc};
    use std::time::{Duration, Instant};
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let Some(db) = rt.block_on(rsim_inventory::test_database("api_validation")) else {
        return;
    };
    let first = PgScenarioStore::new(&db, rt.handle().clone());
    let other = PgScenarioStore::new(&db, rt.handle().clone());
    let base = rsim_contract::twin::snapshot_name(fixture_store::TIME);
    first
        .update("a", "ann", &mut |_| {
            File::create("a", &base, "ann").map(Some)
        })
        .unwrap();
    let entered = Barrier::new(2);
    let release = Barrier::new(2);
    let (send, recv) = mpsc::channel();
    std::thread::scope(|s| {
        let pending = s.spawn(|| {
            first.publish("a", "changed", "ann", &mut |file| {
                let mut file = file.unwrap().renamed("changed")?;
                file.describe(Some("stale"), None)?;
                entered.wait();
                release.wait();
                Ok(Some(file))
            })
        });
        entered.wait();
        let start = Instant::now();
        let reader = first.clone();
        let read = s.spawn(move || send.send(reader.names()).unwrap());
        let names = recv.recv_timeout(Duration::from_secs(3));
        let read_duration = start.elapsed();
        let concurrent = other.update("a", "bob", &mut |file| {
            let mut file = file.unwrap();
            file.describe(Some("kept"), None)?;
            Ok(Some(file))
        });
        let validation = start.elapsed();
        release.wait();
        read.join().unwrap();
        assert_eq!(names.unwrap().unwrap(), ["a"]);
        concurrent.unwrap();
        assert_eq!(
            pending.join().unwrap().unwrap_err().code,
            ErrorCode::LayerConflict
        );
        eprintln!("independent list {read_duration:?}, paused validation {validation:?}");
    });
    assert_eq!(first.names().unwrap(), ["a"]);
    assert_eq!(
        first.read("a").unwrap().file.description.as_deref(),
        Some("kept")
    );
}

#[test]
fn two_connections_compete_for_one_draft_slot_and_only_the_owner_can_renew() {
    use rsim_api::whatif_store::PgScenarioStore;
    use rsim_cli::scenarios::{File, ScenarioStore};
    use rsim_contract::error::ErrorCode;
    use std::sync::Barrier;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let Some(db) = rt.block_on(rsim_inventory::test_database("api_draft_quota")) else {
        return;
    };
    let hash = rsim_inventory::hash_password(&test_password()).unwrap();
    let (_, session) = rsim_inventory::new_secret("").unwrap();
    let user = rt
        .block_on(db.setup("admin", &hash, &session, "127.0.0.1"))
        .unwrap()
        .user_id;
    let shared = PgScenarioStore::new(&db, rt.handle().clone());
    let first = shared.drafts(user);
    let other = PgScenarioStore::new(&db, rt.handle().clone()).drafts(user);
    let base = rsim_contract::twin::snapshot_name(fixture_store::TIME);
    let create = |store: &PgScenarioStore, n: u8| {
        let name = format!("d-{n:016x}");
        store.update(&name, "admin", &mut |_| {
            File::create(&name, &base, "admin").map(Some)
        })
    };
    for n in 0..7 {
        create(&first, n).unwrap();
    }
    let barrier = Barrier::new(2);
    let run = |store: &PgScenarioStore, n| {
        barrier.wait();
        create(store, n)
    };
    std::thread::scope(|s| {
        let one = s.spawn(|| run(&first, 7));
        let two = s.spawn(|| run(&other, 8));
        let results = [one.join().unwrap(), two.join().unwrap()];
        assert_eq!(results.iter().filter(|x| x.is_ok()).count(), 1);
        assert_eq!(
            results.into_iter().find_map(Result::err).unwrap().code,
            ErrorCode::DraftLimit
        );
    });
    let config = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let client = rt.block_on(async {
        let mut cfg: tokio_postgres::Config = config.parse().unwrap();
        cfg.options(format!(
            "-c search_path=t_api_draft_quota_{}",
            std::process::id()
        ));
        let (client, connection) = cfg.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        client
    });
    rt.block_on(client.batch_execute("UPDATE scenarios SET expires_at=now()+interval '1 hour'"))
        .unwrap();
    let deadline = || {
        rt.block_on(client.query(
            "SELECT name,(extract(epoch from expires_at)*1000000)::bigint FROM scenarios",
            &[],
        ))
        .unwrap()
        .iter()
        .map(|r| (r.get::<_, String>(0), r.get::<_, i64>(1)))
        .collect::<std::collections::BTreeMap<_, _>>()
    };
    let renewed = || {
        rt.block_on(client.query_one(
            "SELECT (extract(epoch from clock_timestamp()+interval '24 hours')*1000000)::bigint",
            &[],
        ))
        .unwrap()
        .get::<_, i64>(0)
    };
    let before = deadline();
    assert_eq!(first.summaries().unwrap().len(), 8);
    assert!(shared.summaries().unwrap().is_empty());
    assert!(shared.drafts(user + 1).summaries().unwrap().is_empty());
    let id = "d-0000000000000000";
    assert!(shared.drafts(user + 1).read(id).is_err());
    assert!(shared.read(id).is_err());
    assert_eq!(deadline(), before);
    let lower = renewed();
    first.read(id).unwrap();
    let upper = renewed();
    let mut after = deadline();
    assert!((lower..=upper).contains(&after[id]));
    assert!(after[id] > before[id]);
    after.insert(id.to_string(), before[id]);
    assert_eq!(after, before);
    rt.block_on(client.batch_execute(
        "UPDATE scenarios SET expires_at=now()-interval '1 second' WHERE name='d-0000000000000000'",
    ))
    .unwrap();
    assert_eq!(first.summaries().unwrap().len(), 7);
    create(&other, 9).unwrap();
    assert_eq!(rt.block_on(db.count_drafts(user)).unwrap(), 8);
    assert_eq!(rt.block_on(db.prune_expired_drafts()).unwrap(), [id]);
    // A dense unrelated tenant population must not affect the head query.
    rt.block_on(client.batch_execute(
        "WITH owners AS (
            INSERT INTO users (name,tier_id,password_hash)
                SELECT 'owner-'||n,tier_id,password_hash FROM users CROSS JOIN generate_series(1,125) n
                WHERE name='admin' RETURNING id)
         INSERT INTO scenarios(name,origin,owner_user_id,expires_at,updated_by,body)
         SELECT 'd-'||lpad(to_hex(id+1000),16,'0'),'draft',id,now()+interval '1 hour','fixture',
            jsonb_set(s.body,'{name}',to_jsonb('d-'||lpad(to_hex(id+1000),16,'0')))
         FROM owners CROSS JOIN (SELECT body FROM scenarios WHERE name='d-0000000000000001') s"
    )).unwrap();
    assert_eq!(first.summaries().unwrap().len(), 8);
    assert_eq!(shared.drafts(user + 1).summaries().unwrap().len(), 1);
    assert!(shared.summaries().unwrap().is_empty());
    assert_eq!(
        rt.block_on(db.list_scenarios(&["draft"])).unwrap().len(),
        133
    );
    let scoped = first.for_user(user, None).unwrap();
    let target = "d-0000000000000001";
    let stale = scoped.update(target, "admin", &mut |file| {
        rt.block_on(client.batch_execute("UPDATE users SET disabled=true WHERE name='admin'"))
            .unwrap();
        Ok(file)
    });
    assert_eq!(stale.unwrap_err().code, ErrorCode::Forbidden);
}
