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
const PASSWORD: &str = "a long test password";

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
    let body = json!({
        "ingress": "r1/Ethernet1/3",
        "source.ip": "203.0.113.10",
        "destination.ip": "203.0.113.74",
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 22,
        "reply": false
    });
    let r = call(
        s,
        "POST",
        &format!("/v1/twins/{twin}/queries"),
        Some(&body),
        token,
    );
    assert_eq!(r.status, 303, "{}", String::from_utf8_lossy(&r.body));
    let location = r.header("location").unwrap().to_string();
    let v = expect(
        call(s, "GET", &format!("{location}?form=full"), None, token),
        200,
    );
    let mut out: Vec<String> = Vec::new();
    for step in v["answer"]["branches"][0]["steps"].as_array().unwrap() {
        let d = step["function"]
            .as_str()
            .unwrap()
            .split('/')
            .next()
            .unwrap();
        if out.last().map(String::as_str) != Some(d) {
            out.push(d.to_string());
        }
    }
    out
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
    }
    let d = expect(get(&format!("/v1/drafts/{id}")), 200);
    assert_eq!(d["layers"].as_array().unwrap().len(), 5);
    let list = expect(get("/v1/drafts"), 200);
    assert_eq!(list["scenarios"][0]["scenario"], id);
    assert_eq!(expect(get("/v1/scenarios"), 200)["scenarios"], json!([]));

    let spec = expect(get(&format!("/v1/drafts/{id}/export")), 200);
    assert_eq!(spec["name"], id);
    assert_eq!(spec["layers"].as_array().unwrap().len(), 5);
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
        &json!({"tier": tier, "password": PASSWORD, "manage_own_api_keys": true}),
        admin,
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let login = send_cookie(
        s,
        "POST",
        "/v1/auth/login",
        &json!({"name": name, "password": PASSWORD}),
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
        &json!({"name": "admin", "password": PASSWORD}),
        "",
    );
    let admin = session(&setup);
    let read = [
        "rsim.whatif.read",
        "rsim.twin.query",
        "rsim.twin.tables",
        "rsim.tokens.own",
    ];
    let reader = user_token(&s, &admin, "reader", &read);
    let mut write = read.to_vec();
    write.extend(["rsim.whatif.write", "rsim.twin.export"]);
    let a = user_token(&s, &admin, "ann", &write);
    let b = user_token(&s, &admin, "bob", &write);
    let w = user_token(&s, &admin, "wes", &write);

    let first = json!({"layer": layer("state", "link-down r1:Ethernet1/1")});
    let denied = call(&s, "POST", "/v1/drafts", Some(&first), Some(&reader));
    assert_eq!(expect(denied, 403)["code"], "forbidden");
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
        Some(&reader),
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
