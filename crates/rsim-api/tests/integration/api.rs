//! The REST API: the stored answers through the query resources, the
//! caching, the security checks, the problem details, the store alias, the
//! OpenAPI document and one real server on a loopback port.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_contract::twin::{snapshot_name, snapshot_second};
use serde_json::{Value, json};

use rsim_test_support::fixture_store;

const PORT: u16 = 8787;

fn state(store: Option<String>) -> State {
    State::new(Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store,
        allow_origins: vec!["http://localhost:3000".into()],
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    })
}

fn req(method: &str, path: &str) -> Request {
    let (path, q) = path.split_once('?').unwrap_or((path, ""));
    Request {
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
        body: Vec::new(),
        peer: None,
    }
}

fn get(s: &State, path: &str) -> Response {
    handle(s, &req("GET", path))
}

fn post(s: &State, path: &str, body: &Value) -> Response {
    let mut r = req("POST", path);
    r.body = body.to_string().into_bytes();
    handle(s, &r)
}

fn json(r: &Response) -> Value {
    serde_json::from_slice(&r.body)
        .unwrap_or_else(|e| panic!("{e}: {:?}", String::from_utf8_lossy(&r.body)))
}

fn golden() -> Vec<(String, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rsim-cli/tests/golden");
    let mut v: Vec<(String, String)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.ends_with(".json")
                && !n.ends_with(".summary.json")
                && !n.ends_with(".steps.json")
                && !n.starts_with("claim-")
                && !n.starts_with("blast-radius-")
                && !n.starts_with("sweep-")
        })
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read_to_string(&p).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

/// The query resource of a stored answer: its location.
fn make_query(s: &State, stored: &Value) -> String {
    let mut body = stored["query"].as_object().unwrap().clone();
    body.retain(|_, v| !v.is_null());
    body.remove("topology");
    if stored["kind"] == "set_answer" {
        body.insert("mode".into(), json!("set"));
    }
    let twin = format!("builtin.{}", stored["topology"].as_str().unwrap());
    let id = rsim_api::qid::of(&Value::Object(body.clone()).to_string());
    let r = post(
        s,
        &format!("/v1/twins/{twin}/queries"),
        &Value::Object(body),
    );
    assert_eq!(r.status, 303, "{}", String::from_utf8_lossy(&r.body));
    let location = r.header("location").unwrap();
    assert_eq!(location, format!("/v1/twins/{twin}/queries/{id}"));
    location.to_owned()
}

#[test]
fn each_stored_query_gives_the_stored_bytes_through_its_resource() {
    let s = state(None);
    let files = golden();
    assert_eq!(
        files
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        [
            "chain.json",
            "ecmp.json",
            "edge-dnat.json",
            "equinix-fabric-no-circuit.json",
            "equinix-fabric-qinq.json",
            "equinix-fabric-service-profile.json",
            "equinix-fabric.json",
            "hairpin.json",
            "leaf-spine-acl.json",
            "leaf-spine-no-route.json",
            "leaf-spine.json",
            "mini-enterprise.json",
            "routing-loop.json",
            "set-mini-enterprise.json"
        ]
    );
    for (name, text) in files {
        let stored: Value = serde_json::from_str(&text).unwrap();
        let location = make_query(&s, &stored);
        let r = get(&s, &format!("{location}?form=full"));
        assert_eq!(r.status, 200, "{name}");
        assert_eq!(r.header("content-type"), Some("application/json"));
        assert_eq!(
            String::from_utf8(r.body).unwrap(),
            text.trim_end_matches('\n'),
            "{name}"
        );
        // The default form is the summary.
        let r = get(&s, &location);
        assert_eq!(r.status, 200, "{name}");
        assert!(
            json(&r)["kind"].as_str().unwrap().ends_with("_brief"),
            "{name}"
        );
    }
}

#[test]
fn a_query_with_an_inner_tag_has_its_own_resource() {
    let s = state(None);
    let text = golden()
        .into_iter()
        .find(|(n, _)| n == "mini-enterprise.json")
        .map(|(_, t)| t)
        .expect("the stored answer of mini-enterprise");
    let mut stored: Value = serde_json::from_str(&text).unwrap();
    stored["query"]["network.vlan.id"] = json!(10);
    let one = make_query(&s, &stored);
    stored["query"]["network.inner.vlan.id"] = json!(20);
    let two = make_query(&s, &stored);
    assert_ne!(one, two);
    let r = get(&s, &format!("{two}?form=full"));
    assert_eq!(r.status, 200);
    let v = json(&r);
    assert_eq!(v["query"]["network.inner.vlan.id"], 20);
    let first = &v["answer"]["branches"][0]["steps"][0]["input"]["members"][0]["original"];
    assert_eq!(first["network.inner.vlan.id"], json!({"known": 20}));
}

#[test]
fn a_step_and_a_claim_have_urls_below_their_query() {
    let s = state(None);
    let stored: Value = serde_json::from_str(
        &golden()
            .into_iter()
            .find(|(n, _)| n == "leaf-spine.json")
            .unwrap()
            .1,
    )
    .unwrap();
    let q = make_query(&s, &stored);
    let step = json(&get(&s, &format!("{q}/branches/0/steps/3")));
    assert_eq!(step["kind"], "step");
    assert_eq!(
        step["trace_step"],
        stored["answer"]["branches"][0]["steps"][3]
    );
    let claim = json(&get(&s, &format!("{q}/claims/no-unknown")));
    assert_eq!(
        (claim["kind"].as_str(), claim["result"].as_str()),
        (Some("claim"), Some("confirmed"))
    );
    let claim = json(&get(&s, "/v1/twins/builtin.leaf-spine/claims/bgp-peers-up"));
    assert_eq!(claim["result"], "unknown");
    let rows = json(&get(
        &s,
        "/v1/twins/builtin.leaf-spine/tables/fib/lpm?address=10.2.0.10&device=leaf1",
    ));
    assert_eq!(rows["rows"][0][2], "10.2.0.0/24");
    // A long query gets a hash identifier, which the server keeps.
    let long = json!({
        "mode": "set",
        "source.ip": (0..120).map(|i| format!("10.1.{i}.0/24")).collect::<Vec<_>>().join(","),
        "destination.ip": "10.2.0.10",
        "network.transport": "tcp"
    });
    let r = post(&s, "/v1/twins/builtin.leaf-spine/queries", &long);
    let loc = r.header("location").unwrap().to_string();
    assert!(loc.rsplit('/').next().unwrap().starts_with('h'), "{loc}");
    assert_eq!(get(&s, &loc).status, 200);
    let restarted = state(None);
    assert_eq!(get(&restarted, &loc).status, 404);
    assert_eq!(get(&restarted, &q).status, 200);
}

#[test]
fn tcp_queries_preserve_connection_defaults_and_explicit_scope_on_replay() {
    let s = state(None);
    let run = |body: &Value| {
        let q = post(&s, "/v1/twins/builtin.edge-dnat/queries", body);
        assert_eq!(q.status, 303);
        let location = q.header("location").unwrap();
        let response = json(&get(&s, &format!("{location}?form=full")));
        response["answer"]["input"]["members"][0]["original"].clone()
    };
    for mode in ["path", "set"] {
        let mut query = json!({
            "mode": mode,
            "source.ip": if mode == "set" { "198.51.100.0/24" } else { "198.51.100.7" },
            "destination.ip": "203.0.113.10",
            "network.transport": "tcp",
            "destination.port": 443
        });
        let h = run(&query);
        assert_eq!(h["tcp_flags"], json!({"known": 2}));
        assert_eq!(h["source.port"], json!({"in": [[49152, 65535]]}));
        query["unstated"] = json!("all");
        let h = run(&query);
        assert_eq!(h["tcp_flags"], json!({"in": [[0, 255]]}));
        assert_eq!(h["source.port"], json!({"in": [[0, 65535]]}));
    }
}

#[test]
fn a_query_and_a_claim_have_a_difference_against_a_held_twin() {
    let s = state(None);
    let stored: Value = serde_json::from_str(
        &golden()
            .into_iter()
            .find(|(n, _)| n == "leaf-spine.json")
            .unwrap()
            .1,
    )
    .unwrap();
    let q = make_query(&s, &stored);
    let d = json(&get(&s, &format!("{q}/diff?against=builtin.leaf-spine")));
    assert_eq!(d["kind"], "query_diff");
    assert_eq!(
        d["diff"]["counts"],
        json!({"added": 0, "removed": 0, "changed": 0})
    );
    let c = json(&get(
        &s,
        "/v1/twins/builtin.leaf-spine/claims/path-mtu/diff?against=builtin.ecmp",
    ));
    assert_eq!(c["kind"], "claim_diff");
    assert_eq!(c["against"]["id"], "builtin.ecmp");
    assert_eq!(c["twin"]["id"], "builtin.leaf-spine");
    assert_eq!(c["counts"], json!({"added":16,"changed":0,"removed":4}));
    let mut expected = Vec::new();
    let mut row = |change: &str, subject: String, line: usize| {
        expected.push(json!({"change":change,"before":null,"row":{
            "subject":subject,"result":"unknown","reason":"not_collected",
            "expected":{"min":null,"mtu":null},"observed":{"mtu":null},
            "detail":"the MTU of an end is not collected",
            "provenance":[format!("topology/links.yaml:{line}-{line}")]
        }}));
    };
    for leaf in 1..=4 {
        for spine in 1..=2 {
            row(
                "added",
                format!("leaf{leaf}/out/eth{spine} to spine{spine}/in/eth{leaf}"),
                50 + spine,
            );
        }
    }
    for (from, port, to) in [(1, 1, 2), (1, 2, 3), (2, 1, 4), (3, 1, 4)] {
        row(
            "removed",
            format!("r{from}/out/eth{port} to r{to}/in/eth0"),
            29 + port,
        );
    }
    for spine in 1..=2 {
        for leaf in 1..=4 {
            row(
                "added",
                format!("spine{spine}/out/eth{leaf} to leaf{leaf}/in/eth{spine}"),
                30 + leaf,
            );
        }
    }
    assert_eq!(c["rows"], json!(expected));
    let reverse = json(&get(
        &s,
        "/v1/twins/builtin.ecmp/claims/path-mtu/diff?against=builtin.leaf-spine",
    ));
    for entry in &mut expected {
        entry["change"] = if entry["change"] == "added" {
            json!("removed")
        } else {
            json!("added")
        };
    }
    assert_eq!(
        reverse["counts"],
        json!({"added":4,"changed":0,"removed":16})
    );
    assert_eq!(reverse["rows"], json!(expected));
    let r = get(&s, "/v1/twins/builtin.leaf-spine/claims/path-mtu/diff");
    assert_eq!(r.status, 422);
}

#[test]
fn an_equal_etag_gives_304() {
    let s = state(None);
    let r = get(&s, "/v1/twins/builtin.ecmp/tables/devices/rows");
    assert_eq!(r.status, 200);
    let tag = r.header("etag").unwrap().to_string();
    assert!(tag.starts_with("\"builtin.ecmp."), "{tag}");
    let mut again = req("GET", "/v1/twins/builtin.ecmp/tables/devices/rows");
    again.headers.insert("if-none-match".into(), tag);
    let r = handle(&s, &again);
    assert_eq!(r.status, 304);
    assert!(r.body.is_empty());
}

#[test]
fn a_query_answer_has_its_server_timing_and_the_same_body() {
    use rsim_api::server::add_server_timing;
    use std::time::Duration;
    let s = state(None);
    let stored: Value = serde_json::from_str(
        &std::fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../rsim-cli/tests/golden/mini-enterprise.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let location = make_query(&s, &stored);
    let plain = get(&s, &location);
    let mut timed = get(&s, &location);
    add_server_timing(
        &req("GET", &location),
        &mut timed,
        Duration::from_micros(4500),
    );
    assert_eq!(timed.status, 200);
    assert_eq!(timed.header("server-timing"), Some("engine;dur=4.5"));
    assert_eq!(timed.body, plain.body);
    assert_eq!(plain.header("server-timing"), None);
    // A 304 comes from the cache of the client and has no engine time.
    let mut again = req("GET", &location);
    again
        .headers
        .insert("if-none-match".into(), plain.header("etag").unwrap().into());
    let mut hit = handle(&s, &again);
    add_server_timing(&again, &mut hit, Duration::from_micros(10));
    assert_eq!(hit.status, 304);
    assert_eq!(hit.header("server-timing"), Some("cache;desc=hit"));
    // Another resource has no server timing.
    let path = "/v1/twins/builtin.ecmp/tables/devices/rows";
    let mut rows = get(&s, path);
    add_server_timing(&req("GET", path), &mut rows, Duration::from_millis(1));
    assert_eq!(rows.header("server-timing"), None);
    // An allowed origin can read the header.
    let mut r = req("GET", &location);
    r.headers
        .insert("origin".into(), "http://localhost:3000".into());
    assert_eq!(
        handle(&s, &r).header("access-control-expose-headers"),
        Some("Server-Timing")
    );
}

#[test]
fn the_security_checks_refuse_a_foreign_origin_a_foreign_host_and_a_large_body() {
    let s = state(None);
    let mut r = req("GET", "/v1");
    r.headers
        .insert("origin".into(), "http://evil.example".into());
    let res = handle(&s, &r);
    assert_eq!(
        (res.status, json(&res)["code"].as_str()),
        (403, Some("forbidden_origin"))
    );
    r.headers
        .insert("origin".into(), "http://localhost:3000".into());
    let res = handle(&s, &r);
    assert_eq!(res.status, 200);
    assert_eq!(
        res.header("access-control-allow-origin"),
        Some("http://localhost:3000")
    );
    let mut r = req("GET", "/v1");
    r.headers
        .insert("host".into(), "rebind.example:8787".into());
    let res = handle(&s, &r);
    assert_eq!(
        (res.status, json(&res)["code"].as_str()),
        (403, Some("forbidden_host"))
    );
    let mut r = req("POST", "/v1/twins/builtin.ecmp/queries");
    r.body = vec![b' '; 64 * 1024 + 1];
    assert_eq!(handle(&s, &r).status, 413);
}

#[test]
fn errors_are_problem_objects() {
    let s = state(None);
    for (method, path, status, code) in [
        ("GET", "/v1/nothing", 404, "not_found"),
        ("GET", "/v1/twins/builtin.nothing", 404, "unknown_twin"),
        ("GET", "/v1/twins/snap-3", 404, "unknown_twin"),
        (
            "GET",
            "/v1/twins/snapshot-2026-11-22-140512",
            404,
            "unknown_twin",
        ),
        (
            "GET",
            "/v1/twins/snapshot-2026-02-30-000000",
            404,
            "unknown_twin",
        ),
        ("GET", "/v1/twins/store", 404, "unknown_twin"),
        (
            "GET",
            "/v1/twins/builtin.ecmp/tables/colours/rows",
            404,
            "unknown_table",
        ),
        (
            "GET",
            "/v1/twins/builtin.ecmp/tables/fib/rows?colour=red",
            422,
            "invalid_filter",
        ),
        (
            "GET",
            "/v1/twins/builtin.ecmp/queries/qnotbase64*",
            404,
            "no_such_query",
        ),
        ("POST", "/v1/tables", 405, "method_not_allowed"),
    ] {
        let r = handle(&s, &req(method, path));
        assert_eq!(r.status, status, "{path}");
        assert_eq!(
            r.header("content-type"),
            Some("application/problem+json"),
            "{path}"
        );
        let p = json(&r);
        assert_eq!(p["code"], code, "{path}");
        assert_eq!(p["type"], format!("urn:rsim:error:{code}"), "{path}");
        assert_eq!(p["status"], status, "{path}");
    }
    let r = post(
        &s,
        "/v1/twins/builtin.ecmp/queries",
        &json!({"source.ip": "x"}),
    );
    assert_eq!(
        (r.status, json(&r)["code"].as_str()),
        (422, Some("invalid_query"))
    );
    let mut r = req("POST", "/v1/twins/builtin.ecmp/queries");
    r.body = b"not json".to_vec();
    assert_eq!(handle(&s, &r).status, 400);
}

#[test]
fn the_store_alias_redirects_to_its_snapshot() {
    let (_root, dir) = fixture_store::temporary();
    let s = state(Some(dir.display().to_string()));
    let r = get(&s, "/v1/twins/store/tables/devices/rows");
    assert_eq!(r.status, 307);
    let location = r.header("location").unwrap().to_string();
    let name = location.split('/').nth(3).unwrap();
    assert!(snapshot_second(name).is_some(), "{location}");
    assert_eq!(fixture_store::TIME, 1_795_356_312_000);
    assert_eq!(
        location,
        "/v1/twins/snapshot-2026-11-22-140512/tables/devices/rows"
    );
    assert!(location.ends_with("/tables/devices/rows"), "{location}");
    let rows = json(&get(&s, &location));
    assert_eq!(rows["twin"]["id"], name);
    assert_eq!(rows["twin"]["snapshot"], "2026-11-22T14:05:12Z");
    assert_eq!(rows["topology"], "store");
    let cov = json(&get(&s, &location.replace("devices", "coverage")));
    assert!(cov["total"].as_u64().unwrap() > 0);
    the_store_alias_keeps_the_query_of_the_request(&dir, &location);
    // The cycle number is not a name, and a later second is not built.
    for gone in ["/v1/twins/snap-0", "/v1/twins/snapshot-2999-01-01-000000"] {
        assert_eq!(get(&s, &format!("{gone}/tables/devices/rows")).status, 404);
    }
}

/// The name of the snapshot one second after the snapshot `name`.
fn next_second(name: &str) -> String {
    snapshot_name((snapshot_second(name).unwrap() + 1) * 1000)
}

fn open_store(dir: &std::path::Path) -> rsim_store::Store {
    rsim_store::Store::open(dir.join("store"), fixture_store::keys(dir)).unwrap()
}

/// Writes a snapshot of the second after the newest snapshot of the store
/// in `dir` with the device `device` removed, and gives its name.
fn remove_device(dir: &std::path::Path, device: &str) -> String {
    let store = open_store(dir);
    let newest = store.head_manifest().unwrap().unwrap().time;
    let mut c = store.begin(newest / 1000 * 1000 + 1000).unwrap();
    c.remove(device);
    let time = c
        .prepare()
        .unwrap()
        .expect("the cycle removes the device")
        .publish()
        .unwrap()
        .manifest
        .time;
    snapshot_name(time)
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_store_entry_counts_the_changed_and_the_removed_devices_of_the_held_snapshot() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-change-counts");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_triangle(&dir);
    let s = state(Some(dir.display().to_string()));
    // The held twin after a build of the newest snapshot, and its counts.
    let held = |s: &State| -> (Value, Value, Value) {
        assert_eq!(get(s, "/v1/twins/store/tables/devices/rows").status, 307);
        s.wait_store();
        let list = json(&get(s, "/v1/twins"));
        let entry = list["twins"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["id"] == "store")
            .unwrap()
            .clone();
        (
            entry["held"].clone(),
            entry["changed_devices"].clone(),
            entry["removed_devices"].clone(),
        )
    };
    let cycle = || open_store(&dir).head_manifest().unwrap().unwrap();

    // The first snapshot has no parent: all 3 devices are new.
    assert_eq!(cycle().cycle, 0);
    let (_, changed, removed) = held(&s);
    assert_eq!((changed, removed), (json!(3), json!(0)));

    let time = fixture_store::write_triangle_config(&dir, "r1", "interface loopback8\n");
    let (name, changed, removed) = held(&s);
    assert_eq!(name, snapshot_name(time).as_str());
    assert_eq!((changed, removed), (json!(1), json!(0)));

    let name = remove_device(&dir, "r3");
    let (now, changed, removed) = held(&s);
    assert_eq!(now, name.as_str());
    assert_eq!((changed, removed), (json!(0), json!(1)));

    // The cycles up to the checkpoint change r2.
    while cycle().cycle + 1 < rsim_store::CHECKPOINT_INTERVAL {
        let n = cycle().cycle + 1;
        fixture_store::write_triangle_config(&dir, "r2", &format!("interface loopback{n}\n"));
    }
    assert_eq!(cycle().cycle, rsim_store::CHECKPOINT_INTERVAL - 1);

    // The checkpoint lists r1 and r2, and only r1 differs from its parent.
    let time = fixture_store::write_triangle_config(&dir, "r1", "interface loopback9\n");
    let m = cycle();
    assert!(m.checkpoint);
    assert_eq!(m.devices.len(), 2);
    let (name, changed, removed) = held(&s);
    assert_eq!(name, snapshot_name(time).as_str());
    assert_eq!((changed, removed), (json!(1), json!(0)));
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_newer_snapshot_of_the_store_builds_in_the_background_and_keeps_the_previous_twin() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-reload");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write(&dir);
    let s = state(Some(dir.display().to_string()));
    let devices = |s: &State| -> (String, Vec<String>) {
        let r = get(s, "/v1/twins/store/tables/devices/rows");
        assert_eq!(r.status, 307);
        let location = r.header("location").unwrap().to_string();
        let rows = json(&get(s, &location));
        let names = rows["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        (rows["twin"]["id"].as_str().unwrap().to_string(), names)
    };
    let (first, before) = devices(&s);
    assert!(before.iter().any(|d| d != "r1"), "{before:?}");
    let store_entry = |s: &State| -> Value {
        let list = json(&get(s, "/v1/twins"));
        list["twins"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["id"] == "store")
            .unwrap()
            .clone()
    };
    let entry = store_entry(&s);
    assert_eq!(entry["held"], first.as_str());
    assert_eq!(entry["previous"], Value::Null);
    assert_eq!(entry["reload_error"], Value::Null);
    let builtin = json(&get(&s, "/v1/twins/builtin.ecmp"));

    // No new snapshot: the same twin.
    let tools = rsim_mcp::tools::Tools::with_store(dir.display().to_string()).reload_store();
    let a = tools.twin("store").unwrap();
    assert!(std::sync::Arc::ptr_eq(&a, &tools.twin("store").unwrap()));

    // A new snapshot: the current twin answers at once while the new twin
    // builds in the background.
    let second = remove_device(&dir, "site1");
    assert_eq!(second, next_second(&first));
    let held = format!("/v1/twins/{first}/tables/devices/rows");
    assert_eq!(get(&s, &held).status, 200);
    s.wait_store();
    let entry = store_entry(&s);
    assert_eq!(entry["held"], second.as_str());
    assert_eq!(entry["previous"], first.as_str());
    assert_eq!(entry["newest"], second.as_str());
    assert_eq!(entry["loading"], Value::Null);
    // A new query on the alias gets its resource on the new snapshot at once.
    let mut post = req("POST", "/v1/twins/store/queries");
    post.body = br#"{"source.ip": "192.0.2.10", "destination.ip": "192.0.2.70", "network.transport": "udp", "destination.port": 53}"#.to_vec();
    let r = handle(&s, &post);
    assert_eq!(r.status, 303, "{}", String::from_utf8_lossy(&r.body));
    let location = r.header("location").unwrap();
    assert!(
        location.starts_with(&format!("/v1/twins/{second}/queries/")),
        "{location}"
    );
    let (now, after) = devices(&s);
    assert_eq!(now, second);
    assert_eq!(after, vec!["r1".to_string()]);
    // The previous snapshot still answers.
    assert_eq!(get(&s, &held).status, 200);
    // The differences between the 2 held twins.
    let d = json(&get(
        &s,
        &format!("/v1/twins/{second}/tables/devices/diff?against={first}"),
    ));
    // The console site1 gives the devices ap1, gw1 and sw1.
    let removed: Vec<&Value> = d["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["change"] == "removed")
        .map(|r| &r["row"][0])
        .collect();
    assert_eq!(removed, ["ap1", "gw1", "sw1"], "{d}");
    assert_eq!(d["counts"], json!({"added": 0, "removed": 3, "changed": 0}));
    let r = get(&s, &format!("{location}/diff?against={first}"));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(json(&r)["kind"], "query_diff");
    let c = json(&get(
        &s,
        &format!("/v1/twins/{second}/claims/path-mtu/diff?against={first}"),
    ));
    assert_eq!(c["kind"], "claim_diff");
    // The ETag of a difference against the alias holds the twin of the alias.
    let alias = format!("/v1/twins/{second}/tables/devices/diff?against=store");
    let tag = get(&s, &alias).header("etag").unwrap().to_string();
    assert!(tag.starts_with(&format!("\"{second}.{second}.")), "{tag}");
    let later = format!("/v1/twins/{}/tables/devices/rows", next_second(&second));
    assert_eq!(get(&s, &later).status, 404);
    assert_eq!(json(&get(&s, "/v1/twins/builtin.ecmp")), builtin);
    // Other tools give their current twin until their build ends.
    assert_eq!(tools.twin("store").unwrap().identity.id, first);
    tools.wait_store();
    let b = tools.twin("store").unwrap();
    assert_eq!(b.identity.id, second);
    assert!(std::sync::Arc::ptr_eq(&b, &tools.twin("store").unwrap()));

    // The MCP tools of the server name the new snapshot too.
    let call = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "_meta": meta(),
        "name": "list_devices",
        "arguments": {"topology": "store"}
    }});
    let r = mcp(
        &s,
        &call,
        &[
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", "tools/call"),
            ("mcp-name", "list_devices"),
        ],
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(
        json(&r)["result"]["structuredContent"]["twin"]["id"],
        second
    );

    // Save a published pointer to test a missing manifest after the cache moves on.
    let head_path = dir.join("store/HEAD");
    let saved_head = std::fs::read(&head_path).unwrap();
    let saved_cycle = open_store(&dir).head().unwrap().unwrap();

    // A third snapshot: the first one is replaced.
    let third = remove_device(&dir, "r1");
    assert_eq!(get(&s, "/v1/twins/store").status, 307);
    s.wait_store();
    let entry = store_entry(&s);
    assert_eq!(entry["held"], third.as_str(), "{entry}");
    assert_eq!(entry["previous"], second.as_str());
    let mut again = req("GET", &alias);
    again.headers.insert("if-none-match".into(), tag);
    let updated = handle(&s, &again);
    assert_eq!(updated.status, 200);
    let changed = updated.header("etag").unwrap();
    assert!(changed.starts_with(&format!("\"{second}.{third}.")));
    assert_eq!(json(&updated)["against"]["id"], third);
    again.headers.insert("if-none-match".into(), changed.into());
    assert_eq!(handle(&s, &again).status, 304);
    let gone = get(&s, &held);
    assert_eq!(gone.status, 410);
    assert_eq!(json(&gone)["code"], "snapshot_replaced");
    let (previous, second) = (second, third);

    // A newest snapshot that does not build leaves the current twin, and
    // the twin list names it.
    let broken = snapshot_name(fixture_store::write_broken_snapshot(&dir));
    let r = get(&s, "/v1/twins/store");
    assert_eq!(r.status, 307);
    s.wait_store();
    let r = get(&s, "/v1/twins/store");
    assert_eq!(r.status, 307);
    assert!(
        r.header("location").unwrap().ends_with(&second),
        "{:?}",
        r.header("location")
    );
    let entry = store_entry(&s);
    assert_eq!(entry["newest"], broken.as_str());
    assert_eq!(entry["loading"], Value::Null);
    assert_eq!(entry["reload_error"]["snapshot"], broken.as_str());
    assert!(!entry["reload_error"]["detail"].as_str().unwrap().is_empty());
    assert_eq!(
        get(&s, &format!("/v1/twins/{second}/tables/devices/rows")).status,
        200
    );
    // The start of the build released the previous twin.
    assert_eq!(entry["previous"], Value::Null);
    assert_eq!(get(&s, &format!("/v1/twins/{previous}")).status, 410);

    // A HEAD with no snapshot manifest is a HEAD that cannot be read.
    std::fs::remove_file(dir.join(format!("store/snapshots/{saved_cycle:020}"))).unwrap();
    std::fs::write(head_path, saved_head).unwrap();
    assert_eq!(get(&s, "/v1/twins/store").status, 307);
    let entry = store_entry(&s);
    assert_eq!(entry["held"], second.as_str());
    assert_eq!(entry["newest"], Value::Null);
    assert_eq!(entry["reload_error"]["snapshot"], Value::Null);
}

/// Replace the router's config and routes, keeping its interface evidence.
fn change_router(dir: &std::path::Path) -> String {
    use rsim_store::{Cell, DeviceUpdate};
    let store = open_store(dir);
    let mut before = store.latest().unwrap().unwrap();
    let time = before.manifest.time + 1000;
    let mut router = before.devices.remove("r1").unwrap();
    let mut change = |name: &str, data: &[u8]| {
        let entry = router.sections.iter_mut().find(|e| e.name == name).unwrap();
        let hash = store.put_blob(data).unwrap();
        entry.change_hash = Some(hash);
        entry.blob = Some(hash);
        entry.collected_at = Some(time);
        hash
    };
    let config = store.read_blob(&before_config(&store)).unwrap();
    let text = String::from_utf8(config)
        .unwrap()
        .replace("8123,8443-8445", "8080");
    change("config", text.as_bytes());
    let routes = change("routes_ipv4", b"new routes");
    let row = vec![
        Cell::Str("default".into()),
        Cell::Str("192.0.2.0/26".into()),
        Cell::Str("connected".into()),
        Cell::Bool(true),
        Cell::Null,
        Cell::Null,
        Cell::Null,
        Cell::Str("eth0.10".into()),
        Cell::Str("forward".into()),
        Cell::Null,
    ];
    let mut cycle = store.begin(time).unwrap();
    cycle
        .add(DeviceUpdate {
            device: router.device,
            vendor: router.vendor,
            collected_at: time,
            sections: router.sections,
            tables: BTreeMap::from([("routes".into(), vec![(routes, vec![row])])]),
            management_address: router.management_address,
            ssh_host_key: router.ssh_host_key,
            other_names: router.other_names,
            ha: router.ha,
        })
        .unwrap();
    cycle.prepare().unwrap().unwrap().publish().unwrap();
    snapshot_name(time)
}

fn before_config(store: &rsim_store::Store) -> rsim_store::Hash {
    store.latest().unwrap().unwrap().devices["r1"]
        .section("config")
        .unwrap()
        .blob
        .unwrap()
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_held_run_keeps_its_cold_routes_config_and_masked_sources_through_prune() {
    for failed in [false, true] {
        let dir =
            PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("rsim-api-held-{failed}"));
        let _ = std::fs::remove_dir_all(&dir);
        fixture_store::write(&dir);
        let load = || {
            let s = state(Some(dir.display().to_string()));
            assert_eq!(get(&s, "/v1/twins/store").status, 307);
            s
        };
        let first = snapshot_name(fixture_store::TIME);
        let hash = before_config(&open_store(&dir));
        let sources = format!(
            "sources?file=r1/config@{}&lines=1-200",
            &hash.to_string()[..12]
        );
        let read = |s: &State, id: &str, tail: &str| {
            let r = get(s, &format!("/v1/twins/{id}/{tail}"));
            assert_eq!(
                r.status,
                200,
                "{id} {tail} {}",
                String::from_utf8_lossy(&r.body)
            );
            json(&r)
        };
        let routes = "tables/routes/rows";
        let config = "config?device=r1";
        let evidence =
            |s: &State| [sources.as_str(), routes, config].map(|tail| read(s, &first, tail));
        let expected = evidence(&load());
        assert!(expected[0].to_string().contains("8123"));
        assert!(!expected[0].to_string().contains("FAKEVYOSPASSWORD"));
        assert_eq!(expected[1]["total"], 4);
        assert!(expected[2].to_string().contains("8123"));

        let s = load();
        let second = change_router(&dir);
        let store = open_store(&dir);
        let changed = before_config(&store);
        assert_ne!(hash, changed);
        store.prune(u64::MAX).unwrap();
        if failed {
            // Only the new run needs this blob.
            std::fs::remove_file(dir.join("store/blobs").join(changed.to_string())).unwrap();
        }
        assert_eq!(get(&s, "/v1/twins/store").status, 307);
        s.wait_store();
        assert_eq!(evidence(&s), expected);
        if failed {
            let list = json(&get(&s, "/v1/twins"));
            let entry = list["twins"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["id"] == "store")
                .unwrap();
            assert_eq!(entry["held"], first);
            assert_eq!(entry["reload_error"]["snapshot"], second);
            continue;
        }
        assert_eq!(read(&s, &second, routes)["total"], 1);
        assert!(read(&s, &second, config).to_string().contains("8080"));
        drop(store);
        remove_device(&dir, "site1");
        assert_eq!(get(&s, "/v1/twins/store").status, 307);
        s.wait_store();
        let gone = get(&s, &format!("/v1/twins/{first}/{routes}"));
        assert_eq!(gone.status, 410);
        assert_eq!(json(&gone)["code"], "snapshot_replaced");
        let store = open_store(&dir);
        store.prune(u64::MAX).unwrap();
        assert!(store.read_blob(&hash).is_err());
        assert!(store.read_blob(&changed).is_ok());
    }
}

#[test]
fn the_coverage_report_gives_the_lines_of_each_state_in_pages() {
    crate::cases::check!(
        coverage_pages,
        super::ui::the_coverage_view_reads_the_report_of_a_twin_and_the_catalog
    );
}

fn coverage_pages() {
    let (_root, dir) = fixture_store::temporary();
    let s = state(Some(dir.display().to_string()));
    let r = get(&s, "/v1/twins/store/coverage");
    assert_eq!(r.status, 307);
    let location = r.header("location").unwrap().to_string();
    let all = json(&get(&s, &location));
    assert_eq!(all["kind"], "coverage_report");
    assert_eq!(
        all["columns"],
        json!([
            "device",
            "handled",
            "irrelevant",
            "unhandled",
            "unhandled_paths",
            "unhandled_stanzas"
        ])
    );
    let rows = all["rows"].as_array().unwrap().clone();
    assert_eq!(
        rows,
        [
            json!(["r1", 462, 38, 3, 1, 1]),
            json!(["site1", 24, 4, 1, 1, 1])
        ]
    );
    assert!(!rows.is_empty());
    assert_eq!(all["total"].as_u64().unwrap() as usize, rows.len());
    assert_eq!(all["next_cursor"], Value::Null);
    // The unhandled paths and stanzas of a row agree with the table coverage.
    let table = json(&get(
        &s,
        &location.replace("coverage", "tables/coverage/rows"),
    ));
    for row in &rows {
        let d = &row[0];
        let mine: Vec<&Value> = table["rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| &r[0] == d)
            .collect();
        assert_eq!(row[4].as_u64().unwrap() as usize, mine.len(), "{d}");
        let stanzas: u64 = mine.iter().map(|r| r[2].as_u64().unwrap()).sum();
        assert_eq!(row[5].as_u64().unwrap(), stanzas, "{d}");
        assert!(row[1].as_u64().unwrap() > 0, "{d}");
    }
    assert_eq!(
        rows.iter()
            .map(|r| r[0].as_str().unwrap())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["r1", "site1"])
    );
    assert_eq!(rows.len(), 2);
    // The joined pages are the rows with no pages.
    let mut joined = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut q = format!("{location}?limit=1");
        if let Some(c) = &cursor {
            q.push_str(&format!("&cursor={c}"));
        }
        let page = json(&get(&s, &q));
        assert_eq!(page["rows"].as_array().unwrap().len(), 1);
        assert!(joined.len() < rows.len());
        joined.extend(page["rows"].as_array().unwrap().iter().cloned());
        match page["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_string()),
            None => break,
        }
    }
    assert_eq!(joined, rows);
    assert_eq!(get(&s, &format!("{location}?cursor=x")).status, 422);
    assert_eq!(get(&s, &format!("{location}?limit=0")).status, 422);
    // A built-in topology has no report.
    let b = json(&get(&s, "/v1/twins/builtin.leaf-spine/coverage"));
    assert_eq!(
        (b["total"].as_u64(), b["rows"].as_array().map(Vec::len)),
        (Some(0), Some(0))
    );
}

#[test]
fn the_search_route_gives_the_answer_of_the_cli() {
    let s = state(None);
    let r = get(&s, "/v1/twins/builtin.leaf-spine/search?q=leaf1");
    assert_eq!(r.status, 200);
    let t = rsim_cli::commands::load("leaf-spine").unwrap();
    let want = rsim_cli::tables::search("leaf-spine", &t, "leaf1").unwrap();
    assert_eq!(
        json(&r)["groups"],
        serde_json::to_value(&want).unwrap()["groups"]
    );
    assert_eq!(json(&r)["kind"], "search");
    assert_eq!(get(&s, "/v1/twins/builtin.leaf-spine/search").status, 422);
    assert_eq!(
        get(&s, "/v1/twins/builtin.leaf-spine/search?q=ip:leaf1").status,
        422
    );
    assert_eq!(
        get(
            &s,
            "/v1/twins/builtin.leaf-spine/search?q=leaf1&down=leaf1:eth1"
        )
        .status,
        422
    );
}

/// Each `$ref` in `v` names a schema of `components`.
fn refs(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            if let Some(Value::String(r)) = m.get("$ref") {
                out.insert(r.clone());
            }
            m.values().for_each(|c| refs(c, out));
        }
        Value::Array(a) => a.iter().for_each(|c| refs(c, out)),
        _ => {}
    }
}

#[test]
fn create_query_schema_matches_the_handler() {
    let doc = rsim_api::openapi::document();
    let op = &doc["paths"]["/v1/twins/{twin}/queries"]["post"];
    let mut root = op["requestBody"]["content"]["application/json"]["schema"].clone();
    root["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    root["components"] = doc["components"].clone();
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler.add_resource("urn:rsim:query", root).unwrap();
    let index = compiler.compile("urn:rsim:query", &mut schemas).unwrap();

    let s = state(None);
    let check = |body: &Value, kind: Option<&str>| {
        let valid = schemas.validate(body, index);
        let response = post(&s, "/v1/twins/builtin.leaf-spine/queries", body);
        if let Some(kind) = kind {
            valid.unwrap_or_else(|e| panic!("{body}: {e}"));
            assert_eq!(response.status, 303, "{body}");
            let location = response.header("location").unwrap();
            let answer = json(&get(&s, &format!("{location}?form=full")));
            assert_eq!(answer["kind"], kind, "{body}");
            assert_eq!(answer["twin"]["id"], "builtin.leaf-spine");
        } else {
            assert!(valid.is_err(), "{body}");
            assert_eq!(response.status, 422, "{body}");
            assert_eq!(json(&response)["code"], "invalid_query");
        }
    };
    let mut body = json!({
        "source.ip": "10.1.0.10", "destination.ip": "10.2.0.10",
        "network.transport": "tcp", "destination.port": 22
    });
    check(&body, Some("path_answer"));
    for mode in [json!("path"), Value::Null] {
        body["mode"] = mode;
        check(&body, Some("path_answer"));
    }
    for mode in [json!("Set"), json!(true)] {
        body["mode"] = mode;
        check(&body, None);
    }
    body["mode"] = json!("set");
    body["destination.ip"] = json!("10.2.0.10,10.3.0.10");
    check(&body, Some("set_answer"));
    body["topology"] = json!("triangle");
    body["form"] = json!(false);
    check(&body, Some("set_answer"));
    body["extra"] = json!(true);
    check(&body, None);
    check(&json!({"destination.port": "80,443"}), None);
}

#[test]
fn the_openapi_document_is_current_and_consistent() {
    let doc = rsim_api::openapi::document();
    crate::cases::run(&[
        ("document", &|| check_document(&doc)),
        ("the_contract_has_no_ui_path", &|| {
            let paths = doc["paths"].as_object().unwrap();
            assert!(paths.contains_key("/v1/twins"));
            for path in paths.keys() {
                assert!(
                    path == "/v1" || path.starts_with("/v1/") || path == "/mcp",
                    "{path}"
                );
            }
        }),
        (
            "layered_tools_and_http_routes_match_the_published_operations",
            &|| layered_tools_and_http_routes_match_the_published_operations(&doc),
        ),
    ]);
}

fn check_document(doc: &Value) {
    let committed =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("openapi.json"))
            .unwrap();
    let text = serde_json::to_string_pretty(doc).unwrap() + "\n";
    assert_eq!(
        text, committed,
        "the OpenAPI document changed; make crates/rsim-api/openapi.json again with the test output"
    );
    assert_eq!(doc["openapi"], "3.1.0");
    // Each reference resolves.
    let mut all = BTreeSet::new();
    refs(doc, &mut all);
    let schemas = doc["components"]["schemas"].as_object().unwrap();
    for r in &all {
        let name = r
            .strip_prefix("#/components/schemas/")
            .unwrap_or_else(|| panic!("{r}"));
        assert!(schemas.contains_key(name), "{r} does not resolve");
    }
    // Each operation identifier is unique.
    let mut ids = BTreeSet::new();
    for (_, item) in doc["paths"].as_object().unwrap() {
        for (_, op) in item.as_object().unwrap() {
            assert!(ids.insert(op["operationId"].as_str().unwrap().to_string()));
        }
    }
    // Each schema compiles as JSON Schema 2020-12, with the components as
    // its context.
    let mut root = json!({"$schema": "https://json-schema.org/draft/2020-12/schema", "components": doc["components"].clone()});
    root["$id"] = json!("urn:rsim:openapi");
    for name in schemas.keys() {
        let mut schemas_c = boon::Schemas::new();
        let mut compiler = boon::Compiler::new();
        compiler
            .add_resource("urn:rsim:openapi", root.clone())
            .unwrap();
        compiler
            .compile(
                &format!("urn:rsim:openapi#/components/schemas/{name}"),
                &mut schemas_c,
            )
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    // Each operation of the registry with an HTTP path is in the document.
    for op in rsim_contract::registry::OPERATIONS {
        let Some((method, path)) = op.http else {
            continue;
        };
        let method = format!("{method:?}").to_lowercase();
        let (template, expected_id) = match op.id {
            "listDevices" => {
                assert_eq!(path, "/v1/twins/{twin}/tables/devices/rows");
                ("/v1/twins/{twin}/tables/{table}/rows", "queryTable")
            }
            "runPathQuery" | "runSetQuery" => (path, "createQuery"),
            "rebaseScenario" => (path, "patchScenario"),
            _ => (path, op.id),
        };
        let matches: Vec<_> = doc["paths"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(candidate, _)| {
                let parameter = |s: &str| s.starts_with('{') && s.ends_with('}');
                candidate.split('/').count() == template.split('/').count()
                    && candidate
                        .split('/')
                        .zip(template.split('/'))
                        .all(|(x, y)| x == y || (parameter(x) && parameter(y)))
            })
            .collect();
        assert_eq!(matches.len(), 1, "{} {path}", op.id);
        assert_eq!(
            matches[0].1[&method]["operationId"], expected_id,
            "{method} {path}"
        );
    }
}

#[test]
fn a_listen_address_that_is_not_loopback_is_refused() {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_rsim-api"))
        .args(["--listen", "0.0.0.0:0"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not a loopback address"));
}

#[test]
#[allow(clippy::disallowed_types)]
fn a_real_server_answers_on_a_loopback_port() {
    use std::io::{Read, Write};
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let s = std::sync::Arc::new(State::new(Settings {
        listen: addr,
        store: None,
        allow_origins: Vec::new(),
        max_body: 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    }));
    rt.spawn(rsim_api::server::serve(listener, s));
    let ask = |text: String| -> String {
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        c.write_all(text.as_bytes()).unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        out
    };
    let r = ask(format!(
        "GET /v1/twins/builtin.ecmp/tables/devices/rows?columns=device HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    ));
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.contains("\"columns\":[\"device\"]"), "{r}");
    let body = "x".repeat(2048);
    let r = ask(format!(
        "POST /v1/twins/builtin.ecmp/queries HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    assert!(r.starts_with("HTTP/1.1 413"), "{r}");
    // A raw character of more than one byte after a percent sign.
    let r = ask(format!(
        "GET /v1/twins/builtin.ecmp/tables/devices/rows?columns=%1\u{e9} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    ));
    assert!(r.starts_with("HTTP/1.1 422"), "{r}");
    let problem: Value = serde_json::from_str(r.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(problem["code"], "invalid_filter");
    assert_eq!(problem["detail"], "%1\u{e9} is not a column of devices");
    let r = ask(format!(
        "GET /v1/twins/builtin.ecmp/tables/devices/rows?columns=%64evice HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    ));
    assert!(
        r.starts_with("HTTP/1.1 200") && r.contains(r#""columns":["device"]"#),
        "{r}"
    );
    let q = r#"{"source.ip":"10.1.0.10","destination.ip":"10.4.0.10","network.transport":"tcp","source.port":40000,"destination.port":22}"#;
    let r = ask(format!(
        "POST /v1/twins/builtin.ecmp/queries HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{q}",
        q.len()
    ));
    assert!(r.starts_with("HTTP/1.1 303"), "{r}");
    let location = r
        .lines()
        .find_map(|l| l.strip_prefix("location: "))
        .unwrap()
        .to_string();
    let r = ask(format!(
        "GET {location} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    ));
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.contains("server-timing: engine;dur="), "{r}");
    for probe in ["/healthz", "/readyz"] {
        let r = ask(format!(
            "GET {probe} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ));
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.ends_with("ok\n"), "{r}");
    }
    rt.shutdown_background();
}

#[test]
#[allow(clippy::disallowed_types)]
fn a_real_server_closes_a_connection_with_an_incomplete_request_head() {
    use std::io::{Read, Write};
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let s = std::sync::Arc::new(State::new(Settings {
        listen: addr,
        store: None,
        allow_origins: Vec::new(),
        max_body: 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    }));
    assert_eq!(
        rsim_api::server::HEADER_READ_TIMEOUT,
        std::time::Duration::from_secs(10)
    );
    use std::time::{Duration, Instant};
    let timeout = Duration::from_millis(600);
    rt.spawn(rsim_api::server::serve_with_header_timeout(
        listener, s, timeout,
    ));
    let complete = |delay: Duration| {
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c.write_all(b"GET /healthz HTTP/1.1\r\n").unwrap();
        std::thread::sleep(delay);
        write!(c, "Host: {addr}\r\nConnection: close\r\n\r\n").unwrap();
        let mut text = String::new();
        c.read_to_string(&mut text).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 200") && text.ends_with("ok\n"),
            "{text}"
        );
    };
    complete(Duration::ZERO);
    let mut c = std::net::TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let start = Instant::now();
    c.write_all(b"GET /healthz HTTP/1.1\r\n").unwrap();
    complete(timeout / 4);
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed >= timeout - Duration::from_millis(10)
            && elapsed < timeout + Duration::from_secs(2),
        "{elapsed:?}"
    );
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    rt.shutdown_background();
}

fn stored_api(name: &str) -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden")
            .join(name),
    )
    .unwrap()
}

#[test]
fn the_topology_and_the_path_drawing_give_the_stored_files() {
    let s = state(None);
    let r = get(
        &s,
        "/v1/twins/builtin.leaf-spine/topology?claims=link-speed-duplex",
    );
    assert_eq!(r.status, 200);
    assert_eq!(
        String::from_utf8(r.body).unwrap(),
        stored_api("leaf-spine.topology.json")
    );
    let q = post(
        &s,
        "/v1/twins/builtin.leaf-spine/queries",
        &json!({"source.ip": "10.1.0.10", "destination.ip": "10.2.0.10",
                "network.transport": "tcp", "source.port": 40000, "destination.port": 22}),
    );
    let loc = q.header("location").unwrap().to_string();
    let r = get(&s, &format!("{loc}/topology"));
    let body = String::from_utf8(r.body).unwrap();
    assert_eq!(body, stored_api("leaf-spine.path.json"));
    let d: Value = serde_json::from_str(&body).unwrap();
    let edges = d["edges"].as_array().unwrap();
    let overlay: Vec<&Value> = edges.iter().filter(|e| e["layer"] == "overlay").collect();
    assert_eq!(overlay.len(), 1);
    assert_eq!(
        (overlay[0]["from"].as_str(), overlay[0]["to"].as_str()),
        (Some("leaf1"), Some("leaf2"))
    );
    let underlay: Vec<&Value> = edges.iter().filter(|e| e["layer"] == "underlay").collect();
    assert_eq!(underlay.len(), 4);
    assert!(
        underlay
            .iter()
            .all(|e| e["overlay"] == "overlay:leaf1>leaf2")
    );
    // The exports.
    let r = get(
        &s,
        "/v1/twins/builtin.leaf-spine/topology?format=mermaid&layer=overlay",
    );
    assert_eq!(r.header("content-type"), Some("text/plain; charset=utf-8"));
    assert!(
        String::from_utf8(r.body)
            .unwrap()
            .contains("leaf1 -.-> leaf2")
    );
    let r = get(&s, "/v1/twins/builtin.leaf-spine/topology?format=graphml");
    assert_eq!(r.status, 200);
    let xml = String::from_utf8(r.body).unwrap();
    // Read the complete emitted GraphML vocabulary, including edge direction
    // and entity escaping. Reject unknown or unmatched elements.
    let mut lines = xml.lines().map(str::trim);
    for header in [
        r#"<?xml version="1.0" encoding="UTF-8"?>"#,
        r#"<graphml xmlns="http://graphml.graphdrawing.org/xmlns">"#,
        r#"<key id="label" for="node" attr.name="label" attr.type="string"/>"#,
        r#"<key id="layer" for="edge" attr.name="layer" attr.type="string"/>"#,
        r#"<graph id="rsim" edgedefault="undirected">"#,
    ] {
        assert_eq!(lines.next(), Some(header));
    }
    let mut nodes = BTreeSet::new();
    let mut edges = BTreeMap::new();
    for line in lines.by_ref() {
        if line == "</graph>" {
            break;
        }
        if let Some(node) = line.strip_prefix(r#"<node id=""#) {
            let (id, body) = node.split_once(r#""><data key="label">"#).unwrap();
            assert_eq!(body.strip_suffix("</data></node>"), Some(id));
            assert!(nodes.insert(id), "duplicate node {id}");
        } else {
            let edge = line.strip_prefix(r#"<edge id=""#).unwrap();
            let (id, body) = edge.split_once(r#"" source=""#).unwrap();
            let (from, body) = body.split_once(r#"" target=""#).unwrap();
            let (to, body) = body.split_once(r#""><data key="layer">"#).unwrap();
            let layer = body.strip_suffix("</data></edge>").unwrap();
            assert!(nodes.contains(from) && nodes.contains(to), "{line}");
            assert!(
                edges
                    .insert(
                        id.to_owned(),
                        (from.to_owned(), to.to_owned(), layer.to_owned())
                    )
                    .is_none(),
                "{id}"
            );
        }
    }
    assert_eq!(lines.collect::<Vec<_>>(), ["</graphml>"]);
    assert_eq!(
        nodes,
        BTreeSet::from(["leaf1", "leaf2", "leaf3", "leaf4", "spine1", "spine2"])
    );
    let mut expected = BTreeMap::new();
    for leaf in 1..=4 {
        for peer in (1..=4).filter(|n| *n != leaf) {
            expected.insert(
                format!("overlay:leaf{leaf}&gt;leaf{peer}"),
                (
                    format!("leaf{leaf}"),
                    format!("leaf{peer}"),
                    "overlay".to_owned(),
                ),
            );
        }
        for spine in 1..=2 {
            expected.insert(
                format!("physical:leaf{leaf}|spine{spine}"),
                (
                    format!("leaf{leaf}"),
                    format!("spine{spine}"),
                    "physical".to_owned(),
                ),
            );
        }
    }
    assert_eq!(edges, expected);
    // A neighbourhood and a filter that the view does not have.
    let r = json(&get(
        &s,
        "/v1/twins/builtin.leaf-spine/topology?around=leaf1&hops=1",
    ));
    assert_eq!(r["nodes"].as_array().unwrap().len(), 3);
    let r = get(&s, "/v1/twins/builtin.leaf-spine/topology?level=site");
    assert_eq!(
        (r.status, json(&r)["code"].as_str()),
        (422, Some("invalid_filter"))
    );
}

#[test]
fn each_underlay_edge_of_a_drawing_names_the_overlay_edge_of_its_own_tunnel() {
    let s = state(None);
    let q = post(
        &s,
        "/v1/twins/builtin.leaf-spine/queries",
        &json!({"mode": "set", "source.ip": "10.1.0.10", "destination.ip": "10.2.0.10,10.3.0.10",
                "network.transport": "tcp", "destination.port": 22}),
    );
    let loc = q.header("location").unwrap().to_string();
    let d = json(&get(&s, &format!("{loc}/topology")));
    let edges = d["edges"].as_array().unwrap();
    let expected: &[(&str, Option<&str>, &[u64])] = &[
        ("overlay:leaf1>leaf2", None, &[0, 1]),
        ("overlay:leaf1>leaf3", None, &[2]),
        (
            "underlay:leaf1>spine1:leaf1>leaf2",
            Some("overlay:leaf1>leaf2"),
            &[0],
        ),
        (
            "underlay:leaf1>spine1:leaf1>leaf3",
            Some("overlay:leaf1>leaf3"),
            &[2],
        ),
        ("underlay:leaf1>spine2:leaf1", None, &[3]),
        (
            "underlay:leaf1>spine2:leaf1>leaf2",
            Some("overlay:leaf1>leaf2"),
            &[1],
        ),
        (
            "underlay:spine1>leaf2:leaf1>leaf2",
            Some("overlay:leaf1>leaf2"),
            &[0],
        ),
        (
            "underlay:spine1>leaf3:leaf1>leaf3",
            Some("overlay:leaf1>leaf3"),
            &[2],
        ),
        (
            "underlay:spine2>leaf2:leaf1>leaf2",
            Some("overlay:leaf1>leaf2"),
            &[1],
        ),
    ];
    assert_eq!(edges.len(), expected.len());
    for (e, (id, overlay, ids)) in edges.iter().zip(expected) {
        assert_eq!(e["id"], *id);
        assert_eq!(e["overlay"], json!(overlay), "{id}");
        assert_eq!(e["branches"], json!(ids), "{id}");
    }
    let mut overlays: Vec<&str> = edges
        .iter()
        .filter(|e| e["layer"] == "overlay")
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    overlays.sort();
    assert_eq!(overlays, ["overlay:leaf1>leaf2", "overlay:leaf1>leaf3"]);
    let branches = |e: &Value| -> Vec<u64> {
        e["branches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b.as_u64().unwrap())
            .collect()
    };
    let underlay: Vec<&Value> = edges.iter().filter(|e| e["layer"] == "underlay").collect();
    for e in &underlay {
        let Some(o) = e["overlay"].as_str() else {
            continue;
        };
        let o = edges.iter().find(|x| x["id"] == o).unwrap();
        if e["to"] == "leaf2" || e["to"] == "leaf3" {
            assert_eq!(e["to"], o["to"], "{e}");
        }
        assert!(
            branches(e).iter().all(|b| branches(o).contains(b)),
            "{e} {o}"
        );
    }
    // leaf1 to spine1 carries both tunnels: one underlay edge for each.
    let first: Vec<&str> = underlay
        .iter()
        .filter(|e| e["from"] == "leaf1" && e["to"] == "spine1")
        .map(|e| e["overlay"].as_str().unwrap())
        .collect();
    assert_eq!(first.len(), 2, "{first:?}");
    assert_ne!(first[0], first[1]);
    // spine2 drops the tunnel to leaf3: its hop names no overlay edge.
    let dropped = underlay
        .iter()
        .find(|e| e["id"] == "underlay:leaf1>spine2:leaf1")
        .unwrap();
    assert!(dropped["overlay"].is_null());
}

#[test]
fn a_batch_gives_one_line_for_each_item() {
    let s = state(None);
    let r = post(
        &s,
        "/v1/twins/builtin.leaf-spine/batch",
        &json!({"items": [
            {"op": "query", "query": {"source.ip": "10.1.0.10", "destination.ip": "10.3.0.10", "network.transport": "udp", "destination.port": 53}},
            {"op": "claim", "claim": "bgp-peers-up"},
            {"op": "table", "table": "fib", "verb": "lpm", "address": "10.2.0.10", "filters": {"device": ["leaf1"]}},
            {"op": "nothing"}
        ]}),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("application/x-ndjson"));
    let lines: Vec<Value> = String::from_utf8(r.body)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0]["kind"], "path_brief");
    assert_eq!(lines[1]["kind"], "claim");
    let paths = lines[0]["answer"]["branches"].as_array().unwrap();
    assert_eq!(paths.len(), 2);
    assert_eq!(
        paths[0]["verdict"],
        json!({"kind":"deliver","destination":{"device":null,"endpoint":"host3"},"reason":null})
    );
    assert_eq!(
        paths[1]["verdict"],
        json!({"kind":"drop","destination":null,"reason":{"code":"denied","detail":"denied, ACL fabric-in rule deny-vxlan-leaf3, line 7"}})
    );
    assert_eq!(lines[1]["result"], "unknown");
    assert_eq!(lines[1]["detail"], "no BGP neighbour in scope");
    assert_eq!(lines[1]["evidence"], json!([]));
    assert_eq!(lines[2]["rows"][0][2], "10.2.0.0/24");
    assert_eq!(lines[3]["code"], "invalid_query");
    let many: Vec<Value> = (0..101)
        .map(|_| json!({"op": "claim", "claim": "bgp-peers-up"}))
        .collect();
    let mut limit = many[..100].to_vec();
    limit[98] = json!({"op":"nothing"});
    let ok = post(
        &s,
        "/v1/twins/builtin.leaf-spine/batch",
        &json!({"items":limit}),
    );
    assert_eq!(ok.status, 200);
    let output = std::str::from_utf8(&ok.body)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(output.len(), 100);
    for (index, line) in output.iter().enumerate() {
        if index == 98 {
            assert_eq!(line["code"], "invalid_query");
        } else {
            assert_eq!(line, &lines[1], "item {index}");
        }
    }
    let r = post(
        &s,
        "/v1/twins/builtin.leaf-spine/batch",
        &json!({"items": many}),
    );
    assert_eq!(r.status, 413);
}

fn mcp(s: &State, body: &Value, headers: &[(&str, &str)]) -> Response {
    let mut r = req("POST", "/mcp");
    r.body = body.to_string().into_bytes();
    for (k, v) in headers {
        r.headers.insert((*k).to_string(), (*v).to_string());
    }
    handle(s, &r)
}

fn meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "rsim-test", "version": "1"}
    })
}

#[test]
fn the_mcp_tools_answer_through_the_streamable_http_transport() {
    let s = state(None);
    let v = "2026-07-28";
    let list =
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": meta()}});
    let r = mcp(
        &s,
        &list,
        &[("mcp-protocol-version", v), ("mcp-method", "tools/list")],
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let names: Vec<String> = json(&r)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"path_query".to_string()), "{names:?}");
    let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "_meta": meta(),
        "name": "table_query",
        "arguments": {"topology": "leaf-spine", "table": "fib", "verb": "lpm", "address": "10.2.0.10", "filters": {"device": ["leaf1"]}}
    }});
    let r = mcp(
        &s,
        &call,
        &[
            ("mcp-protocol-version", v),
            ("mcp-method", "tools/call"),
            ("mcp-name", "table_query"),
        ],
    );
    assert_eq!(r.status, 200);
    let out = json(&r);
    assert_eq!(out["id"], 2);
    assert_eq!(
        out["result"]["structuredContent"]["rows"][0][2],
        "10.2.0.0/24"
    );
    // A notification gets 202 with no body.
    let note =
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"_meta": meta()}});
    let r = mcp(
        &s,
        &note,
        &[
            ("mcp-protocol-version", v),
            ("mcp-method", "notifications/cancelled"),
        ],
    );
    assert_eq!((r.status, r.body.len()), (202, 0));
    // The headers must agree with the body.
    for (headers, code) in [
        (vec![("mcp-method", "tools/list")], -32020),
        (
            vec![
                ("mcp-protocol-version", "2025-11-25"),
                ("mcp-method", "tools/list"),
            ],
            -32022,
        ),
        (
            vec![("mcp-protocol-version", v), ("mcp-method", "tools/call")],
            -32020,
        ),
    ] {
        let r = mcp(&s, &list, &headers);
        assert_eq!(r.status, 400, "{headers:?}");
        assert_eq!(json(&r)["error"]["code"], code, "{headers:?}");
    }
    let r = mcp(
        &s,
        &call,
        &[
            ("mcp-protocol-version", v),
            ("mcp-method", "tools/call"),
            ("mcp-name", "path_query"),
        ],
    );
    assert_eq!(json(&r)["error"]["code"], -32020);
    // GET is not a method of the transport, and the origin check applies.
    assert_eq!(get(&s, "/mcp").status, 405);
    let r = mcp(
        &s,
        &list,
        &[
            ("mcp-protocol-version", v),
            ("mcp-method", "tools/list"),
            ("origin", "http://evil.example"),
        ],
    );
    assert_eq!(r.status, 403);
}

#[path = "../../../rsim-test-support/tests/support/fib.rs"]
mod fib;

#[test]
fn the_export_of_a_table_is_a_csv_or_a_parquet_file_of_the_filtered_rows() {
    let s = state(None);
    let r = get(
        &s,
        "/v1/twins/builtin.leaf-spine/tables/fib/export?device=leaf1&columns=device,prefix",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("text/csv; charset=utf-8"));
    assert_eq!(
        r.header("content-disposition"),
        Some("attachment; filename=\"fib.csv\"")
    );
    let text = String::from_utf8(r.body.clone()).unwrap();
    let lines: Vec<&str> = text.split_terminator("\r\n").collect();
    let rows = json(&get(
        &s,
        "/v1/twins/builtin.leaf-spine/tables/fib/rows?device=leaf1",
    ));
    assert_eq!(lines[0], "device,prefix");
    assert_eq!(lines.len() as u64, 1 + rows["total"].as_u64().unwrap());
    assert!(lines[1..].iter().all(|l| l.starts_with("leaf1,")), "{text}");
    let expected = fib::leaf(1)
        .into_iter()
        .map(|row| json!([row[0], row[2]]))
        .collect::<Vec<_>>();
    let csv = lines[1..]
        .iter()
        .map(|line| {
            let (device, prefix) = line.split_once(',').unwrap();
            json!([device, prefix])
        })
        .collect::<Vec<_>>();
    assert_eq!(csv, expected);

    let r = get(
        &s,
        "/v1/twins/builtin.leaf-spine/tables/fib/export?format=parquet",
    );
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("content-type"),
        Some("application/vnd.apache.parquet")
    );
    assert!(r.body.starts_with(b"PAR1") && r.body.ends_with(b"PAR1"));
    assert_eq!(
        r.header("content-disposition"),
        Some("attachment; filename=\"fib.parquet\"")
    );
    fib::check_parquet(r.body, &fib::COLUMNS, &fib::all());
    let projected = get(
        &s,
        "/v1/twins/builtin.leaf-spine/tables/fib/export?format=parquet&device=leaf1&columns=device,prefix",
    );
    assert_eq!(projected.status, 200);
    assert_eq!(
        projected.header("content-disposition"),
        Some("attachment; filename=\"fib.parquet\"")
    );
    fib::check_parquet(projected.body, &["device", "prefix"], &expected);

    for (path, code) in [
        ("fib/export?format=xlsx", "invalid_query"),
        ("fib/export?limit=5", "invalid_filter"),
        ("fib/export?cursor=o1", "invalid_filter"),
        ("nope/export", "unknown_table"),
    ] {
        let r = get(&s, &format!("/v1/twins/builtin.leaf-spine/tables/{path}"));
        assert_eq!(json(&r)["code"].as_str(), Some(code), "{path}");
    }
}

#[test]
fn the_table_verbs_filter_by_device_and_check_their_numbers() {
    let s = state(None);
    let device = |v: &Value| -> Vec<String> {
        let i = v["columns"]
            .as_array()
            .unwrap()
            .iter()
            .position(|c| c == "device")
            .unwrap();
        v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r[i].as_str().unwrap().to_string())
            .collect()
    };
    let all = json(&get(&s, "/v1/twins/builtin.leaf-spine/tables/fib/rows"));
    let one = json(&get(
        &s,
        "/v1/twins/builtin.leaf-spine/tables/fib/rows?device=leaf1",
    ));
    assert!(one["total"].as_u64().unwrap() < all["total"].as_u64().unwrap());
    assert!(device(&one).iter().all(|d| d == "leaf1"), "{one}");
    assert_eq!(all["rows"], json!(fib::all()));
    assert_eq!(one["columns"], json!(fib::COLUMNS));
    assert_eq!(one["total"], 8);
    assert_eq!(one["rows"], json!(fib::leaf(1)));
    let lpm = json(&get(
        &s,
        "/v1/twins/builtin.leaf-spine/tables/fib/lpm?address=10.2.0.10&device=leaf1",
    ));
    assert!(!device(&lpm).is_empty(), "{lpm}");
    assert!(device(&lpm).iter().all(|d| d == "leaf1"), "{lpm}");
    assert_eq!(lpm["rows"], json!([fib::leaf(1)[5]]));
    let top = json(&get(
        &s,
        "/v1/twins/builtin.leaf-spine/tables/fib/top?column=prefix&device=leaf2",
    ));
    assert!(!device(&top).is_empty(), "{top}");
    assert!(device(&top).iter().all(|d| d == "leaf2"), "{top}");
    let expected = fib::leaf(2);
    assert_eq!(
        top["rows"],
        json!([
            expected[3],
            expected[2],
            expected[1],
            expected[0],
            expected[7]
        ])
    );
    let r = get(
        &s,
        "/v1/twins/builtin.leaf-spine/tables/fib/top?column=prefix&count=abc",
    );
    assert_eq!(
        (r.status, json(&r)["code"].as_str()),
        (422, Some("invalid_filter"))
    );
}

#[test]
fn a_mode_that_is_not_path_or_set_is_refused() {
    let s = state(None);
    let q = |mode: Value| json!({"mode": mode, "source.ip": "10.1.0.10", "destination.ip": "10.2.0.10", "network.transport": "tcp"});
    for mode in [json!("Set"), json!(true)] {
        let r = post(&s, "/v1/twins/builtin.leaf-spine/queries", &q(mode.clone()));
        assert_eq!(
            (r.status, json(&r)["code"].as_str()),
            (422, Some("invalid_query")),
            "{mode}"
        );
        let qid = rsim_api::qid::of(&q(mode.clone()).to_string());
        for tail in ["", "/claims/no-unknown", "/topology", "/branches/0/steps/0"] {
            let r = get(
                &s,
                &format!("/v1/twins/builtin.leaf-spine/queries/{qid}{tail}"),
            );
            assert_eq!(r.status, 422, "{mode} {tail}");
        }
        let body = json!({"items": [{"op": "query", "query": q(mode.clone())}]});
        let r = post(&s, "/v1/twins/builtin.leaf-spine/batch", &body);
        let line: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(line["status"], 422, "{mode}");
    }
    let r = post(
        &s,
        "/v1/twins/builtin.leaf-spine/queries",
        &q(json!("path")),
    );
    assert_eq!(r.status, 303);
}

fn the_store_alias_keeps_the_query_of_the_request(dir: &std::path::Path, plain: &str) {
    let s = state(Some(dir.display().to_string()));
    let mut r = req("GET", "/v1/twins/store/tables/devices/rows");
    r.query = vec![
        ("limit".into(), "1".into()),
        ("device".into(), "a&b c+=\u{e9}".into()),
    ];
    let res = handle(&s, &r);
    assert_eq!(res.status, 307);
    let location = res.header("location").unwrap();
    let (path, query) = location.split_once('?').unwrap();
    assert_eq!(path, plain);
    assert!(path.starts_with("/v1/twins/snapshot-"), "{location}");
    assert_eq!(query, "limit=1&device=a%26b%20c%2B%3D%C3%A9");
    let mut follow = req("GET", path);
    follow.query = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    assert_eq!(follow.query, r.query);
    let response = handle(&s, &follow);
    assert_eq!(response.status, 200);
    assert_eq!(json(&response)["rows"], json!([]));
    let rows = json(&get(&s, &format!("{path}?limit=1")));
    assert_eq!(rows["rows"].as_array().unwrap().len(), 1);
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_mcp_tools_and_the_rest_routes_share_the_twins() {
    let base = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let dir = base.join("rsim-api-store-shared");
    let moved = base.join("rsim-api-store-shared-moved");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&moved);
    fixture_store::write(&dir);
    let s = state(Some(dir.display().to_string()));
    let r = get(&s, "/v1/twins/store");
    assert_eq!(r.status, 307);
    let id = r
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    // The store folder is gone, so only a twin that the server holds
    // answers.
    std::fs::rename(&dir, &moved).unwrap();
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "_meta": meta(),
        "name": "list_devices",
        "arguments": {"topology": "store"}
    }});
    let r = mcp(
        &s,
        &call,
        &[
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", "tools/call"),
            ("mcp-name", "list_devices"),
        ],
    );
    let out = json(&r);
    assert_eq!(out["result"]["isError"], false, "{out}");
    assert_eq!(
        out["result"]["structuredContent"]["twin"]["id"],
        id.as_str()
    );
}

#[test]
fn the_mcp_transport_works_from_an_allowed_origin_and_answers_only_its_revision() {
    let s = state(None);
    let mut r = req("OPTIONS", "/mcp");
    r.headers
        .insert("origin".into(), "http://localhost:3000".into());
    let res = handle(&s, &r);
    assert_eq!(res.status, 204);
    let allowed: Vec<String> = res
        .header("access-control-allow-headers")
        .unwrap()
        .split(',')
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    for h in [
        "content-type",
        "mcp-protocol-version",
        "mcp-method",
        "mcp-name",
    ] {
        assert!(allowed.iter().any(|a| a == h), "{h}: {allowed:?}");
    }
    // The transport has no handshake: initialize is not a method.
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}
    }});
    let r = mcp(
        &s,
        &init,
        &[
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", "initialize"),
        ],
    );
    let out = json(&r);
    assert_eq!(out["error"]["code"], -32601, "{out}");
    assert!(out.get("result").is_none(), "{out}");
    // A header error answers an id that is not a string or a number with
    // null.
    for id in [json!({"x": 1}), json!([1]), json!(true)] {
        let list = json!({"jsonrpc": "2.0", "id": id, "method": "tools/list", "params": {"_meta": meta()}});
        let r = mcp(&s, &list, &[("mcp-method", "tools/list")]);
        assert_eq!(r.status, 400);
        assert_eq!(json(&r)["id"], Value::Null, "{id}");
        let valid_headers = [
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", "tools/list"),
        ];
        let r = mcp(&s, &list, &valid_headers);
        assert_eq!(r.status, 200, "{id}");
        assert_eq!(
            json(&r),
            json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}})
        );
    }
}

#[test]
fn the_tools_refuse_an_argument_that_is_not_in_their_schema() {
    crate::cases::check!(
        the_tools_refuse_an_argument_that_is_not_in_their_schema_case,
        catalog_tools_reject_unknown_arguments_over_http,
        topology_filters_reject_unpublished_argument_forms_over_http_mcp,
    );
}

fn the_tools_refuse_an_argument_that_is_not_in_their_schema_case() {
    let s = state(None);
    let call = |name: &str, arguments: Value| {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "_meta": meta(), "name": name, "arguments": arguments
        }});
        json(&mcp(
            &s,
            &body,
            &[
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/call"),
                ("mcp-name", name),
            ],
        ))
    };
    let out = call(
        "table_query",
        json!({"topology": "leaf-spine", "table": "fib", "device": ["leaf1"]}),
    );
    assert_eq!(out["result"]["isError"], true, "{out}");
    let out = call(
        "get_topology",
        json!({"topology": "leaf-spine", "device": ["leaf1"]}),
    );
    assert_eq!(out["result"]["isError"], true, "{out}");
    let out = call(
        "table_query",
        json!({"topology": "leaf-spine", "table": "fib", "verb": "show",
            "filters": {"device": ["leaf1"]}, "typed": {"prefix.in_prefix": "10.0.0.0/8"},
            "columns": ["device", "prefix"], "sort": ["prefix"], "limit": 2, "cursor": null}),
    );
    assert_eq!(out["result"]["isError"], false, "{out}");
    let table = &out["result"]["structuredContent"];
    assert_eq!(table["columns"], json!(["device", "prefix"]));
    assert_eq!(
        table["rows"],
        json!([["leaf1", "10.1.0.0/24"], ["leaf1", "10.2.0.0/24"]])
    );
    assert_eq!(table["total"], 4);
    let out = call(
        "get_topology",
        json!({"topology": "leaf-spine", "devices": ["leaf1"]}),
    );
    assert_eq!(out["result"]["isError"], false, "{out}");
    let topology = &out["result"]["structuredContent"];
    assert_eq!(
        topology["nodes"],
        json!([{"id":"leaf1","kind":"device","label":"leaf1","device":"leaf1","functions":11,"router":true}])
    );
    assert_eq!(topology["edges"], json!([]));
    let body = json!({"items": [{"op": "table", "table": "fib", "device": ["leaf1"]}]});
    let r = post(&s, "/v1/twins/builtin.leaf-spine/batch", &body);
    let line: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(line["status"], 422, "{line}");
}

/// Kills the child process when the test ends.
struct Kill(std::process::Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[allow(clippy::disallowed_types)]
fn a_server_on_port_0_accepts_the_host_of_its_port() {
    use std::io::{BufRead, Read, Write};
    let mut child = Kill(
        std::process::Command::new(env!("CARGO_BIN_EXE_rsim-api"))
            .args(["--listen", "127.0.0.1:0"])
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    std::io::BufReader::new(child.0.stderr.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr = line.trim().rsplit("http://").next().unwrap().to_string();
    let mut c = std::net::TcpStream::connect(&addr).unwrap();
    c.write_all(
        format!("GET /v1 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .unwrap();
    let mut out = String::new();
    c.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_new_data_folder_has_no_snapshot_and_a_folder_with_no_keys_has_a_reload_error() {
    let store_of = |s: &State| {
        let list = json(&get(s, "/v1/twins"));
        list["twins"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["id"] == "store")
            .unwrap()
            .clone()
    };
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-new-folder");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let s = state(Some(dir.display().to_string()));
    let store = store_of(&s);
    assert_eq!(store["id"], "store");
    assert_eq!(store["held"], Value::Null);
    assert_eq!(store["newest"], Value::Null);
    assert_eq!(store["reload_error"], Value::Null);

    std::fs::create_dir_all(dir.join("store")).unwrap();
    let store = store_of(&state(Some(dir.display().to_string())));
    assert_eq!(store["reload_error"]["snapshot"], Value::Null);
    assert!(
        store["reload_error"]["detail"]
            .as_str()
            .unwrap()
            .contains("keys"),
        "{store}"
    );
}

/// The devices of the steps of the one branch of a full path answer, each
/// once in order.
fn path_devices(v: &Value) -> Vec<String> {
    let branches = v["answer"]["branches"].as_array().unwrap();
    assert_eq!(branches.len(), 1, "{v:#}");
    let mut out: Vec<String> = Vec::new();
    for s in branches[0]["steps"].as_array().unwrap() {
        let d = s["function"].as_str().unwrap().split('/').next().unwrap();
        if out.last().map(String::as_str) != Some(d) {
            out.push(d.to_string());
        }
    }
    out
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_parameter_down_gives_the_scenario_answer_and_its_layers() {
    const LAYER: &str = "layer 1: link-down r1:Ethernet1/1";
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-scenario");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_triangle(&dir);
    let s = state(Some(dir.display().to_string()));
    let body = json!({
        "ingress": "r1/Ethernet1/3",
        "source.ip": "203.0.113.10",
        "destination.ip": "203.0.113.74",
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 22,
        "reply": false
    });
    let r = post(&s, "/v1/twins/store/queries", &body);
    assert_eq!(r.status, 303, "{}", String::from_utf8_lossy(&r.body));
    let base_at = r.header("location").unwrap().to_string();
    let snapshot = base_at.split('/').nth(3).unwrap().to_string();
    let base = get(&s, &format!("{base_at}?form=full"));
    assert_eq!(base.status, 200);
    let v = json(&base);
    assert_eq!(v["twin"]["layers"], json!([]));
    assert_eq!(path_devices(&v), ["r1", "r2"]);

    let r = post(&s, "/v1/twins/store/queries?down=r1:Ethernet1/1", &body);
    assert_eq!(r.status, 303, "{}", String::from_utf8_lossy(&r.body));
    let location = r.header("location").unwrap().to_string();
    assert_eq!(location, format!("{base_at}?down=r1%3AEthernet1%2F1"));
    let at = format!("{base_at}?down=r1:Ethernet1/1");
    let scenario = get(&s, &format!("{at}&form=full"));
    assert_eq!(
        scenario.status,
        200,
        "{}",
        String::from_utf8_lossy(&scenario.body)
    );
    let v = json(&scenario);
    assert_eq!(v["twin"]["layers"], json!(["link-down r1:Ethernet1/1"]));
    assert_eq!(v["twin"]["base"], snapshot.as_str());
    let id = v["twin"]["id"].as_str().unwrap();
    assert!(id.starts_with(&format!("{snapshot}~~")), "{id}");
    assert_eq!(path_devices(&v), ["r1", "r3", "r2"]);
    assert_eq!(v["answer"]["branches"].as_array().unwrap().len(), 1);
    let terminal = json!({"kind":"unknown","destination":null,"reason":{"code":"no_link","detail":"no link on interface Ethernet1/3"}});
    assert_eq!(v["answer"]["branches"][0]["verdict"], terminal);
    assert_eq!(
        v["answer"]["branches"][0]["steps"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["function"],
        "r2/out/Ethernet1/3"
    );
    assert!(v.to_string().contains(LAYER), "{v:#}");
    assert_ne!(scenario.header("etag"), base.header("etag"));
    // The scenario gives the same bytes again, and its ETag gives 304.
    assert_eq!(get(&s, &format!("{at}&form=full")).body, scenario.body);
    let mut r = req("GET", &format!("{at}&form=full"));
    r.headers.insert(
        "if-none-match".into(),
        scenario.header("etag").unwrap().to_string(),
    );
    assert_eq!(handle(&s, &r).status, 304);
    let mut r = req("GET", &format!("{base_at}?form=full"));
    r.headers.insert(
        "if-none-match".into(),
        scenario.header("etag").unwrap().to_string(),
    );
    assert_eq!(handle(&s, &r).status, 200);

    let rows = json(&get(
        &s,
        &format!("/v1/twins/{snapshot}/tables/fib/rows?device=r1&down=r1:Ethernet1/1"),
    ));
    assert_eq!(rows["twin"]["layers"], json!(["link-down r1:Ethernet1/1"]));
    let columns = rows["columns"].as_array().unwrap();
    let col = columns.iter().position(|c| c == "prefix").unwrap();
    let lan: Vec<String> = rows["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r[col] == "203.0.113.64/26")
        .map(Value::to_string)
        .collect();
    assert_eq!(lan.len(), 1, "{rows:#}");
    assert!(lan[0].contains("198.51.100.6@Ethernet1/2"), "{}", lan[0]);
    assert!(lan[0].contains(LAYER), "{}", lan[0]);

    let claim = get(
        &s,
        &format!("{base_at}/claims/no-unknown?down=r1:Ethernet1/1"),
    );
    assert_eq!(
        claim.status,
        200,
        "{}",
        String::from_utf8_lossy(&claim.body)
    );
    assert_eq!(
        json(&claim)["twin"]["layers"],
        json!(["link-down r1:Ethernet1/1"])
    );

    let claim = json(&claim);
    assert_eq!(claim["twin"]["id"], id);
    assert_eq!(claim["result"], "refuted");
    assert_eq!(
        claim["counts"],
        json!({"refuted":2,"confirmed":0,"unknown":0})
    );
    assert_eq!(claim["evidence"].as_array().unwrap().len(), 2);
    for (i, subject) in ["summary part 0", "branch 0"].into_iter().enumerate() {
        let row = &claim["evidence"][i];
        assert_eq!(row["subject"], subject);
        assert_eq!(row["observed"], "unknown");
        assert_eq!(row["result"], "refuted");
        assert_eq!(row["detail"], "NoLink: no link on interface Ethernet1/3");
    }

    // The base answer against the scenario.
    let d = get(
        &s,
        &format!("{base_at}/diff?against={snapshot}&down=r1:Ethernet1/1"),
    );
    assert_eq!(d.status, 200, "{}", String::from_utf8_lossy(&d.body));
    let diff = json(&d);
    assert_eq!(diff["against"]["id"], snapshot);
    assert_eq!(diff["twin"]["id"], id);
    assert_eq!(
        diff["diff"]["counts"],
        json!({"changed":1,"added":0,"removed":0})
    );
    assert_eq!(diff["diff"]["branches"].as_array().unwrap().len(), 1);
    let change = &diff["diff"]["branches"][0];
    assert_eq!(change["change"], "changed");
    assert_eq!(change["first_step"], 4);
    for (key, next) in [
        ("before", "198.51.100.2 on Ethernet1/1"),
        ("branch", "198.51.100.6 on Ethernet1/2"),
    ] {
        assert_eq!(change[key]["verdict"], terminal);
        assert_eq!(change[key]["step"]["function"], "r1/route");
        assert_eq!(
            change[key]["step"]["reason"],
            json!({"code":"routed","detail":format!("203.0.113.64/26 (ospf) in VRF default via {next}")})
        );
    }

    for (path, code) in [
        (
            "/v1/twins/builtin.ecmp/tables/devices/rows?down=r1:eth1".to_string(),
            "invalid_query",
        ),
        (
            format!("/v1/twins/{snapshot}/coverage?down=r1:Ethernet1/1"),
            "invalid_query",
        ),
        (
            format!("/v1/twins/{snapshot}/tables/devices/rows?down=r1:Ethernet1/9"),
            "invalid_query",
        ),
        (
            format!("/v1/twins/{snapshot}/tables/devices/rows?down=r1"),
            "invalid_query",
        ),
    ] {
        let r = get(&s, &path);
        assert_eq!(
            (r.status, json(&r)["code"].as_str()),
            (422, Some(code)),
            "{path}"
        );
    }
}

#[test]
#[allow(clippy::disallowed_methods)]
fn an_underlay_edge_of_the_store_names_the_links_of_a_multihop_bgp_session() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-underlay-links");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_triangle(&dir);
    // An iBGP session between the LAN addresses of r1 and r2, 2 hops apart
    // through the link of r1 Ethernet1/1 and r2 Ethernet1/1.
    let bgp = |peer: &str| {
        format!(
            "feature bgp\nrouter bgp 64500\n  neighbor {peer}\n    remote-as 64500\n    update-source Ethernet1/3\n    address-family ipv4 unicast\n"
        )
    };
    fixture_store::write_triangle_config(&dir, "r1", &bgp("203.0.113.65"));
    fixture_store::write_triangle_config(&dir, "r2", &bgp("203.0.113.1"));
    let s = state(Some(dir.display().to_string()));
    let r = get(&s, "/v1/twins/store/topology?layer=underlay&protocol=bgp");
    assert_eq!(r.status, 307);
    let at = r.header("location").unwrap().to_string();
    let r = get(&s, &at);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = json(&r);
    let edge = v["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "underlay:r1|r2")
        .unwrap_or_else(|| panic!("{v:#}"));
    let session = &edge["facts"]["sessions"][0];
    assert_eq!(session["a"]["device"], "r1", "{edge:#}");
    assert_eq!(session["b"]["device"], "r2", "{edge:#}");
    assert_eq!(
        edge["facts"]["links"],
        json!([{
            "physical": "physical:r1|r2",
            "a": {"device": "r1", "interface": "Ethernet1/1"},
            "b": {"device": "r2", "interface": "Ethernet1/1"},
            "sessions": [0],
            "adjacencies": [],
        }]),
        "{edge:#}"
    );
    // Route each LAN through r3. Neither end's physical cable is the
    // session's logical edge, and their ports at r3 are distinct.
    let mut devices = rsim_test_support::triangle::devices(true);
    for (name, peer) in [("r1", "203.0.113.65"), ("r2", "203.0.113.1")] {
        let d = devices.iter_mut().find(|d| d.name == name).unwrap();
        d.config = d.config.replacen("ip ospf cost 10", "ip ospf cost 100", 1);
        d.config.push_str(&bgp(peer));
        if name == "r2" {
            let row = d
                .routes
                .iter_mut()
                .find(|row| row.0 == "203.0.113.0/26")
                .unwrap();
            row.2 = Some("198.51.100.10".into());
            row.3 = Some("Ethernet1/2".into());
        }
    }
    let routed = dir.join("routed");
    fixture_store::write_triangle_devices(&routed, devices);
    let s = state(Some(routed.display().to_string()));
    let alias = get(&s, "/v1/twins/store/topology?layer=underlay&protocol=bgp");
    assert_eq!(alias.status, 307);
    let r = get(&s, alias.header("location").unwrap());
    assert_eq!(r.status, 200);
    let drawing = json(&r);
    let edges = drawing["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    let edge = &edges[0];
    assert_eq!(edge["id"], "underlay:r1|r2");
    let sessions = edge["facts"]["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    for (side, d, address) in [("a", "r1", "203.0.113.1"), ("b", "r2", "203.0.113.65")] {
        assert_eq!(sessions[0][side]["device"], d);
        assert_eq!(sessions[0][side]["address"], address);
    }
    assert_eq!(
        edge["facts"]["links"],
        json!([
            {"physical":"physical:r1|r3","a":{"device":"r1","interface":"Ethernet1/2"},"b":{"device":"r3","interface":"Ethernet1/1"},"sessions":[0],"adjacencies":[]},
            {"physical":"physical:r2|r3","a":{"device":"r2","interface":"Ethernet1/2"},"b":{"device":"r3","interface":"Ethernet1/2"},"sessions":[0],"adjacencies":[]}
        ])
    );
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_vendor_change_removes_the_old_routes_and_next_hop_joins_on_reload() {
    use rsim_store::{Cell, Class, DeviceUpdate, Format, SectionEntry, SectionStatus};

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-replaced-router");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write(&dir);
    let store = open_store(&dir);
    let first = fixture_store::TIME + 1000;
    let second = first + 1000;
    let section = |name: &str, data: &[u8], class, time| {
        let hash = store.put_blob(data).unwrap();
        SectionEntry {
            name: name.into(),
            command: name.into(),
            class,
            format: Format::Json,
            change_hash: Some(hash),
            blob: Some(hash),
            status: SectionStatus::Fresh,
            collected_at: Some(time),
        }
    };
    let route = section(
        "routes_ipv4",
        br#"{"default":{"192.0.2.0/24":[{"protocol":"static","selected":true,"nexthops":[{"ip":"203.0.113.10"}]}]}}"#,
        Class::Observation,
        first,
    );
    let blob = route.blob.unwrap();
    let row = vec![
        Cell::Str("default".into()),
        Cell::Str("192.0.2.0/24".into()),
        Cell::Str("static".into()),
        Cell::Bool(true),
        Cell::Null,
        Cell::Null,
        Cell::Str("203.0.113.10".into()),
        Cell::Null,
        Cell::Str("forward".into()),
        Cell::Null,
    ];
    let mut cycle = store.begin(first).unwrap();
    cycle
        .add(DeviceUpdate {
            device: "peer".into(),
            vendor: "vyos".into(),
            collected_at: first,
            sections: vec![route],
            tables: BTreeMap::from([("routes".into(), vec![(blob, vec![row])])]),
            management_address: None,
            ssh_host_key: None,
            other_names: Vec::new(),
            ha: Default::default(),
        })
        .unwrap();
    cycle.prepare().unwrap().unwrap().publish().unwrap();
    let s = state(Some(dir.display().to_string()));
    let table = |time, name: &str| {
        let id = snapshot_name(time);
        let r = get(&s, &format!("/v1/twins/{id}/tables/{name}/rows"));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        json(&r)
    };
    let before = table(first, "routes");
    assert_eq!(before["total"], 5);
    let observer = before["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r[0] == "peer")
        .unwrap();
    assert_eq!(observer[9], "r1");

    let sections = rsim_collect::pve::sections()
        .into_iter()
        .map(|spec| {
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../rsim-ingest/tests/fixtures/pve")
                .join(format!("{}.json", spec.name));
            section(spec.name, &std::fs::read(path).unwrap(), spec.class, second)
        })
        .collect();
    let mut cycle = store.begin(second).unwrap();
    cycle
        .add(DeviceUpdate {
            device: "r1".into(),
            vendor: "pve".into(),
            collected_at: second,
            sections,
            tables: BTreeMap::new(),
            management_address: None,
            ssh_host_key: None,
            other_names: Vec::new(),
            ha: Default::default(),
        })
        .unwrap();
    cycle.prepare().unwrap().unwrap().publish().unwrap();
    assert_eq!(get(&s, "/v1/twins/store").status, 307);
    s.wait_store();
    let after = table(second, "routes");
    assert_eq!(after["total"], 1);
    let observer = &after["rows"][0];
    assert_eq!(observer[0], "peer");
    assert_eq!(observer[9], Value::Null);
    assert_eq!(observer[10], "not_found");
    assert!(table(second, "guests")["total"].as_u64().unwrap() > 0);
    assert_eq!(table(first, "routes"), before);
}

fn layered_tools_and_http_routes_match_the_published_operations(doc: &Value) {
    use rsim_contract::registry::{Method, OPERATIONS};
    let tools: BTreeSet<_> = OPERATIONS
        .iter()
        .filter(|op| op.layers)
        .map(|op| op.tool.unwrap())
        .collect();
    assert_eq!(
        tools,
        BTreeSet::from([
            "path_query",
            "set_query",
            "explain_step",
            "table_query",
            "search",
            "run_claim",
            "run_suite",
            "impact_report",
            "blast_radius",
            "sweep"
        ])
    );
    let mut layered = BTreeSet::new();
    let mut unlayered = BTreeSet::new();
    for (path, methods) in doc["paths"].as_object().unwrap() {
        for (method, op) in methods.as_object().unwrap() {
            let down = op["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|p| p["name"] == "down")
                .collect::<Vec<_>>();
            if !down.is_empty() {
                assert_eq!(down.len(), 1, "{path}");
                assert_eq!(down[0]["in"], "query", "{path}");
                assert_eq!(down[0]["required"], false, "{path}");
                assert_eq!(
                    down[0]["schema"],
                    json!({"type":"array","items":{"type":"string"}}),
                    "{path}"
                );
                assert!(path.starts_with("/v1/twins/{twin}/"), "{path}");
                let id = op["operationId"].as_str().unwrap();
                assert_eq!(
                    method,
                    if matches!(id, "blastRadius" | "createQuery" | "sweepLinks") {
                        "post"
                    } else {
                        "get"
                    },
                    "{id}"
                );
                assert!(layered.insert(id), "{id}");
            } else if let Some(suffix) = path.strip_prefix("/v1/twins/{twin}/") {
                assert!(unlayered.insert((
                    method.as_str(),
                    suffix,
                    op["operationId"].as_str().unwrap()
                )));
            }
        }
    }
    assert_eq!(
        unlayered,
        BTreeSet::from([
            ("post", "batch", "runBatch"),
            ("get", "config", "getConfigText"),
            ("get", "config/sections", "listConfigSections"),
            ("get", "coverage", "getCoverage"),
            ("get", "sources", "getSourceLines"),
            ("get", "topology", "getTopology")
        ])
    );
    assert_eq!(
        layered,
        BTreeSet::from([
            "blastRadius",
            "runClaim",
            "diffClaim",
            "getImpact",
            "createQuery",
            "getQuery",
            "getStep",
            "runQueryClaim",
            "diffQuery",
            "getPathDrawing",
            "searchTwin",
            "runSuite",
            "sweepLinks",
            "diffTable",
            "exportTable",
            "lpmTable",
            "queryTable",
            "summarizeTable",
            "topTable",
            "uniqueTable"
        ])
    );
    let families: BTreeSet<_> = doc["paths"]
        .as_object()
        .unwrap()
        .keys()
        .filter_map(|path| path.strip_prefix("/v1/twins/{twin}/"))
        .filter_map(|path| path.split('/').next())
        .filter(|family| rsim_api::openapi::takes_layers(&[family]))
        .collect();
    assert_eq!(
        families,
        BTreeSet::from([
            "queries",
            "tables",
            "claims",
            "search",
            "suites",
            "impact",
            "blast-radius",
            "sweep"
        ])
    );
    for (tool, path) in [
        ("blast_radius", "/v1/twins/{twin}/blast-radius"),
        ("sweep", "/v1/twins/{twin}/sweep"),
    ] {
        let op = OPERATIONS.iter().find(|op| op.tool == Some(tool)).unwrap();
        assert_eq!(op.http, Some((Method::Post, path)));
        assert_eq!(doc["paths"][path]["post"]["operationId"], op.id);
    }
}

fn catalog_tools_reject_unknown_arguments_over_http() {
    let s = state(None);
    for (name, invalid) in [
        (
            "list_tables",
            json!({"topology":"leaf-spine", "device":"leaf1"}),
        ),
        ("list_claims", json!({"x":1})),
    ] {
        for (arguments, rejected) in [(json!({}), false), (invalid, true)] {
            let body = json!({"jsonrpc":"2.0", "id":1, "method":"tools/call",
                "params":{"_meta":meta(), "name":name, "arguments":arguments}});
            let response = mcp(
                &s,
                &body,
                &[
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "tools/call"),
                    ("mcp-name", name),
                ],
            );
            let r = &json(&response)["result"];
            assert_eq!(r["isError"], rejected, "{name}");
            if rejected {
                assert_eq!(r["structuredContent"]["error"]["code"], "invalid_query");
            }
        }
    }
}

#[test]
fn query_links_distinguish_expired_ids_at_the_inline_boundary() {
    let s = state(None);
    let restarted = state(None);
    let path = "/v1/twins/builtin.leaf-spine/queries";
    for size in [1024, 1025] {
        let mut body = json!({"mode":"set", "source.ip":"", "destination.ip":"10.2.0.10",
            "network.transport":"tcp", "destination.port":443});
        // Each comma and address takes ten bytes, or eleven for .100.
        let bytes = size + 1 - body.to_string().len();
        let ips = (0..bytes / 10).map(|i| {
            if i < bytes % 10 {
                "10.1.0.100"
            } else {
                "10.1.0.10"
            }
        });
        body["source.ip"] = json!(ips.collect::<Vec<_>>().join(","));
        assert_eq!(body.to_string().len(), size);
        let posted = post(&s, path, &body);
        assert_eq!(posted.status, 303, "{}", json(&posted));
        let loc = posted.header("location").unwrap();
        let id = loc.rsplit('/').next().unwrap();
        assert!(id.starts_with(if size == 1024 { 'q' } else { 'h' }));
        assert_eq!(get(&s, loc).status, 200);
        let other = get(
            &restarted,
            &loc.replace("builtin.leaf-spine", "builtin.nothing"),
        );
        assert_eq!(other.status, 404);
        assert_eq!(json(&other)["code"], "unknown_twin");
        let replay = get(&restarted, loc);
        if size == 1024 {
            assert_eq!(replay.status, 200);
            continue;
        }
        let malformed = get(&restarted, &format!("{path}/h123"));
        for r in [&malformed, &replay] {
            assert_eq!(r.status, 404);
            assert_eq!(json(r)["code"], "no_such_query");
        }
        assert!(
            json(&malformed)["detail"]
                .as_str()
                .unwrap()
                .contains("not a query identifier")
        );
        assert!(
            json(&replay)["detail"]
                .as_str()
                .unwrap()
                .contains("no longer available")
        );
    }
}

#[test]
#[allow(clippy::disallowed_methods)]
fn safe_section_and_rule_diagnostics_reach_http() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-rule-diagnostic");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_triangle_unread(&dir);
    let s = state(Some(dir.display().to_string()));
    let body = json!({
        "ingress":"r1/Ethernet1/3","source.ip":"203.0.113.10","destination.ip":"203.0.113.65",
        "network.transport":"tcp","source.port":40000,"destination.port":22,"reply":false,
    });
    let r = post(&s, "/v1/twins/store/queries", &body);
    assert_eq!(r.status, 303);
    let at = r.header("location").unwrap();
    let answer = json(&get(&s, &format!("{at}?form=full")));
    let step = answer["answer"]["branches"][0]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["function"] == "r1/acl-in/Ethernet1/3")
        .unwrap();
    assert_eq!(step["reason"]["code"], "match_unknown");
    assert!(
        step["reason"]["detail"]
            .as_str()
            .unwrap()
            .contains("address group OFFICE")
    );
    assert!(step["provenance"].to_string().contains("r1/config@"));
    let file = step["provenance"][0]["file"].as_str().unwrap();
    let spans = |rule| json!([{"file":file,"first_line":18,"last_line":18},{"file":file,"first_line":rule,"last_line":rule}]);
    assert_eq!(step["provenance"], spans(27));
    assert_eq!(answer["answer"]["branches"].as_array().unwrap().len(), 1);
    assert_eq!(
        answer["answer"]["branches"][0]["verdict"],
        json!({"kind":"unknown","destination":null,"reason":{"code":"match_unknown","detail":"rule members not known: address group OFFICE, ACL r1:acl:CLIENT-IN rule CLIENT-IN/10, line 27"}})
    );
    let mut sibling = body.clone();
    sibling["network.transport"] = json!("udp");
    let r2 = post(&s, "/v1/twins/store/queries", &sibling);
    assert_eq!(r2.status, 303);
    let udp = json(&get(
        &s,
        &format!("{}?form=full", r2.header("location").unwrap()),
    ));
    let paths = udp["answer"]["branches"].as_array().unwrap();
    assert_eq!(paths.len(), 1);
    assert_eq!(
        paths[0]["verdict"],
        json!({"kind":"deliver","destination":{"device":"r2","endpoint":null},"reason":null})
    );
    let acl = paths[0]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["function"] == "r1/acl-in/Ethernet1/3")
        .unwrap();
    assert_eq!(acl["provenance"], spans(28));
    assert_eq!(acl["reason"]["code"], "permitted");
    assert!(!udp.to_string().contains("PRIVATE-PARSER-MARKER"));
    let id = at.split('/').nth(3).unwrap();
    let table = json(&get(
        &s,
        &format!(
            "/v1/twins/{id}/tables/devices/rows?device=r1&columns=device,collection_state,failed_sections"
        ),
    ));
    assert_eq!(table["rows"], json!([["r1", "partial", ["vlans"]]]));
    assert!(!table.to_string().contains("PRIVATE-PARSER-MARKER"));
    assert!(!answer.to_string().contains("PRIVATE-PARSER-MARKER"));
    drop(s);
    std::fs::remove_dir_all(dir).unwrap();
}

fn topology_filters_reject_unpublished_argument_forms_over_http_mcp() {
    let s = state(None);
    for key in ["devices", "device", "layer", "format", "down", "scenario"] {
        let mut arguments = json!({"topology":"leaf-spine"});
        arguments[key] = if key == "devices" {
            json!(["leaf1"])
        } else {
            json!("leaf1")
        };
        let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"_meta":meta(),"name":"get_topology","arguments":arguments}});
        let r = mcp(
            &s,
            &request,
            &[
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/call"),
                ("mcp-name", "get_topology"),
            ],
        );
        assert_eq!(r.status, 200);
        let result = &json(&r)["result"];
        assert_eq!(result["isError"], key != "devices", "{key} {result}");
        if key != "devices" {
            assert_eq!(
                result["structuredContent"]["error"]["code"],
                "invalid_query"
            );
        }
    }
}

#[test]
#[allow(clippy::disallowed_methods)]
fn sweep_previews_and_refuses_before_execution_over_http_and_http_mcp() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "api-sweep-contract-{}",
        u64::from_le_bytes(fixture_store::random())
    ));
    fixture_store::write_sweep_links(&dir);
    let s = state(Some(dir.display().to_string()));
    let start = get(&s, "/v1/twins/store");
    assert_eq!(start.status, 307);
    let path = format!("{}/sweep", start.header("location").unwrap());
    for c in fixture_store::sweep_cases(16, 32) {
        let mut body = json!({"unit":c.unit, "preview":c.preview,"ingress":c.ingress(),
            "source.ip":"203.0.113.10","destination.ip":"203.0.113.74","network.transport":"tcp","destination.port":"22"});
        if c.scope {
            body["links"] = json!(["r1:port-channel10"]);
        }
        if let Some(n) = c.depth {
            body["depth"] = json!(n);
        }
        if let Some(n) = c.members {
            body["members"] = json!(n);
        }
        let rest = post(&s, &path, &body);
        let value = json(&rest);
        assert_eq!(
            rest.status,
            if c.expected.is_err() { 422 } else { 200 },
            "{body} {value}"
        );
        body["topology"] = json!("store");
        let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"_meta":meta(),"name":"sweep","arguments":body}});
        let r = mcp(
            &s,
            &request,
            &[
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/call"),
                ("mcp-name", "sweep"),
            ],
        );
        assert_eq!(r.status, 200);
        let rpc = &json(&r)["result"];
        assert_eq!(rpc["isError"], c.expected.is_err(), "{body} {rpc}");
        let result = &rpc["structuredContent"];
        match c.expected {
            Err(why) => {
                assert_eq!(rpc["isError"], true);
                assert!(result.get("members").is_none());
                assert!(result.get("completion").is_none());
                for problem in [&value, &result["error"]] {
                    assert_eq!(problem["code"], "invalid_query", "{body} {problem}");
                    assert!(
                        problem["detail"].as_str().unwrap().contains(&why),
                        "{body} {problem}"
                    );
                    assert!(problem.get("members").is_none());
                    assert!(problem.get("completion").is_none());
                }
            }
            Ok(count) => {
                for v in [&value, result] {
                    let rows = v["members"].as_array().unwrap();
                    if c.preview {
                        assert!(rows.is_empty());
                        assert_eq!(v["combinations"], count, "{body} {v}");
                    } else {
                        assert_eq!(rows.len(), count);
                        assert_eq!(
                            v["completion"],
                            json!({"requested":count,"completed":count,"incomplete":0,"refused":0})
                        );
                        let interface = if c.depth == Some(2) {
                            "Ethernet1/4"
                        } else {
                            "port-channel10"
                        };
                        for row in rows {
                            assert_eq!(row["result"], "unknown", "{body}");
                            assert_eq!(row["layer"], format!("link-down r1:{interface}"));
                            assert_eq!(row["far"], json!([format!("r2:{interface}")]));
                            assert_eq!(row["changed_total"], 0);
                            assert_eq!(row["paths"], json!({"added":0,"removed":0,"changed":0}));
                        }
                        if c.depth == Some(2) {
                            assert_eq!(
                                rows[0]["layers"],
                                json!(["link-down r1:Ethernet1/4", "link-down r1:Ethernet1/5"])
                            );
                        }
                    }
                }
            }
        }
    }
    drop(s);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn seven_physical_links_give_exactly_21_pairs_or_a_whole_request_refusal() {
    let (root, _) = fixture_store::temporary();
    let dir = root.path().join("separate-ports");
    fixture_store::write_sweep_links(&dir);
    let s = state(Some(dir.display().to_string()));
    let start = get(&s, "/v1/twins/store");
    let path = format!("{}/sweep", start.header("location").unwrap());
    // Omit both members of the port channel. The other seven cables
    // have reciprocal discovery, with matching numbers at the two ends.
    let links: Vec<_> = (6..=12).map(|p| format!("r1:Ethernet1/{p}")).collect();
    let mut body = json!({
        "unit":"physical", "links":links, "depth":2, "preview":true,
        "ingress":"r1/Ethernet1/3", "source.ip":"203.0.113.10",
        "destination.ip":"203.0.113.74", "network.transport":"tcp",
        "source.port":"40000", "destination.port":"22", "tcp_flags":"syn", "reply":true
    });
    let preview = post(&s, &path, &body);
    assert_eq!(preview.status, 200, "{}", json(&preview));
    assert_eq!(json(&preview)["combinations"], 21);
    assert_eq!(json(&preview)["members"], json!([]));
    body["preview"] = json!(false);
    for (limit, expected) in [(None, 16), (Some(20), 20)] {
        if let Some(n) = limit {
            body["members"] = json!(n);
        }
        let response = post(&s, &path, &body);
        let issue = json(&response);
        assert_eq!(response.status, 422, "{issue}");
        assert_eq!(issue["code"], "invalid_query");
        assert!(
            issue["detail"]
                .as_str()
                .unwrap()
                .contains(&format!("21 combinations, and the limit is {expected}"))
        );
        assert!(issue.get("members").is_none());
    }

    body["members"] = json!(21);
    let response = post(&s, &path, &body);
    let output = json(&response);
    assert_eq!(response.status, 200, "{output}");
    let rows = output["members"].as_array().unwrap();
    assert_eq!(rows.len(), 21);
    assert_eq!(
        output["completion"],
        json!({"requested":21,"completed":21,"incomplete":0,"refused":0})
    );
    let mut links = links;
    links.sort();
    let mut ordinal = 0;
    let mut expected = BTreeSet::new();
    for (i, a) in links.iter().enumerate() {
        for b in &links[i + 1..] {
            let row = &rows[ordinal];
            assert_eq!(
                row["layers"],
                json!([format!("link-down {a}"), format!("link-down {b}")]),
                "pair {ordinal}"
            );
            assert_eq!(row["layer"], format!("link-down {a}"));
            assert_eq!(row["far"], json!([a.replacen("r1:", "r2:", 1)]));
            assert_eq!(row["result"], "unknown", "pair {ordinal}");
            assert_eq!(row["changed_total"], 0);
            assert_eq!(row["paths"], json!({"added":0,"removed":0,"changed":0}));
            ordinal += 1;
            expected.insert(BTreeSet::from([
                format!("link-down {a}"),
                format!("link-down {b}"),
            ]));
        }
    }
    for row in rows {
        assert_ne!(row["result"], "refused", "{row}");
        let layers = row["layers"].as_array().unwrap();
        assert_eq!(layers.len(), 2);
        let pair: BTreeSet<_> = layers
            .iter()
            .map(|l| l.as_str().unwrap().to_owned())
            .collect();
        assert!(
            expected.remove(&pair),
            "unexpected or repeated pair {pair:?}"
        );
    }
    assert!(expected.is_empty());
}

#[test]
fn mac_cells_follow_the_snapshot_of_the_neighbour_read() {
    let (_root, dir) = fixture_store::temporary();
    for (i, failed) in [None, Some("neighbours"), None].into_iter().enumerate() {
        fixture_store::write_join_snapshot(&dir, failed);
        let s = state(Some(dir.display().to_string()));
        let alias = get(&s, "/v1/twins/store/tables/mac/rows");
        let result = json(&get(&s, alias.header("location").unwrap()));
        let col = |field: &str| {
            result["columns"]
                .as_array()
                .unwrap()
                .iter()
                .position(|v| v == field)
                .unwrap()
        };
        let id = format!("snapshot-2026-11-22-14051{}", 3 + i);
        assert_eq!(result["twin"]["id"], id);
        assert_eq!(
            alias.header("location").unwrap(),
            format!("/v1/twins/{id}/tables/mac/rows")
        );
        let selected = result["rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r[col("mac")] == "02:00:00:00:00:10")
            .collect::<Vec<_>>();
        assert_eq!(selected.len(), 1);
        let row = selected[0];
        assert_eq!(row[col("device")], "r1");
        assert_eq!(row[col("vlan")], 10);
        assert_eq!(row[col("port")], "eth0.10");
        assert_eq!(row[col("kind")], "dynamic");
        assert_eq!(
            row[col("ip")],
            if failed.is_some() {
                Value::Null
            } else {
                json!(["198.51.100.10"])
            }
        );
        assert_eq!(
            row[col("ip_reason")],
            if failed.is_some() {
                json!("not_found")
            } else {
                Value::Null
            }
        );
    }
}

#[test]
fn a_missing_named_peer_is_an_explicit_gap_in_the_claim_response() {
    let service = state(None);
    let response = json(&get(
        &service,
        "/v1/twins/builtin.leaf-spine/claims/bgp-peers-up?device=leaf1,missing,missing",
    ));
    assert_eq!(response["result"], "unknown", "{response}");
    assert_eq!(response["counts"]["unknown"], 1);
    assert_eq!(response["evidence"][0]["subject"], "missing");
    assert_eq!(response["evidence"][0]["reason"], "not_in_twin");
    assert_eq!(response["evidence"].as_array().unwrap().len(), 1);
    assert_eq!(
        response["counts"],
        json!({"confirmed":0,"refuted":0,"unknown":1})
    );
    let corrected = get(
        &service,
        "/v1/twins/builtin.leaf-spine/claims/bgp-peers-up?device=leaf1",
    );
    assert_eq!(corrected.status, 200);
    let corrected = json(&corrected);
    assert_eq!(corrected["scope"], "devices");
    assert_eq!(
        corrected["counts"],
        json!({"confirmed":0,"refuted":0,"unknown":0})
    );
    assert_eq!(corrected["evidence"], json!([]));
    assert_eq!(corrected["result"], "unknown");
    assert_eq!(corrected["detail"], "no BGP neighbour in scope");
}
