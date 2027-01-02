//! The named scenarios of the REST API: the scenario routes, the twins of
//! the revisions, the layer conflicts, the rebase and the scenario tools
//! of the MCP transport.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_cli::scenarios::Scenarios;
use rsim_contract::twin::snapshot_name;
use serde_json::{Value, json};

use rsim_test_support::fixture_store;

const PORT: u16 = 8787;

/// A data folder with the triangle store and an empty scenario folder
/// beside it.
#[allow(clippy::disallowed_methods)]
fn folders(tag: &str) -> (PathBuf, PathBuf) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rsim-api-named-{tag}"));
    let _ = std::fs::remove_dir_all(&root);
    let (data, scenarios) = (root.join("data"), root.join("scenarios"));
    fixture_store::write_triangle(&data);
    (data, scenarios)
}

fn state(data: &Path, scenarios: &Path) -> State {
    let data = data.display().to_string();
    let named = Scenarios::open(&scenarios.display().to_string(), Some(&data)).unwrap();
    State::new(Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: Some(data),
        allow_origins: Vec::new(),
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    })
    .with_scenarios(named)
}

fn send(
    s: &State,
    method: &str,
    path: &str,
    body: Option<&Value>,
    headers: &[(&str, &str)],
) -> Response {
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
    for (k, v) in headers {
        r.headers.insert((*k).to_string(), (*v).to_string());
    }
    handle(s, &r)
}

fn get(s: &State, path: &str) -> Response {
    send(s, "GET", path, None, &[])
}

fn post(s: &State, path: &str, body: &Value) -> Response {
    send(s, "POST", path, Some(body), &[])
}

fn json(r: &Response) -> Value {
    serde_json::from_slice(&r.body)
        .unwrap_or_else(|e| panic!("{e}: {:?}", String::from_utf8_lossy(&r.body)))
}

/// The JSON of a response with the status `status`.
fn expect(r: Response, status: u16) -> Value {
    assert_eq!(r.status, status, "{}", String::from_utf8_lossy(&r.body));
    json(&r)
}

fn state_layer(text: &str) -> Value {
    json!({"edits": [{"kind": "state", "text": text}]})
}

fn snippet(device: &str, text: &str) -> Value {
    json!({"kind": "merge-snippet", "device": device, "section": "config", "text": text})
}

pub(super) fn triangle_query(destination: &str) -> Value {
    json!({
        "ingress":"r1/Ethernet1/3", "source.ip":"203.0.113.10", "destination.ip":destination,
        "network.transport":"tcp","source.port":40000,"destination.port":22,"reply":false
    })
}

/// The triangle has no link to host .74. Check its actual output interface
/// and separately prove delivery to the address of r2 on that same LAN.
pub(super) fn triangle_paths(
    twin: &str,
    mut run: impl FnMut(&str) -> Value,
) -> (Vec<String>, String) {
    let devices = |v: &Value, delivered: bool| {
        assert_eq!(v["twin"]["id"], twin);
        let branches = v["answer"]["branches"].as_array().unwrap();
        assert_eq!(branches.len(), 1, "{v:#}");
        assert!(v["answer"]["branches_cut"].is_null());
        let branch = &branches[0];
        let steps = branch["steps"].as_array().unwrap();
        let last = steps.last().unwrap();
        if delivered {
            assert_eq!(
                branch["verdict"],
                json!({"kind":"deliver","destination":{"device":"r2","endpoint":null},"reason":null})
            );
            assert_eq!(last["function"], "r2/deliver");
            assert_eq!(last["outcome"]["kind"], "deliver");
            assert_eq!(last["outcome"]["destination"]["device"], "r2");
        } else {
            assert_eq!(
                branch["verdict"],
                json!({"kind":"unknown","destination":null,
                "reason":{"code":"no_link","detail":"no link on interface Ethernet1/3"}})
            );
            assert_eq!(last["function"], "r2/out/Ethernet1/3");
            assert_eq!(last["outcome"]["kind"], "unknown");
        }
        let mut path: Vec<_> = steps
            .iter()
            .map(|step| {
                let device = step["function"]
                    .as_str()
                    .unwrap()
                    .split_once('/')
                    .unwrap()
                    .0;
                assert_eq!(step["device"], device);
                device.to_string()
            })
            .collect();
        path.dedup();
        path
    };
    let host = run("203.0.113.74");
    let path = devices(&host, false);
    assert_eq!(devices(&run("203.0.113.65"), true), path);
    (path, host.to_string())
}

fn path_devices(s: &State, twin: &str) -> (Vec<String>, String) {
    triangle_paths(twin, |destination| {
        let r = post(
            s,
            &format!("/v1/twins/{twin}/queries"),
            &triangle_query(destination),
        );
        assert_eq!(r.status, 303, "{}", String::from_utf8_lossy(&r.body));
        let location = r.header("location").unwrap();
        assert!(
            location.starts_with(&format!("/v1/twins/{twin}/queries/")),
            "{location}"
        );
        expect(get(s, &format!("{location}?form=full")), 200)
    })
}

/// Each file below `dir` with its bytes.
#[allow(clippy::disallowed_methods)]
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p);
            } else {
                out.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    out
}

fn etag(scenario: &Value, layer: usize) -> String {
    scenario["layers"][layer - 1]["etag"]
        .as_str()
        .unwrap()
        .to_string()
}

/// A text of a secret line of a config edit.
const MARK: &str = "secret-marker-7f3";
/// A text of a line of a config edit that is not a secret.
const PLAIN: &str = "plain-marker-9c1";

#[test]
fn a_scenario_has_layers_toggles_revisions_a_revert_and_a_clone() {
    let (data, folder) = folders("crud");
    let s = state(&data, &folder);
    let before = files(&data);
    let base = snapshot_name(fixture_store::TIME);
    let mut bodies = Vec::new();
    let mut keep = |v: &Value| bodies.push(v.to_string());

    let list = expect(get(&s, "/v1/scenarios"), 200);
    assert_eq!(list["scenarios"], json!([]));
    let r = post(&s, "/v1/scenarios", &json!({"name": "dc-move"}));
    assert_eq!(r.header("location"), Some("/v1/scenarios/dc-move"));
    let v = expect(r, 201);
    keep(&v);
    assert_eq!(v["kind"], "scenario");
    assert_eq!((&v["base"], &v["revision"]), (&json!(base), &json!("r1")));
    assert_eq!(v["revisions"][0]["author"], "rsim-api");
    let empty = v["twin"]["id"].as_str().unwrap().to_string();
    assert!(empty.starts_with(&format!("{base}~dc-move~")), "{empty}");
    assert_eq!(path_devices(&s, &empty).0, ["r1", "r2"]);
    let again = post(&s, "/v1/scenarios", &json!({"name": "dc-move"}));
    assert_eq!(expect(again, 409)["code"], "scenario_exists");
    let bad = post(&s, "/v1/scenarios", &json!({"name": "Not A Name"}));
    assert_eq!(expect(bad, 422)["code"], "invalid_query");

    // A layer with one edit.
    let mut layer = state_layer("link-down r1:Ethernet1/1");
    layer["title"] = json!("drain the link to r2");
    let r = post(&s, "/v1/scenarios/dc-move/layers", &layer);
    assert_eq!(r.header("location"), Some("/v1/scenarios/dc-move/layers/1"));
    let v = expect(r, 201);
    keep(&v);
    assert_eq!(v["revision"], "r2");
    assert_eq!(v["layers"][0]["title"], "drain the link to r2");
    assert_eq!(v["layers"][0]["edits"], json!(["link-down r1:Ethernet1/1"]));
    assert_eq!(v["previews"], json!([]));
    let down = v["twin"]["id"].as_str().unwrap().to_string();
    assert_ne!(down, empty);
    let (path, answer) = path_devices(&s, &down);
    assert_eq!(path, ["r1", "r3", "r2"]);
    assert!(
        answer.contains("layer 1: link-down r1:Ethernet1/1"),
        "{answer}"
    );
    // The twin of the older revision still answers.
    assert_eq!(path_devices(&s, &empty).0, ["r1", "r2"]);

    // A layer with an edit on each of 2 devices.
    let cost = |d: &str| {
        let text = format!(
            "snmp-server community {MARK} group network-operator\ninterface Ethernet1/1\n  description {PLAIN}\n  ip ospf cost 100\n"
        );
        snippet(d, &text)
    };
    let layer = json!({"title": "cost", "enabled": false, "edits": [cost("r1"), cost("r2")]});
    let v = expect(post(&s, "/v1/scenarios/dc-move/layers", &layer), 201);
    keep(&v);
    assert_eq!(v["layers"][1]["enabled"], false);
    assert_eq!(v["twin"]["id"], down.as_str());
    assert_eq!(v["previews"], json!([]));
    // The toggle of the layers: the layer 1 off and the layer 2 on.
    let off = json!({"enabled": false});
    let r = send(
        &s,
        "PATCH",
        "/v1/scenarios/dc-move/layers/1",
        Some(&off),
        &[],
    );
    assert_eq!(expect(r, 428)["code"], "precondition_required");
    let r = send(
        &s,
        "PATCH",
        "/v1/scenarios/dc-move/layers/1",
        Some(&off),
        &[("if-match", "\"x.1\"")],
    );
    assert_eq!(expect(r, 412)["code"], "twin_changed");
    let tag = etag(&v, 1);
    let r = send(
        &s,
        "PATCH",
        "/v1/scenarios/dc-move/layers/1",
        Some(&off),
        &[("if-match", &tag)],
    );
    let v = expect(r, 200);
    keep(&v);
    assert_eq!(v["twin"]["id"], empty.as_str());
    assert_eq!(v["revisions"][3]["action"], "disable layer 1");
    assert_eq!(path_devices(&s, &empty).0, ["r1", "r2"]);
    // The ETag of the layer before the change is refused.
    let r = send(
        &s,
        "PATCH",
        "/v1/scenarios/dc-move/layers/1",
        Some(&off),
        &[("if-match", &tag)],
    );
    assert_eq!(expect(r, 412)["code"], "twin_changed");
    let on = json!({"enabled": true});
    let tag = etag(&v, 2);
    let r = send(
        &s,
        "PATCH",
        "/v1/scenarios/dc-move/layers/2",
        Some(&on),
        &[("if-match", &tag)],
    );
    let v = expect(r, 200);
    keep(&v);
    let previews = v["previews"].as_array().unwrap();
    assert_eq!(previews.len(), 2, "{v:#}");
    assert_eq!(
        (&previews[0]["layer"], &previews[0]["edit"]),
        (&json!(2), &json!(1))
    );
    assert_eq!(
        (&previews[1]["device"], &previews[1]["edit"]),
        (&json!("r2"), &json!(2))
    );
    assert!(
        previews[0]["impact_domains"]
            .as_array()
            .unwrap()
            .contains(&json!("igp"))
    );
    let cost_twin = v["twin"]["id"].as_str().unwrap().to_string();
    let (path, answer) = path_devices(&s, &cost_twin);
    assert_eq!(path, ["r1", "r3", "r2"]);
    assert!(
        answer.contains("layer 2.1: merge-snippet r1/config"),
        "{answer}"
    );
    assert!(!answer.contains(MARK) && !answer.contains(PLAIN));

    // The difference of the query between 2 revisions.
    let body = json!({
        "ingress": "r1/Ethernet1/3",
        "source.ip": "203.0.113.10",
        "destination.ip": "203.0.113.74",
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 22,
        "reply": false
    });
    let r = post(&s, &format!("/v1/twins/{cost_twin}/queries"), &body);
    let at = r.header("location").unwrap().to_string();
    let d = expect(get(&s, &format!("{at}/diff?against={empty}")), 200);
    assert_eq!(d["against"]["id"], empty.as_str(), "{d:#}");

    // A revert to the revision with the link-down layer, and to no layer.
    let r = post(
        &s,
        "/v1/scenarios/dc-move/revert",
        &json!({"revision": "r2"}),
    );
    let v = expect(r, 200);
    keep(&v);
    assert_eq!(v["revision"], "r6");
    assert_eq!(v["twin"]["id"], down.as_str());
    assert_eq!(v["layers"].as_array().unwrap().len(), 1);
    assert_eq!(v["revisions"].as_array().unwrap().len(), 6);
    assert_eq!(path_devices(&s, &down).0, ["r1", "r3", "r2"]);
    let at = expect(get(&s, "/v1/scenarios/dc-move?revision=r5"), 200);
    assert_eq!(at["twin"]["id"], cost_twin.as_str());
    assert_eq!(path_devices(&s, &cost_twin).0, ["r1", "r3", "r2"]);
    assert_eq!(at["revisions"].as_array().unwrap().len(), 5);
    let r = get(&s, "/v1/scenarios/dc-move?revision=r9");
    assert_eq!(expect(r, 422)["code"], "invalid_query");

    // A clone of the revision with the cost layer.
    let r = post(
        &s,
        "/v1/scenarios/dc-move/clone",
        &json!({"name": "dc-move-b", "revision": "r5"}),
    );
    assert_eq!(r.header("location"), Some("/v1/scenarios/dc-move-b"));
    let c = expect(r, 201);
    keep(&c);
    assert_eq!(c["revisions"][0]["action"], "clone of dc-move r5");
    let clone_twin = c["twin"]["id"].as_str().unwrap().to_string();
    assert_ne!(clone_twin, cost_twin);
    assert_eq!(path_devices(&s, &clone_twin).0, ["r1", "r3", "r2"]);

    // The removal of a layer.
    let tag = etag(&v, 1);
    let r = send(&s, "DELETE", "/v1/scenarios/dc-move/layers/1", None, &[]);
    assert_eq!(expect(r, 428)["code"], "precondition_required");
    let r = send(
        &s,
        "DELETE",
        "/v1/scenarios/dc-move/layers/1",
        None,
        &[("if-match", &tag)],
    );
    let v = expect(r, 200);
    keep(&v);
    assert_eq!(v["layers"], json!([]));
    assert_eq!(v["twin"]["id"], empty.as_str());

    let list = expect(get(&s, "/v1/scenarios"), 200);
    keep(&list);
    let names: Vec<&str> = list["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["scenario"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["dc-move", "dc-move-b"]);
    assert_eq!(
        expect(get(&s, "/v1/scenarios/none"), 404)["code"],
        "unknown_scenario"
    );
    let r = post(
        &s,
        "/v1/scenarios/none/layers",
        &state_layer("device-down r3"),
    );
    assert_eq!(expect(r, 404)["code"], "unknown_scenario");
    let unknown = format!("{base}~dc-move~0123456789ab");
    let r = get(&s, &format!("/v1/twins/{unknown}/tables/devices/rows"));
    assert_eq!(expect(r, 404)["code"], "unknown_twin");
    // A scenario twin takes no layer of an unnamed scenario.
    let r = get(
        &s,
        &format!("/v1/twins/{down}/tables/fib/rows?down=r1:Ethernet1/2"),
    );
    assert_eq!(expect(r, 422)["code"], "invalid_query");

    // No response has a secret of a config edit. A stanza key of an edit
    // is only in the previews. The store has the bytes of the start.
    assert!(bodies.iter().all(|b| !b.contains(MARK)));
    let mut in_previews = 0;
    for b in &bodies {
        let mut v: Value = serde_json::from_str(b).unwrap();
        let previews = v.as_object_mut().unwrap().remove("previews");
        assert!(!v.to_string().contains(PLAIN), "{v:#}");
        in_previews += usize::from(previews.is_some_and(|p| p.to_string().contains(PLAIN)));
    }
    assert!(in_previews > 0);
    assert_eq!(files(&data), before);
    let written: Vec<String> = files(&folder)
        .keys()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json"))
        .collect();
    assert_eq!(written, ["dc-move-b.json", "dc-move.json"]);
}

#[test]
fn one_idempotency_key_writes_one_revision() {
    let (data, folder) = folders("key");
    let s = state(&data, &folder);
    let key = [("idempotency-key", "k-1")];
    let create = json!({"name": "a"});
    let first = send(&s, "POST", "/v1/scenarios", Some(&create), &key);
    assert_eq!(first.status, 201);
    let again = send(&s, "POST", "/v1/scenarios", Some(&create), &key);
    assert_eq!((again.status, &again.body), (201, &first.body));
    let layer = state_layer("link-down r1:Ethernet1/1");
    let key = [("idempotency-key", "k-2")];
    let first = send(&s, "POST", "/v1/scenarios/a/layers", Some(&layer), &key);
    assert_eq!(
        first.status,
        201,
        "{}",
        String::from_utf8_lossy(&first.body)
    );
    // Another write, then the first request again.
    let other = post(&s, "/v1/scenarios/a/layers", &state_layer("device-down r3"));
    assert_eq!(expect(other, 201)["revision"], "r3");
    let again = send(&s, "POST", "/v1/scenarios/a/layers", Some(&layer), &key);
    assert_eq!((again.status, &again.body), (201, &first.body));
    assert_eq!(again.header("location"), Some("/v1/scenarios/a/layers/1"));
    let v = expect(get(&s, "/v1/scenarios/a"), 200);
    assert_eq!(v["revisions"].as_array().unwrap().len(), 3);
    // The key with another body is refused.
    let r = send(
        &s,
        "POST",
        "/v1/scenarios/a/layers",
        Some(&state_layer("device-down r2")),
        &key,
    );
    assert_eq!(expect(r, 422)["code"], "invalid_query");
    let r = send(
        &s,
        "POST",
        "/v1/scenarios/a/revert",
        Some(&json!({"revision": "r1"})),
        &[("idempotency-key", "k-3")],
    );
    let first = expect(r, 200);
    let r = send(
        &s,
        "POST",
        "/v1/scenarios/a/revert",
        Some(&json!({"revision": "r1"})),
        &[("idempotency-key", "k-3")],
    );
    assert_eq!(expect(r, 200), first);
    let v = expect(get(&s, "/v1/scenarios/a"), 200);
    assert_eq!(v["revisions"].as_array().unwrap().len(), 4);
}

#[test]
fn a_layer_that_the_base_refuses_is_a_layer_conflict_and_writes_no_revision() {
    let (data, folder) = folders("conflict");
    let s = state(&data, &folder);
    expect(post(&s, "/v1/scenarios", &json!({"name": "a"})), 201);
    let file = || std::fs::read(folder.join("a.json")).unwrap();
    let start = file();
    for (layer, at) in [
        (state_layer("link-down r1:Ethernet9/9"), "layer 1: "),
        (state_layer("device-down r9"), "layer 1: "),
        (
            json!({"edits": [
                {"kind": "state", "text": "link-down r1:Ethernet1/1"},
                {"kind": "replace-section", "device": "r1", "section": "config",
                 "base_hash": "00", "text": "hostname r1\n"}
            ]}),
            "layer 1.2: ",
        ),
    ] {
        let p = expect(post(&s, "/v1/scenarios/a/layers", &layer), 409);
        assert_eq!(p["code"], "layer_conflict", "{p:#}");
        assert!(p["detail"].as_str().unwrap().starts_with(at), "{p:#}");
    }
    assert_eq!(file(), start);
    // A text that is not a layer is not a conflict.
    let r = post(&s, "/v1/scenarios/a/layers", &state_layer("link-down r1"));
    assert_eq!(expect(r, 422)["code"], "invalid_query");
    let r = post(&s, "/v1/scenarios/a/layers", &json!({"edits": []}));
    assert_eq!(expect(r, 422)["code"], "invalid_query");
    let r = post(
        &s,
        "/v1/scenarios/a/layers",
        &json!({"edits": [{"kind": "other"}]}),
    );
    assert_eq!(expect(r, 422)["code"], "invalid_body");

    // The layer 2 removes a stanza that the layer 1 adds. With the layer 1
    // off, the layer 2 has no stanza to remove.
    let add = json!({"edits": [snippet("r1", "interface loopback7\n  description x\n")]});
    let v = expect(post(&s, "/v1/scenarios/a/layers", &add), 201);
    let tag = etag(&v, 1);
    let remove = json!({"edits": [{
        "kind": "patch-stanza", "device": "r1", "section": "config",
        "path": [{"key": "interface loopback7"}], "op": "delete"
    }]});
    expect(post(&s, "/v1/scenarios/a/layers", &remove), 201);
    let before = file();
    let off = json!({"enabled": false});
    let r = send(
        &s,
        "PATCH",
        "/v1/scenarios/a/layers/1",
        Some(&off),
        &[("if-match", &tag)],
    );
    let p = expect(r, 409);
    assert_eq!(p["code"], "layer_conflict");
    assert!(
        p["detail"].as_str().unwrap().starts_with("layer 2: "),
        "{p:#}"
    );
    let r = send(
        &s,
        "DELETE",
        "/v1/scenarios/a/layers/1",
        None,
        &[("if-match", &tag)],
    );
    assert_eq!(expect(r, 409)["code"], "layer_conflict");
    assert_eq!(file(), before);
}

#[test]
fn a_rebase_checks_each_layer_on_the_new_base_and_an_old_base_is_gone() {
    let (data, folder) = folders("rebase");
    let s = state(&data, &folder);
    let first = snapshot_name(fixture_store::TIME);
    expect(post(&s, "/v1/scenarios", &json!({"name": "a"})), 201);
    let mut config = fixture_store::triangle_config("r1");
    config.push_str("interface loopback9\n  description candidate\n");
    let hash = fixture_store::config_hash(&data, "r1");
    let layer = json!({"edits": [{
        "kind": "replace-section", "device": "r1", "section": "config",
        "base_hash": hash, "text": config
    }]});
    let v = expect(post(&s, "/v1/scenarios/a/layers", &layer), 201);
    assert_eq!(
        v["previews"][0]["stanzas_added"],
        json!([["interface loopback9"]])
    );
    let pinned = v["twin"]["id"].as_str().unwrap().to_string();

    // A newer snapshot with another config of r1. The scenario keeps its
    // base.
    let time = fixture_store::write_triangle_config(&data, "r1", "interface loopback8\n");
    let second = snapshot_name(time);
    assert_eq!(get(&s, "/v1/twins/store").status, 307);
    s.wait_store();
    let v = expect(get(&s, "/v1/scenarios/a"), 200);
    assert_eq!(v["base"], first.as_str());
    assert_eq!(
        get(&s, &format!("/v1/twins/{pinned}/tables/devices/rows")).status,
        200
    );
    // A new scenario has the newest snapshot as its base.
    let n = expect(post(&s, "/v1/scenarios", &json!({"name": "n"})), 201);
    assert_eq!(n["base"], second.as_str());

    // The rebase is refused with the base hash of the old base.
    let before = std::fs::read(folder.join("a.json")).unwrap();
    let r = send(
        &s,
        "PATCH",
        "/v1/scenarios/a",
        Some(&json!({"base": second})),
        &[],
    );
    let p = expect(r, 409);
    assert_eq!(p["code"], "layer_conflict");
    assert!(
        p["detail"].as_str().unwrap().starts_with("layer 1: "),
        "{p:#}"
    );
    assert_eq!(std::fs::read(folder.join("a.json")).unwrap(), before);
    let r = send(
        &s,
        "PATCH",
        "/v1/scenarios/a",
        Some(&json!({"base": "snapshot-2020-01-01-000000"})),
        &[],
    );
    assert_eq!(expect(r, 410)["code"], "snapshot_replaced");
    let new_hash = fixture_store::config_hash(&data, "r1");
    assert_ne!(new_hash, hash);
    let body = json!({
        "base": second,
        "base_hashes": [{"layer": 1, "edit": 1, "base_hash": new_hash}]
    });
    let v = expect(send(&s, "PATCH", "/v1/scenarios/a", Some(&body), &[]), 200);
    assert_eq!(v["base"], second.as_str());
    assert_eq!(v["revisions"][2]["action"], format!("rebase to {second}"));
    let rebased = v["twin"]["id"].as_str().unwrap().to_string();
    assert!(rebased.starts_with(&format!("{second}~a~")), "{rebased}");
    assert_eq!(
        get(&s, &format!("/v1/twins/{rebased}/tables/devices/rows")).status,
        200
    );

    // A third snapshot: the server holds the snapshots 2 and 3, and the
    // twin of the revision on the snapshot 1 is gone.
    let time = fixture_store::write_triangle_config(&data, "r2", "interface loopback8\n");
    let third = snapshot_name(time);
    assert_eq!(get(&s, "/v1/twins/store").status, 307);
    s.wait_store();
    let p = expect(
        get(&s, &format!("/v1/twins/{pinned}/tables/devices/rows")),
        410,
    );
    assert_eq!(p["code"], "snapshot_replaced");
    assert!(p["detail"].as_str().unwrap().ends_with(&third), "{p:#}");
    let r = post(&s, "/v1/scenarios/a/revert", &json!({"revision": "r2"}));
    assert_eq!(expect(r, 410)["code"], "snapshot_replaced");
    assert_eq!(
        get(&s, &format!("/v1/twins/{rebased}/tables/devices/rows")).status,
        200
    );
}

fn mcp_call(s: &State, name: &str, arguments: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments, "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "rsim-test", "version": "1"}
        }}
    });
    let headers = [
        ("mcp-protocol-version", "2026-07-28"),
        ("mcp-method", "tools/call"),
        ("mcp-name", name),
    ];
    let r = send(s, "POST", "/mcp", Some(&body), &headers);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    json(&r)["result"].clone()
}

#[test]
fn disabled_revisions_share_a_model_but_keep_their_own_comparison_view() {
    let (data, folder) = folders("comparison-views");
    let s = state(&data, &folder);
    let create = expect(post(&s, "/v1/scenarios", &json!({"name":"hold"})), 201);
    let id = create["twin"]["id"].as_str().unwrap();
    let path = format!("/v1/twins/{id}");
    let query = json!({"ingress":"r1/Ethernet1/3", "source.ip":"203.0.113.10",
        "destination.ip":"203.0.113.74","network.transport":"tcp","destination.port":"22"});
    let mut preview = query.clone();
    preview["depth"] = json!(2);
    preview["preview"] = json!(true);
    let first = expect(post(&s, &format!("{path}/sweep"), &preview), 200);
    assert_eq!(first["combinations"], 3);
    assert!(first["members"].as_array().unwrap().is_empty());
    assert!(first.get("completion").is_none());
    assert_eq!(first["scenario_view"]["revision"], "r1");
    assert_eq!(first["scenario_view"]["disabled_layers"], json!([]));

    let mut layer = state_layer("link-down r1:Ethernet1/1");
    layer["enabled"] = json!(false);
    let second = expect(post(&s, "/v1/scenarios/hold/layers", &layer), 201);
    assert_eq!(second["twin"], create["twin"]);
    let mixed = post(&s, &format!("{path}/sweep?down=r1:Ethernet1/1"), &preview);
    assert_eq!(mixed.status, 422);
    let expected = json!({"scenario":"hold","revision":"r2","origin":"workspace",
        "layers_total":1,"disabled_layers":[1]});
    for (endpoint, tool, body) in [
        ("sweep", "sweep", &preview),
        ("blast-radius", "blast_radius", &query),
    ] {
        let rest = expect(post(&s, &format!("{path}/{endpoint}"), body), 200);
        assert_eq!(rest["scenario_view"], expected);
        assert_eq!(rest["twin"], second["twin"]);
        let mut args = body.clone();
        args["scenario"] = json!("hold");
        args["topology"] = json!("store");
        let call = mcp_call(&s, tool, args);
        assert_eq!(call["isError"], false, "{call}");
        let rpc = &call["structuredContent"];
        assert_eq!(rpc["scenario_view"], expected);
        assert_eq!(rpc["twin"], second["twin"]);
        if tool == "sweep" {
            assert_eq!(rpc["combinations"], 3);
            assert!(rpc.get("completion").is_none());
        } else {
            assert_eq!(rpc["changed_total"], 0);
            assert_eq!(rest["changed_total"], 0);
        }
    }

    // A changed head gets a different twin. Resolving the earlier twin
    // must use the newest matching historical revision, including its slots.
    let third = expect(
        post(
            &s,
            "/v1/scenarios/hold/layers",
            &state_layer("link-down r1:Ethernet1/1"),
        ),
        201,
    );
    let changed = third["twin"]["id"].as_str().unwrap();
    assert_ne!(changed, id);
    let radius = expect(
        post(
            &s,
            &format!("/v1/twins/{changed}/blast-radius?against={id}"),
            &query,
        ),
        200,
    );
    assert_eq!(radius["scenario_view"]["revision"], "r3");
    assert_eq!(radius["against_view"], expected);
    assert_eq!(radius["against"], second["twin"]);
    let mut execute = preview;
    execute["preview"] = json!(false);
    let old = expect(post(&s, &format!("{path}/sweep"), &execute), 200);
    assert_eq!(old["scenario_view"], expected);
    assert_eq!(
        old["completion"],
        json!({"requested":3,"completed":3,"incomplete":0,"refused":0})
    );
    assert_eq!(old["members"].as_array().unwrap().len(), 3);
    let plain = expect(
        post(
            &s,
            &format!("/v1/twins/{}/sweep", create["base"].as_str().unwrap()),
            &execute,
        ),
        200,
    );
    assert!(plain.get("scenario_view").is_none());
    assert_ne!(plain["twin"]["id"], id);
    assert_eq!(plain["completion"], old["completion"]);
    assert_eq!(plain["members"], old["members"]);
}

#[test]
fn the_scenario_tools_write_only_scenario_files_and_share_the_twins() {
    let (data, folder) = folders("mcp");
    let s = state(&data, &folder);
    let before = files(&data);
    let reserved = mcp_call(
        &s,
        "create_scenario",
        json!({"scenario":"d-0123456789abcdef"}),
    );
    assert_eq!(
        reserved["structuredContent"]["error"]["code"],
        "invalid_query"
    );
    let r = mcp_call(&s, "create_scenario", json!({"scenario": "a"}));
    assert_eq!(r["isError"], false, "{r:#}");
    assert_eq!(r["structuredContent"]["revisions"][0]["author"], "rsim-mcp");
    let layer = json!({
        "scenario": "a",
        "title": "drain",
        "edits": [{"kind": "state", "text": "link-down r1:Ethernet1/1"}]
    });
    let r = mcp_call(&s, "add_layer", layer);
    assert_eq!(r["isError"], false, "{r:#}");
    let twin = r["structuredContent"]["twin"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    // The REST routes have the scenario of the tools, and its twin.
    let v = expect(get(&s, "/v1/scenarios/a"), 200);
    assert_eq!(v["twin"]["id"], twin.as_str());
    assert_eq!(path_devices(&s, &twin).0, ["r1", "r3", "r2"]);
    // A query tool on the scenario.
    let query = json!({
        "topology": "store",
        "scenario": "a",
        "ingress": "r1/Ethernet1/3",
        "source.ip": "203.0.113.10",
        "destination.ip": "203.0.113.74",
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 22,
        "reply": false,
        "form": "full"
    });
    let (path, _) = triangle_paths(&twin, |destination| {
        let mut body = query.clone();
        body["destination.ip"] = json!(destination);
        let r = mcp_call(&s, "path_query", body);
        assert_eq!(r["isError"], false, "{r:#}");
        r["structuredContent"].clone()
    });
    assert_eq!(path, ["r1", "r3", "r2"]);
    let mut both = query;
    both["down"] = json!(["r1:Ethernet1/2"]);
    let r = mcp_call(&s, "path_query", both);
    assert_eq!(
        r["structuredContent"]["error"]["code"], "invalid_query",
        "{r:#}"
    );
    let r = mcp_call(
        &s,
        "add_layer",
        json!({"scenario": "a", "edits": [{"kind": "state", "text": "device-down r9"}]}),
    );
    assert_eq!(r["isError"], true);
    assert_eq!(r["structuredContent"]["error"]["code"], "layer_conflict");
    let r = mcp_call(&s, "list_scenarios", json!({}));
    assert_eq!(r["structuredContent"]["scenarios"][0]["scenario"], "a");
    let r = mcp_call(
        &s,
        "get_scenario",
        json!({"scenario": "a", "revision": "r1"}),
    );
    assert_eq!(r["structuredContent"]["layers"], json!([]));
    assert_eq!(files(&data), before);

    // A server with no scenario folder has no scenario tool.
    let plain = State::new(Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: Some(data.display().to_string()),
        allow_origins: Vec::new(),
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    });
    let r = mcp_call(&plain, "list_scenarios", json!({}));
    assert_eq!(
        r["structuredContent"]["error"]["code"], "unknown_scenario",
        "{r:#}"
    );
    assert_eq!(
        expect(get(&plain, "/v1/scenarios"), 404)["code"],
        "unknown_scenario"
    );
    let r = get(&plain, &format!("/v1/twins/{twin}/tables/devices/rows"));
    assert_eq!(expect(r, 404)["code"], "unknown_twin");
}

#[test]
fn a_scenario_folder_in_the_data_folder_is_refused() {
    let (data, _) = folders("inside");
    let d = data.display().to_string();
    let e = Scenarios::open(&format!("{d}/scenarios"), Some(&d)).unwrap_err();
    assert_eq!(e.code.as_str(), "scenario_store");
}

fn store_state(data: &Path, scenarios: Scenarios) -> State {
    State::new(Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: Some(data.display().to_string()),
        allow_origins: Vec::new(),
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    })
    .with_scenarios(scenarios)
}

/// The routes of a scenario store: the change of the description, the
/// suites, the base and the name, the export, the import and the removal.
fn a_store_changes_exports_imports_and_removes(s: &State) {
    let base = snapshot_name(fixture_store::TIME);
    let v = expect(post(s, "/v1/scenarios", &json!({"name": "a"})), 201);
    assert_eq!(v["base_state"], "current");
    assert_eq!(v["author"], "rsim-api");
    let mut layer = state_layer("link-down r1:Ethernet1/1");
    layer["title"] = json!("drain");
    expect(post(s, "/v1/scenarios/a/layers", &layer), 201);

    let patch = |name: &str, body: Value| {
        send(
            s,
            "PATCH",
            &format!("/v1/scenarios/{name}"),
            Some(&body),
            &[],
        )
    };
    let v = expect(
        patch("a", json!({"description": "Drain r1", "suites": ["edge"]})),
        200,
    );
    assert_eq!(
        (&v["description"], &v["suites"]),
        (&json!("Drain r1"), &json!(["edge"]))
    );
    assert_eq!(v["revision"], "r2");
    assert_eq!(expect(patch("a", json!({})), 422)["code"], "invalid_query");
    let bad = patch("a", json!({"suites": ["a b"]}));
    assert_eq!(expect(bad, 422)["code"], "invalid_query");
    let v = expect(patch("a", json!({"base": base})), 422);
    assert_eq!(v["code"], "invalid_query");

    let unchanged = expect(get(s, "/v1/scenarios/a"), 200);
    for change in [
        json!({"rename":"Bad", "description":"lost"}),
        json!({"rename":"d-0123456789abcdef","description":"wrong namespace"}),
        json!({"rename":"other","description":"lost","base":base}),
    ] {
        assert_eq!(expect(patch("a", change), 422)["code"], "invalid_query");
        assert_eq!(expect(get(s, "/v1/scenarios/a"), 200), unchanged);
    }
    let reserved = post(s, "/v1/scenarios", &json!({"name":"d-0123456789abcdef"}));
    assert_eq!(expect(reserved, 422)["code"], "invalid_query");

    let spec = expect(get(s, "/v1/scenarios/a/export"), 200);
    assert_eq!(
        spec,
        json!({
            "rsim_scenario_spec": 1,
            "name": "a",
            "description": "Drain r1",
            "suites": ["edge"],
            "layers": [{
                "title": "drain",
                "enabled": true,
                "edits": [{"kind": "state", "text": "link-down r1:Ethernet1/1"}]
            }]
        })
    );
    let r1 = expect(get(s, "/v1/scenarios/a/export?revision=r1"), 200);
    assert_eq!(r1["layers"], json!([]));
    let file = expect(get(s, "/v1/scenarios/a/export?format=file"), 200);
    assert_eq!(file["rsim_scenario"], 1);
    assert_eq!(file["revisions"].as_array().unwrap().len(), 2);
    let bad = get(s, "/v1/scenarios/a/export?format=yaml");
    assert_eq!(expect(bad, 422)["code"], "invalid_query");

    // The rename keeps the revisions and gives the twin a new identifier.
    let v = expect(patch("a", json!({"rename": "b"})), 200);
    assert_eq!(v["scenario"], "b");
    assert_eq!(v["revision"], "r2");
    assert!(v["twin"]["id"].as_str().unwrap().contains("~b~"));
    assert_eq!(
        expect(get(s, "/v1/scenarios/a"), 404)["code"],
        "unknown_scenario"
    );
    expect(post(s, "/v1/scenarios", &json!({"name": "c"})), 201);
    let before = expect(get(s, "/v1/scenarios/b"), 200);
    let collision = patch("b", json!({"rename":"c","description":"lost"}));
    assert_eq!(expect(collision, 409)["code"], "scenario_exists");
    assert_eq!(expect(get(s, "/v1/scenarios/b"), 200), before);
    let taken = patch("b", json!({"rename": "c"}));
    assert_eq!(expect(taken, 409)["code"], "scenario_exists");

    // The import of the export gives the same layers.
    let mut spec = spec;
    spec["name"] = json!("d");
    let v = expect(post(s, "/v1/scenarios/import", &json!({"spec": spec})), 201);
    assert_eq!(
        (&v["scenario"], &v["revision"]),
        (&json!("d"), &json!("r1"))
    );
    assert_eq!(v["layers"][0]["edits"], json!(["link-down r1:Ethernet1/1"]));
    assert_eq!(v["revisions"][0]["action"], "import");
    let again = post(s, "/v1/scenarios/import", &json!({"spec": spec}));
    assert_eq!(expect(again, 409)["code"], "scenario_exists");
    let body = json!({"file": file, "name": "e"});
    let v = expect(post(s, "/v1/scenarios/import", &body), 201);
    assert_eq!(v["revisions"].as_array().unwrap().len(), 2);
    let both = json!({"spec": spec, "file": file});
    let bad = post(s, "/v1/scenarios/import", &both);
    assert_eq!(expect(bad, 422)["code"], "invalid_query");

    let list = expect(get(s, "/v1/scenarios"), 200);
    let names: Vec<_> = list["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["scenario"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names, ["b", "c", "d", "e"]);
    assert_eq!(list["scenarios"][0]["base_state"], "current");
    assert_eq!(list["scenarios"][0]["layers"], 1);

    for name in ["b", "c", "d", "e"] {
        let r = send(s, "DELETE", &format!("/v1/scenarios/{name}"), None, &[]);
        assert_eq!(r.status, 204);
    }
    let r = send(s, "DELETE", "/v1/scenarios/b", None, &[]);
    assert_eq!(expect(r, 404)["code"], "unknown_scenario");
    assert_eq!(expect(get(s, "/v1/scenarios"), 200)["scenarios"], json!([]));
}

#[test]
fn a_server_with_no_scenario_folder_keeps_the_scenarios_in_memory() {
    let (data, folder) = folders("memory");
    let s = store_state(&data, Scenarios::memory());
    let before = files(&data);
    a_store_changes_exports_imports_and_removes(&s);
    assert_eq!(files(&data), before);
    assert!(!folder.exists());
}

#[test]
fn a_scenario_folder_keeps_the_rules_of_a_store() {
    let (data, folder) = folders("folder-store");
    let s = state(&data, &folder);
    a_store_changes_exports_imports_and_removes(&s);
}

#[test]
fn the_inventory_database_keeps_the_scenarios() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let Some(db) = rt.block_on(rsim_inventory::test_database("api_scenario_store")) else {
        return;
    };
    let (data, _) = folders("pg-store");
    let store = rsim_api::whatif_store::PgScenarioStore::new(&db, rt.handle().clone());
    let s = store_state(&data, Scenarios::with_store(std::sync::Arc::new(store)));
    a_store_changes_exports_imports_and_removes(&s);
    let audit = rt.block_on(db.audit(50, None)).unwrap().records;
    assert!(audit.iter().any(|r| r.kind == "scenario" && r.key == "e"));
}

#[test]
#[allow(clippy::disallowed_methods)]
fn legacy_shared_names_and_private_drafts_select_different_twins() {
    use rsim_cli::scenarios::{File, MemoryStore, ScenarioStore};
    use rsim_contract::scenario::ScenarioOrigin;
    let (data, folder) = folders("ambiguous");
    let name = "d-0123456789abcdef";
    let legacy = File::create(name, &snapshot_name(fixture_store::TIME), "ann").unwrap();
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(
        folder.join(format!("{name}.json")),
        serde_json::to_vec(&legacy).unwrap(),
    )
    .unwrap();
    let drafts = MemoryStore::with_origin(ScenarioOrigin::Draft);
    drafts
        .update(name, "ann", &mut |_| Ok(Some(legacy.clone())))
        .unwrap();
    let s = state(&data, &folder).with_drafts(rsim_api::drafts::Drafts::Memory(drafts));
    let path = format!("/v1/scenarios/{name}");
    let draft = format!("/v1/drafts/{name}");
    let public = expect(get(&s, &path), 200);
    let private = expect(get(&s, &draft), 200);
    let id = public["twin"]["id"].as_str().unwrap();
    let other = private["twin"]["id"].as_str().unwrap();
    assert_eq!(id, other.replace("~d-", "~shared.d-"));
    assert_eq!(public["revisions"][0]["twin"], id);
    assert_eq!(
        expect(get(&s, "/v1/scenarios"), 200)["scenarios"][0]["twin"],
        id
    );
    assert_eq!(
        expect(get(&s, "/v1/drafts"), 200)["scenarios"][0]["twin"],
        other
    );
    assert_eq!(path_devices(&s, id).0, ["r1", "r2"]);
    assert_eq!(path_devices(&s, other).0, ["r1", "r2"]);
    let query = post(
        &s,
        &format!("/v1/twins/{id}/queries"),
        &json!({
            "ingress":"r1/Ethernet1/3", "source.ip":"203.0.113.10", "destination.ip":"203.0.113.74",
            "network.transport":"tcp","source.port":40000,"destination.port":22,"reply":false
        }),
    );
    let at = query.header("location").unwrap();
    let diff = expect(get(&s, &format!("{at}/diff?against={other}")), 200);
    assert_eq!(diff["against"]["id"], other);
    assert_eq!(diff["diff"]["branches"], json!([]));
    let cut = expect(
        post(
            &s,
            &format!("{draft}/layers"),
            &state_layer("link-down r1:Ethernet1/1"),
        ),
        201,
    );
    let revised = cut["twin"]["id"].as_str().unwrap();
    assert_ne!(revised, other);
    assert_eq!(path_devices(&s, revised).0, ["r1", "r3", "r2"]);
    assert_eq!(path_devices(&s, id).0, ["r1", "r2"]);
    let diff = expect(get(&s, &format!("{at}/diff?against={revised}")), 200);
    assert_eq!(diff["against"]["id"], revised);
    assert_eq!(diff["twin"]["id"], id);
    assert_eq!(diff["diff"]["counts"]["changed"], 1);
    let rows = diff["diff"]["branches"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["change"], "changed");
    assert_ne!(rows[0]["branch"]["step"], rows[0]["before"]["step"]);
    assert_eq!(send(&s, "DELETE", &draft, None, &[]).status, 204);
    assert_eq!(
        get(&s, &format!("/v1/twins/{revised}/tables/devices")).status,
        404
    );
    assert_eq!(
        get(&s, &format!("/v1/twins/{other}/tables/devices")).status,
        404
    );
    assert_eq!(path_devices(&s, id).0, ["r1", "r2"]);
    let changed = send(
        &s,
        "PATCH",
        &path,
        Some(&json!({"rename":"legacy","description":"kept"})),
        &[],
    );
    assert_eq!(expect(changed, 200)["description"], "kept");
    assert_eq!(get(&s, &path).status, 404);
    assert_eq!(
        send(&s, "DELETE", "/v1/scenarios/legacy", None, &[]).status,
        204
    );
}

/// v0.1.26 stores schema 19 and version-1 scenario files. Seed its wire
/// representation directly, independent of the current file writer.
#[test]
#[allow(clippy::disallowed_methods)]
fn v0_1_26_folder_and_postgres_history_survive_upgrade_rejection_and_restart() {
    use rsim_api::whatif_store::PgScenarioStore;
    use rsim_cli::scenarios::ScenarioStore;
    use std::sync::Arc;
    let (data, folder) = folders("v0-1-26");
    let base = snapshot_name(fixture_store::TIME);
    let name = "d-fedcba9876543210";
    let old = json!({
        "rsim_scenario":1,"name":name,"pool":{},"description":"before",
        "revisions":[
            {"action":"create","author":"original","base":base,"layers":[]},
            {"action":"revert to base","author":"editor","base":base,"layers":[]}
        ],
        "keys":{"replay":{"request":"0123456789abcdef0123456789abcdef","revision":0}}
    });
    let exercise = |open: &dyn Fn() -> Scenarios| {
        let keys = || serde_json::to_value(open().file(name).unwrap().keys).unwrap();
        assert_eq!(keys(), old["keys"]);
        let first = store_state(&data, open());
        let path = format!("/v1/scenarios/{name}");
        let before = expect(get(&first, &path), 200);
        assert_eq!(before["revision"], "r2");
        assert_eq!(before["revisions"][0]["author"], "original");
        let twin = before["twin"]["id"].as_str().unwrap();
        assert!(twin.contains("~shared.d-fedcba9876543210~"));
        assert_eq!(path_devices(&first, twin).0, ["r1", "r2"]);
        let rejected = send(
            &first,
            "PATCH",
            &path,
            Some(&json!({"description":"lost","rename":"Bad"})),
            &[],
        );
        assert_eq!(expect(rejected, 422)["code"], "invalid_query");
        assert_eq!(keys(), old["keys"]);
        drop(first);
        let reopened = store_state(&data, open());
        assert_eq!(expect(get(&reopened, &path), 200), before);
        assert_eq!(keys(), old["keys"]);
        let edit = send(
            &reopened,
            "PATCH",
            &path,
            Some(&json!({"description":"after","rename":"kept"})),
            &[],
        );
        assert_eq!(expect(edit, 200)["revision"], "r2");
        drop(reopened);
        let reopened = open();
        let recovered = reopened.file("kept").unwrap();
        assert!(recovered.keys.is_empty());
        assert_eq!(
            serde_json::to_value(recovered.revisions).unwrap(),
            old["revisions"]
        );
        assert_eq!(recovered.description.as_deref(), Some("after"));
        assert!(reopened.file(name).is_err());
    };
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(
        folder.join(format!("{name}.json")),
        serde_json::to_vec(&old).unwrap(),
    )
    .unwrap();
    exercise(&|| Scenarios::open(folder.to_str().unwrap(), Some(data.to_str().unwrap())).unwrap());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let Ok(url) = std::env::var(rsim_inventory::TEST_URL_VAR) else {
        return;
    };
    let db = rt.block_on(async {
        let schema = format!(
            "t_api_upgrade_026_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_micros()
        );
        let mut cfg: tokio_postgres::Config = url.parse().unwrap();
        cfg.options(format!("-c search_path={schema}"));
        let (client, connection) = cfg.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        client
            .batch_execute(&format!(
                "CREATE SCHEMA {schema};
            CREATE TABLE schema_migrations(version integer PRIMARY KEY,name text NOT NULL,
            applied_at timestamptz NOT NULL DEFAULT now())"
            ))
            .await
            .unwrap();
        for &(version, label, sql) in &rsim_inventory::MIGRATIONS[..19] {
            client.batch_execute(sql).await.unwrap();
            client
                .execute(
                    "INSERT INTO schema_migrations(version,name) VALUES($1,$2)",
                    &[&(version as i32), &label],
                )
                .await
                .unwrap();
        }
        let version: i32 = client
            .query_one("SELECT max(version) FROM schema_migrations", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(version, 19);
        let db = rsim_inventory::Db::with_config(cfg, None).unwrap();
        client
            .execute(
                "INSERT INTO scenarios (name,origin,description,body,updated_by)
            VALUES ($1,'workspace','before',$2::text::jsonb,'editor')",
                &[&name, &old.to_string()],
            )
            .await
            .unwrap();
        assert_eq!(
            db.migrate().await.unwrap(),
            (20..=rsim_inventory::schema_version()).collect::<Vec<_>>()
        );
        assert!(db.migrate().await.unwrap().is_empty());
        db
    });
    let open = || PgScenarioStore::new(&db, rt.handle().clone());
    exercise(&|| Scenarios::with_store(Arc::new(open())));
    assert_eq!(open().names().unwrap(), ["kept"]);
}
