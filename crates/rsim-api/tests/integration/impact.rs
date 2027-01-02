//! The guardrail suites and the impact report of the REST API: the suite
//! routes, the impact route and their MCP tools on the triangle store, and
//! the impact of overlapping changes on the demo store.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_cli::scenarios::Scenarios;
use rsim_cli::suites::Suites;
use serde_json::{Value, json};

use rsim_test_support::fixture_store;

const PORT: u16 = 8787;

/// A new folder of the test `tag` with the folders `data`, `scenarios` and
/// `suites`.
#[allow(clippy::disallowed_methods)]
fn root(tag: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rsim-api-impact-{tag}"));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("suites")).unwrap();
    root
}

/// The server on the data folder of `root`, with its scenario folder and,
/// with `suites`, its suite folder.
fn state(root: &Path, suites: bool) -> State {
    let data = root.join("data").display().to_string();
    let named = root.join("scenarios").display().to_string();
    let named = Scenarios::open(&named, Some(&data)).unwrap();
    let s = State::new(Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: Some(data),
        allow_origins: Vec::new(),
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    })
    .with_scenarios(named);
    if suites {
        s.with_suites(Suites::open(&root.join("suites").display().to_string()))
    } else {
        s
    }
}

/// Writes the suite `name` in the suite folder of `root`.
#[allow(clippy::disallowed_methods)]
fn suite(root: &Path, name: &str, assertions: Value) {
    let text = json!({"rsim_suite": 1, "name": name, "assertions": assertions}).to_string();
    std::fs::write(root.join("suites").join(format!("{name}.json")), text).unwrap();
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

/// The JSON of a response with the status `status`.
fn expect(r: Response, status: u16) -> Value {
    assert_eq!(r.status, status, "{}", String::from_utf8_lossy(&r.body));
    serde_json::from_slice(&r.body).unwrap()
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
    expect(r, 200)["result"].clone()
}

/// A path query of the triangle from the LAN host of r1 to `dst`.
fn query(dst: &str) -> Value {
    json!({
        "ingress": "r1/Ethernet1/3",
        "source.ip": "203.0.113.10",
        "destination.ip": dst,
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 22,
    })
}

/// The triangle store with the suite `guardrails`: the LAN host of r1
/// reaches r2, and it does not reach the BGP network behind r2.
fn triangle(tag: &str) -> PathBuf {
    let root = root(tag);
    fixture_store::write_triangle(&root.join("data"));
    suite(
        &root,
        "guardrails",
        json!([
            {"name": "to-r2", "claim": "reachable", "query": query("203.0.113.65")},
            {"name": "bgp-net", "claim": "isolated", "query": query("192.0.2.130")},
        ]),
    );
    root
}

/// The identifier of the newest snapshot of the server.
fn snapshot(s: &State) -> String {
    let r = get(s, "/v1/twins/store");
    assert_eq!(r.status, 307, "{}", String::from_utf8_lossy(&r.body));
    let location = r.header("location").unwrap();
    location.rsplit('/').next().unwrap().to_string()
}

#[test]
fn the_suite_routes_run_a_suite_of_the_suite_folder_on_a_twin() {
    let root = triangle("suites");
    let s = state(&root, true);
    let v = expect(get(&s, "/v1/suites"), 200);
    assert_eq!(v["kind"], "suites");
    assert_eq!(
        v["suites"],
        json!([{"suite": "guardrails", "assertions": 2}])
    );
    let twin = snapshot(&s);

    let r = get(&s, &format!("/v1/twins/{twin}/suites/guardrails"));
    // The response of a suite has no ETag.
    assert_eq!(r.header("etag"), None);
    let v = expect(r, 200);
    assert_eq!(
        (&v["kind"], &v["suite"], &v["result"]),
        (&json!("suite"), &json!("guardrails"), &json!("pass"))
    );
    assert_eq!(v["twin"]["id"], twin.as_str());

    let original = v;
    let claims = original["assertions"].as_array().unwrap();
    assert_eq!(claims.len(), 2);
    for (row, (name, claim)) in claims
        .iter()
        .zip([("to-r2", "reachable"), ("bgp-net", "isolated")])
    {
        assert_eq!(row["name"], name);
        assert_eq!(row["claim"], claim);
        assert_eq!(row["claim_result"], "confirmed");
        assert_eq!(row["result"], "pass");
        assert_eq!(
            row["counts"],
            json!({"confirmed":1,"refuted":0,"unknown":0})
        );
    }
    let bgp = query("192.0.2.130");
    let before = trace(&s, &twin, &bgp);
    assert_eq!(before["branches"][0]["verdict"]["kind"], "drop");
    let peer = trace(&s, &twin, &query("203.0.113.65"));
    assert_eq!(peer["branches"][0]["verdict"]["kind"], "deliver");

    // The route to the BGP network is unknown with a link down.
    let path = format!("/v1/twins/{twin}/suites/guardrails?down=r1:Ethernet1/1");
    let v = expect(get(&s, &path), 200);
    assert_eq!(v["result"], "unknown");
    assert_eq!(v["twin"]["layers"], json!(["link-down r1:Ethernet1/1"]));
    assert_eq!(v["assertions"][1]["result"], "unknown");

    assert_eq!(v["assertions"].as_array().unwrap().len(), 2);
    assert_eq!(v["assertions"][0], claims[0]);
    let gap = &v["assertions"][1];
    assert_eq!(gap["name"], "bgp-net");
    assert_eq!(
        gap["counts"],
        json!({"confirmed":0,"refuted":0,"unknown":1})
    );
    assert_eq!(
        gap["evidence"][0]["detail"],
        "IncompleteTable: route 192.0.2.128/25 (bgp) in VRF default, bgp route not computed: no bgp process of the vrf"
    );
    let restored = expect(get(&s, &format!("/v1/twins/{twin}/suites/guardrails")), 200);
    assert_eq!(restored, original);
    assert_eq!(trace(&s, &twin, &bgp), before);

    // The tools give the same suites.
    let r = mcp_call(&s, "list_suites", json!({}));
    assert_eq!(r["structuredContent"]["suites"][0]["suite"], "guardrails");
    let args = json!({"topology": "store", "suite": "guardrails", "down": ["r1:Ethernet1/1"]});
    let r = mcp_call(&s, "run_suite", args);
    assert_eq!(r["isError"], false, "{r:#}");
    assert_eq!(r["structuredContent"], v);

    let v = expect(get(&s, &format!("/v1/twins/{twin}/suites/none")), 404);
    assert_eq!(v["code"], "unknown_suite");
    // A file whose suite has another name, and a claim that does not exist.
    suite(&root, "other", json!([]));
    #[allow(clippy::disallowed_methods)]
    std::fs::rename(
        root.join("suites/other.json"),
        root.join("suites/moved.json"),
    )
    .unwrap();
    let v = expect(get(&s, &format!("/v1/twins/{twin}/suites/moved")), 422);
    assert_eq!(v["code"], "invalid_suite");
    suite(
        &root,
        "bad",
        json!([{"name": "a", "claim": "no-such-claim"}]),
    );
    let v = expect(get(&s, &format!("/v1/twins/{twin}/suites/bad")), 422);
    assert_eq!(v["code"], "invalid_suite");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .ends_with("assertion a: no-such-claim is not a claim"),
        "{v:#}"
    );

    // A server with no suite folder has no suite.
    let none = state(&root, false);
    let v = expect(get(&none, "/v1/suites"), 404);
    assert_eq!(v["code"], "unknown_suite");
    let r = mcp_call(
        &none,
        "run_suite",
        json!({"topology": "store", "suite": "guardrails"}),
    );
    assert_eq!(r["isError"], true, "{r:#}");
}

#[test]
fn a_missing_member_blocks_expected_unknown_in_http_and_mcp_approvals() {
    let root = root("absent-peer");
    fixture_store::write_triangle(&root.join("data"));
    suite(
        &root,
        "required",
        json!([{
            "name":"required-peer",
            "claim":"bgp-peers-up",
            "devices":["r4","r4"],
            "expect":"unknown"
        }]),
    );
    let s = state(&root, true);
    let twin = snapshot(&s);
    let base = format!("/v1/twins/{twin}");
    let result = expect(get(&s, &format!("{base}/suites/required")), 200);
    assert_eq!(result["result"], "unknown", "{result}");
    let row = &result["assertions"][0];
    assert_eq!(row["counts"]["unknown"], 1);
    assert_eq!(row["evidence"][0]["subject"], "r4");
    assert_eq!(row["evidence"][0]["reason"], "not_in_twin");
    let mcp = mcp_call(
        &s,
        "run_suite",
        json!({"topology":"store","suite":"required"}),
    );
    assert_eq!(mcp["structuredContent"], result);
    let impact = expect(get(&s, &format!("{base}/impact?down=r1:Ethernet1/1")), 200);
    assert_eq!(impact["against"]["id"], twin);
    assert_eq!(impact["regression"], "unknown", "{impact}");
    assert_eq!(impact["candidate"], "unknown");
    let gap = impact["uncertain"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|group| group["assertions"].as_array().into_iter().flatten())
        .find(|a| a["assertion"] == "required-peer")
        .expect("missing device validation");
    assert_eq!(gap["validation"][0]["subject"], "r4");
    let mcp = mcp_call(
        &s,
        "impact_report",
        json!({"topology":"store","down":["r1:Ethernet1/1"]}),
    );
    assert_eq!(mcp["structuredContent"], impact);
    for present in [false, true] {
        let dir = self::root(if present {
            "restored-peer"
        } else {
            "mixed-peers"
        });
        fixture_store::write_peer_scope(&dir.join("data"), present);
        suite(
            &dir,
            "required",
            json!([{"name":"required-peer","claim":"bgp-peers-up","devices":["r1","r4","r4"]}]),
        );
        let server = state(&dir, true);
        let id = snapshot(&server);
        let check = expect(
            get(&server, &format!("/v1/twins/{id}/suites/required")),
            200,
        );
        let row = &check["assertions"][0];
        let counts = if present {
            json!({"confirmed":2,"unknown":0,"refuted":0})
        } else {
            json!({"confirmed":1,"unknown":1,"refuted":0})
        };
        assert_eq!(row["counts"], counts, "{check}");
        assert_eq!(row["result"], if present { "pass" } else { "unknown" });
        assert_eq!(check["result"], row["result"]);
        if !present {
            assert_eq!(row["evidence"][0]["subject"], "r4");
            assert_eq!(row["evidence"][0]["reason"], "not_in_twin");
        }
        let tool = mcp_call(
            &server,
            "run_suite",
            json!({"topology":"store","suite":"required"}),
        );
        assert_eq!(tool["structuredContent"], check);
    }
}

#[test]
fn the_impact_route_compares_a_twin_with_layers_to_its_base() {
    let root = triangle("route");
    let s = state(&root, true);
    let twin = snapshot(&s);
    let path = format!("/v1/twins/{twin}/impact?down=r1:Ethernet1/1");
    let r = get(&s, &path);
    assert_eq!(r.header("etag"), None);
    let v = expect(r, 200);
    assert_eq!(v["kind"], "impact");
    assert_eq!(v["against"]["id"], twin.as_str());
    assert_eq!(v["twin"]["layers"], json!(["link-down r1:Ethernet1/1"]));
    // Each suite of the folder runs with no parameter `suite`.
    assert_eq!(v["suites"], json!(["guardrails"]));
    assert_eq!(v["confirmed"]["routes_total"], 9);
    assert_eq!(v["confirmed"]["sessions"].as_array().unwrap().len(), 2);
    assert_eq!(v["uncertain"][0]["cause"], "U16");
    assert_eq!(v["uncertain"][0]["assertions"][0]["assertion"], "bgp-net");
    let routes = v["confirmed"]["routes"].as_array().unwrap();
    let h1 = "198.51.100.2@Ethernet1/1";
    let h2 = "198.51.100.1@Ethernet1/1";
    let a = "198.51.100.6@Ethernet1/2";
    let b = "198.51.100.10@Ethernet1/2";
    assert_eq!(routes.len(), 9);
    for (row, (device, prefix, old, new)) in routes.iter().zip([
        ("r1", "198.51.100.0/30", vec!["Ethernet1/1"], None),
        ("r1", "198.51.100.1/32", vec![], None),
        ("r1", "198.51.100.8/30", vec![h1, a], Some(a)),
        ("r1", "203.0.113.64/26", vec![h1], Some(a)),
        ("r2", "198.51.100.0/30", vec!["Ethernet1/1"], None),
        ("r2", "198.51.100.2/32", vec![], None),
        ("r2", "198.51.100.4/30", vec![h2, b], Some(b)),
        ("r2", "203.0.113.0/26", vec![h2], Some(b)),
        (
            "r3",
            "198.51.100.0/30",
            vec!["198.51.100.5@Ethernet1/1", "198.51.100.9@Ethernet1/2"],
            None,
        ),
    ]) {
        assert_eq!(row["device"], device);
        assert_eq!(row["function"], format!("{device}/route"));
        assert_eq!(row["vrf"], "default");
        assert_eq!(row["prefix"], prefix);
        assert_eq!(row["before"]["next_hops"], json!(old));
        match new {
            None => assert!(row["after"].is_null()),
            Some(hop) => assert_eq!(row["after"]["next_hops"], json!([hop])),
        }
    }
    for (row, (device, peer)) in v["confirmed"]["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .zip([("r1", "192.0.2.2"), ("r2", "192.0.2.1")])
    {
        assert_eq!(row["device"], device);
        assert_eq!(row["protocol"], "ospf");
        assert_eq!(row["peer"], peer);
        assert_eq!(row["interface"], "Ethernet1/1");
        assert_eq!(row["before"]["state"], "FULL");
        assert_eq!(row["change"], "removed");
        assert!(row["after"].is_null());
    }
    assert_eq!(v["uncertain"].as_array().unwrap().len(), 1);
    let u = &v["uncertain"][0];
    assert_eq!(u["routes_total"], 1);
    assert_eq!(u["routes"][0]["device"], "r1");
    assert_eq!(u["routes"][0]["prefix"], "192.0.2.128/25");
    assert_eq!(u["routes"][0]["before"]["next_hops"], json!([h1]));
    assert_eq!(
        u["routes"][0]["after"]["unknown"],
        "bgp route not computed: no bgp process of the vrf"
    );
    // The same request gives the same bytes.
    let first = get(&s, &path).body;
    assert_eq!(get(&s, &path).body, first);

    let v = expect(get(&s, &format!("{path}&limit=2&suite=guardrails")), 200);
    assert_eq!(v["confirmed"]["routes"].as_array().unwrap().len(), 2);
    assert_eq!(v["confirmed"]["routes_total"], 9);

    assert_eq!(v["confirmed"]["routes"], json!(&routes[..2]));
    // The tool gives the report of the route.
    let whole = expect(get(&s, &path), 200);
    let r = mcp_call(
        &s,
        "impact_report",
        json!({"topology": "store", "down": ["r1:Ethernet1/1"]}),
    );
    assert_eq!(r["isError"], false, "{r:#}");
    assert_eq!(r["structuredContent"], whole);

    // A named scenario against its base, and against a named twin.
    let post = |path: &str, body: Value| send(&s, "POST", path, Some(&body), &[]);
    expect(post("/v1/scenarios", json!({"name": "drain"})), 201);
    let layer = json!({"edits": [{"kind": "state", "text": "link-down r1:Ethernet1/1"}]});
    let v = expect(post("/v1/scenarios/drain/layers", layer), 201);
    let named = v["twin"]["id"].as_str().unwrap().to_string();
    let v = expect(get(&s, &format!("/v1/twins/{named}/impact")), 200);
    assert_eq!(v["twin"]["id"], named.as_str());
    assert_eq!(v["against"]["id"], twin.as_str());
    assert_eq!(v["confirmed"], whole["confirmed"]);
    let same = expect(
        get(&s, &format!("/v1/twins/{named}/impact?against={twin}")),
        200,
    );
    assert_eq!(same, v);
    let r = mcp_call(
        &s,
        "impact_report",
        json!({"topology": "store", "scenario": "drain"}),
    );
    assert_eq!(r["structuredContent"], v);

    // A twin with no layer needs the compared twin.
    let v = expect(get(&s, &format!("/v1/twins/{twin}/impact")), 422);
    assert_eq!(v["code"], "invalid_query");
    assert!(
        v["detail"].as_str().unwrap().ends_with("has no layer"),
        "{v:#}"
    );
    let v = expect(get(&s, &format!("{path}&limit=many")), 422);
    assert_eq!(v["code"], "invalid_query");
    let v = expect(get(&s, &format!("{path}&suite=none")), 404);
    assert_eq!(v["code"], "unknown_suite");

    // A server with no suite folder runs no suite, and refuses a named one.
    let none = state(&root, false);
    let v = expect(get(&none, &path), 200);
    assert_eq!(v["suites"], json!([]));
    assert_eq!(v["confirmed"]["routes_total"], 9);
    let v = expect(get(&none, &format!("{path}&suite=guardrails")), 404);
    assert_eq!(v["code"], "unknown_suite");
}

/// Seeds the data folder of `root` from the committed demo folder.
#[allow(clippy::disallowed_methods)]
fn seed_demo(root: &Path) {
    let data = root.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let keys = fixture_store::keys(&data);
    let store = rsim_store::Store::open(data.join("store"), keys).unwrap();
    let demo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../demos/enterprise");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(rsim_collect::demo::seed(store, &demo))
        .unwrap();
}

/// A path query of the demo estate.
fn flow(src: &str, dst: &str, transport: &str, port: u16) -> Value {
    json!({
        "source.ip": src,
        "destination.ip": dst,
        "network.transport": transport,
        "destination.port": port,
    })
}

fn snippet(device: &str, text: &str) -> Value {
    json!({"kind": "merge-snippet", "device": device, "section": "config", "text": text})
}

fn demo_with_acls(
    tag: &str,
    name: &str,
    extra: impl IntoIterator<Item = Value>,
) -> (State, String, String) {
    let root = root(tag);
    seed_demo(&root);
    let shop = flow("10.22.110.21", "10.11.10.11", "tcp", 443);
    suite(
        &root,
        "guardrails",
        json!([
            {"name": "paris-to-shop", "claim": "reachable", "query": shop},
            {"name": "paris-to-shop-reply", "claim": "stateful-symmetry", "query": shop},
            {"name": "database-port-closed", "claim": "isolated",
             "query": flow("10.12.110.20", "10.11.30.11", "tcp", 1433)},
            {"name": "frankfurt-dns", "claim": "reachable",
             "query": flow("10.12.110.20", "10.11.40.53", "udp", 53)},
            {"name": "rib-fib", "claim": "rib-fib-agree"},
        ]),
    );
    let s = state(&root, true);
    let base = snapshot(&s);
    let post = |path: &str, body: Value| expect(send(&s, "POST", path, Some(&body), &[]), 201);
    post("/v1/scenarios", json!({"name": name}));
    let layers = [
        json!({"title": "open the database port", "edits": [snippet(
            "fra-dc-bl1",
            "ip access-list DC-IN\n  5 permit tcp any 10.11.30.0/24 eq 1433\n",
        )]}),
        json!({"title": "block the reply of the shop", "edits": [snippet(
            "fra-dc-leaf1",
            "ip access-list SHOP-OUT\n  10 deny tcp 10.11.10.0/24 eq 443 10.22.110.0/24\n  100 permit ip any any\ninterface Vlan10\n  ip access-group SHOP-OUT in\n",
        )]}),
    ];
    let mut twin = String::new();
    for layer in layers.into_iter().chain(extra) {
        let v = post(&format!("/v1/scenarios/{name}/layers"), layer);
        twin = v["twin"]["id"].as_str().unwrap().to_string();
    }
    (s, base, twin)
}

fn trace(s: &State, twin: &str, body: &Value) -> Value {
    let response = send(
        s,
        "POST",
        &format!("/v1/twins/{twin}/queries"),
        Some(body),
        &[],
    );
    assert_eq!(
        response.status,
        303,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    let location = response.header("location").unwrap();
    let mut v = expect(get(s, &format!("{location}?form=full")), 200);
    let answer = v["answer"].take();
    assert!(!answer["branches"].as_array().unwrap().is_empty());
    answer
}

fn assert_office(answer: &Value, group: &str, layer: bool) {
    let branches = answer["branches"].as_array().unwrap();
    assert_eq!(branches.len(), 1);
    let b = &branches[0];
    assert_eq!(b["verdict"]["kind"], "unknown");
    let step = b["steps"].as_array().unwrap().last().unwrap();
    assert_eq!(step["function"], "r1/acl-in/Ethernet1/3");
    assert_eq!(step["reason"]["code"], "match_unknown");
    assert_eq!(
        step["reason"]["detail"],
        format!(
            "rule members not known: address group {group}, ACL r1:acl:CLIENT-IN rule CLIENT-IN/10, line 27"
        )
    );
    assert_eq!(step["reason"], b["verdict"]["reason"]);
    let rule = &step["provenance"][1];
    let file = rule["file"].as_str().unwrap();
    if layer {
        assert_eq!(file, "layer 1: merge-snippet r1/config");
    } else {
        assert!(file.starts_with("r1/config@"));
    }
    assert_eq!(rule["first_line"], 27);
    assert_eq!(rule["last_line"], 27);
}

fn shop_symmetry(s: &State, twin: &str) -> Value {
    let body = flow("10.22.110.21", "10.11.10.11", "tcp", 443);
    let r = send(
        s,
        "POST",
        &format!("/v1/twins/{twin}/queries"),
        Some(&body),
        &[],
    );
    assert_eq!(r.status, 303, "{}", String::from_utf8_lossy(&r.body));
    let at = r.header("location").unwrap();
    expect(get(s, &format!("{at}/claims/stateful-symmetry")), 200)
}

fn changes(bucket: &Value) -> Vec<(&str, &str, &str)> {
    bucket["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["assertion"].as_str().unwrap(),
                a["before"].as_str().unwrap(),
                a["after"].as_str().unwrap(),
            )
        })
        .collect()
}

#[test]
#[ignore = "slow-e2e"]
fn one_impact_request_on_the_demo_store_reports_each_bucket_of_a_change() {
    let extra = [
        json!({"title": "uplink of fra-acc5", "edits": [
            {"kind": "state", "text": "link-down fra-acc5:TenGigabitEthernet1/1/1"},
        ]}),
        json!({"title": "line with no handler", "edits": [snippet("par-acc4", "rsim test-stanza 1\n")]}),
    ];
    let (control, baseline, inert) =
        demo_with_acls("demo-control", "change-control", [extra[0].clone()]);
    let reference = expect(get(&control, &format!("/v1/twins/{inert}/impact")), 200);
    assert_eq!(reference["against"]["id"], baseline);
    assert_eq!(reference["uncertain"], json!([]));
    assert_eq!(shop_symmetry(&control, &inert)["result"], "refuted");
    let (s, base, twin) = demo_with_acls("demo", "change-43", extra);

    let path = format!("/v1/twins/{twin}/impact");
    let r = get(&s, &path);
    let bytes = r.body.clone();
    let v = expect(r, 200);
    assert_eq!(v["against"]["id"], base.as_str());
    assert_eq!(v["twin"]["layers"].as_array().unwrap().len(), 4);
    assert_eq!(v["suites"], json!(["guardrails"]));

    // No layer changes a routing input.
    let confirmed = &v["confirmed"];
    assert_eq!(confirmed["routes_total"], 0);
    assert_eq!(confirmed["sessions"], json!([]));
    assert_eq!(confirmed["convergence"], json!([]));
    assert_eq!(changes(confirmed), changes(&reference["confirmed"]));
    assert_eq!(
        changes(confirmed),
        [
            ("paris-to-shop-reply", "pass", "fail"),
            ("database-port-closed", "pass", "fail"),
        ]
    );
    let symmetry = confirmed["symmetry"].as_array().unwrap();
    assert_eq!(symmetry.len(), 2);
    let open = symmetry
        .iter()
        .find(|row| row["assertion"] == "database-port-closed")
        .unwrap();
    assert_eq!(
        (&open["before"], &open["after"], &open["regression"]),
        (&json!("not delivered"), &json!("symmetric"), &json!(false))
    );
    let shop = symmetry
        .iter()
        .find(|row| row["assertion"] == "paris-to-shop")
        .unwrap();
    assert_eq!(
        (&shop["before"], &shop["after"], &shop["regression"]),
        (&json!("symmetric"), &json!("reply fails"), &json!(true))
    );
    assert!(shop["detail"].as_str().unwrap().contains("SHOP-OUT"));

    let uncertain = v["uncertain"].as_array().unwrap();
    assert_eq!(uncertain.len(), 1);
    assert_eq!(uncertain[0]["cause"], "unhandled-stanza");
    assert_eq!(
        uncertain[0]["unhandled"],
        json!([{"device": "par-acc4", "path": "rsim test-stanza 1", "stanzas": 1, "lines": 1}])
    );

    // The unchanged scope.
    let devices = v["unchanged"]["devices"].as_array().unwrap();
    assert!(devices.contains(&json!("par-wan1")) && devices.contains(&json!("fra-dc-spine1")));
    for d in ["fra-dc-bl1", "fra-dc-leaf1", "fra-acc5", "par-acc4"] {
        assert!(!devices.contains(&json!(d)), "{d}");
    }
    let vrfs = v["unchanged"]["vrfs"].as_array().unwrap();
    assert!(
        vrfs.contains(&json!({"device": "fra-dc-bl1", "vrf": "PROD"})),
        "{vrfs:#?}"
    );

    // The stateful symmetry of a queried flow, on the base and on the twin.
    assert_eq!(shop_symmetry(&s, &base)["result"], "confirmed");
    let queried = shop_symmetry(&s, &twin);
    assert_eq!(queried["result"], "refuted");
    assert_eq!(queried["evidence"][0]["reason"], "reply_fails");
    assert!(
        queried["evidence"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("SHOP-OUT")
    );

    // The same request gives the same bytes, and the tool gives the report.
    assert_eq!(get(&s, &path).body, bytes);
    let r = mcp_call(
        &s,
        "impact_report",
        json!({"topology": "store", "scenario": "change-43"}),
    );
    // The immutable HTTP result is the report. The MCP store alias also
    // reports the health of its base, including any unread fresh sections.
    // Count affected devices once, independently of the MCP warning.
    let table = expect(
        get(
            &s,
            &format!(
                "/v1/twins/{base}/tables/devices/rows?columns=device,failed_sections&limit=100"
            ),
        ),
        200,
    );
    let devices = table["rows"].as_array().unwrap();
    assert_eq!(devices.len(), 40);
    let failed = devices
        .iter()
        .filter(|row| !row[1].as_array().unwrap().is_empty())
        .count();
    assert_eq!(r["isError"], false);
    assert!(v.get("freshness").is_none());
    let status = json!({
        "served":base, "newest":base, "loading":null, "reload_error":null,
        "failed_devices":failed
    });
    assert_eq!(r["_meta"]["rsim/freshness"], status, "{devices:?}");
    let mut expected = v;
    if failed > 0 {
        expected["freshness"] = status;
    }
    assert_eq!(r["structuredContent"], expected);
    let text: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text, expected);
}

#[test]
#[ignore = "slow-e2e"]
fn two_acls_on_the_demo_store_open_the_database_and_deny_the_shop_reply() {
    let (s, base, twin) = demo_with_acls("demo-acls", "two-acls", []);
    let report = expect(get(&s, &format!("/v1/twins/{twin}/impact")), 200);
    assert_eq!(report["against"]["id"], base);
    assert_eq!(report["twin"]["layers"].as_array().unwrap().len(), 2);
    assert_eq!(report["uncertain"], json!([]));
    let confirmed = &report["confirmed"];
    assert_eq!(
        changes(confirmed),
        [
            ("paris-to-shop-reply", "pass", "fail"),
            ("database-port-closed", "pass", "fail")
        ]
    );
    let shop = confirmed["symmetry"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["assertion"] == "paris-to-shop")
        .unwrap();
    assert_eq!(
        (&shop["before"], &shop["after"], &shop["regression"]),
        (&json!("symmetric"), &json!("reply fails"), &json!(true))
    );
    assert!(shop["detail"].as_str().unwrap().contains("SHOP-OUT"));
    assert_eq!(shop_symmetry(&s, &base)["result"], "confirmed");
    let queried = shop_symmetry(&s, &twin);
    assert_eq!(queried["result"], "refuted");
    let evidence = &queried["evidence"][0];
    assert_eq!(evidence["reason"], "reply_fails");
    assert!(evidence["detail"].as_str().unwrap().contains("SHOP-OUT"));
    let mut request = flow("10.22.110.21", "10.11.10.11", "tcp", 443);
    request["source.port"] = json!(40000);
    let shop = trace(&s, &twin, &request);
    let replies = shop["replies"].as_array().unwrap();
    assert_eq!(replies.len(), 4);
    assert_eq!(shop["branches"].as_array().unwrap().len(), replies.len());
    for (i, r) in replies.iter().enumerate() {
        assert_eq!(r["ran"], true);
        assert_eq!(r["forward_branch"], i);
        let forward = &shop["branches"][i];
        assert_eq!(forward["index"], i);
        assert_eq!(forward["verdict"]["kind"], "deliver");
        let back = r["answer"]["branches"].as_array().unwrap();
        assert_eq!(back.len(), 1);
        let step = back[0]["steps"].as_array().unwrap().last().unwrap();
        assert_eq!(step["function"], "fra-dc-leaf1/acl-in/Vlan10");
        assert_eq!(step["reason"]["code"], "denied");
        assert_eq!(
            step["reason"]["detail"],
            "denied, ACL fra-dc-leaf1:acl:SHOP-OUT rule SHOP-OUT/10, line 211"
        );
        assert_eq!(
            step["provenance"][1],
            json!({"file":"layer 2: merge-snippet fra-dc-leaf1/config","first_line":211,"last_line":211})
        );
        for (branch, src, dst, sport, dport) in [
            (forward, "10.22.110.21", "10.11.10.11", 40000, 443),
            (&back[0], "10.11.10.11", "10.22.110.21", 443, 40000),
        ] {
            let packets = branch["packets"]["members"].as_array().unwrap();
            assert!(!packets.is_empty());
            for packet in packets {
                let h = &packet["original"];
                assert_eq!(h["source.ip"]["known"], src);
                assert_eq!(h["destination.ip"]["known"], dst);
                assert_eq!(h["source.port"]["known"], sport);
                assert_eq!(h["destination.port"]["known"], dport);
                assert_eq!(h["network.iana_number"]["known"], 6);
            }
        }
    }
    let db = trace(&s, &twin, &flow("10.12.110.20", "10.11.30.11", "tcp", 1433));
    let mut allowed = 0;
    for b in db["branches"].as_array().unwrap() {
        if b["verdict"]["kind"] == "deliver" {
            let rule = b["steps"]
                .as_array()
                .unwrap()
                .iter()
                .find(|step| {
                    step["reason"]["detail"]
                        .as_str()
                        .unwrap()
                        .contains("DC-IN/5,")
                })
                .unwrap();
            assert_eq!(rule["reason"]["code"], "permitted");
            assert_eq!(
                rule["provenance"][1],
                json!({"file":"layer 1: merge-snippet fra-dc-bl1/config","first_line":31,"last_line":31})
            );
            allowed += 1;
        } else {
            assert_eq!(b["verdict"]["reason"]["code"], "no_link");
        }
    }
    assert!(allowed > 0);
    let dns = flow("10.12.110.20", "10.11.40.53", "udp", 53);
    let original = trace(&s, &base, &dns);
    assert!(
        original["branches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["verdict"]["kind"] == "deliver")
    );
    assert_eq!(trace(&s, &twin, &dns)["summary"], original["summary"]);
}

#[test]
fn candidate_and_regression_are_independent_over_http_and_mcp() {
    for unknown in [true, false] {
        let root = root(if unknown {
            "unknown-baseline"
        } else {
            "failed-baseline"
        });
        let (claim, gate, edit, class) = if unknown {
            fixture_store::write_triangle_unread(&root.join("data"));
            (
                "reachable",
                "unknown",
                snippet("r1", "ip access-list CLIENT-IN\n  5 deny tcp any any\n"),
                "changed",
            )
        } else {
            fixture_store::write_triangle(&root.join("data"));
            (
                "isolated",
                "pass",
                json!({"kind":"state","text":"link-down r1:Ethernet1/1"}),
                "rerouted",
            )
        };
        suite(
            &root,
            "check",
            json!([{"name":"office", "claim":claim, "query":query("203.0.113.65")}]),
        );
        let s = state(&root, true);
        let post = |path, body: Value| expect(send(&s, "POST", path, Some(&body), &[]), 201);
        post("/v1/scenarios", json!({"name":"edit"}));
        let v = post("/v1/scenarios/edit/layers", json!({"edits":[edit]}));
        let name = v["twin"]["id"].as_str().unwrap();
        let http = expect(get(&s, &format!("/v1/twins/{name}/impact")), 200);
        let original = trace(
            &s,
            http["against"]["id"].as_str().unwrap(),
            &query("203.0.113.65"),
        );
        let after = trace(&s, name, &query("203.0.113.65"));
        if unknown {
            assert_office(&original, "OFFICE", false);
            let b = &after["branches"][0];
            assert_eq!(b["verdict"]["reason"]["code"], "denied");
            assert_eq!(
                b["verdict"]["reason"]["detail"],
                "denied, ACL r1:acl:CLIENT-IN rule CLIENT-IN/5, line 27"
            );
            let rule = b["steps"].as_array().unwrap().last().unwrap();
            assert_eq!(
                rule["provenance"][1]["file"],
                "layer 1: merge-snippet r1/config"
            );
        } else {
            for (answer, via) in [
                (&original, "198.51.100.2 on Ethernet1/1"),
                (&after, "198.51.100.6 on Ethernet1/2"),
            ] {
                let b = &answer["branches"][0];
                assert_eq!(b["verdict"]["kind"], "deliver");
                let r = b["steps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|s| s["function"] == "r1/route")
                    .unwrap();
                assert_eq!(
                    r["reason"]["detail"],
                    format!("203.0.113.64/26 (ospf) in VRF default via {via}")
                );
            }
        }
        let mcp = mcp_call(
            &s,
            "impact_report",
            json!({"topology":"store","scenario":"edit"}),
        );
        assert_eq!(mcp["isError"], false, "{mcp}");
        // The MCP store alias reports the health of the served snapshot.
        // REST here addresses an immutable twin directly.
        let id = &http["against"]["id"];
        let status = json!({
            "served":id,"newest":id,"loading":null,"reload_error":null,
            "failed_devices":usize::from(unknown)
        });
        assert_eq!(mcp["_meta"]["rsim/freshness"], status);
        let mut expected = http.clone();
        if unknown {
            expected["freshness"] = status;
        }
        assert_eq!(mcp["structuredContent"], expected);
        assert_eq!(http["candidate"], "fail");
        assert_eq!(http["regression"], gate);
        assert_eq!(http["forwarding"][0]["changes"], json!([class]));
    }
}

#[test]
fn an_acl_group_edit_changes_the_unknown_reason_in_blast_and_impact() {
    let dir = root("unknown-reason");
    fixture_store::write_triangle_unread(&dir.join("data"));
    let dst = "203.0.113.65";
    let tcp = query(dst);
    suite(
        &dir,
        "probe",
        json!([
            {"name":"same-path", "claim":"reachable", "query":tcp}
        ]),
    );
    let s = state(&dir, true);
    let base = snapshot(&s);
    let post =
        |path: &str, body: Value, status| expect(send(&s, "POST", path, Some(&body), &[]), status);
    post("/v1/scenarios", json!({"name":"edit"}), 201);
    let edit = snippet(
        "r1",
        "ip access-list CLIENT-IN\n  10 deny tcp addrgroup SALES any\n",
    );
    let v = post("/v1/scenarios/edit/layers", json!({"edits":[edit]}), 201);
    let changed = v["twin"]["id"].as_str().unwrap();
    let report = expect(get(&s, &format!("/v1/twins/{changed}/impact")), 200);
    assert_eq!(report["candidate"], "unknown");
    assert_eq!(report["regression"], "unknown");
    assert_eq!(
        report["forwarding"][0]["changes"],
        json!(["reason_changed"]),
        "{report}"
    );
    for (before, after, prior, next) in [
        (base.as_str(), changed, "OFFICE", "SALES"),
        (changed, base.as_str(), "SALES", "OFFICE"),
    ] {
        let path = format!("/v1/twins/{after}/blast-radius?against={before}");
        let result = post(&path, tcp.clone(), 200);
        let cause = &result["causes"][0];
        assert_eq!(cause["impact"], "reason_changed", "{result}");
        assert_eq!(cause["before"], "unknown");
        assert_eq!(cause["after"], "unknown");
        assert!(cause["before_detail"].as_str().unwrap().contains(prior));
        assert!(cause["after_detail"].as_str().unwrap().contains(next));
        let mut udp = tcp.clone();
        udp["network.transport"] = json!("udp");
        let control = post(&path, udp, 200);
        assert_eq!(control["changed_total"], 0);
    }
    for (name, group, layer) in [(base.as_str(), "OFFICE", false), (changed, "SALES", true)] {
        assert_office(&trace(&s, name, &tcp), group, layer);
        let mut udp = tcp.clone();
        udp["network.transport"] = json!("udp");
        let seen = trace(&s, name, &udp);
        for b in seen["branches"].as_array().unwrap() {
            assert_eq!(b["verdict"]["kind"], "deliver");
            let step = b["steps"]
                .as_array()
                .unwrap()
                .iter()
                .find(|step| step["function"] == "r1/acl-in/Ethernet1/3")
                .unwrap();
            assert_eq!(step["reason"]["code"], "permitted");
            assert!(
                step["reason"]["detail"]
                    .as_str()
                    .unwrap()
                    .contains("CLIENT-IN/20, line 28")
            );
        }
    }
}

#[test]
fn narrowing_an_ace_changes_only_evidence_for_an_unknown_matching_flow() {
    // OFFICE remains unread. The new destination still includes .65, but
    // excludes .129. The edit changes the source span of the winning rule.
    let dir = root("unknown-evidence");
    fixture_store::write_triangle_unread(&dir.join("data"));
    let tcp = query("203.0.113.65");
    suite(
        &dir,
        "probe",
        json!([{"name":"same-path", "claim":"reachable", "query":tcp}]),
    );
    let s = state(&dir, true);
    let base = snapshot(&s);
    let post =
        |path: &str, body: Value, status| expect(send(&s, "POST", path, Some(&body), &[]), status);
    post("/v1/scenarios", json!({"name":"edit"}), 201);
    let edit = snippet(
        "r1",
        "ip access-list CLIENT-IN\n  10 deny tcp addrgroup OFFICE host 203.0.113.65\n",
    );
    let v = post("/v1/scenarios/edit/layers", json!({"edits":[edit]}), 201);
    let changed = v["twin"]["id"].as_str().unwrap();
    let report = expect(get(&s, &format!("/v1/twins/{changed}/impact")), 200);
    assert_eq!(report["candidate"], "unknown");
    assert_eq!(report["regression"], "unknown");
    assert_eq!(
        report["forwarding"][0]["changes"],
        json!(["evidence_changed"]),
        "{report}"
    );
    for (before, after) in [(base.as_str(), changed), (changed, base.as_str())] {
        let path = format!("/v1/twins/{after}/blast-radius?against={before}");
        let result = post(&path, tcp.clone(), 200);
        let cause = &result["causes"][0];
        assert_eq!(cause["impact"], "evidence_changed", "{result}");
        assert_eq!(cause["before"], "unknown");
        assert_eq!(cause["after"], "unknown");
        assert_eq!(cause["before_detail"], cause["after_detail"]);
        assert!(cause["before_detail"].as_str().unwrap().contains("OFFICE"));
        assert!(cause["before_step"].is_object());
        assert_eq!(cause["before_step"]["function"], "r1/acl-in/Ethernet1/3");
        assert_eq!(cause["before_step"], cause["after_step"]);
        let other = post(&path, query("203.0.113.129"), 200);
        let difference = &other["causes"][0];
        let (old, new) = if after == changed {
            ("unknown", "deliver")
        } else {
            ("deliver", "unknown")
        };
        assert_eq!(difference["before"], old, "{other}");
        assert_eq!(difference["after"], new, "{other}");
    }
    assert_office(&trace(&s, &base, &tcp), "OFFICE", false);
    assert_office(&trace(&s, changed, &tcp), "OFFICE", true);
    let resolved = snippet(
        "r1",
        "object-group ip address OFFICE\n  10 host 203.0.113.10\n",
    );
    let restored = post(
        "/v1/scenarios/edit/layers",
        json!({"edits":[resolved]}),
        201,
    );
    let name = restored["twin"]["id"].as_str().unwrap();
    let answer = trace(&s, name, &tcp);
    assert_eq!(
        answer["branches"][0]["verdict"]["reason"]["code"], "denied",
        "{answer}"
    );
    let other = trace(&s, name, &query("203.0.113.129"));
    assert_eq!(other["branches"][0]["verdict"]["kind"], "deliver");
}

#[test]
fn unknown_topology_devices_reject_the_whole_http_and_mcp_filter() {
    let root = triangle("topology-filters");
    let s = state(&root, true);
    let path = "/v1/twins/builtin.leaf-spine/topology";
    let view = |devices: &[&str]| {
        mcp_call(
            &s,
            "get_topology",
            json!({"topology":"leaf-spine","devices":devices,"layers":["physical"]}),
        )
    };
    let one = expect(get(&s, &format!("{path}?device=leaf1&layer=physical")), 200);
    assert_eq!(one["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(one["nodes"][0]["id"], "leaf1");
    assert_eq!(view(&["leaf1"])["structuredContent"], one);
    for devices in [vec!["missing"], vec!["leaf1", "missing"]] {
        let response = get(&s, &format!("{path}?device={}", devices.join(",")));
        assert_eq!(expect(response, 422)["code"], "invalid_filter");
        let result = view(&devices);
        assert_eq!(result["isError"], true, "{result}");
        assert_eq!(
            result["structuredContent"]["error"]["code"],
            "invalid_filter"
        );
    }
    assert_eq!(view(&["leaf1"])["structuredContent"], one);
}

#[test]
fn unpublished_topology_query_keys_cannot_expand_the_http_scope() {
    let s = state(&triangle("topology-keys"), true);
    let path = "/v1/twins/builtin.leaf-spine/topology";
    for key in ["devices", "layers", "scenario", "aroundd"] {
        let response = get(&s, &format!("{path}?device=leaf1&{key}=leaf2"));
        assert_eq!(expect(response, 422)["code"], "invalid_query", "{key}");
    }
    let one = expect(get(&s, &format!("{path}?device=leaf1&layer=physical")), 200);
    assert_eq!(one["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(one["nodes"][0]["id"], "leaf1");
}

#[test]
fn mcp_freshness_identifies_served_results_and_no_scenario_write_or_error() {
    let s = state(&triangle("freshness-of-errors"), true);
    let base = snapshot(&s);
    let created = mcp_call(&s, "create_scenario", json!({"scenario":"edits"}));
    assert_eq!(created["isError"], false, "{created}");
    let failed = mcp_call(
        &s,
        "add_layer",
        json!({"scenario":"edits","edits":[
            {"kind":"state","text":"device-down missing"}
        ]}),
    );
    assert_eq!(
        failed["structuredContent"]["error"]["code"],
        "layer_conflict"
    );
    let error = mcp_call(
        &s,
        "get_topology",
        json!({"topology":"store","around":"missing"}),
    );
    assert_eq!(
        error["structuredContent"]["error"]["code"],
        "invalid_filter"
    );
    for response in [&created, &failed, &error] {
        assert!(response["_meta"].get("rsim/freshness").is_none());
        assert!(response["structuredContent"].get("freshness").is_none());
    }
    let valid = mcp_call(
        &s,
        "get_topology",
        json!({"topology":"store","around":"r1"}),
    );
    assert_eq!(valid["isError"], false, "{valid}");
    assert_eq!(valid["_meta"]["rsim/freshness"]["served"], base);
    assert!(valid["structuredContent"].get("freshness").is_none());
}
