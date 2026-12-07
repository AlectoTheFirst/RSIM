//! The guardrail suites and the impact report of the REST API: the suite
//! routes, the impact route and their MCP tools on the triangle store, and
//! one impact request on the demo store.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_cli::scenarios::Scenarios;
use rsim_cli::suites::Suites;
use serde_json::{Value, json};

#[path = "../../rsim-cli/tests/support/fixture_store.rs"]
mod fixture_store;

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

    // The route to the BGP network is unknown with a link down.
    let path = format!("/v1/twins/{twin}/suites/guardrails?down=r1:Ethernet1/1");
    let v = expect(get(&s, &path), 200);
    assert_eq!(v["result"], "unknown");
    assert_eq!(v["twin"]["layers"], json!(["link-down r1:Ethernet1/1"]));
    assert_eq!(v["assertions"][1]["result"], "unknown");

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
    // The same request gives the same bytes.
    let first = get(&s, &path).body;
    assert_eq!(get(&s, &path).body, first);

    let v = expect(get(&s, &format!("{path}&limit=2&suite=guardrails")), 200);
    assert_eq!(v["confirmed"]["routes"].as_array().unwrap().len(), 2);
    assert_eq!(v["confirmed"]["routes_total"], 9);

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
    let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let keys = format!(
        "{}\n{}\n",
        hex(fixture_store::random()),
        hex(fixture_store::random())
    );
    std::fs::write(data.join("keys"), &keys).unwrap();
    let keys = rsim_store::Keys::from_hex(&keys).unwrap();
    let store = rsim_store::Store::open(data.join("store"), keys).unwrap();
    let demo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../demo");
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

#[test]
#[ignore = "slow-e2e"]
fn one_impact_request_on_the_demo_store_reports_each_bucket_of_a_change() {
    let root = root("demo");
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
    let snippet = |device: &str, text: &str| json!({"kind": "merge-snippet", "device": device, "section": "config", "text": text});
    post("/v1/scenarios", json!({"name": "change-43"}));
    let layers = [
        json!({"title": "open the database port", "edits": [snippet(
            "fra-dc-bl1",
            "ip access-list DC-IN\n  5 permit tcp any 10.11.30.0/24 eq 1433\n",
        )]}),
        json!({"title": "block the reply of the shop", "edits": [snippet(
            "fra-dc-leaf1",
            "ip access-list SHOP-OUT\n  10 deny tcp 10.11.10.0/24 eq 443 10.22.110.0/24\n  100 permit ip any any\ninterface Vlan10\n  ip access-group SHOP-OUT in\n",
        )]}),
        json!({"title": "uplink of fra-acc5", "edits": [
            {"kind": "state", "text": "link-down fra-acc5:TenGigabitEthernet1/1/1"},
        ]}),
        json!({"title": "line with no handler", "edits": [snippet("par-acc4", "rsim test-stanza 1\n")]}),
    ];
    let mut twin = String::new();
    for layer in layers {
        let v = post("/v1/scenarios/change-43/layers", layer);
        twin = v["twin"]["id"].as_str().unwrap().to_string();
    }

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
    // The assertions that pass on the base and fail with the layers.
    let changed: Vec<(&str, &str, &str)> = confirmed["assertions"]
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
        .collect();
    assert_eq!(
        changed,
        [
            ("paris-to-shop-reply", "pass", "fail"),
            ("database-port-closed", "pass", "fail")
        ]
    );
    // The request to the shop still delivers, and its reply drops.
    let symmetry = confirmed["symmetry"].as_array().unwrap();
    let shop = symmetry
        .iter()
        .find(|s| s["assertion"] == "paris-to-shop")
        .unwrap();
    assert_eq!(
        (&shop["before"], &shop["after"], &shop["regression"]),
        (&json!("symmetric"), &json!("reply fails"), &json!(true))
    );
    assert!(
        shop["detail"].as_str().unwrap().contains("SHOP-OUT"),
        "{shop:#}"
    );
    let open = symmetry
        .iter()
        .find(|s| s["assertion"] == "database-port-closed")
        .unwrap();
    assert_eq!(
        (&open["before"], &open["after"], &open["regression"]),
        (&json!("not delivered"), &json!("symmetric"), &json!(false))
    );

    // The uncertain impact by cause.
    let uncertain = v["uncertain"].as_array().unwrap();
    let causes: Vec<&str> = uncertain
        .iter()
        .map(|u| u["cause"].as_str().unwrap())
        .collect();
    assert_eq!(causes, ["S4", "unhandled-stanza"]);
    assert_eq!(
        uncertain[0]["reason"],
        "spanning tree state not known after link down"
    );
    let ports = uncertain[0]["ports"].as_array().unwrap();
    assert!(
        ports.contains(&json!("fra-acc5/port/TenGigabitEthernet1/1/2")),
        "{ports:#?}"
    );
    assert_eq!(
        uncertain[1]["unhandled"],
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
    let symmetry = |twin: &str| {
        let body = flow("10.22.110.21", "10.11.10.11", "tcp", 443);
        let r = send(
            &s,
            "POST",
            &format!("/v1/twins/{twin}/queries"),
            Some(&body),
            &[],
        );
        assert_eq!(r.status, 303, "{}", String::from_utf8_lossy(&r.body));
        let at = r.header("location").unwrap().to_string();
        expect(get(&s, &format!("{at}/claims/stateful-symmetry")), 200)
    };
    assert_eq!(symmetry(&base)["result"], "confirmed");
    let queried = symmetry(&twin);
    assert_eq!(queried["result"], "refuted");
    assert_eq!(queried["evidence"][0]["reason"], "reply_fails");

    // The same request gives the same bytes, and the tool gives the report.
    assert_eq!(get(&s, &path).body, bytes);
    let r = mcp_call(
        &s,
        "impact_report",
        json!({"topology": "store", "scenario": "change-43"}),
    );
    assert_eq!(r["structuredContent"], v);
}
