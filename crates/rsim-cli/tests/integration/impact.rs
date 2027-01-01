//! The guardrail suites and the impact report of `rsim` on a store twin of
//! the OSPF triangle of the NX-OS switches r1, r2 and r3.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};

use rsim_test_support::fixture_store;

/// A new folder of the test `name` with the data folder of the triangle.
#[allow(clippy::disallowed_methods)]
fn folders(name: &str) -> (PathBuf, String) {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&root);
    let data = root.join("data");
    fixture_store::write_triangle(&data);
    let topology = format!("store:{}", data.display());
    (root, topology)
}

fn rsim(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rsim"))
        .args(args)
        .output()
        .expect("rsim runs")
}

fn json_of(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

/// A path query from the LAN host of r1 to `dst`.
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

/// Writes the suite `name` in `dir` and gives the path of its file.
#[allow(clippy::disallowed_methods)]
fn suite(dir: &Path, name: &str, assertions: Value) -> String {
    let path = dir.join(format!("{name}.json"));
    let text = json!({"rsim_suite": 1, "name": name, "assertions": assertions}).to_string();
    std::fs::write(&path, text).unwrap();
    path.display().to_string()
}

/// The assertion that the LAN host of r1 reaches r2, and the assertion
/// that it does not reach the BGP network behind r2.
fn guardrails() -> Value {
    json!([
        {"name": "to-r2", "claim": "reachable", "query": query("203.0.113.65")},
        {"name": "bgp-net", "claim": "isolated", "query": query("192.0.2.130")},
    ])
}

#[test]
fn the_suite_command_gives_the_exit_code_of_the_result_of_the_suite() {
    let (root, topology) = folders("rsim-cli-suite");
    let run = |file: &str, down: &[&str]| {
        let mut a = vec![
            "suite",
            topology.as_str(),
            "--suite",
            file,
            "--format",
            "json",
        ];
        for d in down {
            a.extend(["--down", *d]);
        }
        rsim(&a)
    };
    let pass = suite(&root, "pass", guardrails());
    let o = run(&pass, &[]);
    let v = json_of(&o);
    assert_eq!(o.status.code(), Some(0), "{v:#}");
    assert_eq!(v["kind"], "suite");
    assert_eq!(v["suite"], "pass");
    assert_eq!(v["result"], "pass");
    assert_eq!(v["assertions"][0]["result"], "pass");
    assert_eq!(v["assertions"][0]["evidence"], json!([]));

    // The route to the BGP network is unknown with a link down.
    let o = run(&pass, &["r1:Ethernet1/1"]);
    let v = json_of(&o);
    assert_eq!(o.status.code(), Some(3), "{v:#}");
    assert_eq!(v["result"], "unknown");
    assert_eq!(v["twin"]["layers"], json!(["link-down r1:Ethernet1/1"]));
    let row = &v["assertions"][1];
    assert_eq!(
        (&row["result"], &row["claim_result"], &row["expect"]),
        (&json!("unknown"), &json!("unknown"), &json!("confirmed"))
    );
    assert!(
        row["evidence"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("bgp route not computed"),
        "{row:#}"
    );

    // A failed assertion decides the result before an unknown assertion.
    let o = run(&pass, &["r1:Ethernet1/1", "r2:Ethernet1/2"]);
    let v = json_of(&o);
    assert_eq!(o.status.code(), Some(1), "{v:#}");
    assert_eq!(v["result"], "fail");
    assert_eq!(v["assertions"][0]["claim_result"], "refuted");

    // An assertion passes with the result that it expects.
    let expect = suite(
        &root,
        "expect",
        json!([
            {"name": "bgp-net-open", "claim": "reachable", "query": query("192.0.2.130"), "expect": "refuted"},
            {"name": "reply", "claim": "stateful-symmetry", "query": query("203.0.113.65"), "expect": "unknown"},
        ]),
    );
    let o = run(&expect, &[]);
    assert_eq!(o.status.code(), Some(0), "{:#}", json_of(&o));

    // A suite with a claim that does not exist, and a file that is no suite.
    let bad = suite(
        &root,
        "bad",
        json!([{"name": "a", "claim": "no-such-claim"}]),
    );
    let o = run(&bad, &[]);
    let v = json_of(&o);
    assert_eq!(o.status.code(), Some(1), "{v:#}");
    assert_eq!(v["error"]["code"], "invalid_suite");
    assert!(
        v["error"]["detail"]
            .as_str()
            .unwrap()
            .ends_with("assertion a: no-such-claim is not a claim"),
        "{v:#}"
    );
    let o = run(&root.join("none.json").display().to_string(), &[]);
    assert_eq!(json_of(&o)["error"]["code"], "invalid_suite");
}

#[test]
fn the_impact_command_reports_the_changes_of_a_link_down_in_3_buckets() {
    let (root, topology) = folders("rsim-cli-impact");
    let file = suite(&root, "guardrails", guardrails());
    let run = |down: &[&str]| {
        let mut a = vec!["impact", topology.as_str(), "--suite", file.as_str()];
        a.extend(["--format", "json"]);
        for d in down {
            a.extend(["--down", *d]);
        }
        rsim(&a)
    };
    let o = run(&["r1:Ethernet1/1"]);
    let v = json_of(&o);
    // The assertion of the BGP network passes on the base and is unknown
    // with the layer.
    assert_eq!(o.status.code(), Some(3), "{v:#}");
    assert_eq!(v["kind"], "impact");
    assert_eq!(v["suites"], json!(["guardrails"]));
    assert_eq!(v["twin"]["layers"], json!(["link-down r1:Ethernet1/1"]));
    assert_eq!(v["against"]["id"], v["twin"]["base"]);
    assert_eq!(v["against"]["layers"], json!([]));

    let confirmed = &v["confirmed"];
    let routes = confirmed["routes"].as_array().unwrap();
    assert_eq!(confirmed["routes_total"], 9);
    assert_eq!(routes.len(), 9);
    let route = |device: &str, prefix: &str| {
        routes
            .iter()
            .find(|r| r["device"] == device && r["prefix"] == prefix)
            .unwrap_or_else(|| panic!("no route {device} {prefix}: {routes:#?}"))
    };
    let moved = route("r1", "203.0.113.64/26");
    assert_eq!(moved["change"], "changed");
    assert_eq!(moved["function"], "r1/route");
    assert_eq!(
        moved["before"]["next_hops"],
        json!(["198.51.100.2@Ethernet1/1"])
    );
    assert_eq!(
        moved["after"]["next_hops"],
        json!(["198.51.100.6@Ethernet1/2"])
    );
    assert_eq!(moved["after"]["kind"], "ospf");
    let gone = route("r1", "198.51.100.0/30");
    assert_eq!(gone["change"], "removed");
    assert_eq!(gone["after"], Value::Null);
    let sessions: Vec<(&str, &str, &str, &str)> = confirmed["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["protocol"].as_str().unwrap(),
                s["device"].as_str().unwrap(),
                s["peer"].as_str().unwrap(),
                s["before"]["state"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        sessions,
        [
            ("ospf", "r1", "192.0.2.2", "FULL"),
            ("ospf", "r2", "192.0.2.1", "FULL")
        ]
    );
    assert_eq!(confirmed["assertions"], json!([]));

    let uncertain = v["uncertain"].as_array().unwrap();
    assert_eq!(uncertain.len(), 1, "{uncertain:#?}");
    let u = &uncertain[0];
    assert_eq!(u["cause"], "U16");
    assert_eq!(u["reason"], "bgp route not computed");
    assert_eq!(u["routes_total"], 1);
    assert_eq!(u["routes"][0]["prefix"], "192.0.2.128/25");
    assert_eq!(u["routes"][0]["before"]["kind"], "bgp");
    assert_eq!(
        u["routes"][0]["after"]["unknown"],
        "bgp route not computed: no bgp process of the vrf"
    );
    let a = &u["assertions"][0];
    assert_eq!(
        (
            &a["assertion"],
            &a["before"],
            &a["after"],
            &a["claim_after"]
        ),
        (
            &json!("bgp-net"),
            &json!("pass"),
            &json!("unknown"),
            &json!("unknown")
        )
    );
    assert_eq!(a["rows"][0]["change"], "changed");
    assert_eq!(
        v["unchanged"]["compared"],
        json!([
            "forwarding tables",
            "bgp sessions",
            "ospf adjacencies",
            "unhandled config lines",
            "function identifiers",
            "layer spans of the functions",
            "attachments"
        ])
    );
    assert_eq!(v["unchanged"]["devices"], json!([]));

    // The same request gives the same bytes.
    assert_eq!(run(&["r1:Ethernet1/1"]).stdout, o.stdout);

    // A list of routes has `limit` routes at most, and the total has each.
    let o = rsim(&[
        "impact",
        topology.as_str(),
        "--down",
        "r1:Ethernet1/1",
        "--limit",
        "2",
        "--format",
        "json",
    ]);
    let v = json_of(&o);
    assert_eq!(o.status.code(), Some(0), "{v:#}");
    assert_eq!(v["confirmed"]["routes"].as_array().unwrap().len(), 2);
    assert_eq!(v["confirmed"]["routes_total"], 9);
    assert_eq!(v["suites"], json!([]));

    // r2 has no link with 2 links down, and the assertion that passed fails.
    let o = run(&["r1:Ethernet1/1", "r2:Ethernet1/2"]);
    let v = json_of(&o);
    assert_eq!(o.status.code(), Some(1), "{v:#}");
    let a = &v["confirmed"]["assertions"][0];
    assert_eq!(
        (&a["assertion"], &a["before"], &a["after"]),
        (&json!("to-r2"), &json!("pass"), &json!("fail"))
    );

    // The command needs a layer.
    let o = rsim(&["impact", topology.as_str()]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn the_impact_gate_exits_3_when_a_failed_assertion_becomes_unknown() {
    let (root, topology) = folders("rsim-cli-impact-gate");
    // On the base twin, the BGP prefix behind r2 is not reachable from r1,
    // so `reachable` is refuted (Fail). With r1:Ethernet1/1 down, the route
    // is unknown (U16), so the assertion becomes Unknown. The gate must exit
    // with 3 rather than 0.
    let file = suite(
        &root,
        "fail-to-unknown",
        json!([
            {"name": "bgp-net-reach", "claim": "reachable", "query": query("192.0.2.130")},
        ]),
    );
    let o = rsim(&[
        "impact",
        topology.as_str(),
        "--suite",
        file.as_str(),
        "--down",
        "r1:Ethernet1/1",
        "--format",
        "json",
    ]);
    let v = json_of(&o);
    assert_eq!(o.status.code(), Some(3), "{v:#}");
    let u = &v["uncertain"][0]["assertions"][0];
    assert_eq!(
        (&u["assertion"], &u["before"], &u["after"]),
        (&json!("bgp-net-reach"), &json!("fail"), &json!("unknown"))
    );
}

#[test]
fn the_query_claims_give_the_reachability_and_the_stateful_symmetry_of_a_fixture() {
    let claim = |name: &str, dst: &str| {
        let o = rsim(&[
            "mini-enterprise",
            "claim",
            "run",
            name,
            "--source.ip",
            "172.31.10.20",
            "--destination.ip",
            dst,
            "--network.transport",
            "udp",
            "--source.port",
            "40000",
            "--destination.port",
            "53",
            "--format",
            "json",
        ]);
        (o.status.code(), json_of(&o))
    };
    let (code, v) = claim("reachable", "10.20.0.53");
    assert_eq!(
        (code, &v["result"]),
        (Some(0), &json!("confirmed")),
        "{v:#}"
    );
    assert_eq!(v["evidence"][0]["observed"], json!(["deliver"]));
    let (code, v) = claim("isolated", "10.20.0.53");
    assert_eq!((code, &v["result"]), (Some(1), &json!("refuted")), "{v:#}");
    // The request and its reply pass the session of the firewall.
    let (code, v) = claim("stateful-symmetry", "10.20.0.53");
    assert_eq!(
        (code, &v["result"]),
        (Some(0), &json!("confirmed")),
        "{v:#}"
    );
    assert_eq!(v["evidence"][0]["expected"], json!(["fra01-fgt-01"]));
    assert_eq!(v["evidence"][0]["observed"], json!(["fra01-fgt-01"]));
}

#[test]
fn zero_route_limit_preserves_totals_and_scope_without_rendering_rows() {
    let (_root, topology) = folders("rsim-impact-zero");
    let run = |limit: &str| {
        let o = rsim(&[
            "impact",
            &topology,
            "--down",
            "r1:Ethernet1/1",
            "--limit",
            limit,
            "--format",
            "json",
        ]);
        assert!(o.status.success(), "{o:?}");
        json_of(&o)
    };
    let mut full = run("50");
    let zero = run("0");
    assert_eq!(full["confirmed"]["routes_total"], 9);
    full["confirmed"]["routes"] = json!([]);
    for group in full["uncertain"].as_array_mut().unwrap() {
        if group.get("routes").is_some() {
            group["routes"] = json!([]);
        }
    }
    assert_eq!(zero, full);
}

#[test]
fn reset_claims_stay_decided_in_a_suite_and_after_a_reroute() {
    let (root, topology) = folders("rsim-reset-claims");
    let mut rst = query("203.0.113.65");
    rst["tcp_flags"] = json!(["rst"]);
    let file = suite(
        &root,
        "resets",
        json!([
            {"name":"delivery", "claim":"reachable", "query":rst},
            {"name":"known", "claim":"no-unknown", "query":rst},
            {"name":"return", "claim":"stateful-symmetry", "query":rst},
        ]),
    );
    for action in ["suite", "impact", "suite"] {
        let mut args = vec![action, &topology, "--suite", &file, "--format", "json"];
        if action == "impact" {
            args.extend(["--down", "r1:Ethernet1/1"]);
        }
        let o = rsim(&args);
        let v = json_of(&o);
        assert_eq!(o.status.code(), Some(0), "{v:#}");
        if action == "impact" {
            assert_eq!(v["candidate"], "pass");
            assert_eq!(v["regression"], "pass");
        } else {
            assert_eq!(v["result"], "pass");
            assert_eq!(v["assertions"][1]["claim_result"], "confirmed");
            assert_eq!(v["assertions"][2]["claim_result"], "confirmed");
        }
    }
}

#[test]
#[allow(clippy::disallowed_methods)]
fn impact_separates_a_failed_candidate_from_an_unknown_or_failing_base() {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "impact-unknown-{}",
        u64::from_le_bytes(fixture_store::random())
    ));
    let data = root.join("data");
    fixture_store::write_triangle_unread(&data);
    let topology = format!("store:{}", data.display());
    let scenarios = root.join("scenarios").display().to_string();
    let edit = json!({"kind":"merge-snippet","device":"r1","section":"config",
        "text":"ip access-list CLIENT-IN\n  5 deny tcp any any\n"})
    .to_string();
    for args in [
        vec!["create", "deny"],
        vec!["add-layer", "deny", "--edit", &edit],
    ] {
        let mut a = vec!["scenario"];
        a.extend(args);
        a.extend([
            "--store",
            topology.strip_prefix("store:").unwrap(),
            "--scenarios",
            &scenarios,
            "--format",
            "json",
        ]);
        let output = rsim(&a);
        assert!(output.status.success(), "{output:?}");
    }
    let checks = |topology: &str, file: &str, layers: &[&str], gate: &str, exit: i32| {
        let mut args = vec!["impact", topology, "--suite", file];
        args.extend_from_slice(layers);
        let text = rsim(&args);
        let result = String::from_utf8_lossy(&text.stdout);
        assert_eq!(text.status.code(), Some(exit), "{text:?}");
        assert!(result.contains("candidate: fail\n"), "{result}");
        assert!(result.contains(&format!("gate: {gate}\n")), "{result}");
        args.extend(["--format", "json"]);
        let json = rsim(&args);
        let v = json_of(&json);
        assert_eq!(json.status.code(), Some(exit), "{v:#}");
        assert_eq!(v["candidate"], "fail");
        assert_eq!(v["regression"], gate);
        v
    };
    let path = suite(
        &root,
        "reach",
        json!([{"name":"office", "claim":"reachable", "query":query("203.0.113.65")}]),
    );
    let v = checks(
        &topology,
        &path,
        &["--scenario", "deny", "--scenarios", &scenarios],
        "unknown",
        3,
    );
    let row = &v["confirmed"]["assertions"][0];
    assert_eq!(row["before"], "unknown");
    assert_eq!(row["after"], "fail");
    let (other, known) = folders("impact-failed-base");
    let file = suite(
        &other,
        "isolated",
        json!([{"name":"isolation", "claim":"isolated", "query":query("203.0.113.65")}]),
    );
    checks(&known, &file, &["--down", "r1:Ethernet1/1"], "pass", 0);
    std::fs::remove_dir_all(root).unwrap();
    std::fs::remove_dir_all(other).unwrap();
}

#[test]
fn impact_shows_a_reroute_when_the_assertion_still_passes() {
    let (root, topology) = folders("impact-reroute");
    let file = suite(
        &root,
        "reach",
        json!([
            {"name":"to-r2","claim":"reachable","query":query("203.0.113.65")}
        ]),
    );
    let args = [
        "impact",
        &topology,
        "--suite",
        &file,
        "--down",
        "r1:Ethernet1/1",
    ];
    let result = rsim(&[&args[..], &["--format", "json"]].concat());
    let v = json_of(&result);
    assert_eq!(result.status.code(), Some(0), "{v}");
    assert_eq!(v["confirmed"]["assertions"], json!([]));
    assert_eq!(
        v["forwarding"],
        json!([
            {"suite":"reach","assertion":"to-r2","changes":["rerouted"]}
        ])
    );
    assert!(String::from_utf8_lossy(&rsim(&args).stdout).contains("rerouted"));
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_last_iosxe_trunk_withdraws_both_svi_routes_in_impact_and_breaks_delivery() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("single-iosxe-trunk");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_xe_single_trunk(&dir);
    let topology = format!("store:{}", dir.display());
    for end in ["r1:GigabitEthernet1/0/1", "r2:GigabitEthernet1/0/1"] {
        let flags = ["--down", end, "--format", "json"];
        let output = rsim(&[&["impact", topology.as_str()][..], &flags].concat());
        let report = json_of(&output);
        assert!(output.status.success(), "{report:#}");
        let confirmed = &report["confirmed"];
        for device in ["r1", "r2"] {
            let routes = confirmed["routes"].as_array().unwrap();
            assert!(
                routes.iter().any(|r| r["device"] == device
                    && r["prefix"] == "198.51.100.0/24"
                    && r["change"] == "removed"),
                "{report:#}"
            );
            let sessions = confirmed["sessions"].as_array().unwrap();
            for protocol in ["ospf", "bgp"] {
                assert!(
                    sessions
                        .iter()
                        .any(|s| s["device"] == device && s["protocol"] == protocol),
                    "{report:#}"
                );
            }
        }
        let output = rsim(
            &[
                &[
                    "blast-radius",
                    topology.as_str(),
                    "--ingress",
                    "r1/GigabitEthernet1/0/2",
                    "--source.ip",
                    "192.0.2.10",
                    "--destination.ip",
                    "198.51.100.2",
                    "--network.transport",
                    "tcp",
                    "--destination.port",
                    "443",
                ][..],
                &flags,
            ]
            .concat(),
        );
        let result = json_of(&output);
        assert!(output.status.success(), "{result:#}");
        assert_eq!(result["changed_total"], 1, "{result:#}");
        assert_eq!(
            result["changed"][0]["before"]["verdict_kind"], "deliver",
            "{result:#}"
        );
        assert_eq!(
            result["changed"][0]["after"]["verdict_kind"], "drop",
            "{result:#}"
        );
    }
}

/// Each router has one independent external peer. A missing router has no manifest.
fn peer_snapshot(dir: &Path, time: u64, r2: Option<&str>) -> String {
    use rsim_store::{Class, DeviceUpdate, Format, HaSetting, SectionEntry, SectionStatus, Store};
    let store = Store::open(dir.join("store"), fixture_store::keys(dir)).unwrap();
    let mut cycle = store.begin(time).unwrap();
    for (n, state) in [(1, Some("Established")), (2, r2)] {
        let Some(state) = state else { continue };
        let peer = format!("192.0.2.{}", 2 * n);
        let mut neighbor = json!({"remote-as":"64501","address-family":{"ipv4-unicast":{}}});
        if state == "Idle (Admin)" {
            neighbor["shutdown"] = json!({});
        }
        let mut config = json!({
            "interfaces":{"ethernet":{"eth0":{"address":[format!("192.0.2.{}/31", 2*n+1)]},"eth1":{"address":[format!("198.51.100.{}/31", 2*n+1)]}}},
            "protocols":{"bgp":{"system-as":"64496","neighbor":{&peer:neighbor}}}
        });
        let mut sessions = json!({"default":{"ipv4Unicast":{
            "as":64496,"vrfName":"default","peers":{&peer:{
                "state":state,"localAs":64496,"remoteAs":64501,"idType":"ipv4"
            }}
        }}});
        let section = |name: &str, value: Value, class| {
            let hash = store.put_blob(value.to_string().as_bytes()).unwrap();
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
        if state == "no peers" {
            config["protocols"]["bgp"]["neighbor"] = json!({});
            sessions["default"]["ipv4Unicast"]["peers"] = json!({});
        }
        let mut sections = vec![section("config", config, Class::Configuration)];
        if state != "unread" {
            sections.push(section("bgp_sessions", sessions, Class::Observation));
        }
        cycle
            .add(DeviceUpdate {
                device: format!("r{n}"),
                vendor: "vyos".into(),
                collected_at: time,
                sections,
                tables: Default::default(),
                management_address: None,
                ssh_host_key: None,
                other_names: vec!["shared".into()],
                ha: HaSetting::None,
            })
            .unwrap();
    }
    cycle.prepare().unwrap().unwrap().publish().unwrap();
    format!("store:{}", dir.display())
}

#[test]
fn missing_named_peer_evidence_blocks_a_suite_and_its_impact_gate() {
    use rsim_cli::{impact, model, suites};
    let (root, _) = fixture_store::temporary();
    let snap = |step: u64, state| {
        peer_snapshot(
            &root.path().join(format!("data{step}")),
            fixture_store::TIME + 1000 * step,
            state,
        )
    };
    let idle = snap(0, Some("Idle"));
    let absent = snap(1, None);
    let restored = snap(2, Some("Idle"));
    let up = snap(3, Some("Established"));
    let shut = snap(4, Some("Idle (Admin)"));
    let unread = snap(5, Some("unread"));
    let empty = snap(6, Some("no peers"));
    let direct = |topology: &str, names: &str, code| {
        let o = rsim(&[
            topology,
            "claim",
            "run",
            "bgp-peers-up",
            "--device",
            names,
            "--format",
            "json",
        ]);
        let v = json_of(&o);
        assert_eq!(o.status.code(), Some(code), "{v}");
        v
    };
    for t in [&idle, &restored] {
        let v = direct(t, "r1,r2", 1);
        assert_eq!(v["counts"], json!({"confirmed":1,"refuted":1,"unknown":0}));
        assert_eq!(v["evidence"][1]["observed"], json!(["Idle"]));
    }
    assert_eq!(direct(&up, "r1,r2", 0)["counts"]["confirmed"], 2);
    assert_eq!(direct(&shut, "r1,r2", 0)["counts"]["confirmed"], 1);
    assert_eq!(direct(&shut, "r2", 3)["evidence"], json!([]));
    assert_eq!(
        direct(&unread, "r2", 3)["evidence"][0]["reason"],
        "not_collected"
    );
    assert_eq!(direct(&absent, "r1", 0)["counts"]["confirmed"], 1);
    let required = suite(
        root.path(),
        "required",
        json!([{"name":"peers","claim":"bgp-peers-up","devices":["r1","r2"],"expect":"unknown"}]),
    );
    for args in [
        vec![
            absent.as_str(),
            "claim",
            "run",
            "bgp-peers-up",
            "--device",
            "r1,r2",
        ],
        vec!["suite", &absent, "--suite", &required],
        vec!["impact", &absent, "--suite", &required, "--down", "r1:eth1"],
    ] {
        let out = rsim(&args);
        assert_eq!(out.status.code(), Some(3));
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            text.lines().any(|line| line
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .any(|words| words == ["r2", "not_in_twin"])
                && line.contains("snapshot inventory")),
            "{text}"
        );
    }
    assert_eq!(direct(&empty, "r2", 3)["evidence"], json!([]));
    let repeated = rsim(&[
        &absent,
        "claim",
        "run",
        "bgp-peers-up",
        "--device",
        "r2",
        "--device",
        "r1",
        "--format",
        "json",
    ]);
    assert_eq!(repeated.status.code(), Some(3));
    assert_eq!(json_of(&repeated)["evidence"][1]["subject"], "r2");
    let file = suite(
        root.path(),
        "unread",
        json!([{"name":"unread","claim":"bgp-peers-up","devices":["r2"],"expect":"unknown"}]),
    );
    let o = rsim(&["suite", &unread, "--suite", &file, "--format", "json"]);
    assert_eq!(o.status.code(), Some(3), "{:?}", json_of(&o));
    for (names, confirmed) in [("r1,r2", 1), ("r2", 0), ("r2,r1,r2", 1)] {
        let v = direct(&absent, names, 3);
        assert_eq!(
            v["counts"],
            json!({"confirmed":confirmed,"refuted":0,"unknown":1})
        );
        let gap = &v["evidence"][confirmed];
        assert_eq!(gap["subject"], "r2");
        assert_eq!(gap["reason"], "not_in_twin");
        assert_eq!(gap["observed"], Value::Null);
    }
    assert_eq!(
        direct(&idle, "shared", 3)["evidence"][0]["reason"],
        "ambiguous_device"
    );
    assert_eq!(
        direct(&idle, "r2,r3", 1)["counts"],
        json!({"confirmed":0,"refuted":1,"unknown":1})
    );
    for names in [json!(["r1", "r2"]), json!(["r2"])] {
        for expect in ["confirmed", "unknown"] {
            let file = suite(
                root.path(),
                "peers",
                json!([{"name":"up","claim":"bgp-peers-up","devices":names,"expect":expect}]),
            );
            for cmd in ["suite", "impact"] {
                let mut args = vec![cmd, &absent, "--suite", &file, "--format", "json"];
                if cmd == "impact" {
                    args.extend(["--down", "r1:eth1"]);
                }
                let o = rsim(&args);
                let v = json_of(&o);
                assert_eq!(o.status.code(), Some(3), "{v}");
                if cmd == "suite" {
                    assert_eq!(v["assertions"][0]["evidence"][0]["subject"], "r2");
                } else {
                    assert_eq!(v["candidate"], "unknown");
                    assert_eq!(v["regression"], "unknown");
                }
            }
            let compare = |base, candidate| {
                let report = impact::report(
                    candidate,
                    &model::load(candidate).unwrap(),
                    &model::load(base).unwrap(),
                    &[suites::read_file(&file).unwrap()],
                    None,
                )
                .unwrap();
                serde_json::to_value(report).unwrap()
            };
            let v = compare(&idle, &absent);
            assert_ne!(v["twin"]["id"], v["against"]["id"]);
            assert_eq!(v["regression"], "unknown", "{v}");
            let a = v["uncertain"]
                .as_array()
                .unwrap()
                .iter()
                .find_map(|g| g["assertions"].get(0))
                .unwrap();
            assert_eq!(a["before"], "fail");
            assert_eq!(a["after"], "unknown");
            assert_eq!(a["validation"][0]["subject"], "r2");
            assert_eq!(compare(&absent, &restored)["candidate"], "fail");
            assert_eq!(
                compare(&up, &restored)["regression"],
                if expect == "confirmed" {
                    "fail"
                } else {
                    "pass"
                }
            );
            assert_eq!(
                compare(&restored, &up)["candidate"],
                if expect == "confirmed" {
                    "pass"
                } else {
                    "fail"
                }
            );
        }
    }
}
