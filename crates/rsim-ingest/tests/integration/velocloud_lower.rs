//! The lowering of the VeloCloud edges of an enterprise on synthetic
//! sections: the tunnels of a path and the results of their candidates, the
//! firewall, the business policy, the route order, the LAN BGP of a
//! segment, the link steering, the hub of a cluster with each HA setting of
//! the store device, 2 enterprises, the
//! determinism of the twin, the links of the join to a switch on the LAN
//! side and to a router on the WAN side, and a WAN gateway on an SVI with no
//! link.

use std::collections::BTreeMap;
use std::net::IpAddr;

use delta::assemble_scenario;
use rsim_core::{AlternativeKind, ExitPoint, Header, PROTO_TCP, ReasonCode, Verdict, VerdictKind};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_ingest::collected::{Collected, LinkRow, MacRow, NeighbourRow, row_span};
use rsim_ingest::estate::{Estate, Input, assemble};
use rsim_ingest::scenario::Layer;
use rsim_store::HaSetting;
use rsim_test_support::delta;
use serde_json::{Value, json};

const STORE: &str = "vco-orch1-ent-1";
const BR: &str = "vco-orch1-ent-1/edge/e-br";
const HUB: &str = "vco-orch1-ent-1/edge/e-hub";
const SELECT: &str = "vco-orch1-ent-1/edge/e-br/sdwan/select/1/e-hub";
const BACKHAUL: &str = "vco-orch1-ent-1/edge/e-br/sdwan/select/1/e-hub/backhaul";

const SECTIONS: &[&str] = &[
    "aggregates",
    "bgp_sessions",
    "edge_modules",
    "edges",
    "object_groups",
    "profiles",
    "route_table",
    "sdwan_peers",
];

fn fixture(name: &str) -> Value {
    let path = format!(
        "{}/tests/fixtures/velocloud/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_slice(&bytes).unwrap()
}

/// The sections of the fixtures; `edge_state` has the bytes of `edges`.
fn base() -> BTreeMap<String, Value> {
    let mut m: BTreeMap<String, Value> = SECTIONS
        .iter()
        .map(|s| (s.to_string(), fixture(s)))
        .collect();
    m.insert("edge_state".into(), fixture("edges"));
    // These controls model an available hub. Held modules are exercised
    // separately with the original freshness flag.
    m.get_mut("edge_modules").unwrap()["e-hub"]["_freshness"]["stale"] = json!(false);
    m
}

/// Gives `edge_state` the content of `edges`.
fn sync_state(m: &mut BTreeMap<String, Value>) {
    let edges = m["edges"].clone();
    m.insert("edge_state".into(), edges);
}

fn input(store: &str, m: &BTreeMap<String, Value>) -> Input {
    Input::Velocloud {
        name: store.to_string(),
        sections: m
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    (
                        serde_json::to_vec_pretty(v).unwrap(),
                        format!("{store}/{k}@b1"),
                    ),
                )
            })
            .collect(),
    }
}

fn estate(m: &BTreeMap<String, Value>) -> Estate {
    assemble(vec![input(STORE, m)])
}

fn twin(m: &BTreeMap<String, Value>) -> Twin {
    estate(m).builder.build().expect("the twin builds")
}

/// The edge-specific data of the module `index` of the branch edge.
fn branch_module(m: &mut BTreeMap<String, Value>, index: usize) -> &mut Value {
    &mut m.get_mut("edges").unwrap()[0]["configuration"]["enterprise"]["modules"][index]["edgeSpecificData"]
}

/// The outbound firewall rules of the branch edge permit each packet.
fn open_firewall(m: &mut BTreeMap<String, Value>) {
    branch_module(m, 3)["segments"][0]["outbound"] = json!([
        {"name": "allow-all", "ruleLogicalId": "fw-all", "match": {},
         "action": {"allow_or_deny": "allow"}}
    ]);
    sync_state(m);
}

/// The segment `corp` of each edge has no LAN BGP neighbour.
fn no_lan_bgp(m: &mut BTreeMap<String, Value>) {
    for e in m.get_mut("edges").unwrap().as_array_mut().unwrap() {
        e["configuration"]["enterprise"]["modules"][0]["edgeSpecificData"]["segments"][0]["bgp"]
            ["neighbors"] = json!([]);
    }
    sync_state(m);
}

/// The hub edge `e-hub2`, with no WAN link and no LAN, is the second
/// member of the cluster `cl-dc` of `e-hub`.
fn second_hub(m: &mut BTreeMap<String, Value>) {
    let edges = m.get_mut("edges").unwrap().as_array_mut().unwrap();
    let mut hub = edges[1].clone();
    hub["_href"] = json!("/api/sdwan/v2/enterprises/ent-1/edges/e-hub2");
    hub["id"] = json!(3);
    hub["logicalId"] = json!("e-hub2");
    hub["name"] = json!("hub-2");
    hub["serialNumber"] = json!("S-e-hub2");
    hub["links"] = json!([]);
    hub["configuration"]["enterprise"]["modules"][0]["edgeSpecificData"] = json!({});
    edges.push(hub);
    sync_state(m);
    m.get_mut("edge_modules").unwrap()["e-br"]["controlPlane"]["data"]["segments"][0]["vpn"]
        ["dataCenterEdges"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "logicalId": "e-hub2", "clusterLogicalId": "cl-dc", "clusterName": " DC-CLUSTER",
            "name": "hub-2", "type": "edgeHubCluster"
        }));
}

/// The business rules of the branch edge in the segment `corp`.
fn edge_rules(m: &mut BTreeMap<String, Value>, rules: Value) {
    branch_module(m, 1)["segments"][0]["rules"] = rules;
    sync_state(m);
}

/// The state of the WAN link `index` of the branch edge, and the path
/// counts of its peer `e-hub`.
fn link_state(m: &mut BTreeMap<String, Value>, index: usize, state: &str, stable: i64, dead: i64) {
    m.get_mut("edges").unwrap()[0]["links"][index]["state"] = json!(state);
    sync_state(m);
    let count = &mut m.get_mut("sdwan_peers").unwrap()["e-br"][0]["pathStatusCount"];
    count["stable"] = json!(stable);
    count["dead"] = json!(dead);
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn run_from(t: &Twin, iface: &str, src: &str, dst: &str) -> Answer {
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(0x02);
    Executor::new(t)
        .run(&Query::path(t, &h).with_ingress(BR, iface))
        .expect("the query runs")
}

fn run(t: &Twin, dst: &str) -> Answer {
    run_from(t, "users", "10.10.10.20", dst)
}

fn functions(a: &Answer, branch: usize) -> Vec<String> {
    a.branches()
        .nth(branch)
        .unwrap()
        .steps
        .iter()
        .map(|s| s.function.to_string())
        .collect()
}

fn has(f: &[String], name: &str) {
    assert!(f.iter().any(|x| x == name), "{name} is not in {f:?}");
}

fn two_transports(a: &Answer, selector: &str) {
    assert_eq!(a.branch_count(), 2);
    for (branch, transport) in a.branches().zip(["public", "private/MPLS-A"]) {
        let choice = branch
            .steps
            .iter()
            .find(|s| s.function.as_str() == selector)
            .unwrap()
            .alternative
            .as_ref()
            .unwrap();
        assert_eq!(choice.kind, AlternativeKind::Candidate);
        assert_eq!((choice.index, choice.count), (branch.index as u32, 2));
        let routes = branch
            .steps
            .iter()
            .map(|s| s.function.as_str())
            .filter(|f| f.contains("/transport/") && f.ends_with("/route"))
            .collect::<Vec<_>>();
        assert_eq!(
            routes,
            [format!("{STORE}/transport/{transport}/route")],
            "{:?} {routes:?}",
            branch.verdict
        );
    }
}

fn code(v: &Verdict) -> Option<ReasonCode> {
    match v {
        Verdict::Drop(r) | Verdict::Unknown(r) => Some(r.code),
        Verdict::Deliver(_) | Verdict::Exit(_) => None,
    }
}

fn detail(v: &Verdict) -> &str {
    match v {
        Verdict::Drop(r) | Verdict::Unknown(r) => &r.detail,
        Verdict::Deliver(_) | Verdict::Exit(_) => "",
    }
}

#[test]
fn each_route_table_retains_its_routes_after_compaction() {
    let t = twin(&base());
    let mut counts = [0; 2];
    for f in t.functions() {
        let any: &dyn std::any::Any = f.as_ref();
        let lookup = any
            .downcast_ref::<rsim_functions::RouteLookup>()
            .or_else(|| {
                any.downcast_ref::<rsim_functions::TransportLookup>()
                    .map(|t| &t.lookup)
            });
        if let Some(rl) = lookup {
            for (vrf, fib) in &rl.tables {
                assert!(!fib.is_empty(), "{} {vrf}", rl.meta.id);
                counts[usize::from(any.is::<rsim_functions::TransportLookup>())] += fib.len();
                crate::compact_routes(fib);
            }
        }
    }
    assert!(counts.iter().all(|n| *n > 0), "{counts:?}");
}

#[test]
fn a_path_to_a_host_behind_the_hub_has_one_candidate_for_each_tunnel_that_is_up() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    let t = twin(&m);
    let a = run(&t, "10.20.20.10");
    let b: Vec<_> = a.branches().collect();
    assert_eq!(b.len(), 2);
    for (i, transport) in ["public", "private/MPLS-A"].iter().enumerate() {
        let f = functions(&a, i);
        let at = |name: &str| {
            f.iter()
                .position(|x| x == name)
                .unwrap_or_else(|| panic!("{name} is not in {f:?}"))
        };
        let route = format!("{STORE}/transport/{transport}/route");
        assert!(at(&format!("{BR}/firewall/1")) < at(&format!("{SELECT}/qos")));
        assert!(at(&format!("{SELECT}/qos")) < at(SELECT));
        assert!(at(SELECT) < at(&route));
        assert!(at(&route) < at(&format!("{HUB}/vcmp/decap")));
        has(&f, &format!("{HUB}/route"));
        let step = b[i]
            .steps
            .iter()
            .find(|s| s.function.as_str() == SELECT)
            .unwrap();
        let alt = step.alternative.as_ref().expect("a candidate");
        assert_eq!(alt.kind, AlternativeKind::Candidate);
        assert_eq!((alt.index, alt.count), (i as u32, 2));
        let carried = b[i]
            .steps
            .iter()
            .find(|s| s.function.as_str() == route)
            .unwrap();
        let text = carried.assumption.as_deref().unwrap_or_default();
        assert!(text.contains("carries UDP 2426"), "{text}");
        assert!(
            b[i].steps
                .iter()
                .any(|s| s.mtu == Some(rsim_core::MtuCondition::Encapsulation(None))),
            "the VCMP overhead is not known"
        );
        let m = b[i].mtu.as_ref().expect("the path has a gap");
        assert!(m.all().upper_bound, "{m:?}");
        assert!(
            m.missing
                .iter()
                .any(|g| matches!(g, rsim_core::MtuGap::Overhead(_))),
            "{m:?}"
        );
        assert!(
            matches!(b[i].verdict, Verdict::Unknown(_)),
            "{:?}",
            b[i].verdict
        );
        assert_eq!(code(b[i].verdict), Some(ReasonCode::IncompleteTable));
        assert_eq!(
            f.last().map(String::as_str),
            Some(&*format!("{HUB}/nexthop"))
        );
    }
    let summary = a.single_summary().expect("one part");
    assert_eq!(summary.kind(), Some(VerdictKind::Unknown));
}

#[test]
fn candidates_with_the_same_result_give_that_result() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    let t = twin(&m);
    let a = run(&t, "10.20.20.1");
    assert_eq!(a.branches().count(), 2);
    let v = a.verdict().expect("one result");
    assert!(matches!(v, Verdict::Deliver(_)), "{v:?}");
    two_transports(&a, SELECT);
    for branch in a.branches() {
        assert_eq!(
            branch.verdict,
            &Verdict::Deliver(rsim_core::Destination::Device(rsim_core::DeviceId::new(
                HUB
            )))
        );
        assert_eq!(
            branch.steps.last().unwrap().function.as_str(),
            format!("{HUB}/deliver")
        );
    }
}

#[test]
fn overlay_nat_stops_only_matching_edge_traffic() {
    let edge = json!({
        "ruleLogicalId": "edge-nat", "match": {"dip": "10.20.20.1"},
        "action": {"edge2EdgeRouteAction": {"linkPolicy": "auto"},
                   "nat": {"destIp": "192.0.2.1"}}
    });
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    edge_rules(&mut m, json!([edge]));
    for auto_only in [false, true] {
        if auto_only {
            m.get_mut("profiles").unwrap()[0]["modules"][1]["data"]["segments"][0]["rules"] =
                json!([]);
        }
        let a = run(&twin(&m), "10.20.20.1");
        assert_eq!(a.branches().count(), 1);
        let b = a.branches().next().unwrap();
        assert!(matches!(b.verdict, Verdict::Unknown(_)));
        assert_eq!(code(b.verdict), Some(ReasonCode::UnhandledStanza));
        assert!(detail(b.verdict).contains("edge-nat"));
        let step = b.steps.last().unwrap();
        assert_eq!(step.function.as_str(), SELECT);
        assert!(step.alternative.is_none());
        assert!(step.provenance.last().unwrap().file.ends_with("/edges@b1"));
    }

    let mut disjoint = edge.clone();
    disjoint["match"]["dip"] = json!("10.20.20.2");
    let mut no_nat = edge.clone();
    no_nat["action"]["nat"]["destIp"] = json!("no");
    let mut cloud = edge.clone();
    cloud["action"] = json!({
        "edge2CloudRouteAction": {"routePolicy": "direct", "linkPolicy": "auto"},
        "nat": {"destIp": "192.0.2.1"}
    });
    for rules in [
        json!([disjoint]),
        json!([no_nat]),
        json!([cloud]),
        json!([{"ruleLogicalId": "first", "match": {},
                "action": {"edge2EdgeRouteAction": {"linkPolicy": "auto"}}}, edge]),
    ] {
        edge_rules(&mut m, rules);
        let a = run(&twin(&m), "10.20.20.1");
        assert_eq!(a.branches().count(), 2);
        assert!(matches!(a.verdict(), Some(Verdict::Deliver(_))));
    }
}

#[test]
fn a_route_of_an_overlay_exit_with_an_edge_id_not_in_the_listing_is_unknown() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    let exit = &mut m.get_mut("route_table").unwrap()["subnets"][0]["preferredExits"][0];
    exit.as_object_mut().unwrap().remove("edgeLogicalId");
    exit["edgeId"] = json!(99);
    let t = twin(&m);
    let a = run(&t, "10.20.20.1");
    let v = a.verdict().expect("one result");
    assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
    assert!(detail(v).contains("edge 99 not known"), "{v:?}");
}

#[test]
fn candidates_with_different_results_are_unknown() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    m.get_mut("edges").unwrap()[1]["links"][1]["ipAddress"] = json!("198.51.100.2");
    sync_state(&mut m);
    let t = twin(&m);
    let a = run(&t, "10.20.20.1");
    let b: Vec<_> = a.branches().collect();
    assert_eq!(b.len(), 2);
    let kinds: Vec<VerdictKind> = b.iter().map(|x| x.verdict.kind()).collect();
    assert!(kinds.contains(&VerdictKind::Deliver), "{kinds:?}");
    assert!(kinds.contains(&VerdictKind::Unknown), "{kinds:?}");
    let v = a.verdict().expect("one result");
    assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
    assert_eq!(code(v), Some(ReasonCode::SelectionNotCollected));
    two_transports(&a, SELECT);
    assert_eq!(b[0].verdict.kind(), VerdictKind::Unknown);
    assert!(
        detail(b[0].verdict).contains("2 links with the address"),
        "{:?}",
        b[0].verdict
    );
    assert_eq!(
        b[0].steps.last().unwrap().function.as_str(),
        format!("{STORE}/transport/public/route")
    );
    assert_eq!(
        b[1].verdict,
        &Verdict::Deliver(rsim_core::Destination::Device(rsim_core::DeviceId::new(
            HUB
        )))
    );
}

#[test]
fn a_segment_with_a_lan_bgp_neighbour_answers_only_for_its_connected_routes() {
    let mut m = base();
    open_firewall(&mut m);
    let t = twin(&m);
    for dst in ["10.20.20.10", "10.50.1.1", "198.51.100.200"] {
        let a = run(&t, dst);
        let v = a.verdict().expect("one result");
        assert!(matches!(v, Verdict::Unknown(_)), "{dst}: {v:?}");
        assert_eq!(code(v), Some(ReasonCode::NotCollected), "{dst}");
        assert!(
            detail(v).ends_with("lan learned routes not collected"),
            "{dst}: {v:?}"
        );
        let f = functions(&a, 0);
        assert_eq!(f.last().map(String::as_str), Some(&*format!("{BR}/route")));
    }
    let a = run(&t, "10.9.9.50");
    has(&functions(&a, 0), &format!("{BR}/nexthop"));
}

#[test]
fn a_tunnel_that_is_down_is_no_candidate() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    link_state(&mut m, 1, "DISCONNECTED", 1, 1);
    let t = twin(&m);
    let a = run(&t, "10.20.20.10");
    assert_eq!(a.branches().count(), 1);
    let f = functions(&a, 0);
    has(&f, &format!("{STORE}/transport/private/MPLS-A/route"));
    has(&f, &format!("{HUB}/vcmp/decap"));
    let step = a
        .branches()
        .next()
        .unwrap()
        .steps
        .iter()
        .find(|s| s.function.as_str() == SELECT)
        .copied()
        .unwrap();
    assert!(step.alternative.is_none(), "{:?}", step.alternative);
}

#[test]
fn an_unread_port_group_bounds_the_deny_before_the_allow() {
    let member = json!({"port_low":443,"port_high":443,"proto":6});
    for (data, expected) in [
        (member.clone(), VerdictKind::Unknown),
        (json!([member]), VerdictKind::Drop),
        (json!([]), VerdictKind::Deliver),
    ] {
        let mut m = base();
        no_lan_bgp(&mut m);
        // The TCP 80 control is a request to the hub's management address.
        // Permit just this client so the branch's port group decides the test.
        m.get_mut("profiles").unwrap()[1]["modules"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "name":"firewall","version":"1",
                "data":{"firewall_enabled":true,"services":{
                    "localUi":{"enabled":true,"allowSelectedIp":["10.10.10.20"]}
                }}
            }));
        m.get_mut("edges").unwrap()[1]["configuration"]["enterprise"]["modules"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "name":"firewall","type":"firewall","version":"1","isEdgeSpecific":false
            }));
        m.insert(
            "object_groups".into(),
            json!([{"logicalId":"G","type":"port","data":data}]),
        );
        branch_module(&mut m, 3)["segments"][0]["outbound"] = json!([
            {"name":"deny-web","ruleLogicalId":"fw-deny","match":{"proto":6,"ipVersion":"IPv4","dPortGroup":"G"},"action":{"allow_or_deny":"deny"}},
            {"name":"allow-all","ruleLogicalId":"fw-all","match":{},"action":{"allow_or_deny":"allow"}}
        ]);
        sync_state(&mut m);
        let t = twin(&m);
        let a = run(&t, "10.20.20.1");
        assert_eq!(
            a.verdict().map(Verdict::kind),
            Some(expected),
            "{:?}",
            a.verdict()
        );
        if expected != VerdictKind::Deliver {
            assert_eq!(
                functions(&a, 0).last().unwrap(),
                &format!("{BR}/firewall/1")
            );
        }
        if expected == VerdictKind::Unknown {
            let b = a.branches().next().unwrap();
            let step = b.steps.last().unwrap();
            assert_eq!(step.reason.code, ReasonCode::MatchUnknown);
            assert!(
                step.provenance
                    .iter()
                    .any(|s| s.file.contains("object_groups"))
            );
            assert!(step.provenance.iter().any(|s| s.file.contains("edges")));
        }
        for (proto, port) in [(rsim_core::PROTO_UDP, 443), (PROTO_TCP, 80)] {
            if expected == VerdictKind::Unknown && proto == PROTO_TCP {
                continue;
            }
            let h = Header::request(ip("10.10.10.20"), ip("10.20.20.1"), proto)
                .with_src_port(40000)
                .with_dst_port(port);
            let h = if proto == PROTO_TCP {
                h.with_tcp_flags(0x02)
            } else {
                h
            };
            let a = Executor::new(&t)
                .run(&Query::path(&t, &h).with_ingress(BR, "users"))
                .unwrap();
            assert!(
                matches!(a.verdict(), Some(Verdict::Deliver(_))),
                "{:?}",
                a.verdict()
            );
        }
    }
}

#[test]
fn the_firewall_of_the_branch_drops_the_packets_of_a_rule() {
    let t = twin(&base());
    spans::assert_spans(&t);
    crate::binding_spans(
        &t,
        &[
            (
                "vco-orch1-ent-1/edge/e-br/in/GE1",
                "vco-orch1-ent-1/edge_modules@b1",
                6,
                22,
            ),
            (
                "vco-orch1-ent-1/edge/e-hub/in/GE1",
                "vco-orch1-ent-1/edge_modules@b1",
                155,
                171,
            ),
            (
                "vco-orch1-ent-1/edge/e-br/firewall/1",
                "vco-orch1-ent-1/edges@b1",
                2,
                322,
            ),
        ],
    );
    let a = run(&t, "10.20.20.10");
    let v = a.verdict().expect("one result");
    assert!(matches!(v, Verdict::Drop(_)), "{v:?}");
    assert_eq!(code(v), Some(ReasonCode::Denied));
    let f = functions(&a, 0);
    assert_eq!(
        f.last().map(String::as_str),
        Some(&*format!("{BR}/firewall/1"))
    );
}

#[test]
fn a_packet_that_reaches_the_firewall_default_is_unknown() {
    let mut m = base();
    m.get_mut("profiles").unwrap()[0]["modules"][3]["data"]["segments"][0]["outbound"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["ruleLogicalId"] != "fw-chat");
    let t = twin(&m);
    let a = run_from(&t, "GE3:10", "10.9.10.20", "10.20.20.10");
    let v = a.verdict().expect("one result");
    assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
    assert_eq!(code(v), Some(ReasonCode::UnhandledStanza));
    let f = functions(&a, 0);
    assert_eq!(
        f.last().map(String::as_str),
        Some(&*format!("{BR}/firewall/1"))
    );
}

#[test]
fn the_business_policy_sends_the_packets_of_a_backhaul_rule_to_the_hub() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    edge_rules(
        &mut m,
        json!([{
            "name": "backhaul", "ruleLogicalId": "rule-bh",
            "match": {"dip": "198.51.100.200", "proto": 6},
            "action": {"edge2CloudRouteAction": {
                "routePolicy": "backhaul", "linkPolicy": "auto",
                "routeCfg": {"backhaulEdges": [
                    {"logicalId": "e-hub", "name": "hub-1", "type": "edgeHub"}
                ]}
            }}
        }]),
    );
    let t = twin(&m);
    let a = run(&t, "198.51.100.200");
    assert_eq!(a.branches().count(), 2);
    for i in 0..2 {
        let f = functions(&a, i);
        let at = |name: &str| {
            f.iter()
                .position(|x| x == name)
                .unwrap_or_else(|| panic!("{name} is not in {f:?}"))
        };
        assert!(at(&format!("{BR}/policy/1")) < at(BACKHAUL));
        assert!(at(BACKHAUL) < at(&format!("{HUB}/vcmp/decap")));
        assert!(at(&format!("{HUB}/vcmp/decap")) < at(&format!("{HUB}/policy/1")));
    }
    two_transports(&a, BACKHAUL);
    for branch in a.branches() {
        assert_eq!(
            branch
                .steps
                .iter()
                .filter(|s| s.function.as_str().ends_with("/vcmp/decap"))
                .map(|s| s.function.as_str())
                .collect::<Vec<_>>(),
            [format!("{HUB}/vcmp/decap")]
        );
    }
}

#[test]
fn a_direct_rule_leaves_the_twin_at_the_wan_interface() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    edge_rules(
        &mut m,
        json!([{
            "name": "direct", "ruleLogicalId": "rule-direct",
            "match": {"dip": "198.51.100.200"},
            "action": {"edge2CloudRouteAction": {"routePolicy": "direct", "linkPolicy": "auto"}}
        }]),
    );
    branch_module(&mut m, 0)["routedInterfaces"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "name": "GE2", "wanOverlay": "AUTO_DISCOVERED", "segmentId": -1, "natDirect": true,
            "addressing": {"type": "STATIC", "cidrIp": "198.51.100.2", "cidrPrefix": 30,
                           "gateway": "198.51.100.1"}
        }));
    sync_state(&mut m);
    let t = twin(&m);
    let a = run(&t, "198.51.100.200");
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Exit(ExitPoint {
            device: BR.into(),
            interface: "GE2".into(),
        }))
    );
    let f = functions(&a, 0);
    for want in ["policy/1", "direct/1", "snat", "nexthop/direct", "exit/GE2"] {
        has(&f, &format!("{BR}/{want}"));
    }
    let snat = a
        .branches()
        .next()
        .unwrap()
        .steps
        .iter()
        .find(|s| s.function.as_str() == format!("{BR}/snat"))
        .copied()
        .unwrap();
    let w = snat.output.witness().unwrap().current;
    assert_eq!(w.src_ip, rsim_core::FieldValue::Known(ip("198.51.100.2")));
}

#[test]
fn the_route_order_of_2_prefixes_of_the_administration_guide() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    let subnets = m.get_mut("route_table").unwrap()["subnets"]
        .as_array_mut()
        .unwrap();
    for p in ["10.50.0.0/16", "10.60.0.0/16"] {
        subnets.push(json!({
            "subnet": format!("{p}:1"),
            "preferredExits": [{"type": "CONNECTED", "exitType": "EDGE",
                                "edgeLogicalId": "e-hub", "segmentId": 1}],
            "eligableExits": []
        }));
    }
    let t = twin(&m);
    let a = run(&t, "10.50.1.1");
    assert_eq!(a.branch_count(), 1);
    let chosen = a.branches().next().unwrap();
    let next = chosen.steps.last().unwrap();
    assert!(next.reason.detail.contains("10.9.9.2"), "{:?}", next.reason);
    let f = functions(&a, 0);
    has(&f, &format!("{BR}/nexthop"));
    assert!(!f.iter().any(|x| x == SELECT), "{f:?}");
    let a = run(&t, "10.60.1.1");
    let f = functions(&a, 0);
    has(&f, SELECT);
    two_transports(&a, SELECT);
    for b in a.branches() {
        assert!(
            b.steps
                .iter()
                .any(|s| s.function.as_str() == format!("{HUB}/vcmp/decap"))
        );
        assert!(
            !b.steps
                .iter()
                .any(|s| s.function.as_str() == format!("{BR}/nexthop"))
        );
    }
}

#[test]
fn a_pinned_link_that_is_down_makes_the_packets_unknown() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    edge_rules(
        &mut m,
        json!([{
            "name": "pin", "ruleLogicalId": "rule-pin",
            "match": {"dip": "10.20.20.0", "dsm": "255.255.255.0", "proto": 6},
            "action": {"edge2EdgeRouteAction": {"linkPolicy": "fixed", "wanlink": "l-br-mpls"}}
        }]),
    );
    link_state(&mut m, 0, "DISCONNECTED", 1, 1);
    let t = twin(&m);
    let a = run(&t, "10.20.20.10");
    let v = a.verdict().expect("one result");
    assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
    assert_eq!(code(v), Some(ReasonCode::NotCollected));
    assert!(detail(v).contains("steering rule rule-pin"), "{v:?}");
    let f = functions(&a, 0);
    assert_eq!(f.last().map(String::as_str), Some(SELECT));
}

/// The business rules of the branch edge send the packets to
/// 198.51.100.200 to the cluster `DC-CLUSTER`.
fn backhaul_to_the_cluster(m: &mut BTreeMap<String, Value>) {
    edge_rules(
        m,
        json!([{
            "name": "backhaul", "ruleLogicalId": "rule-bh",
            "match": {"dip": "198.51.100.200"},
            "action": {"edge2CloudRouteAction": {
                "routePolicy": "backhaul", "linkPolicy": "auto",
                "routeCfg": {"backhaulEdges": [{"name": "DC-CLUSTER", "type": "edgeHubCluster"}]}
            }}
        }]),
    );
}

#[test]
fn a_hub_of_a_cluster_with_no_sdwan_peers_data_is_unknown() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    second_hub(&mut m);
    m.remove("sdwan_peers");
    backhaul_to_the_cluster(&mut m);
    let explicit = cluster_with_no_peers_data(HaSetting::None)
        .builder
        .build()
        .expect("the twin builds");
    for t in [twin(&m), explicit] {
        let a = run(&t, "198.51.100.200");
        let v = a.verdict().expect("one result");
        assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
        assert_eq!(code(v), Some(ReasonCode::NotCollected));
        assert!(
            detail(v).ends_with("hub of cluster cl-dc not collected"),
            "{v:?}"
        );
        let f = functions(&a, 0);
        let last = f.last().map(String::as_str).unwrap_or_default();
        assert!(last.starts_with(&format!("{BR}/unknown/1/")), "{f:?}");
    }
}

/// The estate of the backhaul rule to the cluster `cl-dc` of 2 hubs with no
/// `sdwan_peers` data, where the store device has the HA setting `ha`.
fn cluster_with_no_peers_data(ha: HaSetting) -> Estate {
    cluster_order(ha, false)
}

fn cluster_order(ha: HaSetting, reverse: bool) -> Estate {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    second_hub(&mut m);
    m.remove("sdwan_peers");
    backhaul_to_the_cluster(&mut m);
    if reverse {
        let links = serde_json::to_string(&m["edges"][1]["links"])
            .unwrap()
            .replace("l-hub-", "l-hub2-")
            .replace("172.16.9.2", "172.16.9.3")
            .replace("203.0.113.2", "203.0.113.3");
        let modules = serde_json::to_string(&m["edge_modules"]["e-hub"])
            .unwrap()
            .replace("l-hub-", "l-hub2-");
        m.get_mut("edges").unwrap()[2]["links"] = serde_json::from_str(&links).unwrap();
        m.get_mut("edge_modules").unwrap()["e-hub2"] = serde_json::from_str(&modules).unwrap();
        m.get_mut("edges")
            .unwrap()
            .as_array_mut()
            .unwrap()
            .swap(1, 2);
        m.get_mut("edge_modules").unwrap()["e-br"]["controlPlane"]["data"]["segments"][0]["vpn"]["dataCenterEdges"].as_array_mut().unwrap().reverse();
        sync_state(&mut m);
    }
    assemble(vec![
        input(STORE, &m),
        Input::Ha {
            name: STORE.to_string(),
            ha,
        },
    ])
}

#[test]
fn the_ha_setting_all_selects_among_the_hubs_of_a_cluster_with_no_peers_data() {
    let t = cluster_with_no_peers_data(HaSetting::All)
        .builder
        .build()
        .expect("the twin builds");
    let a = run(&t, "198.51.100.200");
    let v = a.verdict().expect("one result");
    assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
    assert_eq!(code(v), Some(ReasonCode::NotCollected));
    assert!(
        detail(v).ends_with("tunnel state to cl-dc not collected"),
        "{v:?}"
    );
    let f = functions(&a, 0);
    assert_eq!(
        f.last().map(String::as_str),
        Some(format!("{BR}/sdwan/select/1/cl-dc/backhaul").as_str())
    );
    let t = cluster_order(HaSetting::All, true).builder.build().unwrap();
    let selector = format!("{BR}/sdwan/select/1/cl-dc/backhaul");
    let f = t.function(&rsim_core::FunctionId::new(&selector)).unwrap();
    let any: &dyn std::any::Any = f.as_ref();
    let select = any.downcast_ref::<rsim_functions::OverlaySelect>().unwrap();
    let mut inventory = select
        .tunnels
        .iter()
        .map(|link| link.far_link.as_str())
        .collect::<Vec<_>>();
    inventory.sort_unstable();
    assert_eq!(
        inventory,
        [
            "e-hub2:l-hub2-dia",
            "e-hub2:l-hub2-mpls",
            "e-hub:l-hub-dia",
            "e-hub:l-hub-mpls"
        ]
    );
    let a = run(&t, "198.51.100.200");
    assert_eq!(a.branch_count(), 1);
    assert!(detail(a.verdict().unwrap()).ends_with("tunnel state to cl-dc not collected"));
}

#[test]
fn the_ha_setting_one_selects_the_first_hub_of_a_cluster_with_no_peers_data() {
    for reverse in [false, true] {
        let e = cluster_order(HaSetting::One, reverse);
        assert!(
            e.notes[BR].contains(&"cluster cl-dc: hub e-hub assumed".to_string()),
            "{:#?}",
            e.notes
        );
        let t = e.builder.build().expect("the twin builds");
        let a = run(&t, "198.51.100.200");
        let v = a.verdict().expect("one result");
        assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
        assert_eq!(code(v), Some(ReasonCode::NotCollected));
        assert!(
            detail(v).ends_with("tunnel state to e-hub not collected"),
            "{v:?}"
        );
        let f = functions(&a, 0);
        assert_eq!(f.last().map(String::as_str), Some(BACKHAUL));
        assert_eq!(a.branch_count(), 1);
        let chosen = a.branches().next().unwrap();
        let matched = chosen
            .steps
            .iter()
            .find(|s| s.function.as_str() == format!("{BR}/policy/1"))
            .unwrap();
        assert_eq!(
            matched.assumption.as_deref(),
            Some("cluster cl-dc: hub e-hub assumed")
        );
    }
}

#[test]
fn the_hub_of_a_cluster_with_a_path_in_sdwan_peers_is_the_far_end() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    second_hub(&mut m);
    backhaul_to_the_cluster(&mut m);
    let t = twin(&m);
    let a = run(&t, "198.51.100.200");
    assert_eq!(a.branches().count(), 2);
    for i in 0..2 {
        let f = functions(&a, i);
        has(&f, BACKHAUL);
        has(&f, &format!("{HUB}/vcmp/decap"));
    }
    two_transports(&a, BACKHAUL);
    for branch in a.branches() {
        assert_eq!(
            branch
                .steps
                .iter()
                .filter(|s| s.function.as_str().ends_with("/vcmp/decap"))
                .map(|s| s.function.as_str())
                .collect::<Vec<_>>(),
            [format!("{HUB}/vcmp/decap")]
        );
    }
}

#[test]
fn the_edges_and_the_transports_of_2_enterprises_stay_apart() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    let e = assemble(vec![input(STORE, &m), input("vco-orch1-ent-2", &m)]);
    let t = e.builder.build().expect("the twin builds");
    let h = Header::request(ip("10.10.10.20"), ip("10.20.20.10"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(0x02);
    let a = Executor::new(&t)
        .run(&Query::path(&t, &h).with_ingress("vco-orch1-ent-2/edge/e-br", "users"))
        .expect("the query runs");
    assert_eq!(a.branches().count(), 2);
    for b in a.branches() {
        for s in &b.steps {
            assert!(
                s.function.as_str().starts_with("vco-orch1-ent-2/"),
                "{}",
                s.function
            );
        }
    }
}

#[test]
fn each_edge_has_its_coverage_and_the_same_sections_give_the_same_twin() {
    let mut m = base();
    open_firewall(&mut m);
    let one = estate(&m);
    let two = estate(&m);
    for d in [STORE, BR, HUB] {
        assert!(one.coverage.contains_key(d), "{d}");
    }
    assert_eq!(one.coverage, two.coverage);
    assert_eq!(one.notes, two.notes);
    let t1 = one.builder.build().expect("the twin builds");
    let t2 = two.builder.build().expect("the twin builds");
    for dst in ["10.20.20.10", "10.50.1.1", "198.51.100.200"] {
        let a = run(&t1, dst);
        let b = run(&t2, dst);
        assert_eq!(a.branch_count(), 1);
        let v = a.verdict().unwrap();
        assert_eq!(v.kind(), VerdictKind::Unknown);
        assert_eq!(code(v), Some(ReasonCode::NotCollected));
        assert!(
            detail(v).ends_with("lan learned routes not collected"),
            "{dst} {v:?}"
        );
        assert_eq!(
            a.branches()
                .next()
                .unwrap()
                .steps
                .last()
                .unwrap()
                .function
                .as_str(),
            format!("{BR}/route")
        );
        delta::same_path(&a, &b);
        assert_eq!(format!("{:?}", a.verdict()), format!("{:?}", b.verdict()));
        assert_eq!(a.branches().count(), b.branches().count());
        for i in 0..a.branches().count() {
            assert_eq!(functions(&a, i), functions(&b, i));
        }
    }
}

const SWITCH: &str = "sw1";

fn arp_row(iface: &str, ip: &str, mac: &str, i: u64) -> NeighbourRow {
    NeighbourRow {
        interface: iface.into(),
        ip: ip.into(),
        mac: Some(mac.into()),
        state: None,
        span: row_span(SWITCH, "neighbours", "b2", i),
    }
}

fn mac_row(vlan: u64, mac: &str, port: &str, i: u64) -> MacRow {
    MacRow {
        vlan,
        mac: mac.into(),
        port: Some(port.into()),
        kind: Some("dynamic".into()),
        span: row_span(SWITCH, "mac_table", "b3", i),
    }
}

fn link_row(device: &str, iface: &str, mac: &str) -> LinkRow {
    LinkRow {
        interface: iface.into(),
        mac: Some(mac.into()),
        admin_up: None,
        oper_state: None,
        parent: None,
        vlan: None,
        span: row_span(device, "links", "b4", 0),
    }
}

/// An NX-OS switch with the host 192.0.2.130 on the access port
/// Ethernet1/5 in VLAN 30, the branch address 192.0.2.40 on the access port
/// Ethernet1/6 in VLAN 10, and a route to the LAN of the hub through the
/// branch.
fn switch() -> Input {
    let config = "hostname sw1
feature interface-vlan
vlan 10,30
interface Vlan10
  no shutdown
  ip address 192.0.2.2/26
interface Vlan30
  no shutdown
  ip address 192.0.2.129/26
interface Ethernet1/5
  switchport
  switchport access vlan 30
  no shutdown
interface Ethernet1/6
  switchport
  switchport access vlan 10
  no shutdown
ip route 10.20.0.0/16 192.0.2.40
";
    let interfaces = json!({"TABLE_interface": {"ROW_interface": [
        {"interface": "Ethernet1/5", "admin_state": "up", "state": "up"},
        {"interface": "Ethernet1/6", "admin_state": "up", "state": "up"},
        {"interface": "Vlan10", "svi_admin_state": "up", "svi_line_proto": "up"},
        {"interface": "Vlan30", "svi_admin_state": "up", "svi_line_proto": "up"}
    ]}});
    Input::Nxos {
        name: SWITCH.into(),
        config: config.as_bytes().to_vec(),
        file: format!("{SWITCH}/config"),
        collected: Collected {
            neighbours: vec![
                arp_row("Vlan10", "192.0.2.40", "00:00:5e:00:53:40", 0),
                arp_row("Vlan30", "192.0.2.130", "00:00:5e:00:53:a1", 1),
            ],
            macs: vec![
                mac_row(10, "00:00:5e:00:53:40", "Eth1/6", 0),
                mac_row(30, "00:00:5e:00:53:a1", "Eth1/5", 1),
            ],
            links: vec![
                link_row(SWITCH, "Vlan10", "00:00:5e:00:53:10"),
                link_row(SWITCH, "Vlan30", "00:00:5e:00:53:30"),
            ],
            ..Collected::default()
        },
        sections: BTreeMap::from([(
            "interfaces".to_string(),
            (
                serde_json::to_vec(&interfaces).unwrap(),
                format!("{SWITCH}/interfaces"),
            ),
        )]),
    }
}

/// The router r1 of the VyOS fixture, with the collected MAC of eth1,
/// 203.0.113.129/25.
fn router() -> Input {
    Input::Vyos {
        name: "r1".into(),
        config: include_bytes!("../fixtures/vyos/r1-config.json").to_vec(),
        file: "r1/config".into(),
        collected: Collected {
            links: vec![link_row("r1", "eth1", "00:00:5e:00:53:21")],
            ..Collected::default()
        },
    }
}

/// The next hop of the link `l-br-mpls` in the WAN module of the branch.
fn wan_next_hop(m: &mut BTreeMap<String, Value>, gateway: &str) {
    m.get_mut("edge_modules").unwrap()["e-br"]["WAN"]["data"]["links"][0]["nextHopIpAddress"] =
        json!(gateway);
}

/// The position of the step of the function `name` in a path.
fn position(f: &[String], name: &str) -> usize {
    f.iter()
        .position(|x| x == name)
        .unwrap_or_else(|| panic!("{name} is not in {f:?}"))
}

#[test]
fn a_host_behind_an_estate_switch_reaches_a_host_behind_the_hub_through_the_branch_lan() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    let lan = &mut branch_module(&mut m, 0)["lan"]["networks"][0];
    lan["cidrIp"] = json!("192.0.2.40");
    lan["cidrPrefix"] = json!(26);
    sync_state(&mut m);
    let e = assemble(vec![input(STORE, &m), switch()]);
    let notes = e.notes.clone();
    let t = e.builder.build().expect("the twin builds");
    let h = Header::request(ip("192.0.2.130"), ip("10.20.20.10"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(0x02);
    let a = Executor::new(&t)
        .run(&Query::path(&t, &h).without_reply())
        .expect("the query runs");
    let b: Vec<_> = a.branches().collect();
    assert_eq!(b.len(), 2, "{notes:#?}");
    for (i, branch) in b.iter().enumerate() {
        let f = functions(&a, i);
        let port = position(&f, &format!("{SWITCH}/port/Ethernet1/6/out"));
        let lan = position(&f, &format!("{BR}/in/users"));
        assert!(port < lan, "{f:?}");
        assert!(lan < position(&f, SELECT), "{f:?}");
        assert!(position(&f, SELECT) < position(&f, &format!("{HUB}/vcmp/decap")));
        let step = branch
            .steps
            .iter()
            .find(|s| s.function.as_str() == SELECT)
            .unwrap();
        let alt = step.alternative.as_ref().expect("a candidate");
        assert_eq!(alt.kind, AlternativeKind::Candidate);
        assert_eq!((alt.index, alt.count), (i as u32, 2));
    }
    assert!(
        notes[SWITCH]
            .iter()
            .any(|n| n.ends_with("an address of a device of the twin, not an endpoint")),
        "{notes:#?}"
    );
    two_transports(&a, SELECT);
    for branch in a.branches() {
        assert_eq!(branch.verdict.kind(), VerdictKind::Unknown);
        assert_eq!(code(branch.verdict), Some(ReasonCode::IncompleteTable));
        assert_eq!(
            branch.steps.last().unwrap().function.as_str(),
            format!("{HUB}/nexthop")
        );
        assert!(
            branch
                .steps
                .iter()
                .flat_map(|s| s.provenance.iter())
                .any(|s| s.file.starts_with("sw1/mac_table")),
            "{:?}",
            branch.steps
        );
    }
}

#[test]
fn the_outer_packet_of_a_tunnel_goes_through_the_estate_router_of_the_wan_gateway() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    branch_module(&mut m, 0)["routedInterfaces"][0]["addressing"] = json!({
        "type": "STATIC", "cidrIp": "203.0.113.130", "cidrPrefix": 25, "gateway": "203.0.113.129"
    });
    m.get_mut("edges").unwrap()[0]["links"][0]["ipAddress"] = json!("203.0.113.130");
    wan_next_hop(&mut m, "203.0.113.129");
    sync_state(&mut m);
    let e = assemble(vec![input(STORE, &m), router()]);
    let notes = e.notes.clone();
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "10.20.20.10");
    let b: Vec<_> = a.branches().collect();
    assert_eq!(b.len(), 2, "{notes:#?}");
    let wan = format!("{BR}/out/GE1");
    let i = (0..b.len())
        .find(|i| functions(&a, *i).contains(&wan))
        .unwrap_or_else(|| panic!("no path leaves on GE1: {notes:#?}"));
    let f = functions(&a, i);
    let handoff = position(&f, "r1/handoff/eth1");
    assert!(position(&f, &wan) < handoff, "{f:?}");
    assert!(handoff < position(&f, "r1/in/eth1"), "{f:?}");
    assert!(
        !f.iter()
            .any(|x| x.starts_with(&format!("{STORE}/transport/"))),
        "{f:?}"
    );
}

#[test]
fn the_outer_packet_of_a_tunnel_to_a_wan_gateway_on_an_svi_is_unknown() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    branch_module(&mut m, 0)["routedInterfaces"][0]["addressing"] = json!({
        "type": "STATIC", "cidrIp": "192.0.2.3", "cidrPrefix": 26, "gateway": "192.0.2.2"
    });
    m.get_mut("edges").unwrap()[0]["links"][0]["ipAddress"] = json!("192.0.2.3");
    wan_next_hop(&mut m, "192.0.2.2");
    sync_state(&mut m);
    let e = assemble(vec![input(STORE, &m), switch()]);
    let notes = e.notes.clone();
    assert!(
        notes[BR].contains(&format!("GE1: 192.0.2.2 on VLAN 10 of {SWITCH}, no link")),
        "{notes:#?}"
    );
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "10.20.20.10");
    let b: Vec<_> = a.branches().collect();
    let unknown = format!("{BR}/wan/unknown/GE1");
    let i = (0..b.len())
        .find(|i| functions(&a, *i).contains(&unknown))
        .unwrap_or_else(|| panic!("no path reaches {unknown}: {notes:#?}"));
    assert_eq!(code(b[i].verdict), Some(ReasonCode::NotCollected));
    assert!(
        detail(b[i].verdict).contains("gateway 192.0.2.2"),
        "{:?}",
        b[i].verdict
    );
    let f = functions(&a, i);
    assert!(
        !f.iter()
            .any(|x| x.starts_with(&format!("{STORE}/transport/"))),
        "{f:?}"
    );
}

#[test]
fn a_link_down_and_device_down_on_a_velocloud_edge_update_wan_and_lan_forwarding() {
    // Backhaul traffic fails over from 2 tunnels to the surviving tunnel when
    // one WAN link goes down.
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    edge_rules(
        &mut m,
        json!([{
            "name": "backhaul", "ruleLogicalId": "rule-bh",
            "match": {"dip": "198.51.100.200", "proto": 6},
            "action": {"edge2CloudRouteAction": {
                "routePolicy": "backhaul", "linkPolicy": "auto",
                "routeCfg": {"backhaulEdges": [
                    {"logicalId": "e-hub", "name": "hub-1", "type": "edgeHub"}
                ]}
            }}
        }]),
    );
    let layer = Layer::parse(&format!("link-down {BR}:GE2")).unwrap();
    let t = assemble_scenario(
        vec![input(STORE, &m)],
        &BTreeMap::new(),
        &BTreeMap::new(),
        &[layer],
    )
    .expect("the scenario builds")
    .builder
    .build()
    .expect("the twin builds");
    let a = run(&t, "198.51.100.200");
    assert_eq!(a.branches().count(), 1);
    let f = functions(&a, 0);
    has(&f, BACKHAUL);
    has(&f, &format!("{STORE}/transport/private/MPLS-A/route"));
    has(&f, &format!("{HUB}/vcmp/decap"));

    // Direct internet traffic stops exiting when its public WAN link goes down.
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    edge_rules(
        &mut m,
        json!([{
            "name": "direct", "ruleLogicalId": "rule-direct",
            "match": {"dip": "198.51.100.200"},
            "action": {"edge2CloudRouteAction": {"routePolicy": "direct", "linkPolicy": "auto"}}
        }]),
    );
    branch_module(&mut m, 0)["routedInterfaces"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "name": "GE2", "wanOverlay": "AUTO_DISCOVERED", "segmentId": -1, "natDirect": true,
            "addressing": {"type": "STATIC", "cidrIp": "198.51.100.2", "cidrPrefix": 30,
                           "gateway": "198.51.100.1"}
        }));
    sync_state(&mut m);
    let layer = Layer::parse(&format!("link-down {BR}:GE2")).unwrap();
    let t = assemble_scenario(
        vec![input(STORE, &m)],
        &BTreeMap::new(),
        &BTreeMap::new(),
        &[layer],
    )
    .expect("the scenario builds")
    .builder
    .build()
    .expect("the twin builds");
    let a = run(&t, "198.51.100.200");
    let v = a.verdict().expect("one result");
    assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
    assert!(
        detail(v).contains("no WAN link for direct traffic is up"),
        "{v:?}"
    );

    // Device down removes the LAN interfaces of the edge.
    let layer = Layer::parse(&format!("device-down {BR}")).unwrap();
    let t = assemble_scenario(
        vec![input(STORE, &m)],
        &BTreeMap::new(),
        &BTreeMap::new(),
        &[layer],
    )
    .expect("the scenario builds")
    .builder
    .build()
    .expect("the twin builds");
    assert!(
        t.function(&rsim_core::FunctionId::new(format!("{BR}/in/users")))
            .is_none()
    );
}

use rsim_test_support::spans;

#[test]
fn each_vrf_of_an_edge_has_the_reason_of_its_route_table_in_unguarded() {
    let e = estate(&base());
    assert!(!e.unguarded.is_empty());
    for (edge, vrfs) in &e.unguarded {
        assert!(!e.guard.contains_key(edge), "{edge}");
        assert!(!vrfs.is_empty(), "{edge}");
        for why in vrfs.values() {
            assert_eq!(why, rsim_ingest::route_tables::TABLE_NOT_COLLECTED);
        }
    }
    let expected = ["Global Segment", "corp", "wan"]
        .into_iter()
        .map(|v| {
            (
                v.to_string(),
                rsim_ingest::route_tables::TABLE_NOT_COLLECTED.to_string(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        e.unguarded,
        BTreeMap::from([
            (BR.to_string(), expected.clone()),
            (HUB.to_string(), expected)
        ])
    );
}

fn direct_sections(nat_direct: bool) -> BTreeMap<String, Value> {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    edge_rules(
        &mut m,
        json!([{
            "ruleLogicalId":"internet", "match": {},
            "action":{"edge2CloudRouteAction":{"routePolicy":"direct","linkPolicy":"auto"}}
        }]),
    );
    branch_module(&mut m, 0)["routedInterfaces"].as_array_mut().unwrap().push(json!({
        "name":"GE2","wanOverlay":"AUTO_DISCOVERED","segmentId":-1, "natDirect":nat_direct,
        "addressing":{"type":"STATIC","cidrIp":"198.51.100.2","cidrPrefix":30,"gateway":"198.51.100.1"}
    }));
    sync_state(&mut m);
    m
}

#[test]
fn internet_nat_stops_only_the_remaining_matching_packets() {
    let mut m = direct_sections(true);
    let direct = json!({"edge2CloudRouteAction": {"routePolicy": "direct", "linkPolicy": "auto"}});
    let mut nat = direct.clone();
    nat["nat"] = json!({"destIp": "192.0.2.1"});
    edge_rules(
        &mut m,
        json!([
            {"ruleLogicalId": "first", "match": {"dip": "198.51.100.202"}, "action": direct},
            {"ruleLogicalId": "cloud-nat", "match": {"dip": "198.51.100.201"}, "action": nat},
            {"ruleLogicalId": "later", "match": {"dip": "198.51.100.200"}, "action": direct},
            {"ruleLogicalId": "last-nat", "match": {}, "action": nat}
        ]),
    );
    let t = twin(&m);
    let arena = t.arena(None);
    let packet = |dst| {
        let h = Header::request(ip("10.10.10.20"), ip(dst), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(0x02)
            .with_dscp(0)
            .with_ecn(0);
        rsim_core::PacketSet::single(&arena, &h)
    };
    let allowed = packet("198.51.100.200");
    let blocked = packet("198.51.100.201");
    let first = packet("198.51.100.202");
    let exit = Verdict::Exit(ExitPoint {
        device: BR.into(),
        interface: "GE2".into(),
    });
    for input in [
        allowed.union(&blocked),
        allowed.clone(),
        blocked.clone(),
        first.clone(),
    ] {
        let a = Executor::new(&t)
            .run(&Query::set(input.clone()).with_ingress(BR, "users"))
            .unwrap();
        let mut remaining = input;
        for b in a.branches() {
            let original = b.packets.project_original().copy_to(&arena);
            assert!(!original.is_empty());
            assert!(original.difference(&remaining).is_empty());
            remaining = remaining.difference(&original);
            if original == blocked {
                assert!(matches!(b.verdict, Verdict::Unknown(_)));
                assert_eq!(code(b.verdict), Some(ReasonCode::UnhandledStanza));
                assert!(detail(b.verdict).contains("cloud-nat"));
                let step = b.steps.last().unwrap();
                assert_eq!(step.function.as_str(), format!("{BR}/policy/1"));
                assert!(step.provenance.last().unwrap().file.ends_with("/edges@b1"));
            } else {
                assert!(original == allowed || original == first);
                assert_eq!(b.verdict, &exit);
                assert_eq!(
                    b.packets.witness().unwrap().current.src_ip,
                    rsim_core::FieldValue::Known(ip("198.51.100.2"))
                );
            }
        }
        assert!(remaining.is_empty());
    }
}

#[test]
fn an_outbound_mapping_uses_the_bound_interface_and_segment() {
    for (enabled, direct, segment, interface, expected) in [
        (true, false, 1, "GE2", Some("203.0.113.10")),
        (false, true, 1, "GE2", Some("198.51.100.2")),
        (true, true, 0, "GE2", Some("198.51.100.2")),
        (true, true, 1, "GE2", None),
        (true, true, 1, "GE1", Some("198.51.100.2")),
    ] {
        let mut m = direct_sections(direct);
        branch_module(&mut m, 3)["inbound"] = json!([{
            "ruleLogicalId":"outside", "match":{"dip":"203.0.113.10"},
            "action":{"type":"one_to_one_nat","interface":interface,"segmentId":segment,
              "nat":{"lan_ip":"10.10.10.20","outbound":enabled}}
        }]);
        sync_state(&mut m);
        let t = twin(&m);
        let a = run(&t, "198.51.100.200");
        assert_eq!(a.branch_count(), 1);
        let b = a.branches().next().unwrap();
        let nat = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == format!("{BR}/snat"))
            .unwrap();
        if let Some(address) = expected {
            assert_eq!(
                nat.output.witness().unwrap().current.src_ip,
                rsim_core::FieldValue::Known(ip(address))
            );
            assert_eq!(
                b.verdict,
                &Verdict::Exit(ExitPoint {
                    device: BR.into(),
                    interface: "GE2".into()
                })
            );
            assert_eq!(
                b.packets.witness().unwrap().current.src_ip,
                rsim_core::FieldValue::Known(ip(address))
            );
        } else {
            assert_eq!(b.verdict.kind(), VerdictKind::Unknown);
            assert!(nat.reason.detail.contains("outside"));
        }
    }
}

#[test]
fn a_linked_wan_return_uses_the_direct_binding_before_inbound_rules() {
    for inbound in [false, true] {
        let mut m = direct_sections(true);
        if inbound {
            branch_module(&mut m, 3)["inbound"] = json!([{
                "ruleLogicalId":"published", "match":{"dip":"198.51.100.2"},
                "action":{"type":"one_to_one_nat","interface":"GE2","segmentId":1,
                          "nat":{"lan_ip":"10.10.10.99","outbound":false}}
            }]);
            sync_state(&mut m);
        } else {
            m.get_mut("profiles").unwrap()[0]["modules"][3]["data"]["inbound"] = json!([]);
        }
        let peer = Input::Vyos {
            name: "provider".into(),
            config: serde_json::to_vec(&json!({
                "interfaces":{"ethernet":{"eth1":{"address":"198.51.100.1/30"}}}
            }))
            .unwrap(),
            file: "provider/config".into(),
            collected: Collected {
                links: vec![link_row("provider", "eth1", "00:00:5e:00:53:21")],
                neighbours: vec![NeighbourRow {
                    interface: "eth1".into(),
                    ip: "198.51.100.2".into(),
                    mac: Some("00:00:5e:00:53:22".into()),
                    state: Some("REACHABLE".into()),
                    span: row_span("provider", "neighbours", "b2", 0),
                }],
                ..Default::default()
            },
        };
        let mut builder = assemble(vec![input(STORE, &m), peer]).builder;
        // The controller sections contain no LAN neighbour table. Supply
        // just the client attachment, leaving route and session selection intact.
        let client = rsim_core::EndpointId::new("client");
        builder.endpoint(rsim_engine::Endpoint {
            id: client.clone(),
            addresses: vec![ip("10.10.10.20")],
        });
        builder.replace(|f| {
            if f.id().as_str() != format!("{BR}/nexthop") {
                return None;
            }
            let mut nh = (f as &dyn std::any::Any)
                .downcast_ref::<rsim_functions::NextHopResolution>()?
                .clone();
            nh.neighbours.insert(
                ip("10.10.10.20"),
                vec![rsim_functions::Neighbour {
                    interface: rsim_core::InterfaceId::new("users"),
                    target: rsim_core::NeighbourTarget::Endpoint(client.clone()),
                    owner: "client".into(),
                    mac: None,
                    spans: vec![row_span(BR, "neighbours", "client", 0)],
                    assumption: None,
                }],
            );
            Some(std::sync::Arc::new(nh))
        });
        let t = builder.build().unwrap();
        let header = Header::request(ip("10.10.10.20"), ip("198.51.100.1"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(0x02)
            .untagged();
        let a = Executor::new(&t)
            .run(&Query::path(&t, &header).with_ingress(BR, "users"))
            .unwrap();
        let forward = functions(&a, 0);
        has(&forward, &format!("{BR}/commit"));
        has(&forward, "provider/deliver");
        let rsim_engine::ReplyResult::Ran(reply) = &a.replies[0].result else {
            panic!("no WAN reply")
        };
        let path = functions(reply, 0);
        has(&path, &format!("{BR}/in/GE2"));
        has(&path, &format!("{BR}/wan/return"));
        assert_eq!(a.branch_count(), 1);
        assert_eq!(reply.branch_count(), 1);
        assert!(!path.iter().any(|name| name.ends_with("/inbound/dnat")));
        if inbound {
            let new = Header::request(ip("198.51.100.1"), ip("198.51.100.2"), PROTO_TCP)
                .with_src_port(443)
                .with_dst_port(40000)
                .with_tcp_flags(2)
                .untagged();
            let fresh = Executor::new(&t)
                .run(&Query::path(&t, &new).with_ingress(BR, "GE2"))
                .unwrap();
            assert_eq!(fresh.branch_count(), 1);
            let chosen = fresh.branches().next().unwrap();
            let dnat = chosen
                .steps
                .iter()
                .find(|s| s.function.as_str().ends_with("/inbound/dnat"))
                .unwrap_or_else(|| panic!("{:?}", functions(&fresh, 0)));
            assert_eq!(
                dnat.output.witness().unwrap().current.dst_ip,
                rsim_core::FieldValue::Known(ip("10.10.10.99"))
            );
        }
        let b = reply.branches().next().unwrap();
        let lookup = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == format!("{BR}/overlay/session"))
            .unwrap();
        let current = lookup.output.witness().unwrap().current;
        assert_eq!(
            current.dst_ip,
            rsim_core::FieldValue::Known(ip("10.10.10.20"))
        );
        assert_eq!(current.dst_port, rsim_core::FieldValue::Known(40000));
        assert_eq!(
            b.verdict,
            &Verdict::Deliver(rsim_core::Destination::Endpoint(client)),
            "{path:?}"
        );
    }
}

#[test]
fn conflicting_segment_flags_qualify_an_unsolicited_ack_and_allow_a_new_syn() {
    let mut m = direct_sections(true);
    branch_module(&mut m, 3)["segments"][0]["stateful_firewall_enabled"] = json!(false);
    sync_state(&mut m);
    let t = twin(&m);
    let syn = run(&t, "198.51.100.200");
    assert_eq!(syn.verdict().unwrap().kind(), VerdictKind::Exit);
    let ack = Header::request(ip("10.10.10.20"), ip("198.51.100.200"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(0x10);
    let a = Executor::new(&t)
        .run(&Query::path(&t, &ack).with_ingress(BR, "users"))
        .unwrap();
    assert_eq!(a.verdict().unwrap().kind(), VerdictKind::Unknown);
    assert_eq!(functions(&a, 0).last().unwrap(), &format!("{BR}/session/1"));
}

#[test]
fn an_unread_overlay_nat_address_stops_only_the_matching_edge_rule() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    m.get_mut("profiles").unwrap()[0]["modules"][1]["data"]["segments"][0]["rules"] = json!([]);
    for (dip, address, blocked) in [
        ("10.20.20.1", json!("no"), false),
        ("10.20.20.2", json!(["192.0.2.1"]), false),
        ("10.20.20.1", json!("192.0.2.1"), true),
        ("10.20.20.1", json!(["192.0.2.1"]), true),
    ] {
        edge_rules(
            &mut m,
            json!([{"ruleLogicalId":"edge-nat","match":{"dip":dip},
            "action":{"edge2EdgeRouteAction":{"linkPolicy":"auto"},"nat":{"destIp":address}}}]),
        );
        let a = run(&twin(&m), "10.20.20.1");
        if blocked {
            assert_eq!(a.branch_count(), 1, "{address} {:?}", a.verdict());
            assert!(a.replies.is_empty());
            let b = a.branches().next().unwrap();
            assert_eq!(code(b.verdict), Some(ReasonCode::UnhandledStanza));
            let end = b.steps.last().unwrap();
            assert_eq!(end.function.as_str(), SELECT);
            assert!(end.provenance.iter().any(|s| s.file.ends_with("/edges@b1")));
        } else {
            assert_eq!(a.branch_count(), 2);
            assert!(matches!(a.verdict(), Some(Verdict::Deliver(_))));
        }
    }
}

#[test]
fn an_unread_direct_nat_address_stops_only_the_remaining_match() {
    let mut m = direct_sections(true);
    let direct = json!({"edge2CloudRouteAction":{"routePolicy":"direct","linkPolicy":"auto"}});
    let mut nat = direct.clone();
    nat["nat"] = json!({"destIp":["192.0.2.1"]});
    edge_rules(
        &mut m,
        json!([
            {"ruleLogicalId":"first","match":{"dip":"198.51.100.202"},"action":direct},
            {"ruleLogicalId":"cloud-nat","match":{"dip":"198.51.100.201"},"action":nat},
            {"ruleLogicalId":"later","match":{"dip":"198.51.100.200"},"action":direct},
            {"ruleLogicalId":"last-nat","match":{},"action":{"edge2CloudRouteAction":{"routePolicy":"direct","linkPolicy":"auto"},"nat":{"destIp":"192.0.2.1"}}}
        ]),
    );
    let t = twin(&m);
    for dst in ["198.51.100.200", "198.51.100.202", "198.51.100.201"] {
        let a = run(&t, dst);
        let b = a.branches().next().unwrap();
        assert_eq!(a.branch_count(), 1);
        let tuple = b.packets.witness().unwrap().original;
        assert_eq!(
            tuple.src_ip,
            rsim_core::FieldValue::Known(ip("10.10.10.20"))
        );
        assert_eq!(tuple.dst_ip, rsim_core::FieldValue::Known(ip(dst)));
        assert_eq!(tuple.src_port, rsim_core::FieldValue::Known(40000));
        assert_eq!(tuple.dst_port, rsim_core::FieldValue::Known(443));
        if dst.ends_with(".201") {
            assert_eq!(b.verdict.kind(), VerdictKind::Unknown);
            assert_eq!(
                b.steps.last().unwrap().function.as_str(),
                format!("{BR}/policy/1")
            );
            assert_eq!(
                code(b.verdict),
                Some(ReasonCode::UnhandledStanza),
                "{:?}",
                b.verdict
            );
            assert!(detail(b.verdict).contains("cloud-nat"));
            assert!(
                b.steps
                    .last()
                    .unwrap()
                    .provenance
                    .iter()
                    .any(|s| s.file.ends_with("/edges@b1"))
            );
        } else {
            assert!(matches!(b.verdict,Verdict::Exit(e) if e.interface.as_str()=="GE2"));
        }
    }
}

#[test]
fn conflicting_peer_counts_do_not_select_by_order() {
    for (stable, other) in [(2, false), (0, true), (0, false), (1, false)] {
        for reverse in [false, true] {
            let mut m = base();
            no_lan_bgp(&mut m);
            let rows = m.get_mut("sdwan_peers").unwrap()["e-br"]
                .as_array_mut()
                .unwrap();
            let mut peer = rows[0].clone();
            peer["pathStatusCount"]["stable"] = json!(stable);
            peer["pathStatusCount"]["dead"] = json!(2 - stable);
            if other {
                peer["edgeLogicalId"] = json!("another");
            }
            rows.insert(usize::from(!reverse), peer);
            let blocked = run(&twin(&m), "10.20.20.10");
            assert_eq!(code(blocked.verdict().unwrap()), Some(ReasonCode::Denied));
            open_firewall(&mut m);
            let a = run(&twin(&m), "10.20.20.1");
            if other || stable == 2 {
                assert!(matches!(a.verdict(), Some(Verdict::Deliver(_))));
                assert_eq!(a.branches().count(), 2);
            } else {
                assert!(
                    matches!(a.verdict(), Some(Verdict::Unknown(_))),
                    "{stable} {reverse} {:?}",
                    a.verdict()
                );
                let b = a.branches().next().unwrap();
                let last = b.steps.last().unwrap();
                assert_eq!(last.function.as_str(), SELECT);
                assert_eq!(
                    last.provenance
                        .iter()
                        .filter(|s| s.file.contains("sdwan_peers"))
                        .count(),
                    2,
                    "{:?}",
                    last.provenance
                );
            }
        }
    }
}

#[test]
fn a_missing_fixed_link_only_affects_matching_traffic() {
    for (id, explicit) in [("missing", false), ("missing-id", true)] {
        for (dst, link, first) in [
            ("10.20.20.2", "l-br-mpls", false),
            ("10.20.20.1", id, true),
            ("10.20.20.1", id, false),
            ("10.20.20.2", id, false),
        ] {
            let mut m = base();
            open_firewall(&mut m);
            no_lan_bgp(&mut m);
            m.get_mut("profiles").unwrap()[0]["modules"][1]["data"]["segments"][0]["rules"] =
                json!([]);
            let predicate = if explicit {
                json!({"dip":dst,"dsm":"255.255.255.255","proto":6})
            } else {
                json!({"dip":dst})
            };
            let mut rules = vec![
                json!({"ruleLogicalId":"bad-pin","match":predicate,"action":{"edge2EdgeRouteAction":{"linkPolicy":"fixed","wanlink":link}}}),
            ];
            if first {
                rules.insert(0,json!({"ruleLogicalId":"earlier","match":{"dip":dst},"action":{"edge2EdgeRouteAction":{"linkPolicy":"auto"}}}));
            }
            edge_rules(&mut m, json!(rules));
            let a = run(&twin(&m), "10.20.20.1");
            if dst == "10.20.20.1" && !first {
                assert_eq!(a.branch_count(), 1);
                let b = a.branches().next().unwrap();
                assert_eq!(b.steps.last().unwrap().function.as_str(), SELECT);
                assert_eq!(b.verdict.kind(), VerdictKind::Unknown);
                assert!(detail(b.verdict).contains("bad-pin"), "{:?}", b.verdict);
                assert_eq!(
                    code(a.verdict().unwrap()),
                    Some(ReasonCode::UnhandledStanza)
                );
            } else {
                assert!(
                    matches!(a.verdict(), Some(Verdict::Deliver(_))),
                    "{id} {dst} {first} {:?}",
                    a.verdict()
                );
                two_transports(&a, SELECT);
                if first {
                    assert!(a.branches().all(|b| {
                        b.steps.iter().any(|s| {
                            s.function.as_str() == SELECT && s.reason.detail.contains("earlier")
                        })
                    }));
                }
            }
        }
    }
}

#[test]
fn the_peer_inventory_distinguishes_an_outage_from_missing_paths() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    edge_rules(&mut m, json!([]));
    let observed = m["sdwan_peers"]["e-br"][0].clone();
    let mut down = observed.clone();
    down["pathStatusCount"] = json!({"stable":0, "unstable":0, "dead":2, "total":2});
    for rows in [
        json!([]),
        json!([down, observed]),
        json!([observed, down]),
        json!([{"edgeLogicalId":"e-hub","pathStatusCount":{"stable":0}}]),
        json!([{"edgeLogicalId":"e-hub","pathStatusCount":{"stable":0,"dead":1,"total":1}}]),
        json!([{"edgeLogicalId":"e-hub","pathStatusCount":{"stable":0,"dead":1,"unknown":1,"total":2}}]),
    ] {
        m.get_mut("sdwan_peers").unwrap()["e-br"] = rows.clone();
        let a = run(&twin(&m), "10.20.20.1");
        assert!(
            matches!(a.verdict(), Some(Verdict::Unknown(_))),
            "{rows} {:?}",
            a.verdict()
        );
        assert_eq!(functions(&a, 0).last().unwrap(), SELECT);
    }
    for rows in [json!([down]), json!([down, down])] {
        m.get_mut("sdwan_peers").unwrap()["e-br"] = rows.clone();
        let a = run(&twin(&m), "10.20.20.1");
        let v = a.verdict().unwrap();
        assert!(matches!(v, Verdict::Drop(_)), "{rows} {v:?}");
        assert_eq!(code(v), Some(ReasonCode::NoNeighbour));
        let b = a.branches().next().unwrap();
        let last = b.steps.last().unwrap();
        assert_eq!(last.function.as_str(), SELECT);
        assert!(
            last.provenance
                .iter()
                .any(|s| s.file.contains("sdwan_peers"))
        );
        assert!(
            last.provenance
                .iter()
                .any(|s| s.file.contains("edge_state"))
        );
        assert!(a.replies.is_empty());
    }
}

#[test]
fn the_last_forced_wan_outage_decides_automatic_steering_without_peer_counts() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    edge_rules(&mut m, json!([]));
    let peers = m.remove("sdwan_peers").unwrap();
    let layers =
        ["GE1", "GE2"].map(|port| Layer::parse(&format!("link-down {BR}:{port}")).unwrap());
    for (n, expected) in [
        (0, VerdictKind::Unknown),
        (1, VerdictKind::Unknown),
        (2, VerdictKind::Drop),
        (0, VerdictKind::Unknown),
    ] {
        let t = assemble_scenario(
            vec![input(STORE, &m)],
            &BTreeMap::new(),
            &BTreeMap::new(),
            &layers[..n],
        )
        .unwrap()
        .builder
        .build()
        .unwrap();
        let a = run(&t, "10.20.20.1");
        assert_eq!(
            a.single_summary().unwrap().kind(),
            Some(expected),
            "{n} {:?}",
            a.verdict()
        );
        assert_eq!(functions(&a, 0).last().unwrap(), SELECT);
    }
    m.insert("sdwan_peers".into(), peers);
    assert_eq!(
        run(&twin(&m), "10.20.20.1")
            .single_summary()
            .unwrap()
            .kind(),
        Some(VerdictKind::Deliver)
    );
}

#[test]
fn losing_both_wan_links_drops_unpinned_overlay_traffic() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    edge_rules(&mut m, json!([]));
    let layers =
        ["GE1", "GE2"].map(|port| Layer::parse(&format!("link-down {BR}:{port}")).unwrap());
    for (n, expected) in [(0, 2), (1, 1), (2, 0)] {
        let t = assemble_scenario(
            vec![input(STORE, &m)],
            &BTreeMap::new(),
            &BTreeMap::new(),
            &layers[..n],
        )
        .unwrap()
        .builder
        .build()
        .unwrap();
        let a = run(&t, "10.20.20.1");
        if expected == 0 {
            assert!(
                matches!(a.verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::NoNeighbour),
                "{:?}",
                a.verdict()
            );
            assert_eq!(functions(&a, 0).last().unwrap(), SELECT);
        } else {
            assert_eq!(a.branch_count(), expected);
            assert!(
                a.branches()
                    .all(|b| matches!(b.verdict, Verdict::Deliver(_)))
            );
        }
    }
}

#[test]
fn an_outage_of_one_hub_cannot_prove_the_loss_of_an_unobserved_hub() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    second_hub(&mut m);
    backhaul_to_the_cluster(&mut m);
    m.get_mut("sdwan_peers").unwrap()["e-br"][0]["pathStatusCount"] =
        json!({"stable": 0, "unstable": 0, "dead": 2, "total": 2});
    let send = |m: &BTreeMap<String, Value>| run(&twin(m), "198.51.100.200");
    let missing = send(&m);
    assert!(matches!(missing.verdict(), Some(Verdict::Unknown(_))));
    let mut second = m["sdwan_peers"]["e-br"][0].clone();
    second["edgeLogicalId"] = json!("e-hub2");
    m.get_mut("sdwan_peers").unwrap()["e-br"]
        .as_array_mut()
        .unwrap()
        .push(second);
    // Peer counts alone do not identify the missing WAN pairs.
    assert!(matches!(send(&m).verdict(), Some(Verdict::Unknown(_))));
    let mut links = m["edges"][1]["links"].clone();
    links[0]["ipAddress"] = json!("172.16.10.2");
    links[1]["ipAddress"] = json!("203.0.113.6");
    m.get_mut("edges").unwrap()[2]["links"] = links;
    let wan = m["edge_modules"]["e-hub"]["WAN"].clone();
    m.get_mut("edge_modules").unwrap()["e-hub2"] = json!({"WAN":wan});
    sync_state(&mut m);
    let observed = send(&m);
    assert!(
        matches!(observed.verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::NoNeighbour),
        "{:?}",
        observed.verdict()
    );
}

#[test]
fn an_observed_failure_of_one_link_agrees_with_a_live_sibling() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    link_state(&mut m, 1, "DISCONNECTED", 1, 1);
    let t = twin(&m);
    let select: &dyn std::any::Any = t
        .function(&rsim_core::FunctionId::new(SELECT))
        .unwrap()
        .as_ref();
    let tunnels = &select
        .downcast_ref::<rsim_functions::OverlaySelect>()
        .unwrap()
        .tunnels;
    assert_eq!(tunnels.len(), 2);
    for tunnel in tunnels {
        assert_eq!(tunnel.state_reason, None, "{}", tunnel.label());
        assert_eq!(tunnel.far_paths, Some(1));
    }
    assert!(matches!(
        run(&t, "10.20.20.1").verdict(),
        Some(Verdict::Deliver(_))
    ));
}

#[test]
fn a_dead_count_covering_the_entire_inventory_proves_the_outage() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    edge_rules(&mut m, json!([]));
    for (count, expected) in [
        (json!({"dead":1,"total":2}), VerdictKind::Unknown),
        (
            json!({"dead":2,"total":2,"unknown":1}),
            VerdictKind::Unknown,
        ),
        (json!({"dead":2,"total":2}), VerdictKind::Drop),
    ] {
        m.get_mut("sdwan_peers").unwrap()["e-br"][0]["pathStatusCount"] = count.clone();
        let a = run(&twin(&m), "10.20.20.1");
        assert_eq!(
            a.single_summary().unwrap().kind(),
            Some(expected),
            "{count}"
        );
        assert_eq!(functions(&a, 0).last().unwrap(), SELECT);
    }
}

#[test]
fn a_direct_rule_requires_a_readable_overlay_table() {
    let mut m = direct_sections(true);
    m.insert("route_table".into(), json!({"subnets":"unreadable"}));
    let missing = run(&twin(&m), "198.51.100.200");
    assert_eq!(missing.branch_count(), 1);
    let b = missing.branches().next().unwrap();
    assert_eq!(b.verdict.kind(), VerdictKind::Unknown);
    assert_eq!(code(b.verdict), Some(ReasonCode::NotCollected));
    assert!(
        detail(b.verdict).contains("overlay route table not collected"),
        "{:?}",
        b.verdict
    );
    assert_eq!(
        b.steps.last().unwrap().function.as_str(),
        format!("{BR}/route")
    );
    m.insert("route_table".into(), json!({"subnets":[]}));
    let empty = run(&twin(&m), "198.51.100.200");
    assert_eq!(empty.branch_count(), 1);
    assert_eq!(
        empty.verdict(),
        Some(&Verdict::Exit(ExitPoint {
            device: BR.into(),
            interface: "GE2".into()
        }))
    );
}

#[test]
fn plain_traffic_on_a_private_wan_has_no_route_to_a_lan_host() {
    let t = twin(&base());
    let answer = run_from(&t, "GE1", "172.16.1.1", "10.10.10.20");
    let mut branches = answer.branches();
    let branch = branches.next().unwrap();
    assert!(branches.next().is_none());
    assert_eq!(branch.verdict.kind(), VerdictKind::Drop);
    assert_eq!(code(branch.verdict), Some(ReasonCode::NoRoute));
    assert_eq!(
        branch.steps.last().unwrap().function.as_str(),
        format!("{BR}/wan/route")
    );
}

#[test]
fn only_the_permitted_port_reaches_the_inbound_translation() {
    let mut m = direct_sections(true);
    branch_module(&mut m, 3)["inbound"] = json!([{
        "ruleLogicalId":"outside","match":{"dip":"203.0.113.10","proto":6,"dport_low":443,"dport_high":443},
        "action":{"type":"one_to_one_nat","interface":"GE2","segmentId":0,
                  "nat":{"lan_ip":"10.10.10.20","outbound":false}}
    }]);
    sync_state(&mut m);
    let t = twin(&m);
    for port in [22, 443] {
        let h = Header::request(ip("198.51.100.200"), ip("203.0.113.10"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(port)
            .with_tcp_flags(2);
        let a = Executor::new(&t)
            .run(&Query::path(&t, &h).with_ingress(BR, "GE2"))
            .unwrap();
        let b = a.branches().next().unwrap();
        let step = b
            .steps
            .iter()
            .find(|s| s.function.as_str().ends_with("/inbound/dnat"))
            .unwrap();
        assert_eq!(a.branch_count(), 1);
        if port == 22 {
            let pair = b.packets.witness().unwrap();
            assert_eq!(pair.original.dst_ip, pair.current.dst_ip);
            assert_eq!(
                pair.current.dst_ip,
                rsim_core::FieldValue::Known(ip("203.0.113.10"))
            );
            assert_eq!(pair.current.dst_port, rsim_core::FieldValue::Known(22));
            assert_eq!(b.steps.last().unwrap().function, step.function);
            assert_eq!(b.verdict.kind(), VerdictKind::Drop);
            assert_eq!(step.reason.code, rsim_core::ReasonCode::Denied);
        } else {
            let next = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == format!("{BR}/route"))
                .unwrap_or_else(|| panic!("{:?}", functions(&a, 0)));
            assert!(
                next.reason.detail.contains("Global Segment"),
                "{:?}",
                next.reason
            );
            assert_eq!(
                next.output.witness().unwrap().current.dst_ip,
                rsim_core::FieldValue::Known(ip("10.10.10.20"))
            );
            assert_eq!(
                step.output.witness().unwrap().current.dst_ip,
                rsim_core::FieldValue::Known(ip("10.10.10.20"))
            );
        }
    }
}

fn wan_service(t: &Twin, src: &str, protocol: u8, port: u16) -> Answer {
    let mut h = Header::request(ip(src), ip("198.51.100.2"), protocol);
    if protocol == rsim_core::PROTO_ICMP {
        h.icmp_type = rsim_core::FieldValue::Known(8);
        h.icmp_code = rsim_core::FieldValue::Known(0);
    } else {
        h = h.with_src_port(40000).with_dst_port(port);
        if protocol == PROTO_TCP {
            h = h.with_tcp_flags(2);
        }
    }
    Executor::new(t)
        .run(&Query::path(t, &h).with_ingress(BR, "GE2").without_reply())
        .unwrap()
}

#[test]
fn edge_access_checks_the_service_and_source_before_local_delivery() {
    let mut m = direct_sections(true);
    let firewall = &mut m.get_mut("profiles").unwrap()[0]["modules"][3]["data"];
    firewall["inbound"] = json!([]);
    firewall["services"] = json!({
        "localUi":{"enabled":false, "portNumber":80},
        "ssh":{"enabled":true, "allowSelectedIp":["198.51.100.200","2001:db8::1"]},
        "snmp":{"enabled":true, "allowSelectedIp":["198.51.100.201"]},
        "icmp":{"enabled":false}
    });
    let t = twin(&m);
    for (src, protocol, port, expected) in [
        ("198.51.100.200", PROTO_TCP, 80, VerdictKind::Drop),
        ("198.51.100.200", PROTO_TCP, 22, VerdictKind::Deliver),
        ("198.51.100.201", PROTO_TCP, 22, VerdictKind::Drop),
        (
            "198.51.100.200",
            rsim_core::PROTO_UDP,
            161,
            VerdictKind::Drop,
        ),
        (
            "198.51.100.201",
            rsim_core::PROTO_UDP,
            161,
            VerdictKind::Deliver,
        ),
        (
            "198.51.100.200",
            rsim_core::PROTO_ICMP,
            0,
            VerdictKind::Drop,
        ),
        (
            "198.51.100.200",
            rsim_core::PROTO_UDP,
            80,
            VerdictKind::Deliver,
        ),
    ] {
        let a = wan_service(&t, src, protocol, port);
        let b = a.branches().next().unwrap();
        assert_eq!(
            b.verdict.kind(),
            expected,
            "{src} {protocol}/{port}: {:#?}",
            b.steps
        );
        if protocol != rsim_core::PROTO_UDP || port != 80 {
            let access = b
                .steps
                .iter()
                .find(|s| s.function.as_str().ends_with("/edge-access"))
                .unwrap();
            assert!(
                access
                    .provenance
                    .iter()
                    .any(|s| s.file.contains("profiles")),
                "{access:?}"
            );
        }
    }
    let h = Header::request(ip("10.9.9.20"), ip("10.9.9.1"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(80)
        .with_tcp_flags(2);
    let a = Executor::new(&t)
        .run(&Query::path(&t, &h).with_ingress(BR, "GE3").without_reply())
        .unwrap();
    assert_eq!(a.verdict().map(Verdict::kind), Some(VerdictKind::Drop));
    has(&functions(&a, 0), &format!("{BR}/edge-access"));
}

#[test]
fn an_edge_override_limits_only_the_configured_management_port() {
    let mut m = direct_sections(true);
    m.get_mut("profiles").unwrap()[0]["modules"][3]["data"]["services"] =
        json!({"localUi":{"enabled":false, "portNumber":80}});
    branch_module(&mut m, 3)["services"] = json!({
        "localUi":{"enabled":true, "portNumber":8443, "allowSelectedIp":["198.51.100.200","invalid"]},
        "ssh":{"enabled":true,"allowSelectedIp":[]}
    });
    sync_state(&mut m);
    let t = twin(&m);
    for (src, port, expected) in [
        ("198.51.100.200", 8443, VerdictKind::Deliver),
        ("198.51.100.201", 8443, VerdictKind::Unknown),
        ("198.51.100.201", 22, VerdictKind::Unknown),
        ("198.51.100.200", 80, VerdictKind::Drop),
    ] {
        let a = wan_service(&t, src, PROTO_TCP, port);
        let b = a.branches().next().unwrap();
        assert_eq!(b.verdict.kind(), expected, "{src} {port}: {:#?}", b.steps);
        if port != 80 {
            let access = b
                .steps
                .iter()
                .find(|s| s.function.as_str().ends_with("/edge-access"))
                .unwrap();
            assert!(
                access.provenance.iter().any(|s| s.file.contains("edges")),
                "{access:?}"
            );
        }
    }
    // The profile translates TCP 443 to a LAN host on port 8443.
    let a = wan_service(&t, "198.51.100.201", PROTO_TCP, 443);
    let b = a.branches().next().unwrap();
    let dnat = b
        .steps
        .iter()
        .find(|s| s.function.as_str().ends_with("/inbound/dnat"))
        .unwrap();
    assert_eq!(
        dnat.output.witness().unwrap().current.dst_ip,
        rsim_core::FieldValue::Known(ip("10.10.10.20"))
    );
    assert!(
        !b.steps
            .iter()
            .any(|s| s.function.as_str().ends_with("/edge-access"))
    );
}

#[test]
fn absent_edge_access_data_affects_only_management_queries() {
    let mut m = direct_sections(true);
    m.get_mut("profiles").unwrap()[0]["modules"][3]["data"]["inbound"] = json!([]);
    let t = twin(&m);
    for (port, expected) in [(80, VerdictKind::Unknown), (443, VerdictKind::Deliver)] {
        let a = wan_service(&t, "198.51.100.201", PROTO_TCP, port);
        assert_eq!(a.verdict().map(Verdict::kind), Some(expected));
        assert_eq!(a.branch_count(), 1);
        let b = a.branches().next().unwrap();
        if port == 80 {
            assert_eq!(code(b.verdict), Some(ReasonCode::UnhandledStanza));
            assert_eq!(
                b.steps.last().unwrap().function.as_str(),
                format!("{BR}/edge-access")
            );
            assert!(
                detail(b.verdict).contains("localUi access not collected"),
                "{:?}",
                b.verdict
            );
        } else {
            assert_eq!(
                b.verdict,
                &Verdict::Deliver(rsim_core::Destination::Device(BR.into()))
            );
        }
    }
}

#[test]
fn a_skipped_device_blocks_only_its_known_gateway() {
    let m = direct_sections(true);
    for (addresses, expected) in [
        (vec![], VerdictKind::Exit),
        (vec![ip("198.51.100.1")], VerdictKind::Unknown),
    ] {
        let e = assemble(vec![
            input(STORE, &m),
            Input::Skipped {
                name: "sw9".into(),
                addresses,
            },
        ]);
        let t = e.builder.build().unwrap();
        let a = run(&t, "198.51.100.200");
        assert_eq!(a.branch_count(), 1);
        let b = a.branches().next().unwrap();
        assert_eq!(b.verdict.kind(), expected);
        if expected == VerdictKind::Exit {
            assert_eq!(
                b.verdict,
                &Verdict::Exit(ExitPoint {
                    device: BR.into(),
                    interface: "GE2".into()
                })
            );
        } else {
            assert_eq!(code(b.verdict), Some(ReasonCode::NotCollected));
            assert!(
                detail(b.verdict).contains(
                    "gateway 198.51.100.1 of link l-br-dia is an address of the twin with no link"
                ),
                "{:?}",
                b.verdict
            );
            assert_eq!(
                b.steps.last().unwrap().function.as_str(),
                format!("{BR}/wan/unknown/GE2")
            );
        }
    }
}

#[test]
fn edge_access_applies_to_a_packet_from_the_overlay() {
    for (service, expected) in [
        (json!({"enabled":false}), VerdictKind::Drop),
        (Value::Null, VerdictKind::Unknown),
        (
            json!({"enabled":true, "allowSelectedIp":["10.10.10.20"]}),
            VerdictKind::Deliver,
        ),
        (
            json!({"enabled":true, "allowSelectedIp":["10.10.10.21"]}),
            VerdictKind::Drop,
        ),
        (
            json!({"enabled":true, "allowSelectedIp":[]}),
            VerdictKind::Unknown,
        ),
    ] {
        let mut m = base();
        open_firewall(&mut m);
        no_lan_bgp(&mut m);
        if !service.is_null() {
            m.get_mut("profiles").unwrap()[1]["modules"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "name":"firewall","version":"1",
                    "data":{"firewall_enabled":true, "services":{
                        "ssh":service,"snmp":service,"icmp":service,"localUi":service
                    }}
                }));
            m.get_mut("edges").unwrap()[1]["configuration"]["enterprise"]["modules"]
                .as_array_mut().unwrap().push(json!({"name":"firewall","type":"firewall","version":"1","isEdgeSpecific":false}));
            sync_state(&mut m);
        }
        let t = twin(&m);
        for (proto, port) in [
            (PROTO_TCP, 22),
            (PROTO_TCP, 80),
            (rsim_core::PROTO_UDP, 161),
            (rsim_core::PROTO_ICMP, 0),
            (PROTO_TCP, 443),
        ] {
            let mut h = Header::request(ip("10.10.10.20"), ip("10.20.20.1"), proto);
            if proto == rsim_core::PROTO_ICMP {
                h.icmp_type = rsim_core::FieldValue::Known(8);
                h.icmp_code = rsim_core::FieldValue::Known(0);
            } else {
                h = h.with_src_port(40000).with_dst_port(port);
                if proto == PROTO_TCP {
                    h = h.with_tcp_flags(2);
                }
            }
            let answer = Executor::new(&t)
                .run(&Query::path(&t, &h).with_ingress(BR, "users"))
                .unwrap();
            assert_eq!(answer.branches().count(), 2);
            for (i, b) in answer.branches().enumerate() {
                let f = functions(&answer, i);
                let want = if port == 443 {
                    VerdictKind::Deliver
                } else {
                    expected
                };
                assert_eq!(
                    b.verdict.kind(),
                    want,
                    "{proto}/{port} {service} {f:?} {:?}",
                    b.verdict
                );
                has(&f, &format!("{HUB}/vcmp/decap"));
                has(&f, &format!("{HUB}/edge-access"));
            }
        }
        let transit = run(&t, "10.20.20.10");
        for (i, b) in transit.branches().enumerate() {
            let f = functions(&transit, i);
            has(&f, &format!("{HUB}/nexthop"));
            assert!(!f.contains(&format!("{HUB}/edge-access")));
            assert_eq!(b.verdict.kind(), VerdictKind::Unknown);
        }
    }
}

fn published_reply(reply: &Answer, outside: &str, remote: &str, complete: bool) {
    use rsim_core::FieldValue::Known;
    assert_eq!(reply.branch_count(), 1);
    let branch = reply.branches().next().unwrap();
    let pair = branch.packets.witness().unwrap();
    assert_eq!(pair.current.src_ip, Known(ip(outside)));
    assert_eq!(pair.current.src_port, Known(443));
    assert_eq!(pair.current.dst_ip, Known(ip(remote)));
    assert_eq!(pair.current.dst_port, Known(40000));
    if complete {
        assert_eq!(
            branch.verdict,
            &Verdict::Exit(ExitPoint {
                device: BR.into(),
                interface: "GE2".into()
            }),
            "{:?}",
            functions(reply, 0)
        );
    } else {
        assert_eq!(branch.verdict.kind(), VerdictKind::Unknown);
        assert!(detail(branch.verdict).contains("lan learned routes not collected"));
        assert_eq!(
            branch.steps.last().unwrap().function.as_str(),
            format!("{BR}/route")
        );
    }
}

fn publish_on_segment(
    mut m: BTreeMap<String, Value>,
    interface: Option<&str>,
    bounded: bool,
    segment: u32,
    enabled: bool,
    outside: &str,
    remote: Option<&str>,
) -> Twin {
    branch_module(&mut m, 0)["lan"]["networks"][0]["segmentId"] = json!(segment);
    let links = branch_module(&mut m, 0)["routedInterfaces"]
        .as_array_mut()
        .unwrap();
    let ge2 = links.iter_mut().find(|l| l["name"] == "GE2").unwrap();
    ge2["addressing"]["cidrPrefix"] = json!(29);
    branch_module(&mut m, 3)["firewall_enabled"] = json!(enabled);
    let mut rule = json!({
        "ruleLogicalId":"fw-in-web","match":{"dip":"203.0.113.10","proto":6,"dport_low":443,"dport_high":443},
        "action":{"type":"port_forwarding","segmentId":0,
                  "nat":{"lan_ip":"10.10.10.20","lan_port":8443,"outbound":false}}
    });
    rule["match"]["dip"] = json!(outside);
    rule["action"]["segmentId"] = json!(segment);
    if let Some(ip) = remote {
        rule["match"]["sip"] = json!(ip);
    }
    if let Some(iface) = interface {
        rule["action"]["interface"] = json!(iface);
    }
    if bounded {
        rule["match"]["hostname"] = json!("example.invalid");
    }
    branch_module(&mut m, 3)["inbound"] = json!([rule]);
    sync_state(&mut m);
    let mut builder = estate(&m).builder;
    let client = rsim_core::EndpointId::new("web");
    builder.endpoint(rsim_engine::Endpoint {
        id: client.clone(),
        addresses: vec![ip("10.10.10.20")],
    });
    builder.replace(|f| {
        if f.id().as_str() != format!("{BR}/nexthop") {
            return None;
        }
        let mut nh = (f as &dyn std::any::Any)
            .downcast_ref::<rsim_functions::NextHopResolution>()?
            .clone();
        nh.neighbours.insert(
            ip("10.10.10.20"),
            vec![rsim_functions::Neighbour {
                interface: rsim_core::InterfaceId::new("users"),
                target: rsim_core::NeighbourTarget::Endpoint(client.clone()),
                owner: "web".into(),
                mac: None,
                spans: vec![row_span(BR, "neighbours", "web", 0)],
                assumption: None,
            }],
        );
        Some(std::sync::Arc::new(nh))
    });
    builder.build().unwrap()
}

#[test]
fn an_alternate_wan_address_forwards_only_the_published_service() {
    use rsim_core::FieldValue::Known;
    for (iface, bounded, port, want) in [
        (Some("GE2"), false, 443, VerdictKind::Deliver),
        (Some("GE2"), false, 444, VerdictKind::Drop),
        (Some("GE2"), true, 443, VerdictKind::Unknown),
        (Some("GE2"), true, 444, VerdictKind::Drop),
        (None, false, 443, VerdictKind::Unknown),
        (Some("GE1"), false, 443, VerdictKind::Drop),
    ] {
        let t = publish_on_segment(
            direct_sections(true),
            iface,
            bounded,
            0,
            true,
            "203.0.113.10",
            None,
        );
        let h = Header::request(ip("198.51.100.200"), ip("203.0.113.10"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(port)
            .with_tcp_flags(2)
            .untagged();
        let a = Executor::new(&t)
            .run(&Query::path(&t, &h).with_ingress(BR, "GE2"))
            .unwrap();
        assert_eq!(a.branch_count(), 1);
        let b = a.branches().next().unwrap();
        assert_eq!(
            b.verdict.kind(),
            want,
            "{iface:?} {bounded} {port} {:?} {:?}",
            functions(&a, 0),
            b.verdict
        );
        if want != VerdictKind::Drop {
            let dnat = b
                .steps
                .iter()
                .find(|s| s.function.as_str().ends_with("/inbound/dnat"))
                .unwrap();
            assert!(!dnat.provenance.is_empty());
            if want == VerdictKind::Deliver {
                let pair = dnat.output.witness().unwrap();
                assert_eq!(pair.original.dst_ip, Known(ip("203.0.113.10")));
                assert_eq!(pair.original.dst_port, Known(443));
                assert_eq!(pair.current.dst_ip, Known(ip("10.10.10.20")));
                assert_eq!(pair.current.dst_port, Known(8443));
                has(&functions(&a, 0), &format!("{BR}/route"));
                let rsim_engine::ReplyResult::Ran(reply) = &a.replies[0].result else {
                    panic!("no return flow")
                };
                published_reply(reply, "203.0.113.10", "198.51.100.200", false);
                let mut m = direct_sections(true);
                m.get_mut("profiles").unwrap()[0]["modules"][0]["data"]["segments"][0]["bgp"]["neighbors"] =
                    json!([]);
                let rules = branch_module(&mut m, 1)["segments"].as_array_mut().unwrap();
                let mut direct = rules[0].clone();
                direct["segment"] = json!({"segmentId":0,"name":"Global Segment","type":"REGULAR"});
                rules.push(direct);
                let t = publish_on_segment(m, iface, bounded, 0, true, "203.0.113.10", None);
                let complete = Executor::new(&t)
                    .run(&Query::path(&t, &h).with_ingress(BR, "GE2"))
                    .unwrap();
                assert_eq!(complete.branch_count(), 1);
                assert_eq!(complete.verdict(), a.verdict());
                published_reply(
                    complete
                        .reply_of(0)
                        .expect("return from the published host"),
                    "203.0.113.10",
                    "198.51.100.200",
                    true,
                );
                let return_path = reply.branches().next().unwrap();
                assert!(
                    return_path
                        .steps
                        .iter()
                        .any(|s| s
                            .output
                            .witness()
                            .is_some_and(|p| p.current.src_ip == Known(ip("203.0.113.10"))
                                && p.current.src_port == Known(443))),
                    "{:?} {:?}",
                    functions(reply, 0),
                    return_path.verdict
                );
            }
        }
    }
}

#[test]
fn a_failed_enterprise_read_keeps_its_edges_and_gives_unknown() {
    use rsim_ingest::collected::RouteRow;
    use rsim_store::{Class, DeviceUpdate, Format, Keys, SectionEntry, SectionStatus, Store};
    use rsim_test_support::fixture_store::random;
    let dir =
        std::env::temp_dir().join(format!("rsim-enterprise-{}", u64::from_le_bytes(random())));
    let store = Store::open(&dir, Keys::new(random(), random())).unwrap();
    let mut m = base();
    branch_module(&mut m, 0)["lan"]["networks"][0]["segmentId"] = json!(0);
    branch_module(&mut m, 0)["segments"][0] = json!({
        "segment":{"segmentId":0,"name":"Global Segment","type":"REGULAR"},
        "bgp":{"enabled":true,"ASN":"65000","routerId":"10.10.10.1",
            "neighbors":[{"neighborIp":"10.10.10.2","localIp":"10.10.10.1","neighborAS":"65001"}]}
    });
    sync_state(&mut m);
    let entries: Vec<_> = m
        .iter()
        .map(|(name, v)| {
            let hash = store.put_blob(&serde_json::to_vec(v).unwrap()).unwrap();
            SectionEntry {
                name: name.clone(),
                command: name.clone(),
                class: Class::Configuration,
                format: Format::Json,
                change_hash: Some(hash),
                blob: Some(hash),
                status: SectionStatus::Fresh,
                collected_at: Some(1),
            }
        })
        .collect();
    let router = |name: &str, address: &str, gateway: &str| Input::Vyos {
        name: name.into(),
        file: format!("{name}/config"),
        config: serde_json::to_vec(&json!({"interfaces":{"ethernet":{
            "eth0":{"address":["192.0.2.1/24"]},"eth1":{"address":[address]}
        }}}))
        .unwrap(),
        collected: Collected {
            links: vec![link_row(name, "eth1", "00:00:5e:00:53:22")],
            neighbours: vec![NeighbourRow {
                interface: "eth1".into(),
                ip: gateway.into(),
                mac: Some("00:00:5e:00:53:12".into()),
                state: Some("REACHABLE".into()),
                span: row_span(name, "neighbours", "b2", 0),
            }],
            routes: vec![RouteRow {
                vrf: "default".into(),
                prefix: "0.0.0.0/0".into(),
                protocol: "static".into(),
                selected: true,
                next_hop: Some(gateway.into()),
                interface: Some("eth1".into()),
                kind: None,
                active: None,
                span: row_span(name, "routes", "b3", 0),
                distance: None,
                metric: None,
            }],
            ..Collected::default()
        },
    };
    for (cycle, failed) in [(1, false), (2, true), (3, true), (4, false)] {
        let mut sections = entries.clone();
        if failed {
            for section in &mut sections {
                section.status = SectionStatus::Old {
                    error: format!("unavailable at cycle {cycle}"),
                };
            }
        }
        let mut writer = store.begin(cycle * 1000).unwrap();
        writer
            .add(DeviceUpdate {
                device: STORE.into(),
                vendor: "velocloud".into(),
                collected_at: cycle,
                sections,
                tables: BTreeMap::new(),
                management_address: None,
                ssh_host_key: None,
                other_names: Vec::new(),
                ha: HaSetting::None,
            })
            .unwrap();
        if let Some(update) = writer.prepare().unwrap() {
            update.publish().unwrap();
        }
        let snap = store.latest().unwrap().unwrap();
        let (mut inputs, _) = rsim_ingest::estate::inputs(&store, &snap).unwrap();
        inputs.push(router("inside", "10.10.10.2/24", "10.10.10.1"));
        inputs.push(router("outside", "198.51.100.101/30", "198.51.100.102"));
        let e = assemble(inputs);
        let t = e.builder.build().unwrap();
        let query = |name: &str| {
            let h = Header::request(ip("192.0.2.10"), ip("203.0.113.9"), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443)
                .with_tcp_flags(2);
            Executor::new(&t)
                .run(
                    &Query::path(&t, &h)
                        .with_ingress(name, "eth0")
                        .without_reply(),
                )
                .unwrap()
        };
        let a = query("inside");
        let b = a.branches().next().unwrap();
        assert_ne!(
            b.verdict.kind(),
            VerdictKind::Exit,
            "cycle {cycle}: {:?}",
            functions(&a, 0)
        );
        assert!(e.vendors.contains_key(BR) && e.vendors.contains_key(HUB));
        let outside = query("outside");
        assert_eq!(
            outside.verdict().unwrap().kind(),
            VerdictKind::Exit,
            "{:?}",
            functions(&outside, 0)
        );
        if failed {
            assert_eq!(b.verdict.kind(), VerdictKind::Unknown);
            assert!(e.notes[BR].iter().any(|s| s.contains(STORE)));
            assert!(!functions(&a, 0).contains(&format!("{BR}/route")));
            let ingress = run(&t, "10.20.20.10");
            assert_eq!(
                code(ingress.branches().next().unwrap().verdict),
                Some(ReasonCode::NotCollected)
            );
        } else {
            assert!(
                functions(&a, 0).contains(&format!("{BR}/in/users")),
                "{:?}",
                functions(&a, 0)
            );
        }
    }
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_wan_packet_outside_the_services_has_one_result_with_and_without_inbound_rules() {
    for enabled in [true, false] {
        for unrelated in [true, false] {
            let mut m = direct_sections(true);
            let firewall = &mut m.get_mut("profiles").unwrap()[0]["modules"][3]["data"];
            firewall["firewall_enabled"] = json!(enabled);
            firewall["services"] = json!({"ssh":{"enabled":false}});
            if !unrelated {
                firewall["inbound"] = json!([]);
            }
            let t = twin(&m);
            for (proto, port, expected) in [
                (rsim_core::PROTO_UDP, 9000, VerdictKind::Deliver),
                (PROTO_TCP, 22, VerdictKind::Drop),
            ] {
                let a = wan_service(&t, "198.51.100.200", proto, port);
                assert_eq!(
                    a.verdict().map(Verdict::kind),
                    Some(expected),
                    "{enabled} {unrelated} {port} {:?}",
                    functions(&a, 0)
                );
                has(&functions(&a, 0), &format!("{BR}/edge-access"));
            }
        }
    }
}

#[test]
fn the_snmp_check_uses_the_port_and_the_sources_of_the_snmp_settings() {
    for edge in [true, false] {
        let mut m = direct_sections(true);
        let allowed = "198.51.100.201";
        let agent = json!({"snmpv2c":{"enabled":true, "port":1161,"allowAnyIp":false,"allowedIps":[allowed]}});
        m.get_mut("profiles").unwrap()[0]["modules"][3]["data"]["services"] =
            json!({"snmp":{"enabled":true, "allowSelectedIp":[allowed,"198.51.100.200"]}});
        if edge {
            branch_module(&mut m, 0)["snmp"] = agent;
        } else {
            branch_module(&mut m, 0)
                .as_object_mut()
                .unwrap()
                .remove("snmp");
            m.get_mut("profiles").unwrap()[0]["modules"][0]["data"]["snmp"] = agent;
        }
        sync_state(&mut m);
        let t = twin(&m);
        for (src, port, expected) in [
            (allowed, 1161, VerdictKind::Deliver),
            ("198.51.100.200", 1161, VerdictKind::Drop),
            ("198.51.100.202", 1161, VerdictKind::Drop),
            (allowed, 161, VerdictKind::Drop),
        ] {
            let a = wan_service(&t, src, rsim_core::PROTO_UDP, port);
            assert_eq!(
                a.verdict().map(Verdict::kind),
                Some(expected),
                "{edge} {src} {port} {:?}",
                functions(&a, 0)
            );
        }
    }
}

#[test]
fn two_static_routes_of_one_prefix_with_different_costs_do_not_share_the_load() {
    for reverse in [true, false] {
        for cost in [10, 0] {
            let mut m = base();
            open_firewall(&mut m);
            no_lan_bgp(&mut m);
            let rows = branch_module(&mut m, 0)["segments"][0]["routes"]["static"]
                .as_array_mut()
                .unwrap();
            let mut other = rows[0].clone();
            rows[0]["cost"] = json!(0);
            other["gateway"] = json!("10.9.9.3");
            other["cost"] = json!(cost);
            rows.push(other);
            if reverse {
                rows.reverse();
            }
            sync_state(&mut m);
            let t = twin(&m);
            let a = run(&t, "10.50.1.1");
            let branches: Vec<_> = a.branches().collect();
            assert_eq!(branches.len(), if cost == 0 { 2 } else { 1 });
            let mut selected = Vec::new();
            for branch in &branches {
                let next = branch
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == format!("{BR}/nexthop"))
                    .unwrap();
                let gateways = ["10.9.9.2", "10.9.9.3"]
                    .into_iter()
                    .filter(|ip| next.reason.detail.contains(ip))
                    .collect::<Vec<_>>();
                assert_eq!(gateways.len(), 1, "{:?}", next.reason);
                selected.push(gateways[0]);
            }
            selected.sort_unstable();
            assert_eq!(
                selected,
                if cost == 0 {
                    vec!["10.9.9.2", "10.9.9.3"]
                } else {
                    vec!["10.9.9.2"]
                }
            );
            assert!(
                branches
                    .iter()
                    .any(|b| b.steps.iter().any(|s| s.reason.detail.contains("10.9.9.2")))
            );
            assert_eq!(
                branches
                    .iter()
                    .any(|b| b.steps.iter().any(|s| s.reason.detail.contains("10.9.9.3"))),
                cost == 0
            );
        }
    }
}

#[test]
fn a_held_edge_module_cannot_supply_a_live_overlay_path() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    let mut paths = Vec::new();
    for stale in [false, true, false] {
        m.get_mut("edge_modules").unwrap()["e-br"]["_freshness"] =
            json!({"modules":{"stale":stale}});
        let t = twin(&m);
        let a = run(&t, "10.20.20.10");
        if stale {
            assert_eq!(a.verdict().map(Verdict::kind), Some(VerdictKind::Unknown));
            assert!(
                a.branches().flat_map(|b| b.steps).any(
                    |s| s.reason.detail.contains("stale") && s.reason.detail.contains("module")
                )
            );
            has(
                &functions(&run(&t, "10.50.1.1"), 0),
                &format!("{BR}/nexthop"),
            );
        } else {
            paths.push(functions(&a, 0));
        }
    }
    assert_eq!(paths[0], paths[1]);
    has(&paths[0], &format!("{HUB}/vcmp/decap"));
}

#[test]
fn an_unhandled_key_of_a_wan_link_affects_only_its_tunnels() {
    for link in ["l-br-mpls", "l-br-dia"] {
        let mut m = base();
        open_firewall(&mut m);
        no_lan_bgp(&mut m);
        edge_rules(
            &mut m,
            json!([{
                "name":"only","ruleLogicalId":"only",
                "match":{"dip":"10.20.20.0","dsm":"255.255.255.0","proto":6},
                "action":{"edge2EdgeRouteAction":{"linkPolicy":"fixed","wanlink":link}}
            }]),
        );
        m.get_mut("edge_modules").unwrap()["e-br"]["WAN"]["data"]["links"][0]["vlanId"] =
            json!(100);
        let t = twin(&m);
        let a = run(&t, "10.20.20.10");
        if link == "l-br-mpls" {
            let v = a.verdict().unwrap();
            assert!(
                matches!(v, Verdict::Unknown(_)) && detail(v).contains("attachment"),
                "{v:?}"
            );
        } else {
            has(&functions(&a, 0), &format!("{HUB}/vcmp/decap"));
        }
    }
}

#[test]
fn an_unknown_snmp_access_list_cannot_open_an_inactive_agent_or_unlisted_source() {
    for enabled in [false, true] {
        let mut m = direct_sections(true);
        branch_module(&mut m, 0)["snmp"] = json!({
            "snmpv3":{"enabled":enabled,"port":1161,"allowAnyIp":false,"allowedIps":["198.51.100.201"]}
        });
        m.get_mut("profiles").unwrap()[0]["modules"][3]["data"]["services"] = json!({});
        sync_state(&mut m);
        let t = twin(&m);
        for (src, port, expected) in [
            (
                "198.51.100.201",
                1161,
                if enabled {
                    VerdictKind::Unknown
                } else {
                    VerdictKind::Drop
                },
            ),
            ("198.51.100.200", 1161, VerdictKind::Drop),
            ("198.51.100.201", 161, VerdictKind::Drop),
        ] {
            let a = wan_service(&t, src, rsim_core::PROTO_UDP, port);
            assert_eq!(
                a.verdict().map(Verdict::kind),
                Some(expected),
                "{enabled} {src} {port} {:?}",
                functions(&a, 0)
            );
        }
    }
}

#[test]
fn a_controller_connectivity_change_is_reported_on_its_edge() {
    let mut m = base();
    let hub = m
        .get_mut("edge_state")
        .unwrap()
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["logicalId"] == "e-hub")
        .unwrap();
    hub["edgeState"] = json!("OFFLINE");
    let e = estate(&m);
    assert!(e.notes[HUB].iter().any(|n| n == "edge state OFFLINE"));
    assert!(
        !e.notes
            .get(BR)
            .is_some_and(|notes| notes.iter().any(|n| n == "edge state OFFLINE"))
    );
}

#[test]
fn edge_access_checks_both_echo_families_after_decapsulation_and_on_the_lan() {
    use rsim_core::FieldValue::Known;
    for (proto, src, local, dst, request, response) in [
        (
            rsim_core::PROTO_ICMP,
            "10.10.10.20",
            "10.20.20.30",
            "10.20.20.1",
            8,
            0,
        ),
        (
            rsim_core::PROTO_ICMPV6,
            "2001:db8:10::20",
            "2001:db8:20::30",
            "2001:db8:20::1",
            128,
            129,
        ),
    ] {
        for enabled in [true, false] {
            let mut m = base();
            open_firewall(&mut m);
            no_lan_bgp(&mut m);
            if proto == rsim_core::PROTO_ICMPV6 {
                for (i, addr) in ["2001:db8:10::1", dst].into_iter().enumerate() {
                    let lan = &mut m.get_mut("edges").unwrap()[i]["configuration"]["enterprise"]["modules"]
                        [0]["edgeSpecificData"]["lan"]["networks"][0];
                    lan["cidrIp"] = json!(addr);
                    lan["cidrPrefix"] = json!(64);
                }
                for (i, addr) in ["2001:db8:20::", "2001:db8:10::"].into_iter().enumerate() {
                    let subnet = &mut m.get_mut("route_table").unwrap()["subnets"][i];
                    subnet["subnet"] = json!(format!("{addr}/64:1"));
                    subnet["ipVersion"] = json!(6);
                    subnet["learnedRoute"]["cidrIp"] = json!(addr);
                    subnet["learnedRoute"]["cidrPrefix"] = json!(64);
                }
            }
            m.get_mut("profiles").unwrap()[1]["modules"].as_array_mut().unwrap().push(json!({
                "name":"firewall","version":"1",
                "data":{"firewall_enabled":true, "services":{"icmp":{"enabled":enabled,"allowSelectedIp":[src,local]}},
                "segments":[{"segmentId":1,"outbound":[{"name":"allow","ruleLogicalId":"echo","match":{},"action":{"allow_or_deny":"allow"}}]}]}
            }));
            m.get_mut("edges").unwrap()[1]["configuration"]["enterprise"]["modules"]
                .as_array_mut().unwrap().push(json!({"name":"firewall","type":"firewall","version":"1","isEdgeSpecific":false}));
            sync_state(&mut m);
            let t = twin(&m);
            for (device, sender) in [(BR, src), (HUB, local)] {
                let mut h = Header::request(ip(sender), ip(dst), proto);
                h.icmp_type = Known(request);
                h.icmp_code = Known(0);
                let a = Executor::new(&t)
                    .run(&Query::path(&t, &h).with_ingress(device, "users"))
                    .unwrap();
                assert_eq!(
                    a.branches().count(),
                    if device == BR { 2 } else { 1 },
                    "{sender} {:?}",
                    functions(&a, 0)
                );
                for (i, b) in a.branches().enumerate() {
                    let f = functions(&a, i);
                    assert_eq!(
                        b.verdict.kind(),
                        if enabled {
                            VerdictKind::Deliver
                        } else {
                            VerdictKind::Drop
                        },
                        "{sender} {f:?} {:?}",
                        b.verdict
                    );
                    has(&f, &format!("{HUB}/edge-access"));
                    assert_eq!(f.contains(&format!("{HUB}/vcmp/decap")), device == BR);
                    if enabled {
                        let reply = a
                            .reply_of(i)
                            .unwrap_or_else(|| panic!("{sender} {:?}", a.reply_for(&b)));
                        let step = reply.branches().next().unwrap().steps[0];
                        let header = step.output.witness().unwrap().current;
                        assert_eq!(header.icmp_type, Known(response));
                        assert_eq!(header.src_ip, Known(ip(dst)));
                        assert_eq!(header.dst_ip, Known(ip(sender)));
                    } else {
                        assert!(a.replies.is_empty());
                    }
                }
            }
        }
    }
}

#[test]
fn the_inbound_rule_selects_its_lan_segment_and_restricts_the_remote_client() {
    use rsim_core::FieldValue::Known;
    let client = "192.0.2.100";
    for outside in ["198.51.100.3", "198.51.100.2"] {
        for enabled in [true, false] {
            let t = publish_on_segment(
                direct_sections(true),
                Some("GE2"),
                false,
                1,
                enabled,
                outside,
                Some(client),
            );
            for remote in [client, "192.0.2.101"] {
                let h = Header::request(ip(remote), ip(outside), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443)
                    .with_tcp_flags(2)
                    .untagged();
                let a = Executor::new(&t)
                    .run(&Query::path(&t, &h).with_ingress(BR, "GE2"))
                    .unwrap();
                assert_eq!(a.branch_count(), 1);
                let b = a.branches().next().unwrap();
                let translated = b.steps.iter().any(|step| {
                    step.output.witness().is_some_and(|p| {
                        p.current.dst_ip == Known(ip("10.10.10.20"))
                            && p.current.dst_port == Known(8443)
                    })
                });
                assert_eq!(
                    translated,
                    enabled && remote == client,
                    "{outside} {remote} {enabled} {:?} {:?}",
                    functions(&a, 0),
                    b.verdict
                );
                if translated {
                    assert!(
                        matches!(
                            b.verdict,
                            Verdict::Deliver(rsim_core::Destination::Endpoint(_))
                        ),
                        "{:?} {:?}",
                        functions(&a, 0),
                        b.verdict
                    );
                    assert!(
                        b.steps
                            .iter()
                            .any(|s| s.function.as_str() == format!("{BR}/inbound/vrf/1"))
                    );
                    let reply = a.reply_of(0).expect("reply from the LAN endpoint");
                    published_reply(reply, outside, client, true);
                    assert!(reply.branches().all(|branch| branch.steps.iter().any(|s| {
                        s.output.witness().is_some_and(|p| {
                            p.current.src_ip == Known(ip(outside))
                                && p.current.src_port == Known(443)
                        })
                    })));
                } else if outside == "198.51.100.3" {
                    assert_eq!(
                        b.verdict.kind(),
                        VerdictKind::Drop,
                        "{remote} {enabled} {:?}",
                        functions(&a, 0)
                    );
                } else {
                    has(&functions(&a, 0), &format!("{BR}/edge-access"));
                }
            }
        }
    }
}

#[test]
fn direct_dhcp_traffic_needs_a_wan_gateway_before_an_external_handoff() {
    // Use the address assigned by DHCP without assuming that the public
    // address observed beyond an upstream NAT is a next hop.
    for (wan, interface, outside) in [
        (Some("198.51.100.1"), None, true),
        (None, None, false),
        (Some("0.0.0.0"), None, false),
        (None, Some("198.51.100.1"), true),
        (Some("198.51.100.1"), None, true),
    ] {
        let mut m = direct_sections(false);
        let port = branch_module(&mut m, 0)["routedInterfaces"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|row| row["name"] == "GE2")
            .unwrap();
        port["addressing"] = json!({"type":"DHCP","gateway":interface});
        m.get_mut("edge_modules").unwrap()["e-br"]["WAN"]["data"]["links"][1]["nextHopIpAddress"] =
            json!(wan);
        sync_state(&mut m);
        let t = twin(&m);
        let a = run(&t, "198.51.100.200");
        let b = a.branches().next().unwrap();
        assert_eq!(a.branches().count(), 1);
        if outside {
            assert_eq!(
                b.verdict,
                &Verdict::Exit(ExitPoint {
                    device: BR.into(),
                    interface: "GE2".into(),
                })
            );
        } else {
            assert_eq!(
                code(b.verdict),
                Some(ReasonCode::NotCollected),
                "{:?}",
                b.verdict
            );
            assert!(detail(b.verdict).contains("gateway"), "{:?}", b.verdict);
            assert!(!b.steps.last().unwrap().provenance.is_empty());
        }
    }
}

#[test]
fn a_cluster_requires_current_modules_only_for_the_selected_hubs() {
    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    second_hub(&mut m);
    backhaul_to_the_cluster(&mut m);
    m.get_mut("edge_modules").unwrap()["e-hub2"] = json!({"_freshness":{"stale":true}});
    for stale in [false, true, false] {
        m.get_mut("edge_modules").unwrap()["e-hub"]["_freshness"] =
            json!({"modules":{"stale":stale}});
        let a = run(&twin(&m), "198.51.100.200");
        if stale {
            assert_eq!(a.branches().count(), 1);
            let b = a.branches().next().unwrap();
            assert!(
                matches!(b.verdict,Verdict::Unknown(r) if r.detail.contains("stale") && r.detail.contains(HUB))
            );
            assert!(
                b.steps
                    .last()
                    .unwrap()
                    .provenance
                    .iter()
                    .any(|p| p.file.contains("edge_modules"))
            );
            assert!(a.reply_for(&b).is_none());
        } else {
            assert_eq!(a.branches().count(), 2);
            for i in 0..2 {
                has(&functions(&a, i), &format!("{HUB}/vcmp/decap"));
            }
        }
    }
}

#[test]
fn stored_settings_need_their_own_snapshot_listing() {
    use rsim_store::velocloud::Membership;

    let mut m = base();
    open_firewall(&mut m);
    no_lan_bgp(&mut m);
    edge_rules(&mut m, json!([]));
    let listing = Membership::new(m["edges"].as_array().unwrap());
    for id in ["e-br", "e-hub"] {
        let module = &mut m.get_mut("edge_modules").unwrap()[id];
        let signature = listing.signature(
            id,
            listing.edge_signature(id).unwrap(),
            module.as_object().unwrap(),
        );
        // Independent BLAKE3 of the canonical compact JSON. The branch
        // includes the referenced hub tuple for edge 2 in cluster 31.
        let frozen = match id {
            "e-br" => "8e12982b2adbeb1cb06e0e2eb1830106cdc39cbaa20d50eaf68c4228440c899c",
            "e-hub" => "b5ef58f7d5d7fd5457c955b513730e4338c041c0a07bc35bdf2af312aae3564b",
            _ => unreachable!(),
        };
        assert_eq!(signature, frozen, "{id}");
        module["_freshness"] =
            json!({"signature":frozen,"key":"scope","observed_at_ms":10,"stale":false});
    }
    let stored = |m: &BTreeMap<String, Value>, complete| {
        let Input::Velocloud { name, sections } = input(STORE, m) else {
            unreachable!()
        };
        assemble(vec![Input::StoredVelocloud {
            name,
            sections,
            complete,
        }])
        .builder
        .build()
        .unwrap()
    };
    for damage in [
        "none",
        "referenced hub",
        "different edge",
        "unsigned",
        "partial",
        "none",
    ] {
        let mut changed = m.clone();
        match damage {
            "referenced hub" => {
                // Refresh the hub's own module. Only the branch's
                // reference to the old numeric ID is now stale.
                changed.get_mut("edges").unwrap()[1]["id"] = json!(22);
                changed.get_mut("edge_modules").unwrap()["e-hub"]["_freshness"]["signature"] =
                    json!("2a2352f90fea243e14109c10df8df3b898a8d9aed28e0a8bb150074b45c5de96");
                sync_state(&mut changed);
            }
            "different edge" => {
                changed.get_mut("edges").unwrap()[0]["serialNumber"] = json!("replacement");
                sync_state(&mut changed);
            }
            "unsigned" => {
                changed.get_mut("edge_modules").unwrap()["e-br"]["_freshness"] =
                    json!({"stale":false,"observed_at_ms":10})
            }
            _ => {}
        }
        let t = stored(&changed, damage != "partial");
        let a = run(&t, "10.20.20.1");
        if damage == "none" {
            assert_eq!(a.branch_count(), 2);
            assert!(
                a.branches()
                    .all(|b| b.verdict.kind() == VerdictKind::Deliver)
            );
        } else {
            assert_eq!(
                a.single_summary().unwrap().kind(),
                Some(VerdictKind::Unknown),
                "{damage}"
            );
            assert!(a.replies.is_empty());
            assert!(
                a.branches().all(|b| b
                    .steps
                    .iter()
                    .any(|s| s.provenance.iter().any(|p| p.file.contains("edge_modules")))),
                "{damage}"
            );
        }
    }
}
