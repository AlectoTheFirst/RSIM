//! The topology layers, the table `sdwan-paths` and the device facts of a
//! twin of VeloCloud edges, on the synthetic sections of `rsim-ingest`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use rsim_cli::commands::Loaded;
use rsim_contract::args::TopologyViewArgs;
use rsim_contract::table::{Selection, TableOut};
use rsim_contract::twin::TwinJson;
use rsim_core::{Header, PROTO_TCP, ReasonCode, Verdict};
use rsim_engine::{Executor, Query};
use rsim_ingest::collected::{Collected, LinkRow, row_span};
use rsim_ingest::estate::{self, Estate, Input, assemble};
use rsim_ingest::facts::{self, Sections};
use rsim_ingest::scenario::Layer;
use rsim_ingest::velocloud;
use rsim_test_support::delta;
use serde_json::{Value, json};

const STORE: &str = "vco-orch1-ent-1";
const BR: &str = "vco-orch1-ent-1/edge/e-br";
const HUB: &str = "vco-orch1-ent-1/edge/e-hub";
const SELECT: &str = "vco-orch1-ent-1/edge/e-br/sdwan/select/1/e-hub";
const HUB_SELECT: &str = "vco-orch1-ent-1/edge/e-hub/sdwan/select/1/e-br";
const PUBLIC: &str = "vco-orch1-ent-1/transport/public";
const PRIVATE: &str = "vco-orch1-ent-1/transport/private/MPLS-A";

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
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../rsim-ingest/tests/fixtures/velocloud")
        .join(format!("{name}.json"));
    let bytes = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_slice(&bytes).unwrap()
}

/// The sections of the fixtures, with the firewall of the branch open and
/// no LAN BGP neighbour; `edge_state` has the bytes of `edges`.
fn base() -> BTreeMap<String, Value> {
    let mut m: BTreeMap<String, Value> = SECTIONS
        .iter()
        .map(|s| (s.to_string(), fixture(s)))
        .collect();
    // Tunnel and MTU checks need a current module at both ends.
    m.get_mut("edge_modules").unwrap()["e-hub"]["_freshness"]["stale"] = json!(false);
    let edges = m.get_mut("edges").unwrap();
    edges[0]["configuration"]["enterprise"]["modules"][3]["edgeSpecificData"]["segments"][0]["outbound"] = json!([
        {"name": "allow-all", "ruleLogicalId": "fw-all", "match": {},
         "action": {"allow_or_deny": "allow"}}
    ]);
    for e in edges.as_array_mut().unwrap() {
        e["configuration"]["enterprise"]["modules"][0]["edgeSpecificData"]["segments"][0]["bgp"]
            ["neighbors"] = json!([]);
    }
    let edges = m["edges"].clone();
    m.insert("edge_state".into(), edges);
    m
}

fn sections(m: &BTreeMap<String, Value>) -> Sections {
    m.iter()
        .map(|(k, v)| {
            (
                k.clone(),
                (
                    serde_json::to_vec_pretty(v).unwrap(),
                    format!("{STORE}/{k}@b1"),
                ),
            )
        })
        .collect()
}

/// Gives `edge_state` the content of `edges`.
fn sync_state(m: &mut BTreeMap<String, Value>) {
    let edges = m["edges"].clone();
    m.insert("edge_state".into(), edges);
}

/// The twin of the sections, with the facts of the enterprise device.
fn loaded(m: &BTreeMap<String, Value>) -> Loaded {
    loaded_with(m, Vec::new())
}

/// The twin of the sections and of the devices `estate`, with the facts of
/// the enterprise device.
fn loaded_with(m: &BTreeMap<String, Value>, estate: Vec<Input>) -> Loaded {
    let s = sections(m);
    let mut inputs = vec![Input::Velocloud {
        name: STORE.to_string(),
        sections: s.clone(),
    }];
    inputs.extend(estate);
    from_estate(assemble(inputs), &s)
}

fn from_estate(estate: Estate, sections: &Sections) -> Loaded {
    let facts = facts::device(STORE, "velocloud", 1_700_000_000_000, None, sections)
        .into_iter()
        .collect();
    Loaded {
        twin: estate.builder.build().expect("the twin builds"),
        identity: TwinJson::builtin("velocloud").unwrap(),
        coverage: estate.coverage,
        bgp: estate.bgp,
        facts,
        seen: estate.seen,
        fabric: estate.fabric,
        mtu: estate.mtu,
        guard: estate.guard,
        unguarded: estate.unguarded,
        validation: estate.validation,
        ospf_guard: estate.ospf_guard,
        guests: estate.guests,
        tables: Default::default(),
        source: None,
        previews: Vec::new(),
        control: Default::default(),
        links: Default::default(),
        channels: Default::default(),
        member_links: Default::default(),
        scenario_base: Default::default(),
    }
}

fn table(t: &Loaded, name: &str) -> TableOut {
    rsim_cli::tables::show("velocloud", t, name, &Selection::default()).unwrap()
}

/// The value of a column of a row.
fn cell<'a>(out: &TableOut, row: &'a [Value], column: &str) -> &'a Value {
    let i = out
        .columns
        .iter()
        .position(|c| c == column)
        .unwrap_or_else(|| panic!("{column} is not a column"));
    &row[i]
}

/// The values of `columns` of each row of the tunnel selection `select`.
fn select_rows(out: &TableOut, select: &str, columns: &[&str]) -> Vec<Value> {
    out.rows
        .iter()
        .filter(|r| cell(out, r, "function") == select)
        .map(|r| json!(columns.iter().map(|c| cell(out, r, c)).collect::<Vec<_>>()))
        .collect()
}

/// The source spans of the WAN link of a listing row: the listing row, the
/// row of the WAN module and the row of `edge_state`.
fn link_spans(edges: (u32, u32), module: (u32, u32)) -> [String; 3] {
    [
        format!("{STORE}/edges@b1:{}-{}", edges.0, edges.1),
        format!("{STORE}/edge_modules@b1:{}-{}", module.0, module.1),
        format!("{STORE}/edge_state@b1:{}-{}", edges.0, edges.1),
    ]
}

/// The state, the reason and the far end paths of the tunnels of the
/// branch to the hub.
fn states(m: &BTreeMap<String, Value>) -> Vec<Value> {
    let out = table(&loaded(m), "sdwan-paths");
    select_rows(&out, SELECT, &["state", "state_reason", "far_paths"])
}

/// The router r1 with the address 203.0.113.129/25 on eth1.
fn router() -> Input {
    Input::Vyos {
        name: "r1".into(),
        config: include_bytes!("../../../rsim-ingest/tests/fixtures/vyos/r1-config.json").to_vec(),
        file: "r1/config".into(),
        collected: Collected {
            links: vec![LinkRow {
                interface: "eth1".into(),
                mac: Some("00:00:5e:00:53:21".into()),
                admin_up: None,
                oper_state: None,
                parent: None,
                vlan: None,
                span: row_span("r1", "links", "b4", 0),
            }],
            ..Collected::default()
        },
    }
}

#[test]
fn stale_hub_settings_cannot_supply_a_live_tunnel_and_recovery_restores_the_rows() {
    let mut m = base();
    let fresh = states(&m);
    assert!(!fresh.is_empty());
    m.insert("edge_modules".into(), fixture("edge_modules"));
    assert_eq!(states(&m), [json!([null, "stale_modules", null])]);
    let t = loaded(&m);
    let issue = t
        .validation
        .iter()
        .find(|v| v.device == HUB && v.section == "edge_modules")
        .unwrap();
    assert_eq!(issue.problem, estate::EvidenceProblem::Stale);
    let out = table(&t, "sdwan-paths");
    let row = select_rows(&out, SELECT, &["far", "provenance"]);
    assert_eq!(row[0][0], HUB);
    assert_eq!(
        row[0][1][0],
        format!(
            "{STORE}/edge_modules@b1:{}-{}",
            issue.spans[0].first_line, issue.spans[0].last_line
        )
    );
    m.get_mut("edge_modules").unwrap()["e-hub"]["_freshness"]["stale"] = json!(false);
    assert_eq!(states(&m), fresh);
}

#[test]
fn each_tunnel_of_the_branch_to_the_hub_is_a_row_with_its_transport_and_its_state() {
    let t = loaded(&base());
    let out = table(&t, "sdwan-paths");
    let got = select_rows(
        &out,
        SELECT,
        &[
            "device",
            "segment",
            "tunnel",
            "interface",
            "transport",
            "peer",
            "far",
            "far_interface",
            "state",
            "state_reason",
            "far_paths",
            "provenance",
        ],
    );
    let peer = format!("{STORE}/sdwan_peers@b1:3-18");
    let spans = |near: [String; 3], far: [String; 3]| {
        let mut v: Vec<String> = near.into_iter().chain(far).collect();
        v.push(peer.clone());
        v
    };
    let want = [
        json!([
            BR,
            1,
            "l-br-dia~e-hub:l-hub-dia",
            "GE2",
            "public",
            "203.0.113.2",
            HUB,
            "GE2",
            "up",
            null,
            2,
            spans(
                link_spans((253, 268), (23, 38)),
                link_spans((426, 441), (172, 187))
            )
        ]),
        json!([
            BR,
            1,
            "l-br-mpls~e-hub:l-hub-mpls",
            "GE1",
            "MPLS-A",
            "172.16.9.2",
            HUB,
            "GE1",
            "up",
            null,
            2,
            spans(
                link_spans((237, 252), (6, 22)),
                link_spans((410, 425), (155, 171))
            )
        ]),
    ];
    assert_eq!(got, want);
    let hub = select_rows(&out, HUB_SELECT, &["state", "state_reason", "far_paths"]);
    assert_eq!(hub.len(), 2);
    for r in &hub {
        assert_eq!(r, &json!([null, "not_collected", null]));
    }
    for r in &out.rows {
        let state = cell(&out, r, "state");
        let reason = cell(&out, r, "state_reason");
        assert!(state.is_null() != reason.is_null(), "{r:?}");
    }
}

fn a_path_count_of_the_hub_that_differs_from_the_links_that_are_up_makes_each_state_not_known() {
    let mut m = base();
    m.get_mut("sdwan_peers").unwrap()["e-br"][0]["pathStatusCount"]["stable"] = json!(1);
    let want = json!([null, "paths_differ", 1]);
    assert_eq!(states(&m), [want.clone(), want]);
}

fn wan_sections(live: u32) -> Sections {
    wan_counts(live, 0)
}

fn wan_counts(live: u32, dead: u32) -> Sections {
    let mut m = base();
    let peers = &mut m.get_mut("sdwan_peers").unwrap()["e-br"];
    peers[0]["pathStatusCount"]["stable"] = json!(live);
    peers[0]["pathStatusCount"]["dead"] = json!(dead);
    peers[1]["pathStatusCount"] = json!({"stable":1,"total":1});
    let modules = &mut m.get_mut("edges").unwrap()[0]["configuration"]["enterprise"]["modules"];
    modules[0]["edgeSpecificData"]["routedInterfaces"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "name":"GE2","wanOverlay":"AUTO_DISCOVERED","segmentId":-1,"natDirect":true,
            "addressing":{"type":"STATIC","cidrIp":"198.51.100.2","cidrPrefix":30,
                           "gateway":"198.51.100.1"}
        }));
    modules[1]["edgeSpecificData"]["segments"][0]["rules"] = json!([
        {"name":"direct","ruleLogicalId":"internet","match":{"dip":"198.51.100.200"},
         "action":{"edge2CloudRouteAction":{"routePolicy":"direct","linkPolicy":"auto"}}},
        {"name":"gateway","ruleLogicalId":"cloud","match":{"dip":"198.51.100.201"},
         "action":{"edge2CloudRouteAction":{"routePolicy":"gateway","linkPolicy":"auto"}}}
    ]);
    sync_state(&mut m);
    sections(&m)
}

#[test]
fn wan_loss_preserves_peer_evidence() {
    let path = |t: &Loaded, dst: &str| {
        let h = Header::request(
            "10.10.10.20".parse().unwrap(),
            dst.parse().unwrap(),
            PROTO_TCP,
        )
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(0x02);
        Executor::new(t)
            .run(&Query::path(t, &h).with_ingress(BR, "users"))
            .unwrap()
    };
    let hub = "10.20.20.1";
    let direct = "198.51.100.200";
    let gateway = "198.51.100.201";
    let gateway_select = format!("{BR}/sdwan/select/1/gateways");
    let fields = json!({
        "topology":"velocloud", "source.ip":"10.10.10.20",
        "destination.ip":"10.20.20.1,198.51.100.200/31", "network.transport":"tcp",
        "source.port":40000, "destination.port":443, "reply":true
    });
    let mut set = rsim_cli::args::set_query(fields.as_object().unwrap(), &[]).unwrap();
    set.ingress = Some(rsim_contract::query::IngressRef {
        device: BR.into(),
        interface: "users".into(),
    });
    let packets =
        |t: &Loaded| serde_json::to_value(rsim_cli::commands::set(&set, t).unwrap()).unwrap();
    let cols = ["interface", "state", "state_reason", "far_paths"];
    let sessions = BTreeMap::new();
    let hashes = BTreeMap::new();
    // Include the incomplete and contradictory inventories as well as each complete split.
    for (live, dead) in [(1, 0), (1, 1), (2, 1), (0, 2), (2, 0)] {
        let unresolved = live == 1 || live + dead != 2;
        let s = wan_counts(live, dead);
        let inputs = vec![Input::Velocloud {
            name: STORE.into(),
            sections: s.clone(),
        }];
        let snapshot = from_estate(assemble(inputs.clone()), &s);
        let base = estate::assemble_base(inputs.clone(), &sessions, &snapshot).unwrap();
        let before = table(&snapshot, "sdwan-paths");
        let original = path(&snapshot, hub);
        for (device, failed) in [(BR, "GE1"), (BR, "GE2"), (HUB, "GE2"), (BR, "")] {
            let layers = if failed.is_empty() {
                Vec::new()
            } else {
                vec![Layer::link_down(&format!("{device}:{failed}")).unwrap()]
            };
            let full =
                estate::assemble_scenario(inputs.clone(), &sessions, &hashes, &layers).unwrap();
            let held = estate::assemble_scenario_on(
                &base,
                &snapshot,
                inputs.clone(),
                &sessions,
                &hashes,
                &layers,
            )
            .unwrap();
            let fresh = from_estate(full, &s);
            let on = from_estate(held, &s);
            for dst in [hub, direct, gateway] {
                delta::same_path(&path(&fresh, dst), &path(&on, dst));
            }
            assert_eq!(packets(&fresh), packets(&on));
            let report = |t| {
                let out = rsim_cli::impact::report("velocloud", t, &snapshot, &[], None).unwrap();
                serde_json::to_value(out).unwrap()
            };
            assert_eq!(report(&fresh), report(&on));
            let out = table(&on, "sdwan-paths");
            assert_eq!(out.rows, table(&fresh, "sdwan-paths").rows);
            let rows = select_rows(&out, SELECT, &cols);
            let reverse = select_rows(&out, HUB_SELECT, &cols);
            assert_eq!(rows.len(), 2);
            assert_eq!(reverse.len(), 2);
            for iface in ["GE1", "GE2"] {
                let want = if iface == failed || live == 0 {
                    json!([iface, "down", null, live])
                } else if unresolved {
                    json!([iface, null, "paths_differ", live])
                } else {
                    json!([iface, "up", null, live])
                };
                assert!(rows.contains(&want), "{want} missing from {rows:?}");
                let back = if iface == failed {
                    json!([iface, "down", null, null])
                } else {
                    json!([iface, null, "not_collected", null])
                };
                assert!(reverse.contains(&back), "{back} missing from {reverse:?}");
            }
            let answer = path(&on, hub);
            if live == 0 {
                assert!(
                    matches!(answer.verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::NoNeighbour)
                );
            } else if unresolved {
                assert!(matches!(answer.verdict(), Some(Verdict::Unknown(r))
                    if r.code == ReasonCode::NotCollected && r.detail.contains("tunnel state")));
            } else {
                assert!(matches!(answer.verdict(), Some(Verdict::Deliver(_))));
                assert_eq!(answer.branch_count(), if failed.is_empty() { 2 } else { 1 });
            }
            let public_down = device == BR && failed == "GE2";
            let state = if public_down { "down" } else { "up" };
            assert_eq!(
                select_rows(&out, &gateway_select, &cols),
                [json!(["GE2", state, null, 1])]
            );
            let internet = path(&on, direct);
            let cloud = path(&on, gateway);
            if public_down {
                assert!(matches!(cloud.verdict(), Some(Verdict::Drop(r))
                    if r.code == ReasonCode::NoNeighbour && r.detail.contains("no tunnel to gateways is up")));
                assert!(matches!(internet.verdict(), Some(Verdict::Unknown(r))
                    if r.detail.contains("no WAN link for direct traffic is up")));
            } else {
                assert!(matches!(cloud.verdict(), Some(Verdict::Exit(e))
                    if e.interface.as_str() == "gateway/g-1"));
                assert!(matches!(internet.verdict(), Some(Verdict::Exit(e))
                    if e.interface.as_str() == "GE2"));
            }
            if failed.is_empty() {
                delta::same_path(&original, &answer);
                assert_eq!(out.rows, before.rows);
            }
        }
        delta::same_path(&original, &path(&snapshot, hub));
        assert_eq!(table(&snapshot, "sdwan-paths").rows, before.rows);
    }
}

#[test]
fn a_wan_outage_leaves_collected_link_and_peer_states_intact() {
    let parsed = velocloud::Parsed::new(&wan_sections(2));
    let mut ent = velocloud::read(STORE, "ent-1", &parsed, &[]);
    let before = ent.edge("e-br").unwrap().clone();
    let down = BTreeMap::from([(BR.to_string(), ["GE2".to_string()].into())]);
    velocloud::apply_down(&mut ent, &down, &Default::default(), &[]);
    let after = ent.edge("e-br").unwrap();
    assert_eq!(after.peers, before.peers);
    for (a, b) in after.links.iter().zip(&before.links) {
        assert_eq!(a.state, b.state);
        assert_eq!(a.scenario_down, a.interface.as_deref() == Some("GE2"));
    }
}

fn a_link_state_that_is_not_known_makes_each_state_not_known() {
    let mut m = base();
    m.get_mut("edges").unwrap()[0]["links"][1]["state"] = json!("WAITING");
    sync_state(&mut m);
    let want = json!([null, "link_state_not_known", 2]);
    assert_eq!(states(&m), [want.clone(), want]);
}

#[test]
fn an_omitted_hub_peer_has_no_count_but_a_recorded_outage_has_zero_paths() {
    crate::cases::check!(
        an_omitted_hub_peer_has_no_count_but_a_recorded_outage_has_zero_paths_case,
        a_path_count_of_the_hub_that_differs_from_the_links_that_are_up_makes_each_state_not_known,
        a_link_state_that_is_not_known_makes_each_state_not_known,
        peers_that_are_not_collected_make_each_state_not_known,
    );
}

fn an_omitted_hub_peer_has_no_count_but_a_recorded_outage_has_zero_paths_case() {
    let mut m = base();
    let active = m.get_mut("sdwan_peers").unwrap()["e-br"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    let want = json!([null, "paths_not_collected", null]);
    assert_eq!(states(&m), [want.clone(), want]);
    let mut outage = active.clone();
    outage["pathStatusCount"] =
        json!({"stable":0,"unstable":0,"standby":0,"dead":2,"unknown":0,"total":2});
    m.get_mut("sdwan_peers").unwrap()["e-br"]
        .as_array_mut()
        .unwrap()
        .insert(0, outage);
    let want = json!(["down", null, 0]);
    assert_eq!(states(&m), [want.clone(), want]);
    m.get_mut("sdwan_peers").unwrap()["e-br"][0] = active;
    let want = json!(["up", null, 2]);
    assert_eq!(states(&m), [want.clone(), want]);
}

fn peers_that_are_not_collected_make_each_state_not_known() {
    let mut m = base();
    m.remove("sdwan_peers");
    let want = json!([null, "not_collected", null]);
    assert_eq!(states(&m), [want.clone(), want]);
}

#[test]
fn each_edge_has_its_facts_under_its_twin_device_with_the_enterprise_as_its_store_device() {
    let mut m = base();
    m.get_mut("edges").unwrap()[1]["serialNumber"] = json!("0000");
    let t = loaded(&m);
    let devices: Vec<String> = t.devices().iter().map(ToString::to_string).collect();
    for d in t.facts.keys() {
        assert!(devices.contains(d), "{d} is not a device of the twin");
    }
    let out = table(&t, "devices");
    let row = |d: &str| {
        out.rows
            .iter()
            .find(|r| cell(&out, r, "device") == d)
            .unwrap_or_else(|| panic!("no row of {d}"))
    };
    let br = row(BR);
    assert_eq!(cell(&out, br, "vendor"), "velocloud");
    assert_eq!(cell(&out, br, "platform"), "edge610");
    assert_eq!(cell(&out, br, "os_version"), "6.4.0");
    assert_eq!(cell(&out, br, "serial"), "S-e-br");
    assert_eq!(cell(&out, br, "store_device"), STORE);
    assert_eq!(cell(&out, br, "management_address_reason"), "not_collected");
    let spans = cell(&out, br, "provenance").as_array().unwrap();
    assert_eq!(spans.len(), 3);
    assert!(spans.iter().all(|s| {
        s.as_str()
            .unwrap()
            .starts_with(&format!("{STORE}/edges@b1:"))
    }));
    let hub = row(HUB);
    assert_eq!(cell(&out, hub, "platform"), "edge3400");
    assert!(cell(&out, hub, "serial").is_null());
    assert_eq!(cell(&out, hub, "serial_reason"), "not_read");
    assert_eq!(cell(&out, hub, "store_device"), STORE);
    assert!(out.rows.iter().all(|r| cell(&out, r, "device") != STORE));
}

#[test]
fn a_transport_network_is_a_network_node_with_a_link_to_each_wan_interface() {
    let t = loaded(&base());
    let out = rsim_cli::topology::topology("velocloud", &t, &TopologyViewArgs::default()).unwrap();
    let kind = |id: &str| {
        out.nodes
            .iter()
            .find(|n| n.id == id)
            .map(|n| n.kind.as_str())
            .unwrap_or_else(|| panic!("no node {id}"))
    };
    assert_eq!(kind(PUBLIC), "network");
    assert_eq!(kind(PRIVATE), "network");
    assert_eq!(kind(BR), "device");
    assert_eq!(kind(HUB), "device");
    let physical: Vec<(&str, &str)> = out
        .edges
        .iter()
        .filter(|e| e.layer == "physical")
        .map(|e| (e.from.as_str(), e.to.as_str()))
        .collect();
    for pair in [(BR, PUBLIC), (BR, PRIVATE), (HUB, PUBLIC), (HUB, PRIVATE)] {
        assert!(
            physical.contains(&pair) || physical.contains(&(pair.1, pair.0)),
            "{pair:?} is not in {physical:?}"
        );
    }
    let tunnel = out
        .edges
        .iter()
        .find(|e| e.id == format!("overlay:{BR}>{HUB}"))
        .expect("the overlay edge of the branch to the hub");
    let facts: Vec<(&str, &str, &str, &Value)> = tunnel.facts["tunnels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["interface"].as_str().unwrap(),
                x["peer"].as_str().unwrap(),
                x["state"].as_str().unwrap(),
                &x["segments"],
            )
        })
        .collect();
    let segments = json!([0, 1]);
    assert!(
        facts.contains(&("GE2", "203.0.113.2", "up", &segments)),
        "{facts:?}"
    );
    assert!(
        facts.contains(&("GE1", "172.16.9.2", "up", &segments)),
        "{facts:?}"
    );
}

#[test]
fn a_wan_interface_with_a_link_of_the_join_has_a_physical_edge_to_the_estate_device() {
    let mut m = base();
    m.get_mut("edges").unwrap()[0]["configuration"]["enterprise"]["modules"][0]["edgeSpecificData"]
        ["routedInterfaces"][0]["addressing"] = json!({
        "type": "STATIC", "cidrIp": "203.0.113.130", "cidrPrefix": 25, "gateway": "203.0.113.129"
    });
    m.get_mut("edges").unwrap()[0]["links"][0]["ipAddress"] = json!("203.0.113.130");
    m.get_mut("edge_modules").unwrap()["e-br"]["WAN"]["data"]["links"][0]["nextHopIpAddress"] =
        json!("203.0.113.129");
    sync_state(&mut m);
    let t = loaded_with(&m, vec![router()]);
    let out = rsim_cli::topology::topology("velocloud", &t, &TopologyViewArgs::default()).unwrap();
    let physical: Vec<(&str, &str)> = out
        .edges
        .iter()
        .filter(|e| e.layer == "physical")
        .map(|e| (e.from.as_str(), e.to.as_str()))
        .collect();
    let has =
        |a: &'static str, b: &'static str| physical.contains(&(a, b)) || physical.contains(&(b, a));
    assert!(has(BR, "r1"), "{physical:?}");
    assert!(!has(BR, PRIVATE), "{physical:?}");
    assert!(has(BR, PUBLIC), "{physical:?}");
    assert!(has(HUB, PRIVATE), "{physical:?}");
}

#[test]
fn the_drawing_of_a_path_to_the_hub_has_the_tunnel_through_each_transport_network() {
    let t = loaded(&base());
    let h = Header::request(
        "10.10.10.20".parse().unwrap(),
        "10.20.20.10".parse().unwrap(),
        PROTO_TCP,
    )
    .with_src_port(40000)
    .with_dst_port(443);
    let a = Executor::new(&t.twin)
        .run(&Query::path(&t.twin, &h).with_ingress(BR, "users"))
        .expect("the query runs");
    let out = rsim_cli::topology::drawing("velocloud", &t, &a);
    let over = format!("overlay:{BR}>{HUB}");
    let tunnel = out
        .edges
        .iter()
        .find(|e| e.id == over)
        .expect("the overlay edge");
    assert_eq!(tunnel.branches, [0, 1]);
    let underlay: Vec<(&str, &str, Option<&str>)> = out
        .edges
        .iter()
        .filter(|e| e.layer == "underlay")
        .map(|e| (e.from.as_str(), e.to.as_str(), e.overlay.as_deref()))
        .collect();
    for hop in [(BR, PUBLIC), (PUBLIC, HUB), (BR, PRIVATE), (PRIVATE, HUB)] {
        let want = (hop.0, hop.1, Some(over.as_str()));
        assert!(underlay.contains(&want), "{want:?} is not in {underlay:?}");
    }
    let kinds: BTreeMap<&str, &str> = out
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n.kind.as_str()))
        .collect();
    assert_eq!(kinds.get(PUBLIC), Some(&"network"));
}

#[test]
fn the_links_table_has_the_wan_module_mtu_of_a_wan_interface() {
    let t = loaded(&base());
    let out = table(&t, "links");
    let row = out
        .rows
        .iter()
        .find(|r| cell(&out, r, "device") == BR && cell(&out, r, "interface") == "GE1")
        .expect("a link of GE1 of e-br");
    assert_eq!(cell(&out, row, "mtu"), &json!(1500));
    let (_, span) = &rsim_cli::tables::collected_mtu(&t).unwrap()[&(BR.to_string(), "GE1".into())];
    assert!(
        span.starts_with(&format!("{STORE}/edge_modules@b1:")),
        "{span}"
    );
}
