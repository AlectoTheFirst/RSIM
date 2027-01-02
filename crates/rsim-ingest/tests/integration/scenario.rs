//! The scenarios on the synthetic OSPF triangle of the NX-OS switches r1,
//! r2 and r3.

use rsim_test_support::triangle;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use rsim_core::{AlternativeKind, Header, PROTO_TCP, Prefix, SourceSpan, VerdictKind};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_ingest::collected::{Collected, LinkRow, NeighbourRow, RouteRow, row_span};
use rsim_ingest::estate::{Estate, Input, assemble};
use rsim_ingest::ospf::DeviceOspf;
use rsim_ingest::scenario::{OSPF_DATABASE_DIFFERS, SEED_GATEWAY_NOT_CONNECTED};
use rsim_routing::ospf::{Body, Database, LinkKind, Lsa, LsaType, Neighbor, RouterLink, Version};

use delta::assemble_scenario;
use rsim_ingest::scenario::{BGP_NOT_COMPUTED, GUARD_MISMATCH, Layer, SourcePatch, StanzaOp, Step};
use rsim_test_support::delta;
use rsim_test_support::spans;

mod member_routes;
mod ospf_agreement;
mod source;
mod sweep;
mod tagged_redistribution;

fn inputs(mismatch: bool) -> Vec<Input> {
    inputs_of(triangle::devices(mismatch))
}

fn inputs_of(devices: Vec<triangle::Device>) -> Vec<Input> {
    devices
        .into_iter()
        .map(|d| {
            let name = d.name.clone();
            let routes = d
                .routes
                .iter()
                .enumerate()
                .map(|(i, (prefix, protocol, hop, iface))| RouteRow {
                    vrf: "default".into(),
                    prefix: prefix.into(),
                    protocol: protocol.as_str().into(),
                    selected: true,
                    next_hop: hop.as_ref().map(Into::into),
                    interface: iface.as_deref().map(Into::into),
                    kind: None,
                    active: None,
                    span: row_span(&name, "routes", "b1", i as u64),
                    distance: None,
                    metric: None,
                })
                .collect();
            let links = d
                .links
                .iter()
                .enumerate()
                .map(|(i, (iface, mac))| LinkRow {
                    interface: iface.as_str().into(),
                    mac: Some(mac.into()),
                    admin_up: None,
                    oper_state: None,
                    parent: None,
                    vlan: None,
                    span: row_span(&name, "links", "b2", i as u64),
                })
                .collect();
            let neighbours = d
                .arp
                .iter()
                .enumerate()
                .map(|(i, (iface, ip, mac))| NeighbourRow {
                    interface: iface.as_str().into(),
                    ip: ip.into(),
                    mac: Some(mac.into()),
                    state: Some("REACHABLE".into()),
                    span: row_span(&name, "neighbours", "b3", i as u64),
                })
                .collect();
            Input::Nxos {
                name: name.clone(),
                config: d.config.into_bytes(),
                file: format!("{name}/config"),
                collected: Collected {
                    routes,
                    links,
                    neighbours,
                    ..Collected::default()
                },
                sections: BTreeMap::from([(
                    "lldp".to_string(),
                    (d.lldp.into_bytes(), format!("{name}/lldp")),
                )]),
            }
        })
        .collect()
}

fn layers(down: &[&str]) -> Vec<Layer> {
    down.iter().map(|d| Layer::link_down(d).unwrap()).collect()
}

fn scenario(mismatch: bool, down: &[&str]) -> Estate {
    assemble_scenario(
        inputs(mismatch),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &layers(down),
    )
    .expect("the scenario builds")
}

fn twin(e: Estate) -> Twin {
    let t = e.builder.build().expect("the twin builds");
    spans::assert_spans(&t);
    t
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The answer for TCP port 22 from `src` that enters `device` on its LAN
/// port, with no reply.
fn run_from(t: &Twin, device: &str, src: &str, dst: &str) -> Answer {
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(22);
    let q = Query::path(t, &h)
        .with_ingress(device, "Ethernet1/3")
        .without_reply();
    Executor::new(t).run(&q).expect("the query runs")
}

/// The answer from the host of the LAN of r1.
fn run(t: &Twin, dst: &str) -> Answer {
    run_from(t, "r1", "203.0.113.10", dst)
}

/// The devices of the steps of the one branch, each once in order, and
/// the verdict.
fn path(a: &Answer) -> (Vec<String>, VerdictKind) {
    let branches: Vec<_> = a.branches().collect();
    assert_eq!(branches.len(), 1, "{:#?}", text(a));
    let mut devices: Vec<String> = Vec::new();
    for s in &branches[0].steps {
        let d = s.function.to_string();
        let d = d.split('/').next().unwrap_or_default().to_string();
        if devices.last() != Some(&d) {
            devices.push(d);
        }
    }
    (devices, branches[0].verdict.kind())
}

/// The reason of the last step of a path that leaves on the LAN port of a
/// switch, which has no link.
const LAN_EGRESS: &str = "no link on interface Ethernet1/3";

/// The reason of the last step of the one branch.
fn last_reason(a: &Answer) -> String {
    let branches: Vec<_> = a.branches().collect();
    branches[0].steps.last().unwrap().reason.detail.clone()
}

/// Each branch with its verdict, and each step with its function, its
/// reason and its provenance.
fn text(a: &Answer) -> Vec<String> {
    let mut out = Vec::new();
    for b in a.branches() {
        out.push(format!("{:?}", b.verdict.kind()));
        for s in &b.steps {
            let spans: Vec<String> = s
                .provenance
                .iter()
                .map(|p| format!("{}:{}-{}", p.file, p.first_line, p.last_line))
                .collect();
            out.push(format!(
                "{} {} [{}]",
                s.function,
                s.reason.detail,
                spans.join(", ")
            ));
        }
    }
    out
}

fn names_layer(a: &Answer, layer: &str) -> bool {
    a.branches()
        .flat_map(|b| b.steps)
        .flat_map(|s| &s.provenance)
        .any(|p| &*p.file == layer)
}

#[test]
fn the_base_guard_matches_each_collected_route_but_the_bgp_route() {
    let e = assemble(inputs(false));
    use rsim_guard::Category;
    assert_eq!(
        e.guard.keys().map(String::as_str).collect::<Vec<_>>(),
        ["r1", "r2", "r3"]
    );
    for (device, locals, opposite) in [
        (
            "r1",
            ["198.51.100.1/32", "198.51.100.5/32", "203.0.113.1/32"],
            "198.51.100.8/30",
        ),
        (
            "r2",
            ["198.51.100.2/32", "198.51.100.9/32", "203.0.113.65/32"],
            "198.51.100.4/30",
        ),
        (
            "r3",
            ["198.51.100.6/32", "198.51.100.10/32", "203.0.113.129/32"],
            "198.51.100.0/30",
        ),
    ] {
        let mut expected = [
            "198.51.100.0/30",
            "198.51.100.4/30",
            "198.51.100.8/30",
            "203.0.113.0/26",
            "203.0.113.64/26",
            "203.0.113.128/26",
        ]
        .into_iter()
        .chain(locals)
        .map(|p| (p, Category::Match))
        .collect::<BTreeMap<_, _>>();
        if device == "r1" {
            expected.insert("192.0.2.128/25", Category::NotComputed);
        }
        for row in &e.guard[device] {
            let prefix = row.prefix.to_string();
            assert_eq!(row.vrf, "default");
            assert_eq!(
                expected.remove(prefix.as_str()),
                Some(row.category),
                "{device}: {row:?}"
            );
            let collected = row.collected.as_ref().unwrap();
            assert!(collected.unknown.is_none());
            if row.category == Category::Match {
                assert_eq!(row.computed.as_ref(), Some(collected), "{device}: {row:?}");
                assert!(row.fields.is_empty());
                if prefix == opposite {
                    assert_eq!(row.protocol, "ospf-1");
                    assert_eq!(collected.next_hops.len(), 2);
                    assert_ne!(collected.next_hops[0], collected.next_hops[1]);
                }
            } else {
                assert_eq!(row.protocol, "bgp-64500");
                assert_eq!(collected.next_hops, ["198.51.100.2@Ethernet1/1"]);
                let uncomputed = row.computed.as_ref().unwrap();
                assert_eq!(uncomputed.kind, "bgp");
                assert!(uncomputed.next_hops.is_empty());
                assert_eq!(
                    uncomputed.unknown.as_deref(),
                    Some("no bgp process of the vrf")
                );
                assert_eq!(row.reason, "no bgp process of the vrf");
            }
        }
        assert!(expected.is_empty(), "{device}: {expected:?}");
    }
    assert_eq!(
        e.links.get(&("r1".to_string(), "Ethernet1/1".to_string())),
        Some(&vec![("r2".to_string(), "Ethernet1/1".to_string())])
    );
}

#[test]
fn cutting_the_only_trunk_removes_the_svi_route_and_adjacency() {
    let mut devices = triangle::devices(false);
    for (index, d) in devices.iter_mut().take(2).enumerate() {
        d.config = d.config.replacen("interface Ethernet1/1\n  no switchport\n",
            "feature interface-vlan\nvlan 100\ninterface Ethernet1/1\n  switchport\n  switchport mode trunk\n  switchport trunk allowed vlan 100\n  no shutdown\ninterface Vlan100\n", 1);
        d.links
            .push(("Vlan100".into(), triangle::mac(index + 1, 4)));
        for row in &mut d.routes {
            if row.3.as_deref() == Some("Ethernet1/1") {
                row.3 = Some("Vlan100".into());
            }
        }
        for row in &mut d.arp {
            if row.0 == "Ethernet1/1" {
                row.0 = "Vlan100".into();
            }
        }
    }
    let inputs = inputs_of(devices);
    let svi = |e: &Estate| {
        e.control
            .adjacencies
            .iter()
            .any(|a| a.interface == "Vlan100")
    };
    assert!(svi(&assemble(inputs.clone())));
    let after = assemble_scenario(
        inputs,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &layers(&["r1:Ethernet1/1"]),
    )
    .unwrap();
    assert!(!svi(&after));
    let answer = run(&twin(after), "203.0.113.74");
    assert_eq!(path(&answer).0, ["r1", "r3", "r2"], "{:#?}", text(&answer));
    assert_eq!(last_reason(&answer), LAN_EGRESS);
}

#[test]
fn a_link_down_moves_the_path_to_the_other_link_and_the_trace_names_the_layer() {
    let base = twin(assemble(inputs(false)));
    let a = run(&base, "203.0.113.74");
    let (devices, verdict) = path(&a);
    assert_eq!(devices, ["r1", "r2"]);
    assert_eq!(last_reason(&a), LAN_EGRESS, "{:#?}", text(&a));

    let t = twin(scenario(false, &["r1:Ethernet1/1"]));
    let a = run(&t, "203.0.113.74");
    let (devices, after) = path(&a);
    assert_eq!(devices, ["r1", "r3", "r2"], "{:#?}", text(&a));
    assert_eq!(after, verdict);
    assert_eq!(last_reason(&a), LAN_EGRESS, "{:#?}", text(&a));
    assert!(
        names_layer(&a, "layer 1: link-down r1:Ethernet1/1"),
        "{:#?}",
        text(&a)
    );
    // The far end r2 goes down too, so its path back to r1 goes through r3.
    let back = run_from(&t, "r2", "203.0.113.74", "203.0.113.10");
    assert_eq!(path(&back).0, ["r2", "r3", "r1"], "{:#?}", text(&back));
    // A path that the layer does not change keeps the collected route.
    let other = run(&t, "203.0.113.138");
    assert_eq!(path(&other).0, ["r1", "r3"]);
    assert!(!names_layer(&other, "layer 1: link-down r1:Ethernet1/1"));
}

#[test]
fn the_collected_ospf_path_survives_loss_of_the_unused_direct_cable() {
    let base = twin(assemble(inputs(true)));
    let a = run(&base, "203.0.113.74");
    assert_eq!(path(&a).0, ["r1", "r3", "r2"]);
    assert_eq!(last_reason(&a), LAN_EGRESS, "{:#?}", text(&a));
    let t = twin(scenario(true, &["r1:Ethernet1/1"]));
    let a = run(&t, "203.0.113.74");
    assert_eq!(path(&a).0, ["r1", "r3", "r2"], "{:#?}", text(&a));
    assert_eq!(last_reason(&a), LAN_EGRESS, "{:#?}", text(&a));
    assert!(a.branches().flat_map(|b| b.steps).any(|s| {
        s.function.as_str() == "r1/route"
            && s.rib_guard == rsim_core::RibGuardFlag::DiffersFromCollected
            && s.reason.detail.contains("198.51.100.6 on Ethernet1/2")
    }));
    assert!(names_layer(&a, "layer 1: link-down r1:Ethernet1/1"));
}

#[test]
fn a_disputed_metric_does_not_hide_an_unchanged_ospf_exit_after_an_unrelated_cut() {
    let target: IpAddr = ip("203.0.113.138");
    let with_metric = || {
        let mut inputs = inputs(false);
        for i in &mut inputs {
            if let Input::Nxos {
                name, collected, ..
            } = i
                && name == "r1"
            {
                for r in &mut collected.routes {
                    let p: rsim_core::Prefix = r.prefix.value().unwrap();
                    if r.protocol.as_str() == "ospf-1" && p.contains(target) {
                        r.distance = Some(110);
                        r.metric = Some(30);
                    }
                }
            }
        }
        inputs
    };
    let base = assemble(with_metric());
    let row = base.guard["r1"]
        .iter()
        .find(|r| r.prefix.contains(target))
        .unwrap();
    assert_eq!(row.category, rsim_guard::Category::Differ, "{row:?}");
    assert_eq!(row.fields, ["metric"]);
    let t = twin(
        assemble_scenario(
            with_metric(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &layers(&["r1:Ethernet1/1"]),
        )
        .expect("the scenario builds"),
    );
    let a = run(&t, "203.0.113.138");
    assert_eq!(path(&a).0, ["r1", "r3"], "{:#?}", text(&a));
    assert_eq!(last_reason(&a), LAN_EGRESS, "{:#?}", text(&a));
    assert!(a.branches().flat_map(|b| b.steps).any(|s| {
        s.function.as_str() == "r1/route"
            && s.rib_guard == rsim_core::RibGuardFlag::DiffersFromCollected
            && s.reason.detail.contains("198.51.100.6 on Ethernet1/2")
    }));
    assert!(names_layer(&a, "layer 1: link-down r1:Ethernet1/1"));
}

#[test]
fn a_bgp_route_of_a_device_with_no_bgp_process_is_unknown_in_a_scenario_and_definite_in_the_base() {
    let base = twin(assemble(inputs(false)));
    let a = run(&base, "192.0.2.130");
    let (devices, verdict) = path(&a);
    assert_eq!(devices[..2], ["r1", "r2"], "{:#?}", text(&a));
    assert_ne!(verdict, VerdictKind::Unknown);
    let t = twin(scenario(false, &["r2:Ethernet1/2"]));
    let a = run(&t, "192.0.2.130");
    assert_eq!(path(&a), (vec!["r1".to_string()], VerdictKind::Unknown));
    let reason = last_reason(&a);
    assert!(reason.contains(BGP_NOT_COMPUTED), "{:#?}", text(&a));
    assert!(reason.contains("no bgp process of the vrf"), "{reason}");
}

#[test]
fn a_scenario_with_no_layer_is_the_snapshot_twin_and_a_scenario_is_the_same_in_2_builds() {
    let base = twin(assemble(inputs(false)));
    let none = twin(scenario(false, &[]));
    let cut = || twin(scenario(false, &["r1:Ethernet1/1"]));
    let (one, two) = (cut(), cut());
    for destination in [
        "203.0.113.74",
        "203.0.113.138",
        "192.0.2.130",
        "203.0.113.65",
    ] {
        let trace = |t: &Twin| {
            let h = Header::request(ip("203.0.113.10"), ip(destination), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(22);
            Executor::new(t)
                .run(&Query::path(t, &h).with_ingress("r1", "Ethernet1/3"))
                .unwrap()
        };
        let snapshot = trace(&base);
        delta::same_path(&snapshot, &trace(&none));
        let edited = trace(&one);
        delta::same_path(&edited, &trace(&two));
        if matches!(destination, "203.0.113.74" | "203.0.113.65") {
            assert_eq!(path(&snapshot).0, ["r1", "r2"]);
            assert_eq!(path(&edited).0, ["r1", "r3", "r2"]);
            if destination.ends_with(".65") {
                for (a, route) in [
                    (&snapshot, vec!["r2", "r1"]),
                    (&edited, vec!["r2", "r3", "r1"]),
                ] {
                    assert_eq!(path(a).1, VerdictKind::Deliver);
                    delta::assert_reply_coverage(a);
                    let back = a
                        .reply_of(0)
                        .expect("r2 returns the SYN response to the LAN of r1");
                    assert_eq!(path(back).0, route);
                    assert_eq!(last_reason(back), LAN_EGRESS);
                }
            } else {
                assert_eq!(last_reason(&edited), LAN_EGRESS);
            }
        }
    }
}

#[test]
fn a_layer_on_an_interface_or_a_device_that_does_not_exist_is_refused() {
    let err = |down: &str| {
        assemble_scenario(
            inputs(false),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &layers(&[down]),
        )
        .err()
        .expect("the layer is refused")
    };
    assert_eq!(
        err("r1:Ethernet1/9"),
        "no interface Ethernet1/9 in the config of r1"
    );
    assert_eq!(
        err("r9:Ethernet1/1"),
        "link-down r9:Ethernet1/1: no device r9 in the twin"
    );
}

#[test]
fn the_guard_rows_of_a_scenario_are_the_rows_of_the_base() {
    let base = assemble(inputs(false));
    let e = scenario(false, &["r1:Ethernet1/1"]);
    assert_eq!(e.guard, base.guard);
}

/// The scenario of the layers of `texts`.
fn scenario_of(texts: &[&str]) -> Result<Estate, String> {
    let layers: Vec<Layer> = texts.iter().map(|t| Layer::parse(t).unwrap()).collect();
    assemble_scenario(inputs(false), &BTreeMap::new(), &BTreeMap::new(), &layers)
}

#[test]
fn an_ospf_session_down_layer_moves_the_path_and_keeps_the_interface_up() {
    for endpoint in ["r1", "r2"] {
        let layer = format!("session-down ospf {endpoint}:Ethernet1/1");
        let t = twin(scenario_of(&[&layer]).expect("the scenario builds"));
        for (src, from, dst, to, neighbor) in [
            ("r1", "203.0.113.10", "r2", "203.0.113.74", "198.51.100.2"),
            ("r2", "203.0.113.74", "r1", "203.0.113.10", "198.51.100.1"),
        ] {
            let a = run_from(&t, src, from, to);
            assert_eq!(path(&a).0, [src, "r3", dst], "{layer} {:?}", text(&a));
            assert_eq!(path(&a).1, VerdictKind::Unknown);
            assert_eq!(last_reason(&a), LAN_EGRESS);
            assert!(names_layer(&a, &format!("layer 1: {layer}")));
            let connected = run_from(&t, src, from, neighbor);
            assert_eq!(path(&connected).0, [src, dst]);
            assert_eq!(
                connected.verdict(),
                Some(&rsim_core::Verdict::Deliver(
                    rsim_core::Destination::Device(dst.into())
                ))
            );
        }
    }
}

#[test]
fn an_ospf_session_layer_on_an_interface_with_no_link_or_no_passive_end_is_refused() {
    let err = |text: &str| scenario_of(&[text]).err().expect("the layer is refused");
    assert_eq!(
        err("session-down ospf r1:Ethernet1/3"),
        "session-down ospf r1:Ethernet1/3: the interface has 0 far ends, and the layer needs 1"
    );
    assert_eq!(
        err("session-up ospf r1:Ethernet1/1"),
        "session-up ospf r1:Ethernet1/1: the adjacency is not passive"
    );
    assert_eq!(
        err("session-down ospf r9:Ethernet1/1"),
        "session-down ospf r9:Ethernet1/1: no device r9 in the twin"
    );
}

#[test]
fn a_device_down_layer_removes_the_routes_through_the_device() {
    let t = twin(scenario_of(&["device-down r2"]).expect("the scenario builds"));
    // The LAN of r2 has no route at r1, and the LAN of r3 keeps its path.
    let a = run(&t, "203.0.113.74");
    assert_eq!(path(&a).0, ["r1"], "{:#?}", text(&a));
    assert!(last_reason(&a).contains("no route"), "{:#?}", text(&a));
    let other = run(&t, "203.0.113.138");
    assert_eq!(path(&other).0, ["r1", "r3"], "{:#?}", text(&other));
    assert_eq!(last_reason(&other), LAN_EGRESS);
    assert_eq!(
        scenario_of(&["device-down r9"]).err().as_deref(),
        Some("device-down r9: no device r9 in the twin")
    );
}

#[test]
fn an_operationally_down_link_has_no_ospf_adjacency() {
    let mut devices = inputs(false);
    let link = ("r1".to_string(), "Ethernet1/1".to_string());
    assert!(assemble(devices.clone()).ospf_active.contains(&link));
    for input in devices.iter_mut().take(2) {
        let Input::Nxos { name, sections, .. } = input else {
            unreachable!()
        };
        let row = serde_json::json!({"TABLE_interface":{"ROW_interface":[
            {"interface":"Ethernet1/1","state":"down","admin_state":"up"}
        ]}});
        sections.insert(
            "interfaces".into(),
            (row.to_string().into_bytes(), format!("{name}/interfaces")),
        );
    }
    let base = assemble(devices);
    assert!(!base.ospf_active.contains(&link));
    assert!(
        base.ospf_active
            .contains(&("r1".into(), "Ethernet1/2".into()))
    );
    assert!(base.ospf_contradicted.is_empty());
}

#[test]
fn an_ospf_cost_edit_uses_the_collected_standby_bandwidth() {
    for (bw, explicit, via_r3) in [
        (1_000_000, false, false),
        (10_000_000, false, true),
        (10_000_000, true, false),
    ] {
        let mut devices = triangle::ospf_devices(true);
        let primary = "  ip ospf cost 1\n";
        let standby = if explicit { "  ip ospf cost 40\n" } else { "" };
        let cost = "  ip ospf cost 10\n";
        let (one, rest) = devices[0].config.split_once(cost).unwrap();
        devices[0].config = format!("{one}{primary}{}", rest.replacen(cost, standby, 1));
        // The extra link from r3 to r2 costs 1.
        devices[2].config = devices[2].config.replacen(cost, primary, 2);
        let mut inputs = inputs_of(devices);
        let Input::Nxos {
            collected,
            sections,
            ..
        } = &mut inputs[0]
        else {
            unreachable!()
        };
        let prefix: rsim_core::Prefix = "203.0.113.64/26".parse().unwrap();
        let target = collected
            .routes
            .iter_mut()
            .find(|r| r.prefix.value() == Some(prefix))
            .unwrap();
        target.distance = Some(110);
        target.metric = Some(11);
        let interfaces = serde_json::json!({"TABLE_interface":{"ROW_interface":[
            {"interface":"Ethernet1/2","svi_bw":bw,"state":"up","admin_state":"up"}
        ]}});
        sections.insert(
            "interfaces".into(),
            (interfaces.to_string().into_bytes(), "r1/interfaces".into()),
        );
        let layer = [Layer::parse("ospf-cost r1:Ethernet1/1 10").unwrap()];
        let base = assemble(inputs.clone());
        let row = base.guard["r1"]
            .iter()
            .find(|r| r.prefix == prefix)
            .unwrap();
        assert_eq!(row.category, rsim_guard::Category::Match, "{row:?}");
        assert_eq!(path(&run(&twin(base), "203.0.113.74")).0, ["r1", "r2"]);
        let t = ospf_scenario(inputs.clone(), &layer);
        let a = run(&t, "203.0.113.74");
        if via_r3 {
            assert_eq!(path(&a).0, ["r1", "r3", "r2"], "{:#?}", text(&a));
            for (index, input) in inputs.iter_mut().enumerate() {
                let Input::Nxos { collected, .. } = input else {
                    unreachable!()
                };
                collected.ospf = Some(collected_ospf(index + 1, Lsdb::Differ));
            }
            let guarded = run(&ospf_scenario(inputs, &layer), "203.0.113.74");
            assert!(
                last_reason(&guarded).contains(OSPF_DATABASE_DIFFERS),
                "{:#?}",
                text(&guarded)
            );
        } else {
            assert_eq!(path(&a).0, ["r1", "r2"], "{:#?}", text(&a));
        }
    }
}

#[test]
fn an_ospf_cost_layer_moves_the_path_from_its_interface_and_names_the_layer() {
    let layer = "ospf-cost r1:Ethernet1/1 100";
    let t = twin(scenario_of(&[layer]).expect("the scenario builds"));
    let a = run(&t, "203.0.113.74");
    assert_eq!(path(&a).0, ["r1", "r3", "r2"], "{:#?}", text(&a));
    assert!(names_layer(&a, &format!("layer 1: {layer}")));
    // The cost of the far end r2 is the cost of its config.
    let back = run_from(&t, "r2", "203.0.113.74", "203.0.113.10");
    assert_eq!(path(&back).0, ["r2", "r1"], "{:#?}", text(&back));
    // A later layer of the interface replaces the cost.
    let t = twin(scenario_of(&[layer, "ospf-cost r1:Ethernet1/1 1"]).unwrap());
    assert_eq!(path(&run(&t, "203.0.113.74")).0, ["r1", "r2"]);

    let err = |text: &str| scenario_of(&[text]).err().expect("the layer is refused");
    assert_eq!(
        err("ospf-cost r1:Ethernet1/9 10"),
        "ospf-cost r1:Ethernet1/9 10: no OSPF interface Ethernet1/9 in the config of r1"
    );
    assert_eq!(
        err("ospf-cost r9:Ethernet1/1 10"),
        "ospf-cost r9:Ethernet1/1 10: no device r9 in the twin"
    );
}

#[test]
fn a_drain_device_layer_moves_the_transit_paths_and_keeps_the_networks_of_the_device() {
    // With the cost 100 on the link from r1 to r2, the path to the LAN of
    // r2 goes through r3.
    let cost = "ospf-cost r1:Ethernet1/1 100";
    let t = twin(scenario_of(&[cost]).unwrap());
    assert_eq!(path(&run(&t, "203.0.113.74")).0, ["r1", "r3", "r2"]);
    // The drain of r3 gives the cost 65535 to each OSPF interface of r3.
    let drain = "drain-device r3";
    let t = twin(scenario_of(&[cost, drain]).expect("the scenario builds"));
    let a = run(&t, "203.0.113.74");
    assert_eq!(path(&a).0, ["r1", "r2"], "{:#?}", text(&a));
    // The LAN of r3 keeps its path.
    let lan = run(&t, "203.0.113.138");
    assert_eq!(path(&lan).0, ["r1", "r3"], "{:#?}", text(&lan));
    assert_eq!(last_reason(&lan), LAN_EGRESS);
    // A device with no other path is still a transit device.
    let t = twin(scenario_of(&["link-down r1:Ethernet1/1", drain]).unwrap());
    let a = run(&t, "203.0.113.74");
    assert_eq!(path(&a).0, ["r1", "r3", "r2"], "{:#?}", text(&a));
    assert!(names_layer(&a, &format!("layer 2: {drain}")));

    assert_eq!(
        scenario_of(&["drain-device r9"]).err().as_deref(),
        Some("drain-device r9: no device r9 in the base of the scenario")
    );
    // A device that a layer of the scenario adds is not in the base.
    let added = build_layers(&[r4(), Layer::parse("drain-device r4").unwrap()]);
    assert_eq!(
        added.err().as_deref(),
        Some("drain-device r4: no device r4 in the base of the scenario")
    );
    // The macro reads the config of the base.
    let patched = build_layers(&[
        Layer::parse("drain-device r3").unwrap(),
        merge("r3", "interface Ethernet1/3\n  description lan\n"),
    ]);
    assert_eq!(
        patched.err().as_deref(),
        Some("drain-device r3: a source layer of the scenario changes the config of r3")
    );
}

#[test]
fn a_fail_selector_layer_is_the_layers_of_its_devices_or_its_links() {
    let same = |a: &str, b: &[&str]| {
        let (a, b) = (
            twin(scenario_of(&[a]).unwrap()),
            twin(scenario_of(b).unwrap()),
        );
        for dst in ["203.0.113.74", "203.0.113.138", "198.51.100.2"] {
            let (x, y) = (run(&a, dst), run(&b, dst));
            assert_eq!(path(&x), path(&y), "{dst}");
            assert_eq!(last_reason(&x), last_reason(&y), "{dst}");
        }
    };
    same("fail-selector devices r2", &["device-down r2"]);
    same("fail-selector links r2,r1", &["link-down r1:Ethernet1/1"]);
    let t = twin(scenario_of(&["fail-selector devices r2,r3"]).unwrap());
    for dst in ["203.0.113.74", "203.0.113.138"] {
        let a = run(&t, dst);
        assert_eq!(path(&a).0, ["r1"], "{:#?}", text(&a));
    }
    let links = "fail-selector links r1,r2";
    let t = twin(scenario_of(&[links]).unwrap());
    let a = run(&t, "203.0.113.74");
    assert_eq!(path(&a).0, ["r1", "r3", "r2"], "{:#?}", text(&a));
    assert!(names_layer(&a, &format!("layer 1: {links}")));

    let err = |text: &str| scenario_of(&[text]).err().expect("the layer is refused");
    assert_eq!(
        err("fail-selector devices r2,r9"),
        "fail-selector devices r2,r9: no device r9 in the base of the scenario"
    );
    assert_eq!(
        err("fail-selector links r1,r9"),
        "fail-selector links r1,r9: no device r9 in the base of the scenario"
    );
    // The macro reads the links of the base.
    let mut layers = second_link();
    layers.push(Layer::parse("fail-selector links r1,r2").unwrap());
    assert_eq!(
        build_layers(&layers).err().as_deref(),
        Some("fail-selector links r1,r2: a link-add layer of the scenario joins r1 and r2")
    );
}

/// The config of `device`.
fn config_of(device: &str) -> String {
    triangle::devices(false)
        .into_iter()
        .find(|d| d.name == device)
        .map(|d| d.config)
        .unwrap()
}

/// The hash of the config of each switch in the tests.
fn hashes() -> rsim_ingest::estate::SectionHashes {
    ["r1", "r2", "r3"]
        .into_iter()
        .map(|d| ((d.to_string(), "config".to_string()), format!("hash-{d}")))
        .collect()
}

fn replace(device: &str, hash: &str, text: &str) -> Layer {
    Layer::Source(SourcePatch::ReplaceSection {
        device: device.into(),
        section: "config".into(),
        base_blob_hash: hash.into(),
        text: text.into(),
    })
}

/// The steps of `function` in the one branch.
fn step(a: &Answer, function: &str) -> String {
    text(a)
        .into_iter()
        .find(|s| s.starts_with(&format!("{function} ")))
        .unwrap_or_else(|| panic!("no step {function} in {:#?}", text(a)))
}

/// The config of r1 with a line at the top and the OSPF cost 100 on
/// `Ethernet1/1`.
fn candidate() -> String {
    format!(
        "banner motd candidate\n{}",
        config_of("r1").replacen("ip ospf cost 10", "ip ospf cost 100", 1)
    )
}

#[test]
fn a_replaced_config_moves_the_path_and_changes_the_spans_of_its_changed_stanzas() {
    let layers = [replace("r1", "hash-r1", &candidate())];
    let build = || {
        twin(
            assemble_scenario(inputs(false), &BTreeMap::new(), &hashes(), &layers)
                .expect("the scenario builds"),
        )
    };
    let base = twin(assemble(inputs(false)));
    let t = build();
    // The cost 100 moves the path to the LAN of r2 through r3.
    let a = run(&t, "203.0.113.74");
    assert_eq!(path(&a).0, ["r1", "r3", "r2"], "{:#?}", text(&a));
    let layer = "layer 1: replace-section r1/config";
    assert!(names_layer(&a, layer), "{:#?}", text(&a));
    // The stanzas of Ethernet1/2 and Ethernet1/3 are the same, so their
    // spans have the lines of the base config.
    let was = run(&base, "203.0.113.138");
    let now = run(&t, "203.0.113.138");
    for f in ["r1/in/Ethernet1/3", "r1/out/Ethernet1/2", "r1/route"] {
        assert_eq!(step(&now, f), step(&was, f));
    }
    assert!(step(&now, "r1/in/Ethernet1/3").ends_with("[r1/config:17-22]"));
    // The stanza of Ethernet1/1 has the lines of the candidate config.
    let link = run(&t, "198.51.100.2");
    assert!(
        step(&link, "r1/out/Ethernet1/1").contains(&format!("[{layer}:4-10,")),
        "{:#?}",
        text(&link)
    );
    assert!(step(&run(&base, "198.51.100.2"), "r1/out/Ethernet1/1").contains("[r1/config:3-9,"));
    // 2 builds give the same answers.
    let again = build();
    for d in ["203.0.113.74", "203.0.113.138", "198.51.100.2"] {
        assert_eq!(text(&run(&again, d)), text(&run(&t, d)));
    }
}

#[test]
fn a_stanza_with_no_last_line_of_the_base_has_the_lines_of_the_candidate() {
    // The candidate has no line `no shutdown` at the end of Ethernet1/3.
    let config = config_of("r1");
    let end = "  no shutdown\nrouter ospf 1\n";
    assert_eq!(config.matches(end).count(), 1);
    let layers = [replace(
        "r1",
        "hash-r1",
        &config.replace(end, "router ospf 1\n"),
    )];
    let t = twin(
        assemble_scenario(inputs(false), &BTreeMap::new(), &hashes(), &layers)
            .expect("the scenario builds"),
    );
    let a = run(&t, "203.0.113.138");
    for f in ["r1/in/Ethernet1/3", "r1/acl-in/Ethernet1/3"] {
        let now = step(&a, f);
        assert!(
            now.ends_with("[layer 1: replace-section r1/config:17-21]"),
            "{now}"
        );
    }
}

#[test]
fn an_unhandled_line_of_a_replaced_nxos_config_is_unknown_and_in_the_coverage() {
    let config = config_of("r1");
    let end = "  no shutdown\nrouter ospf 1\n";
    let path = "interface */rsim test-line 1";
    let base = assemble(inputs(false));
    assert!(!base.coverage["r1"].unhandled.contains_key(path));
    let layers = [replace(
        "r1",
        "hash-r1",
        &config.replace(end, "  rsim test-line 1\n  no shutdown\nrouter ospf 1\n"),
    )];
    let e = assemble_scenario(inputs(false), &BTreeMap::new(), &hashes(), &layers)
        .expect("the scenario builds");
    assert_eq!(
        e.coverage["r1"].unhandled.get(path),
        Some(&(1, 1)),
        "{:#?}",
        e.coverage["r1"].unhandled
    );
    let a = run(&twin(e), "203.0.113.138");
    assert_eq!(text(&a)[0], "Unknown");
    assert!(
        text(&a)
            .iter()
            .any(|s| s.contains("options not lowered: rsim test-line 1")),
        "{:#?}",
        text(&a)
    );
}

fn merge(device: &str, text: &str) -> Layer {
    Layer::Source(SourcePatch::MergeSnippet {
        device: device.into(),
        section: "config".into(),
        text: text.into(),
    })
}

#[test]
fn a_merged_snippet_and_a_patch_on_one_switch_move_the_path_and_keep_their_spans() {
    // Layer 1 sets the cost 100 on the link to r2. Layer 3 sets the cost
    // 200 on the link to r3, so the path to the LAN of r2 is the link to r2.
    let cost = |n: u32| {
        Layer::Source(SourcePatch::PatchStanza {
            device: "r1".into(),
            section: "config".into(),
            path: vec![
                Step::new("interface Ethernet1/2"),
                Step::new("ip ospf cost 10"),
            ],
            op: StanzaOp::Set(format!("ip ospf cost {n}")),
        })
    };
    let snippet = merge("r1", "interface Ethernet1/1\n    ip ospf cost 100\n");
    let build = |layers: &[Layer]| {
        twin(
            assemble_scenario(inputs(false), &BTreeMap::new(), &BTreeMap::new(), layers)
                .expect("the scenario builds"),
        )
    };
    let one = build(std::slice::from_ref(&snippet));
    assert_eq!(path(&run(&one, "203.0.113.74")).0, ["r1", "r3", "r2"]);
    let down = Layer::parse("link-down r3:Ethernet1/3").unwrap();
    let layers = [snippet, down, cost(200)];
    let t = build(&layers);
    assert_eq!(path(&run(&t, "203.0.113.74")).0, ["r1", "r2"]);
    let to_r2 = step(&run(&t, "198.51.100.2"), "r1/out/Ethernet1/1");
    assert!(
        to_r2.contains("[layer 1: merge-snippet r1/config:3-9,"),
        "{to_r2}"
    );
    let to_r3 = step(&run(&t, "198.51.100.6"), "r1/out/Ethernet1/2");
    assert!(
        to_r3.contains("[layer 3: patch-stanza r1/config:10-16,"),
        "{to_r3}"
    );
    // The stanza of Ethernet1/3 is the same in each config.
    let lan = step(&run(&t, "203.0.113.74"), "r1/in/Ethernet1/3");
    assert!(lan.ends_with("[r1/config:17-22]"), "{lan}");
    for d in ["203.0.113.74", "198.51.100.2", "198.51.100.6"] {
        assert_eq!(text(&run(&build(&layers), d)), text(&run(&t, d)));
    }
}

#[test]
fn a_link_override_layer_sets_the_mtu_of_the_2_ends_of_the_link() {
    let layers = [Layer::parse("link-override r1:Ethernet1/1 mtu 1400").unwrap()];
    let e = assemble_scenario(inputs(false), &BTreeMap::new(), &BTreeMap::new(), &layers)
        .expect("the scenario builds");
    let rows: Vec<String> = e
        .mtu
        .iter()
        .map(|((d, i), m)| {
            format!(
                "{d}:{i} {} {} {}:{}",
                m.bytes, m.layer, m.span.file, m.span.first_line
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            "r1:Ethernet1/1 1400 true layer 1: link-override r1:Ethernet1/1 mtu 1400:1",
            "r2:Ethernet1/1 1400 true layer 1: link-override r1:Ethernet1/1 mtu 1400:1"
        ]
    );
    let t = e.builder.build().expect("the twin builds");
    let mtu = |device: &str| {
        t.functions().find_map(|f| {
            let any: &dyn std::any::Any = f.as_ref();
            let e = any.downcast_ref::<rsim_functions::Egress>()?;
            (e.meta.device.as_str() == device && e.interface.as_str() == "Ethernet1/1")
                .then_some(e.mtu)
        })
    };
    assert_eq!(mtu("r1"), Some(Some(1400)));
    assert_eq!(mtu("r2"), Some(Some(1400)));
    let none = [Layer::parse("link-override r1:Ethernet1/9 mtu 1400").unwrap()];
    assert_eq!(
        assemble_scenario(inputs(false), &BTreeMap::new(), &BTreeMap::new(), &none).err(),
        Some(
            "link-override r1:Ethernet1/9 mtu 1400: the interface has no link in the twin"
                .to_string()
        )
    );
    let pair = [Layer::parse("ha-active r1").unwrap()];
    assert_eq!(
        assemble_scenario(inputs(false), &BTreeMap::new(), &BTreeMap::new(), &pair).err(),
        Some("ha-active r1: no HA pair of r1 in the twin".to_string())
    );
}

#[test]
fn a_replace_section_layer_after_another_source_layer_of_the_device_is_refused() {
    let layers = [
        merge("r1", "interface Ethernet1/1\n  ip ospf cost 100\n"),
        replace("r1", "hash-r1", &candidate()),
    ];
    assert_eq!(
        assemble_scenario(inputs(false), &BTreeMap::new(), &hashes(), &layers).err(),
        Some("replace-section r1/config: a source layer of r1 is before the layer".to_string())
    );
}

#[test]
fn a_scenario_with_labels_has_them_in_its_spans_and_a_refusal_has_the_position_of_its_layer() {
    use rsim_ingest::estate::{Refused, assemble_scenario_as};
    let layers = [
        merge("r1", "interface Ethernet1/1\n  ip ospf cost 100\n"),
        Layer::parse("link-down r1:Ethernet1/2").unwrap(),
    ];
    let labels = ["3.1".to_string(), "3.2".to_string()];
    let build = |layers: &[Layer], labels: &[String]| {
        assemble_scenario_as(inputs(false), &BTreeMap::new(), &hashes(), layers, labels)
    };
    let e = build(&layers, &labels).expect("the scenario builds");
    assert_eq!(e.previews.len(), 1);
    assert_eq!(e.previews[0].layer, 1);
    let files: Vec<String> = e
        .builder
        .build()
        .expect("the twin builds")
        .functions()
        .flat_map(|f| f.provenance().to_vec())
        .map(|s| s.file.to_string())
        .filter(|f| f.starts_with("layer "))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(files, ["layer 3.1: merge-snippet r1/config"]);
    // The second layer is refused.
    let refused = [
        layers[0].clone(),
        Layer::parse("link-down r1:Ethernet9/9").unwrap(),
    ];
    let r = build(&refused, &labels).err().expect("a refusal");
    assert_eq!(r.layer, Some(1));
    // A layer that the BGP calculation refuses.
    let refused = [
        layers[0].clone(),
        layers[1].clone(),
        Layer::parse("session-down bgp r1 default 192.0.2.99").unwrap(),
    ];
    let labels3 = ["1".to_string(), "2".to_string(), "3".to_string()];
    let r = build(&refused, &labels3).err().expect("a refusal");
    assert_eq!(r.layer, Some(2), "{}", r.text);
    // 2 layers with one label.
    assert_eq!(
        build(&layers, &["1".to_string(), "1".to_string()]).err(),
        Some(Refused {
            layer: None,
            text: "the layers need one unique label each".into()
        })
    );
}

#[test]
fn a_replace_section_layer_on_a_device_that_is_not_in_the_twin_is_refused() {
    let layers = [replace("r9", "hash-r9", "hostname r9\n")];
    assert_eq!(
        assemble_scenario(inputs(false), &BTreeMap::new(), &hashes(), &layers).err(),
        Some("replace-section r9/config: no device r9 in the twin".to_string())
    );
}

/// The inputs with the collected MAC of the free port `Ethernet1/4` of r1
/// and of r2.
fn inputs_with_free_ports() -> Vec<Input> {
    let mut inputs = inputs(false);
    for i in &mut inputs {
        if let Input::Nxos {
            name, collected, ..
        } = i
            && let Some(n) = ["r1", "r2"].iter().position(|d| d == name)
        {
            collected.links.push(LinkRow {
                interface: "Ethernet1/4".into(),
                mac: Some(triangle::mac(n + 1, 4).into()),
                admin_up: None,
                oper_state: None,
                parent: None,
                vlan: None,
                span: row_span(name, "links", "b2", 9),
            });
        }
    }
    inputs
}

/// The routed port `Ethernet1/4` of r1 or r2 with an address of
/// 198.51.100.12/30, the MTU 1500 and the OSPF cost 5.
fn free_port(device: &str, address: &str) -> Layer {
    merge(
        device,
        &format!(
            "interface Ethernet1/4\n  no switchport\n  mtu 1500\n  ip address {address}/30\n  ip ospf network point-to-point\n  ip ospf cost 5\n  ip router ospf 1 area 0.0.0.0\n  no shutdown\n"
        ),
    )
}

/// The switch r4 with a routed port with the MTU 1500 and the LAN
/// 203.0.113.192/26.
fn r4() -> Layer {
    Layer::Source(SourcePatch::AddDevice {
        device: "r4".into(),
        vendor: "nxos".into(),
        text: "hostname r4\nfeature ospf\ninterface Ethernet1/1\n  no switchport\n  mtu 1500\n  ip address 198.51.100.18/30\n  ip ospf network point-to-point\n  ip ospf cost 10\n  ip router ospf 1 area 0.0.0.0\n  no shutdown\ninterface Ethernet1/3\n  no switchport\n  ip address 203.0.113.193/26\n  ip ospf cost 10\n  ip router ospf 1 area 0.0.0.0\n  no shutdown\nrouter ospf 1\n  router-id 192.0.2.4\n".into(),
    })
}

fn build_layers(layers: &[Layer]) -> Result<Estate, String> {
    assemble_scenario(
        inputs_with_free_ports(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        layers,
    )
}

/// The 2 ports and the link between r1 and r2 on `Ethernet1/4`.
fn second_link() -> Vec<Layer> {
    vec![
        free_port("r1", "198.51.100.13"),
        free_port("r2", "198.51.100.14"),
        Layer::parse("link-add r1:Ethernet1/4 r2:Ethernet1/4").unwrap(),
    ]
}

#[test]
fn an_added_link_between_2_routed_ports_takes_the_path_and_its_steps_name_the_layers() {
    let e = build_layers(&second_link()).expect("the scenario builds");
    let end = |d: &str| (d.to_string(), "Ethernet1/4".to_string());
    assert_eq!(e.links.get(&end("r1")), Some(&vec![end("r2")]));
    assert_eq!(e.links.get(&end("r2")), Some(&vec![end("r1")]));
    let t = twin(e);
    // The new link has the cost 5, and the link of the base the cost 10.
    let a = run(&t, "203.0.113.74");
    let route = step(&a, "r1/route");
    assert!(
        route.contains("via 198.51.100.14 on Ethernet1/4"),
        "{route}"
    );
    for layer in [
        "layer 1: merge-snippet r1/config",
        "layer 2: merge-snippet r2/config",
        "layer 3: link-add r1:Ethernet1/4 r2:Ethernet1/4",
    ] {
        assert!(route.contains(layer), "{route}");
    }
    // The added link synthesizes the far neighbour entry with an explicit
    // assumption so the path crosses Ethernet1/4 from r1 to r2.
    assert_eq!(
        path(&a),
        (
            vec!["r1".to_string(), "r2".to_string()],
            VerdictKind::Unknown
        )
    );
    let branches: Vec<_> = a.branches().collect();
    let nh = branches[0]
        .steps
        .iter()
        .find(|s| s.function.to_string() == "r1/nexthop")
        .expect("r1/nexthop step");
    assert_eq!(
        nh.assumption.as_deref(),
        Some(rsim_ingest::scenario::ADDED_LINK_ARP_ASSUMPTION)
    );
    step(&a, "r1/out/Ethernet1/4");

    assert_eq!(last_reason(&a), LAN_EGRESS);
    let local = run(&t, "203.0.113.65");
    assert_eq!(path(&local).0, ["r1", "r2"]);
    assert_eq!(path(&local).1, VerdictKind::Deliver);
    step(&local, "r1/out/Ethernet1/4");
}

#[test]
fn a_link_down_layer_takes_down_the_2_ends_of_an_added_link() {
    let mut layers = second_link();
    layers.push(Layer::parse("link-down r2:Ethernet1/4").unwrap());
    let t = twin(build_layers(&layers).expect("the scenario builds"));
    // The path is the path of the base, on the link with the cost 10.
    let a = run(&t, "203.0.113.74");
    assert_eq!(path(&a).0, ["r1", "r2"], "{:#?}", text(&a));
    step(&a, "r1/out/Ethernet1/1");
    let base = twin(assemble(inputs_with_free_ports()));
    assert_eq!(path(&run(&base, "203.0.113.74")), path(&a));
}

#[test]
fn an_added_device_has_the_functions_of_its_config_and_the_spans_of_its_layer() {
    crate::cases::check!(
        an_added_device_has_the_functions_of_its_config_and_the_spans_of_its_layer_case,
        each_function_of_an_added_device_has_a_span_of_its_layer,
    );
}

fn an_added_device_has_the_functions_of_its_config_and_the_spans_of_its_layer_case() {
    let e = build_layers(&[r4()]).expect("the scenario builds");
    assert_eq!(e.vendors.get("r4").map(String::as_str), Some("nxos"));
    let t = twin(e);
    // r4 has no link. Its table is the table of its config.
    let a = run_from(&t, "r4", "203.0.113.202", "198.51.100.17");
    assert_eq!(path(&a).0, ["r4"], "{:#?}", text(&a));
    assert!(names_layer(&a, "layer 1: add-device r4/config"));
    let lan = step(&a, "r4/in/Ethernet1/3");
    assert!(
        lan.contains("[layer 1: add-device r4/config:11-16"),
        "{lan}"
    );

    let local = run_from(&t, "r4", "203.0.113.202", "203.0.113.193");
    assert_eq!(path(&local).0, ["r4"]);
    assert_eq!(
        local.verdict(),
        Some(&rsim_core::Verdict::Deliver(
            rsim_core::Destination::Device("r4".into())
        ))
    );
    let branch = local.branches().next().unwrap();
    let received = branch
        .steps
        .iter()
        .find(|step| step.function.as_str() == "r4/in/Ethernet1/3")
        .unwrap();
    assert!(
        received
            .provenance
            .iter()
            .any(|s| s.file.as_ref() == "layer 1: add-device r4/config"
                && s.first_line == 11
                && s.last_line == 16)
    );
}

fn each_function_of_an_added_device_has_a_span_of_its_layer() {
    let t = twin(build_layers(&[r4()]).expect("the scenario builds"));
    spans::assert_spans(&t);
    let added: Vec<_> = t
        .functions()
        .filter(|f| f.id().to_string().starts_with("r4/"))
        .collect();
    assert!(!added.is_empty());
    for f in added {
        assert!(!f.provenance().is_empty(), "{} lacks its source", f.id());
        for s in f.provenance() {
            assert!(
                s.file.starts_with("layer 1: add-device r4/config"),
                "{}: {s:?}",
                f.id()
            );
        }
    }
}

#[test]
fn an_add_layer_with_an_end_or_a_device_that_the_twin_cannot_take_is_refused() {
    let err = |layers: &[Layer]| build_layers(layers).err().expect("the layer is refused");
    let add = |text: &str| Layer::parse(text).unwrap();
    assert_eq!(
        err(&[add("link-add r1:Ethernet1/1 r2:Ethernet1/3")]),
        "link-add r1:Ethernet1/1 r2:Ethernet1/3: r1:Ethernet1/1 has a link to r2:Ethernet1/1"
    );
    assert_eq!(
        err(&[add("link-add r1:Ethernet1/3 r1:Ethernet1/3")]),
        "link-add r1:Ethernet1/3 r1:Ethernet1/3: the 2 ends are the same interface"
    );
    assert_eq!(
        err(&[add("link-add r1:Ethernet1/3 r9:Ethernet1/1")]),
        "link-add r1:Ethernet1/3 r9:Ethernet1/1: no device r9 in the twin"
    );
    assert_eq!(
        err(&[add("link-add r1:Ethernet1/3 r2:Ethernet1/9")]),
        "link-add r1:Ethernet1/3 r2:Ethernet1/9: r2 has no port Ethernet1/9 that can end a link"
    );
    // 2 layers with one end.
    let mut twice = second_link();
    twice.push(add("link-add r3:Ethernet1/3 r2:Ethernet1/4"));
    assert_eq!(
        err(&twice),
        "link-add r3:Ethernet1/3 r2:Ethernet1/4: r2:Ethernet1/4 has a link to r1:Ethernet1/4"
    );
    let device = |name: &str, vendor: &str| {
        Layer::Source(SourcePatch::AddDevice {
            device: name.into(),
            vendor: vendor.into(),
            text: "hostname x\n".into(),
        })
    };
    assert_eq!(
        err(&[device("r1", "nxos")]),
        "add-device r1/config: the twin has a device r1"
    );
    assert_eq!(
        err(&[device("r4", "junos")]),
        "add-device r4/config: the vendor junos is not vyos, nxos, iosxr or iosxe"
    );
    // A layer on a device before the layer that adds it.
    assert_eq!(
        err(&[merge("r4", "interface Ethernet1/2\n"), r4()]),
        "merge-snippet r4/config: no device r4 in the twin"
    );
}

/// An added NX-OS switch with the trunk port `Ethernet1/1` and the access
/// port `Ethernet1/2` of VLAN 10.
fn switch(name: &str) -> Layer {
    Layer::Source(SourcePatch::AddDevice {
        device: name.into(),
        vendor: "nxos".into(),
        text: format!(
            "hostname {name}\nvlan 10\ninterface Ethernet1/1\n  switchport\n  switchport mode trunk\ninterface Ethernet1/2\n  switchport\n  switchport access vlan 10\n"
        ),
    })
}

#[test]
fn an_added_router_linked_to_the_twin_forwards_over_ospf_with_assumption() {
    crate::cases::check!(
        an_added_router_linked_to_the_twin_forwards_over_ospf_with_assumption_case,
        the_build_on_a_held_base_lowers_again_each_switch_of_an_add_layer,
    );
}

fn an_added_router_linked_to_the_twin_forwards_over_ospf_with_assumption_case() {
    let layers = vec![
        free_port("r2", "198.51.100.17"),
        r4(),
        Layer::parse("link-add r2:Ethernet1/4 r4:Ethernet1/1").unwrap(),
    ];
    let e = build_layers(&layers).expect("the scenario builds");
    let end = |d: &str, p: &str| (d.to_string(), p.to_string());
    assert_eq!(
        e.links.get(&end("r2", "Ethernet1/4")),
        Some(&vec![end("r4", "Ethernet1/1")])
    );
    let t = twin(e);
    // Packet from r1's LAN to r4's LAN interface address traverses r1 -> r2 -> r4 and delivers.
    let a = run(&t, "203.0.113.193");
    assert_eq!(
        path(&a),
        (
            vec!["r1".to_string(), "r2".to_string(), "r4".to_string()],
            VerdictKind::Deliver
        ),
        "{:#?}",
        text(&a)
    );
    let branches: Vec<_> = a.branches().collect();
    let nh = branches[0]
        .steps
        .iter()
        .find(|s| s.function.to_string() == "r2/nexthop")
        .expect("r2/nexthop step");
    let assumption = nh.assumption.as_deref().unwrap_or("");
    assert!(
        assumption.contains(rsim_ingest::scenario::ADDED_LINK_ARP_ASSUMPTION),
        "{assumption}"
    );
    assert!(
        assumption.contains(rsim_ingest::scenario::ADDED_DEVICE_ASSUMPTION),
        "{assumption}"
    );
}

#[test]
fn a_link_between_switch_ports_of_2_added_devices_joins_and_builds() {
    let e = build_layers(&[
        switch("s1"),
        switch("s2"),
        Layer::parse("link-add s1:Ethernet1/1 s2:Ethernet1/1").unwrap(),
    ])
    .expect("the scenario builds");
    let end = |d: &str| (d.to_string(), "Ethernet1/1".to_string());
    assert_eq!(e.links.get(&end("s1")), Some(&vec![end("s2")]));
    assert_eq!(e.links.get(&end("s2")), Some(&vec![end("s1")]));
    use rsim_core::{
        Attr, BridgeDomainId, Context, FieldValue, FlowState, FunctionId, Outcome, PacketSet,
        VlanTag,
    };
    let t = twin(e);
    let frame = PacketSet::single(
        &t.arena(None),
        &Header::request(ip("192.0.2.1"), ip("192.0.2.2"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(80),
    );
    for (a, b) in [("s1", "s2"), ("s2", "s1")] {
        let bd =
            |device: &str, vlan| Attr::Known(BridgeDomainId::new(format!("{device}/vlan{vlan}")));
        let port =
            |device: &str, dir: &str| FunctionId::new(format!("{device}/port/Ethernet1/1/{dir}"));
        let source = t.function(&port(a, "out")).unwrap();
        let receiver = t.function(&port(b, "in")).unwrap();
        let state = FlowState::default();
        for vlan in [10, 11] {
            let ctx = Context {
                bridge_domain: bd(a, vlan),
                ..Context::default()
            };
            let rows = source.apply(&frame, &ctx, &state);
            rsim_engine::check_partition(&frame, &rows).unwrap();
            let [sent] = rows.as_slice() else {
                panic!("{rows:?}")
            };
            let tagged = frame.set_vlan(Some(VlanTag::dot1q(vlan)));
            if vlan == 10 {
                assert_eq!(sent.outcome, Outcome::Forward(port(b, "in")));
                assert_eq!(sent.packets, tagged);
            } else {
                assert_eq!(sent.outcome, Outcome::Drop);
            }
            let rows = receiver.apply(&tagged, &sent.ctx, &state);
            rsim_engine::check_partition(&tagged, &rows).unwrap();
            let [received] = rows.as_slice() else {
                panic!("{rows:?}")
            };
            if vlan == 10 {
                assert_eq!(received.ctx.bridge_domain, bd(b, vlan));
                assert_eq!(received.packets, tagged);
                assert!(
                    matches!(received.outcome, Outcome::Forward(_)),
                    "{received:?}"
                );
                assert_eq!(
                    received.packets.witness().unwrap().current.vlan,
                    FieldValue::Known(10)
                );
            } else {
                assert_eq!(received.outcome, Outcome::Drop, "{received:?}");
            }
        }
    }
}

/// The inputs where r1 has a collected OSPF neighbour table with the router
/// IDs `seen`.
fn inputs_with_neighbours(seen: &[&str]) -> Vec<Input> {
    use rsim_routing::ospf::{Database, Neighbor, Version};
    let mut out = inputs(false);
    for i in &mut out {
        if let Input::Nxos {
            name, collected, ..
        } = i
            && name == "r1"
        {
            let mut db = Database::new(Version::V2, "default", "1");
            for s in seen {
                db.neighbors.push(Neighbor {
                    router_id: s.parse().unwrap(),
                    address: None,
                    interface: None,
                    state: Some("FULL".into()),
                    span: rsim_core::SourceSpan::line("r1/ospf_neighbors", 1),
                });
            }
            collected.ospf = Some(rsim_ingest::ospf::DeviceOspf::built(vec![db]));
        }
    }
    out
}

#[test]
fn a_scenario_leaves_out_an_ospf_process_whose_adjacency_the_base_neighbours_contradict() {
    let left_out = |e: &Estate| {
        e.notes.get("r1").is_some_and(|n| {
            n.iter()
                .any(|x| x.contains("neighbours of the base contradict"))
        })
    };
    let base = assemble(inputs_with_neighbours(&["192.0.2.2", "192.0.2.3"]));
    assert!(base.ospf_contradicted.is_empty());
    let base = assemble(inputs_with_neighbours(&["192.0.2.2"]));
    let devices: Vec<&str> = base
        .ospf_contradicted
        .iter()
        .map(|k| k.0.as_str())
        .collect();
    assert_eq!(devices, ["r1", "r3"]);
    let run = |seen: &[&str]| {
        assemble_scenario(
            inputs_with_neighbours(seen),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &layers(&["r2:Ethernet1/3"]),
        )
        .expect("the scenario builds")
    };
    assert!(!left_out(&run(&["192.0.2.2", "192.0.2.3"])));
    assert!(left_out(&run(&["192.0.2.2"])));
}

#[test]
fn an_ospf_route_over_the_maximum_paths_gives_candidates_with_the_assumption() {
    let mut input = inputs(false);
    for i in &mut input {
        if let Input::Nxos { name, config, .. } = i
            && name == "r1"
        {
            let text = String::from_utf8(config.clone()).unwrap();
            let text = text.replace("router ospf 1\n", "router ospf 1\n  maximum-paths 1\n");
            *config = text.into_bytes();
        }
    }
    // The cost 20 makes the path through r3 equal to the link to r2.
    let layers = [Layer::parse("ospf-cost r1:Ethernet1/1 20").unwrap()];
    let e = assemble_scenario(input, &BTreeMap::new(), &BTreeMap::new(), &layers)
        .expect("the scenario builds");
    let a = run(&twin(e), "203.0.113.74");
    let chosen: Vec<_> = a
        .branches()
        .flat_map(|b| b.steps)
        .filter_map(|s| Some((s.alternative.as_ref()?.kind, s.assumption.clone())))
        .collect();
    let why = "the router installs 1 of the 2 equal-cost paths".to_string();
    assert_eq!(
        chosen,
        [
            (AlternativeKind::Candidate, Some(why.clone())),
            (AlternativeKind::Candidate, Some(why))
        ],
        "{:#?}",
        text(&a)
    );

    let mut paths = Vec::new();
    for b in a.branches() {
        assert_eq!(b.verdict.kind(), VerdictKind::Unknown);
        assert_eq!(b.steps.last().unwrap().reason.detail, LAN_EGRESS);
        let arena = rsim_core::SetArena::standalone();
        let requests = a.input.copy_to(&arena).project_original();
        assert!(!requests.is_empty());
        assert_eq!(b.packets.copy_to(&arena).project_original(), requests);
        assert!(arena.fault().is_none());
        let hop = b.steps.iter().find(|s| s.alternative.is_some()).unwrap();
        let devices = member_routes::routers(&b);
        let expected = if devices.len() == 2 {
            "198.51.100.2 on Ethernet1/1"
        } else {
            "198.51.100.6 on Ethernet1/2"
        };
        assert!(hop.reason.detail.contains(expected), "{hop:?}");
        paths.push(devices);
    }
    paths.sort();
    assert_eq!(paths, [vec!["r1", "r2"], vec!["r1", "r3", "r2"]]);
}

/// The triangle with the address 198.51.100.13/30 on r2 Ethernet1/1 and the
/// address 198.51.100.2/30 on the point-to-point LAN port of r3, so the twin
/// makes r1 Ethernet1/1 and r3 Ethernet1/3 OSPF neighbours. With `lldp`
/// false, r1 and r2 have no LLDP section.
fn moved_subnet(lldp: bool) -> Vec<Input> {
    let mut out = inputs(false);
    for i in &mut out {
        if let Input::Nxos {
            name,
            config,
            sections,
            ..
        } = i
        {
            let text = String::from_utf8(config.clone()).unwrap();
            let text = match name.as_str() {
                "r2" => text.replace("ip address 198.51.100.2/30", "ip address 198.51.100.13/30"),
                "r3" => text.replace(
                    "ip address 203.0.113.129/26\n",
                    "ip address 198.51.100.2/30\n  ip ospf network point-to-point\n",
                ),
                _ => text,
            };
            *config = text.into_bytes();
            if !lldp && name != "r3" {
                sections.clear();
            }
        }
    }
    out
}

fn link_notes(e: &Estate, device: &str) -> Vec<String> {
    e.notes
        .get(device)
        .into_iter()
        .flatten()
        .filter(|n| n.starts_with("ospf-adjacency-contradicted-by-link"))
        .cloned()
        .collect()
}

#[test]
fn an_ospf_adjacency_on_a_port_that_the_link_join_links_to_another_router_is_a_router_gap() {
    crate::cases::check!(
        an_ospf_adjacency_on_a_port_that_the_link_join_links_to_another_router_is_a_router_gap_case,
        an_ospf_adjacency_on_a_port_with_no_link_in_the_link_join_is_no_gap,
    );
}

fn an_ospf_adjacency_on_a_port_that_the_link_join_links_to_another_router_is_a_router_gap_case() {
    let e = assemble(moved_subnet(true));
    assert_eq!(
        e.links.get(&("r1".to_string(), "Ethernet1/1".to_string())),
        Some(&vec![("r2".to_string(), "Ethernet1/1".to_string())])
    );
    let detail = "the twin makes 192.0.2.3 of r3 a neighbour of 192.0.2.1 on Ethernet1/1, and the link join links Ethernet1/1 of r1 only to r2, and each route of the area is not known";
    for d in ["r1", "r3"] {
        assert_eq!(
            link_notes(&e, d),
            [format!(
                "ospf-adjacency-contradicted-by-link default/ospfv2/1: {detail}"
            )],
            "{d}: {:#?}",
            e.notes.get(d)
        );
    }
    assert!(link_notes(&e, "r2").is_empty());
    // The computed OSPF route of r1 to the LAN of r2 is unknown.
    let row = e.guard["r1"]
        .iter()
        .find(|r| r.prefix.to_string() == "203.0.113.64/26")
        .unwrap();
    assert_eq!(row.category, rsim_guard::Category::NotComputed, "{row:?}");
}

fn an_ospf_adjacency_on_a_port_with_no_link_in_the_link_join_is_no_gap() {
    let e = assemble(moved_subnet(false));
    assert_eq!(
        e.links.get(&("r1".to_string(), "Ethernet1/1".to_string())),
        None
    );
    for d in ["r1", "r2", "r3"] {
        assert!(link_notes(&e, d).is_empty(), "{d}: {:#?}", e.notes.get(d));
    }
}

/// How the collected OSPF databases of the OSPF variant of the triangle
/// differ from the databases that the twin builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lsdb {
    Same,
    /// The observed tag on the AS-external default originated by r3.
    DefaultTag(Option<u32>),
    /// The router LSA of r3 has the metric 20 on its link to r1.
    Differ,
    /// The databases have a router LSA of a router with no device.
    OnlyCollected,
    /// The databases have no network LSA.
    OnlyBuilt,
}

fn v4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

/// The collected OSPF database of switch `n` of the OSPF variant.
fn collected_ospf(n: usize, lsdb: Lsdb) -> DeviceOspf {
    let file = format!("r{n}/ospf");
    let mut db = Database::new(Version::V2, "default", "1");
    db.router_id = Some(v4(&triangle::router_id(n)));
    db.neighbors = triangle::ospf_neighbors(n)
        .into_iter()
        .enumerate()
        .map(|(i, (rid, address, interface))| Neighbor {
            router_id: v4(&rid),
            address: Some(ip(&address)),
            interface: Some(interface),
            state: Some("FULL".into()),
            span: SourceSpan::line(&file, i as u32 + 1),
        })
        .collect();
    let mut lsas = triangle::lsdb();
    match lsdb {
        Lsdb::Same => {}
        Lsdb::DefaultTag(observed) => {
            for lsa in &mut lsas {
                if let triangle::Lsa::External { prefix, tag, .. } = lsa
                    && prefix == "0.0.0.0/0"
                {
                    *tag = observed;
                }
            }
        }
        Lsdb::Differ => {
            for l in &mut lsas {
                if let triangle::Lsa::Router { adv, links } = l
                    && *adv == triangle::router_id(3)
                {
                    links[0].3 = 20;
                }
            }
        }
        Lsdb::OnlyCollected => lsas.push(triangle::Lsa::Router {
            adv: "192.0.2.9".into(),
            links: vec![("stub", "192.0.2.192".into(), "255.255.255.192".into(), 10)],
        }),
        Lsdb::OnlyBuilt => lsas.retain(|l| !matches!(l, triangle::Lsa::Network { .. })),
    }
    let area = Some(v4("0.0.0.0"));
    for (i, l) in lsas.into_iter().enumerate() {
        let (lsa_type, area, lsid, adv, body) = match l {
            triangle::Lsa::Router { adv, links } => {
                let links = links
                    .into_iter()
                    .map(|(kind, id, data, metric)| RouterLink {
                        kind: match kind {
                            "p2p" => LinkKind::PointToPoint,
                            "transit" => LinkKind::Transit,
                            _ => LinkKind::Stub,
                        },
                        id: v4(&id),
                        data: Some(v4(&data)),
                        metric,
                        interface_id: None,
                        neighbor_interface_id: None,
                    })
                    .collect();
                (
                    LsaType::Router,
                    area,
                    adv.clone(),
                    adv,
                    Body::Router { links },
                )
            }
            triangle::Lsa::Network {
                lsid,
                adv,
                mask,
                attached,
            } => (
                LsaType::Network,
                area,
                lsid,
                adv,
                Body::Network {
                    mask: Some(v4(&mask)),
                    attached: attached.iter().map(|a| v4(a)).collect(),
                },
            ),
            triangle::Lsa::External {
                prefix,
                adv,
                metric,
                metric_type,
                tag,
            } => {
                let prefix: Prefix = prefix.parse().unwrap();
                (
                    LsaType::External,
                    None,
                    prefix.addr().to_string(),
                    adv,
                    Body::External {
                        prefix,
                        metric,
                        metric_type: Some(metric_type),
                        forwarding: None,
                        tag,
                        p_bit: false,
                    },
                )
            }
        };
        db.insert(Lsa {
            lsa_type,
            area,
            lsid: v4(&lsid),
            adv_router: v4(&adv),
            seq: Some(0x8000_0001),
            checksum: Some(0x1a2b),
            generated: false,
            virtual_link_endpoint: false,
            age: Some(10),
            body,
            span: SourceSpan::line(&file, 100 + i as u32),
        });
    }
    DeviceOspf::built(vec![db])
}

/// The inputs of the OSPF variant with the collected databases of `lsdb`
/// on the switches of `with_lsdb`.
fn ospf_inputs(r3_router_id: bool, lsdb: Lsdb, with_lsdb: &[usize]) -> Vec<Input> {
    let mut out = inputs_of(triangle::ospf_devices(r3_router_id));
    for (n, i) in (1..=3).zip(&mut out) {
        if let Input::Nxos { collected, .. } = i
            && with_lsdb.contains(&n)
        {
            collected.ospf = Some(collected_ospf(n, lsdb));
        }
    }
    out
}

fn ospf_scenario(inputs: Vec<Input>, layers: &[Layer]) -> Twin {
    twin(
        assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), layers)
            .expect("the scenario builds"),
    )
}

/// The database guard rows of each switch: the device, the key and the
/// category.
fn guard_rows(e: &Estate) -> Vec<String> {
    let mut out = Vec::new();
    for d in ["r1", "r2", "r3"] {
        for r in e.ospf_guard.get(d).into_iter().flatten() {
            out.push(format!("{d} {} {:?}", r.key, r.category));
        }
    }
    out
}

fn all_match(e: &Estate) -> bool {
    e.ospf_guard
        .values()
        .flatten()
        .all(|r| r.category == rsim_guard::ospf::Category::Match)
}

#[test]
fn a_collected_ospf_database_that_matches_keeps_the_computed_paths_of_a_link_down_and_a_cost_layer()
{
    let all = [1, 2, 3];
    let e = assemble(ospf_inputs(true, Lsdb::Same, &all));
    let rows = guard_rows(&e);
    assert_eq!(rows.len(), 15, "{rows:#?}");
    assert!(all_match(&e), "{rows:#?}");
    let base = twin(e);
    let a = run(&base, "203.0.113.74");
    let (devices, verdict) = path(&a);
    assert_eq!(devices, ["r1", "r2"], "{:#?}", text(&a));
    for layer in ["link-down r1:Ethernet1/1", "ospf-cost r1:Ethernet1/1 100"] {
        let t = ospf_scenario(
            ospf_inputs(true, Lsdb::Same, &all),
            &[Layer::parse(layer).unwrap()],
        );
        let a = run(&t, "203.0.113.74");
        let (devices, after) = path(&a);
        assert_eq!(devices, ["r1", "r3", "r2"], "{layer}: {:#?}", text(&a));
        assert_eq!(after, verdict);
        assert_eq!(last_reason(&a), LAN_EGRESS, "{layer}: {:#?}", text(&a));
        assert!(names_layer(&a, &format!("layer 1: {layer}")));
    }
}

#[test]
fn an_unread_or_different_external_tag_preserves_the_path_to_the_default_originator() {
    use rsim_guard::ospf::Category;

    let down = [Layer::parse("link-down r1:Ethernet1/2").unwrap()];
    let packet = Header::request(ip("203.0.113.10"), ip("198.18.0.1"), PROTO_TCP)
        .with_tcp_flags(2)
        .with_src_port(40000)
        .with_dst_port(22);
    for (lsdb, category, tag) in [
        (Lsdb::Same, Category::Match, "0"),
        (Lsdb::DefaultTag(None), Category::NotComputed, "unavailable"),
        (Lsdb::DefaultTag(Some(7)), Category::Differ, "7"),
        (Lsdb::DefaultTag(Some(0)), Category::Match, "0"),
    ] {
        let inputs = ospf_inputs(true, lsdb, &[1, 2, 3]);
        let base = assemble(inputs.clone());
        for device in ["r1", "r2", "r3"] {
            let rows = &base.ospf_guard[device];
            assert_eq!(rows.len(), 5);
            let row = rows
                .iter()
                .find(|r| r.lsa_type == LsaType::External)
                .unwrap();
            assert_eq!(row.key, "0.0.0.0/0 from 192.0.2.3");
            assert_eq!(row.category, category);
            assert!(!row.affects_spf());
            assert_eq!(
                row.built.as_deref(),
                Some("metric 1; metric_type 2; forwarding none; tag 0")
            );
            assert_eq!(
                row.collected,
                Some(format!(
                    "metric 1; metric_type 2; forwarding none; tag {tag}"
                ))
            );
            assert!(!row.built_spans.is_empty());
            assert_eq!(
                row.collected_spans,
                [SourceSpan::line(format!("{device}/ospf"), 104)]
            );
            if category == Category::Match {
                assert!(row.fields.is_empty());
            } else {
                assert_eq!(row.fields, ["tag"]);
            }
            assert_eq!(
                row.reason.as_deref(),
                (category == Category::NotComputed).then_some("unavailable LSA fields tag")
            );
            assert!(
                rows.iter()
                    .filter(|r| r.lsa_type != LsaType::External)
                    .all(|r| r.category == Category::Match)
            );
        }

        // The ASBR originates the default unconditionally. It has no exit of its own.
        for (t, expected) in [
            (twin(base), vec!["r1", "r3"]),
            (ospf_scenario(inputs, &down), vec!["r1", "r2", "r3"]),
        ] {
            let query = Query::path(&t, &packet).with_ingress("r1", "Ethernet1/3");
            let a = Executor::new(&t).run(&query).unwrap();
            let (devices, verdict) = path(&a);
            assert_eq!(devices, expected, "{lsdb:?} {:#?}", text(&a));
            assert_eq!(verdict, VerdictKind::Drop);
            assert_eq!(
                a.branches()
                    .next()
                    .unwrap()
                    .steps
                    .last()
                    .unwrap()
                    .reason
                    .code,
                rsim_core::ReasonCode::NoRoute
            );
            assert!(a.replies.is_empty());
        }
    }
}

fn check_database_disagreement(e: &Estate, lsdb: Lsdb) {
    use rsim_guard::ospf::Category;

    let (key, kind, category, line) = match lsdb {
        Lsdb::Differ => ("192.0.2.3", LsaType::Router, Category::Differ, 102),
        Lsdb::OnlyCollected => ("192.0.2.9", LsaType::Router, Category::OnlyCollected, 105),
        Lsdb::OnlyBuilt => ("198.51.100.8/30", LsaType::Network, Category::OnlyBuilt, 0),
        _ => unreachable!(),
    };
    for device in ["r1", "r2", "r3"] {
        let rows = &e.ospf_guard[device];
        assert_eq!(rows.len(), 5 + usize::from(lsdb == Lsdb::OnlyCollected));
        let disputed: Vec<_> = rows
            .iter()
            .filter(|row| row.category != Category::Match)
            .collect();
        let row = if lsdb == Lsdb::OnlyBuilt {
            // Without the network LSA the two routers can identify
            // the DR, but cannot resolve its address to the subnet.
            let [r2, r3, network] = disputed.as_slice() else {
                panic!("{rows:?}")
            };
            for (router, id, addr, source) in [
                (r2, "192.0.2.2", "198.51.100.9", 101),
                (r3, "192.0.2.3", "198.51.100.10", 102),
            ] {
                assert_eq!(
                    (router.key.as_str(), router.lsa_type, router.category),
                    (id, LsaType::Router, Category::Differ)
                );
                assert_eq!(router.fields, ["links"]);
                assert_eq!(
                    router.collected_spans,
                    [SourceSpan::line(format!("{device}/ospf"), source)]
                );
                assert!(
                    router
                        .built
                        .as_ref()
                        .unwrap()
                        .contains(&format!("transit 198.51.100.8/30 data {addr} metric 10"))
                );
                assert_eq!(
                    router
                        .built
                        .as_ref()
                        .unwrap()
                        .replace("transit 198.51.100.8/30", "transit dr 198.51.100.10"),
                    *router.collected.as_ref().unwrap()
                );
            }
            network
        } else {
            let [row] = disputed.as_slice() else {
                panic!("{rows:?}")
            };
            row
        };
        assert_eq!(
            (row.key.as_str(), row.lsa_type, row.category),
            (key, kind, category)
        );
        assert_eq!(
            (row.version, row.vrf.as_str(), row.area),
            (Version::V2, "default", Some(v4("0.0.0.0")))
        );
        assert!(row.affects_spf());
        assert_eq!(row.built.is_some(), lsdb != Lsdb::OnlyCollected);
        assert_eq!(row.collected.is_some(), lsdb != Lsdb::OnlyBuilt);
        if lsdb == Lsdb::Differ {
            assert_eq!(row.fields, ["links"]);
            for (value, metric) in [(&row.built, 10), (&row.collected, 20)] {
                assert!(
                    value
                        .as_ref()
                        .unwrap()
                        .contains(&format!("192.0.2.1 data 198.51.100.6 metric {metric}")),
                    "{row:?}"
                );
            }
        } else {
            assert!(row.fields.is_empty());
        }
        if lsdb == Lsdb::OnlyBuilt {
            assert!(row.collected_spans.is_empty());
        } else {
            assert_eq!(
                row.collected_spans,
                [SourceSpan::line(format!("{device}/ospf"), line)]
            );
        }
    }
}

fn check_ospf_detour(t: &Twin) {
    for dst in ["203.0.113.65", "203.0.113.74"] {
        let a = run(t, dst);
        assert_eq!(path(&a).0, ["r1", "r3", "r2"], "{:?}", text(&a));
        assert!(step(&a, "r1/route").contains("via 198.51.100.6 on Ethernet1/2"));
        assert!(step(&a, "r3/route").contains("via 198.51.100.9 on Ethernet1/2"));
        assert!(names_layer(&a, "layer 1: link-down r1:Ethernet1/1"));
        if dst.ends_with(".65") {
            assert!(
                matches!(a.verdict(), Some(rsim_core::Verdict::Deliver(rsim_core::Destination::Device(d))) if d.as_str()=="r2")
            );
        } else {
            assert_eq!(path(&a).1, VerdictKind::Unknown);
            assert_eq!(last_reason(&a), LAN_EGRESS);
        }
    }
}

#[test]
fn the_forward_detour_survives_a_reverse_metric_or_an_isolated_stub_router() {
    let down = [Layer::parse("link-down r1:Ethernet1/1").unwrap()];
    for lsdb in [Lsdb::Differ, Lsdb::OnlyCollected] {
        let inputs = ospf_inputs(true, lsdb, &[1, 2, 3]);
        check_database_disagreement(&assemble(inputs.clone()), lsdb);
        let t = ospf_scenario(inputs, &down);
        check_ospf_detour(&t);
        assert_eq!(path(&run(&t, "203.0.113.138")).0, ["r1", "r3"]);
    }
}

#[test]
fn the_detour_depends_on_the_missing_transit_network_lsa() {
    let down = [Layer::parse("link-down r1:Ethernet1/1").unwrap()];
    let inputs = ospf_inputs(true, Lsdb::OnlyBuilt, &[1, 2, 3]);
    check_database_disagreement(&assemble(inputs.clone()), Lsdb::OnlyBuilt);
    let t = ospf_scenario(inputs, &down);
    for dst in ["203.0.113.65", "203.0.113.74"] {
        let a = run(&t, dst);
        assert_eq!(
            path(&a),
            (vec!["r1".to_string()], VerdictKind::Unknown),
            "{:?}",
            text(&a)
        );
        let branch = a.branches().next().unwrap();
        let end = branch.steps.last().unwrap();
        assert_eq!(end.function.as_str(), "r1/route");
        assert_eq!(end.rib_guard, rsim_core::RibGuardFlag::NotChecked);
        assert!(last_reason(&a).contains(OSPF_DATABASE_DIFFERS));
    }
    assert_eq!(path(&run(&t, "203.0.113.138")).0, ["r1", "r3"]);
    // The disputed r2-r3 network is the only way past r3 after the cut.
    let complete = || ospf_inputs(true, Lsdb::Same, &[1, 2, 3]);
    check_ospf_detour(&ospf_scenario(complete(), &down));
    let lost = [
        down[0].clone(),
        Layer::parse("link-down r3:Ethernet1/2").unwrap(),
    ];
    let a = run(&ospf_scenario(complete(), &lost), "203.0.113.65");
    assert_eq!(
        path(&a),
        (vec!["r1".to_string(), "r3".to_string()], VerdictKind::Drop),
        "{:?}",
        text(&a)
    );
    let branch = a.branches().next().unwrap();
    let end = branch.steps.last().unwrap();
    assert_eq!(end.function.as_str(), "r3/route");
    assert_eq!(end.reason.code, rsim_core::ReasonCode::NoRoute);
}

/// A collected static route row of the VRF `default` of switch `device`.
fn static_row(
    device: &str,
    prefix: &str,
    hop: &str,
    interface: Option<&str>,
    distance: u8,
) -> RouteRow {
    RouteRow {
        vrf: "default".into(),
        prefix: prefix.into(),
        protocol: "static".into(),
        selected: true,
        next_hop: Some(hop.into()),
        interface: interface.map(Into::into),
        kind: None,
        active: None,
        span: row_span(device, "routes", "b1", 900),
        distance: Some(distance),
        metric: None,
    }
}

/// The collected route rows of switch `device` in `inputs`.
fn routes_of<'a>(inputs: &'a mut [Input], device: &str) -> &'a mut Vec<RouteRow> {
    inputs
        .iter_mut()
        .find_map(|i| match i {
            Input::Nxos {
                name, collected, ..
            } if name == device => Some(&mut collected.routes),
            _ => None,
        })
        .expect("the switch is in the inputs")
}

#[test]
fn a_recursive_seeded_static_route_whose_gateway_route_a_remote_layer_withdraws_is_unknown() {
    let all = [1, 2, 3];
    let with_static = |hop: &str, interface: Option<&str>| {
        let mut inputs = ospf_inputs(true, Lsdb::Same, &all);
        routes_of(&mut inputs, "r1").push(static_row("r1", "198.51.100.128/25", hop, interface, 1));
        inputs
    };
    let down = [Layer::parse("link-down r2:Ethernet1/3").unwrap()];
    let recursive = || with_static("203.0.113.74", None);
    let restored = ospf_scenario(recursive(), &[]);
    let active = run(&restored, "203.0.113.74");
    assert_eq!(path(&active).0, ["r1", "r2"]);
    assert_eq!(last_reason(&active), LAN_EGRESS);
    let t = ospf_scenario(recursive(), &down);
    let withdrawn = run(&t, "203.0.113.74");
    assert_ne!(path(&withdrawn).0, ["r1", "r2"]);
    assert!(!step(&withdrawn, "r1/route").contains("via 198.51.100.2 on Ethernet1/1"));
    let a = run(&t, "198.51.100.130");
    assert_eq!(
        path(&a),
        (vec!["r1".to_string()], VerdictKind::Unknown),
        "{:#?}",
        text(&a)
    );
    assert!(
        last_reason(&a).contains(SEED_GATEWAY_NOT_CONNECTED),
        "{:#?}",
        text(&a)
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
        "r1/route"
    );
    let connected = ospf_scenario(with_static("198.51.100.2", Some("Ethernet1/1")), &down);
    let known = run(&connected, "198.51.100.130");
    assert!(
        step(&known, "r1/route").contains("via 198.51.100.2 on Ethernet1/1"),
        "{:?}",
        text(&known)
    );
    step(&known, "r2/route");
    let repaired = run(&ospf_scenario(recursive(), &[]), "203.0.113.74");
    delta::same_path_without_replies(&active, &repaired);
}

#[test]
fn a_seeded_floating_static_route_does_not_hide_an_ospf_route_that_a_layer_adds() {
    let inputs = |distance| {
        let mut inputs = inputs_of(triangle::ospf_devices(true));
        routes_of(&mut inputs, "r1").push(static_row(
            "r1",
            "198.51.100.64/26",
            "198.51.100.6",
            Some("Ethernet1/2"),
            distance,
        ));
        for i in &mut inputs {
            if let Input::Nxos {
                name, collected, ..
            } = i
                && name == "r2"
            {
                collected.links.push(LinkRow {
                    interface: "Ethernet1/4".into(),
                    mac: Some(triangle::mac(2, 4).into()),
                    admin_up: None,
                    oper_state: None,
                    parent: None,
                    vlan: None,
                    span: row_span(name, "links", "b2", 9),
                });
            }
        }
        inputs
    };
    let base = twin(assemble(inputs(250)));
    let a = run(&base, "198.51.100.65");
    assert_eq!(path(&a).0, ["r1", "r3"], "{:#?}", text(&a));
    let layers = [merge(
        "r2",
        "interface Ethernet1/4\n  no switchport\n  ip address 198.51.100.65/26\n  ip ospf network point-to-point\n  ip ospf cost 5\n  ip router ospf 1 area 0.0.0.0\n  no shutdown\n",
    )];
    let t = ospf_scenario(inputs(250), &layers);
    let a = run(&t, "198.51.100.65");
    assert_eq!(
        path(&a),
        (vec!["r1".to_string()], VerdictKind::Unknown),
        "{:#?}",
        text(&a)
    );

    assert!(last_reason(&a).contains(GUARD_MISMATCH), "{:?}", text(&a));
    let end = *a.branches().next().unwrap().steps.last().unwrap();
    assert_eq!(end.function.as_str(), "r1/route");
    assert_eq!(end.rib_guard, rsim_core::RibGuardFlag::DiffersFromCollected);
    let preferred = run(&ospf_scenario(inputs(1), &layers), "198.51.100.65");
    assert_eq!(
        path(&preferred).0,
        ["r1", "r3", "r2"],
        "{:?}",
        text(&preferred)
    );
    assert_eq!(path(&preferred).1, VerdictKind::Deliver);
    assert!(step(&preferred, "r3/route").contains("via 198.51.100.9 on Ethernet1/2"));
    assert!(step(&preferred, "r1/route").contains("via 198.51.100.6 on Ethernet1/2"));
    let mut unseeded = inputs(250);
    routes_of(&mut unseeded, "r1").retain(|r| r.prefix.text() != "198.51.100.64/26");
    let learned = run(&ospf_scenario(unseeded, &layers), "198.51.100.65");
    assert_eq!(path(&learned).0, ["r1", "r2"], "{:?}", text(&learned));
    assert_eq!(path(&learned).1, VerdictKind::Deliver);
    assert!(step(&learned, "r1/route").contains("via 198.51.100.2 on Ethernet1/1"));
}

#[test]
fn a_disputed_reverse_metric_cannot_restore_either_severed_exit() {
    let down = [
        Layer::parse("link-down r1:Ethernet1/1").unwrap(),
        Layer::parse("link-down r1:Ethernet1/2").unwrap(),
    ];
    let inputs = ospf_inputs(true, Lsdb::Differ, &[1, 2, 3]);
    check_database_disagreement(&assemble(inputs.clone()), Lsdb::Differ);
    check_ospf_detour(&ospf_scenario(inputs.clone(), &down[..1]));
    let t = ospf_scenario(inputs, &down);
    for dst in ["203.0.113.65", "203.0.113.74"] {
        let a = run(&t, dst);
        assert_eq!(
            path(&a),
            (vec!["r1".to_string()], VerdictKind::Drop),
            "{:?}",
            text(&a)
        );
        let branch = a.branches().next().unwrap();
        let end = branch.steps.last().unwrap();
        assert_eq!(end.function.as_str(), "r1/route");
        assert_eq!(end.reason.code, rsim_core::ReasonCode::NoRoute);
        assert!(!last_reason(&a).contains(OSPF_DATABASE_DIFFERS));
    }
}

#[test]
fn the_collected_router_id_of_a_process_with_none_in_its_config_holds_in_a_scenario_with_no_source_layer_on_the_device()
 {
    let all = [1, 2, 3];
    let down = Layer::parse("link-down r1:Ethernet1/1").unwrap();
    let e = assemble(ospf_inputs(false, Lsdb::Same, &all));
    let rows = guard_rows(&e);
    assert_eq!(rows.len(), 15, "{rows:?}");
    assert!(all_match(&e), "{rows:?}");
    let test = |observed: &[usize], costs: &[u32], changed: &[&str], known: bool| {
        let mut layers = costs
            .iter()
            .map(|cost| {
                merge(
                    "r3",
                    &format!("interface Ethernet1/3\n    ip ospf cost {cost}\n"),
                )
            })
            .collect::<Vec<_>>();
        layers.push(down.clone());
        let estate = delta::assemble_scenario_with_changes(
            ospf_inputs(false, Lsdb::Same, observed),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &layers,
            changed,
        )
        .unwrap();
        let t = twin(estate);
        for dst in ["203.0.113.65", "203.0.113.74"] {
            let a = run(&t, dst);
            let case = format!("databases {observed:?}, r3 costs {costs:?}, destination {dst}");
            if known {
                assert_eq!(path(&a).0, ["r1", "r3", "r2"], "{case}: {:?}", text(&a));
                if dst.ends_with(".65") {
                    assert!(
                        matches!(a.verdict(), Some(rsim_core::Verdict::Deliver(rsim_core::Destination::Device(d))) if d.as_str()=="r2"),
                        "{case}: {:?}",
                        text(&a)
                    );
                } else {
                    assert_eq!(path(&a).1, VerdictKind::Unknown);
                    assert_eq!(last_reason(&a), LAN_EGRESS, "{case}");
                }
            } else {
                assert_eq!(
                    path(&a),
                    (vec!["r1".to_owned()], VerdictKind::Unknown),
                    "{case}: {:?}",
                    text(&a)
                );
                let branch = a.branches().next().unwrap();
                let end = branch.steps.last().unwrap();
                assert_eq!(end.function.as_str(), "r1/route", "{case}: {:?}", text(&a));
                assert!(
                    last_reason(&a).contains("of r3 has no known router ID"),
                    "{case}: {:?}",
                    text(&a)
                );
            }
        }
    };
    test(&all, &[], &[], true);
    test(&[1, 2], &[], &[], false);
    // Repeating the collected cost keeps the source and its observed
    // router ID. A real cost edit invalidates that observation until undo.
    test(&all, &[10], &[], true);
    test(&all, &[11], &["r3"], false);
    test(&all, &[11, 10], &[], true);
    test(&all, &[], &[], true);
}

/// The triangle with the link of r1 and r2 on the routed `port-channel1`
/// of each switch, whose members are `Ethernet1/<m>` for each `m` of
/// `members`. The address, the OSPF lines and the collected rows of
/// `Ethernet1/1` move to the port channel.
fn lag_inputs(members: &[usize]) -> Vec<Input> {
    let mut devices = triangle::devices(false);
    for (n, d) in devices.iter_mut().enumerate().take(2) {
        let n = n + 1;
        let far = 3 - n;
        d.config = d
            .config
            .replacen("interface Ethernet1/1\n", "interface port-channel1\n", 1);
        for m in members {
            d.config.push_str(&format!(
                "interface Ethernet1/{m}\n  no switchport\n  channel-group 1\n  no shutdown\n"
            ));
            if *m != 1 {
                let row = format!(
                    r#"{{"l_port_id":"Eth1/{m}","sys_name":"r{far}","chassis_id":"0000.5e00.53{far}0","port_id":"Ethernet1/{m}"}}"#
                );
                d.lldp = d.lldp.replacen("]}}", &format!(",{row}]}}}}"), 1);
                d.links
                    .push((format!("Ethernet1/{m}"), triangle::mac(n, *m)));
            }
        }
        d.links.push(("port-channel1".into(), triangle::mac(n, 1)));
        for r in &mut d.routes {
            if r.3.as_deref() == Some("Ethernet1/1") {
                r.3 = Some("port-channel1".into());
            }
        }
        for a in &mut d.arp {
            if a.0 == "Ethernet1/1" {
                a.0 = "port-channel1".into();
            }
        }
    }
    inputs_of(devices)
}

// A configured bundle with two cables does not say which member was
// forwarding. Hold the physical pairing fixed when varying eligibility.
fn observed_pair(survivor: char) -> Vec<Input> {
    let mut inputs = lag_inputs(&[1, 4]);
    for input in inputs.iter_mut().take(2) {
        let Input::Nxos { name, sections, .. } = input else {
            unreachable!()
        };
        let report = format!(
            "Group Port-       Type     Protocol  Member Ports\n      Channel\n\
             --------------------------------------------------------------------------------\n\
             1     Po1(RU)     Eth      NONE      Eth1/1({survivor})    Eth1/4(P)\n"
        );
        sections.insert(
            "bundle_members".into(),
            (report.into_bytes(), format!("{name}/bundle_members")),
        );
    }
    inputs
}

fn lag_scenario(members: &[usize], down: &str) -> Twin {
    twin(
        assemble_scenario(
            lag_inputs(members),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &layers(&[down]),
        )
        .expect("the scenario builds"),
    )
}

#[test]
fn a_link_down_on_the_one_member_of_a_port_channel_takes_down_the_channel_and_its_far_end() {
    crate::cases::check!(
        a_link_down_on_the_one_member_of_a_port_channel_takes_down_the_channel_and_its_far_end_case,
        the_build_on_a_held_base_lowers_again_each_end_of_a_link_down_on_a_member_port,
    );
}

fn a_link_down_on_the_one_member_of_a_port_channel_takes_down_the_channel_and_its_far_end_case() {
    let base = twin(assemble(lag_inputs(&[1])));
    let a = run(&base, "203.0.113.74");
    assert_eq!(path(&a).0, ["r1", "r2"], "{:#?}", text(&a));
    assert_eq!(last_reason(&a), LAN_EGRESS, "{:#?}", text(&a));

    let t = lag_scenario(&[1], "r1:Ethernet1/1");
    let a = run(&t, "203.0.113.74");
    assert_eq!(path(&a).0, ["r1", "r3", "r2"], "{:#?}", text(&a));
    assert_eq!(last_reason(&a), LAN_EGRESS, "{:#?}", text(&a));
    // The far end of the port channel is down too.
    let back = run_from(&t, "r2", "203.0.113.74", "203.0.113.10");
    assert_eq!(path(&back).0, ["r2", "r3", "r1"], "{:#?}", text(&back));
}

#[test]
fn a_link_down_on_one_of_2_members_of_a_port_channel_keeps_the_channel_up_with_default_min_links() {
    for (flag, expected) in [
        ('P', vec!["r1", "r2"]),
        ('D', vec!["r1", "r3", "r2"]),
        ('P', vec!["r1", "r2"]),
    ] {
        let inputs = observed_pair(flag);
        // Ethernet1/4 is still active, so the base is identical in each run.
        let base = twin(assemble(inputs.clone()));
        let a = run(&base, "203.0.113.74");
        assert_eq!(path(&a).0, ["r1", "r2"], "{:#?}", text(&a));
        for cut in ["r1:Ethernet1/4", "r2:Ethernet1/4"] {
            let (after, reused) = delta::held_scenario(
                inputs.clone(),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &layers(&[cut]),
            )
            .unwrap();
            assert!(reused.is_some());
            let t = twin(after);
            let host = run(&t, "203.0.113.74");
            assert_eq!(path(&host).0, expected, "{:#?}", text(&host));
            assert_eq!(last_reason(&host), LAN_EGRESS);
            let local = run(&t, "203.0.113.65");
            assert_eq!(path(&local).0, expected);
            assert_eq!(path(&local).1, VerdictKind::Deliver);
            let back = run_from(&t, "r2", "203.0.113.74", "203.0.113.1");
            assert_eq!(
                path(&back).0,
                expected.iter().rev().copied().collect::<Vec<_>>()
            );
            assert_eq!(path(&back).1, VerdictKind::Deliver);
            assert_eq!(path(&run(&t, "203.0.113.129")).0, ["r1", "r3"]);
        }
    }
    // Same cables and aggregate, but the operational read is missing.
    // The .74 LAN has no final attachment and neither path proves delivery.
    let omitted = lag_scenario(&[1, 4], "r1:Ethernet1/4");
    let host = run(&omitted, "203.0.113.74");
    let mut exits = Vec::new();
    for branch in host.branches() {
        assert_eq!(
            branch.verdict.kind(),
            VerdictKind::Unknown,
            "{:#?}",
            text(&host)
        );
        assert_eq!(branch.steps.last().unwrap().reason.detail, LAN_EGRESS);
        exits.push(member_routes::routers(&branch));
    }
    exits.sort();
    assert_eq!(exits, [vec!["r1", "r2"], vec!["r1", "r3", "r2"]]);
    assert_eq!(path(&run(&omitted, "203.0.113.129")).0, ["r1", "r3"]);
}

#[test]
fn one_member_loss_invalidates_a_bandwidth_based_ospf_cost() {
    let mut inputs = observed_pair('P');
    for input in inputs.iter_mut().take(2) {
        let Input::Nxos {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        *config = std::str::from_utf8(config)
            .unwrap()
            .replacen("  ip ospf cost 10\n", "", 1)
            .into_bytes();
        let row = serde_json::json!({"TABLE_interface":{"ROW_interface":[
            {"interface":"port-channel1","svi_bw":4_000_000,"state":"up","admin_state":"up"}
        ]}});
        sections.insert(
            "interfaces".into(),
            (row.to_string().into_bytes(), format!("{name}/interfaces")),
        );
    }
    assert_eq!(
        path(&run(&twin(assemble(inputs.clone())), "203.0.113.74")).0,
        ["r1", "r2"]
    );
    let after = assemble_scenario(
        inputs.clone(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &layers(&["r1:Ethernet1/4"]),
    )
    .unwrap();
    let uncertain = twin(after);
    let answer = run(&uncertain, "203.0.113.74");
    assert_eq!(
        path(&answer).1,
        VerdictKind::Unknown,
        "{:#?}",
        text(&answer)
    );
    let reason = last_reason(&answer);
    assert!(
        reason.contains("port channel port-channel1: automatic OSPF cost unknown after member loss: remaining bandwidth not known"),
        "{:?}",
        text(&answer)
    );
    let peer = run(&uncertain, "198.51.100.2");
    assert_eq!(path(&peer).0, ["r1", "r2"], "{:?}", text(&peer));
    assert_eq!(path(&peer).1, VerdictKind::Deliver);
    let local = run_from(&uncertain, "r2", "203.0.113.74", "203.0.113.65");
    assert_eq!(path(&local).0, ["r2"]);
    assert_eq!(path(&local).1, VerdictKind::Deliver);
    // Keep the 4 Gb/s total. At the 40 Gb/s reference a surviving
    // 1 Gb/s member costs 40, a 3 Gb/s one costs 13, via r3 costs 20.
    for (survivor, expected) in [
        (1_000_000, vec!["r1", "r3", "r2"]),
        (3_000_000, vec!["r1", "r2"]),
    ] {
        let mut complete = inputs.clone();
        for input in complete.iter_mut().take(2) {
            let Input::Nxos { sections, .. } = input else {
                unreachable!()
            };
            let rows = serde_json::json!({"TABLE_interface":{"ROW_interface":[
                {"interface":"port-channel1","eth_bw":4_000_000,"state":"up","admin_state":"up"},
                {"interface":"Ethernet1/1","eth_bw":survivor,"state":"up","admin_state":"up"},
                {"interface":"Ethernet1/4","eth_bw":4_000_000-survivor,"state":"up","admin_state":"up"}
            ]}});
            sections.get_mut("interfaces").unwrap().0 = rows.to_string().into_bytes();
        }
        let fixed = ospf_scenario(complete, &layers(&["r1:Ethernet1/4"]));
        let answer = run(&fixed, "203.0.113.65");
        assert_eq!(path(&answer).0, expected, "{survivor} {:?}", text(&answer));
        assert_eq!(path(&answer).1, VerdictKind::Deliver);
    }
}

#[test]
fn a_reduced_channel_cannot_beat_a_shorter_ospf_path_for_any_positive_cost() {
    let check = |t: &Twin| {
        let route = t
            .functions()
            .find_map(|f| {
                let any: &dyn std::any::Any = f.as_ref();
                let lookup = any.downcast_ref::<rsim_functions::RouteLookup>()?;
                if lookup.meta.device.as_str() != "r1" {
                    return None;
                }
                lookup
                    .tables
                    .get(&rsim_core::VrfId::new("default"))?
                    .get(&"203.0.113.128/26".parse().unwrap())
            })
            .unwrap();
        assert_eq!(route.kind.name(), "ospf");
        assert_eq!(route.unknown_reason(), None);
        let [hop] = route.next_hops() else {
            panic!("{route:?}")
        };
        assert_eq!(hop.gateway, Some(ip("198.51.100.6")));
        assert_eq!(hop.interface.as_str(), "Ethernet1/2");
        // r1-r3 costs 10. r1-r2-r3 costs at least 1 + 10.
        let local = run(t, "203.0.113.129");
        assert_eq!(path(&local).0, ["r1", "r3"]);
        assert_eq!(path(&local).1, VerdictKind::Deliver, "{:?}", text(&local));
        let host = run(t, "203.0.113.138");
        assert_eq!(path(&host).0, ["r1", "r3"]);
        assert_eq!(last_reason(&host), LAN_EGRESS);
        let back = run_from(t, "r3", "203.0.113.138", "203.0.113.1");
        assert_eq!(path(&back).0, ["r3", "r1"]);
        assert_eq!(path(&back).1, VerdictKind::Deliver, "{:?}", text(&back));
    };
    for explicit in [false, true] {
        let mut inputs = observed_pair('P');
        for input in inputs.iter_mut().take(2) {
            let Input::Nxos {
                name,
                config,
                sections,
                ..
            } = input
            else {
                unreachable!()
            };
            // Two 10 Gbit/s links at a 200 Gbit/s reference give a
            // starting cost of 10, matching the explicit control.
            let mut cfg = std::str::from_utf8(config)
                .unwrap()
                .replace("feature ospf\n", "feature ospf\nfeature lldp\n")
                .replace(
                    "\nrouter ospf 1\n",
                    "\nrouter ospf 1\n  auto-cost reference-bandwidth 200 Gbps\n",
                );
            if !explicit {
                cfg = cfg.replacen("  ip ospf cost 10\n", "", 1);
            }
            *config = cfg.into_bytes();
            let row = serde_json::json!({"TABLE_interface":{"ROW_interface":[
                {"interface":"port-channel1","eth_bw":20_000_000,"state":"up","admin_state":"up"}
            ]}});
            sections.insert(
                "interfaces".into(),
                (row.to_string().into_bytes(), format!("{name}/interfaces")),
            );
        }
        let base = assemble(inputs.clone());
        let row = base.guard["r1"]
            .iter()
            .find(|r| r.prefix.to_string() == "203.0.113.128/26")
            .unwrap();
        assert_eq!(row.category, rsim_guard::Category::Match);
        check(&twin(base));
        for end in ["r1:Ethernet1/4", "r2:Ethernet1/4"] {
            let (e, reused) = delta::held_scenario(
                inputs.clone(),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &layers(&[end]),
            )
            .unwrap();
            assert!(reused.is_some());
            let t = twin(e);
            check(&t);
            let affected = run(&t, "203.0.113.65");
            let expected = if explicit {
                VerdictKind::Deliver
            } else {
                VerdictKind::Unknown
            };
            assert_eq!(path(&affected).1, expected, "{:?}", text(&affected));
        }
        check(&twin(assemble(inputs)));
    }
}

#[test]
fn an_added_link_between_sub_interfaces_resolves_the_next_hop_on_the_sub_interface_of_its_vlan() {
    // The sub-interface Ethernet1/4.100 carries the VLAN 10. The static
    // route of r1 to the LAN of r2 goes over it.
    let sub = |device: &str, parent: &str, address: &str, extra: &str| {
        merge(
            device,
            &format!(
                "interface Ethernet1/4\n  no switchport\n  ip address {parent}/30\n  no shutdown\ninterface Ethernet1/4.100\n  encapsulation dot1q 10\n  ip address {address}/30\n  no shutdown\n{extra}"
            ),
        )
    };
    let layers = [
        sub(
            "r1",
            "198.51.100.21",
            "198.51.100.13",
            "ip route 203.0.113.64/26 198.51.100.14\n",
        ),
        sub("r2", "198.51.100.22", "198.51.100.14", ""),
        Layer::parse("link-add r1:Ethernet1/4 r2:Ethernet1/4").unwrap(),
    ];
    let t = twin(build_layers(&layers).expect("the scenario builds"));
    let a = run(&t, "203.0.113.74");
    let route = step(&a, "r1/route");
    assert!(
        route.contains("via 198.51.100.14 on Ethernet1/4.100"),
        "{route}"
    );
    let branches: Vec<_> = a.branches().collect();
    let nh = branches[0]
        .steps
        .iter()
        .find(|s| s.function.to_string() == "r1/nexthop")
        .expect("r1/nexthop step");
    assert_eq!(
        nh.assumption.as_deref(),
        Some(SUB_INTERFACE_ASSUMPTION.as_str()),
        "{:#?}",
        text(&a)
    );
    assert_eq!(
        sub_path(&a),
        (
            vec!["r1".to_string(), "r2".to_string()],
            VerdictKind::Unknown,
            LAN_EGRESS.to_string(),
            Some(SUB_INTERFACE_ASSUMPTION.clone())
        ),
        "{:#?}",
        text(&a)
    );
}

/// The assumption of a synthesized neighbour of an added link between
/// sub-interfaces with no collected row.
static SUB_INTERFACE_ASSUMPTION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "{}; {}",
        rsim_ingest::scenario::ADDED_LINK_ARP_ASSUMPTION,
        rsim_ingest::scenario::ADDED_SUB_INTERFACE_MAC_ASSUMPTION
    )
});

/// The path of `a` with its verdict, the reason of its last step and the
/// assumption of the step `r1/nexthop` of its first branch.
fn sub_path(a: &Answer) -> (Vec<String>, VerdictKind, String, Option<String>) {
    let (devices, verdict) = path(a);
    let nh = a.branches().next().and_then(|b| {
        b.steps
            .iter()
            .find(|s| s.function.to_string() == "r1/nexthop")
            .and_then(|s| s.assumption.clone())
    });
    (devices, verdict, last_reason(a), nh)
}

/// The routed port `Ethernet1/4` of r1 or r2 with an address of
/// 198.51.100.20/30, and its sub-interface `Ethernet1/4.100` of the VLAN 10
/// in OSPF area 0 with an address of 198.51.100.12/30, the lines `lines`
/// and the OSPF cost `cost`.
fn ospf_sub(device: &str, parent: &str, address: &str, lines: &str, cost: u32) -> Layer {
    merge(
        device,
        &format!(
            "interface Ethernet1/4\n  no switchport\n  ip address {parent}/30\n  no shutdown\ninterface Ethernet1/4.100\n  encapsulation dot1q 10\n  ip address {address}/30\n{lines}  ip ospf cost {cost}\n  ip router ospf 1 area 0.0.0.0\n  no shutdown\n"
        ),
    )
}

const P2P: &str = "  ip ospf network point-to-point\n";

const MTU_1500: &str = "  mtu 1500\n";

#[test]
fn an_added_link_between_ospf_sub_interfaces_carries_the_ospf_routes() {
    let layers = [
        ospf_sub(
            "r1",
            "198.51.100.21",
            "198.51.100.13",
            &[P2P, MTU_1500].concat(),
            5,
        ),
        ospf_sub(
            "r2",
            "198.51.100.22",
            "198.51.100.14",
            &[P2P, MTU_1500].concat(),
            5,
        ),
        Layer::parse("link-add r1:Ethernet1/4 r2:Ethernet1/4").unwrap(),
    ];
    let e = build_layers(&layers).expect("the scenario builds");
    use rsim_ingest::scenario::ImpactDomain;
    assert_eq!(e.previews.len(), 2, "{:?}", e.previews);
    for (p, (layer, device)) in e.previews.iter().zip([(1, "r1"), (2, "r2")]) {
        assert_eq!((p.layer, p.device.as_str()), (layer, device));
        assert!(
            p.stanzas_added
                .iter()
                .any(|path| path == &["interface Ethernet1/4.100"]),
            "{p:?}"
        );
        for domain in [
            ImpactDomain::Igp,
            ImpactDomain::LinkAttributes,
            ImpactDomain::L2Topology,
        ] {
            assert!(p.impact_domains.contains(&domain), "{p:?}");
        }
        assert!(
            !p.impact_domains
                .contains(&rsim_ingest::scenario::ImpactDomain::Filter),
            "{p:#?}"
        );
    }
    let t = twin(e);
    // The new link has the cost 5, and the link of the base the cost 10.
    let a = run(&t, "203.0.113.74");
    let route = step(&a, "r1/route");
    assert!(
        route.contains("via 198.51.100.14 on Ethernet1/4.100"),
        "{route}"
    );
    assert_eq!(
        sub_path(&a),
        (
            vec!["r1".to_string(), "r2".to_string()],
            VerdictKind::Unknown,
            LAN_EGRESS.to_string(),
            Some(SUB_INTERFACE_ASSUMPTION.clone())
        ),
        "{:#?}",
        text(&a)
    );

    let branch = a.branches().next().unwrap();
    let wire = branch
        .steps
        .iter()
        .find(|step| {
            step.function.as_str().starts_with("r1/")
                && step.output.witness().unwrap().current.vlan == rsim_core::FieldValue::Known(10)
        })
        .expect("802.1Q tag 10 on the wire");
    assert_eq!(
        wire.output.witness().unwrap().current.inner_vlan,
        rsim_core::FieldValue::Absent
    );
    assert_eq!(
        branch.packets.witness().unwrap().current.vlan,
        rsim_core::FieldValue::Absent
    );
}

#[test]
fn an_added_link_between_ospf_sub_interfaces_of_2_network_types_is_a_gap_of_its_adjacency() {
    let layers = [
        ospf_sub(
            "r1",
            "198.51.100.21",
            "198.51.100.13",
            &[P2P, MTU_1500].concat(),
            15,
        ),
        ospf_sub(
            "r2",
            "198.51.100.22",
            "198.51.100.14",
            &["  ip ospf network broadcast\n", MTU_1500].concat(),
            15,
        ),
        Layer::parse("link-add r1:Ethernet1/4 r2:Ethernet1/4").unwrap(),
    ];
    let t = twin(build_layers(&layers).expect("the scenario builds"));
    // A path of r1 over the new link costs 15, more than the path of cost 10
    // of the base to r2, so the route of r1 to the LAN of r2 stays.
    let a = run(&t, "203.0.113.74");
    let lines = text(&a);
    assert!(
        a.branches()
            .all(|b| b.verdict.kind() == VerdictKind::Unknown),
        "{lines:#?}"
    );
    assert_eq!(
        path(&a),
        (
            vec!["r1".to_string(), "r2".to_string()],
            VerdictKind::Unknown
        ),
        "{lines:#?}"
    );
    assert_eq!(last_reason(&a), LAN_EGRESS, "{lines:#?}");
    assert!(
        lines.iter().all(|s| !s.contains(
            "the network types differ on the added link of r1 Ethernet1/4.100 and r2 Ethernet1/4.100, and the adjacency is not known"
        )),
        "{lines:#?}"
    );
    assert!(
        lines
            .iter()
            .all(|s| !s.contains("router LSA of the calculating router")),
        "{lines:#?}"
    );
    // A path of r3 over the new link costs at least 25, and the path to the
    // LAN of r1 costs 20.
    let back = run_from(&t, "r3", "203.0.113.138", "203.0.113.10");
    assert_eq!(path(&back).0, ["r3", "r1"], "{:#?}", text(&back));
    assert_eq!(last_reason(&back), LAN_EGRESS, "{:#?}", text(&back));

    let route = step(&a, "r1/route");
    assert!(route.contains("via 198.51.100.2 on Ethernet1/1"), "{route}");
    step(&a, "r1/out/Ethernet1/1");
    assert!(a.branches().flat_map(|b| b.steps).all(|s| {
        s.assumption
            .as_ref()
            .is_none_or(|a| !a.contains(rsim_ingest::scenario::ADDED_LINK_ARP_ASSUMPTION))
    }));
    assert!(step(&back, "r3/route").contains("via 198.51.100.5 on Ethernet1/1"));
}

/// The twin of an added link between the OSPF sub-interfaces of r1 and r2
/// with the point-to-point network type, the OSPF cost `cost` and the
/// lines `r1` and `r2`.
fn sub_link(r1: &str, r2: &str, cost: u32) -> Twin {
    let layers = [
        ospf_sub(
            "r1",
            "198.51.100.21",
            "198.51.100.13",
            &[P2P, r1].concat(),
            cost,
        ),
        ospf_sub(
            "r2",
            "198.51.100.22",
            "198.51.100.14",
            &[P2P, r2].concat(),
            cost,
        ),
        Layer::parse("link-add r1:Ethernet1/4 r2:Ethernet1/4").unwrap(),
    ];
    twin(build_layers(&layers).expect("the scenario builds"))
}

fn an_added_link_whose_smaller_mtu_end_has_no_mtu_ignore_keeps_the_path_of_the_base() {
    let t = sub_link(MTU_1500, "  mtu 9000\n", 5);
    let a = run(&t, "203.0.113.74");
    let route = step(&a, "r1/route");
    assert!(!route.contains("Ethernet1/4.100"), "{route}");
    assert_eq!(path(&a).0, ["r1", "r2"], "{:#?}", text(&a));
    assert_eq!(last_reason(&a), LAN_EGRESS, "{:#?}", text(&a));

    assert!(route.contains("via 198.51.100.2 on Ethernet1/1"), "{route}");
    step(&a, "r1/out/Ethernet1/1");
}

#[test]
fn an_added_link_whose_smaller_mtu_end_has_mtu_ignore_carries_the_ospf_routes() {
    crate::cases::check!(
        an_added_link_whose_smaller_mtu_end_has_mtu_ignore_carries_the_ospf_routes_case,
        an_added_link_whose_smaller_mtu_end_has_no_mtu_ignore_keeps_the_path_of_the_base,
    );
}

fn an_added_link_whose_smaller_mtu_end_has_mtu_ignore_carries_the_ospf_routes_case() {
    let t = sub_link("  mtu 1500\n  ip ospf mtu-ignore\n", "  mtu 9000\n", 5);
    let a = run(&t, "203.0.113.74");
    let route = step(&a, "r1/route");
    assert!(
        route.contains("via 198.51.100.14 on Ethernet1/4.100"),
        "{route}"
    );
    assert_eq!(
        sub_path(&a),
        (
            vec!["r1".to_string(), "r2".to_string()],
            VerdictKind::Unknown,
            LAN_EGRESS.to_string(),
            Some(SUB_INTERFACE_ASSUMPTION.clone())
        ),
        "{:#?}",
        text(&a)
    );
}

#[test]
fn an_added_link_with_an_mtu_that_is_not_known_is_a_gap_of_its_adjacency() {
    let t = sub_link(MTU_1500, "", 15);
    // A path of r1 over the new link costs 15, more than the path of cost 10
    // of the base to r2, so the route of r1 to the LAN of r2 stays.
    let a = run(&t, "203.0.113.74");
    let lines = text(&a);
    assert!(
        a.branches()
            .all(|b| b.verdict.kind() == VerdictKind::Unknown),
        "{lines:#?}"
    );
    assert_eq!(
        path(&a),
        (
            vec!["r1".to_string(), "r2".to_string()],
            VerdictKind::Unknown
        ),
        "{lines:#?}"
    );
    assert_eq!(last_reason(&a), LAN_EGRESS, "{lines:#?}");
    assert!(
        lines.iter().all(|s| !s.contains(
            "the MTU of r2 Ethernet1/4.100 is not known on the added link of r1 Ethernet1/4.100 and r2 Ethernet1/4.100, and the adjacency is not known"
        )),
        "{lines:#?}"
    );
    // A path of r3 over the new link costs at least 25, and the path to the
    // LAN of r1 costs 20.
    let back = run_from(&t, "r3", "203.0.113.138", "203.0.113.10");
    assert_eq!(path(&back).0, ["r3", "r1"], "{:#?}", text(&back));
    assert_eq!(last_reason(&back), LAN_EGRESS, "{:#?}", text(&back));

    let route = step(&a, "r1/route");
    assert!(route.contains("via 198.51.100.2 on Ethernet1/1"), "{route}");
    step(&a, "r1/out/Ethernet1/1");
    assert!(a.branches().flat_map(|b| b.steps).all(|s| {
        s.assumption
            .as_ref()
            .is_none_or(|a| !a.contains(rsim_ingest::scenario::ADDED_LINK_ARP_ASSUMPTION))
    }));
    assert!(step(&back, "r3/route").contains("via 198.51.100.5 on Ethernet1/1"));
}

#[test]
fn a_link_override_on_both_ends_of_a_point_to_point_ospf_link_keeps_the_path() {
    let layers = [Layer::parse("link-override r1:Ethernet1/1 mtu 1400").unwrap()];
    let t = twin(build_layers(&layers).expect("the scenario builds"));
    let a = run(&t, "203.0.113.74");
    assert_eq!(path(&a).0, ["r1", "r2"], "{:#?}", text(&a));
    assert_eq!(last_reason(&a), LAN_EGRESS, "{:#?}", text(&a));

    for (device, src, dst) in [
        ("r1", "203.0.113.10", "203.0.113.65"),
        ("r2", "203.0.113.74", "203.0.113.1"),
    ] {
        let local = run_from(&t, device, src, dst);
        assert_eq!(path(&local).1, VerdictKind::Deliver);
        let b = local.branches().next().unwrap();
        let limit = b.mtu.as_ref().unwrap().all();
        assert_eq!(
            limit,
            rsim_core::MtuBound {
                bytes: Some(1400),
                upper_bound: false
            }
        );
        assert_eq!(limit.fits(1399), Some(true));
        assert_eq!(limit.fits(1400), Some(true));
        assert_eq!(limit.fits(1401), Some(false));
        let link = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == format!("{device}/out/Ethernet1/1"))
            .unwrap();
        assert_eq!(link.mtu, Some(rsim_core::MtuCondition::Link(Some(1400))));
    }
}

fn the_build_on_a_held_base_lowers_again_each_switch_of_an_add_layer() {
    let layers = vec![
        free_port("r2", "198.51.100.17"),
        r4(),
        Layer::parse("link-add r2:Ethernet1/4 r4:Ethernet1/1").unwrap(),
    ];
    let (_, reused) = delta::held_scenario(
        inputs_with_free_ports(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &layers,
    )
    .expect("the scenario builds");
    let reused = reused.expect("the twin of the snapshot builds");
    for d in ["r2", "r4"] {
        assert!(!reused.lowered.contains(d), "{d}: {reused:?}");
        assert!(!reused.summaries.contains(d), "{d}: {reused:?}");
    }
    assert_eq!(reused.ospf, 0, "{reused:?}");
    assert_eq!(reused.bgp, 0, "{reused:?}");
}

#[test]
fn the_build_on_a_held_base_lowers_again_the_summary_of_an_end_of_an_added_link() {
    let mut inputs = inputs_with_free_ports();
    for i in &mut inputs {
        if let Input::Nxos { name, config, .. } = i
            && name == "r1"
        {
            config.extend_from_slice(
                b"interface Ethernet1/4\n  no switchport\n  ip address 198.51.100.21/30\n  no shutdown\ninterface Ethernet1/4.100\n  encapsulation dot1q 10\n  ip address 198.51.100.13/30\n  no shutdown\n",
            );
        }
    }
    let layers = [
        merge(
            "r2",
            "interface Ethernet1/4\n  no switchport\n  ip address 198.51.100.22/30\n  no shutdown\ninterface Ethernet1/4.100\n  encapsulation dot1q 10\n  ip address 198.51.100.14/30\n  no shutdown\n",
        ),
        Layer::parse("link-add r1:Ethernet1/4 r2:Ethernet1/4").unwrap(),
    ];
    let (_, reused) = delta::held_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &layers)
        .expect("the scenario builds");
    let reused = reused.expect("the twin of the snapshot builds");
    assert!(reused.parsed.contains("r1"), "{reused:?}");
    assert!(!reused.summaries.contains("r1"), "{reused:?}");
}

fn the_build_on_a_held_base_lowers_again_each_end_of_a_link_down_on_a_member_port() {
    let layers = layers(&["r1:Ethernet1/1"]);
    let (_, reused) = delta::held_scenario(
        lag_inputs(&[1]),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &layers,
    )
    .expect("the scenario builds");
    let reused = reused.expect("the twin of the snapshot builds");
    for d in ["r1", "r2"] {
        assert!(!reused.lowered.contains(d), "{d}: {reused:?}");
    }
    assert_eq!(reused.ospf, 0, "{reused:?}");
    assert_eq!(reused.bgp, 0, "{reused:?}");
}

mod fib {
    use super::*;
    use rsim_guard::Category;

    const LAN: &str = "interface Ethernet1/3\n  no switchport\n  ip address 192.0.2.1/26\n  ipv6 address 2001:db8:20::1/64\n  no shutdown\n";
    const DROP: &str = "ip route 192.0.2.5/32 Null0";

    fn row(p: &str, proto: &str, iface: &str) -> RouteRow {
        RouteRow {
            vrf: "default".into(),
            prefix: p.into(),
            protocol: proto.into(),
            selected: true,
            next_hop: None,
            interface: Some(iface.into()),
            kind: None,
            active: None,
            span: row_span("r1", "routes", "b1", 0),
            distance: Some(if proto == "static" { 1 } else { 0 }),
            metric: None,
        }
    }

    fn leaf(extra: &str, mut routes: Vec<RouteRow>) -> Vec<Input> {
        let mut sections = BTreeMap::new();
        if routes.iter().any(|r| r.prefix.text().contains(':')) {
            sections.insert("rib_ipv6".into(), (b"{}".to_vec(), "r1/rib_ipv6".into()));
        }
        for (index, r) in routes.iter_mut().enumerate() {
            r.span = row_span("r1", "routes", "b1", index as u64);
        }
        let collected = Collected {
            routes,
            neighbours: vec![NeighbourRow {
                interface: "Ethernet1/3".into(),
                ip: "192.0.2.5".into(),
                mac: Some("00:00:5e:00:53:55".into()),
                state: Some("REACHABLE".into()),
                span: row_span("r1", "neighbours", "b3", 1),
            }],
            ..Default::default()
        };
        vec![Input::Nxos {
            name: "r1".into(),
            file: "r1/config".into(),
            config: format!("{LAN}{extra}\n").into_bytes(),
            collected,
            sections,
        }]
    }

    fn delete(line: &str) -> Layer {
        Layer::Source(SourcePatch::PatchStanza {
            device: "r1".into(),
            section: "config".into(),
            path: vec![Step::new(line)],
            op: StanzaOp::Delete,
        })
    }

    fn lookup(t: &Twin, dst: &str) -> Answer {
        let src = if dst.contains(':') {
            "2001:db8:20::2"
        } else if dst.starts_with("203.") {
            "203.0.113.10"
        } else {
            "192.0.2.2"
        };
        let h = Header::request(ip(src), ip(dst), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(22);
        Executor::new(t)
            .run(&Query::path(t, &h).with_ingress("r1", "Ethernet1/3"))
            .unwrap()
    }

    fn changed(inputs: Vec<Input>, layers: &[Layer], dst: &str) -> Answer {
        use rsim_ingest::estate;
        let sessions = BTreeMap::new();
        let hashes = BTreeMap::new();
        let snapshot = twin(assemble(inputs.clone()));
        let base = estate::assemble_base(inputs.clone(), &sessions, &snapshot).unwrap();
        let fresh = estate::assemble_scenario(inputs.clone(), &sessions, &hashes, layers).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &snapshot, inputs, &sessions, &hashes, layers)
                .unwrap();
        let held = delta::same(&fresh, &held, &snapshot).unwrap();
        let fresh = twin(fresh);
        let answer = lookup(&fresh, dst);
        delta::same_path(&answer, &lookup(&held, dst));
        let set = Executor::new(&fresh)
            .run(&Query::set(answer.input.clone()).with_ingress("r1", "Ethernet1/3"))
            .unwrap();
        assert_eq!(answer.summary, set.summary);
        answer
    }

    #[test]
    fn observed_host_survives_local_synthesis() {
        for proto in ["direct", "local", ""] {
            let mut rows = vec![row("192.0.2.0/26", "direct", "Ethernet1/3")];
            if !proto.is_empty() {
                rows.push(row("192.0.2.1/32", proto, "Ethernet1/1"));
            }
            let e = assemble(leaf(
                "interface Ethernet1/1\n  no switchport\n  ip address 198.51.100.1/32\n  no shutdown",
                rows,
            ));
            let rows = &e.guard["r1"];
            if proto.is_empty() {
                assert_eq!(rows.len(), 1);
                continue;
            }
            let host = rows
                .iter()
                .find(|r| r.prefix.to_string() == "192.0.2.1/32")
                .unwrap();
            if proto == "local" {
                assert_eq!(host.category, Category::Match);
                continue;
            }
            assert_eq!(host.fields, ["kind", "next_hops"], "{rows:?}");
            assert_eq!(host.category, Category::Differ);
            assert!(host.spans.iter().any(|s| s.file.contains("routes")));
            assert!(host.spans.iter().any(|s| s.file.contains("config")));
            assert_eq!(rsim_guard::Counts::of(rows).rate(), Some(50.0));
            assert_eq!(rows.len(), 2);
            let a = lookup(&twin(e), "192.0.2.1");
            assert!(
                a.branches()
                    .flat_map(|b| b.steps)
                    .any(|s| s.rib_guard == rsim_core::RibGuardFlag::DiffersFromCollected)
            );
        }
    }

    #[test]
    fn seed_distance_controls_discard() {
        for distance in [None, Some(1), Some(250)] {
            let mut input = inputs_of(triangle::ospf_devices(true));
            let mut discard = row("198.51.100.64/26", "static", "Null0");
            discard.distance = distance;
            routes_of(&mut input, "r1").push(discard);
            for i in &mut input {
                if let Input::Nxos {
                    name, collected, ..
                } = i
                    && name == "r2"
                {
                    let mut link = collected.links[0].clone();
                    link.interface = "Ethernet1/4".into();
                    link.mac = Some(triangle::mac(2, 4).into());
                    collected.links.push(link);
                }
            }
            let layer = merge(
                "r2",
                "interface Ethernet1/4\n  no switchport\n  ip address 198.51.100.65/26\n  ip ospf network point-to-point\n  ip ospf cost 5\n  ip router ospf 1 area 0.0.0.0\n  no shutdown\n",
            );
            assert_eq!(
                path(&lookup(&twin(assemble(input.clone())), "198.51.100.65")).1,
                VerdictKind::Drop
            );
            if distance.is_none() {
                let remove = Layer::Source(SourcePatch::PatchStanza {
                    device: "r2".into(),
                    section: "config".into(),
                    path: vec![Step::new("interface Ethernet1/4")],
                    op: StanzaOp::Delete,
                });
                let restored = changed(input.clone(), &[layer.clone(), remove], "198.51.100.65");
                assert_eq!(path(&restored).1, VerdictKind::Drop);
            }
            if distance == Some(250) {
                let mut unseeded = input.clone();
                routes_of(&mut unseeded, "r1").retain(|r| r.prefix.text() != "198.51.100.64/26");
                let learned = changed(unseeded, std::slice::from_ref(&layer), "198.51.100.65");
                assert_eq!(path(&learned).0, ["r1", "r2"]);
                assert_eq!(path(&learned).1, VerdictKind::Deliver);
                assert!(step(&learned, "r1/route").contains("via 198.51.100.2 on Ethernet1/1"));
            }
            let a = changed(input, &[layer], "198.51.100.65");
            let end = *a.branches().next().unwrap().steps.last().unwrap();
            assert_eq!(end.function.as_str(), "r1/route");
            match distance {
                Some(250) => {
                    assert!(end.reason.detail.contains(GUARD_MISMATCH), "{end:?}");
                    assert_eq!(end.rib_guard, rsim_core::RibGuardFlag::DiffersFromCollected);
                }
                Some(1) => assert_eq!(end.reason.code, rsim_core::ReasonCode::NullRoute),
                _ => {}
            }
            assert_eq!(
                path(&a).1,
                if distance == Some(1) {
                    VerdictKind::Drop
                } else {
                    VerdictKind::Unknown
                },
                "{:?}",
                text(&a)
            );
            if distance.is_none() {
                assert!(
                    last_reason(&a).contains(rsim_ingest::scenario::SEED_DISTANCE_NOT_KNOWN),
                    "{:?}",
                    text(&a)
                );
            }
        }
    }

    #[test]
    fn conditional_discard_is_unresolved() {
        for option in [" track 5", ""] {
            let t = twin(assemble(leaf(&format!("{DROP}{option}"), vec![])));
            let a = lookup(&t, "192.0.2.5");
            assert!(
                a.branches()
                    .flat_map(|b| b.steps)
                    .any(|s| s.provenance.iter().any(|p| p.first_line == 6))
            );
            assert_eq!(
                path(&a).1,
                if option.is_empty() {
                    VerdictKind::Drop
                } else {
                    VerdictKind::Unknown
                },
                "{:?}",
                text(&a)
            );
            assert!(
                text(&lookup(&t, "192.0.2.6"))
                    .join(" ")
                    .contains("192.0.2.0/26")
            );
        }
    }

    #[test]
    fn deleting_discard_exposes_connected_host() {
        for extra in ["", "\nip route 192.0.2.9/32 Null0"] {
            let input = leaf(
                &format!("{DROP}{extra}"),
                vec![
                    row("192.0.2.0/26", "direct", "Ethernet1/3"),
                    row("192.0.2.5/32", "static", "Null0"),
                ],
            );
            let restored = changed(
                input.clone(),
                &[delete(DROP), merge("r1", DROP)],
                "192.0.2.5",
            );
            assert_eq!(path(&restored).1, VerdictKind::Drop);
            let end = *restored.branches().next().unwrap().steps.last().unwrap();
            assert_eq!(end.function.as_str(), "r1/route");
            assert_eq!(end.reason.code, rsim_core::ReasonCode::NullRoute);
            assert!(end.reason.detail.contains("192.0.2.5/32"), "{end:?}");
            let a = changed(input, &[delete(DROP)], "192.0.2.5");
            assert_eq!(path(&a).1, VerdictKind::Unknown);
            assert_eq!(last_reason(&a), LAN_EGRESS);
            let branch = a.branches().next().unwrap();
            let route = branch
                .steps
                .iter()
                .find(|step| step.function.as_str() == "r1/route")
                .unwrap();
            assert!(
                route.reason.detail.contains("192.0.2.0/26")
                    && route.reason.detail.contains("Ethernet1/3"),
                "{route:?}"
            );
            let hop = branch
                .steps
                .iter()
                .find(|step| step.function.as_str() == "r1/nexthop")
                .unwrap();
            assert_eq!(
                hop.output.witness().unwrap().current.dst_mac,
                rsim_core::FieldValue::Known("00:00:5e:00:53:55".parse().unwrap())
            );
        }
    }

    #[test]
    fn ipv6_withdrawal_without_ipv4() {
        let line = "ipv6 route 2001:db8:20::9/128 Null0";
        for (distance, header) in [(1, false), (2, false), (1, true)] {
            let mut discard = row("2001:db8:20::9/128", "static", "Null0");
            discard.distance = Some(distance);
            let mut input = leaf(
                &format!("{line}\nipv6 route 2001:db8:20::8/128 Null0"),
                vec![
                    row("2001:db8:20::/64", "direct", "Ethernet1/3"),
                    discard,
                    row("2001:db8:20::8/128", "static", "Null0"),
                ],
            );
            if let Input::Nxos {
                sections,
                config,
                collected,
                ..
            } = &mut input[0]
            {
                if header {
                    let rib = r#"{"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_addrf":{"ROW_addrf":[{"addrf":"ipv4"}]}}]}}"#;
                    sections.insert("rib".into(), (rib.as_bytes().to_vec(), "r1/rib".into()));
                }
                config.extend_from_slice(format!("vrf context BLUE\n  {line}\n").as_bytes());
                let mut other = row("2001:db8:20::9/128", "static", "Null0");
                other.vrf = "BLUE".into();
                collected.routes.push(other);
            }
            let e = assemble(input.clone());
            let rows = &e.guard["r1"];
            let category = |vrf: &str| {
                rows.iter()
                    .find(|r| r.vrf == vrf && r.prefix.to_string() == "2001:db8:20::9/128")
                    .unwrap()
                    .category
            };
            assert_eq!(category("BLUE"), Category::Match);
            assert_eq!(
                category("default"),
                if distance == 1 {
                    Category::Match
                } else {
                    Category::Differ
                }
            );
            assert_eq!(rows.iter().any(|r| r.prefix.is_ipv4()), header);
            assert_eq!(e.unguarded["r1"].contains_key("default"), !header);
            let a = changed(input, &[delete(line)], "2001:db8:20::9");
            assert!(
                text(&a).join(" ").contains(if distance == 1 {
                    "2001:db8:20::/64"
                } else {
                    GUARD_MISMATCH
                }),
                "{:?}",
                text(&a)
            );
        }
    }

    #[test]
    fn only_the_path_limit_changes() {
        let mut d = triangle::devices(false);
        d[0].config = d[0]
            .config
            .replacen("ip ospf cost 10", "ip ospf cost 20", 1)
            .replace("router ospf 1\n", "router ospf 1\n  maximum-paths 2\n");
        d[0].routes.push((
            "203.0.113.64/26".into(),
            "ospf-1".into(),
            Some("198.51.100.6".into()),
            Some("Ethernet1/2".into()),
        ));
        d[0].config
            .push_str("ip route 203.0.113.65/32 203.0.113.74\n");
        for (ip, iface) in [
            ("198.51.100.2", "Ethernet1/1"),
            ("198.51.100.6", "Ethernet1/2"),
        ] {
            d[0].routes.push((
                "203.0.113.65/32".into(),
                "static".into(),
                Some(ip.into()),
                Some(iface.into()),
            ));
        }
        d[2].config = d[2].config.replace(
            "interface Ethernet1/1\n",
            "interface Ethernet1/1\n  ip access-group BLOCK in\n",
        );
        d[2].config
            .push_str("ip access-list BLOCK\n  10 deny tcp any any\n  20 permit ip any any\n");
        let inputs = inputs_of(d);
        let limit = |n| {
            Layer::Source(SourcePatch::PatchStanza {
                device: "r1".into(),
                section: "config".into(),
                path: vec![Step::new("router ospf 1"), Step::new("maximum-paths 2")],
                op: StanzaOp::Set(format!("maximum-paths {n}")),
            })
        };
        let both = changed(inputs.clone(), &[limit(2)], "203.0.113.65");
        assert!(
            matches!(&both.summary[0].summary,rsim_engine::Summary::DependsOnPath(k) if k.contains(&VerdictKind::Drop) && k.contains(&VerdictKind::Deliver)),
            "{:?}",
            text(&both)
        );
        for dst in ["203.0.113.74", "203.0.113.65"] {
            let a = changed(inputs.clone(), &[limit(1)], dst);
            assert!(
                matches!(a.summary[0].summary.verdict(),Some(rsim_core::Verdict::Unknown(r)) if r.code==rsim_core::ReasonCode::SelectionNotCollected),
                "{:?}",
                text(&a)
            );
            assert!(names_layer(&a, "layer 1: patch-stanza r1/config"));
            let chosen: Vec<_> = a
                .branches()
                .flat_map(|b| b.steps)
                .filter_map(|s| Some((s.alternative.as_ref()?.kind, s.assumption.as_deref())))
                .collect();
            assert_eq!(
                chosen,
                [(
                    AlternativeKind::Candidate,
                    Some("the router installs 1 of the 2 equal-cost paths")
                ); 2],
                "{:?}",
                text(&a)
            );
        }
    }
}

#[test]
fn an_isolated_ospf_difference_preserves_triangle_failover() {
    use rsim_ingest::{source::SourceFile, stanza::read_json, vyos};
    use rsim_routing::ospf::build::{RouterInput, build};
    for (protocol, address) in [
        ("ospf", "198.51.100.225/30"),
        ("ospfv3", "2001:db8:10::1/64"),
    ] {
        let mut inputs = ospf_inputs(true, Lsdb::Same, &[1, 2, 3]);
        let config = serde_json::json!({
            "interfaces":{"ethernet":{"eth0":{"address":address}}},
            "protocols":{(protocol):{
                "parameters":{"router-id":"192.0.2.99"},
                "interface":{"eth0":{"area":"0","cost":"3","passive":{}}}
            }}
        })
        .to_string()
        .into_bytes();
        let file = "isolated/config";
        let mut cfg = vyos::ospf_config::read(&read_json(&config).unwrap(), SourceFile::new(file));
        cfg.processes[0].interfaces[0].cost = Some(8);
        let mut router = RouterInput::new(cfg, rsim_routing::Platform::FrrTraditional);
        router
            .link_local
            .insert("eth0".into(), "fe80::99".parse().unwrap());
        let dbs = build(&BTreeMap::from([("isolated".into(), router)])).databases;
        inputs.push(Input::Vyos {
            name: "isolated".into(),
            file: file.into(),
            config,
            collected: Collected {
                ospf: Some(DeviceOspf::built(dbs.into_values().collect())),
                ..Collected::default()
            },
        });
        let base = assemble(inputs.clone());
        assert!(
            base.ospf_guard["isolated"]
                .iter()
                .any(|r| r.category == rsim_guard::ospf::Category::Differ)
        );
        let differences = base.ospf_guard["isolated"]
            .iter()
            .filter(|r| r.affects_spf())
            .collect::<Vec<_>>();
        let [difference] = differences.as_slice() else {
            panic!("{differences:?}")
        };
        assert_eq!(
            difference.version,
            if protocol == "ospf" {
                Version::V2
            } else {
                Version::V3
            }
        );
        assert_eq!(difference.area, Some(v4("0.0.0.0")));
        assert!(
            difference.built.as_ref().unwrap().contains("metric 3")
                && difference.collected.as_ref().unwrap().contains("metric 8"),
            "{difference:?}"
        );
        let base = twin(base);
        let (_, verdict) = path(&run(&base, "203.0.113.74"));
        let sessions = BTreeMap::new();
        let hashes = BTreeMap::new();
        let layers = [Layer::parse("link-down r1:Ethernet1/1").unwrap()];
        let held = rsim_ingest::estate::assemble_base(inputs.clone(), &sessions, &base).unwrap();
        let fresh =
            rsim_ingest::estate::assemble_scenario(inputs.clone(), &sessions, &hashes, &layers)
                .unwrap();
        let on = rsim_ingest::estate::assemble_scenario_on(
            &held, &base, inputs, &sessions, &hashes, &layers,
        )
        .unwrap();
        let on = delta::same(&fresh, &on, &base).unwrap();
        let after = run(&twin(fresh), "203.0.113.74");
        delta::same_path_without_replies(&after, &run(&on, "203.0.113.74"));
        let (devices, result) = path(&after);
        assert_eq!(devices, ["r1", "r3", "r2"]);
        assert_eq!(result, verdict);
        assert_eq!(last_reason(&after), LAN_EGRESS);
        assert!(after.branches().flat_map(|b| b.steps).all(|s| {
            !s.reason.detail.contains(OSPF_DATABASE_DIFFERS)
                && s.provenance
                    .iter()
                    .all(|p| p.file.as_ref() != "isolated/config")
        }));
        assert!(names_layer(&after, "layer 1: link-down r1:Ethernet1/1"));
    }
}

#[test]
fn an_invalid_nxos_gateway_cannot_use_destination_arp() {
    use rsim_core::{ReasonCode, Verdict};
    for gateway in [
        None,
        Some("198.51.100.2"),
        Some("198.51.100.3"),
        Some("bad"),
        Some("bad%default"),
    ] {
        let mut data = inputs(false);
        let mut row = static_row(
            "r1",
            "198.51.100.2/32",
            "198.51.100.2",
            Some("Ethernet1/1"),
            1,
        );
        row.next_hop = gateway.map(Into::into);
        routes_of(&mut data, "r1").push(row);
        let t = assemble(data).builder.build().unwrap();
        let a = run(&t, "198.51.100.2");
        let b = a.branches().next().unwrap();
        let end = b.steps.last().unwrap();
        match gateway {
            None | Some("198.51.100.2") => {
                assert!(matches!(b.verdict, Verdict::Deliver(_)), "{:?}", text(&a))
            }
            Some("198.51.100.3") => {
                assert!(matches!(b.verdict, Verdict::Unknown(_)));
                assert_ne!(end.function.as_str(), "r1/route");
            }
            _ => {
                assert!(
                    matches!(b.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable),
                    "{gateway:?} {:?}",
                    text(&a)
                );
                assert_eq!(end.function.as_str(), "r1/route");
                assert!(
                    end.provenance
                        .contains(&row_span("r1", "routes", "b1", 900))
                );
            }
        }
        assert_eq!(path(&run(&t, "203.0.113.138")).0, ["r1", "r3"]);
    }
}

#[test]
fn a_new_recursive_route_depends_on_a_possible_learned_backup() {
    use rsim_core::ReasonCode;
    let primary = "ip route 198.51.100.64/26 198.51.100.2\n";
    let recursive = "ip route 198.51.100.128/25 198.51.100.65\n";
    for (backup, retain) in [(false, false), (true, true), (true, false)] {
        let mut data = inputs(false);
        for i in &mut data {
            if let Input::Nxos { name, config, .. } = i
                && name == "r1"
            {
                config.extend_from_slice(primary.as_bytes());
            }
        }
        let rows = routes_of(&mut data, "r1");
        let p = "198.51.100.64/26";
        rows.push(static_row("r1", p, "198.51.100.2", Some("Ethernet1/1"), 1));
        let span = row_span("r1", "routes", "b1", 901);
        if backup {
            rows.push(RouteRow {
                protocol: "rip".into(),
                selected: false,
                active: Some(true),
                span: span.clone(),
                ..static_row("r1", p, "198.51.100.6", Some("Ethernet1/2"), 120)
            });
        }
        let text = config_of("r1") + if retain { primary } else { "" } + recursive;
        let hash = BTreeMap::from([(("r1".into(), "config".into()), "original".into())]);
        let e = assemble_scenario(
            data,
            &BTreeMap::new(),
            &hash,
            &[replace("r1", "original", &text)],
        )
        .unwrap();
        let t = e.builder.build().unwrap();
        assert_eq!(path(&run(&t, "203.0.113.138")).0, ["r1", "r3"]);
        for dst in ["198.51.100.65", "198.51.100.130"] {
            let h = Header::request(ip("203.0.113.10"), ip(dst), PROTO_TCP)
                .with_tcp_flags(2)
                .with_src_port(40000)
                .with_dst_port(22);
            let a = Executor::new(&t)
                .run(&Query::path(&t, &h).with_ingress("r1", "Ethernet1/3"))
                .unwrap();
            let b = a.branches().next().unwrap();
            let step = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r1/route")
                .unwrap();
            let expected = if retain {
                ReasonCode::Routed
            } else if backup {
                ReasonCode::IncompleteTable
            } else {
                ReasonCode::NoRoute
            };
            assert_eq!(
                step.reason.code, expected,
                "{dst} {retain} {backup} {:?}",
                step.reason
            );
            if backup && !retain {
                assert!(a.replies.is_empty());
                assert!(step.provenance.contains(&span), "{:?}", step.provenance);
                assert!(step.provenance.iter().any(|s| s.file.starts_with("layer ")));
            }
        }
    }
}

#[test]
fn nxos_lacp_min_links_does_not_apply_to_a_static_port_channel() {
    for (mode, direct) in [
        ("", true),
        (" mode on", true),
        (" mode active", false),
        (" force mode passive", false),
    ] {
        let mut inputs = lag_inputs(&[1, 4]);
        for input in inputs.iter_mut().take(2) {
            let Input::Nxos {
                name,
                config,
                sections,
                ..
            } = input
            else {
                unreachable!()
            };
            let local = if !direct && name == "r2" {
                " mode active"
            } else {
                mode
            };
            let mut cfg = std::str::from_utf8(config)
                .unwrap()
                .replace(
                    "feature ospf\n",
                    "feature ospf\nfeature lacp\nfeature lldp\n",
                )
                .replace("channel-group 1\n", &format!("channel-group 1{local}\n"));
            if name == "r1" {
                cfg = cfg.replace(
                    "interface port-channel1\n",
                    "interface port-channel1\n  lacp min-links 2\n",
                );
            }
            *config = cfg.into_bytes();
            let protocol = if direct { "NONE" } else { "LACP" };
            sections.insert("bundle_members".into(), (
                format!("Group Port-       Type     Protocol  Member Ports\n      Channel\n--------------------------------------------------------------------------------\n1     Po1(RU)     Eth      {protocol}      Eth1/1(P)    Eth1/4(P)\n").into_bytes(),
                format!("{name}/bundle_members"),
            ));
        }
        let base = assemble(inputs.clone());
        assert_eq!(
            base.channel_min_links
                .get(&("r1".into(), "port-channel1".into()))
                .copied(),
            (!direct).then_some(2),
            "{mode}"
        );
        assert_eq!(path(&run(&twin(base), "203.0.113.74")).0, ["r1", "r2"]);
        let scenario = assemble_scenario(
            inputs,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &layers(&["r1:Ethernet1/4"]),
        )
        .unwrap();
        let t = twin(scenario);
        let answer = run(&t, "203.0.113.74");
        let want = if direct {
            vec!["r1", "r2"]
        } else {
            vec!["r1", "r3", "r2"]
        };
        assert_eq!(path(&answer).0, want, "{mode}: {:?}", text(&answer));
        assert_eq!(last_reason(&answer), LAN_EGRESS);
        assert_eq!(path(&run(&t, "203.0.113.138")).0, ["r1", "r3"]);
    }
}

fn unequal_lacp_minima() -> Vec<Input> {
    let mut inputs = lag_inputs(&[1, 4]);
    for input in inputs.iter_mut().take(2) {
        let Input::Nxos {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        let mut text = std::str::from_utf8(config)
            .unwrap()
            .replace(
                "feature ospf\n",
                "feature ospf\nfeature lacp\nfeature lldp\n",
            )
            .replace("channel-group 1\n", "channel-group 1 mode active\n");
        if name == "r2" {
            text = text.replace(
                "interface port-channel1\n",
                "interface port-channel1\n  lacp min-links 2\n",
            );
        }
        *config = text.into_bytes();
        sections.insert("bundle_members".into(), (
            b"Group Port-       Type     Protocol  Member Ports\n      Channel\n--------------------------------------------------------------------------------\n1     Po1(RU)     Eth      LACP      Eth1/1(P)    Eth1/4(P)\n".to_vec(),
            format!("{name}/bundle_members"),
        ));
    }
    inputs
}

#[test]
fn a_link_down_on_a_member_takes_down_the_channel_below_the_min_links_of_the_far_end() {
    let inputs = unequal_lacp_minima();
    let build = |cut: &[&str]| {
        let (e, reused) = delta::held_scenario(
            inputs.clone(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &layers(cut),
        )
        .unwrap();
        assert!(reused.is_some());
        assert_eq!(
            e.channel_min_links
                .get(&("r2".into(), "port-channel1".into())),
            Some(&2)
        );
        twin(e)
    };
    let before = run(&build(&[]), "203.0.113.74");
    assert_eq!(path(&before).0, ["r1", "r2"]);
    for end in ["r1:Ethernet1/4", "r2:Ethernet1/4"] {
        let rerouted = build(&[end]);
        let forward = run(&rerouted, "203.0.113.74");
        assert_eq!(path(&forward).0, ["r1", "r3", "r2"], "{:?}", text(&forward));
        assert_eq!(last_reason(&forward), LAN_EGRESS);
        let back = run_from(&rerouted, "r2", "203.0.113.74", "203.0.113.10");
        assert_eq!(path(&back).0, ["r2", "r3", "r1"]);
        assert_eq!(last_reason(&back), LAN_EGRESS);
        let isolated = build(&[end, "r2:Ethernet1/2"]);
        let failed = run(&isolated, "203.0.113.74");
        assert_eq!(path(&failed).1, VerdictKind::Drop, "{:?}", text(&failed));
        assert!(last_reason(&failed).contains("no route"));
        assert_eq!(path(&run(&isolated, "203.0.113.138")).0, ["r1", "r3"]);
    }
    delta::same_path_without_replies(&before, &run(&build(&[]), "203.0.113.74"));
}

fn triangle_with_backup_cost(config_cost: u32, advertised_cost: u32) -> Vec<Input> {
    let mut devices = triangle::ospf_devices(true);
    let r2 = &mut devices[1];
    let address = "ip address 198.51.100.9/30\n  ip ospf cost ";
    assert!(r2.config.contains(&format!("{address}10")));
    r2.config = r2
        .config
        .replace(&format!("{address}10"), &format!("{address}{config_cost}"));
    if advertised_cost == 1 {
        // The transit networks of the other two routers no longer have equal costs.
        devices[0].routes.retain(|(net, _, hop, _)| {
            net != "198.51.100.8/30" || hop.as_deref() == Some("198.51.100.2")
        });
        devices[1].routes.retain(|(net, _, hop, _)| {
            net != "198.51.100.4/30" || hop.as_deref() == Some("198.51.100.10")
        });
    }
    let mut inputs = inputs_of(devices);
    for (n, input) in (1..=3).zip(&mut inputs) {
        let Input::Nxos { collected, .. } = input else {
            unreachable!()
        };
        let mut ospf = collected_ospf(n, Lsdb::Same);
        let lsa = ospf.databases[0]
            .lsas
            .values_mut()
            .find(|l| l.adv_router == v4("192.0.2.2") && l.lsa_type == LsaType::Router)
            .unwrap();
        let Body::Router { links } = &mut lsa.body else {
            unreachable!()
        };
        let link = links
            .iter_mut()
            .find(|l| l.data == Some(v4("198.51.100.9")))
            .unwrap();
        assert_eq!(link.kind, LinkKind::Transit);
        link.metric = advertised_cost;
        collected.ospf = Some(ospf);
    }
    inputs
}

#[test]
fn the_ospf_winner_depends_on_the_cost_of_the_backup_path() {
    for (cost, expected) in [(10, vec!["r1", "r3"]), (1, vec!["r1", "r2", "r3"])] {
        let inputs = triangle_with_backup_cost(cost, cost);
        let base = assemble(inputs.clone());
        assert!(all_match(&base), "{:?}", guard_rows(&base));
        assert_eq!(path(&run(&twin(base), "203.0.113.138")).0, ["r1", "r3"]);
        let t = ospf_scenario(
            inputs,
            &[Layer::parse("ospf-cost r1:Ethernet1/2 12").unwrap()],
        );
        let a = run(&t, "203.0.113.138");
        assert_eq!(path(&a).0, expected, "{:?}", text(&a));
        assert_eq!(last_reason(&a), LAN_EGRESS);
    }
}

#[test]
fn a_matching_rib_cannot_settle_a_cost_change_when_the_backup_metric_differs() {
    use rsim_core::RibGuardFlag;
    let inputs = triangle_with_backup_cost(10, 1);
    let base = assemble(inputs.clone());
    let row = base.guard["r1"]
        .iter()
        .find(|r| r.prefix.to_string() == "203.0.113.128/26")
        .unwrap();
    assert_eq!(row.category, rsim_guard::Category::Match);
    assert!(guard_rows(&base).contains(&"r1 192.0.2.2 Differ".to_string()));
    assert_eq!(path(&run(&twin(base), "203.0.113.138")).0, ["r1", "r3"]);
    let t = ospf_scenario(
        inputs,
        &[Layer::parse("ospf-cost r1:Ethernet1/2 12").unwrap()],
    );
    let a = run(&t, "203.0.113.138");
    let flags: Vec<_> = a
        .branches()
        .flat_map(|b| b.steps)
        .map(|s| s.rib_guard)
        .filter(|f| *f != RibGuardFlag::NotApplicable)
        .collect();
    assert_eq!(
        path(&a),
        (vec!["r1".to_string()], VerdictKind::Unknown),
        "{flags:?} {:?}",
        text(&a)
    );
    assert_eq!(flags, [RibGuardFlag::NotChecked]);
    assert!(last_reason(&a).contains(OSPF_DATABASE_DIFFERS));
}

#[test]
fn lowering_a_losing_link_can_change_the_winner_only_in_the_observed_database() {
    // At cost 8 the alternate is 8+10+10 in configuration but 8+1+10
    // in the LSDB. The configured winner retains its gateway and cost 20.
    let lower = "ospf-cost r1:Ethernet1/1 8";
    let undo = "ospf-cost r1:Ethernet1/1 10";
    let query = |config, observed, edits: &[&str]| {
        let inputs = triangle_with_backup_cost(config, observed);
        let layers = edits
            .iter()
            .map(|line| Layer::parse(line).unwrap())
            .collect::<Vec<_>>();
        let t = ospf_scenario(inputs, &layers);
        run(&t, "203.0.113.138")
    };
    assert_eq!(path(&query(10, 10, &[lower])).0, ["r1", "r3"]);
    assert_eq!(path(&query(1, 1, &[lower])).0, ["r1", "r2", "r3"]);
    for edits in [
        vec![],
        vec![lower, undo],
        vec!["ospf-cost r1:Ethernet1/1 11"],
    ] {
        assert_eq!(path(&query(10, 1, &edits)).0, ["r1", "r3"]);
    }
    for edits in [vec![lower], vec![lower, undo, lower]] {
        let answer = query(10, 1, &edits);
        assert_eq!(
            path(&answer),
            (vec!["r1".to_string()], VerdictKind::Unknown),
            "{:?}",
            text(&answer)
        );
        assert!(last_reason(&answer).contains(OSPF_DATABASE_DIFFERS));
        assert!(
            answer
                .branches()
                .flat_map(|b| b.steps)
                .any(|s| s.rib_guard == rsim_core::RibGuardFlag::NotChecked)
        );
    }
}

#[test]
fn two_ospf_cost_edits_pick_the_cheaper_path_in_either_order() {
    // All links start at 10. The final LAN adds 10 to either path.
    // Lower r2's cost towards r3, then raise r1's direct cost towards r3.
    let inputs = ospf_inputs(true, Lsdb::Same, &[1, 2, 3]);
    let direct = vec!["r1", "r3"];
    let via = vec!["r1", "r2", "r3"];
    let cheap = "ospf-cost r2:Ethernet1/2 1";
    let dear = "ospf-cost r1:Ethernet1/2 12";
    let undo = "ospf-cost r2:Ethernet1/2 10";
    for (edits, winner) in [
        (vec![], &direct),
        (vec![cheap], &direct),
        (vec![dear], &direct),
        (vec![dear, cheap], &via),
        (vec![cheap, dear], &via),
        (vec![cheap, dear, undo], &direct),
        (vec![cheap, dear, undo, cheap], &via),
    ] {
        let layers = edits
            .iter()
            .map(|line| Layer::parse(line).unwrap())
            .collect::<Vec<_>>();
        let t = ospf_scenario(inputs.clone(), &layers);
        let a = run(&t, "203.0.113.129");
        assert_eq!(&path(&a).0, winner, "{edits:?} {:?}", text(&a));
        assert_eq!(path(&a).1, VerdictKind::Deliver, "{edits:?} {:?}", text(&a));
        let other = run(&t, "203.0.113.65");
        assert_eq!(path(&other).0, ["r1", "r2"]);
        assert_eq!(path(&other).1, VerdictKind::Deliver);
    }
}

#[test]
fn a_filter_only_layer_keeps_the_not_computed_routes_of_the_other_devices() {
    let dst = "192.0.2.130";
    let base = path(&run(&twin(assemble(inputs(false))), dst));
    assert_ne!(base.1, VerdictKind::Unknown);
    let edit = merge("r3", "ip access-list EDGE\n  10 deny tcp any any eq 22\n");
    let undo = Layer::Source(SourcePatch::PatchStanza {
        device: "r3".into(),
        section: "config".into(),
        path: vec![Step::new("ip access-list EDGE")],
        op: StanzaOp::Delete,
    });
    let changes = [edit, undo];
    for n in [0, 1, 2, 1] {
        let t = twin(
            delta::assemble_scenario_with_changes(
                inputs(false),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &changes[..n],
                if n == 1 { &["r3"] } else { &[] },
            )
            .unwrap(),
        );
        assert_eq!(path(&run(&t, dst)), base, "{n} edits");
    }
    assert_eq!(
        path(&run(&twin(scenario(false, &["r2:Ethernet1/2"])), dst)).1,
        VerdictKind::Unknown
    );
}

#[test]
fn an_mtu_override_off_ospf_preserves_the_uncomputed_route_until_its_egress_fails() {
    // The r2-r3 cable carries no OSPF. An edit to its MTU cannot
    // change the selected BGP route from r1 to r2 on a different link.
    let mut devices = triangle::devices(false);
    for device in &mut devices[1..] {
        let start = device.config.find("interface Ethernet1/2\n").unwrap();
        let end = device.config[start..]
            .find("interface Ethernet1/3\n")
            .unwrap()
            + start;
        let local = device.config[start..end]
            .replace("  ip ospf network point-to-point\n", "")
            .replace("  ip ospf cost 10\n", "")
            .replace("  ip router ospf 1 area 0.0.0.0\n", "");
        device.config.replace_range(start..end, &local);
    }
    let inputs = inputs_of(devices);
    let dst = "192.0.2.130";
    let before = path(&run(&twin(assemble(inputs.clone())), dst));
    assert_ne!(before.1, VerdictKind::Unknown);
    let mtu = Layer::parse("link-override r2:Ethernet1/2 mtu 1400").unwrap();
    let loss = Layer::parse("link-down r1:Ethernet1/1").unwrap();
    for layers in [
        vec![],
        vec![mtu.clone()],
        vec![mtu.clone(), loss],
        vec![mtu],
    ] {
        let t = ospf_scenario(inputs.clone(), &layers);
        let a = run(&t, dst);
        if layers.len() == 2 {
            assert_eq!(
                path(&a),
                (vec!["r1".to_string()], VerdictKind::Unknown),
                "{:?}",
                text(&a)
            );
            assert!(last_reason(&a).contains(BGP_NOT_COMPUTED));
        } else {
            assert_eq!(path(&a), before, "{:?}", text(&a));
        }
    }
}

#[test]
fn the_edited_far_minimum_controls_a_member_failure() {
    let inputs = |min: u8| {
        let mut inputs = lag_inputs(&[1, 4]);
        for input in inputs.iter_mut().take(2) {
            let Input::Nxos {
                name,
                config,
                sections,
                ..
            } = input
            else {
                unreachable!()
            };
            let mut text = std::str::from_utf8(config)
                .unwrap()
                .replace(
                    "feature ospf\n",
                    "feature ospf\nfeature lacp\nfeature lldp\n",
                )
                .replace("channel-group 1\n", "channel-group 1 mode active\n");
            if name == "r2" && min > 1 {
                text = text.replace(
                    "interface port-channel1\n",
                    &format!("interface port-channel1\n  lacp min-links {min}\n"),
                );
            }
            *config = text.into_bytes();
            sections.insert("bundle_members".into(), (
                b"Group Port-       Type     Protocol  Member Ports\n      Channel\n--------------------------------------------------------------------------------\n1     Po1(RU)     Eth      LACP      Eth1/1(P)    Eth1/4(P)\n".to_vec(),
                format!("{name}/bundle_members"),
            ));
        }
        inputs
    };
    let change = merge("r2", "interface port-channel1\n  lacp min-links 2\n");
    let down = Layer::link_down("r1:Ethernet1/4").unwrap();
    let build = |min, edits: &[Layer]| {
        let (e, reused) =
            delta::held_scenario(inputs(min), &BTreeMap::new(), &BTreeMap::new(), edits).unwrap();
        assert!(reused.is_some());
        twin(e)
    };
    let before = run(&build(1, std::slice::from_ref(&down)), "203.0.113.74");
    assert_eq!(path(&before).0, ["r1", "r2"]);
    let full = run(&build(2, std::slice::from_ref(&down)), "203.0.113.74");
    assert_eq!(path(&full).0, ["r1", "r3", "r2"]);
    for edits in [[change.clone(), down.clone()], [down.clone(), change]] {
        let t = build(1, &edits);
        let forward = run(&t, "203.0.113.74");
        assert_eq!(path(&forward), path(&full), "{:?}", text(&forward));
        assert_eq!(last_reason(&forward), LAN_EGRESS);
        assert_eq!(
            path(&run_from(&t, "r2", "203.0.113.74", "203.0.113.10")).0,
            ["r2", "r3", "r1"]
        );
    }
    delta::same_path_without_replies(&before, &run(&build(1, &[down]), "203.0.113.74"));
}

#[test]
fn an_ospf_port_channel_with_no_shutdown_line_takes_the_collected_admin_state() {
    let build = |admin: Option<&str>| {
        let mut inputs = lag_inputs(&[1, 4]);
        let Input::Nxos {
            config, sections, ..
        } = &mut inputs[0]
        else {
            unreachable!()
        };
        *config = std::str::from_utf8(config)
            .unwrap()
            .replacen("  no shutdown\n", "", 1)
            .into_bytes();
        if let Some(state) = admin {
            let section = serde_json::json!({"TABLE_interface":{"ROW_interface":[{"interface":"port-channel1","admin_state":state,"state":state}]}});
            sections.insert(
                "interfaces".into(),
                (section.to_string().into_bytes(), "r1/interfaces".into()),
            );
        }
        inputs
    };
    let e = assemble(build(Some("up")));
    let unhandled = |e: &Estate| {
        e.notes["r1"]
            .iter()
            .any(|s| s.contains("port-channel1") && s.contains("admin state not known"))
    };
    assert!(!unhandled(&e), "{:?}", e.notes["r1"]);
    assert!(
        e.ospf_active
            .contains(&("r1".into(), "port-channel1".into()))
    );
    let row = e.guard["r1"]
        .iter()
        .find(|r| r.prefix.to_string() == "203.0.113.64/26")
        .unwrap();
    assert_eq!(row.category, rsim_guard::Category::Match, "{row:?}");
    let down = [Layer::link_down("r1:Ethernet1/2").unwrap()];
    let t = ospf_scenario(build(Some("up")), &down);
    assert_eq!(path(&run(&t, "203.0.113.74")).0, ["r1", "r2"]);
    let down = assemble(build(Some("down")));
    assert!(!unhandled(&down));
    assert!(
        !down
            .ospf_active
            .contains(&("r1".into(), "port-channel1".into()))
    );
    assert!(
        down.control
            .adjacencies
            .iter()
            .all(|a| a.device != "r1" || a.interface != "port-channel1")
    );
    let route = down.guard["r1"]
        .iter()
        .find(|r| r.prefix.to_string() == "203.0.113.64/26")
        .unwrap();
    assert_eq!(
        route.computed.as_ref().unwrap().next_hops,
        ["198.51.100.6@Ethernet1/2"],
        "{route:?}"
    );
    let mut failed = build(Some("down"));
    for row in routes_of(&mut failed, "r1") {
        if row.prefix.text() == "203.0.113.64/26" {
            row.next_hop = Some("198.51.100.6".into());
            row.interface = Some("Ethernet1/2".into());
        }
    }
    let detour = run(&twin(assemble(failed)), "203.0.113.74");
    assert_eq!(path(&detour).0, ["r1", "r3", "r2"]);
    assert_eq!(last_reason(&detour), LAN_EGRESS);
    assert!(unhandled(&assemble(build(None))));
}

// R1 (r1) reaches ABRs A and B (r2, r3) through area 1. X and Y
// (r4, r5) are in the backbone. X advertises the destination LAN.
fn two_area_inputs(config_cost: u32, advertised_cost: u32) -> Vec<Input> {
    inter_area_inputs(config_cost, advertised_cost, false)
}

// Hand-transcribed LSAs at Y. The input of the guard must be independent
// of the implementation that builds its other side from the configuration.
fn backbone_observation(cost: u32, third_area: bool) -> Database {
    let mut db = Database::new(Version::V2, "default", "1");
    let rid = |n| Ipv4Addr::new(192, 0, 2, n);
    let addr = |n| Ipv4Addr::new(198, 51, 100, n);
    let area = Some(Ipv4Addr::UNSPECIFIED);
    db.router_id = Some(rid(5));
    for (n, remote, port) in [(2, 17, 1), (4, 22, 2)] {
        db.neighbors.push(Neighbor {
            router_id: rid(n),
            address: Some(addr(remote).into()),
            interface: Some(format!("Ethernet1/{port}")),
            state: Some("FULL".into()),
            span: SourceSpan::line("r5/ospf", port),
        });
    }
    let mut insert = |n, line, body| {
        let (lsa_type, lsid) = match &body {
            Body::Router { .. } => (LsaType::Router, rid(n)),
            Body::Summary { prefix, .. } => {
                let IpAddr::V4(address) = prefix.addr() else {
                    unreachable!()
                };
                (LsaType::Summary, address)
            }
            _ => unreachable!(),
        };
        db.insert(Lsa {
            lsa_type,
            area,
            lsid,
            adv_router: rid(n),
            seq: None,
            checksum: None,
            generated: false,
            virtual_link_endpoint: false,
            age: Some(10),
            body,
            span: SourceSpan::line("r5/ospf", line),
        });
    };
    let link = |kind, id, data, metric| RouterLink {
        kind,
        id,
        data: Some(data),
        metric,
        interface_id: None,
        neighbor_interface_id: None,
    };
    for (n, peers) in [
        (
            2,
            vec![
                (4, 9, if third_area { 20 } else { 10 }),
                (5, 17, if third_area { 15 } else { 5 }),
            ],
        ),
        (3, vec![(4, 13, 20)]),
        (4, vec![(2, 10, 10), (3, 14, 20), (5, 22, 6)]),
        (5, vec![(2, 18, 5), (4, 21, cost)]),
    ] {
        let mut links = Vec::new();
        for (peer, own, metric) in peers {
            links.push(link(LinkKind::PointToPoint, rid(peer), addr(own), metric));
            links.push(link(
                LinkKind::Stub,
                addr(own & !3),
                v4("255.255.255.252"),
                metric,
            ));
        }
        if n == 4 {
            links.push(link(
                LinkKind::Stub,
                v4("203.0.113.0"),
                v4("255.255.255.192"),
                1,
            ));
        }
        insert(n, 100 + u32::from(n), Body::Router { links });
    }
    // A reaches R1 at cost 10, B at cost 5. R1's LAN adds 1.
    for (i, (n, prefix, metric)) in [
        (2, "198.51.100.0/30", 10),
        (2, "198.51.100.4/30", 15),
        (2, "203.0.113.64/26", 11),
        (3, "198.51.100.0/30", 15),
        (3, "198.51.100.4/30", 5),
        (3, "203.0.113.64/26", 6),
    ]
    .into_iter()
    .enumerate()
    {
        insert(
            n,
            200 + i as u32,
            Body::Summary {
                prefix: prefix.parse().unwrap(),
                metric,
            },
        );
    }
    if third_area {
        insert(
            3,
            206,
            Body::Summary {
                prefix: "203.0.113.128/26".parse().unwrap(),
                metric: 1,
            },
        );
    }
    db
}

fn assert_backbone_guard(base: &Estate, agree: bool, third_area: bool) {
    use rsim_guard::ospf::Category;
    let rows = &base.ospf_guard["r5"];
    assert_eq!(rows.len(), 10 + usize::from(third_area), "{rows:#?}");
    assert_eq!(
        rows.iter()
            .filter(|r| r.lsa_type == LsaType::Router)
            .count(),
        4
    );
    for row in rows {
        assert_eq!(row.version, Version::V2);
        assert_eq!(row.area, Some(Ipv4Addr::UNSPECIFIED));
        if !agree && row.key == "192.0.2.5" {
            assert_eq!(row.category, Category::Differ, "{row:?}");
            assert_eq!(row.fields, ["links"]);
            assert_eq!(row.collected_spans, [SourceSpan::line("r5/ospf", 105)]);
            assert!(row.affects_spf());
        } else {
            assert_eq!(row.category, Category::Match, "{row:?}");
        }
    }
    for (key, metric) in [
        ("203.0.113.64/26 from 192.0.2.2", "metric 11"),
        ("203.0.113.64/26 from 192.0.2.3", "metric 6"),
    ] {
        let summary = rows
            .iter()
            .find(|row| row.key == key && row.lsa_type == LsaType::Summary)
            .unwrap();
        assert_eq!(summary.built.as_deref(), Some(metric));
        assert_eq!(summary.collected.as_deref(), Some(metric));
    }
}

fn check_summary_path(answer: &Answer, winner: &str) {
    let route = if winner == "r2" {
        vec!["r1", "r2", "r5", "r4"]
    } else {
        vec!["r1", "r3", "r4"]
    };
    assert_eq!(path(answer).0, route, "{:?}", text(answer));
    assert_eq!(path(answer).1, VerdictKind::Unknown);
    assert_eq!(last_reason(answer), LAN_EGRESS);
}

fn inter_area_inputs(config_cost: u32, advertised_cost: u32, third_area: bool) -> Vec<Input> {
    use std::fmt::Write as _;

    let mut devices = Vec::new();

    let target = "203.0.113.0/26";
    for n in 1..=5 {
        let name = format!("r{n}");
        let mut d = triangle::Device {
            name: name.clone(),
            config: format!("hostname {name}\nfeature ospf\n"),
            lldp: String::new(),
            routes: vec![],
            links: vec![],
            arp: vec![],
        };
        let mut rows = vec![];
        // Endpoints and costs in each direction, then the area.
        for (i, ((a, ap, ac), (b, bp, bc), area)) in [
            ((1, 1, 10), (2, 1, 10), 1),
            ((1, 2, 5), (3, 1, 5), 1),
            ((2, 2, if third_area { 20 } else { 10 }), (4, 1, 10), 0),
            ((3, 2, 20), (4, 2, 20), 0),
            ((2, 4, if third_area { 15 } else { 5 }), (5, 1, 5), 0),
            ((5, 2, config_cost), (4, 4, 6), 0),
        ]
        .into_iter()
        .enumerate()
        {
            let subnet = 4 * i;
            let (port, cost, far, fp, own, remote) = if n == a {
                (ap, ac, b, bp, subnet + 1, subnet + 2)
            } else if n == b {
                (bp, bc, a, ap, subnet + 2, subnet + 1)
            } else {
                continue;
            };
            let iface = format!("Ethernet1/{port}");
            writeln!(d.config, "interface {iface}\n  no switchport\n  ip address 198.51.100.{own}/30\n  ip ospf network point-to-point\n  ip ospf cost {cost}\n  ip router ospf 1 area 0.0.0.{area}\n  no shutdown").unwrap();
            d.routes.push((
                format!("198.51.100.{subnet}/30"),
                "direct".into(),
                None,
                Some(iface.clone()),
            ));
            d.routes.push((
                format!("198.51.100.{own}/32"),
                "local".into(),
                None,
                Some(iface.clone()),
            ));
            d.links.push((iface.clone(), triangle::mac(n, port)));
            d.arp.push((
                iface,
                format!("198.51.100.{remote}"),
                triangle::mac(far, fp),
            ));
            rows.push(serde_json::json!({"l_port_id": format!("Eth1/{port}"), "sys_name": format!("r{far}"), "chassis_id": format!("0000.5e00.53{far}0"), "port_id":format!("Ethernet1/{fp}")}));
        }
        if n == 1 || n == 4 || (third_area && n == 3) {
            let (net, area) = if n == 1 {
                (64, 1)
            } else if n == 3 {
                (128, 2)
            } else {
                (0, 0)
            };
            let addr = net + 1;
            writeln!(d.config, "interface Ethernet1/3\n  no switchport\n  ip address 203.0.113.{addr}/26\n  ip ospf cost 1\n  ip router ospf 1 area 0.0.0.{area}\n  no shutdown").unwrap();
            d.routes.push((
                format!("203.0.113.{net}/26"),
                "direct".into(),
                None,
                Some("Ethernet1/3".into()),
            ));
            d.routes.push((
                format!("203.0.113.{addr}/32"),
                "local".into(),
                None,
                Some("Ethernet1/3".into()),
            ));
            d.links.push(("Ethernet1/3".into(), triangle::mac(n, 3)));
            d.arp.push((
                "Ethernet1/3".into(),
                format!("203.0.113.{}", net + 10),
                format!("00:00:5e:00:53:a{n}"),
            ));
        }
        if n == 1 && third_area {
            d.routes.push((
                "203.0.113.128/26".into(),
                "ospf-1".into(),
                Some("198.51.100.6".into()),
                Some("Ethernet1/2".into()),
            ));
        }
        let via = match n {
            1 if third_area => Some((6, 2)),
            1 => Some((2, 1)),
            2 => Some((10, 2)),
            3 => Some((14, 2)),
            5 if advertised_cost < 15 => Some((22, 2)),
            5 => Some((17, 1)),
            _ => None,
        };
        if let Some((hop, port)) = via {
            d.routes.push((
                target.into(),
                "ospf-1".into(),
                Some(format!("198.51.100.{hop}")),
                Some(format!("Ethernet1/{port}")),
            ));
        }
        writeln!(d.config, "router ospf 1\n  router-id 192.0.2.{n}").unwrap();
        d.lldp = serde_json::json!({"TABLE_nbor_detail":{"ROW_nbor_detail":rows}}).to_string();
        devices.push(d);
    }
    // Only Y's database is collected. Areas at R1 have no discrepancy.

    let mut inputs = inputs_of(devices);
    let Input::Nxos { collected, .. } = &mut inputs[4] else {
        unreachable!()
    };
    let db = backbone_observation(advertised_cost, third_area);
    collected.ospf = Some(DeviceOspf::built(vec![db]));
    inputs
}

#[test]
fn an_inter_area_route_through_a_differing_area_is_unknown() {
    // Before the cut A costs 10+10 against B's 5+20. Afterwards A
    // costs 10+5+6 or 10+5+50. The common LAN cost cancels out.
    let cut = Layer::parse("link-down r2:Ethernet1/2").unwrap();
    let query = |t: &Twin| run_from(t, "r1", "203.0.113.74", "203.0.113.10");
    for (config, observed, expected) in [(6, 6, "r2"), (50, 50, "r3"), (50, 6, "")] {
        let inputs = two_area_inputs(config, observed);
        let base = assemble(inputs.clone());
        assert_backbone_guard(&base, config == observed, false);
        assert_eq!(
            all_match(&base),
            config == observed,
            "{:?}",
            base.ospf_guard
        );
        assert!(
            base.guard["r1"]
                .iter()
                .any(|r| r.prefix.to_string() == "203.0.113.0/26"
                    && r.category == rsim_guard::Category::Match)
        );
        let initial = query(&twin(base));
        assert_eq!(path(&initial).0, ["r1", "r2", "r4"]);
        assert_eq!(last_reason(&initial), LAN_EGRESS);
        let answer = query(&ospf_scenario(inputs, std::slice::from_ref(&cut)));
        if config == observed {
            check_summary_path(&answer, expected);
        } else {
            assert_eq!(
                path(&answer),
                (vec!["r1".to_string()], VerdictKind::Unknown),
                "{:?}",
                text(&answer)
            );
            assert!(last_reason(&answer).contains(OSPF_DATABASE_DIFFERS));
            assert!(
                !answer
                    .branches()
                    .flat_map(|b| b.steps)
                    .any(|s| s.rib_guard == rsim_core::RibGuardFlag::MatchesCollected)
            );
        }
    }
}

#[test]
fn a_new_summary_winner_depends_on_a_losing_link_while_an_unrelated_area_keeps_its_route() {
    // Via A the backbone path costs 10+20, via B 5+20. Lowering
    // A-to-Y from 15 to 5 makes A win only when Y-to-X costs 6.
    let lower = Layer::parse("ospf-cost r2:Ethernet1/4 5").unwrap();
    let undo = Layer::parse("ospf-cost r2:Ethernet1/4 15").unwrap();
    let query = |t: &Twin, dst: &str| run_from(t, "r1", "203.0.113.74", dst);
    for (configured, observed, winner) in [(6, 6, "r2"), (50, 50, "r3"), (50, 6, "")] {
        let inputs = inter_area_inputs(configured, observed, true);
        let unedited = assemble(inputs.clone());
        assert_backbone_guard(&unedited, configured == observed, true);
        let baseline = twin(unedited);
        check_summary_path(&query(&baseline, "203.0.113.10"), "r3");
        let edited = ospf_scenario(inputs.clone(), std::slice::from_ref(&lower));
        let answer = query(&edited, "203.0.113.10");
        if winner.is_empty() {
            assert_eq!(
                path(&answer),
                (vec!["r1".to_string()], VerdictKind::Unknown),
                "{:?}",
                text(&answer)
            );
            assert!(last_reason(&answer).contains(OSPF_DATABASE_DIFFERS));
        } else {
            check_summary_path(&answer, winner);
        }
        // Area 2 attaches to B. The alternative advertisement through A
        // still loses to B's local summary in either backbone topology.
        let independent = query(&edited, "203.0.113.138");
        assert_eq!(
            path(&independent).0,
            ["r1", "r3"],
            "{:?}",
            text(&independent)
        );
        assert_eq!(last_reason(&independent), LAN_EGRESS);
        let restored = ospf_scenario(inputs, &[lower.clone(), undo.clone()]);
        check_summary_path(&query(&restored, "203.0.113.10"), "r3");
        let other = query(&restored, "203.0.113.138");
        assert_eq!(path(&other).0, ["r1", "r3"]);
        assert_eq!(last_reason(&other), LAN_EGRESS);
    }
}

#[test]
fn a_reused_broadcast_prefix_cannot_supply_a_replacement_route_after_an_uplink_loss() {
    // Two physical islands reuse the broadcast /29. R1 and R2 have
    // a separate, cheaper /30 uplink. No LLDP, neighbor or LSDB dump
    // connects the islands. R3 also announces R2's destination LAN.
    let mut inputs = Vec::new();
    for n in 1..=4 {
        let name = format!("r{n}");
        let mut config = format!(
            "hostname {name}\nfeature ospf\ninterface Ethernet1/1\n  no switchport\n  ip address 198.51.100.{n}/29\n  ip ospf cost 50\n  ip router ospf 1 area 0\n  no shutdown\n"
        );
        let mut rows = vec![("198.51.100.0/29".to_string(), "direct", None, 1)];
        if n <= 2 {
            config.push_str(&format!("interface Ethernet1/2\n  no switchport\n  ip address 192.0.2.{n}/30\n  ip ospf network point-to-point\n  ip ospf cost 1\n  ip router ospf 1 area 0\n  no shutdown\n"));
            rows.push(("192.0.2.0/30".into(), "direct", None, 2));
        }
        let net = match n {
            1 => 0,
            4 => 128,
            _ => 64,
        };
        config.push_str(&format!("interface Ethernet1/3\n  no switchport\n  ip address 203.0.113.{}/26\n  ip ospf cost 1\n  ip router ospf 1 area 0\n  no shutdown\nrouter ospf 1\n  router-id 192.0.2.{}\n", net + 1, n + 10));
        rows.push((format!("203.0.113.{net}/26"), "direct", None, 3));
        if n == 1 {
            config.push_str("ip route 0.0.0.0/0 203.0.113.62 250\n");
            rows.push(("203.0.113.64/26".into(), "ospf-1", Some("192.0.2.2"), 2));
            rows.push(("0.0.0.0/0".into(), "static", Some("203.0.113.62"), 3));
        } else if n == 2 {
            rows.push(("203.0.113.0/26".into(), "ospf-1", Some("192.0.2.1"), 2));
        }
        let routes = rows
            .into_iter()
            .enumerate()
            .map(|(i, (prefix, protocol, gateway, port))| {
                let mut r = static_row(
                    &name,
                    &prefix,
                    gateway.unwrap_or(""),
                    Some(&format!("Ethernet1/{port}")),
                    250,
                );
                r.next_hop = gateway.map(Into::into);
                r.protocol = protocol.into();
                r.span = row_span(&name, "routes", "b1", i as u64);
                r.distance = (protocol == "static").then_some(250);
                r
            })
            .collect();
        inputs.push(Input::Nxos {
            name: name.clone(),
            config: config.into_bytes(),
            file: format!("{name}/config"),
            collected: Collected {
                neighbours: if n == 1 {
                    vec![NeighbourRow {
                        interface: "Ethernet1/3".into(),
                        ip: "203.0.113.62".into(),
                        mac: Some("00:00:5e:00:53:62".into()),
                        state: Some("REACHABLE".into()),
                        span: row_span(&name, "neighbours", "b3", 1),
                    }]
                } else {
                    Vec::new()
                },
                routes,
                ..Collected::default()
            },
            sections: BTreeMap::new(),
        });
    }
    let cut = [Layer::parse("link-down r1:Ethernet1/2").unwrap()];
    for reverse in [false, true] {
        if reverse {
            inputs.reverse();
        }
        let e =
            assemble_scenario(inputs.clone(), &BTreeMap::new(), &BTreeMap::new(), &cut).unwrap();
        let t = twin(e);
        let a = run(&t, "203.0.113.74");
        assert_eq!(
            path(&a),
            (vec!["r1".to_string()], VerdictKind::Unknown),
            "{:?}",
            text(&a)
        );
        let reason = last_reason(&a);
        let end = *a.branches().next().unwrap().steps.last().unwrap();
        assert_eq!(end.function.as_str(), "r1/route");
        assert!(
            reason
                .contains("adjacency on Ethernet1/1: no proven bridge path across 198.51.100.0/29"),
            "{:?}",
            text(&a)
        );
        let outside = run(&t, "198.18.0.1");
        assert!(
            step(&outside, "r1/route").contains("via 203.0.113.62 on Ethernet1/3"),
            "{:?}",
            text(&outside)
        );
        assert_eq!(path(&outside).1, VerdictKind::Exit);
        assert_eq!(
            last_reason(&outside),
            "exit at r1 Ethernet1/3, default route"
        );
        let mut isolated = inputs.clone();
        for device in &mut isolated {
            let Input::Nxos { config, .. } = device else {
                unreachable!()
            };
            *config = String::from_utf8_lossy(config)
                .replacen(
                    "  ip ospf cost 50\n",
                    "  ip ospf cost 50\n  ip ospf passive-interface\n",
                    1,
                )
                .into_bytes();
        }
        let clear = run(&ospf_scenario(isolated, &cut), "203.0.113.74");
        assert!(
            step(&clear, "r1/route").contains("via 203.0.113.62 on Ethernet1/3"),
            "{:?}",
            text(&clear)
        );
        assert_eq!(path(&clear).1, VerdictKind::Exit);
        assert_eq!(last_reason(&clear), last_reason(&outside));
    }
}

/// The same addresses and costs as the Nexus triangle. In the failed
/// snapshot both ends still have carrier but the line protocol is down.
fn xe_triangle(up: bool) -> Vec<Input> {
    use std::fmt::Write;
    let name = |port: &str| port.replace("Ethernet1/", "GigabitEthernet1/0/");
    let mac = |raw: &str| {
        let chars = raw.replace(':', "");
        format!("{}.{}.{}", &chars[..4], &chars[4..8], &chars[8..])
    };
    triangle::devices(false).into_iter().map(|d|{
        let n=d.name.as_str();
        let direct_down=!up && n!="r3";
        let cfg=d.config.replace("feature ospf","ip routing").replace("Ethernet1/","GigabitEthernet1/0/")
            .replace("ip router ospf 1 area 0.0.0.0","ip ospf 1 area 0")
            .replace("/30\n"," 255.255.255.252\n").replace("/26\n"," 255.255.255.192\n");
        let mut interfaces=String::new();
        let mut arp=String::from("Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n");
        let mut lldp=String::new();
        let mut rib=String::from("Gateway of last resort is not set\n\n");
        let failed=|p:&str|direct_down && p=="Ethernet1/1";
        for (port,hardware) in &d.links {
            let status=if failed(port){"down"}else{"up"};
            let m=mac(hardware);
            writeln!(interfaces,"{} is up, line protocol is {status}\n  Hardware is Gigabit Ethernet, address is {m} (bia {m})\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set",name(port)).unwrap();
        }
        for (port,ip,hardware) in &d.arp {
            if !failed(port) {
                writeln!(arp,"Internet  {ip:<21} 1   {}  ARPA   {}",mac(hardware),name(port)).unwrap();
            }
        }
        let rows:serde_json::Value=serde_json::from_str(&d.lldp).unwrap();
        for row in rows["TABLE_nbor_detail"]["ROW_nbor_detail"].as_array().unwrap() {
            let local=row["l_port_id"].as_str().unwrap().replace("Eth1/","Ethernet1/");
            if failed(&local){continue;}
            let other=row["sys_name"].as_str().unwrap();
            let remote=name(row["port_id"].as_str().unwrap());
            let chassis=row["chassis_id"].as_str().unwrap();
            writeln!(lldp,"------------------------------------------------\nLocal Intf: {}\nChassis id: {chassis}\nPort id: {remote}\nSystem Name: {other}\n\nSystem Description:\nExample IOS XE Software, Version 17.09.04\n\nTime remaining: 108 seconds\nSystem Capabilities: B,R\nEnabled Capabilities: R",name(&local)).unwrap();
        }
        let count=lldp.matches("Local Intf").count();
        writeln!(lldp,"Total entries displayed: {count}").unwrap();
        let mut previous=String::new();
        for (prefix,protocol,next,port) in &d.routes {
            let Some(port)=port else {continue};
            if !up && prefix=="198.51.100.0/30"{continue;}
            match protocol.as_str() {
                "direct"|"local" if !failed(port)=>{
                    let kind=if protocol=="direct"{"C"}else{"L"};
                    writeln!(rib,"{kind}        {prefix} is directly connected, {}",name(port)).unwrap();
                }
                "ospf-1"=>{
                    let (via,iface,metric)=if failed(port) {
                        if !prefix.starts_with("203.") {continue;}
                        (if n=="r1"{"198.51.100.6"}else{"198.51.100.10"},"Ethernet1/2",30)
                    }else{(next.as_deref().unwrap(),port.as_str(),20)};
                    let first=if prefix==&previous {"                  ".into()}else{format!("O        {prefix}")};
                    writeln!(rib,"{first} [110/{metric}] via {via}, 00:01:00, {}",name(iface)).unwrap();
                    previous=prefix.clone();
                }
                _=>{}
            }
        }
        Input::Iosxe{name:n.into(),file:format!("{n}/config"),config:cfg.into_bytes(),collected:Collected::default(),
            sections:[("interfaces",interfaces),("arp",arp),("lldp",lldp),("rib_global",rib)]
                .into_iter().map(|(key,value)|(key.into(),(value.into_bytes(),format!("{n}/{key}")))).collect()}
    }).collect()
}

#[test]
fn an_xe_line_protocol_failure_uses_the_two_hop_ospf_path() {
    for up in [true, false] {
        let inputs = xe_triangle(up);
        for layers in [
            vec![],
            vec![Layer::parse("link-down r3:GigabitEthernet1/0/3").unwrap()],
        ] {
            let e = assemble_scenario(inputs.clone(), &BTreeMap::new(), &BTreeMap::new(), &layers)
                .unwrap();
            for node in ["r1", "r2"] {
                let active = |i: &str| {
                    e.control.adjacencies.iter().any(|a| {
                        a.device == node && a.interface == i && a.state.eq_ignore_ascii_case("FULL")
                    })
                };
                assert_eq!(
                    active("GigabitEthernet1/0/1"),
                    up,
                    "{:?}",
                    e.control.adjacencies
                );
                assert!(
                    active("GigabitEthernet1/0/2"),
                    "{:?}",
                    e.control.adjacencies
                );
                assert_eq!(
                    e.links
                        .contains_key(&(node.into(), "GigabitEthernet1/0/1".into())),
                    up
                );
            }
            let t = twin(e);
            for (ingress, peer, src, dst) in [
                ("r1", "r2", "203.0.113.10", "203.0.113.65"),
                ("r2", "r1", "203.0.113.74", "203.0.113.1"),
            ] {
                let h = Header::request(ip(src), ip(dst), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let a = Executor::new(&t)
                    .run(
                        &Query::path(&t, &h)
                            .with_ingress(ingress, "GigabitEthernet1/0/3")
                            .without_reply(),
                    )
                    .unwrap();
                let expected = if up {
                    vec![ingress, peer]
                } else {
                    vec![ingress, "r3", peer]
                };
                assert_eq!(path(&a).0, expected, "{layers:?} {:?}", text(&a));
                assert_eq!(path(&a).1, VerdictKind::Deliver, "{:?}", text(&a));
            }
        }
    }
}

/// The same three LANs and point-to-point links through three readers.
/// Keep the observations intact across reversals, including both ends' LLDP.
fn mixed_triangle() -> Vec<Input> {
    let mut r1 = xe_triangle(true).remove(0);
    let Input::Iosxe { sections, .. } = &mut r1 else {
        unreachable!()
    };
    let lldp = &mut sections.get_mut("lldp").unwrap().0;
    *lldp = String::from_utf8_lossy(lldp)
        .replace(
            "Port id: GigabitEthernet1/0/1\nSystem Name: r2",
            "Port id: Ethernet1/1\nSystem Name: r2",
        )
        .replace(
            "Port id: GigabitEthernet1/0/1\nSystem Name: r3",
            "Port id: eth1\nSystem Name: r3",
        )
        .into_bytes();

    let mut devices = triangle::devices(false);
    let mut r3 = devices.pop().unwrap();
    let mut r2 = devices.pop().unwrap();
    r2.lldp = r2
        .lldp
        .replace(
            "\"port_id\":\"Ethernet1/1\"",
            "\"port_id\":\"GigabitEthernet1/0/1\"",
        )
        .replace("\"port_id\":\"Ethernet1/2\"", "\"port_id\":\"eth2\"");
    let r2 = inputs_of(vec![r2]).remove(0);
    let ethernet = |name: &mut String| *name = name.replace("Ethernet1/", "eth");
    for (name, _) in &mut r3.links {
        ethernet(name);
    }
    for (name, _, _) in &mut r3.arp {
        ethernet(name);
    }
    for (_, protocol, _, iface) in &mut r3.routes {
        if let Some(name) = iface {
            ethernet(name);
        }
        match protocol.as_str() {
            "direct" => *protocol = "connected".into(),
            "ospf-1" => *protocol = "ospf".into(),
            _ => {}
        }
    }
    let Input::Nxos {
        name,
        file,
        mut collected,
        ..
    } = inputs_of(vec![r3]).remove(0)
    else {
        unreachable!()
    };
    collected.lldp = Some(Ok([
        ("eth1", "r1", "GigabitEthernet1/0/2"),
        ("eth2", "r2", "Ethernet1/2"),
    ]
    .into_iter()
    .enumerate()
    .map(
        |(i, (port, neighbour, remote))| rsim_ingest::links::Neighbour {
            port: port.into(),
            name: Some(neighbour.into()),
            remote_port: Some(remote.into()),
            chassis: None,
            port_mac: None,
            span: row_span("r3", "lldp", "b4", i as u64),
        },
    )
    .collect()));
    let config = br#"{
        "system":{"host-name":"r3"},
        "interfaces":{"ethernet":{
            "eth1":{"address":["198.51.100.6/30"]},
            "eth2":{"address":["198.51.100.10/30"]},
            "eth3":{"address":["203.0.113.129/26"]}
        }},
        "protocols":{"ospf":{"parameters":{"router-id":"192.0.2.3"},"interface":{
            "eth1":{"area":"0","network":"point-to-point","cost":"10"},
            "eth2":{"area":"0","network":"point-to-point","cost":"10"},
            "eth3":{"area":"0","cost":"10"}
        }}}
    }"#
    .to_vec();
    vec![
        r1,
        r2,
        Input::Vyos {
            name,
            file,
            collected,
            config,
        },
    ]
}

fn assert_mixed_triangle(t: &Twin, cut: bool) {
    let h = Header::request(ip("203.0.113.10"), ip("203.0.113.65"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
    let a = Executor::new(t)
        .run(&Query::path(t, &h).with_ingress("r1", "GigabitEthernet1/0/3"))
        .unwrap();
    let hops = if cut {
        vec!["r1", "r3", "r2"]
    } else {
        vec!["r1", "r2"]
    };
    assert_eq!(path(&a).0, hops, "{:?}", text(&a));
    assert_eq!(path(&a).1, VerdictKind::Deliver, "{:?}", text(&a));
    let reply = a
        .reply_of(0)
        .expect("delivery to the NX-OS switch triggers a reply");
    assert_eq!(
        path(reply).0,
        hops.into_iter().rev().collect::<Vec<_>>(),
        "{:?}",
        text(reply)
    );
    // The source host is beyond an unjoined LAN. Verify the last
    // egress and independently deliver a packet to the router itself.
    assert_eq!(
        last_reason(reply),
        "no link on interface GigabitEthernet1/0/3",
        "{:?}",
        text(reply)
    );
    // This is an independent new TCP connection. Unspecified flags
    // include invalid conntrack states as well as a fresh SYN.
    let reverse = Header::request(ip("203.0.113.74"), ip("203.0.113.1"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
    let back = Executor::new(t)
        .run(
            &Query::path(t, &reverse)
                .with_ingress("r2", "Ethernet1/3")
                .without_reply(),
        )
        .unwrap();
    assert_eq!(path(&back).1, VerdictKind::Deliver, "{:?}", text(&back));
    assert_eq!(path(&back).0, path(reply).0);
}

#[test]
fn a_mixed_xe_nxos_vyos_triangle_reverses_the_cut_and_its_reply() {
    let mut inputs = mixed_triangle();
    assert_mixed_triangle(&twin(assemble(inputs.clone())), false);
    for reverse in [false, true] {
        if reverse {
            inputs.reverse();
        }
        let down = if reverse {
            "r2:Ethernet1/1"
        } else {
            "r1:GigabitEthernet1/0/1"
        };
        for cut in [false, true, true, false] {
            let edits = if cut { layers(&[down]) } else { vec![] };
            let (e, held) =
                delta::held_scenario(inputs.clone(), &BTreeMap::new(), &BTreeMap::new(), &edits)
                    .unwrap();
            assert!(held.is_some());
            assert_mixed_triangle(&twin(e), cut);
        }
    }
}

#[test]
fn an_nxos_channel_with_two_observed_10g_members_recalculates_its_ospf_cost() {
    // At 40 Gbit/s reference the aggregate costs 2. Via r3 costs 1+2.
    // After losing a link a 10 Gbit/s member costs 4. Explicit cost
    // remains 2, and the unrelated path directly to r3 still costs 1.
    for automatic in [false, true] {
        let mut inputs = lag_inputs(&[1, 4]);
        for input in &mut inputs {
            let Input::Nxos {
                name,
                config,
                sections,
                ..
            } = input
            else {
                unreachable!()
            };
            let cfg = String::from_utf8_lossy(config);
            if name == "r3" {
                *config = cfg
                    .replacen("ip ospf cost 10", "ip ospf cost 2", 2)
                    .into_bytes();
                continue;
            }
            *config = cfg
                .replace(
                    "feature ospf\n",
                    "feature ospf\nfeature lacp\nfeature lldp\n",
                )
                .replace("channel-group 1\n", "channel-group 1 mode active\n")
                .replacen(
                    "  ip ospf cost 10\n",
                    if automatic { "" } else { "  ip ospf cost 2\n" },
                    1,
                )
                .replacen("  ip ospf cost 10\n", "  ip ospf cost 1\n", 1)
                .into_bytes();
            sections.insert("bundle_members".into(), (
                b"Group Port-       Type     Protocol  Member Ports\n      Channel\n--------------------------------------------------------------------------------\n1     Po1(RU)     Eth      LACP      Eth1/1(P)    Eth1/4(P)\n".to_vec(),
                format!("{name}/bundle_members"),
            ));
            let rows = serde_json::json!({"TABLE_interface":{"ROW_interface":[
                {"interface":"port-channel1","eth_bw":20_000_000,"state":"up","admin_state":"up"},
                {"interface":"Ethernet1/1","eth_bw":10_000_000,"state":"up","admin_state":"up"},
                {"interface":"Ethernet1/4","eth_bw":10_000_000,"state":"up","admin_state":"up"}
            ]}});
            sections.insert(
                "interfaces".into(),
                (rows.to_string().into_bytes(), format!("{name}/interfaces")),
            );
        }
        for loss in [
            vec![],
            vec!["r1:Ethernet1/4"],
            vec!["r2:Ethernet1/4"],
            vec![],
        ] {
            let e = assemble_scenario(
                inputs.clone(),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &layers(&loss),
            )
            .unwrap();
            let t = twin(e);
            for (device, peer, src, dst) in [
                ("r1", "r2", "203.0.113.10", "203.0.113.65"),
                ("r2", "r1", "203.0.113.74", "203.0.113.1"),
            ] {
                let a = run_from(&t, device, src, dst);
                let hops = if automatic && !loss.is_empty() {
                    vec![device, "r3", peer]
                } else {
                    vec![device, peer]
                };
                assert_eq!(path(&a).0, hops, "{automatic} {loss:?} {:?}", text(&a));
                assert_eq!(path(&a).1, VerdictKind::Deliver, "{:?}", text(&a));
                let stub = run_from(&t, device, src, "203.0.113.129");
                assert_eq!(path(&stub).0, [device, "r3"]);
                assert_eq!(path(&stub).1, VerdictKind::Deliver);
            }
        }
    }
}

#[test]
fn an_unopposed_lldp_row_names_both_channel_members_when_the_far_table_is_unavailable() {
    let member = |d: &str| (d.to_owned(), "Ethernet1/4".to_owned());
    let mut inputs = unequal_lacp_minima();
    let Input::Nxos { sections, .. } = &mut inputs[1] else {
        unreachable!()
    };
    sections.remove("lldp");
    let e = assemble(inputs.clone());
    assert_eq!(
        e.member_links.get(&member("r1")),
        Some(&member("r2")),
        "{:?}",
        e.notes
    );
    assert_eq!(e.member_links.get(&member("r2")), Some(&member("r1")));
    for end in ["r1:Ethernet1/4", "r2:Ethernet1/4"] {
        let t = twin(
            assemble_scenario(
                inputs.clone(),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &layers(&[end]),
            )
            .unwrap(),
        );
        let a = run(&t, "203.0.113.65");
        assert_eq!(path(&a).0, ["r1", "r3", "r2"], "{:?}", text(&a));
        assert_eq!(path(&a).1, VerdictKind::Deliver);
    }
    let mut empty = inputs.clone();
    let Input::Nxos { sections, .. } = &mut empty[1] else {
        unreachable!()
    };
    sections.insert(
        "lldp".into(),
        (
            br#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[]}}"#.to_vec(),
            "r2/lldp".into(),
        ),
    );
    assert!(!assemble(empty).member_links.contains_key(&member("r1")));

    for target in ["port-channel1", "Ethernet1/1"] {
        let mut bad = inputs.clone();
        let Input::Nxos { sections, .. } = &mut bad[0] else {
            unreachable!()
        };
        let lldp = &mut sections.get_mut("lldp").unwrap().0;
        *lldp = String::from_utf8_lossy(lldp)
            .replace(
                "\"port_id\":\"Ethernet1/4\"",
                &format!("\"port_id\":\"{target}\""),
            )
            .into_bytes();
        let e = assemble(bad);
        assert!(
            !e.member_links.contains_key(&member("r1")),
            "{target} {:?}",
            e.member_links
        );
        if target == "Ethernet1/1" {
            assert!(
                !e.member_links
                    .contains_key(&("r1".into(), "Ethernet1/1".into()))
            );
        }
    }
}

/// A second, unrelated routing component. Nodes v1 and v2 exchange
/// connected networks over eBGP, with both installed RIBs as guards.
fn connected_exchange() -> Vec<Input> {
    use serde_json::json;
    [1, 2].into_iter().map(|n| {
        let peer = 3 - n;
        let name = format!("v{n}");
        let peer_addr = format!("10.77.0.{peer}");
        let config = json!({
            "system":{"host-name":&name},
            "interfaces":{"ethernet":{
                "eth0":{"address":[format!("10.77.0.{n}/30")]},
                "eth1":{"address":[format!("10.77.{n}.1/24")]}
            }},
            "protocols":{"bgp":{
                "system-as":format!("6450{n}"),
                "parameters":{"router-id":format!("10.77.0.{n}")},
                "address-family":{"ipv4-unicast":{"redistribute":{"connected":{}}}},
                "neighbor":{(&peer_addr):{"remote-as":format!("6450{peer}"),"address-family":{"ipv4-unicast":{}}}}
            }}
        });
        let routes = [
            ("10.77.0.0/30".to_owned(), "connected", None, "eth0"),
            (format!("10.77.{n}.0/24"), "connected", None, "eth1"),
            (format!("10.77.{peer}.0/24"), "bgp", Some(peer_addr.as_str()), "eth0")
        ].into_iter().enumerate().map(|(i,(prefix,proto,via,iface))|RouteRow{
            vrf:"default".into(), prefix:prefix.as_str().into(), protocol:proto.into(), selected:true,
            next_hop:via.map(Into::into), interface:Some(iface.into()), kind:None, active:None,
            span:row_span(&name,"routes","b1",i as u64), distance:via.map(|_|20), metric:None
        }).collect();
        let links = ["eth0","eth1"].into_iter().enumerate().map(|(i,port)|LinkRow{
            interface:port.into(),mac:Some(format!("00:00:5e:00:54:{n}{i}").as_str().into()),
            admin_up:Some(true),oper_state:Some("UP".into()),parent:None,vlan:None,
            span:row_span(&name,"links","b2",i as u64)
        }).collect();
        let neighbours=vec![NeighbourRow{
            interface:"eth0".into(),ip:peer_addr.as_str().into(),mac:Some(format!("00:00:5e:00:54:{peer}0").as_str().into()),
            state:Some("REACHABLE".into()),span:row_span(&name,"neighbours","b3",0)
        }];
        let lldp = Some(Ok(vec![rsim_ingest::links::Neighbour{
            port:"eth0".into(),name:Some(format!("v{peer}")),remote_port:Some("eth0".into()),
            chassis:None,port_mac:None,span:row_span(&name,"lldp","b4",0)
        }]));
        Input::Vyos{file:format!("{name}/config"),name,config:config.to_string().into_bytes(),
            collected:Collected{routes,links,neighbours,lldp,..Default::default()}}
    }).collect()
}

#[test]
fn mixed_return_paths_survive_bgp_restarts_and_connected_redistribution_withdrawals() {
    let mut inputs = mixed_triangle();
    inputs.extend(connected_exchange());
    let cut = "link-down r1:GigabitEthernet1/0/1";
    let down = "session-down bgp v1 default 10.77.0.2";
    let up = "session-up bgp v1 default 10.77.0.2";
    let withdraw = "link-down v2:eth1";
    for (edits, diverted, peering, installed) in [
        (vec![], false, true, true),
        (vec![down], false, false, false),
        (vec![down, up], false, true, true),
        (vec![cut, down], true, false, false),
        (vec![cut, down, up], true, true, true),
        (vec![cut, withdraw], true, true, false),
        (vec![withdraw, cut], true, true, false),
        (vec![withdraw], false, true, false),
        (vec![cut, withdraw], true, true, false),
        (vec![], false, true, true),
    ] {
        let layers = edits
            .iter()
            .map(|edit| Layer::parse(edit).unwrap())
            .collect::<Vec<_>>();
        let (e, held) =
            delta::held_scenario(inputs.clone(), &BTreeMap::new(), &BTreeMap::new(), &layers)
                .unwrap();
        assert!(held.is_some());
        let b = e.bgp_routing.as_ref().unwrap();
        // A shutdown retains the configured pair. Each endpoint's
        // effective neighbor state controls whether it can exchange routes.
        assert_eq!(b.input.sessions.len(), 1, "{edits:?} {:?}", b.notes);
        for (router, peer) in [("v1", "10.77.0.2"), ("v2", "10.77.0.1")] {
            let process = b
                .input
                .processes
                .iter()
                .find(|p| p.device == router)
                .unwrap();
            assert_eq!(
                process.neighbors[&ip(peer)].shutdown,
                !peering,
                "{edits:?} {router} {:?}",
                b.notes
            );
            if edits.contains(&down) {
                let session = e
                    .control
                    .sessions
                    .iter()
                    .find(|s| s.device == router && s.vrf == "default" && s.peer == ip(peer))
                    .unwrap();
                assert!(session.layer, "{edits:?} {session:?}");
                assert_eq!(
                    session.state.name(),
                    if peering { "up" } else { "down" },
                    "{edits:?} {session:?}"
                );
            }
        }
        let installed_on = |node: &str, prefix: &str| {
            b.installed
                .get(&(node.into(), "default".into()))
                .is_some_and(|table| {
                    table
                        .routes
                        .contains_key(&prefix.parse::<Prefix>().unwrap())
                })
        };
        assert_eq!(
            installed_on("v1", "10.77.2.0/24"),
            installed,
            "{edits:?} {:?}",
            b.notes
        );
        assert_eq!(
            installed_on("v2", "10.77.1.0/24"),
            peering,
            "{edits:?} {:?}",
            b.notes
        );
        let t = twin(e);
        assert_mixed_triangle(&t, diverted);
        let packet = Header::request(ip("10.77.1.2"), ip("10.77.2.1"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(2);
        let a = Executor::new(&t)
            .run(
                &Query::path(&t, &packet)
                    .with_ingress("v1", "eth1")
                    .without_reply(),
            )
            .unwrap();
        if installed {
            assert_eq!(path(&a).1, VerdictKind::Deliver, "{edits:?} {:?}", text(&a));
            assert_eq!(path(&a).0, ["v1", "v2"]);
        } else {
            assert_eq!(path(&a).1, VerdictKind::Drop, "{edits:?} {:?}", text(&a));
            assert_eq!(path(&a).0, ["v1"]);
            assert!(
                last_reason(&a).contains("no route"),
                "{edits:?} {:?}",
                text(&a)
            );
        }
    }
}

#[test]
fn reordering_a_numbered_xe_filter_rechecks_the_bgp_session_and_the_packet() {
    use rsim_ingest::scenario::ImpactDomain;
    let mut inputs = xe_triangle(true);
    let permit =
        "access-list 101 permit tcp any any eq 179\naccess-list 101 permit tcp any eq 179 any";
    let deny = "access-list 101 deny tcp any any";
    let mut base = String::new();
    for (i, input) in inputs.iter_mut().take(2).enumerate() {
        let Input::Iosxe { config, .. } = input else {
            unreachable!()
        };
        let local = i + 1;
        let peer = 3 - local;
        let mut cfg = String::from_utf8(config.clone()).unwrap();
        cfg.push_str(&format!("\nrouter bgp 6450{local}\n bgp router-id 198.51.100.{local}\n neighbor 198.51.100.{peer} remote-as 6450{peer}\n"));
        if local == 1 {
            cfg = cfg.replace(
                "interface GigabitEthernet1/0/1\n",
                "interface GigabitEthernet1/0/1\n  ip access-group 101 in\n",
            );
            cfg.push_str(&format!(
                "{permit}\n{deny}\naccess-list 101 permit ip any any\n"
            ));
            base.clone_from(&cfg);
        }
        *config = cfg.into_bytes();
    }
    let reordered = base.replace(&format!("{permit}\n{deny}"), &format!("{deny}\n{permit}"));
    assert_ne!(base, reordered);
    for (config, blocked) in [
        (&base, false),
        (&reordered, true),
        (&base, false),
        (&reordered, true),
    ] {
        let edits = [replace("r1", "hash-r1", config)];
        let (e, held) = delta::held_scenario_with_changes(
            inputs.clone(),
            &BTreeMap::new(),
            &hashes(),
            &edits,
            if blocked { &["r1"] } else { &[] },
        )
        .unwrap();
        assert!(held.is_some());
        let preview = &e.previews[0];
        assert_eq!(
            preview.impact_domains.contains(&ImpactDomain::Filter),
            blocked
        );
        assert!(preview.stanzas_added.is_empty() && preview.stanzas_removed.is_empty());
        assert_eq!(preview.stanzas_modified.len(), if blocked { 3 } else { 0 });
        let bgp = e.bgp_routing.as_ref().unwrap();
        for (router, neighbor) in [("r1", "198.51.100.2"), ("r2", "198.51.100.1")] {
            let process = bgp
                .input
                .processes
                .iter()
                .find(|p| p.device == router)
                .unwrap();
            assert_eq!(
                process.neighbors[&ip(neighbor)].shutdown,
                blocked,
                "{router} {:?}",
                bgp.notes
            );
        }
        let t = twin(e);
        for (src, dst) in [(40000, 179), (179, 40000)] {
            let h = Header::request(ip("198.51.100.2"), ip("198.51.100.1"), PROTO_TCP)
                .with_src_port(src)
                .with_dst_port(dst)
                .with_tcp_flags(2);
            let a = Executor::new(&t)
                .run(
                    &Query::path(&t, &h)
                        .with_ingress("r1", "GigabitEthernet1/0/1")
                        .without_reply(),
                )
                .unwrap();
            assert_eq!(
                path(&a).1,
                if blocked {
                    VerdictKind::Drop
                } else {
                    VerdictKind::Deliver
                },
                "{:?}",
                text(&a)
            );
        }
    }
}

#[test]
fn a_long_ordered_source_history_keeps_every_preview_and_restores_the_original_path() {
    // Repeatedly move transit off and back to the original interface.
    let mut layers = Vec::new();
    for _ in 0..32 {
        for cost in [100, 10] {
            layers.push(merge(
                "r1",
                &format!("interface Ethernet1/1\n  ip ospf cost {cost}\n"),
            ));
        }
    }
    let build = |edits: &[Layer]| {
        let (e, held) = delta::held_scenario_with_changes(
            inputs(false),
            &BTreeMap::new(),
            &hashes(),
            edits,
            if edits.len() % 2 == 1 { &["r1"] } else { &[] },
        )
        .unwrap();
        assert!(held.is_some());
        assert_eq!(
            e.previews.iter().map(|p| p.layer).collect::<Vec<_>>(),
            (1..=edits.len()).collect::<Vec<_>>()
        );
        twin(e)
    };
    let before = build(&layers[..layers.len() - 1]);
    let restored = build(&layers);
    let base = twin(scenario(false, &[]));
    let dst = "203.0.113.74";
    assert_eq!(path(&run(&before, dst)).0, ["r1", "r3", "r2"]);
    delta::same_path_without_replies(&run(&base, dst), &run(&restored, dst));
    let mut conflict = layers;
    conflict.push(replace("r1", "stale", &candidate()));
    conflict.push(Layer::parse("device-down missing").unwrap());
    assert_eq!(
        delta::held_scenario(inputs(false), &BTreeMap::new(), &hashes(), &conflict)
            .err()
            .as_deref(),
        Some(
            "replace-section r1/config: the base hash of the layer is not the hash of the section"
        )
    );
}
