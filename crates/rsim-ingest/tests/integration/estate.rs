//! A UniFi site joined to a VyOS router, on synthetic sections.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsim_core::{
    Destination, EndpointId, ExitPoint, FieldValue, FunctionId, Header, PROTO_TCP, ReasonCode,
    Verdict,
};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_ingest::State;
use rsim_ingest::collected::{
    AddressRow, Collected, LinkRow, NeighbourRow, RouteRow, SpeedRow, UnreadRoute, UnreadRow,
    row_span,
};
use rsim_ingest::estate::{Estate, Input, assemble};

use delta::assemble_scenario;
use rsim_ingest::scenario::{Layer, SourcePatch};
use rsim_test_support::delta;

const VYOS: &[u8] = include_bytes!("../fixtures/vyos/r1-config.json");

fn section(name: &str) -> (String, (Vec<u8>, String)) {
    let path = format!(
        "{}/tests/fixtures/unifi/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = std::fs::read(path).unwrap();
    (name.to_string(), (bytes, format!("site1/{name}")))
}

fn route(prefix: &str, protocol: &str, iface: &str) -> RouteRow {
    RouteRow {
        vrf: "default".into(),
        prefix: prefix.into(),
        protocol: protocol.into(),
        selected: true,
        next_hop: None,
        interface: Some(iface.into()),
        kind: None,
        active: None,
        span: row_span("r1", "routes", "b1", 0),
        distance: None,
        metric: None,
    }
}

fn link(iface: &str, parent: Option<&str>) -> LinkRow {
    LinkRow {
        interface: iface.into(),
        mac: Some("00:00:5e:00:53:01".into()),
        admin_up: None,
        oper_state: None,
        parent: parent.map(Into::into),
        vlan: None,
        span: row_span("r1", "links", "b4", 0),
    }
}

fn estate() -> Estate {
    estate_with(|_, b| b, Vec::new())
}

/// The estate with each UniFi section changed by `change`, and with the
/// routes `extra` in the route table of the router.
fn estate_with(change: impl Fn(&str, Vec<u8>) -> Vec<u8>, extra: Vec<RouteRow>) -> Estate {
    estate_more(change, extra, Vec::new())
}

/// The estate with the inputs `more` too.
fn estate_more(
    change: impl Fn(&str, Vec<u8>) -> Vec<u8>,
    extra: Vec<RouteRow>,
    more: Vec<Input>,
) -> Estate {
    estate_from(VYOS, change, extra, more)
}

/// The estate with the router config `config`.
fn estate_from(
    config: &[u8],
    change: impl Fn(&str, Vec<u8>) -> Vec<u8>,
    extra: Vec<RouteRow>,
    more: Vec<Input>,
) -> Estate {
    assemble(inputs_from(config, change, extra, more))
}

/// The inputs with the router config `config`.
fn inputs_from(
    config: &[u8],
    change: impl Fn(&str, Vec<u8>) -> Vec<u8>,
    extra: Vec<RouteRow>,
    more: Vec<Input>,
) -> Vec<Input> {
    let collected = Collected {
        link_mtu: Default::default(),
        addresses: vec![AddressRow {
            interface: "pppoe0".into(),
            prefix: "203.0.113.10/32".into(),
            span: row_span("r1", "addresses", "b2", 0),
        }],
        routes: vec![
            route("0.0.0.0/0", "kernel", "pppoe0"),
            route("192.0.2.0/26", "connected", "eth0.10"),
            route("192.0.2.64/26", "connected", "eth0.110"),
            route("192.0.2.192/27", "connected", "eth0"),
        ]
        .into_iter()
        .chain(extra)
        .collect(),
        neighbours: Vec::new(),
        links: vec![
            link("eth0", None),
            link("eth0.10", Some("eth0")),
            link("eth0.110", Some("eth0")),
        ],
        speeds: vec![SpeedRow {
            interface: "eth0".into(),
            mbps: Some(1000),
            duplex: Some("full".into()),
            span: row_span("r1", "link_speeds", "b5", 0),
        }],
        macs: Vec::new(),
        lldp: None,
        ospf: None,
        routes_v1: false,
        route_vrfs: Default::default(),
        route_vrfs_ipv6: Default::default(),
        unread_routes: Vec::new(),
        unread_rows: Vec::new(),
        ..Default::default()
    };
    let sections: BTreeMap<String, (Vec<u8>, String)> =
        ["networks", "wlans", "devices", "clients", "port_profiles"]
            .into_iter()
            .map(section)
            .map(|(n, (b, f))| {
                let b = change(&n, b);
                (n, (b, f))
            })
            .collect();
    let mut inputs = vec![
        Input::Vyos {
            name: "r1".into(),
            config: config.to_vec(),
            file: "r1/config".into(),
            collected,
        },
        Input::Unifi {
            name: "site1".into(),
            sections,
        },
    ];
    inputs.extend(more);
    inputs
}

fn twin() -> Twin {
    estate().builder.build().expect("the twin builds")
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn run(t: &Twin, src: &str, dst: &str, port: u16) -> Answer {
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(port)
        .with_tcp_flags(0x02);
    Executor::new(t)
        .run(&Query::path(t, &h))
        .expect("the query runs")
}

/// Independent observations at the two ends of the AP uplink. The original
/// device file remains the control for disagreement.
fn access_link(
    switch_mbps: u32,
    ap_mbps: u32,
    guest_tag: bool,
    change: impl Fn(&str, &mut serde_json::Value),
) -> Twin {
    use serde_json::json;
    estate_with(
        |name, bytes| {
            let mut section: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let rows = &mut section["data"];
            if name == "devices" {
                assert_eq!(rows[0]["name"], "sw1");
                assert_eq!(rows[0]["port_table"][2]["port_idx"], 3);
                assert_eq!(rows[1]["name"], "ap1");
                assert_eq!(rows[1]["port_table"][0]["port_idx"], 1);
                assert_eq!(rows[1]["uplink"]["uplink_remote_port"], 3);
                rows[0]["port_table"][2]["speed"] = json!(switch_mbps);
                rows[1]["port_table"][0]["speed"] = json!(ap_mbps);
                rows[1]["uplink"]["speed"] = json!(ap_mbps);
                if !guest_tag {
                    rows[0]["port_table"][2]["excluded_networkconf_ids"] =
                        json!(["n-lan", "n-guest"]);
                }
            }
            change(name, rows);
            serde_json::to_vec(&section).unwrap()
        },
        Vec::new(),
    )
    .builder
    .build()
    .unwrap()
}

fn ordered_steps(a: &Answer, expected: &[&str]) {
    let b = a.branches().next().unwrap();
    let mut path = b.steps.iter().map(|s| s.function.as_str());
    for &name in expected {
        assert!(
            path.any(|step| step == name),
            "{name} missing or out of order in {:?}",
            b.steps
                .iter()
                .map(|s| s.function.as_str())
                .collect::<Vec<_>>()
        );
    }
}

fn a_guest_reaches_a_lan_host_through_the_access_point_the_switch_and_the_router() {
    let t = access_link(1000, 1000, true, |_, _| {});
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint(EndpointId::new(
            "h1-005351"
        ))))
    );
    let b = &a.branches().next().unwrap();
    ordered_steps(
        &a,
        &[
            "ap1/host/wlan/guest",
            "ap1/wlan/guest/in",
            "ap1/port/1/out",
            "sw1/port/3/in",
            "sw1/port/1/out",
            "r1/handoff/eth0",
            "r1/in/eth0.110",
            "r1/policy",
            "r1/out/eth0.10",
            "sw1/port/1/in",
            "sw1/port/2/out",
        ],
    );
    let tag = |name: &str| {
        let s = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == name)
            .unwrap();
        s.output.witness().unwrap().current.vlan
    };
    assert_eq!(tag("ap1/port/1/out"), FieldValue::Known(110));
    assert_eq!(tag("r1/out/eth0.10"), FieldValue::Known(10));
    assert_eq!(tag("sw1/port/2/out"), FieldValue::Absent);
}

#[test]
fn the_ap_uplink_preserves_the_guest_and_its_reply_at_both_negotiated_speeds() {
    crate::cases::check!(
        the_ap_uplink_preserves_the_guest_and_its_reply_at_both_negotiated_speeds_case,
        a_guest_reaches_a_lan_host_through_the_access_point_the_switch_and_the_router,
    );
}

fn the_ap_uplink_preserves_the_guest_and_its_reply_at_both_negotiated_speeds_case() {
    for mbps in [100, 1000] {
        for trunk in [true, false, true] {
            let t = access_link(mbps, mbps, trunk, |_, _| {});
            let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
            if !trunk {
                assert!(
                    matches!(a.verdict(), Some(Verdict::Drop(_))),
                    "{:?}",
                    a.verdict()
                );
                assert!(a.replies.is_empty());
                let reverse = run(&t, "192.0.2.50", "192.0.2.70", 443);
                assert!(
                    matches!(reverse.verdict(), Some(Verdict::Drop(_))),
                    "{:?}",
                    reverse.verdict()
                );
                continue;
            }
            assert_eq!(
                a.verdict(),
                Some(&Verdict::Deliver(Destination::Endpoint("h1-005351".into())))
            );
            assert_eq!(a.branches().count(), 1);
            let reply = a.reply_of(0).expect("reply from h1");
            assert_eq!(
                reply.verdict(),
                Some(&Verdict::Deliver(Destination::Endpoint("g1-005352".into())))
            );
            assert_eq!(reply.branches().count(), 1);
            let end = reply.branches().next().unwrap();
            assert_eq!(
                reply.runs[end.run].return_target(end.end),
                rsim_engine::ReturnTarget::Sender
            );
            ordered_steps(
                &a,
                &[
                    "ap1/port/1/out",
                    "sw1/port/3/in",
                    "sw1/port/1/out",
                    "r1/in/eth0.110",
                    "r1/policy",
                    "r1/out/eth0.10",
                    "sw1/port/1/in",
                    "sw1/port/2/out",
                ],
            );
            ordered_steps(
                reply,
                &[
                    "sw1/port/2/in",
                    "sw1/port/1/out",
                    "r1/in/eth0.10",
                    "r1/session-lookup",
                    "r1/policy",
                    "r1/out/eth0.110",
                    "sw1/port/1/in",
                    "sw1/port/3/out",
                    "ap1/port/1/in",
                ],
            );
            for (answer, link, upstream, downstream, return_tag) in [
                (&a, "ap1/port/1/out", 110, "r1/out/eth0.10", 10),
                (reply, "sw1/port/3/out", 10, "r1/out/eth0.110", 110),
            ] {
                let b = answer.branches().next().unwrap();
                let at = |id: &str| b.steps.iter().find(|s| s.function.as_str() == id).unwrap();
                let detail = &at(link).reason.detail;
                let rate = format!("{mbps} Mbit/s full duplex GE");
                assert!(
                    detail.contains(&format!("link {rate} to {rate}")),
                    "{detail}"
                );
                assert!(!detail.contains("mismatch"), "{detail}");
                let tag = |id: &str| at(id).output.witness().unwrap().current.vlan;
                assert_eq!(tag(link), FieldValue::Known(110));
                assert_eq!(tag("sw1/port/1/out"), FieldValue::Known(upstream));
                assert_eq!(tag(downstream), FieldValue::Known(return_tag));
                let policy = &at("r1/policy").reason;
                if upstream == 110 {
                    assert_eq!(tag("sw1/port/2/out"), FieldValue::Absent);
                    assert_eq!(policy.code, ReasonCode::Permitted);
                    assert!(policy.detail.contains("GUEST-LAN/10,"));
                } else {
                    assert_eq!(
                        at("r1/session-lookup").reason.code,
                        ReasonCode::SessionMatched
                    );
                    assert_eq!(policy.code, ReasonCode::SessionMatched);
                }
            }
            let denied = run(&t, "192.0.2.70", "192.0.2.50", 22);
            assert!(
                matches!(denied.verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::Denied)
            );
        }
    }
    let t = access_link(100, 1000, true, |_, _| {});
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    let detail = &a
        .branches()
        .next()
        .unwrap()
        .steps
        .iter()
        .find(|s| s.function.as_str() == "ap1/port/1/out")
        .unwrap()
        .reason
        .detail;
    assert!(
        detail.contains("link 1000 Mbit/s full duplex GE to 100 Mbit/s full duplex GE"),
        "{detail}"
    );
    assert!(detail.contains("speed mismatch"));
}

#[test]
fn a_legacy_wlan_flag_cannot_prove_direct_isolation_on_the_synthetic_ap() {
    for second_radio in ["na", "ng"] {
        for legacy in [Some(false), Some(true), None, Some(false)] {
            let t = access_link(1000, 1000, true, |name, rows| match name {
                "devices" if second_radio == "na" => {
                    rows[1]["vap_table"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|v| v["radio"] == "na");
                }
                "clients" => {
                    rows[1]["radio"] = "na".into();
                    rows[2]["radio"] = second_radio.into();
                }
                "wlans" => match legacy {
                    Some(value) => rows[0]["l2_isolation"] = value.into(),
                    None => {
                        rows[0].as_object_mut().unwrap().remove("l2_isolation");
                    }
                },
                _ => {}
            });
            for (from, to) in [("192.0.2.70", "192.0.2.71"), ("192.0.2.71", "192.0.2.70")] {
                let local = run(&t, from, to, 443);
                assert!(matches!(local.verdict(), Some(Verdict::Unknown(r))
                    if r.code == ReasonCode::UnhandledStanza && r.detail.contains("reach from port wlan/guest")));
                assert!(local.replies.is_empty());
            }
            let routed = run(&t, "192.0.2.70", "192.0.2.50", 8123);
            assert_eq!(
                routed.verdict(),
                Some(&Verdict::Deliver(Destination::Endpoint("h1-005351".into())))
            );
            assert_eq!(
                routed.reply_of(0).unwrap().verdict(),
                Some(&Verdict::Deliver(Destination::Endpoint("g1-005352".into())))
            );
        }
    }
}

#[test]
fn a_lan_host_reaches_the_internet_through_the_switch_and_leaves_the_twin_on_pppoe() {
    let t = twin();
    let a = run(&t, "192.0.2.50", "198.18.0.1", 443);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Exit(ExitPoint {
            device: "r1".into(),
            interface: "pppoe0".into(),
        }))
    );
    let b = &a.branches().next().unwrap();
    let f: Vec<&str> = b.steps.iter().map(|s| s.function.as_str()).collect();
    for want in [
        "sw1/port/2/in",
        "r1/handoff/eth0",
        "r1/in/eth0.10",
        "r1/snat",
    ] {
        assert!(f.contains(&want), "{want} not in {f:?}");
    }
    assert_eq!(f.last(), Some(&"r1/out/pppoe0"));
    // The destination is outside the twin, so the answer has no reply.
    assert!(a.replies.is_empty(), "{:?}", a.replies);
    translated_exit(&a);
}

#[test]
fn a_lan_host_leaves_the_twin_through_a_router_whose_lldp_section_has_no_neighbour() {
    let mut inputs = inputs_from(VYOS, |_, b| b, Vec::new(), Vec::new());
    let Input::Vyos { collected, .. } = &mut inputs[0] else {
        panic!("the first input is the router");
    };
    collected.lldp = Some(rsim_ingest::vyos::lldp::read(
        br#"{"lldp":[{}]}"#,
        "r1/lldp",
    ));
    let e = assemble(inputs);
    let notes = format!("{:#?}", e.notes);
    // With no LLDP neighbor, only sw1's gateway MAC identifies the uplink.
    let port = ("r1".to_string(), "eth0".to_string());
    let switch = ("sw1".to_string(), "port/1".to_string());
    assert_eq!(
        e.links.get(&port),
        Some(&vec![switch.clone()]),
        "{:?}",
        e.links
    );
    assert_eq!(e.links[&switch], vec![port]);
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "192.0.2.50", "198.18.0.1", 443);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Exit(ExitPoint {
            device: "r1".into(),
            interface: "pppoe0".into(),
        })),
        "{notes}"
    );
    let b = &a.branches().next().unwrap();
    let f: Vec<&str> = b.steps.iter().map(|s| s.function.as_str()).collect();
    for want in ["sw1/port/2/in", "r1/handoff/eth0", "r1/in/eth0.10"] {
        assert!(f.contains(&want), "{want} not in {f:?}");
    }
    translated_exit(&a);
    assert_eq!(
        t.attachments()
            .iter()
            .filter(|a| a.address == ip("192.0.2.50"))
            .count(),
        1
    );
    let link = b
        .steps
        .iter()
        .find(|s| s.function.as_str() == "sw1/port/1/out")
        .unwrap();
    assert!(
        link.provenance
            .contains(&rsim_core::SourceSpan::row("site1/devices", 1)),
        "{:?}",
        link.provenance
    );
    assert!(!link.provenance.iter().any(|s| s.file.as_ref() == "r1/lldp"));
}

#[test]
fn the_router_policy_decides_between_the_vlans() {
    let t = twin();
    let a = run(&t, "192.0.2.70", "192.0.2.50", 22);
    match a.verdict() {
        Some(Verdict::Drop(r)) => assert_eq!(r.code, ReasonCode::Denied),
        v => panic!("{v:?}"),
    }
    assert_eq!(a.branches().count(), 1);
    let branch = a.branches().next().unwrap();
    let end = branch.steps.last().unwrap();
    assert_eq!(end.function.as_str(), "r1/policy");
    assert!(
        end.reason.detail.contains("GUEST-LAN") && end.reason.detail.contains("default"),
        "{:?}",
        end.reason
    );
    assert!(
        end.provenance
            .iter()
            .any(|s| s.file.as_ref() == "r1/config" && s.first_line > 1),
        "{:?}",
        end.provenance
    );
    assert!(a.replies.is_empty());
    guest_delivery(&run(&t, "192.0.2.70", "192.0.2.50", 8123));
}

#[test]
fn the_router_reaches_a_client_from_the_client_list() {
    let t = twin();
    // The router has no ARP entry for g1; the client list gives its MAC.
    let a = run(&t, "192.0.2.50", "192.0.2.70", 443);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint(EndpointId::new(
            "g1-005352"
        ))))
    );
}

#[test]
fn the_coverage_and_the_notes_name_what_is_not_lowered() {
    let e = estate();
    let cov = &e.coverage["site1"];
    let ranked: Vec<&str> = cov.ranked().iter().map(|r| r.0).collect();
    assert_eq!(ranked, ["networks/*/is_nat"]);
    assert!(cov.share(State::Unhandled) < 0.1);
    let notes = &e.notes["site1"];
    assert!(notes.iter().any(|n| n.contains("gw1")), "{notes:?}");
    assert_eq!(e.unread["r1"], Vec::<String>::new());
}

fn translated_exit(a: &Answer) {
    assert_eq!(a.branches().count(), 1);
    let b = a.branches().next().unwrap();
    assert_eq!(
        b.verdict,
        &Verdict::Exit(ExitPoint {
            device: "r1".into(),
            interface: "pppoe0".into()
        })
    );
    ordered_steps(
        a,
        &[
            "r1/in/eth0.10",
            "r1/route",
            "r1/policy",
            "r1/snat",
            "r1/out/pppoe0",
        ],
    );
    let translation = b
        .steps
        .iter()
        .find(|step| step.function.as_str() == "r1/snat")
        .unwrap();
    assert_eq!(translation.reason.code, ReasonCode::Translated);
    let src = FieldValue::Known(ip("192.0.2.50"));
    let wan = FieldValue::Known(ip("203.0.113.10"));
    assert_eq!(translation.input.witness().unwrap().current.src_ip, src);
    let end = b.steps.last().unwrap();
    assert_eq!(end.function.as_str(), "r1/out/pppoe0");
    for edge in [&translation.output, &end.input, &end.output] {
        let w = edge.witness().unwrap();
        assert_eq!(w.original.src_ip, src);
        assert_eq!(w.current.src_ip, wan);
        assert_eq!(w.original.dst_ip, w.current.dst_ip);
        assert_eq!(w.original.dst_port, w.current.dst_port);
    }
    assert!(a.replies.is_empty());
}

fn unplaced(t: &Twin, device: &str, host: &str, address: &str, cause: &str) {
    let attachments = t
        .attachments()
        .iter()
        .filter(|a| a.address == ip(address))
        .collect::<Vec<_>>();
    assert_eq!(attachments.len(), 1, "{address}: {attachments:?}");
    let interface = format!("unplaced/{host}");
    assert_eq!(attachments[0].device.as_str(), device);
    assert_eq!(attachments[0].interface.as_str(), interface);
    assert!(!t.endpoints().any(|e| e.id.as_str() == host));
    let a = run(t, address, "198.18.0.1", 443);
    assert_eq!(a.branches().count(), 1);
    let reason = unknown_reason(&a);
    assert!(
        reason.detail.contains("not placed") && reason.detail.contains(cause),
        "{address}: {reason:?}"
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
        format!("{device}/{interface}")
    );
    assert!(a.replies.is_empty());
}

fn guest_delivery(a: &Answer) {
    assert_eq!(a.branches().count(), 1);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint("h1-005351".into())))
    );
    ordered_steps(
        a,
        &[
            "ap1/host/wlan/guest",
            "ap1/wlan/guest/in",
            "sw1/port/3/in",
            "r1/in/eth0.110",
            "r1/policy",
            "r1/out/eth0.10",
            "sw1/port/2/out",
        ],
    );
    assert_eq!(a.replies.len(), 1);
    let reply = a.reply_of(0).expect("return for the guest request");
    assert_eq!(reply.branches().count(), 1);
    let ret = reply.branches().next().unwrap();
    assert_eq!(
        ret.verdict,
        &Verdict::Deliver(Destination::Endpoint("g1-005352".into()))
    );
    assert_eq!(
        reply.runs[ret.run].return_target(ret.end),
        rsim_engine::ReturnTarget::Sender
    );
    ordered_steps(
        reply,
        &[
            "sw1/port/2/in",
            "r1/in/eth0.10",
            "r1/out/eth0.110",
            "ap1/wlan/guest/out",
        ],
    );
    for (p, src, dst, sport, dport) in [
        (a, "192.0.2.70", "192.0.2.50", 40000, 8123),
        (reply, "192.0.2.50", "192.0.2.70", 8123, 40000),
    ] {
        let path = p.branches().next().unwrap();
        let tuple = Header::request(ip(src), ip(dst), PROTO_TCP)
            .with_src_port(sport)
            .with_dst_port(dport);
        let sample = path.packets.witness().unwrap();
        for header in [sample.original, sample.current] {
            assert_eq!(header.src_ip, tuple.src_ip);
            assert_eq!(header.dst_ip, tuple.dst_ip);
            assert_eq!(header.src_port, tuple.src_port);
            assert_eq!(header.dst_port, tuple.dst_port);
        }
    }
}

#[test]
fn two_builds_give_the_same_answers() {
    let (a, b) = (twin(), twin());
    let flow = |t: &Twin| run(t, "192.0.2.70", "192.0.2.50", 8123);
    let (first, second) = (flow(&a), flow(&b));
    guest_delivery(&first);
    guest_delivery(&second);
    delta::same_path(&first, &second);
}

#[test]
fn each_route_table_keeps_its_live_routes_under_storage_pressure() {
    let t = twin();
    let mut routes = 0;
    let mut main = 0;
    for f in t.functions() {
        let any: &dyn std::any::Any = f.as_ref();
        if let Some(rl) = any.downcast_ref::<rsim_functions::RouteLookup>() {
            for (vrf, fib) in &rl.tables {
                crate::compact_routes(fib);
                routes += fib.len();
                if rl.meta.id.as_str() == "r1/route" && vrf.as_str() == "default" {
                    main += 1;
                    for (network, port) in
                        [("192.0.2.0/26", "eth0.10"), ("192.0.2.64/26", "eth0.110")]
                    {
                        let entry = fib.get(&network.parse().unwrap()).unwrap();
                        assert_eq!(entry.kind, rsim_functions::RouteKind::Connected);
                        assert_eq!(entry.next_hops().len(), 1);
                        assert_eq!(entry.next_hops()[0].interface.as_str(), port);
                        assert!(!entry.spans.is_empty());
                    }
                }
            }
        }
    }
    assert_eq!(main, 1);
    assert!(routes >= 2);
}

/// The input `b` of the name `n` with the SSID `guest-b` of the WLAN
/// `w-guest-b` in the network GUEST on ap1, and g2 on that SSID.
fn second_ssid(n: &str, b: Vec<u8>) -> Vec<u8> {
    let s = String::from_utf8(b).unwrap();
    let (from, to) = match n {
        "wlans" => (
            r#""l2_isolation": false}"#,
            r#""l2_isolation": false},
  {"_id": "w-guest-b", "name": "guest-b", "networkconf_id": "n-guest", "enabled": true, "wpa_mode": "wpa2", "l2_isolation": false}"#,
        ),
        "devices" => (
            r#"{"essid": "guest", "wlanconf_id": "w-guest", "radio": "na", "up": true}"#,
            r#"{"essid": "guest", "wlanconf_id": "w-guest", "radio": "na", "up": true},
     {"essid": "guest-b", "wlanconf_id": "w-guest-b", "radio": "na", "up": true}"#,
        ),
        "clients" => (
            r#""name": "g2", "ip": "192.0.2.71", "network_id": "n-guest", "is_wired": false, "ap_mac": "00:00:5e:00:53:b1", "essid": "guest""#,
            r#""name": "g2", "ip": "192.0.2.71", "network_id": "n-guest", "is_wired": false, "ap_mac": "00:00:5e:00:53:b1", "essid": "guest-b""#,
        ),
        _ => return s.into_bytes(),
    };
    assert_eq!(s.matches(from).count(), 1, "{n}: {from}");
    s.replace(from, to).into_bytes()
}

#[test]
fn two_clients_on_2_ssids_of_one_access_point_reach_each_other_and_are_unknown_when_one_is_isolated()
 {
    let t = estate_with(second_ssid, Vec::new())
        .builder
        .build()
        .unwrap();
    let a = run(&t, "192.0.2.70", "192.0.2.71", 443);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint(EndpointId::new(
            "g2-005354"
        ))))
    );
    let isolated = estate_with(
        |n, b| {
            let b = second_ssid(n, b);
            if n == "wlans" {
                String::from_utf8(b)
                    .unwrap()
                    .replace("\"l2_isolation\": false", "\"l2_isolation\": true")
                    .into_bytes()
            } else {
                b
            }
        },
        Vec::new(),
    );
    let t = isolated.builder.build().unwrap();
    let a = run(&t, "192.0.2.70", "192.0.2.71", 443);
    match a.verdict() {
        Some(Verdict::Unknown(r)) => {
            assert_eq!(r.code, ReasonCode::UnhandledStanza);
            assert!(r.detail.contains("reach from port"), "{}", r.detail);
        }
        v => panic!("{v:?}"),
    }
    // The gateway and the wired hosts stay reachable.
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    assert!(
        matches!(a.verdict(), Some(Verdict::Deliver(_))),
        "{:?}",
        a.verdict()
    );
    // g1 is on the WLAN guest with no isolation, and g2 is on the isolated
    // WLAN guest-b of the same access point.
    let one_isolated = estate_with(
        |n, b| {
            let b = second_ssid(n, b);
            if n == "wlans" {
                String::from_utf8(b)
                    .unwrap()
                    .replace(
                        r#""name": "guest-b", "networkconf_id": "n-guest", "enabled": true, "wpa_mode": "wpa2", "l2_isolation": false"#,
                        r#""name": "guest-b", "networkconf_id": "n-guest", "enabled": true, "wpa_mode": "wpa2", "l2_isolation": true"#,
                    )
                    .into_bytes()
            } else {
                b
            }
        },
        Vec::new(),
    );
    let t = one_isolated.builder.build().unwrap();
    let a = run(&t, "192.0.2.70", "192.0.2.71", 443);
    match a.verdict() {
        Some(Verdict::Unknown(r)) => {
            assert_eq!(r.code, ReasonCode::UnhandledStanza);
            assert!(r.detail.contains("reach from port"), "{}", r.detail);
        }
        v => panic!("{v:?}"),
    }
}

#[test]
fn two_clients_of_one_ssid_port_are_unknown_to_each_other() {
    let t = twin();
    let a = run(&t, "192.0.2.70", "192.0.2.71", 443);
    match a.verdict() {
        Some(Verdict::Unknown(r)) => {
            assert_eq!(r.code, ReasonCode::UnhandledStanza);
            assert!(
                r.detail.contains("reach from port wlan/guest"),
                "{}",
                r.detail
            );
        }
        v => panic!("{v:?}"),
    }
    let isolated = estate_with(
        |n, b| {
            if n == "wlans" {
                String::from_utf8(b)
                    .unwrap()
                    .replace("\"l2_isolation\": false", "\"l2_isolation\": true")
                    .into_bytes()
            } else {
                b
            }
        },
        Vec::new(),
    );
    let t = isolated.builder.build().unwrap();
    let a = run(&t, "192.0.2.70", "192.0.2.71", 443);
    match a.verdict() {
        Some(Verdict::Unknown(r)) => {
            assert_eq!(r.code, ReasonCode::UnhandledStanza);
            assert!(r.detail.contains("reach from port"), "{}", r.detail);
        }
        v => panic!("{v:?}"),
    }
    // The gateway and the wired hosts stay reachable.
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    assert!(
        matches!(a.verdict(), Some(Verdict::Deliver(_))),
        "{:?}",
        a.verdict()
    );
    for t in [&twin(), &t] {
        for (src, dst) in [("192.0.2.70", "192.0.2.71"), ("192.0.2.71", "192.0.2.70")] {
            let flow = run(t, src, dst, 443);
            assert!(flow.replies.is_empty());
            assert_eq!(flow.branches().count(), 1);
            let branch = flow.branches().next().unwrap();
            let header = branch.packets.witness().unwrap().original;
            assert_eq!(header.src_ip, FieldValue::Known(ip(src)));
            assert_eq!(header.dst_ip, FieldValue::Known(ip(dst)));
            ordered_steps(&flow, &["ap1/host/wlan/guest", "ap1/wlan/guest/in"]);
            let r = unknown_reason(&flow);
            assert!(r.detail.contains("reach from port wlan/guest"), "{r:?}");
        }
    }
    let split = estate_with(second_ssid, vec![]).builder.build().unwrap();
    let live = run(&split, "192.0.2.70", "192.0.2.71", 443);
    assert_eq!(
        live.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint("g2-005354".into())))
    );
}

#[test]
#[should_panic(expected = "return target of branch")]
fn an_ambiguous_sender_changes_the_path_comparison_even_if_the_reply_is_delivered() {
    use rsim_engine::{Endpoint, ReturnTarget};

    let mut builder = estate().builder;
    let query = |t: Twin| run(&t, "192.0.2.70", "192.0.2.50", 8123);
    let known = query(builder.clone().build().unwrap());
    builder.endpoint(Endpoint {
        id: "another-host".into(),
        addresses: vec![ip("192.0.2.70")],
    });
    let ambiguous = query(builder.build().unwrap());
    let target = |a: &Answer| {
        let reply = a.reply_of(0).unwrap();
        let branch = reply.branches().next().unwrap();
        assert!(matches!(branch.verdict, Verdict::Deliver(_)));
        reply.runs[branch.run].return_target(branch.end)
    };
    assert_eq!(target(&known), ReturnTarget::Sender);
    assert_eq!(target(&ambiguous), ReturnTarget::Unverified);
    delta::same_path(&known, &ambiguous);
}

#[test]
fn each_link_step_shows_the_speed_duplex_and_media_of_both_ends() {
    let t = twin();
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    guest_delivery(&a);
    spans::assert_spans(&t);
    spans::assert_shared_files(&t, "site1/devices#row");
    for (id, row) in [("sw1/port/2/out", 1), ("ap1/port/1/out", 2)] {
        let f = t.function(&FunctionId::new(id)).unwrap();
        assert!(
            f.provenance()
                .contains(&rsim_core::SourceSpan::row("site1/devices", row)),
            "{id}: {:?}",
            f.provenance()
        );
    }
    // JSON evidence uses canonical stanza lines.
    let doc = rsim_ingest::read_json(VYOS).unwrap();
    for (id, vlan) in [("r1/in/eth0.110", "110"), ("r1/in/eth0.10", "10")] {
        let stanza = doc
            .root
            .at(&["interfaces", "ethernet", "eth0", "vif", vlan])
            .unwrap();
        let f = t.function(&FunctionId::new(id)).unwrap();
        assert!(
            f.provenance().contains(&rsim_core::SourceSpan::new(
                "r1/config",
                stanza.first_line,
                stanza.last_line
            )),
            "{id}: {:?}",
            f.provenance()
        );
    }
    let b = &a.branches().next().unwrap();
    let detail = |name: &str| {
        b.steps
            .iter()
            .find(|s| s.function.as_str() == name)
            .unwrap()
            .reason
            .detail
            .clone()
    };
    let ap = detail("ap1/port/1/out");
    assert!(
        ap.contains("link 100 Mbit/s full duplex GE to 1000 Mbit/s full duplex GE"),
        "{ap}"
    );
    assert!(ap.contains("speed mismatch"), "{ap}");
    let up = detail("sw1/port/1/out");
    assert!(
        up.contains("link 1000 Mbit/s full duplex GE to 1000 Mbit/s full duplex"),
        "{up}"
    );
    assert!(!up.contains("mismatch"), "{up}");
    let router = detail("r1/out/eth0.10");
    assert!(
        router.contains("link 1000 Mbit/s full duplex to 1000 Mbit/s full duplex GE"),
        "{router}"
    );
}

#[test]
fn a_client_that_is_a_next_hop_is_not_an_endpoint() {
    let mut via_h1 = route("10.0.0.0/8", "static", "eth0.10");
    via_h1.next_hop = Some("192.0.2.50".into());
    let e = estate_with(|_, b| b, vec![via_h1]);
    assert!(
        e.notes["site1"].contains(&"client h1: next hop of a route, not an endpoint".to_string()),
        "{:?}",
        e.notes
    );
    let t = e.builder.build().expect("the twin builds");
    // A packet to h1 reaches the port of h1 and is not delivered there,
    // because it can go on beyond h1.
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    let b = &a.branches().next().unwrap();
    let f: Vec<&str> = b.steps.iter().map(|s| s.function.as_str()).collect();
    assert!(f.contains(&"sw1/port/2/out"), "{f:?}");
    assert!(
        matches!(a.verdict(), Some(Verdict::Unknown(_))),
        "{:?}",
        a.verdict()
    );
    assert!(!t.endpoints().any(|h| h.id.as_str() == "h1-005351"));
    assert_eq!(a.branches().count(), 1);
    let r = unknown_reason(&a);
    assert_eq!(r.code, ReasonCode::NoLink, "{r:?}");
    assert!(
        r.detail.contains("port 2") || r.detail.contains("port/2"),
        "{r:?}"
    );
    assert_eq!(f.last(), Some(&"sw1/port/2/out"));
}

#[test]
fn a_neighbour_of_the_router_in_a_vrf_with_an_unread_route_row_is_not_an_endpoint() {
    let mut inputs = inputs_from(VYOS, |_, b| b, Vec::new(), Vec::new());
    let Input::Vyos { collected, .. } = &mut inputs[0] else {
        panic!("the first input is the router");
    };
    collected.neighbours.push(NeighbourRow {
        interface: "eth0.10".into(),
        ip: "192.0.2.50".into(),
        mac: Some("00:00:5e:00:53:50".into()),
        state: Some("REACHABLE".into()),
        span: row_span("r1", "neighbours", "b3", 0),
    });
    let complete = inputs.clone();
    let Input::Vyos { collected, .. } = &mut inputs[0] else {
        unreachable!()
    };
    collected.unread_routes.push(UnreadRoute {
        vrf: Some("default".into()),
        span: row_span("r1", "routes", "b1", 9),
    });
    let e = assemble(inputs);
    assert!(
        e.notes["site1"].contains(&"client h1: next hop of a route, not an endpoint".to_string()),
        "{:?}",
        e.notes
    );
    let absent = e.builder.build().unwrap();
    assert!(!absent.endpoints().any(|h| h.id.as_str() == "h1-005351"));
    for used in [false, true] {
        let mut inputs = complete.clone();
        let Input::Vyos { collected, .. } = &mut inputs[0] else {
            unreachable!()
        };
        if used {
            let mut row = route("10.0.0.0/8", "static", "eth0.10");
            row.next_hop = Some("192.0.2.50".into());
            collected.routes.push(row);
        }
        let t = assemble(inputs).builder.build().unwrap();
        assert_eq!(t.endpoints().any(|h| h.id.as_str() == "h1-005351"), !used);
    }
}

#[test]
fn a_router_interface_that_a_site_and_a_switch_both_claim_has_no_link() {
    let config = "hostname leafx
interface Ethernet1/1
  no switchport
  no shutdown
  ip address 198.51.100.9/30
";
    let lldp = r#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[
        {"l_port_id":"Ethernet1/1","sys_name":"r1","chassis_id":"0000.5e00.5301","port_id":"eth0"}]}}"#;
    let switch = Input::Nxos {
        name: "leafx".into(),
        config: config.as_bytes().to_vec(),
        file: "leafx/config".into(),
        collected: Collected {
            links: vec![LinkRow {
                interface: "Ethernet1/1".into(),
                mac: Some("00:00:5e:00:53:e9".into()),
                admin_up: None,
                oper_state: None,
                parent: None,
                vlan: None,
                span: row_span("leafx", "links", "b1", 0),
            }],
            ..Collected::default()
        },
        sections: BTreeMap::from([(
            "lldp".to_string(),
            (lldp.as_bytes().to_vec(), "leafx/lldp".to_string()),
        )]),
    };
    let e = estate_more(|_, b| b, Vec::new(), vec![switch]);
    assert!(
        e.notes["r1"].contains(&"eth0: 2 links claim the port, no link".to_string()),
        "{:#?}",
        e.notes
    );
    let port = ("r1".to_string(), "eth0".to_string());
    assert!(
        e.links.get(&port).is_none_or(Vec::is_empty),
        "{:?}",
        e.links
    );
    assert!(e.links.values().all(|peers| !peers.contains(&port)));
    e.builder.build().expect("the twin builds");
    let restored = estate();
    assert_eq!(restored.links[&port], vec![("sw1".into(), "port/1".into())]);
    translated_exit(&run(
        &restored.builder.build().unwrap(),
        "192.0.2.50",
        "198.18.0.1",
        443,
    ));
}

#[test]
fn a_host_of_the_site_resolves_the_address_of_a_second_router_on_its_vlan() {
    // sw2 follows sw1 in the device list, has no uplink peer, and has the
    // MAC of the routed port Ethernet1/1 of leafx as its gateway MAC.
    let sw2 = r#"{"mac": "00:00:5e:00:53:a2", "name": "sw2", "type": "usw", "gateway_mac": "00:00:5e:00:53:e9",
   "uplink": {"port_idx": 1, "type": "wire"},
   "port_table": [
     {"port_idx": 1, "up": true, "enable": true, "forward": "native", "native_networkconf_id": "n-lan", "stp_state": "forwarding"}
   ]},
  {"mac": "00:00:5e:00:53:b1""#;
    let config = "hostname leafx
interface Ethernet1/1
  no switchport
  no shutdown
  ip address 192.0.2.40/26
";
    let router = Input::Nxos {
        name: "leafx".into(),
        config: config.as_bytes().to_vec(),
        file: "leafx/config".into(),
        collected: Collected {
            links: vec![LinkRow {
                interface: "Ethernet1/1".into(),
                mac: Some("00:00:5e:00:53:e9".into()),
                admin_up: None,
                oper_state: None,
                parent: None,
                vlan: None,
                span: row_span("leafx", "links", "b1", 0),
            }],
            ..Collected::default()
        },
        sections: BTreeMap::from([
            (
                "interfaces".to_string(),
                (
                    br#"{"TABLE_interface":{"ROW_interface":[{"interface":"Ethernet1/1","admin_state":"up","state":"up"}]}}"#.to_vec(),
                    "leafx/interfaces".to_string(),
                ),
            ),
            (
                "version".to_string(),
                (
                    br#"{"host_name":"leafx"}"#.to_vec(),
                    "leafx/version".to_string(),
                ),
            ),
        ]),
    };
    let extra = router.clone();
    let e = estate_more(
        |n, b| {
            if n == "devices" {
                String::from_utf8(b)
                    .unwrap()
                    .replacen(r#"{"mac": "00:00:5e:00:53:b1""#, sw2, 1)
                    .into_bytes()
            } else {
                b
            }
        },
        Vec::new(),
        vec![router],
    );
    let notes = format!("{:#?}", e.notes);
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "192.0.2.50", "192.0.2.40", 443);
    let steps: Vec<String> = a
        .branches()
        .flat_map(|b| {
            b.steps
                .iter()
                .map(|s| s.function.as_str().to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(
        steps.iter().any(|f| f == "sw1/port/2/in"),
        "{:?} {steps:#?} {notes}",
        a.verdict()
    );
    assert_eq!(
        dst_mac_at(&a, "sw1/port/2/in"),
        Some(FieldValue::Known(
            "00:00:5e:00:53:e9".parse::<rsim_core::Mac>().unwrap()
        )),
        "{notes}"
    );
    assert_eq!(a.branches().count(), 1);
    // sw1 and sw2 share a site and a VLAN number but have no cable.
    assert!(
        !steps
            .iter()
            .any(|f| f.starts_with("sw2/") || f.starts_with("leafx/")),
        "{steps:?}"
    );
    // Place the same client on sw2 to check the resolved router end to end.
    let nearby = estate_more(
        |name, b| {
            let mut section: serde_json::Value = serde_json::from_slice(&b).unwrap();
            if name == "devices" {
                let mut s: serde_json::Value =
                    serde_json::from_str(sw2.split_once(",\n  {").unwrap().0).unwrap();
                s["port_table"]
                    .as_array_mut()
                    .unwrap()
                    .push(section["data"][0]["port_table"][1].clone());
                section["data"].as_array_mut().unwrap().push(s);
            } else if name == "clients" {
                section["data"][0]["sw_mac"] = "00:00:5e:00:53:a2".into();
            }
            serde_json::to_vec(&section).unwrap()
        },
        vec![],
        vec![extra],
    )
    .builder
    .build()
    .unwrap();
    let direct = run(&nearby, "192.0.2.50", "192.0.2.40", 443);
    assert_eq!(direct.branches().count(), 1);
    assert_eq!(
        direct.verdict(),
        Some(&Verdict::Deliver(Destination::Device("leafx".into())))
    );
    ordered_steps(
        &direct,
        &["sw2/port/2/in", "sw2/port/1/out", "leafx/in/Ethernet1/1"],
    );
}

/// The destination MAC after the step of the function `f` in the first
/// branch of `a` with that step.
fn dst_mac_at(a: &Answer, f: &str) -> Option<FieldValue<rsim_core::Mac>> {
    a.branches().find_map(|b| {
        let s = b.steps.iter().find(|s| s.function.as_str() == f)?;
        Some(s.output.witness()?.current.dst_mac)
    })
}

#[test]
fn a_host_of_a_switch_reaches_the_routed_sub_interface_of_the_router_of_its_uplink() {
    // sw2 has no uplink peer, has the MAC of Ethernet1/1 of leafx as its
    // gateway MAC, and carries VLAN 10 tagged on its uplink. The host h3 is
    // on port 2 of sw2 in VLAN 10.
    let sw2 = r#"{"mac": "00:00:5e:00:53:a2", "name": "sw2", "type": "usw", "gateway_mac": "00:00:5e:00:53:e9",
   "uplink": {"port_idx": 1, "type": "wire"},
   "port_table": [
     {"port_idx": 1, "up": true, "enable": true, "forward": "customize", "native_networkconf_id": "n-default", "tagged_networkconf_ids": ["n-lan"], "stp_state": "forwarding"},
     {"port_idx": 2, "up": true, "enable": true, "forward": "native", "native_networkconf_id": "n-lan", "stp_state": "forwarding"}
   ]},
  {"mac": "00:00:5e:00:53:b1""#;
    let h3 = r#"{"mac": "00:00:5e:00:53:55", "name": "h3", "ip": "192.0.2.51", "network_id": "n-lan", "is_wired": true, "sw_mac": "00:00:5e:00:53:a2", "sw_port": 2},
  {"mac": "00:00:5e:00:53:53""#;
    let config = "hostname leafx
interface Ethernet1/1
  no switchport
  no shutdown
interface Ethernet1/1.10
  encapsulation dot1q 10
  ip address 192.0.2.40/26
  no shutdown
";
    let row = |name: &str, n: u64| LinkRow {
        interface: name.into(),
        mac: Some("00:00:5e:00:53:e9".into()),
        admin_up: None,
        oper_state: None,
        parent: None,
        vlan: None,
        span: row_span("leafx", "links", "b1", n),
    };
    let router = Input::Nxos {
        name: "leafx".into(),
        config: config.as_bytes().to_vec(),
        file: "leafx/config".into(),
        collected: Collected {
            links: vec![row("Ethernet1/1", 0), row("Ethernet1/1.10", 1)],
            ..Collected::default()
        },
        sections: BTreeMap::from([
            (
                "interfaces".to_string(),
                (
                    br#"{"TABLE_interface":{"ROW_interface":[{"interface":"Ethernet1/1","admin_state":"up","state":"up"},{"interface":"Ethernet1/1.10","admin_state":"up","state":"up"}]}}"#.to_vec(),
                    "leafx/interfaces".to_string(),
                ),
            ),
            (
                "version".to_string(),
                (
                    br#"{"host_name":"leafx"}"#.to_vec(),
                    "leafx/version".to_string(),
                ),
            ),
        ]),
    };
    let e = estate_more(
        |n, b| {
            let text = String::from_utf8(b).unwrap();
            match n {
                "devices" => text.replacen(r#"{"mac": "00:00:5e:00:53:b1""#, sw2, 1),
                "clients" => text.replacen(r#"{"mac": "00:00:5e:00:53:53""#, h3, 1),
                _ => text,
            }
            .into_bytes()
        },
        Vec::new(),
        vec![router],
    );
    let notes = format!("{:#?}", e.notes);
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "192.0.2.51", "192.0.2.40", 443);
    let steps: Vec<String> = a
        .branches()
        .flat_map(|b| {
            b.steps
                .iter()
                .map(|s| format!("{} {}", s.function, s.reason.detail))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(
        matches!(a.verdict(), Some(Verdict::Deliver(_))),
        "{:?} {steps:#?} {notes}",
        a.verdict()
    );
    assert!(
        steps
            .iter()
            .any(|f| f.starts_with("leafx/in/Ethernet1/1.10")),
        "{steps:#?}"
    );
    assert_eq!(
        dst_mac_at(&a, "sw2/port/2/in"),
        Some(FieldValue::Known(
            "00:00:5e:00:53:e9".parse::<rsim_core::Mac>().unwrap()
        )),
        "{steps:#?}"
    );
}

/// The estate with the text `from` replaced by `to` in the UniFi section
/// `name`.
fn estate_replacing(name: &str, from: &str, to: &str) -> Estate {
    estate_with(
        |n, b| {
            if n == name {
                let s = String::from_utf8(b).unwrap();
                assert!(s.contains(from), "{from}");
                s.replace(from, to).into_bytes()
            } else {
                b
            }
        },
        Vec::new(),
    )
}

/// The verdict of a query that must be unknown, with its reason.
fn unknown_reason(a: &Answer) -> rsim_core::Reason {
    match a.verdict() {
        Some(Verdict::Unknown(r)) => r.clone(),
        v => panic!("{v:?}"),
    }
}

#[test]
fn a_wired_client_of_another_network_than_its_port_is_not_placed() {
    // h1 is on an access port of LAN, with the network of GUEST.
    for ip in ["192.0.2.50", "192.0.2.72"] {
        let e = estate_replacing(
            "clients",
            r#""name": "h1", "ip": "192.0.2.50", "network_id": "n-lan""#,
            &format!(r#""name": "h1", "ip": "{ip}", "network_id": "n-guest""#),
        );
        let notes = &e.notes["site1"];
        assert!(
            notes
                .iter()
                .any(|n| n.starts_with("client h1: network n-guest")),
            "{notes:?}"
        );
        let t = e.builder.build().unwrap();
        let a = run(&t, "192.0.2.70", ip, 8123);
        unknown_reason(&a);
        let a = run(&t, "192.0.2.30", ip, 443);
        unknown_reason(&a);
        unplaced(&t, "sw1", "h1-005351", ip, "network n-guest");
        let control = run(&t, "192.0.2.70", "192.0.2.65", 53);
        assert_eq!(
            control.verdict(),
            Some(&Verdict::Deliver(Destination::Device("r1".into())))
        );
        let a = run(&t, ip, "192.0.2.70", 443);
        let r = unknown_reason(&a);
        assert!(r.detail.contains("client h1 not placed"), "{r:?}");
        let first = a.branches().next().unwrap().steps[0].function.to_string();
        assert_eq!(first, "sw1/unplaced/h1-005351");
    }
    guest_delivery(&run(&twin(), "192.0.2.70", "192.0.2.50", 8123));
}

#[test]
fn a_client_listed_twice_that_is_not_placed_gives_one_ingress() {
    let h1 = r#"{"mac": "00:00:5e:00:53:51", "name": "h1", "ip": "192.0.2.50", "network_id": "n-lan", "is_wired": true, "sw_mac": "00:00:5e:00:53:a1", "sw_port": 2},"#;
    let e = estate_with(
        |n, b| {
            let s = String::from_utf8(b).unwrap();
            if n != "clients" {
                return s.into_bytes();
            }
            let wrong = h1.replace("n-lan", "n-guest");
            s.replace(h1, &format!("{wrong}\n  {wrong}")).into_bytes()
        },
        Vec::new(),
    );
    let notes = &e.notes["site1"];
    assert!(
        notes
            .iter()
            .any(|n| n == "client h1-005351 is listed twice"),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.50", "192.0.2.70", 443);
    let r = unknown_reason(&a);
    assert!(r.detail.contains("client h1 not placed"), "{r:?}");
}

/// A second WLAN `guest` of the network LAN.
const SECOND_GUEST: (&str, &str) = (
    r#""l2_isolation": false}"#,
    r#""l2_isolation": false},
  {"_id": "w-guest2", "name": "guest", "networkconf_id": "n-lan", "enabled": true}"#,
);

#[test]
fn an_ssid_on_an_access_point_has_the_network_of_the_wlan_that_it_names() {
    let e = estate_replacing("wlans", SECOND_GUEST.0, SECOND_GUEST.1);
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.50", "192.0.2.71", 443);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint(EndpointId::new(
            "g2-005354"
        ))))
    );
}

#[test]
fn the_clients_of_an_ssid_with_more_than_one_network_are_not_placed() {
    // The access point names no WLAN.
    let e = estate_with(
        |n, b| {
            let s = String::from_utf8(b).unwrap();
            let s = match n {
                "wlans" => s.replace(SECOND_GUEST.0, SECOND_GUEST.1),
                "devices" => s.replace(r#""wlanconf_id": "w-guest", "#, ""),
                _ => s,
            };
            s.into_bytes()
        },
        Vec::new(),
    );
    let notes = &e.notes["site1"];
    assert!(
        notes.iter().any(|n| n.starts_with("client g2:")),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.50", "192.0.2.71", 443);
    assert!(
        matches!(a.verdict(), Some(Verdict::Unknown(_))),
        "{:?}",
        a.verdict()
    );
    unplaced(
        &t,
        "ap1",
        "g2-005354",
        "192.0.2.71",
        "more than one network",
    );
    let f = t
        .function(&FunctionId::new("ap1/unplaced/g2-005354"))
        .unwrap();
    for row in [1, 2] {
        assert!(
            f.provenance()
                .contains(&rsim_core::SourceSpan::row("site1/wlans", row)),
            "{:?}",
            f.provenance()
        );
    }
    let fixed = estate_replacing("wlans", SECOND_GUEST.0, SECOND_GUEST.1)
        .builder
        .build()
        .unwrap();
    assert_eq!(
        run(&fixed, "192.0.2.50", "192.0.2.71", 443).verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint("g2-005354".into())))
    );
}

/// The reply of a guest request to a LAN host, with LAN-GUEST dropping all
/// packets, the state policy `state_policy` and the rules `rules` in
/// LAN-GUEST.
fn reply_with(
    state_policy: Option<serde_json::Value>,
    rules: Option<serde_json::Value>,
) -> (Vec<String>, Verdict) {
    let mut v: serde_json::Value = serde_json::from_slice(VYOS).unwrap();
    let fw = &mut v["firewall"];
    fw["ipv4"]["name"]["LAN-GUEST"]["default-action"] = "drop".into();
    let gopt = fw["global-options"].as_object_mut().unwrap();
    match state_policy {
        Some(sp) => gopt.insert("state-policy".into(), sp),
        None => gopt.remove("state-policy"),
    };
    if let Some(r) = rules {
        fw["ipv4"]["name"]["LAN-GUEST"]["rule"] = r;
    }
    let config = serde_json::to_vec_pretty(&v).unwrap();
    let t = estate_from(&config, |_, b| b, Vec::new(), Vec::new())
        .builder
        .build()
        .unwrap();
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    assert!(
        matches!(a.verdict(), Some(Verdict::Deliver(_))),
        "{:?}",
        a.verdict()
    );
    match &a.replies[0].result {
        rsim_engine::ReplyResult::Ran(r) => {
            let b = &r.branches().next().unwrap();
            let path = b.steps.iter().map(|s| s.function.to_string()).collect();
            (path, b.verdict.clone())
        }
        other => panic!("{other:?}"),
    }
}

fn delivered_to_g1(v: &Verdict) {
    assert_eq!(
        v,
        &Verdict::Deliver(Destination::Endpoint(EndpointId::new("g1-005352")))
    );
}

fn denied_at(path: &[String], v: &Verdict, function: &str) {
    match v {
        Verdict::Drop(r) => assert_eq!(r.code, ReasonCode::Denied, "{r:?}"),
        v => panic!("{v:?}"),
    }
    assert_eq!(path.last().map(String::as_str), Some(function), "{path:?}");
}

fn the_state_policy_accepts_the_packets_of_an_established_session() {
    let sp = serde_json::json!({"established": {"action": "accept"}});
    let (_, v) = reply_with(Some(sp), None);
    delivered_to_g1(&v);
}

#[test]
fn the_state_policy_drops_the_packets_of_an_established_session() {
    crate::cases::check!(
        the_state_policy_drops_the_packets_of_an_established_session_case,
        the_state_policy_accepts_the_packets_of_an_established_session,
    );
}

fn the_state_policy_drops_the_packets_of_an_established_session_case() {
    let sp = serde_json::json!({"established": {"action": "drop"}});
    let (path, v) = reply_with(Some(sp), None);
    denied_at(&path, &v, "r1/session-lookup");
}

#[test]
fn with_no_state_action_the_zone_policy_decides_the_packets_of_a_session() {
    let (path, v) = reply_with(None, None);
    denied_at(&path, &v, "r1/policy");
    let sp = serde_json::json!({"invalid": {"action": "drop"}});
    let (path, v) = reply_with(Some(sp), None);
    denied_at(&path, &v, "r1/policy");
}

#[test]
fn with_no_state_action_a_state_rule_decides_the_packets_of_a_session() {
    let established = serde_json::json!({
        "5": {"action": "accept", "state": ["established", "related"]}
    });
    let (_, v) = reply_with(None, Some(established));
    delivered_to_g1(&v);
    let new = serde_json::json!({"5": {"action": "accept", "state": "new"}});
    let (path, v) = reply_with(None, Some(new));
    denied_at(&path, &v, "r1/policy");
}

#[test]
fn an_accepted_session_packet_skips_the_state_rules() {
    let sp = serde_json::json!({"established": {"action": "accept"}});
    let rules = serde_json::json!({"5": {"action": "drop", "state": "established"}});
    let (_, v) = reply_with(Some(sp), Some(rules));
    delivered_to_g1(&v);
}

/// The guest SSID of the access point with the network LAN on the radio
/// `na`, the client g2 on LAN, and LAN on the port of the access point.
fn two_radios(g1_radio: &str) -> Estate {
    estate_with(
        |n, b| {
            let s = String::from_utf8(b).unwrap();
            let s = match n {
                "wlans" => s.replace(SECOND_GUEST.0, SECOND_GUEST.1),
                "devices" => s
                    .replace(
                        r#""wlanconf_id": "w-guest", "radio": "na""#,
                        r#""wlanconf_id": "w-guest2", "radio": "na""#,
                    )
                    .replace(r#""excluded_networkconf_ids": ["n-lan"]"#, r#""excluded_networkconf_ids": []"#),
                "clients" => s
                    .replace(
                        r#""name": "g2", "ip": "192.0.2.71", "network_id": "n-guest","#,
                        r#""name": "g2", "ip": "192.0.2.51", "network_id": "n-lan", "radio": "na","#,
                    )
                    .replace(
                        r#""name": "g1", "ip": "192.0.2.70", "network_id": "n-guest","#,
                        &format!(
                            r#""name": "g1", "ip": "192.0.2.70", "network_id": "n-guest"{g1_radio},"#
                        ),
                    ),
                _ => s,
            };
            s.into_bytes()
        },
        Vec::new(),
    )
}

#[test]
fn each_radio_of_an_ssid_has_the_network_of_its_wlan() {
    let e = two_radios(r#", "radio": "ng""#);
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.50", "192.0.2.51", 443);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint(EndpointId::new(
            "g2-005354"
        ))))
    );
    let a = run(&t, "192.0.2.50", "192.0.2.70", 443);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint(EndpointId::new(
            "g1-005352"
        ))))
    );
}

#[test]
fn a_client_of_an_ssid_with_a_network_on_each_radio_needs_its_radio() {
    let e = two_radios("");
    let notes = &e.notes["site1"];
    assert!(
        notes.iter().any(|n| n.starts_with("client g1:")),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    let r = unknown_reason(&a);
    assert!(r.detail.contains("client g1 not placed"), "{r:?}");
    let a = run(&t, "192.0.2.50", "192.0.2.70", 443);
    unknown_reason(&a);
    // g2 names its radio.
    let a = run(&t, "192.0.2.50", "192.0.2.51", 443);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint(EndpointId::new(
            "g2-005354"
        ))))
    );
}

#[test]
fn a_vap_with_no_radio_leaves_the_radio_of_a_client_unmatched() {
    // The vap of the network LAN names no radio, so g1 on the radio `ng`
    // can be on either WLAN.
    let e = estate_with(
        |n, b| {
            let s = String::from_utf8(b).unwrap();
            let s = match n {
                "wlans" => s.replace(SECOND_GUEST.0, SECOND_GUEST.1),
                "devices" => s.replace(
                    r#""wlanconf_id": "w-guest", "radio": "na""#,
                    r#""wlanconf_id": "w-guest2""#,
                ),
                "clients" => s.replace(
                    r#""name": "g1", "ip": "192.0.2.70", "network_id": "n-guest","#,
                    r#""name": "g1", "ip": "192.0.2.70", "network_id": "n-guest", "radio": "ng","#,
                ),
                _ => s,
            };
            s.into_bytes()
        },
        Vec::new(),
    );
    let notes = &e.notes["site1"];
    assert!(
        notes.iter().any(|n| n.starts_with("client g1:")),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    let r = unknown_reason(&a);
    assert!(r.detail.contains("client g1 not placed"), "{r:?}");
    unplaced(&t, "ap1", "g1-005352", "192.0.2.70", "radio ng");
    let to_client = run(&t, "192.0.2.50", "192.0.2.70", 443);
    let gap = unknown_reason(&to_client);
    assert!(
        gap.detail.contains("g1") || gap.detail.contains("192.0.2.70"),
        "{gap:?}"
    );
    let repaired = two_radios(r#", "radio": "ng""#).builder.build().unwrap();
    assert_eq!(
        run(&repaired, "192.0.2.50", "192.0.2.70", 443).verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint("g1-005352".into())))
    );
}

#[test]
fn a_bgp_stanza_that_can_hold_a_neighbour_makes_the_bgp_config_not_read() {
    use rsim_ingest::estate::hides_peers;
    for p in [
        "router bgp *",
        "router bgp */vrf *",
        "router bgp */neighbor *",
        "router bgp */bgp listen range ..",
        "protocols/bgp/*",
        "protocols/bgp/neighbor/*",
        "vrf/name/*/protocols/bgp",
    ] {
        assert!(hides_peers(p), "{p}");
    }
    for p in [
        "router bgp */neighbor */password <secret>",
        "router bgp */neighbor 198.51.100.1 password <secret>",
        "router bgp */address-family ../neighbor 198.51.100.1 prefix-list OUR-NETS out",
        "router bgp */bgp router-id 203.0.113.1",
        "router bgp */vrf */rd 64496:100",
        "protocols/bgp/neighbor/*/password",
        "protocols/bgp/parameters/router-id",
        "interface */description",
    ] {
        assert!(!hides_peers(p), "{p}");
    }
}

/// The estate with each replacement `(section, from, to)` in its UniFi
/// section.
fn estate_replacing_all(changes: &[(&str, &str, &str)]) -> Estate {
    estate_with(
        |n, b| {
            let mut s = String::from_utf8(b).unwrap();
            for (_, from, to) in changes.iter().filter(|c| c.0 == n) {
                assert!(s.contains(*from), "{from}");
                s = s.replace(*from, to);
            }
            s.into_bytes()
        },
        Vec::new(),
    )
}

/// The estate with h9 at 192.0.2.52 on port 4 of sw1 and h1 on port 2,
/// both in LAN, with `isolation` on both ports.
fn two_lan_hosts(isolation: bool) -> Estate {
    let port2 =
        format!(r#"{{"port_idx": 2, "isolation": {isolation}, "up": true, "enable": true,"#);
    let port4 = format!(
        r#"{{"port_idx": 4, "isolation": {isolation}, "up": true, "enable": true, "forward": "native", "native_networkconf_id": "n-lan", "stp_state": "forwarding"}}"#
    );
    estate_replacing_all(&[
        (
            "devices",
            r#"{"port_idx": 2, "up": true, "enable": true,"#,
            port2.as_str(),
        ),
        (
            "devices",
            r#"{"port_idx": 4, "up": false, "enable": true, "forward": "native", "native_networkconf_id": "n-lan", "stp_state": "disabled"}"#,
            port4.as_str(),
        ),
        (
            "clients",
            r#""name": "h9", "network_id": "n-lan", "is_wired": true, "sw_mac": "00:00:5e:00:53:a1", "sw_port": 2}"#,
            r#""name": "h9", "ip": "192.0.2.52", "network_id": "n-lan", "is_wired": true, "sw_mac": "00:00:5e:00:53:a1", "sw_port": 4}"#,
        ),
    ])
}

#[test]
fn a_host_on_an_isolated_port_is_unknown_toward_a_host_on_another_isolated_port() {
    let t = two_lan_hosts(false).builder.build().unwrap();
    let a = run(&t, "192.0.2.50", "192.0.2.52", 443);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint(EndpointId::new(
            "h9-005353"
        ))))
    );
    let t = two_lan_hosts(true).builder.build().unwrap();
    let a = run(&t, "192.0.2.50", "192.0.2.52", 443);
    match a.verdict() {
        Some(Verdict::Unknown(r)) => {
            assert_eq!(r.code, ReasonCode::UnhandledStanza);
            assert!(r.detail.contains("reach from port"), "{}", r.detail);
        }
        v => panic!("{v:?}"),
    }
    // The uplink port is not isolated.
    let a = run(&t, "192.0.2.50", "198.18.0.1", 443);
    assert!(
        matches!(a.verdict(), Some(Verdict::Exit(_))),
        "{:?}",
        a.verdict()
    );
}

#[test]
fn a_disabled_network_is_in_no_bridge_domain() {
    let e = estate_replacing(
        "networks",
        r#""vlan": 110, "vlan_enabled": true"#,
        r#""vlan": 110, "vlan_enabled": true, "enabled": false"#,
    );
    let notes = &e.notes["site1"];
    assert!(
        notes
            .iter()
            .any(|n| n == "client g1: network of its port not known"),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.50", "192.0.2.70", 443);
    assert!(
        !matches!(a.verdict(), Some(Verdict::Deliver(_))),
        "{:?}",
        a.verdict()
    );
    unplaced(
        &t,
        "ap1",
        "g1-005352",
        "192.0.2.70",
        "network of its port not known",
    );
    guest_delivery(&run(&twin(), "192.0.2.70", "192.0.2.50", 8123));
}

#[test]
fn legacy_failed_site_replies_cannot_place_stations_even_when_the_payload_is_populated() {
    for (status, current) in [("ok", true), ("error", false), ("ok", true)] {
        let estate = estate_with(
            |name, bytes| {
                if name != "clients" {
                    return bytes;
                }
                let mut reply: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                reply["meta"]["rc"] = serde_json::Value::from(status);
                serde_json::to_vec(&reply).unwrap()
            },
            Vec::new(),
        );
        let twin = estate.builder.build().unwrap();
        let rows: Vec<_> = twin
            .attachments()
            .iter()
            .filter(|a| a.address == ip("192.0.2.70"))
            .collect();
        assert_eq!(
            rows.len(),
            usize::from(current),
            "controller status {status}"
        );
        if current {
            assert_eq!(rows[0].device.as_str(), "ap1");
        } else {
            assert!(
                estate.notes["site1"]
                    .iter()
                    .any(|n| n.contains("site1/clients") && n.contains("invalid UniFi response"))
            );
        }
    }
}

#[test]
fn a_client_of_a_guest_wlan_is_unknown() {
    let e = estate_replacing(
        "wlans",
        r#""l2_isolation": false"#,
        r#""l2_isolation": false, "is_guest": true"#,
    );
    let notes = &e.notes["site1"];
    assert!(
        notes
            .iter()
            .any(|n| n == "client g1: SSID guest: guest policy not lowered"),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n == "ap1: SSID guest: guest policy not lowered, SSID not lowered"),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    assert!(
        matches!(a.verdict(), Some(Verdict::Unknown(_))),
        "{:?}",
        a.verdict()
    );
    let Some(Verdict::Unknown(reason)) = a.verdict() else {
        unreachable!()
    };
    assert!(
        reason.detail.contains("guest") && reason.detail.contains("policy"),
        "{reason:?}"
    );
    assert!(a.replies.is_empty());
    let wired = run(&t, "192.0.2.50", "198.18.0.1", 443);
    assert!(matches!(wired.verdict(),Some(Verdict::Exit(end)) if end.interface.as_str()=="pppoe0"));
    unplaced(
        &t,
        "ap1",
        "g1-005352",
        "192.0.2.70",
        "SSID guest: guest policy not lowered",
    );
    guest_delivery(&run(&twin(), "192.0.2.70", "192.0.2.50", 8123));
}

#[test]
fn a_port_whose_native_network_is_not_in_the_site_is_unknown() {
    // h1 is on port 2 of sw1.
    let e = estate_replacing(
        "devices",
        r#"{"port_idx": 2, "up": true, "enable": true, "forward": "native", "native_networkconf_id": "n-lan""#,
        r#"{"port_idx": 2, "up": true, "enable": true, "forward": "native", "native_networkconf_id": "n-missing""#,
    );
    let notes = &e.notes["site1"];
    assert!(
        notes
            .iter()
            .any(|n| n == "sw1 port 2: native network n-missing not in the site"),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.50", "192.0.2.70", 8123);
    assert!(
        matches!(a.verdict(), Some(Verdict::Unknown(_))),
        "{:?}",
        a.verdict()
    );
    unplaced(
        &t,
        "sw1",
        "h1-005351",
        "192.0.2.50",
        "port 2: native network n-missing not in the site",
    );
    guest_delivery(&run(&twin(), "192.0.2.70", "192.0.2.50", 8123));
}

/// The verdict of the packet of the guest to h1 on the twin of `e`.
fn guest_to_h1(e: Estate) -> Option<Verdict> {
    let t = e.builder.build().unwrap();
    run(&t, "192.0.2.70", "192.0.2.50", 8123).verdict().cloned()
}

fn delivered_to_h1() -> Option<Verdict> {
    Some(Verdict::Deliver(Destination::Endpoint(EndpointId::new(
        "h1-005351",
    ))))
}

#[test]
fn a_port_that_names_no_native_network_has_the_default_network() {
    let e = estate_replacing("devices", AP_PORT_FORWARD, r#""forward": "all""#);
    let notes = e.notes.get("site1").cloned().unwrap_or_default();
    assert!(
        !notes.iter().any(|n| n.starts_with("ap1 port 1:")),
        "{notes:?}"
    );
    assert_eq!(guest_to_h1(e), delivered_to_h1(), "{notes:?}");
}

#[test]
fn a_port_that_names_no_native_network_is_unknown_with_2_networks_with_no_vlan() {
    let e = estate_replacing_all(&[
        ("devices", AP_PORT_FORWARD, r#""forward": "all""#),
        (
            "networks",
            r#"{"_id": "n-lan""#,
            r#"{"_id": "n-other", "name": "Other", "purpose": "corporate", "vlan_enabled": false},
  {"_id": "n-lan""#,
        ),
    ]);
    let notes = &e.notes["site1"];
    assert!(
        notes
            .iter()
            .any(|n| n == "ap1 port 1: no native network, 2 networks with no VLAN"),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let packet = Header::request(ip("192.0.2.50"), ip("192.0.2.70"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .untagged();
    let ingress = t.function(&FunctionId::new("ap1/port/1/in")).unwrap();
    let apply = |packet: &Header| {
        ingress.apply(
            &rsim_core::PacketSet::single(&t.arena(None), packet),
            &rsim_core::Context::default(),
            &rsim_core::FlowState::new(),
        )
    };
    let native = apply(&packet);
    assert_eq!(native.len(), 1);
    let cause = &native[0].reason;
    assert_eq!(cause.code, ReasonCode::UnhandledStanza);
    assert!(
        cause.detail.contains("ap1 port 1") && cause.detail.contains("2 networks with no VLAN"),
        "{cause:?}"
    );
    let mut guest = packet;
    guest.vlan = FieldValue::Known(110);
    guest.vlan_tpid = FieldValue::Known(0x8100);
    guest.l2_priority = FieldValue::Known(0);
    guest.apply_defaults();
    let admitted = apply(&guest);
    assert_eq!(admitted.len(), 1);
    assert!(
        matches!(&admitted[0].outcome,rsim_core::Outcome::Forward(id) if id.as_str()=="ap1/port/1/ingress"),
        "{:?}",
        admitted[0].reason
    );
    guest_delivery(&run(&t, "192.0.2.70", "192.0.2.50", 8123));
}

/// The start of the entry of port 2 of sw1, the port of h1.
const PORT2: &str = r#"{"port_idx": 2, "up": true, "enable": true, "forward": "native", "native_networkconf_id": "n-lan""#;

/// The start of the entry of port 2 of sw1 with the port profile `id` and
/// no network of its own.
fn port2_with_profile(id: &str) -> String {
    format!(
        r#"{{"port_idx": 2, "up": true, "enable": true, "portconf_id": "{id}", "forward": "all""#
    )
}

#[test]
fn a_port_with_a_port_profile_has_the_networks_of_the_profile() {
    let e = estate_replacing_all(&[
        ("devices", PORT2, &port2_with_profile("pp-lan")),
        (
            "port_profiles",
            r#"{"_id": "pp-trunk""#,
            r#"{"_id": "pp-lan", "name": "lan", "forward": "native", "native_networkconf_id": "n-lan", "tagged_vlan_mgmt": "block_all"},
  {"_id": "pp-trunk""#,
        ),
    ]);
    let notes = e.notes.get("site1").cloned().unwrap_or_default();
    assert_eq!(guest_to_h1(e), delivered_to_h1(), "{notes:?}");
}

#[test]
fn a_port_whose_port_profile_is_not_collected_is_unknown() {
    let e = estate_replacing("devices", PORT2, &port2_with_profile("pp-missing"));
    let notes = e.notes["site1"].clone();
    assert!(
        notes
            .iter()
            .any(|n| n == "sw1 port 2: port profile pp-missing not collected"),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let affected = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    let cause = unknown_reason(&affected);
    assert_eq!(cause.code, ReasonCode::IncompleteTable);
    assert!(
        cause
            .detail
            .contains("192.0.2.50 not in the ARP table of r1 on eth0.10"),
        "{cause:?}"
    );
    let ingress = t.function(&FunctionId::new("sw1/port/2/in")).unwrap();
    let h = Header::request(ip("192.0.2.50"), ip("192.0.2.70"), PROTO_TCP).untagged();
    let blocked = ingress.apply(
        &rsim_core::PacketSet::single(&t.arena(None), &h),
        &rsim_core::Context::default(),
        &rsim_core::FlowState::new(),
    );
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0].reason.code, ReasonCode::UnhandledStanza);
    assert!(
        blocked[0]
            .reason
            .detail
            .contains("sw1 port 2: port profile pp-missing not collected"),
        "{:?}",
        blocked[0].reason
    );
    assert!(
        ingress
            .provenance()
            .contains(&rsim_core::SourceSpan::row("site1/devices", 1))
    );
    assert!(affected.replies.is_empty());
    assert_eq!(
        run(&t, "192.0.2.70", "192.0.2.65", 53).verdict(),
        Some(&Verdict::Deliver(Destination::Device("r1".into())))
    );
    guest_delivery(&run(&twin(), "192.0.2.70", "192.0.2.50", 8123));
    let e = estate_replacing_all(&[
        ("devices", PORT2, &port2_with_profile("pp-lan")),
        (
            "port_profiles",
            r#"{"_id": "pp-trunk""#,
            r#"{"_id": "pp-lan", "name": "lan", "forward": "native", "native_networkconf_id": "n-lan", "tagged_vlan_mgmt": "block_all"},
  {"_id": "pp-trunk""#,
        ),
    ]);
    guest_delivery(&run(
        &e.builder.build().unwrap(),
        "192.0.2.70",
        "192.0.2.50",
        8123,
    ));
}

/// The verdict of the packet of h1 to the guest on the twin of `e`.
fn h1_to_guest(e: Estate) -> Option<Verdict> {
    let t = e.builder.build().unwrap();
    run(&t, "192.0.2.50", "192.0.2.70", 8123).verdict().cloned()
}

/// The entry of port 2 of sw1 with port security and the allowed MACs
/// `macs`.
fn port2_with_security(macs: &str) -> String {
    format!(r#"{PORT2}, "port_security_enabled": true, "port_security_mac_address": [{macs}]"#)
}

#[test]
fn an_unread_port_security_flag_affects_only_its_port() {
    let security = port2_with_security(r#""00:00:5e:00:53:99""#);
    let with_flag = |flag: &str| {
        estate_replacing(
            "devices",
            PORT2,
            &security.replace(
                r#""port_security_enabled": true"#,
                &format!(r#""port_security_enabled": {flag}"#),
            ),
        )
    };
    let e = with_flag(r#""invalid""#);
    let notes = &e.notes["site1"];
    assert!(
        notes.iter().any(|s| s.starts_with("sw1 port 2:")
            && s.contains("port_security_enabled")
            && s.contains("port_table")),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    assert!(matches!(
        run(&t, "192.0.2.50", "192.0.2.70", 8123).verdict(),
        Some(Verdict::Unknown(_))
    ));
    assert!(matches!(
        run(&t, "192.0.2.70", "192.0.2.65", 53).verdict(),
        Some(Verdict::Deliver(_))
    ));
    let affected = run(&t, "192.0.2.50", "192.0.2.70", 8123);
    let issue = unknown_reason(&affected);
    assert!(issue.detail.contains("port_security_enabled"), "{issue:?}");
    let branch = affected.branches().next().unwrap();
    let terminal = branch.steps.last().unwrap();
    assert!(
        terminal
            .provenance
            .contains(&rsim_core::SourceSpan::row("site1/devices", 1)),
        "{:?}",
        terminal.provenance
    );
    let base = h1_to_guest(estate_replacing("devices", PORT2, PORT2));
    assert_eq!(h1_to_guest(with_flag("false")), base);
    assert!(matches!(
        h1_to_guest(with_flag("true")),
        Some(Verdict::Unknown(_))
    ));
}

#[test]
fn a_port_with_port_security_passes_the_frames_of_an_allowed_mac() {
    let base = h1_to_guest(estate_replacing("devices", PORT2, PORT2));
    assert!(
        !matches!(base, Some(Verdict::Unknown(_)) | None),
        "{base:?}"
    );
    let e = estate_replacing(
        "devices",
        PORT2,
        &port2_with_security(r#""00:00:5e:00:53:51""#),
    );
    let notes = e.notes["site1"].clone();
    assert!(
        !notes.iter().any(|n| n.starts_with("sw1 port 2:")),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let allowed = run(&t, "192.0.2.50", "192.0.2.70", 8123);
    assert_eq!(allowed.verdict(), base.as_ref(), "{notes:?}");
    assert_eq!(
        allowed.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint("g1-005352".into())))
    );
    ordered_steps(
        &allowed,
        &[
            "sw1/port/2/in",
            "sw1/port/2/secure",
            "r1/policy",
            "ap1/wlan/guest/out",
        ],
    );
    let branch = allowed.branches().next().unwrap();
    let gate = branch
        .steps
        .iter()
        .find(|step| step.function.as_str() == "sw1/port/2/in")
        .unwrap();
    assert_eq!(gate.reason.code, ReasonCode::Permitted);
    assert_eq!(
        gate.input.witness().unwrap().current.src_mac,
        FieldValue::Known("00:00:5e:00:53:51".parse().unwrap())
    );
}

#[test]
fn a_port_with_port_security_makes_the_frames_of_another_mac_unknown() {
    let e = estate_replacing(
        "devices",
        PORT2,
        &port2_with_security(r#""00:00:5e:00:53:99""#),
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.50", "192.0.2.70", 8123);
    let reason = unknown_reason(&a);
    assert!(
        format!("{reason:?}").contains("source MAC not in port_security_mac_address"),
        "{reason:?}"
    );
}

#[test]
fn a_port_with_port_security_and_no_mac_list_is_unknown() {
    let e = estate_replacing(
        "devices",
        PORT2,
        &format!(r#"{PORT2}, "port_security_enabled": true"#),
    );
    let notes = e.notes["site1"].clone();
    assert!(
        notes
            .iter()
            .any(|n| n == "sw1 port 2: port_security_mac_address not lowered"),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let affected = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    let cause = unknown_reason(&affected);
    assert!(
        cause.detail.contains("port_security_mac_address"),
        "{cause:?}"
    );
    assert!(affected.replies.is_empty());
    assert_eq!(
        run(&t, "192.0.2.70", "192.0.2.65", 53).verdict(),
        Some(&Verdict::Deliver(Destination::Device("r1".into())))
    );
    guest_delivery(&run(&twin(), "192.0.2.70", "192.0.2.50", 8123));
    let blocked = run(&t, "192.0.2.50", "192.0.2.70", 8123);
    assert!(
        unknown_reason(&blocked)
            .detail
            .contains("port_security_mac_address")
    );
    let repaired = estate_replacing(
        "devices",
        PORT2,
        &port2_with_security(r#""00:00:5e:00:53:51""#),
    );
    assert_eq!(
        h1_to_guest(repaired),
        Some(Verdict::Deliver(Destination::Endpoint("g1-005352".into())))
    );
}

/// The start of the entry of port 4 of sw1, a port that is down.
const PORT4: &str = r#"{"port_idx": 4, "up": false,"#;

#[test]
fn a_link_aggregation_is_one_port_that_is_up_with_a_member_up() {
    let e = estate_replacing_all(&[
        (
            "devices",
            r#""lldp_table": [],"#,
            r#""lldp_table": [], "port_overrides": [{"port_idx": 2, "op_mode": "aggregate", "aggregate_members": [2, 4]}],"#,
        ),
        (
            "devices",
            PORT4,
            r#"{"port_idx": 4, "aggregated_by": 2, "up": false,"#,
        ),
        ("clients", r#""sw_port": 2}"#, r#""sw_port": 4}"#),
    ]);
    let notes = e.notes["site1"].clone();
    assert!(
        !notes.iter().any(|n| n.starts_with("sw1 port 2:")),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let records = t
        .attachments()
        .iter()
        .filter(|a| a.address == ip("192.0.2.50"))
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 1);
    let record = records[0];
    assert_eq!(record.device.as_str(), "sw1");
    assert_eq!(record.interface.as_str(), "port/2");
    assert!(
        record
            .provenance
            .contains(&rsim_core::SourceSpan::row("site1/clients", 1))
    );
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    guest_delivery(&a);
    let b = a.branches().next().unwrap();
    let logical = b
        .steps
        .iter()
        .find(|step| step.function.as_str() == "sw1/port/2/out")
        .unwrap();
    assert!(
        logical
            .provenance
            .contains(&rsim_core::SourceSpan::row("site1/devices", 1))
    );
    assert!(
        b.steps
            .iter()
            .all(|s| s.function.as_str() != "sw1/port/4/out")
    );
}

#[test]
fn a_link_aggregation_whose_members_differ_from_aggregated_by_is_unknown() {
    let e = estate_replacing(
        "devices",
        r#""lldp_table": [],"#,
        r#""lldp_table": [], "port_overrides": [{"port_idx": 2, "op_mode": "aggregate", "aggregate_members": [2, 4]}],"#,
    );
    let notes = e.notes["site1"].clone();
    assert!(
        notes
            .iter()
            .any(|n| n == "sw1 port 2: aggregate members not lowered"),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let affected = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    let cause = unknown_reason(&affected);
    assert!(cause.detail.contains("aggregate members"), "{cause:?}");
    assert!(affected.replies.is_empty());
    assert_eq!(
        run(&t, "192.0.2.70", "192.0.2.65", 53).verdict(),
        Some(&Verdict::Deliver(Destination::Device("r1".into())))
    );
    guest_delivery(&run(&twin(), "192.0.2.70", "192.0.2.50", 8123));
    let e = estate_replacing_all(&[
        (
            "devices",
            r#""lldp_table": [],"#,
            r#""lldp_table": [], "port_overrides": [{"port_idx": 2, "op_mode": "aggregate", "aggregate_members": [2, 4]}],"#,
        ),
        (
            "devices",
            PORT4,
            r#"{"port_idx": 4, "aggregated_by": 2, "up": false,"#,
        ),
        ("clients", r#""sw_port": 2}"#, r#""sw_port": 4}"#),
    ]);
    guest_delivery(&run(
        &e.builder.build().unwrap(),
        "192.0.2.70",
        "192.0.2.50",
        8123,
    ));
}

#[test]
fn a_port_with_a_mirror_override_is_unknown() {
    let e = estate_replacing(
        "devices",
        r#""lldp_table": [],"#,
        r#""lldp_table": [], "port_overrides": [{"port_idx": 2, "op_mode": "mirror"}],"#,
    );
    let notes = e.notes["site1"].clone();
    assert!(
        notes
            .iter()
            .any(|n| n == "sw1 port 2: op_mode mirror not lowered"),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let affected = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    let cause = unknown_reason(&affected);
    assert!(cause.detail.contains("op_mode mirror"), "{cause:?}");
    assert!(affected.replies.is_empty());
    assert_eq!(
        run(&t, "192.0.2.70", "192.0.2.65", 53).verdict(),
        Some(&Verdict::Deliver(Destination::Device("r1".into())))
    );
    guest_delivery(&run(&twin(), "192.0.2.70", "192.0.2.50", 8123));
}

/// The start of the entry of port 3 of sw1, the uplink port of ap1, with
/// its `forward` field.
const PORT3: &str = r#""port_idx": 3, "up": true, "enable": true, "forward": "customize", "#;

#[test]
fn a_port_with_no_forward_mode_is_unknown_for_a_tagged_frame() {
    let e = estate_replacing(
        "devices",
        PORT3,
        r#""port_idx": 3, "up": true, "enable": true, "#,
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    match a.verdict() {
        Some(Verdict::Unknown(r)) => {
            assert!(
                r.detail
                    .contains("sw1 port 3: no forward mode, tagged frame"),
                "{}",
                r.detail
            );
        }
        v => panic!("{v:?}"),
    }
}

#[test]
fn the_tagged_vlan_management_of_a_port_sets_its_tagged_networks() {
    for (mgmt, delivered) in [
        (r#""tagged_vlan_mgmt": "block_all", "#, false),
        (r#""tagged_vlan_mgmt": "auto", "#, true),
        (
            r#""tagged_vlan_mgmt": "custom", "tagged_networkconf_ids": ["n-guest"], "#,
            true,
        ),
        (
            r#""tagged_vlan_mgmt": "custom", "tagged_networkconf_ids": ["n-lan"], "#,
            false,
        ),
    ] {
        let e = estate_replacing("devices", PORT3, &format!("{PORT3}{mgmt}"));
        let t = e.builder.build().unwrap();
        let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
        if delivered {
            guest_delivery(&a);
        } else {
            assert_eq!(a.branches().count(), 1);
            let branch = a.branches().next().unwrap();
            let last = branch.steps.last().unwrap();
            assert!(
                matches!(branch.verdict,Verdict::Drop(why) if why.code==ReasonCode::Denied),
                "{mgmt}: {:?} {}",
                branch.verdict,
                last.function
            );
            assert_eq!(last.function.as_str(), "sw1/port/3/in");
            assert!(a.replies.is_empty());
        }
        assert_eq!(
            matches!(a.verdict(), Some(Verdict::Deliver(_))),
            delivered,
            "{mgmt}: {:?}",
            a.verdict()
        );
    }
}

#[test]
fn the_uplink_port_of_an_access_point_with_no_forward_mode_is_unknown_for_a_tagged_network() {
    let e = estate_replacing(
        "devices",
        AP_PORT_FORWARD,
        r#""native_networkconf_id": "n-default""#,
    );
    let notes = &e.notes["site1"];
    assert!(
        notes.iter().any(|n| n == "ap1 port 1: no forward mode"),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    match a.verdict() {
        Some(Verdict::Unknown(r)) => {
            assert!(
                r.detail.contains("ap1 port 1: no forward mode"),
                "{}",
                r.detail
            );
        }
        v => panic!("{v:?}"),
    }
}

/// The forward mode of the uplink port of ap1.
const AP_PORT_FORWARD: &str = r#""forward": "all", "native_networkconf_id": "n-default""#;

/// The port table of ap1.
const AP_PORT_TABLE: &str = r#""port_table": [{"port_idx": 1, "up": true, "enable": true, "forward": "all", "native_networkconf_id": "n-default", "stp_state": "forwarding", "speed": 100, "full_duplex": true, "media": "GE"}],"#;

#[test]
fn an_access_point_with_no_port_table_carries_the_networks_of_its_wlans() {
    let e = estate_replacing("devices", AP_PORT_TABLE, "");
    let notes = e.notes.get("site1").cloned().unwrap_or_default();
    assert!(
        !notes.iter().any(|n| n.starts_with("ap1 port 1:")),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint(EndpointId::new(
            "h1-005351"
        )))),
        "{notes:?}"
    );
    let b = &a.branches().next().unwrap();
    let out = b
        .steps
        .iter()
        .find(|s| s.function.as_str() == "ap1/port/1/out")
        .expect("the frame leaves ap1 on port 1");
    assert_eq!(
        out.output.witness().unwrap().current.vlan,
        FieldValue::Known(110)
    );
    let f: Vec<&str> = b.steps.iter().map(|s| s.function.as_str()).collect();
    assert!(f.contains(&"sw1/port/3/in"), "{f:?}");
}

#[test]
fn an_access_point_with_no_port_table_and_a_vap_with_no_wlan_is_unknown() {
    let e = estate_replacing_all(&[
        ("devices", AP_PORT_TABLE, ""),
        (
            "devices",
            r#""vap_table": ["#,
            r#""vap_table": [
     {"essid": "other", "wlanconf_id": "w-none", "radio": "ng", "up": true},"#,
        ),
    ]);
    let notes = &e.notes["site1"];
    assert!(
        notes
            .iter()
            .any(|n| n.starts_with("ap1 port 1: access point with no port table")),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    for (from, to) in [("192.0.2.70", "192.0.2.50"), ("192.0.2.50", "192.0.2.70")] {
        let a = run(&t, from, to, 8123);
        match a.verdict() {
            Some(Verdict::Unknown(r)) => {
                assert!(
                    r.detail.contains("access point with no port table"),
                    "{}",
                    r.detail
                );
            }
            v => panic!("{from} to {to}: {v:?}"),
        }
    }
}

#[test]
fn an_access_point_with_no_port_table_and_no_stp_state_of_its_far_port_is_unknown() {
    let e = estate_replacing_all(&[
        ("devices", AP_PORT_TABLE, ""),
        (
            "devices",
            r#""excluded_networkconf_ids": ["n-lan"], "stp_state": "forwarding","#,
            r#""excluded_networkconf_ids": ["n-lan"],"#,
        ),
    ]);
    let notes = &e.notes["site1"];
    assert!(
        notes
            .iter()
            .any(|n| n.starts_with("ap1 port 1: STP state not collected")),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    match a.verdict() {
        Some(Verdict::Unknown(r)) => {
            assert!(
                r.detail.contains("ap1 port 1: STP state not collected"),
                "{}",
                r.detail
            );
        }
        v => panic!("{v:?}"),
    }
}

#[test]
fn a_port_with_no_stp_state_is_unknown() {
    let e = estate_replacing(
        "devices",
        r#""excluded_networkconf_ids": ["n-lan"], "stp_state": "forwarding","#,
        r#""excluded_networkconf_ids": ["n-lan"],"#,
    );
    let notes = &e.notes["site1"];
    assert!(
        notes
            .iter()
            .any(|n| n == "sw1 port 3: STP state not collected"),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    match a.verdict() {
        Some(Verdict::Unknown(r)) => {
            assert!(
                r.detail.contains("sw1 port 3: STP state not collected"),
                "{}",
                r.detail
            );
        }
        v => panic!("{v:?}"),
    }
}

#[test]
fn a_port_with_a_disabled_native_network_is_unknown() {
    let e = estate_replacing(
        "networks",
        r#""name": "LAN", "purpose": "vlan-only", "vlan": 10, "vlan_enabled": true"#,
        r#""name": "LAN", "purpose": "vlan-only", "vlan": 10, "vlan_enabled": true, "enabled": false"#,
    );
    let notes = &e.notes["site1"];
    assert!(
        notes
            .iter()
            .any(|n| n == "sw1 port 2: native network LAN disabled"),
        "{notes:?}"
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.50", "192.0.2.70", 8123);
    assert!(
        matches!(a.verdict(), Some(Verdict::Unknown(_))),
        "{:?}",
        a.verdict()
    );
    unplaced(
        &t,
        "sw1",
        "h1-005351",
        "192.0.2.50",
        "port 2: native network LAN disabled",
    );
    guest_delivery(&run(&twin(), "192.0.2.70", "192.0.2.50", 8123));
    assert_eq!(
        run(&t, "192.0.2.70", "192.0.2.65", 53).verdict(),
        Some(&Verdict::Deliver(Destination::Device("r1".into())))
    );
}

#[test]
fn the_jumbo_frame_flag_of_a_unifi_device_gives_no_mtu_of_its_ports() {
    let jumbo = |on: bool| {
        estate_with(
            move |n, b| {
                if n == "devices" {
                    String::from_utf8(b)
                        .unwrap()
                        .replace(
                            "\"name\": \"sw1\",",
                            &format!("\"name\": \"sw1\", \"jumboframe_enabled\": {on},"),
                        )
                        .into_bytes()
                } else {
                    b
                }
            },
            Vec::new(),
        )
    };
    let on = jumbo(true);
    assert!(on.mtu.keys().all(|(d, _)| d != "sw1"), "{:?}", on.mtu);
    let off = jumbo(false);
    assert!(off.mtu.keys().all(|(d, _)| d != "sw1"), "{:?}", off.mtu);
    let t = on.builder.build().expect("the twin builds");
    let port = |p: &str| {
        t.functions().find_map(|f| {
            let any: &dyn std::any::Any = f.as_ref();
            let e = any.downcast_ref::<rsim_functions::PortEgress>()?;
            (e.meta.device.as_str() == "sw1" && e.port.as_str() == p).then_some(e.mtu)
        })
    };
    assert_eq!(port("port/1"), Some(None));
    assert!(
        estate().mtu.keys().all(|(d, _)| d != "sw1"),
        "no flag, no MTU"
    );
}

#[test]
fn the_rib_guard_compares_the_connected_routes_and_leaves_the_kernel_route_out() {
    let e = estate();
    let rows = &e.guard["r1"];
    let category = |p: &str| {
        let r = rows
            .iter()
            .find(|r| r.prefix.to_string() == p)
            .unwrap_or_else(|| panic!("{p} not in the guard"));
        (r.category, r.reason.clone())
    };
    use rsim_guard::Category;
    assert_eq!(category("192.0.2.0/26"), (Category::Match, String::new()));
    assert_eq!(
        category("0.0.0.0/0"),
        (Category::NotComputed, "kernel route".to_string())
    );
    assert_eq!(category("203.0.113.128/25").0, Category::OnlyComputed);
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    let branches: Vec<_> = a.branches().collect();
    let step = branches[0]
        .steps
        .iter()
        .find(|s| s.function.as_str() == "r1/route")
        .unwrap();
    assert_eq!(step.rib_guard, rsim_core::RibGuardFlag::MatchesCollected);
}

#[test]
fn a_static_route_of_a_higher_distance_installs_only_when_the_better_route_is_absent() {
    let config = String::from_utf8(VYOS.to_vec()).unwrap().replacen(
        "\"static\": {\n      \"table\"",
        r#""static": {"route": {"198.51.100.0/24": {"next-hop": {"192.0.2.2": {}, "192.0.2.3": {"distance": "200"}}}}, "table""#,
        1,
    );
    let e = estate_from(
        config.as_bytes(),
        |_, b| b,
        vec![RouteRow {
            next_hop: Some("192.0.2.2".into()),
            ..route("198.51.100.0/24", "static", "eth0.10")
        }],
        Vec::new(),
    );
    let r = e.guard["r1"]
        .iter()
        .find(|r| r.prefix.to_string() == "198.51.100.0/24")
        .unwrap();
    assert_eq!(r.category, rsim_guard::Category::Match, "{r:?}");
    assert_eq!(
        r.computed.as_ref().unwrap().next_hops,
        ["192.0.2.2@eth0.10"]
    );
}

#[test]
fn a_static_route_whose_gateway_resolves_only_through_the_kernel_default_route_is_not_computed() {
    let config = String::from_utf8(VYOS.to_vec()).unwrap().replacen(
        "\"static\": {\n      \"table\"",
        r#""static": {"route": {"198.51.100.0/24": {"next-hop": {"203.0.113.5": {}, "192.0.2.3": {"distance": "200"}}}}, "table""#,
        1,
    );
    let e = estate_from(
        config.as_bytes(),
        |_, b| b,
        vec![RouteRow {
            next_hop: Some("192.0.2.3".into()),
            ..route("198.51.100.0/24", "static", "eth0.10")
        }],
        Vec::new(),
    );
    let r = e.guard["r1"]
        .iter()
        .find(|r| r.prefix.to_string() == "198.51.100.0/24")
        .unwrap();
    assert_eq!(r.category, rsim_guard::Category::NotComputed, "{r:?}");
    assert!(r.reason.contains("kernel route"), "{r:?}");
}

#[test]
fn a_dhcpv6_route_is_seeded_and_an_ospf6_route_has_the_kind_ospf() {
    let config = String::from_utf8(VYOS.to_vec()).unwrap().replacen(
        r#""eth2": {"description""#,
        r#""eth2": {"address": "dhcpv6", "description""#,
        1,
    );
    let e = estate_from(
        config.as_bytes(),
        |_, b| b,
        vec![
            route("2001:db8:1::/64", "connected", "eth2"),
            route("2001:db8:5::/64", "ospf6", "eth0"),
        ],
        Vec::new(),
    );
    let row = |p: &str| {
        e.guard["r1"]
            .iter()
            .find(|r| r.prefix.to_string() == p)
            .unwrap()
            .clone()
    };
    assert_eq!(
        row("2001:db8:1::/64").category,
        rsim_guard::Category::Seeded
    );
    let o = row("2001:db8:5::/64");
    assert_eq!(o.category, rsim_guard::Category::NotComputed);
    assert_eq!(o.collected.unwrap().kind, "ospf");
}

#[test]
fn a_pve_cluster_gives_its_node_device_and_each_other_device_keeps_its_functions() {
    let sections: BTreeMap<String, (Vec<u8>, String)> = rsim_ingest::pve::SECTIONS
        .iter()
        .map(|s| {
            let path = format!("{}/tests/fixtures/pve/{s}.json", env!("CARGO_MANIFEST_DIR"));
            let bytes = std::fs::read(&path).expect("the fixture is readable");
            (s.to_string(), (bytes, format!("pve-lab/{s}")))
        })
        .collect();
    let ids = |t: &Twin| -> Vec<String> {
        let mut v: Vec<String> = t
            .functions()
            .map(|f| f.id().to_string())
            .filter(|id| !id.starts_with("pve-lab/"))
            .collect();
        v.sort();
        v
    };
    let with = estate_more(
        |_, b| b,
        Vec::new(),
        vec![Input::Pve {
            name: "pve-lab".into(),
            sections,
        }],
    );
    assert_eq!(
        with.vendors.get("pve-lab/node/pve1").map(String::as_str),
        Some("pve")
    );
    let t = with.builder.build().expect("the twin builds");
    assert_eq!(ids(&t), ids(&twin()));
    assert!(
        t.functions()
            .any(|f| f.id().as_str() == "pve-lab/node/pve1/mac")
    );
}

/// The functions, reasons and provenance of the steps of r1 in the one
/// branch.
fn router_steps(a: &Answer) -> Vec<String> {
    let branches: Vec<_> = a.branches().collect();
    assert_eq!(branches.len(), 1);
    branches[0]
        .steps
        .iter()
        .filter(|s| s.function.to_string().starts_with("r1/"))
        .map(|s| {
            let spans: Vec<String> = s
                .provenance
                .iter()
                .map(|p| format!("{}:{}-{}", p.file, p.first_line, p.last_line))
                .collect();
            format!("{} {} [{}]", s.function, s.reason.detail, spans.join(", "))
        })
        .collect()
}

#[test]
fn a_blocked_unifi_port_is_unknown_with_a_layer_that_changes_the_layer_2_topology() {
    // The port 2 of the switch does not forward.
    let blocked = |name: &str, bytes: Vec<u8>| {
        if name != "devices" {
            return bytes;
        }
        let text = String::from_utf8(bytes).unwrap();
        let from = "\"native_networkconf_id\": \"n-lan\", \"stp_state\": \"forwarding\"";
        assert_eq!(text.matches(from).count(), 1);
        text.replace(
            from,
            "\"native_networkconf_id\": \"n-lan\", \"stp_state\": \"discarding\"",
        )
        .into_bytes()
    };
    let build = |layers: &[Layer]| {
        let inputs = inputs_from(VYOS, blocked, Vec::new(), Vec::new());
        assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), layers)
            .unwrap()
            .builder
            .build()
            .unwrap()
    };
    let layer = |interfaces: serde_json::Value| {
        Layer::Source(SourcePatch::MergeSnippet {
            device: "r1".into(),
            section: "config".into(),
            text: serde_json::json!({"interfaces":interfaces}).to_string(),
        })
    };
    let base = build(&[]);
    let inert = build(&[layer(
        serde_json::json!({"ethernet":{"eth9":{"disable":{}}}}),
    )]);
    let changed = build(&[layer(
        serde_json::json!({"bridge":{"br0":{"member":{"interface":{"eth0":{},"eth1":{}}}}}}),
    )]);
    let guest = |t: &Twin| run(t, "192.0.2.70", "192.0.2.50", 8123);
    for t in [&base, &inert] {
        assert!(
            t.function(&FunctionId::new("sw1/flood"))
                .unwrap()
                .successors()
                .iter()
                .all(|id| !id.as_str().starts_with("sw1/port/2/"))
        );
        assert!(
            guest(t)
                .branches()
                .all(|b| !matches!(b.verdict, Verdict::Deliver(_)))
        );
    }
    let selected = |t: &Twin| {
        let h = Header::request(ip("192.0.2.50"), ip("192.0.2.1"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(22);
        Executor::new(t)
            .run(&Query::path(t, &h).without_reply())
            .unwrap()
    };
    let before = selected(&base);
    let unchanged = selected(&inert);
    assert!(
        matches!(before.verdict(), Some(Verdict::Drop(_))),
        "{:?}",
        before.verdict()
    );
    assert_eq!(before.verdict(), unchanged.verdict());
    let affected = selected(&changed);
    assert!(
        matches!(affected.verdict(),Some(Verdict::Unknown(r)) if r.detail.contains(rsim_ingest::scenario::STP_AFTER_TOPOLOGY_CHANGE)),
        "{:?}",
        affected.verdict()
    );
    assert!(affected.branches().any(|b| {
        b.steps
            .iter()
            .any(|s| s.provenance.iter().any(|p| p.file.contains("layer 1")))
    }));
}

#[test]
fn a_merged_json_snippet_and_a_json_patch_change_the_vyos_policy() {
    use rsim_ingest::scenario::{StanzaOp, Step};
    // Layer 1 adds the rule 5 of GUEST-LAN. Layer 2 sets its action to drop.
    let snippet = serde_json::json!({"firewall": {"ipv4": {"name": {"GUEST-LAN": {"rule": {"5": {
        "action": "accept", "destination": {"port": "22"}, "protocol": "tcp"
    }}}}}}});
    let merge = Layer::Source(SourcePatch::MergeSnippet {
        device: "r1".into(),
        section: "config".into(),
        text: snippet.to_string(),
    });
    let keys = [
        "firewall",
        "ipv4",
        "name",
        "GUEST-LAN",
        "rule",
        "5",
        "action",
    ];
    let drop = Layer::Source(SourcePatch::PatchStanza {
        device: "r1".into(),
        section: "config".into(),
        path: keys.iter().map(|k| Step::new(*k)).collect(),
        op: StanzaOp::Set("\"drop\"".into()),
    });
    let steps_of = |layers: &[Layer]| {
        let inputs = inputs_from(VYOS, |_, b| b, Vec::new(), Vec::new());
        let t = assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), layers)
            .expect("the scenario builds")
            .builder
            .build()
            .expect("the twin builds");
        router_steps(&run(&t, "192.0.2.70", "192.0.2.50", 22))
    };
    let one = steps_of(std::slice::from_ref(&merge));
    assert_eq!(
        one.iter().find(|s| s.starts_with("r1/policy ")).unwrap(),
        "r1/policy permitted, policy r1:firewall:zone rule GUEST-LAN/5, line 58 [r1/config:145-169, r1/config:170-200, r1/config:201-221, r1/config:222-248, layer 1: merge-snippet r1/config:58-64]"
    );
    let two = steps_of(&[merge, drop]);
    let last = two.last().unwrap();
    assert!(
        last.starts_with("r1/policy denied, policy r1:firewall:zone rule GUEST-LAN/5"),
        "{two:#?}"
    );
    assert!(
        last.ends_with("layer 2: patch-stanza r1/config:58-64]"),
        "{last}"
    );
}

#[test]
fn an_unhandled_stanza_of_a_replaced_vyos_config_is_in_the_coverage() {
    let mut v: serde_json::Value = serde_json::from_slice(VYOS).unwrap();
    v["firewall"]["ipv4"]["name"]["GUEST-LAN"]["rule"]["5"] = serde_json::json!({
        "action": "accept", "rsim-test": {"line": "1"}
    });
    let layer = Layer::Source(SourcePatch::ReplaceSection {
        device: "r1".into(),
        section: "config".into(),
        base_blob_hash: "base".into(),
        text: v.to_string(),
    });
    let hashes = BTreeMap::from([(("r1".to_string(), "config".to_string()), "base".to_string())]);
    let inputs = || inputs_from(VYOS, |_, b| b, Vec::new(), Vec::new());
    let base = assemble(inputs());
    let e = assemble_scenario(inputs(), &BTreeMap::new(), &hashes, &[layer])
        .expect("the scenario builds");
    let new: Vec<&String> = e.coverage["r1"]
        .unhandled
        .keys()
        .filter(|k| !base.coverage["r1"].unhandled.contains_key(*k))
        .collect();
    assert_eq!(new, ["firewall/ipv4/name/*/rule/*/rsim-test"]);
    let a = run(
        &e.builder.build().expect("the twin builds"),
        "192.0.2.70",
        "192.0.2.50",
        22,
    );
    assert!(
        matches!(a.verdict(), Some(Verdict::Unknown(_))),
        "{:?}",
        a.verdict()
    );
    assert_eq!(unknown_reason(&a).code, ReasonCode::UnhandledStanza);
    let steps = router_steps(&a);
    let last = steps.last().unwrap();
    assert!(
        last.starts_with(
            "r1/policy match option not supported: rsim-test, policy r1:firewall:zone rule GUEST-LAN/5"
        ),
        "{steps:#?}"
    );
    assert!(
        last.ends_with("layer 1: replace-section r1/config:58-63]"),
        "{last}"
    );
}

#[test]
fn a_replaced_vyos_config_changes_the_path_and_the_spans_of_its_changed_stanzas() {
    let base = router_steps(&run(&twin(), "192.0.2.70", "192.0.2.50", 22));
    assert!(
        base.last()
            .unwrap()
            .starts_with("r1/policy denied, policy r1:firewall:zone rule GUEST-LAN/default"),
        "{base:#?}"
    );
    // The candidate has the new rule 5 of GUEST-LAN after the rule 30, which
    // moves each line after it.
    let mut v: serde_json::Value = serde_json::from_slice(VYOS).unwrap();
    v["firewall"]["ipv4"]["name"]["GUEST-LAN"]["rule"]["5"] = serde_json::json!({
        "action": "accept", "destination": {"port": "22"}, "protocol": "tcp"
    });
    let scenario = || {
        let layer = Layer::Source(SourcePatch::ReplaceSection {
            device: "r1".into(),
            section: "config".into(),
            base_blob_hash: "base".into(),
            text: v.to_string(),
        });
        let hashes =
            BTreeMap::from([(("r1".to_string(), "config".to_string()), "base".to_string())]);
        let inputs = inputs_from(VYOS, |_, b| b, Vec::new(), Vec::new());
        assemble_scenario(inputs, &BTreeMap::new(), &hashes, &[layer])
            .expect("the scenario builds")
            .builder
            .build()
            .expect("the twin builds")
    };
    let steps = router_steps(&run(&scenario(), "192.0.2.70", "192.0.2.50", 22));
    // The stanzas of the interface and of the zones are the same, so their
    // spans have the lines of the base config.
    let at = |steps: &[String], f: &str| {
        steps
            .iter()
            .find(|s| s.starts_with(f))
            .cloned()
            .unwrap_or_else(|| panic!("no step {f} in {steps:#?}"))
    };
    for f in ["r1/in/eth0.110 ", "r1/zone-src ", "r1/pbr "] {
        assert_eq!(at(&steps, f), at(&base, f));
    }
    // The new rule has the lines of the candidate config.
    assert_eq!(
        at(&steps, "r1/policy "),
        "r1/policy permitted, policy r1:firewall:zone rule GUEST-LAN/5, line 58 [r1/config:145-169, r1/config:170-200, r1/config:201-221, r1/config:222-248, layer 1: replace-section r1/config:58-64]"
    );
    assert!(steps.len() > base.len(), "{steps:#?}");
    assert_eq!(
        router_steps(&run(&scenario(), "192.0.2.70", "192.0.2.50", 22)),
        steps
    );
}

#[test]
fn a_link_down_or_device_down_across_vyos_and_unifi_breaks_only_the_affected_paths() {
    let config = String::from_utf8(VYOS.to_vec()).unwrap().replacen(
        "\"static\": {\n      \"table\"",
        r#""static": {"route": {"198.18.0.0/15": {"interface": {"pppoe0": {}}}}, "table""#,
        1,
    );
    assert_ne!(config.as_bytes(), VYOS);
    let build_with = |texts: &[&str], change: fn(&str, Vec<u8>) -> Vec<u8>| {
        let layers: Vec<Layer> = texts
            .iter()
            .map(|t| Layer::parse(t).expect("a valid layer"))
            .collect();
        let inputs = inputs_from(
            config.as_bytes(),
            change,
            vec![route("198.18.0.0/15", "static", "pppoe0")],
            Vec::new(),
        );
        assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &layers)
            .expect("the scenario builds")
            .builder
            .build()
            .expect("the twin builds")
    };
    let build = |texts: &[&str]| build_with(texts, |_, b| b);
    // g2 is on the SSID guest-b of ap1.
    let local = |texts: &[&str]| build_with(texts, second_ssid);
    let is_exit = |a: &Answer| {
        a.verdict()
            == Some(&Verdict::Exit(ExitPoint {
                device: "r1".into(),
                interface: "pppoe0".into(),
            }))
    };
    let is_drop = |a: &Answer| matches!(a.verdict(), Some(Verdict::Drop(_)));
    let is_deliver = |a: &Answer| matches!(a.verdict(), Some(Verdict::Deliver(_)));

    // Link down on the VyOS trunk to the UniFi switch breaks routed traffic
    // for LAN and wireless hosts while local WLAN traffic keeps delivering.
    for text in [
        "link-down r1:eth0",
        "link-down sw1:port/1",
        "fail-selector links r1,sw1",
    ] {
        let t = build(&[text]);
        assert!(is_drop(&run(&t, "192.0.2.50", "198.18.0.1", 443)), "{text}");
        assert!(is_drop(&run(&t, "192.0.2.70", "198.18.0.1", 443)), "{text}");
        assert!(
            is_deliver(&run(&local(&[text]), "192.0.2.70", "192.0.2.71", 443)),
            "{text}"
        );
    }

    // Link down on the intra-site UniFi trunk breaks wireless egress while
    // wired LAN egress and local wireless traffic stay up.
    for text in ["link-down sw1:port/3", "fail-selector links ap1,sw1"] {
        let t = build(&[text]);
        assert!(is_exit(&run(&t, "192.0.2.50", "198.18.0.1", 443)), "{text}");
        assert!(is_drop(&run(&t, "192.0.2.70", "198.18.0.1", 443)), "{text}");
        assert!(
            is_deliver(&run(&local(&[text]), "192.0.2.70", "192.0.2.71", 443)),
            "{text}"
        );
    }

    // Link down on a UniFi client access port drops frames with the layer span.
    let t = build(&["link-down sw1:port/2"]);
    let a = run(&t, "192.0.2.50", "198.18.0.1", 443);
    assert!(is_drop(&a), "{:?}", a.verdict());
    let branches: Vec<_> = a.branches().collect();
    let last = branches[0].steps.last().expect("a step");
    assert_eq!(last.function.as_str(), "sw1/port/2/down");
    assert!(
        last.provenance
            .iter()
            .any(|p| &*p.file == "layer 1: link-down sw1:port/2"),
        "{:?}",
        last.provenance
    );

    // Device down on the UniFi switch drops wired traffic and isolates the AP
    // from the router while local wireless traffic still delivers.
    let t = build(&["device-down sw1"]);
    assert!(is_drop(&run(&t, "192.0.2.50", "198.18.0.1", 443)));
    assert!(is_drop(&run(&t, "192.0.2.70", "198.18.0.1", 443)));
    assert!(is_deliver(&run(
        &local(&["device-down sw1"]),
        "192.0.2.70",
        "192.0.2.71",
        443
    )));

    // Unknown UniFi port names are still refused.
    let missing = [Layer::parse("link-down sw1:port/999").unwrap()];
    let err = assemble_scenario(
        inputs_from(VYOS, |_, b| b, Vec::new(), Vec::new()),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &missing,
    )
    .err()
    .expect("missing port refused");
    assert!(err.contains("no interface port/999"), "{err}");
}

fn handoff_reason(t: &Twin) -> Option<String> {
    let f = t.function(&FunctionId::new("r1/handoff/eth0")).unwrap();
    let any: &dyn std::any::Any = f.as_ref();
    let h = any.downcast_ref::<rsim_functions::Layer3HandOff>().unwrap();
    h.unknown_mac_reason.as_ref().map(|r| r.0.clone())
}

#[test]
fn a_vrrp_group_makes_a_frame_to_another_mac_unknown_at_the_hand_off() {
    assert_eq!(handoff_reason(&twin()), None);
    let text = String::from_utf8(VYOS.to_vec()).unwrap();
    let from = "{\n  \"firewall\"";
    assert!(text.starts_with(from));
    let config = text.replacen(
        from,
        "{\n  \"high-availability\": {\"vrrp\": {\"group\": {\"LAN\": {\"interface\": \"eth0.10\", \"vrid\": \"10\", \"rfc3768-compatibility\": {}, \"address\": {\"192.0.2.62/26\": {}}}}}},\n  \"firewall\"",
        1,
    );
    let t = estate_from(config.as_bytes(), |_, b| b, Vec::new(), Vec::new())
        .builder
        .build()
        .expect("the twin builds");
    assert_eq!(
        handoff_reason(&t).as_deref(),
        Some("eth0: virtual MAC not known: VRRP group of eth0.10")
    );
}

/// The twin with the router config changed by `f`.
fn twin_edited(f: impl FnOnce(&mut serde_json::Value)) -> Twin {
    let mut v: serde_json::Value = serde_json::from_slice(VYOS).unwrap();
    f(&mut v);
    let config = serde_json::to_vec_pretty(&v).unwrap();
    estate_from(&config, |_, b| b, Vec::new(), Vec::new())
        .builder
        .build()
        .expect("the twin builds")
}

fn kind_and_steps(a: &Answer) -> (rsim_core::VerdictKind, Vec<String>) {
    assert_eq!(a.branches().count(), 1);
    let b = &a.branches().next().unwrap();
    (
        b.verdict.kind(),
        b.steps
            .iter()
            .map(|s| format!("{} {}", s.function, s.reason.detail))
            .collect(),
    )
}

#[test]
fn a_global_input_filter_with_no_local_zone_filters_packets_to_the_router() {
    let (kind, _) = kind_and_steps(&run(&twin(), "192.0.2.50", "192.0.2.1", 22));
    assert_ne!(kind, rsim_core::VerdictKind::Unknown);
    let t = twin_edited(|v| {
        v["firewall"].as_object_mut().unwrap().remove("zone");
        v["firewall"]["ipv4"]["input"] = serde_json::json!({"filter": {"default-action": "drop"}});
    });
    let (kind, steps) = kind_and_steps(&run(&t, "192.0.2.50", "192.0.2.1", 22));
    assert_eq!(kind, rsim_core::VerdictKind::Drop, "{steps:#?}");
    assert!(
        steps.iter().any(|s| s.starts_with("r1/policy-local")),
        "{steps:#?}"
    );
    let t_accept = twin_edited(|v| {
        v["firewall"].as_object_mut().unwrap().remove("zone");
        v["firewall"]["ipv4"]["input"] =
            serde_json::json!({"filter": {"default-action": "accept"}});
    });
    let (kind, steps) = kind_and_steps(&run(&t_accept, "192.0.2.50", "192.0.2.1", 22));
    assert_eq!(kind, rsim_core::VerdictKind::Deliver, "{steps:#?}");
}

#[test]
fn ipv4_forwarding_disable_blocks_only_transit_and_restores() {
    let base = twin_v6(|_| {});
    let off = twin_v6(|v| v["system"]["ip"] = serde_json::json!({"disable-forwarding":{}}));
    for t in [&base, &off, &twin_v6(|_| {})] {
        let a = run(t, "192.0.2.50", "198.18.0.1", 443);
        if std::ptr::eq(t, &off) {
            assert!(
                matches!(a.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::Denied),
                "{:?}",
                a.verdict()
            );
            assert!(a.replies.is_empty());
            for b in a.branches() {
                let last = b.steps.last().unwrap();
                assert_eq!(last.function.as_str(), "r1/ip-forwarding");
                assert!(last.reason.detail.contains("disable-forwarding"));
                assert!(
                    last.provenance
                        .iter()
                        .any(|s| s.file.as_ref() == "r1/config" && s.first_line > 1)
                );
                assert!(!b.steps.iter().any(|s| s.function.as_str() == "r1/snat"));
            }
        } else {
            assert!(matches!(a.verdict(),Some(Verdict::Exit(e)) if e.interface.as_str()=="pppoe0"));
        }
        assert_eq!(
            run(t, "192.0.2.50", "192.0.2.1", 22).verdict(),
            run(&base, "192.0.2.50", "192.0.2.1", 22).verdict()
        );
        for dst in ["2001:db8:10::1", "2001:db8:20::4"] {
            assert_eq!(run_v6(t, dst).verdict(), run_v6(&base, dst).verdict());
        }
    }
}

#[test]
fn a_vif_s_leaves_the_frames_of_the_other_vlans_of_its_port() {
    let (kind, _) = kind_and_steps(&run(&twin(), "192.0.2.50", "198.18.0.1", 443));
    let t = twin_edited(|v| {
        v["interfaces"]["ethernet"]["eth0"]["vif-s"] =
            serde_json::json!({"200": {"address": "198.51.100.1/30"}});
    });
    let (with_vif_s, steps) = kind_and_steps(&run(&t, "192.0.2.50", "198.18.0.1", 443));
    assert_eq!(with_vif_s, kind, "{steps:#?}");
    assert!(!steps.iter().any(|s| s.contains("vif-s")), "{steps:#?}");
    let regular = run(&t, "192.0.2.50", "198.18.0.1", 443);
    translated_exit(&regular);
    let mut tag = Header::request(ip("198.51.100.2"), ip("198.51.100.1"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    tag.vlan = FieldValue::Known(200);
    tag.vlan_tpid = FieldValue::Known(0x88a8);
    tag.dst_mac = FieldValue::Known("00:00:5e:00:53:01".parse().unwrap());
    tag.inner_vlan = FieldValue::Absent;
    tag.apply_defaults();
    let handoff = t.function(&FunctionId::new("r1/handoff/eth0")).unwrap();
    let outer = handoff.apply(
        &rsim_core::PacketSet::single(&t.arena(None), &tag),
        &rsim_core::Context::default(),
        &rsim_core::FlowState::new(),
    );
    assert_eq!(outer.len(), 1);
    assert!(
        matches!(&outer[0].outcome,rsim_core::Outcome::Forward(next) if next.as_str()=="r1/in/eth0.200"),
        "{:?}",
        outer[0].reason
    );
    assert_eq!(
        outer[0].packets.witness().unwrap().current.vlan,
        FieldValue::Absent
    );
}

fn ingress_probe(t: &Twin, ingress: &str, src: &str, dst: &str, protocol: u8, port: u16) -> Answer {
    let mut h = Header::request(ip(src), ip(dst), protocol);
    if protocol == PROTO_TCP {
        h = h.with_tcp_flags(2);
    }
    if matches!(protocol, 6 | 17) {
        h = h.with_src_port(40000).with_dst_port(port);
    }
    Executor::new(t)
        .run(
            &Query::path(t, &h)
                .with_ingress("r1", ingress)
                .without_reply(),
        )
        .unwrap()
}

fn expect_service_gap(a: &Answer, path: &str) {
    let (kind, steps) = kind_and_steps(a);
    assert_eq!(kind, rsim_core::VerdictKind::Unknown, "{steps:?}");
    let branch = a.branches().next().unwrap();
    let end = branch.steps.last().unwrap();
    assert!(end.reason.detail.contains(path), "{path}: {steps:?}");
    assert!(
        end.provenance
            .iter()
            .any(|s| s.file.as_ref() == "r1/config" && s.first_line > 1),
        "{end:?}"
    );
    assert!(a.replies.is_empty());
}

fn relay_control(t: &Twin, path: &str, group: &str, port: u16) {
    let base = twin();
    for (protocol, dport) in [(17, port), (17, 53), (PROTO_TCP, port)] {
        let send = |device: &Twin| {
            ingress_probe(
                device,
                "eth0.10",
                "192.0.2.50",
                "198.18.0.1",
                protocol,
                dport,
            )
        };
        for answer in [send(&base), send(t)] {
            assert_eq!(
                answer.verdict(),
                Some(&Verdict::Exit(ExitPoint {
                    device: "r1".into(),
                    interface: "pppoe0".into()
                })),
                "{protocol} {dport}: {:?}",
                kind_and_steps(&answer)
            );
            let branch = answer.branches().next().unwrap();
            let snat = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r1/snat")
                .unwrap();
            assert_eq!(
                snat.output.witness().unwrap().current.src_ip,
                FieldValue::Known(ip("203.0.113.10"))
            );
            assert_eq!(
                branch.steps.last().unwrap().function.as_str(),
                "r1/out/pppoe0"
            );
        }
    }
    for (iface, src) in [("eth0.10", "192.0.2.50"), ("eth0.110", "192.0.2.70")] {
        let received = ingress_probe(t, iface, src, group, 17, port);
        let branch = received.branches().next().unwrap();
        let first = branch.steps.first().unwrap();
        assert_eq!(first.function.as_str(), format!("r1/in/{iface}"));
        expect_service_gap(&received, path);
    }
    let outside = |device: &Twin| ingress_probe(device, "eth1", "203.0.113.132", group, 17, port);
    assert_eq!(outside(t).verdict(), outside(&base).verdict());
}

#[test]
fn only_participating_broadcast_relay_requests_are_uncertain() {
    let t = twin_edited(|v| {
        v["service"]["broadcast-relay"] = serde_json::json!({
            "id": {"1": {"port": "1900", "interface": ["eth0.10", "eth0.110"]}}
        });
    });
    relay_control(&t, "service/broadcast-relay", "255.255.255.255", 1900);
    let partial = twin_edited(|v| {
        v["service"]["broadcast-relay"] = serde_json::json!({
            "id":{"1":{"port":"1900","interface":["eth0.110",{}]}}
        })
    });
    expect_service_gap(
        &ingress_probe(&partial, "eth0.10", "192.0.2.50", "192.0.2.63", 17, 1900),
        "service/broadcast-relay",
    );
}

#[test]
fn only_participating_mdns_requests_are_uncertain() {
    let t = twin_edited(|v| {
        v["service"]["mdns"] = serde_json::json!({
            "repeater": {"interface": ["eth0.10", "eth0.110"]}
        });
    });
    relay_control(&t, "service/mdns", "224.0.0.251", 5353);
}

/// The twin with IPv6 on eth0.10 and a default IPv6 route to pppoe0, with
/// the router config changed by `f`.
fn twin_v6(f: impl FnOnce(&mut serde_json::Value)) -> Twin {
    let mut v: serde_json::Value = serde_json::from_slice(VYOS).unwrap();
    v["interfaces"]["ethernet"]["eth0"]["vif"]["10"]["address"] =
        serde_json::json!(["192.0.2.1/26", "2001:db8:10::1/64"]);
    f(&mut v);
    let config = serde_json::to_vec_pretty(&v).unwrap();
    estate_from(
        &config,
        |_, b| b,
        vec![
            route("2001:db8:10::/64", "connected", "eth0.10"),
            route("::/0", "kernel", "pppoe0"),
        ],
        Vec::new(),
    )
    .builder
    .build()
    .expect("the twin builds")
}

fn run_v6(t: &Twin, dst: &str) -> Answer {
    let h = Header::request(ip("2001:db8:10::5"), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(0x02);
    Executor::new(t)
        .run(
            &Query::path(t, &h)
                .with_ingress("r1", "eth0.10")
                .without_reply(),
        )
        .expect("the query runs")
}

#[test]
fn an_unhandled_ipv4_rule_leaves_the_ipv6_packets_of_its_zone_pair() {
    let t = twin_v6(|v| {
        v["firewall"]["ipv4"]["name"]["LAN-WAN"]["rule"]["6"] =
            serde_json::json!({"action": "jump", "jump-target": "X"});
        v["firewall"]["zone"]["WAN"]["from"]["LAN"]["firewall"]["ipv6-name"] =
            serde_json::json!("LAN6-WAN6");
    });
    let (kind, steps) = kind_and_steps(&run_v6(&t, "2001:db8:99::1"));
    assert_eq!(kind, rsim_core::VerdictKind::Exit, "{steps:#?}");
    let (kind, steps) = kind_and_steps(&run(&t, "192.0.2.50", "198.18.0.1", 443));
    assert_eq!(kind, rsim_core::VerdictKind::Unknown, "{steps:#?}");
    let v6 = run_v6(&t, "2001:db8:99::1");
    assert_eq!(
        v6.verdict(),
        Some(&Verdict::Exit(ExitPoint {
            device: "r1".into(),
            interface: "pppoe0".into()
        }))
    );
    let v4 = run(&t, "192.0.2.50", "198.18.0.1", 443);
    let issue = unknown_reason(&v4);
    let branch = v4.branches().next().unwrap();
    let end = branch.steps.last().unwrap();
    assert_eq!(end.function.as_str(), "r1/policy");
    assert_eq!(issue.code, ReasonCode::UnhandledStanza);
    assert!(issue.detail.contains("LAN-WAN/6, line 103"), "{issue:?}");
    assert!(
        end.provenance
            .contains(&rsim_core::SourceSpan::new("r1/config", 103, 106)),
        "{:?}",
        end.provenance
    );
    guest_delivery(&run(&t, "192.0.2.70", "192.0.2.50", 8123));
}

#[test]
fn an_ipv4_input_filter_leaves_the_ipv6_packets_to_the_router() {
    let t = twin_v6(|v| {
        v["firewall"].as_object_mut().unwrap().remove("zone");
        v["firewall"]["ipv4"]["input"] =
            serde_json::json!({"filter": {"default-action": "accept"}});
    });
    let (kind, steps) = kind_and_steps(&run_v6(&t, "2001:db8:10::1"));
    assert_eq!(kind, rsim_core::VerdictKind::Deliver, "{steps:#?}");
    let local = run_v6(&t, "2001:db8:10::1");
    assert_eq!(local.branches().count(), 1);
    assert_eq!(
        local.verdict(),
        Some(&Verdict::Deliver(Destination::Device("r1".into())))
    );
    let branch = local.branches().next().unwrap();
    let end = branch.steps.last().unwrap();
    assert_eq!(end.reason.code, ReasonCode::Delivered);
    assert_eq!(
        end.input.witness().unwrap().current.dst_ip,
        FieldValue::Known(ip("2001:db8:10::1"))
    );
}

#[test]
fn ipsec_and_virtual_services_preserve_unrelated_https_transit() {
    let base = twin();
    let vpn = twin_edited(|v| v["vpn"] = serde_json::json!({"ipsec":{"interface":"eth1"}}));
    let web = twin_edited(|v| {
        v["high-availability"] = serde_json::json!({"virtual-server":{"web":{"port":"80"}}})
    });
    for t in [&base, &web, &vpn] {
        let a = run(t, "192.0.2.50", "198.18.0.1", 443);
        assert!(matches!(a.verdict(),Some(Verdict::Exit(e)) if e.interface.as_str()=="pppoe0"));
    }
    for (proto, port) in [(50, 0), (51, 0), (17, 500), (17, 4500)] {
        expect_service_gap(
            &ingress_probe(&vpn, "eth1", "203.0.113.132", "203.0.113.129", proto, port),
            "vpn/ipsec",
        );
    }
    for (proto, port) in [(PROTO_TCP, 443), (17, 53)] {
        let ordinary =
            |t: &Twin| ingress_probe(t, "eth1", "203.0.113.132", "203.0.113.129", proto, port);
        let actual = ordinary(&vpn);
        assert_eq!(actual.verdict(), ordinary(&base).verdict());
        // Ordinary traffic reaches the local zone's default deny. The
        // unsupported IPsec configuration must not intercept it first.
        assert!(
            matches!(actual.verdict(), Some(Verdict::Drop(reason))
            if reason.code == ReasonCode::Denied
            && reason.detail.contains("policy r1:firewall:zone:local rule zone LOCAL default")),
            "protocol {proto} port {port}: {:?}",
            actual.verdict()
        );
    }
    expect_service_gap(
        &run(&web, "192.0.2.50", "198.18.0.1", 80),
        "high-availability/virtual-server",
    );
}

/// The twin with the value `value` at the path `keys` of the router config.
fn twin_with(keys: &[&str], value: &serde_json::Value) -> Twin {
    twin_edited(|v| {
        let mut cur = v;
        for k in &keys[..keys.len() - 1] {
            cur = cur
                .as_object_mut()
                .unwrap()
                .entry(k.to_string())
                .or_insert_with(|| serde_json::json!({}));
        }
        cur[keys[keys.len() - 1]] = value.clone();
    })
}

/// The verdict kind and the steps of each branch of a request from a LAN
/// host to 203.0.113.99.
fn from_lan(t: &Twin) -> Vec<(rsim_core::VerdictKind, Vec<String>)> {
    run(t, "192.0.2.50", "203.0.113.99", 443)
        .branches()
        .map(|b| {
            let steps = b
                .steps
                .iter()
                .map(|s| format!("{} {}", s.function, s.reason.detail))
                .collect();
            (b.verdict.kind(), steps)
        })
        .collect()
}

#[test]
fn unsupported_device_features_are_scoped_to_affected_packets() {
    let base = from_lan(&twin());
    assert!(
        base.iter()
            .all(|(k, _)| *k != rsim_core::VerdictKind::Unknown),
        "{base:#?}"
    );
    for (keys, value, path) in [
        (
            &["firewall", "global-options", "source-validation"][..],
            serde_json::json!("strict"),
            "firewall/global-options/source-validation",
        ),
        (
            &["interfaces", "bonding", "bond0"],
            serde_json::json!({"address": "198.51.100.1/30"}),
            "interfaces/bonding",
        ),
        (
            &["vrf", "bind-to-all"],
            serde_json::json!({}),
            "vrf/bind-to-all",
        ),
        (
            &["protocols", "mpls"],
            serde_json::json!({"interface": "eth1"}),
            "protocols/mpls",
        ),
        (
            &["service", "upnp"],
            serde_json::json!({"wan-interface": "pppoe0"}),
            "service/upnp",
        ),
    ] {
        let t = twin_with(keys, &value);
        let branches = from_lan(&t);
        assert_eq!(
            branches.iter().map(|b| b.0).collect::<Vec<_>>(),
            base.iter().map(|b| b.0).collect::<Vec<_>>(),
            "{path}: {branches:?}"
        );
        let (iface, src, dst) = match path {
            "firewall/global-options/source-validation" => ("eth0.10", "192.0.2.70", "198.18.0.1"),
            "interfaces/bonding" => ("eth0.10", "192.0.2.50", "198.51.100.2"),
            "vrf/bind-to-all" => ("eth0.10", "192.0.2.50", "192.0.2.1"),
            "protocols/mpls" => ("eth1", "203.0.113.132", "198.18.0.1"),
            "service/upnp" => ("pppoe0", "198.18.0.1", "203.0.113.10"),
            _ => unreachable!(),
        };
        if path == "protocols/mpls" {
            let plain = ingress_probe(&t, iface, src, dst, PROTO_TCP, 443);
            assert_eq!(
                plain.verdict(),
                ingress_probe(&twin(), iface, src, dst, PROTO_TCP, 443).verdict()
            );
            for tc in [0, 7] {
                let mut h = Header::request(ip(src), ip(dst), PROTO_TCP)
                    .with_tcp_flags(2)
                    .with_src_port(40000)
                    .with_dst_port(443);
                h.mpls_tc = FieldValue::Known(tc);
                let labeled = Executor::new(&t)
                    .run(
                        &Query::path(&t, &h)
                            .with_ingress("r1", iface)
                            .without_reply(),
                    )
                    .unwrap();
                expect_service_gap(&labeled, path);
            }
        } else {
            expect_service_gap(&ingress_probe(&t, iface, src, dst, PROTO_TCP, 443), path);
        }
    }
}

#[test]
fn strict_source_validation_uses_the_most_specific_return_interface() {
    let mut cfg: serde_json::Value = serde_json::from_slice(VYOS).unwrap();
    cfg["firewall"]["global-options"]["source-validation"] = "strict".into();
    let e = estate_from(
        &serde_json::to_vec_pretty(&cfg).unwrap(),
        |_, b| b,
        vec![route("192.0.2.50/32", "static", "eth1")],
        vec![],
    );
    let t = e.builder.build().unwrap();
    let flow = |src| ingress_probe(&t, "eth0.10", src, "198.18.0.1", PROTO_TCP, 443);
    expect_service_gap(
        &flow("192.0.2.50"),
        "firewall/global-options/source-validation",
    );
    assert!(
        matches!(flow("192.0.2.49").verdict(),Some(Verdict::Exit(e)) if e.interface.as_str()=="pppoe0")
    );
}

#[test]
fn management_stanzas_and_the_table_of_a_vrf_leave_the_packets_of_the_router() {
    let base: Vec<_> = from_lan(&twin()).into_iter().map(|(k, _)| k).collect();
    let reference = run(&twin(), "192.0.2.50", "203.0.113.99", 443);
    translated_exit(&reference);
    let path = |a: &Answer| {
        a.branches()
            .next()
            .unwrap()
            .steps
            .iter()
            .map(|s| {
                (
                    s.function.clone(),
                    s.reason.code,
                    s.input.witness().unwrap().current,
                    s.output.witness().unwrap().current,
                )
            })
            .collect::<Vec<_>>()
    };
    for (keys, value) in [
        (
            &["system", "login", "user", "ops"][..],
            serde_json::json!({"full-name": "ops"}),
        ),
        (
            &["service", "ntp", "server", "192.0.2.123"],
            serde_json::json!({}),
        ),
        (
            &["service", "snmp", "community", "c"],
            serde_json::json!({"authorization": "ro"}),
        ),
        (
            &["system", "task-scheduler", "task", "t1"],
            serde_json::json!({"executable": {"path": "/bin/true"}, "interval": "1h"}),
        ),
        (
            &["pki", "ca", "lab"],
            serde_json::json!({"certificate": "AAAA"}),
        ),
        (
            &["vrf", "name", "BLUE"],
            serde_json::json!({"table": "1000"}),
        ),
    ] {
        let edited = twin_with(keys, &value);
        let compared = run(&edited, "192.0.2.50", "203.0.113.99", 443);
        translated_exit(&compared);
        assert_eq!(path(&reference), path(&compared), "{keys:?}");
        let kinds: Vec<_> = from_lan(&edited).into_iter().map(|(k, _)| k).collect();
        assert_eq!(kinds, base, "{keys:?}");
    }
}

use rsim_test_support::spans;

#[test]
fn a_router_sub_interface_whose_mac_is_not_the_port_mac_is_no_gateway_of_the_site() {
    let mut inputs = inputs_from(VYOS, |_, b| b, Vec::new(), Vec::new());
    let Input::Vyos { collected, .. } = &mut inputs[0] else {
        panic!("the first input is the router");
    };
    let row = collected
        .links
        .iter_mut()
        .find(|l| &*l.interface == "eth0.110")
        .unwrap();
    row.mac = Some("00:00:5e:00:53:02".into());
    let e = assemble(inputs);
    let want = "router r1 eth0 VLAN 110: the MAC 00:00:5e:00:53:02 of the sub-interface is not the MAC 00:00:5e:00:53:01 of the port, no router address on the site";
    assert!(
        e.notes
            .get("site1")
            .is_some_and(|n| n.contains(&want.to_string())),
        "{:#?}",
        e.notes
    );
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    assert!(
        matches!(a.verdict(), Some(Verdict::Unknown(_))),
        "{:?}",
        a.verdict()
    );
    let gap = unknown_reason(&a);
    assert!(
        gap.detail.contains("gateway")
            || gap.detail.contains("router")
            || gap.detail.contains("192.0.2.50"),
        "{gap:?}"
    );
    assert!(a.branches().all(|b| {
        b.steps
            .iter()
            .all(|s| s.function.as_str() != "r1/in/eth0.110")
    }));
    translated_exit(&run(&t, "192.0.2.50", "198.18.0.1", 443));
    guest_delivery(&run(&twin(), "192.0.2.70", "192.0.2.50", 8123));
}

#[test]
fn a_router_with_no_collected_route_row_or_an_unread_route_row_has_the_reason_in_unguarded() {
    use rsim_ingest::collected::ROUTES_NOT_READ;
    use rsim_ingest::route_tables::TABLE_NOT_COLLECTED;
    let e = estate();
    assert!(!e.guard["r1"].is_empty());
    let policy = (
        "table 100".to_string(),
        "policy route table not collected".to_string(),
    );
    assert_eq!(e.unguarded["r1"], BTreeMap::from([policy.clone()]));
    let reason = |change: &dyn Fn(&mut Collected)| {
        let mut inputs = inputs_from(VYOS, |_, b| b, Vec::new(), Vec::new());
        let Input::Vyos { collected, .. } = &mut inputs[0] else {
            panic!("the first input is the router");
        };
        change(collected);
        let e = assemble(inputs);
        assert!(!e.guard.contains_key("r1"), "{:?}", e.guard);
        e.unguarded["r1"].clone()
    };
    assert_eq!(
        reason(&|c| c.routes.clear()),
        BTreeMap::from([
            policy.clone(),
            ("default".to_string(), TABLE_NOT_COLLECTED.to_string())
        ])
    );
    assert_eq!(
        reason(&|c| c.unread_routes.push(UnreadRoute {
            vrf: Some("default".into()),
            span: row_span("r1", "routes", "b1", 9),
        })),
        BTreeMap::from([policy, ("default".to_string(), ROUTES_NOT_READ.to_string())])
    );
}

#[test]
fn a_vrf_of_the_route_sections_with_no_route_is_an_empty_collected_table() {
    use rsim_ingest::vyos::route_vrfs;
    let set = |v: &[&str]| {
        v.iter()
            .map(|x| x.to_string())
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(
        route_vrfs(br#"{"default": {}, "RED": {"192.0.2.0/24": []}}"#),
        set(&["RED", "default"])
    );
    assert_eq!(route_vrfs(br#"{"192.0.2.0/24": []}"#), set(&["default"]));
    assert_eq!(route_vrfs(b"[]"), set(&[]));
    let mut inputs = inputs_from(VYOS, |_, b| b, Vec::new(), Vec::new());
    let Input::Vyos { collected, .. } = &mut inputs[0] else {
        panic!("the first input is the router");
    };
    collected.routes.clear();
    collected.route_vrfs = set(&["default"]);
    let e = assemble(inputs);
    assert_eq!(
        e.unguarded["r1"],
        BTreeMap::from([(
            "table 100".to_string(),
            "policy route table not collected".to_string()
        )])
    );
}

#[test]
fn a_vrf_that_only_the_ipv6_route_section_prints_has_no_ipv4_table() {
    use rsim_ingest::route_tables::TABLE_NOT_COLLECTED;
    let mut inputs = inputs_from(VYOS, |_, b| b, Vec::new(), Vec::new());
    let Input::Vyos { collected, .. } = &mut inputs[0] else {
        panic!("the first input is the router");
    };
    collected.routes.retain(|r| r.prefix.text().contains(':'));
    collected.route_vrfs.clear();
    collected.route_vrfs_ipv6 = ["default".to_string()].into();
    let e = assemble(inputs);
    assert_eq!(
        e.unguarded["r1"].get("default").map(String::as_str),
        Some(TABLE_NOT_COLLECTED)
    );
    assert!(!e.guard.contains_key("r1"), "{:?}", e.guard.get("r1"));
}

#[test]
fn the_held_join_and_vyos_path_survive_a_remote_policy_edit_but_not_a_trunk_failure() {
    use rsim_ingest::estate;
    let other = Input::Vyos {
        name: "r2".into(),
        file: "r2/config".into(),
        config: br#"{"interfaces":{"ethernet":{"eth1":{"address":["198.51.100.1/24"]}}}}"#.to_vec(),
        collected: Collected::default(),
    };
    let mut inputs = inputs_from(VYOS, |_, b| b, Vec::new(), vec![other]);
    // The local connected routes come from the config in both passes.
    let Input::Vyos { collected, .. } = &mut inputs[0] else {
        unreachable!()
    };
    collected.routes.clear();
    let sessions = BTreeMap::new();
    let hashes = BTreeMap::new();
    let twin = assemble(inputs.clone()).builder.build().unwrap();
    let base = estate::assemble_base(inputs.clone(), &sessions, &twin).unwrap();
    let edit = Layer::Source(SourcePatch::MergeSnippet {
        device: "r2".into(),
        section: "config".into(),
        text: r#"{"firewall":{"ipv4":{"name":{"TEST":{"default-action":"drop"}}}}}"#.into(),
    });
    let down = Layer::link_down("r1:eth0").unwrap();
    for (layer, reuse) in [(edit, true), (down, false)] {
        let layers = [layer];
        let full = estate::assemble_scenario(inputs.clone(), &sessions, &hashes, &layers).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &twin, inputs.clone(), &sessions, &hashes, &layers)
                .unwrap();
        assert_eq!(held.reused.joined, reuse, "{:?}", held.reused);
        assert_eq!(
            held.reused.lowered.contains("r1"),
            reuse,
            "{:?}",
            held.reused
        );
        let on = delta::same(&full, &held, &twin).unwrap();
        let query = |t: &Twin| run(t, "192.0.2.70", "192.0.2.50", 8123);
        let result = query(&on);
        delta::same_path(&query(&full.builder.build().unwrap()), &result);
        assert_eq!(matches!(result.verdict(), Some(Verdict::Deliver(_))), reuse);
    }
}

/// A wired host behind a second switch. The controller identifies the
/// parent port but omits the access switch's local uplink port.
fn access_switch(change: impl Fn(&mut serde_json::Value)) -> Estate {
    use serde_json::{Value, json};
    let child = "00:00:5e:00:53:d1";
    estate_with(
        |name, bytes| {
            let mut section: Value = serde_json::from_slice(&bytes).unwrap();
            let data = section["data"].as_array_mut().unwrap();
            match name {
                "devices" => {
                    let mut trunk = data[0]["port_table"][0].clone();
                    trunk["port_idx"] = json!(19);
                    data[0]["port_table"]
                        .as_array_mut()
                        .unwrap()
                        .push(trunk.clone());
                    data[0]["lldp_table"] =
                        json!([{"local_port_idx":19,"chassis_id":child,"port_id":"Port 5"}]);
                    data[0]["downlink_table"] = json!([{"port_idx":19,"mac":child}]);
                    let mut access = data[0]["port_table"][1].clone();
                    access["port_idx"] = json!(3);
                    trunk["port_idx"] = json!(5);
                    data.push(json!({
                        "name":"access","mac":child,"type":"usw",
                        "uplink":{"type":"wire","uplink_mac":"00:00:5e:00:53:a1","uplink_remote_port":19},
                        "lldp_table":[{"local_port_idx":5,"chassis_id":"00:00:5E:00:53:A1","port_id":"Port 19"}],
                        "port_table":[access,trunk]
                    }));
                    change(&mut section);
                }
                "clients" => {
                    data[0]["sw_mac"] = json!(child);
                    data[0]["sw_port"] = json!(3);
                }
                _ => return bytes,
            }
            serde_json::to_vec(&section).unwrap()
        },
        vec![],
    )
}

#[test]
fn a_unique_lldp_uplink_carries_the_host_to_the_router_and_back() {
    let t = access_switch(|_| {}).builder.build().unwrap();
    let a = run(&t, "192.0.2.50", "198.18.0.1", 53);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Exit(ExitPoint {
            device: "r1".into(),
            interface: "pppoe0".into(),
        }))
    );
    let branch = &a.branches().next().unwrap();
    let path: Vec<_> = branch.steps.iter().map(|s| s.function.as_str()).collect();
    assert!(
        path.windows(2)
            .any(|w| w == ["access/port/5/out", "sw1/port/19/in"]),
        "{path:?}"
    );
    assert!(path.contains(&"access/port/3/in"));
    assert!(path.contains(&"r1/in/eth0.10"));
    let trunk = branch
        .steps
        .iter()
        .find(|step| step.function.as_str() == "access/port/5/out")
        .unwrap();
    assert_eq!(
        trunk.output.witness().unwrap().current.vlan,
        FieldValue::Known(10)
    );
    assert!(!path.contains(&"access/flood"));
    let guest = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    assert_eq!(
        guest.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint(EndpointId::new(
            "h1-005351"
        ))))
    );
    let branch = &guest.branches().next().unwrap();
    let path: Vec<_> = branch.steps.iter().map(|s| s.function.as_str()).collect();
    assert!(
        path.windows(2)
            .any(|w| w == ["sw1/port/19/out", "access/port/5/in"]),
        "{path:?}"
    );
}

#[test]
fn a_missing_or_conflicting_switch_uplink_cannot_prove_an_exit() {
    use serde_json::json;
    for case in [
        "missing",
        "ambiguous",
        "wrong parent port",
        "wrong child port",
        "wrong child",
        "blocked",
        "vlan excluded",
        "conflicting uplink state",
        "explicit port with conflicting uplink state",
        "confirmed down",
        "uncorroborated",
    ] {
        let t = access_switch(|section| {
            let data = section["data"].as_array_mut().unwrap();
            let child = data.last_mut().unwrap();
            match case {
                "missing" => child["lldp_table"] = json!([]),
                "ambiguous" => {
                    let mut extra = child["lldp_table"][0].clone();
                    extra["local_port_idx"] = json!(3);
                    child["lldp_table"].as_array_mut().unwrap().push(extra);
                }
                "wrong parent port" => child["lldp_table"][0]["port_id"] = json!("Port 18"),
                "wrong child port" => data[0]["lldp_table"][0]["port_id"] = json!("Port 4"),
                "wrong child" => data[0]["downlink_table"][0]["mac"] = json!("00:00:5e:00:53:d2"),
                "vlan excluded" => child["port_table"][1]["forward"] = json!("native"),
                // The controller marks the uplink down but the local port is up.
                "conflicting uplink state" => child["uplink"]["up"] = json!(false),
                "explicit port with conflicting uplink state" => {
                    child["uplink"]["up"] = json!(false);
                    child["uplink"]["port_idx"] = json!(5);
                }
                "confirmed down" => {
                    child["uplink"]["port_idx"] = json!(5);
                    child["uplink"]["up"] = json!(false);
                    child["port_table"][1]["up"] = json!(false);
                    let peer = data[0]["port_table"]
                        .as_array_mut()
                        .unwrap()
                        .last_mut()
                        .unwrap();
                    assert_eq!(peer["port_idx"], 19);
                    peer["up"] = json!(false);
                }
                "uncorroborated" => {
                    child["lldp_table"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("port_id");
                    data[0]["lldp_table"] = json!([]);
                    data[0]["downlink_table"] = json!([]);
                }
                "blocked" => child["port_table"][1]["stp_state"] = json!("blocking"),
                _ => unreachable!(),
            }
        })
        .builder
        .build()
        .unwrap();
        let a = run(&t, "192.0.2.50", "198.18.0.1", 53);
        assert_eq!(a.branch_count(), 1, "{case}");
        assert!(a.replies.is_empty(), "{case}");
        let b = a.branches().next().unwrap();
        assert_eq!(b.steps[0].function.as_str(), "access/host/port/3", "{case}");
        let end = b.steps.last().unwrap();
        let (gate, code, cause) = match case {
            "blocked" => (
                "access/port/5/stp-out",
                ReasonCode::Denied,
                "spanning tree blocks port port/5 in bridge domain site1/5/n-lan/LAN",
            ),
            "vlan excluded" => (
                "access/port/5/out",
                ReasonCode::Denied,
                "bridge domain site1/5/n-lan/LAN not on port port/5",
            ),
            "confirmed down" => (
                "access/flood",
                ReasonCode::Denied,
                "no other forwarding port, bridge domain site1/5/n-lan/LAN",
            ),
            _ => (
                "access/port/5/out",
                ReasonCode::NoLink,
                "no known host or link on port port/5",
            ),
        };
        assert_eq!(end.function.as_str(), gate, "{case}: {:?}", b.verdict);
        let reason = match (code, b.verdict) {
            (ReasonCode::Denied, Verdict::Drop(r)) | (ReasonCode::NoLink, Verdict::Unknown(r)) => r,
            _ => panic!("{case}: {:?}", b.verdict),
        };
        assert_eq!(reason.code, code, "{case}");
        assert_eq!(reason.detail, cause, "{case}");
        assert!(
            !b.steps
                .iter()
                .any(|s| s.function.as_str().starts_with("r1/"))
        );
        if case == "confirmed down" {
            // Neither port can accept an arriving frame on the confirmed link.
            for (device, port) in [("access", 5), ("sw1", 19)] {
                let id = FunctionId::new(format!("{device}/port/{port}/in"));
                let f = t.function(&id).unwrap();
                let input = Header::request(ip("192.0.2.50"), ip("198.18.0.1"), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(53)
                    .with_tcp_flags(2);
                let result = f.apply(
                    &rsim_core::PacketSet::single(&t.arena(None), &input),
                    &rsim_core::Context::default(),
                    &rsim_core::FlowState::new(),
                );
                assert_eq!(result.len(), 1);
                assert_eq!(result[0].outcome, rsim_core::Outcome::Drop);
                assert_eq!(result[0].reason.code, ReasonCode::Denied);
                assert_eq!(result[0].reason.detail, format!("port port/{port} is down"));
            }
        }
    }
    let fixed = access_switch(|_| {}).builder.build().unwrap();
    let recovered = run(&fixed, "192.0.2.50", "198.18.0.1", 53);
    translated_exit(&recovered);
    ordered_steps(
        &recovered,
        &[
            "access/port/3/in",
            "access/port/5/out",
            "sw1/port/19/in",
            "r1/in/eth0.10",
        ],
    );
}

#[test]
fn a_blocked_parent_port_stops_known_unicast_in_both_directions() {
    let t = access_switch(|section| {
        let ports = section["data"][0]["port_table"].as_array_mut().unwrap();
        ports.last_mut().unwrap()["stp_state"] = serde_json::json!("blocking");
    })
    .builder
    .build()
    .unwrap();
    for (src, dst, port, gate) in [
        ("192.0.2.50", "198.18.0.1", 53, "sw1/port/19/stp-in"),
        ("192.0.2.70", "192.0.2.50", 8123, "sw1/port/19/stp-out"),
    ] {
        let a = run(&t, src, dst, port);
        assert!(matches!(a.verdict(), Some(Verdict::Drop(_))));
        let b = a.branches().next().unwrap();
        assert_eq!(b.steps.last().unwrap().function.as_str(), gate);
    }
}

#[test]
fn a_down_router_port_stops_known_and_flooded_traffic_in_both_directions() {
    use serde_json::json;

    for (field, value) in [
        ("up", json!(false)),
        ("enable", json!(false)),
        ("forward", json!("disabled")),
        ("stp_state", json!("blocking")),
    ] {
        let t = access_switch(|s| s["data"][0]["port_table"][0][field] = value.clone())
            .builder
            .build()
            .unwrap();
        for (src, dst, port, first) in [
            ("192.0.2.50", "198.18.0.1", 53, "access/host/port/3"),
            ("192.0.2.70", "192.0.2.50", 8123, "ap1/host/wlan/guest"),
        ] {
            let a = run(&t, src, dst, port);
            let mut flooded = false;
            assert_eq!(a.branch_count(), 1, "{field} {src}");
            assert!(a.replies.is_empty());
            let branch = a.branches().next().unwrap();
            let copies = branch
                .steps
                .iter()
                .filter_map(|s| {
                    s.flood_copy
                        .as_ref()
                        .map(|c| (c.flood.as_str(), c.port.as_str(), c.count))
                })
                .collect::<Vec<_>>();
            let end = branch.steps.last().unwrap();
            let lan = src == "192.0.2.50";
            let domain = if lan {
                "site1/5/n-lan/LAN"
            } else {
                "site1/7/n-guest/GUEST"
            };
            if field == "stp_state" {
                assert!(copies.is_empty());
                assert_eq!(end.function.as_str(), "sw1/port/1/stp-out");
                assert!(
                    matches!(branch.verdict,Verdict::Drop(why) if why.code==ReasonCode::Denied && why.detail==format!("spanning tree blocks port port/1 in bridge domain {domain}"))
                );
            } else if lan {
                // The only remaining copy reaches an empty access port.
                assert_eq!(
                    copies,
                    [("access/flood", "port/5", 1), ("sw1/flood", "port/2", 1)]
                );
                assert_eq!(end.function.as_str(), "sw1/port/2/out");
                assert!(
                    matches!(branch.verdict,Verdict::Unknown(why) if why.code==ReasonCode::NoLink && why.detail=="no known host or link on port port/2")
                );
            } else {
                assert_eq!(
                    copies,
                    [("ap1/flood", "port/1", 1), ("sw1/flood", "port/19", 1)]
                );
                assert_eq!(end.function.as_str(), "access/flood");
                assert!(
                    matches!(branch.verdict,Verdict::Drop(why) if why.code==ReasonCode::Denied && why.detail==format!("no other forwarding port, bridge domain {domain}"))
                );
            }
            for b in a.branches() {
                assert_eq!(b.steps[0].function.as_str(), first);
                assert!(matches!(b.verdict, Verdict::Drop(_) | Verdict::Unknown(_)));
                for step in &b.steps {
                    let f = step.function.as_str();
                    flooded |= f == "sw1/flood";
                    assert_ne!(f, "sw1/port/1/out");
                    assert!(!f.starts_with("r1/"), "{field} {f}");
                }
            }
            if field == "stp_state" {
                assert!(matches!(a.verdict(), Some(Verdict::Drop(_))));
            } else {
                assert!(flooded, "{field} {src}");
            }
        }

        // A routed frame can reach the switch entry from the joined peer.
        let h = Header::request(ip("192.0.2.70"), ip("192.0.2.50"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(8123)
            .with_tcp_flags(0x02);
        let a = Executor::new(&t)
            .run(&Query::path(&t, &h).with_ingress("r1", "eth0.110"))
            .unwrap();
        assert!(matches!(a.verdict(), Some(Verdict::Drop(_))), "{field}");
        let gate = if field == "stp_state" {
            "sw1/port/1/stp-in"
        } else {
            "sw1/port/1/in"
        };
        let b = a.branches().next().unwrap();
        assert_eq!(b.steps.last().unwrap().function.as_str(), gate);
    }
}

#[test]
fn a_missing_or_malformed_port_state_leaves_the_router_link_unknown() {
    for missing in [true, false] {
        let t = access_switch(|s| {
            let port = &mut s["data"][0]["port_table"][0];
            if missing {
                port.as_object_mut().unwrap().remove("up");
            } else {
                port["up"] = serde_json::json!("invalid");
            }
        })
        .builder
        .build()
        .unwrap();
        let a = run(&t, "192.0.2.50", "198.18.0.1", 53);
        assert!(unknown_reason(&a).detail.contains("operational state"));
        let b = a.branches().next().unwrap();
        assert_eq!(
            b.steps.last().unwrap().function.as_str(),
            "sw1/port/1/unknown"
        );
    }
}

#[test]
fn local_wireless_traffic_survives_a_collected_or_imposed_router_link_failure() {
    let build = |imposed: bool, two_ssids: bool| {
        let inputs = inputs_from(
            VYOS,
            |n, b| {
                let b = if two_ssids { second_ssid(n, b) } else { b };
                if n != "devices" || imposed {
                    return b;
                }
                let mut s: serde_json::Value = serde_json::from_slice(&b).unwrap();
                s["data"][0]["port_table"][0]["up"] = serde_json::json!(false);
                serde_json::to_vec(&s).unwrap()
            },
            Vec::new(),
            Vec::new(),
        );
        let e = if imposed {
            let layers = [Layer::parse("link-down sw1:port/1").unwrap()];
            assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &layers).unwrap()
        } else {
            assemble(inputs)
        };
        e.builder.build().unwrap()
    };
    for imposed in [false, true] {
        let single = build(imposed, false);
        let routed = run(&single, "192.0.2.70", "192.0.2.50", 8123);
        assert!(
            matches!(routed.verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::Denied),
            "imposed={imposed}, single SSID: {:?}",
            routed.verdict()
        );

        let t = build(imposed, true);
        let a = run(&t, "192.0.2.70", "192.0.2.71", 443);
        assert_eq!(
            a.verdict(),
            Some(&Verdict::Deliver(Destination::Endpoint(EndpointId::new(
                "g2-005354"
            ))))
        );
        let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
        // The gateway MAC has no learned port. The AP floods to its
        // uplink and the second SSID, where no host has that MAC.
        let mut ends = Vec::new();
        for b in a.branches() {
            let path: Vec<_> = b.steps.into_iter().map(|s| s.function.as_str()).collect();
            assert_eq!(path[0], "ap1/host/wlan/guest");
            assert!(path.contains(&"ap1/flood"), "imposed={imposed} {path:?}");
            assert!(
                !path
                    .iter()
                    .any(|f| f.starts_with("r1/") || *f == "sw1/port/1/out"),
                "imposed={imposed} {path:?}"
            );
            let last = *path.last().unwrap();
            match (last, b.verdict) {
                ("sw1/flood", Verdict::Drop(r)) => assert_eq!(r.code, ReasonCode::Denied),
                ("ap1/wlan/guest-b/out", Verdict::Unknown(r)) => {
                    assert_eq!(r.code, ReasonCode::NoLink);
                    assert_eq!(a.verdict(), Some(b.verdict), "imposed={imposed}");
                }
                (_, v) => panic!("imposed={imposed} {path:?} {v:?}"),
            }
            ends.push(last);
        }
        ends.sort_unstable();
        assert_eq!(
            ends,
            ["ap1/wlan/guest-b/out", "sw1/flood"],
            "imposed={imposed}"
        );
    }
}

#[test]
fn a_disabled_access_port_keeps_the_host_ahead_of_the_connected_network() {
    use rsim_core::PacketSet;

    let t = access_switch(|s| {
        let child = s["data"].as_array_mut().unwrap().last_mut().unwrap();
        child["port_table"][0]["forward"] = serde_json::json!("disabled");
    })
    .builder
    .build()
    .unwrap();
    let dst = "198.18.0.1";
    let a = run(&t, "192.0.2.50", dst, 53);
    assert!(matches!(a.verdict(), Some(Verdict::Drop(_))));
    let b = a.branches().next().unwrap();
    assert_eq!(b.steps[0].function.as_str(), "access/host/port/3");
    assert_eq!(
        b.steps.last().unwrap().function.as_str(),
        "access/port/3/down"
    );
    let reverse = run(&t, "192.0.2.70", "192.0.2.50", 8123);
    assert!(
        reverse
            .branches()
            .all(|b| !matches!(b.verdict, Verdict::Deliver(_)))
    );

    let header = |i| {
        Header::request(ip(&format!("192.0.2.{i}")), ip(dst), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(53)
            .with_tcp_flags(0x02)
    };
    let explicit = Executor::new(&t)
        .run(&Query::path(&t, &header(50)).with_ingress("r1", "eth0.10"))
        .unwrap();
    assert!(matches!(explicit.verdict(), Some(Verdict::Exit(_))));
    let other = run(&t, "192.0.2.51", dst, 53);
    assert_eq!(other.verdict(), explicit.verdict());

    let arena = t.arena(None);
    let host = PacketSet::single(&arena, &header(50));
    let subnet = (0..64).fold(host.empty(), |set, i| {
        set.union(&PacketSet::single(&arena, &header(i)))
    });
    let answer = Executor::new(&t).run(&Query::set(subnet.clone())).unwrap();
    let mut seen = subnet.empty();
    for (i, part) in answer.runs.iter().enumerate() {
        let input = part.input.copy_to(&arena);
        assert!(input.intersect(&seen).is_empty());
        seen = seen.union(&input);
        if !input.intersect(&host).is_empty() {
            assert_eq!(input, host);
            for b in part.branches(i) {
                assert_eq!(b.steps[0].function.as_str(), "access/host/port/3");
                assert!(matches!(b.verdict, Verdict::Drop(_)));
            }
        }
    }
    assert_eq!(seen, subnet);
}

#[test]
fn a_missing_vap_leaves_only_its_clients_unplaced() {
    for state in ["missing", "down", "up"] {
        let t = access_switch(|s| {
            let vaps = s["data"][1]["vap_table"].as_array_mut().unwrap();
            match state {
                "missing" => vaps.clear(),
                "down" => {
                    for vap in vaps {
                        vap["up"] = serde_json::json!(false);
                    }
                }
                _ => {}
            }
        })
        .builder
        .build()
        .unwrap();
        let wired = run(&t, "192.0.2.50", "198.18.0.1", 53);
        assert!(matches!(wired.verdict(), Some(Verdict::Exit(_))));
        let guest = run(&t, "192.0.2.70", "192.0.2.50", 8123);
        let b = guest.branches().next().unwrap();
        if state == "up" {
            assert!(matches!(guest.verdict(), Some(Verdict::Deliver(_))));
            assert_eq!(b.steps[0].function.as_str(), "ap1/host/wlan/guest");
            assert_eq!(b.steps[1].function.as_str(), "ap1/wlan/guest/in");
        } else {
            let r = unknown_reason(&guest);
            assert_eq!(r.code, ReasonCode::UnknownAttribute);
            assert!(r.detail.contains("SSID guest: no active port"));
            assert_eq!(b.steps[0].function.as_str(), "ap1/unplaced/g1-005352");
            for row in [
                rsim_core::SourceSpan::row("site1/clients", 2),
                rsim_core::SourceSpan::row("site1/devices", 2),
            ] {
                let spans = &b.steps[0].provenance;
                assert!(
                    spans.contains(&row),
                    "{state}: missing {row:?} in {spans:?}"
                );
            }
        }
    }
}

#[test]
fn a_switch_builds_only_the_mac_lookups_that_its_ingress_ports_use() {
    use serde_json::json;

    for live in [None, Some(1), Some(2)] {
        let t = estate_with(
            |name, bytes| {
                if name != "devices" {
                    return bytes;
                }
                let mut s: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                for port in s["data"][0]["port_table"].as_array_mut().unwrap() {
                    let idx = port["port_idx"].as_u64().unwrap();
                    port["up"] = json!(Some(idx) == live);
                    port["isolation"] = json!(idx == 2);
                }
                serde_json::to_vec(&s).unwrap()
            },
            Vec::new(),
        )
        .builder
        .build()
        .unwrap();
        for name in ["mac", "flood"] {
            for (suffix, provider) in [("", 1), ("/isolated", 2)] {
                let id = FunctionId::new(format!("sw1/{name}{suffix}"));
                assert_eq!(
                    t.function(&id).is_some(),
                    live == Some(provider),
                    "{live:?} {id}"
                );
            }
        }
        let a = run(&t, "192.0.2.50", "198.18.0.1", 53);
        assert!(
            matches!(a.verdict(), Some(Verdict::Drop(_))),
            "{live:?} {:?}",
            a.verdict()
        );
        let b = a.branches().next().unwrap();
        let last = if live == Some(2) {
            "sw1/flood/isolated"
        } else {
            "sw1/port/2/down"
        };
        assert_eq!(b.steps.last().unwrap().function.as_str(), last, "{live:?}");
    }
}

const GUEST_UUID: &str = "01234567-89ab-4cde-8123-456789abcdef";

fn guest_identity(
    change: impl Fn(&str, &mut serde_json::Value),
    observe: impl FnOnce(&mut Collected),
) -> Twin {
    let mut inputs = inputs_from(
        VYOS,
        |name, bytes| {
            let mut section: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let rows = &mut section["data"];
            if name == "clients" {
                rows[1]["network_id"] = serde_json::json!(GUEST_UUID);
            }
            change(name, rows);
            serde_json::to_vec(&section).unwrap()
        },
        Vec::new(),
        Vec::new(),
    );
    let Input::Vyos { collected, .. } = &mut inputs[0] else {
        unreachable!()
    };
    observe(collected);
    assemble(inputs).builder.build().unwrap()
}

fn guest_neighbour() -> NeighbourRow {
    NeighbourRow {
        interface: "eth0.110".into(),
        ip: "192.0.2.70".into(),
        mac: Some("00:00:5e:00:53:52".into()),
        state: Some("REACHABLE".into()),
        span: row_span("r1", "neighbours", "b3", 0),
    }
}

fn guest_exit(t: &Twin) {
    use rsim_core::PacketSet;

    let expected = Verdict::Exit(ExitPoint {
        device: "r1".into(),
        interface: "pppoe0".into(),
    });
    let single = run(t, "192.0.2.70", "198.18.0.1", 443);
    assert_eq!(single.verdict(), Some(&expected));
    let arena = t.arena(None);
    let request = |src| {
        let header = Header::request(ip(src), ip("198.18.0.1"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(0x02);
        PacketSet::single(&arena, &header)
    };
    let pair = request("192.0.2.70").union(&request("192.0.2.71"));
    let set = Executor::new(t).run(&Query::set(pair.clone())).unwrap();
    assert_eq!(set.verdict(), Some(&expected));
    assert_eq!(set.runs.len(), 1);
    assert_eq!(set.runs[0].input.copy_to(&arena), pair);
    for answer in [&single, &set] {
        for branch in answer.branches() {
            let path: Vec<_> = branch.steps.iter().map(|s| s.function.as_str()).collect();
            assert_eq!(path[0], "ap1/host/wlan/guest");
            assert!(path.contains(&"r1/in/eth0.110"), "{path:?}");
            assert!(path.contains(&"sw1/port/1/out"), "{path:?}");
            assert!(!path.contains(&"ap1/flood") && !path.contains(&"sw1/flood"));
            let trunk = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "ap1/port/1/out")
                .unwrap();
            assert_eq!(
                trunk.output.witness().unwrap().current.vlan,
                FieldValue::Known(110)
            );
        }
    }
    let reverse = run(t, "192.0.2.50", "192.0.2.70", 443);
    assert_eq!(
        reverse.verdict(),
        Some(&Verdict::Deliver(Destination::Endpoint(EndpointId::new(
            "g1-005352"
        ))))
    );
}

#[test]
fn site_network_aliases_preserve_wireless_ingress_and_router_neighbours() {
    use serde_json::json;
    for label in ["GUEST", "", "old label"] {
        let t = guest_identity(
            |name, rows| match name {
                "networks" => {
                    rows[2]["external_id"] = json!(GUEST_UUID);
                    rows[2]["legacy_id"] = json!("legacy-guest");
                }
                "wlans" => rows[0]["networkconf_id"] = json!("legacy-guest"),
                "clients" => rows[1]["network"] = json!(label),
                _ => {}
            },
            |_| {},
        );
        guest_exit(&t);
    }
}

#[test]
fn an_unlisted_wireless_uuid_needs_independent_evidence() {
    use serde_json::json;
    for vlan in [json!(110), json!("110")] {
        let t = guest_identity(
            |name, rows| {
                if name == "clients" {
                    rows[1]["network"] = json!("GUEST");
                    rows[1]["vlan"] = vlan.clone();
                }
            },
            |_| {},
        );
        guest_exit(&t);
    }
    let t = guest_identity(|_, _| {}, |col| col.neighbours.push(guest_neighbour()));
    guest_exit(&t);
    let host = t
        .attachments()
        .iter()
        .find(|a| a.address == ip("192.0.2.70"))
        .unwrap();
    assert!(host.provenance.contains(&guest_neighbour().span));
}

#[test]
fn ambiguous_or_conflicting_wireless_identity_stays_local_to_the_client() {
    use serde_json::json;
    for case in [
        "missing",
        "name only",
        "ambiguous",
        "conflict",
        "wrong VLAN",
        "wrong MAC",
        "wrong interface",
        "failed",
        "incomplete",
        "unread",
        "multiple",
        "no VAP",
    ] {
        let t = guest_identity(
            |name, rows| match (name, case) {
                ("networks", "ambiguous") => {
                    rows[2]["external_id"] = json!(GUEST_UUID);
                    rows[1]["legacy_id"] = json!(GUEST_UUID);
                }
                ("networks", "conflict") => rows[1]["external_id"] = json!(GUEST_UUID),
                ("clients", "name only") => rows[1]["network"] = json!("GUEST"),
                ("clients", "wrong VLAN") => {
                    rows[1]["network"] = json!("GUEST");
                    rows[1]["vlan"] = json!(10);
                }
                ("devices", "no VAP") => rows[1]["vap_table"] = json!([]),
                _ => {}
            },
            |col| {
                let mut row = guest_neighbour();
                match case {
                    "missing" | "name only" | "ambiguous" | "conflict" | "wrong VLAN" => return,
                    "wrong MAC" => row.mac = Some("00:00:5e:00:53:99".into()),
                    "wrong interface" => row.interface = "eth0.10".into(),
                    "failed" => row.state = Some("FAILED".into()),
                    "incomplete" => row.state = Some("INCOMPLETE".into()),
                    "unread" => col.unread_rows.push(UnreadRow {
                        table: "neighbours",
                        interface: Some("eth0.110".into()),
                        span: row_span("r1", "neighbours", "b3", 1),
                    }),
                    "multiple" => {
                        col.neighbours.push(row.clone());
                        row.interface = "eth0.10".into();
                    }
                    _ => {}
                }
                col.neighbours.push(row);
            },
        );
        let a = run(&t, "192.0.2.70", "198.18.0.1", 443);
        let reason = unknown_reason(&a);
        assert_eq!(reason.code, ReasonCode::UnknownAttribute, "{case}");
        assert_eq!(
            a.branches().next().unwrap().steps[0].function.as_str(),
            "ap1/unplaced/g1-005352",
            "{case}"
        );
        if case == "conflict" {
            assert!(
                reason.detail.contains("n-lan") && reason.detail.contains("n-guest (GUEST)"),
                "{reason:?}"
            );
        }
        let wired = run(&t, "192.0.2.50", "198.18.0.1", 443);
        assert!(matches!(wired.verdict(), Some(Verdict::Exit(_))), "{case}");
        if case != "no VAP" {
            let other = run(&t, "192.0.2.71", "198.18.0.1", 443);
            assert!(matches!(other.verdict(), Some(Verdict::Exit(_))), "{case}");
        }
    }
}

#[test]
fn the_joined_router_confirms_a_tagged_wlan_despite_a_conflicting_client_report() {
    use serde_json::json;
    for case in [
        "confirmed",
        "opaque",
        "missing",
        "other port",
        "different MAC",
        "tagged conflict",
        "tagged without ARP",
        "missing VAP",
        "unknown WLAN",
    ] {
        let t = guest_identity(
            |name, rows| match name {
                "networks" => {
                    rows[0]["name"] = json!("Office native");
                    if matches!(case, "tagged conflict" | "tagged without ARP") {
                        rows[1]["external_id"] = json!(GUEST_UUID);
                    } else if case != "opaque" {
                        rows[0]["external_id"] = json!(GUEST_UUID);
                    }
                }
                "clients" => {
                    if matches!(case, "tagged conflict" | "tagged without ARP") {
                        rows[1]["network"] = json!("LAN");
                        rows[1]["vlan"] = json!(10);
                    } else {
                        rows[1]["network"] = json!("Office native");
                    }
                }
                "wlans" if case == "unknown WLAN" => rows[0]["networkconf_id"] = json!("missing"),
                "devices" if case == "missing VAP" => rows[1]["vap_table"] = json!([]),
                _ => {}
            },
            |col| {
                let mut row = guest_neighbour();
                match case {
                    "missing" | "tagged without ARP" => return,
                    "other port" => row.interface = "eth1.110".into(),
                    "different MAC" => row.mac = Some("00:00:5e:00:53:55".into()),
                    _ => {}
                }
                col.neighbours.push(row);
            },
        );
        if matches!(case, "confirmed" | "opaque" | "tagged conflict") {
            guest_exit(&t);
            let host = t
                .attachments()
                .iter()
                .find(|a| a.address == ip("192.0.2.70"))
                .unwrap();
            for span in [
                rsim_core::SourceSpan::row("site1/clients", 2),
                rsim_core::SourceSpan::row("site1/devices", 2),
                rsim_core::SourceSpan::row("site1/wlans", 1),
                rsim_core::SourceSpan::row("site1/networks", 3),
                guest_neighbour().span,
            ] {
                assert!(host.provenance.contains(&span), "{case} {span:?} {host:?}");
            }
        } else {
            let a = run(&t, "192.0.2.70", "198.18.0.1", 443);
            assert_eq!(
                unknown_reason(&a).code,
                ReasonCode::UnknownAttribute,
                "{case}"
            );
            assert_eq!(
                a.branches().next().unwrap().steps[0].function.as_str(),
                "ap1/unplaced/g1-005352",
                "{case}"
            );
        }
        let wired = run(&t, "192.0.2.50", "198.18.0.1", 443);
        assert!(matches!(wired.verdict(), Some(Verdict::Exit(_))), "{case}");
    }
}

#[test]
fn a_usable_router_neighbour_confirms_the_wlan_while_reachability_changes() {
    let build = |state: Option<&str>| {
        guest_identity(
            |name, rows| {
                if name == "clients" {
                    rows[1]["network_id"] = serde_json::json!("n-default");
                }
            },
            |col| {
                let mut row = guest_neighbour();
                row.state = state.map(Into::into);
                col.neighbours.push(row);
            },
        )
    };
    for state in ["REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"] {
        let t = build(Some(state));
        guest_exit(&t);
        let host = t
            .attachments()
            .iter()
            .find(|a| a.address == ip("192.0.2.70"))
            .unwrap();
        assert!(host.provenance.contains(&guest_neighbour().span), "{state}");
    }
    for state in [
        None,
        Some(""),
        Some("FAILED"),
        Some("INCOMPLETE"),
        Some("NOARP"),
        Some("PROXY"),
        Some("CLIENT"),
        Some("STALE,FAILED"),
        Some("REACHABLE,PROBE"),
        Some("invalid"),
    ] {
        let t = build(state);
        let a = run(&t, "192.0.2.70", "198.18.0.1", 443);
        assert_eq!(
            unknown_reason(&a).code,
            ReasonCode::UnknownAttribute,
            "{state:?}"
        );
        assert_eq!(
            a.branches().next().unwrap().steps[0].function.as_str(),
            "ap1/unplaced/g1-005352",
            "{state:?}"
        );
        let wired = run(&t, "192.0.2.50", "198.18.0.1", 443);
        assert!(
            matches!(wired.verdict(), Some(Verdict::Exit(_))),
            "{state:?}"
        );
    }
}

#[test]
fn disabled_ap_stp_forwards_the_observed_wlan_through_the_switch() {
    use serde_json::json;

    let t = guest_identity(
        |name, rows| match name {
            "clients" => {
                rows[1]["network_id"] = json!("n-default");
                rows[1]["network"] = json!("Default");
            }
            "devices" => rows[1]["port_table"][0]["stp_state"] = json!("disabled"),
            _ => {}
        },
        |col| col.neighbours.push(guest_neighbour()),
    );
    guest_exit(&t);
    let station = t
        .attachments()
        .iter()
        .find(|a| a.address == ip("192.0.2.70"))
        .unwrap();
    for span in [
        rsim_core::SourceSpan::row("site1/clients", 2),
        rsim_core::SourceSpan::row("site1/wlans", 1),
        rsim_core::SourceSpan::row("site1/networks", 3),
        guest_neighbour().span,
    ] {
        assert!(station.provenance.contains(&span), "{span:?}");
    }
    for (src, dst, gate, peer) in [
        (
            "192.0.2.70",
            "198.18.0.1",
            "ap1/port/1/stp-out",
            "sw1/port/3/in",
        ),
        (
            "192.0.2.50",
            "192.0.2.70",
            "ap1/port/1/stp-in",
            "sw1/port/3/out",
        ),
    ] {
        let answer = run(&t, src, dst, 443);
        for b in answer.branches() {
            assert!(b.steps.iter().any(|s| s.function.as_str() == peer));
            let step = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == gate)
                .unwrap();
            assert_eq!(step.reason.code, ReasonCode::Passed);
            assert!(!step.provenance.contains(&guest_neighbour().span));
            for span in [
                rsim_core::SourceSpan::row("site1/devices", 1),
                rsim_core::SourceSpan::row("site1/devices", 2),
            ] {
                assert!(step.provenance.contains(&span), "{gate} {span:?} {step:?}");
            }
        }
    }
}

#[test]
fn disabled_ap_stp_requires_a_live_leaf_and_independent_vlan_evidence() {
    use serde_json::json;

    for case in [
        "blocking",
        "discarding",
        "learning",
        "missing",
        "admin down",
        "no neighbour",
        "failed neighbour",
        "wireless",
        "another port",
        "parent blocked",
        "parent disabled",
        "parent missing",
        "parent unknown",
        "parent excludes VLAN",
        "AP excludes VLAN",
    ] {
        let t = guest_identity(
            |name, rows| match name {
                "clients" => rows[1]["network_id"] = json!("n-guest"),
                "devices" => {
                    rows[1]["port_table"][0]["stp_state"] = json!("disabled");
                    match case {
                        "blocking" | "discarding" | "learning" => {
                            rows[1]["port_table"][0]["stp_state"] = json!(case);
                        }
                        "missing" => rows[1]["port_table"][0]["stp_state"] = json!(null),
                        "admin down" => rows[1]["port_table"][0]["enable"] = json!(false),
                        "wireless" => rows[1]["uplink"]["type"] = json!("wireless"),
                        "another port" => {
                            let extra = rows[0]["port_table"][3].clone();
                            rows[1]["port_table"].as_array_mut().unwrap().push(extra);
                        }
                        "parent blocked" => {
                            rows[0]["port_table"][2]["stp_state"] = json!("blocking");
                        }
                        "parent disabled" => {
                            rows[0]["port_table"][2]["stp_state"] = json!("disabled");
                        }
                        "parent unknown" => {
                            rows[0]["port_table"][2]["stp_state"] = json!("unknown")
                        }
                        "parent missing" => rows[0]["port_table"][2]["stp_state"] = json!(null),
                        "parent excludes VLAN" => {
                            rows[0]["port_table"][2]["forward"] = json!("native");
                        }
                        "AP excludes VLAN" => rows[1]["port_table"][0]["forward"] = json!("native"),
                        _ => {}
                    }
                }
                _ => {}
            },
            |col| {
                let mut row = guest_neighbour();
                match case {
                    "no neighbour" => return,
                    "failed neighbour" => row.state = Some("FAILED".into()),
                    _ => {}
                }
                col.neighbours.push(row);
            },
        );
        let answer = run(&t, "192.0.2.70", "198.18.0.1", 443);
        let b = answer.branches().next().unwrap();
        let last = b.steps.last().unwrap();
        match case {
            "missing" | "parent missing" | "parent unknown" => {
                assert!(
                    matches!(answer.verdict(), Some(Verdict::Unknown(_))),
                    "{case}"
                );
            }
            "no neighbour" | "failed neighbour" => {
                assert!(matches!(answer.verdict(), Some(Verdict::Exit(_))), "{case}");
                assert!(
                    b.steps
                        .iter()
                        .any(|s| s.function.as_str() == "sw1/port/3/in")
                );
            }
            "admin down" | "AP excludes VLAN" => {
                assert!(matches!(answer.verdict(), Some(Verdict::Drop(_))), "{case}");
            }
            _ => {
                assert!(matches!(answer.verdict(), Some(Verdict::Drop(_))), "{case}");
                assert_eq!(last.function.as_str(), "ap1/port/1/stp-out", "{case}");
                assert_eq!(last.reason.code, ReasonCode::Denied);
            }
        }
        let wired = run(&t, "192.0.2.50", "198.18.0.1", 443);
        assert!(matches!(wired.verdict(), Some(Verdict::Exit(_))), "{case}");
    }
}

#[test]
fn disabled_ap_stp_forwards_an_unobserved_second_wlan() {
    use serde_json::json;

    let t = guest_identity(
        |name, rows| match name {
            "clients" => {
                rows[1]["network_id"] = json!("n-default");
                rows[2]["network_id"] = json!("n-lan");
                rows[2]["essid"] = json!("office");
                rows[2]["ip"] = json!("192.0.2.51");
            }
            "devices" => {
                rows[0]["port_table"][2]["excluded_networkconf_ids"] = json!([]);
                rows[1]["port_table"][0]["stp_state"] = json!("disabled");
                rows[1]["vap_table"].as_array_mut().unwrap().push(json!({
                    "essid": "office", "wlanconf_id": "w-office", "radio": "ng", "up": true
                }));
            }
            "wlans" => rows.as_array_mut().unwrap().push(json!({
                "_id": "w-office", "name": "office", "networkconf_id": "n-lan",
                "enabled": true, "wpa_mode": "wpa2", "l2_isolation": false
            })),
            _ => {}
        },
        |col| col.neighbours.push(guest_neighbour()),
    );
    let guest = run(&t, "192.0.2.70", "198.18.0.1", 443);
    assert!(matches!(guest.verdict(), Some(Verdict::Exit(_))));
    for (src, dst, gate, endpoint) in [
        (
            "192.0.2.51",
            "192.0.2.50",
            "ap1/port/1/stp-out",
            "h1-005351",
        ),
        ("192.0.2.50", "192.0.2.51", "ap1/port/1/stp-in", "g2-005354"),
    ] {
        let a = run(&t, src, dst, 443);
        assert_eq!(
            a.verdict(),
            Some(&Verdict::Deliver(Destination::Endpoint(EndpointId::new(
                endpoint
            ))))
        );
        let b = a.branches().next().unwrap();
        assert!(b.steps.iter().any(|s| s.function.as_str() == gate));
        assert!(
            b.steps
                .iter()
                .all(|s| !s.function.as_str().starts_with("r1/"))
        );
    }
}

#[test]
fn disabled_ap_stp_uses_operational_edge_status_and_preserves_local_traffic() {
    use serde_json::json;

    for case in [
        "edge",
        "auto",
        "participant",
        "blocked",
        "isolated",
        "down",
        "native",
    ] {
        let inputs = inputs_from(
            VYOS,
            |name, bytes| {
                let mut section: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let rows = &mut section["data"];
                match name {
                    "devices" => {
                        let port = &mut rows[0]["port_table"][2];
                        port["forward"] = json!("all");
                        port["tagged_vlan_mgmt"] = json!("auto");
                        port["stp_bpdu_guard_enabled"] = json!(true);
                        port["stp_edge_state"] = json!("enabled");
                        port["stp_edge_port"] = json!(true);
                        port["stp_role"] = json!("designated");
                        port["is_uplink"] = json!(false);
                        port["stp_uplink"] = json!(false);
                        match case {
                            "auto" => {
                                port["stp_edge_state"] = json!("auto");
                                port.as_object_mut().unwrap().remove("stp_edge_port");
                            }
                            "participant" => port["stp_edge_port"] = json!(false),
                            "blocked" => port["stp_state"] = json!("blocking"),
                            "isolated" => {
                                port["isolation"] = json!(true);
                                rows[0]["port_table"][1]["isolation"] = json!(true);
                            }
                            "native" => {
                                port["native_networkconf_id"] = json!("n-lan");
                                rows[1]["port_table"][0]["native_networkconf_id"] = json!("n-lan");
                            }
                            _ => {}
                        }
                        rows[1]["port_table"][0]["is_uplink"] = json!(true);
                        rows[1]["port_table"][0]["stp_state"] = json!("disabled");
                        rows[1]["uplink"]["up"] = json!(true);
                    }
                    "clients" => {
                        rows.as_array_mut().unwrap().truncate(2);
                        rows[1]["network_id"] = json!("n-lan");
                        rows[1]["ip"] = json!("192.0.2.51");
                    }
                    "wlans" => rows[0]["networkconf_id"] = json!("n-lan"),
                    _ => {}
                }
                serde_json::to_vec(&section).unwrap()
            },
            Vec::new(),
            Vec::new(),
        );
        let estate = if matches!(case, "edge" | "down") {
            let layer = if case == "edge" {
                "link-down sw1:port/1"
            } else {
                "link-down sw1:port/3"
            };
            let layers = [Layer::parse(layer).unwrap()];
            assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &layers).unwrap()
        } else {
            assemble(inputs)
        };
        if case != "down" {
            for (device, port) in [("sw1", "port/3"), ("ap1", "port/1")] {
                assert_eq!(
                    estate
                        .bridge_ports
                        .contains_key(&(device.into(), port.into())),
                    matches!(case, "auto" | "participant" | "blocked"),
                    "{case} {device}"
                );
            }
        }
        let t = estate.builder.build().unwrap();
        for (src, dst) in [("192.0.2.51", "192.0.2.50"), ("192.0.2.50", "192.0.2.51")] {
            let a = run(&t, src, dst, 443);
            match case {
                "blocked" => assert!(
                    matches!(a.verdict(), Some(Verdict::Drop(_))),
                    "{case} {src} {:?}",
                    a.verdict()
                ),
                "down" => {
                    assert!(a.branches().count() > 0);
                    for branch in a.branches() {
                        let terminal = branch.steps.last().unwrap();
                        assert!(
                            matches!(branch.verdict,Verdict::Drop(r) if r.code==ReasonCode::Denied),
                            "{src}: {} {:?}",
                            terminal.function,
                            branch.verdict
                        );
                        assert!(matches!(
                            branch.verdict,
                            Verdict::Drop(_) | Verdict::Unknown(_)
                        ));
                        assert!(branch.steps.iter().all(|s| !matches!(
                            s.function.as_str(),
                            "sw1/port/3/out" | "ap1/port/1/out"
                        )));
                    }
                }
                "isolated" => assert_eq!(unknown_reason(&a).code, ReasonCode::UnhandledStanza),
                _ => assert!(
                    matches!(a.verdict(), Some(Verdict::Deliver(_))),
                    "{case} {src} {:?}",
                    a.verdict()
                ),
            }
        }
        if case == "edge" {
            let a = run(&t, "192.0.2.51", "198.18.0.1", 443);
            assert!(a.branches().any(|b| {
                let path: Vec<_> = b.steps.iter().map(|s| s.function.as_str()).collect();
                path.contains(&"ap1/flood") && path.contains(&"sw1/port/3/in")
            }));
        }
    }
}

fn wired_site(clients: &[(&str, &str, &str, u32, &str)], isolated: bool) -> Twin {
    use serde_json::json;
    let switch = "00:00:5e:00:53:a1";
    let mut networks = vec![
        json!({"_id":"n","name":"LAN","purpose":"corporate","vlan_enabled":false,"ip_subnet":"192.0.2.1/24"}),
    ];
    if isolated {
        networks.push(json!({"_id":"b","name":"isolated","purpose":"vlan-only","vlan_enabled":true,"vlan":20}));
    }
    let count = clients.iter().map(|c| c.3).max().unwrap().max(2);
    let ports: Vec<_> = (1..=count)
        .map(|p| {
            json!({"port_idx":p,"enable":true,"up":true,"forward":"native",
        "native_networkconf_id":if p==3 && isolated {"b"} else {"n"}, "stp_state":"forwarding"})
        })
        .collect();
    let rows: Vec<_>=clients.iter().map(|(name,ip,mac,port,network)|json!({
        "name":name,"ip":ip,"mac":mac,"sw_port":port,"network_id":network,"sw_mac":switch,"is_wired":true
    })).collect();
    let sections = [
        ("networks", json!(networks)),
        ("wlans", json!([])),
        ("port_profiles", json!([])),
        (
            "devices",
            json!([{"name":"sw","mac":switch,"type":"usw","port_table":ports}]),
        ),
        ("clients", json!(rows)),
    ]
    .into_iter()
    .map(|(name, data)| {
        (
            name.to_string(),
            (
                serde_json::to_vec_pretty(&json!({"data":data})).unwrap(),
                format!("site/{name}"),
            ),
        )
    })
    .collect();
    assemble(vec![Input::Unifi {
        name: "site".into(),
        sections,
    }])
    .builder
    .build()
    .unwrap()
}

fn wired_request(t: &Twin, dst: &str) -> Answer {
    let h = Header::request(ip("192.0.2.10"), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
    Executor::new(t)
        .run(&Query::path(t, &h).without_reply())
        .unwrap()
}

#[test]
fn a_disputed_wired_location_retains_both_client_rows() {
    let src = ("s", "192.0.2.10", "00:00:5e:00:53:10", 1, "n");
    let left = ("d1", "192.0.2.20", "00:00:5e:00:53:20", 1, "n");
    let right = ("d2", "192.0.2.20", "00:00:5e:00:53:20", 2, "n");
    let other = ("c", "192.0.2.30", "00:00:5e:00:53:30", 2, "n");
    let check = |rows: &[_]| wired_request(&wired_site(rows, false), "192.0.2.20");
    assert!(matches!(
        check(&[src, left]).verdict(),
        Some(Verdict::Drop(_))
    ));
    for rows in [vec![src, right], vec![src, right, right]] {
        assert!(matches!(check(&rows).verdict(), Some(Verdict::Deliver(_))));
    }
    for (a, b) in [(left, right), (right, left)] {
        let answer = check(&[src, a, b]);
        assert!(
            matches!(answer.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::AmbiguousOwner),
            "{:?}",
            answer.verdict()
        );
        let branch = answer.branches().next().unwrap();
        for row in [2, 3] {
            assert!(
                branch
                    .steps
                    .last()
                    .unwrap()
                    .provenance
                    .contains(&rsim_core::SourceSpan::row("site/clients", row))
            );
        }
        let control = wired_site(&[src, a, b, other], false);
        assert!(matches!(
            wired_request(&control, other.1).verdict(),
            Some(Verdict::Deliver(_))
        ));
    }
}

fn trunk_profiles(modes: &[&str]) -> Twin {
    use serde_json::json;
    estate_with(
        |name, bytes| {
            let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            match name {
                "devices" => v["data"][0]["port_table"][2]["portconf_id"] = json!("pp-trunk"),
                "port_profiles" => {
                    v["data"] = modes
                        .iter()
                        .map(|mode| {
                            json!({
                                "_id":"pp-trunk","name":"trunk","forward":"all",
                                "native_networkconf_id":"n-default","tagged_vlan_mgmt":mode
                            })
                        })
                        .collect();
                }
                _ => return bytes,
            }
            serde_json::to_vec_pretty(&v).unwrap()
        },
        vec![],
    )
    .builder
    .build()
    .unwrap()
}

#[test]
fn a_disputed_trunk_profile_stops_only_disputed_tags() {
    for modes in [
        &["auto", "auto"],
        &["block_all", "block_all"],
        &["auto", "block_all"],
        &["block_all", "auto"],
    ] {
        let t = trunk_profiles(modes);
        let port = t.function(&FunctionId::new("sw1/port/3/in")).unwrap();
        let h = Header::request(ip("192.0.2.70"), ip("192.0.2.50"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(8123)
            .with_tcp_flags(2)
            .untagged();
        let native = port.apply(
            &rsim_core::PacketSet::single(&t.arena(None), &h),
            &rsim_core::Context::default(),
            &rsim_core::FlowState::new(),
        );
        assert_eq!(native.len(), 1);
        assert!(
            matches!(native[0].outcome, rsim_core::Outcome::Forward(_)),
            "{modes:?} {:?}",
            native[0].reason
        );
        // The guard for a disputed tag precedes native VLAN assignment.
        let admitted = match &native[0].outcome {
            rsim_core::Outcome::Forward(next) if next.as_str() == "sw1/port/3/ingress" => {
                let b = &native[0];
                t.function(next)
                    .unwrap()
                    .apply(&b.packets, &b.ctx, &b.state)
            }
            _ => native,
        };
        assert_eq!(admitted.len(), 1);
        assert!(matches!(
            admitted[0].outcome,
            rsim_core::Outcome::Forward(_)
        ));
        let domain = admitted[0].ctx.bridge_domain.known().unwrap();
        assert!(domain.as_str().ends_with("/Default"), "{modes:?} {domain}");
        let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
        let wired = run(&t, "192.0.2.50", "198.18.0.1", 443);
        assert!(matches!(wired.verdict(),Some(Verdict::Exit(e)) if e.interface.as_str()=="pppoe0"));
        if modes[0] == modes[1] {
            assert_eq!(
                matches!(a.verdict(), Some(Verdict::Deliver(_))),
                modes[0] == "auto"
            );
            assert_eq!(
                matches!(a.verdict(), Some(Verdict::Drop(_))),
                modes[0] == "block_all"
            );
        } else {
            assert!(
                matches!(a.verdict(), Some(Verdict::Unknown(_))),
                "{modes:?} {:?}",
                a.verdict()
            );
            assert!(a.replies.is_empty());
            let branch = a.branches().next().unwrap();
            let step = branch.steps.last().unwrap();
            assert!(step.function.as_str().ends_with("sw1/port/3/in"));
            for row in [1, 2] {
                assert!(
                    step.provenance
                        .contains(&rsim_core::SourceSpan::row("site1/port_profiles", row))
                );
            }
        }
    }
}

#[test]
fn a_trunk_decision_cites_the_port_and_its_profile() {
    for mode in ["auto", "block_all"] {
        let t = trunk_profiles(&[mode]);
        let a = run(&t, "192.0.2.70", "192.0.2.50", 8123);
        assert_eq!(
            matches!(a.verdict(), Some(Verdict::Deliver(_))),
            mode == "auto"
        );
        let b = a.branches().next().unwrap();
        let step = b
            .steps
            .iter()
            .find(|s| s.function.as_str().ends_with("sw1/port/3/in"))
            .unwrap();
        for name in ["site1/devices", "site1/port_profiles"] {
            assert!(
                step.provenance
                    .contains(&rsim_core::SourceSpan::row(name, 1)),
                "{mode} {:?}",
                step.provenance
            );
        }
        let wired = run(&t, "192.0.2.50", "198.18.0.1", 443);
        assert!(
            wired
                .branches()
                .flat_map(|b| b.steps)
                .flat_map(|s| &s.provenance)
                .all(|s| s.file.as_ref() != "site1/port_profiles")
        );
    }
}

#[test]
fn wired_clients_with_the_same_name_and_mac_suffix_keep_both_starts() {
    let a = ("pc", "192.0.2.10", "00:00:5e:00:53:10", 1, "n");
    let b = ("pc", "192.0.2.11", "02:00:5e:00:53:10", 2, "n");
    let c = ("c", "192.0.2.30", "00:00:5e:00:53:30", 3, "n");
    for rows in [vec![a, a, c], vec![a, b, c], vec![b, a, c]] {
        let t = wired_site(&rows, false);
        let mut ids = std::collections::BTreeSet::new();
        for pc in &rows[..2] {
            for (src, dst) in [(pc.1, c.1), (c.1, pc.1)] {
                let h = Header::request(ip(src), ip(dst), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443)
                    .with_tcp_flags(2);
                let a = Executor::new(&t).run(&Query::path(&t, &h)).unwrap();
                assert!(
                    matches!(a.verdict(), Some(Verdict::Deliver(_))),
                    "{src} {dst} {:?}",
                    a.verdict()
                );
                let station = if rows[0] == rows[1] {
                    "pc-005310"
                } else if pc.1 == "192.0.2.10" {
                    "pc-00005e005310"
                } else {
                    "pc-02005e005310"
                };
                let (sender, receiver) = if src == c.1 {
                    ("c-005330", station)
                } else {
                    (station, "c-005330")
                };
                assert_eq!(
                    a.verdict(),
                    Some(&Verdict::Deliver(Destination::Endpoint(receiver.into())))
                );
                assert_eq!(a.replies.len(), 1);
                if src == c.1 {
                    ids.insert(EndpointId::new(receiver));
                }
                let rsim_engine::ReplyResult::Ran(reply) = &a.replies[0].result else {
                    panic!("no reply for {src} to {dst}")
                };
                assert_eq!(
                    reply.verdict(),
                    Some(&Verdict::Deliver(Destination::Endpoint(sender.into())))
                );
                assert_eq!(reply.branches().count(), 1);
                let ret = reply.branches().next().unwrap();
                assert_eq!(
                    reply.runs[ret.run].return_target(ret.end),
                    rsim_engine::ReturnTarget::Sender
                );
            }
        }
        assert_eq!(ids.len(), if rows[0] == rows[1] { 1 } else { 2 });
    }
}

#[test]
fn wired_ip_owners_are_local_to_the_native_network() {
    let s = ("s", "192.0.2.10", "00:00:5e:00:53:10", 1, "n");
    let d = ("d", "192.0.2.20", "00:00:5e:00:53:20", 2, "n");
    for (net, addr) in [
        ("n", "192.0.2.20"),
        ("b", "192.0.2.21"),
        ("b", "192.0.2.20"),
    ] {
        let x = ("x", addr, "00:00:5e:00:53:21", 3, net);
        let a = wired_request(&wired_site(&[s, d, x], net == "b"), d.1);
        if net == "b" {
            assert!(
                matches!(a.verdict(), Some(Verdict::Deliver(_))),
                "{:?}",
                a.verdict()
            );
            assert!(format!("{:?}", a.verdict()).contains("d-005320"));
        } else {
            assert!(
                matches!(a.verdict(),Some(Verdict::Unknown(r)) if r.code==rsim_core::ReasonCode::AmbiguousOwner)
            );
        }
    }
}

#[test]
fn dual_stack_neighbours_prove_one_reciprocal_link() {
    for n in [0, 1, 2] {
        let router = |name: &str, index: u8| {
            let mut cfg = serde_json::json!({"interfaces":{"ethernet":{"eth0":{"address":[format!("192.0.2.{index}/30"),format!("2001:db8::{index}/64")]}}}});
            if name == "a" {
                cfg["interfaces"]["ethernet"]["eth1"] =
                    serde_json::json!({"address":["198.51.100.1/24"]});
            }
            let links = vec![LinkRow {
                interface: "eth0".into(),
                mac: Some(format!("00:00:5e:00:53:0{index}").into()),
                admin_up: Some(true),
                oper_state: Some("UP".into()),
                parent: None,
                vlan: None,
                span: row_span(name, "links", "b4", 0),
            }];
            let neighbours = ["192.0.2.2", "2001:db8::2"]
                .into_iter()
                .take(if name == "a" { n } else { 0 })
                .enumerate()
                .map(|(i, addr)| NeighbourRow {
                    interface: "eth0".into(),
                    ip: addr.into(),
                    mac: Some("00:00:5e:00:53:02".into()),
                    state: Some("REACHABLE".into()),
                    span: row_span(name, "neighbours", "b2", i as u64),
                })
                .collect();
            Input::Vyos {
                name: name.into(),
                config: serde_json::to_vec(&cfg).unwrap(),
                file: format!("{name}/config"),
                collected: Collected {
                    links,
                    neighbours,
                    ..Default::default()
                },
            }
        };
        let e = assemble(vec![router("a", 1), router("b", 2)]);
        let t = e.builder.build().unwrap();
        let send = |dst: &str, syn: bool| {
            let mut h = Header::request(ip("198.51.100.9"), ip(dst), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            if syn {
                h = h.with_tcp_flags(2);
            }
            Executor::new(&t)
                .run(
                    &Query::path(&t, &h)
                        .with_ingress("a", "eth1")
                        .without_reply(),
                )
                .unwrap()
        };
        assert!(matches!(
            send("192.0.2.1", true).verdict(),
            Some(Verdict::Deliver(_))
        ));
        let a = send("192.0.2.2", true);
        if n == 0 {
            assert!(!e.links.contains_key(&("a".into(), "eth0".into())));
            assert!(
                matches!(a.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::IncompleteTable),
                "{:?}",
                a.verdict()
            );
            continue;
        }
        let unstated = send("192.0.2.2", false);
        assert_eq!(unstated.verdict(), a.verdict());
        for (src, dst) in [("a", "b"), ("b", "a")] {
            assert_eq!(
                e.links.get(&(src.into(), "eth0".into())),
                Some(&vec![(dst.into(), "eth0".into())]),
                "{n} {:?}",
                a.verdict()
            );
        }
        assert!(
            matches!(a.verdict(), Some(Verdict::Deliver(_))),
            "{:?}",
            a.verdict()
        );
        for i in 0..n {
            assert!(a.branches().next().unwrap().steps.iter().any(|s| {
                s.provenance
                    .contains(&row_span("a", "neighbours", "b2", i as u64))
            }));
        }
    }
}

#[test]
fn wlan_policy_conflict() {
    for reverse in [false, true] {
        let e = estate_with(
            |n, b| {
                let s = String::from_utf8(b).unwrap();
                match n {
                    "wlans" => {
                        let mut data: serde_json::Value = serde_json::from_str(&s).unwrap();
                        let rows = data["data"].as_array_mut().unwrap();
                        let mut alt = rows[0].clone();
                        alt["_id"] = "w-alt".into();
                        alt["is_guest"] = true.into();
                        rows.push(alt);
                        if reverse {
                            rows.reverse();
                        }
                        data.to_string()
                    }
                    "devices" => s.replace(r#""wlanconf_id": "w-guest", "#, ""),
                    _ => s,
                }
                .into_bytes()
            },
            Vec::new(),
        );
        let t = e.builder.build().unwrap();
        unplaced(
            &t,
            "ap1",
            "g1-005352",
            "192.0.2.70",
            "conflicting WLAN policies",
        );
        let u = t
            .function(&FunctionId::new("ap1/unplaced/g1-005352"))
            .unwrap();
        for row in [1, 2] {
            assert!(
                u.provenance()
                    .contains(&rsim_core::SourceSpan::row("site1/wlans", row))
            );
        }
        let live = access_link(1000, 1000, true, |section, rows| {
            if section == "wlans" {
                let mut other = rows[0].clone();
                other["_id"] = "w-alt".into();
                other["is_guest"] = true.into();
                let list = rows.as_array_mut().unwrap();
                list.push(other);
                if reverse {
                    list.reverse();
                }
            }
        });
        guest_delivery(&run(&live, "192.0.2.70", "192.0.2.50", 8123));
        assert!(matches!(
            run(&t, "192.0.2.70", "192.0.2.50", 8123).verdict(),
            Some(Verdict::Unknown(_))
        ));
    }
}

#[test]
fn guest_policy_survives_duplicate_network_labels_and_native_port_inference() {
    for reverse in [false, true] {
        let t = estate_with(
            |name, bytes| {
                let mut section: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let rows = section["data"].as_array_mut().unwrap();
                match name {
                    "networks" => {
                        rows[2]["name"] = "Default".into();
                        if reverse {
                            rows.reverse();
                        }
                    }
                    "clients" => {
                        rows[0].as_object_mut().unwrap().remove("network_id");
                    }
                    _ => return bytes,
                }
                serde_json::to_vec(&section).unwrap()
            },
            vec![],
        )
        .builder
        .build()
        .unwrap();
        let ssh = run(&t, "192.0.2.70", "192.0.2.50", 22);
        assert!(matches!(ssh.verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::Denied));
        let web = run(&t, "192.0.2.70", "192.0.2.50", 8123);
        assert!(matches!(web.verdict(), Some(Verdict::Deliver(_))));
        assert!(
            web.branches()
                .next()
                .unwrap()
                .steps
                .iter()
                .any(|s| s.function.as_str() == "r1/in/eth0.110")
        );
        assert!(
            matches!(&web.replies[0].result, rsim_engine::ReplyResult::Ran(a) if matches!(a.verdict(), Some(Verdict::Deliver(_))))
        );
    }
}

#[test]
fn simultaneous_wired_locations_do_not_pick_the_first_source() {
    let a = ("s", "192.0.2.10", "00:00:5e:00:53:10", 1, "n");
    let b = ("s", "192.0.2.10", "00:00:5e:00:53:10", 2, "n");
    let d = ("d", "192.0.2.20", "00:00:5e:00:53:20", 2, "n");
    for rows in [[a, b, d], [b, a, d]] {
        let t = wired_site(&rows, false);
        assert!(
            matches!(wired_request(&t,d.1).verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::AmbiguousOwner)
        );
    }
}

#[test]
fn routed_client_conflicts_keep_both_owners() {
    for reverse in [false, true] {
        let t = estate_with(
            |name, bytes| {
                if name != "clients" {
                    return bytes;
                }
                let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                v["data"][3]["ip"] = "192.0.2.50".into();
                if reverse {
                    v["data"].as_array_mut().unwrap().reverse();
                }
                serde_json::to_vec(&v).unwrap()
            },
            vec![],
        )
        .builder
        .build()
        .unwrap();
        assert!(
            matches!(run(&t,"192.0.2.70","192.0.2.50",8123).verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::AmbiguousOwner)
        );
    }
}

#[test]
fn unreadable_isolation_blocks_certainty_only_between_isolated_ports() {
    let build = |unlock: usize| {
        estate_with(
            |name, bytes| {
                if !matches!(name, "clients" | "devices") {
                    return bytes;
                }
                let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                if name == "clients" {
                    v["data"][3]["ip"] = "192.0.2.52".into();
                    v["data"][3]["sw_port"] = 4.into();
                } else {
                    let ports = &mut v["data"][0]["port_table"];
                    ports[1]["isolation"] = (unlock != 1).into();
                    ports[3]["up"] = true.into();
                    ports[3]["stp_state"] = "forwarding".into();
                    ports[3]["isolation"] = if unlock == 3 {
                        false.into()
                    } else {
                        "true".into()
                    };
                }
                serde_json::to_vec(&v).unwrap()
            },
            vec![],
        )
        .builder
        .build()
        .unwrap()
    };
    let t = build(0);
    for (a, b) in [("192.0.2.50", "192.0.2.52"), ("192.0.2.52", "192.0.2.50")] {
        let reason = unknown_reason(&run(&t, a, b, 443));
        assert_eq!(reason.code, ReasonCode::UnhandledStanza);
        let source = if a.ends_with("50") { 2 } else { 4 };
        assert!(
            reason
                .detail
                .contains(&format!("reach from port port/{source}")),
            "{reason:?}"
        );
        for unlock in [1, 3] {
            let open = build(unlock);
            let target = if b.ends_with("50") {
                "h1-005351"
            } else {
                "h9-005353"
            };
            assert_eq!(
                run(&open, a, b, 443).verdict(),
                Some(&Verdict::Deliver(Destination::Endpoint(target.into())))
            );
            translated_exit(&run(&open, "192.0.2.50", "198.18.0.1", 443));
        }
        assert!(matches!(
            run(&t, a, b, 443).verdict(),
            Some(Verdict::Unknown(_))
        ));
    }
    assert!(matches!(
        run(&t, "192.0.2.50", "198.18.0.1", 443).verdict(),
        Some(Verdict::Exit(_))
    ));
}

#[test]
fn an_unavailable_inventory_retains_only_previously_observed_devices() {
    use rsim_store::{
        Class, DeviceUpdate, Format, HaSetting, Keys, SectionEntry, SectionStatus, Store,
    };
    use rsim_test_support::fixture_store::random;
    let dir = std::env::temp_dir().join(format!("rsim-inventory-{}", u64::from_le_bytes(random())));
    let store = Store::open(&dir, Keys::new(random(), random())).unwrap();
    let devices: [(&str,&str,&[u8],&str,&str);3]=[
        ("unifi","devices",include_bytes!("../fixtures/unifi/devices.json"),"sw1","port/1"),
        ("pve","network",include_bytes!("../fixtures/pve/network.json"),"pve/node/pve1","vmbr0"),
        ("equinix","edge_devices",br#"[{"uuid":"d1","name":"ne1","status":"PROVISIONED","interfaces":[{"id":3,"name":"GE3","status":"ASSIGNED"}]}]"#,"equinix-ne-d1","GE3")
    ];
    for cycle in 1..=5 {
        let mut writer = store.begin(cycle * 1000).unwrap();
        for (vendor, section, data, _, _) in devices {
            let (blob, status) = match cycle {
                1 => (
                    None,
                    SectionStatus::Missing {
                        error: "not reached".into(),
                    },
                ),
                2 => (Some(store.put_blob(data).unwrap()), SectionStatus::Fresh),
                3 | 4 => (
                    Some(store.put_blob(data).unwrap()),
                    SectionStatus::Old {
                        error: format!("read failed in cycle {cycle}"),
                    },
                ),
                _ => (Some(store.put_blob(b"[]").unwrap()), SectionStatus::Fresh),
            };
            writer
                .add(DeviceUpdate {
                    device: vendor.into(),
                    vendor: vendor.into(),
                    collected_at: cycle,
                    sections: vec![SectionEntry {
                        name: section.into(),
                        command: section.into(),
                        class: Class::Configuration,
                        format: Format::Json,
                        change_hash: blob,
                        blob,
                        status,
                        collected_at: blob.map(|_| cycle.min(2)),
                    }],
                    tables: BTreeMap::new(),
                    management_address: None,
                    ssh_host_key: None,
                    other_names: Vec::new(),
                    ha: HaSetting::None,
                })
                .unwrap();
        }
        if let Some(update) = writer.prepare().unwrap() {
            update.publish().unwrap();
        }
        let snapshot = store.latest().unwrap().unwrap();
        let e = rsim_ingest::estate::build(&store, &snapshot).unwrap();
        let twin = e.builder.build().unwrap();
        for (vendor, _, _, child, port) in devices {
            assert!(e.vendors.contains_key(vendor));
            if matches!(cycle, 1 | 5) {
                assert!(!e.vendors.contains_key(child));
            }
            if cycle == 2 {
                assert_eq!(
                    e.vendors.get(child).map(String::as_str),
                    Some(vendor),
                    "{child} in cycle {cycle}"
                );
                assert!(
                    e.notes
                        .get(child)
                        .is_none_or(|v| v.iter().all(|n| !n.contains("stale")))
                );
                let entries = twin
                    .functions()
                    .filter(|f| f.device().is_some_and(|id| id.as_str() == child))
                    .map(|f| f.id().as_str())
                    .collect::<Vec<_>>();
                let id = match vendor {
                    "unifi" | "equinix" => format!("{child}/{port}/in"),
                    "pve" => format!("{child}/host/{port}"),
                    _ => unreachable!(),
                };
                assert!(entries.contains(&id.as_str()), "{id}: {entries:?}");
                let binding = twin.function(&FunctionId::new(id)).unwrap();
                assert!(!binding.provenance().is_empty());
                assert!(
                    binding
                        .provenance()
                        .iter()
                        .any(|s| s.file.starts_with(&format!("{vendor}/"))),
                    "{child} {:?}",
                    binding.provenance()
                );
            }
            if matches!(cycle, 3 | 4) {
                assert_eq!(e.vendors.get(child).map(String::as_str), Some(vendor));
                let reason = format!("{child}: inventory of {vendor} is stale");
                assert!(e.notes[child].contains(&reason), "{child} in cycle {cycle}");
                let h = Header::request(
                    "192.0.2.3".parse().unwrap(),
                    "198.51.100.3".parse().unwrap(),
                    PROTO_TCP,
                )
                .with_src_port(40000)
                .with_dst_port(443);
                let a = Executor::new(&twin)
                    .run(
                        &Query::path(&twin, &h)
                            .with_ingress(child, port)
                            .without_reply(),
                    )
                    .unwrap();
                assert!(
                    matches!(a.verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::NotCollected),
                    "{child} {:?}",
                    a.verdict()
                );
            }
        }
    }
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_disconnected_unifi_switch_or_ap_cannot_forward_from_cached_ports() {
    for name in ["sw1", "ap1"] {
        let with_state = |state: i32| {
            estate_replacing(
                "devices",
                &format!(r#""name": "{name}""#),
                &format!(r#""name": "{name}", "state": {state}, "adopted": true"#),
            )
        };
        let e = with_state(0);
        assert_eq!(e.vendors[name], "unifi");
        assert!(
            e.notes["site1"]
                .iter()
                .any(|n| n.contains(name) && n.contains("disconnected"))
        );
        let t = e.builder.build().unwrap();
        let guest = run(&t, "192.0.2.70", "192.0.2.50", 8123);
        let wired = run(&t, "192.0.2.50", "192.0.2.70", 443);
        let check = |a: &Answer, gate: &str, code: ReasonCode, cause: &str| {
            assert_eq!(a.branch_count(), 1, "{name}");
            let issue = unknown_reason(a);
            let branch = a.branches().next().unwrap();
            assert_eq!(
                branch.steps.last().unwrap().function.as_str(),
                gate,
                "{name}"
            );
            assert_eq!(issue.code, code, "{name}");
            assert_eq!(issue.detail, cause, "{name}");
            assert!(a.replies.is_empty());
        };
        if name == "sw1" {
            check(
                &guest,
                "ap1/host/wlan/guest",
                ReasonCode::UnknownAttribute,
                "no gateway",
            );
            check(
                &wired,
                "sw1/unplaced/h1-005351",
                ReasonCode::UnknownAttribute,
                "client h1 not placed: sw1 disconnected from the controller",
            );
        } else {
            check(
                &guest,
                "ap1/unplaced/g1-005352",
                ReasonCode::UnknownAttribute,
                "client g1 not placed: ap1 disconnected from the controller",
            );
            check(
                &wired,
                "r1/nexthop",
                ReasonCode::IncompleteTable,
                "192.0.2.70 not in the ARP table of r1 on eth0.110, table incomplete",
            );
            translated_exit(&run(&t, "192.0.2.50", "198.18.0.1", 53));
        }

        // A missing gateway or ARP entry stops the opposite direction before
        // the cached port. Replay the frame observed there on the live link.
        let restored = with_state(1).builder.build().unwrap();
        let success = run(&restored, "192.0.2.70", "192.0.2.50", 8123);
        guest_delivery(&success);
        let (path, port, row) = if name == "sw1" {
            (success, 3, 1)
        } else {
            let from_wired = run(&restored, "192.0.2.50", "192.0.2.70", 443);
            assert_eq!(from_wired.branch_count(), 1);
            assert_eq!(
                from_wired.verdict(),
                Some(&Verdict::Deliver(Destination::Endpoint("g1-005352".into())))
            );
            (from_wired, 1, 2)
        };
        let gate = FunctionId::new(format!("{name}/port/{port}/in"));
        let branch = path.branches().next().unwrap();
        let incoming = branch
            .steps
            .iter()
            .find(|step| step.function == gate)
            .unwrap();
        let frame = incoming.input.witness().unwrap().current;
        assert_eq!(frame.vlan, FieldValue::Known(110));
        let result = t.function(&gate).unwrap().apply(
            &rsim_core::PacketSet::single(&t.arena(None), &frame),
            &rsim_core::Context::default(),
            &rsim_core::FlowState::new(),
        );
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].outcome, rsim_core::Outcome::Unknown);
        let reason = &result[0].reason;
        assert_eq!(reason.code, ReasonCode::UnhandledStanza);
        assert!(
            reason.detail.contains(&format!(
                "{name} port {port}: {name} disconnected from the controller"
            )),
            "{reason:?}"
        );
        assert_eq!(
            result[0].spans,
            [rsim_core::SourceSpan::row("site1/devices", row)]
        );
    }
}

#[test]
fn invalid_vlans_and_vpn_networks_do_not_compete_for_native_ports() {
    for extra in [
        r#"{"_id":"n-vpn","name":"VPN","purpose":"vpn-client"}"#,
        r#"{"_id":"n-iot","name":"IoT","purpose":"corporate","vlan_enabled":true}"#,
        r#"{"_id":"n-iot","name":"IoT","purpose":"corporate","vlan_enabled":true,"vlan":0}"#,
        r#"{"_id":"n-iot","name":"IoT","purpose":"corporate","vlan_enabled":true,"vlan":4095}"#,
        r#"{"_id":"n-iot","name":"IoT","purpose":"corporate","vlan_enabled":true,"vlan":"x"}"#,
    ] {
        let e = estate_replacing_all(&[
            ("devices", AP_PORT_FORWARD, r#""forward": "all""#),
            (
                "networks",
                r#"{"_id": "n-lan""#,
                &format!(r#"{extra}, {{"_id": "n-lan""#),
            ),
        ]);
        assert!(
            !e.notes["site1"]
                .iter()
                .any(|n| n.contains("networks with no VLAN"))
        );
        if extra.contains("n-iot") {
            assert!(
                e.notes["site1"]
                    .iter()
                    .any(|n| n.contains("n-iot") && n.contains("VLAN"))
            );
        }
        assert_eq!(guest_to_h1(e), delivered_to_h1());
    }
    let invalid = estate_replacing("networks", r#""vlan": 10,"#, r#""vlan": 70000,"#);
    let t = invalid.builder.build().unwrap();
    unknown_reason(&run(&t, "192.0.2.50", "192.0.2.70", 8123));
}

#[test]
fn a_client_with_no_location_keeps_a_site_scoped_unplaced_function() {
    let e = estate_replacing(
        "clients",
        r#", "sw_mac": "00:00:5e:00:53:a1", "sw_port": 2"#,
        "",
    );
    assert!(
        e.notes["site1"]
            .iter()
            .any(|n| n.contains("h1") && n.contains("location"))
    );
    let t = e.builder.build().unwrap();
    let a = run(&t, "192.0.2.50", "192.0.2.70", 8123);
    assert!(unknown_reason(&a).detail.contains("h1"));
    assert_eq!(
        a.branches().next().unwrap().steps[0].function.as_str(),
        "site1/unplaced/h1-005351"
    );
}

#[test]
fn an_active_vap_with_no_enabled_wlan_has_a_flood_sink() {
    let e = estate_replacing(
        "devices",
        r#""wlanconf_id": "w-guest""#,
        r#""wlanconf_id": "missing""#,
    );
    assert!(
        e.notes["site1"]
            .iter()
            .any(|n| n.contains("SSID guest") && n.contains("WLAN"))
    );
    let t = e.builder.build().unwrap();
    assert!(
        t.function(&FunctionId::new("ap1/wlan/guest/out/GUEST"))
            .is_some()
    );
    unknown_reason(&run(&t, "192.0.2.70", "192.0.2.50", 8123));
    assert!(matches!(
        run(&t, "192.0.2.50", "198.18.0.1", 53).verdict(),
        Some(Verdict::Exit(_))
    ));
    unplaced(&t, "ap1", "g1-005352", "192.0.2.70", "WLAN");
    guest_delivery(&run(&twin(), "192.0.2.70", "192.0.2.50", 8123));
}

#[test]
fn repeated_unifi_device_labels_are_scoped_by_site_and_mac() {
    for reverse in [false, true] {
        let mut inputs = inputs_from(
            VYOS,
            |name, bytes| {
                if name == "devices" {
                    String::from_utf8(bytes)
                        .unwrap()
                        .replace(r#""name": "sw1""#, r#""name": "r1""#)
                        .into_bytes()
                } else {
                    bytes
                }
            },
            Vec::new(),
            Vec::new(),
        );
        if reverse {
            inputs.reverse();
        }
        let e = assemble(inputs);
        assert_eq!(e.vendors["r1"], "vyos");
        let name = "site1/device/00005e0053a1";
        assert_eq!(e.vendors[name], "unifi");
        assert!(
            e.notes["site1"]
                .iter()
                .any(|n| n.contains("r1") && n.contains(name))
        );
        assert_eq!(guest_to_h1(e), delivered_to_h1());
    }
}

#[test]
fn a_unifi_switch_and_ap_with_the_same_label_retain_both_attachments() {
    for reverse in [false, true] {
        let inputs = inputs_from(
            VYOS,
            |name, bytes| {
                if name != "devices" {
                    return bytes;
                }
                let mut devices: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let rows = devices["data"].as_array_mut().unwrap();
                for d in rows.iter_mut() {
                    if d["type"] == "usw" || d["type"] == "uap" {
                        d["name"] = "Office".into();
                    }
                }
                if reverse {
                    rows.reverse();
                }
                serde_json::to_vec(&devices).unwrap()
            },
            Vec::new(),
            Vec::new(),
        );
        let e = assemble(inputs);
        assert!(!e.vendors.contains_key("Office"));
        for id in ["site1/device/00005e0053a1", "site1/device/00005e0053b1"] {
            assert_eq!(e.vendors[id], "unifi");
            assert!(
                e.notes["site1"]
                    .iter()
                    .any(|n| n.contains("Office") && n.contains(id))
            );
        }
        assert_eq!(guest_to_h1(e), delivered_to_h1());
    }
}

/// A fresh router with a directly connected, resolved default next hop.
/// Only the ingress, the WAN, and an independent access route are relevant.
fn wan_router() -> Vec<Input> {
    let mut inputs = inputs_from(VYOS, |_, b| b, vec![], vec![]);
    inputs.truncate(1);
    let Input::Vyos { collected: col, .. } = &mut inputs[0] else {
        unreachable!()
    };
    col.routes[0] = RouteRow {
        next_hop: Some("203.0.113.140".into()),
        ..route("0.0.0.0/0", "static", "eth1")
    };
    col.routes.push(route("198.18.1.0/24", "static", "pppoe0"));
    col.neighbours.push(NeighbourRow {
        interface: "eth1".into(),
        ip: "203.0.113.140".into(),
        mac: Some("00:00:5e:00:53:40".into()),
        state: Some("REACHABLE".into()),
        span: row_span("r1", "neighbours", "b3", 1),
    });
    let mut wan = link("eth1", None);
    wan.mac = Some("00:00:5e:00:53:39".into());
    col.links.push(wan);
    inputs
}

fn through_wan(t: &Twin, destination: &str) -> Answer {
    let h = Header::request(ip("192.0.2.200"), ip(destination), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
    Executor::new(t)
        .run(
            &Query::path(t, &h)
                .with_ingress("r1", "eth0")
                .without_reply(),
        )
        .unwrap()
}

fn failed_router(vendor: &str, old: Option<&[u8]>) -> Vec<Input> {
    use rsim_store::{
        Class, DeviceUpdate, Format, HaSetting, Keys, SectionEntry, SectionStatus, Store,
    };
    use rsim_test_support::fixture_store::random;
    let dir = std::env::temp_dir().join(format!("rsim-wan-{}", u64::from_le_bytes(random())));
    let store = Store::open(&dir, Keys::new(random(), random())).unwrap();
    let mut writer = store.begin(1000).unwrap();
    let blob = old.map(|b| store.put_blob(b).unwrap());
    let error = "private device failure text".to_string();
    writer
        .add(DeviceUpdate {
            device: "d".into(),
            vendor: vendor.into(),
            collected_at: 2,
            sections: vec![SectionEntry {
                name: "config".into(),
                command: "config".into(),
                class: Class::Configuration,
                format: if vendor == "vyos" {
                    Format::Json
                } else {
                    Format::Text
                },
                change_hash: blob,
                blob,
                status: if blob.is_some() {
                    SectionStatus::Old { error }
                } else {
                    SectionStatus::Missing { error }
                },
                collected_at: blob.map(|_| 1),
            }],
            tables: BTreeMap::new(),
            management_address: None,
            ssh_host_key: None,
            other_names: Vec::new(),
            ha: HaSetting::None,
        })
        .unwrap();
    writer.prepare().unwrap().unwrap().publish().unwrap();
    let snapshot = store.latest().unwrap().unwrap();
    let inputs = rsim_ingest::estate::inputs(&store, &snapshot).unwrap().0;
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
    inputs
}

#[test]
fn a_virtual_address_of_a_stale_device_blocks_the_exit_to_it() {
    for (vendor, old) in [
        ("iosxe", b"hostname d\ninterface Vlan100\n ip address 203.0.113.141 255.255.255.128\n standby 1 ip 203.0.113.140\n!\n".as_slice()),
        ("vyos", br#"{"interfaces":{"ethernet":{"eth0":{"address":"203.0.113.141/25"}}},"high-availability":{"vrrp":{"group":{"lab":{"address":{"203.0.113.140/25":{}},"interface":"eth0","vrid":"1"}}}}}"#.as_slice()),
    ] {
        let mut inputs = wan_router();
        inputs.extend(failed_router(vendor,Some(old)));
        let t = assemble(inputs).builder.build().unwrap();
        let a = through_wan(&t,"198.18.0.1");
        assert!(matches!(a.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::NotCollected
            && r.detail.contains("203.0.113.140") && r.detail.contains("d: configuration is stale")
            && !r.detail.contains("private")), "{vendor} {:?}", a.verdict());
        assert!(matches!(through_wan(&t,"198.18.1.1").verdict(), Some(Verdict::Exit(_))));
    }
    let t = assemble(wan_router()).builder.build().unwrap();
    assert!(matches!(
        through_wan(&t, "198.18.0.1").verdict(),
        Some(Verdict::Exit(_))
    ));
}

#[test]
fn a_link_down_next_to_an_unavailable_device_builds_and_takes_down_the_port() {
    let old = br#"{"system":{"host-name":"d"},"interfaces":{"ethernet":{"eth0":{"address":"203.0.113.140/25"}}}}"#;
    for history in [Some(old.as_slice()), None] {
        let mut inputs = wan_router();
        let Input::Vyos { collected: col, .. } = &mut inputs[0] else {
            unreachable!()
        };
        col.lldp = Some(Ok(vec![rsim_ingest::links::Neighbour {
            port: "eth1".into(),
            name: Some("d".into()),
            remote_port: Some("eth0".into()),
            chassis: None,
            port_mac: None,
            span: row_span("r1", "lldp", "b5", 0),
        }]));
        inputs.extend(failed_router("vyos", history));
        let base = assemble(inputs.clone());
        assert_eq!(
            base.links[&("r1".into(), "eth1".into())],
            [("d".into(), "eth0".into())]
        );
        let t = base.builder.build().unwrap();
        let a = through_wan(&t, "198.18.0.1");
        assert!(
            matches!(a.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::NotCollected
            && r.detail.contains("d: configuration")),
            "{:?}",
            a.verdict()
        );
        let build = |layer: &str| {
            assemble_scenario(
                inputs.clone(),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &[Layer::parse(layer).unwrap()],
            )
        };
        let e = build("link-down r1:eth1").unwrap();
        let t = e.builder.build().unwrap();
        assert!(t.function(&FunctionId::new("d/unavailable/eth0")).is_some());
        let a = through_wan(&t, "198.18.0.1");
        assert_eq!(a.branches().count(), 1);
        let branch = a.branches().next().unwrap();
        // The observed default is absent from the source configuration.
        // Its guard must prevent an invented route after re-convergence.
        assert!(
            matches!(branch.verdict,Verdict::Unknown(reason) if reason.code==ReasonCode::IncompleteTable &&
            reason.detail=="route 0.0.0.0/0 in VRF default, route table guard mismatch"),
            "{:?}",
            branch.verdict
        );
        assert!(a.replies.is_empty());
        assert_eq!(branch.steps.last().unwrap().function.as_str(), "r1/route");
        assert!(a.branches().all(|b| {
            b.steps
                .iter()
                .all(|s| s.function.as_str() != "d/unavailable/eth0")
        }));
        assert!(build("link-down r1:eth99").is_err());

        // Supply matching source and observed routes. The same cut now
        // removes the only interface that can resolve the static next hop.
        let Input::Vyos {
            config, collected, ..
        } = &mut inputs[0]
        else {
            unreachable!()
        };
        let mut cfg: serde_json::Value = serde_json::from_slice(config).unwrap();
        cfg["protocols"]["static"]["route"] = serde_json::json!({
            "0.0.0.0/0":{"next-hop":{"203.0.113.140":{}}},
            "198.18.1.0/24":{"interface":{"pppoe0":{}}}
        });
        *config = serde_json::to_vec_pretty(&cfg).unwrap();
        collected
            .routes
            .push(route("203.0.113.128/25", "connected", "eth1"));
        let before = assemble(inputs.clone()).builder.build().unwrap();
        let reachable = through_wan(&before, "198.18.0.1");
        assert!(
            matches!(reachable.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::NotCollected && r.detail.contains("d: configuration"))
        );
        let after = assemble_scenario(
            inputs,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[Layer::parse("link-down r1:eth1").unwrap()],
        )
        .unwrap();
        let t = after.builder.build().unwrap();
        let withdrawn = through_wan(&t, "198.18.0.1");
        let b = withdrawn.branches().next().unwrap();
        assert_eq!(withdrawn.branch_count(), 1);
        assert!(
            matches!(b.verdict,Verdict::Drop(r) if r.code==ReasonCode::NoRoute),
            "{:?}",
            b.verdict
        );
        assert_eq!(b.steps.last().unwrap().function.as_str(), "r1/route");
        assert!(
            b.steps
                .iter()
                .all(|s| s.device.as_ref().is_none_or(|d| d.as_str() != "d"))
        );
        assert!(
            matches!(through_wan(&t,"198.18.1.1").verdict(),Some(Verdict::Exit(e)) if e.interface.as_str()=="pppoe0")
        );
    }
}

#[test]
fn an_old_dhcp_address_blocks_only_its_gateway_until_the_next_lease() {
    use rsim_store::{
        Cell, Class, DeviceUpdate, Format, HaSetting, Keys, SectionEntry, SectionStatus, Store,
    };
    use rsim_test_support::fixture_store::random;
    let dir = std::env::temp_dir().join(format!("rsim-lease-{}", u64::from_le_bytes(random())));
    let store = Store::open(&dir, Keys::new(random(), random())).unwrap();
    let config=store.put_blob(br#"{"system":{"host-name":"d"},"interfaces":{"ethernet":{"eth0":{"address":"dhcp"}}}}"#).unwrap();
    for cycle in 1..=3 {
        let address = if cycle == 3 {
            "203.0.113.145/25"
        } else {
            "203.0.113.140/25"
        };
        let blob = store.put_blob(address.as_bytes()).unwrap();
        let lease = vec![Cell::Str("eth0".into()), Cell::Str(address.into())];
        let mut writer = store.begin(cycle * 1000).unwrap();
        writer
            .add(DeviceUpdate {
                device: "d".into(),
                vendor: "vyos".into(),
                collected_at: cycle,
                sections: vec![
                    SectionEntry {
                        name: "config".into(),
                        command: "config".into(),
                        class: Class::Configuration,
                        format: Format::Json,
                        change_hash: Some(config),
                        blob: Some(config),
                        status: SectionStatus::Fresh,
                        collected_at: Some(cycle),
                    },
                    SectionEntry {
                        name: "addresses".into(),
                        command: "addresses".into(),
                        class: Class::Observation,
                        format: Format::Text,
                        change_hash: Some(blob),
                        blob: Some(blob),
                        status: if cycle == 2 {
                            SectionStatus::Old {
                                error: "private failure detail".into(),
                            }
                        } else {
                            SectionStatus::Fresh
                        },
                        collected_at: Some(if cycle == 2 { 1 } else { cycle }),
                    },
                ],
                tables: if cycle == 2 {
                    BTreeMap::new()
                } else {
                    BTreeMap::from([("addresses".into(), vec![(blob, vec![lease])])])
                },
                management_address: None,
                ssh_host_key: None,
                other_names: Vec::new(),
                ha: HaSetting::None,
            })
            .unwrap();
        writer.prepare().unwrap().unwrap().publish().unwrap();
        let snapshot = store.latest().unwrap().unwrap();
        let mut inputs = wan_router();
        let (devices, _) = rsim_ingest::estate::inputs(&store, &snapshot).unwrap();
        let Input::Vyos { collected: col, .. } = &devices[0] else {
            unreachable!()
        };
        assert_eq!(col.addresses.is_empty(), cycle == 2);
        inputs.extend(devices);
        let e = assemble(inputs);
        if cycle == 2 {
            assert!(
                e.notes["r1"]
                    .iter()
                    .any(|n| n.contains("gateway 203.0.113.140")
                        && n.contains("d: address observation is stale"))
            );
        }
        let t = e.builder.build().unwrap();
        let a = through_wan(&t, "198.18.0.1");
        assert_eq!(a.branches().count(), 1);
        if cycle == 2 {
            let why = unknown_reason(&a);
            assert_eq!(why.code, ReasonCode::NotCollected);
            assert_eq!(
                why.detail,
                "gateway 203.0.113.140 on eth1: d: address observation is stale"
            );
        } else if cycle == 1 {
            let why = unknown_reason(&a);
            assert_eq!(why.code, ReasonCode::NoLink, "{why:?}");
            assert!(why.detail.contains("eth1"));
        } else {
            assert_eq!(
                a.verdict(),
                Some(&Verdict::Exit(ExitPoint {
                    device: "r1".into(),
                    interface: "eth1".into()
                }))
            );
        }
        if cycle == 3 {
            assert!(
                matches!(a.verdict(), Some(Verdict::Exit(_))),
                "{:?}",
                a.verdict()
            );
        } else {
            assert!(
                matches!(a.verdict(), Some(Verdict::Unknown(_))),
                "{cycle} {:?}",
                a.verdict()
            );
        }
        assert!(matches!(
            through_wan(&t, "198.18.1.1").verdict(),
            Some(Verdict::Exit(_))
        ));
    }
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_unread_address_without_a_relevant_neighbour_keeps_the_external_exit() {
    for mac in ["00:00:5e:00:53:40", "00:00:5e:00:53:41"] {
        let mut inputs = wan_router();
        let mut port = link("eth0", None);
        port.mac = Some(mac.into());
        inputs.push(Input::Vyos {
            name:"d".into(),file:"d/config".into(),
            config:br#"{"system":{"host-name":"d"},"interfaces":{"ethernet":{"eth0":{"address":"dhcp"}}}}"#.to_vec(),
            collected:Collected{
                links:vec![port],
                unread_rows:vec![UnreadRow{table:"addresses",interface:Some("eth0".into()),span:row_span("d","addresses","b7",0)}],
                ..Default::default()
            }
        });
        let t = assemble(inputs).builder.build().unwrap();
        let a = through_wan(&t, "198.18.0.1");
        assert_eq!(a.branches().count(), 1);
        let b = a.branches().next().unwrap();
        let end = b.steps.last().unwrap();
        assert_eq!(end.function.as_str(), "r1/out/eth1");
        let span = row_span("d", "addresses", "b7", 0);
        assert_eq!(
            end.provenance.contains(&span),
            mac.ends_with("40"),
            "{:?}",
            end.provenance
        );
        if mac.ends_with("40") {
            let issue = unknown_reason(&a);
            assert_eq!(issue.code, ReasonCode::NotCollected);
            assert_eq!(
                issue.detail,
                "gateway 203.0.113.140 on eth1: d: address of eth0 was not read"
            );
            assert!(
                matches!(a.verdict(), Some(Verdict::Unknown(_))),
                "{:?}",
                a.verdict()
            );
        } else {
            assert!(
                matches!(a.verdict(), Some(Verdict::Exit(_))),
                "{:?}",
                a.verdict()
            );
        }
    }
}

#[test]
fn a_fresh_neighbour_with_no_remote_port_cannot_prove_an_external_handoff() {
    let mut inputs = wan_router();
    let Input::Vyos { collected: col, .. } = &mut inputs[0] else {
        unreachable!()
    };
    col.lldp = Some(Ok(vec![rsim_ingest::links::Neighbour {
        port: "eth1".into(),
        name: Some("d".into()),
        remote_port: None,
        chassis: None,
        port_mac: None,
        span: row_span("r1", "lldp", "b5", 0),
    }]));
    inputs.extend(failed_router("vyos", None));
    let t = assemble(inputs).builder.build().unwrap();
    let a = through_wan(&t, "198.18.0.1");
    assert!(
        matches!(a.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::NotCollected
        && r.detail.contains("internal neighbour") && r.detail.contains("203.0.113.140")),
        "{:?}",
        a.verdict()
    );
    assert!(matches!(
        through_wan(&t, "198.18.1.1").verdict(),
        Some(Verdict::Exit(_))
    ));
}

#[test]
fn link_local_neighbour_confirms_only_an_unambiguous_station_on_the_reported_tag() {
    use serde_json::json;

    for case in [
        "confirmed",
        "missing",
        "no tag",
        "other tag",
        "tagged network",
        "conflicting name",
        "other MAC",
        "other interface",
        "other subnet",
        "failed",
        "unread",
        "conflicting ARP",
        "multiple interfaces",
        "ambiguous neighbour",
        "global address",
        "duplicate MAC",
        "missing VAP",
    ] {
        let t = guest_identity(
            |name, rows| match name {
                "clients" => {
                    rows[1]["network_id"] = json!("n-default");
                    rows[1]["network"] = json!("Default");
                    rows[1]["vlan"] = json!(110);
                    match case {
                        "no tag" => rows[1]["vlan"] = json!(null),
                        "other tag" => rows[1]["vlan"] = json!(10),
                        "tagged network" => rows[1]["network_id"] = json!("n-lan"),
                        "conflicting name" => rows[1]["network"] = json!("LAN"),
                        "other subnet" => rows[1]["ip"] = json!("192.0.2.51"),
                        "duplicate MAC" => rows[3]["mac"] = rows[1]["mac"].clone(),
                        _ => {}
                    }
                }
                "devices" if case == "missing VAP" => rows[1]["vap_table"] = json!([]),
                _ => {}
            },
            |col| {
                let mut row = guest_neighbour();
                row.ip = "fe80::52".into();
                row.state = Some("STALE".into());
                match case {
                    "missing" => return,
                    "other MAC" => row.mac = Some("00:00:5e:00:53:99".into()),
                    "other interface" => row.interface = "eth0.10".into(),
                    "failed" => row.state = Some("FAILED".into()),
                    "global address" => row.ip = "2001:db8::52".into(),
                    "unread" => col.unread_rows.push(UnreadRow {
                        table: "neighbours",
                        interface: Some("eth0.110".into()),
                        span: row_span("r1", "neighbours", "b3", 1),
                    }),
                    "conflicting ARP" => {
                        let mut arp = guest_neighbour();
                        arp.mac = Some("00:00:5e:00:53:99".into());
                        col.neighbours.push(arp);
                    }
                    "ambiguous neighbour" => {
                        col.neighbours.push(row.clone());
                        row.mac = Some("00:00:5e:00:53:99".into());
                    }
                    "multiple interfaces" => {
                        col.neighbours.push(row.clone());
                        row.interface = "eth0.10".into();
                    }
                    _ => {}
                }
                col.neighbours.push(row);
            },
        );
        if case == "confirmed" {
            guest_exit(&t);
            let host = t
                .attachments()
                .iter()
                .find(|a| a.address == ip("192.0.2.70"))
                .unwrap();
            assert!(host.provenance.contains(&guest_neighbour().span));
        } else {
            let src = if case == "other subnet" {
                "192.0.2.51"
            } else {
                "192.0.2.70"
            };
            let a = run(&t, src, "198.18.0.1", 443);
            assert_eq!(
                unknown_reason(&a).code,
                ReasonCode::UnknownAttribute,
                "{case}"
            );
            assert_eq!(
                a.branches().next().unwrap().steps[0].function.as_str(),
                "ap1/unplaced/g1-005352",
                "{case}"
            );
        }
    }
}
