//! The IOS-XE layer 3 lowering on the synthetic running config and the
//! synthetic text sections: the interface state, the route table of each
//! VRF, ARP and the access lists.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsim_core::{
    EndpointId, FunctionId, Header, InterfaceId, NeighbourTarget, Outcome, PROTO_TCP, PacketSet,
    ReasonCode, Rewrite, SourceSpan, TraceStep, VerdictKind, VrfId,
};
use rsim_engine::{Answer, Endpoint, Executor, Query, ReplyResult, Twin, TwinBuilder};
use rsim_functions::{
    Egress, EgressMode, Fib, Ingress, Link, Meta, Neighbour, NextHopResolution, Route, RouteKind,
    RouteLookup, RouteNextHop, Tag, VrfSelection,
};
use rsim_ingest::collected::Collected;
use rsim_ingest::estate::{Estate, Input, assemble};

use delta::assemble_scenario;
use rsim_ingest::links::{External, Peer};
use rsim_ingest::route_tables::RouteTables;
use rsim_ingest::scenario::{Layer, SourcePatch, StanzaOp, Step};
use rsim_ingest::{classify, iosxe};
use rsim_test_support::delta;

const CONFIG: &[u8] = include_bytes!("../fixtures/iosxe/running-config.txt");
const RIB: &str = include_str!("../fixtures/iosxe/rib.txt");

type Sections = BTreeMap<String, (Vec<u8>, String)>;

/// The sections that have a fixture. `rib_global` has none, so the global
/// table is the first table of `rib`.
fn sections() -> Sections {
    iosxe::SECTIONS
        .iter()
        .filter_map(|n| {
            let path = format!(
                "{}/tests/fixtures/iosxe/{n}.txt",
                env!("CARGO_MANIFEST_DIR")
            );
            let bytes = std::fs::read(path).ok()?;
            Some((n.to_string(), (bytes, format!("edge1/{n}"))))
        })
        .collect()
}

/// The sections with one section replaced.
fn with_section(name: &str, text: &str) -> Sections {
    let mut s = sections();
    s.insert(
        name.to_string(),
        (text.as_bytes().to_vec(), format!("edge1/{name}")),
    );
    s
}

fn estate_with(sections: Sections) -> Estate {
    assemble(vec![Input::Iosxe {
        name: "edge1".into(),
        config: CONFIG.to_vec(),
        file: "edge1/config".into(),
        collected: Collected::default(),
        sections,
    }])
}

fn estate() -> Estate {
    estate_with(sections())
}

fn twin_with(sections: Sections) -> Twin {
    estate_with(sections)
        .builder
        .build()
        .expect("the twin builds")
}

fn twin() -> Twin {
    twin_with(sections())
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn header(src: &str, sport: u16, dst: &str, dport: u16) -> Header {
    Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(sport)
        .with_dst_port(dport)
}

fn run(t: &Twin, ingress: &str, src: &str, dst: &str, port: u16) -> Answer {
    run_from(t, ingress, src, 40000, dst, port)
}

fn run_from(t: &Twin, ingress: &str, src: &str, sport: u16, dst: &str, port: u16) -> Answer {
    Executor::new(t)
        .run(
            &Query::path(t, &header(src, sport, dst, port))
                .with_ingress("edge1", ingress)
                .without_reply(),
        )
        .expect("the query runs")
}

/// The verdict of each branch, and the functions and reasons of its steps.
fn show(a: &Answer) -> Vec<(VerdictKind, Vec<String>)> {
    a.branches()
        .map(|b| {
            (
                b.verdict.kind(),
                b.steps
                    .iter()
                    .map(|s| format!("{} {}", s.function, s.reason.detail))
                    .collect(),
            )
        })
        .collect()
}

fn only(a: &Answer) -> (VerdictKind, Vec<String>) {
    let mut v = show(a);
    assert_eq!(v.len(), 1, "{v:#?}");
    v.remove(0)
}

fn has(steps: &[String], text: &str) -> bool {
    steps.iter().any(|s| s.contains(text))
}

fn terminal<'a>(
    a: &'a Answer,
    kind: VerdictKind,
    function: &str,
    code: ReasonCode,
) -> &'a TraceStep {
    let (observed, steps) = only(a);
    assert_eq!(observed, kind, "{steps:?}");
    let branch = a.branches().next().unwrap();
    let last = *branch.steps.last().unwrap();
    assert_eq!(
        (last.function.as_str(), last.reason.code),
        (function, code),
        "{steps:?}"
    );
    last
}

fn assert_tuple(packets: &PacketSet, expected: Header) {
    use rsim_core::HeaderField::*;
    let fields = [SrcIp, SrcPort, DstIp, DstPort, Protocol];
    assert_eq!(
        packets.project(&fields),
        PacketSet::single(packets.arena(), &expected).project(&fields),
        "{:?}",
        packets.witness()
    );
}

fn restored_reply(a: &Answer, private: &str) {
    let (kind, steps) = only_reply(a);
    assert_eq!(kind, VerdictKind::Unknown, "{steps:?}");
    let branch = a.branches().next().unwrap();
    let reply = &a.replies[0];
    assert_eq!((branch.run, branch.end), (reply.run, Some(reply.end)));
    let ReplyResult::Ran(r) = &reply.result else {
        unreachable!()
    };
    let last = terminal(
        r,
        kind,
        "edge1/out/GigabitEthernet0/0/5",
        ReasonCode::NoLink,
    );
    assert_tuple(&last.output, header("198.51.100.77", 443, private, 40000));
}

fn blue_local(t: &Twin) {
    let answer = run(
        t,
        "GigabitEthernet0/0/7",
        "198.51.100.34",
        "198.51.100.33",
        443,
    );
    let (kind, steps) = only(&answer);
    assert_eq!(kind, VerdictKind::Deliver, "{steps:?}");
    assert!(
        has(&steps, "198.51.100.33/32, address of edge1"),
        "{steps:?}"
    );
}

fn no_commit(a: &Answer) {
    assert!(a.replies.is_empty());
    let path = a.branches().next().unwrap();
    assert!(
        path.state
            .sessions(&rsim_core::DeviceId::new("edge1"))
            .is_empty()
    );
    assert!(!has(&only(a).1, "session-commit"));
}

fn outside_rule(a: &Answer, hook: &str, config: &str) {
    let last = terminal(a, VerdictKind::Unknown, hook, ReasonCode::UnhandledStanza);
    let line = line_of(
        config,
        "ip nat outside source static 198.51.100.77 192.0.2.5",
    );
    assert!(
        last.provenance
            .contains(&SourceSpan::line("edge1/config", line)),
        "{last:?}"
    );
    assert!(
        last.reason.detail.contains("config not supported"),
        "{last:?}"
    );
    no_commit(a);
}

fn overloaded(src: &str, dst: &str) -> Header {
    let mut h = header(src, 40000, dst, 443);
    h.src_port = rsim_core::FieldValue::Unknown;
    h
}
fn assert_office_route(a: &Answer) {
    let last = terminal(
        a,
        VerdictKind::Unknown,
        "edge1/out/GigabitEthernet0/0/4",
        ReasonCode::NoLink,
    );
    let (_, steps) = only(a);
    for text in [
        "route 198.51.100.64/26 in VRF default via 198.51.100.5 on GigabitEthernet0/0/4",
        "snat translated to 203.0.113.32",
        "session-commit",
        "nexthop 198.51.100.5, 00:00:5e:00:53:05 on GigabitEthernet0/0/4",
    ] {
        assert!(has(&steps, text), "{steps:?}");
    }
    assert_tuple(&last.output, overloaded("203.0.113.32", "198.51.100.77"));
}

/// The line of the route table section that starts with `text`, from 1.
fn rib_line(text: &str) -> u32 {
    let i = RIB
        .lines()
        .position(|l| l.trim_start().starts_with(text))
        .unwrap();
    u32::try_from(i + 1).unwrap()
}

/// The provenance of the step of a function, as `file:first-last`.
fn spans_of(a: &Answer, function: &str) -> Vec<String> {
    a.branches()
        .flat_map(|b| b.steps.into_iter())
        .filter(|s| s.function.to_string() == function)
        .flat_map(|s| s.provenance.iter())
        .map(|s| format!("{}:{}-{}", s.file, s.first_line, s.last_line))
        .collect()
}

/// A provider router `isp` behind GigabitEthernet0/0/4 of edge1, with the
/// host `server` 198.51.100.77 on its port eth1. The router edge1 has a
/// link from GigabitEthernet0/0/4 to eth0 of `isp`, and `isp` has a link
/// back.
fn linked() -> Twin {
    linked_config(CONFIG, &sections())
}

fn linked_config(config: &[u8], observations: &Sections) -> Twin {
    let doc = iosxe::read_text(config);
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let ext = External {
        peers: [(
            "GigabitEthernet0/0/4".to_string(),
            vec![Peer {
                target: FunctionId::new("isp/in/eth0"),
                far: ("isp".into(), "eth0".into()),
                provenance: vec![SourceSpan::line("isp.links", 1)],
                remote: None,
            }],
        )]
        .into_iter()
        .collect(),
        ..External::default()
    };
    let (low, _) = iosxe::lower(
        "edge1",
        "edge1/config".into(),
        &iosxe::profile(),
        &cfg,
        observations,
        &ext,
    );
    let mut b = TwinBuilder::new();
    for f in low.functions {
        b.add_arc(f);
    }
    for x in low.edges {
        b.edge_interface(x);
    }
    add_isp(&mut b);
    b.build().expect("the twin builds")
}

fn add_isp(b: &mut TwinBuilder) {
    let p = iosxe::profile();
    let meta = |f: &str| {
        Meta::new(format!("isp/{f}"), "isp", &p).with_span(SourceSpan::line("isp.conf", 1))
    };
    let id = |f: &str| FunctionId::new(format!("isp/{f}"));
    let eth = |i: &str| InterfaceId::new(i);
    for i in ["eth0", "eth1"] {
        b.add(Ingress {
            meta: meta(&format!("in/{i}")),
            interface: eth(i),
            next: id("vrf"),
        });
    }
    b.add(VrfSelection {
        meta: meta("vrf"),
        by_interface: [
            (eth("eth0"), VrfId::new("default")),
            (eth("eth1"), VrfId::new("default")),
        ]
        .into_iter()
        .collect(),
        default_vrf: Some(VrfId::new("default")),
        next: id("route"),
    });
    let hop = |i: &str, gw: Option<&str>| RouteNextHop {
        interface: eth(i),
        gateway: gw.map(ip),
        next: id("nexthop"),
    };
    let mut fib = Fib::new();
    fib.insert(
        "198.51.100.64/26".parse().unwrap(),
        Route::new(RouteKind::Connected, vec![hop("eth1", None)], Vec::new()),
    );
    fib.insert(
        "0.0.0.0/0".parse().unwrap(),
        Route::new(
            RouteKind::Static,
            vec![hop("eth0", Some("198.51.100.6"))],
            Vec::new(),
        ),
    );
    b.add(RouteLookup {
        meta: meta("route"),
        tables: [(VrfId::new("default"), fib)].into_iter().collect(),
        fallback: None,
        local: None,
    });
    let mut neighbours = rsim_functions::NeighbourTable::new();
    for (addr, iface, target, mac) in [
        (
            "198.51.100.77",
            "eth1",
            NeighbourTarget::Endpoint(EndpointId::new("server")),
            "00:00:5e:00:53:4d",
        ),
        (
            "198.51.100.6",
            "eth0",
            NeighbourTarget::Link,
            "00:00:5e:00:53:14",
        ),
    ] {
        neighbours.insert(
            ip(addr),
            vec![Neighbour {
                interface: eth(iface),
                target,
                owner: addr.to_string(),
                mac: Some(mac.parse().unwrap()),
                spans: Vec::new(),
                assumption: None,
            }],
        );
    }
    b.add(NextHopResolution {
        meta: meta("nexthop"),
        neighbours,
        complete: false,
        egress: [(eth("eth0"), id("out/eth0")), (eth("eth1"), id("out/eth1"))]
            .into_iter()
            .collect(),
        point_to_point: BTreeMap::new(),
    });
    b.add(Egress {
        mtu: None,
        meta: meta("out/eth1"),
        interface: eth("eth1"),
        mode: EgressMode::Routed,
        links: Vec::new(),
        rewrite: Rewrite::default(),
        tag: Tag::Keep,
        exit: None,
    });
    b.add(Egress {
        mtu: None,
        meta: meta("out/eth0"),
        interface: eth("eth0"),
        mode: EgressMode::Routed,
        links: vec![Link {
            peer: Some(FunctionId::new("edge1/in/GigabitEthernet0/0/4")),
            delay_ns: None,
            provenance: Vec::new(),
            facts: None,
        }],
        rewrite: Rewrite::default(),
        tag: Tag::Keep,
        exit: None,
    });
    b.endpoint(Endpoint {
        id: EndpointId::new("server"),
        addresses: vec![ip("198.51.100.77")],
    });
}

/// A query from the office port of edge1 with its reply.
fn run_reply(t: &Twin, src: &str, sport: u16, dst: &str, port: u16) -> Answer {
    Executor::new(t)
        .run(
            &Query::path(t, &header(src, sport, dst, port))
                .with_ingress("edge1", "GigabitEthernet0/0/5"),
        )
        .expect("the query runs")
}

/// The verdict and the steps of the only reply.
fn only_reply(a: &Answer) -> (VerdictKind, Vec<String>) {
    assert_eq!(a.replies.len(), 1);
    match &a.replies[0].result {
        ReplyResult::Ran(r) => only(r),
        ReplyResult::NotRun(w) => panic!("the reply did not run: {w}"),
    }
}

#[test]
fn the_reply_of_the_router_to_an_office_host_passes_the_nat_and_the_output_acl() {
    let mut text = String::from_utf8(CONFIG.to_vec()).unwrap();
    for (from, to) in [
        (
            " ip address 192.0.2.193 255.255.255.224\n ip nat inside\n",
            " ip address 192.0.2.193 255.255.255.224\n ip nat inside\n ip access-group DENY-ALL out\n",
        ),
        (
            "ip access-list extended WAN2-IN\n",
            "ip access-list extended DENY-ALL\n 10 deny ip any any\nip access-list extended WAN2-IN\n",
        ),
    ] {
        assert_eq!(text.matches(from).count(), 1, "{from}");
        text = text.replacen(from, to, 1);
    }
    let t = assemble(vec![Input::Iosxe {
        name: "edge1".into(),
        config: text.into_bytes(),
        file: "edge1/config".into(),
        collected: Collected::default(),
        sections: sections(),
    }])
    .builder
    .build()
    .expect("the twin builds");
    let a = run_reply(&t, "192.0.2.200", 40000, "192.0.2.193", 443);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    let (verdict, steps) = only_reply(&a);
    for text in [
        "edge1/snat not translated",
        "edge1/session-commit reply of the device, no session",
        "edge1/acl-out/GigabitEthernet0/0/5 reply of the device, ACL edge1:acl:DENY-ALL not applied",
        "out/GigabitEthernet0/0/5 no link",
    ] {
        assert!(has(&steps, text), "{text}: {steps:#?}");
    }
    // The office port has no link, so the reply ends there.
    assert_eq!(verdict, VerdictKind::Unknown);
}

#[test]
fn each_route_table_retains_its_routes_after_compaction() {
    let t = twin();
    let mut populated = std::collections::BTreeSet::new();
    for f in t.functions() {
        let any: &dyn std::any::Any = f.as_ref();
        if let Some(rl) = any.downcast_ref::<rsim_functions::RouteLookup>() {
            for (vrf, fib) in &rl.tables {
                let live = match vrf.as_str() {
                    "BLUE" => "192.0.2.129/32",
                    "MGMT" | "RED" | "default" => "0.0.0.0/0",
                    other => panic!("unexpected VRF {other}"),
                };
                assert!(
                    fib.get_ref(&live.parse().unwrap()).is_some(),
                    "{vrf} {live} {} {:?}",
                    rl.meta.id,
                    fib.prefixes().collect::<Vec<_>>()
                );
                populated.insert(vrf.to_string());
                crate::compact_routes(fib);
            }
        }
    }
    assert_eq!(
        populated.into_iter().collect::<Vec<_>>(),
        ["BLUE", "MGMT", "RED", "default"]
    );
}

#[test]
fn the_route_table_gives_the_global_table_and_each_vrf() {
    let doc = iosxe::read_text(CONFIG);
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let st = iosxe::state::read(&sections(), &iosxe::names(&cfg));
    let rib = st.l3.rib.unwrap().unwrap();
    let vrfs: std::collections::BTreeSet<&str> = rib.paths.iter().map(|p| p.vrf.as_str()).collect();
    assert_eq!(
        vrfs.into_iter().collect::<Vec<_>>(),
        ["BLUE", "MGMT", "RED", "default"]
    );
    let in_vrf = |vrf: &str, prefix: &str| {
        rib.paths
            .iter()
            .filter(|p| p.vrf == vrf && p.prefix.to_string() == prefix)
            .collect::<Vec<_>>()
    };
    // The same default route in 3 tables, each in its own VRF.
    assert_eq!(
        in_vrf("default", "0.0.0.0/0")[0].gateway,
        Some(ip("198.51.100.1"))
    );
    assert_eq!(
        in_vrf("MGMT", "0.0.0.0/0")[0].gateway,
        Some(ip("203.0.113.1"))
    );
    let red = in_vrf("RED", "0.0.0.0/0");
    assert_eq!(red[0].other_vrf.as_deref(), Some("default"));
    // The second path of a route is on its own line.
    let ecmp = in_vrf("default", "198.51.100.128/25");
    assert_eq!(ecmp.len(), 2);
    let line = rib_line("S        198.51.100.128/25");
    assert_eq!(ecmp[1].span.first_line, line + 1);
    assert_eq!(ecmp[1].span.file.as_ref(), "edge1/rib");
    assert_eq!(
        in_vrf("BLUE", "198.51.100.32/28")[0].interface.as_deref(),
        Some("GigabitEthernet0/0/7")
    );
    let unread: Vec<(Option<&str>, Option<String>, u32)> = rib
        .unread
        .iter()
        .map(|u| {
            (
                u.vrf.as_deref(),
                u.prefix.map(|p| p.to_string()),
                u.span.first_line,
            )
        })
        .collect();
    assert_eq!(
        unread,
        [
            (
                Some("default"),
                Some("198.51.100.192/27".to_string()),
                rib_line("B        198.51.100.192/27")
            ),
            (Some("BLUE"), None, rib_line("% Route table")),
        ]
    );
    // The rows of the addresses of the router are not neighbours.
    let arp = st.l3.arp.unwrap().unwrap();
    assert_eq!(arp.len(), 4);
    assert!(arp.iter().all(|a| a.ip != ip("198.51.100.6")));
    let ifs = st.l3.interfaces.unwrap().unwrap();
    assert_eq!(ifs["GigabitEthernet0/0/6"].oper_up, Some(false));
    assert!(ifs["GigabitEthernet0/0/6"].admin_down);
    assert_eq!(ifs["GigabitEthernet0/0/1.100"].oper_up, Some(true));
}

#[test]
fn a_vrf_header_of_another_form_makes_its_routes_unknown_in_each_vrf() {
    let rib = RIB.replace("Routing Table: MGMT", "Routing Table:MGMT");
    let doc = iosxe::read_text(CONFIG);
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let st = iosxe::state::read(&with_section("rib", &rib), &iosxe::names(&cfg));
    let r = st.l3.rib.unwrap().unwrap();
    assert!(r.paths.iter().all(|p| p.vrf != "MGMT"));
    let line = rib_line("S*    0.0.0.0/0 [1/0] via 203.0.113.1");
    let u = r.unread.iter().find(|u| u.span.first_line == line).unwrap();
    assert_eq!(u.vrf, None);
    assert_eq!(
        u.prefix.map(|p| p.to_string()).as_deref(),
        Some("0.0.0.0/0")
    );
    // A route of a table whose VRF is not known makes the lookups of its
    // prefix unknown in each VRF, the global table too.
    let t = twin_with(with_section("rib", &rib));
    let (verdict, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/5",
        "192.0.2.200",
        "203.0.113.100",
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(
        has(&steps, "route 203.0.113.0/24 in VRF default, no next hop"),
        "{steps:#?}"
    );
}

#[test]
fn with_a_route_table_the_routing_is_irrelevant_and_each_handled_line_is_read() {
    let e = estate();
    let doc = iosxe::read_text(CONFIG);
    assert_eq!(
        e.coverage["edge1"],
        classify(
            &doc,
            &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc)))
        )
    );
    assert_eq!(e.unread["edge1"], Vec::<String>::new());

    use rsim_ingest::State::{Handled, Irrelevant};
    let table = iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc)));
    let cfg = iosxe::read(&doc, &table);
    for (scope, line) in [
        (
            "address-family ipv4",
            "network 192.0.2.0 mask 255.255.255.0",
        ),
        ("address-family ipv4 vrf RED", "redistribute connected"),
    ] {
        let expected = if scope == "address-family ipv4" {
            Handled
        } else {
            Irrelevant
        };
        assert_eq!(
            table.state(&["router bgp 64496", scope, line]),
            expected,
            "{scope}"
        );
        assert_eq!(
            table.state(&["router eigrp 1", scope, "network 192.0.2.0"]),
            Irrelevant,
            "{scope}"
        );
    }
    for (number, parent, command) in [
        (
            149,
            Some("interface GigabitEthernet0/0/1.200"),
            "ip vrf forwarding BLUE",
        ),
        (
            256,
            None,
            "ip route 0.0.0.0 0.0.0.0 198.51.100.1 name DEFAULT",
        ),
        (
            259,
            None,
            "ip route vrf RED 0.0.0.0 0.0.0.0 198.51.100.1 global",
        ),
        (260, None, "ip route vrf MGMT 0.0.0.0 0.0.0.0 203.0.113.1"),
        (
            282,
            Some("ip access-list extended WAN2-IN"),
            "20 permit tcp any host 203.0.113.20 eq 443",
        ),
    ] {
        let path = parent.into_iter().chain([command]).collect::<Vec<_>>();
        assert_eq!(
            std::str::from_utf8(CONFIG)
                .unwrap()
                .lines()
                .nth(number - 1)
                .unwrap()
                .trim(),
            command
        );
        assert_eq!(table.state(&path), Handled, "{path:?}");
        assert!(
            cfg.read.contains(&u32::try_from(number).unwrap()),
            "{path:?}"
        );
    }
}

#[test]
fn a_packet_follows_a_static_route_and_the_overload_rule_translates_its_source() {
    let t = twin();
    spans::assert_spans(&t);
    crate::binding_spans(
        &t,
        &[
            ("edge1/snat", "edge1/config", 251, 251),
            ("edge1/in/GigabitEthernet0/0/5", "edge1/config", 191, 195),
        ],
    );
    let a = run(
        &t,
        "GigabitEthernet0/0/5",
        "192.0.2.200",
        "198.51.100.77",
        443,
    );
    let (verdict, steps) = only(&a);
    for text in [
        "route 198.51.100.64/26 in VRF default via 198.51.100.5 on GigabitEthernet0/0/4",
        "snat translated to 203.0.113.32",
        "session-commit",
        "nexthop 198.51.100.5, 00:00:5e:00:53:05 on GigabitEthernet0/0/4",
        "out/GigabitEthernet0/0/4 no link",
    ] {
        assert!(has(&steps, text), "{text}: {steps:#?}");
    }
    // The order of Cisco IOS: the route lookup, then the NAT of the inside
    // source.
    let route = steps.iter().position(|s| s.starts_with("edge1/route "));
    let snat = steps.iter().position(|s| s.starts_with("edge1/snat "));
    assert!(route < snat, "{steps:#?}");
    assert_eq!(verdict, VerdictKind::Unknown);
    // Provenance: the ingress names the config stanza and the interface
    // state record, the route its line of the route table, and the next hop
    // its ARP row.
    let ingress = spans_of(&a, "edge1/in/GigabitEthernet0/0/5");
    assert!(
        ingress.contains(&"edge1/config:191-195".to_string()),
        "{ingress:?}"
    );
    assert!(ingress.iter().any(|s| s.starts_with("edge1/interfaces:")));
    let l = rib_line("S        198.51.100.64/26");
    assert!(spans_of(&a, "edge1/route").contains(&format!("edge1/rib:{l}-{l}")));
    assert!(spans_of(&a, "edge1/nexthop").contains(&"edge1/arp:7-7".to_string()));
    assert!(
        spans_of(&a, "edge1/snat")
            .iter()
            .any(|s| s.starts_with("edge1/config:251-")),
        "the line of the list rule"
    );
}

/// The office packet is marked on ingress before NAT, then filtered on
/// the WAN egress. Match the collected ACL as well as the configured one.
#[test]
fn an_attached_mark_sets_only_dscp_before_the_egress_acl() {
    use VerdictKind::{Deliver, Drop};
    use rsim_core::FieldValue::Known;
    let complete: Vec<u8> = (0..64).collect();
    let except_ef: Vec<u8> = (0..64).filter(|n| *n != 46).collect();
    for (binding, command, codes, expected, mark) in [
        (true, "ef", complete.as_slice(), Deliver, 46),
        (true, "ef", &complete[..63], Deliver, 46),
        (true, "ef", &[46][..], Deliver, 46),
        (true, "ef", except_ef.as_slice(), Drop, 46),
        (true, "ef", &[][..], Drop, 46),
        (true, "46", &[46][..], Deliver, 46),
        (true, "af31", &[26][..], Deliver, 26),
        (false, "ef", &[46][..], Drop, 7),
    ] {
        let mut config = config_with(
            " ip access-group WAN2-IN in\n",
            " ip access-group WAN2-IN in\n ip access-group CODES out\n",
        );
        if binding {
            config = config.replace(
                " description office users\n",
                " description office users\n service-policy input MARK\n",
            );
        }
        let mut rules = String::new();
        for code in codes {
            rules.push_str(&format!(
                " {} permit ip any any dscp {code}\n",
                10 * (u16::from(*code) + 1)
            ));
        }
        rules.push_str(" 700 deny ip any any\n");
        config = config.replace("ip access-list extended WAN2-IN\n",
            &format!("policy-map MARK\n class class-default\n  set dscp {command}\n!\nip access-list extended CODES\n{rules}!\nip access-list extended WAN2-IN\n"));
        let mut observed = sections();
        observed
            .get_mut("acls")
            .unwrap()
            .0
            .extend_from_slice(format!("\nExtended IP access list CODES\n{rules}").as_bytes());
        let t = linked_config(config.as_bytes(), &observed);
        let packet = header("192.0.2.200", 40000, "198.51.100.77", 443)
            .with_dscp(7)
            .with_ecn(3)
            .with_tcp_flags(2);
        let a = Executor::new(&t)
            .run(&Query::path(&t, &packet).with_ingress("edge1", "GigabitEthernet0/0/5"))
            .unwrap();
        let (kind, steps) = only(&a);
        assert_eq!(kind, expected, "{command} {steps:?}");
        let branch = a.branches().next().unwrap();
        let pair = branch.packets.witness().unwrap();
        assert_eq!(pair.original.dscp, Known(7));
        assert_eq!(pair.current.dscp, Known(mark));
        assert_eq!(pair.current.ecn, Known(3));
        if binding {
            let at = |line: &str| {
                u32::try_from(config.lines().position(|l| l == line).unwrap() + 1).unwrap()
            };
            let step = branch
                .steps
                .iter()
                .find(|step| step.function.as_str().contains("qos-in"))
                .unwrap();
            for expected_line in [
                at(" service-policy input MARK"),
                at(&format!("  set dscp {command}")),
            ] {
                assert!(
                    step.provenance
                        .iter()
                        .any(|span| span.first_line == expected_line
                            && span.file.as_ref() == "edge1/config"),
                    "{step:?}"
                );
            }
        } else {
            assert!(!has(&steps, "qos-in"));
        }
        let rule = if expected == Drop {
            " 700 deny ip any any".to_owned()
        } else {
            format!(
                " {} permit ip any any dscp {mark}",
                10 * (u16::from(mark) + 1)
            )
        };
        let acl = branch
            .steps
            .iter()
            .find(|step| step.function.as_str() == "edge1/acl-out/GigabitEthernet0/0/4")
            .unwrap();
        assert!(
            acl.provenance
                .contains(&SourceSpan::line("edge1/config", line_of(&config, &rule))),
            "{command} {codes:?} {acl:?}"
        );
        if expected == Drop {
            assert_eq!(acl.outcome, Outcome::Drop);
            assert!(has(&steps, "CODES/700"), "{steps:?}");
            assert!(a.replies.is_empty());
        } else {
            assert!(has(&steps, "deliver to server on eth1"), "{steps:?}");
            assert!(matches!(acl.outcome, Outcome::Forward(_)));
            restored_reply(&a, "192.0.2.200");
            let (_, reply) = only_reply(&a);
            assert!(
                has(&reply, "session-lookup session 0, reply, translated"),
                "{reply:?}"
            );
            assert!(has(&reply, "nexthop 192.0.2.200"), "{reply:?}");
        }
    }
}

#[test]
fn class_order_and_a_second_write_use_the_current_dscp() {
    use rsim_core::FieldValue::Known;
    let config = config_with(
        " description office users\n",
        " description office users\n service-policy input FIRST\n",
    )
    .replace(
        " ip access-group WAN2-IN in\n",
        " ip access-group WAN2-IN in\n service-policy output SECOND\n",
    )
    .replace(
        "ip access-list extended WAN2-IN\n",
        "policy-map FIRST
 class GREEN
  set dscp af31
 class class-default
  set dscp cs1
!
class-map match-any GREEN
 match dscp 7 11
!
policy-map SECOND
 class PRIORITY
  set dscp ef
 class class-default
  fair-queue
!
class-map match-all PRIORITY
 match ip precedence 3
!
ip access-list extended WAN2-IN
",
    );
    let t = linked_config(config.as_bytes(), &sections());
    for (initial, first, last) in [(7, 26, 46), (11, 26, 46), (12, 8, 8)] {
        let request = header("192.0.2.200", 40000, "198.51.100.77", 443)
            .with_dscp(initial)
            .with_ecn(2);
        let a = Executor::new(&t)
            .run(&Query::path(&t, &request).with_ingress("edge1", "GigabitEthernet0/0/5"))
            .unwrap();
        assert_eq!(only(&a).0, VerdictKind::Deliver);
        let branch = a.branches().next().unwrap();
        let marks: Vec<_> = branch
            .steps
            .iter()
            .filter(|s| s.function.as_str().contains("qos-"))
            .map(|s| s.output.witness().unwrap().current.dscp)
            .collect();
        assert_eq!(marks, [Known(first), Known(last)]);
        let pair = branch.packets.witness().unwrap();
        assert_eq!(pair.original.dscp, Known(initial));
        assert_eq!(pair.current.ecn, Known(2));
        assert_eq!(pair.current.dscp, Known(last));
    }
}

#[test]
fn the_reply_of_the_overload_rule_comes_back_through_the_session() {
    let t = linked();
    let a = run_reply(&t, "192.0.2.200", 40000, "198.51.100.77", 443);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(&steps, "snat translated to 203.0.113.32"));
    assert!(has(&steps, "deliver to server on eth1"));
    let (verdict, steps) = only_reply(&a);
    for text in [
        "acl-in/GigabitEthernet0/0/4 permitted, ACL edge1:acl:WAN2-IN rule WAN2-IN/40",
        "session-lookup session 0, reply, translated",
        "route 192.0.2.192/27 in VRF default connected on GigabitEthernet0/0/5",
        "nexthop 192.0.2.200, 00:00:5e:00:53:c8 on GigabitEthernet0/0/5",
        "out/GigabitEthernet0/0/5 no link",
    ] {
        assert!(has(&steps, text), "{text}: {steps:#?}");
    }
    // The office port has no link, so the reply ends there.
    assert_eq!(verdict, VerdictKind::Unknown);

    restored_reply(&a, "192.0.2.200");
}

#[test]
fn the_static_rule_translates_both_ways() {
    // Inside to outside, and the reply through the session.
    let t = linked();
    let a = run_reply(&t, "192.0.2.220", 40000, "198.51.100.77", 443);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(&steps, "snat translated to 203.0.113.20"));
    restored_reply(&a, "192.0.2.220");
    crate::assert_tcp_translation(
        &a,
        "edge1/snat",
        header("192.0.2.220", 40000, "198.51.100.77", 443),
        header("203.0.113.20", 40000, "198.51.100.77", 443),
    );
    let (_, steps) = only_reply(&a);
    assert!(has(&steps, "rule WAN2-IN/30"), "{steps:#?}");
    assert!(has(&steps, "session-lookup session 0, reply, translated"));
    assert!(has(&steps, "nexthop 192.0.2.220,"));
    // Outside to inside: the NAT of the outside destination comes before
    // the route lookup.
    let t = twin();
    let inbound = run(
        &t,
        "GigabitEthernet0/0/4",
        "198.51.100.77",
        "203.0.113.20",
        443,
    );
    let (_, steps) = only(&inbound);
    for step in ["edge1/dnat", "edge1/route"] {
        crate::assert_tcp_translation(
            &inbound,
            step,
            header("198.51.100.77", 40000, "203.0.113.20", 443),
            header("198.51.100.77", 40000, "192.0.2.220", 443),
        );
    }
    let dnat = steps
        .iter()
        .position(|s| s.contains("dnat translated to 192.0.2.220"));
    let route = steps.iter().position(|s| {
        s.contains("route 192.0.2.192/27 in VRF default connected on GigabitEthernet0/0/5")
    });
    assert!(
        dnat.is_some() && route.is_some() && dnat < route,
        "{steps:#?}"
    );
    assert!(has(&steps, "nexthop 192.0.2.220,"));
    // The rule applies only on an outside interface.
    let (_, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/5",
        "192.0.2.200",
        "203.0.113.20",
        443,
    ));
    assert!(has(&steps, "dnat not translated"), "{steps:#?}");
}

#[test]
fn the_input_acl_denies_one_flow() {
    let t = twin();
    let (verdict, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/4",
        "198.51.100.77",
        "203.0.113.20",
        22,
    ));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(
        &steps,
        "acl-in/GigabitEthernet0/0/4 denied, ACL edge1:acl:WAN2-IN rule WAN2-IN/10"
    ));
    // Another packet matches no entry and meets the implicit deny.
    let (verdict, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/4",
        "198.51.100.77",
        "192.0.2.200",
        443,
    ));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(!has(&steps, "edge1/route"));

    assert!(
        has(
            &steps,
            "acl-in/GigabitEthernet0/0/4 denied, ACL edge1:acl:WAN2-IN default action"
        ),
        "{steps:?}"
    );
    assert!(!has(&steps, "edge1/dnat"));
    let https = run(
        &t,
        "GigabitEthernet0/0/4",
        "198.51.100.77",
        "203.0.113.20",
        443,
    );
    let (_, steps) = only(&https);
    assert!(has(
        &steps,
        "permitted, ACL edge1:acl:WAN2-IN rule WAN2-IN/20"
    ));
    assert!(has(&steps, "dnat translated to 192.0.2.220"));
}

#[test]
fn the_extendable_static_rule_makes_only_its_packets_unknown() {
    let t = twin();
    let (verdict, steps) = only(&run_from(
        &t,
        "GigabitEthernet0/0/5",
        "192.0.2.10",
        443,
        "198.51.100.77",
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(&steps, "edge1/snat"), "{steps:#?}");
    assert!(!has(&steps, "edge1/nexthop"));
    // Another source port of the same host is not a packet of the rule.
    let (_, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/5",
        "192.0.2.10",
        "198.51.100.77",
        443,
    ));
    assert!(has(&steps, "snat translated to 203.0.113.32"), "{steps:#?}");
    assert!(estate().notes["edge1"].iter().any(|n| n
        == "static 192.0.2.10 to 198.51.100.2: extendable not lowered, packets the rule can translate unknown"));
}

#[test]
fn a_selected_null0_path_and_a_forward_path_are_two_choices() {
    let second = "                           [1/0] via 198.51.100.5";
    let rib = RIB.replace(
        second,
        "S        198.51.100.128/25 is directly connected, Null0",
    );
    assert_ne!(rib, RIB);
    let t = twin_with(with_section("rib", &rib));
    let a = run(
        &t,
        "GigabitEthernet0/0/5",
        "192.0.2.200",
        "198.51.100.130",
        443,
    );
    check_parallel_routes(&a, true);
    assert_eq!(a.summary.len(), 1);
    assert_eq!(
        a.summary[0].summary,
        rsim_engine::Summary::DependsOnPath([VerdictKind::Drop, VerdictKind::Unknown].into())
    );
}

fn check_parallel_routes(a: &Answer, discard: bool) {
    let paths = show(a);
    assert_eq!(paths.len(), 2, "{paths:?}");
    let mut indexes = BTreeMap::new();
    for (branch, (kind, steps)) in a.branches().zip(&paths) {
        let alternatives = branch
            .steps
            .iter()
            .filter_map(|s| s.alternative.as_ref())
            .collect::<Vec<_>>();
        let [choice] = alternatives.as_slice() else {
            panic!("{steps:?}")
        };
        assert_eq!(choice.count, 2);
        let last = branch.steps.last().unwrap();
        let (key, expected, function, code) =
            if has(steps, "via 198.51.100.1 on GigabitEthernet0/0/0") {
                (
                    "wan1",
                    VerdictKind::Unknown,
                    "edge1/acl-out/GigabitEthernet0/0/0",
                    ReasonCode::UnhandledStanza,
                )
            } else if discard {
                assert!(has(steps, "discard route 198.51.100.128/25"), "{steps:?}");
                (
                    "other",
                    VerdictKind::Drop,
                    "edge1/route",
                    ReasonCode::NullRoute,
                )
            } else {
                assert!(
                    has(steps, "via 198.51.100.5 on GigabitEthernet0/0/4"),
                    "{steps:?}"
                );
                assert!(has(steps, "nexthop 198.51.100.5"), "{steps:?}");
                (
                    "other",
                    VerdictKind::Unknown,
                    "edge1/out/GigabitEthernet0/0/4",
                    ReasonCode::NoLink,
                )
            };
        assert_eq!(
            (*kind, last.function.as_str(), last.reason.code),
            (expected, function, code),
            "{steps:?}"
        );
        assert!(indexes.insert(key, choice.index).is_none());
    }
    assert_eq!(indexes, BTreeMap::from([("wan1", 0), ("other", 1)]));
}

#[test]
fn equal_cost_paths_are_a_forwarding_choice() {
    let t = twin();
    let a = run(
        &t,
        "GigabitEthernet0/0/5",
        "192.0.2.200",
        "198.51.100.130",
        443,
    );
    check_parallel_routes(&a, false);
}

#[test]
fn an_unread_route_line_makes_its_prefix_unknown() {
    let t = twin();
    let a = run(
        &t,
        "GigabitEthernet0/0/5",
        "192.0.2.200",
        "198.51.100.200",
        443,
    );
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(
        &steps,
        "route 198.51.100.192/27 in VRF default, no next hop"
    ));
    let l = rib_line("B        198.51.100.192/27");
    assert_eq!(
        spans_of(&a, "edge1/route"),
        ["edge1/config:1-1".to_string(), format!("edge1/rib:{l}-{l}")]
    );
    let notes = &estate().notes["edge1"];
    assert!(notes.contains(&format!(
        "route 198.51.100.192/27 in VRF default, edge1/rib line {l} not read: B        198.51.100.192/27 [20/0] via 2001:db8::9, 1d00h"
    )));
}

#[test]
fn an_unread_line_with_no_prefix_makes_the_vrf_unknown() {
    let t = twin();
    let a = run(
        &t,
        "GigabitEthernet0/0/7",
        "198.51.100.40",
        "198.51.100.34",
        443,
    );
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(
        has(
            &steps,
            "route 0.0.0.0/0 in VRF BLUE, collected route or address rows not read"
        ),
        "{steps:#?}"
    );
    let l = rib_line("% Route table");
    assert_eq!(
        spans_of(&a, "edge1/route"),
        ["edge1/config:1-1".to_string(), format!("edge1/rib:{l}-{l}")]
    );
    // An address of the router is still local.
    let (verdict, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/7",
        "198.51.100.40",
        "198.51.100.33",
        22,
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
}

#[test]
fn a_catalyst_9300_checks_the_directed_broadcast_before_arp() {
    let lookup = |len, option: &str, host: &str, arp| {
        let mask = match len {
            22 => "255.255.252.0",
            23 => "255.255.254.0",
            31 => "255.255.255.254",
            _ => unreachable!(),
        };
        let config = format!(
            "hostname edge1
ip routing
interface GigabitEthernet1/0/1
 no switchport
 ip address 192.0.2.1 255.255.255.0
 no shutdown
!
interface GigabitEthernet1/0/2
 no switchport
 ip address 198.18.0.1 {mask}
 {option}
 no shutdown
!
end
"
        );
        let version = "Cisco IOS Software [IOSXE], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.14.1, RELEASE SOFTWARE (fc3)\nCisco C9300-24T (X86) processor with 4096K bytes of memory.\n";
        let rib = format!(
            "Gateway of last resort is not set\n\nC        192.0.2.0/24 is directly connected, GigabitEthernet1/0/1\nL        192.0.2.1/32 is directly connected, GigabitEthernet1/0/1\nC        198.18.0.0/{len} is directly connected, GigabitEthernet1/0/2\nL        198.18.0.1/32 is directly connected, GigabitEthernet1/0/2\n"
        );
        let mut interfaces = String::new();
        for (port, addr) in [(1, "192.0.2.1/24".into()), (2, format!("198.18.0.1/{len}"))] {
            interfaces += &format!(
                "GigabitEthernet1/0/{port} is up, line protocol is up (connected)\n  Hardware is Gigabit Ethernet, address is 0000.5e00.531{port} (bia 0000.5e00.531{port})\n  Internet address is {addr}\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set\n"
            );
        }
        let mut sections = Sections::from([
            (
                "version".into(),
                (version.as_bytes().to_vec(), "edge1/version".into()),
            ),
            (
                "interfaces".into(),
                (interfaces.into_bytes(), "edge1/interfaces".into()),
            ),
            (
                "rib_global".into(),
                (rib.into_bytes(), "edge1/rib_global".into()),
            ),
        ]);
        if arp {
            sections.insert("arp".into(), (format!("Protocol  Address          Age (min)  Hardware Addr   Type   Interface\nInternet  {host}   1   0000.5e00.5380  ARPA   GigabitEthernet1/0/2\n").into_bytes(), "edge1/arp".into()));
        }
        let twin = assemble(vec![Input::Iosxe {
            name: "edge1".into(),
            config: config.into_bytes(),
            file: "edge1/config".into(),
            collected: Collected::default(),
            sections,
        }])
        .builder
        .build()
        .unwrap();
        run(&twin, "GigabitEthernet1/0/1", "192.0.2.10", host, 443)
    };
    for arp in [false, true] {
        let result = lookup(23, "", "198.18.1.255", arp);
        assert_eq!(result.branch_count(), 1);
        let branch = result.branches().next().unwrap();
        assert_eq!(
            branch.verdict.kind(),
            VerdictKind::Drop,
            "{:?}",
            show(&result)
        );
        assert!(branch.steps.iter().any(|s| {
            s.reason.detail.contains("directed broadcast")
                && s.provenance
                    .iter()
                    .any(|span| span.file.as_ref() == "edge1/version")
        }));
    }
    for (len, dst) in [
        (22, "198.18.1.255"),
        (23, "198.18.1.254"),
        (31, "198.18.0.0"),
    ] {
        let result = lookup(len, "", dst, false);
        assert_eq!(
            result.branches().next().unwrap().verdict.kind(),
            VerdictKind::Unknown
        );
        assert!(
            result
                .branches()
                .next()
                .unwrap()
                .steps
                .iter()
                .any(|s| s.reason.detail.contains("ARP table"))
        );
    }
    let local = lookup(31, "", "198.18.0.1", false);
    assert_eq!(local.verdict().unwrap().kind(), VerdictKind::Deliver);
    let filtered = lookup(23, "ip directed-broadcast 10", "198.18.1.255", true);
    assert_eq!(filtered.verdict().unwrap().kind(), VerdictKind::Unknown);
    assert!(
        filtered
            .branches()
            .next()
            .unwrap()
            .steps
            .iter()
            .any(|s| s.reason.detail.contains("directed broadcast filter"))
    );
    let enabled = lookup(23, "ip directed-broadcast", "198.18.1.255", false);
    assert!(
        enabled
            .branches()
            .next()
            .unwrap()
            .steps
            .iter()
            .any(|s| s.reason.detail.contains("physical broadcast")),
        "{:?}",
        show(&enabled)
    );
}

#[test]
fn a_next_hop_in_a_vrf_is_unknown_because_its_arp_table_is_not_collected() {
    let t = twin();
    for dst in ["203.0.113.60", "192.0.2.77"] {
        let (verdict, steps) = only(&run(&t, "GigabitEthernet0", "203.0.113.50", dst, 443));
        assert_eq!(verdict, VerdictKind::Unknown);
        assert!(has(&steps, "in VRF MGMT"), "{steps:#?}");
        assert!(
            has(&steps, "ARP table of VRF MGMT not collected"),
            "{steps:#?}"
        );
        assert!(!has(&steps, "edge1/nexthop"));
    }
}

#[test]
fn the_unhandled_lines_of_an_interface_make_its_packets_unknown() {
    let t = twin();
    // In: the zone-member line of the WAN port.
    let (verdict, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/0",
        "198.51.100.1",
        "198.51.100.2",
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(&steps, "acl-in/GigabitEthernet0/0/0"), "{steps:#?}");
    assert!(has(&steps, "zone-member security OUTSIDE"), "{steps:?}");
    assert!(!has(&steps, "edge1/route"));
    // Out: the default route leaves on that port.
    let (verdict, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/5",
        "192.0.2.200",
        "203.0.113.100",
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(&steps, "acl-out/GigabitEthernet0/0/0"), "{steps:#?}");
    assert!(has(&steps, "zone-member security OUTSIDE"), "{steps:?}");
    assert_office_route(&lan(&t));
    let notes = &estate().notes["edge1"];
    for n in [
        "GigabitEthernet0/0/0: options not lowered: zone-member security OUTSIDE, crypto map VPN, ip verify unicast source reachable-via rx",
        "GigabitEthernet0/0/1.100: options not lowered: standby 1 track 1 decrement 20, zone-member security INSIDE, ip nat inside in VRF RED",
        "GigabitEthernet0/0/1.200: options not lowered: ip policy route-map PBR-BLUE",
        "route 0.0.0.0/0 in VRF RED, next hop in VRF default not lowered",
        "static route 0.0.0.0/0 via 198.51.100.9 in VRF default, no such static path in the route table",
        "IPv6 unicast forwarding disabled, local addresses still apply",
    ] {
        assert!(notes.iter().any(|x| x == n), "{n} is not in {notes:#?}");
    }
}

#[test]
fn a_shut_interface_and_an_interface_with_no_address_are_not_lowered() {
    let doc = iosxe::read_text(CONFIG);
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let (low, _) = iosxe::lower(
        "edge1",
        "edge1/config".into(),
        &iosxe::profile(),
        &cfg,
        &sections(),
        &External::default(),
    );
    let ids: Vec<String> = low.functions.iter().map(|f| f.id().to_string()).collect();
    let expected = [
        "Loopback0",
        "GigabitEthernet0/0/0",
        "GigabitEthernet0/0/1.100",
        "GigabitEthernet0/0/1.200",
        "GigabitEthernet0/0/3",
        "GigabitEthernet0/0/4",
        "GigabitEthernet0/0/5",
        "GigabitEthernet0/0/7",
        "Tunnel10",
        "GigabitEthernet0",
    ];
    let mut actual = ids
        .iter()
        .filter_map(|id| id.strip_prefix("edge1/in/"))
        .collect::<Vec<_>>();
    let mut wanted = expected;
    wanted.sort_unstable();
    actual.sort_unstable();
    assert_eq!(actual, wanted);
    for i in [
        "GigabitEthernet0/0/1",
        "GigabitEthernet0/0/2",
        "GigabitEthernet0/0/6",
    ] {
        assert!(!ids.contains(&format!("edge1/in/{i}")), "{i}");
    }
}

#[test]
fn the_access_lists_of_the_section_are_a_cross_check() {
    let notes = &estate().notes["edge1"];
    assert!(!notes.iter().any(|n| n.starts_with("ACL ")), "{notes:#?}");
    let acls =
        String::from_utf8(sections()["acls"].0.clone()).unwrap() + "    50 permit icmp any any\n";
    let notes = &estate_with(with_section("acls", &acls)).notes["edge1"];
    assert!(
        notes
            .iter()
            .any(|n| n == "ACL WAN2-IN differs in entry. The simulation uses the configuration."),
        "{notes:#?}"
    );
    // The config decides: the entry is not lowered.
    let t = twin_with(with_section("acls", &acls));
    let (verdict, _) = only(&run(
        &t,
        "GigabitEthernet0/0/4",
        "198.51.100.77",
        "203.0.113.20",
        22,
    ));
    assert_eq!(verdict, VerdictKind::Drop);

    let mut echo = Header::request(
        ip("198.51.100.77"),
        ip("203.0.113.20"),
        rsim_core::PROTO_ICMP,
    );
    echo.icmp_type = rsim_core::FieldValue::Known(8);
    echo.icmp_code = rsim_core::FieldValue::Known(0);
    let answer = Executor::new(&t)
        .run(
            &Query::path(&t, &echo)
                .with_ingress("edge1", "GigabitEthernet0/0/4")
                .without_reply(),
        )
        .unwrap();
    let denial = terminal(
        &answer,
        VerdictKind::Drop,
        "edge1/acl-in/GigabitEthernet0/0/4",
        ReasonCode::Denied,
    );
    assert!(denial.reason.detail.contains("WAN2-IN default action"));
    let compared = denial.reason.acl.as_ref().unwrap();
    assert_eq!((compared.configured, compared.observed), ("deny", "permit"));
    assert!(
        denial.provenance.contains(&SourceSpan::line(
            "edge1/acls",
            line_of(&acls, "    50 permit icmp any any")
        )),
        "{denial:?}"
    );
}

#[test]
fn without_sections_each_route_lookup_is_unknown() {
    let t = twin_with(BTreeMap::new());
    let (verdict, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/5",
        "192.0.2.200",
        "198.51.100.77",
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(
        &steps,
        "route 0.0.0.0/0 in VRF default, vrf route table not collected"
    ));
    let e = estate_with(BTreeMap::new());
    let doc = iosxe::read_text(CONFIG);
    assert_eq!(
        e.coverage["edge1"],
        classify(
            &doc,
            &iosxe::table(&RouteTables::uniform(false, iosxe::dynamic_vrfs(&doc)))
        )
    );
}

#[test]
fn two_builds_give_the_same_answers() {
    let (a, b) = (twin(), twin());
    for dst in ["198.51.100.130", "198.51.100.200", "198.51.100.77"] {
        let q = |t: &Twin| run(t, "GigabitEthernet0/0/5", "192.0.2.200", dst, 443);
        delta::same_answer_without_replies(&q(&a), &q(&b));
    }
    assert_eq!(estate().notes, estate().notes);

    let reply = |t: &Twin| run_reply(t, "192.0.2.200", 40000, "198.51.100.77", 443);
    delta::same_answer(&reply(&linked()), &reply(&linked()));
}

#[test]
fn the_section_of_the_global_table_gives_the_default_vrf() {
    let doc = iosxe::read_text(CONFIG);
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let global = "Gateway of last resort is 198.51.100.5 to network 0.0.0.0\n\nS*    0.0.0.0/0 [1/0] via 198.51.100.5\nC        198.51.100.4/30 is directly connected, GigabitEthernet0/0/4\n";
    let st = iosxe::state::read(&with_section("rib_global", global), &iosxe::names(&cfg));
    let rib = st.l3.rib.unwrap().unwrap();
    let default: Vec<String> = rib
        .paths
        .iter()
        .filter(|p| p.vrf == "default")
        .map(|p| format!("{} {:?}", p.prefix, p.gateway))
        .collect();
    assert_eq!(
        default,
        ["0.0.0.0/0 Some(198.51.100.5)", "198.51.100.4/30 None"]
    );
    assert!(rib.paths.iter().any(|p| p.vrf == "RED"));
    assert!(rib.paths.iter().any(|p| p.vrf == "BLUE"));
    // The unread line of the global part of `vrf *` is not in the result.
    assert!(
        rib.unread
            .iter()
            .all(|u| u.vrf.as_deref() != Some("default"))
    );
    assert!(
        rib.paths
            .iter()
            .all(|p| p.vrf != "default" || p.span.file.as_ref() == "edge1/rib_global")
    );
    // Without the section, the global table is the first table of `vrf *`.
    let rib = iosxe::state::read(&sections(), &iosxe::names(&cfg))
        .l3
        .rib
        .unwrap()
        .unwrap();
    assert!(
        rib.paths
            .iter()
            .any(|p| p.vrf == "default" && p.prefix.to_string() == "198.51.100.128/25")
    );
}

/// The section `arp_vrfs` with the ARP table of VRF MGMT and a failed
/// command of VRF RED.
const ARP_VRFS: &str = "VRF: MGMT
Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  203.0.113.1             4   0000.5e00.53f1  ARPA   GigabitEthernet0
Internet  203.0.113.10            -   0000.5e00.53f0  ARPA   GigabitEthernet0
Internet  203.0.113.60            9   0000.5e00.53f6  ARPA   GigabitEthernet0
VRF: RED failed
";

#[test]
fn with_the_arp_of_the_vrfs_a_next_hop_in_a_vrf_resolves() {
    let t = twin_with(with_section("arp_vrfs", ARP_VRFS));
    // The port has no link, so the egress gives `Unknown` after the next
    // hop resolves.
    for (dst, hop, hop_line) in [
        ("203.0.113.60", "203.0.113.60, 00:00:5e:00:53:f6", 5),
        ("192.0.2.77", "203.0.113.1, 00:00:5e:00:53:f1", 3),
    ] {
        let a = run(&t, "GigabitEthernet0", "203.0.113.50", dst, 443);
        let (_, steps) = only(&a);
        assert!(has(&steps, &format!("edge1/nexthop {hop}")), "{steps:#?}");
        assert!(has(&steps, "edge1/out/GigabitEthernet0"), "{steps:#?}");
        assert!(!has(&steps, "edge1/arp/MGMT"), "{steps:#?}");
        // The provenance is the line of the row in the combined section.
        let spans = spans_of(&a, "edge1/nexthop");
        assert!(
            spans.contains(&format!("edge1/arp_vrfs:{hop_line}-{hop_line}")),
            "{dst}: {spans:?}"
        );
    }
}

#[test]
fn a_failed_or_missing_vrf_of_the_arp_section_keeps_its_next_hops_unknown() {
    let missing = ARP_VRFS.replace("VRF: MGMT", "VRF: OTHER");
    for (text, why) in [
        (
            "VRF: MGMT failed\n".to_string(),
            "ARP table command of VRF MGMT failed",
        ),
        (missing, "no ARP table of VRF MGMT in the section arp_vrfs"),
        (
            "Internet  203.0.113.1  4  0000.5e00.53f1  ARPA  GigabitEthernet0\n".to_string(),
            "section arp_vrfs not read",
        ),
    ] {
        let t = twin_with(with_section("arp_vrfs", &text));
        let (verdict, steps) = only(&run(
            &t,
            "GigabitEthernet0",
            "203.0.113.50",
            "192.0.2.77",
            443,
        ));
        assert_eq!(verdict, VerdictKind::Unknown, "{why}: {steps:#?}");
        assert!(has(&steps, why), "{why}: {steps:#?}");
        assert!(!has(&steps, "edge1/nexthop"), "{steps:#?}");
    }
}

/// The running config of edge1 with one text replaced.
fn config_with(from: &str, to: &str) -> String {
    let text = String::from_utf8(CONFIG.to_vec()).unwrap();
    assert!(text.contains(from), "{from}");
    text.replacen(from, to, 1)
}

fn twin_of_config(config: &str) -> Twin {
    twin_with_config_and_sections(config, sections())
}

fn twin_with_config_and_sections(config: &str, observed: Sections) -> Twin {
    assemble(vec![Input::Iosxe {
        name: "edge1".into(),
        config: config.as_bytes().to_vec(),
        file: "edge1/config".into(),
        collected: Collected::default(),
        sections: observed,
    }])
    .builder
    .build()
    .expect("the twin builds")
}

#[test]
fn an_ip_nat_line_that_is_not_lowered_makes_the_nat_unknown() {
    let config = config_with(
        "ip nat translation timeout 3600\n",
        "ip nat outside source static 198.51.100.77 192.0.2.5\nip nat translation timeout 3600\n",
    );
    let t = twin_of_config(&config);
    // Outside to inside: the static inside rule matches, and the outside
    // rule can translate the source of the same packet.
    let from_outside = run(
        &t,
        "GigabitEthernet0/0/4",
        "198.51.100.77",
        "203.0.113.20",
        443,
    );
    outside_rule(&from_outside, "edge1/dnat", &config);
    assert!(!has(&only(&from_outside).1, "dnat translated"));
    let from_inside = lan(&t);
    outside_rule(&from_inside, "edge1/snat", &config);
    blue_local(&t);
    let (_, steps) = only(&from_inside);
    assert!(!has(&steps, "snat translated"), "{steps:#?}");
}

#[test]
fn a_line_of_a_parent_port_that_is_not_lowered_makes_its_sub_interfaces_unknown() {
    let config = config_with(
        " description LAN trunk\n no ip address\n",
        " description LAN trunk\n no ip address\n mpls ip\n",
    );
    let e = assemble(vec![Input::Iosxe {
        name: "edge1".into(),
        config: config.as_bytes().to_vec(),
        file: "edge1/config".into(),
        collected: Collected::default(),
        sections: sections(),
    }]);
    let n = "GigabitEthernet0/0/1.200: options not lowered: ip policy route-map PBR-BLUE, GigabitEthernet0/0/1: mpls ip";
    assert!(
        e.notes["edge1"].iter().any(|x| x == n),
        "{:#?}",
        e.notes["edge1"]
    );

    let isolated = config.replace(" ip policy route-map PBR-BLUE\n", "");
    let probe = |t: &Twin| {
        run(
            t,
            "GigabitEthernet0/0/1.200",
            "192.0.2.140",
            "192.0.2.129",
            443,
        )
    };
    let t = twin_of_config(&isolated);
    let blocked = probe(&t);
    let last = terminal(
        &blocked,
        VerdictKind::Unknown,
        "edge1/acl-in/GigabitEthernet0/0/1.200",
        ReasonCode::UnhandledStanza,
    );
    assert!(
        last.reason.detail.contains("GigabitEthernet0/0/1: mpls ip"),
        "{last:?}"
    );
    assert_eq!(
        only(&probe(&twin_of_config(&isolated.replace(" mpls ip\n", "")))).0,
        VerdictKind::Deliver
    );
    assert_office_route(&lan(&t));
}

#[test]
fn the_qos_policy_of_a_parent_port_applies_to_its_sub_interfaces() {
    let config = config_with(
        " description LAN trunk\n no ip address\n",
        " description LAN trunk\n no ip address\n service-policy output PARENT-SHAPER\n",
    );
    let doc = iosxe::read_text(config.as_bytes());
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let (low, _) = iosxe::lower(
        "edge1",
        "edge1/config".into(),
        &iosxe::profile(),
        &cfg,
        &sections(),
        &External::default(),
    );
    let line = config
        .lines()
        .position(|l| l == " service-policy output PARENT-SHAPER")
        .unwrap()
        + 1;
    let arena = rsim_core::SetArena::standalone();
    let packet = PacketSet::single(
        &arena,
        &header("198.51.100.40", 40000, "192.0.2.140", 443)
            .with_dscp(46)
            .with_ecn(3),
    );
    for sub in ["GigabitEthernet0/0/1.100", "GigabitEthernet0/0/1.200"] {
        let id = format!("edge1/qos-out/{sub}");
        let f = low
            .functions
            .iter()
            .find(|f| f.id().as_str() == id)
            .unwrap_or_else(|| panic!("no {id}"));
        let spans: Vec<String> = f
            .provenance()
            .iter()
            .map(|s| format!("{}:{}", s.file, s.first_line))
            .collect();
        assert!(
            spans.contains(&format!("edge1/config:{line}")),
            "{id}: {spans:?}"
        );
        let results = f.apply(
            &packet,
            &rsim_core::Context::default(),
            &rsim_core::FlowState::new(),
        );
        let [result] = results.as_slice() else {
            panic!("{id} {results:?}")
        };
        assert!(
            matches!(result.outcome, Outcome::Forward(_)),
            "{id} {result:?}"
        );
        assert_eq!(result.packets.project_original(), packet);
        let pair = result.packets.witness().unwrap();
        assert_eq!(
            (pair.current.dscp, pair.current.ecn),
            (
                rsim_core::FieldValue::Unknown,
                rsim_core::FieldValue::Unknown
            )
        );
        assert_eq!(result.ctx.queue, rsim_core::Attr::Unknown);
        assert!(
            result.reason.detail.contains("PARENT-SHAPER"),
            "{id} {result:?}"
        );
    }

    assert!(
        !low.functions
            .iter()
            .any(|f| f.id().as_str() == "edge1/qos-out/GigabitEthernet0/0/5")
    );
    let peer = lan(&twin_of_config(&config));
    assert_office_route(&peer);
    assert!(!has(&only(&peer).1, "PARENT-SHAPER"));
}

/// The kind name of each route of the route lookups of edge1 in a VRF.
fn kinds(t: &Twin, vrf: &str) -> BTreeMap<String, &'static str> {
    let mut out = BTreeMap::new();
    for f in t.functions() {
        let any: &dyn std::any::Any = f.as_ref();
        let Some(rl) = any.downcast_ref::<RouteLookup>() else {
            continue;
        };
        if let Some(fib) = rl.tables.get(&VrfId::new(vrf)) {
            for (p, r) in fib.entries() {
                out.insert(p.to_string(), r.kind.name());
            }
        }
    }
    out
}

#[test]
fn a_learned_route_keeps_its_protocol() {
    let k = kinds(&twin(), "default");
    assert_eq!(k["198.51.100.16/29"], "ospf");
    assert_eq!(k["198.51.100.24/29"], "bgp");
    assert_eq!(k["0.0.0.0/0"], "static");
    assert_eq!(k["198.51.100.0/30"], "connected");
    let (_, steps) = only(&run(
        &twin(),
        "GigabitEthernet0/0/5",
        "192.0.2.200",
        "198.51.100.25",
        443,
    ));
    assert!(
        has(
            &steps,
            "route 198.51.100.24/29 (bgp) in VRF default via 198.51.100.1 on GigabitEthernet0/0/0"
        ),
        "{steps:#?}"
    );
}

#[test]
fn a_vrf_with_a_dynamic_protocol_and_no_printed_table_is_unknown_outside_its_routes() {
    let printed = with_section(
        "rib",
        include_str!("../fixtures/iosxe/rib-vrf-not-printed.txt"),
    );
    let t = twin_with(printed.clone());
    let a = run(
        &t,
        "GigabitEthernet0/0/7",
        "198.51.100.40",
        "203.0.113.50",
        443,
    );
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(
        has(
            &steps,
            "route 0.0.0.0/0 in VRF BLUE, vrf route table not collected"
        ),
        "{steps:#?}"
    );
    let doc = iosxe::read_text(CONFIG);
    let rd = doc
        .root
        .get("ip vrf BLUE")
        .and_then(|v| v.get("rd 64496:200"))
        .unwrap()
        .first_line;
    assert!(
        spans_of(&a, "edge1/route").contains(&format!("edge1/config:{rd}-{rd}")),
        "{:?}",
        spans_of(&a, "edge1/route")
    );
    assert_eq!(kinds(&t, "RED")["192.0.2.64/26"], "connected");
    assert_eq!(kinds(&t, "RED")["0.0.0.0/0"], "static");

    let full = estate().coverage["edge1"].clone();
    let partial = estate_with(printed).coverage["edge1"].clone();
    for blue in ["ip vrf */rd ..", "ip vrf */route-target .."] {
        assert!(!full.unhandled.contains_key(blue), "{full:#?}");
        assert!(partial.unhandled.contains_key(blue), "{partial:#?}");
    }
    assert!(!partial.unhandled.contains_key("vrf definition */rd .."));
    assert!(!partial.unhandled.contains_key("router bgp .."));
}

/// The functions, reasons and provenance of the steps of the one branch.
fn provenance(a: &Answer) -> Vec<String> {
    a.branches()
        .next()
        .unwrap()
        .steps
        .iter()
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

/// The scenario of the fixture with the layers.
fn layered(
    hashes: &rsim_ingest::estate::SectionHashes,
    layers: &[Layer],
) -> Result<Estate, String> {
    assemble_scenario(
        vec![Input::Iosxe {
            name: "edge1".into(),
            config: CONFIG.to_vec(),
            file: "edge1/config".into(),
            collected: Collected::default(),
            sections: sections(),
        }],
        &BTreeMap::new(),
        hashes,
        layers,
    )
}

fn merge(text: &str) -> Layer {
    Layer::Source(SourcePatch::MergeSnippet {
        device: "edge1".into(),
        section: "config".into(),
        text: text.into(),
    })
}

fn patch(path: &[&str], op: StanzaOp) -> Layer {
    Layer::Source(SourcePatch::PatchStanza {
        device: "edge1".into(),
        section: "config".into(),
        path: path.iter().map(|k| Step::new(*k)).collect(),
        op,
    })
}

#[test]
fn a_numbered_acl_entry_merged_into_an_acl_with_no_numbers_goes_by_its_number() {
    let base = config_with(
        " 10 deny   tcp any host 203.0.113.20 eq 22\n 20 permit tcp any host 203.0.113.20 eq 443\n 30 permit tcp any eq 443 host 203.0.113.20\n 40 permit tcp any eq 443 host 203.0.113.32\n",
        " permit tcp any any eq 179\n deny ip any any\n",
    );
    // The base has been replaced. Keep its operational evidence consistent
    // with the two retained rules whose provenance is compared after insertion.
    let (others, _) = include_str!("../fixtures/iosxe/acls.txt")
        .split_once("Extended IP access list WAN2-IN")
        .unwrap();
    let observed = format!(
        "{others}Extended IP access list WAN2-IN\n    10 permit tcp any any eq 179\n    20 deny ip any any\n"
    );
    let build = |text: &str, layers: &[Layer], changed: &[&str]| {
        let inputs = vec![Input::Iosxe {
            name: "edge1".into(),
            config: text.as_bytes().to_vec(),
            file: "edge1/config".into(),
            collected: Collected::default(),
            sections: with_section("acls", &observed),
        }];
        let (e, held) = delta::held_scenario_with_changes(
            inputs,
            &BTreeMap::new(),
            &BTreeMap::new(),
            layers,
            changed,
        )
        .unwrap();
        let held = held.unwrap();
        assert_eq!(held.parsed.contains("edge1"), layers.len() != 1);
        assert_eq!(e.source_changes.contains("edge1"), layers.len() == 1);
        e.builder.build().unwrap()
    };
    let ingress = "GigabitEthernet0/0/4";
    let query = |t: &Twin, port| run(t, ingress, "198.51.100.77", "198.51.100.6", port);
    let insert = merge("ip access-list extended WAN2-IN\n 5 permit tcp any any eq 443\n");
    let undo = merge("ip access-list extended WAN2-IN\n no 5\n");
    let explicit = base.replace(
        " permit tcp any any eq 179\n deny ip any any\n",
        " 10 permit tcp any any eq 179\n 20 deny ip any any\n",
    );
    for text in [&base, &explicit] {
        let initial = build(text, &[], &[]);
        assert_eq!(only(&query(&initial, 443)).0, VerdictKind::Drop);
        let changed = build(text, std::slice::from_ref(&insert), &["edge1"]);
        let function = changed
            .function(&FunctionId::new(format!("edge1/acl-in/{ingress}")))
            .unwrap();
        let any: &dyn std::any::Any = function.as_ref();
        let acl = any.downcast_ref::<rsim_functions::InterfaceAcl>().unwrap();
        let mut order: Vec<_> = acl
            .filter
            .rules
            .iter()
            .map(|r| r.name.as_str())
            .filter(|n| {
                n.strip_prefix("WAN2-IN/")
                    .is_some_and(|seq| seq.parse::<u64>().is_ok())
            })
            .collect();
        order.dedup();
        assert_eq!(order, ["WAN2-IN/5", "WAN2-IN/10", "WAN2-IN/20"]);
        let web = query(&changed, 443);
        assert_eq!(only(&web).0, VerdictKind::Deliver);
        let steps = provenance(&web);
        assert!(has(
            &steps,
            "permitted, ACL edge1:acl:WAN2-IN rule WAN2-IN/5"
        ));
        assert!(has(&steps, "layer 1: merge-snippet edge1/config:281-281"));
        for (port, rule, verdict) in [
            (179, "WAN2-IN/10", VerdictKind::Deliver),
            (22, "WAN2-IN/20", VerdictKind::Drop),
        ] {
            let a = query(&changed, port);
            assert_eq!(only(&a).0, verdict);
            assert!(has(&provenance(&a), rule));
            let acl = "edge1/acl-in/GigabitEthernet0/0/4";
            assert_eq!(spans_of(&a, acl), spans_of(&query(&initial, port), acl));
        }
        let restored = build(text, &[insert.clone(), undo.clone()], &[]);
        assert_eq!(
            provenance(&query(&restored, 443)),
            provenance(&query(&initial, 443))
        );
    }
    let ambiguous = base.replace(" deny ip any any\n", " 10 deny ip any any\n");
    let result = assemble_scenario(
        vec![Input::Iosxe {
            name: "edge1".into(),
            config: ambiguous.into_bytes(),
            file: "edge1/config".into(),
            collected: Collected::default(),
            sections: sections(),
        }],
        &BTreeMap::new(),
        &BTreeMap::new(),
        &[insert],
    );
    assert!(matches!(result, Err(e) if e.contains("unique increasing sequence")));
}

#[test]
fn a_merged_snippet_and_a_patch_change_the_path_and_each_has_its_own_spans() {
    let flow = |t: &Twin, port: u16| {
        run(
            t,
            "GigabitEthernet0/0/4",
            "198.51.100.77",
            "203.0.113.20",
            port,
        )
    };
    let base = provenance(&flow(&twin(), 22));
    // Layer 1 permits the port 22, with 3 spaces in the snippet. Layer 2
    // denies the port 443 in the entry 20.
    let layers = [
        merge("ip access-list extended WAN2-IN\n   10 permit tcp any host 203.0.113.20 eq 22\n"),
        patch(
            &[
                "ip access-list extended WAN2-IN",
                "20 permit tcp any host 203.0.113.20 eq 443",
            ],
            StanzaOp::Set("20 deny tcp any host 203.0.113.20 eq 443".into()),
        ),
    ];
    let build = || {
        layered(&BTreeMap::new(), &layers)
            .unwrap()
            .builder
            .build()
            .unwrap()
    };
    let t = build();
    let ssh = provenance(&flow(&t, 22));
    assert_eq!(ssh[0], base[0]);
    assert_eq!(
        ssh[1],
        "edge1/acl-in/GigabitEthernet0/0/4 permitted, ACL edge1:acl:WAN2-IN rule WAN2-IN/10, line 281 [edge1/config:187-187, layer 1: merge-snippet edge1/config:281-281]"
    );
    let https = provenance(&flow(&t, 443));
    assert_eq!(
        https.last().unwrap(),
        "edge1/acl-in/GigabitEthernet0/0/4 denied, ACL edge1:acl:WAN2-IN rule WAN2-IN/20, line 282 [edge1/config:187-187, layer 2: patch-stanza edge1/config:282-282]"
    );
    assert_eq!(provenance(&flow(&build(), 22)), ssh);
}

#[test]
fn the_preview_of_each_layer_has_its_stanzas_its_unhandled_lines_and_its_domains() {
    use rsim_ingest::scenario::ImpactDomain::{Bgp, Filter, ForwardingOnly, Igp};
    let layers = [
        merge(
            "ip access-list extended WAN2-IN\n 10 permit tcp any host 203.0.113.20 eq 22\n no 20\n",
        ),
        Layer::parse("link-down edge1:GigabitEthernet0/0/5").unwrap(),
        merge(
            "interface GigabitEthernet0/0/5\n description office users 2\n zone-member security OUTSIDE\n",
        ),
    ];
    let e = layered(&BTreeMap::new(), &layers).unwrap();
    let keys = |v: &[Vec<String>]| -> Vec<String> { v.iter().map(|p| p.join(" | ")).collect() };
    assert_eq!(e.previews.len(), 2);
    let acl = &e.previews[0];
    assert_eq!((acl.layer, acl.device.as_str()), (1, "edge1"));
    assert_eq!(
        keys(&acl.stanzas_added),
        ["ip access-list extended WAN2-IN | 10 permit tcp any host 203.0.113.20 eq 22"]
    );
    assert_eq!(
        keys(&acl.stanzas_removed),
        [
            "ip access-list extended WAN2-IN | 10 deny tcp any host 203.0.113.20 eq 22",
            "ip access-list extended WAN2-IN | 20 permit tcp any host 203.0.113.20 eq 443"
        ]
    );
    assert_eq!(
        keys(&acl.stanzas_modified),
        ["ip access-list extended WAN2-IN"]
    );
    assert_eq!(acl.unhandled_lines, []);
    assert_eq!(
        acl.impact_domains.iter().copied().collect::<Vec<_>>(),
        [ForwardingOnly, Filter, Igp, Bgp]
    );
    let port = &e.previews[1];
    assert_eq!(port.layer, 3);
    assert_eq!(
        keys(&port.stanzas_added),
        [
            "interface GigabitEthernet0/0/5 | description office users 2",
            "interface GigabitEthernet0/0/5 | zone-member security OUTSIDE"
        ]
    );
    assert_eq!(
        keys(&port.stanzas_removed),
        ["interface GigabitEthernet0/0/5 | description office users"]
    );
    assert_eq!(
        port.unhandled_lines
            .iter()
            .map(|u| (u.line, u.path.as_str()))
            .collect::<Vec<_>>(),
        [(196, "interface */zone-member security OUTSIDE")]
    );
    assert_eq!(
        port.impact_domains.iter().copied().collect::<Vec<_>>(),
        [Filter]
    );
    assert_eq!(
        layered(&BTreeMap::new(), &layers).unwrap().previews,
        e.previews
    );
}

#[test]
fn a_snippet_with_a_line_that_negates_2_lines_or_no_line_is_refused() {
    let refused = |text: &str| layered(&BTreeMap::new(), &[merge(text)]).err().unwrap();
    let base = twin();
    for (message, operation, location, problem) in [
        (
            refused("ip access-list extended WAN2-IN\n no 20\n no 99 permit ip any any\n"),
            "merge-snippet",
            "line 3",
            "no line",
        ),
        (
            refused("no ip access-list extended\n"),
            "merge-snippet",
            "line 1",
            "3 lines",
        ),
        (
            layered(
                &BTreeMap::new(),
                &[patch(&["ip access-list extended NONE"], StanzaOp::Delete)],
            )
            .err()
            .unwrap(),
            "patch-stanza",
            "level 1",
            "no stanza",
        ),
    ] {
        for detail in [operation, "edge1/config", location, problem] {
            assert!(message.contains(detail), "{message} missing {detail}");
        }
    }
    let unchanged = layered(&BTreeMap::new(), &[])
        .unwrap()
        .builder
        .build()
        .unwrap();
    let https = |t: &Twin| {
        run(
            t,
            "GigabitEthernet0/0/4",
            "198.51.100.77",
            "203.0.113.20",
            443,
        )
    };
    assert!(has(&only(&https(&unchanged)).1, "rule WAN2-IN/20"));
    delta::same_answer_without_replies(&https(&base), &https(&unchanged));
}

/// The scenario of the fixture with the config replaced by `candidate`.
fn replaced(candidate: &str) -> Result<Estate, String> {
    let layer = Layer::Source(SourcePatch::ReplaceSection {
        device: "edge1".into(),
        section: "config".into(),
        base_blob_hash: "base".into(),
        text: candidate.into(),
    });
    let hashes = BTreeMap::from([(
        ("edge1".to_string(), "config".to_string()),
        "base".to_string(),
    )]);
    layered(&hashes, &[layer])
}

/// The config with a line at the top, the entry 10 of the access list
/// `WAN2-IN` changed to a permit, and a zone line on the port of the office
/// users.
fn candidate() -> String {
    let base = String::from_utf8(CONFIG.to_vec()).unwrap();
    let deny = " 10 deny   tcp any host 203.0.113.20 eq 22\n";
    let users = " description office users\n";
    assert!(base.contains(deny) && base.contains(users));
    format!(
        "service compress-config\n{}",
        base.replace(deny, " 10 permit tcp any host 203.0.113.20 eq 22\n")
            .replace(users, &format!("{users} zone-member security OUTSIDE\n"))
    )
}

#[test]
fn a_replaced_config_changes_the_path_and_the_spans_of_its_changed_stanzas() {
    let flow = |t: &Twin| {
        run(
            t,
            "GigabitEthernet0/0/4",
            "198.51.100.77",
            "203.0.113.20",
            22,
        )
    };
    let base = provenance(&flow(&twin()));
    assert_eq!(
        base.last().unwrap(),
        "edge1/acl-in/GigabitEthernet0/0/4 denied, ACL edge1:acl:WAN2-IN rule WAN2-IN/10, line 281 [edge1/config:187-187, edge1/config:281-281]"
    );
    let t = replaced(&candidate()).unwrap().builder.build().unwrap();
    let steps = provenance(&flow(&t));
    // The interface stanza is the same, so its span has the lines of the
    // base config. The changed entry has the line of the candidate config.
    assert_eq!(steps[0], base[0]);
    assert_eq!(
        steps[1],
        "edge1/acl-in/GigabitEthernet0/0/4 permitted, ACL edge1:acl:WAN2-IN rule WAN2-IN/10, line 283 [edge1/config:187-187, layer 1: replace-section edge1/config:283-283]"
    );
    assert!(steps.len() > 2, "{steps:#?}");
    let again = replaced(&candidate()).unwrap().builder.build().unwrap();
    assert_eq!(provenance(&flow(&again)), steps);
}

#[test]
fn an_unhandled_line_of_a_replaced_config_is_unknown_and_in_the_coverage() {
    let path = "interface */zone-member security OUTSIDE";
    assert_eq!(estate().coverage["edge1"].unhandled[path], (1, 1));
    let flow = |t: &Twin| {
        run(
            t,
            "GigabitEthernet0/0/5",
            "192.0.2.200",
            "203.0.113.20",
            443,
        )
    };
    assert!(!has(
        &only(&flow(&twin())).1,
        "acl-in/GigabitEthernet0/0/5 config not supported"
    ));
    let e = replaced(&candidate()).unwrap();
    assert_eq!(e.coverage["edge1"].unhandled[path], (2, 2));
    let t = e.builder.build().unwrap();
    let a = flow(&t);
    assert_eq!(only(&a).0, VerdictKind::Unknown);
    assert_eq!(
        provenance(&a).last().unwrap(),
        "edge1/acl-in/GigabitEthernet0/0/5 config not supported, ACL edge1:acl-in/GigabitEthernet0/0/5 rule GigabitEthernet0/0/5: options not lowered: zone-member security OUTSIDE, line 192 [layer 1: replace-section edge1/config:192-197]"
    );
}

#[test]
fn a_replace_section_layer_with_another_base_hash_or_section_is_refused() {
    let layer = |section: &str, hash: &str| {
        Layer::Source(SourcePatch::ReplaceSection {
            device: "edge1".into(),
            section: section.into(),
            base_blob_hash: hash.into(),
            text: candidate(),
        })
    };
    let build = |layers: &[Layer], hashes: &[(&str, &str)]| {
        let hashes = hashes
            .iter()
            .map(|(s, h)| (("edge1".to_string(), s.to_string()), h.to_string()))
            .collect();
        let input = Input::Iosxe {
            name: "edge1".into(),
            config: CONFIG.to_vec(),
            file: "edge1/config".into(),
            collected: Collected::default(),
            sections: sections(),
        };
        assemble_scenario(vec![input], &BTreeMap::new(), &hashes, layers)
            .err()
            .expect("the layer is refused")
    };
    let known = [("config", "base"), ("rib", "base")];
    assert_eq!(
        build(&[layer("config", "other")], &known),
        "replace-section edge1/config: the base hash of the layer is not the hash of the section"
    );
    assert_eq!(
        build(&[layer("config", "base")], &[]),
        "replace-section edge1/config: no hash of the section"
    );
    assert_eq!(
        build(&[layer("rib", "base")], &known),
        "replace-section edge1/rib: a source layer changes only the section config"
    );
    assert_eq!(
        build(&[layer("config", "base"), layer("config", "base")], &known),
        "replace-section edge1/config: 2 layers replace the section"
    );
}

fn assert_wan_acl(t: &Twin, h: &Header, expected: &str) {
    let input = PacketSet::single(&t.arena(None), h);
    let check = |q: Query| {
        let q = q
            .with_ingress("edge1", "GigabitEthernet0/0/4")
            .without_reply();
        let a = Executor::new(t).run(&q).unwrap();
        let (kind, steps) = only(&a);
        let branch = a.branches().next().unwrap();
        let acl = *branch
            .steps
            .iter()
            .find(|step| step.function.as_str() == "edge1/acl-in/GigabitEthernet0/0/4")
            .unwrap();
        let policy = acl
            .reason
            .detail
            .strip_prefix("configured ")
            .unwrap_or(&acl.reason.detail);
        assert_eq!(
            policy
                .split(", line ")
                .next()
                .unwrap()
                .split(". Observed ")
                .next()
                .unwrap(),
            expected,
            "{h:?} {steps:?}"
        );
        assert_eq!(
            acl.output.project_original().copy_to(input.arena()),
            input,
            "{h:?}"
        );
        if expected.starts_with("permitted") {
            assert!(matches!(acl.outcome, Outcome::Forward(_)), "{steps:?}");
            assert_eq!(acl.reason.code, ReasonCode::Permitted);
            assert!(has(&steps, "edge1/dnat"), "{steps:?}");
        } else {
            assert_eq!((kind, &acl.outcome), (VerdictKind::Drop, &Outcome::Drop));
            assert_eq!(acl.reason.code, ReasonCode::Denied);
            assert!(!has(&steps, "edge1/dnat") && !has(&steps, "edge1/route"));
        }
        crate::assert_partition(&a, &input);
        a
    };
    let path = check(Query::path(t, h));
    let mut set = check(Query::set(input.clone()));
    assert_ne!(path.mode, set.mode);
    set.mode = path.mode;
    delta::same_answer_without_replies(&path, &set);
}

#[test]
fn the_wan_acl_uses_only_ip_conditions_for_later_fragments_of_a_permit() {
    let t = twin_of_config(std::str::from_utf8(CONFIG).unwrap());
    let tcp = |dst, port| header("198.51.100.77", 40000, dst, port);
    for (h, expected) in [
        (
            tcp("203.0.113.20", 443),
            "permitted, ACL edge1:acl:WAN2-IN rule WAN2-IN/20",
        ),
        (
            tcp("203.0.113.20", 22),
            "denied, ACL edge1:acl:WAN2-IN rule WAN2-IN/10",
        ),
        (
            tcp("203.0.113.20", 22).as_later_fragment(),
            "permitted, ACL edge1:acl:WAN2-IN rule WAN2-IN/20",
        ),
        (
            tcp("203.0.113.21", 443).as_later_fragment(),
            "denied, ACL edge1:acl:WAN2-IN default action",
        ),
    ] {
        assert_wan_acl(&t, &h, expected);
    }
}

#[test]
fn two_old_form_flag_words_bound_the_match_by_each_flag() {
    let rule = " 20 permit tcp any host 203.0.113.20 eq 443\n";
    for flags in ["ack rst", "rst ack", "match-any +ack +rst"] {
        let config = config_with(
            rule,
            &format!(" 20 permit tcp any host 203.0.113.20 {flags} dscp ef\n"),
        );
        let t = twin_of_config(&config);
        for (bits, dscp, permits) in [
            (16, 46, true),
            (4, 46, true),
            (20, 46, true),
            (2, 46, false),
            (4, 0, false),
        ] {
            let h = header("198.51.100.77", 40000, "203.0.113.20", 443)
                .with_tcp_flags(bits)
                .with_dscp(dscp);
            assert_wan_acl(
                &t,
                &h,
                if permits {
                    "permitted, ACL edge1:acl:WAN2-IN rule WAN2-IN/20"
                } else {
                    "denied, ACL edge1:acl:WAN2-IN default action"
                },
            );
        }
        let udp = Header::request(
            ip("198.51.100.77"),
            ip("203.0.113.20"),
            rsim_core::PROTO_UDP,
        )
        .with_src_port(40000)
        .with_dst_port(443)
        .with_dscp(46);
        assert_wan_acl(&t, &udp, "denied, ACL edge1:acl:WAN2-IN default action");
    }
    let t = twin_of_config(&config_with(
        rule,
        " 20 permit tcp any host 203.0.113.20 established syn\n",
    ));
    let h = header("198.51.100.77", 40000, "203.0.113.20", 443).with_tcp_flags(2);
    let answer = Executor::new(&t)
        .run(
            &Query::path(&t, &h)
                .with_ingress("edge1", "GigabitEthernet0/0/4")
                .without_reply(),
        )
        .unwrap();
    assert_eq!(only(&answer).0, VerdictKind::Unknown);
    assert!(has(
        &provenance(&answer),
        "established with other TCP flags"
    ));

    terminal(
        &answer,
        VerdictKind::Unknown,
        "edge1/acl-in/GigabitEthernet0/0/4",
        ReasonCode::UnhandledStanza,
    );
}

fn without_backup_address() -> Sections {
    let source = include_str!("../fixtures/iosxe/interfaces.txt");
    let missing = source.replace("  Internet address is 198.51.100.10/30\n", "");
    assert_ne!(source, missing);
    with_section("interfaces", &missing)
}

/// The backup interface has one DHCP client, no configured secondary,
/// no address in either interface report and a real /30 on the router.
fn backup_routes(rows: &str) -> Sections {
    let mut observed = without_backup_address();
    let next = "S        198.51.100.64/26";
    assert!(RIB.contains(next));
    observed.insert(
        "rib".into(),
        (
            RIB.replacen(next, &format!("{rows}{next}"), 1).into_bytes(),
            "edge1/rib".into(),
        ),
    );
    observed
}

const BACKUP_C: &str = "C        198.51.100.8/30 is directly connected, GigabitEthernet0/0/3\n";
const BACKUP_L: &str = "L        198.51.100.10/32 is directly connected, GigabitEthernet0/0/3\n";

#[test]
fn the_lease_uses_the_matching_connected_network_and_local_host_in_either_order() {
    let text = config_with(
        "access-list 10 permit 192.0.2.250\n",
        "access-list 10 permit 192.0.2.211\n",
    )
    .replace(
        "ip access-list extended WAN2-IN\n",
        "ip access-list extended WAN2-IN\n permit tcp any host 198.51.100.10 established\n",
    );
    for rows in [
        format!("{BACKUP_C}{BACKUP_L}"),
        format!("{BACKUP_L}{BACKUP_C}"),
        format!("{BACKUP_C}{BACKUP_L}{BACKUP_C}"),
    ] {
        let sections = backup_routes(&rows);
        let t = linked_config(text.as_bytes(), &sections);
        let ingress = "GigabitEthernet0/0/3";
        let local = run(&t, ingress, "198.51.100.9", "198.51.100.10", 443);
        assert_eq!(only(&local).0, VerdictKind::Deliver, "{:?}", show(&local));
        let answer = run_reply(&t, "192.0.2.211", 40000, "198.51.100.77", 443);
        assert_eq!(only(&answer).0, VerdictKind::Deliver, "{:?}", show(&answer));
        let branch = answer.branches().next().unwrap();
        assert_eq!(
            branch.packets.witness().unwrap().current.src_ip,
            rsim_core::FieldValue::Known(ip("198.51.100.10"))
        );
        let reply = answer.reply_of(0).expect("reply for the leased address");
        let returned = reply.branches().next().unwrap();
        assert!(
            returned
                .steps
                .iter()
                .any(|s| s.reason.detail.contains("session 0"))
        );
        assert_eq!(
            returned.packets.witness().unwrap().current.dst_ip,
            rsim_core::FieldValue::Known(ip("192.0.2.211"))
        );
        let rib = std::str::from_utf8(&sections["rib"].0).unwrap();
        for row in [BACKUP_C, BACKUP_L] {
            let line = line_of(rib, row.trim_end());
            let expected = format!("edge1/rib:{line}-{line}");
            assert!(
                spans_of(&local, "edge1/route").contains(&expected),
                "{expected}"
            );
            assert!(
                spans_of(&answer, "edge1/snat").contains(&expected),
                "{expected}"
            );
        }
    }
}

#[test]
fn evidence_for_ip_processing_does_not_choose_between_different_lease_targets() {
    let config = config_with(
        "access-list 10 permit 192.0.2.250\n",
        "access-list 10 permit 192.0.2.211\n",
    );
    let other = "L        198.51.100.9/32 is directly connected, GigabitEthernet0/0/3\n";
    for rows in [
        BACKUP_L.to_string(),
        BACKUP_C.to_string(),
        format!("{BACKUP_C}{BACKUP_L}{other}"),
        format!("{other}{BACKUP_L}{BACKUP_C}"),
        format!("{}{BACKUP_L}", BACKUP_C.replace("0/0/3", "0/0/4")),
        format!("{}{BACKUP_L}", BACKUP_C.replace(".8/30", ".12/30")),
    ] {
        let t = twin_with_config_and_sections(&config, backup_routes(&rows));
        let ingress = "GigabitEthernet0/0/3";
        // Enabled in all these reports, independent of the primary address.
        let local = run(&t, ingress, "192.0.2.8", "192.0.2.193", 443);
        assert_eq!(
            only(&local).0,
            VerdictKind::Deliver,
            "{rows} {:?}",
            show(&local)
        );
        let snat = run(
            &t,
            "GigabitEthernet0/0/5",
            "192.0.2.211",
            "198.51.100.77",
            443,
        );
        let last = terminal(
            &snat,
            VerdictKind::Unknown,
            "edge1/snat",
            ReasonCode::UnhandledStanza,
        );
        no_commit(&snat);
        assert!(
            last.provenance.contains(&SourceSpan::line(
                "edge1/config",
                line_of(
                    &config,
                    "ip nat inside source list 10 interface GigabitEthernet0/0/3 overload"
                )
            )),
            "{last:?}"
        );
        assert!(
            last.reason.detail.contains("translation target not known"),
            "{last:?}"
        );
        assert_tuple(
            &last.output,
            header("192.0.2.211", 40000, "198.51.100.77", 443),
        );
        assert!(
            has(&only(&snat).1, "snat config not supported"),
            "{rows} {:?}",
            show(&snat)
        );
    }
}

#[test]
fn the_lease_cannot_disagree_with_the_local_and_connected_observations() {
    let line = "GigabitEthernet0/0/3 is up, line protocol is up\n";
    for address in ["198.51.100.10", "198.51.100.14", "198.51.100.10"] {
        let mut observed = backup_routes(&format!("{BACKUP_C}{BACKUP_L}"));
        observed.insert(
            "acl_bindings".into(),
            (
                format!("{line}  Internet address is {address}/30\n").into_bytes(),
                "edge1/acl_bindings".into(),
            ),
        );
        let t = twin_with(observed);
        let ingress = "GigabitEthernet0/0/5";
        let local = run(&t, ingress, "192.0.2.200", "198.51.100.10", 443);
        if address == "198.51.100.10" {
            assert_eq!(only(&local).0, VerdictKind::Deliver, "{:?}", show(&local));
        } else {
            for host in ["198.51.100.10", "198.51.100.14"] {
                let answer = run(&t, ingress, "192.0.2.200", host, 443);
                assert_eq!(only(&answer).0, VerdictKind::Unknown, "{:?}", show(&answer));
                let spans = spans_of(&answer, "edge1/route");
                assert!(spans.contains(&"edge1/acl_bindings:2-2".into()));
                assert!(spans.iter().any(|s| s.starts_with("edge1/rib:")));
            }
        }
        let unaffected = run(
            &t,
            "GigabitEthernet0/0/3",
            "198.51.100.9",
            "203.0.113.190",
            443,
        );
        assert_eq!(
            only(&unaffected).0,
            VerdictKind::Drop,
            "{:?}",
            show(&unaffected)
        );
        assert!(has(&only(&unaffected).1, "discard route"));
    }
}

#[test]
fn removing_a_vrf_does_not_move_its_lease_to_the_default_table() {
    let base = config_with(
        " ip address dhcp\n ip nat outside\n",
        " vrf forwarding BLUE\n ip address dhcp\n",
    );
    let hashes = BTreeMap::from([(
        ("edge1".to_string(), "config".to_string()),
        "base".to_string(),
    )]);
    for (replacement, expected) in [
        (" vrf forwarding BLUE\n", VerdictKind::Deliver),
        ("", VerdictKind::Unknown),
    ] {
        let candidate = base
            .replace(
                " description DHCP backup uplink",
                " description new backup uplink",
            )
            .replace(
                " vrf forwarding BLUE\n ip address dhcp\n",
                &format!("{replacement} ip address dhcp\n"),
            );
        let layer = Layer::Source(SourcePatch::ReplaceSection {
            device: "edge1".into(),
            section: "config".into(),
            base_blob_hash: "base".into(),
            text: candidate.clone(),
        });
        let [independent, fresh, e] = delta::source_scenario(
            vec![Input::Iosxe {
                name: "edge1".into(),
                config: base.as_bytes().to_vec(),
                file: "edge1/config".into(),
                collected: Collected::default(),
                sections: sections(),
            }],
            &BTreeMap::new(),
            &hashes,
            &[layer],
            BTreeMap::from([("edge1".into(), candidate.into_bytes())]),
        );
        let fresh = fresh.builder.build().unwrap();
        let independent = independent.builder.build().unwrap();
        let t = e.builder.build().unwrap();
        let answer = run(
            &t,
            "GigabitEthernet0/0/3",
            "198.51.100.9",
            "198.51.100.10",
            443,
        );
        assert_eq!(
            only(&answer).0,
            expected,
            "{replacement} {:?}",
            show(&answer)
        );
        let other = run(
            &t,
            "GigabitEthernet0/0/5",
            "192.0.2.200",
            "192.0.2.193",
            443,
        );
        assert_eq!(only(&other).0, VerdictKind::Deliver);
        let owner = |t: &Twin| {
            run(
                t,
                "GigabitEthernet0/0/3",
                "198.51.100.9",
                "198.51.100.10",
                443,
            )
        };
        delta::same_answer_without_replies(&owner(&fresh), &answer);
        delta::same_answer_without_replies(
            &run(
                &fresh,
                "GigabitEthernet0/0/5",
                "192.0.2.200",
                "192.0.2.193",
                443,
            ),
            &other,
        );
        // A snapshot lacks the VRF edit history. The same collected address is admissible there.
        assert_eq!(
            only(&owner(&independent)).0,
            VerdictKind::Deliver,
            "{replacement} {:?}",
            show(&owner(&independent))
        );
        let (_, steps) = only(&answer);
        assert_eq!(
            has(&steps, "198.51.100.10/32, address of edge1"),
            !replacement.is_empty(),
            "{steps:?}"
        );
    }
}

#[test]
fn a_disabled_dynamic_client_rejects_ipv4_and_keeps_ipv6() {
    let header = "GigabitEthernet0/0/3 is up, line protocol is up\n";
    let ingress = "GigabitEthernet0/0/3";
    for (row, kind) in [
        ("Internet protocol processing disabled", VerdictKind::Drop),
        ("Internet address is 198.51.100.10/30", VerdictKind::Deliver),
        ("Internet protocol processing disabled", VerdictKind::Drop),
    ] {
        let mut observed = without_backup_address();
        observed.insert(
            "acl_bindings".into(),
            (
                format!("{header}  {row}\n").into_bytes(),
                "edge1/acl_bindings".into(),
            ),
        );
        let t = twin_with(observed);
        let answer = run(&t, ingress, "198.51.100.9", "192.0.2.193", 443);
        assert_eq!(only(&answer).0, kind, "{row} {:?}", show(&answer));
        let source = "edge1/acl_bindings:2-2".to_string();
        assert!(spans_of(&answer, "edge1/in/GigabitEthernet0/0/3").contains(&source));
        let local = run(&t, ingress, "2001:db8:3::1", "2001:db8:3::2", 443);
        assert_eq!(only(&local).0, VerdictKind::Deliver);
    }
}

#[test]
fn a_trailing_deny_selects_the_next_nat_list_even_if_its_target_is_unavailable() {
    let text = config_with(
        "access-list 10 permit 192.0.2.250\n",
        "access-list 10 permit 192.0.2.211\n",
    );
    let backup = "ip nat inside source list 10 interface GigabitEthernet0/0/3 overload";
    let live = "ip nat inside source list 10 interface GigabitEthernet0/0/4 overload";
    for (config, observed, second) in [
        (
            text.replace(backup, live),
            sections(),
            "snat translated to 198.51.100.6",
        ),
        (text.clone(), sections(), "snat translated to 198.51.100.10"),
        (
            text.clone(),
            without_backup_address(),
            "snat config not supported",
        ),
        (text.clone(), sections(), "snat translated to 198.51.100.10"),
    ] {
        let t = twin_with_config_and_sections(&config, observed);
        for protocol in [PROTO_TCP, rsim_core::PROTO_UDP] {
            for (host, expected) in [
                ("192.0.2.200", "snat translated to 203.0.113.32"),
                ("192.0.2.211", second),
                ("192.0.2.212", "snat not translated"),
            ] {
                let h = Header::request(ip(host), ip("198.51.100.77"), protocol)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let a = Executor::new(&t)
                    .run(
                        &Query::path(&t, &h)
                            .with_ingress("edge1", "GigabitEthernet0/0/5")
                            .without_reply(),
                    )
                    .unwrap();
                let (_, steps) = only(&a);
                assert!(has(&steps, expected), "{protocol} {host} {steps:#?}");
                if host == "192.0.2.211" {
                    if second == "snat translated to 198.51.100.10" {
                        assert!(
                            spans_of(&a, "edge1/snat")
                                .iter()
                                .any(|s| s.starts_with("edge1/interfaces:61-"))
                        );
                    }
                    let acl = line_of(&config, "access-list 10 permit 192.0.2.211");
                    assert!(
                        spans_of(&a, "edge1/snat").contains(&format!("edge1/config:{acl}-{acl}"))
                    );
                }
            }
        }
    }
    // Verify the DHCP interface SNAT commits a session whose reverse
    // translation restores 192.0.2.211 from 198.51.100.10.
    let reply_cfg = text.replace(
        "ip access-list extended WAN2-IN\n",
        "ip access-list extended WAN2-IN\n permit tcp any host 198.51.100.10 established\n",
    );
    let t = linked_config(reply_cfg.as_bytes(), &sections());
    let a = run_reply(&t, "192.0.2.211", 40000, "198.51.100.77", 443);
    let branch = a.branches().next().unwrap();
    assert_eq!(branch.verdict.kind(), VerdictKind::Deliver);
    assert_eq!(
        branch.packets.witness().unwrap().current.src_ip,
        rsim_core::FieldValue::Known(ip("198.51.100.10"))
    );
    let reply = a.reply_of(0).expect("reply for DHCP interface SNAT");
    let rbranch = reply.branches().next().unwrap();
    let rsteps: Vec<String> = rbranch
        .steps
        .iter()
        .map(|s| format!("{} {}", s.function, s.reason.detail))
        .collect();
    assert!(
        has(&rsteps, "edge1/session-lookup session 0"),
        "{rsteps:#?}"
    );
    assert_eq!(
        rbranch.packets.witness().unwrap().current.dst_ip,
        rsim_core::FieldValue::Known(ip("192.0.2.211"))
    );
}

#[test]
fn the_current_backup_address_is_independent_of_its_ipv6_address_and_its_assignment_method() {
    let line = "GigabitEthernet0/0/3 is up, line protocol is up\n";
    let lease = "  Internet address is 198.51.100.10/30\n";
    let changed = "  Internet address is 198.51.100.14/30\n";
    for (bindings, expected) in [
        (String::new(), None),
        (format!("{line}{lease}"), Some("198.51.100.10")),
        (format!("{line}{lease}{changed}"), None),
        (format!("{line}{changed}{lease}"), None),
        (format!("{line}{changed}"), Some("198.51.100.14")),
    ] {
        let conflicting = bindings.contains(lease) && bindings.contains(changed);
        let mut sections = without_backup_address();
        sections.insert(
            "acl_bindings".into(),
            (bindings.into_bytes(), "edge1/acl_bindings".into()),
        );
        let t = twin_with(sections);
        let port = "GigabitEthernet0/0/3";
        let v6 = run(&t, port, "2001:db8:3::1", "2001:db8:3::2", 443);
        assert_eq!(only(&v6).0, VerdictKind::Deliver, "{:?}", show(&v6));
        let answer = run(
            &t,
            port,
            "198.51.100.9",
            expected.unwrap_or("198.51.100.10"),
            443,
        );
        let (kind, steps) = only(&answer);
        if expected.is_some() {
            assert_eq!(kind, VerdictKind::Deliver, "{steps:?}");
            assert!(spans_of(&answer, "edge1/route").contains(&"edge1/acl_bindings:2-2".into()));
        } else if conflicting {
            assert_eq!(kind, VerdictKind::Unknown, "{steps:?}");
            assert!(has(
                &steps,
                "conflicting IPv4 addresses of GigabitEthernet0/0/3"
            ));
            for host in ["198.51.100.10", "198.51.100.14"] {
                let other = run(&t, "GigabitEthernet0/0/5", "192.0.2.200", host, 443);
                assert_eq!(only(&other).0, VerdictKind::Unknown, "{:?}", show(&other));
                let spans = spans_of(&other, "edge1/route");
                for row in [2, 3] {
                    assert!(spans.contains(&format!("edge1/acl_bindings:{row}-{row}")));
                }
            }
            // Both reports prove that IPv4 processing is active.
            let unaffected = run(&t, port, "198.51.100.9", "192.0.2.193", 443);
            assert_eq!(only(&unaffected).0, VerdictKind::Deliver);
        } else {
            assert_eq!(kind, VerdictKind::Unknown, "{steps:?}");
            assert!(
                has(&steps, "IPv4 address of GigabitEthernet0/0/3 not lowered"),
                "{steps:?}"
            );
        }
    }

    // Moving an unrelated line must preserve the observation. Changing
    // the assignment method or moving the interface to another VRF must
    // not reuse it.
    for (edit, expected) in [
        (" description DHCP backup uplink", VerdictKind::Deliver),
        (" ip address negotiated", VerdictKind::Unknown),
        (
            " vrf forwarding BLUE\n ip address dhcp",
            VerdictKind::Unknown,
        ),
        (" description DHCP backup uplink", VerdictKind::Deliver),
    ] {
        let text = if edit.contains("negotiated") || edit.contains("vrf forwarding") {
            config_with(" ip address dhcp\n", &format!("{edit}\n"))
        } else {
            config_with(edit, " description backup uplink")
        };
        let t = replaced(&text).unwrap().builder.build().unwrap();
        let answer = run(
            &t,
            "GigabitEthernet0/0/3",
            "198.51.100.9",
            "198.51.100.10",
            443,
        );
        assert_eq!(only(&answer).0, expected, "{edit} {:?}", show(&answer));
    }
}

#[test]
fn a_later_fragment_needs_the_port_of_its_static_nat_binding() {
    use rsim_core::{FieldValue, Fragment, PROTO_UDP, PacketSet};
    let config = config_with(
        "ip nat inside source static 192.0.2.220 203.0.113.20\n",
        "ip nat inside source static tcp 192.0.2.220 80 203.0.113.20 8080\nip nat inside source static 192.0.2.219 203.0.113.21\n",
    ).replace(" ip access-group WAN2-IN in\n", "");
    let line = config
        .lines()
        .position(|l| l.contains("static tcp 192.0.2.220"))
        .unwrap()
        + 1;
    let t = twin_of_config(&config);
    for (ingress, hook, request, translation, address_only, plain) in [
        (
            "GigabitEthernet0/0/4",
            "dnat",
            header("198.51.100.77", 40000, "203.0.113.20", 8080),
            "192.0.2.220",
            header("198.51.100.77", 40000, "203.0.113.21", 8080),
            "192.0.2.219",
        ),
        (
            "GigabitEthernet0/0/5",
            "snat",
            header("192.0.2.220", 80, "198.51.100.77", 40000),
            "203.0.113.20",
            header("192.0.2.219", 80, "198.51.100.77", 40000),
            "203.0.113.21",
        ),
    ] {
        let query = |h: &Header| {
            Executor::new(&t)
                .run(
                    &Query::path(&t, h)
                        .with_ingress("edge1", ingress)
                        .without_reply(),
                )
                .unwrap()
        };
        let mut first = request.clone();
        first.fragment = FieldValue::Known(Fragment::First);
        for h in [&request, &first] {
            assert!(has(
                &provenance(&query(h)),
                &format!("{hook} translated to {translation}")
            ));
        }
        let later = request.as_later_fragment();
        for q in [
            Query::path(&t, &later),
            Query::set(PacketSet::single(&t.arena(None), &later)),
        ] {
            let answer = Executor::new(&t)
                .run(&q.with_ingress("edge1", ingress).without_reply())
                .unwrap();
            let (verdict, steps) = only(&answer);
            assert_eq!(verdict, VerdictKind::Unknown);
            assert!(steps.last().unwrap().starts_with(&format!("edge1/{hook} ")));
            assert!(has(&steps, "later fragment"));
            assert!(has(&steps, "192.0.2.220"));
            assert!(
                spans_of(&answer, &format!("edge1/{hook}"))
                    .contains(&format!("edge1/config:{line}-{line}"))
            );
        }
        let mut udp = later;
        udp.protocol = FieldValue::Known(PROTO_UDP);
        assert!(has(
            &provenance(&query(&udp)),
            &format!("{hook} not translated")
        ));
        assert!(has(
            &provenance(&query(&address_only.as_later_fragment())),
            &format!("{hook} translated to {plain}")
        ));
    }
}

#[test]
fn a_fragment_deny_precedes_a_tcp_established_permit() {
    let cfg = config_with(
        " 20 permit tcp any host 203.0.113.20 eq 443\n",
        " 15 deny ip any any fragments\n 20 permit tcp any host 203.0.113.20 established dscp ef\n",
    );
    let t = twin_of_config(&cfg);
    let tcp = |flags, dscp| {
        header("198.51.100.77", 40000, "203.0.113.20", 443)
            .with_tcp_flags(flags)
            .with_dscp(dscp)
    };
    for (h, expected) in [
        (
            tcp(0x12, 46),
            "permitted, ACL edge1:acl:WAN2-IN rule WAN2-IN/20",
        ),
        (
            tcp(0x04, 46),
            "permitted, ACL edge1:acl:WAN2-IN rule WAN2-IN/20",
        ),
        (
            tcp(0x02, 46),
            "denied, ACL edge1:acl:WAN2-IN default action",
        ),
        (tcp(0x12, 0), "denied, ACL edge1:acl:WAN2-IN default action"),
        (
            tcp(0x12, 46).as_later_fragment(),
            "denied, ACL edge1:acl:WAN2-IN rule WAN2-IN/15",
        ),
    ] {
        assert_wan_acl(&t, &h, expected);
    }
}

#[test]
fn an_acl_entry_with_a_word_that_is_not_read_is_unknown_before_a_wider_permit() {
    for entry in [
        " 15 permit tcp any host 203.0.113.20 eq 443 not-a-keyword\n",
        " 15 permit ip not-an-address any\n",
    ] {
        let config = config_with(
            " 20 permit tcp any host 203.0.113.20 eq 443\n",
            &format!("{entry} 20 permit tcp any host 203.0.113.20 eq 443\n"),
        );
        let t = twin_of_config(&config);
        let (verdict, steps) = only(&run(
            &t,
            "GigabitEthernet0/0/4",
            "198.51.100.77",
            "203.0.113.20",
            443,
        ));
        assert_eq!(verdict, VerdictKind::Unknown, "{entry} {steps:#?}");
        assert!(has(&steps, "acl-in/GigabitEthernet0/0/4"), "{steps:#?}");
        assert!(!has(&steps, "edge1/route"), "{steps:#?}");
        assert_wan_acl(
            &t,
            &header("198.51.100.77", 40000, "203.0.113.20", 22),
            "denied, ACL edge1:acl:WAN2-IN rule WAN2-IN/10",
        );
        if entry.contains("not-a-keyword") {
            assert_wan_acl(
                &t,
                &header("198.51.100.77", 443, "203.0.113.32", 40000),
                "permitted, ACL edge1:acl:WAN2-IN rule WAN2-IN/40",
            );
        }
        let repaired = twin_of_config(&config.replace(entry, ""));
        assert_wan_acl(
            &repaired,
            &header("198.51.100.77", 40000, "203.0.113.20", 443),
            "permitted, ACL edge1:acl:WAN2-IN rule WAN2-IN/20",
        );
    }
}

#[test]
fn the_global_table_stays_when_the_section_of_all_vrfs_is_not_collected() {
    let doc = iosxe::read_text(CONFIG);
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let global = "Gateway of last resort is 198.51.100.5 to network 0.0.0.0\n\nS*    0.0.0.0/0 [1/0] via 198.51.100.5\n";
    let mut s = with_section("rib_global", global);
    s.remove("rib");
    let st = iosxe::state::read(&s, &iosxe::names(&cfg));
    let rib = st.l3.rib.unwrap().expect("the global table is read");
    assert!(rib.paths.iter().all(|p| p.vrf == "default"));
    assert_eq!(rib.paths.len(), 1);
    assert_eq!(rib.notes.len(), 1, "{:?}", rib.notes);
    assert!(rib.notes[0].starts_with("section rib not collected"));

    let row = &rib.paths[0];
    assert_eq!(row.prefix.to_string(), "0.0.0.0/0");
    assert_eq!(row.gateway, Some(ip("198.51.100.5")));
    assert_eq!(row.span, SourceSpan::line("edge1/rib_global", 3));
}

#[test]
fn an_ip_nat_line_that_is_not_lowered_with_no_outside_interface_makes_the_nat_unknown() {
    let config = String::from_utf8(CONFIG.to_vec())
        .unwrap()
        .replace(" ip nat outside\n", "")
        .replace(
            "ip nat translation timeout 3600\n",
            "ip nat outside source static 198.51.100.77 192.0.2.5\nip nat translation timeout 3600\n",
        );
    let t = twin_of_config(&config);
    let (verdict, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/5",
        "192.0.2.200",
        "198.51.100.77",
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "edge1/dnat config not supported"), "{steps:#?}");

    outside_rule(&lan(&t), "edge1/dnat", &config);
    let denied = run(
        &t,
        "GigabitEthernet0/0/4",
        "198.51.100.77",
        "203.0.113.20",
        22,
    );
    let stop = terminal(
        &denied,
        VerdictKind::Drop,
        "edge1/acl-in/GigabitEthernet0/0/4",
        ReasonCode::Denied,
    );
    assert!(stop.reason.detail.contains("WAN2-IN/10"));
    assert!(!has(&only(&denied).1, "edge1/dnat"));
    let clean = twin_of_config(
        &config.replace("ip nat outside source static 198.51.100.77 192.0.2.5\n", ""),
    );
    blue_local(&clean);
}

#[test]
fn an_interface_filter_with_no_access_group_has_the_span_of_its_interface() {
    let t = twin();
    let f = t
        .function(&FunctionId::new("edge1/acl-in/GigabitEthernet0/0/1.100"))
        .expect("the filter exists");
    let spans = f.provenance();
    assert_eq!(spans.len(), 1);
    assert_eq!(&*spans[0].file, "edge1/config");
    assert_eq!(spans[0].first_line, 127);
}

/// The config of the fixture with `stanza` before its line `end`.
fn config_and(stanza: &str) -> String {
    let text = String::from_utf8(CONFIG.to_vec()).unwrap();
    let at = text.rfind("end\n").unwrap();
    format!("{}{stanza}!\n{}", &text[..at], &text[at..])
}

/// The number of the line `text` of a config, from 1.
fn line_of(config: &str, text: &str) -> u32 {
    u32::try_from(config.lines().position(|l| l == text).unwrap() + 1).unwrap()
}

fn lan(t: &Twin) -> Answer {
    run(
        t,
        "GigabitEthernet0/0/5",
        "192.0.2.200",
        "198.51.100.77",
        443,
    )
}

#[test]
fn an_ipsec_stanza_a_tracked_object_and_a_zone_pair_make_each_packet_of_the_router_unknown() {
    for stanza in [
        "crypto map VPN 10 ipsec-isakmp\n set peer 198.51.100.200\n match address VPN-TRAFFIC\n",
        "crypto isakmp policy 10\n authentication pre-share\n",
        "crypto ipsec transform-set TS esp-aes 256 esp-sha256-hmac\n mode tunnel\n",
        "track 1 ip sla 1 reachability\n",
        "zone-pair security IN-OUT source INSIDE destination OUTSIDE\n service-policy type inspect INSIDE-OUT-POLICY\n",
    ] {
        let config = config_and(stanza);
        let first = stanza.lines().next().unwrap();
        let line = line_of(&config, first);
        let last = line + u32::try_from(stanza.lines().count()).unwrap() - 1;
        let a = lan(&twin_of_config(&config));
        let (verdict, steps) = only(&a);
        assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
        assert!(has(&steps, &format!("{first} not lowered")), "{steps:#?}");
        assert!(
            spans_of(&a, "edge1/acl-in/GigabitEthernet0/0/5")
                .contains(&format!("edge1/config:{line}-{last}")),
            "{first}"
        );
    }
}

#[test]
fn a_certificate_and_a_key_of_the_router_change_no_forwarding() {
    let config = config_and(
        "crypto pki trustpoint TP2\n enrollment selfsigned\ncrypto key generate rsa modulus 2048\ncrypto logging session\n",
    );
    assert_eq!(show(&lan(&twin_of_config(&config))), show(&lan(&twin())));

    assert_office_route(&lan(&twin_of_config(&config)));
}

/// Exercise the IPv6 lookup or policy, independently of admission.
fn enable_office_ipv6(config: &str) -> String {
    let port = "interface GigabitEthernet0/0/5\n";
    assert!(config.contains(port));
    config.replacen(port, &format!("{port} ipv6 enable\n"), 1)
}

#[test]
fn with_no_ipv6_route_table_an_ipv6_packet_is_unknown_at_the_route_lookup() {
    let reason = "route ::/0 in VRF default, vrf route table not collected";
    let t = twin_of_config(&enable_office_ipv6(&config_and("ipv6 unicast-routing\n")));
    let a = run(
        &t,
        "GigabitEthernet0/0/5",
        "2001:db8::1",
        "2001:db8:1::1",
        443,
    );
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, reason), "{steps:#?}");
    let (_, steps) = only(&lan(&t));
    assert!(!has(&steps, reason), "{steps:#?}");

    assert_office_route(&lan(&t));
}

#[test]
fn a_global_ipv6_line_with_no_source_makes_each_packet_unknown_and_local_pbr_only_ipv6() {
    for (line, ipv4) in [
        ("ipv6 local policy route-map PBR6", false),
        ("ipv6 source-route", true),
        ("ipv6 cef", true),
    ] {
        // The gate of the line `ipv6 route` of the fixture comes first.
        let config =
            config_and(&format!("{line}\n")).replace("ipv6 route ::/0 2001:db8:3::1\n", "");
        let config = enable_office_ipv6(&config);
        let at = line_of(&config, line);
        let reason = format!("{line} not lowered");
        let t = twin_of_config(&config);
        let a = run(
            &t,
            "GigabitEthernet0/0/5",
            "2001:db8::1",
            "2001:db8:1::1",
            443,
        );
        let (verdict, steps) = only(&a);
        assert_eq!(verdict, VerdictKind::Unknown, "{line}: {steps:#?}");
        assert!(has(&steps, &reason), "{line}: {steps:#?}");
        assert!(
            spans_of(&a, "edge1/acl-in/GigabitEthernet0/0/5")
                .contains(&format!("edge1/config:{at}-{at}")),
            "{line}"
        );
        let (verdict, steps) = only(&lan(&t));
        assert_eq!(has(&steps, &reason), ipv4, "{line}: {steps:#?}");
        if ipv4 {
            assert_eq!(verdict, VerdictKind::Unknown, "{line}: {steps:#?}");
        } else {
            assert_office_route(&lan(&t));
            let base = lan(&twin());
            assert_office_route(&base);
            let probe = lan(&t);
            let path = probe.branches().next().unwrap();
            let control = base.branches().next().unwrap();
            assert_eq!(
                path.packets.copy_to(control.packets.arena()),
                *control.packets
            );
        }
    }
}

#[test]
fn a_global_ipv6_management_line_changes_no_forwarding() {
    let config = config_and(
        "ipv6 host ns1 2001:db8::53\nipv6 icmp error-interval 100 10\nipv6 dhcp pool LAN6\n address prefix 2001:db8:5::/64\n",
    );
    let t = twin_of_config(&config);
    assert_eq!(show(&lan(&t)), show(&lan(&twin())));
    let v6 = |t: &Twin| {
        show(&run(
            t,
            "GigabitEthernet0/0/5",
            "2001:db8::1",
            "2001:db8:1::1",
            443,
        ))
    };
    assert_eq!(v6(&t), v6(&twin()));
    assert_eq!(
        v6(&twin_of_config(&enable_office_ipv6(&config))),
        v6(&twin_of_config(&enable_office_ipv6(
            std::str::from_utf8(CONFIG).unwrap()
        )))
    );

    let disabled = v6(&t);
    assert_eq!(disabled[0].0, VerdictKind::Drop, "{disabled:?}");
    assert!(
        has(&disabled[0].1, "IPv6 processing disabled"),
        "{disabled:?}"
    );
    let enabled = enable_office_ipv6(&config)
        .replace("ipv6 route ::/0 2001:db8:3::1", "ipv6 unicast-routing");
    let trace = v6(&twin_of_config(&enabled));
    assert_eq!(trace[0].0, VerdictKind::Unknown);
    assert!(
        has(
            &trace[0].1,
            "edge1/route route ::/0 in VRF default, vrf route table not collected"
        ),
        "{trace:?}"
    );
    assert_eq!(
        trace,
        v6(&twin_of_config(&enable_office_ipv6(&config_with(
            "ipv6 route ::/0 2001:db8:3::1",
            "ipv6 unicast-routing"
        ))))
    );
    assert_office_route(&lan(&t));
}

#[test]
fn the_report_of_an_ike_key_is_masked() {
    let config = config_and("crypto isakmp key FAKEISAKMPKEY address 198.51.100.200\n");
    let doc = iosxe::read_text(config.as_bytes());
    let cov = classify(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    assert!(cov.unhandled.contains_key("crypto isakmp key <secret>"));
    assert!(cov.unhandled.keys().all(|k| !k.contains("FAKEISAKMPKEY")));
    let (_, steps) = only(&lan(&twin_of_config(&config)));
    assert!(
        has(&steps, "crypto isakmp key <secret> not lowered"),
        "{steps:#?}"
    );
    assert!(steps.iter().all(|s| !s.contains("FAKEISAKMPKEY")));
}

use rsim_test_support::spans;

#[test]
fn a_collected_default_route_that_is_not_an_ospf_route_gives_the_vrf_a_default() {
    assert_eq!(
        iosxe::rib_defaults(&sections()),
        [
            ("MGMT".to_string(), rsim_routing::ospf::Version::V2),
            ("RED".to_string(), rsim_routing::ospf::Version::V2),
            ("default".to_string(), rsim_routing::ospf::Version::V2),
        ]
        .into_iter()
        .collect()
    );
    let rib = RIB.replace(
        "S*    0.0.0.0/0 [1/0] via 198.51.100.1 (default)",
        "O*E2  0.0.0.0/0 [110/1] via 198.51.100.1, 1d00h, GigabitEthernet0/0/0",
    );
    assert_ne!(rib, RIB);
    let defaults = iosxe::rib_defaults(&with_section("rib", &rib));
    assert!(!defaults.contains(&("RED".to_string(), rsim_routing::ospf::Version::V2)));
    assert!(defaults.contains(&("default".to_string(), rsim_routing::ospf::Version::V2)));
}

#[test]
fn a_pool_nat_rule_without_overload_preserves_the_port_and_reverses_the_binding() {
    use rsim_core::{HeaderField::*, PacketSet};
    let config = String::from_utf8(CONFIG.to_vec()).unwrap().replace(
        "ip nat inside source list NAT-INSIDE pool PUBLIC overload\n",
        "ip nat inside source list NAT-INSIDE pool PUBLIC\n",
    );
    let t = linked_config(config.as_bytes(), &sections());
    let peer = "198.51.100.77";
    let public = "203.0.113.32";
    let client = "192.0.2.200";
    for port in [40000, 40001] {
        let a = run_reply(&t, client, port, peer, 443);
        let (verdict, steps) = only(&a);
        assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
        assert!(has(&steps, "snat translated to 203.0.113.32"), "{steps:#?}");
        super::assert_tcp_translation(
            &a,
            "edge1/snat",
            header(client, port, peer, 443),
            header(public, port, peer, 443),
        );
        let (verdict, steps) = only_reply(&a);
        assert!(
            has(&steps, "session-lookup session 0, reply, translated"),
            "{steps:#?}"
        );
        assert_eq!(verdict, VerdictKind::Unknown);
        assert!(
            has(&steps, "out/GigabitEthernet0/0/5 no link"),
            "{steps:#?}"
        );
        let reply = a.reply_of(0).expect("reply to the delivered branch");
        let packets = reply.branches().next().unwrap().packets;
        let expected = PacketSet::single(packets.arena(), &header(peer, 443, client, port));
        let fields = [SrcIp, SrcPort, DstIp, DstPort, Protocol];
        assert!(!expected.is_empty());
        assert_eq!(packets.project(&fields), expected.project(&fields));
    }
}

const RIB_IPV6_GLOBAL: &str = "\
IPv6 Routing Table - default - 7 entries
Codes: C - Connected, L - Local, S - Static, U - Per-user Static route
       B - BGP, R - RIP, H - NHRP, I1 - ISIS L1
S   ::/0 [1/0]
     via 2001:DB8:5::2
C   2001:DB8:5::/64 [0/0]
     via GigabitEthernet0/0/5, directly connected
L   2001:DB8:5::1/128 [0/0]
     via GigabitEthernet0/0/5, receive
C   2001:DB8:9::/64 [0/0]
     via GigabitEthernet0/0/9, directly connected
L   2001:DB8:9::1/128 [0/0]
     via GigabitEthernet0/0/9, receive
S   2001:DB8:100::/48 [1/0]
     via 2001:DB8:5::2
L   FF00::/8 [0/0]
     via Null0, receive
";

const IPV6_NEIGHBORS: &str = "\
IPv6 Address                              Age Link-layer Addr State Interface
2001:DB8:5::2                               0 0000.5e00.5399  REACH Gi0/0/5
FE80::200:5EFF:FE00:5399                    7 0000.5e00.5399  STALE Gi0/0/5
";

/// The estate of the config with IPv6 routing, an IPv6 address on
/// GigabitEthernet0/0/5, an interface with only an IPv6 address and the 2
/// IPv6 static routes of the route table, with the IPv6 sections. With
/// `routing` false, the config has no `ipv6 unicast-routing` line.
fn ipv6_estate(routing: bool) -> Estate {
    let config = config_with(
        "interface GigabitEthernet0/0/5\n",
        "interface GigabitEthernet0/0/5\n ipv6 address 2001:db8:5::1/64\n",
    )
    .replace(
        "ipv6 route ::/0 2001:db8:3::1\n",
        &format!(
            "ipv6 route ::/0 2001:db8:5::2\nipv6 route 2001:db8:100::/48 2001:db8:5::2\n{}interface GigabitEthernet0/0/9\n ipv6 address 2001:db8:9::1/64\n!\n",
            if routing { "ipv6 unicast-routing\n" } else { "" }
        ),
    );
    let mut s = sections();
    for (name, text) in [
        ("rib_ipv6_global", RIB_IPV6_GLOBAL),
        ("ipv6_neighbors", IPV6_NEIGHBORS),
    ] {
        s.insert(
            name.to_string(),
            (text.as_bytes().to_vec(), format!("edge1/{name}")),
        );
    }
    assemble(vec![Input::Iosxe {
        name: "edge1".into(),
        config: config.into_bytes(),
        file: "edge1/config".into(),
        collected: Collected::default(),
        sections: s,
    }])
}

#[test]
fn ipv6_processing_is_local_to_the_ingress_independently_of_global_forwarding() {
    let base = std::str::from_utf8(CONFIG).unwrap();
    for command in ["", " ipv6 enable\n", " ipv6 address 2001:db8:5::1/64\n", ""] {
        let config = base.replace(
            " description office users\n",
            &format!(" description office users\n{command}"),
        );
        let t = twin_of_config(&config);
        let v4 = run_reply(&t, "192.0.2.200", 40000, "192.0.2.193", 443);
        assert_eq!(only(&v4).0, VerdictKind::Deliver);
        assert!(has(
            &only_reply(&v4).1,
            "no link on interface GigabitEthernet0/0/5"
        ));
        let packet = header("2001:db8:5::9", 40000, "2001:db8:3::2", 443);
        let answer = Executor::new(&t)
            .run(&Query::path(&t, &packet).with_ingress("edge1", "GigabitEthernet0/0/5"))
            .unwrap();
        let (kind, steps) = only(&answer);
        if command.is_empty() {
            assert_eq!(kind, VerdictKind::Drop, "{steps:?}");
            assert!(has(&steps, "IPv6 processing disabled"), "{steps:?}");
            assert!(answer.replies.is_empty());
        } else {
            assert_eq!(kind, VerdictKind::Deliver, "{steps:?}");
            assert!(has(&steps, "2001:db8:3::2/128, address of edge1"));
        }
    }
}

#[test]
fn contradictory_processing_reports_keep_both_outcomes_and_their_agreement() {
    let report = "Gi0/0/5 is up, line protocol is up\n  Internet protocol processing disabled\n";
    let source = "edge1/acl_bindings:2-2".to_string();
    for observation in [None, Some(report), None] {
        let t = observation.map_or_else(twin, |text| twin_with(with_section("acl_bindings", text)));
        let ask = |dst| run(&t, "GigabitEthernet0/0/5", "192.0.2.200", dst, 443);
        let answer = ask("192.0.2.193");
        if observation.is_none() {
            assert_eq!(only(&answer).0, VerdictKind::Deliver);
            continue;
        }
        let paths = show(&answer);
        assert_eq!(paths.len(), 2, "{paths:?}");
        assert_eq!(paths[0].0, VerdictKind::Drop);
        assert_eq!(paths[1].0, VerdictKind::Deliver);
        assert_eq!(answer.summary[0].summary.kind(), Some(VerdictKind::Unknown));
        assert!(spans_of(&answer, "edge1/in/GigabitEthernet0/0/5").contains(&source));
        for b in answer.branches() {
            assert_eq!(
                b.steps[0].alternative.as_ref().unwrap().kind,
                rsim_core::AlternativeKind::Candidate
            );
        }
        let both_drop = ask("203.0.113.190");
        assert_eq!(both_drop.branches().count(), 2);
        assert_eq!(both_drop.summary[0].summary.kind(), Some(VerdictKind::Drop));
    }
}

#[test]
fn link_local_only_ports_can_receive_ipv6_without_a_global_address() {
    let port = "GigabitEthernet0/0/5";
    for line in ["ipv6 enable", "ipv6 address fe80::55 link-local"] {
        let config = config_with(
            " ip address 192.0.2.193 255.255.255.224\n",
            &format!(" no ip address\n {line}\n"),
        );
        let mut sections = sections();
        let rib = RIB
            .lines()
            .filter(|row| !row.contains(port))
            .collect::<Vec<_>>()
            .join("\n");
        sections.insert("rib".into(), (rib.into_bytes(), "edge1/rib".into()));
        let ifaces = include_str!("../fixtures/iosxe/interfaces.txt")
            .replace("  Internet address is 192.0.2.193/27\n", "");
        sections.insert(
            "interfaces".into(),
            (ifaces.into_bytes(), "edge1/interfaces".into()),
        );
        let t = twin_with_config_and_sections(&config, sections);
        let answer = run(&t, port, "2001:db8:5::2", "2001:db8:3::2", 443);
        assert_eq!(
            only(&answer).0,
            VerdictKind::Deliver,
            "{line} {:?}",
            show(&answer)
        );
        let v4 = run(&t, port, "192.0.2.200", "198.51.100.6", 443);
        assert_eq!(only(&v4).0, VerdictKind::Drop, "{line} {:?}", show(&v4));
        assert!(has(&only(&v4).1, "IPv4 processing disabled"));
    }
}

#[test]
fn an_ipv6_only_ingress_owns_its_connected_sources_but_accepts_no_ipv4() {
    let t = ipv6_estate(true).builder.build().unwrap();
    let source = "GigabitEthernet0/0/9";
    let request = header("2001:db8:9::9", 40000, "2001:db8:9::1", 443);
    let answer = Executor::new(&t)
        .run(&Query::path(&t, &request).without_reply())
        .unwrap();
    assert_eq!(only(&answer).0, VerdictKind::Deliver, "{:?}", show(&answer));
    assert!(has(&only(&answer).1, "edge1/in/GigabitEthernet0/0/9"));
    let v4 = header("192.0.2.200", 40000, "192.0.2.193", 443);
    let arena = t.arena(None);
    let four = PacketSet::single(&arena, &v4);
    let six = PacketSet::single(&arena, &request);
    let set = four.union(&six);
    let mixed = Executor::new(&t)
        .run(
            &Query::set(set.clone())
                .with_ingress("edge1", source)
                .without_reply(),
        )
        .unwrap();
    assert_eq!(mixed.branches().count(), 2, "{:?}", show(&mixed));
    crate::assert_partition(&mixed, &set);
    let mut covered = set.empty();
    for b in mixed.branches() {
        let part = b.packets.project_original().copy_to(set.arena());
        assert!(!part.is_empty() && covered.intersect(&part).is_empty());
        covered = covered.union(&part);
        let ipv4 = b.packets.witness().unwrap().original.src_ip
            == rsim_core::FieldValue::Known(ip("192.0.2.200"));
        assert_eq!(&part, if ipv4 { &four } else { &six });
        assert_eq!(
            b.verdict.kind(),
            if ipv4 {
                VerdictKind::Drop
            } else {
                VerdictKind::Deliver
            }
        );
        if ipv4 {
            assert_eq!(b.steps.len(), 1);
            assert!(
                b.steps[0]
                    .reason
                    .detail
                    .contains("IPv4 processing disabled")
            );
        }
    }

    assert_eq!(covered, set);
}

#[test]
fn with_the_ipv6_route_table_an_ipv6_packet_follows_the_collected_routes() {
    let e = ipv6_estate(true);
    assert!(!e.notes["edge1"].iter().any(|n| n == "IPv6 not lowered"));
    let category = |p: &str| {
        e.guard["edge1"]
            .iter()
            .find(|r| r.vrf == "default" && r.prefix.to_string() == p)
            .unwrap_or_else(|| panic!("{p} not in the guard"))
            .category
    };
    use rsim_guard::Category::Match;
    for p in [
        "::/0",
        "2001:db8:5::/64",
        "2001:db8:5::1/128",
        "2001:db8:9::/64",
        "2001:db8:9::1/128",
        "2001:db8:100::/48",
    ] {
        assert_eq!(category(p), Match, "{p}");
    }
    let t = ipv6_estate(true).builder.build().expect("the twin builds");
    let from = "GigabitEthernet0/0/9";
    let (verdict, steps) = only(&run(&t, from, "2001:db8:9::9", "2001:db8:100::1", 443));
    assert!(has(&steps, "route 2001:db8:100::/48"), "{steps:#?}");
    assert!(
        has(&steps, "edge1/out/GigabitEthernet0/0/5"),
        "{verdict:?} {steps:#?}"
    );
    assert!(
        has(
            &steps,
            "nexthop 2001:db8:5::2, 00:00:5e:00:53:99 on GigabitEthernet0/0/5"
        ),
        "{steps:?}"
    );
    let (kind, steps) = only(&run(&t, from, "2001:db8:9::9", "2001:db8:5::1", 443));
    assert_eq!(kind, VerdictKind::Deliver, "{steps:?}");
    assert!(
        has(&steps, "edge1/route 2001:db8:5::1/128, address of edge1"),
        "{steps:#?}"
    );
}

#[test]
fn with_no_ipv6_routing_line_the_ipv6_routes_are_not_used() {
    let e = ipv6_estate(false);
    assert!(
        e.notes["edge1"]
            .iter()
            .any(|n| n.contains("IPv6 unicast forwarding disabled"))
    );
    let t = e.builder.build().expect("the twin builds");
    let a = run(
        &t,
        "GigabitEthernet0/0/5",
        "2001:db8:5::9",
        "2001:db8:100::1",
        443,
    );
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "no route in VRF default"), "{steps:#?}");
    let (v, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/5",
        "2001:db8:5::9",
        "2001:db8:5::1",
        443,
    ));
    assert_eq!(v, VerdictKind::Deliver, "{steps:#?}");
    assert!(
        has(&steps, "2001:db8:5::1/128, address of edge1"),
        "{steps:#?}"
    );
}

#[test]
fn disabling_ipv6_forwarding_preserves_the_local_host_and_ipv4() {
    let source = config_with(
        "interface GigabitEthernet0/0/5\n",
        "interface GigabitEthernet0/0/5\n ipv6 address 2001:db8:5::1/64\n",
    );
    let control = show(&lan(&twin_of_config(&source)));
    for (mode, expected) in [
        ("", VerdictKind::Drop),
        ("ipv6 unicast-routing", VerdictKind::Unknown),
        ("no ipv6 unicast-routing", VerdictKind::Drop),
    ] {
        let t = twin_of_config(&source.replace("ipv6 route ::/0 2001:db8:3::1", mode));
        let ask = |dst| only(&run(&t, "GigabitEthernet0/0/5", "2001:db8:5::9", dst, 443));
        assert_eq!(ask("2001:db8:100::1").0, expected, "{mode}");
        let (v, steps) = ask("2001:db8:5::1");
        assert_eq!(v, VerdictKind::Deliver, "{mode} {steps:#?}");
        assert_eq!(show(&lan(&t)), control, "{mode}");
    }
}

#[test]
fn an_ipv6_access_list_filters_the_ipv6_packets_of_its_interface() {
    let config = String::from_utf8(CONFIG.to_vec())
        .unwrap()
        .replacen(
            "interface GigabitEthernet0/0/5\n",
            "interface GigabitEthernet0/0/5\n ipv6 address 2001:db8:5::1/64\n",
            1,
        )
        .replacen(
            "ipv6 route ::/0 2001:db8:3::1\n",
            "ipv6 route ::/0 2001:db8:5::2\nipv6 route 2001:db8:100::/48 2001:db8:5::2\nipv6 unicast-routing\ninterface GigabitEthernet0/0/9\n ipv6 address 2001:db8:9::1/64\n ipv6 traffic-filter V6IN in\n!\nipv6 access-list V6IN\n sequence 10 permit tcp 2001:DB8:9::/64 any eq 443\n deny udp any any eq 53 sequence 20\n permit udp any any\n!\n",
            1,
        );
    let mut s = sections();
    for (name, text) in [
        ("rib_ipv6_global", RIB_IPV6_GLOBAL),
        ("ipv6_neighbors", IPV6_NEIGHBORS),
    ] {
        s.insert(
            name.to_string(),
            (text.as_bytes().to_vec(), format!("edge1/{name}")),
        );
    }
    let t = assemble(vec![Input::Iosxe {
        name: "edge1".into(),
        config: config.into_bytes(),
        file: "edge1/config".into(),
        collected: Collected::default(),
        sections: s,
    }])
    .builder
    .build()
    .expect("the twin builds");
    let from = "GigabitEthernet0/0/9";
    let (_, steps) = only(&run(&t, from, "2001:db8:9::9", "2001:db8:100::1", 443));
    assert!(has(&steps, "rule ipv6 V6IN/10"), "{steps:#?}");
    assert!(has(&steps, "edge1/out/GigabitEthernet0/0/5"), "{steps:#?}");
    let (verdict, steps) = only(&run(&t, from, "2001:db8:9::9", "2001:db8:100::1", 80));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(
        steps.last().unwrap().contains("V6IN default action"),
        "{steps:?}"
    );
    assert!(
        steps
            .last()
            .unwrap()
            .contains("acl-in/GigabitEthernet0/0/9 denied"),
        "{steps:?}"
    );
    assert!(!has(&steps, "edge1/route"));
    let udp = |port: u16| {
        let h = Header::request(
            "2001:db8:9::9".parse().unwrap(),
            "2001:db8:100::1".parse().unwrap(),
            17,
        )
        .with_src_port(40000)
        .with_dst_port(port);
        let a = Executor::new(&t)
            .run(
                &Query::path(&t, &h)
                    .with_ingress("edge1", from)
                    .without_reply(),
            )
            .expect("the query runs");
        only(&a)
    };
    let (verdict, steps) = udp(53);
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "rule ipv6 V6IN/20"), "{steps:#?}");
    let (kind, steps) = udp(500);
    assert_eq!(kind, VerdictKind::Exit, "{steps:?}");
    assert!(
        has(&steps, "acl-in/GigabitEthernet0/0/9 permitted"),
        "{steps:?}"
    );
    assert!(
        steps
            .last()
            .unwrap()
            .contains("out/GigabitEthernet0/0/5 exit at edge1 GigabitEthernet0/0/5"),
        "{steps:?}"
    );
    assert!(has(&steps, "rule ipv6 V6IN/30"), "{steps:#?}");
}

/// The running config of edge1 with each text replaced once.
fn config_with_all(edits: &[(&str, &str)]) -> String {
    let mut text = String::from_utf8(CONFIG.to_vec()).unwrap();
    for (from, to) in edits {
        assert!(text.contains(from), "{from}");
        text = text.replacen(from, to, 1);
    }
    text
}

/// The line of the config text that is `text`, from 1.
fn config_line(config: &str, text: &str) -> u32 {
    let i = config.lines().position(|l| l == text).unwrap();
    u32::try_from(i + 1).unwrap()
}

/// The section `arp_vrfs` with the ARP table of VRF BLUE.
const ARP_VRF_BLUE: &str = "VRF: BLUE
Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  192.0.2.129             -   0000.5e00.5311  ARPA   GigabitEthernet0/0/1.200
Internet  192.0.2.140             2   0000.5e00.538c  ARPA   GigabitEthernet0/0/1.200
Internet  198.51.100.33           -   0000.5e00.5317  ARPA   GigabitEthernet0/0/7
Internet  198.51.100.40           2   0000.5e00.5328  ARPA   GigabitEthernet0/0/7
";

#[test]
fn a_nat_rule_with_a_vrf_translates_a_flow_in_that_vrf_and_not_in_the_global_table() {
    let config = config_with_all(&[
        (" ip policy route-map PBR-BLUE\n", " ip nat outside\n"),
        (
            " ip address 198.51.100.33 255.255.255.240\n",
            " ip address 198.51.100.33 255.255.255.240\n ip nat inside\n",
        ),
        (
            "ip nat inside source list 10 interface GigabitEthernet0/0/3 overload\n",
            "ip nat inside source list BLUE-NAT interface GigabitEthernet0/0/1.200 vrf BLUE overload\n",
        ),
        (
            "ip access-list standard NAT-INSIDE\n",
            "ip access-list standard BLUE-NAT\n 10 permit 198.51.100.32 0.0.0.15\nip access-list standard NAT-INSIDE\n",
        ),
    ]);
    // The route table of VRF BLUE with no unread line.
    let rib = RIB.replace("% Route table of this VRF is incomplete\n", "");
    assert_ne!(rib, RIB);
    let mut sections = with_section("arp_vrfs", ARP_VRF_BLUE);
    sections.insert("rib".into(), (rib.into_bytes(), "edge1/rib".into()));
    let t = assemble(vec![Input::Iosxe {
        name: "edge1".into(),
        config: config.as_bytes().to_vec(),
        file: "edge1/config".into(),
        collected: Collected::default(),
        sections,
    }])
    .builder
    .build()
    .expect("the twin builds");
    // From the inside interface of VRF BLUE to its outside interface.
    let a = run(
        &t,
        "GigabitEthernet0/0/7",
        "198.51.100.40",
        "192.0.2.140",
        443,
    );
    let (_, steps) = only(&a);
    for text in [
        "snat translated to 192.0.2.129",
        "edge1/nexthop 192.0.2.140, 00:00:5e:00:53:8c on GigabitEthernet0/0/1.200",
    ] {
        assert!(has(&steps, text), "{text}: {steps:#?}");
    }
    let nat_line = config_line(
        &config,
        "ip nat inside source list BLUE-NAT interface GigabitEthernet0/0/1.200 vrf BLUE overload",
    );
    assert!(
        spans_of(&a, "edge1/snat").contains(&format!("edge1/config:{nat_line}-{nat_line}")),
        "the line of the rule"
    );
    // The same source in the global table: the rule of VRF BLUE does not
    // apply, and the last list rule of the global table does not translate.
    let (_, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/5",
        "198.51.100.40",
        "198.51.100.77",
        443,
    ));
    assert!(has(&steps, "edge1/snat not translated"), "{steps:#?}");
    assert!(!has(&steps, "translated to 192.0.2.129"), "{steps:#?}");

    crate::assert_tcp_translation(
        &a,
        "edge1/snat",
        header("198.51.100.40", 40000, "192.0.2.140", 443),
        overloaded("192.0.2.129", "192.0.2.140"),
    );
    let path = a.branches().next().unwrap();
    let device = rsim_core::DeviceId::new("edge1");
    let [binding] = path.state.sessions(&device) else {
        panic!("expected exactly one BLUE session")
    };
    assert_eq!(binding.vrf, Some(VrfId::new("BLUE")));
    let lookup = t
        .function(&FunctionId::new("edge1/session-lookup"))
        .unwrap();
    let reply = path.packets.reply();
    for (vrf, restored) in [("BLUE", true), ("default", false)] {
        let context = rsim_core::Context {
            device: rsim_core::Attr::Known(device.clone()),
            ingress_interface: rsim_core::Attr::Known(InterfaceId::new("GigabitEthernet0/0/1.200")),
            vrf: rsim_core::Attr::Known(VrfId::new(vrf)),
            ..Default::default()
        };
        let branches = lookup.apply(&reply, &context, path.state);
        let [result] = branches.as_slice() else {
            panic!("{vrf} {branches:?}")
        };
        assert_eq!(
            matches!(
                result.ctx.session,
                rsim_core::Attr::Known(rsim_core::SessionMatch::Reply { index: 0, .. })
            ),
            restored
        );
        assert_eq!(result.ctx.vrf, context.vrf);
        if restored {
            assert_tuple(
                &result.packets,
                header("192.0.2.140", 443, "198.51.100.40", 40000),
            );
        } else {
            assert_eq!(result.packets, reply);
        }
    }
}

#[test]
fn a_route_map_nat_rule_translates_the_flows_of_each_acl_of_the_route_map() {
    let config = config_with_all(&[
        (
            "ip nat inside source list NAT-INSIDE pool PUBLIC overload\nip nat inside source list 10 interface GigabitEthernet0/0/3 overload\n",
            "ip nat inside source route-map NAT-RM pool PUBLIC overload\n",
        ),
        (
            "route-map FROM-ISP permit 10\n",
            "route-map NAT-RM permit 10\n match ip address NAT-INSIDE\n!\nroute-map NAT-RM permit 20\n match ip address 10\n!\nroute-map FROM-ISP permit 10\n",
        ),
    ]);
    let t = twin_of_config(&config);
    let nat_line = config_line(
        &config,
        "ip nat inside source route-map NAT-RM pool PUBLIC overload",
    );
    // 192.0.2.200 is in NAT-INSIDE, and 192.0.2.250 is in the list 10.
    for (src, map_line, acl_line) in [
        (
            "192.0.2.200",
            config_line(&config, "route-map NAT-RM permit 10"),
            config_line(&config, " 20 permit host 192.0.2.200"),
        ),
        (
            "192.0.2.250",
            config_line(&config, "route-map NAT-RM permit 20"),
            config_line(&config, "access-list 10 permit 192.0.2.250"),
        ),
    ] {
        let a = run(&t, "GigabitEthernet0/0/5", src, "198.51.100.77", 443);
        let (_, steps) = only(&a);
        assert!(
            has(&steps, "snat translated to 203.0.113.32"),
            "{src}: {steps:#?}"
        );
        let spans = spans_of(&a, "edge1/snat");
        for line in [nat_line, acl_line] {
            assert!(
                spans.contains(&format!("edge1/config:{line}-{line}")),
                "{src} {line}: {spans:?}"
            );
        }
        assert!(
            spans
                .iter()
                .any(|s| s.starts_with(&format!("edge1/config:{map_line}-"))),
            "{src} {map_line}: {spans:?}"
        );
    }
    // A source in neither ACL is not translated.
    let (_, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/5",
        "192.0.2.210",
        "198.51.100.77",
        443,
    ));
    assert!(has(&steps, "edge1/snat not translated"), "{steps:#?}");
}

#[test]
fn a_route_map_nat_rule_with_a_match_interface_line_makes_its_packets_unknown() {
    let config = config_with_all(&[
        (
            "ip nat inside source list NAT-INSIDE pool PUBLIC overload\n",
            "ip nat inside source route-map NAT-RM pool PUBLIC overload\n",
        ),
        (
            "route-map FROM-ISP permit 10\n",
            "route-map NAT-RM permit 10\n match ip address NAT-INSIDE\n match interface GigabitEthernet0/0/4\n!\nroute-map FROM-ISP permit 10\n",
        ),
    ]);
    let t = twin_of_config(&config);
    let (verdict, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/5",
        "192.0.2.200",
        "198.51.100.77",
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "edge1/snat config not supported"), "{steps:#?}");
    assert!(
        has(
            &steps,
            "rule route-map NAT-RM sequence 10: match interface GigabitEthernet0/0/4 not lowered"
        ),
        "{steps:#?}"
    );
    assert!(!has(&steps, "snat translated"), "{steps:#?}");

    blue_local(&t);
    let failed = lan(&t);
    terminal(
        &failed,
        VerdictKind::Unknown,
        "edge1/snat",
        ReasonCode::UnhandledStanza,
    );
    no_commit(&failed);
}

#[test]
fn a_vrf_table_header_with_no_route_is_an_empty_collected_table() {
    let (head, rest) = RIB.split_once("Routing Table: RED").unwrap();
    let (_, tail) = rest.split_once("Routing Table: BLUE").unwrap();
    let text = format!(
        "{head}Routing Table: RED\nCodes: L - local, C - connected\n\nGateway of last resort is not set\n\nRouting Table: BLUE{tail}"
    );
    let s = with_section("rib", &text);
    assert!(iosxe::rib_vrfs(&s).contains("RED"));
    let e = estate_with(s);
    assert!(
        e.unguarded
            .get("edge1")
            .is_none_or(|u| !u.contains_key("RED")),
        "{:?}",
        e.unguarded
    );

    let row = e.guard["edge1"]
        .iter()
        .find(|row| row.vrf == "RED" && row.prefix.to_string() == "192.0.2.0/26")
        .expect("compare the RED connected subnet against the empty table");
    assert_eq!(row.category, rsim_guard::Category::OnlyComputed);
    let t = e.builder.build().unwrap();
    let f = t.function(&FunctionId::new("edge1/route")).unwrap();
    let any: &dyn std::any::Any = f.as_ref();
    let lookup = any.downcast_ref::<RouteLookup>().unwrap();
    let red = &lookup.tables[&VrfId::new("RED")];
    assert!(red.get_ref(&"198.51.100.64/26".parse().unwrap()).is_none());
    assert!(
        lookup.tables[&VrfId::new("default")]
            .get_ref(&"198.51.100.64/26".parse().unwrap())
            .is_some()
    );
}

#[test]
fn local_ipv6_output_follows_the_global_switch_and_transit_takes_the_acl() {
    for enabled in [false, true] {
        let switch = if enabled {
            "ipv6 access-list match-local-traffic\n"
        } else {
            ""
        };
        let config = config_with_all(&[
            (
                "interface GigabitEthernet0/0/5\n",
                "interface GigabitEthernet0/0/5\n ipv6 address 2001:db8:5::1/64\n ipv6 traffic-filter SIX out\n ip access-group FOUR out\n",
            ),
            (
                "ipv6 route ::/0 2001:db8:3::1\n",
                &format!(
                    "ipv6 unicast-routing\n{switch}interface GigabitEthernet0/0/9\n ipv6 address 2001:db8:9::1/64\n ip access-group MISSING in\n ipv6 traffic-filter ALLOW in\n!\nipv6 access-list SIX\n sequence 10 deny ipv6 any any\nipv6 access-list ALLOW\n sequence 10 permit ipv6 any any\nip access-list extended FOUR\n 10 deny ip any any\n"
                ),
            ),
        ]);
        let mut s = with_section("rib_ipv6_global", RIB_IPV6_GLOBAL);
        s.insert(
            "ipv6_neighbors".into(),
            (
                IPV6_NEIGHBORS.as_bytes().to_vec(),
                "edge1/ipv6_neighbors".into(),
            ),
        );
        let inputs = vec![Input::Iosxe {
            name: "edge1".into(),
            config: config.clone().into_bytes(),
            file: "edge1/config".into(),
            collected: Collected::default(),
            sections: s,
        }];
        let t = assemble(inputs.clone()).builder.build().unwrap();
        let interface = "GigabitEthernet0/0/5";
        let mut h = Header::request(ip("2001:db8:5::2"), ip("2001:db8:5::1"), 58);
        h.icmp_type = rsim_core::FieldValue::Known(128);
        h.icmp_code = rsim_core::FieldValue::Known(0);
        let answer = Executor::new(&t)
            .run(&Query::path(&t, &h).with_ingress("edge1", interface))
            .unwrap();
        let (kind, steps) = only_reply(&answer);
        if !enabled {
            let ReplyResult::Ran(reply) = &answer.replies[0].result else {
                panic!("no local reply")
            };
            terminal(
                reply,
                VerdictKind::Unknown,
                "edge1/out/GigabitEthernet0/0/5",
                ReasonCode::NoLink,
            );
            assert!(has(&steps, "nexthop 2001:db8:5::2"), "{steps:?}");
            use rsim_ingest::estate;
            let sessions = BTreeMap::new();
            let base = estate::assemble_base(inputs.clone(), &sessions, &t).unwrap();
            let hashes = BTreeMap::from([(
                ("edge1".to_string(), "config".to_string()),
                "base".to_string(),
            )]);
            let layers = [Layer::Source(SourcePatch::ReplaceSection {
                device: "edge1".into(),
                section: "config".into(),
                base_blob_hash: "base".into(),
                text: format!("ipv6 access-list match-local-traffic\n{config}"),
            })];
            let full = estate::assemble_scenario(inputs.clone(), &sessions, &hashes, &layers)
                .unwrap()
                .builder
                .build()
                .unwrap();
            let held = estate::assemble_scenario_on(&base, &t, inputs, &sessions, &hashes, &layers)
                .unwrap()
                .builder
                .build()
                .unwrap();
            let trace = |twin: &Twin| {
                let a = Executor::new(twin)
                    .run(&Query::path(twin, &h).with_ingress("edge1", interface))
                    .unwrap();
                let ReplyResult::Ran(reply) = &a.replies[0].result else {
                    panic!("no local reply")
                };
                assert_eq!(only(reply).0, VerdictKind::Drop);
                assert!(has(&only(reply).1, "rule ipv6 SIX/10"));
                (provenance(&a), provenance(reply))
            };
            assert_eq!(trace(&full), trace(&held));
        }
        assert_eq!(kind == VerdictKind::Drop, enabled, "{steps:?}");
        assert_eq!(has(&steps, "rule ipv6 SIX/10"), enabled, "{steps:?}");
        assert_eq!(
            has(&steps, "ACL edge1:acl:FOUR not applied"),
            !enabled,
            "{steps:?}"
        );
        let (kind, steps) = only(&run(
            &t,
            "GigabitEthernet0/0/9",
            "2001:db8:9::9",
            "2001:db8:5::2",
            443,
        ));
        assert_eq!(kind, VerdictKind::Drop, "{steps:?}");
        assert!(has(&steps, "rule ipv6 ALLOW/10"), "{steps:?}");
        assert!(has(&steps, "rule ipv6 SIX/10"), "{steps:?}");
        let (_, steps) = only_reply(&run_reply(&t, "192.0.2.200", 40000, "192.0.2.193", 443));
        assert!(has(&steps, "ACL edge1:acl:FOUR not applied"), "{steps:?}");
        let deps = t
            .function(&FunctionId::new("edge1/acl-out/GigabitEthernet0/0/5"))
            .unwrap()
            .reads();
        for name in ["edge1:acl:FOUR", "edge1:acl6:SIX"] {
            assert!(
                deps.contains(&rsim_core::Dependency::Object(rsim_core::ObjectId::new(
                    name
                )))
            );
        }
    }
}

#[test]
fn deleting_the_last_static_in_red_exposes_the_connected_subnet() {
    let line = "ip route vrf RED 192.0.2.5 255.255.255.255 Null0";
    let config = format!(
        "vrf definition RED\n address-family ipv4\n exit-address-family\n!\ninterface GigabitEthernet0/0/1\n no ip address\n!\ninterface GigabitEthernet0/0/1.100\n encapsulation dot1Q 100\n vrf forwarding RED\n ip address 192.0.2.2 255.255.255.192\n!\n{line}\n"
    );
    let rib = RIB.replace(
        "S*    0.0.0.0/0 [1/0] via 198.51.100.1 (default)",
        "S        192.0.2.5/32 is directly connected, Null0",
    );
    let inputs = vec![Input::Iosxe {
        name: "edge1".into(),
        config: config.into_bytes(),
        file: "edge1/config".into(),
        collected: Collected::default(),
        sections: with_section("rib", &rib),
    }];
    let layer = Layer::Source(SourcePatch::PatchStanza {
        device: "edge1".into(),
        section: "config".into(),
        path: vec![Step::new(line)],
        op: StanzaOp::Delete,
    });
    let e = assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &[layer]).unwrap();
    let t = e.builder.build().unwrap();
    let (_, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/1.100",
        "192.0.2.20",
        "192.0.2.5",
        443,
    ));
    assert!(has(&steps, "192.0.2.0/26"), "{steps:?}");

    let routes = kinds(&t, "RED");
    assert!(!routes.contains_key("192.0.2.5/32"));
    assert!(routes.contains_key("192.0.2.0/26"));
    assert!(
        has(
            &steps,
            "route 192.0.2.0/26 in VRF RED connected on GigabitEthernet0/0/1.100"
        ),
        "{steps:?}"
    );
    assert!(!has(&steps, "discard route"));
}

#[test]
fn a_connected_loopback_host_route_matches_only_on_its_own_interface() {
    use rsim_guard::Category;
    for (interface, expected) in [
        ("Loopback0", Category::Match),
        ("GigabitEthernet0/0/0", Category::Differ),
    ] {
        let rib = RIB.replace(
            "L        192.0.2.255/32 is directly connected, Loopback0",
            &format!("C        192.0.2.255/32 is directly connected, {interface}"),
        );
        let estate = estate_with(with_section("rib", &rib));
        let row = estate.guard["edge1"]
            .iter()
            .find(|row| row.prefix.to_string() == "192.0.2.255/32")
            .unwrap();
        assert_eq!(row.category, expected, "{row:?}");
    }
}

#[test]
fn a_truncated_ipv6_table_cannot_prove_no_route() {
    let partial = "IPv6 Routing Table - default - 4 entries\nCodes: C - Connected\n";
    let zero = "IPv6 Routing Table - default - 0 entries\n";
    let complete = "IPv6 Routing Table - default - 2 entries\nS   2001:DB8:200::/48 [1/0]\n     via FE80::1, GigabitEthernet0/0/5\n     via FE80::2, GigabitEthernet0/0/5\nL   FF00::/8 [0/0]\n     via Null0, receive\n";
    let short = complete.replace("2 entries", "3 entries");
    for (all, global, known) in [
        (partial, None, false),
        ("IPv6 Routing Table - default - 1", None, false),
        ("IPv6 Routing Table - default - xx entries", None, false),
        ("IPv6 Routing Table - default - 1 path", None, false),
        (zero, None, true),
        ("Codes: C - Connected\n", None, false),
        (complete, None, true),
        (short.as_str(), None, false),
        (partial, Some(complete), true),
        (
            partial,
            Some("IPv6 Routing Table - BLUE - 0 entries\n"),
            false,
        ),
        (partial, Some(""), false),
    ] {
        let mut s = with_section("rib_ipv6", all);
        if let Some(text) = global {
            s.insert(
                "rib_ipv6_global".into(),
                (text.as_bytes().to_vec(), "edge1/rib_ipv6_global".into()),
            );
        }
        let config = enable_office_ipv6(&config_with(
            "ipv6 route ::/0 2001:db8:3::1\n",
            "ipv6 unicast-routing\n",
        ));
        let t = assemble(vec![Input::Iosxe {
            name: "edge1".into(),
            config: config.into_bytes(),
            file: "edge1/config".into(),
            collected: Collected::default(),
            sections: s,
        }])
        .builder
        .build()
        .unwrap();
        let probe = run(
            &t,
            "GigabitEthernet0/0/5",
            "2001:db8::1",
            "2001:db8:100::1",
            443,
        );
        let (verdict, steps) = only(&probe);
        let cause = if known {
            ReasonCode::NoRoute
        } else if all.starts_with("Codes:") {
            ReasonCode::NotCollected
        } else {
            ReasonCode::IncompleteTable
        };
        let miss = terminal(&probe, verdict, "edge1/route", cause);
        if cause == ReasonCode::IncompleteTable {
            assert!(
                miss.provenance
                    .iter()
                    .any(|span| span.file.as_ref() == "edge1/rib_ipv6" && span.first_line == 1),
                "{all} {global:?} {miss:?}"
            );
        }
        assert_eq!(
            verdict,
            if known {
                VerdictKind::Drop
            } else {
                VerdictKind::Unknown
            },
            "{all} {global:?} {steps:#?}"
        );
        assert!(
            has(
                &steps,
                if known {
                    "no route in VRF default"
                } else if all.starts_with("Codes:") {
                    "route ::/0 in VRF default, vrf route table not collected"
                } else {
                    "route ::/0 in VRF default, collected route or address rows not read"
                }
            ),
            "{steps:#?}"
        );
        let (_, steps) = only(&lan(&t));
        assert!(has(&steps, "route 198.51.100.64/26"), "{steps:#?}");
        assert_office_route(&lan(&t));
    }

    let connected = ipv6_estate(true).builder.build().unwrap();
    let local = run(
        &connected,
        "GigabitEthernet0/0/5",
        "2001:db8:5::2",
        "2001:db8:5::1",
        443,
    );
    assert_eq!(only(&local).0, VerdictKind::Deliver);
    assert!(has(&only(&local).1, "2001:db8:5::1/128, address of edge1"));
}

const BLUE_ND: &str = "VRF: BLUE\nIPv6 Address Age Link-layer Addr State Interface\nFE80::1 0 0000.5e00.5328 REACH Gi0/0/7\n";

fn blue_peer(arp: &str, nd: &str, linked: bool) -> Twin {
    let config = config_with_all(&[
        (" ip policy route-map PBR-BLUE\n", " ipv6 enable\n"),
        ("ipv6 route ::/0 2001:db8:3::1\n", "ipv6 unicast-routing\n"),
        (
            " description BLUE storage\n",
            " description BLUE storage\n ipv6 address 2001:db8:7::1/64\n",
        ),
    ]);
    let doc = iosxe::read_text(config.as_bytes());
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let rib = RIB.replace(
        "% Route table of this VRF is incomplete\n",
        "S        198.51.100.64/26 [1/0] via 198.51.100.40\n",
    );
    let mut s = with_section("rib", &rib);
    for (name, text) in [
        ("arp_vrfs", arp),
        ("ipv6_neighbors_vrfs", nd),
        (
            "rib_ipv6",
            "IPv6 Routing Table - BLUE - 2 entries\nS   2001:DB8:100::/48 [1/0]\n     via FE80::1, GigabitEthernet0/0/7\nS   2001:DB8:200::/48 [1/0]\n     via 198.51.100.40, GigabitEthernet0/0/7\n",
        ),
    ] {
        s.insert(
            name.into(),
            (text.as_bytes().to_vec(), format!("edge1/{name}")),
        );
    }
    let mut ext = External::default();
    if linked {
        ext.peers.insert(
            "GigabitEthernet0/0/7".into(),
            vec![Peer {
                target: FunctionId::new("isp/in/eth0"),
                far: ("isp".into(), "eth0".into()),
                provenance: vec![SourceSpan::line("isp.links", 1)],
                remote: None,
            }],
        );
    }
    let (low, _) = iosxe::lower(
        "edge1",
        "edge1/config".into(),
        &iosxe::profile(),
        &cfg,
        &s,
        &ext,
    );
    let mut b = TwinBuilder::new();
    for f in low.functions {
        b.add_arc(f);
    }
    for x in low.edges {
        b.edge_interface(x);
    }
    if linked {
        add_isp(&mut b);
    }
    b.build().unwrap()
}

fn from_blue(t: &Twin, dst: &str) -> Answer {
    let src = if dst.contains(':') {
        "2001:db8:9::9"
    } else {
        "192.0.2.140"
    };
    run(t, "GigabitEthernet0/0/1.200", src, dst, 443)
}

#[test]
fn only_a_neighbour_of_the_selected_vrf_and_interface_resolves() {
    let empty =
        "VRF: BLUE\nProtocol  Address          Age (min)  Hardware Addr   Type   Interface\n";
    let red = ARP_VRF_BLUE
        .replace("VRF: BLUE", "VRF: RED")
        .replace("5328", "5305");
    let other = ARP_VRF_BLUE.replace("GigabitEthernet0/0/7", "GigabitEthernet0/0/1.200");
    for arp in [format!("{empty}{red}"), other, empty.to_string()] {
        let t = blue_peer(&arp, BLUE_ND, true);
        let (verdict, steps) = only(&from_blue(&t, "198.51.100.77"));
        assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
        assert!(
            has(&steps, "198.51.100.40 not in the ARP table"),
            "{steps:#?}"
        );
        assert!(!has(&steps, "00:00:5e:00:53:05") && !has(&steps, "isp/in/eth0"));
    }
    let t = blue_peer(&format!("{red}{ARP_VRF_BLUE}"), BLUE_ND, true);
    let (verdict, steps) = only(&from_blue(&t, "198.51.100.77"));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(
        has(&steps, "198.51.100.40, 00:00:5e:00:53:28") && has(&steps, "isp/in/eth0"),
        "{steps:#?}"
    );
}

#[test]
fn arp_and_nd_fail_independently_in_one_vrf() {
    let incomplete = BLUE_ND.replace("REACH", "INCMP");
    let wrong = BLUE_ND.replace("Gi0/0/7", "Gi0/0/1.200");
    let red = BLUE_ND.replace("BLUE", "RED");
    for (arp, nd, linked, arp_ok, nd_ok) in [
        ("VRF: BLUE failed\n", BLUE_ND, true, false, true),
        (ARP_VRF_BLUE, "VRF: BLUE failed\n", true, true, false),
        (ARP_VRF_BLUE, incomplete.as_str(), true, true, false),
        (ARP_VRF_BLUE, wrong.as_str(), true, true, false),
        (ARP_VRF_BLUE, red.as_str(), true, true, false),
        (ARP_VRF_BLUE, BLUE_ND, false, true, true),
        (ARP_VRF_BLUE, BLUE_ND, true, true, true),
    ] {
        let t = blue_peer(arp, nd, linked);
        for (dst, works) in [
            ("198.51.100.77", arp_ok),
            ("2001:db8:100::1", nd_ok),
            ("2001:db8:200::1", arp_ok),
        ] {
            let a = from_blue(&t, dst);
            let (verdict, steps) = only(&a);
            assert_eq!(
                has(&steps, "isp/in/eth0"),
                linked && works,
                "{dst} {steps:#?}"
            );
            if works && linked {
                if dst == "198.51.100.77" {
                    assert_eq!(verdict, VerdictKind::Deliver, "{steps:?}");
                    assert!(has(&steps, "deliver to server on eth1"));
                } else {
                    terminal(&a, VerdictKind::Drop, "isp/route", ReasonCode::NoRoute);
                }
            } else if works {
                terminal(
                    &a,
                    VerdictKind::Unknown,
                    "edge1/out/GigabitEthernet0/0/7",
                    ReasonCode::NoLink,
                );
            } else {
                let last = *a.branches().next().unwrap().steps.last().unwrap();
                if !arp_ok {
                    assert_eq!(last.function.as_str(), "edge1/arp/BLUE", "{dst} {steps:?}");
                    assert!(
                        has(&steps, "via 198.51.100.40 on GigabitEthernet0/0/7"),
                        "{steps:?}"
                    );
                } else {
                    assert!(
                        has(&steps, "via fe80::1 on GigabitEthernet0/0/7"),
                        "{steps:?}"
                    );
                    assert!(
                        last.function.as_str() == "edge1/nd/BLUE"
                            || last.function.as_str() == "edge1/nexthop",
                        "{nd} {steps:?}"
                    );
                }
                assert!(
                    last.reason.detail.contains("BLUE")
                        || last.reason.detail.contains("GigabitEthernet0/0/7"),
                    "{steps:?}"
                );
            }
            if !works || !linked {
                assert_eq!(verdict, VerdictKind::Unknown, "{dst} {steps:#?}");
            }
            if !arp_ok && !works {
                assert!(
                    has(&steps, "ARP table command of VRF BLUE failed"),
                    "{steps:#?}"
                );
            }
            if dst == "2001:db8:100::1" && nd_ok {
                assert!(
                    spans_of(&a, "edge1/nexthop")
                        .contains(&"edge1/ipv6_neighbors_vrfs:3-3".to_string()),
                    "{steps:#?}"
                );
            }
        }
    }
}

#[test]
fn without_sections_a_static_only_vrf_reports_the_table_as_not_collected() {
    let config = "hostname edge1\ninterface GigabitEthernet0/0/0\n ip address 192.0.2.1 255.255.255.0\n!\nip route 0.0.0.0 0.0.0.0 192.0.2.254\n";
    let t = twin_with_config_and_sections(config, BTreeMap::new());
    let a = run(&t, "GigabitEthernet0/0/0", "192.0.2.2", "203.0.113.1", 443);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:?}");
    assert!(has(&steps, "vrf route table not collected"), "{steps:?}");
    assert!(
        a.branches()
            .flat_map(|b| b.steps)
            .any(|s| s.reason.code == rsim_core::ReasonCode::NotCollected
                && !s.provenance.is_empty())
    );

    let last = terminal(
        &a,
        VerdictKind::Unknown,
        "edge1/route",
        ReasonCode::NotCollected,
    );
    assert!(last.reason.detail.contains("in VRF default"));
    assert!(
        last.provenance.iter().any(
            |span| span.file.as_ref() == "edge1/config" && matches!(span.first_line, 2 | 3 | 5)
        ),
        "{last:?}"
    );
    let rib = "Gateway of last resort is 192.0.2.254 to network 0.0.0.0\n\nS*    0.0.0.0/0 [1/0] via 192.0.2.254\nC     192.0.2.0/24 is directly connected, GigabitEthernet0/0/0\nL     192.0.2.1/32 is directly connected, GigabitEthernet0/0/0\n";
    let recovered = twin_with_config_and_sections(
        config,
        BTreeMap::from([(
            "rib_global".into(),
            (rib.as_bytes().to_vec(), "edge1/rib_global".into()),
        )]),
    );
    let good = run(
        &recovered,
        "GigabitEthernet0/0/0",
        "192.0.2.2",
        "203.0.113.1",
        443,
    );
    assert!(
        has(
            &only(&good).1,
            "route 0.0.0.0/0 in VRF default via 192.0.2.254"
        ),
        "{:?}",
        show(&good)
    );
}

#[test]
fn a_legend_only_ipv4_table_cannot_prove_no_route() {
    for (ending, expected) in [
        ("", VerdictKind::Unknown),
        ("Gateway of last resort is not set\n", VerdictKind::Drop),
    ] {
        let t = twin_with(with_section(
            "rib",
            &format!("Codes: L - local, C - connected\n{ending}"),
        ));
        let a = run(
            &t,
            "GigabitEthernet0/0/5",
            "192.0.2.200",
            "198.51.100.77",
            443,
        );
        let (actual, steps) = only(&a);
        assert_eq!(actual, expected, "{steps:?}");
        assert_eq!(
            has(&steps, "no route in VRF default"),
            !ending.is_empty(),
            "{steps:?}"
        );
    }
}

#[test]
fn an_error_in_the_all_vrf_section_has_a_source_beside_a_good_global_table() {
    let mut s = with_section(
        "rib_global",
        "Gateway of last resort is 198.51.100.5 to network 0.0.0.0\n\nS*    0.0.0.0/0 [1/0] via 198.51.100.5\n",
    );
    s.insert(
        "rib".into(),
        (
            b"% Invalid input detected at '^' marker.\n".to_vec(),
            "edge1/rib".into(),
        ),
    );
    let doc = iosxe::read_text(CONFIG);
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    let rib = iosxe::state::read(&s, &iosxe::names(&cfg))
        .l3
        .rib
        .unwrap()
        .unwrap();
    assert_eq!(rib.paths.len(), 1);
    assert_eq!(rib.paths[0].vrf, "default");
    assert_eq!(rib.paths[0].span.file.as_ref(), "edge1/rib_global");
    assert!(rib.unread.is_empty());
    assert!(
        rib.notes.iter().any(|n| n.contains("edge1/rib")
            && n.contains("line 1")
            && n.contains("Invalid input detected")),
        "{:?}",
        rib.notes
    );
}

#[test]
fn overlapping_nat_lists_keep_an_early_permit_and_scope_the_deny() {
    use rsim_core::FieldValue;
    let first = "ip nat inside source list NAT-INSIDE pool PUBLIC overload";
    let next = "ip nat inside source list 10 pool SECOND overload";
    let config = config_with(
        " 20 permit host 192.0.2.200\n",
        " 15 deny host 192.0.2.201\n 20 permit 192.0.2.200 0.0.0.3\n",
    ).replace("access-list 10 permit 192.0.2.250\n", "access-list 10 permit 192.0.2.201\naccess-list 10 permit 192.0.2.202\naccess-list 10 permit 192.0.2.207\n");
    for reverse in [false, true] {
        let rules = if reverse {
            format!("{next}\n{first}")
        } else {
            format!("{first}\n{next}")
        };
        let text = config.replace(
            &format!(
                "{first}\nip nat inside source list 10 interface GigabitEthernet0/0/3 overload"
            ),
            &format!("ip nat pool SECOND 203.0.113.33 203.0.113.33 prefix-length 32\n{rules}"),
        );
        let t = twin_of_config(&text);
        for (host, result) in [
            ("192.0.2.200", Some("203.0.113.32")),
            ("192.0.2.201", reverse.then_some("203.0.113.33")),
            (
                "192.0.2.202",
                Some(if reverse {
                    "203.0.113.33"
                } else {
                    "203.0.113.32"
                }),
            ),
            ("192.0.2.207", Some("203.0.113.33")),
            ("192.0.2.208", Some("192.0.2.208")),
        ] {
            let h = header(host, 40000, "198.51.100.77", 443);
            let a = Executor::new(&t)
                .run(
                    &Query::path(&t, &h)
                        .with_ingress("edge1", "GigabitEthernet0/0/5")
                        .without_reply(),
                )
                .unwrap();
            let b = a.branches().next().unwrap();
            let s = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "edge1/snat")
                .unwrap();
            if let Some(address) = result {
                let w = s.output.witness().unwrap();
                assert_eq!(w.original.src_ip, FieldValue::Known(ip(host)));
                assert_eq!(
                    w.current.src_ip,
                    FieldValue::Known(ip(address)),
                    "{host} {:?}",
                    s.reason
                );
            } else {
                assert_eq!(b.verdict.kind(), VerdictKind::Unknown);
                assert!(
                    s.reason
                        .detail
                        .contains("a deny of a NAT ACL before another NAT rule")
                );
                let line = line_of(&text, " 15 deny host 192.0.2.201");
                assert!(s.provenance.iter().any(|span| span.first_line == line));
            }
        }
    }
}

#[test]
fn an_xe_default_exit_needs_its_gateway_and_a_resolved_neighbour() {
    let config = std::str::from_utf8(CONFIG)
        .unwrap()
        .replace(" zone-member security OUTSIDE\n", "")
        .replace(" crypto map VPN\n", "")
        .replace(" ip verify unicast source reachable-via rx\n", "");
    for arp in [true, false, true] {
        let mut observed = sections();
        if !arp {
            let text = include_str!("../fixtures/iosxe/arp.txt")
                .lines()
                .filter(|s| !s.starts_with("Internet  198.51.100.1 "))
                .collect::<Vec<_>>()
                .join("\n");
            observed = with_section("arp", &text);
        }
        let t = assemble(vec![Input::Iosxe {
            name: "edge1".into(),
            config: config.as_bytes().to_vec(),
            file: "edge1/config".into(),
            collected: Collected::default(),
            sections: observed,
        }])
        .builder
        .build()
        .unwrap();
        // The ARP key is the same in both cases. Only the default route
        // selects it as an external gateway. WAN-OUT queues EF (46)
        // separately without changing either class's marking.
        for (dst, route, resolved) in [
            (
                "203.0.113.100",
                "route 0.0.0.0/0 in VRF default via 198.51.100.1",
                VerdictKind::Exit,
            ),
            (
                "198.51.100.1",
                "route 198.51.100.0/30 in VRF default connected",
                VerdictKind::Unknown,
            ),
        ] {
            let packet = header("192.0.2.200", 40000, dst, 443);
            let answer = run(&t, "GigabitEthernet0/0/5", "192.0.2.200", dst, 443);
            let paths = show(&answer);
            assert_eq!(paths.len(), if arp { 2 } else { 1 }, "{paths:#?}");
            let mut voice = 0;
            for (branch, (kind, steps)) in answer.branches().zip(&paths) {
                assert!(has(steps, route), "{steps:?}");
                assert!(has(steps, "snat translated to 203.0.113.32"), "{steps:?}");
                let arena = branch.packets.arena();
                let all = rsim_core::PacketSet::single(arena, &packet);
                if !arp {
                    assert_eq!(*kind, VerdictKind::Unknown, "{steps:?}");
                    assert!(has(steps, "198.51.100.1 not in the ARP table"), "{steps:?}");
                    assert!(
                        !has(steps, "qos-out/") && !has(steps, "exit at"),
                        "{steps:?}"
                    );
                    assert_eq!(branch.packets.project_original(), all);
                    continue;
                }
                assert_eq!(*kind, resolved, "{steps:?}");
                assert!(
                    has(steps, "nexthop 198.51.100.1, 00:00:5e:00:53:01"),
                    "{steps:?}"
                );
                if resolved == VerdictKind::Unknown {
                    assert!(
                        has(steps, "no link on interface GigabitEthernet0/0/0"),
                        "{steps:?}"
                    );
                }
                assert!(
                    branch
                        .steps
                        .iter()
                        .any(|s| s.function.as_str() == "edge1/nexthop"
                            && s.provenance.contains(&SourceSpan::new("edge1/arp", 5, 5)))
                );
                let ef = rsim_core::PacketSet::single(arena, &packet.clone().with_dscp(46));
                let class = if has(steps, "WAN-OUT rule VOICE,") {
                    voice += 1;
                    ef
                } else {
                    assert!(has(steps, "WAN-OUT rule class-default,"), "{steps:?}");
                    all.difference(&ef)
                };
                let binding = line_of(&config, " service-policy output WAN-OUT");
                assert!(branch.steps.iter().any(|s| s.function.as_str()
                    == "edge1/qos-out/GigabitEthernet0/0/0"
                    && s.provenance.iter().any(|p| p.first_line == binding)));
                let fields = &[rsim_core::HeaderField::Dscp];
                assert_eq!(
                    branch.packets.project_with_original(fields),
                    class.project_with_original(fields)
                );
            }
            assert_eq!(voice, usize::from(arp), "{paths:#?}");
            if arp {
                for code in [0, 45, 46, 47, 63] {
                    let query = Query::path(&t, &packet.clone().with_dscp(code))
                        .with_ingress("edge1", "GigabitEthernet0/0/5")
                        .without_reply();
                    let (kind, steps) = only(&Executor::new(&t).run(&query).unwrap());
                    let class = if code == 46 { "VOICE" } else { "class-default" };
                    assert_eq!(kind, resolved, "{steps:?}");
                    assert!(has(&steps, &format!("WAN-OUT rule {class},")), "{steps:?}");
                }
            }
        }
    }
}

#[test]
fn the_xe_ipv6_table_survives_a_missing_ipv4_section() {
    let mut s = with_section(
        "rib_ipv6_global",
        "IPv6 Routing Table - default - 0 entries\n",
    );
    assert!(s.remove("rib").is_some());
    s.remove("rib_global");
    let config = enable_office_ipv6(&config_with(
        "ipv6 route ::/0 2001:db8:3::1\n",
        "ipv6 unicast-routing\n",
    ));
    let t = assemble(vec![Input::Iosxe {
        name: "edge1".into(),
        config: config.into_bytes(),
        file: "edge1/config".into(),
        collected: Collected::default(),
        sections: s,
    }])
    .builder
    .build()
    .unwrap();
    let (v, steps) = only(&run(
        &t,
        "GigabitEthernet0/0/5",
        "2001:db8::1",
        "2001:db8:100::1",
        443,
    ));
    assert_eq!(v, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "no route in VRF default"), "{steps:#?}");
    let (v, steps) = only(&lan(&t));
    assert_eq!(v, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "vrf route table not collected"), "{steps:#?}");
}

#[test]
fn incomplete_wrapped_routes_stay_in_their_original_vrf() {
    let parse = |text: &str| {
        iosxe::state::read(&with_section("rib", text), &Default::default())
            .l3
            .rib
            .unwrap()
            .unwrap()
    };
    let head = "Routing Table: BLUE\nGateway of last resort is not set\nS    198.51.100.0/24";
    for tail in [
        "",
        "\nS    203.0.113.0/24 [1/0] via 192.0.2.1",
        "\nRouting Table: RED\nGateway of last resort is not set",
        " [1/0] via 192.0.2.999, Gi0/0/1",
        "\n     [1/0] via unknown",
    ] {
        let rib = parse(&format!("{head}{tail}"));
        let gap = &rib.unread[0];
        assert_eq!(gap.vrf.as_deref(), Some("BLUE"));
        assert_eq!(gap.prefix, Some("198.51.100.0/24".parse().unwrap()));
        assert_eq!(gap.span.first_line, 3);
        assert!(rib.paths.iter().all(|p| Some(p.prefix) != gap.prefix));
    }
    let complete = parse(&format!(
        "{head}\n      [1/0] via 192.0.2.1, Gi0/0/1\nC    203.0.113.0/24 is directly connected, Gi0/0/1"
    ));
    assert!(complete.unread.is_empty());
    assert_eq!(complete.paths.len(), 2);
    assert_eq!(complete.paths[0].gateway, Some(ip("192.0.2.1")));
    assert_eq!(
        (
            complete.paths[0].span.first_line,
            complete.paths[0].span.last_line
        ),
        (3, 4)
    );
    assert_eq!(complete.paths[1].gateway, None);
}

#[test]
fn an_unfinished_route_overrides_only_the_affected_part_of_a_default() {
    let text = "Gateway of last resort is not set\nS    0.0.0.0/0 is directly connected, Null0\nS    198.51.100.128/25 is directly connected, Null0\nS    198.51.100.0/24";
    let t = twin_with(with_section("rib", text));
    for (dst, expected) in [
        ("198.51.100.42", VerdictKind::Unknown),
        ("198.51.100.200", VerdictKind::Drop),
        ("203.0.113.42", VerdictKind::Drop),
    ] {
        let a = run(&t, "GigabitEthernet0/0/5", "192.0.2.200", dst, 443);
        assert_eq!(only(&a).0, expected, "{dst}");
        if expected == VerdictKind::Unknown {
            assert!(spans_of(&a, "edge1/route").contains(&"edge1/rib:4-4".to_string()));
        }
    }
}

#[test]
fn the_complete_default_table_keeps_its_source_when_the_other_header_is_cut() {
    let complete = "IPv6 Routing Table - default - 1 entry\nS   2001:DB8:ABC::/48 [1/0]\n     via 2001:DB8:2::2\n";
    let header = "IPv6 Routing Table - default - 1 entry";
    let blue = "IPv6 Routing Table - BLUE - 1 entries\nS   2001:DB8:ABC::/48 [1/0]\n     via 2001:DB8:3::2\n";
    let mut broken = vec![
        format!("{header}\nS 2001:DB8:ABC::/48 [1/0]"),
        format!("{complete}IPv6 Routing Table - default - 0 entries"),
        format!("{complete}L FF00::/8 [0/0]\n     via Null0, receive\n"),
        "% Command refused".into(),
        "Codes: C - Connected".into(),
        "IPv6 Routing Table - default - xx entries".into(),
        "IPv6 Routing Table - default - 1 path".into(),
    ];
    broken.extend((0..=header.len()).map(|i| header[..i].to_string()));
    for bad in &broken {
        for (wild, global, selected) in [
            (complete, bad.as_str(), "wild"),
            (bad.as_str(), complete, "global"),
        ] {
            let inputs = BTreeMap::from([
                (
                    "rib_ipv6".into(),
                    (format!("{wild}\n{blue}").into_bytes(), "wild".into()),
                ),
                (
                    "rib_ipv6_global".into(),
                    (global.as_bytes().to_vec(), "global".into()),
                ),
            ]);
            let st = iosxe::state::read(&inputs, &Default::default());
            let (winner, broken, file) = if selected == "wild" {
                ("rib_ipv6", "rib_ipv6_global", "global")
            } else {
                ("rib_ipv6_global", "rib_ipv6", "wild")
            };
            let evidence = &st.ipv6_routes;
            assert_eq!(evidence.selected["default"], winner, "{bad:?} {evidence:?}");
            assert_eq!(evidence.selected["BLUE"], "rib_ipv6");
            assert!(!evidence.unread.contains_key(winner));
            if let Some(issues) = evidence.unread.get(broken) {
                assert!(!issues.is_empty());
                for issue in issues {
                    assert_eq!(issue.span.file.as_ref(), file);
                    assert!(
                        (1..=bad.lines().count().max(1) as u32).contains(&issue.span.first_line),
                        "{bad:?} {evidence:?}"
                    );
                }
            } else {
                assert_eq!(file, "wild");
                assert!(
                    bad.is_empty() || bad.starts_with("Codes:") || header.starts_with(bad),
                    "{bad:?} {evidence:?}"
                );
            }
            let rib = st.l3.rib.unwrap().unwrap();
            assert!(rib.unread.is_empty(), "{bad:?} {rib:?}");
            for (vrf, gw, source, line) in [
                (
                    "BLUE",
                    "2001:db8:3::2",
                    "wild",
                    2 + u32::try_from(wild.split('\n').count()).unwrap(),
                ),
                ("default", "2001:db8:2::2", selected, 2),
            ] {
                let paths: Vec<_> = rib.paths.iter().filter(|p| p.vrf == vrf).collect();
                assert_eq!(paths.len(), 1, "{bad:?} {rib:?}");
                assert_eq!(paths[0].gateway, Some(ip(gw)));
                assert_eq!(paths[0].span, SourceSpan::new(source, line, line + 1));
            }
        }
    }
}

#[test]
fn an_unread_ipv6_path_does_not_hide_a_proven_more_specific_route() {
    let config = enable_office_ipv6(&config_with(
        "ipv6 route ::/0 2001:db8:3::1\n",
        "ipv6 unicast-routing\n",
    ));
    let table = "IPv6 Routing Table - default - 2 entries\nS 2001:DB8::/32 [1/0]\nS 2001:DB8:ABC::/48 [1/0]\n     via Null0, directly connected\n";
    let estate = assemble(vec![Input::Iosxe {
        name: "edge1".into(),
        config: config.into_bytes(),
        file: "edge1/config".into(),
        collected: Collected::default(),
        sections: with_section("rib_ipv6", table),
    }]);
    assert!(estate.unread_sections["edge1"].contains("rib_ipv6"));
    let t = estate.builder.build().unwrap();
    let route = |dst| run(&t, "GigabitEthernet0/0/5", "2001:db8:1::2", dst, 443);
    let known = route("2001:db8:abc::7");
    assert_eq!(only(&known).0, VerdictKind::Drop);
    assert!(spans_of(&known, "edge1/route").contains(&"edge1/rib_ipv6:3-4".to_string()));
    let missing = route("2001:db8:de::7");
    assert_eq!(only(&missing).0, VerdictKind::Unknown);
    assert!(spans_of(&missing, "edge1/route").contains(&"edge1/rib_ipv6:2-2".to_string()));
    let negative = route("2001:db9::1");
    assert_eq!(only(&negative).0, VerdictKind::Drop);
    assert!(has(&only(&negative).1, "no route in VRF default"));
}

#[test]
fn an_observed_ipv4_filter_is_checked_on_the_packet_before_translation() {
    let source = include_str!("../fixtures/iosxe/acls.txt");
    let ace = "20 permit tcp any host 203.0.113.20 eq 443";
    for (replacement, field) in [
        ("20 deny tcp any host 203.0.113.20 eq 443", "action"),
        (
            "20 permit tcp any host 203.0.113.20 eq 8443",
            "destination port",
        ),
        (
            "20 permit 6 any 203.0.113.20 0.0.0.0 range 443 443 (12 matches)",
            "",
        ),
        (ace, ""),
    ] {
        let estate = estate_with(with_section("acls", &source.replace(ace, replacement)));
        let issues: Vec<_> = estate
            .validation
            .iter()
            .filter(|v| v.object == "WAN2-IN")
            .collect();
        if field.is_empty() {
            assert!(issues.is_empty(), "{issues:?}");
        } else {
            assert_eq!(issues.len(), 1, "{issues:?}");
            let issue = issues[0];
            assert!(issue.spans.contains(&SourceSpan::line("edge1/config", 282)));
            assert!(issue.spans.contains(&SourceSpan::line("edge1/acls", 24)));
            assert!(matches!(&issue.problem,
                rsim_ingest::estate::EvidenceProblem::Acl { rule: Some(20), fields, .. }
                if fields == &[field]));
        }
        let twin = estate.builder.build().unwrap();
        for port in [443, 22] {
            let ans = run(
                &twin,
                "GigabitEthernet0/0/4",
                "198.51.100.77",
                "203.0.113.20",
                port,
            );
            let mut seen = Vec::new();
            ans.visit_steps(|s| {
                if let Some(check) = &s.reason.acl {
                    seen.push(check);
                    assert!(s.provenance.contains(&SourceSpan::line("edge1/acls", 24)));
                }
            });
            let branch = ans.branches().next().unwrap();
            let acl = branch
                .steps
                .iter()
                .position(|s| s.function.as_str() == "edge1/acl-in/GigabitEthernet0/0/4")
                .unwrap();
            let dnat = branch
                .steps
                .iter()
                .position(|s| s.function.as_str() == "edge1/dnat");
            assert_tuple(
                &branch.steps[acl].input,
                header("198.51.100.77", 40000, "203.0.113.20", port),
            );
            if port == 443 {
                let dnat = dnat.unwrap();
                assert!(acl < dnat);
                assert_tuple(
                    &branch.steps[dnat].output,
                    header("198.51.100.77", 40000, "192.0.2.220", 443),
                );
            } else {
                assert!(dnat.is_none());
                assert_eq!(branch.verdict.kind(), VerdictKind::Drop);
            }
            if port == 443 && !field.is_empty() {
                assert!(branch.steps[acl].reason.acl.is_some());
                terminal(
                    &ans,
                    VerdictKind::Unknown,
                    "edge1/out/GigabitEthernet0/0/5",
                    ReasonCode::NoLink,
                );
                assert!(
                    ans.summary
                        .iter()
                        .all(|part| part.summary.kind() == Some(VerdictKind::Unknown))
                );
                assert_eq!(seen.len(), 1);
                assert_eq!(seen[0].configured, "permit");
                assert_eq!(seen[0].observed, "deny");
                assert!(has(&only(&ans).1, "dnat translated"));
            } else {
                assert!(seen.is_empty());
            }
        }
    }
}

#[test]
fn observed_tcp_flags_ignore_alternative_order_and_distinguish_match_all() {
    let source = include_str!("../fixtures/iosxe/acls.txt");
    let rule = "20 permit tcp any host 203.0.113.20 eq 443";
    let config = config_with(rule, &format!("{rule} ack rst"));
    for (flags, differs) in [
        ("rst ack", false),
        ("match-any +rst +ack", false),
        ("established", false),
        ("match-all +rst +ack", true),
        ("ack rst", false),
    ] {
        let observed = source.replace(rule, &format!("{rule} {flags} (3 matches)"));
        let estate = assemble(vec![Input::Iosxe {
            name: "edge1".into(),
            config: config.as_bytes().to_vec(),
            file: "edge1/config".into(),
            collected: Collected::default(),
            sections: with_section("acls", &observed),
        }]);
        let issues: Vec<_> = estate
            .validation
            .iter()
            .filter(|v| v.object == "WAN2-IN")
            .collect();
        assert_eq!(issues.len(), usize::from(differs), "{flags}: {issues:?}");
        if differs {
            let item = issues[0];
            assert!(matches!(&item.problem,
                rsim_ingest::estate::EvidenceProblem::Acl { rule: Some(20), fields, .. }
                if fields == &["TCP flags"]));
            assert!(item.spans.contains(&SourceSpan::line("edge1/config", 282)));
            assert!(item.spans.contains(&SourceSpan::line("edge1/acls", 24)));
        }
        let twin = estate.builder.build().unwrap();
        for bits in [2, 4, 16, 20] {
            let h = header("198.51.100.77", 40000, "203.0.113.20", 443).with_tcp_flags(bits);
            let q = Query::path(&twin, &h)
                .with_ingress("edge1", "GigabitEthernet0/0/4")
                .without_reply();
            let answer = Executor::new(&twin).run(&q).unwrap();
            let mut seen = Vec::new();
            answer.visit_steps(|s| {
                if let Some(check) = &s.reason.acl {
                    seen.push((check.configured, check.observed));
                }
            });
            if differs && matches!(bits, 4 | 16) {
                assert_eq!(seen, [("permit", "deny")]);
            } else {
                assert!(seen.is_empty(), "{flags} {bits} {seen:?}");
            }
            if bits == 2 {
                assert!(has(&only(&answer).1, "WAN2-IN default action"));
            } else {
                assert!(has(&only(&answer).1, "rule WAN2-IN/20"));
            }
        }
    }
}

#[test]
fn observed_acl_order_duplicates_gaps_and_bindings_are_independent() {
    use rsim_ingest::estate::EvidenceProblem;
    let original = include_str!("../fixtures/iosxe/acls.txt");
    let row = "20 permit tcp any host 203.0.113.20 eq 443";
    let next = "30 permit tcp any eq 443 host 203.0.113.20";
    let before = format!("{row}\n    {next}");
    for (text, field, unread) in [
        (
            original.replace(&before, &format!("{next}\n    {row}")),
            "sequence",
            false,
        ),
        (
            original.replace(row, &format!("{row}\n    {row}")),
            "duplicate sequence",
            true,
        ),
        (
            original.replace(row, "20 permit tcp any host"),
            "unread entry",
            true,
        ),
        (
            original.replace(
                row,
                "20 permit tcp host 198.51.100.100 host 203.0.113.20 eq 443",
            ),
            "source address",
            false,
        ),
        (
            original.replace(row, "20 permit udp any host 203.0.113.20 eq 443"),
            "protocol",
            false,
        ),
        (
            original.replace(
                row,
                "20 permit tcp any host 203.0.113.20 eq 443 established",
            ),
            "TCP flags",
            false,
        ),
        (
            original.replace(
                row,
                "20 permit tcp any host 203.0.113.20 eq 443 time-range WEEKEND (inactive)",
            ),
            "time range state",
            false,
        ),
        (
            original
                .split("Extended IP access list WAN2-IN")
                .next()
                .unwrap()
                .into(),
            "list unavailable",
            true,
        ),
    ] {
        let estate = estate_with(with_section("acls", &text));
        assert!(estate.validation.iter().any(|issue|issue.object=="WAN2-IN" && matches!(&issue.problem,
            EvidenceProblem::Acl {fields,unread:gap,..} if fields.contains(&field) && *gap==unread
        )),"{field} {:?}",estate.validation);
    }
    let report = "GigabitEthernet0/0/4 is up, line protocol is up\n  Inbound access list is not set\n  Outgoing access list is not set\n";
    let e = estate_with(with_section("acl_bindings", report));
    let binding = e.validation.iter().find(|v| v.object == "WAN2-IN").unwrap();
    assert!(
        matches!(&binding.problem,EvidenceProblem::Acl{direction:Some("in"),fields,..} if fields==&["binding"])
    );
    assert!(
        binding
            .spans
            .contains(&SourceSpan::line("edge1/acl_bindings", 2))
    );
    let t = e.builder.build().unwrap();
    let ssh = run(
        &t,
        "GigabitEthernet0/0/4",
        "198.51.100.77",
        "203.0.113.20",
        22,
    );
    assert_eq!(only(&ssh).0, VerdictKind::Drop);
    let branch = ssh.branches().next().unwrap();
    let compared = branch.steps.last().unwrap().reason.acl.as_ref().unwrap();
    assert_eq!((compared.configured, compared.observed), ("deny", "permit"));
    let candidate = layered(
        &BTreeMap::new(),
        &[merge(
            "ip access-list extended WAN2-IN\n 20 deny tcp any host 203.0.113.20 eq 443\n",
        )],
    )
    .unwrap();
    assert!(candidate.validation.iter().all(|v| v.object != "WAN2-IN"));
}

#[test]
fn a_configured_gre_tunnel_is_unsupported_only_on_the_selected_path() {
    // The provider link is the physical path to the peer. The tunnel
    // subnet is reachable only after encapsulation, outside this profile.
    let native = std::str::from_utf8(CONFIG)
        .unwrap()
        .replace(" ip access-group WAN2-IN in\n", "");
    let ingress = "GigabitEthernet0/0/4";
    let query = |t: &Twin, dst: &str| {
        Executor::new(t)
            .run(
                &Query::path(t, &header("198.51.100.77", 40000, dst, 443))
                    .with_ingress("edge1", ingress),
            )
            .unwrap()
    };
    let original = linked_config(native.as_bytes(), &sections());
    let control = query(&original, "198.51.100.6");
    assert_eq!(
        only(&control).0,
        VerdictKind::Deliver,
        "{:?}",
        show(&control)
    );
    assert_eq!(only_reply(&control).0, VerdictKind::Deliver);
    let config = native.replace(
        "interface Loopback0",
        "interface Tunnel47
 ip address 172.18.47.1 255.255.255.252
 tunnel source GigabitEthernet0/0/4
 tunnel destination 198.51.100.77
 tunnel mode gre ip
 no shutdown
!
interface Loopback0",
    );
    let rib = RIB.replace(
        "S*    0.0.0.0/0",
        "C     172.18.47.0/30 is directly connected, Tunnel47
L     172.18.47.1/32 is directly connected, Tunnel47
S*    0.0.0.0/0",
    );
    let mut obs = with_section("rib", &rib);
    obs.get_mut("interfaces").unwrap().0.extend_from_slice(
        b"\nTunnel47 is up, line protocol is up
  Hardware is Tunnel
  Internet address is 172.18.47.1/30
  MTU 1476 bytes, BW 100 Kbit/sec, DLY 50000 usec,
",
    );
    let t = linked_config(config.as_bytes(), &obs);
    let inner = query(&t, "172.18.47.2");
    let branch = inner.branches().next().unwrap();
    let last = branch.steps.last().unwrap();
    assert_eq!(
        branch.verdict.kind(),
        VerdictKind::Unknown,
        "{:?}",
        show(&inner)
    );
    assert_eq!(
        last.reason.code,
        rsim_core::ReasonCode::UnhandledStanza,
        "{:?}",
        show(&inner)
    );
    assert!(
        last.reason.detail.contains("tunnel mode gre ip"),
        "{:?}",
        show(&inner)
    );
    assert!(last.provenance.iter().any(|s| &*s.file == "edge1/config"));
    assert!(inner.replies.is_empty());
    // Tunnel10 in the original capture has a fixed peer and default mode.
    let default_mode = query(&original, "203.0.113.254");
    let branch = default_mode.branches().next().unwrap();
    let step = branch.steps.last().unwrap();
    assert_eq!(
        step.reason.code,
        rsim_core::ReasonCode::UnhandledStanza,
        "{:?}",
        show(&default_mode)
    );
    assert!(step.reason.detail.contains("tunnel destination"));
    let multipoint = config.replace("tunnel mode gre ip", "tunnel mode gre multipoint");
    let doc = iosxe::read_text(multipoint.as_bytes());
    let cfg = iosxe::read(
        &doc,
        &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
    );
    assert!(
        cfg.interfaces
            .iter()
            .find(|i| i.name == "Tunnel47")
            .unwrap()
            .gre_peer
            .is_none()
    );
    let after = query(&t, "198.51.100.6");
    assert_eq!(only(&control), only(&after));
    assert_eq!(only_reply(&control), only_reply(&after));
    delta::same_path(
        &control,
        &query(
            &linked_config(native.as_bytes(), &sections()),
            "198.51.100.6",
        ),
    );
}
