//! The NX-OS coverage and the layer 3 lowering on a synthetic running config
//! with fake secrets.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsim_core::{
    Branch, Context, FieldValue, FlowState, FunctionId, Header, Outcome, PROTO_TCP, PROTO_UDP,
    PacketSet, SetSpec, VerdictKind, VrfId,
};
use rsim_engine::{Answer, Executor, Query, Twin, check_partition};
use rsim_functions::RouteLookup;
use rsim_ingest::collected::{
    Collected, LINKS_NOT_READ, LinkRow, MACS_NOT_READ, MacRow, NeighbourRow, ROUTES_NOT_READ,
    RouteRow, SpeedRow, UnreadRoute, UnreadRow, row_span,
};
use rsim_ingest::estate::{Estate, Input, assemble};
use rsim_ingest::route_tables::RouteTables;
use rsim_ingest::{State, classify, nxos};

const CONFIG: &[u8] = include_bytes!("../fixtures/nxos/leaf1-running-config.txt");

/// The fake secrets of the fixture.
const SECRETS: &[&str] = &[
    "FAKESALT",
    "FAKEHASH",
    "FAKETACACSKEY",
    "FAKETACACSHOSTKEY",
    "FAKECOMMUNITY",
    "FAKECOMMUNITYHOST",
    "0xFAKE",
    "FAKEKEYSTRING",
    "FAKEHSRPKEY",
    "FAKEOSPFKEY",
    "FAKEBGPPASSWORD",
    "FAKEUNLISTEDKEY",
];

fn no_secret(text: &str) {
    for s in SECRETS {
        assert!(!text.contains(s), "{s} is in {text}");
    }
}

fn route(vrf: &str, prefix: &str, protocol: &str, iface: &str, hop: Option<&str>) -> RouteRow {
    RouteRow {
        vrf: vrf.into(),
        prefix: prefix.into(),
        protocol: protocol.into(),
        selected: true,
        next_hop: hop.map(Into::into),
        interface: Some(iface.into()),
        kind: None,
        active: None,
        span: row_span("leaf1", "routes", "b1", 0),
        distance: None,
        metric: None,
    }
}

fn arp(iface: &str, ip: &str, mac: &str, i: u64) -> NeighbourRow {
    NeighbourRow {
        interface: iface.into(),
        ip: ip.into(),
        mac: Some(mac.into()),
        state: None,
        span: row_span("leaf1", "neighbours", "b2", i),
    }
}

fn mac_row(vlan: u64, mac: &str, port: &str, i: u64) -> MacRow {
    MacRow {
        vlan,
        mac: mac.into(),
        port: Some(port.into()),
        kind: Some("dynamic".into()),
        span: row_span("leaf1", "mac_table", "b3", i),
    }
}

fn link(iface: &str, mac: &str) -> LinkRow {
    LinkRow {
        interface: iface.into(),
        mac: Some(mac.into()),
        admin_up: None,
        oper_state: None,
        parent: None,
        vlan: None,
        span: row_span("leaf1", "links", "b4", 0),
    }
}

/// The collected state, with the short interface names of the NX-OS route,
/// ARP and MAC tables.
fn collected() -> Collected {
    Collected {
        routes: vec![
            route(
                "default",
                "0.0.0.0/0",
                "static",
                "Eth1/2",
                Some("198.51.100.2"),
            ),
            route("default", "192.0.2.0/26", "direct", "Vlan10", None),
            route("default", "192.0.2.128/26", "direct", "Vlan30", None),
            route("default", "198.51.100.0/30", "direct", "Eth1/2", None),
            route("default", "203.0.113.0/25", "direct", "Vlan50", None),
            route("default", "192.0.2.1/32", "hsrp", "Vlan10", None),
            route("RED", "192.0.2.64/26", "direct", "Vlan20", None),
            route("RED", "192.0.2.0/26", "direct", "Vlan60", None),
            route(
                "default",
                "10.0.0.0/8",
                "static",
                "Vlan10",
                Some("192.0.2.20"),
            ),
            route(
                "RED",
                "0.0.0.0/0",
                "static",
                "Eth1/2",
                Some("198.51.100.2%default"),
            ),
        ],
        neighbours: vec![
            arp("Ethernet1/2", "198.51.100.2", "00:00:5e:00:53:02", 0),
            arp("Vlan30", "192.0.2.130", "00:00:5e:00:53:a1", 1),
            arp("Vlan10", "192.0.2.10", "00:00:5e:00:53:a2", 2),
            arp("Vlan10", "192.0.2.5", "00:00:5e:00:53:a3", 3),
            arp("Vlan50", "203.0.113.50", "00:00:5e:00:53:a4", 4),
            arp("Vlan10", "192.0.2.11", "00:00:5e:00:53:b1", 5),
            arp("Vlan10", "192.0.2.12", "00:00:5e:00:53:c1", 6),
            arp("Vlan10", "192.0.2.20", "00:00:5e:00:53:e1", 7),
            arp("Vlan60", "192.0.2.10", "00:00:5e:00:53:d1", 8),
            arp("Vlan10", "192.0.2.30", "00:00:5e:00:53:f1", 9),
            arp("Vlan20", "192.0.2.70", "00:00:5e:00:53:a5", 10),
            arp("Vlan50", "203.0.113.60", "00:00:5e:00:53:a6", 11),
            arp("Vlan10", "192.0.2.13", "00:00:5e:00:53:b2", 12),
            arp("Vlan10", "192.0.2.14", "00:00:5e:00:53:b3", 13),
        ],
        macs: vec![
            mac_row(30, "00:00:5e:00:53:a1", "Eth1/5", 0),
            mac_row(10, "00:00:5e:00:53:a2", "Eth1/6", 1),
            mac_row(10, "00:00:5e:00:53:a3", "Eth1/6", 2),
            mac_row(50, "00:00:5e:00:53:a4", "Eth1/7", 3),
            mac_row(10, "00:00:0c:9f:f0:0a", "sup-eth1(R)", 4),
            mac_row(10, "00:00:5e:00:53:b1", "Po10", 5),
            mac_row(10, "00:00:5e:00:53:e1", "Eth1/6", 6),
            mac_row(60, "00:00:5e:00:53:d1", "Eth1/8", 7),
            mac_row(10, "00:00:5e:00:53:f1", "Eth1/9", 8),
            mac_row(20, "00:00:5e:00:53:a5", "Eth1/10", 9),
            mac_row(20, "00:00:0c:9f:f0:14", "Po10", 10),
            mac_row(10, "00:00:5e:00:53:b2", "Eth1/1", 11),
            mac_row(10, "00:00:5e:00:53:b3", "Eth1/11", 12),
        ],
        links: vec![
            link("Vlan10", "00:00:5e:00:53:10"),
            link("Vlan20", "00:00:5e:00:53:20"),
            link("Vlan30", "00:00:5e:00:53:30"),
            link("Vlan50", "00:00:5e:00:53:50"),
            link("Vlan60", "00:00:5e:00:53:60"),
        ],
        ..Collected::default()
    }
}

/// The synthetic JSON sections of the switch.
fn sections() -> BTreeMap<String, (Vec<u8>, String)> {
    ["interfaces", "hsrp", "vrrp", "lldp", "version"]
        .into_iter()
        .map(|n| {
            let path = format!(
                "{}/tests/fixtures/nxos/{n}.json",
                env!("CARGO_MANIFEST_DIR")
            );
            (
                n.to_string(),
                (std::fs::read(path).unwrap(), format!("leaf1/{n}")),
            )
        })
        .collect()
}

fn estate() -> Estate {
    assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: CONFIG.to_vec(),
        file: "leaf1/config@000000000000".into(),
        collected: collected(),
        sections: sections(),
    }])
}

fn twin() -> Twin {
    estate().builder.build().expect("the twin builds")
}

/// The fixture config with no input ACL on Vlan10 and Vlan30, the inside
/// interfaces of the NAT.
fn config_without_input_acls() -> Vec<u8> {
    let mut text = String::from_utf8(CONFIG.to_vec()).unwrap();
    for line in [
        "  ip access-group WEB in\n",
        "  ip access-group FROM30 in\n",
    ] {
        assert!(text.contains(line), "{line}");
        text = text.replace(line, "");
    }
    text.into_bytes()
}

fn twin_without_input_acls() -> Twin {
    estate_of(&config_without_input_acls(), collected())
        .builder
        .build()
        .expect("the twin builds")
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn run(t: &Twin, ingress: &str, src: &str, dst: &str, proto: u8, port: u16) -> Answer {
    let h = Header::request(ip(src), ip(dst), proto)
        .with_src_port(40000)
        .with_dst_port(port);
    Executor::new(t)
        .run(
            &Query::path(t, &h)
                .with_ingress("leaf1", ingress)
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

#[test]
fn each_handled_line_is_read() {
    let e = estate();
    assert_eq!(e.unread["leaf1"], Vec::<String>::new());
    let doc = nxos::read_text(CONFIG);
    let table = nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc)));
    let cfg = nxos::read(&doc, &table);
    for (path, line) in [
        (
            [
                "ip access-list FROM30",
                "20 permit tcp 192.0.2.128/26 any eq 443",
            ],
            43,
        ),
        (["interface Vlan30", "ip access-group FROM30 in"], 84),
    ] {
        assert_eq!(doc.root.at(&path).unwrap().first_line, line);
        assert_eq!(table.state(&path), State::Handled, "{path:?}");
        assert!(cfg.read.contains(&line), "{path:?} at {line}");
    }
}

#[test]
fn the_coverage_lists_the_unhandled_lines() {
    let doc = nxos::read_text(CONFIG);
    let cov = classify(
        &doc,
        &nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc))),
    );
    let mut paths: Vec<&str> = cov.ranked().iter().map(|r| r.0).collect();
    paths.sort_unstable();
    assert_eq!(paths, ["ip ospf authentication-key <secret>"]);
    assert!(cov.lines[&State::Handled] > 0);
    let table = nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc)));
    assert_eq!(table.state(&["copp profile strict"]), State::Handled);
    assert_eq!(
        table.state(&["copp profile strict invalid"]),
        State::Unhandled
    );
}

#[test]
fn no_secret_reaches_the_coverage_or_the_notes() {
    let doc = nxos::read_text(CONFIG);
    for rib in [true, false] {
        let cov = classify(
            &doc,
            &nxos::table(&RouteTables::uniform(rib, nxos::dynamic_vrfs(&doc))),
        );
        assert!(
            cov.unhandled
                .contains_key("ip ospf authentication-key <secret>")
        );
        assert!(cov.lines[&State::Handled] > 0);
        for (path, _, _) in cov.ranked() {
            no_secret(path);
        }
    }
    let e = estate();
    for (path, _, _) in e.coverage["leaf1"].ranked() {
        no_secret(path);
    }
    for list in e.unread.values().chain(e.notes.values()) {
        for line in list {
            no_secret(line);
        }
    }
    assert!(
        e.coverage["leaf1"]
            .unhandled
            .contains_key("ip ospf authentication-key <secret>")
    );
    assert!(!e.notes["leaf1"].is_empty());
}

#[test]
fn ospfv3_esp_keys_are_absent_from_masked_lines_and_diagnostics() {
    let safe = "encryption ipsec spi 444 esp aes 128";
    for (scope, kind) in [
        ("ospfv3 ", ""),
        ("area 0.0.0.1 ", "0 "),
        ("", "3 "),
        ("area 1 virtual-link 192.0.2.1 ", "7 "),
    ] {
        let line = format!("{scope}{safe} {kind}FAKEESP authentication sha1 FAKEAUTH");
        let masked = format!("{scope}{safe} <secret>");
        assert_eq!(nxos::mask(&line), masked);
        assert_eq!(
            nxos::mask(&line.to_uppercase()),
            format!("{} <secret>", format!("{scope}{safe}").to_uppercase())
        );
    }
    assert_eq!(
        nxos::mask("encryption ipsec spi 444 esp other 3 FAKEESP"),
        "encryption ipsec spi 444 esp <secret>"
    );
    assert_eq!(nxos::mask("10 permit esp any any"), "10 permit esp any any");
    let line = format!("  ospfv3 {safe} 7 FAKEESP authentication null");
    let config = std::str::from_utf8(CONFIG)
        .unwrap()
        .replace("interface Vlan30\n", &format!("interface Vlan30\n{line}\n"));
    let n = line_of(&config, &line);
    let masked = format!("ospfv3 {safe} <secret>");
    let lines = rsim_ingest::mask::section_lines(
        "nxos",
        "config",
        rsim_store::Format::Text,
        config.as_bytes(),
    )
    .unwrap();
    assert_eq!(lines[n as usize - 1], format!("  {masked}"));
    let estate = estate_of(config.as_bytes(), collected());
    let paths = estate.coverage["leaf1"].ranked();
    assert!(paths.iter().any(|(path, _, _)| path.contains(&masked)));
    assert!(has(&estate.notes["leaf1"], &masked));
    for surface in [
        lines.join("\n"),
        format!("{paths:?}"),
        format!("{:?}", estate.notes),
        format!("{:?}", estate.unread),
    ] {
        assert!(!surface.contains("FAKEESP"));
    }
    let twin = estate.builder.build().unwrap();
    let answer = run(
        &twin,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    );
    let (verdict, steps) = only(&answer);
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(&steps, &masked));
    assert!(!has(&steps, "FAKEESP"));
    assert!(
        config_lines(&answer, "leaf1/acl-in/Vlan30")
            .iter()
            .any(|&(first, last)| (first..=last).contains(&n))
    );
}

#[test]
fn without_a_route_table_the_routing_protocols_are_unhandled() {
    let doc = nxos::read_text(CONFIG);
    let cov = classify(
        &doc,
        &nxos::table(&RouteTables::uniform(false, nxos::dynamic_vrfs(&doc))),
    );
    let paths: Vec<&str> = cov.ranked().iter().map(|r| r.0).collect();
    // The process lines that the OSPF reader reads are handled, and the
    // other lines of the process are unhandled.
    assert!(!paths.contains(&"router ospf .."), "{paths:?}");
    assert!(
        paths
            .iter()
            .any(|p| p.starts_with("router ospf */area 0.0.0.0 authentication")),
        "{paths:?}"
    );
    // The neighbour lines are handled, and the routing lines below them
    // are unhandled.
    assert!(!paths.contains(&"router bgp .."), "{paths:?}");
    assert!(
        paths.iter().any(|p| p.starts_with("router bgp */")),
        "{paths:?}"
    );
}

/// The functions of the steps of the only branch, and its verdict.
fn only(a: &Answer) -> (VerdictKind, Vec<String>) {
    let mut v = show(a);
    assert_eq!(v.len(), 1, "{v:#?}");
    v.remove(0)
}

fn has(steps: &[String], text: &str) -> bool {
    steps.iter().any(|s| s.contains(text))
}

#[test]
fn the_acl_permits_and_the_interface_nat_translates_the_source() {
    let t = twin();
    let (_, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert!(has(
        &steps,
        "acl-in/Vlan30 permitted, ACL leaf1:acl:FROM30 rule FROM30/20"
    ));
    assert!(has(
        &steps,
        "route 0.0.0.0/0 in VRF default via 198.51.100.2 on Ethernet1/2"
    ));
    // The NAT checks run on the fixture with no input ACL, where the order
    // of the ACL and the NAT does not apply.
    let t = twin_without_input_acls();
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert!(has(
        &steps,
        "route 0.0.0.0/0 in VRF default via 198.51.100.2 on Ethernet1/2"
    ));
    assert!(has(&steps, "snat translated to 198.51.100.1"));
    assert!(has(
        &steps,
        "nexthop 198.51.100.2, 00:00:5e:00:53:02 on Ethernet1/2"
    ));
    assert!(has(&steps, "out/Ethernet1/2 exit at"));
    assert_eq!(verdict, VerdictKind::Exit);
    // An address group of the ACL.
    let t = twin();
    let (_, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.53",
        PROTO_UDP,
        53,
    ));
    assert!(has(&steps, "rule FROM30/30"));
}

#[test]
fn the_nxos_acl_bounds_include_each_flag_and_keep_the_dscp_condition() {
    let text = std::str::from_utf8(CONFIG).unwrap().replace(
        "  20 permit tcp 192.0.2.128/26 any eq 443\n",
        "  20 permit tcp 192.0.2.128/26 any ack rst dscp ef\n",
    );
    let text = text
        .lines()
        .filter(|l| !l.trim_start().starts_with("ip nat "))
        .collect::<Vec<_>>()
        .join("\n");
    let e = estate_of(text.as_bytes(), collected());
    assert!(
        e.notes["leaf1"]
            .iter()
            .any(|n| n.contains("FROM30/20") && n.contains("rst")),
        "{:?}",
        e.notes["leaf1"]
    );
    let t = e.builder.build().unwrap();
    for (bits, dscp, expected) in [
        (4, 46, VerdictKind::Unknown),
        (16, 46, VerdictKind::Unknown),
        (2, 46, VerdictKind::Drop),
        (4, 0, VerdictKind::Drop),
    ] {
        let h = Header::request(ip("192.0.2.130"), ip("203.0.113.200"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(bits)
            .with_dscp(dscp);
        let answer = Executor::new(&t)
            .run(
                &Query::path(&t, &h)
                    .with_ingress("leaf1", "Vlan30")
                    .without_reply(),
            )
            .unwrap();
        let (kind, steps) = only(&answer);
        assert_eq!(kind, expected);
        let b = answer.branches().next().unwrap();
        let stop = b.steps.last().unwrap();
        assert_eq!(stop.function.as_str(), "leaf1/acl-in/Vlan30", "{steps:?}");
        if expected == VerdictKind::Unknown {
            assert!(stop.reason.detail.contains("FROM30/20"), "{steps:?}");
            assert!(stop.provenance.iter().any(|s| s.first_line == 43));
        } else {
            assert!(stop.reason.detail.contains("FROM30/40"), "{steps:?}");
        }
    }
}

#[test]
fn an_absent_or_empty_nxos_acl_has_a_distinct_cause() {
    for (extra, cause, state) in [
        ("", "ACL MISSING does not exist", "undefined"),
        (
            "ip access-list MISSING\n",
            "ACL MISSING has no entry",
            "empty",
        ),
    ] {
        let text = std::str::from_utf8(CONFIG)
            .unwrap()
            .replace("ip access-group FROM30 in", "ip access-group MISSING in");
        let text = format!("{extra}{text}");
        let t = estate_of(text.as_bytes(), collected())
            .builder
            .build()
            .unwrap();
        let (_, steps) = only(&run(
            &t,
            "Vlan30",
            "192.0.2.130",
            "203.0.113.200",
            PROTO_TCP,
            443,
        ));
        assert!(has(&steps, "acl-in/Vlan30 permitted"), "{steps:#?}");
        assert!(has(&steps, &format!("ACL MISSING {state}")), "{steps:#?}");
        // Without show version the target chassis cannot be established.
        let mut sections = sections();
        sections.remove("version");
        let t = assemble(vec![Input::Nxos {
            name: "leaf1".into(),
            config: text.into_bytes(),
            file: "leaf1/config".into(),
            collected: collected(),
            sections,
        }])
        .builder
        .build()
        .unwrap();
        let (kind, steps) = only(&run(
            &t,
            "Vlan30",
            "192.0.2.130",
            "203.0.113.200",
            PROTO_TCP,
            443,
        ));
        assert_eq!(kind, VerdictKind::Unknown);
        assert!(has(&steps, cause));
    }
}

#[test]
fn the_acl_denies_the_other_packets() {
    let t = twin();
    for dst in ["203.0.113.50", "192.0.2.129"] {
        let (verdict, steps) = only(&run(&t, "Vlan30", "192.0.2.140", dst, PROTO_TCP, 80));
        assert_eq!(verdict, VerdictKind::Drop);
        assert!(has(&steps, "denied, ACL leaf1:acl:FROM30 rule FROM30/40"));
    }
}

#[test]
fn the_static_nat_translates_the_outside_destination_before_the_route_lookup() {
    let t = twin();
    let (_, steps) = only(&run(
        &t,
        "Ethernet1/2",
        "203.0.113.50",
        "198.51.100.5",
        PROTO_TCP,
        443,
    ));
    let dnat = steps
        .iter()
        .position(|s| s.contains("dnat translated to 192.0.2.5"));
    let route = steps
        .iter()
        .position(|s| s.contains("route 192.0.2.0/26 in VRF default"));
    assert!(
        dnat.is_some() && route.is_some() && dnat < route,
        "{steps:#?}"
    );
    // The rule applies only on an outside interface.
    let (_, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "198.51.100.5",
        PROTO_TCP,
        443,
    ));
    assert!(has(&steps, "dnat not translated"), "{steps:#?}");
}

/// Enable processing without adding an on-link global prefix to the
/// route table used by the routing, ACL and empty-table tests.
fn ipv6_ingress(port: &str) -> String {
    let source = std::str::from_utf8(CONFIG).unwrap();
    let header = format!("interface {port}\n");
    assert!(source.contains(&header));
    source.replacen(
        &header,
        &format!("{header}  ipv6 address use-link-local-only\n"),
        1,
    )
}

#[test]
fn the_nexus_ingress_requires_an_enabled_family_before_local_or_transit_lookup() {
    for command in [
        "",
        "  ipv6 address use-link-local-only\n",
        "  ipv6 forward\n",
        "",
    ] {
        let config = format!(
            "hostname leaf1\nfeature interface-vlan\nvlan 30\ninterface Vlan30\n  no shutdown\n  ip address 192.0.2.129/26\n{command}interface Ethernet1/5\n  switchport\n  switchport access vlan 30\n  no shutdown\ninterface Ethernet1/2\n  no switchport\n  no shutdown\n  ipv6 address 2001:db8:0:2::1/64\n"
        );
        let mut col = collected();
        col.routes
            .retain(|row| row.interface.as_deref() != Some("Eth1/2"));
        col.routes
            .push(route("default", "2001:db8:1::/48", "static", "Null0", None));
        let mut raw = sections();
        raw.insert("rib_ipv6".into(), (b"{}".to_vec(), "leaf1/rib_ipv6".into()));
        let t = assemble(vec![Input::Nxos {
            name: "leaf1".into(),
            config: config.into_bytes(),
            file: "leaf1/config".into(),
            collected: col,
            sections: raw,
        }])
        .builder
        .build()
        .unwrap();
        for dst in ["2001:db8:0:2::1", "2001:db8:1::7"] {
            let packet = Header::request(ip("2001:db8::1"), ip(dst), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            let answer = Executor::new(&t)
                .run(&Query::path(&t, &packet).with_ingress("leaf1", "Vlan30"))
                .unwrap();
            let (kind, steps) = only(&answer);
            if command.is_empty() {
                assert_eq!(kind, VerdictKind::Drop, "{steps:?}");
                assert!(has(&steps, "IPv6 processing disabled on Vlan30"));
                assert!(!has(&steps, "leaf1/route"));
                assert!(answer.replies.is_empty());
            } else if dst == "2001:db8:0:2::1" {
                assert_eq!(kind, VerdictKind::Deliver, "{command} {steps:?}");
                assert!(has(&steps, "address of leaf1"));
            } else {
                assert_eq!(kind, VerdictKind::Drop, "{command} {steps:?}");
                assert!(has(&steps, "discard route 2001:db8:1::/48"));
            }
        }
        let v4 = run(&t, "Vlan30", "192.0.2.130", "192.0.2.129", PROTO_TCP, 443);
        assert_eq!(only(&v4).0, VerdictKind::Deliver, "{:?}", show(&v4));
    }
}

#[test]
fn the_nexus_observation_has_to_identify_the_receiving_interface_and_vrf() {
    for (iface, vrf, active) in [
        ("Vlan30", "default", true),
        ("Vlan30", "RED", true),
        ("Vlan20", "default", true),
        ("Vlan30", "default", false),
    ] {
        let mut col = collected();
        let mut observed = route(vrf, "2001:db8:30::/64", "direct", iface, None);
        observed.active = Some(active);
        col.routes.extend([
            observed,
            route("default", "2001:db8:1::/48", "static", "Null0", None),
        ]);
        let mut raw = sections();
        raw.insert("rib_ipv6".into(), (b"{}".to_vec(), "leaf1/rib_ipv6".into()));
        let t = assemble(vec![Input::Nxos {
            name: "leaf1".into(),
            config: CONFIG.to_vec(),
            file: "leaf1/config".into(),
            collected: col,
            sections: raw,
        }])
        .builder
        .build()
        .unwrap();
        let answer = run(
            &t,
            "Vlan30",
            "2001:db8:30::8",
            "2001:db8:1::7",
            PROTO_TCP,
            443,
        );
        let (kind, steps) = only(&answer);
        assert_eq!(kind, VerdictKind::Drop, "{steps:?}");
        let enabled = iface == "Vlan30" && vrf == "default" && active;
        assert_eq!(
            has(&steps, "discard route 2001:db8:1::/48"),
            enabled,
            "{steps:?}"
        );
        assert_eq!(
            has(&steps, "IPv6 processing disabled"),
            !enabled,
            "{steps:?}"
        );
    }
}

#[test]
fn a_missing_nexus_ipv6_rib_does_not_remove_the_active_routers_own_address() {
    let config = ipv6_ingress("Vlan30").replace(
        "  ip address 198.51.100.1/30\n",
        "  ipv6 address 2001:db8:0:2::1/64\n",
    );
    let mut col = collected();
    col.routes
        .retain(|row| row.interface.as_deref() != Some("Eth1/2"));
    let t = estate_of(config.as_bytes(), col.clone())
        .builder
        .build()
        .unwrap();
    let packet = Header::request(ip("2001:db8:0:2::9"), ip("2001:db8:0:2::1"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    // Local ownership is certain before policing. With strict CoPP the
    // disposition at the CPU depends on tokens at the instant of arrival.
    let plain = config.replace("copp profile strict\n", "");
    let clear = estate_of(plain.as_bytes(), col).builder.build().unwrap();
    for (twin, verdict) in [
        (&t, VerdictKind::Unknown),
        (&clear, VerdictKind::Deliver),
        (&t, VerdictKind::Unknown),
    ] {
        let local = Executor::new(twin)
            .run(&Query::path(twin, &packet).without_reply())
            .unwrap();
        let (kind, steps) = only(&local);
        assert_eq!(kind, verdict, "{steps:?}");
        assert!(has(&steps, "leaf1/in/Ethernet1/2"));
        assert!(has(&steps, "2001:db8:0:2::1/128, address of leaf1"));
        if verdict == VerdictKind::Unknown {
            for why in [
                "leaf1/local/policer",
                "transmit to the CPU",
                "exhausted bucket drops",
            ] {
                assert!(has(&steps, why), "{steps:?}");
            }
        }
    }
    let remote = run(&t, "Vlan30", "2001:db8::1", "2001:db8:1::7", PROTO_TCP, 443);
    assert_eq!(only(&remote).0, VerdictKind::Unknown);
    assert!(has(&only(&remote).1, "vrf route table not collected"));
    let v4 = run(
        &t,
        "Ethernet1/2",
        "198.51.100.2",
        "192.0.2.129",
        PROTO_TCP,
        443,
    );
    assert_eq!(only(&v4).0, VerdictKind::Drop, "{:?}", show(&v4));
    assert!(has(&only(&v4).1, "IPv4 processing disabled"));
}

#[test]
fn what_is_not_lowered_gives_unknown() {
    let t = estate_of(ipv6_ingress("Vlan30").as_bytes(), collected())
        .builder
        .build()
        .unwrap();
    // The enabled SVI reaches the absent IPv6 table.
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "2001:db8::1",
        "2001:db8:1::1",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(&steps, "IPv6 not filtered"));
    assert!(has(
        &steps,
        "route ::/0 in VRF default, vrf route table not collected"
    ));
    let e = estate();
    let notes: Vec<&str> = e.notes["leaf1"]
        .iter()
        .map(String::as_str)
        .filter(|n| !n.starts_with("ospf-") && !n.starts_with("bgp "))
        .collect();
    assert_eq!(
        notes,
        [
            "leaf1/vlan10/00:00:5e:00:53:e1: a next hop of a route, not an endpoint",
            "Ethernet1/9: vPC domain not known",
            "IPv6 route tables not collected",
        ]
    );
}

/// The estate of the switch with an IPv6 address on Ethernet1/2 and the
/// collected IPv6 route and neighbour rows.
fn estate_ipv6() -> Estate {
    estate_ipv6_and("")
}

/// The estate of [`estate_ipv6`] with the lines `lines` at the end of the
/// config.
fn estate_ipv6_and(lines: &str) -> Estate {
    let mut config = ipv6_ingress("Vlan30").replace(
        "  ip address 198.51.100.1/30\n",
        "  ip address 198.51.100.1/30\n  ipv6 address 2001:db8:0:2::1/64\n",
    );
    config.push_str(lines);
    let mut col = collected();
    col.routes.extend([
        route("default", "2001:db8:0:2::/64", "direct", "Eth1/2", None),
        route("default", "2001:db8:0:2::1/128", "local", "Eth1/2", None),
        route(
            "default",
            "2001:db8:1::/48",
            "static",
            "Eth1/2",
            Some("2001:db8:0:2::2"),
        ),
    ]);
    col.neighbours.push(arp(
        "Ethernet1/2",
        "2001:db8:0:2::2",
        "00:00:5e:00:53:02",
        20,
    ));
    let mut sections = sections();
    sections.insert("rib_ipv6".into(), (b"{}".to_vec(), "leaf1/rib_ipv6".into()));
    assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: config.into_bytes(),
        file: "leaf1/config@000000000000".into(),
        collected: col,
        sections,
    }])
}

#[test]
fn with_the_ipv6_route_tables_an_ipv6_packet_follows_the_collected_routes() {
    let e = estate_ipv6();
    assert!(
        !e.notes["leaf1"]
            .iter()
            .any(|n| n == "IPv6 route tables not collected")
    );
    let rows: Vec<String> = e.guard["leaf1"]
        .iter()
        .filter(|r| r.prefix.to_string().contains(':'))
        .map(|r| format!("{} {} {}", r.prefix, r.protocol, r.category.name()))
        .collect();
    assert_eq!(
        rows,
        [
            "2001:db8:0:2::/64 direct match",
            "2001:db8:0:2::1/128 local match",
            "2001:db8:1::/48 static seeded",
        ]
    );
    let t = e.builder.build().expect("the twin builds");
    let to = |dst: &str| only(&run(&t, "Vlan30", "2001:db8::1", dst, PROTO_TCP, 443));
    let (verdict, steps) = to("2001:db8:1::1");
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(
        &steps,
        "route 2001:db8:1::/48 in VRF default via 2001:db8:0:2::2 on Ethernet1/2"
    ));
    assert!(has(
        &steps,
        "nexthop 2001:db8:0:2::2, 00:00:5e:00:53:02 on Ethernet1/2"
    ));
    assert!(
        has(&steps, "no link on interface Ethernet1/2"),
        "{steps:#?}"
    );
    let (_, steps) = to("2001:db8:0:2::1");
    assert!(
        has(&steps, "route 2001:db8:0:2::1/128, address of leaf1"),
        "{steps:#?}"
    );
    let (verdict, steps) = to("2001:db8:ffff::1");
    assert_eq!(verdict, VerdictKind::Drop);
    assert!(has(&steps, "no route in VRF default"), "{steps:#?}");
}

#[test]
fn an_ipv6_static_route_of_the_config_is_a_candidate_of_the_guard() {
    let category = |e: &Estate| {
        e.guard["leaf1"]
            .iter()
            .find(|r| r.prefix.to_string() == "2001:db8:1::/48")
            .map(|r| r.category.name())
    };
    let e = estate_ipv6_and("ipv6 route 2001:db8:1::/48 2001:db8:0:2::2\n");
    assert_eq!(category(&e), Some("match"));
    let e = estate_ipv6_and("ipv6 route 2001:db8:1::/48 2001:db8:0:2::9\n");
    assert_ne!(category(&e), Some("match"));
    assert_ne!(category(&e), Some("seeded"));
    let rows = e.guard["leaf1"]
        .iter()
        .filter(|r| r.vrf == "default" && r.prefix.to_string() == "2001:db8:1::/48")
        .collect::<Vec<_>>();
    let [row] = rows.as_slice() else {
        panic!("{rows:?}")
    };
    assert_eq!(row.category.name(), "differ");
    assert_eq!(
        row.computed.as_ref().unwrap().next_hops,
        ["2001:db8:0:2::9@Ethernet1/2"]
    );
    assert_eq!(
        row.collected.as_ref().unwrap().next_hops,
        ["2001:db8:0:2::2@Ethernet1/2"]
    );
}

#[test]
fn without_a_route_table_the_config_routes_decide() {
    let text = String::from_utf8(CONFIG.to_vec()).unwrap();
    let start = text.find("router ospf 1\n").unwrap();
    let end = text.find("ip nat inside source static").unwrap();
    let without_protocols = format!("{}{}", &text[..start], &text[end..]);
    for (config, route) in [
        (
            text.as_str(),
            "route 0.0.0.0/0 in VRF default, vrf route table not collected",
        ),
        (
            without_protocols.as_str(),
            "route 0.0.0.0/0 in VRF default via 198.51.100.2 on Ethernet1/2",
        ),
    ] {
        let t = estate_of(config.as_bytes(), Collected::default())
            .builder
            .build()
            .expect("the twin builds");
        let (_, steps) = only(&run(
            &t,
            "Vlan30",
            "192.0.2.130",
            "203.0.113.200",
            PROTO_TCP,
            443,
        ));
        assert!(has(&steps, route), "{steps:#?}");
    }
}

#[test]
fn two_builds_give_the_same_answers() {
    let (a, b) = (twin(), twin());
    let q = |t: &Twin| run(t, "Vlan30", "192.0.2.130", "203.0.113.50", PROTO_TCP, 443);
    let first = q(&a);
    let (kind, path) = only(&first);
    assert_eq!(kind, VerdictKind::Unknown, "{path:?}");
    assert!(
        has(&path, "order of the NAT and an ACL not known"),
        "{path:?}"
    );
    let branch = first.branches().next().unwrap();
    let stop = branch.steps.last().unwrap();
    assert_eq!(stop.function.as_str(), "leaf1/snat");
    assert!(
        stop.provenance.iter().any(|s| s.first_line == 193),
        "{:?}",
        stop.provenance
    );
    rsim_test_support::delta::same_path_without_replies(&first, &q(&b));
}

/// A small config with the NAT list rules of `lists`. `vlan30` comes at the
/// end of the stanza of `Vlan30`, and `extra` at the end of the config.
fn small_with(lists: &[&str], vlan30: &str, extra: &str) -> Twin {
    small_full(lists, vlan30, "", extra)
}

/// The small twin with the lines `vlan30` in Vlan30, `e12` in Ethernet1/2
/// and `extra` at the end.
fn small_full(lists: &[&str], vlan30: &str, e12: &str, extra: &str) -> Twin {
    let mut cfg = String::from(
        "interface Vlan30
  no shutdown
  ip address 192.0.2.129/26
  ip nat inside
interface Vlan40
  ip address 192.0.2.193/26
interface Ethernet1/2
  no switchport
  no shutdown
  ip address 198.51.100.1/30
  ip nat outside
  service-policy type qos output Q1
ip access-list A
  10 deny ip host 192.0.2.131 any
  20 permit ip 192.0.2.128/26 any
ip access-list B
  10 permit ip any any
",
    );
    for l in lists {
        cfg.push_str(&format!(
            "ip nat inside source list {l} interface Ethernet1/2 overload\n"
        ));
    }
    cfg.push_str(extra);
    let cfg = cfg
        .replacen(
            "  ip nat inside\n",
            &format!("  ip nat inside\n{vlan30}"),
            1,
        )
        .replacen("  ip nat outside\n", &format!("  ip nat outside\n{e12}"), 1);
    let e = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: cfg.into_bytes(),
        file: "leaf1/config".into(),
        collected: collected(),
        sections: sections(),
    }]);
    e.builder.build().expect("the twin builds")
}

fn small(lists: &[&str], extra: &str) -> Twin {
    small_with(lists, "", extra)
}

#[test]
fn a_deny_of_a_nat_acl_is_exact_only_in_the_last_list_rule() {
    let t = small(&["A"], "");
    let (_, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.131",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert!(
        has(
            &steps,
            "snat not translated, source NAT leaf1:nat:inside rule A/10"
        ),
        "{steps:#?}"
    );
    let (_, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert!(has(&steps, "snat translated to 198.51.100.1"), "{steps:#?}");
    // With another list rule after it, only the matching deny is uncertain.
    let t = small(&["A", "B"], "");
    let (_, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert!(has(&steps, "snat translated to 198.51.100.1"), "{steps:#?}");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.131",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(
        has(&steps, "a deny of a NAT ACL before another NAT rule"),
        "{steps:#?}"
    );
}

#[test]
fn another_nat_form_gives_unknown() {
    let t = small(
        &["B"],
        "ip nat outside source static 203.0.113.9 192.0.2.140\n",
    );
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(&steps, "ip nat outside source static"), "{steps:#?}");
}

#[test]
fn a_qos_policy_forwards_and_a_missing_admin_state_gives_unknown() {
    crate::cases::check!(
        a_qos_policy_forwards_and_a_missing_admin_state_gives_unknown_case,
        a_qos_class_map_and_policy_map_do_not_gate_the_switch,
    );
}

fn a_qos_policy_forwards_and_a_missing_admin_state_gives_unknown_case() {
    let t = small(&["B"], "");
    let (_, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    let qos = steps
        .iter()
        .position(|s| s.starts_with("leaf1/qos-out/Ethernet1/2"));
    let out = steps
        .iter()
        .position(|s| s.starts_with("leaf1/out/Ethernet1/2"));
    assert!(qos.is_some() && out.is_some() && qos < out, "{steps:#?}");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan40",
        "192.0.2.200",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(&steps, "admin state not known"), "{steps:#?}");
}

#[test]
fn an_empty_acl_on_nexus_9000_9_3_permits_the_packet() {
    let t = small_with(
        &[],
        "  ip access-group EMPTY in\n",
        "ip access-list EMPTY\n",
    );
    let (_, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    // NX-OS 9.3(8) treats an empty interface ACL as permit-all. The
    // unlinked final hop cannot independently prove delivery.
    assert!(has(&steps, "ACL EMPTY empty"), "{steps:#?}");
    assert!(has(&steps, "leaf1/out/Ethernet1/2"), "{steps:#?}");
}

fn run_reply(t: &Twin, src: &str, dst: &str, port: u16) -> Answer {
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(port);
    Executor::new(t)
        .run(&Query::path(t, &h))
        .expect("the query runs")
}

/// The verdict and the steps of the only reply.
fn only_reply(a: &Answer) -> (VerdictKind, Vec<String>) {
    assert_eq!(a.replies.len(), 1);
    match &a.replies[0].result {
        rsim_engine::ReplyResult::Ran(r) => only(r),
        rsim_engine::ReplyResult::NotRun(w) => panic!("the reply did not run: {w}"),
    }
}

/// A query from `src` on `ingress` to `dst` with its reply.
fn run_to_device(t: &Twin, ingress: &str, src: &str, dst: &str) -> Answer {
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    Executor::new(t)
        .run(&Query::path(t, &h).with_ingress("leaf1", ingress))
        .expect("the query runs")
}

#[test]
fn the_reply_of_the_switch_to_a_host_passes_the_nat_and_the_output_acl() {
    let cfg = "interface Vlan30
  no shutdown
  ip address 192.0.2.129/26
  ip access-group DENY-ALL out
ip access-list DENY-ALL
  10 deny ip any any
";
    let t = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: cfg.as_bytes().to_vec(),
        file: "leaf1/config".into(),
        collected: collected(),
        sections: sections(),
    }])
    .builder
    .build()
    .expect("the twin builds");
    let a = run_to_device(&t, "Vlan30", "192.0.2.130", "192.0.2.129");
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    let (verdict, steps) = only_reply(&a);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    let reply = a.reply_of(0).expect("return to the host on VLAN 30");
    assert_eq!(reply.branch_count(), 1);
    let b = reply.branches().next().unwrap();
    let last = b.steps.last().unwrap();
    assert_eq!(last.function.as_str(), "leaf1/out/Vlan30", "{steps:?}");
    assert_eq!(last.reason.code, rsim_core::ReasonCode::NoLink, "{steps:?}");
    for text in [
        "leaf1/snat not translated",
        "leaf1/session-commit reply of the device, no session",
        "leaf1/acl-out/Vlan30 reply of the device, ACL leaf1:acl:DENY-ALL not applied",
    ] {
        assert!(has(&steps, text), "{text}: {steps:#?}");
    }
}

#[test]
fn the_reply_of_the_switch_that_an_inside_source_rule_matches_is_unknown_at_the_nat() {
    let t = small(&["B"], "");
    let a = run_to_device(&t, "Ethernet1/2", "198.51.100.2", "198.51.100.1");
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    let (verdict, steps) = only_reply(&a);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(
            &steps,
            "leaf1/snat reply of the device, translation not known"
        ),
        "{steps:#?}"
    );
}

#[test]
fn a_host_reaches_a_host_of_another_vlan_through_the_svis() {
    let t = twin();
    let a = run_reply(&t, "192.0.2.130", "192.0.2.10", 443);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    for text in [
        "host/Ethernet1/5 from 00:00:5e:00:53:a1 to the gateway 00:00:5e:00:53:30",
        "mac 00:00:5e:00:53:30 on port svi/Vlan30",
        "handoff/Vlan30 untagged to leaf1/in/Vlan30",
        "out/Vlan10 leave on Vlan10 to leaf1/svi/Vlan10/in",
        "mac 00:00:5e:00:53:a2 on port Ethernet1/6",
        "deliver to leaf1/vlan10/00:00:5e:00:53:a2 on port Ethernet1/6",
    ] {
        assert!(has(&steps, text), "{text}: {steps:#?}");
    }
    // The reply goes to the active HSRP virtual MAC, and the stateless
    // input ACL of Vlan10 denies it.
    let (verdict, steps) = only_reply(&a);
    assert_eq!(verdict, VerdictKind::Drop);
    assert!(has(&steps, "to the gateway 00:00:0c:9f:f0:0a"));
    assert!(has(
        &steps,
        "acl-in/Vlan10 denied, ACL leaf1:acl:WEB rule WEB/20"
    ));
}

#[test]
fn the_reply_of_a_static_nat_comes_back_through_the_session() {
    let mut text = String::from_utf8(config_without_input_acls()).unwrap();
    let line = "ip nat inside source static 192.0.2.5 198.51.100.5\n";
    assert!(text.contains(line));
    text = text.replace(
        line,
        "ip nat inside source static tcp 192.0.2.5 40000 198.51.100.5 40000\n",
    );
    let t = estate_of(text.as_bytes(), collected())
        .builder
        .build()
        .expect("the twin builds");
    let a = run_reply(&t, "192.0.2.5", "203.0.113.50", 443);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(&steps, "snat translated to 198.51.100.5"));
    let (verdict, steps) = only_reply(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(&steps, "session-lookup session 0, reply, translated"));
    assert!(has(
        &steps,
        "deliver to leaf1/vlan10/00:00:5e:00:53:a3 on port Ethernet1/6"
    ));
}

#[test]
fn a_mac_behind_the_trunk_and_a_flood_copy_to_the_trunk_give_unknown() {
    let t = twin();
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "192.0.2.11",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(
        has(&steps, "mac 00:00:5e:00:53:b1 on port port-channel10"),
        "{steps:#?}"
    );
    // A MAC that the table does not have floods. The copy to the trunk is
    // unknown, because the spanning tree state is not collected.
    let a = run(&t, "Vlan30", "192.0.2.130", "192.0.2.12", PROTO_TCP, 443);
    let all: Vec<String> = show(&a).into_iter().flat_map(|b| b.1).collect();
    assert!(has(&all, "spanning tree state not collected"), "{all:#?}");
    assert!(show(&a).iter().all(|b| b.0 != VerdictKind::Deliver));
}

fn flood_copies(a: &Answer, expected: &[(&str, VerdictKind)]) {
    let mut copies = a
        .branches()
        .map(|b| {
            let step = b.steps.last().unwrap();
            assert!(
                b.steps.iter().any(|s| s.function.as_str() == "leaf1/flood"),
                "{:?}",
                show(a)
            );
            (step.function.to_string(), b.verdict.kind())
        })
        .collect::<Vec<_>>();
    copies.sort();
    let mut expected = expected
        .iter()
        .map(|(f, k)| (format!("leaf1/port/{f}"), *k))
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(copies, expected);
}

/// The steps of the flood of VLAN 10 with the section `spanning_tree`.
fn flood_with_stp(text: &str, trunk: Option<&str>) -> Vec<String> {
    let mut sections = sections();
    sections.insert(
        "spanning_tree".into(),
        (text.as_bytes().to_vec(), "leaf1/spanning_tree".into()),
    );
    let t = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: CONFIG.to_vec(),
        file: "leaf1/config@000000000000".into(),
        collected: collected(),
        sections,
    }])
    .builder
    .build()
    .expect("the twin builds");
    let a = run(&t, "Vlan30", "192.0.2.130", "192.0.2.12", PROTO_TCP, 443);
    let mut expected = vec![
        ("Ethernet1/6/out", VerdictKind::Unknown),
        ("Ethernet1/9/out", VerdictKind::Unknown),
        ("Ethernet1/11/stp", VerdictKind::Unknown),
    ];
    if let Some(terminal) = trunk {
        expected.push((terminal, VerdictKind::Unknown));
    }
    flood_copies(&a, &expected);
    show(&a).into_iter().flat_map(|b| b.1).collect()
}

/// The text of `show spanning-tree` with the trees of the VLANs of
/// port-channel10, where the port has `vlan10` in VLAN 10 and forwards in the
/// other VLANs.
fn stp_text(vlan10: &str) -> String {
    let mut out = String::new();
    for v in [10, 20, 30, 50] {
        let row = if v == 10 { vlan10 } else { "Desg FWD" };
        out.push_str(&format!(
            "
VLAN{v:04}
  Spanning tree enabled protocol rstp
  Root ID    Priority    {}
             Address     0000.5e00.5301
             This bridge is the root

Interface        Role Sts Cost      Prio.Nbr Type
---------------- ---- --- --------- -------- --------------------------------
Po10             {row} 1         128.4105 (vPC peer-link) Network P2p
",
            32768 + v
        ));
    }
    out
}

#[test]
fn a_link_down_layer_makes_a_blocked_port_unknown_in_the_vlan_of_the_downed_port() {
    let mut sections = sections();
    sections.insert(
        "spanning_tree".into(),
        (
            stp_text("Altn BLK").into_bytes(),
            "leaf1/spanning_tree".into(),
        ),
    );
    let input = Input::Nxos {
        name: "leaf1".into(),
        config: CONFIG.to_vec(),
        file: "leaf1/config@000000000000".into(),
        collected: collected(),
        sections,
    };
    let layers = [rsim_ingest::scenario::Layer::parse("link-down leaf1:Ethernet1/9").unwrap()];
    let t = rsim_ingest::estate::assemble_scenario(
        vec![input],
        &BTreeMap::new(),
        &BTreeMap::new(),
        &layers,
    )
    .expect("the scenario builds")
    .builder
    .build()
    .expect("the twin builds");
    let a = run(&t, "Vlan30", "192.0.2.130", "192.0.2.12", PROTO_TCP, 443);
    let all: Vec<String> = show(&a).into_iter().flat_map(|b| b.1).collect();
    // The loss can unblock an alternate. This incomplete topology
    // cannot determine the new tree.
    assert!(
        has(
            &all,
            "port-channel10: spanning tree state not known after link down in VLAN 10"
        ),
        "{all:#?}"
    );
    flood_copies(
        &a,
        &[
            ("Ethernet1/6/out", VerdictKind::Unknown),
            ("Ethernet1/11/stp", VerdictKind::Unknown),
            ("port-channel10/stp-link-down", VerdictKind::Unknown),
        ],
    );
}

#[test]
fn the_spanning_tree_state_decides_the_flood_copy_to_the_trunk() {
    let fwd = flood_with_stp(&stp_text("Desg FWD"), Some("port-channel10/out"));
    assert!(!has(&fwd, "port/port-channel10/stp"), "{fwd:#?}");
    assert!(has(&fwd, "flood copy to port port-channel10"), "{fwd:#?}");
    let blk = flood_with_stp(&stp_text("Altn BLK"), None);
    assert!(!has(&blk, "flood copy to port port-channel10"), "{blk:#?}");
    assert!(!has(&blk, "port/port-channel10/stp"), "{blk:#?}");
    let other = flood_with_stp(&stp_text("Desg BKN*"), Some("port-channel10/stp"));
    assert!(
        has(
            &other,
            "port-channel10: spanning tree state not known in VLAN 10"
        ),
        "{other:#?}"
    );
    let mst = flood_with_stp(
        "
MST0000
  Spanning tree enabled protocol mstp
",
        Some("port-channel10/stp"),
    );
    assert!(
        has(&mst, "port-channel10: spanning tree state not read"),
        "{mst:#?}"
    );
}

#[test]
fn an_hsrp_state_that_is_not_known_gives_unknown() {
    let mut sections = sections();
    sections.insert(
        "hsrp".into(),
        (
            br#"{"TABLE_grp_detail":{"ROW_grp_detail":[{"sh_if_index":"Vlan10","sh_group_num":10,"sh_group_state":"Changing","sh_vip":"192.0.2.1","sh_vmac":"0000.0c9f.f00a"}]}}"#.to_vec(),
            "leaf1/hsrp".into(),
        ),
    );
    let e = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: CONFIG.to_vec(),
        file: "leaf1/config@000000000000".into(),
        collected: collected(),
        sections,
    }]);
    let notes = e.notes["leaf1"].clone();
    let t = e.builder.build().expect("the twin builds");
    let a = run_reply(&t, "192.0.2.130", "192.0.2.10", 443);
    let (verdict, steps) = only_reply(&a);
    assert_eq!(verdict, VerdictKind::Unknown);
    // The virtual MAC is not active, so its MAC table row stays. The row
    // names the supervisor of the switch, which is not a lowered port.
    assert!(
        has(&steps, "no egress function of port sup-eth1(R)"),
        "{steps:#?}"
    );
    assert!(
        notes.iter().any(|n| n.contains("Vlan10: HSRP group 10")),
        "{notes:#?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("route 192.0.2.1/32 in VRF default, route of a gateway group")),
        "{notes:#?}"
    );
}

#[test]
fn a_packet_to_a_router_behind_a_port_is_not_delivered() {
    let t = twin();
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "10.1.1.1",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(
        &steps,
        "nexthop 192.0.2.20, 00:00:5e:00:53:e1 on Vlan10"
    ));
    assert!(has(&steps, "mac 00:00:5e:00:53:e1 on port Ethernet1/6"));
    let notes = &estate().notes["leaf1"];
    assert!(notes.contains(
        &"leaf1/vlan10/00:00:5e:00:53:e1: a next hop of a route, not an endpoint".to_string()
    ));
}

#[test]
fn the_same_address_in_two_vrfs_gives_two_endpoints() {
    let e = estate();
    let t = e.builder.build().expect("the twin builds");
    let ids: Vec<String> = t
        .attachments()
        .iter()
        .filter(|a| a.address == ip("192.0.2.10"))
        .map(|a| a.host.clone())
        .collect();
    assert_eq!(
        ids,
        [
            "leaf1/vlan10/00:00:5e:00:53:a2",
            "leaf1/vlan60/00:00:5e:00:53:d1"
        ]
    );
    // The host table of VLAN 60 gives the MAC of Vlan60, not of Vlan10.
    let (verdict, steps) = only(&run(
        &t,
        "Ethernet1/8",
        "192.0.2.10",
        "192.0.2.2",
        PROTO_TCP,
        22,
    ));
    // `copp profile strict` makes the packet to leaf1 unknown.
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "leaf1/local/policer"), "{steps:#?}");
    assert!(has(&steps, "00:00:5e:00:53:60"), "{steps:#?}");
    assert!(has(&steps, "in/Vlan60"));

    let exchange = |t: &Twin| {
        use rsim_core::{Destination, Verdict};
        use rsim_engine::ReturnTarget;
        let h = Header::request(ip("192.0.2.10"), ip("192.0.2.11"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(2);
        let a = Executor::new(t)
            .run(&Query::path(t, &h).with_ingress("leaf1", "Ethernet1/6"))
            .unwrap();
        assert_eq!(a.branch_count(), 1, "{:?}", show(&a));
        assert_eq!(
            a.branch_at(0).unwrap().verdict,
            &Verdict::Deliver(Destination::Endpoint(
                "leaf1/vlan10/00:00:5e:00:53:b1".into()
            )),
            "{:?}",
            show(&a)
        );
        let reply = a.reply_of(0).expect("a reply on VLAN 10");
        let paths: Vec<_> = reply.branches().collect();
        assert_eq!(paths.len(), 1);
        let b = &paths[0];
        assert_eq!(
            b.verdict,
            &Verdict::Deliver(Destination::Endpoint(ids[0].as_str().into()))
        );
        assert_eq!(reply.runs[b.run].return_target(b.end), ReturnTarget::Sender);
    };
    // The original .11 is behind an unresolved trunk. Move it onto a
    // known access port for the independent same-LAN exchange.
    let access = std::str::from_utf8(CONFIG)
        .unwrap()
        .replace("  vpc 10\n", "");
    assert!(!access.contains("  vpc 10\n"));
    for red in [false, true, false, true] {
        let mut lan = collected();
        lan.macs[5] = mac_row(10, "00:00:5e:00:53:b1", "Eth1/9", 5);
        if !red {
            lan.neighbours.retain(|n| n.interface.as_ref() != "Vlan60");
        }
        exchange(&estate_of(access.as_bytes(), lan).builder.build().unwrap());
    }
}

#[test]
fn a_port_with_an_unhandled_line_gives_unknown() {
    let t = twin();
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "192.0.2.30",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(&steps, "port/Ethernet1/9/out"), "{steps:#?}");
    assert!(has(&steps, "vPC domain not known"), "{steps:#?}");
}

#[test]
fn the_virtual_mac_of_a_standby_group_stays_on_its_port() {
    let t = twin();
    let (verdict, steps) = only(&run(
        &t,
        "Ethernet1/10",
        "192.0.2.70",
        "192.0.2.200",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(
        has(&steps, "to the gateway 00:00:0c:9f:f0:14"),
        "{steps:#?}"
    );
    assert!(
        has(&steps, "mac 00:00:0c:9f:f0:14 on port port-channel10"),
        "{steps:#?}"
    );
}

#[test]
fn an_added_trunk_vlan_and_a_member_port_map_to_the_port_channel() {
    // VLAN 50 is added to the trunk, so the flood of VLAN 50 has a copy to
    // it. The query runs on the fixture with no input ACL.
    let a = run(
        &twin_without_input_acls(),
        "Vlan30",
        "192.0.2.130",
        "203.0.113.60",
        PROTO_TCP,
        443,
    );
    flood_copies(
        &a,
        &[
            ("Ethernet1/7/out", VerdictKind::Unknown),
            ("Ethernet1/9/out", VerdictKind::Unknown),
            ("Ethernet1/11/stp", VerdictKind::Unknown),
            ("port-channel10/stp", VerdictKind::Unknown),
        ],
    );
    let all: Vec<String> = show(&a).into_iter().flat_map(|b| b.1).collect();
    assert!(has(&all, "port/port-channel10/stp"), "{all:#?}");
    let t = twin();
    // A MAC on the member port Ethernet1/1 is on the port channel.
    let (kind, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "192.0.2.13",
        PROTO_TCP,
        443,
    ));
    assert!(
        has(&steps, "mac 00:00:5e:00:53:b2 on port port-channel10"),
        "{steps:#?}"
    );
    assert_eq!(kind, VerdictKind::Unknown, "{steps:?}");
    assert!(
        steps
            .last()
            .unwrap()
            .starts_with("leaf1/port/port-channel10/"),
        "{steps:?}"
    );
}

#[test]
fn a_vrrp_master_owns_its_virtual_address_and_mac() {
    let t = twin();
    let (verdict, steps) = only(&run(
        &t,
        "Ethernet1/7",
        "203.0.113.50",
        "203.0.113.2",
        PROTO_TCP,
        22,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "leaf1/local/policer"), "{steps:#?}");
    assert!(has(&steps, "00:00:5e:00:01:32"), "{steps:#?}");
}

#[test]
fn the_collected_mode_decides_a_port_with_no_switchport_line() {
    let t = twin();
    let (_, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "192.0.2.14",
        PROTO_TCP,
        443,
    ));
    let last = steps.last().unwrap();
    assert!(
        last.starts_with("leaf1/port/Ethernet1/11/out"),
        "{steps:#?}"
    );
    assert!(!has(&steps, "port mode not known"));
    // Without the collected mode, the port gives Unknown.
    let mut sections = sections();
    let text = String::from_utf8(sections["interfaces"].0.clone()).unwrap();
    let text = text.replace(", \"eth_mode\": \"trunk\"", "");
    sections.insert(
        "interfaces".into(),
        (text.into_bytes(), "leaf1/interfaces".into()),
    );
    let e = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: CONFIG.to_vec(),
        file: "leaf1/config@000000000000".into(),
        collected: collected(),
        sections,
    }]);
    let t = e.builder.build().expect("the twin builds");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "192.0.2.14",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(has(&steps, "port mode not known"), "{steps:#?}");
}

const LEAF2: &str = "hostname leaf2
vlan 1,10,20
interface port-channel20
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10,20
  no shutdown
interface Ethernet1/49
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10,20
  channel-group 20 mode active
  no shutdown
interface Ethernet1/3
  switchport
  switchport access vlan 10
  no shutdown
interface Ethernet1/50
  no switchport
  ip address 198.51.100.2/30
  no shutdown
";

/// The sections of leaf2, with the LLDP rows of `lldp`.
fn leaf2_sections(lldp: &str) -> BTreeMap<String, (Vec<u8>, String)> {
    let interfaces = r#"{"TABLE_interface":{"ROW_interface":[
        {"interface":"Ethernet1/49","admin_state":"up","state":"up"},
        {"interface":"Ethernet1/3","admin_state":"up","state":"up"},
        {"interface":"Ethernet1/50","admin_state":"up","state":"up"},
        {"interface":"port-channel20","admin_state":"up","state":"up"}]}}"#;
    BTreeMap::from([
        (
            "interfaces".to_string(),
            (
                interfaces.as_bytes().to_vec(),
                "leaf2/interfaces".to_string(),
            ),
        ),
        (
            "lldp".to_string(),
            (lldp.as_bytes().to_vec(), "leaf2/lldp".to_string()),
        ),
        (
            "version".to_string(),
            (
                br#"{"host_name":"leaf2"}"#.to_vec(),
                "leaf2/version".to_string(),
            ),
        ),
    ])
}

const LEAF2_LLDP: &str = r#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[
    {"l_port_id":"Eth1/49","sys_name":"leaf1","port_id":"Ethernet1/1"},
    {"l_port_id":"Eth1/50","sys_name":"leaf1","port_id":"Ethernet1/2"}]}}"#;

/// leaf1 and leaf2. `extra` adds rows to the MAC tables of both switches.
fn two_switches(lldp: &str, extra: &[(u64, &str)]) -> Estate {
    two_switches_with(CONFIG, lldp, extra)
}

/// The estate of [`two_switches`] with the config `config` of leaf1.
fn two_switches_with(config: &[u8], lldp: &str, extra: &[(u64, &str)]) -> Estate {
    let mut c1 = collected();
    c1.links.push(link("Ethernet1/2", "00:00:5e:00:53:e2"));
    c1.neighbours
        .push(arp("Vlan10", "192.0.2.40", "00:00:5e:00:53:c4", 20));
    c1.macs.push(mac_row(10, "00:00:5e:00:53:c4", "Eth1/1", 20));
    let mut c2 = Collected {
        routes: vec![RouteRow {
            span: row_span("leaf2", "routes", "b1", 0),
            ..route("default", "198.51.100.0/30", "direct", "Eth1/50", None)
        }],
        macs: vec![
            mac_row(10, "00:00:5e:00:53:c4", "Eth1/3", 0),
            mac_row(10, "00:00:0c:9f:f0:0a", "Eth1/49", 1),
            mac_row(10, "00:00:5e:00:53:10", "Eth1/49", 2),
        ],
        links: vec![link("Ethernet1/50", "00:00:5e:00:53:02")],
        ..Collected::default()
    };
    c2.macs.push(mac_row(10, "00:00:5e:00:53:a2", "Eth1/49", 3));
    c2.macs.push(mac_row(10, "00:00:5e:00:53:a3", "Eth1/49", 4));
    for (i, (vlan, mac)) in extra.iter().enumerate() {
        let i = u64::try_from(i).unwrap();
        c1.neighbours
            .push(arp("Vlan10", &format!("192.0.2.{}", 41 + i), mac, 30 + i));
        c1.macs.push(mac_row(*vlan, mac, "Eth1/1", 30 + i));
        c2.macs.push(mac_row(*vlan, mac, "Eth1/49", 30 + i));
    }
    assemble(vec![
        Input::Nxos {
            name: "leaf1".into(),
            config: config.to_vec(),
            file: "leaf1/config@000000000000".into(),
            collected: c1,
            sections: sections(),
        },
        Input::Nxos {
            name: "leaf2".into(),
            config: LEAF2.as_bytes().to_vec(),
            file: "leaf2/config".into(),
            collected: c2,
            sections: leaf2_sections(lldp),
        },
    ])
}

#[test]
fn a_host_on_an_access_switch_reaches_a_host_behind_the_svi_of_the_other_switch() {
    let e = two_switches(LEAF2_LLDP, &[]);
    let t = e.builder.build().expect("the twin builds");
    let a = run_reply(&t, "192.0.2.40", "192.0.2.130", 443);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    for text in [
        "leaf2/host/Ethernet1/3 from 00:00:5e:00:53:c4 to the gateway 00:00:0c:9f:f0:0a",
        "leaf2/mac 00:00:0c:9f:f0:0a on port port-channel20",
        "leaf2/port/port-channel20/out leave port port-channel20 VLAN 10 to leaf1/port/port-channel10/in",
        "leaf1/handoff/Vlan10 untagged to leaf1/in/Vlan10",
        "deliver to leaf1/vlan30/00:00:5e:00:53:a1 on port Ethernet1/5",
    ] {
        assert!(has(&steps, text), "{text}: {steps:#?}");
    }
    // The reply goes back across the trunk, and the stateless input ACL
    // of Vlan30 denies it.
    let (verdict, steps) = only_reply(&a);
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(
        has(
            &steps,
            "acl-in/Vlan30 denied, ACL leaf1:acl:FROM30 rule FROM30/40"
        ),
        "{steps:#?}"
    );
}

#[test]
fn a_routed_link_joins_two_switches() {
    let e = two_switches_with(&config_without_input_acls(), LEAF2_LLDP, &[]);
    let t = e.builder.build().expect("the twin builds");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "198.51.100.2",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(
        has(
            &steps,
            "leaf1/out/Ethernet1/2 leave on Ethernet1/2 to leaf2/handoff/Ethernet1/50"
        ),
        "{steps:#?}"
    );
    assert!(has(&steps, "leaf2/in/Ethernet1/50"), "{steps:#?}");
}

#[test]
fn rows_that_disagree_give_no_link() {
    let lldp = r#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[
        {"l_port_id":"Eth1/49","sys_name":"leaf9","port_id":"Ethernet1/1"}]}}"#;
    let e = two_switches_with(&config_without_input_acls(), lldp, &[]);
    let notes = &e.notes["leaf1"];
    assert!(
        notes.contains(
            &"port-channel10: link not reported back by the neighbour, no link".to_string()
        ),
        "{notes:#?}"
    );
    for (dev, port) in [
        ("leaf1", "port-channel10"),
        ("leaf2", "port-channel20"),
        ("leaf1", "Ethernet1/2"),
        ("leaf2", "Ethernet1/50"),
    ] {
        assert!(
            !e.links.contains_key(&(dev.into(), port.into())),
            "{dev} {port} {:?}",
            e.links
        );
    }
    let t = e.builder.build().expect("the twin builds");
    let (verdict, path) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "198.51.100.2",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(
        path.last()
            .unwrap()
            .contains("leaf1/out/Ethernet1/2 no link on interface Ethernet1/2"),
        "{path:?}"
    );
}

#[test]
fn two_mac_tables_that_point_at_each_other_end_the_path() {
    let e = two_switches(LEAF2_LLDP, &[(10, "00:00:5e:00:53:c9")]);
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "Vlan30", "192.0.2.130", "192.0.2.41", PROTO_TCP, 443);
    let all = show(&a);
    assert!(!all.is_empty());
    for b in &all {
        assert_ne!(b.0, VerdictKind::Deliver, "{b:#?}");
    }
    // leaf2 has the MAC on the port of the frame, so it filters the frame.
    let steps: Vec<String> = all.into_iter().flat_map(|b| b.1).collect();
    assert!(
        has(
            &steps,
            "leaf2/mac 00:00:5e:00:53:c9 on ingress port port-channel20"
        ),
        "{steps:#?}"
    );
    assert_eq!(a.branch_count(), 1);
    let b = a.branches().next().unwrap();
    assert_eq!(b.verdict.kind(), VerdictKind::Drop);
    let stopped = b.steps.last().unwrap();
    assert_eq!(stopped.function.as_str(), "leaf2/mac");
    assert_eq!(stopped.reason.code, rsim_core::ReasonCode::Denied);
}

#[test]
fn a_host_behind_the_svi_reaches_a_host_on_the_access_switch() {
    let e = two_switches(LEAF2_LLDP, &[]);
    let t = e.builder.build().expect("the twin builds");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "192.0.2.40",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(
        has(
            &steps,
            "leaf1/port/port-channel10/out leave port port-channel10 VLAN 10 to leaf2/port/port-channel20/in"
        ),
        "{steps:#?}"
    );
    assert!(has(
        &steps,
        "deliver to leaf2/vlan10/00:00:5e:00:53:c4 on port Ethernet1/3"
    ));
}

#[test]
fn one_end_is_enough_for_a_router_with_no_neighbour_section() {
    let mut c1 = collected();
    c1.links.push(link("Ethernet1/2", "00:00:5e:00:53:e2"));
    // The next hop of the default route is the router.
    for n in &mut c1.neighbours {
        if n.ip == "198.51.100.2" {
            n.mac = Some("00:00:5e:00:53:77".into());
        }
    }
    let mut s1 = sections();
    s1.insert(
        "lldp".into(),
        (
            br#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[
                {"l_port_id":"Eth1/2","sys_name":"r1","chassis_id":"0000.5e00.5377","port_id":"eth1"}]}}"#
                .to_vec(),
            "leaf1/lldp".into(),
        ),
    );
    let router = Collected {
        links: vec![LinkRow {
            span: row_span("r1", "links", "b4", 0),
            ..link("eth1", "00:00:5e:00:53:77")
        }],
        ..Collected::default()
    };
    let e = assemble(vec![
        Input::Nxos {
            name: "leaf1".into(),
            config: config_without_input_acls(),
            file: "leaf1/config@000000000000".into(),
            collected: c1,
            sections: s1,
        },
        Input::Vyos {
            name: "r1".into(),
            config: include_bytes!("../fixtures/vyos/r1-config.json").to_vec(),
            file: "r1/config".into(),
            collected: router,
        },
    ]);
    let t = e.builder.build().expect("the twin builds");
    let h = tcp_tuple("192.0.2.130", 40000, "203.0.113.200", 443).with_tcp_flags(0x02);
    let a = Executor::new(&t)
        .run(
            &Query::path(&t, &h)
                .with_ingress("leaf1", "Vlan30")
                .without_reply(),
        )
        .unwrap();
    let all: Vec<String> = show(&a).into_iter().flat_map(|b| b.1).collect();
    assert!(
        has(
            &all,
            "leaf1/out/Ethernet1/2 leave on Ethernet1/2 to r1/handoff/eth1"
        ),
        "{all:#?}"
    );
    assert!(has(&all, "r1/handoff/eth1"), "{all:#?}");
    assert_eq!(a.branch_count(), 1, "{all:?}");
    let b = a.branches().next().unwrap();
    assert!(has(&all, "r1/in/eth1 enter r1 on eth1"), "{all:?}");
    let stopped = b.steps.last().unwrap();
    assert_eq!(stopped.function.as_str(), "r1/nexthop", "{all:?}");
    assert_eq!(b.verdict.kind(), VerdictKind::Unknown, "{all:?}");
    assert!(stopped.reason.detail.contains("203.0.113.200"), "{all:?}");
}

#[test]
fn two_hosts_of_one_vlan_reach_each_other_across_the_trunk() {
    let e = two_switches(LEAF2_LLDP, &[]);
    let t = e.builder.build().expect("the twin builds");
    let a = run_reply(&t, "192.0.2.5", "192.0.2.40", 8080);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(
        &steps,
        "deliver to leaf2/vlan10/00:00:5e:00:53:c4 on port Ethernet1/3"
    ));
    let (verdict, steps) = only_reply(&a);
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(&steps, "leaf2/port/port-channel20/out"), "{steps:#?}");
    assert!(has(
        &steps,
        "deliver to leaf1/vlan10/00:00:5e:00:53:a3 on port Ethernet1/6"
    ));
}

#[test]
fn members_that_name_different_peers_give_no_link() {
    let leaf1_lldp = r#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[
        {"l_port_id":"Eth1/1","sys_name":"leaf2","port_id":"Ethernet1/49"},
        {"l_port_id":"Eth1/1","sys_name":"leaf2","port_id":"Ethernet1/3"}]}}"#;
    let mut e = two_switches(LEAF2_LLDP, &[]);
    let _ = &mut e;
    let mut s1 = sections();
    s1.insert(
        "lldp".into(),
        (leaf1_lldp.as_bytes().to_vec(), "leaf1/lldp".into()),
    );
    let e = assemble(vec![
        Input::Nxos {
            name: "leaf1".into(),
            config: CONFIG.to_vec(),
            file: "leaf1/config".into(),
            collected: collected(),
            sections: s1,
        },
        Input::Nxos {
            name: "leaf2".into(),
            config: LEAF2.as_bytes().to_vec(),
            file: "leaf2/config".into(),
            collected: Collected::default(),
            sections: leaf2_sections(LEAF2_LLDP),
        },
    ]);
    assert!(
        e.notes["leaf1"].contains(
            &"port-channel10: more than one neighbour in the LLDP and CDP rows, no link"
                .to_string()
        ),
        "{:#?}",
        e.notes
    );
    for (dev, port) in [
        ("leaf1", "port-channel10"),
        ("leaf2", "port-channel20"),
        ("leaf1", "Ethernet1/2"),
        ("leaf2", "Ethernet1/50"),
    ] {
        assert!(
            !e.links.contains_key(&(dev.into(), port.into())),
            "{dev} {port} {:?}",
            e.links
        );
    }
    e.builder.build().expect("the twin builds");
}

#[test]
fn a_cdp_row_proves_a_link_and_two_claims_give_no_link() {
    // leaf2 reports its link by CDP, with the serial in the device id.
    let cdp = r#"{"TABLE_cdp_neighbor_brief_info":{"ROW_cdp_neighbor_brief_info":[
        {"intf_id":"Ethernet1/49","device_id":"leaf1.example.test(FDO0001)","port_id":"Ethernet1/1"},
        {"intf_id":"Ethernet1/50","device_id":"leaf1(FDO0001)","port_id":"Ethernet1/2"}]}}"#;
    let mut s2 = leaf2_sections(r#"{}"#);
    s2.remove("lldp");
    s2.insert("cdp".into(), (cdp.as_bytes().to_vec(), "leaf2/cdp".into()));
    let e = assemble(vec![
        Input::Nxos {
            name: "leaf1".into(),
            config: CONFIG.to_vec(),
            file: "leaf1/config".into(),
            collected: collected(),
            sections: sections(),
        },
        Input::Nxos {
            name: "leaf2".into(),
            config: LEAF2.as_bytes().to_vec(),
            file: "leaf2/config".into(),
            collected: Collected::default(),
            sections: s2,
        },
    ]);
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "Vlan30", "192.0.2.130", "192.0.2.13", PROTO_TCP, 443);
    let steps: Vec<String> = show(&a).into_iter().flat_map(|b| b.1).collect();
    assert!(has(&steps, "to leaf2/port/port-channel20/in"), "{steps:#?}");

    // With no neighbour section on leaf1, one end is enough, and leaf2 and
    // leaf3 both claim port-channel10 of leaf1: it gets no link.
    let mut s1 = sections();
    s1.remove("lldp");
    let leaf3_lldp = br#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[
        {"l_port_id":"Eth1/49","sys_name":"leaf1","port_id":"Ethernet1/1"}]}}"#;
    let e = assemble(vec![
        Input::Nxos {
            name: "leaf1".into(),
            config: CONFIG.to_vec(),
            file: "leaf1/config".into(),
            collected: collected(),
            sections: s1,
        },
        Input::Nxos {
            name: "leaf2".into(),
            config: LEAF2.as_bytes().to_vec(),
            file: "leaf2/config".into(),
            collected: Collected::default(),
            sections: leaf2_sections(LEAF2_LLDP),
        },
        Input::Nxos {
            name: "leaf3".into(),
            config: LEAF2
                .replace("hostname leaf2", "hostname leaf3")
                .into_bytes(),
            file: "leaf3/config".into(),
            collected: Collected::default(),
            sections: BTreeMap::from([(
                "lldp".to_string(),
                (leaf3_lldp.to_vec(), "leaf3/lldp".to_string()),
            )]),
        },
    ]);
    assert!(
        e.notes["leaf1"].contains(&"port-channel10: 2 links claim the port, no link".to_string()),
        "{:#?}",
        e.notes
    );
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "Vlan30", "192.0.2.130", "192.0.2.13", PROTO_TCP, 443);
    let steps: Vec<String> = show(&a).into_iter().flat_map(|b| b.1).collect();
    assert!(!has(&steps, "port-channel20/in"), "{steps:#?}");
}

#[test]
fn a_trunk_vlan_with_no_vlan_line_floods_to_unknown() {
    let config = String::from_utf8(CONFIG.to_vec()).unwrap().replace(
        "switchport trunk allowed vlan add 50",
        "switchport trunk allowed vlan add 50,70",
    );
    let e = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: config.into_bytes(),
        file: "leaf1/config".into(),
        collected: collected(),
        sections: sections(),
    }]);
    assert!(e.notes["leaf1"].contains(&"VLAN 70: allowed on a trunk, no vlan line".to_string()));
    let t = e.builder.build().expect("the twin builds");
    // The rest of the trunk stays exact.
    let (_, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "192.0.2.11",
        PROTO_TCP,
        443,
    ));
    assert!(
        has(&steps, "mac 00:00:5e:00:53:b1 on port port-channel10"),
        "{steps:#?}"
    );
}

fn estate_of(config: &[u8], collected: Collected) -> Estate {
    assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: config.to_vec(),
        file: "leaf1/config@000000000000".into(),
        collected,
        sections: sections(),
    }])
}

/// The kind name of each route of the route lookups of a twin in a VRF.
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
    let mut col = collected();
    col.routes.push(route(
        "default",
        "198.51.100.64/26",
        "bgp-65000",
        "Eth1/2",
        Some("198.51.100.2"),
    ));
    col.routes.push(route(
        "default",
        "198.51.100.128/26",
        "ospf-1",
        "Eth1/2",
        Some("198.51.100.2"),
    ));
    let t = estate_of(CONFIG, col)
        .builder
        .build()
        .expect("the twin builds");
    let k = kinds(&t, "default");
    assert_eq!(k["198.51.100.64/26"], "bgp");
    assert_eq!(k["198.51.100.128/26"], "ospf");
    assert_eq!(k["0.0.0.0/0"], "static");
    assert_eq!(k["192.0.2.0/26"], "connected");
    let (_, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "198.51.100.70",
        PROTO_TCP,
        443,
    ));
    assert!(
        has(
            &steps,
            "route 198.51.100.64/26 (bgp) in VRF default via 198.51.100.2 on Ethernet1/2"
        ),
        "{steps:#?}"
    );
}

#[test]
fn a_vrf_with_bgp_and_no_rows_is_unknown_outside_its_connected_routes() {
    let config = String::from_utf8(CONFIG.to_vec())
        .unwrap()
        .replace(
            "router bgp 65000\n",
            "router bgp 65000\n  vrf RED\n    address-family ipv4 unicast\n      redistribute direct route-map RM\n",
        )
        .replace(
            "vrf context RED\n",
            "vrf context RED\n  ip route 0.0.0.0/0 192.0.2.9\n",
        );
    let mut col = collected();
    col.routes.retain(|r| *r.vrf != *"RED");
    let e = estate_of(config.as_bytes(), col);
    let unhandled = &e.coverage["leaf1"].unhandled;
    assert!(
        unhandled.contains_key(
            "router bgp */vrf */address-family ipv4 unicast/redistribute direct route-map RM"
        ),
        "{unhandled:?}"
    );
    assert!(!unhandled.contains_key("router bgp .."), "{unhandled:?}");
    let t = e.builder.build().expect("the twin builds");
    for (dst, route) in [("203.0.113.200", "0.0.0.0/0"), ("10.1.1.1", "10.0.0.0/8")] {
        let a = run(&t, "Vlan20", "192.0.2.70", dst, PROTO_TCP, 443);
        let (verdict, steps) = only(&a);
        assert_eq!(verdict, VerdictKind::Unknown);
        assert!(
            has(
                &steps,
                &format!("route {route} in VRF RED, vrf route table not collected")
            ),
            "{steps:#?}"
        );
        let Some(rsim_core::Verdict::Unknown(r)) = a.verdict() else {
            panic!("{steps:#?}");
        };
        assert_eq!(r.code, rsim_core::ReasonCode::NotCollected);
    }
    let k = kinds(&t, "RED");
    assert_eq!(k["0.0.0.0/0"], "static");
    assert_eq!(k["192.0.2.64/26"], "connected");
    let (_, steps) = only(&run(
        &t,
        "Vlan20",
        "192.0.2.70",
        "192.0.2.10",
        PROTO_TCP,
        443,
    ));
    assert!(
        has(&steps, "route 192.0.2.0/26 in VRF RED connected on Vlan60"),
        "{steps:#?}"
    );
}

/// The estate of the switch with a route row of the VRF `vrf` that is not
/// read.
fn with_unread_route(vrf: Option<&str>) -> Estate {
    let mut col = collected();
    col.unread_routes.push(UnreadRoute {
        vrf: vrf.map(Into::into),
        span: row_span("leaf1", "routes", "b1", 20),
    });
    estate_of(ipv6_ingress("Vlan20").as_bytes(), col)
}

#[test]
fn a_route_row_that_is_not_read_makes_each_lookup_of_its_vrf_unknown() {
    let e = with_unread_route(Some("RED"));
    assert!(
        e.notes["leaf1"]
            .iter()
            .any(|n| n == &format!("VRF RED: {ROUTES_NOT_READ}, each route lookup unknown")),
        "{:?}",
        e.notes["leaf1"]
    );
    let t = e.builder.build().expect("the twin builds");
    for dst in ["192.0.2.10", "203.0.113.200"] {
        let (verdict, steps) = only(&run(&t, "Vlan20", "192.0.2.70", dst, PROTO_TCP, 443));
        assert_eq!(verdict, VerdictKind::Unknown, "{dst}");
        assert!(
            has(&steps, &format!("in VRF RED, {ROUTES_NOT_READ}")),
            "{steps:#?}"
        );
    }
    // The VRF default keeps its collected routes.
    let (_, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert!(
        has(
            &steps,
            "route 0.0.0.0/0 in VRF default via 198.51.100.2 on Ethernet1/2"
        ),
        "{steps:#?}"
    );
}

#[test]
fn an_ipv6_packet_in_a_vrf_with_an_unread_route_row_is_unknown() {
    let t = with_unread_route(Some("RED"))
        .builder
        .build()
        .expect("the twin builds");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan20",
        "2001:db8:20::70",
        "2001:db8:99::9",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(&steps, &format!("in VRF RED, {ROUTES_NOT_READ}")),
        "{steps:#?}"
    );
}

#[test]
fn a_selected_route_whose_prefix_does_not_parse_makes_its_vrf_unknown() {
    let mut col = collected();
    col.routes
        .push(route("RED", "not a prefix", "static", "Vlan20", None));
    let t = estate_of(CONFIG, col)
        .builder
        .build()
        .expect("the twin builds");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan20",
        "192.0.2.70",
        "192.0.2.10",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(
        has(&steps, &format!("in VRF RED, {ROUTES_NOT_READ}")),
        "{steps:#?}"
    );
}

#[test]
fn each_address_of_a_vrf_with_an_unread_route_row_is_a_next_hop_in_the_summary() {
    let mut col = collected();
    col.unread_routes.push(UnreadRoute {
        vrf: Some("RED".into()),
        span: row_span("leaf1", "routes", "b1", 20),
    });
    let doc = nxos::read_text(CONFIG);
    let cfg = nxos::read(
        &doc,
        &nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc))),
    );
    let (_, sum) = nxos::lower(
        "leaf1",
        "leaf1/config".into(),
        &nxos::profile(),
        &cfg,
        &col,
        &sections(),
        &Default::default(),
    );
    // The ARP rows of Vlan20 and Vlan60 are in RED.
    assert!(
        sum.next_hops.contains(&ip("192.0.2.70")),
        "{:?}",
        sum.next_hops
    );
    assert!(
        sum.next_hops.contains(&ip("192.0.2.10")),
        "{:?}",
        sum.next_hops
    );
    // An ARP row of Vlan30 is in the VRF default.
    assert!(
        !sum.next_hops.contains(&ip("192.0.2.130")),
        "{:?}",
        sum.next_hops
    );
}

#[test]
fn a_route_row_with_no_vrf_that_is_not_read_makes_each_lookup_unknown() {
    let t = with_unread_route(None)
        .builder
        .build()
        .expect("the twin builds");
    for (ingress, src, vrf) in [
        ("Vlan30", "192.0.2.130", "default"),
        ("Vlan20", "192.0.2.70", "RED"),
    ] {
        let (verdict, steps) = only(&run(&t, ingress, src, "203.0.113.200", PROTO_TCP, 443));
        assert_eq!(verdict, VerdictKind::Unknown, "{vrf}");
        assert!(
            has(&steps, &format!("in VRF {vrf}, {ROUTES_NOT_READ}")),
            "{steps:#?}"
        );
    }
}

/// An unread row of the table `table` with the interface `interface`.
fn unread(table: &'static str, interface: Option<&str>, i: u64) -> UnreadRow {
    UnreadRow {
        table,
        interface: interface.map(Into::into),
        span: row_span("leaf1", table, "b9", i),
    }
}

#[test]
fn a_links_row_that_is_not_read_makes_each_packet_of_the_switch_unknown() {
    let mut col = collected();
    col.unread_rows.push(unread("links", None, 7));
    let e = estate_of(CONFIG, col);
    let notes = &e.notes["leaf1"];
    // A switch port.
    assert!(
        has(notes, &format!("Ethernet1/6: {LINKS_NOT_READ}")),
        "{notes:#?}"
    );
    let t = e.builder.build().expect("the twin builds");
    // A routed interface.
    let a = run(&t, "Vlan30", "192.0.2.130", "192.0.2.10", PROTO_TCP, 443);
    let v = show(&a);
    assert_eq!(v.len(), 1, "{v:?}");
    let branch = a.branches().next().unwrap();
    let stop = branch.steps.last().unwrap();
    assert!(
        stop.provenance
            .contains(&row_span("leaf1", "links", "b9", 7)),
        "{stop:?}"
    );

    assert!(
        v.iter().all(|(k, s)| *k == VerdictKind::Unknown
            && has(s, &format!("leaf1: {LINKS_NOT_READ}"))),
        "{v:#?}"
    );
}

#[test]
fn a_links_row_of_an_interface_that_is_not_read_makes_only_that_interface_unknown() {
    let path = |iface: &str| {
        let mut col = collected();
        col.unread_rows.push(UnreadRow {
            table: "links",
            interface: Some(iface.into()),
            span: row_span("leaf1", "links", "b9", 3),
        });
        let t = estate_of(CONFIG, col)
            .builder
            .build()
            .expect("the twin builds");
        let a = run(&t, "Vlan30", "192.0.2.130", "192.0.2.10", PROTO_TCP, 443);
        let v = show(&a);
        assert_eq!(v.len(), 1, "{iface}: {v:?}");
        if iface != "Vlan50" {
            let b = a.branches().next().unwrap();
            assert!(
                b.steps
                    .last()
                    .unwrap()
                    .provenance
                    .contains(&row_span("leaf1", "links", "b9", 3)),
                "{v:?}"
            );
        }
        v
    };
    // The ingress.
    let v = path("Vlan30");
    assert!(
        v.iter().all(|(k, s)| *k == VerdictKind::Unknown
            && has(s, &format!("rule Vlan30: {LINKS_NOT_READ}"))
            && s.iter().any(|x| x.starts_with("leaf1/acl-in/Vlan30 "))),
        "{v:#?}"
    );
    // The egress of the route.
    let v = path("Vlan10");
    assert!(
        v.iter().all(|(k, s)| *k == VerdictKind::Unknown
            && has(s, &format!("rule Vlan10: {LINKS_NOT_READ}"))
            && s.iter().any(|x| x.starts_with("leaf1/acl-out/Vlan10 "))),
        "{v:#?}"
    );
    // Another interface of the switch.
    let v = path("Vlan50");
    assert!(
        v.iter().all(|(k, s)| *k == VerdictKind::Deliver
            && has(
                s,
                "deliver to leaf1/vlan10/00:00:5e:00:53:a2 on port Ethernet1/6"
            )),
        "{v:#?}"
    );
}

#[test]
fn a_mac_table_row_that_is_not_read_makes_each_mac_lookup_of_the_switch_unknown() {
    let path = |col: Collected| {
        let t = estate_of(CONFIG, col)
            .builder
            .build()
            .expect("the twin builds");
        show(&run(
            &t,
            "Vlan30",
            "192.0.2.130",
            "192.0.2.10",
            PROTO_TCP,
            443,
        ))
    };
    let hit = "mac 00:00:5e:00:53:a2 on port Ethernet1/6";
    let base = path(collected());
    assert!(base.iter().any(|(_, s)| has(s, hit)), "{base:#?}");
    let mut col = collected();
    col.unread_rows.push(unread("mac_table", None, 13));
    let v = path(col);
    assert!(v.iter().all(|(k, _)| *k == VerdictKind::Unknown), "{v:#?}");
    assert!(v.iter().any(|(_, s)| has(s, MACS_NOT_READ)), "{v:#?}");
    assert!(v.iter().all(|(_, s)| !has(s, hit)), "{v:#?}");
}

#[test]
fn a_neighbour_row_that_is_not_read_makes_each_next_hop_of_its_interface_unknown() {
    let mut col = collected();
    col.unread_rows
        .push(unread("neighbours", Some("Vlan10"), 14));
    let t = estate_of(&config_without_input_acls(), col)
        .builder
        .build()
        .expect("the twin builds");
    let a = run(&t, "Vlan30", "192.0.2.130", "192.0.2.10", PROTO_TCP, 443);
    let v = show(&a);
    assert_eq!(v.len(), 1, "{v:?}");
    let branch = a.branches().next().unwrap();
    let stop = branch.steps.last().unwrap();
    assert!(
        stop.provenance
            .contains(&row_span("leaf1", "neighbours", "b9", 14)),
        "{stop:?}"
    );

    assert!(
        v.iter().all(|(k, s)| *k == VerdictKind::Unknown
            && has(s, "192.0.2.10 not in the ARP table of leaf1 on Vlan10")),
        "{v:#?}"
    );
    // The neighbours of Vlan50 are read.
    let v = show(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.50",
        PROTO_TCP,
        443,
    ));
    assert!(
        matches!(v.as_slice(),[(VerdictKind::Deliver, s)] if !has(s, "not in the ARP table") && has(s,"leaf1/vlan50/00:00:5e:00:53:a4 on port Ethernet1/7")),
        "{v:#?}"
    );
}

#[test]
fn a_speed_row_that_is_not_read_leaves_out_each_speed_of_the_switch() {
    let facts = |unread_row: bool| {
        let mut col = collected();
        col.speeds.push(SpeedRow {
            interface: "Eth1/5".into(),
            mbps: Some(10_000),
            duplex: Some("full".into()),
            span: row_span("leaf1", "link_speeds", "b5", 0),
        });
        if unread_row {
            col.unread_rows.push(unread("link_speeds", None, 1));
        }
        let doc = nxos::read_text(CONFIG);
        let cfg = nxos::read(
            &doc,
            &nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc))),
        );
        let (_, sum) = nxos::lower(
            "leaf1",
            "leaf1/config".into(),
            &nxos::profile(),
            &cfg,
            &col,
            &sections(),
            &Default::default(),
        );
        sum.facts.keys().cloned().collect::<Vec<String>>()
    };
    assert_eq!(facts(false), ["Ethernet1/5"]);
    assert_eq!(facts(true), Vec::<String>::new());
}

/// The hosts of the attachments of the address `addr`.
fn hosts_of(e: Estate, addr: &str) -> Vec<String> {
    let t = e.builder.build().expect("the twin builds");
    t.attachments()
        .iter()
        .filter(|a| a.address == ip(addr))
        .map(|a| a.host.clone())
        .collect()
}

#[test]
fn a_mac_of_a_collected_device_that_is_not_known_gates_the_endpoints_of_its_layer_2_component() {
    let placed = [
        "leaf1/vlan10/00:00:5e:00:53:a2",
        "leaf1/vlan60/00:00:5e:00:53:d1",
    ];
    assert_eq!(
        hosts_of(estate_of(CONFIG, collected()), "192.0.2.10"),
        placed
    );
    // An unread links row of the SVI Vlan10 gates the component of VLAN 10.
    let mut col = collected();
    col.unread_rows.push(unread("links", Some("Vlan10"), 7));
    let e = estate_of(CONFIG, col);
    let notes = &e.notes["leaf1"];
    assert!(
        has(
            notes,
            "leaf1/vlan10/00:00:5e:00:53:a2: MAC of a collected device not known (leaf1: links row"
        ),
        "{notes:#?}"
    );
    assert_eq!(hosts_of(e, "192.0.2.10"), [placed[1]]);
    // A links row of an Ethernet interface of a VyOS router with no MAC and
    // no link: the router has no layer 2 component with the switch.
    let router = |mac: Option<&str>| Collected {
        links: vec![LinkRow {
            mac: mac.map(Into::into),
            ..link("eth1", "00:00:5e:00:53:77")
        }],
        ..Collected::default()
    };
    let with_router = |router: Collected| {
        assemble(vec![
            Input::Nxos {
                name: "leaf1".into(),
                config: CONFIG.to_vec(),
                file: "leaf1/config@000000000000".into(),
                collected: collected(),
                sections: sections(),
            },
            Input::Vyos {
                name: "r1".into(),
                config: include_bytes!("../fixtures/vyos/r1-config.json").to_vec(),
                file: "r1/config".into(),
                collected: router,
            },
        ])
    };
    let base = hosts_of(with_router(router(Some("00:00:5e:00:53:77"))), "192.0.2.10");
    assert!(!base.is_empty());
    let e = with_router(router(None));
    assert!(
        !has(&e.notes["leaf1"], "MAC of a collected device not known"),
        "{:#?}",
        e.notes["leaf1"]
    );
    assert_eq!(hosts_of(e, "192.0.2.10"), base);
}

#[test]
fn a_next_hop_in_another_vrf_resolves_in_that_vrf() {
    let (_, steps) = only(&run(
        &twin(),
        "Vlan20",
        "192.0.2.70",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert!(
        has(
            &steps,
            "route 0.0.0.0/0 in VRF RED via 198.51.100.2 on Ethernet1/2"
        ),
        "{steps:#?}"
    );
    let mut col = collected();
    col.routes.push(RouteRow {
        interface: None,
        ..route(
            "RED",
            "198.51.100.64/26",
            "bgp-65000",
            "Eth1/2",
            Some("198.51.100.2%default"),
        )
    });
    col.routes.push(RouteRow {
        interface: None,
        ..route(
            "RED",
            "198.51.100.128/26",
            "bgp-65000",
            "Eth1/2",
            Some("198.51.100.2"),
        )
    });
    let t = estate_of(CONFIG, col)
        .builder
        .build()
        .expect("the twin builds");
    let (_, steps) = only(&run(
        &t,
        "Vlan20",
        "192.0.2.70",
        "198.51.100.70",
        PROTO_TCP,
        443,
    ));
    assert!(
        has(
            &steps,
            "route 198.51.100.64/26 (bgp) in VRF RED via 198.51.100.2 on Ethernet1/2"
        ),
        "{steps:#?}"
    );
    // With no suffix, the next hop resolves in VRF RED, which has no route
    // to it other than the default route through the other VRF.
    let (_, steps) = only(&run(
        &t,
        "Vlan20",
        "192.0.2.70",
        "198.51.100.130",
        PROTO_TCP,
        443,
    ));
    assert!(
        has(
            &steps,
            "route 198.51.100.128/26 (bgp) in VRF RED via 198.51.100.2 on Ethernet1/2"
        ),
        "{steps:#?}"
    );
}

#[test]
fn a_next_hop_that_resolves_through_a_gateway_group_route_is_unknown() {
    let mut col = collected();
    col.routes.push(RouteRow {
        interface: None,
        ..route(
            "default",
            "198.51.100.64/26",
            "bgp-65000",
            "Vlan10",
            Some("192.0.2.1"),
        )
    });
    let t = estate_of(CONFIG, col)
        .builder
        .build()
        .expect("the twin builds");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "198.51.100.70",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(
        has(
            &steps,
            "route 198.51.100.64/26 (bgp) in VRF default, next hop not resolved: 192.0.2.1"
        ),
        "{steps:#?}"
    );
}

#[test]
fn a_direct_route_with_an_address_of_the_switch_as_next_hop_is_connected() {
    let mut col = collected();
    for r in &mut col.routes {
        if *r.vrf == *"default" && r.prefix == "192.0.2.0/26" {
            r.next_hop = Some("192.0.2.2".into());
        }
    }
    let t = estate_of(CONFIG, col)
        .builder
        .build()
        .expect("the twin builds");
    let (_, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "192.0.2.10",
        PROTO_TCP,
        443,
    ));
    assert!(
        has(
            &steps,
            "route 192.0.2.0/26 in VRF default connected on Vlan10"
        ),
        "{steps:#?}"
    );
}

#[test]
fn a_vlan_filter_makes_the_ports_and_the_svi_of_its_vlans_unknown() {
    let config = format!(
        "{}\nvlan access-map BLOCK 10\n  match ip address WEB\n  action drop\nvlan filter BLOCK vlan-list 10\n",
        String::from_utf8(CONFIG.to_vec()).unwrap()
    );
    let e = estate_of(config.as_bytes(), collected());
    let notes = &e.notes["leaf1"];
    assert!(
        has(notes, "Ethernet1/6: VLAN 10 with a line not lowered"),
        "{notes:#?}"
    );
    let t = e.builder.build().expect("the twin builds");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "192.0.2.10",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "vlan filter"), "{steps:#?}");
}

#[test]
fn a_tagged_native_vlan_makes_a_trunk_unknown() {
    let config = format!(
        "{}\nvlan dot1Q tag native\n",
        String::from_utf8(CONFIG.to_vec()).unwrap()
    );
    let e = estate_of(config.as_bytes(), collected());
    let notes = &e.notes["leaf1"];
    assert!(
        has(notes, "Ethernet1/11: vlan dot1Q tag native not lowered"),
        "{notes:#?}"
    );
    let t = e.builder.build().unwrap();
    for (port, tag) in [
        ("Ethernet1/11", None),
        ("Ethernet1/11", Some(1)),
        ("port-channel10", Some(10)),
    ] {
        let input = frames(&t, "00:00:5e:00:53:a2", tag, None);
        let id = format!("leaf1/port/{port}/in");
        let f = t.function(&FunctionId::new(id)).unwrap();
        let branches = f.apply(&input, &Context::default(), &FlowState::default());
        check_partition(&input, &branches).unwrap();
        let [b] = branches.as_slice() else {
            panic!("{branches:?}")
        };
        if tag == Some(10) {
            assert!(matches!(b.outcome, Outcome::Forward(_)), "{b:?}");
        } else {
            assert_eq!(b.outcome, Outcome::Unknown, "{b:?}");
            assert!(
                b.reason
                    .detail
                    .contains("vlan dot1Q tag native not lowered"),
                "{b:?}"
            );
        }
    }
}

/// The gateways of the route of `prefix` in the route lookups of a twin in
/// a VRF.
fn gateways(t: &Twin, vrf: &str, prefix: &str) -> std::collections::BTreeSet<Option<IpAddr>> {
    let p: rsim_core::Prefix = prefix.parse().unwrap();
    let mut out = std::collections::BTreeSet::new();
    for f in t.functions() {
        let any: &dyn std::any::Any = f.as_ref();
        let Some(rl) = any.downcast_ref::<RouteLookup>() else {
            continue;
        };
        if let Some(r) = rl.tables.get(&VrfId::new(vrf)).and_then(|fib| fib.get(&p)) {
            out.extend(r.next_hops().iter().map(|h| h.gateway));
        }
    }
    out
}

#[test]
fn config_static_routes_of_one_prefix_keep_the_lowest_preference_and_each_equal_next_hop() {
    let text = String::from_utf8(CONFIG.to_vec()).unwrap();
    let start = text.find("router ospf 1\n").unwrap();
    let end = text.find("ip nat inside source static").unwrap();
    let config = format!(
        "{}{}\nip route 0.0.0.0/0 192.0.2.9 250\nip route 203.0.113.64/26 192.0.2.9\nip route 203.0.113.64/26 192.0.2.140\nip route 198.51.100.0/30 192.0.2.9\n",
        &text[..start],
        &text[end..]
    );
    let t = estate_of(config.as_bytes(), Collected::default())
        .builder
        .build()
        .expect("the twin builds");
    assert_eq!(
        gateways(&t, "default", "0.0.0.0/0"),
        [Some(ip("198.51.100.2"))].into_iter().collect()
    );
    assert_eq!(
        gateways(&t, "default", "203.0.113.64/26"),
        [Some(ip("192.0.2.9")), Some(ip("192.0.2.140"))]
            .into_iter()
            .collect()
    );
    assert_eq!(kinds(&t, "default")["198.51.100.0/30"], "connected");
}

/// The unknown reason of the route of `prefix` in each route lookup of a
/// twin in a VRF.
fn unknown_reasons(t: &Twin, vrf: &str, prefix: &str) -> Vec<Option<String>> {
    let p: rsim_core::Prefix = prefix.parse().unwrap();
    let mut out = Vec::new();
    for f in t.functions() {
        let any: &dyn std::any::Any = f.as_ref();
        let Some(rl) = any.downcast_ref::<RouteLookup>() else {
            continue;
        };
        if let Some(r) = rl.tables.get(&VrfId::new(vrf)).and_then(|fib| fib.get(&p)) {
            out.push(r.unknown_reason().map(str::to_string));
        }
    }
    out
}

#[test]
fn a_config_static_route_whose_gateway_only_the_default_route_covers_is_unknown() {
    let text = String::from_utf8(CONFIG.to_vec()).unwrap();
    let start = text.find("router ospf 1\n").unwrap();
    let end = text.find("ip nat inside source static").unwrap();
    let config = format!(
        "{}{}\nip route 198.51.100.64/26 203.0.113.250\nip route 198.51.100.64/26 192.0.2.9 200\nip route 192.0.2.248/29 198.51.100.70\n",
        &text[..start],
        &text[end..]
    );
    let t = estate_of(config.as_bytes(), Collected::default())
        .builder
        .build()
        .expect("the twin builds");
    let reasons = unknown_reasons(&t, "default", "198.51.100.64/26");
    assert!(!reasons.is_empty());
    for r in &reasons {
        assert_eq!(
            r.as_deref(),
            Some(
                "next hop 203.0.113.250 matches only the default route 0.0.0.0/0, resolution through a default route not known"
            )
        );
    }
    let reasons = unknown_reasons(&t, "default", "192.0.2.248/29");
    assert!(!reasons.is_empty());
    for r in &reasons {
        assert!(
            r.as_deref().is_some_and(
                |r| r.starts_with("next hop 198.51.100.70 resolves through 198.51.100.64/26")
            ),
            "{r:?}"
        );
    }
}

#[test]
fn a_config_static_route_on_a_down_interface_gives_way_to_a_floating_static_route() {
    let text = String::from_utf8(CONFIG.to_vec()).unwrap();
    let start = text.find("router ospf 1\n").unwrap();
    let end = text.find("ip nat inside source static").unwrap();
    let port = text.find("interface Ethernet1/2\n").unwrap();
    let shut = port + text[port..].find("  no shutdown").unwrap();
    let text = format!(
        "{}  shutdown{}",
        &text[..shut],
        &text[shut + "  no shutdown".len()..]
    );
    let config = format!(
        "{}{}\nip route 198.51.100.64/26 Ethernet1/2\nip route 198.51.100.64/26 192.0.2.9 200\n",
        &text[..start],
        &text[end..]
    );
    let t = estate_of(config.as_bytes(), Collected::default())
        .builder
        .build()
        .expect("the twin builds");
    assert_eq!(
        gateways(&t, "default", "198.51.100.64/26"),
        [Some(ip("192.0.2.9"))].into_iter().collect()
    );
}

#[test]
fn the_guard_keeps_no_static_route_note_and_an_unknown_static_route_is_not_computed() {
    let text = String::from_utf8(CONFIG.to_vec()).unwrap().replacen(
        "ip route 0.0.0.0/0 198.51.100.2\n",
        "ip route 0.0.0.0/0 198.51.100.2\nip route 198.51.100.128/25 192.0.2.9 track 5\n",
        1,
    );
    let e = estate_of(text.as_bytes(), collected());
    assert!(
        e.notes["leaf1"]
            .iter()
            .all(|n| !n.contains("198.51.100.128/25")),
        "{:?}",
        e.notes["leaf1"]
    );
    let r = e.guard["leaf1"]
        .iter()
        .find(|r| r.prefix.to_string() == "198.51.100.128/25")
        .unwrap();
    assert_eq!(r.category, rsim_guard::Category::NotComputed);
    assert_eq!(
        r.reason,
        "computed route unknown: static route 198.51.100.128/25 in VRF default, next hop not known"
    );
}

#[test]
fn a_pbr_service_policy_makes_the_packets_of_its_interface_unknown() {
    let config = String::from_utf8(CONFIG.to_vec()).unwrap().replace(
        "  ip access-group FROM30 in\n",
        "  ip access-group FROM30 in\n  service-policy type pbr input PBR30\n",
    );
    let t = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: config.into_bytes(),
        file: "leaf1/config@000000000000".into(),
        collected: collected(),
        sections: sections(),
    }])
    .builder
    .build()
    .expect("the twin builds");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown);
    assert!(
        has(
            &steps,
            "Vlan30: options not lowered: service-policy type pbr input PBR30"
        ),
        "{steps:#?}"
    );
}

/// Vlan30 has one client on Ethernet1/5. Both families have a known
/// local destination on Ethernet1/2. Neither interface performs NAT.
fn policy_twin(binding: &str, definitions: &str) -> Twin {
    let config = format!(
        "hostname leaf1
feature interface-vlan
feature epbr
vlan 10,30
interface Vlan30
  no shutdown
  ip address 192.0.2.129/26
{binding}  ipv6 address use-link-local-only
interface Vlan10
  no shutdown
  ip address 192.0.2.2/26
interface Ethernet1/6
  switchport
  switchport access vlan 10
  no shutdown
interface Ethernet1/5
  switchport
  switchport access vlan 30
  no shutdown
interface Ethernet1/2
  no switchport
  no shutdown
  ip address 198.51.100.1/30
  ipv6 address 2001:db8:0:2::1/64
{definitions}"
    );
    let mut sections = sections();
    sections.insert("rib_ipv6".into(), (b"{}".to_vec(), "leaf1/rib_ipv6".into()));
    let mut col = collected();
    col.routes.extend([
        route("default", "2001:db8:0:2::/64", "direct", "Eth1/2", None),
        route("default", "2001:db8:0:2::1/128", "local", "Eth1/2", None),
    ]);
    assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: config.into_bytes(),
        file: "leaf1/config".into(),
        collected: col,
        sections,
    }])
    .builder
    .build()
    .unwrap()
}

fn outer_packets(v6: bool, protocol: u8) -> [Header; 3] {
    let (src, dst) = if v6 {
        ("2001:db8::1", "2001:db8:0:2::1")
    } else {
        ("192.0.2.130", "198.51.100.1")
    };
    let h = Header::request(ip(src), ip(dst), protocol);
    let mut first = h.clone();
    first.fragment = FieldValue::Known(rsim_core::Fragment::First);
    [h.clone(), first, h.as_later_fragment()]
}

#[test]
fn forward_and_reverse_epbr_are_scoped_to_the_input_interface_and_family() {
    // The policy definitions alone cannot select an interface. The
    // service chain itself is outside the simulated capabilities.
    let policies = "epbr service FIREWALL\n\
        epbr policy P\n  match ip address WEB redirect\n\
        epbr policy Q\n  match ipv6 address WEB6 redirect\n";
    for (binding, blocked) in [
        ("", None),
        ("  epbr ip policy P\n", Some(false)),
        ("  epbr ip policy P reverse\n", Some(false)),
        ("  epbr ipv6 policy Q\n", Some(true)),
        ("  epbr ipv6 policy Q reverse\n", Some(true)),
        ("", None),
    ] {
        let t = policy_twin(binding, policies);
        for v6 in [false, true] {
            for protocol in [46, 47, 48] {
                for h in outer_packets(v6, protocol) {
                    let a = Executor::new(&t)
                        .run(
                            &Query::path(&t, &h)
                                .with_ingress("leaf1", "Vlan30")
                                .without_reply(),
                        )
                        .unwrap();
                    let (verdict, steps) = only(&a);
                    if blocked == Some(v6) {
                        assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
                        let branch = a.branches().next().unwrap();
                        let stop = branch.steps.last().unwrap();
                        assert_eq!(stop.reason.code, rsim_core::ReasonCode::UnhandledStanza);
                        assert!(stop.reason.detail.contains(binding.trim()), "{steps:#?}");
                        assert!(stop.provenance.contains(&rsim_core::SourceSpan::new(
                            "leaf1/config",
                            8,
                            8
                        )));
                    } else {
                        assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
                    }
                }
            }
        }
        // This request leaves on the bound interface. Only the return
        // packet enters it. No ingress binding changes the outward path.
        let a = run_reply(&t, "192.0.2.10", "192.0.2.130", 443);
        let (verdict, steps) = only(&a);
        assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
        assert!(
            has(
                &steps,
                "deliver to leaf1/vlan30/00:00:5e:00:53:a1 on port Ethernet1/5"
            ),
            "{steps:#?}"
        );
        let (reply, steps) = only_reply(&a);
        if blocked == Some(false) {
            assert_eq!(reply, VerdictKind::Unknown, "{steps:#?}");
            assert!(has(&steps, binding.trim()), "{steps:#?}");
        } else {
            assert_eq!(reply, VerdictKind::Deliver, "{steps:#?}");
            assert!(
                has(
                    &steps,
                    "deliver to leaf1/vlan10/00:00:5e:00:53:a2 on port Ethernet1/6"
                ),
                "{steps:#?}"
            );
        }
    }
}

#[test]
fn gre_filters_match_only_protocol_47_on_each_outer_fragment() {
    for selector in ["gre", "47"] {
        let t = policy_twin(
            "  ip access-group C in\n  ipv6 traffic-filter D in\n",
            &format!(
                "ip access-list C\n  10 deny {selector} any any\n  20 permit ip any any\n\
                ipv6 access-list D\n  10 deny {selector} any any\n  20 permit ipv6 any any\n"
            ),
        );
        for (v6, list) in [(false, "C"), (true, "D")] {
            for (protocol, expected, rule) in [
                (46, VerdictKind::Deliver, 20),
                (47, VerdictKind::Drop, 10),
                (48, VerdictKind::Deliver, 20),
            ] {
                for h in outer_packets(v6, protocol) {
                    for q in [
                        Query::path(&t, &h),
                        Query::set(PacketSet::single(&t.arena(None), &h)),
                    ] {
                        let a = Executor::new(&t)
                            .run(&q.with_ingress("leaf1", "Vlan30").without_reply())
                            .unwrap();
                        let (verdict, steps) = only(&a);
                        assert_eq!(verdict, expected, "{steps:#?}");
                        assert!(has(&steps, &format!("{list}/{rule}")), "{steps:#?}");
                    }
                }
            }
        }
    }
}

#[test]
fn a_port_whose_collected_vlans_differ_from_the_config_is_unknown() {
    let mut sections = sections();
    let row = |id: &str, state: &str, ports: &str| {
        serde_json::json!({
            "vlanshowbr-vlanid": id,
            "vlanshowbr-vlanstate": state,
            "vlanshowplist-ifidx": ports,
        })
    };
    let vlans = serde_json::json!({"TABLE_vlanbrief": {"ROW_vlanbrief": [
        row("1", "active", ""),
        row("10", "active", "Ethernet1/6,Ethernet1/9"),
        row("20", "active", "Ethernet1/10"),
        row("30", "active", "Ethernet1/5"),
        row("50", "active", "Ethernet1/5,Ethernet1/7"),
        row("60", "suspend", "Ethernet1/8"),
    ]}});
    sections.insert(
        "vlans".into(),
        (serde_json::to_vec(&vlans).unwrap(), "leaf1/vlans".into()),
    );
    let e = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: CONFIG.to_vec(),
        file: "leaf1/config@000000000000".into(),
        collected: collected(),
        sections,
    }]);
    let notes: Vec<&str> = e.notes["leaf1"]
        .iter()
        .map(String::as_str)
        .filter(|n| n.contains("section vlans") || n.contains("of the collected state"))
        .collect();
    assert_eq!(
        notes,
        [
            "Ethernet1/5: the VLANs 30,50 of the collected state differ from the VLANs 30 of the config",
            "Ethernet1/8: VLAN 60 not active in the section vlans",
            "Ethernet1/11: VLAN 60 not active in the section vlans",
        ]
    );
}

#[test]
fn a_vlans_section_that_is_not_read_makes_the_switch_ports_unknown() {
    for (bytes, why) in [
        (
            &b"% Invalid command at '^' marker."[..],
            "the section vlans is not JSON",
        ),
        (
            &br#"{"TABLE_vlan": {"ROW_vlan": []}}"#[..],
            "the expected JSON table key TABLE_vlanbrief is missing in the section vlans",
        ),
    ] {
        let mut sections = sections();
        sections.insert("vlans".into(), (bytes.to_vec(), "leaf1/vlans".into()));
        let e = assemble(vec![Input::Nxos {
            name: "leaf1".into(),
            config: CONFIG.to_vec(),
            file: "leaf1/config@000000000000".into(),
            collected: collected(),
            sections,
        }]);
        let notes: Vec<&String> = e.notes["leaf1"]
            .iter()
            .filter(|n| n.ends_with(why))
            .collect();
        assert!(
            notes.iter().any(|n| n.starts_with("Ethernet1/5: ")),
            "{why}: {:#?}",
            e.notes["leaf1"]
        );
    }
}

#[test]
fn a_secondary_address_with_a_dotted_mask_is_secondary() {
    let text: &[u8] = b"interface Vlan99\n  ip address 192.0.2.1 255.255.255.0\n  ip address 198.51.100.1 255.255.255.0 secondary\n";
    let doc = nxos::read_text(text);
    let cfg = nxos::config::read(
        &doc,
        &nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc))),
    );
    let i = cfg.interfaces.iter().find(|i| i.name == "Vlan99").unwrap();
    let flags: Vec<(&str, bool)> = i
        .addresses
        .iter()
        .map(|a| (a.prefix.as_str(), a.secondary))
        .collect();
    assert_eq!(flags, [("192.0.2.1/24", false), ("198.51.100.1/24", true)]);
}

#[test]
fn a_sub_interface_with_no_address_is_no_switch_port() {
    let text = format!(
        "system default switchport\n{}interface Ethernet1/5.20\n  no shutdown\n",
        String::from_utf8(CONFIG.to_vec()).unwrap()
    );
    let t = estate_of(text.as_bytes(), Collected::default())
        .builder
        .build()
        .expect("the twin builds");
    let port = |p: &str| t.function(&FunctionId::new(format!("leaf1/port/{p}/in")));
    assert!(port("Ethernet1/5").is_some());
    assert!(port("Ethernet1/5.20").is_none());
}

#[test]
fn a_switchname_line_gives_the_host_name() {
    let doc = nxos::read_text(b"switchname Leaf9\n");
    let cfg = nxos::config::read(
        &doc,
        &nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc))),
    );
    assert_eq!(cfg.hostname.as_deref(), Some("Leaf9"));
}

#[test]
fn an_allowed_vlan_add_line_with_no_list_before_it_keeps_each_vlan() {
    let doc = nxos::read_text(
        b"interface Ethernet1/7\n  switchport mode trunk\n  switchport trunk allowed vlan add 10\n",
    );
    let cfg = nxos::config::read(
        &doc,
        &nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc))),
    );
    let i = cfg
        .interfaces
        .iter()
        .find(|i| i.name == "Ethernet1/7")
        .unwrap();
    assert!(
        i.allowed.as_ref().is_some_and(|ranges| (1..=4094)
            .all(|v| ranges.iter().any(|&(first, last)| first <= v && v <= last))
            && ranges.iter().all(|&(a, b)| 1 <= a && a <= b && b <= 4094)),
        "{:?}",
        i.allowed
    );
}

#[test]
fn the_bandwidth_of_an_interface_is_the_key_eth_bw_in_kbit() {
    let json = r#"{"TABLE_interface": {"ROW_interface": [
        {"interface": "Ethernet1/1", "eth_bw": 10000000},
        {"interface": "Ethernet1/2", "eth_bw": "1000000"},
        {"interface": "Vlan10", "svi_bw": 1000000},
        {"interface": "Ethernet1/3"}
    ]}}"#;
    let sections = BTreeMap::from([(
        "interfaces".to_string(),
        (json.as_bytes().to_vec(), "n1/interfaces".to_string()),
    )]);
    let b = nxos::interface_bandwidths(&sections);
    assert_eq!(
        b.into_iter().collect::<Vec<_>>(),
        vec![
            ("Ethernet1/1".to_string(), 10_000_000),
            ("Ethernet1/2".to_string(), 1_000_000),
            ("Vlan10".to_string(), 1_000_000),
        ]
    );
}

/// The summary of the NX-OS config `text` with the interface rows `links`.
fn nxos_summary(text: &str, links: Vec<LinkRow>) -> rsim_ingest::links::Summary {
    let doc = nxos::read_text(text.as_bytes());
    let cfg = nxos::read(
        &doc,
        &nxos::table(&RouteTables::uniform(false, nxos::dynamic_vrfs(&doc))),
    );
    let col = Collected {
        links,
        ..Collected::default()
    };
    let (_, sum) = nxos::lower(
        "sw9",
        "sw9/config".into(),
        &nxos::profile(),
        &cfg,
        &col,
        &BTreeMap::new(),
        &Default::default(),
    );
    sum
}

const CHANNELS: &str = "hostname sw9
feature lacp
interface port-channel1
  switchport mode trunk
interface port-channel2
  no switchport
  ip address 192.0.2.9/30
  ipv6 address 2001:db8::9/64
  no shutdown
interface Ethernet1/1
  description to EQX-S1
  switchport mode trunk
  channel-group 1 mode active
interface Ethernet1/2
  description to EQX-S1
  switchport mode trunk
  channel-group 1 mode active
interface Ethernet1/3
  description to EQX-R3
  no switchport
  channel-group 2 mode active
interface Ethernet1/4
  description to EQX-R3
  no switchport
  channel-group 2 mode active
";

#[test]
fn the_lowering_gives_the_port_channel_and_the_description_of_each_member() {
    let sum = nxos_summary(CHANNELS, vec![link("port-channel2", "00:00:5e:00:53:92")]);
    for (members, pc) in [
        (["Ethernet1/1", "Ethernet1/2"], "port-channel1"),
        (["Ethernet1/3", "Ethernet1/4"], "port-channel2"),
    ] {
        for m in members {
            assert_eq!(sum.channel.get(m).map(String::as_str), Some(pc), "{m}");
            let (text, span) = &sum.descriptions[m];
            assert_eq!(
                text,
                if pc == "port-channel1" {
                    "to EQX-S1"
                } else {
                    "to EQX-R3"
                },
                "{m}"
            );
            let n = match m {
                "Ethernet1/1" => 11,
                "Ethernet1/2" => 15,
                "Ethernet1/3" => 19,
                _ => 23,
            };
            assert_eq!((span.first_line, span.last_line), (n, n), "{m}");
        }
    }
}

#[test]
fn a_routed_port_has_its_layer_3_addresses_in_the_summary() {
    let sum = nxos_summary(CHANNELS, vec![link("port-channel2", "00:00:5e:00:53:92")]);
    assert!(sum.routed.contains("port-channel2"), "{:?}", sum.routed);
    assert_eq!(
        sum.l3["port-channel2"][&None],
        [(ip("192.0.2.9"), 30), (ip("2001:db8::9"), 64)]
    );
}

/// The lowering of the NX-OS config `text` with the collected state `col`
/// and the sections `sections`.
fn nxos_lowered(
    text: &str,
    col: &Collected,
    sections: &BTreeMap<String, (Vec<u8>, String)>,
) -> (rsim_ingest::vyos::Lowered, rsim_ingest::links::Summary) {
    let doc = nxos::read_text(text.as_bytes());
    let cfg = nxos::read(
        &doc,
        &nxos::table(&RouteTables::uniform(false, nxos::dynamic_vrfs(&doc))),
    );
    nxos::lower(
        "sw9",
        "sw9/config".into(),
        &nxos::profile(),
        &cfg,
        col,
        sections,
        &Default::default(),
    )
}

#[test]
fn a_routed_port_channel_with_a_bundle_section_that_is_not_read_is_unknown() {
    let col = Collected {
        links: vec![link("port-channel2", "00:00:5e:00:53:92")],
        ..Collected::default()
    };
    let ids = |sections: &BTreeMap<String, (Vec<u8>, String)>| -> Vec<String> {
        let (low, _) = nxos_lowered(CHANNELS, &col, sections);
        low.functions.iter().map(|f| f.id().to_string()).collect()
    };
    let acl = "sw9/acl-in/port-channel2".to_string();
    // Neither omission nor a command error proves participation. A
    // MAC-only link observation has no line protocol state.
    assert!(ids(&BTreeMap::new()).contains(&acl));
    let (verdict, steps) = only(&run(
        &channels_twin(&BTreeMap::new()),
        "port-channel2",
        "192.0.2.10",
        "192.0.2.9",
        PROTO_TCP,
        22,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:?}");
    assert!(
        has(&steps, "0 to 2 active members of port-channel2, 1 required"),
        "{steps:?}"
    );
    let sections = BTreeMap::from([(
        "bundle_members".to_string(),
        (
            b"% Invalid command at '^' marker.\n".to_vec(),
            "sw9/bundle_members".to_string(),
        ),
    )]);
    let ids = ids(&sections);
    assert!(ids.contains(&acl), "{ids:#?}");
    let t = channels_twin(&sections);
    let a = run(
        &t,
        "port-channel2",
        "192.0.2.10",
        "192.0.2.9",
        PROTO_TCP,
        22,
    );
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    let b = a.branches().next().unwrap();
    let stop = b.steps.last().unwrap();
    assert_eq!(
        stop.function.as_str(),
        "leaf1/acl-in/port-channel2",
        "{steps:?}"
    );
    assert!(
        stop.reason
            .detail
            .contains("section bundle_members not read"),
        "{steps:?}"
    );
    assert!(
        stop.provenance
            .iter()
            .any(|s| &*s.file == "sw9/bundle_members" && s.first_line == 1),
        "{:?}",
        stop.provenance
    );
}

/// The twin of the switch `leaf1` with the config [`CHANNELS`], the link row
/// of port-channel2 and the sections `sections`.
fn channels_twin(sections: &BTreeMap<String, (Vec<u8>, String)>) -> Twin {
    assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: CHANNELS.as_bytes().to_vec(),
        file: "leaf1/config".into(),
        collected: Collected {
            links: vec![link("port-channel2", "00:00:5e:00:53:92")],
            ..Collected::default()
        },
        sections: sections.clone(),
    }])
    .builder
    .build()
    .expect("the twin builds")
}

/// The section `bundle_members` with the text `members`, and with
/// `down` the section `interfaces` with the port `down` operationally down.
fn bundle_sections(members: &str, down: Option<&str>) -> BTreeMap<String, (Vec<u8>, String)> {
    let mut out = BTreeMap::from([(
        "bundle_members".to_string(),
        (
            members.as_bytes().to_vec(),
            "sw9/bundle_members".to_string(),
        ),
    )]);
    if let Some(port) = down {
        let text = format!(
            r#"{{"TABLE_interface":{{"ROW_interface":[{{"interface":"{port}","admin_state":"up","state":"down"}}]}}}}"#
        );
        out.insert(
            "interfaces".to_string(),
            (text.into_bytes(), "sw9/interfaces".to_string()),
        );
    }
    out
}

#[test]
fn a_bundled_member_keeps_the_routed_channel_live_alongside_a_standalone_port() {
    let sections = bundle_sections(
        "2     Po2(RU)     Eth      LACP      Eth1/3(P)    Eth1/4(I)\n",
        None,
    );
    let t = channels_twin(&sections);
    let (verdict, steps) = only(&run(
        &t,
        "port-channel2",
        "192.0.2.10",
        "192.0.2.9",
        PROTO_TCP,
        22,
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
}

#[test]
fn a_port_channel_that_is_down_with_a_standalone_member_is_unknown() {
    let col = Collected {
        links: vec![link("port-channel2", "00:00:5e:00:53:92")],
        ..Collected::default()
    };
    let ids = |sections: &BTreeMap<String, (Vec<u8>, String)>| -> Vec<String> {
        let (low, _) = nxos_lowered(CHANNELS, &col, sections);
        low.functions.iter().map(|f| f.id().to_string()).collect()
    };
    let routed = bundle_sections(
        "2     Po2(RD)     Eth      LACP      Eth1/3(D)    Eth1/4(I)\n",
        Some("port-channel2"),
    );
    let ids_routed = ids(&routed);
    assert!(
        ids_routed.contains(&"sw9/acl-in/port-channel2".to_string()),
        "{ids_routed:#?}"
    );
    let switched = bundle_sections(
        "1     Po1(SD)     Eth      LACP      Eth1/1(I)    Eth1/2(D)\n",
        Some("port-channel1"),
    );
    let ids_switched = ids(&switched);
    assert!(
        ids_switched.contains(&"sw9/port/port-channel1/in".to_string()),
        "{ids_switched:#?}"
    );
    let t = channels_twin(&routed);
    let (verdict, steps) = only(&run(
        &t,
        "port-channel2",
        "192.0.2.10",
        "192.0.2.9",
        PROTO_TCP,
        22,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:?}");
    assert!(
        steps
            .last()
            .unwrap()
            .starts_with("leaf1/acl-in/port-channel2 ")
            && has(&steps, "member state I of Ethernet1/4"),
        "{steps:?}"
    );
    let t = channels_twin(&switched);
    let port = "leaf1/port/port-channel1/in";
    let ends = walk(&t, port, frames(&t, "00:00:5e:00:53:92", None, None));
    let [(way, b)] = ends.as_slice() else {
        panic!("{ends:?}")
    };
    assert_eq!(way.as_slice(), [port]);
    assert_eq!(b.outcome, Outcome::Unknown, "{b:?}");
    assert!(
        b.reason.detail.contains("member state I of Ethernet1/1"),
        "{b:?}"
    );
}

#[test]
fn the_arp_rows_of_a_routed_sub_interface_have_its_vlan() {
    let text = format!(
        "{CHANNELS}interface port-channel2.20
  encapsulation dot1q 20
  ip address 192.0.2.13/30
  no shutdown
"
    );
    let col = Collected {
        links: vec![link("port-channel2", "00:00:5e:00:53:92")],
        neighbours: vec![
            arp("port-channel2.20", "192.0.2.14", "00:00:5e:00:53:a7", 0),
            arp("port-channel2", "192.0.2.10", "00:00:5e:00:53:a8", 1),
        ],
        ..Collected::default()
    };
    let (_, sum) = nxos_lowered(&text, &col, &BTreeMap::new());
    let rows: Vec<(Option<u16>, String)> = sum
        .arp
        .iter()
        .map(|(v, a, m, _)| (*v, format!("{a} {m:?}")))
        .collect();
    assert_eq!(
        rows,
        [
            (Some(20), "192.0.2.14 00:00:5e:00:53:a7".to_string()),
            (None, "192.0.2.10 00:00:5e:00:53:a8".to_string()),
        ]
    );
}

#[test]
fn a_routed_sub_interface_has_its_layer_3_addresses_under_its_vlan_in_the_summary() {
    let text = format!(
        "{CHANNELS}interface port-channel2.20
  encapsulation dot1q 20
  ip address 192.0.2.13/30
  no shutdown
interface port-channel2.30
  ip address 192.0.2.17/30
  no shutdown
"
    );
    let sum = nxos_summary(&text, vec![link("port-channel2", "00:00:5e:00:53:92")]);
    assert_eq!(
        sum.l3["port-channel2"][&None],
        [(ip("192.0.2.9"), 30), (ip("2001:db8::9"), 64)]
    );
    assert_eq!(sum.l3["port-channel2"][&Some(20)], [(ip("192.0.2.13"), 30)]);
    assert_eq!(sum.l3["port-channel2"].len(), 2, "{:?}", sum.l3);
}

#[test]
fn two_routed_nx_os_ports_of_one_subnet_with_an_arp_row_link() {
    let router = |name: &str, own: &str, own_mac: &str, peer: &str, peer_mac: &str| {
        let text = format!(
            "hostname {name}
interface Ethernet1/1
  no switchport
  ip address {own}/30
  no shutdown
"
        );
        let doc = nxos::read_text(text.as_bytes());
        let cfg = nxos::read(
            &doc,
            &nxos::table(&RouteTables::uniform(false, nxos::dynamic_vrfs(&doc))),
        );
        let col = Collected {
            links: vec![link("Ethernet1/1", own_mac)],
            neighbours: vec![arp("Ethernet1/1", peer, peer_mac, 0)],
            ..Collected::default()
        };
        nxos::lower(
            name,
            format!("{name}/config").as_str().into(),
            &nxos::profile(),
            &cfg,
            &col,
            &BTreeMap::new(),
            &Default::default(),
        )
        .1
    };
    let devices = BTreeMap::from([
        (
            "r1".to_string(),
            router(
                "r1",
                "192.0.2.9",
                "00:00:5e:00:53:91",
                "192.0.2.10",
                "00:00:5e:00:53:92",
            ),
        ),
        (
            "r2".to_string(),
            router(
                "r2",
                "192.0.2.10",
                "00:00:5e:00:53:92",
                "192.0.2.9",
                "00:00:5e:00:53:91",
            ),
        ),
    ]);
    let j = rsim_ingest::links::join(
        &devices,
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
    );
    let targets: Vec<String> = j.devices["r1"].peers["Ethernet1/1"]
        .iter()
        .map(|p| p.target.to_string())
        .collect();
    assert_eq!(targets, ["r2/handoff/Ethernet1/1"], "{:?}", j.notes);
}

/// The lines of the spans of the step of `function` in the config.
fn config_lines(a: &Answer, function: &str) -> Vec<(u32, u32)> {
    a.branches()
        .flat_map(|b| b.steps.into_iter())
        .filter(|s| s.function.to_string() == function)
        .flat_map(|s| s.provenance.iter())
        .filter(|s| s.file.starts_with("leaf1/config"))
        .map(|s| (s.first_line, s.last_line))
        .collect()
}

/// The number of the line `text` of a config, from 1.
fn line_of(config: &str, text: &str) -> u32 {
    u32::try_from(config.lines().position(|l| l == text).unwrap() + 1).unwrap()
}

#[test]
fn an_unhandled_line_of_a_vrf_context_makes_only_the_packets_of_its_vrf_unknown() {
    let config = String::from_utf8(CONFIG.to_vec()).unwrap().replacen(
        "vrf context RED\n",
        "vrf context RED\n  ip multicast multipath none\n",
        1,
    );
    let line = line_of(&config, "  ip multicast multipath none");
    let t = estate_of(config.as_bytes(), collected())
        .builder
        .build()
        .expect("the twin builds");
    let base = twin();
    let reason = "vrf context RED/ip multicast multipath none not lowered";
    let red = |t: &Twin| run(t, "Vlan20", "192.0.2.70", "198.51.100.2", PROTO_TCP, 443);
    let (verdict, steps) = only(&red(&t));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, reason), "{steps:#?}");
    assert!(config_lines(&red(&t), "leaf1/acl-in/Vlan20").contains(&(line, line)));
    assert!(show(&red(&base)).iter().all(|(_, s)| !has(s, reason)));
    // The default VRF keeps its answers.
    let default = |t: &Twin| {
        show(&run(
            t,
            "Vlan30",
            "192.0.2.130",
            "192.0.2.10",
            PROTO_TCP,
            443,
        ))
    };
    assert_eq!(default(&t), default(&base));
}

#[test]
fn an_unhandled_global_line_makes_each_packet_of_the_switch_unknown() {
    let text = "ip load-sharing address source-destination";
    let config = format!("{}{text}\n", String::from_utf8(CONFIG.to_vec()).unwrap());
    let line = line_of(&config, text);
    let e = estate_of(config.as_bytes(), collected());
    let notes = &e.notes["leaf1"];
    // A switch port.
    assert!(
        has(notes, &format!("Ethernet1/6: {text} not lowered")),
        "{notes:#?}"
    );
    let t = e.builder.build().expect("the twin builds");
    // A routed interface.
    let a = run(&t, "Vlan30", "192.0.2.130", "192.0.2.10", PROTO_TCP, 443);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, &format!("{text} not lowered")), "{steps:#?}");
    assert!(config_lines(&a, "leaf1/acl-in/Vlan30").contains(&(line, line)));
}

#[test]
fn ip_access_list_match_local_traffic_makes_each_packet_of_the_switch_unknown() {
    let text = "ip access-list match-local-traffic";
    let config = format!("{}{text}\n", String::from_utf8(CONFIG.to_vec()).unwrap());
    let t = estate_of(config.as_bytes(), collected())
        .builder
        .build()
        .expect("the twin builds");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "192.0.2.10",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, &format!("{text} not lowered")), "{steps:#?}");
}

#[test]
fn a_vlan_line_that_is_not_lowered_makes_the_svi_of_its_vlan_unknown() {
    for line in ["state suspend", "shutdown"] {
        let config = format!(
            "{}vlan 10\n  {line}\n",
            String::from_utf8(CONFIG.to_vec()).unwrap()
        );
        let t = estate_of(config.as_bytes(), collected())
            .builder
            .build()
            .expect("the twin builds");
        let (verdict, steps) = only(&run(
            &t,
            "Vlan10",
            "192.0.2.10",
            "192.0.2.130",
            PROTO_TCP,
            443,
        ));
        assert_eq!(verdict, VerdictKind::Unknown, "{line}: {steps:#?}");
        assert!(
            has(
                &steps,
                "Vlan10: options not lowered: VLAN 10 with a line not lowered"
            ),
            "{line}: {steps:#?}"
        );
    }
}

#[test]
fn copp_makes_only_the_packets_to_the_switch_unknown() {
    let t = twin();
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "192.0.2.129",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(&steps, "leaf1:control-plane:copp-system-p-policy-strict"),
        "{steps:#?}"
    );
    assert!(
        has(&steps, "enough tokens transmit to the CPU"),
        "{steps:#?}"
    );
    assert!(
        has(&steps, "an exhausted bucket drops the packet"),
        "{steps:#?}"
    );
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "192.0.2.10",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
}

#[test]
fn the_strict_control_plane_profile_bypasses_only_out_of_band_management() {
    let mut col = collected();
    col.routes
        .push(route("management", "192.0.2.0/24", "direct", "mgmt0", None));
    let t = estate_of(CONFIG, col).builder.build().unwrap();
    let (kind, steps) = only(&run(
        &t,
        "mgmt0",
        "192.0.2.101",
        "192.0.2.100",
        PROTO_TCP,
        443,
    ));
    assert_eq!(kind, VerdictKind::Deliver, "{steps:#?}");
    assert!(
        has(&steps, "management ingress mgmt0 bypasses policer"),
        "{steps:#?}"
    );
    let (kind, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "192.0.2.129",
        PROTO_TCP,
        443,
    ));
    assert_eq!(kind, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "class tokens at arrival unknown"), "{steps:#?}");
}

#[test]
fn the_control_plane_attachment_keeps_both_sources_and_scopes_a_conflict() {
    let strict = "copp-system-p-policy-strict";
    for (configured, observed, detail) in [
        (true, strict, "class tokens at arrival unknown"),
        (
            true,
            "FAKEUNLISTEDKEY",
            "configured and observed attachments differ",
        ),
        (true, "", "class tokens at arrival unknown"),
        (false, strict, "class tokens at arrival unknown"),
        (true, strict, "class tokens at arrival unknown"),
    ] {
        let mut sections = sections();
        let body = format!(
            "Last Config Operation: None\nPolicy-map attached to the control-plane: {observed}\n"
        );
        sections.insert(
            "copp_status".into(),
            (body.into_bytes(), "leaf1/copp_status".into()),
        );
        let mut config = String::from_utf8(CONFIG.to_vec()).unwrap();
        if !configured {
            config = config.replace("copp profile strict\n", "");
        }
        let e = assemble(vec![Input::Nxos {
            name: "leaf1".into(),
            config: config.into_bytes(),
            file: "leaf1/config".into(),
            collected: collected(),
            sections,
        }]);
        let notes = &e.notes["leaf1"];
        no_secret(&format!("{notes:?}"));
        assert_eq!(
            notes
                .iter()
                .any(|n| n.contains("control-plane policy differs")),
            observed == "FAKEUNLISTEDKEY"
        );
        assert_eq!(
            notes.iter().any(|n| n.contains("attachment unread")),
            observed.is_empty()
        );
        let t = e.builder.build().unwrap();
        let spans = t
            .function(&FunctionId::new("leaf1/local/policer"))
            .unwrap()
            .provenance();
        assert_eq!(spans.len(), if configured { 2 } else { 1 });
        assert!(
            spans
                .iter()
                .any(|s| &*s.file == "leaf1/copp_status" && s.first_line == 2)
        );
        if configured {
            assert!(
                spans
                    .iter()
                    .any(|s| &*s.file == "leaf1/config" && s.first_line == 28)
            );
        }
        let (kind, steps) = only(&run(
            &t,
            "Vlan30",
            "192.0.2.130",
            "192.0.2.129",
            PROTO_TCP,
            443,
        ));
        assert_eq!(kind, VerdictKind::Unknown, "{steps:#?}");
        assert!(has(&steps, detail), "{steps:#?}");
        no_secret(&format!("{steps:?}"));
        let (kind, steps) = only(&run(
            &t,
            "Vlan30",
            "192.0.2.130",
            "192.0.2.10",
            PROTO_TCP,
            443,
        ));
        assert_eq!(kind, VerdictKind::Deliver, "{steps:#?}");
    }
}

#[test]
fn a_control_plane_policy_makes_only_the_packets_to_the_switch_unknown() {
    let base = String::from_utf8(CONFIG.to_vec())
        .unwrap()
        .replacen("copp profile strict\n", "", 1);
    let policy = "control-plane\n  service-policy input copp-system-p-policy-strict\n";
    for (extra, local) in [
        ("control-plane\n", VerdictKind::Deliver),
        (policy, VerdictKind::Unknown),
    ] {
        let config = format!("{base}{extra}");
        let t = estate_of(config.as_bytes(), collected())
            .builder
            .build()
            .expect("the twin builds");
        let (verdict, steps) = only(&run(
            &t,
            "Vlan30",
            "192.0.2.130",
            "192.0.2.129",
            PROTO_TCP,
            443,
        ));
        assert_eq!(verdict, local, "{extra}: {steps:#?}");
        let (verdict, steps) = only(&run(
            &t,
            "Vlan30",
            "192.0.2.130",
            "192.0.2.10",
            PROTO_TCP,
            443,
        ));
        assert_eq!(verdict, VerdictKind::Deliver, "{extra}: {steps:#?}");
    }
}

#[test]
fn a_vlan_configuration_stanza_makes_only_its_vlans_unknown() {
    let config = format!(
        "{}vlan configuration 10\n  ip igmp snooping fast-leave\n",
        String::from_utf8(CONFIG.to_vec()).unwrap()
    );
    let line = line_of(&config, "vlan configuration 10");
    let e = estate_of(config.as_bytes(), collected());
    let notes = &e.notes["leaf1"];
    let reason = "vlan configuration 10 not lowered";
    assert!(has(notes, &format!("Ethernet1/6: {reason}")), "{notes:#?}");
    let t = e.builder.build().expect("the twin builds");
    // The SVI of VLAN 10.
    let a = run(&t, "Vlan10", "192.0.2.10", "192.0.2.130", PROTO_TCP, 443);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, reason), "{steps:#?}");
    assert!(config_lines(&a, "leaf1/acl-in/Vlan10").contains(&(line, line + 1)));
    // The SVI of VLAN 30.
    let other = |t: &Twin| {
        show(&run(
            t,
            "Vlan30",
            "192.0.2.130",
            "203.0.113.200",
            PROTO_TCP,
            443,
        ))
    };
    assert_eq!(other(&t), other(&twin()));
}

#[test]
fn a_routed_sub_interface_sends_and_takes_the_frames_of_its_vlan() {
    let config = String::from_utf8(CONFIG.to_vec()).unwrap().replacen(
        "interface mgmt0\n",
        "interface Ethernet1/2.100\n  encapsulation dot1q 100\n  ip address 192.0.2.245/30\n  no shutdown\n\ninterface mgmt0\n",
        1,
    );
    let mut c1 = collected();
    c1.links.push(link("Ethernet1/2", "00:00:5e:00:53:e2"));
    c1.links.push(link("Ethernet1/2.100", "00:00:5e:00:53:e2"));
    c1.routes.push(route(
        "default",
        "192.0.2.244/30",
        "direct",
        "Eth1/2.100",
        None,
    ));
    c1.neighbours.push(arp(
        "Ethernet1/2.100",
        "192.0.2.246",
        "00:00:5e:00:53:77",
        14,
    ));
    let mut s1 = sections();
    s1.insert(
        "lldp".into(),
        (
            br#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[
                {"l_port_id":"Eth1/2","sys_name":"r1","chassis_id":"0000.5e00.5377","port_id":"eth1"}]}}"#
                .to_vec(),
            "leaf1/lldp".into(),
        ),
    );
    let text =
        String::from_utf8(include_bytes!("../fixtures/vyos/r1-config.json").to_vec()).unwrap();
    let mut json: serde_json::Value = serde_json::from_str(&text).unwrap();
    json["interfaces"]["ethernet"]["eth1"]["vif"] =
        serde_json::json!({"100": {"address": "192.0.2.246/30"}});
    let router = Collected {
        links: vec![LinkRow {
            span: row_span("r1", "links", "b4", 0),
            ..link("eth1", "00:00:5e:00:53:77")
        }],
        neighbours: vec![NeighbourRow {
            span: row_span("r1", "neighbours", "b5", 0),
            ..arp("eth1.100", "192.0.2.245", "00:00:5e:00:53:e2", 0)
        }],
        ..Collected::default()
    };
    let e = assemble(vec![
        Input::Nxos {
            name: "leaf1".into(),
            config: config.into_bytes(),
            file: "leaf1/config@000000000000".into(),
            collected: c1,
            sections: s1,
        },
        Input::Vyos {
            name: "r1".into(),
            config: serde_json::to_vec(&json).unwrap(),
            file: "r1/config".into(),
            collected: router,
        },
    ]);
    let t = e.builder.build().expect("the twin builds");
    let h = Header::request(ip("192.0.2.130"), ip("192.0.2.246"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(0x02);
    let a = Executor::new(&t)
        .run(
            &Query::path(&t, &h)
                .with_ingress("leaf1", "Vlan30")
                .without_reply(),
        )
        .expect("the query runs");
    let all: Vec<String> = show(&a).into_iter().flat_map(|b| b.1).collect();
    assert!(
        has(
            &all,
            "leaf1/out/Ethernet1/2.100 leave on Ethernet1/2.100 to r1/handoff/eth1"
        ),
        "{all:#?}"
    );
    assert!(
        has(&all, "r1/handoff/eth1 VLAN 100 to r1/in/eth1.100"),
        "{all:#?}"
    );
    let h = Header::request(ip("192.0.2.246"), ip("192.0.2.245"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(0x02);
    let a = Executor::new(&t)
        .run(
            &Query::path(&t, &h)
                .with_ingress("r1", "eth1.100")
                .without_reply(),
        )
        .expect("the query runs");
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "leaf1/local/policer"), "{steps:#?}");
    assert!(
        has(
            &steps,
            "leaf1/handoff/Ethernet1/2 VLAN 100 to leaf1/in/Ethernet1/2.100"
        ),
        "{steps:#?}"
    );
}

/// The leaf with the VLANs 300 and 310, the `dot1q-tunnel` port
/// Ethernet1/20 of VLAN 300, the trunk Ethernet1/21 of VLAN 300, the trunk
/// Ethernet1/22 with the lines `mapping` and the access port Ethernet1/23
/// of VLAN 310, and a MAC on each of these ports, with the unread lines.
fn qinq_twin(mapping: &str) -> (Twin, Vec<String>) {
    qinq_twin_with(mapping, "")
}

/// The twin of [`qinq_twin`] with the lines `vlan300` in the stanza of
/// VLAN 300.
fn qinq_twin_with(mapping: &str, vlan300: &str) -> (Twin, Vec<String>) {
    let config = String::from_utf8(CONFIG.to_vec()).unwrap().replacen(
        "interface mgmt0\n",
        &format!(
            "vlan 300\n{vlan300}\nvlan 310\n\n\
             interface Ethernet1/20\n  switchport\n  switchport mode dot1q-tunnel\n  switchport access vlan 300\n  l2protocol tunnel stp\n  no shutdown\n\n\
             interface Ethernet1/21\n  switchport\n  switchport mode trunk\n  switchport trunk allowed vlan 300\n  no shutdown\n\n\
             interface Ethernet1/22\n  switchport\n  switchport mode trunk\n{mapping}  switchport trunk allowed vlan 310\n  no shutdown\n\n\
             interface Ethernet1/23\n  switchport\n  switchport access vlan 310\n  no shutdown\n\n\
             interface mgmt0\n"
        ),
        1,
    );
    let mut c = collected();
    c.macs.extend([
        mac_row(300, "00:00:5e:00:53:31", "Eth1/20", 20),
        mac_row(300, "00:00:5e:00:53:32", "Eth1/21", 21),
        mac_row(310, "00:00:5e:00:53:34", "Eth1/22", 22),
        mac_row(310, "00:00:5e:00:53:33", "Eth1/23", 23),
    ]);
    let e = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: config.into_bytes(),
        file: "leaf1/config@000000000000".into(),
        collected: c,
        sections: sections(),
    }]);
    let unread = e.unread["leaf1"].clone();
    (e.builder.build().expect("the twin builds"), unread)
}

/// The frames to `mac` with the outer VLAN `outer` and the inner VLAN
/// `inner`, or untagged with no `outer`.
fn frames(t: &Twin, mac: &str, outer: Option<u16>, inner: Option<u16>) -> PacketSet {
    let spec = SetSpec {
        dst_mac: Some(vec![mac.parse().unwrap()]),
        vlan: outer.map(|v| vec![(v, v)]),
        inner_vlan: inner.map(|v| vec![(v, v)]),
        ..SetSpec::default()
    };
    let set = PacketSet::from_spec(&t.arena(None), &spec);
    if outer.is_some() {
        set
    } else {
        set.set_vlan(None)
    }
}

/// The branches at the ends of the forwarded branches from the function
/// `start`, each with the functions of its way. Each step partitions its
/// input.
fn walk(t: &Twin, start: &str, input: PacketSet) -> Vec<(Vec<String>, Branch)> {
    let mut out = Vec::new();
    let mut todo = vec![(
        vec![start.to_string()],
        input,
        Context::default(),
        FlowState::default(),
    )];
    while let Some((way, set, ctx, state)) = todo.pop() {
        let f = t
            .function(&FunctionId::new(way.last().unwrap()))
            .unwrap_or_else(|| panic!("no function {way:?}"));
        let branches = f.apply(&set, &ctx, &state);
        check_partition(&set, &branches).unwrap();
        for b in branches {
            match &b.outcome {
                Outcome::Forward(next) if way.len() < 12 => {
                    let mut w = way.clone();
                    w.push(next.to_string());
                    todo.push((w, b.packets.clone(), b.ctx.clone(), b.state.clone()));
                }
                _ => out.push((way.clone(), b)),
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// The outer VLAN, its TPID and the inner VLAN of a frame of a set.
type TagFields = (FieldValue<u16>, FieldValue<u16>, FieldValue<u16>);

fn tags(set: &PacketSet) -> TagFields {
    let w = set.witness().unwrap().current;
    (w.vlan, w.vlan_tpid, w.inner_vlan)
}

/// The one end of the frames from `start`: its last function, its reason
/// and its tags.
fn one_end(t: &Twin, start: &str, input: PacketSet) -> (String, String, TagFields) {
    let ends = walk(t, start, input);
    assert_eq!(ends.len(), 1, "{ends:#?}");
    let (way, b) = &ends[0];
    (
        way.last().unwrap().clone(),
        b.reason.detail.clone(),
        tags(&b.packets),
    )
}

const UNTAGGED: TagFields = (FieldValue::Absent, FieldValue::Absent, FieldValue::Absent);

#[test]
fn a_tunnel_port_pushes_the_tag_of_its_vlan_and_a_trunk_keeps_the_customer_tag() {
    let (t, unread) = qinq_twin("");
    assert_eq!(unread, Vec::<String>::new());
    let to_trunk = "00:00:5e:00:53:32";
    let (end, why, got) = one_end(
        &t,
        "leaf1/port/Ethernet1/20/in",
        frames(&t, to_trunk, Some(20), None),
    );
    assert_eq!(end, "leaf1/port/Ethernet1/21/out");
    assert_eq!(why, "no known host or link on port Ethernet1/21");
    assert_eq!(
        got,
        (
            FieldValue::Known(300),
            FieldValue::Known(0x8100),
            FieldValue::Known(20)
        )
    );
    // A frame with 2 tags gets no third tag.
    let (end, why, _) = one_end(
        &t,
        "leaf1/port/Ethernet1/20/in",
        frames(&t, to_trunk, Some(20), Some(5)),
    );
    assert_eq!(end, "leaf1/port/Ethernet1/20/push");
    assert_eq!(why, "2 VLAN tags before the push on port Ethernet1/20");
    for inner in [None, Some(5)] {
        let input = frames(&t, to_trunk, Some(20), inner);
        let ends = walk(&t, "leaf1/port/Ethernet1/20/in", input.clone());
        let [(_, b)] = ends.as_slice() else {
            panic!("{ends:?}")
        };
        assert_eq!(b.outcome, Outcome::Unknown, "{b:?}");
        let expected = if inner.is_some() {
            input
        } else {
            input.push_vlan(300, 0x8100).done
        };
        assert!(
            expected.is_subset(&b.packets) && b.packets.is_subset(&expected),
            "{b:?}"
        );
    }
}

#[test]
fn an_untagged_frame_on_a_tunnel_port_is_unknown() {
    let (t, _) = qinq_twin("");
    for outer in [None, Some(0)] {
        let ends = walk(
            &t,
            "leaf1/port/Ethernet1/20/in",
            frames(&t, "00:00:5e:00:53:32", outer, None),
        );
        assert_eq!(ends.len(), 1, "{ends:#?}");
        let (way, b) = &ends[0];
        assert_eq!(way.last().unwrap(), "leaf1/port/Ethernet1/20/in");
        assert_eq!(b.outcome, Outcome::Unknown, "{b:#?}");
        assert!(
            b.reason
                .detail
                .contains("untagged frame on the dot1q-tunnel port Ethernet1/20"),
            "{b:#?}"
        );
    }
}

#[test]
fn a_tunnel_port_removes_the_tag_of_its_vlan_from_a_frame_of_the_trunk() {
    let (t, _) = qinq_twin("");
    let to_tunnel = "00:00:5e:00:53:31";
    let (end, why, got) = one_end(
        &t,
        "leaf1/port/Ethernet1/21/in",
        frames(&t, to_tunnel, Some(300), Some(20)),
    );
    assert_eq!(end, "leaf1/port/Ethernet1/20/out");
    assert_eq!(why, "no known host or link on port Ethernet1/20");
    assert_eq!(
        got,
        (
            FieldValue::Known(20),
            FieldValue::Known(0x8100),
            FieldValue::Absent
        )
    );
    let (_, _, got) = one_end(
        &t,
        "leaf1/port/Ethernet1/21/in",
        frames(&t, to_tunnel, Some(300), None),
    );
    assert_eq!(got, UNTAGGED);
}

#[test]
fn a_frame_with_2_tags_of_a_vlan_with_no_tunnel_port_is_unknown() {
    let (t, _) = qinq_twin("");
    let (end, why, _) = one_end(
        &t,
        "leaf1/port/Ethernet1/23/in",
        frames(&t, "00:00:5e:00:53:34", Some(310), Some(20)),
    );
    assert_eq!(end, "leaf1/port/Ethernet1/23/in");
    assert_eq!(why, "2 VLAN tags, device behaviour not known");
    let input = frames(&t, "00:00:5e:00:53:34", Some(310), Some(20));
    let ends = walk(&t, "leaf1/port/Ethernet1/23/in", input.clone());
    assert_eq!(ends[0].1.outcome, Outcome::Unknown);
    assert!(input.is_subset(&ends[0].1.packets) && ends[0].1.packets.is_subset(&input));
}

#[test]
fn a_vlan_mapping_translates_the_tag_in_both_directions() {
    let (t, unread) =
        qinq_twin("  switchport vlan mapping enable\n  switchport vlan mapping 110 310\n");
    assert_eq!(unread, Vec::<String>::new());
    let (end, _, got) = one_end(
        &t,
        "leaf1/port/Ethernet1/22/in",
        frames(&t, "00:00:5e:00:53:33", Some(110), None),
    );
    assert_eq!(end, "leaf1/port/Ethernet1/23/out");
    assert_eq!(got, UNTAGGED);
    let (end, why, got) = one_end(
        &t,
        "leaf1/port/Ethernet1/23/in",
        frames(&t, "00:00:5e:00:53:34", None, None),
    );
    assert_eq!(end, "leaf1/port/Ethernet1/22/out");
    assert_eq!(why, "no known host or link on port Ethernet1/22");
    assert_eq!(
        got,
        (
            FieldValue::Known(110),
            FieldValue::Known(0x8100),
            FieldValue::Absent
        )
    );
    // A frame with the tag of the translated VLAN.
    let (end, why, _) = one_end(
        &t,
        "leaf1/port/Ethernet1/22/in",
        frames(&t, "00:00:5e:00:53:33", Some(310), None),
    );
    assert_eq!(end, "leaf1/port/Ethernet1/22/in");
    assert_eq!(why, "frame with the translated VLAN 310 of a VLAN mapping");
}

#[test]
fn a_vlan_mapping_with_no_enable_line_gives_unknown() {
    let (t, _) = qinq_twin("  switchport vlan mapping 110 310\n");
    let (end, why, _) = one_end(
        &t,
        "leaf1/port/Ethernet1/22/in",
        frames(&t, "00:00:5e:00:53:33", Some(110), None),
    );
    assert_eq!(end, "leaf1/port/Ethernet1/22/in");
    assert!(
        why.contains("Ethernet1/22: VLAN mapping not enabled"),
        "{why}"
    );
}

#[test]
fn a_selective_qinq_mapping_pushes_on_ingress_and_pops_on_egress() {
    let config = String::from_utf8(CONFIG.to_vec()).unwrap().replacen(
        "interface mgmt0\n",
        "vlan 310\n\n\
         interface Ethernet1/21\n  switchport\n  switchport mode trunk\n  switchport trunk allowed vlan 310\n  no shutdown\n\n\
         interface Ethernet1/22\n  switchport\n  switchport mode trunk\n  switchport vlan mapping enable\n  switchport vlan mapping 20-30 dot1q-tunnel 310\n  switchport trunk allowed vlan 310\n  no shutdown\n\n\
         interface mgmt0\n",
        1,
    );
    let mut c = collected();
    c.macs.extend([
        mac_row(310, "00:00:5e:00:53:32", "Eth1/21", 21),
        mac_row(310, "00:00:5e:00:53:34", "Eth1/22", 22),
    ]);
    let e = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: config.into_bytes(),
        file: "leaf1/config@000000000000".into(),
        collected: c,
        sections: sections(),
    }]);
    assert_eq!(e.unread["leaf1"], Vec::<String>::new());
    let t = e.builder.build().expect("the twin builds");
    // Ingress: C-VLAN 20 on selective Q-in-Q port Eth1/22 pushes outer S-VLAN 310
    // and exits trunk Eth1/21 double-tagged (310, 20).
    let (end, why, got) = one_end(
        &t,
        "leaf1/port/Ethernet1/22/in",
        frames(&t, "00:00:5e:00:53:32", Some(20), None),
    );
    assert_eq!(end, "leaf1/port/Ethernet1/21/out");
    assert_eq!(why, "no known host or link on port Ethernet1/21");
    assert_eq!(
        got,
        (
            FieldValue::Known(310),
            FieldValue::Known(0x8100),
            FieldValue::Known(20)
        )
    );
    // Egress: returning double-tagged (310, 20) from trunk Eth1/21 pops outer 310
    // at selective Q-in-Q port Eth1/22, leaving single C-VLAN tag 20.
    let (end, why, got) = one_end(
        &t,
        "leaf1/port/Ethernet1/21/in",
        frames(&t, "00:00:5e:00:53:34", Some(310), Some(20)),
    );
    assert_eq!(end, "leaf1/port/Ethernet1/22/out");
    assert_eq!(why, "no known host or link on port Ethernet1/22");
    assert_eq!(
        got,
        (
            FieldValue::Known(20),
            FieldValue::Known(0x8100),
            FieldValue::Absent
        )
    );
    // A frame already carrying the translated outer VLAN 310 on Eth1/22 stays unknown.
    let (end, why, _) = one_end(
        &t,
        "leaf1/port/Ethernet1/22/in",
        frames(&t, "00:00:5e:00:53:32", Some(310), None),
    );
    assert_eq!(end, "leaf1/port/Ethernet1/22/in");
    assert_eq!(why, "frame with the translated VLAN 310 of a VLAN mapping");
}

#[test]
fn a_trunk_port_switches_a_2_tag_frame_by_its_outer_vlan_without_a_local_tunnel_port() {
    let config = String::from_utf8(CONFIG.to_vec()).unwrap().replacen(
        "interface mgmt0\n",
        "vlan 310\n\n\
         interface Ethernet1/21\n  switchport\n  switchport mode trunk\n  switchport trunk allowed vlan 310\n  no shutdown\n\n\
         interface Ethernet1/22\n  switchport\n  switchport mode trunk\n  switchport trunk allowed vlan 310\n  no shutdown\n\n\
         interface mgmt0\n",
        1,
    );
    let mut c = collected();
    c.macs.extend([
        mac_row(310, "00:00:5e:00:53:32", "Eth1/21", 21),
        mac_row(310, "00:00:5e:00:53:34", "Eth1/22", 22),
    ]);
    let t = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: config.into_bytes(),
        file: "leaf1/config@000000000000".into(),
        collected: c,
        sections: sections(),
    }])
    .builder
    .build()
    .expect("the twin builds");
    let (end, why, got) = one_end(
        &t,
        "leaf1/port/Ethernet1/21/in",
        frames(&t, "00:00:5e:00:53:34", Some(310), Some(20)),
    );
    assert_eq!(end, "leaf1/port/Ethernet1/22/out");
    assert_eq!(why, "no known host or link on port Ethernet1/22");
    assert_eq!(
        got,
        (
            FieldValue::Known(310),
            FieldValue::Known(0x8100),
            FieldValue::Known(20)
        )
    );
}

#[test]
fn a_frame_with_2_tags_of_a_tunnel_vlan_with_a_vni_is_unknown_at_the_mac_lookup() {
    let (t, _) = qinq_twin_with("", "  vn-segment 10300\n");
    let (end, why, _) = one_end(
        &t,
        "leaf1/port/Ethernet1/20/in",
        frames(&t, "00:00:5e:00:53:32", Some(20), None),
    );
    assert_eq!(end, "leaf1/mac");
    assert_eq!(why, "2 VLAN tags, device behaviour not known");
}

use rsim_test_support::spans;

#[test]
fn the_vrf_mac_and_flood_functions_have_the_spans_of_their_stanzas() {
    let t = twin();
    spans::assert_spans(&t);
    crate::binding_spans(
        &t,
        &[
            ("leaf1/in/Vlan10", "leaf1/config@000000000000", 62, 72),
            ("leaf1/acl-in/Vlan10", "leaf1/config@000000000000", 65, 65),
        ],
    );
    let lines = |f: &str| -> Vec<(u32, u32)> {
        let f = t.function(&FunctionId::new(f)).expect("the function");
        f.provenance()
            .iter()
            .map(|s| (s.first_line, s.last_line))
            .collect()
    };
    // The 2 `vrf context` stanzas, each with its route line.
    let vrf = lines("leaf1/vrf");
    assert_eq!(vrf, [(57, 58), (59, 60)]);
    // The 3 `vlan` stanzas.
    for f in ["leaf1/mac", "leaf1/flood"] {
        let v = lines(f);
        assert_eq!(v, [(50, 50), (51, 52), (53, 54)], "{f}");
    }
    // The 2 `ip nat` rules.
    assert_eq!(lines("leaf1/dnat"), [(192, 192)]);
    assert_eq!(
        lines("leaf1/snat"),
        [(47, 47), (192, 192), (193, 193), (2, 2), (4, 4)]
    );
    crate::binding_spans(
        &t,
        &[
            ("leaf1/dnat", "leaf1/config@000000000000", 192, 192),
            ("leaf1/snat", "leaf1/config@000000000000", 192, 192),
            ("leaf1/snat", "leaf1/config@000000000000", 193, 193),
        ],
    );
}

fn tcp_tuple(src: &str, sport: u16, dst: &str, dport: u16) -> Header {
    Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(sport)
        .with_dst_port(dport)
}

#[test]
fn a_dynamic_nat_rule_without_overload_preserves_the_source_port() {
    let rules = "feature nat\nip nat pool P 198.51.100.9 198.51.100.9 prefix-length 30\nip nat inside source list B pool P";
    let (client, public, peer) = ("192.0.2.130", "198.51.100.9", "203.0.113.200");
    for (suffix, port) in [
        ("", FieldValue::Known(40000)),
        (" overload", FieldValue::Unknown),
    ] {
        let t = small(&[], &format!("{rules}{suffix}\n"));
        let a = run(&t, "Vlan30", client, peer, PROTO_TCP, 443);
        let (_, steps) = only(&a);
        assert!(has(&steps, "snat translated to 198.51.100.9"), "{steps:#?}");
        let mut current = tcp_tuple(public, 40000, peer, 443);
        current.src_port = port;
        super::assert_tcp_translation(
            &a,
            "leaf1/snat",
            tcp_tuple(client, 40000, peer, 443),
            current,
        );
        assert_eq!(a.branches().next().unwrap().state.session_count(), 1);
    }
}

#[test]
fn static_address_nat_preserves_ports_and_static_pat_translates_only_the_configured_port() {
    let (client, public, peer) = ("192.0.2.140", "198.51.100.9", "203.0.113.200");
    let t = small(
        &[],
        "feature nat\nip nat inside source static 192.0.2.140 198.51.100.9\n",
    );
    let a = run(&t, "Vlan30", client, peer, PROTO_TCP, 443);
    let (_, steps) = only(&a);
    assert!(has(&steps, "snat translated to 198.51.100.9"), "{steps:#?}");
    super::assert_tcp_translation(
        &a,
        "leaf1/snat",
        tcp_tuple(client, 40000, peer, 443),
        tcp_tuple(public, 40000, peer, 443),
    );

    let pat = small(
        &[],
        "feature nat\nip nat inside source static tcp 192.0.2.140 443 198.51.100.9 8443\n",
    );
    let outside = "203.0.113.50";
    for (t, port, address, translated) in [
        (&t, 443, client, 443),
        (&pat, 8443, client, 443),
        (&pat, 8444, public, 8444),
    ] {
        let a = run(t, "Ethernet1/2", outside, public, PROTO_TCP, port);
        let (_, steps) = only(&a);
        assert_eq!(
            has(&steps, "dnat translated to 192.0.2.140"),
            address == client,
            "{steps:#?}"
        );
        super::assert_tcp_translation(
            &a,
            "leaf1/dnat",
            tcp_tuple(outside, 40000, public, port),
            tcp_tuple(outside, 40000, address, translated),
        );
    }
}

#[test]
fn a_static_nat_rule_to_an_address_of_the_device_is_unknown_for_the_packets_that_it_translates() {
    let t = small(
        &[],
        "ip nat inside source static 192.0.2.193 198.51.100.9\n",
    );
    let a = run(
        &t,
        "Ethernet1/2",
        "203.0.113.50",
        "198.51.100.9",
        PROTO_TCP,
        443,
    );
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    let b = a.branches().next().expect("a branch");
    assert_eq!(
        b.steps.last().map(|s| s.function.as_str()),
        Some("leaf1/dnat")
    );
    let stop = b.steps.last().unwrap();
    assert!(stop.reason.detail.contains("static 198.51.100.9 to 192.0.2.193: translation to an address of the device not lowered"),"{steps:?}");
    assert!(
        stop.provenance
            .iter()
            .any(|s| &*s.file == "leaf1/config" && (s.first_line, s.last_line) == (18, 18)),
        "{:?}",
        stop.provenance
    );
    let (kind, steps) = only(&run(
        &t,
        "Ethernet1/2",
        "203.0.113.50",
        "198.51.100.1",
        PROTO_TCP,
        443,
    ));
    assert_eq!(kind, VerdictKind::Deliver, "{steps:?}");
}

#[test]
fn a_nat_rule_on_an_interface_with_an_input_acl_is_unknown() {
    let t = small_with(&["B"], "  ip access-group A in\n", "");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "acl-in/Vlan30 permitted"), "{steps:#?}");
    assert!(
        has(&steps, "B/10: order of the NAT and an ACL not known"),
        "{steps:#?}"
    );
    // The ACL still denies a packet with the header that it has at the port.
    let (verdict, _) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.131",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Drop);
}

#[test]
fn a_nat_rule_with_an_output_acl_on_the_switch_is_unknown() {
    let t = small_with(
        &[],
        "  ip access-group B out\n",
        "ip nat inside source static 192.0.2.140 198.51.100.9\n",
    );
    let a = run(
        &t,
        "Ethernet1/2",
        "203.0.113.50",
        "198.51.100.9",
        PROTO_TCP,
        443,
    );
    let all: Vec<String> = show(&a).into_iter().flat_map(|b| b.1).collect();
    assert!(
        has(&all, "order of the NAT and an ACL not known"),
        "{all:#?}"
    );
    let (kind, steps) = only(&a);
    assert_eq!(kind, VerdictKind::Unknown, "{steps:?}");
    let b = a.branches().next().unwrap();
    let stop = b.steps.last().unwrap();
    assert_eq!(stop.function.as_str(), "leaf1/dnat");
    assert!(
        stop.reason
            .detail
            .contains("order of the NAT and an ACL not known"),
        "{steps:?}"
    );
    let (kind, steps) = only(&run(
        &t,
        "Ethernet1/2",
        "203.0.113.50",
        "198.51.100.1",
        PROTO_TCP,
        443,
    ));
    assert_eq!(kind, VerdictKind::Deliver, "{steps:?}");
    assert!(
        !has(&steps, "order of the NAT and an ACL not known"),
        "{steps:?}"
    );
}

#[test]
fn an_input_acl_of_an_outside_interface_that_denies_the_global_address_is_unknown() {
    let t = small_full(
        &[],
        "",
        "  ip access-group D in\n",
        "ip access-list D\n  10 deny ip any host 198.51.100.9\n  20 permit ip any any\nip nat inside source static 192.0.2.140 198.51.100.9\n",
    );
    let (verdict, steps) = only(&run(
        &t,
        "Ethernet1/2",
        "203.0.113.50",
        "198.51.100.9",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    let last = steps.last().expect("a step");
    assert!(last.starts_with("leaf1/acl-in/Ethernet1/2 "), "{steps:#?}");
    assert!(
        last.contains("static 198.51.100.9 to 192.0.2.140: order of the NAT and an ACL not known"),
        "{steps:#?}"
    );
}

#[test]
fn a_nat_rule_whose_reply_meets_an_output_acl_of_an_inside_interface_is_unknown() {
    crate::cases::check!(
        a_nat_rule_whose_reply_meets_an_output_acl_of_an_inside_interface_is_unknown_case,
        a_nat_rule_whose_reply_meets_an_input_acl_of_an_outside_interface_is_unknown,
    );
}

fn a_nat_rule_whose_reply_meets_an_output_acl_of_an_inside_interface_is_unknown_case() {
    let t = small_full(&["B"], "  ip access-group A out\n", "", "");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(
            &steps,
            "Vlan30: options not lowered: ip access-group out on an interface with a NAT role"
        ),
        "{steps:#?}"
    );
}

fn a_nat_rule_whose_reply_meets_an_input_acl_of_an_outside_interface_is_unknown() {
    let t = small_full(&["B"], "", "  ip access-group B in\n", "");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(&steps, "B/10: order of the NAT and an ACL not known"),
        "{steps:#?}"
    );
}

#[test]
fn a_multi_address_nat_pool_translates_to_the_pool_range() {
    let t = small_full(
        &[],
        "",
        "",
        "ip nat pool P 198.51.100.8 198.51.100.9 prefix-length 30\n\
         ip nat inside source list B pool P overload\n",
    );
    let a = run(&t, "Vlan30", "192.0.2.130", "203.0.113.200", PROTO_TCP, 443);
    let (_, steps) = only(&a);
    assert!(
        has(&steps, "translated to 198.51.100.8-198.51.100.9"),
        "{steps:#?}"
    );
    assert!(has(&steps, "out/Ethernet1/2 exit at"), "{steps:#?}");
    assert_eq!(only(&a).0, VerdictKind::Exit, "{steps:?}");
    let packets = &a.branches().next().unwrap().packets;
    let at = |address| {
        packets.in_prefix(
            rsim_core::AddrField::Src,
            &rsim_core::Prefix::host(ip(address)),
        )
    };
    let (first, last) = (at("198.51.100.8"), at("198.51.100.9"));
    assert!(!first.is_empty() && !last.is_empty());
    assert!(packets.is_subset(&first.union(&last)));
}

fn fragment_header(dst: &str) -> Header {
    Header::request(ip("192.0.2.130"), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
}

fn check_fragment_acl(t: &Twin, h: &Header, expected: &str) {
    for q in [
        Query::path(t, h),
        Query::set(PacketSet::single(&t.arena(None), h)),
    ] {
        let a = Executor::new(t)
            .run(&q.with_ingress("leaf1", "Vlan30").without_reply())
            .unwrap();
        let paths = show(&a);
        assert!(
            !paths.is_empty() && paths.iter().all(|(_, steps)| has(steps, expected)),
            "{expected}: {paths:#?}"
        );
    }
}

#[test]
fn an_acl_entry_with_fragments_matches_only_later_fragments() {
    let extra = "ip access-list C\n  10 permit ip any any fragments\n  20 permit ip any any\n";
    let t = small_with(&[], "  ip access-group C in\n", extra);
    let mut h = fragment_header("192.0.2.200");
    check_fragment_acl(&t, &h, "acl-in/Vlan30 permitted, ACL leaf1:acl:C rule C/20");
    h.fragment = FieldValue::Known(rsim_core::Fragment::First);
    check_fragment_acl(&t, &h, "acl-in/Vlan30 permitted, ACL leaf1:acl:C rule C/20");
    check_fragment_acl(
        &t,
        &h.as_later_fragment(),
        "acl-in/Vlan30 permitted, ACL leaf1:acl:C rule C/10",
    );
}

#[test]
fn the_acl_fragment_default_follows_explicit_entries() {
    for (command, action) in [("permit-all", "permitted"), ("deny-all", "denied")] {
        let extra = format!(
            "ip access-list C\n  fragments {command}\n  10 deny ip any host 192.0.2.201 fragments\n  20 permit ip any host 192.0.2.202\n"
        );
        let t = small_with(&[], "  ip access-group C in\n", &extra);
        let h = fragment_header("192.0.2.200");
        check_fragment_acl(
            &t,
            &h,
            "acl-in/Vlan30 denied, ACL leaf1:acl:C default action",
        );
        check_fragment_acl(
            &t,
            &h.as_later_fragment(),
            &format!("acl-in/Vlan30 {action}, ACL leaf1:acl:C rule C/fragments"),
        );
        check_fragment_acl(
            &t,
            &fragment_header("192.0.2.201").as_later_fragment(),
            "acl-in/Vlan30 denied, ACL leaf1:acl:C rule C/10",
        );
        check_fragment_acl(
            &t,
            &fragment_header("192.0.2.202").as_later_fragment(),
            "acl-in/Vlan30 permitted, ACL leaf1:acl:C rule C/20",
        );
    }
}

#[test]
fn an_ipv4_port_permit_accepts_the_later_fragment_even_if_the_first_port_misses() {
    for (name, protocol) in [("tcp", PROTO_TCP), ("udp", rsim_core::PROTO_UDP)] {
        let extra = format!(
            "ip access-list C\n  10 permit {name} any host 192.0.2.200 eq 80\n  20 deny {name} any host 192.0.2.200 eq 22\n"
        );
        let t = small_with(&[], "  ip access-group C in\n", &extra);
        let mut h = Header::request(ip("192.0.2.130"), ip("192.0.2.200"), protocol)
            .with_src_port(40000)
            .with_dst_port(22);
        h.fragment = FieldValue::Known(rsim_core::Fragment::First);
        check_fragment_acl(&t, &h, "acl-in/Vlan30 denied, ACL leaf1:acl:C rule C/20");
        check_fragment_acl(
            &t,
            &h.as_later_fragment(),
            "acl-in/Vlan30 permitted, ACL leaf1:acl:C rule C/10",
        );
    }
}

#[test]
fn a_transport_match_on_later_fragments_depends_on_the_nexus_chassis() {
    let extra = "ip access-list C\n  10 deny tcp any host 192.0.2.200 eq 22\n  20 permit tcp any host 192.0.2.200 eq 443\n";
    let t = small_with(&[], "  ip access-group C in\n", extra);
    let h = fragment_header("192.0.2.200");
    check_fragment_acl(&t, &h, "acl-in/Vlan30 permitted, ACL leaf1:acl:C rule C/20");
    let later = h.as_later_fragment();
    check_fragment_acl(&t, &later, "NX-OS transport match on later fragments");
    check_fragment_acl(
        &t,
        &fragment_header("192.0.2.201").as_later_fragment(),
        "acl-in/Vlan30 denied, ACL leaf1:acl:C default action",
    );

    let mut secs = sections();
    secs.insert(
        "version".into(),
        (
            br#"{"chassis_id":"Nexus7000 C7010 (10 Slot) Chassis"}"#.to_vec(),
            "leaf1/version".into(),
        ),
    );
    let config = format!(
        "interface Vlan30\n  no shutdown\n  ip address 192.0.2.129/26\n  ip access-group C in\n{extra}"
    );
    let t = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: config.into_bytes(),
        file: "leaf1/config".into(),
        collected: collected(),
        sections: secs,
    }])
    .builder
    .build()
    .unwrap();
    check_fragment_acl(
        &t,
        &later,
        "acl-in/Vlan30 permitted, ACL leaf1:acl:C rule C/20",
    );

    let extra = "ip access-list C\n  10 permit tcp any any eq 443\n  20 permit ip any any\n";
    let t = small_with(&[], "  ip access-group C in\n", extra);
    check_fragment_acl(&t, &later, "acl-in/Vlan30 permitted");
}

#[test]
fn a_contradictory_designated_blocked_row_is_not_known() {
    let blk = flood_with_stp(&stp_text("Desg BLK"), Some("port-channel10/stp"));
    assert!(
        has(
            &blk,
            "port-channel10: spanning tree state not known in VLAN 10"
        ),
        "{blk:#?}"
    );
}

/// The notes of a switch with the trunk Ethernet1/21 of native VLAN 310 and
/// the trunk Ethernet1/22 of native VLAN 1, both with only VLAN 300 allowed,
/// and its twin.
fn native_twin() -> (Vec<String>, Twin) {
    let config = String::from_utf8(CONFIG.to_vec()).unwrap().replacen(
        "interface mgmt0\n",
        "vlan 300\nvlan 310\n\n\
         interface Ethernet1/21\n  switchport\n  switchport mode trunk\n  switchport trunk native vlan 310\n  switchport trunk allowed vlan 300\n  no shutdown\n\n\
         interface Ethernet1/22\n  switchport\n  switchport mode trunk\n  switchport trunk allowed vlan 300\n  no shutdown\n\n\
         interface mgmt0\n",
        1,
    );
    let e = estate_of(config.as_bytes(), collected());
    let notes = e.notes["leaf1"].clone();
    (notes, e.builder.build().expect("the twin builds"))
}

#[test]
fn an_untagged_frame_on_a_trunk_whose_native_vlan_other_than_1_is_not_allowed_is_unknown() {
    let (notes, t) = native_twin();
    assert!(
        notes.contains(&"Ethernet1/21: native VLAN 310 not allowed, untagged frame".to_string()),
        "{notes:#?}"
    );
    assert!(!has(&notes, "Ethernet1/22: native VLAN"), "{notes:#?}");
    let (end, why, _) = one_end(
        &t,
        "leaf1/port/Ethernet1/21/in",
        frames(&t, "00:00:5e:00:53:32", None, None),
    );
    assert_eq!(end, "leaf1/port/Ethernet1/21/in");
    assert!(
        why.contains("native VLAN 310 not allowed, untagged frame"),
        "{why}"
    );
}

#[test]
fn a_nat_rule_of_an_inside_interface_with_an_input_acl_is_unknown() {
    let t = twin();
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "192.0.2.130",
        "203.0.113.200",
        PROTO_TCP,
        443,
    ));
    assert!(
        has(
            &steps,
            "acl-in/Vlan30 permitted, ACL leaf1:acl:FROM30 rule FROM30/20"
        ),
        "{steps:#?}"
    );
    assert!(
        has(&steps, "NATACL/10: order of the NAT and an ACL not known"),
        "{steps:#?}"
    );
    assert_eq!(verdict, VerdictKind::Unknown);
    // The packet from 192.0.2.5 is also a reply to the destination NAT rule
    // of the static pair. WEB permits it with the source 192.0.2.5 and does
    // not decide it with the source after the NAT.
    let a = run_reply(&t, "192.0.2.5", "203.0.113.50", 443);
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(
            &steps,
            "acl-in/Vlan10 config not supported, ACL leaf1:acl:WEB rule static 198.51.100.5 to 192.0.2.5: order of the NAT and an ACL not known"
        ),
        "{steps:#?}"
    );
}

/// The estate of [`estate_ipv6`] with the IPv6 access list `V6IN` on
/// Vlan30 in the direction in, with the entries `entries`.
fn estate_ipv6_acl(entries: &str) -> Estate {
    let mut config = String::from_utf8(CONFIG.to_vec())
        .unwrap()
        .replace(
            "  ip address 198.51.100.1/30\n",
            "  ip address 198.51.100.1/30\n  ipv6 address 2001:db8:0:2::1/64\n",
        )
        .replace(
            "  ip access-group FROM30 in\n",
            "  ip access-group FROM30 in\n  ipv6 traffic-filter V6IN in\n  ipv6 address use-link-local-only\n",
        );
    config.push_str(&format!("ipv6 access-list V6IN\n{entries}"));
    let mut sections = sections();
    sections.insert("rib_ipv6".into(), (b"{}".to_vec(), "leaf1/rib_ipv6".into()));
    let mut col = collected();
    col.routes.extend([
        route("default", "2001:db8:0:2::/64", "direct", "Eth1/2", None),
        route("default", "2001:db8:0:2::1/128", "local", "Eth1/2", None),
    ]);
    assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: config.into_bytes(),
        file: "leaf1/config@000000000000".into(),
        collected: col,
        sections,
    }])
}

#[test]
fn an_ipv6_access_list_filters_the_ipv6_packets_of_its_interface() {
    let t = estate_ipv6_acl(
        "  10 permit tcp 2001:db8::/64 host 2001:db8:0:2::1 eq 443\n  20 deny udp any any eq 53\n  30 permit udp any any flow-label 5\n",
    )
    .builder
    .build()
    .expect("the twin builds");
    let to = |src: &str, proto: u8, port: u16| {
        only(&run(&t, "Vlan30", src, "2001:db8:0:2::1", proto, port))
    };
    let (_, steps) = to("2001:db8::1", PROTO_TCP, 443);
    assert!(has(&steps, "rule ipv6 V6IN/10"), "{steps:#?}");
    assert!(has(&steps, "address of leaf1"), "{steps:#?}");
    let (verdict, steps) = to("2001:db8::1", PROTO_UDP, 53);
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "rule ipv6 V6IN/20"), "{steps:#?}");
    // The entry 30 has a word that the lowering does not read.
    let (verdict, steps) = to("2001:db8::1", PROTO_UDP, 500);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "flow-label 5 not lowered"), "{steps:#?}");
    // A packet that matches no entry is denied.
    let (verdict, steps) = to("2001:db8:5::1", PROTO_TCP, 443);
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    // On Nexus 9000 (from `version.json` chassis_id), NS (135) and NA (136)
    // are implicitly permitted while RS (133) and RA (134) hit the implicit
    // `deny ipv6 any any`.
    let mut ns = Header::request(ip("2001:db8::1"), ip("2001:db8:0:2::1"), 58);
    ns.icmp_type = rsim_core::FieldValue::Known(135);
    let a = Executor::new(&t)
        .run(
            &Query::path(&t, &ns)
                .with_ingress("leaf1", "Vlan30")
                .without_reply(),
        )
        .expect("the query runs");
    let (_, steps) = only(&a);
    assert!(
        has(&steps, "ipv6 V6IN/implicit permit of ICMPv6 type 135"),
        "{steps:#?}"
    );
    assert!(has(&steps, "address of leaf1"), "{steps:#?}");
    let mut rs = Header::request(ip("2001:db8::1"), ip("2001:db8:0:2::1"), 58);
    rs.icmp_type = rsim_core::FieldValue::Known(133);
    let a = Executor::new(&t)
        .run(
            &Query::path(&t, &rs)
                .with_ingress("leaf1", "Vlan30")
                .without_reply(),
        )
        .expect("the query runs");
    let (verdict, steps) = only(&a);
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
}

#[test]
fn ipv6_acl_implicit_icmpv6_follows_nexus_platform_from_version_section() {
    let build_with_version = |version_json: Option<&[u8]>| {
        let mut config = String::from_utf8(CONFIG.to_vec())
            .unwrap()
            .replace(
                "  ip address 198.51.100.1/30\n",
                "  ip address 198.51.100.1/30\n  ipv6 address 2001:db8:0:2::1/64\n",
            )
            .replace(
                "  ip access-group FROM30 in\n",
                "  ip access-group FROM30 in\n  ipv6 traffic-filter V6IN in\n  ipv6 address use-link-local-only\n",
            );
        config.push_str("ipv6 access-list V6IN\n  10 permit tcp 2001:db8::/64 any eq 443\n");
        let mut secs = sections();
        secs.insert("rib_ipv6".into(), (b"{}".to_vec(), "leaf1/rib_ipv6".into()));
        match version_json {
            Some(bytes) => {
                secs.insert("version".into(), (bytes.to_vec(), "leaf1/version".into()));
            }
            None => {
                secs.remove("version");
            }
        }
        let mut col = collected();
        col.routes.extend([
            route("default", "2001:db8:0:2::/64", "direct", "Eth1/2", None),
            route("default", "2001:db8:0:2::1/128", "local", "Eth1/2", None),
        ]);
        assemble(vec![Input::Nxos {
            name: "leaf1".into(),
            config: config.into_bytes(),
            file: "leaf1/config@000000000000".into(),
            collected: col,
            sections: secs,
        }])
        .builder
        .build()
        .expect("the twin builds")
    };
    let send_icmp6 = |t: &Twin, icmp_type: u8| {
        let mut h = Header::request(ip("2001:db8::1"), ip("2001:db8:0:2::1"), 58);
        h.icmp_type = rsim_core::FieldValue::Known(icmp_type);
        only(
            &Executor::new(t)
                .run(
                    &Query::path(t, &h)
                        .with_ingress("leaf1", "Vlan30")
                        .without_reply(),
                )
                .expect("the query runs"),
        )
    };
    // Nexus 7000 permits RS (133), RA (134), NS (135), and NA (136).
    let n7k = build_with_version(Some(
        br#"{"host_name":"leaf1","chassis_id":"Nexus7000 C7010 (10 Slot) Chassis"}"#,
    ));
    let (_, steps) = send_icmp6(&n7k, 133);
    assert!(
        has(&steps, "ipv6 V6IN/implicit permit of ICMPv6 type 133"),
        "{steps:#?}"
    );
    // Without chassis_id, implicit ICMPv6 rules stay unknown.
    let unknown_hw = build_with_version(None);
    let (verdict, steps) = send_icmp6(&unknown_hw, 135);
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(&steps, "implicit rule of ICMPv6 type 135 not known"),
        "{steps:#?}"
    );
}

#[test]
fn an_undefined_ipv6_access_list_requires_the_platform_rule() {
    let config = String::from_utf8(CONFIG.to_vec()).unwrap().replace(
        "  ip access-group FROM30 in\n",
        "  ip access-group FROM30 in\n  ipv6 traffic-filter NONE in\n  ipv6 address use-link-local-only\n",
    );
    let mut sections = sections();
    sections.insert("rib_ipv6".into(), (b"{}".to_vec(), "leaf1/rib_ipv6".into()));
    let build = |sections| {
        assemble(vec![Input::Nxos {
            name: "leaf1".into(),
            config: config.as_bytes().to_vec(),
            file: "leaf1/config@000000000000".into(),
            collected: collected(),
            sections,
        }])
        .builder
        .build()
        .expect("the twin builds")
    };
    let (_, steps) = only(&run(
        &build(sections.clone()),
        "Vlan30",
        "2001:db8::1",
        "2001:db8:0:2::1",
        PROTO_TCP,
        443,
    ));
    assert!(has(&steps, "acl-in/Vlan30 permitted"), "{steps:#?}");
    assert!(has(&steps, "IPv6 ACL NONE undefined"), "{steps:#?}");
    sections.remove("version");
    let t = build(sections);
    let (verdict, steps) = only(&run(
        &t,
        "Vlan30",
        "2001:db8::1",
        "2001:db8:0:2::1",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(&steps, "IPv6 ACL NONE does not exist"), "{steps:#?}");
}

#[test]
fn a_vrf_with_a_route_row_that_is_not_read_has_its_reason_in_unguarded() {
    let e = with_unread_route(Some("RED"));
    let unguarded = &e.unguarded["leaf1"];
    assert_eq!(
        unguarded.get("RED").map(String::as_str),
        Some(ROUTES_NOT_READ)
    );
    assert!(!e.guard["leaf1"].is_empty());
    for r in &e.guard["leaf1"] {
        assert!(!unguarded.contains_key(&r.vrf), "{}", r.vrf);
    }
}

#[test]
fn a_vrf_that_only_the_ipv6_section_prints_has_an_ipv6_table_and_no_ipv4_table() {
    use rsim_ingest::route_tables::TABLE_NOT_COLLECTED;
    let estate = |col: Collected, rib_ipv6: &str| {
        let mut s = sections();
        s.insert(
            "rib_ipv6".into(),
            (rib_ipv6.as_bytes().to_vec(), "leaf1/rib_ipv6".into()),
        );
        assemble(vec![Input::Nxos {
            name: "leaf1".into(),
            config: ipv6_ingress("Vlan20").into_bytes(),
            file: "leaf1/config@000000000000".into(),
            collected: col,
            sections: s,
        }])
    };
    let mut col = collected();
    col.routes.retain(|r| &*r.vrf != "RED");
    let rib_ipv6 = r#"{"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"RED"}]}}"#;
    let e = estate(col.clone(), rib_ipv6);
    assert_eq!(
        e.unguarded["leaf1"].get("RED").map(String::as_str),
        Some(TABLE_NOT_COLLECTED)
    );
    let t = e.builder.build().expect("the twin builds");
    let (verdict, steps) = only(&run(
        &t,
        "Vlan20",
        "2001:db8:20::9",
        "2001:db8:30::1",
        PROTO_TCP,
        443,
    ));
    assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
    assert!(has(&steps, "no route in VRF RED"), "{steps:#?}");

    col.routes
        .push(route("RED", "2001:db8:20::/64", "direct", "Vlan20", None));
    let e = estate(col, "{}");
    assert_eq!(
        e.unguarded["leaf1"].get("RED").map(String::as_str),
        Some(TABLE_NOT_COLLECTED)
    );
}

#[test]
fn only_an_active_null0_path_at_the_selected_distance_can_drop_a_copy() {
    for (selected, active, distance, mixed) in [
        (true, true, 1, true),
        (true, false, 1, false),
        (false, true, 1, false),
        (true, true, 200, false),
    ] {
        let mut col = collected();
        col.routes[0].distance = Some(1);
        let mut null = route("default", "0.0.0.0/0", "static", "Null0", None);
        null.selected = selected;
        null.active = Some(active);
        null.distance = Some(distance);
        null.span = row_span("leaf1", "routes", "b1", 88);
        col.routes.insert(0, null.clone());
        let estate = estate_of(&config_without_input_acls(), col);
        let row = estate.guard["leaf1"]
            .iter()
            .find(|r| r.vrf == "default" && r.prefix.to_string() == "0.0.0.0/0")
            .unwrap();
        assert_eq!(
            row.collected
                .as_ref()
                .unwrap()
                .next_hops
                .iter()
                .any(|h| h == "discard"),
            mixed
        );
        let t = estate.builder.build().unwrap();
        let a = run(&t, "Vlan30", "192.0.2.130", "203.0.113.200", PROTO_TCP, 443);
        let paths = show(&a);
        assert_eq!(paths.len(), if mixed { 2 } else { 1 }, "{paths:#?}");
        assert_eq!(paths[0].0, VerdictKind::Exit);
        if mixed {
            assert_eq!(paths[1].0, VerdictKind::Drop);
            let dropped = a.branches().nth(1).unwrap();
            let step = dropped.steps.last().unwrap();
            assert!(step.provenance.contains(&null.span));
            assert_eq!(step.reason.code, rsim_core::ReasonCode::NullRoute);
        }
    }
}

#[test]
fn an_unread_prefix_container_affects_only_its_family() {
    let mut col = collected();
    col.routes
        .push(route("default", "2001:db8:1::/48", "static", "Null0", None));
    let mut raw = sections();
    raw.insert("rib_ipv6".into(), (b"{}".to_vec(), "leaf1/rib_ipv6".into()));
    let rib = r#"{"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_addrf":{"ROW_addrf":[{"addrf":"ipv4","TABLE_prefix":{"ROW_prefix":"bad"}}]}}]}}"#;
    raw.insert("rib".into(), (rib.as_bytes().to_vec(), "leaf1/rib".into()));
    let t = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: ipv6_ingress("Vlan30").into_bytes(),
        file: "leaf1/config".into(),
        collected: col,
        sections: raw,
    }])
    .builder
    .build()
    .unwrap();
    let a = run(&t, "Vlan30", "192.0.2.130", "203.0.113.200", PROTO_TCP, 443);
    assert_eq!(only(&a).0, VerdictKind::Unknown);
    let branch = a.branches().next().unwrap();
    let route = branch
        .steps
        .iter()
        .find(|s| s.function.as_str() == "leaf1/route")
        .unwrap();
    assert_eq!(route.reason.code, rsim_core::ReasonCode::IncompleteTable);
    assert!(
        route
            .provenance
            .iter()
            .any(|s| s.file.as_ref() == "leaf1/rib")
    );
    let v6 = run(&t, "Vlan30", "2001:db8::1", "2001:db8:1::1", PROTO_TCP, 443);
    assert_eq!(
        v6.branches()
            .next()
            .unwrap()
            .steps
            .last()
            .unwrap()
            .reason
            .code,
        rsim_core::ReasonCode::NullRoute
    );
}

#[test]
fn a_vrf_row_of_the_route_section_with_no_route_is_an_empty_collected_table() {
    let mut col = collected();
    col.routes.retain(|r| &*r.vrf != "RED");
    let rib = r#"{"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default"},{"vrf-name-out":"RED","TABLE_addrf":{"ROW_addrf":[{"addrf":"ipv4"}]}}]}}"#;
    let mut s = sections();
    s.insert("rib".into(), (rib.as_bytes().to_vec(), "leaf1/rib".into()));
    assert_eq!(
        nxos::rib_vrfs(&s),
        ["RED".to_string(), "default".to_string()].into()
    );
    let e = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: CONFIG.to_vec(),
        file: "leaf1/config@000000000000".into(),
        collected: col,
        sections: s,
    }]);
    assert!(
        e.unguarded
            .get("leaf1")
            .is_none_or(|u| !u.contains_key("RED")),
        "{:?}",
        e.unguarded
    );
    let t = e.builder.build().unwrap();
    let (kind, steps) = only(&run(
        &t,
        "Vlan20",
        "192.0.2.70",
        "203.0.113.99",
        PROTO_TCP,
        443,
    ));
    assert_eq!(kind, VerdictKind::Drop, "{steps:?}");
    assert!(
        steps.last().unwrap().starts_with("leaf1/route ") && has(&steps, "RED"),
        "{steps:?}"
    );
}

#[test]
fn conflicting_edge_owners_affect_only_the_disputed_address_in_their_vlan() {
    let config = b"hostname leaf1
vlan 10,60
vrf context RED
interface Vlan10
  no shutdown
  ip address 192.0.2.1/24
interface Vlan60
  no shutdown
  vrf member RED
  ip address 192.0.2.1/24
interface Ethernet1/5
  switchport
  switchport access vlan 10
  no shutdown
interface Ethernet1/6
  switchport
  switchport access vlan 10
  no shutdown
interface Ethernet1/7
  switchport
  switchport access vlan 10
  no shutdown
interface Ethernet1/8
  switchport
  switchport access vlan 60
  no shutdown
interface Ethernet1/10
  switchport
  switchport access vlan 60
  no shutdown
";
    let a = "00:00:5e:00:53:a1";
    let b = "00:00:5e:00:53:b1";
    for swap in [false, true] {
        let mut c = Collected {
            links: vec![
                link("Vlan10", "00:00:5e:00:53:10"),
                link("Vlan60", "00:00:5e:00:53:60"),
            ],
            routes: vec![
                route("default", "192.0.2.0/24", "direct", "Vlan10", None),
                route("RED", "192.0.2.0/24", "direct", "Vlan60", None),
            ],
            neighbours: vec![
                arp("Vlan10", "192.0.2.10", "00:00:5e:00:53:11", 0),
                arp("Vlan10", "192.0.2.20", a, 1),
                arp("Vlan10", "192.0.2.20", b, 2),
                arp("Vlan10", "192.0.2.21", a, 3),
                arp("Vlan10", "192.0.2.21", a, 4),
                arp("Vlan60", "192.0.2.22", "00:00:5e:00:53:22", 5),
                arp("Vlan60", "192.0.2.20", "00:00:5e:00:53:23", 6),
            ],
            macs: vec![
                mac_row(10, "00:00:5e:00:53:11", "Eth1/5", 0),
                mac_row(10, a, if swap { "Eth1/7" } else { "Eth1/6" }, 1),
                mac_row(10, b, if swap { "Eth1/6" } else { "Eth1/7" }, 2),
                mac_row(60, "00:00:5e:00:53:22", "Eth1/8", 3),
                mac_row(60, "00:00:5e:00:53:23", "Eth1/10", 4),
            ],
            ..Default::default()
        };
        let spans = [
            c.neighbours[1].span.clone(),
            c.neighbours[2].span.clone(),
            c.macs[1].span.clone(),
            c.macs[2].span.clone(),
        ];
        if swap {
            c.neighbours.reverse();
            c.macs.reverse();
        }
        let t = estate_of(config, c).builder.build().unwrap();
        let owners: Vec<_> = t
            .attachments()
            .iter()
            .filter(|r| r.address == ip("192.0.2.20"))
            .map(|r| &r.host)
            .collect();
        assert_eq!(owners.len(), 3, "{owners:?}");
        let path = |src, dst| {
            Query::path(
                &t,
                &Header::request(ip(src), ip(dst), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443),
            )
        };
        let bad = path("192.0.2.10", "192.0.2.20");
        let good = path("192.0.2.10", "192.0.2.21");
        let run = |q: Query, p| Executor::new(&t).run(&q.with_ingress("leaf1", p)).unwrap();
        let other = run(path("192.0.2.22", "192.0.2.20"), "Ethernet1/8");
        assert_eq!(only(&other).0, VerdictKind::Deliver, "{:?}", show(&other));
        assert!(has(&only(&other).1, "leaf1/vlan60/00:00:5e:00:53:23"));
        assert_eq!(only_reply(&other).0, VerdictKind::Deliver);
        let sibling = run(good.clone(), "Ethernet1/5");
        assert_eq!(
            only(&sibling).0,
            VerdictKind::Deliver,
            "{:?}",
            show(&sibling)
        );
        assert_eq!(only_reply(&sibling).0, VerdictKind::Deliver);
        let from_disputed = run(path("192.0.2.20", "192.0.2.10"), "Ethernet1/6");
        assert_eq!(only(&from_disputed).0, VerdictKind::Unknown);
        assert!(from_disputed.reply_of(0).is_none());
        let single = run(bad.clone(), "Ethernet1/5");
        let set = run(
            Query::set(
                bad.packets
                    .union(&good.packets.copy_to(bad.packets.arena())),
            ),
            "Ethernet1/5",
        );
        assert_eq!(single.branch_count(), 1);
        assert_eq!(set.branch_count(), 2);
        for answer in [&single, &set] {
            let mut disputed = 0;
            for (i, branch) in answer.branches().enumerate() {
                if branch.verdict.kind() == VerdictKind::Deliver {
                    assert_eq!(
                        branch.packets.witness().unwrap().original.dst_ip,
                        FieldValue::Known(ip("192.0.2.21"))
                    );
                    assert!(branch.steps.last().unwrap().reason.detail.contains(a));
                    assert_eq!(show(answer.reply_of(i).unwrap())[0].0, VerdictKind::Deliver);
                    continue;
                }
                disputed += 1;
                assert_eq!(
                    branch.packets.witness().unwrap().original.dst_ip,
                    FieldValue::Known(ip("192.0.2.20"))
                );
                assert_eq!(branch.verdict.kind(), VerdictKind::Unknown);
                assert!(answer.reply_of(i).is_none());
                let step = branch.steps.last().unwrap();
                assert_eq!(step.function.as_str(), "leaf1/host/Ethernet1/5");
                for mac in [a, b] {
                    assert!(step.reason.detail.contains(mac), "{step:?}");
                }
                for span in &spans {
                    assert!(step.provenance.contains(span), "{step:?}");
                }
            }
            assert_eq!(disputed, 1, "{:?}", show(answer));
        }
    }
}

#[test]
fn the_switch_egress_keeps_both_lldp_rows_when_one_moves() {
    use rsim_core::SourceSpan;
    let swapped = r#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[
        {"l_port_id":"Eth1/50","sys_name":"leaf1","port_id":"Ethernet1/2"},
        {"l_port_id":"Eth1/49","sys_name":"leaf1","port_id":"Ethernet1/1"}]}}"#;
    for (lldp, row) in [(LEAF2_LLDP, 1), (swapped, 2)] {
        let e = two_switches_with(&config_without_input_acls(), lldp, &[]);
        assert_eq!(e.links[&("leaf2".into(), "port-channel20".into())].len(), 1);
        let t = e.builder.build().unwrap();
        let reply = run_reply(&t, "192.0.2.40", "192.0.2.130", 443);
        let b = reply.branches().next().unwrap();
        let step = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "leaf2/port/port-channel20/out")
            .unwrap();
        assert!(step.provenance.iter().any(|s| &*s.file == "leaf2/config"));
        assert!(
            step.provenance.contains(&SourceSpan::row("leaf1/lldp", 1)),
            "{:?}",
            step.provenance
        );
        assert!(
            step.provenance
                .contains(&SourceSpan::row("leaf2/lldp", row))
        );
        assert!(
            !step
                .provenance
                .contains(&SourceSpan::row("leaf2/lldp", 3 - row))
        );
        let routed = run(&t, "Vlan30", "192.0.2.130", "198.51.100.2", PROTO_TCP, 443);
        let b = routed.branches().next().unwrap();
        assert_eq!(b.verdict.kind(), VerdictKind::Deliver);
        let step = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "leaf1/out/Ethernet1/2")
            .unwrap();
        assert!(step.provenance.contains(&SourceSpan::row("leaf1/lldp", 2)));
        assert!(
            step.provenance
                .contains(&SourceSpan::row("leaf2/lldp", 3 - row))
        );
    }
}

#[test]
fn conflicting_hsrp_rows() {
    for (a, b, want) in [
        ("Active", "Standby", VerdictKind::Unknown),
        ("Standby", "Active", VerdictKind::Unknown),
        ("Active", "Active", VerdictKind::Drop),
    ] {
        let mut sections = sections();
        let row = |state: &str| serde_json::json!({"sh_if_index":"Vlan10","sh_group_num":10,"sh_group_state":state,"sh_vip":"192.0.2.1","sh_vmac":"0000.0c9f.f00a"});
        let data = serde_json::json!({"TABLE_grp_detail":{"ROW_grp_detail":[row(a),row(b)]}});
        sections.insert(
            "hsrp".into(),
            (data.to_string().into_bytes(), "leaf1/hsrp".into()),
        );
        let t = assemble(vec![Input::Nxos {
            name: "leaf1".into(),
            config: CONFIG.to_vec(),
            file: "leaf1/config@000000000000".into(),
            collected: collected(),
            sections,
        }])
        .builder
        .build()
        .unwrap();
        let answer = run_reply(&t, "192.0.2.130", "192.0.2.10", 443);
        assert_eq!(only(&answer).0, VerdictKind::Deliver);
        assert_eq!(only_reply(&answer).0, want);
    }
}

#[test]
fn gateway_ownership_and_replies_are_local_to_each_vrf() {
    use rsim_ingest::scenario::{Layer, SourcePatch};
    use rsim_test_support::delta;
    let config = "feature interface-vlan
feature hsrp
vlan 10,60
vrf context RED
interface Vlan10
  no shutdown
  ip address 192.0.2.2/26
  hsrp 10
    ip 192.0.2.1
interface Vlan60
  no shutdown
  vrf member RED
  ip address 192.0.2.2/26
  hsrp 10
    ip 192.0.2.1
interface Ethernet1/6
  switchport
  switchport mode access
  switchport access vlan 10
  no shutdown
interface Ethernet1/8
  switchport
  switchport mode access
  switchport access vlan 60
  no shutdown
";
    let mut sections = sections();
    let row = |i, m| serde_json::json!({"sh_if_index":i,"sh_group_num":10,"sh_group_state":"Active","sh_vip":"192.0.2.1","sh_vmac":m});
    let data = serde_json::json!({"TABLE_grp_detail":{"ROW_grp_detail":[row("Vlan10","0000.0c9f.f00a"),row("Vlan60","0000.0c9f.f03c")]}});
    sections.insert(
        "hsrp".into(),
        (data.to_string().into_bytes(), "leaf1/hsrp".into()),
    );
    let mut col = collected();
    col.routes = vec![
        route("default", "192.0.2.0/26", "direct", "Vlan10", None),
        route("RED", "192.0.2.0/26", "direct", "Vlan60", None),
    ];
    let inputs = vec![Input::Nxos {
        name: "leaf1".into(),
        config: config.as_bytes().to_vec(),
        file: "leaf1/config".into(),
        collected: col,
        sections,
    }];
    let snapshot = assemble(inputs.clone()).builder.build().unwrap();
    let edits = [Layer::Source(SourcePatch::MergeSnippet {
        device: "leaf1".into(),
        section: "config".into(),
        text: "interface Vlan10\n  hsrp 10\n    priority 150\n".into(),
    })];
    let result = delta::assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &edits)
        .unwrap()
        .builder
        .build()
        .unwrap();
    for (port, vrf, mac) in [
        ("Ethernet1/6", "default", "00:00:0c:9f:f0:0a"),
        ("Ethernet1/8", "RED", "00:00:0c:9f:f0:3c"),
    ] {
        let path = |t: &Twin| run_to_device(t, port, "192.0.2.10", "192.0.2.1");
        let answer = path(&result);
        let (verdict, steps) = only(&answer);
        assert_eq!(verdict, VerdictKind::Deliver, "{steps:?}");
        assert!(
            has(&steps, mac) && has(&steps, &format!("VRF {vrf}")),
            "{steps:?}"
        );
        let (_, reply) = only_reply(&answer);
        assert!(has(&reply, &format!("VRF {vrf}")), "{reply:?}");
        if vrf == "RED" {
            delta::same_path(&path(&snapshot), &answer);
        }
    }
}

#[test]
fn an_hsrp_bfd_line_is_no_group() {
    for option in ["hsrp bfd", "hsrp use-bia"] {
        let config = std::str::from_utf8(CONFIG)
            .unwrap()
            .replace("  hsrp version 2", &format!("  {option}\n  hsrp version 2"));
        let e = estate_of(config.as_bytes(), collected());
        assert!(
            !has(&e.notes["leaf1"], "4294967295"),
            "{:?}",
            e.notes["leaf1"]
        );
        let answer = run_reply(
            &e.builder.build().unwrap(),
            "192.0.2.130",
            "192.0.2.10",
            443,
        );
        assert_eq!(only(&answer).0, VerdictKind::Deliver, "{:?}", show(&answer));
        let (verdict, steps) = only_reply(&answer);
        assert_eq!(verdict, VerdictKind::Drop, "{steps:#?}");
        assert!(has(&steps, "acl-in/Vlan10 denied"), "{steps:#?}");
    }
}

fn a_qos_class_map_and_policy_map_do_not_gate_the_switch() {
    for qos in [
        "class-map type qos match-all C1\n  match dscp 46\npolicy-map type qos Q1\n  class C1\n    set qos-group 1\n",
        "system qos\n  service-policy type network-qos default-nq-policy\n",
    ] {
        let t = small(&["B"], qos);
        let (_, steps) = only(&run(
            &t,
            "Vlan30",
            "192.0.2.130",
            "203.0.113.200",
            PROTO_TCP,
            443,
        ));
        let policy = steps
            .iter()
            .position(|s| s.starts_with("leaf1/qos-out/Ethernet1/2"));
        let out = steps
            .iter()
            .position(|s| s.starts_with("leaf1/out/Ethernet1/2"));
        assert!(policy.is_some() && policy < out, "{steps:#?}");
        assert!(!has(&steps, "not lowered"), "{steps:#?}");
        let (_, unrelated) = only(&run(
            &t,
            "Vlan40",
            "192.0.2.200",
            "203.0.113.200",
            PROTO_TCP,
            443,
        ));
        assert!(has(&unrelated, "admin state not known"), "{unrelated:#?}");
    }
}

#[test]
fn an_uncertain_ace_names_the_unread_member_and_its_source() {
    use rsim_core::ReasonCode;
    for (selector, fact, unsupported) in [
        ("addrgroup G any", "address group G", false),
        (
            "192.0.2.0 0.0.255.0 any",
            "wildcard 192.0.2.0 0.0.255.0",
            false,
        ),
        ("addrgroup G any time-range HOURS", "address group G", true),
    ] {
        let config = format!(
            "interface Vlan30\n  no shutdown\n  ip address 192.0.2.129/26\n  ip access-group C in\nip access-list C\n  20 permit tcp {selector}\n  30 deny ip any any\n"
        );
        let t = estate_of(config.as_bytes(), collected())
            .builder
            .build()
            .unwrap();
        let a = run(&t, "Vlan30", "192.0.2.130", "192.0.2.200", PROTO_TCP, 443);
        let (kind, steps) = only(&a);
        assert_eq!(kind, VerdictKind::Unknown, "{steps:#?}");
        assert!(
            has(&steps, &format!("rule members not known: {fact}")),
            "{steps:#?}"
        );
        assert_eq!(
            has(&steps, "match option not supported: time-range"),
            unsupported
        );
        assert!(config_lines(&a, "leaf1/acl-in/Vlan30").contains(&(6, 6)));
        let step = a
            .branches()
            .next()
            .unwrap()
            .steps
            .into_iter()
            .find(|s| s.function.to_string() == "leaf1/acl-in/Vlan30")
            .unwrap();
        assert_eq!(
            step.reason.code,
            if unsupported {
                ReasonCode::UnhandledStanza
            } else {
                ReasonCode::MatchUnknown
            }
        );
        let (kind, steps) = only(&run(
            &t,
            "Vlan30",
            "192.0.2.130",
            "192.0.2.200",
            PROTO_UDP,
            443,
        ));
        assert_eq!(kind, VerdictKind::Drop, "{steps:#?}");
        assert!(has(&steps, "C/30") && !has(&steps, fact));
    }
}

#[test]
fn a_nexus_9000_unpopulated_interface_acl_permits_only_on_known_releases() {
    for version in ["9.3(8)", "10.4(3)F", "10.5(1)", "10.6(1)", "unread"] {
        for family in ["ip", "ipv6"] {
            let v6 = family == "ipv6";
            let (src, dst, bind) = if v6 {
                (
                    "2001:db8::1",
                    "2001:db8:0:2::1",
                    "ipv6 traffic-filter TEST in",
                )
            } else {
                ("192.0.2.130", "192.0.2.129", "ip access-group TEST in")
            };
            for body in [
                None,
                Some(""),
                Some("  10 permit udp any any\n"),
                Some("  10 permit tcp\n"),
            ] {
                let mut config = format!(
                    "interface Vlan30\n  no shutdown\n  ip address 192.0.2.129/26\n  {bind}\n"
                );
                if v6 {
                    config.push_str("  ipv6 address use-link-local-only\n");
                }
                if let Some(lines) = body {
                    config.push_str(&format!("{family} access-list TEST\n{lines}"));
                }
                let mut secs = sections();
                let info =
                    serde_json::json!({"nxos_ver_str":version,"chassis_id":"Nexus9000 C93180YC"});
                secs.insert(
                    "version".into(),
                    (info.to_string().into_bytes(), "leaf1/version".into()),
                );
                secs.insert("rib_ipv6".into(), (b"{}".to_vec(), "leaf1/rib_ipv6".into()));
                let mut col = collected();
                col.routes.push(route(
                    "default",
                    "2001:db8:0:2::1/128",
                    "local",
                    "Eth1/2",
                    None,
                ));
                let t = assemble(vec![Input::Nxos {
                    name: "leaf1".into(),
                    config: config.into_bytes(),
                    file: "leaf1/config".into(),
                    collected: col,
                    sections: secs,
                }])
                .builder
                .build()
                .unwrap();
                let a = run(&t, "Vlan30", src, dst, PROTO_TCP, 443);
                let (kind, steps) = only(&a);
                match body {
                    Some("  10 permit udp any any\n") => {
                        assert_eq!(kind, VerdictKind::Drop, "{steps:#?}")
                    }
                    Some("  10 permit tcp\n") => {
                        assert_eq!(kind, VerdictKind::Unknown, "{steps:#?}")
                    }
                    _ if version == "unread" => {
                        assert_eq!(kind, VerdictKind::Unknown, "{steps:#?}")
                    }
                    _ => {
                        assert!(has(&steps, "acl-in/Vlan30 permitted"), "{steps:#?}");
                        assert!(config_lines(&a, "leaf1/acl-in/Vlan30").contains(&(4, 4)));
                        assert!(a.branches().next().unwrap().steps.iter().any(|s| {
                            s.provenance
                                .iter()
                                .any(|p| p.file.as_ref() == "leaf1/version")
                        }));
                        if !v6 {
                            assert_eq!(kind, VerdictKind::Deliver, "{steps:#?}");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn unsupported_nexus_fragment_translation_stops_only_on_a_matching_nat_rule() {
    use rsim_core::Fragment;
    let pat = "ip nat inside source static tcp 192.0.2.140 80 198.51.100.9 8080";
    let static_ip = "ip nat inside source static 192.0.2.141 198.51.100.10";
    let dynamic = "ip nat inside source list DYNAMIC pool WAN";
    let config = format!(
        "interface Vlan30\n  no shutdown\n  ip address 192.0.2.129/26\n  ip nat inside\n\
         interface Ethernet1/2\n  no switchport\n  no shutdown\n  ip address 198.51.100.1/30\n  ip nat outside\n\
         ip access-list DYNAMIC\n  10 permit ip host 192.0.2.142 any\n\
         ip nat pool WAN 198.51.100.13 198.51.100.13 prefix-length 30\n{pat}\n{static_ip}\n{dynamic}\n"
    );
    for version in ["9.3(8)", "10.4(3)F", "10.5(1)", "10.6(1)"] {
        let mut sections = sections();
        let info = serde_json::json!({"nxos_ver_str":version,"chassis_id":"Nexus9000 C93180YC-EX"});
        sections.insert(
            "version".into(),
            (info.to_string().into_bytes(), "leaf1/version".into()),
        );
        let t = assemble(vec![Input::Nxos {
            name: "leaf1".into(),
            config: config.as_bytes().to_vec(),
            file: "leaf1/config".into(),
            collected: collected(),
            sections,
        }])
        .builder
        .build()
        .unwrap();
        for (ingress, src, sport, dst, dport, proto, rule, translated) in [
            (
                "Ethernet1/2",
                "203.0.113.200",
                40000,
                "198.51.100.9",
                8080,
                PROTO_TCP,
                Some(pat),
                "192.0.2.140",
            ),
            (
                "Vlan30",
                "192.0.2.140",
                80,
                "203.0.113.200",
                40000,
                PROTO_TCP,
                Some(pat),
                "198.51.100.9",
            ),
            (
                "Vlan30",
                "192.0.2.142",
                80,
                "203.0.113.200",
                40000,
                PROTO_TCP,
                Some(dynamic),
                "198.51.100.13",
            ),
            (
                "Vlan30",
                "192.0.2.141",
                80,
                "203.0.113.200",
                40000,
                PROTO_TCP,
                None,
                "198.51.100.10",
            ),
            (
                "Vlan30",
                "192.0.2.140",
                80,
                "203.0.113.200",
                40000,
                PROTO_UDP,
                None,
                "192.0.2.140",
            ),
            (
                "Vlan30",
                "192.0.2.143",
                80,
                "203.0.113.200",
                40000,
                PROTO_TCP,
                None,
                "192.0.2.143",
            ),
        ] {
            let outside = ingress == "Ethernet1/2";
            let hook = if outside { "leaf1/dnat" } else { "leaf1/snat" };
            let mut first = Header::request(ip(src), ip(dst), proto)
                .with_src_port(sport)
                .with_dst_port(dport);
            first.fragment = FieldValue::Known(Fragment::First);
            let mut cases = vec![
                (
                    Header::request(ip(src), ip(dst), proto)
                        .with_src_port(sport)
                        .with_dst_port(dport),
                    None,
                    translated,
                ),
                (first.clone(), rule, translated),
                (first.clone().as_later_fragment(), rule, translated),
            ];
            if outside {
                cases.push((first.with_dst_port(8081), None, dst));
            }
            for (header, expected_gap, current) in cases {
                let a = Executor::new(&t)
                    .run(
                        &Query::path(&t, &header)
                            .with_ingress("leaf1", ingress)
                            .without_reply(),
                    )
                    .unwrap();
                let path = a.branches().next().unwrap();
                let step = path
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == hook)
                    .unwrap();
                if let Some(binding) = expected_gap {
                    assert_eq!(
                        path.verdict.kind(),
                        VerdictKind::Unknown,
                        "{:?}",
                        step.reason
                    );
                    assert!(
                        step.reason.detail.contains("fragmented"),
                        "{:?}",
                        step.reason
                    );
                    let line = line_of(&config, binding);
                    assert!(step.provenance.iter().any(|s| s.first_line == line));
                    assert!(
                        step.provenance
                            .iter()
                            .any(|s| s.file.as_ref() == "leaf1/version")
                    );
                } else {
                    let h = step.output.witness().unwrap().current;
                    assert_eq!(
                        if outside { h.dst_ip } else { h.src_ip },
                        FieldValue::Known(ip(current)),
                        "{:?}",
                        step.reason
                    );
                    assert!(!step.reason.detail.contains("fragmented"));
                }
            }
        }
    }
}

#[test]
fn overlapping_nat_lists_keep_an_early_permit_and_scope_the_deny() {
    let a = "ip nat inside source list A pool ONE overload";
    let b = "ip nat inside source list B pool TWO overload";
    for (first, next, permitted) in [(a, b, "198.51.100.9"), (b, a, "198.51.100.10")] {
        let t = small(
            &[],
            &format!(
                "ip nat pool ONE 198.51.100.9 198.51.100.9 prefix-length 30\nip nat pool TWO 198.51.100.10 198.51.100.10 prefix-length 30\n{first}\n{next}\n"
            ),
        );
        for host in ["192.0.2.130", "192.0.2.131"] {
            let answer = run(&t, "Vlan30", host, "203.0.113.200", PROTO_TCP, 443);
            let path = answer.branches().next().unwrap();
            let s = path
                .steps
                .iter()
                .find(|s| s.function.as_str() == "leaf1/snat")
                .unwrap();
            if first == a && host.ends_with(".131") {
                assert_eq!(path.verdict.kind(), VerdictKind::Unknown);
                assert!(
                    s.reason
                        .detail
                        .contains("a deny of a NAT ACL before another NAT rule")
                );
            } else {
                let w = s.output.witness().unwrap();
                assert_eq!(w.original.src_ip, FieldValue::Known(ip(host)));
                assert_eq!(w.current.src_ip, FieldValue::Known(ip(permitted)));
            }
        }
    }
}

#[test]
fn a_config_default_needs_the_installed_gateway_to_prove_an_exit() {
    let config = b"hostname leaf1\n\
        interface Ethernet1/5\n  no switchport\n  ip address 192.0.2.129/26\n  no shutdown\n\
        interface Ethernet1/2\n  no switchport\n  ip address 198.51.100.1/30\n  no shutdown\n\
        ip route 0.0.0.0/0 198.51.100.2\n";
    for installed in [false, true] {
        let mut col = Collected {
            neighbours: vec![arp("Ethernet1/2", "198.51.100.2", "00:00:5e:00:53:02", 0)],
            ..Default::default()
        };
        if installed {
            col.routes.push(route(
                "default",
                "0.0.0.0/0",
                "static",
                "Eth1/2",
                Some("198.51.100.2"),
            ));
        }
        let t = estate_of(config, col).builder.build().unwrap();
        let (kind, steps) = only(&run(
            &t,
            "Ethernet1/5",
            "192.0.2.130",
            "203.0.113.200",
            PROTO_TCP,
            443,
        ));
        assert!(has(&steps, "via 198.51.100.2 on Ethernet1/2"), "{steps:?}");
        if installed {
            assert_eq!(kind, VerdictKind::Exit, "{steps:?}");
        } else {
            assert_eq!(kind, VerdictKind::Unknown, "{steps:?}");
            assert!(has(&steps, "default route not observed"), "{steps:?}");
        }
    }
}

#[test]
fn a_tcp_publication_on_8080_reaches_80_and_restores_the_reply_tuple() {
    use rsim_engine::ReplyResult;
    let binding = "ip nat inside source static tcp 192.0.2.5 80 198.51.100.5 8080";
    let config = format!(
        "feature interface-vlan\nfeature nat\nvlan 1,10,50\n\
         interface Vlan10\n  no shutdown\n  ip address 192.0.2.2/26\n  ip nat inside\n\
         interface Vlan50\n  no shutdown\n  ip address 203.0.113.1/25\n  ip nat outside\n\
         interface Ethernet1/6\n  switchport\n  switchport access vlan 10\n  no shutdown\n\
         interface Ethernet1/7\n  switchport\n  switchport access vlan 50\n  no shutdown\n{binding}\n"
    );
    let collected = Collected {
        routes: vec![
            route("default", "192.0.2.0/26", "direct", "Vlan10", None),
            route("default", "203.0.113.0/25", "direct", "Vlan50", None),
        ],
        neighbours: vec![
            arp("Vlan10", "192.0.2.5", "00:00:5e:00:53:a3", 0),
            arp("Vlan50", "203.0.113.50", "00:00:5e:00:53:a4", 1),
        ],
        macs: vec![
            mac_row(10, "00:00:5e:00:53:a3", "Eth1/6", 0),
            mac_row(50, "00:00:5e:00:53:a4", "Eth1/7", 1),
        ],
        links: vec![
            link("Vlan10", "00:00:5e:00:53:10"),
            link("Vlan50", "00:00:5e:00:53:50"),
        ],
        ..Default::default()
    };
    let mut sections = sections();
    sections.retain(|name, _| matches!(name.as_str(), "interfaces" | "version"));
    let t = assemble(vec![Input::Nxos {
        name: "leaf1".into(),
        config: config.as_bytes().to_vec(),
        file: "leaf1/config".into(),
        collected,
        sections,
    }])
    .builder
    .build()
    .unwrap();
    let a = run_reply(&t, "203.0.113.50", "198.51.100.5", 8080);
    let (kind, steps) = only(&a);
    assert_eq!(kind, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(&steps, "on port Ethernet1/6"), "{steps:#?}");
    let line = line_of(&config, binding);
    assert!(config_lines(&a, "leaf1/dnat").contains(&(line, line)));
    let forward = a.branches().next().unwrap().packets.witness().unwrap();
    assert_eq!(
        forward.original.dst_ip,
        FieldValue::Known(ip("198.51.100.5"))
    );
    assert_eq!(forward.original.dst_port, FieldValue::Known(8080));
    assert_eq!(forward.current.dst_ip, FieldValue::Known(ip("192.0.2.5")));
    assert_eq!(forward.current.dst_port, FieldValue::Known(80));
    let (kind, steps) = only_reply(&a);
    assert_eq!(kind, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(&steps, "session-lookup session 0, reply, translated"));
    assert!(has(&steps, "on port Ethernet1/7"), "{steps:#?}");
    let ReplyResult::Ran(reply) = &a.replies[0].result else {
        unreachable!()
    };
    let back = reply.branches().next().unwrap().packets.witness().unwrap();
    assert_eq!(back.current.src_ip, forward.original.dst_ip);
    assert_eq!(back.current.src_port, forward.original.dst_port);
    assert_eq!(back.current.dst_ip, forward.original.src_ip);
    assert_eq!(back.current.dst_port, forward.original.src_port);
    let other = run_reply(&t, "203.0.113.50", "198.51.100.5", 8081);
    let (kind, steps) = only(&other);
    assert!(has(&steps, "dnat not translated"), "{steps:#?}");
    assert_eq!(kind, VerdictKind::Drop, "{steps:#?}");
}

#[test]
fn an_unread_nxos_lldp_row_does_not_refute_an_independently_reported_link() {
    let one = r#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[{"l_port_id":"Eth1/49","sys_name":"leaf1","port_id":"Ethernet1/1"}]}}"#;
    let partial = one.replace("]}}", r#",{"sys_name":"leaf1","port_id":"Ethernet1/2"}]}}"#);
    for (lldp, complete) in [(one, true), (partial.as_str(), false)] {
        let e = two_switches(lldp, &[]);
        let has_port = |port: &str| e.links.contains_key(&("leaf2".into(), port.into()));
        assert!(has_port("port-channel20"), "{:?}", e.notes);
        assert_eq!(has_port("Ethernet1/50"), !complete, "{:?}", e.notes);
        assert_eq!(
            e.unread_sections
                .get("leaf2")
                .is_some_and(|s| s.contains("lldp")),
            !complete
        );
        if !complete {
            assert!(has(&e.notes["leaf2"], "section lldp not fully read"));
        }
    }
}
