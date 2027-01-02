//! The VyOS handlers and lowering on a synthetic configuration.

use rsim_ingest::route_tables::RouteTables;
use rsim_ingest::vyos::{self, config::Action, config::Family};
use rsim_ingest::{State, classify, read_json};

const CONFIG: &[u8] = include_bytes!("../fixtures/vyos/r1-config.json");

/// The configuration with the change `f`.
fn edited(f: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut v: serde_json::Value = serde_json::from_slice(CONFIG).unwrap();
    f(&mut v);
    serde_json::to_vec_pretty(&v).unwrap()
}

/// Sets the value at a path of keys, with the objects on the path.
fn put(v: &mut serde_json::Value, path: &[&str], value: serde_json::Value) {
    let mut cur = v;
    for k in &path[..path.len() - 1] {
        cur = cur
            .as_object_mut()
            .unwrap()
            .entry(k.to_string())
            .or_insert_with(|| serde_json::json!({}));
    }
    cur.as_object_mut()
        .unwrap()
        .insert(path[path.len() - 1].to_string(), value);
}

#[test]
fn nested_rule_options_with_no_handler_make_the_rule_unhandled() {
    use serde_json::json;
    let config = edited(|v| {
        put(
            v,
            &["firewall", "ipv4", "name", "LAN-WAN", "rule", "6"],
            json!({"action": "drop", "inbound-interface": {"group": "IG"}}),
        );
        put(
            v,
            &["firewall", "ipv4", "name", "LAN-WAN", "rule", "7"],
            json!({"action": "accept", "protocol": "icmp", "icmp": {"type": "8", "code": "0"}}),
        );
        put(
            v,
            &["nat", "source", "rule", "100", "translation"],
            json!({"address": "203.0.113.5", "options": {"port-mapping": "random"}}),
        );
    });
    let cfg = vyos::read(&read_json(&config).unwrap());
    let lw = cfg.rule_set(Family::V4, "LAN-WAN").unwrap();
    let rule = |n: u32| lw.rules.iter().find(|r| r.number == n).unwrap();
    assert!(rule(6).unhandled.is_empty(), "{:?}", rule(6).unhandled);
    assert_eq!(rule(6).matches.inbound_group.as_deref(), Some("IG"));
    assert_eq!(rule(7).unhandled, ["icmp code", "icmp type"]);
    let snat = cfg.source_nat.iter().find(|r| r.number == 100).unwrap();
    assert_eq!(snat.unhandled, ["translation options"]);
}

#[test]
fn a_state_option_with_no_state_names_makes_the_rule_unhandled() {
    use serde_json::json;
    let config = edited(|v| {
        put(
            v,
            &["firewall", "ipv4", "name", "LAN-WAN", "rule", "6"],
            json!({"action": "accept", "state": {"established": "enable"}}),
        );
    });
    let cfg = vyos::read(&read_json(&config).unwrap());
    let lw = cfg.rule_set(Family::V4, "LAN-WAN").unwrap();
    let rule = lw.rules.iter().find(|r| r.number == 6).unwrap();
    assert_eq!(rule.unhandled, ["state"]);
}

#[test]
fn a_set_table_option_of_a_firewall_rule_is_unhandled() {
    use serde_json::json;
    let config = edited(|v| {
        put(
            v,
            &["firewall", "ipv4", "name", "LAN-WAN", "rule", "6"],
            json!({"action": "accept", "protocol": "tcp", "destination": {"port": "443"}, "set": {"table": "100"}}),
        );
    });
    let cfg = vyos::read(&read_json(&config).unwrap());
    let lw = cfg.rule_set(Family::V4, "LAN-WAN").unwrap();
    let rule = lw.rules.iter().find(|r| r.number == 6).unwrap();
    assert_eq!(rule.table, None);
    assert_eq!(rule.unhandled, ["set table"]);
    // A policy route rule reads its table.
    assert!(
        cfg.policy_routes
            .iter()
            .flat_map(|p| &p.rules)
            .any(|r| r.table.as_deref() == Some("100") && r.unhandled.is_empty())
    );
}

#[test]
fn a_nat_interface_in_the_leaf_form_makes_the_rule_unhandled() {
    let config = edited(|v| {
        put(
            v,
            &["nat", "source", "rule", "100", "outbound-interface"],
            serde_json::json!("pppoe0"),
        );
    });
    let cfg = vyos::read(&read_json(&config).unwrap());
    let snat = cfg.source_nat.iter().find(|r| r.number == 100).unwrap();
    assert_eq!(snat.matches.outbound_interface, None);
    assert_eq!(snat.unhandled, ["outbound-interface"]);
}

#[test]
fn a_vif_of_a_disabled_interface_is_disabled() {
    let config = edited(|v| {
        put(
            v,
            &["interfaces", "ethernet", "eth0", "disable"],
            serde_json::json!({}),
        );
    });
    let cfg = vyos::read(&read_json(&config).unwrap());
    let disabled = |n: &str| {
        cfg.interfaces
            .iter()
            .find(|i| i.name == n)
            .unwrap()
            .disabled
    };
    assert!(disabled("eth0"));
    assert!(disabled("eth0.10"));
    assert!(disabled("eth0.110"));
    assert!(!disabled("eth1"));
}

#[test]
fn a_group_has_the_members_of_its_include_and_each_family_has_its_own_groups() {
    use serde_json::json;
    let config = edited(|v| {
        put(
            v,
            &[
                "firewall",
                "group",
                "address-group",
                "vpn-clients",
                "include",
            ],
            json!("more"),
        );
        put(
            v,
            &["firewall", "group", "address-group", "more"],
            json!({"address": "192.0.2.30", "include": "vpn-clients"}),
        );
        put(
            v,
            &["firewall", "group", "address-group", "broken"],
            json!({"address": "192.0.2.31", "include": "missing"}),
        );
        put(
            v,
            &["firewall", "group", "ipv6-address-group", "vpn-clients"],
            json!({"address": "2001:db8::10"}),
        );
    });
    let cfg = vyos::read(&read_json(&config).unwrap());
    assert_eq!(
        cfg.address_groups["vpn-clients"],
        Ok(vec![
            "192.0.2.10".to_string(),
            "192.0.2.20-192.0.2.23".to_string(),
            "192.0.2.30".to_string(),
        ])
    );
    assert!(cfg.address_groups["broken"].is_err());
    assert_eq!(
        cfg.ipv6_address_groups["vpn-clients"],
        Ok(vec!["2001:db8::10".to_string()])
    );
}

#[test]
fn a_disabled_next_hop_is_left_out_and_another_next_hop_option_is_unhandled() {
    use serde_json::json;
    let config = edited(|v| {
        put(
            v,
            &["protocols", "static", "route", "198.18.0.0/15"],
            json!({"next-hop": {"192.0.2.40": {"disable": {}}, "192.0.2.41": {}}}),
        );
        put(
            v,
            &["protocols", "static", "route", "198.20.0.0/16"],
            json!({"next-hop": {"192.0.2.42": {"distance": "10", "bfd": {}}}}),
        );
    });
    let cfg = vyos::read(&read_json(&config).unwrap());
    let r = |p: &str| cfg.static_routes.iter().find(|r| r.prefix == p).unwrap();
    assert_eq!(r("198.18.0.0/15").gateways, ["192.0.2.41"]);
    assert!(r("198.18.0.0/15").unhandled.is_empty());
    assert_eq!(r("198.20.0.0/16").unhandled, ["next-hop 192.0.2.42 bfd"]);
    assert_eq!(
        r("198.20.0.0/16").distances.get("next-hop 192.0.2.42"),
        Some(&10)
    );
}

#[test]
fn a_vlan_that_is_not_a_number_from_1_to_4094_is_an_unhandled_stanza_of_its_subinterface() {
    use serde_json::json;
    let eth0 = ["interfaces", "ethernet", "eth0"];
    let at =
        |rest: &[&'static str]| -> Vec<&'static str> { eth0.iter().chain(rest).copied().collect() };
    let config = edited(|v| {
        put(
            v,
            &at(&["vif", "4095"]),
            json!({"address": "198.51.100.1/30"}),
        );
        put(v, &at(&["vif", "x"]), json!({"address": "198.51.100.5/30"}));
        put(
            v,
            &at(&["vif-s", "0"]),
            json!({"vif-c": {"20": {"address": "198.51.100.9/30"}}}),
        );
        put(
            v,
            &at(&["vif-s", "300"]),
            json!({"vif-c": {"4096": {"address": "198.51.100.13/30"}}}),
        );
    });
    let cfg = vyos::read(&read_json(&config).unwrap());
    let iface = |n: &str| cfg.interfaces.iter().find(|i| i.name == n).unwrap();
    for name in [
        "eth0.4095",
        "eth0.x",
        "eth0.0",
        "eth0.0.20",
        "eth0.300.4096",
    ] {
        let i = iface(name);
        assert!(i.tags.is_empty(), "{name}: {:?}", i.tags);
        assert!(!i.unhandled.is_empty(), "{name}");
    }
    assert_eq!(iface("eth0.300").tags.len(), 1);
    assert!(iface("eth0.300").unhandled.is_empty());
}

/// The config with the unhandled stanzas of its coverage report.
fn with_coverage(config: &[u8]) -> vyos::Config {
    let doc = read_json(config).unwrap();
    let table = vyos::table(&RouteTables::uniform(true, vyos::dynamic_vrfs(&doc)));
    let cov = classify(&doc, &table);
    let mut cfg = vyos::read(&doc);
    vyos::config::set_unhandled(&mut cfg, &cov.at);
    cfg
}

#[test]
fn an_unhandled_stanza_of_a_port_or_an_s_tag_is_an_unhandled_stanza_of_each_subinterface_below_it()
{
    use serde_json::json;
    let config = edited(|v| {
        put(
            v,
            &["interfaces", "ethernet", "eth0", "mirror"],
            json!({"ingress": "eth1"}),
        );
        put(
            v,
            &["interfaces", "ethernet", "eth1", "vif-s", "100"],
            json!({"mac": "00:00:5e:00:53:99", "vif-c": {"20": {"address": "198.51.100.1/30"}}}),
        );
    });
    let cfg = with_coverage(&config);
    let unhandled = |n: &str| -> Vec<String> {
        let i = cfg.interfaces.iter().find(|i| i.name == n).unwrap();
        i.unhandled.iter().map(|(p, _)| p.clone()).collect()
    };
    for name in ["eth0", "eth0.10", "eth0.110"] {
        assert_eq!(unhandled(name), ["interfaces/ethernet/*/mirror"], "{name}");
    }
    for name in ["eth1.100", "eth1.100.20"] {
        assert_eq!(
            unhandled(name),
            ["interfaces/ethernet/*/vif-s/*/mac"],
            "{name}"
        );
    }
    assert!(unhandled("eth1").is_empty());
}

#[test]
fn each_handled_stanza_is_read() {
    let doc = read_json(CONFIG).unwrap();
    let table = vyos::table(&RouteTables::uniform(true, vyos::dynamic_vrfs(&doc)));
    let cfg = vyos::read(&doc);
    assert_eq!(vyos::unread(&doc, &table, &cfg.read), Vec::<String>::new());
    for key in [
        "policy/route/PBR-LAN/rule/20/set/table",
        "firewall/zone/LAN/from/GUEST/firewall/name",
        "nat/source/rule/10/translation/address",
    ] {
        let path = key.split('/').collect::<Vec<_>>();
        let row = doc.root.at(&path).unwrap().first_line;
        assert_eq!(table.state(&path), State::Handled, "{key}");
        assert!(cfg.read.contains(&row), "{key} at {row}");
    }
}

#[test]
fn the_coverage_names_the_unhandled_rule_option() {
    let doc = read_json(CONFIG).unwrap();
    let cov = classify(
        &doc,
        &vyos::table(&RouteTables::uniform(true, vyos::dynamic_vrfs(&doc))),
    );
    let ranked: Vec<&str> = cov.ranked().iter().map(|r| r.0).collect();
    assert_eq!(ranked, ["firewall/ipv4/name/*/rule/*/recent"]);
    assert!(cov.share(State::Unhandled) < 0.02);
    let recent = doc
        .root
        .at(&[
            "firewall",
            "ipv4",
            "name",
            "GUEST-LAN",
            "rule",
            "30",
            "recent",
        ])
        .unwrap();
    assert_eq!(cov.ranked(), [("firewall/ipv4/name/*/rule/*/recent", 1, 3)]);
    assert_eq!(
        cov.at,
        [(
            recent.first_line,
            recent.last_line,
            "firewall/ipv4/name/*/rule/*/recent".to_string()
        )]
    );
}

#[test]
fn the_coverage_marks_translation_outside_nat_as_unhandled() {
    let config = edited(|v| {
        put(
            v,
            &["firewall", "ipv4", "name", "GUEST-LAN", "rule", "5"],
            serde_json::json!({"action":"accept","protocol":"tcp","destination":{"port":"443"}}),
        );
        put(
            v,
            &[
                "firewall",
                "ipv4",
                "name",
                "GUEST-LAN",
                "rule",
                "10",
                "translation",
            ],
            serde_json::json!({"port":"8080"}),
        );
    });
    let doc = read_json(&config).unwrap();
    let cov = classify(
        &doc,
        &vyos::table(&RouteTables::uniform(true, vyos::dynamic_vrfs(&doc))),
    );
    assert!(
        cov.ranked()
            .iter()
            .any(|r| r.0.starts_with("firewall/ipv4/name/*/rule/*/translation"))
    );
    assert_eq!(
        cov.unhandled.get("firewall/ipv4/name/*/rule/*/translation"),
        Some(&(1, 3))
    );
    let cfg = vyos::read(&doc);
    let set = cfg.rule_set(Family::V4, "GUEST-LAN").unwrap();
    assert_eq!(set.rules[0].number, 5);
    assert_eq!(
        set.rules[0].matches.destination.port.as_deref(),
        Some("443")
    );
    assert!(set.rules[0].unhandled.is_empty());
}

#[test]
fn the_handlers_give_typed_structures() {
    let cfg = vyos::read(&read_json(CONFIG).unwrap());
    let names: Vec<&str> = cfg.interfaces.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "eth0", "eth0.10", "eth0.110", "eth1", "eth2", "dum0", "lo", "pppoe0", "wg0"
        ]
    );
    let lan = cfg.interfaces.iter().find(|i| i.name == "eth0.10").unwrap();
    assert_eq!(lan.addresses, ["192.0.2.1/26"]);
    let ppp = cfg.interfaces.iter().find(|i| i.name == "pppoe0").unwrap();
    assert_eq!(ppp.source_interface.as_deref(), Some("eth2"));
    assert!(ppp.dynamic.contains(&"pppoe".to_string()));
    let wg = cfg.interfaces.iter().find(|i| i.name == "wg0").unwrap();
    assert_eq!(wg.port.as_deref(), Some("51821"));
    let peers: Vec<_> = wg
        .peers
        .iter()
        .map(|p| {
            (
                p.name.as_str(),
                p.allowed_ips.clone(),
                p.address.as_deref(),
                p.port.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        peers,
        [
            ("roam", vec!["198.51.100.64/26".to_string()], None, None),
            (
                "vpn",
                vec!["0.0.0.0/0".to_string()],
                Some("198.51.100.1"),
                Some("51820")
            ),
        ]
    );

    let local = cfg.zones.iter().find(|z| z.name == "LOCAL").unwrap();
    assert!(local.local && local.members.is_empty());
    let lan_zone = cfg.zones.iter().find(|z| z.name == "LAN").unwrap();
    assert_eq!(lan_zone.members, ["eth0", "eth0.10"]);
    assert_eq!(lan_zone.intra_zone, Some(Action::Accept));
    let from_wan = lan_zone.from.iter().find(|f| f.from == "WAN").unwrap();
    assert_eq!(from_wan.ipv6.as_deref(), Some("WAN6-LAN6"));

    let gl = cfg.rule_set(Family::V4, "GUEST-LAN").unwrap();
    assert_eq!(
        gl.rules.iter().map(|r| r.number).collect::<Vec<_>>(),
        [10, 20, 30]
    );
    assert_eq!(
        gl.rules[0].matches.destination.port.as_deref(),
        Some("8123,8443-8445")
    );
    assert_eq!(gl.rules[2].unhandled, ["recent"]);
    assert_eq!(cfg.state_policy.invalid, Some(Action::Drop));
    assert_eq!(cfg.address_groups["vpn-clients"].as_ref().unwrap().len(), 2);

    assert_eq!(cfg.source_nat.len(), 2);
    assert_eq!(
        cfg.source_nat[0].translation_address.as_deref(),
        Some("masquerade")
    );
    assert_eq!(cfg.policy_routes[0].interfaces, ["eth0.10"]);
    assert_eq!(cfg.policy_routes[0].rules[1].table.as_deref(), Some("100"));
    let t100 = cfg
        .static_routes
        .iter()
        .find(|r| r.table.as_deref() == Some("100"))
        .unwrap();
    assert_eq!(t100.interfaces, ["wg0"]);
    assert_eq!(cfg.qos[0].policy, "WAN");
}

mod twin {
    use std::collections::BTreeSet;
    use std::net::IpAddr;

    use rsim_core::{
        Attr, Context, Destination, DeviceId, Encap, ExitPoint, FieldValue, FlowState, FunctionId,
        Header, InterfaceId, Outcome, PROTO_TCP, PROTO_UDP, PacketSet, Prefix, ReasonCode,
        SessionMatch, SetSpec, Verdict, VrfId, ZoneId,
    };
    use rsim_engine::{Answer, Executor, Query, Summary, Twin, TwinBuilder};
    use rsim_ingest::collected::{
        AddressRow, Collected, LINKS_NOT_READ, NeighbourRow, ROUTES_NOT_READ, RouteRow, SpeedRow,
        UnreadRoute, UnreadRow, row_span,
    };
    use rsim_ingest::{read_json, vyos};

    use super::{CONFIG, edited, put};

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

    fn collected() -> Collected {
        Collected {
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
                route("203.0.113.128/25", "connected", "eth1"),
            ],
            neighbours: vec![NeighbourRow {
                interface: "eth0.10".into(),
                ip: "192.0.2.50".into(),
                mac: Some("00:00:5e:00:53:50".into()),
                state: Some("REACHABLE".into()),
                span: row_span("r1", "neighbours", "b3", 0),
            }],
            links: Vec::new(),
            speeds: Vec::new(),
            macs: Vec::new(),
            lldp: None,
            ospf: None,
            routes_v1: false,
            route_vrfs: Default::default(),
            route_vrfs_ipv6: Default::default(),
            unread_routes: Vec::new(),
            unread_rows: Vec::new(),
            ..Default::default()
        }
    }

    /// The fixture config with the protocol `tcp` and the translation port
    /// 40000 on rule 10, the source port of the inner packets, and the
    /// protocol `udp` and the translation port 51821 on rule 100, the listen
    /// port of wg0.
    fn with_snat_port() -> Vec<u8> {
        let mut text = String::from_utf8(CONFIG.to_vec()).unwrap();
        let from = r#""translation": {"address": "masquerade"}"#;
        assert_eq!(text.matches(from).count(), 2);
        for (protocol, port) in [("tcp", "40000"), ("udp", "51821")] {
            text = text.replacen(
                from,
                &format!(
                    r#""protocol": "{protocol}", "translation": {{"address": "masquerade", "port": "{port}"}}"#
                ),
                1,
            );
        }
        text.into_bytes()
    }

    /// The fixture config with `with` in place of the translation of rule 10.
    fn with_rule_10(with: &str) -> Vec<u8> {
        let text = String::from_utf8(CONFIG.to_vec()).unwrap();
        let from = r#""translation": {"address": "masquerade"}"#;
        assert_eq!(text.matches(from).count(), 2);
        text.replacen(from, with, 1).into_bytes()
    }

    fn build() -> (Twin, Vec<String>) {
        build_from(CONFIG)
    }

    fn build_from(config: &[u8]) -> (Twin, Vec<String>) {
        build_with(config, &collected())
    }

    fn build_with(config: &[u8], col: &Collected) -> (Twin, Vec<String>) {
        build_in(config, col, &BTreeSet::new())
    }

    /// The twin of r1 in an estate whose devices have the addresses `twin`.
    fn build_in(config: &[u8], col: &Collected, twin: &BTreeSet<IpAddr>) -> (Twin, Vec<String>) {
        build_read(config, col, twin, true)
    }

    /// [`build_in`] with `twin_read` false when an address row of a device
    /// of the twin is not read.
    fn build_read(
        config: &[u8],
        col: &Collected,
        twin: &BTreeSet<IpAddr>,
        twin_read: bool,
    ) -> (Twin, Vec<String>) {
        let cfg = vyos::read(&read_json(config).unwrap());
        build_cfg(&cfg, col, twin, twin_read)
    }

    /// The twin of r1 with the unhandled stanzas of the coverage report of
    /// the config.
    fn build_covered(config: &[u8]) -> Twin {
        let doc = read_json(config).unwrap();
        let tables =
            rsim_ingest::route_tables::RouteTables::uniform(true, vyos::dynamic_vrfs(&doc));
        let cov = rsim_ingest::classify(&doc, &vyos::table(&tables));
        let mut cfg = vyos::read(&doc);
        vyos::config::set_unhandled(&mut cfg, &cov.at);
        build_cfg(&cfg, &collected(), &BTreeSet::new(), true).0
    }

    fn build_cfg(
        cfg: &vyos::Config,
        col: &Collected,
        twin: &BTreeSet<IpAddr>,
        twin_read: bool,
    ) -> (Twin, Vec<String>) {
        let low = vyos::lower(
            "r1",
            "r1/config".into(),
            &vyos::profile(),
            cfg,
            col,
            &Default::default(),
            twin,
            twin_read,
        );
        let mut b = TwinBuilder::new();
        for f in low.functions {
            b.add_arc(f);
        }
        for e in low.edges {
            b.edge_interface(e);
        }
        (b.build().expect("the twin builds"), low.notes)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// A TCP SYN from port 40000 to `dport`.
    fn tcp(src: &str, dst: &str, dport: u16) -> Header {
        Header::request(ip(src), ip(dst), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(dport)
            .with_tcp_flags(0x02)
    }

    fn udp(src: &str, dst: &str, dport: u16) -> Header {
        Header::request(ip(src), ip(dst), PROTO_UDP)
            .with_src_port(40000)
            .with_dst_port(dport)
    }

    fn run(t: &Twin, iface: &str, h: Header) -> Answer {
        Executor::new(t)
            .run(&Query::path(t, &h).with_ingress("r1", iface))
            .expect("the query runs")
    }

    /// The functions of the first branch and its verdict.
    fn first(a: &Answer) -> (Vec<String>, Verdict) {
        let b = &a.branches().next().unwrap();
        let path = b.steps.iter().map(|s| s.function.to_string()).collect();
        (path, b.verdict.clone())
    }

    fn code(v: &Verdict) -> Option<ReasonCode> {
        match v {
            Verdict::Drop(r) | Verdict::Unknown(r) => Some(r.code),
            Verdict::Deliver(_) | Verdict::Exit(_) => None,
        }
    }

    #[test]
    fn a_vpn_client_takes_table_100_and_wireguard_with_masquerade_then_leaves_on_pppoe() {
        let (t, _) = build_from(&with_snat_port());
        let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        let (path, v) = first(&a);
        let at = |f: &str| {
            path.iter()
                .position(|p| p == f)
                .unwrap_or_else(|| panic!("{f} not in {path:?}"))
        };
        // The inner packets: policy route, table 100, zone policy, the
        // masquerade of wg0, then the tunnel; the outer packets: the main
        // table, the zone policy of the output of the router, the
        // masquerade of pppoe0 and the exit.
        assert!(at("r1/pbr") < at("r1/route-table-100"));
        assert!(at("r1/route-table-100") < at("r1/wireguard/wg0"));
        assert!(at("r1/wireguard/wg0") < at("r1/route"));
        assert!(!path.contains(&"r1/out/wg0".to_string()), "{path:?}");
        assert_eq!(path.last().map(String::as_str), Some("r1/out/pppoe0"));
        assert_eq!(v, exit("pppoe0"));
        let b = &a.branches().next().unwrap();
        let step = |f: &str, n: usize| {
            b.steps
                .iter()
                .filter(|s| s.function.as_str() == f)
                .nth(n)
                .unwrap_or_else(|| panic!("{f} {n}"))
        };
        assert_eq!(
            step("r1/snat", 0).output.witness().unwrap().current.src_ip,
            FieldValue::Known(ip("198.51.100.2"))
        );
        let wg = step("r1/wireguard/wg0", 0);
        assert_eq!(wg.reason.code, ReasonCode::Encapsulated);
        assert_eq!(
            wg.mtu,
            Some(rsim_core::MtuCondition::Encapsulation(Some(60)))
        );
        assert_eq!(
            step("r1/out/pppoe0", 0).mtu,
            Some(rsim_core::MtuCondition::Link(None))
        );
        let tunnel = b.mtu.as_ref().and_then(|m| m.inside_tunnel.clone());
        assert!(tunnel.is_some_and(|t| t.upper_bound), "{:?}", b.mtu);
        assert_eq!(
            wg.output.witness().unwrap().current.dscp,
            FieldValue::Known(0)
        );
        let w = wg.output.witness().unwrap().current;
        assert_eq!(w.src_ip, FieldValue::Known(ip("203.0.113.10")));
        assert_eq!(w.dst_ip, FieldValue::Known(ip("198.51.100.1")));
        assert_eq!(w.protocol, FieldValue::Known(PROTO_UDP));
        assert_eq!(w.src_port, FieldValue::Known(51821));
        assert_eq!(w.dst_port, FieldValue::Known(51820));
        assert_eq!(
            w.encap,
            [Encap::Wireguard {
                src: ip("203.0.113.10"),
                dst: ip("198.51.100.1"),
            }]
        );
        let inner = w.inner.expect("the inner header");
        assert_eq!(inner.src_ip, FieldValue::Known(ip("198.51.100.2")));
        assert_eq!(inner.dst_ip, FieldValue::Known(ip("203.0.113.99")));
        let policy = step("r1/policy-out", 0);
        assert_eq!(policy.reason.code, ReasonCode::Permitted);
        assert!(
            policy.reason.detail.contains("LOCAL-WAN"),
            "{}",
            policy.reason.detail
        );
        let out = b.steps.last().unwrap().output.witness().unwrap().current;
        assert_eq!(out.src_ip, FieldValue::Known(ip("203.0.113.10")));
        assert!(out.inner.is_some());
    }

    #[test]
    fn a_translation_port_that_differs_from_the_packet_port_is_applied() {
        let (t, _) = build_from(&with_rule_10(
            r#""protocol": "tcp", "translation": {"address": "masquerade", "port": "50000"}"#,
        ));
        let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        let b = &a.branches().next().unwrap();
        let snat = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "r1/snat")
            .expect("the snat step");
        let w = snat.output.witness().unwrap().current;
        assert_eq!(w.src_ip, FieldValue::Known(ip("198.51.100.2")));
        assert_eq!(w.src_port, FieldValue::Known(50000));
    }

    #[test]
    fn a_translation_port_range_is_unknown() {
        crate::cases::check!(
            a_translation_port_range_is_unknown_case,
            a_translation_port_0_is_unknown,
        );
    }

    fn a_translation_port_range_is_unknown_case() {
        let (t, notes) = build_from(&with_rule_10(
            r#""protocol": "tcp", "translation": {"address": "masquerade", "port": "50000-50010"}"#,
        ));
        assert!(
            notes
                .iter()
                .any(|n| n == "snat/10: translation port range 50000-50010 not lowered"),
            "{notes:?}"
        );
        let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        let (path, v) = first(&a);
        assert_eq!(path.last().map(String::as_str), Some("r1/snat"), "{path:?}");
        assert_eq!(v.kind(), rsim_core::VerdictKind::Unknown, "{v:?}");
    }

    fn a_translation_port_0_is_unknown() {
        let (t, notes) = build_from(&with_rule_10(
            r#""protocol": "tcp", "translation": {"address": "masquerade", "port": "0"}"#,
        ));
        assert!(
            notes
                .iter()
                .any(|n| n == "snat/10: translation port 0 not lowered"),
            "{notes:?}"
        );
        let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        let (path, v) = first(&a);
        assert_eq!(path.last().map(String::as_str), Some("r1/snat"), "{path:?}");
        assert_eq!(v.kind(), rsim_core::VerdictKind::Unknown, "{v:?}");
    }

    #[test]
    fn an_unsupported_translation_port_affects_only_matching_protocols() {
        for with in [
            r#""translation": {"address": "masquerade", "port": "40000"}"#,
            r#""protocol": "icmp", "translation": {"address": "masquerade", "port": "40000"}"#,
        ] {
            let (t, notes) = build_from(&with_rule_10(with));
            assert!(
                notes
                    .iter()
                    .any(|n| n == "snat/10: translation port with no tcp or udp protocol"),
                "{notes:?}"
            );
            let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
            let (path, v) = first(&a);
            if with.contains("icmp") {
                assert_eq!(v, exit("pppoe0"));
                continue;
            }
            assert_eq!(path.last().map(String::as_str), Some("r1/snat"), "{path:?}");
            assert_eq!(v.kind(), rsim_core::VerdictKind::Unknown, "{v:?}");
        }
    }

    #[test]
    fn wireguard_output_stops_at_the_unsupported_child_of_the_selected_interface() {
        let config = |blocked| {
            edited(|v| {
                let wg = &mut v["interfaces"]["wireguard"];
                wg["wg1"] = serde_json::json!({
                    "address": "198.51.100.3/32", "port": "51822",
                    "peer": {"backup": {
                        "address": "198.51.100.4", "port": "51820",
                        "allowed-ips": "0.0.0.0/0", "public-key": "DDDD"
                    }}
                });
                if blocked {
                    wg["wg0"]["mirror"] = serde_json::json!("eth1");
                }
                v["firewall"]["zone"]["WAN"]["member"]["interface"] =
                    serde_json::json!(["pppoe0", "wg0", "wg1"]);
                v["policy"]["route"]["PBR-LAN"]["rule"]["30"] = serde_json::json!({"source": {"address": "192.0.2.30"}, "set": {"table": "101"}});
                v["protocols"]["static"]["table"]["101"] =
                    serde_json::json!({"route": {"0.0.0.0/0": {"interface": {"wg1": {}}}}});
            })
        };
        let blocked = config(true);
        let line = std::str::from_utf8(&blocked)
            .unwrap()
            .lines()
            .position(|l| l.contains(r#""mirror""#))
            .unwrap() as u32
            + 1;
        let t = build_covered(&blocked);
        let query = |t: &Twin, src| run(t, "eth0.10", tcp(src, "203.0.113.99", 443));
        let a = query(&t, "192.0.2.10");
        let b = a.branches().next().unwrap();
        let last = b.steps.last().unwrap();
        assert_eq!(last.function.as_str(), "r1/wireguard/wg0");
        assert!(matches!(b.verdict, Verdict::Unknown(_)));
        assert_eq!(last.reason.code, ReasonCode::UnhandledStanza);
        assert!(last.reason.detail.contains("interfaces/wireguard/*/mirror"));
        assert!(!last.reason.detail.contains(LINKS_NOT_READ));
        assert!(
            last.provenance
                .contains(&rsim_core::SourceSpan::new("r1/config", line, line))
        );
        assert!(last.output.witness().unwrap().current.inner.is_none());
        let sibling = query(&t, "192.0.2.30");
        assert_eq!(first(&sibling).1, exit("pppoe0"));
        assert_eq!(
            reason_at(&sibling, "r1/wireguard/wg1").0,
            ReasonCode::Encapsulated
        );
        let restored = query(&build_covered(&config(false)), "192.0.2.10");
        assert_eq!(first(&restored).1, exit("pppoe0"));
        assert_eq!(
            reason_at(&restored, "r1/wireguard/wg0").0,
            ReasonCode::Encapsulated
        );
    }

    #[test]
    fn direct_and_wireguard_paths_share_an_exit_and_keep_their_original_requests() {
        for (prefix, last) in [("192.0.2.44/32", 44), ("192.0.2.44/31", 45)] {
            let config = edited(|v| {
                v["firewall"]["group"]["address-group"]["vpn-clients"]["address"] =
                    serde_json::json!(["192.0.2.43/32", prefix]);
            });
            let t = build_covered(&config);
            let arena = t.arena(None);
            let mut members = Vec::new();
            for host in 42..=45 {
                for port in [49152, 49153] {
                    let mut h = tcp(&format!("192.0.2.{host}"), "203.0.113.53", 53)
                        .with_src_port(port)
                        .with_dscp(0)
                        .with_ecn(0)
                        .untagged();
                    h.src_mac = FieldValue::Unknown;
                    h.dst_mac = FieldValue::Unknown;
                    members.push((h, (43..=last).contains(&host)));
                }
            }
            let input = members
                .iter()
                .map(|(h, _)| PacketSet::single(&arena, h))
                .reduce(|a, b| a.union(&b))
                .unwrap();
            let set = Executor::new(&t)
                .run(&Query::set(input.clone()).with_ingress("r1", "eth0.10"))
                .unwrap();
            assert_eq!(set.single_summary(), Some(&Summary::Same(exit("pppoe0"))));
            let mut seen = input.empty();
            for b in set.branches() {
                assert_eq!(b.verdict, &exit("pppoe0"));
                assert!(set.reply_for(&b).is_none());
                let originals = b.packets.copy_to(&arena).project_original();
                assert!(seen.intersect(&originals).is_empty());
                seen = seen.union(&originals);
            }
            assert_eq!(seen, input);
            for (h, tunnel) in members {
                let one = run(&t, "eth0.10", h.clone());
                let (path, verdict) = first(&one);
                assert_eq!(verdict, exit("pppoe0"));
                let one_branch = one.branches().next().unwrap();
                let sent = one_branch.packets.witness().unwrap();
                assert_eq!(sent.original, h);
                let b = set.branches().find(|b| b.packets.contains(&sent)).unwrap();
                assert_eq!(
                    b.steps
                        .iter()
                        .map(|s| s.function.to_string())
                        .collect::<Vec<_>>(),
                    path
                );
                assert_eq!(path.iter().any(|f| f == "r1/route-table-100"), tunnel);
                assert_eq!(path.iter().any(|f| f == "r1/wireguard/wg0"), tunnel);
                assert_eq!(sent.current.src_ip, FieldValue::Known(ip("203.0.113.10")));
                assert_eq!(sent.current.src_port, FieldValue::Unknown);
                if tunnel {
                    assert_eq!(sent.current.protocol, FieldValue::Known(PROTO_UDP));
                    assert_eq!(sent.current.dst_ip, FieldValue::Known(ip("198.51.100.1")));
                    assert_eq!(sent.current.dst_port, FieldValue::Known(51820));
                    let inner = sent.current.inner.unwrap();
                    assert_eq!(inner.src_ip, FieldValue::Known(ip("198.51.100.2")));
                    assert_eq!(inner.src_port, FieldValue::Unknown);
                    assert_eq!(inner.dst_ip, h.dst_ip);
                } else {
                    assert!(sent.current.inner.is_none());
                    assert_eq!(sent.current.protocol, h.protocol);
                    assert_eq!(sent.current.dst_ip, h.dst_ip);
                    assert_eq!(sent.current.dst_port, h.dst_port);
                }
            }
        }
    }

    #[test]
    fn a_dynamic_masquerade_exits_with_an_unknown_outer_port() {
        let (t, _) = build();
        let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        let (path, v) = first(&a);
        let at = |f: &str| {
            path.iter()
                .position(|p| p == f)
                .unwrap_or_else(|| panic!("{f} not in {path:?}"))
        };
        // The inner packets: policy route, table 100, zone policy, the
        // masquerade of wg0, then the tunnel; the outer packets: the main
        // table, the zone policy of the output of the router, the
        // masquerade of pppoe0 and the exit.
        assert!(at("r1/pbr") < at("r1/route-table-100"));
        assert!(at("r1/route-table-100") < at("r1/wireguard/wg0"));
        assert!(at("r1/wireguard/wg0") < at("r1/route"));
        assert!(!path.contains(&"r1/out/wg0".to_string()), "{path:?}");
        assert_eq!(v, exit("pppoe0"));
        assert!(at("r1/route") < at("r1/session-out"));
        assert!(at("r1/session-out") < at("r1/policy-out"));
        assert_eq!(path.iter().filter(|f| *f == "r1/session-out").count(), 1);
        let b = &a.branches().next().unwrap();
        let step = |f: &str, n: usize| {
            b.steps
                .iter()
                .filter(|s| s.function.as_str() == f)
                .nth(n)
                .unwrap_or_else(|| panic!("{f} {n}"))
        };
        assert_eq!(
            step("r1/snat", 0).output.witness().unwrap().current.src_ip,
            FieldValue::Known(ip("198.51.100.2"))
        );
        assert_eq!(
            step("r1/snat", 0)
                .output
                .witness()
                .unwrap()
                .current
                .src_port,
            FieldValue::Unknown
        );
        let wg = step("r1/wireguard/wg0", 0);
        assert_eq!(wg.reason.code, ReasonCode::Encapsulated);
        assert_eq!(
            wg.mtu,
            Some(rsim_core::MtuCondition::Encapsulation(Some(60)))
        );
        assert_eq!(path.last().map(String::as_str), Some("r1/out/pppoe0"));
        assert_eq!(step("r1/session-out", 0).reason.detail, "no session, new");
        assert_eq!(
            step("r1/session-commit", 1).reason.code,
            ReasonCode::SessionCreated
        );
        let sent = step("r1/out/pppoe0", 0).output.witness().unwrap();
        assert_eq!(sent.original.src_ip, FieldValue::Known(ip("192.0.2.10")));
        assert_eq!(sent.original.src_port, FieldValue::Known(40000));
        assert_eq!(sent.current.src_port, FieldValue::Unknown);
        assert_eq!(sent.current.dst_port, FieldValue::Known(51820));
        assert_eq!(sent.current.inner.unwrap().src_port, FieldValue::Unknown);
        assert_eq!(
            wg.output.witness().unwrap().current.dscp,
            FieldValue::Known(0)
        );
        let w = wg.output.witness().unwrap().current;
        assert_eq!(w.src_ip, FieldValue::Known(ip("203.0.113.10")));
        assert_eq!(w.dst_ip, FieldValue::Known(ip("198.51.100.1")));
        assert_eq!(w.protocol, FieldValue::Known(PROTO_UDP));
        assert_eq!(w.src_port, FieldValue::Known(51821));
        assert_eq!(w.dst_port, FieldValue::Known(51820));
        assert_eq!(
            w.encap,
            [Encap::Wireguard {
                src: ip("203.0.113.10"),
                dst: ip("198.51.100.1"),
            }]
        );
        let inner = w.inner.expect("the inner header");
        assert_eq!(inner.src_ip, FieldValue::Known(ip("198.51.100.2")));
        assert_eq!(inner.dst_ip, FieldValue::Known(ip("203.0.113.99")));
        let policy = step("r1/policy-out", 0);
        assert_eq!(policy.reason.code, ReasonCode::Permitted);
        assert!(
            policy.reason.detail.contains("LOCAL-WAN"),
            "{}",
            policy.reason.detail
        );
        let out = b.steps.last().unwrap().output.witness().unwrap().current;
        assert_eq!(out.src_ip, FieldValue::Known(ip("203.0.113.10")));
        assert!(out.inner.is_some());
    }

    /// The two neighbours at the ends of the translated flow are test hosts.
    fn nat_hosts(config: &[u8]) -> Twin {
        let doc = read_json(config).unwrap();
        let tables =
            rsim_ingest::route_tables::RouteTables::uniform(true, vyos::dynamic_vrfs(&doc));
        let cov = rsim_ingest::classify(&doc, &vyos::table(&tables));
        let mut cfg = vyos::read(&doc);
        vyos::config::set_unhandled(&mut cfg, &cov.at);
        let mut col = collected();
        col.routes
            .push(route("198.51.100.8/32", "connected", "eth0.10"));
        let low = vyos::lower(
            "r1",
            "r1/config".into(),
            &vyos::profile(),
            &cfg,
            &col,
            &Default::default(),
            &BTreeSet::new(),
            true,
        );
        let mut b = TwinBuilder::new();
        for f in low.functions {
            let any: &dyn std::any::Any = f.as_ref();
            if let Some(resolution) = any.downcast_ref::<rsim_functions::NextHopResolution>() {
                let mut next = resolution.clone();
                for (id, addr, iface) in [
                    ("backend", "198.51.100.8", "eth0.10"),
                    ("client", "192.0.2.70", "eth0.110"),
                ] {
                    b.endpoint(rsim_engine::Endpoint {
                        id: id.into(),
                        addresses: vec![ip(addr)],
                    });
                    next.neighbours.push(
                        ip(addr),
                        rsim_functions::Neighbour {
                            interface: InterfaceId::new(iface),
                            target: rsim_core::NeighbourTarget::Endpoint(id.into()),
                            owner: id.into(),
                            mac: None,
                            spans: vec![rsim_core::SourceSpan::line("hosts", 1)],
                            assumption: None,
                        },
                    );
                }
                b.add(next);
            } else {
                b.add_arc(f);
            }
        }
        for e in low.edges {
            b.edge_interface(e);
        }
        b.build().unwrap()
    }

    #[test]
    fn a_first_fin_ack_after_a_syn_is_invalid_before_established_accept() {
        let config = edited(|v| {
            v.as_object_mut().unwrap().remove("nat");
            let fw = &mut v["firewall"];
            fw["global-options"]["state-policy"] = serde_json::json!({
                "established":{"action":"accept"}, "invalid":{"action":"drop"}
            });
            fw["ipv4"]["name"]["GUEST-LAN"] = serde_json::json!({
                "default-action":"drop","rule":{"10":{
                    "action":"accept", "protocol":"tcp", "state":"new"
                }}
            });
            fw["ipv4"]["name"]["LAN-GUEST"] = serde_json::json!({"default-action":"drop"});
        });
        let t = nat_hosts(&config);
        let request = tcp("192.0.2.70", "198.51.100.8", 443);
        for flags in [0x12, 0x11, 0x31, 0x12] {
            let mut query = Query::path(&t, &request).with_ingress("r1", "eth0.110");
            query.reply_tcp_flags = Some(flags);
            let a = Executor::new(&t).run(&query).unwrap();
            assert_eq!(
                first(&a).1,
                Verdict::Deliver(Destination::Endpoint("backend".into()))
            );
            let reply = reply_of(&a);
            let (path, verdict) = first(reply);
            if flags == 0x12 {
                assert_eq!(
                    verdict,
                    Verdict::Deliver(Destination::Endpoint("client".into()))
                );
                assert_eq!(
                    reason_at(reply, "r1/session-lookup").0,
                    ReasonCode::SessionMatched
                );
            } else {
                assert_eq!(
                    code(&verdict),
                    Some(ReasonCode::Denied),
                    "{flags:#x} {verdict:?}"
                );
                assert_eq!(path.last().unwrap(), "r1/session-lookup");
            }
        }
    }

    #[test]
    fn a_later_tcp_fragment_reaches_the_forward_filter_under_each_possible_state() {
        use rsim_core::VerdictKind;
        let request = tcp("192.0.2.70", "198.51.100.8", 443);
        for allow_new in [false, true, false] {
            let config = edited(|v| {
                v.as_object_mut().unwrap().remove("nat");
                v["firewall"] = serde_json::json!({
                    "ipv4":{"forward":{"filter":{"default-action":"drop"}}}
                });
                if allow_new {
                    v["firewall"]["ipv4"]["forward"]["filter"]["rule"] = serde_json::json!({
                        "10":{"action":"accept","protocol":"tcp","state":"new"}
                    });
                }
            });
            let t = nat_hosts(&config);
            let evaluate = |h| {
                Executor::new(&t)
                    .run(
                        &Query::path(&t, &h)
                            .with_ingress("r1", "eth0.110")
                            .without_reply(),
                    )
                    .unwrap()
            };
            let a = evaluate(request.clone().as_later_fragment());
            assert_eq!(
                a.single_summary().unwrap().kind(),
                Some(if allow_new {
                    VerdictKind::Unknown
                } else {
                    VerdictKind::Drop
                }),
                "{:?}",
                a.single_summary()
            );
            let outcomes = a
                .branches()
                .map(|b| b.verdict.kind())
                .collect::<BTreeSet<_>>();
            assert!(outcomes.contains(&VerdictKind::Drop));
            assert_eq!(outcomes.contains(&VerdictKind::Deliver), allow_new);
            for flags in 0..=u8::MAX {
                let full = evaluate(request.clone().with_tcp_flags(flags));
                let expected = if allow_new && matches!(flags & 0x37, 2 | 34 | 16 | 48) {
                    VerdictKind::Deliver
                } else {
                    VerdictKind::Drop
                };
                assert_eq!(
                    full.single_summary().unwrap().kind(),
                    Some(expected),
                    "{flags:#x}"
                );
            }
        }
    }

    #[test]
    fn a_transit_reply_uses_the_backend_at_the_zone_and_the_public_source_after_snat() {
        use serde_json::json;
        for (global, deny_first, hairpin) in [
            (false, true, false),
            (false, false, false),
            (true, true, false),
            (false, false, true),
        ] {
            let config = edited(|v| {
                if !global {
                    v["firewall"]["global-options"]["state-policy"]
                        .as_object_mut()
                        .unwrap()
                        .remove("established");
                }
                put(
                    v,
                    &["nat", "destination", "rule", "10"],
                    json!({
                        "protocol":"tcp", "destination":{"address":"203.0.113.10", "port":"443"},
                        "translation":{"address":"198.51.100.8"}
                    }),
                );
                if hairpin {
                    put(
                        v,
                        &["nat", "source", "rule", "5"],
                        json!({
                            "outbound-interface":{"name":"eth0.10"},
                            "source":{"address":"192.0.2.70"}, "translation":{"address":"192.0.2.1"}
                        }),
                    );
                    put(
                        v,
                        &["policy", "route", "PBR-LAN", "rule", "5"],
                        json!({
                            "destination":{"address":"192.0.2.1"}, "set":{"table":"100"}
                        }),
                    );
                    put(
                        v,
                        &[
                            "protocols",
                            "static",
                            "table",
                            "100",
                            "route",
                            "192.0.2.64/26",
                        ],
                        json!({"interface":{"eth0.110":{}}}),
                    );
                }
                let fw = &mut v["firewall"]["ipv4"]["name"];
                fw["GUEST-LAN"] = json!({"default-action":"drop","rule":{"10":{
                    "action":"accept", "source":{"address":"192.0.2.70"},
                    "destination":{"address":"198.51.100.8","port":"443"}, "protocol":"tcp"
                }}});
                let deny = json!({"state":"established","action":"drop","source":{"address":"198.51.100.8"}});
                let allow = json!({"state":"established","action":"accept"});
                let (first, last) = if deny_first {
                    (deny, allow)
                } else {
                    (allow, deny)
                };
                fw["LAN-GUEST"] = json!({"default-action":"drop","rule":{"10":first,"20":last}});
            });
            let twin = nat_hosts(&config);
            let request = |src| run(&twin, "eth0.110", tcp(src, "203.0.113.10", 443));
            let denied = request("192.0.2.71");
            assert_eq!(code(&first(&denied).1), Some(ReasonCode::Denied));
            assert!(denied.replies.is_empty());
            assert_eq!(denied.branches().next().unwrap().state.session_count(), 0);
            assert!(!first(&denied).0.iter().any(|id| id == "r1/session-commit"));
            let forward = request("192.0.2.70");
            assert_eq!(
                first(&forward).1,
                Verdict::Deliver(Destination::Endpoint("backend".into()))
            );
            assert_eq!(
                reason_at(&forward, "r1/session-commit").0,
                ReasonCode::SessionCreated
            );
            let reply = reply_of(&forward);
            let path = reply.branches().next().unwrap();
            let at = |id: &str| {
                path.steps
                    .iter()
                    .find(|step| step.function.as_str() == id)
                    .unwrap()
                    .output
                    .witness()
                    .unwrap()
                    .current
            };
            assert_eq!(
                at("r1/session-lookup").src_ip,
                FieldValue::Known(ip("198.51.100.8"))
            );
            if hairpin {
                assert_eq!(at("r1/pbr").dst_ip, FieldValue::Known(ip("192.0.2.1")));
                assert_eq!(
                    at("r1/route-table-100").dst_ip,
                    FieldValue::Known(ip("192.0.2.70"))
                );
            }
            assert_eq!(
                at("r1/policy").src_ip,
                FieldValue::Known(ip("198.51.100.8"))
            );
            assert_eq!(at("r1/policy").dst_ip, FieldValue::Known(ip("192.0.2.70")));
            if deny_first && !global {
                assert_eq!(reason_at(reply, "r1/policy").0, ReasonCode::Denied);
                assert!(matches!(path.verdict, Verdict::Drop(_)));
            } else {
                assert_eq!(at("r1/snat").src_ip, FieldValue::Known(ip("203.0.113.10")));
                assert_eq!(
                    path.verdict,
                    &Verdict::Deliver(Destination::Endpoint("client".into()))
                );
            }
        }
    }

    #[test]
    fn the_policy_route_reads_the_destination_before_the_destination_nat() {
        let config = super::edited(|v| {
            super::put(
                v,
                &[
                    "protocols",
                    "static",
                    "table",
                    "100",
                    "route",
                    "192.0.2.50/32",
                ],
                serde_json::json!({"interface":{"eth0.10":{}}}),
            );
            super::put(
                v,
                &["nat", "destination", "rule", "10"],
                serde_json::json!({
                    "protocol": "tcp",
                    "destination": {"address": "203.0.113.99", "port": "443"},
                    "translation": {"address": "192.0.2.50"}
                }),
            );
        });
        let (t, _) = build_from(&config);
        let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        let (path, _) = first(&a);
        let at = |f: &str| {
            path.iter()
                .position(|p| p == f)
                .unwrap_or_else(|| panic!("{f} not in {path:?}"))
        };
        assert!(at("r1/session-lookup") < at("r1/pbr"));
        assert!(at("r1/pbr") < at("r1/dnat/route-table-100"));
        assert!(at("r1/dnat/route-table-100") < at("r1/route-table-100"));
        let b = &a.branches().next().unwrap();
        let dnat = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "r1/dnat/route-table-100")
            .unwrap();
        assert_eq!(
            dnat.output.witness().unwrap().current.dst_ip,
            FieldValue::Known(ip("192.0.2.50"))
        );
        assert_eq!(a.branch_count(), 1);
        let selected = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "r1/route-table-100")
            .unwrap();
        assert!(
            selected.reason.detail.contains("192.0.2.50/32")
                && selected.reason.detail.contains("eth0.10"),
            "{:?}",
            selected.reason
        );
        assert_eq!(
            b.steps.last().unwrap().function.as_str(),
            "r1/out/eth0.10",
            "{path:?} {:?}",
            b.verdict
        );
        assert_eq!(code(b.verdict), Some(ReasonCode::NoLink));
        let unchanged = edited(|v| {
            put(
                v,
                &[
                    "protocols",
                    "static",
                    "table",
                    "100",
                    "route",
                    "192.0.2.50/32",
                ],
                serde_json::json!({"interface":{"eth0.10":{}}}),
            )
        });
        let direct = run(
            &build_from(&unchanged).0,
            "eth0.10",
            tcp("192.0.2.10", "203.0.113.99", 443),
        );
        assert_eq!(direct.verdict(), Some(&exit("pppoe0")));
        assert!(first(&direct).0.contains(&"r1/wireguard/wg0".to_string()));
    }

    #[test]
    fn a_peer_with_no_endpoint_is_unknown() {
        let (t, _) = build();
        let (path, v) = first(&run(&t, "eth0.10", tcp("192.0.2.10", "198.51.100.70", 443)));
        assert_eq!(path.last().map(String::as_str), Some("r1/wireguard/wg0"));
        match v {
            Verdict::Unknown(r) => {
                assert_eq!(r.detail, "WireGuard wg0 peer roam, endpoint not known")
            }
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn a_destination_that_no_peer_allows_is_dropped() {
        let config = edited(|v| {
            put(
                v,
                &[
                    "interfaces",
                    "wireguard",
                    "wg0",
                    "peer",
                    "vpn",
                    "allowed-ips",
                ],
                serde_json::json!("198.51.100.0/26"),
            )
        });
        let (t, _) = build_from(&config);
        let (path, v) = first(&run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443)));
        assert_eq!(path.last().map(String::as_str), Some("r1/wireguard/wg0"));
        assert_eq!(code(&v), Some(ReasonCode::NoRoute), "{v:?}");
        assert!(matches!(v, Verdict::Drop(_)), "{v:?}");
    }

    #[test]
    fn wireguard_wan_loss_and_restoration_agree_with_full_builds() {
        use rsim_ingest::estate::{self, Input};
        use rsim_ingest::scenario::Layer;
        let inputs = vec![Input::Vyos {
            name: "r1".into(),
            config: CONFIG.to_vec(),
            file: "r1/config".into(),
            collected: collected(),
        }];
        let sessions = std::collections::BTreeMap::new();
        let snapshot = estate::assemble_with(inputs.clone(), &sessions)
            .builder
            .build()
            .unwrap();
        let base = estate::assemble_base(inputs.clone(), &sessions, &snapshot).unwrap();
        let trace = |t: &Twin| {
            let a = run(t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
            assert_eq!(a.branch_count(), 1);
            a
        };
        let original = trace(&snapshot);
        assert_eq!(original.verdict(), Some(&exit("pppoe0")));
        let hashes = Default::default();
        for layers in [vec![Layer::parse("link-down r1:pppoe0").unwrap()], vec![]] {
            let full = estate::assemble_scenario(inputs.clone(), &sessions, &hashes, &layers)
                .unwrap()
                .builder
                .build()
                .unwrap();
            let delta = estate::assemble_scenario_on(
                &base,
                &snapshot,
                inputs.clone(),
                &sessions,
                &hashes,
                &layers,
            )
            .unwrap()
            .builder
            .build()
            .unwrap();
            let observed = trace(&delta);
            rsim_test_support::delta::same_path(&trace(&full), &observed);
            if layers.is_empty() {
                rsim_test_support::delta::same_path(&observed, &original);
            } else {
                let b = observed.branches().next().unwrap();
                let step = b.steps.last().unwrap();
                assert_eq!(
                    step.function.as_str(),
                    "r1/wireguard/wg0",
                    "{:?}",
                    b.verdict
                );
                assert_eq!(code(b.verdict), Some(ReasonCode::IncompleteTable));
                assert!(step.reason.detail.contains("WireGuard wg0 peer vpn, source address not known: route 0.0.0.0/0 not known"),"{:?}",step.reason);
            }
        }
    }

    #[test]
    fn two_imported_wireguard_routers_cannot_bind_a_roaming_peer_by_socket() {
        use rsim_ingest::{collected::LinkRow, estate};
        use serde_json::json;
        // The sender's underlay is .2. The receiver remembers the default
        // peer at .2 and the more specific peer at .3. Either can roam.
        let router = |name: &str, host: u8, peers| {
            let remote = 3 - host;
            let mut cfg = json!({"interfaces":{
                "ethernet":{"eth0":{"address":format!("192.0.2.{host}/29")}},
                "wireguard":{"wg0":{
                    "address":format!("203.0.113.{host}/24"), "port":"51820", "peer":peers
                }}
            }});
            if name == "left" {
                cfg["interfaces"]["ethernet"]["eth1"] = json!({"address":"198.51.100.1/24"});
            }
            estate::Input::Vyos {
                name: name.into(),
                config: serde_json::to_vec(&cfg).unwrap(),
                file: format!("{name}/config"),
                collected: Collected {
                    links: vec![LinkRow {
                        interface: "eth0".into(),
                        mac: Some(format!("00:00:5e:00:53:0{host}").into()),
                        admin_up: Some(true),
                        oper_state: Some("UP".into()),
                        parent: None,
                        vlan: None,
                        span: row_span(name, "links", "1", 0),
                    }],
                    neighbours: vec![NeighbourRow {
                        interface: "eth0".into(),
                        ip: format!("192.0.2.{remote}").into(),
                        mac: Some(format!("00:00:5e:00:53:0{remote}").into()),
                        state: Some("REACHABLE".into()),
                        span: row_span(name, "neighbours", "2", 0),
                    }],
                    ..Default::default()
                },
            }
        };
        let far = json!({"far":{
            "address":"192.0.2.1","port":"51820","allowed-ips":"203.0.113.1/32",
            "public-key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        }});
        for endpoint in [3, 2, 4, 3] {
            let receiver = json!({
                "default":{"address":"192.0.2.2","port":"51820","allowed-ips":"0.0.0.0/0",
                    "public-key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="},
                "specific":{"address":format!("192.0.2.{endpoint}"),"port":"51820","allowed-ips":"198.51.100.0/24",
                    "public-key":"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="}
            });
            let e = estate::assemble(vec![
                router("left", 2, far.clone()),
                router("right", 1, receiver),
            ]);
            let t = e.builder.build().unwrap();
            let h = tcp("198.51.100.10", "203.0.113.1", 443);
            let a = Executor::new(&t)
                .run(
                    &Query::path(&t, &h)
                        .with_ingress("left", "eth1")
                        .without_reply(),
                )
                .unwrap();
            let (path, v) = first(&a);
            assert!(
                path.iter().any(|f| f == "left/wireguard/wg0"),
                "{path:?} {v:?}"
            );
            assert_eq!(path.last().unwrap(), "right/deliver", "{path:?} {v:?}");
            assert!(
                matches!(v, Verdict::Unknown(ref r) if r.code == ReasonCode::IncompleteTable
                && r.detail.contains("peer identity")),
                "{v:?}"
            );
        }
    }

    fn observed_tunnel(config: &[u8], port: u16) -> Twin {
        use rsim_ingest::{bgp, estate};
        use rsim_store::transport::{Coverage, UdpSession, WIREGUARD, WireguardSnapshot};
        use std::collections::BTreeMap;

        let mut observation = WireguardSnapshot::default();
        let iface = observation.interfaces.entry("wg0".into()).or_default();
        iface.vrf = "default".into();
        iface.listen_port = Some(51821);
        let peer = iface.peers.entry("AAAA".into()).or_default();
        peer.endpoint = Some("198.51.100.1:51820".parse().unwrap());
        peer.coverage = Coverage::Partial;
        peer.sessions.push(UdpSession {
            original: [
                format!("203.0.113.10:{port}").parse().unwrap(),
                "198.51.100.1:51820".parse().unwrap(),
            ],
            reply: [
                "198.51.100.1:51820".parse().unwrap(),
                "203.0.113.10:42000".parse().unwrap(),
            ],
            seen_reply: true,
        });
        let section = bgp::Collected::Fresh(
            serde_json::to_vec(&observation).unwrap(),
            "r1/wireguard".into(),
        );
        let sessions =
            BTreeMap::from([("r1".into(), BTreeMap::from([(WIREGUARD.into(), section)]))]);
        let inputs = vec![estate::Input::Vyos {
            name: "r1".into(),
            config: config.to_vec(),
            file: "r1/config".into(),
            collected: collected(),
        }];
        estate::assemble_with(inputs, &sessions)
            .builder
            .build()
            .unwrap()
    }

    #[test]
    fn only_a_matching_observed_transport_passes_an_established_only_output_filter() {
        for dnat in [false, true] {
            let config = edited(|v| {
                put(
                    v,
                    &["firewall", "ipv4", "output", "filter", "default-action"],
                    serde_json::json!("drop"),
                );
                if dnat {
                    put(
                        v,
                        &["nat", "destination", "rule", "20"],
                        serde_json::json!({
                            "protocol":"udp","destination":{"address":"203.0.113.10","port":"51820"},
                            "inbound-interface":{"name":"pppoe0"},"translation":{"address":"192.0.2.1"}
                        }),
                    );
                }
            });
            for port in [51821, 51822] {
                let t = observed_tunnel(&config, port);
                let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
                let (path, v) = first(&a);
                assert_eq!(path.iter().filter(|s| *s == "r1/session-out").count(), 1);
                if port == 51821 {
                    assert_eq!(v, exit("pppoe0"));
                    assert_eq!(
                        reason_at(&a, "r1/session-out").0,
                        ReasonCode::SessionMatched
                    );
                    let b = &a.branches().next().unwrap();
                    let h = b.steps.last().unwrap().output.witness().unwrap().current;
                    assert_eq!(h.src_port, FieldValue::Known(42000));
                    assert_eq!(h.inner.unwrap().src_port, FieldValue::Unknown);
                } else {
                    assert!(matches!(v, Verdict::Drop(_)));
                    assert_eq!(path.last().unwrap(), "r1/filter-out");
                }
            }
        }
    }

    #[test]
    fn an_output_filter_that_drops_new_packets_drops_the_new_transport() {
        let config = edited(|v| {
            put(
                v,
                &["firewall", "ipv4", "output", "filter", "default-action"],
                serde_json::json!("drop"),
            )
        });
        let (t, _) = build_from(&config);
        let (path, v) = first(&run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443)));
        let at = |f: &str| path.iter().position(|p| p == f).unwrap();
        assert!(at("r1/wireguard/wg0") < at("r1/filter-out"), "{path:?}");
        assert_eq!(path.last().map(String::as_str), Some("r1/filter-out"));
        assert_eq!(code(&v), Some(ReasonCode::Denied), "{v:?}");
        assert!(matches!(v, Verdict::Drop(_)));
    }

    #[test]
    fn an_output_filter_rule_that_accepts_the_tunnel_port_passes_the_tunnel_flow() {
        let mut v: serde_json::Value = serde_json::from_slice(&with_snat_port()).unwrap();
        put(
            &mut v,
            &["firewall", "ipv4", "output", "filter"],
            serde_json::json!({
                "default-action": "drop",
                "rule": {"10": {
                    "action": "accept",
                    "protocol": "udp",
                    "destination": {"port": "51820"}
                }}
            }),
        );
        let (t, notes) = build_from(&serde_json::to_vec(&v).unwrap());
        assert!(
            !notes.iter().any(|n| n.contains("output node")),
            "{notes:?}"
        );
        let answer = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        let (path, verdict) = first(&answer);
        let at = |f: &str| path.iter().position(|p| p == f).unwrap();
        assert!(at("r1/filter-out") < at("r1/policy-out"), "{path:?}");
        assert_eq!(verdict, exit("pppoe0"));
        let filter = answer.branches().next().unwrap().steps[at("r1/filter-out")];
        assert_eq!(filter.reason.code, ReasonCode::Permitted);
        let packet = filter.input.witness().unwrap().current;
        assert_eq!(
            (packet.protocol, packet.dst_port),
            (FieldValue::Known(PROTO_UDP), FieldValue::Known(51820))
        );
        v["firewall"]["ipv4"]["output"]["filter"]["rule"]["10"]["destination"]["port"] =
            "51819".into();
        let (other, _) = build_from(&serde_json::to_vec(&v).unwrap());
        let a = run(&other, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        assert_eq!(step(&a, "r1/filter-out").1, ReasonCode::Denied);
    }

    #[test]
    fn an_output_raw_node_makes_the_packets_of_the_router_unknown_at_the_filter() {
        let config = edited(|v| {
            put(
                v,
                &["firewall", "ipv4", "output", "raw", "default-action"],
                serde_json::json!("accept"),
            )
        });
        let (t, notes) = build_from(&config);
        assert!(
            notes
                .iter()
                .any(|n| n == "global V4 output node not lowered"),
            "{notes:?}"
        );
        let (path, v) = first(&run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443)));
        assert_eq!(path.last().map(String::as_str), Some("r1/filter-out"));
        assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
    }

    /// The path and the verdict of a VPN client to the internet through
    /// the tunnel, on the configuration with the change `f`.
    fn through_the_tunnel(f: impl FnOnce(&mut serde_json::Value)) -> (Vec<String>, Verdict) {
        let (t, _) = build_from(&super::edited(f));
        first(&run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443)))
    }

    fn local_wan_drops(v: &mut serde_json::Value) {
        put(
            v,
            &["firewall", "ipv4", "name", "LOCAL-WAN", "default-action"],
            serde_json::json!("drop"),
        );
    }

    #[test]
    fn a_local_policy_that_accepts_only_established_packets_drops_the_new_transport() {
        let (path, v) = through_the_tunnel(local_wan_drops);
        assert!(path.contains(&"r1/wireguard/wg0".to_string()), "{path:?}");
        assert_eq!(code(&v), Some(ReasonCode::Denied), "{v:?}");
        assert!(matches!(v, Verdict::Drop(_)));
    }

    #[test]
    fn local_output_distinguishes_new_from_established_tunnels() {
        for (new, established) in [("drop", "drop"), ("accept", "drop"), ("drop", "accept")] {
            let config = edited(|v| {
                put(
                    v,
                    &["firewall", "ipv4", "name", "LOCAL-WAN", "default-action"],
                    serde_json::json!(new),
                );
                put(
                    v,
                    &[
                        "firewall",
                        "global-options",
                        "state-policy",
                        "established",
                        "action",
                    ],
                    serde_json::json!(established),
                );
            });
            for (port, action) in [(51821, established), (51822, new)] {
                let t = observed_tunnel(&config, port);
                let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
                assert_eq!(a.branch_count(), 1);
                let b = a.branches().next().unwrap();
                let lookup = b
                    .steps
                    .iter()
                    .find(|step| step.function.as_str() == "r1/session-out")
                    .unwrap();
                if port == 51821 && action == "drop" {
                    assert_eq!(lookup.reason.code, ReasonCode::Denied);
                    assert!(
                        lookup
                            .reason
                            .detail
                            .contains("state policy drops established")
                    );
                    assert!(matches!(b.verdict, Verdict::Drop(_)));
                    assert_eq!(b.steps.last().unwrap().function.as_str(), "r1/session-out");
                    continue;
                }
                assert_eq!(
                    lookup.reason.code == ReasonCode::SessionMatched,
                    port == 51821,
                    "{:?}",
                    lookup.reason
                );
                let policy = b
                    .steps
                    .iter()
                    .find(|step| step.function.as_str() == "r1/policy-out")
                    .unwrap();
                if action == "accept" {
                    assert_eq!(*b.verdict, exit("pppoe0"));
                    assert!(matches!(policy.outcome, Outcome::Forward(_)));
                } else {
                    assert!(matches!(b.verdict,Verdict::Drop(r) if r.code==ReasonCode::Denied));
                    assert_eq!(policy.outcome, Outcome::Drop);
                }
            }
        }
    }

    #[test]
    fn a_local_rule_for_new_packets_only_permits_the_new_transport() {
        // With no state policy for established packets, the rules evaluate
        // them, and only new packets match the accept rule.
        let (_, v) = through_the_tunnel(|v| {
            local_wan_drops(v);
            put(
                v,
                &["firewall", "ipv4", "name", "LOCAL-WAN", "rule", "10"],
                serde_json::json!({"action": "accept", "state": "new"}),
            );
            v["firewall"]["global-options"]["state-policy"]
                .as_object_mut()
                .unwrap()
                .remove("established");
        });
        assert_eq!(v, exit("pppoe0"));
    }

    #[test]
    fn two_peers_with_the_same_allowed_ip_are_unknown() {
        let (path, v) = through_the_tunnel(|v| {
            put(
                v,
                &["interfaces", "wireguard", "wg0", "peer", "b"],
                serde_json::json!({
                    "address": "198.51.100.3",
                    "allowed-ips": "0.0.0.0/0",
                    "port": "51820",
                    "public-key": "DDDD"
                }),
            );
        });
        assert_eq!(path.last().map(String::as_str), Some("r1/wireguard/wg0"));
        match v {
            Verdict::Unknown(r) => {
                assert_eq!(r.code, ReasonCode::AmbiguousOwner);
                assert_eq!(r.detail, "more than one WireGuard peer allows 0.0.0.0/0");
            }
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn the_private_key_stays_out_of_the_functions_and_the_notes() {
        let config = edited(|v| {
            put(
                v,
                &["interfaces", "wireguard", "wg0", "private-key"],
                serde_json::json!("FAKEWGPRIVATEKEY"),
            )
        });
        let cfg = vyos::read(&read_json(&config).unwrap());
        let low = vyos::lower(
            "r1",
            "r1/config".into(),
            &vyos::profile(),
            &cfg,
            &collected(),
            &Default::default(),
            &Default::default(),
            true,
        );
        let text = format!("{:?} {:?} {:?}", cfg, low.functions, low.notes);
        assert!(!text.contains("FAKEWGPRIVATEKEY"));
        let f = low
            .functions
            .iter()
            .find(|f| f.id().as_str() == "r1/wireguard/wg0")
            .unwrap();
        let any: &dyn std::any::Any = f.as_ref();
        let tunnel = any
            .downcast_ref::<rsim_functions::WireguardEncap>()
            .unwrap();
        assert_eq!(tunnel.peers().len(), 2);
        let peer = tunnel.peers().iter().find(|p| p.name == "vpn").unwrap();
        assert_eq!(peer.endpoint, Some((ip("198.51.100.1"), 51820)));
        assert_eq!(peer.allowed, ["0.0.0.0/0".parse::<Prefix>().unwrap()]);
        let masked =
            rsim_ingest::mask::section_lines("vyos", "config", rsim_store::Format::Json, &config)
                .unwrap()
                .join("\n");
        assert!(
            masked.contains("private-key")
                && masked.contains("<secret>")
                && !masked.contains("FAKEWGPRIVATEKEY")
        );
    }

    #[test]
    fn other_lan_clients_take_the_main_table_pppoe_and_qos() {
        let (t, _) = build();
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "203.0.113.99", 443));
        let (path, v) = first(&a);
        assert!(
            !path.contains(&"r1/route-table-100".to_string()),
            "{path:?}"
        );
        assert!(path.contains(&"r1/qos/pppoe0".to_string()), "{path:?}");
        assert!(path.ends_with(&["r1/out/pppoe0".to_string()]), "{path:?}");
        let b = &a.branches().next().unwrap();
        let snat = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "r1/snat")
            .unwrap();
        assert_eq!(
            snat.output.witness().unwrap().current.src_ip,
            FieldValue::Known(ip("203.0.113.10"))
        );
        let qos = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "r1/qos/pppoe0")
            .unwrap();
        assert_eq!(
            qos.output.witness().unwrap().current.dscp,
            FieldValue::Unknown
        );
        assert_eq!(v, exit("pppoe0"));
        let last = b.steps.last().unwrap();
        assert_eq!(last.reason.code, ReasonCode::Exited);
        assert_eq!(last.reason.detail, "exit at r1 pppoe0, access link");
    }

    fn exit(iface: &str) -> Verdict {
        Verdict::Exit(ExitPoint {
            device: "r1".into(),
            interface: iface.into(),
        })
    }

    #[test]
    fn an_egress_with_no_link_that_is_not_an_edge_stays_unknown() {
        let (t, _) = build();
        // eth0.10 has no layer 2 link in this twin and is not an edge.
        let (path, v) = first(&run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", 8123)));
        assert!(path.ends_with(&["r1/out/eth0.10".to_string()]), "{path:?}");
        assert_eq!(code(&v), Some(ReasonCode::NoLink));
    }

    #[test]
    fn the_interface_of_the_default_route_is_an_edge() {
        let mut col = collected();
        col.routes[0] = RouteRow {
            next_hop: Some("203.0.113.140".into()),
            ..route("0.0.0.0/0", "static", "eth1")
        };
        col.neighbours.push(NeighbourRow {
            interface: "eth1".into(),
            ip: "203.0.113.140".into(),
            mac: Some("00:00:5e:00:53:40".into()),
            state: Some("REACHABLE".into()),
            span: row_span("r1", "neighbours", "b3", 1),
        });
        let (t, _) = build_with(CONFIG, &col);
        let a = run(&t, "eth0", tcp("192.0.2.200", "198.18.0.1", 443));
        let b = &a.branches().next().unwrap();
        assert_eq!(*b.verdict, exit("eth1"), "{:?}", b.steps.last());
        assert_eq!(
            b.steps.last().unwrap().reason.detail,
            "exit at r1 eth1, default route"
        );
    }

    fn neighbour(ip: &str, iface: &str, i: u64) -> NeighbourRow {
        NeighbourRow {
            interface: iface.into(),
            ip: ip.into(),
            mac: Some(format!("00:00:5e:00:53:{:02x}", 0x40 + i).into()),
            state: Some("REACHABLE".into()),
            span: row_span("r1", "neighbours", "b3", i),
        }
    }

    /// The collected state with the default route of the main table via
    /// 203.0.113.140 on eth1.
    fn default_via_eth1() -> Collected {
        let mut col = collected();
        col.routes[0] = RouteRow {
            next_hop: Some("203.0.113.140".into()),
            ..route("0.0.0.0/0", "static", "eth1")
        };
        col.neighbours.push(neighbour("203.0.113.140", "eth1", 1));
        col
    }

    #[test]
    fn a_default_route_to_a_device_of_the_twin_is_not_an_edge() {
        let twin = BTreeSet::from([ip("203.0.113.140")]);
        let (t, _) = build_in(CONFIG, &default_via_eth1(), &twin);
        let (path, v) = first(&run(&t, "eth0", tcp("192.0.2.200", "198.18.0.1", 443)));
        assert!(path.ends_with(&["r1/out/eth1".to_string()]), "{path:?}");
        assert_eq!(code(&v), Some(ReasonCode::NoLink), "{v:?}");
    }

    #[test]
    fn a_route_to_another_gateway_on_the_edge_interface_stays_unknown() {
        let mut col = default_via_eth1();
        col.routes.push(RouteRow {
            next_hop: Some("203.0.113.141".into()),
            ..route("10.50.0.0/16", "static", "eth1")
        });
        col.neighbours.push(neighbour("203.0.113.141", "eth1", 2));
        let twin = BTreeSet::from([ip("203.0.113.141")]);
        let (t, _) = build_in(CONFIG, &col, &twin);
        let (path, v) = first(&run(&t, "eth0", tcp("192.0.2.200", "10.50.0.5", 443)));
        assert!(path.ends_with(&["r1/out/eth1".to_string()]), "{path:?}");
        assert_eq!(code(&v), Some(ReasonCode::NoLink), "{v:?}");
        let (_, v) = first(&run(&t, "eth0", tcp("192.0.2.200", "198.18.0.1", 443)));
        assert_eq!(v, exit("eth1"));
    }

    #[test]
    fn an_ipv6_default_route_does_not_make_ipv4_packets_exit() {
        let mut col = collected();
        col.routes.push(RouteRow {
            next_hop: Some("2001:db8:ffff::1".into()),
            ..route("::/0", "static", "eth1")
        });
        col.routes.push(RouteRow {
            next_hop: Some("203.0.113.141".into()),
            ..route("198.51.100.128/25", "static", "eth1")
        });
        col.neighbours
            .push(neighbour("2001:db8:ffff::1", "eth1", 1));
        col.neighbours.push(neighbour("203.0.113.141", "eth1", 2));
        let (t, _) = build_with(CONFIG, &col);
        let (path, v) = first(&run(&t, "eth0", tcp("192.0.2.200", "198.51.100.130", 443)));
        assert!(path.ends_with(&["r1/out/eth1".to_string()]), "{path:?}");
        assert_eq!(code(&v), Some(ReasonCode::NoLink), "{v:?}");
    }

    /// The verdict of a packet to 198.51.100.9 with a collected route of
    /// 198.51.100.0/24 with no gateway, `interface` and `kind`, from a
    /// routes table of version 1 when `v1`, and the notes of the device.
    fn null_hop(interface: Option<&str>, kind: Option<&str>, v1: bool) -> (Verdict, Vec<String>) {
        let mut col = collected();
        col.routes.push(RouteRow {
            interface: interface.map(Into::into),
            kind: kind.map(Into::into),
            ..route("198.51.100.0/24", "static", "eth1")
        });
        col.routes_v1 = v1;
        let (t, notes) = build_with(CONFIG, &col);
        let (_, v) = first(&run(&t, "eth0", tcp("192.0.2.200", "198.51.100.9", 443)));
        let (_, other) = first(&run(&t, "eth0", tcp("192.0.2.200", "198.51.101.9", 443)));
        assert_eq!(other, exit("pppoe0"));
        (v, notes)
    }

    #[test]
    fn a_collected_route_of_a_discard_kind_drops_its_packets() {
        crate::cases::check!(
            a_collected_route_of_a_discard_kind_drops_its_packets_case,
            a_version_1_row_with_the_word_in_the_interface_is_a_null_route,
        );
    }

    fn a_collected_route_of_a_discard_kind_drops_its_packets_case() {
        for kind in ["blackhole", "reject", "unreachable"] {
            let (v, _) = null_hop(None, Some(kind), false);
            assert!(
                matches!(&v, Verdict::Drop(r) if r.code==ReasonCode::NullRoute && r.detail.contains("198.51.100.0/24")),
                "{kind}: {v:?}"
            );
        }
    }

    #[test]
    fn a_forwarding_route_on_an_interface_named_blackhole_is_no_null_route() {
        let (v, _) = null_hop(Some("blackhole"), Some("forward"), false);
        assert!(!matches!(v, Verdict::Drop(_)), "{v:?}");
        assert!(
            matches!(v,Verdict::Unknown(ref r) if r.code==ReasonCode::NotInZone&&r.detail.contains("interface blackhole in no zone")),
            "{v:?}"
        );
        let mut col = collected();
        col.routes.push(RouteRow {
            kind: Some("forward".into()),
            next_hop: Some("203.0.113.140".into()),
            ..route("0.0.0.0/0", "static", "blackhole")
        });
        col.routes.remove(0);
        col.neighbours
            .push(neighbour("203.0.113.140", "blackhole", 1));
        let config=br#"{"interfaces":{"ethernet":{"eth0":{"address":["192.0.2.193/27"]},"blackhole":{"address":["203.0.113.129/25"]}}}}"#;
        let a = run(
            &build_with(config, &col).0,
            "eth0",
            tcp("192.0.2.200", "198.51.100.9", 443),
        );
        assert_eq!(a.branch_count(), 1);
        assert_eq!(a.verdict(), Some(&exit("blackhole")));
    }

    fn a_version_1_row_with_the_word_in_the_interface_is_a_null_route() {
        let (v, _) = null_hop(Some("blackhole"), None, true);
        assert!(
            matches!(&v, Verdict::Drop(r) if r.code==ReasonCode::NullRoute && r.detail.contains("198.51.100.0/24")),
            "{v:?}"
        );
    }

    #[test]
    fn a_version_1_row_with_no_next_hop_and_no_interface_is_unknown_with_a_note() {
        let (v, notes) = null_hop(None, None, true);
        assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
        assert_eq!(code(&v), Some(ReasonCode::NotCollected), "{v:?}");
        assert!(
            notes.iter().any(|n| n
                == "route 198.51.100.0/24: no next hop and no interface in a routes table of version 1, which has no kind of next hop"),
            "{notes:?}"
        );
    }

    /// The last function and the verdict of each branch of a packet from
    /// eth0 to 198.51.100.9, and the notes of the device. The collected
    /// route of 198.51.100.0/24 has a row for each item of `hops`: the
    /// gateway, the interface and the `active` flag.
    fn hops_of(hops: &[(&str, &str, Option<bool>)]) -> (Vec<(String, Verdict)>, Vec<String>) {
        let mut col = collected();
        for (i, (gw, iface, active)) in hops.iter().enumerate() {
            col.routes.push(RouteRow {
                next_hop: Some((*gw).into()),
                kind: Some("forward".into()),
                active: *active,
                span: row_span("r1", "routes", "b1", 20 + i as u64),
                ..route("198.51.100.0/24", "static", iface)
            });
            if *iface == "eth1" {
                col.neighbours.push(neighbour(gw, iface, 10 + i as u64));
            }
        }
        let (t, notes) = build_with(CONFIG, &col);
        let a = run(&t, "eth0", tcp("192.0.2.200", "198.51.100.9", 443));
        let ends = a
            .branches()
            .map(|b| {
                let last = b.steps.last().unwrap().function.to_string();
                (last, b.verdict.clone())
            })
            .collect();
        (ends, notes)
    }

    #[test]
    fn an_inactive_next_hop_with_an_interface_gives_no_forward_through_that_next_hop() {
        let (ends, notes) = hops_of(&[("203.0.113.141", "eth1", Some(false))]);
        assert!(!ends.is_empty());
        for (last, v) in &ends {
            assert_ne!(last, "r1/out/eth1", "{ends:?}");
            assert_eq!(code(v), Some(ReasonCode::IncompleteTable), "{v:?}");
            let Verdict::Unknown(r) = v else {
                panic!("{v:?}");
            };
            assert!(
                r.detail
                    .contains("each next hop of the route has active false"),
                "{r:?}"
            );
        }
        assert!(
            notes
                .iter()
                .any(|n| n == "route 198.51.100.0/24: each next hop of the route has active false"),
            "{notes:?}"
        );
    }

    #[test]
    fn a_route_with_an_active_and_an_inactive_next_hop_forwards_only_through_the_active_next_hop() {
        let (ends, _) = hops_of(&[
            ("203.0.113.141", "eth1", Some(false)),
            ("192.0.2.50", "eth0.10", Some(true)),
        ]);
        let last: Vec<&str> = ends.iter().map(|(f, _)| f.as_str()).collect();
        assert_eq!(last, ["r1/out/eth0.10"], "{ends:?}");
    }

    #[test]
    fn a_next_hop_with_no_active_flag_forwards_as_a_next_hop_of_a_routes_table_of_version_2() {
        let (ends, _) = hops_of(&[
            ("203.0.113.141", "eth1", None),
            ("192.0.2.50", "eth0.10", None),
        ]);
        let mut last: Vec<&str> = ends.iter().map(|(f, _)| f.as_str()).collect();
        last.sort();
        assert_eq!(last, ["r1/out/eth0.10", "r1/out/eth1"], "{ends:?}");
    }

    #[test]
    fn a_route_row_that_is_not_read_makes_each_lookup_of_the_main_table_unknown() {
        for vrf in [Some("default"), None] {
            let mut col = collected();
            col.unread_routes.push(UnreadRoute {
                vrf: vrf.map(Into::into),
                span: row_span("r1", "routes", "b1", 9),
            });
            let (t, notes) = build_with(CONFIG, &col);
            assert!(
                notes.iter().any(|n| n.contains(ROUTES_NOT_READ)),
                "{vrf:?}: {notes:?}"
            );
            for dst in ["198.51.100.9", "203.0.113.150"] {
                let a = run(&t, "eth0", tcp("192.0.2.200", dst, 443));
                let (_, v) = first(&a);
                assert!(matches!(v, Verdict::Unknown(_)), "{vrf:?} {dst}: {v:?}");
                assert_eq!(code(&v), Some(ReasonCode::IncompleteTable), "{v:?}");
                let b = a.branches().next().unwrap();
                let detail = &b.steps.last().unwrap().reason.detail;
                assert!(detail.contains(ROUTES_NOT_READ), "{vrf:?} {dst}: {detail}");
            }
        }
    }

    #[test]
    fn a_router_with_no_route_with_a_next_hop_and_an_unread_route_row_builds() {
        let config = edited(|v| {
            v["protocols"].as_object_mut().unwrap().remove("static");
        });
        let mut col = collected();
        col.unread_routes.push(UnreadRoute {
            vrf: Some("default".into()),
            span: row_span("r1", "routes", "b1", 9),
        });
        let (t, _) = build_with(&config, &col);
        let a = run(&t, "eth0", tcp("192.0.2.200", "198.51.100.9", 443));
        let (_, v) = first(&a);
        assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
        let b = a.branches().next().unwrap();
        let step = b.steps.last().unwrap();
        assert!(step.reason.detail.contains(ROUTES_NOT_READ), "{step:?}");
        assert_eq!(a.branch_count(), 1);
        assert_eq!(step.function.as_str(), "r1/route");
        assert_eq!(step.reason.code, ReasonCode::IncompleteTable);
        assert!(
            step.provenance.contains(&row_span("r1", "routes", "b1", 9)),
            "{:?}",
            step.provenance
        );
        col.unread_routes.clear();
        let recovered = run(
            &build_with(&config, &col).0,
            "eth0",
            tcp("192.0.2.200", "198.51.100.9", 443),
        );
        assert_eq!(recovered.verdict(), Some(&exit("pppoe0")));
    }

    #[test]
    fn a_selected_route_with_host_bits_in_its_prefix_makes_the_main_table_unknown() {
        let mut col = collected();
        col.routes.push(RouteRow {
            span: row_span("r1", "routes", "b1", 9),
            ..route("198.51.100.9/24", "static", "eth1")
        });
        let (t, notes) = build_with(CONFIG, &col);
        assert!(
            notes
                .iter()
                .any(|n| n == &format!("VRF default: {ROUTES_NOT_READ}, each route lookup unknown")),
            "{notes:?}"
        );
        let a = run(&t, "eth0", tcp("192.0.2.200", "198.51.100.9", 443));
        let (_, v) = first(&a);
        assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
        let b = a.branches().next().unwrap();
        let step = b.steps.last().unwrap();
        assert!(step.reason.detail.contains(ROUTES_NOT_READ), "{step:?}");
        assert_eq!(a.branch_count(), 1);
        assert_eq!(step.function.as_str(), "r1/route");
        assert_eq!(step.reason.code, ReasonCode::IncompleteTable);
        assert!(
            step.provenance.contains(&row_span("r1", "routes", "b1", 9)),
            "{:?}",
            step.provenance
        );
        col.routes.last_mut().unwrap().prefix = "198.51.100.0/24".into();
        let recovered = run(
            &build_with(CONFIG, &col).0,
            "eth0",
            tcp("192.0.2.200", "198.51.100.9", 443),
        );
        let known = recovered.branches().next().unwrap();
        let hit = known
            .steps
            .iter()
            .find(|s| s.function.as_str() == "r1/route")
            .unwrap();
        assert!(
            hit.reason.detail.contains("198.51.100.0/24") && hit.reason.detail.contains("eth1"),
            "{:?}",
            hit.reason
        );
        assert!(hit.provenance.contains(&row_span("r1", "routes", "b1", 9)));
    }

    #[test]
    fn an_invalid_gateway_stops_the_packet_at_route_lookup() {
        let mut col = collected();
        col.routes.push(RouteRow {
            next_hop: Some("not an address".into()),
            ..route("198.51.100.0/24", "static", "eth1")
        });
        let (t, _) = build_with(CONFIG, &col);
        let a = run(&t, "eth0", tcp("192.0.2.200", "198.51.100.9", 443));
        let (path, v) = first(&a);
        assert_eq!(
            path.last().map(String::as_str),
            Some("r1/route"),
            "{path:?}"
        );
        assert_eq!(code(&v), Some(ReasonCode::IncompleteTable));
        assert!(step(&a, "r1/route").0.contains("not an IP address"));
    }

    fn static_query(small: bool, routes: serde_json::Value) -> Verdict {
        let (lan, wan, src, dst, gateway, mac) = if small {
            (
                "192.0.2.1/26",
                "203.0.113.129/26",
                "192.0.2.2",
                "198.51.100.1",
                "203.0.113.140",
                "00:00:5e:00:53:40",
            )
        } else {
            (
                "192.0.2.1/24",
                "203.0.113.1/24",
                "192.0.2.20",
                "198.51.100.9",
                "203.0.113.2",
                "00:00:5e:00:53:02",
            )
        };
        let config = serde_json::json!({
            "interfaces":{"ethernet":{"eth0":{"address":[lan]},"eth1":{"address":[wan]}}},
            "protocols":{"static":{"route":routes}}
        });
        let col = Collected {
            neighbours: vec![NeighbourRow {
                mac: Some(mac.into()),
                ..neighbour(gateway, "eth1", 0)
            }],
            ..Default::default()
        };
        let (t, _) = build_with(&serde_json::to_vec(&config).unwrap(), &col);
        let local = run(&t, "eth0", tcp(src, "192.0.2.1", 443));
        assert!(matches!(local.verdict(), Some(Verdict::Deliver(_))));
        let a = run(&t, "eth0", tcp(src, dst, 443));
        assert!(a.replies.is_empty());
        a.verdict().unwrap().clone()
    }

    #[test]
    fn static_distance_255_excludes_only_the_ineligible_next_hops() {
        for (small, gateway) in [(false, "203.0.113.2"), (true, "203.0.113.140")] {
            distance_limit(small, gateway);
        }
    }

    fn distance_limit(small: bool, gw: &str) {
        use serde_json::json;
        let route = |d: &str| json!({"0.0.0.0/0":{"next-hop":{(gw):{"distance":d}}}});
        let miss = static_query(small, json!({}));
        assert_eq!(code(&miss), Some(ReasonCode::NoRoute));
        assert_eq!(static_query(small, route("254")), exit("eth1"));
        assert_eq!(static_query(small, route("255")), miss);
        for inactive in [
            json!({"blackhole":{"distance":"255"}}),
            json!({"interface":{"eth0":{"distance":"255"}}}),
        ] {
            let mut both = route("1");
            both["198.51.100.0/24"] = inactive;
            assert_eq!(static_query(small, both), exit("eth1"));
        }
    }

    #[test]
    fn static_disabled_hops_leave_the_covering_route_in_effect() {
        use serde_json::json;
        let mut routes = json!({"0.0.0.0/0":{"next-hop":{"203.0.113.2":{"distance":"1"}}}});
        assert_eq!(static_query(false, routes.clone()), exit("eth1"));
        routes["198.51.100.0/24"] = json!({"next-hop":{"203.0.113.2":{"disable":{}}}});
        assert_eq!(static_query(false, routes.clone()), exit("eth1"));
        routes["198.51.100.0/24"]["bfd"] = json!({});
        assert!(matches!(static_query(false, routes), Verdict::Unknown(_)));
    }

    #[test]
    fn static_disabled_default_is_absent() {
        use serde_json::json;
        let mut disabled = json!({"0.0.0.0/0":{"next-hop":{"203.0.113.140":{"disable":{}}}}});
        assert_eq!(
            code(&static_query(true, disabled.clone())),
            Some(ReasonCode::NoRoute)
        );
        disabled["0.0.0.0/0"]["next-hop"] =
            json!({"203.0.113.141":{"disable":{}},"203.0.113.140":{}});
        assert_eq!(static_query(true, disabled), exit("eth1"));
    }

    fn neighbour_query(macs: &[&str], incoming: &str, set: bool) -> Answer {
        let mut col = collected();
        for (i, mac) in macs.iter().enumerate() {
            col.neighbours.push(NeighbourRow {
                mac: Some((*mac).into()),
                ..neighbour("203.0.113.141", "eth1", 10 + i as u64)
            });
        }
        let t = linked_peer(col);
        let mut h = tcp("192.0.2.200", "203.0.113.141", 443)
            .untagged()
            .with_dscp(0)
            .with_ecn(0);
        h.src_mac = FieldValue::Known("00:00:5e:00:53:20".parse().unwrap());
        h.dst_mac = FieldValue::Known(incoming.parse().unwrap());
        let q = if set {
            Query::set(PacketSet::single(&t.arena(None), &h))
        } else {
            Query::path(&t, &h)
        };
        Executor::new(&t)
            .run(&q.with_ingress("r1", "eth0"))
            .unwrap()
    }

    const PEER: &str = "00:00:5e:00:53:4a";
    const OTHER: &str = "00:00:5e:00:53:4b";

    #[test]
    fn neighbour_resolution_on_a_path_to_the_peer_mac() {
        crate::cases::check!(
            neighbour_resolution_on_a_path_to_the_peer_mac_case,
            neighbour_resolution_on_a_path_to_another_mac,
            neighbour_resolution_on_a_set_to_the_peer_mac,
            neighbour_resolution_on_a_set_to_another_mac,
        );
    }

    fn neighbour_resolution_on_a_path_to_the_peer_mac_case() {
        check_incoming(false, PEER);
    }

    fn neighbour_resolution_on_a_path_to_another_mac() {
        check_incoming(false, OTHER);
    }

    fn neighbour_resolution_on_a_set_to_the_peer_mac() {
        check_incoming(true, PEER);
    }

    fn neighbour_resolution_on_a_set_to_another_mac() {
        check_incoming(true, OTHER);
    }

    fn check_incoming(set: bool, incoming: &str) {
        let check = |rows: &[&str]| neighbour_query(rows, incoming, set);
        assert!(matches!(
            check(&[PEER]).verdict(),
            Some(Verdict::Deliver(_))
        ));
        assert!(matches!(check(&[OTHER]).verdict(), Some(Verdict::Drop(_))));
        for rows in [&[][..], &["bad"][..]] {
            let a = check(rows);
            assert!(
                matches!(a.verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::IncompleteTable),
                "{incoming} {:?}",
                a.verdict()
            );
            let b = a.branches().next().unwrap();
            assert!(a.reply_for(&b).is_none());
            assert!(
                b.steps
                    .iter()
                    .all(|s| s.function.as_str() != "peer/handoff")
            );
            if !rows.is_empty() {
                assert!(b.steps.last().unwrap().provenance.contains(&row_span(
                    "r1",
                    "neighbours",
                    "b3",
                    10
                )));
            }
        }
    }

    #[test]
    fn neighbour_resolution_combines_equivalent_mac_spellings() {
        for mac in [PEER, "00-00-5e-00-53-4a", "00:00:5E:00:53:4A"] {
            for pair in [[PEER, mac], [mac, PEER]] {
                let a = neighbour_query(&pair, OTHER, false);
                assert!(
                    matches!(a.verdict(), Some(Verdict::Deliver(_))),
                    "{pair:?} {:?}",
                    a.verdict()
                );
                let b = a.branches().next().unwrap();
                assert!(matches!(
                    a.reply_for(&b),
                    Some(rsim_engine::ReplyResult::NotRun(_))
                ));
                let s = b
                    .steps
                    .iter()
                    .find(|s| s.reason.code == ReasonCode::Resolved)
                    .unwrap();
                for i in [10, 11] {
                    assert!(
                        s.provenance
                            .contains(&row_span("r1", "neighbours", "b3", i))
                    );
                }
            }
        }
        let a = neighbour_query(&[PEER, OTHER], OTHER, false);
        assert!(
            matches!(a.verdict(),Some(Verdict::Unknown(r)) if r.code == ReasonCode::AmbiguousOwner)
        );
    }

    #[test]
    fn an_active_blackhole_is_an_alternative_to_a_selected_gateway() {
        use rsim_core::VerdictKind;
        let config = br#"{"interfaces":{"ethernet":{"eth0":{"address":["192.0.2.193/27"]},"eth1":{"address":["203.0.113.129/25"]}}}}"#;
        for reverse in [false, true] {
            let mut col = default_via_eth1();
            let target = "198.51.100.1/32";
            let via = RouteRow {
                prefix: target.into(),
                active: Some(true),
                span: row_span("r1", "routes", "b1", 20),
                ..col.routes[0].clone()
            };
            let null = RouteRow {
                interface: None,
                kind: Some("blackhole".into()),
                active: Some(true),
                span: row_span("r1", "routes", "b1", 21),
                ..route(target, "static", "")
            };
            col.routes
                .extend(if reverse { [null, via] } else { [via, null] });
            let (t, _) = build_with(config, &col);
            let a = run(&t, "eth0", tcp("192.0.2.200", "198.51.100.1", 443));
            assert_eq!(
                a.single_summary(),
                Some(&Summary::DependsOnPath(BTreeSet::from([
                    VerdictKind::Exit,
                    VerdictKind::Drop
                ])))
            );
            assert_eq!(a.branch_count(), 2);
            let mut selected = BTreeSet::new();
            for branch in a.branches() {
                assert!(selected.insert(branch.verdict.kind()));
                assert_eq!(
                    branch.packets.project_original().copy_to(a.input.arena()),
                    a.input.project_original()
                );
                let step = branch.steps.last().unwrap();
                if branch.verdict == &exit("eth1") {
                    assert_eq!(step.function.as_str(), "r1/out/eth1");
                    assert!(
                        branch
                            .steps
                            .iter()
                            .any(|s| s.function.as_str() == "r1/nexthop"
                                && s.reason.detail.contains("203.0.113.140"))
                    );
                } else {
                    assert_eq!(branch.verdict.kind(), VerdictKind::Drop);
                    assert_eq!(code(branch.verdict), Some(ReasonCode::NullRoute));
                    assert_eq!(step.function.as_str(), "r1/route");
                }
            }
        }
    }

    #[test]
    fn conflicting_selected_rows_are_order_independent() {
        let config=br#"{"interfaces":{"ethernet":{"eth0":{"address":["192.0.2.193/27"]},"eth1":{"address":["203.0.113.129/25"]}}}}"#;
        for reverse in [false, true] {
            let mut col = default_via_eth1();
            let target = "198.51.100.1/32";
            let via = RouteRow {
                prefix: target.into(),
                active: Some(true),
                span: row_span("r1", "routes", "b1", 20),
                ..col.routes[0].clone()
            };
            let local = RouteRow {
                interface: None,
                active: Some(true),
                span: row_span("r1", "routes", "b1", 21),
                ..route(target, "local", "")
            };
            col.routes.push(via.clone());
            let query = |t: &Twin, dst: &str| run(t, "eth0", tcp("192.0.2.200", dst, 443));
            assert_eq!(
                query(&build_with(config, &col).0, "198.51.100.1").verdict(),
                Some(&exit("eth1"))
            );
            col.routes
                .insert(col.routes.len() - usize::from(!reverse), local.clone());
            let (t, _) = build_with(config, &col);
            assert_eq!(query(&t, "198.51.100.2").verdict(), Some(&exit("eth1")));
            let a = query(&t, "198.51.100.1");
            assert!(
                matches!(a.verdict(), Some(Verdict::Unknown(_))),
                "{reverse} {:?}",
                a.verdict()
            );
            assert!(a.replies.is_empty());
            let b = a.branches().next().unwrap();
            for row in [via, local] {
                assert!(b.steps.last().unwrap().provenance.contains(&row.span));
            }
        }
    }

    #[test]
    fn an_unread_allowed_ip_cannot_prove_a_wireguard_miss() {
        for (extra, unknown) in [
            (None, false),
            (Some(serde_json::json!("203.0.113.99/32")), false),
            (Some(serde_json::json!({})), true),
            (Some(serde_json::json!("bad")), true),
        ] {
            let mut cfg: serde_json::Value = serde_json::from_slice(CONFIG).unwrap();
            let mut ips = vec![serde_json::json!("198.51.100.0/26")];
            ips.extend(extra);
            let one = ips.len() == 1;
            cfg["interfaces"]["wireguard"]["wg0"]["peer"]["vpn"]["allowed-ips"] =
                serde_json::json!(ips);
            let t = build_covered(&serde_json::to_vec(&cfg).unwrap());
            let send = |src| run(&t, "eth0.10", tcp(src, "203.0.113.99", 443));
            assert_eq!(send("192.0.2.42").verdict(), Some(&exit("pppoe0")));
            let a = send("192.0.2.10");
            let b = a.branches().next().unwrap();
            if unknown {
                assert!(matches!(b.verdict, Verdict::Unknown(_)), "{:?}", b.verdict);
                let step = b.steps.last().unwrap();
                assert_eq!(step.function.as_str(), "r1/wireguard/wg0");
                let doc = read_json(&serde_json::to_vec(&cfg).unwrap()).unwrap();
                let bad = doc
                    .root
                    .at(&[
                        "interfaces",
                        "wireguard",
                        "wg0",
                        "peer",
                        "vpn",
                        "allowed-ips",
                    ])
                    .unwrap()
                    .children()
                    .get(1)
                    .unwrap();
                assert!(
                    step.provenance.contains(&rsim_core::SourceSpan::new(
                        "r1/config",
                        bad.first_line,
                        bad.last_line
                    )),
                    "{:?}",
                    step.provenance
                );
                assert_eq!(
                    step.reason.code,
                    ReasonCode::AmbiguousOwner,
                    "{:?}",
                    step.reason
                );
                assert!(step.reason.detail.contains("allowed IPs uncertain"));
            } else if one {
                assert_eq!(code(b.verdict), Some(ReasonCode::NoRoute));
            } else {
                assert_eq!(b.verdict, &exit("pppoe0"));
            }
        }
    }

    #[test]
    fn wireguard_encapsulation_preserves_each_inner_ecn_codepoint() {
        let (t, _) = build_from(&with_snat_port());
        let arena = t.arena(None);
        let mut sets = Vec::new();
        for ecn in [0, 1, 2, 3, 4] {
            let mut h = tcp("192.0.2.10", "203.0.113.99", 443)
                .with_dscp(0)
                .untagged();
            h.src_mac = FieldValue::Unknown;
            h.dst_mac = FieldValue::Unknown;
            h.ecn = if ecn == 4 {
                FieldValue::Unknown
            } else {
                FieldValue::Known(ecn)
            };
            let outer = if ecn == 3 {
                FieldValue::Known(2)
            } else {
                h.ecn
            };
            let a = run(&t, "eth0.10", h.clone());
            let b = a.branches().next().unwrap();
            let packet = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r1/wireguard/wg0")
                .unwrap()
                .output
                .witness()
                .unwrap()
                .current;
            assert_eq!(packet.inner.as_ref().unwrap().ecn, h.ecn);
            assert_eq!(packet.dscp, FieldValue::Known(0));
            assert_eq!(packet.ecn, outer);
            sets.push((PacketSet::single(&arena, &h), outer));
        }
        let input = sets
            .iter()
            .map(|(s, _)| s.clone())
            .reduce(|a, b| a.union(&b))
            .unwrap();
        let a = Executor::new(&t)
            .run(&Query::set(input.clone()).with_ingress("r1", "eth0.10"))
            .unwrap();
        let mut seen = input.empty();
        for b in a.branches() {
            let out = b
                .steps
                .iter()
                .find(|step| step.function.as_str() == "r1/wireguard/wg0")
                .unwrap_or_else(|| panic!("{:?}", b.verdict))
                .output
                .copy_to(&arena);
            for (s, ecn) in &sets {
                let hits = out.filter_original(s);
                if !hits.is_empty() {
                    assert_eq!(hits.ecn(), rsim_core::Uniform::Value(*ecn));
                    let pair = hits.witness().unwrap();
                    assert_eq!(pair.current.inner.unwrap().ecn, pair.original.ecn);
                    seen = seen.union(&hits.project_original());
                }
            }
        }
        assert_eq!(seen, input);
        let bypass = run(
            &t,
            "eth0.10",
            tcp("192.0.2.42", "203.0.113.99", 443).with_ecn(1),
        );
        assert_eq!(bypass.verdict(), Some(&exit("pppoe0")));
        let steps = &bypass.branches().next().unwrap().steps;
        assert!(
            !steps
                .iter()
                .any(|s| s.function.as_str() == "r1/wireguard/wg0")
        );
        let marking = |name| {
            steps
                .iter()
                .find(|s| s.function.as_str() == name)
                .unwrap()
                .output
                .witness()
                .unwrap()
                .current
                .ecn
        };
        assert_eq!(marking("r1/snat"), FieldValue::Known(1));
        assert_eq!(marking("r1/qos/pppoe0"), FieldValue::Unknown);
    }

    fn linked_peer(mut col: Collected) -> Twin {
        use rsim_functions::{DeviceDelivery, Ingress, Layer3HandOff, Meta, TagRules};

        let span = row_span("r1", "links", "b4", 0);
        col.links.push(rsim_ingest::collected::LinkRow {
            interface: "eth1".into(),
            mac: Some("00:00:5e:00:53:01".into()),
            admin_up: Some(true),
            oper_state: Some("UP".into()),
            parent: None,
            vlan: None,
            span: span.clone(),
        });
        let peer = FunctionId::new("peer/handoff");
        let peer_span = rsim_core::SourceSpan::line("peer/config", 1);
        let profile = vyos::profile();
        let low = vyos::lower(
            "r1",
            "r1/config".into(),
            &profile,
            &vyos::read(&read_json(CONFIG).unwrap()),
            &col,
            &[("eth1".into(), (peer.clone(), vec![span], None))].into(),
            &BTreeSet::new(),
            true,
        );
        let mut b = TwinBuilder::new();
        for f in low.functions {
            b.add_arc(f);
        }
        for e in low.edges {
            b.edge_interface(e);
        }
        b.add(Layer3HandOff {
            meta: Meta::new(peer, "peer", &profile).with_span(peer_span.clone()),
            macs: BTreeSet::from(["00:00:5e:00:53:4a".parse().unwrap()]),
            untagged: Some("peer/in/eth1".into()),
            tagged: Default::default(),
            stacked: Default::default(),
            tags: TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
            unknown_mac_reason: None,
            compiled: Default::default(),
        });
        b.add(Ingress {
            meta: Meta::new("peer/in/eth1", "peer", &profile).with_span(peer_span.clone()),
            interface: "eth1".into(),
            next: "peer/deliver".into(),
        });
        b.add(DeviceDelivery {
            meta: Meta::new("peer/deliver", "peer", &profile).with_span(peer_span),
        });
        b.build().unwrap()
    }

    #[test]
    fn destination_arp_cannot_replace_an_invalid_gateway() {
        let mut col = collected();
        for (addr, row) in [
            ("198.51.100.9", 10),
            ("198.51.100.10", 11),
            ("203.0.113.141", 12),
        ] {
            col.neighbours.push(NeighbourRow {
                mac: Some("00:00:5e:00:53:4a".into()),
                ..neighbour(addr, "eth1", row)
            });
        }
        for (i, (prefix, gateway, active)) in [
            ("198.51.100.9/32", Some("bad"), true),
            ("198.51.100.10/32", None, true),
            ("198.51.100.11/32", None, true),
            ("198.51.100.12/32", Some("203.0.113.141"), true),
            ("198.51.100.12/32", Some("bad"), false),
            ("198.51.100.13/32", Some("203.0.113.141"), true),
            ("198.51.100.13/32", Some("bad"), true),
        ]
        .into_iter()
        .enumerate()
        {
            col.routes.push(RouteRow {
                next_hop: gateway.map(Into::into),
                active: Some(active),
                kind: Some("forward".into()),
                span: row_span("r1", "routes", "b1", 20 + i as u64),
                ..route(prefix, "static", "eth1")
            });
        }
        col.routes.push(RouteRow {
            interface: None,
            next_hop: Some("198.51.100.9".into()),
            span: row_span("r1", "routes", "b1", 27),
            ..route("198.51.100.14/32", "bgp", "eth1")
        });
        let t = linked_peer(col);
        let query = |dst| run(&t, "eth0", tcp("192.0.2.200", dst, 443));
        for (dst, row, why) in [
            ("198.51.100.9", 20, "not an IP address"),
            ("198.51.100.13", 26, "not an IP address"),
            ("198.51.100.14", 20, "next hop not resolved"),
        ] {
            let a = query(dst);
            assert_eq!(a.branches().count(), 1);
            let branch = a.branches().next().unwrap();
            let last = branch.steps.last().unwrap();
            assert_eq!(last.function.as_str(), "r1/route");
            assert_eq!(last.outcome, Outcome::Unknown);
            assert_eq!(last.reason.code, ReasonCode::IncompleteTable);
            assert!(last.reason.detail.contains(why), "{:?}", last.reason);
            assert!(
                last.provenance
                    .contains(&row_span("r1", "routes", "b1", row))
            );
        }
        for (dst, neighbour) in [
            ("198.51.100.10", "198.51.100.10"),
            ("198.51.100.12", "203.0.113.141"),
            ("203.0.113.141", "203.0.113.141"),
        ] {
            let a = query(dst);
            assert_eq!(a.branches().count(), 1);
            assert!(step(&a, "r1/nexthop").0.starts_with(neighbour));
            assert_eq!(
                first(&a).1,
                Verdict::Deliver(Destination::Device("peer".into()))
            );
        }
        let a = query("198.51.100.11");
        let (detail, code, unknown) = step(&a, "r1/nexthop");
        assert!(unknown && detail.contains("ARP table"), "{detail}");
        assert_eq!(code, ReasonCode::IncompleteTable);
    }

    #[test]
    fn a_main_default_route_over_wireguard_is_not_an_edge() {
        let mut col = collected();
        col.routes[0] = RouteRow {
            next_hop: Some("198.51.100.1".into()),
            ..route("0.0.0.0/0", "static", "wg0")
        };
        let (t, _) = build_with(CONFIG, &col);
        let (path, v) = first(&run(&t, "eth0", tcp("192.0.2.200", "198.18.0.1", 443)));
        assert!(path.iter().any(|f| f == "r1/wireguard/wg0"), "{path:?}");
        assert!(!matches!(v, Verdict::Exit(_)), "{v:?}");
        let answer = run(&t, "eth0", tcp("192.0.2.200", "198.18.0.1", 443));
        assert_eq!(answer.branch_count(), 1);
        let b = answer.branches().next().unwrap();
        let wg = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "r1/wireguard/wg0")
            .unwrap();
        assert!(
            wg.reason
                .detail
                .contains("WireGuard wg0 peer vpn, endpoint 198.51.100.1 port 51820"),
            "{:?}",
            wg.reason
        );
        assert_eq!(code(&v), Some(ReasonCode::Nested), "{path:?} {v:?}");
        assert_eq!(
            b.steps.last().unwrap().function.as_str(),
            "r1/wireguard/wg0"
        );
    }

    /// The set answer of a set of destinations from `src` on `eth0.10`,
    /// with a check that the path query of a member of each part gives the
    /// result of the part.
    fn set_agrees_with_path(t: &Twin, src: &str, dsts: &[&str]) -> Answer {
        set_agrees_with_flags(t, src, dsts, None)
    }

    fn set_agrees_with_flags(t: &Twin, src: &str, dsts: &[&str], flags: Option<u8>) -> Answer {
        let arena = t.arena(None);
        let pfx = |s: &str| s.parse::<Prefix>().unwrap();
        let spec = SetSpec {
            src_ip: Some(vec![pfx(src)]),
            dst_ip: Some(dsts.iter().map(|d| pfx(d)).collect()),
            protocol: Some(vec![(PROTO_TCP, PROTO_TCP)]),
            src_port: Some(vec![(40000, 40000)]),
            dst_port: Some(vec![(443, 443)]),
            tcp_flags: flags.map(|f| vec![(f, f)]),
            ..SetSpec::default()
        };
        let ex = Executor::new(t);
        let set = ex
            .run(
                &Query::set(PacketSet::from_spec(&arena, &spec))
                    .with_ingress("r1", "eth0.10")
                    .without_reply(),
            )
            .unwrap();
        crate::assert_partition(&set, &PacketSet::from_spec(&arena, &spec));
        for p in &set.summary {
            let w = p.packets.witness().unwrap();
            let one = ex
                .run(
                    &Query::path(t, &w.original)
                        .with_ingress("r1", "eth0.10")
                        .without_reply(),
                )
                .unwrap();
            let one = one.single_summary().unwrap();
            assert_eq!(one.kind(), p.summary.kind(), "{:?}", w.original);
            if p.summary.kind() == Some(rsim_core::VerdictKind::Exit) {
                assert_eq!(one, &p.summary, "{:?}", w.original);
            }
        }
        set
    }

    #[test]
    fn set_mode_agrees_with_path_mode_on_an_exit() {
        let (t, _) = build();
        let set = set_agrees_with_path(&t, "192.0.2.30/32", &["203.0.113.0/26", "192.0.2.64/30"]);
        check_tcp_regions(&set, false);
    }

    fn check_tcp_regions(answer: &Answer, tunnel: bool) {
        use rsim_core::VerdictKind::*;
        // PSH, URG, ECE and CWR do not alter this profile's initial
        // SYN or loose ACK classification. All remaining classes drop.
        let flags = (0..=u8::MAX)
            .filter(|f| matches!(f & 0x17, 0x02 | 0x10))
            .map(|f| (f, f))
            .collect();
        let valid = PacketSet::from_spec(
            answer.input.arena(),
            &SetSpec {
                tcp_flags: Some(flags),
                ..SetSpec::default()
            },
        )
        .intersect(&answer.input);
        let region = |p: &str| {
            valid.intersect(&PacketSet::from_spec(
                answer.input.arena(),
                &SetSpec {
                    dst_ip: Some(vec![p.parse().unwrap()]),
                    ..SetSpec::default()
                },
            ))
        };
        let local = region("203.0.113.10/32");
        let internet = region("203.0.113.0/26").difference(&local);
        let invalid = answer.input.difference(&valid);
        let other = if tunnel {
            region("198.51.100.64/27")
        } else {
            region("192.0.2.64/30")
        };
        assert_eq!(internet.union(&other).union(&local), valid);
        let mut classified = answer.input.empty();
        for b in answer.branches() {
            let set = b.packets.project_original().copy_to(answer.input.arena());
            assert!(!set.is_empty() && classified.intersect(&set).is_empty());
            classified = classified.union(&set);
            let last = b.steps.last().unwrap();
            if set.is_subset(&invalid) {
                assert_eq!(b.verdict.kind(), Drop);
                assert_eq!(last.function.as_str(), "r1/session-lookup");
                assert_eq!(last.reason.code, ReasonCode::Denied);
            } else if set.is_subset(&local) || (!tunnel && set.is_subset(&region("192.0.2.65/32")))
            {
                assert_eq!(
                    *b.verdict,
                    Verdict::Deliver(Destination::Device("r1".into()))
                );
            } else if set.is_subset(&internet) {
                assert_eq!(*b.verdict, exit("pppoe0"));
                assert_eq!(last.function.as_str(), "r1/out/pppoe0");
                assert_eq!(
                    b.steps
                        .iter()
                        .any(|s| s.function.as_str() == "r1/wireguard/wg0"),
                    tunnel
                );
            } else {
                assert!(set.is_subset(&other), "{:?} {set:?}", last.reason);
                if tunnel {
                    assert_eq!(b.verdict.kind(), Unknown);
                    assert_eq!(last.function.as_str(), "r1/wireguard/wg0");
                    assert!(last.reason.detail.contains("endpoint"), "{:?}", last.reason);
                } else {
                    assert_eq!(b.verdict.kind(), Unknown, "{:?}", last.reason);
                    assert!(set.intersect(&region("192.0.2.65/32")).is_empty());
                    assert!(
                        b.steps
                            .iter()
                            .any(|s| s.reason.detail.contains("192.0.2.64/26"))
                    );
                }
            }
        }
        assert_eq!(classified, answer.input);
        for part in &answer.summary {
            for b in answer.branches() {
                let packets = b.packets.project_original().copy_to(answer.input.arena());
                if !packets
                    .intersect(&part.packets.copy_to(answer.input.arena()))
                    .is_empty()
                {
                    assert_eq!(part.summary.kind(), Some(b.verdict.kind()));
                }
            }
        }
    }

    #[test]
    fn set_mode_agrees_with_path_mode_through_the_tunnel() {
        for (config, port) in [
            (with_snat_port(), FieldValue::Known(40000)),
            (CONFIG.to_vec(), FieldValue::Unknown),
        ] {
            let (t, _) = build_from(&config);
            let set =
                set_agrees_with_path(&t, "192.0.2.10/32", &["203.0.113.0/26", "198.51.100.64/27"]);
            check_tcp_regions(&set, true);
            for b in set
                .branches()
                .filter(|b| matches!(b.verdict, Verdict::Exit(_)))
            {
                let h = b.packets.witness().unwrap().current;
                assert_eq!(h.inner.unwrap().src_port, port);
                if port == FieldValue::Known(40000) {
                    assert_eq!(h.src_port, FieldValue::Known(51821));
                }
            }
        }
    }

    #[test]
    fn a_missing_group_names_its_role_without_copying_invalid_members() {
        use serde_json::json;
        for (destination, fact) in [
            (
                json!({"group":{"port-group":"OFFICE"}}),
                "port group OFFICE",
            ),
            (json!({"port":"not-a-port-TEST-MARKER"}), "destination port"),
        ] {
            let config = edited(|v| {
                put(
                    v,
                    &[
                        "firewall",
                        "ipv4",
                        "name",
                        "GUEST-LAN",
                        "rule",
                        "10",
                        "destination",
                    ],
                    destination,
                );
            });
            let (t, _) = build_from(&config);
            let a = run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", 8123));
            let (detail, code, _) = step(&a, "r1/policy");
            assert_eq!(code, ReasonCode::MatchUnknown);
            assert!(
                detail.contains(&format!("rule members not known: {fact}")),
                "{detail}"
            );
            assert!(!detail.contains("TEST-MARKER"));
        }
    }

    #[test]
    fn an_empty_port_group_matches_nothing_and_a_missing_member_is_uncertain() {
        use serde_json::json;
        for (group, expected) in [
            (json!({"description": "empty"}), ReasonCode::Denied),
            (json!({"include": "empty"}), ReasonCode::Denied),
            (json!({"port": "8123"}), ReasonCode::Permitted),
            (json!({"include": "missing"}), ReasonCode::MatchUnknown),
            (json!({"port": "invalid"}), ReasonCode::MatchUnknown),
            (
                json!({"port": [{"bad": "value"}]}),
                ReasonCode::MatchUnknown,
            ),
        ] {
            let config = edited(|v| {
                put(
                    v,
                    &["firewall", "group", "port-group"],
                    json!({
                        "empty": {"description": "no members"}, "ports": group,
                    }),
                );
                put(
                    v,
                    &[
                        "firewall",
                        "ipv4",
                        "name",
                        "GUEST-LAN",
                        "rule",
                        "10",
                        "destination",
                    ],
                    json!({"group": {"port-group":"ports"}}),
                );
            });
            let (t, _) = build_from(&config);
            let a = run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", 8123));
            let (detail, code, _) = step(&a, "r1/policy");
            assert_eq!(code, expected, "{detail}");
            assert_eq!(
                first(&a).0.iter().any(|id| id == "r1/session-commit"),
                code == ReasonCode::Permitted
            );
        }
    }

    #[test]
    fn a_zone_with_the_interface_leaf_of_vyos_1_4_has_its_members() {
        use rsim_ingest::estate::{Input, assemble};
        use rsim_ingest::scenario::{Layer, SourcePatch, StanzaOp, Step};
        use serde_json::json;
        let config = json!({
            "interfaces":{"ethernet":{
                "eth0":{"address":["192.0.2.1/24","2001:db8:1::1/64"]},
                "eth1":{"address":["198.51.100.1/24","2001:db8:2::1/64"]}
            }},
            "firewall":{
                "ipv4":{"name":{
                    "A-B":{"default-action":"accept"},
                    "B-A":{"default-action":"drop"}
                }},
                "ipv6":{"name":{
                    "A6-B6":{"default-action":"drop"},
                    "B6-A6":{"default-action":"drop"}
                }},
                "zone":{
                    "A":{"default-action":"drop","interface":["eth0"],
                        "from":{"B":{"firewall":{"name":"B-A","ipv6-name":"B6-A6"}}}},
                    "B":{"default-action":"drop","interface":["eth1"],
                        "from":{"A":{"firewall":{"name":"A-B","ipv6-name":"A6-B6"}}}}
                }
            }
        });
        let inputs = vec![Input::Vyos {
            name: "r1".into(),
            file: "r1/config".into(),
            config: serde_json::to_vec_pretty(&config).unwrap(),
            collected: Collected::default(),
        }];
        let add = Layer::Source(SourcePatch::MergeSnippet {
            device: "r1".into(),
            section: "config".into(),
            text: json!({"firewall":{"ipv6":{"name":{"A6-B6":{"rule":{"10":{
                "action":"accept","icmpv6":{"type-name":"echo-request"}
            }}}}}}})
            .to_string(),
        });
        let undo = Layer::Source(SourcePatch::PatchStanza {
            device: "r1".into(),
            section: "config".into(),
            path: ["firewall", "ipv6", "name", "A6-B6", "rule"]
                .map(Step::new)
                .to_vec(),
            op: StanzaOp::Delete,
        });
        let check = |t: &Twin, open: bool| {
            let client = "192.0.2.10";
            let server = "198.51.100.20";
            let allowed = run(t, "eth0", tcp(client, server, 443));
            assert_eq!(step(&allowed, "r1/policy").1, ReasonCode::Permitted);
            let denied = run(t, "eth1", tcp(server, client, 443));
            assert_eq!(step(&denied, "r1/policy").1, ReasonCode::Denied);
            let src = "2001:db8:1::10";
            let dst = "2001:db8:2::10";
            let mut echo = Header::request(ip(src), ip(dst), rsim_core::PROTO_ICMPV6);
            echo.icmp_type = FieldValue::Known(128);
            echo.icmp_code = FieldValue::Known(0);
            let request = run(t, "eth0", echo);
            let gate = step(&request, "r1/policy");
            if open {
                assert_eq!(gate.1, ReasonCode::Permitted);
                assert!(request.branches().next().unwrap().steps.iter().any(|s| {
                    s.function.as_str() == "r1/policy"
                        && s.provenance
                            .iter()
                            .any(|p| p.file.starts_with("layer 1: merge-snippet r1/config"))
                }));
            } else {
                assert_eq!(gate.1, ReasonCode::Denied);
            }
            for h in [tcp(src, dst, 443), udp(src, dst, 53)] {
                assert_eq!(step(&run(t, "eth0", h), "r1/policy").1, ReasonCode::Denied);
            }
        };
        check(&assemble(inputs.clone()).builder.build().unwrap(), false);
        // The inverse deletes the complete stanza introduced by the merge.
        let edited: &[&str] = &["r1"];
        let unchanged: &[&str] = &[];
        for (layers, changed) in [
            (vec![], unchanged),
            (vec![add.clone()], edited),
            (vec![add.clone(), undo], unchanged),
            (vec![add], edited),
        ] {
            let (estate, held) = rsim_test_support::delta::held_scenario_with_changes(
                inputs.clone(),
                &Default::default(),
                &Default::default(),
                &layers,
                changed,
            )
            .unwrap();
            assert!(held.is_some());
            check(&estate.builder.build().unwrap(), layers.len() == 1);
        }
    }

    #[test]
    fn a_zone_interface_named_for_a_vrf_uses_the_zone_vrf_scope() {
        let config = super::edited(|v| {
            v["interfaces"]["ethernet"]["eth1"]["vrf"] = serde_json::json!("BLUE");
            v["vrf"]["name"]["BLUE"]["table"] = serde_json::json!("1000");
            for zone in v["firewall"]["zone"].as_object_mut().unwrap().values_mut() {
                if let Some(mut member) = zone.as_object_mut().unwrap().remove("member") {
                    zone["interface"] = member["interface"].take();
                }
            }
            v["firewall"]["zone"]["LAN"]["interface"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!("BLUE"));
        });
        let cfg = super::with_coverage(&config);
        let zone = cfg.zones.iter().find(|z| z.name == "LAN").unwrap();
        assert_eq!(zone.member_vrfs, ["BLUE"]);
        assert!(zone.members.iter().any(|i| i == "eth0.10"));
        assert!(!zone.members.iter().any(|i| i == "BLUE"));
    }

    #[test]
    fn a_zone_wildcard_selects_subinterfaces_and_an_overlap_is_uncertain() {
        let config = edited(|v| {
            put(
                v,
                &["firewall", "zone", "LAN", "member", "interface"],
                serde_json::json!(["eth0", "eth0.10*"]),
            );
        });
        let (t, _) = build_from(&config);
        let a = run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", 22));
        assert_eq!(step(&a, "r1/policy").1, ReasonCode::Denied);
        let config = edited(|v| {
            put(
                v,
                &["firewall", "zone", "LAN", "member", "interface"],
                serde_json::json!(["eth0", "eth0.10", "eth1*"]),
            );
            put(
                v,
                &["firewall", "zone", "WAN", "member", "interface"],
                serde_json::json!(["pppoe0", "wg0", "eth1"]),
            );
        });
        let (t, _) = build_from(&config);
        let a = run(&t, "eth0.110", tcp("192.0.2.70", "203.0.113.130", 443));
        assert!(step(&a, "r1/zone-dst").2);
        let a = run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", 8123));
        assert_eq!(step(&a, "r1/policy").1, ReasonCode::Permitted);
    }

    #[test]
    fn a_fixed_dnat_port_translates_only_the_matching_packets() {
        let config = edited(|v| {
            put(
                v,
                &["nat", "destination", "rule", "20"],
                serde_json::json!({
                    "protocol": "tcp", "destination": {"port":"443"},
                    "inbound-interface":{"name":"!eth0.110"},
                    "translation":{"address":"192.0.2.50","port":"8443"}
                }),
            );
        });
        let (t, _) = build_from(&config);
        for (iface, packet, translated) in [
            ("pppoe0", tcp("203.0.113.99", "203.0.113.10", 443), true),
            ("pppoe0", tcp("203.0.113.99", "203.0.113.10", 80), false),
            ("pppoe0", udp("203.0.113.99", "203.0.113.10", 53), false),
            ("eth0.110", tcp("192.0.2.70", "203.0.113.10", 443), false),
        ] {
            let answer = run(&t, iface, packet.clone());
            let branch = answer.branches().next().unwrap();
            let dnat = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r1/dnat")
                .unwrap();
            let output = dnat.output.witness().unwrap().current;
            if translated {
                assert_eq!(dnat.reason.code, ReasonCode::Translated);
                assert_eq!(output.dst_ip, FieldValue::Known(ip("192.0.2.50")));
                assert_eq!(output.dst_port, FieldValue::Known(8443));
            } else {
                assert_eq!(dnat.reason.code, ReasonCode::NotTranslated);
                assert_eq!(output.dst_ip, packet.dst_ip);
                assert_eq!(output.dst_port, packet.dst_port);
            }
        }
    }

    #[test]
    fn a_dnat_port_range_is_uncertain_only_for_matching_packets() {
        let config = edited(|v| {
            put(
                v,
                &["nat", "destination", "rule", "20"],
                serde_json::json!({
                    "protocol": "tcp", "destination": {"port":"443"},
                    "translation":{"address":"192.0.2.50","port":"8443-8444"}
                }),
            );
        });
        let (t, _) = build_from(&config);
        for (port, expected) in [
            (443, ReasonCode::UnhandledStanza),
            (80, ReasonCode::NotTranslated),
        ] {
            let a = run(&t, "pppoe0", tcp("203.0.113.99", "203.0.113.10", port));
            assert_eq!(step(&a, "r1/dnat").1, expected);
        }
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn a_dnat_prefix_with_a_port_uses_the_collected_vyos_generator() {
        use rsim_store::{
            Class, DeviceUpdate, Format, HaSetting, Keys, SectionEntry, SectionStatus, Store,
        };
        use rsim_test_support::fixture_store::random;
        use serde_json::json;
        let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("vyos-prefix-{}", u64::from_le_bytes(random())));
        let store = Store::open(&dir, Keys::new(random(), random())).unwrap();
        for (i, (version, criterion, target, fixed_port)) in [
            ("1.5.0", None, "10.0.0.0/24", false),
            ("1.4.0", None, "10.0.0.0/24", false),
            ("1.5.0", Some("192.0.2.0/24"), "10.0.0.0/24", true),
            ("1.5.0", Some("192.0.2.0/25"), "10.0.0.0/24", true),
            ("1.5.0", Some("192.0.2.10"), "10.0.0.0/24", true),
            ("1.5.0", None, "10.0.0.10", true),
            ("1.5-rolling", None, "10.0.0.0/24", true),
        ]
        .into_iter()
        .enumerate()
        {
            let mut cfg = json!({
                "interfaces":{"ethernet":{
                    "eth0":{"address":["192.0.2.1/24"]},
                    "eth1":{"address":["10.0.0.10/24"]}
                }},
                "nat":{
                    "destination":{"rule":{"20":{
                        "inbound-interface":{"name":"eth0"}, "protocol":"tcp",
                        "destination":{"port":"8080"}, "translation":{"address":target,"port":"80"}
                    }}},
                    "source":{"rule":{"10":{
                        "outbound-interface":{"name":"eth0"}, "protocol":"tcp",
                        "translation":{"address":"198.51.100.0/24","port":"44444"}
                    }}}
                }
            });
            if let Some(address) = criterion {
                cfg["nat"]["destination"]["rule"]["20"]["destination"]["address"] = json!(address);
            }
            let time = (i as u64 + 1) * 1000;
            let put = |name: &str, data: &[u8], class, format| {
                let blob = store.put_blob(data).unwrap();
                SectionEntry {
                    name: name.into(),
                    command: name.into(),
                    class,
                    format,
                    blob: Some(blob),
                    change_hash: Some(blob),
                    status: SectionStatus::Fresh,
                    collected_at: Some(time),
                }
            };
            let sections = vec![
                put(
                    "config",
                    &serde_json::to_vec_pretty(&cfg).unwrap(),
                    Class::Configuration,
                    Format::Json,
                ),
                put(
                    "version",
                    format!("Version: VyOS {version}\n").as_bytes(),
                    Class::Observation,
                    Format::Text,
                ),
            ];
            let mut writer = store.begin(time).unwrap();
            writer
                .add(DeviceUpdate {
                    device: "r1".into(),
                    vendor: "vyos".into(),
                    collected_at: time,
                    sections,
                    tables: Default::default(),
                    management_address: None,
                    ssh_host_key: None,
                    other_names: vec![],
                    ha: HaSetting::None,
                })
                .unwrap();
            writer.prepare().unwrap().unwrap().publish().unwrap();
            let e = rsim_ingest::estate::build(&store, &store.latest().unwrap().unwrap()).unwrap();
            let t = e.builder.build().unwrap();
            let request = run(&t, "eth0", tcp("192.0.2.20", "192.0.2.10", 8080));
            let b = request.branches().next().unwrap();
            let step = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r1/dnat")
                .unwrap();
            let pair = step.output.witness().unwrap();
            assert_eq!(pair.original.dst_ip, FieldValue::Known(ip("192.0.2.10")));
            assert_eq!(pair.original.dst_port, FieldValue::Known(8080));
            let mapped = pair.current;
            assert_eq!(mapped.src_ip, pair.original.src_ip);
            assert_eq!(mapped.src_port, pair.original.src_port);
            assert_eq!(mapped.dst_ip, FieldValue::Known(ip("10.0.0.10")));
            assert_eq!(
                mapped.dst_port,
                FieldValue::Known(if fixed_port { 80 } else { 8080 }),
                "{version}"
            );
            assert_eq!(
                b.verdict,
                &Verdict::Deliver(Destination::Device("r1".into()))
            );
            let back = reply_of(&request)
                .branches()
                .next()
                .unwrap()
                .packets
                .witness()
                .unwrap()
                .current;
            assert_eq!(back.src_ip, FieldValue::Known(ip("192.0.2.10")));
            assert_eq!(back.src_port, FieldValue::Known(8080));
            assert_eq!(back.dst_ip, pair.original.src_ip);
            assert_eq!(back.dst_port, pair.original.src_port);
            if !fixed_port {
                assert!(
                    step.provenance
                        .iter()
                        .any(|s| s.file.starts_with("r1/version@"))
                );
            }
            let other = run(&t, "eth0", udp("192.0.2.20", "192.0.2.10", 8080));
            assert_eq!(dnat_dst(&other), FieldValue::Known(ip("192.0.2.10")));
            let out = run(&t, "eth1", tcp("10.0.0.20", "192.0.2.20", 443));
            let snat = out
                .branches()
                .next()
                .unwrap()
                .steps
                .into_iter()
                .find(|s| s.function.as_str() == "r1/snat")
                .unwrap()
                .output
                .witness()
                .unwrap()
                .current;
            assert_eq!(snat.src_ip, FieldValue::Known(ip("198.51.100.20")));
            assert_eq!(
                snat.src_port,
                if version == "1.5-rolling" {
                    FieldValue::Known(44444)
                } else {
                    FieldValue::Unknown
                }
            );
        }
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_dnat_prefix_keeps_the_host_bits() {
        let config = edited(|v| {
            put(
                v,
                &["nat", "destination", "rule", "20"],
                serde_json::json!({
                    "destination": {"address":"203.0.113.0/26"},
                    "inbound-interface":{"name":"pppoe0"},
                    "translation":{"address":"192.0.2.0/26"}
                }),
            );
        });
        let (t, _) = build_from(&config);
        let a = run(&t, "pppoe0", tcp("198.51.100.1", "203.0.113.10", 443));
        assert_eq!(a.branches().count(), 1);
        assert_eq!(dnat_dst(&a), FieldValue::Known(ip("192.0.2.10")));
        let outside = run(&t, "pppoe0", tcp("198.51.100.1", "203.0.113.64", 443));
        assert_eq!(dnat_dst(&outside), FieldValue::Known(ip("203.0.113.64")));
    }

    #[test]
    fn icmpv6_type_names_bound_the_firewall_rule_with_or_without_a_protocol() {
        use rsim_ingest::estate::{Input, assemble};
        use serde_json::json;
        let src = "2001:db8:1::10";
        let dst = "2001:db8:2::10";
        for protocol in [None, Some("ipv6-icmp"), Some("icmpv6")] {
            for (name, expected) in [
                ("nd-neighbor-solicit", ReasonCode::Denied),
                ("echo-request", ReasonCode::Permitted),
                ("unrecognised", ReasonCode::UnhandledStanza),
            ] {
                let mut rule = json!({"action":"accept", "icmpv6":{"type-name":name}});
                if let Some(p) = protocol {
                    rule["protocol"] = json!(p);
                }
                let config = json!({
                    "interfaces":{"ethernet":{
                        "eth0":{"address":["2001:db8:1::1/64"]},
                        "eth1":{"address":["2001:db8:2::1/64"]}
                    }},
                    "firewall":{
                        "ipv6":{"name":{"A6-B6":{"default-action":"drop","rule":{"10":rule}}}},
                        "zone":{
                            "A":{"default-action":"drop","member":{"interface":["eth0"]}},
                            "B":{"default-action":"drop","member":{"interface":["eth1"]},
                                "from":{"A":{"firewall":{"ipv6-name":"A6-B6"}}}}
                        }
                    }
                });
                let estate = assemble(vec![Input::Vyos {
                    name: "r1".into(),
                    file: "r1/config".into(),
                    config: serde_json::to_vec_pretty(&config).unwrap(),
                    collected: Collected::default(),
                }]);
                let t = estate.builder.build().unwrap();
                for h in [tcp(src, dst, 443), udp(src, dst, 53)] {
                    let a = run(&t, "eth0", h);
                    assert_eq!(step(&a, "r1/policy").1, ReasonCode::Denied);
                    assert!(matches!(a.verdict(), Some(Verdict::Drop(_))));
                }
                let mut h = Header::request(ip(src), ip(dst), rsim_core::PROTO_ICMPV6);
                h.icmp_type = FieldValue::Known(128);
                h.icmp_code = FieldValue::Known(0);
                let a = run(&t, "eth0", h);
                assert_eq!(step(&a, "r1/policy").1, expected, "{protocol:?} {name}");
            }
        }
    }

    #[test]
    fn an_icmp_type_name_is_a_policy_route_option_but_has_no_nat_syntax() {
        use rsim_ingest::{State, route_tables::RouteTables};
        use serde_json::json;
        let config = edited(|v| {
            v["policy"]["route"]["PBR-LAN"]["rule"]["5"] =
                json!({"icmp":{"type-name":"echo-request"},"set":{"table":"100"}});
            for side in ["source", "destination"] {
                v["nat"][side]["rule"]["5"] = json!({
                    "protocol":"tcp", "icmp":{"type-name":"echo-request"},
                    "destination":{"port":"8080"}, "translation":{"address":"192.0.2.50"}
                });
            }
        });
        let doc = read_json(&config).unwrap();
        let table = vyos::table(&RouteTables::uniform(true, vyos::dynamic_vrfs(&doc)));
        assert_eq!(
            table.state(&[
                "policy",
                "route",
                "PBR-LAN",
                "rule",
                "5",
                "icmp",
                "type-name"
            ]),
            State::Handled
        );
        for side in ["source", "destination"] {
            assert_eq!(
                table.state(&["nat", side, "rule", "5", "icmp", "type-name"]),
                State::Unhandled
            );
        }
        let cfg = super::with_coverage(&config);
        for rule in [&cfg.source_nat[0], &cfg.destination_nat[0]] {
            assert_eq!(rule.unhandled, ["icmp"]);
            assert!(rule.matches.icmp_type_name.is_none());
        }
        let t = build_covered(&config);
        let src = "192.0.2.30";
        let dst = "203.0.113.99";
        let mut h = Header::request(ip(src), ip(dst), rsim_core::PROTO_ICMP);
        h.icmp_type = FieldValue::Known(8);
        h.icmp_code = FieldValue::Known(0);
        let echo = run(&t, "eth0.10", h);
        assert!(first(&echo).0.iter().any(|id| id == "r1/route-table-100"));
        let unrelated = run(&t, "eth0.10", tcp(src, dst, 443));
        assert_eq!(unrelated.verdict(), Some(&exit("pppoe0")));
        let unsupported = run(&t, "eth0.10", tcp(src, dst, 8080));
        assert_eq!(step(&unsupported, "r1/dnat").1, ReasonCode::UnhandledStanza);
    }

    #[test]
    fn the_icmp_type_name_selects_only_the_named_type() {
        let config = edited(|v| {
            v["firewall"]["global-options"]["state-policy"]
                .as_object_mut()
                .unwrap()
                .remove("invalid");
            put(
                v,
                &[
                    "firewall",
                    "ipv4",
                    "name",
                    "GUEST-LAN",
                    "rule",
                    "20",
                    "icmp",
                ],
                serde_json::json!({"type-name":"echo-request"}),
            );
        });
        let (t, _) = build_from(&config);
        for (ty, expected) in [(8, ReasonCode::Permitted), (0, ReasonCode::Denied)] {
            let mut h = Header::request(ip("192.0.2.70"), ip("192.0.2.51"), rsim_core::PROTO_ICMP);
            h.icmp_type = FieldValue::Known(ty);
            h.icmp_code = FieldValue::Known(0);
            let a = run(&t, "eth0.110", h);
            assert_eq!(step(&a, "r1/policy").1, expected);
        }
    }

    #[test]
    fn masquerade_uses_the_unique_primary_on_the_gateway_subnet() {
        let mut col = collected();
        let mut row = route("198.18.0.0/15", "static", "eth1");
        row.next_hop = Some("198.51.100.254".into());
        col.routes.push(row);
        col.routes
            .push(route("198.51.100.0/24", "connected", "eth1"));
        for addresses in [
            ["203.0.113.129/25", "198.51.100.1/24"],
            ["198.51.100.1/24", "203.0.113.129/25"],
        ] {
            let config = edited(|v| {
                put(
                    v,
                    &["interfaces", "ethernet", "eth1", "address"],
                    serde_json::json!(addresses),
                );
                put(
                    v,
                    &["nat", "source", "rule", "100", "outbound-interface", "name"],
                    serde_json::json!("eth1"),
                );
            });
            let (t, _) = build_with(&config, &col);
            let a = run(&t, "eth0.10", tcp("192.0.2.30", "198.18.0.10", 443));
            let b = a.branches().next().unwrap();
            let snat = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r1/snat")
                .unwrap();
            assert_eq!(
                snat.output.witness().unwrap().current.src_ip,
                FieldValue::Known(ip("198.51.100.1"))
            );
        }
    }

    #[test]
    fn an_unread_port_bounds_only_the_matching_zone_rule() {
        let config = edited(|v| {
            v["firewall"]["ipv4"]["name"]["GUEST-LAN"]["rule"]["10"]["destination"]["port"] =
                serde_json::json!({"value": "8123"});
        });
        let t = build_covered(&config);
        let guest = |t: &Twin, port| run(t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", port));
        let a = guest(&t, 22);
        assert!(
            matches!(a.verdict(), Some(Verdict::Unknown(_))),
            "{:?}",
            a.verdict()
        );
        assert!(step(&a, "r1/policy").2);
        let doc = read_json(&config).unwrap();
        let port = doc
            .root
            .at(&[
                "firewall",
                "ipv4",
                "name",
                "GUEST-LAN",
                "rule",
                "10",
                "destination",
                "port",
            ])
            .unwrap();
        let policy = a.branches().next().unwrap().steps.last().copied().unwrap();
        assert!(
            policy
                .provenance
                .iter()
                .any(|s| s.first_line <= port.first_line && s.last_line >= port.last_line)
        );
        let tables =
            rsim_ingest::route_tables::RouteTables::uniform(true, vyos::dynamic_vrfs(&doc));
        let cov = rsim_ingest::classify(&doc, &vyos::table(&tables));
        assert!(
            cov.at
                .iter()
                .any(|(_, _, path)| path.ends_with("destination/port/value"))
        );
        let cfg = vyos::read(&doc);
        let rule = &cfg
            .rule_set(vyos::config::Family::V4, "GUEST-LAN")
            .unwrap()
            .rules[0];
        assert_eq!(rule.number, 10);
        assert_eq!(rule.unhandled, ["destination port"]);
        for (iface, packet) in [
            ("pppoe0", tcp("203.0.113.99", "192.0.2.50", 22)),
            ("eth0.110", udp("192.0.2.70", "192.0.2.50", 22)),
            ("eth0.110", tcp("192.0.2.70", "192.0.2.51", 22)),
        ] {
            assert_eq!(
                code(&first(&run(&t, iface, packet)).1),
                Some(ReasonCode::Denied)
            );
        }
        let t = build_covered(CONFIG);
        assert_eq!(code(&first(&guest(&t, 22)).1), Some(ReasonCode::Denied));
        assert_eq!(code(&first(&guest(&t, 8123)).1), Some(ReasonCode::NoLink));
        let unrestricted = edited(|v| {
            v["firewall"]["ipv4"]["name"]["GUEST-LAN"]["rule"]["10"]["destination"]
                .as_object_mut()
                .unwrap()
                .remove("port");
        });
        assert_eq!(
            code(&first(&guest(&build_covered(&unrestricted), 22)).1),
            Some(ReasonCode::NoLink)
        );
    }

    #[test]
    fn the_zone_policy_permits_denies_and_bounds_an_unhandled_rule() {
        let (t, _) = build();
        // GUEST to LAN: rule 10 permits port 8123.
        let (path, v) = first(&run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", 8123)));
        assert!(path.contains(&"r1/out/eth0.10".to_string()), "{path:?}");
        assert_eq!(code(&v), Some(ReasonCode::NoLink));
        // Port 22: no rule, the default drops it.
        let (_, v) = first(&run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", 22)));
        assert_eq!(code(&v), Some(ReasonCode::Denied), "{v:?}");
        // Port 9999: rule 30 has an option with no handler, so the result
        // is unknown.
        let (_, v) = first(&run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", 9999)));
        assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
        // WAN to LAN: denied.
        let (_, v) = first(&run(&t, "pppoe0", tcp("203.0.113.99", "192.0.2.50", 8123)));
        assert_eq!(code(&v), Some(ReasonCode::Denied), "{v:?}");
    }

    #[test]
    fn traffic_to_the_router_passes_the_local_zone_policy() {
        let (t, _) = build();
        let (path, v) = first(&run(&t, "eth0.110", udp("192.0.2.70", "192.0.2.65", 53)));
        assert!(path.contains(&"r1/policy-local".to_string()), "{path:?}");
        assert_eq!(v, Verdict::Deliver(Destination::Device("r1".into())));
        let (_, v) = first(&run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.65", 22)));
        assert_eq!(code(&v), Some(ReasonCode::Denied), "{v:?}");
    }

    #[test]
    fn the_source_nat_does_not_translate_the_reply_of_the_router() {
        let config = edited(|v| {
            v["firewall"].as_object_mut().unwrap().remove("zone");
        });
        let (t, _) = build_from(&config);
        let a = run(&t, "pppoe0", tcp("203.0.113.99", "203.0.113.10", 443));
        let (_, v) = first(&a);
        assert_eq!(v, Verdict::Deliver(Destination::Device("r1".into())));
        assert_eq!(a.replies.len(), 1);
        let rsim_engine::ReplyResult::Ran(r) = &a.replies[0].result else {
            panic!("{:?}", a.replies[0].result)
        };
        let b = r.branches().next().unwrap();
        let reason = |f: &str| {
            b.steps
                .iter()
                .find(|s| s.function.as_str() == f)
                .map(|s| (s.reason.code, s.reason.detail.clone()))
        };
        assert_eq!(
            reason("r1/snat"),
            Some((
                ReasonCode::NotTranslated,
                "reply of the device, source NAT r1:nat:source".to_string()
            )),
            "{:?}",
            b.steps
        );
        assert_eq!(
            reason("r1/session-commit"),
            Some((
                ReasonCode::Passed,
                "reply of the device, no session".to_string()
            ))
        );
    }

    /// The reply of the first branch of `a`.
    fn reply_of(a: &Answer) -> &Answer {
        assert_eq!(a.replies.len(), 1);
        match &a.replies[0].result {
            rsim_engine::ReplyResult::Ran(r) => r,
            r => panic!("{r:?}"),
        }
    }

    /// The reason code and text of the step of the function `f` on the
    /// first branch of `a`.
    fn reason_at(a: &Answer, f: &str) -> (ReasonCode, String) {
        let b = &a.branches().next().unwrap();
        let s = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == f)
            .unwrap_or_else(|| panic!("{f} not in {:?}", b.steps));
        (s.reason.code, s.reason.detail.clone())
    }

    /// The answer of a packet from the internet to the WireGuard port of
    /// the address of pppoe0, on the config with the change `f`.
    fn to_the_router(f: impl FnOnce(&mut serde_json::Value)) -> Answer {
        let (t, _) = build_from(&edited(f));
        let a = run(&t, "pppoe0", udp("203.0.113.99", "203.0.113.10", 51820));
        let (_, v) = first(&a);
        assert_eq!(v, Verdict::Deliver(Destination::Device("r1".into())));
        a
    }

    fn no_state_policy(v: &mut serde_json::Value) {
        v["firewall"]["global-options"]
            .as_object_mut()
            .unwrap()
            .remove("state-policy");
    }

    #[test]
    fn the_reply_of_the_router_takes_the_output_zone_policy_and_not_the_forward_policy() {
        let a = to_the_router(|_| {});
        let r = reply_of(&a);
        let (path, v) = first(r);
        assert!(path.contains(&"r1/local-out".to_string()), "{path:?}");
        assert!(!path.contains(&"r1/policy".to_string()), "{path:?}");
        assert_eq!(
            reason_at(r, "r1/policy-out"),
            (
                ReasonCode::SessionMatched,
                "policy r1:firewall:zone:output, reply of the device passes".to_string()
            )
        );
        assert_eq!(v, exit("pppoe0"));
    }

    #[test]
    fn with_no_state_policy_the_rule_set_from_the_local_zone_decides_the_reply_of_the_router() {
        let a = to_the_router(|v| {
            no_state_policy(v);
            put(
                v,
                &["firewall", "ipv4", "name", "LOCAL-WAN", "default-action"],
                serde_json::json!("drop"),
            );
        });
        let (path, v) = first(reply_of(&a));
        assert_eq!(path.last().map(String::as_str), Some("r1/policy-out"));
        assert_eq!(code(&v), Some(ReasonCode::Denied), "{v:?}");
    }

    #[test]
    fn a_rule_from_the_local_zone_with_a_negated_inbound_interface_applies_to_the_reply_of_the_router()
     {
        for (inbound, denied) in [("!eth0", true), ("eth0", false)] {
            let a = to_the_router(|v| {
                no_state_policy(v);
                put(
                    v,
                    &["firewall", "ipv4", "name", "LOCAL-WAN", "rule", "1"],
                    serde_json::json!({"action": "drop", "inbound-interface": {"name": inbound}}),
                );
            });
            let (path, v) = first(reply_of(&a));
            if denied {
                assert_eq!(path.last().map(String::as_str), Some("r1/policy-out"));
                assert_eq!(code(&v), Some(ReasonCode::Denied), "{inbound}: {v:?}");
            } else {
                assert_eq!(v, exit("pppoe0"), "{inbound}");
            }
        }
    }

    #[test]
    fn the_global_output_filter_applies_to_the_reply_of_the_router_after_the_state_policy() {
        let drop_all = |v: &mut serde_json::Value| {
            put(
                v,
                &["firewall", "ipv4", "output", "filter", "default-action"],
                serde_json::json!("drop"),
            )
        };
        let a = to_the_router(drop_all);
        let r = reply_of(&a);
        assert_eq!(
            reason_at(r, "r1/filter-out"),
            (
                ReasonCode::SessionMatched,
                "policy r1:firewall:output, reply of the device passes".to_string()
            )
        );
        assert_eq!(first(r).1, exit("pppoe0"));
        let a = to_the_router(|v| {
            no_state_policy(v);
            drop_all(v);
        });
        let (path, v) = first(reply_of(&a));
        assert_eq!(path.last().map(String::as_str), Some("r1/filter-out"));
        assert_eq!(code(&v), Some(ReasonCode::Denied), "{v:?}");
    }

    #[test]
    fn adding_prefix_dnat_after_a_vyos_pool_restores_each_reply_through_both_routers() {
        use rsim_ingest::collected::LinkRow;
        use rsim_ingest::estate::{Input, assemble};
        use rsim_ingest::links::Neighbour;
        use rsim_ingest::scenario::{Layer, SourcePatch, StanzaOp, Step};
        use serde_json::json;
        let public = "203.0.113.10";
        let client = "203.0.113.99";
        let edge = json!({
            "system":{"host-name":"r1"},
            "interfaces":{"ethernet":{
                "eth0":{"address":["203.0.113.10/24"]},
                "eth1":{"address":["10.0.0.1/30"]}
            }},
            "protocols":{"static":{"route":{"198.51.100.0/24":{"next-hop":{"10.0.0.2":{}}}}}},
            "nat":{"destination":{"rule":{"20":{
                "inbound-interface":{"name":"eth0"}, "protocol":"udp",
                "destination":{"address":public,"port":"53"},
                "translation":{"address":"198.51.100.10-198.51.100.11"}
            }}}}
        });
        let backend = json!({
            "system":{"host-name":"r2"},
            "interfaces":{
                "ethernet":{"eth0":{"address":["10.0.0.2/30"]}},
                "dummy":{"dum0":{"address":["192.0.2.10/32","192.0.2.11/32"]}}
            },
            "protocols":{"static":{"route":{"203.0.113.0/24":{"next-hop":{"10.0.0.1":{}}}}}}
        });
        let mut inputs = Vec::new();
        let r1 = ("r1", "eth1", "10.0.0.1", "00:00:5e:00:53:01");
        let r2 = ("r2", "eth0", "10.0.0.2", "00:00:5e:00:53:02");
        for ((name, port, _, mac), (peer, remote, gateway, far_mac), config) in
            [(r1, r2, edge), (r2, r1, backend)]
        {
            let mut observed = Collected::default();
            observed.links.push(LinkRow {
                interface: port.into(),
                mac: Some(mac.into()),
                admin_up: Some(true),
                oper_state: Some("UP".into()),
                parent: None,
                vlan: None,
                span: row_span(name, "links", "a", 0),
            });
            observed.lldp = Some(Ok(vec![Neighbour {
                port: port.into(),
                name: Some(peer.into()),
                remote_port: Some(remote.into()),
                chassis: None,
                port_mac: None,
                span: row_span(name, "lldp", "b", 0),
            }]));
            observed.neighbours.push(NeighbourRow {
                interface: port.into(),
                ip: gateway.into(),
                mac: Some(far_mac.into()),
                state: Some("REACHABLE".into()),
                span: row_span(name, "neighbours", "c", 0),
            });
            if name == "r1" {
                observed.neighbours.push(neighbour(client, "eth0", 1));
            }
            inputs.push(Input::Vyos {
                name: name.into(),
                file: format!("{name}/config"),
                config: serde_json::to_vec_pretty(&config).unwrap(),
                collected: observed,
            });
        }
        let add = Layer::Source(SourcePatch::MergeSnippet {
            device: "r2".into(),
            section: "config".into(),
            text: json!({"nat":{"destination":{"rule":{"20":{
                "inbound-interface":{"name":"eth0"},
                "destination":{"address":"198.51.100.0/24"},
                "translation":{"address":"192.0.2.0/24"}
            }}}}})
            .to_string(),
        });
        let undo = Layer::Source(SourcePatch::PatchStanza {
            device: "r2".into(),
            section: "config".into(),
            path: vec![Step::new("nat")],
            op: StanzaOp::Delete,
        });
        let snapshot = assemble(inputs.clone()).builder.build().unwrap();
        let query = |t: &Twin, port| run(t, "eth0", udp(client, public, port));
        let base = first(&query(&snapshot, 53));
        assert_eq!(code(&base.1), Some(ReasonCode::NoRoute), "{base:?}");
        let independent = first(&query(&snapshot, 54));
        assert_eq!(
            independent.1,
            Verdict::Deliver(Destination::Device("r1".into()))
        );
        // The inverse deletes the complete stanza introduced by the merge.
        let edited: &[&str] = &["r2"];
        let unchanged: &[&str] = &[];
        for (layers, changed) in [
            (vec![], unchanged),
            (vec![add.clone()], edited),
            (vec![add.clone(), undo], unchanged),
            (vec![add], edited),
        ] {
            let (estate, held) = rsim_test_support::delta::held_scenario_with_changes(
                inputs.clone(),
                &Default::default(),
                &Default::default(),
                &layers,
                changed,
            )
            .unwrap();
            assert!(held.is_some());
            let twin = estate.builder.build().unwrap();
            assert_eq!(first(&query(&twin, 54)), independent);
            let a = query(&twin, 53);
            if layers.len() != 1 {
                assert_eq!(first(&a), base);
                continue;
            }
            let (path, result) = first(&a);
            assert_eq!(
                result,
                Verdict::Deliver(Destination::Device("r2".into())),
                "{path:?}"
            );
            let branch = a.branches().next().unwrap();
            let dnat = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r2/dnat")
                .unwrap();
            assert!(
                dnat.provenance
                    .iter()
                    .any(|s| s.file.starts_with("layer 1: merge-snippet r2/config"))
            );
            let reply = reply_of(&a);
            let back = reply.branches().next().unwrap();
            let intermediate = back
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r2/snat")
                .unwrap();
            for host in [10, 11] {
                assert!(dnat.output.intersects_prefix(
                    rsim_core::AddrField::Dst,
                    &format!("192.0.2.{host}/32").parse().unwrap()
                ));
                assert!(intermediate.output.intersects_prefix(
                    rsim_core::AddrField::Src,
                    &format!("198.51.100.{host}/32").parse().unwrap()
                ));
            }
            let restored = back
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r1/snat")
                .unwrap();
            let header = restored.output.witness().unwrap().current;
            assert_eq!(header.src_ip, FieldValue::Known(ip(public)));
            assert_eq!(header.dst_ip, FieldValue::Known(ip(client)));
            assert_eq!(header.src_port, FieldValue::Known(53));
            assert_eq!(header.dst_port, FieldValue::Known(40000));
        }
    }

    #[test]
    fn a_destination_nat_pool_preserves_the_local_reply() {
        let config = edited(|v| {
            put(
                v,
                &["interfaces", "ethernet", "eth0", "vif", "10", "address"],
                serde_json::json!("198.51.100.10/32"),
            );
            put(
                v,
                &["nat", "destination", "rule", "20"],
                serde_json::json!({
                    "protocol": "udp",
                    "destination": {"address": "203.0.113.10", "port": "51820"},
                    "inbound-interface": {"name": "pppoe0"},
                    "translation": {"address": "198.51.100.10-198.51.100.11"}
                }),
            );
        });
        let mut col = collected();
        col.routes = vec![route("203.0.113.99/32", "kernel", "pppoe0")];
        let (t, notes) = build_with(&config, &col);
        assert!(!notes.iter().any(|n| n.starts_with("dnat/20")), "{notes:?}");
        let h = udp("203.0.113.99", "203.0.113.10", 51820);
        for check_contract in [false, true] {
            let exec = Executor::with_options(
                &t,
                rsim_engine::ExecOptions {
                    check_contract,
                    ..Default::default()
                },
            );
            for q in [
                Query::path(&t, &h),
                Query::set(PacketSet::single(&t.arena(None), &h)),
            ] {
                let a = exec.run(&q.with_ingress("r1", "pppoe0")).unwrap();
                assert_eq!(a.summary.len(), 1);
                assert!(
                    matches!(a.verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::SelectionNotCollected)
                );
                assert_eq!(a.branch_count(), 2);
                for b in a.branches() {
                    let dst = b.packets.witness().unwrap().current.dst_ip;
                    if dst == FieldValue::Known(ip("198.51.100.10")) {
                        assert_eq!(
                            b.verdict,
                            &Verdict::Deliver(Destination::Device("r1".into()))
                        );
                        assert!(a.reply_for(&b).is_some());
                    } else {
                        assert_eq!(dst, FieldValue::Known(ip("198.51.100.11")));
                        assert_eq!(code(b.verdict), Some(ReasonCode::NoRoute));
                        assert!(a.reply_for(&b).is_none());
                    }
                }
                let reply = reply_of(&a);
                assert_eq!(
                    reason_at(reply, "r1/session-out").0,
                    ReasonCode::SessionMatched
                );
                let back = reply
                    .branches()
                    .next()
                    .unwrap()
                    .packets
                    .witness()
                    .unwrap()
                    .current;
                assert_eq!(back.src_ip, FieldValue::Known(ip("203.0.113.10")));
                assert_eq!(back.src_port, FieldValue::Known(51820));
                assert_eq!(back.dst_ip, FieldValue::Known(ip("203.0.113.99")));
                assert_eq!(back.dst_port, FieldValue::Known(40000));
            }
        }
    }

    #[test]
    fn the_reply_to_a_destination_nat_to_an_address_of_the_router_has_the_address_before_the_nat() {
        let a = to_the_router(|v| {
            put(
                v,
                &["nat", "destination", "rule", "20"],
                serde_json::json!({
                    "protocol": "udp",
                    "destination": {"address": "203.0.113.10", "port": "51820"},
                    "inbound-interface": {"name": "pppoe0"},
                    "translation": {"address": "192.0.2.1"}
                }),
            )
        });
        assert_eq!(
            reason_at(&a, "r1/session-commit-local").0,
            ReasonCode::SessionCreated
        );
        let b = &a.branches().next().unwrap();
        let delivered = b.steps.last().unwrap().output.witness().unwrap().current;
        assert_eq!(delivered.dst_ip, FieldValue::Known(ip("192.0.2.1")));
        let r = reply_of(&a);
        assert_eq!(reason_at(r, "r1/session-out").0, ReasonCode::SessionMatched);
        let b = &r.branches().next().unwrap();
        assert_eq!(b.verdict.clone(), exit("pppoe0"));
        let out = b.steps.last().unwrap().output.witness().unwrap().current;
        assert_eq!(out.src_ip, FieldValue::Known(ip("203.0.113.10")));
        assert_eq!(out.src_port, FieldValue::Known(51820));
        assert_eq!(out.dst_ip, FieldValue::Known(ip("203.0.113.99")));
    }

    #[test]
    fn two_builds_give_the_same_answers() {
        let (a, notes_a) = build();
        let (b, notes_b) = build();
        assert_eq!(notes_a, notes_b);
        let h = tcp("192.0.2.10", "203.0.113.99", 443);
        for packet in [h, udp("192.0.2.10", "192.0.2.1", 53)] {
            let first = run(&a, "eth0.10", packet.clone());
            assert_eq!(first.branch_count(), 1);
            if packet.dst_ip == FieldValue::Known(ip("192.0.2.1")) {
                assert!(first.reply_of(0).is_some());
            }
            rsim_test_support::delta::same_path(&first, &run(&b, "eth0.10", packet));
        }
    }

    fn policy_step(a: &Answer) -> (String, ReasonCode) {
        let b = &a.branches().next().unwrap();
        let s = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "r1/policy")
            .expect("the path has the zone policy");
        (s.reason.detail.clone(), s.reason.code)
    }

    #[test]
    fn traffic_inside_a_zone_with_no_intra_zone_setting_is_permitted() {
        let (t, notes) = build();
        assert!(!notes.iter().any(|n| n.contains("intra-zone")), "{notes:?}");
        let a = run(&t, "wg0", tcp("198.51.100.9", "203.0.113.99", 443));
        let (detail, code) = policy_step(&a);
        assert_eq!(code, ReasonCode::Permitted, "{detail}");
        assert!(detail.contains("zone WAN intra-zone"), "{detail}");
    }

    #[test]
    fn a_rule_with_an_outbound_interface_applies_only_to_that_interface() {
        let (t, notes) = build();
        assert!(!notes.iter().any(|n| n.contains("LAN-WAN/5")), "{notes:?}");
        // A VPN client leaves on wg0: rule 5 drops port 25.
        let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 25));
        let (detail, code) = policy_step(&a);
        assert_eq!(code, ReasonCode::Denied, "{detail}");
        assert!(detail.contains("LAN-WAN/5"), "{detail}");
        // Another client leaves on pppoe0: rule 5 does not apply.
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "203.0.113.99", 25));
        let (detail, code) = policy_step(&a);
        assert_eq!(code, ReasonCode::Permitted, "{detail}");
    }

    #[test]
    fn an_interface_in_no_zone_is_reachable_and_cannot_reach_a_zone() {
        let (t, _) = build();
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "203.0.113.130", 443));
        let (detail, code) = policy_step(&a);
        assert_eq!(code, ReasonCode::Permitted, "{detail}");
        assert!(detail.contains("(no zone)"), "{detail}");
        let a = run(&t, "eth1", tcp("203.0.113.130", "192.0.2.30", 443));
        let (detail, code) = policy_step(&a);
        assert_eq!(code, ReasonCode::Denied, "{detail}");
        assert!(detail.contains("zone LAN default"), "{detail}");
    }

    #[test]
    fn global_ingress_filter_partitions_local_requests() {
        let config = br#"{
            "interfaces":{"ethernet":{"eth0":{"address":["192.0.2.1/24"]}}},
            "firewall":{"ipv4":{"input":{"filter":{"default-action":"accept","rule":{
                "10":{"action":"drop","inbound-interface":{"name":"eth0"},"protocol":"udp","destination":{"port":"53"}}
            }}}}}
        }"#;
        let (t, _) = build_with(config, &Collected::default());
        let arena = t.arena(None);
        let packet = |port| udp("192.0.2.2", "192.0.2.1", port);
        let member = |port| PacketSet::single(&arena, &packet(port));
        let answer = Executor::new(&t)
            .run(&Query::set(member(53).union(&member(54))).with_ingress("r1", "eth0"))
            .unwrap();
        assert_eq!(answer.branch_count(), 2);
        let mut seen = BTreeSet::new();
        for b in answer.branches() {
            let port = if matches!(b.verdict, Verdict::Drop(_)) {
                53
            } else {
                54
            };
            assert_eq!(
                b.packets.witness().unwrap().original.dst_port,
                FieldValue::Known(port)
            );
            assert!(seen.insert(port));
            assert_eq!(b.packets.copy_to(&arena).project_original(), member(port));
            if port == 54 {
                assert_eq!(
                    b.verdict,
                    &Verdict::Deliver(Destination::Device(DeviceId::new("r1")))
                );
            }
            assert_eq!(answer.reply_for(&b).is_some(), port == 54);
            let one = run(&t, "eth0", packet(port));
            assert_eq!(one.verdict(), Some(b.verdict));
        }
        assert_eq!(answer.forward_replies().count(), 1);
    }

    #[test]
    fn global_ingress_filter() {
        for hook in ["input", "forward"] {
            for field in ["name", "group"] {
                for invert in [false, true] {
                    let cfg = edited(|v| {
                        let value = if field == "name" {
                            "eth0.10"
                        } else {
                            "LAN_PORTS"
                        };
                        let pattern = if invert {
                            format!("!{value}")
                        } else {
                            value.to_owned()
                        };
                        v["firewall"]["group"]["interface-group"] =
                            serde_json::json!({"LAN_PORTS":{"interface":["eth0.10"]}});
                        v["firewall"]["ipv4"][hook] = serde_json::json!({"filter":{"default-action":"accept","rule":{"10":{
                            "action":"drop","inbound-interface":{(field):pattern},"protocol":"tcp","destination":{"port":"443"}
                        }}}});
                    });
                    let (t, _) = build_from(&cfg);
                    let dst = if hook == "input" {
                        "192.0.2.1"
                    } else {
                        "203.0.113.99"
                    };
                    let a = run(&t, "eth0.10", tcp("192.0.2.30", dst, 443));
                    if invert {
                        assert!(matches!(
                            a.verdict(),
                            Some(Verdict::Deliver(_) | Verdict::Exit(_))
                        ));
                    } else {
                        assert_eq!(code(&first(&a).1), Some(ReasonCode::Denied));
                        assert!(a.replies.is_empty());
                        assert!(
                            !a.branches()
                                .next()
                                .unwrap()
                                .steps
                                .last()
                                .unwrap()
                                .provenance
                                .is_empty()
                        );
                    }
                    let control = run(&t, "eth0.10", tcp("192.0.2.30", dst, 444));
                    assert!(matches!(
                        control.verdict(),
                        Some(Verdict::Deliver(_) | Verdict::Exit(_))
                    ));
                }
            }
        }
    }

    #[test]
    fn unread_firewall_address() {
        for (address, expected) in [
            (
                serde_json::json!({"value":"203.0.113.8"}),
                Some(ReasonCode::MatchUnknown),
            ),
            (serde_json::json!("203.0.113.8"), Some(ReasonCode::Denied)),
            (serde_json::json!("203.0.113.99"), None),
        ] {
            let config = edited(|v| {
                v["firewall"]["ipv4"]["name"]["WAN-LOCAL"]["rule"]["10"]["source"]["address"] =
                    address
            });
            let t = build_covered(&config);
            for port in [51820, 51821] {
                let a = run(&t, "pppoe0", udp("203.0.113.99", "203.0.113.10", port));
                let reason = if port == 51820 {
                    expected
                } else {
                    Some(ReasonCode::Denied)
                };
                assert_eq!(code(&first(&a).1), reason);
                assert_eq!(a.replies.is_empty(), reason.is_some());
            }
        }
    }

    #[test]
    fn equivalent_ipv6_conflicts() {
        let config = br#"{"interfaces":{"ethernet":{"eth0":{"address":["2001:db8:1::1/64"]}}}}"#;
        for (a, b) in [
            ("2001:DB8::1/128", "2001:db8::1/128"),
            ("2001:db8::1/128", "2001:DB8::1/128"),
        ] {
            let mut col = collected();
            col.routes = vec![
                RouteRow {
                    interface: None,
                    span: row_span("r1", "routes", "b1", 20),
                    ..route(a, "local", "")
                },
                RouteRow {
                    interface: None,
                    kind: Some("blackhole".into()),
                    span: row_span("r1", "routes", "b1", 21),
                    ..route(b, "static", "")
                },
            ];
            let (t, _) = build_with(config, &col);
            let answer = run(&t, "eth0", tcp("2001:db8:1::2", "2001:db8::1", 443));
            assert!(matches!(answer.verdict(), Some(Verdict::Unknown(_))));
            let branch = answer.branches().next().unwrap();
            let spans = &branch.steps.last().unwrap().provenance;
            assert!(col.routes.iter().all(|row| spans.contains(&row.span)));
        }
    }

    #[test]
    fn observed_parent_down() {
        let mut cfg = vyos::read(&read_json(CONFIG).unwrap());
        let down = vyos::lower::disable_down_links(
            &mut cfg,
            &[rsim_ingest::collected::LinkRow {
                interface: "eth0".into(),
                admin_up: Some(false),
                oper_state: Some("DOWN".into()),
                mac: None,
                parent: None,
                vlan: None,
                span: row_span("r1", "links", "b1", 1),
            }],
        );
        for name in ["eth0", "eth0.10", "eth0.110"] {
            assert!(down.iter().any(|i| i == name));
        }
        assert!(!down.iter().any(|i| i == "eth1"));
    }

    fn connected_primaries() -> Twin {
        let mut col = collected();
        col.routes
            .push(route("198.51.100.0/24", "connected", "eth1"));
        let config = edited(|v| {
            v["interfaces"]["ethernet"]["eth1"]["address"] =
                serde_json::json!(["203.0.113.129/25", "198.51.100.1/24"]);
            v["nat"]["source"]["rule"]["100"]["outbound-interface"]["name"] =
                serde_json::json!("eth1");
        });
        build_with(&config, &col).0
    }

    #[test]
    fn invalid_tcp_stops_before_masquerade() {
        let t = connected_primaries();
        let set = set_agrees_with_flags(
            &t,
            "192.0.2.30/32",
            &["198.51.100.10/32", "203.0.113.130/32"],
            Some(0x12),
        );
        assert!(set.branch_count() > 0);
        let mut seen = set.input.empty();
        for b in set.branches() {
            let original = b.packets.project_original().copy_to(set.input.arena());
            assert!(!original.is_empty() && seen.intersect(&original).is_empty());
            seen = seen.union(&original);
            let last = b.steps.last().unwrap();
            assert_eq!(last.function.as_str(), "r1/session-lookup");
            assert_eq!(last.reason.code, ReasonCode::Denied);
            assert!(matches!(b.verdict, Verdict::Drop(_)));
        }
        assert_eq!(seen, set.input);
        for dst in ["198.51.100.10", "203.0.113.130"] {
            assert!(seen.intersects_prefix(rsim_core::AddrField::Dst, &Prefix::host(ip(dst))));
        }
    }

    #[test]
    fn masquerade_connected_primaries() {
        let t = connected_primaries();
        let set = set_agrees_with_flags(
            &t,
            "192.0.2.30/32",
            &["198.51.100.10/32", "203.0.113.130/32"],
            Some(0x02),
        );
        use rsim_core::AddrField::{Dst, Src};
        let mut sources = BTreeSet::new();
        let mut seen = set.input.empty();
        for branch in set.branches() {
            let step = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r1/snat")
                .unwrap();
            let pair = step.output.witness().unwrap();
            assert_eq!(pair.original.src_ip, FieldValue::Known(ip("192.0.2.30")));
            let expected = if pair.current.dst_ip == FieldValue::Known(ip("198.51.100.10")) {
                "198.51.100.1"
            } else {
                "203.0.113.129"
            };
            assert_eq!(pair.current.src_ip, FieldValue::Known(ip(expected)));
            let original = branch.packets.project_original().copy_to(set.input.arena());
            assert!(!original.is_empty() && seen.intersect(&original).is_empty());
            seen = seen.union(&original);
            let dst = if expected == "198.51.100.1" {
                "198.51.100.10"
            } else {
                "203.0.113.130"
            };
            assert_eq!(original, set.input.in_prefix(Dst, &Prefix::host(ip(dst))));
            assert_eq!(step.output.single_address(Src), Some(ip(expected)));
            assert_eq!(step.output.single_address(Dst), Some(ip(dst)));
            assert_eq!(
                step.output.single_original_address(Src),
                Some(ip("192.0.2.30"))
            );
            assert!(sources.insert(expected));
        }
        assert_eq!(sources.len(), 2);
        assert_eq!(seen, set.input);
    }

    #[test]
    fn a_global_forward_filter_drops_or_accepts_forwarded_packets() {
        let text = String::from_utf8(CONFIG.to_vec()).unwrap().replace(
            "\"ipv4\": {\n      \"name\": {",
            "\"ipv4\": {\n      \"forward\": {\"filter\": {\"default-action\": \"drop\"}},\n      \"name\": {",
        );
        assert!(text.contains("forward"));
        let (t, _notes) = build_from(text.as_bytes());
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "203.0.113.99", 443));
        assert!(matches!(first(&a).1, Verdict::Drop(_)), "{:?}", first(&a).1);
        // An unhandled sibling (such as `raw`) still makes the forward filter unknown.
        let text_raw = String::from_utf8(CONFIG.to_vec()).unwrap().replace(
            "\"ipv4\": {\n      \"name\": {",
            "\"ipv4\": {\n      \"forward\": {\"raw\": {\"default-action\": \"accept\"}},\n      \"name\": {",
        );
        let (t_raw, notes_raw) = build_from(text_raw.as_bytes());
        assert!(
            notes_raw.iter().any(|n| n.contains("forward node")),
            "{notes_raw:?}"
        );
        let a_raw = run(&t_raw, "eth0.10", tcp("192.0.2.30", "203.0.113.99", 443));
        assert!(
            matches!(first(&a_raw).1, Verdict::Unknown(_)),
            "{:?}",
            first(&a_raw).1
        );
        for (answer, kind) in [
            (&a, ReasonCode::Denied),
            (&a_raw, ReasonCode::UnhandledStanza),
        ] {
            let b = answer.branches().next().unwrap();
            let last = b.steps.last().unwrap();
            assert_eq!(
                last.function.as_str(),
                "r1/filter-forward",
                "{:?}",
                last.reason
            );
            assert_eq!(last.reason.code, kind);
            if kind == ReasonCode::UnhandledStanza {
                assert!(
                    last.reason.detail.contains("firewall V4 forward"),
                    "{:?}",
                    last.reason
                );
            }
        }
        let mut config: serde_json::Value = serde_json::from_str(&text_raw).unwrap();
        config["interfaces"]["ethernet"]["eth1"]["address"] =
            serde_json::json!(["203.0.113.129/25", "2001:db8:1::1/64"]);
        let mut col = collected();
        col.routes
            .push(route("2001:db8:1::/64", "connected", "eth1"));
        let t = build_with(&serde_json::to_vec(&config).unwrap(), &col).0;
        let v6 = run(&t, "eth0.10", tcp("2001:db8:2::30", "2001:db8:1::9", 443));
        assert_eq!(step(&v6, "r1/filter-forward").1, ReasonCode::Permitted);
    }

    #[test]
    fn a_route_with_no_usable_next_hop_is_unknown_and_hides_no_shorter_route() {
        let cfg = vyos::read(&read_json(CONFIG).unwrap());
        let mut col = collected();
        col.routes.push(RouteRow {
            vrf: "default".into(),
            prefix: "198.18.0.0/15".into(),
            protocol: "bgp".into(),
            selected: true,
            next_hop: Some("203.0.113.10".into()),
            interface: None,
            kind: None,
            active: None,
            span: row_span("r1", "routes", "b1", 9),
            distance: None,
            metric: None,
        });
        let low = vyos::lower(
            "r1",
            "r1/config".into(),
            &vyos::profile(),
            &cfg,
            &col,
            &Default::default(),
            &Default::default(),
            true,
        );
        let mut b = TwinBuilder::new();
        for f in low.functions {
            b.add_arc(f);
        }
        for e in low.edges {
            b.edge_interface(e);
        }
        let t = b.build().unwrap();
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "198.18.1.1", 443));
        let (_, v) = first(&a);
        assert_eq!(code(&v), Some(ReasonCode::IncompleteTable), "{v:?}");
        let (detail, _, _) = step(&a, "r1/route");
        assert_eq!(
            detail,
            "route 198.18.0.0/15 (bgp) in VRF default, next hop not resolved: 203.0.113.10"
        );
    }

    /// The reason of the step of `f` on the first branch, and true if the
    /// step is unknown.
    fn step(a: &Answer, f: &str) -> (String, ReasonCode, bool) {
        let b = &a.branches().next().unwrap();
        let s = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == f)
            .unwrap_or_else(|| panic!("the path has {f}"));
        (
            s.reason.detail.clone(),
            s.reason.code,
            s.outcome == rsim_core::Outcome::Unknown,
        )
    }

    #[test]
    fn a_firewall_rule_with_an_interface_group_that_does_not_exist_is_unknown() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["firewall", "ipv4", "name", "LAN-WAN", "rule", "6"],
                serde_json::json!({"action": "drop", "inbound-interface": {"group": "IG"}}),
            );
        });
        let (t, notes) = build_from(&config);
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "203.0.113.99", 443));
        let (detail, code, unknown) = step(&a, "r1/policy");
        assert!(unknown, "{detail}");
        assert_ne!(code, ReasonCode::Denied, "{detail}");
        assert!(detail.contains("LAN-WAN/6"), "{detail}");
        assert!(notes.iter().any(|n|n.contains("LAN-WAN/6")&&n.contains("interface group IG does not exist")),"{notes:?}");
        for (iface, expected) in [
            ("eth0.10", ReasonCode::Denied),
            ("eth1", ReasonCode::Permitted),
        ] {
            let mut cfg: serde_json::Value = serde_json::from_slice(&config).unwrap();
            put(
                &mut cfg,
                &["firewall", "group", "interface-group", "IG"],
                serde_json::json!({"interface":iface}),
            );
            let t = build_from(&serde_json::to_vec(&cfg).unwrap()).0;
            let resolved = run(&t, "eth0.10", tcp("192.0.2.30", "203.0.113.99", 443));
            assert_eq!(step(&resolved, "r1/policy").1, expected);
        }
    }

    #[test]
    fn the_packets_of_a_policy_route_rule_with_a_set_option_other_than_table_are_unknown() {
        for set in [
            serde_json::json!({"table": "main", "dscp": "46"}),
            serde_json::json!({"table": "main", "mark": "7"}),
            serde_json::json!({"table": "main", "tcp-mss": "1400"}),
            serde_json::json!({"table": "main", "connection-mark": "7"}),
        ] {
            let config = super::edited(|v| {
                super::put(
                    v,
                    &["policy", "route", "PBR-LAN", "rule", "10", "set"],
                    set.clone(),
                );
            });
            let (t, _) = build_from(&config);
            // Rule 10 and the packets that no rule matches both take the
            // main table.
            let a = run(&t, "eth0.10", tcp("192.0.2.30", "192.0.2.200", 443));
            let (detail, _, unknown) = step(&a, "r1/pbr");
            assert!(unknown && detail.contains("PBR-LAN/10"), "{set}: {detail}");
            // A packet outside the match of the rule keeps its route.
            let a = run(&t, "eth0.10", tcp("192.0.2.30", "203.0.113.99", 443));
            let (detail, _, unknown) = step(&a, "r1/pbr");
            assert!(!unknown, "{set}: {detail}");
            assert_eq!(a.verdict(), Some(&exit("pppoe0")));
            assert!(
                first(&a).0.contains(&"r1/route".to_string())
                    && !first(&a).0.contains(&"r1/route-table-100".to_string())
            );
        }
    }

    #[test]
    fn the_packets_of_a_firewall_rule_with_set_table_are_unknown() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["firewall", "ipv4", "name", "LAN-WAN", "rule", "6"],
                serde_json::json!({"action": "accept", "protocol": "tcp", "destination": {"port": "443"}, "set": {"table": "100"}}),
            );
        });
        let (t, notes) = build_from(&config);
        assert!(notes.iter().any(|n| n.contains("LAN-WAN/6")), "{notes:?}");
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "203.0.113.99", 443));
        let (detail, _, unknown) = step(&a, "r1/policy");
        assert!(unknown, "{detail}");
        // A packet outside the match of the rule keeps its verdict.
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "203.0.113.99", 80));
        let (detail, code, unknown) = step(&a, "r1/policy");
        assert!(!unknown, "{detail}");
        assert_eq!(code, ReasonCode::Permitted, "{detail}");
    }

    #[test]
    fn a_source_nat_rule_applies_on_the_interfaces_of_its_name_wildcard_negation_or_group() {
        for (out, on_eth1) in [
            (serde_json::json!({"group": "WAN"}), None),
            (serde_json::json!({"name": "eth*"}), Some(true)),
            (serde_json::json!({"name": "!pppoe0"}), Some(true)),
            (serde_json::json!({"name": "!eth*"}), Some(false)),
            (serde_json::json!({"name": "eth*.10"}), None),
        ] {
            let config = super::edited(|v| {
                super::put(
                    v,
                    &["nat", "source", "rule", "100"],
                    serde_json::json!({
                        "outbound-interface": out.clone(),
                        "translation": {"address": "203.0.113.5"}
                    }),
                );
            });
            let (t, _) = build_from(&config);
            // A LAN client to eth1.
            let a = run(&t, "eth0.10", tcp("192.0.2.30", "203.0.113.130", 443));
            let (detail, code, unknown) = step(&a, "r1/snat");
            if let Some(matches) = on_eth1 {
                let b = a.branches().next().unwrap();
                let snat = b
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == "r1/snat")
                    .unwrap();
                assert_eq!(
                    snat.output.single_address(rsim_core::AddrField::Src),
                    Some(ip(if matches { "203.0.113.5" } else { "192.0.2.30" }))
                );
            }
            match on_eth1 {
                None => assert!(unknown, "{out}: {detail}"),
                Some(true) => assert_eq!(code, ReasonCode::Translated, "{out}: {detail}"),
                Some(false) => assert_eq!(code, ReasonCode::NotTranslated, "{out}: {detail}"),
            }
        }
    }

    #[test]
    fn a_masquerade_on_an_interface_group_takes_the_address_of_each_interface() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["firewall", "group", "interface-group", "UPLINKS"],
                serde_json::json!({"interface": ["eth1", "pppoe0"]}),
            );
            super::put(
                v,
                &["nat", "source", "rule", "100", "outbound-interface"],
                serde_json::json!({"group": "UPLINKS"}),
            );
        });
        let (t, notes) = build_from(&config);
        assert!(
            !notes.iter().any(|n| n.starts_with("snat/100")),
            "{notes:?}"
        );
        for (dst, rule, src) in [
            ("203.0.113.130", "snat/100 eth1", "203.0.113.129"),
            ("203.0.113.99", "snat/100 pppoe0", "203.0.113.10"),
        ] {
            let a = run(&t, "eth0.10", tcp("192.0.2.30", dst, 443));
            let b = &a.branches().next().unwrap();
            let s = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r1/snat")
                .expect("the snat step");
            assert!(s.reason.detail.contains(rule), "{}", s.reason.detail);
            assert_eq!(
                s.output.witness().unwrap().current.src_ip,
                FieldValue::Known(ip(src))
            );
        }
    }

    #[test]
    fn a_firewall_rule_with_a_negated_outbound_interface_applies_on_the_other_interfaces() {
        let config = super::edited(|v| {
            super::put(
                v,
                &[
                    "firewall",
                    "ipv4",
                    "name",
                    "LAN-WAN",
                    "rule",
                    "5",
                    "outbound-interface",
                ],
                serde_json::json!({"name": "!wg0"}),
            );
        });
        let (t, _) = build_from(&config);
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "203.0.113.99", 25));
        let (detail, code, unknown) = step(&a, "r1/policy");
        assert!(!unknown, "{detail}");
        assert_eq!(code, ReasonCode::Denied, "{detail}");
        assert!(detail.contains("LAN-WAN/5"), "{detail}");
        let other = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 25));
        assert_eq!(step(&other, "r1/policy").1, ReasonCode::Permitted);
        assert!(first(&other).0.iter().any(|f| f == "r1/wireguard/wg0"));
    }

    /// The destination address after the destination NAT on the first
    /// branch of `a`.
    fn dnat_dst(a: &Answer) -> FieldValue<IpAddr> {
        let b = &a.branches().next().unwrap();
        let s = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "r1/dnat")
            .expect("the dnat step");
        s.output.witness().unwrap().current.dst_ip
    }

    /// The fixture config with the destination NAT rule 20 of TCP port 8443
    /// of 203.0.113.10 to 192.0.2.50 with the option `inbound`, and the
    /// interface group UPLINKS, which includes the group PPP with pppoe0.
    fn with_dnat_inbound(inbound: serde_json::Value) -> Vec<u8> {
        super::edited(|v| {
            super::put(
                v,
                &["nat", "destination", "rule", "20"],
                serde_json::json!({
                    "protocol": "tcp",
                    "destination": {"address": "203.0.113.10", "port": "8443"},
                    "inbound-interface": inbound,
                    "translation": {"address": "192.0.2.50"}
                }),
            );
            super::put(
                v,
                &["firewall", "group", "interface-group", "UPLINKS"],
                serde_json::json!({"include": "PPP"}),
            );
            super::put(
                v,
                &["firewall", "group", "interface-group", "PPP"],
                serde_json::json!({"interface": "pppoe0"}),
            );
        })
    }

    #[test]
    fn a_destination_nat_rule_translates_only_the_packets_of_its_inbound_interfaces() {
        let to = FieldValue::Known(ip("192.0.2.50"));
        for (inbound, from_wan, from_guest) in [
            (serde_json::json!({"name": "pppoe0"}), true, false),
            (serde_json::json!({"name": "ppp*"}), true, false),
            (serde_json::json!({"name": "!eth*"}), true, false),
            (serde_json::json!({"name": "!pppoe0"}), false, true),
            (serde_json::json!({"group": "UPLINKS"}), true, false),
            (serde_json::json!({"group": "!UPLINKS"}), false, true),
        ] {
            let (t, notes) = build_from(&with_dnat_inbound(inbound.clone()));
            assert!(
                !notes.iter().any(|n| n.starts_with("dnat/20")),
                "{inbound}: {notes:?}"
            );
            let a = run(&t, "pppoe0", tcp("203.0.113.99", "203.0.113.10", 8443));
            assert_eq!(
                dnat_dst(&a),
                if from_wan {
                    to
                } else {
                    FieldValue::Known(ip("203.0.113.10"))
                },
                "{inbound} from pppoe0"
            );
            let b = a.branches().next().unwrap();
            let pair = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r1/dnat")
                .unwrap()
                .output
                .witness()
                .unwrap();
            assert_eq!(pair.current.dst_port, FieldValue::Known(8443));
            if !from_wan {
                assert_eq!(pair.current, pair.original);
            }
            let a = run(&t, "eth0.110", tcp("192.0.2.70", "203.0.113.10", 8443));
            assert_eq!(
                dnat_dst(&a),
                if from_guest {
                    to
                } else {
                    FieldValue::Known(ip("203.0.113.10"))
                },
                "{inbound} from eth0.110"
            );
            let b = a.branches().next().unwrap();
            let pair = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r1/dnat")
                .unwrap()
                .output
                .witness()
                .unwrap();
            assert_eq!(pair.current.dst_port, FieldValue::Known(8443));
            if !from_guest {
                assert_eq!(pair.current, pair.original);
            }
        }
    }

    #[test]
    fn a_destination_nat_rule_with_the_inbound_interface_any_or_a_missing_group_is_unknown() {
        for (inbound, note) in [
            (
                serde_json::json!({"name": "any"}),
                "dnat/20: inbound-interface interface name any not lowered",
            ),
            (
                serde_json::json!({"group": "NONE"}),
                "dnat/20: inbound-interface interface group NONE does not exist",
            ),
        ] {
            let (t, notes) = build_from(&with_dnat_inbound(inbound.clone()));
            assert!(notes.iter().any(|n| n == note), "{inbound}: {notes:?}");
            let a = run(&t, "pppoe0", tcp("203.0.113.99", "203.0.113.10", 8443));
            let (detail, _, unknown) = step(&a, "r1/dnat");
            assert!(unknown, "{inbound}: {detail}");
            let other = run(&t, "pppoe0", tcp("203.0.113.99", "203.0.113.10", 8444));
            assert_eq!(step(&other, "r1/dnat").1, ReasonCode::NotTranslated);
            let b = other.branches().next().unwrap();
            let pair = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r1/dnat")
                .unwrap()
                .output
                .witness()
                .unwrap();
            assert_eq!(pair.original, pair.current);
            assert!(b.steps.iter().any(|s| s.function.as_str() == "r1/route"
                && s.reason.detail.contains("203.0.113.10/32")));
        }
    }

    fn ordinary_main(t: &Twin, src: &str) {
        let a = run(t, "eth0.10", tcp(src, "203.0.113.99", 443));
        let (path, v) = first(&a);
        assert_eq!(a.branch_count(), 1);
        assert_eq!(v, exit("pppoe0"), "{path:?}");
        assert!(path.iter().any(|f| f == "r1/route"));
        assert!(
            !path
                .iter()
                .any(|f| f.starts_with("r1/route-table-") || f == "r1/wireguard/wg0")
        );
    }

    #[test]
    fn a_group_with_an_include_matches_the_members_of_the_included_group() {
        let config = super::edited(|v| {
            super::put(
                v,
                &[
                    "firewall",
                    "group",
                    "address-group",
                    "vpn-clients",
                    "include",
                ],
                serde_json::json!("more"),
            );
            super::put(
                v,
                &["firewall", "group", "address-group", "more"],
                serde_json::json!({"address": "192.0.2.30"}),
            );
        });
        let (t, _) = build_from(&config);
        let (path, _) = first(&run(&t, "eth0.10", tcp("192.0.2.30", "203.0.113.99", 443)));
        assert!(path.contains(&"r1/route-table-100".to_string()), "{path:?}");
        ordinary_main(&t, "192.0.2.31");
        let mut cfg: serde_json::Value = serde_json::from_slice(&config).unwrap();
        cfg["firewall"]["group"]["address-group"]["vpn-clients"]
            .as_object_mut()
            .unwrap()
            .remove("include");
        ordinary_main(
            &build_from(&serde_json::to_vec(&cfg).unwrap()).0,
            "192.0.2.30",
        );
    }

    #[test]
    fn an_ipv6_group_does_not_replace_the_ipv4_group_of_the_same_name() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["firewall", "group", "ipv6-address-group", "vpn-clients"],
                serde_json::json!({"address": "2001:db8::10"}),
            );
        });
        let (t, _) = build_from(&config);
        let (path, _) = first(&run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443)));
        assert!(path.contains(&"r1/route-table-100".to_string()), "{path:?}");
        ordinary_main(&t, "192.0.2.30");
    }

    #[test]
    fn a_dynamic_default_requires_the_route_table_of_its_family() {
        use serde_json::json;
        for (wan, v6) in [
            (json!({"address":"dhcp"}), false),
            (json!({"address":"dhcpv6"}), true),
            (json!({"ipv6":{"address":{"autoconf":{}}}}), true),
        ] {
            let config = json!({"interfaces":{"ethernet":{
                "eth0":wan,
                "eth1":{"address":["192.0.2.1/24","2001:db8:1::1/64"]}
            }}})
            .to_string();
            let col = Collected::default();
            let (t, _) = build_with(config.as_bytes(), &col);
            for (family, src, dst) in [
                (false, "192.0.2.10", "203.0.113.5"),
                (true, "2001:db8:1::10", "2001:db8:2::5"),
            ] {
                let a = run(&t, "eth1", tcp(src, dst, 443));
                assert_eq!(
                    step(&a, "r1/route").1,
                    if family == v6 {
                        ReasonCode::NotCollected
                    } else {
                        ReasonCode::NoRoute
                    }
                );
            }
            let connected = run(&t, "eth1", tcp("192.0.2.10", "192.0.2.20", 443));
            assert!(!step(&connected, "r1/route").2);
            let mut fresh = col;
            fresh.route_vrfs.insert("default".into());
            fresh.route_vrfs_ipv6.insert("default".into());
            let (t, _) = build_with(config.as_bytes(), &fresh);
            let a = run(&t, "eth1", tcp("192.0.2.10", "203.0.113.5", 443));
            assert_eq!(step(&a, "r1/route").1, ReasonCode::NoRoute);
        }
    }

    #[test]
    fn pppoe_needs_the_missing_family_even_when_the_other_family_is_fresh() {
        let config = edited(|v| {
            v["protocols"].as_object_mut().unwrap().remove("bgp");
        });
        let mut col = collected();
        col.routes.clear();
        col.route_vrfs_ipv6.insert("default".into());
        let (t, _) = build_with(&config, &col);
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "198.51.100.99", 443));
        assert_eq!(step(&a, "r1/route").1, ReasonCode::NotCollected);
        let (t, _) = build_from(&config);
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "198.51.100.99", 443));
        assert_eq!(step(&a, "r1/route").1, ReasonCode::Routed);
    }

    #[test]
    fn with_bgp_and_no_collected_rib_a_route_lookup_off_the_connected_networks_is_unknown() {
        let mut col = collected();
        col.routes.clear();
        let (t, notes) = build_with(CONFIG, &col);
        assert!(
            notes.iter().any(|n| n.contains("protocols bgp")),
            "{notes:?}"
        );
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "198.51.100.99", 443));
        let (_, v) = first(&a);
        assert_eq!(code(&v), Some(ReasonCode::NotCollected), "{v:?}");
        let Verdict::Unknown(r) = &v else {
            panic!("{v:?}");
        };
        assert!(r.detail.contains("vrf route table not collected"), "{v:?}");
        // A connected network stays definite.
        let (path, _) = first(&run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", 8123)));
        assert!(path.contains(&"r1/out/eth0.10".to_string()), "{path:?}");
    }

    #[test]
    fn a_static_route_that_is_not_fully_lowered_is_unknown_and_hides_no_shorter_route() {
        for route in [
            serde_json::json!({"dhcp-interface": "eth2"}),
            serde_json::json!({"next-hop": {"192.0.2.40": {"distance": "10"}}}),
            serde_json::json!({"next-hop": {"198.51.100.200": {}}}),
        ] {
            let config = super::edited(|v| {
                super::put(
                    v,
                    &[
                        "protocols",
                        "static",
                        "table",
                        "100",
                        "route",
                        "198.18.0.0/15",
                    ],
                    route.clone(),
                );
            });
            let (t, _) = build_from(&config);
            // A VPN client takes table 100.
            let a = run(&t, "eth0.10", tcp("192.0.2.10", "198.18.1.1", 443));
            let (path, v) = first(&a);
            assert!(path.contains(&"r1/route-table-100".to_string()), "{path:?}");
            assert_eq!(
                code(&v),
                Some(ReasonCode::IncompleteTable),
                "{route}: {v:?}"
            );
            let b = a.branches().next().unwrap();
            let last = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "r1/route-table-100")
                .unwrap();
            let stopped = b.steps.last().unwrap();
            if route["next-hop"].get("192.0.2.40").is_some() {
                assert!(
                    last.reason.detail.contains("192.0.2.40")
                        && last.reason.detail.contains("eth0.10")
                );
                assert_eq!(stopped.function.as_str(), "r1/nexthop");
                assert!(
                    stopped
                        .reason
                        .detail
                        .contains("192.0.2.40 not in the ARP table"),
                    "{:?}",
                    stopped.reason
                );
            } else {
                assert_eq!(stopped.function.as_str(), "r1/route-table-100");
                assert!(
                    stopped.reason.detail.contains("no next hop"),
                    "{:?}",
                    stopped.reason
                );
            }
            assert!(
                last.reason.detail.contains("198.18.0.0/15"),
                "{:?}",
                last.reason
            );
            let node = read_json(&config).unwrap();
            let row = node
                .root
                .at(&[
                    "protocols",
                    "static",
                    "table",
                    "100",
                    "route",
                    "198.18.0.0/15",
                ])
                .unwrap();
            assert!(
                last.provenance.contains(&rsim_core::SourceSpan::new(
                    "r1/config",
                    row.first_line,
                    row.last_line
                )),
                "{:?}",
                last.provenance
            );
            let other = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
            assert_eq!(other.verdict(), Some(&exit("pppoe0")));
        }
    }

    #[test]
    fn a_static_route_on_a_disabled_interface_is_not_installed() {
        let config = super::edited(|v| {
            super::put(
                v,
                &[
                    "protocols",
                    "static",
                    "table",
                    "100",
                    "route",
                    "198.18.0.0/15",
                ],
                serde_json::json!({"interface": {"eth2": {}}}),
            );
            super::put(
                v,
                &["interfaces", "ethernet", "eth2", "disable"],
                serde_json::json!({}),
            );
        });
        let (t, _) = build_from(&config);
        let a = run(&t, "eth0.10", tcp("192.0.2.10", "198.18.1.1", 443));
        let (path, v) = first(&a);
        assert!(path.contains(&"r1/route-table-100".to_string()), "{path:?}");
        // The default route of table 100 through wg0 takes the packet.
        assert!(
            path.contains(&"r1/wireguard/wg0".to_string()),
            "{path:?} {v:?}"
        );
        let default = step(&a, "r1/route-table-100").0;
        assert!(
            default.contains("0.0.0.0/0") && default.contains("wg0"),
            "{default}"
        );
        let mut cfg: serde_json::Value = serde_json::from_slice(&config).unwrap();
        cfg["interfaces"]["ethernet"]["eth2"]
            .as_object_mut()
            .unwrap()
            .remove("disable");
        let t = build_from(&serde_json::to_vec(&cfg).unwrap()).0;
        let direct = run(&t, "eth0.10", tcp("192.0.2.10", "198.18.1.1", 443));
        let hit = step(&direct, "r1/route-table-100").0;
        assert!(
            hit.contains("198.18.0.0/15") && hit.contains("eth2"),
            "{hit}"
        );
        assert!(!first(&direct).0.contains(&"r1/wireguard/wg0".to_string()));
    }

    #[test]
    fn the_ipv6_packets_of_an_interface_with_a_route6_policy_are_unknown() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["policy", "route6", "PBR6"],
                serde_json::json!({"interface": "eth0.10", "rule": {"10": {"set": {"table": "100"}}}}),
            );
        });
        let (t, notes) = build_from(&config);
        assert!(notes.iter().any(|n| n.contains("PBR6")), "{notes:?}");
        let a = run(&t, "eth0.10", tcp("2001:db8::10", "2001:db8:1::1", 443));
        let (detail, _, unknown) = step(&a, "r1/pbr");
        assert!(unknown, "{detail}");
        // The IPv4 packets still take the IPv4 policy.
        let (path, _) = first(&run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443)));
        assert!(path.contains(&"r1/route-table-100".to_string()), "{path:?}");
    }

    #[test]
    fn a_policy_route_to_a_table_outside_1_to_200_is_unknown() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["policy", "route", "PBR-LAN", "rule", "20", "set"],
                serde_json::json!({"table": "250"}),
            );
        });
        let (t, notes) = build_from(&config);
        assert!(
            notes
                .iter()
                .any(|n| n.contains("route table 250 outside the policy route tables")),
            "{notes:?}"
        );
        let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        let (detail, _, unknown) = step(&a, "r1/pbr");
        assert!(unknown, "{detail}");
        ordinary_main(&t, "192.0.2.30");
        let mut cfg: serde_json::Value = serde_json::from_slice(&config).unwrap();
        cfg["policy"]["route"]["PBR-LAN"]["rule"]["20"]["set"]["table"] = serde_json::json!("200");
        cfg["protocols"]["static"]["table"]["200"] =
            cfg["protocols"]["static"]["table"]["100"].clone();
        let boundary = build_from(&serde_json::to_vec(&cfg).unwrap()).0;
        let a = run(&boundary, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        assert!(first(&a).0.contains(&"r1/route-table-200".to_string()));
        assert_eq!(a.verdict(), Some(&exit("pppoe0")));
    }

    #[test]
    fn a_computed_next_hop_resolves_through_a_default_route_only_with_the_traditional_frr_profile()
    {
        for (profile, through) in [
            (None, true),
            (Some("traditional"), true),
            (Some("datacenter"), false),
        ] {
            let config = super::edited(|v| {
                put(
                    v,
                    &["vrf", "name", "BLUE"],
                    serde_json::json!({"table":"1000","ipv6":{"nht":{"no-resolve-via-default":{}}}}),
                );
                if let Some(p) = profile {
                    super::put(v, &["system", "frr", "profile"], serde_json::json!(p));
                }
            });
            let cfg = vyos::read(&read_json(&config).unwrap());
            let igp = vyos::lower::igp_tables(
                "r1",
                "r1/config".into(),
                &vyos::profile(),
                &cfg,
                &collected(),
            );
            // The packet FIB supports the default VRF only. Both
            // protocol families retain tracking settings in named VRFs.
            assert_eq!(
                igp.iter().map(|(vrf, _)| vrf.as_str()).collect::<Vec<_>>(),
                ["default"]
            );
            assert_eq!(igp[0].1.missing_ipv4, Some(false));
            assert_eq!(
                cfg.nht_disabled
                    .keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                ["BLUE"]
            );
            for vrf in ["default", "BLUE"] {
                for ipv6 in [false, true] {
                    let blocked = vrf == "BLUE" && ipv6;
                    assert_eq!(cfg.nht_suppression(vrf, ipv6).is_some(), blocked);
                    assert_eq!(
                        cfg.nht_via_default(vrf, ipv6),
                        through && !blocked,
                        "{profile:?} {vrf} {ipv6}"
                    );
                }
            }
            for (vrf, r) in &igp {
                assert_eq!(
                    r.through_default,
                    rsim_routing::DefaultRules::from(through),
                    "{profile:?} {vrf}"
                );
            }
        }
    }

    #[test]
    fn malformed_tracking_preserves_family_scope_in_the_fib_and_at_ingress() {
        let target = "198.51.100.0/24";
        for family in ["ip", "ipv6"] {
            let config = serde_json::to_vec(&serde_json::json!({
                "interfaces":{"ethernet":{"eth0":{"address":["192.0.2.1/24"]}}},
                "system":{(family):{"nht":{"no-resolve-via-default":"malformed"}}},
                "protocols":{"static":{"route":{
                    "0.0.0.0/0":{"blackhole":{"distance":"1"}},
                    (target):{"next-hop":{"203.0.113.5":{"distance":"1"}}}
                }}}
            }))
            .unwrap();
            let mut cfg = vyos::read(&read_json(&config).unwrap());
            vyos::config::set_unhandled(&mut cfg, &[]);
            let mut col = Collected::default();
            col.route_vrfs.insert("default".into());
            let mut igp =
                vyos::lower::igp_tables("r1", "r1/config".into(), &vyos::profile(), &cfg, &col);
            let (vrf, routes) = igp.pop().unwrap();
            assert_eq!(vrf, "default");
            let fib = rsim_routing::install_with_profile(
                routes.cands,
                routes.through_default,
                rsim_routing::Platform::FrrTraditional,
            );
            let recursive = fib.get(&target.parse().unwrap()).unwrap();
            let direct = fib.get(&"0.0.0.0/0".parse().unwrap()).unwrap();
            assert_eq!(direct.kind, rsim_functions::RouteKind::Null);
            assert!(direct.unknown_code().is_none());
            let (twin, _) = build_cfg(&cfg, &Collected::default(), &BTreeSet::new(), true);
            let packet = run(&twin, "eth0", tcp("192.0.2.2", "198.51.100.9", 443));
            if family == "ip" {
                let (code, why) = recursive.unknown_code().unwrap();
                assert_eq!(code, ReasonCode::IncompleteTable);
                assert!(why.contains("resolution through a default route not known"));
                assert!(matches!(packet.verdict(), Some(Verdict::Unknown(r))
                    if r.code == ReasonCode::UnhandledStanza && r.detail.contains("ip/nht/no-resolve-via-default")));
            } else {
                assert_eq!(recursive.kind, rsim_functions::RouteKind::Null);
                assert!(recursive.unknown_code().is_none());
                assert!(matches!(packet.verdict(), Some(Verdict::Drop(r))
                    if r.code == ReasonCode::NullRoute));
            }
        }
    }

    #[test]
    fn an_frr_profile_that_is_not_traditional_or_datacenter_is_unknown() {
        let config = super::edited(|v| {
            super::put(v, &["system", "frr", "profile"], serde_json::json!("other"));
        });
        let (t, _) = build_from(&config);
        let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        let (path, v) = first(&a);
        assert_eq!(v.kind(), rsim_core::VerdictKind::Unknown, "{v:?}");
        let b = &a.branches().next().unwrap();
        let last = b.steps.last().expect("a step");
        assert!(
            last.reason
                .detail
                .contains("system/frr/profile other not lowered"),
            "{path:?} {}",
            last.reason.detail
        );
    }

    #[test]
    fn a_policy_route_to_a_table_in_a_config_with_a_vrf_with_no_table_is_unknown() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["vrf", "name", "BLUE"],
                serde_json::json!({"description": "no table"}),
            );
        });
        let (t, notes) = build_from(&config);
        assert!(
            notes
                .iter()
                .any(|n| n.contains("route table 100 with a VRF with no table")),
            "{notes:?}"
        );
        let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        let (detail, _, unknown) = step(&a, "r1/pbr");
        assert!(unknown, "{detail}");
        ordinary_main(&t, "192.0.2.30");
        let mut cfg: serde_json::Value = serde_json::from_slice(&config).unwrap();
        cfg["vrf"]["name"]["BLUE"]["table"] = serde_json::json!("1000");
        let repaired = build_from(&serde_json::to_vec(&cfg).unwrap()).0;
        let a = run(&repaired, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        assert!(first(&a).0.contains(&"r1/route-table-100".to_string()));
        assert_eq!(a.verdict(), Some(&exit("pppoe0")));
    }

    #[test]
    fn the_packets_of_an_interface_in_a_vrf_are_unknown_at_the_route_lookup() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["interfaces", "ethernet", "eth1", "vrf"],
                serde_json::json!("BLUE"),
            );
        });
        let (t, _) = build_from(&config);
        let a = run(&t, "eth1", tcp("203.0.113.130", "192.0.2.30", 443));
        let (detail, code, unknown) = step(&a, "r1/route");
        assert!(unknown, "{detail}");
        assert_eq!(code, ReasonCode::IncompleteTable, "{detail}");
        assert_eq!(detail, "no FIB of VRF BLUE");
        let other = run(&t, "eth0", tcp("192.0.2.200", "192.0.2.30", 443));
        let route = step(&other, "r1/route");
        assert!(
            !route.2 && route.0.contains("VRF default") && route.0.contains("eth0.10"),
            "{route:?}"
        );
    }

    #[test]
    fn an_interface_of_a_zone_vrf_has_an_unknown_zone() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["interfaces", "ethernet", "eth1", "vrf"],
                serde_json::json!("BLUE"),
            );
            super::put(
                v,
                &["firewall", "zone", "LAN", "member", "vrf"],
                serde_json::json!("BLUE"),
            );
        });
        let (t, _) = build_from(&config);
        let a = run(&t, "eth1", tcp("203.0.113.130", "192.0.2.30", 443));
        let (detail, code, unknown) = step(&a, "r1/zone-src");
        assert!(unknown, "{detail}");
        assert_eq!(code, ReasonCode::NotInZone, "{detail}");
    }

    #[test]
    fn a_state_rule_does_not_match_new_packets() {
        let config = super::edited(|v| {
            v["firewall"]["global-options"]["state-policy"]
                .as_object_mut()
                .unwrap()
                .remove("established");
            super::put(
                v,
                &["firewall", "ipv4", "name", "GUEST-LAN", "rule", "5"],
                serde_json::json!({"action":"drop","state":"established"}),
            );
        });
        let (t, _) = build_from(&config);
        let a = run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", 8123));
        assert_eq!(a.branch_count(), 1);
        let b = a.branches().next().unwrap();
        let policy = step(&a, "r1/policy");
        assert_eq!(policy.1, ReasonCode::Permitted);
        assert!(
            policy.0.contains("GUEST-LAN") && policy.0.contains("10"),
            "{policy:?}"
        );
        assert_eq!(b.steps.last().unwrap().function.as_str(), "r1/out/eth0.10");
        assert_eq!(code(b.verdict), Some(ReasonCode::NoLink));

        // Replay the same tuple on the established binding at the policy.
        let device = DeviceId::new("r1");
        let mut state = b.state.clone();
        assert_eq!(state.sessions(&device).len(), 1);
        state.advance_phase(&device, 0, rsim_core::SessionPhase::Established);
        let mut ctx = b.ctx.clone();
        ctx.session = Attr::Known(SessionMatch::Forward { device, index: 0 });
        let ack = tcp("192.0.2.70", "192.0.2.50", 8123).with_tcp_flags(0x10);
        let established = PacketSet::single(b.packets.arena(), &ack);
        let deny =
            t.function(&FunctionId::new("r1/policy"))
                .unwrap()
                .apply(&established, &ctx, &state);
        assert_eq!(deny.len(), 1);
        assert_eq!(deny[0].outcome, Outcome::Drop);
        let cause = &deny[0].reason;
        assert!(
            cause.detail.contains("GUEST-LAN") && cause.detail.contains('5'),
            "{cause:?}"
        );
    }

    /// The functions and the verdict of a TCP packet with the flags `flags`
    /// and no session, from 198.51.100.20 port 443 on pppoe0 in the zone WAN
    /// to 192.0.2.50 port 40000 in the zone LAN.
    fn from_wan(t: &Twin, flags: u8) -> (Vec<String>, Verdict) {
        let h = Header::request(ip("198.51.100.20"), ip("192.0.2.50"), PROTO_TCP)
            .with_src_port(443)
            .with_dst_port(40000)
            .with_tcp_flags(flags);
        first(&run(t, "pppoe0", h))
    }

    /// The fixture with the rule 10 of WAN-LAN that accepts new TCP packets,
    /// the default action `default` of WAN-LAN and the action `invalid` of
    /// the state policy for invalid packets.
    fn new_only(invalid: Option<&str>, default: &str) -> Vec<u8> {
        edited(|v| {
            put(
                v,
                &["firewall", "ipv4", "name", "WAN-LAN"],
                serde_json::json!({
                    "default-action": default,
                    "rule": {"10": {"action": "accept", "protocol": "tcp", "state": "new"}}
                }),
            );
            let sp = &mut v["firewall"]["global-options"]["state-policy"];
            match invalid {
                Some(a) => sp["invalid"] = serde_json::json!({"action": a}),
                None => {
                    sp.as_object_mut().unwrap().remove("invalid");
                }
            }
        })
    }

    #[test]
    fn a_syn_ack_with_no_session_is_invalid_and_a_rule_for_new_packets_does_not_accept_it() {
        let accepted = |t: &Twin, flags, rule: &str| {
            let h = Header::request(ip("198.51.100.20"), ip("192.0.2.50"), PROTO_TCP)
                .with_src_port(443)
                .with_dst_port(40000)
                .with_tcp_flags(flags);
            let a = run(t, "pppoe0", h);
            assert_eq!(a.branch_count(), 1);
            let decision = step(&a, "r1/policy");
            assert_eq!(decision.1, ReasonCode::Permitted, "{decision:?}");
            assert!(decision.0.contains(rule), "{decision:?}");
            let (path, v) = first(&a);
            assert_eq!(path.last().unwrap(), "r1/out/eth0.10");
            assert_eq!(code(&v), Some(ReasonCode::NoLink));
        };
        let (t, _) = build_from(&new_only(Some("drop"), "drop"));
        accepted(&t, 0x02, "WAN-LAN/10");
        let (path, v) = from_wan(&t, 0x12);
        assert_eq!(code(&v), Some(ReasonCode::Denied), "{v:?}");
        assert_eq!(path.last().map(String::as_str), Some("r1/session-lookup"));
        let (path, v) = from_wan(&t, 0x02);
        assert_ne!(code(&v), Some(ReasonCode::Denied), "{path:?} {v:?}");
        assert!(path.contains(&"r1/policy".to_string()), "{path:?}");

        let (t, _) = build_from(&new_only(None, "drop"));
        accepted(&t, 0x10, "WAN-LAN/10");
        let (path, v) = from_wan(&t, 0x12);
        assert_eq!(code(&v), Some(ReasonCode::Denied), "{v:?}");
        assert_eq!(path.last().map(String::as_str), Some("r1/policy"));
        let (path, v) = from_wan(&t, 0x10);
        assert_ne!(code(&v), Some(ReasonCode::Denied), "{path:?} {v:?}");

        let (t, _) = build_from(&new_only(None, "accept"));
        accepted(&t, 0x12, "WAN-LAN/default");
        let (path, v) = from_wan(&t, 0x12);
        assert_ne!(code(&v), Some(ReasonCode::Denied), "{path:?} {v:?}");
        assert!(path.contains(&"r1/policy".to_string()), "{path:?}");
    }

    /// The outcomes of the function `f` of `t` for a TCP packet from
    /// 192.0.2.10 on eth0.10 in the zone LAN to `dst` in the zone `to`, with
    /// the session state `session`.
    fn outcomes(
        t: &Twin,
        f: &str,
        (dst, to): (&str, &str),
        session: Option<SessionMatch>,
    ) -> Vec<Outcome> {
        let arena = t.arena(None);
        let input = PacketSet::single(&arena, &tcp("192.0.2.10", dst, 443));
        let ctx = Context {
            device: Attr::Known(DeviceId::new("r1")),
            ingress_interface: Attr::Known(InterfaceId::new("eth0.10")),
            vrf: Attr::Known(VrfId::new("default")),
            src_zone: Attr::Known(ZoneId::new("LAN")),
            dst_zone: Attr::Known(ZoneId::new(to)),
            session: Attr::Known(session.unwrap_or_else(|| SessionMatch::New {
                entry: input.clone(),
            })),
            ..Context::default()
        };
        let func = t
            .function(&FunctionId::new(f))
            .expect("the function exists");
        func.apply(&input, &ctx, &FlowState::new())
            .into_iter()
            .map(|b| b.outcome)
            .collect()
    }

    #[test]
    fn the_state_policy_decides_a_session_before_an_unhandled_global_filter_and_a_new_packet_is_unknown()
     {
        let reply = || {
            Some(SessionMatch::Reply {
                device: DeviceId::new("r1"),
                index: 0,
            })
        };
        let forward = || {
            Some(SessionMatch::Forward {
                device: DeviceId::new("r1"),
                index: 0,
            })
        };
        for (hook, f, target, next) in [
            (
                "forward",
                "r1/filter-forward",
                ("203.0.113.99", "WAN"),
                "r1/policy",
            ),
            (
                "input",
                "r1/filter-in",
                ("192.0.2.1", "LOCAL"),
                "r1/policy-local",
            ),
        ] {
            let filter = |action: &str| {
                super::edited(|v| {
                    super::put(
                        v,
                        &["firewall", "ipv4", hook, "raw"],
                        serde_json::json!({"default-action": "accept"}),
                    );
                    super::put(
                        v,
                        &[
                            "firewall",
                            "global-options",
                            "state-policy",
                            "established",
                            "action",
                        ],
                        serde_json::json!(action),
                    );
                })
            };
            let (t, _) = build_from(&filter("accept"));
            let pass = vec![Outcome::Forward(FunctionId::new(next))];
            assert_eq!(outcomes(&t, f, target, reply()), pass, "{hook}");
            assert_eq!(outcomes(&t, f, target, forward()), pass, "{hook}");
            let new = outcomes(&t, f, target, None);
            assert!(
                !new.is_empty() && new.iter().all(|o| *o == Outcome::Unknown),
                "{hook}: {new:?}"
            );
            let (t, _) = build_from(&filter("drop"));
            assert_eq!(outcomes(&t, f, target, reply()), [Outcome::Drop], "{hook}");
        }
    }

    #[test]
    fn a_packet_on_a_vif_c_below_a_vif_s_with_an_unhandled_stanza_is_unknown() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["interfaces", "ethernet", "eth1", "vif-s", "100"],
                serde_json::json!({
                    "mac": "00:00:5e:00:53:99",
                    "vif-c": {"20": {"address": "198.51.100.1/30"}}
                }),
            );
        });
        let t = build_covered(&config);
        let a = run(&t, "eth1.100.20", tcp("198.51.100.2", "192.0.2.50", 443));
        let (path, v) = first(&a);
        assert!(matches!(v, Verdict::Unknown(_)), "{path:?} {v:?}");
        assert!(
            path.contains(&"r1/in/eth1.100.20/unhandled".to_string()),
            "{path:?}"
        );
        let doc = read_json(&config).unwrap();
        let mac = doc
            .root
            .at(&["interfaces", "ethernet", "eth1", "vif-s", "100", "mac"])
            .unwrap();
        let branch = a.branches().next().unwrap();
        let step = branch.steps.last().unwrap();
        assert!(
            step.reason.detail.contains("vif-s/*/mac"),
            "{:?}",
            step.reason
        );
        assert!(
            step.provenance
                .contains(&rsim_core::SourceSpan::line("r1/config", mac.first_line)),
            "{:?}",
            step.provenance
        );
        let sibling = run(&t, "eth1", tcp("203.0.113.130", "203.0.113.129", 443));
        assert!(
            matches!(sibling.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::Denied&&r.detail.contains("zone LOCAL default"))
        );
        assert_eq!(first(&sibling).0.last().unwrap(), "r1/policy-local");
    }

    #[test]
    fn a_packet_on_a_vif_of_vlan_4095_is_unknown() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["interfaces", "ethernet", "eth0", "vif", "4095"],
                serde_json::json!({"address": "198.51.100.5/30"}),
            );
        });
        let t = build_covered(&config);
        let a = run(&t, "eth0.4095", tcp("198.51.100.6", "192.0.2.50", 443));
        let (path, v) = first(&a);
        assert!(matches!(v, Verdict::Unknown(_)), "{path:?} {v:?}");
        assert!(
            path.contains(&"r1/in/eth0.4095/unhandled".to_string()),
            "{path:?}"
        );
        let b = a.branches().next().unwrap();
        let last = b.steps.last().unwrap();
        assert!(last.reason.detail.contains("vif 4095"), "{:?}", last.reason);
        let valid = String::from_utf8(config).unwrap().replace("4095", "4094");
        let sibling = run(
            &build_covered(valid.as_bytes()),
            "eth0.4094",
            tcp("198.51.100.6", "198.51.100.5", 443),
        );
        assert!(
            matches!(sibling.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::Denied&&r.detail.contains("zone LOCAL default"))
        );
        assert_eq!(first(&sibling).0.last().unwrap(), "r1/policy-local");
    }

    #[test]
    fn a_conntrack_stanza_with_only_irrelevant_children_gates_no_packet() {
        use rsim_ingest::estate::{Input, assemble};
        use serde_json::json;
        let mut config = json!({
            "interfaces":{"ethernet":{
                "eth0":{"address":["192.0.2.1/24"]},
                "eth1":{"address":["198.51.100.1/24"]}
            }},
            "firewall":{"ipv4":{"input":{"filter":{
                "default-action":"accept",
                "rule":{"10":{"action":"drop","inbound-interface":{"name":"eth0"},
                    "protocol":"udp","destination":{"port":"53"}}}
            }}}},
            "system":{"host-name":"r1"}
        });
        let build = |cfg: &serde_json::Value| {
            assemble(vec![Input::Vyos {
                name: "r1".into(),
                file: "r1/config".into(),
                config: serde_json::to_vec_pretty(cfg).unwrap(),
                collected: Collected::default(),
            }])
            .builder
            .build()
            .unwrap()
        };
        let base = build(&config);
        for settings in [
            json!({"table-size":"262144"}),
            json!({"table-size":"262144","hash-size":"65536","expect-table-size":"2048"}),
        ] {
            config["system"]["conntrack"] = settings;
            let with_sizes = build(&config);
            for (ingress, src, dst) in [
                ("eth0", "192.0.2.10", "192.0.2.1"),
                ("eth1", "198.51.100.10", "198.51.100.1"),
            ] {
                let header = udp(src, dst, 53);
                let before = run(&base, ingress, header.clone());
                let after = run(&with_sizes, ingress, header);
                if ingress == "eth0" {
                    assert!(matches!(before.verdict(), Some(Verdict::Drop(_))));
                } else {
                    assert!(matches!(before.verdict(), Some(Verdict::Deliver(_))));
                }
                assert_eq!(first(&after), first(&before));
                if ingress == "eth1" {
                    assert_eq!(first(reply_of(&after)), first(reply_of(&before)));
                }
            }
        }
        for (option, selection) in [
            ("modules", json!({"ftp":{}})),
            ("tcp", json!({"loose":"disable"})),
        ] {
            let mut changed = config.clone();
            changed["system"]["conntrack"][option] = selection;
            let t = build(&changed);
            let mut h = tcp("192.0.2.10", "192.0.2.1", 21);
            if option == "tcp" {
                h = h.with_tcp_flags(0x10);
            }
            let a = run(&t, "eth0", h);
            let (detail, _, unknown) = step(&a, "r1/in/eth0/unhandled");
            assert!(
                unknown && detail.contains(&format!("system/conntrack/{option}")),
                "{detail}"
            );
        }
    }

    #[test]
    fn the_packets_of_an_interface_in_a_vrf_are_unknown_with_the_coverage_of_production() {
        use rsim_ingest::estate::{Input, assemble};
        use serde_json::json;
        let config = json!({
            "interfaces":{"ethernet":{
                "eth0":{"address":["192.0.2.1/24"]},
                "eth1":{"address":["198.51.100.1/24"],"vrf":"BLUE"}
            }},
            "vrf":{"name":{"BLUE":{"table":"1000"}}}
        });
        let t = assemble(vec![Input::Vyos {
            name: "r1".into(),
            file: "r1/config".into(),
            config: serde_json::to_vec_pretty(&config).unwrap(),
            collected: Collected::default(),
        }])
        .builder
        .build()
        .unwrap();
        let scoped = run(&t, "eth1", tcp("198.51.100.10", "192.0.2.10", 443));
        let (detail, _, unknown) = step(&scoped, "r1/in/eth1/unhandled");
        assert!(
            unknown && detail.contains("interfaces/ethernet/*/vrf"),
            "{detail}"
        );
        assert!(!first(&scoped).0.iter().any(|f| f == "r1/route"));
        let independent = run(&t, "eth0", tcp("192.0.2.10", "192.0.2.1", 443));
        assert_eq!(
            independent.verdict(),
            Some(&Verdict::Deliver(Destination::Device("r1".into())))
        );
    }

    #[test]
    fn a_local_route_policy_makes_a_forwarded_packet_unknown() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["policy", "local-route", "rule", "10"],
                serde_json::json!({"inbound-interface": "eth0", "set": {"table": "100"}}),
            );
        });
        let t = build_covered(&config);
        let a = run(&t, "eth0", tcp("192.0.2.200", "203.0.113.130", 443));
        let (path, v) = first(&a);
        assert!(matches!(v, Verdict::Unknown(_)), "{path:?} {v:?}");
        let (detail, _, unknown) = step(&a, "r1/in/eth0/unhandled");
        assert!(unknown, "{detail}");
        assert!(
            detail.contains("r1: policy/local-route not lowered"),
            "{detail}"
        );
    }

    #[test]
    fn a_second_local_zone_makes_the_packets_to_the_router_unknown() {
        let (_, base) = first(&run(
            &build().0,
            "eth0.10",
            tcp("192.0.2.10", "192.0.2.1", 22),
        ));
        assert!(!matches!(base, Verdict::Unknown(_)), "{base:?}");
        let config = super::edited(|v| {
            super::put(
                v,
                &["firewall", "zone", "LOCAL2"],
                serde_json::json!({"local-zone": {}, "default-action": "drop"}),
            );
        });
        let (t, _) = build_from(&config);
        let (path, v) = first(&run(&t, "eth0.10", tcp("192.0.2.10", "192.0.2.1", 22)));
        assert!(matches!(v, Verdict::Unknown(_)), "{path:?} {v:?}");
        assert!(path.contains(&"r1/policy-local".to_string()), "{path:?}");
        assert!(
            matches!(v,Verdict::Unknown(r) if r.code==ReasonCode::UnhandledStanza&&r.detail.contains("more than one local zone"))
        );
        let node = read_json(&config).unwrap();
        let local = node.root.at(&["firewall", "zone", "LOCAL2"]).unwrap();
        let a = run(&t, "eth0.10", tcp("192.0.2.10", "192.0.2.1", 22));
        let branch = a.branches().next().unwrap();
        let last = branch.steps.last().unwrap();
        assert!(
            last.provenance.contains(&rsim_core::SourceSpan::new(
                "r1/config",
                local.first_line,
                local.last_line
            )),
            "{:?}",
            last.provenance
        );
        ordinary_main(&t, "192.0.2.30");
    }

    #[test]
    fn a_learned_route_keeps_its_protocol() {
        let mut col = collected();
        col.routes.push(route("198.51.100.0/25", "bgp", "eth1"));
        col.routes.push(route("198.51.100.128/25", "ospf", "eth1"));
        let (t, _) = build_with(CONFIG, &col);
        let mut kinds = std::collections::BTreeMap::new();
        for f in t.functions() {
            let any: &dyn std::any::Any = f.as_ref();
            if let Some(rl) = any.downcast_ref::<rsim_functions::RouteLookup>()
                && let Some(fib) = rl.tables.get(&rsim_core::VrfId::new("default"))
            {
                for (p, r) in fib.entries() {
                    kinds.insert(p.to_string(), r.kind.name());
                }
            }
        }
        assert_eq!(kinds["198.51.100.0/25"], "bgp");
        assert_eq!(kinds["198.51.100.128/25"], "ospf");
        assert_eq!(kinds["0.0.0.0/0"], "static");
        assert_eq!(kinds["192.0.2.0/26"], "connected");
    }

    #[test]
    fn the_bgp_config_of_a_vrf_without_rows_is_unhandled() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["vrf", "name", "BLUE", "protocols", "bgp"],
                serde_json::json!({"system-as": "64496"}),
            );
        });
        let doc = read_json(&config).unwrap();
        let tables = rsim_ingest::route_tables::RouteTables::new(
            collected().routes.iter().map(|r| r.vrf.to_string()),
            vyos::dynamic_vrfs(&doc),
        );
        let table = vyos::table(&tables);
        let network = ["address-family", "ipv4-unicast", "redistribute"];
        let main: Vec<&str> = ["protocols", "bgp"]
            .iter()
            .chain(&network)
            .copied()
            .collect();
        assert_eq!(table.state(&main), rsim_ingest::State::Irrelevant);
        let blue: Vec<&str> = ["vrf", "name", "BLUE", "protocols", "bgp"]
            .iter()
            .chain(&network)
            .copied()
            .collect();
        assert_eq!(table.state(&blue), rsim_ingest::State::Unhandled);
        // The process and its neighbour lines are handled in each VRF.
        for path in [
            &["protocols", "bgp"][..],
            &["vrf", "name", "BLUE", "protocols", "bgp"],
            &["vrf", "name", "BLUE", "protocols", "bgp", "system-as"],
            &[
                "vrf",
                "name",
                "BLUE",
                "protocols",
                "bgp",
                "neighbor",
                "192.0.2.9",
                "remote-as",
            ],
        ] {
            assert_eq!(table.state(path), rsim_ingest::State::Handled, "{path:?}");
        }
    }

    #[test]
    fn a_learned_route_with_no_interface_resolves_through_the_table() {
        let mut col = collected();
        col.routes.push(RouteRow {
            interface: None,
            next_hop: Some("203.0.113.130".into()),
            ..route("198.51.100.0/25", "bgp", "eth1")
        });
        col.routes.push(RouteRow {
            interface: None,
            next_hop: Some("198.51.100.200".into()),
            ..route("198.51.100.128/26", "bgp", "eth1")
        });
        col.routes.push(RouteRow {
            interface: None,
            next_hop: Some("198.51.100.130".into()),
            ..route("198.51.100.192/26", "bgp", "eth1")
        });
        let (t, _) = build_with(CONFIG, &col);
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "198.51.100.9", 443));
        let (detail, _, unknown) = step(&a, "r1/route");
        assert!(!unknown, "{detail}");
        assert_eq!(
            detail,
            "198.51.100.0/25 (bgp) in VRF default via 203.0.113.130 on eth1"
        );
        // FRR gives a recursive next hop and the next hop that resolves it.
        let mut col = collected();
        col.routes.push(RouteRow {
            interface: None,
            next_hop: Some("198.51.100.250".into()),
            ..route("198.51.100.0/25", "bgp", "eth1")
        });
        col.routes.push(RouteRow {
            next_hop: Some("203.0.113.130".into()),
            ..route("198.51.100.0/25", "bgp", "eth1")
        });
        let (t2, _) = build_with(CONFIG, &col);
        let a = run(&t2, "eth0.10", tcp("192.0.2.30", "198.51.100.9", 443));
        let (detail, _, unknown) = step(&a, "r1/route");
        assert!(!unknown, "{detail}");
        assert_eq!(
            detail,
            "198.51.100.0/25 (bgp) in VRF default via 203.0.113.130 on eth1"
        );
        // A loop between 2 routes.
        let a = run(&t, "eth0.10", tcp("192.0.2.30", "198.51.100.140", 443));
        let (detail, code, unknown) = step(&a, "r1/route");
        assert!(unknown, "{detail}");
        assert_eq!(code, ReasonCode::IncompleteTable);
        assert_eq!(
            detail,
            "route 198.51.100.128/26 (bgp) in VRF default, next hop not resolved: 198.51.100.200"
        );
    }

    fn main_fib_prefixes(t: &Twin) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for f in t.functions() {
            let any: &dyn std::any::Any = f.as_ref();
            if let Some(rl) = any.downcast_ref::<rsim_functions::RouteLookup>()
                && let Some(fib) = rl.tables.get(&rsim_core::VrfId::new("default"))
            {
                for (p, _) in fib.entries() {
                    out.insert(p.to_string());
                }
            }
        }
        out
    }

    #[test]
    fn a_disabled_interface_has_no_local_route() {
        let (t, _) = build();
        let mut expected = main_fib_prefixes(&t);
        assert!(expected.remove("192.0.2.254/32"));
        assert!(expected.contains("192.0.2.0/26") && expected.contains("192.0.2.1/32"));
        let config = super::edited(|v| {
            super::put(
                v,
                &["interfaces", "dummy", "dum0", "disable"],
                serde_json::json!({}),
            );
        });
        let (t, _) = build_from(&config);
        assert!(!main_fib_prefixes(&t).contains("192.0.2.254/32"));
        assert_eq!(main_fib_prefixes(&t), expected);
    }

    #[test]
    fn a_destination_nat_rule_matches_only_ipv4_packets() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["nat", "destination", "rule", "10"],
                serde_json::json!({
                    "protocol": "tcp",
                    "destination": {"port": "443"},
                    "translation": {"address": "192.0.2.50"}
                }),
            );
        });
        let (t, _) = build_from(&config);
        let mut found = BTreeSet::new();
        for f in t.functions() {
            let any: &dyn std::any::Any = f.as_ref();
            if let Some(d) = any.downcast_ref::<rsim_functions::DestinationNat>() {
                match &d.rules[0].body {
                    rsim_functions::RuleBody::Handled { predicate, .. } => {
                        assert_eq!(
                            *predicate.upper().src_ip(),
                            rsim_core::AddrCond::In(vec!["0.0.0.0/0".parse::<Prefix>().unwrap()])
                        );
                    }
                    b => panic!("{b:?}"),
                }
                assert_eq!(d.rules.len(), 1);
                assert_eq!(d.rules[0].name, "dnat/10");
                assert!(found.insert(f.id().to_string()));
            }
        }
        assert_eq!(
            found,
            BTreeSet::from(["r1/dnat".to_string(), "r1/dnat/route-table-100".to_string()])
        );
        let packet = tcp("2001:db8:1::1", "2001:db8:2::1", 443);
        for id in found {
            let input = PacketSet::single(&t.arena(None), &packet);
            let ctx = Context {
                session: Attr::Known(SessionMatch::New {
                    entry: input.clone(),
                }),
                ingress_interface: Attr::Known(InterfaceId::new("eth0.10")),
                ..Context::default()
            };
            let out =
                t.function(&FunctionId::new(id))
                    .unwrap()
                    .apply(&input, &ctx, &FlowState::new());
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].reason.code, ReasonCode::NotTranslated);
            assert_eq!(out[0].packets, input);
        }
    }

    #[test]
    fn the_span_of_a_port_is_its_own_row_of_the_links_table() {
        let row = |name: &str, n: u64| rsim_ingest::collected::LinkRow {
            interface: name.into(),
            mac: Some("00:00:5e:00:53:20".into()),
            admin_up: None,
            oper_state: None,
            parent: None,
            vlan: None,
            span: row_span("r1", "links", "b4", n),
        };
        let mut col = collected();
        col.links = vec![row("bond0", 0), row("eth2", 1)];
        let cfg = vyos::read(&read_json(CONFIG).unwrap());
        let sum = vyos::link_summary("r1", "r1/config".into(), &cfg, &col);
        assert_eq!(sum.port_spans["eth2"], row_span("r1", "links", "b4", 1));
    }

    #[test]
    fn the_loopback_network_of_lo_gives_no_connected_route() {
        let mut col = collected();
        col.routes.clear();
        col.addresses.push(AddressRow {
            interface: "lo".into(),
            prefix: "127.0.0.1/8".into(),
            span: row_span("r1", "addresses", "b2", 1),
        });
        let (t, _) = build_with(CONFIG, &col);
        let a = run(&t, "eth0", tcp("192.0.2.200", "127.0.0.5", 443));
        let steps: Vec<String> = a
            .branches()
            .flat_map(|b| b.steps.into_iter().map(|s| format!("{:?}", s.reason)))
            .collect();
        assert!(
            !steps.iter().any(|s| s.contains("127.0.0.0/8")),
            "{steps:#?}"
        );
        let f = t.function(&FunctionId::new("r1/route")).unwrap();
        let any: &dyn std::any::Any = f.as_ref();
        let fib = &any
            .downcast_ref::<rsim_functions::RouteLookup>()
            .unwrap()
            .tables[&VrfId::new("default")];
        assert_eq!(
            fib.get(&"127.0.0.1/32".parse().unwrap()).unwrap().kind,
            rsim_functions::RouteKind::Local
        );
        assert!(fib.get(&"127.0.0.0/8".parse().unwrap()).is_none());
        let b = a.branches().next().unwrap();
        let last = b.steps.last().unwrap();
        assert_eq!(last.function.as_str(), "r1/route");
        assert_eq!(
            last.reason.code,
            ReasonCode::NotCollected,
            "{:?}",
            last.reason
        );
        assert!(
            last.reason
                .detail
                .contains(rsim_ingest::route_tables::TABLE_NOT_COLLECTED),
            "{:?}",
            last.reason
        );
    }

    #[test]
    fn a_state_option_of_a_policy_route_rule_gives_match_bounds() {
        let config = super::edited(|v| {
            super::put(
                v,
                &["policy", "route", "PBR-LAN", "rule", "20", "state"],
                serde_json::json!("new"),
            );
        });
        let (t, notes) = build_from(&config);
        assert!(
            notes.contains(&"PBR-LAN/20: match bounds for state".to_string()),
            "{notes:?}"
        );
        let (_, notes) = build();
        assert!(!notes.iter().any(|n| n.contains("for state")), "{notes:?}");
        let a = run(&t, "eth0.10", tcp("192.0.2.10", "203.0.113.99", 443));
        let decision = step(&a, "r1/pbr");
        assert!(
            decision.2 && decision.0.contains("PBR-LAN/20"),
            "{decision:?}"
        );
        ordinary_main(&t, "192.0.2.30");
    }

    /// An unread row of the table `table` with the interface `interface`.
    fn unread(table: &'static str, interface: Option<&str>, i: u64) -> UnreadRow {
        UnreadRow {
            table,
            interface: interface.map(Into::into),
            span: row_span("r1", table, "b9", i),
        }
    }

    #[test]
    fn a_neighbour_row_that_is_not_read_makes_each_next_hop_of_its_interface_unknown() {
        // eth0.10 has the neighbour 192.0.2.50 and no link.
        let next_hop = |col: &Collected| {
            let (t, _) = build_with(CONFIG, col);
            let (path, v) = first(&run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", 8123)));
            (path.last().cloned(), code(&v))
        };
        let resolved = (Some("r1/out/eth0.10".to_string()), Some(ReasonCode::NoLink));
        assert_eq!(next_hop(&collected()), resolved);
        for iface in [Some("eth0.10"), None] {
            let mut col = collected();
            col.unread_rows.push(unread("neighbours", iface, 1));
            assert_eq!(
                next_hop(&col),
                (
                    Some("r1/nexthop".to_string()),
                    Some(ReasonCode::IncompleteTable)
                ),
                "{iface:?}"
            );
        }
        let mut col = collected();
        col.unread_rows.push(unread("neighbours", Some("eth1"), 1));
        assert_eq!(next_hop(&col), resolved);
    }

    #[test]
    fn a_links_row_that_is_not_read_makes_each_packet_that_enters_the_router_unknown() {
        let mut col = collected();
        col.unread_rows.push(unread("links", None, 0));
        let (t, notes) = build_with(CONFIG, &col);
        for (iface, h) in [
            ("eth0", tcp("192.0.2.200", "198.51.100.9", 443)),
            ("eth0.110", tcp("192.0.2.70", "192.0.2.50", 8123)),
        ] {
            let a = run(&t, iface, h);
            let (_, v) = first(&a);
            assert!(matches!(v, Verdict::Unknown(_)), "{iface}: {v:?}");
            let (detail, _, unknown) = step(&a, &format!("r1/in/{iface}/unhandled"));
            assert!(unknown, "{iface}: {detail}");
            assert!(
                detail.contains(&format!("r1: {LINKS_NOT_READ}")),
                "{iface}: {detail}"
            );
        }
        let (t, _) = build();
        let (_, v) = first(&run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", 8123)));
        assert_eq!(code(&v), Some(ReasonCode::NoLink), "{v:?} {notes:?}");
    }

    #[test]
    fn a_links_row_of_an_interface_that_is_not_read_makes_only_that_interface_unknown() {
        let mut col = collected();
        col.unread_rows.push(unread("links", Some("eth0.10"), 2));
        let (t, _) = build_with(CONFIG, &col);
        // The ingress.
        let a = run(&t, "eth0.10", tcp("192.0.2.20", "198.51.100.9", 443));
        let (_, v) = first(&a);
        assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
        let (detail, _, unknown) = step(&a, "r1/in/eth0.10/unhandled");
        assert!(unknown, "{detail}");
        assert!(
            detail.contains(&format!("eth0.10: {LINKS_NOT_READ}")),
            "{detail}"
        );
        // The egress of a route on another interface.
        let outbound = run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.50", 8123));
        let branch = outbound.branches().next().unwrap();
        let stop = branch.steps.last().unwrap();
        assert!(
            stop.reason
                .detail
                .contains(&format!("eth0.10: {LINKS_NOT_READ}")),
            "{:?}",
            stop.reason
        );
        assert!(stop.provenance.contains(&col.unread_rows[0].span));
        let (path, v) = first(&outbound);
        assert_eq!(
            path.last().map(String::as_str),
            Some("r1/out/eth0.10"),
            "{path:?}"
        );
        assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
        // Another interface of the router keeps its result.
        let (_, v) = first(&run(&t, "eth0.110", udp("192.0.2.70", "192.0.2.65", 53)));
        assert_eq!(v, Verdict::Deliver(Destination::Device("r1".into())));
        let (_, v) = first(&run(&t, "eth0.110", tcp("192.0.2.70", "192.0.2.65", 22)));
        assert_eq!(code(&v), Some(ReasonCode::Denied), "{v:?}");
    }

    #[test]
    fn a_links_row_of_a_wireguard_interface_that_is_not_read_makes_its_egress_unknown() {
        let config = with_snat_port();
        let h = tcp("192.0.2.10", "203.0.113.99", 443);
        let (_, v) = first(&run(
            &build_with(&config, &collected()).0,
            "eth0.10",
            h.clone(),
        ));
        assert_eq!(v, exit("pppoe0"));
        let mut col = collected();
        col.unread_rows.push(unread("links", Some("wg0"), 4));
        let (t, _) = build_with(&config, &col);
        let (path, v) = first(&run(&t, "eth0.10", h));
        assert_eq!(
            path.last().map(String::as_str),
            Some("r1/wireguard/wg0"),
            "{path:?}"
        );
        match v {
            Verdict::Unknown(r) => assert!(
                r.detail.contains(&format!("wg0: {LINKS_NOT_READ}")),
                "{}",
                r.detail
            ),
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn an_address_row_that_is_not_read_makes_each_lookup_of_the_main_table_unknown() {
        for iface in [Some("eth1"), None] {
            let mut col = collected();
            col.unread_rows.push(unread("addresses", iface, 3));
            let (t, notes) = build_with(CONFIG, &col);
            assert!(
                notes
                    .iter()
                    .any(|n| n
                        == &format!("VRF default: {ROUTES_NOT_READ}, each route lookup unknown")),
                "{iface:?}: {notes:?}"
            );
            let a = run(&t, "eth0", tcp("192.0.2.200", "203.0.113.150", 443));
            let (_, v) = first(&a);
            assert!(matches!(v, Verdict::Unknown(_)), "{iface:?}: {v:?}");
            let b = a.branches().next().unwrap();
            let detail = &b.steps.last().unwrap().reason.detail;
            assert!(detail.contains(ROUTES_NOT_READ), "{iface:?}: {detail}");
            let last = b.steps.last().unwrap();
            assert_eq!(last.function.as_str(), "r1/route");
            assert!(last.provenance.contains(&col.unread_rows[0].span));
            let local = run(&t, "eth0.110", udp("192.0.2.70", "192.0.2.65", 53));
            assert_eq!(
                local.verdict(),
                Some(&Verdict::Deliver(Destination::Device("r1".into())))
            );
            col.unread_rows.clear();
            let recovered = run(
                &build_with(CONFIG, &col).0,
                "eth0",
                tcp("192.0.2.200", "203.0.113.150", 443),
            );
            let hit = step(&recovered, "r1/route");
            assert!(
                !hit.2 && hit.0.contains("203.0.113.128/25") && hit.0.contains("eth1"),
                "{hit:?}"
            );
        }
    }

    #[test]
    fn a_default_route_is_no_edge_when_an_address_row_of_the_twin_is_not_read() {
        let (t, notes) = build_read(CONFIG, &default_via_eth1(), &BTreeSet::new(), false);
        assert!(
            notes
                .iter()
                .any(|n| n == "default route edges not marked: address rows of the twin not read"),
            "{notes:?}"
        );
        let (path, v) = first(&run(&t, "eth0", tcp("192.0.2.200", "198.18.0.1", 443)));
        assert!(path.ends_with(&["r1/out/eth1".to_string()]), "{path:?}");
        assert_eq!(code(&v), Some(ReasonCode::NoLink), "{v:?}");
        let (t, _) = build_read(CONFIG, &default_via_eth1(), &BTreeSet::new(), true);
        let (_, v) = first(&run(&t, "eth0", tcp("192.0.2.200", "198.18.0.1", 443)));
        assert_eq!(v, exit("eth1"));
    }

    #[test]
    fn a_speed_row_that_is_not_read_leaves_out_the_speed_of_each_interface() {
        let mut col = collected();
        col.speeds.push(SpeedRow {
            interface: "eth1".into(),
            mbps: Some(1000),
            duplex: Some("full".into()),
            span: row_span("r1", "link_speeds", "b8", 0),
        });
        let facts = vyos::lower::interface_facts(&col, "eth1").expect("eth1 has a speed row");
        assert_eq!(facts.speed_mbps, Some(1000));
        col.unread_rows.push(unread("link_speeds", None, 1));
        assert_eq!(vyos::lower::interface_facts(&col, "eth1"), None);
    }
}

#[test]
fn a_link_that_is_not_up_disables_its_interface_and_the_interfaces_over_it() {
    let mut cfg = vyos::read(&read_json(CONFIG).unwrap());
    let link = |name: &str, admin: bool, oper: &str| rsim_ingest::collected::LinkRow {
        interface: name.into(),
        mac: None,
        admin_up: Some(admin),
        oper_state: Some(oper.into()),
        parent: None,
        vlan: None,
        span: rsim_core::SourceSpan::line("r1/links", 1),
    };
    let links = [
        link("eth0", true, "UNKNOWN"),
        link("eth1", false, "DOWN"),
        link("eth2", true, "LOWERLAYERDOWN"),
    ];
    let mut off = vyos::lower::disable_down_links(&mut cfg, &links);
    off.sort();
    assert_eq!(off, ["eth1", "eth2", "pppoe0"]);
    let eth0 = cfg.interfaces.iter().find(|i| i.name == "eth0").unwrap();
    assert!(!eth0.disabled);
}

mod links {
    use std::collections::{BTreeMap, BTreeSet};

    use rsim_core::{FunctionId, SourceSpan};
    use rsim_ingest::collected::{Collected, LinkRow, row_span};
    use rsim_ingest::links::{Neighbour, Summary, join};
    use rsim_ingest::{read_json, vyos};

    const CISCO_PORT: &str = "GigabitEthernet0/0/0/1";

    /// The summary of the VyOS router `r1` with the host name `edge1` and
    /// the port `eth1`, with the section `lldp` that `lldp` gives.
    fn router(lldp: Option<Result<Vec<Neighbour>, String>>) -> Summary {
        let cfg = vyos::read(
            &read_json(
                br#"{"interfaces":{"ethernet":{"eth1":{"address":["192.0.2.1/30"]}}},"system":{"host-name":"edge1"}}"#,
            )
            .unwrap(),
        );
        let col = Collected {
            links: vec![LinkRow {
                interface: "eth1".into(),
                mac: Some("00:00:5e:00:53:11".into()),
                admin_up: Some(true),
                oper_state: Some("UP".into()),
                parent: None,
                vlan: None,
                span: row_span("r1", "links", "b1", 0),
            }],
            lldp,
            ..Collected::default()
        };
        vyos::link_summary("r1", "r1/config".into(), &cfg, &col)
    }

    /// A Cisco router `core1` with a neighbour section, whose port names
    /// the device and the port of `remote`.
    fn cisco(remote: Option<(&str, &str)>) -> Summary {
        let mut s = Summary {
            host_name: Some("core1".into()),
            neighbour_section: true,
            ..Summary::default()
        };
        s.entries.insert(
            CISCO_PORT.into(),
            FunctionId::new(format!("core1/handoff/{CISCO_PORT}")),
        );
        s.port_macs
            .insert(CISCO_PORT.into(), "00:00:5e:00:53:a1".parse().unwrap());
        if let Some((name, port)) = remote {
            s.neighbours.push(Neighbour {
                port: CISCO_PORT.into(),
                name: Some(name.into()),
                remote_port: Some(port.into()),
                chassis: None,
                port_mac: port.parse().ok(),
                span: SourceSpan::row("core1/lldp@b1", 1),
            });
        }
        s
    }

    /// The far entry functions of each port of the join.
    fn peers(r1: Summary, core1: Summary) -> BTreeMap<String, Vec<String>> {
        let devices = BTreeMap::from([("core1".to_string(), core1), ("r1".to_string(), r1)]);
        let j = join(&devices, &BTreeSet::new(), &BTreeSet::new());
        let mut out = BTreeMap::new();
        for (d, ext) in &j.devices {
            for (p, list) in &ext.peers {
                out.insert(
                    format!("{d}:{p}"),
                    list.iter().map(|x| x.target.to_string()).collect(),
                );
            }
        }
        out
    }

    fn linked() -> BTreeMap<String, Vec<String>> {
        BTreeMap::from([
            (
                format!("core1:{CISCO_PORT}"),
                vec!["r1/handoff/eth1".to_string()],
            ),
            (
                "r1:eth1".to_string(),
                vec![format!("core1/handoff/{CISCO_PORT}")],
            ),
        ])
    }

    fn vyos_row(port: &str) -> Neighbour {
        Neighbour {
            port: "eth1".into(),
            name: Some("core1".into()),
            remote_port: Some(port.into()),
            chassis: None,
            port_mac: None,
            span: SourceSpan::row("r1/lldp@b2", 1),
        }
    }

    #[test]
    fn the_host_name_of_the_config_is_the_host_name_of_the_summary() {
        assert_eq!(router(None).host_name.as_deref(), Some("edge1"));
    }

    #[test]
    fn a_cisco_lldp_row_to_the_vyos_host_name_and_port_name_links_the_vyos_port() {
        assert_eq!(
            peers(router(None), cisco(Some(("edge1", "eth1")))),
            linked()
        );
        assert_eq!(
            peers(router(None), cisco(Some(("edge1.example.net", "eth1")))),
            linked()
        );
        // The port ID of `lldpd` for a port with no interface alias is the
        // MAC of the port.
        assert_eq!(
            peers(router(None), cisco(Some(("edge1", "00:00:5e:00:53:11")))),
            linked()
        );
    }

    #[test]
    fn a_vyos_lldp_row_links_the_cisco_port() {
        let r1 = router(Some(Ok(vec![vyos_row(CISCO_PORT)])));
        assert!(r1.neighbour_section);
        assert_eq!(peers(r1, cisco(Some(("edge1", "eth1")))), linked());
        // A Cisco neighbour section with no record of the link does not
        // confirm it.
        let r1 = router(Some(Ok(vec![vyos_row(CISCO_PORT)])));
        assert_eq!(peers(r1, cisco(None)), BTreeMap::new());
        // With no Cisco neighbour section, the VyOS row alone gives the link.
        let r1 = router(Some(Ok(vec![vyos_row(CISCO_PORT)])));
        let core1 = Summary {
            neighbour_section: false,
            ..cisco(None)
        };
        assert_eq!(peers(r1, core1), linked());
    }

    #[test]
    fn a_vyos_lldp_section_that_is_not_read_gives_no_neighbour_section() {
        let r1 = router(Some(Err("no list lldp".into())));
        assert!(!r1.neighbour_section && r1.neighbours.is_empty());
        assert_eq!(peers(r1, cisco(Some(("edge1", "eth1")))), linked());
    }
}
