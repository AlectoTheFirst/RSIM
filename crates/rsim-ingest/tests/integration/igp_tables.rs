//! The IGP candidates of `igp_tables` of NX-OS, IOS-XR and IOS-XE against
//! the IGP candidates of the full lowering, on the synthetic fixtures.

use std::collections::BTreeMap;

use rsim_ingest::collected::{Collected, RouteRow, row_span};
use rsim_ingest::links::External;
use rsim_ingest::route_tables::RouteTables;
use rsim_ingest::scenario::{DeviceScenario, Pass};
use rsim_ingest::{iosxe, iosxr, nxos};
use rsim_routing::ThroughDefault;

type Sections = BTreeMap<String, (Vec<u8>, String)>;

fn read(path: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{path}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// The sections of `names` with a fixture in `folder`, with the prefix and
/// the extension of their files.
fn sections(device: &str, folder: &str, prefix: &str, ext: &str, names: &[&str]) -> Sections {
    names
        .iter()
        .filter_map(|n| {
            let path = format!(
                "{}/tests/fixtures/{folder}/{prefix}{n}.{ext}",
                env!("CARGO_MANIFEST_DIR")
            );
            let bytes = std::fs::read(path).ok()?;
            Some((n.to_string(), (bytes, format!("{device}/{n}"))))
        })
        .collect()
}

/// The passes of the lowering: a snapshot and a device of an add-device
/// layer.
fn passes() -> Vec<External> {
    vec![
        External::default(),
        External {
            pass: Pass::Scenario(DeviceScenario {
                added_device: true,
                ..DeviceScenario::default()
            }),
            ..External::default()
        },
    ]
}

fn text<T: std::fmt::Debug>(x: &T) -> String {
    format!("{x:#?}")
}

fn check_iosxr(device: &str, config: &[u8], sections: &Sections) -> usize {
    let doc = iosxr::read_text(config);
    let tables = RouteTables::new(iosxr::rib_vrfs(sections), iosxr::dynamic_vrfs(&doc));
    let cfg = iosxr::read(&doc, &iosxr::table(&tables));
    let file = format!("{device}/config");
    let st = iosxr::lower::state_of(&cfg, sections);
    let mut vrfs = 0;
    for ext in passes() {
        let (low, _) = iosxr::lower(
            device,
            file.as_str().into(),
            &iosxr::profile(),
            &cfg,
            sections,
            &ext,
        );
        let igp = iosxr::lower::igp_tables(
            device,
            file.as_str().into(),
            &iosxr::profile(),
            &cfg,
            &st,
            &ext,
        );
        assert_eq!(text(&igp), text(&low.igp), "{device}");
        vrfs += igp.len();
    }
    vrfs
}

fn check_iosxe(device: &str, config: &[u8], sections: &Sections) -> usize {
    let doc = iosxe::read_text(config);
    let tables = RouteTables::new(iosxe::rib_vrfs(sections), iosxe::dynamic_vrfs(&doc));
    let cfg = iosxe::read(&doc, &iosxe::table(&tables));
    let file = format!("{device}/config");
    let st = iosxe::lower::state_of(&cfg, sections);
    let mut vrfs = 0;
    for ext in passes() {
        let (low, _) = iosxe::lower(
            device,
            file.as_str().into(),
            &iosxe::profile(),
            &cfg,
            sections,
            &ext,
        );
        let igp = iosxe::lower::igp_tables(
            device,
            file.as_str().into(),
            &iosxe::profile(),
            &cfg,
            &st,
            &ext,
        );
        assert_eq!(text(&igp), text(&low.igp), "{device}");
        vrfs += igp.len();
    }
    vrfs
}

fn check_nxos(device: &str, config: &[u8], col: &Collected, sections: &Sections) -> usize {
    let doc = nxos::read_text(config);
    let tables = RouteTables::new(
        col.routes.iter().map(|r| r.vrf.to_string()),
        nxos::dynamic_vrfs(&doc),
    );
    let cfg = nxos::read(&doc, &nxos::table(&tables));
    let file = format!("{device}/config");
    let st = nxos::lower::state_of(&cfg, col, sections);
    let mut vrfs = 0;
    for ext in passes() {
        let (low, _) = nxos::lower(
            device,
            file.as_str().into(),
            &nxos::profile(),
            &cfg,
            col,
            sections,
            &ext,
        );
        let igp = nxos::lower::igp_tables(
            device,
            file.as_str().into(),
            &nxos::profile(),
            &cfg,
            col,
            &st,
            &ext,
        );
        assert_eq!(text(&igp), text(&low.igp), "{device}");
        vrfs += igp.len();
    }
    vrfs
}

#[test]
fn the_igp_tables_of_ios_xr_are_the_igp_tables_of_the_lowering() {
    let s = sections(
        "pe1",
        "iosxr",
        "",
        "txt",
        &[
            "interfaces",
            "vrfs",
            "rib",
            "arp",
            "lldp",
            "cdp",
            "hsrp",
            "vrrp",
            "bundle_members",
        ],
    );
    assert!(check_iosxr("pe1", &read("iosxr/running-config.txt"), &s) > 0);
    for x in ["x1", "x2", "x3"] {
        let s = BTreeMap::from([(
            "rib".to_string(),
            (read(&format!("bgp/{x}-rib.txt")), format!("{x}/rib")),
        )]);
        assert!(check_iosxr(x, &read(&format!("bgp/{x}-config.txt")), &s) > 0);
    }
}

#[test]
fn the_igp_tables_of_ios_xe_are_the_igp_tables_of_the_lowering() {
    let names = [
        "interfaces",
        "rib",
        "arp",
        "acls",
        "lldp",
        "cdp",
        "hsrp",
        "vrrp",
        "vlans",
    ];
    let s = sections("edge1", "iosxe", "", "txt", &names);
    assert!(check_iosxe("edge1", &read("iosxe/running-config.txt"), &s) > 0);
    let s = sections("acc1", "iosxe", "switch-", "txt", &names);
    assert!(check_iosxe("acc1", &read("iosxe/switch-config.txt"), &s) > 0);
}

/// The rules of each VRF of the IGP tables of the IOS-XE fixture with the
/// lines `config` after its static routes, the lines `red` at the start of
/// the IPv4 family of the VRF RED of `router bgp`, and the lines `rib` after
/// a static route of its route table section. The route table section holds
/// no row with an IPv6 next hop, so that each line of the global table is
/// read.
fn iosxe_rules(config: &str, red: &str, rib: &str) -> BTreeMap<String, rsim_routing::DefaultRules> {
    let names = [
        "interfaces",
        "rib",
        "arp",
        "acls",
        "lldp",
        "cdp",
        "hsrp",
        "vrrp",
    ];
    let mut sections = sections("edge1", "iosxe", "", "txt", &names);
    let row = "S        198.51.100.64/26 [1/0] via 198.51.100.5\n";
    let (text, _) = sections.get_mut("rib").unwrap();
    let rows = String::from_utf8(text.clone()).unwrap();
    assert!(rows.contains(row));
    let unread = "B        198.51.100.192/27 [20/0] via 2001:db8::9, 1d00h\n";
    assert!(rows.contains(unread));
    *text = rows
        .replacen(unread, "", 1)
        .replacen(row, &format!("{row}{rib}"), 1)
        .into_bytes();
    let last = "ip route 198.51.100.128 255.255.255.128 198.51.100.1\n";
    let text = String::from_utf8(read("iosxe/running-config.txt")).unwrap();
    let family = " address-family ipv4 vrf RED\n";
    assert!(text.contains(last) && text.contains(family));
    let config = text
        .replacen(last, &format!("{last}{config}"), 1)
        .replacen(family, &format!("{family}{red}"), 1)
        .into_bytes();
    let doc = iosxe::read_text(&config);
    let tables = RouteTables::new(iosxe::rib_vrfs(&sections), iosxe::dynamic_vrfs(&doc));
    let cfg = iosxe::read(&doc, &iosxe::table(&tables));
    let st = iosxe::lower::state_of(&cfg, &sections);
    let igp = iosxe::lower::igp_tables(
        "edge1",
        "edge1/config".into(),
        &iosxe::profile(),
        &cfg,
        &st,
        &External::default(),
    );
    assert!(!igp.is_empty());
    igp.into_iter()
        .map(|(v, r)| (v, r.through_default))
        .collect()
}

/// The rule of each VRF for an IPv4 static route, each the same.
fn static_ipv4(rules: &BTreeMap<String, rsim_routing::DefaultRules>) -> ThroughDefault {
    let all: std::collections::BTreeSet<String> = rules
        .values()
        .map(|r| format!("{:?}", r.static_ipv4))
        .collect();
    assert_eq!(all.len(), 1, "{rules:?}");
    rules.values().next().unwrap().static_ipv4
}

#[test]
fn the_ios_xe_rules_of_a_computed_next_hop_through_a_default_route() {
    let rules = iosxe_rules("", "", "");
    assert_eq!(
        rules.keys().map(String::as_str).collect::<Vec<_>>(),
        ["MGMT", "RED", "default"]
    );
    for (vrf, r) in &rules {
        assert_eq!(
            *r,
            rsim_routing::DefaultRules {
                static_ipv4: ThroughDefault::NotKnown,
                static_ipv6: ThroughDefault::DoesNotResolve,
                other: ThroughDefault::Resolves,
            },
            "{vrf}"
        );
    }
    let rules = iosxe_rules(
        "ip route static install-routes-recurse-via-nexthop\nipv6 route static resolve default\n",
        "",
        "",
    );
    assert_eq!(
        rules.keys().map(String::as_str).collect::<Vec<_>>(),
        ["MGMT", "RED", "default"]
    );
    for (vrf, r) in &rules {
        assert_eq!(r.static_ipv4, ThroughDefault::NotKnown, "{vrf}");
        assert_eq!(r.static_ipv6, ThroughDefault::Resolves, "{vrf}");
    }
}

#[test]
fn the_collected_table_of_ios_xe_shows_the_rule_of_a_static_route_through_a_default_route() {
    let line = "ip route 198.51.100.240 255.255.255.240 192.0.2.77\n";
    let held = iosxe_rules(
        line,
        "",
        "S        198.51.100.240/28 [1/0] via 192.0.2.77\n",
    );
    assert_eq!(static_ipv4(&held), ThroughDefault::Resolves);
    let missing = iosxe_rules(line, "", "");
    assert_eq!(static_ipv4(&missing), ThroughDefault::DoesNotResolve);
}

#[test]
fn the_ios_xe_rule_of_a_bgp_next_hop_through_a_default_route_follows_bgp_nexthop_route_map() {
    let other = |config: &str| {
        let rules = iosxe_rules(config, "  bgp nexthop route-map NH\n", "");
        assert_eq!(rules["default"].other, ThroughDefault::Resolves);
        rules["RED"].other
    };
    let deny = "ip prefix-list NODEF seq 5 deny 0.0.0.0/0\n\
                ip prefix-list NODEF seq 10 permit 0.0.0.0/0 le 32\n\
                route-map NH permit 10\n match ip address prefix-list NODEF\n";
    assert_eq!(other(deny), ThroughDefault::DoesNotResolve);
    assert_eq!(other("route-map NH permit 10\n"), ThroughDefault::Resolves);
    let community = "ip community-list 7 permit 64500:7\n\
                     route-map NH permit 10\n match community 7\n";
    assert_eq!(other(community), ThroughDefault::NotKnown);
    assert_eq!(other(""), ThroughDefault::NotKnown);
    let row = "B        203.0.113.192/26 [200/0] via 192.0.2.88, 1d00h\n";
    let held = iosxe_rules(deny, "  bgp nexthop route-map NH\n", row);
    assert_eq!(held["RED"].other, ThroughDefault::NotKnown);
}

/// The rules of the default VRF of the NX-OS device `n1` with the lines
/// `config` after its config, the line `bgp` after its `router bgp` line,
/// and the selected route rows `rows` after a static default route of each
/// family and the rows of its interface.
fn nxos_rules(config: &str, bgp: &str, rows: &[(&str, &str, &str)]) -> rsim_routing::DefaultRules {
    let mut all = vec![
        ("0.0.0.0/0", "static", Some("198.51.100.2"), None),
        ("::/0", "static", Some("2001:db8::2"), None),
        ("198.51.100.0/30", "direct", None, Some("Ethernet1/1")),
        ("198.51.100.1/32", "local", None, Some("Ethernet1/1")),
    ];
    all.extend(
        rows.iter()
            .map(|(p, protocol, hop)| (*p, *protocol, Some(*hop), None)),
    );
    let routes = all
        .iter()
        .enumerate()
        .map(|(i, (prefix, protocol, hop, iface))| RouteRow {
            vrf: "default".into(),
            prefix: (*prefix).into(),
            protocol: (*protocol).into(),
            selected: true,
            next_hop: hop.map(Into::into),
            interface: iface.map(Into::into),
            kind: None,
            active: None,
            span: row_span("n1", "routes", "b1", i as u64),
            distance: None,
            metric: None,
        })
        .collect();
    let col = Collected {
        routes,
        ..Collected::default()
    };
    let head = "router bgp 64501\n";
    let text = String::from_utf8(read("bgp/n1-config.txt")).unwrap();
    assert!(text.contains(head));
    let text = format!(
        "{}\n{config}",
        text.replacen(head, &format!("{head}{bgp}"), 1)
    );
    let doc = nxos::read_text(text.as_bytes());
    let tables = RouteTables::new(
        col.routes.iter().map(|r| r.vrf.to_string()),
        nxos::dynamic_vrfs(&doc),
    );
    let cfg = nxos::read(&doc, &nxos::table(&tables));
    let st = nxos::lower::state_of(&cfg, &col, &BTreeMap::new());
    let igp = nxos::lower::igp_tables(
        "n1",
        "n1/config".into(),
        &nxos::profile(),
        &cfg,
        &col,
        &st,
        &External::default(),
    );
    let rules: BTreeMap<String, rsim_routing::DefaultRules> = igp
        .into_iter()
        .map(|(v, r)| (v, r.through_default))
        .collect();
    rules["default"]
}

#[test]
fn the_collected_table_of_nx_os_shows_the_rule_of_a_static_route_through_a_default_route() {
    let v4 = "ip route 198.51.100.128/25 192.0.2.200\n";
    let held = nxos_rules(v4, "", &[("198.51.100.128/25", "static", "192.0.2.200")]);
    assert_eq!(held.static_ipv4, ThroughDefault::Resolves);
    assert_eq!(held.static_ipv6, ThroughDefault::NotKnown);
    let missing = nxos_rules(v4, "", &[]);
    assert_eq!(missing.static_ipv4, ThroughDefault::DoesNotResolve);
    let v6 = "ipv6 route 2001:db8:5::/48 2001:db8:ff::1\n";
    let held = nxos_rules(v6, "", &[("2001:db8:5::/48", "static", "2001:db8:ff::1")]);
    assert_eq!(held.static_ipv6, ThroughDefault::Resolves);
    assert_eq!(held.static_ipv4, ThroughDefault::NotKnown);
    let missing = nxos_rules(v6, "", &[]);
    assert_eq!(missing.static_ipv6, ThroughDefault::DoesNotResolve);
}

#[test]
fn the_nx_os_rule_of_a_bgp_next_hop_through_a_default_route() {
    let bgp = [("203.0.113.0/26", "bgp", "192.0.2.99")];
    assert_eq!(nxos_rules("", "", &[]).other, ThroughDefault::Resolves);
    assert_eq!(nxos_rules("", "", &bgp).other, ThroughDefault::Resolves);
    let suppress = "  nexthop suppress-default-resolution\n";
    assert_eq!(
        nxos_rules("", suppress, &[]).other,
        ThroughDefault::DoesNotResolve
    );
    assert_eq!(
        nxos_rules("", suppress, &bgp).other,
        ThroughDefault::NotKnown
    );
}

/// The rules of each VRF of the IGP tables of the IOS-XR device `config`
/// with the sections `sections`.
fn iosxr_rules(config: &str, sections: &Sections) -> BTreeMap<String, rsim_routing::DefaultRules> {
    let doc = iosxr::read_text(config.as_bytes());
    let tables = RouteTables::new(iosxr::rib_vrfs(sections), iosxr::dynamic_vrfs(&doc));
    let cfg = iosxr::read(&doc, &iosxr::table(&tables));
    let st = iosxr::lower::state_of(&cfg, sections);
    let igp = iosxr::lower::igp_tables(
        "x1",
        "x1/config".into(),
        &iosxr::profile(),
        &cfg,
        &st,
        &External::default(),
    );
    igp.into_iter()
        .map(|(v, r)| (v, r.through_default))
        .collect()
}

/// The rules of the default VRF of the IOS-XR device `x1` with the static
/// route 2001:db8:5::/48 through 2001:db8:ff::1, the line `bgp` after its
/// `router bgp` line, and the IPv6 route table with a static default route
/// and the rows `rib6`.
fn x1_rules(bgp: &str, rib6: &str) -> rsim_routing::DefaultRules {
    let head = "router bgp 64502\n";
    let text = String::from_utf8(read("bgp/x1-config.txt")).unwrap();
    assert!(text.contains(head) && text.ends_with("end\n"));
    let statics = "router static\n address-family ipv6 unicast\n  ::/0 2001:db8:0:1::2\n  \
                   2001:db8:5::/48 2001:db8:ff::1\n !\n!\n";
    let config = text.replacen(head, &format!("{head}{bgp}"), 1).replacen(
        "end\n",
        &format!("{statics}end\n"),
        1,
    );
    let table6 = format!(
        "Tue Nov 17 10:00:02.000 UTC\n\n\
         Codes: C - connected, S - static, R - RIP, B - BGP, (>) - Diversion path\n\
         \x20      U - per-user static route, o - ODR, L - local, G  - DAGR, l - LISP\n\n\
         Gateway of last resort is 2001:db8:0:1::2 to network ::\n\n\
         S*   ::/0\n\
         \x20     [1/0] via 2001:db8:0:1::2, 1d02h\n\
         C    2001:db8:0:1::/64 is directly connected,\n\
         \x20     1d02h, TenGigE0/0/0/0\n{rib6}"
    );
    let sections = BTreeMap::from([
        (
            "rib".to_string(),
            (read("bgp/x1-rib.txt"), "x1/rib".to_string()),
        ),
        (
            "rib_ipv6".to_string(),
            (table6.into_bytes(), "x1/rib_ipv6".to_string()),
        ),
    ]);
    iosxr_rules(&config, &sections)["default"]
}

#[test]
fn the_collected_table_of_ios_xr_shows_the_rule_of_an_ipv6_static_route_through_a_default_route() {
    let held = x1_rules(
        "",
        "S    2001:db8:5::/48\n      [1/0] via 2001:db8:ff::1, 1d02h\n",
    );
    assert_eq!(held.static_ipv6, ThroughDefault::Resolves);
    assert_eq!(x1_rules("", "").static_ipv6, ThroughDefault::DoesNotResolve);
}

#[test]
fn the_ios_xr_rule_of_a_bgp_next_hop_through_a_default_route_follows_allow_default() {
    assert_eq!(x1_rules("", "").other, ThroughDefault::DoesNotResolve);
    let allow = " nexthop resolution allow-default\n";
    assert_eq!(x1_rules(allow, "").other, ThroughDefault::Resolves);
    let s = sections(
        "pe1",
        "iosxr",
        "",
        "txt",
        &[
            "interfaces",
            "vrfs",
            "rib",
            "arp",
            "lldp",
            "cdp",
            "hsrp",
            "vrrp",
            "bundle_members",
        ],
    );
    let text = String::from_utf8(read("iosxr/running-config.txt")).unwrap();
    let red = " vrf RED\n  rd 64496:100\n";
    assert!(text.contains(red));
    let rules = iosxr_rules(
        &text.replacen(red, &format!("{red}  {}", allow.trim_start()), 1),
        &s,
    );
    assert_eq!(rules["RED"].other, ThroughDefault::Resolves);
    assert_eq!(rules["default"].other, ThroughDefault::DoesNotResolve);
    let rules = iosxr_rules(&text, &s);
    assert_eq!(rules["RED"].other, ThroughDefault::DoesNotResolve);
}

#[test]
fn the_igp_tables_of_nx_os_are_the_igp_tables_of_the_lowering() {
    let rows = [
        ("198.51.100.0/30", "direct", None, Some("Ethernet1/1")),
        ("198.51.100.1/32", "local", None, Some("Ethernet1/1")),
        ("203.0.113.0/30", "direct", None, Some("Ethernet1/2")),
        ("203.0.113.128/26", "static", None, Some("Null0")),
        (
            "192.0.2.64/27",
            "bgp-64501",
            Some("198.51.100.2"),
            Some("Ethernet1/1"),
        ),
    ];
    let routes = rows
        .iter()
        .enumerate()
        .map(|(i, (prefix, protocol, hop, iface))| RouteRow {
            vrf: "default".into(),
            prefix: (*prefix).into(),
            protocol: (*protocol).into(),
            selected: true,
            next_hop: hop.map(Into::into),
            interface: iface.map(Into::into),
            kind: None,
            active: None,
            span: row_span("n1", "routes", "b1", i as u64),
            distance: None,
            metric: None,
        })
        .collect();
    let col = Collected {
        routes,
        ..Collected::default()
    };
    let n1 = read("bgp/n1-config.txt");
    let vrfs = check_nxos("n1", &n1, &col, &BTreeMap::new());
    // The collected rows give the default VRF a table in each pass.
    assert!(vrfs >= 2, "{vrfs}");
    let s = sections(
        "leaf1",
        "nxos",
        "",
        "json",
        &["interfaces", "hsrp", "vrrp", "lldp", "version"],
    );
    // With no collected route row, only the device of an add-device layer
    // has IGP candidates.
    let vrfs = check_nxos(
        "leaf1",
        &read("nxos/leaf1-running-config.txt"),
        &Collected::default(),
        &s,
    );
    assert!(vrfs >= 1, "{vrfs}");
}
