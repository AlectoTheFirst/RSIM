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
/// lines `extra` after its static routes.
fn iosxe_rules(extra: &str) -> BTreeMap<String, rsim_routing::DefaultRules> {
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
    let sections = sections("edge1", "iosxe", "", "txt", &names);
    let last = "ip route 198.51.100.128 255.255.255.128 198.51.100.1\n";
    let text = String::from_utf8(read("iosxe/running-config.txt")).unwrap();
    assert!(text.contains(last));
    let config = text
        .replacen(last, &format!("{last}{extra}"), 1)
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

#[test]
fn a_computed_static_next_hop_of_ios_xe_does_not_resolve_through_a_default_route() {
    let none = rsim_routing::DefaultRules {
        static_ipv4: ThroughDefault::DoesNotResolve,
        static_ipv6: ThroughDefault::DoesNotResolve,
        other: ThroughDefault::NotKnown,
    };
    for (vrf, rules) in iosxe_rules("") {
        assert_eq!(rules, none, "{vrf}");
    }
}

#[test]
fn the_recursion_lines_of_ios_xe_make_a_static_next_hop_resolve_through_a_default_route() {
    let rules = iosxe_rules(
        "ip route static install-routes-recurse-via-nexthop vrf RED\n\
         ip route static install-routes-recurse-via-nexthop route-map ONLY vrf MGMT\n\
         ipv6 route static resolve default\n",
    );
    for v in ["default", "RED", "MGMT"] {
        assert!(rules.contains_key(v), "{v}");
    }
    for (vrf, r) in &rules {
        let ipv4 = match vrf.as_str() {
            "RED" => ThroughDefault::Resolves,
            "MGMT" => ThroughDefault::NotKnown,
            _ => ThroughDefault::DoesNotResolve,
        };
        assert_eq!(r.static_ipv4, ipv4, "{vrf}");
        assert_eq!(r.static_ipv6, ThroughDefault::Resolves, "{vrf}");
        assert_eq!(r.other, ThroughDefault::NotKnown, "{vrf}");
    }
    let all = iosxe_rules("ip route static install-routes-recurse-via-nexthop\n");
    for (vrf, r) in &all {
        let ipv4 = if vrf == "default" {
            ThroughDefault::Resolves
        } else {
            ThroughDefault::DoesNotResolve
        };
        assert_eq!(r.static_ipv4, ipv4, "{vrf}");
    }
    let all = iosxe_rules("ip route static install-routes-recurse-via-nexthop all\n");
    for (vrf, r) in &all {
        assert_eq!(r.static_ipv4, ThroughDefault::Resolves, "{vrf}");
    }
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
