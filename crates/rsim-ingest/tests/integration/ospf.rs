//! The OSPF readers on the synthetic sections in `tests/fixtures/ospf/`:
//! the same OSPFv2 and OSPFv3 database in the format of each vendor. The
//! OSPFv2 formats follow the readers of HST. The FRR OSPFv3 keys of the
//! LSAs come from the FRR source, and the other OSPFv3 formats follow the
//! OSPFv2 formats of the same vendor. No format is confirmed on a device.

use std::collections::BTreeMap;

use rsim_core::SourceSpan;
use rsim_ingest::bgp::{Collected, Outcome};
use rsim_ingest::ospf::{self, CONFIG, DeviceOspf, OspfSections, V2, V3};
use rsim_routing::Platform;
use rsim_routing::ospf::{Body, Calculation, LsaType, OspfProfile, Version, compute};

const VENDORS: [&str; 4] = ["nxos", "iosxe", "iosxr", "vyos"];

fn ext(vendor: &str) -> &'static str {
    if vendor == "nxos" || vendor == "vyos" {
        "json"
    } else {
        "txt"
    }
}

fn fixture(vendor: &str, name: &str) -> Vec<u8> {
    let p = format!(
        "{}/tests/fixtures/ospf/{vendor}/{name}.{}",
        env!("CARGO_MANIFEST_DIR"),
        ext(vendor)
    );
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

/// Each OSPF section of a vendor as a fresh read of its fixture, with the
/// running config of IOS-XE.
fn sections(vendor: &str) -> OspfSections {
    V2.names()
        .into_iter()
        .chain(V3.names())
        .chain((vendor == "iosxe").then_some(CONFIG))
        .map(|n| {
            (
                n.to_string(),
                Collected::Fresh(fixture(vendor, n), format!("r1/{n}")),
            )
        })
        .collect()
}

fn platform(vendor: &str) -> Platform {
    match vendor {
        "nxos" => Platform::Nxos,
        "iosxe" => Platform::Iosxe,
        "iosxr" => Platform::Iosxr,
        _ => Platform::FrrTraditional,
    }
}

/// The calculation of the one database of a version.
fn calc(vendor: &str, d: &DeviceOspf, version: Version) -> Calculation {
    let dbs: Vec<_> = d.of(version, "default").collect();
    assert_eq!(dbs.len(), 1, "{vendor} {version:?}");
    let db = dbs[0];
    let rid = db
        .router_id
        .unwrap_or_else(|| panic!("{vendor}: no router ID"));
    compute(db, rid, &OspfProfile::of(platform(vendor)))
}

/// Each route as its prefix, path type, metric and next hops.
fn rows(c: &Calculation) -> Vec<String> {
    c.routes
        .iter()
        .map(|r| {
            let hops: Vec<String> = r.next_hops.iter().map(|h| h.gateway.to_string()).collect();
            format!(
                "{} {} {} {}",
                r.prefix,
                r.path_type.name(),
                r.metric,
                hops.join(",")
            )
        })
        .collect()
}

fn interfaces(vendor: &str) -> [&'static str; 2] {
    match vendor {
        "nxos" => ["Ethernet1/1", "Ethernet1/2"],
        "iosxe" => ["GigabitEthernet1", "GigabitEthernet2"],
        "iosxr" => ["GigabitEthernet0/0/0/0", "GigabitEthernet0/0/0/1"],
        _ => ["eth0", "eth1"],
    }
}

#[test]
fn each_vendor_gives_each_ospfv2_lsa_type_and_the_same_routes() {
    for vendor in VENDORS {
        let d = ospf::read(vendor, &sections(vendor));
        let reordered = sections(vendor).into_iter().rev().collect();
        assert_eq!(d, ospf::read(vendor, &reordered), "{vendor}");
        let d = &d;
        let costs = BTreeMap::from([
            (([0, 0, 0, 0].into(), [198, 51, 100, 2].into()), 10),
            (([0, 0, 0, 0].into(), [198, 51, 100, 3].into()), 20),
            (([0, 0, 0, 1].into(), [198, 51, 100, 4].into()), 10),
        ]);
        let o = &d.outcomes[&Version::V2];
        assert_eq!(o.outcome, Outcome::Complete, "{vendor}: {:?}", o.detail);
        assert!(o.scope.covers("default", "ipv4"), "{vendor}");
        let db = d.of(Version::V2, "default").next().unwrap();
        let mut count: BTreeMap<LsaType, usize> = BTreeMap::new();
        for l in db.lsas.values() {
            *count.entry(l.lsa_type).or_default() += 1;
        }
        assert_eq!(
            count.into_iter().collect::<Vec<_>>(),
            [
                (LsaType::Router, 5),
                (LsaType::Network, 1),
                (LsaType::Summary, 2),
                (LsaType::AsbrSummary, 1),
                (LsaType::External, 1),
                (LsaType::NssaExternal, 1),
            ],
            "{vendor}"
        );
        assert_eq!(db.interfaces.len(), 2, "{vendor}");
        assert_eq!(db.neighbors.len(), 2, "{vendor}");
        let c = calc(vendor, d, Version::V2);
        assert!(
            c.gaps.is_empty() && c.notes.is_empty(),
            "{vendor}: {:?} {:?}",
            c.gaps,
            c.notes
        );
        assert!(c.area_border_router, "{vendor}");
        assert_eq!(
            rows(&c),
            [
                "192.0.2.64/26 intra-area 20 192.0.2.2",
                "198.51.100.2/32 intra-area 11 192.0.2.2",
                "198.51.100.3/32 intra-area 21 192.0.2.2",
                "198.51.100.4/32 intra-area 11 192.0.2.10",
                "203.0.113.0/26 external-2 20 192.0.2.10",
                "203.0.113.64/26 external-1 40 192.0.2.2",
            ],
            "{vendor}"
        );
        let [if1, if2] = interfaces(vendor);
        let hop = |p: &str| {
            c.route(p.parse().unwrap()).unwrap().next_hops[0]
                .interface
                .clone()
        };
        assert_eq!(hop("198.51.100.2/32").as_deref(), Some(if1), "{vendor}");
        assert_eq!(hop("203.0.113.0/26").as_deref(), Some(if2), "{vendor}");
        assert_eq!(c.router_costs, costs, "{vendor} V2");
        if let Some((first, last)) = match vendor {
            "iosxe" => Some((6, 16)),
            "nxos" => Some((10, 26)),
            _ => None,
        } {
            let net = db
                .lsas
                .values()
                .find(|l| l.lsa_type == LsaType::Network)
                .unwrap();
            assert_eq!(
                net.span,
                SourceSpan::new("r1/ospf_lsdb_network", first, last)
            );
            assert_eq!(net.seq, Some(0x8000_0001));
            assert_eq!(net.age, Some(100));
            assert_attached(&net.body);
        }
        let o = &d.outcomes[&Version::V3];
        assert_eq!(o.outcome, Outcome::Complete, "{vendor}: {:?}", o.detail);
        assert!(o.scope.covers("default", "ipv6"), "{vendor}");
        let db = d.of(Version::V3, "default").next().unwrap();
        let mut count: BTreeMap<LsaType, usize> = BTreeMap::new();
        for l in db.lsas.values() {
            *count.entry(l.lsa_type).or_default() += 1;
        }
        assert_eq!(
            count.into_iter().collect::<Vec<_>>(),
            [
                (LsaType::Router, 5),
                (LsaType::Network, 1),
                (LsaType::Summary, 2),
                (LsaType::AsbrSummary, 1),
                (LsaType::External, 1),
                (LsaType::NssaExternal, 1),
                (LsaType::Link, 4),
                (LsaType::IntraAreaPrefix, 6),
            ],
            "{vendor}"
        );
        let c = calc(vendor, d, Version::V3);
        assert!(
            c.gaps.is_empty() && c.notes.is_empty(),
            "{vendor}: {:?} {:?}",
            c.gaps,
            c.notes
        );
        assert_eq!(
            rows(&c),
            [
                "2001:db8:23::/64 intra-area 20 fe80::2",
                "2001:db8:98::/64 external-1 40 fe80::2",
                "2001:db8:99::/64 external-2 20 fe80::4",
                "2001:db8:ff::2/128 intra-area 10 fe80::2",
                "2001:db8:ff::3/128 intra-area 20 fe80::2",
                "2001:db8:ff::4/128 intra-area 10 fe80::4",
            ],
            "{vendor}"
        );
        let [if1, if2] = interfaces(vendor);
        let hop = |p: &str| {
            c.route(p.parse().unwrap()).unwrap().next_hops[0]
                .interface
                .clone()
        };
        assert_eq!(hop("2001:db8:ff::2/128").as_deref(), Some(if1), "{vendor}");
        assert_eq!(hop("2001:db8:ff::4/128").as_deref(), Some(if2), "{vendor}");
        assert!(c.area_border_router, "{vendor}");
        assert_eq!(db.interfaces.len(), 2, "{vendor}");
        assert_eq!(db.neighbors.len(), 2, "{vendor}");
        assert_eq!(c.router_costs, costs, "{vendor} V3");
    }
}

fn assert_attached(body: &Body) {
    let Body::Network { attached, .. } = body else {
        panic!("expected network LSA")
    };
    let mut ids = attached.clone();
    ids.sort();
    assert_eq!(
        ids,
        [
            "198.51.100.2".parse::<std::net::Ipv4Addr>().unwrap(),
            "198.51.100.3".parse().unwrap()
        ]
    );
}

#[test]
fn a_failed_section_makes_the_database_failed() {
    let mut s = sections("nxos");
    s.insert(
        "ospf_lsdb_router".into(),
        Collected::Failed("rejected: % Permission denied".into()),
    );
    let d = ospf::read("nxos", &s);
    let o = &d.outcomes[&Version::V2];
    assert_eq!(o.outcome, Outcome::Failed);
    assert!(o.detail.as_deref().unwrap().contains("ospf_lsdb_router"));
    assert_eq!(d.outcomes[&Version::V3].outcome, Outcome::Complete);
}

#[test]
fn absent_sections_are_not_captured_and_empty_answers_are_complete_empty() {
    let absent: OspfSections = V2
        .names()
        .into_iter()
        .map(|n| (n.to_string(), Collected::Absent("% Invalid command".into())))
        .collect();
    let d = ospf::read("nxos", &absent);
    assert_eq!(d.outcomes[&Version::V2].outcome, Outcome::NotCaptured);
    assert_eq!(d.outcomes[&Version::V3].outcome, Outcome::NotCaptured);
    assert!(d.databases.is_empty());

    let empty: OspfSections = V2
        .names()
        .into_iter()
        .map(|n| {
            (
                n.to_string(),
                Collected::Fresh(Vec::new(), format!("r1/{n}")),
            )
        })
        .collect();
    let d = ospf::read("iosxe", &empty);
    assert_eq!(d.outcomes[&Version::V2].outcome, Outcome::CompleteEmpty);

    let mut mixed = sections("iosxr");
    mixed.insert(
        "ospf_lsdb_nssa_external".into(),
        Collected::Absent("% Invalid input".into()),
    );
    let d = ospf::read("iosxr", &mixed);
    assert_eq!(d.outcomes[&Version::V2].outcome, Outcome::Partial);
}

#[test]
fn an_lsa_that_is_not_read_makes_the_database_partial_and_its_router_a_gap() {
    let mut s = sections("iosxr");
    let text = String::from_utf8(fixture("iosxr", "ospf_lsdb_router")).unwrap();
    let broken = text.replacen(
        "Advertising Router: 198.51.100.3",
        "Advertising Router: unknown",
        1,
    );
    assert_ne!(text, broken);
    s.insert(
        "ospf_lsdb_router".into(),
        Collected::Fresh(broken.into_bytes(), "r1/ospf_lsdb_router".into()),
    );
    let d = ospf::read("iosxr", &s);
    let o = &d.outcomes[&Version::V2];
    assert_eq!(o.outcome, Outcome::Partial);
    assert!(o.detail.as_deref().unwrap().contains("advertising router"));
    let c = calc("iosxr", &d, Version::V2);
    assert_eq!(
        c.gaps.len(),
        2,
        "the router LSA in area 0 and the ASBR of the external LSA"
    );
    assert!(c.gaps.iter().all(|g| g.lsid.to_string() == "198.51.100.3"));
    let r3 = c.route("198.51.100.3/32".parse().unwrap());
    assert!(r3.is_none());
    assert!(c.absent_gap("198.51.100.3/32".parse().unwrap()).is_some());
    let unknown: Vec<String> = c
        .routes
        .iter()
        .filter(|r| r.unknown.is_some())
        .map(|r| r.prefix.to_string())
        .collect();
    assert_eq!(
        unknown,
        ["192.0.2.64/26", "203.0.113.0/26"],
        "the LAN at the cost of the gap and each external route"
    );
}

#[test]
fn the_sections_of_each_vendor() {
    for vendor in VENDORS {
        let mut expected = vec![
            "ospf",
            "ospf_interfaces",
            "ospf_neighbors",
            "ospf_lsdb_router",
            "ospf_lsdb_network",
            "ospf_lsdb_summary",
            "ospf_lsdb_asbr_summary",
            "ospf_lsdb_external",
            "ospf_lsdb_nssa_external",
            "ospfv3",
            "ospfv3_interfaces",
            "ospfv3_neighbors",
            "ospfv3_lsdb_router",
            "ospfv3_lsdb_network",
            "ospfv3_lsdb_inter_area_prefix",
            "ospfv3_lsdb_inter_area_router",
            "ospfv3_lsdb_external",
            "ospfv3_lsdb_nssa",
            "ospfv3_lsdb_link",
            "ospfv3_lsdb_intra_area_prefix",
        ];
        if vendor == "iosxe" {
            expected.push("config");
        }
        assert_eq!(ospf::sections(vendor), expected);
    }
    assert!(ospf::sections("unifi").is_empty());
}

#[test]
fn the_ospf_candidates_leave_out_ospfv3_on_request_and_a_vrf_with_no_database_is_not_computed() {
    use rsim_core::{FunctionId, InterfaceId, Prefix};
    use rsim_functions::RouteNextHop;
    use rsim_ingest::ospf::routes::OspfRoutes;

    let mut d = ospf::read("nxos", &sections("nxos"));
    let hop = |i: &str, gw: Option<std::net::IpAddr>| RouteNextHop {
        interface: InterfaceId::new(i),
        gateway: gw,
        next: FunctionId::new("r1/next"),
    };
    let none = |_: std::net::IpAddr| None;
    let prefixes = |routes: &OspfRoutes, v3: bool| -> Vec<Prefix> {
        routes
            .candidates(Platform::Nxos, v3, &hop, &none)
            .iter()
            .map(|c| c.prefix)
            .collect()
    };
    let routes = OspfRoutes::of(Some(&d), "default", Platform::Nxos);
    let v4 = prefixes(&routes, false);
    assert_eq!(v4.len(), 6);
    assert!(v4.iter().all(Prefix::is_ipv4));
    assert_eq!(prefixes(&routes, true).len(), 12);

    let expected = [
        ("192.0.2.64/26", "192.0.2.2", 0),
        ("198.51.100.2/32", "192.0.2.2", 0),
        ("198.51.100.3/32", "192.0.2.2", 0),
        ("198.51.100.4/32", "192.0.2.10", 1),
        ("203.0.113.0/26", "192.0.2.10", 1),
        ("203.0.113.64/26", "192.0.2.2", 0),
        ("2001:db8:23::/64", "fe80::2", 0),
        ("2001:db8:98::/64", "fe80::2", 0),
        ("2001:db8:99::/64", "fe80::4", 1),
        ("2001:db8:ff::2/128", "fe80::2", 0),
        ("2001:db8:ff::3/128", "fe80::2", 0),
        ("2001:db8:ff::4/128", "fe80::4", 1),
    ];
    for (v3, count) in [(false, 6), (true, 12)] {
        let all = routes.candidates(Platform::Nxos, v3, &hop, &none);
        assert_eq!(all.len(), count);
        for &(prefix, gateway, port) in &expected[..count] {
            let c = all.iter().find(|c| c.prefix.to_string() == prefix).unwrap();
            assert_eq!(
                c.route.next_hops(),
                &[hop(
                    interfaces("nxos")[port],
                    Some(gateway.parse().unwrap())
                )],
                "{prefix}"
            );
        }
    }
    let red = OspfRoutes::of(Some(&d), "RED", Platform::Nxos);
    assert_eq!(
        red.class("192.0.2.64/26".parse().unwrap()),
        rsim_guard::Class::NotComputed("no OSPF database of the VRF".into())
    );

    assert!(prefixes(&red, true).is_empty());
    let mut second = d.of(Version::V2, "default").next().unwrap().clone();
    second.process = "2".into();
    d.databases.push(second);
    let two = OspfRoutes::of(Some(&d), "default", Platform::Nxos);
    let c = two.candidates(Platform::Nxos, false, &hop, &none);
    assert_eq!(c.len(), 6);
    assert_eq!(prefixes(&two, false), v4);
    assert!(c.iter().all(|c| c.route.next_hops().is_empty()));
    assert!(c.iter().all(|c| c.route.unknown_reason()
        == Some("more than one OSPF process gives the route")));
}

#[test]
fn a_second_lookup_of_the_ospf_routes_of_a_filled_device_takes_the_held_calculations() {
    use rsim_ingest::ospf::routes::{OspfRoutes, fill};

    let d = ospf::read("nxos", &sections("nxos"));
    let fresh = OspfRoutes::of(Some(&d), "default", Platform::Nxos);
    let again = OspfRoutes::of(Some(&d), "default", Platform::Nxos);
    assert!(!OspfRoutes::shared(&fresh, &again));

    fill(&[(&d, Platform::Nxos)]);
    let first = OspfRoutes::of(Some(&d), "default", Platform::Nxos);
    let second = OspfRoutes::of(Some(&d), "default", Platform::Nxos);
    let clone = OspfRoutes::of(Some(&d.clone()), "default", Platform::Nxos);
    assert!(OspfRoutes::shared(&first, &second));
    assert!(OspfRoutes::shared(&first, &clone));
    assert_eq!(first.metrics(), fresh.metrics());
    assert_eq!(first.route_types(), fresh.route_types());
    assert_eq!(first.tags(), fresh.tags());
    assert!(!first.metrics().is_empty());

    let other = OspfRoutes::of(Some(&d), "default", Platform::Iosxe);
    assert!(!OspfRoutes::shared(&first, &other));
}

/// The sections of a vendor with the first `from` of a section replaced by
/// `to`.
fn edited(vendor: &str, name: &str, from: &str, to: &str) -> OspfSections {
    let mut s = sections(vendor);
    let text = String::from_utf8(fixture(vendor, name)).unwrap();
    let new = text.replacen(from, to, 1);
    assert_ne!(text, new, "{vendor} {name}");
    s.insert(
        name.into(),
        Collected::Fresh(new.into_bytes(), format!("r1/{name}")),
    );
    s
}

fn count(d: &DeviceOspf, version: Version, lsa_type: LsaType) -> usize {
    d.of(version, "default")
        .flat_map(|db| db.lsas.values())
        .filter(|l| l.lsa_type == lsa_type)
        .count()
}

fn detail(d: &DeviceOspf, version: Version) -> String {
    d.outcomes[&version].detail.clone().unwrap_or_default()
}

#[test]
fn an_intra_area_prefix_with_no_metric_makes_its_lsa_not_read() {
    crate::cases::check!(
        an_intra_area_prefix_with_no_metric_makes_its_lsa_not_read_case,
        an_ospfv3_inter_area_router_lsa_with_no_destination_router_is_not_read,
    );
}

fn an_intra_area_prefix_with_no_metric_makes_its_lsa_not_read_case() {
    let s = edited(
        "iosxr",
        "ospfv3_lsdb_intra_area_prefix",
        "Prefix Length: 128, Options: None, Metric: 0",
        "Prefix Length: 128, Options: None",
    );
    let d = ospf::read("iosxr", &s);
    assert_eq!(d.outcomes[&Version::V3].outcome, Outcome::Partial);
    assert!(detail(&d, Version::V3).contains("prefix 2001:DB8:FF::1 has no metric"));
    assert_eq!(count(&d, Version::V3, LsaType::IntraAreaPrefix), 5);
}

fn an_ospfv3_inter_area_router_lsa_with_no_destination_router_is_not_read() {
    let s = edited(
        "iosxr",
        "ospfv3_lsdb_inter_area_router",
        "Destination Router ID: 198.51.100.4",
        "",
    );
    let d = ospf::read("iosxr", &s);
    assert_eq!(d.outcomes[&Version::V3].outcome, Outcome::Partial);
    assert!(detail(&d, Version::V3).contains("no destination router"));
    assert_eq!(count(&d, Version::V3, LsaType::AsbrSummary), 0);
}

#[test]
fn an_nxos_e_bit_is_not_read_as_a_metric_type() {
    let s = edited(
        "nxos",
        "ospf_lsdb_external",
        "\"metrictype\": \"1\"",
        "\"ebit\": \"1\"",
    );
    let d = ospf::read("nxos", &s);
    let db = d.of(Version::V2, "default").next().unwrap();
    let ext = db
        .lsas
        .values()
        .find(|l| l.lsa_type == LsaType::External)
        .unwrap();
    assert!(matches!(
        ext.body,
        Body::External {
            metric_type: None,
            ..
        }
    ));
    use rsim_routing::ospf::PathType;
    let p = "203.0.113.64/26".parse().unwrap();
    let result = calc("nxos", &d, Version::V2);
    let r = result.route(p).unwrap();
    assert_eq!(r.next_hops.len(), 1);
    assert_eq!(r.next_hops[0].gateway.to_string(), "192.0.2.2");
    assert_eq!(
        r.alternatives
            .iter()
            .flatten()
            .map(|r| (r.path_type, r.metric))
            .collect::<BTreeMap<_, _>>(),
        BTreeMap::from([(PathType::External1, 40), (PathType::External2, 20)])
    );
    let clear = calc("nxos", &ospf::read("nxos", &sections("nxos")), Version::V2);
    assert_eq!(clear.route(p).unwrap().known_metric(), Some(40));
    assert_eq!(
        clear.route(p).unwrap().known_type(),
        Some(PathType::External1)
    );
}

#[test]
fn a_prefix_row_with_no_prefix_makes_its_lsa_not_read() {
    crate::cases::check!(
        a_prefix_row_with_no_prefix_makes_its_lsa_not_read_case,
        an_attached_router_row_with_no_router_makes_its_lsa_not_read,
    );
}

fn a_prefix_row_with_no_prefix_makes_its_lsa_not_read_case() {
    let s = edited(
        "nxos",
        "ospfv3_lsdb_intra_area_prefix",
        "\"prefix\": \"2001:db8:ff::1/128\"",
        "\"pfx\": \"2001:db8:ff::1/128\"",
    );
    let d = ospf::read("nxos", &s);
    assert_eq!(d.outcomes[&Version::V3].outcome, Outcome::Partial);
    assert!(detail(&d, Version::V3).contains("a prefix row has no prefix"));
    assert_eq!(count(&d, Version::V3, LsaType::IntraAreaPrefix), 5);
}

fn an_attached_router_row_with_no_router_makes_its_lsa_not_read() {
    let s = edited(
        "nxos",
        "ospf_lsdb_network",
        "\"rtr\": \"198.51.100.2\"",
        "\"name\": \"198.51.100.2\"",
    );
    let d = ospf::read("nxos", &s);
    assert_eq!(d.outcomes[&Version::V2].outcome, Outcome::Partial);
    assert!(detail(&d, Version::V2).contains("an attached router row has no router"));
    assert_eq!(count(&d, Version::V2, LsaType::Network), 0);
}

#[test]
fn an_iosxe_process_with_no_fresh_config_has_a_vrf_that_is_not_read() {
    an_iosxe_process_with_a_superbackbone_vrf_needs_no_config();
    for config in [
        None,
        Some(Collected::Failed("rejected: % Permission denied".into())),
    ] {
        let mut s = sections("iosxe");
        s.remove(CONFIG);
        if let Some(c) = config {
            s.insert(CONFIG.into(), c);
        }
        let d = ospf::read("iosxe", &s);
        let o = &d.outcomes[&Version::V2];
        assert_eq!(o.outcome, Outcome::Partial);
        assert_eq!(detail(&d, Version::V2), "VRF not read: process 1");
        assert_eq!(d.outcomes[&Version::V3].outcome, Outcome::Complete);
        assert_eq!(count(&d, Version::V2, LsaType::Router), 5);
    }
}

fn an_iosxe_process_with_a_superbackbone_vrf_needs_no_config() {
    let mut s = edited(
        "iosxe",
        "ospf",
        " Supports only single TOS(TOS0) routes",
        " Connected to MPLS VPN Superbackbone, VRF RED\n Supports only single TOS(TOS0) routes",
    );
    s.remove(CONFIG);
    let d = ospf::read("iosxe", &s);
    let o = &d.outcomes[&Version::V2];
    assert_eq!(o.outcome, Outcome::Complete, "{:?}", o.detail);
    assert!(o.scope.covers("RED", "ipv4"));
    assert_eq!(d.of(Version::V2, "RED").count(), 1);
    assert_eq!(d.of(Version::V2, "default").count(), 0);
}

mod estate_paths {
    use super::*;
    use rsim_core::{Header, PROTO_TCP, VerdictKind};
    use rsim_engine::{Answer, Executor, Query, Twin};
    use rsim_ingest::{
        collected::{Collected as State, RouteRow},
        estate::{self, Input, assemble},
        scenario::Layer,
    };
    use rsim_test_support::delta;
    use serde_json::{Value, json};

    const LAN: &str = "203.0.113.0/24";
    const DEFAULT: &str = "0.0.0.0/0";
    const DST: &str = "203.0.113.9";

    fn route(prefix: &str, protocol: &str, via: &str, interface: &str, metric: u32) -> RouteRow {
        RouteRow {
            vrf: "default".into(),
            prefix: prefix.into(),
            protocol: protocol.into(),
            selected: true,
            next_hop: (!via.is_empty()).then(|| via.into()),
            interface: Some(interface.into()),
            kind: None,
            active: Some(true),
            distance: None,
            metric: Some(metric),
            span: SourceSpan::line("routes", 1),
        }
    }

    fn router(name: &str, id: u8, addresses: &[&str], routes: Vec<RouteRow>) -> Input {
        let mut cfg = json!({"interfaces":{"ethernet":{"eth9":{"address":["198.51.100.129/26","2001:db8:9::1/64"]}}},
            "protocols":{"ospf":{"parameters":{"router-id":format!("192.0.2.{id}")}}}});
        for (i, a) in addresses.iter().enumerate() {
            let port = format!("eth{i}");
            cfg["interfaces"]["ethernet"][&port] = json!({"address":a});
            cfg["protocols"]["ospf"]["interface"][&port] =
                json!({"area":"0","network":"point-to-point","cost":"10"});
        }
        Input::Vyos {
            name: name.into(),
            file: format!("{name}/config"),
            config: cfg.to_string().into_bytes(),
            collected: State {
                routes,
                ..State::default()
            },
        }
    }

    fn edit(input: &mut Input, change: impl FnOnce(&mut Value, &mut State)) {
        let Input::Vyos {
            config, collected, ..
        } = input
        else {
            unreachable!()
        };
        let mut cfg = serde_json::from_slice(config).unwrap();
        change(&mut cfg, collected);
        *config = cfg.to_string().into_bytes();
    }

    fn pair() -> Vec<Input> {
        vec![
            router(
                "a",
                1,
                &["192.0.2.1/30"],
                vec![route("192.0.2.0/30", "connected", "", "eth0", 0)],
            ),
            router("b", 2, &["192.0.2.2/30"], vec![]),
        ]
    }

    #[test]
    fn a_timer_line_of_an_ospf_interface_keeps_the_lsas_of_the_process() {
        for hello in [5, 10] {
            let mut inputs = pair();
            edit(&mut inputs[0], |cfg, _| {
                cfg["protocols"]["ospf"]["interface"]["eth0"]["hello-interval"] = json!("5");
                cfg["protocols"]["ospf"]["interface"]["eth0"]["retransmit-interval"] = json!("7");
                cfg["interfaces"]["ethernet"]["eth1"] = json!({});
                cfg["protocols"]["ospf"]["interface"]["eth1"] = json!({"area":"0","cost":"10"});
            });
            edit(&mut inputs[1], |cfg, _| {
                cfg["protocols"]["ospf"]["interface"]["eth0"]["hello-interval"] =
                    json!(hello.to_string());
                cfg["interfaces"]["ethernet"]["eth1"] = json!({"address":"203.0.113.1/24"});
                cfg["protocols"]["ospf"]["interface"]["eth1"] =
                    json!({"area":"0","cost":"3","passive":{}});
            });
            observe_pair(&mut inputs, None, None);
            let e = assemble(inputs);
            let adjacency = e
                .control
                .adjacencies
                .iter()
                .filter(|a| a.device == "a" && a.interface == "eth0" && a.neighbor == "192.0.2.2")
                .collect::<Vec<_>>();
            assert_eq!(
                adjacency.len(),
                usize::from(hello == 5),
                "{:?} {:?}",
                e.control.adjacencies,
                e.notes
            );
            let advertised = e.guard["a"]
                .iter()
                .find(|r| r.prefix.to_string() == LAN)
                .and_then(|r| r.computed.as_ref());
            assert_eq!(
                advertised.is_some_and(|r| r.next_hops == ["192.0.2.2@eth0"]),
                hello == 5,
                "{advertised:?}"
            );
            let router = e.ospf_guard["a"]
                .iter()
                .find(|r| r.lsa_type == LsaType::Router)
                .unwrap();
            assert_eq!(
                router.category == rsim_guard::ospf::Category::Match,
                hello == 5,
                "{router:?}"
            );
        }
    }

    fn query(t: &Twin, dst: &str) -> Answer {
        let src = if dst.contains(':') {
            "2001:db8:9::2"
        } else {
            "198.51.100.130"
        };
        let h = Header::request(src.parse().unwrap(), dst.parse().unwrap(), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(22)
            .with_tcp_flags(2);
        Executor::new(t)
            .run(&Query::path(t, &h).with_ingress("a", "eth9"))
            .unwrap()
    }

    fn scenario(inputs: Vec<Input>, layer: &str, dst: &str) -> Answer {
        let layers = [Layer::parse(layer).unwrap()];
        let sessions = BTreeMap::new();
        let hashes = BTreeMap::new();
        let twin = assemble(inputs.clone()).builder.build().unwrap();
        let base = estate::assemble_base(inputs.clone(), &sessions, &twin).unwrap();
        let fresh = estate::assemble_scenario(inputs.clone(), &sessions, &hashes, &layers).unwrap();
        let held = estate::assemble_scenario_on(&base, &twin, inputs, &sessions, &hashes, &layers)
            .unwrap();
        let held = delta::same(&fresh, &held, &twin).unwrap();
        let answer = query(&fresh.builder.build().unwrap(), dst);
        delta::same_path(&answer, &query(&held, dst));
        answer
    }

    fn trace(answer: &Answer) -> String {
        answer
            .branches()
            .flat_map(|b| {
                b.steps
                    .iter()
                    .map(|s| format!("{} {}", s.function, s.reason.detail))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn exits(answer: &Answer, prefix: &str, gateways: &[&str]) {
        assert_eq!(answer.branch_count(), gateways.len(), "{}", trace(answer));
        let mut remaining = gateways.to_vec();
        for b in answer.branches() {
            let route = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "a/route")
                .unwrap();
            let detail = &route.reason.detail;
            assert!(detail.contains(prefix), "{detail}");
            let index = remaining
                .iter()
                .position(|g| detail.contains(&format!("via {g} on ")))
                .unwrap_or_else(|| panic!("{detail} {remaining:?}"));
            let gateway = remaining.remove(index);
            assert!(
                matches!(b.verdict,rsim_core::Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::IncompleteTable&&r.detail.contains(gateway)),
                "{:?}",
                b.verdict
            );
            assert!(answer.reply_of(b.index).is_none());
        }
        assert!(remaining.is_empty());
    }

    fn matched(inputs: &[Input], prefix: &str) {
        let e = assemble(inputs.to_vec());
        let row = e.guard["a"]
            .iter()
            .find(|r| r.prefix.to_string() == prefix)
            .unwrap();
        assert_eq!(
            row.category,
            rsim_guard::Category::Match,
            "{row:?} {:?}",
            e.notes
        );
    }

    fn observe_pair(inputs: &mut [Input], neighbors: Option<Value>, default_metric: Option<u32>) {
        let mut routers = Vec::new();
        for id in [1, 2] {
            let rid = format!("192.0.2.{id}");
            let mut links = vec![
                json!({
                    "linkType":"Point-to-Point", "linkId":format!("192.0.2.{}", 3-id),
                    "linkData":rid, "metric":10
                }),
                json!({
                    "linkType":"Stub Network", "linkId":"192.0.2.0",
                    "linkData":"255.255.255.252", "metric":10
                }),
            ];
            if id == 2 && default_metric.is_none() {
                links.push(json!({
                    "linkType":"Stub Network", "linkId":"203.0.113.0",
                    "linkData":"255.255.255.0", "metric":3
                }));
            }
            routers.push(json!({"advertisedRouter":rid,"lsId":rid,"routerLinks":links}));
        }
        for (input, id) in inputs.iter_mut().zip([1, 2]) {
            let mut sections = OspfSections::new();
            let mut add = |name: &str, value: Value| {
                sections.insert(
                    name.into(),
                    Collected::Fresh(
                        json!({"default":value}).to_string().into_bytes(),
                        format!("r{id}/{name}"),
                    ),
                );
            };
            for (name, _) in V2.lsdb {
                add(name, json!({"answer":{}}));
            }
            let rid = format!("192.0.2.{id}");
            add(V2.process, json!({"answer":{"routerId":rid}}));
            add(
                V2.interfaces,
                json!({"answer":{"interfaces":{"eth0":{"area":"0.0.0.0","ipAddress":rid,"ipAddressPrefixlen":30,"cost":10}}}}),
            );
            add(
                "ospf_lsdb_router",
                json!({"answer":{"areas":{"0.0.0.0":routers}}}),
            );
            if let Some(metric) = default_metric {
                add(
                    "ospf_lsdb_external",
                    json!({"answer":{"asExternalLinkStates":[{
                        "advertisedRouter":"192.0.2.2","lsId":"0.0.0.0","networkMask":0,"metric":metric,"metricType":"E2","externalRouteTag":0
                    }]}}),
                );
            }
            if id == 2 {
                add(
                    V2.neighbors,
                    json!({"answer":{"neighbors":{"192.0.2.1":[{"nbrState":"Full/-"}]}}}),
                );
            } else if let Some(value) = neighbors.clone() {
                add(V2.neighbors, value);
            }
            let observed = ospf::read("vyos", &sections);
            assert_eq!(
                observed.outcomes[&Version::V2].outcome,
                Outcome::Complete,
                "{:?}",
                observed.outcomes
            );
            edit(input, |_, s| s.ospf = Some(observed));
        }
    }

    #[test]
    fn conditional_default_follows_the_uplink() {
        for (always, alternate) in [(false, false), (true, false), (false, true)] {
            let mut inputs = pair();
            edit(&mut inputs[0], |_, s| {
                s.routes.push(route(
                    DEFAULT,
                    "ospf",
                    "192.0.2.2",
                    "eth0",
                    if always { 1 } else { 10 },
                ))
            });
            edit(&mut inputs[1], |c, s| {
                c["interfaces"]["ethernet"]["eth1"] = json!({"address":"198.51.100.1/30"});
                c["protocols"]["static"]["route"][DEFAULT]["next-hop"]["198.51.100.2"] = json!({});
                c["protocols"]["ospf"]["default-information"]["originate"] = if always {
                    json!({"always":{}})
                } else {
                    json!({})
                };
                if alternate {
                    c["interfaces"]["ethernet"]["eth2"] = json!({"address":"198.51.100.5/30"});
                    c["protocols"]["static"]["route"][DEFAULT]["next-hop"]["198.51.100.6"] =
                        json!({"distance":"2"});
                }
                s.routes
                    .push(route(DEFAULT, "static", "198.51.100.2", "eth1", 0));
            });
            observe_pair(&mut inputs, None, Some(if always { 1 } else { 10 }));
            let e = assemble(inputs.clone());
            let external = e.ospf_guard["a"]
                .iter()
                .find(|r| r.lsa_type == LsaType::External)
                .unwrap();
            assert_eq!(
                external.category,
                rsim_guard::ospf::Category::Match,
                "{external:?}"
            );
            matched(&inputs, DEFAULT);
            let answer = scenario(inputs, "link-down b:eth1", DST);
            let path = trace(&answer);
            assert_eq!(path.contains("192.0.2.2"), always || alternate, "{path}");
            if always || alternate {
                exits(&answer, DEFAULT, &["192.0.2.2"]);
            } else {
                assert_eq!(answer.branch_count(), 1);
                let branch = answer.branches().next().unwrap();
                assert_eq!(branch.verdict.kind(), VerdictKind::Drop, "{path}");
                assert_eq!(
                    branch.steps.last().unwrap().reason.code,
                    rsim_core::ReasonCode::NoRoute
                );
                assert!(!path.contains("b/"), "{path}");
            }
        }
    }

    #[test]
    fn unresolved_default_leaves_a_gap() {
        let mut inputs = pair();
        edit(&mut inputs[1], |c, s| {
            c["protocols"]["static"]["route"][DEFAULT]["next-hop"]["198.51.100.2"] = json!({});
            c["protocols"]["ospf"]["default-information"]["originate"] = json!({});
            s.routes
                .push(route(DEFAULT, "static", "198.51.100.2", "eth1", 0));
        });
        let e = assemble(inputs.clone());
        let row = e.guard["a"]
            .iter()
            .find(|r| r.prefix.to_string() == DEFAULT)
            .unwrap();
        assert!(
            row.computed
                .as_ref()
                .unwrap()
                .unknown
                .as_deref()
                .unwrap()
                .contains("default route"),
            "{row:?}"
        );
        let mut absent = inputs.clone();
        edit(&mut absent[1], |c, s| {
            c["protocols"].as_object_mut().unwrap().remove("static");
            s.routes.clear();
        });
        let without = assemble(absent);
        assert!(
            without.guard["a"]
                .iter()
                .all(|r| r.prefix.to_string() != DEFAULT)
        );
        edit(&mut inputs[1], |c, s| {
            c["interfaces"]["ethernet"]["eth1"] = json!({"address":"198.51.100.1/30"});
            s.routes
                .push(route("198.51.100.0/30", "connected", "", "eth1", 0));
        });
        observe_pair(&mut inputs, None, Some(10));
        let known = assemble(inputs);
        let route = known.guard["a"]
            .iter()
            .find(|r| r.prefix.to_string() == DEFAULT)
            .unwrap()
            .computed
            .as_ref()
            .unwrap();
        assert_eq!(route.next_hops, ["192.0.2.2@eth0"], "{route:?}");
        assert!(route.unknown.is_none());
        let local = query(&e.builder.build().unwrap(), "192.0.2.1");
        assert_eq!(local.verdict().unwrap().kind(), VerdictKind::Deliver);
    }

    #[test]
    fn a_gap_preserves_the_observed_route_in_the_snapshot() {
        let mut inputs = pair();
        edit(&mut inputs[0], |_, s| {
            s.routes.push(route(LAN, "ospf", "192.0.2.2", "eth0", 20));
        });
        edit(&mut inputs[1], |c, _| {
            // The gap identifies the ASBR by router ID. Keep that ID distinct
            // from the gateway so the trace detects only actual forwarding.
            c["protocols"]["ospf"]["parameters"]["router-id"] = json!("10.0.0.2");
            c["protocols"]["static"]["route"][LAN]["next-hop"]["198.51.100.2"] = json!({});
            c["protocols"]["ospf"]["redistribute"]["static"] = json!({});
        });
        let snapshot = assemble(inputs.clone());
        let row = snapshot.guard["a"]
            .iter()
            .find(|r| r.prefix.to_string() == LAN)
            .unwrap();
        assert_eq!(row.category, rsim_guard::Category::NotComputed, "{row:?}");
        let before = trace(&query(&snapshot.builder.build().unwrap(), DST));
        assert!(before.contains("192.0.2.2"), "{before}");
        let after = scenario(inputs.clone(), "ospf-cost a:eth0 11", DST);
        assert_eq!(
            after.branches().next().unwrap().verdict.kind(),
            VerdictKind::Unknown
        );
        assert!(!trace(&after).contains("192.0.2.2"), "{}", trace(&after));
        assert_eq!(after.branch_count(), 1);
        assert!(trace(&after).contains("static routes"), "{}", trace(&after));
        edit(&mut inputs[1], |c, s| {
            c["interfaces"]["ethernet"]["eth1"] = json!({"address":"198.51.100.1/30"});
            s.routes
                .push(route("198.51.100.0/30", "connected", "", "eth1", 0));
            s.routes
                .push(route(LAN, "static", "198.51.100.2", "eth1", 0));
        });
        observe_pair(&mut inputs, None, None);
        let restored = assemble(inputs);
        let route = restored.guard["a"]
            .iter()
            .find(|r| r.prefix.to_string() == LAN)
            .unwrap()
            .computed
            .as_ref()
            .unwrap();
        assert_eq!(route.next_hops, ["192.0.2.2@eth0"], "{route:?}");
        assert!(route.unknown.is_none());
    }

    #[test]
    fn a_floating_static_gap_overrides_a_covering_default_only_inside_the_prefix() {
        for covering in [false, true] {
            let mut inputs = pair();
            edit(&mut inputs[0], |c, s| {
                if covering {
                    c["protocols"]["static"]["route"][DEFAULT]["next-hop"]["192.0.2.2"] = json!({});
                    s.routes
                        .push(route(DEFAULT, "static", "192.0.2.2", "eth0", 0));
                }
            });
            edit(&mut inputs[1], |c, _| {
                c["interfaces"]["ethernet"]["eth1"] = json!({"address":"203.0.113.1/24"});
                c["interfaces"]["ethernet"]["eth2"] = json!({"address":"198.51.100.1/30"});
                c["protocols"]["static"]["route"][LAN]["next-hop"]["198.51.100.2"] =
                    json!({"distance":"250"});
                c["protocols"]["ospf"]["redistribute"]["static"] = json!({});
            });
            let e = assemble(inputs.clone());
            assert!(e.guard["a"].iter().all(|r| r.prefix.to_string() != LAN));
            let base = query(&e.builder.build().unwrap(), DST);
            if !covering {
                assert_eq!(
                    base.branches().next().unwrap().verdict.kind(),
                    VerdictKind::Drop,
                    "{}",
                    trace(&base)
                );
            }
            let answer = scenario(inputs.clone(), "link-down b:eth1", DST);
            let path = trace(&answer);
            assert_eq!(
                answer.branches().next().unwrap().verdict.kind(),
                VerdictKind::Unknown,
                "{path}"
            );
            assert!(path.contains("static routes"), "{path}");
            let mut connected = inputs.clone();
            edit(&mut connected[0], |c, s| {
                c["interfaces"]["ethernet"]["eth3"] = json!({"address":"203.0.113.129/24"});
                s.routes.push(route(LAN, "connected", "", "eth3", 0));
            });
            let answer = scenario(connected, "link-down b:eth1", DST);
            assert_eq!(answer.branch_count(), 1);
            let exact = trace(&answer);
            assert!(exact.contains("connected on eth3"), "{exact}");
            assert!(
                exact.contains("eth3") && !exact.contains("static routes"),
                "{exact}"
            );
            if covering {
                let path = scenario(inputs, "link-down b:eth1", "203.0.112.9");
                exits(&path, DEFAULT, &["192.0.2.2"]);
                let outside = trace(&path);
                assert!(outside.contains("192.0.2.2"), "{outside}");
            }
        }
    }

    #[test]
    fn ospf_redistribution_preserves_a_missing_prefix_candidate() {
        use rsim_routing::bgp::{IgpSource, RouteKey, RouteState};

        let prefix = LAN.parse().unwrap();
        for connected in [false, true] {
            let mut inputs = pair();
            edit(&mut inputs[0], |c, s| {
                c["protocols"]["bgp"] = json!({
                    "system-as":"64501","parameters":{"router-id":"192.0.2.1"},
                    "address-family":{"ipv4-unicast":{"redistribute":{"ospf":{}}}}
                });
                if connected {
                    c["interfaces"]["ethernet"]["eth3"] = json!({"address":"203.0.113.129/24"});
                    s.routes.push(route(LAN, "connected", "", "eth3", 0));
                }
            });
            edit(&mut inputs[1], |c, _| {
                c["protocols"]["static"]["route"][LAN]["next-hop"]["198.51.100.2"] = json!({});
                c["protocols"]["ospf"]["redistribute"]["static"] = json!({});
            });
            let e = assemble(inputs);
            let bgp = e.bgp_routing.as_ref().unwrap();
            let table = &bgp.igp[&("a".into(), "default".into())];
            let why = &table.gap_prefixes[&prefix];
            assert!(why.contains("static routes"), "{why}");
            let result = bgp.result.as_deref().unwrap().as_ref().unwrap();
            let state = result
                .routes
                .route("a", "default", &RouteKey::unicast(prefix));
            let mut sources = bgp
                .input
                .igp_routes
                .iter()
                .filter(|r| r.device == "a" && r.vrf == "default" && r.prefix == prefix);
            let input = sources
                .next()
                .expect("installed prefix in redistribution input");
            assert!(sources.next().is_none());
            if connected {
                assert_eq!(input.source, IgpSource::Connected);
                assert!(input.unknown.is_none());
                assert!(state.is_none(), "{state:?}");
            } else {
                assert_eq!(input.source, IgpSource::OspfNotKnown);
                assert_eq!(input.unknown.as_ref(), Some(why));
                assert!(!input.spans.is_empty());
                assert_eq!(input.spans, table.plain[&prefix].spans);
                assert!(
                    matches!(state.as_deref(), Some(RouteState::Unknown(_))),
                    "{state:?}"
                );
            }
        }
    }

    #[test]
    fn missing_failed_full_and_empty_neighbor_tables() {
        for (response, contradiction) in [
            (None, false),
            (Some(json!({"failed":"timeout"})), false),
            (
                Some(json!({"answer":{"neighbors":{"192.0.2.2":[{"nbrState":"Full/-"}]}}})),
                false,
            ),
            (Some(json!({"answer":{"neighbors":{}}})), true),
        ] {
            let mut inputs = pair();
            edit(&mut inputs[0], |_, s| {
                s.routes.push(route(LAN, "ospf", "192.0.2.2", "eth0", 13))
            });
            edit(&mut inputs[1], |c, _| {
                c["interfaces"]["ethernet"]["eth1"] = json!({"address":"203.0.113.1/24"});
                c["protocols"]["ospf"]["interface"]["eth1"] =
                    json!({"area":"0","cost":"3","passive":{}});
            });
            observe_pair(&mut inputs, response, None);
            let e = assemble(inputs.clone());
            assert_eq!(
                !e.ospf_contradicted.is_empty(),
                contradiction,
                "{:?}",
                e.notes
            );
            if !contradiction {
                matched(&inputs, LAN);
            }
            let answer = scenario(inputs.clone(), "ospf-cost a:eth0 11", DST);
            let path = trace(&answer);
            if contradiction {
                assert_eq!(answer.branch_count(), 1);
                assert!(path.contains(LAN)&&path.contains("database gap: router LSA 192.0.2.1, the router LSA of the calculating router"),"{path}");
                assert!(
                    matches!(answer.verdict(),Some(rsim_core::Verdict::Unknown(r)) if r.code==rsim_core::ReasonCode::IncompleteTable),
                    "{:?}",
                    answer.verdict()
                );
                let local = scenario(inputs, "ospf-cost a:eth0 11", "192.0.2.1");
                assert_eq!(local.verdict().unwrap().kind(), VerdictKind::Deliver);
            } else {
                exits(&answer, LAN, &["192.0.2.2"]);
            }
            assert_eq!(path.contains("192.0.2.2"), !contradiction, "{path}");
        }
    }

    const LAN6: &str = "2001:db8:5::/64";

    fn diamond_sections(local: usize) -> DeviceOspf {
        let rid = |i: usize| format!("192.0.2.{}", i + 1);
        let ll = |i: usize| format!("fe80::{}", ["a", "b", "c", "d"][i]);
        let mut routers = Vec::new();
        let mut routers6 = Vec::new();
        let mut prefixes = Vec::new();
        let mut links = Vec::new();
        let mut interfaces = json!({});
        let mut interfaces6 = json!({});
        let mut neighbors = json!({});
        let mut neighbors6 = json!({});
        // Each entry gives the segment, the peer and the peer's interface ID.
        for (i, ports) in [
            [(1, 1, 1), (2, 2, 1)],
            [(1, 0, 1), (3, 3, 1)],
            [(2, 0, 2), (4, 3, 2)],
            [(3, 1, 2), (4, 2, 2)],
        ]
        .into_iter()
        .enumerate()
        {
            let mut v4 = Vec::new();
            let mut v6 = Vec::new();
            let mut nets = Vec::new();
            for (p, (segment, peer, remote)) in ports.into_iter().enumerate() {
                let id = p + 1;
                let port = format!("eth{p}");
                let network = 4 * (segment - 1);
                let ip = format!("192.0.2.{}", network + if i < peer { 1 } else { 2 });
                let prefix = format!("2001:db8:{segment}::/64");
                v4.push(json!({"linkType":"Point-to-Point","linkId":rid(peer),"linkData":ip,"metric":10}));
                v4.push(json!({"linkType":"Stub Network","linkId":format!("192.0.2.{network}"),"linkData":"255.255.255.252","metric":10}));
                v6.push(json!({"type":"Point-To-Point","neighborRouterId":rid(peer),"interfaceId":id,"neighborInterfaceId":remote,"metric":10}));
                nets.push(json!({"prefix":prefix,"metric":10}));
                if i == local {
                    neighbors[rid(peer)] = json!([{"nbrState":"Full/-"}]);
                    neighbors6[rid(peer)] = json!([{"state":"Full"}]);
                    interfaces[&port] =
                        json!({"area":"0","ipAddress":ip,"ipAddressPrefixlen":30,"cost":10});
                    interfaces6[&port] = json!({"areaId":"0","interfaceId":id,"cost":10});
                    // B's address is only in its link LSA.
                    if i != 1 {
                        interfaces6[&port]["internetAddress"] =
                            json!([{"address":format!("{}/64",ll(i))}]);
                    }
                    for (router, index) in [(i, id), (peer, remote)] {
                        links.push(json!({"areaId":"0","interface":port,"lsa":[{
                            "advertisingRouter":rid(router),"linkStateId":format!("0.0.0.{index}"),
                            "linkLocalAddress":ll(router),"prefix":[{"prefix":prefix}]
                        }]}));
                    }
                }
            }
            if i == 3 {
                v4.push(json!({"linkType":"Stub Network","linkId":"203.0.113.0","linkData":"255.255.255.0","metric":3}));
                nets.push(json!({"prefix":LAN6,"metric":3}));
                if local == 3 {
                    interfaces6["eth2"] = json!({"areaId":"0","interfaceId":3,"cost":3});
                    links.push(json!({"areaId":"0","interface":"eth2","lsa":[{
                        "advertisingRouter":rid(i),"linkStateId":"0.0.0.3","linkLocalAddress":ll(i),"prefix":[{"prefix":LAN6}]
                    }]}));
                }
            }
            routers.push(json!({"advertisedRouter":rid(i),"lsId":rid(i),"routerLinks":v4}));
            routers6.push(
                json!({"advertisingRouter":rid(i),"linkStateId":"0.0.0.0","lsaDescription":v6}),
            );
            prefixes.push(json!({"advertisingRouter":rid(i),"linkStateId":"0.0.0.0","reference":"Router","referenceAdv":rid(i),"prefix":nets}));
        }
        let mut sections = OspfSections::new();
        let mut add = |name: &str, value: Value| {
            let value = if name.starts_with("ospfv3") {
                value
            } else {
                json!({"default":{"answer":value}})
            };
            sections.insert(
                name.into(),
                Collected::Fresh(value.to_string().into_bytes(), format!("r{local}/{name}")),
            );
        };
        for (name, _) in V2.lsdb.iter().chain(V3.lsdb) {
            add(name, json!({}));
        }
        for v in [V2, V3] {
            add(v.process, json!({"routerId":rid(local)}));
        }
        add(V2.interfaces, json!({"interfaces":interfaces}));
        add(V3.interfaces, interfaces6);
        add(V2.neighbors, json!({"neighbors":neighbors}));
        add(V3.neighbors, json!({"neighbors":neighbors6}));
        add("ospf_lsdb_router", json!({"areas":{"0.0.0.0":routers}}));
        add("ospfv3_lsdb_router", json!({"areaId":"0","lsa":routers6}));
        add(
            "ospfv3_lsdb_intra_area_prefix",
            json!({"areaId":"0","lsa":prefixes}),
        );
        add(
            "ospfv3_lsdb_link",
            json!({"interfaceScopedLinkStateDb":links}),
        );
        let observed = ospf::read("vyos", &sections);
        assert!(
            observed
                .outcomes
                .values()
                .all(|o| o.outcome == Outcome::Complete),
            "{:?}",
            observed.outcomes
        );
        observed
    }

    fn diamond() -> Vec<Input> {
        let mut inputs = vec![
            router(
                "a",
                1,
                &["192.0.2.1/30", "192.0.2.5/30"],
                vec![
                    route(LAN, "ospf", "192.0.2.2", "eth0", 23),
                    route(LAN, "ospf", "192.0.2.6", "eth1", 23),
                    route(LAN6, "ospf6", "fe80::b", "eth0", 23),
                    route(LAN6, "ospf6", "fe80::c", "eth1", 23),
                ],
            ),
            router("b", 2, &["192.0.2.2/30", "192.0.2.9/30"], vec![]),
            router("c", 3, &["192.0.2.6/30", "192.0.2.13/30"], vec![]),
            router("d", 4, &["192.0.2.10/30", "192.0.2.14/30"], vec![]),
        ];
        for (i, (input, nets)) in inputs
            .iter_mut()
            .zip([[1, 2], [1, 3], [2, 4], [3, 4]])
            .enumerate()
        {
            edit(input, |c, _| {
                let eth = &mut c["interfaces"]["ethernet"];
                for (port, net) in nets.into_iter().enumerate() {
                    let addr = &mut eth[format!("eth{port}")]["address"];
                    *addr = json!([addr, format!("2001:db8:{net}::{}/64", i + 1)]);
                }
                if i == 3 {
                    eth["eth2"] = json!({"address":["203.0.113.1/24","2001:db8:5::1/64"]});
                    c["protocols"]["ospf"]["interface"]["eth2"] =
                        json!({"area":"0","cost":"3","passive":{}});
                }
                c["protocols"]["ospfv3"] = c["protocols"]["ospf"].clone();
            });
        }
        for (i, input) in inputs.iter_mut().enumerate() {
            edit(input, |_, s| s.ospf = Some(diamond_sections(i)));
        }
        inputs
    }

    #[test]
    fn dual_stack_diamond_uses_local_link_evidence() {
        let inputs = diamond();
        let base = assemble(inputs.clone());
        assert!(
            base.ospf_guard["a"]
                .iter()
                .all(|r| r.category == rsim_guard::ospf::Category::Match),
            "{:?}",
            base.notes
        );
        let ipv6 = base.guard["a"]
            .iter()
            .find(|r| r.prefix.to_string() == LAN6)
            .unwrap();
        assert_eq!(
            ipv6.computed.as_ref().unwrap().next_hops,
            ["fe80::b@eth0", "fe80::c@eth1"]
        );
        let twin = base.builder.build().unwrap();
        for (prefix, dst, first, second) in [
            (LAN, DST, "192.0.2.2", "192.0.2.6"),
            (LAN6, "2001:db8:5::9", "fe80::b", "fe80::c"),
        ] {
            matched(&inputs, prefix);
            let base = query(&twin, dst);
            exits(&base, prefix, &[first, second]);
            let before = trace(&base);
            assert!(
                before.contains(first) && before.contains(second),
                "{before}"
            );
            let changed = scenario(inputs.clone(), "ospf-cost a:eth0 11", dst);
            exits(&changed, prefix, &[second]);
            let after = trace(&changed);
            assert!(!after.contains(first) && after.contains(second), "{after}");
        }
        let mut conflict = inputs.clone();
        edit(&mut conflict[2], |_, state| {
            let db = &mut state.ospf.as_mut().unwrap().databases[1];
            db.interfaces
                .iter_mut()
                .find(|f| f.name == "eth0")
                .unwrap()
                .extra_addresses
                .push("fe80::99".parse().unwrap());
        });
        let e = assemble(conflict);
        let row = e.guard["a"]
            .iter()
            .find(|r| r.prefix.to_string() == LAN6)
            .unwrap();
        assert_eq!(row.category, rsim_guard::Category::NotComputed, "{row:?}");
        let mut missing = inputs;
        for input in &mut missing[1..3] {
            edit(input, |_, s| {
                let db = &mut s.ospf.as_mut().unwrap().databases[1];
                for iface in &mut db.interfaces {
                    iface.address = None;
                }
                db.lsas.retain(|_, l| {
                    l.lsa_type != LsaType::Link || Some(l.adv_router) != db.router_id
                });
            });
        }
        matched(&missing, LAN);
        let after = scenario(missing, "ospf-cost a:eth0 11", "2001:db8:5::9");
        assert_eq!(
            after.branches().next().unwrap().verdict.kind(),
            VerdictKind::Unknown,
            "{}",
            trace(&after)
        );
        assert_eq!(after.branch_count(), 1);
        assert!(trace(&after).contains("link-local"), "{}", trace(&after));
        assert!(!trace(&after).contains("fe80::c"));
    }
}

#[test]
fn a_missing_external_in_another_process_makes_the_route_unknown() {
    use rsim_ingest::ospf::routes::OspfRoutes;
    use rsim_routing::ospf::{Gap, GapReach};

    let d = ospf::read("nxos", &sections("nxos"));
    let first = d.of(Version::V2, "default").next().unwrap().clone();
    let mut second = first.clone();
    second.process = "2".into();
    second
        .lsas
        .retain(|_, lsa| lsa.lsa_type != LsaType::External);
    let prefix = "203.0.113.64/26".parse().unwrap();
    second.gaps.push(Gap {
        lsa_type: LsaType::External,
        lsid: "198.51.100.3".parse().unwrap(),
        area: None,
        detail: "missing external route".into(),
        reach: GapReach::Prefixes(vec![prefix]),
    });
    for databases in [vec![first.clone(), second.clone()], vec![second, first]] {
        let device = DeviceOspf::built(databases);
        let routes = OspfRoutes::of(Some(&device), "default", Platform::Nxos);
        let candidates =
            routes.candidates(Platform::Nxos, false, &|_, _| unreachable!(), &|_| None);
        let matches: Vec<_> = candidates.iter().filter(|c| c.prefix == prefix).collect();
        assert_eq!(matches.len(), 1);
        assert!(
            matches[0]
                .route
                .unknown_reason()
                .unwrap()
                .contains("missing external route")
        );
        assert!(matches[0].metric.is_none());
        assert!(matches!(
            routes.class(prefix),
            rsim_guard::Class::NotComputed(_)
        ));
        assert!(
            routes
                .metrics()
                .iter()
                .any(|(p, m)| *p == prefix && m.is_err())
        );
        assert!(
            routes
                .route_types()
                .iter()
                .any(|(p, t)| *p == prefix && t.is_err())
        );
    }
}

#[test]
fn a_vyos_database_answer_with_the_keys_of_the_frr_detail_output_is_read() {
    a_malformed_frr_area_body_is_distinct_from_an_empty_router_list();
    let parse = |rows: serde_json::Value| {
        let mut s = sections("vyos");
        let body = serde_json::json!({"default":{"answer":{"routerLinkStates":{"areas":{"0.0.0.0":rows}}}}});
        s.insert(
            "ospf_lsdb_router".into(),
            Collected::Fresh(body.to_string().into_bytes(), "r1/ospf_lsdb_router".into()),
        );
        ospf::read("vyos", &s)
    };
    let valid = serde_json::json!({"lsaAge":100,"lsaType":"router-LSA","linkStateId":"198.51.100.1","advertisingRouter":"198.51.100.1","lsaSeqNumber":"80000001","routerLinks":{"link0":{"linkType":"a Stub Network","networkAddress":"192.0.2.0","networkMask":"255.255.255.0","tos0Metric":10}}});
    let d = parse(serde_json::json!([valid]));
    assert_eq!(d.outcomes[&Version::V2].outcome, Outcome::Complete);
    let links: Vec<_> = d
        .of(Version::V2, "default")
        .flat_map(|db| db.lsas.values())
        .filter_map(|lsa| match &lsa.body {
            Body::Router { links } => Some(links),
            _ => None,
        })
        .collect();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].len(), 1);
    assert_eq!(links[0][0].metric, 10);
    for rows in [
        serde_json::json!([{"linkStateId":"198.51.100.1"}]),
        serde_json::json!([valid,{"bad":"row"}]),
    ] {
        let count = rows.as_array().unwrap().len() - 1;
        let d = parse(rows);
        let router = d
            .of(Version::V2, "default")
            .flat_map(|db| db.lsas.values())
            .filter(|l| l.lsa_type == LsaType::Router)
            .collect::<Vec<_>>();
        assert_eq!(router.len(), count);
        if count == 1 {
            let Body::Router { links } = &router[0].body else {
                unreachable!()
            };
            assert_eq!(links.len(), 1);
            assert_eq!(links[0].metric, 10);
            assert_eq!(router[0].adv_router.to_string(), "198.51.100.1");
        }
        let why = d.outcomes[&Version::V2].detail.as_ref().unwrap();
        assert!(why.contains("ospf_lsdb_router"), "{why}");
        assert_eq!(d.outcomes[&Version::V2].outcome, Outcome::Partial);
    }
    let empty = parse(serde_json::json!([]));
    assert_eq!(empty.outcomes[&Version::V2].outcome, Outcome::Complete);
    assert!(
        empty
            .of(Version::V2, "default")
            .all(|db| db.lsas.values().all(|l| l.lsa_type != LsaType::Router))
    );
}

#[test]
fn the_frr_network_members_and_nssa_forwarding_address_survive_the_detail_read() {
    // ospfd 9.1 uses these spellings in its detailed OSPFv2 database.
    let mut s = sections("vyos");
    for (name, old, new) in [
        ("ospf_lsdb_network", "attachedRouters", "attchedRouters"),
        (
            "ospf_lsdb_nssa_external",
            "forwardAddress",
            "nssaForwardAddress",
        ),
    ] {
        let body = String::from_utf8(fixture("vyos", name))
            .unwrap()
            .replace(old, new)
            .replace("advertisedRouter", "advertisingRouter")
            .replace("lsId", "linkStateId");
        assert!(body.contains(new));
        s.insert(
            name.into(),
            Collected::Fresh(body.into_bytes(), format!("r1/{name}")),
        );
    }
    let d = ospf::read("vyos", &s);
    assert_eq!(d.outcomes[&Version::V2].outcome, Outcome::Complete);
    let db = d.of(Version::V2, "default").next().unwrap();
    let body = |kind| &db.lsas.values().find(|l| l.lsa_type == kind).unwrap().body;
    assert_attached(body(LsaType::Network));
    let Body::External {
        forwarding,
        metric_type,
        ..
    } = body(LsaType::NssaExternal)
    else {
        panic!()
    };
    assert_eq!(*forwarding, Some("192.0.2.10".parse().unwrap()));
    assert_eq!(*metric_type, Some(2));
}

#[test]
fn the_frr_virtual_link_bit_belongs_only_to_the_live_router_lsa_in_its_area() {
    // The V bit belongs to a specific router and area. A flush or a
    // fresher instance without the bit must retire the old observation.
    let area = "0.0.0.1";
    let rid = "198.51.100.1";
    let row = |seq: &str, age, endpoint| {
        serde_json::json!({
            "linkStateId":rid,"advertisingRouter":rid,"lsaSeqNumber":seq,
            "lsaAge":age,"vlEndpoint":endpoint,"routerLinks":{}
        })
    };
    let enabled = row("80000001", 100, true);
    for (rows, present) in [
        (vec![enabled.clone()], true),
        (vec![enabled.clone(), row("80000002", 1, false)], false),
        (vec![row("80000002", 1, false), enabled.clone()], false),
        (vec![enabled, row("80000002", 3600, true)], false),
    ] {
        let mut s = sections("vyos");
        let body = serde_json::json!({"default":{"answer":{"routerLinkStates":{"areas":{
            "0.0.0.1":rows, "0.0.0.0":[row("80000001", 10, false)]
        }}}}});
        s.insert(
            "ospf_lsdb_router".into(),
            Collected::Fresh(body.to_string().into_bytes(), "r1/ospf_lsdb_router".into()),
        );
        let d = ospf::read("vyos", &s);
        assert_eq!(d.outcomes[&Version::V2].outcome, Outcome::Complete);
        let db = d.of(Version::V2, "default").next().unwrap();
        assert_eq!(db.virtual_link_endpoints.len(), usize::from(present));
        assert_eq!(
            db.virtual_link_endpoints
                .contains(&(area.parse().unwrap(), rid.parse().unwrap())),
            present
        );
    }
}

fn a_malformed_frr_area_body_is_distinct_from_an_empty_router_list() {
    for (rows, expected) in [
        (serde_json::json!([]), Outcome::Complete),
        (serde_json::json!(null), Outcome::Partial),
        (serde_json::json!({"error":"truncated"}), Outcome::Partial),
    ] {
        let mut s = sections("vyos");
        let body = serde_json::json!({"default":{"answer":{"routerLinkStates":{"areas":{"0.0.0.0":rows}}}}});
        s.insert(
            "ospf_lsdb_router".into(),
            Collected::Fresh(body.to_string().into_bytes(), "r1/ospf_lsdb_router".into()),
        );
        let d = ospf::read("vyos", &s);
        let result = &d.outcomes[&Version::V2];
        assert_eq!(result.outcome, expected);
        assert_eq!(count(&d, Version::V2, LsaType::Router), 0);
        assert_eq!(count(&d, Version::V2, LsaType::Network), 1);
        if expected == Outcome::Partial {
            assert!(result.detail.as_ref().unwrap().contains("ospf_lsdb_router"));
        }
    }
}

#[test]
fn editing_a_filled_device_withdraws_only_the_expired_external() {
    use rsim_ingest::ospf::routes::{OspfRoutes, fill};
    use rsim_routing::ospf::MAX_AGE;

    let original = ospf::read("nxos", &sections("nxos"));
    let routes = |o: &DeviceOspf| OspfRoutes::of(Some(o), "default", Platform::Nxos);
    let expire = |o: &mut DeviceOspf| {
        let db = o
            .databases
            .iter_mut()
            .find(|d| d.version == Version::V2)
            .unwrap();
        db.lsas
            .values_mut()
            .find(|l| l.lsa_type == LsaType::External)
            .unwrap()
            .age = Some(MAX_AGE);
    };
    let mut fresh = ospf::read("nxos", &sections("nxos"));
    expire(&mut fresh);
    let expected = routes(&fresh);
    let reference = routes(&original);
    assert_eq!(reference.metrics().len(), expected.metrics().len() + 1);
    fill(&[(&original, Platform::Nxos)]);
    let mut copy = original.clone();
    assert!(OspfRoutes::shared(&routes(&copy), &routes(&original)));
    expire(&mut copy);
    assert_eq!(routes(&copy).metrics(), expected.metrics());
    assert_eq!(routes(&original).metrics(), reference.metrics());
    fill(&[(&copy, Platform::Nxos)]);
    copy.databases = original.databases.clone();
    assert_eq!(routes(&copy).metrics(), reference.metrics());
    copy.outcomes.get_mut(&Version::V2).unwrap().outcome = Outcome::Failed;
    assert!(routes(&copy).metrics().iter().all(|(p, _)| !p.is_ipv4()));
}

#[test]
fn observed_checksums_preserve_platform_encoding_and_missingness() {
    for vendor in VENDORS {
        let sections = sections(vendor);
        let d = ospf::read(vendor, &sections);
        for version in [Version::V2, Version::V3] {
            let db = d.of(version, "default").next().unwrap();
            let lsa = db
                .lsas
                .values()
                .find(|l| l.lsa_type == LsaType::External)
                .unwrap();
            assert_eq!(
                lsa.checksum,
                (vendor != "nxos").then_some(0x1a2b),
                "{vendor} {version:?}"
            );
            assert_eq!(lsa.seq, Some(0x8000_0001));
            assert!(!lsa.generated);
        }
    }
    for key in ["checksum", "cksum", "lsa_cksum"] {
        let inputs = edited(
            "nxos",
            "ospf_lsdb_external",
            "\"age\": \"100\"",
            &format!("\"age\": \"100\", \"{key}\": \"0xfe17\""),
        );
        let d = ospf::read("nxos", &inputs);
        let db = d.of(Version::V2, "default").next().unwrap();
        assert_eq!(
            db.lsas
                .values()
                .find(|l| l.lsa_type == LsaType::External)
                .unwrap()
                .checksum,
            Some(0xfe17)
        );
    }
}

#[test]
fn malformed_external_type_preserves_common_forwarding_and_both_costs() {
    use rsim_ingest::ospf::routes::OspfRoutes;
    use rsim_routing::ospf::PathType;
    let prefix = "203.0.113.64/26".parse().unwrap();
    let section = "ospf_lsdb_external";
    for (vendor, needle, replacement) in [
        ("iosxe", "Metric Type: 1", "Metric Type: 12"),
        ("iosxr", "Metric Type: 1", "Metric Type: 12"),
        ("vyos", "\"metricType\": \"E1\"", "\"metricType\": \"E12\""),
        ("nxos", "\"metrictype\": \"1\"", "\"metrictype\": \"12\""),
    ] {
        for missing in [false, true] {
            let inputs = if missing {
                let mut inputs = sections(vendor);
                let text = String::from_utf8(fixture(vendor, section)).unwrap();
                assert!(text.contains(needle));
                let omitted = text
                    .lines()
                    .filter(|l| !l.contains(needle))
                    .collect::<Vec<_>>()
                    .join("\n");
                inputs.insert(
                    section.into(),
                    Collected::Fresh(omitted.into_bytes(), format!("r1/{section}")),
                );
                inputs
            } else {
                edited(vendor, section, needle, replacement)
            };
            let d = ospf::read(vendor, &inputs);
            let result = calc(vendor, &d, Version::V2);
            let r = result.route(prefix).unwrap();
            assert!(r.unknown.is_none(), "{vendor} {r:?}");
            assert_eq!(r.next_hops[0].gateway.to_string(), "192.0.2.2");
            assert_eq!(r.known_metric(), None);
            assert_eq!(r.known_type(), None);
            let outcomes = r
                .alternatives
                .iter()
                .flatten()
                .map(|r| (r.path_type, r.metric))
                .collect::<BTreeMap<_, _>>();
            assert_eq!(
                outcomes,
                BTreeMap::from([(PathType::External1, 40), (PathType::External2, 20)]),
                "{vendor}"
            );
            assert!(result.notes.iter().any(|n| n.detail.contains(section)));
            let installed = OspfRoutes::of(Some(&d), "default", platform(vendor));
            assert!(
                installed
                    .metrics()
                    .into_iter()
                    .find(|(p, _)| *p == prefix)
                    .unwrap()
                    .1
                    .is_err()
            );
            assert!(
                installed
                    .route_types()
                    .into_iter()
                    .find(|(p, _)| *p == prefix)
                    .unwrap()
                    .1
                    .is_err()
            );
            assert_eq!(
                calc(vendor, &d, Version::V3),
                calc(vendor, &ospf::read(vendor, &sections(vendor)), Version::V3)
            );
        }
    }
}

#[test]
fn tag_aliases_never_erase_a_proved_external_or_resolve_a_contradiction_by_order() {
    let prefix = "203.0.113.64/26".parse().unwrap();
    for vendor in ["iosxe", "iosxr", "nxos", "vyos"] {
        for (a, b, expected, conflict) in [
            ("42", "0x2a", Some(42), false),
            ("invalid", "0", Some(0), false),
            ("7", "invalid", Some(7), false),
            ("invalid", "4294967296", None, false),
            ("42", "7", None, true),
            ("7", "42", None, true),
            ("42", "42", Some(42), false),
        ] {
            let (needle, fields) = match vendor {
                "nxos" => (
                    r#""metric": "20""#,
                    format!(r#""metric": "20", "tag": "{a}", "ext_tag": "{b}""#),
                ),
                "vyos" => (
                    r#""metric": 20"#,
                    format!(r#""metric": 20, "externalRouteTag": "{a}", "routeTag": "{b}""#),
                ),
                _ => (
                    "External Route Tag: 0",
                    format!("External Route Tag: {a}\n        Route Tag: {b}"),
                ),
            };
            let inputs = edited(vendor, "ospf_lsdb_external", needle, &fields);
            let d = ospf::read(vendor, &inputs);
            let result = calc(vendor, &d, Version::V2);
            let route = result.route(prefix).unwrap();
            assert_eq!(route.tag, expected, "{vendor} {a} {b}");
            assert_eq!(
                route.tag_choices.as_deref(),
                conflict.then_some([7, 42].as_slice()),
                "{vendor} {a} {b}"
            );
            assert_eq!(route.known_metric(), Some(40));
            assert_eq!(route.next_hops[0].gateway.to_string(), "192.0.2.2");
            let noted = |kind| {
                result
                    .notes
                    .iter()
                    .any(|n| n.kind == kind && n.detail.contains("r1/ospf_lsdb_external"))
            };
            assert_eq!(noted("conflicting-external-tag"), conflict);
            assert_eq!(
                noted("unread-external-tag"),
                a == "invalid" || b == "invalid"
            );
            let db = d.of(Version::V2, "default").next().unwrap();
            assert_eq!(db.conflicts().next().is_some(), conflict);
        }
    }
}

#[test]
fn every_readable_metric_type_field_constrains_the_external_cost() {
    for (vendor, needle, field, second) in [
        (
            "iosxe",
            "Metric Type: 1",
            "Metric Type: ",
            "\n        Metric Type: ",
        ),
        (
            "iosxr",
            "Metric Type: 1",
            "Metric Type: ",
            "\n        Metric Type: ",
        ),
        (
            "nxos",
            r#""metrictype": "1""#,
            r#""metrictype": "#,
            r#", "ext_type": "#,
        ),
        (
            "vyos",
            r#""metricType": "E1""#,
            r#""metricType": "#,
            r#", "externalMetricType": "#,
        ),
    ] {
        for (a, b, cost) in [
            ("E1", "12", Some(40)),
            ("12", "type-2", Some(20)),
            ("1", "E1", Some(40)),
            ("1", "2", None),
            ("E2", "E1", None),
        ] {
            let quote = if vendor.starts_with("ios") { "" } else { "\"" };
            let replacement = format!("{field}{quote}{a}{quote}{second}{quote}{b}{quote}");
            let inputs = edited(vendor, "ospf_lsdb_external", needle, &replacement);
            let d = ospf::read(vendor, &inputs);
            let result = calc(vendor, &d, Version::V2);
            let route = result.route("203.0.113.64/26".parse().unwrap()).unwrap();
            assert_eq!(route.known_metric(), cost, "{vendor} {a} {b}");
            assert_eq!(route.next_hops[0].gateway.to_string(), "192.0.2.2");
            assert_eq!(
                result
                    .notes
                    .iter()
                    .any(|n| n.kind == "conflicting-metric-type"
                        && n.detail.contains("r1/ospf_lsdb_external")),
                cost.is_none()
            );
        }
    }
}

#[test]
fn frr_v3_e_bit_and_v2_sequence_prefix_survive_companion_fields() {
    for (bits, field, cost) in [
        ("---", "E1", Some(40)),
        ("E--", "E2", Some(20)),
        ("---", "E2", None),
    ] {
        let replacement = format!(
            r#""bits": "{bits}", "metricType": "invalid", "externalMetricType": "{field}""#
        );
        let inputs = edited(
            "vyos",
            "ospfv3_lsdb_external",
            r#""bits": "---""#,
            &replacement,
        );
        let d = ospf::read("vyos", &inputs);
        let c = calc("vyos", &d, Version::V3);
        let route = c.route("2001:db8:98::/64".parse().unwrap()).unwrap();
        assert_eq!(route.known_metric(), cost);
        assert_eq!(route.next_hops[0].gateway.to_string(), "fe80::2");
    }
    let inputs = edited("vyos", "ospf_lsdb_external", "80000001", "0X80000001");
    let d = ospf::read("vyos", &inputs);
    let db = d.of(Version::V2, "default").next().unwrap();
    let external = db
        .lsas
        .values()
        .find(|l| l.lsa_type == LsaType::External)
        .unwrap();
    assert_eq!(external.seq, Some(0x8000_0001));
}

#[test]
fn a_mismatched_frr_envelope_cannot_supply_another_vrfs_external() {
    let mut inputs = sections("vyos");
    let section = "ospf_lsdb_external";
    let raw: serde_json::Value = serde_json::from_slice(&fixture("vyos", section)).unwrap();
    // Make RED's other database reads explicitly empty. Omitting a
    // requested VRF from an answer cannot prove its table was empty.
    for &(name, _) in V2.lsdb {
        if name != section {
            let mut answer: serde_json::Value =
                serde_json::from_slice(&fixture("vyos", name)).unwrap();
            answer["RED"] = serde_json::json!({"answer": {}});
            inputs.insert(
                name.into(),
                Collected::Fresh(answer.to_string().into_bytes(), format!("r1/{name}")),
            );
        }
    }
    for vrf in ["RED", "BLUE", "RED"] {
        let mut v = raw.clone();
        let mut answer = serde_json::Value::Object(Default::default());
        answer[vrf] = raw["default"]["answer"].clone();
        v["RED"] = serde_json::json!({"answer":answer});
        inputs.insert(
            section.into(),
            Collected::Fresh(v.to_string().into_bytes(), format!("r1/{section}")),
        );
        let d = ospf::read("vyos", &inputs);
        let outcome = &d.outcomes[&Version::V2];
        if vrf == "BLUE" {
            assert_eq!(outcome.outcome, Outcome::Partial);
            assert!(outcome.detail.as_ref().unwrap().contains("VRF RED"));
            assert_eq!(d.of(Version::V2, "RED").count(), 0);
        } else {
            assert_eq!(outcome.outcome, Outcome::Complete);
            assert_eq!(d.of(Version::V2, "RED").next().unwrap().lsas.len(), 1);
        }
        assert_eq!(d.of(Version::V2, "BLUE").count(), 0);
        assert_eq!(d.of(Version::V2, "default").next().unwrap().lsas.len(), 11);
    }
}

#[test]
fn an_equally_recent_copy_cannot_settle_contradictory_e_bits_by_repetition() {
    let name = "ospf_lsdb_external";
    let good = String::from_utf8(fixture("iosxe", name)).unwrap();
    let conflict = good.replace("Metric Type: 1", "Metric Type: 2\n        Metric Type: 1");
    for answer in [format!("{conflict}\n{good}"), format!("{good}\n{conflict}")] {
        let mut inputs = sections("iosxe");
        inputs.insert(
            name.into(),
            Collected::Fresh(answer.into_bytes(), format!("r1/{name}")),
        );
        let d = ospf::read("iosxe", &inputs);
        let c = calc("iosxe", &d, Version::V2);
        let r = c.route("203.0.113.64/26".parse().unwrap()).unwrap();
        assert_eq!(r.known_type(), None);
        assert_eq!(r.known_metric(), None);
        assert_eq!(r.next_hops[0].gateway.to_string(), "192.0.2.2");
        assert!(c.notes.iter().any(|n| n.kind == "conflicting-metric-type"));
    }
}
