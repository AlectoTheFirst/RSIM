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
        let c = calc(vendor, &d, Version::V2);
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
    }
}

#[test]
fn each_vendor_gives_each_ospfv3_lsa_type_and_the_same_routes() {
    for vendor in VENDORS {
        let d = ospf::read(vendor, &sections(vendor));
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
        let c = calc(vendor, &d, Version::V3);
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
    }
}

#[test]
fn a_dual_stack_router_gives_the_same_graph_for_ospfv2_and_ospfv3() {
    for vendor in VENDORS {
        let d = ospf::read(vendor, &sections(vendor));
        let v2 = calc(vendor, &d, Version::V2);
        let v3 = calc(vendor, &d, Version::V3);
        assert_eq!(v2.router_costs, v3.router_costs, "{vendor}");
    }
}

#[test]
fn an_lsa_keeps_the_span_of_its_lines() {
    let d = ospf::read("iosxe", &sections("iosxe"));
    let db = d.of(Version::V2, "default").next().unwrap();
    let net = db
        .lsas
        .values()
        .find(|l| l.lsa_type == LsaType::Network)
        .unwrap();
    assert_eq!(net.span, SourceSpan::new("r1/ospf_lsdb_network", 6, 16));
    assert_eq!(net.seq, Some(0x8000_0001));
    assert_eq!(net.age, Some(100));
    let d = ospf::read("nxos", &sections("nxos"));
    let db = d.of(Version::V2, "default").next().unwrap();
    let net = db
        .lsas
        .values()
        .find(|l| l.lsa_type == LsaType::Network)
        .unwrap();
    assert_eq!(net.span.file.as_ref(), "r1/ospf_lsdb_network");
    assert!(net.span.first_line < net.span.last_line);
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
fn the_same_sections_give_the_same_databases() {
    for vendor in VENDORS {
        let a = ospf::read(vendor, &sections(vendor));
        let b = ospf::read(vendor, &sections(vendor));
        assert_eq!(a, b);
    }
}

#[test]
fn the_sections_of_each_vendor() {
    assert_eq!(ospf::sections("nxos").len(), 20);
    assert_eq!(ospf::sections("iosxe").len(), 21);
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

    let red = OspfRoutes::of(Some(&d), "RED", Platform::Nxos);
    assert_eq!(
        red.class("192.0.2.64/26".parse().unwrap()),
        rsim_guard::Class::NotComputed("no OSPF database of the VRF".into())
    );

    let mut second = d.of(Version::V2, "default").next().unwrap().clone();
    second.process = "2".into();
    d.databases.push(second);
    let two = OspfRoutes::of(Some(&d), "default", Platform::Nxos);
    let c = two.candidates(Platform::Nxos, false, &hop, &none);
    assert_eq!(c.len(), 6);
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

#[test]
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
}

#[test]
fn a_prefix_row_with_no_prefix_makes_its_lsa_not_read() {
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

#[test]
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

#[test]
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
}
