//! The OSPF calculation over hand-built link-state databases. The OSPFv2
//! cases are the cases of HST `tests/test_simul_ospf.py` with documentation
//! addresses. The expected outputs are hand-built and are not confirmed
//! against a device.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rsim_core::{Prefix, SourceSpan};
use rsim_routing::Platform;
use rsim_routing::ospf::{
    AreaType, Body, Calculation, Database, Gap, GapReach, Interface, LS_INFINITY, LinkKind, Lsa,
    LsaType, MAX_AGE, OspfProfile, PathType, Reference, RouterLink, Version, compute,
};

const AREA_0: &str = "0.0.0.0";
const AREA_1: &str = "0.0.0.1";
const ZERO: &str = "0.0.0.0";
const R1: &str = "198.51.100.1";
const R2: &str = "198.51.100.2";
const R3: &str = "198.51.100.3";
const R4: &str = "198.51.100.4";
const ASBR: &str = "198.51.100.9";
const MASK_26: &str = "255.255.255.192";
const MASK_27: &str = "255.255.255.224";
const MASK_30: &str = "255.255.255.252";
const MASK_32: &str = "255.255.255.255";

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn pfx(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn lsa(lsa_type: LsaType, lsid: &str, adv: &str, area: Option<&str>, body: Body) -> Lsa {
    Lsa {
        lsa_type,
        area: area.map(ip),
        lsid: ip(lsid),
        adv_router: ip(adv),
        seq: Some(0x8000_0001),
        checksum: Some(0x1a2b),
        generated: false,
        virtual_link_endpoint: false,
        age: Some(100),
        body,
        span: SourceSpan::line("lsdb", 1),
    }
}

fn link(kind: LinkKind, id: &str, data: &str, metric: u32) -> RouterLink {
    RouterLink {
        kind,
        id: ip(id),
        data: Some(ip(data)),
        metric,
        interface_id: None,
        neighbor_interface_id: None,
    }
}

fn p2p(neighbor: &str, own: &str, metric: u32) -> RouterLink {
    link(LinkKind::PointToPoint, neighbor, own, metric)
}

fn stub(network: &str, mask: &str, metric: u32) -> RouterLink {
    link(LinkKind::Stub, network, mask, metric)
}

fn transit(dr: &str, own: &str, metric: u32) -> RouterLink {
    link(LinkKind::Transit, dr, own, metric)
}

fn router(rid: &str, links: Vec<RouterLink>, area: &str) -> Lsa {
    lsa(
        LsaType::Router,
        rid,
        rid,
        Some(area),
        Body::Router { links },
    )
}

fn network(dr: &str, dr_rid: &str, mask: &str, attached: &[&str], area: &str) -> Lsa {
    lsa(
        LsaType::Network,
        dr,
        dr_rid,
        Some(area),
        Body::Network {
            mask: Some(ip(mask)),
            attached: attached.iter().map(|a| ip(a)).collect(),
        },
    )
}

fn summary(prefix: &str, metric: u32, adv: &str, area: &str) -> Lsa {
    let p = pfx(prefix);
    let IpAddr::V4(id) = p.addr() else {
        unreachable!()
    };
    lsa(
        LsaType::Summary,
        &id.to_string(),
        adv,
        Some(area),
        Body::Summary { prefix: p, metric },
    )
}

fn asbr_summary(asbr: &str, metric: u32, adv: &str, area: &str) -> Lsa {
    lsa(
        LsaType::AsbrSummary,
        asbr,
        adv,
        Some(area),
        Body::AsbrSummary {
            router: ip(asbr),
            metric,
        },
    )
}

fn external(prefix: &str, metric: u32, adv: &str, metric_type: u8, fa: Option<&str>) -> Lsa {
    let p = pfx(prefix);
    let IpAddr::V4(id) = p.addr() else {
        unreachable!()
    };
    lsa(
        LsaType::External,
        &id.to_string(),
        adv,
        None,
        Body::External {
            prefix: p,
            metric,
            metric_type: Some(metric_type),
            forwarding: fa.map(|a| IpAddr::V4(ip(a))),
            tag: None,
            p_bit: false,
        },
    )
}

fn nssa(prefix: &str, metric: u32, adv: &str, fa: Option<&str>, area: &str) -> Lsa {
    Lsa {
        lsa_type: LsaType::NssaExternal,
        area: Some(ip(area)),
        ..external(prefix, metric, adv, 2, fa)
    }
}

/// The database of the LSAs, with the span of each LSA at its place.
fn db(lsas: Vec<Lsa>) -> Database {
    let mut d = Database::new(Version::V2, "default", "1");
    for (i, mut l) in lsas.into_iter().enumerate() {
        l.span = SourceSpan::line("lsdb", i as u32 + 1);
        d.insert(l);
    }
    d
}

fn run(d: &Database, root: &str, platform: Platform) -> Calculation {
    compute(d, ip(root), &OspfProfile::of(platform))
}

fn calc(lsas: Vec<Lsa>, root: &str) -> Calculation {
    run(&db(lsas), root, Platform::Nxos)
}

/// Each route as its prefix, path type, metric and gateways.
fn rows(c: &Calculation) -> Vec<(String, &'static str, u32, Vec<String>)> {
    c.routes
        .iter()
        .map(|r| {
            (
                r.prefix.to_string(),
                r.path_type.name(),
                r.metric,
                r.next_hops.iter().map(|h| h.gateway.to_string()).collect(),
            )
        })
        .collect()
}

fn row(
    prefix: &str,
    path: &'static str,
    metric: u32,
    hops: &[&str],
) -> (String, &'static str, u32, Vec<String>) {
    (
        prefix.to_string(),
        path,
        metric,
        hops.iter().map(|h| h.to_string()).collect(),
    )
}

fn route<'c>(c: &'c Calculation, prefix: &str) -> &'c rsim_routing::ospf::Route {
    c.route(pfx(prefix))
        .unwrap_or_else(|| panic!("no route of {prefix}"))
}

fn gateways(c: &Calculation, prefix: &str) -> Vec<String> {
    route(c, prefix)
        .next_hops
        .iter()
        .map(|h| h.gateway.to_string())
        .collect()
}

/// R1 has point-to-point links to R2 and R3, and R2 and R3 share a LAN on
/// which R3 is the designated router. R3 has a stub LAN.
fn single_area() -> Vec<Lsa> {
    vec![
        router(
            R1,
            vec![
                p2p(R2, "192.0.2.1", 10),
                stub("192.0.2.0", MASK_30, 10),
                p2p(R3, "192.0.2.5", 20),
                stub("192.0.2.4", MASK_30, 20),
                stub(R1, MASK_32, 1),
            ],
            AREA_0,
        ),
        router(
            R2,
            vec![
                p2p(R1, "192.0.2.2", 10),
                stub("192.0.2.0", MASK_30, 10),
                transit("192.0.2.67", "192.0.2.66", 10),
                stub(R2, MASK_32, 1),
            ],
            AREA_0,
        ),
        router(
            R3,
            vec![
                p2p(R1, "192.0.2.6", 20),
                stub("192.0.2.4", MASK_30, 20),
                transit("192.0.2.67", "192.0.2.67", 10),
                stub(R3, MASK_32, 1),
                stub("198.51.100.128", MASK_26, 5),
            ],
            AREA_0,
        ),
        network("192.0.2.67", R3, MASK_26, &[R2, R3], AREA_0),
    ]
}

#[test]
fn a_single_area_gives_the_intra_area_routes() {
    let c = calc(single_area(), R1);
    assert!(c.notes.is_empty(), "{:?}", c.notes);
    assert!(c.gaps.is_empty());
    assert!(!c.area_border_router);
    assert_eq!(
        rows(&c),
        [
            row("192.0.2.64/26", "intra-area", 20, &["192.0.2.2"]),
            row("198.51.100.2/32", "intra-area", 11, &["192.0.2.2"]),
            row(
                "198.51.100.3/32",
                "intra-area",
                21,
                &["192.0.2.2", "192.0.2.6"]
            ),
            row(
                "198.51.100.128/26",
                "intra-area",
                25,
                &["192.0.2.2", "192.0.2.6"]
            ),
        ]
    );
    for own in ["192.0.2.0/30", "192.0.2.4/30", "198.51.100.1/32"] {
        assert!(c.route(pfx(own)).is_none(), "{own}");
    }
    assert_eq!(
        c.router_costs.into_iter().collect::<Vec<_>>(),
        [((ip(AREA_0), ip(R2)), 10), ((ip(AREA_0), ip(R3)), 20)]
    );
    assert!(c.routes.iter().all(|r| r.unknown.is_none()));
}

#[test]
fn a_route_keeps_the_spans_of_its_lsas_and_the_interface_of_its_next_hop() {
    let mut d = db(single_area());
    for (name, addr) in [("Ethernet1/1", "192.0.2.1"), ("Ethernet1/2", "192.0.2.5")] {
        d.interfaces.push(Interface {
            name: name.into(),
            area: Some(ip(AREA_0)),
            address: Some((IpAddr::V4(ip(addr)), Some(30))),
            prefixes: Vec::new(),
            extra_addresses: Vec::new(),
            interface_id: None,
            cost: None,
            span: SourceSpan::line("interfaces", 1),
        });
    }
    let c = run(&d, R1, Platform::Nxos);
    let r = route(&c, "198.51.100.3/32");
    let hops: Vec<String> = r.next_hops.iter().map(ToString::to_string).collect();
    assert_eq!(
        hops,
        ["192.0.2.2 on Ethernet1/1", "192.0.2.6 on Ethernet1/2"]
    );
    assert_eq!(r.spans, [SourceSpan::line("lsdb", 3)]);
    assert_eq!(
        route(&c, "192.0.2.64/26").spans,
        [SourceSpan::line("lsdb", 4)]
    );
}

/// R1 reaches the LAN of R1 and R3 at cost 10 on its own link and through
/// R2. R3 has the next hops of both paths, and the LAN is not a route.
#[test]
fn a_network_at_equal_cost_on_the_own_link_and_through_a_router_keeps_both_next_hops() {
    let c = calc(equal_cost(), R1);
    assert_eq!(
        rows(&c),
        [row(
            "198.51.100.3/32",
            "intra-area",
            11,
            &["192.0.2.2", "192.0.2.67"]
        )]
    );
    assert_eq!(route(&c, "198.51.100.3/32").selection, None);
    let mut d = db(equal_cost());
    d.max_paths = Some(1);
    let c = run(&d, R1, Platform::Nxos);
    let r = route(&c, "198.51.100.3/32");
    assert_eq!(r.next_hops.len(), 2);
    assert_eq!(
        r.next_hops
            .iter()
            .map(|n| n.gateway.to_string())
            .collect::<Vec<_>>(),
        ["192.0.2.2", "192.0.2.67"]
    );
    let notice = r.selection.as_deref().unwrap();
    let limits = notice
        .split_whitespace()
        .filter_map(|s| s.parse::<usize>().ok())
        .collect::<Vec<_>>();
    assert_eq!(limits, [1, 2], "{notice}");
}

/// R3 behind a network that R1 reaches on its own link and through R2, at
/// the cost 11 on each path.
fn equal_cost() -> Vec<Lsa> {
    vec![
        router(
            R1,
            vec![
                p2p(R2, "192.0.2.1", 5),
                transit("192.0.2.67", "192.0.2.65", 10),
            ],
            AREA_0,
        ),
        router(
            R2,
            vec![
                p2p(R1, "192.0.2.2", 5),
                transit("192.0.2.67", "192.0.2.66", 5),
            ],
            AREA_0,
        ),
        router(
            R3,
            vec![transit("192.0.2.67", "192.0.2.67", 5), stub(R3, MASK_32, 1)],
            AREA_0,
        ),
        network("192.0.2.67", R3, MASK_26, &[R1, R2, R3], AREA_0),
    ]
}

/// R2 is the area border router: it has a second router LSA in area 1,
/// where R4 is, and originates summary LSAs into both areas.
fn two_areas() -> Vec<Lsa> {
    let mut out = single_area();
    out.extend([
        router(
            R2,
            vec![
                p2p(R4, "192.0.2.9", 10),
                stub("192.0.2.8", MASK_30, 10),
                stub("192.0.2.32", MASK_27, 10),
            ],
            AREA_1,
        ),
        router(
            R4,
            vec![
                p2p(R2, "192.0.2.10", 10),
                stub("192.0.2.8", MASK_30, 10),
                stub(R4, MASK_32, 1),
            ],
            AREA_1,
        ),
        summary("192.0.2.32/27", 10, R2, AREA_0),
        summary("192.0.2.8/30", 10, R2, AREA_0),
        summary("198.51.100.4/32", 11, R2, AREA_0),
        summary("198.51.100.128/26", 1, R2, AREA_0),
        summary("198.51.100.1/32", 11, R2, AREA_1),
        summary("192.0.2.64/26", 10, R2, AREA_1),
        summary("198.51.100.192/27", 5, R4, AREA_1),
    ]);
    out
}

#[test]
fn two_areas_give_inter_area_routes_with_summed_metrics() {
    crate::cases::check!(
        two_areas_give_inter_area_routes_with_summed_metrics_case,
        the_border_router_reads_only_the_summaries_of_the_backbone,
    );
}

fn two_areas_give_inter_area_routes_with_summed_metrics_case() {
    let c = calc(two_areas(), R1);
    assert!(c.notes.is_empty() && c.gaps.is_empty());
    let r = route(&c, "192.0.2.32/27");
    assert_eq!((r.path_type, r.metric), (PathType::InterArea, 20));
    assert_eq!(gateways(&c, "192.0.2.32/27"), ["192.0.2.2"]);
    assert_eq!(r.advertising_router, Some(ip(R2)));
    assert_eq!(route(&c, "192.0.2.8/30").metric, 20);
    assert_eq!(route(&c, "198.51.100.4/32").metric, 21);
    let lan = route(&c, "198.51.100.128/26");
    assert_eq!(
        (lan.path_type, lan.metric),
        (PathType::IntraArea, 25),
        "an intra-area path ranks before an inter-area path"
    );
    assert!(
        c.route(pfx("198.51.100.192/27")).is_none(),
        "R1 is only in the backbone and does not read the summaries of area 1"
    );
}

fn the_border_router_reads_only_the_summaries_of_the_backbone() {
    let c = calc(two_areas(), R2);
    assert!(c.notes.is_empty());
    assert!(c.area_border_router);
    assert!(c.route(pfx("198.51.100.192/27")).is_none());
    assert_eq!(route(&c, "198.51.100.1/32").metric, 11);
    assert_eq!(gateways(&c, "198.51.100.1/32"), ["192.0.2.1"]);
    assert_eq!(route(&c, "198.51.100.4/32").area, Some(ip(AREA_1)));
    assert_eq!(gateways(&c, "198.51.100.4/32"), ["192.0.2.10"]);
    assert_eq!(route(&c, "192.0.2.4/30").metric, 30);
    assert_eq!(
        gateways(&c, "192.0.2.4/30"),
        ["192.0.2.1", "192.0.2.67"],
        "2 equal-cost paths at 30"
    );
}

#[test]
fn the_default_route_of_a_stub_area_comes_from_the_summary_of_the_border_router() {
    let mut d = db(vec![
        router(
            R4,
            vec![
                p2p(R2, "192.0.2.10", 10),
                stub("192.0.2.8", MASK_30, 10),
                stub(R4, MASK_32, 1),
            ],
            AREA_1,
        ),
        router(
            R2,
            vec![p2p(R4, "192.0.2.9", 10), stub("192.0.2.8", MASK_30, 10)],
            AREA_1,
        ),
        summary("0.0.0.0/0", 1, R2, AREA_1),
        summary("198.51.100.1/32", 11, R2, AREA_1),
    ]);
    d.area_types.insert(ip(AREA_1), AreaType::Stub);
    let c = run(&d, R4, Platform::Nxos);
    assert!(c.notes.is_empty());
    assert_eq!(
        rows(&c),
        [
            row("0.0.0.0/0", "inter-area", 11, &["192.0.2.9"]),
            row("198.51.100.1/32", "inter-area", 21, &["192.0.2.9"]),
        ]
    );
}

#[test]
fn a_type_1_external_ranks_before_a_type_2_external_at_any_cost() {
    let mut lsas = single_area();
    lsas.push(external("203.0.113.0/26", 20, R3, 2, None));
    lsas.push(external("203.0.113.0/26", 100, R2, 1, None));
    let c = calc(lsas, R1);
    let r = route(&c, "203.0.113.0/26");
    assert_eq!(
        (r.path_type, r.metric, r.forward_metric),
        (PathType::External1, 110, Some(10))
    );
    assert_eq!(r.advertising_router, Some(ip(R2)));
    assert_eq!(gateways(&c, "203.0.113.0/26"), ["192.0.2.2"]);
}

#[test]
fn type_2_externals_tie_on_the_lsa_metric_and_break_on_the_forward_metric() {
    let mut lsas = single_area();
    lsas.push(external("203.0.113.0/26", 20, R3, 2, None));
    lsas.push(external("203.0.113.0/26", 20, R2, 2, None));
    let c = calc(lsas.clone(), R1);
    let r = route(&c, "203.0.113.0/26");
    assert_eq!(
        (r.path_type, r.metric, r.forward_metric),
        (PathType::External2, 20, Some(10))
    );
    assert_eq!(r.advertising_router, Some(ip(R2)));

    let last = lsas.len() - 1;
    lsas[last] = external("203.0.113.0/26", 30, R2, 2, None);
    let c = calc(lsas, R1);
    let r = route(&c, "203.0.113.0/26");
    assert_eq!(
        (r.metric, r.forward_metric, r.advertising_router),
        (20, Some(20), Some(ip(R3)))
    );
    assert_eq!(
        gateways(&c, "203.0.113.0/26"),
        ["192.0.2.2", "192.0.2.6"],
        "the path to R3 is the equal-cost pair"
    );
}

#[test]
fn a_forwarding_address_resolves_through_the_computed_routes() {
    let mut lsas = single_area();
    lsas.push(external(
        "203.0.113.64/26",
        20,
        R2,
        2,
        Some("198.51.100.138"),
    ));
    lsas.push(external("203.0.113.128/26", 20, R3, 2, Some("192.0.2.2")));
    lsas.push(external(
        "203.0.113.192/26",
        20,
        R2,
        2,
        Some("198.51.100.250"),
    ));
    let c = calc(lsas, R1);
    let lan = route(&c, "203.0.113.64/26");
    assert_eq!((lan.metric, lan.forward_metric), (20, Some(25)));
    assert_eq!(gateways(&c, "203.0.113.64/26"), ["192.0.2.2", "192.0.2.6"]);
    let on_link = route(&c, "203.0.113.128/26");
    assert_eq!(on_link.forward_metric, Some(10));
    assert_eq!(gateways(&c, "203.0.113.128/26"), ["192.0.2.2"]);
    assert!(
        c.route(pfx("203.0.113.192/26")).is_none(),
        "no intra-area or inter-area route covers the forwarding address"
    );
    assert!(c.gaps.is_empty());
    assert!(c.absent_gap(pfx("203.0.113.192/26")).is_none());
}

fn connect_to_root(lsas: &mut Vec<Lsa>, peer: &str) {
    let area = lsas[0].area.unwrap().to_string();
    let Body::Router { links } = &mut lsas[0].body else {
        panic!("missing root")
    };
    links.extend([p2p(peer, "192.0.2.9", 10), stub("192.0.2.8", MASK_30, 10)]);
    lsas.push(router(
        peer,
        vec![p2p(R1, "192.0.2.10", 10), stub("192.0.2.8", MASK_30, 10)],
        &area,
    ));
}

#[test]
fn a_gap_that_can_give_the_route_of_a_forwarding_address_makes_the_external_route_unknown() {
    let mut lsas = single_area();
    lsas.extend([
        summary("198.51.100.160/27", 5, "198.51.100.8", AREA_0),
        summary("198.51.100.192/27", 5, "198.51.100.8", AREA_0),
        summary("198.51.100.224/27", 5, "198.51.100.8", AREA_0),
        summary("198.51.100.224/27", 5, R2, AREA_0),
        external("203.0.113.0/26", 20, R2, 2, Some("198.51.100.138")),
        external("203.0.113.64/26", 20, R2, 2, Some("198.51.100.170")),
        external("203.0.113.128/26", 20, R2, 2, Some("198.51.100.200")),
        external("203.0.113.192/26", 20, R2, 2, Some("198.51.100.230")),
    ]);
    let c = calc(lsas.clone(), R1);
    assert_eq!(c.gaps.len(), 1);
    assert_eq!(
        c.gaps[0].reach,
        GapReach::Prefixes(
            [
                "198.51.100.160/27",
                "198.51.100.192/27",
                "198.51.100.224/27",
                "203.0.113.64/26",
                "203.0.113.128/26",
                "203.0.113.192/26",
            ]
            .map(pfx)
            .to_vec()
        )
    );
    assert!(
        route(&c, "203.0.113.0/26").unknown.is_none(),
        "the gap has no prefix that holds the forwarding address"
    );
    assert!(
        route(&c, "203.0.113.64/26").unknown.is_some(),
        "the gap has a longer prefix than the intra-area route of the forwarding address"
    );
    assert!(c.route(pfx("203.0.113.128/26")).is_none());
    assert!(
        c.absent_gap(pfx("203.0.113.128/26")).is_some(),
        "only the gap has a prefix that holds the forwarding address"
    );
    assert_eq!(
        route(&c, "198.51.100.224/27").path_type,
        PathType::InterArea
    );
    assert!(
        route(&c, "203.0.113.192/26").unknown.is_some(),
        "the gap has the prefix of the inter-area route of the forwarding address"
    );

    assert_eq!(
        (c.gaps[0].lsid, c.gaps[0].area),
        (ip("198.51.100.8"), Some(ip(AREA_0)))
    );
    connect_to_root(&mut lsas, "198.51.100.8");
    let repaired = calc(lsas, R1);
    assert!(repaired.gaps.is_empty(), "{:?}", repaired.gaps);
    for (dst, cost, via) in [
        ("203.0.113.0/26", 25, vec!["192.0.2.2", "192.0.2.6"]),
        ("203.0.113.64/26", 15, vec!["192.0.2.10"]),
        ("203.0.113.128/26", 15, vec!["192.0.2.10"]),
        ("203.0.113.192/26", 15, vec!["192.0.2.2", "192.0.2.10"]),
    ] {
        let r = route(&repaired, dst);
        assert_eq!(
            (r.known_metric(), r.forward_metric),
            (Some(20), Some(cost)),
            "{r:?}"
        );
        assert_eq!(gateways(&repaired, dst), via, "{dst}");
    }
}

#[test]
fn an_external_route_through_a_forwarding_address_in_ospf_is_known_at_an_ios_xr_router() {
    let mut lsas = single_area();
    lsas.push(external(
        "203.0.113.0/26",
        20,
        R2,
        2,
        Some("198.51.100.130"),
    ));
    let d = db(lsas);
    let nxos = route(&run(&d, R1, Platform::Nxos), "203.0.113.0/26").clone();
    let xr = route(&run(&d, R1, Platform::Iosxr), "203.0.113.0/26").clone();
    assert!(xr.unknown.is_none(), "{xr:#?}");
    assert_eq!(xr.next_hops, nxos.next_hops);

    for platform in [Platform::Nxos, Platform::Iosxr] {
        let c = run(&d, R1, platform);
        assert!(c.gaps.is_empty(), "{:?}", c.gaps);
        let r = route(&c, "203.0.113.0/26");
        assert_eq!((r.known_metric(), r.forward_metric), (Some(20), Some(25)));
        assert_eq!(gateways(&c, "203.0.113.0/26"), ["192.0.2.2", "192.0.2.6"]);
    }
}

/// The database of `single_area` with the external LSAs `externals` and a
/// gap of the builder of the prefix `gap`.
fn with_builder_gap(externals: Vec<Lsa>, gap: &str) -> Database {
    let mut lsas = single_area();
    lsas.extend(externals);
    let mut d = db(lsas);
    d.gaps.push(Gap {
        lsa_type: LsaType::Router,
        lsid: ip(R4),
        area: Some(ip(AREA_0)),
        detail: "router LSA 198.51.100.4 in area 0.0.0.0, left out by the build".into(),
        reach: GapReach::Prefixes(vec![pfx(gap)]),
    });
    d
}

#[test]
fn a_builder_gap_of_a_longer_prefix_of_a_forwarding_address_makes_the_external_route_unknown() {
    for (gap, direct, affected) in [
        ("198.51.100.128/27", false, true),
        ("198.51.100.128/26", true, true),
        ("198.51.100.128/25", false, false),
    ] {
        let mut d = with_builder_gap(
            vec![
                external("203.0.113.0/26", 20, R2, 2, Some("198.51.100.130")),
                external("203.0.113.64/26", 20, R2, 2, Some("192.0.2.2")),
            ],
            gap,
        );
        let c = run(&d, R1, Platform::Nxos);
        assert_eq!(
            route(&c, "198.51.100.128/26").unknown.is_some(),
            direct,
            "{gap}"
        );
        assert_eq!(
            route(&c, "203.0.113.0/26").unknown.is_some(),
            affected,
            "{gap}"
        );
        assert_eq!(c.gaps.len(), 1);
        let g = &c.gaps[0];
        assert_eq!(
            (g.lsa_type, g.lsid, g.area),
            (LsaType::Router, ip(R4), Some(ip(AREA_0)))
        );
        let mut prefixes = vec![pfx(gap)];
        if affected {
            prefixes.push(pfx("203.0.113.0/26"));
            assert!(
                route(&c, "203.0.113.0/26")
                    .unknown
                    .as_ref()
                    .unwrap()
                    .contains(R4)
            );
        }
        assert_eq!(g.reach, GapReach::Prefixes(prefixes));
        d.gaps.clear();
        let clean = run(&d, R1, Platform::Nxos);
        assert!(clean.gaps.is_empty());
        assert_eq!(
            route(&c, "203.0.113.64/26"),
            route(&clean, "203.0.113.64/26")
        );
        assert_eq!(gateways(&clean, "203.0.113.64/26"), ["192.0.2.2"]);
        assert_eq!(route(&clean, "203.0.113.0/26").known_metric(), Some(20));
        assert_eq!(
            gateways(&clean, "203.0.113.0/26"),
            ["192.0.2.2", "192.0.2.6"]
        );
    }
}

#[test]
fn an_unreachable_asbr_with_a_router_lsa_is_ignored_and_is_not_a_gap() {
    let mut lsas = single_area();
    lsas.extend([
        router(ASBR, vec![p2p(R2, "192.0.2.13", 1)], AREA_0),
        external("203.0.113.0/26", 1, ASBR, 2, None),
        external("203.0.113.0/26", 30, R3, 2, None),
        external("203.0.113.64/26", 1, ASBR, 2, None),
    ]);
    let c = calc(lsas, R1);
    assert!(c.gaps.is_empty());
    let r = route(&c, "203.0.113.0/26");
    assert_eq!(
        (r.metric, r.advertising_router, r.unknown.is_none()),
        (30, Some(ip(R3)), true)
    );
    assert!(c.route(pfx("203.0.113.64/26")).is_none());
    assert!(c.absent_gap(pfx("203.0.113.64/26")).is_none());
}

#[test]
fn a_virtual_link_of_the_calculating_router_is_a_gap_of_the_backbone() {
    let mut lsas = vec![
        router(
            R1,
            vec![
                link(LinkKind::Virtual, R2, "192.0.2.1", 20),
                stub(R1, MASK_32, 1),
            ],
            AREA_0,
        ),
        router(
            R2,
            vec![
                link(LinkKind::Virtual, R1, "192.0.2.2", 20),
                stub("198.51.100.128", MASK_26, 1),
            ],
            AREA_0,
        ),
        router(
            R1,
            vec![p2p(R2, "192.0.2.1", 10), stub("192.0.2.0", MASK_30, 10)],
            AREA_1,
        ),
        router(
            R2,
            vec![
                p2p(R1, "192.0.2.2", 10),
                stub("192.0.2.0", MASK_30, 10),
                stub(R2, MASK_32, 1),
                stub("192.0.2.32", MASK_27, 15),
            ],
            AREA_1,
        ),
        summary("203.0.113.0/26", 5, R2, AREA_1),
    ];
    let c = calc(lsas.clone(), R1);
    assert_eq!(c.gaps.len(), 1);
    let g = &c.gaps[0];
    assert_eq!(
        (g.lsa_type, g.lsid, g.area, &g.reach),
        (
            LsaType::Router,
            ip(R1),
            Some(ip(AREA_0)),
            &GapReach::FromCost(20)
        )
    );
    assert!(
        g.detail.contains(R1) && g.detail.contains(R2) && g.detail.contains("virtual"),
        "{g:?}"
    );
    assert!(
        c.notes
            .iter()
            .any(|n| n.kind == "ospf-virtual-link-not-modeled")
    );
    let got: Vec<(String, bool)> = c
        .routes
        .iter()
        .map(|r| (r.prefix.to_string(), r.unknown.is_some()))
        .collect();
    assert_eq!(
        got,
        [
            ("192.0.2.32/27".to_string(), true),
            ("198.51.100.2/32".to_string(), false),
            ("203.0.113.0/26".to_string(), true),
        ]
    );
    assert!(c.absent_gap(pfx("198.51.100.128/26")).is_some());

    for (i, peer, addr) in [(0, R2, "192.0.2.9"), (1, R1, "192.0.2.10")] {
        let Body::Router { links } = &mut lsas[i].body else {
            unreachable!()
        };
        links[0] = p2p(peer, addr, 20);
        links.push(stub("192.0.2.8", MASK_30, 20));
    }
    let clean = calc(lsas, R1);
    assert!(clean.gaps.is_empty() && clean.notes.is_empty(), "{clean:?}");
    assert_eq!(route(&clean, "198.51.100.128/26").known_metric(), Some(21));
    assert_eq!(gateways(&clean, "198.51.100.128/26"), ["192.0.2.10"]);
    assert!(clean.routes.iter().all(|r| r.unknown.is_none()));
}

#[test]
fn rfc_1583_compatibility_selects_the_path_to_the_asbr() {
    let mut lsas: Vec<Lsa> = two_areas()
        .into_iter()
        .filter(|l| {
            !(l.lsa_type == LsaType::Router && l.lsid == ip(R2) && l.area == Some(ip(AREA_1)))
        })
        .collect();
    lsas.extend([
        router(
            R2,
            vec![
                p2p(R4, "192.0.2.9", 10),
                stub("192.0.2.8", MASK_30, 10),
                p2p(ASBR, "192.0.2.13", 50),
                stub("192.0.2.12", MASK_30, 50),
            ],
            AREA_1,
        ),
        router(
            ASBR,
            vec![p2p(R2, "192.0.2.14", 50), stub("192.0.2.12", MASK_30, 50)],
            AREA_1,
        ),
        asbr_summary(ASBR, 5, R1, AREA_0),
        external("203.0.113.0/26", 20, ASBR, 2, None),
    ]);
    let d = db(lsas);
    let rfc2328 = run(&d, R2, Platform::Nxos);
    let r = route(&rfc2328, "203.0.113.0/26");
    assert_eq!((r.metric, r.forward_metric), (20, Some(50)));
    assert_eq!(gateways(&rfc2328, "203.0.113.0/26"), ["192.0.2.14"]);
    let rfc1583 = run(&d, R2, Platform::Iosxe);
    let r = route(&rfc1583, "203.0.113.0/26");
    assert_eq!((r.metric, r.forward_metric), (20, Some(15)));
    assert_eq!(gateways(&rfc1583, "203.0.113.0/26"), ["192.0.2.1"]);
}

#[test]
fn nssa_externals_and_the_nssa_default_route() {
    let d = db(vec![
        router(
            R4,
            vec![
                p2p(R2, "192.0.2.10", 10),
                stub("192.0.2.8", MASK_30, 10),
                stub(R4, MASK_32, 1),
            ],
            AREA_1,
        ),
        router(
            R2,
            vec![p2p(R4, "192.0.2.9", 10), stub("192.0.2.8", MASK_30, 10)],
            AREA_1,
        ),
        summary("198.51.100.1/32", 11, R2, AREA_1),
        nssa("0.0.0.0/0", 1, R2, None, AREA_1),
        nssa("203.0.113.64/26", 30, R2, Some(ZERO), AREA_1),
        nssa("203.0.113.0/26", 20, R4, Some("192.0.2.10"), AREA_1),
    ]);
    assert_eq!(d.area_type(ip(AREA_1)), AreaType::Nssa);
    let c = run(&d, R4, Platform::Nxos);
    assert!(c.notes.is_empty());
    let got: Vec<_> = c
        .routes
        .iter()
        .map(|r| {
            (
                r.prefix.to_string(),
                r.path_type,
                r.metric,
                r.forward_metric,
                r.lsa_type,
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "0.0.0.0/0".to_string(),
                PathType::External2,
                1,
                Some(10),
                Some(LsaType::NssaExternal)
            ),
            (
                "198.51.100.1/32".to_string(),
                PathType::InterArea,
                21,
                None,
                Some(LsaType::Summary)
            ),
            (
                "203.0.113.64/26".to_string(),
                PathType::External2,
                30,
                Some(10),
                Some(LsaType::NssaExternal)
            ),
        ]
    );
    assert!(
        c.routes.iter().all(
            |r| r.next_hops.len() == 1 && r.next_hops[0].gateway == IpAddr::V4(ip("192.0.2.9"))
        )
    );
}

#[test]
fn an_nssa_forwarding_address_in_an_inter_area_route_is_a_gap_at_an_ios_xr_router() {
    let mut lsas = vec![
        router(
            R4,
            vec![
                p2p(R2, "192.0.2.10", 10),
                stub("192.0.2.8", MASK_30, 10),
                stub(R4, MASK_32, 1),
            ],
            AREA_1,
        ),
        router(
            R2,
            vec![p2p(R4, "192.0.2.9", 10), stub("192.0.2.8", MASK_30, 10)],
            AREA_1,
        ),
        summary("198.51.100.1/32", 11, R2, AREA_1),
        nssa("203.0.113.0/26", 20, R2, Some("198.51.100.1"), AREA_1),
    ];
    let d = db(lsas.clone());
    let prefix = pfx("203.0.113.0/26");
    let nxos = run(&d, R4, Platform::Nxos);
    assert!(nxos.route(prefix).is_none());
    assert!(nxos.absent_gap(prefix).is_none());
    let xr = run(&d, R4, Platform::Iosxr);
    assert!(
        xr.route(prefix).is_none_or(|r| r.unknown.is_some()),
        "{:#?}",
        xr.routes
    );
    assert!(xr.absent_gap(prefix).is_some(), "{:#?}", xr.gaps);

    assert_eq!(xr.gaps.len(), 1);
    let g = &xr.gaps[0];
    assert_eq!(
        (g.lsa_type, g.area, &g.reach),
        (
            LsaType::NssaExternal,
            Some(ip(AREA_1)),
            &GapReach::Prefixes(vec![prefix])
        )
    );
    assert!(
        g.detail.contains(R1)
            && g.detail.contains("inter-area")
            && g.detail.contains("AS boundary router"),
        "{g:?}"
    );
    assert_eq!(gateways(&xr, "198.51.100.1/32"), ["192.0.2.9"]);
    let Body::Router { links } = &mut lsas[1].body else {
        unreachable!()
    };
    links.push(stub(R1, MASK_32, 11));
    let d = db(lsas);
    for platform in [Platform::Nxos, Platform::Iosxr] {
        let repaired = run(&d, R4, platform);
        assert!(repaired.gaps.is_empty());
        assert_eq!(repaired.route(prefix).unwrap().known_metric(), Some(20));
        assert_eq!(repaired.route(prefix).unwrap().forward_metric, Some(21));
        assert_eq!(gateways(&repaired, "203.0.113.0/26"), ["192.0.2.9"]);
    }
}

#[test]
fn a_cost_change_moves_the_next_hop_and_keeps_the_database() {
    let observed = db(single_area());
    let (changed, touched) = observed.with_interface_cost(ip(R1), ip("192.0.2.1"), 40);
    assert!(touched);
    let c = run(&changed, R1, Platform::Nxos);
    assert_eq!(route(&c, "198.51.100.2/32").metric, 31);
    assert_eq!(gateways(&c, "198.51.100.2/32"), ["192.0.2.6"]);
    let c = run(&observed, R1, Platform::Nxos);
    assert_eq!(gateways(&c, "198.51.100.2/32"), ["192.0.2.2"]);
    assert_eq!(observed, db(single_area()));
    let (untouched, touched) = observed.with_interface_cost(ip(R1), ip("192.0.2.200"), 5);
    assert!(!touched);

    assert_eq!(untouched, observed);
}

#[test]
fn an_adjacency_loss_removes_the_routes_through_it() {
    let (changed, touched) = db(single_area()).without_adjacency(ip(R1), ip(R2));
    assert!(touched);
    let c = run(&changed, R1, Platform::Nxos);
    assert!(c.gaps.is_empty());
    assert_eq!(
        rows(&c),
        [
            row("192.0.2.64/26", "intra-area", 30, &["192.0.2.6"]),
            row("198.51.100.2/32", "intra-area", 31, &["192.0.2.6"]),
            row("198.51.100.3/32", "intra-area", 21, &["192.0.2.6"]),
            row("198.51.100.128/26", "intra-area", 25, &["192.0.2.6"]),
        ]
    );
}

#[test]
fn an_adjacency_loss_on_a_transit_network_leaves_the_segment_as_stub_links() {
    let (changed, touched) = db(single_area()).without_adjacency(ip(R2), ip(R3));
    assert!(touched);
    let c = run(&changed, R1, Platform::Nxos);
    let lan = route(&c, "192.0.2.64/26");
    assert_eq!(lan.metric, 20);
    assert_eq!(gateways(&c, "192.0.2.64/26"), ["192.0.2.2"]);
    assert_eq!(gateways(&c, "198.51.100.3/32"), ["192.0.2.6"]);
    assert_eq!(gateways(&c, "198.51.100.128/26"), ["192.0.2.6"]);
}

#[test]
fn an_interface_in_another_area_takes_its_prefix_out_of_the_old_area() {
    let (moved, touched) =
        db(single_area()).with_interface_in_area(ip(R3), ip("198.51.100.129"), ip(AREA_1));
    assert!(touched);
    let c = run(&moved, R1, Platform::Nxos);
    assert!(c.gaps.iter().any(|g| g.reach == GapReach::InterArea));
    assert!(c.route(pfx("198.51.100.128/26")).is_none());
    assert_eq!(gateways(&c, "198.51.100.3/32"), ["192.0.2.2", "192.0.2.6"]);

    assert_eq!(c.gaps.len(), 1);
    let gap = c.absent_gap(pfx("198.51.100.128/26")).unwrap();
    assert_eq!(
        (gap.lsa_type, gap.area, &gap.reach),
        (LsaType::Summary, None, &GapReach::InterArea)
    );
    assert_eq!(route(&c, "198.51.100.3/32").known_metric(), Some(21));
    let mut rebuilt = moved;
    rebuilt.gaps.clear();
    rebuilt.insert(summary("198.51.100.128/26", 5, R3, AREA_0));
    let c = run(&rebuilt, R1, Platform::Nxos);
    assert!(c.gaps.is_empty(), "{:?}", c.gaps);
    let r = route(&c, "198.51.100.128/26");
    assert_eq!(
        (r.known_type(), r.known_metric()),
        (Some(PathType::InterArea), Some(25))
    );
    assert_eq!(
        gateways(&c, "198.51.100.128/26"),
        ["192.0.2.2", "192.0.2.6"]
    );
}

#[test]
fn a_missing_lsa_is_a_gap_and_the_routes_beyond_it_are_unknown() {
    let lsas: Vec<Lsa> = single_area()
        .into_iter()
        .filter(|l| !(l.lsa_type == LsaType::Router && l.lsid == ip(R3)))
        .collect();
    let c = calc(lsas, R1);
    assert!(c.notes.is_empty());
    assert_eq!(c.gaps.len(), 1);
    let g = &c.gaps[0];
    assert_eq!(
        (g.lsa_type, g.lsid, g.area),
        (LsaType::Router, ip(R3), Some(ip(AREA_0)))
    );
    assert_eq!(
        g.detail,
        format!("router LSA {R3} in area {AREA_0}, named by a point-to-point link of router {R1}")
    );
    assert_eq!(g.reach, GapReach::FromCost(20));
    let got: Vec<(String, bool)> = c
        .routes
        .iter()
        .map(|r| (r.prefix.to_string(), r.unknown.is_some()))
        .collect();
    assert_eq!(
        got,
        [
            ("192.0.2.64/26".to_string(), true),
            ("198.51.100.2/32".to_string(), false),
        ]
    );
    assert!(c.absent_gap(pfx("198.51.100.3/32")).is_some());
}

#[test]
fn a_database_with_no_lsa_of_the_calculating_router_gives_only_a_gap() {
    let c = calc(single_area(), "198.51.100.99");
    assert!(c.routes.is_empty());
    assert_eq!(c.gaps.len(), 1);
    assert_eq!(
        (
            c.gaps[0].lsa_type,
            c.gaps[0].lsid,
            c.gaps[0].area,
            &c.gaps[0].reach
        ),
        (LsaType::Router, ip("198.51.100.99"), None, &GapReach::All)
    );
}

#[test]
fn a_summary_of_a_border_router_with_no_lsa_makes_its_prefix_unknown() {
    let mut lsas = single_area();
    lsas.push(summary("198.51.100.192/27", 5, "198.51.100.8", AREA_0));
    let c = calc(lsas.clone(), R1);
    assert!(c.route(pfx("198.51.100.192/27")).is_none());
    assert_eq!(
        c.gaps[0].reach,
        GapReach::Prefixes(vec![pfx("198.51.100.192/27")])
    );
    assert!(c.absent_gap(pfx("198.51.100.192/27")).is_some());
    assert!(c.absent_gap(pfx("203.0.113.0/26")).is_none());
    assert!(c.routes.iter().all(|r| r.unknown.is_none()));

    assert_eq!(c.gaps.len(), 1);
    let g = &c.gaps[0];
    assert_eq!(
        (g.lsa_type, g.lsid, g.area),
        (LsaType::Router, ip("198.51.100.8"), Some(ip(AREA_0)))
    );
    connect_to_root(&mut lsas, "198.51.100.8");
    let c = calc(lsas, R1);
    assert!(c.gaps.is_empty());
    assert_eq!(route(&c, "198.51.100.192/27").known_metric(), Some(15));
    assert_eq!(gateways(&c, "198.51.100.192/27"), ["192.0.2.10"]);
}

#[test]
fn the_same_database_in_any_order_gives_the_same_calculation() {
    let mut lsas = two_areas();
    lsas.extend([
        external("203.0.113.0/26", 20, R3, 2, None),
        external("203.0.113.0/26", 20, R2, 2, None),
        external("203.0.113.64/26", 20, R2, 2, Some("198.51.100.138")),
    ]);
    let reference = calc(lsas.clone(), R1);
    for shift in 1..lsas.len() {
        let mut turned = lsas.clone();
        turned.rotate_left(shift);
        turned.reverse();
        let mut d = Database::new(Version::V2, "default", "1");
        for l in turned {
            let span = SourceSpan::line(
                "lsdb",
                lsas.iter().position(|x| x == &l).unwrap() as u32 + 1,
            );
            d.insert(Lsa { span, ..l });
        }
        assert_eq!(run(&d, R1, Platform::Nxos), reference);
    }
}

#[test]
fn the_newer_instance_of_an_lsa_stays_in_the_database() {
    let old = router(R2, vec![p2p(R1, "192.0.2.2", 99)], AREA_0);
    let new = Lsa {
        seq: Some(0x8000_0002),
        ..router(R2, vec![p2p(R1, "192.0.2.2", 10)], AREA_0)
    };
    for reverse in [false, true] {
        let mut d = Database::new(Version::V2, "default", "1");
        for l in if reverse {
            [new.clone(), old.clone()]
        } else {
            [old.clone(), new.clone()]
        } {
            d.insert(l);
        }
        assert_eq!(d.lsas.values().next(), Some(&new));

        assert_eq!(d.lsas.len(), 1);
        assert_eq!(d.reports(&new.key()).collect::<Vec<_>>(), [&new]);
        assert_eq!(d.conflicts().count(), 0);
        d.insert(router(R1, vec![p2p(R2, "192.0.2.1", 10)], AREA_0));
        assert_eq!(
            run(&d, R2, Platform::Nxos).router_costs[&(ip(AREA_0), ip(R1))],
            10
        );
    }
}

#[test]
fn the_ospf_defaults_of_each_platform() {
    for p in [
        Platform::Iosxe,
        Platform::Nxos,
        Platform::Iosxr,
        Platform::FrrTraditional,
        Platform::FrrDatacenter,
    ] {
        assert_eq!(OspfProfile::of(p).distance(), 110);
    }
    let of = |p| {
        let o = OspfProfile::of(p);
        (o.reference_bandwidth_mbps, o.rfc1583_compatible)
    };
    assert_eq!(of(Platform::Iosxe), (100, true));
    assert_eq!(of(Platform::Nxos), (40_000, false));
    assert_eq!(of(Platform::Iosxr), (100, false));
    assert_eq!(of(Platform::FrrTraditional), (100_000, false));
    assert_eq!(of(Platform::FrrDatacenter), (100_000, false));
}

#[test]
fn the_interface_cost_from_the_bandwidth() {
    crate::cases::check!(
        the_interface_cost_from_the_bandwidth_case,
        interface_cost_does_not_overflow_at_high_bandwidth,
    );
}

fn the_interface_cost_from_the_bandwidth_case() {
    let cost = |p, kbps| OspfProfile::of(p).interface_cost(kbps);
    assert_eq!(cost(Platform::Iosxe, 1_544), 64);
    assert_eq!(cost(Platform::Iosxe, 1_000_000), 1);
    assert_eq!(cost(Platform::Nxos, 10_000_000), 4);
    assert_eq!(cost(Platform::Iosxe, 60_000), 1);
    assert_eq!(cost(Platform::FrrTraditional, 60_000), 1667);
    assert_eq!(cost(Platform::FrrTraditional, 1_000_000), 100);
    assert_eq!(cost(Platform::FrrTraditional, 10_000_000), 10);
    assert_eq!(cost(Platform::Iosxe, 1), 65_535);
}

// OSPFv3: the topology of `single_area` with link-local next hops.

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn v3_link(kind: LinkKind, neighbor: &str, own: u32, far: u32, metric: u32) -> RouterLink {
    RouterLink {
        kind,
        id: ip(neighbor),
        data: None,
        metric,
        interface_id: Some(own),
        neighbor_interface_id: Some(far),
    }
}

fn v3_router(rid: &str, links: Vec<RouterLink>) -> Lsa {
    lsa(
        LsaType::Router,
        ZERO,
        rid,
        Some(AREA_0),
        Body::Router { links },
    )
}

fn v3_prefixes(adv: &str, reference: Reference, prefixes: &[(&str, u32)]) -> Lsa {
    let lsid = match reference {
        Reference::Router => 0,
        Reference::Network(id) => 1000 + id,
    };
    lsa(
        LsaType::IntraAreaPrefix,
        &Ipv4Addr::from(lsid).to_string(),
        adv,
        Some(AREA_0),
        Body::IntraAreaPrefix {
            reference,
            router: ip(adv),
            prefixes: prefixes.iter().map(|(p, m)| (pfx(p), *m)).collect(),
        },
    )
}

fn v3_link_lsa(adv: &str, interface_id: u32, address: &str) -> Lsa {
    lsa(
        LsaType::Link,
        &Ipv4Addr::from(interface_id).to_string(),
        adv,
        Some(AREA_0),
        Body::Link {
            address: Some(v6(address)),
            prefixes: Vec::new(),
            interface: None,
        },
    )
}

fn v3_single_area() -> Vec<Lsa> {
    use LinkKind::{PointToPoint, Transit};
    vec![
        v3_router(
            R1,
            vec![
                v3_link(PointToPoint, R2, 1, 1, 10),
                v3_link(PointToPoint, R3, 2, 1, 20),
            ],
        ),
        v3_router(
            R2,
            vec![
                v3_link(PointToPoint, R1, 1, 1, 10),
                v3_link(Transit, R3, 2, 2, 10),
            ],
        ),
        v3_router(
            R3,
            vec![
                v3_link(PointToPoint, R1, 1, 2, 20),
                v3_link(Transit, R3, 2, 2, 10),
            ],
        ),
        lsa(
            LsaType::Network,
            "0.0.0.2",
            R3,
            Some(AREA_0),
            Body::Network {
                mask: None,
                attached: vec![ip(R2), ip(R3)],
            },
        ),
        v3_link_lsa(R2, 1, "fe80::2"),
        v3_link_lsa(R3, 1, "fe80::3"),
        v3_prefixes(
            R1,
            Reference::Router,
            &[
                ("2001:db8:12::/64", 10),
                ("2001:db8:13::/64", 20),
                ("2001:db8:ff::1/128", 1),
            ],
        ),
        v3_prefixes(
            R2,
            Reference::Router,
            &[("2001:db8:12::/64", 10), ("2001:db8:ff::2/128", 1)],
        ),
        v3_prefixes(
            R3,
            Reference::Router,
            &[
                ("2001:db8:13::/64", 20),
                ("2001:db8:ff::3/128", 1),
                ("2001:db8:3::/64", 5),
            ],
        ),
        v3_prefixes(R3, Reference::Network(2), &[("2001:db8:23::/64", 0)]),
    ]
}

fn v3_db(lsas: Vec<Lsa>) -> Database {
    let mut d = Database::new(Version::V3, "default", "1");
    for (i, mut l) in lsas.into_iter().enumerate() {
        l.span = SourceSpan::line("lsdb", i as u32 + 1);
        d.insert(l);
    }
    d
}

#[test]
fn ospfv3_gives_the_graph_of_ospfv2_with_link_local_next_hops() {
    let c = run(&v3_db(v3_single_area()), R1, Platform::Iosxr);
    assert!(
        c.notes.is_empty() && c.gaps.is_empty(),
        "{:?} {:?}",
        c.notes,
        c.gaps
    );
    assert_eq!(
        rows(&c),
        [
            row("2001:db8:3::/64", "intra-area", 25, &["fe80::2", "fe80::3"]),
            row("2001:db8:23::/64", "intra-area", 20, &["fe80::2"]),
            row("2001:db8:ff::2/128", "intra-area", 11, &["fe80::2"]),
            row(
                "2001:db8:ff::3/128",
                "intra-area",
                21,
                &["fe80::2", "fe80::3"]
            ),
        ]
    );
    let v2 = calc(single_area(), R1);
    assert_eq!(c.router_costs, v2.router_costs);
    let shape = |c: &Calculation| {
        let mut s: Vec<(u32, usize)> = c
            .routes
            .iter()
            .map(|r| (r.metric, r.next_hops.len()))
            .collect();
        s.sort();
        s
    };
    assert_eq!(shape(&c), shape(&v2));
}

#[test]
fn ospfv3_externals_and_inter_area_prefixes() {
    let mut lsas = v3_single_area();
    lsas.push(lsa(
        LsaType::External,
        "0.0.0.0",
        R3,
        None,
        Body::External {
            prefix: pfx("2001:db8:99::/64"),
            metric: 20,
            metric_type: Some(2),
            forwarding: None,
            tag: None,
            p_bit: false,
        },
    ));
    lsas.push(lsa(
        LsaType::Summary,
        "0.0.0.0",
        R2,
        Some(AREA_0),
        Body::Summary {
            prefix: pfx("2001:db8:44::/64"),
            metric: 10,
        },
    ));
    let c = run(&v3_db(lsas), R1, Platform::Iosxe);
    assert_eq!(
        rows(&c)[..2],
        [
            row("2001:db8:3::/64", "intra-area", 25, &["fe80::2", "fe80::3"]),
            row("2001:db8:23::/64", "intra-area", 20, &["fe80::2"]),
        ]
    );
    let r = route(&c, "2001:db8:44::/64");
    assert_eq!((r.path_type, r.metric), (PathType::InterArea, 20));
    let r = route(&c, "2001:db8:99::/64");
    assert_eq!(
        (r.path_type, r.metric, r.forward_metric),
        (PathType::External2, 20, Some(20))
    );
    assert_eq!(gateways(&c, "2001:db8:99::/64"), ["fe80::2", "fe80::3"]);

    assert!(c.gaps.is_empty());
    assert!(c.routes.iter().all(|r| r.unknown.is_none()));
    assert_eq!(gateways(&c, "2001:db8:44::/64"), ["fe80::2"]);
    assert_eq!(gateways(&c, "2001:db8:ff::2/128"), ["fe80::2"]);
    assert_eq!(gateways(&c, "2001:db8:ff::3/128"), ["fe80::2", "fe80::3"]);
}

#[test]
fn ospfv3_with_no_link_lsa_of_a_neighbour_gives_a_gap() {
    let lsas: Vec<Lsa> = v3_single_area()
        .into_iter()
        .filter(|l| !(l.lsa_type == LsaType::Link && l.adv_router == ip(R3)))
        .collect();
    let c = run(&v3_db(lsas), R1, Platform::Iosxr);
    assert_missing_v3_link(&c);
    let restored = run(&v3_db(v3_single_area()), R1, Platform::Iosxr);
    assert!(restored.gaps.is_empty());
    for (prefix, metric) in [("2001:db8:ff::3/128", 21), ("2001:db8:3::/64", 25)] {
        assert_eq!(route(&restored, prefix).known_metric(), Some(metric));
        assert_eq!(gateways(&restored, prefix), ["fe80::2", "fe80::3"]);
    }
    assert_eq!(gateways(&restored, "2001:db8:23::/64"), ["fe80::2"]);
}

fn assert_missing_v3_link(c: &Calculation) {
    assert_eq!(c.gaps.len(), 1);
    assert!(c.gaps[0].detail.contains(R3));
    assert_eq!(c.gaps[0].area, Some(ip(AREA_0)));
    assert_eq!(
        (c.gaps[0].lsa_type, c.gaps[0].lsid, &c.gaps[0].reach),
        (
            LsaType::Link,
            ip("0.0.0.1"),
            &GapReach::Prefixes(vec![pfx("2001:db8:3::/64"), pfx("2001:db8:ff::3/128")])
        )
    );
    let got: Vec<(String, bool, Vec<String>)> = c
        .routes
        .iter()
        .map(|r| {
            (
                r.prefix.to_string(),
                r.unknown.is_some(),
                r.next_hops.iter().map(|h| h.gateway.to_string()).collect(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "2001:db8:3::/64".to_string(),
                true,
                vec!["fe80::2".to_string()]
            ),
            (
                "2001:db8:23::/64".to_string(),
                false,
                vec!["fe80::2".to_string()]
            ),
            (
                "2001:db8:ff::2/128".to_string(),
                false,
                vec!["fe80::2".to_string()]
            ),
            (
                "2001:db8:ff::3/128".to_string(),
                true,
                vec!["fe80::2".to_string()]
            ),
        ]
    );
}

#[test]
fn lsa_fresher_uses_signed_sequence_numbers_and_max_age() {
    crate::cases::check!(
        lsa_fresher_uses_signed_sequence_numbers_and_max_age_case,
        the_younger_lsa_does_not_win_within_max_age_diff,
    );
}

fn lsa_fresher_uses_signed_sequence_numbers_and_max_age_case() {
    let make = |seq: Option<u32>, age: Option<u32>| Lsa {
        seq,
        age,
        ..external("203.0.113.0/24", 10, R2, 2, None)
    };
    let initial = make(Some(0x8000_0001), Some(10));
    let wrapped = make(Some(0x0000_0001), Some(10));
    let none_seq = make(None, Some(10));
    assert!(wrapped.fresher(&initial));
    assert!(!initial.fresher(&wrapped));
    assert!(!initial.fresher(&none_seq));
    assert!(!none_seq.fresher(&initial));

    let max_age = make(Some(0x8000_0005), Some(MAX_AGE));
    let fresh = make(Some(0x8000_0005), Some(10));
    let older = make(Some(0x8000_0005), Some(20));
    assert!(max_age.fresher(&fresh));
    assert!(!fresh.fresher(&max_age));
    assert!(!fresh.fresher(&older));
    assert!(!older.fresher(&fresh));
}

#[test]
fn the_frr_loopback_cost_is_the_collected_cost_else_0_and_ospfv3_takes_the_configured_cost() {
    let frr = OspfProfile::of(Platform::FrrTraditional);
    assert_eq!(frr.loopback_cost(Version::V2, Some(5), None), Some(0));
    assert_eq!(frr.loopback_cost(Version::V2, Some(5), Some(7)), Some(7));
    assert_eq!(frr.loopback_cost(Version::V2, None, None), Some(0));
    assert_eq!(frr.loopback_cost(Version::V3, Some(5), None), None);
    assert_eq!(frr.loopback_cost(Version::V3, Some(0), None), Some(0));
    assert_eq!(frr.loopback_cost(Version::V3, None, Some(0)), Some(0));
    assert_eq!(frr.loopback_cost(Version::V3, None, Some(7)), None);
    assert_eq!(frr.loopback_cost(Version::V3, Some(7), Some(7)), Some(7));
    assert_eq!(frr.loopback_cost(Version::V3, Some(5), Some(7)), None);
    assert_eq!(frr.loopback_cost(Version::V3, None, None), Some(0));
}

fn interface_cost_does_not_overflow_at_high_bandwidth() {
    let frr = OspfProfile::of(Platform::FrrTraditional);
    assert_eq!(frr.interface_cost(u64::MAX), 1);
    assert_eq!(frr.interface_cost(u64::MAX / 2 + 1), 1);
}

#[test]
fn external_ecmp_deduplicates_per_forwarding_address_without_clobbering_other_hops() {
    let mut lsas = single_area();
    connect_to_root(&mut lsas, "198.51.100.9");
    let (mut d, _) = db(lsas).with_interface_cost(ip(R1), ip("192.0.2.5"), 10);
    for (i, (adv, fa)) in [
        (R2, "192.0.2.2"),
        (R3, "192.0.2.6"),
        ("198.51.100.9", "192.0.2.2"),
    ]
    .into_iter()
    .enumerate()
    {
        d.insert(Lsa {
            lsa_type: LsaType::External,
            lsid: ip("203.0.113.0"),
            adv_router: ip(adv),
            area: None,
            seq: None,
            checksum: None,
            generated: true,
            virtual_link_endpoint: false,
            age: None,
            body: Body::External {
                prefix: pfx("203.0.113.0/26"),
                metric: 20,
                metric_type: Some(2),
                forwarding: Some(IpAddr::V4(ip(fa))),
                tag: Some(42),
                p_bit: false,
            },
            span: SourceSpan::line("lsdb", i as u32 + 10),
        });
    }
    let c = run(&d, R1, Platform::Nxos);
    assert_eq!(gateways(&c, "203.0.113.0/26"), ["192.0.2.2", "192.0.2.6"]);
    assert_eq!(route(&c, "203.0.113.0/26").tag, Some(42));

    assert!(c.gaps.is_empty(), "{:?}", c.gaps);
    for peer in [R2, R3, "198.51.100.9"] {
        assert_eq!(c.router_costs[&(ip(AREA_0), ip(peer))], 10);
    }
    let r = route(&c, "203.0.113.0/26");
    assert_eq!(r.known_metric(), Some(20));
    // The higher router ID supplies the tied advertisement for .2.
    assert_eq!(
        r.spans,
        [SourceSpan::line("lsdb", 11), SourceSpan::line("lsdb", 12)]
    );
}

#[test]
fn external_tie_ranks_type7_p_bit_over_type5_over_type7_without_p_bit() {
    let mut base = vec![
        router(
            R1,
            vec![
                p2p(R2, "192.0.2.1", 10),
                stub("192.0.2.0", MASK_30, 10),
                stub(R1, MASK_32, 1),
            ],
            AREA_1,
        ),
        router(
            R2,
            vec![
                p2p(R1, "192.0.2.2", 10),
                stub("192.0.2.0", MASK_30, 10),
                stub(R2, MASK_32, 1),
            ],
            AREA_1,
        ),
    ];
    let make_ext = |lsa_type: LsaType, adv: &str, p_bit: bool, tag: u32| Lsa {
        lsa_type,
        area: (lsa_type == LsaType::NssaExternal).then_some(ip(AREA_1)),
        lsid: ip("203.0.113.0"),
        adv_router: ip(adv),
        seq: None,
        checksum: None,
        generated: true,
        virtual_link_endpoint: false,
        age: None,
        body: Body::External {
            prefix: pfx("203.0.113.0/26"),
            metric: 20,
            metric_type: Some(2),
            forwarding: Some(IpAddr::V4(ip("192.0.2.2"))),
            tag: Some(tag),
            p_bit,
        },
        span: SourceSpan::line("lsdb", 1),
    };
    connect_to_root(&mut base, R3);
    for (seven, five) in [(R2, R3), (R3, R2)] {
        for p_bit in [false, true] {
            let mut lsas = base.clone();
            lsas.push(make_ext(LsaType::NssaExternal, seven, p_bit, 71));
            lsas.push(make_ext(LsaType::External, five, false, 50));
            let c = calc(lsas, R1);
            assert!(c.gaps.is_empty(), "{:?}", c.gaps);
            assert_eq!(c.router_costs[&(ip(AREA_1), ip(R3))], 10);
            let r = route(&c, "203.0.113.0/26");
            let (kind, adv, tag) = if p_bit {
                (LsaType::NssaExternal, seven, 71)
            } else {
                (LsaType::External, five, 50)
            };
            assert_eq!(
                (r.lsa_type, r.advertising_router, r.tag),
                (Some(kind), Some(ip(adv)), Some(tag))
            );
            assert_eq!((r.known_metric(), r.forward_metric), (Some(20), Some(10)));
            assert_eq!(gateways(&c, "203.0.113.0/26"), ["192.0.2.2"]);
        }
    }
}

#[test]
fn type5_fa_resolves_through_stub_and_nssa_rejects_self_fa_and_resolves_v3_direct_interface() {
    let mut d = db(vec![
        router(
            R1,
            vec![
                p2p(R2, "192.0.2.1", 10),
                stub("192.0.2.0", MASK_30, 10),
                stub(R1, MASK_32, 1),
            ],
            AREA_1,
        ),
        router(
            R2,
            vec![
                p2p(R1, "192.0.2.2", 10),
                stub("192.0.2.0", MASK_30, 10),
                stub(R2, MASK_32, 1),
            ],
            AREA_1,
        ),
        external("203.0.113.0/26", 20, R3, 2, Some("192.0.2.2")),
        external("203.0.113.64/26", 20, R3, 2, Some("192.0.2.1")),
    ]);
    d.area_types.insert(ip(AREA_1), AreaType::Nssa);
    let c = run(&d, R1, Platform::Nxos);
    assert_eq!(gateways(&c, "203.0.113.0/26"), ["192.0.2.2"]);
    assert!(c.route(pfx("203.0.113.64/26")).is_none());

    let mut d3 = v3_db(v3_single_area());
    d3.interfaces.push(Interface {
        name: "eth0".into(),
        area: Some(ip(AREA_0)),
        address: Some((IpAddr::V6("fe80::1".parse().unwrap()), None)),
        prefixes: vec![pfx("2001:db8:12::/64")],
        extra_addresses: Vec::new(),
        interface_id: Some(1),
        cost: Some(10),
        span: SourceSpan::line("interfaces", 1),
    });
    d3.insert(lsa(
        LsaType::IntraAreaPrefix,
        "0.0.0.10",
        R1,
        Some(AREA_0),
        Body::IntraAreaPrefix {
            reference: Reference::Router,
            router: ip(R1),
            prefixes: vec![(pfx("2001:db8:12::/64"), 10)],
        },
    ));
    d3.insert(lsa(
        LsaType::External,
        "0.0.0.1",
        R3,
        None,
        Body::External {
            prefix: pfx("2001:db8:99::/64"),
            metric: 20,
            metric_type: Some(2),
            forwarding: Some(IpAddr::V6("2001:db8:12::2".parse().unwrap())),
            tag: None,
            p_bit: false,
        },
    ));
    let c3 = run(&d3, R1, Platform::Iosxr);
    let r = route(&c3, "2001:db8:99::/64");
    assert_eq!(r.next_hops[0].interface.as_deref(), Some("eth0"));

    assert_eq!(gateways(&c3, "2001:db8:99::/64"), ["2001:db8:12::2"]);
    assert_eq!(r.known_metric(), Some(20));
}

#[test]
fn expired_v3_link_lsa_and_expired_self_summary_are_filtered() {
    let mut lsas = v3_single_area();
    for l in &mut lsas {
        if l.lsa_type == LsaType::Link && l.adv_router == ip(R3) {
            l.age = Some(MAX_AGE);
        }
    }
    let c = run(&v3_db(lsas), R1, Platform::Iosxr);
    assert_missing_v3_link(&c);

    let mut v2 = single_area();
    let mut expired_own = summary("203.0.113.0/24", 10, R1, AREA_0);
    expired_own.age = Some(MAX_AGE);
    v2.push(expired_own);
    v2.push(summary("203.0.113.0/24", 15, R2, AREA_0));
    v2.push(summary("203.0.113.128/25", LS_INFINITY, R1, AREA_0));
    v2.push(summary("203.0.113.128/25", 15, R2, AREA_0));
    let c2 = calc(v2, R1);
    assert_eq!(route(&c2, "203.0.113.0/24").metric, 25);
    assert_eq!(route(&c2, "203.0.113.128/25").metric, 25);

    for dst in ["203.0.113.0/24", "203.0.113.128/25"] {
        assert_eq!(route(&c2, dst).known_metric(), Some(25));
        assert_eq!(gateways(&c2, dst), ["192.0.2.2"]);
    }
}

#[test]
fn unnumbered_v2_p2p_emits_gap_and_v3_p2p_does_not_fall_back_to_other_link() {
    let unnumbered = db(vec![
        router(
            R1,
            vec![p2p(R2, "0.0.0.5", 10), stub(R1, MASK_32, 1)],
            AREA_0,
        ),
        router(
            R2,
            vec![p2p(R1, "0.0.0.7", 10), stub(R2, MASK_32, 1)],
            AREA_0,
        ),
    ]);
    let c = run(&unnumbered, R1, Platform::Nxos);
    assert!(c.notes.iter().any(|n| n.kind == "ospf-unnumbered-link"));
    assert!(!c.gaps.is_empty());
    assert!(c.route(pfx("198.51.100.2/32")).is_none());
    assert!(c.absent_gap(pfx("198.51.100.2/32")).is_some());

    let gap = c.absent_gap(pfx("198.51.100.2/32")).unwrap();
    assert_eq!(
        (gap.lsa_type, gap.lsid, gap.area, &gap.reach),
        (
            LsaType::Router,
            ip(R2),
            Some(ip(AREA_0)),
            &GapReach::FromCost(10)
        )
    );
    assert!(
        gap.detail.contains(R1)
            && gap.detail.contains("unnumbered")
            && gap.detail.contains("0.0.0.5")
    );
    let clean = calc(
        vec![
            router(
                R1,
                vec![
                    p2p(R2, "192.0.2.1", 10),
                    stub(R1, MASK_32, 1),
                    stub("192.0.2.0", MASK_30, 10),
                ],
                AREA_0,
            ),
            router(
                R2,
                vec![
                    p2p(R1, "192.0.2.2", 10),
                    stub(R2, MASK_32, 1),
                    stub("192.0.2.0", MASK_30, 10),
                ],
                AREA_0,
            ),
        ],
        R1,
    );
    assert!(clean.gaps.is_empty() && clean.notes.is_empty());
    assert_eq!(route(&clean, "198.51.100.2/32").known_metric(), Some(11));
    assert_eq!(gateways(&clean, "198.51.100.2/32"), ["192.0.2.2"]);
    let mut v3 = v3_single_area();
    for l in &mut v3 {
        if l.lsa_type == LsaType::Router
            && l.adv_router == ip(R1)
            && let Body::Router { links } = &mut l.body
        {
            for lk in links {
                if lk.id == ip(R3) {
                    lk.neighbor_interface_id = Some(99);
                }
            }
        }
    }
    let c3 = run(&v3_db(v3), R1, Platform::Iosxr);
    assert_eq!(gateways(&c3, "2001:db8:ff::3/128"), ["fe80::2"]);

    assert_eq!(route(&c3, "2001:db8:ff::3/128").known_metric(), Some(21));
}

#[test]
fn prefix_gap_applies_to_intra_area_routes() {
    let mut d = db(single_area());
    d.gaps.push(Gap {
        lsa_type: LsaType::Router,
        lsid: ip("198.51.100.99"),
        area: Some(ip(AREA_0)),
        detail: "left out router".into(),
        reach: GapReach::Prefixes(vec![pfx("198.51.100.128/26")]),
    });
    let c = run(&d, R1, Platform::Nxos);
    assert!(route(&c, "198.51.100.128/26").unknown.is_some());
    assert!(route(&c, "198.51.100.2/32").unknown.is_none());

    assert_eq!(c.gaps, d.gaps);
    d.gaps.clear();
    let clean = run(&d, R1, Platform::Nxos);
    assert!(clean.gaps.is_empty());
    assert_eq!(c.routes.len(), clean.routes.len());
    for r in &clean.routes {
        if r.prefix != pfx("198.51.100.128/26") {
            assert_eq!(c.route(r.prefix), Some(r));
        }
    }
    assert_eq!(route(&clean, "198.51.100.128/26").known_metric(), Some(25));
    assert_eq!(
        gateways(&clean, "198.51.100.128/26"),
        ["192.0.2.2", "192.0.2.6"]
    );
}

#[test]
fn change_matches_exact_stub_prefix_guards_v3_handles_missing_mask_dr_and_stale_lsas() {
    let mut lsas = single_area();
    if let Some(r1) = lsas
        .iter_mut()
        .find(|l| l.lsa_type == LsaType::Router && l.adv_router == ip(R1))
        && let Body::Router { links } = &mut r1.body
    {
        links.push(stub("192.0.2.0", "255.255.255.0", 50));
    }
    let (changed, touched) = db(lsas).with_interface_cost(ip(R1), ip("192.0.2.1"), 33);
    assert!(touched);
    let r1 = changed
        .lsas
        .values()
        .find(|l| l.lsa_type == LsaType::Router && l.adv_router == ip(R1))
        .unwrap();
    let Body::Router { links } = &r1.body else {
        unreachable!()
    };
    let slash30 = links
        .iter()
        .find(|l| l.kind == LinkKind::Stub && l.data == Some(ip(MASK_30)))
        .unwrap();
    let slash24 = links
        .iter()
        .find(|l| l.kind == LinkKind::Stub && l.data == Some(ip("255.255.255.0")))
        .unwrap();
    assert_eq!(slash30.metric, 33);
    assert_eq!(slash24.metric, 50);

    let d3 = v3_db(v3_single_area());
    let (moved, touched) = d3.with_interface_in_area(ip(R1), ip("192.0.2.1"), ip(AREA_1));
    assert!(!touched);
    assert_eq!(moved, d3);

    let mut expired = db(single_area());
    for l in expired.lsas.values_mut() {
        if l.lsa_type == LsaType::Router && l.adv_router == ip(R3) {
            l.age = Some(MAX_AGE);
        }
    }
    assert!(
        !expired
            .with_interface_in_area(ip(R3), ip("198.51.100.129"), ip(AREA_1))
            .1
    );

    let mut aged = db(single_area());
    for l in aged.lsas.values_mut() {
        if l.lsa_type == LsaType::Router && l.adv_router == ip(R3) {
            l.age = Some(1200);
        }
    }
    let (moved, touched) = aged.with_interface_in_area(ip(R3), ip("198.51.100.129"), ip(AREA_1));
    assert!(touched);
    let new_r3 = moved
        .lsas
        .values()
        .find(|l| {
            l.lsa_type == LsaType::Router && l.adv_router == ip(R3) && l.area == Some(ip(AREA_1))
        })
        .unwrap();
    assert_eq!(new_r3.age, None);

    let mut no_mask = db(single_area());
    for l in no_mask.lsas.values_mut() {
        if l.lsa_type == LsaType::Network
            && let Body::Network { mask, .. } = &mut l.body
        {
            *mask = None;
        }
    }
    let (detached, touched) = no_mask.without_adjacency(ip(R2), ip(R3));
    assert!(touched);
    assert!(detached.gaps.iter().any(|g| g.lsa_type == LsaType::Network));

    let (dr_moved, touched) =
        db(single_area()).with_interface_in_area(ip(R3), ip("192.0.2.67"), ip(AREA_1));
    assert!(touched);
    assert!(
        dr_moved
            .lsas
            .values()
            .all(|l| l.lsa_type != LsaType::Network)
    );
    let r3_a1 = dr_moved
        .lsas
        .values()
        .find(|l| {
            l.lsa_type == LsaType::Router && l.adv_router == ip(R3) && l.area == Some(ip(AREA_1))
        })
        .unwrap();
    let Body::Router { links } = &r3_a1.body else {
        unreachable!()
    };
    assert!(
        links
            .iter()
            .any(|l| l.kind == LinkKind::Stub && l.id == ip("192.0.2.64"))
    );
    let old = |peer| {
        let l = dr_moved
            .lsas
            .values()
            .find(|l| {
                l.lsa_type == LsaType::Router
                    && l.adv_router == ip(peer)
                    && l.area == Some(ip(AREA_0))
            })
            .unwrap();
        let Body::Router { links } = &l.body else {
            unreachable!()
        };
        links
    };
    assert_eq!(links, &[stub("192.0.2.64", MASK_26, 10)]);
    assert!(
        !old(R3)
            .iter()
            .any(|l| l.id == ip("192.0.2.64") || l.id == ip("192.0.2.67"))
    );
    assert!(old(R2).contains(&stub("192.0.2.64", MASK_26, 10)));
    assert!(!old(R2).iter().any(|l| l.id == ip("192.0.2.67")));

    let mut with_derived = db(two_areas());
    with_derived.insert(external("203.0.113.0/24", 20, R3, 2, None));
    let (invalidated, touched) = with_derived.with_interface_cost(ip(R1), ip("192.0.2.1"), 40);
    assert!(touched);
    assert!(invalidated.lsas.values().all(|l| !matches!(
        l.lsa_type,
        LsaType::Summary | LsaType::AsbrSummary | LsaType::External | LsaType::NssaExternal
    )));
    assert!(
        invalidated
            .gaps
            .iter()
            .any(|g| g.reach == GapReach::InterArea)
    );
    assert!(
        invalidated
            .gaps
            .iter()
            .any(|g| g.reach == GapReach::External)
    );
}

#[test]
fn inferior_summary_or_external_prefix_gap_does_not_taint_intra_area_route_and_v3_self_fa_rejected()
{
    let mut d = db(single_area());
    d.gaps.push(Gap {
        lsa_type: LsaType::External,
        lsid: ip("198.51.100.128"),
        area: None,
        detail: "left out external".into(),
        reach: GapReach::Prefixes(vec![pfx("198.51.100.128/26")]),
    });
    d.insert(external("198.51.100.128/26", 5, "198.51.100.99", 2, None));
    let c = run(&d, R1, Platform::Nxos);
    assert!(route(&c, "198.51.100.128/26").unknown.is_none());

    let mut d3 = v3_db(v3_single_area());
    d3.interfaces.push(Interface {
        name: "eth0".into(),
        area: Some(ip(AREA_0)),
        address: Some((IpAddr::V6("fe80::1".parse().unwrap()), None)),
        prefixes: vec![pfx("2001:db8:12::/64")],
        extra_addresses: vec!["2001:db8:12::1".parse().unwrap()],
        interface_id: Some(1),
        cost: Some(10),
        span: SourceSpan::line("interfaces", 1),
    });
    d3.insert(lsa(
        LsaType::IntraAreaPrefix,
        "0.0.0.10",
        R1,
        Some(AREA_0),
        Body::IntraAreaPrefix {
            reference: Reference::Router,
            router: ip(R1),
            prefixes: vec![(pfx("2001:db8:12::/64"), 10)],
        },
    ));
    d3.insert(lsa(
        LsaType::External,
        "0.0.0.21",
        R3,
        None,
        Body::External {
            prefix: pfx("2001:db8:99::/64"),
            metric: 20,
            metric_type: Some(2),
            forwarding: Some("2001:db8:12::1".parse().unwrap()),
            tag: None,
            p_bit: false,
        },
    ));
    let c3 = run(&d3, R1, Platform::Iosxr);
    assert!(c3.route(pfx("2001:db8:99::/64")).is_none());

    let mut no_mask = db(single_area());
    for l in no_mask.lsas.values_mut() {
        if l.lsa_type == LsaType::Network
            && let Body::Network { mask, .. } = &mut l.body
        {
            *mask = None;
        }
    }
    let (moved, touched) = no_mask.with_interface_in_area(ip(R3), ip("192.0.2.67"), ip(AREA_1));
    assert!(touched);
    assert!(
        moved
            .gaps
            .iter()
            .all(|g| g.lsa_type != LsaType::Network || g.area == Some(ip(AREA_0)))
    );

    let networks = moved
        .gaps
        .iter()
        .filter(|g| g.lsa_type == LsaType::Network)
        .collect::<Vec<_>>();
    assert!(!networks.is_empty());
    assert!(networks.iter().all(|g| g.lsid == ip("192.0.2.67")
        && g.area == Some(ip(AREA_0))
        && g.reach == GapReach::FromCost(0)
        && g.detail.contains("mask")));
}

#[test]
fn forwarding_address_needs_asbr() {
    let mut lsas = single_area();
    lsas.extend([
        router(ASBR, vec![p2p(R2, "192.0.2.13", 1)], AREA_0),
        external("203.0.113.0/26", 1, ASBR, 2, Some("192.0.2.2")),
        external("203.0.113.0/26", 30, R3, 2, None),
    ]);
    let result = calc(lsas, R1);
    assert_eq!(
        route(&result, "203.0.113.0/26").advertising_router,
        Some(ip(R3))
    );
}

#[test]
fn equal_cost_asbr_areas() {
    let mut lsas = vec![external("203.0.113.0/26", 20, R2, 2, None)];
    for (area, a, b, net) in [
        (AREA_1, "192.0.2.1", "192.0.2.2", "192.0.2.0"),
        ("0.0.0.2", "192.0.2.5", "192.0.2.6", "192.0.2.4"),
    ] {
        lsas.push(router(
            R1,
            vec![p2p(R2, a, 10), stub(net, MASK_30, 10)],
            area,
        ));
        lsas.push(router(
            R2,
            vec![p2p(R1, b, 10), stub(net, MASK_30, 10)],
            area,
        ));
    }
    for _ in 0..2 {
        assert_eq!(
            gateways(&calc(lsas.clone(), R1), "203.0.113.0/26"),
            ["192.0.2.6"]
        );
        lsas.reverse();
    }
}

#[test]
fn a_missing_link_lsa_leaves_a_cheaper_inter_area_route_known() {
    let dst = "2001:db8:44::/64";
    for missing in [Some(LsaType::Link), Some(LsaType::Router), None] {
        let mut lsas = v3_single_area();
        lsas.retain(|l| !(Some(l.lsa_type) == missing && l.adv_router == ip(R3)));
        lsas.push(lsa(
            LsaType::Summary,
            "0.0.0.0",
            R2,
            Some(AREA_0),
            Body::Summary {
                prefix: pfx(dst),
                metric: 1,
            },
        ));
        let calc = run(&v3_db(lsas), R1, Platform::Iosxr);
        let cheap = route(&calc, dst);
        assert_eq!((cheap.path_type, cheap.metric), (PathType::InterArea, 11));
        assert_eq!(cheap.unknown.is_some(), missing == Some(LsaType::Router));
        if let Some(kind) = missing {
            let expected = if kind == LsaType::Link {
                ip("0.0.0.1")
            } else {
                ip(R3)
            };
            assert!(
                calc.gaps.iter().any(|g| g.lsa_type == kind
                    && g.lsid == expected
                    && g.area == Some(ip(AREA_0))),
                "{:?}",
                calc.gaps
            );
        } else {
            assert!(calc.gaps.is_empty());
            assert_eq!(gateways(&calc, dst), ["fe80::2"]);
            assert_eq!(route(&calc, "2001:db8:3::/64").known_metric(), Some(25));
            assert_eq!(gateways(&calc, "2001:db8:3::/64"), ["fe80::2", "fe80::3"]);
        }
        if missing == Some(LsaType::Link) {
            assert_eq!(gateways(&calc, dst), ["fe80::2"]);
            assert!(route(&calc, "2001:db8:3::/64").unknown.is_some());
        }
    }
}

#[test]
fn a_border_router_ignores_a_type_seven_default_without_the_p_bit() {
    // The backbone and NSSA meet at R1 and R2. The internal NSSA
    // router R3 must still be able to use R2's local default.
    let mut d = db(vec![
        router(R1, vec![p2p(R2, "192.0.2.1", 10)], AREA_0),
        router(R2, vec![p2p(R1, "192.0.2.2", 10)], AREA_0),
        router(R1, vec![p2p(R3, "192.0.2.5", 10)], AREA_1),
        router(R2, vec![p2p(R3, "192.0.2.9", 10)], AREA_1),
        router(
            R3,
            vec![p2p(R1, "192.0.2.6", 10), p2p(R2, "192.0.2.10", 10)],
            AREA_1,
        ),
        external("0.0.0.0/0", 10, R2, 2, None),
        nssa("0.0.0.0/0", 1, R2, None, AREA_1),
    ]);
    let prefix = "0.0.0.0/0";
    let c = run(&d, R1, Platform::Nxos);
    assert_eq!(route(&c, prefix).lsa_type, Some(LsaType::External));
    assert_eq!(gateways(&c, prefix), ["192.0.2.2"]);
    d.lsas.retain(|_, l| l.lsa_type != LsaType::External);
    assert!(run(&d, R1, Platform::Nxos).route(pfx(prefix)).is_none());
    assert_eq!(
        gateways(&run(&d, R3, Platform::Nxos), prefix),
        ["192.0.2.9"]
    );
}

#[test]
fn a_border_router_in_a_transit_area_takes_the_better_path_of_its_summaries() {
    let net = "203.0.113.0/26";
    let other = "203.0.113.64/26";
    let mut d = db(vec![
        router(R1, vec![p2p(R2, "192.0.2.1", 30)], AREA_0),
        router(R2, vec![p2p(R1, "192.0.2.2", 30)], AREA_0),
        router(R1, vec![p2p(R3, "192.0.2.5", 10)], AREA_1),
        router(R3, vec![p2p(R1, "192.0.2.6", 10)], AREA_1),
        summary(net, 10, R2, AREA_0),
        summary(net, 10, R3, AREA_1),
        summary(other, 10, R3, AREA_1),
    ]);
    let ordinary = run(&d, R1, Platform::Nxos);
    assert_eq!(gateways(&ordinary, net), ["192.0.2.2"]);
    d.virtual_link_endpoints.insert((ip(AREA_1), ip(R3)));
    let c = run(&d, R1, Platform::Nxos);
    let r = route(&c, net);
    assert_eq!(
        (r.path_type, r.area, r.metric),
        (PathType::InterArea, Some(ip(AREA_0)), 20)
    );
    assert_eq!(gateways(&c, net), ["192.0.2.6"]);
    assert!(c.route(pfx(other)).is_none());
    d.virtual_link_endpoints.clear();
    d.virtual_link_endpoints.insert((ip(AREA_1), ip(R4)));
    assert_eq!(gateways(&run(&d, R1, Platform::Nxos), net), ["192.0.2.2"]);
}

fn the_younger_lsa_does_not_win_within_max_age_diff() {
    let mut young = external("203.0.113.0/24", 10, R2, 2, None);
    young.age = Some(10);
    for difference in [10, 899, 900, 901] {
        let mut old = young.clone();
        old.age = Some(10 + difference);
        assert_eq!(
            young.fresher(&old),
            difference > 900,
            "difference {difference}"
        );
        assert!(!old.fresher(&young));
    }
}

#[test]
fn checksum_precedes_expiry_and_an_unknown_header_does_not_break_a_tie() {
    let dst = "203.0.113.0/26";
    let mut withdrawn = external(dst, 10, R2, 2, None);
    withdrawn.age = Some(MAX_AGE);
    withdrawn.checksum = Some(0x7fff);
    let mut live = withdrawn.clone();
    live.age = Some(10);
    live.checksum = Some(0x8000);
    live.span = SourceSpan::line("live", 8);
    assert!(live.fresher(&withdrawn));
    for reverse in [false, true] {
        let mut d = db(single_area());
        for lsa in if reverse {
            [live.clone(), withdrawn.clone()]
        } else {
            [withdrawn.clone(), live.clone()]
        } {
            d.insert(lsa);
        }
        let c = run(&d, R1, Platform::Nxos);
        assert_eq!(gateways(&c, dst), ["192.0.2.2"]);
        let mut unknown = withdrawn.clone();
        unknown.checksum = None;
        assert_eq!(unknown.recency(&live), None);
        d.insert(unknown);
        let c = run(&d, R1, Platform::Nxos);
        let result = route(&c, dst);
        assert!(result.unknown.as_ref().unwrap().contains("withdraw"));
        assert!(result.next_hops.is_empty());
        assert_eq!(result.alternatives.len(), 2);
        assert_eq!(result.spans.len(), 2);
        assert!(route(&c, "198.51.100.128/26").unknown.is_none());
        let mut restored = live.clone();
        restored.seq = Some(0x8000_0002);
        d.insert(restored);
        assert_eq!(d.conflicts().count(), 0);
        assert_eq!(gateways(&run(&d, R1, Platform::Nxos), dst), ["192.0.2.2"]);
    }

    // Two independent Type 5 encodings with valid checksums. The tag is
    // covered by the checksum, and the age is outside it.
    let asbr = "192.0.2.2";
    let base = db(vec![
        router(
            R1,
            vec![p2p(asbr, "192.0.2.1", 10), stub("192.0.2.0", MASK_30, 10)],
            AREA_0,
        ),
        router(
            asbr,
            vec![
                p2p(R1, asbr, 10),
                stub("192.0.2.0", MASK_30, 10),
                stub("198.51.100.128", MASK_26, 5),
            ],
            AREA_0,
        ),
    ]);
    let decode = |hex: &str, reporter: &str| {
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(bytes.len(), 36);
        let (mut a, mut b) = (0u32, 0u32);
        for &octet in &bytes[2..] {
            a = (a + u32::from(octet)) % 255;
            b = (b + a) % 255;
        }
        assert_eq!((a, b), (0, 0));
        let short = |i: usize| u16::from_be_bytes(bytes[i..i + 2].try_into().unwrap());
        let word = |i: usize| u32::from_be_bytes(bytes[i..i + 4].try_into().unwrap());
        assert_eq!(
            (bytes[3], short(18), word(20), word(24), word(28)),
            (5, 36, 0xffffffc0, 0x8000000a, 0)
        );
        let mut l = external(dst, 10, asbr, 2, None);
        assert_eq!(
            (l.lsid, l.adv_router),
            (Ipv4Addr::from(word(4)), Ipv4Addr::from(word(8)))
        );
        l.age = Some(u32::from(short(0)));
        l.checksum = Some(short(16));
        l.seq = Some(word(12));
        l.span = SourceSpan::line(reporter, 1);
        let Body::External { tag, .. } = &mut l.body else {
            unreachable!()
        };
        *tag = Some(word(32));
        l
    };
    let high = decode(
        "000a0205cb007100c000020280000001b1540024ffffffc08000000a0000000000000000",
        "high",
    );
    let low = decode(
        "0e100205cb007100c0000202800000010cf40024ffffffc08000000a0000000000000005",
        "low",
    );
    assert_eq!((high.checksum, low.checksum), (Some(0xb154), Some(0x0cf4)));
    for flush in [false, true] {
        for reverse in [false, true] {
            let (mut a, mut b) = (high.clone(), low.clone());
            if flush {
                std::mem::swap(&mut a.age, &mut b.age);
            }
            let mut d = base.clone();
            for l in if reverse {
                [a.clone(), b]
            } else {
                [b, a.clone()]
            } {
                d.insert(l);
            }
            assert_eq!(d.reports(&a.key()).collect::<Vec<_>>(), [&a]);
            let c = run(&d, R1, Platform::Nxos);
            assert!(c.gaps.is_empty());
            assert_eq!(route(&c, "198.51.100.128/26").known_metric(), Some(15));
            if flush {
                assert!(c.route(pfx(dst)).is_none());
            } else {
                let r = route(&c, dst);
                assert_eq!(
                    (r.known_type(), r.known_metric(), r.forward_metric, r.tag),
                    (Some(PathType::External2), Some(10), Some(10), Some(0))
                );
                assert_eq!(gateways(&c, dst), [asbr]);
                assert_eq!(r.spans, std::slice::from_ref(&high.span));
            }
        }
    }
}

#[test]
fn same_instance_with_conflicting_costs_preserves_the_next_hop() {
    let dst = "203.0.113.0/26";
    let mut d = db(single_area());
    d.insert(external(dst, 10, R2, 2, None));
    d.insert(external(dst, 20, R2, 2, None));
    let c = run(&d, R1, Platform::Nxos);
    let r = route(&c, dst);
    assert!(r.unknown.is_none());
    assert_eq!(r.known_metric(), None);
    assert_eq!(r.known_type(), Some(PathType::External2));
    assert_eq!(gateways(&c, dst), ["192.0.2.2"]);
    assert_eq!(
        r.alternatives
            .iter()
            .flatten()
            .map(|r| r.metric)
            .collect::<Vec<_>>(),
        [10, 20]
    );
}

#[test]
fn an_unread_external_type_keeps_the_two_winners_separate() {
    crate::cases::check!(
        an_unread_external_type_keeps_the_two_winners_separate_case,
        a_dominating_internal_route_does_not_depend_on_the_external_type,
    );
}

fn an_unread_external_type_keeps_the_two_winners_separate_case() {
    let dst = "203.0.113.0/26";
    let evaluate = |kind| {
        let mut lsas = single_area();
        lsas.push(external(dst, 10, R2, 2, None));
        let mut candidate = external(dst, 30, R3, 1, None);
        if let Body::External { metric_type, .. } = &mut candidate.body {
            *metric_type = kind;
        }
        lsas.push(candidate);
        calc(lsas, R1)
    };
    let e1 = evaluate(Some(1));
    let e2 = evaluate(Some(2));
    assert_eq!(route(&e1, dst).advertising_router, Some(ip(R3)));
    assert_eq!(route(&e1, dst).metric, 50);
    assert_eq!(route(&e2, dst).advertising_router, Some(ip(R2)));
    assert_eq!(route(&e2, dst).metric, 10);
    assert_eq!(gateways(&e1, dst), ["192.0.2.2", "192.0.2.6"]);
    assert_eq!(gateways(&e2, dst), ["192.0.2.2"]);
    assert_eq!(route(&e1, dst).spans, [SourceSpan::line("lsdb", 6)]);
    assert_eq!(route(&e2, dst).spans, [SourceSpan::line("lsdb", 5)]);
    assert_eq!(route(&e1, dst).known_type(), Some(PathType::External1));
    assert_eq!(route(&e2, dst).known_type(), Some(PathType::External2));
    // A malformed observation must be diagnosed, never a third protocol state.
    for kind in [None, Some(3)] {
        let unresolved = evaluate(kind);
        let uncertain = route(&unresolved, dst);
        assert!(
            uncertain
                .unknown
                .as_ref()
                .unwrap()
                .contains("external metric types 1 and 2"),
            "{uncertain:?}"
        );
        assert!(unresolved.gaps.is_empty());
        assert!(unresolved.notes.iter().any(|n| n.kind == "malformed-lsa"
            && n.subject == "203.0.113.0"
            && n.detail.contains("metric type")));
        assert_eq!(uncertain.alternatives.len(), 2);
        for repaired in [&e1, &e2] {
            assert!(
                uncertain
                    .alternatives
                    .iter()
                    .any(|a| a.as_ref() == Some(route(repaired, dst))),
                "{uncertain:?}"
            );
        }
        assert_eq!(
            uncertain.spans,
            [SourceSpan::line("lsdb", 5), SourceSpan::line("lsdb", 6)]
        );
        assert!(uncertain.next_hops.is_empty());
        assert_eq!(uncertain.advertising_router, None);
        assert_eq!(
            route(&unresolved, "198.51.100.128/26"),
            route(&e1, "198.51.100.128/26")
        );
    }
}

#[test]
fn one_unread_external_keeps_the_gateway_and_only_a_matching_copy_settles_the_type() {
    let dst = "203.0.113.0/26";
    let confirmed = external(dst, 20, R2, 1, None);
    let mut missing = confirmed.clone();
    if let Body::External { metric_type, .. } = &mut missing.body {
        *metric_type = None;
    }
    let mut d = db(single_area());
    d.insert(missing.clone());
    let c = run(&d, R1, Platform::Nxos);
    let r = route(&c, dst);
    assert!(r.unknown.is_none());
    assert_eq!(gateways(&c, dst), ["192.0.2.2"]);
    assert_eq!(r.known_type(), None);
    assert_eq!(r.known_metric(), None);
    let mut costs = r
        .alternatives
        .iter()
        .flatten()
        .map(|r| r.metric)
        .collect::<Vec<_>>();
    costs.sort();
    assert_eq!(costs, [20, 30]);
    for reverse in [false, true] {
        let mut copy = db(single_area());
        for lsa in if reverse {
            [confirmed.clone(), missing.clone()]
        } else {
            [missing.clone(), confirmed.clone()]
        } {
            copy.insert(lsa);
        }
        let fixed = run(&copy, R1, Platform::Nxos);
        assert_eq!(route(&fixed, dst).known_metric(), Some(30));
        assert_eq!(route(&fixed, dst).known_type(), Some(PathType::External1));
    }
    let mut stale = confirmed;
    stale.seq = Some(0x8000_0001);
    missing.seq = Some(0x8000_0002);
    d.insert(missing);
    d.insert(stale);
    assert_eq!(
        route(&run(&d, R1, Platform::Nxos), dst).known_metric(),
        None
    );
}

fn a_dominating_internal_route_does_not_depend_on_the_external_type() {
    let dst = "198.51.100.128/26";
    let mut entries = single_area();
    let mut offered = external(dst, 1, R2, 2, None);
    if let Body::External { metric_type, .. } = &mut offered.body {
        *metric_type = None;
    }
    entries.push(offered);
    assert_eq!(
        route(&calc(entries, R1), dst),
        route(&calc(single_area(), R1), dst)
    );
}

#[test]
fn corroborating_the_metric_type_preserves_the_younger_header_in_every_order() {
    let dst = "203.0.113.0/26";
    let mut partial = external(dst, 20, R2, 1, None);
    if let Body::External { metric_type, .. } = &mut partial.body {
        *metric_type = None;
    }
    let complete = Lsa {
        age: Some(1000),
        span: SourceSpan::line("lsdb", 2),
        ..external(dst, 20, R2, 1, None)
    };
    for age in [1001, 1000, 1001] {
        let other = Lsa {
            age: Some(age),
            span: SourceSpan::line("lsdb", 3),
            ..external(dst, 30, R2, 1, None)
        };
        let observed = [&partial, &complete, &other];
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let mut d = db(single_area());
            for i in order {
                d.insert(observed[i].clone());
            }
            let c = run(&d, R1, Platform::Nxos);
            let r = route(&c, dst);
            // The age-100 report ties the complete copy at age 1000.
            // It defeats only the age-1001 report, even though the
            // latter differs from the complete copy by a single second.
            assert_eq!(r.known_metric(), (age == 1001).then_some(30), "{order:?}");
            assert_eq!(r.known_type(), Some(PathType::External1));
            assert_eq!(gateways(&c, dst), ["192.0.2.2"]);
            assert!(r.spans.contains(&partial.span));
            assert!(r.spans.contains(&complete.span));
            assert_eq!(r.spans.contains(&other.span), age == 1000);
            let control = run(&db(single_area()), R1, Platform::Nxos);
            assert_eq!(
                route(&c, "198.51.100.128/26"),
                route(&control, "198.51.100.128/26")
            );
        }
    }
}

#[test]
fn corroborating_an_external_tag_preserves_the_younger_header_and_detects_conflicts() {
    let dst = "203.0.113.0/26";
    let partial = external(dst, 20, R2, 2, None);
    let mut complete = Lsa {
        age: Some(1000),
        span: SourceSpan::line("lsdb", 2),
        ..external(dst, 20, R2, 2, None)
    };
    if let Body::External { tag, .. } = &mut complete.body {
        *tag = Some(42);
    }
    for order in [[0, 1], [1, 0]] {
        let mut d = db(single_area());
        for i in order {
            d.insert([&partial, &complete][i].clone());
        }
        assert!(d.conflicts().next().is_none(), "{order:?}");
        let c = run(&d, R1, Platform::Nxos);
        let r = route(&c, dst);
        assert_eq!(r.tag, Some(42), "{order:?}");
        assert!(r.spans.contains(&partial.span), "{order:?}");
        assert!(r.spans.contains(&complete.span), "{order:?}");
    }
    let mut disputed = complete.clone();
    disputed.span = SourceSpan::line("lsdb", 3);
    if let Body::External { tag, .. } = &mut disputed.body {
        *tag = Some(7);
    }
    let mut d = db(single_area());
    d.insert(partial);
    d.insert(complete);
    d.insert(disputed);
    let conflicts: Vec<_> = d.conflicts().collect();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].1.len(), 2);
    let c = run(&d, R1, Platform::Nxos);
    assert_eq!(
        route(&c, dst).tag_choices.as_deref(),
        Some([7, 42].as_slice())
    );
    assert_eq!(gateways(&c, dst), ["192.0.2.2"]);

    // A copy without its sequence or tag cannot be completed by either
    // known instance. It could be newer and carry any tag.
    let mut unread = external(dst, 20, R2, 2, None);
    unread.seq = None;
    unread.span = SourceSpan::line("lsdb", 4);
    d.insert(unread);
    let c = run(&d, R1, Platform::Nxos);
    assert_eq!(route(&c, dst).tag_choices, None);
    assert_eq!(gateways(&c, dst), ["192.0.2.2"]);
}

#[test]
fn complementary_reports_prove_the_external_until_the_tag_report_is_superseded() {
    let dst = "203.0.113.0/26";
    let mut typed = external(dst, 20, R2, 2, None);
    typed.age = Some(900);
    let mut tagged = Lsa {
        age: Some(1800),
        span: SourceSpan::line("lsdb", 2),
        ..typed.clone()
    };
    if let Body::External {
        tag, metric_type, ..
    } = &mut tagged.body
    {
        *metric_type = None;
        *tag = Some(42);
    }
    let younger = Lsa {
        age: Some(899),
        span: SourceSpan::line("lsdb", 3),
        ..typed.clone()
    };
    for (a, b) in [(&tagged, &typed), (&typed, &tagged)] {
        let mut d = db(single_area());
        d.insert(a.clone());
        d.insert(b.clone());
        assert!(d.conflicts().next().is_none());
        let c = run(&d, R1, Platform::Nxos);
        let r = route(&c, dst);
        assert_eq!(
            (r.known_type(), r.known_metric(), r.tag),
            (Some(PathType::External2), Some(20), Some(42))
        );
        assert!(r.spans.contains(&typed.span) && r.spans.contains(&tagged.span));

        // The new copy ties the E2 header. It beats the only observation
        // of tag 42 by 901 seconds. Do not retain the derived tag.
        d.insert(younger.clone());
        let c = run(&d, R1, Platform::Nxos);
        let r = route(&c, dst);
        assert_eq!((r.known_metric(), r.tag), (Some(20), None));
        assert!(!r.spans.contains(&tagged.span));
    }
}
