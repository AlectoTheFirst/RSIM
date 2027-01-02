//! The OSPF database builder on hand-built configs.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rsim_core::{Prefix, SourceSpan};
use rsim_routing::Platform;
use rsim_routing::ospf::build::{
    Address, Built, ExternalType, RouterInput, build, default_router_id, redistribute_metric,
};
use rsim_routing::ospf::config::{
    Area, DefaultOriginate, NetworkType, OspfInterface, Process, Redistribute, RouterConfig, Source,
};
use rsim_routing::ospf::{
    AreaId, AreaType, BACKBONE, Body, Calculation, Database, GapReach, LinkKind, Lsa, LsaType,
    NextHop, OspfProfile, PathType, Reference, RouterLink, Version, compute,
};

#[path = "ospf_routers.rs"]
mod ospf_routers;
use ospf_routers::{iface, p2p, process, router, v2};

const AREA1: AreaId = Ipv4Addr::new(0, 0, 0, 1);
const AREA2: AreaId = Ipv4Addr::new(0, 0, 0, 2);

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn pfx(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn lan(name: &str, area: AreaId, addr: &str) -> OspfInterface {
    iface(name, area, addr, NetworkType::Broadcast)
}

fn lo(area: AreaId, addr: &str) -> OspfInterface {
    let mut f = iface("lo0", area, addr, NetworkType::Loopback);
    f.cost = None;
    f
}

fn twin(routers: Vec<(&str, RouterInput)>) -> Built {
    let map: BTreeMap<String, RouterInput> = routers
        .into_iter()
        .map(|(n, r)| (n.to_string(), r))
        .collect();
    build(&map)
}

fn db<'a>(built: &'a Built, device: &str, version: Version) -> &'a Database {
    &built.databases[&(
        device.to_string(),
        "default".to_string(),
        version,
        "1".to_string(),
    )]
}

fn find<'a>(db: &'a Database, lsa_type: LsaType, adv: &str) -> Vec<&'a Lsa> {
    db.iter_lsas()
        .filter(|l| l.lsa_type == lsa_type && l.adv_router == ip(adv))
        .collect()
}

fn router_links(db: &Database, area: AreaId, adv: &str) -> Vec<RouterLink> {
    let l = find(db, LsaType::Router, adv)
        .into_iter()
        .find(|l| l.area == Some(area))
        .unwrap_or_else(|| panic!("no router LSA of {adv} in area {area}"));
    match &l.body {
        Body::Router { links } => links.clone(),
        _ => unreachable!(),
    }
}

fn v2_link(kind: LinkKind, id: &str, data: &str, metric: u32) -> RouterLink {
    RouterLink {
        kind,
        id: ip(id),
        data: Some(ip(data)),
        metric,
        interface_id: None,
        neighbor_interface_id: None,
    }
}

fn calc(built: &Built, device: &str, rid: &str) -> Calculation {
    compute(
        db(built, device, Version::V2),
        ip(rid),
        &OspfProfile::of(Platform::Iosxe),
    )
}

fn route(c: &Calculation, prefix: &str) -> (PathType, u32, Vec<String>) {
    let r = c
        .route(pfx(prefix))
        .unwrap_or_else(|| panic!("no route of {prefix}"));
    assert_eq!(r.unknown, None, "the route of {prefix} is unknown");
    (
        r.path_type,
        r.metric,
        r.next_hops.iter().map(|h| h.to_string()).collect(),
    )
}

fn peer_ids(d: &Database) -> Vec<Ipv4Addr> {
    let mut ids = d.neighbors.iter().map(|n| n.router_id).collect::<Vec<_>>();
    ids.sort();
    ids
}

fn assert_export(d: &Database, kind: LsaType, adv: &str, prefix: &str, metric: u32, mt: u8) {
    let rows = find(d, kind, adv)
        .into_iter()
        .filter(|l| matches!(l.body,Body::External{prefix:p,..} if p==pfx(prefix)))
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 1, "{prefix} from {adv}: {rows:?}");
    assert!(
        matches!(rows[0].body,Body::External{metric:m,metric_type:Some(t),..} if m==metric&&t==mt),
        "{:?}",
        rows[0]
    );
}

fn kinds(built: &Built, device: &str) -> Vec<String> {
    built
        .notes
        .iter()
        .filter(|(d, _)| d == device)
        .map(|(_, n)| n.kind.clone())
        .collect()
}

#[test]
fn a_point_to_point_pair_gives_a_point_to_point_link_and_a_stub_link_on_each_router() {
    let mut r1 = p2p("eth0", BACKBONE, "192.0.2.1/30");
    r1.cost = Some(7);
    let built = twin(vec![
        ("r1", v2("203.0.113.1", vec![r1])),
        (
            "r2",
            v2(
                "203.0.113.2",
                vec![
                    p2p("eth0", BACKBONE, "192.0.2.2/30"),
                    lo(BACKBONE, "203.0.113.2/32"),
                ],
            ),
        ),
    ]);
    let d1 = db(&built, "r1", Version::V2);
    assert_eq!(
        router_links(d1, BACKBONE, "203.0.113.1"),
        vec![
            v2_link(LinkKind::PointToPoint, "203.0.113.2", "192.0.2.1", 7),
            v2_link(LinkKind::Stub, "192.0.2.0", "255.255.255.252", 7),
        ]
    );
    assert_eq!(
        router_links(d1, BACKBONE, "203.0.113.2"),
        vec![
            v2_link(LinkKind::PointToPoint, "203.0.113.1", "192.0.2.2", 10),
            v2_link(LinkKind::Stub, "192.0.2.0", "255.255.255.252", 10),
            v2_link(LinkKind::Stub, "203.0.113.2", "255.255.255.255", 1),
        ]
    );
    assert_eq!(d1.neighbors.len(), 1);
    assert_eq!(d1.neighbors[0].router_id, ip("203.0.113.2"));
    assert_eq!(
        find(d1, LsaType::Router, "203.0.113.1")[0].span,
        SourceSpan::line("process", 1)
    );
    let c = calc(&built, "r1", "203.0.113.1");
    assert_eq!(
        route(&c, "203.0.113.2/32"),
        (
            PathType::IntraArea,
            8,
            vec!["192.0.2.2 on eth0".to_string()]
        )
    );
    assert!(c.route(pfx("192.0.2.0/30")).is_none());
}

#[test]
fn a_broadcast_segment_elects_the_highest_priority_then_the_highest_router_id() {
    let segment = |prio: [u8; 3]| {
        let mut rs = Vec::new();
        for (i, p) in prio.iter().enumerate() {
            let mut f = lan("eth0", BACKBONE, &format!("198.51.100.{}/29", i + 1));
            f.priority = *p;
            rs.push((
                ["r1", "r2", "r3"][i],
                v2(&format!("203.0.113.{}", i + 1), vec![f]),
            ));
        }
        twin(rs)
    };
    let built = segment([1, 1, 0]);
    let d = db(&built, "r3", Version::V2);
    let nets = find(d, LsaType::Network, "203.0.113.2");
    assert_eq!(nets.len(), 1);
    assert_eq!(nets[0].lsid, ip("198.51.100.2"));
    assert_eq!(
        nets[0].body,
        Body::Network {
            mask: Some(ip("255.255.255.248")),
            attached: vec![ip("203.0.113.1"), ip("203.0.113.2"), ip("203.0.113.3")],
        }
    );
    assert_eq!(nets[0].span, SourceSpan::line("eth0", 1));
    assert_eq!(
        router_links(d, BACKBONE, "203.0.113.3"),
        vec![v2_link(
            LinkKind::Transit,
            "198.51.100.2",
            "198.51.100.3",
            10
        )]
    );
    let built = segment([5, 1, 0]);
    let d = db(&built, "r2", Version::V2);
    assert_eq!(
        find(d, LsaType::Network, "203.0.113.1")[0].lsid,
        ip("198.51.100.1")
    );
    assert!(find(d, LsaType::Network, "203.0.113.2").is_empty());
    let built = segment([0, 0, 0]);
    let d = db(&built, "r1", Version::V2);
    assert!(d.iter_lsas().all(|l| l.lsa_type != LsaType::Network));
    assert_eq!(
        router_links(d, BACKBONE, "203.0.113.1"),
        vec![v2_link(
            LinkKind::Stub,
            "198.51.100.0",
            "255.255.255.248",
            10
        )]
    );
    assert!(kinds(&built, "r1").contains(&"ospf-no-designated-router".to_string()));
}

#[test]
fn a_late_router_cannot_displace_a_running_ospf_designated_router() {
    let calc = |built: &Built, name, rid| {
        compute(
            db(built, name, Version::V2),
            ip(rid),
            &OspfProfile::of(Platform::Nxos),
        )
    };
    let segment = |passive, mtu| {
        let mut routers = Vec::new();
        for (i, priority) in [1, 2, 255].into_iter().enumerate() {
            let id = i + 1;
            let mut f = lan("eth0", BACKBONE, &format!("198.51.100.{id}/29"));
            f.priority = priority;
            f.mtu = Some(if id == 3 { mtu } else { 1500 });
            f.passive = id == 3 && passive;
            let r = router(
                Platform::Nxos,
                vec![process(
                    Version::V2,
                    Some(&format!("192.0.2.{id}")),
                    vec![f, lo(BACKBONE, &format!("192.0.2.{id}/32"))],
                )],
            );
            routers.push((["a", "b", "c"][i], r));
        }
        routers
    };
    let base = twin(segment(true, 9000));
    let fresh = twin(segment(false, 9000));
    assert!(
        calc(&fresh, "a", "192.0.2.1")
            .route(pfx("192.0.2.2/32"))
            .is_none()
    );
    let joined = |mtu| {
        let mut routers = segment(false, mtu);
        for (name, router) in &mut routers[..2] {
            let d = db(&base, name, Version::V2);
            let c = router.collected.values_mut().next().unwrap();
            c.router_id = d.router_id;
            c.retain_elections(d);
        }
        routers
    };
    for mtu in [9000, 1500, 9000] {
        let built = twin(joined(mtu));
        let d = db(&built, "a", Version::V2);
        let mut attached = vec![ip("192.0.2.1"), ip("192.0.2.2")];
        if mtu == 1500 {
            attached.push(ip("192.0.2.3"));
        }
        assert_eq!(
            find(d, LsaType::Network, "192.0.2.2")[0].body,
            Body::Network {
                mask: Some(ip("255.255.255.248")),
                attached
            }
        );
        assert_eq!(
            route(&calc(&built, "a", "192.0.2.1"), "192.0.2.2/32"),
            (PathType::IntraArea, 11, vec!["198.51.100.2 on eth0".into()])
        );
        assert_eq!(d.neighbors.len(), if mtu == 1500 { 2 } else { 1 });
        assert!(
            d.neighbors
                .iter()
                .all(|n| n.state.as_deref() == Some("FULL"))
        );
        assert_eq!(
            db(&built, "c", Version::V2).neighbors.is_empty(),
            mtu != 1500
        );
    }
    let mut election = joined(1500);
    election[1].1.config.processes[0].interfaces[0].priority = 0;
    let built = twin(election);
    let d = db(&built, "a", Version::V2);
    assert_eq!(find(d, LsaType::Network, "192.0.2.1").len(), 1);
    assert!(find(d, LsaType::Network, "192.0.2.3").is_empty());
}

#[test]
fn a_passive_interface_and_a_segment_with_no_neighbour_give_stub_links_and_a_down_interface_gives_nothing()
 {
    let mut passive = lan("eth1", BACKBONE, "198.51.100.9/29");
    passive.passive = true;
    let mut down = p2p("eth2", BACKBONE, "192.0.2.5/30");
    down.up = false;
    let built = twin(vec![
        (
            "r1",
            router(
                Platform::FrrTraditional,
                vec![process(
                    Version::V2,
                    Some("203.0.113.1"),
                    vec![
                        lan("eth0", BACKBONE, "198.51.100.1/29"),
                        passive,
                        down,
                        lo(BACKBONE, "203.0.113.1/32"),
                    ],
                )],
            ),
        ),
        (
            "r2",
            v2("203.0.113.2", vec![p2p("eth0", BACKBONE, "192.0.2.6/30")]),
        ),
    ]);
    let d = db(&built, "r1", Version::V2);
    assert_eq!(
        router_links(d, BACKBONE, "203.0.113.1"),
        vec![
            v2_link(LinkKind::Stub, "198.51.100.0", "255.255.255.248", 10),
            v2_link(LinkKind::Stub, "198.51.100.8", "255.255.255.248", 10),
            v2_link(LinkKind::Stub, "203.0.113.1", "255.255.255.255", 1),
        ]
    );
    assert!(d.interfaces.iter().all(|i| i.name != "eth2"));
    assert!(d.neighbors.is_empty());
    assert_eq!(
        router_links(db(&built, "r2", Version::V2), BACKBONE, "203.0.113.2"),
        vec![v2_link(LinkKind::Stub, "192.0.2.4", "255.255.255.252", 10)]
    );
}

#[test]
fn a_process_with_no_known_router_id_is_a_gap_of_each_route_of_the_processes_on_its_segments() {
    let r1 = process(
        Version::V2,
        None,
        vec![
            p2p("eth0", BACKBONE, "192.0.2.1/30"),
            lo(BACKBONE, "203.0.113.1/32"),
        ],
    );
    let r3 = v2("203.0.113.3", vec![p2p("eth0", BACKBONE, "192.0.2.9/30")]);
    let built = twin(vec![
        ("r1", router(Platform::Iosxr, vec![r1.clone()])),
        (
            "r2",
            v2("203.0.113.2", vec![p2p("eth0", BACKBONE, "192.0.2.2/30")]),
        ),
        ("r3", r3.clone()),
    ]);
    assert_eq!(db(&built, "r1", Version::V2).router_id, None);
    assert_eq!(kinds(&built, "r1"), vec!["ospf-no-router-id".to_string()]);
    let d2 = db(&built, "r2", Version::V2);
    assert!(
        d2.gaps
            .iter()
            .any(|g| g.reach == GapReach::All && g.detail.contains("has no known router ID")),
        "{:?}",
        d2.gaps
    );
    assert!(
        db(&built, "r3", Version::V2)
            .gaps
            .iter()
            .all(|g| g.reach != GapReach::All)
    );

    let mut r1 = router(Platform::Iosxr, vec![r1]);
    r1.collected
        .get_mut(&("default".to_string(), Version::V2, "1".to_string()))
        .unwrap()
        .router_id = Some(ip("203.0.113.1"));
    let built = twin(vec![
        ("r1", r1),
        (
            "r2",
            v2("203.0.113.2", vec![p2p("eth0", BACKBONE, "192.0.2.2/30")]),
        ),
    ]);
    assert_eq!(
        db(&built, "r1", Version::V2).router_id,
        Some(ip("203.0.113.1"))
    );
    assert!(db(&built, "r2", Version::V2).gaps.is_empty());

    assert_eq!(peer_ids(db(&built, "r1", Version::V2)), [ip("203.0.113.2")]);
    assert_eq!(peer_ids(db(&built, "r2", Version::V2)), [ip("203.0.113.1")]);
    assert_eq!(
        route(&calc(&built, "r2", "203.0.113.2"), "203.0.113.1/32"),
        (PathType::IntraArea, 11, vec!["192.0.2.1 on eth0".into()])
    );
}

#[test]
fn the_default_metrics_of_a_redistribution_and_of_the_default_route_of_each_platform() {
    crate::cases::check!(
        the_default_metrics_of_a_redistribution_and_of_the_default_route_of_each_platform_case,
        a_redistribution_of_bgp_with_no_metric_on_nx_os_has_the_metric_1,
    );
}

fn the_default_metrics_of_a_redistribution_and_of_the_default_route_of_each_platform_case() {
    for (platform, bgp, other) in [
        (Platform::Iosxe, Some(1), Some(20)),
        (Platform::Iosxr, Some(1), Some(20)),
        (Platform::FrrTraditional, Some(20), Some(20)),
        (Platform::Nxos, Some(1), Some(20)),
    ] {
        assert_eq!(
            redistribute_metric(platform, &Source::Bgp),
            bgp,
            "{platform:?}"
        );
        assert_eq!(
            redistribute_metric(platform, &Source::Static),
            other,
            "{platform:?}"
        );
    }
    for (platform, plain, always) in [
        (Platform::Iosxe, Some(1), Some(1)),
        (Platform::Iosxr, Some(1), Some(1)),
        (Platform::FrrTraditional, Some(10), Some(1)),
        (Platform::Nxos, Some(1), Some(1)),
    ] {
        assert_eq!(
            OspfProfile::of(platform).default_originate_metric(false),
            plain,
            "{platform:?}"
        );
        assert_eq!(
            OspfProfile::of(platform).default_originate_metric(true),
            always,
            "{platform:?}"
        );
    }

    let mut r = router(
        Platform::Nxos,
        vec![process(
            Version::V2,
            Some("203.0.113.1"),
            vec![p2p("eth0", BACKBONE, "192.0.2.1/30")],
        )],
    );
    r.config.processes[0].redistribute = vec![redistribute(Source::Connected, None, None)];
    r.connected
        .insert("default".to_string(), vec![pfx("198.51.100.0/24")]);
    let built = twin(vec![("r1", r)]);
    let d = db(&built, "r1", Version::V2);
    let bodies: Vec<Body> = find(d, LsaType::External, "203.0.113.1")
        .into_iter()
        .map(|l| l.body.clone())
        .collect();
    assert_eq!(
        bodies,
        vec![Body::External {
            prefix: pfx("198.51.100.0/24"),
            metric: 20,
            metric_type: Some(2),
            forwarding: None,
            tag: Some(0),
            p_bit: false,
        }]
    );
    assert!(kinds(&built, "r1").is_empty());
}

#[test]
fn xr_bgp_installation_controls_the_external_lsa_and_ospf_reimport() {
    use crate::bgp_common::Lab;
    use rsim_routing::bgp::{
        BaseBgp, Family, IgpRoute, IgpSource, LocalOrigin, OspfRouteType, RedistSource,
        Redistribution, RouteKey, RouteState, SessionKind, compute_on, install_candidates,
    };
    use rsim_routing::ospf::build::BgpRoutes;
    let prefix = pfx("203.0.113.64/26");
    let key = RouteKey::unicast(prefix);
    let mut previous = None;
    // The projected XR input distinguishes a winning external route, a
    // newly installed internal route, and a known withdrawal. The receiver
    // imports only type 2 external routes of process 1.
    for (installed, metric_type, present) in [
        (Some(false), 2, true),
        (Some(true), 2, false),
        (Some(false), 1, true),
        (None, 2, false),
        (Some(false), 2, true),
    ] {
        let mut xr = v2("203.0.113.1", vec![p2p("core", BACKBONE, "192.0.2.1/30")]);
        xr.platform = Platform::Iosxr;
        xr.config.processes[0].redistribute =
            vec![redistribute(Source::Bgp, Some(37), Some(metric_type))];
        let mut bgp = BgpRoutes::default();
        if let Some(internal) = installed {
            bgp.routes.insert(prefix, internal);
            bgp.next_hops
                .insert(prefix, ["198.51.100.1".parse().unwrap()].into());
        }
        xr.bgp.insert("default".into(), bgp);
        let remote = v2("203.0.113.2", vec![p2p("uplink", BACKBONE, "192.0.2.2/30")]);
        let built = twin(vec![("xr", xr), ("remote", remote)]);
        for device in ["xr", "remote"] {
            let lsas = find(
                db(&built, device, Version::V2),
                LsaType::External,
                "203.0.113.1",
            );
            assert_eq!(lsas.len(), usize::from(present), "{installed:?} {built:?}");
            if present {
                assert!(
                    matches!(lsas[0].body,Body::External{prefix:p,metric:37,metric_type:Some(t),..} if p==prefix && t==metric_type)
                );
            }
        }
        let routes = calc(&built, "remote", "203.0.113.2");
        assert_eq!(routes.route(prefix).is_some(), present);
        assert!(routes.absent_gap(prefix).is_none());
        let mut lab = Lab::default();
        let receiver = lab.router("remote", Platform::Iosxe, 65101, "203.0.113.2");
        receiver.redistributions.push(Redistribution {
            family: Family::Ipv4Unicast,
            source: RedistSource::Ospf(Some("1".into())),
            ospf_match: Some([OspfRouteType::External2].into()),
            policy: None,
            metric: None,
            spans: vec![SourceSpan::line("reimport", 3)],
        });
        if let Some(r) = routes.route(prefix) {
            let (path, metric, route_type) = if metric_type == 1 {
                (PathType::External1, 47, OspfRouteType::External1)
            } else {
                (PathType::External2, 37, OspfRouteType::External2)
            };
            assert_eq!(r.path_type, path);
            assert_eq!(r.metric, metric);
            assert!(r.unknown.is_none());
            assert_eq!(
                r.next_hops,
                [NextHop {
                    gateway: "192.0.2.1".parse().unwrap(),
                    interface: Some("uplink".into())
                }]
            );
            lab.input.igp_routes.push(IgpRoute {
                device: "remote".into(),
                distance: None,
                vrf: "default".into(),
                prefix,
                source: IgpSource::Ospf {
                    process: "1".into(),
                    route_type,
                },
                metric: r.metric,
                tag: r.tag,
                next_hop: Some(r.next_hops[0].gateway),
                unknown: r.unknown.clone(),
                spans: r.spans.clone(),
            });
        }
        let result = lab.run();
        if let Some((input, base)) = &previous {
            let held = compute_on(
                &lab.input,
                &lab.igp,
                &BaseBgp {
                    input,
                    result: base,
                    igp: &lab.igp,
                },
            )
            .unwrap();
            assert_eq!(held, result);
        }
        let state = result.routes.route("remote", "default", &key);
        if present && metric_type == 2 {
            let Some(RouteState::Selected(sel)) = state.as_deref() else {
                panic!("{result:?}")
            };
            assert_eq!(
                sel.best.peer.kind,
                SessionKind::Local(LocalOrigin::Redistribute)
            );
            assert_eq!(sel.best.med, Some(37));
            assert_eq!(sel.best.next_hop, Some("192.0.2.1".parse().unwrap()));
            assert!(sel.best.spans.contains(&SourceSpan::line("reimport", 3)));
        } else {
            assert!(state.is_none(), "{result:?}");
        }
        assert!(install_candidates(&result, &lab.input.processes).is_empty());
        previous = Some((lab.input, result));
    }
}

fn a_redistribution_of_bgp_with_no_metric_on_nx_os_has_the_metric_1() {
    let mut r = router(
        Platform::Nxos,
        vec![process(
            Version::V2,
            Some("203.0.113.1"),
            vec![p2p("eth0", BACKBONE, "192.0.2.1/30")],
        )],
    );
    r.config.processes[0].redistribute = vec![redistribute(Source::Bgp, None, None)];
    let mut bgp = rsim_routing::ospf::build::BgpRoutes::default();
    bgp.routes.insert(pfx("198.51.100.0/24"), false);
    r.bgp.insert("default".to_string(), bgp);
    let built = twin(vec![("r1", r)]);
    let metrics: Vec<(Prefix, u32, Option<u8>)> = find(
        db(&built, "r1", Version::V2),
        LsaType::External,
        "203.0.113.1",
    )
    .into_iter()
    .filter_map(|l| match l.body {
        Body::External {
            prefix,
            metric,
            metric_type,
            ..
        } => Some((prefix, metric, metric_type)),
        _ => None,
    })
    .collect();
    assert_eq!(metrics, vec![(pfx("198.51.100.0/24"), 1, Some(2))]);
}

#[test]
fn a_redistribution_leaves_out_only_the_connected_subnets_of_the_ospf_interfaces() {
    let mut r = router(
        Platform::Nxos,
        vec![process(
            Version::V2,
            Some("203.0.113.1"),
            vec![
                p2p("eth0", BACKBONE, "192.0.2.1/30"),
                lo(BACKBONE, "198.51.100.1/24"),
            ],
        )],
    );
    r.config.processes[0].redistribute = vec![
        redistribute(Source::Connected, None, None),
        redistribute(Source::Static, None, None),
        redistribute(Source::Bgp, None, None),
    ];
    r.connected.insert(
        "default".to_string(),
        vec![
            pfx("192.0.2.0/30"),
            pfx("198.51.100.0/24"),
            pfx("203.0.113.64/26"),
        ],
    );
    r.statics.insert(
        "default".to_string(),
        vec![pfx("192.0.2.0/30"), pfx("198.51.100.1/32")],
    );
    let mut bgp = rsim_routing::ospf::build::BgpRoutes::default();
    bgp.routes.insert(pfx("192.0.2.1/32"), false);
    r.bgp.insert("default".to_string(), bgp);
    let built = twin(vec![("r1", r.clone())]);
    let externals: Vec<(Prefix, u32)> = find(
        db(&built, "r1", Version::V2),
        LsaType::External,
        "203.0.113.1",
    )
    .into_iter()
    .filter_map(|l| match l.body {
        Body::External { prefix, metric, .. } => Some((prefix, metric)),
        _ => None,
    })
    .collect();
    assert_eq!(
        externals,
        vec![
            (pfx("192.0.2.0/30"), 20),
            (pfx("192.0.2.1/32"), 1),
            (pfx("198.51.100.1/32"), 20),
            (pfx("203.0.113.64/26"), 20),
        ]
    );

    r.statics
        .get_mut("default")
        .unwrap()
        .retain(|p| *p != pfx("192.0.2.0/30"));
    let built = twin(vec![("r1", r)]);
    let d = db(&built, "r1", Version::V2);
    assert_eq!(find(d, LsaType::External, "203.0.113.1").len(), 3);
    for (p, m) in [
        ("192.0.2.1/32", 1),
        ("198.51.100.1/32", 20),
        ("203.0.113.64/26", 20),
    ] {
        assert_export(d, LsaType::External, "203.0.113.1", p, m, 2);
    }
}

/// The network of an interface address with its prefix length.
fn subnet_of(address: &str) -> Prefix {
    let (a, len) = address.split_once('/').unwrap();
    Prefix::new(a.parse().unwrap(), len.parse().unwrap())
}

/// r1 with a loopback of the subnet `subnet` and a redistribution of the
/// connected routes, and r2 on a point-to-point link with r1.
fn connected_loopback(platform: Platform, version: Version, subnet: &str, export: bool) -> Built {
    let (a1, a2) = match version {
        Version::V2 => ("192.0.2.1/30", "192.0.2.2/30"),
        Version::V3 => ("2001:db8:12::1/64", "2001:db8:12::2/64"),
    };
    let network = subnet_of(subnet);
    let make = |rid: &str, interfaces: Vec<OspfInterface>, n: &str| {
        let mut r = router(platform, vec![process(version, Some(rid), interfaces)]);
        r.link_local
            .insert("eth0".to_string(), format!("fe80::{n}").parse().unwrap());
        r
    };
    let mut r1 = make(
        "203.0.113.1",
        vec![p2p("eth0", BACKBONE, a1), lo(BACKBONE, subnet)],
        "1",
    );
    if export {
        r1.config.processes[0].redistribute = vec![redistribute(Source::Connected, None, None)];
    }
    r1.connected.insert("default".to_string(), vec![network]);
    let r2 = make("203.0.113.2", vec![p2p("eth0", BACKBONE, a2)], "2");
    twin(vec![("r1", r1), ("r2", r2)])
}

#[test]
fn the_subnet_of_a_loopback_under_a_redistribution_of_connected_routes_follows_the_platform() {
    let gap_at_r2 = |built: &Built, version: Version, subnet: &str| {
        let network = subnet_of(subnet);
        let d2 = db(built, "r2", version);
        d2.gaps
            .iter()
            .any(|g| matches!(&g.reach, GapReach::Prefixes(x) if x.contains(&network)))
    };
    let external = |built: &Built, version: Version, subnet: &str| {
        let network = subnet_of(subnet);
        find(db(built, "r2", version), LsaType::External, "203.0.113.1")
            .iter()
            .any(|l| matches!(l.body, Body::External { prefix, .. } if prefix == network))
    };
    for platform in [Platform::Iosxe, Platform::Iosxr, Platform::Nxos] {
        for (version, subnet) in [
            (Version::V2, "198.51.100.1/24"),
            (Version::V3, "2001:db8:ffff::1/64"),
        ] {
            let built = connected_loopback(platform, version, subnet, true);
            let d = db(&built, "r2", version);
            assert_eq!(d.gaps.len(), 1, "{platform:?} {:?}", d.gaps);
            let g = &d.gaps[0];
            assert_eq!(
                (g.lsa_type, g.lsid, &g.reach),
                (
                    LsaType::External,
                    ip("203.0.113.1"),
                    &GapReach::Prefixes(vec![subnet_of(subnet)])
                )
            );
            assert!(g.detail.contains("loopback") && g.detail.contains("connected"));
            let c = compute(d, ip("203.0.113.2"), &OspfProfile::of(platform));
            let (host, cost) = if version == Version::V2 {
                ("198.51.100.1/32", 11)
            } else {
                ("2001:db8:ffff::1/128", 10)
            };
            assert_eq!(route(&c, host).1, cost);
            let disabled = connected_loopback(platform, version, subnet, false);
            let clean = compute(
                db(&disabled, "r2", version),
                ip("203.0.113.2"),
                &OspfProfile::of(platform),
            );
            assert!(clean.gaps.is_empty());
            assert!(clean.route(subnet_of(subnet)).is_none());
            assert_eq!(clean.route(pfx(host)), c.route(pfx(host)));
            assert!(
                gap_at_r2(&built, version, subnet),
                "{platform:?} {version:?}"
            );
            assert!(
                !external(&built, version, subnet),
                "{platform:?} {version:?}"
            );
        }
    }
    let frr = connected_loopback(
        Platform::FrrTraditional,
        Version::V2,
        "198.51.100.1/24",
        true,
    );
    assert!(db(&frr, "r2", Version::V2).gaps.is_empty());
    assert!(
        find(
            db(&frr, "r2", Version::V2),
            LsaType::External,
            "203.0.113.1"
        )
        .is_empty()
    );
    assert!(!gap_at_r2(&frr, Version::V2, "198.51.100.1/24"));
    assert!(!external(&frr, Version::V2, "198.51.100.1/24"));
    let frr = connected_loopback(
        Platform::FrrTraditional,
        Version::V3,
        "2001:db8:ffff::1/64",
        true,
    );
    let d = db(&frr, "r2", Version::V3);
    assert!(d.gaps.is_empty());
    assert_eq!(find(d, LsaType::External, "203.0.113.1").len(), 1);
    assert_export(
        d,
        LsaType::External,
        "203.0.113.1",
        "2001:db8:ffff::/64",
        20,
        2,
    );
    assert!(external(&frr, Version::V3, "2001:db8:ffff::1/64"));
    let host = connected_loopback(Platform::Iosxe, Version::V2, "198.51.100.1/32", true);
    assert!(!gap_at_r2(&host, Version::V2, "198.51.100.1/32"));
}

#[test]
fn an_frr_ospfv3_loopback_whose_configured_cost_differs_from_the_collected_cost_is_a_gap() {
    let make = |configured: Option<u32>, collected: Option<u32>| {
        let mut l = lo(BACKBONE, "2001:db8:ffff::1/128");
        l.cost = configured;
        let mut r1 = router(
            Platform::FrrTraditional,
            vec![process(
                Version::V3,
                Some("203.0.113.1"),
                vec![p2p("eth0", BACKBONE, "2001:db8:12::1/64"), l],
            )],
        );
        r1.link_local
            .insert("eth0".to_string(), "fe80::1".parse().unwrap());
        let costs = &mut r1
            .collected
            .entry(("default".to_string(), Version::V3, "1".to_string()))
            .or_default()
            .costs;
        match collected {
            Some(c) => {
                costs.insert("lo0".to_string(), c);
            }
            None => {
                costs.remove("lo0");
            }
        }
        let mut r2 = router(
            Platform::FrrTraditional,
            vec![process(
                Version::V3,
                Some("203.0.113.2"),
                vec![p2p("eth0", BACKBONE, "2001:db8:12::2/64")],
            )],
        );
        r2.link_local
            .insert("eth0".to_string(), "fe80::2".parse().unwrap());
        twin(vec![("r1", r1), ("r2", r2)])
    };
    let lo_prefix = pfx("2001:db8:ffff::1/128");
    let profile = OspfProfile::of(Platform::FrrTraditional);
    for configured in [None, Some(0)] {
        let built = make(configured, Some(0));
        let c = compute(db(&built, "r2", Version::V3), ip("203.0.113.2"), &profile);
        let r = c.route(lo_prefix).expect("the route of the loopback");
        assert_eq!((r.metric, r.unknown.clone()), (10, None), "{configured:?}");
    }
    let agreed = make(Some(5), Some(5));
    let c = compute(db(&agreed, "r2", Version::V3), ip("203.0.113.2"), &profile);
    assert!(c.gaps.is_empty());
    assert_eq!(route(&c, "2001:db8:ffff::1/128").1, 15);
    for (configured, collected) in [(Some(5), Some(0)), (None, Some(5)), (Some(5), None)] {
        let built = make(configured, collected);
        let c = compute(db(&built, "r2", Version::V3), ip("203.0.113.2"), &profile);
        assert_eq!(c.router_costs[&(BACKBONE, ip("203.0.113.1"))], 10);
        assert_eq!(c.gaps.len(), 1);
        let g = &c.gaps[0];
        assert_eq!(
            (g.lsa_type, g.lsid, g.area, &g.reach),
            (
                LsaType::Router,
                ip("203.0.113.1"),
                Some(BACKBONE),
                &GapReach::Prefixes(vec![lo_prefix])
            )
        );
        let value = |v: Option<u32>| v.map_or("none".into(), |x| x.to_string());
        assert!(
            g.detail.contains("lo0")
                && g.detail
                    .contains(&format!("configured cost {}", value(configured)))
                && g.detail
                    .contains(&format!("collected cost {}", value(collected))),
            "{g:?}"
        );
        assert!(
            c.route(lo_prefix).map_or_else(
                || c.absent_gap(lo_prefix).is_some(),
                |r| r.unknown.is_some()
            ),
            "{configured:?} {collected:?}: {:#?}",
            c.routes
        );
    }
}

#[test]
fn the_cost_is_the_configured_cost_else_the_reference_bandwidth_over_the_bandwidth() {
    let mut a = p2p("eth0", BACKBONE, "192.0.2.1/30");
    a.cost = None;
    a.bandwidth_kbps = Some(10_000);
    let mut b = p2p("eth1", BACKBONE, "192.0.2.5/30");
    b.cost = None;
    let mut p = process(Version::V2, Some("203.0.113.1"), vec![a, b]);
    let with_speed = |p: &Process| {
        let mut r = router(Platform::Iosxe, vec![p.clone()]);
        r.bandwidths.insert("eth1".to_string(), Some(1_000_000));
        r
    };
    let built = twin(vec![("r1", with_speed(&p))]);
    let links = router_links(db(&built, "r1", Version::V2), BACKBONE, "203.0.113.1");
    assert_eq!(links[0].metric, 10);
    assert_eq!(links[1].metric, 1);
    assert!(kinds(&built, "r1").is_empty());
    p.reference_bandwidth_mbps = Some(1000);
    let built = twin(vec![("r1", with_speed(&p))]);
    let links = router_links(db(&built, "r1", Version::V2), BACKBONE, "203.0.113.1");
    assert_eq!(links[0].metric, 100);
}

#[test]
fn an_active_interface_with_no_cost_and_no_bandwidth_leaves_out_its_process() {
    crate::cases::check!(
        an_active_interface_with_no_cost_and_no_bandwidth_leaves_out_its_process_case,
        a_passive_interface_with_no_cost_and_no_bandwidth_is_a_gap_of_its_prefix,
    );
}

fn an_active_interface_with_no_cost_and_no_bandwidth_leaves_out_its_process_case() {
    let mut b = p2p("eth1", BACKBONE, "192.0.2.5/30");
    b.cost = None;
    let p = process(
        Version::V2,
        Some("203.0.113.1"),
        vec![p2p("eth0", BACKBONE, "192.0.2.1/30"), b],
    );
    let built = twin(vec![("r1", router(Platform::Iosxe, vec![p]))]);
    assert!(db(&built, "r1", Version::V2).is_empty_lsas());
    assert_eq!(kinds(&built, "r1"), vec!["ospf-cost-unknown".to_string()]);

    assert!(built.notes.iter().any(|(device, n)| device == "r1"
        && n.detail.contains("eth1")
        && n.detail.contains("bandwidth")));
}

fn a_passive_interface_with_no_cost_and_no_bandwidth_is_a_gap_of_its_prefix() {
    let mut b = p2p("eth1", BACKBONE, "192.0.2.5/30");
    b.cost = None;
    b.passive = true;
    let p = process(
        Version::V2,
        Some("203.0.113.1"),
        vec![p2p("eth0", BACKBONE, "192.0.2.1/30"), b],
    );
    let built = twin(vec![("r1", router(Platform::Iosxe, vec![p.clone()]))]);
    let d = db(&built, "r1", Version::V2);
    let links = router_links(d, BACKBONE, "203.0.113.1");
    assert!(links.iter().all(|l| l.id != ip("192.0.2.4")), "{links:?}");
    assert!(
        d.own_gaps
            .iter()
            .any(|g| g.reach == GapReach::Prefixes(vec![pfx("192.0.2.4/30")])),
        "{:#?}",
        d.own_gaps
    );

    assert_eq!(
        links,
        [v2_link(LinkKind::Stub, "192.0.2.0", "255.255.255.252", 10)]
    );
    assert_eq!(d.own_gaps.len(), 1);
    let g = &d.own_gaps[0];
    assert_eq!(
        (g.lsa_type, g.area, g.lsid),
        (LsaType::Router, Some(BACKBONE), ip("203.0.113.1"))
    );
    assert!(
        g.detail.contains("eth1") && g.detail.contains("bandwidth") && g.detail.contains("passive")
    );
    let mut p = p;
    p.interfaces[1].bandwidth_kbps = Some(5000);
    let fixed = twin(vec![("r1", router(Platform::Iosxe, vec![p]))]);
    let d = db(&fixed, "r1", Version::V2);
    assert!(d.own_gaps.is_empty());
    assert_eq!(
        router_links(d, BACKBONE, "203.0.113.1"),
        [
            v2_link(LinkKind::Stub, "192.0.2.0", "255.255.255.252", 10),
            v2_link(LinkKind::Stub, "192.0.2.4", "255.255.255.252", 20)
        ]
    );
}

#[test]
fn an_frr_passive_backbone_without_speed_loses_only_its_stub_metric() {
    let mut passive = lan("eth0", BACKBONE, "192.0.2.1/30");
    passive.passive = true;
    passive.cost = None;
    let mut users = lan("eth2", AREA2, "198.51.100.1/24");
    users.passive = true;
    users.cost = Some(8);
    let loopback = lo(BACKBONE, "203.0.113.1/32");
    for platform in [Platform::FrrTraditional, Platform::FrrDatacenter] {
        let speaker = |id, interfaces| {
            RouterInput::new(
                RouterConfig {
                    processes: vec![process(Version::V2, Some(id), interfaces)],
                },
                platform,
            )
        };
        for mut backbone in [passive.clone(), loopback.clone()] {
            for up in [true, false, true] {
                backbone.up = up;
                let x = speaker(
                    "203.0.113.1",
                    vec![
                        backbone.clone(),
                        p2p("eth1", AREA1, "192.0.2.5/30"),
                        users.clone(),
                    ],
                );
                let i = speaker("203.0.113.2", vec![p2p("eth0", AREA1, "192.0.2.6/30")]);
                let other = speaker("203.0.113.3", vec![lo(BACKBONE, "203.0.113.3/32")]);
                let built = twin(vec![("i", i), ("x", x), ("other", other)]);
                let receiver = db(&built, "i", Version::V2);
                let routes = compute(receiver, ip("203.0.113.2"), &OspfProfile::of(platform));
                let advertised = summaries(receiver, "203.0.113.1");
                let dest = "198.51.100.0/24";
                if up {
                    assert_eq!(advertised.get(&pfx(dest)), Some(&8), "{backbone:?}");
                    assert_eq!(
                        route(&routes, dest),
                        (PathType::InterArea, 18, vec!["192.0.2.5 on eth0".into()])
                    );
                    if backbone.loopback {
                        assert_eq!(advertised.get(&pfx("203.0.113.1/32")), Some(&0));
                        assert_eq!(route(&routes, "203.0.113.1/32").1, 10);
                    } else {
                        assert!(routes.absent_gap(pfx("192.0.2.0/30")).is_some());
                        assert!(routes.absent_gap(pfx("198.51.101.0/24")).is_none());
                    }
                } else {
                    assert!(advertised.is_empty());
                    assert!(routes.route(pfx(dest)).is_none());
                    assert!(routes.absent_gap(pfx(dest)).is_none());
                }
                let isolated = db(&built, "other", Version::V2);
                assert!(isolated.gaps.is_empty(), "{:?}", isolated.gaps);
            }
        }
    }
}

#[test]
fn the_subnet_of_a_passive_interface_with_no_cost_and_no_bandwidth_is_no_route_of_its_router() {
    let side = |own: &str, net: &str, cost: Option<u32>| {
        let mut l = lan("eth1", BACKBONE, net);
        l.cost = cost;
        l.passive = true;
        vec![p2p("eth0", BACKBONE, own), l]
    };
    let built = twin(vec![
        (
            "r1",
            v2("203.0.113.1", side("192.0.2.1/30", "198.51.100.1/24", None)),
        ),
        (
            "r2",
            v2(
                "203.0.113.2",
                side("192.0.2.2/30", "198.51.100.2/24", Some(10)),
            ),
        ),
    ]);
    let c = calc(&built, "r1", "203.0.113.1");
    assert!(c.route(pfx("198.51.100.0/24")).is_none(), "{:#?}", c.routes);
    let c = calc(&built, "r2", "203.0.113.2");
    assert!(c.route(pfx("198.51.100.0/24")).is_none(), "{:#?}", c.routes);

    for (dev, rid, peer) in [
        ("r1", "203.0.113.1", "203.0.113.2"),
        ("r2", "203.0.113.2", "203.0.113.1"),
    ] {
        let d = db(&built, dev, Version::V2);
        assert_eq!(peer_ids(d), [ip(peer)]);
        assert!(
            router_links(d, BACKBONE, rid)
                .iter()
                .any(|l| l.kind == LinkKind::PointToPoint && l.id == ip(peer))
        );
        assert!(router_links(d, BACKBONE, "203.0.113.2").contains(&v2_link(
            LinkKind::Stub,
            "198.51.100.0",
            "255.255.255.0",
            10
        )));
    }
    let remote = twin(vec![
        (
            "r1",
            v2("203.0.113.1", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]),
        ),
        (
            "r2",
            v2(
                "203.0.113.2",
                side("192.0.2.2/30", "198.51.100.2/24", Some(10)),
            ),
        ),
    ]);
    assert_eq!(
        route(&calc(&remote, "r1", "203.0.113.1"), "198.51.100.0/24"),
        (PathType::IntraArea, 20, vec!["192.0.2.2 on eth0".into()])
    );
}

#[test]
fn a_loopback_with_the_network_type_point_to_point_has_the_cost_of_a_loopback() {
    let mut l = iface(
        "lo0",
        BACKBONE,
        "203.0.113.64/27",
        NetworkType::PointToPoint,
    );
    l.cost = None;
    l.loopback = true;
    let p = process(
        Version::V2,
        Some("203.0.113.1"),
        vec![p2p("eth0", BACKBONE, "192.0.2.1/30"), l],
    );
    let stub = |built: &Built| {
        router_links(db(built, "r1", Version::V2), BACKBONE, "203.0.113.1")
            .into_iter()
            .find(|l| l.id == ip("203.0.113.64"))
            .map(|l| l.metric)
    };
    let mut r = router(Platform::Iosxe, vec![p.clone()]);
    r.collected
        .entry(("default".to_string(), Version::V2, "1".to_string()))
        .or_default()
        .costs
        .insert("lo0".to_string(), 5);
    let built = twin(vec![("r1", r)]);
    assert!(kinds(&built, "r1").is_empty());
    assert_eq!(stub(&built), Some(5));

    let built = twin(vec![(
        "r1",
        router(Platform::FrrTraditional, vec![p.clone()]),
    )]);
    assert_eq!(stub(&built), Some(1));

    let built = twin(vec![(
        "r1",
        RouterInput::new(
            RouterConfig {
                processes: vec![p.clone()],
            },
            Platform::FrrTraditional,
        ),
    )]);
    assert_eq!(stub(&built), Some(0));

    let built = twin(vec![(
        "r1",
        RouterInput::new(RouterConfig { processes: vec![p] }, Platform::Iosxe),
    )]);
    assert_eq!(stub(&built), Some(1));
}

#[test]
fn the_router_id_is_the_configured_one_else_the_rule_of_the_platform() {
    let addr = |name: &str, a: &str, loopback: bool| Address {
        interface: name.to_string(),
        address: ip(a),
        loopback,
        up: true,
    };
    let list = [
        addr("loopback1", "203.0.113.9", true),
        addr("Ethernet1/1", "203.0.113.200", false),
    ];
    for platform in [Platform::Iosxe, Platform::Nxos, Platform::FrrTraditional] {
        assert_eq!(
            default_router_id(platform, &list),
            Some(ip("203.0.113.9")),
            "{platform:?}"
        );
    }
    assert_eq!(default_router_id(Platform::Iosxr, &list), None);
    assert_eq!(default_router_id(Platform::Iosxe, &[]), None);
    let two = [
        addr("loopback1", "203.0.113.9", true),
        addr("loopback2", "203.0.113.10", true),
    ];
    assert_eq!(default_router_id(Platform::Nxos, &two), None);
    assert_eq!(
        default_router_id(Platform::Iosxe, &two),
        Some(ip("203.0.113.10"))
    );
    let zero = [
        two[0].clone(),
        two[1].clone(),
        addr("loopback0", "203.0.113.1", true),
    ];
    assert_eq!(
        default_router_id(Platform::Nxos, &zero),
        Some(ip("203.0.113.1"))
    );
    let interfaces = [
        addr("Ethernet1/1", "203.0.113.200", false),
        addr("Ethernet1/2", "203.0.113.201", false),
    ];
    assert_eq!(default_router_id(Platform::Nxos, &interfaces), None);
    assert_eq!(
        default_router_id(Platform::FrrTraditional, &interfaces),
        Some(ip("203.0.113.201"))
    );

    let p = process(
        Version::V2,
        None,
        vec![
            p2p("eth0", BACKBONE, "192.0.2.1/30"),
            lo(BACKBONE, "203.0.113.7/32"),
        ],
    );
    let built = twin(vec![("r1", router(Platform::Iosxe, vec![p]))]);
    assert_eq!(
        db(&built, "r1", Version::V2).router_id,
        Some(ip("203.0.113.7"))
    );

    let mut p = process(
        Version::V2,
        None,
        vec![p2p("eth0", BACKBONE, "192.0.2.1/30")],
    );
    p.interfaces[0].address = None;
    let built = twin(vec![("r1", router(Platform::Iosxe, vec![p]))]);
    let d = db(&built, "r1", Version::V2);
    assert_eq!(d.router_id, None);
    assert!(d.is_empty_lsas());
    assert_eq!(
        kinds(&built, "r1"),
        vec![
            "ospf-no-router-id".to_string(),
            "ospf-no-address".to_string()
        ]
    );
}

/// r1 (area 1) - r2 (areas 1 and 0) - r3 (areas 0 and 2) - r4 (area 2), with
/// point-to-point links of cost 10 and a loopback on r1 and r4.
fn chain(area2: AreaType, no_summary: bool) -> Vec<(&'static str, RouterInput)> {
    let mut r3 = process(
        Version::V2,
        Some("203.0.113.3"),
        vec![
            p2p("eth0", BACKBONE, "192.0.2.6/30"),
            p2p("eth1", AREA2, "192.0.2.9/30"),
        ],
    );
    let mut r4 = process(
        Version::V2,
        Some("203.0.113.4"),
        vec![
            p2p("eth0", AREA2, "192.0.2.10/30"),
            lo(AREA2, "203.0.113.4/32"),
        ],
    );
    for p in [&mut r3, &mut r4] {
        let a = p.areas.get_mut(&AREA2).unwrap();
        a.kind = area2;
        a.no_summary = no_summary;
        a.default_cost = Some(7);
    }
    vec![
        (
            "r1",
            v2(
                "203.0.113.1",
                vec![
                    p2p("eth0", AREA1, "192.0.2.1/30"),
                    lo(AREA1, "203.0.113.1/32"),
                ],
            ),
        ),
        (
            "r2",
            v2(
                "203.0.113.2",
                vec![
                    p2p("eth0", AREA1, "192.0.2.2/30"),
                    p2p("eth1", BACKBONE, "192.0.2.5/30"),
                ],
            ),
        ),
        ("r3", router(Platform::Iosxe, vec![r3])),
        ("r4", router(Platform::Iosxe, vec![r4])),
    ]
}

fn summaries(db: &Database, adv: &str) -> BTreeMap<Prefix, u32> {
    find(db, LsaType::Summary, adv)
        .into_iter()
        .filter_map(|l| match l.body {
            Body::Summary { prefix, metric } => Some((prefix, metric)),
            _ => None,
        })
        .collect()
}

#[test]
fn area_border_routers_give_the_summaries_of_the_intra_area_and_the_backbone_inter_area_routes() {
    let built = twin(chain(AreaType::Normal, false));
    let d2 = db(&built, "r2", Version::V2);
    assert_eq!(
        summaries(d2, "203.0.113.3"),
        BTreeMap::from([(pfx("192.0.2.8/30"), 10), (pfx("203.0.113.4/32"), 11)])
    );
    let d1 = db(&built, "r1", Version::V2);
    assert_eq!(
        summaries(d1, "203.0.113.2"),
        BTreeMap::from([
            (pfx("192.0.2.4/30"), 10),
            (pfx("192.0.2.8/30"), 20),
            (pfx("203.0.113.4/32"), 21),
        ])
    );
    assert!(find(d1, LsaType::Router, "203.0.113.3").is_empty());
    let c = calc(&built, "r1", "203.0.113.1");
    assert_eq!(
        route(&c, "203.0.113.4/32"),
        (
            PathType::InterArea,
            31,
            vec!["192.0.2.2 on eth0".to_string()]
        )
    );
    let c = calc(&built, "r4", "203.0.113.4");
    assert_eq!(route(&c, "203.0.113.1/32").1, 31);
}

#[test]
fn a_stub_area_gets_a_default_summary_and_a_totally_stubby_area_gets_only_the_default() {
    let built = twin(chain(AreaType::Stub, false));
    let d4 = db(&built, "r4", Version::V2);
    let s = summaries(d4, "203.0.113.3");
    assert_eq!(s.get(&pfx("0.0.0.0/0")), Some(&7));
    assert_eq!(s.get(&pfx("203.0.113.1/32")), Some(&21));
    let built = twin(chain(AreaType::Stub, true));
    let d4 = db(&built, "r4", Version::V2);
    assert_eq!(
        summaries(d4, "203.0.113.3"),
        BTreeMap::from([(pfx("0.0.0.0/0"), 7)])
    );
    let c = calc(&built, "r4", "203.0.113.4");
    assert_eq!(
        route(&c, "0.0.0.0/0"),
        (
            PathType::InterArea,
            17,
            vec!["192.0.2.9 on eth0".to_string()]
        )
    );
}

fn redistribute(source: Source, metric: Option<u32>, metric_type: Option<u8>) -> Redistribute {
    Redistribute {
        tag: None,
        source,
        metric,
        metric_type,
        route_map: None,
        span: SourceSpan::line("redistribute", 1),
    }
}

/// The chain with r4 as an ASBR of its connected and static routes.
fn asbr_routers(area2: AreaType) -> Vec<(&'static str, RouterInput)> {
    let mut rs = chain(area2, false);
    let r4 = &mut rs[3].1;
    let p = &mut r4.config.processes[0];
    p.redistribute = vec![
        redistribute(Source::Connected, None, None),
        redistribute(Source::Static, Some(50), Some(1)),
    ];
    r4.connected.insert(
        "default".to_string(),
        vec![
            pfx("192.0.2.8/30"),
            pfx("203.0.113.4/32"),
            pfx("198.51.100.128/25"),
        ],
    );
    r4.statics.insert(
        "default".to_string(),
        vec![pfx("0.0.0.0/0"), pfx("203.0.113.128/25")],
    );
    rs
}

fn asbr_chain(area2: AreaType) -> Built {
    twin(asbr_routers(area2))
}

#[test]
fn an_asbr_gives_external_lsas_and_the_area_border_routers_give_asbr_summaries() {
    let built = asbr_chain(AreaType::Normal);
    crate::cases::run(&[
        (
            "an_asbr_gives_external_lsas_and_the_area_border_routers_give_asbr_summaries",
            &|| {
                let d1 = db(&built, "r1", Version::V2);
                let ext: Vec<(Prefix, u32, Option<u8>)> =
                    find(d1, LsaType::External, "203.0.113.4")
                        .into_iter()
                        .filter_map(|l| match l.body {
                            Body::External {
                                prefix,
                                metric,
                                metric_type,
                                ..
                            } => Some((prefix, metric, metric_type)),
                            _ => None,
                        })
                        .collect();
                assert_eq!(
                    ext,
                    vec![
                        (pfx("198.51.100.128/25"), 20, Some(2)),
                        (pfx("203.0.113.128/25"), 50, Some(1)),
                    ]
                );
                let asbr = find(d1, LsaType::AsbrSummary, "203.0.113.2");
                assert_eq!(asbr.len(), 1);
                assert_eq!(
                    asbr[0].body,
                    Body::AsbrSummary {
                        router: ip("203.0.113.4"),
                        metric: 20
                    }
                );
                let c = calc(&built, "r1", "203.0.113.1");
                assert_eq!(route(&c, "198.51.100.128/25").0, PathType::External2);
                assert_eq!(route(&c, "198.51.100.128/25").1, 20);
                assert_eq!(
                    route(&c, "203.0.113.128/25"),
                    (
                        PathType::External1,
                        80,
                        vec!["192.0.2.2 on eth0".to_string()]
                    )
                );
                assert!(c.route(pfx("0.0.0.0/0")).is_none());
                assert!(c.gaps.is_empty());
                assert!(c.absent_gap(pfx("0.0.0.0/0")).is_none());
            },
        ),
        ("independent rebuild", &|| {
            assert_eq!(built, asbr_chain(AreaType::Normal));
        }),
    ]);
}

#[test]
fn left_out_external_lsas_are_gaps_of_each_database_of_the_as() {
    crate::cases::check!(
        left_out_external_lsas_are_gaps_of_each_database_of_the_as_case,
        the_database_of_the_router_that_leaves_out_its_external_lsas_has_the_gap_as_an_own_gap,
    );
}

fn left_out_external_lsas_are_gaps_of_each_database_of_the_as_case() {
    let mut rs = asbr_routers(AreaType::Normal);
    let p = &mut rs[3].1.config.processes[0];
    p.redistribute[0].route_map = Some("ONLY".to_string());
    p.default_originate = Some(DefaultOriginate {
        always: true,
        metric: None,
        metric_type: None,
        route_map: Some("DEFAULT".to_string()),
        span: SourceSpan::line("default", 1),
    });
    let built = twin(rs.clone());
    let k = kinds(&built, "r4");
    assert!(k.contains(&"ospf-redistribute-unknown".to_string()));
    assert!(k.contains(&"ospf-default-unknown".to_string()));
    for device in ["r1", "r2", "r3"] {
        let d = db(&built, device, Version::V2);
        assert_eq!(d.gaps.len(), 2, "the gaps of {device}");
        assert!(
            d.gaps
                .iter()
                .all(|g| g.lsa_type == LsaType::External && g.lsid == ip("203.0.113.4"))
        );
    }
    let c = calc(&built, "r1", "203.0.113.1");
    assert!(c.route(pfx("198.51.100.128/25")).is_none());
    assert!(c.absent_gap(pfx("198.51.100.128/25")).is_some());
    assert!(c.absent_gap(pfx("0.0.0.0/0")).is_some());
    assert!(c.absent_gap(pfx("198.51.100.0/25")).is_none());
    assert_eq!(route(&c, "203.0.113.128/25").0, PathType::External1);

    rs[3].1.config.processes[0]
        .redistribute
        .push(redistribute(Source::Bgp, None, None));
    let built = twin(rs);
    let c = calc(&built, "r1", "203.0.113.1");
    let r = c.route(pfx("203.0.113.128/25")).unwrap();
    assert!(r.unknown.as_ref().is_some_and(|u| u.contains("bgp")));
    assert!(c.absent_gap(pfx("198.51.100.0/25")).is_some());
    assert_eq!(route(&c, "203.0.113.4/32").0, PathType::InterArea);
}

fn the_database_of_the_router_that_leaves_out_its_external_lsas_has_the_gap_as_an_own_gap() {
    let mut rs = asbr_routers(AreaType::Normal);
    rs[3].1.config.processes[0]
        .redistribute
        .push(redistribute(Source::Bgp, None, None));
    let built = twin(rs.clone());
    let d4 = db(&built, "r4", Version::V2);
    assert!(d4.gaps.is_empty(), "{:?}", d4.gaps);
    assert_eq!(d4.own_gaps.len(), 1);
    assert_eq!(d4.own_gaps[0].lsa_type, LsaType::External);
    assert_eq!(d4.own_gaps[0].reach, GapReach::External);
    assert_eq!(d4.own_gaps[0].lsid, ip("203.0.113.4"));
    for device in ["r1", "r2", "r3"] {
        let d = db(&built, device, Version::V2);
        assert!(d.own_gaps.is_empty(), "the own gaps of {device}");
        assert_eq!(d.gaps, d4.own_gaps, "the gaps of {device}");
    }

    assert!(d4.own_gaps[0].detail.contains("bgp"));
    rs[3].1.bgp.insert("default".into(), Default::default());
    let repaired = twin(rs);
    for dev in ["r1", "r2", "r3", "r4"] {
        let d = db(&repaired, dev, Version::V2);
        assert!(
            d.own_gaps.is_empty() && d.gaps.is_empty(),
            "{dev} {:?}",
            d.gaps
        );
        assert_export(
            d,
            LsaType::External,
            "203.0.113.4",
            "198.51.100.128/25",
            20,
            2,
        );
    }
}

#[test]
fn default_information_originate_needs_always_or_a_default_route() {
    crate::cases::check!(
        default_information_originate_needs_always_or_a_default_route_case,
        a_default_route_that_is_not_known_leaves_out_the_default_lsa_as_a_gap,
    );
}

fn default_information_originate_needs_always_or_a_default_route_case() {
    let make = |always: bool, has_default: bool| {
        let mut r = v2("203.0.113.1", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]);
        r.platform = Platform::Iosxr;
        r.config.processes[0].default_originate = Some(DefaultOriginate {
            always,
            metric: None,
            metric_type: None,
            route_map: None,
            span: SourceSpan::line("default", 1),
        });
        if has_default {
            r.default_route.insert(("default".to_string(), Version::V2));
        }
        let built = twin(vec![("r1", r)]);
        find(
            db(&built, "r1", Version::V2),
            LsaType::External,
            "203.0.113.1",
        )
        .into_iter()
        .map(|l| (l.body.clone(), l.span.clone()))
        .collect::<Vec<_>>()
    };
    assert!(make(false, false).is_empty());
    let expected = vec![(
        Body::External {
            prefix: pfx("0.0.0.0/0"),
            metric: 1,
            metric_type: Some(2),
            forwarding: None,
            tag: Some(0),
            p_bit: false,
        },
        SourceSpan::line("default", 1),
    )];
    assert_eq!(make(false, true), expected);
    assert_eq!(make(true, false), expected);

    let mut r = v2("203.0.113.1", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]);
    r.platform = Platform::Nxos;
    r.config.processes[0].default_originate = Some(DefaultOriginate {
        always: true,
        metric: None,
        metric_type: None,
        route_map: None,
        span: SourceSpan::line("default", 1),
    });
    let built = twin(vec![("r1", r)]);
    let d = db(&built, "r1", Version::V2);
    let bodies: Vec<(Body, SourceSpan)> = find(d, LsaType::External, "203.0.113.1")
        .into_iter()
        .map(|l| (l.body.clone(), l.span.clone()))
        .collect();
    assert_eq!(bodies, expected);
    assert!(kinds(&built, "r1").is_empty());
}

fn a_default_route_that_is_not_known_leaves_out_the_default_lsa_as_a_gap() {
    let make = |always: bool| {
        let mut r = v2("203.0.113.1", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]);
        r.platform = Platform::Iosxr;
        r.config.processes[0].default_originate = Some(DefaultOriginate {
            always,
            metric: None,
            metric_type: None,
            route_map: None,
            span: SourceSpan::line("default", 1),
        });
        r.default_route_unknown
            .insert(("default".to_string(), Version::V2));
        twin(vec![
            ("r1", r),
            (
                "r2",
                v2(
                    "203.0.113.2",
                    vec![
                        p2p("eth0", BACKBONE, "192.0.2.2/30"),
                        lo(BACKBONE, "203.0.113.2/32"),
                    ],
                ),
            ),
        ])
    };
    let built = make(false);
    let d = db(&built, "r1", Version::V2);
    assert!(find(d, LsaType::External, "203.0.113.1").is_empty());
    assert_eq!(d.own_gaps.len(), 1, "{:?}", d.own_gaps);
    assert_eq!(d.own_gaps[0].lsa_type, LsaType::External);
    assert!(kinds(&built, "r1").contains(&"ospf-default-unknown".to_string()));
    assert_eq!(
        d.own_gaps[0].reach,
        GapReach::Prefixes(vec![pfx("0.0.0.0/0")])
    );
    assert!(d.own_gaps[0].detail.contains("default route"));
    assert_eq!(
        route(&calc(&built, "r1", "203.0.113.1"), "203.0.113.2/32").1,
        11
    );
    // With `always`, the router originates the default route.
    let built = make(true);
    let d = db(&built, "r1", Version::V2);
    assert_eq!(find(d, LsaType::External, "203.0.113.1").len(), 1);
    assert!(d.own_gaps.is_empty(), "{:?}", d.own_gaps);

    assert_eq!(
        find(d, LsaType::External, "203.0.113.1")[0].body,
        Body::External {
            prefix: pfx("0.0.0.0/0"),
            metric: 1,
            metric_type: Some(2),
            forwarding: None,
            tag: Some(0),
            p_bit: false
        }
    );
}

#[test]
fn a_default_route_with_a_route_map_on_nx_os_takes_the_metric_of_the_collected_default_lsa() {
    let make = |platform: Platform, collected: Option<(u32, ExternalType)>, owner: &str, tag| {
        let mut r = v2("203.0.113.1", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]);
        r.platform = platform;
        r.config.processes[0].default_originate = Some(DefaultOriginate {
            always: true,
            metric: None,
            metric_type: None,
            route_map: Some("DEFAULT".to_string()),
            span: SourceSpan::line("default", 1),
        });
        let process = r
            .collected
            .entry(("default".to_string(), Version::V2, "1".to_string()))
            .or_default();
        process.router_id = Some(ip(owner));
        process.default_originate = collected;
        process.default_originate_tag = tag;
        let built = twin(vec![("r1", r)]);
        let d = db(&built, "r1", Version::V2).clone();
        let gap = d
            .own_gaps
            .iter()
            .chain(&d.gaps)
            .any(|g| g.reach == GapReach::Prefixes(vec![pfx("0.0.0.0/0")]));
        let bodies: Vec<Body> = find(&d, LsaType::External, "203.0.113.1")
            .into_iter()
            .map(|l| l.body.clone())
            .collect();
        (bodies, gap)
    };
    let own = "203.0.113.1";
    let metric = Some((50, ExternalType::E1));
    for tag in [Some(0), Some(42), None, Some(u32::MAX)] {
        assert_eq!(
            make(Platform::Nxos, metric, own, tag),
            (
                vec![Body::External {
                    prefix: pfx("0.0.0.0/0"),
                    metric: 50,
                    metric_type: Some(1),
                    forwarding: None,
                    tag,
                    p_bit: false,
                }],
                false
            )
        );
    }
    assert_eq!(make(Platform::Nxos, None, own, None), (Vec::new(), true));
    assert_eq!(
        make(Platform::Nxos, metric, "203.0.113.2", Some(42)),
        (Vec::new(), true)
    );
    for platform in [
        Platform::Iosxe,
        Platform::Iosxr,
        Platform::FrrTraditional,
        Platform::FrrDatacenter,
    ] {
        assert_eq!(make(platform, metric, own, Some(0)), (Vec::new(), true));
    }
}

#[test]
fn a_mapped_nxos_default_keeps_its_gateway_when_the_tag_changes_reimport() {
    use rsim_routing::bgp::{
        Asn, BgpProcess, Clause, Family, IgpRoute, IgpSource, MatchTerm, Offer, OspfRouteType,
        PolicyBody, Reason, RedistSource, Redistribution, RouteKey, RoutePolicy,
        redistribute_offer,
    };

    let mut receiver = BgpProcess::new(
        "r2",
        "default",
        Some(Platform::Iosxe),
        Asn(65001),
        ip("203.0.113.2"),
    );
    receiver.default_originate.insert(Family::Ipv4Unicast);
    let mut permit = Clause::new(10, true);
    permit.matches.push(MatchTerm::Tag(vec![42]));
    receiver.policy.policies.insert(
        "TAGGED".into(),
        RoutePolicy {
            name: "TAGGED".into(),
            body: PolicyBody::RouteMap(vec![permit]),
            spans: vec![SourceSpan::line("r2/config", 1)],
        },
    );
    let policy = Redistribution {
        family: Family::Ipv4Unicast,
        source: RedistSource::Ospf(Some("1".into())),
        ospf_match: Some([OspfRouteType::External2].into()),
        policy: Some("TAGGED".into()),
        metric: None,
        spans: vec![SourceSpan::line("r2/config", 3)],
    };
    let prefix = pfx("0.0.0.0/0");
    for tag in [Some(42), Some(7), None, Some(0), Some(42)] {
        let mut r1 = v2("203.0.113.1", vec![p2p("core", BACKBONE, "192.0.2.1/30")]);
        r1.platform = Platform::Nxos;
        r1.config.processes[0].default_originate = Some(DefaultOriginate {
            always: true,
            metric: None,
            metric_type: None,
            route_map: Some("DEFAULT".into()),
            span: SourceSpan::line("r1/config", 5),
        });
        let c = r1
            .collected
            .entry(("default".into(), Version::V2, "1".into()))
            .or_default();
        c.router_id = Some(ip("203.0.113.1"));
        c.default_originate = Some((37, ExternalType::E2));
        c.default_originate_tag = tag;
        let r2 = v2("203.0.113.2", vec![p2p("uplink", BACKBONE, "192.0.2.2/30")]);
        let built = twin(vec![("r1", r1), ("r2", r2)]);
        let calculation = calc(&built, "r2", "203.0.113.2");
        let route = calculation.route(prefix).unwrap();
        assert_eq!(route.tag, tag);
        assert_eq!(route.metric, 37);
        assert_eq!(route.known_type(), Some(PathType::External2));
        assert_eq!(route.next_hops.len(), 1);
        assert_eq!(route.next_hops[0].gateway.to_string(), "192.0.2.1");
        assert!(route.unknown.is_none());
        let installed = IgpRoute {
            device: "r2".into(),
            vrf: "default".into(),
            prefix,
            distance: Some(110),
            source: IgpSource::Ospf {
                process: "1".into(),
                route_type: OspfRouteType::External2,
            },
            metric: route.metric,
            tag: route.tag,
            next_hop: Some(route.next_hops[0].gateway),
            unknown: route.unknown.clone(),
            spans: route.spans.clone(),
        };
        let offer = redistribute_offer(&receiver, &policy, &RouteKey::unicast(prefix), &installed);
        match tag {
            Some(42) => {
                let Offer::Path(path) = offer else {
                    panic!("expected tagged import: {offer:?}")
                };
                assert_eq!(path.origin, rsim_routing::bgp::BgpOrigin::Incomplete);
                assert_eq!(
                    (path.med, path.tag, path.next_hop),
                    (Some(37), Some(42), Some(IpAddr::V4(ip("192.0.2.1"))))
                );
                for span in [
                    SourceSpan::line("r2/config", 3),
                    SourceSpan::line("r1/config", 5),
                ] {
                    assert!(path.spans.contains(&span), "{path:?}");
                }
            }
            Some(_) => assert_eq!(offer, Offer::None),
            None => assert!(
                matches!(offer, Offer::Unknown(u) if u.reason == Reason::PolicyClauseNotEvaluated)
            ),
        }
    }
}

#[test]
fn an_asbr_in_an_nssa_gives_nssa_lsas_with_a_forwarding_address_and_the_nssa_border_router_translates_them()
 {
    let built = asbr_chain(AreaType::Nssa);
    let d4 = db(&built, "r4", Version::V2);
    let nssa = find(d4, LsaType::NssaExternal, "203.0.113.4");
    assert_eq!(nssa.len(), 2);
    assert!(nssa.iter().all(|l| l.area == Some(AREA2)));
    assert!(nssa.iter().all(|l| matches!(
        l.body,
        Body::External {
            forwarding: Some(fa),
            ..
        } if fa == IpAddr::V4(ip("203.0.113.4"))
    )));
    assert!(find(d4, LsaType::External, "203.0.113.4").is_empty());
    assert!(
        find(
            db(&built, "r1", Version::V2),
            LsaType::External,
            "203.0.113.4"
        )
        .is_empty()
    );
    let c = compute(d4, ip("203.0.113.4"), &OspfProfile::of(Platform::Iosxe));
    assert_eq!(route(&c, "203.0.113.1/32").1, 31);
    let c = compute(
        db(&built, "r3", Version::V2),
        ip("203.0.113.3"),
        &OspfProfile::of(Platform::Iosxe),
    );
    assert_eq!(route(&c, "198.51.100.128/25").0, PathType::External2);
    let translated = find(
        db(&built, "r1", Version::V2),
        LsaType::External,
        "203.0.113.3",
    );
    assert_eq!(translated.len(), 1);
    assert_eq!(
        translated[0].body,
        Body::External {
            prefix: pfx("198.51.100.128/25"),
            metric: 20,
            metric_type: Some(2),
            forwarding: Some(IpAddr::V4(ip("203.0.113.4"))),
            tag: Some(0),
            p_bit: false,
        }
    );
    let c = calc(&built, "r1", "203.0.113.1");
    assert_eq!(
        route(&c, "198.51.100.128/25"),
        (
            PathType::External2,
            20,
            vec!["192.0.2.2 on eth0".to_string()]
        )
    );
    assert!(
        c.route(pfx("203.0.113.128/25")).is_none(),
        "the forwarding address of the NSSA LSA of a static route is not known"
    );
    assert!(c.absent_gap(pfx("203.0.113.128/25")).is_some());

    let static_net = pfx("203.0.113.128/25");
    let initial = c.absent_gap(static_net).unwrap();
    assert_eq!(
        (initial.lsa_type, initial.lsid, &initial.reach),
        (
            LsaType::External,
            ip("203.0.113.3"),
            &GapReach::Prefixes(vec![static_net])
        )
    );
    assert!(initial.detail.contains("translation"));
    let mut rs = asbr_routers(AreaType::Nssa);
    rs[3]
        .1
        .static_gateways
        .entry("default".into())
        .or_default()
        .insert(static_net, BTreeSet::from([IpAddr::V4(ip("192.0.2.9"))]));
    let constrained = twin(rs);
    let d3 = db(&constrained, "r3", Version::V2);
    assert_export(
        d3,
        LsaType::NssaExternal,
        "203.0.113.4",
        "203.0.113.128/25",
        50,
        1,
    );
    let gaps = d3
        .gaps
        .iter()
        .filter(|g| g.lsa_type == LsaType::NssaExternal)
        .collect::<Vec<_>>();
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert_eq!(gaps[0].reach, GapReach::Prefixes(vec![static_net]));
    assert!(gaps[0].detail.contains("forwarding addresses"));
    let c = calc(&constrained, "r1", "203.0.113.1");
    assert_eq!(c.absent_gap(static_net), Some(initial));
    assert_eq!(route(&c, "198.51.100.128/25").1, 20);
}

#[test]
fn the_nssa_border_router_with_the_highest_router_id_translates_and_a_border_asbr_clears_the_p_bit()
{
    let mut rs = asbr_routers(AreaType::Nssa);
    rs[1].1.config.processes[0]
        .interfaces
        .push(p2p("eth2", BACKBONE, "192.0.2.13/30"));
    rs[3].1.config.processes[0]
        .interfaces
        .push(p2p("eth1", AREA2, "192.0.2.17/30"));
    let mut r5 = process(
        Version::V2,
        Some("203.0.113.5"),
        vec![
            p2p("eth0", BACKBONE, "192.0.2.14/30"),
            p2p("eth1", AREA2, "192.0.2.18/30"),
        ],
    );
    r5.areas.get_mut(&AREA2).unwrap().kind = AreaType::Nssa;
    r5.redistribute = vec![redistribute(Source::Connected, None, None)];
    let mut r5 = router(Platform::Iosxe, vec![r5]);
    r5.connected
        .insert("default".to_string(), vec![pfx("198.51.100.0/25")]);
    rs.push(("r5", r5));
    let built = twin(rs);
    crate::cases::run(&[
        (
            "the_nssa_border_router_with_the_highest_router_id_translates_and_a_border_asbr_clears_the_p_bit",
            &|| {
                let d4 = db(&built, "r4", Version::V2);
                let own = find(d4, LsaType::NssaExternal, "203.0.113.5");
                assert_eq!(own.len(), 1);
                assert!(matches!(
                    own[0].body,
                    Body::External {
                        forwarding: None,
                        ..
                    }
                ));
                let d1 = db(&built, "r1", Version::V2);
                assert!(find(d1, LsaType::External, "203.0.113.3").is_empty());
                let prefixes: Vec<Prefix> = find(d1, LsaType::External, "203.0.113.5")
                    .into_iter()
                    .filter_map(|l| match l.body {
                        Body::External { prefix, .. } => Some(prefix),
                        _ => None,
                    })
                    .collect();
                assert_eq!(
                    prefixes,
                    vec![pfx("198.51.100.0/25"), pfx("198.51.100.128/25")]
                );
            },
        ),
        ("backbone type 4", &|| {
            let d2 = db(&built, "r2", Version::V2);
            assert!(d2.iter_lsas().next().is_some());
            let type4_from_r3 = find(d2, LsaType::AsbrSummary, "203.0.113.3");
            assert!(type4_from_r3.iter().all(|l| l.area != Some(BACKBONE)));
        }),
    ]);
}

#[test]
fn a_gap_behind_an_area_border_router_is_a_gap_of_the_routers_of_the_other_areas() {
    let mut rs = chain(AreaType::Normal, false);
    rs[3].1.config.processes[0].unhandled.push((
        "area 2 virtual-link 203.0.113.3".to_string(),
        SourceSpan::line("process", 9),
    ));
    let built = twin(rs);
    let d1 = db(&built, "r1", Version::V2);
    assert!(
        d1.gaps
            .iter()
            .any(|g| g.lsa_type == LsaType::Summary && g.reach == GapReach::InterArea)
    );
    let c = calc(&built, "r1", "203.0.113.1");
    assert!(c.route(pfx("203.0.113.4/32")).is_none());
    assert!(c.absent_gap(pfx("203.0.113.4/32")).is_some());
    assert!(c.route(pfx("192.0.2.4/30")).unwrap().unknown.is_some());

    assert!(built.notes.iter().any(|(d, n)| d == "r4"
        && n.kind == "ospf-unhandled-line"
        && n.detail.contains("area 2 virtual-link")
        && n.detail.contains("line 9")));
    let g = d1
        .gaps
        .iter()
        .find(|g| g.reach == GapReach::InterArea)
        .unwrap();
    assert_eq!((g.lsid, g.area), (ip("203.0.113.2"), Some(AREA1)));
    assert_eq!(
        route(&calc(&built, "r2", "203.0.113.2"), "203.0.113.1/32").1,
        11
    );
    let clean = calc(&twin(chain(AreaType::Normal, false)), "r1", "203.0.113.1");
    assert!(clean.gaps.is_empty());
    assert_eq!(
        route(&clean, "203.0.113.4/32"),
        (PathType::InterArea, 31, vec!["192.0.2.2 on eth0".into()])
    );
}

#[test]
fn an_active_interface_with_no_address_leaves_out_the_router_and_its_neighbours_see_a_gap() {
    let mut rs = chain(AreaType::Normal, false);
    rs[2].1.config.processes[0].interfaces[1].address = None;
    let built = twin(rs);
    assert!(kinds(&built, "r3").contains(&"ospf-no-address".to_string()));
    let d2 = db(&built, "r2", Version::V2);
    assert!(d2.iter_lsas().all(|l| l.adv_router != ip("203.0.113.3")));
    let c = calc(&built, "r2", "203.0.113.2");
    assert!(
        c.gaps
            .iter()
            .any(|g| g.lsa_type == LsaType::Router && g.lsid == ip("203.0.113.3"))
    );
    assert!(c.absent_gap(pfx("203.0.113.4/32")).is_some());
    assert!(
        built
            .notes
            .iter()
            .any(|(d, n)| d == "r3" && n.kind == "ospf-no-address" && n.detail.contains("eth1"))
    );
    assert!(
        c.gaps.iter().any(|g| g.lsa_type == LsaType::Router
            && g.lsid == ip("203.0.113.3")
            && g.area == Some(BACKBONE)
            && g.reach == GapReach::FromCost(10)),
        "{:?}",
        c.gaps
    );
    assert_eq!(peer_ids(db(&built, "r1", Version::V2)), [ip("203.0.113.2")]);
    let c = calc(&built, "r1", "203.0.113.1");
    assert!(c.absent_gap(pfx("203.0.113.4/32")).is_some());

    let built = twin(vec![(
        "r1",
        v3_router(
            "203.0.113.1",
            vec![
                p2p("eth0", BACKBONE, "fe80::1/64"),
                lo(BACKBONE, "2001:db8:ffff::1/128"),
            ],
            &[("eth0", "fe80::1")],
        ),
    )]);
    assert!(kinds(&built, "r1").contains(&"ospf-no-address".to_string()));
    let d = db(&built, "r1", Version::V3);
    assert!(d.iter_lsas().all(|l| l.adv_router != ip("203.0.113.1")));

    assert!(
        built.notes.iter().any(|(d, n)| d == "r1"
            && n.detail.contains("eth0")
            && n.detail.contains("global IPv6"))
    );
    let clean = twin(chain(AreaType::Normal, false));
    assert_eq!(
        route(&calc(&clean, "r1", "203.0.113.1"), "203.0.113.4/32").1,
        31
    );
    let healthy = twin(vec![
        (
            "r1",
            v3_router(
                "203.0.113.1",
                vec![
                    p2p("eth0", BACKBONE, "2001:db8:12::1/64"),
                    lo(BACKBONE, "2001:db8:ffff::1/128"),
                ],
                &[("eth0", "fe80::1")],
            ),
        ),
        (
            "r2",
            v3_router(
                "203.0.113.2",
                vec![p2p("eth0", BACKBONE, "2001:db8:12::2/64")],
                &[("eth0", "fe80::2")],
            ),
        ),
    ]);
    let c = compute(
        db(&healthy, "r2", Version::V3),
        ip("203.0.113.2"),
        &OspfProfile::of(Platform::Iosxe),
    );
    assert!(c.gaps.is_empty());
    assert_eq!(route(&c, "2001:db8:ffff::1/128").1, 10);
}

#[test]
fn a_process_with_an_unhandled_line_gives_no_lsa_and_its_neighbours_see_a_gap() {
    let mut rs = chain(AreaType::Normal, false);
    rs[1].1.config.processes[0].unhandled.push((
        "area 1 virtual-link 203.0.113.3".to_string(),
        SourceSpan::line("process", 9),
    ));
    let built = twin(rs);
    let d1 = db(&built, "r1", Version::V2);
    assert!(d1.iter_lsas().all(|l| l.adv_router != ip("203.0.113.2")));
    assert!(kinds(&built, "r2").contains(&"ospf-unhandled-line".to_string()));
    let c = calc(&built, "r1", "203.0.113.1");
    assert!(!c.gaps.is_empty());
    assert!(c.absent_gap(pfx("203.0.113.4/32")).is_some());

    assert!(built.notes.iter().any(|(dev, n)| dev == "r2"
        && n.kind == "ospf-unhandled-line"
        && n.detail.contains("area 1 virtual-link")
        && n.detail.contains("process line 9")));
    assert!(
        c.gaps.iter().any(|g| g.lsa_type == LsaType::Router
            && g.area == Some(AREA1)
            && g.lsid == ip("203.0.113.2")
            && g.reach == GapReach::FromCost(10)),
        "{:?}",
        c.gaps
    );
    assert!(c.route(pfx("203.0.113.1/32")).is_none());
    assert!(router_links(d1, AREA1, "203.0.113.1").contains(&v2_link(
        LinkKind::Stub,
        "203.0.113.1",
        "255.255.255.255",
        1
    )));
    let clean = calc(&twin(chain(AreaType::Normal, false)), "r1", "203.0.113.1");
    assert_eq!(route(&clean, "203.0.113.4/32").1, 31);
}

#[test]
fn interfaces_in_different_vrfs_or_areas_are_not_neighbours() {
    let mut r2 = v2("203.0.113.2", vec![p2p("eth0", BACKBONE, "192.0.2.2/30")]);
    r2.config.processes[0].vrf = "blue".to_string();
    let built = twin(vec![
        (
            "r1",
            v2("203.0.113.1", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]),
        ),
        ("r2", r2),
    ]);
    let d1 = db(&built, "r1", Version::V2);
    assert!(d1.neighbors.is_empty());
    assert!(find(d1, LsaType::Router, "203.0.113.2").is_empty());

    let built = twin(vec![
        (
            "r1",
            v2("203.0.113.1", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]),
        ),
        (
            "r2",
            v2("203.0.113.2", vec![p2p("eth0", AREA1, "192.0.2.2/30")]),
        ),
    ]);
    assert!(db(&built, "r1", Version::V2).neighbors.is_empty());
    assert!(kinds(&built, "r1").contains(&"ospf-adjacency-mismatch".to_string()));
}

fn v3_router(
    rid: &str,
    interfaces: Vec<OspfInterface>,
    link_local: &[(&str, &str)],
) -> RouterInput {
    let mut r = router(
        Platform::Iosxe,
        vec![process(Version::V3, Some(rid), interfaces)],
    );
    for (name, a) in link_local {
        r.link_local
            .insert(name.to_string(), a.parse::<Ipv6Addr>().unwrap());
    }
    r
}

#[test]
fn ospfv3_gives_router_link_intra_area_prefix_and_network_lsas_with_interface_ids() {
    let built = twin(vec![
        (
            "r1",
            v3_router(
                "203.0.113.1",
                vec![
                    p2p("eth0", BACKBONE, "2001:db8::1/64"),
                    lan("eth1", BACKBONE, "2001:db8:1::1/64"),
                ],
                &[("eth0", "fe80::1"), ("eth1", "fe80::11")],
            ),
        ),
        (
            "r2",
            v3_router(
                "203.0.113.2",
                vec![
                    p2p("eth0", BACKBONE, "2001:db8::2/64"),
                    lo(BACKBONE, "2001:db8:ffff::2/128"),
                ],
                &[("eth0", "fe80::2")],
            ),
        ),
        (
            "r3",
            v3_router(
                "203.0.113.3",
                vec![lan("eth1", BACKBONE, "2001:db8:1::3/64")],
                &[("eth1", "fe80::13")],
            ),
        ),
    ]);
    let d1 = db(&built, "r1", Version::V3);
    assert_eq!(
        router_links(d1, BACKBONE, "203.0.113.1"),
        vec![
            RouterLink {
                kind: LinkKind::PointToPoint,
                id: ip("203.0.113.2"),
                data: None,
                metric: 10,
                interface_id: Some(1),
                neighbor_interface_id: Some(1),
            },
            RouterLink {
                kind: LinkKind::Transit,
                id: ip("203.0.113.3"),
                data: None,
                metric: 10,
                interface_id: Some(2),
                neighbor_interface_id: Some(1),
            },
        ]
    );
    let net = find(d1, LsaType::Network, "203.0.113.3");
    assert_eq!(net.len(), 1);
    assert_eq!(net[0].lsid, Ipv4Addr::from(1));
    let prefixes: Vec<&Lsa> = find(d1, LsaType::IntraAreaPrefix, "203.0.113.3");
    assert_eq!(
        prefixes[0].body,
        Body::IntraAreaPrefix {
            reference: Reference::Network(1),
            router: ip("203.0.113.3"),
            prefixes: vec![(pfx("2001:db8:1::/64"), 0)],
        }
    );
    assert_eq!(
        find(d1, LsaType::IntraAreaPrefix, "203.0.113.2")[0].body,
        Body::IntraAreaPrefix {
            reference: Reference::Router,
            router: ip("203.0.113.2"),
            prefixes: vec![(pfx("2001:db8::/64"), 10), (pfx("2001:db8:ffff::2/128"), 0)],
        }
    );
    let links = find(d1, LsaType::Link, "203.0.113.2");
    assert_eq!(
        links[0].body,
        Body::Link {
            address: Some("fe80::2".parse().unwrap()),
            prefixes: vec![pfx("2001:db8::/64")],
            interface: Some("eth0".to_string()),
        }
    );
    assert!(find(d1, LsaType::Link, "203.0.113.1").len() == 2);
    let c = compute(d1, ip("203.0.113.1"), &OspfProfile::of(Platform::Iosxe));
    let r = c.route(pfx("2001:db8:ffff::2/128")).unwrap();
    assert_eq!(r.unknown, None);
    assert_eq!(r.metric, 10);
    assert_eq!(
        r.next_hops,
        vec![NextHop {
            gateway: "fe80::2".parse().unwrap(),
            interface: Some("eth0".to_string()),
        }]
    );
    let d3 = db(&built, "r3", Version::V3);
    let c = compute(d3, ip("203.0.113.3"), &OspfProfile::of(Platform::Iosxe));
    let r = c.route(pfx("2001:db8:ffff::2/128")).unwrap();
    assert_eq!(r.metric, 20);
    assert_eq!(
        r.next_hops[0].gateway,
        "fe80::11".parse::<IpAddr>().unwrap()
    );
    let devices: BTreeSet<&str> = built.databases.keys().map(|k| k.0.as_str()).collect();
    assert_eq!(devices.len(), 3);
}

#[test]
fn a_stub_area_gets_no_as_external_lsa_and_no_asbr_summary() {
    let mut rs = chain(AreaType::Normal, false);
    for r in [0, 1] {
        rs[r].1.config.processes[0]
            .areas
            .get_mut(&AREA1)
            .unwrap()
            .kind = AreaType::Stub;
    }
    let r4 = &mut rs[3].1;
    r4.config.processes[0].redistribute = vec![redistribute(Source::Connected, None, None)];
    r4.connected
        .insert("default".to_string(), vec![pfx("198.51.100.128/25")]);
    let built = twin(rs);
    let d1 = db(&built, "r1", Version::V2);
    assert!(
        d1.iter_lsas()
            .all(|l| !matches!(l.lsa_type, LsaType::External | LsaType::AsbrSummary))
    );
    assert_eq!(
        summaries(d1, "203.0.113.2").get(&pfx("0.0.0.0/0")),
        Some(&1)
    );
    assert_eq!(
        find(
            db(&built, "r2", Version::V2),
            LsaType::External,
            "203.0.113.4"
        )
        .len(),
        1
    );
}

#[test]
fn two_prefixes_with_one_network_address_get_the_link_state_ids_of_rfc_2328_appendix_e() {
    let mut r = v2("203.0.113.1", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]);
    r.config.processes[0].redistribute = vec![redistribute(Source::Static, None, None)];
    r.statics.insert(
        "default".to_string(),
        vec![pfx("198.51.100.0/24"), pfx("198.51.100.0/25")],
    );
    let built = twin(vec![("r1", r)]);
    let ids: Vec<(Ipv4Addr, Prefix)> = find(
        db(&built, "r1", Version::V2),
        LsaType::External,
        "203.0.113.1",
    )
    .into_iter()
    .filter_map(|l| match l.body {
        Body::External { prefix, .. } => Some((l.lsid, prefix)),
        _ => None,
    })
    .collect();
    assert_eq!(
        ids,
        vec![
            (ip("198.51.100.0"), pfx("198.51.100.0/25")),
            (ip("198.51.100.255"), pfx("198.51.100.0/24")),
        ]
    );
}

#[test]
fn an_as_external_lsa_reaches_only_the_routers_of_the_same_as() {
    let mut r9 = v2("203.0.113.9", vec![p2p("eth0", BACKBONE, "192.0.2.13/30")]);
    r9.platform = Platform::Iosxr;
    r9.config.processes[0].default_originate = Some(DefaultOriginate {
        always: true,
        metric: None,
        metric_type: None,
        route_map: None,
        span: SourceSpan::line("default", 1),
    });
    let built = twin(vec![
        (
            "r1",
            v2("203.0.113.1", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]),
        ),
        (
            "r2",
            v2("203.0.113.2", vec![p2p("eth0", BACKBONE, "192.0.2.2/30")]),
        ),
        ("r9", r9),
    ]);
    assert!(
        find(
            db(&built, "r1", Version::V2),
            LsaType::External,
            "203.0.113.9"
        )
        .is_empty()
    );
    assert_eq!(
        find(
            db(&built, "r9", Version::V2),
            LsaType::External,
            "203.0.113.9"
        )
        .len(),
        1
    );
}

#[test]
fn ospfv3_area_border_routers_and_asbrs_give_inter_area_prefix_inter_area_router_and_as_external_lsas()
 {
    let ll = |s: &str| {
        [
            ("eth0", format!("fe80::{s}0")),
            ("eth1", format!("fe80::{s}1")),
        ]
    };
    let make = |rid: &str, n: &str, interfaces: Vec<OspfInterface>| {
        let l = ll(n);
        v3_router(
            rid,
            interfaces,
            &[(l[0].0, l[0].1.as_str()), (l[1].0, l[1].1.as_str())],
        )
    };
    let mut r4 = make(
        "203.0.113.4",
        "4",
        vec![
            p2p("eth0", AREA2, "2001:db8:0:3::2/64"),
            lo(AREA2, "2001:db8:ffff::4/128"),
        ],
    );
    r4.config.processes[0].redistribute = vec![redistribute(Source::Connected, None, None)];
    r4.connected.insert(
        "default".to_string(),
        vec![pfx("2001:db8:ffff::4/128"), pfx("2001:db8:abcd::/48")],
    );
    let built = twin(vec![
        (
            "r1",
            make(
                "203.0.113.1",
                "1",
                vec![
                    p2p("eth0", AREA1, "2001:db8:0:1::1/64"),
                    lo(AREA1, "2001:db8:ffff::1/128"),
                ],
            ),
        ),
        (
            "r2",
            make(
                "203.0.113.2",
                "2",
                vec![
                    p2p("eth0", AREA1, "2001:db8:0:1::2/64"),
                    p2p("eth1", BACKBONE, "2001:db8:0:2::1/64"),
                ],
            ),
        ),
        (
            "r3",
            make(
                "203.0.113.3",
                "3",
                vec![
                    p2p("eth0", BACKBONE, "2001:db8:0:2::2/64"),
                    p2p("eth1", AREA2, "2001:db8:0:3::1/64"),
                ],
            ),
        ),
        ("r4", r4),
    ]);
    let d1 = db(&built, "r1", Version::V3);
    let ids: Vec<(Ipv4Addr, Prefix, u32)> = find(d1, LsaType::Summary, "203.0.113.2")
        .into_iter()
        .filter_map(|l| match l.body {
            Body::Summary { prefix, metric } => Some((l.lsid, prefix, metric)),
            _ => None,
        })
        .collect();
    assert_eq!(
        ids,
        vec![
            (Ipv4Addr::from(0), pfx("2001:db8:0:2::/64"), 10),
            (Ipv4Addr::from(1), pfx("2001:db8:0:3::/64"), 20),
            (Ipv4Addr::from(2), pfx("2001:db8:ffff::4/128"), 20),
        ]
    );
    let asbr = find(d1, LsaType::AsbrSummary, "203.0.113.2");
    assert_eq!(asbr.len(), 1);
    assert_eq!(asbr[0].lsid, ip("203.0.113.4"));
    let ext = find(d1, LsaType::External, "203.0.113.4");
    assert_eq!(ext.len(), 1);
    assert_eq!(ext[0].lsid, Ipv4Addr::from(0));
    let c = compute(d1, ip("203.0.113.1"), &OspfProfile::of(Platform::Iosxe));
    let hop = NextHop {
        gateway: "fe80::20".parse().unwrap(),
        interface: Some("eth0".to_string()),
    };
    let r = c.route(pfx("2001:db8:ffff::4/128")).unwrap();
    assert_eq!(
        (
            r.path_type,
            r.metric,
            r.unknown.clone(),
            r.next_hops.clone()
        ),
        (PathType::InterArea, 30, None, vec![hop.clone()])
    );
    let r = c.route(pfx("2001:db8:abcd::/48")).unwrap();
    assert_eq!(
        (
            r.path_type,
            r.metric,
            r.unknown.clone(),
            r.next_hops.clone()
        ),
        (PathType::External2, 20, None, vec![hop])
    );
}

fn forwarding_addresses(db: &Database, adv: &str) -> BTreeSet<IpAddr> {
    find(db, LsaType::NssaExternal, adv)
        .into_iter()
        .filter_map(|l| match l.body {
            Body::External { forwarding, .. } => forwarding,
            _ => None,
        })
        .collect()
}

/// The chain with r4 as an ASBR in the NSSA, r3 and r5 as NSSA border
/// routers, and r6 between r4 and r5 with an unhandled line.
fn nssa_translator_behind_gap(join: Option<bool>) -> Built {
    let mut rs = asbr_routers(AreaType::Nssa);
    rs[1].1.config.processes[0]
        .interfaces
        .push(p2p("eth2", BACKBONE, "192.0.2.13/30"));
    rs[3].1.config.processes[0]
        .interfaces
        .push(p2p("eth1", AREA2, "192.0.2.17/30"));
    let mut r6 = process(
        Version::V2,
        Some("203.0.113.6"),
        vec![
            p2p("eth0", AREA2, "192.0.2.18/30"),
            p2p("eth1", AREA2, "192.0.2.21/30"),
        ],
    );
    r6.areas.get_mut(&AREA2).unwrap().kind = AreaType::Nssa;
    r6.unhandled.push((
        "area 2 virtual-link 203.0.113.5".to_string(),
        SourceSpan::line("process", 9),
    ));
    let mut r5 = process(
        Version::V2,
        Some("203.0.113.5"),
        vec![
            p2p("eth0", BACKBONE, "192.0.2.14/30"),
            p2p("eth1", AREA2, "192.0.2.22/30"),
        ],
    );
    r5.areas.get_mut(&AREA2).unwrap().kind = AreaType::Nssa;
    if let Some(linked) = join {
        r6.unhandled.clear();
        r6.interfaces[1].up = linked;
    }
    rs.push(("r5", router(Platform::Iosxe, vec![r5])));
    rs.push(("r6", router(Platform::Iosxe, vec![r6])));
    twin(rs)
}

#[test]
fn an_nssa_border_router_with_a_higher_router_id_behind_a_gap_makes_the_translator_not_known() {
    let built = nssa_translator_behind_gap(None);
    crate::cases::run(&[
        (
            "an_nssa_border_router_with_a_higher_router_id_behind_a_gap_makes_the_translator_not_known",
            &|| {
                let d1 = db(&built, "r1", Version::V2);
                assert!(find(d1, LsaType::External, "203.0.113.3").is_empty());
                assert!(find(d1, LsaType::External, "203.0.113.5").is_empty());
                assert!(d1.gaps.iter().any(|g| g.lsa_type == LsaType::External
                    && g.lsid == ip("203.0.113.5")
                    && g.reach == GapReach::External
                    && g.detail.contains("is not reached past a gap")));
                let c = calc(&built, "r1", "203.0.113.1");
                assert!(c.absent_gap(pfx("198.51.100.128/25")).is_some());

                for (joined, winner, loser) in [
                    (true, "203.0.113.5", "203.0.113.3"),
                    (false, "203.0.113.3", "203.0.113.5"),
                ] {
                    let completed = nssa_translator_behind_gap(Some(joined));
                    let d = db(&completed, "r1", Version::V2);
                    assert!(find(d, LsaType::External, loser).is_empty());
                    let rows = find(d, LsaType::External, winner);
                    assert_eq!(rows.len(), 1, "{joined}: {rows:?} {:?}", d.gaps);
                    assert_eq!(
                        rows[0].body,
                        Body::External {
                            prefix: pfx("198.51.100.128/25"),
                            metric: 20,
                            metric_type: Some(2),
                            forwarding: Some(IpAddr::V4(ip("203.0.113.4"))),
                            tag: Some(0),
                            p_bit: false
                        }
                    );
                    let c = calc(&completed, "r1", "203.0.113.1");
                    assert_eq!(route(&c, "198.51.100.128/25").1, 20);
                    assert_eq!(route(&c, "192.0.2.4/30").1, 20);
                    assert!(!c.gaps.iter().any(|g| g.reach == GapReach::External));
                }
            },
        ),
        ("r5 translator gap", &|| {
            let d5 = db(&built, "r5", Version::V2);
            let translator = |g: &rsim_routing::ospf::Gap| {
                g.lsa_type == LsaType::External
                    && g.reach == GapReach::External
                    && g.detail.contains("the NSSA translator of area")
            };
            assert!(d5.gaps.iter().any(translator), "{:#?}", d5.gaps);
            assert!(!d5.own_gaps.iter().any(translator), "{:#?}", d5.own_gaps);
            let c = compute(d5, ip("203.0.113.5"), &OspfProfile::of(Platform::Iosxe));
            assert!(c.gaps.iter().any(translator), "{:#?}", c.gaps);
            assert!(c.absent_gap(pfx("198.51.100.128/25")).is_some());
        }),
    ]);
}

#[test]
fn a_left_out_process_with_no_neighbour_is_a_gap_of_its_prefixes_in_its_areas_and_of_the_as() {
    let mut rs = chain(AreaType::Normal, false);
    let r4 = &mut rs[3].1;
    r4.config.processes[0].interfaces[0].address = None;
    r4.config.processes[0].redistribute = vec![
        redistribute(Source::Connected, None, None),
        redistribute(Source::Bgp, None, None),
    ];
    r4.connected
        .insert("default".to_string(), vec![pfx("198.51.100.128/25")]);
    let built = twin(rs.clone());
    assert!(kinds(&built, "r4").contains(&"ospf-no-address".to_string()));
    let d3 = db(&built, "r3", Version::V2);
    assert!(d3.gaps.iter().any(|g| g.lsa_type == LsaType::Router
        && g.lsid == ip("203.0.113.4")
        && g.area == Some(AREA2)
        && g.reach == GapReach::Prefixes(vec![pfx("198.51.100.128/25"), pfx("203.0.113.4/32")])));
    let d1 = db(&built, "r1", Version::V2);
    assert!(d1.gaps.iter().any(|g| g.lsa_type == LsaType::Summary
        && g.area == Some(AREA1)
        && matches!(&g.reach, GapReach::Prefixes(x) if x.contains(&pfx("203.0.113.4/32")))));
    assert!(d1.gaps.iter().any(|g| g.lsa_type == LsaType::External
        && g.lsid == ip("203.0.113.4")
        && g.reach == GapReach::External));
    let c = calc(&built, "r1", "203.0.113.1");
    assert!(c.absent_gap(pfx("203.0.113.4/32")).is_some());

    assert_eq!(
        route(&calc(&built, "r2", "203.0.113.2"), "203.0.113.1/32").1,
        11
    );
    for inventory in [false, true] {
        let mut fixed = rs.clone();
        fixed[3].1.config.processes[0].interfaces[0].address =
            Some((IpAddr::V4(ip("192.0.2.10")), 30));
        if inventory {
            fixed[3].1.bgp.insert("default".into(), Default::default());
        }
        let b = twin(fixed);
        let c = calc(&b, "r1", "203.0.113.1");
        assert_eq!(route(&c, "203.0.113.4/32").1, 31);
        assert_eq!(
            c.gaps
                .iter()
                .any(|g| g.reach == GapReach::External && g.lsid == ip("203.0.113.4")),
            !inventory
        );
        assert_eq!(
            c.route(pfx("198.51.100.128/25")).unwrap().unknown.is_none(),
            inventory
        );
        assert!(
            !db(&b, "r3", Version::V2)
                .gaps
                .iter()
                .any(|g| g.lsa_type == LsaType::Router && g.lsid == ip("203.0.113.4"))
        );
    }
}

#[test]
fn an_frr_area_border_router_gives_a_default_summary_into_each_nssa() {
    for platform in [
        Platform::FrrTraditional,
        Platform::FrrDatacenter,
        Platform::Iosxe,
    ] {
        for kind in [AreaType::Nssa, AreaType::Stub] {
            for no_summary in [false, true] {
                let mut routers = chain(kind, no_summary);
                routers[2].1.platform = platform;
                let built = twin(routers);
                let d4 = db(&built, "r4", Version::V2);
                let lsas = summaries(d4, "203.0.113.3");
                let routes = calc(&built, "r4", "203.0.113.4");
                let default = pfx("0.0.0.0/0");
                if platform == Platform::Iosxe && kind == AreaType::Nssa && !no_summary {
                    assert!(!lsas.contains_key(&default));
                    assert!(routes.route(default).is_none());
                } else {
                    assert_eq!(lsas.get(&default), Some(&7), "{platform:?} {kind:?}");
                    assert_eq!(
                        route(&routes, "0.0.0.0/0"),
                        (PathType::InterArea, 17, vec!["192.0.2.9 on eth0".into()])
                    );
                }
                assert_eq!(lsas.contains_key(&pfx("203.0.113.1/32")), !no_summary);
                assert!(find(d4, LsaType::NssaExternal, "203.0.113.3").is_empty());
            }
        }
    }
}

#[test]
fn frr_originates_and_translates_a_type_seven_default_from_inside_an_nssa() {
    for platform in [Platform::FrrTraditional, Platform::FrrDatacenter] {
        let mut routers = chain(AreaType::Nssa, false);
        routers[2].1.platform = platform;
        routers[3].1.platform = platform;
        let inside = &mut routers[3].1.config.processes[0];
        inside.interfaces.retain(|f| !f.loopback);
        inside.default_originate = Some(DefaultOriginate {
            always: true,
            metric: Some(5),
            metric_type: Some(2),
            route_map: None,
            span: SourceSpan::line("default", 1),
        });
        let built = twin(routers);
        let d3 = db(&built, "r3", Version::V2);
        let d2 = db(&built, "r2", Version::V2);
        for (database, kind, speaker, bit) in [
            (d3, LsaType::NssaExternal, "203.0.113.4", true),
            (d2, LsaType::External, "203.0.113.3", false),
        ] {
            let lsas = find(database, kind, speaker);
            assert_eq!(lsas.len(), 1);
            assert!(
                matches!(lsas[0].body,
                    Body::External { prefix, p_bit, forwarding: Some(fa), metric: 5, .. }
                    if prefix == pfx("0.0.0.0/0") && p_bit == bit && fa == IpAddr::V4(ip("192.0.2.10"))
                ),
                "{lsas:?}"
            );
        }
        assert_eq!(
            route(&calc(&built, "r2", "203.0.113.2"), "0.0.0.0/0"),
            (PathType::External2, 5, vec!["192.0.2.6 on eth1".into()])
        );
    }
}

#[test]
fn the_nssa_default_route_is_not_translated() {
    let mut rs = asbr_routers(AreaType::Nssa);
    rs[3].1.config.processes[0].default_originate = Some(DefaultOriginate {
        always: true,
        metric: Some(1),
        metric_type: None,
        route_map: None,
        span: SourceSpan::line("default", 1),
    });
    let built = twin(rs);
    let d4 = db(&built, "r4", Version::V2);
    crate::cases::run(&[
        ("the_nssa_default_route_is_not_translated", &|| {
            assert_export(d4, LsaType::NssaExternal, "203.0.113.4", "0.0.0.0/0", 1, 2);
            let d1 = db(&built, "r1", Version::V2);
            assert!(d1.iter_lsas().all(
                |l| !matches!(l.body, Body::External { prefix, .. } if prefix == pfx("0.0.0.0/0"))
            ));
            let c = calc(&built, "r1", "203.0.113.1");
            assert!(c.route(pfx("0.0.0.0/0")).is_none());
            assert!(c.absent_gap(pfx("0.0.0.0/0")).is_none());
            assert!(c.absent_gap(pfx("203.0.113.128/25")).is_some());
            let d3 = db(&built, "r3", Version::V2);
            assert!(d3.gaps.iter().all(|g| !matches!(&g.reach,
        GapReach::Prefixes(x) if x.contains(&pfx("0.0.0.0/0")))));
        }),
        ("default P bit and forwarding address", &|| {
            let default: Vec<Body> = find(d4, LsaType::NssaExternal, "203.0.113.4")
        .into_iter()
        .filter(|l| matches!(l.body, Body::External { prefix, .. } if prefix == pfx("0.0.0.0/0")))
        .map(|l| l.body.clone())
        .collect();
            assert_eq!(default.len(), 1);
            assert!(
                matches!(
                    default[0],
                    Body::External {
                        p_bit: false,
                        forwarding: None,
                        ..
                    }
                ),
                "{default:#?}"
            );
        }),
    ]);
}

#[test]
fn an_nssa_border_router_gives_the_gateway_on_an_nssa_segment_as_forwarding_address_or_a_gap() {
    let mut rs = chain(AreaType::Nssa, false);
    rs[2].1.config.processes[0].interfaces[1] = lan("eth1", AREA2, "192.0.2.9/29");
    rs[3].1.config.processes[0].interfaces[0] = lan("eth0", AREA2, "192.0.2.10/29");
    let r3 = &mut rs[2].1;
    r3.config.processes[0].redistribute = vec![redistribute(Source::Static, None, None)];
    r3.statics
        .insert("default".to_string(), vec![pfx("198.51.100.0/24")]);
    r3.static_gateways.insert(
        "default".to_string(),
        BTreeMap::from([(
            pfx("198.51.100.0/24"),
            BTreeSet::from([IpAddr::V4(ip("192.0.2.11"))]),
        )]),
    );
    let built = twin(rs);
    let d4 = db(&built, "r4", Version::V2);
    let fa: Vec<Option<IpAddr>> = find(d4, LsaType::NssaExternal, "203.0.113.3")
        .into_iter()
        .filter_map(|l| match l.body {
            Body::External {
                prefix, forwarding, ..
            } if prefix == pfx("198.51.100.0/24") => Some(forwarding),
            _ => None,
        })
        .collect();
    assert_eq!(fa, [None]);
    let [gap] = d4.gaps.as_slice() else {
        panic!("{:?}", d4.gaps)
    };
    assert_eq!(
        (gap.lsa_type, gap.area, gap.lsid, &gap.reach),
        (
            LsaType::NssaExternal,
            Some(AREA2),
            ip("203.0.113.3"),
            &GapReach::Prefixes(vec![pfx("198.51.100.0/24")])
        )
    );
    assert!(gap.detail.contains("gateway") && gap.detail.contains("forwarding addresses"));
    let c = compute(d4, ip("203.0.113.4"), &OspfProfile::of(Platform::Iosxe));
    let r = c.route(pfx("198.51.100.0/24")).unwrap();
    assert!(r.unknown.as_ref().is_some_and(|x| x.contains("gateway")));
    assert_eq!(route(&c, "203.0.113.1/32").1, 31);
}

#[test]
fn the_nssa_forwarding_address_is_the_one_loopback_else_the_one_interface_of_the_area() {
    let make = |platform: Platform, loopback: bool, passive: bool| {
        let mut rs = asbr_routers(AreaType::Nssa);
        rs[2].1.config.processes[0].interfaces[1] = p2p("eth1", AREA2, "203.0.113.65/30");
        let mut ifs = vec![p2p("eth0", AREA2, "203.0.113.66/30")];
        if passive {
            let mut p = p2p("eth1", AREA2, "192.0.2.13/30");
            p.passive = true;
            ifs.push(p);
        }
        if loopback {
            ifs.push(lo(AREA2, "203.0.113.4/32"));
        }
        rs[3].1.config.processes[0].interfaces = ifs;
        rs[3].1.platform = platform;
        rs[3]
            .1
            .collected
            .entry(("default".to_string(), Version::V2, "1".to_string()))
            .or_default()
            .costs
            .insert("lo0".to_string(), 1);
        let built = twin(rs);
        let d = db(&built, "r4", Version::V2);
        let eligible = if platform == Platform::FrrTraditional {
            !loopback && !passive
        } else {
            loopback || !passive
        };
        let entries = find(d, LsaType::NssaExternal, "203.0.113.4");
        let mut offered = vec![pfx("192.0.2.8/30"), pfx("198.51.100.128/25")];
        if !loopback {
            offered.push(pfx("203.0.113.4/32"));
        }
        offered.push(pfx("203.0.113.128/25"));
        if eligible {
            assert_export(
                d,
                LsaType::NssaExternal,
                "203.0.113.4",
                "192.0.2.8/30",
                20,
                2,
            );
            if !loopback {
                assert_export(
                    d,
                    LsaType::NssaExternal,
                    "203.0.113.4",
                    "203.0.113.4/32",
                    20,
                    2,
                );
            }
            assert_eq!(entries.len(), offered.len(), "{platform:?} {entries:?}");
            assert_export(
                d,
                LsaType::NssaExternal,
                "203.0.113.4",
                "198.51.100.128/25",
                20,
                2,
            );
            assert_export(
                d,
                LsaType::NssaExternal,
                "203.0.113.4",
                "203.0.113.128/25",
                50,
                1,
            );
            assert!(entries.iter().all(|l| matches!(
                l.body,
                Body::External {
                    p_bit: true,
                    forwarding: Some(_),
                    ..
                }
            )));
        } else {
            assert!(entries.is_empty());
            assert!(
                d.own_gaps
                    .iter()
                    .any(|g| g.lsa_type == LsaType::NssaExternal
                        && matches!(&g.reach,GapReach::Prefixes(ps) if *ps==offered)),
                "{:?}",
                d.own_gaps
            );
        }
        (
            forwarding_addresses(db(&built, "r4", Version::V2), "203.0.113.4"),
            kinds(&built, "r4").contains(&"ospf-nssa-no-forwarding-address".to_string()),
        )
    };
    let one = |a: &str| (BTreeSet::from([IpAddr::V4(ip(a))]), false);
    let none = (BTreeSet::new(), true);
    for platform in [Platform::Iosxe, Platform::Iosxr, Platform::Nxos] {
        assert_eq!(
            make(platform, false, false),
            one("203.0.113.66"),
            "{platform:?}"
        );
        assert_eq!(make(platform, false, true), none, "{platform:?}");
        assert_eq!(
            make(platform, true, true),
            one("203.0.113.4"),
            "{platform:?}"
        );
    }
    assert_eq!(
        make(Platform::FrrTraditional, false, false),
        one("203.0.113.66")
    );
    assert_eq!(make(Platform::FrrTraditional, true, false), none);

    // A disconnected ASBR cannot advertise even an uncertain external.
    let mut rs = asbr_routers(AreaType::Nssa);
    let p = &mut rs[3].1.config.processes[0];
    for f in &mut p.interfaces {
        f.address = None;
        f.passive = true;
    }
    p.redistribute[1].route_map = Some("ONLY".to_string());
    let built = twin(rs);
    assert!(kinds(&built, "r4").contains(&"ospf-nssa-no-forwarding-address".to_string()));

    let d3 = db(&built, "r3", Version::V2);
    assert!(find(d3, LsaType::NssaExternal, "203.0.113.4").is_empty());
    assert!(
        !d3.gaps
            .iter()
            .any(|g| g.lsa_type == LsaType::NssaExternal && g.lsid == ip("203.0.113.4"))
    );
    let remote = calc(&built, "r1", "203.0.113.1");
    for prefix in ["198.51.100.128/25", "203.0.113.128/25"] {
        assert!(remote.route(pfx(prefix)).is_none());
        assert!(remote.absent_gap(pfx(prefix)).is_none());
    }
    // Keep an eligible point-to-point adjacency and introduce a second
    // possible address. The loopback later removes just this ambiguity.
    let mut rs = asbr_routers(AreaType::Nssa);
    rs[2].1.config.processes[0].interfaces[1] = p2p("eth1", AREA2, "203.0.113.65/30");
    let r4 = &mut rs[3].1;
    r4.platform = Platform::Iosxe;
    let mut passive = p2p("eth1", AREA2, "192.0.2.13/30");
    passive.passive = true;
    let p = &mut r4.config.processes[0];
    p.interfaces = vec![p2p("eth0", AREA2, "203.0.113.66/30"), passive];
    p.redistribute[1].route_map = Some("ONLY".to_string());
    let built = twin(rs.clone());
    let d3 = db(&built, "r3", Version::V2);
    assert!(d3.gaps.iter().any(|g| g.lsa_type == LsaType::NssaExternal
        && g.lsid == ip("203.0.113.4")
        && matches!(&g.reach, GapReach::Prefixes(x) if x.contains(&pfx("198.51.100.128/25")))));
    assert!(d3.gaps.iter().any(|g| g.lsa_type == LsaType::NssaExternal
        && g.lsid == ip("203.0.113.4")
        && g.reach == GapReach::Prefixes(vec![pfx("203.0.113.128/25")])));
    let c = calc(&built, "r1", "203.0.113.1");
    assert!(c.absent_gap(pfx("198.51.100.128/25")).is_some());
    assert!(c.absent_gap(pfx("203.0.113.128/25")).is_some());

    let unaffected = pfx("203.0.113.65/32");
    assert!(c.absent_gap(unaffected).is_none());
    let r4 = &mut rs[3].1;
    r4.config.processes[0]
        .interfaces
        .push(lo(AREA2, "203.0.113.4/32"));
    r4.collected
        .entry(("default".into(), Version::V2, "1".into()))
        .or_default()
        .costs
        .insert("lo0".into(), 1);
    let restored = twin(rs);
    let observed = db(&restored, "r3", Version::V2);
    assert_eq!(
        forwarding_addresses(observed, "203.0.113.4"),
        one("203.0.113.4").0
    );
    let healthy = calc(&restored, "r1", "203.0.113.1");
    assert!(healthy.route(pfx("198.51.100.128/25")).is_some());
    assert!(healthy.absent_gap(pfx("203.0.113.128/25")).is_some());
    assert!(healthy.absent_gap(unaffected).is_none());
}

#[test]
fn a_loopback_in_the_backbone_makes_an_area_border_router_that_announces_its_intra_area_routes() {
    let active = p2p("eth0", BACKBONE, "192.0.2.2/30");
    let mut passive = active.clone();
    passive.passive = true;
    let mut down = active.clone();
    down.up = false;
    let loopback = lo(BACKBONE, "203.0.113.1/32");
    for platform in [Platform::FrrTraditional, Platform::FrrDatacenter] {
        let speaker =
            |id, interfaces| router(platform, vec![process(Version::V2, Some(id), interfaces)]);
        for (backbone, neighbor, attached) in [
            (loopback.clone(), false, true),
            (passive.clone(), false, true),
            (active.clone(), false, true),
            (active.clone(), true, true),
            (down.clone(), false, false),
        ] {
            let mut routers = vec![
                (
                    "x",
                    speaker(
                        "203.0.113.1",
                        vec![
                            backbone.clone(),
                            p2p("eth1", AREA1, "192.0.2.5/30"),
                            p2p("eth2", AREA2, "192.0.2.9/30"),
                        ],
                    ),
                ),
                (
                    "i1",
                    speaker("203.0.113.3", vec![p2p("eth0", AREA1, "192.0.2.6/30")]),
                ),
                (
                    "i2",
                    speaker(
                        "203.0.113.4",
                        vec![
                            p2p("eth0", AREA2, "192.0.2.10/30"),
                            lo(AREA2, "198.51.100.2/32"),
                        ],
                    ),
                ),
            ];
            if neighbor {
                routers.push((
                    "b",
                    speaker("203.0.113.2", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]),
                ));
            }
            let built = twin(routers);
            let receiver = db(&built, "i1", Version::V2);
            let advertised = summaries(receiver, "203.0.113.1");
            let routes = compute(receiver, ip("203.0.113.3"), &OspfProfile::of(platform));
            let destination = "198.51.100.2/32";
            if attached {
                assert_eq!(advertised.get(&pfx(destination)), Some(&11), "{backbone:?}");
                assert_eq!(
                    route(&routes, destination),
                    (PathType::InterArea, 21, vec!["192.0.2.5 on eth0".into()])
                );
                if backbone.loopback {
                    assert_eq!(advertised.get(&pfx("203.0.113.1/32")), Some(&1));
                    assert_eq!(route(&routes, "203.0.113.1/32").1, 11);
                }
            } else {
                assert!(advertised.is_empty());
                assert!(routes.route(pfx(destination)).is_none());
            }
        }
    }
}

#[test]
fn loopback_in_backbone_without_adjacency_does_not_make_an_abr_or_nssa_translator() {
    let mut r1 = process(
        Version::V2,
        Some("203.0.113.1"),
        vec![
            lo(BACKBONE, "203.0.113.1/32"),
            p2p("eth0", AREA1, "192.0.2.1/30"),
        ],
    );
    r1.areas.get_mut(&AREA1).unwrap().kind = AreaType::Nssa;
    let mut r2 = process(
        Version::V2,
        Some("203.0.113.2"),
        vec![
            p2p("eth0", AREA1, "192.0.2.2/30"),
            lo(AREA1, "203.0.113.2/32"),
        ],
    );
    r2.areas.get_mut(&AREA1).unwrap().kind = AreaType::Nssa;
    r2.redistribute = vec![redistribute(Source::Connected, None, None)];
    let mut r2_in = router(Platform::Iosxe, vec![r2]);
    r2_in
        .connected
        .insert("default".into(), vec![pfx("198.51.100.0/24")]);
    let built = twin(vec![
        ("r1", router(Platform::Iosxe, vec![r1.clone()])),
        ("r2", r2_in.clone()),
    ]);
    let d1 = db(&built, "r1", Version::V2);
    assert!(find(d1, LsaType::Summary, "203.0.113.1").is_empty());
    assert!(find(d1, LsaType::External, "203.0.113.1").is_empty());

    assert_eq!(peer_ids(d1), [ip("203.0.113.2")]);
    assert_export(
        d1,
        LsaType::NssaExternal,
        "203.0.113.2",
        "198.51.100.0/24",
        20,
        2,
    );
    r1.interfaces.push(p2p("eth1", BACKBONE, "192.0.2.5/30"));
    let repaired = twin(vec![
        ("r1", router(Platform::Iosxe, vec![r1])),
        ("r2", r2_in),
        (
            "r3",
            v2("203.0.113.3", vec![p2p("eth0", BACKBONE, "192.0.2.6/30")]),
        ),
    ]);
    let d = db(&repaired, "r3", Version::V2);
    assert_export(
        d,
        LsaType::External,
        "203.0.113.1",
        "198.51.100.0/24",
        20,
        2,
    );
    assert_eq!(
        route(&calc(&repaired, "r3", "203.0.113.3"), "198.51.100.0/24").1,
        20
    );
}

#[test]
fn secondary_subnets_appear_in_abr_summaries_and_externals_own_with_validation() {
    let mut r1_eth1 = p2p("eth1", AREA1, "192.0.2.5/30");
    r1_eth1.secondaries = vec![
        (IpAddr::V4(ip("198.51.100.1")), 24),
        (IpAddr::V4(ip("198.51.100.2")), 33),
        (IpAddr::V6("fe80::1".parse().unwrap()), 64),
    ];
    let mut r1_proc = process(
        Version::V2,
        Some("203.0.113.1"),
        vec![p2p("eth0", BACKBONE, "192.0.2.1/30"), r1_eth1],
    );
    r1_proc.redistribute = vec![redistribute(Source::Connected, None, None)];
    let mut r1 = router(Platform::Iosxe, vec![r1_proc]);
    r1.connected.insert(
        "default".into(),
        vec![pfx("198.51.100.0/24"), pfx("198.51.100.128/25")],
    );
    let r0 = v2("203.0.113.10", vec![p2p("eth0", BACKBONE, "192.0.2.2/30")]);
    let r2 = v2("203.0.113.2", vec![p2p("eth0", AREA1, "192.0.2.6/30")]);
    let built = twin(vec![
        ("r0", r0.clone()),
        ("r1", r1.clone()),
        ("r2", r2.clone()),
    ]);
    let d0 = db(&built, "r0", Version::V2);
    assert!(find(d0, LsaType::Summary, "203.0.113.1").iter().any(|l| {
        matches!(l.body, Body::Summary { prefix, .. } if prefix == pfx("198.51.100.0/24"))
    }));
    let ext_prefixes: Vec<Prefix> = find(d0, LsaType::External, "203.0.113.1")
        .into_iter()
        .filter_map(|l| match l.body {
            Body::External { prefix, .. } => Some(prefix),
            _ => None,
        })
        .collect();
    assert!(!ext_prefixes.contains(&pfx("198.51.100.0/24")));
    assert!(ext_prefixes.contains(&pfx("198.51.100.128/25")));

    assert_eq!(ext_prefixes, [pfx("198.51.100.128/25")]);
    r1.config.processes[0].interfaces[1].secondaries.truncate(1);
    let clean = twin(vec![("r0", r0), ("r1", r1), ("r2", r2)]);
    for dev in ["r0", "r1", "r2"] {
        let d = db(&built, dev, Version::V2);
        let e = db(&clean, dev, Version::V2);
        assert_eq!(
            d.iter_lsas().collect::<Vec<_>>(),
            e.iter_lsas().collect::<Vec<_>>(),
            "{dev}"
        );
    }
}

#[test]
fn appendix_e_assigns_longest_prefix_first_without_collision() {
    let mut r = v2("203.0.113.1", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]);
    r.config.processes[0].redistribute = vec![redistribute(Source::Static, None, None)];
    r.statics.insert(
        "default".to_string(),
        vec![pfx("10.0.0.0/16"), pfx("10.0.0.0/24"), pfx("10.0.0.255/32")],
    );
    let built = twin(vec![("r1", r)]);
    assert!(!kinds(&built, "r1").contains(&"ospf-lsid-collision".to_string()));
    let ids: Vec<(Ipv4Addr, Prefix)> = find(
        db(&built, "r1", Version::V2),
        LsaType::External,
        "203.0.113.1",
    )
    .into_iter()
    .filter_map(|l| match l.body {
        Body::External { prefix, .. } => Some((l.lsid, prefix)),
        _ => None,
    })
    .collect();
    assert_eq!(
        ids,
        vec![
            (ip("10.0.0.0"), pfx("10.0.0.0/24")),
            (ip("10.0.0.255"), pfx("10.0.0.255/32")),
            (ip("10.0.255.255"), pfx("10.0.0.0/16")),
        ]
    );
}

/// The built database of 1 router of `platform` with the interface `iface`
/// that redistributes the static route 198.51.100.0/24 through 192.0.2.2.
fn with_static_gateway(platform: Platform, iface: OspfInterface) -> Database {
    let mut r = router(
        platform,
        vec![process(Version::V2, Some("203.0.113.1"), vec![iface])],
    );
    r.config.processes[0].redistribute = vec![redistribute(Source::Static, None, None)];
    r.statics
        .insert("default".to_string(), vec![pfx("198.51.100.0/24")]);
    r.static_gateways.insert(
        "default".to_string(),
        BTreeMap::from([(
            pfx("198.51.100.0/24"),
            BTreeSet::from([IpAddr::V4(ip("192.0.2.2"))]),
        )]),
    );
    let built = twin(vec![("r1", r)]);
    db(&built, "r1", Version::V2).clone()
}

/// The forwarding address of each AS-external LSA of `d`.
fn forwarding(d: &Database) -> Vec<(Prefix, Option<IpAddr>)> {
    find(d, LsaType::External, "203.0.113.1")
        .into_iter()
        .filter_map(|l| match l.body {
            Body::External {
                prefix, forwarding, ..
            } => Some((prefix, forwarding)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_static_route_with_a_gateway_on_a_broadcast_ospf_network_of_ios_xe_has_the_gateway_as_forwarding_address()
 {
    crate::cases::check!(
    a_static_route_with_a_gateway_on_a_broadcast_ospf_network_of_ios_xe_has_the_gateway_as_forwarding_address_case,
    a_static_route_with_a_gateway_on_a_point_to_point_ospf_link_of_ios_xe_has_no_forwarding_address,
    a_static_route_with_a_gateway_on_an_ospf_network_of_nx_os_has_no_forwarding_address,
    );
}

fn a_static_route_with_a_gateway_on_a_broadcast_ospf_network_of_ios_xe_has_the_gateway_as_forwarding_address_case()
 {
    let d = with_static_gateway(Platform::Iosxe, lan("eth0", BACKBONE, "192.0.2.1/24"));
    assert_eq!(
        forwarding(&d),
        [(pfx("198.51.100.0/24"), Some(IpAddr::V4(ip("192.0.2.2"))))]
    );
}

fn a_static_route_with_a_gateway_on_a_point_to_point_ospf_link_of_ios_xe_has_no_forwarding_address()
{
    let d = with_static_gateway(Platform::Iosxe, p2p("eth0", BACKBONE, "192.0.2.1/30"));
    assert_eq!(forwarding(&d), [(pfx("198.51.100.0/24"), None)]);
}

fn a_static_route_with_a_gateway_on_an_ospf_network_of_nx_os_has_no_forwarding_address() {
    let d = with_static_gateway(Platform::Nxos, lan("eth0", BACKBONE, "192.0.2.1/24"));
    assert_eq!(forwarding(&d), [(pfx("198.51.100.0/24"), None)]);
    assert!(d.own_gaps.is_empty(), "{:#?}", d.own_gaps);
}

#[test]
fn default_route_is_keyed_by_vrf_and_version() {
    let mut p3 = process(
        Version::V3,
        Some("203.0.113.1"),
        vec![p2p("eth0", BACKBONE, "2001:db8:1::1/64")],
    );
    p3.default_originate = Some(DefaultOriginate {
        always: false,
        metric: None,
        metric_type: None,
        route_map: None,
        span: SourceSpan::line("default", 1),
    });
    let mut r = router(Platform::Iosxe, vec![p3]);
    r.default_route.insert(("default".into(), Version::V2));
    r.link_local
        .insert("eth0".into(), "fe80::1".parse().unwrap());
    let peer = v3_router(
        "203.0.113.2",
        vec![p2p("eth0", BACKBONE, "2001:db8:1::2/64")],
        &[("eth0", "fe80::2")],
    );
    let built = twin(vec![("r1", r.clone()), ("r2", peer.clone())]);
    assert!(
        find(
            db(&built, "r1", Version::V3),
            LsaType::External,
            "203.0.113.1"
        )
        .is_empty()
    );

    assert_eq!(peer_ids(db(&built, "r1", Version::V3)), [ip("203.0.113.2")]);
    r.default_route.insert(("default".into(), Version::V3));
    let built = twin(vec![("r1", r), ("r2", peer)]);
    let d = db(&built, "r2", Version::V3);
    assert_export(d, LsaType::External, "203.0.113.1", "::/0", 1, 2);
    let c = compute(d, ip("203.0.113.2"), &OspfProfile::of(Platform::Iosxe));
    assert_eq!(route(&c, "::/0").1, 1);
}

#[test]
fn translate_nssa_inspects_all_tied_type7_lsas() {
    let mut rs = asbr_routers(AreaType::Nssa);
    rs[2].1.config.processes[0].router_id = Some(ip("203.0.113.9"));
    rs[1].1.config.processes[0]
        .interfaces
        .push(p2p("eth2", BACKBONE, "192.0.2.13/30"));
    let mut r3_eth2 = p2p("eth2", AREA2, "192.0.2.17/30");
    r3_eth2.cost = Some(11);
    rs[2].1.config.processes[0].interfaces.push(r3_eth2);
    let mut r5 = process(
        Version::V2,
        Some("203.0.113.5"),
        vec![
            p2p("eth0", BACKBONE, "192.0.2.14/30"),
            p2p("eth1", AREA2, "192.0.2.18/30"),
        ],
    );
    r5.areas.get_mut(&AREA2).unwrap().kind = AreaType::Nssa;
    r5.redistribute = vec![redistribute(Source::Connected, None, None)];
    let mut r5_in = router(Platform::Iosxe, vec![r5]);
    r5_in
        .connected
        .insert("default".into(), vec![pfx("198.51.100.128/25")]);
    rs.push(("r5", r5_in));
    let built = twin(rs.clone());
    let d1 = db(&built, "r1", Version::V2);
    assert!(d1.gaps.iter().any(|g| {
        g.lsa_type == LsaType::External
            && g.lsid == ip("203.0.113.9")
            && matches!(&g.reach, GapReach::Prefixes(p) if p.contains(&pfx("198.51.100.128/25")))
    }));

    let d = db(&built, "r3", Version::V2);
    for speaker in ["203.0.113.4", "203.0.113.5"] {
        assert_export(
            d,
            LsaType::NssaExternal,
            speaker,
            "198.51.100.128/25",
            20,
            2,
        );
    }
    let g = d1
        .gaps
        .iter()
        .find(|g| g.lsa_type == LsaType::External && g.lsid == ip("203.0.113.9"))
        .unwrap();
    assert_eq!(
        g.reach,
        GapReach::Prefixes(vec![pfx("198.51.100.128/25"), pfx("203.0.113.128/25")])
    );
    assert!(g.detail.contains("translation"));
    rs[4].1.connected.clear();
    let b = twin(rs);
    let d = db(&b, "r1", Version::V2);
    assert_export(
        d,
        LsaType::External,
        "203.0.113.9",
        "198.51.100.128/25",
        20,
        2,
    );
    assert!(find(d, LsaType::External, "203.0.113.5").is_empty());
    assert_eq!(
        route(&calc(&b, "r1", "203.0.113.1"), "198.51.100.128/25").1,
        20
    );
}

/// 2 routers with a point-to-point adjacency in 192.0.2.0/30 when `linked`,
/// and in 2 subnets otherwise, where r1 has the collected neighbours `seen`.
fn neighbour_pair(linked: bool, seen: &[&str]) -> Built {
    let far = if linked {
        "192.0.2.2/30"
    } else {
        "192.0.2.6/30"
    };
    let mut r1 = router(
        Platform::Iosxe,
        vec![process(
            Version::V2,
            Some("203.0.113.1"),
            vec![p2p("eth0", BACKBONE, "192.0.2.1/30")],
        )],
    );
    r1.neighbors.insert(
        ("default".to_string(), Version::V2, "1".to_string()),
        seen.iter().map(|s| s.parse().unwrap()).collect(),
    );
    let r2 = router(
        Platform::Iosxe,
        vec![process(
            Version::V2,
            Some("203.0.113.2"),
            vec![p2p("eth0", BACKBONE, far)],
        )],
    );
    twin(vec![
        ("r1", r1),
        ("r2", r2),
        (
            "r3",
            v2(
                "203.0.113.3",
                vec![
                    p2p("eth0", BACKBONE, "192.0.2.9/30"),
                    lo(BACKBONE, "203.0.113.3/32"),
                ],
            ),
        ),
    ])
}

#[test]
fn an_adjacency_that_the_collected_neighbours_do_not_hold_leaves_out_both_processes() {
    crate::cases::check!(
        an_adjacency_that_the_collected_neighbours_do_not_hold_leaves_out_both_processes_case,
        a_collected_neighbour_with_no_adjacency_in_the_twin_leaves_out_both_processes,
    );
}

fn an_adjacency_that_the_collected_neighbours_do_not_hold_leaves_out_both_processes_case() {
    let ok = neighbour_pair(true, &["203.0.113.2"]);
    assert!(ok.contradicted.is_empty());
    assert!(!db(&ok, "r1", Version::V2).is_empty_lsas());
    let built = neighbour_pair(true, &[]);
    assert_eq!(built.contradicted.len(), 2);
    assert!(db(&built, "r1", Version::V2).is_empty_lsas());
    assert!(db(&built, "r2", Version::V2).is_empty_lsas());
    assert!(kinds(&built, "r1").contains(&"ospf-adjacency-contradicted".to_string()));
}

fn a_collected_neighbour_with_no_adjacency_in_the_twin_leaves_out_both_processes() {
    assert!(neighbour_pair(false, &[]).contradicted.is_empty());
    let built = neighbour_pair(false, &["203.0.113.2"]);
    assert_eq!(built.contradicted.len(), 2);
    assert!(db(&built, "r2", Version::V2).is_empty_lsas());

    let keys = ["r1", "r2"].map(|s| {
        (
            s.to_string(),
            "default".to_string(),
            Version::V2,
            "1".to_string(),
        )
    });
    assert_eq!(built.contradicted, BTreeSet::from(keys));
    assert!(db(&built, "r1", Version::V2).is_empty_lsas());
    let d = db(&built, "r3", Version::V2);
    assert!(router_links(d, BACKBONE, "203.0.113.3").contains(&v2_link(
        LinkKind::Stub,
        "203.0.113.3",
        "255.255.255.255",
        1
    )));
    assert!(!kinds(&built, "r3").contains(&"ospf-adjacency-contradicted".to_string()));
}

#[test]
fn a_route_behind_a_router_with_an_interface_of_no_known_cost_is_unknown() {
    let mut a = p2p("eth0", BACKBONE, "192.0.2.1/30");
    a.cost = None;
    let r1 = process(
        Version::V2,
        Some("203.0.113.1"),
        vec![a, p2p("eth1", BACKBONE, "192.0.2.5/30")],
    );
    let r2 = process(
        Version::V2,
        Some("203.0.113.2"),
        vec![p2p("eth0", BACKBONE, "192.0.2.2/30")],
    );
    let r3 = process(
        Version::V2,
        Some("203.0.113.3"),
        vec![
            p2p("eth0", BACKBONE, "192.0.2.6/30"),
            lo(BACKBONE, "203.0.113.3/32"),
        ],
    );
    let built = twin(vec![
        ("r1", router(Platform::Iosxe, vec![r1])),
        ("r2", router(Platform::Iosxe, vec![r2])),
        ("r3", router(Platform::Iosxe, vec![r3])),
    ]);
    let c = calc(&built, "r2", "203.0.113.2");
    let p = pfx("203.0.113.3/32");
    assert!(
        c.route(p)
            .map_or(c.absent_gap(p).is_some(), |r| r.unknown.is_some()),
        "{:#?}",
        c.routes
    );

    assert_competing_costs();
}

// R2 has a direct link to R3 at cost 30. The cost of the other
// path depends on the outgoing R1-to-R3 interface.
fn assert_competing_costs() {
    for (speed, expected) in [
        (None, None),
        (Some(10000), Some((21, "192.0.2.1 on eth0"))),
        (Some(2500), Some((31, "192.0.2.10 on direct"))),
    ] {
        let mut b = p2p("eth1", BACKBONE, "192.0.2.5/30");
        b.cost = None;
        b.bandwidth_kbps = speed;
        let mut direct = p2p("direct", BACKBONE, "192.0.2.9/30");
        direct.cost = Some(30);
        let built = twin(vec![
            (
                "r1",
                v2(
                    "203.0.113.1",
                    vec![p2p("eth0", BACKBONE, "192.0.2.1/30"), b],
                ),
            ),
            (
                "r2",
                v2(
                    "203.0.113.2",
                    vec![p2p("eth0", BACKBONE, "192.0.2.2/30"), direct],
                ),
            ),
            (
                "r3",
                v2(
                    "203.0.113.3",
                    vec![
                        p2p("eth0", BACKBONE, "192.0.2.6/30"),
                        p2p("direct", BACKBONE, "192.0.2.10/30"),
                        lo(BACKBONE, "203.0.113.3/32"),
                    ],
                ),
            ),
        ]);
        let c = calc(&built, "r2", "203.0.113.2");
        if let Some((cost, hop)) = expected {
            assert!(c.gaps.is_empty(), "{:?}", c.gaps);
            assert_eq!(
                route(&c, "203.0.113.3/32"),
                (PathType::IntraArea, cost, vec![hop.into()])
            );
        } else {
            assert_eq!(kinds(&built, "r1"), ["ospf-cost-unknown"]);
            let r = c.route(pfx("203.0.113.3/32")).unwrap();
            assert!(
                r.unknown
                    .as_ref()
                    .is_some_and(|x| x.contains("203.0.113.1")),
                "{r:?}"
            );
            assert_eq!(r.metric, 31);
        }
    }
}

/// The routers of the OSPFv3 change tests: R1 and R2, R2 and R3 on
/// point-to-point links, R1, R3 and R4 on segment A with R4 as designated
/// router, R4 and R5 on segment B with R5 as designated router, and a
/// loopback on each router. `edit` changes an interface by device before
/// the build.
fn v3_delta_twin(edit: impl Fn(&str, &mut OspfInterface)) -> Built {
    v3_delta_twin_with(edit, |_, _| {})
}

/// The routers of `v3_delta_twin` with `process` applied to the process of
/// each device after `edit`.
fn v3_delta_twin_with(
    edit: impl Fn(&str, &mut OspfInterface),
    process: impl Fn(&str, &mut Process),
) -> Built {
    let routers: Vec<(&str, &str, Vec<OspfInterface>)> = vec![
        (
            "r1",
            "203.0.113.1",
            vec![
                p2p("eth0", BACKBONE, "2001:db8:12::1/64"),
                lan("eth1", BACKBONE, "2001:db8:a::1/64"),
                lo(BACKBONE, "2001:db8:ffff::1/128"),
            ],
        ),
        (
            "r2",
            "203.0.113.2",
            vec![
                p2p("eth0", BACKBONE, "2001:db8:12::2/64"),
                p2p("eth1", BACKBONE, "2001:db8:23::2/64"),
                lo(BACKBONE, "2001:db8:ffff::2/128"),
            ],
        ),
        (
            "r3",
            "203.0.113.3",
            vec![
                p2p("eth0", BACKBONE, "2001:db8:23::3/64"),
                lan("eth1", BACKBONE, "2001:db8:a::3/64"),
                lo(BACKBONE, "2001:db8:ffff::3/128"),
            ],
        ),
        (
            "r4",
            "203.0.113.4",
            vec![
                lan("eth0", BACKBONE, "2001:db8:a::4/64"),
                lan("eth1", BACKBONE, "2001:db8:b::4/64"),
                lo(BACKBONE, "2001:db8:ffff::4/128"),
            ],
        ),
        (
            "r5",
            "203.0.113.5",
            vec![
                lan("eth0", BACKBONE, "2001:db8:b::5/64"),
                lo(BACKBONE, "2001:db8:ffff::5/128"),
            ],
        ),
    ];
    let inputs = routers
        .into_iter()
        .enumerate()
        .map(|(n, (device, rid, mut interfaces))| {
            for f in &mut interfaces {
                edit(device, f);
            }
            let link_local: Vec<(String, String)> = interfaces
                .iter()
                .filter(|f| !f.loopback)
                .enumerate()
                .map(|(i, f)| (f.name.clone(), format!("fe80::{}:{}", n + 1, i + 1)))
                .collect();
            let pairs: Vec<(&str, &str)> = link_local
                .iter()
                .map(|(a, b)| (a.as_str(), b.as_str()))
                .collect();
            let mut r = v3_router(rid, interfaces, &pairs);
            process(device, &mut r.config.processes[0]);
            (device, r)
        })
        .collect();
    twin(inputs)
}

const V3_DEVICES: [(&str, &str); 5] = [
    ("r1", "203.0.113.1"),
    ("r2", "203.0.113.2"),
    ("r3", "203.0.113.3"),
    ("r4", "203.0.113.4"),
    ("r5", "203.0.113.5"),
];

type V3Change = Box<dyn Fn(&Database) -> (Database, bool)>;

/// The OSPFv3 calculation of `device` on its database of `base` after
/// `change`, and on its database of `edited`.
fn v3_delta(
    base: &Built,
    edited: &Built,
    device: &str,
    rid: &str,
    change: &V3Change,
) -> (Calculation, Calculation) {
    let profile = OspfProfile::of(Platform::Iosxe);
    let (changed, touched) = change(db(base, device, Version::V3));
    assert!(touched, "the change alters nothing at {device}");
    (
        compute(&changed, ip(rid), &profile),
        compute(db(edited, device, Version::V3), ip(rid), &profile),
    )
}

#[test]
fn an_ospfv3_change_gives_the_routes_of_the_build_of_the_changed_configs() {
    let base = v3_delta_twin(|_, _| {});
    let segment_a = pfx("2001:db8:a::/64");
    let given = [pfx("2001:db8:12::/64")];
    let r1_cost = |d: &str, f: &mut OspfInterface| {
        if d == "r1" && f.name == "eth0" {
            f.cost = Some(25);
        }
    };
    let all = vec!["r1", "r2", "r3", "r4", "r5"];
    let cases: Vec<(&str, Built, V3Change, Vec<&str>)> = vec![
        (
            "point-to-point cost with the prefixes of the database",
            v3_delta_twin(r1_cost),
            Box::new(|d| d.with_v3_interface_cost(ip("203.0.113.1"), 1, None, 25)),
            vec!["r1", "r2"],
        ),
        (
            "point-to-point cost with the given prefixes",
            v3_delta_twin(r1_cost),
            Box::new(move |d| d.with_v3_interface_cost(ip("203.0.113.1"), 1, Some(&given), 25)),
            all.clone(),
        ),
        (
            "transit cost",
            v3_delta_twin(|d, f| {
                if d == "r3" && f.name == "eth1" {
                    f.cost = Some(30);
                }
            }),
            Box::new(|d| d.with_v3_interface_cost(ip("203.0.113.3"), 2, None, 30)),
            all.clone(),
        ),
        (
            "point-to-point adjacency down",
            v3_delta_twin(|d, f| {
                if (d == "r2" && f.name == "eth1") || (d == "r3" && f.name == "eth0") {
                    f.passive = true;
                }
            }),
            Box::new(|d| d.without_adjacency(ip("203.0.113.2"), ip("203.0.113.3"))),
            all.clone(),
        ),
        (
            "a router leaves a network of 3 routers",
            v3_delta_twin(|d, f| {
                if d == "r3" && f.name == "eth1" {
                    f.passive = true;
                }
            }),
            Box::new(|d| d.without_adjacency(ip("203.0.113.3"), ip("203.0.113.4"))),
            vec!["r1", "r3", "r4"],
        ),
        (
            "a network of 2 routers collapses",
            v3_delta_twin(|d, f| {
                if d == "r4" && f.name == "eth1" {
                    f.passive = true;
                }
            }),
            Box::new(|d| d.without_adjacency(ip("203.0.113.4"), ip("203.0.113.5"))),
            all.clone(),
        ),
    ];
    let profile = OspfProfile::of(Platform::Iosxe);
    for (name, edited, change, exact) in &cases {
        let mut differs = false;
        for (device, rid) in V3_DEVICES {
            let (delta, full) = v3_delta(&base, edited, device, rid, change);
            let before = compute(db(&base, device, Version::V3), ip(rid), &profile);
            assert!(!before.routes.is_empty(), "{name} at {device}");
            differs |= before.routes != full.routes;
            if exact.contains(&device) {
                assert!(full.gaps.is_empty(), "{name} at {device}: {:#?}", full.gaps);
                assert_eq!(delta.gaps, full.gaps, "{name} at {device}");
                assert_eq!(delta.routes, full.routes, "{name} at {device}");
            } else {
                sound(&delta, &full).unwrap_or_else(|e| panic!("{name} at {device}: {e}"));
                let [gap] = delta.gaps.as_slice() else {
                    panic!("{name} at {device}: {:?}", delta.gaps)
                };
                assert_eq!(
                    (gap.lsa_type, gap.area),
                    (LsaType::IntraAreaPrefix, Some(BACKBONE))
                );
                if *name == "a router leaves a network of 3 routers" {
                    assert_eq!(gap.reach, GapReach::Prefixes(vec![segment_a]));
                    for r in full.routes.iter().filter(|r| r.prefix != segment_a) {
                        assert_eq!(delta.route(r.prefix), Some(r), "{device}");
                    }
                } else {
                    assert_eq!(
                        *name,
                        "point-to-point cost with the prefixes of the database"
                    );
                    assert_eq!(gap.reach, GapReach::FromCost(0));
                    assert!(
                        gap.detail.contains("interface 1") && gap.detail.contains("203.0.113.1")
                    );
                    let (known, _) = v3_delta(&base, edited, device, rid, &cases[1].2);
                    assert_eq!(known.routes, full.routes, "{device}");
                    assert!(known.gaps.is_empty());
                }
            }
        }
        assert!(differs, "{name} changes no route");
    }
    let (delta, _) = v3_delta(&base, &cases[4].1, "r2", "203.0.113.2", &cases[4].2);
    assert_eq!(
        delta
            .gaps
            .iter()
            .map(|g| g.reach.clone())
            .collect::<Vec<_>>(),
        vec![GapReach::Prefixes(vec![segment_a])]
    );
    assert!(delta.route(segment_a).is_some_and(|r| r.unknown.is_some()));
}

// The database edits have less evidence than a configuration build.
// Require a specific reason for any wider scope than the named prefixes.
#[derive(Default)]
struct V3Scope {
    prefixes: Vec<Prefix>,
    areas: Vec<AreaId>,
    unknown_area_type: bool,
    summaries: bool,
    externals: bool,
}

impl V3Scope {
    fn area_move(remote: bool, external: bool) -> Self {
        Self {
            unknown_area_type: remote,
            summaries: true,
            externals: remote || external,
            ..Self::default()
        }
    }

    fn check(&self, delta: &Calculation, full: &Calculation) -> Result<(), String> {
        sound(delta, full)?;
        for gap in &delta.gaps {
            let allowed = match &gap.reach {
                GapReach::Prefixes(ps) => ps.iter().all(|p| self.prefixes.contains(p)),
                GapReach::InterArea => self.summaries,
                GapReach::External => self.externals,
                GapReach::FromCost(0) => gap.area.is_some_and(|a| self.areas.contains(&a)),
                GapReach::All => {
                    self.unknown_area_type
                        && gap.area == Some(AREA1)
                        && gap.lsa_type == LsaType::Router
                }
                _ => false,
            };
            if !allowed {
                return Err(format!("unexpected gap {gap:?}"));
            }
        }
        for r in &full.routes {
            let scoped = delta.gaps.iter().any(|g| match &g.reach {
                GapReach::Prefixes(ps) => ps.contains(&r.prefix),
                GapReach::InterArea => {
                    r.path_type != PathType::IntraArea || self.prefixes.contains(&r.prefix)
                }
                GapReach::External => {
                    matches!(r.path_type, PathType::External1 | PathType::External2)
                }
                GapReach::FromCost(0) | GapReach::All => g.area == r.area,
                _ => false,
            });
            if scoped {
                continue;
            }
            if !delta
                .route(r.prefix)
                .is_some_and(|route| route.unknown.is_none())
            {
                return Err(format!(
                    "{} lost a known route at {}: {:?}, expected {r:?}",
                    r.prefix,
                    delta.router_id,
                    delta.route(r.prefix)
                ));
            }
        }
        Ok(())
    }
}

/// The routes of `delta` that are known are the routes of `full`, and each
/// prefix of `full` with no route in `delta` has a gap in `delta`.
fn sound(delta: &Calculation, full: &Calculation) -> Result<(), String> {
    for rows in [&delta.routes, &full.routes] {
        if rows.iter().map(|r| r.prefix).collect::<BTreeSet<_>>().len() != rows.len() {
            return Err("duplicate route".into());
        }
    }
    for r in delta.routes.iter().filter(|r| r.unknown.is_none()) {
        let held = full.route(r.prefix);
        if held != Some(r) {
            return Err(format!(
                "{} is {r:?} and the build gives {held:?}",
                r.prefix
            ));
        }
    }
    for f in &full.routes {
        if delta.route(f.prefix).is_none() && delta.absent_gap(f.prefix).is_none() {
            return Err(format!("{} has no route and no gap", f.prefix));
        }
    }
    Ok(())
}

#[test]
fn an_ospfv3_change_of_a_prefix_an_area_or_an_adjacency_is_the_build_or_a_gap() {
    let secondary = |d: &str, f: &mut OspfInterface| {
        if d == "r3" && f.name == "eth1" {
            f.secondaries.push(("2001:db8:3a::3".parse().unwrap(), 64));
        }
    };
    let mut cases: Vec<(&str, Built, Built, V3Change)> = vec![
        (
            "transit cost with a secondary prefix",
            v3_delta_twin(secondary),
            v3_delta_twin(|d, f| {
                secondary(d, f);
                if d == "r3" && f.name == "eth1" {
                    f.cost = Some(30);
                }
            }),
            Box::new(|d| d.with_v3_interface_cost(ip("203.0.113.3"), 2, None, 30)),
        ),
        (
            "transit interface with a secondary prefix in another area",
            v3_delta_twin(secondary),
            v3_delta_twin(|d, f| {
                secondary(d, f);
                if d == "r3" && f.name == "eth1" {
                    f.area = AREA1;
                }
            }),
            Box::new(|d| d.with_v3_interface_in_area(ip("203.0.113.3"), 2, None, AREA1)),
        ),
        (
            "interface into an area with other routers",
            v3_delta_twin(|d, f| {
                if d == "r3" && f.name == "eth1" {
                    f.area = AREA1;
                }
            }),
            v3_delta_twin(|_, _| {}),
            Box::new(|d| d.with_v3_interface_in_area(ip("203.0.113.3"), 2, None, BACKBONE)),
        ),
    ];
    let area1 = |kind: AreaType| {
        move |d: &str, p: &mut Process| {
            if d == "r1" {
                p.areas.insert(
                    AREA1,
                    Area {
                        kind,
                        no_summary: false,
                        default_cost: None,
                        span: SourceSpan::line("area", 1),
                    },
                );
            }
        }
    };
    let r1_lo_in_area1 = |d: &str, f: &mut OspfInterface| {
        if d == "r1" && f.name == "lo0" {
            f.area = AREA1;
        }
    };
    let r1_lo = [pfx("2001:db8:ffff::1/128")];
    for (name, kind) in [
        ("loopback into a normal area", AreaType::Normal),
        ("loopback into a stub area", AreaType::Stub),
        ("loopback into an NSSA", AreaType::Nssa),
    ] {
        cases.push((
            name,
            v3_delta_twin_with(|_, _| {}, area1(kind)),
            v3_delta_twin_with(r1_lo_in_area1, area1(kind)),
            Box::new(move |d: &Database| {
                d.with_v3_interface_in_area(ip("203.0.113.1"), 3, Some(&r1_lo), AREA1)
            }),
        ));
    }
    let shared = |d: &str, f: &mut OspfInterface| {
        if d == "r2" && f.name == "eth1" {
            f.secondaries.push(("2001:db8:12::9".parse().unwrap(), 64));
        }
    };
    cases.push((
        "cost of an interface whose prefix is on a second interface",
        v3_delta_twin(shared),
        v3_delta_twin(|d, f| {
            shared(d, f);
            if d == "r2" && f.name == "eth0" {
                f.cost = Some(50);
            }
        }),
        Box::new(|d: &Database| d.with_v3_interface_cost(ip("203.0.113.2"), 1, None, 50)),
    ));
    cases.push((
        "point-to-point adjacency down",
        v3_delta_twin(|_, _| {}),
        v3_delta_twin(|d, f| {
            if (d == "r2" && f.name == "eth1") || (d == "r3" && f.name == "eth0") {
                f.passive = true;
            }
        }),
        Box::new(|d: &Database| d.without_adjacency(ip("203.0.113.2"), ip("203.0.113.3"))),
    ));
    let profile = OspfProfile::of(Platform::Iosxe);
    for (name, base, edited, change) in &cases {
        let mut checked = Vec::new();
        let mut changed_rows = Vec::new();
        for (device, rid) in V3_DEVICES {
            let (changed, touched) = change(db(base, device, Version::V3));
            let observed = db(base, device, Version::V3);
            let before = compute(observed, ip(rid), &profile);
            if before.routes != compute(db(edited, device, Version::V3), ip(rid), &profile).routes {
                changed_rows.push(device);
            }
            assert_eq!(&changed == observed, !touched, "{name} at {device}");
            if !touched {
                continue;
            }
            checked.push(device);
            let delta = compute(&changed, ip(rid), &profile);
            let full = compute(db(edited, device, Version::V3), ip(rid), &profile);

            let scope = match *name {
                "transit interface with a secondary prefix in another area" => V3Scope {
                    areas: if matches!(device, "r2" | "r5") {
                        vec![BACKBONE, AREA1]
                    } else {
                        vec![]
                    },
                    ..V3Scope::area_move(true, true)
                },
                "interface into an area with other routers" => V3Scope {
                    areas: vec![BACKBONE],
                    ..V3Scope::area_move(false, false)
                },
                "cost of an interface whose prefix is on a second interface" => V3Scope {
                    prefixes: vec![pfx("2001:db8:12::/64")],
                    areas: if matches!(device, "r1" | "r2") {
                        vec![]
                    } else {
                        vec![BACKBONE]
                    },
                    ..V3Scope::default()
                },
                "loopback into a normal area" => V3Scope::area_move(device != "r1", false),
                "loopback into a stub area" | "loopback into an NSSA" => {
                    V3Scope::area_move(device != "r1", true)
                }
                _ => V3Scope::default(),
            };
            if let Err(e) = scope.check(&delta, &full) {
                panic!("{name} at {device}: {e}\n{:#?}", delta.gaps);
            }
        }
        let expected = if *name == "interface into an area with other routers" {
            vec!["r3"]
        } else {
            V3_DEVICES.map(|(device, _)| device).to_vec()
        };
        assert_eq!(checked, expected, "{name}");
        assert!(!changed_rows.is_empty(), "{name} changes no routes");
    }
}

#[test]
fn an_area_move_and_a_withdrawal_keep_other_ospfv3_prefixes_known() {
    let base = v3_delta_twin_with(|_, _| {}, normal_area1("r1"));
    let edited = v3_delta_twin_with(
        |device, iface| {
            if device == "r1" && iface.name == "lo0" {
                iface.area = AREA1;
            }
            if (device == "r2" && iface.name == "eth1") || (device == "r3" && iface.name == "eth0")
            {
                iface.passive = true;
            }
        },
        normal_area1("r1"),
    );
    let moved = pfx("2001:db8:ffff::1/128");
    let control = pfx("2001:db8:ffff::5/128");
    let profile = OspfProfile::of(Platform::Iosxe);
    let scope = V3Scope {
        prefixes: vec![moved],
        ..V3Scope::area_move(false, false)
    };
    for (device, rid) in V3_DEVICES {
        let mut before = db(&base, device, Version::V3).clone();
        // Supply the target area type even to remote routers. Its absence
        // would independently justify a gap for every route.
        before.area_types.insert(AREA1, AreaType::Normal);
        let (down, touched) = before.without_adjacency(ip("203.0.113.2"), ip("203.0.113.3"));
        assert!(touched);
        let (after, touched) =
            down.with_v3_interface_in_area(ip("203.0.113.1"), 3, Some(&[moved]), AREA1);
        assert!(touched);
        let mut delta = compute(&after, ip(rid), &profile);
        let full = compute(db(&edited, device, Version::V3), ip(rid), &profile);
        scope.check(&delta, &full).unwrap();
        if device != "r5" {
            assert!(delta.route(control).unwrap().unknown.is_none());
            let mut gap = delta.gaps.first().unwrap().clone();
            gap.reach = GapReach::Prefixes(vec![moved, control]);
            delta.gaps.push(gap);
            assert!(scope.check(&delta, &full).is_err());
            delta.gaps.pop();
            delta
                .routes
                .iter_mut()
                .find(|r| r.prefix == control)
                .unwrap()
                .unknown = Some("unrelated gap".into());
            assert!(scope.check(&delta, &full).is_err());
        }
    }
}

/// The process edit that states `AREA1` as a normal area on `device`.
fn normal_area1(device: &'static str) -> impl Fn(&str, &mut Process) {
    move |d: &str, p: &mut Process| {
        if d == device {
            p.areas.insert(
                AREA1,
                Area {
                    kind: AreaType::Normal,
                    no_summary: false,
                    default_cost: None,
                    span: SourceSpan::line("area", 1),
                },
            );
        }
    }
}

#[test]
fn an_ospfv3_move_of_an_interface_whose_prefixes_are_all_on_another_interface_is_the_build_or_a_gap()
 {
    let stub = |d: &str, f: &mut OspfInterface| {
        if d == "r2" && f.name == "eth1" {
            f.passive = true;
            f.cost = Some(1);
        }
        if d == "r2" && f.name == "eth0" {
            f.secondaries.push(("2001:db8:23::9".parse().unwrap(), 64));
        }
    };
    let stub_prefixes = [pfx("2001:db8:23::/64")];
    let loopback = |d: &str, f: &mut OspfInterface| {
        if d == "r1" && f.name == "eth0" {
            f.secondaries
                .push(("2001:db8:ffff::1".parse().unwrap(), 128));
        }
    };
    let loopback_prefixes = [pfx("2001:db8:ffff::1/128")];
    let cases: Vec<(&str, Built, Built, V3Change)> = vec![
        (
            "stub interface",
            v3_delta_twin_with(stub, normal_area1("r2")),
            v3_delta_twin_with(
                |d, f| {
                    stub(d, f);
                    if d == "r2" && f.name == "eth1" {
                        f.area = AREA1;
                    }
                },
                normal_area1("r2"),
            ),
            Box::new(move |d: &Database| {
                d.with_v3_interface_in_area(ip("203.0.113.2"), 2, Some(&stub_prefixes), AREA1)
            }),
        ),
        (
            "loopback",
            v3_delta_twin_with(loopback, normal_area1("r1")),
            v3_delta_twin_with(
                |d, f| {
                    loopback(d, f);
                    if d == "r1" && f.name == "lo0" {
                        f.area = AREA1;
                    }
                },
                normal_area1("r1"),
            ),
            Box::new(move |d: &Database| {
                d.with_v3_interface_in_area(ip("203.0.113.1"), 3, Some(&loopback_prefixes), AREA1)
            }),
        ),
    ];
    let profile = OspfProfile::of(Platform::Iosxe);
    for (name, base, edited, change) in &cases {
        for (device, rid) in V3_DEVICES {
            let (changed, touched) = change(db(base, device, Version::V3));
            assert!(touched, "the move of the {name} alters nothing at {device}");
            let delta = compute(&changed, ip(rid), &profile);
            let full = compute(db(edited, device, Version::V3), ip(rid), &profile);

            let (origin, prefixes) = if *name == "stub interface" {
                ("r2", stub_prefixes.to_vec())
            } else {
                ("r1", loopback_prefixes.to_vec())
            };
            for host in ["2001:db8:ffff::4/128", "2001:db8:ffff::5/128"] {
                if full.route(pfx(host)).is_some() {
                    assert_eq!(
                        delta.route(pfx(host)),
                        full.route(pfx(host)),
                        "{device} {name}"
                    );
                }
            }
            let mut known = db(base, device, Version::V3).clone();
            known.area_types.insert(AREA1, AreaType::Normal);
            let (restored, applied) = change(&known);
            assert!(applied);
            let resolved = compute(&restored, ip(rid), &profile);
            assert!(
                !resolved
                    .gaps
                    .iter()
                    .any(|g| g.reach == GapReach::All || g.reach == GapReach::External)
            );
            V3Scope {
                prefixes: prefixes.clone(),
                ..V3Scope::area_move(false, false)
            }
            .check(&resolved, &full)
            .unwrap();
            let scope = V3Scope {
                prefixes,
                ..V3Scope::area_move(device != origin, false)
            };
            if let Err(e) = scope.check(&delta, &full) {
                panic!("{name} at {device}: {e}\n{:#?}", delta.gaps);
            }
        }
    }
}

#[test]
fn an_ospfv3_move_of_an_interface_drops_the_link_lsas_of_the_neighbours_that_it_leaves() {
    let base = v3_delta_twin_with(|_, _| {}, normal_area1("r1"));
    let r1 = ip("203.0.113.1");
    let r2 = ip("203.0.113.2");
    let link_on = |d: &Database, adv: Ipv4Addr, name: &str| {
        d.iter_lsas().any(|l| {
            l.lsa_type == LsaType::Link
                && l.adv_router == adv
                && matches!(&l.body, Body::Link { interface: Some(i), .. } if i == name)
        })
    };
    for (device, far) in [("r1", r2), ("r2", r1)] {
        let before = db(&base, device, Version::V3);
        assert!(link_on(before, far, "eth0"), "at {device}");
        let (after, touched) = before.with_v3_interface_in_area(r1, 1, None, AREA1);
        assert!(touched, "at {device}");
        assert!(
            after.neighbors.iter().all(|n| n.router_id != far),
            "at {device}: {:#?}",
            after.neighbors
        );
        assert!(!link_on(&after, far, "eth0"), "at {device}");
    }
}

#[test]
fn an_ospfv3_move_of_a_loopback_of_another_router_with_no_known_prefixes_is_a_gap() {
    let base = v3_delta_twin_with(|_, _| {}, normal_area1("r1"));
    let edited = v3_delta_twin_with(
        |d, f| {
            if d == "r1" && f.name == "lo0" {
                f.area = AREA1;
            }
        },
        normal_area1("r1"),
    );
    let profile = OspfProfile::of(Platform::Iosxe);
    for (device, rid) in V3_DEVICES.into_iter().filter(|(d, _)| *d != "r1") {
        let (changed, touched) = db(&base, device, Version::V3).with_v3_interface_in_area(
            ip("203.0.113.1"),
            3,
            None,
            AREA1,
        );
        assert!(touched, "the move alters nothing at {device}");
        let delta = compute(&changed, ip(rid), &profile);
        let full = compute(db(&edited, device, Version::V3), ip(rid), &profile);

        let scope = V3Scope {
            prefixes: vec![pfx("2001:db8:ffff::1/128"), pfx("2001:db8:12::/64")],
            ..V3Scope::area_move(true, true)
        };
        let missing = delta
            .gaps
            .iter()
            .filter(|g| g.lsa_type == LsaType::IntraAreaPrefix)
            .collect::<Vec<_>>();
        assert_eq!(missing.len(), 2, "{device} {:?}", delta.gaps);
        assert_eq!(
            missing.iter().map(|g| g.area).collect::<BTreeSet<_>>(),
            BTreeSet::from([Some(BACKBONE), Some(AREA1)])
        );
        assert!(
            missing
                .iter()
                .all(|g| g.detail.contains("interface 3") && g.detail.contains("203.0.113.1"))
        );
        for host in ["2001:db8:ffff::4/128", "2001:db8:ffff::5/128"] {
            if full.route(pfx(host)).is_some() {
                assert_eq!(delta.route(pfx(host)), full.route(pfx(host)), "{device}");
            }
        }
        let mut known = db(&base, device, Version::V3).clone();
        known.area_types.insert(AREA1, AreaType::Normal);
        let moved = pfx("2001:db8:ffff::1/128");
        let (mut repaired, touched) =
            known.with_v3_interface_in_area(ip("203.0.113.1"), 3, Some(&[moved]), AREA1);
        assert!(touched);
        assert!(repaired.gaps.iter().all(|g| g.reach == GapReach::InterArea));
        // Reinstall only the withdrawn summary from the origin. All other
        // rows and the entire forwarding graph come from the edited database.
        repaired.gaps.clear();
        for l in db(&edited, device, Version::V3)
            .iter_lsas()
            .filter(|l| l.lsa_type == LsaType::Summary)
        {
            repaired.insert(l.clone());
        }
        let restored = compute(&repaired, ip(rid), &profile);
        assert_eq!(restored.routes, full.routes, "{device}");
        assert_eq!(restored.gaps, full.gaps);
        if let Err(e) = scope.check(&delta, &full) {
            panic!("at {device}: {e}\n{:#?}", delta.gaps);
        }
    }
}

/// The router `r` with its interface `eth1` on a link of a scenario to the
/// interface `eth1` of `far`, and the collected MTU 1500 of `eth1`.
fn added(mut r: RouterInput, far: &str) -> RouterInput {
    r.added_links.insert(
        "eth1".to_string(),
        (far.to_string(), Some("eth1".to_string())),
    );
    r.mtus.insert("eth1".to_string(), 1500);
    r
}

#[test]
fn an_added_link_forms_its_adjacency_only_with_its_far_end() {
    let built = twin(vec![
        (
            "r1",
            added(
                v2(
                    "203.0.113.1",
                    vec![p2p("eth1", BACKBONE, "198.51.100.1/29")],
                ),
                "r2",
            ),
        ),
        (
            "r2",
            added(
                v2(
                    "203.0.113.2",
                    vec![p2p("eth1", BACKBONE, "198.51.100.2/29")],
                ),
                "r1",
            ),
        ),
        (
            "r3",
            v2(
                "203.0.113.3",
                vec![p2p("eth1", BACKBONE, "198.51.100.3/29")],
            ),
        ),
    ]);
    let d1 = db(&built, "r1", Version::V2);
    assert_eq!(
        router_links(d1, BACKBONE, "203.0.113.1"),
        vec![
            v2_link(LinkKind::PointToPoint, "203.0.113.2", "198.51.100.1", 10),
            v2_link(LinkKind::Stub, "198.51.100.0", "255.255.255.248", 10),
        ]
    );
    for device in ["r1", "r2", "r3"] {
        assert!(
            !kinds(&built, device).contains(&"ospf-point-to-point-ambiguous".to_string()),
            "{device}: {:#?}",
            built.notes
        );
    }

    let d2 = db(&built, "r2", Version::V2);
    let d3 = db(&built, "r3", Version::V2);
    assert_eq!(peer_ids(d1), [ip("203.0.113.2")]);
    assert_eq!(peer_ids(d2), [ip("203.0.113.1")]);
    assert!(d3.neighbors.is_empty());
    assert!(router_links(d2, BACKBONE, "203.0.113.2").contains(&v2_link(
        LinkKind::PointToPoint,
        "203.0.113.1",
        "198.51.100.2",
        10
    )));
    for d in [d1, d2] {
        assert!(find(d, LsaType::Router, "203.0.113.3").is_empty());
    }
    assert_eq!(
        d3.iter_lsas()
            .filter(|l| l.lsa_type == LsaType::Router)
            .map(|l| l.adv_router)
            .collect::<Vec<_>>(),
        [ip("203.0.113.3")]
    );
}

#[test]
fn an_added_link_whose_ends_differ_in_the_network_type_is_a_gap_of_the_prefixes_that_it_can_change()
{
    let mut a = p2p("eth1", BACKBONE, "198.51.100.1/30");
    a.cost = Some(15);
    let mut b = lan("eth1", BACKBONE, "198.51.100.2/30");
    b.cost = Some(15);
    let mut office = lan("eth2", BACKBONE, "203.0.113.65/26");
    office.passive = true;
    let built = twin(vec![
        (
            "r1",
            added(
                v2(
                    "203.0.113.1",
                    vec![p2p("eth0", BACKBONE, "192.0.2.1/30"), a],
                ),
                "r2",
            ),
        ),
        (
            "r2",
            added(
                v2(
                    "203.0.113.2",
                    vec![
                        p2p("eth0", BACKBONE, "192.0.2.2/30"),
                        b,
                        lo(BACKBONE, "203.0.113.2/32"),
                        office,
                    ],
                ),
                "r1",
            ),
        ),
    ]);
    let detail = "the network types differ on the added link of r1 eth1 and r2 eth1, and the adjacency is not known";
    let ends = vec![(ip("203.0.113.1"), 15), (ip("203.0.113.2"), 15)];
    let d1 = db(&built, "r1", Version::V2);
    assert!(
        d1.gaps
            .iter()
            .any(|g| g.detail == detail && g.reach == GapReach::Adjacency(ends.clone())),
        "{:#?}",
        d1.gaps
    );
    let c = calc(&built, "r1", "203.0.113.1");
    // A path over the added link costs 15, more than the path of cost 10
    // over eth0, so no route of r1 changes.
    assert_eq!(
        route(&c, "203.0.113.2/32"),
        (
            PathType::IntraArea,
            11,
            vec!["192.0.2.2 on eth0".to_string()]
        )
    );
    assert_eq!(
        route(&c, "203.0.113.64/26"),
        (
            PathType::IntraArea,
            20,
            vec!["192.0.2.2 on eth0".to_string()]
        )
    );
    assert!(
        c.gaps
            .iter()
            .any(|g| g.detail == detail && g.reach == GapReach::Prefixes(Vec::new())),
        "{:#?}",
        c.gaps
    );
    for device in ["r1", "r2"] {
        assert!(
            !kinds(&built, device).contains(&"ospf-unhandled-line".to_string()),
            "{device}"
        );
    }
}

/// The routers r1 and r2 with the loopbacks 203.0.113.1/32 and
/// 203.0.113.2/32 and a link of a scenario between their interfaces
/// `eth1`, each with the MTU of the config and the `mtu-ignore` setting of
/// `a` and `b`.
fn mtu_link(a: (Option<u32>, bool), b: (Option<u32>, bool)) -> Vec<(&'static str, RouterInput)> {
    let end = |addr: &str, (mtu, ignore): (Option<u32>, bool)| {
        let mut f = p2p("eth1", BACKBONE, addr);
        f.mtu = mtu;
        f.mtu_ignore = ignore;
        f
    };
    let link = |mut r: RouterInput, far: &str| {
        r.added_links.insert(
            "eth1".to_string(),
            (far.to_string(), Some("eth1".to_string())),
        );
        r
    };
    vec![
        (
            "r1",
            link(
                v2(
                    "203.0.113.1",
                    vec![end("198.51.100.1/30", a), lo(BACKBONE, "203.0.113.1/32")],
                ),
                "r2",
            ),
        ),
        (
            "r2",
            link(
                v2(
                    "203.0.113.2",
                    vec![end("198.51.100.2/30", b), lo(BACKBONE, "203.0.113.2/32")],
                ),
                "r1",
            ),
        ),
    ]
}

#[test]
fn an_added_link_with_one_mtu_at_both_ends_forms_its_adjacency() {
    let config = mtu_link((Some(1500), false), (Some(1500), false));
    let mut collected = mtu_link((None, false), (Some(1500), false));
    collected[0].1.mtus.insert("eth1".to_string(), 1500);
    for routers in [config, collected] {
        let built = twin(routers);
        assert_eq!(
            route(&calc(&built, "r1", "203.0.113.1"), "203.0.113.2/32"),
            (
                PathType::IntraArea,
                11,
                vec!["198.51.100.2 on eth1".to_string()]
            )
        );
    }
}

#[test]
fn an_added_link_whose_end_with_the_smaller_mtu_has_no_mtu_ignore_forms_no_adjacency() {
    crate::cases::check!(
        an_added_link_whose_end_with_the_smaller_mtu_has_no_mtu_ignore_forms_no_adjacency_case,
        an_added_link_whose_end_with_the_smaller_mtu_has_mtu_ignore_forms_its_adjacency,
    );
}

fn an_added_link_whose_end_with_the_smaller_mtu_has_no_mtu_ignore_forms_no_adjacency_case() {
    for far_ignore in [false, true] {
        let built = twin(mtu_link((Some(1500), false), (Some(9000), far_ignore)));
        let d1 = db(&built, "r1", Version::V2);
        assert!(
            router_links(d1, BACKBONE, "203.0.113.1")
                .iter()
                .all(|l| l.kind != LinkKind::PointToPoint),
            "{far_ignore}"
        );
        let c = calc(&built, "r1", "203.0.113.1");
        assert!(c.route(pfx("203.0.113.2/32")).is_none(), "{far_ignore}");
        assert_eq!(c.gaps, Vec::new(), "{far_ignore}");
        for device in ["r1", "r2"] {
            assert!(
                kinds(&built, device).contains(&"ospf-mtu-mismatch".to_string()),
                "{device} {far_ignore}"
            );
        }
    }
}

fn an_added_link_whose_end_with_the_smaller_mtu_has_mtu_ignore_forms_its_adjacency() {
    let built = twin(mtu_link((Some(1500), true), (Some(9000), false)));
    assert_eq!(
        route(&calc(&built, "r1", "203.0.113.1"), "203.0.113.2/32"),
        (
            PathType::IntraArea,
            11,
            vec!["198.51.100.2 on eth1".to_string()]
        )
    );
    assert!(!kinds(&built, "r1").contains(&"ospf-mtu-mismatch".to_string()));
}

#[test]
fn an_added_link_with_an_mtu_that_is_not_known_is_a_gap_of_its_adjacency() {
    let built = twin(mtu_link((Some(1500), false), (None, false)));
    let detail = "the MTU of r2 eth1 is not known on the added link of r1 eth1 and r2 eth1, and the adjacency is not known";
    let ends = vec![(ip("203.0.113.1"), 10), (ip("203.0.113.2"), 10)];
    assert!(
        db(&built, "r1", Version::V2)
            .gaps
            .iter()
            .any(|g| g.detail == detail && g.reach == GapReach::Adjacency(ends.clone())),
        "{:#?}",
        db(&built, "r1", Version::V2).gaps
    );
    let c = calc(&built, "r1", "203.0.113.1");
    assert!(
        c.gaps
            .iter()
            .any(|g| g.detail == detail
                && g.reach == GapReach::Prefixes(vec![pfx("203.0.113.2/32")])),
        "{:#?}",
        c.gaps
    );
    assert!(c.route(pfx("203.0.113.2/32")).is_none());
    for device in ["r1", "r2"] {
        let kinds = kinds(&built, device);
        assert!(
            kinds.contains(&"ospf-adjacency-not-known".to_string()),
            "{device}"
        );
        assert!(
            !kinds.contains(&"ospf-unhandled-line".to_string()),
            "{device}"
        );
    }
}

/// The routers of `mtu_link` with no MTU of the config at r1, the cap `cap`
/// at r1, the collected MTU 1500 at r1 and the MTU `far` of the config at
/// r2.
fn capped_link(cap: u32, far: u32) -> Vec<(&'static str, RouterInput)> {
    let mut routers = mtu_link((None, false), (Some(far), false));
    let r1 = &mut routers[0].1;
    r1.mtus.insert("eth1".to_string(), 1500);
    for f in r1.config.processes[0]
        .interfaces
        .iter_mut()
        .filter(|f| f.name == "eth1")
    {
        f.mtu_cap = Some(cap);
    }
    routers
}

#[test]
fn an_added_link_whose_end_has_an_mtu_cap_not_larger_than_the_collected_mtu_uses_the_cap() {
    crate::cases::check!(
    an_added_link_whose_end_has_an_mtu_cap_not_larger_than_the_collected_mtu_uses_the_cap_case,
    an_added_link_whose_end_has_an_mtu_cap_larger_than_the_collected_mtu_is_a_gap_of_its_adjacency,
    );
}

fn an_added_link_whose_end_has_an_mtu_cap_not_larger_than_the_collected_mtu_uses_the_cap_case() {
    let built = twin(capped_link(1400, 1400));
    assert_eq!(
        route(&calc(&built, "r1", "203.0.113.1"), "203.0.113.2/32"),
        (
            PathType::IntraArea,
            11,
            vec!["198.51.100.2 on eth1".to_string()]
        )
    );
    let built = twin(capped_link(1400, 1500));
    assert!(
        calc(&built, "r1", "203.0.113.1")
            .route(pfx("203.0.113.2/32"))
            .is_none()
    );
    for device in ["r1", "r2"] {
        assert!(
            kinds(&built, device).contains(&"ospf-mtu-mismatch".to_string()),
            "{device}"
        );
    }
}

fn an_added_link_whose_end_has_an_mtu_cap_larger_than_the_collected_mtu_is_a_gap_of_its_adjacency()
{
    let built = twin(capped_link(1600, 1500));
    let detail = "the MTU of r1 eth1 is not known on the added link of r1 eth1 and r2 eth1, and the adjacency is not known";
    let ends = vec![(ip("203.0.113.1"), 10), (ip("203.0.113.2"), 10)];
    assert!(
        db(&built, "r2", Version::V2)
            .gaps
            .iter()
            .any(|g| g.detail == detail && g.reach == GapReach::Adjacency(ends.clone())),
        "{:#?}",
        db(&built, "r2", Version::V2).gaps
    );

    let c = calc(&built, "r2", "203.0.113.2");
    let host = pfx("203.0.113.1/32");
    assert!(c.route(host).is_none());
    assert_eq!(
        c.absent_gap(host).unwrap().reach,
        GapReach::Prefixes(vec![host])
    );
    for (mtu, match_peer) in [(1500, true), (1600, false)] {
        let mut ends = capped_link(1600, 1500);
        ends[0].1.config.processes[0]
            .interfaces
            .iter_mut()
            .find(|i| i.name == "eth1")
            .unwrap()
            .mtu = Some(mtu);
        let b = twin(ends);
        let c = calc(&b, "r2", "203.0.113.2");
        assert!(c.gaps.is_empty(), "{mtu}: {:?}", c.gaps);
        if match_peer {
            assert_eq!(route(&c, "203.0.113.1/32").1, 11);
        } else {
            assert!(c.route(host).is_none());
        }
    }
}

#[test]
fn an_undecided_interface_is_a_gap_of_its_adjacency_and_keeps_the_other_adjacencies() {
    let detail = "adjacency on eth1: session filters not decided";
    let mut slow = p2p("eth1", BACKBONE, "198.51.100.1/30");
    slow.cost = Some(100);
    let mut r1 = v2(
        "203.0.113.1",
        vec![p2p("eth0", BACKBONE, "192.0.2.1/30"), slow],
    );
    r1.undecided
        .insert((Version::V2, "eth1".to_string()), vec![detail.to_string()]);
    let built = twin(vec![
        ("r1", r1),
        (
            "r2",
            v2(
                "203.0.113.2",
                vec![
                    p2p("eth0", BACKBONE, "192.0.2.2/30"),
                    lo(BACKBONE, "203.0.113.2/32"),
                ],
            ),
        ),
        (
            "r3",
            v2(
                "203.0.113.3",
                vec![
                    p2p("eth1", BACKBONE, "198.51.100.2/30"),
                    lo(BACKBONE, "203.0.113.3/32"),
                ],
            ),
        ),
    ]);
    let links = router_links(db(&built, "r1", Version::V2), BACKBONE, "203.0.113.1");
    assert!(
        links.contains(&v2_link(
            LinkKind::PointToPoint,
            "203.0.113.2",
            "192.0.2.1",
            10
        )),
        "{links:#?}"
    );
    assert!(
        links.iter().all(|l| l.id != ip("203.0.113.3")),
        "{links:#?}"
    );
    // A path of r1 over eth1 costs 100 and reaches only r3.
    let c1 = calc(&built, "r1", "203.0.113.1");
    assert_eq!(
        route(&c1, "203.0.113.2/32"),
        (
            PathType::IntraArea,
            11,
            vec!["192.0.2.2 on eth0".to_string()]
        )
    );
    assert!(
        c1.gaps
            .iter()
            .any(|g| g.detail == detail
                && g.reach == GapReach::Prefixes(vec![pfx("203.0.113.3/32")])),
        "{:#?}",
        c1.gaps
    );
    // A path of r2 over the link of r1 and r3 reaches r3 at 110 and the
    // stub of r3 in 198.51.100.0/30 at 120, more than the stub of r1 at 110.
    let c2 = calc(&built, "r2", "203.0.113.2");
    assert!(
        c2.gaps
            .iter()
            .any(|g| g.detail == detail
                && g.reach == GapReach::Prefixes(vec![pfx("203.0.113.3/32")])),
        "{:#?}",
        c2.gaps
    );
    assert_eq!(
        route(&c2, "198.51.100.0/30"),
        (
            PathType::IntraArea,
            110,
            vec!["192.0.2.1 on eth0".to_string()]
        )
    );
    // A path of r3 over the link reaches r1 at 10 and r2 at 20.
    let c3 = calc(&built, "r3", "203.0.113.3");
    assert!(
        c3.gaps.iter().any(|g| g.detail == detail
            && g.reach == GapReach::Prefixes(vec![pfx("192.0.2.0/30"), pfx("203.0.113.2/32")])),
        "{:#?}",
        c3.gaps
    );
    for device in ["r1", "r3"] {
        let kinds = kinds(&built, device);
        assert!(
            kinds.contains(&"ospf-adjacency-not-known".to_string()),
            "{device}"
        );
        assert!(
            !kinds.contains(&"ospf-unhandled-line".to_string()),
            "{device}"
        );
    }
}

/// An unnumbered point-to-point interface with the address of the loopback
/// `lo`.
fn unnumbered(name: &str, lo: &str) -> OspfInterface {
    let mut f = p2p(name, BACKBONE, &format!("{lo}/32"));
    f.unnumbered = true;
    f
}

/// A router with the loopback `lo` and the unnumbered interfaces `links`,
/// each with the device and the port of its far end.
fn unnumbered_router(rid: &str, lo: &str, links: &[(&str, &str, &str)]) -> RouterInput {
    let mut interfaces: Vec<OspfInterface> =
        links.iter().map(|(n, ..)| unnumbered(n, lo)).collect();
    interfaces.push(self::lo(BACKBONE, &format!("{lo}/32")));
    let mut r = v2(rid, interfaces);
    for (name, far_device, far_port) in links {
        r.far_ports.insert(
            name.to_string(),
            (far_device.to_string(), far_port.to_string()),
        );
    }
    r
}

#[test]
fn unnumbered_neighbours_use_local_vrfs_and_check_each_receivers_mtu() {
    let end = |id, far: &str, vrf: &str, mtu, ignore, area| {
        let addr = format!("192.0.2.{id}");
        let mut f = unnumbered("Ethernet1/1", &addr);
        f.mtu = Some(mtu);
        f.mtu_ignore = ignore;
        f.area = area;
        let mut p = process(
            Version::V2,
            Some(&addr),
            vec![f, lo(BACKBONE, &format!("{addr}/32"))],
        );
        p.vrf = vrf.into();
        let mut r = router(Platform::Nxos, vec![p]);
        r.far_ports
            .insert("Ethernet1/1".into(), (far.into(), "Ethernet1/1".into()));
        r
    };
    for (vrf, a, b, ignore_a, ignore_b, area, adjacent) in [
        ("BLUE", 1500, 1500, false, false, BACKBONE, true),
        ("BLUE", 1500, 9000, false, false, BACKBONE, false),
        ("GREEN", 1500, 1500, false, false, BACKBONE, true),
        ("GREEN", 1500, 1500, false, false, AREA1, false),
        ("GREEN", 1500, 9000, false, true, BACKBONE, false),
        ("GREEN", 1500, 9000, true, false, BACKBONE, true),
        ("GREEN", 9000, 1500, true, false, BACKBONE, false),
        ("GREEN", 9000, 1500, false, true, BACKBONE, true),
        ("GREEN", 1500, 1500, false, false, BACKBONE, true),
    ] {
        let built = twin(vec![
            ("a", end(1, "b", "BLUE", a, ignore_a, BACKBONE)),
            ("b", end(2, "a", vrf, b, ignore_b, area)),
        ]);
        for (device, local, rid, peer) in [
            ("a", "BLUE", "192.0.2.1", "192.0.2.2"),
            ("b", vrf, "192.0.2.2", "192.0.2.1"),
        ] {
            let db = &built.databases[&(device.into(), local.into(), Version::V2, "1".into())];
            assert_eq!(
                db.neighbors.len(),
                usize::from(adjacent),
                "{device} {vrf} {a}/{b}"
            );
            let c = compute(db, ip(rid), &OspfProfile::of(Platform::Nxos));
            let prefix = format!("{peer}/32");
            if adjacent {
                assert_eq!(
                    route(&c, &prefix),
                    (
                        PathType::IntraArea,
                        11,
                        vec![format!("{peer} on Ethernet1/1")]
                    )
                );
            } else {
                assert!(c.route(pfx(&prefix)).is_none());
                let expected = if area == BACKBONE {
                    "ospf-mtu-mismatch"
                } else {
                    "ospf-adjacency-mismatch"
                };
                assert!(kinds(&built, device).iter().any(|k| k == expected));
            }
        }
    }
}

/// r1 - r2 - r3 over 2 unnumbered links, with the loopbacks 192.0.2.1 to
/// 192.0.2.3.
fn unnumbered_chain() -> Built {
    twin(vec![
        (
            "r1",
            unnumbered_router("203.0.113.1", "192.0.2.1", &[("eth0", "r2", "eth0")]),
        ),
        (
            "r2",
            unnumbered_router(
                "203.0.113.2",
                "192.0.2.2",
                &[("eth0", "r1", "eth0"), ("eth1", "r3", "eth0")],
            ),
        ),
        (
            "r3",
            unnumbered_router("203.0.113.3", "192.0.2.3", &[("eth0", "r2", "eth1")]),
        ),
    ])
}

#[test]
fn an_unnumbered_link_gives_a_link_with_the_interface_index_and_no_stub_link() {
    crate::cases::check!(
        an_unnumbered_link_gives_a_link_with_the_interface_index_and_no_stub_link_case,
        the_routes_over_unnumbered_links_go_to_the_source_address_of_the_neighbour,
    );
}

fn an_unnumbered_link_gives_a_link_with_the_interface_index_and_no_stub_link_case() {
    let built = unnumbered_chain();
    for d in ["r1", "r2", "r3"] {
        assert_eq!(kinds(&built, d), Vec::<String>::new(), "{d}");
    }
    let d1 = db(&built, "r1", Version::V2);
    assert_eq!(
        router_links(d1, BACKBONE, "203.0.113.1"),
        vec![
            v2_link(LinkKind::PointToPoint, "203.0.113.2", "0.0.0.1", 10),
            v2_link(LinkKind::Stub, "192.0.2.1", "255.255.255.255", 1),
        ]
    );
    assert_eq!(
        router_links(d1, BACKBONE, "203.0.113.2"),
        vec![
            v2_link(LinkKind::PointToPoint, "203.0.113.1", "0.0.0.1", 10),
            v2_link(LinkKind::PointToPoint, "203.0.113.3", "0.0.0.2", 10),
            v2_link(LinkKind::Stub, "192.0.2.2", "255.255.255.255", 1),
        ]
    );
    let eth0 = d1.interfaces.iter().find(|i| i.name == "eth0").unwrap();
    assert_eq!((eth0.address, eth0.interface_id), (None, Some(1)));
    assert_eq!(
        d1.neighbors
            .iter()
            .map(|n| (n.router_id, n.address, n.interface.as_deref()))
            .collect::<Vec<_>>(),
        [(
            ip("203.0.113.2"),
            Some(IpAddr::V4(ip("192.0.2.2"))),
            Some("eth0")
        )]
    );
}

fn the_routes_over_unnumbered_links_go_to_the_source_address_of_the_neighbour() {
    let built = unnumbered_chain();
    let c = calc(&built, "r1", "203.0.113.1");
    assert!(c.gaps.is_empty(), "{:#?}", c.gaps);
    assert_eq!(
        route(&c, "192.0.2.2/32"),
        (
            PathType::IntraArea,
            11,
            vec!["192.0.2.2 on eth0".to_string()]
        )
    );
    assert_eq!(
        route(&c, "192.0.2.3/32"),
        (
            PathType::IntraArea,
            21,
            vec!["192.0.2.2 on eth0".to_string()]
        )
    );
    let c = calc(&built, "r2", "203.0.113.2");
    assert_eq!(
        route(&c, "192.0.2.3/32"),
        (
            PathType::IntraArea,
            11,
            vec!["192.0.2.3 on eth1".to_string()]
        )
    );
    let c = calc(&built, "r3", "203.0.113.3");
    assert_eq!(
        route(&c, "192.0.2.1/32"),
        (
            PathType::IntraArea,
            21,
            vec!["192.0.2.2 on eth0".to_string()]
        )
    );
}

#[test]
fn parallel_unnumbered_links_give_a_next_hop_on_each_interface() {
    let built = twin(vec![
        (
            "r1",
            unnumbered_router(
                "203.0.113.1",
                "192.0.2.1",
                &[("eth0", "r2", "eth0"), ("eth1", "r2", "eth1")],
            ),
        ),
        (
            "r2",
            unnumbered_router(
                "203.0.113.2",
                "192.0.2.2",
                &[("eth0", "r1", "eth0"), ("eth1", "r1", "eth1")],
            ),
        ),
    ]);
    let c = calc(&built, "r1", "203.0.113.1");
    assert_eq!(
        route(&c, "192.0.2.2/32"),
        (
            PathType::IntraArea,
            11,
            vec![
                "192.0.2.2 on eth0".to_string(),
                "192.0.2.2 on eth1".to_string()
            ]
        )
    );
}

#[test]
fn an_unnumbered_interface_with_no_unnumbered_far_end_has_no_neighbour() {
    let mut r2 = v2(
        "203.0.113.2",
        vec![
            p2p("eth0", BACKBONE, "198.51.100.2/30"),
            lo(BACKBONE, "192.0.2.2/32"),
        ],
    );
    r2.far_ports
        .insert("eth0".to_string(), ("r1".to_string(), "eth0".to_string()));
    let built = twin(vec![
        (
            "r1",
            unnumbered_router(
                "203.0.113.1",
                "192.0.2.1",
                &[("eth0", "r2", "eth0"), ("eth1", "r3", "eth0")],
            ),
        ),
        ("r2", r2),
    ]);
    assert_eq!(
        kinds(&built, "r1"),
        vec![
            "ospf-unnumbered-no-neighbour".to_string(),
            "ospf-unnumbered-no-neighbour".to_string()
        ]
    );
    let d1 = db(&built, "r1", Version::V2);
    assert_eq!(
        router_links(d1, BACKBONE, "203.0.113.1"),
        vec![v2_link(LinkKind::Stub, "192.0.2.1", "255.255.255.255", 1)]
    );
    assert!(d1.neighbors.is_empty());

    for port in ["eth0", "eth1"] {
        assert_eq!(
            built
                .notes
                .iter()
                .filter(|(dev, n)| dev == "r1"
                    && n.kind == "ospf-unnumbered-no-neighbour"
                    && n.detail.contains(port))
                .count(),
            1,
            "{port}"
        );
    }
}

#[test]
fn conditional_default_tracks_the_installed_bgp_route_each_round() {
    let mut router = v2("192.0.2.1", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]);
    router.platform = Platform::FrrTraditional;
    router.config.processes[0].default_originate = Some(DefaultOriginate {
        always: false,
        metric: None,
        metric_type: None,
        route_map: None,
        span: SourceSpan::line("default", 1),
    });
    let prefix = pfx("0.0.0.0/0");
    router.config.processes[0]
        .interfaces
        .push(lo(BACKBONE, "203.0.113.1/32"));
    let peer = v2("192.0.2.2", vec![p2p("eth0", BACKBONE, "192.0.2.2/30")]);
    let mut routers = BTreeMap::from([("a".to_string(), router), ("b".to_string(), peer)]);
    for (installed, unknown) in [(true, false), (false, false), (false, true)] {
        let bgp = routers
            .get_mut("a")
            .unwrap()
            .bgp
            .entry("default".into())
            .or_default();
        bgp.routes = installed.then_some((prefix, false)).into_iter().collect();
        bgp.unknown = unknown.then_some(prefix).into_iter().collect();
        let built = build(&routers);
        let db = db(&built, "b", Version::V2);
        let external = find(db, LsaType::External, "192.0.2.1");
        assert_eq!(db.gaps.len(), usize::from(unknown), "{:?}", db.gaps);
        if unknown {
            let g = &db.gaps[0];
            assert_eq!(
                (g.lsa_type, g.lsid, &g.reach),
                (
                    LsaType::External,
                    ip("192.0.2.1"),
                    &GapReach::Prefixes(vec![prefix])
                )
            );
            assert!(g.detail.contains("BGP default"));
        }
        let c = compute(db, ip("192.0.2.2"), &OspfProfile::of(Platform::Iosxe));
        assert_eq!(route(&c, "203.0.113.1/32").0, PathType::IntraArea);
        if installed {
            assert_export(db, LsaType::External, "192.0.2.1", "0.0.0.0/0", 10, 2);
        }
        assert_eq!(external.len(), usize::from(installed));
        if installed {
            assert!(matches!(
                external[0].body,
                Body::External {
                    metric: 10,
                    metric_type: Some(2),
                    ..
                }
            ));
        }
        assert_eq!(
            db.gaps
                .iter()
                .any(|g| matches!(&g.reach, GapReach::Prefixes(ps) if ps.contains(&prefix))),
            unknown
        );
    }
}

#[test]
fn conditional_default_depends_on_the_permitted_bgp_import_range() {
    use rsim_routing::ospf::ImportRange;

    let prefix = pfx("0.0.0.0/0");
    for (range, min_len, always, gap) in [
        ("0.0.0.0/0", 0, false, true),
        ("0.0.0.0/0", 1, false, false),
        ("::/0", 0, false, false),
        ("0.0.0.0/0", 0, true, false),
    ] {
        let mut router = v2("192.0.2.1", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]);
        router.platform = Platform::FrrTraditional;
        router.config.processes[0].default_originate = Some(DefaultOriginate {
            always,
            metric: Some(10),
            metric_type: None,
            route_map: None,
            span: SourceSpan::line("default", 1),
        });
        router.bgp.entry("default".into()).or_default().imports = vec![ImportRange {
            prefix: pfx(range),
            min_len,
            max_len: 32,
            reason: "received table not collected".into(),
            spans: vec![SourceSpan::line("import", 1)].into(),
        }]
        .into();
        let peer = v2("192.0.2.2", vec![p2p("eth0", BACKBONE, "192.0.2.2/30")]);
        let built = build(&BTreeMap::from([("a".into(), router), ("b".into(), peer)]));
        let peer_db = db(&built, "b", Version::V2);
        assert_eq!(peer_db.gaps.len(), usize::from(gap), "{:?}", peer_db.gaps);
        if gap {
            let g = &peer_db.gaps[0];
            assert_eq!(
                (g.lsa_type, g.lsid, &g.reach),
                (
                    LsaType::External,
                    ip("192.0.2.1"),
                    &GapReach::Prefixes(vec![prefix])
                )
            );
            assert!(g.detail.contains("received table not collected"), "{g:?}");
        }
        if always {
            assert_export(peer_db, LsaType::External, "192.0.2.1", "0.0.0.0/0", 10, 2);
        }
        assert_eq!(
            find(peer_db, LsaType::External, "192.0.2.1").len(),
            usize::from(always)
        );
        assert_eq!(
            peer_db
                .gaps
                .iter()
                .any(|g| matches!(&g.reach, GapReach::Prefixes(ps) if ps.contains(&prefix))),
            gap
        );
    }
}

#[test]
fn an_interface_with_no_island_on_a_subnet_with_islands_is_a_gap_of_its_adjacencies() {
    let mut routers = Vec::new();
    for (n, name) in [(1, "r1"), (2, "r2"), (3, "r3")] {
        let mut router = v2(
            &format!("203.0.113.{n}"),
            vec![
                lan("eth0", BACKBONE, &format!("198.51.100.{n}/29")),
                lo(BACKBONE, &format!("203.0.113.{n}/32")),
            ],
        );
        if n != 3 {
            router
                .bridge_islands
                .insert((Version::V2, "eth0".into()), (10, format!("sw{n}")));
        }
        routers.push((name, router));
    }
    let split = twin(routers[..2].to_vec());
    for name in ["r1", "r2"] {
        let database = db(&split, name, Version::V2);
        assert!(database.neighbors.is_empty());
        assert!(database.gaps.is_empty(), "{:?}", database.gaps);
    }
    let mixed = twin(routers.clone());
    for name in ["r1", "r2", "r3"] {
        let database = db(&mixed, name, Version::V2);
        assert!(database.neighbors.is_empty());
        assert!(
            database
                .gaps
                .iter()
                .any(|g| matches!(g.reach, GapReach::Adjacency(_))
                    && g.detail.contains("bridge path")),
            "{name}: {:?}",
            database.gaps
        );
    }

    for (dev, others) in [("r1", vec![1]), ("r2", vec![2]), ("r3", vec![1, 2])] {
        let d = db(&mixed, dev, Version::V2);
        let pairs = d
            .gaps
            .iter()
            .map(|g| {
                assert_eq!((g.lsa_type, g.area), (LsaType::Router, Some(BACKBONE)));
                let GapReach::Adjacency(ends) = &g.reach else {
                    panic!("{g:?}")
                };
                ends.clone()
            })
            .collect::<Vec<_>>();
        let expected = others
            .iter()
            .map(|n| vec![(ip(&format!("203.0.113.{n}")), 10), (ip("203.0.113.3"), 10)])
            .collect::<Vec<_>>();
        assert_eq!(pairs, expected, "{dev}");
    }
    for (switch, peer, other) in [("sw1", "r1", "r2"), ("sw2", "r2", "r1")] {
        let mut repaired = routers.clone();
        repaired[2]
            .1
            .bridge_islands
            .insert((Version::V2, "eth0".into()), (10, switch.into()));
        let b = twin(repaired);
        let rid = if peer == "r1" {
            "203.0.113.1"
        } else {
            "203.0.113.2"
        };
        assert_eq!(peer_ids(db(&b, "r3", Version::V2)), [ip(rid)]);
        assert_eq!(peer_ids(db(&b, peer, Version::V2)), [ip("203.0.113.3")]);
        assert!(db(&b, other, Version::V2).neighbors.is_empty());
        assert_eq!(route(&calc(&b, peer, rid), "203.0.113.3/32").1, 11);
        assert!(find(db(&b, other, Version::V2), LsaType::Router, rid).is_empty());
    }
}

fn repeated_transit(
    network: NetworkType,
    physical: bool,
    tables: bool,
) -> Vec<(&'static str, RouterInput)> {
    [
        ("a1", "a2", 1, 2),
        ("a2", "a1", 2, 1),
        ("b1", "b2", 3, 4),
        ("b2", "b1", 4, 3),
    ]
    .into_iter()
    .map(|(name, peer, id, far)| {
        let mut r = v2(
            &format!("203.0.113.{id}"),
            vec![
                iface(
                    "eth0",
                    BACKBONE,
                    if id % 2 == 1 {
                        "192.0.2.1/30"
                    } else {
                        "192.0.2.2/30"
                    },
                    network,
                ),
                lo(BACKBONE, &format!("198.51.100.{id}/32")),
            ],
        );
        if physical {
            r.far_ports
                .insert("eth0".into(), (peer.into(), "eth0".into()));
            r.direct.insert("eth0".into(), peer.into());
        }
        if tables {
            r.neighbors.insert(
                ("default".into(), Version::V2, "1".into()),
                BTreeSet::from([ip(&format!("203.0.113.{far}"))]),
            );
        }
        (name, r)
    })
    .collect()
}

#[test]
fn direct_links_or_neighbor_tables_separate_reused_ospf_transit_prefixes() {
    for network in [NetworkType::Broadcast, NetworkType::PointToPoint] {
        for (physical, tables) in [(true, false), (false, true), (true, true)] {
            let built = twin(repeated_transit(network, physical, tables));
            assert!(built.contradicted.is_empty(), "{:?}", built.notes);
            for (name, id, far, other) in [
                ("a1", 1, 2, 4),
                ("a2", 2, 1, 3),
                ("b1", 3, 4, 2),
                ("b2", 4, 3, 1),
            ] {
                let db = db(&built, name, Version::V2);
                assert_eq!(
                    db.neighbors.len(),
                    1,
                    "{network:?} {name} {:?}",
                    db.neighbors
                );
                assert_eq!(db.neighbors[0].router_id, ip(&format!("203.0.113.{far}")));
                assert_eq!(db.neighbors[0].state.as_deref(), Some("FULL"));
                let c = calc(&built, name, &format!("203.0.113.{id}"));
                assert_eq!(route(&c, &format!("198.51.100.{far}/32")).1, 11);
                assert!(c.route(pfx(&format!("198.51.100.{other}/32"))).is_none());
            }
        }
    }
}

#[test]
fn a_contradicted_peer_is_absent_from_ospf_neighbors_on_both_sides() {
    let mut routers = repeated_transit(NetworkType::Broadcast, true, true);
    routers[0].1.neighbors.values_mut().next().unwrap().clear();
    let built = twin(routers);
    for name in ["a1", "a2"] {
        assert!(db(&built, name, Version::V2).neighbors.is_empty(), "{name}");
    }
    assert_eq!(db(&built, "b1", Version::V2).neighbors.len(), 1);
    assert_eq!(
        route(&calc(&built, "b1", "203.0.113.3"), "198.51.100.4/32").1,
        11
    );

    for dev in ["a1", "a2"] {
        assert!(kinds(&built, dev).contains(&"ospf-adjacency-contradicted".to_string()));
        assert!(built.contradicted.contains(&(
            dev.into(),
            "default".into(),
            Version::V2,
            "1".into()
        )));
    }
    let clean = twin(repeated_transit(NetworkType::Broadcast, true, true));
    assert!(clean.contradicted.is_empty());
    assert_eq!(peer_ids(db(&clean, "a1", Version::V2)), [ip("203.0.113.2")]);
    assert_eq!(
        route(&calc(&clean, "a1", "203.0.113.1"), "198.51.100.2/32").1,
        11
    );
}

#[test]
fn a_shared_bridge_island_allows_distinct_local_vrf_names() {
    for same_island in [true, false] {
        let mut a = v2("203.0.113.1", vec![lan("eth0", BACKBONE, "192.0.2.1/30")]);
        let mut b = v2("203.0.113.2", vec![lan("eth0", BACKBONE, "192.0.2.2/30")]);
        b.config.processes[0].vrf = "inside".into();
        a.config.processes[0]
            .interfaces
            .push(lo(BACKBONE, "203.0.113.1/32"));
        b.config.processes[0]
            .interfaces
            .push(lo(BACKBONE, "203.0.113.2/32"));
        a.bridge_islands
            .insert((Version::V2, "eth0".into()), (10, "sw1".into()));
        b.bridge_islands.insert(
            (Version::V2, "eth0".into()),
            (10, if same_island { "sw1" } else { "sw2" }.into()),
        );
        let built = twin(vec![("a", a), ("b", b)]);
        let far = &built.databases[&("b".into(), "inside".into(), Version::V2, "1".into())];
        for (d, rid, peer) in [
            (db(&built, "a", Version::V2), "203.0.113.1", "203.0.113.2"),
            (far, "203.0.113.2", "203.0.113.1"),
        ] {
            let c = compute(d, ip(rid), &OspfProfile::of(Platform::Iosxe));
            assert!(c.gaps.is_empty());
            let dst = format!("{peer}/32");
            if same_island {
                assert_eq!(peer_ids(d), [ip(peer)]);
                assert_eq!(route(&c, &dst).1, 11);
            } else {
                assert!(c.route(pfx(&dst)).is_none());
            }
            assert_eq!(d.neighbors.len(), usize::from(same_island));
        }
    }
}

#[test]
fn duplicate_ospf_router_ids_have_a_gap_only_in_the_colliding_area_instance() {
    let mut routers = repeated_transit(NetworkType::PointToPoint, true, false);
    routers[1].1.config.processes[0].router_id = Some(ip("203.0.113.1"));
    let built = twin(routers.clone());
    for name in ["a1", "a2"] {
        let db = db(&built, name, Version::V2);
        assert!(
            db.gaps
                .iter()
                .chain(&db.own_gaps)
                .any(|g| g.lsa_type == LsaType::Router && g.detail.contains("another process")),
            "{name}: {:?}",
            built.notes
        );
        assert!(db.neighbors.is_empty());
        let rows = db
            .gaps
            .iter()
            .chain(&db.own_gaps)
            .filter(|g| g.detail.contains("another process"))
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].lsa_type, rows[0].lsid, rows[0].area, &rows[0].reach),
            (
                LsaType::Router,
                ip("203.0.113.1"),
                Some(BACKBONE),
                &GapReach::All
            )
        );
    }
    assert_eq!(
        route(&calc(&built, "b1", "203.0.113.3"), "198.51.100.4/32").1,
        11
    );

    routers[1].1.config.processes[0].router_id = Some(ip("203.0.113.2"));
    let b = twin(routers);
    assert_eq!(
        route(&calc(&b, "a1", "203.0.113.1"), "198.51.100.2/32").1,
        11
    );
    assert_eq!(
        calc(&b, "b1", "203.0.113.3"),
        calc(&built, "b1", "203.0.113.3")
    );
}

#[test]
fn a_collected_ospf_neighbor_outside_the_model_has_an_area_gap() {
    let mut r = v2("203.0.113.1", vec![p2p("eth0", BACKBONE, "192.0.2.1/30")]);
    r.neighbors.insert(
        ("default".into(), Version::V2, "1".into()),
        BTreeSet::from([ip("203.0.113.9")]),
    );
    let built = twin(vec![("r", r.clone())]);
    let d = db(&built, "r", Version::V2);
    assert!(d.neighbors.is_empty());
    assert!(
        d.gaps
            .iter()
            .chain(&d.own_gaps)
            .any(|g| g.area == Some(BACKBONE) && g.detail.contains("203.0.113.9"))
    );
    assert!(
        calc(&built, "r", "203.0.113.1")
            .absent_gap(pfx("198.51.100.9/32"))
            .is_some()
    );

    let g = &d.gaps[0];
    assert_eq!(
        (g.lsa_type, g.lsid, g.area, &g.reach),
        (
            LsaType::Router,
            ip("203.0.113.9"),
            Some(BACKBONE),
            &GapReach::FromCost(10)
        )
    );
    assert!(g.detail.contains("no router process"));
    let b = twin(vec![
        ("r", r),
        (
            "peer",
            v2(
                "203.0.113.9",
                vec![
                    p2p("eth0", BACKBONE, "192.0.2.2/30"),
                    lo(BACKBONE, "198.51.100.9/32"),
                ],
            ),
        ),
    ]);
    let c = calc(&b, "r", "203.0.113.1");
    assert!(c.gaps.is_empty());
    assert_eq!(
        route(&c, "198.51.100.9/32"),
        (PathType::IntraArea, 11, vec!["192.0.2.2 on eth0".into()])
    );
}

#[test]
fn an_ospfv3_interface_with_no_global_address_keeps_the_process() {
    let node = |i: u8| {
        let mut link = p2p("eth0", BACKBONE, "2001:db8::1/64");
        link.address = None;
        let mut r = v3_router(
            &format!("203.0.113.{i}"),
            vec![link, lo(BACKBONE, &format!("2001:db8:ffff::{i}/128"))],
            &[("eth0", &format!("fe80::{i}"))],
        );
        r.far_ports
            .insert("eth0".into(), (format!("r{}", 3 - i), "eth0".into()));
        r
    };
    let built = twin(vec![("r1", node(1)), ("r2", node(2))]);
    let db = db(&built, "r1", Version::V3);
    let calc = compute(db, ip("203.0.113.1"), &OspfProfile::of(Platform::Iosxe));
    let remote = calc
        .routes
        .iter()
        .find(|r| r.prefix == pfx("2001:db8:ffff::2/128"))
        .unwrap();
    assert!(remote.unknown.is_none());
    assert_eq!(remote.next_hops[0].gateway.to_string(), "fe80::2");

    assert_eq!(
        (remote.known_type(), remote.known_metric()),
        (Some(PathType::IntraArea), Some(10))
    );
    assert_eq!(
        remote.next_hops,
        [NextHop {
            gateway: "fe80::2".parse().unwrap(),
            interface: Some("eth0".into())
        }]
    );
}

#[test]
fn explicit_circuits_exchange_ospf_routes_across_different_local_vrf_names() {
    // The existing different-VRF control has a prefix alone. Here a
    // reciprocal physical circuit or a validated bridge island proves
    // the shared medium, even when both sites reuse the transit prefix.
    for direct in [true, false] {
        for network in [NetworkType::Broadcast, NetworkType::PointToPoint] {
            let mut routers = repeated_transit(network, direct, false);
            routers[1].1.config.processes[0].vrf = "inside".into();
            if !direct {
                for (name, r) in &mut routers {
                    let bridge = if name.starts_with('a') { "sw1" } else { "sw2" };
                    r.bridge_islands
                        .insert((Version::V2, "eth0".into()), (10, bridge.into()));
                }
            }
            let built = twin(routers);
            for (device, vrf, local, peer, excluded) in [
                ("a1", "default", 1, 2, 4),
                ("a2", "inside", 2, 1, 3),
                ("b1", "default", 3, 4, 2),
                ("b2", "default", 4, 3, 1),
            ] {
                let d = &built.databases[&(device.into(), vrf.into(), Version::V2, "1".into())];
                assert_eq!(d.neighbors.len(), 1, "{device} {:?}", built.notes);
                let computed = compute(
                    d,
                    ip(&format!("203.0.113.{local}")),
                    &OspfProfile::of(Platform::Iosxe),
                );
                assert_eq!(route(&computed, &format!("198.51.100.{peer}/32")).1, 11);
                assert!(
                    computed
                        .route(pfx(&format!("198.51.100.{excluded}/32")))
                        .is_none()
                );
            }
        }
    }
}

#[test]
fn the_external_tag_changes_reimport_without_changing_the_ospf_next_hop() {
    use crate::bgp_common::Lab;
    use rsim_routing::bgp::{
        BaseBgp, Clause, Family, IgpRoute, IgpSource, MatchTerm, OspfRouteType, PolicyBody,
        RedistSource, Redistribution, RouteKey, RoutePolicy, RouteState, compute_on,
    };
    use rsim_routing::ospf::build::BgpRoutes;
    let prefix = pfx("203.0.113.64/26");
    let key = RouteKey::unicast(prefix);
    for platform in [
        Platform::Iosxe,
        Platform::Nxos,
        Platform::Iosxr,
        Platform::FrrTraditional,
        Platform::FrrDatacenter,
    ] {
        let mut previous = None;
        for (explicit, remote, expected) in [
            (None, 65123, 65123),
            (Some(7), 65123, 7),
            (Some(0), 65123, 0),
            (Some(65123), 65124, 65123),
            (None, 65124, 65124),
            (None, 65123, 65123),
        ] {
            let mut r = v2("203.0.113.1", vec![p2p("core", BACKBONE, "192.0.2.1/30")]);
            r.platform = Platform::Iosxe;
            let mut statement = redistribute(Source::Bgp, Some(37), Some(2));
            statement.tag = explicit;
            r.config.processes[0].redistribute = vec![statement];
            let mut bgp = BgpRoutes::default();
            bgp.routes.insert(prefix, false);
            bgp.remote_as.insert(prefix, remote);
            bgp.next_hops
                .insert(prefix, ["198.51.100.1".parse().unwrap()].into());
            r.bgp.insert("default".into(), bgp);
            let mut other = v2("203.0.113.2", vec![p2p("uplink", BACKBONE, "192.0.2.2/30")]);
            other.platform = platform;
            let built = twin(vec![("source", r), ("remote", other)]);
            let calculation = compute(
                db(&built, "remote", Version::V2),
                ip("203.0.113.2"),
                &OspfProfile::of(platform),
            );
            let route = calculation.route(prefix).unwrap();
            assert_eq!(route.tag, Some(expected));
            let route_type = match route.known_type() {
                Some(PathType::External2) => OspfRouteType::External2,
                value => panic!("expected known external type 2 for {platform:?}: {value:?}"),
            };
            assert_eq!(route.spans, [SourceSpan::line("redistribute", 1)]);
            assert_eq!(route.next_hops.len(), 1);
            assert_eq!(route.next_hops[0].gateway.to_string(), "192.0.2.1");
            assert_eq!(route.metric, 37);
            let mut lab = Lab::default();
            let receiver = lab.router("remote", platform, 65101, "203.0.113.2");
            let mut permit = Clause::new(10, true);
            permit.matches.push(MatchTerm::Tag(vec![65123]));
            receiver.policy.policies.insert(
                "ORIGIN".into(),
                RoutePolicy {
                    name: "ORIGIN".into(),
                    body: PolicyBody::RouteMap(vec![permit]),
                    spans: vec![],
                },
            );
            receiver.redistributions.push(Redistribution {
                family: Family::Ipv4Unicast,
                source: RedistSource::Ospf(Some("1".into())),
                ospf_match: Some([OspfRouteType::External2].into()),
                policy: Some("ORIGIN".into()),
                metric: None,
                spans: vec![SourceSpan::line("reimport", 3)],
            });
            lab.input.igp_routes.push(IgpRoute {
                device: "remote".into(),
                vrf: "default".into(),
                prefix,
                distance: Some(110),
                source: IgpSource::Ospf {
                    process: "1".into(),
                    route_type,
                },
                metric: route.metric,
                tag: route.tag,
                next_hop: Some(route.next_hops[0].gateway),
                unknown: route.unknown.clone(),
                spans: route.spans.clone(),
            });
            let result = lab.run();
            if let Some((input, base)) = &previous {
                let held = compute_on(
                    &lab.input,
                    &lab.igp,
                    &BaseBgp {
                        input,
                        result: base,
                        igp: &lab.igp,
                    },
                )
                .unwrap();
                assert_eq!(held, result);
            }
            let state = result.routes.route("remote", "default", &key);
            if expected == 65123 {
                let Some(RouteState::Selected(sel)) = state.as_deref() else {
                    panic!("{platform:?} {state:?}")
                };
                assert_eq!(sel.best.med, Some(37));
                assert_eq!(sel.best.next_hop, Some(IpAddr::V4(ip("192.0.2.1"))));
                for span in [
                    SourceSpan::line("reimport", 3),
                    SourceSpan::line("redistribute", 1),
                ] {
                    assert!(sel.best.spans.contains(&span), "{:?}", sel.best.spans);
                }
            } else {
                assert!(state.is_none(), "{platform:?} {state:?}");
            }
            previous = Some((lab.input, result));
        }
    }
}

#[test]
fn a_timer_mismatch_changes_the_bgp_exit_independently_of_the_search_budget() {
    use crate::bgp_common::{Lab, best, ip as addr, key};
    use rsim_routing::bgp::{
        BaseBgp, ComputeOptions, Convergence, Method, RouteState, compute_with,
    };

    const P: &str = "203.0.113.0/24";
    // r1 reaches its external peer's loopback over OSPF. The other
    // external exit, r2, has two tied peers. Either sends the same AS
    // path to r1, one AS longer than the path r1 receives directly.
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.router("r2", Platform::Iosxe, 65002, "10.255.0.2");
    lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], None);
    lab.neighbor_mut("r1", "192.0.2.1").ebgp_multihop = Some(2);
    for peer in ["192.0.2.5", "192.0.2.9"] {
        lab.seed("r2", peer, 64501, P, &[64501], None);
    }
    let mut previous = lab.igp.clone();
    let mut result = lab.run();
    for (local, remote) in [
        ((10, 40), (10, 40)),
        ((10, 40), (5, 40)),
        ((5, 40), (5, 40)),
        ((5, 20), (5, 40)),
        ((10, 40), (10, 40)),
    ] {
        let mut r1 = v2(
            "10.255.0.1",
            vec![p2p("uplink", BACKBONE, "198.51.100.1/30")],
        );
        let mut peer = v2(
            "192.0.2.1",
            vec![
                p2p("edge", BACKBONE, "198.51.100.2/30"),
                lo(BACKBONE, "192.0.2.1/32"),
            ],
        );
        r1.timers.insert((Version::V2, "uplink".into()), local);
        peer.timers.insert((Version::V2, "edge".into()), remote);
        let built = twin(vec![("r1", r1), ("external", peer)]);
        let routes = calc(&built, "r1", "10.255.0.1");
        // RFC 2328 section 10.5 requires both fields of the received
        // Hello to agree, even over a point-to-point interface.
        let up = local == remote;
        for device in ["r1", "external"] {
            assert_eq!(
                db(&built, device, Version::V2).neighbors.len(),
                usize::from(up)
            );
            assert_eq!(
                kinds(&built, device)
                    .iter()
                    .any(|k| k == "ospf-adjacency-mismatch"),
                !up
            );
        }
        let mut current = lab.igp.clone();
        let hop = ("r1".to_string(), addr("192.0.2.1"));
        if let Some(r) = routes.route(pfx("192.0.2.1/32")) {
            assert!(up);
            assert_eq!(r.known_metric(), Some(11));
            assert_eq!(r.next_hops.len(), 1);
            assert_eq!(r.next_hops[0].gateway, addr("198.51.100.2"));
            current.costs.insert(hop, r.metric);
        } else {
            assert!(!up);
            current.unresolved.insert(hop);
        }
        for options in [
            ComputeOptions::default(),
            ComputeOptions {
                limit: 0,
                round_events: true,
            },
            ComputeOptions::default(),
        ] {
            let full = compute_with(&lab.input, &current, &options, None).unwrap();
            let held = compute_with(
                &lab.input,
                &current,
                &options,
                Some(&BaseBgp {
                    input: &lab.input,
                    igp: &previous,
                    result: &result,
                }),
            )
            .unwrap();
            assert_eq!(held, full, "{local:?} {remote:?} {options:?}");
            let group = &full.groups[0];
            if options.limit == 0 {
                assert!(group.parts.iter().any(|p| p.method == Method::StepLimit));
                assert!(matches!(group.convergence, Convergence::Unknown { .. }));
            } else {
                let Convergence::MultipleStableOutcomes { outcomes } = &group.convergence else {
                    panic!("{:?}", group.convergence)
                };
                assert_eq!(group.outcome_count(), Some(2));
                let at = full.routes.at("r2", "default", &key(P)).unwrap();
                let exits: BTreeSet<_> = outcomes
                    .iter()
                    .map(|o| match &o.routes[&at] {
                        RouteState::Selected(s) => s.best.next_hop.unwrap(),
                        RouteState::Unknown(u) => panic!("{u}"),
                    })
                    .collect();
                assert_eq!(
                    exits,
                    BTreeSet::from([addr("192.0.2.5"), addr("192.0.2.9")])
                );
                let gateway = if up { "192.0.2.1" } else { "10.0.0.2" };
                assert_eq!(
                    best(&full, "r1", P).unwrap().best.next_hop,
                    Some(addr(gateway))
                );
            }
            previous = current.clone();
            result = full;
        }
    }
}
