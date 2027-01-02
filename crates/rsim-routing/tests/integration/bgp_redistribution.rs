//! The redistribution into BGP, the EVPN IP prefix routes of the VRFs, the
//! VRF leaks by route target, and the rounds over a mutual redistribution
//! of OSPF and BGP.

use crate::bgp_common;

use std::collections::BTreeSet;
use std::net::IpAddr;

use bgp_common::*;
use rsim_core::Prefix;
use rsim_routing::Platform;
use rsim_routing::bgp::{
    AdminValue, Asn, BgpInput, BgpOrigin, BgpProcess, BgpResult, Clause, ConvergenceKind,
    ExtCommunity, Family, IgpRoute, IgpSource, IgpView, Leaked, LocalOrigin, MatchTerm,
    OspfRouteType, PolicyBody, PrefixList, RedistSource, Redistribution, Resolution,
    RouteDistinguisher, RouteKey, RoutePolicy, RouteState, Session, SessionEnd, SessionKind,
    compute, install_candidates, overlay_candidates,
};
use rsim_routing::rounds::{self, Rounds};

mod tag_distance;

/// An IGP view by device, VRF and next hop. A next hop resolves with the
/// cost 0 unless it is in `unknown`.
#[derive(Clone, Debug, Default)]
struct View {
    unknown: BTreeSet<(String, String, IpAddr)>,
}

impl IgpView for View {
    fn resolve(&self, device: &str, vrf: &str, nh: IpAddr) -> Resolution {
        if self
            .unknown
            .contains(&(device.to_string(), vrf.to_string(), nh))
        {
            Resolution::Unknown("not in the test view".to_string())
        } else {
            Resolution::Resolved { cost: 0 }
        }
    }

    fn network_route(
        &self,
        _device: &str,
        _vrf: &str,
        _prefix: Prefix,
    ) -> rsim_routing::bgp::NetworkRoute {
        rsim_routing::bgp::NetworkRoute::Absent
    }
}

fn route(device: &str, vrf: &str, prefix: &str, source: IgpSource, metric: u32) -> IgpRoute {
    IgpRoute {
        device: device.to_string(),
        distance: None,
        vrf: vrf.to_string(),
        prefix: pfx(prefix),
        source,
        metric,
        tag: None,
        next_hop: None,
        unknown: None,
        spans: Vec::new(),
    }
}

fn redistribute(source: RedistSource, policy: Option<&str>) -> Redistribution {
    Redistribution {
        family: Family::Ipv4Unicast,
        source,
        ospf_match: None,
        policy: policy.map(str::to_string),
        metric: None,
        spans: Vec::new(),
    }
}

fn at(device: &str, vrf: &str, prefix: &str) -> (String, String, RouteKey) {
    (device.to_string(), vrf.to_string(), key(prefix))
}

/// The state of the route `at` of `r`.
fn get(r: &BgpResult, (device, vrf, key): &(String, String, RouteKey)) -> Option<RouteState> {
    r.routes.route(device, vrf, key).map(|s| s.into_owned())
}

fn selected(
    r: &BgpResult,
    device: &str,
    vrf: &str,
    prefix: &str,
) -> Option<rsim_routing::bgp::Selection> {
    match get(r, &at(device, vrf, prefix))? {
        RouteState::Selected(s) => Some((*s).clone()),
        RouteState::Unknown(_) => None,
    }
}

fn rt(s: &str) -> AdminValue {
    s.parse().unwrap()
}

const OSPF: IgpSource = IgpSource::Ospf {
    process: String::new(),
    route_type: OspfRouteType::Internal,
};

#[test]
fn a_route_map_filters_the_connected_routes_and_a_default_route_needs_default_information() {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.router("r2", Platform::Iosxe, 65002, "10.255.0.2");
    lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
    let mut c = Clause::new(10, true);
    c.matches.push(MatchTerm::PrefixSet(PrefixList::set(&[(
        pfx("10.10.0.0/16"),
        16,
        24,
    )])));
    let r1 = lab.proc("r1");
    r1.policy.policies.insert(
        "C".to_string(),
        RoutePolicy {
            name: "C".to_string(),
            body: PolicyBody::RouteMap(vec![c]),
            spans: Vec::new(),
        },
    );
    r1.redistributions = vec![
        redistribute(RedistSource::Connected, Some("C")),
        redistribute(RedistSource::Static, None),
    ];
    lab.input.igp_routes = vec![
        route("r1", "default", "10.10.1.0/24", IgpSource::Connected, 0),
        route("r1", "default", "10.20.1.0/24", IgpSource::Connected, 0),
        route("r1", "default", "0.0.0.0/0", IgpSource::Static, 0),
    ];
    let r = lab.run();
    let s = best(&r, "r1", "10.10.1.0/24").expect("the permitted connected route");
    assert_eq!(
        s.best.peer.kind,
        SessionKind::Local(LocalOrigin::Redistribute)
    );
    assert_eq!(s.best.origin, BgpOrigin::Incomplete);
    assert_eq!(s.best.weight, 32_768);
    assert_eq!(s.best.next_hop, None);
    let s = best(&r, "r2", "10.10.1.0/24").expect("the route at the eBGP peer");
    assert_eq!(as_path_of(&r, "r2", "10.10.1.0/24"), Some(vec![65001]));
    assert_eq!(s.best.med, Some(0));
    assert!(state(&r, "r1", "10.20.1.0/24").is_none());
    assert!(state(&r, "r1", "0.0.0.0/0").is_none());
    assert!(
        !install_candidates(&r, &lab.input.processes)
            .contains_key(&("r1".to_string(), "default".to_string()))
    );
    lab.proc("r1").default_originate.insert(Family::Ipv4Unicast);
    let r = lab.run();
    assert!(best(&r, "r2", "0.0.0.0/0").is_some());
}

#[test]
fn ios_xe_offers_only_internal_ospf_routes_and_a_match_clause_or_ios_xr_offers_externals() {
    let ext = IgpSource::Ospf {
        process: "1".to_string(),
        route_type: OspfRouteType::External2,
    };
    let int = IgpSource::Ospf {
        process: "1".to_string(),
        route_type: OspfRouteType::Internal,
    };
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.proc("r1").redistributions = vec![redistribute(RedistSource::Ospf(Some("1".into())), None)];
    lab.input.igp_routes = vec![
        route("r1", "default", "10.1.0.0/24", int, 30),
        route("r1", "default", "10.2.0.0/24", ext, 20),
    ];
    let r = lab.run();
    assert_eq!(best(&r, "r1", "10.1.0.0/24").unwrap().best.med, Some(30));
    assert!(state(&r, "r1", "10.2.0.0/24").is_none());
    let mut types = BTreeSet::from([OspfRouteType::Internal, OspfRouteType::External2]);
    lab.proc("r1").redistributions[0].ospf_match = Some(types.clone());
    assert!(best(&lab.run(), "r1", "10.2.0.0/24").is_some());
    types.remove(&OspfRouteType::External2);
    lab.proc("r1").redistributions[0].ospf_match = None;
    lab.proc("r1").platform = Some(Platform::Iosxr);
    assert!(best(&lab.run(), "r1", "10.2.0.0/24").is_some());
    // Another OSPF process is not redistributed.
    lab.proc("r1").redistributions[0].source = RedistSource::Ospf(Some("2".into()));
    assert!(state(&lab.run(), "r1", "10.1.0.0/24").is_none());
}

#[test]
fn an_ospf_route_with_no_known_process_or_type_is_unknown_for_each_ospf_statement() {
    crate::cases::check!(
        an_ospf_route_with_no_known_process_or_type_is_unknown_for_each_ospf_statement_case,
        an_unknown_route_of_the_route_table_makes_its_redistributed_route_unknown,
    );
}

fn an_ospf_route_with_no_known_process_or_type_is_unknown_for_each_ospf_statement_case() {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.proc("r1").redistributions = vec![redistribute(RedistSource::Ospf(Some("1".into())), None)];
    let mut r = route("r1", "default", "10.4.0.0/24", IgpSource::OspfNotKnown, 0);
    r.unknown = Some("ospfv2 database gap: an external LSA is left out".to_string());
    lab.input.igp_routes = vec![r];
    let out = lab.run();
    let Some(RouteState::Unknown(u)) = state(&out, "r1", "10.4.0.0/24") else {
        panic!("{:?}", out.routes);
    };
    assert!(
        u.to_string().contains("redistributed route not known"),
        "{u}"
    );
    lab.proc("r1").redistributions[0].source = RedistSource::Connected;
    assert!(state(&lab.run(), "r1", "10.4.0.0/24").is_none());
}

fn an_unknown_route_of_the_route_table_makes_its_redistributed_route_unknown() {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Nxos, 65001, "10.255.0.1");
    lab.proc("r1").redistributions = vec![redistribute(RedistSource::Ospf(None), None)];
    let mut r = route("r1", "default", "10.3.0.0/24", OSPF, 10);
    r.unknown = Some("database gap".to_string());
    lab.input.igp_routes = vec![r];
    let out = lab.run();
    let Some(RouteState::Unknown(u)) = state(&out, "r1", "10.3.0.0/24") else {
        panic!("{:?}", out.routes);
    };
    assert!(
        u.to_string().contains("redistributed route not known"),
        "{u}"
    );
}

#[test]
fn uncertain_redistribution_keeps_the_source_route_unless_a_peer_can_compete() {
    use rsim_routing::bgp::{BaseBgp, Reason, Unknown, compute_on};

    let mut local = Lab::default();
    let prefix = "203.0.113.0/24";
    let control = "198.51.100.0/24";
    let p = local.router("r1", Platform::Iosxe, 65001, "192.0.2.1");
    p.redistributions = vec![redistribute(RedistSource::Ospf(None), None)];
    let mut igp = route("r1", "default", prefix, OSPF, 30);
    igp.unknown = Some("unread metric".into());
    local.input.igp_routes.push(igp);
    local.seed("r1", "192.0.2.2", 64500, control, &[64500], None);
    let vrf = ("r1".to_string(), "default".to_string());
    let profile = local.get("r1").profile().unwrap();
    let check = |lab: &Lab, result: &BgpResult, expected: Option<u8>| {
        let at = result.routes.at("r1", "default", &key(prefix)).unwrap();
        assert!(matches!(
            result.routes.get(at).as_deref(),
            Some(RouteState::Unknown(_))
        ));
        let distance = result.unknown_install_distance(at, Some(&profile), 20);
        assert_eq!(distance, expected);
        assert_eq!(
            result.unknown_distance(at, &profile),
            expected.unwrap_or(rsim_routing::UNKNOWN_DISTANCE)
        );
        let routes = install_candidates(result, &lab.input.processes);
        let installed = &routes[&vrf];
        assert_eq!(installed.len(), 1 + usize::from(expected.is_some()));
        let peer = installed.iter().find(|c| c.prefix == pfx(control)).unwrap();
        assert_eq!(peer.distance, 20);
        assert_eq!(peer.gateways, [ip("192.0.2.2")]);
        let maybe = installed.iter().find(|c| c.prefix == pfx(prefix));
        assert_eq!(maybe.map(|c| c.distance), expected);
        assert!(maybe.is_none_or(|c| c.route.unknown_reason().is_some()));
    };
    let original = local.run();
    check(&local, &original, None);
    for (peer_as, distance) in [(64501, 20), (65001, 200)] {
        let mut competing = local.clone();
        competing.seed("r1", "192.0.2.3", peer_as, prefix, &[64501], None);
        competing.input.seeds.last_mut().unwrap().received = false;
        let result = competing.run();
        check(&competing, &result, Some(distance));
        for (now, before, previous, fresh) in [
            (&competing, &local, &original, &result),
            (&local, &competing, &result, &original),
        ] {
            let held = compute_on(
                &now.input,
                &now.igp,
                &BaseBgp {
                    input: &before.input,
                    igp: &before.igp,
                    result: previous,
                },
            )
            .unwrap();
            assert_eq!(held, *fresh);
        }
        competing
            .igp
            .unresolved
            .insert(("r1".into(), ip("192.0.2.3")));
        check(&competing, &competing.run(), None);
    }
    let mut missing = local.clone();
    missing
        .proc("r1")
        .uncovered
        .insert(pfx(prefix), [ip("192.0.2.2")].into());
    check(&missing, &missing.run(), Some(20));

    // Replacing a completed decision with an unfinished one removes
    // the proof on the clone and leaves the original intact.
    let mut stopped = original.clone();
    let at = stopped.routes.at("r1", "default", &key(prefix)).unwrap();
    stopped.routes.set(
        at,
        RouteState::Unknown(Unknown::new(Reason::ResourceLimit, "replay")),
    );
    check(&local, &stopped, Some(20));
    let routes = install_candidates(&stopped, &local.input.processes);
    let row = routes[&vrf]
        .iter()
        .find(|c| c.prefix == pfx(prefix))
        .unwrap();
    assert_eq!(
        row.route.unknown_code().unwrap().0,
        rsim_core::ReasonCode::RoutingBudget
    );
    check(&local, &original, None);
}

#[test]
fn an_unobserved_alternative_keeps_its_session_distance() {
    use rsim_routing::bgp::{BaseBgp, Reason, compute_on};
    let mut lab = Lab::default();
    let prefix = "203.0.113.0/24";
    let p = lab.router("r1", Platform::Iosxe, 65001, "192.0.2.1");
    let inside = ip("192.0.2.2");
    let outside = ip("192.0.2.3");
    let missing = ip("192.0.2.4");
    p.neighbors
        .insert(inside, neighbor("192.0.2.2", 65001, "192.0.2.1"));
    p.neighbors
        .insert(outside, neighbor("192.0.2.3", 65002, "192.0.2.1"));
    let mut prior = None;
    for (peers, distance) in [
        (vec![inside], 200),
        (vec![inside, outside], 20),
        (vec![inside, missing], 20),
        (vec![inside], 200),
    ] {
        lab.proc("r1")
            .uncovered
            .insert(pfx(prefix), peers.into_iter().collect());
        let r = lab.run();
        assert!(
            matches!(state(&r, "r1", prefix), Some(RouteState::Unknown(u)) if u.reason == Reason::AlternativesNotCollected)
        );
        let installs = install_candidates(&r, &lab.input.processes);
        let rows = &installs[&("r1".into(), "default".into())];
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].prefix, rows[0].distance), (pfx(prefix), distance));
        assert!(rows[0].route.unknown_reason().is_some());
        if let Some((before, previous)) = &prior {
            let held = compute_on(
                &lab.input,
                &lab.igp,
                &BaseBgp {
                    input: before,
                    igp: &lab.igp,
                    result: previous,
                },
            )
            .unwrap();
            assert_eq!(held, r);
        }
        prior = Some((lab.input.clone(), r));
    }
}

#[test]
fn an_uncertain_network_can_install_an_aggregate_and_a_route_at_its_peer() {
    use rsim_routing::bgp::Aggregate;
    let mut lab = Lab::default();
    let prefix = "203.0.113.0/25";
    let summary = "203.0.113.0/24";
    lab.router("a", Platform::Nxos, 65001, "192.0.2.1");
    lab.router("b", Platform::Iosxe, 65002, "192.0.2.2");
    lab.peer("a", "192.0.2.1", "b", "192.0.2.2");
    lab.originate("a", prefix);
    let p = lab.proc("a");
    let mut clause = Clause::new(10, true);
    clause
        .matches
        .push(MatchTerm::Unhandled("unread condition".into()));
    p.policy.policies.insert(
        "CHECK".into(),
        RoutePolicy {
            name: "CHECK".into(),
            body: PolicyBody::RouteMap(vec![clause]),
            spans: vec![],
        },
    );
    p.networks[0].policy = Some("CHECK".into());
    p.aggregates.push(Aggregate {
        key: key(summary),
        summary_only: false,
        as_set: false,
        spans: vec![],
    });
    let r = lab.run();
    let rows = install_candidates(&r, &lab.input.processes);
    for device in ["a", "b"] {
        for target in [prefix, summary] {
            assert!(
                matches!(state(&r, device, target), Some(RouteState::Unknown(_))),
                "{:?}",
                r.routes
            );
        }
    }
    let installs = |device: &str| {
        rows[&(device.into(), "default".into())]
            .iter()
            .map(|c| {
                assert!(c.route.unknown_reason().is_some());
                (c.prefix, c.distance)
            })
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(installs("a"), [(pfx(summary), 220)].into());
    assert_eq!(
        installs("b"),
        [(pfx(summary), 20), (pfx(prefix), 20)].into()
    );
    let Some(RouteState::Unknown(u)) = state(&r, "a", prefix) else {
        unreachable!()
    };
    assert!(
        u.details.iter().any(|d| d.contains("unread condition")),
        "{u}"
    );
    for permit in [false, true] {
        let PolicyBody::RouteMap(map) =
            &mut lab.proc("a").policy.policies.get_mut("CHECK").unwrap().body
        else {
            panic!()
        };
        *map = vec![Clause::new(10, permit)];
        let known = lab.run();
        for d in ["a", "b"] {
            for p in [prefix, summary] {
                if permit {
                    assert!(best(&known, d, p).is_some());
                } else {
                    assert!(state(&known, d, p).is_none());
                }
            }
        }
    }
}

#[test]
fn an_unresolved_local_export_competes_only_in_the_importing_vrf() {
    let mut a = BgpProcess::new(
        "d1",
        "A",
        Some(Platform::Iosxe),
        Asn(65000),
        v4("192.0.2.1"),
    );
    let b = BgpProcess::new(
        "d1",
        "B",
        Some(Platform::Iosxe),
        Asn(65000),
        v4("192.0.2.1"),
    );
    a.targets.export = [rt("65000:1")].into();
    a.redistributions
        .push(redistribute(RedistSource::Static, None));
    let target = "203.0.113.0/24";
    let mut source = route("d1", "A", target, IgpSource::Static, 1);
    source.unknown = Some("unread metric".into());
    let mut input = BgpInput {
        processes: vec![a, b],
        igp_routes: vec![source],
        ..Default::default()
    };
    for imported in [true, false, true] {
        input.processes[1].targets.import = if imported {
            [rt("65000:1")].into()
        } else {
            [rt("65000:2")].into()
        };
        let r = compute(&input, &View::default()).unwrap();
        assert!(matches!(
            get(&r, &at("d1", "A", target)),
            Some(RouteState::Unknown(_))
        ));
        assert_eq!(get(&r, &at("d1", "B", target)).is_some(), imported);
        for vrf in if imported {
            &["A", "B"][..]
        } else {
            &["A"][..]
        } {
            let Some(RouteState::Unknown(u)) = get(&r, &at("d1", vrf, target)) else {
                panic!("{vrf}")
            };
            assert!(u.to_string().contains("unread metric"), "{u}");
        }
        let mut complete = input.clone();
        complete.igp_routes[0].unknown = None;
        let restored = compute(&complete, &View::default()).unwrap();
        assert!(selected(&restored, "d1", "A", target).is_some());
        assert_eq!(selected(&restored, "d1", "B", target).is_some(), imported);
        let inst = install_candidates(&r, &input.processes);
        assert_eq!(inst.len(), usize::from(imported));
        if imported {
            let rows = &inst[&("d1".into(), "B".into())];
            assert_eq!(rows.len(), 1);
            assert_eq!((rows[0].prefix, rows[0].distance), (pfx(target), 200));
            assert!(rows[0].route.unknown_reason().is_some());
        }
    }
}

/// A process of a VRF of a leaf with the EVPN targets of the VNI
/// `rt_value`, its route distinguisher and its tunnel end.
fn tenant(device: &str, router_id: &str, rt_value: &str, tunnel_end: &str) -> BgpProcess {
    let mut p = BgpProcess::new(device, "A", Some(Platform::Nxos), Asn(65100), v4(router_id));
    p.targets.rd = Some(RouteDistinguisher(
        format!("{router_id}:3").parse().unwrap(),
    ));
    p.targets.evpn_export = BTreeSet::from([rt(rt_value)]);
    p.targets.evpn_import = BTreeSet::from([rt(rt_value)]);
    p.targets.advertise_evpn = true;
    p.targets.evpn_next_hop = Some(ip(tunnel_end));
    p.redistributions = vec![redistribute(RedistSource::Connected, None)];
    p
}

/// The EVPN fabric: the spine s1 reflects the EVPN routes of the leaves l1,
/// l2 and l3 of AS 65100. l1 and l2 import the target 65100:50001, and l3
/// imports 65100:99 only.
fn fabric() -> BgpInput {
    let mut input = BgpInput::default();
    let mut s1 = BgpProcess::new(
        "s1",
        "default",
        Some(Platform::Nxos),
        Asn(65100),
        v4("10.0.0.1"),
    );
    for (leaf, addr) in [
        ("l1", "10.0.0.11"),
        ("l2", "10.0.0.12"),
        ("l3", "10.0.0.13"),
    ] {
        let mut d = BgpProcess::new(leaf, "default", Some(Platform::Nxos), Asn(65100), v4(addr));
        let mut n = neighbor("10.0.0.1", 65100, addr);
        n.activated = BTreeSet::from([Family::EvpnIpPrefix]);
        d.neighbors.insert(ip("10.0.0.1"), n);
        let mut n = neighbor(addr, 65100, "10.0.0.1");
        n.activated = BTreeSet::from([Family::EvpnIpPrefix]);
        n.route_reflector_client = true;
        s1.neighbors.insert(ip(addr), n);
        input.processes.push(d);
        input.sessions.push(Session {
            a: SessionEnd {
                device: "s1".to_string(),
                vrf: "default".to_string(),
                neighbor: ip(addr),
            },
            b: SessionEnd {
                device: leaf.to_string(),
                vrf: "default".to_string(),
                neighbor: ip("10.0.0.1"),
            },
        });
    }
    input.processes.push(s1);
    input
        .processes
        .push(tenant("l1", "10.0.0.11", "65100:50001", "192.0.2.11"));
    input
        .processes
        .push(tenant("l2", "10.0.0.12", "65100:50001", "192.0.2.12"));
    let mut l3 = tenant("l3", "10.0.0.13", "65100:99", "192.0.2.13");
    l3.targets.evpn_export.clear();
    l3.targets.advertise_evpn = false;
    l3.redistributions.clear();
    input.processes.push(l3);
    input.igp_routes = vec![
        route("l1", "A", "10.1.1.0/24", IgpSource::Connected, 0),
        route("l2", "A", "10.1.2.0/24", IgpSource::Connected, 0),
    ];
    input
}

#[test]
fn a_vrf_imports_the_evpn_routes_of_its_target_with_the_tunnel_end_of_the_far_leaf() {
    let input = fabric();
    let view = View::default();
    let r = compute(&input, &view).unwrap();
    let s = selected(&r, "l2", "A", "10.1.1.0/24").expect("the route of l1 at l2");
    assert_eq!(
        s.best.leaked,
        Some(Box::new(Leaked {
            vrf: "default".to_string(),
            evpn: true
        }))
    );
    assert_eq!(s.best.next_hop, Some(ip("192.0.2.11")));
    assert_eq!(s.best.peer.kind, SessionKind::Ibgp);
    assert_eq!(s.best.peer.address, Some(ip("10.0.0.1")));
    assert_eq!(s.best.cluster_list, vec![v4("10.0.0.1")]);
    assert_eq!(s.best.peer.router_id, Some(v4("10.0.0.11")));
    // The advertisement of the imported path to an iBGP neighbour of the
    // VRF is not known on NX-OS.
    let l2 = input
        .processes
        .iter()
        .find(|p| p.device == "l2" && p.vrf == "A")
        .unwrap();
    let ce = neighbor("198.51.100.2", 65100, "198.51.100.1");
    match rsim_routing::bgp::export(l2, &ce, ip("198.51.100.1"), &key("10.1.1.0/24"), &s.best) {
        rsim_routing::bgp::Offer::Unknown(u) => {
            assert_eq!(u.reason, rsim_routing::bgp::Reason::VendorRuleNotKnown)
        }
        o => panic!("{o:?}"),
    }
    assert!(
        s.best
            .ext_communities
            .contains(&ExtCommunity::RouteTarget(rt("65100:50001")))
    );
    // The EVPN route at the spine has the route distinguisher of the VRF of
    // l1.
    let rd = RouteDistinguisher("10.0.0.11:3".parse().unwrap());
    let evpn = (
        "s1".to_string(),
        "default".to_string(),
        RouteKey::evpn_ip_prefix(rd, pfx("10.1.1.0/24")),
    );
    assert!(matches!(get(&r, &evpn), Some(RouteState::Selected(_))));
    // l1 holds its own route, and l3 imports no route of another target.
    let own = selected(&r, "l1", "A", "10.1.1.0/24").unwrap();
    assert_eq!(
        own.best.peer.kind,
        SessionKind::Local(LocalOrigin::Redistribute)
    );
    assert!(get(&r, &at("l3", "A", "10.1.1.0/24")).is_none());
    // The VRF installs the imported route through the tunnel end, with the
    // iBGP distance.
    let overlay = overlay_candidates(&r, &input.processes);
    let c = &overlay[&("l2".to_string(), "A".to_string())];
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].prefix, pfx("10.1.1.0/24"));
    assert_eq!(c[0].tunnel_ends, vec![ip("192.0.2.11")]);
    assert_eq!(c[0].distance, 200);
    let plain = install_candidates(&r, &input.processes);
    assert!(
        plain
            .get(&("l2".to_string(), "A".to_string()))
            .is_none_or(|v| v.iter().all(|c| c.prefix != pfx("10.1.1.0/24")))
    );
}

#[test]
fn the_tunnel_end_of_an_imported_route_resolves_in_the_default_vrf() {
    let input = fabric();
    let mut view = View::default();
    view.unknown
        .insert(("l2".to_string(), "A".to_string(), ip("192.0.2.11")));
    let r = compute(&input, &view).unwrap();
    assert!(selected(&r, "l2", "A", "10.1.1.0/24").is_some());
    let mut view = View::default();
    view.unknown
        .insert(("l2".to_string(), "default".to_string(), ip("192.0.2.11")));
    let r = compute(&input, &view).unwrap();
    let Some(RouteState::Unknown(u)) = get(&r, &at("l2", "A", "10.1.1.0/24")) else {
        panic!("{:?}", get(&r, &at("l2", "A", "10.1.1.0/24")));
    };
    assert!(u.to_string().contains("next hop not resolved"), "{u}");
}

#[test]
fn a_vrf_does_not_import_a_path_with_its_own_tunnel_end_as_the_next_hop() {
    let mut input = fabric();
    for p in input
        .processes
        .iter_mut()
        .filter(|p| p.device == "l2" && p.vrf == "A")
    {
        p.targets.evpn_next_hop = Some(ip("192.0.2.11"));
    }
    let r = compute(&input, &View::default()).unwrap();
    assert!(
        r.groups
            .iter()
            .all(|g| g.convergence.kind() == ConvergenceKind::Converged),
        "{:?}",
        r.groups
    );
    assert!(get(&r, &at("l2", "A", "10.1.1.0/24")).is_none());
    assert!(get(&r, &at("l1", "A", "10.1.2.0/24")).is_none());
    assert!(selected(&r, "l1", "A", "10.1.1.0/24").is_some());
}

#[test]
fn a_vrf_that_imports_one_prefix_from_2_leaves_through_the_reflector_converges() {
    let mut input = fabric();
    input
        .igp_routes
        .push(route("l2", "A", "10.1.1.0/24", IgpSource::Connected, 0));
    for p in input.processes.iter_mut().filter(|p| p.device == "l3") {
        p.targets.evpn_import = BTreeSet::from([rt("65100:50001")]);
    }
    let r = compute(&input, &View::default()).unwrap();
    assert!(
        r.groups
            .iter()
            .all(|g| g.convergence.kind() == ConvergenceKind::Converged),
        "{:?}",
        r.groups
    );
    let s = selected(&r, "l3", "A", "10.1.1.0/24").expect("the imported route at l3");
    assert!(s.best.leaked.as_ref().is_some_and(|l| l.evpn));
    let ends: BTreeSet<IpAddr> = [ip("192.0.2.11"), ip("192.0.2.12")].into();
    assert!(
        ends.contains(&s.best.next_hop.unwrap()),
        "{:?}",
        s.best.next_hop
    );
    let advertisements = r
        .routes
        .iter()
        .filter_map(|(at, row)| {
            let k = r.routes.key(at).unwrap();
            if r.routes.device(at).unwrap() != "l3"
                || k.family != Family::EvpnIpPrefix
                || k.prefix != pfx("10.1.1.0/24")
            {
                return None;
            }
            let RouteState::Selected(s) = row.as_ref() else {
                panic!("{row:?}")
            };
            Some((k.rd.unwrap(), s.best.next_hop.unwrap()))
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(advertisements.len(), 2);
    assert_eq!(
        advertisements.values().copied().collect::<BTreeSet<_>>(),
        ends
    );
    for (withdraw, remaining) in [("l1", "192.0.2.12"), ("l2", "192.0.2.11")] {
        let mut changed = input.clone();
        changed
            .igp_routes
            .retain(|route| route.device != withdraw || route.prefix != pfx("10.1.1.0/24"));
        let converged = compute(&changed, &View::default()).unwrap();
        assert_eq!(
            selected(&converged, "l3", "A", "10.1.1.0/24")
                .unwrap()
                .best
                .next_hop,
            Some(ip(remaining))
        );
    }
}

#[test]
fn a_vrf_with_no_tunnel_end_gives_unknown_evpn_routes() {
    crate::cases::check!(
        a_vrf_with_no_tunnel_end_gives_unknown_evpn_routes_case,
        an_importing_vrf_with_no_tunnel_end_gives_an_unknown_imported_route,
    );
}

fn a_vrf_with_no_tunnel_end_gives_unknown_evpn_routes_case() {
    let mut input = fabric();
    for p in input.processes.iter_mut().filter(|p| p.device == "l1") {
        p.targets.evpn_next_hop = None;
    }
    let r = compute(&input, &View::default()).unwrap();
    let Some(RouteState::Unknown(u)) = get(&r, &at("l2", "A", "10.1.1.0/24")) else {
        panic!("{:?}", get(&r, &at("l2", "A", "10.1.1.0/24")));
    };
    assert!(u.to_string().contains("tunnel end not known"), "{u}");
}

fn an_importing_vrf_with_no_tunnel_end_gives_an_unknown_imported_route() {
    let mut input = fabric();
    for p in input
        .processes
        .iter_mut()
        .filter(|p| p.device == "l2" && p.vrf == "A")
    {
        p.targets.evpn_next_hop = None;
    }
    let r = compute(&input, &View::default()).unwrap();
    let Some(RouteState::Unknown(u)) = get(&r, &at("l2", "A", "10.1.1.0/24")) else {
        panic!("{:?}", get(&r, &at("l2", "A", "10.1.1.0/24")));
    };
    assert!(u.to_string().contains("tunnel end not known"), "{u}");
}

#[test]
fn a_vrf_leak_by_route_target_copies_the_selection_with_weight_0_and_once() {
    let mut input = BgpInput::default();
    let mut a = BgpProcess::new("d1", "A", Some(Platform::Iosxe), Asn(65000), v4("10.0.0.1"));
    a.targets.export = BTreeSet::from([rt("65000:1")]);
    a.redistributions = vec![redistribute(RedistSource::Connected, None)];
    let mut b = BgpProcess::new("d1", "B", Some(Platform::Iosxe), Asn(65000), v4("10.0.0.1"));
    b.targets.import = BTreeSet::from([rt("65000:1")]);
    b.targets.export = BTreeSet::from([rt("65000:2")]);
    let mut c = BgpProcess::new("d1", "C", Some(Platform::Iosxe), Asn(65000), v4("10.0.0.1"));
    c.targets.import = BTreeSet::from([rt("65000:2")]);
    input.processes = vec![a, b, c];
    input.igp_routes = vec![route("d1", "A", "10.5.0.0/24", IgpSource::Connected, 0)];
    let r = compute(&input, &View::default()).unwrap();
    let s = selected(&r, "d1", "B", "10.5.0.0/24").expect("the leaked route");
    assert_eq!(s.best.weight, 0);
    assert_eq!(
        s.best.leaked,
        Some(Box::new(Leaked {
            vrf: "A".to_string(),
            evpn: false
        }))
    );
    assert!(
        s.best
            .ext_communities
            .contains(&ExtCommunity::RouteTarget(rt("65000:1")))
    );
    assert!(get(&r, &at("d1", "C", "10.5.0.0/24")).is_none());
    let inst = install_candidates(&r, &input.processes);
    let b = &inst[&("d1".to_string(), "B".to_string())][0];
    assert!(
        b.route
            .unknown_reason()
            .unwrap()
            .contains("next hop in vrf A not installed")
    );
}

#[path = "ospf_routers.rs"]
mod ospf_routers;

fn ospf_export(input: rsim_routing::ospf::build::BgpRoutes, prefix: Prefix) -> bool {
    use ospf::config::{Redistribute, Source};
    use ospf_routers::{p2p, v2};
    use rsim_routing::ospf::{
        self, BACKBONE, Body, LsaType, NextHop, OspfProfile, PathType, Version,
    };
    let mut sender = v2("10.255.0.1", vec![p2p("core", BACKBONE, "10.0.0.1/30")]);
    sender.bgp.insert("default".into(), input);
    sender.config.processes[0].redistribute.push(Redistribute {
        source: Source::Bgp,
        tag: None,
        metric: Some(20),
        metric_type: Some(2),
        route_map: None,
        span: rsim_core::SourceSpan::line("r1", 1),
    });
    let receiver = v2("10.255.0.2", vec![p2p("uplink", BACKBONE, "10.0.0.2/30")]);
    let built = ospf::build::build(&[("r1".into(), sender), ("r2".into(), receiver)].into());
    let db = &built.databases[&("r2".into(), "default".into(), Version::V2, "1".into())];
    let ads: Vec<_> = db
        .iter_lsas()
        .filter(|l| {
            l.lsa_type == LsaType::External
                && matches!(l.body,Body::External{prefix:p,..} if p == prefix)
        })
        .collect();
    let calc = ospf::compute(db, v4("10.255.0.2"), &OspfProfile::of(Platform::Iosxe));
    assert!(calc.absent_gap(prefix).is_none());
    let Some(route) = calc.route(prefix) else {
        assert!(ads.is_empty());
        return false;
    };
    assert_eq!(ads.len(), 1);
    assert_eq!(ads[0].adv_router, v4("10.255.0.1"));
    assert!(matches!(
        ads[0].body,
        Body::External {
            metric: 20,
            metric_type: Some(2),
            ..
        }
    ));
    assert_eq!((route.path_type, route.metric), (PathType::External2, 20));
    assert!(route.unknown.is_none());
    assert_eq!(
        route.next_hops,
        [NextHop {
            gateway: ip("10.0.0.1"),
            interface: Some("uplink".into())
        }]
    );
    true
}

/// The state of one round of the mutual redistribution: whether r1
/// redistributes P from BGP into OSPF, and whether r2 has the OSPF route of
/// P.
type Redist = (bool, bool);

/// One round. r1 has P from the eBGP peer 198.51.100.1 of AS 64999 and
/// redistributes its eBGP routes into OSPF. r2 has the OSPF route of P when
/// r1 redistributed P in the round before. r2 installs the OSPF route,
/// distance 110, over the iBGP route, distance 200, and redistributes its
/// OSPF routes into BGP through the route-map `R`, which denies each route
/// when `deny` is true.
fn redistribution_round(state: &Redist, deny: bool) -> Redist {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65000, "10.255.0.1");
    lab.router("r2", Platform::Iosxe, 65000, "10.255.0.2");
    lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
    lab.seed(
        "r1",
        "198.51.100.1",
        64999,
        "203.0.113.0/24",
        &[64999],
        None,
    );
    let r2 = lab.proc("r2");
    r2.redistributions = vec![redistribute(RedistSource::Ospf(None), Some("R"))];
    r2.redistributions[0].ospf_match = Some([OspfRouteType::External2].into());
    r2.policy.policies.insert(
        "R".to_string(),
        RoutePolicy {
            name: "R".to_string(),
            body: PolicyBody::RouteMap(vec![Clause::new(10, !deny)]),
            spans: Vec::new(),
        },
    );
    if state.1 {
        lab.input.igp_routes = vec![route(
            "r2",
            "default",
            "203.0.113.0/24",
            IgpSource::Ospf {
                process: "1".into(),
                route_type: OspfRouteType::External2,
            },
            20,
        )];
    }
    let r = lab.run();
    let prefix = pfx("203.0.113.0/24");
    let selected = best(&r, "r1", "203.0.113.0/24").expect("r1 BGP winner");
    let external = selected.best.peer.kind == SessionKind::Ebgp;
    let candidates = install_candidates(&r, &lab.input.processes);
    let routes: Vec<_> = candidates[&("r1".to_string(), "default".to_string())]
        .iter()
        .filter(|c| c.prefix == prefix)
        .collect();
    assert_eq!(routes.len(), 1);
    let candidate = routes[0];
    assert_eq!(candidate.distance, if external { 20 } else { 200 });
    // Project the actual candidate into a second protocol, including its
    // next hop and origin class. Read the receiver's LSDB and SPF separately.
    let mut bgp = rsim_routing::ospf::build::BgpRoutes::default();
    bgp.routes.insert(prefix, candidate.distance == 200);
    bgp.next_hops
        .insert(prefix, candidate.gateways.iter().copied().collect());
    let received = ospf_export(bgp, prefix);
    (external, received)
}

#[test]
fn a_vrf_imports_no_local_evpn_route_with_its_own_tunnel_end_and_per_af_default_and_ospf_tags() {
    use rsim_routing::bgp::{Offer, Reason, redistribute_offer};
    let mut input = BgpInput::default();
    let d1_def = BgpProcess::new(
        "d1",
        "default",
        Some(Platform::Nxos),
        Asn(65100),
        v4("10.0.0.1"),
    );
    let mut red = BgpProcess::new(
        "d1",
        "RED",
        Some(Platform::Nxos),
        Asn(65100),
        v4("10.0.0.1"),
    );
    red.targets.rd = Some(RouteDistinguisher("10.0.0.1:10".parse().unwrap()));
    red.targets.evpn_export = BTreeSet::from([rt("65100:10")]);
    red.targets.advertise_evpn = true;
    red.targets.evpn_next_hop = Some(ip("192.0.2.1"));
    red.redistributions = vec![redistribute(RedistSource::Connected, None)];

    let mut blue = BgpProcess::new(
        "d1",
        "BLUE",
        Some(Platform::Nxos),
        Asn(65100),
        v4("10.0.0.1"),
    );
    blue.targets.rd = Some(RouteDistinguisher("10.0.0.1:20".parse().unwrap()));
    blue.targets.evpn_import = BTreeSet::from([rt("65100:10")]);
    blue.targets.evpn_next_hop = Some(ip("192.0.2.1"));

    input.processes = vec![d1_def, red, blue];
    input.igp_routes = vec![route("d1", "RED", "10.9.0.0/24", IgpSource::Connected, 0)];
    let r = compute(&input, &View::default()).unwrap();
    assert!(selected(&r, "d1", "RED", "10.9.0.0/24").is_some());
    assert!(get(&r, &at("d1", "BLUE", "10.9.0.0/24")).is_none());
    input.processes[2].targets.evpn_next_hop = Some(ip("192.0.2.2"));
    let distinct = compute(&input, &View::default()).unwrap();
    assert_eq!(
        selected(&distinct, "d1", "BLUE", "10.9.0.0/24")
            .unwrap()
            .best
            .next_hop,
        Some(ip("192.0.2.1"))
    );

    let mut p = BgpProcess::new(
        "r1",
        "default",
        Some(Platform::Iosxe),
        Asn(65001),
        v4("10.0.0.1"),
    );
    p.default_originate.insert(Family::Ipv4Unicast);
    let r_v6 = Redistribution {
        family: Family::Ipv6Unicast,
        source: RedistSource::Static,
        ospf_match: None,
        policy: None,
        metric: None,
        spans: Vec::new(),
    };
    let igp_v6_def = route("r1", "default", "::/0", IgpSource::Static, 0);
    assert_eq!(
        redistribute_offer(&p, &r_v6, &key("::/0"), &igp_v6_def),
        Offer::None
    );

    let r_ospf = redistribute(RedistSource::Ospf(None), None);
    let ospf_nk = route("r1", "default", "10.4.0.0/24", IgpSource::OspfNotKnown, 0);
    assert!(matches!(
        redistribute_offer(&p, &r_ospf, &key("10.4.0.0/24"), &ospf_nk),
        Offer::Unknown(u) if u.reason == Reason::RedistributedRouteNotKnown
    ));

    let mut c_tag = Clause::new(10, true);
    c_tag.matches.push(MatchTerm::Tag(vec![42]));
    p.policy.policies.insert(
        "TAG42".into(),
        RoutePolicy {
            name: "TAG42".into(),
            body: PolicyBody::RouteMap(vec![c_tag]),
            spans: Vec::new(),
        },
    );
    let mut r_ospf_ext = redistribute(RedistSource::Ospf(None), Some("TAG42"));
    r_ospf_ext.ospf_match = Some(BTreeSet::from([OspfRouteType::External2]));
    let ext_src = IgpSource::Ospf {
        process: "1".into(),
        route_type: OspfRouteType::External2,
    };
    let mut with_tag = route("r1", "default", "10.8.0.0/24", ext_src.clone(), 20);
    with_tag.tag = Some(42);
    assert!(matches!(
        redistribute_offer(&p, &r_ospf_ext, &key("10.8.0.0/24"), &with_tag),
        Offer::Path(_)
    ));
    let without_tag = route("r1", "default", "10.8.0.0/24", ext_src, 20);
    assert!(matches!(
        redistribute_offer(&p, &r_ospf_ext, &key("10.8.0.0/24"), &without_tag),
        Offer::Unknown(u) if u.reason == Reason::PolicyClauseNotEvaluated
    ));
    // The tag of a static route is not collected.
    let r_static = redistribute(RedistSource::Static, Some("TAG42"));
    let static_route = route("r1", "default", "10.9.0.0/24", IgpSource::Static, 0);
    assert!(matches!(
        redistribute_offer(&p, &r_static, &key("10.9.0.0/24"), &static_route),
        Offer::Unknown(u) if u.reason == Reason::PolicyClauseNotEvaluated
    ));
}

#[test]
fn finite_tag_choices_settle_only_policies_with_the_same_effect_for_every_value() {
    use rsim_routing::bgp::{Offer, Reason, SetAction, export, redistribute_offer};

    let mut p = BgpProcess::new(
        "r1",
        "default",
        Some(Platform::Iosxe),
        Asn(65100),
        v4("192.0.2.1"),
    );
    let mut n = neighbor("192.0.2.2", 65200, "192.0.2.1");
    let permit = |seq, tags| {
        let mut c = Clause::new(seq, true);
        c.matches.push(MatchTerm::Tag(tags));
        c
    };
    let mut set = permit(10, vec![7]);
    set.sets.push(SetAction::Tag(42));
    for (name, clauses) in [
        ("ALL", vec![permit(10, vec![7, 42])]),
        ("EACH", vec![permit(10, vec![7]), permit(20, vec![42])]),
        ("NONE", vec![permit(10, vec![8, 43])]),
        ("ONE", vec![permit(10, vec![42])]),
        ("SET", vec![set, permit(20, vec![42])]),
    ] {
        p.policy.policies.insert(
            name.into(),
            RoutePolicy {
                name: name.into(),
                body: PolicyBody::RouteMap(clauses),
                spans: vec![],
            },
        );
    }

    let prefix = "203.0.113.0/24";
    let key = key(prefix);
    let ty = OspfRouteType::External2;
    let mut igp = route(
        "r1",
        "default",
        prefix,
        IgpSource::OspfTags {
            process: "1".into(),
            route_type: ty,
            tags: [7, 42].into(),
        },
        20,
    );
    let offer = |name, igp: &IgpRoute| {
        let mut spec = redistribute(RedistSource::Ospf(Some("1".into())), Some(name));
        spec.ospf_match = Some(BTreeSet::from([ty]));
        redistribute_offer(&p, &spec, &key, igp)
    };
    let undecided = |o: Offer| {
        assert!(
            matches!(&o, Offer::Unknown(u) if u.reason == Reason::PolicyClauseNotEvaluated
            && u.details.iter().any(|d| d.contains("tags 7 and 42") && d.contains("deny and permit"))),
            "{o:?}"
        );
    };
    for name in ["ALL", "EACH", "SET"] {
        let Offer::Path(path) = offer(name, &igp) else {
            panic!("{name} rejects a legal assignment")
        };
        if name == "SET" {
            assert_eq!(path.tag, Some(42));
            assert_eq!(path.tag_choices(), None);
        } else {
            assert_eq!(path.tag, None);
            assert_eq!(path.tag_choices(), Some([7, 42].as_slice()));
            n.export_policy = Some("ONE".into());
            undecided(export(&p, &n, ip("192.0.2.1"), &key, &path));
        }
        n.export_policy = Some("NONE".into());
        assert_eq!(export(&p, &n, ip("192.0.2.1"), &key, &path), Offer::None);
        n.export_policy = Some("ALL".into());
        let sent = export(&p, &n, ip("192.0.2.1"), &key, &path);
        assert!(
            matches!(&sent, Offer::Path(s) if s.tag.is_none() && s.tag_choices().is_none()),
            "{sent:?}"
        );
    }
    assert_eq!(offer("NONE", &igp), Offer::None);
    undecided(offer("ONE", &igp));
    igp.source = IgpSource::Ospf {
        process: "1".into(),
        route_type: ty,
    };
    for name in ["ALL", "NONE", "ONE"] {
        assert!(
            matches!(offer(name, &igp), Offer::Unknown(u) if u.reason==rsim_routing::bgp::Reason::PolicyClauseNotEvaluated && u.to_string().contains("Tag(")),
            "{name}"
        );
    }
}

#[test]
fn redistributed_tag_uncertainty_survives_until_export_or_replacement() {
    use rsim_routing::bgp::{Offer, Reason, SetAction, export, redistribute_offer};
    let mut p = BgpProcess::new(
        "r1",
        "default",
        Some(Platform::Iosxe),
        Asn(65100),
        v4("192.0.2.1"),
    );
    let mut n = neighbor("192.0.2.2", 65200, "192.0.2.1");
    n.export_policy = Some("MATCH".into());
    let mut guard = Clause::new(10, true);
    guard.matches.push(MatchTerm::Tag(vec![42]));
    let mut overwrite = Clause::new(10, true);
    overwrite.sets.push(SetAction::Tag(42));
    for (name, clause) in [("MATCH", guard), ("SET", overwrite)] {
        p.policy.policies.insert(
            name.into(),
            RoutePolicy {
                name: name.into(),
                body: PolicyBody::RouteMap(vec![clause]),
                spans: vec![],
            },
        );
    }
    let prefix = "203.0.113.0/24";
    let key = key(prefix);
    for tag in [None, Some(42), Some(41)] {
        let mut igp = route("r1", "default", prefix, IgpSource::Static, 10);
        igp.tag = tag;
        for overwrite in [false, true] {
            let spec = redistribute(RedistSource::Static, overwrite.then_some("SET"));
            let Offer::Path(path) = redistribute_offer(&p, &spec, &key, &igp) else {
                panic!("static path")
            };
            let sent = export(&p, &n, ip("192.0.2.1"), &key, &path);
            if overwrite || tag == Some(42) {
                assert!(matches!(sent,Offer::Path(p) if p.tag.is_none()));
            } else if tag.is_some() {
                assert_eq!(sent, Offer::None);
            } else {
                assert!(
                    matches!(&sent,Offer::Unknown(u) if u.reason==Reason::PolicyClauseNotEvaluated),
                    "{sent:?}"
                );
            }
        }
    }
}

#[test]
fn type_five_family_edits_preserve_exact_remote_routes_with_and_without_reuse() {
    use rsim_routing::bgp::{BaseBgp, compute_on};
    let families = [Family::Ipv4Unicast, Family::Ipv6Unicast];
    let prefixes = ["10.1.1.0/24", "2001:db8:20::/64"];
    let configure = |mask: u8, distinct: bool, receive: bool| {
        let mut input = fabric();
        input
            .igp_routes
            .push(route("l1", "A", prefixes[1], IgpSource::Connected, 0));
        let p = input
            .processes
            .iter_mut()
            .find(|p| p.device == "l1" && p.vrf == "A")
            .unwrap();
        p.redistributions.push(Redistribution {
            family: families[1],
            ..redistribute(RedistSource::Connected, None)
        });
        p.targets.advertise_evpn = mask != 0;
        p.targets.advertised_families = families
            .into_iter()
            .enumerate()
            .filter_map(|(i, f)| (mask & (1 << i) != 0).then_some(f))
            .collect();
        if distinct {
            for p in input.processes.iter_mut().filter(|p| p.vrf == "A") {
                let import = match p.device.as_str() {
                    "l3" => "65100:50001",
                    "l2" if !receive => "65100:50007",
                    _ => "65100:50006",
                };
                p.targets.ipv6 = Some(Box::new(rsim_routing::bgp::FamilyRouteTargets {
                    evpn_export: [rt("65100:50006")].into(),
                    evpn_import: [rt(import)].into(),
                    ..Default::default()
                }));
            }
        }
        input
    };
    let view = View::default();
    let mut before = configure(0, false, true);
    let mut previous = compute(&before, &view).unwrap();
    for (mask, distinct, receive) in [false, true]
        .into_iter()
        .flat_map(|different| [1, 3, 2, 0, 2, 3, 1, 0].map(|mask| (mask, different, true)))
        .chain([
            (3, false, true),
            (3, true, true),
            (3, true, false),
            (3, true, true),
            (3, false, true),
        ])
    {
        let input = configure(mask, distinct, receive);
        let full = compute(&input, &view).unwrap();
        let held = compute_on(
            &input,
            &view,
            &BaseBgp {
                input: &before,
                igp: &view,
                result: &previous,
            },
        )
        .unwrap();
        assert_eq!(held, full);
        let rd = input
            .processes
            .iter()
            .find(|p| p.device == "l1" && p.vrf == "A")
            .unwrap()
            .targets
            .rd
            .unwrap();
        for r in [&full, &held] {
            let overlay = overlay_candidates(r, &input.processes);
            for (i, prefix) in prefixes.iter().enumerate() {
                let advertised = mask & (1 << i) != 0;
                let k = RouteKey::evpn_ip_prefix(rd, pfx(prefix));
                assert!(selected(r, "l1", "A", prefix).is_some());
                for device in ["l1", "s1", "l2"] {
                    let got = r.routes.route(device, "default", &k);
                    assert_eq!(
                        got.is_some(),
                        advertised,
                        "{device} {mask} {prefix} {got:?}"
                    );
                    if let Some(state) = got {
                        assert!(
                            matches!(&*state,RouteState::Selected(s) if s.best.next_hop==Some(ip("192.0.2.11")))
                        );
                    }
                }
                let imported = advertised && (i == 0 || receive);
                let tenant = get(r, &at("l2", "A", prefix));
                assert_eq!(tenant.is_some(), imported, "{mask} {prefix} {tenant:?}");
                assert!(get(r, &at("l3", "A", prefix)).is_none());
                let tunnels = overlay
                    .get(&("l2".into(), "A".into()))
                    .into_iter()
                    .flatten()
                    .filter(|o| o.prefix == pfx(prefix))
                    .flat_map(|o| o.tunnel_ends.iter().copied())
                    .collect::<Vec<_>>();
                assert_eq!(
                    tunnels,
                    if imported {
                        vec![ip("192.0.2.11")]
                    } else {
                        vec![]
                    }
                );
            }
        }
        before = input;
        previous = full;
    }
}

#[test]
fn type_five_sent_targets_underlay_and_unsupported_policy_stay_family_scoped() {
    use rsim_routing::bgp::{BaseBgp, FamilyRouteTargets, Offer, compute_on, export};
    struct Underlay(Resolution);
    impl IgpView for Underlay {
        fn resolve(&self, device: &str, vrf: &str, hop: IpAddr) -> Resolution {
            if device == "l2" && vrf == "transport" && hop == ip("192.0.2.11") {
                self.0.clone()
            } else {
                Resolution::Resolved { cost: 0 }
            }
        }
        fn network_route(&self, _: &str, _: &str, _: Prefix) -> rsim_routing::bgp::NetworkRoute {
            rsim_routing::bgp::NetworkRoute::Absent
        }
    }
    let vtep = ip("192.0.2.11");
    let rd = RouteDistinguisher("10.0.0.11:3".parse().unwrap());
    let prefixes = ["10.1.1.0/24", "2001:db8:20::/64"];
    let configure = |mask: u8, distinct: bool, unsupported: bool| {
        let mut input = fabric();
        input
            .igp_routes
            .push(route("l1", "A", prefixes[1], IgpSource::Connected, 0));
        for p in input
            .processes
            .iter_mut()
            .filter(|p| p.vrf == "A" && p.device != "l3")
        {
            if distinct {
                p.targets.ipv6 = Some(Box::new(FamilyRouteTargets {
                    evpn_export: [rt("65100:50006")].into(),
                    evpn_import: [rt("65100:50006")].into(),
                    ..Default::default()
                }));
            }
            if p.device == "l2" {
                p.targets.evpn_underlay = Some("transport".into());
                continue;
            }
            p.targets.advertise_evpn = mask != 0;
            p.targets.advertised_families = [Family::Ipv4Unicast, Family::Ipv6Unicast]
                .into_iter()
                .enumerate()
                .filter_map(|(i, f)| (mask & (1 << i) != 0).then_some(f))
                .collect();
            p.redistributions.push(Redistribution {
                family: Family::Ipv6Unicast,
                ..redistribute(RedistSource::Connected, unsupported.then_some("V6"))
            });
            if unsupported {
                let mut clause = Clause::new(10, true);
                clause
                    .matches
                    .push(MatchTerm::Unhandled("unsupported IPv6 match".into()));
                p.policy.policies.insert(
                    "V6".into(),
                    RoutePolicy {
                        name: "V6".into(),
                        body: PolicyBody::RouteMap(vec![clause]),
                        spans: vec![],
                    },
                );
            }
        }
        input
    };
    let ready = || Resolution::Resolved { cost: 17 };
    let mut previous = configure(0, false, false);
    let mut old_view = Underlay(ready());
    let mut base = compute(&previous, &old_view).unwrap();
    for distinct in [false, true] {
        for mask in [1, 3, 2, 0] {
            for (unsupported, resolution) in [
                (false, ready()),
                (false, Resolution::Unresolved),
                (false, Resolution::Unknown("unread transport".into())),
                (true, ready()),
                (false, ready()),
            ] {
                let input = configure(mask, distinct, unsupported);
                let view = Underlay(resolution);
                let held = compute_on(
                    &input,
                    &view,
                    &BaseBgp {
                        input: &previous,
                        igp: &old_view,
                        result: &base,
                    },
                )
                .unwrap();
                let full = compute(&input, &view).unwrap();
                assert_eq!(held, full);
                let source = input
                    .processes
                    .iter()
                    .find(|p| p.device == "l1" && p.vrf == "default")
                    .unwrap();
                let overlay = overlay_candidates(&held, &input.processes);
                for (i, prefix) in prefixes.iter().enumerate() {
                    let enabled = mask & (1 << i) != 0;
                    let k = RouteKey::evpn_ip_prefix(rd, pfx(prefix));
                    let target = if i == 1 && distinct {
                        rt("65100:50006")
                    } else {
                        rt("65100:50001")
                    };
                    let tenant = get(&held, &at("l2", "A", prefix));
                    let tunnels: Vec<_> = overlay
                        .get(&("l2".into(), "A".into()))
                        .into_iter()
                        .flatten()
                        .filter(|row| row.prefix == k.prefix)
                        .flat_map(|row| row.tunnel_ends.iter().copied())
                        .collect();
                    assert_eq!(held.routes.keys().contains(&k), enabled, "{mask} {prefix}");
                    assert!(get(&held, &at("l3", "A", prefix)).is_none());
                    if !enabled || view.0 == Resolution::Unresolved {
                        assert!(tenant.is_none(), "{mask} {prefix} {tenant:?}");
                        assert!(tunnels.is_empty());
                    } else if (unsupported && i == 1) || matches!(view.0, Resolution::Unknown(_)) {
                        let Some(RouteState::Unknown(cause)) = tenant else {
                            panic!("{mask} {prefix} {tenant:?}")
                        };
                        let reason = if unsupported {
                            "unsupported IPv6 match"
                        } else {
                            "unread transport"
                        };
                        assert!(cause.to_string().contains(reason), "{cause}");
                        assert!(tunnels.is_empty());
                    } else {
                        let Some(RouteState::Selected(selection)) = tenant else {
                            panic!("{mask} {prefix} {tenant:?}")
                        };
                        assert_eq!(selection.best.igp_cost, 17);
                        assert_eq!(
                            selection.best.leaked.as_deref(),
                            Some(&Leaked {
                                vrf: "transport".into(),
                                evpn: true
                            })
                        );
                        assert_eq!(tunnels, [vtep]);
                    }
                    if enabled
                        && !(unsupported && i == 1)
                        && matches!(view.0, Resolution::Resolved { .. })
                    {
                        let row = held.routes.route("l1", "default", &k);
                        let Some(RouteState::Selected(origin)) = row.as_deref() else {
                            panic!("{row:?}")
                        };
                        let sent = export(
                            source,
                            &source.neighbors[&ip("10.0.0.1")],
                            ip("10.0.0.11"),
                            &k,
                            &origin.best,
                        );
                        let Offer::Path(path) = sent else {
                            panic!("{sent:?}")
                        };
                        assert_eq!(path.next_hop, Some(vtep));
                        assert_eq!(path.route_targets().collect::<Vec<_>>(), [target]);
                    }
                }
                (previous, old_view, base) = (input, view, full);
            }
        }
    }
}

#[test]
fn a_redistributed_static_route_keeps_its_gateway_to_an_ibgp_peer_on_frr() {
    use rsim_routing::bgp::NextHopSelf;
    let prefix = "203.0.113.0/24";
    let gateway = ip("192.0.2.9");
    for platform in [Platform::FrrTraditional, Platform::FrrDatacenter] {
        let mut lab = Lab::default();
        lab.router("a", platform, 64500, "192.0.2.1");
        lab.router("b", platform, 64500, "192.0.2.2");
        lab.peer("a", "198.51.100.1", "b", "198.51.100.2");
        lab.proc("a").redistributions = vec![
            redistribute(RedistSource::Static, None),
            redistribute(RedistSource::Connected, None),
        ];
        let mut via = route("a", "default", prefix, IgpSource::Static, 1);
        via.next_hop = Some(gateway);
        lab.input.igp_routes = vec![
            via,
            route("a", "default", "192.0.2.64/26", IgpSource::Connected, 0),
        ];
        let r = lab.run();
        assert_eq!(best(&r, "b", prefix).unwrap().best.next_hop, Some(gateway));
        lab.igp.unresolved.insert(("b".into(), gateway));
        let r = lab.run();
        assert!(state(&r, "b", prefix).is_none());
        assert_eq!(
            best(&r, "b", "192.0.2.64/26").unwrap().best.next_hop,
            Some(ip("198.51.100.1"))
        );
        lab.neighbor_mut("a", "198.51.100.2").next_hop_self = NextHopSelf::On;
        let r = lab.run();
        assert_eq!(
            best(&r, "b", prefix).unwrap().best.next_hop,
            Some(ip("198.51.100.1"))
        );
    }
}

#[test]
fn frr_redistributed_ospf_path_against_an_ebgp_path_is_unknown_or_follows_the_release() {
    let prefix = "203.0.113.0/24";
    let mut lab = Lab::default();
    let p = lab.router("r1", Platform::FrrTraditional, 65001, "10.255.0.1");
    p.options.ebgp_requires_policy = Some(false);
    p.redistributions = vec![redistribute(RedistSource::Ospf(None), None)];
    let source = IgpSource::Ospf {
        process: "1".into(),
        route_type: OspfRouteType::Internal,
    };
    lab.input.igp_routes = vec![route("r1", "default", prefix, source, 30)];
    lab.input.igp_routes[0].distance = Some(110);
    lab.seed("r1", "192.0.2.2", 64500, prefix, &[64500], None);
    lab.cost("r1", "192.0.2.2", 0);
    assert!(matches!(
        state(&lab.run(), "r1", prefix),
        Some(RouteState::Unknown(u)) if u.details.iter().any(|d|d.contains("FRR release determines whether redistribution distance precedes weight"))
    ));
    for (version, expect) in [
        ((9, 1), SessionKind::Local(LocalOrigin::Redistribute)),
        ((10, 6), SessionKind::Ebgp),
        ((10, 7), SessionKind::Ebgp),
    ] {
        lab.proc("r1").options.frr_release = Some(version);
        assert_eq!(
            best(&lab.run(), "r1", prefix).unwrap().best.peer.kind,
            expect
        );
    }
    lab.proc("r1").platform = Some(Platform::Iosxe);
    assert_eq!(
        best(&lab.run(), "r1", prefix).unwrap().best.peer.kind,
        SessionKind::Local(LocalOrigin::Redistribute)
    );
    lab.proc("r1").platform = Some(Platform::FrrTraditional);
    lab.proc("r1").options.frr_release = None;
    lab.proc("r1").redistributions = vec![redistribute(RedistSource::Static, None)];
    lab.input.igp_routes[0].source = IgpSource::Static;
    lab.input.igp_routes[0].distance = Some(1);
    assert_eq!(
        best(&lab.run(), "r1", prefix).unwrap().best.peer.kind,
        SessionKind::Local(LocalOrigin::Redistribute)
    );
}

#[test]
fn nxos_requires_the_redistribution_route_map_before_originating_the_prefix() {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Nxos, 65001, "10.255.0.1");
    lab.router("r2", Platform::Iosxe, 65002, "10.255.0.2");
    lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
    let prefix = "203.0.113.0/24";
    lab.proc("r1")
        .redistributions
        .push(redistribute(RedistSource::Connected, Some("FUTURE")));
    lab.input.igp_routes = vec![route("r1", "default", prefix, IgpSource::Connected, 0)];
    let absent = lab.run();
    for device in ["r1", "r2"] {
        assert!(get(&absent, &at(device, "default", prefix)).is_none());
    }
    lab.proc("r1").policy.policies.insert(
        "FUTURE".to_string(),
        RoutePolicy {
            name: "FUTURE".to_string(),
            body: PolicyBody::RouteMap(vec![Clause::new(10, true)]),
            spans: Vec::new(),
        },
    );
    let permitted = lab.run();
    for device in ["r1", "r2"] {
        assert!(selected(&permitted, device, "default", prefix).is_some());
    }
}

#[test]
fn the_redistribution_round_limit_cannot_identify_a_cycle_or_a_fixed_point_early() {
    // At round one, x = (advertising, installed) is identical with
    // either policy. Only the next transition distinguishes them.
    let absent = (false, false);
    let present = (true, true);
    for deny in [false, true, false] {
        assert_eq!(redistribution_round(&absent, deny), present);
        assert_eq!(
            redistribution_round(&present, deny),
            if deny { present } else { absent }
        );
        let run = |budget| rounds::run(absent, budget, |s| redistribution_round(s, deny));
        assert_eq!(
            run(1),
            Rounds::NotSettled {
                rounds: 1,
                prev: absent,
                last: present
            }
        );
        let expected = if deny {
            Rounds::Converged {
                rounds: 2,
                state: present,
            }
        } else {
            Rounds::Cycle {
                first: 0,
                states: vec![absent, present],
            }
        };
        for budget in [2, 3, rounds::MAX_ROUNDS] {
            assert_eq!(run(budget), expected, "deny={deny}, rounds={budget}");
        }
    }
}

#[test]
fn removing_a_recursive_gateway_in_one_vrf_keeps_the_other_vrfs_identical_prefix() {
    use rsim_core::{FunctionId, InterfaceId, SourceSpan};
    use rsim_functions::{Fib, Route, RouteKind, RouteNextHop, RouteProtocol};
    use rsim_routing::bgp::{BaseBgp, NetworkRoute, Seed, compute_on};
    use rsim_routing::{Candidate, install};
    use std::collections::BTreeMap;

    // Both VRFs use the same iBGP neighbour, NLRI and NEXT_HOP. The
    // recursive /32 uses a different physical port in each. The
    // neighbour itself remains connected on a separate link.
    const PREFIX: &str = "203.0.113.0/25";
    const PEER: &str = "192.0.2.2";
    const NEXT: &str = "198.51.100.9";
    const REPLACEMENT: &str = "198.51.100.10";
    const VRFS: [&str; 2] = ["RED", "BLUE"];
    struct Underlay(BTreeMap<&'static str, Fib>);
    impl IgpView for Underlay {
        fn resolve(&self, device: &str, vrf: &str, hop: IpAddr) -> Resolution {
            assert_eq!(device, "edge");
            if self.0[vrf].lookup(hop).is_some() {
                Resolution::Resolved { cost: 1 }
            } else {
                Resolution::Unresolved
            }
        }
        fn network_route(&self, _: &str, _: &str, _: Prefix) -> NetworkRoute {
            NetworkRoute::Absent
        }
    }
    let mut input = BgpInput::default();
    for vrf in VRFS {
        let mut p = BgpProcess::new(
            "edge",
            vrf,
            Some(Platform::Iosxe),
            Asn(65000),
            v4("192.0.2.1"),
        );
        p.neighbors
            .insert(ip(PEER), neighbor(PEER, 65000, "192.0.2.1"));
        input.processes.push(p);
        let mut path = ibgp(PEER, &[]);
        path.next_hop = Some(ip(NEXT));
        input.seeds.push(Seed {
            device: "edge".into(),
            vrf: vrf.into(),
            neighbor: ip(PEER),
            key: key(PREFIX),
            path,
            received: false,
        });
    }
    let link = |vrf: &str, port: &str| RouteNextHop {
        interface: InterfaceId::new(format!("{vrf}/{port}")),
        gateway: None,
        next: FunctionId::new(format!("edge/{vrf}/{port}")),
    };
    let rows = |vrf: &str, up: bool| {
        let connected = |network, port| {
            Candidate::new(
                pfx(network),
                0,
                Route::new(RouteKind::Connected, vec![link(vrf, port)], vec![]),
            )
        };
        let mut rows = vec![
            connected("192.0.2.0/30", "peer"),
            Candidate::via(
                pfx("198.51.100.9/32"),
                1,
                RouteKind::Static,
                vec![ip("10.0.0.2")],
                vec![SourceSpan::line(format!("edge/{vrf}/config"), 8)],
            ),
            Candidate::via(
                pfx("198.51.100.10/32"),
                1,
                RouteKind::Static,
                vec![ip("10.0.0.1")],
                vec![SourceSpan::line(format!("edge/{vrf}/config"), 9)],
            ),
        ];
        if up {
            rows.push(connected("10.0.0.0/29", "uplink"));
        }
        rows
    };
    let underlay = |down: Option<&str>| {
        Underlay(
            VRFS.into_iter()
                .map(|vrf| (vrf, install(rows(vrf, down != Some(vrf)), false)))
                .collect(),
        )
    };
    let mut previous = underlay(None);
    let mut base = compute(&input, &previous).unwrap();
    // Change the accepted NEXT_HOP and the interface reachability in
    // the same transition. Restore each cause first in turn.
    for (down, change) in [
        (None, false),
        (Some("RED"), true),
        (None, true),
        (None, false),
        (Some("RED"), true),
        (Some("RED"), false),
        (Some("BLUE"), false),
        (None, false),
    ] {
        let mut edited = input.clone();
        let red = edited
            .seeds
            .iter_mut()
            .find(|seed| seed.vrf == "RED")
            .unwrap();
        red.path.next_hop = Some(ip(if change { REPLACEMENT } else { NEXT }));
        let current = underlay(down);
        let full = compute(&edited, &current).unwrap();
        let held = compute_on(
            &edited,
            &current,
            &BaseBgp {
                input: &input,
                igp: &previous,
                result: &base,
            },
        )
        .unwrap();
        assert_eq!(held, full, "{down:?}");
        let mut learned = install_candidates(&held, &edited.processes);
        for vrf in VRFS {
            let up = down != Some(vrf);
            let replaced = vrf == "RED" && change;
            let hop = if replaced { REPLACEMENT } else { NEXT };
            let gateway = if replaced { "10.0.0.1" } else { "10.0.0.2" };
            assert!(current.0[vrf].lookup(ip(PEER)).is_some());
            assert_eq!(current.0[vrf].lookup(ip(hop)).is_some(), up);
            let route = get(&held, &at("edge", vrf, PREFIX));
            let candidates = learned
                .remove(&("edge".into(), vrf.into()))
                .unwrap_or_default();
            if up {
                let Some(RouteState::Selected(selected)) = route else {
                    panic!("{vrf} {route:?}")
                };
                assert_eq!(selected.best.next_hop, Some(ip(hop)));
                assert_eq!(candidates.len(), 1);
                assert_eq!(candidates[0].gateways, [ip(hop)]);
            } else {
                assert!(route.is_none(), "{vrf} {route:?}");
                assert!(candidates.is_empty());
            }
            let mut all = rows(vrf, up);
            all.extend(candidates);
            let fib = install(all, false);
            let lookup = fib.lookup(ip("203.0.113.8"));
            if up {
                let (prefix, group) = lookup.unwrap();
                assert_eq!(prefix, pfx(PREFIX));
                // The selected prefix owns its protocol. Recursive
                // resolution shares a forwarding group with the /32.
                let installed = fib.get_ref(&prefix).unwrap();
                assert_eq!(installed.kind, RouteKind::Learned(RouteProtocol::Bgp));
                assert_eq!(group.kind, RouteKind::Static);
                assert_eq!(installed.group, group);
                assert_eq!(fib.lookup(ip(hop)).unwrap().1, group);
                assert_eq!(
                    group.next_hops,
                    [RouteNextHop {
                        gateway: Some(ip(gateway)),
                        ..link(vrf, "uplink")
                    }]
                );
            } else {
                assert!(lookup.is_none());
            }
        }
        assert!(learned.is_empty());
        input = edited;
        previous = current;
        base = full;
    }
}
