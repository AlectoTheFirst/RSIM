//! Compare an ordinary iBGP gateway and an imported Type-5 tunnel.
use crate::bgp_common::*;
use rsim_core::SourceSpan;
use rsim_routing::Platform;
use rsim_routing::bgp::{
    Asn, BaseBgp, BgpInput, BgpProcess, ExtCommunity, Family, RouteDistinguisher, RouteKey,
    RouteState, Seed, compute, compute_on, install_candidates, overlay_candidates,
};

const DEST: &str = "198.51.100.0/24";
const PEER: &str = "192.0.2.4";
const VTEP: &str = "203.0.113.8";
const GATEWAY: &str = "203.0.113.4";
const OVERLAY: &str = "192.0.2.8";

fn mixed_input() -> BgpInput {
    let mut lab = Lab::default();
    let default = lab.router("edge", Platform::Nxos, 65100, "192.0.2.99");
    let mut overlay = neighbor(OVERLAY, 65100, "192.0.2.99");
    overlay.activated = [Family::EvpnIpPrefix].into();
    default.neighbors.insert(overlay.address, overlay);
    let mut tenant = BgpProcess::new(
        "edge",
        "red",
        Some(Platform::Nxos),
        Asn(65100),
        v4("192.0.2.99"),
    );
    let rt = "65100:100".parse().unwrap();
    tenant.targets.evpn_import = [rt].into();
    tenant.targets.evpn_next_hop = Some(ip("203.0.113.99"));
    tenant.targets.evpn_underlay = Some("transport".into());
    tenant.targets.spans = vec![SourceSpan::new("import", 41, 42)];
    tenant.options.maximum_paths_ibgp = Some(2);
    tenant
        .neighbors
        .insert(ip(PEER), neighbor(PEER, 65100, "192.0.2.99"));
    lab.input.processes.push(tenant);
    let rd = RouteDistinguisher("192.0.2.8:100".parse().unwrap());
    for (peer, vrf, hop, nlri) in [
        (PEER, "red", GATEWAY, key(DEST)),
        (
            OVERLAY,
            "default",
            VTEP,
            RouteKey::evpn_ip_prefix(rd, pfx(DEST)),
        ),
    ] {
        let mut path = ibgp(peer, &[64500]);
        path.peer.asn = Asn(65100);
        path.next_hop = Some(ip(hop));
        path.spans = vec![SourceSpan::new(vrf, 10, 11)];
        if vrf == "default" {
            path.ext_communities.insert(ExtCommunity::RouteTarget(rt));
        }
        lab.input.seeds.push(Seed {
            device: "edge".into(),
            vrf: vrf.into(),
            neighbor: ip(peer),
            key: nlri,
            path,
            received: false,
        });
    }
    lab.input
}

#[test]
fn an_unknown_remote_id_cannot_be_filled_from_the_importing_tenant() {
    let view = Igp::default();
    let mut input = mixed_input();
    let mut third = input.seeds[0].clone();
    let other = "192.0.2.7";
    third.neighbor = ip(other);
    third.path.peer.address = Some(third.neighbor);
    third.path.peer.router_id = Some(v4(other));
    third.path.next_hop = Some(ip("203.0.113.7"));
    input.processes[1]
        .neighbors
        .insert(third.neighbor, neighbor(other, 65100, "192.0.2.99"));
    input.seeds.push(third);
    let known = compute(&input, &view).unwrap();
    let mut missing = input.clone();
    missing.seeds[1].path.peer.router_id = None;
    for originator in [None, Some(v4("192.0.2.2"))] {
        missing.seeds[1].path.originator_id = originator;
        let result = compute(&missing, &view).unwrap();
        let held = compute_on(
            &missing,
            &view,
            &BaseBgp {
                input: &input,
                result: &known,
                igp: &view,
            },
        )
        .unwrap();
        assert_eq!(held, result);
        let state = result.routes.route("edge", "red", &key(DEST)).unwrap();
        let k = ("edge".into(), "red".into());
        if let Some(id) = originator {
            let RouteState::Selected(sel) = &*state else {
                panic!("{state:?}")
            };
            assert_eq!(sel.best.peer.router_id, Some(id));
            assert_eq!(sel.best.next_hop, Some(ip(VTEP)));
            assert_eq!(sel.others.len(), 1);
            assert_eq!(sel.others[0].next_hop, Some(ip(GATEWAY)));
        } else {
            let RouteState::Unknown(u) = &*state else {
                panic!("{state:?}")
            };
            assert!(u.to_string().contains("router id not known"), "{u:?}");
        }
        assert!(!overlay_candidates(&result, &missing.processes).contains_key(&k));
        assert!(
            install_candidates(&result, &missing.processes)[&k][0]
                .route
                .unknown_reason()
                .is_some()
        );
    }
}

#[test]
fn truncated_ebgp_reports_missing_ids_at_decision_route_and_component() {
    use rsim_routing::bgp::{Convergence, Decision, Reason, decide};
    let mut lab = Lab::default();
    let edge = lab.router("edge", Platform::FrrDatacenter, 65100, "192.0.2.99");
    edge.options.maximum_paths_ebgp = Some(2);
    let peers = ["192.0.2.2", "192.0.2.3", "192.0.2.4"];
    for peer in peers {
        lab.seed("edge", peer, 64500, DEST, &[64500], None);
        let seed = lab.input.seeds.last_mut().unwrap();
        seed.path.peer.router_id = None;
        seed.received = false;
    }
    for reverse in [false, true] {
        if reverse {
            lab.input.seeds.reverse();
        }
        let paths: Vec<_> = lab
            .input
            .seeds
            .iter()
            .map(|seed| seed.path.clone())
            .collect();
        let edge = lab.get("edge");
        let profile = edge.profile();
        let mut uncut = edge.options.clone();
        uncut.maximum_paths_ebgp = Some(3);
        assert!(
            matches!(decide(&paths,&uncut,profile.as_ref()),Decision::Tie{multipath,..} if multipath.len()==3)
        );
        let Decision::Unknown(cause) = decide(&paths, &edge.options, profile.as_ref()) else {
            panic!("missing IDs at the cut")
        };
        assert_eq!(cause.reason, Reason::RouterIdNotKnown);
        assert_eq!(
            cause.details,
            peers.map(|addr| format!("path from {addr}")).into()
        );
        let result = lab.run();
        let state = result.routes.route("edge", "default", &key(DEST)).unwrap();
        let RouteState::Unknown(u) = &*state else {
            panic!("{state:?}")
        };
        assert_eq!(u.reason, Reason::ConvergenceNotDetermined, "{u}");
        assert_eq!(u.details, [cause.to_string()].into());
        let Convergence::Unknown { reason } = &result.groups[0].convergence else {
            panic!("{result:?}")
        };
        assert_eq!(reason, u);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pair {
    Equal,
    Strict,
    Relaxed,
    OrdinaryCheaper,
    OverlayCheaper,
    DifferentSessionClass,
    ExcludedTarget,
    InactiveFamily,
    LimitOne,
    BuildCapacity,
}

impl rsim_routing::bgp::IgpView for Pair {
    fn resolve(&self, _: &str, vrf: &str, _: std::net::IpAddr) -> rsim_routing::bgp::Resolution {
        let cost = match (self, vrf) {
            (Pair::OrdinaryCheaper, "transport") | (Pair::OverlayCheaper, "red") => 9,
            _ => 5,
        };
        rsim_routing::bgp::Resolution::Resolved { cost }
    }

    fn network_route(
        &self,
        _: &str,
        _: &str,
        _: rsim_core::Prefix,
    ) -> rsim_routing::bgp::NetworkRoute {
        rsim_routing::bgp::NetworkRoute::Absent
    }
}

fn pair_input(case: Pair, tunnel_first: bool, equal_hops: bool) -> BgpInput {
    use rsim_routing::bgp::{AsPath, SessionKind};
    let mut input = mixed_input();
    if tunnel_first {
        input.seeds[0].path.peer.router_id = Some(v4(OVERLAY));
        input.seeds[1].path.peer.router_id = Some(v4(PEER));
    }
    if equal_hops {
        input.seeds[1].path.next_hop = Some(ip(GATEWAY));
    }
    match case {
        Pair::Strict | Pair::Relaxed => {
            input.seeds[1].path.as_path = AsPath::sequence(&[64501]);
            input.processes[1].options.multipath_relax = case == Pair::Relaxed;
        }
        Pair::DifferentSessionClass => {
            let p = &mut input.seeds[0].path;
            p.peer.kind = SessionKind::Ebgp;
            p.peer.asn = Asn(64500);
            input.processes[1]
                .neighbors
                .insert(ip(PEER), neighbor(PEER, 64500, "192.0.2.99"));
        }
        Pair::ExcludedTarget => {
            input.processes[1].targets.evpn_import = ["65100:200".parse().unwrap()].into()
        }
        Pair::InactiveFamily => {
            let n = input.processes[0].neighbors.get_mut(&ip(OVERLAY)).unwrap();
            n.activated = [Family::Ipv4Unicast].into();
            n.deactivated.insert(Family::EvpnIpPrefix);
        }
        Pair::LimitOne => input.processes[1].options.maximum_paths_ibgp = Some(1),
        Pair::BuildCapacity => {
            for p in &mut input.processes {
                p.platform = Some(Platform::FrrDatacenter);
                p.options.maximum_paths_ibgp = None;
            }
        }
        _ => {}
    }
    input
}

#[test]
fn mixed_type_five_membership_and_installation_follow_each_resolution_context() {
    use Pair::*;
    let k = ("edge".into(), "red".into());
    for case in [
        Equal,
        Strict,
        Relaxed,
        OrdinaryCheaper,
        OverlayCheaper,
        DifferentSessionClass,
        ExcludedTarget,
        InactiveFamily,
        LimitOne,
        BuildCapacity,
    ] {
        for tunnel_first in [false, true] {
            for equal_hops in [false, true] {
                let input = pair_input(case, tunnel_first, equal_hops);
                let result = compute(&input, &case).unwrap();
                let mut reversed = input.clone();
                reversed.processes.reverse();
                reversed.seeds.reverse();
                assert_eq!(compute(&reversed, &case).unwrap(), result);
                let state = result.routes.route("edge", "red", &key(DEST)).unwrap();
                let RouteState::Selected(sel) = &*state else {
                    panic!("{case:?} {state:?}")
                };
                let tunnel_wins = match case {
                    OverlayCheaper => true,
                    OrdinaryCheaper | DifferentSessionClass | ExcludedTarget | InactiveFamily => {
                        false
                    }
                    _ => tunnel_first,
                };
                let both = matches!(case, Equal | Relaxed | BuildCapacity);
                let tunnel = ip(if equal_hops { GATEWAY } else { VTEP });
                assert_eq!(sel.best.leaked.is_some(), tunnel_wins, "{case:?} {sel:?}");
                assert_eq!(sel.mixed_resolution(), both, "{case:?} {sel:?}");
                assert_eq!(sel.others.len(), usize::from(both));
                assert_eq!(sel.capacity_unknown, case == BuildCapacity);
                for path in sel.multipath() {
                    if let Some(ctx) = path.leaked.as_ref() {
                        assert!(ctx.evpn);
                        assert_eq!(ctx.vrf, "transport");
                        assert_eq!(path.peer.address, Some(ip(OVERLAY)));
                        assert_eq!(path.next_hop, Some(tunnel));
                        assert_eq!(
                            path.spans,
                            [
                                SourceSpan::new("default", 10, 11),
                                SourceSpan::new("import", 41, 42)
                            ]
                        );
                    } else {
                        assert_eq!(path.peer.address, Some(ip(PEER)));
                        assert_eq!(path.next_hop, Some(ip(GATEWAY)));
                        assert_eq!(path.spans, [SourceSpan::new("red", 10, 11)]);
                    }
                }
                let overlays = overlay_candidates(&result, &input.processes);
                let plain = install_candidates(&result, &input.processes);
                if both {
                    assert!(!overlays.contains_key(&k));
                    let row = &plain[&k][0];
                    let reason = row.route.unknown_reason().unwrap();
                    assert!(reason.contains(if case == BuildCapacity {
                        "limit unknown"
                    } else {
                        "different next-hop resolution contexts"
                    }));
                    assert!(row.gateways.is_empty());
                    assert_eq!(
                        row.route.spans,
                        sel.multipath()
                            .flat_map(|p| p.spans.iter().cloned())
                            .collect::<Vec<_>>()
                    );
                    assert_eq!(
                        sel.matches_next_hops(&[ip(GATEWAY), tunnel].into()),
                        !equal_hops && case != BuildCapacity
                    );
                } else if tunnel_wins {
                    assert!(!plain.contains_key(&k));
                    assert_eq!(overlays[&k][0].tunnel_ends, [tunnel]);
                    assert_eq!(overlays[&k][0].spans, sel.best.spans);
                } else {
                    assert!(!overlays.contains_key(&k));
                    assert_eq!(plain[&k][0].gateways, [ip(GATEWAY)]);
                    assert_eq!(plain[&k][0].route.spans, sel.best.spans);
                }
            }
        }
    }
}

#[test]
fn an_unknown_remote_id_cannot_be_filled_from_a_regular_vrf_leak() {
    let mut input = mixed_input();
    let rt = "65100:100".parse().unwrap();
    input.processes[0].targets.export = [rt].into();
    input.processes[0]
        .neighbors
        .get_mut(&ip(OVERLAY))
        .unwrap()
        .activated = [Family::Ipv4Unicast].into();
    let red = &mut input.processes[1];
    red.targets.evpn_import.clear();
    red.targets.import = [rt].into();
    red.options.maximum_paths_ibgp = Some(1);
    input.seeds[1].key = key(DEST);
    let view = Igp::default();
    let k = ("edge".into(), "red".into());
    let base = compute(&input, &view).unwrap();
    assert_eq!(
        install_candidates(&base, &input.processes)[&k][0].gateways,
        [ip(GATEWAY)]
    );
    for originator in [None, Some(v4("192.0.2.2"))] {
        let mut next = input.clone();
        next.seeds[1].path.peer.router_id = None;
        next.seeds[1].path.originator_id = originator;
        let result = compute_on(
            &next,
            &view,
            &BaseBgp {
                input: &input,
                result: &base,
                igp: &view,
            },
        )
        .unwrap();
        assert_eq!(result, compute(&next, &view).unwrap());
        let state = result.routes.route("edge", "red", &key(DEST)).unwrap();
        if let Some(id) = originator {
            let RouteState::Selected(sel) = &*state else {
                panic!("{state:?}")
            };
            assert_eq!(sel.best.peer.router_id, Some(id));
            let ctx = sel.best.leaked.as_ref().unwrap();
            assert!(!ctx.evpn);
            assert_eq!(ctx.vrf, "default");
        } else {
            let RouteState::Unknown(u) = &*state else {
                panic!("{state:?}")
            };
            assert!(u.to_string().contains("router id not known"));
        }
        let plain = install_candidates(&result, &next.processes);
        assert!(plain[&k][0].gateways.is_empty());
        assert!(plain[&k][0].route.unknown_reason().is_some());
        assert!(overlay_candidates(&result, &next.processes).is_empty());
    }
}
