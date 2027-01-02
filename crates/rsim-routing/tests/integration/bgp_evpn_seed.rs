//! Type-2 evidence supplied solely by a peer outside the snapshot.

use crate::bgp_common::*;
use rsim_routing::Platform;
use rsim_routing::bgp::{
    Asn, BgpInput, ExtCommunity, Family, RouteDistinguisher, RouteKey, RouteState, compute,
    remote_macs,
};

const MAC: [u8; 6] = [0, 0, 0x5e, 0, 0x53, 0x11];

fn remote_seed_input() -> BgpInput {
    use rsim_core::SourceSpan;
    use rsim_routing::bgp::Seed;
    let mut lab = Lab::default();
    let speaker = lab.router("l2", Platform::Nxos, 65100, "192.0.2.102");
    let mut source = neighbor("192.0.2.100", 65100, "192.0.2.102");
    source.activated = [Family::EvpnIpPrefix].into();
    speaker.neighbors.insert(source.address, source);
    let mut input = lab.input;
    let rd = RouteDistinguisher("192.0.2.101:32777".parse().unwrap());
    let mut key = RouteKey::evpn_mac_ip(rd, pfx("198.51.100.11/32"));
    key.binding = Some((0, MAC));
    let mut path = ibgp("192.0.2.100", &[]);
    path.peer.asn = Asn(65100);
    path.next_hop = Some(ip("203.0.113.1"));
    path.mac_vni = Some(10010);
    path.ext_communities
        .insert(ExtCommunity::RouteTarget("65100:10010".parse().unwrap()));
    path.spans = vec![SourceSpan::new("remote", 7, 8)];
    input.seeds.push(Seed {
        device: "l2".into(),
        vrf: "default".into(),
        neighbor: ip("192.0.2.100"),
        key,
        received: false,
        path,
    });
    input
}

#[test]
fn remote_seed_without_vni_cannot_certify_a_mac_or_borrow_another_vni() {
    use rsim_routing::bgp::{BaseBgp, compute_on};
    let view = Igp::default();
    for received in [false, true] {
        let mut input = remote_seed_input();
        input.seeds[0].received = received;
        let key = input.seeds[0].key;
        let base = compute(&input, &view).unwrap();
        assert!(matches!(
            base.routes.route("l2", "default", &key).as_deref(),
            Some(RouteState::Selected(_))
        ));
        let mut next = input.clone();
        next.seeds[0].path.mac_vni = None;
        let full = compute(&next, &view).unwrap();
        let held = compute_on(
            &next,
            &view,
            &BaseBgp {
                input: &input,
                result: &base,
                igp: &view,
            },
        )
        .unwrap();
        assert_eq!(held, full);
        let Some(RouteState::Unknown(cause)) = full
            .routes
            .route("l2", "default", &key)
            .map(|s| s.into_owned())
        else {
            panic!("{full:?}")
        };
        assert!(cause.to_string().contains("VNI"), "{cause}");
        assert!(remote_macs(&full, &next.processes).is_empty());
        next.processes[0]
            .neighbors
            .get_mut(&next.seeds[0].neighbor)
            .unwrap()
            .shutdown = true;
        let down = compute(&next, &view).unwrap();
        assert!(down.routes.route("l2", "default", &key).is_none());
    }
}

#[test]
fn remote_seed_with_unresolved_tunnel_keeps_its_binding_and_only_eligible_sources() {
    use rsim_core::SourceSpan;
    use rsim_routing::bgp::{BaseBgp, compute_on};
    let mut input = remote_seed_input();
    let mut excluded = input.seeds[0].clone();
    excluded.neighbor = ip("192.0.2.109");
    excluded.path.peer.address = Some(excluded.neighbor);
    excluded.path.mac_vni = Some(10020);
    excluded.path.spans = vec![SourceSpan::new("other", 1, 1)];
    let mut inactive = neighbor("192.0.2.109", 65100, "192.0.2.102");
    inactive.activated = [Family::EvpnIpPrefix].into();
    inactive.shutdown = true;
    input.processes[0]
        .neighbors
        .insert(inactive.address, inactive);
    input.seeds.push(excluded);
    let mut view = Igp::default();
    view.unknown.insert(("l2".into(), ip("203.0.113.1")));
    for received in [false, true] {
        let mut next = input.clone();
        next.seeds[0].received = received;
        let mut duplicate = next.seeds[0].clone();
        duplicate.path.spans = vec![SourceSpan::new("remote", 9, 9)];
        next.seeds.push(duplicate);
        for reverse in [false, true] {
            if reverse {
                next.seeds.reverse();
            }
            let full = compute(&next, &view).unwrap();
            let bindings = remote_macs(&full, &next.processes);
            let rows = bindings.get("l2").map(Vec::as_slice).unwrap_or_default();
            assert_eq!(rows.len(), 1, "{received} {reverse} {bindings:?}");
            let m = &rows[0];
            assert_eq!(m.mac, MAC);
            assert_eq!(m.vni, 10010);
            assert_eq!(m.route_targets, ["65100:10010".parse().unwrap()].into());
            assert_eq!(
                m.spans,
                [
                    SourceSpan::new("remote", 7, 8),
                    SourceSpan::new("remote", 9, 9)
                ]
            );
            assert!(
                m.tunnel_end
                    .as_ref()
                    .unwrap_err()
                    .contains("next hop not resolved")
            );
            let held = BaseBgp {
                input: &next,
                result: &full,
                igp: &view,
            };
            let mut gone = next.clone();
            gone.seeds.retain(|s| s.neighbor == ip("192.0.2.109"));
            let result = compute_on(&gone, &view, &held).unwrap();
            assert_eq!(result, compute(&gone, &view).unwrap());
            assert!(remote_macs(&result, &gone.processes).is_empty());
        }
    }
}

#[test]
fn remote_seed_without_a_tunnel_endpoint_keeps_the_known_vni() {
    for received in [false, true] {
        let mut input = remote_seed_input();
        input.seeds[0].received = received;
        input.seeds[0].path.next_hop = None;
        let result = compute(&input, &Igp::default()).unwrap();
        let bindings = remote_macs(&result, &input.processes);
        let rows = bindings.get("l2").map(Vec::as_slice).unwrap_or_default();
        assert_eq!(rows.len(), 1, "{received} {result:?}");
        assert_eq!(rows[0].vni, 10010);
        assert_eq!(rows[0].spans, input.seeds[0].path.spans);
        let why = rows[0].tunnel_end.as_ref().unwrap_err();
        assert!(why.contains("next hop not resolved"), "{why}");
    }
}

#[test]
fn rejected_igp_candidates_cannot_supply_a_different_vni_on_an_unknown_route() {
    use rsim_core::SourceSpan;
    use rsim_routing::bgp::{BaseBgp, compute_on};
    let mut input = remote_seed_input();
    let mut other = input.seeds[0].clone();
    other.neighbor = ip("192.0.2.109");
    other.received = true;
    other.path.peer.address = Some(other.neighbor);
    other.path.peer.router_id = Some(v4("192.0.2.109"));
    other.path.next_hop = Some(ip("203.0.113.2"));
    other.path.mac_vni = Some(10020);
    other.path.spans = vec![SourceSpan::new("other", 1, 1)];
    let mut peer = neighbor("192.0.2.109", 65100, "192.0.2.102");
    peer.activated = [Family::EvpnIpPrefix].into();
    input.processes[0].neighbors.insert(peer.address, peer);
    input.seeds.push(other);
    let mut view = Igp::default();
    let a = ("l2".into(), ip("203.0.113.1"));
    let b = ("l2".into(), ip("203.0.113.2"));
    view.unknown.extend([a.clone(), b.clone()]);
    let base = compute(&input, &view).unwrap();
    let baseline = remote_macs(&base, &input.processes);
    assert_eq!(baseline["l2"].len(), 2);
    for seed in &input.seeds {
        let row = baseline["l2"]
            .iter()
            .find(|r| Some(r.vni) == seed.path.mac_vni)
            .unwrap();
        assert_eq!(row.spans, seed.path.spans);
        assert!(
            row.tunnel_end
                .as_ref()
                .unwrap_err()
                .contains("not in the test view"),
            "{row:?}"
        );
    }
    for own in [false, true] {
        let mut next = view.clone();
        next.unknown.remove(&b);
        if own {
            next.owned.insert(b.clone());
        } else {
            next.unresolved.insert(b.clone());
        }
        let held = compute_on(
            &input,
            &next,
            &BaseBgp {
                input: &input,
                result: &base,
                igp: &view,
            },
        )
        .unwrap();
        let full = compute(&input, &next).unwrap();
        assert_eq!(held, full);
        for result in [&held, &full] {
            let bindings = remote_macs(result, &input.processes);
            assert_eq!(bindings["l2"].len(), 1, "{own} {bindings:?}");
            assert_eq!(bindings["l2"][0].vni, 10010);
            assert!(
                bindings["l2"][0]
                    .tunnel_end
                    .as_ref()
                    .unwrap_err()
                    .contains("not in the test view")
            );
            assert_eq!(bindings["l2"][0].spans, input.seeds[0].path.spans);
        }
    }
}

#[test]
fn outer_uncertainty_preserves_only_the_current_binding_of_each_shared_row() {
    use rsim_core::SourceSpan;
    use rsim_routing::bgp::{Reason, Unknown};
    let mut input = remote_seed_input();
    let mut second = input.seeds[0].clone();
    second.key.prefix = pfx("198.51.100.12/32");
    second.path.spans = vec![SourceSpan::new("remote", 41, 42)];
    input.seeds.push(second);
    let initial = compute(&input, &Igp::default()).unwrap();
    let mut result = initial.clone();
    let mut saved = Vec::new();
    for seed in &input.seeds {
        let at = result.routes.at("l2", "default", &seed.key).unwrap();
        let state = result.routes.get(at).unwrap().into_owned();
        assert!(matches!(state, RouteState::Selected(_)));
        saved.push((at, state));
        let unknown = Unknown::new(Reason::ConvergenceNotDetermined, "outer limit");
        assert!(
            result
                .routes
                .try_set(at, RouteState::Unknown(unknown))
                .unwrap()
        );
    }
    let bindings = remote_macs(&result, &input.processes);
    assert_eq!(bindings["l2"].len(), 2);
    for (binding, seed) in bindings["l2"].iter().zip(&input.seeds) {
        assert_eq!(binding.spans, seed.path.spans);
        assert!(
            binding
                .tunnel_end
                .as_ref()
                .unwrap_err()
                .contains("outer limit")
        );
    }
    for (at, state) in saved {
        assert!(result.routes.try_set(at, state).unwrap());
    }
    assert_eq!(result, initial);
    assert!(
        remote_macs(&result, &input.processes)["l2"]
            .iter()
            .all(|m| m.tunnel_end.is_ok())
    );
    let restored = remote_macs(&result, &input.processes);
    assert_eq!(restored, remote_macs(&initial, &input.processes));
    assert_eq!(restored["l2"].len(), 2);
    for (row, seed) in restored["l2"].iter().zip(&input.seeds) {
        assert_eq!(row.tunnel_end, Ok(ip("203.0.113.1")));
        assert_eq!(row.mac, seed.key.binding.unwrap().1);
        assert_eq!(row.vni, 10010);
        assert_eq!(row.spans, seed.path.spans);
    }
}

fn reflected_lab() -> Lab {
    let mut lab = Lab {
        input: remote_seed_input(),
        igp: Igp::default(),
    };
    lab.router("leaf", Platform::Nxos, 65100, "192.0.2.111");
    lab.peer("l2", "192.0.2.102", "leaf", "192.0.2.111");
    lab.neighbor_mut("l2", "192.0.2.111").route_reflector_client = true;
    for (device, peer) in [("l2", "192.0.2.111"), ("leaf", "192.0.2.102")] {
        lab.neighbor_mut(device, peer).activated = [Family::EvpnIpPrefix].into();
    }
    lab
}

#[test]
fn reflected_seed_preserves_the_received_binding_when_only_the_client_loses_igp_evidence() {
    use rsim_routing::bgp::{BaseBgp, compute_on};
    let lab = reflected_lab();
    let input = lab.input;
    let base = compute(&input, &lab.igp).unwrap();
    let known = remote_macs(&base, &input.processes);
    let next_hop = ip("203.0.113.1");
    assert_eq!(known["leaf"][0].tunnel_end, Ok(next_hop));
    let mut next = lab.igp.clone();
    next.unknown.insert(("leaf".into(), next_hop));
    let full = compute(&input, &next).unwrap();
    let held = compute_on(
        &input,
        &next,
        &BaseBgp {
            input: &input,
            result: &base,
            igp: &lab.igp,
        },
    )
    .unwrap();
    assert_eq!(held, full);
    assert!(matches!(
        held.routes
            .route("leaf", "default", &input.seeds[0].key)
            .as_deref(),
        Some(RouteState::Unknown(_))
    ));
    let bindings = remote_macs(&held, &input.processes);
    assert_eq!(bindings["l2"], known["l2"]);
    let rows = bindings.get("leaf").map(Vec::as_slice).unwrap_or_default();
    assert_eq!(rows.len(), 1, "{bindings:?}");
    let binding = &rows[0];
    assert_eq!(binding.vni, 10010);
    assert_eq!(binding.spans, input.seeds[0].path.spans);
    assert_eq!(binding.route_targets, known["leaf"][0].route_targets);
    let unresolved = BaseBgp {
        input: &input,
        result: &full,
        igp: &next,
    };
    assert_eq!(compute_on(&input, &next, &unresolved).unwrap(), full);
    let mut changed = input.clone();
    changed.seeds[0].path.spans = vec![rsim_core::SourceSpan::new("edited", 77, 78)];
    let changed_held = compute_on(&changed, &next, &unresolved).unwrap();
    assert_eq!(changed_held, compute(&changed, &next).unwrap());
    assert_eq!(
        remote_macs(&changed_held, &changed.processes)["leaf"][0].spans,
        changed.seeds[0].path.spans
    );
    assert!(
        binding
            .tunnel_end
            .as_ref()
            .unwrap_err()
            .contains("next hop not resolved")
    );
    next.unknown.clear();
    next.unresolved.insert(("leaf".into(), next_hop));
    let gone = compute(&input, &next).unwrap();
    assert!(!remote_macs(&gone, &input.processes).contains_key("leaf"));
}

#[test]
fn reflected_seed_merges_with_direct_sources_in_the_clients_underlay_vrf() {
    use rsim_core::{Prefix, SourceSpan};
    use rsim_routing::bgp::{IgpView, NetworkRoute, Resolution};
    use std::net::IpAddr;
    struct Underlay;
    impl IgpView for Underlay {
        fn resolve(&self, d: &str, vrf: &str, _: IpAddr) -> Resolution {
            if d == "leaf" && vrf == "transport" {
                Resolution::Unknown("missing client transport".into())
            } else {
                Resolution::Resolved { cost: 0 }
            }
        }
        fn network_route(&self, _: &str, _: &str, _: Prefix) -> NetworkRoute {
            NetworkRoute::Absent
        }
    }
    let mut lab = reflected_lab();
    let leaf = lab.proc("leaf");
    leaf.targets.evpn_underlay = Some("transport".into());
    let mut outside = neighbor("192.0.2.109", 65100, "192.0.2.111");
    outside.activated = [Family::EvpnIpPrefix].into();
    leaf.neighbors.insert(outside.address, outside);
    let mut direct = lab.input.seeds[0].clone();
    direct.device = "leaf".into();
    direct.neighbor = ip("192.0.2.109");
    direct.path.peer.address = Some(direct.neighbor);
    direct.path.peer.router_id = Some(v4("192.0.2.109"));
    direct.path.next_hop = Some(ip("203.0.113.2"));
    direct.path.spans = vec![SourceSpan::new("direct", 81, 82)];
    direct.path.mac_vni = Some(10020);
    direct.path.ext_communities.clear();
    direct
        .path
        .ext_communities
        .insert(ExtCommunity::RouteTarget("65100:10020".parse().unwrap()));
    let mut input = lab.input;
    input.seeds.push(direct);
    for reverse in [false, true] {
        if reverse {
            input.seeds.reverse();
            input.processes.reverse();
        }
        let result = compute(&input, &Underlay).unwrap();
        let bindings = remote_macs(&result, &input.processes);
        let rows = &bindings["leaf"];
        assert_eq!(rows.len(), 2, "{bindings:?}");
        for (row, vni, span) in [
            (&rows[0], 10010, SourceSpan::new("remote", 7, 8)),
            (&rows[1], 10020, SourceSpan::new("direct", 81, 82)),
        ] {
            assert_eq!(row.vni, vni);
            assert_eq!(row.spans, [span]);
            assert_eq!(
                row.route_targets,
                [format!("65100:{vni}").parse().unwrap()].into()
            );
            assert!(
                row.tunnel_end
                    .as_ref()
                    .unwrap_err()
                    .contains("missing client transport")
            );
        }
    }
}
