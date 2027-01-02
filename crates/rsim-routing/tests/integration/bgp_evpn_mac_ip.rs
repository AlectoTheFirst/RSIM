//! The EVPN MAC/IP advertisement routes: the origination at a leaf, the
//! reflection to the other leaves and the import of a route with a router
//! MAC into a VRF.

use crate::bgp_common;

use std::collections::BTreeSet;
use std::net::IpAddr;

use bgp_common::*;
use rsim_core::Prefix;
use rsim_routing::Platform;
use rsim_routing::bgp::{
    AdminValue, Asn, BgpInput, BgpProcess, BgpResult, ExtCommunity, Family, IgpView, Leaked, MacIp,
    Resolution, RouteDistinguisher, RouteKey, RouteState, Session, SessionEnd, SessionKind,
    compute, install_candidates, overlay_candidates, remote_macs,
};

/// An IGP view where each next hop resolves with the cost 0.
struct View;

impl IgpView for View {
    fn resolve(&self, _: &str, _: &str, _: IpAddr) -> Resolution {
        Resolution::Resolved { cost: 0 }
    }

    fn network_route(&self, _: &str, _: &str, _: Prefix) -> rsim_routing::bgp::NetworkRoute {
        rsim_routing::bgp::NetworkRoute::Absent
    }
}

fn rt(s: &str) -> AdminValue {
    s.parse().unwrap()
}

const HOST: &str = "198.51.100.11/32";
const RMAC: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0x71];

/// The process of VRF A of a leaf with the layer 3 route target
/// 65100:50001.
fn tenant(device: &str, router_id: &str, tunnel_end: &str) -> BgpProcess {
    let mut p = BgpProcess::new(device, "A", Some(Platform::Nxos), Asn(65100), v4(router_id));
    p.targets.rd = Some(RouteDistinguisher(
        format!("{router_id}:3").parse().unwrap(),
    ));
    p.targets.evpn_export = BTreeSet::from([rt("65100:50001")]);
    p.targets.evpn_import = BTreeSet::from([rt("65100:50001")]);
    p.targets.evpn_next_hop = Some(ip(tunnel_end));
    p
}

/// The MAC/IP route of the host 198.51.100.11 at l1 with the route
/// distinguisher 192.0.2.101:32777, the layer 2 route target
/// 65100:10010, and with `rmac` the layer 3 route target and the router
/// MAC.
fn mac_ip(next_hop: Option<&str>, rmac: bool) -> MacIp {
    let mut route_targets = BTreeSet::from([rt("65100:10010")]);
    if rmac {
        route_targets.insert(rt("65100:50001"));
    }
    MacIp {
        key: RouteKey::evpn_mac_ip(
            RouteDistinguisher("192.0.2.101:32777".parse().unwrap()),
            pfx(HOST),
        ),
        mac: [0x00, 0x00, 0x5e, 0x00, 0x53, 0x11],
        vni: 10010,
        next_hop: next_hop.map(ip),
        route_targets,
        router_mac: rmac.then_some(RMAC),
        spans: Vec::new(),
    }
}

/// The spine s1 reflects the EVPN routes of the leaves l1 and l2 of AS
/// 65100. l1 originates the route `m`.
fn fabric(m: MacIp) -> BgpInput {
    let mut input = BgpInput::default();
    let mut s1 = BgpProcess::new(
        "s1",
        "default",
        Some(Platform::Nxos),
        Asn(65100),
        v4("192.0.2.100"),
    );
    for (leaf, addr) in [("l1", "192.0.2.101"), ("l2", "192.0.2.102")] {
        let mut d = BgpProcess::new(leaf, "default", Some(Platform::Nxos), Asn(65100), v4(addr));
        let mut n = neighbor("192.0.2.100", 65100, addr);
        n.activated = BTreeSet::from([Family::EvpnIpPrefix]);
        d.neighbors.insert(ip("192.0.2.100"), n);
        if leaf == "l1" {
            d.mac_ips.push(m.clone());
        }
        let mut n = neighbor(addr, 65100, "192.0.2.100");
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
                neighbor: ip("192.0.2.100"),
            },
        });
    }
    input.processes.push(s1);
    input
        .processes
        .push(tenant("l1", "192.0.2.101", "203.0.113.1"));
    input
        .processes
        .push(tenant("l2", "192.0.2.102", "203.0.113.2"));
    input
}

fn state(r: &BgpResult, device: &str, vrf: &str, key: &RouteKey) -> Option<RouteState> {
    r.routes.route(device, vrf, key).map(|s| s.into_owned())
}

#[test]
fn a_remote_leaf_imports_a_mac_ip_route_with_a_router_mac_as_a_host_route_of_its_vrf() {
    crate::cases::check!(
        a_remote_leaf_imports_a_mac_ip_route_with_a_router_mac_as_a_host_route_of_its_vrf_case,
        a_mac_ip_route_with_no_router_mac_is_not_imported_into_a_vrf,
    );
}

fn a_remote_leaf_imports_a_mac_ip_route_with_a_router_mac_as_a_host_route_of_its_vrf_case() {
    let m = mac_ip(Some("203.0.113.1"), true);
    let r = compute(&fabric(m.clone()), &View).unwrap();
    let Some(RouteState::Selected(s)) = state(&r, "l2", "default", &m.key) else {
        panic!("{:?}", r.routes);
    };
    assert_eq!(s.best.next_hop, Some(ip("203.0.113.1")));
    assert_eq!(s.best.router_mac(), Some(RMAC));
    assert!(
        s.best
            .ext_communities
            .contains(&ExtCommunity::RouteTarget(rt("65100:10010")))
    );
    let Some(RouteState::Selected(s)) = state(&r, "l2", "A", &key(HOST)) else {
        panic!("{:?}", r.routes);
    };
    assert_eq!(
        s.best.leaked,
        Some(Box::new(Leaked {
            vrf: "default".to_string(),
            evpn: true
        }))
    );
    assert_eq!(s.best.next_hop, Some(ip("203.0.113.1")));
    assert_eq!(s.best.peer.kind, SessionKind::Ibgp);
    let overlay = overlay_candidates(&r, &fabric(m.clone()).processes);
    let l2 = &overlay[&("l2".to_string(), "A".to_string())];
    assert!(
        l2.iter()
            .any(|c| c.prefix == pfx(HOST) && c.tunnel_ends == vec![ip("203.0.113.1")]),
        "{l2:?}"
    );
    // The leaf of the host has no BGP host route of it in the VRF.
    assert!(state(&r, "l1", "A", &key(HOST)).is_none(), "{:?}", r.routes);
    // A MAC/IP route gives no install candidate in the default VRF.
    let cands = install_candidates(&r, &fabric(m).processes);
    assert!(
        cands
            .iter()
            .filter(|((_, v), _)| v == "default")
            .all(|(_, cs)| cs.iter().all(|c| c.prefix != pfx(HOST))),
        "{cands:?}"
    );
}

fn a_mac_ip_route_with_no_router_mac_is_not_imported_into_a_vrf() {
    let m = mac_ip(Some("203.0.113.1"), false);
    let r = compute(&fabric(m.clone()), &View).unwrap();
    assert!(matches!(
        state(&r, "l2", "default", &m.key),
        Some(RouteState::Selected(_))
    ));
    assert!(state(&r, "l2", "A", &key(HOST)).is_none(), "{:?}", r.routes);
}

#[test]
fn a_mac_ip_route_with_no_tunnel_end_is_unknown() {
    let m = mac_ip(None, true);
    let r = compute(&fabric(m.clone()), &View).unwrap();
    assert!(
        matches!(
            state(&r, "l1", "default", &m.key),
            Some(RouteState::Unknown(_))
        ),
        "{:?}",
        r.routes
    );
    for d in ["l1", "s1", "l2"] {
        let Some(RouteState::Unknown(u)) = state(&r, d, "default", &m.nlri()) else {
            panic!("{d} {:?}", r.routes)
        };
        assert!(
            u.details.iter().any(|d| d.contains("vni 10010 at l1")),
            "{u}"
        );
    }
    let complete = mac_ip(Some("203.0.113.1"), true);
    let input = fabric(complete.clone());
    let restored = compute(&input, &View).unwrap();
    for d in ["l1", "s1", "l2"] {
        assert!(
            matches!(state(&restored,d,"default",&complete.nlri()),Some(RouteState::Selected(s)) if s.best.next_hop==Some(ip("203.0.113.1")))
        );
    }
    assert_eq!(
        remote_macs(&restored, &input.processes)["l2"][0].tunnel_end,
        Ok(ip("203.0.113.1"))
    );
}

#[test]
fn a_remote_leaf_learns_the_mac_of_a_mac_ip_route_at_its_tunnel_end() {
    for rmac in [true, false] {
        let m = mac_ip(Some("203.0.113.1"), rmac);
        let input = fabric(m.clone());
        let r = compute(&input, &View).unwrap();
        let macs = remote_macs(&r, &input.processes);
        let l2 = &macs["l2"];
        assert_eq!(l2.len(), 1, "{macs:?}");
        assert_eq!(l2[0].mac, m.mac);
        assert_eq!(l2[0].vni, 10010);
        assert_eq!(l2[0].tunnel_end, Ok(ip("203.0.113.1")));
        assert!(l2[0].route_targets.contains(&rt("65100:10010")));
        assert!(!macs.contains_key("l1"), "{macs:?}");
    }
}

#[test]
fn two_macs_with_the_same_rd_and_host_ip_keep_their_own_bindings() {
    let a = mac_ip(Some("203.0.113.1"), false);
    let mut b = a.clone();
    b.mac[5] += 1;
    b.vni += 1;
    for (first, second) in [(&a, &b), (&b, &a)] {
        let mut input = fabric(first.clone());
        input
            .processes
            .iter_mut()
            .find(|p| p.device == "l1" && p.vrf == "default")
            .unwrap()
            .mac_ips
            .push(second.clone());
        let r = compute(&input, &View).unwrap();
        let macs = remote_macs(&r, &input.processes);
        assert_eq!(macs["l2"].len(), 2);
        for m in [&a, &b] {
            assert!(
                matches!(state(&r,"l2","default",&m.nlri()),Some(RouteState::Selected(s)) if s.best.mac_vni==Some(m.vni))
            );
        }
        let got: BTreeSet<_> = macs["l2"].iter().map(|m| (m.mac, m.vni)).collect();
        assert_eq!(got, BTreeSet::from([(a.mac, a.vni), (b.mac, b.vni)]));
        assert!(state(&r, "l2", "default", &a.key).is_none());
    }
}

#[test]
fn an_ordinary_ibgp_gateway_is_never_an_evpn_tunnel_end() {
    use rsim_routing::bgp::Seed;
    for id in ["192.0.2.9", "192.0.2.199"] {
        let mut input = fabric(mac_ip(Some("203.0.113.1"), true));
        let tenant = input
            .processes
            .iter_mut()
            .find(|p| p.device == "l2" && p.vrf == "A")
            .unwrap();
        tenant.options.maximum_paths_ibgp = Some(2);
        tenant
            .neighbors
            .insert(ip(id), neighbor(id, 65100, "192.0.2.102"));
        let mut path = ibgp(id, &[]);
        path.peer.asn = Asn(65100);
        path.next_hop = Some(ip("198.51.100.1"));
        input.seeds.push(Seed {
            device: "l2".into(),
            vrf: "A".into(),
            neighbor: ip(id),
            key: key(HOST),
            path,
            received: false,
        });
        let result = compute(&input, &View).unwrap();
        let k = ("l2".to_string(), "A".to_string());
        let overlays = overlay_candidates(&result, &input.processes);
        for row in overlays.get(&k).into_iter().flatten() {
            assert!(!row.tunnel_ends.contains(&ip("198.51.100.1")), "{row:?}");
        }
        assert!(
            overlays
                .get(&k)
                .into_iter()
                .flatten()
                .all(|row| row.prefix != pfx(HOST))
        );
        let Some(RouteState::Selected(sel)) = state(&result, "l2", "A", &key(HOST)) else {
            panic!()
        };
        assert_eq!(
            sel.multipath()
                .map(|p| (p.next_hop.unwrap(), p.leaked.is_some()))
                .collect::<BTreeSet<_>>(),
            [(ip("198.51.100.1"), false), (ip("203.0.113.1"), true)].into()
        );
        let plain = install_candidates(&result, &input.processes);
        for row in plain.get(&k).into_iter().flatten() {
            assert!(!row.gateways.contains(&ip("203.0.113.1")), "{row:?}");
        }
        assert!(plain[&k].iter().any(|c| c.prefix == pfx(HOST)
            && c.route.unknown_reason()
                == Some("BGP multipath with different next-hop resolution contexts")));
        assert!(
            matches!(state(&result, "l2", "A", &key(HOST)), Some(RouteState::Selected(s)) if s.mixed_resolution())
        );
    }
}

#[test]
fn duplicate_type_two_rows_merge_sources_and_disputed_bindings_remain_unknown() {
    use rsim_core::SourceSpan;
    for conflict in [true, false] {
        let mut a = mac_ip(Some("203.0.113.1"), false);
        a.spans = vec![SourceSpan::new("mac", 1, 1)];
        let mut b = a.clone();
        b.spans = vec![SourceSpan::new("mac", 2, 2)];
        if conflict {
            b.next_hop = Some(ip("203.0.113.9"));
        }
        let mut previous = None;
        for (one, two) in [(&a, &b), (&b, &a)] {
            let mut input = fabric(one.clone());
            input
                .processes
                .iter_mut()
                .find(|p| p.device == "l1" && p.vrf == "default")
                .unwrap()
                .mac_ips
                .push(two.clone());
            let r = compute(&input, &View).unwrap();
            let remote = remote_macs(&r, &input.processes);
            let got = state(&r, "l2", "default", &a.nlri()).unwrap();
            if conflict {
                assert!(matches!(got, RouteState::Unknown(_)), "{got:?}");
                assert!(!remote["l2"].is_empty());
                let spans = remote["l2"]
                    .iter()
                    .flat_map(|m| m.spans.iter().cloned())
                    .collect::<BTreeSet<_>>();
                assert_eq!(
                    spans,
                    [SourceSpan::line("mac", 1), SourceSpan::line("mac", 2)].into()
                );
                for mac in &remote["l2"] {
                    assert_eq!((mac.mac, mac.vni), (a.mac, a.vni));
                    assert!(
                        mac.tunnel_end
                            .as_ref()
                            .unwrap_err()
                            .contains("conflicting MAC/IP observations"),
                        "{mac:?}"
                    );
                }
                for isolated in [&a, &b] {
                    let i = fabric(isolated.clone());
                    let result = compute(&i, &View).unwrap();
                    assert_eq!(
                        remote_macs(&result, &i.processes)["l2"][0].tunnel_end,
                        Ok(isolated.next_hop.unwrap())
                    );
                }
            } else {
                assert!(matches!(got, RouteState::Selected(_)));
                assert_eq!(remote["l2"].len(), 1);
                assert_eq!(
                    remote["l2"][0].spans,
                    [a.spans[0].clone(), b.spans[0].clone()]
                );
            }
            if let Some(expected) = previous.replace(remote.clone()) {
                assert_eq!(remote, expected);
            }
        }
    }
}

#[test]
fn selected_type_two_seeds_supply_their_own_remote_binding_without_a_local_origin() {
    use rsim_core::SourceSpan;
    use rsim_routing::bgp::{BaseBgp, Seed, compute_on};
    let m = mac_ip(Some("203.0.113.1"), false);
    let mut input = fabric(m.clone());
    input.sessions.clear();
    input
        .processes
        .retain(|p| p.device == "l2" && p.vrf == "default");
    let mut path = ibgp("192.0.2.100", &[]);
    path.peer.asn = Asn(65100);
    path.next_hop = m.next_hop;
    path.mac_vni = Some(m.vni);
    path.ext_communities.extend(
        m.route_targets
            .iter()
            .copied()
            .map(ExtCommunity::RouteTarget),
    );
    let span = SourceSpan::new("remote", 7, 8);
    path.spans = vec![span.clone()];
    input.seeds.push(Seed {
        device: "l2".into(),
        vrf: "default".into(),
        neighbor: ip("192.0.2.100"),
        key: m.nlri(),
        received: false,
        path,
    });
    let base = compute(&input, &View).unwrap();
    assert!(matches!(
        state(&base, "l2", "default", &m.nlri()),
        Some(RouteState::Selected(_))
    ));
    let bindings = remote_macs(&base, &input.processes);
    let remote = bindings.get("l2").map(Vec::as_slice).unwrap_or_default();
    assert_eq!(remote.len(), 1);
    assert_eq!(remote[0].mac, m.mac);
    assert_eq!(remote[0].vni, m.vni);
    assert_eq!(remote[0].tunnel_end, Ok(m.next_hop.unwrap()));
    assert_eq!(remote[0].route_targets, m.route_targets);
    assert_eq!(remote[0].spans, [span]);
    let held = BaseBgp {
        input: &input,
        result: &base,
        igp: &View,
    };
    let mut next = input.clone();
    next.seeds.clear();
    let result = compute_on(&next, &View, &held).unwrap();
    assert_eq!(result, compute(&next, &View).unwrap());
    assert!(remote_macs(&result, &next.processes).is_empty());
}

#[test]
fn repeated_mac_and_ip_keep_each_vni_and_ethernet_tag_across_reuse() {
    use rsim_core::SourceSpan;
    use rsim_routing::bgp::{BaseBgp, compute_on};
    let mut a = mac_ip(Some("203.0.113.1"), true);
    a.key.binding = Some((101, a.mac));
    a.spans = vec![SourceSpan::new("mac", 1, 1)];
    for change_rd in [false, true] {
        let mut b = a.clone();
        if change_rd {
            b.key.rd = Some(RouteDistinguisher("192.0.2.101:32778".parse().unwrap()));
        } else {
            b.key.binding = Some((102, b.mac));
        }
        b.next_hop = Some(ip("203.0.113.3"));
        b.vni = 10020;
        b.route_targets = [rt("65100:10020")].into();
        b.router_mac = None;
        b.spans = vec![SourceSpan::new("mac", 2, 2)];
        let input = fabric(a.clone());
        let base = compute(&input, &View).unwrap();
        let held = BaseBgp {
            input: &input,
            result: &base,
            igp: &View,
        };
        let mut previous = None;
        for rows in [[a.clone(), b.clone()], [b.clone(), a.clone()]] {
            let mut next = input.clone();
            next.processes[0].mac_ips = rows.into();
            let result = compute(&next, &View).unwrap();
            assert_eq!(compute_on(&next, &View, &held).unwrap(), result);
            let bindings = remote_macs(&result, &next.processes);
            let remote = &bindings["l2"];
            assert_eq!(remote.len(), 2);
            for origin in [&a, &b] {
                let binding = remote.iter().find(|m| m.vni == origin.vni).unwrap();
                assert_eq!(binding.mac, origin.mac);
                assert_eq!(binding.route_targets, origin.route_targets);
                assert_eq!(binding.tunnel_end, Ok(origin.next_hop.unwrap()));
                assert_eq!(binding.spans, origin.spans);
                let Some(RouteState::Selected(s)) = state(&result, "l2", "default", &origin.nlri())
                else {
                    panic!("missing {:?}", origin.nlri())
                };
                assert_eq!(s.best.router_mac(), origin.router_mac);
            }
            if let Some(expected) = previous.replace(bindings.clone()) {
                assert_eq!(bindings, expected);
            }
            let updated = BaseBgp {
                input: &next,
                result: &result,
                igp: &View,
            };
            assert_eq!(compute_on(&input, &View, &updated).unwrap(), base);
        }
    }
}

#[test]
fn one_observed_hop_cannot_confirm_two_resolution_contexts() {
    use rsim_routing::bgp::{BaseBgp, Seed, compute_on};
    for id in ["192.0.2.9", "192.0.2.199"] {
        let mut input = fabric(mac_ip(Some("203.0.113.1"), true));
        let tenant = input
            .processes
            .iter_mut()
            .find(|p| p.device == "l2" && p.vrf == "A")
            .unwrap();
        tenant.options.maximum_paths_ibgp = Some(2);
        tenant
            .neighbors
            .insert(ip(id), neighbor(id, 65100, "192.0.2.102"));
        let mut path = ibgp(id, &[]);
        path.peer.asn = Asn(65100);
        let shared = ip("203.0.113.1");
        path.next_hop = Some(shared);
        input.seeds.push(Seed {
            device: "l2".into(),
            vrf: "A".into(),
            neighbor: ip(id),
            key: key(HOST),
            path,
            received: false,
        });
        let result = compute(&input, &View).unwrap();
        let selection = |r: &BgpResult| {
            let Some(RouteState::Selected(s)) = state(r, "l2", "A", &key(HOST)) else {
                panic!("expected a selected route")
            };
            s
        };
        let mixed = selection(&result);
        assert!(mixed.mixed_resolution());
        assert_eq!(mixed.multipath().count(), 2);
        assert!(mixed.multipath().all(|p| p.next_hop == Some(shared)));
        assert!(!mixed.matches_next_hops(&[shared].into()));
        let held = BaseBgp {
            input: &input,
            result: &result,
            igp: &View,
        };
        let mut withdrawn = input.clone();
        withdrawn.seeds.clear();
        let single = compute(&withdrawn, &View).unwrap();
        assert_eq!(compute_on(&withdrawn, &View, &held).unwrap(), single);
        assert!(selection(&single).matches_next_hops(&[shared].into()));
    }
}

#[test]
fn moving_one_mac_between_distinct_origins_preserves_each_remote_advertisement() {
    use rsim_core::SourceSpan;
    use rsim_routing::bgp::{BaseBgp, compute_on};
    let mut old = mac_ip(Some("203.0.113.1"), false);
    old.spans = vec![SourceSpan::new("l1", 1, 1)];
    let mut new = old.clone();
    new.key.rd = Some(RouteDistinguisher("192.0.2.103:32777".parse().unwrap()));
    new.next_hop = Some(ip("203.0.113.3"));
    new.spans = vec![SourceSpan::new("l3", 3, 3)];
    let mut topology = fabric(old.clone());
    let mut l3 = BgpProcess::new(
        "l3",
        "default",
        Some(Platform::Nxos),
        Asn(65100),
        v4("192.0.2.103"),
    );
    let mut up = neighbor("192.0.2.100", 65100, "192.0.2.103");
    up.activated = [Family::EvpnIpPrefix].into();
    l3.neighbors.insert(up.address, up);
    topology.processes.push(l3);
    let mut down = neighbor("192.0.2.103", 65100, "192.0.2.100");
    down.activated = [Family::EvpnIpPrefix].into();
    down.route_reflector_client = true;
    topology
        .processes
        .iter_mut()
        .find(|p| p.device == "s1")
        .unwrap()
        .neighbors
        .insert(down.address, down);
    topology.sessions.push(Session {
        a: SessionEnd {
            device: "s1".into(),
            vrf: "default".into(),
            neighbor: ip("192.0.2.103"),
        },
        b: SessionEnd {
            device: "l3".into(),
            vrf: "default".into(),
            neighbor: ip("192.0.2.100"),
        },
    });
    let mut prior = None;
    for mask in [1, 3, 2, 0, 2, 3, 1] {
        let mut previous = None;
        for reverse in [false, true] {
            let mut input = topology.clone();
            for (bit, device, origin) in [(1, "l1", &old), (2, "l3", &new)] {
                let p = input
                    .processes
                    .iter_mut()
                    .find(|p| p.device == device && p.vrf == "default")
                    .unwrap();
                p.mac_ips.clear();
                if mask & bit != 0 {
                    let mut duplicate = origin.clone();
                    duplicate.spans = vec![SourceSpan::new(device, 9, 9)];
                    p.mac_ips = vec![origin.clone(), duplicate];
                    if reverse {
                        p.mac_ips.reverse();
                    }
                }
            }
            if reverse {
                input.processes.reverse();
                input.sessions.reverse();
            }
            let full = compute(&input, &View).unwrap();
            if let Some((ref before, ref result)) = prior {
                let held = compute_on(
                    &input,
                    &View,
                    &BaseBgp {
                        input: before,
                        result,
                        igp: &View,
                    },
                )
                .unwrap();
                assert_eq!(held, full);
                assert_eq!(
                    remote_macs(&held, &input.processes),
                    remote_macs(&full, &input.processes)
                );
            }
            let macs = remote_macs(&full, &input.processes);
            let bindings = macs.get("l2").map(Vec::as_slice).unwrap_or_default();
            assert_eq!(bindings.len(), (mask as u8).count_ones() as usize);
            for (bit, device, origin) in [(1, "l1", &old), (2, "l3", &new)] {
                let row = state(&full, "l2", "default", &origin.nlri());
                if mask & bit == 0 {
                    assert!(row.is_none());
                    continue;
                }
                let Some(RouteState::Selected(s)) = row else {
                    panic!("{mask} {row:?}")
                };
                assert_eq!(s.best.next_hop, origin.next_hop);
                let binding = bindings
                    .iter()
                    .find(|m| m.tunnel_end == Ok(origin.next_hop.unwrap()))
                    .unwrap();
                assert_eq!((binding.mac, binding.vni), (origin.mac, origin.vni));
                assert_eq!(binding.route_targets, origin.route_targets);
                assert_eq!(
                    binding.spans,
                    [origin.spans[0].clone(), SourceSpan::new(device, 9, 9)]
                );
            }
            // The import consumer decides ownership after VNI, RT and
            // local VTEP filtering. Neither RD may displace the other here.
            if let Some(expected) = previous.replace(macs.clone()) {
                assert_eq!(macs, expected);
            }
            prior = Some((input, full));
        }
    }
}
