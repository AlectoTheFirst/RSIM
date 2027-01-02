//! The export and receipt rules of a session, the originations, the
//! multipath and the install form of the BGP calculation.

use crate::bgp_common;

use std::collections::BTreeSet;

use bgp_common::*;
use rsim_functions::{RouteKind, RouteProtocol};
use rsim_routing::Platform;
use rsim_routing::bgp::converge::{NOT_CHECKED, OTHER_STATE};
use rsim_routing::bgp::{
    AdminValue, Aggregate, AsPath, Asn, Clause, Community, Convergence, Event, ExtCommunity,
    Family, MatchTerm, Network, NextHopSelf, Offer, PolicyBody, Reason, RouteDistinguisher,
    RouteKey, RoutePolicy, RouteState, Session, SessionEnd, SessionKind, SessionStage, SetAction,
    compute, export, install_candidates, receive,
};
use rsim_routing::bgp::{AsPathLine, AsPathList, BaseBgp, RemovePrivateAs, compute_on};
use rsim_routing::bgp::{ConvergenceKind, Method, Note, Observed, RoutingStage};

const P: &str = "203.0.113.0/24";

fn end(device: &str, neighbor: &str) -> SessionEnd {
    SessionEnd {
        device: device.to_string(),
        vrf: "default".to_string(),
        neighbor: ip(neighbor),
    }
}

/// r1 (AS 65001, 10.0.0.1) and r2 (AS `r2_as`, 10.0.0.2) with one session.
fn pair(r2_as: u32) -> Lab {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.router("r2", Platform::Iosxe, r2_as, "10.255.0.2");
    lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
    lab
}

fn transfer(lab: &Lab, path: &rsim_routing::bgp::BgpPath) -> (Offer, Offer) {
    transfer_between(lab, path, "10.0.0.2", "10.0.0.1")
}

/// The run of the session of r1 with the neighbour `r2_address` and r2 with
/// the neighbour `r1_address` on `path`.
fn transfer_between(
    lab: &Lab,
    path: &rsim_routing::bgp::BgpPath,
    r2_address: &str,
    r1_address: &str,
) -> (Offer, Offer) {
    let s = Session {
        a: end("r1", r2_address),
        b: end("r2", r1_address),
    };
    SessionStage {
        sender: lab.get("r1"),
        receiver: lab.get("r2"),
        session: &s,
    }
    .run(&(key(P), path.clone()))
}

fn sent(o: &Offer) -> &rsim_routing::bgp::BgpPath {
    match o {
        Offer::Path(p) => p,
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_ebgp_export_prepends_the_as_sets_the_next_hop_and_drops_the_internal_attributes() {
    crate::cases::check!(
        an_ebgp_export_prepends_the_as_sets_the_next_hop_and_drops_the_internal_attributes_case,
        a_local_path_keeps_its_med_to_an_ebgp_peer,
    );
}

fn an_ebgp_export_prepends_the_as_sets_the_next_hop_and_drops_the_internal_attributes_case() {
    let lab = pair(65002);
    let mut p = ibgp("10.9.9.9", &[65010]);
    p.local_pref = Some(200);
    p.med = Some(50);
    p.weight = 7;
    p.originator_id = Some(v4("10.255.0.9"));
    p.cluster_list = vec![v4("10.255.0.8")];
    let (out, accepted) = transfer(&lab, &p);
    let out = sent(&out);
    assert_eq!(out.as_path, AsPath::sequence(&[65001, 65010]));
    assert_eq!(out.next_hop, Some(ip("10.0.0.1")));
    assert_eq!(
        (out.local_pref, out.med, out.weight, out.originator_id),
        (None, None, 0, None)
    );
    assert!(out.cluster_list.is_empty());
    let a = sent(&accepted);
    assert_eq!(a.peer.address, Some(ip("10.0.0.1")));
    assert_eq!(a.peer.kind, SessionKind::Ebgp);
    assert_eq!(a.peer.asn, Asn(65001));
    assert_eq!(a.peer.router_id, Some(v4("10.255.0.1")));
}

#[test]
fn a_path_whose_next_hop_is_an_address_of_the_receiver_is_not_a_candidate() {
    // r1 keeps the third-party next hop 198.51.100.2, the address of r2.
    let run = |platform: Platform, owned: bool, seeded_at_r2: bool, martian: bool| {
        let mut lab = Lab::default();
        lab.router("r1", Platform::Iosxe, 65001, "192.0.2.101");
        lab.router("r2", platform, 65002, "192.0.2.102")
            .options
            .allow_martian_nexthop = martian;
        lab.peer("r1", "198.51.100.1", "r2", "198.51.100.2");
        let at = if seeded_at_r2 { "r2" } else { "r1" };
        lab.seed(at, "198.51.100.9", 64500, P, &[64500], None);
        lab.input.seeds[0].path.next_hop = Some(ip("198.51.100.2"));
        if owned {
            lab.igp.owned.insert(("r2".to_string(), ip("198.51.100.2")));
        }
        state(&lab.run(), "r2", P)
    };
    for platform in [Platform::Iosxe, Platform::Nxos, Platform::FrrDatacenter] {
        for seeded_at_r2 in [false, true] {
            let got = run(platform, true, seeded_at_r2, false);
            assert!(got.is_none(), "{platform:?} {got:?}");
        }
    }
    for (platform, owned, martian) in [
        (Platform::Iosxe, false, false),
        (Platform::FrrDatacenter, true, true),
    ] {
        match run(platform, owned, false, martian) {
            Some(RouteState::Selected(s)) => {
                assert_eq!(s.best.next_hop, Some(ip("198.51.100.2")))
            }
            other => panic!("{platform:?} {other:?}"),
        }
    }
}

#[test]
fn an_ebgp_path_with_the_as_of_the_receiver_is_rejected() {
    crate::cases::check!(
        an_ebgp_path_with_the_as_of_the_receiver_is_rejected_case,
        a_path_is_not_sent_back_to_its_peer,
    );
}

fn an_ebgp_path_with_the_as_of_the_receiver_is_rejected_case() {
    let lab = pair(65002);
    let (out, accepted) = transfer(&lab, &ibgp("10.9.9.9", &[65020, 65002]));
    assert!(matches!(out, Offer::Path(_)));
    assert_eq!(accepted, Offer::None);
}

fn a_path_is_not_sent_back_to_its_peer() {
    let lab = pair(65002);
    let p = ebgp("10.0.0.2", &[65002]);
    assert_eq!(transfer(&lab, &p).0, Offer::None);
}

fn a_local_path_keeps_its_med_to_an_ebgp_peer() {
    let lab = pair(65002);
    let mut path = rsim_routing::bgp::BgpPath::new(
        rsim_routing::bgp::Peer {
            address: None,
            router_id: Some(v4("10.255.0.1")),
            asn: Asn(65001),
            kind: SessionKind::Local(rsim_routing::bgp::LocalOrigin::Network),
        },
        None,
        AsPath::default(),
    );
    path.med = Some(30);
    let out = transfer(&lab, &path).0;
    assert_eq!(sent(&out).med, Some(30));
    assert_eq!(sent(&out).as_path, AsPath::sequence(&[65001]));
}

#[test]
fn no_export_stops_at_an_ebgp_peer_and_passes_an_ibgp_peer() {
    let mut p = ebgp("192.0.2.9", &[65010]);
    p.communities.insert(Community::NO_EXPORT);
    assert_eq!(transfer(&pair(65002), &p).0, Offer::None);
    assert!(matches!(transfer(&pair(65001), &p).0, Offer::Path(_)));
    p.communities = BTreeSet::from([Community::NO_ADVERTISE]);
    assert_eq!(transfer(&pair(65001), &p).0, Offer::None);
}

#[test]
fn the_communities_are_sent_only_with_send_community() {
    let mut lab = pair(65002);
    let mut p = ibgp("10.9.9.9", &[65010]);
    p.communities.insert(Community::new(65010, 1));
    p.ext_communities.insert(ExtCommunity::RouteTarget(
        "65010:7".parse::<AdminValue>().unwrap(),
    ));
    let out = transfer(&lab, &p).0;
    assert_eq!(sent(&out).communities.len(), 1);
    assert_eq!(sent(&out).ext_communities.len(), 1);
    let n = lab.neighbor_mut("r1", "10.0.0.2");
    n.send_community = false;
    n.send_community_extended = false;
    let out = transfer(&lab, &p).0;
    assert!(sent(&out).communities.is_empty());
    assert!(sent(&out).ext_communities.is_empty());
    for standard in [true, false] {
        for extended in [true, false] {
            let n = lab.neighbor_mut("r1", "10.0.0.2");
            n.send_community = standard;
            n.send_community_extended = extended;
            let (out, _) = transfer(&lab, &p);
            assert_eq!(
                sent(&out).communities,
                if standard {
                    [Community::new(65010, 1)].into()
                } else {
                    BTreeSet::new()
                }
            );
            assert_eq!(
                sent(&out).ext_communities,
                if extended {
                    [ExtCommunity::RouteTarget("65010:7".parse().unwrap())].into()
                } else {
                    BTreeSet::new()
                }
            );
        }
    }
}

#[test]
fn an_ibgp_export_keeps_the_next_hop_unless_next_hop_self() {
    let mut lab = pair(65001);
    let p = ebgp("192.0.2.1", &[64500]);
    let out = transfer(&lab, &p).0;
    assert_eq!(sent(&out).next_hop, Some(ip("192.0.2.1")));
    assert_eq!(sent(&out).local_pref, Some(100));
    assert_eq!(sent(&out).as_path, AsPath::sequence(&[64500]));
    lab.neighbor_mut("r1", "10.0.0.2").next_hop_self = NextHopSelf::On;
    let out = transfer(&lab, &p).0;
    assert_eq!(sent(&out).next_hop, Some(ip("10.0.0.1")));
}

#[test]
fn an_ibgp_path_goes_to_an_ibgp_peer_only_through_a_reflector() {
    let mut lab = pair(65001);
    let p = ibgp("10.9.9.9", &[64500]);
    assert_eq!(transfer(&lab, &p).0, Offer::None);
    lab.neighbor_mut("r1", "10.0.0.2").route_reflector_client = true;
    let out = transfer(&lab, &p).0;
    let out = sent(&out);
    assert_eq!(out.originator_id, Some(v4("10.9.9.9")));
    assert_eq!(out.cluster_list, vec![v4("10.255.0.1")]);
    assert_eq!(out.next_hop, Some(ip("10.9.9.9")));
}

#[test]
fn a_reflected_path_needs_a_known_originator_id_and_cluster_id() {
    let mut lab = pair(65001);
    lab.neighbor_mut("r1", "10.0.0.2").route_reflector_client = true;
    let mut p = ibgp("10.9.9.9", &[64500]);
    p.peer.router_id = None;
    assert!(matches!(
        transfer(&lab, &p).0,
        Offer::Unknown(u) if u.reason == Reason::RouterIdNotKnown
    ));
    let p = ibgp("10.9.9.9", &[64500]);
    lab.proc("r1").router_id = None;
    assert!(matches!(
        transfer(&lab, &p).0,
        Offer::Unknown(u) if u.reason == Reason::RouterIdNotKnown
    ));
    lab.proc("r1").cluster_id = Some(v4("10.255.0.100"));
    assert!(matches!(transfer(&lab, &p).0, Offer::Path(_)));
    let r2 = lab.get("r2").clone();
    let n = &r2.neighbors[&ip("10.0.0.1")];
    let mut r2 = r2.clone();
    r2.router_id = None;
    let mut q = ibgp("10.0.0.1", &[64500]);
    q.originator_id = Some(v4("10.255.0.9"));
    assert!(matches!(
        receive(&r2, n, Some(v4("10.255.0.1")), &key(P), &q),
        Offer::Unknown(u) if u.reason == Reason::RouterIdNotKnown
    ));
    let (out, _) = transfer(&lab, &p);
    assert_eq!(sent(&out).originator_id, Some(v4("10.9.9.9")));
    assert_eq!(sent(&out).cluster_list, [v4("10.255.0.100")]);
}

#[test]
fn a_reflected_path_is_rejected_by_its_originator_and_by_a_router_of_its_cluster() {
    let lab = pair(65001);
    let r2 = lab.get("r2");
    let n = &r2.neighbors[&ip("10.0.0.1")];
    let mut p = ibgp("10.0.0.1", &[64500]);
    p.originator_id = Some(v4("10.255.0.2"));
    assert_eq!(
        receive(r2, n, Some(v4("10.255.0.1")), &key(P), &p),
        Offer::None
    );
    p.originator_id = Some(v4("10.255.0.9"));
    p.cluster_list = vec![v4("10.255.0.2")];
    assert_eq!(
        receive(r2, n, Some(v4("10.255.0.1")), &key(P), &p),
        Offer::None
    );
    p.cluster_list = vec![v4("10.255.0.3")];
    assert!(matches!(
        receive(r2, n, Some(v4("10.255.0.1")), &key(P), &p),
        Offer::Path(_)
    ));
}

#[test]
fn a_reflector_sends_a_client_path_to_the_other_client_with_the_originator_and_the_cluster() {
    let mut lab = Lab::default();
    lab.router("rr", Platform::Iosxe, 65001, "10.255.0.1");
    lab.router("c1", Platform::Iosxe, 65001, "10.255.0.11");
    lab.router("c2", Platform::Iosxe, 65001, "10.255.0.12");
    lab.peer("rr", "10.1.11.1", "c1", "10.1.11.11");
    lab.peer("rr", "10.1.12.1", "c2", "10.1.12.12");
    lab.neighbor_mut("rr", "10.1.11.11").route_reflector_client = true;
    lab.neighbor_mut("rr", "10.1.12.12").route_reflector_client = true;
    lab.seed("c1", "192.0.2.1", 64500, P, &[64500], None);
    let r = lab.run();
    let c2 = best(&r, "c2", P).unwrap();
    assert_eq!(c2.best.originator_id, Some(v4("10.255.0.11")));
    assert_eq!(c2.best.cluster_list, vec![v4("10.255.0.1")]);
    assert_eq!(c2.best.next_hop, Some(ip("192.0.2.1")));
    assert_eq!(c2.best.peer.kind, SessionKind::Ibgp);
    assert_eq!(best(&r, "c1", P).unwrap().best.peer.kind, SessionKind::Ebgp);
    assert!(matches!(
        r.groups[0].convergence,
        Convergence::Converged { .. }
    ));
}

#[test]
fn a_seed_of_an_accepted_table_keeps_its_local_preference_with_the_graceful_shutdown_community() {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Nxos, 65001, "10.255.0.1");
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], None);
    let s = &mut lab.input.seeds[0];
    s.received = false;
    s.path.local_pref = Some(150);
    s.path.communities.insert(Community::GRACEFUL_SHUTDOWN);
    let r = lab.run();
    assert_eq!(best(&r, "r1", P).unwrap().best.local_pref, Some(150));
    // The receipt rule of a neighbour in graceful shutdown is not known on
    // NX-OS.
    lab.neighbor_mut("r1", "192.0.2.1").graceful_shutdown = true;
    let r = lab.run();
    let Some(RouteState::Unknown(u)) = state(&r, "r1", P) else {
        panic!("{:?}", state(&r, "r1", P));
    };
    assert_vendor_rule_not_known(&u);
}

/// Asserts that `u`, or an unknown route in its details, has the reason
/// "vendor rule not known".
fn assert_vendor_rule_not_known(u: &rsim_routing::bgp::Unknown) {
    let text = Reason::VendorRuleNotKnown.text();
    assert!(
        u.reason == Reason::VendorRuleNotKnown || u.details.iter().any(|d| d.starts_with(text)),
        "{u}"
    );
}

#[test]
fn a_seed_of_a_neighbour_that_is_shut_down_or_not_active_in_the_family_gives_no_path() {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], None);
    lab.input.seeds[0].received = false;
    assert!(best(&lab.run(), "r1", P).is_some());
    lab.neighbor_mut("r1", "192.0.2.1").shutdown = true;
    assert_eq!(state(&lab.run(), "r1", P), None);
    let n = lab.neighbor_mut("r1", "192.0.2.1");
    n.shutdown = false;
    n.activated.clear();
    n.deactivated.insert(rsim_routing::bgp::Family::Ipv4Unicast);
    assert_eq!(state(&lab.run(), "r1", P), None);
    let n = lab.neighbor_mut("r1", "192.0.2.1");
    n.deactivated.clear();
    n.activated.insert(Family::Ipv4Unicast);
    assert_eq!(as_path_of(&lab.run(), "r1", P), Some(vec![64500]));
}

#[test]
fn a_confederation_export_prepends_the_member_as_and_keeps_the_med_and_the_next_hop() {
    crate::cases::check!(
        a_confederation_export_prepends_the_member_as_and_keeps_the_med_and_the_next_hop_case,
        next_hop_self_sets_the_next_hop_on_a_confederation_ebgp_session,
    );
}

fn a_confederation_export_prepends_the_member_as_and_keeps_the_med_and_the_next_hop_case() {
    let mut lab = pair(65102);
    for (d, own, other) in [("r1", 65101, 65102), ("r2", 65102, 65101)] {
        let p = lab.proc(d);
        p.asn = Asn(own);
        p.confederation_id = Some(Asn(65000));
        p.confederation_peers = [Asn(other)].into();
    }
    lab.neighbor_mut("r2", "10.0.0.1").remote_as = Asn(65101);
    let mut p = ebgp("192.0.2.1", &[64500]);
    p.med = Some(5);
    let (out, accepted) = transfer(&lab, &p);
    let out = sent(&out);
    assert_eq!(out.as_path.to_string(), "(65101) 64500");
    assert_eq!(out.as_path.len(), 1);
    assert_eq!(out.med, Some(5));
    assert_eq!(out.next_hop, Some(ip("192.0.2.1")));
    assert_eq!(sent(&accepted).peer.kind, SessionKind::ConfedEbgp);
    let mut to_outside = pair(65002);
    let r1 = to_outside.proc("r1");
    r1.confederation_id = Some(Asn(65000));
    let mut q = ibgp("10.9.9.9", &[64500]);
    q.as_path = q.as_path.prepend_confed(Asn(65103));
    let out = transfer(&to_outside, &q).0;
    assert_eq!(sent(&out).as_path, AsPath::sequence(&[65000, 64500]));
}

/// r1 (member AS 65101) and r2 (member AS 65102) of the confederation
/// 65000 with one session.
fn confederation_pair() -> Lab {
    let mut lab = pair(65102);
    for (d, own, other) in [("r1", 65101, 65102), ("r2", 65102, 65101)] {
        let p = lab.proc(d);
        p.asn = Asn(own);
        p.confederation_id = Some(Asn(65000));
        p.confederation_peers = [Asn(other)].into();
    }
    lab.neighbor_mut("r2", "10.0.0.1").remote_as = Asn(65101);
    lab
}

fn next_hop_self_sets_the_next_hop_on_a_confederation_ebgp_session() {
    let mut lab = confederation_pair();
    let p = ebgp("192.0.2.1", &[64500]);
    assert_eq!(sent(&transfer(&lab, &p).0).next_hop, Some(ip("192.0.2.1")));
    lab.neighbor_mut("r1", "10.0.0.2").next_hop_self = NextHopSelf::On;
    let out = transfer(&lab, &p).0;
    assert_eq!(sent(&out).next_hop, Some(ip("10.0.0.1")));
    assert_eq!(sent(&out).peer.kind, SessionKind::ConfedEbgp);
}

#[test]
fn a_leaked_path_gets_the_local_address_as_its_next_hop_on_a_confederation_ebgp_session() {
    use rsim_routing::bgp::Leaked;
    let mut lab = confederation_pair();
    lab.proc("r1").platform = Some(Platform::FrrDatacenter);
    let mut p = ibgp("192.0.2.9", &[64500]);
    p.leaked = Some(Box::new(Leaked {
        vrf: "red".to_string(),
        evpn: false,
    }));
    let out = transfer(&lab, &p).0;
    assert_eq!(sent(&out).next_hop, Some(ip("10.0.0.1")));
    assert_eq!(sent(&out).leaked, None);
}

#[test]
fn a_leaked_path_to_an_ibgp_peer_is_not_known_on_cisco_and_gets_the_local_address_on_frr() {
    use rsim_routing::bgp::Leaked;
    let mut p = ibgp("192.0.2.9", &[64500]);
    p.leaked = Some(Box::new(Leaked {
        vrf: "red".to_string(),
        evpn: false,
    }));
    for platform in [Platform::Iosxe, Platform::Nxos, Platform::Iosxr] {
        let mut lab = pair(65001);
        lab.proc("r1").platform = Some(platform);
        match transfer(&lab, &p).0 {
            Offer::Unknown(u) => assert_eq!(u.reason, Reason::VendorRuleNotKnown, "{u}"),
            o => panic!("{platform:?}: {o:?}"),
        }
    }
    let mut lab = pair(65001);
    lab.proc("r1").platform = Some(Platform::FrrDatacenter);
    assert_eq!(sent(&transfer(&lab, &p).0).next_hop, Some(ip("10.0.0.1")));
    lab.neighbor_mut("r1", "10.0.0.2").next_hop_self = NextHopSelf::On;
    assert!(
        matches!(transfer(&lab, &p).0, Offer::Unknown(u) if u.reason==Reason::VendorRuleNotKnown && u.details.contains("advertisement of a leaked path to neighbor 10.0.0.2 at r1"))
    );
}

/// r1 of `platform` with an export policy to r2 that prepends `prepend`
/// and the plain `remove-private-as`.
fn private_lab(platform: Platform, prepend: &[u32]) -> Lab {
    let mut lab = Lab::default();
    lab.router("r1", platform, 65001, "192.0.2.1");
    lab.router("r2", Platform::Iosxe, 65002, "192.0.2.2");
    lab.peer("r1", "198.51.100.1", "r2", "198.51.100.2");
    let mut c = Clause::new(10, true);
    if !prepend.is_empty() {
        c.sets.push(SetAction::AsPathPrepend(
            prepend.iter().map(|&a| Asn(a)).collect(),
        ));
    }
    lab.proc("r1").policy.policies.insert(
        "OUT".into(),
        RoutePolicy {
            name: "OUT".into(),
            body: PolicyBody::RouteMap(vec![c]),
            spans: Vec::new(),
        },
    );
    let n = lab.neighbor_mut("r1", "198.51.100.2");
    n.export_policy = Some("OUT".into());
    n.remove_private_as = RemovePrivateAs::Plain;
    lab
}

fn the_order_of_remove_private_as_and_the_export_policy_is_not_known_on_iosxr_and_iosxe() {
    for platform in [Platform::Iosxr, Platform::Iosxe] {
        let lab = private_lab(platform, &[65020]);
        match transfer_between(
            &lab,
            &ibgp("192.0.2.9", &[65010]),
            "198.51.100.2",
            "198.51.100.1",
        )
        .0
        {
            Offer::Unknown(u) => assert_eq!(u.reason, Reason::VendorRuleNotKnown, "{u}"),
            o => panic!("{platform:?}: {o:?}"),
        }
    }
}

fn an_iosxe_sender_in_graceful_shutdown_with_no_send_community_is_not_known() {
    let mut lab = pair(65002);
    let n = lab.neighbor_mut("r1", "10.0.0.2");
    n.graceful_shutdown = true;
    n.send_community = false;
    match transfer(&lab, &ebgp("192.0.2.9", &[64500])).0 {
        Offer::Unknown(u) => assert_eq!(u.reason, Reason::VendorRuleNotKnown, "{u}"),
        o => panic!("{o:?}"),
    }
}

#[test]
fn replace_as_of_nxos_puts_the_local_as_once_into_an_as_set() {
    use rsim_routing::bgp::{AsSegment, SegmentKind};
    let mut lab = Lab::default();
    lab.router("r1", Platform::Nxos, 64496, "192.0.2.1");
    lab.router("r2", Platform::Iosxe, 64511, "192.0.2.2");
    lab.peer("r1", "198.51.100.1", "r2", "198.51.100.2");
    lab.neighbor_mut("r1", "198.51.100.2").remove_private_as = RemovePrivateAs::ReplaceAs;
    let mut p = ibgp("192.0.2.9", &[64500]);
    p.as_path = AsPath {
        segments: vec![
            AsSegment {
                kind: SegmentKind::Sequence,
                asns: vec![Asn(64500)],
            },
            AsSegment {
                kind: SegmentKind::Set,
                asns: vec![Asn(65010), Asn(65011), Asn(64501)],
            },
        ],
    };
    let out = transfer_between(&lab, &p, "198.51.100.2", "198.51.100.1").0;
    let set = sent(&out)
        .as_path
        .segments
        .iter()
        .find(|s| s.kind == SegmentKind::Set)
        .cloned();
    assert_eq!(
        set,
        Some(AsSegment {
            kind: SegmentKind::Set,
            asns: vec![Asn(64496), Asn(64501)],
        })
    );
    assert_eq!(
        sent(&out).as_path.segments,
        [
            AsSegment {
                kind: SegmentKind::Sequence,
                asns: vec![Asn(64496), Asn(64500)]
            },
            AsSegment {
                kind: SegmentKind::Set,
                asns: vec![Asn(64496), Asn(64501)]
            },
        ]
    );
}

#[test]
fn an_iosxe_export_policy_that_prepends_the_last_as_runs_remove_private_as_in_both_orders() {
    let mut lab = pair(65002);
    let mut c = Clause::new(10, true);
    c.sets.push(SetAction::AsPathPrependLastAs(1));
    lab.proc("r1").policy.policies.insert(
        "OUT".into(),
        RoutePolicy {
            name: "OUT".into(),
            body: PolicyBody::RouteMap(vec![c]),
            spans: Vec::new(),
        },
    );
    let n = lab.neighbor_mut("r1", "10.0.0.2");
    n.export_policy = Some("OUT".into());
    n.remove_private_as = RemovePrivateAs::Plain;
    match transfer(&lab, &ibgp("192.0.2.9", &[65010])).0 {
        Offer::Unknown(u) => assert_eq!(u.reason, Reason::VendorRuleNotKnown, "{u}"),
        o => panic!("{o:?}"),
    }
}

#[test]
fn an_export_policy_that_sets_the_present_next_hop_keeps_it_on_an_ebgp_session() {
    use rsim_routing::bgp::NextHopSet;
    let mut lab = pair(65002);
    let mut c = Clause::new(10, true);
    c.sets
        .push(SetAction::NextHop(NextHopSet::Address(ip("10.9.9.9"))));
    lab.proc("r1").policy.policies.insert(
        "nh".to_string(),
        RoutePolicy {
            name: "nh".to_string(),
            body: PolicyBody::RouteMap(vec![c]),
            spans: Vec::new(),
        },
    );
    let p = ibgp("10.9.9.9", &[65010]);
    assert_eq!(sent(&transfer(&lab, &p).0).next_hop, Some(ip("10.0.0.1")));
    lab.neighbor_mut("r1", "10.0.0.2").export_policy = Some("nh".to_string());
    assert_eq!(sent(&transfer(&lab, &p).0).next_hop, Some(ip("10.9.9.9")));
}

#[test]
fn an_ebgp_export_keeps_the_tunnel_end_of_a_local_evpn_route_and_of_an_unchanged_next_hop() {
    use rsim_routing::bgp::{
        BgpProcess, LocalOrigin, NextHopSet, Offer, RouteDistinguisher, export,
    };
    let mut leaf = BgpProcess::new(
        "l1",
        "default",
        Some(Platform::Nxos),
        Asn(65001),
        v4("10.255.0.1"),
    );
    let mut n = neighbor("10.0.0.2", 65002, "10.0.0.1");
    n.activated.insert(rsim_routing::bgp::Family::EvpnIpPrefix);
    leaf.neighbors.insert(ip("10.0.0.2"), n.clone());
    let rd = RouteDistinguisher("10.255.0.1:3".parse().unwrap());
    let key = RouteKey::evpn_ip_prefix(rd, "198.51.100.0/24".parse().unwrap());
    let mut local = path(
        SessionKind::Local(LocalOrigin::Redistribute),
        "10.255.0.1",
        &[],
    );
    local.peer.address = None;
    local.next_hop = Some(ip("192.0.2.11"));
    let next_hop = |o: Offer| match o {
        Offer::Path(p) => p.next_hop,
        o => panic!("{o:?}"),
    };
    assert_eq!(
        next_hop(export(&leaf, &n, ip("10.0.0.1"), &key, &local)),
        Some(ip("192.0.2.11"))
    );
    let mut learned = ebgp("10.0.0.9", &[65009]);
    learned.next_hop = Some(ip("192.0.2.12"));
    assert_eq!(
        next_hop(export(&leaf, &n, ip("10.0.0.1"), &key, &learned)),
        Some(ip("10.0.0.1"))
    );
    let mut c = Clause::new(10, true);
    c.sets.push(SetAction::NextHop(NextHopSet::Unchanged));
    leaf.policy.policies.insert(
        "unchanged".to_string(),
        RoutePolicy {
            name: "unchanged".to_string(),
            body: PolicyBody::RouteMap(vec![c]),
            spans: Vec::new(),
        },
    );
    n.export_policy = Some("unchanged".to_string());
    assert_eq!(
        next_hop(export(&leaf, &n, ip("10.0.0.1"), &key, &learned)),
        Some(ip("192.0.2.12"))
    );
}

#[test]
fn a_full_mesh_picks_the_exit_with_the_lower_igp_cost() {
    let mut lab = Lab::default();
    for (d, rid) in [
        ("r1", "10.255.0.1"),
        ("r2", "10.255.0.2"),
        ("r3", "10.255.0.3"),
    ] {
        lab.router(d, Platform::Iosxe, 65001, rid);
    }
    lab.peer("r1", "10.1.2.1", "r2", "10.1.2.2");
    lab.peer("r1", "10.1.3.1", "r3", "10.1.3.3");
    lab.peer("r2", "10.2.3.2", "r3", "10.2.3.3");
    lab.seed("r2", "192.0.2.2", 64500, P, &[64500], None);
    lab.seed("r3", "192.0.2.3", 64500, P, &[64500], None);
    lab.cost("r1", "192.0.2.2", 10);
    lab.cost("r1", "192.0.2.3", 20);
    lab.cost("r2", "192.0.2.3", 15);
    lab.cost("r3", "192.0.2.2", 15);
    let r = lab.run();
    assert_eq!(
        r.groups[0].convergence,
        Convergence::Converged { note: None }
    );
    let b = best(&r, "r1", P).unwrap();
    assert_eq!(b.best.next_hop, Some(ip("192.0.2.2")));
    assert_eq!(b.best.igp_cost, 10);
    assert_eq!(
        best(&r, "r2", P).unwrap().best.next_hop,
        Some(ip("192.0.2.2"))
    );
    assert_eq!(
        best(&r, "r3", P).unwrap().best.next_hop,
        Some(ip("192.0.2.3"))
    );
    let inst = install_candidates(&r, &lab.input.processes);
    let c = &inst[&("r1".to_string(), "default".to_string())][0];
    assert_eq!(c.distance, 200);
    assert_eq!(c.route.kind, RouteKind::Learned(RouteProtocol::Bgp));
    assert_eq!(c.gateways, vec![ip("192.0.2.2")]);
}

fn dual_homed(maximum_paths: Option<u32>) -> Lab {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1")
        .options
        .maximum_paths_ebgp = maximum_paths;
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], None);
    lab.seed("r1", "192.0.2.5", 64500, P, &[64500], None);
    lab
}

#[test]
fn an_unread_losing_community_keeps_the_installed_gateway_across_builds() {
    use rsim_core::{FunctionId, InterfaceId};
    use rsim_functions::{Route, RouteNextHop};
    use rsim_routing::{Candidate, install};
    let mut lab = dual_homed(Some(1));
    let control = "198.51.100.0/24";
    lab.seed("r1", "192.0.2.5", 64500, control, &[64500], None);
    for seed in &mut lab.input.seeds {
        seed.received = false;
    }
    lab.input.seeds[0].path.weight = 100;
    let base = lab.run();
    let held = BaseBgp {
        input: &lab.input,
        igp: &lab.igp,
        result: &base,
    };
    let mut input = lab.input.clone();
    input.seeds[1].path.communities_known = false;
    for _ in 0..2 {
        let fresh = compute(&input, &lab.igp).unwrap();
        let reused = compute_on(&input, &lab.igp, &held).unwrap();
        assert_eq!(fresh, reused);
        for result in [&fresh, &reused] {
            assert_eq!(
                best(result, "r1", P).unwrap().best.next_hop,
                Some(ip("192.0.2.1"))
            );
            assert_eq!(state(result, "r1", control), state(&base, "r1", control));
            let mut rows = install_candidates(result, &input.processes)
                .remove(&("r1".into(), "default".into()))
                .unwrap();
            let link = RouteNextHop {
                interface: InterfaceId::new("e0"),
                gateway: None,
                next: FunctionId::new("sink/next"),
            };
            rows.push(Candidate::new(
                pfx("192.0.2.0/24"),
                0,
                Route::new(RouteKind::Connected, vec![link.clone()], vec![]),
            ));
            let fib = install(rows, false);
            let (prefix, group) = fib.lookup(ip("203.0.113.1")).unwrap();
            assert_eq!(prefix, pfx(P));
            assert_eq!(
                group.next_hops,
                [RouteNextHop {
                    gateway: Some(ip("192.0.2.1")),
                    ..link
                }]
            );
        }
        input.seeds.swap(0, 1);
    }
}

#[test]
fn a_selection_holds_its_best_path_once_and_2_prefixes_share_the_attributes() {
    const Q: &str = "198.51.100.0/24";
    let mut lab = dual_homed(Some(2));
    lab.seed("r1", "192.0.2.1", 64500, Q, &[64500], None);
    lab.seed("r1", "192.0.2.5", 64500, Q, &[64500], None);
    let r = lab.run();
    let (p, q) = (best(&r, "r1", P).unwrap(), best(&r, "r1", Q).unwrap());
    assert_eq!(p.others.len(), 1);
    assert_ne!(p.others[0].next_hop, p.best.next_hop);
    assert_eq!(p.multipath().next(), Some(&*p.best));
    let sel = |k: &str| match r.routes.route("r1", "default", &key(k)).unwrap() {
        std::borrow::Cow::Borrowed(RouteState::Selected(s)) => s,
        other => panic!("{other:?}"),
    };
    assert!(std::sync::Arc::ptr_eq(&sel(P).best.attr, &sel(Q).best.attr));
    assert!(std::sync::Arc::ptr_eq(
        &sel(P).others[0].attr,
        &sel(Q).best.attr
    ));
    assert_eq!(p.best.attr, q.best.attr);
    let names: Vec<(String, String, RouteKey)> = r
        .routes
        .iter()
        .map(|(at, _)| {
            (
                r.routes.device(at).unwrap().to_string(),
                r.routes.vrf(at).unwrap().to_string(),
                r.routes.key(at).unwrap(),
            )
        })
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted);
    assert_eq!(names.len(), 2);
}

#[test]
fn a_process_that_no_path_reaches_holds_no_variable_and_a_round_gives_no_event() {
    let mut lab = Lab::default();
    for (d, asn) in [("r0", 65000), ("r1", 65001), ("r8", 65008), ("r9", 65009)] {
        lab.router(
            d,
            Platform::Iosxe,
            asn,
            &format!("10.255.0.{}", asn - 65000),
        );
    }
    lab.peer("r0", "10.0.1.0", "r1", "10.0.1.1");
    lab.peer("r8", "10.0.8.8", "r9", "10.0.8.9");
    lab.originate("r0", P);
    let r = lab.run();
    let variables: usize = r.groups[0].parts.iter().map(|p| p.variables).sum();
    assert_eq!(variables, 2);
    assert_eq!(as_path_of(&r, "r1", P), Some(vec![65000]));
    assert!(state(&r, "r9", P).is_none());
    assert!(!r.events.iter().any(|e| matches!(e, Event::Round { .. })));
    let rounds = lab.run_with_rounds();
    assert!(
        rounds
            .events
            .iter()
            .any(|e| matches!(e, Event::Round { .. }))
    );
    assert_eq!(rounds.routes, r.routes);
    assert_eq!(rounds.groups, r.groups);
}

#[test]
fn a_dual_homed_ebgp_prefix_under_maximum_paths_converges_with_2_paths() {
    let lab = dual_homed(Some(2));
    let r = lab.run();
    assert_eq!(
        r.groups[0].convergence,
        Convergence::Converged {
            note: Some(Note {
                text: NOT_CHECKED,
                wheel: Vec::new(),
            })
        }
    );
    let b = best(&r, "r1", P).unwrap();
    assert_eq!(b.multipath().len(), 2);
    let inst = install_candidates(&r, &lab.input.processes);
    let c = &inst[&("r1".to_string(), "default".to_string())][0];
    assert_eq!(c.distance, 20);
    let gws: BTreeSet<_> = c.gateways.iter().copied().collect();
    assert_eq!(gws, BTreeSet::from([ip("192.0.2.1"), ip("192.0.2.5")]));
}

fn a_tie_with_one_installed_path_gives_one_outcome_for_each_tied_path() {
    let r = dual_homed(Some(1)).run();
    let Convergence::MultipleStableOutcomes { outcomes } = &r.groups[0].convergence else {
        panic!("{:?}", r.groups[0].convergence);
    };
    assert_eq!(outcomes.len(), 2);
}

fn observe(lab: &mut Lab, device: &str, next_hops: &[&str]) {
    lab.input.observed.push(Observed {
        device: device.to_string(),
        vrf: "default".to_string(),
        key: key(P),
        next_hops: next_hops.iter().map(|h| ip(h)).collect(),
        peers: BTreeSet::new(),
    });
}

#[test]
fn a_tie_with_a_collected_best_flag_of_1_tied_path_gives_that_path() {
    let mut lab = dual_homed(Some(1));
    observe(&mut lab, "r1", &["192.0.2.1", "192.0.2.5"]);
    lab.input.observed[0].peers.insert(ip("192.0.2.1"));
    let r = lab.run();
    assert_eq!(r.groups[0].convergence.kind(), ConvergenceKind::Converged);
    assert_eq!(
        best(&r, "r1", P).unwrap().best.next_hop,
        Some(ip("192.0.2.1"))
    );
    for peer in ["192.0.2.1", "192.0.2.5"] {
        lab.input.observed[0].peers = [ip(peer)].into();
        for _ in 0..2 {
            lab.input.seeds.reverse();
            let chosen = lab.run();
            assert!(chosen.groups[0].used_observed);
            let s = best(&chosen, "r1", P).unwrap();
            assert_eq!(s.best.peer.address, Some(ip(peer)));
            assert_eq!(s.best.next_hop, Some(ip(peer)));
        }
    }
}

#[test]
fn a_tie_with_a_collected_next_hop_of_1_tied_path_gives_that_path() {
    let mut lab = dual_homed(Some(1));
    observe(&mut lab, "r1", &["192.0.2.5"]);
    lab.router("r2", Platform::Iosxe, 65002, "10.255.0.2");
    lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
    let r = lab.run();
    assert_eq!(r.groups[0].convergence.kind(), ConvergenceKind::Converged);
    assert_eq!(
        best(&r, "r1", P).unwrap().best.next_hop,
        Some(ip("192.0.2.5"))
    );
    assert_eq!(as_path_of(&r, "r2", P), Some(vec![65001, 64500]));
    let at = r.routes.at("r1", "default", &key(P)).unwrap();
    assert_eq!(r.groups[0].parts[0].observed, BTreeSet::from([at]));
}

#[test]
fn a_tie_with_no_collected_next_hop_of_a_tied_path_keeps_each_outcome() {
    crate::cases::check!(
        a_tie_with_no_collected_next_hop_of_a_tied_path_keeps_each_outcome_case,
        a_tie_with_the_collected_next_hops_of_2_tied_paths_keeps_each_outcome,
    );
}

fn a_tie_with_no_collected_next_hop_of_a_tied_path_keeps_each_outcome_case() {
    let mut lab = dual_homed(Some(1));
    observe(&mut lab, "r1", &["198.51.100.9"]);
    let r = lab.run();
    assert_eq!(
        r.groups[0].convergence.kind(),
        ConvergenceKind::MultipleStableOutcomes
    );
    assert!(r.groups[0].parts[0].observed.is_empty());
}

fn a_tie_with_the_collected_next_hops_of_2_tied_paths_keeps_each_outcome() {
    let mut lab = dual_homed(Some(1));
    observe(&mut lab, "r1", &["192.0.2.1", "192.0.2.5"]);
    let r = lab.run();
    assert_eq!(
        r.groups[0].convergence.kind(),
        ConvergenceKind::MultipleStableOutcomes
    );
}

/// 2 seeds that tie and a third seed with a shorter AS path.
fn dual_homed_with_a_preferred_path() -> Lab {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500, 64510], None);
    lab.seed("r1", "192.0.2.5", 64500, P, &[64500, 64511], None);
    lab.seed("r1", "192.0.2.9", 64501, P, &[64501], None);
    lab
}

#[test]
fn a_fixed_point_that_the_collected_selection_confirms_gives_the_collected_state() {
    crate::cases::check!(
        a_fixed_point_that_the_collected_selection_confirms_gives_the_collected_state_case,
        a_fixed_point_that_the_collected_selection_does_not_mark_gives_no_collected_state,
    );
}

fn a_fixed_point_that_the_collected_selection_confirms_gives_the_collected_state_case() {
    let mut lab = dual_homed_with_a_preferred_path();
    observe(&mut lab, "r1", &[]);
    lab.input.observed[0].peers.insert(ip("192.0.2.9"));
    let r = lab.run();
    assert_eq!(r.groups[0].parts[0].method, Method::CollectedState);
    assert_eq!(
        r.groups[0].convergence,
        Convergence::Converged {
            note: Some(Note {
                text: OTHER_STATE,
                wheel: Vec::new(),
            })
        }
    );
    assert_eq!(
        best(&r, "r1", P).unwrap().best.next_hop,
        Some(ip("192.0.2.9"))
    );
}

fn a_fixed_point_that_the_collected_selection_does_not_mark_gives_no_collected_state() {
    let mut lab = dual_homed_with_a_preferred_path();
    observe(&mut lab, "r1", &[]);
    lab.input.observed[0].peers.insert(ip("192.0.2.1"));
    let r = lab.run();
    assert_ne!(r.groups[0].parts[0].method, Method::CollectedState);
}

#[test]
fn a_scenario_reuses_a_base_group_that_the_collected_selection_does_not_decide() {
    const Q: &str = "198.51.100.0/24";
    let mut lab = dual_homed(Some(1));
    observe(&mut lab, "r1", &["192.0.2.5"]);
    lab.seed("r1", "192.0.2.9", 64501, Q, &[64501], None);
    lab.input.observed.push(Observed {
        device: "r1".to_string(),
        vrf: "default".to_string(),
        key: key(Q),
        next_hops: BTreeSet::from([ip("192.0.2.9")]),
        peers: BTreeSet::new(),
    });
    let mut base = lab.run();
    let group = |r: &rsim_routing::bgp::BgpResult, p: &str| {
        r.groups
            .iter()
            .position(|g| g.keys.contains(&key(p)))
            .unwrap()
    };
    let (gp, gq) = (group(&base, P), group(&base, Q));
    assert!(base.groups[gp].used_observed);
    assert!(!base.groups[gq].used_observed);
    assert_eq!(
        base.groups[gq].convergence.kind(),
        ConvergenceKind::Converged
    );
    // A marker in the base result shows which groups the scenario reuses.
    base.groups[gp].rounds = 999;
    base.groups[gq].rounds = 999;

    let mut scenario = lab.input.clone();
    scenario.observed.clear();
    let r = compute_on(
        &scenario,
        &lab.igp,
        &BaseBgp {
            input: &lab.input,
            igp: &lab.igp,
            result: &base,
        },
    )
    .unwrap();
    assert_eq!(r.groups[group(&r, Q)].rounds, 999);
    assert_eq!(
        best(&r, "r1", Q).unwrap().best.next_hop,
        Some(ip("192.0.2.9"))
    );
    let p = &r.groups[group(&r, P)];
    assert_ne!(p.rounds, 999);
    assert_eq!(
        p.convergence.kind(),
        ConvergenceKind::MultipleStableOutcomes
    );
    let original = lab.run();
    let real = BaseBgp {
        input: &lab.input,
        igp: &lab.igp,
        result: &original,
    };
    assert_eq!(
        compute_on(&scenario, &lab.igp, &real).unwrap(),
        compute(&scenario, &lab.igp).unwrap()
    );
}

#[test]
fn a_collected_selection_that_decides_nothing_leaves_the_group_reusable() {
    // The MED pair of 2 neighbour ASes stops the uniqueness check, and the
    // collected selection marks a path that is not the best path.
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1")
        .options
        .compare_routerid = true;
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], Some(20));
    lab.seed("r1", "192.0.2.5", 64501, P, &[64501], Some(10));
    observe(&mut lab, "r1", &[]);
    lab.input.observed[0].peers.insert(ip("192.0.2.5"));
    let r = lab.run();
    assert_ne!(r.groups[0].parts[0].method, Method::CollectedState);
    assert_eq!(r.groups[0].convergence.kind(), ConvergenceKind::Converged);
    assert!(!r.groups[0].used_observed);
    assert_eq!(
        best(&r, "r1", P).unwrap().best.next_hop,
        Some(ip("192.0.2.1"))
    );
}

#[test]
fn a_med_pair_of_candidates_of_1_neighbour_as_gives_the_uniqueness_check() {
    crate::cases::check!(
        a_med_pair_of_candidates_of_1_neighbour_as_gives_the_uniqueness_check_case,
        a_med_pair_of_candidates_of_2_neighbour_ases_gives_no_uniqueness_check,
    );
}

fn a_med_pair_of_candidates_of_1_neighbour_as_gives_the_uniqueness_check_case() {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], Some(20));
    lab.seed("r1", "192.0.2.5", 64500, P, &[64500], Some(10));
    let r = lab.run();
    assert_eq!(r.groups[0].parts[0].method, Method::UniquenessCheck);
    assert_eq!(
        best(&r, "r1", P).unwrap().best.next_hop,
        Some(ip("192.0.2.5"))
    );
}

fn a_med_pair_of_candidates_of_2_neighbour_ases_gives_no_uniqueness_check() {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], Some(20));
    lab.seed("r1", "192.0.2.5", 64500, P, &[64500], Some(10));
    lab.seed("r1", "192.0.2.9", 64501, P, &[64501], None);
    let r = lab.run();
    assert_ne!(r.groups[0].parts[0].method, Method::UniquenessCheck);
}

#[test]
fn a_summary_only_aggregate_holds_its_contributors_back() {
    let mut lab = pair(65002);
    lab.originate("r1", "192.0.2.0/25");
    lab.originate("r1", "192.0.2.128/25");
    lab.proc("r1").aggregates.push(Aggregate {
        key: key("192.0.2.0/24"),
        summary_only: true,
        as_set: false,
        spans: Vec::new(),
    });
    let r = lab.run();
    assert_eq!(r.groups.len(), 1);
    assert_eq!(as_path_of(&r, "r2", "192.0.2.0/24"), Some(vec![65001]));
    assert!(state(&r, "r2", "192.0.2.0/25").is_none());
    assert!(best(&r, "r1", "192.0.2.0/25").is_some());
    let inst = install_candidates(&r, &lab.input.processes);
    let r1 = &inst[&("r1".to_string(), "default".to_string())];
    assert_eq!(r1.len(), 1);
    assert_eq!(r1[0].prefix, pfx("192.0.2.0/24"));
    assert_eq!(r1[0].route.kind, RouteKind::Null);
    assert_eq!(r1[0].distance, 200);
    assert!(best(&r, "r1", "192.0.2.128/25").is_some());
    assert_eq!(state(&r, "r2", "192.0.2.128/25"), None);
    assert!(r1[0].gateways.is_empty() && r1[0].route.next_hops().is_empty());
}

#[test]
fn an_as_set_aggregate_holds_the_ases_and_the_worst_origin_of_its_contributors() {
    let mut lab = pair(65002);
    lab.router("r0", Platform::Iosxe, 64500, "10.255.0.9");
    lab.peer("r0", "10.0.9.9", "r1", "10.0.9.1");
    lab.originate("r0", "192.0.2.0/25");
    lab.originate("r1", "192.0.2.128/25");
    lab.proc("r1").aggregates.push(Aggregate {
        key: key("192.0.2.0/24"),
        summary_only: false,
        as_set: true,
        spans: Vec::new(),
    });
    use rsim_routing::bgp::BgpOrigin::{Egp, Igp, Incomplete};
    for (remote, local, worst) in [
        (Igp, Igp, Igp),
        (Egp, Igp, Egp),
        (Egp, Incomplete, Incomplete),
    ] {
        for (router, origin) in [("r0", remote), ("r1", local)] {
            if origin == Igp {
                continue;
            }
            let process = lab.proc(router);
            let mut clause = Clause::new(10, true);
            clause.sets.push(SetAction::Origin(origin));
            process.policy.policies.insert(
                "ORIGIN".into(),
                RoutePolicy {
                    name: "ORIGIN".into(),
                    body: PolicyBody::RouteMap(vec![clause]),
                    spans: vec![],
                },
            );
            process.networks[0].policy = Some("ORIGIN".into());
        }
        let r = lab.run();
        let agg = best(&r, "r2", "192.0.2.0/24").unwrap();
        assert_eq!(agg.best.as_path.to_string(), "65001 {64500}");
        assert_eq!(agg.best.origin, worst);
        assert!(agg.best.scalars().origin.resolved());
        for (prefix, origin, path) in [
            ("192.0.2.0/25", remote, "65001 64500"),
            ("192.0.2.128/25", local, "65001"),
        ] {
            let contributor = best(&r, "r2", prefix).unwrap();
            assert_eq!(contributor.best.origin, origin);
            assert_eq!(contributor.best.as_path.to_string(), path);
        }
    }
}

#[test]
fn an_as_set_aggregate_keeps_the_common_leading_sequence_and_sets_the_other_ases() {
    use rsim_routing::bgp::{AsSegment, SegmentKind, aggregate_as_path};
    let text = |paths: &[AsPath]| {
        let refs: Vec<&AsPath> = paths.iter().collect();
        aggregate_as_path(&refs).to_string()
    };
    let a = AsPath::sequence(&[100, 200]);
    let b = AsPath::sequence(&[100, 300]);
    assert_eq!(text(&[a.clone(), b.clone()]), "100 {200,300}");
    assert_eq!(aggregate_as_path(&[&a, &b]).len(), 2);
    assert_eq!(text(std::slice::from_ref(&a)), "100 200");
    assert_eq!(
        text(&[a.clone(), AsPath::sequence(&[200, 100])]),
        "{100,200}"
    );
    assert_eq!(
        text(&[a.clone(), AsPath::sequence(&[100, 200, 300])]),
        "100 200 {300}"
    );
    assert_eq!(
        text(&[AsPath::sequence(&[64500]), AsPath::default()]),
        "{64500}"
    );
    let confed = AsPath::sequence(&[100, 200]).prepend_confed(Asn(65101));
    let mut with_set = AsPath::sequence(&[100]);
    with_set.segments.push(AsSegment {
        kind: SegmentKind::Set,
        asns: vec![Asn(400), Asn(100)],
    });
    assert_eq!(text(&[confed, with_set]), "[65101] 100 {200,400}");
}

#[test]
fn an_evpn_ip_prefix_route_carries_its_route_target_over_an_evpn_session_only() {
    let mut lab = pair(65002);
    lab.router("r3", Platform::Iosxe, 65003, "10.255.0.3");
    lab.peer("r1", "10.0.1.1", "r3", "10.0.1.3");
    for (d, n) in [("r1", "10.0.0.2"), ("r2", "10.0.0.1")] {
        lab.neighbor_mut(d, n)
            .activated
            .insert(Family::EvpnIpPrefix);
    }
    let rd = RouteDistinguisher("10.255.0.1:5".parse().unwrap());
    let rt: AdminValue = "65001:5".parse().unwrap();
    let k = RouteKey::evpn_ip_prefix(rd, pfx("198.51.100.0/24"));
    let mut c = Clause::new(10, true);
    c.sets.push(SetAction::RouteTargetAdd(vec![rt]));
    let r1 = lab.proc("r1");
    r1.policy.policies.insert(
        "rt".to_string(),
        RoutePolicy {
            name: "rt".to_string(),
            body: PolicyBody::RouteMap(vec![c]),
            spans: Vec::new(),
        },
    );
    r1.networks.push(Network {
        key: k,
        policy: Some("rt".to_string()),
        spans: Vec::new(),
    });
    lab.igp
        .routes
        .insert(("r1".to_string(), pfx("198.51.100.0/24")));
    let r = lab.run();
    let r2 = r.routes.route("r2", "default", &k);
    let Some(RouteState::Selected(s)) = r2.as_deref() else {
        panic!("{:?}", r.routes);
    };
    assert_eq!(s.best.route_targets().collect::<Vec<_>>(), vec![rt]);
    assert!(!r.routes.contains("r3", "default", &k));
    assert!(install_candidates(&r, &lab.input.processes).is_empty());
    lab.neighbor_mut("r1", "10.0.0.2").send_community_extended = false;
    let r = lab.run();
    let r2 = r.routes.route("r2", "default", &k);
    let Some(RouteState::Selected(s)) = r2.as_deref() else {
        panic!("{:?}", r.routes);
    };
    assert_eq!(s.best.route_targets().count(), 0);
}

#[test]
fn a_platform_with_no_profile_makes_its_routes_and_the_routes_after_it_unknown() {
    let mut lab = pair(65002);
    lab.proc("r1").platform = None;
    lab.originate("r1", P);
    let r = lab.run();
    for d in ["r1", "r2"] {
        let Some(RouteState::Unknown(u)) = state(&r, d, P) else {
            panic!("{d}: {:?}", state(&r, d, P));
        };
        assert_cause(&u, Reason::NoBgpProfile);
    }
    let inst = install_candidates(&r, &lab.input.processes);
    let c = &inst[&("r2".to_string(), "default".to_string())][0];
    assert_eq!(c.distance, 20);
    assert!(
        c.route
            .unknown_reason()
            .unwrap()
            .starts_with("convergence not determined: no bgp profile")
    );
}

#[test]
fn an_unhandled_import_term_makes_the_route_unknown_only_where_it_decides() {
    let mut lab = pair(65002);
    lab.originate("r1", P);
    lab.originate("r1", "198.51.100.0/24");
    let mut deny = Clause::new(10, false);
    deny.matches
        .push(MatchTerm::PrefixSet(rsim_routing::bgp::PrefixList::set(&[
            (pfx("198.51.100.0/24"), 24, 24),
        ])));
    let mut odd = Clause::new(20, true);
    odd.matches
        .push(MatchTerm::Unhandled("match rpki valid".to_string()));
    let r2 = lab.proc("r2");
    r2.policy.policies.insert(
        "in".to_string(),
        RoutePolicy {
            name: "in".to_string(),
            body: PolicyBody::RouteMap(vec![deny, odd]),
            spans: Vec::new(),
        },
    );
    lab.neighbor_mut("r2", "10.0.0.1").import_policy = Some("in".to_string());
    let r = lab.run();
    let Some(RouteState::Unknown(u)) = state(&r, "r2", P) else {
        panic!("{:?}", state(&r, "r2", P));
    };
    assert_cause(&u, Reason::PolicyClauseNotEvaluated);
    assert!(state(&r, "r2", "198.51.100.0/24").is_none());
    let g = r.groups.iter().find(|g| g.keys.contains(&key(P))).unwrap();
    assert!(
        matches!(
            &g.convergence,
            Convergence::Unknown { reason } if reason.reason == Reason::ConvergenceNotDetermined
        ),
        "{:?}",
        g.convergence
    );
    assert!(r.affected.contains(&key(P)));
}

#[test]
fn a_next_hop_that_does_not_resolve_gives_no_candidate_and_an_unknown_one_an_unknown_route() {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], None);
    lab.igp
        .unresolved
        .insert(("r1".to_string(), ip("192.0.2.1")));
    assert!(state(&lab.run(), "r1", P).is_none());
    lab.igp.unresolved.clear();
    lab.igp.unknown.insert(("r1".to_string(), ip("192.0.2.1")));
    let r = lab.run();
    let Some(RouteState::Unknown(u)) = state(&r, "r1", P) else {
        panic!("{:?}", state(&r, "r1", P));
    };
    assert_cause(&u, Reason::NextHopNotResolved);
    lab.igp.unknown.clear();
    assert_eq!(
        best(&lab.run(), "r1", P).unwrap().best.next_hop,
        Some(ip("192.0.2.1"))
    );
}

#[test]
fn each_round_of_a_chain_records_the_routes_that_it_changes() {
    let mut lab = Lab::default();
    for (i, d) in ["r0", "r1", "r2"].iter().enumerate() {
        lab.router(
            d,
            Platform::Iosxe,
            65000 + i as u32,
            &format!("10.255.0.{i}"),
        );
    }
    lab.peer("r0", "10.0.1.0", "r1", "10.0.1.1");
    lab.peer("r1", "10.1.2.1", "r2", "10.1.2.2");
    lab.originate("r0", P);
    let r = lab.run_with_rounds();
    let rounds: Vec<Vec<String>> = r
        .events
        .iter()
        .map(|e| match e {
            Event::Round { changed, .. } => changed
                .iter()
                .map(|&c| r.routes.device(c).unwrap().to_string())
                .collect(),
            Event::Search { .. } => panic!("no search: {e:?}"),
        })
        .collect();
    assert_eq!(rounds[..3], [vec!["r0"], vec!["r1"], vec!["r2"]]);
    assert!(rounds[3..].iter().all(|r| r.is_empty()));
    assert_eq!(as_path_of(&r, "r2", P), Some(vec![65001, 65000]));
    assert!(rounds.len() >= 4 && rounds.last().unwrap().is_empty());
    assert_eq!(rounds.len(), r.groups[0].rounds);
}

#[test]
fn a_session_to_a_process_that_the_input_does_not_hold_is_an_input_error() {
    use rsim_routing::bgp::InputError;
    pair(65002).run();
    let mut lab = pair(65002);
    lab.input.sessions.push(Session {
        a: end("r1", "10.0.0.2"),
        b: end("r9", "10.0.0.1"),
    });
    assert_eq!(
        compute(&lab.input, &lab.igp).unwrap_err(),
        InputError::MissingProcess {
            device: "r9".into(),
            vrf: "default".into()
        }
    );
    let mut lab = pair(65002);
    lab.input.sessions[0].a.neighbor = ip("10.0.0.99");
    assert_eq!(
        compute(&lab.input, &lab.igp).unwrap_err(),
        InputError::MissingNeighbor {
            device: "r1".into(),
            vrf: "default".into(),
            neighbor: ip("10.0.0.99")
        }
    );
}

fn an_export_from_a_process_with_no_profile_is_unknown() {
    let lab = pair(65002);
    let mut r1 = lab.get("r1").clone();
    r1.platform = None;
    let n = &r1.neighbors[&ip("10.0.0.2")];
    let out = export(&r1, n, ip("10.0.0.1"), &key(P), &ibgp("10.9.9.9", &[1]));
    assert!(matches!(out, Offer::Unknown(u) if u.reason == Reason::NoBgpProfile));
}

fn transfer_back(lab: &Lab, path: &rsim_routing::bgp::BgpPath) -> (Offer, Offer) {
    let s = Session {
        a: end("r2", "10.0.0.1"),
        b: end("r1", "10.0.0.2"),
    };
    SessionStage {
        sender: lab.get("r2"),
        receiver: lab.get("r1"),
        session: &s,
    }
    .run(&(key(P), path.clone()))
}

/// The pair with the `local-as` 64999 at r1 towards r2.
fn local_as(no_prepend: bool, replace_as: bool) -> Lab {
    let mut lab = pair(65002);
    lab.neighbor_mut("r1", "10.0.0.2").local_as = Some(rsim_routing::bgp::LocalAs {
        asn: Asn(64999),
        no_prepend,
        replace_as,
        dual_as: false,
    });
    lab.neighbor_mut("r2", "10.0.0.1").remote_as = Asn(64999);
    lab
}

#[test]
fn a_local_as_is_prepended_before_the_as_of_the_process_unless_replace_as() {
    let p = ibgp("10.9.9.9", &[65010]);
    let out = transfer(&local_as(false, false), &p).0;
    assert_eq!(sent(&out).as_path, AsPath::sequence(&[64999, 65001, 65010]));
    let out = transfer(&local_as(false, true), &p).0;
    assert_eq!(sent(&out).as_path, AsPath::sequence(&[64999, 65010]));
}

#[test]
fn a_received_path_gets_the_local_as_unless_no_prepend_and_a_path_with_it_is_rejected() {
    let p = ibgp("10.9.9.9", &[65020]);
    let got = transfer_back(&local_as(false, false), &p).1;
    assert_eq!(sent(&got).as_path, AsPath::sequence(&[64999, 65002, 65020]));
    assert_eq!(sent(&got).peer.asn, Asn(65002));
    let got = transfer_back(&local_as(true, false), &p).1;
    assert_eq!(sent(&got).as_path, AsPath::sequence(&[65002, 65020]));
    let looped = ibgp("10.9.9.9", &[65020, 64999]);
    assert_eq!(
        transfer_back(&local_as(false, false), &looped).1,
        Offer::None
    );
}

#[test]
fn a_key_that_holds_a_session_address_stays_in_its_own_prefix_group() {
    let mut lab = pair(65002);
    lab.originate("r1", P);
    lab.originate("r1", "198.51.100.0/24");
    let check = |r: &rsim_routing::bgp::BgpResult, ps: &[&str]| {
        assert_eq!(r.groups.len(), ps.len());
        assert_eq!(
            r.groups
                .iter()
                .flat_map(|g| g.keys.iter().copied())
                .collect::<BTreeSet<_>>(),
            ps.iter().map(|p| key(p)).collect()
        );
        for p in ps {
            assert_eq!(as_path_of(r, "r1", p), Some(vec![]));
            assert_eq!(as_path_of(r, "r2", p), Some(vec![65001]));
        }
    };
    check(&lab.run(), &[P, "198.51.100.0/24"]);
    lab.originate("r1", "10.0.0.0/24");
    let r = lab.run();
    assert_eq!(r.groups.len(), 3);
    assert!(r.groups.iter().all(|g| g.keys.len() == 1));
    check(&r, &[P, "198.51.100.0/24", "10.0.0.0/24"]);
}

#[test]
fn a_sole_seed_with_attributes_not_collected_propagates_and_a_contested_one_is_unknown() {
    let mut lab = pair(65002);
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], None);
    lab.input.seeds[0].path.attributes_collected = false;
    let r = lab.run();
    assert!(!best(&r, "r2", P).unwrap().best.attributes_collected);
    lab.seed("r1", "192.0.2.5", 64501, P, &[64501], None);
    let r = lab.run();
    let Some(RouteState::Unknown(u)) = state(&r, "r1", P) else {
        panic!("{:?}", state(&r, "r1", P));
    };
    assert_cause(&u, Reason::PathAttributesNotCollected);
}

#[test]
fn an_accepted_seed_skips_the_import_policy_and_a_received_seed_runs_it() {
    let mut lab = pair(65002);
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], None);
    lab.proc("r1").policy.policies.insert(
        "deny".to_string(),
        RoutePolicy {
            name: "deny".to_string(),
            body: PolicyBody::RouteMap(Vec::new()),
            spans: Vec::new(),
        },
    );
    lab.neighbor_mut("r1", "192.0.2.1").import_policy = Some("deny".to_string());
    assert!(state(&lab.run(), "r1", P).is_none());
    lab.input.seeds[0].received = false;
    let r = lab.run();
    let b = best(&r, "r1", P).unwrap();
    assert_eq!(b.best.peer.address, Some(ip("192.0.2.1")));
    assert_eq!(b.best.peer.kind, SessionKind::Ebgp);
}

#[test]
fn two_outside_ibgp_seeds_that_tie_to_the_router_id_step_need_their_router_ids() {
    let run = |ids: [Option<&str>; 2]| {
        let mut lab = Lab::default();
        lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
        lab.seed("r1", "192.0.2.1", 65001, P, &[64500], None);
        lab.seed("r1", "192.0.2.5", 65001, P, &[64500], None);
        for (s, id) in lab.input.seeds.iter_mut().zip(ids) {
            s.path.peer.router_id = id.map(v4);
        }
        lab.run()
    };
    let r = run([None, None]);
    let Some(RouteState::Unknown(u)) = state(&r, "r1", P) else {
        panic!("{:?}", state(&r, "r1", P));
    };
    assert_cause(&u, Reason::RouterIdNotKnown);
    let r = run([Some("198.51.100.9"), Some("198.51.100.2")]);
    assert_eq!(
        best(&r, "r1", P).unwrap().best.next_hop,
        Some(ip("192.0.2.5"))
    );
}

#[test]
fn the_path_of_a_network_has_the_med_0_on_frr_and_the_igp_metric_on_the_cisco_platforms() {
    use rsim_routing::bgp::{Network, NetworkRoute, network_offer};
    let n = Network {
        key: key(P),
        policy: None,
        spans: Vec::new(),
    };
    let route = NetworkRoute::Present { metric: Some(20) };
    for (platform, med) in [
        (Platform::FrrTraditional, Some(0)),
        (Platform::Iosxe, Some(20)),
        (Platform::Iosxr, Some(20)),
        (Platform::Nxos, Some(20)),
    ] {
        let mut lab = Lab::default();
        lab.router("r1", platform, 65001, "10.255.0.1");
        match network_offer(lab.get("r1"), &n, route) {
            Offer::Path(p) => assert_eq!(p.med, med, "{platform:?}"),
            o => panic!("{o:?}"),
        }
    }
    // A route whose IGP metric is not known gives an unknown MED on IOS-XE.
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    let out = network_offer(lab.get("r1"), &n, NetworkRoute::Present { metric: None });
    assert!(
        matches!(&out,Offer::Unknown(u) if u.reason==Reason::OriginationNotKnown && u.details.iter().any(|d| d.contains(P))),
        "{out:?}"
    );
}

#[test]
fn a_network_with_no_import_check_is_originated_with_no_route_of_its_prefix() {
    use rsim_routing::bgp::{Network, NetworkRoute, network_offer};
    let mut lab = Lab::default();
    lab.router("r1", Platform::FrrTraditional, 65001, "10.255.0.1");
    let n = Network {
        key: key(P),
        policy: None,
        spans: Vec::new(),
    };
    for (check, originated) in [(Some(false), true), (Some(true), false), (None, false)] {
        lab.proc("r1").options.network_import_check = check;
        let out = network_offer(lab.get("r1"), &n, NetworkRoute::Absent);
        if originated {
            assert!(matches!(
                sent(&out).peer.kind,
                SessionKind::Local(rsim_routing::bgp::LocalOrigin::Network)
            ));
            assert!(sent(&out).as_path.segments.is_empty());
        } else {
            assert_eq!(out, Offer::None);
        }
        assert_eq!(
            matches!(out, Offer::Path(_)),
            originated,
            "{check:?}: {out:?}"
        );
        assert!(matches!(
            network_offer(lab.get("r1"), &n, NetworkRoute::Present { metric: Some(0) }),
            Offer::Path(_)
        ));
    }
    lab.proc("r1").options.network_import_check = Some(false);
    lab.proc("r1").networks.push(n);
    let r = lab.run();
    assert!(best(&r, "r1", P).is_some());
}

/// Asserts that `u` is an unknown convergence whose details hold an
/// unknown route with the reason `cause`.
fn assert_cause(u: &rsim_routing::bgp::Unknown, cause: Reason) {
    assert_eq!(u.reason, Reason::ConvergenceNotDetermined, "{u}");
    assert!(u.details.iter().any(|d| d.starts_with(cause.text())), "{u}");
}

#[test]
fn unknown_best_path_respects_shutdown_and_address_families() {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.router("r2", Platform::Iosxe, 65002, "10.255.0.2");
    lab.router("r3", Platform::Iosxe, 65003, "10.255.0.3");
    lab.peer("r1", "10.0.12.1", "r2", "10.0.12.2");
    lab.peer("r1", "10.0.13.1", "r3", "10.0.13.3");
    lab.neighbor_mut("r1", "10.0.12.2").shutdown = true;
    let n3 = lab.neighbor_mut("r1", "10.0.13.3");
    n3.activated.remove(&Family::Ipv4Unicast);
    n3.deactivated.insert(Family::Ipv4Unicast);
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], None);
    lab.seed("r1", "192.0.2.2", 64501, P, &[64501], None);
    lab.input.seeds[0].path.attributes_collected = false;
    let r = lab.run();
    assert!(matches!(state(&r, "r1", P), Some(RouteState::Unknown(_))));
    assert!(state(&r, "r2", P).is_none());
    assert!(state(&r, "r3", P).is_none());
    let Some(RouteState::Unknown(u)) = state(&r, "r1", P) else {
        unreachable!()
    };
    assert_cause(&u, Reason::PathAttributesNotCollected);
    for endpoint in ["r2", "r3"] {
        let mut open = lab.clone();
        let other = if endpoint == "r2" {
            open.neighbor_mut("r1", "10.0.12.2").shutdown = false;
            "r3"
        } else {
            let neighbor = open.neighbor_mut("r1", "10.0.13.3");
            neighbor.deactivated.clear();
            neighbor.activated.insert(Family::Ipv4Unicast);
            "r2"
        };
        let result = open.run();
        assert_eq!(state(&result, other, P), None);
        let Some(RouteState::Unknown(cause)) = state(&result, endpoint, P) else {
            panic!("{endpoint}: {result:?}")
        };
        assert_cause(&cause, Reason::PathAttributesNotCollected);
    }
}

#[test]
fn external_evpn_seed_imports_into_vrf_and_shared_rd_works_across_disconnected_islands() {
    use rsim_routing::bgp::{BgpPath, BgpProcess, LocalOrigin, Peer, Seed};
    let rd = RouteDistinguisher("10.0.0.1:100".parse().unwrap());
    let rt: AdminValue = "65100:100".parse().unwrap();

    let mut lab = Lab::default();
    lab.router("l1", Platform::Nxos, 65100, "10.0.0.1");
    let mut n = bgp_common::neighbor("10.0.0.99", 65100, "10.0.0.1");
    n.activated = [Family::EvpnIpPrefix].into();
    lab.proc("l1").neighbors.insert(ip("10.0.0.99"), n);
    let mut vrf = BgpProcess::new("l1", "A", Some(Platform::Nxos), Asn(65100), v4("10.0.0.1"));
    vrf.targets.rd = Some(RouteDistinguisher("10.0.0.1:200".parse().unwrap()));
    vrf.targets.evpn_import = [rt].into();
    vrf.targets.evpn_next_hop = Some(ip("192.0.2.1"));
    lab.input.processes.push(vrf);

    let mut path = BgpPath::new(
        Peer {
            address: Some(ip("10.0.0.99")),
            router_id: Some(v4("10.0.0.99")),
            asn: Asn(65100),
            kind: SessionKind::Ibgp,
        },
        Some(ip("192.0.2.99")),
        AsPath::default(),
    );
    path.ext_communities.insert(ExtCommunity::RouteTarget(rt));
    lab.input.seeds.push(Seed {
        device: "l1".into(),
        vrf: "default".into(),
        neighbor: ip("10.0.0.99"),
        key: RouteKey::evpn_ip_prefix(rd, pfx(P)),
        path,
        received: false,
    });
    let r = lab.run();
    assert!(matches!(
        r.routes.route("l1", "A", &key(P)).as_deref(),
        Some(RouteState::Selected(_))
    ));

    let mut islands = Lab::default();
    for (d1, d2, ip1, ip2) in [
        ("a1", "a2", "10.1.0.1", "10.1.0.2"),
        ("b1", "b2", "10.2.0.1", "10.2.0.2"),
    ] {
        islands.router(d1, Platform::Nxos, 65100, ip1);
        islands.router(d2, Platform::Nxos, 65100, ip2);
        islands.peer(d1, ip1, d2, ip2);
        islands.neighbor_mut(d1, ip2).activated = [Family::EvpnIpPrefix].into();
        islands.neighbor_mut(d2, ip1).activated = [Family::EvpnIpPrefix].into();
        let mut v1 = BgpProcess::new(d1, "A", Some(Platform::Nxos), Asn(65100), v4(ip1));
        v1.options.network_import_check = Some(false);
        v1.targets.rd = Some(rd);
        v1.targets.evpn_export = [rt].into();
        v1.targets.advertise_evpn = true;
        v1.targets.evpn_next_hop = Some(ip(ip1));
        v1.networks.push(Network {
            key: key(P),
            policy: None,
            spans: Vec::new(),
        });
        let mut v2 = BgpProcess::new(d2, "A", Some(Platform::Nxos), Asn(65100), v4(ip2));
        v2.targets.rd = Some(RouteDistinguisher(format!("{ip2}:100").parse().unwrap()));
        v2.targets.evpn_import = [rt].into();
        v2.targets.evpn_next_hop = Some(ip(ip2));
        islands.input.processes.extend([v1, v2]);
    }
    let res = islands.run();
    for d in ["a2", "b2"] {
        assert!(
            matches!(
                res.routes.route(d, "A", &key(P)).as_deref(),
                Some(RouteState::Selected(_))
            ),
            "{d} did not import shared-RD EVPN route"
        );
    }
    let _ = LocalOrigin::Network;
    let check = |r: &rsim_routing::bgp::BgpResult, d: &str, hop: &str| {
        let state = r.routes.route(d, "A", &key(P)).unwrap();
        assert!(
            matches!(state.as_ref(),RouteState::Selected(s) if s.best.next_hop==Some(ip(hop))),
            "{d}: {state:?}"
        );
    };
    check(&res, "a2", "10.1.0.1");
    check(&res, "b2", "10.2.0.1");
    islands
        .input
        .processes
        .iter_mut()
        .find(|p| p.device == "a1" && p.vrf == "A")
        .unwrap()
        .networks
        .clear();
    let withdrawn = islands.run();
    assert!(!withdrawn.routes.contains("a2", "A", &key(P)));
    check(&withdrawn, "b2", "10.2.0.1");
}

#[test]
fn the_plain_remove_private_as_follows_the_rule_and_the_order_of_each_platform() {
    crate::cases::check!(
        the_plain_remove_private_as_follows_the_rule_and_the_order_of_each_platform_case,
        the_order_of_remove_private_as_and_the_export_policy_is_not_known_on_iosxr_and_iosxe,
    );
}

fn the_plain_remove_private_as_follows_the_rule_and_the_order_of_each_platform_case() {
    use rsim_routing::bgp::Reason;
    let lab_of = |platform: Platform, prepend: bool| {
        let mut lab = Lab::default();
        lab.router("r1", platform, 65001, "10.255.0.1");
        lab.router("r2", Platform::Iosxe, 65002, "10.255.0.2");
        lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
        let mut c = Clause::new(10, true);
        if prepend {
            c.sets.push(SetAction::AsPathPrepend(vec![Asn(65020)]));
        }
        lab.proc("r1").policy.policies.insert(
            "OUT".into(),
            RoutePolicy {
                name: "OUT".into(),
                body: PolicyBody::RouteMap(vec![c]),
                spans: Vec::new(),
            },
        );
        lab.neighbor_mut("r1", "10.0.0.2").export_policy = Some("OUT".into());
        lab.neighbor_mut("r1", "10.0.0.2").remove_private_as = RemovePrivateAs::Plain;
        lab
    };
    let sent_path = |lab: &Lab, asns: &[u32]| match transfer(lab, &ibgp("10.9.9.9", asns)).0 {
        Offer::Path(p) => Ok(p.as_path.clone()),
        Offer::Unknown(u) => Err(u.reason),
        o => panic!("{o:?}"),
    };
    let seq = |a: &[u32]| Ok(AsPath::sequence(a));
    let frr = lab_of(Platform::FrrDatacenter, false);
    assert_eq!(sent_path(&frr, &[65010, 65002]), seq(&[65001, 65002]));
    assert_eq!(
        sent_path(&frr, &[65010, 64500]),
        seq(&[65001, 65010, 64500])
    );
    let nxos = lab_of(Platform::Nxos, false);
    assert_eq!(sent_path(&nxos, &[65010, 65011]), seq(&[65001]));
    assert_eq!(
        sent_path(&nxos, &[65010, 65002]),
        seq(&[65001, 65010, 65002])
    );
    // IOS-XR and IOS-XE remove the AS numbers of a path where each AS is
    // private and the AS of the peer is not in the path. Each other path
    // with a private AS is not known.
    let unknown: Result<AsPath, Reason> = Err(Reason::VendorRuleNotKnown);
    for platform in [Platform::Iosxr, Platform::Iosxe] {
        let lab = lab_of(platform, false);
        assert_eq!(sent_path(&lab, &[65010, 65011]), seq(&[65001]));
        assert_eq!(sent_path(&lab, &[65010, 64500]), unknown);
        assert_eq!(sent_path(&lab, &[65010, 65002]), unknown);
        assert_eq!(sent_path(&lab, &[64500]), seq(&[65001, 64500]));
    }
    // An export policy that prepends a private AS: NX-OS removes before
    // the policy, and FRR after it. The order of IOS-XR and IOS-XE is not
    // known.
    let nxos = lab_of(Platform::Nxos, true);
    assert_eq!(sent_path(&nxos, &[65010]), seq(&[65001, 65020]));
    let frr = lab_of(Platform::FrrDatacenter, true);
    assert_eq!(sent_path(&frr, &[65010]), seq(&[65001]));
    let xr = lab_of(Platform::Iosxr, true);
    assert_eq!(sent_path(&xr, &[65010]), unknown);
    assert_eq!(sent_path(&xr, &[64500]), unknown);
    let xe = lab_of(Platform::Iosxe, true);
    assert_eq!(sent_path(&xe, &[65010]), unknown);
}

#[test]
fn an_iosxe_export_policy_that_matches_the_as_path_runs_remove_private_as_in_both_orders() {
    use rsim_routing::bgp::Reason;
    let lab_of = |platform: Platform| {
        let mut lab = Lab::default();
        lab.router("r1", platform, 65001, "10.255.0.1");
        lab.router("r2", Platform::Iosxe, 65002, "10.255.0.2");
        lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
        let p = lab.proc("r1");
        p.policy.as_path_lists.insert(
            "PRIVATE".to_string(),
            AsPathList::new(vec![AsPathLine::regex(1, true, "_65010_")]),
        );
        let mut c = Clause::new(10, true);
        c.matches
            .push(MatchTerm::AsPathList(vec!["PRIVATE".to_string()]));
        p.policy.policies.insert(
            "OUT".into(),
            RoutePolicy {
                name: "OUT".into(),
                body: PolicyBody::RouteMap(vec![c]),
                spans: Vec::new(),
            },
        );
        lab.neighbor_mut("r1", "10.0.0.2").export_policy = Some("OUT".into());
        lab.neighbor_mut("r1", "10.0.0.2").remove_private_as = RemovePrivateAs::Plain;
        lab
    };
    let sent = |lab: &Lab, asns: &[u32]| match transfer(lab, &ibgp("10.9.9.9", asns)).0 {
        Offer::Path(p) => Ok(Some(p.as_path.clone())),
        Offer::None => Ok(None),
        Offer::Unknown(u) => Err(u.reason),
    };
    let xe = lab_of(Platform::Iosxe);
    // The removal before the match denies the path, and after it permits
    // the path.
    assert_eq!(sent(&xe, &[65010, 65011]), Err(Reason::VendorRuleNotKnown));
    // A path with a public and a private AS is not known.
    assert_eq!(sent(&xe, &[65010, 64500]), Err(Reason::VendorRuleNotKnown));
    assert_eq!(sent(&xe, &[65011]), Ok(None));
    // NX-OS removes before the policy.
    let nxos = lab_of(Platform::Nxos);
    assert_eq!(sent(&nxos, &[65010, 65011]), Ok(None));
}

#[test]
fn remove_private_as_all_and_replace_as_of_nxos_act_before_the_export_policy() {
    use rsim_routing::bgp::Reason;
    let lab_of = |asn: u32, mode: RemovePrivateAs, prepend: bool| {
        let mut lab = Lab::default();
        lab.router("r1", Platform::Nxos, asn, "10.255.0.1");
        lab.router("r2", Platform::Iosxe, 65002, "10.255.0.2");
        lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
        let mut c = Clause::new(10, true);
        if prepend {
            c.sets.push(SetAction::AsPathPrepend(vec![Asn(65020)]));
        }
        lab.proc("r1").policy.policies.insert(
            "OUT".into(),
            RoutePolicy {
                name: "OUT".into(),
                body: PolicyBody::RouteMap(vec![c]),
                spans: Vec::new(),
            },
        );
        let n = lab.neighbor_mut("r1", "10.0.0.2");
        n.export_policy = Some("OUT".into());
        n.remove_private_as = mode;
        lab
    };
    let sent_path = |lab: &Lab, asns: &[u32]| match transfer(lab, &ibgp("10.9.9.9", asns)).0 {
        Offer::Path(p) => Ok(p.as_path.clone()),
        Offer::Unknown(u) => Err(u.reason),
        o => panic!("{o:?}"),
    };
    let seq = |a: &[u32]| Ok(AsPath::sequence(a));
    let all = lab_of(64496, RemovePrivateAs::All, false);
    assert_eq!(
        sent_path(&all, &[65010, 64500, 65011]),
        seq(&[64496, 64500])
    );
    assert_eq!(sent_path(&all, &[65010, 65002]), seq(&[64496]));
    let replace = lab_of(64496, RemovePrivateAs::ReplaceAs, false);
    assert_eq!(
        sent_path(&replace, &[65010, 64500]),
        seq(&[64496, 64496, 64500])
    );
    // The removal runs before the export policy, so a prepended private AS
    // stays.
    let all = lab_of(64496, RemovePrivateAs::All, true);
    assert_eq!(sent_path(&all, &[65010]), seq(&[64496, 65020]));
    // A private local AS gives no known result for a path with a private
    // AS.
    let private = lab_of(65001, RemovePrivateAs::All, false);
    assert_eq!(
        sent_path(&private, &[65010, 64500]),
        Err(Reason::VendorRuleNotKnown)
    );
    assert_eq!(sent_path(&private, &[64500]), seq(&[65001, 64500]));
}

#[test]
fn a_graceful_shutdown_path_of_nxos_ranks_below_each_other_path_unless_not_aware() {
    let lab_of = |aware: Option<bool>| {
        let mut lab = Lab::default();
        lab.router("r1", Platform::Nxos, 65001, "10.255.0.1")
            .options
            .graceful_shutdown_aware = aware;
        lab.seed("r1", "192.0.2.1", 64500, P, &[64500], None);
        lab.seed("r1", "192.0.2.5", 64501, P, &[64501, 64510], None);
        lab.input.seeds[0]
            .path
            .communities
            .insert(Community::GRACEFUL_SHUTDOWN);
        lab
    };
    let r = lab_of(None).run();
    let sel = best(&r, "r1", P).unwrap();
    assert_eq!(sel.best.next_hop, Some(ip("192.0.2.5")));
    let r = lab_of(Some(false)).run();
    let sel = best(&r, "r1", P).unwrap();
    assert_eq!(sel.best.next_hop, Some(ip("192.0.2.1")));
    assert_eq!(sel.best.local_pref, None);
}

#[test]
fn a_sender_in_graceful_shutdown_sends_the_community_by_the_rule_of_its_platform() {
    crate::cases::check!(
        a_sender_in_graceful_shutdown_sends_the_community_by_the_rule_of_its_platform_case,
        an_iosxe_sender_in_graceful_shutdown_with_no_send_community_is_not_known,
        the_path_that_a_cisco_sender_in_graceful_shutdown_sends_follows_its_platform,
    );
}

fn a_sender_in_graceful_shutdown_sends_the_community_by_the_rule_of_its_platform_case() {
    let tagged = |sender: Platform, r2_as: u32, send_community: bool| {
        let mut lab = Lab::default();
        lab.router("r1", sender, 65001, "10.255.0.1");
        lab.router("r2", Platform::Iosxe, r2_as, "10.255.0.2");
        lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
        let c = Clause::new(10, true);
        lab.proc("r1").policy.policies.insert(
            "OUT".into(),
            RoutePolicy {
                name: "OUT".into(),
                body: PolicyBody::RouteMap(vec![c]),
                spans: Vec::new(),
            },
        );
        let n = lab.neighbor_mut("r1", "10.0.0.2");
        n.export_policy = Some("OUT".into());
        n.graceful_shutdown = true;
        n.send_community = send_community;
        match transfer(&lab, &ebgp("10.9.9.9", &[64500])).0 {
            Offer::Path(p) => Ok(p.communities.contains(&Community::GRACEFUL_SHUTDOWN)),
            Offer::Unknown(u) => Err(u.reason),
            o => panic!("{o:?}"),
        }
    };
    assert_eq!(tagged(Platform::Nxos, 65002, false), Ok(false));
    assert_eq!(tagged(Platform::Nxos, 65002, true), Ok(true));
    // IOS-XR states no default local preference and AS path prepend.
    assert_eq!(
        tagged(Platform::Iosxr, 65002, true),
        Err(Reason::VendorRuleNotKnown)
    );
    assert_eq!(
        tagged(Platform::Iosxr, 65001, true),
        Err(Reason::VendorRuleNotKnown)
    );
    assert_eq!(tagged(Platform::Iosxe, 65002, true), Ok(true));
    assert_eq!(tagged(Platform::FrrDatacenter, 65002, true), Ok(true));
}

#[test]
fn an_frr_sender_in_graceful_shutdown_lowers_the_local_preference_to_an_ibgp_peer_and_tags_an_ebgp_path()
 {
    let sent_by = |r2_as: u32| {
        let mut lab = Lab::default();
        lab.router("r1", Platform::FrrDatacenter, 64496, "192.0.2.1");
        lab.router("r2", Platform::Iosxe, r2_as, "192.0.2.2");
        lab.peer("r1", "198.51.100.1", "r2", "198.51.100.2");
        lab.neighbor_mut("r1", "198.51.100.2").graceful_shutdown = true;
        let p = ebgp("203.0.113.9", &[64511]);
        let o = transfer_between(&lab, &p, "198.51.100.2", "198.51.100.1").0;
        let s = sent(&o);
        (
            s.local_pref,
            s.communities.contains(&Community::GRACEFUL_SHUTDOWN),
        )
    };
    assert_eq!(sent_by(64496), (Some(0), false));
    assert_eq!(sent_by(64497), (None, true));
}

fn the_path_that_a_cisco_sender_in_graceful_shutdown_sends_follows_its_platform() {
    let sent_by = |sender: Platform, r2_as: u32| {
        let mut lab = Lab::default();
        lab.router("r1", sender, 64496, "192.0.2.1");
        lab.router("r2", Platform::Iosxe, r2_as, "192.0.2.2");
        lab.peer("r1", "198.51.100.1", "r2", "198.51.100.2");
        lab.proc("r1").policy.policies.insert(
            "OUT".into(),
            RoutePolicy {
                name: "OUT".into(),
                body: PolicyBody::RouteMap(vec![Clause::new(10, true)]),
                spans: Vec::new(),
            },
        );
        let n = lab.neighbor_mut("r1", "198.51.100.2");
        n.export_policy = Some("OUT".into());
        n.graceful_shutdown = true;
        let p = ebgp("203.0.113.9", &[64511]);
        match transfer_between(&lab, &p, "198.51.100.2", "198.51.100.1").0 {
            Offer::Path(p) => Ok((
                p.local_pref,
                p.communities.contains(&Community::GRACEFUL_SHUTDOWN),
            )),
            Offer::Unknown(u) => Err(u.reason),
            o => panic!("{sender:?} {r2_as}: {o:?}"),
        }
    };
    for sender in [Platform::Nxos, Platform::Iosxe, Platform::Iosxr] {
        assert_eq!(
            sent_by(sender, 64496),
            Err(Reason::VendorRuleNotKnown),
            "{sender:?}"
        );
    }
    assert_eq!(sent_by(Platform::Nxos, 64497), Ok((None, true)));
    assert_eq!(sent_by(Platform::Iosxe, 64497), Ok((None, true)));
    assert_eq!(
        sent_by(Platform::Iosxr, 64497),
        Err(Reason::VendorRuleNotKnown)
    );
}

#[test]
fn the_receiver_of_the_graceful_shutdown_community_follows_its_platform() {
    let accepted = |receiver: Platform, r2_as: u32| {
        let mut lab = Lab::default();
        lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
        lab.router("r2", receiver, r2_as, "10.255.0.2");
        lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
        lab.neighbor_mut("r1", "10.0.0.2").send_community = true;
        let mut p = ebgp("10.9.9.9", &[64500]);
        p.communities.insert(Community::GRACEFUL_SHUTDOWN);
        match transfer(&lab, &p).1 {
            Offer::Path(p) => Ok(p.local_pref),
            Offer::Unknown(u) => Err(u.reason),
            o => panic!("{o:?}"),
        }
    };
    assert_eq!(accepted(Platform::FrrDatacenter, 65002), Ok(Some(0)));
    assert_eq!(accepted(Platform::Iosxe, 65002), Ok(None));
    assert_eq!(accepted(Platform::Nxos, 65002), Ok(None));
    // FRR keeps the local preference of an iBGP path with the community.
    assert_eq!(accepted(Platform::FrrDatacenter, 65001), Ok(Some(100)));
}

#[test]
fn the_receipt_from_a_neighbour_in_graceful_shutdown_follows_the_platform_of_the_receiver() {
    let received = |receiver: Platform, r2_as: u32, drained: bool| {
        let mut lab = Lab::default();
        lab.router("r1", Platform::FrrDatacenter, 64496, "192.0.2.1");
        lab.router("r2", receiver, r2_as, "192.0.2.2");
        lab.peer("r1", "198.51.100.1", "r2", "198.51.100.2");
        lab.neighbor_mut("r2", "198.51.100.1").graceful_shutdown = drained;
        let p = ebgp("203.0.113.9", &[64511]);
        match transfer_between(&lab, &p, "198.51.100.2", "198.51.100.1").1 {
            Offer::Path(p) => Ok((
                p.local_pref,
                p.communities.contains(&Community::GRACEFUL_SHUTDOWN),
            )),
            Offer::Unknown(u) => Err(u.reason),
            o => panic!("{receiver:?} {r2_as}: {o:?}"),
        }
    };
    // FRR gives a path from an eBGP peer the community and the local
    // preference 0, and keeps a path from an iBGP peer.
    assert_eq!(
        received(Platform::FrrDatacenter, 64497, true),
        Ok((Some(0), true))
    );
    let ibgp_path = received(Platform::FrrDatacenter, 64496, false);
    assert!(ibgp_path.is_ok(), "{ibgp_path:?}");
    assert_eq!(received(Platform::FrrDatacenter, 64496, true), ibgp_path);
    for (platform, r2_as) in [
        (Platform::Nxos, 64496),
        (Platform::Nxos, 64497),
        (Platform::Iosxe, 64496),
        (Platform::Iosxe, 64497),
        (Platform::Iosxr, 64496),
    ] {
        assert_eq!(
            received(platform, r2_as, true),
            Err(Reason::VendorRuleNotKnown),
            "{platform:?} {r2_as}"
        );
    }
    assert_eq!(ibgp_path, Ok((Some(100), false)));
}

#[test]
fn an_accepted_seed_from_a_neighbour_in_graceful_shutdown_follows_the_platform_of_the_receiver() {
    let accepted = |peer_as: u32| {
        let mut lab = Lab::default();
        lab.router("r1", Platform::FrrDatacenter, 64496, "192.0.2.1");
        lab.seed("r1", "198.51.100.1", peer_as, P, &[64511], None);
        let s = &mut lab.input.seeds[0];
        s.received = false;
        s.path.local_pref = Some(150);
        lab.neighbor_mut("r1", "198.51.100.1").graceful_shutdown = true;
        let r = lab.run();
        match state(&r, "r1", P) {
            Some(RouteState::Selected(s)) => (
                s.best.local_pref,
                s.best.communities.contains(&Community::GRACEFUL_SHUTDOWN),
            ),
            other => panic!("{peer_as}: {other:?}"),
        }
    };
    assert_eq!(accepted(64497), (Some(0), true));
    assert_eq!(accepted(64496), (Some(150), false));
}

#[test]
fn the_local_preference_that_nxos_sends_to_an_ibgp_peer_for_a_graceful_shutdown_path_is_not_known()
{
    let sent_by = |r2_as: u32, aware: Option<bool>| {
        let mut lab = Lab::default();
        lab.router("r1", Platform::Nxos, 64496, "192.0.2.1")
            .options
            .graceful_shutdown_aware = aware;
        lab.router("r2", Platform::Iosxe, r2_as, "192.0.2.2");
        lab.peer("r1", "198.51.100.1", "r2", "198.51.100.2");
        let mut p = ebgp("203.0.113.9", &[64511]);
        p.communities.insert(Community::GRACEFUL_SHUTDOWN);
        match transfer_between(&lab, &p, "198.51.100.2", "198.51.100.1").0 {
            Offer::Path(p) => Ok(p.local_pref),
            Offer::Unknown(u) => Err(u.reason),
            o => panic!("{r2_as} {aware:?}: {o:?}"),
        }
    };
    assert_eq!(sent_by(64496, None), Err(Reason::VendorRuleNotKnown));
    assert_eq!(sent_by(64496, Some(true)), Err(Reason::VendorRuleNotKnown));
    assert!(sent_by(64496, Some(false)).is_ok());
    assert_eq!(sent_by(64497, None), Ok(None));
    assert_eq!(sent_by(64496, Some(false)), Ok(Some(100)));
    assert_eq!(sent_by(64497, Some(false)), Ok(None));
}

#[test]
fn ebgp_export_policy_sees_lp_and_med_removes_private_as_and_confed_rules_hold() {
    use rsim_routing::bgp::{BgpPath, Cmp, LocalOrigin, NextHopSet, Peer};
    let mut lab = pair(65002);
    let mut c = Clause::new(10, true);
    c.matches.push(MatchTerm::LocalPref(Cmp::Eq, 250));
    c.matches.push(MatchTerm::Med(Cmp::Eq, 40));
    c.sets.push(SetAction::NextHop(NextHopSet::SelfAddress));
    lab.proc("r1").policy.policies.insert(
        "OUT".into(),
        RoutePolicy {
            name: "OUT".into(),
            body: PolicyBody::RouteMap(vec![c]),
            spans: Vec::new(),
        },
    );
    let n = lab.neighbor_mut("r1", "10.0.0.2");
    n.local_address = None;
    n.export_policy = Some("OUT".into());
    n.remove_private_as = RemovePrivateAs::Plain;

    let mut local_as_ibgp = ibgp("10.9.9.9", &[]);
    local_as_ibgp.local_pref = Some(250);
    local_as_ibgp.med = Some(40);
    let offer = transfer(&lab, &local_as_ibgp).0;
    let out = sent(&offer);
    assert_eq!(out.local_pref, None);
    assert_eq!(out.med, None);
    assert_eq!(out.next_hop, Some(ip("10.0.0.1")));

    let mut priv_only = ibgp("10.9.9.9", &[65010, 65011]);
    priv_only.local_pref = Some(250);
    priv_only.med = Some(40);
    let offer = transfer(&lab, &priv_only).0;
    let out = sent(&offer);
    assert_eq!(out.as_path, AsPath::sequence(&[65001]));
    assert_eq!(out.med, None);

    let mut mixed = ibgp("10.9.9.9", &[65010, 64500]);
    mixed.local_pref = Some(250);
    mixed.med = Some(40);
    let offer = transfer(&lab, &mixed).0;
    assert!(
        matches!(&offer, Offer::Unknown(u) if u.reason == Reason::VendorRuleNotKnown),
        "{offer:?}"
    );

    let mut confed = confederation_pair();
    let mut refl = ibgp("10.9.9.9", &[64500]);
    refl.originator_id = Some(v4("10.255.0.9"));
    refl.cluster_list = vec![v4("10.255.0.8")];
    let offer = transfer(&confed, &refl).0;
    let out = sent(&offer);
    assert_eq!(out.originator_id, None);
    assert!(out.cluster_list.is_empty());

    let local_with_nh = BgpPath::new(
        Peer {
            address: None,
            router_id: Some(v4("10.255.0.1")),
            asn: Asn(65101),
            kind: SessionKind::Local(LocalOrigin::Redistribute),
        },
        Some(ip("192.0.2.5")),
        AsPath::default(),
    );
    let offer = transfer(&confed, &local_with_nh).0;
    let out = sent(&offer);
    assert_eq!(out.next_hop, Some(ip("10.0.0.1")));

    let r2 = confed.get("r2").clone();
    let n_confed = &r2.neighbors[&ip("10.0.0.1")];
    let ext_with_member_as = ibgp("10.0.0.1", &[65102]);
    assert!(matches!(
        receive(
            &r2,
            n_confed,
            Some(v4("10.255.0.1")),
            &key(P),
            &ext_with_member_as
        ),
        Offer::Path(_)
    ));

    confed.router("ext", Platform::Iosxe, 64500, "10.255.0.9");
    confed.peer("r2", "10.0.29.2", "ext", "10.0.29.9");
    let r2 = confed.get("r2");
    let n_ext = &r2.neighbors[&ip("10.0.29.9")];
    let from_ext_with_member_as = ebgp("10.0.29.9", &[64500, 65102]);
    assert!(matches!(
        receive(
            r2,
            n_ext,
            Some(v4("10.255.0.9")),
            &key(P),
            &from_ext_with_member_as
        ),
        Offer::Path(_)
    ));
    let from_ext_with_confed_id = ebgp("10.0.29.9", &[64500, 65000]);
    assert_eq!(
        receive(
            r2,
            n_ext,
            Some(v4("10.255.0.9")),
            &key(P),
            &from_ext_with_confed_id
        ),
        Offer::None
    );
}

#[test]
fn import_policy_next_hop_self_uses_session_local_address() {
    use rsim_routing::bgp::NextHopSet;
    let mut lab = pair(65002);
    lab.originate("r1", P);
    lab.neighbor_mut("r2", "10.0.0.1").local_address = None;
    lab.neighbor_mut("r2", "10.0.0.1").import_policy = Some("NHS".to_string());
    let mut c = Clause::new(10, true);
    c.sets.push(SetAction::NextHop(NextHopSet::SelfAddress));
    lab.proc("r2").policy.policies.insert(
        "NHS".to_string(),
        RoutePolicy {
            name: "NHS".to_string(),
            body: PolicyBody::RouteMap(vec![c]),
            spans: Vec::new(),
        },
    );
    let res = lab.run();
    match state(&res, "r2", P) {
        Some(RouteState::Selected(sel)) => {
            assert_eq!(sel.best.next_hop, Some(ip("10.0.0.2")));
        }
        other => panic!("expected selected route with local next hop, got {other:?}"),
    }
}

fn alias_triangle(aliases: usize) -> Lab {
    use rsim_routing::bgp::{Clause, LocalAs, PolicyBody, RoutePolicy};
    let mut lab = Lab::default();
    for (i, d) in ["a", "b", "c"].into_iter().enumerate() {
        let p = lab.router(
            d,
            Platform::Iosxe,
            65001 + i as u32,
            &format!("192.0.2.{}", i + 1),
        );
        p.policy.policies.insert(
            "deny".into(),
            RoutePolicy {
                name: "deny".into(),
                body: PolicyBody::RouteMap(vec![Clause::new(10, false)]),
                spans: vec![],
            },
        );
    }
    for (i, (a, b)) in [("a", "b"), ("b", "c"), ("c", "a")].into_iter().enumerate() {
        let from = format!("198.51.100.{}", 4 * i + 1);
        let to = format!("198.51.100.{}", 4 * i + 2);
        lab.peer(a, &from, b, &to);
        lab.neighbor_mut(b, &from).export_policy = Some("deny".into());
        if i < aliases {
            let asn = Asn(65101 + i as u32);
            lab.neighbor_mut(a, &to).local_as = Some(LocalAs {
                asn,
                no_prepend: true,
                replace_as: true,
                dual_as: false,
            });
            lab.neighbor_mut(b, &from).remote_as = asn;
        }
    }
    lab.originate("a", P);
    lab
}

#[test]
fn three_replacement_aliases_extend_a_losing_route_on_every_circuit() {
    let lab = alias_triangle(3);
    let mut path = ibgp("203.0.113.1", &[]);
    let mut expected = Vec::new();
    for _ in 0..3 {
        for (i, s) in lab.input.sessions.iter().enumerate() {
            let stage = SessionStage {
                sender: lab.get(&s.a.device),
                receiver: lab.get(&s.b.device),
                session: s,
            };
            let (_, received) = stage.run(&(key(P), path));
            path = sent(&received).clone();
            expected.insert(0, 65101 + i as u32);
            assert_eq!(path.as_path, AsPath::sequence(&expected));
        }
    }
}

#[test]
fn the_alias_domain_limit_preserves_an_unrelated_prefix() {
    use rsim_routing::bgp::Method;
    for aliases in [0, 1, 3] {
        let mut lab = alias_triangle(aliases);
        lab.router("d", Platform::Iosxe, 65004, "192.0.2.4");
        lab.originate("d", "192.0.2.128/25");
        let result = lab.run();
        assert!(best(&result, "d", "192.0.2.128/25").is_some());
        let group = result
            .groups
            .iter()
            .find(|g| g.keys.contains(&key(P)))
            .unwrap();
        assert!(group.fixed_point);
        if aliases == 3 {
            assert!(
                matches!(&group.convergence,Convergence::Unknown{reason} if reason.reason==Reason::ResourceLimit)
            );
            assert_eq!(group.parts[0].method, Method::ResourceLimit);
            assert!(
                matches!(state(&result,"a",P),Some(RouteState::Unknown(u)) if u.reason==Reason::ResourceLimit)
            );
        } else {
            assert!(matches!(group.convergence, Convergence::Converged { .. }));
        }
    }
}

#[test]
fn equal_contributors_share_the_aggregate_with_and_without_withdrawal() {
    for count in [24, 40] {
        let mut lab = Lab::default();
        lab.router("a", Platform::Iosxe, 65001, "192.0.2.1");
        for i in 1..=count {
            lab.seed(
                "a",
                "192.0.2.2",
                65002,
                &format!("203.0.113.{i}/32"),
                &[65002, 65003],
                None,
            );
        }
        let summary = "203.0.113.0/24";
        lab.proc("a").aggregates.push(Aggregate {
            key: key(summary),
            as_set: true,
            summary_only: true,
            spans: vec![],
        });
        for remain in [count, 1, 0] {
            lab.input.seeds.truncate(remain);
            let result = lab.run();
            if remain == 0 {
                assert!(state(&result, "a", summary).is_none());
            } else {
                assert_eq!(
                    best(&result, "a", summary).unwrap().best.as_path,
                    AsPath::sequence(&[65002, 65003])
                );
            }
        }
    }
}

#[test]
fn the_observed_advertisement_and_gateway_membership_expire_independently() {
    let a = "192.0.2.1";
    let b = "192.0.2.5";
    let c = "192.0.2.9";
    for shared in [false, true] {
        let mut lab = dual_homed(Some(2));
        if shared {
            for s in &mut lab.input.seeds {
                s.received = false;
                s.path.next_hop = Some(ip("203.0.113.17"));
            }
        }
        let expected: BTreeSet<_> = lab
            .input
            .seeds
            .iter()
            .filter_map(|s| s.path.next_hop)
            .collect();
        observe(&mut lab, "r1", &[]);
        lab.input.observed[0].peers.insert(ip(a));
        lab.input.observed[0].next_hops = expected.clone();
        let base = lab.run();
        let held = BaseBgp {
            input: &lab.input,
            igp: &lab.igp,
            result: &base,
        };
        for (marker, hops, unread) in [
            (Some(a), expected.clone(), false),
            (Some(b), expected.clone(), false),
            (Some(a), BTreeSet::new(), false),
            (Some(a), BTreeSet::from([ip(a), ip(c)]), false),
            (Some(a), expected.clone(), true),
            (None, BTreeSet::new(), false),
        ] {
            let mut input = lab.input.clone();
            if let Some(peer) = marker {
                input.observed[0].peers = [ip(peer)].into();
                input.observed[0].next_hops = hops.clone();
            } else {
                input.observed.clear();
            }
            if unread {
                input.seeds[1].path.attributes_collected = false;
            }
            let result = compute_on(&input, &lab.igp, &held).unwrap();
            assert_eq!(
                result,
                rsim_routing::bgp::compute(&input, &lab.igp).unwrap()
            );
            let group = &result.groups[0];
            if marker.is_none() {
                assert!(!group.used_observed);
                assert!(group.parts.iter().all(|p| p.observed.is_empty()));
                continue;
            }
            if unread || (hops != expected && (!shared || !hops.is_empty())) {
                assert!(
                    group
                        .parts
                        .iter()
                        .all(|p| p.method != Method::CollectedState)
                );
            }
            let k = ("r1".into(), "default".into());
            let candidates = install_candidates(&result, &input.processes);
            let row = &candidates[&k][0];
            if unread {
                assert!(matches!(
                    state(&result, "r1", P),
                    Some(RouteState::Unknown(_))
                ));
                let Some(RouteState::Unknown(why)) = state(&result, "r1", P) else {
                    unreachable!()
                };
                assert_cause(&why, Reason::PathAttributesNotCollected);
                assert!(
                    row.route
                        .unknown_reason()
                        .unwrap()
                        .contains("path attributes not collected")
                );
                assert!(row.gateways.is_empty());
                continue;
            }
            let selected = best(&result, "r1", P).unwrap();
            assert_eq!(selected.best.peer.address, marker.map(ip));
            assert_eq!(selected.matches_next_hops(&hops), hops == expected);
            assert_eq!(
                row.gateways.iter().copied().collect::<BTreeSet<_>>(),
                expected
            );
            assert_eq!(row.gateways.len(), expected.len());
        }
    }
}

#[test]
fn frr_reflection_edits_preserve_failures_and_local_advertisements() {
    // FRR 10.2, Peer Filtering. The reflected route competes at c2.
    // Keep c2's competing exit local so it cannot change the RR's input.
    let local = "198.51.100.0/24";
    let policy = |name: &str, clause| RoutePolicy {
        name: name.into(),
        body: PolicyBody::RouteMap(vec![clause]),
        spans: vec![],
    };
    for platform in [Platform::FrrTraditional, Platform::FrrDatacenter] {
        let mut lab = Lab::default();
        for (device, id) in [
            ("rr", "10.255.0.1"),
            ("c1", "10.255.0.11"),
            ("c2", "10.255.0.12"),
        ] {
            lab.router(device, platform, 65001, id);
        }
        lab.peer("rr", "10.1.11.1", "c1", "10.1.11.11");
        lab.peer("rr", "10.1.12.1", "c2", "10.1.12.12");
        lab.neighbor_mut("rr", "10.1.11.11").route_reflector_client = true;
        let recipient = lab.neighbor_mut("rr", "10.1.12.12");
        recipient.route_reflector_client = true;
        recipient.export_policy = Some("OUT".into());
        lab.proc("c2")
            .policy
            .policies
            .insert("STOP".into(), policy("STOP", Clause::new(10, false)));
        lab.neighbor_mut("c2", "10.1.12.1").export_policy = Some("STOP".into());
        lab.originate("rr", local);
        for (device, peer, preference) in [("c1", "192.0.2.1", 100), ("c2", "192.0.2.2", 200)] {
            lab.seed(device, peer, 64500, P, &[64500], None);
            let accepted = lab.input.seeds.last_mut().unwrap();
            accepted.received = false;
            accepted.path.local_pref = Some(preference);
        }
        let mut set = Clause::new(10, true);
        set.sets.push(SetAction::LocalPref(300));
        let mut unsupported = Clause::new(10, true);
        unsupported
            .matches
            .push(MatchTerm::Unhandled("unmodelled exit filter".into()));
        let mut previous = None;
        for (enabled, rule) in [
            (false, set.clone()),
            (true, set.clone()),
            (false, unsupported.clone()),
            (true, unsupported),
            (true, Clause::new(10, false)),
            (true, set.clone()),
            (false, set),
        ] {
            let reflector = lab.proc("rr");
            reflector.options.allow_reflected_policy = enabled;
            reflector
                .policy
                .policies
                .insert("OUT".into(), policy("OUT", rule.clone()));
            let full = lab.run();
            if let Some((ref input, ref result)) = previous {
                let held = compute_on(
                    &lab.input,
                    &lab.igp,
                    &BaseBgp {
                        input,
                        igp: &lab.igp,
                        result,
                    },
                )
                .unwrap();
                assert_eq!(held, full);
            }
            if !rule.matches.is_empty() {
                for prefix in [P, local] {
                    let Some(RouteState::Unknown(cause)) = state(&full, "c2", prefix) else {
                        panic!("{platform:?} {enabled} {prefix} {full:?}")
                    };
                    assert!(cause.to_string().contains("OUT 10"), "{cause}");
                    assert!(
                        cause.to_string().contains("unmodelled exit filter"),
                        "{cause}"
                    );
                }
            } else {
                let received = best(&full, "c2", P).unwrap();
                let (preference, hop) = if enabled && rule.permit {
                    (300, "192.0.2.1")
                } else {
                    (200, "192.0.2.2")
                };
                assert_eq!(received.best.local_pref, Some(preference));
                assert_eq!(received.best.next_hop, Some(ip(hop)));
                if enabled && rule.permit {
                    assert_eq!(received.best.originator_id, Some(v4("10.255.0.11")));
                    assert_eq!(received.best.cluster_list, [v4("10.255.0.1")]);
                }
                if rule.permit {
                    let originated = best(&full, "c2", local).unwrap();
                    assert_eq!(originated.best.local_pref, Some(300));
                    assert_eq!(originated.best.originator_id, None);
                    assert!(originated.best.cluster_list.is_empty());
                } else {
                    assert!(state(&full, "c2", local).is_none());
                }
            }
            previous = Some((lab.input.clone(), full));
        }
    }
}

#[test]
fn a_missing_profile_does_not_reactivate_a_disabled_neighbor_or_family() {
    crate::cases::check!(
        a_missing_profile_does_not_reactivate_a_disabled_neighbor_or_family_case,
        an_export_from_a_process_with_no_profile_is_unknown,
    );
}

fn a_missing_profile_does_not_reactivate_a_disabled_neighbor_or_family_case() {
    let lab = pair(65002);
    let mut device = lab.get("r1").clone();
    device.platform = None;
    let path = ibgp("10.9.9.9", &[1]);
    let peer = ip("10.0.0.2");
    for key in [key(P), key("2001:db8:20::/64")] {
        let mut neighbor = device.neighbors[&peer].clone();
        neighbor.activated = [key.family].into();
        let outcomes = |n: &rsim_routing::bgp::Neighbor| {
            [
                export(&device, n, ip("10.0.0.1"), &key, &path),
                receive(&device, n, None, &key, &path),
            ]
        };
        for offer in outcomes(&neighbor) {
            assert!(
                matches!(offer,Offer::Unknown(ref u) if u.reason==Reason::NoBgpProfile),
                "{offer:?}"
            );
        }
        neighbor.shutdown = true;
        assert_eq!(outcomes(&neighbor), [Offer::None, Offer::None]);
        neighbor.shutdown = false;
        neighbor.activated.clear();
        neighbor.deactivated.insert(key.family);
        assert_eq!(outcomes(&neighbor), [Offer::None, Offer::None]);
    }
}

#[test]
fn unknown_private_as_rewrite_still_respects_definite_session_exclusions() {
    for platform in [Platform::Iosxe, Platform::Iosxr] {
        let path = ibgp("192.0.2.9", &[65010, 64500]);
        for exclusion in ["none", "export", "import", "shutdown", "family"] {
            let mut lab = private_lab(platform, &[]);
            match exclusion {
                "export" => {
                    lab.proc("r1").policy.policies.get_mut("OUT").unwrap().body =
                        PolicyBody::RouteMap(vec![Clause::new(1, false)]);
                }
                "import" => {
                    lab.proc("r2").policy.policies.insert(
                        "IN".into(),
                        RoutePolicy {
                            name: "IN".into(),
                            body: PolicyBody::RouteMap(vec![Clause::new(1, false)]),
                            spans: vec![],
                        },
                    );
                    lab.neighbor_mut("r2", "198.51.100.1").import_policy = Some("IN".into());
                }
                "shutdown" => lab.neighbor_mut("r2", "198.51.100.1").shutdown = true,
                "family" => {
                    let n = lab.neighbor_mut("r2", "198.51.100.1");
                    n.activated = [Family::Ipv6Unicast].into();
                    n.deactivated.insert(Family::Ipv4Unicast);
                }
                _ => (),
            }
            let (sent, accepted) = transfer_between(&lab, &path, "198.51.100.2", "198.51.100.1");
            if exclusion == "export" {
                assert_eq!(sent, Offer::None);
            } else {
                assert!(
                    matches!(&sent,Offer::Unknown(u) if u.reason==Reason::VendorRuleNotKnown),
                    "{platform:?}, {exclusion}: {sent:?}"
                );
            }
            if exclusion == "none" {
                assert_eq!(accepted, sent, "{platform:?}, {exclusion}");
            } else {
                assert_eq!(accepted, Offer::None, "{platform:?}, {exclusion}");
            }
        }
    }
}

#[test]
fn changed_observation_duplicates_cannot_break_a_tie_by_input_order() {
    crate::cases::check!(
        changed_observation_duplicates_cannot_break_a_tie_by_input_order_case,
        a_tie_with_one_installed_path_gives_one_outcome_for_each_tied_path,
    );
}

fn changed_observation_duplicates_cannot_break_a_tie_by_input_order_case() {
    for peer_marker in [false, true] {
        let marker = |address: &str| {
            let mut observed = Observed {
                device: "r1".into(),
                vrf: "default".into(),
                key: key(P),
                peers: BTreeSet::new(),
                next_hops: BTreeSet::new(),
            };
            if peer_marker {
                observed.peers.insert(ip(address));
            } else {
                observed.next_hops.insert(ip(address));
            }
            observed
        };
        let mut lab = dual_homed(Some(1));
        let unknown = lab.run();
        assert_eq!(unknown.groups[0].outcome_count(), Some(2));
        let a = marker("192.0.2.1");
        let b = marker("192.0.2.5");
        lab.input.observed = vec![a.clone(), a.clone()];
        let repeated = lab.run();
        assert_eq!(
            best(&repeated, "r1", P).unwrap().best.next_hop,
            Some(ip("192.0.2.1"))
        );
        for entries in [
            vec![a.clone(), b.clone()],
            vec![b.clone(), a.clone()],
            vec![a.clone(), b, a],
        ] {
            lab.input.observed = entries;
            let result = lab.run();
            assert_eq!(result.groups[0].outcome_count(), Some(2));
            assert_eq!(result, unknown);
        }
    }
}

#[test]
fn changed_observation_removing_a_contradiction_refreshes_the_search_limit_reason() {
    use rsim_routing::bgp::{ComputeOptions, compute_with};
    let mut lab = pair(65002);
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], None);
    for addr in ["192.0.2.5", "192.0.2.9"] {
        lab.seed("r2", addr, 64501, P, &[64501], None);
    }
    let options = ComputeOptions {
        limit: 0,
        round_events: true,
    };
    let fresh = compute_with(&lab.input, &lab.igp, &options, None).unwrap();
    let mut marked = lab.input.clone();
    marked.observed.push(Observed {
        device: "r1".into(),
        vrf: "default".into(),
        key: key(P),
        peers: [ip("192.0.2.17")].into(),
        next_hops: BTreeSet::new(),
    });
    let old = compute_with(&marked, &lab.igp, &options, None).unwrap();
    assert_eq!(old.groups[0].parts[0].method, Method::StepLimit);
    assert_eq!(fresh.groups[0].parts[0].method, Method::StepLimit);
    assert_ne!(old.groups[0].convergence, fresh.groups[0].convergence);
    let held = BaseBgp {
        input: &marked,
        igp: &lab.igp,
        result: &old,
    };
    let actual = compute_with(&lab.input, &lab.igp, &options, Some(&held)).unwrap();
    assert_eq!(actual.groups[0].convergence, fresh.groups[0].convergence);
    assert_eq!(actual, fresh);
}

#[test]
fn changed_observation_adding_a_confirming_marker_reclassifies_a_previously_fixed_winner() {
    let mut lab = dual_homed_with_a_preferred_path();
    let before = lab.input.clone();
    let base = lab.run();
    assert_eq!(base.groups[0].parts[0].method, Method::UniquenessCheck);
    observe(&mut lab, "r1", &[]);
    lab.input.observed[0].peers.insert(ip("192.0.2.9"));
    let fresh = lab.run();
    assert_eq!(fresh.groups[0].parts[0].method, Method::CollectedState);
    let held = BaseBgp {
        input: &before,
        igp: &lab.igp,
        result: &base,
    };
    let actual = compute_on(&lab.input, &lab.igp, &held).unwrap();
    assert_eq!(actual.groups, fresh.groups);
    assert_eq!(actual, fresh);
}

#[test]
fn partial_aggregate_origin_uses_a_proven_worst_contributor() {
    use rsim_routing::bgp::{
        AttributeEvidence, BestPath, BgpOrigin, ScalarEvidence, aggregate_offer,
    };
    let lab = pair(65002);
    let summary = Aggregate {
        key: key(P),
        summary_only: true,
        as_set: true,
        spans: vec![],
    };
    for known in [BgpOrigin::Igp, BgpOrigin::Egp, BgpOrigin::Incomplete] {
        let mut a = ebgp("192.0.2.1", &[64500]);
        a.origin = known;
        let mut b = ebgp("192.0.2.2", &[64501]);
        b.set_scalars(ScalarEvidence {
            origin: AttributeEvidence::Unread,
            ..Default::default()
        });
        let mut inputs = [BestPath::Path(a), BestPath::Path(b)];
        for _ in 0..2 {
            let Offer::Path(path) = aggregate_offer(lab.get("r1"), &summary, &inputs) else {
                panic!("aggregate")
            };
            assert_eq!(
                path.scalars().origin.resolved(),
                known == BgpOrigin::Incomplete
            );
            if known == BgpOrigin::Incomplete {
                assert_eq!(path.origin, known);
            }
            inputs.reverse();
        }
    }
}

#[test]
fn aggregate_filters_distinguish_proven_membership_from_unsupported_policy() {
    use rsim_routing::bgp::{
        AsPathTerm, BestPath, CommunityLine, CommunityList, CommunityTerm, Direction, PolicyResult,
        aggregate_offer, neighbor_policy,
    };
    let mut lab = pair(65002);
    let summary = Aggregate {
        key: key(P),
        summary_only: true,
        as_set: true,
        spans: vec![],
    };
    let mut incomplete = ebgp("192.0.2.2", &[64501]);
    incomplete.as_path_known = false;
    incomplete.communities_known = false;
    let inputs = [
        BestPath::Path(ebgp("192.0.2.1", &[64500])),
        BestPath::Path(incomplete),
    ];
    let Offer::Path(partial) = aggregate_offer(lab.get("r1"), &summary, &inputs) else {
        panic!("summary expected")
    };
    let sender = lab.proc("r1");
    let peer = ip("10.0.0.2");
    sender.neighbors.get_mut(&peer).unwrap().export_policy = Some("EXPORT".into());
    sender.policy.community_lists.insert(
        "UNSUPPORTED".into(),
        CommunityList::new(vec![CommunityLine {
            seq: 10,
            permit: true,
            term: CommunityTerm::Unhandled("unknown".into()),
        }]),
    );
    for (name, permit, term) in [
        ("member", true, AsPathTerm::PassesThrough(vec![Asn(64500)])),
        ("other", true, AsPathTerm::PassesThrough(vec![Asn(64501)])),
        ("order", true, AsPathTerm::OriginatesFrom(vec![Asn(64500)])),
        ("deny", false, AsPathTerm::NeighborIs(vec![Asn(64501)])),
        ("unsupported", true, AsPathTerm::Unhandled("unknown".into())),
    ] {
        sender.policy.as_path_lists.insert(
            name.into(),
            AsPathList::new(vec![AsPathLine {
                seq: 10,
                permit,
                term,
            }]),
        );
    }
    for name in [
        "member",
        "other",
        "order",
        "deny",
        "unsupported",
        "community",
    ] {
        let mut clause = Clause::new(10, true);
        clause.matches.push(if name == "community" {
            MatchTerm::CommunityList {
                names: vec!["UNSUPPORTED".into()],
                every: false,
            }
        } else {
            MatchTerm::AsPathList(vec![name.into()])
        });
        sender.policy.policies.insert(
            "EXPORT".into(),
            RoutePolicy {
                name: "EXPORT".into(),
                body: PolicyBody::RouteMap(vec![clause]),
                spans: vec![],
            },
        );
        let result = neighbor_policy(
            sender,
            &sender.neighbors[&peer],
            Direction::Export,
            &summary.key,
            &partial,
            sender.profile().as_ref(),
        );
        match name {
            "member" => assert!(matches!(result, PolicyResult::Permit(_)), "{result:?}"),
            "deny" => assert_eq!(result, PolicyResult::Deny),
            "unsupported" | "community" => assert!(
                matches!(&result,PolicyResult::Unknown(u) if u.reason==Reason::PolicyClauseNotEvaluated),
                "{result:?}"
            ),
            _ => assert!(
                matches!(&result,PolicyResult::Unknown(u) if u.reason==Reason::PathAttributesNotCollected),
                "{result:?}"
            ),
        }
    }
}

#[test]
fn partial_aggregate_retains_a_definite_loop_but_never_trusts_an_unread_placeholder() {
    use rsim_routing::bgp::{BestPath, aggregate_offer};
    let lab = pair(65002);
    let summary = Aggregate {
        key: key(P),
        summary_only: true,
        as_set: true,
        spans: vec![],
    };
    for known in [65002, 64500] {
        let a = ebgp("192.0.2.1", &[known]);
        let mut b = ebgp("192.0.2.2", &[65002]);
        b.as_path_known = false;
        let mut inputs = [BestPath::Path(a), BestPath::Path(b)];
        for _ in 0..2 {
            let Offer::Path(path) = aggregate_offer(lab.get("r1"), &summary, &inputs) else {
                panic!("aggregate")
            };
            assert!(!path.as_path_known);
            let (_, got) = transfer(&lab, &path);
            if known == 65002 {
                assert_eq!(got, Offer::None);
            } else {
                assert!(
                    matches!(got,Offer::Unknown(u) if u.reason==Reason::PathAttributesNotCollected)
                );
            }
            inputs.reverse();
        }
    }
}

#[test]
fn an_unread_contributor_cannot_prove_an_as_set_is_loop_free() {
    for as_set in [true, false] {
        let mut lab = pair(65002);
        lab.seed("r1", "192.0.2.1", 64500, "203.0.113.0/25", &[], None);
        let seed = &mut lab.input.seeds[0];
        seed.received = false;
        seed.path.as_path_known = false;
        lab.proc("r1").aggregates.push(Aggregate {
            key: key(P),
            summary_only: true,
            as_set,
            spans: Vec::new(),
        });
        let r = lab.run();
        let local = best(&r, "r1", P).unwrap_or_else(|| panic!("{:?}", state(&r, "r1", P)));
        assert_eq!(local.best.as_path_known, !as_set);
        if as_set {
            let Some(RouteState::Unknown(u)) = state(&r, "r2", P) else {
                panic!()
            };
            assert_cause(&u, Reason::PathAttributesNotCollected);
            assert!(matches!(state(&r, "r2", P), Some(RouteState::Unknown(_))));
        } else {
            assert_eq!(as_path_of(&r, "r2", P), Some(vec![65001]));
        }
    }
}

#[test]
fn unread_communities_can_prevent_an_otherwise_permitted_export() {
    let lab = pair(65002);
    let mut path = ebgp("192.0.2.9", &[65010]);
    assert!(matches!(transfer(&lab, &path).0, Offer::Path(_)));
    path.communities_known = false;
    assert!(matches!(transfer(&lab, &path).0, Offer::Unknown(u)
        if u.reason == Reason::PathAttributesNotCollected));
    for stop in [
        Community::NO_ADVERTISE,
        Community::NO_EXPORT,
        Community::NO_EXPORT_SUBCONFED,
    ] {
        path.communities = BTreeSet::from([stop]);
        assert_eq!(transfer(&lab, &path).0, Offer::None);
    }
}

#[test]
fn ranking_defaults_do_not_rewrite_the_med_sent_to_an_internal_peer() {
    use rsim_routing::bgp::MedSet;
    for worst in [false, true] {
        let mut lab = pair(65001);
        lab.proc("r1").options.missing_as_worst = Some(worst);
        for set in [None, Some(0), Some(7), Some(u32::MAX)] {
            if let Some(value) = set {
                let mut clause = Clause::new(10, true);
                clause.sets.push(SetAction::Med(MedSet::Value(value)));
                lab.proc("r1").policy.policies.insert(
                    "OUT".into(),
                    RoutePolicy {
                        name: "OUT".into(),
                        body: PolicyBody::RouteMap(vec![clause]),
                        spans: Vec::new(),
                    },
                );
                lab.neighbor_mut("r1", "10.0.0.2").export_policy = Some("OUT".into());
            }
            for raw in [None, Some(0), Some(7), Some(u32::MAX)] {
                let mut path = ebgp("192.0.2.1", &[64500]);
                path.med = raw;
                let (out, received) = transfer(&lab, &path);
                assert_eq!(sent(&out).med, set.or(raw));
                assert_eq!(sent(&received).med, set.or(raw));
                assert_eq!(path.med, raw);
            }
        }
    }
}

#[test]
fn unread_reflector_fields_need_an_unambiguous_receipt_witness() {
    use rsim_routing::bgp::ReflectionEvidence;
    let peer = ip("192.0.2.1");
    let hop = ip("192.0.2.99");
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65000, "192.0.2.3");
    lab.seed("r1", "192.0.2.1", 65000, P, &[64500], None);
    let row = &mut lab.input.seeds[0].path;
    row.peer.kind = SessionKind::Ibgp;
    row.peer.asn = Asn(65000);
    row.next_hop = Some(hop);
    row.set_reflection(ReflectionEvidence::UNREAD);
    lab.input.observed.push(Observed {
        device: "r1".into(),
        vrf: "default".into(),
        key: key(P),
        peers: [peer].into(),
        next_hops: [hop].into(),
    });
    let base = lab.run();
    let selection = best(&base, "r1", P).expect("a single observed and installed path");
    assert_eq!(selection.best.next_hop, Some(hop));
    assert!(!selection.best.reflection().resolved());
    let held = BaseBgp {
        input: &lab.input,
        result: &base,
        igp: &lab.igp,
    };
    for edit in 0..5 {
        let mut next = lab.input.clone();
        match edit {
            0 => next.observed[0].peers.clear(),
            1 => next.observed[0].next_hops.clear(),
            2 => next.observed[0].next_hops = [peer].into(),
            3 => next.observed.clear(),
            _ => {
                let mut other = next.seeds[0].clone();
                other.path.replace_med(Some(4));
                next.seeds.push(other);
            }
        }
        let full = compute(&next, &lab.igp).unwrap();
        assert!(!full.groups[0].used_observed, "proof edit {edit}");
        let Some(RouteState::Unknown(u)) = state(&full, "r1", P) else {
            panic!("edit {edit}")
        };
        assert!(
            u.details.iter().any(|d| d.contains("ORIGINATOR_ID")
                || d.contains("reflection")
                || d.contains("CLUSTER_LIST")),
            "{edit} {u}"
        );
        assert_eq!(compute_on(&next, &lab.igp, &held).unwrap(), full);
        assert!(
            matches!(state(&full, "r1", P), Some(RouteState::Unknown(_))),
            "{edit}"
        );
    }
}

#[test]
fn an_installed_fallback_with_unread_communities_needs_its_own_export_witness() {
    for (from, to, forward) in [
        ("192.0.2.1", "10.0.0.1", true),
        ("192.0.2.1", "10.0.0.9", false),
        ("192.0.2.9", "10.0.0.1", false),
    ] {
        let mut lab = pair(65002);
        lab.seed("r1", "192.0.2.1", 64500, P, &[64500], None);
        lab.input.seeds[0].received = false;
        lab.input.seeds[0].path.attributes_collected = false;
        lab.input.seeds[0].path.communities_known = false;
        lab.neighbor_mut("r1", "10.0.0.2").send_community = false;
        for (router, hop) in [("r1", from), ("r2", to)] {
            lab.input.observed.push(Observed {
                device: router.into(),
                vrf: "default".into(),
                key: key(P),
                peers: BTreeSet::new(),
                next_hops: [ip(hop)].into(),
            });
        }
        let base = lab.run();
        assert!(
            best(&base, "r1", P).is_some_and(|s| !s.best.communities_known),
            "{from} {to}: {:?} / {:?} / {:?}",
            state(&base, "r1", P),
            state(&base, "r2", P),
            base.groups
        );
        if forward {
            let path = &best(&base, "r2", P).unwrap().best;
            assert!(path.communities_known && path.communities.is_empty());
        } else {
            assert!(matches!(
                state(&base, "r2", P),
                Some(RouteState::Unknown(_))
            ));
        }
        let marked = lab.input.observed.clone();
        lab.input.observed.clear();
        assert!(matches!(
            state(&lab.run(), "r2", P),
            Some(RouteState::Unknown(_))
        ));
        let Some(RouteState::Unknown(cause)) = state(&lab.run(), "r2", P) else {
            unreachable!()
        };
        assert_cause(&cause, Reason::PathAttributesNotCollected);
        assert!(
            cause.details.iter().any(|d| d.contains("communit")),
            "{cause}"
        );
        lab.input.observed = marked;
        assert_eq!(lab.run(), base);
    }
}

#[test]
fn fallback_peer_table_witness_cannot_move_between_paths_or_sessions() {
    use rsim_routing::bgp::ExportWitness;
    use std::sync::Arc;
    let mut lab = pair(65002);
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], None);
    lab.neighbor_mut("r1", "10.0.0.2").send_community = false;
    let seed = &mut lab.input.seeds[0];
    seed.received = false;
    seed.path.attributes_collected = false;
    seed.path.communities_known = false;
    seed.path.export_witness = Some(Arc::new(ExportWitness {
        key: key(P),
        source: seed.neighbor,
        sender: end("r1", "10.0.0.2"),
        receiver: end("r2", "10.0.0.1"),
        receiver_as: Asn(65002),
        wire_path: AsPath::sequence(&[65001, 64500]),
    }));
    let base = lab.run();
    let local = &best(&base, "r1", P).unwrap().best;
    assert!(!local.communities_known);
    let far = &best(&base, "r2", P).unwrap().best;
    assert!(far.communities_known && far.communities.is_empty());
    assert!(far.export_witness.is_none());
    let held = BaseBgp {
        input: &lab.input,
        result: &base,
        igp: &lab.igp,
    };
    for edit in 0..11 {
        let mut next = lab.input.clone();
        let row = &mut next.seeds[0].path;
        let proof = Arc::make_mut(row.export_witness.as_mut().unwrap());
        match edit {
            0 => proof.source = ip("192.0.2.2"),
            1 => proof.key = key("203.0.113.128/25"),
            2 => proof.sender.vrf = "red".into(),
            3 => proof.sender.neighbor = ip("10.0.0.9"),
            4 => proof.receiver.vrf = "red".into(),
            5 => proof.receiver.neighbor = ip("10.0.0.9"),
            6 => proof.receiver.device = "r3".into(),
            7 => proof.receiver_as = Asn(65003),
            8 => proof.wire_path = AsPath::sequence(&[65001, 64501]),
            9 => proof.sender.device = "r0".into(),
            _ => row.export_witness = None,
        }
        let full = compute(&next, &lab.igp).unwrap();
        let Some(RouteState::Unknown(cause)) = state(&full, "r2", P) else {
            panic!("proof edit {edit}")
        };
        assert_cause(&cause, Reason::PathAttributesNotCollected);
        let source = best(&full, "r1", P).unwrap();
        assert_eq!(source.best.peer.address, Some(ip("192.0.2.1")));
        assert!(!source.best.communities_known);
        assert_eq!(compute_on(&next, &lab.igp, &held).unwrap(), full);
        assert!(
            matches!(state(&full, "r2", P), Some(RouteState::Unknown(_))),
            "{edit}"
        );
    }
}

#[test]
fn an_ambiguous_observation_cannot_bypass_an_unread_as_loop_check() {
    for (peers, hops, accepted) in [
        (vec![], vec!["10.0.0.1", "10.0.0.9"], false),
        (vec!["10.0.0.1", "10.0.0.9"], vec![], false),
        (vec!["10.0.0.1"], vec!["10.0.0.9"], false),
        (vec!["10.0.0.1"], vec!["10.0.0.1"], true),
        (vec![], vec!["10.0.0.1"], true),
    ] {
        let mut lab = pair(65002);
        lab.seed("r1", "192.0.2.1", 64500, P, &[], None);
        lab.input.seeds[0].received = false;
        lab.input.seeds[0].path.as_path_known = false;
        lab.input.observed.push(Observed {
            device: "r2".into(),
            vrf: "default".into(),
            key: key(P),
            peers: peers.into_iter().map(ip).collect(),
            next_hops: hops.into_iter().map(ip).collect(),
        });
        let result = lab.run();
        if accepted {
            let s = best(&result, "r2", P).unwrap();
            assert_eq!(s.best.peer.address, Some(ip("10.0.0.1")));
            assert_eq!(s.best.next_hop, Some(ip("10.0.0.1")));
        } else {
            let Some(RouteState::Unknown(u)) = state(&result, "r2", P) else {
                panic!("{result:?}")
            };
            assert_cause(&u, Reason::PathAttributesNotCollected);
            assert!(
                matches!(state(&result, "r2", P), Some(RouteState::Unknown(_))),
                "{:?}",
                state(&result, "r2", P)
            );
        }
    }
}

fn a_known_frr_build_limit_allows_the_two_eligible_next_hops() {
    let mut lab = dual_homed(None);
    let p = lab.proc("r1");
    p.platform = Some(Platform::FrrDatacenter);
    p.options.frr_build_limit = Some(256);
    let routers = install_candidates(&lab.run(), &lab.input.processes);
    let c = &routers[&("r1".to_string(), "default".to_string())][0];
    assert_eq!(c.gateways.len(), 2);
    assert!(c.route.unknown_reason().is_none());
}

#[test]
fn unknown_build_capacity_does_not_certify_all_eligible_paths() {
    crate::cases::check!(
        unknown_build_capacity_does_not_certify_all_eligible_paths_case,
        a_known_frr_build_limit_allows_the_two_eligible_next_hops,
    );
}

fn unknown_build_capacity_does_not_certify_all_eligible_paths_case() {
    for reverse in [false, true] {
        for limit in [None, Some(2)] {
            let mut lab = dual_homed(limit);
            lab.proc("r1").platform = Some(Platform::FrrDatacenter);
            if reverse {
                lab.input.seeds.reverse();
            }
            let r = lab.run();
            let sel = best(&r, "r1", P).unwrap();
            assert_eq!(sel.multipath().len(), 2);
            let expected = BTreeSet::from([ip("192.0.2.1"), ip("192.0.2.5")]);
            assert_eq!(
                sel.multipath()
                    .map(|p| p.next_hop.unwrap())
                    .collect::<BTreeSet<_>>(),
                expected
            );
            let inst = install_candidates(&r, &lab.input.processes);
            let c = &inst[&("r1".to_string(), "default".to_string())][0];
            if limit.is_some() {
                assert_eq!(c.gateways.len(), 2);
            } else {
                assert!(c.route.unknown_reason().is_some(), "{c:?}");
                assert!(c.gateways.is_empty());
                assert_eq!(
                    c.route.unknown_reason(),
                    Some("BGP multipath installation limit unknown")
                );
                lab.proc("r1").options.frr_build_limit = Some(2);
                let recovered = install_candidates(&lab.run(), &lab.input.processes);
                let ok = &recovered[&("r1".into(), "default".into())][0];
                assert_eq!(
                    ok.gateways.iter().copied().collect::<BTreeSet<_>>(),
                    expected
                );
                assert_eq!(ok.route.unknown_reason(), None);
            }
        }
    }
}

#[test]
fn export_matching_keeps_missing_med_separate_from_worst_rank_and_explicit_sets() {
    use rsim_routing::bgp::{Cmp, MedSet};
    for worst in [false, true] {
        for matched in [0, 7, u32::MAX] {
            for set in [None, Some(0), Some(7), Some(u32::MAX)] {
                let mut lab = pair(65001);
                lab.proc("r1").options.missing_as_worst = Some(worst);
                let mut clause = Clause::new(10, true);
                clause.matches.push(MatchTerm::Med(Cmp::Eq, matched));
                if let Some(value) = set {
                    clause.sets.push(SetAction::Med(MedSet::Value(value)));
                }
                lab.proc("r1").policy.policies.insert(
                    "OUT".into(),
                    RoutePolicy {
                        name: "OUT".into(),
                        body: PolicyBody::RouteMap(vec![clause]),
                        spans: vec![],
                    },
                );
                lab.neighbor_mut("r1", "10.0.0.2").export_policy = Some("OUT".into());
                for raw in [None, Some(0), Some(7), Some(u32::MAX)] {
                    let mut path = ebgp("192.0.2.1", &[64500]);
                    path.med = raw;
                    let (ad, received) = transfer(&lab, &path);
                    if raw.unwrap_or(0) == matched {
                        assert_eq!(sent(&ad).med, set.or(raw));
                        assert_eq!(sent(&received).med, set.or(raw));
                    } else {
                        assert_eq!((ad, received), (Offer::None, Offer::None));
                    }
                    assert_eq!(path.med, raw);
                }
            }
        }
    }
}

#[test]
fn missing_age_and_ids_only_matter_at_the_decisive_step() {
    for compare in [false, true] {
        // An external UPDATE cannot convey a local preference. The
        // same attribute in the post-import table can decide the route.
        for (received, preference) in [
            (true, None),
            (true, Some(300)),
            (false, None),
            (false, Some(300)),
        ] {
            let preferred = !received && preference.is_some();
            for reverse in [false, true] {
                for mark in [None, Some("192.0.2.5"), Some("192.0.2.9")] {
                    let mut lab = dual_homed(Some(1));
                    lab.proc("r1").options.compare_routerid = compare;
                    for seed in &mut lab.input.seeds {
                        seed.received = received;
                        seed.path.peer.router_id = None;
                    }
                    lab.input.seeds[0].path.local_pref = preference;
                    if reverse {
                        lab.input.seeds.reverse();
                    }
                    if let Some(peer) = mark {
                        observe(&mut lab, "r1", &[]);
                        lab.input.observed[0].peers.insert(ip(peer));
                    }
                    let result = lab.run();
                    if preferred {
                        assert_eq!(
                            best(&result, "r1", P)
                                .unwrap_or_else(|| panic!(
                                    "compare={compare} reverse={reverse} mark={mark:?} {:?}",
                                    result.groups
                                ))
                                .best
                                .next_hop,
                            Some(ip("192.0.2.1"))
                        );
                        assert!(!result.groups[0].used_observed);
                    } else if compare {
                        let Some(RouteState::Unknown(u)) = state(&result, "r1", P) else {
                            panic!("{:?}", result.groups)
                        };
                        assert_cause(&u, Reason::RouterIdNotKnown);
                    } else if mark == Some("192.0.2.5") {
                        assert_eq!(
                            best(&result, "r1", P).unwrap().best.next_hop,
                            Some(ip("192.0.2.5"))
                        );
                        assert!(result.groups[0].used_observed);
                    } else {
                        // The order of collected rows does not establish path age.
                        assert_eq!(result.groups[0].outcome_count(), Some(2));
                        assert_eq!(result.worst, ConvergenceKind::MultipleStableOutcomes);
                    }
                }
            }
        }
    }
}

#[test]
fn a_peer_marker_does_not_establish_unconditional_uniqueness() {
    let mut lab = dual_homed(Some(1));
    lab.proc("r1").options.compare_routerid = false;
    let unmarked = lab.run();
    assert_eq!(unmarked.groups[0].outcome_count(), Some(2));
    observe(&mut lab, "r1", &[]);
    lab.input.observed[0].next_hops = [ip("192.0.2.9")].into();
    for peer in ["192.0.2.1", "192.0.2.5"] {
        lab.input.observed[0].peers = [ip(peer)].into();
        let r = lab.run();
        assert_eq!(best(&r, "r1", P).unwrap().best.peer.address, Some(ip(peer)));
        let group = &r.groups[0];
        assert!(!group.parts[0].observed.is_empty());
        assert_eq!(group.parts[0].method, Method::ObservedTie);
        let held = BaseBgp {
            input: &lab.input,
            igp: &lab.igp,
            result: &r,
        };
        let mut removed = lab.input.clone();
        removed.observed.clear();
        assert_eq!(compute_on(&removed, &lab.igp, &held).unwrap(), unmarked);
        assert!(
            matches!(&group.convergence, Convergence::Converged { note: Some(n) }
            if n.text.contains("another stable state is possible")),
            "{group:?}"
        );
    }
}

#[test]
fn observed_age_tie_ignores_unread_losing_communities() {
    let mut lab = dual_homed(Some(1));
    for seed in &mut lab.input.seeds {
        seed.received = false;
    }
    lab.input.seeds[1].path.communities_known = false;
    observe(&mut lab, "r1", &["192.0.2.1"]);
    lab.input.observed[0].peers.insert(ip("192.0.2.1"));
    for _ in 0..2 {
        let r = lab.run();
        let at = r.routes.at("r1", "default", &key(P)).unwrap();
        assert_eq!(r.groups[0].parts[0].observed, BTreeSet::from([at]));
        assert_eq!(
            install_candidates(&r, &lab.input.processes)[&("r1".into(), "default".into())][0]
                .gateways,
            [ip("192.0.2.1")]
        );
        let base = BaseBgp {
            input: &lab.input,
            igp: &lab.igp,
            result: &r,
        };
        let mut changed = lab.input.clone();
        changed.observed.clear();
        let fresh = compute(&changed, &lab.igp).unwrap();
        assert_eq!(fresh, compute_on(&changed, &lab.igp, &base).unwrap());
        assert_eq!(fresh.groups[0].outcome_count(), Some(2));
        let Some(RouteState::Unknown(u)) = state(&fresh, "r1", P) else {
            panic!("{fresh:?}")
        };
        assert_eq!(u.reason, Reason::MultipleStableOutcomes);
        assert!(
            install_candidates(&fresh, &changed.processes)[&("r1".into(), "default".into())][0]
                .route
                .unknown_reason()
                .is_some()
        );
        lab.input.seeds.reverse();
    }
}

#[test]
fn a_common_metric_requires_evidence_on_each_path() {
    use rsim_routing::bgp::{AttributeEvidence, ScalarEvidence, Selection};
    let lab = dual_homed(Some(2));
    let mut second = lab.input.seeds[1].path.clone();
    let metric = |path: &rsim_routing::bgp::BgpPath| {
        Selection {
            best: lab.input.seeds[0].path.clone().into(),
            others: vec![path.clone().into()],
            capacity_unknown: false,
        }
        .common_metric()
    };
    second.replace_med(Some(0));
    assert_eq!(metric(&second), Some(0));
    second.replace_med(Some(9));
    assert_eq!(metric(&second), None);
    second.replace_med(None);
    assert_eq!(metric(&second), Some(0));
    second.set_scalars(ScalarEvidence {
        med: AttributeEvidence::Unread,
        ..second.scalars()
    });
    assert_eq!(metric(&second), None);
}

#[test]
fn frr_plain_aggregate_origin() {
    use rsim_routing::bgp::BgpOrigin;
    let mut lab = pair(65002);
    for d in ["r1", "r2"] {
        lab.proc(d).platform = Some(Platform::FrrDatacenter);
    }
    lab.seed("r1", "10.1.0.1", 64500, "192.0.2.0/25", &[64500], None);
    lab.input.seeds[0]
        .path
        .replace_origin(BgpOrigin::Incomplete);
    lab.proc("r1").aggregates.push(Aggregate {
        key: key("192.0.2.0/24"),
        summary_only: true,
        as_set: false,
        spans: Vec::new(),
    });
    let result = lab.run();
    assert_eq!(
        best(&result, "r2", "192.0.2.0/24").unwrap().best.origin,
        BgpOrigin::Incomplete
    );
    lab.seed("r2", "10.0.1.1", 65001, "192.0.2.0/24", &[65001], None);
    lab.input.seeds[1].path.replace_origin(BgpOrigin::Egp);
    assert_eq!(
        best(&lab.run(), "r2", "192.0.2.0/24").unwrap().best.origin,
        BgpOrigin::Egp
    );
}

#[test]
fn an_ibgp_path_with_the_as_of_an_frr_receiver_is_rejected() {
    for profile in [Platform::FrrTraditional, Platform::FrrDatacenter] {
        let mut lab = pair(65001);
        lab.proc("r2").platform = Some(profile);
        // An import policy at r1 prepended its own AS to a learned route.
        let (out, accepted) = transfer(&lab, &ebgp("192.0.2.9", &[65001, 64499]));
        assert_eq!(sent(&out).as_path, AsPath::sequence(&[65001, 64499]));
        assert_eq!(accepted, Offer::None);
        let (_, accepted) = transfer(&lab, &ebgp("192.0.2.9", &[64499]));
        assert!(matches!(accepted, Offer::Path(_)));
    }
}

#[test]
fn the_ios_network_gateway_is_preserved_on_ibgp_while_nxos_uses_the_local_address() {
    use rsim_routing::bgp::{Network, NetworkRoute, NextHopSelf, network_offer};
    let n = Network {
        key: key(P),
        policy: None,
        spans: vec![],
    };
    let gateway = ip("192.0.2.9");
    let local = ip("10.0.0.1");
    for (platform, expected) in [(Platform::Iosxe, gateway), (Platform::Nxos, local)] {
        let mut lab = Lab::default();
        lab.router("r1", platform, 65001, "10.255.0.1");
        lab.router("r2", platform, 65001, "10.255.0.2");
        lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
        let route = NetworkRoute::Via {
            metric: Some(20),
            gateway,
        };
        let Offer::Path(path) = network_offer(lab.get("r1"), &n, route) else {
            panic!()
        };
        let Offer::Path(sent) = transfer(&lab, &path).0 else {
            panic!()
        };
        assert_eq!(sent.next_hop, Some(expected));
        lab.neighbor_mut("r1", "10.0.0.2").next_hop_self = NextHopSelf::On;
        let Offer::Path(sent) = transfer(&lab, &path).0 else {
            panic!()
        };
        assert_eq!(sent.next_hop, Some(local));
    }
}

#[test]
fn an_evpn_only_client_receives_reflected_evpn_and_no_reflected_unicast() {
    use rsim_routing::bgp::Family;
    let mut lab = pair(65001);
    lab.proc("r1").platform = Some(Platform::FrrTraditional);
    let client = lab.neighbor_mut("r1", "10.0.0.2");
    client
        .activated
        .extend([Family::Ipv4Unicast, Family::EvpnIpPrefix]);
    client.reflector_families = Some([Family::EvpnIpPrefix].into());
    let path = ibgp("10.9.9.9", &[64500]);
    let sender = lab.get("r1");
    let neighbor = &sender.neighbors[&ip("10.0.0.2")];
    let send = |k| export(sender, neighbor, ip("10.0.0.1"), &k, &path);
    assert_eq!(send(key(P)), Offer::None);
    let rd = RouteDistinguisher("10.255.0.1:3".parse().unwrap());
    let route = RouteKey::evpn_ip_prefix(rd, P.parse().unwrap());
    assert_eq!(sent(&send(route)).originator_id, Some(v4("10.9.9.9")));
}
