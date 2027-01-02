//! An export has two different next hops to check. The BGP next hop can
//! be several links away. Installation has to expose the immediate gateway.
mod oracle;

use crate::bgp_common::*;
use rsim_core::{FunctionId, InterfaceId};
use rsim_functions::{Route, RouteKind, RouteNextHop};
use rsim_routing::bgp::{
    BaseBgp, Clause, ExtCommunity, MedSet, NextHopSelf, NextHopSet, PeerSubnet, PolicyBody,
    RoutePolicy, RouteState, SetAction, compute_on, install_candidates,
};
use rsim_routing::{Candidate, Platform, install};

const PREFIX: &str = "203.0.113.0/24";
const SOURCE: &str = "192.0.2.1";
const EXPLICIT: &str = "198.51.100.9";

fn outbound(lab: &mut Lab, device: &str, peer: &str, sets: Vec<SetAction>) {
    let mut clause = Clause::new(10, true);
    clause.sets = sets;
    lab.proc(device).policy.policies.insert(
        "OUT".into(),
        RoutePolicy {
            name: "OUT".into(),
            body: PolicyBody::RouteMap(vec![clause]),
            spans: Vec::new(),
        },
    );
    lab.neighbor_mut(device, peer).export_policy = Some("OUT".into());
}

#[derive(Clone, Copy, Debug)]
enum Hop {
    Default,
    SelfAddress,
    Unchanged,
    Explicit,
    Own,
    UnknownSubnet,
}

fn line(platform: Platform, med: Option<u32>, shared: bool) -> (Lab, &'static str, &'static str) {
    let mut lab = Lab::default();
    lab.router("source", Platform::Iosxe, 64501, "192.0.2.101");
    lab.router("transit", platform, 64502, "192.0.2.102");
    lab.router("sink", Platform::Iosxe, 64503, "192.0.2.103");
    lab.peer("source", SOURCE, "transit", "192.0.2.2");
    // Both platforms get an explicit import permit. FRR's traditional
    // profile would reject the input before this export test otherwise.
    lab.proc("transit").policy.policies.insert(
        "IN".into(),
        RoutePolicy {
            name: "IN".into(),
            body: PolicyBody::RouteMap(vec![Clause::new(10, true)]),
            spans: Vec::new(),
        },
    );
    lab.neighbor_mut("transit", SOURCE).import_policy = Some("IN".into());
    let (near, far) = if shared {
        ("192.0.2.2", "192.0.2.3")
    } else {
        ("198.51.100.2", "198.51.100.3")
    };
    lab.peer("transit", near, "sink", far);
    lab.igp.owned.insert(("sink".into(), ip(far)));
    lab.seed("source", "192.0.2.250", 64500, PREFIX, &[64500], None);
    lab.input.seeds[0]
        .path
        .ext_communities
        .insert(ExtCommunity::RouteTarget("64500:71".parse().unwrap()));
    lab.neighbor_mut("source", "192.0.2.2").next_hop_self = NextHopSelf::On;
    let sets = med
        .into_iter()
        .map(|m| SetAction::Med(MedSet::Value(m)))
        .collect();
    outbound(&mut lab, "source", "192.0.2.2", sets);
    (lab, near, far)
}

#[test]
fn three_speakers_preserve_the_wire_path_and_install_the_resolved_gateway() {
    for platform in [Platform::Iosxe, Platform::FrrTraditional] {
        for med in [None, Some(0), Some(40)] {
            let (base, _, _) = line(platform, med, true);
            let result = base.run();
            let held = BaseBgp {
                input: &base.input,
                igp: &base.igp,
                result: &result,
            };
            for shared in [true, false] {
                for mode in [
                    Hop::Default,
                    Hop::SelfAddress,
                    Hop::Unchanged,
                    Hop::Explicit,
                    Hop::Own,
                    Hop::UnknownSubnet,
                ] {
                    for extended in [true, false] {
                        let (mut lab, near, far) = line(platform, med, shared);
                        let subnet = if shared {
                            "192.0.2.0/24"
                        } else {
                            "198.51.100.0/24"
                        };
                        let n = lab.neighbor_mut("transit", far);
                        n.subnet = PeerSubnet::Connected(pfx(subnet));
                        n.send_community_extended = extended;
                        let mut sets = vec![SetAction::Med(MedSet::Add(7))];
                        match mode {
                            Hop::Default => {}
                            Hop::SelfAddress => n.next_hop_self = NextHopSelf::On,
                            Hop::Unchanged => n.next_hop_unchanged = true,
                            Hop::Explicit => {
                                sets.push(SetAction::NextHop(NextHopSet::Address(ip(EXPLICIT))))
                            }
                            Hop::Own => sets.push(SetAction::NextHop(NextHopSet::Address(ip(far)))),
                            Hop::UnknownSubnet => n.subnet = PeerSubnet::NotKnown,
                        }
                        outbound(&mut lab, "transit", far, sets);
                        let full = lab.run();
                        assert_eq!(compute_on(&lab.input, &lab.igp, &held).unwrap(), full);
                        let trace = format!(
                            "{platform:?} shared={shared} {mode:?} med={med:?} extended={extended}"
                        );
                        let input = best(&full, "transit", PREFIX).unwrap_or_else(|| {
                            panic!(
                                "{trace} transit={:?}, sink={:?}",
                                state(&full, "transit", PREFIX),
                                state(&full, "sink", PREFIX)
                            )
                        });
                        assert_eq!(
                            (input.best.next_hop, input.best.med),
                            (Some(ip(SOURCE)), med),
                            "{trace}"
                        );
                        assert_eq!(input.best.route_targets().count(), 1, "{trace}");
                        let rows = install_candidates(&full, &lab.input.processes)
                            .remove(&("sink".into(), "default".into()))
                            .unwrap_or_default();
                        let wire = match mode {
                            Hop::UnknownSubnet => {
                                assert!(
                                    matches!(state(&full,"sink",PREFIX),Some(RouteState::Unknown(u)) if u.to_string().contains("subnet")),
                                    "{trace}"
                                );
                                assert_eq!(rows.len(), 1, "{trace}");
                                assert_eq!(rows[0].prefix, pfx(PREFIX));
                                assert!(
                                    rows[0].route.unknown_reason().unwrap().contains("subnet"),
                                    "{trace}"
                                );
                                continue;
                            }
                            Hop::Own => {
                                assert!(state(&full, "sink", PREFIX).is_none(), "{trace}");
                                assert!(rows.is_empty(), "{trace}");
                                continue;
                            }
                            Hop::Default if shared => SOURCE,
                            Hop::Unchanged => SOURCE,
                            Hop::Explicit => EXPLICIT,
                            _ => near,
                        };
                        let chosen = best(&full, "sink", PREFIX).unwrap();
                        let before = if platform == Platform::Iosxe {
                            med.unwrap_or(0)
                        } else {
                            0
                        };
                        assert_eq!(chosen.best.med, Some(before + 7), "{trace}");
                        assert_eq!(
                            chosen.best.route_targets().collect::<Vec<_>>(),
                            extended
                                .then(|| "64500:71"
                                    .parse::<rsim_routing::bgp::AdminValue>()
                                    .unwrap())
                                .into_iter()
                                .collect::<Vec<_>>(),
                            "{trace}"
                        );
                        assert_eq!(chosen.best.next_hop, Some(ip(wire)), "{trace}");
                        check_gateway(rows, subnet, wire, near, &trace);
                    }
                }
            }
        }
    }
}

fn check_gateway(mut rows: Vec<Candidate>, subnet: &str, wire: &str, near: &str, trace: &str) {
    assert_eq!(rows[0].gateways, [ip(wire)], "{trace}");
    // If the advertised address is off-link its only route
    // is a recursive static through the transit speaker.
    let link = RouteNextHop {
        interface: InterfaceId::new("e0"),
        gateway: None,
        next: FunctionId::new("sink/next"),
    };
    rows.push(Candidate::new(
        pfx(subnet),
        0,
        Route::new(RouteKind::Connected, vec![link.clone()], vec![]),
    ));
    let gateway = if pfx(subnet).contains(ip(wire)) {
        wire
    } else {
        rows.push(Candidate::via(
            pfx(&format!("{wire}/32")),
            1,
            RouteKind::Static,
            vec![ip(near)],
            vec![],
        ));
        near
    };
    let fib = install(rows, false);
    assert_eq!(
        fib.get(&pfx(PREFIX)).unwrap().next_hops(),
        [RouteNextHop {
            gateway: Some(ip(gateway)),
            ..link
        }],
        "{trace}"
    );
}

#[test]
fn an_unread_return_path_can_change_the_middle_router_but_an_unread_exit_alone_cannot() {
    use rsim_core::SourceSpan;
    use rsim_routing::bgp::AsPath;
    let (mut base, _, far) = line(Platform::Iosxe, None, true);
    base.input.seeds[0].path.as_path = AsPath::sequence(&[64500, 64499]);
    base.input.seeds[0]
        .path
        .spans
        .push(SourceSpan::new("source/received", 3, 3));
    let known = base.run();
    let proven = best(&known, "transit", PREFIX).unwrap();
    assert!(
        proven
            .best
            .spans
            .contains(&SourceSpan::new("source/received", 3, 3))
    );
    base.neighbor_mut("transit", far).subnet = PeerSubnet::NotKnown;
    let unavailable = base.run();
    assert_eq!(
        best(&unavailable, "transit", PREFIX).as_ref(),
        Some(&proven)
    );
    assert!(matches!(
        state(&unavailable, "sink", PREFIX),
        Some(RouteState::Unknown(_))
    ));

    base.seed("sink", "192.0.2.254", 64504, PREFIX, &[64504], None);
    base.input.seeds[1].path.as_path_known = false;
    // Enumerate the two relevant histories and both subnet completions.
    // The local-AS loop removes the return path altogether. Otherwise
    // the two-AS return path outranks the three-AS source at transit.
    for looped in [false, true] {
        for subnet in [
            PeerSubnet::Connected(pfx("192.0.2.0/24")),
            PeerSubnet::Unconnected,
        ] {
            let mut completion = base.clone();
            let seed = &mut completion.input.seeds[1].path;
            seed.as_path_known = true;
            if looped {
                seed.as_path = AsPath::sequence(&[64504, 64503]);
            }
            completion.neighbor_mut("transit", far).subnet = subnet;
            let resolved = completion.run();
            let expected = if looped {
                vec![64501, 64500, 64499]
            } else {
                vec![64503, 64504]
            };
            assert_eq!(
                best(&resolved, "transit", PREFIX).unwrap().best.as_path,
                AsPath::sequence(&expected)
            );
        }
    }
    let unknown = base.run();
    assert!(matches!(
        state(&unknown, "transit", PREFIX),
        Some(RouteState::Unknown(_))
    ));
    assert!(matches!(
        state(&unknown, "sink", PREFIX),
        Some(RouteState::Unknown(_))
    ));
    let Some(RouteState::Unknown(reason)) = state(&unavailable, "sink", PREFIX) else {
        unreachable!()
    };
    assert!(
        reason
            .details
            .iter()
            .any(|d| d.contains("subnet") && d.contains(far)),
        "{reason}"
    );
    for d in ["transit", "sink"] {
        let Some(RouteState::Unknown(reason)) = state(&unknown, d, PREFIX) else {
            unreachable!()
        };
        assert!(
            reason
                .details
                .iter()
                .any(|r| r.contains("as path of the path from 192.0.2.254 at sink")),
            "{d} {reason}"
        );
    }
}
