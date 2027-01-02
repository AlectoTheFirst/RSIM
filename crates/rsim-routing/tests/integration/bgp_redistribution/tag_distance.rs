//! External OSPF routes admitted to BGP and exported to another process.

use super::*;
use rsim_core::{FunctionId, InterfaceId, SourceSpan};
use rsim_functions::{Route, RouteKind, RouteNextHop, RouteProtocol};
use rsim_routing::bgp::{
    AttributeEvidence, BaseBgp, Community, CommunityLine, CommunityList, CommunityTerm, Reason,
    Seed, SetAction, compute_on,
};
use rsim_routing::{Candidate, install};

const TARGET: &str = "203.0.113.0/25";
const OTHER: &str = "203.0.113.128/25";
const CONTROL: &str = "198.51.100.128/25";

#[derive(Clone, Copy, Debug)]
enum Tag {
    Known(u32),
    Disputed,
    Missing,
}

fn external(vrf: &str, tag: Tag) -> IgpRoute {
    let process = "1".into();
    let route_type = OspfRouteType::External2;
    let source = match tag {
        Tag::Disputed => IgpSource::OspfTags {
            process,
            route_type,
            tags: [7, 42].into(),
        },
        _ => IgpSource::Ospf {
            process,
            route_type,
        },
    };
    let mut r = route("edge", vrf, TARGET, source, 30);
    if let Tag::Known(t) = tag {
        r.tag = Some(t);
    }
    r.next_hop = Some(ip("198.51.100.1"));
    r.spans.push(SourceSpan::line("edge/lsdb", 11));
    if matches!(tag, Tag::Disputed) {
        r.spans.push(SourceSpan::line("adjacent/lsdb", 17));
    }
    r
}

fn policy(p: &mut BgpProcess, name: &str, clauses: Vec<Clause>) {
    p.policy.policies.insert(
        name.into(),
        RoutePolicy {
            name: name.into(),
            body: PolicyBody::RouteMap(clauses),
            spans: vec![SourceSpan::line(name, 10)],
        },
    );
}

fn redistribute_external(p: &mut BgpProcess, filter: bool) {
    let mut spec = redistribute(RedistSource::Ospf(Some("1".into())), filter.then_some("IN"));
    spec.ospf_match = Some([OspfRouteType::External2].into());
    p.redistributions.push(spec);
    if filter {
        let clauses = [(10, 42), (20, 8)]
            .into_iter()
            .map(|(seq, tag)| {
                let mut c = Clause::new(seq, true);
                c.matches.push(MatchTerm::Tag(vec![u32::from(tag)]));
                c.sets
                    .push(SetAction::CommunityAdd(vec![Community::new(65001, tag)]));
                c
            })
            .collect();
        policy(p, "IN", clauses);
    }
}

fn run(lab: &Lab, previous: &mut Option<(Lab, BgpResult)>) -> BgpResult {
    let fresh = lab.run();
    if let Some((before, result)) = previous.as_ref() {
        let base = BaseBgp {
            input: &before.input,
            igp: &before.igp,
            result,
        };
        assert_eq!(compute_on(&lab.input, &lab.igp, &base).unwrap(), fresh);
    }
    *previous = Some((lab.clone(), fresh.clone()));
    fresh
}

fn candidates(lab: &Lab, r: &BgpResult, device: &str, vrf: &str) -> Vec<Candidate> {
    install_candidates(r, &lab.input.processes)
        .remove(&(device.into(), vrf.into()))
        .unwrap_or_default()
}

fn conditional(row: Option<RouteState>, tag: Tag) {
    let Some(RouteState::Unknown(u)) = row else {
        panic!("expected different BGP decisions for the two tag values, got {row:?}");
    };
    assert!(
        matches!(
            u.reason,
            Reason::PolicyClauseNotEvaluated | Reason::ConvergenceNotDetermined
        ),
        "{u}"
    );
    if matches!(tag, Tag::Disputed) {
        let detail = u.to_string();
        assert!(
            detail.contains("tag") && detail.contains('7') && detail.contains("42"),
            "{u}"
        );
    } else {
        assert!(u.details.iter().any(|d| d.contains("Tag([42])")), "{u}");
    }
}

#[test]
fn export_checks_the_community_of_the_same_tag_that_passed_redistribution() {
    let mut previous = None;
    let mut lab = Lab::default();
    let edge = lab.router("edge", Platform::Iosxe, 65001, "192.0.2.1");
    redistribute_external(edge, true);
    let mut control = Clause::new(10, true);
    control
        .matches
        .push(MatchTerm::PrefixSet(PrefixList::set(&[(
            pfx(CONTROL),
            25,
            25,
        )])));
    let mut by_community = Clause::new(20, true);
    by_community.matches.push(MatchTerm::CommunityList {
        names: vec!["EXPORT".into()],
        every: false,
    });
    policy(edge, "OUT", vec![control, by_community]);
    lab.router("peer", Platform::Iosxe, 65002, "192.0.2.2");
    lab.peer("edge", "192.0.2.1", "peer", "192.0.2.2");
    lab.neighbor_mut("edge", "192.0.2.2").export_policy = Some("OUT".into());
    lab.originate("edge", CONTROL);

    // Redistribution rejects 7 and maps 42 to 65001:42. A missing tag
    // also allows 8, outside the two surviving observations.
    for tag in [
        Tag::Known(7),
        Tag::Known(42),
        Tag::Known(8),
        Tag::Missing,
        Tag::Disputed,
    ] {
        lab.input.igp_routes = vec![external("default", tag)];
        for wanted in [8, 42, 8] {
            let community = Community::new(65001, wanted);
            lab.proc("edge").policy.community_lists.insert(
                "EXPORT".into(),
                CommunityList::new(vec![CommunityLine {
                    seq: 10,
                    permit: true,
                    term: CommunityTerm::All(vec![community]),
                }]),
            );
            let r = run(&lab, &mut previous);
            assert!(candidates(&lab, &r, "edge", "default").is_empty());
            assert_eq!(as_path_of(&r, "peer", CONTROL), Some(vec![65001]));
            match tag {
                Tag::Known(7) => assert!(state(&r, "edge", TARGET).is_none()),
                Tag::Known(t) => {
                    let origin = best(&r, "edge", TARGET).unwrap().best;
                    assert_eq!(origin.tag, Some(t));
                    assert_eq!(
                        origin.communities,
                        BTreeSet::from([Community::new(65001, t.try_into().unwrap())])
                    );
                }
                _ => conditional(state(&r, "edge", TARGET), tag),
            }
            let installed = candidates(&lab, &r, "peer", "default");
            let row = installed.iter().find(|c| c.prefix == pfx(TARGET));
            let received = state(&r, "peer", TARGET);
            let advertised = match tag {
                Tag::Known(t) => Some(t == u32::from(wanted)),
                Tag::Disputed if wanted == 8 => Some(false),
                Tag::Disputed | Tag::Missing => None,
            };
            assert_eq!(
                installed.len(),
                if advertised == Some(false) { 1 } else { 2 }
            );
            let control = installed.iter().find(|c| c.prefix == pfx(CONTROL)).unwrap();
            assert_eq!(control.gateways, [ip("192.0.2.1")]);
            assert_eq!(control.distance, 20);
            assert_eq!(control.route.unknown_reason(), None);
            match advertised {
                Some(true) => {
                    let Some(RouteState::Selected(s)) = received else {
                        panic!("missing import for {tag:?}");
                    };
                    assert_eq!(s.best.next_hop, Some(ip("192.0.2.1")));
                    assert_eq!(s.best.tag, None);
                    assert_eq!(s.best.tag_choices(), None);
                    assert_eq!(s.best.communities, BTreeSet::from([community]));
                    assert!(s.best.spans.contains(&SourceSpan::line("edge/lsdb", 11)));
                    assert_eq!(row.unwrap().gateways, [ip("192.0.2.1")]);
                }
                None => {
                    conditional(received, tag);
                    let candidate = row.unwrap();
                    assert_eq!(candidate.distance, 20);
                    assert!(candidate.gateways.is_empty());
                    assert!(candidate.route.unknown_reason().is_some());
                }
                Some(false) => {
                    assert!(received.is_none(), "{tag:?} exported {received:?}");
                    assert!(row.is_none());
                }
            }
        }
    }
}

fn leak(tag: Tag, filter: bool) -> Lab {
    let mut lab = Lab::default();
    let mut a = BgpProcess::new(
        "edge",
        "A",
        Some(Platform::Iosxe),
        Asn(65001),
        v4("192.0.2.1"),
    );
    a.targets.export = [rt("65001:1")].into();
    redistribute_external(&mut a, filter);
    let mut b = BgpProcess::new(
        "edge",
        "B",
        Some(Platform::Iosxe),
        Asn(65001),
        v4("192.0.2.1"),
    );
    b.targets.import = [rt("65001:1")].into();
    b.targets.spans.push(SourceSpan::line("edge/B", 30));
    lab.input.processes = vec![a, b];
    lab.input.igp_routes.push(external("A", tag));
    lab
}

#[test]
fn a_vrf_import_keeps_the_source_and_route_target_but_clears_the_process_tag() {
    let mut previous = None;
    for tag in [Tag::Known(42), Tag::Disputed, Tag::Missing, Tag::Known(7)] {
        let lab = leak(tag, false);
        let r = run(&lab, &mut previous);
        let origin = selected(&r, "edge", "A", TARGET).unwrap();
        match tag {
            Tag::Known(t) => assert_eq!(origin.best.tag, Some(t)),
            Tag::Disputed => assert_eq!(origin.best.tag_choices(), Some([7, 42].as_slice())),
            Tag::Missing => assert_eq!(origin.best.tag_evidence, AttributeEvidence::Unread),
        }
        let imported = selected(&r, "edge", "B", TARGET).unwrap();
        let path = &imported.best;
        assert_eq!(path.peer.kind, SessionKind::Ibgp);
        assert_eq!(path.next_hop, Some(ip("198.51.100.1")));
        assert_eq!(path.leaked.as_ref().unwrap().vrf, "A");
        assert!(
            path.ext_communities
                .contains(&ExtCommunity::RouteTarget(rt("65001:1")))
        );
        assert!(path.spans.contains(&SourceSpan::line("edge/lsdb", 11)));
        assert_eq!(
            path.spans.contains(&SourceSpan::line("adjacent/lsdb", 17)),
            matches!(tag, Tag::Disputed)
        );
        assert!(path.spans.contains(&SourceSpan::line("edge/B", 30)));
        assert_eq!(path.tag, None);
        assert_eq!(path.tag_choices(), None);
        assert_eq!(path.tag_evidence, AttributeEvidence::Known);
    }
}

#[test]
fn an_unrelated_session_cannot_lower_the_distance_of_a_conditional_vrf_import() {
    let mut previous = None;
    let ospf = RouteKind::Learned(RouteProtocol::Ospf);
    let via = RouteNextHop {
        interface: InterfaceId::new("B/inside"),
        gateway: Some(ip("198.51.100.10")),
        next: FunctionId::new("edge/B/inside"),
    };
    for tag in [Tag::Known(7), Tag::Known(42), Tag::Disputed] {
        for (peer_as, direct) in [
            (None, false),
            (Some(65001), false),
            (Some(65002), false),
            (Some(65002), true),
            (Some(65002), false),
            (None, false),
        ] {
            let mut lab = leak(tag, true);
            if let Some(asn) = peer_as {
                lab.router("peer", Platform::Iosxe, asn, "192.0.2.2");
                lab.peer("edge", "192.0.2.1", "peer", "192.0.2.2");
                lab.input.sessions[0].a.vrf = "A".into();
                lab.originate("peer", CONTROL);
            }
            if direct {
                lab.input.processes[1]
                    .neighbors
                    .insert(ip("192.0.2.10"), neighbor("192.0.2.10", 65003, "192.0.2.9"));
                lab.input.seeds.push(Seed {
                    device: "edge".into(),
                    vrf: "B".into(),
                    neighbor: ip("192.0.2.10"),
                    key: key(TARGET),
                    path: ebgp("192.0.2.10", &[65003]),
                    received: true,
                });
            }
            let r = run(&lab, &mut previous);
            if peer_as.is_some() {
                assert_eq!(
                    selected(&r, "edge", "A", CONTROL).unwrap().best.next_hop,
                    Some(ip("192.0.2.2"))
                );
            }
            assert!(
                candidates(&lab, &r, "edge", "A")
                    .iter()
                    .all(|c| c.prefix != pfx(TARGET))
            );
            // Only 42 creates an import. Its empty AS path beats the
            // direct peer's single AS. That peer wins when 7 suppresses
            // the import. The unrelated session has no route to TARGET.
            let expected = match tag {
                Tag::Known(7) if !direct => None,
                Tag::Known(42) => Some(200),
                _ if direct => Some(20),
                _ => Some(200),
            };
            let mut rows = candidates(&lab, &r, "edge", "B");
            let distance = rows
                .iter()
                .find(|c| c.prefix == pfx(TARGET))
                .map(|c| c.distance);
            assert_eq!(distance, expected, "{peer_as:?} {direct} {tag:?}");
            if matches!(tag, Tag::Disputed) {
                conditional(get(&r, &at("edge", "B", TARGET)), tag);
                let pos = r.routes.at("edge", "B", &key(TARGET)).unwrap();
                let profile = lab.input.processes[1].profile().unwrap();
                assert_eq!(
                    r.unknown_install_distance(pos, Some(&profile), 20),
                    expected
                );
            }
            rows.push(Candidate::new(
                pfx(TARGET),
                110,
                Route::new(ospf, vec![via.clone()], vec![]),
            ));
            let link = RouteNextHop {
                interface: InterfaceId::new("B/outside"),
                gateway: None,
                next: FunctionId::new("edge/B/outside"),
            };
            rows.push(Candidate::new(
                pfx("192.0.2.8/30"),
                0,
                Route::new(RouteKind::Connected, vec![link.clone()], vec![]),
            ));
            let fib = install(rows, false);
            let installed = fib.get(&pfx(TARGET)).unwrap();
            if direct && matches!(tag, Tag::Disputed) {
                assert!(installed.unknown_reason().is_some());
            } else if direct && matches!(tag, Tag::Known(7)) {
                assert_eq!(installed.kind, RouteKind::Learned(RouteProtocol::Bgp));
                assert_eq!(
                    installed.next_hops(),
                    [RouteNextHop {
                        gateway: Some(ip("192.0.2.10")),
                        ..link
                    }]
                );
            } else {
                assert_eq!(installed.kind, ospf);
                assert_eq!(installed.next_hops(), std::slice::from_ref(&via));
                assert!(installed.unknown_reason().is_none());
            }
        }
    }
}

#[test]
fn frr_compares_the_redistribution_distance_per_prefix_before_weight() {
    // FRR 10.6, BGP Route Selection, step 0. Both eBGP paths have
    // distance 20. The preferred source switches independently per /25.
    let mut lab = Lab::default();
    let p = lab.router("edge", Platform::FrrTraditional, 65001, "192.0.2.1");
    p.options.frr_release = Some((10, 6));
    p.options.ebgp_requires_policy = Some(false);
    p.redistributions
        .push(redistribute(RedistSource::Ospf(None), None));
    for (n, prefix) in [(0, TARGET), (1, OTHER)] {
        let mut igp = route("edge", "default", prefix, OSPF, 30);
        igp.spans.push(SourceSpan::line("ospf", 10 + n));
        lab.input.igp_routes.push(igp);
        lab.seed("edge", "192.0.2.2", 65002, prefix, &[65002], None);
        lab.input
            .seeds
            .last_mut()
            .unwrap()
            .path
            .spans
            .push(SourceSpan::line("peer", 20 + n));
    }
    let mut previous = None;
    for distances in [[10, 10], [10, 110], [110, 110], [110, 10], [10, 10]] {
        for (row, distance) in lab.input.igp_routes.iter_mut().zip(distances) {
            row.distance = Some(distance);
        }
        let result = run(&lab, &mut previous);
        let rows = candidates(&lab, &result, "edge", "default");
        for ((n, prefix), distance) in [(0, TARGET), (1, OTHER)].into_iter().zip(distances) {
            let selection = best(&result, "edge", prefix).unwrap();
            let installed = rows.iter().find(|c| c.prefix == pfx(prefix));
            if distance < 20 {
                assert_eq!(
                    selection.best.peer.kind,
                    SessionKind::Local(LocalOrigin::Redistribute)
                );
                assert!(
                    selection
                        .best
                        .spans
                        .contains(&SourceSpan::line("ospf", 10 + n))
                );
                assert!(installed.is_none());
            } else {
                assert_eq!(selection.best.peer.kind, SessionKind::Ebgp);
                assert_eq!(selection.best.next_hop, Some(ip("192.0.2.2")));
                assert!(
                    selection
                        .best
                        .spans
                        .contains(&SourceSpan::line("peer", 20 + n))
                );
                let candidate = installed.unwrap();
                assert_eq!(candidate.distance, 20);
                assert_eq!(candidate.gateways, [ip("192.0.2.2")]);
            }
        }
    }
}
