//! The decision function, the BGP profiles and the AS numbers.
//!
//! The decision cases are ported from HST `tests/test_simul_bestpath.py`
//! with documentation addresses, and the AS number cases from HST
//! `tests/test_bgp_asdot.py`. The expected results are not confirmed
//! against a device.

use crate::bgp_common;

use bgp_common::{ebgp, ibgp, ip, key, path, v4};
use rsim_routing::Platform;
use rsim_routing::bgp::{
    AsPath, AsSegment, Asn, BgpOptions, BgpOrigin, BgpPath, BgpProcess, BgpProfile, Decision,
    DecisionStage, DecisionStep, Direction, Family, LocalAs, LocalOrigin, MatchReads, Neighbor,
    PolicyResult, Reason, RoutingStage, SegmentKind, SessionKind, UndefinedPolicy, decide,
    neighbor_policy,
};

const PLATFORMS: [Platform; 5] = [
    Platform::Iosxe,
    Platform::Nxos,
    Platform::Iosxr,
    Platform::FrrTraditional,
    Platform::FrrDatacenter,
];

fn best_of(c: &[BgpPath], options: &BgpOptions, platform: Platform) -> Decision {
    decide(c, options, Some(&BgpProfile::of(platform)))
}

/// The index of the path that wins, in both orders of the 2 paths. `None`
/// for a tie.
fn preferred(a: &BgpPath, b: &BgpPath) -> Option<usize> {
    let pick = |c: &[BgpPath]| match best_of(c, &BgpOptions::default(), Platform::Iosxe) {
        Decision::Best { best, .. } => Some(best),
        Decision::Tie { .. } => None,
        other => panic!("{other:?}"),
    };
    let forward = pick(&[a.clone(), b.clone()]);
    let backward = pick(&[b.clone(), a.clone()]).map(|i| 1 - i);
    assert_eq!(forward, backward);
    forward
}

fn local(kind: LocalOrigin) -> BgpPath {
    let mut p = path(SessionKind::Local(kind), "192.0.2.254", &[]);
    p.peer.address = None;
    p
}

#[test]
fn an_unread_community_on_a_lower_weight_path_cannot_change_the_iosxe_winner() {
    use rsim_routing::bgp::Community;
    let mut high = ebgp("192.0.2.1", &[64500]);
    high.weight = 100;
    let mut low = ebgp("192.0.2.5", &[64500]);
    low.communities_known = false;
    assert_eq!(preferred(&high, &low), Some(0));
    for platform in [Platform::Nxos, Platform::FrrTraditional] {
        let winner = |a: &BgpPath, b: &BgpPath, expected: Option<usize>| {
            for (paths, wanted) in [
                ([a.clone(), b.clone()], expected),
                ([b.clone(), a.clone()], expected.map(|i| 1 - i)),
            ] {
                match best_of(&paths, &BgpOptions::default(), platform) {
                    Decision::Best { best, .. } => assert_eq!(Some(best), wanted, "{platform:?}"),
                    Decision::Unknown(u) if wanted.is_none() => {
                        assert_eq!(u.reason, Reason::PathAttributesNotCollected)
                    }
                    result => panic!("{platform:?} {paths:?}: {result:?}"),
                }
            }
        };
        let mut candidate = low.clone();
        candidate.as_path = AsPath::sequence(&[]);
        for weight in [0, 100] {
            candidate.weight = weight;
            let clean_wins = weight == 100;
            winner(&high, &candidate, (!clean_wins).then_some(0));
            let mut observed = candidate.clone();
            observed.communities_known = true;
            winner(&high, &observed, Some(usize::from(clean_wins)));
            observed.communities.insert(Community::GRACEFUL_SHUTDOWN);
            if platform == Platform::FrrTraditional {
                observed.local_pref = Some(0);
            }
            winner(&high, &observed, Some(0));
        }
        winner(&high, &low, Some(0));
    }
    low.communities_known = true;
    for value in [
        None,
        Some(Community::GRACEFUL_SHUTDOWN),
        Some(Community::NO_ADVERTISE),
    ] {
        low.communities = value.into_iter().collect();
        assert_eq!(preferred(&high, &low), Some(0));
    }
}

#[test]
fn weight_wins_first() {
    let mut a = ebgp("192.0.2.1", &[64500]);
    a.weight = 100;
    let mut b = ebgp("192.0.2.2", &[64500]);
    b.local_pref = Some(500);
    assert_eq!(preferred(&a, &b), Some(0));
}

fn local_preference_beats_as_path_length() {
    let mut a = ibgp("192.0.2.1", &[64500, 64501, 64502]);
    a.local_pref = Some(200);
    let b = ibgp("192.0.2.2", &[64500]);
    assert_eq!(preferred(&a, &b), Some(0));
}

#[test]
fn local_origination_ranks_after_local_preference_and_before_as_path_length() {
    crate::cases::check!(
        local_origination_ranks_after_local_preference_and_before_as_path_length_case,
        local_preference_beats_as_path_length,
    );
}

fn local_origination_ranks_after_local_preference_and_before_as_path_length_case() {
    let network = local(LocalOrigin::Network);
    let mut learned = ibgp("192.0.2.1", &[]);
    assert_eq!(preferred(&network, &learned), Some(0));
    learned.local_pref = Some(200);
    assert_eq!(preferred(&network, &learned), Some(1));
}

#[test]
fn a_network_path_ranks_above_an_aggregate_on_cisco_and_equal_to_it_on_frr() {
    let network = local(LocalOrigin::Network);
    let aggregate = local(LocalOrigin::Aggregate);
    assert_eq!(preferred(&network, &aggregate), Some(0));
    assert_eq!(preferred(&aggregate, &ibgp("192.0.2.1", &[])), Some(0));
    for platform in [Platform::FrrTraditional, Platform::FrrDatacenter] {
        let d = best_of(
            &[aggregate.clone(), network.clone()],
            &BgpOptions::default(),
            platform,
        );
        assert!(
            matches!(
                d,
                Decision::Tie {
                    step: DecisionStep::NeighborAddress,
                    ..
                }
            ),
            "{d:?}"
        );
    }
}

#[test]
fn the_shorter_as_path_wins_and_an_as_set_counts_1_and_a_confederation_segment_0() {
    let short = ebgp("192.0.2.1", &[64500]);
    assert_eq!(
        preferred(&short, &ebgp("192.0.2.2", &[64500, 64501])),
        Some(0)
    );
    let seg = |kind, asns: &[u32]| AsSegment {
        kind,
        asns: asns.iter().map(|&a| Asn(a)).collect(),
    };
    let with_set = AsPath {
        segments: vec![
            seg(SegmentKind::Sequence, &[64500]),
            seg(SegmentKind::Set, &[64501, 64502, 64503]),
        ],
    };
    assert_eq!(with_set.len(), 2);
    let with_confed = AsPath {
        segments: vec![
            seg(SegmentKind::ConfedSequence, &[65001, 65002]),
            seg(SegmentKind::Sequence, &[64500]),
        ],
    };
    assert_eq!(with_confed.len(), 1);
    let mut a = ibgp("192.0.2.1", &[]);
    a.as_path = with_set;
    let mut b = ibgp("192.0.2.2", &[]);
    b.as_path = with_confed;
    b.igp_cost = 50;
    assert_eq!(preferred(&a, &b), Some(1));
}

#[test]
fn the_origin_ranks_igp_over_egp_over_incomplete() {
    let mut igp = ibgp("192.0.2.3", &[64500]);
    igp.origin = BgpOrigin::Igp;
    let mut egp = ibgp("192.0.2.2", &[64500]);
    egp.origin = BgpOrigin::Egp;
    let mut incomplete = ibgp("192.0.2.1", &[64500]);
    incomplete.origin = BgpOrigin::Incomplete;
    assert_eq!(preferred(&igp, &egp), Some(0));
    assert_eq!(preferred(&egp, &incomplete), Some(0));
}

#[test]
fn ebgp_beats_ibgp_and_confederation_ebgp() {
    let e = ebgp("192.0.2.9", &[64500]);
    assert_eq!(preferred(&e, &ibgp("192.0.2.1", &[64500])), Some(0));
    let confed = path(SessionKind::ConfedEbgp, "192.0.2.2", &[64500]);
    assert_eq!(preferred(&e, &confed), Some(0));
    let d = best_of(
        &[confed, ibgp("192.0.2.1", &[64500])],
        &BgpOptions::default(),
        Platform::Iosxe,
    );
    assert!(
        matches!(
            d,
            Decision::Best {
                best: 1,
                step: Some(DecisionStep::RouterId),
                ..
            }
        ),
        "{d:?}"
    );
}

#[test]
fn the_lower_med_wins_within_the_same_neighbour_as_only() {
    crate::cases::check!(
        the_lower_med_wins_within_the_same_neighbour_as_only_case,
        med_is_compared_before_ebgp_over_ibgp,
        always_compare_med_compares_across_neighbour_ases,
    );
}

fn the_lower_med_wins_within_the_same_neighbour_as_only_case() {
    let mut low = ibgp("192.0.2.2", &[64500, 3]);
    low.med = Some(10);
    let mut high = ibgp("192.0.2.1", &[64500, 4]);
    high.med = Some(50);
    assert_eq!(preferred(&low, &high), Some(0));
    let mut other = ebgp("192.0.2.1", &[64501, 4]);
    other.med = Some(10);
    let mut first = ebgp("192.0.2.2", &[64500, 3]);
    first.med = Some(50);
    for paths in [[first.clone(), other.clone()], [other, first]] {
        assert!(
            matches!(best_of(&paths,&BgpOptions::default(),Platform::Iosxe),
            Decision::Tie{step:DecisionStep::OldestPath,tied,..} if tied==[0,1])
        );
    }
}

#[test]
fn the_med_of_confederation_paths_compares_with_med_confed_on_cisco_and_always_on_frr() {
    let confed = |addr: &str, member: u32, med: u32| {
        let mut p = path(SessionKind::ConfedEbgp, addr, &[]);
        p.as_path = rsim_routing::bgp::AsPath::default().prepend_confed(Asn(member));
        p.med = Some(med);
        p
    };
    let step = |a: &BgpPath, b: &BgpPath, options: &BgpOptions, platform| match best_of(
        &[a.clone(), b.clone()],
        options,
        platform,
    ) {
        Decision::Best { best, step, .. } => (best, step),
        d => panic!("{d:?}"),
    };
    let plain = BgpOptions::default();
    let med_confed = BgpOptions {
        med_confed: true,
        ..BgpOptions::default()
    };
    let a = confed("192.0.2.2", 65001, 50);
    let b = confed("192.0.2.1", 65002, 10);
    let c = confed("192.0.2.1", 65001, 10);
    for x in [&b, &c] {
        assert_eq!(
            step(&a, x, &plain, Platform::Iosxe),
            (1, Some(DecisionStep::RouterId))
        );
        assert_eq!(
            step(&a, x, &med_confed, Platform::Iosxe),
            (1, Some(DecisionStep::Med))
        );
        assert_eq!(
            step(&a, x, &plain, Platform::FrrTraditional),
            (1, Some(DecisionStep::Med))
        );
    }
}

fn med_is_compared_before_ebgp_over_ibgp() {
    let mut e = ebgp("192.0.2.1", &[64500]);
    e.med = Some(100);
    let mut i = ibgp("192.0.2.2", &[64500]);
    i.med = Some(50);
    assert_eq!(preferred(&e, &i), Some(1));
}

fn always_compare_med_compares_across_neighbour_ases() {
    let mut a = ebgp("192.0.2.1", &[64500, 3]);
    a.med = Some(50);
    let mut b = ebgp("192.0.2.2", &[64501, 4]);
    b.med = Some(10);
    let options = BgpOptions {
        always_compare_med: true,
        ..BgpOptions::default()
    };
    let d = best_of(&[a, b], &options, Platform::Iosxe);
    assert!(
        matches!(
            d,
            Decision::Best {
                best: 1,
                step: Some(DecisionStep::Med),
                ..
            }
        ),
        "{d:?}"
    );
}

#[test]
fn a_missing_med_is_0_or_the_worst_med_by_missing_as_worst() {
    crate::cases::check!(
        a_missing_med_is_0_or_the_worst_med_by_missing_as_worst_case,
        the_missing_as_worst_default_of_each_profile_is_off,
    );
}

fn a_missing_med_is_0_or_the_worst_med_by_missing_as_worst_case() {
    let missing = ibgp("192.0.2.2", &[64500]);
    let mut explicit = ibgp("192.0.2.1", &[64500]);
    explicit.med = Some(10);
    assert_eq!(preferred(&missing, &explicit), Some(0));
    let worst = BgpOptions {
        missing_as_worst: Some(true),
        ..BgpOptions::default()
    };
    for platform in PLATFORMS {
        let d = best_of(&[missing.clone(), explicit.clone()], &worst, platform);
        assert!(
            matches!(
                d,
                Decision::Best {
                    best: 1,
                    step: Some(DecisionStep::Med),
                    ..
                }
            ),
            "{d:?}"
        );
    }
}

fn the_lower_igp_cost_wins() {
    let mut near = ibgp("192.0.2.2", &[64500]);
    near.igp_cost = 5;
    let mut far = ibgp("192.0.2.1", &[64500]);
    far.igp_cost = 50;
    assert_eq!(preferred(&near, &far), Some(0));
}

#[test]
fn two_ebgp_paths_equal_through_the_igp_cost_tie_unless_compare_routerid() {
    let a = ebgp("192.0.2.2", &[64500]);
    let b = ebgp("192.0.2.1", &[64501]);
    let d = best_of(
        &[a.clone(), b.clone()],
        &BgpOptions::default(),
        Platform::Iosxe,
    );
    assert!(
        matches!(&d, Decision::Tie { tied, step: DecisionStep::OldestPath, .. } if tied == &[0, 1]),
        "{d:?}"
    );
    let rid = BgpOptions {
        compare_routerid: true,
        ..BgpOptions::default()
    };
    let d = best_of(&[a, b], &rid, Platform::Iosxe);
    assert!(
        matches!(
            d,
            Decision::Best {
                best: 1,
                step: Some(DecisionStep::RouterId),
                ..
            }
        ),
        "{d:?}"
    );
}

#[test]
fn the_originator_id_then_the_cluster_list_then_the_neighbour_address_break_an_ibgp_tie() {
    crate::cases::check!(
        the_originator_id_then_the_cluster_list_then_the_neighbour_address_break_an_ibgp_tie_case,
        the_lower_igp_cost_wins,
    );
}

fn the_originator_id_then_the_cluster_list_then_the_neighbour_address_break_an_ibgp_tie_case() {
    let mut low = ibgp("192.0.2.9", &[64500]);
    low.originator_id = Some(v4("192.0.2.1"));
    let mut high = ibgp("192.0.2.1", &[64500]);
    high.originator_id = Some(v4("192.0.2.5"));
    assert_eq!(preferred(&low, &high), Some(0));

    let mut short = ibgp("192.0.2.9", &[64500]);
    short.originator_id = Some(v4("192.0.2.1"));
    let mut long = short.clone();
    long.peer.address = Some(ip("192.0.2.2"));
    long.cluster_list = vec![v4("192.0.2.100")];
    assert_eq!(preferred(&short, &long), Some(0));

    let mut lower = ibgp("192.0.2.9", &[64500]);
    lower.peer.address = Some(ip("192.0.2.3"));
    let mut higher = lower.clone();
    higher.peer.address = Some(ip("192.0.2.4"));
    let d = best_of(&[higher, lower], &BgpOptions::default(), Platform::Iosxe);
    assert!(
        matches!(
            d,
            Decision::Best {
                best: 1,
                step: Some(DecisionStep::NeighborAddress),
                ..
            }
        ),
        "{d:?}"
    );
}

#[test]
fn the_best_path_of_a_candidate_set_and_of_no_candidate() {
    let c = vec![
        ebgp("192.0.2.1", &[64500, 64501, 64502]),
        ebgp("192.0.2.2", &[64500, 64501]),
        ebgp("192.0.2.3", &[64500, 64501, 64502, 64503]),
    ];
    let d = best_of(&c, &BgpOptions::default(), Platform::Iosxe);
    assert!(matches!(d, Decision::Best { best: 1, .. }), "{d:?}");
    assert_eq!(
        best_of(&[], &BgpOptions::default(), Platform::Iosxe),
        Decision::NoCandidate
    );
}

// Multipath.

#[test]
fn frr_confederation_edges_precede_igp_cost_and_share_med_by_member_as() {
    use rsim_routing::bgp::{AttributeEvidence, ScalarEvidence};
    let member = |addr, member, external, med| {
        let mut p = ibgp(addr, &[external]);
        p.as_path.segments.insert(
            0,
            AsSegment {
                kind: SegmentKind::ConfedSequence,
                asns: vec![Asn(member)],
            },
        );
        p.med = Some(med);
        p
    };
    for deterministic in [false, true] {
        let opts = BgpOptions {
            deterministic_med: Some(deterministic),
            ..Default::default()
        };
        let a = member("192.0.2.1", 65002, 100, 50);
        let b = member("192.0.2.2", 65002, 200, 10);
        let c = member("192.0.2.3", 65003, 200, 30);
        for platform in [Platform::FrrTraditional, Platform::FrrDatacenter] {
            for paths in [
                [a.clone(), b.clone(), c.clone()],
                [c.clone(), b.clone(), a.clone()],
            ] {
                let result = best_of(&paths, &opts, platform);
                assert!(
                    matches!(result, Decision::Best { best: 1, .. }),
                    "{result:?}"
                );
            }
            let mut missing = b.clone();
            missing.set_scalars(ScalarEvidence {
                med: AttributeEvidence::Unread,
                ..missing.scalars()
            });
            for reverse in [false, true] {
                for (med, expected) in [
                    (None, None),
                    (Some(49), Some("192.0.2.2")),
                    (Some(51), Some("192.0.2.1")),
                ] {
                    let mut paths = [
                        a.clone(),
                        med.map_or_else(|| missing.clone(), |m| member("192.0.2.2", 65002, 200, m)),
                    ];
                    if reverse {
                        paths.reverse();
                    }
                    let decision = best_of(&paths, &opts, platform);
                    match (decision, expected) {
                        (Decision::Unknown(u), None) => {
                            assert_eq!(u.reason, Reason::PathAttributesNotCollected)
                        }
                        (Decision::Best { best, .. }, Some(peer)) => {
                            assert_eq!(paths[best].peer.address, Some(ip(peer)))
                        }
                        other => panic!("{other:?}"),
                    }
                }
            }
            let mut local = ibgp("192.0.2.1", &[100]);
            local.igp_cost = 10;
            for cost in [10, 20] {
                let mut remote = path(SessionKind::ConfedEbgp, "192.0.2.2", &[100]);
                remote.igp_cost = cost;
                let mut peers = [local.clone(), remote];
                for _ in 0..2 {
                    for (platform, expected) in [
                        (platform, SessionKind::ConfedEbgp),
                        (Platform::Iosxe, SessionKind::Ibgp),
                    ] {
                        let Decision::Best { best, .. } = best_of(&peers, &opts, platform) else {
                            panic!("{peers:?}")
                        };
                        assert_eq!(peers[best].peer.kind, expected);
                    }
                    peers.reverse();
                }
            }
        }
    }
}

#[test]
fn frr_external_multipath_compares_the_peer_as() {
    for platform in [Platform::FrrTraditional, Platform::FrrDatacenter] {
        for (kind, remote, limit, count) in [
            (SessionKind::Ebgp, 65002, 2, 2),
            (SessionKind::Ebgp, 65002, 1, 1),
            (SessionKind::Ebgp, 65005, 2, 1),
            (SessionKind::Ibgp, 65002, 2, 1),
        ] {
            let mut candidates = [
                path(kind, "192.0.2.1", &[65002, 65003]),
                path(kind, "192.0.2.2", &[remote, 65004]),
            ];
            let options = BgpOptions {
                maximum_paths_ebgp: Some(limit),
                maximum_paths_ibgp: Some(limit),
                compare_routerid: true,
                ..Default::default()
            };
            for _ in 0..2 {
                let result = best_of(&candidates, &options, platform);
                let Decision::Best {
                    best, multipath, ..
                } = &result
                else {
                    panic!("{result:?}")
                };
                assert_eq!(candidates[*best].next_hop, Some(ip("192.0.2.1")));
                assert_eq!(multipath.len(), count, "{platform:?} {kind:?} {result:?}");
                let selected = multipath
                    .iter()
                    .map(|&i| {
                        (
                            candidates[i].peer.kind,
                            candidates[i].peer.address,
                            candidates[i].peer.asn,
                        )
                    })
                    .collect::<Vec<_>>();
                let mut expected = vec![(kind, Some(ip("192.0.2.1")), Asn(65002))];
                if count == 2 {
                    expected.push((kind, Some(ip("192.0.2.2")), Asn(remote)));
                }
                assert_eq!(selected, expected);
                candidates.reverse();
            }
        }
    }
}

#[test]
fn maximum_paths_installs_the_equal_paths_with_the_same_as_path_and_distinct_next_hops() {
    let a = ebgp("192.0.2.1", &[64500, 64510]);
    let b = ebgp("192.0.2.2", &[64500, 64510]);
    let mut same_hop = ebgp("192.0.2.3", &[64500, 64510]);
    same_hop.next_hop = a.next_hop;
    let other_path = ebgp("192.0.2.4", &[64501, 64510]);
    let c = vec![a, b, same_hop, other_path];
    let options = BgpOptions {
        maximum_paths_ebgp: Some(4),
        compare_routerid: true,
        ..BgpOptions::default()
    };
    let d = best_of(&c, &options, Platform::Nxos);
    assert!(
        matches!(&d, Decision::Best { best: 0, multipath, multipath_limit: Some(4), .. } if multipath == &[0, 1]),
        "{d:?}"
    );
    let relax = BgpOptions {
        multipath_relax: true,
        ..options.clone()
    };
    let d = best_of(&c, &relax, Platform::Nxos);
    assert!(
        matches!(&d, Decision::Best { multipath, .. } if multipath == &[0, 1, 3]),
        "{d:?}"
    );
    let two = BgpOptions {
        maximum_paths_ebgp: Some(2),
        ..relax
    };
    let d = best_of(&c, &two, Platform::Nxos);
    assert!(
        matches!(&d, Decision::Best { multipath, .. } if multipath == &[0, 1]),
        "{d:?}"
    );
}

#[test]
fn the_default_maximum_paths_is_1_on_cisco_and_a_build_value_on_frr() {
    let c = vec![ebgp("192.0.2.1", &[64500]), ebgp("192.0.2.2", &[64500])];
    for platform in [Platform::Iosxe, Platform::Nxos, Platform::Iosxr] {
        let d = best_of(&c, &BgpOptions::default(), platform);
        assert!(
            matches!(&d, Decision::Tie { multipath, multipath_limit: Some(1), .. } if multipath == &[0]),
            "{d:?}"
        );
    }
    for platform in [Platform::FrrTraditional, Platform::FrrDatacenter] {
        let d = best_of(&c, &BgpOptions::default(), platform);
        assert!(
            matches!(&d, Decision::Tie { multipath, multipath_limit: None, .. } if multipath == &[0, 1]),
            "{d:?}"
        );
    }
}

#[test]
fn an_ibgp_path_is_not_a_multipath_of_an_ebgp_best_path() {
    let mut i = ibgp("192.0.2.1", &[64500]);
    i.local_pref = Some(100);
    let c = vec![ebgp("192.0.2.2", &[64500]), i];
    let options = BgpOptions {
        maximum_paths_ebgp: Some(4),
        maximum_paths_ibgp: Some(4),
        ..BgpOptions::default()
    };
    let d = best_of(&c, &options, Platform::Iosxe);
    assert!(
        matches!(&d, Decision::Best { best: 0, multipath, .. } if multipath == &[0]),
        "{d:?}"
    );
}

// Paths with attributes that are not collected, and no profile.

#[test]
fn a_comparison_with_a_path_whose_attributes_are_not_collected_is_unknown() {
    let mut seed = ebgp("192.0.2.1", &[64500]);
    seed.attributes_collected = false;
    let d = best_of(&[seed.clone()], &BgpOptions::default(), Platform::Iosxe);
    assert!(
        matches!(
            d,
            Decision::Best {
                best: 0,
                step: None,
                ..
            }
        ),
        "{d:?}"
    );
    let d = best_of(
        &[ebgp("192.0.2.2", &[64500]), seed],
        &BgpOptions::default(),
        Platform::Iosxe,
    );
    let Decision::Unknown(u) = d else {
        panic!("{d:?}")
    };
    assert_eq!(u.reason, Reason::PathAttributesNotCollected);
    assert_eq!(u.details, ["path from 192.0.2.1".to_string()].into());
    for (pref, winner) in [(99, 1), (101, 0)] {
        let mut complete = ebgp("192.0.2.1", &[64500]);
        complete.local_pref = Some(pref);
        let d = best_of(
            &[complete, ebgp("192.0.2.2", &[64500])],
            &BgpOptions::default(),
            Platform::Iosxe,
        );
        assert!(
            matches!(d,Decision::Best{best,step:Some(DecisionStep::LocalPreference),..} if best==winner)
        );
    }
}

#[test]
fn a_platform_with_no_profile_gives_no_bgp_profile() {
    let d = decide(&[ebgp("192.0.2.1", &[64500])], &BgpOptions::default(), None);
    let Decision::Unknown(u) = d else {
        panic!("{d:?}")
    };
    assert_eq!(u.reason, Reason::NoBgpProfile);
    let mut p = BgpProcess::new("r1", "default", None, Asn(64496), v4("192.0.2.254"));
    p.options = BgpOptions::default();
    let stage = DecisionStage {
        process: &p,
        key: key("192.0.2.0/24"),
    };
    assert!(matches!(
        stage.run(&vec![ebgp("192.0.2.1", &[64500])]),
        Decision::Unknown(u) if u.reason==Reason::NoBgpProfile
    ));
    use rsim_routing::bgp::ObjectRef;
    assert_eq!(
        stage.reads(),
        [
            ObjectRef::Profile(None),
            ObjectRef::Process {
                device: "r1".into(),
                vrf: "default".into()
            },
            ObjectRef::Candidates {
                device: "r1".into(),
                vrf: "default".into(),
                key: key("192.0.2.0/24")
            }
        ]
        .into()
    );
}

// The profile values.

/// HST `simul/platforms.py` `_EBGP_REQUIRES_POLICY` and FRR
/// `bgpd/bgp_vty.c` `BGP_EBGP_REQUIRES_POLICY`.
#[test]
fn an_ebgp_session_with_no_policy_drops_on_iosxr_and_frr_traditional_and_permits_elsewhere() {
    for (platform, permits) in [
        (Platform::Iosxe, true),
        (Platform::Nxos, true),
        (Platform::Iosxr, false),
        (Platform::FrrTraditional, false),
        (Platform::FrrDatacenter, true),
    ] {
        let mut proc_ = BgpProcess::new(
            "r1",
            "default",
            Some(platform),
            Asn(64496),
            v4("192.0.2.254"),
        );
        let n = Neighbor::new(ip("192.0.2.1"), Asn(64500));
        proc_.neighbors.insert(n.address, n.clone());
        let profile = proc_.profile();
        let path = ebgp("192.0.2.1", &[64500]);
        for direction in [Direction::Import, Direction::Export] {
            let r = neighbor_policy(
                &proc_,
                &n,
                direction,
                &key("192.0.2.0/24"),
                &path,
                profile.as_ref(),
            );
            assert_eq!(
                r,
                if permits {
                    PolicyResult::Permit(path.clone())
                } else {
                    PolicyResult::Deny
                },
                "{platform:?}"
            );
        }
        let mut internal = n.clone();
        internal.remote_as = proc_.asn;
        let r = neighbor_policy(
            &proc_,
            &internal,
            Direction::Import,
            &key("192.0.2.0/24"),
            &path,
            profile.as_ref(),
        );
        assert_eq!(
            r,
            PolicyResult::Permit(path.clone()),
            "iBGP on {platform:?}"
        );
    }
}

#[test]
fn vyos_ebgp_requires_policy_overrides_the_frr_default_and_cisco_ignores_it() {
    let options = |v| BgpOptions {
        ebgp_requires_policy: Some(v),
        ..BgpOptions::default()
    };
    let t = BgpProfile::of(Platform::FrrTraditional);
    let d = BgpProfile::of(Platform::FrrDatacenter);
    assert!(t.no_policy_permits(SessionKind::Ebgp, &options(false)));
    assert!(!d.no_policy_permits(SessionKind::Ebgp, &options(true)));
    assert!(t.no_policy_permits(SessionKind::ConfedEbgp, &BgpOptions::default()));
    assert!(BgpProfile::of(Platform::Iosxe).no_policy_permits(SessionKind::Ebgp, &options(true)));
    assert!(!BgpProfile::of(Platform::Iosxr).no_policy_permits(SessionKind::Ebgp, &options(false)));
}

/// FRR `bgpd/bgp_vty.c` gives the default on for the datacenter profile
/// only. The NX-OS command references give `bestpath med non-deterministic`
/// as disabled by default. IOS-XE off and IOS-XR always on are not
/// confirmed against a device.
fn the_deterministic_med_default_of_each_profile() {
    for (platform, default, fixed) in [
        (Platform::Iosxe, false, false),
        (Platform::Nxos, true, false),
        (Platform::Iosxr, true, true),
        (Platform::FrrTraditional, false, false),
        (Platform::FrrDatacenter, true, false),
    ] {
        let p = BgpProfile::of(platform);
        assert_eq!(
            p.deterministic_med(&BgpOptions::default()),
            default,
            "{platform:?}"
        );
        let off = BgpOptions {
            deterministic_med: Some(false),
            ..BgpOptions::default()
        };
        assert_eq!(p.deterministic_med(&off), fixed, "{platform:?}");
    }
}

/// Cisco document 13753 for IOS-XE and the NX-OS command references give
/// the default off. IOS-XR and FRR are not confirmed against a device.
fn the_missing_as_worst_default_of_each_profile_is_off() {
    for platform in PLATFORMS {
        let p = BgpProfile::of(platform);
        assert!(!p.missing_as_worst(&BgpOptions::default()), "{platform:?}");
        let on = BgpOptions {
            missing_as_worst: Some(true),
            ..BgpOptions::default()
        };
        assert!(p.missing_as_worst(&on));
    }
}

#[test]
fn the_other_profile_values() {
    crate::cases::check!(
        the_other_profile_values_case,
        the_deterministic_med_default_of_each_profile,
    );
}

fn the_other_profile_values_case() {
    for platform in PLATFORMS {
        let p = BgpProfile::of(platform);
        assert_eq!(p.distance(SessionKind::Ebgp), 20);
        assert_eq!(p.distance(SessionKind::Ibgp), 200);
        assert_eq!(p.distance(SessionKind::ConfedEbgp), 200);
        let local = if platform == Platform::Nxos { 220 } else { 200 };
        assert_eq!(p.distance(SessionKind::Local(LocalOrigin::Network)), local);
        assert_eq!((p.default_local_pref, p.local_weight), (100, 32_768));
        let frr = matches!(platform, Platform::FrrTraditional | Platform::FrrDatacenter);
        assert_eq!(
            p.match_reads,
            if frr || platform == Platform::Iosxr {
                MatchReads::Output
            } else {
                MatchReads::Input
            }
        );
        assert_eq!(p.maximum_paths_ebgp, if frr { None } else { Some(1) });
        let undefined = if platform == Platform::Iosxr {
            UndefinedPolicy::NoPolicy
        } else {
            UndefinedPolicy::Deny
        };
        assert_eq!(p.undefined_policy, undefined);
        let v4_default = !matches!(platform, Platform::Nxos | Platform::Iosxr);
        assert_eq!(p.default_ipv4_unicast, Some(v4_default));
    }
}

#[test]
fn a_neighbour_activates_ipv4_unicast_by_the_default_of_the_platform() {
    for (platform, default_v4) in [
        (Platform::Iosxe, true),
        (Platform::Nxos, false),
        (Platform::Iosxr, false),
    ] {
        let mut p = BgpProcess::new(
            "r1",
            "default",
            Some(platform),
            Asn(64496),
            v4("192.0.2.254"),
        );
        let mut n = Neighbor::new(ip("2001:db8::1"), Asn(64500));
        n.activated.insert(Family::Ipv6Unicast);
        let families = p.families(&n).unwrap();
        assert_eq!(families.len(), 1 + usize::from(default_v4));
        assert!(families.contains(&Family::Ipv6Unicast));
        assert_eq!(
            families.contains(&Family::Ipv4Unicast),
            default_v4,
            "{platform:?}"
        );
        p.options.default_ipv4_unicast = Some(false);
        let explicit = p.families(&n).unwrap();
        assert_eq!(explicit.len(), 1);
        assert!(explicit.contains(&Family::Ipv6Unicast));
        assert!(!p.families(&n).unwrap().contains(&Family::Ipv4Unicast));
    }
}

#[test]
fn the_session_kind_follows_the_remote_as_the_local_as_and_the_confederation() {
    let mut p = BgpProcess::new(
        "r1",
        "default",
        Some(Platform::Iosxe),
        Asn(65001),
        v4("192.0.2.254"),
    );
    p.confederation_id = Some(Asn(64496));
    p.confederation_peers.insert(Asn(65002));
    let n = |asn| Neighbor::new(ip("192.0.2.1"), Asn(asn));
    assert_eq!(p.session_kind(&n(65001)), SessionKind::Ibgp);
    assert_eq!(p.session_kind(&n(65002)), SessionKind::ConfedEbgp);
    assert_eq!(p.session_kind(&n(64500)), SessionKind::Ebgp);
    let mut la = n(64999);
    la.local_as = Some(LocalAs {
        asn: Asn(64999),
        no_prepend: true,
        replace_as: true,
        dual_as: false,
    });
    assert_eq!(p.session_kind(&la), SessionKind::Ibgp);
}

#[test]
fn an_as_number_reads_in_the_asplain_and_the_asdot_form() {
    for (text, want) in [
        ("65001", Some(65001)),
        ("4200000001", Some(4_200_000_001)),
        ("1.10", Some(65546)),
        ("64086.59904", Some(64086 * 65536 + 59904)),
        ("0.65535", Some(65535)),
        ("65536.0", None),
        ("1.65536", None),
        ("4294967296", None),
        ("route-map", None),
        ("", None),
    ] {
        assert_eq!(text.parse::<Asn>().ok().map(|a| a.0), want, "{text}");
    }
}

#[test]
fn an_ibgp_decision_that_reaches_the_router_id_step_with_a_router_id_not_known_is_unknown() {
    let a = ibgp("192.0.2.1", &[64500]);
    let mut b = ibgp("192.0.2.2", &[64500]);
    b.peer.router_id = None;
    for platform in PLATFORMS {
        let d = best_of(&[a.clone(), b.clone()], &BgpOptions::default(), platform);
        let Decision::Unknown(u) = d else {
            panic!("{platform:?}: {d:?}");
        };
        assert_eq!(u.reason, Reason::RouterIdNotKnown);
        assert_eq!(u.reason.text(), "router id not known");
    }
    let mut known = b.clone();
    known.peer.router_id = Some(v4("192.0.2.2"));
    let d = best_of(&[a.clone(), known], &BgpOptions::default(), Platform::Iosxe);
    assert!(matches!(d, Decision::Best { best: 0, .. }), "{d:?}");
    let mut worse = b;
    worse.local_pref = Some(50);
    let d = best_of(&[a, worse], &BgpOptions::default(), Platform::Iosxe);
    assert!(matches!(d, Decision::Best { best: 0, .. }), "{d:?}");
}

#[test]
fn oldest_path_tie_with_non_transitive_med_gives_true_arrival_winners() {
    use rsim_routing::bgp::order_winners;
    let mut w1 = ebgp("192.0.2.1", &[64500]);
    w1.med = Some(20);
    w1.igp_cost = 0;
    let mut w2 = ebgp("192.0.2.2", &[64501]);
    w2.med = Some(10);
    w2.igp_cost = 0;
    let mut x = ebgp("192.0.2.3", &[64500]);
    x.med = Some(10);
    x.igp_cost = 10;
    let profile = BgpProfile::of(Platform::Iosxe);
    let options = BgpOptions {
        always_compare_med: false,
        deterministic_med: Some(false),
        compare_routerid: false,
        ..BgpOptions::default()
    };
    let winners = order_winners(
        &[w1.clone(), w2.clone(), x.clone()],
        &options,
        Some(&profile),
    )
    .unwrap()
    .unwrap();
    assert_eq!(winners, vec![0, 1, 2]);
    let d = decide(
        &[w1.clone(), w2.clone(), x.clone()],
        &options,
        Some(&profile),
    );
    assert!(
        matches!(&d, Decision::Tie { tied, .. } if tied == &[1, 2]),
        "{d:?}"
    );
    let d2 = decide(&[w2, x, w1], &options, Some(&profile));
    assert!(
        matches!(&d2, Decision::Tie { tied, .. } if tied == &[0, 2]),
        "{d2:?}"
    );
}

#[test]
fn the_order_winners_of_a_graceful_shutdown_path_above_another_path_by_weight_are_unknown_on_nxos()
{
    use rsim_routing::bgp::order_winners;
    let mut g = ebgp("192.0.2.1", &[64500]);
    g.communities
        .insert(rsim_routing::bgp::Community::GRACEFUL_SHUTDOWN);
    g.weight = 100;
    let n = ebgp("192.0.2.2", &[64501]);
    let profile = BgpProfile::of(Platform::Nxos);
    let options = BgpOptions {
        always_compare_med: false,
        deterministic_med: Some(false),
        ..BgpOptions::default()
    };
    match order_winners(&[g, n], &options, Some(&profile)) {
        Err(u) => assert_eq!(u.reason, Reason::VendorRuleNotKnown, "{u:?}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_order_winners_of_more_candidates_than_the_limit_are_unknown() {
    use rsim_routing::bgp::{ORDER_WINNERS_LIMIT, Reason, order_winners};
    let profile = BgpProfile::of(Platform::Iosxe);
    let options = BgpOptions {
        deterministic_med: Some(false),
        ..BgpOptions::default()
    };
    // Each pair ties, except the MED pair of the first 2 paths of AS 64500.
    let make = |n: usize| {
        let mut out = Vec::new();
        let mut y = ebgp("198.51.100.1", &[64500]);
        y.med = Some(20);
        out.push(y);
        for i in 0..n - 1 {
            let mut x = ebgp(&format!("192.0.2.{}", i + 1), &[64500 + i as u32]);
            x.med = Some(10);
            out.push(x);
        }
        out
    };
    let ok = order_winners(&make(ORDER_WINNERS_LIMIT), &options, Some(&profile))
        .unwrap()
        .unwrap();
    assert_eq!(ok.len(), ORDER_WINNERS_LIMIT);
    let err = order_winners(&make(ORDER_WINNERS_LIMIT + 1), &options, Some(&profile)).unwrap_err();
    assert_eq!(err.reason, Reason::SelectionNotKnown);
    assert_eq!(ORDER_WINNERS_LIMIT, 16);
    let mut sixteen = make(17);
    sixteen.pop();
    let mut winners = order_winners(&sixteen, &options, Some(&profile))
        .unwrap()
        .unwrap();
    winners.sort_unstable();
    assert_eq!(winners, (0..16).collect::<Vec<_>>());
    assert_eq!(sixteen[0].peer.address, Some(ip("198.51.100.1")));
    for (i, path) in sixteen.iter().enumerate().skip(1) {
        assert_eq!(path.peer.address, Some(ip(&format!("192.0.2.{i}"))));
    }
}

#[test]
fn multipath_limit_one_does_not_fail_on_unknown_router_id_of_other_paths() {
    let a = ebgp("192.0.2.1", &[64500]);
    let mut b = ebgp("192.0.2.2", &[64500]);
    b.peer.router_id = None;
    let options = BgpOptions {
        maximum_paths_ebgp: Some(1),
        ..BgpOptions::default()
    };
    let d = best_of(&[a, b], &options, Platform::Iosxe);
    assert!(
        matches!(&d, Decision::Tie { tied, step:DecisionStep::OldestPath, multipath, multipath_limit: Some(1) } if tied==&[0,1] && multipath == &[0]),
        "{d:?}"
    );
}

#[test]
fn dominated_unknown_router_id_paths_do_not_poison_decide_or_order_winners() {
    use rsim_routing::bgp::{LocalOrigin, order_winners};
    let mut z1 = ibgp("192.0.2.1", &[64500]);
    z1.local_pref = Some(50);
    z1.peer.router_id = None;
    let mut z2 = ibgp("192.0.2.2", &[64500]);
    z2.local_pref = Some(50);
    z2.peer.router_id = None;
    let mut x = ibgp("192.0.2.3", &[64501]);
    x.local_pref = Some(200);
    let cands = [z1, z2, x];
    for det in [false, true] {
        let options = BgpOptions {
            deterministic_med: Some(det),
            ..BgpOptions::default()
        };
        let d = best_of(&cands, &options, Platform::Iosxe);
        assert!(
            matches!(d, Decision::Best { best: 2, .. }),
            "det={det}: {d:?}"
        );
    }

    let mut u1 = ibgp("192.0.2.1", &[64500]);
    u1.med = Some(20);
    u1.igp_cost = 100;
    u1.peer.router_id = None;
    let mut u2 = ibgp("192.0.2.2", &[64500]);
    u2.med = Some(20);
    u2.igp_cost = 100;
    u2.peer.router_id = None;
    let mut cond = ibgp("192.0.2.3", &[64501]);
    cond.med = Some(10);
    cond.igp_cost = 10;
    let mut y = ibgp("192.0.2.4", &[64500]);
    y.med = Some(10);
    y.igp_cost = 50;
    let profile = BgpProfile::of(Platform::Iosxe);
    let options = BgpOptions {
        deterministic_med: Some(false),
        ..BgpOptions::default()
    };
    let ow = order_winners(&[u1, u2, cond, y], &options, Some(&profile)).unwrap();
    assert_eq!(ow, Some(vec![2]));

    let mut l1 = bgp_common::path(SessionKind::Local(LocalOrigin::Network), "192.0.2.1", &[]);
    l1.peer.address = None;
    l1.peer.router_id = None;
    let mut l2 = l1.clone();
    l2.peer.kind = SessionKind::Local(LocalOrigin::Redistribute);
    let d = best_of(&[l1, l2], &BgpOptions::default(), Platform::Iosxe);
    assert!(
        matches!(
            d,
            Decision::Tie {
                step: DecisionStep::NeighborAddress,
                ..
            }
        ),
        "{d:?}"
    );
}

#[test]
fn smith_set_ignores_dominated_unknown_router_id_when_winners_tie_and_handles_large_tournament() {
    let mut a = ebgp("192.0.2.1", &[64501]);
    a.med = Some(10);
    a.igp_cost = 0;
    let mut b = ebgp("192.0.2.2", &[64502]);
    b.med = Some(10);
    b.igp_cost = 0;
    let mut c = ibgp("192.0.2.3", &[64501]);
    c.med = Some(20);
    c.igp_cost = 10;
    c.peer.router_id = None;
    let mut d = ibgp("192.0.2.4", &[64503]);
    d.med = Some(10);
    d.igp_cost = 10;
    d.peer.router_id = None;
    let profile = BgpProfile::of(Platform::Iosxe);
    let options = BgpOptions {
        deterministic_med: Some(false),
        ..BgpOptions::default()
    };
    let ow = rsim_routing::bgp::order_winners(
        &[c.clone(), d.clone(), a.clone(), b.clone()],
        &options,
        Some(&profile),
    )
    .unwrap();
    assert_eq!(ow, Some(vec![2, 3]));
    let dec = best_of(&[c, d, a, b], &options, Platform::Iosxe);
    assert!(
        matches!(
            &dec,
            Decision::Tie {
                tied,
                step: DecisionStep::OldestPath,
                ..
            } if tied == &[2, 3]
        ),
        "{dec:?}"
    );

    let mut cycle: Vec<BgpPath> = Vec::new();
    let mut x = ibgp("192.0.2.1", &[64501]);
    x.med = Some(10);
    x.igp_cost = 20;
    let mut y = ibgp("192.0.2.2", &[64501]);
    y.med = Some(20);
    y.igp_cost = 5;
    let mut z = ibgp("192.0.2.3", &[64502]);
    z.med = Some(5);
    z.igp_cost = 10;
    cycle.extend([x, y, z]);
    for k in 4u8..=20 {
        let mut loser = ibgp(&format!("192.0.2.{k}"), &[64503 + u32::from(k)]);
        loser.med = Some(50);
        loser.igp_cost = 100 + u32::from(k);
        cycle.push(loser);
    }
    let ow = rsim_routing::bgp::order_winners(&cycle, &options, Some(&profile)).unwrap();
    assert_eq!(ow, Some(vec![0, 1, 2]));
}

#[test]
fn a_graceful_shutdown_path_above_another_path_by_weight_or_local_preference_is_not_known_on_nxos()
{
    let mut g = ebgp("192.0.2.1", &[64500]);
    g.communities
        .insert(rsim_routing::bgp::Community::GRACEFUL_SHUTDOWN);
    g.weight = 100;
    let n = ebgp("192.0.2.2", &[64501]);
    let reason = |c: &[BgpPath]| match best_of(c, &BgpOptions::default(), Platform::Nxos) {
        Decision::Unknown(u) => u.reason,
        other => panic!("{other:?}"),
    };
    assert_eq!(reason(&[g.clone(), n.clone()]), Reason::VendorRuleNotKnown);
    g.weight = 0;
    g.local_pref = Some(200);
    assert_eq!(reason(&[g.clone(), n.clone()]), Reason::VendorRuleNotKnown);
    g.local_pref = Some(50);
    match best_of(&[g, n], &BgpOptions::default(), Platform::Nxos) {
        Decision::Best { best, .. } => assert_eq!(best, 1),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_decision_stage_reads_multipath_limits_from_the_nlri_family() {
    use rsim_routing::bgp::MaximumPaths;
    let mut process = BgpProcess::new(
        "r1",
        "A",
        Some(Platform::Nxos),
        Asn(65000),
        v4("192.0.2.254"),
    );
    process.options.compare_routerid = true;
    process.options.maximum_paths_ebgp = Some(3);
    process.options.maximum_paths_ibgp = Some(3);
    for (prefix, external, internal) in [("203.0.113.0/24", 2, 1), ("2001:db8::/64", 1, 2)] {
        let route = key(prefix);
        process.options.family_paths.insert(
            route.family,
            MaximumPaths {
                ebgp: Some(external),
                ibgp: Some(internal),
            },
        );
        let stage = DecisionStage {
            process: &process,
            key: route,
        };
        for (kind, limit) in [(SessionKind::Ebgp, external), (SessionKind::Ibgp, internal)] {
            let mut candidates: Vec<_> = (1..=3)
                .map(|i| {
                    let mut p = path(kind, &format!("192.0.2.{i}"), &[64500]);
                    if route.family == Family::Ipv6Unicast {
                        p.next_hop = Some(ip(&format!("2001:db8:1::{i}")));
                    }
                    p
                })
                .collect();
            for _ in 0..2 {
                let decision = stage.run(&candidates);
                let Decision::Best {
                    multipath,
                    multipath_limit,
                    ..
                } = decision
                else {
                    panic!("{decision:?}")
                };
                assert_eq!(multipath_limit, Some(limit), "{prefix} {kind:?}");
                let peers: Vec<_> = multipath
                    .iter()
                    .map(|&i| candidates[i].peer.address.unwrap())
                    .collect();
                assert_eq!(peers, &[ip("192.0.2.1"), ip("192.0.2.2")][..limit as usize]);
                candidates.reverse();
            }
        }
    }
}

#[test]
fn a_dominant_path_with_no_graceful_shutdown_is_best() {
    let mut a = ebgp("192.0.2.1", &[64500]);
    let mut b = ebgp("192.0.2.2", &[64501]);
    let c = ebgp("192.0.2.3", &[64502]);
    a.local_pref = Some(300);
    b.local_pref = Some(200);
    b.communities
        .insert(rsim_routing::bgp::Community::GRACEFUL_SHUTDOWN);
    let mut paths = [a, b, c];
    for _ in 0..3 {
        let result = best_of(&paths, &BgpOptions::default(), Platform::Nxos);
        let Decision::Best { best, .. } = result else {
            panic!("{result:?}")
        };
        assert_eq!(paths[best].next_hop, Some(ip("192.0.2.1")));
        paths.rotate_left(1);
    }
}

#[test]
fn frr_confederation_external_paths_use_the_external_limit() {
    let c = ["192.0.2.1", "192.0.2.2"].map(|a| path(SessionKind::ConfedEbgp, a, &[64500]));
    let options = BgpOptions {
        maximum_paths_ebgp: Some(2),
        maximum_paths_ibgp: Some(1),
        compare_routerid: true,
        ..Default::default()
    };
    for platform in [Platform::FrrTraditional, Platform::FrrDatacenter] {
        let result = best_of(&c, &options, platform);
        let Decision::Best { multipath, .. } = result else {
            panic!("{result:?}")
        };
        assert_eq!(multipath, [0, 1]);
    }
}

#[test]
fn frr_multipath_cut_at_the_limit_is_unknown_when_the_release_rules_differ() {
    let mut c = ["192.0.2.30", "192.0.2.20", "192.0.2.10"].map(|a| ibgp(a, &[64500]));
    for (p, id) in c.iter_mut().zip(["192.0.2.1", "192.0.2.2", "192.0.2.3"]) {
        p.peer.router_id = Some(v4(id));
    }
    let decide = |limit| {
        best_of(
            &c,
            &BgpOptions {
                maximum_paths_ibgp: Some(limit),
                ..Default::default()
            },
            Platform::FrrTraditional,
        )
    };
    assert!(matches!(decide(2), Decision::Unknown(u) if u.reason == Reason::VendorRuleNotKnown));
    assert!(matches!(decide(3), Decision::Best { best:0, multipath, .. }
        if multipath.iter().copied().collect::<std::collections::BTreeSet<_>>() == [0,1,2].into()));
    assert!(matches!(decide(1), Decision::Best { best: 0, multipath, .. } if multipath==[0]));
}

#[test]
fn a_leading_as_set_belongs_to_the_internal_med_group_on_xr_and_nxos() {
    let mut paths = [ibgp("192.0.2.1", &[]), ibgp("192.0.2.2", &[])];
    for (p, med) in paths.iter_mut().zip([20, 10]) {
        p.as_path.segments.push(AsSegment {
            kind: SegmentKind::Set,
            asns: vec![Asn(64500), Asn(64501)],
        });
        p.med = Some(med);
    }
    for platform in [Platform::Iosxr, Platform::Nxos] {
        let d = best_of(&paths, &BgpOptions::default(), platform);
        assert!(matches!(d, Decision::Best { best: 1, .. }), "{d:?}");
    }
}

#[test]
fn the_frr_9_1_multipath_limit_prefers_the_lower_alternate_next_hop() {
    let mut c = ["192.0.2.30", "192.0.2.20", "192.0.2.10"].map(|a| ibgp(a, &[64500]));
    for (p, id) in c.iter_mut().zip(["192.0.2.1", "192.0.2.2", "192.0.2.3"]) {
        p.peer.router_id = Some(v4(id));
    }
    let options = BgpOptions {
        frr_release: Some((9, 1)),
        maximum_paths_ibgp: Some(2),
        ..Default::default()
    };
    let result = best_of(&c, &options, Platform::FrrTraditional);
    let Decision::Best {
        best, multipath, ..
    } = result
    else {
        panic!("{result:?}")
    };
    assert_eq!(best, 0);
    assert_eq!(multipath, [0, 2]);
    // The alternate with the higher peer address now has the lower
    // next hop. The 9.1 comparator sorts received next hops before peers.
    for crossed in [false, true] {
        let mut paths = c.clone();
        if crossed {
            paths[1].next_hop = c[2].next_hop;
            paths[2].next_hop = c[1].next_hop;
        }
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 2, 0],
            [1, 0, 2],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let candidates = order.map(|i| paths[i].clone());
            let decision = best_of(&candidates, &options, Platform::FrrTraditional);
            let Decision::Best {
                best, multipath, ..
            } = decision
            else {
                panic!("{decision:?}")
            };
            assert_eq!(order[best], 0);
            assert_eq!(
                multipath.iter().map(|&i| order[i]).collect::<Vec<_>>(),
                [0, if crossed { 1 } else { 2 }]
            );
        }
    }
}

#[test]
fn frr_10_7_1_caps_the_ordered_path_records_before_coalescing_next_hops() {
    let mut paths = ["192.0.2.30", "192.0.2.20", "192.0.2.10"].map(|a| ibgp(a, &[64500]));
    for (p, id) in paths
        .iter_mut()
        .zip(["192.0.2.1", "192.0.2.2", "192.0.2.3"])
    {
        p.peer.router_id = Some(v4(id));
    }
    for duplicate in [false, true] {
        if duplicate {
            paths[1].next_hop = paths[0].next_hop;
        }
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 2, 0],
            [1, 0, 2],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let candidates = order.map(|i| paths[i].clone());
            for limit in 1..=3 {
                let options = BgpOptions {
                    frr_release: Some((10, 7)),
                    maximum_paths_ibgp: Some(limit),
                    ..Default::default()
                };
                let decision = best_of(&candidates, &options, Platform::FrrTraditional);
                let Decision::Best {
                    best, multipath, ..
                } = decision
                else {
                    panic!("{decision:?}")
                };
                assert_eq!(order[best], 0);
                assert_eq!(multipath[0], best);
                let expected = match (limit, duplicate) {
                    (1, _) | (2, true) => vec![0],
                    (2, false) => vec![0, 1],
                    (3, true) => vec![0, 2],
                    (3, false) => vec![0, 1, 2],
                    _ => unreachable!(),
                };
                assert_eq!(
                    multipath.iter().map(|&i| order[i]).collect::<Vec<_>>(),
                    expected
                );
            }
        }
    }
}
