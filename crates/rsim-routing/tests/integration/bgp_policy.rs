//! The policy evaluator, the lists and the neighbour policies.
//!
//! The list cases are ported from HST `tests/test_simul_matchlist.py` and
//! `tests/test_simul_prefixlist.py` with documentation addresses. From HST
//! `tests/test_simul_policy.py`, the cases of an exit through nested calls,
//! of a call that returns to its caller and of the private AS numbers are
//! ported. The expected results are not confirmed against a device.

use crate::bgp_common;

use std::collections::BTreeSet;

use bgp_common::{ebgp, ibgp, ip, key, pfx};
use rsim_routing::Platform;
use rsim_routing::bgp::{
    AdminValue, AsPath, AsPathLine, AsPathList, AsPathTerm, Asn, BgpOrigin, BgpPath, BgpProcess,
    Clause, Cmp, Community, CommunityLine, CommunityList, CommunityTerm, Continue, Direction,
    ExtCommunity, Guard, Half, MatchReads, MatchTerm, MedSet, Neighbor, NextHopSet, ObjectRef,
    PolicyBody, PolicyContext, PolicyResult, PolicySet, PolicyStage, PrefixList, PrefixListEntry,
    Reason, RouteKey, RoutePolicy, RoutingStage, SetAction, Statement, evaluate, neighbor_policy,
};

fn c(s: &str) -> Community {
    s.parse().unwrap()
}

fn cs(items: &[&str]) -> BTreeSet<Community> {
    items.iter().map(|s| c(s)).collect()
}

fn standard(seq: u32, permit: bool, items: &[&str]) -> CommunityLine {
    CommunityLine {
        seq,
        permit,
        term: CommunityTerm::All(items.iter().map(|s| c(s)).collect()),
    }
}

fn line(seq: u32, permit: bool, term: CommunityTerm) -> CommunityLine {
    CommunityLine { seq, permit, term }
}

fn entry(
    seq: u32,
    permit: bool,
    p: &str,
    ge: Option<u8>,
    le: Option<u8>,
    eq: Option<u8>,
) -> PrefixListEntry {
    PrefixListEntry::new(seq, permit, pfx(p), ge, le, eq)
}

fn route_map(name: &str, clauses: Vec<Clause>) -> RoutePolicy {
    RoutePolicy {
        name: name.to_string(),
        body: PolicyBody::RouteMap(clauses),
        spans: Vec::new(),
    }
}

fn rpl(name: &str, stmts: Vec<Statement>) -> RoutePolicy {
    RoutePolicy {
        name: name.to_string(),
        body: PolicyBody::Rpl(stmts),
        spans: Vec::new(),
    }
}

fn clause(seq: u32, permit: bool, matches: Vec<MatchTerm>, sets: Vec<SetAction>) -> Clause {
    Clause {
        matches,
        sets,
        ..Clause::new(seq, permit)
    }
}

/// A policy set with the prefix lists `A` (192.0.2.0/24 le 32) and `B`
/// (198.51.100.0/24 le 32).
fn lists() -> PolicySet {
    let mut set = PolicySet::default();
    set.prefix_lists.insert(
        "A".into(),
        PrefixList::new(vec![entry(5, true, "192.0.2.0/24", None, Some(32), None)]),
    );
    set.prefix_lists.insert(
        "B".into(),
        PrefixList::new(vec![entry(
            5,
            true,
            "198.51.100.0/24",
            None,
            Some(32),
            None,
        )]),
    );
    set
}

fn run_with(
    set: &PolicySet,
    policy: &RoutePolicy,
    k: &RouteKey,
    p: &BgpPath,
    reads: MatchReads,
    direction: Direction,
) -> PolicyResult {
    let ctx = PolicyContext {
        set,
        direction,
        local_address: Some(ip("192.0.2.254")),
        peer_address: Some(ip("192.0.2.1")),
        default_local_pref: 100,
        match_reads: reads,
    };
    evaluate(policy, k, p, &ctx)
}

fn run(set: &PolicySet, policy: &RoutePolicy, prefix: &str, p: &BgpPath) -> PolicyResult {
    run_with(
        set,
        policy,
        &key(prefix),
        p,
        MatchReads::Input,
        Direction::Import,
    )
}

fn permitted(r: PolicyResult) -> BgpPath {
    match r {
        PolicyResult::Permit(p) => p,
        other => panic!("{other:?}"),
    }
}

fn unknown_reason(r: &PolicyResult) -> Option<Reason> {
    match r {
        PolicyResult::Unknown(u) => Some(u.reason),
        _ => None,
    }
}

fn route() -> BgpPath {
    ebgp("192.0.2.1", &[64500, 64501])
}

// The lists.

#[test]
fn additive_partial_community_matches_agree_with_every_relevant_completion() {
    let a = standard(1, true, &["65000:1"]);
    let b = line(
        2,
        true,
        CommunityTerm::Wildcard(Half::Value(65001), Half::Any),
    );
    for (case, lines) in [
        (0, vec![a.clone()]),
        (1, vec![b.clone()]),
        (2, vec![a.clone(), b.clone()]),
        (3, vec![standard(1, false, &["65000:1"]), b.clone()]),
        (4, vec![standard(1, false, &["65000:1"])]),
        (5, vec![CommunityLine::expanded(1, true, "^65000:1_")]),
        (6, vec![a.clone(), b.clone()]),
        (7, vec![line(1, true, CommunityTerm::Internet)]),
    ] {
        let mut set = lists();
        set.community_lists
            .insert("C".into(), CommunityList::new(lines));
        let term = MatchTerm::CommunityList {
            names: vec!["C".into()],
            every: case == 2,
        };
        let policy = route_map("RM", vec![clause(10, true, vec![term], vec![])]);
        for known in 0..4 {
            let mut row = route();
            row.communities_known = false;
            let add = ["65000:1", "65001:2"]
                .into_iter()
                .enumerate()
                .filter(|(i, _)| known & (1 << i) != 0)
                .map(|(_, value)| c(value))
                .collect();
            let partial = permitted(apply(
                vec![SetAction::CommunityAdd(add)],
                &row,
                Direction::Import,
            ));
            assert!(!partial.communities_known);
            let result = run(&set, &policy, "192.0.2.0/24", &partial);
            // A and B span all predicates except the anchored expression.
            // A lower member (bit 4) invalidates that expression.
            let answers: BTreeSet<_> = (0..8)
                .filter(|mask| mask & known == known)
                .map(|mask| {
                    let a = mask & 1 != 0;
                    let b = mask & 2 != 0;
                    match case {
                        0 => a,
                        1 => b,
                        2 => a && b,
                        3 => !a && b,
                        4 => false,
                        5 => a && mask & 4 == 0,
                        6 => a || b,
                        _ => true,
                    }
                })
                .collect();
            let actual = match result {
                PolicyResult::Deny => Some(false),
                PolicyResult::Permit(_) => Some(true),
                PolicyResult::Unknown(u) => {
                    assert_eq!(u.reason, Reason::PathAttributesNotCollected);
                    assert!(!u.details.is_empty());
                    None
                }
            };
            // Expanded patterns are not monotone. Even a known partial
            // match leaves the unknown tail relevant.
            let expected = if answers.len() != 1 {
                None
            } else {
                answers.first().copied()
            };
            assert_eq!(actual, expected, "case={case} known={known}");
        }
    }
}

#[test]
fn deleting_an_unread_member_changes_only_output_read_guards() {
    let mut set = lists();
    set.community_lists.insert(
        "A".into(),
        CommunityList::new(vec![standard(1, true, &["65000:1"])]),
    );
    let term = MatchTerm::CommunityList {
        names: vec!["A".into()],
        every: false,
    };
    for delete in [false, true] {
        let actions = if delete {
            vec![SetAction::CommunityDelete("A".into())]
        } else {
            vec![]
        };
        let policy = route_map(
            "RM",
            vec![
                Clause {
                    continue_to: Some(Continue::Seq(30)),
                    ..clause(10, true, vec![term.clone()], actions)
                },
                Clause::new(20, false),
                clause(30, false, vec![term.clone()], vec![]),
                Clause::new(40, true),
            ],
        );
        for reads in [MatchReads::Input, MatchReads::Output] {
            let run = |p: &BgpPath| {
                run_with(
                    &set,
                    &policy,
                    &key("192.0.2.0/24"),
                    p,
                    reads,
                    Direction::Import,
                )
            };
            let mut input = route();
            assert_eq!(run(&input), PolicyResult::Deny);
            input.communities.insert(c("65000:1"));
            let changes = delete && reads == MatchReads::Output;
            let expected = if changes {
                PolicyResult::Permit(route())
            } else {
                PolicyResult::Deny
            };
            assert_eq!(run(&input), expected);
            input.communities.clear();
            input.communities_known = false;
            let actual = run(&input);
            if changes {
                assert_eq!(
                    unknown_reason(&actual),
                    Some(Reason::PathAttributesNotCollected)
                );
            } else {
                assert_eq!(actual, PolicyResult::Deny);
            }
        }
    }
}

#[test]
fn a_missing_input_differs_from_an_undefined_policy_expression() {
    use rsim_routing::bgp::AttributeEvidence;
    let mut set = lists();
    set.community_lists.insert(
        "C".into(),
        CommunityList::new(vec![standard(1, true, &["65000:1"])]),
    );
    set.as_path_lists.insert(
        "A".into(),
        AsPathList::new(vec![AsPathLine::regex(10, true, "^64500_")]),
    );
    let mut input = route();
    input.communities_known = false;
    input.as_path_known = false;
    input.tag_evidence = AttributeEvidence::Unread;
    let member = |name: &str| MatchTerm::CommunityList {
        names: vec![name.into()],
        every: false,
    };
    for (term, reason) in [
        (member("C"), Reason::PathAttributesNotCollected),
        (
            MatchTerm::AsPathLength(Cmp::Eq, 2),
            Reason::PathAttributesNotCollected,
        ),
        (
            MatchTerm::AsPathList(vec!["A".into()]),
            Reason::PathAttributesNotCollected,
        ),
        // A tag is local redistribution state, not a received BGP attribute.
        (MatchTerm::Tag(vec![7]), Reason::PolicyClauseNotEvaluated),
        (member("MISSING"), Reason::PolicyClauseNotEvaluated),
        (
            MatchTerm::AsPathList(vec!["MISSING".into()]),
            Reason::PolicyClauseNotEvaluated,
        ),
        (
            MatchTerm::Unhandled("unsupported".into()),
            Reason::PolicyClauseNotEvaluated,
        ),
    ] {
        let policy = route_map("CHECK", vec![clause(10, true, vec![term.clone()], vec![])]);
        let result = run(&set, &policy, "192.0.2.0/24", &input);
        assert_eq!(unknown_reason(&result), Some(reason), "{term:?} {result:?}");
    }
}

#[test]
fn a_standard_community_line_needs_each_community_that_it_names() {
    let l = CommunityList::new(vec![standard(1, true, &["65000:1", "65000:2"])]);
    assert_eq!(
        l.permits(&cs(&["65000:1", "65000:2", "65001:1"])),
        Some(true)
    );
    assert_eq!(l.permits(&cs(&["65000:1"])), Some(false));
}

#[test]
fn the_first_matching_community_line_wins_and_no_match_denies() {
    let l = CommunityList::new(vec![
        standard(10, false, &["65000:1"]),
        line(20, true, CommunityTerm::Internet),
    ]);
    assert_eq!(l.permits(&cs(&["65000:1"])), Some(false));
    assert_eq!(l.permits(&cs(&["65000:9"])), Some(true));
    let only = CommunityList::new(vec![standard(1, true, &["65000:1"])]);
    assert_eq!(only.permits(&BTreeSet::new()), Some(false));
}

#[test]
fn the_well_known_community_names_parse_to_their_numbers() {
    assert_eq!(c("no-export"), Community::NO_EXPORT);
    assert_eq!(c("65535:65281"), Community::NO_EXPORT);
    assert_eq!(c("no-advertise"), c("65535:65282"));
    assert_eq!(c("local-as"), c("65535:65283"));
    assert_eq!(c("internet"), c("0:0"));
    assert_eq!(c("internet"), Community::INTERNET);
    let l = CommunityList::new(vec![standard(1, true, &["no-export"])]);
    assert_eq!(l.permits(&cs(&["65535:65281"])), Some(true));
}

#[test]
fn an_expanded_line_matches_the_communities_as_one_string_in_ascending_order() {
    let l = CommunityList::new(vec![CommunityLine::expanded(1, true, "^65000:1 65000:2$")]);
    assert_eq!(l.permits(&cs(&["65000:2", "65000:1"])), Some(true));
    assert_eq!(l.permits(&cs(&["65000:1"])), Some(false));
}

#[test]
fn an_iosxr_community_wildcard_matches_each_half() {
    let cases = [
        (Half::Range(100, 200), Half::Value(5), "99:5", false),
        (Half::Range(100, 200), Half::Value(5), "100:5", true),
        (Half::Range(100, 200), Half::Value(5), "200:5", true),
        (Half::Range(100, 200), Half::Value(5), "201:5", false),
        (Half::Value(65000), Half::Any, "65000:7", true),
        (Half::Any, Half::Value(100), "65001:100", true),
        (Half::Range(100, 200), Half::Value(5), "150:5", true),
        (Half::Range(100, 200), Half::Value(5), "250:5", false),
        (Half::Value(65000), Half::Any, "65001:7", false),
    ];
    for (high, low, community, want) in cases {
        let l = CommunityList::new(vec![line(1, true, CommunityTerm::Wildcard(high, low))]);
        assert_eq!(l.permits(&cs(&[community])), Some(want), "{community}");
    }
}

#[test]
fn iosxr_as_path_set_elements_match_a_run_at_the_start_the_end_or_anywhere() {
    let a = |v: &[u32]| v.iter().map(|&x| Asn(x)).collect::<Vec<_>>();
    let cases = [
        (
            AsPathTerm::NeighborIs(a(&[3356, 174])),
            vec![3356, 174, 1],
            true,
        ),
        (AsPathTerm::NeighborIs(a(&[174])), vec![3356, 174], false),
        (
            AsPathTerm::OriginatesFrom(a(&[64512])),
            vec![3356, 64512],
            true,
        ),
        (
            AsPathTerm::PassesThrough(a(&[174, 1])),
            vec![3356, 174, 1, 2],
            true,
        ),
        (
            AsPathTerm::PassesThrough(a(&[1, 174])),
            vec![3356, 174, 1],
            false,
        ),
        (AsPathTerm::Length(Cmp::Le, 2), vec![1, 2], true),
        (AsPathTerm::Length(Cmp::Ge, 3), vec![1, 2], false),
    ];
    for (term, path, want) in cases {
        let l = AsPathList::new(vec![AsPathLine {
            seq: 1,
            permit: true,
            term: term.clone(),
        }]);
        assert_eq!(l.permits(&AsPath::sequence(&path)), Some(want), "{term:?}");
    }
}

#[test]
fn matches_every_needs_each_element_of_the_set() {
    let l = CommunityList::new(vec![
        standard(1, true, &["65000:1"]),
        line(
            2,
            true,
            CommunityTerm::Wildcard(Half::Value(65001), Half::Any),
        ),
    ]);
    assert_eq!(l.matches_every(&cs(&["65000:1", "65001:3"])), Some(true));
    assert_eq!(l.matches_every(&cs(&["65000:1"])), Some(false));
}

#[test]
fn an_unhandled_community_line_decides_only_where_the_result_depends_on_it() {
    let unhandled = || {
        line(
            1,
            true,
            CommunityTerm::Unhandled("dfa-regex '65000:.*'".into()),
        )
    };
    let same = CommunityList::new(vec![unhandled(), line(2, true, CommunityTerm::Internet)]);
    assert_eq!(same.permits(&cs(&["65000:1"])), Some(true));
    let alone = CommunityList::new(vec![unhandled()]);
    assert_eq!(alone.permits(&cs(&["65000:1"])), None);
    let earlier = CommunityList::new(vec![standard(0, false, &["65000:1"]), unhandled()]);
    assert_eq!(earlier.permits(&cs(&["65000:1"])), Some(false));
}

#[test]
fn ge_alone_runs_to_the_maximum_length_and_le_alone_starts_at_the_prefix_length() {
    let ge = PrefixList::new(vec![entry(5, true, "192.0.2.0/24", Some(26), None, None)]);
    assert!(ge.permits(pfx("192.0.2.64/26")));
    assert!(ge.permits(pfx("192.0.2.1/32")));
    assert!(!ge.permits(pfx("192.0.2.0/24")));
    let le = PrefixList::new(vec![entry(5, true, "192.0.2.0/24", None, Some(28), None)]);
    assert!(le.permits(pfx("192.0.2.0/24")));
    assert!(le.permits(pfx("192.0.2.16/28")));
    assert!(!le.permits(pfx("192.0.2.16/29")));
    let both = entry(5, true, "192.0.2.0/24", Some(26), Some(28), None);
    assert_eq!((both.min_len, both.max_len), (26, 28));
    let l = PrefixList::new(vec![entry(5, true, "192.0.2.0/24", None, Some(28), None)]);
    assert!(l.permits(pfx("192.0.2.240/28")));
    assert!(!l.permits(pfx("198.51.100.0/28")));
}

#[test]
fn eq_overrides_ge_and_le() {
    let e = entry(5, true, "192.0.2.0/24", Some(26), Some(30), Some(28));
    assert_eq!((e.min_len, e.max_len), (28, 28));
    let l = PrefixList::new(vec![e]);
    assert!(l.permits(pfx("192.0.2.16/28")));
    assert!(!l.permits(pfx("192.0.2.0/30")));
}

#[test]
fn the_first_prefix_line_in_ascending_sequence_wins_and_no_line_denies() {
    let l = PrefixList::new(vec![
        entry(10, true, "192.0.2.0/24", None, Some(32), None),
        entry(5, false, "192.0.2.128/25", None, Some(32), None),
    ]);
    assert!(!l.permits(pfx("192.0.2.192/26")));
    assert!(l.permits(pfx("192.0.2.64/26")));
    assert!(!l.permits(pfx("198.51.100.0/24")));
    assert!(!PrefixList::default().permits(pfx("192.0.2.0/24")));
}

#[test]
fn an_ipv6_prefix_list_with_ge_and_le_matches_the_lengths_in_its_range() {
    let l = PrefixList::new(vec![entry(
        5,
        true,
        "2001:db8::/32",
        Some(40),
        Some(48),
        None,
    )]);
    assert!(l.permits(pfx("2001:db8:100::/40")));
    assert!(l.permits(pfx("2001:db8:1::/48")));
    assert!(!l.permits(pfx("2001:db8::/32")));
    assert!(!l.permits(pfx("2001:db8:1:1::/64")));
    assert!(!l.permits(pfx("2001:db9::/40")));
}

// Route-maps.

#[test]
fn a_route_map_takes_the_first_matching_clause_and_denies_a_route_that_no_clause_matches() {
    let set = lists();
    let rm = route_map(
        "RM",
        vec![
            clause(
                10,
                false,
                vec![MatchTerm::PrefixList(vec!["A".into()])],
                vec![],
            ),
            clause(
                20,
                true,
                vec![MatchTerm::PrefixList(vec!["B".into()])],
                vec![SetAction::LocalPref(200)],
            ),
        ],
    );
    assert_eq!(run(&set, &rm, "192.0.2.0/24", &route()), PolicyResult::Deny);
    assert_eq!(
        permitted(run(&set, &rm, "198.51.100.0/24", &route())).local_pref,
        Some(200)
    );
    assert_eq!(
        run(&set, &rm, "203.0.113.0/24", &route()),
        PolicyResult::Deny
    );
}

#[test]
fn a_term_with_more_than_one_list_matches_when_one_list_matches() {
    let set = lists();
    let rm = route_map(
        "RM",
        vec![clause(
            10,
            true,
            vec![MatchTerm::PrefixList(vec!["A".into(), "B".into()])],
            vec![],
        )],
    );
    assert!(matches!(
        run(&set, &rm, "198.51.100.0/24", &route()),
        PolicyResult::Permit(_)
    ));
    assert_eq!(
        run(&set, &rm, "203.0.113.0/24", &route()),
        PolicyResult::Deny
    );
    assert_eq!(
        run(&set, &rm, "192.0.2.0/24", &route()),
        PolicyResult::Permit(route())
    );
}

#[test]
fn continue_goes_on_to_the_target_clause_and_keeps_the_earlier_set_actions() {
    let set = lists();
    let rm = route_map(
        "RM",
        vec![
            Clause {
                continue_to: Some(Continue::Seq(30)),
                ..clause(
                    10,
                    true,
                    vec![],
                    vec![SetAction::CommunityAdd(vec![c("65000:1")])],
                )
            },
            clause(20, true, vec![], vec![SetAction::LocalPref(300)]),
            clause(
                30,
                true,
                vec![MatchTerm::PrefixList(vec!["A".into()])],
                vec![SetAction::Med(MedSet::Value(5))],
            ),
        ],
    );
    let both = permitted(run(&set, &rm, "192.0.2.0/24", &route()));
    assert_eq!(both.communities, cs(&["65000:1"]));
    assert_eq!((both.med, both.local_pref), (Some(5), None));
    let first = permitted(run(&set, &rm, "203.0.113.0/24", &route()));
    assert_eq!(first.communities, cs(&["65000:1"]));
    assert_eq!((first.med, first.local_pref), (None, None));
}

#[test]
fn continue_to_a_matching_deny_clause_denies() {
    let set = lists();
    let rm = route_map(
        "RM",
        vec![
            Clause {
                continue_to: Some(Continue::Next),
                ..clause(10, true, vec![], vec![SetAction::LocalPref(200)])
            },
            clause(
                20,
                false,
                vec![MatchTerm::PrefixList(vec!["A".into()])],
                vec![],
            ),
        ],
    );
    assert_eq!(run(&set, &rm, "192.0.2.0/24", &route()), PolicyResult::Deny);
    assert_eq!(
        permitted(run(&set, &rm, "198.51.100.0/24", &route())).local_pref,
        Some(200)
    );
}

#[test]
fn a_later_clause_reads_the_input_route_or_the_changed_route_by_the_profile() {
    let set = lists();
    let rm = route_map(
        "RM",
        vec![
            Clause {
                continue_to: Some(Continue::Next),
                ..clause(10, true, vec![], vec![SetAction::LocalPref(200)])
            },
            clause(
                20,
                true,
                vec![MatchTerm::LocalPref(Cmp::Eq, 200)],
                vec![SetAction::Med(MedSet::Value(5))],
            ),
        ],
    );
    let k = key("192.0.2.0/24");
    let input = permitted(run_with(
        &set,
        &rm,
        &k,
        &route(),
        MatchReads::Input,
        Direction::Import,
    ));
    assert_eq!(input.med, None);
    let output = permitted(run_with(
        &set,
        &rm,
        &k,
        &route(),
        MatchReads::Output,
        Direction::Import,
    ));
    assert_eq!(output.med, Some(5));
}

// RPL.

fn in_a() -> Guard {
    Guard::Term(MatchTerm::PrefixList(vec!["A".into()]))
}

#[test]
fn rpl_drop_set_and_pass_decide_the_route() {
    let mut set = lists();
    set.community_lists.insert(
        "C".into(),
        CommunityList::new(vec![standard(1, true, &["65000:1"])]),
    );
    let policy = rpl(
        "P",
        vec![Statement::If {
            branches: vec![
                (in_a(), vec![Statement::Drop]),
                (
                    Guard::Term(MatchTerm::CommunityList {
                        names: vec!["C".into()],
                        every: false,
                    }),
                    vec![Statement::Set(SetAction::Med(MedSet::Value(10)))],
                ),
            ],
            otherwise: vec![Statement::Pass],
        }],
    );
    assert_eq!(
        run(&set, &policy, "192.0.2.0/24", &route()),
        PolicyResult::Deny
    );
    let mut tagged = route();
    tagged.communities = cs(&["65000:1"]);
    assert_eq!(
        permitted(run(&set, &policy, "198.51.100.0/24", &tagged)).med,
        Some(10)
    );
    assert_eq!(
        permitted(run(&set, &policy, "198.51.100.0/24", &route())),
        route()
    );
    assert_eq!(
        run(&set, &policy, "192.0.2.0/24", &tagged),
        PolicyResult::Deny
    );
}

#[test]
fn an_rpl_policy_with_no_pass_and_no_set_denies() {
    let set = lists();
    let policy = rpl(
        "P",
        vec![Statement::If {
            branches: vec![(in_a(), vec![Statement::Set(SetAction::LocalPref(200))])],
            otherwise: vec![],
        }],
    );
    assert_eq!(
        permitted(run(&set, &policy, "192.0.2.0/24", &route())).local_pref,
        Some(200)
    );
    assert_eq!(
        run(&set, &policy, "198.51.100.0/24", &route()),
        PolicyResult::Deny
    );
}

#[test]
fn done_in_an_applied_policy_ends_each_applied_policy_and_permits() {
    let mut set = lists();
    set.policies.insert(
        "CHILD".into(),
        rpl(
            "CHILD",
            vec![
                Statement::If {
                    branches: vec![(in_a(), vec![Statement::Done])],
                    otherwise: vec![],
                },
                Statement::Set(SetAction::Weight(50)),
            ],
        ),
    );
    let parent = rpl(
        "PARENT",
        vec![
            Statement::Apply("CHILD".into()),
            Statement::Set(SetAction::Med(MedSet::Value(99))),
        ],
    );
    let a = permitted(run(&set, &parent, "192.0.2.0/24", &route()));
    assert_eq!((a.weight, a.med), (0, None));
    let b = permitted(run(&set, &parent, "198.51.100.0/24", &route()));
    assert_eq!((b.weight, b.med), (50, Some(99)));
}

#[test]
fn drop_in_a_nested_applied_policy_ends_each_policy_and_denies() {
    let mut set = lists();
    set.policies
        .insert("INNER".into(), rpl("INNER", vec![Statement::Drop]));
    set.policies.insert(
        "MIDDLE".into(),
        rpl(
            "MIDDLE",
            vec![Statement::Apply("INNER".into()), Statement::Done],
        ),
    );
    let outer = rpl(
        "OUTER",
        vec![
            Statement::If {
                branches: vec![(in_a(), vec![Statement::Apply("MIDDLE".into())])],
                otherwise: vec![],
            },
            Statement::Done,
        ],
    );
    assert_eq!(
        run(&set, &outer, "192.0.2.0/24", &route()),
        PolicyResult::Deny
    );
    assert!(matches!(
        run(&set, &outer, "198.51.100.0/24", &route()),
        PolicyResult::Permit(_)
    ));
}

#[test]
fn an_applied_policy_with_no_verdict_returns_to_its_caller() {
    let mut set = lists();
    set.policies.insert(
        "INNER".into(),
        rpl("INNER", vec![Statement::Set(SetAction::Tag(7))]),
    );
    let outer = rpl(
        "OUTER",
        vec![
            Statement::Apply("INNER".into()),
            Statement::Set(SetAction::Weight(5)),
        ],
    );
    let out = permitted(run(&set, &outer, "192.0.2.0/24", &route()));
    assert_eq!((out.tag, out.weight), (Some(7), 5));
}

#[test]
fn the_private_as_numbers_are_the_ranges_of_rfc_6996() {
    assert!(!Asn(64500).is_private());
    assert!(Asn(65001).is_private());
    assert!(!Asn(65535).is_private());
    assert!(Asn(4_200_000_000).is_private());
    assert!(!Asn(4_294_967_295).is_private());
    for (number, private) in [
        (64511, false),
        (64512, true),
        (65534, true),
        (4_199_999_999, false),
        (4_294_967_294, true),
    ] {
        assert_eq!(Asn(number).is_private(), private, "{number}");
    }
}

#[test]
fn an_apply_loop_is_unknown() {
    let mut set = lists();
    set.policies
        .insert("P".into(), rpl("P", vec![Statement::Apply("Q".into())]));
    set.policies
        .insert("Q".into(), rpl("Q", vec![Statement::Apply("P".into())]));
    let r = run(&set, &set.policies["P"].clone(), "192.0.2.0/24", &route());
    assert_eq!(unknown_reason(&r), Some(Reason::PolicyClauseNotEvaluated));
}

#[test]
fn rpl_guards_combine_with_not_and_and_or() {
    let set = lists();
    let in_b = Guard::Term(MatchTerm::PrefixList(vec!["B".into()]));
    let policy = rpl(
        "P",
        vec![Statement::If {
            branches: vec![(
                Guard::Or(vec![
                    Guard::And(vec![in_a(), Guard::Term(MatchTerm::Origin(BgpOrigin::Igp))]),
                    Guard::Not(Box::new(Guard::Or(vec![in_a(), in_b]))),
                ]),
                vec![Statement::Pass],
            )],
            otherwise: vec![Statement::Drop],
        }],
    );
    assert!(matches!(
        run(&set, &policy, "192.0.2.0/24", &route()),
        PolicyResult::Permit(_)
    ));
    assert_eq!(
        run(&set, &policy, "198.51.100.0/24", &route()),
        PolicyResult::Deny
    );
    assert!(matches!(
        run(&set, &policy, "203.0.113.0/24", &route()),
        PolicyResult::Permit(_)
    ));
    let mut changed = route();
    changed.origin = BgpOrigin::Incomplete;
    assert_eq!(
        run(&set, &policy, "192.0.2.0/24", &changed),
        PolicyResult::Deny
    );
}

// Set actions.

fn apply(actions: Vec<SetAction>, p: &BgpPath, direction: Direction) -> PolicyResult {
    let set = lists();
    let rm = route_map("RM", vec![clause(10, true, vec![], actions)]);
    run_with(
        &set,
        &rm,
        &key("192.0.2.0/24"),
        p,
        MatchReads::Input,
        direction,
    )
}

#[test]
fn set_metric_adds_and_subtracts_within_the_range_of_the_med() {
    let mut p = route();
    p.med = Some(10);
    assert_eq!(
        permitted(apply(
            vec![SetAction::Med(MedSet::Add(5))],
            &p,
            Direction::Import
        ))
        .med,
        Some(15)
    );
    assert_eq!(
        permitted(apply(
            vec![SetAction::Med(MedSet::Subtract(20))],
            &p,
            Direction::Import
        ))
        .med,
        Some(0)
    );
    p.med = Some(u32::MAX - 1);
    assert_eq!(
        permitted(apply(
            vec![SetAction::Med(MedSet::Add(5))],
            &p,
            Direction::Import
        ))
        .med,
        Some(u32::MAX)
    );
    p.med = None;
    assert_eq!(
        permitted(apply(
            vec![SetAction::Med(MedSet::Add(5))],
            &p,
            Direction::Import
        ))
        .med,
        Some(5)
    );
}

#[test]
fn prepend_and_prepend_last_as_add_to_the_front_of_the_path() {
    let p = route();
    let out = permitted(apply(
        vec![SetAction::AsPathPrepend(vec![Asn(64499), Asn(64499)])],
        &p,
        Direction::Export,
    ));
    assert_eq!(out.as_path, AsPath::sequence(&[64499, 64499, 64500, 64501]));
    let last = permitted(apply(
        vec![SetAction::AsPathPrependLastAs(2)],
        &p,
        Direction::Import,
    ));
    assert_eq!(
        last.as_path,
        AsPath::sequence(&[64500, 64500, 64500, 64501])
    );
    let empty = ibgp("192.0.2.1", &[]);
    let r = apply(
        vec![SetAction::AsPathPrependLastAs(2)],
        &empty,
        Direction::Import,
    );
    assert_eq!(unknown_reason(&r), Some(Reason::PolicyClauseNotEvaluated));
}

#[test]
fn next_hop_peer_address_is_the_peer_on_import_and_the_local_address_on_export() {
    let mut p = route();
    p.next_hop = Some(ip("192.0.2.88"));
    let nh = |d| {
        permitted(apply(
            vec![SetAction::NextHop(NextHopSet::PeerAddress)],
            &p,
            d,
        ))
        .next_hop
    };
    assert_eq!(nh(Direction::Import), Some(ip("192.0.2.1")));
    assert_eq!(nh(Direction::Export), Some(ip("192.0.2.254")));
    let own = permitted(apply(
        vec![SetAction::NextHop(NextHopSet::SelfAddress)],
        &p,
        Direction::Import,
    ));
    assert_eq!(own.next_hop, Some(ip("192.0.2.254")));
    assert_eq!(
        permitted(apply(
            vec![SetAction::NextHop(NextHopSet::SelfAddress)],
            &p,
            Direction::Export
        ))
        .next_hop,
        Some(ip("192.0.2.254"))
    );
    assert_eq!(p.next_hop, Some(ip("192.0.2.88")));
}

#[test]
fn community_replace_add_and_delete_and_the_other_set_actions() {
    let mut set = lists();
    set.community_lists.insert(
        "DEL".into(),
        CommunityList::new(vec![
            standard(1, false, &["65000:2"]),
            CommunityLine::expanded(2, true, "^65000:"),
        ]),
    );
    let rm = route_map(
        "RM",
        vec![clause(
            10,
            true,
            vec![],
            vec![
                SetAction::CommunityDelete("DEL".into()),
                SetAction::CommunityAdd(vec![c("64500:7")]),
                SetAction::RouteTargetAdd(vec!["64500:100".parse::<AdminValue>().unwrap()]),
                SetAction::Weight(50),
                SetAction::Origin(BgpOrigin::Incomplete),
                SetAction::Tag(7),
            ],
        )],
    );
    let mut p = route();
    p.communities = cs(&["65000:1", "65000:2", "65001:1"]);
    let out = permitted(run(&set, &rm, "192.0.2.0/24", &p));
    assert_eq!(out.communities, cs(&["65000:2", "65001:1", "64500:7"]));
    assert_eq!(
        out.ext_communities,
        BTreeSet::from([ExtCommunity::RouteTarget(AdminValue::As2 {
            asn: 64500,
            value: 100
        })])
    );
    assert_eq!(
        (out.weight, out.origin, out.tag),
        (50, BgpOrigin::Incomplete, Some(7))
    );
    let replaced = permitted(apply(
        vec![SetAction::CommunityReplace(vec![c("64500:1")])],
        &p,
        Direction::Import,
    ));
    assert_eq!(replaced.communities, cs(&["64500:1"]));
}

// Match bounds.

#[test]
fn an_unhandled_term_gives_a_result_where_both_of_its_values_give_the_same_result() {
    crate::cases::check!(
        an_unhandled_term_gives_a_result_where_both_of_its_values_give_the_same_result_case,
        two_permits_with_different_set_actions_are_unknown,
    );
}

fn an_unhandled_term_gives_a_result_where_both_of_its_values_give_the_same_result_case() {
    let set = lists();
    let unhandled = || MatchTerm::Unhandled("match ip address 99".into());
    let rm = route_map(
        "RM",
        vec![
            clause(
                10,
                false,
                vec![MatchTerm::PrefixList(vec!["A".into()]), unhandled()],
                vec![],
            ),
            clause(20, true, vec![], vec![]),
        ],
    );
    assert_eq!(
        permitted(run(&set, &rm, "198.51.100.0/24", &route())),
        route()
    );
    let r = run(&set, &rm, "192.0.2.0/24", &route());
    assert_eq!(unknown_reason(&r), Some(Reason::PolicyClauseNotEvaluated));
    let PolicyResult::Unknown(u) = r else {
        unreachable!()
    };
    assert_eq!(u.reason.text(), "policy clause not evaluated");
    assert!(
        !u.details.is_empty()
            && u.details
                .iter()
                .all(|d| d.starts_with("RM 10") && d.contains("match ip address 99")),
        "{:?}",
        u.details
    );

    let deny_both = route_map(
        "RM",
        vec![
            clause(10, false, vec![unhandled()], vec![]),
            clause(20, false, vec![], vec![]),
        ],
    );
    assert_eq!(
        run(&set, &deny_both, "192.0.2.0/24", &route()),
        PolicyResult::Deny
    );
}

fn two_permits_with_different_set_actions_are_unknown() {
    let set = lists();
    let rm = route_map(
        "RM",
        vec![
            clause(
                10,
                true,
                vec![MatchTerm::Unhandled("match x".into())],
                vec![SetAction::LocalPref(200)],
            ),
            clause(20, true, vec![], vec![]),
        ],
    );
    assert_eq!(
        unknown_reason(&run(&set, &rm, "192.0.2.0/24", &route())),
        Some(Reason::PolicyClauseNotEvaluated)
    );
}

#[test]
fn an_unhandled_action_is_unknown_only_where_a_route_reaches_it() {
    let set = lists();
    let rm = route_map(
        "RM",
        vec![
            clause(
                10,
                true,
                vec![MatchTerm::PrefixList(vec!["A".into()])],
                vec![SetAction::Unhandled("set dampening".into())],
            ),
            clause(20, true, vec![], vec![]),
        ],
    );
    assert_eq!(
        unknown_reason(&run(&set, &rm, "192.0.2.0/24", &route())),
        Some(Reason::PolicyClauseNotEvaluated)
    );
    assert!(matches!(
        run(&set, &rm, "198.51.100.0/24", &route()),
        PolicyResult::Permit(_)
    ));
}

#[test]
fn a_list_that_the_set_does_not_hold_is_an_unknown_match() {
    let set = lists();
    let rm = route_map(
        "RM",
        vec![clause(
            10,
            true,
            vec![MatchTerm::PrefixList(vec!["NONE".into()])],
            vec![],
        )],
    );
    assert_eq!(
        unknown_reason(&run(&set, &rm, "192.0.2.0/24", &route())),
        Some(Reason::PolicyClauseNotEvaluated)
    );
    let or_known = route_map(
        "RM",
        vec![clause(
            10,
            true,
            vec![MatchTerm::PrefixList(vec!["NONE".into(), "A".into()])],
            vec![],
        )],
    );
    assert!(matches!(
        run(&set, &or_known, "192.0.2.0/24", &route()),
        PolicyResult::Permit(_)
    ));
}

// Neighbour policies and the stage.

fn process(platform: Option<Platform>) -> (BgpProcess, Neighbor) {
    let mut p = BgpProcess::new(
        "r1",
        "default",
        platform,
        Asn(64496),
        bgp_common::v4("192.0.2.254"),
    );
    let n = Neighbor::new(ip("192.0.2.1"), Asn(64500));
    p.neighbors.insert(n.address, n.clone());
    (p, n)
}

#[test]
fn an_undefined_neighbour_route_map_denies_and_an_undefined_iosxr_policy_takes_the_no_policy_rule()
{
    for (platform, kind_ebgp, want_permit) in [
        (Platform::Iosxe, true, false),
        (Platform::Nxos, true, false),
        (Platform::FrrDatacenter, true, false),
        (Platform::Iosxr, true, false),
        (Platform::Iosxr, false, true),
    ] {
        let (proc_, mut n) = process(Some(platform));
        if !kind_ebgp {
            n.remote_as = proc_.asn;
        }
        n.import_policy = Some("ABSENT".into());
        let profile = proc_.profile();
        let r = neighbor_policy(
            &proc_,
            &n,
            Direction::Import,
            &key("192.0.2.0/24"),
            &route(),
            profile.as_ref(),
        );
        assert_eq!(
            r,
            if want_permit {
                PolicyResult::Permit(route())
            } else {
                PolicyResult::Deny
            },
            "{platform:?} {kind_ebgp}"
        );
    }
}

#[test]
fn a_platform_with_no_profile_gives_no_bgp_profile() {
    let (proc_, n) = process(None);
    let r = neighbor_policy(
        &proc_,
        &n,
        Direction::Import,
        &key("192.0.2.0/24"),
        &route(),
        None,
    );
    assert_eq!(unknown_reason(&r), Some(Reason::NoBgpProfile));
    assert_eq!(Reason::NoBgpProfile.text(), "no bgp profile");
}

#[test]
fn the_policy_stage_reads_the_policy_its_lists_and_the_applied_policies() {
    let (mut proc_, mut n) = process(Some(Platform::Iosxr));
    n.import_policy = Some("IN".into());
    proc_.neighbors.insert(n.address, n.clone());
    proc_.policy = lists();
    proc_.policy.community_lists.insert(
        "DEL".into(),
        CommunityList::new(vec![standard(1, true, &["65000:1"])]),
    );
    proc_.policy.policies.insert(
        "IN".into(),
        rpl(
            "IN",
            vec![Statement::If {
                branches: vec![(in_a(), vec![Statement::Apply("SUB".into())])],
                otherwise: vec![Statement::Pass],
            }],
        ),
    );
    proc_.policy.policies.insert(
        "SUB".into(),
        rpl(
            "SUB",
            vec![Statement::Set(SetAction::CommunityDelete("DEL".into()))],
        ),
    );
    let stage = PolicyStage {
        process: &proc_,
        neighbor: n.address,
        direction: Direction::Import,
    };
    let reads = stage.reads();
    let names: Vec<String> = reads
        .iter()
        .filter_map(|r| match r {
            ObjectRef::Policy { name, .. } => Some(format!("policy {name}")),
            ObjectRef::PrefixList { name, .. } => Some(format!("prefix-list {name}")),
            ObjectRef::CommunityList { name, .. } => Some(format!("community-list {name}")),
            _ => None,
        })
        .collect();
    assert_eq!(
        names,
        [
            "policy IN",
            "policy SUB",
            "prefix-list A",
            "community-list DEL"
        ]
    );
    assert!(reads.contains(&ObjectRef::Profile(Some(Platform::Iosxr))));
    assert_eq!(stage.name(), "bgp import policy");
    let r = stage.run(&(key("198.51.100.0/24"), route()));
    assert_eq!(permitted(r), route());
    for reference in &reads {
        match reference {
            ObjectRef::Policy { device, vrf, .. }
            | ObjectRef::PrefixList { device, vrf, .. }
            | ObjectRef::CommunityList { device, vrf, .. } => {
                assert_eq!((device.as_str(), vrf.as_str()), ("r1", "default"));
            }
            _ => {}
        }
    }
    let mut tagged = route();
    tagged.communities = cs(&["65000:1", "65000:2"]);
    let mut after = tagged.clone();
    after.communities = cs(&["65000:2"]);
    assert_eq!(
        permitted(stage.run(&(key("192.0.2.0/24"), tagged.clone()))),
        after
    );
    assert_eq!(
        permitted(stage.run(&(key("198.51.100.0/24"), tagged.clone()))),
        tagged
    );
}

#[test]
fn community_list_deletes_multi_community_all_term() {
    let list = CommunityList::new(vec![standard(10, true, &["65000:1", "65000:2"])]);
    assert_eq!(list.deletes(c("65000:1")), Some(true));
    assert_eq!(list.deletes(c("65000:2")), Some(true));
    assert_eq!(list.deletes(c("65000:3")), Some(false));
}

#[test]
fn match_med_treats_none_as_zero() {
    let set = lists();
    let rm = route_map(
        "MED",
        vec![clause(10, true, vec![MatchTerm::Med(Cmp::Eq, 0)], vec![])],
    );
    let mut p = route();
    p.med = None;
    assert!(matches!(
        run(&set, &rm, "192.0.2.0/24", &p),
        PolicyResult::Permit(_)
    ));
    p.med = Some(0);
    assert!(matches!(
        run(&set, &rm, "192.0.2.0/24", &p),
        PolicyResult::Permit(_)
    ));
    p.med = Some(1);
    assert_eq!(run(&set, &rm, "192.0.2.0/24", &p), PolicyResult::Deny);
}

#[test]
fn xr_as_path_operators_ignore_repeated_asns() {
    let tokens = vec![Asn(10), Asn(20), Asn(30)];
    for (term, expected) in [
        (AsPathTerm::NeighborIs(tokens.clone()), [true, false, false]),
        (
            AsPathTerm::OriginatesFrom(tokens.clone()),
            [true, false, false],
        ),
        (AsPathTerm::PassesThrough(tokens), [true, true, false]),
    ] {
        let line = AsPathLine {
            seq: 10,
            permit: true,
            term,
        };
        for (path, want) in [
            vec![10, 10, 10, 20, 20, 30, 30],
            vec![40, 10, 20, 20, 30, 40],
            vec![10, 20, 10, 30],
        ]
        .into_iter()
        .zip(expected)
        {
            assert_eq!(
                line.matches(&AsPath::sequence(&path)),
                Some(want),
                "{line:?} {path:?}"
            );
        }
        assert_eq!(line.matches(&AsPath::sequence(&[10, 20, 30])), Some(true));
        assert_eq!(line.matches(&AsPath::default()), Some(false));
    }
}

#[test]
fn frr_prepends_last_as_only_from_a_leading_as_sequence() {
    use rsim_routing::bgp::{AsSegment, SegmentKind};

    for platform in [Platform::FrrTraditional, Platform::FrrDatacenter] {
        let (mut speaker, mut peer) = process(Some(platform));
        peer.export_policy = Some("LAST".into());
        speaker.policy.policies.insert(
            "LAST".into(),
            route_map(
                "LAST",
                vec![clause(
                    10,
                    true,
                    vec![],
                    vec![SetAction::AsPathPrependLastAs(2)],
                )],
            ),
        );
        let apply = |path| {
            let mut input = route();
            input.as_path = path;
            permitted(neighbor_policy(
                &speaker,
                &peer,
                Direction::Export,
                &key("198.51.100.0/24"),
                &input,
                speaker.profile().as_ref(),
            ))
            .as_path
            .clone()
        };
        let ordinary = AsPath::sequence(&[64496, 64497]);
        assert_eq!(
            apply(ordinary.clone()).to_string(),
            "64496 64496 64496 64497"
        );
        for kind in [
            SegmentKind::Set,
            SegmentKind::ConfedSet,
            SegmentKind::ConfedSequence,
        ] {
            let mut path = ordinary.clone();
            path.segments.insert(
                0,
                AsSegment {
                    kind,
                    asns: vec![Asn(64500), Asn(64501)],
                },
            );
            assert_eq!(apply(path.clone()), path);
        }
        assert_eq!(apply(AsPath::default()), AsPath::default());
    }
}

#[test]
fn as_path_prepend_and_neighbor_is_and_prepend_last_as_respect_confed_segments() {
    let base = AsPath::sequence(&[64500, 64501]).prepend_confed(Asn(65101));
    let prepended = base.prepend(&[Asn(64499)]);
    assert_eq!(prepended.to_string(), "(65101) 64499 64500 64501");

    let n_is = AsPathLine {
        seq: 10,
        permit: true,
        term: AsPathTerm::NeighborIs(vec![Asn(64500)]),
    };
    assert_eq!(n_is.matches(&base), Some(true));

    let set = lists();
    let rm = route_map(
        "LAST",
        vec![clause(
            10,
            true,
            vec![],
            vec![SetAction::AsPathPrependLastAs(2)],
        )],
    );
    let mut p = route();
    p.as_path = base;
    let out = permitted(run(&set, &rm, "192.0.2.0/24", &p));
    assert_eq!(out.as_path.to_string(), "(65101) 64500 64500 64500 64501");
}

#[test]
fn pattern_parse_preserves_leading_and_trailing_spaces() {
    use rsim_routing::bgp::Pattern;
    let p = Pattern::parse(" 65001 ").unwrap();
    assert!(p.is_match("65000 65001 65002"));
    assert!(!p.is_match("165001"));
    assert!(!p.is_match("65001"));
}

#[test]
fn unhandled_terms_with_equal_text_in_two_clauses_are_separate_choices() {
    let hidden = MatchTerm::Unhandled("match community <secret>".into());
    let policy = route_map(
        "RM",
        vec![
            clause(10, false, vec![hidden.clone()], vec![]),
            clause(20, true, vec![hidden], vec![]),
        ],
    );
    assert_eq!(
        unknown_reason(&run(&lists(), &policy, "192.0.2.0/24", &route())),
        Some(Reason::PolicyClauseNotEvaluated)
    );
}

#[test]
fn an_unread_as_path_length_after_a_prepend_has_a_new_match_choice() {
    let length = MatchTerm::AsPathLength(Cmp::Eq, 3);
    let policy = route_map(
        "LEN",
        vec![
            clause(10, false, vec![length.clone()], vec![]),
            Clause {
                continue_to: Some(Continue::Next),
                ..clause(
                    20,
                    true,
                    vec![],
                    vec![SetAction::AsPathPrepend(vec![Asn(64496)])],
                )
            },
            clause(30, true, vec![length], vec![]),
            Clause::new(40, false),
        ],
    );
    let mut path = route();
    path.as_path_known = false;
    let apply = |reads| {
        run_with(
            &lists(),
            &policy,
            &key("198.51.100.0/24"),
            &path,
            reads,
            Direction::Import,
        )
    };
    assert_eq!(apply(MatchReads::Input), PolicyResult::Deny);
    assert_eq!(
        unknown_reason(&apply(MatchReads::Output)),
        Some(Reason::PathAttributesNotCollected)
    );
}

#[test]
fn explore_keys_by_term_identity_and_caps_branch_explosion() {
    let set = lists();
    let u = Guard::Term(MatchTerm::Unhandled("match rpki valid".into()));
    let pol = rpl(
        "T",
        vec![
            Statement::If {
                branches: vec![(u.clone(), vec![Statement::Set(SetAction::LocalPref(200))])],
                otherwise: vec![],
            },
            Statement::If {
                branches: vec![(
                    Guard::Not(Box::new(u)),
                    vec![Statement::Set(SetAction::LocalPref(200))],
                )],
                otherwise: vec![],
            },
        ],
    );
    let out = permitted(run(&set, &pol, "192.0.2.0/24", &route()));
    assert_eq!(out.local_pref, Some(200));

    let clauses: Vec<Clause> = (0..25)
        .map(|i| {
            let mut cl = clause(
                (i + 1) * 10,
                true,
                vec![MatchTerm::Unhandled(format!("unknown_{i}"))],
                vec![SetAction::LocalPref(100 + i)],
            );
            cl.continue_to = Some(rsim_routing::bgp::Continue::Next);
            cl
        })
        .collect();
    // Distinct clauses can disagree before the exploration budget runs out.
    let big = route_map("BIG", clauses);
    let result = run(&set, &big, "192.0.2.0/24", &route());
    let PolicyResult::Unknown(cause) = &result else {
        panic!("{result:?}")
    };
    assert_eq!(cause.reason, Reason::PolicyClauseNotEvaluated);
    assert!(
        cause
            .details
            .iter()
            .any(|d| d.contains("BIG 10:") && d.contains("unknown_0")),
        "{cause}"
    );
    assert!(
        cause
            .details
            .iter()
            .any(|d| d.contains("BIG 250:") && d.contains("unknown_24")),
        "{cause}"
    );
}

#[test]
fn xr_rpl_guards_read_the_original_med_across_apply() {
    let reads = rsim_routing::bgp::BgpProfile::of(Platform::Iosxr).match_reads;
    let check = Statement::If {
        branches: vec![(
            Guard::Term(MatchTerm::Med(Cmp::Eq, 42)),
            vec![Statement::Drop],
        )],
        otherwise: vec![Statement::Pass],
    };
    let mut set = lists();
    set.policies
        .insert("CHECK".into(), rpl("CHECK", vec![check.clone()]));
    for guard in [check, Statement::Apply("CHECK".into())] {
        let policy = rpl(
            "IN",
            vec![Statement::Set(SetAction::Med(MedSet::Value(42))), guard],
        );
        let run = |med| {
            let mut path = route();
            path.med = Some(med);
            run_with(
                &set,
                &policy,
                &key("192.0.2.0/24"),
                &path,
                reads,
                Direction::Import,
            )
        };
        assert_eq!(permitted(run(7)).med, Some(42));
        assert_eq!(run(42), PolicyResult::Deny);
    }
}

#[test]
fn exhausted_exploration_of_equivalent_policy_branches_is_a_resource_limit() {
    let set = lists();
    let policy = |count| {
        rpl(
            "OUT",
            (0..count)
                .map(|i| Statement::If {
                    branches: vec![(
                        Guard::Term(MatchTerm::Unhandled(format!("guard_{i}"))),
                        vec![Statement::Pass],
                    )],
                    otherwise: vec![Statement::Pass],
                })
                .collect(),
        )
    };
    // Each run branches once for each previously undecided guard.
    // Seven guards take 255 calls. An eighth exceeds the 256-call bound.
    for count in [7, 8, 9, 7] {
        let result = run(&set, &policy(count), "192.0.2.0/24", &route());
        if count == 7 {
            assert!(matches!(result, PolicyResult::Permit(_)));
        } else {
            assert_eq!(unknown_reason(&result), Some(Reason::ResourceLimit));
        }
    }
}

#[test]
fn replacing_equal_scalar_values_updates_only_their_evidence_without_copying_attributes() {
    use rsim_routing::bgp::{
        AttributeEvidence::{Known, Unread},
        ScalarEvidence,
    };
    use std::sync::Arc;
    let mut source = route();
    source.attributes_collected = false;
    source.communities.insert(c("64500:123"));
    let mut path = source.clone();
    let mut expected = source.scalars();
    assert_eq!(
        expected,
        ScalarEvidence {
            med: Unread,
            weight: Unread,
            origin: Unread,
            local_pref: Unread
        }
    );
    path.replace_med(source.med);
    expected.med = Known;
    assert_eq!(path.scalars(), expected);
    assert!(Arc::ptr_eq(&source.attr, &path.attr));
    path.replace_local_pref(source.local_pref);
    expected.local_pref = Known;
    assert_eq!(path.scalars(), expected);
    assert!(Arc::ptr_eq(&source.attr, &path.attr));
    path.replace_origin(source.origin);
    expected.origin = Known;
    assert_eq!(path.scalars(), expected);
    assert!(Arc::ptr_eq(&source.attr, &path.attr));
    path.replace_weight(source.weight);
    expected.weight = Known;
    assert_eq!(path.scalars(), expected);
    assert!(Arc::ptr_eq(&source.attr, &path.attr));
    assert_eq!(source.scalars().med, Unread);
    path.replace_med(Some(7));
    assert!(!Arc::ptr_eq(&source.attr, &path.attr));
    assert_eq!(source.med, None);
    assert_eq!(path.med, Some(7));
    assert_eq!(source.communities, path.communities);
}

#[test]
fn xr_rpl_applied_dispositions_and_cumulative_writes_use_one_input() {
    // Cisco IOS XR, Policy execution and semantics. Applied policies
    // share disposition, while guards keep reading the input route.
    let mut set = lists();
    let mut input = route();
    input.med = Some(7);
    input.communities = cs(&["64500:1"]);
    let inner = rpl(
        "INNER",
        vec![
            Statement::Set(SetAction::LocalPref(200)),
            Statement::Set(SetAction::CommunityAdd(vec![c("64500:2")])),
            Statement::Set(SetAction::AsPathPrepend(vec![Asn(64502), Asn(64502)])),
            Statement::If {
                branches: vec![(
                    Guard::Term(MatchTerm::Med(Cmp::Eq, 42)),
                    vec![Statement::Drop],
                )],
                otherwise: vec![Statement::Set(SetAction::LocalPref(300))],
            },
        ],
    );
    set.policies.insert("INNER".into(), inner);
    let outer = rpl(
        "OUTER",
        vec![
            Statement::Set(SetAction::Med(MedSet::Value(42))),
            Statement::Apply("INNER".into()),
            Statement::Set(SetAction::CommunityAdd(vec![c("64500:3")])),
            Statement::Set(SetAction::AsPathPrepend(vec![Asn(64503)])),
        ],
    );
    set.policies.insert("OUTER".into(), outer);
    let evaluate = |body| {
        run_with(
            &set,
            &rpl("ROOT", body),
            &key("192.0.2.0/24"),
            &input,
            rsim_routing::bgp::BgpProfile::of(Platform::Iosxr).match_reads,
            Direction::Import,
        )
    };
    let apply = Statement::Apply("OUTER".into());
    let result = permitted(evaluate(vec![apply.clone()]));
    assert_eq!(result.local_pref, Some(300));
    assert_eq!(result.med, Some(42));
    assert_eq!(result.communities, cs(&["64500:1", "64500:2", "64500:3"]));
    assert_eq!(
        result.as_path,
        AsPath::sequence(&[64503, 64502, 64502, 64500, 64501])
    );
    assert_eq!(evaluate(vec![]), PolicyResult::Deny);
    assert_eq!(
        evaluate(vec![Statement::Pass, apply.clone(), Statement::Drop]),
        PolicyResult::Deny
    );
    assert_eq!(
        permitted(evaluate(vec![
            apply.clone(),
            Statement::Done,
            Statement::Drop
        ])),
        result
    );
    assert_eq!(
        unknown_reason(&evaluate(vec![
            apply,
            Statement::Unhandled("unsupported".into())
        ])),
        Some(Reason::PolicyClauseNotEvaluated)
    );
}

#[test]
fn xr_nested_neighbor_calls_read_unmodified_attributes_in_both_directions() {
    let (mut speaker, mut neighbor) = process(Some(Platform::Iosxr));
    neighbor.import_policy = Some("ROOT".into());
    neighbor.export_policy = Some("ROOT".into());
    speaker.policy.community_lists.insert(
        "ADDED".into(),
        CommunityList::new(vec![standard(10, true, &["64500:2"])]),
    );
    let med = |v| Guard::Term(MatchTerm::Med(Cmp::Eq, v));
    let changed = Guard::Or(vec![
        Guard::Term(MatchTerm::CommunityList {
            names: vec!["ADDED".into()],
            every: false,
        }),
        Guard::Term(MatchTerm::LocalPref(Cmp::Eq, 250)),
    ]);
    let inner = rpl(
        "INNER",
        vec![Statement::If {
            branches: vec![
                (
                    changed,
                    vec![Statement::Set(SetAction::Unhandled(
                        "unmodelled action".into(),
                    ))],
                ),
                (med(42), vec![Statement::Drop]),
                (
                    med(7),
                    vec![Statement::Set(SetAction::LocalPref(300)), Statement::Done],
                ),
            ],
            otherwise: vec![Statement::Pass],
        }],
    );
    let middle = rpl(
        "MIDDLE",
        vec![
            Statement::Set(SetAction::LocalPref(250)),
            Statement::Set(SetAction::CommunityAdd(vec![c("64500:2")])),
            Statement::If {
                branches: vec![(
                    Guard::Term(MatchTerm::AsPathLength(Cmp::Eq, 3)),
                    vec![Statement::Drop],
                )],
                otherwise: vec![Statement::Apply("INNER".into())],
            },
            Statement::Set(SetAction::LocalPref(400)),
        ],
    );
    let root = rpl(
        "ROOT",
        vec![
            Statement::Set(SetAction::Med(MedSet::Value(42))),
            Statement::Set(SetAction::AsPathPrepend(vec![Asn(64502)])),
            Statement::Apply("MIDDLE".into()),
            Statement::Set(SetAction::CommunityAdd(vec![c("64500:3")])),
        ],
    );
    for policy in [inner, middle, root] {
        speaker.policy.policies.insert(policy.name.clone(), policy);
    }
    for direction in [Direction::Import, Direction::Export] {
        let run = |input: &BgpPath| {
            neighbor_policy(
                &speaker,
                &neighbor,
                direction,
                &key("192.0.2.0/24"),
                input,
                speaker.profile().as_ref(),
            )
        };
        for (incoming, preference, communities) in [
            (7, 300, cs(&["64500:1", "64500:2"])),
            (8, 400, cs(&["64500:1", "64500:2", "64500:3"])),
        ] {
            let mut input = route();
            input.med = Some(incoming);
            input.communities = cs(&["64500:1"]);
            let permitted_path = permitted(run(&input));
            assert_eq!(permitted_path.local_pref, Some(preference));
            assert_eq!(permitted_path.communities, communities);
            assert_eq!(permitted_path.med, Some(42));
            assert_eq!(
                permitted_path.as_path,
                AsPath::sequence(&[64502, 64500, 64501])
            );
            input.communities.insert(c("64500:2"));
            let PolicyResult::Unknown(cause) = run(&input) else {
                panic!("the original route reaches the unsupported action")
            };
            assert_eq!(cause.reason, Reason::PolicyClauseNotEvaluated);
            assert!(cause.to_string().contains("INNER"));
            assert!(cause.to_string().contains("unmodelled action"));
        }
        let mut denied = route();
        denied.med = Some(42);
        assert_eq!(run(&denied), PolicyResult::Deny);
    }
}

#[test]
fn frr_denies_after_on_match_next_when_a_later_clause_does_not_match() {
    let miss = clause(
        20,
        true,
        vec![MatchTerm::PrefixList(vec!["B".into()])],
        vec![],
    );
    let prefix = key("192.0.2.0/24");
    for platform in [
        Platform::FrrTraditional,
        Platform::FrrDatacenter,
        Platform::Iosxe,
    ] {
        let (mut speaker, mut neighbor) = process(Some(platform));
        speaker.policy = lists();
        neighbor.import_policy = Some("MAP".into());
        neighbor.export_policy = Some("MAP".into());
        let retain = platform == Platform::Iosxe;
        for (target, rest, allow) in [
            (Continue::Next, vec![miss.clone()], retain),
            (Continue::Seq(20), vec![miss.clone()], retain),
            (Continue::Next, vec![], true),
            (Continue::Seq(30), vec![miss.clone()], true),
            (
                Continue::Next,
                vec![miss.clone(), Clause::new(30, true)],
                true,
            ),
            (Continue::Next, vec![Clause::new(20, false)], false),
        ] {
            let first = Clause {
                continue_to: Some(target),
                ..clause(10, true, vec![], vec![SetAction::LocalPref(200)])
            };
            let clauses = std::iter::once(first).chain(rest).collect();
            speaker
                .policy
                .policies
                .insert("MAP".into(), route_map("MAP", clauses));
            for direction in [Direction::Import, Direction::Export] {
                let result = neighbor_policy(
                    &speaker,
                    &neighbor,
                    direction,
                    &prefix,
                    &route(),
                    speaker.profile().as_ref(),
                );
                if allow {
                    assert_eq!(permitted(result).local_pref, Some(200));
                } else {
                    assert_eq!(
                        result,
                        PolicyResult::Deny,
                        "{platform:?} {target:?} {direction:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn frr_continuation_filters_the_installed_path_and_its_export() {
    use rsim_routing::bgp::{
        Family, IgpRoute, IgpSource, RedistSource, Redistribution, install_candidates,
    };

    let mut lab = bgp_common::Lab::default();
    let r = lab.router("r1", Platform::FrrDatacenter, 64496, "192.0.2.1");
    r.policy = lists();
    r.policy.policies.insert(
        "MAP".into(),
        route_map(
            "MAP",
            vec![
                Clause {
                    continue_to: Some(Continue::Next),
                    ..Clause::new(10, true)
                },
                clause(
                    20,
                    true,
                    vec![MatchTerm::PrefixList(vec!["B".into()])],
                    vec![],
                ),
            ],
        ),
    );
    r.redistributions.push(Redistribution {
        family: Family::Ipv4Unicast,
        source: RedistSource::Connected,
        ospf_match: None,
        policy: Some("MAP".into()),
        metric: None,
        spans: vec![],
    });
    lab.router("r2", Platform::Iosxe, 64497, "192.0.2.2");
    lab.peer("r1", "192.0.2.1", "r2", "192.0.2.2");
    for prefix in ["203.0.113.64/26", "198.51.100.0/26"] {
        lab.seed("r1", "192.0.2.6", 64502, prefix, &[64502], None);
    }
    lab.neighbor_mut("r1", "192.0.2.6").import_policy = Some("MAP".into());
    for prefix in ["203.0.113.128/26", "198.51.100.128/26"] {
        lab.input.igp_routes.push(IgpRoute {
            device: "r1".into(),
            distance: None,
            vrf: "default".into(),
            prefix: pfx(prefix),
            source: IgpSource::Connected,
            metric: 0,
            tag: None,
            next_hop: None,
            unknown: None,
            spans: vec![],
        });
    }
    for prefix in ["203.0.113.192/26", "198.51.100.192/26"] {
        lab.originate("r1", prefix);
    }
    for network in &mut lab.proc("r1").networks {
        network.policy = Some("MAP".into());
    }
    let result = lab.run();
    let installed = install_candidates(&result, &lab.input.processes);
    for device in ["r1", "r2"] {
        let rows = &installed[&(device.to_string(), "default".to_string())];
        let mut got = rows
            .iter()
            .map(|r| (r.prefix, r.gateways.clone()))
            .collect::<Vec<_>>();
        got.sort();
        let wanted = if device == "r1" {
            vec![(pfx("198.51.100.0/26"), vec![ip("192.0.2.6")])]
        } else {
            ["198.51.100.0/26", "198.51.100.128/26", "198.51.100.192/26"]
                .map(|p| (pfx(p), vec![ip("192.0.2.1")]))
                .to_vec()
        };
        assert_eq!(got, wanted, "{device}");
        assert!(rows.iter().any(|r| r.prefix == pfx("198.51.100.0/26")));
        assert!(!rows.iter().any(|r| r.prefix == pfx("203.0.113.64/26")));
        for denied in ["203.0.113.64/26", "203.0.113.128/26", "203.0.113.192/26"] {
            assert!(bgp_common::state(&result, device, denied).is_none());
        }
        for accepted in ["198.51.100.0/26", "198.51.100.128/26", "198.51.100.192/26"] {
            assert!(bgp_common::best(&result, device, accepted).is_some());
        }
    }
}

#[test]
fn non_xr_neighbor_route_maps_keep_their_own_continue_match_rules() {
    let policy = route_map(
        "IN",
        vec![
            Clause {
                continue_to: Some(Continue::Next),
                ..clause(10, true, vec![], vec![SetAction::Med(MedSet::Value(42))])
            },
            clause(20, false, vec![MatchTerm::Med(Cmp::Eq, 42)], vec![]),
            Clause::new(30, true),
        ],
    );
    for (platform, reads_output) in [
        (Platform::Iosxe, false),
        (Platform::Nxos, false),
        (Platform::FrrTraditional, true),
        (Platform::FrrDatacenter, true),
    ] {
        let (mut speaker, mut neighbor) = process(Some(platform));
        neighbor.import_policy = Some("IN".into());
        speaker.policy.policies.insert("IN".into(), policy.clone());
        for incoming in [7, 42] {
            let mut input = route();
            input.med = Some(incoming);
            let result = neighbor_policy(
                &speaker,
                &neighbor,
                Direction::Import,
                &key("192.0.2.0/24"),
                &input,
                speaker.profile().as_ref(),
            );
            if reads_output || incoming == 42 {
                assert_eq!(result, PolicyResult::Deny, "{platform:?}");
            } else {
                assert_eq!(permitted(result).med, Some(42), "{platform:?}");
            }
        }
    }
}
