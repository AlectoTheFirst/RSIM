use super::*;
use crate::bgp::{Cmp, NetworkRoute, PeerSubnet};

const ROUTE: &str = "203.0.113.0/24";

fn exchange(preference: u32) -> BgpInput {
    let mut input = chain(&[]);
    let mut outside = tie(&[(ROUTE, ip4(192, 0, 2, 1))]);
    outside.seeds[0].path.replace_local_pref(Some(200));
    outside.seeds[1].path.replace_local_pref(Some(100));
    input.seeds = outside.seeds;
    let sender = &mut input.processes[0];
    sender.neighbors.append(&mut outside.processes[0].neighbors);
    let mut first = Clause::new(10, true);
    first
        .matches
        .push(MatchTerm::LocalPref(Cmp::Eq, preference));
    first.sets.push(SetAction::AsPathPrepend(vec![Asn(64496)]));
    sender.policy.policies.insert(
        "OUT".into(),
        RoutePolicy {
            name: "OUT".into(),
            spans: vec![],
            body: PolicyBody::RouteMap(vec![first, Clause::new(20, true)]),
        },
    );
    sender
        .neighbors
        .get_mut(&ip4(192, 0, 2, 2))
        .unwrap()
        .export_policy = Some("OUT".into());
    input
}

fn compare(
    input: &BgpInput,
    igp: &dyn IgpView,
    base: &BaseBgp<'_>,
    expected_reuse: bool,
) -> BgpResult {
    let net = Net::new(input, igp).unwrap();
    let groups = key_groups(&net);
    assert_eq!(groups.len(), 1);
    let slots = reused(&net, &groups, base, 0..1);
    assert_eq!(slots[0].get().is_some(), expected_reuse);
    let opts = ComputeOptions {
        round_events: true,
        ..Default::default()
    };
    let fresh = compute_classes(input, igp, &opts, None, false).unwrap();
    let held = compute_with(input, igp, &opts, Some(base)).unwrap();
    assert_eq!(rows(&held), rows(&fresh));
    assert_eq!(held, fresh);
    held
}

#[test]
fn equal_domains_do_not_license_exchanging_predecessor_effects() {
    let before = exchange(200);
    let after = exchange(100);
    let possible = |input: &BgpInput| {
        let net = Net::new(input, &FlatIgp).unwrap();
        let g = Group::new(&net, &key_groups(&net)[0]);
        domains(&g, &readers_graph(&g))
    };
    assert_eq!(possible(&before), possible(&after));
    for (old, new, n) in [(&before, &after, 2), (&after, &before, 3)] {
        let opts = ComputeOptions {
            round_events: true,
            ..Default::default()
        };
        let result = compute_with(old, &FlatIgp, &opts, None).unwrap();
        let base = BaseBgp {
            input: old,
            igp: &FlatIgp,
            result: &result,
        };
        compare(old, &FlatIgp, &base, true);
        let got = compare(new, &FlatIgp, &base, false);
        assert_eq!(held(&got, "r2", ROUTE).as_path.len(), n);
        assert_ne!(
            held(&result, "r2", ROUTE).as_path,
            held(&got, "r2", ROUTE).as_path
        );
    }
}

struct Underlay {
    cost: u32,
    owned: bool,
}

impl IgpView for Underlay {
    fn resolve(&self, _: &str, _: &str, _: IpAddr) -> Resolution {
        Resolution::Resolved { cost: self.cost }
    }
    fn owns(&self, d: &str, _: &str, a: IpAddr) -> bool {
        self.owned && d == "r2" && a == ip4(192, 0, 2, 1)
    }
    fn network_route(&self, _: &str, _: &str, _: Prefix) -> NetworkRoute {
        NetworkRoute::Present { metric: Some(0) }
    }
}

#[test]
fn equal_prefixes_do_not_hide_underlay_and_process_edits() {
    let input = chain(&[(ROUTE, vec![])]);
    let opts = ComputeOptions {
        round_events: true,
        ..Default::default()
    };
    let result = compute_with(&input, &FlatIgp, &opts, None).unwrap();
    let base = BaseBgp {
        input: &input,
        igp: &FlatIgp,
        result: &result,
    };
    compare(&input, &FlatIgp, &base, true);
    for (cost, owned) in [(7, false), (1, true)] {
        let got = compare(&input, &Underlay { cost, owned }, &base, false);
        assert_ne!(rows(&got), rows(&result));
    }
    for edit in 0..5 {
        let mut changed = input.clone();
        let p = &mut changed.processes[0];
        let peer = p.neighbors.get_mut(&ip4(192, 0, 2, 2)).unwrap();
        match edit {
            0 => peer.subnet = PeerSubnet::Connected("192.0.2.0/24".parse().unwrap()),
            1 => peer.local_address = None,
            2 => peer.shutdown = true,
            3 => peer.route_reflector_client = true,
            _ => p.options.missing_as_worst = Some(true),
        }
        let current = compare(&changed, &FlatIgp, &base, false);
        let reverse = BaseBgp {
            input: &changed,
            igp: &FlatIgp,
            result: &current,
        };
        assert_eq!(compare(&input, &FlatIgp, &reverse, false), result);
    }
}

#[test]
fn indexed_events_match_independent_solves_and_decline_unordered_reports() {
    let input = chain(&[
        ("192.0.2.0/25", vec![SourceSpan::line("edge", 1)]),
        ("192.0.2.128/25", vec![SourceSpan::line("edge", 2)]),
        ("198.51.100.0/24", vec![SourceSpan::line("edge", 3)]),
        ("203.0.113.0/24", vec![SourceSpan::line("edge", 4)]),
    ]);
    let opts = ComputeOptions {
        round_events: true,
        ..Default::default()
    };
    let fresh = compute_classes(&input, &FlatIgp, &opts, None, false).unwrap();
    let net = Net::new(&input, &FlatIgp).unwrap();
    let keys = key_groups(&net);
    let base = BaseBgp {
        input: &input,
        igp: &FlatIgp,
        result: &fresh,
    };
    assert_eq!(keys.len(), 4);
    let member = |i: usize| {
        let (target, _, spans) =
            pec_signature(&net, &keys[i], &[], 0, &mut ClassBudget::default()).unwrap();
        (i, Some((target, spans)))
    };
    let sparse = [vec![member(0)], vec![member(1), member(2), member(3)]];
    let dense = [vec![member(0)], vec![member(1)], vec![member(2), member(3)]];
    assert!(!base.validate(&sparse, &keys));
    assert!(base.validate(&dense, &keys));
    let slots = reused(&net, &keys, &base, [0, 2, 3].into_iter());
    assert!(slots[1].get().is_none());
    for i in [0, 2, 3] {
        let expected = fresh
            .events
            .iter()
            .filter(|e| event_group(e) == i)
            .cloned()
            .collect::<Vec<_>>();
        assert!(!expected.is_empty());
        assert_eq!(slots[i].get().unwrap().2, expected);
    }
    let mut broken = fresh.clone();
    broken.events.reverse();
    let invalid = BaseBgp {
        result: &broken,
        ..base
    };
    assert!(
        reused(&net, &keys, &invalid, 0..4)
            .iter()
            .all(|s| s.get().is_none())
    );
    assert_eq!(
        compute_with(&input, &FlatIgp, &opts, Some(&invalid)).unwrap(),
        fresh
    );
    for visits in 0..=4 {
        let run = |held| {
            compute_admitted(
                &input,
                &FlatIgp,
                &opts,
                held,
                true,
                || 1,
                WorkBudget {
                    visits,
                    bytes: DOMAIN_BYTES,
                },
            )
            .unwrap()
        };
        assert_eq!(run(Some(&base)), run(None));
    }
}
