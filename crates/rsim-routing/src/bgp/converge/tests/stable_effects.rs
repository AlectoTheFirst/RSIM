//! Exhaust every assignment in a small eBGP line. Compare effects by
//! speaker role, independent of process order and the solver's source IDs.

use super::*;

const LEFT: u32 = 65001;
const MID: u32 = 65002;
const RIGHT: u32 = 65003;
const PEERS: [u8; 2] = [1, 4];

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Effects {
    // Received exit addresses and raw AS paths installed at the middle.
    installed: BTreeSet<(IpAddr, Vec<u32>)>,
    // Advertisements in both directions. An absent edge sends nothing.
    sent: BTreeMap<(u32, u32), Vec<u32>>,
}

fn reference(mark: Option<u8>, maximum: usize) -> BTreeSet<Effects> {
    let mut effects = BTreeSet::new();
    // A choice is absence or a complete loop-free AS path. Leaves may
    // receive the other leaf's advertisement through the middle.
    for left in [None, Some(vec![]), Some(vec![MID, RIGHT])] {
        for right in [None, Some(vec![]), Some(vec![MID, LEFT])] {
            for middle in [None, Some(LEFT), Some(RIGHT)] {
                // Both leaves prefer their own network over any learned
                // path. The two equal-length exports tie at the middle.
                if left.as_deref() != Some(&[]) || right.as_deref() != Some(&[]) {
                    continue;
                }
                let Some(best) = middle else { continue };
                let peers = [(LEFT, 1), (RIGHT, 4)];
                if peers
                    .iter()
                    .any(|&(asn, addr)| mark == Some(addr) && best != asn)
                {
                    continue;
                }
                let installed = peers
                    .into_iter()
                    .filter(|(asn, _)| *asn == best || maximum == 2)
                    .map(|(asn, addr)| (ip4(192, 0, 2, addr), vec![asn]))
                    .collect();
                let other = if best == LEFT { RIGHT } else { LEFT };
                // Each sender prepends its AS and suppresses return to its source.
                effects.insert(Effects {
                    installed,
                    sent: BTreeMap::from([
                        ((LEFT, MID), vec![LEFT]),
                        ((RIGHT, MID), vec![RIGHT]),
                        ((MID, other), vec![MID, best]),
                    ]),
                });
            }
        }
    }
    effects
}

fn read(g: &Group<'_, '_>, row: impl Fn(RouteAt) -> RouteState) -> Effects {
    let mut sent = BTreeMap::new();
    let mut installed = BTreeSet::new();
    let path = |p: &BgpPath| p.as_path.flat().iter().map(|a| a.0).collect::<Vec<_>>();
    for v in 0..g.vars.len() {
        let RouteState::Selected(s) = row(route_at(g, v)) else {
            panic!("expected a known path")
        };
        let speaker = g.at(v).0.asn.0;
        if speaker == MID {
            assert!(!s.capacity_unknown);
            for p in s.multipath() {
                assert!(installed.insert((p.next_hop.unwrap(), path(p))));
            }
        } else {
            assert!(s.others.is_empty());
            assert!(matches!(s.best.peer.kind, SessionKind::Local(_)));
            assert!(path(&s.best).is_empty());
        }
        let best = BestPath::Path((*s.best).clone());
        for &l in &g.outlinks[v] {
            let receiver = g.net.procs[g.net.links[l].to].asn.0;
            match g.sent(l, v, &best) {
                Offer::None => {}
                Offer::Path(p) => {
                    sent.insert((speaker, receiver), path(&p));
                }
                Offer::Unknown(u) => panic!("{u}"),
            }
        }
    }
    Effects { installed, sent }
}

fn tiny_line(names: [&str; 3], maximum: usize) -> (BgpInput, BTreeMap<RouteKey, Option<u8>>) {
    let mut input = chain(&[]);
    let mut cases = BTreeMap::new();
    for session in &mut input.sessions {
        for end in [&mut session.a, &mut session.b] {
            let i = input
                .processes
                .iter()
                .position(|p| p.device == end.device)
                .unwrap();
            end.device = names[i].into();
        }
    }
    for (p, name) in input.processes.iter_mut().zip(names) {
        p.device = name.into();
    }
    input.processes[1].options.maximum_paths_ebgp = Some(maximum as u32);
    input.processes[1].options.multipath_relax = true;
    for i in 0..8 {
        let key = RouteKey::unicast(Prefix::host(ip4(203, 0, 113, i + 1)));
        for origin in [0, 2] {
            input.processes[origin].networks.push(crate::bgp::Network {
                key,
                policy: None,
                spans: vec![],
            });
        }
        let mark = [None, Some(1), Some(4), Some(9)][usize::from(i % 4)];
        if let Some(peer) = mark {
            input.observed.push(Observed {
                device: names[1].into(),
                vrf: DEFAULT_VRF.into(),
                key,
                peers: [ip4(192, 0, 2, peer)].into(),
                next_hops: BTreeSet::new(),
            });
        }
        cases.insert(key, mark);
    }
    input.sessions.reverse();
    input.processes.reverse();
    (input, cases)
}

#[test]
fn tiny_line_cartesian_effects_match_pruning_sharing_and_worker_orders() {
    crate::cases::check!(
        tiny_line_cartesian_effects_match_pruning_sharing_and_worker_orders_case,
        equal_routes_of_each_outcome_stay_known,
    );
}

fn tiny_line_cartesian_effects_match_pruning_sharing_and_worker_orders_case() {
    for maximum in [1, 2] {
        for names in [["a", "b", "c"], ["z", "a", "b"], ["b", "z", "a"]] {
            let (input, cases) = tiny_line(names, maximum);
            let options = ComputeOptions {
                round_events: true,
                ..Default::default()
            };
            let run = |classes, n| {
                compute_with_workers(&input, &FlatIgp, &options, None, classes, || n).unwrap()
            };
            let normal = run(true, 4);
            for (classes, n) in [(true, 1), (false, 1), (false, 4)] {
                assert_eq!(normal, run(classes, n));
            }
            let net = Net::new(&input, &FlatIgp).unwrap();
            assert_eq!(normal.groups.len(), cases.len());
            for group in &normal.groups {
                let key = *group.keys.first().unwrap();
                let expected = reference(cases[&key], maximum);
                let g = Group::new(&net, &group.keys);
                assert_eq!(g.vars.len(), 3);
                let dom = domains(&g, &readers_graph(&g));
                for (i, d) in dom.iter().enumerate() {
                    if g.at(i).0.asn.0 == MID {
                        for peer in PEERS {
                            assert!(d.iter().any(|x|matches!(x,BestPath::Path(p) if p.next_hop==Some(ip4(192,0,2,peer)))));
                        }
                    }
                }
                // No greedy choices, partial checks, unit propagation,
                // silent links, branching heuristic or memoization here.
                let mut cartesian = BTreeSet::new();
                for a in &dom[0] {
                    for b in &dom[1] {
                        for c in &dom[2] {
                            let picks = [a.clone(), b.clone(), c.clone()];
                            let mut invalid = BTreeSet::new();
                            let (_, rows) = outcome(&g, &picks, &mut invalid);
                            if invalid.is_empty() {
                                cartesian.insert(read(&g, |at| rows[&at].clone()));
                            }
                        }
                    }
                }
                assert_eq!(cartesian, expected, "{names:?} {maximum} {key:?}");
                let raw = search(&g, &[0, 1, 2], &[None, None, None], &dom, SEARCH_STEP_LIMIT);
                assert!(!raw.limited && raw.resource.is_none());
                let searched: BTreeSet<_> = raw
                    .distinct
                    .iter()
                    .map(|picks| {
                        let mut invalid = BTreeSet::new();
                        let (_, rows) = outcome(&g, picks, &mut invalid);
                        assert!(invalid.is_empty());
                        read(&g, |at| rows[&at].clone())
                    })
                    .collect();
                assert_eq!(searched, expected);
                assert_eq!(group.outcome_count(), Some(expected.len()));
                let published = match &group.convergence {
                    Convergence::Converged { .. } => {
                        BTreeSet::from([read(&g, |at| normal.routes.get(at).unwrap().into_owned())])
                    }
                    Convergence::MultipleStableOutcomes { outcomes } => outcomes
                        .iter()
                        .map(|o| read(&g, |at| o.routes[&at].clone()))
                        .collect(),
                    other => panic!("{other:?}"),
                };
                assert_eq!(published, expected);
            }
        }
    }
}

#[test]
fn tiny_unread_exit_survives_recovery_marks_reuse_and_worker_orders() {
    // When the second offer is unread, these two legal completions give
    // different winners independent of any best marker on the first exit.
    let first = ip4(192, 0, 2, 1);
    let second = ip4(192, 0, 2, 5);
    let options = ComputeOptions {
        round_events: true,
        ..Default::default()
    };
    for name in ["r1", "renamed"] {
        let mut input = tie(&[("203.0.113.1/32", first)]);
        input.processes[0].device = name.into();
        let seeds = std::mem::take(&mut input.seeds);
        input.observed.clear();
        for i in 0..8 {
            let key = RouteKey::unicast(Prefix::host(ip4(203, 0, 113, i + 1)));
            for mut seed in seeds.iter().cloned() {
                seed.device = name.into();
                seed.key = key;
                seed.path.local_pref = Some(if seed.neighbor == first { 100 } else { 50 });
                input.seeds.push(seed);
            }
            if let Some(peer) =
                [None, Some(first), Some(second), Some(ip4(192, 0, 2, 9))][usize::from(i % 4)]
            {
                input.observed.push(Observed {
                    device: name.into(),
                    vrf: DEFAULT_VRF.into(),
                    key,
                    peers: [peer].into(),
                    next_hops: BTreeSet::new(),
                });
            }
        }
        let run = |input: &BgpInput, held: Option<&BaseBgp<'_>>, classes, n| {
            compute_with_workers(input, &FlatIgp, &options, held, classes, || n).unwrap()
        };
        let low = run(&input, None, true, 1);
        let mut high_input = input.clone();
        let mut missing = input.clone();
        for seed in high_input.seeds.iter_mut().filter(|s| s.neighbor == second) {
            seed.path.local_pref = Some(150);
        }
        for seed in missing.seeds.iter_mut().filter(|s| s.neighbor == second) {
            seed.path.attributes_collected = false;
        }
        let high = run(&high_input, None, true, 1);
        let expected = run(&missing, None, true, 1);
        let net = Net::new(&missing, &FlatIgp).unwrap();
        for group in &expected.groups {
            let key = *group.keys.first().unwrap();
            for (known, hop) in [(&low, first), (&high, second)] {
                assert!(
                    matches!(known.routes.route(name,DEFAULT_VRF,&key).as_deref(),
                    Some(RouteState::Selected(s)) if s.best.next_hop==Some(hop))
                );
            }
            let g = Group::new(&net, &group.keys);
            assert_eq!(g.vars.len(), 1);
            let dom = domains(&g, &readers_graph(&g));
            let complete: Vec<_> = dom[0]
                .iter()
                .filter(|pick| {
                    let mut invalid = BTreeSet::new();
                    outcome(&g, std::slice::from_ref(*pick), &mut invalid);
                    invalid.is_empty()
                })
                .collect();
            assert!(
                matches!(complete.as_slice(),[BestPath::Unknown(u)] if u.reason==Reason::PathAttributesNotCollected),
                "{complete:?}"
            );
            let searched = search(&g, &[0], &[None], &dom, SEARCH_STEP_LIMIT);
            assert!(!searched.limited && searched.resource.is_none());
            assert!(
                matches!(searched.distinct.as_slice(),[picks] if picks.as_slice()==[complete[0].clone()])
            );
            let Some(RouteState::Unknown(cause)) = expected
                .routes
                .route(name, DEFAULT_VRF, &key)
                .as_deref()
                .cloned()
            else {
                panic!("{group:?}")
            };
            assert!(cause.to_string().contains("path attributes not collected"));
            for known in [&low, &high] {
                let row = known.routes.route(name, DEFAULT_VRF, &key).unwrap();
                let RouteState::Selected(s) = row.as_ref() else {
                    unreachable!()
                };
                let (recovered, rows) = solve_group(
                    &net,
                    0,
                    &group.keys,
                    &options,
                    &mut Vec::new(),
                    (usize::MAX, DomainBudget::default()),
                    |fixed| fixed[0] = Some(BestPath::Path((*s.best).clone())),
                );
                assert_eq!(recovered.convergence, group.convergence);
                assert_eq!(rows[&route_at(&g, 0)], RouteState::Unknown(cause.clone()));
            }
        }
        for (classes, n) in [(true, 1), (false, 1), (true, 4), (false, 4)] {
            assert_eq!(run(&missing, None, classes, n), expected);
            for (prior, result) in [(&input, &low), (&high_input, &high)] {
                let base = BaseBgp {
                    input: prior,
                    igp: &FlatIgp,
                    result,
                };
                assert_eq!(run(&missing, Some(&base), classes, n), expected);
                let held = BaseBgp {
                    input: &missing,
                    igp: &FlatIgp,
                    result: &expected,
                };
                assert_eq!(&run(prior, Some(&held), classes, n), result);
            }
        }
    }
}

fn equal_routes_of_each_outcome_stay_known() {
    let (input, _) = tiny_line(["a", "b", "c"], 2);
    let result = compute(&input, &FlatIgp).unwrap();
    let mut checked = 0;
    for group in &result.groups {
        let Convergence::MultipleStableOutcomes { outcomes } = &group.convergence else {
            continue;
        };
        assert_eq!(group.outcome_count(), Some(outcomes.len()));
        let key = *group.keys.first().unwrap();
        for leaf in ["a", "c"] {
            let at = result.routes.at(leaf, DEFAULT_VRF, &key).unwrap();
            let state = result.routes.get(at).unwrap();
            assert!(
                matches!(state.as_ref(),RouteState::Selected(s) if s.best.as_path.segments.is_empty() && s.best.peer.address.is_none()),
                "{state:?}"
            );
        }
        let middle = result.routes.at("b", DEFAULT_VRF, &key).unwrap();
        assert!(
            matches!(result.routes.get(middle).as_deref(),Some(RouteState::Unknown(u)) if u.reason==Reason::MultipleStableOutcomes)
        );
        let peers = outcomes
            .iter()
            .map(|o| {
                let RouteState::Selected(s) = &o.routes[&middle] else {
                    panic!("{o:?}")
                };
                s.best.next_hop.unwrap()
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(peers, [ip4(192, 0, 2, 1), ip4(192, 0, 2, 4)].into());
        for (at, row) in &outcomes[0].routes {
            if outcomes
                .iter()
                .all(|other| other.routes.get(at) == Some(row))
            {
                checked += 1;
                assert_eq!(result.routes.get(*at).as_deref(), Some(row));
            }
        }
    }
    assert!(checked > 0);
}

/// Each of three connected speakers has two equally good external exits.
/// Relaying one over the line adds an AS, so the two direct exits win at
/// every router. All eight choices are legal and their next hops differ.
/// Once r2 picks a seed, deciding r3 cannot change any input read by r1.
#[test]
fn branch_extensions_reuse_only_settled_inputs_of_the_connected_line() {
    use crate::bgp::propagate::NetworkRoute;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Reads(AtomicUsize);
    impl IgpView for Reads {
        fn resolve(&self, d: &str, vrf: &str, address: IpAddr) -> Resolution {
            self.0.fetch_add(1, Ordering::Relaxed);
            FlatIgp.resolve(d, vrf, address)
        }
        fn network_route(&self, d: &str, vrf: &str, prefix: Prefix) -> NetworkRoute {
            FlatIgp.network_route(d, vrf, prefix)
        }
    }

    let mut input = chain(&[]);
    let prefix = "203.0.113.0/24";
    let key = RouteKey::unicast(prefix.parse().unwrap());
    let exits = tie(&[(prefix, ip4(192, 0, 2, 1))]).seeds;
    let mut expected = BTreeSet::from([Vec::<IpAddr>::new()]);
    for (i, p) in input.processes.iter_mut().enumerate() {
        let mut next = BTreeSet::new();
        for (mut seed, last) in exits.iter().cloned().zip([1, 5]) {
            let neighbor = ip4(198, 51, 100, i as u8 * 10 + last);
            p.neighbors
                .insert(neighbor, Neighbor::new(neighbor, Asn(64500)));
            seed.device = p.device.clone();
            seed.neighbor = neighbor;
            seed.path.peer.address = Some(neighbor);
            seed.path.next_hop = Some(neighbor);
            seed.path.spans = vec![SourceSpan::new(&p.device, last.into(), last.into())];
            input.seeds.push(seed);
            for prior in &expected {
                let mut tuple = prior.clone();
                tuple.push(neighbor);
                next.insert(tuple);
            }
        }
        expected = next;
    }
    assert_eq!(expected.len(), 8);
    let reads = Reads(AtomicUsize::new(0));
    let net = Net::new(&input, &reads).unwrap();
    let g = Group::new(&net, &BTreeSet::from([key]));
    let dom = domains(&g, &readers_graph(&g));
    let fixed = [None, None, None];
    let sub: Vec<_> = (0..3)
        .map(|p| {
            g.vars
                .iter()
                .position(|&(i, _)| g.net.procs[i].device == input.processes[p].device)
                .unwrap()
        })
        .collect();
    for (limit, visits, bytes) in [
        (1, UNIT_SCAN_LIMIT, DOMAIN_BYTES),
        (SEARCH_STEP_LIMIT, 2, DOMAIN_BYTES),
        (SEARCH_STEP_LIMIT, UNIT_SCAN_LIMIT, 0),
        (SEARCH_STEP_LIMIT, UNIT_SCAN_LIMIT, DOMAIN_BYTES),
    ] {
        let run = |reuse| {
            let mut budget = WitnessBudget { visits, bytes };
            g.observed_used.set(false);
            reads.0.store(0, Ordering::Relaxed);
            let result = if reuse {
                solve::<true>(&g, &sub, &fixed, &dom, limit, &mut budget)
            } else {
                solve::<false>(&g, &sub, &fixed, &dom, limit, &mut budget)
            };
            let remaining = (budget.visits, budget.bytes, g.observed_used.get());
            ((result, remaining), reads.0.load(Ordering::Relaxed))
        };
        let (reference, before) = run(false);
        let (candidate, after) = run(true);
        assert_eq!(candidate, reference);
        let outcome = candidate.0;
        if limit == 1 || visits == 2 || bytes == 0 {
            assert!(outcome.limited || outcome.resource.is_some());
            assert!(outcome.distinct.is_empty());
            continue;
        }
        assert!(!outcome.limited && outcome.resource.is_none());
        let actual: BTreeSet<Vec<IpAddr>> = outcome
            .distinct
            .iter()
            .map(|paths| {
                paths
                    .iter()
                    .map(|pick| {
                        let BestPath::Path(path) = pick else {
                            panic!("expected direct exit")
                        };
                        assert!(!path.spans.is_empty());
                        path.next_hop.unwrap()
                    })
                    .collect()
            })
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(outcome.distinct.len(), 8);
        assert!(
            after < before,
            "next-hop reads before {before}, after {after}"
        );
    }
}
