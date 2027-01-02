//! The convergence result of route-reflector instances against an
//! enumeration of their stable assignments in the test.
//!
//! An instance has 1 AS with 2 route reflectors and 4 clients from a
//! fixed-seed generator: each client is a client of 1 or 2 reflectors, the
//! reflectors have an iBGP session, each reflector has a cluster ID, and 1
//! to 3 routers have an eBGP path of one prefix with a generated AS path
//! length and local preference. Each IGP cost is 0 or a generated value.
//!
//! The enumeration gives each router one source: no path, its eBGP path, or
//! one iBGP neighbour. The path of a router follows from its source with
//! `export`, `receive` and the IGP cost of the instance, and an assignment
//! whose sources form a loop is not valid. An assignment is stable when the
//! decision over the paths that each router receives under the assignment
//! gives the path of its source. The instance gives `Converged` with 1
//! stable outcome, `MultipleStableOutcomes` with more, and `NoConvergence`
//! with none. An instance where a decision is a tie or unknown is left out.

use crate::bgp_common;

use bgp_common::*;
use rsim_routing::Platform;
use rsim_routing::bgp::{
    BgpPath, ConvergenceKind, Decision, Offer, RouteState, Seed, decide, export, receive,
};

const P: &str = "203.0.113.0/24";
const ROUTERS: usize = 6;

fn name(i: usize) -> String {
    format!("r{i}")
}

/// The address of router `i` on all sessions.
fn addr(i: usize) -> String {
    format!("10.0.0.{}", i + 1)
}

/// The eBGP peer of router `i`.
fn peer(i: usize) -> String {
    format!("198.51.100.{}", i + 1)
}

/// An instance and the sessions as pairs of routers.
fn instance(rng: &mut Rng) -> (Lab, Vec<(usize, usize)>) {
    let mut lab = Lab::default();
    for i in 0..ROUTERS {
        lab.router(
            &name(i),
            Platform::Iosxe,
            65000,
            &format!("10.255.0.{}", i + 1),
        );
    }
    let mut sessions = vec![(0, 1)];
    for c in 2..ROUTERS {
        match rng.below(3) {
            0 => sessions.push((0, c)),
            1 => sessions.push((1, c)),
            _ => {
                sessions.push((0, c));
                sessions.push((1, c));
            }
        }
    }
    for &(a, b) in &sessions {
        lab.peer(&name(a), &addr(a), &name(b), &addr(b));
        if b >= 2 {
            lab.neighbor_mut(&name(a), &addr(b)).route_reflector_client = true;
        }
    }
    for r in 0..2 {
        lab.proc(&name(r)).cluster_id = Some(v4(&format!("10.254.0.{}", r + 1)));
    }
    let count = 1 + rng.below(3) as usize;
    let mut origins: Vec<usize> = (0..ROUTERS).collect();
    for i in 0..count {
        let j = i + rng.below((ROUTERS - i) as u64) as usize;
        origins.swap(i, j);
    }
    for &o in &origins[..count] {
        let len = 1 + rng.below(3) as u32;
        let path: Vec<u32> = (0..len).map(|k| 64600 + o as u32 * 10 + k).collect();
        lab.seed(&name(o), &peer(o), path[0], P, &path, None);
        if rng.below(2) == 0 {
            let s = lab.input.seeds.last_mut().unwrap();
            s.path.local_pref = Some(100 + 50 * rng.below(2) as u32);
        }
    }
    for i in 0..ROUTERS {
        for j in 0..ROUTERS {
            if i != j && rng.below(4) == 0 {
                lab.cost(&name(i), &addr(j), 10 * (1 + rng.below(3) as u32));
            }
        }
    }
    (lab, sessions)
}

/// The source of a router in an assignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Src {
    Empty,
    Seed,
    From(usize),
}

/// The result of an enumeration: the count of stable assignments, or
/// `None` when a decision is a tie or unknown.
fn enumerate(lab: &Lab, sessions: &[(usize, usize)]) -> Option<Vec<Vec<Option<BgpPath>>>> {
    let neighbours: Vec<Vec<usize>> = (0..ROUTERS)
        .map(|i| {
            sessions
                .iter()
                .filter_map(|&(a, b)| match (a == i, b == i) {
                    (true, _) => Some(b),
                    (_, true) => Some(a),
                    _ => None,
                })
                .collect()
        })
        .collect();
    let seed = |i: usize| -> Option<&Seed> { lab.input.seeds.iter().find(|s| s.device == name(i)) };
    let options: Vec<Vec<Src>> = (0..ROUTERS)
        .map(|i| {
            let mut o = vec![Src::Empty];
            if seed(i).is_some() {
                o.push(Src::Seed);
            }
            o.extend(neighbours[i].iter().map(|&n| Src::From(n)));
            o
        })
        .collect();
    let with_cost = |i: usize, offer: Offer| -> Option<BgpPath> {
        match offer {
            Offer::Path(mut p) => {
                let nh = p.next_hop.expect("a next hop");
                p.igp_cost = lab.igp.costs.get(&(name(i), nh)).copied().unwrap_or(0);
                p.spans.clear();
                Some(p)
            }
            _ => None,
        }
    };
    let key = key(P);
    // The path that router `i` receives from router `n` for the path `best`
    // of `n`.
    let over = |n: usize, i: usize, best: &BgpPath| -> Option<BgpPath> {
        let sender = lab.get(&name(n));
        let sent = export(
            sender,
            &sender.neighbors[&ip(&addr(i))],
            ip(&addr(n)),
            &key,
            best,
        );
        let Offer::Path(sent) = sent else {
            return None;
        };
        let receiver = lab.get(&name(i));
        with_cost(
            i,
            receive(
                receiver,
                &receiver.neighbors[&ip(&addr(n))],
                sender.router_id,
                &key,
                &sent,
            ),
        )
    };
    let from_seed = |i: usize| -> Option<BgpPath> {
        let s = seed(i)?;
        let p = lab.get(&name(i));
        with_cost(
            i,
            receive(
                p,
                &p.neighbors[&s.neighbor],
                s.path.peer.router_id,
                &key,
                &s.path,
            ),
        )
    };
    let mut stable = Vec::new();
    let total: usize = options.iter().map(Vec::len).product();
    for code in 0..total {
        let mut c = code;
        let assign: Vec<Src> = options
            .iter()
            .map(|o| {
                let s = o[c % o.len()];
                c /= o.len();
                s
            })
            .collect();
        // The path of each router, from its source, with a loop as no valid
        // path.
        fn path_of(
            i: usize,
            assign: &[Src],
            depth: usize,
            from_seed: &dyn Fn(usize) -> Option<BgpPath>,
            over: &dyn Fn(usize, usize, &BgpPath) -> Option<BgpPath>,
        ) -> Result<Option<BgpPath>, ()> {
            if depth > ROUTERS {
                return Err(());
            }
            match assign[i] {
                Src::Empty => Ok(None),
                Src::Seed => from_seed(i).map(Some).ok_or(()),
                Src::From(n) => {
                    let Some(b) = path_of(n, assign, depth + 1, from_seed, over)? else {
                        return Err(());
                    };
                    over(n, i, &b).map(Some).ok_or(())
                }
            }
        }
        let paths: Result<Vec<Option<BgpPath>>, ()> = (0..ROUTERS)
            .map(|i| path_of(i, &assign, 0, &from_seed, &over))
            .collect();
        let Ok(paths) = paths else {
            continue;
        };
        let mut ok = true;
        for i in 0..ROUTERS {
            let mut cands: Vec<(Src, BgpPath)> = Vec::new();
            if let Some(p) = from_seed(i) {
                cands.push((Src::Seed, p));
            }
            for &n in &neighbours[i] {
                if let Some(b) = &paths[n]
                    && let Some(p) = over(n, i, b)
                {
                    cands.push((Src::From(n), p));
                }
            }
            let chosen = match cands.len() {
                0 => Src::Empty,
                _ => {
                    let list: Vec<BgpPath> = cands.iter().map(|(_, p)| p.clone()).collect();
                    let p = lab.get(&name(i));
                    match decide(&list, &p.options, p.profile().as_ref()) {
                        Decision::Best { best, .. } => cands[best].0,
                        Decision::NoCandidate => Src::Empty,
                        Decision::Tie { .. } | Decision::Unknown(_) => return None,
                    }
                }
            };
            if chosen != assign[i] {
                ok = false;
                break;
            }
        }
        if ok {
            stable.push(paths);
        }
    }
    Some(stable)
}

#[test]
fn the_result_of_each_reflector_instance_agrees_with_the_enumeration() {
    let mut rng = Rng(0x5e_ed0f_0123);
    let mut checked = 0;
    let mut unique = 0;
    for case in 0..120 {
        let (lab, sessions) = instance(&mut rng);
        let Some(stable) = enumerate(&lab, &sessions) else {
            continue;
        };
        let count = stable.len();
        checked += 1;
        let r = lab.run();
        let kind = r
            .groups
            .iter()
            .map(|g| g.convergence.kind())
            .max()
            .unwrap_or(ConvergenceKind::Converged);
        let want = match count {
            0 => ConvergenceKind::NoConvergence,
            1 => ConvergenceKind::Converged,
            _ => ConvergenceKind::MultipleStableOutcomes,
        };
        assert_eq!(
            kind, want,
            "case {case}: {count} stable assignments, {:?}",
            r.groups
        );
        if count == 1 {
            unique += 1;
            for (i, want) in stable[0].iter().enumerate() {
                let chosen = best(&r, &name(i), P);
                assert_eq!(
                    chosen.as_ref().map(|s| s.best.as_ref()),
                    want.as_ref(),
                    "case {case}: r{i}"
                );
                assert!(
                    !matches!(state(&r, &name(i), P), Some(RouteState::Unknown(_))),
                    "case {case}: r{i}"
                );
            }
        }
    }
    assert!(checked >= 60, "{checked} instances checked");
    assert!(unique >= 20, "{unique} instances with 1 stable assignment");
}

/// Two successive reflections, with independent expectations for the
/// advertisement and the receiver's loop checks at each hop.
#[test]
fn reflection_preserves_the_original_speaker_across_two_clusters() {
    use rsim_routing::bgp::{Reason, RoutingStage, SessionStage};
    let original = v4("192.0.2.90");
    let prior = v4("192.0.2.91");
    let prior_cluster = v4("192.0.2.80");
    let first = v4("192.0.2.101");
    let second = v4("192.0.2.102");
    let mut lab = Lab::default();
    for i in 0..3 {
        lab.router(&name(i), Platform::Iosxe, 65000, &addr(i));
    }
    lab.proc("r0").cluster_id = Some(first);
    lab.proc("r1").cluster_id = Some(second);
    for i in 0..2 {
        lab.peer(&name(i), &addr(i), &name(i + 1), &addr(i + 1));
        lab.neighbor_mut(&name(i), &addr(i + 1))
            .route_reflector_client = true;
    }
    let transfer = |lab: &Lab, i: usize, path: BgpPath| {
        SessionStage {
            sender: lab.get(&name(i)),
            receiver: lab.get(&name(i + 1)),
            session: &lab.input.sessions[i],
        }
        .run(&(key(P), path))
    };
    for inherited in [false, true] {
        for known in [false, true] {
            let mut path = ibgp("192.0.2.90", &[64501]);
            path.peer.router_id = known.then_some(original);
            if inherited {
                path.originator_id = Some(prior);
                path.cluster_list = vec![prior_cluster];
            }
            let origin = if inherited { prior } else { original };
            let mut clusters = path.cluster_list.clone();
            let (sent, received) = transfer(&lab, 0, path);
            if !known && !inherited {
                assert!(
                    matches!(sent, Offer::Unknown(ref u) if u.reason == Reason::RouterIdNotKnown)
                );
                assert!(
                    matches!(received, Offer::Unknown(ref u) if u.reason == Reason::RouterIdNotKnown)
                );
                continue;
            }
            clusters.insert(0, first);
            let Offer::Path(first_ad) = sent else {
                panic!("{sent:?}")
            };
            let Offer::Path(at_first) = received else {
                panic!("{received:?}")
            };
            for p in [&first_ad, &at_first] {
                assert_eq!(p.originator_id, Some(origin));
                assert_eq!(p.cluster_list, clusters);
                assert_eq!(p.next_hop, Some(ip("192.0.2.90")));
            }
            assert_eq!(at_first.peer.address, Some(ip(&addr(0))));

            clusters.insert(0, second);
            for receiver in [None, Some(original), Some(prior), Some(v4("192.0.2.9"))] {
                for cluster in [
                    None,
                    Some(first),
                    Some(second),
                    Some(prior_cluster),
                    Some(v4("192.0.2.100")),
                ] {
                    lab.proc("r2").router_id = receiver;
                    lab.proc("r2").cluster_id = cluster;
                    let (sent, received) = transfer(&lab, 1, at_first.clone());
                    let Offer::Path(ad) = sent else {
                        panic!("{sent:?}")
                    };
                    assert_eq!(ad.originator_id, Some(origin));
                    assert_eq!(ad.cluster_list, clusters);
                    assert_eq!(ad.next_hop, Some(ip("192.0.2.90")));
                    if receiver == Some(origin) || cluster.is_some_and(|c| clusters.contains(&c)) {
                        assert_eq!(received, Offer::None);
                    } else if receiver.is_none() {
                        assert!(
                            matches!(received, Offer::Unknown(ref u) if u.reason == Reason::RouterIdNotKnown)
                        );
                    } else {
                        let Offer::Path(next) = received else {
                            panic!("{received:?}")
                        };
                        assert_eq!(next.originator_id, Some(origin));
                        assert_eq!(next.cluster_list, clusters);
                        assert_eq!(next.peer.address, Some(ip(&addr(1))));
                        assert_eq!(next.next_hop, Some(ip("192.0.2.90")));
                    }
                }
            }
        }
    }
}

#[test]
fn equal_client_paths_use_the_lower_known_id_or_remain_unknown() {
    use rsim_routing::bgp::Reason;
    let low = v4("192.0.2.1");
    let high = v4("192.0.2.2");
    for ids in [
        [Some(low), Some(high)],
        [Some(high), Some(low)],
        [Some(low), None],
        [None, Some(high)],
        [None, None],
    ] {
        for reverse in [false, true] {
            let mut lab = Lab::default();
            lab.router("rr", Platform::Iosxe, 65000, "192.0.2.9");
            lab.router("target", Platform::Iosxe, 65000, "192.0.2.10");
            lab.peer("rr", "10.0.0.9", "target", "10.0.0.10");
            lab.neighbor_mut("rr", "10.0.0.10").route_reflector_client = true;
            for (i, id) in ids.into_iter().enumerate() {
                lab.seed("rr", &addr(i), 65000, P, &[64500], None);
                lab.neighbor_mut("rr", &addr(i)).route_reflector_client = true;
                lab.input.seeds.last_mut().unwrap().path.peer.router_id = id;
            }
            if reverse {
                lab.input.seeds.reverse();
            }
            let result = lab.run();
            for device in ["rr", "target"] {
                if let [Some(a), Some(b)] = ids {
                    let chosen = best(&result, device, P).unwrap();
                    assert_eq!(chosen.best.next_hop, Some(ip(&addr(usize::from(b < a)))));
                    if device == "target" {
                        assert_eq!(chosen.best.originator_id, Some(low));
                        assert_eq!(chosen.best.cluster_list, vec![v4("192.0.2.9")]);
                    }
                } else {
                    let Some(RouteState::Unknown(u)) = state(&result, device, P) else {
                        panic!("expected an unresolved selection at {device} for {ids:?}");
                    };
                    assert_eq!(u.reason, Reason::ConvergenceNotDetermined);
                    let missing = ids
                        .iter()
                        .enumerate()
                        .filter(|(_, id)| id.is_none())
                        .map(|(i, _)| format!("path from {}", addr(i)))
                        .collect::<Vec<_>>()
                        .join("; ");
                    let cause = format!("{}: {missing}", Reason::RouterIdNotKnown.text());
                    assert!(u.details.contains(&cause), "{device} {ids:?} {u}");
                }
            }
        }
    }
}

/// Two reflectors (0, 1) and two clients (2, 3). Each client's mask
/// names its reflectors. Only an external winner can leave a client.
/// A reflector returns that winner to its other clients. Equal preference
/// favours a local external path, then lower cost and originator ID.
#[test]
fn four_speaker_assignments_match_an_independent_reflection_model() {
    for masks in [
        [1, 1],
        [1, 2],
        [1, 3],
        [2, 1],
        [2, 2],
        [2, 3],
        [3, 1],
        [3, 2],
        [3, 3],
    ] {
        for prefs in [
            [0, 0],
            [100, 0],
            [0, 100],
            [100, 100],
            [100, 150],
            [150, 100],
        ] {
            for costs in [[0, 0], [1, 0], [0, 1]] {
                let mut stable = Vec::new();
                // Each variable holds absence (0) or an exit (1 or 2).
                for mut code in 0..81 {
                    let pick: [usize; 4] = std::array::from_fn(|_| {
                        let x = code % 3;
                        code /= 3;
                        x
                    });
                    let mut want = [0; 4];
                    for (rr, selected) in want.iter_mut().take(2).enumerate() {
                        *selected = (0..2)
                            .filter(|&c| {
                                masks[c] & (1 << rr) != 0 && prefs[c] != 0 && pick[c + 2] == c + 1
                            })
                            .min_by_key(|&c| (std::cmp::Reverse(prefs[c]), costs[c], c))
                            .map_or(0, |c| c + 1);
                    }
                    for c in 0..2 {
                        let remote = 1 - c;
                        let reflected = (0..2).any(|rr| {
                            masks[c] & masks[remote] & (1 << rr) != 0 && pick[rr] == remote + 1
                        });
                        want[c + 2] = if reflected && prefs[remote] > prefs[c] {
                            remote + 1
                        } else if prefs[c] != 0 {
                            c + 1
                        } else {
                            0
                        };
                    }
                    if want == pick {
                        stable.push(pick);
                    }
                }
                assert_eq!(stable.len(), 1);
                let mut lab = Lab::default();
                for i in 0..4 {
                    lab.router(&name(i), Platform::Iosxe, 65000, &addr(i));
                }
                for c in 0..2 {
                    let i = c + 2;
                    for rr in 0..2 {
                        if masks[c] & (1 << rr) != 0 {
                            lab.peer(&name(rr), &addr(rr), &name(i), &addr(i));
                            lab.neighbor_mut(&name(rr), &addr(i)).route_reflector_client = true;
                            lab.cost(&name(rr), &peer(i), costs[c]);
                        }
                    }
                    if prefs[c] != 0 {
                        lab.seed(&name(i), &peer(i), 64500, P, &[64500], None);
                        let s = lab.input.seeds.last_mut().unwrap();
                        s.received = false;
                        s.path.local_pref = Some(prefs[c]);
                    }
                }
                for _ in 0..2 {
                    let result = lab.run();
                    for (i, &exit) in stable[0].iter().enumerate() {
                        let chosen = state(&result, &name(i), P);
                        if exit == 0 {
                            assert!(chosen.is_none(), "{chosen:?}");
                        } else {
                            let Some(RouteState::Selected(s)) = chosen else {
                                panic!("{masks:?} {prefs:?} {costs:?} r{i}: {chosen:?}")
                            };
                            assert_eq!(
                                s.best.next_hop,
                                Some(ip(&peer(exit + 1))),
                                "{masks:?} {prefs:?} {costs:?} r{i}"
                            );
                            let reflected = i >= 2 && i != exit + 1;
                            assert_eq!(
                                s.best.originator_id,
                                reflected.then(|| v4(&addr(exit + 1)))
                            );
                            let cluster = reflected.then(|| {
                                let rr = (0..2)
                                    .find(|&rr| {
                                        masks[i - 2] & (1 << rr) != 0 && stable[0][rr] == exit
                                    })
                                    .unwrap();
                                v4(&addr(rr))
                            });
                            assert_eq!(
                                s.best.cluster_list,
                                cluster.into_iter().collect::<Vec<_>>()
                            );
                        }
                    }
                    lab.input.sessions.reverse();
                    lab.input.processes.reverse();
                    lab.input.seeds.reverse();
                }
            }
        }
    }
}

#[test]
fn shorter_cluster_list_decides_before_client_export_to_a_second_reflector() {
    let origin = v4("192.0.2.80");
    let prior = v4("192.0.2.81");
    for shorter in 0..2 {
        for client in 0..2 {
            for reverse in [false, true] {
                let mut lab = Lab::default();
                for (device, id) in [
                    ("first", "192.0.2.9"),
                    ("second", "192.0.2.10"),
                    ("target", "192.0.2.11"),
                ] {
                    lab.router(device, Platform::Iosxe, 65000, id);
                }
                lab.peer("first", "10.0.0.9", "second", "10.0.0.10");
                lab.peer("second", "10.0.0.10", "target", "10.0.0.11");
                lab.neighbor_mut("second", "10.0.0.11")
                    .route_reflector_client = true;
                for i in 0..2 {
                    lab.seed("first", &addr(i), 65000, P, &[64500], None);
                    lab.neighbor_mut("first", &addr(i)).route_reflector_client = i == client;
                    let path = &mut lab.input.seeds.last_mut().unwrap().path;
                    path.originator_id = Some(origin);
                    path.cluster_list = vec![prior];
                    if i != shorter {
                        path.cluster_list.push(v4("192.0.2.82"));
                    }
                }
                if reverse {
                    lab.input.seeds.reverse();
                    lab.input.sessions.reverse();
                }
                let result = lab.run();
                assert_eq!(result.worst, ConvergenceKind::Converged);
                // Only the chosen path can leave the first reflector. A
                // longer client path cannot replace a non-client winner.
                for (device, clusters) in [
                    ("first", vec![prior]),
                    ("second", vec![v4("192.0.2.9"), prior]),
                    ("target", vec![v4("192.0.2.10"), v4("192.0.2.9"), prior]),
                ] {
                    if device != "first" && shorter != client {
                        assert!(state(&result, device, P).is_none());
                        continue;
                    }
                    let path = &best(&result, device, P).unwrap().best;
                    assert_eq!(path.next_hop, Some(ip(&addr(shorter))));
                    assert_eq!(path.originator_id, Some(origin));
                    assert_eq!(path.cluster_list, clusters);
                }
            }
        }
    }
}
