//! The convergence detection on the gadgets of Griffin, Shepherd and
//! Wilfong, the MED oscillations of RFC 3345 and generated stable-paths
//! instances against an enumeration of the stable assignments.

use crate::bgp_common;

use std::collections::BTreeSet;

use bgp_common::*;
use rsim_routing::Platform;
use rsim_routing::bgp::converge::{NOT_CHECKED, NOT_SAFE, compute_with_limit};
use rsim_routing::bgp::{Asn, BgpResult, Convergence, Event, Method, Reason, RouteState};

fn spp(perm: &[&[&[usize]]]) -> Spp {
    let mut p = vec![Vec::new()];
    p.extend(
        perm.iter()
            .map(|paths| paths.iter().map(|x| x.to_vec()).collect()),
    );
    Spp { perm: p }
}

fn only_group(r: &BgpResult) -> &Convergence {
    assert_eq!(r.groups.len(), 1);
    &r.groups[0].convergence
}

#[test]
fn good_gadget_converges_to_its_unique_solution() {
    let s = spp(&[
        &[&[1, 3, 0], &[1, 0]],
        &[&[2, 1, 0], &[2, 0]],
        &[&[3, 0], &[3, 2, 0]],
    ]);
    let stable = spp_stable(&s);
    assert_eq!(stable.len(), 1);
    assert_eq!(
        stable[0],
        vec![
            Some(vec![0]),
            Some(vec![1, 3, 0]),
            Some(vec![2, 0]),
            Some(vec![3, 0])
        ]
    );
    let r = spp_lab(&s).run();
    assert_eq!(only_group(&r), &Convergence::Converged { note: None });
    assert!(r.groups[0].fixed_point);
    assert_eq!(spp_paths(&s, &r, None), stable[0]);
}

fn bad_gadget_has_no_convergence_and_its_routes_are_unknown() {
    let s = spp(&[
        &[&[1, 3, 0], &[1, 0]],
        &[&[2, 1, 0], &[2, 0]],
        &[&[3, 2, 0], &[3, 0]],
    ]);
    assert!(spp_stable(&s).is_empty());
    let lab = spp_lab(&s);
    let r = lab.run();
    let Convergence::NoConvergence { cycle } = only_group(&r) else {
        panic!("{:?}", r.groups[0].convergence);
    };
    assert!(cycle.length >= 2);
    assert!(!cycle.changing.is_empty());
    let unknown = state(&r, "n1", SPP_PREFIX).unwrap();
    let RouteState::Unknown(u) = unknown else {
        panic!("{unknown:?}");
    };
    assert_eq!(u.reason, Reason::NoConvergence);
    let installed = rsim_routing::bgp::installation(&r, &lab.input, false);
    let route = &installed.unicast[&("n1".into(), "default".into())][0].route;
    assert_eq!(
        route.unknown_code().unwrap().0,
        rsim_core::ReasonCode::RoutingCycle
    );
    assert!(r.affected.contains(&key(SPP_PREFIX)));
    assert!(r.events.iter().any(|e| matches!(e, Event::Search { .. })));
}

fn disagree_has_exactly_2_stable_outcomes() {
    let s = spp(&[&[&[1, 2, 0], &[1, 0]], &[&[2, 1, 0], &[2, 0]]]);
    let stable = spp_stable(&s);
    assert_eq!(stable.len(), 2);
    let r = spp_lab(&s).run();
    let Convergence::MultipleStableOutcomes { outcomes } = only_group(&r) else {
        panic!("{:?}", r.groups[0].convergence);
    };
    let got: BTreeSet<_> = outcomes
        .iter()
        .map(|o| spp_paths(&s, &r, Some(o)))
        .collect();
    let want: BTreeSet<_> = stable.into_iter().collect();
    assert_eq!(got, want);
    assert!(matches!(
        state(&r, "n1", SPP_PREFIX),
        Some(RouteState::Unknown(u)) if u.reason == Reason::MultipleStableOutcomes
    ));
}

fn a_unique_solution_with_a_dispute_wheel_converges_with_the_note() {
    let s = spp(&[
        &[&[1, 0], &[1, 3, 0]],
        &[&[2, 3, 0], &[2, 0], &[2, 1, 0]],
        &[&[3, 2, 1, 0], &[3, 0], &[3, 2, 0]],
    ]);
    let stable = spp_stable(&s);
    assert_eq!(stable.len(), 1);
    let r = spp_lab(&s).run();
    let Convergence::Converged { note: Some(note) } = only_group(&r) else {
        panic!("{:?}", r.groups[0].convergence);
    };
    assert_eq!(note.text, NOT_SAFE);
    let wheel: BTreeSet<_> = note
        .wheel
        .iter()
        .map(|w| r.routes.device(w.at).unwrap().to_string())
        .collect();
    assert_eq!(wheel, BTreeSet::from(["n2".to_string(), "n3".to_string()]));
    assert_eq!(spp_paths(&s, &r, None), stable[0]);
}

/// Figure 1 of RFC 3345: the route reflectors Ra with the clients Rb and
/// Rc, and Rd with the client Re, in one AS, with the MEDs and the IGP
/// costs of the figure.
fn rfc3345_type_1(always_compare_med: bool) -> Lab {
    let mut lab = Lab::default();
    for (d, rid) in [
        ("ra", "10.255.0.1"),
        ("rb", "10.255.0.2"),
        ("rc", "10.255.0.3"),
        ("rd", "10.255.0.4"),
        ("re", "10.255.0.5"),
    ] {
        lab.router(d, Platform::Nxos, 65001, rid)
            .options
            .always_compare_med = always_compare_med;
    }
    lab.peer("ra", "10.1.2.1", "rb", "10.1.2.2");
    lab.peer("ra", "10.1.3.1", "rc", "10.1.3.3");
    lab.peer("ra", "10.1.4.1", "rd", "10.1.4.4");
    lab.peer("rd", "10.4.5.4", "re", "10.4.5.5");
    lab.neighbor_mut("ra", "10.1.2.2").route_reflector_client = true;
    lab.neighbor_mut("ra", "10.1.3.3").route_reflector_client = true;
    lab.neighbor_mut("rd", "10.4.5.5").route_reflector_client = true;
    lab.seed("rb", "192.0.2.10", 10, SPP_PREFIX, &[10, 100], Some(10));
    lab.seed("rc", "192.0.2.6", 6, SPP_PREFIX, &[6, 100], Some(1));
    lab.seed("re", "198.51.100.6", 6, SPP_PREFIX, &[6, 100], Some(0));
    for (d, costs) in [
        ("ra", [5, 4, 13]),
        ("rb", [0, 9, 18]),
        ("rc", [9, 0, 17]),
        ("rd", [6, 5, 12]),
        ("re", [18, 17, 0]),
    ] {
        for (nh, c) in ["192.0.2.10", "192.0.2.6", "198.51.100.6"]
            .iter()
            .zip(costs)
        {
            lab.cost(d, nh, c);
        }
    }
    lab
}

#[test]
fn rfc_3345_type_1_with_always_compare_med_converges_on_the_exit_of_re() {
    crate::cases::run(&[
        ("per-neighbor MED", &|| {
            let r = rfc3345_type_1(false).run();
            assert!(
                matches!(only_group(&r), Convergence::NoConvergence { .. }),
                "{:?}",
                r.groups[0].convergence
            );
            // Ra drops Rc's MED 1 when Rd offers Re's MED 0. Rd
            // selects Re unless it receives Rb's closer exit from Ra.
            let mut stable = Vec::new();
            for a in ["rb", "rc"] {
                for d in ["rb", "re"] {
                    let ra = if d == "re" { "rb" } else { "rc" };
                    let rd = if a == "rb" { "rb" } else { "re" };
                    if (a, d) == (ra, rd) {
                        stable.push((a, d));
                    }
                }
            }
            assert!(stable.is_empty(), "{stable:?}");
            let Convergence::NoConvergence { cycle } = only_group(&r) else {
                unreachable!()
            };
            assert!(cycle.length > 1);
            assert_eq!(r.groups[0].outcome_count(), Some(0));
            for (actor, first, second) in [
                ("ra", "192.0.2.10", "192.0.2.6"),
                ("rd", "192.0.2.10", "198.51.100.6"),
            ] {
                let at = r.routes.at(actor, "default", &key(SPP_PREFIX)).unwrap();
                let offers = &cycle.changing[&at];
                assert_eq!(offers.len(), cycle.length);
                let hops = offers
                    .iter()
                    .map(|offer| match offer {
                        rsim_routing::bgp::BestPath::Path(p) => p.next_hop.unwrap(),
                        other => panic!("{actor} {other:?}"),
                    })
                    .collect::<BTreeSet<_>>();
                assert_eq!(hops, [ip(first), ip(second)].into(), "{actor}");
            }
        }),
        ("always compare MED", &|| {
            let r = rfc3345_type_1(true).run();
            assert!(
                matches!(only_group(&r), Convergence::Converged { .. }),
                "{:?}",
                r.groups[0].convergence
            );
            for d in ["ra", "rb", "rc", "rd", "re"] {
                assert_eq!(
                    best(&r, d, SPP_PREFIX).unwrap().best.next_hop,
                    Some(ip("198.51.100.6")),
                    "{d}"
                );
            }
        }),
    ]);
}

/// Figure 3 of RFC 3345: the member ASs 65500 (Rc, Rd), 65501 (Ra, Rb)
/// and 65502 (Re, Rf, Rg) of the confederation AS 1, with the MEDs and the
/// IGP costs of the figure.
fn rfc3345_type_2(always_compare_med: bool) -> Lab {
    let mut lab = Lab::default();
    let members = [65500, 65501, 65502];
    for (d, asn, rid) in [
        ("ra", 65501, "10.255.0.1"),
        ("rb", 65501, "10.255.0.2"),
        ("rc", 65500, "10.255.0.3"),
        ("rd", 65500, "10.255.0.4"),
        ("re", 65502, "10.255.0.5"),
        ("rf", 65502, "10.255.0.6"),
        ("rg", 65502, "10.255.0.7"),
    ] {
        let p = lab.router(d, Platform::Nxos, asn, rid);
        p.options.always_compare_med = always_compare_med;
        p.confederation_id = Some(Asn(1));
        p.confederation_peers = members
            .iter()
            .filter(|&&m| m != asn)
            .map(|&m| Asn(m))
            .collect();
    }
    lab.peer("ra", "10.1.2.1", "rb", "10.1.2.2");
    lab.peer("rb", "10.2.3.2", "rc", "10.2.3.3");
    lab.peer("rc", "10.3.4.3", "rd", "10.3.4.4");
    lab.peer("rd", "10.4.5.4", "re", "10.4.5.5");
    lab.peer("re", "10.5.6.5", "rf", "10.5.6.6");
    lab.peer("re", "10.5.7.5", "rg", "10.5.7.7");
    lab.peer("rf", "10.6.7.6", "rg", "10.6.7.7");
    lab.seed("ra", "192.0.2.200", 200, SPP_PREFIX, &[200, 400], Some(0));
    lab.seed("rg", "192.0.2.201", 200, SPP_PREFIX, &[200, 400], Some(1));
    lab.seed("rf", "192.0.2.30", 300, SPP_PREFIX, &[300, 400], None);
    for (d, costs) in [
        ("ra", [0, 94, 95]),
        ("rb", [10, 84, 85]),
        ("rc", [50, 44, 45]),
        ("rd", [52, 42, 43]),
        ("re", [92, 2, 3]),
        ("rf", [95, 5, 0]),
        ("rg", [94, 0, 5]),
    ] {
        for (nh, c) in ["192.0.2.200", "192.0.2.201", "192.0.2.30"]
            .iter()
            .zip(costs)
        {
            lab.cost(d, nh, c);
        }
    }
    lab
}

#[test]
fn rfc_3345_type_2_with_always_compare_med_converges() {
    crate::cases::run(&[
        ("per-neighbor MED", &|| {
            let r = rfc3345_type_2(false).run();
            assert!(
                matches!(only_group(&r), Convergence::NoConvergence { .. }),
                "{:?}",
                r.groups[0].convergence
            );
            // AS 65500 drops Rg's MED 1 in favor of Ra's MED 0,
            // but prefers the closer Rf to Ra. At Re the offer of Ra
            // suppresses Rg, making Rf the closer eligible exit.
            let mut stable = Vec::new();
            for middle in ["ra", "rf"] {
                for right in ["rg", "rf"] {
                    let via_middle = if right == "rg" { "ra" } else { "rf" };
                    let via_right = if middle == "ra" { "rf" } else { "rg" };
                    if (middle, right) == (via_middle, via_right) {
                        stable.push((middle, right));
                    }
                }
            }
            assert!(stable.is_empty(), "{stable:?}");
            let Convergence::NoConvergence { cycle } = only_group(&r) else {
                unreachable!()
            };
            assert!(cycle.length > 1);
            assert_eq!(r.groups[0].outcome_count(), Some(0));
            for (actor, first, second) in [
                ("rc", "192.0.2.200", "192.0.2.30"),
                ("re", "192.0.2.201", "192.0.2.30"),
            ] {
                let at = r.routes.at(actor, "default", &key(SPP_PREFIX)).unwrap();
                let offers = &cycle.changing[&at];
                assert_eq!(offers.len(), cycle.length);
                let hops = offers
                    .iter()
                    .map(|offer| match offer {
                        rsim_routing::bgp::BestPath::Path(p) => p.next_hop.unwrap(),
                        other => panic!("{actor} {other:?}"),
                    })
                    .collect::<BTreeSet<_>>();
                assert_eq!(hops, [ip(first), ip(second)].into(), "{actor}");
            }
        }),
        ("always compare MED", &|| {
            let r = rfc3345_type_2(true).run();
            assert!(
                matches!(only_group(&r), Convergence::Converged { .. }),
                "{:?}",
                r.groups[0].convergence
            );
            for (d, nh) in [
                ("ra", "192.0.2.200"),
                ("rb", "192.0.2.200"),
                ("rc", "192.0.2.30"),
                ("rd", "192.0.2.30"),
                ("re", "192.0.2.30"),
                ("rf", "192.0.2.30"),
                ("rg", "192.0.2.30"),
            ] {
                assert_eq!(
                    best(&r, d, SPP_PREFIX).unwrap().best.next_hop,
                    Some(ip(nh)),
                    "{d}"
                );
            }
            let rc = best(&r, "rc", SPP_PREFIX).unwrap();
            assert_eq!(rc.best.as_path.to_string(), "(65502) 300 400");
        }),
    ]);
}

#[test]
fn disagree_between_2_reflector_clusters_has_2_stable_outcomes() {
    let mut lab = Lab::default();
    for (d, rid) in [
        ("rr1", "10.255.0.1"),
        ("rr2", "10.255.0.2"),
        ("c1", "10.255.0.11"),
        ("c2", "10.255.0.12"),
    ] {
        lab.router(d, Platform::Iosxe, 65001, rid);
    }
    lab.peer("rr1", "10.1.2.1", "rr2", "10.1.2.2");
    lab.peer("rr1", "10.1.11.1", "c1", "10.1.11.11");
    lab.peer("rr2", "10.2.12.2", "c2", "10.2.12.12");
    lab.neighbor_mut("rr1", "10.1.11.11").route_reflector_client = true;
    lab.neighbor_mut("rr2", "10.2.12.12").route_reflector_client = true;
    lab.seed("c1", "192.0.2.1", 64500, SPP_PREFIX, &[64500], None);
    lab.seed("c2", "192.0.2.2", 64500, SPP_PREFIX, &[64500], None);
    lab.cost("rr1", "192.0.2.1", 10);
    lab.cost("rr1", "192.0.2.2", 5);
    lab.cost("rr2", "192.0.2.1", 5);
    lab.cost("rr2", "192.0.2.2", 10);
    lab.cost("c1", "192.0.2.2", 15);
    lab.cost("c2", "192.0.2.1", 15);
    let r = lab.run();
    let Convergence::MultipleStableOutcomes { outcomes } = only_group(&r) else {
        panic!("{:?}", r.groups[0].convergence);
    };
    let exits: BTreeSet<Vec<_>> = outcomes
        .iter()
        .map(|o| {
            ["rr1", "rr2"]
                .iter()
                .map(|d| {
                    let at = r.routes.at(d, "default", &key(SPP_PREFIX)).unwrap();
                    match &o.routes[&at] {
                        RouteState::Selected(s) => s.best.next_hop,
                        RouteState::Unknown(u) => panic!("{u}"),
                    }
                })
                .collect()
        })
        .collect();
    assert_eq!(
        exits,
        BTreeSet::from([
            vec![Some(ip("192.0.2.1")), Some(ip("192.0.2.1"))],
            vec![Some(ip("192.0.2.2")), Some(ip("192.0.2.2"))],
        ])
    );
}

#[test]
fn a_chain_of_201_routers_converges_after_more_than_200_rounds() {
    let mut lab = Lab::default();
    for i in 0..=200u32 {
        lab.router(
            &format!("r{i:03}"),
            Platform::Iosxe,
            65000 + i,
            &format!("10.255.{}.{}", i / 256, i % 256),
        );
    }
    for i in 0..200u32 {
        lab.peer(
            &format!("r{i:03}"),
            &format!("10.{}.{}.1", i / 256, i % 256),
            &format!("r{:03}", i + 1),
            &format!("10.{}.{}.2", i / 256, i % 256),
        );
    }
    lab.originate("r000", SPP_PREFIX);
    let r = lab.run_with_rounds();
    assert_eq!(only_group(&r), &Convergence::Converged { note: None });
    let last = r
        .events
        .iter()
        .filter_map(|e| match e {
            Event::Round { round, changed, .. } if !changed.is_empty() => Some(*round),
            _ => None,
        })
        .max();
    assert_eq!(last, Some(201));
    assert!(r.groups[0].rounds > 201);
    assert_eq!(as_path_of(&r, "r200", SPP_PREFIX).unwrap().len(), 200);
    assert_eq!(
        as_path_of(&r, "r200", SPP_PREFIX).unwrap(),
        (65000..65200).rev().collect::<Vec<_>>()
    );
    assert!(
        matches!(r.events.iter().rev().find(|e| matches!(e, Event::Round { .. })), Some(Event::Round {round,changed,..}) if *round == r.groups[0].rounds && changed.is_empty())
    );
}

/// All simple paths from `u` to 0 over the nodes `0..n`.
fn simple_paths(u: usize, n: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    let mut stack = vec![vec![u]];
    while let Some(p) = stack.pop() {
        for v in 0..n {
            if p.contains(&v) {
                continue;
            }
            let mut q = p.clone();
            q.push(v);
            if v == 0 {
                out.push(q);
            } else {
                stack.push(q);
            }
        }
    }
    out.sort();
    out
}

#[test]
fn generated_instances_give_the_stable_assignments_of_the_definition() {
    let mut rng = Rng(0x5eed_0bad_9a4d_9e75);
    let mut kinds = [0usize; 3];
    let mut searched = 0;
    let mut cases = vec![
        spp(&[
            &[&[1, 3, 0], &[1, 0]],
            &[&[2, 1, 0], &[2, 0]],
            &[&[3, 2, 0], &[3, 0]],
        ]),
        spp(&[&[&[1, 2, 0], &[1, 0]], &[&[2, 1, 0], &[2, 0]]]),
    ];
    for _ in 0..160 {
        let n = 2 + rng.below(4) as usize;
        let mut perm = vec![Vec::new()];
        for u in 1..n {
            let mut all = simple_paths(u, n);
            let k = 1 + rng.below(3) as usize;
            let mut chosen = Vec::new();
            while chosen.len() < k && !all.is_empty() {
                let i = rng.below(all.len() as u64) as usize;
                chosen.push(all.remove(i));
            }
            if cases.len() % 2 == 1 {
                chosen.sort_by_key(|p: &Vec<usize>| std::cmp::Reverse(p.len()));
            }
            perm.push(chosen);
        }
        cases.push(Spp { perm });
    }
    for (case, s) in cases.iter().enumerate() {
        let s = s.clone();
        let stable = spp_stable(&s);
        let r = spp_lab(&s).run();
        let conv = only_group(&r);
        if r.events.iter().any(|e| matches!(e, Event::Search { .. })) {
            searched += 1;
        }
        match stable.len() {
            0 => {
                kinds[2] += 1;
                assert!(
                    matches!(conv, Convergence::NoConvergence { .. }),
                    "case {case} {s:?}: {conv:?}"
                );
            }
            1 => {
                kinds[0] += 1;
                assert!(
                    matches!(conv, Convergence::Converged { .. }),
                    "case {case} {s:?}: {conv:?}"
                );
                assert_eq!(spp_paths(&s, &r, None), stable[0], "case {case} {s:?}");
            }
            _ => {
                kinds[1] += 1;
                let Convergence::MultipleStableOutcomes { outcomes } = conv else {
                    panic!("case {case} {s:?}: {conv:?}");
                };
                let got: BTreeSet<_> = outcomes
                    .iter()
                    .map(|o| spp_paths(&s, &r, Some(o)))
                    .collect();
                assert_eq!(got.len(), outcomes.len(), "case {case}");
                let want: BTreeSet<_> = stable.iter().cloned().collect();
                assert_eq!(got, want, "case {case} {s:?}");
            }
        }
        if let Convergence::Converged { .. } = conv
            && r.groups[0].fixed_point
        {
            assert_eq!(spp_paths(&s, &r, None), stable[0], "case {case}");
        }
    }
    assert!(kinds.iter().all(|&k| k > 0), "{kinds:?}");
    assert!(searched >= 10, "{searched}");
}

#[test]
fn the_same_input_in_another_order_gives_the_same_result() {
    let mut lab = rfc3345_type_1(false);
    lab.originate("ra", "192.0.2.128/25");
    lab.originate("rd", "192.0.2.128/25");
    let a = lab.run();
    let mut shuffled = lab.clone();
    shuffled.input.processes.reverse();
    shuffled.input.processes.rotate_left(3);
    shuffled.input.sessions.reverse();
    for s in &mut shuffled.input.sessions {
        std::mem::swap(&mut s.a, &mut s.b);
    }
    shuffled.input.seeds.reverse();
    let b = shuffled.run();
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    assert_eq!(format!("{a:?}"), format!("{:?}", lab.run()));
    assert_eq!(a.groups.len(), 2);
    assert_eq!(a.worst, rsim_routing::bgp::ConvergenceKind::NoConvergence);
    assert_eq!(a, b);
    assert_eq!(a, lab.run());
    assert_eq!(a.affected, [key(SPP_PREFIX)].into());
    for d in ["ra", "rd"] {
        assert_eq!(as_path_of(&a, d, "192.0.2.128/25"), Some(vec![]));
    }
}

#[test]
fn disagree_inside_one_reflector_cluster_has_2_stable_outcomes() {
    use rsim_routing::bgp::{Clause, PolicyBody, RoutePolicy, SetAction};
    let mut lab = Lab::default();
    for (d, rid) in [
        ("rr", "10.255.0.1"),
        ("c1", "10.255.0.11"),
        ("c2", "10.255.0.12"),
    ] {
        lab.router(d, Platform::Iosxe, 65001, rid);
    }
    lab.peer("rr", "10.1.11.1", "c1", "10.1.11.11");
    lab.peer("rr", "10.1.12.1", "c2", "10.1.12.12");
    lab.neighbor_mut("rr", "10.1.11.11").route_reflector_client = true;
    lab.neighbor_mut("rr", "10.1.12.12").route_reflector_client = true;
    lab.seed("c1", "192.0.2.1", 64500, SPP_PREFIX, &[64500], None);
    lab.seed("c2", "192.0.2.2", 64500, SPP_PREFIX, &[64500], None);
    for (c, rr) in [("c1", "10.1.11.1"), ("c2", "10.1.12.1")] {
        let mut cl = Clause::new(10, true);
        cl.sets.push(SetAction::LocalPref(200));
        lab.proc(c).policy.policies.insert(
            "from-rr".to_string(),
            RoutePolicy {
                name: "from-rr".to_string(),
                body: PolicyBody::RouteMap(vec![cl]),
                spans: Vec::new(),
            },
        );
        lab.neighbor_mut(c, rr).import_policy = Some("from-rr".to_string());
    }
    let r = lab.run();
    assert!(r.groups[0].fixed_point);
    let Convergence::MultipleStableOutcomes { outcomes } = only_group(&r) else {
        panic!("{:?}", r.groups[0].convergence);
    };
    let exits: BTreeSet<Vec<_>> = outcomes
        .iter()
        .map(|o| {
            o.routes
                .values()
                .map(|s| match s {
                    RouteState::Selected(s) => s.best.next_hop,
                    RouteState::Unknown(u) => panic!("{u}"),
                })
                .collect()
        })
        .collect();
    assert_eq!(
        exits,
        BTreeSet::from([
            vec![Some(ip("192.0.2.1")); 3],
            vec![Some(ip("192.0.2.2")); 3],
        ])
    );
}

/// A route reflector `rrx` with the client `cx` that holds no path of the
/// instance.
fn add_reflector_pair(lab: &mut Lab) {
    lab.router("rrx", Platform::Iosxe, 65100, "10.255.1.1");
    lab.router("cx", Platform::Iosxe, 65100, "10.255.1.2");
    lab.peer("rrx", "10.100.0.1", "cx", "10.100.0.2");
    lab.neighbor_mut("rrx", "10.100.0.2").route_reflector_client = true;
}

#[test]
fn a_reflector_with_no_path_of_the_group_keeps_the_uniqueness_check() {
    let good = spp(&[
        &[&[1, 3, 0], &[1, 0]],
        &[&[2, 1, 0], &[2, 0]],
        &[&[3, 0], &[3, 2, 0]],
    ]);
    let mut lab = spp_lab(&good);
    add_reflector_pair(&mut lab);
    let r = lab.run();
    assert_eq!(only_group(&r), &Convergence::Converged { note: None });
    assert!(!r.events.iter().any(|e| matches!(e, Event::Search { .. })));
    assert_eq!(spp_paths(&good, &r, None), spp_stable(&good)[0]);
    for d in ["rrx", "cx"] {
        assert!(state(&r, d, SPP_PREFIX).is_none());
    }
    let wheel = spp(&[
        &[&[1, 0], &[1, 3, 0]],
        &[&[2, 3, 0], &[2, 0], &[2, 1, 0]],
        &[&[3, 2, 1, 0], &[3, 0], &[3, 2, 0]],
    ]);
    let mut lab = spp_lab(&wheel);
    add_reflector_pair(&mut lab);
    let r = lab.run();
    let Convergence::Converged { note: Some(note) } = only_group(&r) else {
        panic!("{:?}", r.groups[0].convergence);
    };
    assert_eq!(note.wheel.len(), 2);
    assert_eq!(
        note.wheel
            .iter()
            .map(|w| (
                r.routes.device(w.at).unwrap(),
                r.routes.device(w.through).unwrap()
            ))
            .collect::<BTreeSet<_>>(),
        [("n2", "n3"), ("n3", "n2")].into()
    );
    assert_eq!(spp_paths(&wheel, &r, None), spp_stable(&wheel)[0]);
    for d in ["rrx", "cx"] {
        assert!(state(&r, d, SPP_PREFIX).is_none());
    }
}

/// The router `r1` on IOS-XE with the 3 iBGP paths of a MED cycle: P1 from
/// 198.51.100.1 (AS 64500, MED 10, IGP cost 10), P2 from 198.51.100.2 (AS
/// 64501, IGP cost 20) and P3 from 198.51.100.3 (AS 64500, MED 5, IGP cost
/// 30).
fn med_cycle(deterministic_med: Option<bool>) -> Lab {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1")
        .options
        .deterministic_med = deterministic_med;
    for (addr, as_path, med, cost) in [
        ("198.51.100.1", 64500, Some(10), 10),
        ("198.51.100.2", 64501, None, 20),
        ("198.51.100.3", 64500, Some(5), 30),
    ] {
        lab.seed("r1", addr, 65001, SPP_PREFIX, &[as_path], med);
        lab.cost("r1", addr, cost);
    }
    lab
}

#[test]
fn a_med_cycle_with_no_deterministic_med_has_one_outcome_for_each_order_winner() {
    crate::cases::check!(
        a_med_cycle_with_no_deterministic_med_has_one_outcome_for_each_order_winner_case,
        a_med_cycle_with_deterministic_med_converges_on_p2_with_the_unchecked_note,
        a_med_cycle_with_11_more_candidates_has_one_outcome_for_each_order_winner,
    );
}

fn a_med_cycle_with_no_deterministic_med_has_one_outcome_for_each_order_winner_case() {
    let r = med_cycle(None).run();
    let Convergence::MultipleStableOutcomes { outcomes } = only_group(&r) else {
        panic!("{:?}", r.groups[0].convergence);
    };
    let at = r.routes.at("r1", "default", &key(SPP_PREFIX)).unwrap();
    let hops: BTreeSet<_> = outcomes
        .iter()
        .map(|o| match &o.routes[&at] {
            RouteState::Selected(s) => s.best.next_hop,
            RouteState::Unknown(u) => panic!("{u}"),
        })
        .collect();
    assert_eq!(
        hops,
        BTreeSet::from([
            Some(ip("198.51.100.1")),
            Some(ip("198.51.100.2")),
            Some(ip("198.51.100.3")),
        ])
    );
    assert!(matches!(
        state(&r, "r1", SPP_PREFIX),
        Some(RouteState::Unknown(u)) if u.reason == Reason::MultipleStableOutcomes
    ));
    assert!(r.affected.contains(&key(SPP_PREFIX)));
}

#[test]
fn a_search_that_reaches_the_step_limit_gives_convergence_not_determined() {
    let lab = med_cycle(None);
    let full = lab.run();
    assert!(
        full.groups[0]
            .parts
            .iter()
            .any(|p| p.method == Method::CompleteSearch && p.steps > 1),
        "{:?}",
        full.groups[0].parts
    );

    let r = compute_with_limit(&lab.input, &lab.igp, 1).unwrap();
    let Convergence::Unknown { reason } = only_group(&r) else {
        panic!("{:?}", r.groups[0].convergence);
    };
    let limited: Vec<_> = r.groups[0]
        .parts
        .iter()
        .filter(|p| p.method == Method::StepLimit)
        .collect();
    assert_eq!(limited.len(), 1, "{:?}", r.groups[0].parts);
    let part = limited[0];
    assert_eq!(part.steps, 1);
    assert_eq!(reason.reason, Reason::ConvergenceNotDetermined);
    assert_eq!(reason.details.len(), 1);
    let text = reason.details.first().unwrap();
    let count = format!("{} variables", part.variables);
    for fact in [
        count.as_str(),
        SPP_PREFIX,
        "limit of 1",
        "r1",
        "vrf default",
        "uniqueness",
        "med",
        "neighbour as",
        "198.51.100.1",
        "198.51.100.3",
        "no collected selection",
    ] {
        assert!(text.contains(fact), "missing {fact} in {text}");
    }
    assert!(matches!(
        state(&r, "r1", SPP_PREFIX),
        Some(RouteState::Unknown(u))
            if u.reason == Reason::ConvergenceNotDetermined && u.details == reason.details
    ));
    assert!(r.affected.contains(&key(SPP_PREFIX)));
    let cause = |result: &BgpResult| {
        let installed = rsim_routing::bgp::installation(result, &lab.input, false);
        let row = &installed.unicast[&("r1".into(), "default".into())][0];
        row.route.unknown_code().unwrap().0
    };
    assert_eq!(cause(&r), rsim_core::ReasonCode::RoutingBudget);
    assert!(matches!(
        only_group(&full),
        Convergence::MultipleStableOutcomes { .. }
    ));
    assert_eq!(cause(&full), rsim_core::ReasonCode::IncompleteTable);
    // Replacing a limited row with another uncertainty under the same key
    // must clear its limit marker without mutating the held result.
    let mut changed = r.clone();
    let at = changed
        .routes
        .at("r1", "default", &key(SPP_PREFIX))
        .unwrap();
    changed.routes.set(
        at,
        RouteState::Unknown(rsim_routing::bgp::Unknown::new(
            Reason::ConvergenceNotDetermined,
            "a different unresolved path",
        )),
    );
    assert_eq!(cause(&changed), rsim_core::ReasonCode::IncompleteTable);
    assert_eq!(cause(&r), rsim_core::ReasonCode::RoutingBudget);
}

fn a_med_cycle_with_deterministic_med_converges_on_p2_with_the_unchecked_note() {
    let r = med_cycle(Some(true)).run();
    let Convergence::Converged { note: Some(note) } = only_group(&r) else {
        panic!("{:?}", r.groups[0].convergence);
    };
    assert_eq!(note.text, NOT_CHECKED);
    assert!(note.wheel.is_empty());
    assert!(r.groups[0].fixed_point);
    assert_eq!(
        best(&r, "r1", SPP_PREFIX).unwrap().best.next_hop,
        Some(ip("198.51.100.2"))
    );
}

#[test]
fn no_convergence_makes_a_route_unknown_that_no_round_of_the_cycle_holds() {
    let s = spp(&[
        &[&[1, 3, 0], &[1, 0], &[1, 2, 0]],
        &[&[2, 1, 0], &[2, 0]],
        &[&[3, 2, 0], &[3, 0]],
        &[&[4, 1, 2, 0]],
    ]);
    assert!(spp_stable(&s).is_empty());
    let r = spp_lab(&s).run();
    let Convergence::NoConvergence { cycle } = only_group(&r) else {
        panic!("{:?}", r.groups[0].convergence);
    };
    assert!(
        !cycle
            .changing
            .keys()
            .any(|&at| r.routes.device(at).unwrap() == "n4")
    );
    assert!(matches!(
        state(&r, "n4", SPP_PREFIX),
        Some(RouteState::Unknown(u)) if u.reason == Reason::NoConvergence
    ));
}

#[test]
fn an_unhandled_term_inside_bad_gadget_gives_an_unknown_convergence() {
    use rsim_routing::bgp::{ConvergenceKind, MatchTerm, PolicyBody};
    let s = spp(&[
        &[&[1, 3, 0], &[1, 0]],
        &[&[2, 1, 0], &[2, 0]],
        &[&[3, 2, 0], &[3, 0]],
    ]);
    let mut lab = spp_lab(&s);
    let p = lab.proc("n1").policy.policies.get_mut("from-3").unwrap();
    let PolicyBody::RouteMap(clauses) = &mut p.body else {
        panic!("{:?}", p.body);
    };
    clauses[0]
        .matches
        .push(MatchTerm::Unhandled("match rpki valid".to_string()));
    let r = lab.run();
    let Convergence::Unknown { reason } = only_group(&r) else {
        panic!("{:?}", r.groups[0].convergence);
    };
    assert_eq!(reason.reason, Reason::ConvergenceNotDetermined);
    assert_eq!(r.worst, ConvergenceKind::Unknown);
    assert!(r.affected.contains(&key(SPP_PREFIX)));
    for d in ["n1", "n2", "n3"] {
        assert!(
            matches!(
                state(&r, d, SPP_PREFIX),
                Some(RouteState::Unknown(u)) if u.reason == Reason::ConvergenceNotDetermined
            ),
            "{d}: {:?}",
            state(&r, d, SPP_PREFIX)
        );
    }
    assert!(
        reason
            .details
            .iter()
            .any(|d| d.contains("match rpki valid")),
        "{reason:?}"
    );
    assert!(matches!(
        only_group(&spp_lab(&s).run()),
        Convergence::NoConvergence { .. }
    ));
    let denied = spp(&[&[&[1, 0]], &[&[2, 1, 0], &[2, 0]], &[&[3, 2, 0], &[3, 0]]]);
    let completions = spp_stable(&denied);
    assert_eq!(completions.len(), 1);
    let mut deny = spp_lab(&s);
    let PolicyBody::RouteMap(map) = &mut deny
        .proc("n1")
        .policy
        .policies
        .get_mut("from-3")
        .unwrap()
        .body
    else {
        panic!()
    };
    map.clear();
    assert_eq!(spp_paths(&denied, &deny.run(), None), completions[0]);
    lab.router("isolated", Platform::Iosxe, 65400, "10.55.1.1");
    lab.originate("isolated", "198.51.100.0/24");
    let other = lab.run();
    assert_eq!(other.affected, [key(SPP_PREFIX)].into());
    assert_eq!(
        as_path_of(&other, "isolated", "198.51.100.0/24"),
        Some(vec![])
    );
}

fn a_med_cycle_with_11_more_candidates_has_one_outcome_for_each_order_winner() {
    let mut lab = med_cycle(None);
    for i in 0..11u32 {
        let addr = format!("198.51.101.{}", i + 1);
        lab.seed("r1", &addr, 65001, SPP_PREFIX, &[64502], Some(i));
        lab.cost("r1", &addr, 100 + i);
    }
    let r = lab.run();
    let Convergence::MultipleStableOutcomes { outcomes } = only_group(&r) else {
        panic!("{:?}", r.groups[0].convergence);
    };
    let at = r.routes.at("r1", "default", &key(SPP_PREFIX)).unwrap();
    let hops: BTreeSet<_> = outcomes
        .iter()
        .map(|o| match &o.routes[&at] {
            RouteState::Selected(s) => s.best.next_hop,
            RouteState::Unknown(u) => panic!("{u}"),
        })
        .collect();
    assert_eq!(
        hops,
        BTreeSet::from([
            Some(ip("198.51.100.1")),
            Some(ip("198.51.100.2")),
            Some(ip("198.51.100.3")),
        ])
    );
}

/// An iBGP mesh of x, v and w in AS 65001, with the eBGP peer y of x in AS
/// 65002. The first path of x meets an unhandled term in the import policy
/// of v and w, and the later path of x through y does not.
#[test]
fn an_unhandled_term_on_a_first_path_only_leaves_the_final_paths_known() {
    use rsim_routing::bgp::{
        AsPathLine, AsPathList, Clause, MatchTerm, PolicyBody, RoutePolicy, SetAction,
    };
    let mut lab = Lab::default();
    for (d, asn, rid) in [
        ("x", 65001, "10.255.0.1"),
        ("v", 65001, "10.255.0.2"),
        ("w", 65001, "10.255.0.3"),
        ("y", 65002, "10.255.0.4"),
    ] {
        lab.router(d, Platform::Iosxe, asn, rid);
    }
    lab.peer("x", "10.1.2.1", "v", "10.1.2.2");
    lab.peer("x", "10.1.3.1", "w", "10.1.3.3");
    lab.peer("v", "10.2.3.2", "w", "10.2.3.3");
    lab.peer("x", "10.1.4.1", "y", "10.1.4.4");
    lab.seed(
        "x",
        "192.0.2.1",
        64500,
        SPP_PREFIX,
        &[64500, 64501, 64502],
        None,
    );
    lab.seed("y", "198.51.100.1", 64600, SPP_PREFIX, &[64600], None);
    for (d, x) in [("v", "10.1.2.1"), ("w", "10.1.3.1")] {
        let p = lab.proc(d);
        p.policy.as_path_lists.insert(
            "long".to_string(),
            AsPathList::new(vec![AsPathLine::regex(1, true, "_64502$")]),
        );
        let mut odd = Clause::new(10, true);
        odd.matches
            .push(MatchTerm::AsPathList(vec!["long".to_string()]));
        odd.matches
            .push(MatchTerm::Unhandled("match rpki valid".to_string()));
        odd.sets.push(SetAction::LocalPref(200));
        p.policy.policies.insert(
            "in".to_string(),
            RoutePolicy {
                name: "in".to_string(),
                body: PolicyBody::RouteMap(vec![odd, Clause::new(20, true)]),
                spans: Vec::new(),
            },
        );
        lab.neighbor_mut(d, x).import_policy = Some("in".to_string());
    }
    let r = lab.run();
    assert!(
        matches!(only_group(&r), Convergence::Converged { .. }),
        "{:?}",
        r.groups[0].convergence
    );
    for d in ["x", "v", "w"] {
        assert_eq!(
            as_path_of(&r, d, SPP_PREFIX),
            Some(vec![65002, 64600]),
            "{d}: {:?}",
            state(&r, d, SPP_PREFIX)
        );
    }
}

#[test]
fn forward_pass_records_per_component_cycle_witness() {
    let mut lab = Lab::default();
    let disagree = spp(&[&[&[1, 2, 0], &[1, 0]], &[&[2, 1, 0], &[2, 0]]]);
    let bad = spp(&[
        &[&[1, 3, 0], &[1, 0]],
        &[&[2, 1, 0], &[2, 0]],
        &[&[3, 2, 0], &[3, 0]],
    ]);
    let mut comp0 = spp_lab(&disagree);
    for p in &mut comp0.input.processes {
        p.device = format!("a_{}", p.device);
        p.options.network_import_check = Some(false);
    }
    for s in &mut comp0.input.sessions {
        s.a.device = format!("a_{}", s.a.device);
        s.b.device = format!("a_{}", s.b.device);
    }
    for s in &mut comp0.input.seeds {
        s.device = format!("a_{}", s.device);
    }
    let mut comp1 = spp_lab(&bad);
    for p in &mut comp1.input.processes {
        p.device = format!("b_{}", p.device);
        p.options.network_import_check = Some(false);
    }
    for s in &mut comp1.input.sessions {
        s.a.device = format!("b_{}", s.a.device);
        s.b.device = format!("b_{}", s.b.device);
    }
    for s in &mut comp1.input.seeds {
        s.device = format!("b_{}", s.device);
    }
    lab.input.processes.extend(comp0.input.processes);
    lab.input.processes.extend(comp1.input.processes);
    lab.input.sessions.extend(comp0.input.sessions);
    lab.input.sessions.extend(comp1.input.sessions);
    lab.input.seeds.extend(comp0.input.seeds);
    lab.input.seeds.extend(comp1.input.seeds);
    let r = lab.run();
    let Convergence::NoConvergence { cycle } = only_group(&r) else {
        panic!("expected NoConvergence: {:?}", r.groups);
    };
    assert!(
        cycle
            .changing
            .keys()
            .all(|&k| r.routes.device(k).unwrap().starts_with("b_")),
        "{:?}",
        cycle.changing.keys().collect::<Vec<_>>()
    );
    assert!(!cycle.changing.is_empty());
}

#[test]
fn non_as_set_aggregate_with_definite_contributor_and_unknown_suppressor_are_handled() {
    use rsim_routing::bgp::Aggregate;
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.router("r2", Platform::Iosxe, 65002, "10.255.0.2");
    lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
    lab.originate("r1", "192.0.2.0/25");
    lab.proc("r1").aggregates.push(Aggregate {
        key: key("192.0.2.0/24"),
        summary_only: true,
        as_set: false,
        spans: Vec::new(),
    });
    let r = lab.run();
    assert!(matches!(
        only_group(&r),
        Convergence::Converged { note: None }
    ));
    assert!(best(&r, "r2", "192.0.2.0/24").is_some());
    assert!(state(&r, "r2", "192.0.2.0/25").is_none());

    let mut lab2 = Lab::default();
    lab2.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab2.router("r2", Platform::Iosxe, 65002, "10.255.0.2");
    lab2.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
    lab2.seed("r1", "198.51.100.1", 64500, "192.0.2.0/25", &[64500], None);
    lab2.seed("r1", "198.51.100.2", 64501, "192.0.2.0/25", &[64501], None);
    lab2.input.seeds[0].path.attributes_collected = false;
    lab2.originate("r1", "192.0.2.128/25");
    lab2.proc("r1").aggregates.push(Aggregate {
        key: key("192.0.2.0/24"),
        summary_only: true,
        as_set: true,
        spans: Vec::new(),
    });
    let r2 = lab2.run();
    assert!(matches!(
        state(&r2, "r2", "192.0.2.128/25"),
        Some(RouteState::Unknown(_))
    ));
    let Some(RouteState::Unknown(missing)) = state(&r2, "r1", "192.0.2.0/25") else {
        panic!("{r2:?}")
    };
    assert_eq!(missing.reason, Reason::ConvergenceNotDetermined);
    assert_eq!(
        missing.details,
        [
            "path attributes not collected: path from 198.51.100.1".into(),
            "selection not known: summary-only aggregate".into()
        ]
        .into()
    );
    lab2.input.seeds[0].path.attributes_collected = true;
    // Resolve the remaining age tie with a longer received AS path.
    lab2.input.seeds[1].path.as_path = rsim_routing::bgp::AsPath::sequence(&[64501, 64502]);
    let restored = lab2.run();
    assert!(
        best(&restored, "r2", "192.0.2.0/24").is_some(),
        "{:?} {:?}",
        restored.groups,
        restored.routes
    );
    for child in ["192.0.2.0/25", "192.0.2.128/25"] {
        assert!(best(&restored, "r1", child).is_some());
        assert_eq!(state(&restored, "r2", child), None);
    }
}

#[test]
fn unknowable_detects_multipath_truncation_with_unknown_router_id() {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.proc("r1").options.maximum_paths_ebgp = Some(2);
    for (addr, asn, rid) in [
        ("192.0.2.1", 64500, Some("10.1.0.1")),
        ("192.0.2.2", 64500, Some("10.1.0.2")),
        ("192.0.2.3", 64500, None),
    ] {
        lab.seed("r1", addr, asn, SPP_PREFIX, &[asn], None);
        lab.input.seeds.last_mut().unwrap().path.peer.router_id = rid.map(v4);
    }
    let r = lab.run();
    assert!(matches!(
        state(&r, "r1", SPP_PREFIX),
        Some(RouteState::Unknown(_))
    ));
    let Some(RouteState::Unknown(cause)) = state(&r, "r1", SPP_PREFIX) else {
        unreachable!()
    };
    assert_eq!(cause.reason, Reason::ConvergenceNotDetermined);
    assert_eq!(
        cause.details,
        ["router id not known: path from 192.0.2.3".into()].into()
    );
    let paths = |lab: &Lab| {
        best(&lab.run(), "r1", SPP_PREFIX)
            .unwrap()
            .multipath()
            .map(|p| p.next_hop.unwrap())
            .collect::<BTreeSet<_>>()
    };
    // Mark the best peer, independently of the unobserved third ID.
    lab.input.observed.push(rsim_routing::bgp::Observed {
        device: "r1".into(),
        vrf: "default".into(),
        key: key(SPP_PREFIX),
        peers: [ip("192.0.2.1")].into(),
        next_hops: [ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3")].into(),
    });
    lab.proc("r1").options.maximum_paths_ebgp = Some(3);
    assert_eq!(
        paths(&lab),
        [ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3")].into()
    );
    lab.proc("r1").options.maximum_paths_ebgp = Some(2);
    lab.input.observed.clear();
    lab.proc("r1").options.compare_routerid = true;
    lab.input.seeds[2].path.peer.router_id = Some(v4("10.1.0.3"));
    assert_eq!(paths(&lab), [ip("192.0.2.1"), ip("192.0.2.2")].into());
}

#[test]
fn graceful_shutdown_order_depends_on_both_losing_paths() {
    use rsim_routing::bgp::{Clause, Community, PolicyBody, RoutePolicy, SetAction};

    for order in permutations(3) {
        let [a, b, c] = [0, 1, 2].map(|i| ["a", "b", "c"][order[i]]);
        // The non-draining path of preference 300 wins either order.
        // At 150 a received 200 can win before lowering its preference.
        for (aware, normal) in [None, Some(false), Some(true)]
            .into_iter()
            .flat_map(|aware| [(aware, 300), (aware, 150)])
        {
            let mut lab = Lab::default();
            lab.router(a, Platform::Nxos, 65001, "192.0.2.1")
                .options
                .graceful_shutdown_aware = aware;
            lab.router(b, Platform::Iosxe, 65002, "192.0.2.2");
            lab.router(c, Platform::Iosxe, 65003, "192.0.2.3");
            lab.peer(a, "192.0.2.1", b, "192.0.2.2");
            lab.peer(a, "192.0.2.1", c, "192.0.2.3");
            lab.seed(a, "192.0.2.4", 65004, SPP_PREFIX, &[65004], None);
            for (addr, lp) in [
                ("192.0.2.2", 200),
                ("192.0.2.3", 100),
                ("192.0.2.4", normal),
            ] {
                let mut clause = Clause::new(10, true);
                clause.sets.push(SetAction::LocalPref(lp));
                if lp == 200 {
                    clause
                        .sets
                        .push(SetAction::CommunityAdd(vec![Community::GRACEFUL_SHUTDOWN]));
                }
                for (name, rule) in [(addr, clause), ("deny", Clause::new(10, false))] {
                    lab.proc(a).policy.policies.insert(
                        name.into(),
                        RoutePolicy {
                            name: name.into(),
                            body: PolicyBody::RouteMap(vec![rule]),
                            spans: Vec::new(),
                        },
                    );
                }
                let peer = lab.neighbor_mut(a, addr);
                peer.import_policy = Some(addr.into());
                peer.export_policy = Some("deny".into());
            }
            for mask in 0..4 {
                let mut case = lab.clone();
                if mask & 1 != 0 {
                    case.originate(b, SPP_PREFIX);
                }
                if mask & 2 != 0 {
                    case.originate(c, SPP_PREFIX);
                }
                for observed in [None, Some("192.0.2.4"), Some("192.0.2.2")] {
                    let mut case = case.clone();
                    if let Some(peer) = observed {
                        case.input.observed.push(rsim_routing::bgp::Observed {
                            device: a.into(),
                            vrf: "default".into(),
                            key: key(SPP_PREFIX),
                            peers: [ip(peer)].into(),
                            next_hops: BTreeSet::new(),
                        });
                    }
                    let r = case.run();
                    let competing = normal == 150 && mask & 1 != 0;
                    if competing && aware != Some(false) {
                        assert!(
                            matches!(only_group(&r), Convergence::Unknown { reason } if reason.to_string().contains("graceful shutdown")),
                            "{order:?} {r:?}"
                        );
                        assert!(matches!(
                            state(&r, a, SPP_PREFIX),
                            Some(RouteState::Unknown(_))
                        ));
                        use rsim_functions::{Route, RouteKind};
                        use rsim_routing::{Candidate, ThroughDefault, install};
                        let installed =
                            rsim_routing::bgp::install_candidates(&r, &case.input.processes);
                        let mut candidates =
                            installed[&(a.to_string(), "default".to_string())].clone();
                        for covering in [false, true] {
                            if covering {
                                candidates.push(Candidate::new(
                                    pfx("0.0.0.0/0"),
                                    1,
                                    Route::new(RouteKind::Null, vec![], vec![]),
                                ));
                            }
                            let fib = install(candidates.clone(), ThroughDefault::DoesNotResolve);
                            let (prefix, group) = fib.lookup(ip("203.0.113.42")).unwrap();
                            assert_eq!(prefix, pfx(SPP_PREFIX));
                            assert!(group.unknown.is_some());
                            if order == [0, 1, 2] && aware.is_none() && observed.is_none() {
                                check_unknown_lookup(fib);
                            }
                        }
                    } else {
                        assert_eq!(
                            best(&r, a, SPP_PREFIX).unwrap().best.next_hop,
                            Some(ip(if competing { "192.0.2.2" } else { "192.0.2.4" }))
                        );
                    }
                }
            }
        }
    }
}

fn check_unknown_lookup(fib: rsim_functions::Fib) {
    use rsim_core::{Attr, Context, FlowState, NetFunction, Outcome, PacketSet, SetArena, SetSpec};
    use rsim_functions::{Meta, RouteLookup};
    let lookup = RouteLookup {
        meta: Meta {
            id: "a/lookup".into(),
            device: "a".into(),
            profile: "test".into(),
            processing_delay_ns: None,
            provenance: vec![],
        },
        tables: [("default".into(), fib)].into(),
        fallback: None,
        local: None,
    };
    let packets = PacketSet::from_spec(
        &SetArena::standalone(),
        &SetSpec {
            dst_ip: Some(vec![pfx("203.0.113.42/32")]),
            ..Default::default()
        },
    );
    let ctx = Context {
        vrf: Attr::Known("default".into()),
        ..Default::default()
    };
    let branches = lookup.apply(&packets, &ctx, &FlowState::default());
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].outcome, Outcome::Unknown);
    assert_eq!(branches[0].packets, packets);
}

fn independent_ties(count: usize) -> BgpResult {
    let mut lab = Lab::default();
    for i in 0..count {
        let device = format!("r{i}");
        lab.router(&device, Platform::Iosxe, 65001, "192.0.2.9")
            .options
            .maximum_paths_ebgp = Some(1);
        for peer in ["192.0.2.1", "192.0.2.5"] {
            lab.seed(&device, peer, 64500, SPP_PREFIX, &[64500], None);
        }
    }
    lab.run()
}

#[test]
fn the_search_event_counts_all_four_combinations_of_two_ties() {
    let r = independent_ties(2);
    let Convergence::MultipleStableOutcomes { outcomes } = only_group(&r) else {
        panic!()
    };
    assert_eq!(outcomes.len(), 4);
    assert!(
        r.events
            .iter()
            .any(|e| matches!(e, Event::Search { outcomes: 4, .. }))
    );
    let pairs = outcomes
        .iter()
        .map(|o| {
            ["r0", "r1"].map(|device| {
                let at = r.routes.at(device, "default", &key(SPP_PREFIX)).unwrap();
                let RouteState::Selected(s) = &o.routes[&at] else {
                    panic!("{device}: {o:?}")
                };
                s.best.next_hop.unwrap()
            })
        })
        .collect::<BTreeSet<_>>();
    let (a, b) = (ip("192.0.2.1"), ip("192.0.2.5"));
    assert_eq!(pairs, [[a, a], [a, b], [b, a], [b, b]].into());
}

#[test]
fn twenty_independent_ties_have_a_million_effects_and_bounded_examples() {
    crate::cases::check!(
        twenty_independent_ties_have_a_million_effects_and_bounded_examples_case,
        the_number_of_stable_outcomes_must_fit_the_counter,
    );
}

fn twenty_independent_ties_have_a_million_effects_and_bounded_examples_case() {
    let r = independent_ties(20);
    assert_eq!(r.groups[0].outcome_count(), Some(1 << 20));
    let Convergence::MultipleStableOutcomes { outcomes } = only_group(&r) else {
        panic!()
    };
    assert!((2..=64).contains(&outcomes.len()));
    assert!(r.events.iter().any(|e| matches!(
        e,
        Event::Search {
            outcomes: 1_048_576,
            ..
        }
    )));
}

fn the_number_of_stable_outcomes_must_fit_the_counter() {
    let r = independent_ties(usize::BITS as usize);
    assert_eq!(r.groups[0].outcome_count(), None);
    assert!(
        matches!(only_group(&r),Convergence::Unknown{reason} if reason.reason==Reason::ResourceLimit && reason.to_string().contains("overflow"))
    );
}

#[test]
fn held_groups_respect_the_requested_budget_and_round_events() {
    use rsim_routing::bgp::{BaseBgp, ComputeOptions, compute_on, compute_with};
    let lab = med_cycle(None);
    let default = ComputeOptions::default();
    let options = [
        default,
        ComputeOptions {
            limit: 1,
            ..default
        },
        ComputeOptions {
            round_events: true,
            ..default
        },
    ];
    for before in options {
        let result = compute_with(&lab.input, &lab.igp, &before, None).unwrap();
        assert_eq!(
            result
                .events
                .iter()
                .any(|e| matches!(e, Event::Round { .. })),
            before.round_events
        );
        if before.limit == 1 {
            assert!(
                matches!(only_group(&result),Convergence::Unknown{reason} if reason.reason==Reason::ConvergenceNotDetermined)
            );
            assert!(
                result.groups[0]
                    .parts
                    .iter()
                    .any(|p| p.method == Method::StepLimit && p.steps == 1)
            );
        } else {
            assert_eq!(result.groups[0].outcome_count(), Some(3));
        }
        let held = BaseBgp {
            input: &lab.input,
            igp: &lab.igp,
            result: &result,
        };
        assert_eq!(compute_on(&lab.input, &lab.igp, &held).unwrap(), lab.run());
        for after in options {
            let fresh = compute_with(&lab.input, &lab.igp, &after, None).unwrap();
            let reused = compute_with(&lab.input, &lab.igp, &after, Some(&held)).unwrap();
            assert_eq!(reused, fresh, "{before:?} to {after:?}");
        }
    }
}

#[test]
fn synchronous_cycle_is_distinct_from_the_two_stable_serial_schedules() {
    crate::cases::check!(
        synchronous_cycle_is_distinct_from_the_two_stable_serial_schedules_case,
        disagree_has_exactly_2_stable_outcomes,
    );
}

fn synchronous_cycle_is_distinct_from_the_two_stable_serial_schedules_case() {
    use rsim_routing::bgp::{BaseBgp, BestPath, compute_on};
    let problem = spp(&[&[&[1, 2, 0], &[1, 0]], &[&[2, 1, 0], &[2, 0]]]);
    let lab = spp_lab(&problem);
    let result = lab.run();
    let group = &result.groups[0];
    assert!(!group.fixed_point);
    // Each node prefers the other node's direct path. Starting with both
    // direct, the first node activated switches and the second stays put.
    let serial = BTreeSet::from([
        vec![Some(vec![0]), Some(vec![1, 2, 0]), Some(vec![2, 0])],
        vec![Some(vec![0]), Some(vec![1, 0]), Some(vec![2, 1, 0])],
    ]);
    let Convergence::MultipleStableOutcomes { outcomes } = &group.convergence else {
        panic!("{group:?}")
    };
    assert_eq!(
        outcomes
            .iter()
            .map(|o| spp_paths(&problem, &result, Some(o)))
            .collect::<BTreeSet<_>>(),
        serial
    );
    // Synchronous steps instead alternate between two direct and two
    // indirect paths. Node zero originates in round one and stays fixed.
    let cycle = group
        .forward_cycles()
        .next()
        .expect("synchronous schedule witness");
    assert_eq!(
        (cycle.first_round, cycle.length, cycle.changing.len()),
        (2, 2, 2)
    );
    for (node, other) in [("n1", 64602), ("n2", 64601)] {
        let at = result.routes.at(node, "default", &key(SPP_PREFIX)).unwrap();
        let paths: Vec<Vec<_>> = cycle.changing[&at]
            .iter()
            .map(|b| {
                let BestPath::Path(p) = b else {
                    panic!("{b:?}")
                };
                p.as_path.flat().iter().map(|a| a.0).collect()
            })
            .collect();
        assert_eq!(paths, [vec![64600], vec![other, 64600]]);
    }
    let limited = compute_with_limit(&lab.input, &lab.igp, 1).unwrap();
    assert!(
        matches!(only_group(&limited),Convergence::Unknown{reason} if reason.reason==Reason::ConvergenceNotDetermined)
    );
    assert_eq!(limited.groups[0].forward_cycles().next(), Some(cycle));
    let base = BaseBgp {
        input: &lab.input,
        igp: &lab.igp,
        result: &result,
    };
    let mut changed = lab.input.clone();
    let mut isolated = changed.processes[0].clone();
    isolated.device = "a".into();
    isolated.neighbors.clear();
    isolated.networks.clear();
    changed.processes.push(isolated);
    let held = compute_on(&changed, &lab.igp, &base).unwrap();
    assert_eq!(
        held,
        rsim_routing::bgp::compute(&changed, &lab.igp).unwrap()
    );
}

#[test]
fn search_keeps_wheel_spokes_independently_of_the_synchronous_schedule() {
    crate::cases::check!(
        search_keeps_wheel_spokes_independently_of_the_synchronous_schedule_case,
        bad_gadget_has_no_convergence_and_its_routes_are_unknown,
        a_unique_solution_with_a_dispute_wheel_converges_with_the_note,
    );
}

fn search_keeps_wheel_spokes_independently_of_the_synchronous_schedule_case() {
    use rsim_routing::bgp::{BaseBgp, compute_on};
    for (problem, expected, stable) in [
        (
            spp(&[&[&[1, 2, 0], &[1, 0]], &[&[2, 1, 0], &[2, 0]]]),
            vec![("n1", "n2"), ("n2", "n1")],
            2,
        ),
        (
            spp(&[
                &[&[1, 3, 0], &[1, 0]],
                &[&[2, 1, 0], &[2, 0]],
                &[&[3, 2, 0], &[3, 0]],
            ]),
            vec![("n1", "n3"), ("n2", "n1"), ("n3", "n2")],
            0,
        ),
        (
            spp(&[
                &[&[1, 0], &[1, 3, 0]],
                &[&[2, 3, 0], &[2, 0], &[2, 1, 0]],
                &[&[3, 2, 1, 0], &[3, 0], &[3, 2, 0]],
            ]),
            vec![("n2", "n3"), ("n3", "n2")],
            1,
        ),
    ] {
        let lab = spp_lab(&problem);
        assert_eq!(spp_stable(&problem).len(), stable);
        let full = lab.run();
        assert_eq!(full.groups[0].outcome_count(), Some(stable));
        let limited = compute_with_limit(&lab.input, &lab.igp, 1).unwrap();
        for r in [&full, &limited] {
            let wheels = r
                .events
                .iter()
                .find_map(|e| match e {
                    Event::Search { wheels, .. } => Some(wheels),
                    _ => None,
                })
                .unwrap();
            assert_eq!(wheels.len(), 1);
            let mut spokes: Vec<_> = wheels[0]
                .iter()
                .map(|w| {
                    (
                        r.routes.device(w.at).unwrap(),
                        r.routes.device(w.through).unwrap(),
                    )
                })
                .collect();
            spokes.sort();
            assert_eq!(spokes, expected);
            if let Convergence::Converged { note: Some(note) } = only_group(r) {
                assert_eq!(note.wheel, wheels[0]);
            }
        }
        let base = BaseBgp {
            input: &lab.input,
            igp: &lab.igp,
            result: &full,
        };
        let mut shifted = lab.clone();
        shifted.router("a", Platform::Iosxe, 64513, "192.0.2.99");
        assert_eq!(
            compute_on(&shifted.input, &shifted.igp, &base).unwrap(),
            shifted.run()
        );
    }
}

#[test]
fn two_external_exits_preserve_selection_and_missing_router_id_evidence() {
    use rsim_routing::bgp::{Clause, Observed, PolicyBody, RoutePolicy, SetAction};
    let mut lab = Lab::default();
    lab.router("a", Platform::Iosxe, 65001, "192.0.2.1");
    lab.router("b", Platform::Iosxe, 65002, "192.0.2.2");
    lab.peer("a", "192.0.2.1", "b", "192.0.2.2");
    lab.seed("a", "192.0.2.10", 65010, SPP_PREFIX, &[65010, 65099], None);
    lab.seed("b", "192.0.2.99", 65099, SPP_PREFIX, &[65099], None);
    let mut prefer = Clause::new(10, true);
    prefer.sets.push(SetAction::LocalPref(200));
    lab.proc("b").policy.policies.insert(
        "prefer-a".into(),
        RoutePolicy {
            name: "prefer-a".into(),
            body: PolicyBody::RouteMap(vec![prefer]),
            spans: vec![],
        },
    );
    lab.neighbor_mut("b", "192.0.2.1").import_policy = Some("prefer-a".into());
    // Either A uses its own exit and B follows it, or B uses its own
    // exit and A keeps the equally long path through B.
    assert_eq!(lab.run().groups[0].outcome_count(), Some(2));
    lab.input.observed.push(Observed {
        device: "a".into(),
        vrf: "default".into(),
        key: key(SPP_PREFIX),
        peers: [ip("192.0.2.10")].into(),
        next_hops: BTreeSet::new(),
    });
    let result = lab.run();
    assert!(
        matches!(only_group(&result), Convergence::Converged { note: Some(n) }
        if n.text.contains("another stable state is possible")),
        "{:?}",
        result.groups
    );
    lab.input.observed.clear();
    lab.proc("a").options.compare_routerid = true;
    lab.input.seeds[0].path.peer.router_id = None;
    let check = |lab: &mut Lab| {
        for _ in 0..2 {
            let result = lab.run();
            assert!(
                matches!(only_group(&result), Convergence::Unknown { reason }
            if reason.reason == Reason::ConvergenceNotDetermined && reason.to_string().contains("router id not known")),
                "{:?}",
                result.groups
            );
            assert_eq!(result.groups[0].outcome_count(), None);
            lab.input.processes.reverse();
            lab.input.seeds.reverse();
        }
    };
    check(&mut lab);
    let independent = spp_lab(&spp(&[&[&[1, 2, 0], &[1, 0]], &[&[2, 1, 0], &[2, 0]]]));
    lab.input.processes.extend(independent.input.processes);
    lab.input.sessions.extend(independent.input.sessions);
    lab.igp.routes.extend(independent.igp.routes);
    check(&mut lab);
    // Eight more independent choices exceed the 64 retained witnesses.
    for i in 0..8 {
        let name = format!("edge{i}");
        lab.router(&name, Platform::Iosxe, 64500, "192.0.2.1");
        for peer in ["192.0.2.2", "192.0.2.3"] {
            lab.seed(&name, peer, 64501, SPP_PREFIX, &[64501], None);
        }
    }
    check(&mut lab);
}

#[test]
fn collected_state_preserves_independent_timing_qualifications() {
    use rsim_routing::bgp::{Observed, converge::OTHER_STATE};
    let wheel = spp(&[
        &[&[1, 0], &[1, 3, 0]],
        &[&[2, 3, 0], &[2, 0], &[2, 1, 0]],
        &[&[3, 2, 1, 0], &[3, 0], &[3, 2, 0]],
    ]);
    assert_eq!(spp_stable(&wheel).len(), 1);
    for (mut lab, timing) in [
        (med_cycle(Some(true)), NOT_CHECKED),
        (spp_lab(&wheel), NOT_SAFE),
    ] {
        lab.router("edge", Platform::Iosxe, 65001, "192.0.2.99");
        for (addr, asn, path) in [
            ("192.0.2.1", 64500, &[64500, 64510][..]),
            ("192.0.2.5", 64500, &[64500, 64511][..]),
            ("192.0.2.9", 64501, &[64501][..]),
        ] {
            lab.seed("edge", addr, asn, SPP_PREFIX, path, None);
        }
        lab.input.observed.push(Observed {
            device: "edge".into(),
            vrf: "default".into(),
            key: key(SPP_PREFIX),
            peers: [ip("192.0.2.9")].into(),
            next_hops: BTreeSet::new(),
        });
        let result = lab.run();
        let Convergence::Converged { note: Some(note) } = only_group(&result) else {
            panic!("{:?}", result.groups)
        };
        let parts = &result.groups[0].parts;
        assert!(parts.iter().any(|p| p.method == Method::CollectedState));
        assert!(parts.iter().any(|p| p.method == Method::CompleteSearch));
        assert_eq!(note.wheel.is_empty(), timing == NOT_CHECKED);
        assert!(note.text.contains(OTHER_STATE), "{note:?}");
        assert!(note.text.contains(timing), "{note:?}");
    }
}

#[test]
fn shared_cycles_and_wheels_match_separate_searches_after_group_renumbering() {
    use rsim_core::SourceSpan;
    use rsim_routing::bgp::{BaseBgp, ComputeOptions, PrefixList, PrefixListEntry, compute_with};

    for (count, instance) in [
        (
            0,
            spp(&[
                &[&[1, 3, 0], &[1, 0]],
                &[&[2, 1, 0], &[2, 0]],
                &[&[3, 2, 0], &[3, 0]],
            ]),
        ),
        (
            1,
            spp(&[
                &[&[1, 0], &[1, 3, 0]],
                &[&[2, 3, 0], &[2, 0], &[2, 1, 0]],
                &[&[3, 2, 1, 0], &[3, 0], &[3, 2, 0]],
            ]),
        ),
        (2, spp(&[&[&[1, 2, 0], &[1, 0]], &[&[2, 1, 0], &[2, 0]]])),
    ] {
        assert_eq!(spp_stable(&instance).len(), count);
        let mut lab = spp_lab(&instance);
        let options = ComputeOptions {
            round_events: true,
            ..Default::default()
        };
        let prior = lab.run_with_rounds();
        let original = lab.input.clone();
        let igp = lab.igp.clone();
        let base = BaseBgp {
            input: &original,
            igp: &igp,
            result: &prior,
        };
        for prefix in [
            "0.0.0.0/0",
            "198.51.100.128/25",
            "192.0.2.128/25",
            "203.0.113.128/25",
        ] {
            assert_ne!(prefix, SPP_PREFIX);
            lab.originate("n0", prefix);
        }
        let origin = lab.proc("n0");
        for (i, network) in origin.networks.iter_mut().enumerate().skip(1) {
            network.spans.push(SourceSpan::line("origins", i as u32));
        }
        let origin_networks = origin.networks.clone();
        let shared = lab.run_with_rounds();
        let held = compute_with(&lab.input, &lab.igp, &options, Some(&base)).unwrap();
        assert_eq!(held, shared);
        // Each unused exact matcher splits one prefix into its own class
        // without changing any import or export policy.
        let mut separate = lab.input.clone();
        let origin = separate
            .processes
            .iter_mut()
            .find(|p| p.device == "n0")
            .unwrap();
        for (i, network) in origin.networks.iter().enumerate() {
            origin.policy.prefix_lists.insert(
                format!("split-{i}"),
                PrefixList::new(vec![PrefixListEntry::new(
                    1,
                    true,
                    network.key.prefix,
                    None,
                    None,
                    None,
                )]),
            );
        }
        let reference = compute_with(&separate, &lab.igp, &options, None).unwrap();
        assert_eq!(reference.groups.len(), 5);
        assert_eq!(shared, reference);
        let mut remapped = 0;
        for net in &origin_networks {
            let at = shared.routes.at("n0", "default", &net.key).unwrap();
            let row = shared.routes.get(at).unwrap();
            remapped += usize::from(matches!(row, std::borrow::Cow::Owned(_)));
            assert!(matches!(
                reference.routes.get(at),
                Some(std::borrow::Cow::Borrowed(_))
            ));
            match row.as_ref() {
                RouteState::Selected(s) => assert_eq!(s.best.spans, net.spans),
                RouteState::Unknown(u) if count == 0 => assert_eq!(u.reason, Reason::NoConvergence),
                _ => panic!("{row:?}"),
            }
        }
        assert!(remapped > 0);
        for group in &shared.groups {
            match (&group.convergence, count) {
                (Convergence::NoConvergence { cycle }, 0) => assert!(!cycle.changing.is_empty()),
                (Convergence::Converged { note: Some(note) }, 1) => assert!(!note.wheel.is_empty()),
                (Convergence::MultipleStableOutcomes { outcomes }, 2) => {
                    assert_eq!(outcomes.len(), 2)
                }
                _ => panic!("{group:?}"),
            }
        }
    }
}

#[test]
fn an_unknown_route_with_ibgp_paths_only_leaves_a_known_ospf_route() {
    use rsim_functions::{Route, RouteKind, RouteProtocol};
    use rsim_routing::{Candidate, install};
    let case = med_cycle(None);
    let result = case.run();
    let installed = rsim_routing::bgp::install_candidates(&result, &case.input.processes);
    let mut candidates = installed[&("r1".to_string(), "default".to_string())].clone();
    assert_eq!(candidates[0].distance, 200);
    let ospf = RouteKind::Learned(RouteProtocol::Ospf);
    let via = rsim_functions::RouteNextHop {
        interface: rsim_core::InterfaceId::new("eth1"),
        gateway: Some(ip("192.0.2.1")),
        next: rsim_core::FunctionId::new("r1/eth1"),
    };
    let bgp_only = install(candidates.clone(), false);
    assert!(
        bgp_only
            .lookup(ip("203.0.113.42"))
            .unwrap()
            .1
            .unknown
            .is_some()
    );
    candidates.push(Candidate::new(
        pfx(SPP_PREFIX),
        110,
        Route::new(ospf, vec![via.clone()], vec![]),
    ));
    let fib = install(candidates, false);
    let (prefix, group) = fib.lookup(ip("203.0.113.42")).unwrap();
    assert_eq!(prefix, pfx(SPP_PREFIX));
    assert!(group.unknown.is_none());
    // Forwarding groups are shared across protocols. The prefix entry
    // retains the actual route source.
    let route = fib.get(&prefix).unwrap();
    assert_eq!(route.kind, ospf);
    assert!(route.unknown_reason().is_none());
    assert_eq!(route.next_hops(), [via]);
}

#[test]
fn generated_router_orders_include_a_dispute_wheel_and_an_unsolvable_instance() {
    // Relabel each witness independently of the random sample. The
    // stable-assignment enumerator remains the oracle for each order.
    let wheel = spp(&[
        &[&[1, 0], &[1, 3, 0]],
        &[&[2, 3, 0], &[2, 0], &[2, 1, 0]],
        &[&[3, 2, 1, 0], &[3, 0], &[3, 2, 0]],
    ]);
    let unsolvable = spp(&[
        &[&[1, 3, 0], &[1, 0]],
        &[&[2, 1, 0], &[2, 0]],
        &[&[3, 2, 0], &[3, 0]],
    ]);
    for a in 1..=3 {
        for b in 1..=3 {
            if a == b {
                continue;
            }
            let ids = [0, a, b, 6 - a - b];
            for (original, count) in [(&wheel, 1), (&unsolvable, 0)] {
                let mut perm = vec![vec![]; 4];
                for (u, paths) in original.perm.iter().enumerate() {
                    perm[ids[u]] = paths
                        .iter()
                        .map(|p| p.iter().map(|v| ids[*v]).collect())
                        .collect();
                }
                let s = Spp { perm };
                let expected = spp_stable(&s);
                assert_eq!(expected.len(), count);
                let result = spp_lab(&s).run();
                match only_group(&result) {
                    Convergence::Converged { note: Some(note) } if count == 1 => {
                        assert!(!note.wheel.is_empty());
                        assert_eq!(spp_paths(&s, &result, None), expected[0]);
                    }
                    Convergence::NoConvergence { cycle } if count == 0 => {
                        assert!(cycle.length >= 2 && !cycle.changing.is_empty())
                    }
                    other => panic!("router order {ids:?}: {other:?}"),
                }
            }
        }
    }
}
