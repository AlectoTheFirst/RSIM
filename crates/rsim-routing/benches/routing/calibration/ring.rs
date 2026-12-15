//! Each speaker has an external path. It prefers the successor's direct
//! path and rejects longer paths and all paths from the predecessor.
//! Neighbours must therefore alternate direct and indirect exits. An odd
//! ring has no stable assignment and an even ring has two.

use std::collections::BTreeSet;

use rsim_routing::bgp::{
    AsPath, AsPathLine, AsPathList, Asn, BgpInput, Clause, ComputeOptions, Convergence, Family,
    MatchTerm, Method, PolicyBody, RouteKey, RoutePolicy, RouteState, Session, SetAction,
    compute_with,
};

use super::{Connected, edge, measure, neighbor, out, seed, v4};
use crate::end;

fn asn(i: u8) -> u32 {
    64600 + u32::from(i)
}

fn ring(size: u8, key: RouteKey) -> BgpInput {
    let mut input = BgpInput::default();
    for i in 1..=size {
        let next = i % size + 1;
        let prev = if i == 1 { size } else { i - 1 };
        let mut p = edge(i, 1);
        p.asn = Asn(asn(i));
        input.seeds.push(seed(&p.device, key, 1));
        p.policy.as_path_lists.insert(
            "direct".into(),
            AsPathList::new(vec![AsPathLine::regex(
                1,
                true,
                &format!("^{} 64500$", asn(next)),
            )]),
        );
        let mut clause = Clause::new(1, true);
        clause
            .matches
            .push(MatchTerm::AsPathList(vec!["direct".into()]));
        clause.sets.push(SetAction::LocalPref(300));
        for (peer, id, local_port, name, clauses) in [
            (next, i, 1, "successor", vec![clause]),
            (prev, prev, 2, "predecessor", vec![Clause::new(1, false)]),
        ] {
            p.policy.policies.insert(
                name.into(),
                RoutePolicy {
                    name: name.into(),
                    body: PolicyBody::RouteMap(clauses),
                    spans: vec![],
                },
            );
            let local = v4(10, 1, id, local_port);
            let far = v4(10, 1, id, 3 - local_port);
            let mut n = neighbor(far, asn(peer), local, Family::Ipv4Unicast);
            n.import_policy = Some(name.into());
            p.neighbors.insert(far.into(), n);
            if peer == next {
                input.sessions.push(Session {
                    a: end(&p.device, "default", far),
                    b: end(&format!("edge-{peer}"), "default", local),
                });
            }
        }
        input.processes.push(p);
    }
    let control = edge(0, 1);
    input.seeds.push(seed(&control.device, key, 1));
    input.processes.push(control);
    input
}

pub(super) fn run() {
    let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
    for size in [3u8, 4, 9, 10, 19, 20, 39, 40] {
        let input = ring(size, key);
        for limit in [1, 2048] {
            let label = format!("case=ring size={size} limit={limit}");
            let options = ComputeOptions {
                limit,
                round_events: false,
            };
            let result = measure(&label, || {
                compute_with(&input, &Connected, &options, None).unwrap()
            });
            assert!(
                matches!(result.routes.route("edge-0","default",&key).as_deref(),
                Some(RouteState::Selected(s)) if s.best.next_hop==Some(v4(192,0,2,1).into()))
            );
            assert_eq!(result.groups.len(), 1);
            let g = &result.groups[0];
            assert!(g.parts.iter().all(|p| p.steps <= limit));
            match &g.convergence {
                Convergence::NoConvergence { cycle } => {
                    assert_eq!(size % 2, 1);
                    assert_eq!(g.outcome_count(), Some(0));
                    assert!(cycle.length >= 2);
                    out(format!("{label} effects=0 period={}", cycle.length));
                }
                Convergence::MultipleStableOutcomes { outcomes } => {
                    assert_eq!(size % 2, 0);
                    assert_eq!(g.outcome_count(), Some(2));
                    let mut patterns = BTreeSet::new();
                    for o in outcomes {
                        let mut direct = Vec::new();
                        for i in 1..=size {
                            let at = result
                                .routes
                                .at(&format!("edge-{i}"), "default", &key)
                                .unwrap();
                            let RouteState::Selected(s) = &o.routes[&at] else {
                                panic!("no selection at {i}")
                            };
                            let own = s.best.as_path == AsPath::sequence(&[64500]);
                            if !own {
                                assert_eq!(
                                    s.best.as_path,
                                    AsPath::sequence(&[asn(i % size + 1), 64500])
                                );
                            }
                            direct.push(own);
                        }
                        assert!(direct.windows(2).all(|p| p[0] != p[1]));
                        assert_ne!(direct.first(), direct.last());
                        patterns.insert(direct);
                    }
                    assert_eq!(patterns.len(), 2);
                    out(format!("{label} effects=2"));
                }
                Convergence::Unknown { reason } => {
                    assert_eq!(g.outcome_count(), None);
                    assert!(
                        g.parts
                            .iter()
                            .any(|p| matches!(p.method, Method::ResourceLimit | Method::StepLimit))
                    );
                    out(format!("{label} cause={reason}"));
                }
                other => panic!("{label} unexpected result {other:?}"),
            }
        }
    }
}
