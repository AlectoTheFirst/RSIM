//! Every isolated edge has two equal external choices and advertises to
//! nobody. The installed gateway set is therefore the complete effect.
use crate::bgp_common::*;
use rsim_routing::Platform;
use rsim_routing::bgp::{BaseBgp, Convergence, Event, RouteState, compute_on, install_candidates};
use std::collections::BTreeSet;

const P: &str = "203.0.113.0/24";

fn edges(count: usize, equal: usize) -> Lab {
    let mut lab = Lab::default();
    for index in 0..count {
        let name = format!("edge{index:02}");
        let edge = lab.router(&name, Platform::Iosxe, 64500, "192.0.2.1");
        edge.options.maximum_paths_ebgp = Some(if index < equal { 2 } else { 1 });
        for peer in ["192.0.2.2", "192.0.2.3"] {
            lab.seed(&name, peer, 64501, P, &[64501], None);
        }
    }
    lab
}

#[test]
fn the_product_counts_installed_choices_only_after_local_effects_collapse() {
    let both = BTreeSet::from([ip("192.0.2.2"), ip("192.0.2.3")]);
    for n in [2, 20] {
        let base = edges(n, 0);
        let before = base.run();
        let held = BaseBgp {
            input: &base.input,
            igp: &base.igp,
            result: &before,
        };
        for equal in (0..=n).filter(|k| n - k <= 7 || *k == 0) {
            let mut lab = edges(n, equal);
            lab.input.seeds.reverse();
            lab.input.processes.reverse();
            let result = lab.run();
            assert_eq!(compute_on(&lab.input, &lab.igp, &held).unwrap(), result);
            let group = &result.groups[0];
            let expected = 1usize << (n - equal);
            assert_eq!(group.parts.len(), n);
            assert_eq!(
                group.parts.iter().filter(|part| part.outcomes == 1).count(),
                equal
            );
            assert_eq!(
                group.parts.iter().filter(|part| part.outcomes == 2).count(),
                n - equal
            );
            assert_eq!(group.outcome_count(), Some(expected));
            assert!(
                result
                    .events
                    .iter()
                    .any(|e| matches!(e, Event::Search{outcomes,..} if *outcomes==expected))
            );
            if equal == n {
                assert!(matches!(group.convergence, Convergence::Converged { .. }));
                let installed = install_candidates(&result, &lab.input.processes);
                assert_eq!(installed.len(), n);
                for i in 0..n {
                    let candidates = &installed[&(format!("edge{i:02}"), "default".into())];
                    assert_eq!(candidates.len(), 1);
                    assert_eq!(candidates[0].prefix, pfx(P));
                    assert_eq!(candidates[0].gateways.len(), 2);
                    assert_eq!(
                        candidates[0]
                            .gateways
                            .iter()
                            .copied()
                            .collect::<BTreeSet<_>>(),
                        both
                    );
                }
                continue;
            }
            let Convergence::MultipleStableOutcomes { outcomes } = &group.convergence else {
                panic!("{group:?}")
            };
            if expected <= 64 {
                assert_eq!(outcomes.len(), expected);
            } else {
                assert!((2..=64).contains(&outcomes.len()));
            }
            let mut witnessed = BTreeSet::new();
            for outcome in outcomes {
                assert_eq!(outcome.routes.len(), n);
                for i in 0..n {
                    let at = result
                        .routes
                        .at(&format!("edge{i:02}"), "default", &key(P))
                        .unwrap();
                    assert!(outcome.routes.contains_key(&at));
                }
                let mut vector = Vec::new();
                for (&at, state) in &outcome.routes {
                    let owner = result.routes.resolve(at).unwrap();
                    assert_eq!(owner.key(), key(P));
                    let index: usize = owner
                        .device()
                        .strip_prefix("edge")
                        .unwrap()
                        .parse()
                        .unwrap();
                    let RouteState::Selected(choice) = state else {
                        panic!("{state:?}")
                    };
                    let hops: BTreeSet<_> =
                        choice.multipath().map(|p| p.next_hop.unwrap()).collect();
                    if index < equal {
                        assert_eq!(hops, both);
                    } else {
                        assert!(hops.is_subset(&both));
                        assert_eq!(hops.len(), 1);
                    }
                    vector.push(hops);
                }
                assert!(witnessed.insert(vector));
            }
        }
    }
}
