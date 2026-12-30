//! The functions that a twin builder shares with a held twin, and the
//! functions that declare each dependency.

use std::collections::BTreeSet;

use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_topologies::*;

/// The verdict and the steps of each branch of an answer.
fn view(a: &Answer) -> String {
    let mut s = String::new();
    for b in a.branches() {
        s.push_str(&format!("{:?} {:?}\n", b.verdict, b.packets.witness()));
        for st in &b.steps {
            s.push_str(&format!(
                "  {} {:?} {:?} {:?}\n",
                st.function,
                st.outcome,
                st.reason,
                st.output.witness()
            ));
        }
    }
    s
}

fn answer(t: &Twin) -> String {
    let h = udp("172.31.10.20", 40000, "10.20.0.53", 53);
    view(&Executor::new(t).run(&Query::path(t, &h)).unwrap())
}

#[test]
fn a_builder_takes_the_equal_functions_of_a_held_twin() {
    let base = mini_enterprise(MiniOpts::default()).build().unwrap();
    let mut same = mini_enterprise(MiniOpts::default());
    same.share(base.shared_functions());
    let same = same.build().unwrap();
    assert_eq!(same.not_shared_with(&base), []);
    assert_eq!(answer(&same), answer(&base));

    let opts = || MiniOpts {
        unhandled_policy_rule: true,
        ..MiniOpts::default()
    };
    let plain = mini_enterprise(opts()).build().unwrap();
    assert_eq!(
        plain.not_shared_with(&base).len(),
        plain.function_count(),
        "a builder with no held twin shares no function"
    );
    let mut changed = mini_enterprise(opts());
    changed.share(base.shared_functions());
    let changed = changed.build().unwrap();
    let new = changed.not_shared_with(&base);
    assert!(
        !new.is_empty() && new.len() < changed.function_count(),
        "{new:?}"
    );
    for id in &new {
        let now = changed.function(id).expect("a function of the twin");
        assert!(
            base.function(id)
                .is_none_or(|held| !held.same(now.as_ref())),
            "{id}"
        );
    }
    assert_eq!(answer(&changed), answer(&plain));
}

#[test]
fn the_readers_of_a_dependency_are_the_functions_that_declare_it() {
    let t = mini_enterprise(MiniOpts::default()).build().unwrap();
    let readers = t.readers();
    assert!(!readers.is_empty());
    for (dependency, ids) in &readers {
        for id in ids {
            let f = t.function(id).expect("a function of the twin");
            assert!(f.reads().contains(dependency), "{id} {dependency:?}");
        }
    }
    let listed: BTreeSet<_> = readers.values().flatten().collect();
    let declared = t.functions().filter(|f| !f.reads().is_empty()).count();
    assert_eq!(listed.len(), declared);
}

#[test]
fn shared_predicates_keep_arenas_local_and_invalidate_on_a_changed_rule() {
    use super::determinism::normalized;
    use rsim_engine::{ExecOptions, Sweep};
    use std::sync::Arc;
    let build = |held: &Twin, opts| {
        let mut b = mini_enterprise(opts);
        b.share_twin(held);
        b.build().unwrap()
    };
    let base = mini_enterprise(MiniOpts::default()).build().unwrap();
    let same = build(
        &base,
        MiniOpts {
            reverse_insertion: true,
            ..Default::default()
        },
    );
    assert!(Arc::ptr_eq(same.set_base(), base.set_base()));
    let changed = build(
        &base,
        MiniOpts {
            unhandled_policy_rule: true,
            ..Default::default()
        },
    );
    assert!(!Arc::ptr_eq(changed.set_base(), base.set_base()));
    // Change a predicate and a vendor default independently. Each
    // producer must invalidate the base, even at the same function ID.
    for predicate in [true, false] {
        let vary = |held: bool| {
            use rsim_functions::{DestinationNat, FirewallPolicy, NatAction, Rule, RuleAction};
            let mut builder = mini_enterprise(MiniOpts::default());
            if held {
                builder.share_twin(&base);
            }
            builder.replace(|f| {
                let any: &dyn std::any::Any = f;
                if predicate {
                    let mut nat = any.downcast_ref::<DestinationNat>()?.clone();
                    let dns = rsim_core::Match::any().with_dst_port(rsim_core::PortCond::one(53));
                    nat.rules.push(Rule::new(
                        "dns",
                        rsim_core::RulePredicate::exact(dns),
                        NatAction::Deny,
                    ));
                    return Some(Arc::new(nat));
                }
                let mut policy = any.downcast_ref::<FirewallPolicy>()?.clone();
                policy.default = match policy.default {
                    RuleAction::Deny => RuleAction::Permit,
                    RuleAction::Permit => RuleAction::Deny,
                };
                Some(Arc::new(policy))
            });
            builder.build().unwrap()
        };
        let held = vary(true);
        assert!(!Arc::ptr_eq(held.set_base(), base.set_base()));
        assert_eq!(answer(&held), answer(&vary(false)));
        if predicate {
            assert_ne!(answer(&held), answer(&base));
        }
    }
    let restored = build(&changed, MiniOpts::default());
    assert!(!Arc::ptr_eq(restored.set_base(), changed.set_base()));
    let h = udp("172.31.10.20", 40000, "10.20.0.53", 53);
    for sweep in [
        Sweep::Off,
        Sweep::EachStep { reuse: true },
        Sweep::EachStep { reuse: false },
    ] {
        for node_budget in [None, Some(1)] {
            let run = |t: &Twin| {
                let options = ExecOptions {
                    sweep,
                    node_budget,
                    max_runs: 1,
                    ..Default::default()
                };
                Executor::with_options(t, options)
                    .run(&Query::path(t, &h))
                    .unwrap()
            };
            let (a, b) = std::thread::scope(|s| {
                let first = s.spawn(|| run(&base));
                let second = run(&same);
                (first.join().unwrap(), second)
            });
            assert!(!Arc::ptr_eq(a.input.arena(), b.input.arena()));
            let arena = base.arena(None);
            assert_eq!(normalized(&a, &arena), normalized(&b, &arena));
            assert_eq!(normalized(&a, &arena), normalized(&run(&restored), &arena));
        }
    }
    let previous = Arc::downgrade(base.set_base());
    let mut pending = mini_enterprise(MiniOpts::default());
    pending.share_twin(&base);
    drop(base);
    assert_eq!(answer(&same), answer(&restored));
    drop(same);
    assert!(previous.upgrade().is_none());
    assert_eq!(answer(&pending.build().unwrap()), answer(&restored));
}

#[test]
fn a_long_path_reuses_unchanged_summary_partitions() {
    use rsim_engine::{
        RunBody,
        answer::{aggregate, shared_summaries},
    };
    use std::sync::Arc;
    let twin = mini_enterprise(MiniOpts::default()).build().unwrap();
    let a = Executor::new(&twin)
        .run(&Query::path(
            &twin,
            &udp("172.31.10.20", 40000, "10.20.0.53", 53),
        ))
        .unwrap();
    let RunBody::Walked(nodes) = &a.runs[0].body else {
        panic!()
    };
    let shared = shared_summaries(nodes, None).unwrap();
    let mut count = 0;
    for (i, node) in nodes.iter().enumerate() {
        if let [edge] = node.edges.as_slice()
            && let Some(n) = edge.next
            && edge.step.alternative.is_none()
            && edge.step.flood_copy.is_none()
        {
            assert!(Arc::ptr_eq(
                shared[i].as_ref().unwrap(),
                shared[n].as_ref().unwrap()
            ));
            count += 1;
        }
    }
    assert!(count >= 10);
    assert_eq!(
        aggregate(nodes).unwrap().as_slice(),
        shared[0].as_deref().unwrap()
    );
}
