//! The functions that a twin builder shares with a held twin, and the
//! functions that declare each dependency.

use std::collections::BTreeSet;

use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_topologies::*;

use super::determinism::normalized;
use rsim_core::{Header, ReasonCode, Verdict};
fn query(t: &Twin, h: &Header) -> Answer {
    Executor::new(t).run(&Query::path(t, h)).unwrap()
}

fn compare(a: &Twin, b: &Twin, h: &Header) -> Answer {
    let arena = a.arena(None);
    let result = query(a, h);
    assert_eq!(
        normalized(&result, &arena),
        normalized(&query(b, h), &arena)
    );
    result
}

fn dns() -> Header {
    udp("172.31.10.20", 40000, "10.20.0.53", 53)
}

#[test]
fn a_builder_takes_the_equal_functions_of_a_held_twin() {
    let base = mini_enterprise(MiniOpts::default()).build().unwrap();
    let mut same = mini_enterprise(MiniOpts::default());
    same.share(base.shared_functions());
    let same = same.build().unwrap();
    assert_eq!(same.not_shared_with(&base), []);
    compare(&same, &base, &dns());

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
    assert_eq!(new, [fid("fra01-fgt-01/policy")]);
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
    let known = compare(&changed, &plain, &dns());
    assert!(matches!(known.verdict(), Some(Verdict::Deliver(_))));
    let web = tcp("172.31.10.20", 40000, "10.20.0.53", 80);
    let old = compare(&base, &same, &web);
    let updated = compare(&changed, &plain, &web);
    assert!(matches!(old.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::Denied));
    assert!(
        matches!(updated.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::UnhandledStanza)
    );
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
    let pairs: Vec<_> = readers
        .iter()
        .flat_map(|(d, ids)| ids.iter().map(move |id| (d.clone(), id.clone())))
        .collect();
    let listed: BTreeSet<_> = pairs.iter().cloned().collect();
    assert_eq!(listed.len(), pairs.len());
    let declared: BTreeSet<_> = t
        .functions()
        .flat_map(|f| f.reads().into_iter().map(move |d| (d, f.id().clone())))
        .collect();
    assert_eq!(listed, declared);
}

#[test]
fn shared_predicates_keep_arenas_local_and_invalidate_on_a_changed_rule() {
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
        let fresh = vary(false);
        let result = compare(&held, &fresh, &dns());
        if predicate {
            assert!(matches!(
                query(&base, &dns()).verdict(),
                Some(Verdict::Deliver(_))
            ));
            assert!(
                matches!(result.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::Denied)
            );
        } else {
            // A guest-to-guest packet misses all explicit zone policies.
            let h = udp("172.31.10.20", 40000, "172.31.10.20", 5353);
            let default = query(&base, &h);
            assert!(
                matches!(default.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::Denied && r.detail.contains("default action"))
            );
            let changed = compare(&held, &fresh, &h);
            assert!(
                matches!(changed.verdict(), Some(Verdict::Deliver(_))),
                "{:?}",
                changed.summary
            );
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
    compare(&same, &restored, &dns());
    drop(same);
    assert!(previous.upgrade().is_none());
    compare(&pending.build().unwrap(), &restored, &dns());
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
