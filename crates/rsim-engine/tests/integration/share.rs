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
