//! Heap above two completed executions. Use equal, independently built
//! twins to exercise the content comparison even when the answer is empty.
#![allow(unsafe_code)]
use rsim_cli::{args, diff, model, service::Request};
use serde_json::json;
use std::sync::atomic::Ordering;

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

fn main() {
    run::report("compare", true, false);
    let mut left = model::load("leaf-spine").unwrap();
    let mut right = model::load("leaf-spine").unwrap();
    let fields = json!({
        "topology":"fan-stages","ingress":"r1/eth0","network.transport":"tcp","reply":true,
        "source.ip":"192.0.2.1","source.port":40000,"destination.ip":"198.51.100.1","destination.port":80
    });
    let args = args::query(fields.as_object().unwrap(), &[]).unwrap();
    for stages in [5, 8, 10, 12] {
        left.twin = rsim_topologies::fan_stages(stages, 2).build().unwrap();
        right.twin = rsim_topologies::fan_stages(stages, 2).build().unwrap();
        let a = Request::Path(&args).execute(&left).unwrap();
        let b = Request::Path(&args).execute(&right).unwrap();
        let id = &left.identity;
        if stages == 5 {
            let original = a.full().unwrap();
            let mut changed = b.full().unwrap();
            let rsim_contract::json::FullResult::Path(path) = &mut changed else {
                unreachable!()
            };
            let branch = &mut path.answer.branches[7];
            let end = branch.steps.last_mut().unwrap();
            assert_eq!(end.function, "s5");
            for target in [
                &mut branch.verdict.destination,
                &mut end.outcome.destination,
            ] {
                assert_eq!(
                    target
                        .as_mut()
                        .unwrap()
                        .endpoint
                        .replace("other".into())
                        .as_deref(),
                    Some("host")
                );
            }
            let compact = rsim_cli::json::compact(changed.clone()).unwrap();
            let direct = a.compact().unwrap();
            for (x, y, cx, cy, old, new) in [
                (&original, &changed, &direct, &compact, "host", "other"),
                (&changed, &original, &compact, &direct, "other", "host"),
            ] {
                let full = diff::query("fan", "q", id, id, x.answer(), y.answer());
                let short = diff::compact_query("fan", "q", id, id, cx, cy).unwrap();
                assert_eq!(
                    serde_json::to_value(&full).unwrap(),
                    serde_json::to_value(&short).unwrap()
                );
                assert_eq!(full.diff.branches.len(), 1);
                let change = &full.diff.branches[0];
                assert_eq!(change.first_step, Some(10));
                for (side, endpoint) in [
                    (change.before.as_ref().unwrap(), old),
                    (&change.branch, new),
                ] {
                    assert_eq!(side.index, 7);
                    assert_eq!(
                        side.verdict
                            .destination
                            .as_ref()
                            .unwrap()
                            .endpoint
                            .as_deref(),
                        Some(endpoint)
                    );
                }
            }
        }
        let base = capped::reset_peak();
        let expected = {
            let x = a.full().unwrap();
            let y = b.full().unwrap();
            let result = diff::query("fan", "q", id, id, x.answer(), y.answer());
            assert!(result.diff.branches.is_empty());
            serde_json::to_vec(&result).unwrap()
        };
        let expanded = capped::PEAK.load(Ordering::Relaxed) - base;
        let base = capped::reset_peak();
        let x = a.compact().unwrap();
        let y = b.compact().unwrap();
        let held = capped::LIVE.load(Ordering::Relaxed) - base;
        let diff_base = capped::reset_peak();
        let result = diff::compact_query("fan", "q", id, id, &x, &y).unwrap();
        assert_eq!(serde_json::to_vec(&result).unwrap(), expected);
        let work = capped::PEAK.load(Ordering::Relaxed) - diff_base;
        let same = diff::compact_query("fan", "q", id, id, &x, &x).unwrap();
        assert_eq!(serde_json::to_vec(&same).unwrap(), expected);
        println!(
            "stages={stages} expanded_render_and_diff_peak={expanded} compact_held={held} compact_diff_peak={work} dictionary_steps={} path_steps={}",
            x.trace.steps.len(),
            x.trace.branches.iter().map(Vec::len).sum::<usize>()
        );
    }
}
