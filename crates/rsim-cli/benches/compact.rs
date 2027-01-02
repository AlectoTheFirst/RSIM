//! Compare compact rendering on the same execution with and without a
//! full intermediate result. Set RSIM_COMPACT_COUNT=1 for heap accounting.

#![allow(unsafe_code)]

use std::hint::black_box;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_cli::{args, json, model, service::Request};
use rsim_core::Verdict;
use serde_json::json;

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

fn check_binary_fan(result: &rsim_contract::json::CompactTraceOut) {
    use std::collections::BTreeSet;
    let expected = (0..32)
        .map(|mask| {
            let mut path = vec!["s0".to_string()];
            for i in 0..5 {
                path.push(format!("p{i}-{}", (mask >> i) & 1));
                path.push(format!("s{}", i + 1));
            }
            path
        })
        .collect::<BTreeSet<_>>();
    let forward = result.result.answer();
    assert_eq!(forward.replies.len(), 32);
    let mut ids = result.trace.branches.iter();
    for (leg, answer) in std::iter::once(forward)
        .chain(forward.replies.iter().enumerate().map(|(i, r)| {
            assert_eq!(r.forward_branch, i);
            assert!(r.ran);
            r.answer.as_ref().unwrap()
        }))
        .enumerate()
    {
        assert_eq!(answer.branches.len(), 32);
        let mut paths = BTreeSet::new();
        for (i, b) in answer.branches.iter().enumerate() {
            assert_eq!(b.index, i);
            let steps = ids.next().unwrap();
            let end = &result.trace.steps[*steps.last().unwrap()];
            for dest in [&b.verdict.destination, &end.outcome.destination] {
                assert_eq!(dest.as_ref().unwrap().endpoint.as_deref(), Some("host"));
            }
            assert!(
                paths.insert(
                    steps
                        .iter()
                        .map(|&id| result.trace.steps[id].function.clone())
                        .collect::<Vec<_>>()
                )
            );
        }
        assert_eq!(paths, expected, "leg {leg}");
    }
    assert!(ids.next().is_none());
}

fn main() {
    let counted = std::env::var("RSIM_COMPACT_COUNT").as_deref() == Ok("1");
    capped::COUNT.store(counted, Ordering::Relaxed);
    run::report("compact", counted, false);
    let mut model = model::load("leaf-spine").unwrap();
    model.identity.id = "builtin.fan-stages".into();
    model.identity.base = model.identity.id.clone();
    let fields = json!({
        "topology": "fan-stages", "ingress": "r1/eth0", "network.transport": "tcp", "reply": true,
        "source.ip": "192.0.2.1", "source.port": 40000, "destination.ip": "198.51.100.1", "destination.port": 80
    });
    let query = args::query(fields.as_object().unwrap(), &[]).unwrap();
    for stages in [5, 8, 10, 12] {
        model.twin = rsim_topologies::fan_stages(stages, 2).build().unwrap();
        let execution = Request::Path(&query).execute(&model).unwrap();
        let answer = &execution.answer;
        assert_eq!(answer.replies.len(), 1);
        for leg in [answer, answer.reply_of(0).expect("shared reply")] {
            assert_eq!(leg.checked_branch_count(), Some(1 << stages));
            assert!(matches!(leg.verdict(), Some(Verdict::Deliver(_))));
        }
        let render = |direct| {
            if direct {
                execution.compact().unwrap()
            } else {
                json::compact(execution.full().unwrap()).unwrap()
            }
        };
        let expected = serde_json::to_vec(&render(false)).unwrap();
        assert!(expected == serde_json::to_vec(&render(true)).unwrap());
        let bytes = expected.len();
        if stages == 5 {
            for direct in [true, false] {
                check_binary_fan(&render(direct));
            }
        }
        for sample in 0..if counted { 2 } else { 6 } {
            for direct in [sample % 2 == 0, sample % 2 != 0] {
                let before = capped::reset_peak();
                let start = Instant::now();
                let result = black_box(render(direct));
                let rendered = start.elapsed();
                let wire = black_box(serde_json::to_vec(&result).unwrap());
                let total = start.elapsed();
                let peak = capped::PEAK.load(Ordering::Relaxed) - before;
                assert!(
                    wire == expected,
                    "wire mismatch at {stages} stages, direct={direct}, sample={sample}"
                );
                let steps = result.trace.steps.len();
                let measurement = if counted {
                    format!("peak_bytes={peak}")
                } else {
                    format!(
                        "render_ns={} total_ns={}",
                        rendered.as_nanos(),
                        total.as_nanos()
                    )
                };
                println!(
                    "stages={stages} sample={sample} direct={direct} steps={steps} output_bytes={bytes} {measurement}"
                );
            }
        }
    }
}
