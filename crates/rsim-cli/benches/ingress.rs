//! Whole-query accounting from packet construction through JSON encoding.
//! Use RSIM_INGRESS_COUNT=1 for the allocation run.

#![allow(unsafe_code)]

use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_core::{ReasonCode, Verdict};
use rsim_engine::{Executor, Ingress, IngressBasis};

#[path = "../../rsim-engine/benches/support/attachments.rs"]
mod attachments;
#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "../../rsim-engine/benches/support/query.rs"]
mod checks;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

fn main() {
    let count = std::env::var("RSIM_INGRESS_COUNT").as_deref() == Ok("1");
    capped::COUNT.store(count, Ordering::Relaxed);
    run::report("ingress", count, false);
    for v6 in [false, true] {
        for width in [1, 16] {
            for n in [256, 1024, 4096, 16384] {
                let t = attachments::builder(n, width, v6).build().unwrap();
                for sample in 0..if count { 1 } else { 4 } {
                    for explicit in [sample % 2 == 0, sample % 2 == 1] {
                        let base = capped::reset_peak();
                        let start = Instant::now();
                        let mut q = attachments::query(&t, n, v6);
                        if explicit {
                            q = q.with_ingress("edge", "port-0");
                        }
                        let built = start.elapsed();
                        let initial_nodes = q.packets.arena().local_nodes();
                        let a = Executor::new(&t).run(&q).unwrap();
                        let executed = start.elapsed();
                        let run_peak = capped::PEAK.load(Ordering::Relaxed) - base;
                        let rendered = rsim_cli::json::try_answer_json(&a).unwrap();
                        let wire = serde_json::to_vec(&rendered).unwrap();
                        let total = start.elapsed();
                        let peak = capped::PEAK.load(Ordering::Relaxed) - base;
                        let expected = if explicit { 1 } else { width as usize };
                        assert_eq!(a.runs.len(), expected);
                        assert_eq!(a.summary.len(), 1);
                        assert!(matches!(a.verdict(), Some(Verdict::Deliver(_))));
                        assert_eq!(a.replies.len(), expected);
                        let work = checks::preflight(&a, true);
                        assert_eq!(work.unique_replies, expected);
                        assert_eq!(rendered.ingress.len(), expected);
                        assert_eq!(rendered.replies.len(), expected);
                        for (i, run) in a.runs.iter().enumerate() {
                            let ingress = &rendered.ingress[i];
                            assert_eq!(ingress.device.as_deref(), Some("edge"));
                            assert_eq!(ingress.interface.as_ref().unwrap(), &format!("port-{i}"));
                            let reply = &rendered.replies[i];
                            assert!(reply.ran);
                            assert_eq!(reply.forward_branch, i);
                            let back = reply.answer.as_ref().unwrap();
                            assert_eq!(back.branches.len(), 1);
                            assert_eq!(
                                back.branches[0].verdict.reason.as_ref().unwrap().code,
                                "no_route"
                            );
                            let Ingress::Found { basis, .. } = &run.ingress else {
                                panic!("missing ingress")
                            };
                            if explicit {
                                assert_eq!(basis, &IngressBasis::Explicit);
                            } else {
                                let IngressBasis::Attachment(spans) = basis else {
                                    panic!("missing attachments")
                                };
                                assert_eq!(spans.len(), (n / width) as usize + 1);
                                assert_eq!(spans[0].first_line, i as u32 + 1);
                                let mut want = (i as u32..n)
                                    .step_by(width as usize)
                                    .map(|j| ("clients", j + 1, j + 1))
                                    .collect::<Vec<_>>();
                                want.push(("switch", 1, 1));
                                let mut actual = spans
                                    .iter()
                                    .map(|s| (s.file.as_ref(), s.first_line, s.last_line))
                                    .collect::<Vec<_>>();
                                let mut encoded = ingress
                                    .provenance
                                    .iter()
                                    .map(|s| (s.file.as_str(), s.first_line, s.last_line))
                                    .collect::<Vec<_>>();
                                actual.sort_unstable();
                                encoded.sort_unstable();
                                assert_eq!(actual, want);
                                assert_eq!(encoded, want);
                            }
                            assert!(
                                matches!(a.reply_of(i).unwrap().verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::NoRoute)
                            );
                        }
                        let bytes = wire.len();
                        if count {
                            println!(
                                "v6={v6} width={width} n={n} explicit={explicit} initial_nodes={initial_nodes} run_peak={run_peak} peak={peak} bytes={bytes} {work:?}"
                            );
                        } else {
                            println!(
                                "v6={v6} width={width} n={n} explicit={explicit} sample={sample} build_ns={} exec_ns={} render_ns={} total_ns={} bytes={bytes}",
                                built.as_nanos(),
                                (executed - built).as_nanos(),
                                (total - executed).as_nanos(),
                                total.as_nanos()
                            );
                        }
                    }
                }
            }
        }
    }
}
