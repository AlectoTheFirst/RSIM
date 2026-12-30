//! Compare independent held builds with a sweep on the same triangle.
//! Count structural source reads and vendor parses of changed inputs.
#![allow(unsafe_code)]

use rsim_ingest::{
    estate::{self, ScenarioSweep},
    routing_metrics,
    scenario::{Layer, SourcePatch},
};
use rsim_store::Store;
use rsim_test_support::fixture_store;
use std::sync::atomic::Ordering;
use std::time::Instant;

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

fn drain() -> routing_metrics::Counters {
    drop(rsim_routing::bgp::converge::search_metrics::take());
    rsim_routing::bgp::converge::domain_metrics::take();
    routing_metrics::take()
}

#[allow(clippy::disallowed_methods)]
fn main() {
    let counted = std::env::var("RSIM_SWEEP_COUNT").as_deref() != Ok("0");
    capped::COUNT.store(counted, Ordering::Relaxed);
    run::report("scenario_sweep", counted, true);
    let (root, _) = fixture_store::temporary();
    let dir = root.path().join("sweep");
    fixture_store::write_triangle(&dir);
    let store = Store::open(dir.join("store"), fixture_store::keys(&dir)).unwrap();
    let snap = store.latest().unwrap().unwrap();
    let (snapshot, base) = estate::build_for_changes(&store, &snap).unwrap();
    let twin = &snapshot.builder.build().unwrap();
    let faults = ["r1:Ethernet1/1", "r1:Ethernet1/2", "r2:Ethernet1/2"]
        .map(|p| Layer::link_down(p).unwrap());
    for edits in [1, 8, 32] {
        let prefix = (0..edits)
            .map(|i| {
                Layer::Source(SourcePatch::MergeSnippet {
                    device: "r1".into(),
                    section: "config".into(),
                    text: format!("interface Ethernet1/1\n  ip ospf cost {}\n", i + 11),
                })
            })
            .collect::<Vec<_>>();
        let mut members = vec![];
        for mask in 1..8 {
            let mut layers = prefix.clone();
            layers.extend(
                faults
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1 << i) != 0)
                    .map(|(_, l)| l.clone()),
            );
            members.push(layers);
        }
        for sample in 0..4 {
            for shared in [sample % 2 == 1, sample % 2 == 0] {
                drain();
                let start_heap = capped::reset_peak();
                let start = Instant::now();
                let sweep = ScenarioSweep::new(&base, twin, &store, &snap, &prefix, None);
                for layers in &members {
                    let out = if shared {
                        sweep.build(layers, None)
                    } else {
                        estate::build_scenario_on(&base, twin, &store, &snap, layers, None)
                    }
                    .unwrap();
                    assert_eq!(out.previews.len(), edits);
                    std::hint::black_box(out.builder.build().unwrap());
                }
                let took = start.elapsed();
                let counts = drain();
                let peak = capped::PEAK.load(Ordering::Relaxed) - start_heap;
                let retained = capped::LIVE.load(Ordering::Relaxed) - start_heap;
                let expected = if shared { 1 } else { members.len() };
                assert_eq!(counts.source_parses, expected * (edits + 1));
                assert_eq!(counts.candidate_parses, expected);
                let cost = if counted {
                    format!("peak_bytes={peak} retained_bytes={retained}")
                } else {
                    format!("ns={}", took.as_nanos())
                };
                println!(
                    "members={} edits={edits} sample={sample} shared={shared} source_parses={} vendor_parses={} {cost}",
                    members.len(),
                    counts.source_parses,
                    counts.candidate_parses
                );
            }
        }
    }
}
