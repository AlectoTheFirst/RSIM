//! Compare shared and individual component masks. Every VRF has an
//! overlapping local candidate, a unique prefix and both default masks.
#![allow(unsafe_code)]

use rsim_core::{Prefix, SourceSpan};
use rsim_functions::{Route, RouteKind};
use rsim_ingest::bgp_build::IgpTable;
use rsim_routing::Candidate;
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::Instant;

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "support/mask_routes.rs"]
mod mask_routes;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

fn main() {
    let count = std::env::var("RSIM_MASK_COUNT").as_deref() == Ok("1");
    capped::COUNT.store(count, Ordering::Relaxed);
    run::report("component_masks", count, false);
    for prefixes in [64, 1024, 4096] {
        let component: BTreeSet<Prefix> = (0..prefixes)
            .map(|i| format!("2001:db8:{i:x}::/48").parse().unwrap())
            .collect();
        for processes in [1, 8, 32] {
            let inputs: Vec<(IgpTable, BTreeSet<Prefix>)> = (0..processes)
                .map(|i| {
                    let prefix = format!("2001:db8:{i:x}::/48").parse().unwrap();
                    let c = Candidate::new(
                        prefix,
                        [1, 20, 200][i % 3],
                        Route::new(
                            RouteKind::Null,
                            vec![],
                            vec![SourceSpan::line("edge", i as u32 + 1)],
                        ),
                    );
                    (
                        IgpTable::new(vec![c], false, 20),
                        BTreeSet::from([
                            "0.0.0.0/0".parse().unwrap(),
                            "::/0".parse().unwrap(),
                            prefix,
                            format!("192.0.2.{i}/32").parse().unwrap(),
                        ]),
                    )
                })
                .collect();
            for sample in 0..if count { 1 } else { 4 } {
                let mut reference = None;
                for shared in [sample % 2 == 0, sample % 2 != 0] {
                    let mut tables = inputs.clone();
                    let before = capped::reset_peak();
                    let start = Instant::now();
                    for (t, local) in &mut tables {
                        if shared {
                            t.install_component(&component, local, None);
                        } else {
                            let mut merged = component.clone();
                            merged.extend(local.iter().copied());
                            t.install(&merged, None);
                        }
                    }
                    let elapsed = start.elapsed();
                    let peak = capped::PEAK.load(Ordering::Relaxed) - before;
                    let held = capped::LIVE.load(Ordering::Relaxed) - before;
                    let cost = if count {
                        format!("peak_bytes={peak} held_bytes={held}")
                    } else {
                        format!("ns={}", elapsed.as_nanos())
                    };
                    println!(
                        "prefixes={prefixes} processes={processes} sample={sample} shared={shared} {cost}"
                    );
                    assert_eq!(tables.len(), processes);
                    for (owner, (table, _)) in tables.iter().enumerate() {
                        mask_routes::check(table, prefixes, owner);
                    }
                    if let Some((expected, retained)) = &reference {
                        assert!(expected == &tables);
                        if count {
                            assert_eq!(*retained, held, "different storage for the same masks");
                        }
                    } else {
                        reference = Some((tables, held));
                    }
                }
            }
        }
    }
}
