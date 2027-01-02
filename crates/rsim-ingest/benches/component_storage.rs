//! Compare retained direct tables with a borrowed component mask. Count
//! the shared map once and verify every public route after measurement.
#![allow(unsafe_code)]
use std::collections::BTreeSet;
use std::sync::atomic::Ordering::Relaxed;

use rsim_core::{Prefix, SourceSpan};
use rsim_functions::{Route, RouteKind};
use rsim_ingest::bgp_build::{IgpTable, component_mask::ComponentMask};
use rsim_routing::Candidate;

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "support/mask_routes.rs"]
mod mask_routes;

fn measured<T>(build: impl FnOnce() -> T) -> (T, isize, isize) {
    let before = capped::reset_peak();
    let result = build();
    (
        result,
        capped::LIVE.load(Relaxed) - before,
        capped::PEAK.load(Relaxed) - before,
    )
}

fn main() {
    capped::CAP.store(512 * 1024 * 1024, Relaxed);
    for width in [64, 1024, 4096] {
        let prefixes: BTreeSet<Prefix> = (0..width)
            .map(|n| format!("2001:db8:{n:x}::/48").parse().unwrap())
            .collect();
        for count in [1, 8, 32] {
            for all_local in [false, true] {
                let component = if all_local {
                    BTreeSet::new()
                } else {
                    prefixes.clone()
                };
                let inputs: Vec<_> = (0..count)
                    .map(|i| {
                        let p = format!("2001:db8:{i:x}::/48").parse().unwrap();
                        let c = Candidate::new(
                            p,
                            [1, 20, 200][i % 3],
                            Route::new(
                                RouteKind::Null,
                                vec![],
                                vec![SourceSpan::line("edge", i as u32 + 1)],
                            ),
                        );
                        let mut local = BTreeSet::from([
                            p,
                            "::/0".parse().unwrap(),
                            "0.0.0.0/0".parse().unwrap(),
                            format!("192.0.2.{i}/32").parse().unwrap(),
                        ]);
                        if all_local {
                            local.extend(prefixes.iter().copied());
                        }
                        (IgpTable::new(vec![c], false, 20), local)
                    })
                    .collect();
                let (tables, held, peak) = measured(|| {
                    inputs
                        .iter()
                        .map(|(table, local)| {
                            let mut table = table.clone();
                            table.install_component(&component, local, None);
                            table
                        })
                        .collect::<Vec<_>>()
                });
                let (shared, base, base_peak) = measured(|| ComponentMask::new(&component));
                let (compact, exceptions, local_peak) = measured(|| {
                    inputs
                        .iter()
                        .map(|(table, local)| shared.install(table.clone(), local, None))
                        .collect::<Vec<_>>()
                });
                println!(
                    "prefixes={width} processes={count} all_local={all_local} reference_held={held} reference_peak={peak} shared_held={} shared_peak={}",
                    base + exceptions,
                    base_peak.max(base + local_peak)
                );
                assert_eq!(tables.len(), count);
                assert_eq!(compact.len(), count);
                for (owner, (expected, actual)) in tables.into_iter().zip(compact).enumerate() {
                    let actual = actual.into_table();
                    mask_routes::check(&expected, width, owner);
                    mask_routes::check(&actual, width, owner);
                    assert_eq!(actual, expected);
                }
            }
        }
    }
}
