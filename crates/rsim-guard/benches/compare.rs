//! Compare complete ECMP rows and sparse observation coverage. Set
//! RSIM_GUARD_COUNT=0 to time with allocation counting disabled.
#![allow(unsafe_code)]

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

use rsim_core::{Prefix, SourceSpan};
use rsim_functions::{Fib, Route, RouteKind, RouteNextHop};
use rsim_guard::{Category, Class, CollectedRoute, Counts, compare};

fn main() {
    let count = std::env::var("RSIM_GUARD_COUNT").as_deref() != Ok("0");
    capped::COUNT.store(count, Relaxed);
    run::report("guard", count, false);
    for n in [1000, 50_000] {
        let mut computed = Fib::new();
        let mut observed = Fib::new();
        let mut routes = BTreeMap::new();
        let hop = |port: &str| RouteNextHop {
            interface: port.into(),
            next: "r1/next".into(),
            gateway: None,
        };
        for i in (0..n).rev() {
            let prefix = Prefix::new(
                Ipv6Addr::new(0x2001, 0xdb8, i as u16, 0, 0, 0, 0, 0).into(),
                48,
            );
            let route = |source| {
                Route::new(
                    RouteKind::Static,
                    vec![hop("eth1"), hop("eth2")],
                    vec![SourceSpan::line(source, i + 1)],
                )
            };
            if i % 10 != 0 {
                computed.insert(prefix, route("rules"));
            }
            if i % 10 != 1 {
                observed.insert(prefix, route("routes"));
                routes.insert(
                    prefix,
                    CollectedRoute {
                        protocol: "static".into(),
                        class: Class::Compared,
                        distance: None,
                    },
                );
            }
        }
        let mut times = Vec::new();
        for _ in 0..if count { 1 } else { 5 } {
            let base = capped::reset_peak();
            let start = Instant::now();
            let rows = compare("blue", &computed, &observed, &routes);
            let elapsed = start.elapsed();
            let peak = capped::PEAK.load(Relaxed) - base;
            let retained = capped::LIVE.load(Relaxed) - base;
            let totals = Counts::of(&rows);
            assert_eq!(rows.len(), n as usize);
            assert_eq!(totals.matched, rows.len() * 8 / 10);
            assert_eq!(totals.only_computed, rows.len() / 10);
            assert_eq!(totals.only_collected, rows.len() / 10);
            assert!(rows.windows(2).all(|pair| pair[0].prefix < pair[1].prefix));
            assert_eq!(
                rows[2].spans,
                [SourceSpan::line("routes", 3), SourceSpan::line("rules", 3)]
            );
            for (i, row) in rows.iter().enumerate() {
                let prefix = Prefix::new(
                    Ipv6Addr::new(0x2001, 0xdb8, i as u16, 0, 0, 0, 0, 0).into(),
                    48,
                );
                assert_eq!(row.vrf, "blue");
                assert_eq!(row.prefix, prefix);
                let computed = SourceSpan::line("rules", i as u32 + 1);
                let collected = SourceSpan::line("routes", i as u32 + 1);
                let (category, spans) = match i % 10 {
                    0 => (Category::OnlyCollected, vec![collected]),
                    1 => (Category::OnlyComputed, vec![computed]),
                    _ => (Category::Match, vec![collected, computed]),
                };
                assert_eq!(row.category, category, "{prefix}");
                assert_eq!(row.spans, spans, "{prefix}");
                assert_eq!(row.computed.is_some(), i % 10 != 0);
                assert_eq!(row.collected.is_some(), i % 10 != 1);
            }
            if count {
                println!(
                    "rows={n} peak_bytes={peak} retained_bytes={retained} transient_bytes={}",
                    peak - retained
                );
            } else {
                times.push(elapsed.as_micros());
            }
        }
        if !count {
            println!("rows={n} samples_us={times:?}");
        }
    }
}
