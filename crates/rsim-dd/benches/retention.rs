//! Compare repeated imports with building a fresh table entirely from misses.
//! Run separately with RSIM_RETENTION_COUNT=1 for requested heap bytes.

#![allow(unsafe_code)]

use std::hint::black_box;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_dd::Dd;

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

fn arena(levels: u32) -> Dd {
    let mut dd = Dd::new(levels);
    dd.set_shadow(false);
    dd
}

fn measure(n: u32, counted: bool) {
    let mut source = arena(n + 1);
    let literals: Vec<_> = (0..n).map(|i| (i, i % 2 == 0)).collect();
    let root = source.literals(&literals).unwrap();
    let mut target = arena(n + 1);
    let live = || capped::LIVE.load(Ordering::Relaxed);
    let base = live();
    let start = Instant::now();
    let expected = target.import(&source, root).unwrap();
    let first = start.elapsed();
    let after_first = capped::reset_peak();
    let start = Instant::now();
    assert_eq!(target.import(&source, root).unwrap(), expected);
    let after_second = live();
    for _ in 1..100 {
        assert_eq!(target.import(&source, root).unwrap(), expected);
    }
    let repeats = start.elapsed();
    let after_repeats = live();
    let peak = capped::PEAK.load(Ordering::Relaxed);
    assert_eq!(target.live_nodes(), n as usize);
    target.release_tables();
    let released = live();
    assert_eq!(target.import(&source, root).unwrap(), expected);
    assert_eq!(target.literals(&literals).unwrap(), expected);
    target.validate().unwrap();
    if counted {
        println!(
            "nodes={n} first_bytes={} second_delta={} repeat_bytes={} peak_above_first={} released_bytes={}",
            after_first - base,
            after_second - after_first,
            after_repeats - base,
            peak - after_first,
            released - base
        );
    } else {
        // Every level is a fresh key. Include the first miss beyond the
        // threshold in the table construction cost.
        let iterations = 1_000_000 / n;
        let start = Instant::now();
        for _ in 0..iterations {
            let mut fresh = arena(n + 1);
            for level in 0..=n {
                black_box(fresh.var(level).unwrap());
            }
            assert_eq!(fresh.live_nodes(), n as usize + 1);
        }
        let misses = start.elapsed();
        println!(
            "nodes={n} first_ns={} repeats_ns={} misses_ns={} iterations={iterations}",
            first.as_nanos(),
            repeats.as_nanos(),
            misses.as_nanos()
        );
    }
}

fn main() {
    let counted = std::env::var("RSIM_RETENTION_COUNT").as_deref() == Ok("1");
    capped::COUNT.store(counted, Ordering::Relaxed);
    run::report("retention", counted, false);
    for n in [128, 1024, 4096] {
        for nodes in [n - 1, n, n + 1] {
            measure(nodes, counted);
        }
    }
}
