//! Compare stable duplicate pairing with the ordered scan on the same row IDs.

#![allow(unsafe_code)]

use std::cell::Cell;
use std::hash::{Hash, Hasher};
use std::sync::atomic::Ordering;
use std::time::Instant;

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "../src/frame/pairing.rs"]
mod pairing;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

struct Value<'a> {
    ids: Vec<u32>,
    comparisons: &'a Cell<usize>,
}

impl PartialEq for Value<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.comparisons.set(self.comparisons.get() + 1);
        self.ids == other.ids
    }
}
impl Eq for Value<'_> {}
impl Hash for Value<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.ids.hash(state);
    }
}

fn main() {
    let counted = std::env::var("RSIM_FRAME_COUNT").as_deref() == Ok("1");
    capped::COUNT.store(counted, Ordering::Relaxed);
    run::report("duplicate_keys", counted, false);
    for n in [64, 256, 1024, 4096] {
        for repeat in [false, true] {
            let comparisons = Cell::new(0);
            let value = |side: usize, i: usize| {
                let index = if side == 0 { i } else { n - i - 1 };
                Value {
                    ids: vec![(if repeat { index % 8 } else { index }) as u32],
                    comparisons: &comparisons,
                }
            };
            fn greedy<'a>(
                n: usize,
                value: impl Fn(usize, usize) -> Value<'a>,
            ) -> (Vec<u32>, Vec<u32>) {
                let after: Vec<_> = (0..n).map(|j| value(1, j)).collect();
                let mut used = vec![false; n];
                let mut removed = Vec::new();
                for i in 0..n {
                    let v = value(0, i);
                    match (0..n).find(|&j| !used[j] && after[j] == v) {
                        Some(j) => used[j] = true,
                        None => removed.push(i as u32),
                    }
                }
                (
                    removed,
                    (0..n).filter(|&j| !used[j]).map(|j| j as u32).collect(),
                )
            }
            for reverse in [false, true] {
                let changed = |side: usize, i: usize| {
                    let original_side = side ^ usize::from(reverse);
                    let mut row = value(original_side, i);
                    if original_side == 1 && i == n / 3 {
                        row.ids[0] = n as u32 + 1;
                    }
                    row
                };
                let expected = greedy(n, changed);
                assert_eq!((expected.0.len(), expected.1.len()), (1, 1));
                assert_eq!(
                    if reverse {
                        expected.0[0]
                    } else {
                        expected.1[0]
                    },
                    (n / 3) as u32
                );
                assert_eq!(pairing::unmatched(0..n, 0..n, changed), expected);
            }
            for sample in 0..if counted { 1 } else { 4 } {
                for indexed in [sample % 2 == 0, sample % 2 != 0] {
                    comparisons.set(0);
                    let before = capped::reset_peak();
                    let start = Instant::now();
                    let result = if indexed {
                        pairing::unmatched(0..n, 0..n, value)
                    } else {
                        greedy(n, value)
                    };
                    let us = start.elapsed().as_micros();
                    let peak = capped::PEAK.load(Ordering::Relaxed) - before;
                    assert!(result.0.is_empty() && result.1.is_empty());
                    let measured = if counted {
                        format!("peak_bytes={peak} comparisons={}", comparisons.get())
                    } else {
                        format!("us={us}")
                    };
                    println!(
                        "rows={n} repeat={repeat} indexed={indexed} sample={sample} {measured}"
                    );
                }
            }
        }
    }
}
