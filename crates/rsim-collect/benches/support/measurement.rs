//! Optional heap samples for one benchmark process. Every phase runs on
//! the calling thread. Its allocations may occur on any worker thread.

#[path = "heap.rs"]
mod heap;

use std::sync::atomic::Ordering;

use heap::{COUNT, LIVE, PEAK};

pub(super) fn enable() {
    COUNT.store(
        std::env::var("RSIM_BGP_COUNT").as_deref() == Ok("1"),
        Ordering::Relaxed,
    );
}

pub(super) struct Sample {
    before: isize,
    prior: isize,
}

pub(super) fn begin() -> Sample {
    let before = LIVE.load(Ordering::Relaxed);
    Sample {
        before,
        prior: PEAK.swap(before, Ordering::Relaxed),
    }
}

impl Sample {
    pub(super) fn finish(self, name: &str) {
        if COUNT.load(Ordering::Relaxed) {
            let after = LIVE.load(Ordering::Relaxed);
            // Restore the enclosing phase's peak when intervals nest.
            let peak = PEAK.fetch_max(self.prior, Ordering::Relaxed);
            println!(
                "heap={name} before={} peak_delta={} held_delta={} after={after}",
                self.before,
                peak - self.before,
                after - self.before
            );
        }
    }
}
