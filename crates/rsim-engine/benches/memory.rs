//! Memory per device. A counting allocator measures the heap
//! bytes that stay allocated after the twin build.

// The global allocator needs `unsafe`. It is only in this benchmark binary.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};

use rsim_core::{Delay, DelayGap};
use rsim_engine::{Twin, TwinBuilder};
use rsim_topologies::*;

#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

struct Counting;

static LIVE: AtomicIsize = AtomicIsize::new(0);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Each operation delegates the original pointer and layout to System.
// The counters allocate no memory.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        LIVE.fetch_add(l.size() as isize, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        LIVE.fetch_add(n as isize - l.size() as isize, Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn delay_allocations() {
    for len in [16, 128, 1024] {
        for missing in [false, true] {
            let steps: Vec<_> = (0..len)
                .map(|i| {
                    if missing {
                        Delay::unknown(DelayGap::Processing(fid(&format!("f{i}"))))
                    } else {
                        Delay::known(1)
                    }
                })
                .collect();
            let before = ALLOCS.load(Ordering::Relaxed);
            let by_prefix = steps.iter().fold(Delay::zero(), |a, b| a.add(b));
            let between = ALLOCS.load(Ordering::Relaxed);
            let total = steps.iter().sum::<Delay>();
            let after = ALLOCS.load(Ordering::Relaxed);
            assert_eq!(total, by_prefix);
            let (copies, sum) = (between - before, after - between);
            if missing {
                assert!(sum <= len && sum < copies);
                assert_eq!(total.known_ns(), 0);
                assert_eq!(total.missing().len(), len);
                for i in 0..len {
                    assert!(
                        total
                            .missing()
                            .contains(&DelayGap::Processing(fid(&format!("f{i}"))))
                    );
                }
            } else {
                assert_eq!((copies, sum), (0, 0));
                assert_eq!(total, Delay::known(len as u64));
            }
            println!(
                "{len} steps, missing {missing}, allocations for prefix copies {copies}, path sum {sum}"
            );
        }
    }
}

fn measure(name: &str, expected: (usize, usize), make: impl FnOnce() -> TwinBuilder) {
    let before = LIVE.load(Ordering::Relaxed);
    let twin: Twin = make().build().unwrap();
    let after = LIVE.load(Ordering::Relaxed);
    let bytes = (after - before) as f64;
    let devices = twin.device_count();
    assert_eq!((devices, twin.function_count()), expected, "{name}");
    println!(
        "{name:<48} devices {devices:>6}  functions {:>7}  total {:>10.1} KiB  per device {:>8.1} KiB",
        twin.function_count(),
        bytes / 1024.0,
        bytes / 1024.0 / devices as f64
    );
    drop(twin);
}

fn held_predicates() {
    let base = mini_enterprise(MiniOpts::default()).build().unwrap();
    for changed in [false, true] {
        for trial in 0..6 {
            for held in [trial % 2 == 0, trial % 2 != 0] {
                let before = LIVE.load(Ordering::Relaxed);
                let mut builder = mini_enterprise(MiniOpts {
                    unhandled_policy_rule: changed,
                    ..Default::default()
                });
                if held {
                    builder.share_twin(&base);
                } else {
                    builder.share(base.shared_functions());
                }
                let twin = builder.build().unwrap();
                let bytes = LIVE.load(Ordering::Relaxed) - before;
                let shared = std::sync::Arc::ptr_eq(twin.set_base(), base.set_base());
                assert_eq!(shared, held && !changed);
                println!(
                    "trial {trial} changed {changed} held {held} shared {shared} nodes {} incremental heap bytes {bytes}",
                    twin.set_base().node_count()
                );
            }
        }
    }
}

fn main() {
    run::report("memory", true, false);
    if std::env::var_os("RSIM_DELAY_ALLOCATIONS").is_some() {
        delay_allocations();
        return;
    }
    if std::env::var_os("RSIM_HELD_PREDICATES").is_some() {
        held_predicates();
        return;
    }
    println!("live heap bytes after the twin build, counted by the global allocator");
    measure("mini-enterprise (3 devices)", (3, 28), || {
        mini_enterprise(MiniOpts::default())
    });
    for n in [100, 1000, 10_000] {
        measure(
            &format!("chain, 21 ACL rules, 102 routes ({n} routers)"),
            (n, 8 * n),
            || chain(n, 20, 100),
        );
    }
}
