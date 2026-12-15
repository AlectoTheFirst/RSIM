//! Signed changes in requested bytes across all threads. The caller
//! switches counting only between runs. Sample at joined boundaries.
//! An allocation made before counting and released during a phase
//! contributes a negative delta. These counters do not measure RSS.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

struct Counting;

/// True while the allocator counts.
pub(super) static COUNT: AtomicBool = AtomicBool::new(false);
pub(super) static LIVE: AtomicIsize = AtomicIsize::new(0);
pub(super) static PEAK: AtomicIsize = AtomicIsize::new(0);

fn add(by: isize) {
    if COUNT.load(Ordering::Relaxed) {
        let now = LIVE.fetch_add(by, Ordering::Relaxed) + by;
        PEAK.fetch_max(now, Ordering::Relaxed);
    }
}

// SAFETY: All blocks belong to System. The counters never inspect the
// blocks or change their layout, alignment or ownership.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid nonzero layout.
        let block = unsafe { System.alloc(l) };
        if !block.is_null() {
            add(l.size() as isize);
        }
        block
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        add(-(l.size() as isize));
        // SAFETY: The caller transfers the live System block and its
        // original layout exactly once. No access follows deallocation.
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        // SAFETY: The caller owns this live System allocation with layout l.
        // The new size is nonzero and valid at the same alignment. A null
        // result leaves the old allocation live and its charge unchanged.
        let block = unsafe { System.realloc(p, l, n) };
        if !block.is_null() {
            add(n as isize - l.size() as isize);
        }
        block
    }
}

#[global_allocator]
static A: Counting = Counting;
