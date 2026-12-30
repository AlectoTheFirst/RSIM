//! Count requested bytes and enforce the heap cap during allocation runs.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

struct Counting;

pub static LIVE: AtomicIsize = AtomicIsize::new(0);
pub static PEAK: AtomicIsize = AtomicIsize::new(0);
pub static CAP: AtomicIsize = AtomicIsize::new(isize::MAX);

pub static COUNT: AtomicBool = AtomicBool::new(true);

fn grew(by: isize) {
    if !COUNT.load(Ordering::Relaxed) {
        return;
    }
    let now = LIVE.fetch_add(by, Ordering::Relaxed) + by;
    PEAK.fetch_max(now, Ordering::Relaxed);
    if now > CAP.load(Ordering::Relaxed) {
        let _ = std::io::stderr().write_all(b"the live heap passed the cap; stop\n");
        std::process::abort();
    }
}

// SAFETY: All blocks belong to System. The counters never inspect the
// blocks or change their layout, alignment or ownership.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid nonzero layout.
        let block = unsafe { System.alloc(l) };
        if !block.is_null() {
            grew(l.size() as isize);
        }
        block
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if COUNT.load(Ordering::Relaxed) {
            LIVE.fetch_sub(l.size() as isize, Ordering::Relaxed);
        }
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
            grew(n as isize - l.size() as isize);
        }
        block
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Sets the peak to the live heap, and gives the live heap.
pub fn reset_peak() -> isize {
    let now = LIVE.load(Ordering::Relaxed);
    PEAK.store(now, Ordering::Relaxed);
    now
}
