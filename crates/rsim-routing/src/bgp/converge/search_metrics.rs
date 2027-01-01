//! Search counters for isolated runs with the bgp-metrics feature.
use super::RouteKey;
use std::cell::{Cell, RefCell};
use std::sync::Mutex;

#[derive(Clone, Debug, Default)]
pub struct Counters {
    pub key: Option<RouteKey>,
    pub derived: usize,
    pub hits: usize,
    pub transfers: usize,
    pub transfer_hits: usize,
    pub transfer_entries: usize,
    pub transfer_logical_bytes: usize,
    pub observation_replays: usize,
    pub path_allocations: usize,
    pub owned_copies: usize,
    pub stability_checks: usize,
    pub stability_reuses: usize,
}

thread_local! {
    static WORKERS: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
    static CURRENT: RefCell<Option<Counters>> = const { RefCell::new(None) };
}
static FINISHED: Mutex<Vec<Counters>> = Mutex::new(Vec::new());

pub(crate) struct Search;

pub(crate) fn begin(key: Option<RouteKey>) -> Search {
    CURRENT.with_borrow_mut(|current| {
        *current = Some(Counters {
            key,
            ..Default::default()
        })
    });
    Search
}

pub(crate) fn record(update: impl FnOnce(&mut Counters)) {
    CURRENT.with_borrow_mut(|current| {
        if let Some(counts) = current {
            update(counts);
        }
    });
}

impl Drop for Search {
    fn drop(&mut self) {
        if let Some(counts) = CURRENT.take() {
            FINISHED.lock().expect("search metrics").push(counts);
        }
    }
}

pub fn take() -> Vec<Counters> {
    let mut reports = std::mem::take(&mut *FINISHED.lock().expect("search metrics"));
    reports.sort_by_key(|r| r.key);
    reports
}

/// Run an isolated calculation with a fixed worker allowance. Return the
/// largest number of workers scheduled for any group calculation.
pub fn with_workers<T>(workers: usize, run: impl FnOnce() -> T) -> (T, usize) {
    struct Reset(Option<(usize, usize)>);
    impl Drop for Reset {
        fn drop(&mut self) {
            WORKERS.set(self.0);
        }
    }

    assert!((1..=super::MAX_GROUP_WORKERS).contains(&workers));
    let _reset = Reset(WORKERS.replace(Some((workers, 0))));
    let result = run();
    (result, WORKERS.get().unwrap().1)
}

pub(super) fn schedule(units: usize) -> Option<usize> {
    let (requested, peak) = WORKERS.get()?;
    let actual = requested.min(units).max(1);
    WORKERS.set(Some((requested, peak.max(actual))));
    Some(actual)
}

/// Synchronous notifications on the calculating thread. The bench owns
/// the clock and any storage for summaries. Workers never inherit this.
pub enum Phase {
    Enter(&'static str),
    Leave,
    Group(RouteKey, &'static str),
}

thread_local! {
    static OBSERVER: Cell<Option<fn(Phase)>> = const { Cell::new(None) };
    static VALIDATE_SPARSE: Cell<bool> = const { Cell::new(false) };
}

pub fn observe(callback: Option<fn(Phase)>) {
    OBSERVER.set(callback);
}

pub struct Scope(Option<fn(Phase)>);

#[must_use]
pub fn phase(name: &'static str) -> Scope {
    let observer = OBSERVER.get();
    if let Some(send) = observer {
        send(Phase::Enter(name));
    }
    Scope(observer)
}

impl Drop for Scope {
    fn drop(&mut self) {
        if let Some(send) = self.0 {
            send(Phase::Leave);
        }
    }
}

pub fn group(keys: &std::collections::BTreeSet<RouteKey>, status: &'static str) {
    if let Some(send) = OBSERVER.get() {
        for &key in keys {
            send(Phase::Group(key, status));
        }
    }
}

/// Compare validation with fresh solving for sparse independent units.
pub fn validate_sparse(enabled: bool) {
    VALIDATE_SPARSE.set(enabled);
}

pub(super) fn validating_sparse() -> bool {
    VALIDATE_SPARSE.get()
}
