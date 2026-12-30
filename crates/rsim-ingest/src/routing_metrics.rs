//! Logical work of one serial estate build. Only the coordinating thread
//! installs BGP results and schedules all-root OSPF calculations.
pub(crate) use rsim_routing::bgp::converge::search_metrics::phase;
use std::cell::Cell;

#[derive(Clone, Copy, Debug, Default)]
pub struct Counters {
    pub source_parses: usize,
    pub candidate_parses: usize,
    pub ospf_runs: usize,
    pub ospf_held: usize,
    pub ospf_repeated: usize,
    pub origin_lookups: usize,
    pub network_statements: usize,
    pub installation_rows: usize,
    pub projection_slots_bytes: usize,
}

thread_local! {
    static WORK: Cell<Counters> = Cell::default();
}

pub(crate) fn record(update: impl FnOnce(&mut Counters)) {
    WORK.with(|work| {
        let mut next = work.get();
        update(&mut next);
        work.set(next);
    });
}

/// Report the work since the previous call on this thread.
pub fn take() -> Counters {
    WORK.take()
}
