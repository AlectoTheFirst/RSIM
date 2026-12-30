//! Logical work of one serial estate build. Only the coordinating thread
//! installs BGP results and schedules all-root OSPF calculations.
pub(crate) use rsim_routing::bgp::converge::search_metrics::phase;
use std::cell::Cell;

#[derive(Clone, Copy, Debug, Default)]
pub struct Counters {
    pub source_parses: usize,
    /// Borrowed router configuration and section lengths, summed over
    /// preparation passes. These exclude data copied for source edits.
    pub borrowed_devices: usize,
    pub borrowed_config_bytes: usize,
    pub borrowed_section_bytes: usize,
    pub gateway_checks: usize,
    pub gateway_reused: usize,
    pub gateway_addresses: usize,
    pub gateway_ports: usize,
    /// Logical payload including strings. Excludes B-tree node overhead.
    pub gateway_record_bytes: usize,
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
