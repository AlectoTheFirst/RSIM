//! Opt-in combined routing, policy and reader workload. Set RSIM_COMBINED
//! to verify for two sites, heap for the counted run or time for elapsed
//! samples in an independently memory-limited process with RSIM_SCALE_COUNT=0.
//! Start at 1 percent.
//! RSIM_SCALE_PERCENT selects 1, 10, 25, 50 or 100. RSIM_COMBINED_READERS
//! selects 1, 8 or 32. RSIM_COMBINED_RELOAD=1 adds one edit per wave.
//! RSIM_COMBINED_SAMPLES sets the timed requests per class (at least 1000).
//! RSIM_COMBINED_TIMEOUT_MS sets the caller deadline (default 30000).
//! Keep the same fixture, phases and reader count between comparisons.
#![allow(unsafe_code)]

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "combined/model.rs"]
mod model;
#[path = "combined/readers.rs"]
mod readers;
#[path = "combined/requests.rs"]
mod requests;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

use model::{Event, Model};
use requests::{WORK, Work, controls};
use std::sync::atomic::Ordering;
use std::time::Instant;

fn stage<T>(event: Event, method: &str, phase: &str, f: impl FnOnce() -> T) -> T {
    // The outer wave owns its peak across both resident twins.
    if readers::ACTIVE.load(Ordering::Relaxed) {
        return f();
    }
    let before = capped::reset_peak();
    let start = Instant::now();
    let result = f();
    if capped::COUNT.load(Ordering::Relaxed) {
        let peak = capped::PEAK.load(Ordering::Relaxed);
        let live = capped::LIVE.load(Ordering::Relaxed);
        println!(
            "event={event:?} method={method} phase={phase} initial_bytes={before} peak_bytes={peak} held_bytes={live}"
        );
    } else {
        println!(
            "event={event:?} method={method} phase={phase} ns={}",
            start.elapsed().as_nanos()
        );
    }
    result
}

fn changes(mut old: Model, sites: usize) -> Model {
    for event in [
        Event::Withdraw,
        Event::Healthy,
        Event::Churn,
        Event::Healthy,
        Event::AllHubs,
        Event::Healthy,
    ] {
        let before = Work::Path.verify(&old);
        let held = Model::build(sites, event, Some(&old));
        let current = controls(&held, sites);
        before.compare(&Work::Path.verify(&old));
        drop(old);
        let full = Model::build(sites, event, None);
        held.agree(&full);
        for (reference, candidate) in controls(&full, sites).iter().zip(&current) {
            reference.compare(candidate);
        }
        old = held;
    }
    old
}

fn number(key: &str, default: usize) -> usize {
    std::env::var(key)
        .map(|s| s.parse().unwrap_or_else(|_| panic!("invalid {key}")))
        .unwrap_or(default)
}

fn main() {
    let Ok(mode) = std::env::var("RSIM_COMBINED") else {
        println!("combined workload disabled. Set RSIM_COMBINED=verify to check two sites.");
        return;
    };
    assert!(matches!(mode.as_str(), "verify" | "heap" | "time"));
    let counted = mode != "time";
    if !counted {
        assert_eq!(
            number("RSIM_SCALE_COUNT", 1),
            0,
            "time mode requires RSIM_SCALE_COUNT=0 and an external memory limit"
        );
    }
    let cap = std::env::var("RSIM_SCALE_CAP_GIB")
        .map(|v| v.parse::<f64>().unwrap())
        .unwrap_or(12.0);
    assert!(cap > 0.0 && cap <= 12.0);
    capped::CAP.store((cap * (1u64 << 30) as f64) as isize, Ordering::Relaxed);
    capped::COUNT.store(counted, Ordering::Relaxed);
    run::report("combined", counted, false);
    let percent = number("RSIM_SCALE_PERCENT", 1);
    assert!(matches!(percent, 1 | 10 | 25 | 50 | 100));
    let sites = if mode == "verify" { 2 } else { percent * 10 };
    println!(
        "workload=combined-v1 operation={mode} sites={sites} routers={} endpoints={} hubs={sites} ordered_rules={} ebgp_sessions={} local_vrfs_per_router=1 family=ipv4-unicast recursive_lookups=1",
        sites * model::ROUTERS,
        sites * model::ROUTERS * usize::from(model::HOSTS),
        sites * usize::from(model::RULES),
        sites * (model::ROUTERS - 1)
    );
    let sampling = readers::Config::new(sites, counted);
    let model = Model::build(sites, Event::Healthy, None);
    let reference = controls(&model, sites);
    for (work, answer) in WORK.into_iter().zip(&reference) {
        println!("reference={work:?} {}", answer.counters());
    }
    // Require held and full results to agree after every change, including
    // restoration of the original answers, before the first reader wave.
    let model = changes(model, sites);
    for (before, restored) in reference.iter().zip(controls(&model, sites)) {
        before.compare(&restored);
    }
    let mut failures = 0;
    for (work, answer) in WORK.into_iter().zip(&reference) {
        failures += sampling.wave(&model, work, answer);
    }
    assert_eq!(failures, 0, "deadline misses or failed requests");
    println!("combined complete mode={mode} sites={sites}");
}
