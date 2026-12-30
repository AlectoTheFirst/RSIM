//! Run metadata for isolated benchmark processes.

use std::{env, process::Command};

pub fn report(bench: &str, counted: bool, metrics: bool) {
    let get = |key: &str, default: &str| env::var(key).unwrap_or_else(|_| default.to_owned());
    let sampled = get("RSIM_BENCH_SAMPLE", "0") == "1";
    assert!(!(sampled && counted), "sample an uncounted process");
    let mode = if sampled {
        "sample"
    } else if counted {
        "heap"
    } else {
        "time"
    };
    let revision = env::var("RSIM_BENCH_REVISION")
        .ok()
        .or_else(|| {
            let git = Command::new("git")
                .args(["rev-parse", "HEAD"])
                .output()
                .ok()?;
            git.status
                .success()
                .then(|| String::from_utf8_lossy(&git.stdout).trim().to_owned())
        })
        .expect("set RSIM_BENCH_REVISION when running outside a checkout");
    let fixture = get("RSIM_BENCH_FIXTURE", &revision);
    let parallelism = std::thread::available_parallelism().expect("available threads");
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "bench"
    };
    println!(
        "bench={bench} mode={mode} counted={counted} sampled={sampled} bgp_metrics={metrics} revision={revision} fixture={fixture} profile={} order={} available_threads={parallelism} rayon_threads={}",
        get("RSIM_BENCH_PROFILE", profile),
        get("RSIM_BENCH_ORDER", "1"),
        get("RAYON_NUM_THREADS", "auto")
    );
}
