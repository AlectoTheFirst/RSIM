//! Set `RSIM_DELTA_MODELS=1` to compare retained model allocations with
//! request cache charges on a fresh and a prepared scenario base.
//! Set `RSIM_DELTA_WAN=1` for one WAN withdrawal with phase measurements.
//! `RSIM_DELTA_DEMO` selects a separately checked out demo fixture.
//! `RSIM_DELTA_COUNT=0` disables the WAN allocator counters for timing.
//!
//! The build of a scenario twin on the demo store: the full build against
//! the build on a held base. The first part gives the median time of 5 runs
//! of each build, with no count of the heap. The second part gives, for 1
//! run of each build, the peak heap above the heap before the build and the
//! heap bytes that the result holds after the build. A counting allocator
//! measures the heap. The bytes of a twin on a held base do not count the
//! functions of the base. A line after each build on the held base gives
//! the devices that take the final lowering of the base and the OSPF builds
//! that take the build of the base.

#[path = "support/heap.rs"]
mod heap;

use heap::{COUNT, LIVE, PEAK};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_engine::Twin;
use rsim_ingest::estate;
use rsim_ingest::scenario::{Layer, SourcePatch};
use rsim_store::{Keys, Snapshot, Store};

/// The runs of each build in the time part.
const RUNS: usize = 5;

/// The median time of [`RUNS`] runs of `make`, in milliseconds.
fn time<T>(make: impl Fn() -> T) -> f64 {
    let mut times: Vec<f64> = (0..RUNS)
        .map(|_| {
            let started = Instant::now();
            let value = make();
            let ms = started.elapsed().as_secs_f64() * 1000.0;
            drop(value);
            ms
        })
        .collect();
    times.sort_by(f64::total_cmp);
    times[RUNS / 2]
}

/// The peak heap of a build above the heap before it, and the heap that
/// its value holds.
struct Heap {
    peak: isize,
    held: isize,
}

/// Runs `make` and gives its value with its heap.
fn heap<T>(make: impl FnOnce() -> T) -> (T, Heap) {
    let before = LIVE.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let value = make();
    let heap = Heap {
        peak: PEAK.load(Ordering::Relaxed) - before,
        held: LIVE.load(Ordering::Relaxed) - before,
    };
    (value, heap)
}

fn mib(b: isize) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

fn row(name: &str, ms: f64, h: &Heap, note: &str) {
    println!(
        "{name:<32} {ms:>7.0} ms  peak {:>6.2} MiB  held {:>6.2} MiB  {note}",
        mib(h.peak),
        mib(h.held)
    );
}

fn random() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("random bytes");
    bytes
}

/// The twin of a scenario of the full build.
fn full(store: &Store, snap: &Snapshot, layer: &Layer) -> Twin {
    let e = estate::build_scenario(store, snap, std::slice::from_ref(layer));
    e.expect("the scenario builds")
        .builder
        .build()
        .expect("the twin builds")
}

fn main() {
    // `cargo bench` passes `--bench`; there are no options to parse.
    let demo = std::env::var_os("RSIM_DELTA_DEMO")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../demos/enterprise"));
    let started = Instant::now();
    let tmp = tempfile::tempdir().expect("a temporary folder");
    if std::env::var_os("RSIM_DELTA_MODELS").is_some() {
        measure_models(tmp.path(), &demo);
        return;
    }
    let (hash, wrap) = (random(), random());
    let open = || Store::open(tmp.path().join("store"), Keys::new(hash, wrap)).expect("a store");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(rsim_collect::demo::seed(open(), &demo))
        .expect("the seed writes the demo store");
    let store = open();
    let snap = store
        .latest()
        .expect("the store reads")
        .expect("a snapshot");

    if std::env::var("RSIM_DELTA_WAN").as_deref() == Ok("1") {
        println!(
            "seed and open {:?}, cycle {}, {} devices",
            started.elapsed(),
            snap.manifest.cycle,
            snap.devices.len()
        );
        wan(&store, &snap);
        return;
    }
    let snapshot = || {
        let e = estate::build(&store, &snap).expect("the snapshot reads");
        e.builder.build().expect("the twin builds")
    };
    let on = |base: &estate::Base, twin: &Twin, layer: &Layer| {
        let layers = std::slice::from_ref(layer);
        let e = estate::build_scenario_on(base, twin, &store, &snap, layers, None);
        e.expect("the scenario builds")
            .builder
            .build()
            .expect("the twin builds")
    };
    let acl = Layer::Source(SourcePatch::MergeSnippet {
        device: "fra-dc-bl1".into(),
        section: "config".into(),
        text: "ip access-list DC-IN\n  5 permit tcp any 10.11.30.0/24 eq 1433\n".into(),
    });
    let port = Layer::parse("link-down par-acc1:GigabitEthernet1/0/2").expect("a layer");
    let cases = [
        ("merge-snippet, 1 ACL line of fra-dc-bl1", acl),
        ("link-down par-acc1:GigabitEthernet1/0/2", port),
    ];

    let prepared = || {
        let (e, b) = estate::build_for_changes(&store, &snap).unwrap();
        (e.builder.build().unwrap(), b)
    };
    // Check the exact edit and independently specified affected functions
    // before recording any timing or enabling allocator counters.
    let twin = snapshot();
    let first = Instant::now();
    let base = estate::base(&store, &snap, &twin).unwrap();
    let preparation = first.elapsed();
    let (once, ready) = prepared();
    assert_eq!(once.function_count(), twin.function_count());
    for ((_, layer), expected) in cases
        .iter()
        .zip(["fra-dc-bl1/acl-in/Ethernet1/1", "par-acc"])
    {
        let layers = std::slice::from_ref(layer);
        let reference = estate::build_scenario(&store, &snap, layers).unwrap();
        let held = estate::build_scenario_on(&base, &twin, &store, &snap, layers, None).unwrap();
        assert!(!held.reused.parsed.is_empty());
        let candidate =
            estate::build_scenario_on(&ready, &once, &store, &snap, layers, None).unwrap();
        rsim_test_support::delta::same(&reference, &candidate, &once).unwrap();
        assert_eq!(candidate.reused, held.reused);
        let target = rsim_test_support::delta::same(&reference, &held, &twin).unwrap();
        let changed = target.not_shared_with(&twin);
        assert!(!changed.is_empty());
        assert!(
            changed
                .iter()
                .all(|id| id.to_string().starts_with(expected))
        );
    }
    println!("first scenario base preparation {preparation:?}");
    drop((base, twin, once, ready));

    // The times, with no count of the heap.
    let snapshot_ms = time(snapshot);
    let prepared_ms = time(prepared);
    let twin = snapshot();
    let base_ms = time(|| estate::base(&store, &snap, &twin).expect("the base builds"));
    let base = estate::base(&store, &snap, &twin).expect("the base builds");
    let times: Vec<(f64, f64)> = cases
        .iter()
        .map(|(_, layer)| {
            let mut samples = [Vec::with_capacity(RUNS), Vec::with_capacity(RUNS)];
            for i in 0..RUNS {
                for arm in [i % 2, 1 - i % 2] {
                    let start = Instant::now();
                    let value = if arm == 0 {
                        full(&store, &snap, layer)
                    } else {
                        on(&base, &twin, layer)
                    };
                    samples[arm].push(start.elapsed().as_secs_f64() * 1000.0);
                    drop(value);
                }
            }
            for arm in &mut samples {
                arm.sort_by(f64::total_cmp);
            }
            (samples[0][RUNS / 2], samples[1][RUNS / 2])
        })
        .collect();
    drop(base);
    drop(twin);

    // The heap of 1 run of each build.
    COUNT.store(true, Ordering::Relaxed);
    println!(
        "scenario build on the demo store: median time of {RUNS} runs, heap of 1 run counted by the global allocator"
    );
    let (twin, h) = heap(snapshot);
    let note = format!(
        "{} devices, {} functions",
        twin.device_count(),
        twin.function_count()
    );
    row("snapshot twin", snapshot_ms, &h, &note);
    let (ready, h) = heap(prepared);
    row(
        "snapshot plus prepared base",
        prepared_ms,
        &h,
        "single pass",
    );
    drop(ready);
    let (base, h) = heap(|| estate::base(&store, &snap, &twin).expect("the base builds"));
    row("base of the scenarios", base_ms, &h, "");
    for ((name, layer), (full_ms, on_ms)) in cases.iter().zip(times) {
        println!("{name}");
        let (t, h) = heap(|| full(&store, &snap, layer));
        let new = t.not_shared_with(&twin).len();
        row(
            "  full build",
            full_ms,
            &h,
            &format!("{new} functions not shared"),
        );
        drop(t);
        let (t, h) = heap(|| on(&base, &twin, layer));
        let new = t.not_shared_with(&twin).len();
        row(
            "  build on the held base",
            on_ms,
            &h,
            &format!("{new} functions not shared"),
        );
        drop(t);
        let layers = std::slice::from_ref(layer);
        let e = estate::build_scenario_on(&base, &twin, &store, &snap, layers, None);
        let reused = e.expect("the scenario builds").reused;
        println!(
            "  {} of {} devices with the parsed input of the base take its final lowering, {} OSPF builds take the build of the base",
            reused.lowered.len(),
            reused.parsed.len(),
            reused.ospf
        );
    }
    COUNT.store(false, Ordering::Relaxed);
}

/// Check the withdrawal against both the full calculation and the expected
/// surviving session before enabling timing or allocation counters.
fn wan_preflight(store: &Store, snap: &Snapshot, layers: &[Layer]) {
    let before = estate::build(store, snap).unwrap();
    let prefix = "10.22.110.0/24".parse::<rsim_core::Prefix>().unwrap();
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    let second = ("fra-wan2".to_string(), "default".to_string());
    let lost = ip("10.250.0.3");
    assert_eq!(
        before.bgp_routing.as_ref().unwrap().installed[&second].next_hops[&prefix],
        [lost].into()
    );
    let twin = before.builder.build().unwrap();
    let base = estate::base(store, snap, &twin).unwrap();
    let held = estate::build_scenario_on(&base, &twin, store, snap, layers, None).unwrap();
    let full = estate::build_scenario_as(store, snap, layers, &["1".into()]).unwrap();
    let scenario = rsim_test_support::delta::same(&full, &held, &twin).unwrap();
    for target in [&held, &full] {
        let routes = target.bgp_routing.as_ref().unwrap();
        assert!(
            !routes
                .installed
                .get(&second)
                .is_some_and(|r| r.next_hops.values().any(|hops| hops.contains(&lost)))
        );
        let first = &routes.installed[&("fra-wan1".into(), "default".into())];
        assert_eq!(first.next_hops[&prefix], [ip("10.250.0.1")].into());
    }
    let header =
        rsim_core::Header::request(ip("10.22.110.21"), ip("10.11.10.11"), rsim_core::PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443);
    let shop = rsim_engine::Executor::new(&scenario)
        .run(&rsim_engine::Query::path(&scenario, &header))
        .unwrap();
    assert!(shop.branches().next().is_some());
    for (i, branch) in shop.branches().enumerate() {
        assert_eq!(branch.verdict.kind(), rsim_core::VerdictKind::Deliver);
        let reply = shop.reply_of(i).expect("shop reply must run");
        assert!(reply.branches().next().is_some());
        assert!(
            reply
                .branches()
                .all(|b| b.verdict.kind() == rsim_core::VerdictKind::Deliver)
        );
    }
    #[cfg(feature = "delta-metrics")]
    {
        drop(rsim_routing::bgp::converge::search_metrics::take());
        #[cfg(feature = "delta-routing")]
        let _ = rsim_ingest::routing_metrics::take();
    }
}

/// Keep the same phase order as the WAN integration control. Structural
/// equality by itself gives no evidence that the final routes converged.
fn wan(store: &Store, snap: &Snapshot) {
    fn phase<T>(name: &str, run: impl FnOnce() -> T) -> T {
        let start = Instant::now();
        let (value, memory) = heap(run);
        println!(
            "{name} {:?}, peak {} B, held {} B",
            start.elapsed(),
            memory.peak,
            memory.held
        );
        #[cfg(feature = "delta-routing")]
        println!(
            "{name} routing work {:?}",
            rsim_ingest::routing_metrics::take()
        );
        #[cfg(feature = "delta-metrics")]
        for counters in rsim_routing::bgp::converge::search_metrics::take() {
            println!("{name} {counters:?}");
        }
        value
    }
    let layers = [Layer::parse("link-down fra-wan2:TenGigE0/0/0/0").unwrap()];
    wan_preflight(store, snap, &layers);
    let counting = std::env::var("RSIM_DELTA_COUNT").as_deref() != Ok("0");
    println!("allocator counters enabled {counting}");
    COUNT.store(counting, Ordering::Relaxed);
    let builder = phase("base", || estate::build(store, snap).unwrap().builder);
    let twin = phase("base twin", || builder.build().unwrap());
    let base = phase("retained base", || {
        estate::base(store, snap, &twin).unwrap()
    });
    let held = phase("held", || {
        estate::build_scenario_on(&base, &twin, store, snap, &layers, None).unwrap()
    });
    let full = phase("full", || {
        estate::build_scenario_as(store, snap, &layers, &["1".into()]).unwrap()
    });
    let (scenario, cost) = phase("compare", || {
        rsim_test_support::delta::same_measured(&full, &held, &twin).expect("both twins must build")
    });
    let answer = phase("shop query", || {
        let header = rsim_core::Header::request(
            "10.22.110.21".parse().unwrap(),
            "10.11.10.11".parse().unwrap(),
            rsim_core::PROTO_TCP,
        )
        .with_src_port(40000)
        .with_dst_port(443);
        rsim_engine::Executor::new(&scenario)
            .run(&rsim_engine::Query::path(&scenario, &header))
            .unwrap()
    });
    COUNT.store(false, Ordering::Relaxed);
    for (i, b) in answer.branches().enumerate() {
        let reply = answer
            .reply_of(i)
            .map(|a| a.branches().map(|b| b.verdict.kind()).collect::<Vec<_>>());
        println!("branch {i} {:?}, reply {reply:?}", b.verdict.kind());
    }
    println!("{cost:?}");
    for (name, e) in [("held", &held), ("full", &full)] {
        let bgp = e.bgp_routing.as_ref().unwrap();
        let r = bgp.result.as_deref().unwrap().as_ref().unwrap();
        let steps: usize = r
            .groups
            .iter()
            .flat_map(|g| &g.parts)
            .map(|p| p.steps)
            .sum();
        println!(
            "{name} {:?}, {} affected keys, {} groups, {steps} search steps, {} sessions, {} observations",
            r.worst,
            r.affected.len(),
            r.groups.len(),
            bgp.input.sessions.len(),
            bgp.input.observed.len()
        );
    }
}

/// Count complete CLI models, including evidence and source handles. Keep
/// both scenario results alive to retain the same shared allocations.
fn measure_models(dir: &Path, demo: &Path) {
    use rsim_cli::model::{load_for_changes, load_on, load_store};
    let data = dir.join("data");
    let store = Store::open(
        data.join("store"),
        rsim_test_support::fixture_store::keys(&data),
    )
    .unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(rsim_collect::demo::seed(store, demo))
        .unwrap();
    let folder = data.to_str().unwrap();
    let edit = Layer::link_down_on("par-acc1".into(), "GigabitEthernet1/0/2".into());
    let acl = Layer::Source(SourcePatch::MergeSnippet {
        device: "fra-dc-bl1".into(),
        section: "config".into(),
        text: "ip access-list DC-IN\n  5 permit tcp any 10.11.30.0/24 eq 1433\n".into(),
    });
    // Initialize static tables and worker pools before counting.
    drop(load_store(folder).unwrap());
    for prepared in [false, true] {
        COUNT.store(true, Ordering::Relaxed);
        let (base, b) = heap(|| {
            if prepared {
                load_for_changes(folder, None)
            } else {
                load_store(folder)
            }
            .unwrap()
        });
        let (one, s) = heap(|| load_on(&base, folder, std::slice::from_ref(&edit), None).unwrap());
        let (two, t) = heap(|| load_on(&base, folder, std::slice::from_ref(&acl), None).unwrap());
        COUNT.store(false, Ordering::Relaxed);
        for (name, twin, h) in [("base", &base, b), ("port", &one, s), ("ACL", &two, t)] {
            println!(
                "prepared {prepared} {name} {} functions peak {} B retained {} B charge {} B",
                twin.function_count(),
                h.peak,
                h.held,
                twin.cache_bytes()
            );
        }
    }
}
