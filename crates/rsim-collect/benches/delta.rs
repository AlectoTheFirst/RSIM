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

// The global allocator needs `unsafe`. It is only in this benchmark binary.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::time::Instant;

use rsim_engine::Twin;
use rsim_ingest::estate;
use rsim_ingest::scenario::{Layer, SourcePatch};
use rsim_store::{Keys, Snapshot, Store};

struct Counting;

/// True while the allocator counts.
static COUNT: AtomicBool = AtomicBool::new(false);
static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);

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
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../demo"));
    let started = Instant::now();
    let tmp = tempfile::tempdir().expect("a temporary folder");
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

    // The times, with no count of the heap.
    let snapshot_ms = time(snapshot);
    let twin = snapshot();
    let base_ms = time(|| estate::base(&store, &snap, &twin).expect("the base builds"));
    let base = estate::base(&store, &snap, &twin).expect("the base builds");
    let times: Vec<(f64, f64)> = cases
        .iter()
        .map(|(_, layer)| {
            let full_ms = time(|| full(&store, &snap, layer));
            (full_ms, time(|| on(&base, &twin, layer)))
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
        value
    }
    let counting = std::env::var("RSIM_DELTA_COUNT").as_deref() != Ok("0");
    println!("allocator counters enabled {counting}");
    COUNT.store(counting, Ordering::Relaxed);
    let builder = phase("base", || estate::build(store, snap).unwrap().builder);
    let twin = phase("base twin", || builder.build().unwrap());
    let base = phase("retained base", || {
        estate::base(store, snap, &twin).unwrap()
    });
    let layers = [Layer::parse("link-down fra-wan2:TenGigE0/0/0/0").unwrap()];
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
