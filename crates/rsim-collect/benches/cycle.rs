//! The classify and hash stage of one VyOS router, and a cycle of 10,000
//! routers with no change on a fake transport with no delay.
//! Set RSIM_CYCLE_VERIFY=1 for initial, unchanged, partially stale and
//! recovered cycles with the same devices. The table pass uses projected
//! ARP columns independently of routing. RSIM_CYCLE_COUNT=1 also records
//! requested heap bytes in this mode separately from timing.

#[path = "support/heap.rs"]
mod heap;

use std::sync::Arc;
use std::time::{Duration, Instant};

use criterion::{Criterion, criterion_group, criterion_main};
use rsim_collect::fake::FakeTransport;
use rsim_collect::vyos::{VyosSource, sections};
use rsim_collect::*;
use rsim_store::{Keys, Store};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/vyos/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn file(section: &str) -> &'static str {
    match section {
        "config" => "config.json",
        "version" => "version.txt",
        "links" => "links.json",
        "addresses" => "addresses.json",
        "neighbours" => "neighbours.json",
        "link_speeds" => "speeds.txt",
        "routes_ipv4" => "routes_ipv4.json",
        "bgp_sessions" => "bgp_sessions.json",
        _ => "routes_ipv6.json",
    }
}

fn device(id: &str) -> Device {
    Device {
        id: id.into(),
        vendor: Vendor::Vyos,
        address: "192.0.2.1".into(),
        credential: "lab".into(),
        site: None,
        capture_bgp: Default::default(),
        route: Default::default(),
        interval: Duration::ZERO,
    }
}

fn capture(id: &str) -> Capture {
    Capture {
        device: device(id),
        collected_at: 1,
        sections: sections()
            .into_iter()
            .map(|spec| RawSection {
                result: Ok(fixture(file(spec.name))),
                spec,
            })
            .collect(),
    }
}

fn classify_bench(c: &mut Criterion) {
    let keys = Keys::new([1; 32], [2; 32]);
    let cap = capture("r1");
    let none = |_: &rsim_store::Hash| None;
    let first = classify(&keys, &cap, None, false, &none);
    let prev = rsim_store::DeviceManifest {
        device: "r1".into(),
        vendor: "vyos".into(),
        collected_at: 1,
        sections: first.sections.clone(),
        tables: Default::default(),
        management_address: None,
        console_site: None,
        ssh_host_key: None,
        other_names: Vec::new(),
        ha: rsim_store::HaSetting::None,
        capture_bgp: Some(cap.device.capture_bgp),
    };
    c.bench_function("classify_unchanged", |b| {
        b.iter(|| classify(&keys, &cap, Some(&prev), false, &none))
    });
    c.bench_function("classify_new", |b| {
        b.iter(|| classify(&keys, &cap, None, false, &none))
    });
}

fn cycle_bench(c: &mut Criterion) {
    const N: usize = 10_000;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let devices: Vec<Device> = (0..N).map(|i| device(&format!("r{i:05}"))).collect();
    for d in &devices {
        for s in sections() {
            t.reply(&d.id, &s.command, Ok(fixture(file(s.name))));
        }
    }
    let mut key = [[0u8; 32]; 2];
    key.iter_mut().for_each(|k| getrandom::fill(k).unwrap());
    let store = Store::open(dir.path(), Keys::new(key[0], key[1])).unwrap();
    let schedule = Schedule {
        full_interval: Duration::from_secs(1 << 30),
        ..Schedule::default()
    };
    let mut col = Collector::new(
        store,
        Box::new(devices),
        schedule,
        Limits::default(),
        Arc::new(TokioClock::system()),
    )
    .unwrap()
    .with_source(Arc::new(VyosSource::new(t.clone())));
    let verify = std::env::var_os("RSIM_CYCLE_VERIFY").is_some();
    let count = verify && std::env::var_os("RSIM_CYCLE_COUNT").is_some();
    let cycle = |col: &mut Collector, name: &str| {
        use std::sync::atomic::Ordering;
        let before = heap::LIVE.load(Ordering::Relaxed);
        heap::PEAK.store(before, Ordering::Relaxed);
        heap::COUNT.store(count, Ordering::Relaxed);
        let start = Instant::now();
        let report = rt.block_on(col.run_cycle()).unwrap();
        heap::COUNT.store(false, Ordering::Relaxed);
        if count {
            eprintln!(
                "{name}: heap peak {}, retained {} bytes above entry",
                heap::PEAK.load(Ordering::Relaxed) - before,
                heap::LIVE.load(Ordering::Relaxed) - before
            );
        } else {
            eprintln!("{name}: {} devices in {:?}", report.due, start.elapsed());
        }
        report
    };
    let first = cycle(&mut col, "initial");
    assert_eq!(first.changed.len(), N);
    if verify {
        let ids: Vec<_> = (0..N).map(|i| format!("r{i:05}")).collect();
        let check = |r: &CycleReport| {
            assert_eq!(r.due, N);
            assert!(r.failed.is_empty());
            assert_eq!(r.collected, ids);
        };
        check(&first);
        let same = cycle(&mut col, "unchanged");
        check(&same);
        assert!(same.snapshot.is_none());
        let command = sections()
            .into_iter()
            .find(|s| s.name == "neighbours")
            .unwrap()
            .command;
        let (_keys, base) = rsim_test_support::fixture_store::temporary();
        let topology = format!("store:{}", base.display());
        let table = || {
            // Isolate the table reader from routing and endpoint inference.
            let store = Store::open_read(dir.path(), Keys::new(key[0], key[1])).unwrap();
            let snapshot = store.latest().unwrap().unwrap();
            let mut t = rsim_cli::commands::load(&topology).unwrap();
            t.source = Some(rsim_cli::sources::SourceStore::new(store, snapshot));
            t
        };
        let rows = |t: &rsim_cli::commands::Loaded| {
            let mut selection = rsim_contract::table::Selection {
                columns: Some(
                    ["device", "ip", "mac", "provenance"]
                        .map(String::from)
                        .to_vec(),
                ),
                limit: Some(1000),
                ..Default::default()
            };
            let mut out = Vec::new();
            loop {
                let page = rsim_cli::tables::show("store", t, "arp", &selection).unwrap();
                out.extend(page.rows);
                selection.cursor = page.next_cursor;
                if selection.cursor.is_none() {
                    assert_eq!(out.len(), page.total);
                    return out;
                }
            }
        };
        let fresh = table();
        let before = rows(&fresh);
        let per = before.len() / N;
        assert!(per > 0);
        assert_eq!(before.len(), per * N);
        for (id, group) in ids.iter().zip(before.chunks(per)) {
            assert!(group.iter().all(|r| {
                r[0] == *id
                    && r[3][0]
                        .as_str()
                        .unwrap()
                        .starts_with(&format!("{id}/neighbours@"))
            }));
            assert!(
                group
                    .iter()
                    .any(|r| r[1] == "192.0.2.10" && r[2] == "00:00:5e:00:53:10")
            );
        }
        assert_eq!(rows(&table()), before);
        for id in ids.iter().step_by(100) {
            t.reply(id, &command, Err(TransportError::Timeout));
        }
        let partial = cycle(&mut col, "partial");
        check(&partial);
        assert!(partial.snapshot.is_some());
        let stale = table();
        let after = rows(&stale);
        assert!(
            after.iter().eq(before
                .chunks(per)
                .enumerate()
                .filter(|(i, _)| i % 100 != 0)
                .flat_map(|(_, r)| r))
        );
        for id in ids.iter().step_by(100) {
            t.reply(id, &command, Ok(fixture("neighbours.json")));
        }
        col.request(ids.iter().step_by(100).cloned());
        let recovered = cycle(&mut col, "recovered");
        check(&recovered);
        assert!(recovered.snapshot.is_some());
        assert_eq!(rows(&table()), before);
        assert_eq!(rows(&stale), after);
        assert_eq!(rows(&fresh), before);
        eprintln!(
            "4 cycles, {N} ordered results per cycle, ARP rows cold/warm {}, partial {}, recovered {}",
            before.len(),
            after.len(),
            before.len()
        );
        return;
    }
    let mut g = c.benchmark_group("cycle");
    g.sample_size(10);
    g.bench_function("10k_unchanged", |b| {
        b.iter(|| {
            let r = rt.block_on(col.run_cycle()).unwrap();
            assert_eq!((r.due, r.snapshot), (N, None));
        })
    });
    g.finish();
}

criterion_group!(benches, classify_bench, cycle_bench);
criterion_main!(benches);
