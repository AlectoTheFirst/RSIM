//! Set `RSIM_SCALE_COUNT=0` for timing without heap accounting or the heap cap.
//! The scale benchmark: a generated estate of `RSIM_SCALE_PERCENT` % of
//! 10,000 routers, 1,000 firewalls with 60,000 rules and 60,000 endpoints
//! (default 1 %). A counting allocator measures the live heap bytes and the
//! peak above the start of each measure.
//!
//! The benchmark prints the generation and build times and the heap of the
//! twin, the time of a path query and of a set query, and the time and
//! peak heap of requests of the table `fib`: a first page of 100 rows with
//! the heap that the request holds, a second page of 100 rows, a page of
//! one device, a prefix projection, a page sorted by prefix, and
//! all rows as JSON. `RSIM_SCALE_PHASES` selects the parts, a list of `twin`,
//! `path`, `set`, `table` and `fulltable`. Add `joins` to measure a store
//! with MAC rows across 16 devices and neighbours on another device. Compare
//! `fulltable` with `RSIM_SCALE_FULL_ROUTERS=0` and `1` in fresh processes
//! for the heap of one full table. `RSIM_SCALE_FILL=0` builds the route tables
//! with only the routes of the estate. When the live heap passes
//! `RSIM_SCALE_CAP_GIB` GiB (default 12), the process stops.

// The global allocator needs `unsafe`. It is only in this benchmark binary.
#![allow(unsafe_code)]

#[path = "support/pages.rs"]
mod pages;

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use rsim_cli::commands::Loaded;
use rsim_cli::tables;
use rsim_contract::table::Selection;
use rsim_contract::twin::TwinJson;
use rsim_core::{
    Destination, Header, PROTO_TCP, PROTO_UDP, PacketSet, SetSpec, Verdict, VerdictKind,
};
use rsim_engine::{Answer, ExecOptions, Executor, Query, ReplyResult, ReturnTarget, Twin};
use rsim_functions::RouteLookup;
use rsim_topologies::{ScaleOpts, dmz_network, scale_estate, server, user, user_network};

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;
use capped::{CAP, COUNT, LIVE, PEAK, reset_peak};

fn page_measurement(took: Duration, peak: isize, returned: usize, held: Option<isize>) -> String {
    if !COUNT.load(Ordering::Relaxed) {
        return format!("us={}", took.as_micros());
    }
    let held = held.map(|n| format!(" held_bytes={n}")).unwrap_or_default();
    format!("peak_bytes={peak} ({}){held}", pages::cost(peak, returned))
}

fn live() -> isize {
    LIVE.load(Ordering::Relaxed)
}

fn mib(b: isize) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok()
}

fn out(line: String) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{line}");
    let _ = o.flush();
}

/// The median time of `n` runs after one warm-up run.
fn median(n: usize, mut f: impl FnMut()) -> Duration {
    f();
    let mut v: Vec<Duration> = (0..n)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed()
        })
        .collect();
    out(format!(
        "samples_ns={:?}",
        v.iter().map(Duration::as_nanos).collect::<Vec<_>>()
    ));
    v.sort();
    v[n / 2]
}

fn kinds(a: &Answer) -> Vec<String> {
    a.summary
        .iter()
        .map(|p| match p.summary.kind() {
            Some(VerdictKind::Deliver) => "deliver".to_string(),
            Some(VerdictKind::Exit) => "exit".to_string(),
            Some(VerdictKind::Drop) => "drop".to_string(),
            Some(VerdictKind::Unknown) => "unknown".to_string(),
            None => "depends on the path".to_string(),
        })
        .collect()
}

/// Count the installed prefixes and paths independently of the builder.
fn installed(twin: &Twin) -> (usize, usize, usize) {
    let (mut ipv4, mut ipv6, mut paths) = (0, 0, 0);
    for function in twin.functions() {
        let any: &dyn std::any::Any = function.as_ref();
        let Some(lookup) = any.downcast_ref::<RouteLookup>() else {
            continue;
        };
        for route in lookup.tables.values().flat_map(|table| table.ordered()) {
            if route.prefix.addr().is_ipv4() {
                ipv4 += 1;
            } else {
                ipv6 += 1;
            }
            paths += route.group.next_hops.len();
        }
    }
    (ipv4, ipv6, paths)
}

fn check_path(answer: &Answer, src: usize, dst: usize, reply: bool) {
    let server = Verdict::Deliver(Destination::Endpoint(
        format!("s{dst:04}-srv1").as_str().into(),
    ));
    let sender = Verdict::Deliver(Destination::Endpoint(
        format!("s{src:04}-u05").as_str().into(),
    ));
    assert!(answer.branch_count() > 0);
    assert_eq!(answer.replies.is_empty(), !reply);
    for branch in answer.branches() {
        assert_eq!(branch.verdict, &server);
        if reply {
            let Some(ReplyResult::Ran(back)) = answer.reply_for(&branch) else {
                panic!("missing reply on path {}", branch.index);
            };
            assert!(back.branch_count() > 0);
            for ret in back.branches() {
                assert_eq!(ret.verdict, &sender);
                assert_eq!(
                    back.runs[ret.run].return_target(ret.end),
                    ReturnTarget::Sender
                );
            }
        }
    }
}

/// Compare the ordered stream with the installed tables without retaining
/// a second copy of the estate or relying on the cursor to count matches.
fn verify_pages(loaded: &Loaded) {
    let mut tables = BTreeMap::new();
    for f in loaded.twin.functions() {
        let any: &dyn std::any::Any = f.as_ref();
        if let Some(lookup) = any.downcast_ref::<RouteLookup>() {
            for (vrf, table) in &lookup.tables {
                let key = (f.device().unwrap().as_str(), vrf.as_str());
                assert!(
                    tables.insert(key, table).is_none(),
                    "unexpected duplicate FIB {key:?}"
                );
            }
        }
    }
    let count = tables.values().map(|fib| fib.len()).sum::<usize>();
    let mut expected = tables
        .into_iter()
        .flat_map(|((device, vrf), table)| table.ordered().map(move |route| (device, vrf, route)));
    let mut selection = Selection::default();
    let mut seen = 0;
    loop {
        let page = tables::show("scale", loaded, "fib", &selection).unwrap();
        assert_eq!(page.total, count);
        for row in &page.rows {
            let (device, vrf, route) = expected.next().expect("extra FIB row");
            assert_eq!(row[0], device);
            assert_eq!(row[1], vrf);
            assert_eq!(row[2], route.prefix.to_string());
            let mut hops = route
                .group
                .next_hops
                .iter()
                .map(|h| match h.gateway {
                    Some(ip) => format!("{ip}@{}", h.interface),
                    None => h.interface.to_string(),
                })
                .collect::<Vec<_>>();
            if route.group.discard {
                hops.push("discard".into());
            }
            if let Some(w) = &route.group.withdrawal {
                hops.push(w.description());
            }
            assert_eq!(
                row[5],
                serde_json::json!(hops),
                "{device} {vrf} {}",
                route.prefix
            );
            seen += 1;
        }
        let Some(next) = page.next_cursor else { break };
        assert!(!page.rows.is_empty() && seen < count);
        selection.cursor = Some(next);
    }
    assert_eq!(seen, count);
    assert!(expected.next().is_none());
}

fn main() {
    let count = std::env::var("RSIM_SCALE_COUNT").as_deref() != Ok("0");
    COUNT.store(count, Ordering::Relaxed);
    run::report("scale", count, false);
    let percent: f64 = env("RSIM_SCALE_PERCENT")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1.0);
    let phases: Vec<String> = env("RSIM_SCALE_PHASES")
        .unwrap_or_else(|| "twin,path,set,table,fulltable".into())
        .split(',')
        .map(str::to_string)
        .collect();
    let on = |p: &str| phases.iter().any(|x| x == p);
    let cap_gib: f64 = env("RSIM_SCALE_CAP_GIB")
        .and_then(|v| v.parse().ok())
        .unwrap_or(12.0);
    CAP.store(
        (cap_gib * 1024.0 * 1024.0 * 1024.0) as isize,
        Ordering::Relaxed,
    );
    if on("joins") {
        joins();
        if phases.len() == 1 {
            return;
        }
    }
    let mut opts = ScaleOpts::percent(percent);
    opts.fill_tables = env("RSIM_SCALE_FILL").as_deref() != Some("0");
    out(format!("scale {percent} %: {opts:?}"));

    if on("fulltable") {
        // A single arm per process keeps allocator and worker startup symmetric.
        let routers = match env("RSIM_SCALE_FULL_ROUTERS").as_deref() {
            None | Some("1") => 1,
            Some("0") => 0,
            _ => panic!("RSIM_SCALE_FULL_ROUTERS must be 0 or 1"),
        };
        let before = reset_peak();
        let start = Instant::now();
        let estate = rsim_topologies::scale_estate_control(ScaleOpts {
            sites: 2,
            fill_tables: true,
            full_table_routers: routers,
            ..opts
        });
        let twin = estate.builder.build().unwrap();
        let bytes = live() - before;
        let peak = PEAK.load(Ordering::Relaxed) - before;
        std::hint::black_box((&twin, &estate.counts));
        out(format!(
            "full table control {routers}, {} routes, {} full table routes, live heap {bytes} B, peak heap {peak} B, {:?}",
            estate.counts.routes,
            estate.counts.full_table_routes,
            start.elapsed()
        ));
        drop(twin);
        if phases.len() == 1 {
            return;
        }
    }

    let start = reset_peak();
    let t = Instant::now();
    let estate = scale_estate(opts);
    let generated = t.elapsed();
    let builder_bytes = live() - start;
    let c = estate.counts;
    let t = Instant::now();
    let twin: Twin = estate.builder.build().unwrap();
    let built = t.elapsed();
    let twin_bytes = live() - start;
    let build_peak = PEAK.load(Ordering::Relaxed) - start;
    let devices = twin.device_count();
    assert_eq!(c.routers, 10 * opts.sites);
    assert_eq!(c.hubs, opts.sites.div_ceil(25).max(2));
    assert_eq!(c.firewalls, opts.sites);
    assert_eq!(c.rules, 60 * opts.sites);
    assert_eq!(devices, c.routers + c.firewalls);
    assert_eq!(twin.endpoints().count(), 60 * opts.sites);
    let (v4, v6, paths) = installed(&twin);
    assert_eq!(v4 + v6, c.routes);
    out(format!(
        "large-table attempts ipv4={} ipv6={} added_prefixes={} all_tables ipv4={v4} ipv6={v6} next_hops={paths}",
        c.full_table_routers * opts.full_table.0,
        c.full_table_routers * opts.full_table.1,
        c.full_table_routes
    ));
    out(format!(
        "estate: {} sites, {} hubs, {} routers, {} firewalls, {} rules, {} endpoints, {} routes ({} in {} full tables), {:.0} routes per router without the full tables",
        c.sites,
        c.hubs,
        c.routers,
        c.firewalls,
        c.rules,
        c.endpoints,
        c.routes,
        c.full_table_routes,
        c.full_table_routers,
        (c.routes - c.full_table_routes) as f64 / (c.routers + c.firewalls) as f64
    ));
    out(format!(
        "twin: {} devices, {} functions; generation {:.2} s, builder heap {:.1} MiB; build {:.2} s; twin heap {:.1} MiB ({:.1} KiB per device), peak {:.1} MiB",
        devices,
        twin.function_count(),
        generated.as_secs_f64(),
        mib(builder_bytes),
        built.as_secs_f64(),
        mib(twin_bytes),
        twin_bytes as f64 / 1024.0 / devices as f64,
        mib(build_peak)
    ));
    if !on("twin") && !on("path") && !on("set") && !on("table") {
        return;
    }

    let opts_exec = ExecOptions {
        check_contract: false,
        ..ExecOptions::default()
    };
    let ex = Executor::with_options(&twin, opts_exec);
    let (src_site, dst_site) = (c.sites - 1, c.sites / 2);
    let (src_access, src_vlan, src) = user(src_site, 5);
    let dst = server(dst_site, 1);

    if on("path") {
        let h = Header::request(src, dst, PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(2);
        for reply in [false, true] {
            let mut q = Query::path(&twin, &h);
            q.reply = reply;
            let a = ex.run(&q).unwrap();
            check_path(&a, src_site, dst_site, reply);
            let branches: Vec<_> = a.branches().collect();
            let steps: usize = branches.iter().map(|b| b.steps.len()).max().unwrap_or(0);
            let took = median(20, || {
                let mut q = Query::path(&twin, &h);
                q.reply = reply;
                std::hint::black_box(ex.run(&q).unwrap());
            });
            out(format!(
                "path query {src} -> {dst} tcp 443{}: {:?}, {} branches, {} replies, at most {steps} steps in a branch, median {:.3} ms",
                if reply { " with the reply" } else { "" },
                kinds(&a),
                branches.len(),
                a.replies.len(),
                took.as_secs_f64() * 1e3
            ));
        }
    }

    if on("set") {
        let spec = SetSpec {
            src_ip: Some(vec![user_network(src_site, src_access, src_vlan)]),
            dst_ip: Some(vec![dmz_network(dst_site)]),
            protocol: Some(vec![(PROTO_TCP, PROTO_TCP), (PROTO_UDP, PROTO_UDP)]),
            ..SetSpec::default()
        };
        let query = || {
            let arena = twin.arena(None);
            Query::set(PacketSet::from_spec(&arena, &spec))
        };
        let a = ex.run(&query()).unwrap();
        let nodes: usize = a.runs.iter().map(|r| r.input.arena().local_nodes()).sum();
        let before = reset_peak();
        let took = median(5, || {
            std::hint::black_box(ex.run(&query()).unwrap());
        });
        out(format!(
            "set query {} -> {} tcp and udp: {} parts {:?}, {} branches, {nodes} nodes, median {:.3} ms, peak heap {:.1} MiB",
            user_network(src_site, src_access, src_vlan),
            dmz_network(dst_site),
            a.summary.len(),
            kinds(&a),
            a.branches().count(),
            took.as_secs_f64() * 1e3,
            mib(PEAK.load(Ordering::Relaxed) - before)
        ));
    }

    if on("table") {
        let loaded = Loaded {
            twin,
            identity: TwinJson::builtin("scale").unwrap(),
            coverage: BTreeMap::new(),
            bgp: BTreeMap::new(),
            facts: BTreeMap::new(),
            seen: Vec::new(),
            fabric: BTreeMap::new(),
            mtu: BTreeMap::new(),
            guard: BTreeMap::new(),
            unguarded: BTreeMap::new(),
            validation: Default::default(),
            ospf_guard: BTreeMap::new(),
            guests: Vec::new(),
            tables: Default::default(),
            source: None,
            previews: Vec::new(),
            control: Default::default(),
            links: Default::default(),
            channels: Default::default(),
            member_links: Default::default(),
            scenario_base: Default::default(),
        };
        let page = Selection {
            limit: Some(100),
            ..Selection::default()
        };
        let before = reset_peak();
        let t = Instant::now();
        let r = tables::show("scale", &loaded, "fib", &page).unwrap();
        let took = t.elapsed();
        let peak = PEAK.load(Ordering::Relaxed) - before;
        let held = live() - before;
        out(format!(
            "fib cold page returned={} matches={} {}",
            r.rows.len(),
            r.total,
            page_measurement(took, peak, r.rows.len(), Some(held)),
        ));
        let other = rsim_cli::model::load("leaf-spine").unwrap();
        let other_page = tables::show("leaf-spine", &other, "fib", &page).unwrap();
        assert!(!other_page.rows.is_empty());
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            serde_json::to_value(tables::show("scale", &loaded, "fib", &page).unwrap()).unwrap()
        );
        drop((other, other_page));
        verify_pages(&loaded);
        let Some(device) = r
            .rows
            .first()
            .and_then(|row| row.first())
            .and_then(|v| v.as_str())
            .map(str::to_owned)
        else {
            assert_eq!(r.total, 0);
            let export = pages::export(|sel| tables::show("scale", &loaded, "fib", sel).unwrap());
            out(format!("fib export {export:?}"));
            return;
        };
        drop(r);
        let mut device_page = page.clone();
        device_page
            .filters
            .insert("device".into(), vec![device.clone()]);
        let sorted = Selection {
            sort: Some(vec!["-prefix".into()]),
            ..page.clone()
        };
        let projected = Selection {
            columns: Some(vec!["prefix".into()]),
            ..device_page.clone()
        };
        for (what, sel) in [
            ("warm page", &page),
            ("device", &device_page),
            ("device prefix projection", &projected),
            ("sorted by -prefix", &sorted),
        ] {
            let before = reset_peak();
            let t = Instant::now();
            let r = tables::show("scale", &loaded, "fib", sel).unwrap();
            let took = t.elapsed();
            out(format!(
                "fib {what} returned={} matches={} {}",
                r.rows.len(),
                r.total,
                page_measurement(
                    took,
                    PEAK.load(Ordering::Relaxed) - before,
                    r.rows.len(),
                    Some(live() - before)
                )
            ));
        }
        let before = reset_peak();
        let t = Instant::now();
        let r = tables::show("scale", &loaded, "fib", &Selection::default()).unwrap();
        let json = serde_json::to_vec(&r).unwrap();
        let took = t.elapsed();
        let peak = PEAK.load(Ordering::Relaxed) - before;
        out(format!(
            "fib JSON page returned={} matches={} json_bytes={} {}",
            r.rows.len(),
            r.total,
            json.len(),
            page_measurement(took, peak, r.rows.len(), None)
        ));
        drop((r, json));
        let before = reset_peak();
        let t = Instant::now();
        let export = pages::export(|sel| tables::show("scale", &loaded, "fib", sel).unwrap());
        let took = t.elapsed();
        let peak = PEAK.load(Ordering::Relaxed) - before;
        out(format!(
            "fib JSON export pages={} returned={} matches={} json_bytes={} {}",
            export.pages,
            export.rows,
            export.matches,
            export.bytes,
            page_measurement(took, peak, export.rows, None),
        ));
    }
}

fn joins() {
    use rsim_test_support::fixture_store;
    let (root, _) = fixture_store::temporary();
    let dir = root.path().join("joins");
    fixture_store::write_mac_estate(&dir, 16, 1024);
    let topology = format!("store:{}", dir.display());
    let loaded = rsim_cli::commands::load(&topology).unwrap();
    let mut scoped = Selection {
        columns: Some(vec!["mac".into(), "port".into()]),
        filters: BTreeMap::from([("device".into(), vec!["switch1".into()])]),
        limit: Some(100),
        ..Default::default()
    };
    let measure = |what, selection: &Selection, matches| {
        let before = reset_peak();
        let start = Instant::now();
        let page = tables::show(&topology, &loaded, "mac", selection).unwrap();
        let measured = page_measurement(
            start.elapsed(),
            PEAK.load(Ordering::Relaxed) - before,
            page.rows.len(),
            Some(live() - before),
        );
        assert_eq!(page.total, matches);
        assert_eq!(page.rows.len(), 100);
        out(format!(
            "mac {what} returned={} matches={} {measured}",
            page.rows.len(),
            page.total
        ));
    };
    measure("projected device", &scoped, 1024);
    let before = reset_peak();
    let start = Instant::now();
    let empty = tables::search_permitted(&topology, &loaded, "mac:02:00:00:00:00:ff", |name| {
        name == "mac"
    })
    .unwrap();
    let measured = page_measurement(
        start.elapsed(),
        PEAK.load(Ordering::Relaxed) - before,
        0,
        Some(live() - before),
    );
    assert!(empty.groups.is_empty());
    out(format!("mac absent returned=0 matches=0 {measured}"));
    scoped.columns = Some(vec!["mac".into(), "ip".into(), "ip_reason".into()]);
    measure("device addresses", &scoped, 1024);
    measure("warm device addresses", &scoped, 1024);
    scoped.filters.clear();
    measure("all device addresses", &scoped, 16 * 1024);
    scoped.limit = None;
    for format in ["csv", "parquet"] {
        let before = reset_peak();
        let start = Instant::now();
        let (bytes, _) = tables::export(&loaded, "mac", format, &scoped).unwrap();
        let measured = page_measurement(
            start.elapsed(),
            PEAK.load(Ordering::Relaxed) - before,
            16 * 1024,
            Some(live() - before),
        );
        out(format!(
            "mac {format} returned=16384 bytes={} {measured}",
            bytes.len()
        ));
    }
}
