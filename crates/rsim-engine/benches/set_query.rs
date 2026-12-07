//! Set query benchmark. Each iteration builds its query. Before the
//! measurement, the benchmark prints the parts, the branches, the nodes, the
//! freed nodes and the most node slots of each query.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use rsim_core::{PacketSet, SetSpec};
use rsim_engine::{Answer, ExecOptions, Executor, Query, Sweep, Twin};
use rsim_topologies::*;

fn query(twin: &Twin, spec: &SetSpec, reply: bool) -> Query {
    let arena = twin.arena(None);
    let mut q = Query::set(PacketSet::from_spec(&arena, spec));
    q.reply = reply;
    q
}

fn spec(src: &str, dst: &str, protocols: &[(u8, u8)]) -> SetSpec {
    SetSpec {
        src_ip: Some(vec![src.parse().unwrap()]),
        dst_ip: Some(vec![dst.parse().unwrap()]),
        protocol: Some(protocols.to_vec()),
        ..SetSpec::default()
    }
}

/// Prints the parts, the members of the parts, the branches, the runs, the
/// nodes made, the nodes that the sweeps freed and the most node slots of a
/// run arena of an answer.
fn report(name: &str, a: &Answer) {
    let arenas = || a.runs.iter().map(|r| r.input.arena());
    let nodes: usize = arenas().map(|x| x.local_nodes()).sum();
    let freed: usize = arenas().map(|x| x.freed_nodes()).sum();
    let peak = arenas().map(|x| x.node_slots()).max().unwrap_or(0);
    let members: usize = a.summary.iter().map(|p| p.packets.describe().len()).sum();
    let branches = a
        .runs
        .iter()
        .fold(0usize, |n, r| n.saturating_add(r.branch_count()));
    eprintln!(
        "{name}: {} parts, {members} members in the parts, {branches} branches, {} runs, \
         {nodes} nodes, {freed} freed, peak {peak} node slots",
        a.summary.len(),
        a.runs.len()
    );
}

fn bench(c: &mut Criterion) {
    let opts = ExecOptions {
        check_contract: false,
        ..ExecOptions::default()
    };
    let mini = mini_enterprise(MiniOpts::default()).build().unwrap();
    let ecmp_twin = ecmp().build().unwrap();
    let chain10 = chain(10, 20, 100).build().unwrap();
    let flood16 = wide_flood(16).build().unwrap();
    let cases: Vec<(&str, &Twin, SetSpec, bool)> = vec![
        (
            "mini-enterprise guest /24 to corp /24, tcp and udp, forward",
            &mini,
            spec("172.31.10.0/24", "10.20.0.0/24", &[(6, 6), (17, 17)]),
            false,
        ),
        (
            "mini-enterprise guest /24 to corp /24, tcp and udp, forward+reply",
            &mini,
            spec("172.31.10.0/24", "10.20.0.0/24", &[(6, 6), (17, 17)]),
            true,
        ),
        (
            "ecmp client /24 to server /24, all protocols, forward",
            &ecmp_twin,
            spec("10.1.0.0/24", "10.4.0.0/24", &[(0, 255)]),
            false,
        ),
        (
            "chain of 10 routers, client /24 to server /24, all protocols, forward",
            &chain10,
            spec("10.254.0.0/24", "10.255.0.0/24", &[(0, 255)]),
            false,
        ),
    ];
    for (name, twin, s, reply) in &cases {
        let ex = Executor::with_options(twin, opts);
        report(name, &ex.run(&query(twin, s, *reply)).unwrap());
        c.bench_function(name, |b| {
            b.iter(|| black_box(ex.run(&query(twin, black_box(s), *reply)).unwrap()))
        });
    }

    let flood_name = "wide-flood 16 ports, /27 to /27, tcp, forward";
    let flood_spec = spec("192.0.2.0/27", "192.0.2.0/27", &[(6, 6)]);
    let ex = Executor::with_options(&flood16, opts);
    report(
        flood_name,
        &ex.run(&query(&flood16, &flood_spec, false)).unwrap(),
    );
    let mut group = c.benchmark_group("wide-flood");
    group.sample_size(10);
    group.bench_function(flood_name, |b| {
        b.iter(|| {
            black_box(
                ex.run(&query(&flood16, black_box(&flood_spec), false))
                    .unwrap(),
            )
        })
    });
    // 1 run whose live nodes pass `Sweep::THRESHOLD`.
    let one_spec = spec("192.0.2.1/32", "192.0.2.0/27", &[(6, 6)]);
    for (sweep, label) in [
        (Sweep::default(), "default sweep"),
        (Sweep::Off, "no sweep"),
    ] {
        let name = format!("wide-flood 16 ports, 1 source to /27, tcp, forward, {label}");
        let ex = Executor::with_options(&flood16, ExecOptions { sweep, ..opts });
        report(&name, &ex.run(&query(&flood16, &one_spec, false)).unwrap());
        group.bench_function(&name, |b| {
            b.iter(|| {
                black_box(
                    ex.run(&query(&flood16, black_box(&one_spec), false))
                        .unwrap(),
                )
            })
        });
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
