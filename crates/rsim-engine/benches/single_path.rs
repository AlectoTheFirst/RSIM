//! Single path query benchmark. Each iteration builds its query, as a real
//! query does.

use criterion::{Criterion, criterion_group, criterion_main};
use rsim_core::Header;
use rsim_engine::{Answer, ExecOptions, Executor, Query, ReplyResult, Twin};
use rsim_topologies::*;
use std::hint::black_box;

fn query(twin: &Twin, h: &Header, reply: bool) -> Query {
    let mut q = Query::path(twin, h);
    q.reply = reply;
    q
}

/// Prints the nodes that the run arenas, the reply arenas and the query
/// arena of an answer made.
fn report(name: &str, a: &Answer) {
    let runs = |a: &Answer| -> Vec<usize> {
        a.runs
            .iter()
            .map(|r| r.input.arena().local_nodes())
            .collect()
    };
    let replies: Vec<usize> = a
        .replies
        .iter()
        .filter_map(|r| match &r.result {
            ReplyResult::Ran(x) => Some(runs(x)),
            ReplyResult::NotRun(_) => None,
        })
        .flatten()
        .collect();
    eprintln!(
        "{name}: run nodes {:?}, reply run nodes {replies:?}, query nodes {}",
        runs(a),
        a.input.arena().local_nodes()
    );
}

fn bench(c: &mut Criterion) {
    if std::env::var_os("RSIM_HELD_PREDICATES").is_some() {
        let base = mini_enterprise(MiniOpts::default()).build().unwrap();
        for changed in [false, true] {
            for held in [false, true] {
                let name = format!("predicate base changed {changed} held {held}");
                c.bench_function(&name, |b| {
                    b.iter(|| {
                        let mut builder = mini_enterprise(MiniOpts {
                            unhandled_policy_rule: changed,
                            ..Default::default()
                        });
                        if held {
                            builder.share_twin(&base);
                        } else {
                            builder.share(base.shared_functions());
                        }
                        let twin = builder.build().unwrap();
                        assert_eq!(
                            std::sync::Arc::ptr_eq(twin.set_base(), base.set_base()),
                            held && !changed
                        );
                        black_box(twin)
                    })
                });
            }
        }
        return;
    }
    let opts = ExecOptions {
        check_contract: false,
        ..ExecOptions::default()
    };

    let mini = mini_enterprise(MiniOpts::default()).build().unwrap();
    let h = udp("172.31.10.20", 40000, "10.20.0.53", 53);
    let ex = Executor::with_options(&mini, opts);
    report(
        "mini-enterprise forward",
        &ex.run(&query(&mini, &h, false)).unwrap(),
    );
    report(
        "mini-enterprise forward+reply",
        &ex.run(&query(&mini, &h, true)).unwrap(),
    );
    c.bench_function("mini-enterprise guest->dns forward (21 steps)", |b| {
        b.iter(|| black_box(ex.run(&query(&mini, black_box(&h), false)).unwrap()))
    });
    c.bench_function("mini-enterprise guest->dns forward+reply (42 steps)", |b| {
        b.iter(|| black_box(ex.run(&query(&mini, black_box(&h), true)).unwrap()))
    });
    let mut stated = h.clone();
    stated.apply_defaults();
    report(
        "mini-enterprise forward+reply, unstated defaults",
        &ex.run(&query(&mini, &stated, true)).unwrap(),
    );
    c.bench_function(
        "mini-enterprise guest->dns forward, unstated defaults (21 steps)",
        |b| b.iter(|| black_box(ex.run(&query(&mini, black_box(&stated), false)).unwrap())),
    );
    c.bench_function(
        "mini-enterprise guest->dns forward+reply, unstated defaults (42 steps)",
        |b| b.iter(|| black_box(ex.run(&query(&mini, black_box(&stated), true)).unwrap())),
    );
    let ex_checked = Executor::with_options(
        &mini,
        ExecOptions {
            check_contract: true,
            ..ExecOptions::default()
        },
    );
    c.bench_function(
        "mini-enterprise guest->dns forward+reply, contract checks on",
        |b| b.iter(|| black_box(ex_checked.run(&query(&mini, black_box(&h), true)).unwrap())),
    );

    let chain10 = chain(10, 20, 100).build().unwrap();
    let h = tcp("10.254.0.10", 40000, "10.255.0.10", 443);
    let ex = Executor::with_options(&chain10, opts);
    report(
        "chain of 10 routers forward",
        &ex.run(&query(&chain10, &h, false)).unwrap(),
    );
    c.bench_function("chain of 10 routers forward (60 steps)", |b| {
        b.iter(|| black_box(ex.run(&query(&chain10, black_box(&h), false)).unwrap()))
    });

    let fans = fan_stages(3, 8).build().unwrap();
    let h = tcp("192.0.2.1", 40000, "198.51.100.1", 80);
    let ex = Executor::with_options(&fans, opts);
    let q = || Query::path(&fans, black_box(&h)).with_ingress("r1", "eth0");
    let a = ex.run(&q()).unwrap();
    let reply = a.reply_of(0).expect("the reply ran");
    eprintln!(
        "3 stages of 8-way ECMP: {:?} on {} paths, reply {:?} on {} paths, {} replies",
        a.verdict(),
        a.branch_count(),
        reply.verdict(),
        reply.branch_count(),
        a.replies.len()
    );
    c.bench_function(
        "3 stages of 8-way ECMP forward+reply (512 paths each way)",
        |b| b.iter(|| black_box(ex.run(&q()).unwrap())),
    );
}

criterion_group!(benches, bench);
criterion_main!(benches);
