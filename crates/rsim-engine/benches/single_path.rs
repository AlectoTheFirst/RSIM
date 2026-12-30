//! Single path query benchmark. Each iteration builds its query, as a real
//! query does.

use criterion::{Criterion, criterion_group, criterion_main};
use rsim_core::{Destination, Header, Verdict};
use rsim_engine::{Answer, ExecOptions, Executor, Query, ReplyResult, Twin};
use rsim_topologies::*;
use std::hint::black_box;

fn query(twin: &Twin, h: &Header, reply: bool) -> Query {
    let mut q = Query::path(twin, h);
    q.reply = reply;
    q
}

#[path = "support/query.rs"]
mod checks;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

fn report(name: &str, a: &Answer, recipient: &str, sender: Option<&str>, paths: usize) {
    let delivery = |id: &str| Verdict::Deliver(Destination::Endpoint(id.into()));
    let work = checks::preflight(a, sender.is_some());
    assert_eq!(a.verdict(), Some(&delivery(recipient)));
    assert_eq!(a.checked_branch_count(), Some(paths));
    if let Some(sender) = sender {
        assert_eq!(work.associations, paths);
        assert_eq!(work.unique_replies, 1);
        assert_eq!(work.reply_branches, paths);
        for reply in &a.replies {
            let ReplyResult::Ran(a) = &reply.result else {
                unreachable!()
            };
            assert_eq!(a.verdict(), Some(&delivery(sender)));
        }
    }
    eprintln!(
        "{name} paths={paths} reply_edges={} {work:?}",
        a.replies.len()
    );
}

fn bench(c: &mut Criterion) {
    run::report("single_path", false, false);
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
        "fra01-dns",
        None,
        1,
    );
    report(
        "mini-enterprise forward+reply",
        &ex.run(&query(&mini, &h, true)).unwrap(),
        "fra01-dns",
        Some("guest-client"),
        1,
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
        "fra01-dns",
        Some("guest-client"),
        1,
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
    report(
        "mini-enterprise contract checks",
        &ex_checked.run(&query(&mini, &h, true)).unwrap(),
        "fra01-dns",
        Some("guest-client"),
        1,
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
        "server",
        None,
        1,
    );
    c.bench_function("chain of 10 routers forward (60 steps)", |b| {
        b.iter(|| black_box(ex.run(&query(&chain10, black_box(&h), false)).unwrap()))
    });

    let fans = fan_stages(3, 8).build().unwrap();
    let h = tcp("192.0.2.1", 40000, "198.51.100.1", 80);
    let ex = Executor::with_options(&fans, opts);
    let q = || Query::path(&fans, black_box(&h)).with_ingress("r1", "eth0");
    let a = ex.run(&q()).unwrap();
    report("3 stages of 8-way ECMP", &a, "host", Some("host"), 512);
    c.bench_function(
        "3 stages of 8-way ECMP forward+reply (512 paths each way)",
        |b| b.iter(|| black_box(ex.run(&q()).unwrap())),
    );
}

criterion_group!(benches, bench);
criterion_main!(benches);
