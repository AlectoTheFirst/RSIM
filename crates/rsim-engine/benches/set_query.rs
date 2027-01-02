//! Each iteration builds its query. Check the answer and count retained arenas before timing.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use rsim_core::{Destination, PacketSet, ReasonCode, SetSpec, Verdict, VerdictKind};
use rsim_engine::{Answer, ExecOptions, Executor, Query, ReplyResult, Summary, Sweep, Twin};
use rsim_topologies::*;

#[path = "support/query.rs"]
mod checks;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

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

#[derive(Clone, Copy)]
enum Case {
    Mini,
    Ecmp,
    Chain,
    Flood,
    OneSource,
}

fn report(name: &str, a: &Answer, case: Case, replies: bool) {
    use VerdictKind::{Deliver, Drop, Unknown};
    let work = checks::preflight(a, replies);
    let kinds = |a: &Answer| {
        a.summary
            .iter()
            .map(|p| p.summary.kind())
            .collect::<Vec<_>>()
    };
    let (parts, branches) = match case {
        Case::Mini => (
            vec![Some(Drop), Some(Deliver), Some(Drop), Some(Deliver)],
            8,
        ),
        Case::Ecmp => {
            assert_eq!(
                a.summary[0].summary,
                Summary::DependsOnPath([Deliver, Drop].into())
            );
            (vec![None, Some(Deliver), Some(Drop), Some(Drop)], 10)
        }
        Case::Chain => (vec![Some(Deliver), Some(Drop)], 4),
        Case::Flood => {
            let mut parts = vec![Some(Unknown), Some(Drop)];
            parts.extend([Some(Deliver); 9]);
            parts.extend([Some(Drop); 7]);
            parts.extend([Some(Unknown); 2]);
            (parts, 2065)
        }
        Case::OneSource => {
            let mut parts = vec![Some(Unknown), Some(Drop)];
            parts.extend([Some(Deliver); 8]);
            (parts, 129)
        }
    };
    assert_eq!(kinds(a), parts, "{name}");
    assert_eq!(a.checked_branch_count(), Some(branches), "{name}");
    for branch in a.branches() {
        match branch.verdict {
            Verdict::Deliver(_) => {}
            Verdict::Drop(reason) => assert!(matches!(
                reason.code,
                ReasonCode::Denied | ReasonCode::NoNeighbour
            )),
            Verdict::Unknown(reason) if matches!(case, Case::Flood | Case::OneSource) => {
                assert!(matches!(
                    reason.code,
                    ReasonCode::NoLink | ReasonCode::UnknownAttribute
                ));
            }
            verdict => panic!("{name} has unexpected verdict {verdict:?}"),
        }
    }
    if replies {
        assert_eq!(work.associations, 4);
        assert_eq!(a.replies.len(), 4);
        let mut categories = [0; 2];
        for branch in a
            .branches()
            .filter(|b| matches!(b.verdict, Verdict::Deliver(_)))
        {
            let Some(ReplyResult::Ran(a)) = a.reply_for(&branch) else {
                panic!("missing reply for {:?}", branch.end)
            };
            let requests = branch.packets.project_original();
            let guest = requests.in_prefix(rsim_core::AddrField::Src, &pfx("172.31.10.20/32"));
            let known_guest = !guest.is_empty();
            if known_guest {
                assert_eq!(guest, requests);
            }
            categories[usize::from(known_guest)] += 1;
            if !known_guest {
                assert_eq!(kinds(a), [Some(Drop), Some(Deliver)]);
                assert!(
                    matches!(a.summary[0].summary.verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::NoNeighbour)
                );
                assert_eq!(
                    a.summary[1].summary.verdict(),
                    Some(&Verdict::Deliver(Destination::Device(
                        "fra01-fgt-01".into()
                    )))
                );
            } else {
                assert_eq!(
                    a.verdict(),
                    Some(&Verdict::Deliver(Destination::Endpoint(
                        "guest-client".into()
                    )))
                );
            }
        }
        assert_eq!(categories, [2, 2]);
    }
    let members: usize = a.summary.iter().map(|p| p.packets.describe().len()).sum();
    eprintln!(
        "{name} parts={} members={members} branches={branches} runs={} reply_edges={} {work:?}",
        a.summary.len(),
        a.runs.len(),
        a.replies.len()
    );
}

fn bench(c: &mut Criterion) {
    run::report("set_query", false, false);
    let opts = ExecOptions {
        check_contract: false,
        ..ExecOptions::default()
    };
    let mini = mini_enterprise(MiniOpts::default()).build().unwrap();
    let ecmp_twin = ecmp().build().unwrap();
    let chain10 = chain(10, 20, 100).build().unwrap();
    let flood16 = wide_flood(16).build().unwrap();
    let cases = [
        (
            "mini-enterprise guest /24 to corp /24, tcp and udp, forward",
            &mini,
            Case::Mini,
            spec("172.31.10.0/24", "10.20.0.0/24", &[(6, 6), (17, 17)]),
            false,
        ),
        (
            "mini-enterprise guest /24 to corp /24, tcp and udp, forward+reply",
            &mini,
            Case::Mini,
            spec("172.31.10.0/24", "10.20.0.0/24", &[(6, 6), (17, 17)]),
            true,
        ),
        (
            "ecmp client /24 to server /24, all protocols, forward",
            &ecmp_twin,
            Case::Ecmp,
            spec("10.1.0.0/24", "10.4.0.0/24", &[(0, 255)]),
            false,
        ),
        (
            "chain of 10 routers, client /24 to server /24, all protocols, forward",
            &chain10,
            Case::Chain,
            spec("10.254.0.0/24", "10.255.0.0/24", &[(0, 255)]),
            false,
        ),
    ];
    for (name, twin, case, s, reply) in &cases {
        let ex = Executor::with_options(twin, opts);
        report(
            name,
            &ex.run(&query(twin, s, *reply)).unwrap(),
            *case,
            *reply,
        );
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
        Case::Flood,
        false,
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
        report(
            &name,
            &ex.run(&query(&flood16, &one_spec, false)).unwrap(),
            Case::OneSource,
            false,
        );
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
