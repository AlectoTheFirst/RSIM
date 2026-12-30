//! Principle 2: the same input gives the same output.

use std::collections::BTreeSet;
use std::sync::Arc;

use rsim_core::{Attr, PacketSet, SessionMatch, SetArena};
use rsim_engine::{Answer, End, Executor, Query, ReplyResult, RunBody};
use rsim_topologies::*;

/// Import every relation into one independent arena. Keep the DAG, return
/// targets and reply edge references intact, including their order.
pub(super) fn normalized(a: &Answer, arena: &Arc<SetArena>) -> Answer {
    let mut out = a.clone();
    let remap = |end: &mut End| {
        let ctx = Arc::make_mut(&mut end.ctx);
        if let Attr::Known(SessionMatch::New { entry } | SessionMatch::Untracked { entry }) =
            &mut ctx.session
        {
            *entry = entry.copy_to(arena);
        }
        end.state = Arc::new(end.state.copy_to(arena));
    };
    out.input = a.input.copy_to(arena);
    for part in &mut out.summary {
        part.packets = part.packets.copy_to(arena);
    }
    for run in &mut out.runs {
        run.input = run.input.copy_to(arena);
        match &mut run.body {
            RunBody::Ended(end) => remap(end),
            RunBody::Walked(nodes) => {
                for edge in nodes.iter_mut().flat_map(|node| &mut node.edges) {
                    edge.step.input = edge.step.input.copy_to(arena);
                    edge.step.output = edge.step.output.copy_to(arena);
                    if let Some(end) = &mut edge.end {
                        remap(end);
                    }
                }
            }
        }
    }
    for reply in &mut out.replies {
        if let ReplyResult::Ran(answer) = &mut reply.result {
            *answer = Arc::new(normalized(answer, arena));
        }
    }
    assert_eq!(arena.fault(), None);
    out
}

fn assert_same(a: &Answer, b: &Answer) {
    let arena = SetArena::standalone();
    assert_eq!(normalized(a, &arena), normalized(b, &arena));
}

#[test]
fn normalization_detects_a_missing_nonwitness() {
    let twin = ecmp().build().unwrap();
    let arena = twin.arena(None);
    let packet = |port| PacketSet::single(&arena, &tcp("10.1.0.10", port, "10.4.0.10", 80));
    let input = packet(40000).union(&packet(40001));
    let answer = Executor::new(&twin).run(&Query::set(input)).unwrap();
    let common = SetArena::standalone();
    let expected = normalized(&answer, &common);
    let mut missing = answer.clone();
    let part = &mut missing.summary[0];
    let witness = part.packets.witness().unwrap();
    let keep = part.packets.intersect(
        &packet(witness.original.src_port.known().unwrap()).copy_to(part.packets.arena()),
    );
    assert_ne!(part.packets, keep);
    part.packets = keep;
    assert_eq!(part.packets.witness(), Some(witness));
    assert_ne!(expected, normalized(&missing, &common));
}

#[test]
fn the_same_query_gives_the_same_answer() {
    let twin = mini_enterprise(MiniOpts::default()).build().unwrap();
    let h = udp("172.31.10.20", 40000, "10.20.0.53", 53);
    // Two queries in two arenas give the same answer. The output form of
    // an answer does not depend on its arena.
    let a = Executor::new(&twin).run(&Query::path(&twin, &h)).unwrap();
    let b = Executor::new(&twin).run(&Query::path(&twin, &h)).unwrap();
    assert_same(&a, &b);
}

#[test]
fn the_insertion_order_of_the_build_does_not_change_the_answer() {
    let fwd = mini_enterprise(MiniOpts::default()).build().unwrap();
    let rev = mini_enterprise(MiniOpts {
        reverse_insertion: true,
        ..MiniOpts::default()
    })
    .build()
    .unwrap();
    for h in [
        udp("172.31.10.20", 40000, "10.20.0.53", 53),
        tcp("172.31.10.20", 40000, "10.20.0.53", 80),
        tcp("10.20.0.53", 50000, "172.31.10.20", 22),
    ] {
        let run = |t| Executor::new(t).run(&Query::path(t, &h)).unwrap();
        assert_same(&run(&fwd), &run(&rev));
    }
}

#[test]
fn queries_in_parallel_threads_give_the_same_answers() {
    let twin = ecmp().build().unwrap();
    let q = Query::path(&twin, &tcp("10.1.0.10", 40000, "10.4.0.10", 22));
    let expected = Executor::new(&twin).run(&q).unwrap();
    for width in [1, 2, 4, 8] {
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..width)
                .map(|_| s.spawn(|| Executor::new(&twin).run(&q).unwrap()))
                .collect();
            for h in handles {
                assert_same(&h.join().unwrap(), &expected);
            }
        });
    }
}

#[test]
fn queries_on_one_executor_in_parallel_threads_keep_their_own_arenas() {
    let twin = ecmp().build().unwrap();
    let h = tcp("10.1.0.10", 40000, "10.4.0.10", 80);
    let exec = Executor::new(&twin);
    let expected = exec.run(&Query::path(&twin, &h)).unwrap();
    let common = twin.arena(None);
    let reference = normalized(&expected, &common);
    let answers: Vec<Answer> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    (0..16)
                        .map(|_| exec.run(&Query::path(&twin, &h)).unwrap())
                        .collect::<Vec<Answer>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|t| t.join().unwrap())
            .collect()
    });
    // The arena of the reply summaries of each answer belongs to that answer
    // only.
    let mut seen: BTreeSet<*const rsim_core::SetArena> = BTreeSet::new();
    for a in &answers {
        assert_eq!(normalized(a, &common), reference);
        let arenas: BTreeSet<*const rsim_core::SetArena> = a
            .replies
            .iter()
            .filter_map(|r| match &r.result {
                ReplyResult::Ran(x) => Some(Arc::as_ptr(x.input.arena())),
                ReplyResult::NotRun(_) => None,
            })
            .collect();
        assert_eq!(arenas.len(), 1);
        for p in arenas {
            assert!(seen.insert(p), "2 answers share the arena of their replies");
        }
    }
}

#[test]
fn a_query_that_runs_again_gives_the_same_answer() {
    let twin = mini_enterprise(MiniOpts::default()).build().unwrap();
    let q = Query::path(&twin, &udp("172.31.10.20", 40000, "10.20.0.53", 53));
    let first = Executor::new(&twin).run(&q).unwrap();
    for _ in 0..10 {
        assert_same(&Executor::new(&twin).run(&q).unwrap(), &first);
    }
}
