//! Untimed correctness and storage checks for the query benchmarks.

use std::collections::BTreeSet;
use std::sync::Arc;

use rsim_core::{ReasonCode, SetArena, Verdict};
use rsim_engine::{Answer, ReplyResult, RunBody};

#[derive(Debug, Default)]
pub struct Arenas {
    pub count: usize,
    pub nodes: usize,
    pub freed: usize,
    pub slots: usize,
    pub max_slots: usize,
}

impl Arenas {
    fn add(&mut self, arena: &SetArena) {
        assert_eq!(arena.fault(), None);
        self.count += 1;
        self.nodes += arena.local_nodes();
        self.freed += arena.freed_nodes();
        self.slots += arena.node_slots();
        self.max_slots = self.max_slots.max(arena.node_slots());
    }
}

#[derive(Debug, Default)]
pub struct Work {
    pub forward: Arenas,
    pub reply: Arenas,
    pub summary: Arenas,
    pub reply_summary: Arenas,
    pub associations: usize,
    pub unique_replies: usize,
    pub reply_branches: usize,
}

fn check(verdict: &Verdict) {
    if let Verdict::Unknown(reason) = verdict {
        assert!(
            !matches!(
                reason.code,
                ReasonCode::StepBudget
                    | ReasonCode::SetBudget
                    | ReasonCode::RoutingBudget
                    | ReasonCode::RoutingInternal
            ),
            "unexpected limit or fault {reason:?}"
        );
    }
}

pub fn preflight(answer: &Answer, replies: bool) -> Work {
    let mut work = Work::default();
    let mut arenas = BTreeSet::new();
    let mut record = |a: &Answer, walks: &mut Arenas, summaries: &mut Arenas| {
        assert!(!a.input.is_empty() && !a.summary.is_empty());
        if arenas.insert(Arc::as_ptr(a.input.arena())) {
            summaries.add(a.input.arena());
        }
        for part in &a.summary {
            assert!(Arc::ptr_eq(part.packets.arena(), a.input.arena()));
            if let Some(verdict) = part.summary.verdict() {
                check(verdict);
            }
        }
        for run in &a.runs {
            if arenas.insert(Arc::as_ptr(run.input.arena())) {
                walks.add(run.input.arena());
            }
            match &run.body {
                RunBody::Ended(end) => check(&end.verdict),
                RunBody::Walked(nodes) => {
                    for end in nodes
                        .iter()
                        .flat_map(|node| &node.edges)
                        .filter_map(|edge| edge.end.as_ref())
                    {
                        check(&end.verdict);
                    }
                }
            }
        }
    };
    record(answer, &mut work.forward, &mut work.summary);
    if !replies {
        assert!(answer.replies.is_empty());
        return work;
    }
    assert!(!answer.replies.is_empty(), "expected replies");
    let mut owners = BTreeSet::new();
    for reply in &answer.replies {
        assert!(
            owners.insert((reply.run, reply.end)),
            "duplicate reply owner"
        );
    }
    let mut delivered = BTreeSet::new();
    for branch in answer.branches() {
        let expects = matches!(branch.verdict, Verdict::Deliver(_));
        assert_eq!(expects, answer.reply_for(&branch).is_some());
        if expects {
            delivered.insert((branch.run, branch.end.expect("delivery edge")));
            work.associations += 1;
        }
    }
    assert!(!delivered.is_empty());
    assert_eq!(owners, delivered, "reply ownership");
    let mut unique = BTreeSet::new();
    for reply in &answer.replies {
        let ReplyResult::Ran(a) = &reply.result else {
            panic!("expected a completed reply, got {:?}", reply.result);
        };
        assert!(a.replies.is_empty(), "nested replies");
        if unique.insert(Arc::as_ptr(a)) {
            record(a, &mut work.reply, &mut work.reply_summary);
            work.unique_replies += 1;
            work.reply_branches += a.checked_branch_count().expect("reply branch count");
        }
    }
    assert!(work.associations >= answer.replies.len());
    work
}
