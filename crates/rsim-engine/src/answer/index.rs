//! Optional indexes borrowed from one complete execution. A mutation to
//! a public answer requires ending the borrow and building a new index.

use std::collections::HashMap;

use super::{Answer, BranchView, Reply, ReplyResult, RunBody, path_counts};

type Owner = (usize, (usize, usize));

/// Repeated lookups by run and terminal edge, independent of branch
/// numbering, reply storage order and shared return walks.
pub struct ReplyIndex<'a> {
    replies: &'a [Reply],
    owners: HashMap<Owner, &'a ReplyResult>,
}

impl<'a> ReplyIndex<'a> {
    pub fn get(&self, branch: &BranchView<'_>) -> Option<&'a ReplyResult> {
        let end = branch.end?;
        if self.owners.is_empty() {
            return find(self.replies, branch.run, end);
        }
        self.owners.get(&(branch.run, end)).copied()
    }
}

pub(super) fn find(replies: &[Reply], run: usize, end: (usize, usize)) -> Option<&ReplyResult> {
    replies
        .iter()
        .find(|r| r.run == run && r.end == end)
        .map(|r| &r.result)
}

struct RunIndex {
    /// Exclusive end in the concatenation of the runs.
    past: u128,
    /// Cumulative path counts of the edges at each node, packed together.
    offsets: Vec<usize>,
    edges: Vec<u128>,
}

/// A rank index for repeated random access to a run DAG. Space depends on
/// the number of nodes and edges, even when the path count overflows.
pub struct BranchIndex<'a> {
    answer: &'a Answer,
    runs: Vec<RunIndex>,
}

impl<'a> BranchIndex<'a> {
    pub fn checked_branch_count(&self) -> Option<usize> {
        usize::try_from(self.runs.last().map_or(0, |run| run.past)).ok()
    }

    /// The same path and global index as [Answer::branch_at].
    pub fn get(&self, index: usize) -> Option<BranchView<'a>> {
        self.get_with_work(index).map(|(branch, _)| branch)
    }

    /// The selected walk and the number of edge count comparisons and
    /// trailing steps visited after finding the run.
    pub fn get_with_work(&self, index: usize) -> Option<(BranchView<'a>, usize)> {
        let mut examined = 0;
        let mut rank = index as u128;
        let r = self.runs.partition_point(|run| run.past <= rank);
        let run = self.runs.get(r)?;
        if r > 0 {
            rank -= self.runs[r - 1].past;
        }
        let mut cursor = self.answer.runs[r].branches(r);
        while rank != 0 {
            let (node, next) = cursor.stack.last_mut()?;
            let past = &run.edges[run.offsets[*node]..run.offsets[*node + 1]];
            let i = past.partition_point(|&n| {
                examined += 1;
                n <= rank
            });
            *next = i;
            if i > 0 {
                rank -= past[i - 1];
            }
            if rank != 0 {
                let edge = cursor.nodes[*node].edges.get(i)?;
                *next += 1;
                cursor.path.push(&edge.step);
                cursor.stack.push((edge.next?, 0));
            }
        }
        let prefix = cursor.path.len();
        let mut branch = cursor.next()?;
        examined += branch.steps.len() - prefix;
        branch.index = index;
        Some((branch, examined))
    }
}

impl Answer {
    /// Associate many branches with their replies. For up to three
    /// replies a full ordered scan needs at most six comparisons, no
    /// more than building and probing the index once per reply.
    pub fn reply_index(&self) -> ReplyIndex<'_> {
        let mut owners = HashMap::new();
        if self.replies.len() > 3 {
            owners.reserve(self.replies.len());
            for r in &self.replies {
                owners.entry((r.run, r.end)).or_insert(&r.result);
            }
        }
        ReplyIndex {
            replies: &self.replies,
            owners,
        }
    }

    /// Count each run once for repeated branch selections. Prefer
    /// [Answer::branches] for a sequential traversal.
    pub fn branch_index(&self) -> BranchIndex<'_> {
        let mut past = 0u128;
        let mut runs = Vec::with_capacity(self.runs.len());
        for run in &self.runs {
            let mut offsets = Vec::new();
            let mut edges = Vec::new();
            let total = match &run.body {
                RunBody::Ended(_) => 1,
                RunBody::Walked(nodes) => {
                    let counts = path_counts(nodes);
                    offsets.reserve(nodes.len() + 1);
                    for node in nodes {
                        offsets.push(edges.len());
                        let mut n = 0u128;
                        for edge in &node.edges {
                            let size = edge
                                .next
                                .map_or_else(|| u128::from(edge.end.is_some()), |i| counts[i]);
                            n = n.saturating_add(size);
                            edges.push(n);
                        }
                    }
                    offsets.push(edges.len());
                    counts.first().copied().unwrap_or(0)
                }
            };
            past = past.saturating_add(total);
            runs.push(RunIndex {
                past,
                offsets,
                edges,
            });
        }
        BranchIndex { answer: self, runs }
    }
}
