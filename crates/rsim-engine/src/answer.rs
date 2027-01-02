//! The answer of a query and the summary of its paths.

mod index;

pub use index::{BranchIndex, ReplyIndex};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsim_core::{
    AlternativeKind, Context, Delay, Destination, DeviceId, FlowState, FunctionId, InterfaceId,
    PacketSet, PathMtu, Reason, ReasonCode, SourceSpan, TraceStep, Verdict, VerdictKind,
};

/// The result of a query over all of its paths for one part of the packets.
/// Each path and its own result are in [`Answer::branches`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Summary {
    /// Every path ends with this verdict.
    Same(Verdict),
    /// Every path ends with this kind of verdict, with different details,
    /// for example different drop reasons.
    SameKind(VerdictKind),
    /// The ECMP paths end with more than one kind of verdict.
    DependsOnPath(BTreeSet<VerdictKind>),
}

impl Summary {
    /// The verdict, if every path ends with the same verdict.
    pub fn verdict(&self) -> Option<&Verdict> {
        match self {
            Summary::Same(v) => Some(v),
            _ => None,
        }
    }

    /// The kind of verdict, if every path ends with the same kind.
    pub fn kind(&self) -> Option<VerdictKind> {
        match self {
            Summary::Same(v) => Some(v.kind()),
            Summary::SameKind(k) => Some(*k),
            Summary::DependsOnPath(_) => None,
        }
    }

    /// The set of verdict kinds that can occur over the paths of this summary.
    pub fn kinds(&self) -> BTreeSet<VerdictKind> {
        match self {
            Summary::Same(v) => BTreeSet::from([v.kind()]),
            Summary::SameKind(k) => BTreeSet::from([*k]),
            Summary::DependsOnPath(ks) => ks.clone(),
        }
    }
}

/// One part of the summary: a set of original requests and its summary.
/// The parts of an answer are disjoint, and their union is the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// The original requests. Each member has the original request as both
    /// headers.
    pub packets: PacketSet,
    pub summary: Summary,
}

/// One function application and its branches. The nodes of a run are in a
/// list, and the root is at index 0. The nodes form a DAG: 2 edges can lead
/// to the same node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecNode {
    pub function: FunctionId,
    pub edges: Vec<ExecEdge>,
}

/// One branch of a function application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecEdge {
    pub step: TraceStep,
    /// The index of the next function application, for a `Forward` that the
    /// executor followed.
    pub next: Option<usize>,
    /// The verdict, if the branch ends here.
    pub end: Option<End>,
}

impl rsim_core::HoldsSets for ExecNode {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        let ExecNode { function: _, edges } = self;
        edges.each_set(f);
    }
}

impl rsim_core::HoldsSets for ExecEdge {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        let ExecEdge { step, next: _, end } = self;
        step.each_set(f);
        end.each_set(f);
    }
}

impl rsim_core::HoldsSets for End {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        let End {
            verdict: _,
            ctx,
            state,
        } = self;
        ctx.each_set(f);
        state.each_set(f);
    }
}

/// The end of a branch, with the context and the flow state at the end.
/// The end of a step that keeps the context or the flow state of its input
/// shares the `Arc` of the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct End {
    pub verdict: Verdict,
    pub ctx: Arc<Context>,
    pub state: Arc<FlowState>,
}

/// How the ingress of a run was found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngressBasis {
    /// The query states the ingress.
    Explicit,
    /// Attachment records of the interface name the source addresses. The
    /// spans are those of the records.
    Attachment(Vec<SourceSpan>),
    /// The source address is on a connected network of an edge interface.
    /// No record confirms the host.
    ConnectedNetwork {
        network: rsim_core::Prefix,
        spans: Vec<SourceSpan>,
    },
    /// The reply starts at the interface that delivered the forward packets.
    Reply,
}

/// The ingress of a run: an interface and its ingress function, or the
/// reason why the ingress is not known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ingress {
    Found {
        device: DeviceId,
        interface: InterfaceId,
        function: FunctionId,
        basis: IngressBasis,
    },
    NotFound(Reason),
}

impl Ingress {
    /// True if the ingress is found and does not come only from a connected network.
    pub fn host_confirmed(&self) -> bool {
        matches!(
            self,
            Ingress::Found {
                basis: IngressBasis::Explicit | IngressBasis::Attachment(_) | IngressBasis::Reply,
                ..
            }
        )
    }
}

/// Evidence that a reply arrived at the sender of the forward packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReturnTarget {
    Sender,
    Other,
    Unverified,
    /// Verification of the mirrored tuple exceeded the scratch arena limit.
    Budget {
        nodes: usize,
    },
}

/// A single terminal may cover a mixture of verified and mismatched tuples.
/// Retain the partition only in that case, so a uniform check can release
/// the entire scratch arena.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReturnCheck {
    pub result: ReturnTarget,
    pub parts: Vec<(ReturnTarget, PacketSet)>,
}

impl ReturnCheck {
    pub fn uniform(result: ReturnTarget) -> Self {
        Self {
            result,
            parts: Vec::new(),
        }
    }
}

/// One run of the executor: a part of the input with one ingress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub ingress: Ingress,
    pub assumption: Option<String>,
    pub(crate) targets: BTreeMap<(usize, usize), ReturnCheck>,
    /// The packets of the run.
    pub input: PacketSet,
    pub body: RunBody,
}

impl Run {
    pub fn return_target(&self, end: Option<(usize, usize)>) -> ReturnTarget {
        end.and_then(|at| self.targets.get(&at).map(|check| check.result))
            .unwrap_or(ReturnTarget::Unverified)
    }

    /// The disjoint reply regions of a mixed terminal. For a uniform
    /// terminal, `return_target` applies to the whole branch.
    pub fn return_regions(&self, end: Option<(usize, usize)>) -> &[(ReturnTarget, PacketSet)] {
        end.and_then(|at| self.targets.get(&at))
            .map_or(&[], |check| &check.parts)
    }

    /// The branches of the run in a fixed depth-first order, made one at a
    /// time from the DAG of its nodes. The index of a branch counts in the
    /// run, and `run` is the index of the run.
    pub fn branches(&self, run: usize) -> RunBranches<'_> {
        let (ended, nodes) = match &self.body {
            RunBody::Ended(end) => (Some(end.as_ref()), &[][..]),
            RunBody::Walked(nodes) => (None, nodes.as_slice()),
        };
        RunBranches {
            run,
            input: &self.input,
            ended,
            nodes,
            path: Vec::new(),
            stack: if nodes.is_empty() {
                Vec::new()
            } else {
                vec![(0, 0)]
            },
            index: 0,
        }
    }

    /// The number of branches of the run, as in [`Run::branches`], from the
    /// DAG of its nodes with no list of the paths. The count saturates at
    /// `usize::MAX`.
    pub fn branch_count(&self) -> usize {
        self.checked_branch_count().unwrap_or(usize::MAX)
    }

    /// The exact count when it fits in a branch index.
    pub fn checked_branch_count(&self) -> Option<usize> {
        match &self.body {
            RunBody::Ended(_) => Some(1),
            RunBody::Walked(nodes) => {
                usize::try_from(path_counts(nodes).first().copied().unwrap_or(0)).ok()
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunBody {
    /// The function applications of the run.
    Walked(Vec<ExecNode>),
    /// The run ended before a function: no ingress, the set budget or the
    /// branch limit.
    Ended(Box<End>),
}

/// One branch from the start to its end, in depth-first order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchView<'a> {
    pub index: usize,
    /// The index of the run of the branch.
    pub run: usize,
    pub steps: Vec<&'a TraceStep>,
    pub verdict: &'a Verdict,
    pub ctx: &'a Context,
    pub state: &'a FlowState,
    /// The packets at the end of the branch.
    pub packets: &'a PacketSet,
    pub delay: Delay,
    /// The MTU of the path. `None` if no step is a link and no step has a
    /// gap.
    pub mtu: Option<PathMtu>,
    /// The index of the node and of the edge of the end of the branch in the
    /// nodes of its run. `None` for a run that ended before a function.
    pub end: Option<(usize, usize)>,
}

/// The answer to the reply of the delivered forward branches that end at
/// one edge of a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The index of the run in [`Answer::runs`].
    pub run: usize,
    /// The index of the node and of the edge of the end in the nodes of the
    /// run.
    pub end: (usize, usize),
    pub result: ReplyResult,
}

/// The result of a reply. Forward branches with the same reply share 1
/// answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplyResult {
    Ran(Arc<Answer>),
    /// The reply was not run. The text says why.
    NotRun(String),
}

impl ReplyResult {
    /// A delivered TCP reset has no automatic response.
    pub const TCP_RESET: &'static str = "no reply to a TCP reset";
}

/// The mode of a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mode {
    /// A path query: one packet. A field that the query does not state is
    /// not known. The summary has 1 part.
    Path,
    /// A set query: a field with no constraint has all values. The summary
    /// has a part for each different result.
    Set,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub mode: Mode,
    pub input: PacketSet,
    pub runs: Vec<Run>,
    /// The result over all paths, for each part of the input.
    pub summary: Vec<Part>,
    /// The replies, one for each edge of a run that ends a delivered
    /// branch, run by run in the order of the first branch through each
    /// edge.
    pub replies: Vec<Reply>,
}

impl Answer {
    /// Visit each reachable execution edge once per run. Suitable for
    /// membership queries that do not depend on the path into a node.
    pub fn visit_steps<'a>(&'a self, mut visit: impl FnMut(&'a TraceStep)) {
        for run in &self.runs {
            if let RunBody::Walked(nodes) = &run.body {
                visit_edges(nodes, |_, edge| visit(&edge.step));
            }
        }
    }

    /// The first terminal edge of this verdict kind in branch order.
    /// A run ending before ingress has no trace step.
    pub fn first_end(&self, kind: VerdictKind) -> Option<(&End, Option<&TraceStep>)> {
        self.find_end(|end, _| end.verdict.kind() == kind)
    }

    /// Search reachable terminal edges in branch order, visiting a shared
    /// edge once. Runs that stop before ingress have no return target.
    pub fn find_end(
        &self,
        mut accept: impl FnMut(&End, ReturnTarget) -> bool,
    ) -> Option<(&End, Option<&TraceStep>)> {
        for run in &self.runs {
            match &run.body {
                RunBody::Ended(end) if accept(end, ReturnTarget::Unverified) => {
                    return Some((end, None));
                }
                RunBody::Ended(_) => {}
                RunBody::Walked(nodes) => {
                    let mut first = None;
                    visit_edges(nodes, |at, edge| {
                        if first.is_none()
                            && let Some(end) = &edge.end
                            && accept(end, run.return_target(Some(at)))
                        {
                            first = Some((end, Some(&edge.step)));
                        }
                    });
                    if first.is_some() {
                        return first;
                    }
                }
            }
        }
        None
    }

    /// All branches in a fixed depth-first order, run by run, made one at a
    /// time. The index of a branch counts over all runs.
    pub fn branches(&self) -> impl Iterator<Item = BranchView<'_>> + '_ {
        self.runs
            .iter()
            .enumerate()
            .flat_map(|(r, run)| run.branches(r))
            .scan(0usize, |i, mut b| {
                b.index = *i;
                *i = i.saturating_add(1);
                Some(b)
            })
    }

    /// The first session number when every path first matches the same
    /// device and slot. The number alone says nothing about delivery.
    pub fn reply_session(&self) -> Option<u32> {
        let mut common = None;
        for run in &self.runs {
            let RunBody::Walked(nodes) = &run.body else {
                return None;
            };
            // Only paths without a match reach this worklist.
            let mut pending = vec![0];
            let mut seen = vec![false; nodes.len()];
            while let Some(i) = pending.pop() {
                let node = nodes.get(i)?;
                if std::mem::replace(&mut seen[i], true) {
                    continue;
                }
                for edge in &node.edges {
                    if let Some(slot) = edge.step.reply_session {
                        let found = (edge.step.device.as_ref()?, slot);
                        if common.is_some_and(|prev| prev != found) {
                            return None;
                        }
                        common = Some(found);
                    } else {
                        pending.push(edge.next?);
                    }
                }
            }
        }
        common.map(|(_, slot)| slot)
    }

    /// The number of branches of all runs, from [`Run::branch_count`]. The
    /// count saturates at `usize::MAX`.
    pub fn branch_count(&self) -> usize {
        self.checked_branch_count().unwrap_or(usize::MAX)
    }

    /// The exact number of walks, or None on overflow.
    pub fn checked_branch_count(&self) -> Option<usize> {
        self.runs
            .iter()
            .try_fold(0usize, |n, r| n.checked_add(r.checked_branch_count()?))
    }

    /// Selects one walk in depth-first order without listing the earlier walks.
    pub fn branch_at(&self, index: usize) -> Option<BranchView<'_>> {
        if index == 0 {
            return self.branches().next();
        }
        let mut skip = index as u128;
        for (r, run) in self.runs.iter().enumerate() {
            let mut cursor = run.branches(r);
            let counts = path_counts(cursor.nodes);
            let total = counts
                .first()
                .copied()
                .unwrap_or_else(|| u128::from(cursor.ended.is_some()));
            if skip >= total {
                skip -= total;
                continue;
            }
            while skip != 0 {
                let (node, next) = cursor.stack.last_mut()?;
                let edge = cursor.nodes[*node].edges.get(*next)?;
                *next += 1;
                let size = edge
                    .next
                    .map_or_else(|| u128::from(edge.end.is_some()), |n| counts[n]);
                if skip >= size {
                    skip -= size;
                } else {
                    cursor.path.push(&edge.step);
                    cursor.stack.push((edge.next?, 0));
                }
            }
            let mut branch = cursor.next()?;
            branch.index = index;
            return Some(branch);
        }
        None
    }

    /// The reply of the delivered branch `b` of this answer.
    pub fn reply_for(&self, b: &BranchView<'_>) -> Option<&ReplyResult> {
        index::find(&self.replies, b.run, b.end?)
    }

    /// The index and the reply of each delivered branch with a reply, in
    /// branch order, made one at a time.
    pub fn forward_replies(&self) -> impl Iterator<Item = (usize, &ReplyResult)> + '_ {
        let replies = self.reply_index();
        self.branches()
            .filter_map(move |b| replies.get(&b).map(|r| (b.index, r)))
    }

    /// The verdict, if every part has the same verdict on every path.
    pub fn verdict(&self) -> Option<&Verdict> {
        let first = self.summary.first()?.summary.verdict()?;
        self.summary
            .iter()
            .all(|p| p.summary.verdict() == Some(first))
            .then_some(first)
    }

    /// The summary, if the answer has one part.
    pub fn single_summary(&self) -> Option<&Summary> {
        match self.summary.as_slice() {
            [one] => Some(&one.summary),
            _ => None,
        }
    }

    /// The answer of the reply of the branch with the index `branch`, if the
    /// reply ran.
    pub fn reply_of(&self, branch: usize) -> Option<&Answer> {
        let b = self.branch_at(branch)?;
        match self.reply_for(&b)? {
            ReplyResult::Ran(a) => Some(a.as_ref()),
            ReplyResult::NotRun(_) => None,
        }
    }
}

/// Counts above usize::MAX exceed every selectable ordinal.
fn path_counts(nodes: &[ExecNode]) -> Vec<u128> {
    if nodes.is_empty() {
        return Vec::new();
    }
    let mut count: Vec<Option<u128>> = vec![None; nodes.len()];
    let mut stack: Vec<(usize, bool)> = vec![(0, false)];
    while let Some((i, ready)) = stack.pop() {
        if count[i].is_some() {
            continue;
        }
        if ready {
            let n = nodes[i].edges.iter().fold(0u128, |acc, e| {
                let paths = match (e.next, &e.end) {
                    (Some(child), _) => count[child].unwrap_or(0),
                    (None, Some(_)) => 1,
                    (None, None) => 0,
                };
                acc.saturating_add(paths)
            });
            count[i] = Some(n);
            continue;
        }
        stack.push((i, true));
        for e in &nodes[i].edges {
            if let Some(child) = e.next
                && count[child].is_none()
            {
                stack.push((child, false));
            }
        }
    }
    count.into_iter().map(Option::unwrap_or_default).collect()
}

/// The branches of one run in depth-first order ([`Run::branches`]). It
/// holds the steps of one path at a time.
#[derive(Clone, Debug)]
pub struct RunBranches<'a> {
    run: usize,
    input: &'a PacketSet,
    ended: Option<&'a End>,
    nodes: &'a [ExecNode],
    /// The step into each open node after the root.
    path: Vec<&'a TraceStep>,
    /// The open nodes, each with its next edge.
    stack: Vec<(usize, usize)>,
    index: usize,
}

impl<'a> Iterator for RunBranches<'a> {
    type Item = BranchView<'a>;

    fn next(&mut self) -> Option<BranchView<'a>> {
        if let Some(end) = self.ended.take() {
            return Some(BranchView {
                index: 0,
                run: self.run,
                steps: Vec::new(),
                verdict: &end.verdict,
                ctx: &end.ctx,
                state: &end.state,
                packets: self.input,
                delay: Delay::zero(),
                mtu: None,
                end: None,
            });
        }
        let nodes = self.nodes;
        while let Some(top) = self.stack.last_mut() {
            let (n, e) = *top;
            let Some(edge) = nodes[n].edges.get(e) else {
                self.stack.pop();
                if !self.stack.is_empty() {
                    self.path.pop();
                }
                continue;
            };
            top.1 += 1;
            self.path.push(&edge.step);
            if let Some(child) = edge.next {
                self.stack.push((child, 0));
                continue;
            }
            let view = edge.end.as_ref().map(|end| {
                let path = &self.path;
                BranchView {
                    index: self.index,
                    run: self.run,
                    steps: path.clone(),
                    verdict: &end.verdict,
                    ctx: &end.ctx,
                    state: &end.state,
                    packets: &edge.step.output,
                    delay: path.iter().map(|s| &s.delay).sum(),
                    mtu: PathMtu::of(path.iter().map(|s| (&s.function, s.mtu.as_ref()))),
                    end: Some((n, e)),
                }
            });
            self.path.pop();
            if let Some(v) = view {
                self.index = self.index.saturating_add(1);
                return Some(v);
            }
        }
        None
    }
}

/// Each edge of `nodes` that ends a branch, with the index of its node and
/// of the edge, in the order of the first branch through it in
/// [`Run::branches`]. Each node is visited once.
pub(crate) fn branch_ends(nodes: &[ExecNode]) -> Vec<((usize, usize), &ExecEdge, &End)> {
    let mut out = Vec::new();
    visit_edges(nodes, |at, edge| {
        if let Some(end) = &edge.end {
            out.push((at, edge, end));
        }
    });
    out
}

fn visit_edges<'a>(nodes: &'a [ExecNode], mut visit: impl FnMut((usize, usize), &'a ExecEdge)) {
    if nodes.is_empty() {
        return;
    }
    let mut seen = vec![false; nodes.len()];
    seen[0] = true;
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    while let Some(top) = stack.last_mut() {
        let (n, e) = *top;
        let Some(edge) = nodes[n].edges.get(e) else {
            stack.pop();
            continue;
        };
        top.1 += 1;
        visit((n, e), edge);
        if let Some(child) = edge.next
            && !seen[child]
        {
            seen[child] = true;
            stack.push((child, 0));
        }
    }
}

/// Combines the results of the ECMP paths of one forwarding choice.
pub fn combine_paths(paths: &[Summary]) -> Summary {
    let Some(first) = paths.first() else {
        unreachable!("a forwarding choice has at least one path")
    };
    if paths.iter().all(|p| p == first) {
        return first.clone();
    }
    match first.kind() {
        Some(k) if paths.iter().all(|p| p.kind() == Some(k)) => Summary::SameKind(k),
        _ => {
            let mut kinds = BTreeSet::new();
            for p in paths {
                kinds.extend(p.kinds());
            }
            Summary::DependsOnPath(kinds)
        }
    }
}

/// Keep the facts that do not depend on which candidate was selected.
/// Equal multipath sets are themselves a definite result. Merging their
/// paths into one ECMP group would lose the owner of each return.
pub fn combine_candidates(choice: &FunctionId, paths: &[Summary]) -> Summary {
    let (first, rest) = paths
        .split_first()
        .expect("a selection has at least one candidate");
    let mode = CombineMode::Candidates(choice);
    mode.finish(
        rest.iter()
            .fold(Acc::Sum(first.clone()), |acc, next| mode.step(&acc, next)),
    )
}

pub(crate) fn agreement(a: &Summary, b: &Summary) -> Option<Summary> {
    if a == b {
        return Some(a.clone());
    }
    let kind = a.kind()?;
    (b.kind() == Some(kind)).then_some(Summary::SameKind(kind))
}

fn flood_rank(k: VerdictKind) -> u8 {
    match k {
        VerdictKind::Drop => 0,
        VerdictKind::Exit => 1,
        VerdictKind::Unknown => 2,
        VerdictKind::Deliver => 3,
    }
}

/// Combines the results of the copies of a flood under the precedence order
/// `Drop < Exit < Unknown < Deliver`. A delivered flood with a copy whose
/// result can be `Unknown` has the kind `Deliver` and no single verdict.
pub fn combine_flood(copies: &[Summary]) -> Summary {
    if copies.is_empty() {
        unreachable!("a flood has at least one copy");
    }
    let mut floor = 0u8;
    let mut all_kinds = BTreeSet::new();
    for c in copies {
        let ks = c.kinds();
        if let Some(min_rank) = ks.iter().map(|&k| flood_rank(k)).min() {
            floor = floor.max(min_rank);
        }
        all_kinds.extend(ks);
    }
    let reachable: BTreeSet<VerdictKind> = all_kinds
        .into_iter()
        .filter(|&k| flood_rank(k) >= floor)
        .collect();
    if reachable.len() == 1 {
        let k = *reachable.iter().next().expect("non-empty reachable kinds");
        if k == VerdictKind::Deliver
            && copies
                .iter()
                .any(|c| c.kinds().contains(&VerdictKind::Unknown))
        {
            return Summary::SameKind(k);
        }
        let mut single_verdict: Option<&Verdict> = None;
        let mut same_verdict = true;
        for c in copies {
            if !c.kinds().contains(&k) {
                continue;
            }
            match c {
                Summary::Same(v) => match single_verdict {
                    None => single_verdict = Some(v),
                    Some(prev) if prev == v => {}
                    Some(_) => {
                        same_verdict = false;
                        break;
                    }
                },
                Summary::SameKind(_) | Summary::DependsOnPath(_) => {
                    same_verdict = false;
                    break;
                }
            }
        }
        if same_verdict && let Some(v) = single_verdict {
            return Summary::Same(v.clone());
        }
        return Summary::SameKind(k);
    }
    Summary::DependsOnPath(reachable)
}

/// The summary parts of the nodes of one run, from the end of each path
/// back to the start. Each part holds original requests.
pub fn aggregate(nodes: &[ExecNode]) -> Result<Vec<Part>, String> {
    summarize(nodes, None, false)?[0]
        .take()
        .map(|parts| parts.to_vec())
        .ok_or_else(|| "the run has no node".to_string())
}

/// Owned per-node summaries. Use [`shared_summaries`] when reading evidence
/// from a trace with common suffixes.
pub fn aggregate_nodes(
    nodes: &[ExecNode],
    scratch: Option<&Arc<rsim_core::SetArena>>,
) -> Result<Vec<Option<Vec<Part>>>, String> {
    Ok(shared_summaries(nodes, scratch)?
        .into_iter()
        .map(|p| p.map(|v| v.to_vec()))
        .collect())
}

pub type NodeSummaries = Vec<Option<Arc<[Part]>>>;

/// Per-node summaries for tracing the decisions behind a result. When
/// supplied, the scratch arena isolates evidence reads from the answer.
pub fn shared_summaries(
    nodes: &[ExecNode],
    scratch: Option<&Arc<rsim_core::SetArena>>,
) -> Result<NodeSummaries, String> {
    summarize(nodes, scratch, true)
}

/// The maximum number of pairwise intersections across the decisions of a run.
pub const SUMMARY_INTERSECTIONS: usize = 1_000_000;

fn summarize(
    nodes: &[ExecNode],
    scratch: Option<&Arc<rsim_core::SetArena>>,
    retain: bool,
) -> Result<NodeSummaries, String> {
    if nodes.is_empty() {
        return Err("the run has no node".to_string());
    }
    let mut parts: NodeSummaries = vec![None; nodes.len()];
    let mut remaining = vec![0usize; nodes.len()];
    if !retain {
        for child in nodes
            .iter()
            .flat_map(|node| node.edges.iter().filter_map(|edge| edge.next))
        {
            remaining[child] += 1;
        }
    }
    let mut room = SUMMARY_INTERSECTIONS;
    let mut stack: Vec<(usize, bool)> = vec![(0, false)];
    while let Some((i, ready)) = stack.pop() {
        if parts[i].is_some() {
            continue;
        }
        if ready {
            let p = match nodes[i].edges.as_slice() {
                [edge]
                    if edge.next.is_some()
                        && edge.end.is_none()
                        && edge.step.alternative.is_none()
                        && edge.step.flood_copy.is_none() =>
                {
                    let child = edge.next.expect("single successor");
                    parts[child].clone().ok_or_else(|| {
                        format!("the child of {} has no summary", nodes[i].function)
                    })?
                }
                _ => aggregate_node(&nodes[i], &parts, scratch, &mut room)?.into(),
            };
            parts[i] = Some(p);
            if !retain {
                for child in nodes[i].edges.iter().filter_map(|e| e.next) {
                    remaining[child] -= 1;
                    if remaining[child] == 0 {
                        parts[child] = None;
                    }
                }
            }
            continue;
        }
        stack.push((i, true));
        for e in &nodes[i].edges {
            if let Some(child) = e.next
                && parts[child].is_none()
            {
                stack.push((child, false));
            }
        }
    }
    let arena = scratch.or_else(|| nodes[0].edges.first().map(|e| e.step.output.arena()));
    if let Some(fault) = arena.and_then(|a| a.fault()) {
        return Err(format!(
            "packet-set fault while combining summaries: {fault:?}"
        ));
    }
    Ok(parts)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Acc {
    Sum(Summary),
    CandForcedUnknown,
    Exhausted,
}

enum CombineMode<'a> {
    Paths,
    Candidates(&'a FunctionId),
    Membership(&'a str),
    Flood,
}

impl CombineMode<'_> {
    fn step(&self, cur: &Acc, next: &Summary) -> Acc {
        if let Self::Membership(_) = self {
            // Failure to evaluate an assignment is not evidence that
            // two feasible states of the network disagree.
            let incomplete = |s: &Summary| {
                matches!(s,
                Summary::Same(Verdict::Unknown(r)) if matches!(r.code,
                    ReasonCode::StepBudget | ReasonCode::SetBudget | ReasonCode::RoutingBudget | ReasonCode::RoutingInternal))
            };
            if matches!(cur, Acc::Sum(s) if incomplete(s)) {
                return cur.clone();
            }
            if incomplete(next) {
                return Acc::Sum(next.clone());
            }
        }
        let Acc::Sum(a) = cur else {
            return cur.clone();
        };
        match self {
            Self::Paths => Acc::Sum(combine_paths(&[a.clone(), next.clone()])),
            Self::Flood => Acc::Sum(combine_flood(&[a.clone(), next.clone()])),
            Self::Candidates(_) | Self::Membership(_) => {
                agreement(a, next).map_or(Acc::CandForcedUnknown, Acc::Sum)
            }
        }
    }

    fn finish(&self, acc: Acc) -> Summary {
        match (self, acc) {
            (_, Acc::Sum(s)) => s,
            (_, Acc::Exhausted) => Summary::Same(Verdict::Unknown(Reason::new(
                ReasonCode::SetBudget,
                "summary intersection limit reached",
            ))),
            (CombineMode::Candidates(choice), Acc::CandForcedUnknown) => {
                Summary::Same(Verdict::Unknown(Reason::new(
                    ReasonCode::SelectionNotCollected,
                    format!("the candidates of {choice} end differently"),
                )))
            }
            (CombineMode::Membership(detail), Acc::CandForcedUnknown) => {
                Summary::Same(Verdict::Unknown(Reason::new(
                    ReasonCode::SelectionNotCollected,
                    format!("{detail}, feasible link assignments end differently"),
                )))
            }
            (_, Acc::CandForcedUnknown) => unreachable!("CandForcedUnknown is candidates-only"),
        }
    }
}

/// Each group covers the entire original query in the same arena.
/// Limit intersections in the same way as an ordinary candidate step.
pub(crate) fn topology_summary(groups: Vec<Vec<Part>>, cause: &str) -> Vec<Part> {
    let mut room = SUMMARY_INTERSECTIONS;
    refine(groups, CombineMode::Membership(cause), &mut room)
}

/// The parts of one alternative or one copy, combined incrementally with the
/// parts of the others by intersection and merged after each group.
#[allow(
    clippy::mutable_key_type,
    reason = "the order of a packet set uses its edge and its arena address, which do not change"
)]
fn refine(groups: Vec<Vec<Part>>, mode: CombineMode<'_>, room: &mut usize) -> Vec<Part> {
    let mut acc: Vec<(PacketSet, Acc)> = Vec::new();
    for (i, g) in groups.into_iter().enumerate() {
        let g = merge(g);
        if i == 0 {
            acc = g
                .into_iter()
                .filter(|p| !p.packets.is_empty())
                .map(|p| (p.packets, Acc::Sum(p.summary)))
                .collect();
            continue;
        }
        let index: BTreeMap<&PacketSet, usize> = g
            .iter()
            .enumerate()
            .filter(|(_, p)| !p.packets.is_empty())
            .map(|(j, p)| (&p.packets, j))
            .collect();
        let equal: BTreeSet<usize> = acc
            .iter()
            .filter_map(|(s, _)| index.get(s).copied())
            .collect();
        let mut next = Vec::<(PacketSet, Acc)>::new();
        let mut at = BTreeMap::<Acc, usize>::new();
        let mut push = |packets: PacketSet, value: Acc| {
            if let Some(&j) = at.get(&value) {
                next[j].0 = next[j].0.union(&packets);
            } else {
                at.insert(value.clone(), next.len());
                next.push((packets, value));
            }
        };
        let unmatched: Vec<_> = g
            .iter()
            .enumerate()
            .filter(|(j, _)| !equal.contains(j))
            .map(|(_, p)| p)
            .collect();
        for (s, cur) in &acc {
            if let Some(&j) = index.get(s) {
                push(s.clone(), mode.step(cur, &g[j].summary));
                continue;
            }
            if matches!(cur, Acc::Exhausted) {
                push(s.clone(), Acc::Exhausted);
                continue;
            }
            // Equal partitions are disjoint from every remaining part.
            // Track leftovers only at the boundary of the work allowance.
            let mut left = (*room < unmatched.len()).then(|| s.clone());
            for p in &unmatched {
                if *room == 0 {
                    if let Some(rest) = left
                        && !rest.is_empty()
                    {
                        push(rest, Acc::Exhausted);
                    }
                    break;
                }
                *room -= 1;
                let inter = s.intersect(&p.packets);
                if s.arena().fault().is_some() {
                    return Vec::new();
                }
                if !inter.is_empty() {
                    let complete = inter == *s;
                    if let Some(rest) = &mut left {
                        *rest = rest.difference(&inter);
                    }
                    push(inter, mode.step(cur, &p.summary));
                    if complete {
                        break;
                    }
                }
            }
        }
        acc = next;
    }
    acc.into_iter()
        .map(|(packets, a)| Part {
            packets,
            summary: mode.finish(a),
        })
        .collect()
}

/// Joins the parts with the same summary, in the order of the first part
/// of each summary.
pub fn merge(parts: Vec<Part>) -> Vec<Part> {
    let mut out: Vec<Part> = Vec::new();
    let mut at: BTreeMap<Summary, usize> = BTreeMap::new();
    for p in parts {
        match at.get(&p.summary).copied() {
            Some(i) => out[i].packets = out[i].packets.union(&p.packets),
            None => {
                at.insert(p.summary.clone(), out.len());
                out.push(p);
            }
        }
    }
    out
}

/// The parts of each alternative or copy of one decision point, by index.
type Groups = BTreeMap<u32, Vec<Part>>;

/// The parts of one node. It reads the parts of each child from `done`.
fn aggregate_node(
    node: &ExecNode,
    done: &[Option<Arc<[Part]>>],
    scratch: Option<&Arc<rsim_core::SetArena>>,
    room: &mut usize,
) -> Result<Vec<Part>, String> {
    let mut plain = Vec::new();
    let mut choices: BTreeMap<(FunctionId, Arc<str>), (AlternativeKind, Groups)> = BTreeMap::new();
    let mut floods: BTreeMap<(FunctionId, Arc<str>), Groups> = BTreeMap::new();
    for e in &node.edges {
        let ps = match (&e.end, e.next) {
            (Some(end), _) => vec![Part {
                packets: match scratch {
                    Some(arena) => e.step.output.copy_to(arena).project_original(),
                    None => e.step.output.project_original(),
                },
                summary: Summary::Same(end.verdict.clone()),
            }],
            (None, Some(n)) => done[n]
                .as_ref()
                .map(|v| v.to_vec())
                .ok_or_else(|| format!("the child of {} has no summary", node.function))?,
            (None, None) => return Err(format!("an edge of {} has no end", node.function)),
        };
        if e.step.alternative.is_some() && e.step.flood_copy.is_some() {
            return Err(format!(
                "an edge of {} has both an alternative and a flood copy",
                node.function
            ));
        }
        if let Some(a) = &e.step.alternative {
            let entry = choices
                .entry((a.choice.clone(), a.key.clone()))
                .or_insert_with(|| (a.kind, BTreeMap::new()));
            if entry.0 != a.kind {
                return Err(format!(
                    "choice {} key {} mixes alternative kinds",
                    a.choice, a.key
                ));
            }
            entry.1.entry(a.index).or_default().extend(ps);
        } else if let Some(fc) = &e.step.flood_copy {
            floods
                .entry((fc.flood.clone(), fc.key.clone()))
                .or_default()
                .entry(fc.index)
                .or_default()
                .extend(ps);
        } else {
            plain.extend(ps);
        }
    }
    let mut all = plain;
    for ((choice, _), (kind, alts)) in choices {
        let groups = alts.into_values().collect();
        all.extend(match kind {
            AlternativeKind::Choice => refine(groups, CombineMode::Paths, room),
            AlternativeKind::Candidate => refine(groups, CombineMode::Candidates(&choice), room),
        });
    }
    for copies in floods.into_values() {
        all.extend(refine(
            copies.into_values().collect(),
            CombineMode::Flood,
            room,
        ));
    }
    Ok(merge(all))
}

/// True if a delivered branch reached an endpoint, with its id.
pub fn delivered_endpoint(v: &Verdict) -> Option<&rsim_core::EndpointId> {
    match v {
        Verdict::Deliver(Destination::Endpoint(e)) => Some(e),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::SetArena;
    use rsim_topologies::udp;

    #[test]
    fn disjoint_and_crossing_partitions_consume_only_required_intersections() {
        let arena = SetArena::standalone();
        let packet = |a, b| PacketSet::single(&arena, &udp("192.0.2.1", a, "198.51.100.1", b));
        let part = |set, kind| Part {
            packets: set,
            summary: Summary::SameKind(kind),
        };
        let rows = vec![
            part(packet(1, 1).union(&packet(1, 2)), VerdictKind::Drop),
            part(packet(2, 1).union(&packet(2, 2)), VerdictKind::Deliver),
        ];
        let cols = vec![
            part(packet(1, 1).union(&packet(2, 1)), VerdictKind::Deliver),
            part(packet(1, 2).union(&packet(2, 2)), VerdictKind::Drop),
        ];
        let mut room = 0;
        assert_eq!(
            refine(
                vec![rows.clone(), rows.clone()],
                CombineMode::Paths,
                &mut room
            ),
            rows
        );
        for allowed in 0..=5 {
            let mut room = allowed;
            let result = refine(
                vec![rows.clone(), cols.clone()],
                CombineMode::Paths,
                &mut room,
            );
            assert_eq!(allowed - room, allowed.min(4));
            let both =
                Summary::DependsOnPath(BTreeSet::from([VerdictKind::Drop, VerdictKind::Deliver]));
            let grid = [
                [both.clone(), Summary::SameKind(VerdictKind::Drop)],
                [Summary::SameKind(VerdictKind::Deliver), both],
            ];
            let mut residual = packet(1, 1).empty();
            for a in 1..=2 {
                for b in 1..=2 {
                    let p = packet(a, b);
                    let parts: Vec<_> = result
                        .iter()
                        .filter(|part| p.is_subset(&part.packets))
                        .collect();
                    assert_eq!(parts.len(), 1);
                    let expected = &grid[usize::from(a - 1)][usize::from(b - 1)];
                    if usize::from((a - 1) * 2 + b) <= allowed {
                        assert_eq!(&parts[0].summary, expected);
                    } else {
                        residual = residual.union(&p);
                        assert!(
                            matches!(parts[0].summary.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::SetBudget)
                        );
                    }
                }
            }
            let budgeted=result.iter().filter(|part| matches!(part.summary.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::SetBudget)).fold(residual.empty(),|set,p|set.union(&p.packets));
            assert_eq!(budgeted, residual);
            let coverage = result.iter().fold(residual.empty(), |set, p| {
                assert!(set.intersect(&p.packets).is_empty());
                set.union(&p.packets)
            });
            assert_eq!(coverage, rows[0].packets.union(&rows[1].packets));
        }
        assert_eq!(arena.fault(), None);
    }
}
