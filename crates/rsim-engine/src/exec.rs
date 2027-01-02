//! The executor: ingress resolution, the walk of each branch, the node
//! budget of the packet sets and the return path.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use rsim_core::{
    AddrField, Alternative, AlternativeKind, Attr, Branch, Context, ContextAttr, DdError,
    Destination, DeviceId, EndpointId, FlowState, FunctionId, FunctionKind, Header, HeaderField,
    HoldsSets, InterfaceId, NetFunction, Outcome, PacketSet, PrefixTable, QosView, Reason,
    ReasonCode, RibGuardFlag, SessionMatch, SetArena, TraceStep, Verdict, VrfId,
};
use rsim_functions::RouteLookup;

mod membership;

use crate::answer::{
    Answer, End, ExecEdge, ExecNode, Ingress, IngressBasis, Mode, Part, Reply, ReplyResult,
    ReturnCheck, ReturnTarget, Run, RunBody, Summary, aggregate, branch_ends,
};
use crate::twin::Twin;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// The ingress that the query states: a device and an interface. Without
    /// it, the executor finds the ingress from the source address.
    pub ingress: Option<(DeviceId, InterfaceId)>,
    pub packets: PacketSet,
    /// Run the return path for each delivered branch.
    pub reply: bool,
    /// Explicit flags for a hypothetical TCP response.
    pub reply_tcp_flags: Option<u8>,
    pub mode: Mode,
}

impl Query {
    /// A path query for one packet. A field that the header does not state
    /// is not known.
    pub fn path(twin: &Twin, header: &Header) -> Query {
        let arena = twin.arena(None);
        Query {
            ingress: None,
            packets: PacketSet::single(&arena, header),
            reply: true,
            reply_tcp_flags: None,
            mode: Mode::Path,
        }
    }

    /// A set query. A field with no constraint has all values.
    pub fn set(packets: PacketSet) -> Query {
        Query {
            ingress: None,
            packets,
            reply: true,
            reply_tcp_flags: None,
            mode: Mode::Set,
        }
    }

    pub fn with_ingress(
        mut self,
        device: impl Into<DeviceId>,
        interface: impl Into<InterfaceId>,
    ) -> Self {
        self.ingress = Some((device.into(), interface.into()));
        self
    }

    pub fn without_reply(mut self) -> Self {
        self.reply = false;
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecOptions {
    /// Check the partition rule and the QoS rule of the function contract at
    /// each step with packet set operations. A violation is an error of the
    /// query. The executor checks the other rules of the contract at each
    /// step in each build ([`check_structure`]).
    pub check_contract: bool,
    /// The maximum number of steps of one branch. A branch that reaches it
    /// ends as `Unknown` with the reason `StepBudget`. Loops are
    /// detected before this limit; see [`ReasonCode::Loop`].
    pub max_steps: usize,
    /// The node budget of the packet sets of one run. A run over the budget
    /// splits its input. `None` is no budget.
    pub node_budget: Option<usize>,
    /// The maximum forward attempts and the separate maximum unique reply
    /// preparations. Failed preparations count. Reused replies do not.
    /// A forward part at this limit does not split again.
    pub max_runs: usize,
    /// The maximum number of branches that the walks of one query follow,
    /// over the forward walks and the reply walks. A branch into a shared
    /// subtree of a walk counts once, and the paths through the subtree do
    /// not count. A branch to a next function past this limit, and a part
    /// of the input that starts after it, end as `Unknown` with the reason
    /// `StepBudget`.
    pub max_branches: usize,
    /// When a walk sweeps the dead nodes of its arena. A run or a reply
    /// that reaches the node budget after a sweep freed a node runs again in
    /// a new arena with no sweep, so the setting changes no answer.
    pub sweep: Sweep,
}

/// When a walk sweeps the nodes of its arena that no set of the walk
/// reaches (`SetArena::sweep`). The roots are the input of the run, the
/// sets of the trace, the open frames and their pending branches, the loop
/// and memo tables and the loop keys of the subtrees. A sweep changes no
/// set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sweep {
    /// No sweep.
    Off,
    /// At the start of a step, when the live local nodes of the arena are at
    /// least this number and at least twice the live local nodes after the
    /// last sweep (`SetArena::sweep_due`).
    Grown(usize),
    /// At the start of each step. With `reuse` false, a swept slot stays
    /// free, so a set that the roots miss is a fault of the query.
    EachStep { reuse: bool },
}

impl Sweep {
    /// The threshold of live local nodes of the default `Grown`.
    pub const THRESHOLD: usize = 1 << 18;
}

impl Default for Sweep {
    /// `EachStep` with the feature `sweep-check` (no reuse) or
    /// `sweep-each-step` (reuse), else `Grown` with [`Sweep::THRESHOLD`].
    fn default() -> Self {
        if cfg!(feature = "sweep-check") {
            Sweep::EachStep { reuse: false }
        } else if cfg!(feature = "sweep-each-step") {
            Sweep::EachStep { reuse: true }
        } else {
            Sweep::Grown(Sweep::THRESHOLD)
        }
    }
}

impl Default for ExecOptions {
    fn default() -> Self {
        ExecOptions {
            check_contract: cfg!(any(debug_assertions, feature = "contract-check")),
            max_steps: 10_000,
            node_budget: Some(1_000_000),
            max_runs: 256,
            max_branches: 100_000,
            sweep: Sweep::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecError {
    UnknownFunction(FunctionId),
    /// The query states an ingress that has no ingress function.
    UnknownIngress(DeviceId, InterfaceId),
    /// The start function requires context that a query does not supply.
    StartRequiresContext(FunctionId, Vec<ContextAttr>),
    ContractViolation {
        function: FunctionId,
        detail: String,
    },
    Aggregation(String),
    /// A fault of the packet sets other than the node budget.
    PacketSet(DdError),
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ExecError {}

/// Why a run stops before its end.
#[derive(Debug)]
enum Stop {
    Fault(DdError),
    Error(ExecError),
}

impl From<ExecError> for Stop {
    fn from(e: ExecError) -> Self {
        Stop::Error(e)
    }
}

/// The fault of the arena of a set, as a stop.
fn fault_of(s: &PacketSet) -> Result<(), Stop> {
    match s.arena().fault() {
        Some(e) => Err(Stop::Fault(e)),
        None => Ok(()),
    }
}

/// The state of a function visit, without packets, for loop detection.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LoopKey {
    function: FunctionId,
    ctx: Arc<Context>,
    state: Arc<FlowState>,
}

/// The `Arc` of `input` if `value` is equal to it, else a new `Arc` of
/// `value`.
fn share<T: PartialEq>(input: &Arc<T>, value: T) -> Arc<T> {
    if **input == value {
        Arc::clone(input)
    } else {
        Arc::new(value)
    }
}

/// The most loop keys of a subtree that the walk shares.
const MAX_SUBTREE_KEYS: usize = 256;

/// The loop keys of the function applications of a subtree of the walk.
/// `None` when the subtree has more than [`MAX_SUBTREE_KEYS`] keys.
#[derive(Clone, Debug)]
struct SubtreeKeys(Option<BTreeSet<LoopKey>>);

impl SubtreeKeys {
    fn new(key: LoopKey) -> Self {
        SubtreeKeys(Some(BTreeSet::from([key])))
    }

    fn add(&mut self, keys: impl IntoIterator<Item = LoopKey>) {
        if let Some(set) = &mut self.0 {
            set.extend(keys);
            if set.len() > MAX_SUBTREE_KEYS {
                self.0 = None;
            }
        }
    }

    fn merge(&mut self, other: SubtreeKeys) {
        match other.0 {
            Some(keys) => self.add(keys),
            None => self.0 = None,
        }
    }
}

/// Logical work for one query. A retry without sweeping counts once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplyStats {
    /// Delivered terminal edges that requested a reply.
    pub attempts: usize,
    /// Unique starts admitted before packet copying or route lookup.
    pub preparations: usize,
    pub cache_hits: usize,
    /// Admitted starts that returned a reason instead of a reply.
    pub failed: usize,
    pub completed: usize,
    /// Starts declined at the work limit or after cancellation.
    pub refused: usize,
}

/// The runs and the followed branches of one query so far.
#[derive(Default)]
struct Count {
    runs: usize,
    replies: ReplyStats,
    branches: usize,
}

/// The replies of a run, each with the index of the node and of the edge of
/// its delivered branches in the nodes of the run.
type RunReplies = Vec<((usize, usize), ReplyResult)>;

/// One finished run with its summary parts and its replies.
struct RunOut {
    run: Run,
    parts: Vec<Part>,
    replies: RunReplies,
}

/// The arenas of one query. Each call of [`Executor::run`] has its own.
#[derive(Default)]
struct Arenas {
    /// Each arena that the query made.
    made: Vec<Weak<SetArena>>,
    /// The arena of the summaries of all replies.
    replies: Option<Arc<SetArena>>,
}

impl Arenas {
    fn made(&mut self, a: Arc<SetArena>) -> Arc<SetArena> {
        self.made.push(Arc::downgrade(&a));
        a
    }
}

/// Runs queries on a twin. Queries on one executor can run at the same
/// time from many threads.
pub struct Executor<'t> {
    twin: &'t Twin,
    opts: ExecOptions,
    stop_replies: Option<&'t AtomicBool>,
}

impl<'t> Executor<'t> {
    pub fn new(twin: &'t Twin) -> Self {
        Executor::with_options(twin, ExecOptions::default())
    }

    pub fn with_options(twin: &'t Twin, opts: ExecOptions) -> Self {
        Executor {
            twin,
            opts,
            stop_replies: None,
        }
    }

    /// Stop admitting new replies when the caller cancels a query.
    /// Completed branches and equivalent cached replies remain available.
    pub fn cancel_replies_on(mut self, flag: &'t AtomicBool) -> Self {
        self.stop_replies = Some(flag);
        self
    }

    /// A new arena of the query.
    fn arena(&self, arenas: &mut Arenas, budget: Option<usize>) -> Arc<SetArena> {
        arenas.made(self.twin.arena(budget))
    }

    /// A new arena for one run of a query of the mode `mode`.
    fn run_arena(&self, arenas: &mut Arenas, budget: Option<usize>, mode: Mode) -> Arc<SetArena> {
        arenas.made(self.twin.run_arena(budget, mode))
    }

    /// The one arena of the summaries of the replies of the query.
    fn reply_summary_arena(&self, arenas: &mut Arenas) -> Arc<SetArena> {
        if let Some(a) = &arenas.replies {
            return Arc::clone(a);
        }
        let a = self.arena(arenas, None);
        arenas.replies = Some(Arc::clone(&a));
        a
    }

    /// Runs a query. When the answer is final, the arena of the query and
    /// each arena that the query made free their operation tables
    /// (`SetArena::release_tables`).
    pub fn run(&self, q: &Query) -> Result<Answer, ExecError> {
        self.run_with_stats(q).map(|(answer, _)| answer)
    }

    pub fn run_with_stats(&self, q: &Query) -> Result<(Answer, ReplyStats), ExecError> {
        let mut arenas = Arenas::default();
        let mut count = Count::default();
        let answer = self.run_query(q, &mut arenas, &mut count);
        for a in arenas.made.iter().filter_map(Weak::upgrade) {
            a.release_tables();
        }
        q.packets.arena().release_tables();
        answer.map(|a| (a, count.replies))
    }

    fn run_query(
        &self,
        q: &Query,
        arenas: &mut Arenas,
        count: &mut Count,
    ) -> Result<Answer, ExecError> {
        if self.twin.alternatives().is_empty() {
            return self.run_graph(q, arenas, count);
        }
        membership::run(self, q, arenas, count)
    }

    fn run_graph(
        &self,
        q: &Query,
        arenas: &mut Arenas,
        count: &mut Count,
    ) -> Result<Answer, ExecError> {
        let mut outs = Vec::new();
        let summary_arena =
            if q.packets.arena().budget().is_none() && q.packets.arena().fault().is_none() {
                Arc::clone(q.packets.arena())
            } else {
                self.arena(arenas, None)
            };
        for (set, ingress) in self.resolve(q)? {
            rsim_core::work::tick();
            if set.is_empty() {
                continue;
            }
            match &ingress {
                Ingress::Found { function, .. }
                    if count.branches < self.opts.max_branches
                        && count.runs < self.opts.max_runs =>
                {
                    let start = function.clone();
                    self.run_part(&set, &ingress, &start, q, 0, &mut outs, count, arenas)?;
                }
                Ingress::Found { .. } if count.branches >= self.opts.max_branches => {
                    let v = Verdict::Unknown(self.branch_limit());
                    outs.push(ended(&set, ingress.clone(), v));
                }
                Ingress::Found { .. } => {
                    let v = Verdict::Unknown(Reason::new(
                        ReasonCode::SetBudget,
                        format!("run limit {} reached", self.opts.max_runs),
                    ));
                    outs.push(ended(&set, ingress.clone(), v));
                }
                Ingress::NotFound(r) => {
                    outs.push(ended(&set, ingress.clone(), Verdict::Unknown(r.clone())));
                }
            }
        }
        assemble(q.mode, &q.packets, &summary_arena, outs)
    }

    /// The parts of the input with their ingress.
    fn resolve(&self, q: &Query) -> Result<Vec<(PacketSet, Ingress)>, ExecError> {
        fault_of(&q.packets).map_err(|s| match s {
            Stop::Fault(e) => ExecError::PacketSet(e),
            Stop::Error(e) => e,
        })?;
        if let Some((d, i)) = &q.ingress {
            let f = self
                .twin
                .ingress(d, i)
                .ok_or_else(|| ExecError::UnknownIngress(d.clone(), i.clone()))?;
            return Ok(vec![(
                q.packets.clone(),
                Ingress::Found {
                    device: d.clone(),
                    interface: i.clone(),
                    function: f.clone(),
                    basis: IngressBasis::Explicit,
                },
            )]);
        }
        let table = self.twin.ingress_table();
        // Only a unique attachment can share an outcome across prefixes.
        // A connected network or an ambiguity names the exact prefix.
        let record = |i| {
            let mut records = table.entry(i).1.iter().filter(|c| c.record);
            match (records.next(), records.next()) {
                (Some(one), None) => Some(one),
                _ => None,
            }
        };
        let part = q
            .packets
            .partition_by_prefix_group(AddrField::Src, table, &|i, _| {
                record(i)
                    .map(|c| (&c.device, &c.interface, &c.function))
                    .ok_or(i)
            });
        check_arena(q.packets.arena())?;
        let mut groups = part.groups;
        for group in &mut groups {
            group.entries.sort_unstable_by_key(|&i| table.entry(i).0);
        }
        groups.sort_unstable_by_key(|g| table.entry(g.entries[0]).0);
        let mut out = Vec::with_capacity(groups.len() + 2);
        for group in groups {
            let (prefix, candidates) = table.entry(group.entries[0]);
            let mut ingress = crate::twin::ingress_of(&prefix, candidates);
            if let Ingress::Found {
                basis: IngressBasis::Attachment(spans),
                ..
            } = &mut ingress
                && group.entries.len() > 1
            {
                // Keep the first attachment exactly as recorded. Borrow its
                // source spans for membership while appending later evidence.
                let first = record(group.entries[0]).expect("unique attachment");
                let mut seen: BTreeSet<_> = first.spans.iter().collect();
                for &i in &group.entries[1..] {
                    let attachment = record(i).expect("only unique attachments share an ingress");
                    for span in &attachment.spans {
                        if seen.insert(span) {
                            spans.push(span.clone());
                        }
                    }
                }
            }
            out.push((group.packets, ingress));
        }
        out.push((
            part.unmatched,
            Ingress::NotFound(Reason::new(
                ReasonCode::UnknownAttribute,
                "no ingress, no attachment record or edge network of the source address",
            )),
        ));
        out.push((
            part.uncertain,
            Ingress::NotFound(Reason::new(
                ReasonCode::UnknownAttribute,
                "no ingress, source address not known",
            )),
        ));
        check_arena(q.packets.arena())?;
        Ok(out)
    }

    /// Runs one part in a new arena. A part over the node budget splits on
    /// the first bit of its original requests. A part that cannot split, or
    /// a part over the budget when the query has [`ExecOptions::max_runs`]
    /// runs, gets `Unknown` with the reason `SetBudget`.
    #[allow(clippy::too_many_arguments)]
    fn run_part(
        &self,
        input: &PacketSet,
        ingress: &Ingress,
        start: &FunctionId,
        q: &Query,
        pending: usize,
        outs: &mut Vec<RunOut>,
        count: &mut Count,
        arenas: &mut Arenas,
    ) -> Result<(), ExecError> {
        check_arena(input.arena())?;
        if count.branches >= self.opts.max_branches {
            outs.push(ended(
                input,
                ingress.clone(),
                Verdict::Unknown(self.branch_limit()),
            ));
            return Ok(());
        }
        count.runs += 1;
        let branches = count.branches;
        let replies = count.replies;
        let run = |sweep, count: &mut Count, arenas: &mut Arenas| {
            count.branches = branches;
            count.replies = replies;
            let s = input.copy_to(&self.run_arena(arenas, self.opts.node_budget, q.mode));
            let state = FlowState::new();
            let ctx = Context::default();
            let r = fault_of(&s).and_then(|()| {
                self.try_run(&s, ingress, start, q, state, ctx, sweep, count, arenas)
            });
            let again = budget_after_sweep(&r, &s);
            (r, again)
        };
        let r = match run(self.opts.sweep, count, arenas) {
            (_, true) => run(Sweep::Off, count, arenas).0,
            (r, false) => r,
        };
        match r {
            Ok(out) => outs.push(out),
            Err(Stop::Fault(DdError::NodeBudget { budget })) => {
                count.branches = branches;
                count.replies = replies;
                let safe_input = input.copy_to(&self.arena(arenas, None));
                let can_split = count.runs + pending + 1 < self.opts.max_runs;
                let split = if can_split {
                    safe_input.split_on_first_bit()
                } else {
                    None
                };
                check_arena(safe_input.arena())?;
                match split {
                    Some((a, b)) => {
                        let disjoint = a.intersect(&b).is_empty();
                        let exhaustive = a.union(&b) == safe_input;
                        check_arena(safe_input.arena())?;
                        if !disjoint || !exhaustive || a.is_empty() || b.is_empty() {
                            return Err(ExecError::Aggregation("invalid budget split".into()));
                        }
                        self.run_part(&a, ingress, start, q, pending + 1, outs, count, arenas)?;
                        self.run_part(&b, ingress, start, q, pending, outs, count, arenas)?;
                    }
                    None => {
                        let detail = if can_split {
                            format!("one original request over the node budget {budget}")
                        } else {
                            format!(
                                "part over the node budget {budget}, {} runs",
                                self.opts.max_runs
                            )
                        };
                        outs.push(ended(
                            &safe_input,
                            ingress.clone(),
                            Verdict::Unknown(Reason::new(ReasonCode::SetBudget, detail)),
                        ));
                    }
                }
            }
            Err(Stop::Fault(e)) => return Err(ExecError::PacketSet(e)),
            Err(Stop::Error(e)) => return Err(e),
        }
        Ok(())
    }

    /// Walks the packets of one run from the start function with the context
    /// `ctx`, and runs the replies in separate arenas.
    #[allow(clippy::too_many_arguments)]
    fn try_run(
        &self,
        s: &PacketSet,
        ingress: &Ingress,
        start: &FunctionId,
        q: &Query,
        state: FlowState,
        ctx: Context,
        sweep: Sweep,
        count: &mut Count,
        arenas: &mut Arenas,
    ) -> Result<RunOut, Stop> {
        let f = self
            .twin
            .function(start)
            .ok_or_else(|| ExecError::UnknownFunction(start.clone()))?;
        let req: Vec<ContextAttr> = f
            .requires()
            .into_iter()
            .filter(|a| !ctx.is_set(*a))
            .collect();
        if !req.is_empty() {
            return Err(ExecError::StartRequiresContext(start.clone(), req).into());
        }
        if self.opts.max_steps == 0 {
            let out = ended(
                s,
                ingress.clone(),
                Verdict::Unknown(Reason::new(ReasonCode::StepBudget, "step limit 0 reached")),
            );
            fault_of(s)?;
            return Ok(out);
        }
        let nodes = self.walk(
            start,
            s.clone(),
            ctx,
            state,
            sweep,
            &mut count.branches,
            &[s, &q.packets],
        )?;
        let parts = aggregate(&nodes);
        fault_of(s)?;
        let parts = parts.map_err(ExecError::Aggregation)?;
        check_run_parts(&parts, s)?;
        // Aggregation has released the per-node summaries and the walk's
        // memo table. Keep only the trace, root summaries and request.
        if match sweep {
            Sweep::Off => false,
            Sweep::EachStep { .. } => true,
            Sweep::Grown(threshold) => s.arena().sweep_due(threshold),
        } {
            s.arena().sweep(|f| {
                f(s);
                f(&q.packets);
                nodes.each_set(f);
                for part in &parts {
                    f(&part.packets);
                }
            });
            fault_of(s)?;
        }
        let run = Run {
            ingress: ingress.clone(),
            assumption: None,
            targets: BTreeMap::new(),
            input: s.clone(),
            body: RunBody::Walked(nodes),
        };
        let replies = if q.reply {
            self.replies(&run, q, count, arenas)?
        } else {
            Vec::new()
        };
        Ok(RunOut {
            run,
            parts,
            replies,
        })
    }

    /// Builds the reply of the delivered branches of each end of a run and
    /// runs it with the flow state of the end: from the interface that
    /// delivered the forward packets to an endpoint, or from the route
    /// lookup of a device that received them. The ends are in the order of
    /// the first branch through them, and each node of the run is visited
    /// once. Ends with the same destination, delivering or receiving
    /// interface, VRF of a device delivery, last function kind, packets and
    /// flow state share 1 reply.
    #[allow(
        clippy::mutable_key_type,
        reason = "the order of a packet set uses its edge and its arena address, which do not change"
    )]
    fn replies(
        &self,
        run: &Run,
        q: &Query,
        count: &mut Count,
        arenas: &mut Arenas,
    ) -> Result<RunReplies, Stop> {
        type Key<'a> = (
            &'a Destination,
            Option<&'a DeviceId>,
            Option<&'a InterfaceId>,
            Option<&'a VrfId>,
            bool,
            &'a PacketSet,
            &'a FlowState,
        );
        let mut out = Vec::new();
        let RunBody::Walked(nodes) = &run.body else {
            return Ok(out);
        };
        let mut done: BTreeMap<Key<'_>, ReplyResult> = BTreeMap::new();
        for (at, edge, end) in branch_ends(nodes) {
            let Verdict::Deliver(d) = &end.verdict else {
                continue;
            };
            // A routed egress delivers to a host whose network is not in
            // the twin.
            let routed = edge.step.kind == FunctionKind::Egress;
            let packets = &edge.step.output;
            let (iface, vrf) = match d {
                Destination::Endpoint(_) => (end.ctx.egress_interface.known(), None),
                Destination::Device(_) => (end.ctx.ingress_interface.known(), end.ctx.vrf.known()),
            };
            let key = (
                d,
                end.ctx.device.known(),
                iface,
                vrf,
                routed,
                packets,
                end.state.as_ref(),
            );
            count.replies.attempts += 1;
            let result = match done.get(&key) {
                Some(r) => {
                    count.replies.cache_hits += 1;
                    r.clone()
                }
                None if self
                    .stop_replies
                    .is_some_and(|flag| flag.load(Ordering::Relaxed)) =>
                {
                    count.replies.refused += 1;
                    ReplyResult::NotRun("reply cancelled".into())
                }
                None if count.replies.preparations >= self.opts.max_runs => {
                    count.replies.refused += 1;
                    ReplyResult::NotRun(format!("reply run limit {} reached", self.opts.max_runs))
                }
                None => {
                    count.replies.preparations += 1;
                    let r = self.reply(
                        &run.ingress,
                        packets,
                        end,
                        d,
                        routed,
                        q.mode,
                        q.reply_tcp_flags,
                        count,
                        arenas,
                    )?;
                    match &r {
                        ReplyResult::Ran(_) => count.replies.completed += 1,
                        ReplyResult::NotRun(_) => count.replies.failed += 1,
                    }
                    done.insert(key, r.clone());
                    r
                }
            };
            out.push((at, result));
        }
        Ok(out)
    }

    /// Builds and runs the reply of the packets `packets` that a branch with
    /// the end `end` delivered. A fault of the reply packets other than the
    /// node budget is the error of the query.
    #[allow(clippy::too_many_arguments)]
    fn reply(
        &self,
        sender_ingress: &Ingress,
        packets: &PacketSet,
        end: &End,
        d: &Destination,
        routed: bool,
        mode: Mode,
        tcp_flags: Option<u8>,
        count: &mut Count,
        arenas: &mut Arenas,
    ) -> Result<ReplyResult, Stop> {
        fault_of(packets)?;
        let reply_arena = self.run_arena(arenas, self.opts.node_budget, mode);
        let rs_fwd = packets.copy_to(&reply_arena);
        let rs = rs_fwd.trace_reply(tcp_flags);
        match fault_of(&rs) {
            Ok(()) => {}
            Err(Stop::Fault(DdError::NodeBudget { budget })) => {
                return Ok(ReplyResult::NotRun(format!(
                    "reply over the node budget {budget}"
                )));
            }
            Err(e) => return Err(e),
        }
        if rs.is_empty() {
            return Ok(ReplyResult::NotRun(ReplyResult::TCP_RESET.into()));
        }
        let start = match d {
            Destination::Endpoint(e) => self.endpoint_reply_start(e, &end.ctx, routed),
            Destination::Device(dev) => self.device_reply_start(dev, &end.ctx),
        };
        let ReplyStart {
            ingress: ing,
            function: f,
            ctx,
            assumption,
        } = match start {
            Ok(s) => s,
            Err(why) => return Ok(ReplyResult::NotRun(why)),
        };
        if count.branches >= self.opts.max_branches {
            let sa = self.reply_summary_arena(arenas);
            let rs_summary = rs.copy_to(&sa);
            fault_of(&rs)?;
            fault_of(&rs_summary)?;
            drop(rs);
            drop(rs_fwd);
            drop(reply_arena);
            let v = Verdict::Unknown(self.branch_limit());
            let mut o = ended(&rs_summary, ing, v);
            if let Some(a) = &assumption {
                assume_reply_start(&mut o.run, a);
            }
            return Ok(ReplyResult::Ran(Arc::new(assemble(
                mode,
                &rs_summary,
                &sa,
                vec![o],
            )?)));
        }
        drop(rs_fwd);
        let saved = count.branches;
        let run = |arena: &Arc<SetArena>,
                   rs: &PacketSet,
                   sweep,
                   count: &mut Count,
                   arenas: &mut Arenas| {
            count.branches = saved;
            rsim_core::work::check();
            let mut reply_state = end.state.copy_to(arena);
            reply_state.start_reply();
            fault_of(rs).and_then(|()| {
                let q = Query {
                    ingress: None,
                    packets: rs.clone(),
                    reply: false,
                    reply_tcp_flags: None,
                    mode,
                };
                let ctx = ctx.clone();
                self.try_run(rs, &ing, &f, &q, reply_state, ctx, sweep, count, arenas)
            })
        };
        let mut r = run(&reply_arena, &rs, self.opts.sweep, count, arenas);
        let (reply_arena, rs) = if budget_after_sweep(&r, &rs) {
            drop(rs);
            drop(reply_arena);
            let arena = self.run_arena(arenas, self.opts.node_budget, mode);
            let rs = packets.copy_to(&arena).trace_reply(tcp_flags);
            r = run(&arena, &rs, Sweep::Off, count, arenas);
            (arena, rs)
        } else {
            (reply_arena, rs)
        };
        match r {
            Ok(mut o) => {
                if let RunBody::Walked(nodes) = &o.run.body {
                    for (at, edge, end) in branch_ends(nodes) {
                        let Verdict::Deliver(Destination::Endpoint(id)) = &end.verdict else {
                            continue;
                        };
                        o.run.targets.insert(
                            at,
                            self.return_target(sender_ingress, id, &edge.step.output)?,
                        );
                    }
                    fault_of(&rs)?;
                }
                if let Some(a) = &assumption {
                    assume_reply_start(&mut o.run, a);
                }
                let sa = self.reply_summary_arena(arenas);
                let a = assemble(mode, &rs, &sa, vec![o])?;
                reply_arena.release_tables();
                Ok(ReplyResult::Ran(Arc::new(a)))
            }
            Err(Stop::Fault(DdError::NodeBudget { budget })) => {
                count.branches = saved;
                Ok(ReplyResult::NotRun(format!(
                    "reply over the node budget {budget}"
                )))
            }
            Err(Stop::Error(ExecError::StartRequiresContext(func, _))) => Ok(ReplyResult::NotRun(
                format!("reply ingress {func} requires context"),
            )),
            Err(e) => Err(e),
        }
    }

    fn return_target(
        &self,
        ingress: &Ingress,
        id: &EndpointId,
        packets: &PacketSet,
    ) -> Result<ReturnCheck, Stop> {
        use rsim_core::Prefix;
        const MIRROR_FIELDS: [HeaderField; 5] = [
            HeaderField::Protocol,
            HeaderField::SrcIp,
            HeaderField::DstIp,
            HeaderField::SrcPort,
            HeaderField::DstPort,
        ];
        let original = packets.single_original_address(AddrField::Dst);
        fault_of(packets)?;
        let owner = |ip| self.twin.sender(ip, ingress);
        if original.and_then(owner).is_some_and(|sender| sender != id) {
            return Ok(ReturnCheck::uniform(ReturnTarget::Other));
        }
        let scratch = packets.arena().scratch(self.opts.node_budget);
        let copy = packets.copy_to(&scratch);
        // The reply's original bank holds the mirrored request. A mismatch
        // in any readable field is conclusive for that pair.
        let expected = copy.project_original();
        let (mut verified, mut wrong) =
            if copy.has_unknown_flow_field() || expected.has_unknown_flow_field() {
                let mut verified = copy.clone();
                let mut wrong = copy.empty();
                for field in MIRROR_FIELDS {
                    let (_, actual) = copy.by_unknown_field(field);
                    let (_, known) = expected.by_unknown_field(field);
                    let matched = known.project_with_original(&[field]);
                    wrong = wrong.union(&actual.filter_original(&known).difference(&matched));
                    verified = verified.intersect(&matched);
                }
                (verified, wrong)
            } else {
                let matched = expected.project_with_original(&MIRROR_FIELDS);
                (copy.intersect(&matched), copy.difference(&matched))
            };
        if let Some(ip) = original {
            if owner(ip) != Some(id) {
                verified = copy.empty();
            }
        } else {
            let mut rest = expected;
            if let Some(endpoint) = self.twin.endpoint(id) {
                for &ip in &endpoint.addresses {
                    if owner(ip) == Some(id) {
                        rest = rest.difference(&rest.in_prefix(AddrField::Dst, &Prefix::host(ip)));
                    }
                }
            }
            verified = verified.difference(&verified.filter_original(&rest));
            if !rest.is_empty() {
                for &ip in self.twin.owners.keys() {
                    let prefix = Prefix::host(ip);
                    if rest.intersects_prefix(AddrField::Dst, &prefix)
                        && owner(ip).is_some_and(|other| other != id)
                    {
                        let other = rest.in_prefix(AddrField::Dst, &prefix);
                        wrong = wrong.union(&copy.filter_original(&other));
                        rest = rest.difference(&other);
                        if rest.is_empty() {
                            break;
                        }
                    }
                }
            }
        }
        let unresolved = copy.difference(&wrong).difference(&verified);
        match scratch.fault() {
            Some(DdError::NodeBudget { budget }) => {
                return Ok(ReturnCheck::uniform(ReturnTarget::Budget { nodes: budget }));
            }
            Some(e) => return Err(Stop::Fault(e)),
            None => {}
        }
        let mut parts = [
            (ReturnTarget::Other, wrong),
            (ReturnTarget::Unverified, unresolved),
            (ReturnTarget::Sender, verified),
        ]
        .into_iter()
        .filter(|(_, packets)| !packets.is_empty());
        let Some(first) = parts.next() else {
            return Ok(ReturnCheck::uniform(ReturnTarget::Unverified));
        };
        let Some(second) = parts.next() else {
            return Ok(ReturnCheck::uniform(first.0));
        };
        scratch.release_tables();
        Ok(ReturnCheck {
            result: first.0,
            parts: [first, second].into_iter().chain(parts).collect(),
        })
    }

    /// The start of the reply to the endpoint `e`: the ingress function of
    /// the interface that delivered the forward packets. With `routed`, each
    /// first step of the reply has the assumption that the endpoint sends
    /// the reply to that interface.
    fn endpoint_reply_start(
        &self,
        e: &EndpointId,
        ctx: &Context,
        routed: bool,
    ) -> Result<ReplyStart, String> {
        let (Some(dev), Some(iface)) = (ctx.device.known(), ctx.egress_interface.known()) else {
            return Err("delivering interface not known".to_string());
        };
        let Some(f) = self.twin.ingress(dev, iface) else {
            return Err(format!("no ingress function at {dev}/{iface}"));
        };
        Ok(ReplyStart {
            ingress: Ingress::Found {
                device: dev.clone(),
                interface: iface.clone(),
                function: f.clone(),
                basis: IngressBasis::Reply,
            },
            function: f.clone(),
            ctx: Context::default(),
            assumption: routed.then(|| format!("{e} sends the reply to {dev} on {iface}")),
        })
    }

    /// The start of the reply of the device `dev` to the packets that it
    /// received for itself: the route lookup of the device in the VRF of the
    /// delivery context `ctx`, with the device and that VRF in the context.
    /// The reply skips the functions before the route lookup, so no ingress
    /// ACL and no ingress NAT of the device applies to it. The session of
    /// the context is [`SessionMatch::Local`]. The ingress of the reply
    /// names the receiving interface.
    fn device_reply_start(&self, dev: &DeviceId, ctx: &Context) -> Result<ReplyStart, String> {
        let Some(iface) = ctx.ingress_interface.known() else {
            return Err(format!("receiving interface of {dev} not known"));
        };
        let Some(vrf) = ctx.vrf.known() else {
            return Err(format!("VRF of {dev}/{iface} not known"));
        };
        let Some(f) = self.route_lookup_of(dev, iface, vrf)? else {
            return Err(format!("no route lookup of VRF {vrf} at {dev}"));
        };
        Ok(ReplyStart {
            ingress: Ingress::Found {
                device: dev.clone(),
                interface: iface.clone(),
                function: f.clone(),
                basis: IngressBasis::Reply,
            },
            function: f,
            ctx: Context {
                device: Attr::Known(dev.clone()),
                vrf: Attr::Known(vrf.clone()),
                session: Attr::Known(SessionMatch::Local),
                ..Context::default()
            },
            assumption: None,
        })
    }

    /// The unique route lookup of the device `dev` with a table of the VRF
    /// `vrf` and no fallback, in breadth-first order of the successors from
    /// the ingress function of the interface `iface`. The search stays on
    /// the functions of `dev` and stops at the first qualifying lookup
    /// on each path. A later policy redirect can have its own table for
    /// the same VRF, but locally generated replies start at the first one.
    fn route_lookup_of(
        &self,
        dev: &DeviceId,
        iface: &InterfaceId,
        vrf: &VrfId,
    ) -> Result<Option<FunctionId>, String> {
        let Some(start) = self.twin.ingress(dev, iface) else {
            return Ok(None);
        };
        let mut found = None;
        let mut seen = BTreeSet::from([start.clone()]);
        let mut queue = VecDeque::from([start.clone()]);
        while let Some(id) = queue.pop_front() {
            rsim_core::work::tick();
            let Some(f) = self.twin.function(&id) else {
                continue;
            };
            if f.device() != Some(dev) {
                continue;
            }
            let nf: &dyn NetFunction = f.as_ref();
            let any: &dyn std::any::Any = nf;
            if let Some(r) = any.downcast_ref::<RouteLookup>()
                && r.fallback.is_none()
                && r.tables.contains_key(vrf)
            {
                if found.is_some() {
                    return Err(format!("ambiguous route lookup of VRF {vrf} at {dev}"));
                }
                found = Some(id.clone());
                continue;
            }
            for next in &self.twin.successors[&id] {
                if seen.insert(next.clone()) {
                    queue.push_back(next.clone());
                }
            }
        }
        Ok(found)
    }

    /// The reason of a branch past [`ExecOptions::max_branches`].
    fn branch_limit(&self) -> Reason {
        Reason::new(
            ReasonCode::StepBudget,
            format!("branch limit {} reached", self.opts.max_branches),
        )
    }

    /// Applies one function and opens a frame for its branches.
    #[allow(clippy::too_many_arguments)]
    fn open(
        &self,
        id: &FunctionId,
        packets: PacketSet,
        ctx: Arc<Context>,
        state: Arc<FlowState>,
        nodes: &mut Vec<ExecNode>,
        visited: &mut BTreeMap<FunctionId, Vec<(LoopKey, PacketSet)>>,
        room: usize,
    ) -> Result<Frame, Stop> {
        let f = self
            .twin
            .function(id)
            .cloned()
            .ok_or_else(|| ExecError::UnknownFunction(id.clone()))?;
        let outputs = f.apply_bounded(&packets, &ctx, &state, room);
        fault_of(&packets)?;
        let mut clean = outputs.as_ref().is_some_and(|v| v.len() <= room);
        let mut branches = outputs.unwrap_or_else(|| {
            vec![Branch::new(
                packets.clone(),
                Outcome::Unknown,
                self.branch_limit(),
                (*ctx).clone(),
                (*state).clone(),
                rsim_core::Delay::unknown(rsim_core::DelayGap::Processing(id.clone())),
            )]
        });
        for b in &mut branches {
            if b.reason.code == ReasonCode::StepBudget {
                clean = false;
                b.reason = self.branch_limit();
            }
            if !Arc::ptr_eq(b.packets.arena(), packets.arena()) {
                fault_of(&b.packets)?;
                return Err(contract_violation(f.as_ref())(
                    "branch belongs to another arena".into(),
                )
                .into());
            }
        }
        check_declared(f.as_ref(), &ctx, &branches, &self.twin.successors[id])?;
        // A pool can give one original several current addresses. Resolve a
        // distinguishing predicate before applying the ordinary contract.
        let allocation = pool_selection(f.as_ref(), &packets, &ctx, &state, &branches);
        fault_of(&packets)?;
        let allocation = allocation.map_err(contract_violation(f.as_ref()))?;
        let selecting = allocation.is_some();
        let mut node_id = id.clone();
        let mut trace_function = f.clone();
        if let Some((choice, selected)) = allocation {
            node_id = FunctionId::new(format!("executor/pool/{choice}/before/{id}"));
            trace_function = self
                .twin
                .function(&choice)
                .cloned()
                .ok_or(ExecError::UnknownFunction(choice))?;
            branches = selected;
        }
        if self.opts.check_contract || selecting {
            let checked = check_sets(f.as_ref(), &packets, &branches);
            fault_of(&packets)?;
            checked?;
        }
        if branches.len() > room {
            let (mut retained, rest) = Branch::completed(&packets, branches, room);
            fault_of(&packets)?;
            if !rest.is_empty() {
                retained.push(Branch::new(
                    rest,
                    Outcome::Unknown,
                    self.branch_limit(),
                    (*ctx).clone(),
                    (*state).clone(),
                    rsim_core::Delay::unknown(rsim_core::DelayGap::Processing(id.clone())),
                ));
            }
            branches = retained;
        }
        let key = LoopKey {
            function: id.clone(),
            ctx,
            state,
        };
        if !selecting {
            visited
                .entry(id.clone())
                .or_default()
                .push((key.clone(), packets.clone()));
        }
        nodes.push(ExecNode {
            function: node_id,
            edges: Vec::with_capacity(branches.len()),
        });
        Ok(Frame {
            node: nodes.len() - 1,
            f: trace_function,
            key: key.clone(),
            packets,
            selecting,
            pending: branches.into_iter(),
            emitted: 0,
            // A selection may need to move to an earlier flood on another
            // path. Do not reuse a subtree that hides such a decision.
            clean: clean && !selecting,
            branch_start: 0,
            room,
            max_depth: 0,
            subtree_keys: SubtreeKeys::new(key),
        })
    }

    /// Follows every branch from the start function, depth first, in the
    /// order of the branches, and adds each followed branch to `branches`.
    /// Clean subtrees that reconverge at an identical `(function, packets,
    /// ctx, state)` are reused as DAG nodes. The walk uses an explicit
    /// stack. At the start of a step, the walk sweeps the arena of `packets`
    /// by [`ExecOptions::sweep`], with the sets of the walk and `keep` as the
    /// roots.
    #[allow(
        clippy::mutable_key_type,
        reason = "the order of a packet set uses its edge and its arena address, which do not change"
    )]
    #[allow(clippy::too_many_arguments)]
    fn walk(
        &self,
        start: &FunctionId,
        packets: PacketSet,
        ctx: Context,
        state: FlowState,
        sweep: Sweep,
        branches: &mut usize,
        keep: &[&PacketSet],
    ) -> Result<Vec<ExecNode>, Stop> {
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
        struct MemoKey {
            function: FunctionId,
            packets: PacketSet,
            ctx: Arc<Context>,
            state: Arc<FlowState>,
        }
        struct MemoEntry {
            node: usize,
            max_depth: usize,
            keys: BTreeSet<LoopKey>,
        }
        impl HoldsSets for MemoKey {
            fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
                let MemoKey {
                    function: _,
                    packets,
                    ctx,
                    state,
                } = self;
                f(packets);
                ctx.each_set(f);
                state.each_set(f);
            }
        }
        impl HoldsSets for MemoEntry {
            fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
                let MemoEntry {
                    node: _,
                    max_depth: _,
                    keys,
                } = self;
                for k in keys {
                    k.each_set(f);
                }
            }
        }
        let arena = Arc::clone(packets.arena());
        let mut nodes = Vec::new();
        let mut visited: BTreeMap<FunctionId, Vec<(LoopKey, PacketSet)>> = BTreeMap::new();
        let mut memo: BTreeMap<MemoKey, MemoEntry> = BTreeMap::new();
        let start_branches = *branches;
        *branches += 1;
        let mut stack = vec![
            self.open(
                start,
                packets,
                Arc::new(ctx),
                Arc::new(state),
                &mut nodes,
                &mut visited,
                self.opts
                    .max_branches
                    .saturating_sub(*branches)
                    .saturating_add(2),
            )?,
        ];
        stack[0].branch_start = *branches;
        let mut pending = stack[0].pending.len();
        while !stack.is_empty() {
            rsim_core::work::tick();
            let due = match sweep {
                Sweep::Off => false,
                Sweep::Grown(threshold) => arena.sweep_due(threshold),
                Sweep::EachStep { reuse } => {
                    arena.set_slot_reuse(reuse);
                    true
                }
            };
            if due {
                arena.sweep(|f| {
                    for s in keep {
                        f(s);
                    }
                    nodes.each_set(f);
                    for entries in visited.values() {
                        for (k, s) in entries {
                            k.each_set(f);
                            f(s);
                        }
                    }
                    for (k, m) in &memo {
                        k.each_set(f);
                        m.each_set(f);
                    }
                    stack.each_set(f);
                });
                if let Some(e) = arena.fault() {
                    return Err(Stop::Fault(e));
                }
            }
            if let Some((index, mut selected)) = shared_flood_selection(&stack, &nodes)? {
                // DFS appends a contiguous subtree. No earlier, completed
                // node points into it. Undo its loop visits and memo entries
                // before replacing the flood by a candidate decision.
                let trace = Arc::clone(&stack.last().expect("selection").f);
                for frame in stack[index..].iter().rev() {
                    frame.leave(&mut visited);
                }
                stack.truncate(index + 1);
                let frame = &mut stack[index];
                memo.retain(|_, entry| entry.node < frame.node);
                nodes.truncate(frame.node + 1);
                let node = &mut nodes[frame.node];
                node.edges.clear();
                node.function = FunctionId::new(format!(
                    "executor/pool/{}/before/{}",
                    trace.id(),
                    frame.key.function
                ));
                if selected.len() > frame.room {
                    selected = vec![Branch::new(
                        frame.packets.clone(),
                        Outcome::Unknown,
                        self.branch_limit(),
                        (*frame.key.ctx).clone(),
                        (*frame.key.state).clone(),
                        rsim_core::Delay::unknown(rsim_core::DelayGap::Processing(
                            frame.key.function.clone(),
                        )),
                    )];
                }
                *branches = frame.branch_start;
                frame.f = trace;
                frame.selecting = true;
                frame.clean = false;
                frame.pending = selected.into_iter();
                frame.emitted = 0;
                frame.max_depth = 0;
                frame.subtree_keys = SubtreeKeys::new(frame.key.clone());
                pending = stack.iter().map(|frame| frame.pending.len()).sum();
                continue;
            }
            let depth = stack.len();
            let top = stack.last_mut().expect("stack is non-empty");
            let Some(mut b) = top.pending.next() else {
                let done = stack.pop().expect("top exists");
                done.leave(&mut visited);
                // A later branch can reach the subtree when the walk has
                // branched or when a frame on the stack has a branch to
                // follow.
                let keys = done.subtree_keys.0.as_ref().filter(|_| done.clean);
                if let Some(keys) = keys
                    && (*branches > start_branches + 1
                        || stack.iter().any(|f| !f.pending.as_slice().is_empty()))
                {
                    memo.insert(
                        MemoKey {
                            function: done.key.function.clone(),
                            packets: done.packets.clone(),
                            ctx: Arc::clone(&done.key.ctx),
                            state: Arc::clone(&done.key.state),
                        },
                        MemoEntry {
                            node: done.node,
                            max_depth: done.max_depth,
                            keys: keys.clone(),
                        },
                    );
                }
                if let Some(parent) = stack.last_mut() {
                    parent.clean &= done.clean;
                    parent.max_depth = parent.max_depth.max(done.max_depth + 1);
                    if parent.clean {
                        parent.subtree_keys.merge(done.subtree_keys);
                    }
                }
                continue;
            };
            pending -= 1;
            if top.emitted > 0 {
                *branches = branches.saturating_add(1);
            }
            top.emitted += 1;
            let parent = top.node;
            let mut step = trace_step(top.f.as_ref(), &top.packets, &b);
            if top.selecting {
                // Allocation is an executor decision before the function visit.
                step.function = nodes[parent].function.clone();
            }
            fault_of(&top.packets)?;
            // A branch that keeps the context or the flow state of its input
            // shares the `Arc` of the input.
            if top.emitted > 1 || !top.pending.as_slice().is_empty() {
                narrow(&mut b.ctx, &mut b.state, &b.packets);
                fault_of(&b.packets)?;
            }
            if let Some(peer) = b.state.peer_ingress()
                && let Outcome::Forward(next) = &b.outcome
                && let Some(device) = self.twin.function(next).and_then(|f| f.device())
                && peer != device
            {
                b.state.clear_peer_ingress();
            }
            let ctx = share(&top.key.ctx, std::mem::take(&mut b.ctx));
            let state = share(&top.key.state, std::mem::take(&mut b.state));
            match &b.outcome {
                Outcome::Forward(next) => {
                    let mut seen = b.packets.empty();
                    if let Some(entries) = visited.get(next) {
                        for (anc, anc_packets) in entries {
                            if anc.ctx == ctx && anc.state == state {
                                seen = seen.union(anc_packets);
                            } else {
                                let overlap = b.packets.intersect(anc_packets);
                                if !overlap.is_empty() {
                                    let same_ctx = anc.ctx.same_for_branch(&ctx, &overlap);
                                    if !same_ctx.is_empty() {
                                        let same = anc.state.same_for_branch(&state, &same_ctx);
                                        if !same.is_empty() {
                                            seen = seen.union(&same);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    let (looped, fresh) = if seen.is_empty() {
                        (b.packets.empty(), b.packets.clone())
                    } else {
                        // A member loops when an earlier visit held the same
                        // original request with the same current header and
                        // equivalent per-packet context and flow state.
                        let l = b.packets.intersect(&seen);
                        let r = b.packets.difference(&seen);
                        (l, r)
                    };
                    fault_of(&b.packets)?;
                    let (looped, fresh, mixed) = if !looped.is_empty() && !fresh.is_empty() {
                        let overlap = looped
                            .project_original()
                            .intersect(&fresh.project_original());
                        if overlap.is_empty() {
                            (looped, fresh, b.packets.empty())
                        } else {
                            let m = b.packets.filter_original(&overlap);
                            let l = looped.difference(&m);
                            let r = fresh.difference(&m);
                            (l, r, m)
                        }
                    } else {
                        (looped, fresh, b.packets.empty())
                    };
                    fault_of(&b.packets)?;
                    let scoped = |packets: &PacketSet| {
                        let (mut ctx, mut state) = (Arc::clone(&ctx), Arc::clone(&state));
                        if packets != &b.packets {
                            narrow(Arc::make_mut(&mut ctx), Arc::make_mut(&mut state), packets);
                        }
                        (ctx, state)
                    };
                    let mut split_emitted = 0usize;
                    if !looped.is_empty() {
                        let (ctx, state) = scoped(&looped);
                        top.clean = false;
                        let mut loop_step = step.clone();
                        restrict_output(&mut loop_step, looped);
                        let edge = terminal(
                            loop_step,
                            Verdict::Drop(Reason::new(ReasonCode::Loop, format!("loop at {next}"))),
                            ctx,
                            state,
                        );
                        nodes[parent].edges.push(edge);
                        split_emitted += 1;
                    }
                    if !mixed.is_empty() {
                        let (ctx, state) = scoped(&mixed);
                        top.clean = false;
                        let mut mixed_step = step.clone();
                        restrict_output(&mut mixed_step, mixed);
                        let edge = terminal(
                            mixed_step,
                            Verdict::Unknown(Reason::new(
                                ReasonCode::Loop,
                                format!("partial loop at {next}"),
                            )),
                            ctx,
                            state,
                        );
                        nodes[parent].edges.push(edge);
                        if split_emitted > 0 {
                            *branches = branches.saturating_add(1);
                        }
                        split_emitted += 1;
                    }
                    if fresh.is_empty() {
                        continue;
                    }
                    if split_emitted > 0 {
                        *branches = branches.saturating_add(1);
                    }
                    let (ctx, state) = scoped(&fresh);
                    let mut fresh_step = step;
                    restrict_output(&mut fresh_step, fresh.clone());
                    let edge = if depth >= self.opts.max_steps {
                        top.clean = false;
                        terminal(
                            fresh_step,
                            Verdict::Unknown(Reason::new(
                                ReasonCode::StepBudget,
                                format!("step limit {} reached", self.opts.max_steps),
                            )),
                            ctx,
                            state,
                        )
                    } else if *branches > self.opts.max_branches {
                        top.clean = false;
                        terminal(
                            fresh_step,
                            Verdict::Unknown(self.branch_limit()),
                            ctx,
                            state,
                        )
                    } else {
                        let mkey = MemoKey {
                            function: next.clone(),
                            packets: fresh.clone(),
                            ctx: Arc::clone(&ctx),
                            state: Arc::clone(&state),
                        };
                        if let Some(m) = memo.get(&mkey)
                            && depth + m.max_depth < self.opts.max_steps
                            && !m.keys.iter().any(|k| {
                                visited.get(&k.function).is_some_and(|entries| {
                                    entries.iter().any(|(anc, _)| {
                                        anc.ctx.same_shape(&k.ctx) && anc.state.same_shape(&k.state)
                                    })
                                })
                            })
                        {
                            top.max_depth = top.max_depth.max(m.max_depth + 1);
                            if top.clean {
                                top.subtree_keys.add(m.keys.iter().cloned());
                            }
                            ExecEdge {
                                step: fresh_step,
                                next: Some(m.node),
                                end: None,
                            }
                        } else {
                            let next = next.clone();
                            let room = self
                                .opts
                                .max_branches
                                .saturating_add(2)
                                .saturating_sub(*branches)
                                .saturating_sub(pending)
                                .max(1);
                            let mut child = self.open(
                                &next,
                                fresh,
                                ctx,
                                state,
                                &mut nodes,
                                &mut visited,
                                room,
                            )?;
                            child.branch_start = *branches;
                            pending += child.pending.len();
                            let idx = child.node;
                            stack.push(child);
                            ExecEdge {
                                step: fresh_step,
                                next: Some(idx),
                                end: None,
                            }
                        }
                    };
                    nodes[parent].edges.push(edge);
                }
                Outcome::Deliver(d) => {
                    let v = Verdict::Deliver(d.clone());
                    nodes[parent].edges.push(terminal(step, v, ctx, state));
                }
                Outcome::Exit(x) => {
                    let v = Verdict::Exit(x.clone());
                    nodes[parent].edges.push(terminal(step, v, ctx, state));
                }
                Outcome::Drop => {
                    let v = Verdict::Drop(b.reason.clone());
                    nodes[parent].edges.push(terminal(step, v, ctx, state));
                }
                Outcome::Unknown => {
                    let v = Verdict::Unknown(b.reason.clone());
                    nodes[parent].edges.push(terminal(step, v, ctx, state));
                }
            }
        }
        Ok(nodes)
    }
}

/// A function application whose branches the walk has not all followed.
struct Frame {
    node: usize,
    f: Arc<dyn NetFunction>,
    key: LoopKey,
    packets: PacketSet,
    // A selection precedes the function visit. It cannot itself close a loop.
    selecting: bool,
    pending: std::vec::IntoIter<Branch>,
    emitted: usize,
    branch_start: usize,
    room: usize,
    clean: bool,
    max_depth: usize,
    subtree_keys: SubtreeKeys,
}

impl Frame {
    fn leave(&self, visited: &mut BTreeMap<FunctionId, Vec<(LoopKey, PacketSet)>>) {
        if !self.selecting
            && let Some(list) = visited.get_mut(&self.key.function)
        {
            list.pop();
            if list.is_empty() {
                visited.remove(&self.key.function);
            }
        }
    }
}

/// A flood replicates the already allocated packet. When a later predicate
/// distinguishes that allocation, apply its cut before the earliest copy
/// that shares the writer. Both restrictions must be strict for every
/// affected original, so re-entering the flood cannot repeat the same cut.
fn shared_flood_selection(
    stack: &[Frame],
    nodes: &[ExecNode],
) -> Result<Option<(usize, Vec<Branch>)>, Stop> {
    let Some((decision, parents)) = stack.split_last() else {
        return Ok(None);
    };
    if !decision.selecting || decision.emitted != 0 {
        return Ok(None);
    }
    let Some(selected) = decision
        .pending
        .as_slice()
        .iter()
        .find(|b| b.alternative.is_some())
    else {
        return Ok(None);
    };
    let active = decision.key.state.as_ref();
    for (index, frame) in parents.iter().enumerate() {
        let Some(copy) = nodes[frame.node]
            .edges
            .last()
            .and_then(|e| e.step.flood_copy.as_ref())
        else {
            continue;
        };
        if copy.count < 2 {
            continue;
        }
        let before = frame.key.state.as_ref();
        for suspended in [false, true] {
            let (writer, input) = if suspended {
                if !before.is_transport() {
                    continue;
                }
                let Some(inner) = before.inner_state() else {
                    continue;
                };
                (inner, frame.packets.decapsulate().done)
            } else {
                (before, frame.packets.clone())
            };
            for pool in writer.address_pools() {
                let (field, choice, reply) = pool;
                if choice != decision.f.id()
                    || parents[index..]
                        .iter()
                        .any(|p| !p.selecting && p.f.id() == choice)
                {
                    continue;
                }
                let (packets, network) = if writer.shares_pool(active, field) {
                    (selected.packets.clone(), active.pool_network(field))
                } else if active.is_transport()
                    && let Some(inner) = active.inner_state()
                    && writer.shares_pool(inner, field)
                {
                    (
                        selected.packets.decapsulate().done,
                        inner.pool_network(field),
                    )
                } else {
                    continue;
                };
                let cut = packets.project_allocations(&[(current_address(field, reply), network)]);
                let empty = Context::default();
                let context = if suspended {
                    &empty
                } else {
                    frame.key.ctx.as_ref()
                };
                let selection = split_pool(frame.f.as_ref(), &input, context, writer, pool, &cut);
                fault_of(&input)?;
                if let Some((_, mut branches)) = selection {
                    if suspended {
                        restore_transport(&frame.packets, &frame.key.ctx, before, &mut branches);
                    }
                    let checked = check_sets(frame.f.as_ref(), &frame.packets, &branches);
                    fault_of(&frame.packets)?;
                    checked?;
                    return Ok(Some((index, branches)));
                }
            }
        }
    }
    Ok(None)
}

impl HoldsSets for LoopKey {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        let LoopKey {
            function: _,
            ctx,
            state,
        } = self;
        ctx.each_set(f);
        state.each_set(f);
    }
}

impl HoldsSets for SubtreeKeys {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        let SubtreeKeys(keys) = self;
        for k in keys.iter().flatten() {
            k.each_set(f);
        }
    }
}

impl HoldsSets for Frame {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        let Frame {
            node: _,
            f: _,
            key,
            packets,
            pending,
            selecting: _,
            emitted: _,
            branch_start: _,
            room: _,
            clean: _,
            max_depth: _,
            subtree_keys,
        } = self;
        key.each_set(f);
        f(packets);
        pending.as_slice().each_set(f);
        subtree_keys.each_set(f);
    }
}

/// True if `r` reached the node budget of the arena of `s` after a sweep
/// of that arena freed a node.
fn budget_after_sweep<T>(r: &Result<T, Stop>, s: &PacketSet) -> bool {
    matches!(r, Err(Stop::Fault(DdError::NodeBudget { .. }))) && s.arena().freed_nodes() > 0
}

/// A run that ended before a function.
fn ended(input: &PacketSet, ingress: Ingress, verdict: Verdict) -> RunOut {
    let summary = Summary::Same(verdict.clone());
    RunOut {
        run: Run {
            ingress,
            assumption: None,
            targets: BTreeMap::new(),
            input: input.clone(),
            body: RunBody::Ended(Box::new(End {
                verdict,
                ctx: Arc::new(Context::default()),
                state: Arc::new(FlowState::new()),
            })),
        },
        parts: vec![Part {
            packets: input.project_original(),
            summary,
        }],
        replies: Vec::new(),
    }
}

fn check_arena(arena: &SetArena) -> Result<(), ExecError> {
    match arena.fault() {
        Some(e) => Err(ExecError::PacketSet(e)),
        None => Ok(()),
    }
}

/// The answer of the runs of one query. The branch indexes count over all
/// runs. A path query has 1 summary part: if the parts have different
/// results, the result depends on fields that the query does not state.
fn assemble(
    mode: Mode,
    input: &PacketSet,
    summary_arena: &Arc<rsim_core::SetArena>,
    outs: Vec<RunOut>,
) -> Result<Answer, ExecError> {
    check_arena(input.arena())?;
    check_arena(summary_arena)?;
    let mut runs = Vec::new();
    let mut parts = Vec::new();
    let mut replies = Vec::new();
    for (run, o) in outs.into_iter().enumerate() {
        for (end, result) in o.replies {
            replies.push(Reply { run, end, result });
        }
        check_arena(o.run.input.arena())?;
        for p in o.parts {
            check_arena(p.packets.arena())?;
            parts.push(Part {
                packets: p.packets.copy_to(summary_arena),
                summary: p.summary,
            });
        }
        check_arena(summary_arena)?;
        runs.push(o.run);
    }
    let summary = match mode {
        Mode::Set => crate::answer::merge(parts),
        Mode::Path => {
            if parts.is_empty() {
                Vec::new()
            } else {
                let s = match parts.first() {
                    Some(first) if parts.iter().all(|p| p.summary == first.summary) => {
                        first.summary.clone()
                    }
                    _ => parts
                        .iter()
                        .find_map(|p| match &p.summary {
                            Summary::Same(Verdict::Unknown(r))
                                if matches!(
                                    r.code,
                                    ReasonCode::SetBudget | ReasonCode::StepBudget
                                ) =>
                            {
                                Some(p.summary.clone())
                            }
                            _ => None,
                        })
                        .or_else(|| {
                            let (first, rest) = parts.split_first()?;
                            rest.iter().try_fold(first.summary.clone(), |acc, p| {
                                crate::answer::agreement(&acc, &p.summary)
                            })
                        })
                        .unwrap_or_else(|| {
                            Summary::Same(Verdict::Unknown(Reason::new(
                                ReasonCode::MatchUnknown,
                                "result depends on unstated fields",
                            )))
                        }),
                };
                vec![Part {
                    packets: input.copy_to(summary_arena).project_original(),
                    summary: s,
                }]
            }
        }
    };
    let copied = input.copy_to(summary_arena);
    check_arena(input.arena())?;
    check_arena(summary_arena)?;
    let checked = check_parts(&summary, &copied);
    check_arena(summary_arena)?;
    checked.map_err(ExecError::Aggregation)?;
    Ok(Answer {
        mode,
        input: copied,
        runs,
        summary,
        replies,
    })
}

/// Retains the routing assumption even on a reply with no steps.
fn assume_reply_start(run: &mut Run, a: &str) {
    run.assumption = Some(match run.assumption.take() {
        Some(prior) if prior != a => format!("{a}. {prior}"),
        _ => a.to_owned(),
    });
    if let RunBody::Walked(nodes) = &mut run.body
        && let Some(root) = nodes.first_mut()
    {
        for edge in &mut root.edges {
            edge.step.assumption = Some(match edge.step.assumption.take() {
                Some(other) if other != a => format!("{a}. {other}"),
                _ => a.to_string(),
            });
        }
    }
}

/// The start function, the ingress, the context and the assumption of the
/// first steps of a reply run.
struct ReplyStart {
    ingress: Ingress,
    function: FunctionId,
    ctx: Context,
    assumption: Option<String>,
}

/// Checks the summary parts of a run. A fault of the arena in the check is
/// the error. The set operations after a fault give empty sets.
fn check_run_parts(parts: &[Part], s: &PacketSet) -> Result<(), Stop> {
    let checked = check_parts(parts, s);
    fault_of(s)?;
    checked.map_err(|e| ExecError::Aggregation(e).into())
}

/// Checks that the summary parts are disjoint and cover the input, by
/// original request.
fn check_parts(parts: &[Part], input: &PacketSet) -> Result<(), String> {
    let mut covered = input.empty();
    for p in parts {
        if !covered.intersect(&p.packets).is_empty() {
            return Err("two summary parts hold the same packets".into());
        }
        covered = covered.union(&p.packets);
    }
    if covered != input.project_original() {
        return Err("the summary parts do not cover the input".into());
    }
    Ok(())
}

fn narrow(ctx: &mut Context, state: &mut FlowState, packets: &PacketSet) {
    if let Attr::Known(SessionMatch::New { entry } | SessionMatch::Untracked { entry }) =
        &mut ctx.session
    {
        *entry = entry.filter_original(packets);
    }
    *state = state.for_branch(packets);
}

fn terminal(
    step: TraceStep,
    verdict: Verdict,
    ctx: Arc<Context>,
    state: Arc<FlowState>,
) -> ExecEdge {
    ExecEdge {
        step,
        next: None,
        end: Some(End {
            verdict,
            ctx,
            state,
        }),
    }
}

fn restrict_output(step: &mut TraceStep, packets: PacketSet) {
    if packets != step.output {
        step.qos.dscp = packets.dscp();
        step.qos.ecn = packets.ecn();
        step.output = packets;
    }
}

fn trace_step(f: &dyn NetFunction, input: &PacketSet, b: &Branch) -> TraceStep {
    let mut provenance = f.provenance().to_vec();
    for span in &b.spans {
        if !provenance.contains(span) {
            provenance.push(span.clone());
        }
    }
    TraceStep {
        function: f.id().clone(),
        kind: f.kind(),
        device: f.device().cloned(),
        input: input.clone(),
        output: b.packets.clone(),
        outcome: b.outcome.clone(),
        reason: b.reason.clone(),
        provenance,
        delay: b.delay.clone(),
        alternative: b.alternative.clone(),
        flood_copy: b.flood_copy.clone(),
        qos: QosView {
            dscp: b.packets.dscp(),
            ecn: b.packets.ecn(),
            traffic_class: b.ctx.traffic_class.clone(),
            drop_precedence: b.ctx.drop_precedence.clone(),
            queue: b.ctx.queue.clone(),
        },
        rate_condition: b.rate_condition.clone(),
        mtu: b.mtu,
        assumption: b.assumption.clone(),
        rib_guard: if f.kind() == FunctionKind::RouteLookup {
            b.rib_guard.unwrap_or(RibGuardFlag::NotChecked)
        } else {
            RibGuardFlag::NotApplicable
        },
        reply_session: match &b.ctx.session {
            Attr::Known(SessionMatch::Reply { index, .. }) => Some(*index),
            _ => None,
        },
    }
}

fn ctx_attr_eq(a: &Context, b: &Context, attr: ContextAttr) -> bool {
    match attr {
        ContextAttr::Device => a.device == b.device,
        ContextAttr::IngressInterface => a.ingress_interface == b.ingress_interface,
        ContextAttr::Vrf => a.vrf == b.vrf,
        ContextAttr::SrcZone => a.src_zone == b.src_zone,
        ContextAttr::DstZone => a.dst_zone == b.dst_zone,
        ContextAttr::Session => a.session == b.session,
        ContextAttr::EgressInterface => a.egress_interface == b.egress_interface,
        ContextAttr::NextHop => a.next_hop == b.next_hop,
        ContextAttr::NeighbourTarget => a.neighbour == b.neighbour,
        ContextAttr::Application => a.application == b.application,
        ContextAttr::TrafficClass => a.traffic_class == b.traffic_class,
        ContextAttr::DropPrecedence => a.drop_precedence == b.drop_precedence,
        ContextAttr::Queue => a.queue == b.queue,
        ContextAttr::IngressPort => a.ingress_port == b.ingress_port,
        ContextAttr::BridgeDomain => a.bridge_domain == b.bridge_domain,
    }
}

/// Checks the function contract: the rules of [`check_structure`], the
/// partition rule and the QoS header rule.
pub fn check_contract(
    f: &dyn NetFunction,
    input: &PacketSet,
    ctx: &Context,
    branches: &[Branch],
) -> Result<(), ExecError> {
    let result = check_structure(f, ctx, branches).and_then(|()| check_sets(f, input, branches));
    if let Some(e) = input.arena().fault() {
        return Err(ExecError::PacketSet(e));
    }
    result
}

fn contract_violation(f: &dyn NetFunction) -> impl Fn(String) -> ExecError + '_ {
    move |detail| ExecError::ContractViolation {
        function: f.id().clone(),
        detail,
    }
}

/// Checks the partition rule and the QoS header rule of the function
/// contract with packet set operations.
fn check_sets(
    f: &dyn NetFunction,
    input: &PacketSet,
    branches: &[Branch],
) -> Result<(), ExecError> {
    let violation = contract_violation(f);
    check_partition(input, branches).map_err(&violation)?;
    let qos_written = f.qos_writes();
    let kept_qos: Vec<HeaderField> = HeaderField::QOS
        .into_iter()
        .filter(|h| !qos_written.contains(h))
        .collect();
    if !kept_qos.is_empty() {
        let before = input.project_with_original(&kept_qos);
        for b in branches {
            if !b
                .packets
                .project_with_original(&kept_qos)
                .is_subset(&before)
            {
                return Err(violation(
                    "a QoS marking changed without a declared QoS write".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Checks the rules of the function contract that need no packet set
/// operation: the shape of the branches ([`check_shape`]) and the context
/// attribute rule. A `Forward` branch to `next` sets each attribute of
/// `provides_to(next)`, clears each other attribute of `clears_to(next)`,
/// and clears no attribute outside them.
pub fn check_structure(
    f: &dyn NetFunction,
    ctx: &Context,
    branches: &[Branch],
) -> Result<(), ExecError> {
    let mut successors = f.successors();
    successors.sort();
    check_declared(f, ctx, branches, &successors)
}

fn check_declared(
    f: &dyn NetFunction,
    ctx: &Context,
    branches: &[Branch],
    successors: &[FunctionId],
) -> Result<(), ExecError> {
    let violation = contract_violation(f);
    check_shape(branches).map_err(&violation)?;
    let provides = f.provides();
    let clears = f.clears();
    let enters = f.enters_device();
    let indexed = (branches.len() > 1).then(|| f.provided_by_successor());
    for b in branches {
        let (edge_clears, forward_to) = match &b.outcome {
            Outcome::Forward(next) => {
                if successors.binary_search(next).is_err() {
                    return Err(violation(format!("undeclared successor {next}")));
                }
                let edge_provides = indexed
                    .as_ref()
                    .and_then(|index| index.get(next))
                    .cloned()
                    .unwrap_or_else(|| f.provides_to(next));
                let edge_clears = f.clears_to(next);
                for attr in &edge_provides {
                    if !b.ctx.is_set(*attr) {
                        return Err(violation(format!(
                            "attribute {attr:?} not set on the branch to {next}"
                        )));
                    }
                }
                for attr in &edge_clears {
                    if !edge_provides.contains(attr) && b.ctx.is_set(*attr) {
                        return Err(violation(format!(
                            "attribute {attr:?} not cleared on the branch to {next}"
                        )));
                    }
                }
                (edge_clears, Some((next, edge_provides)))
            }
            _ => (clears.clone(), None),
        };
        for attr in ContextAttr::ALL {
            if provides.contains(&attr) {
                // An attribute of `provides` that the edge neither provides
                // nor clears keeps the value of the input.
                if let Some((next, edge_provides)) = &forward_to
                    && !edge_provides.contains(&attr)
                    && !edge_clears.contains(&attr)
                    && (!enters || ContextAttr::CROSS_DEVICE.contains(&attr))
                    && !ctx_attr_eq(ctx, &b.ctx, attr)
                {
                    return Err(violation(format!(
                        "attribute {attr:?} changed on the preserving branch to {next}"
                    )));
                }
                continue;
            }
            if enters && !ContextAttr::CROSS_DEVICE.contains(&attr) {
                if b.ctx.is_set(attr) {
                    return Err(violation(format!(
                        "enters_device function left attribute {attr:?} set"
                    )));
                }
                continue;
            }
            if edge_clears.contains(&attr) && !b.ctx.is_set(attr) {
                continue;
            }
            if !ctx_attr_eq(&b.ctx, ctx, attr) {
                return Err(violation(format!(
                    "attribute {attr:?} changed without being provided or cleared"
                )));
            }
        }
    }
    Ok(())
}

/// Separate the feasible allocations on either side of a decision. A
/// continuation runs the function on the restricted input with its own
/// bindings, so an ECMP choice or a flood stays inside the allocation.
fn pool_selection(
    f: &dyn NetFunction,
    input: &PacketSet,
    ctx: &Context,
    state: &FlowState,
    branches: &[Branch],
) -> Result<Option<(FunctionId, Vec<Branch>)>, String> {
    // Admission can split the restored header while the input still
    // carries the transport. Even a denied branch can hold inner packets
    // with the transport state. Compare addresses on the same header.
    if f.kind() == FunctionKind::Decapsulation && state.is_transport() {
        // A sender check can remove the outer address on both arms.
        // Resolve that choice before comparing the inner owner partitions.
        type Receiver = rsim_functions::WireguardDecap<rsim_functions::WireguardAdmission>;
        let any: &dyn std::any::Any = f;
        if state.address_pools().next().is_some()
            && let Some(wg) = any.downcast_ref::<Receiver>()
        {
            for pool in state.address_pools() {
                if current_address(pool.0, pool.2) != HeaderField::SrcIp {
                    continue;
                }
                for group in wg.sender_partitions(input) {
                    let cut = group.project_with_original(&[HeaderField::SrcIp]);
                    if let Some(selected) = split_pool(f, input, ctx, state, pool, &cut) {
                        return Ok(Some(selected));
                    }
                }
            }
        }
        if let Some(inner) = state.inner_state()
            && inner.address_pools().next().is_some()
        {
            let restored = restored_branches(branches, inner);
            let decision = select_pool_on_header(
                f,
                &input.decapsulate().done,
                &Context::default(),
                inner,
                &restored,
            )?;
            if let Some((choice, mut selected)) = decision {
                restore_transport(input, ctx, state, &mut selected);
                return Ok(Some((choice, selected)));
            }
        }
        // Admission has consumed the outer header. Its fields cannot be
        // compared with the inner fields of a rejected packet.
        if state.address_pools().next().is_some() {
            check_domains(input, branches, PacketSet::project_original)?;
        }
        return Ok(None);
    }
    if f.kind() == FunctionKind::Encapsulation
        && !state.is_transport()
        && state.address_pools().next().is_some()
    {
        return select_pool_on_header(f, input, ctx, state, &restored_branches(branches, state));
    }
    select_pool_on_header(f, input, ctx, state, branches)
}

fn restore_transport(input: &PacketSet, ctx: &Context, state: &FlowState, branches: &mut [Branch]) {
    for branch in branches {
        branch.packets = input.filter_inner_addresses(&branch.packets);
        branch.state = state.with_inner(branch.state.clone());
        branch.ctx = ctx.clone();
    }
}

fn current_address(field: HeaderField, reply: bool) -> HeaderField {
    match (field, reply) {
        (HeaderField::SrcIp, true) => HeaderField::DstIp,
        (HeaderField::DstIp, true) => HeaderField::SrcIp,
        _ => field,
    }
}

fn restored_branches(branches: &[Branch], inner: &FlowState) -> Vec<Branch> {
    branches
        .iter()
        .cloned()
        .map(|mut branch| {
            let split = branch.packets.decapsulate();
            branch.packets = split.plain.union(&split.done);
            branch.state = inner.clone();
            branch
        })
        .collect()
}

fn select_pool_on_header(
    f: &dyn NetFunction,
    input: &PacketSet,
    ctx: &Context,
    state: &FlowState,
    branches: &[Branch],
) -> Result<Option<(FunctionId, Vec<Branch>)>, String> {
    if state.address_pools().next().is_none() {
        return Ok(None);
    }
    let mut retained = Vec::new();
    for pool @ (field, _, reply) in state.address_pools() {
        let address = current_address(field, reply);
        let before = state.pool_network(field);
        let network = branches
            .iter()
            .filter(|b| b.state.address_pools().any(|other| other == pool))
            .map(|b| b.state.pool_network(field))
            .fold(before, u8::max);
        // A prefix can replace bits that distinguished two allocations.
        // Separate those networks first so the remaining host bits are
        // a unique key for each original on both sides of the rewrite.
        if network > before
            && let Some(cut) = input.allocation_network_cut(address, network)
            && let Some(selected) = split_pool(f, input, ctx, state, pool, &cut)
        {
            return Ok(Some(selected));
        }
        if branches
            .iter()
            .all(|b| b.state.address_pools().any(|other| other == pool))
        {
            retained.push((address, network));
        }
    }
    if retained.len() == state.address_pools().count() {
        check_domains(input, branches, |s| s.project_allocations(&retained))?;
    }
    let Err(error) = check_domains(input, branches, PacketSet::project_original) else {
        return Ok(None);
    };
    for (field, choice, reply) in state.address_pools() {
        let address = current_address(field, reply);
        let cuts = if let Some(key) = retained.iter().find(|k| k.0 == address) {
            branches
                .iter()
                .map(|b| b.packets.project_allocations(&[*key]))
                .collect::<Vec<_>>()
        } else if matches!(
            f.kind(),
            FunctionKind::SourceNat | FunctionKind::DestinationNat
        ) {
            // A subsequent rewrite can remove the deciding address.
            f.predicates()
                .into_iter()
                .map(|p| input.split(p).matched.project_with_original(&[address]))
                .collect()
        } else {
            continue;
        };
        for cut in cuts {
            let pool = (field, choice, reply);
            if let Some(selected) = split_pool(f, input, ctx, state, pool, &cut) {
                return Ok(Some(selected));
            }
        }
    }
    Err(error)
}

fn split_pool(
    f: &dyn NetFunction,
    input: &PacketSet,
    ctx: &Context,
    state: &FlowState,
    (field, choice, reply): (HeaderField, &FunctionId, bool),
    cut: &PacketSet,
) -> Option<(FunctionId, Vec<Branch>)> {
    let yes = input.intersect(cut);
    let no = input.difference(&yes);
    let common = yes.project_original().intersect(&no.project_original());
    if common.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let forward = |packets, detail: &str, context, state| {
        Branch::new(
            packets,
            Outcome::Forward(f.id().clone()),
            Reason::new(ReasonCode::Passed, detail),
            context,
            state,
            rsim_core::Delay::zero(),
        )
    };
    let other = input.difference(&input.filter_original(&common));
    if !other.is_empty() {
        out.push(forward(
            other,
            "one allocation group",
            ctx.clone(),
            state.clone(),
        ));
    }
    for (index, set) in [(0, yes), (1, no)] {
        let packets = set.filter_original(&common);
        let mut context = ctx.clone();
        let selected = state.select_address(field, &packets, reply, &mut context);
        let label = format!("address group {} of {choice}", index + 1);
        out.push(
            forward(packets, &label, context, selected)
                .with_assumption(label.clone())
                .with_alternative(Alternative {
                    choice: choice.clone(),
                    kind: AlternativeKind::Candidate,
                    key: format!("pool at {}", f.id()).into(),
                    index,
                    count: 2,
                    label,
                }),
        );
    }
    Some((choice.clone(), out))
}

/// Checks that the branches partition the input: in each alternative of a
/// forwarding choice and in each copy of a flood. The input is compared by
/// original request, because a branch can rewrite the current header.
pub fn check_partition(input: &PacketSet, branches: &[Branch]) -> Result<(), String> {
    check_shape(branches)?;
    check_domains(input, branches, PacketSet::project_original)
}

fn check_domains(
    input: &PacketSet,
    branches: &[Branch],
    orig: impl Fn(&PacketSet) -> PacketSet,
) -> Result<(), String> {
    let mut plain = Vec::new();
    let mut groups: BTreeMap<_, BTreeMap<u32, PacketSet>> = BTreeMap::new();
    for b in branches {
        if let Some(a) = &b.alternative {
            let g = groups
                .entry((0, &a.choice, &a.key))
                .or_default()
                .entry(a.index)
                .or_insert_with(|| input.empty());
            if !g.intersect(&orig(&b.packets)).is_empty() {
                return Err(format!(
                    "alternative {} of {} duplicates packets",
                    a.index, a.key
                ));
            }
            *g = g.union(&orig(&b.packets));
        } else if let Some(fc) = &b.flood_copy {
            let g = groups
                .entry((1, &fc.flood, &fc.key))
                .or_default()
                .entry(fc.index)
                .or_insert_with(|| input.empty());
            if !g.intersect(&orig(&b.packets)).is_empty() {
                return Err(format!("flood copy {} duplicates packets", fc.index));
            }
            *g = g.union(&orig(&b.packets));
        } else {
            plain.push(orig(&b.packets));
        }
    }
    let mut covered = input.empty();
    for p in &plain {
        if !covered.intersect(p).is_empty() {
            return Err("two branches carry the same packets".into());
        }
        covered = covered.union(p);
    }
    for ((_, choice, key), alts) in &groups {
        let mut it = alts.values();
        let first = it.next().expect("a group has a member");
        if it.any(|s| s != first) {
            return Err(format!(
                "the alternatives or copies of {choice} {key} carry different packets"
            ));
        }
        if !covered.intersect(first).is_empty() {
            return Err(format!(
                "{choice} {key} duplicates packets of another branch"
            ));
        }
        covered = covered.union(first);
    }
    if covered != orig(input) {
        return Err("the branches do not cover the input".into());
    }
    Ok(())
}

/// Checks that no branch is empty, that no branch has both an alternative
/// and a flood copy, and that the alternatives of one choice have one kind.
pub fn check_shape(branches: &[Branch]) -> Result<(), String> {
    #[derive(Default)]
    struct Group<'a> {
        count: u32,
        members: BTreeMap<u32, &'a str>,
    }
    let mut groups = BTreeMap::new();
    let mut alt_kinds = BTreeMap::new();
    for b in branches {
        if b.packets.is_empty() {
            return Err("a branch is empty".into());
        }
        if b.alternative.is_some() && b.flood_copy.is_some() {
            return Err("a branch has both an alternative and a flood copy".into());
        }
        if let Some(a) = &b.alternative {
            let k = (&a.choice, &a.key);
            if let Some(&prev) = alt_kinds.get(&k)
                && prev != a.kind
            {
                return Err(format!(
                    "choice {} key {} mixes alternative kinds",
                    a.choice, a.key
                ));
            }
            alt_kinds.insert(k, a.kind);
        }
        let (key, index, count, label) = if let Some(a) = &b.alternative {
            (
                (false, &a.choice, &a.key),
                a.index,
                a.count,
                a.label.as_str(),
            )
        } else if let Some(c) = &b.flood_copy {
            ((true, &c.flood, &c.key), c.index, c.count, c.port.as_str())
        } else {
            continue;
        };
        let group = groups.entry(key).or_insert_with(|| Group {
            count,
            ..Group::default()
        });
        if index >= count || group.count != count {
            return Err(format!(
                "invalid index {index} or count {count} for {}",
                key.2
            ));
        }
        if group
            .members
            .insert(index, label)
            .is_some_and(|prev| prev != label)
        {
            return Err(format!("inconsistent label for {} index {index}", key.2));
        }
    }
    for ((_, function, key), group) in groups {
        if group.members.len() != group.count as usize {
            return Err(format!(
                "{function} {key} has {} of {} indices",
                group.members.len(),
                group.count
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::{PROTO_TCP, SetSpec};

    /// The input of a run and 2 summary parts that cover it.
    fn input_and_parts(arena: &Arc<rsim_core::SetArena>) -> (PacketSet, Vec<Part>) {
        let set = |dst: &str| {
            PacketSet::from_spec(
                arena,
                &SetSpec {
                    src_ip: Some(vec!["192.0.2.0/24".parse().unwrap()]),
                    dst_ip: Some(vec![dst.parse().unwrap()]),
                    protocol: Some(vec![(PROTO_TCP, PROTO_TCP)]),
                    dst_port: Some(vec![(1, 1000)]),
                    ..SetSpec::default()
                },
            )
            .rewrite(&rsim_core::Rewrite {
                dst_port: Some(rsim_core::FieldValue::Known(443)),
                ..rsim_core::Rewrite::default()
            })
        };
        let (a, b) = (set("198.51.100.0/25"), set("203.0.113.0/24"));
        let part = |s: &PacketSet| Part {
            packets: s.project_original(),
            summary: Summary::Same(Verdict::Unknown(Reason::new(ReasonCode::MatchUnknown, ""))),
        };
        let parts = vec![part(&a), part(&b)];
        (a.union(&b), parts)
    }

    #[test]
    fn pool_selection_checks_allocations_and_restricts_their_bindings() {
        use rsim_core::{FieldValue, Rewrite, Session, SessionDirection};
        use rsim_topologies::{Dev, generic_router, ip, udp};
        let r = Dev::new("r", generic_router());
        let f = rsim_functions::DeviceDelivery {
            meta: r.meta("deliver", 1, 1),
        };
        let arena = SetArena::standalone();
        let request = PacketSet::single(&arena, &udp("192.0.2.1", 40000, "203.0.113.1", 53));
        let translate = |s| {
            request.rewrite(&Rewrite {
                dst_ip: Some(FieldValue::Known(ip(s))),
                ..Default::default()
            })
        };
        let a = translate("198.51.100.10");
        let b = translate("198.51.100.11");
        let pool = a.union(&b);
        let mut state = FlowState::new();
        state.allocate_address(HeaderField::DstIp, r.id("dnat"));
        let (entry_flow, commit_flow) = request.session_binding(&pool);
        let dev = DeviceId::new("r");
        let (state, slot) = state.with_session(
            &dev,
            Session {
                entry_flow,
                commit_flow,
                translated: true,
                vrf: None,
                ingress_interface: None,
                created_by: r.id("commit"),
            },
        );
        let ctx = Context {
            session: Attr::Known(SessionMatch::New {
                entry: pool.clone(),
            }),
            ..Default::default()
        };
        let drop = |set: &PacketSet| {
            f.meta
                .drop(set.clone(), ReasonCode::NoRoute, "no route", &ctx, &state)
        };
        let select = |branches: &[Branch]| pool_selection(&f, &pool, &ctx, &state, branches);
        assert!(select(&[drop(&a)]).is_err());
        assert!(select(&[drop(&a), drop(&pool)]).is_err());
        let (_, selected) = select(&[drop(&a), drop(&b)]).unwrap().unwrap();
        assert_eq!(selected.len(), 2);
        for (branch, expected) in selected.iter().zip([a, b]) {
            assert_eq!(branch.packets, expected);
            let Attr::Known(SessionMatch::New { entry }) = &branch.ctx.session else {
                panic!("missing lookup")
            };
            assert_eq!(entry, &expected);
            let session = branch.state.session(&dev, slot).unwrap();
            assert_eq!(session.commit_flow, request.session_binding(&expected).1);
            let back = branch
                .state
                .matched(&dev, slot, SessionDirection::Reply, false);
            assert!(back.address_pools().next().is_none());
        }
        let mut fixed = state.clone();
        fixed.fix_address(HeaderField::DstIp);
        assert!(fixed.address_pools().next().is_none());
        assert_eq!(state.address_pools().count(), 1);
    }

    #[test]
    fn pool_binding_keeps_the_address_but_not_ambiguous_ports() {
        use rsim_core::{FieldValue, Rewrite, Session, SessionDirection};
        use rsim_topologies::{Dev, generic_router, ip, udp};

        let r = Dev::new("r", generic_router());
        let arena = SetArena::standalone();
        let request = PacketSet::single(&arena, &udp("192.0.2.1", 40000, "203.0.113.1", 53));
        let member = |s| {
            request.rewrite(&Rewrite {
                dst_ip: Some(FieldValue::Known(ip(s))),
                ..Default::default()
            })
        };
        let first = member("198.51.100.10");
        let pool = first.union(&member("198.51.100.11"));
        let session = |entry: &PacketSet, commit: &PacketSet| {
            let (entry_flow, commit_flow) = entry.session_binding(commit);
            Session {
                entry_flow,
                commit_flow,
                translated: true,
                vrf: Some(VrfId::new("default")),
                ingress_interface: None,
                created_by: r.id("commit"),
            }
        };
        let mut state = FlowState::new();
        state.allocate_address(HeaderField::DstIp, r.id("dnat"));
        let (state, _) = state.with_session(&DeviceId::new("r"), session(&request, &pool));
        let port = |p| {
            pool.rewrite(&Rewrite {
                src_port: Some(FieldValue::Known(p)),
                ..Default::default()
            })
        };
        let device = Dev::new("backend", generic_router());
        let backend = DeviceId::new("backend");
        let return_vrf = rsim_functions::ReturnVrf {
            meta: device.meta("vrf", 1, 1),
            commit: r.id("commit"),
            lookups: [(VrfId::new("default"), device.id("lookup"))].into(),
            fallback: device.id("fallback"),
        };
        let translated = port(50000);
        let reply = translated.reply();
        for ambiguous in [false, true] {
            let entry = if ambiguous {
                pool.union(&port(40001))
            } else {
                pool.clone()
            };
            let (state, slot) = state.with_session(&backend, session(&entry, &translated));
            let split = state.match_session(&backend, slot, &reply, SessionDirection::Reply, true);
            let routed = return_vrf.apply(&reply, &Context::default(), &state);
            assert_eq!(routed.len(), 1);
            assert_eq!(routed[0].packets, reply);
            if ambiguous {
                assert_eq!(routed[0].reason.code, ReasonCode::MatchUnknown);
                assert_eq!(split.ambiguous, reply);
                assert!(split.matched.is_empty());
            } else {
                assert_eq!(routed[0].outcome, Outcome::Forward(device.id("lookup")));
                assert!(split.ambiguous.is_empty());
                assert_eq!(split.matched, pool.reply());
                let address = first.reply().project_with_original(&[HeaderField::SrcIp]);
                let one = reply.intersect(&address);
                let split =
                    state.match_session(&backend, slot, &one, SessionDirection::Reply, true);
                assert_eq!(split.matched, first.reply());
                let deferred = state.matched(&backend, slot, SessionDirection::Reply, true);
                let (dst, deferred, _) = deferred
                    .translate_at(&backend, slot, AddrField::Dst, &one)
                    .unwrap();
                let (src, _, _) = deferred
                    .translate_at(&backend, slot, AddrField::Src, &dst)
                    .unwrap();
                assert_eq!(src, first.reply());
            }
        }
    }

    #[test]
    fn the_loop_keys_of_a_subtree_stop_at_the_cap() {
        let key = |i: usize| LoopKey {
            function: FunctionId::new(format!("f{i}").as_str()),
            ctx: Arc::new(Context::default()),
            state: Arc::new(FlowState::new()),
        };
        let mut keys = SubtreeKeys::new(key(0));
        keys.add((1..MAX_SUBTREE_KEYS).map(key));
        assert_eq!(keys.0.as_ref().map(BTreeSet::len), Some(MAX_SUBTREE_KEYS));
        keys.add([key(0)]);
        assert_eq!(keys.0.as_ref().map(BTreeSet::len), Some(MAX_SUBTREE_KEYS));
        keys.add([key(MAX_SUBTREE_KEYS)]);
        assert!(keys.0.is_none());
        keys.add([key(0)]);
        assert!(keys.0.is_none());

        let mut parent = SubtreeKeys::new(key(0));
        parent.merge(SubtreeKeys(None));
        assert!(parent.0.is_none());
    }

    #[test]
    fn failed_and_reused_replies_have_bounded_preparation() {
        use rsim_topologies::{Dev, generic_router, tcp};
        let r = Dev::new("r", generic_router());
        let mut builder = crate::TwinBuilder::new();
        builder.add(r.ingress("in", "vrf", 1));
        builder.add(r.vrf(&[], "route", 2));
        builder.add(r.routes(
            "default",
            &[("198.51.100.1/32", rsim_functions::RouteKind::Local, &[])],
            3,
        ));
        let twin = builder.build().unwrap();
        let q = Query::path(&twin, &tcp("192.0.2.1", 40000, "198.51.100.1", 80))
            .with_ingress("r", "in");
        let (reference, stats) = Executor::new(&twin).run_with_stats(&q).unwrap();
        assert_eq!(stats.completed, 1);
        assert!(
            reference
                .forward_replies()
                .all(|(_, r)| matches!(r, ReplyResult::Ran(_)))
        );
        let mut run = reference.runs[0].clone();
        let RunBody::Walked(nodes) = &mut run.body else {
            panic!()
        };
        let valid = branch_ends(nodes)[0].1.clone();
        let invalid = |vrf: &str| {
            let mut edge = valid.clone();
            let end = edge.end.as_mut().unwrap();
            Arc::make_mut(&mut end.ctx).vrf = Attr::Known(vrf.into());
            edge
        };
        nodes.truncate(1);
        nodes[0].edges = vec![
            invalid("x"),
            invalid("x"),
            invalid("y"),
            valid.clone(),
            valid,
        ];
        for max_runs in [2, 3, 4] {
            let exec = Executor::with_options(
                &twin,
                ExecOptions {
                    max_runs,
                    ..Default::default()
                },
            );
            let mut count = Count::default();
            let mut arenas = Arenas::default();
            let results = exec.replies(&run, &q, &mut count, &mut arenas).unwrap();
            assert_eq!(results.len(), 5);
            assert_eq!(results[0].1, results[1].1);
            assert!(matches!(&results[0].1,ReplyResult::NotRun(msg) if msg.contains("VRF x")));
            assert!(matches!(&results[2].1,ReplyResult::NotRun(msg) if msg.contains("VRF y")));
            let success = max_runs >= 3;
            assert_eq!(
                count.replies,
                ReplyStats {
                    attempts: 5,
                    preparations: max_runs.min(3),
                    cache_hits: 1 + usize::from(success),
                    failed: 2,
                    completed: usize::from(success),
                    refused: if success { 0 } else { 2 }
                }
            );
            assert_eq!(arenas.made.len(), if success { 4 } else { 2 });
            for (_, result) in &results[3..] {
                if success {
                    assert!(matches!(result, ReplyResult::Ran(_)));
                } else {
                    assert!(
                        matches!(result,ReplyResult::NotRun(msg) if msg=="reply run limit 2 reached")
                    );
                }
            }
        }
        let cancel = AtomicBool::new(true);
        let (stopped, stats) = Executor::new(&twin)
            .cancel_replies_on(&cancel)
            .run_with_stats(&q)
            .unwrap();
        assert_eq!(stats.preparations, 0);
        assert_eq!(stats.refused, stopped.replies.len());
        assert_eq!(reference.summary, stopped.summary);
        assert!(
            stopped
                .replies
                .iter()
                .all(|r| matches!(&r.result,ReplyResult::NotRun(msg) if msg=="reply cancelled"))
        );
    }

    #[test]
    fn return_verification_preserves_the_original_pair_and_exposes_a_local_limit() {
        use rsim_core::PacketPair;
        let mut builder = crate::TwinBuilder::new();
        let id = EndpointId::new("source");
        let sender = "192.0.2.10".parse().unwrap();
        builder.endpoint(crate::Endpoint {
            id: id.clone(),
            addresses: vec![sender],
        });
        let twin = builder.build().unwrap();
        let arena = twin.arena(None);
        let ingress = Ingress::Found {
            device: "r1".into(),
            interface: "access".into(),
            function: "r1/in/access".into(),
            basis: IngressBasis::Explicit,
        };
        let response = |port| {
            Header::request("198.51.100.10".parse().unwrap(), sender, PROTO_TCP)
                .with_src_port(443)
                .with_dst_port(port)
                .with_tcp_flags(18)
        };
        let pair = |p, q| {
            PacketSet::pair(
                &arena,
                &PacketPair {
                    original: response(p),
                    current: response(q),
                },
            )
        };
        let matched = pair(40000, 40000).union(&pair(40001, 40001));
        let swapped = pair(40000, 40001).union(&pair(40001, 40000));
        let mixed = matched.union(&swapped);
        let check = Executor::new(&twin)
            .return_target(&ingress, &id, &mixed)
            .unwrap();
        assert_eq!(check.result, ReturnTarget::Other);
        assert_eq!(check.parts.len(), 2);
        for (result, part) in &check.parts {
            let expected = match result {
                ReturnTarget::Other => &swapped,
                ReturnTarget::Sender => &matched,
                _ => panic!("unexpected part {result:?}"),
            };
            assert_eq!(part.copy_to(&arena), *expected);
        }
        for (packets, expected) in [
            (matched, ReturnTarget::Sender),
            (swapped, ReturnTarget::Other),
        ] {
            let check = |node_budget| {
                Executor::with_options(
                    &twin,
                    ExecOptions {
                        node_budget,
                        ..Default::default()
                    },
                )
                .return_target(&ingress, &id, &packets)
                .unwrap()
                .result
            };
            assert_eq!(check(None), expected);
            assert_eq!(check(Some(1)), ReturnTarget::Budget { nodes: 1 });
            assert_eq!(check(Some(1_000_000)), expected);
            assert_eq!(arena.fault(), None);
        }
    }

    #[test]
    fn reply_packet_copy_over_budget_is_skipped_before_branch_expansion() {
        let meta = |id: &str| rsim_functions::Meta {
            id: FunctionId::new(id),
            device: DeviceId::new("r1"),
            provenance: Vec::new(),
            processing_delay_ns: None,
            profile: "test".into(),
        };
        let mut builder = crate::TwinBuilder::new();
        builder.add(rsim_functions::Ingress {
            meta: meta("r1/in/eth0"),
            interface: InterfaceId::new("eth0"),
            next: FunctionId::new("r1/deliver"),
        });
        builder.add(rsim_functions::DeviceDelivery {
            meta: meta("r1/deliver"),
        });
        let twin = builder.build().unwrap();
        let exec = Executor::with_options(
            &twin,
            ExecOptions {
                node_budget: Some(1),
                ..Default::default()
            },
        );
        let packets = PacketSet::from_spec(
            &twin.arena(None),
            &SetSpec {
                src_ip: Some(vec!["192.0.2.1/32".parse().unwrap()]),
                dst_ip: Some(vec!["198.51.100.1/32".parse().unwrap()]),
                ..Default::default()
            },
        );
        let d = Destination::Endpoint(rsim_core::EndpointId::new("host"));
        let end = End {
            verdict: Verdict::Deliver(d.clone()),
            ctx: Arc::new(Context {
                device: rsim_core::Attr::Known(DeviceId::new("r1")),
                egress_interface: rsim_core::Attr::Known(InterfaceId::new("eth0")),
                ..Default::default()
            }),
            state: Arc::new(FlowState::new()),
        };
        let mut count = Count::default();
        let result = exec.reply(
            &Ingress::NotFound(Reason::new(ReasonCode::UnknownAttribute, "no sender")),
            &packets,
            &end,
            &d,
            false,
            Mode::Set,
            None,
            &mut count,
            &mut Arenas::default(),
        );
        assert!(
            matches!(result,Ok(ReplyResult::NotRun(ref why)) if why=="reply over the node budget 1")
        );
        assert_eq!(count.branches, 0);
    }

    #[test]
    fn a_reply_fault_other_than_the_node_budget_is_the_error_at_the_branch_limit() {
        let meta = |id: &str| rsim_functions::Meta {
            id: FunctionId::new(id),
            device: DeviceId::new("r1"),
            provenance: Vec::new(),
            processing_delay_ns: None,
            profile: "test".to_string(),
        };
        let mut b = crate::TwinBuilder::new();
        b.add(rsim_functions::Ingress {
            meta: meta("r1/in/eth0"),
            interface: InterfaceId::new("eth0"),
            next: FunctionId::new("r1/deliver"),
        });
        b.add(rsim_functions::DeviceDelivery {
            meta: meta("r1/deliver"),
        });
        let twin = b.build().unwrap();
        let exec = Executor::with_options(
            &twin,
            ExecOptions {
                max_branches: 0,
                ..ExecOptions::default()
            },
        );
        let spec = SetSpec {
            src_ip: Some(vec!["192.0.2.1/32".parse().unwrap()]),
            dst_ip: Some(vec!["198.51.100.1/32".parse().unwrap()]),
            ..SetSpec::default()
        };
        let faulted = twin.arena(None);
        let packets = PacketSet::from_spec(&faulted, &spec);
        let other = PacketSet::from_spec(&twin.arena(None), &spec);
        assert!(packets.intersect(&other).is_empty());
        assert!(matches!(faulted.fault(), Some(DdError::InvariantBroken(_))));
        let d = Destination::Endpoint(rsim_core::EndpointId::new("h1"));
        let end = End {
            verdict: Verdict::Deliver(d.clone()),
            ctx: Arc::new(Context {
                device: rsim_core::Attr::Known(DeviceId::new("r1")),
                egress_interface: rsim_core::Attr::Known(InterfaceId::new("eth0")),
                ..Context::default()
            }),
            state: Arc::new(FlowState::new()),
        };
        let mut count = Count::default();
        let mut arenas = Arenas::default();
        match exec.reply(
            &Ingress::NotFound(Reason::new(ReasonCode::UnknownAttribute, "no sender")),
            &packets,
            &end,
            &d,
            false,
            Mode::Path,
            None,
            &mut count,
            &mut arenas,
        ) {
            Err(Stop::Fault(DdError::InvariantBroken(_))) => {}
            Err(Stop::Fault(e)) => panic!("{e:?}"),
            Err(Stop::Error(e)) => panic!("{e:?}"),
            Ok(r) => panic!("{r:?}"),
        }
    }

    #[test]
    fn a_projection_fault_precedes_a_partition_error_at_the_step() {
        let start = FunctionId::new("in");
        let meta = |id| rsim_functions::Meta {
            id,
            device: DeviceId::new("r1"),
            provenance: Vec::new(),
            processing_delay_ns: None,
            profile: "test".into(),
        };
        let mut builder = crate::TwinBuilder::new();
        builder.add(rsim_functions::Ingress {
            meta: meta(start.clone()),
            interface: InterfaceId::new("eth0"),
            next: FunctionId::new("deliver"),
        });
        builder.add(rsim_functions::DeviceDelivery {
            meta: meta(FunctionId::new("deliver")),
        });
        let twin = builder.build().unwrap();
        let exec = Executor::with_options(
            &twin,
            ExecOptions {
                check_contract: true,
                ..Default::default()
            },
        );
        let (source, _) = input_and_parts(&twin.arena(None));
        let probe = twin.arena(None);
        let input = source.copy_to(&probe);
        let limit = probe.local_nodes();
        assert!(!input.project_original().is_empty());
        assert!(probe.local_nodes() > limit);
        let arena = twin.arena(Some(limit));
        let input = source.copy_to(&arena);
        assert!(arena.fault().is_none());
        let result = exec.open(
            &start,
            input,
            Arc::new(Context::default()),
            Arc::new(FlowState::new()),
            &mut Vec::new(),
            &mut BTreeMap::new(),
            1,
        );
        assert!(matches!(
            result,
            Err(Stop::Fault(DdError::NodeBudget { .. }))
        ));
    }

    #[test]
    fn a_parts_check_that_reaches_the_node_budget_gives_the_budget_fault() {
        let twin = crate::TwinBuilder::new().build().unwrap();
        let arena = twin.arena(None);
        let (s, parts) = input_and_parts(&arena);
        let before = arena.local_nodes();
        check_parts(&parts, &s).unwrap();
        let after = arena.local_nodes();
        assert!(after > before);
        assert!(matches!(
            check_run_parts(&parts[..1], &s),
            Err(Stop::Error(ExecError::Aggregation(_)))
        ));
        let mut succeeded = false;
        for budget in before..=after {
            let arena = twin.arena(Some(budget));
            let (s, parts) = input_and_parts(&arena);
            match check_run_parts(&parts, &s) {
                Ok(()) => {
                    assert_ne!(budget, before);
                    succeeded = true;
                }
                Err(Stop::Fault(DdError::NodeBudget { .. })) => {
                    assert!(!succeeded && budget < after, "budget {budget}");
                }
                Err(Stop::Fault(e)) => panic!("budget {budget}: {e:?}"),
                Err(Stop::Error(e)) => panic!("budget {budget}: {e:?}"),
            }
        }
        assert!(succeeded);
    }
}
