//! The JSON output, version 2: the types of `rsim-contract` and their
//! conversions from the engine values.

mod compact;
mod forwarding;
pub use compact::compact;
pub(crate) use compact::envelope as compact_envelope;

use crate::error::{ErrorCode, QueryError};
use std::collections::HashMap;
use std::fmt::Debug;
use std::sync::Arc;
type Render<T> = Result<T, QueryError>;

use rsim_core::{
    Alternative, AlternativeKind, Attr, Delay, DelayGap, Destination, EncapDesc, FieldValue,
    FloodCopy, HeaderDesc, HeaderField, MtuBound, MtuCondition, MtuGap, Outcome, PacketSet,
    PathMtu, QosView, RateCondition, Reason, ReasonCode, SourceSpan, TraceStep, Uniform, Values,
    Verdict, VerdictKind, bits,
};
use rsim_engine::{Answer, BranchView, Ingress, IngressBasis, Mode, ReplyResult, Summary};

pub use rsim_contract::json::*;

/// Makes a JSON output value from an engine value.
pub trait FromEngine<S: ?Sized> {
    fn new(s: &S) -> Self;
}

/// The Rust name of an enumeration value in snake case.
pub fn snake<T: Debug>(v: &T) -> String {
    let name = format!("{v:?}");
    let mut out = String::with_capacity(name.len() + 4);
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

pub fn ingress_json(packets: &PacketSet, i: &Ingress) -> IngressJson {
    render_ingress(PacketSetJson::new(packets), i, None)
}

fn render_ingress(packets: PacketSetJson, i: &Ingress, assumption: Option<String>) -> IngressJson {
    let brief = ingress_brief(i, assumption);
    let (network, spans) = match i {
        Ingress::Found {
            basis: IngressBasis::ConnectedNetwork { network, spans },
            ..
        } => (Some(network.to_string()), spans.as_slice()),
        Ingress::Found {
            basis: IngressBasis::Attachment(spans),
            ..
        } => (None, spans.as_slice()),
        _ => (None, &[][..]),
    };
    IngressJson {
        packets,
        assumption: brief.assumption,
        found: brief.found,
        device: brief.device,
        interface: brief.interface,
        function: brief.function,
        resolved_by: brief.resolved_by,
        network,
        host_confirmed: i.host_confirmed(),
        provenance: spans.iter().map(SpanJson::new).collect(),
        reason: brief.reason,
    }
}

fn ingress_brief(i: &Ingress, assumption: Option<String>) -> IngressBriefJson {
    match i {
        Ingress::Found {
            device,
            interface,
            function,
            basis,
        } => IngressBriefJson {
            assumption,
            found: true,
            device: Some(device.to_string()),
            interface: Some(interface.to_string()),
            function: Some(function.to_string()),
            resolved_by: Some(
                match basis {
                    IngressBasis::Explicit => "explicit",
                    IngressBasis::Attachment(_) => "attachment",
                    IngressBasis::ConnectedNetwork { .. } => "connected_network",
                    IngressBasis::Reply => "reply",
                }
                .into(),
            ),
            reason: None,
        },
        Ingress::NotFound(r) => IngressBriefJson {
            assumption,
            found: false,
            device: None,
            interface: None,
            function: None,
            resolved_by: None,
            reason: Some(ReasonJson::new(r)),
        },
    }
}

fn summary_parts_json(parts: &[rsim_engine::Part]) -> Render<Vec<PartJson>> {
    render_parts(parts, packet_json)
}

fn render_parts(
    parts: &[rsim_engine::Part],
    mut describe: impl FnMut(&PacketSet) -> Render<PacketSetJson>,
) -> Render<Vec<PartJson>> {
    parts
        .iter()
        .map(|p| {
            Ok(PartJson {
                packets: describe(&p.packets)?,
                result: SummaryResultJson::new(&p.summary),
            })
        })
        .collect()
}

impl FromEngine<Answer> for AnswerJson {
    fn new(a: &Answer) -> Self {
        try_answer_json(a).expect("a valid answer")
    }
}

pub fn try_answer_json(a: &Answer) -> Render<AnswerJson> {
    let mut left = LISTED_BRANCHES;
    answer_json(a, &mut left, true, &mut Shared::default())
}

pub(crate) fn compact_answer(a: &Answer) -> Render<(AnswerJson, TraceDictionary)> {
    let mut shared = Shared {
        compact: Some(compact::Index::default()),
        ..Default::default()
    };
    let mut left = LISTED_BRANCHES;
    let answer = answer_json(a, &mut left, true, &mut shared)?;
    Ok((answer, shared.compact.expect("compact rendering").trace))
}

/// Visit shared edges once. The same comparison may appear on several
/// branches, including branches outside the displayed path list.
fn acl_validation(answer: &Answer, reply: Option<usize>) -> Vec<AclValidationJson> {
    let mut found = std::collections::BTreeMap::new();
    answer.visit_steps(|s| {
        let Some(check) = &s.reason.acl else {
            return;
        };
        let key = (&s.function, check, &s.provenance);
        found.entry(key).or_insert_with(|| AclValidationJson {
            unlisted_reply: reply,
            device: s
                .device
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default(),
            family: "ipv4".into(),
            list: check.list.clone(),
            interface: Some(check.interface.clone()),
            direction: Some(check.direction.clone()),
            rule: check.rule,
            fields: check.fields.iter().map(|f| (*f).into()).collect(),
            unread: check.observed == "unverified",
            configured: Some(check.configured.into()),
            observed: Some(check.observed.into()),
            provenance: s.provenance.iter().map(SpanJson::new).collect(),
        });
    });
    found.into_values().collect()
}

/// A cut in the forward list also removes the associated nested replies.
/// Keep checks from distinct reply answers which would otherwise disappear.
fn acl_checks(
    a: &Answer,
    listed: &[BranchView<'_>],
    total: Option<usize>,
) -> Vec<AclValidationJson> {
    let mut checks = acl_validation(a, None);
    if total == Some(listed.len()) || a.replies.is_empty() {
        return checks;
    }
    let owners: std::collections::BTreeSet<_> = listed
        .iter()
        .filter_map(|b| b.end.map(|end| (b.run, end)))
        .collect();
    let mut seen: std::collections::BTreeSet<_> = a
        .replies
        .iter()
        .filter_map(|r| match &r.result {
            ReplyResult::Ran(reply) if owners.contains(&(r.run, r.end)) => Some(Arc::as_ptr(reply)),
            _ => None,
        })
        .collect();
    for (i, record) in a.replies.iter().enumerate() {
        if let ReplyResult::Ran(reply) = &record.result
            && seen.insert(Arc::as_ptr(reply))
        {
            checks.extend(acl_validation(reply, Some(i)));
        }
    }
    checks
}

/// The JSON of an answer. A top answer lists [`LISTED_BRANCHES`] branches,
/// and a reply answer lists at most `left` branches and takes them from
/// `left`. The replies of an answer take their branches from `left`.
fn answer_json(a: &Answer, left: &mut usize, top: bool, shared: &mut Shared) -> Render<AnswerJson> {
    let (listed, total) = listed_branches(a, left, top);
    Ok(AnswerJson {
        acl_validation: acl_checks(a, &listed, total),
        mode: match a.mode {
            Mode::Path => "path".into(),
            Mode::Set => "set".into(),
        },
        input: shared.packets.owned(&a.input)?,
        ingress: a
            .runs
            .iter()
            .map(|r| {
                Ok(render_ingress(
                    shared.packets.owned(&r.input)?,
                    &r.ingress,
                    r.assumption.clone(),
                ))
            })
            .collect::<Render<_>>()?,
        summary: render_parts(&a.summary, |set| shared.packets.owned(set))?,
        forwarding_groups: forwarding::groups(a, &listed, top, total)?,
        branches: listed
            .iter()
            .map(|b| {
                let mut row = branch_json(b, shared)?;
                record_return_stop(a, b, &mut row.verdict);
                Ok(row)
            })
            .collect::<Render<_>>()?,
        replies: listed_replies(a, &listed)
            .map(|(forward_branch, r)| {
                Ok(match r {
                    ReplyResult::Ran(ans) => ReplyJson {
                        forward_branch,
                        ran: true,
                        not_run_reason: None,
                        answer: Some({
                            let mut reply = reply_json(ans, left, shared)?;
                            for (branch, delay) in reply
                                .branches
                                .iter_mut()
                                .zip(round_trips(ans, &listed[forward_branch].delay))
                            {
                                branch.round_trip = delay;
                            }
                            reply
                        }),
                        session: *shared
                            .sessions
                            .entry(std::ptr::from_ref(ans.as_ref()))
                            .or_insert_with(|| ans.reply_session()),
                    },
                    ReplyResult::NotRun(why) => ReplyJson {
                        forward_branch,
                        ran: false,
                        not_run_reason: Some(why.clone()),
                        answer: None,
                        session: None,
                    },
                })
            })
            .collect::<Render<_>>()?,
        branches_cut: branches_cut(total.unwrap_or(usize::MAX), &listed),
        branches_overflow: total.is_none().then_some(true),
    })
}

// Delivery is still conclusive if the separate check of the return tuple
// stopped. Retain the endpoint and put the reason on that branch only.
fn record_return_stop(a: &Answer, branch: &BranchView<'_>, verdict: &mut VerdictJson) {
    if let rsim_engine::ReturnTarget::Budget { nodes } =
        a.runs[branch.run].return_target(branch.end)
    {
        verdict.reason = Some(ReasonJson {
            code: "return_budget".into(),
            detail: crate::claims::return_limit(nodes),
        });
    }
}

fn round_trips<'a>(
    ans: &'a Answer,
    forward: &'a Delay,
) -> impl Iterator<Item = Option<DelayJson>> + 'a {
    ans.branches().map(move |b| {
        (ans.runs[b.run].return_target(b.end) == rsim_engine::ReturnTarget::Sender)
            .then(|| DelayJson::new(&forward.add(&b.delay)))
    })
}

/// The most branches that the JSON of one answer lists, and the most
/// branches that the replies of the answer list together.
pub const LISTED_BRANCHES: usize = 1024;

/// The listed branches of an answer: the first [`LISTED_BRANCHES`] of a
/// top answer, and the first `left` of a reply answer, which they take
/// from `left`.
fn listed_branches<'a>(
    a: &'a Answer,
    left: &mut usize,
    top: bool,
) -> (Vec<BranchView<'a>>, Option<usize>) {
    let limit = if top { LISTED_BRANCHES } else { *left };
    let listed: Vec<_> = a.branches().take(limit).collect();
    if !top {
        *left -= listed.len();
    }
    // A traversal ending before its listing limit already counted every
    // branch. Only a saturated listing needs a separate DAG count.
    let total = if listed.len() < limit {
        Some(listed.len())
    } else {
        a.checked_branch_count()
    };
    (listed, total)
}

/// The index and the reply of each listed branch with a reply, in branch
/// order.
fn listed_replies<'a>(
    a: &'a Answer,
    listed: &'a [BranchView<'a>],
) -> impl Iterator<Item = (usize, &'a ReplyResult)> {
    let replies = a.reply_index();
    listed
        .iter()
        .filter_map(move |b| replies.get(b).map(|r| (b.index, r)))
}

/// The cut of the branch list, if the answer has more branches than
/// `listed`.
fn branches_cut(total: usize, listed: &[BranchView<'_>]) -> Option<BranchesCutJson> {
    (total > listed.len()).then_some(BranchesCutJson {
        listed: listed.len(),
        total,
    })
}

impl FromEngine<Summary> for SummaryResultJson {
    fn new(s: &Summary) -> Self {
        match s {
            Summary::Same(v) => SummaryResultJson {
                kind: "same".into(),
                verdict: Some(VerdictJson::new(v)),
                verdict_kind: Some(verdict_kind(v.kind())),
                verdict_kinds: Vec::new(),
            },
            Summary::SameKind(k) => SummaryResultJson {
                kind: "same_kind".into(),
                verdict: None,
                verdict_kind: Some(verdict_kind(*k)),
                verdict_kinds: Vec::new(),
            },
            Summary::DependsOnPath(kinds) => SummaryResultJson {
                kind: "depends_on_path".into(),
                verdict: None,
                verdict_kind: None,
                verdict_kinds: kinds.iter().copied().map(verdict_kind).collect(),
            },
        }
    }
}

fn verdict_kind(k: VerdictKind) -> String {
    snake(&k)
}

impl FromEngine<Verdict> for VerdictJson {
    fn new(v: &Verdict) -> Self {
        let (destination, reason) = match v {
            Verdict::Deliver(d) => (Some(DestinationJson::new(d)), None),
            Verdict::Exit(x) => (
                None,
                Some(ReasonJson {
                    code: snake(&ReasonCode::Exited),
                    detail: x.to_string(),
                }),
            ),
            Verdict::Drop(r) | Verdict::Unknown(r) => (None, Some(ReasonJson::new(r))),
        };
        VerdictJson {
            kind: verdict_kind(v.kind()),
            destination,
            reason,
        }
    }
}

impl FromEngine<Destination> for DestinationJson {
    fn new(d: &Destination) -> Self {
        match d {
            Destination::Endpoint(e) => DestinationJson {
                endpoint: Some(e.to_string()),
                device: None,
            },
            Destination::Device(d) => DestinationJson {
                endpoint: None,
                device: Some(d.to_string()),
            },
        }
    }
}

impl FromEngine<Reason> for ReasonJson {
    fn new(r: &Reason) -> Self {
        ReasonJson {
            code: snake(&r.code),
            detail: r.detail.clone(),
        }
    }
}

impl<'a> FromEngine<BranchView<'a>> for BranchJson {
    fn new(b: &BranchView<'a>) -> Self {
        branch_json(b, &mut Shared::default()).expect("a valid branch")
    }
}

/// Only shared while rendering one answer. The engine steps and replies
/// outlive their pointer keys.
#[derive(Default)]
struct Shared {
    steps: HashMap<(*const TraceStep, usize), TraceStepJson>,
    compact: Option<compact::Index>,
    packets: RenderedPackets,
    /// A leaf reply and the start of its branch IDs in the compact dictionary.
    replies: HashMap<*const Answer, (AnswerJson, usize)>,
    sessions: HashMap<*const Answer, Option<u32>>,
}

/// PacketSet compares the arena identity and the decision diagram edge,
/// including both original and current headers. Equal sets need only one
/// bounded description even on different branches or after a rewrite.
#[derive(Default)]
struct RenderedPackets(HashMap<PacketSet, Arc<PacketSetJson>>, #[cfg(test)] usize);

impl RenderedPackets {
    fn owned(&mut self, set: &PacketSet) -> Render<PacketSetJson> {
        Ok((*self.describe(set)?).clone())
    }

    fn describe(&mut self, set: &PacketSet) -> Render<Arc<PacketSetJson>> {
        if let Some(value) = self.0.get(set) {
            return Ok(Arc::clone(value));
        }
        #[cfg(test)]
        {
            self.1 += 1;
        }
        let value = Arc::new(packet_json(set)?);
        self.0.insert(set.clone(), Arc::clone(&value));
        Ok(value)
    }
}

/// The JSON of the reply answer `a`, which takes its listed branches from
/// `left`.
fn reply_json(a: &Answer, left: &mut usize, shared: &mut Shared) -> Render<AnswerJson> {
    if !a.replies.is_empty() {
        return answer_json(a, left, false, shared);
    }
    let key = std::ptr::from_ref(a);
    if let Some((j, start)) = shared.replies.get(&key)
        && j.branches.len() <= *left
    {
        let listed = j.branches.len();
        *left -= listed;
        if let Some(index) = &mut shared.compact {
            index
                .trace
                .branches
                .extend_from_within(*start..*start + listed);
        }
        return Ok(j.clone());
    }
    let start = shared
        .compact
        .as_ref()
        .map_or(0, |index| index.trace.branches.len());
    let j = answer_json(a, left, false, shared)?;
    shared.replies.insert(key, (j.clone(), start));
    Ok(j)
}

/// The JSON of the branch `b`, with the steps and the packets of `shared`.
fn branch_json(b: &BranchView<'_>, shared: &mut Shared) -> Render<BranchJson> {
    Ok(BranchJson {
        round_trip: None,
        index: b.index,
        verdict: VerdictJson::new(b.verdict),
        packets: shared.packets.owned(b.packets)?,
        delay: DelayJson::new(&b.delay),
        mtu: b.mtu.as_ref().map(PathMtuJson::new),
        steps: branch_steps(&b.steps, shared)?,
    })
}

fn branch_steps(steps: &[&TraceStep], shared: &mut Shared) -> Render<Vec<TraceStepJson>> {
    use std::collections::hash_map::Entry;
    if let Some(index) = &mut shared.compact {
        index.branch(steps, &mut shared.packets)?;
        return Ok(Vec::new());
    }
    let mut rendered = Vec::<TraceStepJson>::with_capacity(steps.len());
    for (i, &step) in steps.iter().enumerate() {
        rsim_core::work::tick();
        let row = match shared.steps.entry((std::ptr::from_ref(step), i)) {
            Entry::Occupied(o) => o.get().clone(),
            Entry::Vacant(v) => v.insert(render_step(i, step, &mut shared.packets)?).clone(),
        };
        rendered.push(row);
    }
    Ok(rendered)
}

impl FromEngine<PathMtu> for PathMtuJson {
    fn new(m: &PathMtu) -> Self {
        let bound = |b: &MtuBound| MtuBoundJson {
            bytes: b.bytes,
            upper_bound: b.upper_bound,
        };
        let all = m.all();
        PathMtuJson {
            bytes: all.bytes,
            upper_bound: all.upper_bound,
            outside_tunnel: m.outside_tunnel.as_ref().map(bound),
            inside_tunnel: m.inside_tunnel.as_ref().map(bound),
            missing: m
                .missing
                .iter()
                .map(|g| match g {
                    MtuGap::Link(f) => MtuGapJson {
                        kind: "link".into(),
                        function: f.to_string(),
                    },
                    MtuGap::Overhead(f) => MtuGapJson {
                        kind: "overhead".into(),
                        function: f.to_string(),
                    },
                })
                .collect(),
        }
    }
}

impl FromEngine<MtuCondition> for MtuConditionJson {
    fn new(c: &MtuCondition) -> Self {
        let (kind, bytes) = match c {
            MtuCondition::Link(b) => ("link", *b),
            MtuCondition::Encapsulation(b) => ("encapsulation", *b),
            MtuCondition::Decapsulation => ("decapsulation", None),
            MtuCondition::TagPush => ("tag_push", Some(rsim_core::VLAN_TAG_BYTES)),
            MtuCondition::TagPop => ("tag_pop", Some(rsim_core::VLAN_TAG_BYTES)),
            MtuCondition::TagPopLink(b) => ("tag_pop_link", *b),
        };
        MtuConditionJson {
            kind: kind.into(),
            bytes,
        }
    }
}

impl FromEngine<Delay> for DelayJson {
    fn new(d: &Delay) -> Self {
        DelayJson {
            known_ns: d.known_ns(),
            overflow: d.overflowed().then_some(true),
            lower_bound: d.is_lower_bound(),
            missing: d
                .missing()
                .iter()
                .map(|g| match g {
                    DelayGap::Processing(f) => DelayGapJson {
                        kind: "processing".into(),
                        function: f.to_string(),
                    },
                    DelayGap::Link(f) => DelayGapJson {
                        kind: "link".into(),
                        function: f.to_string(),
                    },
                    DelayGap::Queueing(f) => DelayGapJson {
                        kind: "queueing".into(),
                        function: f.to_string(),
                    },
                })
                .collect(),
        }
    }
}
pub fn trace_step_json(index: usize, s: &TraceStep) -> TraceStepJson {
    try_trace_step_json(index, s).expect("a valid trace step")
}

pub fn try_trace_step_json(index: usize, s: &TraceStep) -> Render<TraceStepJson> {
    render_step(index, s, &mut RenderedPackets::default())
}

fn render_step(
    index: usize,
    s: &TraceStep,
    packets: &mut RenderedPackets,
) -> Render<TraceStepJson> {
    Ok(TraceStepJson {
        index,
        function: s.function.to_string(),
        kind: snake(&s.kind),
        device: s.device.as_ref().map(|d| d.to_string()),
        input: packets.describe(&s.input)?,
        output: packets.describe(&s.output)?,
        outcome: OutcomeJson::new(&s.outcome),
        reason: ReasonJson::new(&s.reason),
        provenance: s.provenance.iter().map(SpanJson::new).collect(),
        delay: DelayJson::new(&s.delay),
        alternative: s.alternative.as_ref().map(AlternativeJson::new),
        flood_copy: s.flood_copy.as_ref().map(FloodCopyJson::new),
        qos: QosJson::new(&s.qos),
        rate_condition: s.rate_condition.as_ref().map(RateConditionJson::new),
        mtu: s.mtu.as_ref().map(MtuConditionJson::new),
        rib_guard: snake(&s.rib_guard),
        assumption: s.assumption.clone(),
    })
}

impl FromEngine<Outcome> for OutcomeJson {
    fn new(o: &Outcome) -> Self {
        match o {
            Outcome::Forward(f) => OutcomeJson {
                kind: "forward".into(),
                next: Some(f.to_string()),
                destination: None,
            },
            Outcome::Deliver(d) => OutcomeJson {
                kind: "deliver".into(),
                next: None,
                destination: Some(DestinationJson::new(d)),
            },
            Outcome::Exit(_) => OutcomeJson {
                kind: "exit".into(),
                next: None,
                destination: None,
            },
            Outcome::Drop => OutcomeJson {
                kind: "drop".into(),
                next: None,
                destination: None,
            },
            Outcome::Unknown => OutcomeJson {
                kind: "unknown".into(),
                next: None,
                destination: None,
            },
        }
    }
}

impl FromEngine<SourceSpan> for SpanJson {
    fn new(s: &SourceSpan) -> Self {
        SpanJson {
            file: s.file.to_string(),
            first_line: s.first_line,
            last_line: s.last_line,
        }
    }
}

impl FromEngine<Alternative> for AlternativeJson {
    fn new(a: &Alternative) -> Self {
        AlternativeJson {
            choice: a.choice.to_string(),
            key: a.key.to_string(),
            index: a.index,
            count: a.count,
            label: a.label.clone(),
            kind: match a.kind {
                AlternativeKind::Choice => None,
                AlternativeKind::Candidate => Some("candidate".into()),
            },
        }
    }
}

impl FromEngine<FloodCopy> for FloodCopyJson {
    fn new(f: &FloodCopy) -> Self {
        FloodCopyJson {
            flood: f.flood.to_string(),
            port: f.port.to_string(),
            index: f.index,
            count: f.count,
        }
    }
}

impl FromEngine<QosView> for QosJson {
    fn new(q: &QosView) -> Self {
        QosJson {
            dscp: uniform(&q.dscp),
            ecn: uniform(&q.ecn),
            traffic_class: attr(&q.traffic_class),
            drop_precedence: attr(&q.drop_precedence),
            queue: attr(&q.queue),
        }
    }
}

fn uniform(u: &Uniform<FieldValue<u8>>) -> UniformJson {
    match u {
        Uniform::Value(FieldValue::Known(x)) => UniformJson::Value(FieldJson::Known(*x)),
        Uniform::Value(FieldValue::Unknown) => UniformJson::Value(FieldJson::Unknown),
        Uniform::Value(FieldValue::Absent) => UniformJson::Value(FieldJson::Absent),
        // A field with no constraint has all values.
        Uniform::Value(FieldValue::Unstated) | Uniform::Varies => UniformJson::Varies,
        Uniform::None => UniformJson::None,
    }
}

fn attr(a: &Attr<u8>) -> AttrJson {
    match a {
        Attr::Known(v) => AttrJson::Known(*v),
        Attr::Unset => AttrJson::Unset,
        Attr::Unknown => AttrJson::Unknown,
    }
}

impl FromEngine<RateCondition> for RateConditionJson {
    fn new(r: &RateCondition) -> Self {
        RateConditionJson {
            function: r.function.to_string(),
            rate_bps: r.rate_bps,
            exceed_action: r.exceed_action.clone(),
            evaluated: r.evaluated,
        }
    }
}
fn field_json<T>(f: HeaderField, v: &Values, known: impl Fn(u128) -> T) -> FieldJson<T> {
    match v {
        Values::Absent => FieldJson::Absent,
        Values::Unknown => FieldJson::Unknown,
        Values::Original => FieldJson::Original,
        Values::Translated(prefix) => FieldJson::Translated(prefix.to_string()),
        Values::Prefixes(ps) => match ps.as_slice() {
            [one] if one.len() == if one.is_ipv4() { 32 } else { 128 } => {
                FieldJson::Known(known(bits::ip_bits(one.addr())))
            }
            _ => FieldJson::In(
                ps.iter()
                    .map(|p| serde_json::Value::String(p.to_string()))
                    .collect(),
            ),
        },
        Values::Ranges(rs) => match v.single() {
            Some(x) => FieldJson::Known(known(x)),
            None => FieldJson::In(rs.iter().map(|&(lo, hi)| range_json(f, lo, hi)).collect()),
        },
    }
}

/// One range of a field in the `in` form.
fn range_json(f: HeaderField, lo: u128, hi: u128) -> serde_json::Value {
    use serde_json::Value;
    match f {
        HeaderField::SrcMac | HeaderField::DstMac => Value::Array(vec![
            Value::String(mac_text(lo)),
            Value::String(mac_text(hi)),
        ]),
        HeaderField::Fragment => Value::Array(
            (lo..=hi)
                .map(|x| Value::String(fragment_text(x).to_string()))
                .collect(),
        ),
        _ => Value::Array(vec![Value::from(lo as u64), Value::from(hi as u64)]),
    }
}
impl FromEngine<PacketSet> for PacketSetJson {
    fn new(p: &PacketSet) -> Self {
        packet_json(p).expect("a valid packet set")
    }
}

pub fn packet_json(p: &PacketSet) -> Render<PacketSetJson> {
    const LIMIT: usize = 4096;
    Ok(PacketSetJson {
        members: p
            .try_describe_bounded(LIMIT)
            .map_err(|e| QueryError::new(ErrorCode::Internal, e.to_string()))?
            .ok_or_else(|| QueryError::new(ErrorCode::InvalidQuery,
                format!("The packet description exceeds the limit of {LIMIT} members or ranges. Narrow the query.")))?
            .iter()
            .map(|m| MemberJson {
                original: header_json(&m.original, m.original.encap.as_ref(), None),
                current: header_json(&m.current, m.current.encap.as_ref(), Some(&m.original)),
            })
            .collect(),
    })
}

fn mac_text(x: u128) -> String {
    format!("{:?}", bits::bits_mac(x))
}

fn fragment_text(x: u128) -> &'static str {
    match x {
        bits::FRAGMENT_UNFRAGMENTED => "unfragmented",
        bits::FRAGMENT_FIRST => "first",
        bits::FRAGMENT_LATER => "later",
        _ => "not_valid",
    }
}

/// True if a value of a tag field is hidden in the JSON: an absent field,
/// and a TPID of 0x8100 when `tpid`.
fn tag_hidden(v: &Values, tpid: bool) -> bool {
    matches!(v, Values::Absent) || (tpid && v.single() == Some(u128::from(bits::TPID_8021Q)))
}

/// The JSON value of a tag field, or `None` when it is hidden. A value
/// that equals the original request is shown when the original value is.
fn tag_json<T>(
    h: &HeaderDesc,
    original: Option<&HeaderDesc>,
    f: HeaderField,
    tpid: bool,
    conv: impl Fn(u128) -> T,
) -> Option<FieldJson<T>> {
    let v = h.get(f);
    let hidden = match v {
        Values::Original => original.is_none_or(|o| tag_hidden(o.get(f), tpid)),
        v => tag_hidden(v, tpid),
    };
    (!hidden).then(|| field_json(f, v, conv))
}

/// The JSON form of a header. `original` is the original request of a
/// current header or of its inner header.
pub fn header_json(
    h: &HeaderDesc,
    encap: Option<&EncapDesc>,
    original: Option<&HeaderDesc>,
) -> HeaderJson {
    let v6 = match h.get(HeaderField::SrcIp) {
        Values::Prefixes(ps) => ps.first().is_some_and(|p| !p.is_ipv4()),
        _ => match h.get(HeaderField::DstIp) {
            Values::Prefixes(ps) => ps.first().is_some_and(|p| !p.is_ipv4()),
            _ => false,
        },
    };
    let ip = move |x: u128| bits::bits_ip(v6, x).to_string();
    let f8 = |f: HeaderField| field_json(f, h.get(f), |x| x as u8);
    let f16 = |f: HeaderField| field_json(f, h.get(f), |x| x as u16);
    HeaderJson {
        source_mac: field_json(HeaderField::SrcMac, h.get(HeaderField::SrcMac), mac_text),
        destination_mac: field_json(HeaderField::DstMac, h.get(HeaderField::DstMac), mac_text),
        vlan_id: f16(HeaderField::Vlan),
        l2_priority: f8(HeaderField::L2Priority),
        vlan_tpid: tag_json(h, original, HeaderField::VlanTpid, true, |x| x as u16),
        inner_vlan_id: tag_json(h, original, HeaderField::InnerVlan, false, |x| x as u16),
        inner_l2_priority: tag_json(h, original, HeaderField::InnerL2Priority, false, |x| {
            x as u8
        }),
        inner_vlan_tpid: tag_json(h, original, HeaderField::InnerVlanTpid, true, |x| x as u16),
        source_ip: field_json(HeaderField::SrcIp, h.get(HeaderField::SrcIp), ip),
        destination_ip: field_json(HeaderField::DstIp, h.get(HeaderField::DstIp), ip),
        iana_number: f8(HeaderField::Protocol),
        dscp: f8(HeaderField::Dscp),
        ecn: f8(HeaderField::Ecn),
        fragment: field_json(HeaderField::Fragment, h.get(HeaderField::Fragment), |x| {
            fragment_text(x).to_string()
        }),
        source_port: f16(HeaderField::SrcPort),
        destination_port: f16(HeaderField::DstPort),
        tcp_flags: f8(HeaderField::TcpFlags),
        icmp_type: f8(HeaderField::IcmpType),
        icmp_code: f8(HeaderField::IcmpCode),
        mpls_tc: f8(HeaderField::MplsTrafficClass),
        encap: encap.map(EncapJson::new).into_iter().collect(),
        inner: h
            .inner
            .as_deref()
            .map(|i| Box::new(header_json(i, None, original))),
    }
}

impl FromEngine<EncapDesc> for EncapJson {
    fn new(e: &EncapDesc) -> Self {
        let (src, dst) = e.endpoints();
        let addr = |v: &Values| {
            field_json(HeaderField::SrcIp, v, |x| {
                bits::bits_ip(e.ipv6, x).to_string()
            })
        };
        let num = |v: &Values| field_json(HeaderField::Protocol, v, |x| x as u32);
        match e.kind {
            bits::ENCAP_GRE => EncapJson {
                kind: "gre".into(),
                src: Some(addr(&src)),
                dst: Some(addr(&dst)),
                vni: None,
                label: None,
                segment: None,
            },
            bits::ENCAP_VXLAN => EncapJson {
                kind: "vxlan".into(),
                src: Some(addr(&src)),
                dst: Some(addr(&dst)),
                vni: Some(num(&e.vni)),
                label: None,
                segment: None,
            },
            bits::ENCAP_WIREGUARD => EncapJson {
                kind: "wireguard".into(),
                src: Some(addr(&src)),
                dst: Some(addr(&dst)),
                vni: None,
                label: None,
                segment: None,
            },
            bits::ENCAP_VCMP => EncapJson {
                kind: "vcmp".into(),
                src: Some(addr(&src)),
                dst: Some(addr(&dst)),
                vni: None,
                label: None,
                segment: Some(num(&e.vni)),
            },
            _ => EncapJson {
                kind: "mpls".into(),
                src: None,
                dst: None,
                vni: None,
                label: Some(num(&e.label)),
                segment: None,
            },
        }
    }
}

/// The brief form of an answer, made from the engine answer: no packet set
/// of a trace step is described, so it costs much less than the full
/// form. It has the same bytes as `AnswerBriefJson::from_answer` of the
/// full form.
pub fn brief_json(a: &Answer, form: rsim_contract::args::Form) -> AnswerBriefJson {
    try_brief_json(a, form).expect("a valid brief answer")
}

pub fn try_brief_json(a: &Answer, form: rsim_contract::args::Form) -> Render<AnswerBriefJson> {
    let mut left = LISTED_BRANCHES;
    brief_answer_json(a, form, &mut left, true, &mut HashMap::new())
}

/// The listing budget only decreases during rendering. A cached reply
/// fits when its listed branches fit. A partial reply exhausted the
/// remaining budget, so it can only be reused if its listing is empty.
type BriefReplies = HashMap<*const Answer, AnswerBriefJson>;

/// The brief form of an answer, with the listed branches of
/// [`answer_json`].
fn brief_answer_json(
    a: &Answer,
    form: rsim_contract::args::Form,
    left: &mut usize,
    top: bool,
    shared: &mut BriefReplies,
) -> Render<AnswerBriefJson> {
    let lines = form == rsim_contract::args::Form::Steps;
    let (listed, total) = listed_branches(a, left, top);
    Ok(AnswerBriefJson {
        acl_validation: acl_checks(a, &listed, total),
        mode: match a.mode {
            Mode::Path => "path".into(),
            Mode::Set => "set".into(),
        },
        ingress: a
            .runs
            .iter()
            .map(|r| ingress_brief(&r.ingress, r.assumption.clone()))
            .collect(),
        summary: summary_parts_json(&a.summary)?,
        forwarding_groups: forwarding::groups(a, &listed, top, total)?,
        branches: listed
            .iter()
            .map(|b| BranchBriefJson {
                index: b.index,
                verdict: {
                    let mut verdict = VerdictJson::new(b.verdict);
                    record_return_stop(a, b, &mut verdict);
                    verdict
                },
                delay: DelayJson::new(&b.delay),
                step_count: b.steps.len(),
                round_trip: None,
                steps: if lines {
                    b.steps
                        .iter()
                        .enumerate()
                        .map(|(i, s)| StepLineJson {
                            index: i,
                            function: s.function.to_string(),
                            device: s.device.as_ref().map(ToString::to_string),
                            outcome: OutcomeJson::new(&s.outcome).kind,
                            reason: ReasonJson::new(&s.reason),
                            assumption: s.assumption.clone(),
                        })
                        .collect()
                } else {
                    Vec::new()
                },
            })
            .collect(),
        replies: listed_replies(a, &listed)
            .map(|(forward_branch, r)| {
                Ok(match r {
                    ReplyResult::Ran(ans) => ReplyBriefJson {
                        forward_branch,
                        ran: true,
                        not_run_reason: None,
                        answer: Some(Box::new({
                            let mut reply = brief_reply_json(ans, form, left, shared)?;
                            for (branch, delay) in reply
                                .branches
                                .iter_mut()
                                .zip(round_trips(ans, &listed[forward_branch].delay))
                            {
                                branch.round_trip = delay;
                            }
                            reply
                        })),
                    },
                    ReplyResult::NotRun(why) => ReplyBriefJson {
                        forward_branch,
                        ran: false,
                        not_run_reason: Some(why.clone()),
                        answer: None,
                    },
                })
            })
            .collect::<Render<_>>()?,
        branches_cut: branches_cut(total.unwrap_or(usize::MAX), &listed),
        branches_overflow: total.is_none().then_some(true),
    })
}

/// The brief form of the reply answer `a`, which takes its listed branches
/// from `left`.
fn brief_reply_json(
    a: &Answer,
    form: rsim_contract::args::Form,
    left: &mut usize,
    shared: &mut BriefReplies,
) -> Render<AnswerBriefJson> {
    if !a.replies.is_empty() {
        return brief_answer_json(a, form, left, false, shared);
    }
    let key = std::ptr::from_ref(a);
    if let Some(j) = shared.get(&key)
        && j.branches.len() <= *left
    {
        *left -= j.branches.len();
        return Ok(j.clone());
    }
    let j = brief_answer_json(a, form, left, false, shared)?;
    shared.insert(key, j.clone());
    Ok(j)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::{Encap, Header, Mac, PROTO_TCP, PROTO_UDP, SetArena};

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_cut_keeps_evidence_from_an_unlisted_return_once() {
        use rsim_engine::{Executor, Query, RunBody};
        let twin = rsim_topologies::fan_stages(0, 2).build().unwrap();
        let packet = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 443);
        let q = Query::path(&twin, &packet).with_ingress("r1", "eth0");
        let mut a = Executor::new(&twin).run(&q).unwrap();
        let ReplyResult::Ran(reply) = &mut a.replies[0].result else {
            panic!("reply did not run");
        };
        let RunBody::Walked(nodes) = &mut Arc::make_mut(reply).runs[0].body else {
            panic!("missing reply path");
        };
        nodes[0].edges[0].step.reason.acl = Some(Box::new(rsim_core::AclDecision {
            list: "RETURN".into(),
            rule: Some(20),
            interface: "eth0".into(),
            direction: "in".into(),
            configured: "permit",
            observed: "deny",
            fields: vec!["action"],
        }));
        let visible = try_answer_json(&a).unwrap();
        assert!(visible.acl_validation.is_empty());
        assert_eq!(
            visible.replies[0]
                .answer
                .as_ref()
                .unwrap()
                .acl_validation
                .len(),
            1
        );
        let mut left = 0;
        let cut = brief_answer_json(
            &a,
            rsim_contract::args::Form::Summary,
            &mut left,
            false,
            &mut HashMap::new(),
        )
        .unwrap();
        assert!(cut.replies.is_empty());
        assert_eq!(cut.branches_cut.unwrap().total, 1);
        assert_eq!(cut.acl_validation.len(), 1);
        assert_eq!(cut.acl_validation[0].unlisted_reply, Some(0));
        assert_eq!(cut.acl_validation[0].observed.as_deref(), Some("deny"));
    }

    #[test]
    fn shared_choice_keys_keep_the_wire_format() {
        let alternative = Alternative {
            choice: "edge/route".into(),
            kind: AlternativeKind::Choice,
            key: "default 192.0.2.0/24".into(),
            index: 1,
            count: 2,
            label: "connected on port-2".into(),
        };
        let wire = serde_json::to_value(AlternativeJson::new(&alternative)).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({
                "choice": "edge/route", "key": "default 192.0.2.0/24",
                "index": 1, "count": 2, "label": "connected on port-2"
            })
        );
        let copy = FloodCopy {
            flood: "edge/multicast".into(),
            key: "group".into(),
            port: "port-2".into(),
            index: 1,
            count: 2,
        };
        let wire = serde_json::to_value(FloodCopyJson::new(&copy)).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({
                "flood": "edge/multicast", "port": "port-2", "index": 1, "count": 2
            })
        );
    }

    #[test]
    fn equal_packets_share_one_description_only_within_the_same_arena() {
        let a = SetArena::standalone();
        let b = SetArena::standalone();
        let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80).untagged();
        let mut rendered = RenderedPackets::default();
        let different = rsim_topologies::tcp("192.0.2.2", 40001, "198.51.100.1", 443).untagged();
        for (arena, packet, src, sport, dport) in [
            (&a, &h, "192.0.2.1", 40000, 80),
            (&b, &different, "192.0.2.2", 40001, 443),
            (&a, &h, "192.0.2.1", 40000, 80),
        ] {
            let got = rendered
                .describe(&PacketSet::single(arena, packet))
                .unwrap();
            let members = serde_json::to_value(&got.members).unwrap();
            assert_eq!(members.as_array().unwrap().len(), 1);
            let original = &members[0]["original"];
            let current = &members[0]["current"];
            for key in [
                "source.ip",
                "source.port",
                "destination.ip",
                "destination.port",
                "network.iana_number",
            ] {
                assert_eq!(current[key], original[key], "{key}");
            }
            assert_eq!(original["network.iana_number"]["known"], 6);
            assert_eq!(original["source.ip"]["known"], src);
            assert_eq!(original["destination.ip"]["known"], "198.51.100.1");
            assert_eq!(original["source.port"]["known"], sport);
            assert_eq!(original["destination.port"]["known"], dport);
        }
        assert_eq!(rendered.1, 2, "one description per distinct packet");
        assert_eq!(rendered.0.len(), 2);
        let same = rendered.describe(&PacketSet::single(&b, &h)).unwrap();
        let other = rendered.describe(&PacketSet::single(&a, &h)).unwrap();
        assert_eq!(
            serde_json::to_value(&same.members).unwrap(),
            serde_json::to_value(&other.members).unwrap()
        );
        assert_eq!(rendered.1, 3);
    }

    #[test]
    fn path_dependent_results_keep_their_own_outcomes() {
        let arena = SetArena::standalone();
        let part = |port, other| rsim_engine::Part {
            packets: PacketSet::single(
                &arena,
                &Header::request(ip("192.0.2.1"), ip("192.0.2.2"), PROTO_TCP).with_dst_port(port),
            ),
            summary: Summary::DependsOnPath(std::collections::BTreeSet::from([
                VerdictKind::Deliver,
                other,
            ])),
        };
        let rows =
            summary_parts_json(&[part(22, VerdictKind::Drop), part(80, VerdictKind::Unknown)])
                .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].result.verdict_kinds, ["deliver", "drop"]);
        assert_eq!(rows[1].result.verdict_kinds, ["deliver", "unknown"]);
    }

    #[test]
    fn trace_packets_match_separate_descriptions_through_nat_and_reply() {
        let twin = rsim_topologies::mini_enterprise(Default::default())
            .build()
            .unwrap();
        let h = rsim_topologies::udp("172.31.10.20", 40000, "10.20.0.53", 53);
        let answer = rsim_engine::Executor::new(&twin)
            .run(&rsim_engine::Query::path(&twin, &h))
            .unwrap();
        let json = try_answer_json(&answer).unwrap();
        let check = |step: &TraceStepJson,
                     name: &str,
                     original: (&str, u16, &str, u16),
                     incoming,
                     outgoing| {
            assert_eq!(step.function, name);
            let wire = |(src, sport, dst, dport): (&str, u16, &str, u16)| {
                serde_json::json!([src, sport, dst, dport])
            };
            for (packets, expected) in [(&step.input, incoming), (&step.output, outgoing)] {
                assert_eq!(packets.members.len(), 2, "{name}");
                for (member, vlan) in packets.members.iter().zip([
                    serde_json::json!("absent"),
                    serde_json::json!({"in": [[0, 4095]]}),
                ]) {
                    let packet = serde_json::json!(member);
                    assert_eq!(packet["original"]["network.vlan.id"], vlan, "{name}");
                    for (field, tuple) in [("original", original), ("current", expected)] {
                        let actual = [
                            "source.ip",
                            "source.port",
                            "destination.ip",
                            "destination.port",
                        ]
                        .map(|k| &packet[field][k]["known"]);
                        assert_eq!(serde_json::json!(actual), wire(tuple), "{name} {field}");
                    }
                }
            }
        };
        let request = ("172.31.10.20", 40000, "10.20.0.53", 53);
        let reply = ("10.20.0.53", 53, "172.31.10.20", 40000);
        check(
            &json.branches[0].steps[8],
            "fra01-fgt-01/snat",
            request,
            request,
            ("10.20.0.254", 40000, "10.20.0.53", 53),
        );
        assert_eq!(json.replies[0].forward_branch, 0);
        check(
            &json.replies[0].answer.as_ref().unwrap().branches[0].steps[12],
            "fra01-fgt-01/session-lookup",
            reply,
            ("10.20.0.53", 53, "10.20.0.254", 40000),
            reply,
        );
        for (leg, rendered) in [
            (&answer, &json),
            (
                answer.reply_of(0).unwrap(),
                json.replies[0].answer.as_ref().unwrap(),
            ),
        ] {
            let branch = leg.branches().next().unwrap();
            let steps = &rendered.branches[0].steps;
            assert_eq!(steps.len(), branch.steps.len());
            assert!(branch.steps.iter().any(|s| s.input != s.output));
            assert!(branch.steps.iter().any(|s| s.input == s.output));
            for (step, row) in branch.steps.iter().zip(steps) {
                for (set, actual) in [(&step.input, &row.input), (&step.output, &row.output)] {
                    assert_eq!(
                        serde_json::to_value(actual).unwrap(),
                        serde_json::to_value(packet_json(set).unwrap()).unwrap()
                    );
                }
            }
        }

        // Empty edges in different arenas need not have the same fault.
        let mut step = answer.branches().next().unwrap().steps[0].clone();
        step.input = step.input.empty();
        let limited = step.input.arena().scratch(Some(0));
        step.output = PacketSet::single(&limited, &h);
        assert!(limited.fault().is_some());
        assert!(try_trace_step_json(0, &step).is_err());
    }

    /// The answer of 12 stages of 2-way ECMP with replies, 4,096 paths each
    /// way.
    fn fan_answer() -> Answer {
        let twin = rsim_topologies::fan_stages(12, 2).build().unwrap();
        let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
        let q = rsim_engine::Query::path(&twin, &h).with_ingress("r1", "eth0");
        rsim_engine::Executor::new(&twin).run(&q).unwrap()
    }

    #[test]
    fn an_answer_and_its_replies_each_list_at_most_1024_branches() {
        let a = fan_answer();
        let cut = |listed| {
            Some(BranchesCutJson {
                listed,
                total: 1 << 12,
            })
        };
        let j = AnswerJson::new(&a);
        assert_eq!(j.branches.len(), LISTED_BRANCHES);
        assert_eq!(j.branches_cut, cut(LISTED_BRANCHES));
        assert_eq!(j.replies.len(), LISTED_BRANCHES);
        let listed: Vec<_> = j
            .replies
            .iter()
            .map(|r| r.answer.as_ref().unwrap().branches.len())
            .collect();
        assert_eq!(listed.iter().sum::<usize>(), LISTED_BRANCHES);
        assert_eq!(listed[0], LISTED_BRANCHES);
        let last = j.replies.last().unwrap().answer.as_ref().unwrap();
        assert_eq!(last.branches_cut, cut(0));

        let b = brief_json(&a, rsim_contract::args::Form::Steps);
        let full = AnswerBriefJson::from_answer(&j, rsim_contract::args::Form::Steps);
        assert_eq!(
            serde_json::to_value(&b).unwrap(),
            serde_json::to_value(&full).unwrap()
        );
    }

    #[test]
    fn a_cut_reverse_answer_discloses_count_overflow_in_both_forms() {
        let twin = rsim_topologies::fan_stages(usize::BITS as usize, 2)
            .build()
            .unwrap();
        let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
        let q = rsim_engine::Query::path(&twin, &h).with_ingress("r1", "eth0");
        let a = rsim_engine::Executor::new(&twin).run(&q).unwrap();
        let reverse = a.reply_of(0).unwrap();
        let full = reply_json(reverse, &mut 1, &mut Shared::default()).unwrap();
        let brief = brief_reply_json(
            reverse,
            rsim_contract::args::Form::Steps,
            &mut 1,
            &mut HashMap::new(),
        )
        .unwrap();
        for (cut, overflow) in [
            (full.branches_cut, full.branches_overflow),
            (brief.branches_cut, brief.branches_overflow),
        ] {
            assert_eq!(
                cut,
                Some(BranchesCutJson {
                    listed: 1,
                    total: usize::MAX
                })
            );
            assert_eq!(overflow, Some(true));
        }
    }

    #[test]
    fn symmetry_requires_known_return_ports() {
        use rsim_core::FieldValue;
        for (port, expected) in [
            (None, "symmetric"),
            (Some(FieldValue::Unknown), "unknown"),
            (Some(FieldValue::Known(444)), "reply fails"),
        ] {
            let mut builder = rsim_topologies::chain(2, 0, 0);
            builder.replace(|f| {
                if f.id().as_str() != "r1/out/west" {
                    return None;
                }
                let mut e = (f as &dyn std::any::Any)
                    .downcast_ref::<rsim_functions::Egress>()
                    .unwrap()
                    .clone();
                e.rewrite.src_port = port;
                Some(std::sync::Arc::new(e))
            });
            let twin = builder.build().unwrap();
            let h = rsim_topologies::tcp("10.254.0.10", 40000, "10.255.0.10", 443);
            let q = rsim_engine::Query::path(&twin, &h).with_ingress("r0", "west");
            let a = rsim_engine::Executor::new(&twin).run(&q).unwrap();
            let rows = crate::claims::symmetry(&a);
            assert_eq!(crate::claims::symmetry_state(&a, &rows), expected);
            let ReplyResult::Ran(reply) = &a.replies[0].result else {
                panic!()
            };
            assert_eq!(
                round_trips(reply, &Delay::known(7))
                    .next()
                    .unwrap()
                    .is_some(),
                port.is_none()
            );
        }
    }

    #[test]
    fn a_round_trip_adds_only_the_delay_of_its_own_return_path() {
        let mut builder = rsim_topologies::fan_stages(1, 2);
        builder.endpoint(rsim_engine::Endpoint {
            id: rsim_core::EndpointId::new("host"),
            addresses: vec![ip("192.0.2.1")],
        });
        let twin = builder.build().unwrap();
        let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
        let q = rsim_engine::Query::path(&twin, &h).with_ingress("r1", "eth0");
        let mut a = rsim_engine::Executor::new(&twin).run(&q).unwrap();
        let ReplyResult::Ran(reverse) = &mut a.replies[0].result else {
            panic!()
        };
        let reverse = std::sync::Arc::make_mut(reverse);
        let rsim_engine::RunBody::Walked(nodes) = &mut reverse.runs[0].body else {
            panic!()
        };
        nodes[0].edges[0].step.delay = Delay::known(7);
        nodes[0].edges[1].step.delay = Delay::known(9);
        let rsim_engine::RunBody::Walked(nodes) = &mut a.runs[0].body else {
            panic!()
        };
        nodes[0].edges[0].step.delay = Delay::known(10);
        nodes[0].edges[1].step.delay = Delay::known(20);
        let full = try_answer_json(&a).unwrap();
        let times = full
            .replies
            .iter()
            .flat_map(|r| &r.answer.as_ref().unwrap().branches)
            .map(|b| b.round_trip.as_ref().unwrap().known_ns)
            .collect::<Vec<_>>();
        assert_eq!(times, [17, 19, 27, 29]);
        let form = rsim_contract::args::Form::Steps;
        assert_eq!(
            serde_json::to_value(try_brief_json(&a, form).unwrap()).unwrap(),
            serde_json::to_value(AnswerBriefJson::from_answer(&full, form)).unwrap()
        );
    }

    #[test]
    fn only_an_encapsulated_header_has_an_inner_header() {
        let a = SetArena::standalone();
        let req = Header::request(ip("10.0.0.1"), ip("10.0.0.2"), PROTO_TCP).with_dst_port(22);
        let mut o = Header::request(ip("198.51.100.1"), ip("198.51.100.2"), PROTO_UDP)
            .with_src_port(49152)
            .with_dst_port(4789);
        o.dscp = FieldValue::Known(0);
        o.ecn = FieldValue::Known(0);
        o.src_mac = FieldValue::Known(Mac([0, 0, 0, 0, 2, 1]));
        o.dst_mac = FieldValue::Known(Mac([0, 0, 0, 0, 3, 1]));
        o = o.untagged();
        o.encap = vec![Encap::Vxlan {
            src: ip("198.51.100.1"),
            dst: ip("198.51.100.2"),
            vni: 10,
        }];
        let plain = PacketSet::single(&a, &req);
        let v = serde_json::to_value(PacketSetJson::new(&plain)).unwrap();
        assert!(v["members"][0]["current"].get("inner").is_none());
        let s = plain.encapsulate(&o).done;
        let v = serde_json::to_value(PacketSetJson::new(&s)).unwrap();
        let m = &v["members"][0];
        assert!(m["original"].get("inner").is_none());
        assert_eq!(m["current"]["destination.port"]["known"], 4789);
        assert_eq!(m["current"]["encap"][0]["kind"], "vxlan");
        assert_eq!(m["current"]["inner"]["destination.port"]["known"], 22);
        assert_eq!(m["current"]["inner"]["dscp"], "original");
        assert!(m["current"]["inner"].get("inner").is_none());
    }

    #[test]
    fn tunnel_addresses_use_the_family_of_the_outer_header() {
        let a = SetArena::standalone();
        let req = Header::request(ip("192.0.2.1"), ip("192.0.2.2"), PROTO_TCP)
            .with_dst_port(22)
            .untagged();
        let plain = PacketSet::single(&a, &req);
        let tunnel = |src, dst, encap: Encap| {
            let mut o = Header::request(src, dst, PROTO_UDP)
                .with_src_port(49152)
                .with_dst_port(4789)
                .with_dscp(0)
                .with_ecn(0)
                .untagged();
            o.src_mac = FieldValue::Unknown;
            o.dst_mac = FieldValue::Unknown;
            if let Encap::Mpls { traffic_class, .. } = &encap {
                o.mpls_tc = *traffic_class;
            }
            o.encap.push(encap.clone());
            let set = plain.encapsulate(&o).done;
            assert_eq!(set.witness().unwrap().current.encap, [encap]);
            assert_eq!(set.decapsulate().done, plain);
            set
        };
        let render = |s: &PacketSet| {
            let v = serde_json::to_value(packet_json(s).unwrap()).unwrap();
            assert_eq!(v["members"].as_array().unwrap().len(), 1);
            let current = &v["members"][0]["current"];
            assert_eq!(current["inner"]["destination.port"]["known"], 22);
            current["encap"][0].clone()
        };
        for (from, to) in [
            ("2001:db8::1", "2001:db8::2"),
            ("::1", "::2"),
            ("0.0.0.1", "0.0.0.2"),
        ] {
            let (src, dst) = (ip(from), ip(to));
            for e in [
                Encap::Gre { src, dst },
                Encap::Vxlan { src, dst, vni: 1 },
                Encap::Vcmp {
                    src,
                    dst,
                    segment: 1,
                },
                Encap::Wireguard { src, dst },
            ] {
                let v = render(&tunnel(src, dst, e));
                assert_eq!(v["src"]["known"], from);
                assert_eq!(v["dst"]["known"], to);
            }
        }
        let dst = ip("2001:db8::2");
        let vxlan = |src| {
            tunnel(src, dst, Encap::Vxlan { src, dst, vni: 1 }).rewrite(&rsim_core::Rewrite {
                src_ip: Some(FieldValue::Known(ip("2001:db8::3"))),
                ..Default::default()
            })
        };
        let both = vxlan(ip("2001:db8::1")).union(&vxlan(ip("2001:db8:1::1")));
        let v = render(&both);
        assert_eq!(
            v["src"]["in"],
            serde_json::json!(["2001:db8::1/128", "2001:db8:1::1/128"])
        );
        assert_eq!(v["dst"]["known"], "2001:db8::2");
        assert_eq!(v["vni"]["known"], 1);
        let mpls = render(&tunnel(
            ip("::1"),
            ip("::2"),
            Encap::Mpls {
                label: 7,
                traffic_class: FieldValue::Known(1),
            },
        ));
        assert!(mpls["src"].is_null() && mpls["dst"].is_null());
        assert_eq!(mpls["label"]["known"], 7);
        assert!(a.fault().is_none());
    }
}

#[cfg(test)]
mod prefix_description {
    use super::*;
    use rsim_core::{AddrField, SetArena, SetSpec, Unstated};

    #[test]
    fn translated_prefixes_keep_the_host_offset_in_one_member() {
        let arena = SetArena::standalone();
        for (from, to, hosts) in [
            (
                "192.0.2.0/24",
                "198.51.100.0/24",
                [
                    ("192.0.2.0", "198.51.100.0"),
                    ("192.0.2.77", "198.51.100.77"),
                    ("192.0.2.255", "198.51.100.255"),
                ],
            ),
            (
                "10.0.0.0/16",
                "10.1.0.0/16",
                [
                    ("10.0.0.0", "10.1.0.0"),
                    ("10.0.42.7", "10.1.42.7"),
                    ("10.0.255.255", "10.1.255.255"),
                ],
            ),
        ] {
            let packets = |prefix: &str| {
                PacketSet::from_query_spec(
                    &arena,
                    &SetSpec {
                        src_ip: Some(vec!["203.0.113.1".parse().unwrap()]),
                        dst_ip: Some(vec![prefix.parse().unwrap()]),
                        protocol: Some(vec![(6, 6)]),
                        dst_port: Some(vec![(443, 443)]),
                        ..Default::default()
                    },
                    Unstated::Defaults,
                )
            };
            let translated = packets(from).rewrite_prefix(AddrField::Dst, to.parse().unwrap());
            let rendered = packet_json(&translated).unwrap();
            assert_eq!(rendered.members.len(), 1);
            let bytes = serde_json::to_vec(&rendered).unwrap();
            eprintln!("{from} to {to} uses {} bytes", bytes.len());
            assert!(bytes.len() < 2048);
            let decoded: PacketSetJson = serde_json::from_slice(&bytes).unwrap();
            let json = serde_json::to_value(decoded).unwrap();
            let member = &json["members"][0];
            assert_eq!(member["original"]["destination.ip"]["in"][0], from);
            assert_eq!(member["current"]["destination.ip"]["translated"], to);
            for (host, mapped) in hosts {
                let single = packets(host).rewrite_prefix(AddrField::Dst, to.parse().unwrap());
                assert_eq!(
                    translated.in_prefix(AddrField::Dst, &mapped.parse().unwrap()),
                    single
                );
                assert!(single.within_prefix(AddrField::Dst, &mapped.parse().unwrap()));
            }
        }
    }
}
