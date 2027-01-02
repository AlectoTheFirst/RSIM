//! The blast radius of the layers of a twin for a set query, and the sweep
//! of the link failures of a twin.

mod regions;

use regions::Regions;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsim_contract::args::Form;
use rsim_contract::blast::{
    BlastCause, BlastFlood, BlastRadiusOut, ImpactKind, MEMBER_LIMIT, MEMBER_LIMIT_MAX, PathChange,
    PathDiff, PathSide, ROW_LIMIT, ROW_LIMIT_MAX, ResultChange, SweepCompletion, SweepMember,
    SweepOut, SymmetryDiff,
};
use rsim_contract::claim::ClaimResult;
use rsim_contract::json::{
    AnswerBriefJson, BranchBriefJson, OutcomeJson, ReasonJson, ReplyBriefJson, StepLineJson,
    SummaryResultJson, VERSION, VerdictJson,
};
use rsim_contract::table::{DiffCounts, RowChange};
use rsim_core::{FunctionKind, PacketSet, SetArena, TraceStep, VerdictKind};
use rsim_engine::{Answer, BranchView, ExecOptions, Ingress};
use rsim_ingest::estate::ScenarioSweep;
use rsim_ingest::scenario::Layer;
use serde_json::{Value, json};

use crate::commands::{self, Loaded};
use crate::error::{ErrorCode, QueryError};
use crate::json::FromEngine;
use crate::set_query::SetInput;

use rsim_contract::blast::SweepUnit;

type Port = (String, String);

fn invalid(detail: String) -> QueryError {
    QueryError::new(ErrorCode::InvalidQuery, detail)
}

fn limit_of(limit: Option<usize>, default: usize, most: usize) -> Result<usize, QueryError> {
    let limit = limit.unwrap_or(default);
    if limit > most {
        return Err(invalid(format!("limit is {limit}, and the most is {most}")));
    }
    Ok(limit)
}

/// Packets whose result differs between 2 answers.
#[derive(Clone, Debug)]
pub struct Change {
    pub packets: PacketSet,
    /// The result of the first answer, or `None` for packets with no
    /// summary part.
    pub before: Option<SummaryResultJson>,
    pub after: Option<SummaryResultJson>,
}

/// The packets of the summary parts of an answer by result, as sets of
/// `arena`, in the order of the first part of each result. The key is the
/// result with no provenance.
fn by_result(
    a: &Answer,
    arena: &Arc<SetArena>,
) -> Vec<(Value, Option<SummaryResultJson>, PacketSet)> {
    let mut out: Vec<(Value, Option<SummaryResultJson>, PacketSet)> = Vec::new();
    let mut indices = std::collections::HashMap::new();
    for p in &a.summary {
        let result = SummaryResultJson::new(&p.summary);
        let key = crate::diff::plain(&result);
        let set = p.packets.copy_to(arena);
        match indices.entry(key.clone()) {
            std::collections::hash_map::Entry::Occupied(entry) => {
                let group: &mut (_, _, PacketSet) = &mut out[*entry.get()];
                group.2 = group.2.union(&set);
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(out.len());
                out.push((key, Some(result), set));
            }
        }
    }
    out
}

/// The compared packets and the packets whose result differs between the
/// answer `before` and the answer `after` of one set query on 2 twins.
/// The compared packets are the inputs of the 2 answers. Each set is a set
/// of `arena`. The changes are in the order of the results of `before`
/// and then of `after`. A fault of the arena is an error.
pub fn changes(
    before: &Answer,
    after: &Answer,
    arena: &Arc<SetArena>,
) -> Result<(PacketSet, Vec<Change>), QueryError> {
    let mut out = Vec::new();
    let all = visit_changes(before, after, arena, |packets, b, a| {
        out.push(Change {
            packets,
            before: b.clone(),
            after: a.clone(),
        });
    })?;
    Ok((all, out))
}

/// Preserve the exact intersection order and arena faults even after the
/// caller has enough details. Borrow descriptions until the visitor keeps them.
fn visit_changes(
    before: &Answer,
    after: &Answer,
    arena: &Arc<SetArena>,
    mut visit: impl FnMut(PacketSet, &Option<SummaryResultJson>, &Option<SummaryResultJson>),
) -> Result<PacketSet, QueryError> {
    // On a reused arena the operation cache can answer the intersections
    // more cheaply than proving which regions have a single address.
    let fresh = arena.local_nodes() == 0;
    let (mut b, mut a) = (by_result(before, arena), by_result(after, arena));
    let all = before
        .input
        .copy_to(arena)
        .union(&after.input.copy_to(arena));
    // The packets of the 2 inputs with no summary part.
    for side in [&mut b, &mut a] {
        let covered = side.iter().fold(all.empty(), |s, g| s.union(&g.2));
        let rest = all.difference(&covered);
        if !rest.is_empty() {
            side.push((Value::Null, None, rest));
        }
    }
    // Summary regions are disjoint within each answer. An equal region
    // has exactly one counterpart, even if the decision changed.
    #[allow(
        clippy::mutable_key_type,
        reason = "packet set equality and hashing use only the immutable edge and arena identity"
    )]
    let exact: std::collections::HashMap<_, _> =
        a.iter().enumerate().map(|(i, part)| (&part.2, i)).collect();
    let mut aligned = vec![false; a.len()];
    for (_, _, packets) in &b {
        if let Some(&j) = exact.get(packets) {
            aligned[j] = true;
        }
    }
    let unmatched: Vec<_> = a
        .iter()
        .zip(aligned)
        .filter_map(|(part, paired)| (!paired).then_some(part))
        .collect();
    let paired = a.len() - unmatched.len();
    let regions = Regions::new(
        if fresh {
            b.len().saturating_sub(paired)
        } else {
            0
        },
        b.iter().map(|g| &g.2).filter(|p| !exact.contains_key(*p)),
        unmatched.iter().map(|g| &g.2),
    );
    for (kb, rb, sb) in &b {
        if let Some(&j) = exact.get(sb) {
            let (ka, ra, _) = &a[j];
            if kb != ka {
                visit(sb.clone(), rb, ra);
            }
            continue;
        }
        for &j in regions.candidates(sb).iter() {
            let (ka, ra, sa) = unmatched[j];
            if kb == ka {
                continue;
            }
            let packets = sb.intersect(sa);
            if !packets.is_empty() {
                let whole = packets == *sb;
                visit(packets, rb, ra);
                if whole {
                    break;
                }
            }
        }
    }
    match arena.fault() {
        Some(fault) => Err(QueryError::new(ErrorCode::Internal, fault.to_string())),
        None => Ok(all),
    }
}

fn visible_changes(
    before: &Answer,
    after: &Answer,
    arena: &Arc<SetArena>,
    limit: usize,
) -> Result<(PacketSet, Vec<ResultChange>, usize), QueryError> {
    let mut first = Vec::new();
    let mut total = 0;
    let compared = visit_changes(before, after, arena, |packets, b, a| {
        total += 1;
        if first.len() < limit {
            first.push(Change {
                packets,
                before: b.clone(),
                after: a.clone(),
            });
        }
    })?;
    let (rows, _) = changes_json(&first, limit)?;
    Ok((compared, rows, total))
}

/// The first `limit` changes as JSON, with the count of all changes.
fn changes_json(
    changes: &[Change],
    limit: usize,
) -> Result<(Vec<ResultChange>, usize), QueryError> {
    let rows = changes
        .iter()
        .take(limit)
        .map(|c| {
            Ok(ResultChange {
                packets: crate::json::packet_json(&c.packets)?,
                before: c.before.clone(),
                after: c.after.clone(),
            })
        })
        .collect::<Result<_, QueryError>>()?;
    Ok((rows, changes.len()))
}

/// Compare failures within the same request and response region. A
/// listing limit can hide examples without changing the count.
pub(crate) fn symmetry(
    before: &Answer,
    after: &Answer,
    limit: usize,
    flags: Option<u8>,
) -> SymmetryDiff {
    use crate::claims::replies::Failures;
    let (rb, before_incomplete, before_stops) = crate::claims::symmetry_report(before);
    let (ra, after_incomplete, after_stops) = crate::claims::symmetry_report(after);
    let mut result = SymmetryDiff {
        before: crate::claims::symmetry_state(before, &rb).to_string(),
        after: crate::claims::symmetry_state(after, &ra).to_string(),
        incomplete: Vec::new(),
        regressions_total: 0,
        regressions: Vec::new(),
    };
    for (side, missing, stops) in [
        ("before", before_incomplete, before_stops),
        ("after", after_incomplete, after_stops),
    ] {
        if missing {
            result.incomplete.push(format!("{side} symmetry"));
        }
        for stop in stops.iter().filter(|e| e.reason == "return_budget") {
            result
                .incomplete
                .push(format!("{side} {}. {}", stop.subject, stop.detail));
        }
    }
    if !ra.iter().any(|e| e.result == ClaimResult::Refuted) {
        return result;
    }
    let arena = after
        .input
        .arena()
        .scratch(ExecOptions::default().node_budget);
    let old = Failures::read(before, flags, &arena);
    let new = Failures::read(after, flags, &arena);
    if (!before_incomplete && old.incomplete()) || (!after_incomplete && new.incomplete()) {
        result.incomplete.push("reply origins".to_owned());
    }
    let (total, rows) = new.added(&old, limit, &mut result.incomplete);
    if let Some(reason) = arena.fault() {
        result
            .incomplete
            .push(format!("reply comparison stopped ({reason})"));
    } else {
        result.regressions_total = total;
        result.regressions = rows;
    }
    result
}

/// A branch of a brief answer with its reply.
type Leg<'a> = (&'a BranchBriefJson, Option<&'a ReplyBriefJson>);

fn legs(a: &AnswerBriefJson) -> Vec<Leg<'_>> {
    crate::diff::pair_replies(&a.branches, &a.replies, |b| b.index, |r| r.forward_branch)
}

/// The reply of a leg with no branch index.
fn reply_value(r: Option<&ReplyBriefJson>) -> Value {
    r.map_or(Value::Null, |r| json!([r.ran, r.not_run_reason, r.answer]))
}

/// The steps, the verdict and the delay of a branch.
fn branch_value(b: &BranchBriefJson) -> Value {
    json!([b.verdict, b.delay, b.steps])
}

fn side(b: &BranchBriefJson, at: Option<usize>) -> PathSide {
    let mut devices: Vec<String> = Vec::new();
    for d in b.steps.iter().filter_map(|s| s.device.as_ref()) {
        if devices.last() != Some(d) {
            devices.push(d.clone());
        }
    }
    PathSide {
        index: b.index,
        verdict: b.verdict.clone(),
        devices,
        step: at.and_then(|i| b.steps.get(i).cloned()),
    }
}

/// The changed paths from the brief answer `before` to the brief answer
/// `after`, each with its step lines. A step line holds the function, the
/// device, the outcome kind and the reason of a step. The branches pair in
/// the group of their first function. In a group, branches with equal steps, verdicts,
/// delays and replies are not changes, the other branches pair in the
/// order of their index as changed paths, and the branches left are
/// removed or added. The changed and the added paths come in the order of
/// their index in `after`, and then the removed paths in the order of
/// their index in `before`.
pub fn path_diff(before: &AnswerBriefJson, after: &AnswerBriefJson) -> PathDiff {
    limited_paths(before, after, usize::MAX)
}

fn limited_paths<'a>(
    before: &'a AnswerBriefJson,
    after: &'a AnswerBriefJson,
    limit: usize,
) -> PathDiff {
    type Sides<'a> = (Vec<Leg<'a>>, Vec<Leg<'a>>);
    let first = |b: &BranchBriefJson| b.steps.first().map(|s| s.function.clone());
    let mut groups: BTreeMap<Option<String>, Sides> = BTreeMap::new();
    for l in legs(before) {
        groups.entry(first(l.0)).or_default().0.push(l);
    }
    for l in legs(after) {
        groups.entry(first(l.0)).or_default().1.push(l);
    }
    let value = |l: &Leg| json!([branch_value(l.0), reply_value(l.1)]);
    // Pair within each group first. Keep only the lowest output positions,
    // with removals after all changes and additions. A sweep needs counts only.
    let mut counts = DiffCounts::default();
    let mut visible = BTreeMap::new();
    let mut serial = 0;
    let mut keep = |removed: bool, leg: Leg<'a>, old: Option<Leg<'a>>| {
        let rank = (removed, leg.0.index, serial);
        serial += 1;
        if limit > 0
            && (visible.len() < limit || visible.last_key_value().is_some_and(|(k, _)| rank < *k))
        {
            if visible.len() == limit {
                visible.pop_last();
            }
            visible.insert(rank, (leg, old));
        }
    };
    for (_, (mut b, mut a)) in groups {
        crate::diff::drop_equal(&mut b, &mut a, value);
        let n = b.len().min(a.len());
        counts.changed += n;
        counts.added += a.len() - n;
        counts.removed += b.len() - n;
        for (i, &leg) in a.iter().enumerate() {
            keep(false, leg, b.get(i).copied());
        }
        for &leg in &b[n..] {
            keep(true, leg, None);
        }
    }
    let changes = visible
        .into_iter()
        .map(|((removed, _, _), ((y, ry), old))| {
            let Some((x, rx)) = old else {
                return PathChange {
                    change: if removed {
                        RowChange::Removed
                    } else {
                        RowChange::Added
                    },
                    path: side(y, None),
                    before: None,
                    first_step: None,
                    reply_changed: false,
                };
            };
            let step = (0..x.steps.len().max(y.steps.len())).find(|&i| {
                match (x.steps.get(i), y.steps.get(i)) {
                    (Some(p), Some(q)) => {
                        json!([p.function, p.outcome, p.reason])
                            != json!([q.function, q.outcome, q.reason])
                    }
                    _ => true,
                }
            });
            PathChange {
                change: RowChange::Changed,
                path: side(y, step),
                before: Some(side(x, step)),
                first_step: step,
                reply_changed: reply_value(rx) != reply_value(ry),
            }
        })
        .collect();
    PathDiff {
        incomplete: crate::diff::coverage([before, after].map(|a| {
            (
                a.branches_cut.is_some() || a.branches.iter().any(|b| b.steps.len() < b.step_count),
                a.replies.iter().any(|r| {
                    r.answer.as_ref().is_some_and(|x| {
                        x.branches_cut.is_some()
                            || x.branches.iter().any(|b| b.steps.len() < b.step_count)
                    })
                }),
            )
        })),
        counts,
        paths: changes,
    }
}

/// The step fields that distinguish one step from another.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct StepKey {
    assumption: Option<String>,
    function: String,
    outcome: String,
    code: String,
    detail: String,
}

fn step_key(s: &StepLineJson) -> StepKey {
    StepKey {
        assumption: s.assumption.clone(),
        function: s.function.clone(),
        outcome: s.outcome.clone(),
        code: s.reason.code.clone(),
        detail: s.reason.detail.clone(),
    }
}

fn step_line(index: usize, s: &TraceStep) -> StepLineJson {
    StepLineJson {
        index,
        function: s.function.to_string(),
        device: s.device.as_ref().map(ToString::to_string),
        outcome: OutcomeJson::new(&s.outcome).kind,
        reason: ReasonJson::new(&s.reason),
        assumption: s.assumption.clone(),
    }
}

fn step_devices(steps: &[StepLineJson]) -> Vec<String> {
    let mut devices: Vec<String> = Vec::new();
    for d in steps.iter().filter_map(|s| s.device.as_ref()) {
        if devices.last() != Some(d) {
            devices.push(d.clone());
        }
    }
    devices
}

fn ingress_label(i: &Ingress) -> String {
    match i {
        Ingress::Found {
            device, interface, ..
        } => format!("{device}/{interface}"),
        Ingress::NotFound(_) => "no ingress".to_string(),
    }
}

fn verdict_key(v: &VerdictJson) -> (&str, Option<&str>, Option<&str>, Option<&str>, Option<&str>) {
    (
        v.kind.as_str(),
        v.destination.as_ref().and_then(|d| d.endpoint.as_deref()),
        v.destination.as_ref().and_then(|d| d.device.as_deref()),
        v.reason.as_ref().map(|r| r.code.as_str()),
        v.reason.as_ref().map(|r| r.detail.as_str()),
    )
}

fn verdict_code(v: &VerdictJson) -> Option<String> {
    v.reason.as_ref().map(|r| r.code.clone())
}

fn verdict_detail(v: &VerdictJson) -> Option<String> {
    if let Some(r) = &v.reason {
        return Some(r.detail.clone());
    }
    if let Some(d) = &v.destination {
        if let Some(e) = &d.endpoint {
            return Some(format!("endpoint {e}"));
        }
        if let Some(dev) = &d.device {
            return Some(format!("device {dev}"));
        }
    }
    None
}

/// Returns `true` when a drop step reached via L2 flooding is a bystander
/// port, bridge, or wrong-MAC check rather than a target router or policy drop.
fn is_bystander_flood_drop(step: &TraceStep) -> bool {
    match step.kind {
        FunctionKind::PortIngress
        | FunctionKind::PortEgress
        | FunctionKind::MacLookup
        | FunctionKind::Flood
        | FunctionKind::BridgeDomainSelection => true,
        FunctionKind::Layer3HandOff => {
            step.reason.detail == "destination MAC not a MAC of the router"
        }
        _ => false,
    }
}

/// Meaningful drops observed among dead-end flood copies (such as a router
/// L3 hand-off drop or policy drop), excluding bystander L2 port and
/// wrong-MAC drops.
fn meaningful_flood_drops<'a, 'b: 'a>(
    group: impl Iterator<Item = &'a BranchView<'b>>,
) -> Vec<StepLineJson> {
    let mut seen: BTreeSet<(Option<String>, String, String, String)> = BTreeSet::new();
    let mut out = Vec::new();
    for b in group {
        if b.verdict.kind() != VerdictKind::Drop {
            continue;
        }
        let Some(last) = b.steps.last().copied() else {
            continue;
        };
        if is_bystander_flood_drop(last) {
            continue;
        }
        let line = step_line(b.steps.len() - 1, last);
        let key = (
            line.device.clone(),
            line.function.clone(),
            line.reason.code.clone(),
            line.reason.detail.clone(),
        );
        if seen.insert(key) {
            out.push(line);
        }
    }
    out
}

/// Plain summary detail for a collapsed dead-end flood step and verdict.
fn flood_summary_detail(ports: usize, drops: &[StepLineJson]) -> String {
    let port_word = if ports == 1 { "port" } else { "ports" };
    let base = format!("flooded across {ports} {port_word}");
    if drops.is_empty() {
        return base;
    }
    let notes: Vec<String> = drops
        .iter()
        .map(|d| {
            let who = d.device.as_deref().unwrap_or(d.function.as_str());
            if d.reason.detail.is_empty() {
                format!("{who} dropped")
            } else {
                format!("{who} dropped ({})", d.reason.detail)
            }
        })
        .collect();
    format!("{base}, {}", notes.join(", "))
}

/// One flow of an answer after collapsing dead-end L2 flood copies.
#[derive(Clone, Debug)]
struct LogicalFlow {
    entry_point: String,
    packets: PacketSet,
    verdict: VerdictJson,
    steps: Vec<StepLineJson>,
    sources: Vec<Vec<rsim_core::SourceSpan>>,
    devices: Vec<String>,
    flood: Option<BlastFlood>,
    flood_drops: Vec<StepLineJson>,
}

fn branch_flow(entry_point: &str, b: &BranchView<'_>, packets: PacketSet) -> LogicalFlow {
    let steps: Vec<StepLineJson> = b
        .steps
        .iter()
        .enumerate()
        .map(|(i, s)| step_line(i, s))
        .collect();
    let devices = step_devices(&steps);
    LogicalFlow {
        entry_point: entry_point.to_string(),
        packets,
        verdict: VerdictJson::new(b.verdict),
        sources: b.steps.iter().map(|s| s.provenance.clone()).collect(),
        steps,
        devices,
        flood: None,
        flood_drops: Vec::new(),
    }
}

fn same_flow(a: &LogicalFlow, b: &LogicalFlow) -> bool {
    a.flood == b.flood
        && a.devices == b.devices
        && a.sources == b.sources
        && a.entry_point == b.entry_point
        && verdict_key(&a.verdict) == verdict_key(&b.verdict)
        && a.steps.len() == b.steps.len()
        && a.steps
            .iter()
            .zip(&b.steps)
            .all(|(x, y)| step_key(x) == step_key(y))
}

#[cfg(test)]
const CAUSE_LIMIT: &str = "forward paths beyond the 4096 branch limit per twin";
const MAX_FLOWS: usize = 4096;
const MAX_PAIRS: usize = 1 << 20;

fn cause_limit(reason: impl Into<String>) -> QueryError {
    QueryError::new(ErrorCode::ResourceLimit, reason.into())
}

fn charge(left: &mut usize, amount: usize) -> Result<(), QueryError> {
    *left = left
        .checked_sub(amount)
        .ok_or_else(|| cause_limit(format!("flow grouping beyond {MAX_PAIRS} work units")))?;
    Ok(())
}

/// Partition the originals by the set of winning dead-end copies. Each
/// reported policy drop then applies to every original in the flow.
fn flood_parts(
    group: &[(BranchView<'_>, PacketSet)],
    left: &mut usize,
) -> Result<Vec<(PacketSet, Vec<usize>)>, QueryError> {
    let mut parts: Vec<(PacketSet, Vec<usize>)> = Vec::new();
    for (i, (_, packets)) in group.iter().enumerate() {
        let mut rest = packets.clone();
        let mut next = Vec::new();
        for (scope, mut winners) in parts {
            charge(left, 1)?;
            let both = scope.intersect(packets);
            if both.is_empty() {
                next.push((scope, winners));
                continue;
            }
            let only = scope.difference(&both);
            if !only.is_empty() {
                charge(left, winners.len())?;
                next.push((only, winners.clone()));
            }
            rest = rest.difference(&both);
            winners.push(i);
            next.push((both, winners));
        }
        if !rest.is_empty() {
            next.push((rest, vec![i]));
        }
        if next.len() > MAX_FLOWS {
            return Err(cause_limit(format!("flood partitions beyond {MAX_FLOWS}")));
        }
        parts = next;
    }
    Ok(parts)
}

/// A leaf is a possible result only where its kind survives every
/// ancestor decision. The node summaries reduce inner decisions first.
fn collapse_answer(
    a: &Answer,
    arena: &Arc<SetArena>,
    left: &mut usize,
) -> Result<Vec<LogicalFlow>, QueryError> {
    let mut out = Vec::new();
    for (run_idx, run) in a.runs.iter().enumerate() {
        let entry_point = ingress_label(&run.ingress);
        let rsim_engine::RunBody::Walked(nodes) = &run.body else {
            for b in run.branches(run_idx) {
                out.push(branch_flow(
                    &entry_point,
                    &b,
                    b.packets.copy_to(arena).project_original(),
                ));
            }
            continue;
        };
        let summaries = rsim_engine::answer::shared_summaries(nodes, Some(arena))
            .map_err(|why| QueryError::new(ErrorCode::Internal, why))?;
        let mut groups = BTreeMap::new();
        type FloodGroup<'a> = (usize, VerdictKind, Vec<(BranchView<'a>, PacketSet)>);
        let mut floods: Vec<FloodGroup<'_>> = Vec::new();
        let mut candidates = BTreeSet::new();
        let mut locations = std::collections::HashMap::new();
        for (n, node) in nodes.iter().enumerate() {
            for (e, edge) in node.edges.iter().enumerate() {
                locations.insert(std::ptr::from_ref(&edge.step), (n, e));
            }
        }
        for b in run.branches(run_idx) {
            charge(left, b.steps.len())?;
            let mut scope = b.packets.copy_to(arena).project_original();
            let mut prefix = Vec::new();
            let mut first_flood = None;
            let mut notes = scope.clone();
            let mut ancestors: Vec<&[rsim_engine::Part]> = Vec::new();
            for (index, step) in b.steps.iter().enumerate() {
                let &(node, edge_index) =
                    locations.get(&std::ptr::from_ref(*step)).ok_or_else(|| {
                        QueryError::new(ErrorCode::Internal, "The path has no matching edge.")
                    })?;
                let parts = summaries[node].as_deref().unwrap_or_default();
                if let Some(alt) = &step.alternative
                    && alt.kind == rsim_core::AlternativeKind::Candidate
                    && candidates.insert((prefix.clone(), alt.key.clone()))
                {
                    for part in parts {
                        if let Some(rsim_core::Verdict::Unknown(r)) = part.summary.verdict()
                            && r.code == rsim_core::ReasonCode::SelectionNotCollected
                        {
                            let mut subset = part
                                .packets
                                .intersect(&step.output.copy_to(arena).project_original());
                            for &parent in &ancestors {
                                subset = winning(&subset, parent, VerdictKind::Unknown);
                            }
                            if !subset.is_empty() {
                                let mut flow = branch_flow(&entry_point, &b, subset);
                                flow.steps.truncate(index + 1);
                                flow.sources.truncate(index + 1);
                                flow.devices = step_devices(&flow.steps);
                                flow.verdict =
                                    VerdictJson::new(&rsim_core::Verdict::Unknown(r.clone()));
                                flow.steps[index].outcome = flow.verdict.kind.clone();
                                flow.steps[index].reason = ReasonJson::new(r);
                                out.push(flow);
                            }
                        }
                    }
                }
                if let Some(fc) = &step.flood_copy
                    && fc.count > 1
                    && first_flood.is_none()
                {
                    first_flood = Some((index, (prefix.clone(), fc.key.clone())));
                }
                if step.flood_copy.is_some() || step.alternative.is_some() {
                    scope = winning(&scope, parts, b.verdict.kind());
                    if b.verdict.kind() == VerdictKind::Drop {
                        let note_kind = if first_flood.as_ref().is_none_or(|(i, _)| index <= *i) {
                            VerdictKind::Unknown
                        } else {
                            VerdictKind::Drop
                        };
                        notes = winning(&notes, parts, note_kind);
                    }
                    ancestors.push(parts);
                }
                prefix.push(edge_index);
            }
            if let Some((index, key)) = first_flood
                && matches!(b.verdict.kind(), VerdictKind::Unknown | VerdictKind::Drop)
            {
                let mut add = |kind, branch, packets| {
                    let group = *groups.entry((key.clone(), kind)).or_insert_with(|| {
                        floods.push((index, kind, Vec::new()));
                        floods.len() - 1
                    });
                    floods[group].2.push((branch, packets));
                };
                if b.verdict.kind() == VerdictKind::Drop && !notes.is_empty() {
                    add(VerdictKind::Unknown, b.clone(), notes);
                }
                if !scope.is_empty() {
                    add(b.verdict.kind(), b, scope);
                }
            } else if !scope.is_empty() {
                out.push(branch_flow(&entry_point, &b, scope));
            }
        }
        for (index, kind, group) in floods {
            for (packets, winners) in flood_parts(&group, left)? {
                let Some(winner) = winners
                    .iter()
                    .map(|&i| &group[i].0)
                    .find(|b| b.verdict.kind() == kind)
                else {
                    continue;
                };
                let Some(fc) = &winner.steps[index].flood_copy else {
                    return Err(QueryError::new(
                        ErrorCode::Internal,
                        "The path has no flood copy.",
                    ));
                };
                let ports = fc.count as usize;
                let mut flow = branch_flow(&entry_point, winner, packets);
                flow.flood_drops = meaningful_flood_drops(winners.iter().map(|&i| &group[i].0));
                let reason = ReasonJson {
                    code: verdict_code(&flow.verdict)
                        .unwrap_or_else(|| flow.steps[index].reason.code.clone()),
                    detail: flood_summary_detail(ports, &flow.flood_drops),
                };
                flow.steps.truncate(index + 1);
                flow.sources.truncate(index + 1);
                flow.steps[index].reason = reason.clone();
                flow.steps[index].outcome = flow.verdict.kind.clone();
                flow.verdict.reason = Some(reason);
                flow.devices = step_devices(&flow.steps);
                flow.flood = Some(BlastFlood {
                    function: fc.flood.to_string(),
                    device: flow.steps[index].device.clone(),
                    ports,
                });
                out.push(flow);
                if out.len() > MAX_FLOWS {
                    return Err(cause_limit(format!("logical flows beyond {MAX_FLOWS}")));
                }
            }
        }
    }
    Ok(out)
}

fn winning(scope: &PacketSet, parts: &[rsim_engine::Part], kind: VerdictKind) -> PacketSet {
    parts
        .iter()
        .filter(|p| p.summary.kinds().contains(&kind))
        .fold(scope.empty(), |set, p| set.union(&p.packets))
        .intersect(scope)
}

fn is_pass(v: &str) -> bool {
    matches!(v, "deliver" | "exit")
}

fn is_fail(v: &str) -> bool {
    matches!(v, "drop" | "loop" | "blackhole" | "ttl_exceeded")
}

fn impact_kind(before: &str, after: &str) -> ImpactKind {
    if is_pass(before) && is_fail(after) {
        return ImpactKind::Broken;
    }
    if is_pass(before) && after == "unknown" {
        return ImpactKind::Unverified;
    }
    if after == "deliver" && (is_fail(before) || matches!(before, "unknown" | "none")) {
        return ImpactKind::Recovered;
    }
    ImpactKind::Changed
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CauseKey {
    impact: ImpactKind,
    before: String,
    after: String,
    device: Option<String>,
    function: Option<String>,
    before_step_code: Option<String>,
    after_step_code: Option<String>,
    before_verdict_code: Option<String>,
    after_verdict_code: Option<String>,
    flood_function: Option<String>,
}

struct CauseAcc {
    before_step: Option<StepLineJson>,
    after_step: Option<StepLineJson>,
    flood: Option<BlastFlood>,
    before_detail: Option<String>,
    after_detail: Option<String>,
    before_devices: Vec<String>,
    after_devices: Vec<String>,
    packets: PacketSet,
    flow_count: usize,
    entry_points: BTreeSet<String>,
}

struct CauseSample {
    before_step: Option<StepLineJson>,
    after_step: Option<StepLineJson>,
    flood: Option<BlastFlood>,
    before_detail: Option<String>,
    after_detail: Option<String>,
    before_devices: Vec<String>,
    after_devices: Vec<String>,
    packets: PacketSet,
    entry_point: String,
}

fn record_sample(acc: &mut BTreeMap<CauseKey, CauseAcc>, key: CauseKey, sample: CauseSample) {
    match acc.get_mut(&key) {
        Some(existing) => {
            existing.packets = existing.packets.union(&sample.packets);
            existing.flow_count += 1;
            existing.entry_points.insert(sample.entry_point);
            if let (Some(ef), Some(nf)) = (&mut existing.flood, sample.flood)
                && nf.ports > ef.ports
            {
                *ef = nf;
                existing.after_detail = sample.after_detail;
            }
        }
        None => {
            let mut entry_points = BTreeSet::new();
            entry_points.insert(sample.entry_point);
            acc.insert(
                key,
                CauseAcc {
                    before_step: sample.before_step,
                    after_step: sample.after_step,
                    flood: sample.flood,
                    before_detail: sample.before_detail,
                    after_detail: sample.after_detail,
                    before_devices: sample.before_devices,
                    after_devices: sample.after_devices,
                    packets: sample.packets,
                    flow_count: 1,
                    entry_points,
                },
            );
        }
    }
}

fn record_pair(
    acc: &mut BTreeMap<CauseKey, CauseAcc>,
    b: &LogicalFlow,
    a: &LogicalFlow,
    packets: PacketSet,
) {
    let diff_idx =
        (0..b.steps.len().max(a.steps.len())).find(|&i| match (b.steps.get(i), a.steps.get(i)) {
            (Some(p), Some(q)) => step_key(p) != step_key(q) || b.sources[i] != a.sources[i],
            _ => true,
        });
    let flood = a.flood.clone().or_else(|| b.flood.clone());
    let (before_step, after_step, device, function, key_flood) =
        if let (None, Some(f)) = (&b.flood, &a.flood) {
            let matched_drop = a
                .flood_drops
                .iter()
                .find(|d| d.device.as_ref().is_some_and(|dev| b.devices.contains(dev)));
            if let Some(drop_step) = matched_drop {
                let b_step = b
                    .steps
                    .iter()
                    .find(|s| s.function == drop_step.function)
                    .or_else(|| {
                        drop_step.device.as_ref().and_then(|dev| {
                            b.steps
                                .iter()
                                .rev()
                                .find(|s| s.device.as_ref() == Some(dev))
                        })
                    })
                    .cloned()
                    .or_else(|| diff_idx.and_then(|i| b.steps.get(i).cloned()));
                (
                    b_step,
                    Some(drop_step.clone()),
                    drop_step.device.clone(),
                    Some(drop_step.function.clone()),
                    None,
                )
            } else {
                let a_step = a.steps.last().cloned();
                let b_step = f
                    .device
                    .as_ref()
                    .and_then(|dev| {
                        b.steps
                            .iter()
                            .rev()
                            .find(|s| s.device.as_ref() == Some(dev))
                    })
                    .cloned()
                    .or_else(|| diff_idx.and_then(|i| b.steps.get(i).cloned()));
                (
                    b_step,
                    a_step,
                    f.device.clone(),
                    Some(f.function.clone()),
                    Some(f.function.clone()),
                )
            }
        } else {
            let before_step = diff_idx.and_then(|i| b.steps.get(i).cloned());
            let after_step = diff_idx.and_then(|i| a.steps.get(i).cloned());
            let device = after_step
                .as_ref()
                .and_then(|s| s.device.clone())
                .or_else(|| before_step.as_ref().and_then(|s| s.device.clone()))
                .or_else(|| a.devices.last().cloned())
                .or_else(|| b.devices.last().cloned());
            let function = after_step
                .as_ref()
                .map(|s| s.function.clone())
                .or_else(|| before_step.as_ref().map(|s| s.function.clone()));
            (
                before_step,
                after_step,
                device,
                function,
                flood.as_ref().map(|f| f.function.clone()),
            )
        };
    let impact = if a.verdict.kind != b.verdict.kind {
        impact_kind(&b.verdict.kind, &a.verdict.kind)
    } else if b.entry_point != a.entry_point
        || b.devices != a.devices
        || b.flood != a.flood
        || !b
            .steps
            .iter()
            .map(|s| &s.function)
            .eq(a.steps.iter().map(|s| &s.function))
    {
        ImpactKind::Rerouted
    } else if verdict_key(&b.verdict) == verdict_key(&a.verdict)
        && b.steps
            .iter()
            .zip(&a.steps)
            .all(|(p, q)| p.reason.code == q.reason.code && p.reason.detail == q.reason.detail)
    {
        ImpactKind::EvidenceChanged
    } else {
        ImpactKind::ReasonChanged
    };
    let key = CauseKey {
        impact,
        before: b.verdict.kind.clone(),
        after: a.verdict.kind.clone(),
        device,
        function,
        before_step_code: before_step.as_ref().map(|s| s.reason.code.clone()),
        after_step_code: after_step.as_ref().map(|s| s.reason.code.clone()),
        before_verdict_code: verdict_code(&b.verdict),
        after_verdict_code: verdict_code(&a.verdict),
        flood_function: key_flood,
    };
    record_sample(
        acc,
        key,
        CauseSample {
            before_step,
            after_step,
            flood,
            before_detail: verdict_detail(&b.verdict),
            after_detail: verdict_detail(&a.verdict),
            before_devices: b.devices.clone(),
            after_devices: a.devices.clone(),
            packets,
            entry_point: a.entry_point.clone(),
        },
    );
}

fn record_added(acc: &mut BTreeMap<CauseKey, CauseAcc>, a: &LogicalFlow, packets: PacketSet) {
    let after_step = a.steps.last().cloned();
    let device = after_step
        .as_ref()
        .and_then(|s| s.device.clone())
        .or_else(|| a.devices.last().cloned());
    let function = after_step.as_ref().map(|s| s.function.clone());
    let impact = impact_kind("none", &a.verdict.kind);
    let key = CauseKey {
        impact,
        before: "none".to_string(),
        after: a.verdict.kind.clone(),
        device,
        function,
        before_step_code: None,
        after_step_code: after_step.as_ref().map(|s| s.reason.code.clone()),
        before_verdict_code: None,
        after_verdict_code: verdict_code(&a.verdict),
        flood_function: a.flood.as_ref().map(|f| f.function.clone()),
    };
    record_sample(
        acc,
        key,
        CauseSample {
            before_step: None,
            after_step,
            flood: a.flood.clone(),
            before_detail: None,
            after_detail: verdict_detail(&a.verdict),
            before_devices: Vec::new(),
            after_devices: a.devices.clone(),
            packets,
            entry_point: a.entry_point.clone(),
        },
    );
}

fn record_removed(acc: &mut BTreeMap<CauseKey, CauseAcc>, b: &LogicalFlow, packets: PacketSet) {
    let before_step = b.steps.last().cloned();
    let device = before_step
        .as_ref()
        .and_then(|s| s.device.clone())
        .or_else(|| b.devices.last().cloned());
    let function = before_step.as_ref().map(|s| s.function.clone());
    let impact = impact_kind(&b.verdict.kind, "none");
    let key = CauseKey {
        impact,
        before: b.verdict.kind.clone(),
        after: "none".to_string(),
        device,
        function,
        before_step_code: before_step.as_ref().map(|s| s.reason.code.clone()),
        after_step_code: None,
        before_verdict_code: verdict_code(&b.verdict),
        after_verdict_code: None,
        flood_function: b.flood.as_ref().map(|f| f.function.clone()),
    };
    record_sample(
        acc,
        key,
        CauseSample {
            before_step,
            after_step: None,
            flood: b.flood.clone(),
            before_detail: verdict_detail(&b.verdict),
            after_detail: None,
            before_devices: b.devices.clone(),
            after_devices: Vec::new(),
            packets,
            entry_point: b.entry_point.clone(),
        },
    );
}

/// Pairs collapsed logical flows of `before` and `after` by original packet
/// set (same entry point first, then cross-entry-point for leftover packets)
/// and groups forwarding changes by divergence cause.
fn group_causes(
    before: &Answer,
    after: &Answer,
    arena: &Arc<SetArena>,
) -> Result<BTreeMap<CauseKey, CauseAcc>, QueryError> {
    if before.branch_count().max(after.branch_count()) > MAX_FLOWS {
        return Err(cause_limit(format!(
            "forward paths beyond the {MAX_FLOWS} branch limit per twin"
        )));
    }
    let mut work = MAX_PAIRS;
    let b_all = collapse_answer(before, arena, &mut work)?;
    let a_all = collapse_answer(after, arena, &mut work)?;
    if b_all.len().saturating_mul(a_all.len()) > MAX_PAIRS {
        return Err(cause_limit(format!(
            "logical flow pairs beyond {MAX_PAIRS} ({} flows before, {} after)",
            b_all.len(),
            a_all.len()
        )));
    }

    let mut by_ep: BTreeMap<String, (Vec<LogicalFlow>, Vec<LogicalFlow>)> = BTreeMap::new();
    for f in b_all {
        by_ep.entry(f.entry_point.clone()).or_default().0.push(f);
    }
    for f in a_all {
        by_ep.entry(f.entry_point.clone()).or_default().1.push(f);
    }

    let mut acc: BTreeMap<CauseKey, CauseAcc> = BTreeMap::new();
    let mut b_left: Vec<(LogicalFlow, PacketSet)> = Vec::new();
    let mut a_left: Vec<(LogicalFlow, PacketSet)> = Vec::new();

    for (_, (b_flows, a_flows)) in by_ep {
        let mut b_rem: Vec<PacketSet> = b_flows.iter().map(|f| f.packets.clone()).collect();
        let mut a_rem: Vec<PacketSet> = a_flows.iter().map(|f| f.packets.clone()).collect();

        // Cancel identical flows first so unchanged packets do not pair.
        for (bi, b) in b_flows.iter().enumerate() {
            if b_rem[bi].is_empty() {
                continue;
            }
            for (ai, a) in a_flows.iter().enumerate() {
                if a_rem[ai].is_empty() {
                    continue;
                }
                if same_flow(b, a) {
                    let inter = b_rem[bi].intersect(&a_rem[ai]);
                    if !inter.is_empty() {
                        b_rem[bi] = b_rem[bi].difference(&inter);
                        a_rem[ai] = a_rem[ai].difference(&inter);
                    }
                }
            }
        }

        // Pair remaining flows of the same entry point by packet intersection.
        let mut b_matched: Vec<PacketSet> = b_rem.iter().map(PacketSet::empty).collect();
        let mut a_matched: Vec<PacketSet> = a_rem.iter().map(PacketSet::empty).collect();
        for (bi, b) in b_flows.iter().enumerate() {
            if b_rem[bi].is_empty() {
                continue;
            }
            for (ai, a) in a_flows.iter().enumerate() {
                if a_rem[ai].is_empty() {
                    continue;
                }
                let inter = b_rem[bi].intersect(&a_rem[ai]);
                if !inter.is_empty() {
                    b_matched[bi] = b_matched[bi].union(&inter);
                    a_matched[ai] = a_matched[ai].union(&inter);
                    record_pair(&mut acc, b, a, inter);
                }
            }
        }

        for (b, (rem, matched)) in b_flows.into_iter().zip(b_rem.into_iter().zip(b_matched)) {
            let rest = rem.difference(&matched);
            if !rest.is_empty() {
                b_left.push((b, rest));
            }
        }
        for (a, (rem, matched)) in a_flows.into_iter().zip(a_rem.into_iter().zip(a_matched)) {
            let rest = rem.difference(&matched);
            if !rest.is_empty() {
                a_left.push((a, rest));
            }
        }
    }

    // Pair packets whose entry point changed across twins.
    let mut b_cross: Vec<PacketSet> = b_left.iter().map(|(_, p)| p.empty()).collect();
    let mut a_cross: Vec<PacketSet> = a_left.iter().map(|(_, p)| p.empty()).collect();
    for (bi, (b, bp)) in b_left.iter().enumerate() {
        for (ai, (a, ap)) in a_left.iter().enumerate() {
            let inter = bp.intersect(ap);
            if !inter.is_empty() {
                b_cross[bi] = b_cross[bi].union(&inter);
                a_cross[ai] = a_cross[ai].union(&inter);
                if !same_flow(b, a) {
                    record_pair(&mut acc, b, a, inter);
                }
            }
        }
    }
    for ((b, bp), matched) in b_left.into_iter().zip(b_cross) {
        let rest = bp.difference(&matched);
        if !rest.is_empty() {
            record_removed(&mut acc, &b, rest);
        }
    }
    for ((a, ap), matched) in a_left.into_iter().zip(a_cross) {
        let rest = ap.difference(&matched);
        if !rest.is_empty() {
            record_added(&mut acc, &a, rest);
        }
    }

    if let Some(fault) = arena.fault() {
        return Err(QueryError::new(ErrorCode::Internal, fault.to_string()));
    }

    Ok(acc)
}

/// Compare the same forwarding causes as blast without rendering packet sets.
/// A bounded comparison that cannot finish never establishes equality.
pub(crate) fn forwarding(
    before: &Answer,
    after: &Answer,
    twin: &Loaded,
) -> Result<Option<Vec<ImpactKind>>, QueryError> {
    match forwarding_kinds(before, after, twin) {
        Err(e) if e.code == ErrorCode::ResourceLimit => Ok(None),
        value => value.map(Some),
    }
}

fn forwarding_kinds(
    before: &Answer,
    after: &Answer,
    twin: &Loaded,
) -> Result<Vec<ImpactKind>, QueryError> {
    let groups = group_causes(before, after, &arena(twin))?;
    // Impact is the leading field of the ordered CauseKey.
    let mut kinds: Vec<_> = groups.keys().map(|k| k.impact).collect();
    kinds.dedup();
    Ok(kinds)
}

fn missing_causes(
    incomplete: &mut Vec<String>,
    error: QueryError,
    before: &Answer,
    after: &Answer,
) {
    // Keep the exact v2 scope marker for existing readers.
    incomplete.push(BlastRadiusOut::FORWARDING_CAUSES.into());
    let branches = |answer: &Answer| {
        answer
            .checked_branch_count()
            .map_or_else(|| "count overflow".to_string(), |n| n.to_string())
    };
    incomplete.push(format!(
        "{} (branches before {}, after {})",
        error.detail,
        branches(before),
        branches(after)
    ));
}

/// Render the grouped causes of changes to the forwarding paths.
pub fn causes(
    before: &Answer,
    after: &Answer,
    arena: &Arc<SetArena>,
    limit: usize,
) -> Result<(Vec<BlastCause>, usize), QueryError> {
    let mut groups: Vec<_> = group_causes(before, after, arena)?.into_iter().collect();
    groups.sort_by(|(x, left), (y, right)| {
        (
            x.impact,
            Reverse(left.flow_count),
            &x.device,
            &x.function,
            &x.before,
            &x.after,
            &left.before_detail,
            &left.after_detail,
        )
            .cmp(&(
                y.impact,
                Reverse(right.flow_count),
                &y.device,
                &y.function,
                &y.before,
                &y.after,
                &right.before_detail,
                &right.after_detail,
            ))
    });
    let total = groups.len();
    let out = groups
        .into_iter()
        .take(limit)
        .map(|(k, v)| {
            let entry_points_total = v.entry_points.len();
            let entry_points = v.entry_points.into_iter().take(limit).collect();
            Ok(BlastCause {
                impact: k.impact,
                before: k.before,
                after: k.after,
                device: k.device,
                function: k.function,
                before_step: v.before_step,
                after_step: v.after_step,
                flood: v.flood,
                before_detail: v.before_detail,
                after_detail: v.after_detail,
                before_devices: v.before_devices,
                after_devices: v.after_devices,
                packets: crate::json::packet_json(&v.packets)?,
                flow_count: v.flow_count,
                entry_points,
                entry_points_total,
            })
        })
        .collect::<Result<_, QueryError>>()?;
    Ok((out, total))
}

/// The brief form of an answer with its step lines.
fn brief(a: &Answer) -> Result<AnswerBriefJson, QueryError> {
    crate::json::try_brief_json(a, Form::Steps)
}

/// An arena of the twin `t` with the node budget of a query.
fn arena(t: &Loaded) -> Arc<SetArena> {
    t.twin.arena(ExecOptions::default().node_budget)
}

/// The blast radius of the twin `twin` against the twin `against` for the
/// set query `input`: the packets of the query whose result differs, the
/// regressions of the stateful symmetry, the changed paths of [`path_diff`],
/// and the grouped forwarding causes of [`causes`]. Each list holds `limit`
/// rows at most.
pub fn radius(
    input: &SetInput,
    twin: &Loaded,
    against: &Loaded,
    limit: Option<usize>,
) -> Result<BlastRadiusOut, QueryError> {
    radius_on(input, twin, against, limit, None, None)
}

/// Compare the selected revisions without looking up a moving head again.
pub fn radius_on(
    input: &SetInput,
    twin: &Loaded,
    against: &Loaded,
    limit: Option<usize>,
    named: Option<(&str, &rsim_scenario::Plan)>,
    against_plan: Option<(&str, &rsim_scenario::Plan)>,
) -> Result<BlastRadiusOut, QueryError> {
    let identity = selected_identity(twin, named)?;
    let against_identity = selected_identity(against, against_plan)?;
    let limit = limit_of(limit, ROW_LIMIT, ROW_LIMIT_MAX)?;
    let before = commands::run_set(input, against)?;
    let after = commands::run_set(input, twin)?;
    let shared_arena = arena(twin);
    let (compared, changed, changed_total) =
        visible_changes(&before, &after, &shared_arena, limit)?;
    let mut incomplete = Vec::new();
    let (causes, causes_total) = match causes(&before, &after, &shared_arena, limit) {
        Ok(rows) => rows,
        Err(e) if e.code == ErrorCode::ResourceLimit => {
            missing_causes(&mut incomplete, e, &before, &after);
            (Vec::new(), 0)
        }
        Err(e) => return Err(e),
    };
    if let Some(fault) = shared_arena.fault() {
        return Err(QueryError::new(ErrorCode::Internal, fault.to_string()));
    }
    let symmetry = symmetry(&before, &after, limit, input.reply_mask());
    let paths = limited_paths(&brief(&before)?, &brief(&after)?, limit);
    incomplete.extend_from_slice(&paths.incomplete);
    incomplete.extend_from_slice(&symmetry.incomplete);
    Ok(BlastRadiusOut {
        rsim_json: VERSION,
        kind: BlastRadiusOut::KIND.into(),
        topology: input.topology.clone(),
        twin: identity,
        scenario_view: named.and_then(|(_, plan)| plan.scenario_view().cloned()),
        against: against_identity,
        against_view: against_plan.and_then(|(_, plan)| plan.scenario_view().cloned()),
        query: input.echo(),
        compared: crate::json::packet_json(&compared)?,
        changed,
        changed_total,
        symmetry,
        incomplete,
        paths,
        causes,
        causes_total,
    })
}

/// Each sweep member starts with the port of its link-down layer.
/// A group stays together only if that layer takes down every port.
pub fn link_groups(links: &BTreeMap<Port, Vec<Port>>) -> Vec<Vec<Port>> {
    let mut far: BTreeMap<&Port, BTreeSet<&Port>> = BTreeMap::new();
    for (p, ends) in links {
        for e in ends {
            far.entry(p).or_default().insert(e);
            far.entry(e).or_default().insert(p);
        }
    }
    let mut seen: BTreeSet<&Port> = BTreeSet::new();
    let mut out = Vec::new();
    for start in far.keys() {
        if seen.contains(start) {
            continue;
        }
        let mut group: BTreeSet<&Port> = BTreeSet::new();
        let mut todo = vec![*start];
        while let Some(p) = todo.pop() {
            if group.insert(p) {
                todo.extend(far[p].iter().copied());
            }
        }
        seen.extend(group.iter().copied());
        let Some(head) = group
            .iter()
            .copied()
            .min_by_key(|p| (Reverse(far[*p].len()), *p))
        else {
            continue;
        };
        let mut ports = vec![head.clone()];
        ports.extend(group.iter().filter(|p| **p != head).map(|p| (*p).clone()));
        // A link-down layer also takes down a direct peer with at most one link.
        if ports[1..]
            .iter()
            .all(|p| far[head].contains(p) && links.get(p).is_none_or(|ends| ends.len() <= 1))
        {
            out.push(ports);
        } else {
            out.extend(ports.into_iter().map(|p| vec![p]));
        }
    }
    out
}

/// The layers of the twin of a sweep: the layers of an unnamed scenario,
/// or the plan of a named scenario with its name.
#[derive(Clone, Debug, Default)]
pub struct Layers {
    pub layers: Vec<Layer>,
    pub named: Option<(String, rsim_scenario::Plan)>,
}

impl Layers {
    pub fn named_plan(&self) -> Option<(&str, &rsim_scenario::Plan)> {
        self.named
            .as_ref()
            .map(|(name, plan)| (name.as_str(), plan))
    }
}

fn selected_identity(
    twin: &Loaded,
    named: Option<(&str, &rsim_scenario::Plan)>,
) -> Result<rsim_contract::twin::TwinJson, QueryError> {
    let Some((name, plan)) = named else {
        return Ok(twin.identity.clone());
    };
    let id = plan.identity(name, &twin.identity.base);
    // The pinned snapshot serves a named plan with no active layers.
    if id != twin.identity && !(plan.layers.is_empty() && twin.identity.id == id.base) {
        return Err(QueryError::new(
            ErrorCode::Internal,
            "the selected scenario differs from the model",
        ));
    }
    Ok(id)
}

/// The links of a sweep: each link of the twin with no value, or the
/// links of the devices `devices` and of the ports `links`, each as
/// `<device>:<interface>`.
#[derive(Clone, Debug, Default)]
pub struct Selector {
    pub devices: Vec<String>,
    pub links: Vec<String>,
}

impl Selector {
    /// A named aggregate selects its own active members as well as any
    /// target represented by the aggregate port itself.
    fn select_targets(
        &self,
        groups: Vec<Vec<Port>>,
        channels: &BTreeMap<Port, String>,
        unit: SweepUnit,
    ) -> Result<Vec<Vec<Port>>, QueryError> {
        if self.devices.is_empty() && self.links.is_empty() {
            return Ok(groups);
        }
        let present: BTreeSet<_> = groups.iter().flatten().collect();
        let devices: BTreeSet<_> = present.iter().map(|p| p.0.as_str()).collect();
        for d in &self.devices {
            if !devices.contains(d.as_str()) {
                return Err(invalid(format!("{d} has no link in the twin")));
            }
        }
        let mut members = BTreeMap::<Port, Vec<&Port>>::new();
        if unit != SweepUnit::Logical && !self.links.is_empty() {
            for (port, channel) in channels {
                if present.contains(port) {
                    members
                        .entry((port.0.clone(), channel.clone()))
                        .or_default()
                        .push(port);
                }
            }
        }
        // A raw name can have several colons. Keep an ambiguity marker
        // instead of picking an arbitrary split. Quoted layers round-trip
        // through the normal parser and identify one exact pair.
        let mut spellings = BTreeMap::new();
        if self.links.iter().any(|link| !link.contains('"')) {
            for port in present.iter().copied().chain(members.keys()) {
                let key = format!("{}:{}", port.0, port.1);
                let candidate = spellings.entry(key).or_insert(Some(port));
                if *candidate != Some(port) {
                    *candidate = None;
                }
            }
        }
        let mut ports = BTreeSet::new();
        for link in &self.links {
            let missing = || invalid(format!("{link} has no link in the twin"));
            let port = if link.contains('"') {
                let Layer::State(rsim_ingest::scenario::StateOp::LinkDown { device, interface }) =
                    Layer::link_down(link).map_err(invalid)?
                else {
                    unreachable!("link_down always returns a link failure")
                };
                let pair = (device, interface);
                if !present.contains(&pair) && !members.contains_key(&pair) {
                    return Err(missing());
                }
                pair
            } else {
                if !link.contains(':') {
                    return Err(invalid(format!("link {link} is not <device>:<interface>")));
                }
                spellings
                    .get(link)
                    .ok_or_else(missing)?
                    .ok_or_else(|| {
                        invalid(format!("link {link} matches multiple ports in the twin"))
                    })?
                    .clone()
            };
            if let Some(active) = members.get(&port) {
                ports.extend(active.iter().copied().cloned());
            }
            if present.contains(&port) {
                ports.insert(port);
            }
        }
        Ok(groups
            .into_iter()
            .filter(|g| {
                g.iter()
                    .any(|p| ports.contains(p) || self.devices.contains(&p.0))
            })
            .collect())
    }
    #[cfg(test)]
    fn select(&self, groups: Vec<Vec<Port>>) -> Result<Vec<Vec<Port>>, QueryError> {
        self.select_targets(groups, &BTreeMap::new(), SweepUnit::Logical)
    }
}

#[derive(Clone, Copy, Default)]
pub struct SweepOptions {
    pub unit: SweepUnit,
    pub depth: Option<usize>,
    pub preview: bool,
}

fn targets(
    links: &BTreeMap<Port, Vec<Port>>,
    channels: &BTreeMap<Port, String>,
    cables: &BTreeMap<Port, Port>,
    unit: SweepUnit,
) -> Vec<Vec<Port>> {
    let groups = link_groups(links);
    if unit == SweepUnit::Logical {
        return groups;
    }
    let bundles: BTreeSet<_> = channels
        .iter()
        .map(|(port, channel)| (port.0.clone(), channel.clone()))
        .collect();
    let channel = |port: &Port| Some((port.0.clone(), channels.get(port)?.clone()));
    let pairs: BTreeSet<_> = cables
        .iter()
        .filter_map(|(a, b)| Some((channel(a)?, channel(b)?)))
        .collect();
    let mut physical = BTreeMap::new();
    for group in &groups {
        let bundled = group.iter().any(|port| bundles.contains(port));
        // Each spoke can lose its own leg while the hub stays up.
        if group.len() > 2 {
            for spoke in &group[1..] {
                if !pairs.contains(&(spoke.clone(), group[0].clone())) {
                    physical.insert(spoke.clone(), vec![spoke.clone(), group[0].clone()]);
                }
            }
        } else if !bundled && unit == SweepUnit::Physical {
            physical.insert(group[0].clone(), group.clone());
        }
    }
    // A configured member can fail even without a resolved far end.
    for member in channels.keys() {
        if let Some(peer) = cables
            .get(member)
            .filter(|p| cables.get(*p) == Some(member))
        {
            if member < peer {
                physical.insert(member.clone(), vec![member.clone(), peer.clone()]);
            }
        } else {
            physical
                .entry(member.clone())
                .or_insert_with(|| vec![member.clone()]);
        }
    }
    let mut out = if unit == SweepUnit::Both {
        groups
    } else {
        Vec::new()
    };
    let logical: BTreeSet<_> = out.iter().map(|g| g[0].clone()).collect();
    out.extend(
        physical
            .into_iter()
            .filter_map(|(p, group)| (!logical.contains(&p)).then_some(group)),
    );
    out
}

/// Generate combinations in port order, without building the power set.
fn combinations(n: usize, depth: usize) -> impl Iterator<Item = Vec<usize>> {
    let mut next = (depth > 0 && depth <= n).then(|| (0..depth).collect::<Vec<_>>());
    std::iter::from_fn(move || {
        let row = next.take()?;
        if let Some(i) = (0..depth).rev().find(|&i| row[i] < n - depth + i) {
            let mut following = row.clone();
            for (offset, item) in following[i..].iter_mut().enumerate() {
                *item = row[i] + 1 + offset;
            }
            next = Some(following);
        }
        Some(row)
    })
}

fn combination_count(n: usize, depth: usize) -> Result<usize, QueryError> {
    if depth == 0 || (depth > n && !(depth == 1 && n == 0)) {
        return Err(invalid(format!(
            "cannot select {depth} simultaneous failures from {n} targets"
        )));
    }
    if n == 0 {
        return Ok(0);
    }
    let mut count = 1u128;
    for i in 0..depth.min(n - depth) {
        count = count * (n - i) as u128 / (i + 1) as u128;
        if count > usize::MAX as u128 {
            return Err(invalid(
                "the sweep has too many combinations to count".into(),
            ));
        }
    }
    Ok(count as usize)
}

/// The sweep of the link failures of the twin `twin` for the set query
/// `input`: for each selected link of the twin, the blast radius of the
/// twin with a link-down layer on the link against `twin`. `twin` has the
/// layers `layers` on the snapshot twin `base` of the data folder `data`,
/// and each member builds on `base`. A member whose layer is refused or
/// whose twin does not build has the result `refused`. The sweep holds
/// `members` members at most, and each list of a member `limit` rows.
#[allow(clippy::too_many_arguments)]
pub fn sweep(
    input: &SetInput,
    twin: &Loaded,
    base: &Loaded,
    data: &str,
    layers: &Layers,
    select: &Selector,
    members: Option<usize>,
    limit: Option<usize>,
) -> Result<SweepOut, QueryError> {
    sweep_with_cap(
        input,
        twin,
        base,
        data,
        layers,
        select,
        members,
        limit,
        MEMBER_LIMIT,
        MEMBER_LIMIT_MAX,
        SweepOptions::default(),
    )
}

fn member_result(
    total: usize,
    count_changed: bool,
    paths: &DiffCounts,
    symmetry: &SymmetryDiff,
    incomplete: &[String],
) -> &'static str {
    if total != 0
        || count_changed
        || *paths != DiffCounts::default()
        || symmetry.regressions_total != 0
    {
        "changed"
    } else if !incomplete.is_empty() || symmetry.before == "unknown" || symmetry.after == "unknown"
    {
        "unknown"
    } else {
        "same"
    }
}

/// [`sweep`] with caller-specified default and maximum member counts.
#[allow(clippy::too_many_arguments)]
pub fn sweep_with_cap(
    input: &SetInput,
    twin: &Loaded,
    base: &Loaded,
    _data: &str,
    layers: &Layers,
    select: &Selector,
    members: Option<usize>,
    limit: Option<usize>,
    default_members: usize,
    max_members: usize,
    options: SweepOptions,
) -> Result<SweepOut, QueryError> {
    let members = limit_of(members, default_members, max_members)?;
    let limit = limit_of(limit, ROW_LIMIT, ROW_LIMIT_MAX)?;
    let groups = targets(
        &twin.links,
        &twin.channels,
        &twin.member_links,
        options.unit,
    );
    let identity = selected_identity(twin, layers.named_plan())?;
    let mut out = SweepOut::new(&input.topology, identity, input.echo());
    out.scenario_view = layers
        .named_plan()
        .and_then(|(_, plan)| plan.scenario_view().cloned());
    out.links_total = groups.len();
    let groups = select.select_targets(groups, &twin.channels, options.unit)?;
    let depth = options.depth.unwrap_or(1);
    let count = combination_count(groups.len(), depth)?;
    let named = layers
        .named
        .as_ref()
        .map(|(name, p)| p.sweep(depth).map(|plan| (name, plan)))
        .transpose()?;
    if options.preview {
        out.combinations = Some(count);
        return Ok(out);
    }
    if count > members {
        let noun = if depth == 1 { "links" } else { "combinations" };
        return Err(invalid(format!(
            "the sweep has {count} {noun}, and the limit is {members}"
        )));
    }
    let answer = commands::run_set(input, twin)?;
    let lines = brief(&answer)?;
    let (prefix, labels) = match &layers.named {
        Some((_, plan)) => (&plan.layers, Some(plan.labels.as_slice())),
        None => (&layers.layers, None),
    };
    let held;
    let sweep = if count > 1
        && prefix.iter().any(|layer| matches!(layer, Layer::Source(_)))
        && let Some(source) = base
            .source
            .as_ref()
            .filter(|_| base.identity.layers.is_empty())
    {
        held = crate::model::prepared_base(base)?;
        Some(ScenarioSweep::new(
            &held,
            &base.twin,
            &source.store,
            &source.snapshot,
            prefix,
            labels,
        ))
    } else {
        None
    };
    for selection in combinations(groups.len(), depth) {
        rsim_core::work::tick();
        let group = &groups[selection[0]];
        let (device, interface) = group[0].clone();
        let failures: Vec<Layer> = selection
            .iter()
            .map(|&i| {
                let (device, interface) = &groups[i][0];
                Layer::link_down_on(device.clone(), interface.clone())
            })
            .collect();
        let mut row = SweepMember {
            layer: failures[0].text(),
            layers: if depth > 1 {
                failures.iter().map(Layer::text).collect()
            } else {
                Vec::new()
            },
            device,
            interface,
            far: group[1..].iter().map(|(d, i)| format!("{d}:{i}")).collect(),
            result: "refused".into(),
            forwarding: Vec::new(),
            incomplete: Vec::new(),
            detail: None,
            changed: Vec::new(),
            changed_total: 0,
            paths: Default::default(),
            symmetry: None,
        };
        // An invalid plan prevents execution of the request. A valid plan
        // can still have an individual member refused by the model.
        let member = match &named {
            Some((name, plan)) => {
                let member = plan.member(failures)?;
                crate::model::load_member(
                    base,
                    &member.layers,
                    Some((name, &member)),
                    sweep.as_ref(),
                )
            }
            None => {
                let mut member = layers.layers.clone();
                member.extend(failures);
                crate::model::load_member(base, &member, None, sweep.as_ref())
            }
        };
        let run = member.and_then(|member| {
            let after = commands::run_set(input, &member)?;
            let (_, changed, total) = visible_changes(&answer, &after, &arena(&member), limit)?;
            let mut paths = limited_paths(&lines, &brief(&after)?, 0);
            match forwarding_kinds(&answer, &after, &member) {
                Ok(changes) => row.forwarding = changes,
                Err(e) if e.code == ErrorCode::ResourceLimit => {
                    missing_causes(&mut paths.incomplete, e, &answer, &after);
                }
                Err(e) => return Err(e),
            }
            let count_changed = answer.checked_branch_count() != after.checked_branch_count();
            Ok((
                changed,
                total,
                paths,
                symmetry(&answer, &after, limit, input.reply_mask()),
                count_changed,
            ))
        });
        match run {
            Ok((changed, total, paths, symmetry, count_changed)) => {
                row.incomplete = paths.incomplete;
                row.incomplete.extend_from_slice(&symmetry.incomplete);
                for &i in &selection {
                    if let [(d, p)] = groups[i].as_slice()
                        && twin.channels.contains_key(&groups[i][0])
                    {
                        row.incomplete.push(format!(
                            "{d}:{p} has no proven far member. Only the local port was failed."
                        ));
                    }
                }
                row.result = member_result(
                    total,
                    count_changed || !row.forwarding.is_empty(),
                    &paths.counts,
                    &symmetry,
                    &row.incomplete,
                )
                .into();
                (row.changed, row.changed_total, row.paths) = (changed, total, paths.counts);
                row.symmetry = Some(symmetry);
            }
            Err(e) => {
                if matches!(
                    e.code,
                    ErrorCode::Internal | ErrorCode::ContractViolation | ErrorCode::Store
                ) {
                    return Err(e);
                }
                row.detail = Some(format!("{}: {}", e.code.as_str(), e.detail));
            }
        }
        out.members.push(row);
    }
    out.completion = Some(completion(count, &out.members)?);
    Ok(out)
}

fn completion(count: usize, members: &[SweepMember]) -> Result<SweepCompletion, QueryError> {
    let mut keys = BTreeSet::new();
    let mut incomplete = 0;
    let mut refused = 0;
    for row in members {
        let key = if row.layers.is_empty() {
            std::slice::from_ref(&row.layer)
        } else {
            row.layers.as_slice()
        };
        if !keys.insert(key) {
            return Err(QueryError::new(
                ErrorCode::Internal,
                "duplicate member in the sweep",
            ));
        }
        let failed = row.result == "refused";
        if failed != row.detail.is_some() || failed == row.symmetry.is_some() {
            return Err(QueryError::new(
                ErrorCode::Internal,
                "missing comparison or refusal in sweep member",
            ));
        }
        refused += usize::from(failed);
        incomplete += usize::from(failed || !row.incomplete.is_empty());
    }
    if members.len() != count {
        return Err(QueryError::new(
            ErrorCode::Internal,
            "sweep member count differs from the plan",
        ));
    }
    Ok(SweepCompletion {
        requested: count,
        completed: count - incomplete,
        incomplete,
        refused,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweep_completion_accounts_for_refusals_partial_changes_and_unknowns_once() {
        let row = |port: &str, result: &str| {
            let failed = result == "refused";
            let state = if result == "unknown" {
                "unknown"
            } else {
                "symmetric"
            };
            SweepMember {
                layer: format!("link-down r1:{port}"),
                layers: Vec::new(),
                device: "r1".into(),
                interface: port.into(),
                far: Vec::new(),
                result: result.into(),
                detail: failed.then(|| "no such port".into()),
                forwarding: Vec::new(),
                changed: Vec::new(),
                changed_total: usize::from(result == "changed"),
                paths: Default::default(),
                symmetry: (!failed).then(|| SymmetryDiff {
                    before: state.into(),
                    after: state.into(),
                    regressions: Vec::new(),
                    regressions_total: 0,
                    incomplete: Vec::new(),
                }),
                incomplete: Vec::new(),
            }
        };
        let mut rows = [
            row("e1", "same"),
            row("e2", "changed"),
            row("e3", "unknown"),
            row("e4", "refused"),
        ];
        rows[1].incomplete.push("reply paths".into());
        assert_eq!(
            completion(4, &rows).unwrap(),
            SweepCompletion {
                requested: 4,
                completed: 2,
                incomplete: 2,
                refused: 1
            }
        );
        assert_eq!(
            completion(4, &rows[..3]).unwrap_err().code,
            ErrorCode::Internal
        );
        rows[3].detail = None;
        assert_eq!(completion(4, &rows).unwrap_err().code, ErrorCode::Internal);
        rows[3] = rows[0].clone();
        assert_eq!(completion(4, &rows).unwrap_err().code, ErrorCode::Internal);
    }

    #[test]
    fn aligned_and_crossed_results_match_every_packet_even_when_rows_are_hidden() {
        use rsim_core::{Reason, ReasonCode, Verdict};
        use rsim_engine::{Executor, Query, Summary};
        let twin = rsim_topologies::fan_stages(0, 2).build().unwrap();
        let arena = twin.arena(None);
        let path = |port| {
            let packet = rsim_topologies::tcp("192.0.2.1", port, "198.51.100.1", 80);
            Executor::new(&twin)
                .run(&Query::path(&twin, &packet).with_ingress("r1", "eth0"))
                .unwrap()
        };
        let seed = path(40000);
        let packets: Vec<_> = (40000..40064)
            .map(|p| path(p).input.copy_to(&arena))
            .collect();
        let answer = |keys: &[usize]| {
            let mut answer = seed.clone();
            answer.input = packets.iter().fold(packets[0].empty(), |s, p| s.union(p));
            answer.summary = packets
                .iter()
                .zip(keys)
                .map(|(p, key)| {
                    let mut part = seed.summary[0].clone();
                    part.packets = p.clone();
                    part.summary = Summary::Same(Verdict::Unknown(Reason::new(
                        ReasonCode::MatchUnknown,
                        format!("unread object {key}"),
                    )));
                    part
                })
                .collect();
            answer
        };
        let rows: Vec<_> = (0..64).map(|n| n / 8).collect();
        let before = answer(&rows);
        for (columns, expected) in [
            (rows.clone(), 0),
            (rows.iter().map(|n| n + 8).collect(), 8),
            ((0..64).map(|n| n % 8).collect(), 56),
            ((0..64).map(|n| 8 + n % 8).collect(), 64),
            (
                (0..64)
                    .map(|n| if n < 32 { n / 8 } else { 8 + n % 4 })
                    .collect(),
                16,
            ),
        ] {
            let after = answer(&columns);
            let (all, delta) = changes(&before, &after, &arena).unwrap();
            assert_eq!(all, before.input);
            assert_eq!(delta.len(), expected);
            let (visible, total) = changes_json(&delta, 0).unwrap();
            assert!(visible.is_empty());
            assert_eq!(total, expected);
            for (i, p) in packets.iter().enumerate() {
                let matches: Vec<_> = delta
                    .iter()
                    .filter(|d| !p.intersect(&d.packets).is_empty())
                    .collect();
                assert_eq!(matches.len(), usize::from(rows[i] != columns[i]));
                if let Some(change) = matches.first() {
                    assert_eq!(
                        crate::diff::plain(change.before.as_ref().unwrap()),
                        crate::diff::plain(&SummaryResultJson::new(&before.summary[i].summary))
                    );
                    assert_eq!(
                        crate::diff::plain(change.after.as_ref().unwrap()),
                        crate::diff::plain(&SummaryResultJson::new(&after.summary[i].summary))
                    );
                }
            }
        }
    }

    #[test]
    fn host_regions_and_mixed_groups_match_exhaustive_intersections_in_order() {
        use rsim_core::{Reason, ReasonCode, Verdict};
        use rsim_engine::{Executor, Part, Query, Summary};
        let twin = rsim_topologies::fan_stages(0, 2).build().unwrap();
        let arena = twin.arena(None);
        let packet =
            |i, port| rsim_topologies::udp(&format!("192.0.2.{i}"), port, "198.51.100.1", 53);
        let q = Query::path(&twin, &packet(1, 40000)).with_ingress("r1", "eth0");
        let mut b = Executor::new(&twin).run(&q).unwrap();
        b.input = b.input.copy_to(&arena).empty();
        b.summary.clear();
        let mut a = b.clone();
        let part = |packets, detail| Part {
            packets,
            summary: Summary::Same(Verdict::Unknown(Reason::new(
                ReasonCode::MatchUnknown,
                detail,
            ))),
        };
        let mut mixed = b.input.empty();
        for i in 1..=16 {
            let first = PacketSet::single(&arena, &packet(i, 40000));
            let second = PacketSet::single(&arena, &packet(i, 40001));
            let both = first.union(&second);
            b.input = b.input.union(&both);
            b.summary.push(part(both, format!("before-{i}")));
            a.summary.push(part(first, format!("after-{i}")));
            mixed = mixed.union(&second);
        }
        a.input = b.input.clone();
        a.summary.insert(4, part(mixed, "many hosts".to_string()));
        let mut expected = Vec::new();
        for left in &b.summary {
            for right in &a.summary {
                let set = left.packets.intersect(&right.packets);
                if !set.is_empty() {
                    expected.push((
                        set,
                        crate::diff::plain(&SummaryResultJson::new(&left.summary)),
                        crate::diff::plain(&SummaryResultJson::new(&right.summary)),
                    ));
                }
            }
        }
        assert_eq!(expected.len(), 32);
        for dst in [twin.arena(None), arena.clone()] {
            let (all, delta) = changes(&b, &a, &dst).unwrap();
            assert_eq!(all.copy_to(&arena), b.input);
            assert_eq!(delta.len(), expected.len());
            for (change, (packets, before, after)) in delta.iter().zip(&expected) {
                assert_eq!(&change.packets.copy_to(&arena), packets);
                assert_eq!(&crate::diff::plain(change.before.as_ref().unwrap()), before);
                assert_eq!(&crate::diff::plain(change.after.as_ref().unwrap()), after);
            }
            for limit in [0, 1, 16, 32, 33] {
                let (shown, total) = changes_json(&delta, limit).unwrap();
                assert_eq!(shown.len(), limit.min(32));
                assert_eq!(total, 32);
            }
            assert_eq!(dst.fault(), None);
        }
    }

    #[test]
    fn equal_unknown_verdicts_distinguish_reasons_from_evidence() {
        use rsim_core::{Outcome, Reason, ReasonCode, SourceSpan, Verdict};

        let twin = rsim_topologies::fan_stages(0, 2).build().unwrap();
        let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
        let q = rsim_engine::Query::path(&twin, &h)
            .with_ingress("r1", "eth0")
            .without_reply();
        let answer = rsim_engine::Executor::new(&twin).run(&q).unwrap();
        let variant = |detail, line| {
            let mut answer = answer.clone();
            let rsim_engine::RunBody::Walked(nodes) = &mut answer.runs[0].body else {
                panic!()
            };
            let edge = &mut nodes[0].edges[0];
            edge.step.provenance = vec![SourceSpan::line("r1.cfg", line)];
            edge.step.outcome = Outcome::Unknown;
            edge.step.reason = Reason::new(ReasonCode::MatchUnknown, detail);
            edge.end.as_mut().unwrap().verdict = Verdict::Unknown(edge.step.reason.clone());
            answer
        };
        let base = variant("missing group OFFICE", 10);
        let arena = twin.arena(None);
        for (next, expected) in [
            (
                variant("missing group SALES", 10),
                ImpactKind::ReasonChanged,
            ),
            (
                variant("missing group OFFICE", 20),
                ImpactKind::EvidenceChanged,
            ),
        ] {
            for (b, a) in [(&base, &next), (&next, &base)] {
                let (hidden, hidden_count) = causes(b, a, &arena, 0).unwrap();
                assert!(hidden.is_empty());
                let (causes, count) = causes(b, a, &arena, 1).unwrap();
                assert_eq!(count, 1);
                assert_eq!(hidden_count, count);
                assert_eq!(causes[0].impact, expected);
            }
        }
        assert_eq!(causes(&base, &base, &arena, 1).unwrap().1, 0);
    }

    #[test]
    fn collapsed_flood_keeps_the_winning_verdict_reason_code() {
        let before_twin = l2_l3_site(true, true);
        let after_twin = l2_l3_site(false, false);
        let (before, after) = (run_site(&before_twin), run_site(&after_twin));
        let (list, total) = causes(&before, &after, &after_twin.arena(None), 50).unwrap();
        assert_eq!(total, 1);
        assert_eq!(list[0].flood.as_ref().unwrap().ports, 5);
        assert_eq!(list[0].after_step.as_ref().unwrap().reason.code, "no_link");
    }

    #[test]
    fn a_cut_cannot_hide_a_difference_or_establish_equality() {
        let twin = rsim_topologies::fan_stages(0, 2).build().unwrap();
        let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
        let q = rsim_engine::Query::path(&twin, &h)
            .with_ingress("r1", "eth0")
            .without_reply();
        let mut a = rsim_engine::Executor::new(&twin).run(&q).unwrap();
        let run = a.runs[0].clone();
        for n in [1023, 1024, 1025] {
            a.runs.resize(n, run.clone());
            let mut other = a.clone();
            let rsim_engine::RunBody::Walked(nodes) = &mut other.runs[n - 1].body else {
                panic!()
            };
            nodes[0].edges[0].step.reason.detail = "changed".into();
            let mut paths = path_diff(&brief(&a).unwrap(), &brief(&other).unwrap());
            let symmetry = SymmetryDiff {
                before: "symmetric".into(),
                after: "symmetric".into(),
                regressions: Vec::new(),
                regressions_total: 0,
                incomplete: Vec::new(),
            };
            let state = |changes, paths: &PathDiff| {
                member_result(changes, false, &paths.counts, &symmetry, &paths.incomplete)
            };
            paths.paths.clear();
            assert_eq!(
                state(0, &paths),
                if n > 1024 { "unknown" } else { "changed" }
            );
            assert_eq!(state(1, &paths), "changed");
            let lines = brief(&a).unwrap();
            let same = path_diff(&lines, &lines);
            assert_eq!(state(0, &same), if n > 1024 { "unknown" } else { "same" });
        }
    }

    #[test]
    fn a_completed_dns_reply_is_symmetric_and_omitting_it_is_incomplete() {
        let twin = rsim_topologies::mini_enterprise(Default::default())
            .build()
            .unwrap();
        let h = rsim_topologies::udp("172.31.10.20", 65432, "10.20.0.53", 53);
        let run = |q| rsim_engine::Executor::new(&twin).run(&q).unwrap();
        let complete = run(rsim_engine::Query::path(&twin, &h));
        let omitted = run(rsim_engine::Query::path(&twin, &h).without_reply());
        let both = symmetry(&complete, &complete, 1, None);
        assert!(both.incomplete.is_empty());
        assert_eq!(both.before, "symmetric");
        assert_eq!(both.after, "symmetric");
        let one = symmetry(&complete, &omitted, 1, None);
        assert_eq!(one.incomplete, ["after symmetry"]);
        assert_eq!(one.before, "symmetric");
        let rows = crate::claims::symmetry(&omitted);
        assert_eq!(rows[0].reason, "reply_not_run");
        assert_eq!(
            crate::claims::symmetry_detail(&omitted, &rows),
            "the query has no reply"
        );
        assert_eq!(one.after, "unknown");
    }

    #[test]
    fn cause_branch_and_pair_limits_allow_the_boundary() {
        let t = rsim_topologies::fan_stages(0, 2).build().unwrap();
        let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
        let q = rsim_engine::Query::path(&t, &h)
            .with_ingress("r1", "eth0")
            .without_reply();
        let one = rsim_engine::Executor::new(&t).run(&q).unwrap();
        // Each run contributes one branch and one logical flow. No flood
        // partition work or additional steps can exhaust the work budget.
        let repeated = |n| {
            let mut answer = one.clone();
            answer.runs.resize(n, one.runs[0].clone());
            // Distinct entry points isolate the global pair bound from
            // the subsequent per-interface intersection work.
            for (index, run) in answer.runs.iter_mut().enumerate() {
                let rsim_engine::Ingress::Found { interface, .. } = &mut run.ingress else {
                    panic!()
                };
                *interface = rsim_core::InterfaceId::new(format!("eth{index}"));
            }
            answer
        };
        for (before, after, count) in [
            (4095, 1, 1),
            (4096, 1, 1),
            (1, 4096, 1),
            (1024, 1023, 1),
            (1024, 1024, 0),
        ] {
            let arena = t.arena(None);
            let (rows, total) = causes(&repeated(before), &repeated(after), &arena, 0).unwrap();
            assert!(rows.is_empty());
            assert_eq!(total, count, "{before} before, {after} after");
            assert_eq!(arena.fault(), None);
        }
        for (before, after, which) in [
            (4097, 1, "4096"),
            (1, 4097, "4096"),
            (1024, 1025, "1048576"),
        ] {
            let e = causes(&repeated(before), &repeated(after), &t.arena(None), 0).unwrap_err();
            assert_eq!(e.code, ErrorCode::ResourceLimit);
            assert!(e.detail.contains(which), "{e:?}");
        }
    }

    #[test]
    fn unavailable_causes_keep_the_reason_and_the_completed_results() {
        let mut candidate = commands::load("edge-dnat").unwrap();
        candidate.identity = rsim_contract::twin::TwinJson::builtin("fan").unwrap();
        candidate.twin = rsim_topologies::fan_stages(13, 2).build().unwrap();
        let mut base = commands::load("mini-enterprise").unwrap();
        base.identity = rsim_contract::twin::TwinJson::builtin("blocked").unwrap();
        let d = rsim_topologies::Dev::new("r1", rsim_topologies::generic_router());
        let mut blocked = rsim_engine::TwinBuilder::new();
        blocked.add(d.ingress("eth0", "vrf", 1));
        blocked.add(d.vrf(&[("eth0", "default")], "route", 2));
        blocked.add(d.routes(
            "default",
            &[("198.51.100.0/24", rsim_functions::RouteKind::Null, &[])],
            3,
        ));
        base.twin = blocked.build().unwrap();
        let query = json!({
            "topology": "fan", "ingress": "r1/eth0", "source.ip": "192.0.2.1",
            "destination.ip": "198.51.100.1", "network.transport": "tcp",
            "source.port": "40000", "destination.port": "80", "reply": false
        });
        let input = crate::args::set_query(query.as_object().unwrap(), &[]).unwrap();
        let raw = commands::run_set(&input, &candidate).unwrap();
        assert_eq!(raw.branch_count(), 8192);
        let out = radius(&input, &candidate, &base, None).unwrap();
        assert_eq!(out.changed_total, 1);
        assert_eq!(out.changed.len(), 1);
        assert!(out.causes.is_empty());
        assert_eq!(out.causes_total, 0);
        assert_eq!(out.incomplete[0], "forwarding causes");
        let mut saved: BlastRadiusOut =
            serde_json::from_value(serde_json::to_value(&out).unwrap()).unwrap();
        assert_eq!(saved.cause_count(), None);
        saved.incomplete = vec!["forwarding causes".into()];
        assert_eq!(saved.cause_count(), None);
        saved.incomplete = vec!["after paths".into()];
        assert_eq!(saved.cause_count(), Some(0));
        let text = crate::text::blast_radius(&out);
        assert!(text.contains("Cause count unavailable"), "{text}");
        assert!(text.contains("4096") && text.contains("8192"));
        assert!(text.contains("changed results 1"));
        assert!(!text.contains("causes 0"));
        let both = radius(&input, &candidate, &candidate, Some(0)).unwrap();
        assert_eq!(both.changed_total, 0);
        assert!(crate::text::blast_radius(&both).contains("Cause count unavailable"));
        let complete = radius(&input, &base, &base, None).unwrap();
        assert!(crate::text::blast_radius(&complete).contains("causes 0"));
    }

    #[test]
    fn causes_stop_before_expanding_a_shared_tail() {
        let twin = rsim_topologies::fan_stages(25, 2).build().unwrap();
        let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
        let q = rsim_engine::Query::path(&twin, &h).with_ingress("r1", "eth0");
        let answer = rsim_engine::Executor::new(&twin).run(&q).unwrap();
        let arena = twin.arena(None);
        assert_eq!(
            causes(&answer, &answer, &arena, 0).unwrap_err().detail,
            CAUSE_LIMIT
        );
        assert_eq!(arena.local_nodes(), 0);
        let comparison = symmetry(&answer, &answer, 0, None);
        assert_eq!(comparison.incomplete, ["before symmetry", "after symmetry"]);
        assert_eq!(
            member_result(
                0,
                false,
                &DiffCounts::default(),
                &comparison,
                &comparison.incomplete
            ),
            "unknown"
        );
    }

    #[test]
    fn the_winning_copy_is_selected_for_each_original() {
        use rsim_core::{AddrField, FloodCopy, Outcome, Reason, ReasonCode, Verdict};
        let twin = rsim_topologies::fan_stages(0, 2).build().unwrap();
        let header = |ip| rsim_topologies::tcp(ip, 40000, "198.51.100.1", 80);
        let arena = twin.arena(None);
        let a = PacketSet::single(&arena, &header("192.0.2.1"));
        let b = PacketSet::single(&arena, &header("192.0.2.2"));
        let input = a.union(&b);
        let q = rsim_engine::Query::set(input.clone())
            .with_ingress("r1", "eth0")
            .without_reply();
        let answer = rsim_engine::Executor::new(&twin).run(&q).unwrap();
        let variant = |unknown| {
            let mut answer = answer.clone();
            let rsim_engine::RunBody::Walked(nodes) = &mut answer.runs[0].body else {
                panic!()
            };
            let template = nodes[0].edges[0].clone();
            let copy = |index, packets: &PacketSet, code| {
                let mut edge = template.clone();
                edge.step.output = packets.copy_to(template.step.output.arena());
                edge.step.flood_copy = Some(FloodCopy {
                    flood: template.step.function.clone(),
                    key: "lan".into(),
                    count: 2,
                    port: format!("eth{index}").into(),
                    index,
                });
                edge.step.reason = Reason::new(code, "policy");
                if code != ReasonCode::Delivered {
                    let denied = code == ReasonCode::Denied;
                    edge.step.outcome = if denied {
                        Outcome::Drop
                    } else {
                        Outcome::Unknown
                    };
                    let r = edge.step.reason.clone();
                    edge.end.as_mut().unwrap().verdict = if denied {
                        Verdict::Drop(r)
                    } else {
                        Verdict::Unknown(r)
                    };
                }
                edge
            };
            nodes[0].edges = vec![
                copy(0, &a, ReasonCode::Delivered),
                copy(0, &b, ReasonCode::Denied),
                copy(1, &a, ReasonCode::Denied),
                copy(
                    1,
                    &b,
                    if unknown {
                        ReasonCode::UnhandledStanza
                    } else {
                        ReasonCode::Denied
                    },
                ),
            ];
            answer.summary = rsim_engine::answer::aggregate(nodes).unwrap();
            answer
        };
        let (before, after) = (variant(false), variant(true));
        let (_, changed) = changes(&before, &after, &arena).unwrap();
        assert_eq!(changed.len(), 1);
        assert_eq!(
            changed[0].packets.single_address(AddrField::Src),
            Some("192.0.2.2".parse().unwrap())
        );
        let (rows, total) = causes(&before, &after, &arena, 10).unwrap();
        assert_eq!(total, 1);
        assert_eq!((&*rows[0].before, &*rows[0].after), ("drop", "unknown"));
        assert_eq!(
            json!(rows[0].packets),
            json!(crate::json::packet_json(&b).unwrap())
        );
    }

    fn port(d: &str, i: &str) -> Port {
        (d.to_string(), i.to_string())
    }

    #[test]
    fn external_selectors_reject_an_ambiguous_spelling() {
        let left = vec![port("edge:a", "eth:1")];
        let right = vec![port("edge", "a:eth:1")];
        let selector = Selector {
            links: vec!["edge:a:eth:1".into()],
            devices: Vec::new(),
        };
        assert_eq!(
            selector
                .select(vec![left.clone(), vec![port("other", "eth:1")]])
                .unwrap(),
            std::slice::from_ref(&left)
        );
        assert!(
            selector
                .select(vec![left, right])
                .unwrap_err()
                .detail
                .contains("multiple ports")
        );
    }

    #[test]
    fn typed_failures_preserve_device_and_interface_separators() {
        for (device, port) in [("edge:blue", "xe:0,1"), ("AP East", "port 1")] {
            let layer = Layer::link_down_on(device.into(), port.into());
            let text = layer.text();
            let select = Selector {
                devices: Vec::new(),
                links: vec![text.strip_prefix("link-down ").unwrap().into()],
            };
            let wanted = vec![(device.to_string(), port.to_string())];
            let control = vec![("unrelated".to_owned(), port.to_string())];
            assert_eq!(
                select.select(vec![control, wanted.clone()]).unwrap(),
                [wanted]
            );
            assert_eq!(Layer::parse(&text).unwrap(), layer);
            assert_eq!(
                Layer::link_down(text.strip_prefix("link-down ").unwrap()).unwrap(),
                layer
            );
        }
    }

    #[test]
    fn simultaneous_failures_are_distinct_and_counted_before_building() {
        assert_eq!(
            combinations(3, 2).collect::<Vec<_>>(),
            vec![vec![0, 1], vec![0, 2], vec![1, 2]]
        );
        assert_eq!(combination_count(80, 2).unwrap(), 3160);
        assert!(combination_count(2, 0).is_err());
        assert!(combination_count(2, 3).is_err());
        assert!(combination_count(1000, 500).is_err());
    }

    #[test]
    fn physical_sweeps_cover_members_and_individual_legs() {
        let a = port("a", "po1");
        let b = port("b", "po1");
        let c = port("c", "po1");
        let links = BTreeMap::from([(a.clone(), vec![b.clone(), c.clone()])]);
        let members = BTreeMap::from([
            (port("a", "e1"), "po1".to_string()),
            (port("a", "e2"), "po1".to_string()),
        ]);
        let physical = targets(&links, &members, &BTreeMap::new(), SweepUnit::Physical);
        assert_eq!(physical.len(), 4);
        assert!(physical.contains(&vec![b, a.clone()]));
        assert!(physical.contains(&vec![c, a]));
        assert!(physical.contains(&vec![port("a", "e2")]));
        assert_eq!(
            targets(&links, &members, &BTreeMap::new(), SweepUnit::Both).len(),
            5
        );
    }

    #[test]
    fn a_port_channel_selector_includes_only_its_own_active_members() {
        let links = BTreeMap::from([(port("a", "po1"), vec![port("b", "po1")])]);
        let members = BTreeMap::from([
            (port("a", "e1"), "po1".to_string()),
            (port("a", "e2"), "po1".to_string()),
            (port("b", "e1"), "po1".to_string()),
            (port("a", "e3"), "po2".to_string()),
        ]);
        let selector = Selector {
            links: vec!["a:po1".into()],
            ..Default::default()
        };
        let selected = |unit| {
            selector
                .select_targets(
                    targets(&links, &members, &BTreeMap::new(), unit),
                    &members,
                    unit,
                )
                .unwrap()
        };
        assert_eq!(
            selected(SweepUnit::Physical),
            vec![vec![port("a", "e1")], vec![port("a", "e2")]]
        );
        assert_eq!(selected(SweepUnit::Logical), link_groups(&links));
        assert_eq!(selected(SweepUnit::Both).len(), 3);
    }

    #[test]
    fn a_physical_sweep_counts_a_proven_cable_once_from_either_end() {
        let links = BTreeMap::from([(port("a", "po1"), vec![port("b", "po2")])]);
        let members = BTreeMap::from([
            (port("a", "e1"), "po1".to_string()),
            (port("b", "e2"), "po2".to_string()),
            (port("a", "e3"), "po1".to_string()),
        ]);
        let cables = BTreeMap::from([
            (port("a", "e1"), port("b", "e2")),
            (port("b", "e2"), port("a", "e1")),
        ]);
        let targets_for = |unit| targets(&links, &members, &cables, unit);
        let physical = targets_for(SweepUnit::Physical);
        let cable = vec![port("a", "e1"), port("b", "e2")];
        assert_eq!(physical, [cable.clone(), vec![port("a", "e3")]]);
        for selector in ["a:e1", "b:e2", "b:po2"] {
            let select = Selector {
                links: vec![selector.into()],
                ..Default::default()
            };
            let rows = select
                .select_targets(physical.clone(), &members, SweepUnit::Physical)
                .unwrap();
            assert_eq!(rows, std::slice::from_ref(&cable));
            assert_eq!(combination_count(rows.len(), 1).unwrap(), 1);
        }
        assert_eq!(targets_for(SweepUnit::Both).len(), 3);
        assert_eq!(targets_for(SweepUnit::Logical).len(), 1);
    }

    #[test]
    fn double_sided_vpc_sweeps_count_channels_cables_and_unpaired_members() {
        let mut links = BTreeMap::new();
        let mut members = BTreeMap::new();
        let mut cables = BTreeMap::new();
        for (i, a) in ["a1", "a2"].into_iter().enumerate() {
            for (j, b) in ["b1", "b2"].into_iter().enumerate() {
                let left = port(a, "po20");
                let right = port(b, "po20");
                links
                    .entry(left.clone())
                    .or_insert_with(Vec::new)
                    .push(right.clone());
                links.entry(right).or_insert_with(Vec::new).push(left);
                let from = port(a, &format!("e{j}"));
                let to = port(b, &format!("e{i}"));
                members.insert(from.clone(), "po20".to_string());
                members.insert(to.clone(), "po20".to_string());
                cables.insert(from.clone(), to.clone());
                cables.insert(to, from);
            }
        }
        let logical = ["a1", "a2", "b1", "b2"]
            .map(|d| vec![port(d, "po20")])
            .to_vec();
        let endpoints = [
            vec![port("a1", "e0"), port("b1", "e0")],
            vec![port("a1", "e1"), port("b2", "e0")],
            vec![port("a2", "e0"), port("b1", "e1")],
            vec![port("a2", "e1"), port("b2", "e1")],
        ];
        let check = |label: &str, pairs: &BTreeMap<_, _>, physical: Vec<Vec<Port>>| {
            assert_eq!(
                targets(&links, &members, pairs, SweepUnit::Logical),
                logical,
                "{label}"
            );
            assert_eq!(
                targets(&links, &members, pairs, SweepUnit::Physical),
                physical,
                "{label}"
            );
            assert_eq!(
                targets(&links, &members, pairs, SweepUnit::Both),
                [logical.clone(), physical].concat(),
                "{label}"
            );
        };
        check("full", &cables, endpoints.to_vec());
        cables.remove(&port("a1", "e0"));
        cables.remove(&port("b1", "e0"));
        let mut partial = endpoints.to_vec();
        partial[0].truncate(1);
        partial.push(vec![port("b1", "e0")]);
        check("partial", &cables, partial);
        let singles = ["a1", "a2", "b1", "b2"]
            .into_iter()
            .flat_map(|d| ["e0", "e1"].map(|e| vec![port(d, e)]))
            .collect();
        check("unpaired", &BTreeMap::new(), singles);
    }

    #[test]
    fn a_link_group_starts_with_the_port_with_the_most_far_ends() {
        let links = BTreeMap::from([
            (port("a", "e1"), vec![port("b", "e1")]),
            (port("b", "e1"), vec![port("a", "e1")]),
            // The port h:e0 has 2 far ends, and c:e0 has no entry of its own.
            (port("h", "e0"), vec![port("c", "e0"), port("d", "e0")]),
            (port("d", "e0"), vec![port("h", "e0")]),
        ]);
        assert_eq!(
            link_groups(&links),
            vec![
                vec![port("a", "e1"), port("b", "e1")],
                vec![port("h", "e0"), port("c", "e0"), port("d", "e0")],
            ]
        );
    }

    #[test]
    fn a_shared_link_has_a_failure_for_each_port() {
        let left = [port("l1", "po10"), port("l2", "po10")];
        let right = [port("s1", "po20"), port("s2", "po20")];
        let links = left
            .iter()
            .map(|p| (p.clone(), right.to_vec()))
            .chain(right.iter().map(|p| (p.clone(), left.to_vec())))
            .collect();
        let groups = link_groups(&links);
        assert_eq!(
            groups,
            left.into_iter()
                .chain(right)
                .map(|p| vec![p])
                .collect::<Vec<_>>()
        );
        let selector = Selector {
            links: vec!["s1:po20".into()],
            ..Default::default()
        };
        assert_eq!(
            selector.select(groups).unwrap(),
            vec![vec![port("s1", "po20")]]
        );
    }

    #[test]
    fn a_selector_keeps_the_links_of_its_devices_and_ports_and_refuses_others() {
        let groups = vec![
            vec![port("a", "e1"), port("b", "e1")],
            vec![port("b", "e2"), port("c", "e2")],
            vec![port("c", "e3"), port("d", "e3")],
        ];
        let select = |devices: &[&str], links: &[&str]| {
            Selector {
                devices: devices.iter().map(|s| s.to_string()).collect(),
                links: links.iter().map(|s| s.to_string()).collect(),
            }
            .select(groups.clone())
        };
        assert_eq!(select(&[], &[]).unwrap().len(), 3);
        assert_eq!(select(&["b"], &[]).unwrap(), groups[..2]);
        assert_eq!(select(&[], &["d:e3"]).unwrap(), groups[2..]);
        assert_eq!(
            select(&["x"], &[]).unwrap_err().detail,
            "x has no link in the twin"
        );
        assert_eq!(
            select(&[], &["a:e9"]).unwrap_err().detail,
            "a:e9 has no link in the twin"
        );
    }

    #[test]
    fn impact_classifies_verdict_transitions() {
        use ImpactKind::{Broken, Changed, Recovered, Unverified};
        let kinds = ["deliver", "exit", "drop", "unknown", "none"];
        let expected = [
            [Changed, Changed, Broken, Unverified, Changed],
            [Changed, Changed, Broken, Unverified, Changed],
            [Recovered, Changed, Changed, Changed, Changed],
            [Recovered, Changed, Changed, Changed, Changed],
            [Recovered, Changed, Changed, Changed, Changed],
        ];
        let mut wrong = Vec::new();
        for (before, row) in kinds.into_iter().zip(expected) {
            for (after, want) in kinds.into_iter().zip(row) {
                let got = impact_kind(before, after);
                if got != want {
                    wrong.push((before, after, want, got));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    fn l2_l3_site(vlan_up: bool, link_up: bool) -> rsim_engine::Twin {
        use std::net::IpAddr;

        use rsim_core::{
            BridgeDomainId, EndpointId, FunctionId, InterfaceId, Mac, PortId, Prefix, PrefixTable,
            TriePrefixTable,
        };
        use rsim_engine::{AttachmentKind, AttachmentRecord, Endpoint, TwinBuilder};
        use rsim_functions::{
            Egress, EgressMode, ExitMark, Flood, HostMac, HostResolution, Layer3HandOff, MacEntry,
            MacLookup, Meta, PortEgress, PortIngress, PortPeer, WirelessAttachment,
        };

        let profile = rsim_topologies::generic_router();
        let meta = |id: &str, dev: &str| Meta::new(id, dev, &profile);
        let bd = BridgeDomainId::new("site/v20");
        let other_bd = BridgeDomainId::new("site/v99");
        let r1_mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]);
        let r2_mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x99]);
        let h1_mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x10]);
        let h2_mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x11]);
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let pfx = |s: &str| -> Prefix { s.parse().unwrap() };

        let mut b = TwinBuilder::new();

        // Target router r1: drops VLAN 20 at Layer3HandOff when vlan_up is false.
        let mut r1_tagged = BTreeMap::new();
        if vlan_up {
            r1_tagged.insert(
                rsim_core::VlanTag::dot1q(20),
                FunctionId::new("r1/out/wan0"),
            );
        }
        b.add(Layer3HandOff {
            compiled: Default::default(),
            tags: rsim_functions::TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
            meta: meta("r1/handoff/eth0", "r1"),
            macs: BTreeSet::from([r1_mac]),
            untagged: None,
            unknown_mac_reason: None,
            tagged: r1_tagged,
            stacked: BTreeMap::new(),
        });
        b.add(Egress {
            mtu: None,
            meta: meta("r1/out/wan0", "r1"),
            interface: InterfaceId::new("wan0"),
            mode: EgressMode::Transparent,
            links: Vec::new(),
            rewrite: Default::default(),
            tag: Default::default(),
            exit: Some(ExitMark::AccessLink),
        });

        // Bystander router r2 with a different MAC: drops with wrong-MAC.
        b.add(Layer3HandOff {
            compiled: Default::default(),
            tags: rsim_functions::TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
            meta: meta("r2/handoff/eth0", "r2"),
            macs: BTreeSet::from([r2_mac]),
            untagged: None,
            unknown_mac_reason: None,
            tagged: BTreeMap::new(),
            stacked: BTreeMap::new(),
        });

        // Bystander hypervisor hv1 without VLAN 20 on its trunk port.
        b.add(PortIngress {
            tags: rsim_functions::TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
            meta: meta("hv1/nic0/in", "hv1"),
            port: PortId::new("nic0"),
            native: Some(other_bd),
            tagged: BTreeMap::new(),
            next: FunctionId::new("hv1/mac"),
        });
        b.add(MacLookup {
            stacked: Default::default(),
            meta: meta("hv1/mac", "hv1"),
            tables: BTreeMap::new().into(),
            egress: BTreeMap::new(),
            flood: FunctionId::new("hv1/flood"),
            hairpin: BTreeSet::new(),
            blocked: BTreeMap::new(),
        });
        b.add(Flood {
            stacked: Default::default(),
            meta: meta("hv1/flood", "hv1"),
            ports: BTreeMap::new(),
        });

        // Core switch sw1 with 6 ports on VLAN 20.
        let sw_ports: [(&str, Option<&str>); 6] = [
            ("port/1", link_up.then_some("r1/handoff/eth0")),
            ("port/2", Some("ap1/port/1/in")),
            ("port/3", Some("ap2/port/1/in")),
            ("port/4", Some("hv1/nic0/in")),
            ("port/5", Some("r2/handoff/eth0")),
            ("port/6", None),
        ];
        let mut sw_egress = BTreeMap::new();
        let mut sw_flood = Vec::new();
        for (p_name, peer) in sw_ports {
            let pid = PortId::new(p_name);
            let out_id = FunctionId::new(format!("sw1/{p_name}/out"));
            b.add(PortIngress {
                tags: rsim_functions::TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
                meta: meta(&format!("sw1/{p_name}/in"), "sw1"),
                port: pid.clone(),
                native: None,
                tagged: BTreeMap::from([(20, bd.clone())]),
                next: FunctionId::new("sw1/mac"),
            });
            b.add(PortEgress {
                transparent: false,
                stacked: Default::default(),
                mtu: None,
                meta: meta(out_id.as_str(), "sw1"),
                port: pid.clone(),
                native: None,
                tagged: BTreeMap::from([(bd.clone(), rsim_core::VlanTag::dot1q(20))]),
                peers: peer
                    .map(|t| PortPeer {
                        target: FunctionId::new(t),
                        link: None,
                    })
                    .into_iter()
                    .collect(),
                hosts: BTreeMap::new(),
            });
            sw_egress.insert(pid.clone(), out_id.clone());
            sw_flood.push((pid, out_id));
        }
        let mut sw_table = BTreeMap::new();
        if vlan_up && link_up {
            sw_table.insert(
                r1_mac,
                MacEntry {
                    port: PortId::new("port/1"),
                    spans: Vec::new(),
                },
            );
        }
        b.add(MacLookup {
            stacked: Default::default(),
            meta: meta("sw1/mac", "sw1"),
            tables: BTreeMap::from([(bd.clone(), sw_table)]).into(),
            egress: sw_egress,
            flood: FunctionId::new("sw1/flood"),
            hairpin: BTreeSet::new(),
            blocked: BTreeMap::new(),
        });
        b.add(Flood {
            stacked: Default::default(),
            meta: meta("sw1/flood", "sw1"),
            ports: BTreeMap::from([(bd.clone(), sw_flood)]),
        });

        // Two access points with single-port uplinks to sw1.
        let mut hosts = TriePrefixTable::new();
        hosts.insert(
            Prefix::host(ip("198.51.100.10")),
            HostMac {
                mac: h1_mac,
                spans: Vec::new(),
            },
        );
        hosts.insert(
            Prefix::host(ip("198.51.100.11")),
            HostMac {
                mac: h2_mac,
                spans: Vec::new(),
            },
        );
        let gw = HostMac {
            mac: r1_mac,
            spans: Vec::new(),
        };
        for (ap, sw_in, host, addr, mac) in [
            ("ap1", "sw1/port/2/in", "h1", "198.51.100.10", h1_mac),
            ("ap2", "sw1/port/3/in", "h2", "198.51.100.11", h2_mac),
        ] {
            let up = PortId::new("port/1");
            let wlan = PortId::new("wlan/corp");
            b.add(PortIngress {
                tags: rsim_functions::TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
                meta: meta(&format!("{ap}/port/1/in"), ap),
                port: up.clone(),
                native: None,
                tagged: BTreeMap::from([(20, bd.clone())]),
                next: FunctionId::new(format!("{ap}/mac")),
            });
            b.add(PortEgress {
                transparent: false,
                stacked: Default::default(),
                mtu: None,
                meta: meta(&format!("{ap}/port/1/out"), ap),
                port: up.clone(),
                native: None,
                tagged: BTreeMap::from([(bd.clone(), rsim_core::VlanTag::dot1q(20))]),
                peers: vec![PortPeer {
                    target: FunctionId::new(sw_in),
                    link: None,
                }],
                hosts: BTreeMap::new(),
            });
            b.add(WirelessAttachment {
                meta: meta(&format!("{ap}/wlan/corp/in"), ap),
                port: wlan.clone(),
                bridge_domain: bd.clone(),
                next: FunctionId::new(format!("{ap}/mac")),
            });
            b.add(PortEgress {
                transparent: false,
                stacked: Default::default(),
                mtu: None,
                meta: meta(&format!("{ap}/wlan/corp/out"), ap),
                port: wlan.clone(),
                native: Some(bd.clone()),
                tagged: BTreeMap::new(),
                peers: Vec::new(),
                hosts: BTreeMap::from([(mac, EndpointId::new(host))]),
            });
            let mut ap_table = BTreeMap::new();
            if vlan_up && link_up {
                ap_table.insert(
                    r1_mac,
                    MacEntry {
                        port: up.clone(),
                        spans: Vec::new(),
                    },
                );
            }
            b.add(MacLookup {
                stacked: Default::default(),
                meta: meta(&format!("{ap}/mac"), ap),
                tables: BTreeMap::from([(bd.clone(), ap_table)]).into(),
                egress: BTreeMap::from([
                    (up.clone(), FunctionId::new(format!("{ap}/port/1/out"))),
                    (wlan.clone(), FunctionId::new(format!("{ap}/wlan/corp/out"))),
                ]),
                flood: FunctionId::new(format!("{ap}/flood")),
                hairpin: BTreeSet::from([wlan.clone()]),
                blocked: BTreeMap::new(),
            });
            // Flood on the AP has only 1 other forwarding port when entering on wlan/corp.
            b.add(Flood {
                stacked: Default::default(),
                meta: meta(&format!("{ap}/flood"), ap),
                ports: BTreeMap::from([(
                    bd.clone(),
                    vec![
                        (up, FunctionId::new(format!("{ap}/port/1/out"))),
                        (wlan, FunctionId::new(format!("{ap}/wlan/corp/out"))),
                    ],
                )]),
            });
            b.add(HostResolution {
                meta: meta(&format!("{ap}/host/wlan/corp"), ap),
                interface: InterfaceId::new("wlan/corp"),
                hosts: hosts.clone(),
                local: vec![pfx("198.51.100.0/24")],
                gateway: vec![gw.clone()],
                next: FunctionId::new(format!("{ap}/wlan/corp/in")),
            });
            b.endpoint(Endpoint {
                id: EndpointId::new(host),
                addresses: vec![ip(addr)],
            });
            b.attachment(AttachmentRecord {
                address: ip(addr),
                device: ap.into(),
                interface: InterfaceId::new("wlan/corp"),
                kind: AttachmentKind::Client,
                host: host.into(),
                provenance: Vec::new(),
            });
        }

        b.build().expect("l2_l3_site twin builds")
    }

    fn run_site(twin: &rsim_engine::Twin) -> Answer {
        let spec = rsim_core::SetSpec {
            src_ip: Some(vec!["198.51.100.10/31".parse().unwrap()]),
            dst_ip: Some(vec!["203.0.113.1/32".parse().unwrap()]),
            ..rsim_core::SetSpec::default()
        };
        let arena = twin.arena(None);
        let packets = PacketSet::from_spec(&arena, &spec);
        rsim_engine::Executor::new(twin)
            .run(&rsim_engine::Query::set(packets))
            .expect("query runs")
    }

    #[test]
    fn multihop_flood_surfaces_router_handoff_drop_and_hides_bystanders() {
        let before_twin = l2_l3_site(true, true);
        let after_twin = l2_l3_site(false, true);
        let before = run_site(&before_twin);
        let after = run_site(&after_twin);
        let arena = after_twin.arena(None);
        let (list, total) = causes(&before, &after, &arena, 50).expect("causes succeed");
        assert_eq!(
            total, 1,
            "both APs should group into one router cause: {list:?}"
        );
        let c = &list[0];
        assert_eq!(c.impact, ImpactKind::Unverified);
        assert_eq!(c.before, "exit");
        assert_eq!(c.after, "unknown");
        assert_eq!(c.device.as_deref(), Some("r1"));
        assert_eq!(c.function.as_deref(), Some("r1/handoff/eth0"));
        assert_eq!(
            c.after_step.as_ref().map(|s| s.reason.detail.as_str()),
            Some("no router interface for the VLAN")
        );
        assert_eq!(
            c.before_step.as_ref().map(|s| s.reason.detail.as_str()),
            Some("VLAN 20 to r1/out/wan0")
        );
        let flood = c.flood.as_ref().expect("diverging flood metadata");
        assert_eq!(flood.device.as_deref(), Some("sw1"));
        assert_eq!(flood.function, "sw1/flood");
        assert_eq!(flood.ports, 5);
        let detail = c.after_detail.as_deref().unwrap_or("");
        assert!(
            detail.contains("r1 dropped (no router interface for the VLAN)"),
            "{detail}"
        );
        assert!(!detail.contains("hv1"), "{detail}");
        assert!(!detail.contains("r2"), "{detail}");
        assert!(!detail.contains("no known host"), "{detail}");
        assert_eq!(c.flow_count, 2);
        assert_eq!(c.entry_points_total, 2);
    }

    #[test]
    fn multihop_flood_without_router_drop_groups_on_diverging_switch_flood() {
        let before_twin = l2_l3_site(true, true);
        let after_twin = l2_l3_site(false, false);
        let before = run_site(&before_twin);
        let after = run_site(&after_twin);
        let arena = after_twin.arena(None);
        let (list, total) = causes(&before, &after, &arena, 50).expect("causes succeed");
        assert_eq!(total, 1, "both APs should group on sw1/flood: {list:?}");
        let c = &list[0];
        assert_eq!(c.impact, ImpactKind::Unverified);
        assert_eq!(c.device.as_deref(), Some("sw1"));
        assert_eq!(c.function.as_deref(), Some("sw1/flood"));
        let flood = c.flood.as_ref().expect("diverging flood metadata");
        assert_eq!(flood.device.as_deref(), Some("sw1"));
        assert_eq!(flood.ports, 5);
        let detail = c.after_detail.as_deref().unwrap_or("");
        assert_eq!(detail, "flooded across 5 ports");
        assert_eq!(c.flow_count, 2);
        assert_eq!(c.entry_points_total, 2);
    }

    #[test]
    fn an_unrepresentable_link_is_refused_per_member() {
        let (temp, _) = rsim_test_support::fixture_store::temporary();
        let data = temp.path().join("triangle");
        rsim_test_support::fixture_store::write_triangle(&data);
        let folder = data.to_str().unwrap();
        let mut t = commands::load_store_at(folder, None, &[]).unwrap();
        // The quoted layer round-trips. The model cannot apply it to a
        // device outside the snapshot. A real cable still has to run.
        t.links = BTreeMap::from([
            (port("AP East", "p1"), vec![port("sw", "p2")]),
            (port("r1", "Ethernet1/1"), vec![port("r2", "Ethernet1/1")]),
            (port("r2", "Ethernet1/1"), vec![port("r1", "Ethernet1/1")]),
        ]);
        let args = json!({"topology":format!("store:{folder}"),"ingress":"r1/Ethernet1/3","source.ip":"203.0.113.10","destination.ip":"203.0.113.74,192.0.2.130","network.transport":"tcp","destination.port":"22"});
        let input = crate::args::set_query(args.as_object().unwrap(), &[]).unwrap();
        let result = sweep(
            &input,
            &t,
            &t,
            folder,
            &Layers::default(),
            &Selector::default(),
            None,
            None,
        )
        .unwrap();
        let [bad, good] = result.members.as_slice() else {
            panic!("two links")
        };
        assert_eq!(bad.layer, r#"link-down "AP East":p1"#);
        assert_eq!(bad.far, ["sw:p2"]);
        assert_eq!(bad.result, "refused");
        assert_eq!(
            bad.detail.as_deref(),
            Some(r#"invalid_query: link-down "AP East":p1: no device AP East in the twin"#)
        );
        assert_eq!(good.layer, "link-down r1:Ethernet1/1");
        assert_eq!(good.result, "changed");
        assert_eq!(good.changed_total, 1);
        assert!(good.detail.is_none());
        let c = result.completion.unwrap();
        assert_eq!((c.requested, c.completed, c.refused), (2, 1, 1));
    }
}

#[cfg(test)]
mod visibility;
