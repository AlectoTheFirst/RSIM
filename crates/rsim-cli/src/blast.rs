//! The blast radius of the layers of a twin for a set query, and the sweep
//! of the link failures of a twin.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsim_contract::args::Form;
use rsim_contract::blast::{
    BlastCause, BlastFlood, BlastRadiusOut, ImpactKind, MEMBER_LIMIT, MEMBER_LIMIT_MAX, PathChange,
    PathDiff, PathSide, ROW_LIMIT, ROW_LIMIT_MAX, ResultChange, SweepMember, SweepOut,
    SymmetryDiff,
};
use rsim_contract::claim::{ClaimResult, Evidence};
use rsim_contract::json::{
    AnswerBriefJson, BranchBriefJson, OutcomeJson, PacketSetJson, ReasonJson, ReplyBriefJson,
    StepLineJson, SummaryResultJson, VERSION, VerdictJson,
};
use rsim_contract::table::{DiffCounts, RowChange};
use rsim_core::{FunctionKind, PacketSet, SetArena, TraceStep, VerdictKind};
use rsim_engine::{Answer, BranchView, ExecOptions, Ingress};
use rsim_ingest::scenario::Layer;
use serde_json::{Value, json};

use crate::commands::{self, Loaded};
use crate::error::{ErrorCode, QueryError};
use crate::json::FromEngine;
use crate::set_query::SetInput;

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
    for p in &a.summary {
        let result = SummaryResultJson::new(&p.summary);
        let key = crate::diff::plain(&result);
        let set = p.packets.copy_to(arena);
        match out.iter_mut().find(|g| g.0 == key) {
            Some(g) => g.2 = g.2.union(&set),
            None => out.push((key, Some(result), set)),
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
    let mut out = Vec::new();
    for (kb, rb, sb) in &b {
        for (ka, ra, sa) in &a {
            let packets = sb.intersect(sa);
            if kb != ka && !packets.is_empty() {
                out.push(Change {
                    packets,
                    before: rb.clone(),
                    after: ra.clone(),
                });
            }
        }
    }
    match arena.fault() {
        Some(fault) => Err(QueryError::new(ErrorCode::Internal, fault.to_string())),
        None => Ok((all, out)),
    }
}

/// The first `limit` changes as JSON, with the count of all changes.
fn changes_json(changes: &[Change], limit: usize) -> (Vec<ResultChange>, usize) {
    let rows = changes
        .iter()
        .take(limit)
        .map(|c| ResultChange {
            packets: PacketSetJson::new(&c.packets),
            before: c.before.clone(),
            after: c.after.clone(),
        })
        .collect();
    (rows, changes.len())
}

/// The stateful symmetry of the answer `before` and of the answer `after`.
/// A regression is a refuted row of `after` that `before` does not have,
/// with no regard to the branch number. The list holds `limit` rows at
/// most.
fn symmetry(before: &Answer, after: &Answer, limit: usize) -> SymmetryDiff {
    let (rb, ra) = (
        crate::claims::symmetry(before),
        crate::claims::symmetry(after),
    );
    let key = |e: &Evidence| {
        let mut v = crate::diff::plain(e);
        if let Value::Object(m) = &mut v {
            m.remove("subject");
        }
        v
    };
    let have: Vec<Value> = rb.iter().map(key).collect();
    let regressions: Vec<&Evidence> = ra
        .iter()
        .filter(|e| e.result == ClaimResult::Refuted && !have.contains(&key(e)))
        .collect();
    SymmetryDiff {
        before: crate::claims::symmetry_state(before, &rb).to_string(),
        after: crate::claims::symmetry_state(after, &ra).to_string(),
        regressions_total: regressions.len(),
        regressions: regressions.into_iter().take(limit).cloned().collect(),
    }
}

/// A branch of a brief answer with its reply.
type Leg<'a> = (&'a BranchBriefJson, Option<&'a ReplyBriefJson>);

fn legs(a: &AnswerBriefJson) -> Vec<Leg<'_>> {
    a.branches
        .iter()
        .map(|b| {
            let r = a.replies.iter().find(|r| r.forward_branch == b.index);
            (b, r)
        })
        .collect()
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
    let (mut changes, mut removed) = (Vec::new(), Vec::new());
    for (_, (mut b, mut a)) in groups {
        let mut i = 0;
        while i < b.len() {
            let v = value(&b[i]);
            match a.iter().position(|x| value(x) == v) {
                Some(j) => {
                    a.remove(j);
                    b.remove(i);
                }
                None => i += 1,
            }
        }
        let n = b.len().min(a.len());
        for ((x, rx), (y, ry)) in b.iter().zip(&a) {
            let step = (0..x.steps.len().max(y.steps.len())).find(|&i| {
                match (x.steps.get(i), y.steps.get(i)) {
                    (Some(p), Some(q)) => {
                        json!([p.function, p.outcome, p.reason])
                            != json!([q.function, q.outcome, q.reason])
                    }
                    _ => true,
                }
            });
            changes.push(PathChange {
                change: RowChange::Changed,
                path: side(y, step),
                before: Some(side(x, step)),
                first_step: step,
                reply_changed: reply_value(*rx) != reply_value(*ry),
            });
        }
        let one = |change, b: &BranchBriefJson| PathChange {
            change,
            path: side(b, None),
            before: None,
            first_step: None,
            reply_changed: false,
        };
        changes.extend(a[n..].iter().map(|l| one(RowChange::Added, l.0)));
        removed.extend(b[n..].iter().map(|l| one(RowChange::Removed, l.0)));
    }
    changes.sort_by_key(|c| c.path.index);
    removed.sort_by_key(|c| c.path.index);
    changes.extend(removed);
    let mut counts = DiffCounts::default();
    for c in &changes {
        match c.change {
            RowChange::Added => counts.added += 1,
            RowChange::Removed => counts.removed += 1,
            RowChange::Changed => counts.changed += 1,
        }
    }
    PathDiff {
        counts,
        paths: changes,
    }
}

/// The step fields that distinguish one step from another.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct StepKey {
    function: String,
    outcome: String,
    code: String,
    detail: String,
}

fn step_key(s: &StepLineJson) -> StepKey {
    StepKey {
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

fn flood_rank(k: VerdictKind) -> u8 {
    match k {
        VerdictKind::Drop => 0,
        VerdictKind::Exit => 1,
        VerdictKind::Unknown => 2,
        VerdictKind::Deliver => 3,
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
fn meaningful_flood_drops(group: &[(usize, BranchView<'_>)]) -> Vec<StepLineJson> {
    let mut seen: BTreeSet<(Option<String>, String, String, String)> = BTreeSet::new();
    let mut out = Vec::new();
    for (_, b) in group {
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
    devices: Vec<String>,
    flood: Option<BlastFlood>,
    flood_drops: Vec<StepLineJson>,
}

fn branch_flow(entry_point: &str, b: &BranchView<'_>, arena: &Arc<SetArena>) -> LogicalFlow {
    let steps: Vec<StepLineJson> = b
        .steps
        .iter()
        .enumerate()
        .map(|(i, s)| step_line(i, s))
        .collect();
    let devices = step_devices(&steps);
    LogicalFlow {
        entry_point: entry_point.to_string(),
        packets: b.packets.project_original().copy_to(arena),
        verdict: VerdictJson::new(b.verdict),
        steps,
        devices,
        flood: None,
        flood_drops: Vec::new(),
    }
}

fn same_flow(a: &LogicalFlow, b: &LogicalFlow) -> bool {
    a.flood == b.flood
        && verdict_key(&a.verdict) == verdict_key(&b.verdict)
        && a.steps.len() == b.steps.len()
        && a.steps
            .iter()
            .zip(&b.steps)
            .all(|(x, y)| step_key(x) == step_key(y))
}

/// Collapses L2 flood copies in each run of `a` under RSIM's flood
/// precedence (`Drop < Exit < Unknown < Deliver`). Single-port pass-through
/// floods are skipped so collapsing happens at the first diverging flood.
/// Winning `Deliver` or `Exit` copies stay as normal flows; dead-end
/// `Unknown` or `Drop` floods collapse to one logical flow ending at the
/// diverging flooding switch while surfacing meaningful router or policy drops.
fn collapse_answer(a: &Answer, arena: &Arc<SetArena>) -> Vec<LogicalFlow> {
    type FloodKey = (Vec<StepKey>, String, String);
    enum RunItem<'a> {
        Single(BranchView<'a>),
        Flood(usize),
    }

    let mut out = Vec::new();
    for (run_idx, run) in a.runs.iter().enumerate() {
        let entry_point = ingress_label(&run.ingress);
        let branches = run.branches(run_idx);
        let mut items: Vec<RunItem<'_>> = Vec::new();
        let mut flood_idx: BTreeMap<FloodKey, usize> = BTreeMap::new();
        let mut flood_groups: Vec<Vec<(usize, BranchView<'_>)>> = Vec::new();

        for b in branches {
            let first_flood = b
                .steps
                .iter()
                .position(|s| s.flood_copy.as_ref().is_some_and(|fc| fc.count > 1));
            match first_flood {
                None => items.push(RunItem::Single(b)),
                Some(f_idx) => {
                    let Some(fc) = b.steps[f_idx].flood_copy.as_ref() else {
                        items.push(RunItem::Single(b));
                        continue;
                    };
                    let prefix: Vec<StepKey> = b.steps[..f_idx]
                        .iter()
                        .enumerate()
                        .map(|(i, s)| step_key(&step_line(i, s)))
                        .collect();
                    let key: FloodKey = (prefix, fc.flood.to_string(), fc.key.clone());
                    match flood_idx.get(&key).copied() {
                        Some(idx) => flood_groups[idx].push((f_idx, b)),
                        None => {
                            let idx = flood_groups.len();
                            flood_idx.insert(key, idx);
                            flood_groups.push(vec![(f_idx, b)]);
                            items.push(RunItem::Flood(idx));
                        }
                    }
                }
            }
        }

        for item in items {
            match item {
                RunItem::Single(b) => out.push(branch_flow(&entry_point, &b, arena)),
                RunItem::Flood(g_idx) => {
                    let group = &flood_groups[g_idx];
                    if group.len() <= 1 {
                        if let Some((_, only)) = group.first() {
                            out.push(branch_flow(&entry_point, only, arena));
                        }
                        continue;
                    }
                    let max_rank = group
                        .iter()
                        .map(|(_, b)| flood_rank(b.verdict.kind()))
                        .max()
                        .unwrap_or(0);
                    if max_rank == flood_rank(VerdictKind::Deliver)
                        || max_rank == flood_rank(VerdictKind::Exit)
                    {
                        for (_, b) in group {
                            if flood_rank(b.verdict.kind()) == max_rank {
                                out.push(branch_flow(&entry_point, b, arena));
                            }
                        }
                        continue;
                    }
                    let Some((f_idx, winner)) = group
                        .iter()
                        .find(|(_, b)| flood_rank(b.verdict.kind()) == max_rank)
                    else {
                        continue;
                    };
                    let flood_step = winner.steps[*f_idx];
                    let Some(fc) = flood_step.flood_copy.as_ref() else {
                        out.push(branch_flow(&entry_point, winner, arena));
                        continue;
                    };
                    let distinct_ports: BTreeSet<String> = group
                        .iter()
                        .filter_map(|(i, b)| {
                            b.steps[*i].flood_copy.as_ref().map(|c| c.port.to_string())
                        })
                        .collect();
                    let ports = (fc.count as usize).max(distinct_ports.len());
                    let flood_fn = fc.flood.to_string();
                    let flood_dev = flood_step.device.as_ref().map(ToString::to_string);
                    let flood_drops = meaningful_flood_drops(group);
                    let detail = flood_summary_detail(ports, &flood_drops);
                    let mut winner_verdict = VerdictJson::new(winner.verdict);
                    winner_verdict.reason = Some(ReasonJson {
                        code: "flood".to_string(),
                        detail: detail.clone(),
                    });
                    let mut steps: Vec<StepLineJson> = winner.steps[..*f_idx]
                        .iter()
                        .enumerate()
                        .map(|(i, s)| step_line(i, s))
                        .collect();
                    steps.push(StepLineJson {
                        index: *f_idx,
                        function: flood_fn.clone(),
                        device: flood_dev.clone(),
                        outcome: winner_verdict.kind.clone(),
                        reason: ReasonJson {
                            code: "flood".to_string(),
                            detail,
                        },
                    });
                    let devices = step_devices(&steps);
                    let mut packets = winner.packets.project_original().copy_to(arena);
                    for (_, b) in group {
                        let p = b.packets.project_original().copy_to(arena);
                        packets = packets.union(&p);
                    }
                    out.push(LogicalFlow {
                        entry_point: entry_point.clone(),
                        packets,
                        verdict: winner_verdict,
                        steps,
                        devices,
                        flood: Some(BlastFlood {
                            function: flood_fn,
                            device: flood_dev,
                            ports,
                        }),
                        flood_drops,
                    });
                }
            }
        }
    }
    out
}

fn is_pass(v: &str) -> bool {
    matches!(v, "deliver" | "exit")
}

fn is_fail(v: &str) -> bool {
    matches!(v, "drop" | "loop" | "blackhole" | "ttl_exceeded")
}

fn impact_kind(before: &str, after: &str) -> ImpactKind {
    if before == after {
        return ImpactKind::Rerouted;
    }
    if is_pass(before) && is_fail(after) {
        return ImpactKind::Broken;
    }
    if is_pass(before) && after == "unknown" {
        return ImpactKind::Unverified;
    }
    if is_pass(after) && (is_fail(before) || matches!(before, "unknown" | "none")) {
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
            (Some(p), Some(q)) => step_key(p) != step_key(q),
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
    let impact = impact_kind(&b.verdict.kind, &a.verdict.kind);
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
pub fn causes(
    before: &Answer,
    after: &Answer,
    arena: &Arc<SetArena>,
    limit: usize,
) -> Result<(Vec<BlastCause>, usize), QueryError> {
    let b_all = collapse_answer(before, arena);
    let a_all = collapse_answer(after, arena);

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

    let mut out: Vec<BlastCause> = acc
        .into_iter()
        .map(|(k, v)| {
            let entry_points_total = v.entry_points.len();
            let entry_points = v.entry_points.into_iter().take(limit).collect();
            BlastCause {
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
                packets: PacketSetJson::new(&v.packets),
                flow_count: v.flow_count,
                entry_points,
                entry_points_total,
            }
        })
        .collect();
    out.sort_by(|x, y| {
        (
            x.impact,
            Reverse(x.flow_count),
            &x.device,
            &x.function,
            &x.before,
            &x.after,
            &x.before_detail,
            &x.after_detail,
        )
            .cmp(&(
                y.impact,
                Reverse(y.flow_count),
                &y.device,
                &y.function,
                &y.before,
                &y.after,
                &y.before_detail,
                &y.after_detail,
            ))
    });
    let total = out.len();
    out.truncate(limit);
    Ok((out, total))
}

/// The brief form of an answer with its step lines.
fn brief(a: &Answer) -> AnswerBriefJson {
    crate::json::brief_json(a, Form::Steps)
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
    let limit = limit_of(limit, ROW_LIMIT, ROW_LIMIT_MAX)?;
    let before = commands::run_set(input, against)?;
    let after = commands::run_set(input, twin)?;
    let shared_arena = arena(twin);
    let (compared, changed) = changes(&before, &after, &shared_arena)?;
    let (changed, changed_total) = changes_json(&changed, limit);
    let (causes, causes_total) = causes(&before, &after, &shared_arena, limit)?;
    let mut paths = path_diff(&brief(&before), &brief(&after));
    paths.paths.truncate(limit);
    Ok(BlastRadiusOut {
        rsim_json: VERSION,
        kind: BlastRadiusOut::KIND.into(),
        topology: input.topology.clone(),
        twin: twin.identity.clone(),
        against: against.identity.clone(),
        query: input.echo(),
        compared: PacketSetJson::new(&compared),
        changed,
        changed_total,
        symmetry: symmetry(&before, &after, limit),
        paths,
        causes,
        causes_total,
    })
}

/// The links of a twin for a sweep: each group of ports that links join,
/// with the port of the layer first. That port has the most far ends of
/// its group, and it is the first such port in order. The groups are in
/// the order of their first port.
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
        out.push(ports);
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
    /// The twin of the layers with the layer `more` after them, built on
    /// `base`.
    fn with(&self, more: Layer, base: &Loaded, data: &str) -> Result<Loaded, QueryError> {
        match &self.named {
            Some((name, plan)) => {
                let mut plan = plan.clone();
                let number = plan.origin.last().map_or(1, |o| o.0 + 1);
                plan.layers.push(more);
                plan.labels.push("sweep".to_string());
                plan.origin.push((number, 1));
                commands::load_on(base, data, &plan.layers, Some((name, &plan)))
            }
            None => {
                let mut layers = self.layers.clone();
                layers.push(more);
                commands::load_on(base, data, &layers, None)
            }
        }
    }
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
    fn select(&self, groups: Vec<Vec<Port>>) -> Result<Vec<Vec<Port>>, QueryError> {
        if self.devices.is_empty() && self.links.is_empty() {
            return Ok(groups);
        }
        let mut ports: BTreeSet<Port> = BTreeSet::new();
        for l in &self.links {
            let Some((d, i)) = l.split_once(':') else {
                return Err(invalid(format!("link {l} is not <device>:<interface>")));
            };
            ports.insert((d.to_string(), i.to_string()));
        }
        for d in &self.devices {
            if !groups.iter().flatten().any(|p| p.0 == *d) {
                return Err(invalid(format!("{d} has no link in the twin")));
            }
        }
        for p in &ports {
            if !groups.iter().flatten().any(|x| x == p) {
                return Err(invalid(format!("{}:{} has no link in the twin", p.0, p.1)));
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
    )
}

/// [`sweep`] with caller-specified default and maximum member counts.
#[allow(clippy::too_many_arguments)]
pub fn sweep_with_cap(
    input: &SetInput,
    twin: &Loaded,
    base: &Loaded,
    data: &str,
    layers: &Layers,
    select: &Selector,
    members: Option<usize>,
    limit: Option<usize>,
    default_members: usize,
    max_members: usize,
) -> Result<SweepOut, QueryError> {
    let members = limit_of(members, default_members, max_members)?;
    let limit = limit_of(limit, ROW_LIMIT, ROW_LIMIT_MAX)?;
    let groups = link_groups(&twin.links);
    let mut out = SweepOut::new(&input.topology, twin.identity.clone(), input.echo());
    out.links_total = groups.len();
    let groups = select.select(groups)?;
    if groups.len() > members {
        return Err(invalid(format!(
            "the sweep has {} links, and the limit is {members}",
            groups.len()
        )));
    }
    let answer = commands::run_set(input, twin)?;
    let lines = brief(&answer);
    for group in groups {
        let (device, interface) = group[0].clone();
        let text = format!("{device}:{interface}");
        let layer = Layer::link_down(&text).map_err(invalid)?;
        let mut row = SweepMember {
            layer: layer.text(),
            device,
            interface,
            far: group[1..].iter().map(|(d, i)| format!("{d}:{i}")).collect(),
            result: "refused".into(),
            detail: None,
            changed: Vec::new(),
            changed_total: 0,
            paths: Default::default(),
            symmetry: None,
        };
        let run = layers.with(layer, base, data).and_then(|member| {
            let after = commands::run_set(input, &member)?;
            let (_, changed) = changes(&answer, &after, &arena(&member))?;
            let (changed, total) = changes_json(&changed, limit);
            let paths = path_diff(&lines, &brief(&after)).counts;
            Ok((changed, total, paths, symmetry(&answer, &after, limit)))
        });
        match run {
            Ok((changed, total, paths, symmetry)) => {
                let same =
                    total == 0 && paths == Default::default() && symmetry.regressions_total == 0;
                row.result = if same { "same" } else { "changed" }.into();
                (row.changed, row.changed_total, row.paths) = (changed, total, paths);
                row.symmetry = Some(symmetry);
            }
            Err(e) => row.detail = Some(e.detail),
        }
        out.members.push(row);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(d: &str, i: &str) -> Port {
        (d.to_string(), i.to_string())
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
        assert_eq!(impact_kind("deliver", "drop"), ImpactKind::Broken);
        assert_eq!(impact_kind("exit", "drop"), ImpactKind::Broken);
        assert_eq!(impact_kind("exit", "unknown"), ImpactKind::Unverified);
        assert_eq!(impact_kind("deliver", "unknown"), ImpactKind::Unverified);
        assert_eq!(impact_kind("deliver", "deliver"), ImpactKind::Rerouted);
        assert_eq!(impact_kind("unknown", "unknown"), ImpactKind::Rerouted);
        assert_eq!(impact_kind("drop", "deliver"), ImpactKind::Recovered);
        assert_eq!(impact_kind("unknown", "exit"), ImpactKind::Recovered);
        assert_eq!(impact_kind("none", "deliver"), ImpactKind::Recovered);
        assert_eq!(impact_kind("drop", "unknown"), ImpactKind::Changed);
        assert_eq!(impact_kind("deliver", "exit"), ImpactKind::Changed);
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
}
