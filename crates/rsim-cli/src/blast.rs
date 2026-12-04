//! The blast radius of the layers of a twin for a set query, and the sweep
//! of the link failures of a twin.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsim_contract::args::Form;
use rsim_contract::blast::{
    BlastRadiusOut, MEMBER_LIMIT, MEMBER_LIMIT_MAX, PathChange, PathDiff, PathSide, ROW_LIMIT,
    ROW_LIMIT_MAX, ResultChange, SweepMember, SweepOut, SymmetryDiff,
};
use rsim_contract::claim::{ClaimResult, Evidence};
use rsim_contract::json::{
    AnswerBriefJson, BranchBriefJson, PacketSetJson, ReplyBriefJson, SummaryResultJson, VERSION,
};
use rsim_contract::table::{DiffCounts, RowChange};
use rsim_core::{PacketSet, SetArena};
use rsim_engine::{Answer, ExecOptions};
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
/// regressions of the stateful symmetry, and the changed paths of
/// [`path_diff`]. Each list holds `limit` rows at most.
pub fn radius(
    input: &SetInput,
    twin: &Loaded,
    against: &Loaded,
    limit: Option<usize>,
) -> Result<BlastRadiusOut, QueryError> {
    let limit = limit_of(limit, ROW_LIMIT, ROW_LIMIT_MAX)?;
    let before = commands::run_set(input, against)?;
    let after = commands::run_set(input, twin)?;
    let (compared, changed) = changes(&before, &after, &arena(twin))?;
    let (changed, changed_total) = changes_json(&changed, limit);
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
}
