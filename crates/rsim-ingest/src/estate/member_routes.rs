//! Run the ordinary scenario for each admissible negotiated membership.
//! The observations and cached parser entries belong to the base. Complete
//! only a private copy and never turn this evidence into a new snapshot.

use super::*;
use crate::bundles::{Member, Members, Selection};
use rsim_engine::LinkAssignment;
use std::borrow::Cow;
use std::sync::Arc;

#[derive(Clone)]
struct Variable {
    device: String,
    port: String,
    group: String,
    lacp: bool,
    spare: bool,
}

fn select(p: &Parsed, down: &BTreeSet<String>) -> Selection {
    match &p.config {
        ParsedConfig::Nxos(..) | ParsedConfig::Iosxe(..) => p.config.svi_channels(down),
        ParsedConfig::Iosxr(cfg, st) => crate::iosxr::lower::channels(cfg, st, down),
        _ => Selection::default(),
    }
}

fn members(p: &mut Parsed) -> &mut Option<Members> {
    match &mut p.config {
        ParsedConfig::Nxos(_, s) => &mut s.bundles,
        ParsedConfig::Iosxe(_, s) => &mut s.l3.bundles,
        ParsedConfig::Iosxr(_, s) => &mut s.bundles,
        _ => unreachable!("only Cisco bundles have member variables"),
    }
}

#[derive(Default)]
pub(super) struct Cases {
    devices: BTreeMap<String, Arc<Parsed>>,
    ports: BTreeSet<SwitchPort>,
    vars: Vec<Variable>,
    paired: Vec<(usize, usize)>,
    spans: Vec<SourceSpan>,
    reasons: Vec<String>,
}

impl Cases {
    pub(super) fn observe(
        plan: &ScenarioPlan,
        base: &BaseParts,
        inputs: &[Cow<'_, Input>],
        patches: &Patches,
        reuse: &Reuse,
    ) -> Self {
        if plan.partial.is_empty() {
            return Self::default();
        }
        let mut cases = Self::default();
        let mut parser =
            stages::Parser::new(false, reuse.parsed.as_deref(), reuse.candidates.as_deref());
        let mut protocols = false;
        for (index, input) in inputs.iter().enumerate() {
            let Some(name) = input.device() else { continue };
            if !plan.partial.keys().any(|(d, _)| d == name) {
                continue;
            }
            let original =
                (!patches.contains_key(name) && !plan.added_devices.contains(name)).then_some(name);
            let Some(Ok(p)) = parser.parse(index, input, patches, original) else {
                continue;
            };
            let Some(change) = plan.devices.get(name) else {
                continue;
            };
            let selection = select(&p, &change.down);
            for (end @ (d, port), &layer) in &plan.partial {
                if d != name {
                    continue;
                }
                let Some(reads) = selection.unresolved_members(port) else {
                    continue;
                };
                protocols |= !p.ospf.processes.is_empty() || !p.bgp.processes.is_empty();
                cases.ports.insert(end.clone());
                cases
                    .reasons
                    .push(format!("{d}: {}", selection.uncertain[port]));
                cases.spans.extend_from_slice(selection.spans(port));
                if let Some(span) = plan.spans.get(layer) {
                    cases.spans.push(span.clone());
                }
                for (member, lacp) in reads {
                    cases.vars.push(Variable {
                        device: d.clone(),
                        port: member.clone(),
                        group: port.clone(),
                        lacp: *lacp == Some(true),
                        spare: *lacp != Some(false),
                    });
                }
                cases.devices.insert(d.clone(), p.clone());
            }
        }
        if !protocols {
            return Self::default();
        }
        // Static aggregation has no negotiation protocol. It can leave
        // just one local interface up. Paired LACP collecting roles
        // must agree after negotiation on a proven physical cable.
        for (i, v) in cases.vars.iter().enumerate().filter(|(_, v)| v.lacp) {
            if let Some(far) = base.member_links.get(&(v.device.clone(), v.port.clone()))
                && let Some(j) = cases
                    .vars
                    .iter()
                    .position(|u| u.lacp && (&u.device, &u.port) == (&far.0, &far.1))
                && i < j
            {
                cases.paired.push((i, j));
            }
        }
        cases.spans.sort();
        cases.spans.dedup();
        cases
    }

    pub(super) fn vars_empty(&self) -> bool {
        self.vars.is_empty()
    }
    pub(super) fn len(&self) -> Option<usize> {
        self.vars
            .iter()
            .try_fold(1usize, |n, v| n.checked_mul(if v.spare { 3 } else { 2 }))
    }

    pub(super) fn assign(
        &self,
        mut code: usize,
        plan: &mut ScenarioPlan,
    ) -> Option<LinkAssignment> {
        let mut roles = Vec::new();
        for v in &self.vars {
            let count = if v.spare { 3 } else { 2 };
            roles.push(code % count);
            code /= count;
        }
        if self
            .paired
            .iter()
            .any(|&(i, j)| (roles[i] == 0) != (roles[j] == 0))
        {
            return None;
        }
        plan.members = self.devices.clone();
        let mut facts = Vec::new();
        for (v, role) in self.vars.iter().zip(roles) {
            let p = Arc::make_mut(plan.members.get_mut(&v.device).unwrap());
            let slot = members(p);
            if !matches!(slot, Some(Ok(_))) {
                *slot = Some(Ok(Default::default()));
            }
            let row = slot.as_mut().unwrap().as_mut().unwrap();
            let status = match role {
                0 => "P",
                1 => "D",
                _ => "H",
            };
            row.insert(
                v.port.clone(),
                Member {
                    aggregate: v.group.clone(),
                    status: status.to_string(),
                    bundled: Some(role == 0),
                },
            );
        }
        for end @ (d, port) in &self.ports {
            let p = &plan.members[d];
            let change = plan.devices.get_mut(d)?;
            let selection = select(p, &change.down);
            if selection.uncertain.contains_key(port) {
                return None;
            }
            let active = !selection.down.contains(port);
            change.uncertain.remove(port);
            if !active {
                change.down.insert(port.clone());
                if let Some(layer) = plan.partial.remove(end)
                    && let Some(svis) = plan.svi_ports.get_mut(d)
                    && let Some(vlans) = svis.remaining.remove(port)
                {
                    plan.stp.change(d, &vlans, false, layer);
                    svis.lost.insert(port.clone(), vlans);
                }
            }
            facts.push((d.as_str().into(), port.as_str().into(), active));
        }
        Some(LinkAssignment {
            links: facts,
            spans: self.spans.clone(),
            reason: self.reasons.join(", "),
        })
    }
}

pub(super) fn reconcile(
    active: &mut crate::control::Control,
    other: &crate::control::Control,
    reason: &str,
) {
    use crate::control::SessionState;
    for row in &mut active.sessions {
        if !other.sessions.iter().any(|s| {
            s.device == row.device
                && s.vrf == row.vrf
                && s.peer == row.peer
                && s.far == row.far
                && s.state == row.state
        }) {
            row.state = SessionState::Unknown;
            row.layer = true;
            row.cause = reason.to_owned();
        }
    }
    for row in &other.sessions {
        if !active.sessions.iter().any(|s| {
            s.device == row.device && s.vrf == row.vrf && s.peer == row.peer && s.far == row.far
        }) {
            let mut s = row.clone();
            s.state = SessionState::Unknown;
            s.layer = true;
            s.cause = reason.to_owned();
            active.sessions.push(s);
        }
    }
    active.sessions.sort();
    let mut by_key = BTreeMap::new();
    for (side, rows) in [&active.adjacencies, &other.adjacencies]
        .into_iter()
        .enumerate()
    {
        for row in rows {
            let mut key = row.clone();
            key.state.clear();
            by_key
                .entry(key)
                .or_insert_with(|| [BTreeSet::new(), BTreeSet::new()])[side]
                .insert(row.state.clone());
        }
    }
    active.adjacencies = by_key
        .into_iter()
        .map(|(mut key, [a, b])| {
            key.state = if a == b && a.len() == 1 {
                a.into_iter().next().unwrap()
            } else {
                "UNKNOWN".into()
            };
            key
        })
        .collect();
}
