//! Forwarding decisions shared by original requests on complete set listings.

use std::collections::BTreeMap;

use rsim_core::{
    Attr, FunctionId, FunctionKind, MtuCondition, NextHop, Outcome, PacketSet, RateCondition,
    ReasonCode, RibGuardFlag, SourceSpan, TraceStep, Verdict, VrfId,
};
use rsim_engine::{Answer, BranchView, Mode};

use super::{ForwardingGroupJson, Render, packet_json};

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Decision<'a> {
    function: &'a FunctionId,
    outcome: &'a Outcome,
    code: ReasonCode,
    detail: &'a str,
    provenance: &'a [SourceSpan],
    guard: RibGuardFlag,
    rate: &'a Option<RateCondition>,
    mtu: Option<MtuCondition>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct ExitPath<'a> {
    verdict: &'a Verdict,
    vrf: &'a Attr<VrfId>,
    next_hop: &'a Attr<NextHop>,
    decisions: Vec<Decision<'a>>,
}

fn access(step: &TraceStep) -> bool {
    use FunctionKind::*;
    matches!(
        step.kind,
        Ingress
            | PortIngress
            | BridgeDomainSelection
            | MacLookup
            | Flood
            | PortEgress
            | WirelessAttachment
            | Layer3HandOff
            | HostPort
            | TagStack
    ) && step.rate_condition.is_none()
}

fn exit_path<'a>(a: &Answer, b: &BranchView<'a>) -> Option<ExitPath<'a>> {
    if !matches!(b.verdict, Verdict::Exit(_))
        || a.reply_for(b).is_some()
        || a.runs[b.run].assumption.is_some()
        || b.steps.iter().any(|s| {
            s.alternative.is_some()
                || s.flood_copy.as_ref().is_some_and(|c| c.count > 1)
                || s.assumption.is_some()
        })
    {
        return None;
    }
    // Host resolution, wired and wireless admission and the hand-off can
    // vary before the first routed decision. Retain all later link steps.
    let decisions: Vec<_> = b
        .steps
        .iter()
        .copied()
        .skip_while(|s| access(s))
        .map(|s| Decision {
            function: &s.function,
            outcome: &s.outcome,
            code: s.reason.code,
            detail: match s.reason.code {
                ReasonCode::SessionCreated | ReasonCode::SessionMatched => s
                    .reason
                    .detail
                    .strip_prefix("session ")
                    .unwrap_or(&s.reason.detail)
                    .trim_start_matches(|c: char| c.is_ascii_digit()),
                _ => &s.reason.detail,
            },
            provenance: &s.provenance,
            guard: s.rib_guard,
            rate: &s.rate_condition,
            mtu: s.mtu,
        })
        .collect();
    (!decisions.is_empty()).then_some(ExitPath {
        verdict: b.verdict,
        vrf: &b.ctx.vrf,
        next_hop: &b.ctx.next_hop,
        decisions,
    })
}

pub(super) fn groups(
    a: &Answer,
    listed: &[BranchView<'_>],
    top: bool,
    total: Option<usize>,
) -> Render<Vec<ForwardingGroupJson>> {
    if !top || a.mode != Mode::Set || listed.len() < 2 || total != Some(listed.len()) {
        return Ok(Vec::new());
    }
    let keys: Vec<_> = listed.iter().map(|b| exit_path(a, b)).collect();
    let mut seen = std::collections::BTreeSet::new();
    if !keys.iter().flatten().any(|key| !seen.insert(key)) {
        return Ok(Vec::new());
    }

    // Runs can use different arenas. Keep all projections and unions off
    // their budgets, including the check for overlapping original requests.
    let arena = a.input.arena().scratch(a.input.arena().budget());
    let input = a.input.copy_to(&arena).project_original();
    let mut covered = input.empty();
    let mut overlap = input.empty();
    let mut domains = Vec::with_capacity(listed.len());
    for b in listed {
        let domain = b.packets.copy_to(&arena).project_original();
        overlap = overlap.union(&covered.intersect(&domain));
        covered = covered.union(&domain);
        domains.push(domain);
    }
    if arena.fault().is_some() || covered != input {
        return Ok(Vec::new());
    }

    let mut by_path = BTreeMap::new();
    let mut groups: Vec<(PacketSet, Vec<usize>)> = Vec::new();
    for ((b, key), domain) in listed.iter().zip(keys).zip(domains) {
        let index = match key {
            Some(path) if domain.intersect(&overlap).is_empty() => {
                *by_path.entry(path).or_insert(groups.len())
            }
            _ => groups.len(),
        };
        if let Some((packets, branches)) = groups.get_mut(index) {
            *packets = packets.union(&domain);
            branches.push(b.index);
        } else {
            groups.push((domain, vec![b.index]));
        }
    }
    if arena.fault().is_some() || groups.len() == listed.len() {
        return Ok(Vec::new());
    }
    groups
        .into_iter()
        .map(|(packets, branches)| {
            let tunnels = listed[branches[0]]
                .steps
                .iter()
                .filter(|s| s.reason.code == ReasonCode::Encapsulated)
                .map(|s| s.function.to_string())
                .collect();
            Ok(ForwardingGroupJson {
                packets: packet_json(&packets)?,
                branches,
                tunnels,
            })
        })
        .collect()
}
