//! A single iBGP withdrawal can leave a provable local origin at a
//! directly connected eBGP neighbour. The collected guard still describes
//! the original selection, even when both explanations now agree.

use super::{BaseVrf, DeviceScenario, ExitEvidence, Proof};
use crate::bgp_build::{BgpBuild, SessionEdit};
use rsim_core::{Prefix, SourceSpan};
use rsim_functions::{Route, RouteKind, RouteProtocol};
use rsim_guard::{Category, Row, Sides};
use rsim_routing::bgp::{
    BgpPath, BgpProcess, LocalOrigin, PeerSubnet, RouteKey, RouteState, SessionEnd, SessionKind,
};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub(super) struct Exit {
    vrf: String,
    gateway: IpAddr,
    sources: BTreeMap<Prefix, Vec<SourceSpan>>,
}

fn process<'a>(build: &'a BgpBuild, end: &SessionEnd) -> Option<&'a BgpProcess> {
    build
        .input
        .processes
        .iter()
        .find(|p| p.device == end.device && p.vrf == end.vrf)
}

fn paired<'a>(build: &'a BgpBuild, end: &SessionEnd) -> Option<&'a SessionEnd> {
    build.input.sessions.iter().find_map(|s| {
        if &s.a == end {
            Some(&s.b)
        } else if &s.b == end {
            Some(&s.a)
        } else {
            None
        }
    })
}

/// The selected route of a settled group with a single supporting path.
fn selected(build: &BgpBuild, process: &BgpProcess, key: RouteKey) -> Option<Arc<BgpPath>> {
    let result = build.result.as_deref()?.as_ref().ok()?;
    if result.affected.contains(&key) {
        return None;
    }
    let at = result.routes.at(&process.device, &process.vrf, &key)?;
    let state = result.routes.get(at)?;
    let RouteState::Selected(choice) = &*state else {
        return None;
    };
    (choice.others.is_empty() && !choice.capacity_unknown && choice.best.leaked.is_none())
        .then(|| choice.best.clone())
}

/// Can this process only repeat what it learns from its neighbour?
fn no_origins(p: &BgpProcess) -> bool {
    p.networks.is_empty()
        && p.aggregates.is_empty()
        && p.redistributions.is_empty()
        && p.default_originate.is_empty()
        && p.targets.import.is_empty()
        && p.targets.evpn_import.is_empty()
        && p.targets.ipv6.is_none()
        && p.confederation_id.is_none()
        && p.uncovered.is_empty()
}

/// Exclude external peers outside the twin, alternate origins and
/// reflection loops. An iBGP spoke with a single neighbour and no other
/// source cannot originate or return a competing path to its reflector.
fn survivor<'a>(
    before: &BgpBuild,
    after: &'a BgpBuild,
    root: &BgpProcess,
) -> Option<(&'a SessionEnd, &'a BgpProcess, IpAddr)> {
    let mut origin = None;
    for n in root.neighbors.values().filter(|n| !n.shutdown) {
        let local = SessionEnd {
            device: root.device.clone(),
            vrf: root.vrf.clone(),
            neighbor: n.address,
        };
        let far = paired(after, &local)?;
        if paired(before, &local) != Some(far) {
            return None;
        }
        let peer = process(after, far)?;
        if peer.asn == root.asn {
            if peer.neighbors.len() != 1 || !no_origins(peer) {
                return None;
            }
        } else if origin.is_some()
            || !matches!(n.subnet, PeerSubnet::Connected(_))
            || n.ebgp_multihop.is_some()
            || n.connected_check_unknown
            || peer.confederation_id.is_some()
        {
            return None;
        } else {
            origin = Some((far, peer, n.address));
        }
    }
    origin
}

/// The originating network has an unchanged local RIB basis in both
/// calculations. A recursive static or an inferred route is insufficient.
fn evidence(table: &BaseVrf, prefix: Prefix) -> Option<&Row> {
    let origin = table.collected.get(&prefix)?;
    if origin.unknown_reason().is_some()
        || !(origin.kind == RouteKind::Connected
            || origin.kind == RouteKind::Null
            || (origin.kind == RouteKind::Static
                && origin.has_discard()
                && origin.next_hops().is_empty()))
    {
        return None;
    }
    let index = table
        .rows
        .binary_search_by_key(&prefix, |r| r.prefix)
        .ok()?;
    let row = &table.rows[index];
    (row.category == Category::Match).then_some(row)
}

fn prove(
    before: &BgpBuild,
    after: &BgpBuild,
    devices: &BTreeMap<String, DeviceScenario>,
    cut: &SessionEnd,
) -> Option<Exit> {
    let root = process(after, cut)?;
    let previous = process(before, cut)?;
    if !no_origins(root)
        || !root.neighbors.get(&cut.neighbor)?.shutdown
        || previous.neighbors.get(&cut.neighbor)?.shutdown
    {
        return None;
    }
    let table = devices.get(&cut.device)?.base.get(&cut.vrf)?;
    let mut disputed = table
        .rows
        .iter()
        .filter(|r| {
            r.category == Category::Differ
                && r.fields.contains(&"next_hops")
                && table
                    .collected
                    .get(&r.prefix)
                    .is_some_and(|route| route.kind == RouteKind::Learned(RouteProtocol::Bgp))
        })
        .peekable();
    disputed.peek()?;
    let (far, source, gateway) = survivor(before, after, root)?;
    let origin = devices.get(&far.device)?.base.get(&far.vrf)?;
    let mut sources = BTreeMap::new();
    for row in disputed {
        let prefix = row.prefix;
        let key = RouteKey::unicast(prefix);
        let Some(observation) = evidence(origin, prefix) else {
            continue;
        };
        let Some(old) = selected(before, previous, key) else {
            continue;
        };
        let Some(new) = selected(after, root, key) else {
            continue;
        };
        if old.peer.kind != SessionKind::Ibgp
            || old.peer.address != Some(cut.neighbor)
            || new.peer.kind != SessionKind::Ebgp
            || new.peer.address != Some(gateway)
            || new.next_hop != Some(gateway)
            || ![before, after].iter().all(|build| {
                selected(build, source, key)
                    .is_some_and(|p| p.peer.kind == SessionKind::Local(LocalOrigin::Network))
            })
        {
            continue;
        }
        let mut spans = observation.spans.clone();
        spans.extend(new.spans.iter().cloned());
        spans.extend(old.spans.iter().cloned());
        sources.insert(prefix, spans);
    }
    (!sources.is_empty()).then(|| Exit {
        vrf: cut.vrf.clone(),
        gateway,
        sources,
    })
}

pub(crate) fn check(
    before: &BgpBuild,
    after: &BgpBuild,
    devices: &mut BTreeMap<String, DeviceScenario>,
    edit: &SessionEdit,
) {
    let near = SessionEnd {
        device: edit.device.clone(),
        vrf: edit.vrf.clone(),
        neighbor: edit.neighbor,
    };
    let Some(far) = paired(before, &near) else {
        return;
    };
    for end in [&near, far] {
        if let Some(exit) = prove(before, after, devices, end)
            && let Some(local) = devices.get_mut(&end.device)
        {
            local.exits = Some(Arc::new(ExitEvidence(Proof::Bgp(exit))));
        }
    }
}

impl Exit {
    pub(super) fn retain(
        &self,
        base: &BaseVrf,
        sides: &Sides,
        row: &Row,
        observed: &Route,
        predicted: &Route,
    ) -> Option<Route> {
        let sources = self.sources.get(&row.prefix)?;
        let [hop] = observed.next_hops() else {
            return None;
        };
        let computed = sides.computed.get(&row.prefix)?;
        let collected = sides.collected.get(&row.prefix)?;
        if self.vrf != row.vrf
            || base.backups.contains_key(&row.prefix)
            || computed.distance.differs(&collected.distance)
            || computed.metric.differs(&collected.metric)
            || hop.gateway != Some(self.gateway)
            || [observed, predicted].iter().any(|r| {
                r.kind != RouteKind::Learned(RouteProtocol::Bgp)
                    || r.selection().is_some()
                    || r.has_discard()
                    || r.unknown_reason().is_some()
            })
            || observed.next_hops() != predicted.next_hops()
        {
            return None;
        }
        let mut kept = observed.clone();
        for span in row.spans.iter().chain(&predicted.spans).chain(sources) {
            if !kept.spans.contains(span) {
                kept.spans.push(span.clone());
            }
        }
        Some(kept)
    }
}
