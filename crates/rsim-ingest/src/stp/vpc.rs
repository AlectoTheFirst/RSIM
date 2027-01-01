//! A vPC has one spanning-tree participant on the downstream segment.
//! The secondary proxies BPDUs to the primary and shares the port state.
//! The physical graph and the independent peer-link election stay intact.

use super::{
    BTreeMap, DeviceScenario, Evidence, Issue, Key, Kind, Network, SourceSpan, Summary, SwitchPort,
    gap,
};
use crate::links::Peer;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub(super) struct Proxy {
    pub primary: SwitchPort,
    pub peer_link: String,
    pub spans: Vec<SourceSpan>,
    pub redirected: bool,
}

/// Resolve the primary using the operational pair, never chassis name order.
/// A root port with only one compatible advertised cost can also identify
/// the sender when an older observation lacks the vPC role field.
pub(super) fn primary<'a>(
    peers: &'a [Peer],
    summaries: &BTreeMap<String, Summary>,
    observations: &BTreeMap<String, Arc<Evidence>>,
    vlan: u16,
    receiving: (&str, &str),
) -> Result<&'a Peer, Issue> {
    let identity = |p: &Peer| {
        let v = summaries.get(&p.far.0)?.vpc.as_ref().filter(|v| v.ok)?;
        Some((v.domain, *v.members.get(&p.far.1)?))
    };
    let [a, b] = peers else {
        return Err(gap(Kind::Unsupported, "shared bridge segment", &[]));
    };
    if identity(a).is_none() || identity(a) != identity(b) || a.far.0 == b.far.0 {
        return Err(gap(Kind::Unsupported, "shared bridge segment", &[]));
    }
    let role = |p: &Peer| observations.get(&p.far.0)?.vpc_role.as_ref();
    let conflict = match (role(a), role(b)) {
        (Some((left, l)), Some((right, r))) if left == right => Some(gap(
            Kind::Contradiction,
            "vPC peers report the same role",
            &[l.clone(), r.clone()],
        )),
        (Some((true, _)), _) | (_, Some((false, _))) => return Ok(a),
        (_, Some((true, _))) | (Some((false, _)), _) => return Ok(b),
        _ => None,
    };
    let observation = |d: &str| observations.get(d)?.vlans.get(&vlan)?.as_ref().ok();
    let distance = |d: &str| {
        let o = observation(d)?;
        o.root_cost.or_else(|| (o.bridge == o.root).then_some(0))
    };
    if let Some(local) = observation(receiving.0)
        && local.root_port.as_deref() == Some(receiving.1)
        && let Some(row) = local.ports.get(receiving.1)
        && let Some(cost) = local
            .root_cost
            .and_then(|c| c.checked_sub(row.observed_cost))
        && let Some(left) = distance(&a.far.0)
        && let Some(right) = distance(&b.far.0)
        && left != right
    {
        if left == cost {
            return Ok(a);
        }
        if right == cost {
            return Ok(b);
        }
    }
    if let Some(issue) = conflict {
        return Err(issue);
    }
    let mut spans = a.provenance.clone();
    spans.extend_from_slice(&b.provenance);
    Err(gap(
        Kind::Missing,
        "vPC BPDU sender not established",
        &spans,
    ))
}

impl Network {
    /// A primary member failure moves the physical traffic to the
    /// secondary. With the primary and the peer link still operating,
    /// that alone does not move BPDU generation to the secondary.
    pub(super) fn proxy_survivors(
        &mut self,
        base: &Self,
        devices: &BTreeMap<String, DeviceScenario>,
    ) {
        for (key @ (vlan, secondary), before) in &base.nodes {
            for (port, proxy) in &before.proxies {
                let (primary, logical) = &proxy.primary;
                let anchor: Key = (*vlan, primary.clone());
                if !devices
                    .get(primary)
                    .is_some_and(|d| d.stp.has(*vlan) && d.down.contains(logical))
                    || self
                        .nodes
                        .get(&anchor)
                        .is_none_or(|n| n.links.contains_key(logical))
                    || self
                        .nodes
                        .get(key)
                        .and_then(|n| n.links.get(&proxy.peer_link))
                        .is_none_or(|((d, _), _)| d != primary)
                {
                    continue;
                }
                let Some((far, _)) = base.nodes.get(&anchor).and_then(|n| n.links.get(logical))
                else {
                    continue;
                };
                let downstream = (*vlan, far.0.clone());
                let survivor = (secondary.clone(), port.clone());
                if self
                    .nodes
                    .get(key)
                    .and_then(|n| n.links.get(port))
                    .is_none_or(|(p, _)| p != far)
                    || self
                        .nodes
                        .get(&downstream)
                        .and_then(|n| n.links.get(&far.1))
                        .is_none_or(|(p, _)| p != &survivor)
                {
                    continue;
                }
                let node = self.nodes.get_mut(key).unwrap();
                let mut edge = node.links.remove(port).unwrap();
                edge.1.extend_from_slice(&proxy.spans);
                node.proxies.insert(
                    port.clone(),
                    Proxy {
                        redirected: true,
                        ..proxy.clone()
                    },
                );
                self.nodes
                    .get_mut(&anchor)
                    .unwrap()
                    .links
                    .insert(logical.clone(), edge);
                self.nodes
                    .get_mut(&downstream)
                    .unwrap()
                    .links
                    .get_mut(&far.1)
                    .unwrap()
                    .0
                    .clone_from(&proxy.primary);
            }
        }
    }
}

/// A vPC move consults its peer's status during final lowering. The first
/// lowering used the observed tree. Replace just the affected peer VLANs
/// with decisions from the completed election.
pub(crate) fn refresh_members(
    summaries: &BTreeMap<String, Summary>,
    joined: &mut super::Joined,
    changes: &BTreeMap<String, DeviceScenario>,
) {
    for (device, ext) in &mut joined.devices {
        let Some(peer) = &mut ext.vpc_peer else {
            continue;
        };
        let Some(link) = summaries.get(device).and_then(|s| s.vpc.as_ref()) else {
            continue;
        };
        let Some([far]) = link
            .peer_link
            .as_ref()
            .and_then(|pl| ext.peers.get(pl))
            .map(Vec::as_slice)
        else {
            continue;
        };
        let (other, peer_link) = &far.far;
        let Some(change) = changes.get(other).filter(|c| !c.stp.is_empty()) else {
            continue;
        };
        peer.forwarding
            .retain(|(_, vlan), _| !change.stp.has(*vlan));
        let Some(summary) = summaries.get(other) else {
            continue;
        };
        let Some(vpc) = summary
            .vpc
            .as_ref()
            .filter(|v| v.ok && v.domain == link.domain && v.peer_link.as_ref() == Some(peer_link))
        else {
            continue;
        };
        let eligible = |port: &str| {
            !change.down.contains(port)
                && !change.uncertain.contains(port)
                && !summary.down_ports.contains(port)
        };
        if !eligible(peer_link) {
            continue;
        }
        for (port, id) in &vpc.members {
            if !eligible(port) || !peer.up.contains(id) {
                continue;
            }
            let Some(Some(membership)) = summary.ports.get(port) else {
                continue;
            };
            for &vlan in membership.native.iter().chain(&membership.tagged) {
                let Some(Ok(tree)) = change.stp.tree(vlan) else {
                    continue;
                };
                let forwards = |p: &str| {
                    tree.decision(other, p, vlan)
                        .filter(|d| d.forwarding == Some(true))
                };
                if let (Some(member), Some(uplink)) = (forwards(port), forwards(peer_link)) {
                    let mut spans = member.spans;
                    spans.extend(uplink.spans);
                    peer.forwarding.insert((*id, vlan), spans);
                }
            }
        }
    }
}
