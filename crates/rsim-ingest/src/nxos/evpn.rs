//! The EVPN MAC/IP advertisement routes of an NX-OS switch (RFC 7432
//! section 9.1, RFC 9135): one route for each collected ARP or ND row of
//! the SVI of a VLAN with a layer 2 VNI and an EVPN instance, whose MAC has
//! a collected MAC table row of that VLAN on a local port.
//!
//! - `rd auto` of an EVPN instance is the router ID of the default VRF and
//!   32767 plus the VLAN. `route-target auto` is the AS and the VNI, for a
//!   2-byte AS.
//! - With symmetric IRB, the SVI is in a VRF with a layer 3 VNI. The route
//!   then has the EVPN export route targets of the VRF and the router MAC
//!   of the layer 3 VNI. Else the route has only the export route targets
//!   of the EVPN instance.
//! - The next hop is the address of the tunnel end.
//! - An EVPN instance whose route distinguisher or route targets are not
//!   known, and a VRF of a layer 3 VNI with no BGP process or no known
//!   router MAC, give no route.
//!
//! A MAC/IP route of another tunnel end gives a remote MAC in the VLAN of
//! its layer 2 VNI when its route targets hold an import route target of
//! the EVPN instance of that VLAN (RFC 7432 section 9.2.2). A VLAN whose
//! EVPN instance has an import route target that is not known gives no
//! remote MAC.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{Mac, Prefix, SourceSpan};
use rsim_routing::bgp::{AdminValue, BgpProcess, MacIp, RemoteMac, RouteDistinguisher, RouteKey};

use super::config::{Config, Evi, Lines, VpcPort};
use super::lower::L;
use super::names::Names;
use super::vxlan::{Tunnel, is_tunnel};
use crate::bgp_peers::DEFAULT_VRF;
use crate::collected::Collected;

/// The offset of the VLAN in the value of `rd auto` of an EVPN instance.
const RD_AUTO_BASE: u32 = 32767;

/// The value of a `route-target` line of the EVPN instance of the VNI
/// `vni`, or `None` when it is not known.
fn target(v: &str, vni: u32, default: &BgpProcess) -> Option<AdminValue> {
    match v {
        "auto" => u16::try_from(default.asn.0)
            .ok()
            .map(|asn| AdminValue::As2 { asn, value: vni }),
        v => v.parse().ok(),
    }
}

/// The route distinguisher and the export route targets of the EVPN
/// instance `evi` of the VNI `vni` on the VLAN `vlan`, or `None` when one
/// of them is not known.
fn instance(
    evi: &Evi,
    vni: u32,
    vlan: u16,
    default: &BgpProcess,
) -> Option<(RouteDistinguisher, BTreeSet<AdminValue>)> {
    let rd = match evi.rd.as_deref()? {
        "auto" => AdminValue::Ipv4 {
            addr: default.router_id?,
            value: u16::try_from(RD_AUTO_BASE + u32::from(vlan)).ok()?,
        },
        v => v.parse().ok()?,
    };
    let export = evi
        .export
        .iter()
        .map(|v| target(v, vni, default))
        .collect::<Option<BTreeSet<AdminValue>>>()?;
    Some((RouteDistinguisher(rd), export))
}

/// The EVPN MAC/IP advertisement routes of the hosts of the switch with
/// the tunnel end `t`.
pub(super) fn hosts(
    l: &L<'_>,
    cfg: &Config,
    col: &Collected,
    names: &Names,
    t: &Tunnel,
    sum: &crate::links::Summary,
    state: &super::state::State,
) -> Vec<crate::links::LocalBinding> {
    use crate::links::{Attachment, LocalBinding};
    use std::sync::Arc;
    let procs = &cfg.bgp_routing.processes;
    let Some(default) = procs.iter().find(|p| p.vrf == DEFAULT_VRF) else {
        return Vec::new();
    };
    if t.l2.is_empty() || col.neighbours.is_empty() || col.macs.is_empty() {
        return Vec::new();
    }
    let mut interfaces = BTreeMap::new();
    let mut ports = BTreeSet::new();
    for i in &cfg.interfaces {
        interfaces.entry(i.name.to_ascii_lowercase()).or_insert(i);
        if i.vpc != Some(VpcPort::PeerLink) {
            ports.insert(i.name.as_str());
        }
    }
    // Resolve the observation against the effective switch port after
    // scenario changes. A collected MAC can outlive its attachment.
    let local = |port: &str, vlan: u16, span: &SourceSpan| {
        let raw = names.resolve(port);
        let name = sum.channel.get(&raw).unwrap_or(&raw);
        if is_tunnel(&t.nve, port) || is_tunnel(&t.nve, name) || !ports.contains(name.as_str()) {
            return None;
        }
        let membership = sum.ports.get(name)?.as_ref();
        if membership.is_some_and(|p| p.native != Some(vlan) && !p.tagged.contains(&vlan)) {
            return None;
        }
        let edge = membership.is_some_and(|p| p.edge);
        let tree = state
            .stp
            .as_ref()
            .and_then(|m| m.get(&(name.clone(), vlan)));
        let forwarding = if membership.is_none() || state.stp_unread.is_some() {
            None
        } else if let Some((status, _)) = tree {
            *status
        } else if state.stp.is_some() && !edge {
            None
        } else {
            Some(true)
        };
        Some(Attachment {
            port: name.clone(),
            edge,
            forwarding,
            span: span.clone(),
            tree: tree.map(|(_, s)| s.clone()),
        })
    };
    // Keep the keys of excluded rows for uncertain advertisements.
    let unread_macs = col.unread_macs();
    let mut neighbours = BTreeMap::new();
    for row in &col.neighbours {
        neighbours
            .entry(names.resolve(&row.interface))
            .or_insert_with(Vec::new)
            .push(row);
    }
    // Keep redundant attachments until the scenario has applied its
    // channel and spanning tree changes, including on a reused summary.
    let mut attached = BTreeMap::new();
    let fixed = super::layer2::fixed_destinations(&col.macs);
    for m in &col.macs {
        if let Ok(vlan) = u16::try_from(m.vlan)
            && t.l2.contains_key(&vlan)
            && let Some(mac) = m.mac.value()
            && (!fixed.contains(&(vlan, mac)) || super::layer2::kind(m, "static"))
            && let Some(port) = m.port.as_deref().and_then(|p| local(p, vlan, &m.span))
        {
            Arc::make_mut(
                attached
                    .entry((vlan, mac))
                    .or_insert_with(|| Arc::new(BTreeSet::new())),
            )
            .insert(port);
        }
    }
    let mut out = Vec::new();
    for (vlan, l2) in &t.l2 {
        if t.unresolved(l2.vni).is_some() {
            continue;
        }
        let Some(evi) = cfg.evis.get(&l2.vni) else {
            continue;
        };
        let Some((rd, targets)) = instance(evi, l2.vni, *vlan, default) else {
            continue;
        };
        if !sum.vlans.contains_key(vlan) {
            continue;
        }
        let Some(svi) = interfaces.get(&format!("vlan{vlan}")) else {
            continue;
        };
        let vrf = svi.vrf.as_deref().unwrap_or(DEFAULT_VRF);
        let (router_mac, tenant) = match t.l3.get(vrf) {
            Some(l3) => {
                let Ok(rmac) = &l3.rmac else {
                    continue;
                };
                let Some(p) = procs.iter().find(|p| p.vrf == vrf) else {
                    continue;
                };
                (Some(rmac.0), Some(&p.targets))
            }
            None => (None, None),
        };
        let mut spans = l2.spans.clone();
        spans.extend(evi.lines.iter().map(|x: &Lines| l.span(*x)));
        let mut seen = BTreeSet::new();
        for row in neighbours.get(&svi.name).into_iter().flatten() {
            let (Some(ip), Some(mac)) = (row.ip.value(), row.mac.as_ref().and_then(|m| m.value()))
            else {
                continue;
            };
            let Some(m) = attached.get(&(*vlan, mac)) else {
                continue;
            };
            let prefix = Prefix::host(ip);
            if !seen.insert((prefix, mac)) {
                continue;
            }
            let mut route_targets = targets.clone();
            if let Some(tenant) = tenant {
                route_targets.extend(
                    tenant
                        .evpn_export_for(RouteKey::unicast(prefix).family)
                        .iter()
                        .copied(),
                );
            }
            let mut s = spans.clone();
            s.push(row.span.clone());
            let mut gaps = Vec::new();
            if !unread_macs.is_empty() {
                gaps.push("mac_table");
                s.extend(unread_macs.iter().cloned());
            }
            let mut unread = col.unread_neighbours(&row.interface).peekable();
            if unread.peek().is_some() {
                gaps.push("neighbours");
                s.extend(unread.map(|u| u.span.clone()));
            }
            out.push(LocalBinding {
                unread: (!gaps.is_empty())
                    .then(|| format!("unread rows in {}", gaps.join(" and "))),
                ports: m.clone(),
                vlan: *vlan,
                route: MacIp {
                    key: RouteKey::evpn_mac_ip(rd, prefix),
                    mac: mac.0,
                    vni: l2.vni,
                    next_hop: Some(t.source),
                    route_targets,
                    router_mac,
                    spans: s,
                },
            });
        }
    }
    out
}

/// A MAC of the MAC table of a VLAN from a MAC/IP route of another tunnel
/// end.
pub(super) struct Remote {
    pub vlan: u16,
    pub mac: Mac,
    /// The tunnel end of the route, or the reason of an unknown route.
    pub tunnel_end: Result<IpAddr, String>,
    pub spans: Vec<SourceSpan>,
}

/// The remote MACs of the switch with the tunnel end `t` from the MAC/IP
/// routes `macs` that its process of the default VRF selects. A route to a
/// tunnel end of the switch gives no MAC.
pub(super) fn remote(l: &L<'_>, cfg: &Config, t: &Tunnel, macs: &[RemoteMac]) -> Vec<Remote> {
    let procs = &cfg.bgp_routing.processes;
    let Some(default) = procs.iter().find(|p| p.vrf == DEFAULT_VRF) else {
        return Vec::new();
    };
    let mut by_vni = BTreeMap::new();
    for m in macs {
        by_vni.entry(m.vni).or_insert_with(Vec::new).push(m);
    }
    for rows in by_vni.values_mut() {
        rows.sort_unstable_by_key(|r| r.mac);
    }
    let own = t.local_ends();
    let mut out = Vec::new();
    for (vlan, l2) in &t.l2 {
        if t.unresolved(l2.vni).is_some() {
            continue;
        }
        let Some(evi) = cfg.evis.get(&l2.vni) else {
            continue;
        };
        let Some(import) = evi
            .import
            .iter()
            .map(|v| target(v, l2.vni, default))
            .collect::<Option<BTreeSet<AdminValue>>>()
        else {
            continue;
        };
        let mut spans = l2.spans.clone();
        spans.extend(evi.lines.iter().map(|x: &Lines| l.span(*x)));
        let Some(rows) = by_vni.get(&l2.vni) else {
            continue;
        };
        for group in rows.chunk_by(|a, b| a.mac == b.mac) {
            // Distinct RDs may advertise the same MAC. Filter each
            // advertisement before deciding whether its owner is known.
            let mut matching = group.iter().filter(|m| {
                !m.route_targets.is_disjoint(&import)
                    && !m.tunnel_end.as_ref().is_ok_and(|e| own.contains(e))
            });
            let Some(first) = matching.next() else {
                continue;
            };
            let mut sources = spans.clone();
            sources.extend_from_slice(&first.spans);
            let mut end = first.tunnel_end.clone();
            let mut duplicate = false;
            for m in matching {
                duplicate = true;
                sources.extend_from_slice(&m.spans);
                if first.tunnel_end != m.tunnel_end {
                    end = Err(format!(
                        "conflicting EVPN MAC/IP ownership in VNI {}",
                        l2.vni
                    ));
                }
            }
            if duplicate {
                sources.sort_unstable();
                sources.dedup();
            }
            out.push(Remote {
                vlan: *vlan,
                mac: Mac(first.mac),
                tunnel_end: end,
                spans: sources,
            });
        }
    }
    out
}
