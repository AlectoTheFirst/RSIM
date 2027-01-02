//! The VXLAN tunnel end of an NX-OS switch: the NVE interface, the
//! `vn-segment` lines and the collected NVE sections.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{
    BridgeDomainId, FieldValue, FunctionId, Mac, Match, ObjectId, PortId, RulePredicate,
    SourceSpan, VrfId,
};
use rsim_functions::{
    AclMatch, OuterFields, RouterMacs, Rule as FRule, RuleAction, Segment, TunnelPeer, Unmatched,
    VxlanDecap, VxlanEncap,
};

use super::config::{Config, Interface, Lines, Replication};
use super::layer2::Gateway;
use super::lower::{L, iface_addr};
use super::profile::{VXLAN_ENTRY, VXLAN_GUIDE, VXLAN_UDP_PORT};
use super::state::State;
use crate::collected::Collected;

/// A layer 2 VNI of the tunnel end.
#[derive(Clone, Debug)]
pub(super) struct L2Vni {
    pub vni: u32,
    pub replication: Replication,
    pub spans: Vec<SourceSpan>,
}

/// A layer 3 VNI of the tunnel end: the VNI of a VRF for symmetric routing.
#[derive(Clone, Debug)]
pub(super) struct L3Vni {
    pub vni: u32,
    /// The SVI of the VLAN of the VNI, where a decapsulated packet enters
    /// the VRF. `None` if the switch has no such SVI.
    pub svi: Option<String>,
    /// The local router MAC, the collected MAC of the SVI, or why it is not
    /// known.
    pub rmac: Result<Mac, String>,
    /// The router MACs that the decapsulation accepts, or why they are not
    /// known: the local router MAC, and on a vPC switch with `peer-gateway`
    /// also the MAC of the same SVI of the vPC peer.
    pub accept: Result<Vec<Mac>, String>,
    pub spans: Vec<SourceSpan>,
}

/// The tunnel end of a switch that the lowering makes exact.
#[derive(Clone, Debug)]
pub(super) struct Tunnel {
    /// The name of the NVE interface, for example `nve1`.
    pub nve: String,
    /// The source interface of the tunnel end.
    pub source_if: String,
    /// The VRF of the source interface, the VRF of the underlay.
    pub underlay: String,
    pub source: IpAddr,
    /// The source of a routed packet to a layer 3 VNI: the primary address
    /// with `advertise-pip` on a vPC switch, else `source`.
    pub routed_source: IpAddr,
    pub spans: Vec<SourceSpan>,
    /// The layer 2 VNI of each VLAN.
    pub l2: BTreeMap<u16, L2Vni>,
    /// The layer 3 VNI of each VRF.
    pub l3: BTreeMap<String, L3Vni>,
    observations: std::sync::Arc<BTreeMap<u32, rsim_functions::VniObservation>>,
    /// An inactive segment can still be selected by a collected remote MAC.
    /// Keep its evidence for the failed unicast encapsulation only.
    inactive_l2: BTreeMap<u16, u32>,
    /// Evidence for VNIs excluded from the receiving table.
    inactive_l3: Vec<SourceSpan>,
    /// Rows grouped by tunnel address. A missing section affects all peers.
    peers: Result<BTreeMap<IpAddr, Peer>, String>,
    /// The ingress replication peers of each VNI, if the section was
    /// collected.
    pub ir: Option<Result<super::state::IrPeers, String>>,
    partial_ir: BTreeMap<u32, super::state::PartialIr>,
    /// The router MAC of a peer tunnel end of the twin in each VRF of a
    /// layer 3 VNI, or why it is not known. A device of an add-device layer
    /// has each peer of the twin. Another device has each peer on a device
    /// of an add-device layer.
    pub twin_rmacs: BTreeMap<IpAddr, BTreeMap<String, Result<Mac, String>>>,
    /// The source spans of the router MACs of `twin_rmacs`.
    pub twin_spans: Vec<SourceSpan>,
}

/// Keep all reports for one peer. A missing state or MAC cannot overrule
/// a reported value. Two incompatible values need separate reconciliation.
#[derive(Clone, Debug, Default)]
struct Peer {
    changed: bool,
    states: BTreeSet<bool>,
    macs: BTreeSet<Mac>,
    spans: Vec<SourceSpan>,
}

impl Peer {
    fn up(&self, address: IpAddr) -> Result<bool, String> {
        if self.changed {
            return Err(format!("NVE peer {address}: {TUNNEL_CHANGED}"));
        }
        match (self.states.first(), self.states.last()) {
            (Some(first), Some(last)) if first == last => Ok(*first),
            (Some(_), _) => Err(format!(
                "conflicting Up and Down reports for NVE peer {address}"
            )),
            _ => Err(format!("state of NVE peer {address} not known")),
        }
    }

    fn router_mac(&self, address: IpAddr) -> Option<Result<Mac, String>> {
        let mac = self.macs.first()?;
        Some(self.up(address).and_then(|up| {
            if !up {
                Err(format!("NVE peer {address} down"))
            } else if self.macs.len() > 1 {
                Err(format!("conflicting router MACs for NVE peer {address}"))
            } else {
                Ok(*mac)
            }
        }))
    }
}

/// One copy per listed address, with the cause if its status is unresolved.
type Copies = Vec<(IpAddr, Option<String>)>;

impl Tunnel {
    pub(super) fn unresolved(&self, vni: u32) -> Option<&str> {
        self.observations.get(&vni)?.unresolved.as_deref()
    }

    fn peer(&self, address: IpAddr, vni: Option<u32>) -> Result<bool, String> {
        let peers = self
            .peers
            .as_ref()
            .map_err(|why| format!("NVE peer {address}: {why}"))?;
        match peers.get(&address) {
            Some(p) => p.up(address),
            None => Err(match vni {
                Some(vni) => {
                    format!("ingress replication peer {address} of VNI {vni} not in the NVE peers")
                }
                None => format!("NVE peer {address} not in the NVE peers"),
            }),
        }
    }

    fn peer_spans(&self, address: IpAddr) -> &[SourceSpan] {
        self.peers
            .as_ref()
            .ok()
            .and_then(|ps| ps.get(&address))
            .map_or(&[], |p| p.spans.as_slice())
    }

    /// Flood forwarding and election membership use the same per-VNI
    /// replication list and operational peer state. A missing list leaves
    /// the fanout unknown. A missing peer affects just one copy.
    fn ingress_copies(&self, x: &L2Vni) -> Result<Copies, String> {
        let vni = (x.replication == Replication::Ingress).then_some(x.vni);
        let mut copies = Vec::new();
        let mut seen = BTreeSet::new();
        let mut include = |address: IpAddr| {
            if seen.insert(address) {
                match self.peer(address, vni) {
                    Ok(false) => {}
                    Ok(true) => copies.push((address, None)),
                    Err(why) => copies.push((address, Some(why))),
                }
            }
        };
        match &x.replication {
            Replication::Static(ps) => {
                for &p in ps {
                    include(p);
                }
            }
            Replication::Ingress => {
                for (p, _) in ir_peers(self, x.vni)? {
                    include(*p);
                }
            }
            Replication::Multicast(g) => return Err(format!("multicast group {g} not read")),
            Replication::Unstated => return Err(format!("VNI {}: replication not stated", x.vni)),
        }
        Ok(copies)
    }

    /// The addresses of the tunnel end that a routed packet goes to, in
    /// order and with no repeat.
    pub(super) fn routed_ends(&self) -> Vec<IpAddr> {
        let mut ends = vec![self.source, self.routed_source];
        ends.sort();
        ends.dedup();
        ends
    }

    /// The destinations of the VXLAN packets that the tunnel end takes: the
    /// addresses of [`Tunnel::routed_ends`] and the multicast group of each
    /// layer 2 VNI, in order and with no repeat.
    pub(super) fn local_ends(&self) -> Vec<IpAddr> {
        let mut ends = self.routed_ends();
        ends.extend(self.l2.values().filter_map(|x| match &x.replication {
            Replication::Multicast(g) => group(g),
            Replication::Ingress | Replication::Static(_) | Replication::Unstated => None,
        }));
        ends.sort();
        ends.dedup();
        ends
    }
}

/// The ingress replication peers of the VNI `vni`, or why they are not
/// known. A section that is not collected, a section that is not read and
/// a VNI with no row give the reason.
fn ir_peers(t: &Tunnel, vni: u32) -> Result<&[(IpAddr, SourceSpan)], String> {
    if let Some(partial) = t.partial_ir.get(&vni) {
        return Ok(&partial.known);
    }
    let base = format!("ingress replication peer list for VNI {vni} not collected");
    match &t.ir {
        None => Err(base),
        Some(Err(why)) => Err(format!("{base}: {why}")),
        Some(Ok(m)) => match m.get(&vni) {
            None => Err(base),
            Some(Err(why)) => Err(format!("{base}: {why}")),
            Some(Ok(ps)) => Ok(ps),
        },
    }
}

/// The plan of the tunnel end of a switch.
#[derive(Clone, Debug)]
pub(super) enum Plan {
    /// The switch has no tunnel end that forwards.
    None,
    Exact(Box<Tunnel>),
    /// The tunnel end exists, and the lowering cannot make it exact.
    /// `underlay` is the VRF of the source interface.
    Unknown {
        nve: String,
        why: String,
        lines: Lines,
        problem: Option<SourceSpan>,
        underlay: String,
    },
}

impl Plan {
    /// The VRF of the underlay: the VRF of the source interface, or the
    /// default VRF with no tunnel end.
    pub(super) fn underlay(&self) -> &str {
        match self {
            Plan::None => super::lower::DEFAULT_VRF,
            Plan::Exact(t) => &t.underlay,
            Plan::Unknown { underlay, .. } => underlay,
        }
    }
}

/// The plan of the tunnel end from the config, the collected state and the
/// active layer 3 interfaces. A device of an add-device layer has no
/// collected state, and its config gives the state of each VNI. `ends` gives
/// the router MACs of the tunnel ends of the twin. A change to this
/// switch's tunnel end can affect all its peers. A remote edit only
/// invalidates rows that depend on the edited transport addresses.
#[allow(clippy::too_many_arguments)]
pub(super) fn plan(
    cfg: &Config,
    st: &State,
    active: &[Interface],
    gws: &BTreeMap<String, Gateway>,
    vpc_peer: Option<&crate::links::VpcPeer>,
    ends: &BTreeMap<IpAddr, crate::links::TunnelEnd>,
    added: bool,
    changed: bool,
    changed_peers: &BTreeSet<IpAddr>,
    l: &mut L<'_>,
) -> Plan {
    let Some(n) = &cfg.nve else {
        return Plan::None;
    };
    let underlay = n
        .source
        .as_ref()
        .and_then(|(src, _)| {
            cfg.interfaces
                .iter()
                .find(|i| i.name.eq_ignore_ascii_case(src))
        })
        .and_then(|i| i.vrf.clone())
        .unwrap_or_else(|| super::lower::DEFAULT_VRF.to_string());
    let unknown = |why: String| Plan::Unknown {
        nve: n.name.clone(),
        why,
        lines: n.lines,
        problem: st.nve_vni_problem.clone(),
        underlay: underlay.clone(),
    };
    let admin = n
        .admin_up
        .or_else(|| st.interfaces.get(&n.name).and_then(|s| s.admin_up));
    match admin {
        Some(false) => return Plan::None,
        None => return unknown("NVE interface admin state not known".into()),
        Some(true) => {}
    }
    if !n.unhandled.is_empty() {
        return unknown(format!("options not lowered: {}", n.unhandled.join(", ")));
    }
    if !n.bgp {
        let needs_bgp = n
            .members
            .iter()
            .any(|m| m.l3 || matches!(m.replication, Replication::Ingress))
            || matches!(n.global, Some(Replication::Ingress));
        if needs_bgp {
            return unknown("tunnel end with no BGP host reachability not lowered".into());
        }
    }
    let Some((src, src_lines)) = &n.source else {
        return unknown("NVE interface with no source interface".into());
    };
    if underlay != super::lower::DEFAULT_VRF && !cfg.vrfs.contains_key(&underlay) {
        return unknown(format!(
            "VRF {underlay} of the source interface {src} not configured"
        ));
    }
    let vpc = super::layer2::vpc_ok(cfg, st);
    let source = match source_address(active, src, vpc) {
        Ok(a) => a,
        Err(why) => return unknown(why),
    };
    let mut spans = vec![l.span(n.lines), l.span(*src_lines)];
    let routed_source = match (vpc, cfg.advertise_pip) {
        (true, Some(lines)) => {
            spans.push(l.span(lines));
            let primary = active
                .iter()
                .find(|i| i.name.eq_ignore_ascii_case(src))
                .and_then(|i| i.addresses.iter().find(|a| !a.secondary))
                .and_then(|a| iface_addr(&a.prefix));
            match primary {
                Some((a, _)) => a,
                None => {
                    return unknown(format!("source interface {src} with no primary address"));
                }
            }
        }
        _ => source,
    };
    if let Some(i) = active.iter().find(|i| i.name.eq_ignore_ascii_case(src)) {
        spans.push(l.span(i.lines));
    }
    let by_vni: BTreeMap<u32, (u16, Lines)> = cfg
        .segments
        .iter()
        .map(|(v, (vni, lines))| (*vni, (*v, *lines)))
        .collect();
    // Each switch has one NVE in this profile. Preserve all rows of
    // this observation and never choose between contradictory reports
    // by their input order.
    let mut rows = BTreeMap::<u32, Vec<&super::state::NveVni>>::new();
    if let Some(table) = &st.nve_vnis {
        match table {
            Err(why) => {
                l.note(why.clone());
                return unknown(why.clone());
            }
            Ok(entries) => {
                for row in entries {
                    if row
                        .interface
                        .as_ref()
                        .is_none_or(|i| i.eq_ignore_ascii_case(&n.name))
                    {
                        rows.entry(row.vni).or_default().push(row);
                    }
                }
            }
        }
    }
    let mut observations = BTreeMap::new();
    let mut active_vni = |vni: u32, spans: &mut Vec<SourceSpan>, l: &mut L<'_>| {
        let mut unresolved = None;
        if st.nve_vnis.is_some() {
            let Some(reports) = rows.get(&vni) else {
                l.note(format!("VNI {vni}: not in the collected VNIs"));
                return false;
            };
            spans.extend(reports.iter().map(|r| r.span.clone()));
            let states: BTreeSet<bool> = reports.iter().filter_map(|r| r.up).collect();
            match (states.first(), states.last()) {
                (Some(false), Some(false)) => {
                    let why = format!("VNI {vni}: collected state not up");
                    l.note(why.clone());
                    observations.insert(
                        vni,
                        rsim_functions::VniObservation {
                            spans: spans.clone(),
                            unresolved: Some(why),
                        },
                    );
                    return false;
                }
                (Some(true), Some(true)) => {}
                (None, None) => unresolved = Some(format!("state of VNI {vni} not known")),
                _ => unresolved = Some(format!("conflicting Up and Down reports for VNI {vni}")),
            }
            if let Some(why) = &unresolved {
                l.note(why.clone());
            }
        }
        observations.insert(
            vni,
            rsim_functions::VniObservation {
                spans: spans.clone(),
                unresolved,
            },
        );
        true
    };
    let mut inactive_l3 = Vec::new();
    let mut inactive_l2 = BTreeMap::new();
    let mut l2 = BTreeMap::new();
    for m in n.members.iter().filter(|m| !m.l3) {
        let Some((vlan, seg_lines)) = by_vni.get(&m.vni) else {
            l.note(format!("VNI {}: no VLAN has it as its vn-segment", m.vni));
            continue;
        };
        let mut vspans = vec![l.span(m.lines), l.span(*seg_lines)];
        if !active_vni(m.vni, &mut vspans, l) {
            if rows.contains_key(&m.vni) {
                inactive_l2.insert(*vlan, m.vni);
            }
            inactive_l3.extend(vspans);
            continue;
        }
        let replication = match (&m.replication, &n.global) {
            (Replication::Unstated, Some(g)) => g.clone(),
            (r, _) => r.clone(),
        };
        if let Replication::Multicast(g) = &replication
            && group(g).is_none()
        {
            return unknown(format!("VNI {}: multicast group {g} not read", m.vni));
        }
        l2.insert(
            *vlan,
            L2Vni {
                vni: m.vni,
                replication,
                spans: vspans,
            },
        );
    }
    let mut l3 = BTreeMap::new();
    for m in n.members.iter().filter(|m| m.l3) {
        let Some((vrf, (_, vrf_lines))) = cfg.vrf_vnis.iter().find(|(_, (v, _))| *v == m.vni)
        else {
            l.note(format!("VNI {}: no VRF has it as its vni", m.vni));
            continue;
        };
        let mut vspans = vec![l.span(m.lines), l.span(*vrf_lines)];
        if !active_vni(m.vni, &mut vspans, l) {
            inactive_l3.extend(vspans);
            continue;
        }
        let svi = by_vni.get(&m.vni).and_then(|(v, seg_lines)| {
            let i = active.iter().find(|i| {
                super::layer2::svi_vlan(&i.name) == Some(*v)
                    && i.vrf.as_deref() == Some(vrf.as_str())
            })?;
            vspans.push(l.span(*seg_lines));
            vspans.push(l.span(i.lines));
            Some(i.name.clone())
        });
        if svi.is_none() {
            l.note(format!(
                "VNI {}: no active SVI in VRF {vrf} for its VLAN",
                m.vni
            ));
        }
        let local = match &svi {
            None => Err(format!("VNI {}: no active SVI in VRF {vrf}", m.vni)),
            Some(s) => match gws.get(s).and_then(|g| g.svi_mac.clone()) {
                Some((mac, span)) => Ok((s, mac, span)),
                None => Err(format!("VNI {}: no collected MAC of {s}", m.vni)),
            },
        };
        // A vPC switch accepts the router MAC of its peer only with
        // `peer-gateway`. The Cisco Nexus 9000 Series NX-OS VXLAN
        // Configuration Guide, Releases 9.3(x) to 10.6(x), section "vPC
        // Considerations for VXLAN Deployment", states "The vPC
        // peer-gateway feature must be enabled on both peers to facilitate
        // NVE RMAC/VMAC programming on both peers."
        let peer_gateway = cfg.vpc_domain.as_ref().filter(|d| d.peer_gateway);
        let (rmac, accept) = match (&n.virtual_rmac, vpc, local) {
            (Some(_), _, _) => {
                let why = "advertise virtual-rmac not lowered".to_string();
                (Err(why.clone()), Err(why))
            }
            (None, _, Err(why)) => (Err(why.clone()), Err(why)),
            (None, false, Ok((_, mac, span))) => {
                vspans.push(span);
                (Ok(mac), Ok(vec![mac]))
            }
            (None, true, Ok((s, mac, span))) => {
                let peer = vpc_peer.and_then(|p| p.svi_macs.get(s.as_str()).copied());
                match (peer_gateway, peer) {
                    (Some(d), Some(pm)) => {
                        vspans.push(span);
                        vspans.push(l.span(d.lines));
                        let mut macs = vec![mac, pm];
                        macs.sort();
                        macs.dedup();
                        (Ok(mac), Ok(macs))
                    }
                    (None, _) => {
                        let why = format!(
                            "VNI {}: router MAC of a vPC tunnel end with no peer-gateway not known",
                            m.vni
                        );
                        (Err(why.clone()), Err(why))
                    }
                    (Some(_), None) => {
                        vspans.push(span);
                        let why = format!("VNI {}: no collected MAC of {s} on the vPC peer", m.vni);
                        (Ok(mac), Err(why))
                    }
                }
            }
        };
        l3.insert(
            vrf.clone(),
            L3Vni {
                vni: m.vni,
                svi,
                rmac,
                accept,
                spans: vspans,
            },
        );
    }
    for x in l3.values_mut() {
        if let Some(why) = observations.get(&x.vni).and_then(|o| o.unresolved.as_ref()) {
            x.rmac = Err(why.clone());
            x.accept = Err(why.clone());
        }
    }
    if st.nve_vnis.is_none() {
        if !added {
            return unknown("no NVE VNI section, state of the VNIs not known".into());
        }
        l.note("device of an add-device layer, each member VNI up".into());
    }
    // A static replication list identifies destinations. Only the peer
    // table establishes which tunnels are operational.
    let peers = match &st.nve_peers {
        _ if changed && !added => Err(TUNNEL_CHANGED.to_string()),
        None => Err("no NVE peer section, flood peers not known".to_string()),
        Some(Err(why)) => Err(why.clone()),
        Some(Ok(ps)) => {
            let mut rows = BTreeMap::<_, Peer>::new();
            for p in ps {
                let peer = rows.entry(p.address).or_default();
                peer.changed = changed_peers.contains(&p.address);
                peer.states.extend(p.up);
                peer.macs.extend(p.router_mac);
                peer.spans.push(p.span.clone());
            }
            Ok(rows)
        }
    };
    // Preserve the measured router MAC for an unchanged pair.
    let twin_ends: Vec<(&IpAddr, &crate::links::TunnelEnd)> = ends
        .iter()
        .filter(|(a, e)| {
            (added || changed || e.added || changed_peers.contains(a)) && **a != routed_source
        })
        .collect();
    let twin_spans = twin_ends
        .iter()
        .flat_map(|(_, e)| e.spans.iter().cloned())
        .collect();
    let twin_rmacs = twin_ends
        .into_iter()
        .map(|(a, e)| {
            let by_vrf = l3
                .iter()
                .map(|(vrf, x): (&String, &L3Vni)| {
                    let m = e.router_macs.get(&x.vni).cloned().unwrap_or_else(|| {
                        Err(format!("no layer 3 VNI {} on the tunnel end", x.vni))
                    });
                    (vrf.clone(), m)
                })
                .collect();
            (*a, by_vrf)
        })
        .collect();
    Plan::Exact(Box::new(Tunnel {
        nve: n.name.clone(),
        source_if: src.clone(),
        underlay: underlay.clone(),
        source,
        routed_source,
        spans,
        l2,
        l3,
        observations: std::sync::Arc::new(observations),
        inactive_l3,
        inactive_l2,
        peers,
        ir: st.nve_ir.clone(),
        partial_ir: st.partial_ir.clone(),
        twin_rmacs,
        twin_spans,
    }))
}

/// The reason of the NVE peers of a switch of a twin in which a layer
/// changes a tunnel end.
const TUNNEL_CHANGED: &str = "NVE peer state not known after a layer changes a tunnel end";

/// The multicast group of a `mcast-group` value, or `None` for a value that
/// is not one multicast address.
fn group(g: &str) -> Option<IpAddr> {
    g.parse::<IpAddr>().ok().filter(IpAddr::is_multicast)
}

/// The tunnel end address of the source interface `src`. On a switch of a
/// lowered vPC domain, it is the secondary address, which both switches of
/// the pair share; else it is the primary address.
fn source_address(active: &[Interface], src: &str, vpc: bool) -> Result<IpAddr, String> {
    let i = active
        .iter()
        .find(|i| i.name.eq_ignore_ascii_case(src))
        .ok_or_else(|| format!("source interface {src} not active"))?;
    let first = |secondary: bool| {
        i.addresses
            .iter()
            .find(|a| a.secondary == secondary)
            .and_then(|a| iface_addr(&a.prefix))
            .map(|x| x.0)
    };
    match (first(false), first(true), vpc) {
        (_, Some(s), true) => Ok(s),
        (_, Some(_), false) => Err(format!(
            "source interface {src} with a secondary address, no lowered vPC domain"
        )),
        (Some(_), None, true) => Err(format!(
            "source interface {src} of a vPC switch with no secondary address"
        )),
        (Some(p), None, false) => Ok(p),
        (None, None, _) => Err(format!("source interface {src} with no address")),
    }
}

/// The tunnel facts of the switch for the link join: the address of the
/// source interface, the peers of the NVE section and of the MAC table, the
/// layer 2 VNI of each VLAN, and from the plan `tunnel` the address of the
/// routed packets and the local router MAC of each layer 3 VNI. `None` with
/// no NVE interface or with one that is shut down.
pub(super) fn summary(
    cfg: &Config,
    st: &State,
    active: &[Interface],
    col: &Collected,
    tunnel: &Plan,
    added: bool,
) -> Option<crate::links::TunnelSummary> {
    let n = cfg.nve.as_ref()?;
    if n.admin_up == Some(false) {
        return None;
    }
    let vpc = super::layer2::vpc_ok(cfg, st);
    let address = n
        .source
        .as_ref()
        .and_then(|(src, _)| source_address(active, src, vpc).ok());
    let rows = st.nve_peers.iter().flatten().flatten();
    let mut peers: BTreeSet<IpAddr> = rows
        .clone()
        .filter(|p| p.up != Some(false))
        .map(|p| p.address)
        .collect();
    let mut references: BTreeSet<IpAddr> = rows
        .filter(|p| p.up == Some(false))
        .map(|p| p.address)
        .collect();
    if let Plan::Exact(t) = tunnel {
        for x in t.l2.values() {
            match &x.replication {
                Replication::Ingress => {
                    if let Ok(rows) = ir_peers(t, x.vni) {
                        references.extend(rows.iter().map(|(address, _)| *address));
                    }
                }
                Replication::Static(ps) => references.extend(ps),
                _ => {}
            }
        }
    }
    peers.extend(
        col.read_macs()
            .iter()
            .filter_map(|r| tunnel_port(&n.name, r.port.as_deref()?)),
    );
    let by_vni: BTreeMap<u32, u16> = cfg
        .segments
        .iter()
        .map(|(v, (vni, _))| (*vni, *v))
        .collect();
    let segments: BTreeMap<u16, u32> = n
        .members
        .iter()
        .filter(|m| !m.l3)
        .filter_map(|m| Some((*by_vni.get(&m.vni)?, m.vni)))
        .collect();
    let (routed, router_macs, router_mac_spans) = match tunnel {
        Plan::Exact(t) => (
            Some(t.routed_source),
            t.l3.values().map(|x| (x.vni, x.rmac.clone())).collect(),
            t.l3.values()
                .flat_map(|x| x.spans.iter().cloned())
                .collect(),
        ),
        Plan::None | Plan::Unknown { .. } => (None, BTreeMap::new(), Vec::new()),
    };
    use crate::links::Flood;
    let mut flood = BTreeMap::new();
    for (&v, &id) in &segments {
        let mut spans = Vec::new();
        let destinations = match tunnel {
            Plan::None => Flood::Down,
            Plan::Unknown { why, .. } => Flood::Unknown(why.clone()),
            Plan::Exact(t) => {
                if let Some(x) = t.l2.get(&v) {
                    spans.extend_from_slice(&x.spans);
                    spans.extend_from_slice(&t.spans);
                    if let Some(why) = t.unresolved(x.vni) {
                        flood.insert(v, (Flood::Unknown(why.to_owned()), spans));
                        continue;
                    }
                    let copies = match &x.replication {
                        Replication::Ingress | Replication::Static(_) => {
                            if x.replication == Replication::Ingress
                                && let Ok(rows) = ir_peers(t, x.vni)
                            {
                                spans.extend(rows.iter().map(|(_, s)| s.clone()));
                            }
                            t.ingress_copies(x).map(|copies| {
                                let mut up = BTreeSet::new();
                                let mut unresolved = BTreeMap::new();
                                for (address, why) in copies {
                                    spans.extend_from_slice(t.peer_spans(address));
                                    if let Some(why) = why {
                                        unresolved.insert(address, why);
                                    } else {
                                        up.insert(address);
                                    }
                                }
                                let missing = if x.replication == Replication::Ingress
                                    && let Some(partial) = t.partial_ir.get(&x.vni)
                                {
                                    spans.push(partial.span.clone());
                                    let down = t
                                        .peers
                                        .iter()
                                        .flatten()
                                        .filter_map(|(&p, evidence)| {
                                            (evidence.up(p) == Ok(false)).then_some(p)
                                        })
                                        .collect();
                                    Some((
                                        down,
                                        format!(
                                            "VNI {} has unread replication addresses at {:?}",
                                            x.vni, partial.missing
                                        ),
                                    ))
                                } else {
                                    None
                                };
                                if unresolved.is_empty() && missing.is_none() {
                                    Flood::Peers(up)
                                } else {
                                    Flood::PartialPeers {
                                        up,
                                        unresolved,
                                        missing,
                                    }
                                }
                            })
                        }
                        Replication::Multicast(g) => group(g)
                            .map(Flood::Multicast)
                            .ok_or_else(|| format!("multicast group {g} not read")),
                        Replication::Unstated => Err(format!("VNI {id} replication not stated")),
                    };
                    copies.unwrap_or_else(Flood::Unknown)
                } else {
                    Flood::Down
                }
            }
        };
        flood.insert(v, (destinations, spans));
    }
    Some(crate::links::TunnelSummary {
        flood,
        address,
        peers,
        references,
        segments,
        routed,
        router_macs,
        router_mac_spans,
        added,
    })
}

/// The peer tunnel end of a MAC table port such as `nve1(192.0.2.2)`.
pub(super) fn tunnel_port(nve: &str, port: &str) -> Option<IpAddr> {
    let rest = port.strip_prefix(nve)?;
    rest.strip_prefix('(')?
        .strip_suffix(')')?
        .trim()
        .parse()
        .ok()
}

/// True for the name of a tunnel port of the NVE interface `nve`: the
/// interface itself or a port with a peer.
pub(super) fn is_tunnel(nve: &str, port: &str) -> bool {
    port == nve || tunnel_port(nve, port).is_some()
}

/// The functions of the tunnel end in the layer 2 part, with the ports of
/// the tunnel in the flood of each VLAN.
pub(super) struct Layer2 {
    /// The egress function of each tunnel port.
    pub egress: BTreeMap<PortId, FunctionId>,
    /// The tunnel ports of the flood of each bridge domain.
    pub flood: BTreeMap<BridgeDomainId, Vec<(PortId, FunctionId)>>,
}

impl L<'_> {
    fn deny(&mut self, f: &str, why: &str, span: SourceSpan) {
        let rule = FRule::new(why, RulePredicate::exact(Match::any()), RuleAction::Deny)
            .with_span(span.clone());
        let acl = ObjectId::new(format!("{}:{f}", self.dev));
        self.add(AclMatch {
            meta: self.meta(f, vec![span]),
            acl,
            rules: vec![rule],
            default: RuleAction::Deny,
            next: self.id(f),
            skips_local: false,
        });
    }

    /// The encapsulation and the flood copies of the tunnel end. `bd` gives
    /// the bridge domain of a VLAN.
    pub(super) fn vxlan_layer2(
        &mut self,
        plan: &Plan,
        col: &Collected,
        bd: &dyn Fn(u16) -> BridgeDomainId,
        remote: &BTreeSet<IpAddr>,
    ) -> Layer2 {
        let mut out = Layer2 {
            egress: BTreeMap::new(),
            flood: BTreeMap::new(),
        };
        match plan {
            Plan::None => {}
            Plan::Unknown {
                nve,
                why,
                lines,
                problem,
                ..
            } => {
                let f = "vxlan/unknown";
                let mut s = self.sink(f, format!("{nve}: {why}"), self.span(*lines));
                s.meta.provenance.extend(problem.iter().cloned());
                self.add(s);
                let id = self.id(f);
                for r in col.read_macs() {
                    if let Some(p) = r.port.as_deref().filter(|p| is_tunnel(nve, p)) {
                        out.egress.insert(PortId::new(p), id.clone());
                    }
                }
                for v in self.cfg.segments.keys() {
                    out.flood
                        .entry(bd(*v))
                        .or_default()
                        .push((PortId::new(nve), id.clone()));
                }
            }
            Plan::Exact(t) => {
                let vnis: BTreeMap<Segment, u32> =
                    t.l2.iter()
                        .map(|(v, x)| (Segment::BridgeDomain(bd(*v)), x.vni))
                        .chain(
                            t.inactive_l2
                                .iter()
                                .map(|(v, vni)| (Segment::BridgeDomain(bd(*v)), *vni)),
                        )
                        .collect();
                let mut peers: BTreeSet<IpAddr> = col
                    .macs
                    .iter()
                    .filter_map(|r| tunnel_port(&t.nve, r.port.as_deref()?))
                    .collect();
                peers.extend(
                    t.peers
                        .iter()
                        .flatten()
                        .filter_map(|(&p, evidence)| (evidence.up(p) == Ok(true)).then_some(p)),
                );
                peers.extend(remote);
                // The span of the ingress replication row of each VNI that
                // names a peer.
                let mut ir_spans: BTreeMap<IpAddr, Vec<SourceSpan>> = BTreeMap::new();
                for x in t.l2.values() {
                    if x.replication == Replication::Ingress
                        && let Ok(ps) = ir_peers(t, x.vni)
                    {
                        for (p, s) in ps {
                            ir_spans.entry(*p).or_default().push(s.clone());
                        }
                    } else if let Replication::Static(ps) = &x.replication {
                        for p in ps {
                            peers.insert(*p);
                            if let Some(s) = x.spans.first() {
                                ir_spans.entry(*p).or_default().push(s.clone());
                            }
                        }
                    }
                }
                for peer in &peers {
                    let f = format!("vxlan/encap/{peer}");
                    let mut spans = t.spans.clone();
                    spans.extend_from_slice(t.peer_spans(*peer));
                    spans.extend(ir_spans.get(peer).into_iter().flatten().cloned());
                    let not_up = match t.peer(*peer, None) {
                        Ok(true) => None,
                        Ok(false) => Some(format!("NVE peer {peer} down")),
                        Err(why) => Some(why),
                    };
                    if let Some(why) = not_up {
                        let mut s = self.sink(&f, why, t.spans[0].clone());
                        s.meta.provenance = spans;
                        self.add(s);
                        out.egress
                            .insert(PortId::new(format!("{}({peer})", t.nve)), self.id(&f));
                        continue;
                    }
                    let meta = self.meta(&f, spans);
                    let next = self.id(VXLAN_ENTRY);
                    self.add(VxlanEncap {
                        observations: t.observations.clone(),
                        meta,
                        source: t.source,
                        peer: TunnelPeer::Fixed(*peer),
                        vnis: vnis.clone(),
                        outer: outer(),
                        overhead: super::profile::VXLAN_OVERHEAD,
                        underlay: VrfId::new(&t.underlay),
                        next,
                        router_macs: None,
                    });
                    out.egress
                        .insert(PortId::new(format!("{}({peer})", t.nve)), self.id(&f));
                }
                let mut groups: BTreeSet<IpAddr> = BTreeSet::new();
                for (v, x) in &t.l2 {
                    if let Some(why) = t.unresolved(x.vni) {
                        let f = format!("vxlan/flood/vlan{v}");
                        let mut sink = self.sink(&f, why.to_owned(), x.spans[0].clone());
                        sink.meta.provenance.extend_from_slice(&x.spans[1..]);
                        self.add(sink);
                        out.flood
                            .entry(bd(*v))
                            .or_default()
                            .push((PortId::new(&t.nve), self.id(&f)));
                        continue;
                    }
                    let group = match &x.replication {
                        Replication::Multicast(g) => group(g),
                        Replication::Ingress | Replication::Static(_) | Replication::Unstated => {
                            None
                        }
                    };
                    if let Some(g) = group {
                        let f = format!("vxlan/encap/{g}");
                        if groups.insert(g) {
                            let mut spans = t.spans.clone();
                            spans.extend(x.spans.iter().cloned());
                            let meta = self.meta(&f, spans);
                            let next = self.id("vxlan/mroute");
                            self.add(VxlanEncap {
                                observations: t.observations.clone(),
                                meta,
                                source: t.source,
                                peer: TunnelPeer::Fixed(g),
                                vnis: vnis.clone(),
                                outer: outer(),
                                overhead: super::profile::VXLAN_OVERHEAD,
                                underlay: VrfId::new(&t.underlay),
                                next,
                                router_macs: None,
                            });
                        }
                        out.flood
                            .entry(bd(*v))
                            .or_default()
                            .push((PortId::new(format!("{}({g})", t.nve)), self.id(&f)));
                        continue;
                    }
                    let copies = out.flood.entry(bd(*v)).or_default();
                    match t.ingress_copies(x) {
                        Ok(ps) => {
                            for (address, why) in ps {
                                let f = if let Some(why) = why {
                                    let f = format!("vxlan/flood/vlan{v}/{address}");
                                    let mut sink = self.sink(&f, why, t.spans[0].clone());
                                    sink.meta.provenance.extend_from_slice(&x.spans);
                                    sink.meta
                                        .provenance
                                        .extend_from_slice(t.peer_spans(address));
                                    // Every destination in this list comes from one VNI row.
                                    if x.replication == Replication::Ingress
                                        && let Ok([(_, span), ..]) = ir_peers(t, x.vni)
                                    {
                                        sink.meta.provenance.push(span.clone());
                                    }
                                    self.add(sink);
                                    f
                                } else {
                                    format!("vxlan/encap/{address}")
                                };
                                copies.push((
                                    PortId::new(format!("{}({address})", t.nve)),
                                    self.id(&f),
                                ));
                            }
                            if x.replication == Replication::Ingress
                                && let Some(partial) = t.partial_ir.get(&x.vni)
                            {
                                for i in &partial.missing {
                                    let f = format!("vxlan/flood/vlan{v}/unread/{i}");
                                    let why = format!("peer {i} of VNI {} has no address", x.vni);
                                    let sink = self.sink(&f, why, partial.span.clone());
                                    self.add(sink);
                                    copies.push((
                                        PortId::new(format!("{}(unread peer {i})", t.nve)),
                                        self.id(&f),
                                    ));
                                }
                            }
                        }
                        Err(why) => {
                            let f = format!("vxlan/flood/vlan{v}");
                            let span = x
                                .spans
                                .first()
                                .cloned()
                                .unwrap_or_else(|| self.span(Lines::default()));
                            let s = self.sink(&f, why, span);
                            self.add(s);
                            copies.push((PortId::new(&t.nve), self.id(&f)));
                        }
                    }
                }
            }
        }
        out
    }

    /// The MAC lookup and the flood of a frame out of the tunnel: a frame
    /// does not go back into the tunnel. Gives the decapsulation of the
    /// tunnel end, or `None` if the switch has no tunnel end. With
    /// `no_mac_table`, a frame that the MAC lookup does not find gives
    /// `Unknown`, except a broadcast frame.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn vxlan_split_horizon(
        &mut self,
        plan: &Plan,
        tables: &BTreeMap<BridgeDomainId, BTreeMap<rsim_core::Mac, rsim_functions::MacEntry>>,
        egress: &BTreeMap<PortId, FunctionId>,
        flood: &BTreeMap<BridgeDomainId, Vec<(PortId, FunctionId)>>,
        bd: &dyn Fn(u16) -> BridgeDomainId,
        no_mac_table: bool,
    ) {
        let Plan::Exact(t) = plan else {
            return;
        };
        if t.l2.is_empty() {
            return;
        }
        let f = "vxlan/split-horizon";
        self.deny(f, "split horizon of the tunnel", t.spans[0].clone());
        let deny = self.id(f);
        let egress_t: BTreeMap<PortId, FunctionId> = egress
            .iter()
            .map(|(p, id)| {
                if is_tunnel(&t.nve, p.as_str()) {
                    (p.clone(), deny.clone())
                } else {
                    (p.clone(), id.clone())
                }
            })
            .collect();
        let flood_t: BTreeMap<BridgeDomainId, Vec<(PortId, FunctionId)>> =
            t.l2.keys()
                .map(|v| {
                    let ports = flood
                        .get(&bd(*v))
                        .map(|ps| {
                            ps.iter()
                                .filter(|(p, _)| !is_tunnel(&t.nve, p.as_str()))
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default();
                    (bd(*v), ports)
                })
                .collect();
        let miss = if no_mac_table {
            self.mac_miss("flood-tunnel")
        } else {
            self.id("flood-tunnel")
        };
        let meta = self.meta("mac-tunnel", t.spans.clone());
        self.add(rsim_functions::MacLookup {
            stacked: Default::default(),
            meta,
            tables: tables.into(),
            egress: egress_t,
            flood: miss,
            hairpin: BTreeSet::new(),
            blocked: BTreeMap::new(),
        });
        let meta = self.meta("flood-tunnel", t.spans.clone());
        self.add(rsim_functions::Flood {
            stacked: Default::default(),
            meta,
            ports: flood_t,
        });
    }

    /// The decapsulation at the local delivery of the switch, or `None` if
    /// the switch has no tunnel end. `local` is the function of the other
    /// packets to the switch. The layer 2 VNIs and the layer 3 VNIs have
    /// one decapsulation each, so each one declares the attribute that it
    /// sets: the first one gives the packets of the other VNIs to the
    /// second one.
    pub(super) fn vxlan_decap(
        &mut self,
        plan: &Plan,
        local: &str,
        bd: &dyn Fn(u16) -> BridgeDomainId,
    ) -> Option<FunctionId> {
        let guide = SourceSpan::line(VXLAN_GUIDE, 1);
        let t = match plan {
            Plan::None => return None,
            Plan::Unknown {
                nve,
                why,
                lines,
                problem,
                underlay,
            } => {
                let mut meta = self.meta("vxlan-decap", vec![self.span(*lines), guide]);
                meta.provenance.extend(problem.iter().cloned());
                let plain = Some(self.id(local));
                self.add(VxlanDecap {
                    observations: Default::default(),
                    meta,
                    underlay: VrfId::new(underlay),
                    local_ends: None,
                    vnis: BTreeMap::new(),
                    plain,
                    port: None,
                    unmatched: Unmatched::Unknown(format!("{nve}: {why}")),
                    router_macs: None,
                });
                return Some(self.id("vxlan-decap"));
            }
            Plan::Exact(t) => t,
        };
        let l2: BTreeMap<u32, (Segment, FunctionId)> =
            t.l2.iter()
                .map(|(v, x)| {
                    (
                        x.vni,
                        (Segment::BridgeDomain(bd(*v)), self.id("mac-tunnel")),
                    )
                })
                .collect();
        let mut l3: BTreeMap<u32, (Segment, FunctionId)> = BTreeMap::new();
        for (vrf, x) in &t.l3 {
            let next = match &x.svi {
                Some(svi) => self.id(&format!("in/{svi}")),
                None => {
                    let f = format!("vxlan/l3/{}", x.vni);
                    let s = self.sink(
                        &f,
                        format!("VNI {}: no active SVI in VRF {vrf}", x.vni),
                        x.spans[0].clone(),
                    );
                    self.add(s);
                    self.id(&f)
                }
            };
            l3.insert(x.vni, (Segment::Vrf(VrfId::new(vrf)), next));
        }
        let mut spans = t.spans.clone();
        spans.push(guide);
        // Only the stage that looks up routed VNIs can reject an absent
        // VNI or encounter an active VNI with no matching SVI.
        let l3_spans = t.inactive_l3.iter().chain(
            t.l3.values()
                .filter(|v| v.svi.is_none())
                .flat_map(|v| &v.spans),
        );
        let plain = Some(self.id(local));
        let (first, second) = match (l2.is_empty(), l3.is_empty()) {
            (false, false) => (l2, Some(l3)),
            (true, _) => (l3, None),
            (false, true) => (l2, None),
        };
        let unmatched = match &second {
            Some(_) => Unmatched::Next(self.id("vxlan-decap-l3")),
            None => Unmatched::Drop,
        };
        let routed_ends = t.routed_ends();
        let ends = t.local_ends();
        let rmacs: Option<BTreeMap<VrfId, Result<Vec<Mac>, String>>> =
            (!t.l3.is_empty()).then(|| {
                t.l3.iter()
                    .map(|(v, x)| (VrfId::new(v), x.accept.clone()))
                    .collect()
            });
        let mut l3_spans = l3_spans.cloned();
        if second.is_none() {
            spans.extend(&mut l3_spans);
        }
        let meta = self.meta("vxlan-decap", spans.clone());
        self.add(VxlanDecap {
            observations: t.observations.clone(),
            meta,
            underlay: VrfId::new(&t.underlay),
            local_ends: Some(ends),
            vnis: first,
            plain,
            port: Some(PortId::new(&t.nve)),
            unmatched,
            router_macs: if second.is_some() {
                None
            } else {
                rmacs.clone()
            },
        });
        if let Some(l3) = second {
            spans.extend(l3_spans);
            let meta = self.meta("vxlan-decap-l3", spans);
            self.add(VxlanDecap {
                observations: t.observations.clone(),
                meta,
                underlay: VrfId::new(&t.underlay),
                local_ends: Some(routed_ends),
                vnis: l3,
                plain: None,
                port: None,
                unmatched: Unmatched::Drop,
                router_macs: rmacs,
            });
        }
        Some(self.id("vxlan-decap"))
    }
}

impl L<'_> {
    /// The encapsulation of a routed packet to a VXLAN route: the peer is the
    /// next hop of the route, and the VRF gives the layer 3 VNI. Gives its
    /// function, or `None` if the tunnel end has no layer 3 VNI.
    pub(super) fn vxlan_encap_l3(&mut self, plan: &Plan) -> Option<FunctionId> {
        let Plan::Exact(t) = plan else {
            return None;
        };
        if t.l3.is_empty() {
            return None;
        }
        let f = "vxlan/encap-l3";
        let mut spans = t.spans.clone();
        spans.extend(t.l3.values().flat_map(|x| x.spans.iter().cloned()));
        spans.extend(
            t.peers
                .iter()
                .flatten()
                .flat_map(|(_, p)| p.spans.iter().cloned()),
        );
        spans.extend(t.twin_spans.iter().cloned());
        let meta = self.meta(f, spans);
        let next = self.id(VXLAN_ENTRY);
        self.add(VxlanEncap {
            observations: t.observations.clone(),
            meta,
            source: t.routed_source,
            peer: TunnelPeer::NextHop,
            vnis: t
                .l3
                .iter()
                .map(|(v, x)| (Segment::Vrf(VrfId::new(v)), x.vni))
                .collect(),
            outer: outer(),
            overhead: super::profile::VXLAN_OVERHEAD,
            underlay: VrfId::new(&t.underlay),
            next,
            router_macs: Some(RouterMacs {
                local: t
                    .l3
                    .iter()
                    .map(|(v, x)| (VrfId::new(v), x.rmac.clone()))
                    .collect(),
                peers: t
                    .peers
                    .iter()
                    .flatten()
                    .filter_map(|(&address, p)| Some((address, p.router_mac(address)?)))
                    .collect(),
                twin: t
                    .twin_rmacs
                    .iter()
                    .map(|(a, by_vrf)| {
                        let by_vrf = by_vrf
                            .iter()
                            .map(|(v, m)| (VrfId::new(v), m.clone()))
                            .collect();
                        (*a, by_vrf)
                    })
                    .collect(),
            }),
        });
        Some(self.id(f))
    }
}

/// The outer fields of a VXLAN packet of NX-OS.
fn outer() -> OuterFields {
    OuterFields {
        udp_port: VXLAN_UDP_PORT,
        src_port: FieldValue::Unknown,
        dscp: FieldValue::Unknown,
        ecn: FieldValue::Unknown,
    }
}
