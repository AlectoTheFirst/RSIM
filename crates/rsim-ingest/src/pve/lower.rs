//! The lowering of each node of a cluster into layer 2 functions, with the
//! guest NICs as endpoints on their guest ports, and the summary of each
//! node for the join of the links.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use rsim_core::{
    BridgeDomainId, EndpointId, FunctionId, InterfaceId, Mac, NetFunction, PortId, Prefix,
    PrefixTable, SourceSpan,
};
use rsim_engine::{AttachmentKind, AttachmentRecord, Endpoint};
use rsim_functions::layer2::{HostAttachment, HostOwners};
use rsim_functions::{
    Flood, HostMac, HostPort, LinkEnd, LinkFacts, MacEntry, MacLookup, Meta, PortEgress,
    PortIngress, PortPeer, PortState, Unplaced, VendorProfile,
};

use crate::links::{Behind, Declared, External, Summary, VlanInfo};
use crate::mtu::{InterfaceMtu, Mtus};
use crate::pve::coverage::{HANDLED_TYPES, port_reason};
use crate::pve::device_name;
use crate::pve::profile;
use crate::pve::read::{Cluster, Guest, GuestKind, Iface, Nic, Node};

mod owners;
use owners::{PortOwners, owner_tables};

/// The functions, endpoints, attachment records, MTUs and notes of a
/// cluster.
#[derive(Default)]
pub struct Lowered {
    pub functions: Vec<Arc<dyn NetFunction>>,
    pub endpoints: Vec<Endpoint>,
    pub attachments: Vec<AttachmentRecord>,
    /// The MTU of each guest port and of each node interface with `mtu`.
    pub mtu: Mtus,
    /// The twin device of each node.
    pub devices: Vec<String>,
    /// The notes of each twin device.
    pub notes: BTreeMap<String, Vec<String>>,
    /// One row for each NIC, or a guest-level row on a failed config read.
    pub guests: Vec<GuestRow>,
    /// The segment facts of each bridge domain of each node.
    pub segments: BTreeMap<(String, BridgeDomainId), VlanInfo>,
}

/// A NIC of a guest with its port, its addresses and the result of its
/// lowering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestRow {
    /// The twin device of the node.
    pub device: String,
    pub guest: String,
    pub name: String,
    /// `qemu` or `lxc`.
    pub kind: &'static str,
    /// `net<N>`, empty if the NIC list was unavailable.
    pub nic: String,
    pub port: Option<String>,
    pub mac: Option<String>,
    pub bridge_domain: Option<String>,
    pub vlan: Option<u16>,
    /// `running`, `stopped`, `unknown` or `template`.
    pub state: &'static str,
    /// `up`, `down` or `unknown` when the NIC list was unavailable.
    pub link: &'static str,
    pub firewall: bool,
    pub addresses: Vec<String>,
    /// The source of each address: `agent`, `lxc_interfaces`, `config`,
    /// or `sighting`.
    pub address_sources: Vec<String>,
    /// Host destinations routed through the NIC. These do not identify its addresses.
    pub routed_destinations: Vec<String>,
    pub endpoint: Option<String>,
    /// The device and the port at the far end of the uplink of the bridge
    /// domain, or the reason why it is not known.
    pub switch: Result<(String, String), String>,
    /// The reason why the port is not lowered.
    pub unknown: Option<String>,
    pub provenance: Vec<SourceSpan>,
}

/// The addresses observed on the joined segment of each guest port.
pub type NodeSeen = BTreeMap<String, BTreeMap<IpAddr, Vec<SourceSpan>>>;

/// Each node, uplink, tag and MAC identifies at most one guest port.
pub(crate) type GuestLinks = BTreeMap<(String, String, Option<u16>, Mac), Option<String>>;

/// The scenario inputs for the lowering of a cluster.
#[derive(Clone, Copy)]
pub struct Scenario<'a> {
    /// The down ports of each node twin device.
    pub down: &'a BTreeMap<String, BTreeSet<String>>,
    /// The offline twin devices.
    pub off: &'a BTreeSet<String>,
    /// The spans of the layers of the scenario.
    pub spans: &'a [SourceSpan],
    /// The segment facts of each bridge domain from the base pass.
    pub base_segments: &'a BTreeMap<(String, BridgeDomainId), VlanInfo>,
    /// The addresses observed for each guest port in the base pass, by node
    /// twin device.
    pub base_seen: &'a BTreeMap<String, NodeSeen>,
}

/// The facts of the estate for the lowering of a cluster.
#[derive(Clone, Copy)]
pub struct Joins<'a> {
    /// The facts of the join of each node device.
    pub external: &'a BTreeMap<String, External>,
    /// The host table, the networks and the gateway of each port of
    /// another device and each tag on it, by device, port and tag.
    pub segments: &'a BTreeMap<(String, String, Option<u16>), VlanInfo>,
    /// The prefixes of the BGP host routes whose next hops are all guest
    /// addresses, by next hop, each with the span of its route.
    pub host_routes: &'a BTreeMap<IpAddr, Vec<(IpAddr, SourceSpan)>>,
    /// In a scenario: the down ports, offline devices and base segments.
    pub scenario: Option<Scenario<'a>>,
}

/// The bridge domains of a port: the domain of an untagged frame and the
/// domain of each tag.
#[derive(Clone, Debug, Default)]
struct Membership {
    transparent: bool,
    native: Option<BridgeDomainId>,
    tagged: BTreeMap<u16, BridgeDomainId>,
    invalid_vids: Option<SourceSpan>,
}

impl Membership {
    fn ingress(&self, mut meta: Meta, port: PortId, next: FunctionId) -> PortIngress {
        let mut tags = rsim_functions::TagRules::not_known(profile::PORT_TPIDS, None);
        tags.stacked = self.tagged.keys().copied().collect();
        tags.transparent = self.transparent;
        if let Some(span) = &self.invalid_vids {
            meta.provenance.push(span.clone());
            tags.unknown_range = Some((profile::VLAN_AWARE_VIDS, "bridge_vids not read".into()));
        }
        PortIngress {
            tags,
            meta,
            port,
            native: self.native.clone(),
            tagged: self.tagged.clone(),
            next,
        }
    }

    fn stacked(&self) -> BTreeSet<BridgeDomainId> {
        self.tagged
            .values()
            .chain(self.native.iter().filter(|_| self.transparent))
            .cloned()
            .collect()
    }

    fn domains(&self) -> impl Iterator<Item = &BridgeDomainId> {
        self.native.iter().chain(self.tagged.values())
    }

    /// The native domain takes precedence, then the lowest tag on the port.
    fn tags_by_domain(&self) -> BTreeMap<&BridgeDomainId, Option<u16>> {
        let mut tags = BTreeMap::new();
        if let Some(native) = &self.native {
            tags.insert(native, None);
        }
        for (tag, domain) in &self.tagged {
            tags.entry(domain).or_insert(Some(*tag));
        }
        tags
    }
}

/// A guest NIC on its port.
struct GuestPort<'a> {
    guest: &'a Guest,
    nic: &'a Nic,
    port: String,
    endpoint: String,
    /// The bridge domains, when the bridge is a Linux bridge of the node.
    membership: Option<Membership>,
    state: PortState,
    /// The addresses of the agent, of the LXC interfaces or of the LXC
    /// config, each with its length.
    own: Vec<(IpAddr, u8)>,
}

/// The ports of a node: the uplink ports of its bridges and the guest
/// ports.
struct Layout<'a> {
    bridges: Vec<&'a Iface>,
    uplinks: BTreeMap<String, (Membership, SourceSpan)>,
    ports: Vec<GuestPort<'a>>,
}

/// The endpoint name of a guest NIC: `<guest name>-<vmid>-net<N>`.
pub fn endpoint_id(g: &Guest, nic: &Nic) -> String {
    format!("{}-{}-net{}", g.name.replace(' ', "_"), g.vmid, nic.index)
}

/// The port of a guest NIC: `tap<vmid>i<N>` or `veth<vmid>i<N>`.
pub fn port_name(g: &Guest, nic: &Nic) -> String {
    format!("{}{}i{}", g.kind.port_prefix(), g.vmid, nic.index)
}

/// The port names of a node: its uplinks, its guest ports and its network
/// interfaces.
pub fn port_names(c: &Cluster, node: &Node, profile: &VendorProfile) -> Vec<String> {
    let mut scratch = Lowered::default();
    let dev = device_name(&c.device, &node.name);
    let mut l = L {
        cluster: c,
        node,
        dev,
        profile,
        out: &mut scratch,
    };
    let lay = layout(&mut l);
    let mut names: BTreeSet<String> = lay.uplinks.keys().cloned().collect();
    names.extend(lay.ports.into_iter().map(|p| p.port));
    if let Ok(ifaces) = &node.interfaces {
        names.extend(ifaces.iter().map(|i| i.name.clone()));
    }
    names.into_iter().collect()
}

struct L<'a> {
    cluster: &'a Cluster,
    node: &'a Node,
    dev: String,
    profile: &'a VendorProfile,
    out: &'a mut Lowered,
}

impl L<'_> {
    fn id(&self, f: &str) -> FunctionId {
        FunctionId::new(format!("{}/{f}", self.dev))
    }
    /// The meta of the function `f` with the spans `spans`, else with the
    /// span of the node, else of its first interface, else of the PVE
    /// version of the cluster, when `spans` is empty.
    fn meta(&self, f: &str, spans: Vec<SourceSpan>) -> Meta {
        let mut m = Meta::new(self.id(f), self.dev.as_str(), self.profile);
        m.provenance = if spans.is_empty() {
            let first = self.node.interfaces.as_ref().ok().and_then(|v| v.first());
            self.node
                .span
                .clone()
                .or_else(|| first.map(|i| i.span.clone()))
                .or_else(|| self.cluster.version.as_ref().map(|v| v.1.clone()))
                .into_iter()
                .collect()
        } else {
            spans
        };
        m
    }
    fn note(&mut self, text: String) {
        self.out
            .notes
            .entry(self.dev.clone())
            .or_default()
            .push(text);
    }
    fn push(&mut self, mut f: impl NetFunction + 'static) {
        f.shrink_to_fit();
        self.out.functions.push(Arc::new(f));
    }

    /// The bridge domain of a bridge and a VLAN. A bridge that is not
    /// VLAN-aware has `<bridge>` for its untagged frames and `<bridge>v<tag>`
    /// for each tag of a guest NIC. A VLAN-aware bridge has `<bridge>/<vid>`.
    fn bd(&self, b: &Iface, vlan: Option<u16>) -> BridgeDomainId {
        let base = format!("{}/{}/{}", self.cluster.device, self.node.name, b.name);
        BridgeDomainId::new(match (b.vlan_aware, vlan) {
            (false, None) => base,
            (false, Some(t)) => format!("{base}v{t}"),
            (true, v) => format!("{base}/{}", v.unwrap_or(profile::VLAN_AWARE_PVID)),
        })
    }

    /// The VLANs of a VLAN-aware bridge other than its PVID.
    fn vids(b: &Iface, m: &mut Membership) -> Vec<u16> {
        let ranges = match &b.vids {
            Ok(ranges) => ranges,
            Err(span) => {
                m.invalid_vids = Some(span.clone());
                return Vec::new();
            }
        };
        let set: BTreeSet<u16> = ranges.iter().flat_map(|(a, z)| *a..=*z).collect();
        set.into_iter()
            .filter(|v| *v != profile::VLAN_AWARE_PVID)
            .collect()
    }
}

/// Lowers each node of a cluster with no facts of the estate.
pub fn lower(c: &Cluster, profile: &VendorProfile) -> Lowered {
    let external = BTreeMap::new();
    let segments = BTreeMap::new();
    let host_routes = BTreeMap::new();
    lower_with(
        c,
        profile,
        Joins {
            external: &external,
            segments: &segments,
            host_routes: &host_routes,
            scenario: None,
        },
    )
}

/// Lowers each node of a cluster with the facts of the estate.
pub fn lower_with(c: &Cluster, profile: &VendorProfile, joins: Joins<'_>) -> Lowered {
    lower_estate(c, profile, joins, &GuestFacts::default())
}

/// Facts that depend on the guest NICs of all clusters.
#[derive(Default)]
pub(crate) struct GuestFacts {
    collisions: BTreeSet<String>,
    pub(crate) seen: BTreeMap<String, NodeSeen>,
    /// BGP destinations routed through each node and guest port.
    pub(crate) routes: GuestRoutes,
}

pub(crate) type GuestRoutes = BTreeMap<(String, String), BTreeMap<IpAddr, Vec<SourceSpan>>>;

impl GuestFacts {
    pub(crate) fn new(clusters: &[Cluster]) -> Self {
        let mut ids = BTreeSet::new();
        let mut facts = Self::default();
        for c in clusters {
            for g in c
                .guests
                .iter()
                .filter(|g| !g.template && c.node(&g.node).is_some())
            {
                for nic in g
                    .nics
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .filter(|n| n.mac.is_some())
                {
                    let id = endpoint_id(g, nic);
                    if !ids.insert(id.clone()) {
                        facts.collisions.insert(id);
                    }
                }
            }
        }
        facts
    }
}

pub(crate) fn lower_estate(
    c: &Cluster,
    profile: &VendorProfile,
    joins: Joins<'_>,
    facts: &GuestFacts,
) -> Lowered {
    let mut out = Lowered::default();
    out.notes
        .entry(c.device.clone())
        .or_default()
        .extend(c.notes.iter().cloned());
    for node in &c.nodes {
        let dev = device_name(&c.device, &node.name);
        out.devices.push(dev.clone());
        let mut l = L {
            cluster: c,
            node,
            dev,
            profile,
            out: &mut out,
        };
        lower_node(&mut l, joins, facts);
    }
    for g in c.guests.iter().filter(|g| c.node(&g.node).is_none()) {
        out.notes
            .entry(c.device.clone())
            .or_default()
            .push(format!("guest {}: node {} not known", g.vmid, g.node));
    }
    out
}

/// The summary of each node for the join of the links: the uplink ports
/// with their entry functions and facts, and behind each uplink the node
/// addresses of its bridges and the MAC of each guest NIC of a bridge
/// domain that it carries, with its tag on the uplink.
pub fn link_summary(c: &Cluster, profile: &VendorProfile) -> BTreeMap<String, Summary> {
    guest_links(c, profile, &mut GuestLinks::new())
}

pub(crate) fn guest_links(
    c: &Cluster,
    profile: &VendorProfile,
    links: &mut GuestLinks,
) -> BTreeMap<String, Summary> {
    let mut out = BTreeMap::new();
    let mut scratch = Lowered::default();
    for node in c.nodes.iter().filter(|n| n.interfaces.is_ok()) {
        let dev = device_name(&c.device, &node.name);
        let mut l = L {
            cluster: c,
            node,
            dev: dev.clone(),
            profile,
            out: &mut scratch,
        };
        let lay = layout(&mut l);
        let mut s = Summary::default();
        for (name, (m, span)) in &lay.uplinks {
            s.entries
                .insert(name.clone(), FunctionId::new(format!("{dev}/{name}/in")));
            s.facts.insert(
                name.clone(),
                LinkEnd {
                    spans: vec![span.clone()],
                    ..LinkEnd::default()
                },
            );
            s.port_spans.insert(name.clone(), span.clone());
            let mut b = Behind::default();
            for br in &lay.bridges {
                let carried = br.ports.iter().any(|p| {
                    p == name
                        || node
                            .iface(p)
                            .and_then(|i| i.vlan.as_ref())
                            .is_some_and(|(_, raw)| raw == name)
                });
                if carried {
                    b.addresses
                        .extend(br.addresses.iter().map(|(a, _)| (*a, br.span.clone())));
                }
            }
            let tags = std::cell::LazyCell::new(|| m.tags_by_domain());
            for p in &lay.ports {
                let (Some(mac), Some(pm)) = (p.nic.mac, &p.membership) else {
                    continue;
                };
                let Some(bd) = &pm.native else {
                    continue;
                };
                if let Some(&tag) = tags.get(bd) {
                    links
                        .entry((dev.clone(), name.clone(), tag, mac))
                        .and_modify(|owner| *owner = None)
                        .or_insert_with(|| Some(p.port.clone()));
                    b.macs.push(Declared {
                        mac,
                        tag,
                        span: p.nic.span.clone(),
                    });
                }
            }
            s.behind.insert(name.clone(), b);
        }
        out.insert(dev, s);
    }
    out
}

/// The addresses of the agent, of the LXC interfaces and of the LXC config
/// of each guest NIC of a cluster, with no address of a template.
pub fn guest_addresses(c: &Cluster) -> BTreeSet<IpAddr> {
    let mut notes = Vec::new();
    c.guests
        .iter()
        .filter(|g| !g.template)
        .flat_map(|g| {
            g.nics
                .as_ref()
                .map(|n| n.iter().collect::<Vec<_>>())
                .unwrap_or_default()
                .into_iter()
                .map(move |n| (g, n))
        })
        .flat_map(|(g, n)| own_addresses(g, n, &mut notes))
        .map(|(a, _)| a)
        .collect()
}

fn subinterface(name: &str) -> Option<u16> {
    let (parent, tag) = name.rsplit_once('.')?;
    (!parent.is_empty()).then_some(())?;
    tag.parse::<u16>().ok().filter(|t| (1..=4094).contains(t))
}

/// The addresses reported for this MAC, with a config fallback for LXC.
/// QEMU cloud-init describes the intended configuration of the guest.
pub(crate) fn own_addresses(g: &Guest, nic: &Nic, notes: &mut Vec<String>) -> Vec<(IpAddr, u8)> {
    let observed: Vec<(IpAddr, u8)> = match (&g.interfaces, nic.mac) {
        (Some(Ok(list)), Some(m)) => list
            .iter()
            .filter(|i| i.mac == Some(m))
            .filter(|i| {
                if let Some(tag) = subinterface(&i.name) {
                    notes.push(format!(
                        "guest {} net{}: {} uses guest VLAN {tag}, no untagged attachment",
                        g.vmid, nic.index, i.name
                    ));
                    false
                } else {
                    true
                }
            })
            .flat_map(|i| i.addresses.iter().copied())
            .collect(),
        _ => Vec::new(),
    };
    if observed.is_empty() {
        if nic.dynamic {
            notes.push(format!(
                "guest {} net{}: dynamic address not known",
                g.vmid, nic.index
            ));
        }
        return match g.kind {
            GuestKind::Lxc => nic.ip.clone(),
            GuestKind::Qemu => observed,
        };
    }
    for (a, len) in &nic.ip {
        if !observed.iter().any(|(o, _)| o == a) {
            notes.push(format!(
                "guest {} net{}: config address {a}/{len} not reported by the guest",
                g.vmid, nic.index
            ));
        }
    }
    observed
}

fn kind_name(k: crate::pve::read::GuestKind) -> &'static str {
    match k {
        crate::pve::read::GuestKind::Qemu => "qemu",
        crate::pve::read::GuestKind::Lxc => "lxc",
    }
}

fn host_len(a: IpAddr) -> u8 {
    if a.is_ipv4() { 32 } else { 128 }
}

/// A loopback or a link-local address.
pub(crate) fn local_only(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v) => v.is_loopback() || v.is_link_local(),
        IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// The bridges, the uplink ports and the guest ports of the node of `l`.
fn layout<'a>(l: &mut L<'a>) -> Layout<'a> {
    let node = l.node;
    let c = l.cluster;
    let ifaces: &[Iface] = node.interfaces.as_deref().unwrap_or(&[]);
    let bridges: Vec<&Iface> = ifaces.iter().filter(|i| i.kind == "bridge").collect();

    let mut gnotes = Vec::new();
    let mut ports: Vec<GuestPort> = Vec::new();
    for g in c.guests.iter().filter(|g| g.node == node.name) {
        if g.template {
            continue;
        }
        let nics = match &g.nics {
            Ok(n) => n,
            Err(e) => {
                gnotes.push(format!("guest {}: config not read: {e}", g.vmid));
                continue;
            }
        };
        if let Some(Err(e)) = &g.interfaces {
            gnotes.push(format!("guest {}: interfaces not read: {e}", g.vmid));
        }
        for nic in nics {
            if nic.mac.is_none() {
                gnotes.push(format!("guest {} net{}: no MAC", g.vmid, nic.index));
                continue;
            }
            let bridge = nic
                .bridge
                .as_deref()
                .and_then(|b| node.iface(b))
                .filter(|b| b.kind == "bridge");
            let reason = port_reason(c, node, g, nic);
            let membership = bridge.map(|b| {
                let mut m = Membership::default();
                if b.vlan_aware {
                    let pvid = nic.tag.unwrap_or(profile::VLAN_AWARE_PVID);
                    m.native = Some(l.bd(b, Some(pvid)));
                    if !nic.trunks.is_empty() {
                        for (a, z) in &nic.trunks {
                            for v in *a..=*z {
                                if v != pvid {
                                    m.tagged.insert(v, l.bd(b, Some(v)));
                                }
                            }
                        }
                    } else if nic.tag.is_none() {
                        for v in L::vids(b, &mut m) {
                            if v != pvid {
                                m.tagged.insert(v, l.bd(b, Some(v)));
                            }
                        }
                    }
                } else {
                    m.native = Some(l.bd(b, nic.tag));
                    m.transparent = nic.tag.is_none();
                }
                m
            });
            let state = match reason {
                _ if nic.link_down => PortState::Down(format!("link_down=1 on net{}", nic.index)),
                _ if g.running == Some(false) => {
                    PortState::Down(format!("guest {} stopped", g.vmid))
                }
                _ if g.running.is_none() => {
                    PortState::NotLowered(format!("guest {} status not known", g.vmid))
                }
                Some(r) => PortState::NotLowered(r),
                None => PortState::Up,
            };
            let own = own_addresses(g, nic, &mut gnotes);
            ports.push(GuestPort {
                guest: g,
                nic,
                port: port_name(g, nic),
                endpoint: endpoint_id(g, nic),
                membership,
                state,
                own,
            });
        }
    }
    for n in gnotes {
        l.note(n);
    }

    let mut uplinks: BTreeMap<String, (Membership, SourceSpan)> = BTreeMap::new();
    for b in &bridges {
        let guest_tags: BTreeSet<u16> = ports
            .iter()
            .filter(|p| p.nic.bridge.as_deref() == Some(b.name.as_str()))
            .filter_map(|p| p.nic.tag)
            .collect();
        for p in &b.ports {
            let (phys, m) = match node.iface(p).and_then(|i| i.vlan.clone()) {
                Some((vid, raw)) => {
                    let mut m = Membership::default();
                    m.tagged.insert(vid, l.bd(b, None));
                    (raw, m)
                }
                None => {
                    let mut m = Membership {
                        native: Some(l.bd(b, None)),
                        ..Membership::default()
                    };
                    if b.vlan_aware {
                        for v in L::vids(b, &mut m) {
                            m.tagged.insert(v, l.bd(b, Some(v)));
                        }
                    } else {
                        m.transparent = true;
                        for t in &guest_tags {
                            m.tagged.insert(*t, l.bd(b, Some(*t)));
                        }
                    }
                    (p.clone(), m)
                }
            };
            if node
                .iface(&phys)
                .is_some_and(|i| !HANDLED_TYPES.contains(&i.kind.as_str()))
            {
                continue;
            }
            let span = node
                .iface(&phys)
                .map_or_else(|| b.span.clone(), |i| i.span.clone());
            let e = uplinks
                .entry(phys.clone())
                .or_insert_with(|| (Membership::default(), span));
            if let Some(n) = m.native {
                if e.0.native.is_some() {
                    l.out
                        .notes
                        .entry(l.dev.clone())
                        .or_default()
                        .push(format!("port {phys}: untagged in 2 bridges"));
                } else {
                    e.0.native = Some(n);
                    e.0.transparent = m.transparent;
                }
            }
            if m.invalid_vids.is_some() {
                e.0.invalid_vids = m.invalid_vids;
            }
            for (v, d) in m.tagged {
                e.0.tagged.entry(v).or_insert(d);
            }
        }
    }
    Layout {
        bridges,
        uplinks,
        ports,
    }
}

fn lower_node(l: &mut L<'_>, joins: Joins<'_>, facts: &GuestFacts) {
    let node = l.node;
    let sc = joins.scenario;
    let node_off = sc.is_some_and(|s| s.off.contains(&l.dev) || s.off.contains(&l.cluster.device));
    let dev_down = sc.and_then(|s| s.down.get(&l.dev));
    let is_port_down =
        |port: &str| node_off || dev_down.is_some_and(|set| crate::scenario::is_down(set, port));
    if let Err(e) = &node.interfaces {
        l.note(format!("network not collected: {e}"));
    }
    for i in node.interfaces.as_deref().unwrap_or(&[]) {
        if let Some(bytes) = i.mtu {
            l.out.mtu.insert(
                (l.dev.clone(), i.name.clone()),
                InterfaceMtu {
                    bytes,
                    span: i.span.clone(),
                    layer: false,
                },
            );
        }
        if !HANDLED_TYPES.contains(&i.kind.as_str()) {
            l.note(format!(
                "interface {} of type {} not lowered",
                i.name, i.kind
            ));
        }
    }
    let mut lay = layout(l);
    for p in &mut lay.ports {
        if facts.collisions.contains(&p.endpoint) {
            // The length delimits the cluster key. A plain ID ends in a digit.
            let key = &l.cluster.device;
            p.endpoint = format!("pve[{}:{key}:{}]", key.len(), p.endpoint);
        }
    }
    let ext = joins.external.get(&l.dev);
    // A guest port whose MAC an edge port of another device sees, other
    // than the far port of its uplink, is not lowered.
    for p in &mut lay.ports {
        let Some((m, seen)) = p
            .nic
            .mac
            .and_then(|m| Some((m, ext?.seen_elsewhere.get(&m)?)))
        else {
            continue;
        };
        if matches!(p.state, PortState::NotLowered(_)) {
            continue;
        }
        let at: Vec<String> = seen.iter().map(|(d, q, _)| format!("{d} {q}")).collect();
        p.state = PortState::NotLowered(format!("MAC {m:?} seen on {}", at.join(", ")));
    }
    // Scenario down state on guest ports and offline nodes.
    let mut scenario_down_ports: BTreeSet<String> = BTreeSet::new();
    for p in &mut lay.ports {
        if is_port_down(&p.port) {
            let reason = if node_off {
                format!("device {} is down", l.dev)
            } else {
                format!("port {} is down", p.port)
            };
            p.state = PortState::Down(reason);
            scenario_down_ports.insert(p.port.clone());
        }
    }

    // The segment of each bridge domain: the facts of the far port of the
    // uplink that carries it, for its tag.
    let mut segment: BTreeMap<BridgeDomainId, (&VlanInfo, String)> = BTreeMap::new();
    for (name, (m, _)) in &lay.uplinks {
        if is_port_down(name) {
            continue;
        }
        let Some(peer) = ext.and_then(|e| e.peers.get(name)).and_then(|p| p.first()) else {
            continue;
        };
        for (d, tag) in m.tags_by_domain() {
            if let Some(seg) = joins
                .segments
                .get(&(peer.far.0.clone(), peer.far.1.clone(), tag))
            {
                segment.insert(d.clone(), (seg, name.clone()));
                l.out
                    .segments
                    .insert((l.dev.clone(), d.clone()), seg.clone());
            }
        }
    }

    // A next hop identifies a forwarding port. Only independent address
    // evidence can place the destination at the guest.
    let mut transit = Vec::new();
    let mut sources: Vec<Vec<&'static str>> = Vec::new();
    let addresses: Vec<Vec<(IpAddr, u8, Vec<SourceSpan>)>> = lay
        .ports
        .iter()
        .map(|p| {
            let observed = matches!(&p.guest.interfaces, Some(Ok(list))
                if list.iter().any(|i| i.mac == p.nic.mac && subinterface(&i.name).is_none() && !i.addresses.is_empty()));
            let own_source = match (observed, p.guest.kind) {
                (true, crate::pve::read::GuestKind::Qemu) => "agent",
                (true, crate::pve::read::GuestKind::Lxc) => "lxc_interfaces",
                (false, _) => "config",
            };
            let mut src: Vec<&'static str> = vec![own_source; p.own.len()];
            let mut v: Vec<(IpAddr, u8, Vec<SourceSpan>)> = p
                .own
                .iter()
                .map(|(a, len)| {
                    let mut spans = vec![p.nic.span.clone()];
                    if let Some(Ok(list)) = &p.guest.interfaces {
                        spans.extend(
                            list.iter()
                                .filter(|i| i.mac == p.nic.mac && subinterface(&i.name).is_none() && i.addresses.contains(&(*a, *len)))
                                .map(|i| i.span.clone()),
                        );
                    }
                    (*a, *len, spans)
                })
                .collect();
            let seen = facts.seen.get(&l.dev);
            let base = sc.and_then(|s| s.base_seen.get(&l.dev));
            for node in [seen, base].into_iter().flatten() {
                for (a, spans) in node.get(&p.port).into_iter().flatten() {
                    if !local_only(*a) && !v.iter().any(|(x, _, _)| x == a) {
                        v.push((*a, host_len(*a), spans.clone()));
                        src.push("sighting");
                    }
                }
            }
            let through: Vec<IpAddr> = v.iter().map(|(a, _, _)| *a).collect();
            let routes = facts.routes.get(&(l.dev.clone(), p.port.clone()));
            let scoped = routes
                .into_iter()
                .flatten()
                .map(|(a, spans)| (a, spans.as_slice()));
            let by_hop = through
                .iter()
                .filter_map(|hop| joins.host_routes.get(hop))
                .flatten()
                .map(|(a, span)| (a, std::slice::from_ref(span)));
            let mut routed = BTreeMap::<IpAddr, Vec<SourceSpan>>::new();
            for (a, spans) in scoped.chain(by_hop) {
                routed.entry(*a).or_default().extend_from_slice(spans);
            }
            transit.push(routed);
            sources.push(src);
            v
        })
        .collect();
    // The uplink of each bridge domain.
    let mut bd_uplink: BTreeMap<BridgeDomainId, String> = BTreeMap::new();
    for (name, (m, _)) in &lay.uplinks {
        for d in m.domains() {
            bd_uplink.entry(d.clone()).or_insert_with(|| name.clone());
        }
    }
    for (i, p) in lay.ports.iter().enumerate() {
        let native = p.membership.as_ref().and_then(|m| m.native.clone());
        let switch = match native.as_ref().and_then(|d| bd_uplink.get(d)) {
            None => Err("no uplink of the bridge domain".to_string()),
            Some(u) if is_port_down(u) => Err(format!("uplink {u} is down")),
            Some(u) => match ext.and_then(|e| e.peers.get(u)).and_then(|x| x.first()) {
                Some(peer) => Ok(peer.far.clone()),
                None => Err(format!("no link of the uplink {u}")),
            },
        };
        let vlan = p.nic.tag.or_else(|| {
            p.nic
                .bridge
                .as_deref()
                .and_then(|b| node.iface(b))
                .filter(|b| b.vlan_aware)
                .map(|_| profile::VLAN_AWARE_PVID)
        });
        l.out.guests.push(GuestRow {
            device: l.dev.clone(),
            guest: p.guest.vmid.clone(),
            name: p.guest.name.clone(),
            kind: kind_name(p.guest.kind),
            nic: format!("net{}", p.nic.index),
            port: Some(p.port.clone()),
            mac: p.nic.mac.map(|m| format!("{m:?}")),
            bridge_domain: native.map(|d| d.to_string()),
            vlan,
            state: match p.guest.running {
                Some(true) => "running",
                Some(false) => "stopped",
                None => "unknown",
            },
            link: if p.nic.link_down { "down" } else { "up" },
            firewall: p.nic.firewall,
            addresses: addresses[i].iter().map(|(a, _, _)| a.to_string()).collect(),
            routed_destinations: transit[i].keys().map(ToString::to_string).collect(),
            address_sources: sources[i].iter().map(|x| (*x).to_string()).collect(),
            endpoint: Some(p.endpoint.clone()),
            switch,
            unknown: match &p.state {
                PortState::NotLowered(r) => Some(r.clone()),
                _ => None,
            },
            provenance: [p.guest.span.clone(), p.nic.span.clone()]
                .into_iter()
                .chain(transit[i].values().flatten().cloned())
                .chain(
                    addresses[i]
                        .iter()
                        .zip(&sources[i])
                        .filter(|(_, source)| **source == "sighting")
                        .flat_map(|((_, _, spans), _)| spans.iter().cloned()),
                )
                .collect(),
        });
    }
    // The NICs of the templates have no port.
    let cluster = l.cluster;
    for g in cluster
        .guests
        .iter()
        .filter(|g| g.node == node.name && g.template)
    {
        for nic in g.nics.as_deref().unwrap_or(&[]) {
            l.out.guests.push(GuestRow {
                device: l.dev.clone(),
                guest: g.vmid.clone(),
                name: g.name.clone(),
                kind: kind_name(g.kind),
                nic: format!("net{}", nic.index),
                port: None,
                mac: nic.mac.map(|m| format!("{m:?}")),
                bridge_domain: None,
                vlan: nic.tag,
                state: "template",
                link: if nic.link_down { "down" } else { "up" },
                firewall: nic.firewall,
                addresses: Vec::new(),
                address_sources: Vec::new(),
                routed_destinations: Vec::new(),
                endpoint: None,
                switch: Err("template".to_string()),
                unknown: None,
                provenance: vec![g.span.clone(), nic.span.clone()],
            });
        }
    }
    let mut missing = Vec::new();
    for (owner, span) in &l.cluster.unread_guests {
        if !node_off && owner.as_ref().is_none_or(|name| name == &node.name) {
            missing.push(("resources: unread guest identity".to_owned(), span.clone()));
        }
    }
    for g in l.cluster.guests.iter().filter(|g| g.node == node.name) {
        if g.nics.is_ok() {
            continue;
        }
        let why = format!("guest {}: config not read", g.vmid);
        if !g.template && g.running != Some(false) && !node_off {
            missing.push((why.clone(), g.span.clone()));
        }
        l.out.guests.push(GuestRow {
            device: l.dev.clone(),
            guest: g.vmid.clone(),
            name: g.name.clone(),
            kind: kind_name(g.kind),
            nic: String::new(),
            port: None,
            mac: None,
            bridge_domain: None,
            vlan: None,
            state: match g.running {
                _ if g.template => "template",
                Some(true) => "running",
                Some(false) => "stopped",
                None => "unknown",
            },
            link: "unknown",
            firewall: false,
            addresses: Vec::new(),
            address_sources: Vec::new(),
            routed_destinations: Vec::new(),
            endpoint: None,
            switch: Err(why.clone()),
            unknown: Some(why),
            provenance: vec![g.span.clone()],
        });
    }
    let mut guest_macs = BTreeMap::<&BridgeDomainId, BTreeSet<Mac>>::new();
    for p in &lay.ports {
        if let (Some(m), Some(mac)) = (&p.membership, p.nic.mac) {
            for domain in m.domains() {
                guest_macs.entry(domain).or_default().insert(mac);
            }
        }
    }

    let mut egress: BTreeMap<PortId, FunctionId> = BTreeMap::new();
    let mut flood: BTreeMap<BridgeDomainId, Vec<(PortId, FunctionId)>> = BTreeMap::new();
    let mut tables: BTreeMap<BridgeDomainId, BTreeMap<Mac, MacEntry>> = BTreeMap::new();
    let mut conflicts = BTreeMap::<BridgeDomainId, BTreeSet<Mac>>::new();
    let mut down = BTreeMap::<(BridgeDomainId, Mac), Vec<String>>::new();

    let mut has_ingress = false;
    for (name, (m, span)) in &lay.uplinks {
        let up_down = is_port_down(name);
        let pid = PortId::new(name);
        if up_down {
            let reason = if node_off {
                format!("device {} is down", l.dev)
            } else {
                format!("port {name} is down")
            };
            let mut evidence = vec![span.clone()];
            if let Some(s) = sc {
                evidence.extend_from_slice(s.spans);
            }
            for direction in ["in", "out"] {
                let meta = l.meta(&format!("{name}/{direction}"), evidence.clone());
                l.push(HostPort {
                    table: Default::default(),
                    meta,
                    port: pid.clone(),
                    state: PortState::Down(reason.clone()),
                    addresses: vec![],
                    next: None,
                });
            }
            egress.insert(pid, l.id(&format!("{name}/out")));
            continue;
        }
        let meta = l.meta(&format!("{name}/in"), vec![span.clone()]);
        l.push(m.ingress(meta, pid.clone(), l.id("mac")));
        has_ingress = true;
        // Without guest inventory the MAC lookup is terminal. It cannot
        // supply the bridge domain to an uplink egress.
        if l.cluster.resources_gap.is_some() {
            continue;
        }
        let peers: Vec<PortPeer> = ext
            .and_then(|e| e.peers.get(name))
            .into_iter()
            .flatten()
            .map(|p| PortPeer {
                target: p.target.clone(),
                link: Some(LinkFacts {
                    local: LinkEnd {
                        spans: p.provenance.clone(),
                        ..LinkEnd::default()
                    },
                    remote: p.remote.clone(),
                }),
            })
            .collect();
        let out_id = l.id(&format!("{name}/out"));
        let meta = l.meta(&format!("{name}/out"), vec![span.clone()]);
        l.push(PortEgress {
            transparent: m.transparent,
            stacked: m.stacked(),
            mtu: None,
            meta,
            port: pid.clone(),
            native: m.native.clone(),
            tagged: m
                .tagged
                .iter()
                .map(|(v, d)| (d.clone(), rsim_core::VlanTag::dot1q(*v)))
                .collect(),
            peers,
            hosts: BTreeMap::new(),
        });
        egress.insert(pid.clone(), out_id.clone());
        for d in m.domains() {
            flood
                .entry(d.clone())
                .or_default()
                .push((pid.clone(), out_id.clone()));
        }
    }

    // The MAC rows of the segment of each bridge domain: each host of the
    // networks of the segment and the gateway, toward the uplink.
    // The failed uplink still owns the known destinations of the base
    // segment. Direct them to its down gate, without treating that segment
    // as live or flooding a known unicast to unrelated guest ports.
    let mut destinations = segment.clone();
    if let Some(scenario) = sc {
        for (port, (membership, _)) in &lay.uplinks {
            if is_port_down(port) {
                for d in membership.domains() {
                    if let Some(base) = scenario.base_segments.get(&(l.dev.clone(), d.clone())) {
                        destinations
                            .entry(d.clone())
                            .or_insert_with(|| (base, port.clone()));
                    }
                }
            }
        }
    }
    for (d, (seg, uplink)) in &destinations {
        let row = tables.entry(d.clone()).or_default();
        let in_local = |a: IpAddr| seg.local.iter().any(|p| p.contains(a));
        let mut add = |mac: Mac, spans: &[SourceSpan]| {
            if !guest_macs.get(d).is_some_and(|macs| macs.contains(&mac)) {
                row.entry(mac).or_insert_with(|| MacEntry {
                    port: PortId::new(uplink),
                    spans: spans.to_vec(),
                });
            }
        };
        for (p, h) in seg.hosts.entries() {
            if p.len() == host_len(p.addr()) && in_local(p.addr()) {
                add(h.mac, &h.spans);
            }
        }
        if let Some(g) = &seg.gateway {
            add(g.mac, &g.spans);
        }
    }

    // The node addresses of each bridge.
    let layer3 = format!("layer 3 of node {} not lowered", node.name);
    let mut unresolved_local = BTreeMap::<BridgeDomainId, Vec<_>>::new();
    for b in node
        .interfaces
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|b| !b.addresses.is_empty() && (b.kind == "bridge" || b.kind == "vlan"))
    {
        let meta = l.meta(&format!("host/{}", b.name), vec![b.span.clone()]);
        l.push(Unplaced {
            meta,
            interface: InterfaceId::new(&b.name),
            detail: layer3.clone(),
        });
        for (a, _) in &b.addresses {
            l.out.attachments.push(AttachmentRecord {
                address: *a,
                device: l.dev.as_str().into(),
                interface: InterfaceId::new(&b.name),
                kind: AttachmentKind::Client,
                host: node.name.clone(),
                provenance: vec![b.span.clone()],
            });
        }
        let check = l.id(&format!("{}/check", b.name));
        let meta = l.meta(&format!("{}/check", b.name), vec![b.span.clone()]);
        l.push(HostPort {
            table: Default::default(),
            meta,
            port: PortId::new(&b.name),
            state: PortState::NotLowered(layer3.clone()),
            addresses: b.addresses.iter().map(|(a, _)| Prefix::host(*a)).collect(),
            next: None,
        });
        egress.insert(PortId::new(&b.name), check);
        let d = if let Some((tag, raw)) = &b.vlan {
            let Some(domain) = node
                .iface(raw)
                .filter(|i| i.kind == "bridge")
                .map(|bridge| {
                    let tagged = l.bd(bridge, Some(*tag));
                    if bridge.vlan_aware || flood.contains_key(&tagged) {
                        tagged
                    } else {
                        l.bd(bridge, None)
                    }
                })
                .or_else(|| {
                    lay.uplinks
                        .get(raw)
                        .and_then(|(m, _)| m.tagged.get(tag).cloned())
                })
            else {
                continue;
            };
            for (a, _) in &b.addresses {
                unresolved_local.entry(domain.clone()).or_default().push((
                    Prefix::host(*a),
                    layer3.clone(),
                    b.span.clone(),
                ));
            }
            domain
        } else {
            l.bd(b, None)
        };
        if let Some((seg, _)) = segment.get(&d) {
            for (a, _) in &b.addresses {
                if let Some((p, h)) = seg.hosts.longest_match(*a)
                    && p.len() == host_len(*a)
                {
                    tables.entry(d.clone()).or_default().insert(
                        h.mac,
                        MacEntry {
                            port: PortId::new(&b.name),
                            spans: h.spans.clone(),
                        },
                    );
                }
            }
        }
    }

    // Share each native domain's owner index. Only the guest's own
    // addresses can require a different proof on its attachment.
    let ports: Vec<_> =
        lay.ports
            .iter()
            .zip(&addresses)
            .map(|(p, addrs)| {
                let native = p.membership.as_ref().and_then(|m| m.native.as_ref());
                let segment = native.and_then(|d| {
                    segment.get(d).map(|s| s.0).or_else(|| {
                        sc.and_then(|s| s.base_segments.get(&(l.dev.clone(), d.clone())))
                    })
                });
                let mut spans = vec![p.nic.span.clone()];
                if let Some(Ok(list)) = &p.guest.interfaces {
                    spans.extend(
                        list.iter()
                            .filter(|i| i.mac == p.nic.mac && subinterface(&i.name).is_none())
                            .map(|i| i.span.clone()),
                    );
                }
                PortOwners {
                    native,
                    segment,
                    mac: p.nic.mac.expect("a guest port has a MAC"),
                    spans,
                    addrs,
                }
            })
            .collect();
    let host_tables = owner_tables(&ports);

    // The MAC rows, the endpoints and the functions of the guest ports.
    for (((p, port), hosts), routes) in lay.ports.iter().zip(ports).zip(host_tables).zip(transit) {
        let addrs = port.addrs;
        let mac = port.mac;
        let pid = PortId::new(&p.port);
        let check = l.id(&format!("{}/check", p.port));
        egress.insert(pid.clone(), check.clone());
        if let Some(m) = &p.membership {
            for d in m.domains() {
                let row = tables.entry(d.clone()).or_default();
                let key = (d.clone(), mac);
                let mut evidence = vec![p.nic.span.clone()];
                // Once a possible live owner is present, later down ports
                // cannot prove that all the owners are down.
                if let PortState::Down(reason) = &p.state {
                    if !row.contains_key(&mac) || down.contains_key(&key) {
                        down.entry(key)
                            .or_default()
                            .push(format!("{} {reason}", p.port));
                    }
                    evidence.push(p.guest.span.clone());
                    if scenario_down_ports.contains(&p.port)
                        && let Some(s) = sc
                    {
                        evidence.extend(s.spans.iter().cloned());
                    }
                } else {
                    down.remove(&key);
                }
                if let Some(entry) = row.get_mut(&mac) {
                    entry.spans.extend(evidence);
                    conflicts.entry(d.clone()).or_default().insert(mac);
                    l.note(format!("MAC {mac:?} on multiple ports in {d}"));
                } else {
                    row.insert(
                        mac,
                        MacEntry {
                            port: pid.clone(),
                            spans: evidence,
                        },
                    );
                }
                if !matches!(p.state, PortState::Down(_)) {
                    flood
                        .entry(d.clone())
                        .or_default()
                        .push((pid.clone(), check.clone()));
                }
            }
        }
        let up = p.state == PortState::Up;
        let mut spans = vec![p.nic.span.clone()];
        if p.guest.running != Some(true) {
            spans.push(p.guest.span.clone());
        }
        if matches!(p.state, PortState::NotLowered(_)) {
            let fw = &l.cluster.firewall;
            spans.extend(fw.invalid_cluster.iter().cloned());
            spans.extend(fw.invalid_nodes.get(&node.name).cloned());
            if p.nic.firewall {
                spans.extend(fw.invalid_guest_enable.get(&p.guest.vmid).cloned());
            }
        }
        if let Some(seen) = ext.and_then(|e| e.seen_elsewhere.get(&mac)) {
            spans.extend(seen.iter().map(|(_, _, sp)| sp.clone()));
        }
        if scenario_down_ports.contains(&p.port)
            && let Some(s) = sc
        {
            spans.extend(s.spans.iter().cloned());
        }
        let meta = l.meta(&format!("{}/check", p.port), spans);
        l.push(HostPort {
            table: Default::default(),
            meta,
            port: pid.clone(),
            state: if up && !routes.is_empty() {
                PortState::NextHop(routes)
            } else {
                p.state.clone()
            },
            addresses: addrs.iter().map(|(a, _, _)| Prefix::host(*a)).collect(),
            next: up.then(|| l.id(&format!("{}/out", p.port))),
        });
        if up && let Some(m) = &p.membership {
            let meta = l.meta(&format!("{}/in", p.port), vec![p.nic.span.clone()]);
            l.push(m.ingress(meta, pid.clone(), l.id("mac")));
            has_ingress = true;
            let meta = l.meta(&format!("{}/out", p.port), vec![p.nic.span.clone()]);
            l.push(PortEgress {
                transparent: m.transparent,
                stacked: m.stacked(),
                mtu: None,
                meta,
                port: pid.clone(),
                native: m.native.clone(),
                tagged: m
                    .tagged
                    .iter()
                    .map(|(v, d)| (d.clone(), rsim_core::VlanTag::dot1q(*v)))
                    .collect(),
                peers: Vec::new(),
                hosts: BTreeMap::from([(mac, EndpointId::new(&p.endpoint))]),
            });
        }
        if let Some(mtu) = p.nic.mtu {
            let bytes = if mtu == 1 {
                p.nic
                    .bridge
                    .as_deref()
                    .and_then(|b| node.iface(b))
                    .and_then(|b| b.mtu)
            } else {
                Some(mtu)
            };
            if let Some(bytes) = bytes {
                l.out.mtu.insert(
                    (l.dev.clone(), p.port.clone()),
                    InterfaceMtu {
                        bytes,
                        span: p.nic.span.clone(),
                        layer: false,
                    },
                );
            }
        }
        if p.nic.rate.is_some() {
            l.note(format!("{}: rate not lowered", p.port));
        }

        // The endpoint, its attachment records and its host resolution.
        l.out.endpoints.push(Endpoint {
            id: EndpointId::new(&p.endpoint),
            addresses: addrs.iter().map(|(a, _, _)| *a).collect(),
        });
        if addrs.is_empty() {
            continue;
        }
        let spans = port.spans;
        // A MAC that an edge port of another device sees has its attachment
        // records on that port only.
        let elsewhere = ext.is_some_and(|e| e.seen_elsewhere.contains_key(&mac));
        for (a, _, extra) in addrs.iter().filter(|_| !elsewhere) {
            let mut provenance = spans.clone();
            provenance.extend(extra.iter().filter(|s| !spans.contains(s)).cloned());
            l.out.attachments.push(AttachmentRecord {
                address: *a,
                device: l.dev.as_str().into(),
                interface: InterfaceId::new(&p.port),
                kind: AttachmentKind::Client,
                host: p.endpoint.clone(),
                provenance,
            });
        }
        let seg = port.segment;
        let own_local: Vec<Prefix> = addrs
            .iter()
            .filter(|(a, len, _)| *len < host_len(*a))
            .map(|(a, len, _)| Prefix::new(*a, *len))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let local = match (own_local.is_empty(), seg) {
            (true, Some(s)) => s.local.clone(),
            _ => own_local,
        };
        let gateway = match seg {
            Some(s) => s.gateway.clone(),
            None if p.guest.kind == GuestKind::Lxc => p.nic.gw.iter().find_map(|g| {
                let (pfx, h) = hosts.domain.longest_match(*g)?;
                let [gateway] = h.as_slice() else {
                    return None;
                };
                (pfx.len() == host_len(*g)).then(|| HostMac {
                    mac: gateway.mac,
                    spans: hosts.evidence(pfx, gateway).to_vec(),
                })
            }),
            None => None,
        };
        let next = if up && p.membership.is_some() {
            l.id(&format!("{}/in", p.port))
        } else {
            check.clone()
        };
        let meta = l.meta(&format!("host/{}", p.port), spans.clone());
        l.push(HostAttachment {
            meta,
            interface: InterfaceId::new(&p.port),
            hosts,
            local,
            gateway: gateway.into_iter().collect(),
            next,
        });
    }

    // An explicit guest tag or trunk can send a frame to a port whose
    // membership in that VLAN depends on an unread bridge list.
    for b in lay
        .bridges
        .iter()
        .filter(|b| b.vlan_aware && b.vids.is_err())
    {
        let native = l.bd(b, None);
        let mut domains = BTreeSet::new();
        for p in &lay.ports {
            if p.nic.bridge.as_deref() == Some(b.name.as_str())
                && let Some(m) = &p.membership
            {
                domains.extend(m.domains().filter(|d| **d != native).cloned());
            }
        }
        if domains.is_empty() {
            continue;
        }
        let uplinks = lay
            .uplinks
            .iter()
            .filter_map(|(name, (m, _))| (!is_port_down(name)).then_some((name, m)));
        let guests = lay.ports.iter().filter_map(|p| {
            (!matches!(p.state, PortState::Down(_))).then_some((&p.port, p.membership.as_ref()?))
        });
        for (port, m) in uplinks.chain(guests) {
            let Some(span) = m
                .invalid_vids
                .as_ref()
                .filter(|_| m.native.as_ref() == Some(&native))
            else {
                continue;
            };
            let meta = l.meta(&format!("{port}/vids"), vec![span.clone()]);
            let pid = PortId::new(port);
            let tags = m.tags_by_domain();
            for d in &domains {
                if !tags.contains_key(d) {
                    flood
                        .entry(d.clone())
                        .or_default()
                        .push((pid.clone(), meta.id.clone()));
                }
            }
            l.push(HostPort {
                table: Default::default(),
                meta,
                port: pid,
                state: PortState::NotLowered("bridge_vids not read".into()),
                addresses: Vec::new(),
                next: None,
            });
        }
    }

    // When every bridge port is down, no ingress can supply the
    // forwarding context. All paths terminate at their own port gate.
    if has_ingress {
        let bridges: Vec<SourceSpan> = lay.bridges.iter().map(|b| b.span.clone()).collect();
        if let Some(reason) = &l.cluster.resources_gap {
            let meta = l.meta("mac", bridges);
            l.push(HostPort {
                table: Default::default(),
                meta,
                port: PortId::new("mac"),
                state: PortState::NotLowered(format!("Proxmox VE guests unknown: {reason}")),
                addresses: Vec::new(),
                next: None,
            });
        } else {
            if !missing.is_empty() {
                // A failed config does not identify a MAC or a bridge. A
                // known unicast still follows its own port without flooding.
                let (details, spans): (Vec<_>, Vec<_>) = missing.into_iter().unzip();
                let meta = l.meta("unread-guests", spans);
                let port = PortId::new("unread-guests");
                for targets in flood.values_mut() {
                    targets.push((port.clone(), meta.id.clone()));
                }
                l.push(HostPort {
                    table: Default::default(),
                    meta,
                    port,
                    state: PortState::NotCollected(details.join(", ")),
                    addresses: Vec::new(),
                    next: None,
                });
            }
            let stacked_bds: BTreeSet<BridgeDomainId> = flood.keys().cloned().collect();
            let meta = l.meta("mac", bridges.clone());
            let denied = down
                .into_iter()
                .filter(|(_, reasons)| reasons.len() > 1)
                .map(|(key, reasons)| (key, reasons.join(", ")))
                .collect();
            l.push(MacLookup {
                stacked: stacked_bds.clone(),
                meta,
                tables: rsim_functions::layer2::MacTables::from(tables)
                    .with_unresolved_local(unresolved_local)
                    .with_conflicts(conflicts)
                    .with_denied_owners(denied),
                egress,
                flood: l.id("flood"),
                hairpin: BTreeSet::new(),
                blocked: BTreeMap::new(),
            });
            let meta = l.meta("flood", bridges);
            l.push(Flood {
                meta,
                ports: flood,
                stacked: stacked_bds,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_tags(membership: &Membership) -> usize {
        let mut scans = 0;
        let mut reference = BTreeMap::new();
        for domain in membership.domains() {
            let tag = if membership.native.as_ref() == Some(domain) {
                None
            } else {
                membership.tagged.iter().find_map(|(tag, candidate)| {
                    scans += 1;
                    (domain == candidate).then_some(*tag)
                })
            };
            reference.insert(domain, tag);
        }
        assert_eq!(membership.tags_by_domain(), reference);
        scans
    }

    #[test]
    fn default_vlan_range_visits_each_tag_once_and_duplicates_keep_the_first_match() {
        let (first, last) = profile::VLAN_AWARE_VIDS;
        let native = BridgeDomainId::new("vmbr0");
        let mut membership = Membership {
            native: Some(native.clone()),
            tagged: (first..=last)
                .map(|v| (v, BridgeDomainId::new(format!("vmbr0v{v}"))))
                .collect(),
            ..Membership::default()
        };
        assert_eq!(membership.tagged.len(), 4093);
        assert_eq!(check_tags(&membership), 8_378_371);
        let duplicate = membership.tagged[&first].clone();
        membership.tagged = BTreeMap::from([
            (first, duplicate.clone()),
            (4, native.clone()),
            (9, duplicate.clone()),
        ]);
        membership.invalid_vids = Some(SourceSpan::line("network", 2));
        check_tags(&membership);
        let tags = membership.tags_by_domain();
        assert_eq!(tags.get(&native), Some(&None));
        assert_eq!(tags.get(&duplicate), Some(&Some(first)));
        assert_eq!(tags.len(), 2);
        assert!(Membership::default().tags_by_domain().is_empty());
    }
}
