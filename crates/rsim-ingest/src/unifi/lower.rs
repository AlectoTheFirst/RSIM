//! Lowering of a UniFi site into layer 2 function instances, endpoints and
//! attachment records.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use rsim_core::{
    BridgeDomainId, EndpointId, FunctionId, InterfaceId, Mac, MacCond, MatchFields, NetFunction,
    ObjectId, PortCond, PortId, Prefix, RulePredicate, SourceSpan,
};
use rsim_engine::{AttachmentKind, AttachmentRecord, Endpoint};
use rsim_functions::layer2::HostAttachment;
use rsim_functions::{
    AclMatch, Flood, HostMac, HostPort, LinkEnd, LinkFacts, MacEntry, MacLookup, Meta, PortEgress,
    PortIngress, PortPeer, PortState, Rule, RuleAction, Unplaced, VendorProfile,
    WirelessAttachment,
};

use crate::collected::NeighbourRow;
use crate::links::{External, VlanInfo};
use crate::unifi::site::{Client, Device, DeviceKind, Forward, Network, Port, Site, Vap, Wlan};

mod owners;
use owners::{HostDomains, Owners};

/// A router interface on the uplink of the site, found by LLDP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterPort {
    /// The router device.
    pub device: String,
    /// The physical interface, for example `eth0`.
    pub interface: String,
    /// The MAC of the UniFi device and its port on the link.
    pub switch: String,
    pub port: u32,
    pub mac: Mac,
    /// The hand-off function of the interface on the router.
    pub handoff: FunctionId,
    /// The addresses of the router on each VLAN of the interface, `None` for
    /// the untagged interface.
    pub vlans: BTreeMap<Option<u16>, Vec<(IpAddr, u8)>>,
    pub provenance: Vec<SourceSpan>,
    /// The physical facts of the router interface.
    pub facts: Option<LinkEnd>,
}

/// The router facts of a site kept from the base pass for host configuration
/// when a scenario takes the router link down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterFacts {
    pub mac: Mac,
    pub vlans: BTreeMap<Option<u16>, Vec<(IpAddr, u8)>>,
    pub provenance: Vec<SourceSpan>,
}

impl RouterFacts {
    pub fn from_port(r: &RouterPort) -> Self {
        Self {
            mac: r.mac,
            vlans: r.vlans.clone(),
            provenance: r.provenance.clone(),
        }
    }
}

/// The clients and ports of a site that sat behind another device of the twin
/// in the base pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BehindFacts {
    pub macs: BTreeSet<Mac>,
    pub ips: BTreeSet<IpAddr>,
    /// Ports `(device_mac, port)` that had a non-router joined peer.
    pub ports: BTreeSet<(String, String)>,
}

/// The scenario inputs for the lowering of a site.
#[derive(Clone, Copy)]
pub struct Scenario<'a> {
    /// The down ports of each twin device.
    pub down: &'a BTreeMap<String, BTreeSet<String>>,
    /// The offline twin devices.
    pub off: &'a BTreeSet<String>,
    /// The spans of the layers of the scenario.
    pub spans: &'a [SourceSpan],
    /// The router facts of the base pass.
    pub base_router: Option<&'a RouterFacts>,
    /// The clients and ports behind another device in the base pass.
    pub base_behind: Option<&'a BehindFacts>,
    /// The ports with a link added by a scenario layer, by twin device.
    pub added_ports: &'a BTreeMap<String, BTreeSet<String>>,
}

/// The function instances, endpoints, attachment records and notes of a
/// site.
#[derive(Default)]
pub struct Lowered {
    pub functions: Vec<Arc<dyn NetFunction>>,
    pub endpoints: Vec<Endpoint>,
    pub attachments: Vec<AttachmentRecord>,
    pub(crate) client_networks: BTreeMap<usize, String>,
    /// The ingress function of the UniFi port that the router port links
    /// to, with the router interface and the facts of the UniFi port.
    pub router_peer: Option<(String, FunctionId, LinkEnd)>,
    /// The host table, the networks and the gateway of each port with a
    /// link of the join and each VLAN on it, by device, port and tag, `None`
    /// for the untagged frames.
    pub segments: BTreeMap<(String, String, Option<u16>), VlanInfo>,
    /// The router and its interface on each joined segment.
    pub segment_routers: SegmentRouters,
    /// The clients and ports that sat behind another device of the twin.
    pub behind: BehindFacts,
    pub notes: Vec<String>,
}

pub type SegmentRouters = BTreeMap<(String, String, Option<u16>), (String, String)>;

/// The facts of the join for the lowering of a site.
#[derive(Clone, Copy)]
pub struct Joins<'a> {
    /// Neighbours observed on the joined router before adding client rows.
    pub router_state: Option<&'a crate::collected::Collected>,
    /// The facts of each device of the estate.
    pub external: &'a BTreeMap<String, External>,
    /// The addresses that a device has behind an uplink.
    pub behind: &'a BTreeSet<IpAddr>,
    /// In a scenario: the VLANs whose spanning tree the layers change, and
    /// the spans of the layers.
    pub stp: Option<(&'a crate::scenario::StpChange, &'a [SourceSpan])>,
    /// In a scenario: the down ports, offline devices and base router facts.
    pub scenario: Option<Scenario<'a>>,
}

/// The files of the sections, for the provenance.
pub struct Files {
    pub port_profiles: String,
    pub devices: String,
    pub clients: String,
    pub networks: String,
    pub wlans: String,
}

/// Where a MAC is: a device and a port name such as `port/3` or
/// `wlan/office`.
type Location = (String, String);

struct L<'a> {
    site: &'a Site,
    profile: &'a VendorProfile,
    prefix: &'a str,
    files: &'a Files,
    router: Option<&'a RouterPort>,
    scenario: Option<Scenario<'a>>,
    down: BTreeMap<usize, BTreeSet<String>>,
    out: Lowered,
}

fn mac(s: &str) -> Option<Mac> {
    s.parse().ok()
}

/// The name of the twin device of a UniFi device.
pub fn device_name(d: &Device) -> String {
    d.name.clone()
}

/// The default network of a site: the one enabled network with no VLAN
/// that is not a WAN network. A site with no such network or with 2 or
/// more has no known default network.
fn default_network_of(site: &Site) -> Result<&Network, String> {
    let mut untagged = site
        .networks
        .iter()
        .filter(|n| n.vlan.is_none() && n.bridge());
    match (untagged.next(), untagged.count()) {
        (Some(n), 0) => Ok(n),
        (None, _) => Err("no native network".to_string()),
        (Some(_), more) => Err(format!(
            "no native network, {} networks with no VLAN",
            more + 1
        )),
    }
}

/// The native network of a port, or why it is not known: the enabled
/// network that the port names, and the default network of the site
/// ([`default_network_of`]) for a port that names no network. A port that
/// names a network that is not in the site or that is disabled has no
/// known native network. A disabled port has no native network.
fn native_of<'a>(site: &'a Site, p: &Port) -> Result<Option<&'a Network>, String> {
    if p.forward == Forward::Disabled {
        return Ok(None);
    }
    match p.native.as_deref() {
        Some(id) => match site.networks.iter().find(|n| n.id == id) {
            Some(n) if n.invalid_vlan => Err(format!("network {id}: VLAN not known")),
            Some(n) if n.bridge() => Ok(Some(n)),
            Some(n) if n.enabled => Err(format!("network {id} has no bridge domain")),
            Some(n) => Err(format!("native network {} disabled", n.name)),
            None => Err(format!("native network {id} not in the site")),
        },
        None => default_network_of(site).map(Some),
    }
}

/// The native network of a port ([`native_of`]) and its tagged networks. A
/// port carries no disabled network.
type Membership<'a> = (Result<Option<&'a Network>, String>, Vec<&'a Network>);

fn membership_of<'a>(site: &'a Site, p: &Port) -> Membership<'a> {
    let native = native_of(site, p);
    let native_id = match &native {
        Ok(Some(n)) => Some(n.id.as_str()),
        Ok(None) | Err(_) => None,
    };
    let tagged = site
        .networks
        .iter()
        .filter(|n| {
            n.vlan.is_some_and(|v| !p.disputed_tags.contains(&v))
                && n.bridge()
                && Some(n.id.as_str()) != native_id
                && p.admits_tag(n)
        })
        .collect();
    (native, tagged)
}

/// Why the frames of each network on a port are not known: a port profile
/// that the section `port_profiles` does not have, a setting of
/// `Port::unhandled`, an access point with no port table whose WLANs give
/// no networks ([`wlan_networks`]), or a forwarding port with no collected
/// STP state.
fn port_not_known(d: &Device, p: &Port) -> Option<String> {
    if d.disconnected {
        Some(format!("{} disconnected from the controller", d.name))
    } else if let Some(id) = &p.profile_not_read {
        Some(format!("port profile {id} not collected"))
    } else if !p.unhandled.is_empty() {
        Some(format!("{} not lowered", p.unhandled.join(", ")))
    } else if d.kind == DeviceKind::AccessPoint
        && d.ports.is_empty()
        && p.forward == Forward::Unstated
    {
        Some("access point with no port table".to_string())
    } else if !p.up_known {
        Some("operational state not known".to_string())
    } else if p.up && p.enabled && p.forward != Forward::Disabled && !p.forwarding() && !p.blocked()
    {
        Some(match &p.stp_state {
            Some(state) => format!("STP state {state} not known"),
            None => "STP state not collected".to_string(),
        })
    } else {
        None
    }
}

/// Why the tagged networks of a port are not known: a port with no forward
/// mode or with a forward mode that the reader does not know.
fn tagged_not_known(p: &Port) -> Option<String> {
    match p.forward {
        Forward::Unstated => Some("no forward mode".to_string()),
        Forward::Other => Some("forward mode not read".to_string()),
        Forward::All | Forward::Native | Forward::Customize | Forward::Disabled => None,
    }
}

impl<'a> L<'a> {
    fn dev_name(&self, d: &Device) -> String {
        device_name(d)
    }
    fn id(&self, d: &Device, f: &str) -> FunctionId {
        FunctionId::new(format!("{}/{f}", self.dev_name(d)))
    }
    /// The meta of the function `f` of `d` with the spans `spans`, else
    /// with the row of the device when `spans` is empty.
    fn meta(&self, d: &Device, f: &str, spans: Vec<SourceSpan>) -> Meta {
        let mut m = Meta::new(self.id(d, f), self.dev_name(d).as_str(), self.profile);
        m.provenance = crate::source::or_span(spans, || self.dev_span(d));
        m
    }
    fn dev_span(&self, d: &Device) -> SourceSpan {
        SourceSpan::row(
            &self.files.devices,
            u32::try_from(d.index + 1).unwrap_or(u32::MAX),
        )
    }
    fn client_span(&self, c: &Client) -> SourceSpan {
        SourceSpan::row(
            &self.files.clients,
            u32::try_from(c.index + 1).unwrap_or(u32::MAX),
        )
    }
    fn bd(&self, n: &Network) -> BridgeDomainId {
        BridgeDomainId::new(format!(
            "{}/{}/{}/{}",
            self.prefix,
            n.id.len(),
            n.id,
            n.name
        ))
    }
    fn membership(&self, p: &Port) -> Membership<'a> {
        membership_of(self.site, p)
    }

    fn is_off(&self, d: &Device) -> bool {
        self.scenario.is_some_and(|s| s.off.contains(&d.name))
    }

    fn is_port_down(&self, d: &Device, port: &str) -> bool {
        self.down
            .get(&d.index)
            .is_some_and(|set| set.contains(port))
            || self.scenario.is_some_and(|s| {
                s.off.contains(&d.name)
                    || s.down
                        .get(&d.name)
                        .is_some_and(|set| crate::scenario::is_down(set, port))
            })
    }

    fn down_port(&mut self, d: &Device, port: &str, name: &str) {
        let reason = if self.is_off(d) {
            format!("device {} is down", d.name)
        } else {
            format!("port {port} is down")
        };
        let mut spans = vec![self.dev_span(d)];
        if let Some(sc) = self.scenario {
            spans.extend(sc.spans.iter().cloned());
        }
        self.out.functions.push(Arc::new(HostPort {
            table: Default::default(),
            meta: self.meta(d, name, spans),
            port: PortId::new(port),
            state: PortState::Down(reason),
            addresses: Vec::new(),
            next: None,
        }));
    }

    fn is_added_port(&self, d: &Device, port: &str) -> bool {
        self.scenario.is_some_and(|s| {
            s.added_ports
                .get(&d.name)
                .is_some_and(|set| set.contains(port))
        })
    }

    /// The live parent of a device and the port on the parent.
    fn parent(&self, d: &Device) -> Option<(&'a Device, u32)> {
        if self.is_off(d) {
            return None;
        }
        if let Some(up) = d.uplink_port
            && self.is_port_down(d, &format!("port/{up}"))
        {
            return None;
        }
        let (m, p) = d.uplink_peer.as_ref()?;
        let x = self.site.device(m)?;
        if x.kind == DeviceKind::Other
            || self.is_off(x)
            || self.is_port_down(x, &format!("port/{p}"))
        {
            return None;
        }
        Some((x, *p))
    }

    /// The root of the live uplink tree containing `d`.
    fn root(&self, d: &'a Device) -> &'a Device {
        let mut cur = d;
        for _ in 0..self.site.devices.len() {
            match self.parent(cur) {
                Some((p, _)) => cur = p,
                None => return cur,
            }
        }
        cur
    }

    /// The device below `d` on the way to `target`, if `target` is below
    /// `d` in the live uplink tree.
    fn child_toward(&self, d: &Device, target: &'a Device) -> Option<(&'a Device, u32)> {
        let mut cur = target;
        for _ in 0..self.site.devices.len() {
            let (p, port) = self.parent(cur)?;
            if p.mac == d.mac {
                return Some((cur, port));
            }
            cur = p;
        }
        None
    }

    /// The port of `d` toward a MAC at `loc`. `None` for the router, which
    /// is above the device with no uplink peer.
    fn port_toward(&self, d: &'a Device, loc: Option<&Location>) -> Option<String> {
        if self.is_off(d) {
            return None;
        }
        match loc {
            Some((dev, port)) if *dev == d.mac => {
                (!self.is_port_down(d, port)).then(|| port.clone())
            }
            Some((dev, port)) => {
                let target = self.site.device(dev)?;
                if self.is_off(target) || self.is_port_down(target, port) {
                    return None;
                }
                match self.child_toward(d, target) {
                    Some((_, port)) => Some(format!("port/{port}")),
                    None if self.parent(d).is_some()
                        && self.root(d).mac == self.root(target).mac =>
                    {
                        d.uplink_port.map(|p| format!("port/{p}"))
                    }
                    None => None,
                }
            }
            None => {
                let r = self.router?;
                if r.switch == d.mac {
                    return self.router_link_port(d).map(|p| format!("port/{p}"));
                }
                let root = self.root(d);
                if self.parent(d).is_some()
                    && root.mac == r.switch
                    && self.router_link_port(root).is_some()
                {
                    d.uplink_port.map(|p| format!("port/{p}"))
                } else {
                    None
                }
            }
        }
    }

    /// The physical facts of a port of a device.
    fn port_facts(&self, d: &Device, idx: u32) -> LinkEnd {
        let p = ports(self.site, d).into_iter().find(|p| p.idx == idx);
        LinkEnd {
            endpoint: None,
            speed_mbps: p.as_ref().and_then(|p| p.speed),
            full_duplex: p.as_ref().and_then(|p| p.full_duplex),
            media: p.and_then(|p| p.media),
            spans: vec![self.dev_span(d)],
        }
    }

    /// The port of the device on the link to the router.
    fn router_link_port(&self, d: &Device) -> Option<u32> {
        self.router
            .filter(|r| r.switch == d.mac && !self.is_port_down(d, &format!("port/{}", r.port)))
            .map(|r| r.port)
    }
}

/// The networks of the uplink of an access point from its WLANs: the one
/// network with no VLAN of a WLAN of an up vap, and the networks with a VLAN
/// of the WLANs of the up vaps. `None` if an up vap has no known WLAN, a
/// WLAN names a network that is not an enabled network of the site, the
/// WLANs name 2 or more networks with no VLAN, or no vap is up.
fn wlan_networks(site: &Site, d: &Device) -> Option<(Option<String>, Vec<String>)> {
    let mut untagged = BTreeSet::new();
    let mut tagged = BTreeSet::new();
    for v in d.vaps.iter().filter(|v| v.up) {
        let w = vap_wlan(site, v).ok()??;
        let n = site.network(&w.network)?;
        if n.vlan.is_some() {
            tagged.insert(n.id.clone());
        } else {
            untagged.insert(n.id.clone());
        }
    }
    if untagged.len() > 1 || (untagged.is_empty() && tagged.is_empty()) {
        return None;
    }
    Some((untagged.into_iter().next(), tagged.into_iter().collect()))
}

/// The STP state of the port of the device of the site at the far end of
/// the uplink of `d`.
fn far_stp_state(site: &Site, d: &Device) -> Option<String> {
    let (m, idx) = d.uplink_peer.as_ref()?;
    let far = site.device(m)?;
    far.ports.iter().find(|p| p.idx == *idx)?.stp_state.clone()
}

/// The ports of a device. An access point with no port table gets one port
/// for its uplink. The port carries the networks of the WLANs of the access
/// point ([`wlan_networks`]) and has the STP state of the far end of the
/// uplink ([`far_stp_state`]). With no such networks its frames are
/// `Unknown` ([`port_not_known`]).
fn ports(site: &Site, d: &Device) -> Vec<Port> {
    if !d.ports.is_empty() {
        return d.ports.clone();
    }
    match d.uplink_port.or(Some(1)) {
        Some(idx) if d.kind == DeviceKind::AccessPoint => {
            let (forward, native, tagged, stp_state) = match wlan_networks(site, d) {
                Some((native, tagged)) => (
                    Forward::Customize,
                    native,
                    Some(tagged),
                    far_stp_state(site, d),
                ),
                None => (Forward::Unstated, None, None, None),
            };
            vec![Port {
                idx,
                up: true,
                up_known: true,
                enabled: true,
                forward,
                native,
                excluded: Vec::new(),
                tagged,
                stp_state,
                stp_edge_port: None,
                is_uplink: None,
                stp_uplink: None,
                profile_not_read: None,
                profile_rows: Vec::new(),
                disputed_tags: BTreeSet::new(),
                isolation: false,
                allowed_macs: None,
                aggregate: None,
                aggregated_by: Ok(None),
                members: Vec::new(),
                speed: d.uplink_speed,
                full_duplex: d.uplink_full_duplex,
                media: d.uplink_media.clone(),
                unhandled: Vec::new(),
            }]
        }
        _ => Vec::new(),
    }
}

/// The port names of a device: its physical ports and its SSID ports.
pub fn port_names(site: &Site, d: &Device) -> Vec<String> {
    let mut out: Vec<String> = ports(site, d)
        .into_iter()
        .flat_map(|p| std::iter::once(p.idx).chain(p.members))
        .map(|idx| format!("port/{idx}"))
        .collect();
    let (ssids, errs) = ssid_ports(site, &d.vaps);
    out.extend(ssids.into_iter().map(|s| s.port));
    out.extend(errs.into_keys().map(|ssid| format!("wlan/{ssid}")));
    out
}

/// The links between lowered devices of a site, from their uplink records.
pub fn intra_links(site: &Site) -> Vec<((String, String), (String, String))> {
    let mut out = Vec::new();
    for d in site.devices.iter().filter(|d| d.kind != DeviceKind::Other) {
        let (Some(up), Some((pmac, pport))) = (d.uplink_port, d.uplink_peer.as_ref()) else {
            continue;
        };
        let Some(parent) = site.device(pmac) else {
            continue;
        };
        if parent.kind == DeviceKind::Other {
            continue;
        }
        out.push((
            (device_name(d), format!("port/{up}")),
            (device_name(parent), format!("port/{pport}")),
        ));
    }
    out
}

/// A wired leaf AP can leave STP to its parent switch. The switch
/// port's operational state and VLAN membership still apply.
fn disabled_ap_peer<'a>(site: &'a Site, d: &Device) -> Option<(&'a Device, &'a Port)> {
    let [p] = d.ports.as_slice() else {
        return None;
    };
    if d.kind != DeviceKind::AccessPoint
        || !d.single_wired_uplink
        || d.uplink_port != Some(p.idx)
        || p.is_uplink == Some(false)
        || p.stp_state.as_deref() != Some("disabled")
        || !p.blocked()
        || port_not_known(d, p).is_some()
        || p.aggregate.is_some()
        || !p.members.is_empty()
    {
        return None;
    }
    let (mac, remote) = d.uplink_peer.as_ref()?;
    let parent = site.device(mac)?;
    if parent.kind != DeviceKind::Switch
        || parent.uplink_port == Some(*remote)
        || site.devices.iter().any(|other| {
            (other.index != d.index && other.uplink_peer == d.uplink_peer)
                || other.uplink_peer.as_ref().is_some_and(|(m, _)| m == &d.mac)
        })
        || d.lldp.iter().any(|(_, m)| m != &parent.mac)
        || parent.lldp.iter().any(|(i, m)| i == remote && m != &d.mac)
    {
        return None;
    }
    let mut peers = parent.ports.iter().filter(|q| q.idx == *remote);
    let peer = peers.next()?;
    if peers.next().is_some() || peer.is_uplink == Some(true) || peer.stp_uplink == Some(true) {
        return None;
    }
    Some((parent, peer))
}

/// The VLANs of each non-edge port of the lowered devices of a site. `None`
/// for a port that carries an untagged network with no VLAN number.
pub fn bridge_ports(site: &Site) -> BTreeMap<(String, String), Option<BTreeSet<u16>>> {
    let mut out = BTreeMap::new();
    let mut edges = BTreeSet::new();
    for ap in &site.devices {
        if let Some((switch, peer)) = disabled_ap_peer(site, ap)
            && peer.stp_edge_port == Some(true)
            && peer.forwarding()
            && port_not_known(switch, peer).is_none()
        {
            edges.insert((switch.index, peer.idx));
            edges.insert((ap.index, ap.ports[0].idx));
        }
    }
    for d in site.devices.iter().filter(|d| d.kind != DeviceKind::Other) {
        for p in ports(site, d) {
            if edges.contains(&(d.index, p.idx)) {
                continue;
            }
            let (native, tagged) = membership_of(site, &p);
            let native = match native {
                Ok(n) => n,
                Err(_) => {
                    out.insert((device_name(d), format!("port/{}", p.idx)), None);
                    continue;
                }
            };
            let below = site.devices.iter().any(|x| {
                x.kind != DeviceKind::Other
                    && x.uplink_peer.as_ref() == Some(&(d.mac.clone(), p.idx))
            });
            let is_bridge = Some(p.idx) == d.uplink_port || below || !tagged.is_empty();
            if !is_bridge {
                continue;
            }
            let vlans = if native.is_some_and(|n| n.vlan.is_none()) {
                None
            } else {
                let set: BTreeSet<u16> = native
                    .into_iter()
                    .chain(tagged)
                    .filter_map(|n| n.vlan)
                    .collect();
                Some(set)
            };
            out.insert((device_name(d), format!("port/{}", p.idx)), vlans);
        }
    }
    out
}

/// The enabled WLAN of an SSID on an access point: the WLAN that the access
/// point names, or else the one WLAN of the SSID. `Err` if the access point
/// names no WLAN and the WLANs of the SSID have more than one network, and
/// for a WLAN with a guest policy or no current WLAN section.
fn vap_wlan<'s>(site: &'s Site, v: &Vap) -> Result<Option<&'s Wlan>, String> {
    let wlan = vap_binding(site, v)?;
    if wlan.is_some_and(|w| w.guest) {
        return Err(format!("SSID {}: guest policy not lowered", v.ssid));
    }
    Ok(wlan)
}

/// A guest WLAN can identify its network even when the policy that
/// admits traffic to the station is unavailable.
fn vap_binding<'s>(site: &'s Site, v: &Vap) -> Result<Option<&'s Wlan>, String> {
    if site.missing_sections.contains(&"wlans") {
        return Err(format!("SSID {}: WLAN section unavailable", v.ssid));
    }
    let wlan = match &v.wlan {
        Some(id) => {
            let mut matching = site.wlans.iter().filter(|w| w.id == *id && w.enabled);
            let first = matching.next();
            if matching.next().is_some() {
                return Err(format!("SSID {}: WLAN ID {id} is ambiguous", v.ssid));
            }
            first
        }
        None => {
            let mut wlans = site.wlans.iter().filter(|w| w.ssid == v.ssid && w.enabled);
            let first = wlans.next();
            if let Some(f) = first
                && wlans.clone().any(|w| w.network != f.network)
            {
                return Err(format!("SSID {} has more than one network", v.ssid));
            }
            if let Some(f) = first
                && wlans.any(|w| {
                    w.guest != f.guest
                        || w.isolation != f.isolation
                        || w.network_error != f.network_error
                })
            {
                return Err(format!("SSID {} has conflicting WLAN policies", v.ssid));
            }
            first
        }
    };
    if let Some(why) = wlan.and_then(|w| w.network_error.as_ref()) {
        return Err(format!("SSID {}: {why}", v.ssid));
    }
    Ok(wlan)
}

/// An SSID port of an access point: the WLAN of its vaps and their radios.
/// `radios_known` is false if a vap of the port names no radio.
struct SsidPort<'s> {
    port: String,
    ssid: String,
    wlan: &'s Wlan,
    radios: BTreeSet<String>,
    radios_known: bool,
}

/// The SSID ports of the up vaps of an access point, and each SSID whose
/// WLAN is not known with the reason. An SSID with one WLAN on the access
/// point has the port `wlan/<ssid>`, and an SSID with more than one WLAN has
/// the port `wlan/<ssid>/wlan-<id>` for each WLAN.
fn ssid_ports<'s>(site: &'s Site, vaps: &[Vap]) -> (Vec<SsidPort<'s>>, BTreeMap<String, String>) {
    type Wlans<'s> = BTreeMap<&'s str, (&'s Wlan, BTreeSet<String>, bool)>;
    let mut by_ssid: BTreeMap<String, Wlans<'s>> = BTreeMap::new();
    let mut errs = BTreeMap::new();
    for v in vaps.iter().filter(|v| v.up) {
        match vap_wlan(site, v) {
            Ok(Some(w)) => {
                let e = by_ssid
                    .entry(v.ssid.clone())
                    .or_default()
                    .entry(w.id.as_str())
                    .or_insert((w, BTreeSet::new(), true));
                e.1.extend(v.radio.clone());
                e.2 &= v.radio.is_some();
            }
            Ok(None) => {
                errs.insert(v.ssid.clone(), format!("SSID {}: no enabled WLAN", v.ssid));
            }
            Err(e) => {
                errs.insert(v.ssid.clone(), e);
            }
        }
    }
    let mut out = Vec::new();
    for (ssid, wlans) in by_ssid {
        if errs.contains_key(&ssid) {
            continue;
        }
        let one = wlans.len() == 1;
        for (id, (wlan, radios, radios_known)) in wlans {
            let port = if one {
                format!("wlan/{ssid}")
            } else {
                format!("wlan/{ssid}/wlan-{id}")
            };
            out.push(SsidPort {
                ssid: ssid.clone(),
                port,
                wlan,
                radios,
                radios_known,
            });
        }
    }
    (out, errs)
}

// STALE, DELAY and PROBE retain a usable MAC. The snapshot reader
// excludes observations from old sections before this lookup.
fn usable(row: &NeighbourRow) -> bool {
    matches!(
        row.state.as_deref(),
        Some("REACHABLE" | "STALE" | "DELAY" | "PROBE" | "PERMANENT")
    )
}

/// Neighbours of the joined router, scoped to station addresses and MACs.
#[derive(Default)]
struct StationEvidence<'a> {
    by_ip: BTreeMap<IpAddr, Vec<&'a NeighbourRow>>,
    by_mac: BTreeMap<Mac, Vec<&'a NeighbourRow>>,
    duplicate_ips: BTreeSet<IpAddr>,
    ambiguous_nd: BTreeSet<(&'a str, IpAddr)>,
    duplicate_macs: BTreeSet<Mac>,
    default: Option<&'a Network>,
}

impl<'a> StationEvidence<'a> {
    fn new(site: &'a Site, state: Option<&'a crate::collected::Collected>) -> Self {
        let mut evidence = Self::default();
        let Some(state) = state else { return evidence };
        evidence.default = default_network_of(site).ok();
        let mut ips = BTreeSet::new();
        let mut macs = BTreeSet::new();
        for c in &site.clients {
            if let Some(ip) = c.ip.as_deref().and_then(|a| a.parse::<IpAddr>().ok())
                && !ips.insert(ip)
            {
                evidence.duplicate_ips.insert(ip);
            }
            if let Some(m) = mac(&c.mac)
                && !macs.insert(m)
            {
                evidence.duplicate_macs.insert(m);
            }
        }
        let mut link_local = BTreeSet::new();
        for row in state.read_neighbours() {
            if let Some(ip) = row.ip.value()
                && ips.contains(&ip)
            {
                evidence.by_ip.entry(ip).or_default().push(row);
            }
            if !usable(row) {
                continue;
            }
            if let Some(IpAddr::V6(a)) = row.ip.value()
                && a.is_unicast_link_local()
            {
                let key = (row.interface.as_ref(), IpAddr::V6(a));
                if !link_local.insert(key) {
                    evidence.ambiguous_nd.insert(key);
                }
            }
            if let Some(m) = row.mac.as_ref().and_then(|a| a.value())
                && macs.contains(&m)
            {
                evidence.by_mac.entry(m).or_default().push(row);
            }
        }
        evidence
    }

    fn exact(&self, c: &Client) -> &[&'a NeighbourRow] {
        c.ip.as_deref()
            .and_then(|a| a.parse::<IpAddr>().ok())
            .and_then(|ip| self.by_ip.get(&ip))
            .map_or(&[], Vec::as_slice)
    }

    /// An active association and a unique neighbour on the same VLAN
    /// can locate a unicast frame without proving the WLAN will admit it.
    /// A link-local neighbour alone needs the missing WLAN binding.
    fn receiver(
        &self,
        site: &'a Site,
        r: &RouterPort,
        c: &Client,
        ap: &str,
        ssid: &str,
    ) -> Option<(&'a Network, &'a NeighbourRow)> {
        let [row] = self.exact(c) else { return None };
        let m = mac(&c.mac)?;
        let d = site.device(ap)?;
        if c.wired
            || d.kind != DeviceKind::AccessPoint
            || self.duplicate_ips.contains(&row.ip.value()?)
            || self.duplicate_macs.contains(&m)
            || m.0 == [0; 6]
            || m.0[0] & 1 != 0
        {
            return None;
        }
        let mut matches = site
            .networks
            .iter()
            .filter(|n| n.bridge() && self.confirmation(r, c, n).is_some());
        let net = matches.next()?;
        if matches.next().is_some() || c.reported_vlan.is_some_and(|v| Some(v) != net.vlan) {
            return None;
        }
        let mut active = d.vaps.iter().filter(|v| v.up && v.ssid == ssid).peekable();
        active.peek()?;
        if !site.missing_sections.contains(&"wlans") {
            for vap in active {
                let wlan = vap_binding(site, vap).ok()??;
                if !wlan.guest || wlan.network != net.id {
                    return None;
                }
            }
        }
        Some((net, *row))
    }

    /// An exact address observation takes precedence, including a conflict.
    /// A link-local neighbour can confirm the station's VLAN when the client
    /// reports the native network and the tag of its active WLAN.
    fn confirmation(&self, r: &RouterPort, c: &Client, net: &Network) -> Option<&'a NeighbourRow> {
        let vlan = net.vlan.filter(|v| (1..=4094).contains(v))?;
        let addresses = r.vlans.get(&net.vlan)?;
        let m = mac(&c.mac)?;
        let interface = format!("{}.{vlan}", r.interface);
        match self.exact(c) {
            [row] => {
                return (row.interface.as_ref() == interface
                    && row.mac.as_ref().and_then(|a| a.value()) == Some(m)
                    && usable(row))
                .then_some(*row);
            }
            [] => {}
            _ => return None,
        }
        let native = self.default?;
        let ip = c.ip.as_deref()?.parse::<IpAddr>().ok()?;
        if c.network_error.is_some()
            || c.unmapped_uuid.is_some()
            || c.network.as_ref() != Some(&native.id)
            || c.named_network
                .as_ref()
                .is_some_and(|id| id != &native.id && id != &net.id)
            || c.reported_vlan != Some(vlan)
            || self.duplicate_ips.contains(&ip)
            || self.duplicate_macs.contains(&m)
            || m.0 == [0; 6]
            || m.0[0] & 1 != 0
            || !ip.is_ipv4()
            || ip.is_unspecified()
            || ip.is_multicast()
            || addresses.iter().any(|(a, _)| *a == ip)
            || !addresses.iter().any(|(a, len)| {
                a.is_ipv4() && (1..32).contains(len) && Prefix::new(*a, *len).contains(ip)
            })
        {
            return None;
        }
        let rows = self.by_mac.get(&m)?;
        if rows.iter().any(|row| row.interface.as_ref() != interface) {
            return None;
        }
        rows.iter().copied().find(|row| {
            matches!(row.ip.value(), Some(IpAddr::V6(a)) if a.is_unicast_link_local()
                && !self.ambiguous_nd.contains(&(row.interface.as_ref(), IpAddr::V6(a))))
        })
    }
}

/// Lowers a site. `prefix` names the bridge domains, for example the
/// device of the site in the store. A client whose address is in
/// `next_hops`, a next hop of a route, is a router and not an endpoint: it
/// keeps its MAC table entries, and a packet to its MAC gives `Unknown` at
/// its port. A port with a peer of the join sends its frames to the peer.
/// A client whose MAC a device declares, whose address is behind an uplink
/// of a device, or that is on a port with a peer of the join is no
/// endpoint: it keeps its host and MAC table entries, and a client on such
/// a port that no device declares has a note and an `Unplaced` ingress.
pub fn lower(
    prefix: &str,
    site: &Site,
    profile: &VendorProfile,
    files: &Files,
    router: Option<&RouterPort>,
    next_hops: &BTreeSet<IpAddr>,
    joins: Joins<'_>,
) -> Lowered {
    let base_router = joins.scenario.and_then(|s| s.base_router);
    let mut l = L {
        site,
        profile,
        prefix,
        files,
        router,
        scenario: joins.scenario,
        down: BTreeMap::new(),
        out: Lowered::default(),
    };
    let devices: Vec<&Device> = site
        .devices
        .iter()
        .filter(|d| {
            if d.kind == DeviceKind::Other {
                l.out.notes.push(format!(
                    "device {} of type {} not lowered",
                    d.name, d.type_name
                ));
                false
            } else {
                true
            }
        })
        .collect();

    for n in site.networks.iter().filter(|n| n.invalid_vlan) {
        l.out.notes.push(format!(
            "network {}: VLAN not known in row {}",
            n.id,
            n.index + 1
        ));
    }
    let mut physical = BTreeMap::new();
    let mut wireless = BTreeMap::new();
    for &d in &devices {
        let dports = ports(site, d);
        if d.disconnected {
            l.out
                .notes
                .push(format!("{} disconnected from the controller", d.name));
            physical.insert(d.index, dports);
            wireless.insert(d.index, (Vec::new(), BTreeMap::new()));
            continue;
        }
        for p in &dports {
            let name = format!("port/{}", p.idx);
            if !p.enabled
                || p.forward == Forward::Disabled
                || (p.up_known && !p.up && !l.is_added_port(d, &name))
            {
                l.down.entry(d.index).or_default().insert(name);
            }
        }
        physical.insert(d.index, dports);
        wireless.insert(d.index, ssid_ports(site, &d.vaps));
    }

    // The location and bridge domain of each client MAC.
    let mut located: Vec<(&Client, Location, &Network)> = Vec::new();
    // These stations can be the target of an observed unicast. Keep them
    // out of host resolution, router neighbour synthesis and delivery.
    let mut receivers: Vec<(&Client, Location, &Network)> = Vec::new();
    let mut refused = Vec::new();
    let mut client_wlan: BTreeMap<usize, &Wlan> = BTreeMap::new();
    let evidence = StationEvidence::new(site, joins.router_state);
    let mut proof = BTreeMap::new();
    let mut unplaced: Vec<(&Client, String, String)> = Vec::new();
    for c in &site.clients {
        let mut not_placed = |dev: &str, why: String, notes: &mut Vec<String>| {
            notes.push(format!("client {}: {why}", c.name));
            unplaced.push((c, dev.to_string(), why));
        };
        if let Some(d) = c
            .switch
            .as_ref()
            .map(|(sw, _)| sw)
            .or_else(|| c.ap.as_ref().map(|(ap, _)| ap))
            .and_then(|m| site.device(m))
            .filter(|d| d.disconnected)
        {
            not_placed(
                &d.mac,
                format!("{} disconnected from the controller", d.name),
                &mut l.out.notes,
            );
            continue;
        }
        let (loc, net) = match (&c.switch, &c.ap) {
            (Some((sw, p)), _) => {
                let dev = site.device(sw);
                let port = dev
                    .and_then(|d| physical.get(&d.index))
                    .and_then(|ports| ports.iter().find(|x| x.idx == *p));
                let name = format!("port/{p}");
                if port.is_some() && dev.is_some_and(|d| l.is_port_down(d, &name)) {
                    refused.push((c, (sw.clone(), name), None));
                    continue;
                }
                let net = match port.map(|p| l.membership(p).0) {
                    Some(Ok(n)) => n,
                    Some(Err(why)) => {
                        not_placed(sw, format!("port {p}: {why}"), &mut l.out.notes);
                        continue;
                    }
                    None => None,
                };
                ((sw.clone(), name), net)
            }
            (None, Some((ap, ssid))) => {
                let Some((ssids, errs)) = site.device(ap).and_then(|d| wireless.get(&d.index))
                else {
                    not_placed(
                        ap,
                        format!("SSID {ssid}: access point not known"),
                        &mut l.out.notes,
                    );
                    continue;
                };
                let ports: Vec<_> = ssids.iter().filter(|p| p.ssid == *ssid).collect();
                if let Some(e) = errs.get(ssid) {
                    if let Some(r) = router
                        && let Some((net, row)) = evidence.receiver(site, r, c, ap, ssid)
                    {
                        receivers.push((c, (ap.clone(), format!("wlan/{ssid}")), net));
                        let mut spans = vec![
                            row.span.clone(),
                            SourceSpan::row(
                                &files.networks,
                                u32::try_from(net.index + 1).unwrap_or(u32::MAX),
                            ),
                        ];
                        spans.extend(r.provenance.iter().cloned());
                        proof.insert(c.index, spans);
                    }
                    not_placed(ap, e.clone(), &mut l.out.notes);
                    continue;
                }
                // With more than one port, the radio of the client picks the
                // port only if each vap of the SSID names its radio.
                let count = ports.len();
                let chosen: Vec<&SsidPort> = if count > 1 {
                    if ports.iter().all(|p| p.radios_known) {
                        ports
                            .into_iter()
                            .filter(|p| c.radio.as_ref().is_some_and(|r| p.radios.contains(r)))
                            .collect()
                    } else {
                        Vec::new()
                    }
                } else {
                    ports
                };
                match chosen.as_slice() {
                    [p] => {
                        client_wlan.insert(c.index, p.wlan);
                        ((ap.clone(), p.port.clone()), site.network(&p.wlan.network))
                    }
                    _ if count == 0 => {
                        not_placed(ap, format!("SSID {ssid}: no active port"), &mut l.out.notes);
                        continue;
                    }
                    _ => {
                        let radio = match c.radio.as_deref() {
                            Some(r) => format!("no WLAN on radio {r}"),
                            None => "radio not known".to_string(),
                        };
                        not_placed(
                            ap,
                            format!("SSID {ssid}: {count} WLANs on the access point, {radio}"),
                            &mut l.out.notes,
                        );
                        continue;
                    }
                }
            }
            _ => {
                not_placed("", "no usable client location".into(), &mut l.out.notes);
                continue;
            }
        };
        let Some(net) = net else {
            not_placed(
                &loc.0,
                "network of its port not known".into(),
                &mut l.out.notes,
            );
            continue;
        };
        if !c.wired
            && let Some(r) = router
            && let Some(row) = evidence.confirmation(r, c, net)
        {
            let mut spans = vec![row.span.clone()];
            spans.extend(r.provenance.iter().cloned());
            proof.insert(c.index, spans);
        } else {
            if let Some(why) = &c.network_error {
                not_placed(&loc.0, why.clone(), &mut l.out.notes);
                continue;
            }
            if let Some(id) = c
                .network
                .iter()
                .chain(&c.named_network)
                .find(|id| **id != net.id)
            {
                not_placed(
                    &loc.0,
                    format!(
                        "network {id} differs from network ID {} ({}) on {}",
                        net.id, net.name, loc.1
                    ),
                    &mut l.out.notes,
                );
                continue;
            }
            if let Some(vlan) = c.reported_vlan
                && Some(vlan) != net.vlan
            {
                not_placed(
                    &loc.0,
                    format!("VLAN {vlan} conflicts with network ID {}", net.id),
                    &mut l.out.notes,
                );
                continue;
            }
            if let Some(id) = &c.unmapped_uuid
                && (!evidence.exact(c).is_empty()
                    || c.named_network.is_none()
                    || c.reported_vlan.is_none())
            {
                not_placed(
                    &loc.0,
                    format!(
                        "network UUID {id} cannot be matched to network ID {} ({}) on {}",
                        net.id, net.name, loc.1
                    ),
                    &mut l.out.notes,
                );
                continue;
            }
        }
        if c.wired
            || c.network.is_some()
            || c.unmapped_uuid.is_some()
            || proof.contains_key(&c.index)
        {
            l.out.client_networks.insert(c.index, net.id.clone());
        }
        located.push((c, loc, net));
    }

    // The clients that are next hops of a route.
    let is_router = |c: &Client| {
        c.ip.as_deref()
            .and_then(|i| i.parse::<IpAddr>().ok())
            .is_some_and(|ip| next_hops.contains(&ip))
    };
    for (c, _, _) in located.iter().filter(|(c, _, _)| is_router(c)) {
        l.out.notes.push(format!(
            "client {}: next hop of a route, not an endpoint",
            c.name
        ));
    }

    // The ports with a peer of the join, other than the router link, and
    // the MACs that the far devices declare behind them.
    let mut joined: BTreeMap<(String, String), &crate::links::Peer> = BTreeMap::new();
    let mut declared: BTreeSet<Mac> = BTreeSet::new();
    for &d in &devices {
        let Some(ext) = joins.external.get(&d.name) else {
            continue;
        };
        let router_link = if l.parent(d).is_none() {
            l.router_link_port(d).map(|p| format!("port/{p}"))
        } else {
            None
        };
        for (port, peers) in &ext.peers {
            if Some(port) == router_link.as_ref() || l.is_port_down(d, port) {
                continue;
            }
            if let [p] = peers.as_slice() {
                joined.insert((d.mac.clone(), port.clone()), p);
            }
        }
        declared.extend(ext.declared.values().flatten().map(|x| x.mac));
    }
    l.out.behind = BehindFacts {
        macs: declared.clone(),
        ips: joins.behind.clone(),
        ports: joined.keys().cloned().collect(),
    };
    // The clients that are behind a device of the twin.
    let base_behind = l.scenario.and_then(|sc| sc.base_behind);
    let behind = |c: &Client, loc: &Location| {
        mac(&c.mac).is_some_and(|m| {
            declared.contains(&m) || base_behind.is_some_and(|b| b.macs.contains(&m))
        }) || c
            .ip
            .as_deref()
            .and_then(|i| i.parse::<IpAddr>().ok())
            .is_some_and(|ip| {
                joins.behind.contains(&ip) || base_behind.is_some_and(|b| b.ips.contains(&ip))
            })
            || joined.contains_key(loc)
            || base_behind.is_some_and(|b| b.ports.contains(loc))
    };

    // Resolve each address within the network of the sending port.
    let mut by_network: BTreeMap<usize, Owners> = BTreeMap::new();
    let mut suffixes: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for c in &site.clients {
        suffixes.entry(endpoint_id(c)).or_default().insert(&c.mac);
    }
    let client_id = |c: &Client| {
        let short = endpoint_id(c);
        if suffixes[&short].len() == 1 {
            short
        } else {
            format!("{}-{}", c.name.replace(' ', "_"), c.mac.replace(':', ""))
        }
    };
    fn insert_owner(owners: &mut Owners, ip: IpAddr, m: Mac, spans: &[SourceSpan]) {
        let entry = owners
            .entry(Prefix::host(ip))
            .or_default()
            .entry(m)
            .or_default();
        for sp in spans {
            if !entry.contains(sp) {
                entry.push(sp.clone());
            }
        }
    }
    for (c, net) in located.iter().map(|(c, _, n)| (*c, *n)).chain(
        refused
            .iter()
            .filter_map(|(c, _, _)| Some((*c, site.network(c.network.as_deref()?)?))),
    ) {
        let owners = by_network.entry(net.index).or_default();
        if let (Some(ip), Some(m)) = (c.ip.as_deref().and_then(|i| i.parse().ok()), mac(&c.mac)) {
            let sp = l.client_span(c);
            insert_owner(owners, ip, m, std::slice::from_ref(&sp));
            if let Some(spans) = proof.get(&c.index) {
                insert_owner(owners, ip, m, spans);
            }
        }
    }
    for net in &site.networks {
        let owners = by_network.entry(net.index).or_default();
        if let Some(base) = base_router
            && let Some(addrs) = base.vlans.get(&net.vlan)
        {
            for (a, _) in addrs {
                insert_owner(owners, *a, base.mac, &base.provenance);
            }
        }
        if let Some(r) = router
            && let Some(addrs) = r.vlans.get(&net.vlan)
        {
            for (a, _) in addrs {
                insert_owner(owners, *a, r.mac, &r.provenance);
            }
        }
    }
    // The addresses of the routed far ends of the other ports of the site
    // on the native network and the tagged networks of the port, where the
    // table has no entry for the address. An address with more than one MAC
    // has no entry.
    let mut far_hosts: BTreeMap<(usize, IpAddr), Vec<HostMac>> = BTreeMap::new();
    for &d in &devices {
        let Some(ext) = joins.external.get(&d.name) else {
            continue;
        };
        for (port, m) in &ext.far_macs {
            if l.port_toward(d, Some(&(d.mac.clone(), port.clone())))
                .is_none()
            {
                continue;
            }
            let Some(xp) = ports(site, d)
                .into_iter()
                .find(|q| format!("port/{}", q.idx) == *port)
            else {
                continue;
            };
            let (native, tagged) = l.membership(&xp);
            let carried = |tag: Option<u16>| match tag {
                None => native.as_ref().ok().copied().flatten(),
                Some(v) => tagged.iter().copied().find(|n| n.vlan == Some(v)),
            };
            let spans: Vec<SourceSpan> = ext
                .peers
                .get(port)
                .into_iter()
                .flatten()
                .flat_map(|p| p.provenance.iter().cloned())
                .collect();
            let addrs = ext
                .far_addresses
                .get(port)
                .into_iter()
                .flatten()
                .filter_map(|(tag, list)| Some((carried(*tag)?.index, list)))
                .flat_map(|(net, list)| list.iter().map(move |(a, _)| (net, *a)));
            for key in addrs {
                far_hosts.entry(key).or_default().push(HostMac {
                    mac: *m,
                    spans: spans.clone(),
                });
            }
        }
    }
    for ((net, a), list) in far_hosts {
        let owners = by_network.entry(net).or_default();
        let p = Prefix::host(a);
        if owners.contains_key(&p) {
            continue;
        }
        let macs: BTreeSet<Mac> = list.iter().map(|h| h.mac).collect();
        if macs.len() > 1 {
            l.out.notes.push(format!(
                "address {a}: the routed far ends have {} MACs, no host entry",
                macs.len()
            ));
            continue;
        }
        if let Some(h) = list.into_iter().next() {
            insert_owner(owners, a, h.mac, &h.spans);
        }
    }
    let hosts = HostDomains::new(by_network);

    for &d in &devices {
        let dports = &physical[&d.index];
        let mut mac_tables: BTreeMap<BridgeDomainId, BTreeMap<Mac, MacEntry>> = BTreeMap::new();
        let mut flood: BTreeMap<BridgeDomainId, Vec<(PortId, FunctionId)>> = BTreeMap::new();
        let mut egress: BTreeMap<PortId, FunctionId> = BTreeMap::new();
        // The sink of each port whose membership is not known, with the
        // networks of the known part.
        let mut native_sinks: BTreeMap<PortId, (FunctionId, BTreeSet<BridgeDomainId>)> =
            BTreeMap::new();

        // Ports.
        let parent = l.parent(d);
        let router_port = if parent.is_none() {
            l.router_link_port(d)
        } else {
            None
        };
        // The frames of an isolated port go to the MAC lookup `mac/isolated`
        // and the flood `flood/isolated`, which give `Unknown` toward the
        // other isolated ports of the device.
        let mut isolated = BTreeSet::new();
        let mac_gap = site
            .missing_sections
            .iter()
            .copied()
            .filter(|s| matches!(*s, "networks" | "clients"))
            .collect::<Vec<_>>();
        let mut regular_ingress = false;
        for p in dports {
            let (native, tagged) = l.membership(p);
            let pid_str = format!("port/{}", p.idx);
            let pid = PortId::new(&pid_str);
            if l.is_port_down(d, &pid_str) {
                // A joined router can still target this entry from the link summary.
                l.down_port(d, &pid_str, &format!("{pid_str}/in"));
                continue;
            }
            let span = l.dev_span(d);
            let mut evidence = vec![span.clone()];
            evidence.extend(
                p.profile_rows
                    .iter()
                    .map(|row| SourceSpan::row(&l.files.port_profiles, *row)),
            );
            // On a port whose native network, tagged networks or whole
            // membership is not known, the frames in that part are `Unknown`
            // at `port/<n>/in`, and a frame out in a network outside the known
            // part goes to `port/<n>/unknown`, which gives `Unknown`.
            let all_why = if !d.disconnected && l.is_added_port(d, &pid_str) {
                None
            } else {
                port_not_known(d, p)
            };
            let tagged_why = tagged_not_known(p);
            let (native, native_why) = match native {
                Ok(n) => (n, None),
                Err(why) => (None, Some(why)),
            };
            let whys: Vec<&str> = [&all_why, &native_why, &tagged_why]
                .into_iter()
                .flatten()
                .map(String::as_str)
                .collect();
            let disputed = |n: &Network| n.vlan.is_some_and(|v| p.disputed_tags.contains(&v));
            let unknown_why = if !whys.is_empty() {
                Some(format!("{} port {}: {}", d.name, p.idx, whys.join(", ")))
            } else if !p.disputed_tags.is_empty() {
                Some(format!(
                    "{} port {} has conflicting VLAN profiles",
                    d.name, p.idx
                ))
            } else {
                None
            };
            if let Some(why) = &unknown_why {
                l.out.notes.push(why.clone());
                let f = format!("port/{}/unknown", p.idx);
                let id = l.id(d, &f);
                l.out.functions.push(Arc::new(AclMatch {
                    meta: l.meta(d, &f, evidence.clone()),
                    acl: ObjectId::new(id.to_string()),
                    rules: vec![Rule::unhandled(why.clone(), span.clone())],
                    default: RuleAction::Deny,
                    next: id.clone(),
                    skips_local: false,
                }));
                let mut carried: BTreeSet<BridgeDomainId> = BTreeSet::new();
                if all_why.is_none() {
                    carried.extend(native.map(|n| l.bd(n)));
                    if tagged_why.is_none() {
                        carried.extend(tagged.iter().filter(|n| n.vlan.is_some()).map(|n| l.bd(n)));
                    }
                }
                if whys.is_empty() {
                    // A known exclusion is still a definite rejection.
                    carried.extend(
                        site.networks
                            .iter()
                            .filter(|n| !disputed(n))
                            .map(|n| l.bd(n)),
                    );
                }
                native_sinks.insert(pid.clone(), (id.clone(), carried.clone()));
                for n in site.networks.iter().filter(|n| {
                    n.bridge() && !carried.contains(&l.bd(n)) && (!whys.is_empty() || disputed(n))
                }) {
                    flood
                        .entry(l.bd(n))
                        .or_default()
                        .push((pid.clone(), id.clone()));
                }
            }
            // A port with port security takes the frames at `port/<n>/in`,
            // sends the frames from an allowed MAC to `port/<n>/secure`, and
            // gives `Unknown` for the others.
            let entry = format!("port/{}/in", p.idx);
            let in_id = match &p.allowed_macs {
                Some(macs) if all_why.is_none() => {
                    let next = format!("port/{}/secure", p.idx);
                    let id = l.id(d, &entry);
                    let allowed = RulePredicate::exact(MatchFields {
                        src_mac: MacCond::In(macs.clone()),
                        ..MatchFields::any()
                    });
                    l.out.functions.push(Arc::new(AclMatch {
                        meta: l.meta(d, &entry, evidence.clone()),
                        acl: ObjectId::new(id.to_string()),
                        rules: vec![
                            Rule::new("port_security_mac_address", allowed, RuleAction::Permit),
                            Rule::unhandled(
                                format!(
                                    "{} port {}: port security, source MAC not in port_security_mac_address",
                                    d.name, p.idx
                                ),
                                span.clone(),
                            ),
                        ],
                        default: RuleAction::Deny,
                        next: l.id(d, &next),
                        skips_local: false,
                    }));
                    next
                }
                _ => entry.clone(),
            };
            let tagged_in = match &unknown_why {
                Some(why) => {
                    let tagged_in = format!("port/{}/ingress", p.idx);
                    let id = l.id(d, &in_id);
                    let tagged_frame = RulePredicate::exact(MatchFields {
                        vlan: PortCond::In(vec![(0, 4095)]),
                        ..MatchFields::any()
                    });
                    let (rules, default) = match (&all_why, &native_why, &tagged_why) {
                        (None, None, None) => (
                            vec![Rule::unhandled_within(
                                why.clone(),
                                RulePredicate::exact(MatchFields {
                                    vlan: PortCond::In(
                                        p.disputed_tags.iter().map(|v| (*v, *v)).collect(),
                                    ),
                                    ..MatchFields::any()
                                }),
                                span.clone(),
                            )],
                            RuleAction::Permit,
                        ),
                        (None, Some(_), None) => (
                            vec![
                                Rule::new("tagged frame", tagged_frame, RuleAction::Permit),
                                Rule::unhandled(format!("{why}, untagged frame"), span.clone()),
                            ],
                            RuleAction::Deny,
                        ),
                        (None, None, Some(_)) => (
                            vec![Rule::unhandled_within(
                                format!("{why}, tagged frame"),
                                tagged_frame,
                                span.clone(),
                            )],
                            RuleAction::Permit,
                        ),
                        _ => (
                            vec![Rule::unhandled(why.clone(), span.clone())],
                            RuleAction::Deny,
                        ),
                    };
                    l.out.functions.push(Arc::new(AclMatch {
                        meta: l.meta(d, &in_id, evidence.clone()),
                        acl: ObjectId::new(id.to_string()),
                        rules,
                        default,
                        next: l.id(d, &tagged_in),
                        skips_local: false,
                    }));
                    tagged_in
                }
                None => in_id.clone(),
            };
            // The peer of the port.
            let local = l.port_facts(d, p.idx);
            let (peer, remote) = if Some(p.idx) == d.uplink_port
                && let Some((up, rp)) = parent
            {
                (
                    Some(l.id(up, &format!("port/{rp}/in"))),
                    Some(l.port_facts(up, rp)),
                )
            } else if Some(p.idx) == router_port {
                let r = router.expect("a router port has a router");
                l.out.router_peer = Some((r.interface.clone(), l.id(d, &entry), local.clone()));
                (Some(r.handoff.clone()), r.facts.clone())
            } else if let Some(j) = joined.get(&(d.mac.clone(), pid_str.clone())) {
                (Some(j.target.clone()), j.remote.clone())
            } else {
                match site.devices.iter().find(|c| {
                    c.uplink_peer.as_ref() == Some(&(d.mac.clone(), p.idx))
                        && c.kind != DeviceKind::Other
                        && l.parent(c).is_some()
                }) {
                    Some(c) => match c.uplink_port {
                        Some(up) => (
                            Some(l.id(c, &format!("port/{up}/in"))),
                            Some(l.port_facts(c, up)),
                        ),
                        None => (None, None),
                    },
                    None => (None, None),
                }
            };
            let link = peer.as_ref().map(|_| LinkFacts { local, remote });
            let port_hosts: BTreeMap<Mac, EndpointId> = located
                .iter()
                .filter(|(c, _, _)| !is_router(c))
                .filter(|(c, loc, _)| !behind(c, loc))
                .filter(|(_, loc, _)| loc.0 == d.mac && loc.1 == pid_str)
                .filter_map(|(c, _, _)| Some((mac(&c.mac)?, EndpointId::new(client_id(c)))))
                .collect();
            let has_peer = peer.is_some();
            // The sole wired uplink of an access point is a leaf link.
            // A loss elsewhere cannot give that AP another root path.
            let leaf = |ap: &Device| {
                ap.kind == DeviceKind::AccessPoint && ap.ports.len() <= 1 && l.parent(ap).is_some()
            };
            let leaf_link = has_peer
                && (leaf(d)
                    || site.devices.iter().any(|ap| {
                        ap.uplink_peer
                            .as_ref()
                            .is_some_and(|(m, n)| m == &d.mac && *n == p.idx)
                            && leaf(ap)
                    }));
            let forwarding = p.forwarding()
                || (l.is_added_port(d, &pid_str)
                    && p.enabled
                    && p.forward != Forward::Disabled
                    && p.stp_state.as_deref().is_none_or(|s| s == "forwarding"));
            let mut stale_down = Vec::new();
            let mut stale_topo = Vec::new();
            let mut decisions = BTreeMap::new();
            let ap_peer = disabled_ap_peer(site, d)
                .filter(|(switch, port)| {
                    parent.is_some()
                        && l.router_link_port(switch) != Some(port.idx)
                        && !joined.contains_key(&(switch.mac.clone(), format!("port/{}", port.idx)))
                })
                .map(|(switch, port)| (switch, port, l.membership(port)));
            let mut blocked = BTreeMap::new();
            let out_name = format!("port/{}/out", p.idx);
            let out_id = l.id(d, &out_name);
            if p.blocked() || forwarding && all_why.is_none() {
                let known = tagged
                    .iter()
                    .copied()
                    .filter(|_| !forwarding || tagged_why.is_none());
                for n in native.into_iter().chain(known) {
                    if let Some((stp, layers)) = joins.stp
                        && !stp.is_empty()
                        && (p.blocked() && ap_peer.as_ref().is_none_or(|(_, q, _)| !q.forwarding())
                            || has_peer
                                && (Some(p.idx) != router_port && !leaf_link || stp.any_topology()))
                        && n.vlan.is_none_or(|v| stp.has(v))
                    {
                        let topology = n
                            .vlan
                            .map_or_else(|| stp.any_topology(), |v| stp.has_topology(v));
                        let reason = if topology {
                            stale_topo.push(n);
                            crate::scenario::STP_AFTER_TOPOLOGY_CHANGE
                        } else {
                            stale_down.push(n);
                            crate::scenario::STP_AFTER_LINK_DOWN
                        };
                        let why = format!(
                            "{} port {}: {reason} in the network {}",
                            d.name, p.idx, n.name
                        );
                        let spans = std::iter::once(span.clone())
                            .chain(layers.iter().cloned())
                            .collect();
                        decisions.insert(
                            l.bd(n),
                            rsim_functions::layer2::BridgePortDecision {
                                forwarding: None,
                                reason: why,
                                spans,
                            },
                        );
                        continue;
                    }
                    if p.blocked() {
                        if d.kind != DeviceKind::AccessPoint || d.ports.is_empty() {
                            blocked.insert(l.bd(n), span.clone());
                            continue;
                        }
                        let mut spans = evidence.clone();
                        let (pass, reason) =
                            if let Some((switch, port, (untagged, tags))) = &ap_peer {
                                spans.push(l.dev_span(switch));
                                let name = format!("{} port {}", switch.name, port.idx);
                                let tagged_here = native != Some(n);
                                let gap = port_not_known(switch, port).or_else(|| {
                                    if tagged_here {
                                        tagged_not_known(port)
                                    } else {
                                        untagged.as_ref().err().cloned()
                                    }
                                });
                                let admitted = if tagged_here {
                                    tags.contains(&n)
                                } else {
                                    untagged.as_ref().ok().copied().flatten() == Some(n)
                                };
                                if let Some(why) = gap {
                                    (None, format!("{name}: {why}"))
                                } else if !port.forwarding() {
                                    (Some(false), format!("{name} does not forward"))
                                } else if !admitted {
                                    (Some(false), format!("{name} does not admit {}", n.name))
                                } else {
                                    let role = if port.stp_edge_port == Some(true) {
                                        "edge port"
                                    } else {
                                        "port"
                                    };
                                    (
                                        Some(true),
                                        format!(
                                            "The AP leaves STP to {}. Its {role} {} forwards {}.",
                                            switch.name, port.idx, n.name
                                        ),
                                    )
                                }
                            } else {
                                let state = p.stp_state.as_deref().unwrap_or_default();
                                (
                                    Some(false),
                                    format!(
                                        "AP port {} STP state {state} prevents forwarding in {}",
                                        p.idx, n.name
                                    ),
                                )
                            };
                        decisions.insert(
                            l.bd(n),
                            rsim_functions::layer2::BridgePortDecision {
                                forwarding: pass,
                                reason,
                                spans,
                            },
                        );
                        if pass != Some(false) {
                            flood
                                .entry(l.bd(n))
                                .or_default()
                                .push((pid.clone(), l.id(d, &format!("port/{}/stp-out", p.idx))));
                        }
                        continue;
                    }
                    flood
                        .entry(l.bd(n))
                        .or_default()
                        .push((pid.clone(), out_id.clone()));
                }
            }
            let mac_next = if p.isolation {
                isolated.insert(pid.clone());
                l.id(d, "mac/isolated")
            } else {
                regular_ingress = true;
                l.id(d, "mac")
            };
            let mut gate = |direction: &str, next: FunctionId| {
                if decisions.is_empty() && blocked.is_empty() {
                    return next;
                }
                let f = format!("port/{}/stp-{direction}", p.idx);
                let meta = l.meta(d, &f, evidence.clone());
                l.out
                    .functions
                    .push(Arc::new(rsim_functions::layer2::BridgePortState {
                        meta,
                        port: pid.clone(),
                        blocked: blocked.clone(),
                        decisions: decisions.clone(),
                        next,
                    }));
                l.id(d, &f)
            };
            let in_next = gate("in", mac_next);
            // With a terminal MAC lookup there is no bridge domain for
            // an egress gate, a flood or a port egress.
            if mac_gap.is_empty() {
                egress.insert(pid.clone(), gate("out", out_id));
            }
            let meta = l.meta(d, &tagged_in, evidence.clone());
            l.out.functions.push(Arc::new(PortIngress {
                tags: rsim_functions::TagRules::not_known(PORT_TPIDS, None),
                meta,
                port: pid.clone(),
                native: native.map(|n| l.bd(n)),
                tagged: tagged
                    .iter()
                    .filter_map(|n| n.vlan.map(|v| (v, l.bd(n))))
                    .collect(),
                next: in_next,
            }));
            if !mac_gap.is_empty() {
                continue;
            }
            let meta = l.meta(d, &out_name, evidence.clone());
            l.out.functions.push(Arc::new(PortEgress {
                transparent: false,
                stacked: Default::default(),
                mtu: None,
                meta,
                port: pid.clone(),
                native: native.map(|n| l.bd(n)),
                tagged: tagged
                    .iter()
                    .filter_map(|n| n.vlan.map(|v| (l.bd(n), rsim_core::VlanTag::dot1q(v))))
                    .collect(),
                peers: peer
                    .map(|target| PortPeer { target, link })
                    .into_iter()
                    .collect(),
                hosts: port_hosts,
            }));
            if let Some((_, layers)) = joins.stp {
                for (stale, suffix, reason) in [
                    (
                        &stale_down,
                        "stp-link-down",
                        crate::scenario::STP_AFTER_LINK_DOWN,
                    ),
                    (
                        &stale_topo,
                        "stp-topology-change",
                        crate::scenario::STP_AFTER_TOPOLOGY_CHANGE,
                    ),
                ] {
                    if !stale.is_empty() {
                        let name = format!("port/{}/{suffix}", p.idx);
                        let names: Vec<&str> = stale.iter().map(|n| n.name.as_str()).collect();
                        let why = format!(
                            "{} port {}: {reason} in the network {}",
                            d.name,
                            p.idx,
                            names.join(", ")
                        );
                        let span = l.dev_span(d);
                        let spans = std::iter::once(span.clone())
                            .chain(layers.iter().cloned())
                            .collect();
                        let id = l.id(d, &name);
                        l.out.functions.push(Arc::new(AclMatch {
                            meta: l.meta(d, &name, spans),
                            acl: ObjectId::new(id.to_string()),
                            rules: vec![Rule::unhandled(why, span)],
                            default: RuleAction::Deny,
                            next: id.clone(),
                            skips_local: false,
                        }));
                        for n in stale {
                            flood
                                .entry(l.bd(n))
                                .or_default()
                                .push((pid.clone(), id.clone()));
                        }
                    }
                }
            }
        }

        // SSIDs.
        let (ssids, ssid_errs) = &wireless[&d.index];
        let active_ssids: Vec<_> = ssids
            .iter()
            .filter(|sp| !l.is_port_down(d, &sp.port))
            .filter_map(|sp| Some((sp, site.network(&sp.wlan.network)?)))
            .collect();
        regular_ingress |= !active_ssids.is_empty();
        for (ssid, e) in ssid_errs {
            l.out
                .notes
                .push(format!("{}: {e}, SSID not lowered", d.name));
            // A flood of each network of the SSID reaches the SSID, where
            // the frame is unknown.
            let port_name = format!("wlan/{ssid}");
            if !mac_gap.is_empty()
                || (!regular_ingress && isolated.is_empty())
                || l.is_port_down(d, &port_name)
            {
                continue;
            }
            let pid = PortId::new(&port_name);
            let nets: BTreeSet<&str> = site
                .wlans
                .iter()
                .filter(|w| w.ssid == *ssid && w.enabled)
                .map(|w| w.network.as_str())
                .collect();
            let unknown_network =
                nets.is_empty() || nets.iter().any(|id| site.network(id).is_none());
            for n in site
                .networks
                .iter()
                .filter(|n| n.bridge() && (unknown_network || nets.contains(n.id.as_str())))
            {
                let name = format!("wlan/{ssid}/out/{}", n.name);
                let out_id = l.id(d, &name);
                flood
                    .entry(l.bd(n))
                    .or_default()
                    .push((pid.clone(), out_id));
                let meta = l.meta(d, &name, vec![l.dev_span(d)]);
                l.out.functions.push(Arc::new(PortEgress {
                    transparent: false,
                    stacked: Default::default(),
                    mtu: None,
                    meta,
                    port: pid.clone(),
                    native: Some(l.bd(n)),
                    tagged: BTreeMap::new(),
                    peers: Vec::new(),
                    hosts: BTreeMap::new(),
                }));
            }
        }
        if !regular_ingress && isolated.is_empty() {
            continue;
        }
        for (sp, n) in active_ssids {
            let w = sp.wlan;
            let pid = PortId::new(&sp.port);
            let span = SourceSpan::row(
                &l.files.wlans,
                u32::try_from(w.index + 1).unwrap_or(u32::MAX),
            );
            let meta = l.meta(d, &format!("{}/in", sp.port), vec![span.clone()]);
            l.out.functions.push(Arc::new(WirelessAttachment {
                meta,
                port: pid.clone(),
                bridge_domain: l.bd(n),
                next: l.id(d, "mac"),
            }));
            if !mac_gap.is_empty() {
                continue;
            }
            let hosts_on: BTreeMap<Mac, EndpointId> = located
                .iter()
                .filter(|(c, _, _)| !is_router(c))
                .filter(|(_, loc, _)| loc.0 == d.mac && loc.1 == sp.port)
                .filter_map(|(c, _, _)| Some((mac(&c.mac)?, EndpointId::new(client_id(c)))))
                .collect();
            let out_name = format!("{}/out", sp.port);
            let meta = l.meta(d, &out_name, vec![span]);
            l.out.functions.push(Arc::new(PortEgress {
                transparent: false,
                stacked: Default::default(),
                mtu: None,
                meta,
                port: pid.clone(),
                native: Some(l.bd(n)),
                tagged: BTreeMap::new(),
                peers: Vec::new(),
                hosts: hosts_on,
            }));
            let out_id = l.id(d, &out_name);
            egress.insert(pid.clone(), out_id.clone());
            flood.entry(l.bd(n)).or_default().push((pid, out_id));
        }

        let mut conflicts = BTreeMap::<BridgeDomainId, BTreeSet<Mac>>::new();
        // The MAC table from the client attachment and the topology.
        let targets = located
            .iter()
            .map(|t| (t, false))
            .chain(receivers.iter().map(|t| (t, true)));
        for ((c, loc, net), unresolved) in targets {
            let (Some(m), Some(port)) = (mac(&c.mac), l.port_toward(d, Some(loc))) else {
                continue;
            };
            let port = if unresolved && loc.0 == d.mac {
                // Only directed unicast reaches this station's unresolved
                // policy. Flooding the SSID remains a separate operation.
                let name = format!("unplaced/{}", client_id(c));
                let port = PortId::new(&name);
                egress.insert(port.clone(), l.id(d, &name));
                port
            } else {
                PortId::new(port)
            };
            let e = mac_tables
                .entry(l.bd(net))
                .or_default()
                .entry(m)
                .or_insert_with(|| MacEntry {
                    port: port.clone(),
                    spans: vec![l.dev_span(d)],
                });
            if e.port != port {
                conflicts.entry(l.bd(net)).or_default().insert(m);
                e.port = e.port.clone().min(port);
            }
            e.spans.push(l.client_span(c));
            if unresolved {
                e.spans.extend(proof[&c.index].iter().cloned());
            }
        }
        if let Some(r) = router
            && let Some(port) = l.port_toward(d, None)
        {
            for n in site.networks.iter().filter(|n| n.bridge()) {
                if r.vlans.contains_key(&n.vlan) {
                    mac_tables.entry(l.bd(n)).or_default().insert(
                        r.mac,
                        MacEntry {
                            port: PortId::new(port.clone()),
                            spans: r.provenance.clone(),
                        },
                    );
                }
            }
        }
        // The MACs that a far device declares behind a port with a peer of
        // the join, in the network of their tag on that port.
        for (dev, port) in joined.keys() {
            let Some(x) = site.device(dev) else {
                continue;
            };
            let Some(list) = joins
                .external
                .get(&x.name)
                .and_then(|e| e.declared.get(port))
            else {
                continue;
            };
            let Some(xp) = ports(site, x)
                .into_iter()
                .find(|q| format!("port/{}", q.idx) == *port)
            else {
                continue;
            };
            let (native, tagged) = l.membership(&xp);
            let Ok(native) = native else {
                continue;
            };
            let Some(toward) = l.port_toward(d, Some(&(dev.clone(), port.clone()))) else {
                continue;
            };
            for x_mac in list {
                let net = match x_mac.tag {
                    None => native,
                    Some(v) => tagged
                        .iter()
                        .copied()
                        .chain(native)
                        .find(|n| n.vlan == Some(v)),
                };
                let Some(net) = net else {
                    if d.mac == *dev {
                        l.out.notes.push(format!(
                            "{} {port}: no network of the tag {:?} of the declared MAC {:?}",
                            x.name, x_mac.tag, x_mac.mac
                        ));
                    }
                    continue;
                };
                mac_tables.entry(l.bd(net)).or_default().insert(
                    x_mac.mac,
                    MacEntry {
                        port: PortId::new(&toward),
                        spans: vec![x_mac.span.clone(), l.dev_span(d)],
                    },
                );
            }
        }
        // The MAC of the routed far end of each port of the site with one,
        // in the networks of the port of the tags of its addresses.
        for &x in &devices {
            let Some(ext) = joins.external.get(&x.name) else {
                continue;
            };
            for (port, fm) in &ext.far_macs {
                let Some(xp) = ports(site, x)
                    .into_iter()
                    .find(|q| format!("port/{}", q.idx) == *port)
                else {
                    continue;
                };
                let (native, tagged) = l.membership(&xp);
                let Some(toward) = l.port_toward(d, Some(&(x.mac.clone(), port.clone()))) else {
                    continue;
                };
                let tags = ext
                    .far_addresses
                    .get(port)
                    .into_iter()
                    .flat_map(|v| v.keys());
                for tag in tags {
                    let net = match (tag, &native) {
                        (None, Ok(n)) => *n,
                        (None, Err(_)) => continue,
                        (Some(v), _) => tagged.iter().copied().find(|n| n.vlan == Some(*v)),
                    };
                    let Some(net) = net else { continue };
                    let mut spans: Vec<SourceSpan> = ext
                        .peers
                        .get(port)
                        .into_iter()
                        .flatten()
                        .flat_map(|p| p.provenance.iter().cloned())
                        .collect();
                    spans.push(l.dev_span(d));
                    mac_tables
                        .entry(l.bd(net))
                        .or_default()
                        .entry(*fm)
                        .or_insert(MacEntry {
                            port: PortId::new(&toward),
                            spans,
                        });
                }
            }
        }
        // A MAC behind a port with a membership that is not known, in a
        // network outside the known part, is on the port `port/<n>/unknown`,
        // whose egress is the sink of the port.
        for (bd, table) in &mut mac_tables {
            for e in table.values_mut() {
                if let Some((sink, carried)) = native_sinks.get(&e.port)
                    && !carried.contains(bd)
                {
                    let native_port = PortId::new(format!("{}/unknown", e.port));
                    egress.insert(native_port.clone(), sink.clone());
                    e.port = native_port;
                }
            }
        }
        // A frame of an SSID port to a client of the same SSID port, or to a
        // client of an isolated WLAN on the same access point, is `Unknown`.
        // With client isolation, a frame of the SSID port to a wireless
        // client of the WLAN on any access point is `Unknown`.
        let hairpin = BTreeSet::new();
        let mut blocked: BTreeMap<PortId, BTreeSet<Mac>> = BTreeMap::new();
        for sp in ssids {
            let pid = PortId::new(&sp.port);
            if sp.wlan.isolation {
                let macs = located
                    .iter()
                    .filter(|(c, loc, _)| {
                        client_wlan
                            .get(&c.index)
                            .is_some_and(|w| w.id == sp.wlan.id || (w.isolation && loc.0 == d.mac))
                    })
                    .filter_map(|(c, _, _)| mac(&c.mac))
                    .collect();
                blocked.insert(pid, macs);
            } else {
                let macs = located
                    .iter()
                    .filter(|(c, loc, _)| {
                        loc.0 == d.mac
                            && (loc.1 == sp.port
                                || client_wlan.get(&c.index).is_some_and(|w| w.isolation))
                    })
                    .filter_map(|(c, _, _)| mac(&c.mac))
                    .collect();
                blocked.insert(pid, macs);
            }
        }
        if !isolated.is_empty() {
            let meta = l.meta(d, "mac/isolated", vec![l.dev_span(d)]);
            if !mac_gap.is_empty() {
                l.out.functions.push(Arc::new(HostPort {
                    table: Default::default(),
                    meta,
                    port: PortId::new("mac/isolated"),
                    state: PortState::NotLowered(format!(
                        "UniFi sections not read: {}",
                        mac_gap.join(", ")
                    )),
                    addresses: Vec::new(),
                    next: None,
                }));
            } else {
                let mut blocked = blocked.clone();
                for pid in &isolated {
                    let macs = mac_tables
                        .values()
                        .flat_map(|t| t.iter())
                        .filter(|(_, e)| e.port != *pid && isolated.contains(&e.port))
                        .map(|(m, _)| *m);
                    blocked.entry(pid.clone()).or_default().extend(macs);
                }
                l.out.functions.push(Arc::new(MacLookup {
                    stacked: Default::default(),
                    meta,
                    tables: rsim_functions::layer2::MacTables::from(&mac_tables)
                        .with_conflicts(conflicts.clone()),
                    egress: egress.clone(),
                    flood: l.id(d, "flood/isolated"),
                    hairpin: hairpin.clone(),
                    blocked,
                }));
                let span = l.dev_span(d);
                let mut sinks: BTreeMap<PortId, FunctionId> = BTreeMap::new();
                for pid in &isolated {
                    let f = format!("flood/isolated/{pid}");
                    let id = l.id(d, &f);
                    l.out.functions.push(Arc::new(AclMatch {
                        meta: l.meta(d, &f, vec![span.clone()]),
                        acl: ObjectId::new(id.to_string()),
                        rules: vec![Rule::unhandled(
                            format!(
                                "{} {pid}: isolation from another isolated port not known",
                                d.name
                            ),
                            span.clone(),
                        )],
                        default: RuleAction::Deny,
                        next: id.clone(),
                        skips_local: false,
                    }));
                    sinks.insert(pid.clone(), id);
                }
                let ports: BTreeMap<BridgeDomainId, Vec<(PortId, FunctionId)>> = flood
                    .iter()
                    .map(|(bd, v)| {
                        let copies = v.iter().map(|(p, f)| match sinks.get(p) {
                            Some(sink) => (p.clone(), sink.clone()),
                            None => (p.clone(), f.clone()),
                        });
                        (bd.clone(), copies.collect())
                    })
                    .collect();
                let meta = l.meta(d, "flood/isolated", vec![l.dev_span(d)]);
                l.out.functions.push(Arc::new(Flood {
                    meta,
                    ports,
                    stacked: Default::default(),
                }));
            }
        }
        if !regular_ingress {
            continue;
        }
        let meta = l.meta(d, "mac", vec![l.dev_span(d)]);
        if !mac_gap.is_empty() {
            l.out.functions.push(Arc::new(HostPort {
                table: Default::default(),
                meta,
                port: PortId::new("mac"),
                state: PortState::NotLowered(format!(
                    "UniFi sections not read: {}",
                    mac_gap.join(", ")
                )),
                addresses: Vec::new(),
                next: None,
            }));
        } else {
            l.out.functions.push(Arc::new(MacLookup {
                stacked: Default::default(),
                meta,
                tables: rsim_functions::layer2::MacTables::from(mac_tables)
                    .with_conflicts(conflicts),
                egress,
                flood: l.id(d, "flood"),
                hairpin,
                blocked,
            }));
            let meta = l.meta(d, "flood", vec![l.dev_span(d)]);
            l.out.functions.push(Arc::new(Flood {
                meta,
                ports: flood,
                stacked: Default::default(),
            }));
        }
    }

    // Host attachment points, endpoints and attachment records.
    let mut points: BTreeSet<(String, String)> = BTreeSet::new();
    let mut ids: BTreeSet<String> = BTreeSet::new();
    let mut unplaced_joined: Vec<(&Client, String, String)> = Vec::new();
    for (c, loc, net) in located
        .into_iter()
        .map(|(c, loc, net)| (c, loc, Some(net)))
        .chain(refused)
        .filter(|(c, _, _)| !is_router(c))
    {
        let Some(d) = site.device(&loc.0) else {
            continue;
        };
        if d.kind == DeviceKind::Other {
            continue;
        }
        if behind(c, &loc) {
            let known = mac(&c.mac).is_some_and(|m| {
                declared.contains(&m) || base_behind.is_some_and(|b| b.macs.contains(&m))
            }) || c
                .ip
                .as_deref()
                .and_then(|i| i.parse::<IpAddr>().ok())
                .is_some_and(|ip| {
                    joins.behind.contains(&ip) || base_behind.is_some_and(|b| b.ips.contains(&ip))
                });
            if !known {
                let why = format!("on {} with a link, and no device declares it", loc.1);
                l.out.notes.push(format!("client {}: {why}", c.name));
                unplaced_joined.push((c, loc.0.clone(), why));
            }
            continue;
        }
        let Some(ip) = c.ip.as_deref().and_then(|i| i.parse::<IpAddr>().ok()) else {
            continue;
        };
        let id = client_id(c);
        if ids.insert(id.clone()) {
            l.out.endpoints.push(Endpoint {
                id: EndpointId::new(&id),
                addresses: vec![ip],
            });
        } else {
            l.out.notes.push(format!("client {id} is listed twice"));
        }
        let mut provenance = vec![l.client_span(c)];
        if let Some(w) = client_wlan.get(&c.index)
            && let Some(n) = net
        {
            provenance.push(SourceSpan::row(
                &files.networks,
                u32::try_from(n.index + 1).unwrap_or(u32::MAX),
            ));
            provenance.push(SourceSpan::row(
                &files.wlans,
                u32::try_from(w.index + 1).unwrap_or(u32::MAX),
            ));
            provenance.push(l.dev_span(d));
            provenance.extend(proof.remove(&c.index).into_iter().flatten());
        }
        l.out.attachments.push(AttachmentRecord {
            address: ip,
            device: l.dev_name(d).as_str().into(),
            interface: InterfaceId::new(&loc.1),
            kind: AttachmentKind::Client,
            host: id,
            provenance,
        });
        if !points.insert((d.mac.clone(), loc.1.clone())) {
            continue;
        }
        let meta = l.meta(d, &format!("host/{}", loc.1), vec![l.client_span(c)]);
        let Some(net) = net.filter(|_| !l.is_port_down(d, &loc.1)) else {
            let down_name = format!("{}/down", loc.1);
            l.down_port(d, &loc.1, &down_name);
            l.out.functions.push(Arc::new(rsim_functions::Ingress {
                meta,
                interface: InterfaceId::new(&loc.1),
                next: l.id(d, &down_name),
            }));
            continue;
        };
        let (local, gateway) = network_facts(router, base_router, net);
        l.out.functions.push(Arc::new(HostAttachment {
            meta,
            interface: InterfaceId::new(&loc.1),
            hosts: hosts.attachment(net.index),
            local,
            gateway: gateway.into_iter().collect(),
            next: l.id(d, &format!("{}/in", loc.1)),
        }));
    }

    // The facts of each VLAN of each port with a peer of the join.
    for (dev, port) in joined.keys() {
        let Some(x) = site.device(dev) else {
            continue;
        };
        let Some(xp) = ports(site, x)
            .into_iter()
            .find(|q| format!("port/{}", q.idx) == *port)
        else {
            continue;
        };
        let (native, tagged) = l.membership(&xp);
        let Ok(native) = native else {
            continue;
        };
        for (tag, net) in native
            .map(|n| (None, n))
            .into_iter()
            .chain(tagged.iter().filter_map(|n| n.vlan.map(|v| (Some(v), *n))))
        {
            let (local, gateway) = network_facts(router, base_router, net);
            if let Some(r) = router.filter(|r| r.vlans.contains_key(&net.vlan)) {
                let interface = match net.vlan {
                    Some(v) => format!("{}.{v}", r.interface),
                    None => r.interface.clone(),
                };
                l.out.segment_routers.insert(
                    (x.name.clone(), port.clone(), tag),
                    (r.device.clone(), interface),
                );
            }
            l.out.segments.insert(
                (x.name.clone(), port.clone(), tag),
                VlanInfo {
                    hosts: hosts.vlan(net.index),
                    local,
                    gateway,
                },
            );
        }
    }

    // The clients that are not placed: each packet from one is unknown.
    let mut ids: BTreeSet<String> = BTreeSet::new();
    for (c, dev, why) in unplaced.into_iter().chain(unplaced_joined) {
        let d = site.device(&dev).filter(|d| d.kind != DeviceKind::Other);
        let ip = c.ip.as_deref().and_then(|i| i.parse::<IpAddr>().ok());
        let id = client_id(c);
        if !ids.insert(id.clone()) {
            l.out.notes.push(format!("client {id} is listed twice"));
            continue;
        }
        let interface = format!("unplaced/{id}");
        let device = d.map_or(prefix, |d| d.name.as_str());
        let meta = if let Some(d) = d {
            let mut rows = vec![l.client_span(c), l.dev_span(d)];
            rows.extend(proof.remove(&c.index).into_iter().flatten());
            if let Some((_, ssid)) = &c.ap {
                for wlan in &site.wlans {
                    if d.vaps.iter().any(|vap| {
                        vap.up
                            && &vap.ssid == ssid
                            && match &vap.wlan {
                                Some(id) => id == &wlan.id,
                                None => ssid == &wlan.ssid,
                            }
                    }) {
                        rows.push(SourceSpan::row(
                            &files.wlans,
                            u32::try_from(wlan.index + 1).unwrap_or(u32::MAX),
                        ));
                    }
                }
            }
            l.meta(d, &interface, rows)
        } else {
            let mut m = Meta::new(format!("{device}/{interface}").as_str(), device, profile);
            m.provenance = vec![l.client_span(c)];
            m
        };
        let provenance = meta.provenance.clone();
        l.out.functions.push(Arc::new(Unplaced {
            meta,
            interface: InterfaceId::new(&interface),
            detail: format!("client {} not placed: {why}", c.name),
        }));
        let Some(ip) = ip else { continue };
        l.out.attachments.push(AttachmentRecord {
            address: ip,
            device: device.into(),
            interface: InterfaceId::new(&interface),
            kind: AttachmentKind::Client,
            host: id,
            provenance,
        });
    }
    l.out
}

/// The networks and the gateway of the hosts of a network: the networks of
/// the router on the VLAN of the network, else the subnet of the network,
/// and the router as the gateway. When a scenario takes the router link down,
/// `base_router` supplies the host network configuration from the base pass.
fn network_facts(
    router: Option<&RouterPort>,
    base_router: Option<&RouterFacts>,
    net: &Network,
) -> (Vec<Prefix>, Option<HostMac>) {
    let router_addrs = router
        .and_then(|r| r.vlans.get(&net.vlan))
        .or_else(|| base_router.and_then(|r| r.vlans.get(&net.vlan)));
    let local: Vec<Prefix> = match router_addrs {
        Some(addrs) => addrs
            .iter()
            .filter(|(a, len)| *len < if a.is_ipv4() { 32 } else { 128 })
            .map(|(a, len)| Prefix::new(*a, *len))
            .collect(),
        None => net
            .subnet
            .as_deref()
            .and_then(|s| {
                let (a, len) = s.split_once('/')?;
                Some(Prefix::new(a.parse().ok()?, len.parse().ok()?))
            })
            .into_iter()
            .collect(),
    };
    let gateway = router
        .filter(|r| r.vlans.contains_key(&net.vlan))
        .map(|r| HostMac {
            mac: r.mac,
            spans: r.provenance.clone(),
        })
        .or_else(|| {
            base_router
                .filter(|r| r.vlans.contains_key(&net.vlan))
                .map(|r| HostMac {
                    mac: r.mac,
                    spans: r.provenance.clone(),
                })
        });
    (local, gateway)
}

/// The summaries of the devices of a site for the join of the links. Each
/// port can end a link, and a frame enters it at its port ingress. The
/// device with no uplink peer in the site has the neighbour record of its
/// uplink port, with the gateway MAC as the MAC of the far port, and that
/// port is in `Summary::uplink_records`. The chassis MAC of a device is its
/// MAC. The links
/// between the devices of the site come from the uplink topology of the
/// controller, not from the join. Each wired client is a sighting on its
/// port, an edge port when no device of the site is below the port and the
/// port is not the uplink.
pub fn link_summary(site: &Site, files: &Files) -> BTreeMap<String, crate::links::Summary> {
    let mut out = BTreeMap::new();
    for d in site.devices.iter().filter(|d| d.kind != DeviceKind::Other) {
        let span = SourceSpan::row(
            &files.devices,
            u32::try_from(d.index + 1).unwrap_or(u32::MAX),
        );
        let mut s = crate::links::Summary {
            chassis: mac(&d.mac),
            ..crate::links::Summary::default()
        };
        for p in ports(site, d) {
            let name = format!("port/{}", p.idx);
            for m in std::iter::once(p.idx).chain(p.members.iter().copied()) {
                if !p.members.is_empty() {
                    s.channel.insert(format!("port/{m}"), name.clone());
                }
            }
            s.entries.insert(
                name.clone(),
                FunctionId::new(format!("{}/port/{}/in", d.name, p.idx)),
            );
            s.facts.insert(
                name,
                LinkEnd {
                    endpoint: None,
                    speed_mbps: p.speed,
                    full_duplex: p.full_duplex,
                    media: p.media.clone(),
                    spans: vec![span.clone()],
                },
            );
        }
        if d.disconnected {
            out.insert(d.name.clone(), s);
            continue;
        }
        for c in site.clients.iter().filter(|c| c.wired) {
            let (Some((sw, p)), Some(m)) = (&c.switch, mac(&c.mac)) else {
                continue;
            };
            if *sw != d.mac {
                continue;
            }
            let below = site
                .devices
                .iter()
                .any(|x| x.uplink_peer.as_ref() == Some(&(d.mac.clone(), *p)));
            s.sightings.push(crate::links::Sighting {
                port: format!("port/{p}"),
                mac: m,
                address: c.ip.as_deref().and_then(|i| i.parse().ok()),
                edge: !below && Some(*p) != d.uplink_port,
                span: SourceSpan::row(
                    &files.clients,
                    u32::try_from(c.index + 1).unwrap_or(u32::MAX),
                ),
            });
        }
        if d.uplink_peer.is_none()
            && let (Some(port), Some(gw)) = (d.uplink_port, d.gateway_mac.as_deref().and_then(mac))
        {
            s.uplink_records.insert(format!("port/{port}"));
            s.neighbours.push(crate::links::Neighbour {
                port: format!("port/{port}"),
                name: None,
                remote_port: None,
                chassis: None,
                port_mac: Some(gw),
                span,
            });
        }
        out.insert(d.name.clone(), s);
    }
    out
}

/// Project the same port profiles, states and uplinks as the site
/// lowering. VLAN zero names the local untagged network only and is
/// never emitted as a wire tag.
pub(crate) fn gateway_bridges(
    site: &Site,
    files: &Files,
    summaries: &mut BTreeMap<String, crate::links::Summary>,
) {
    use crate::links::{ControllerBridge, PortVlans};
    let mut ids = BTreeSet::new();
    let mut ambiguous = BTreeSet::new();
    for network in site.networks.iter().filter(|n| n.bridge()) {
        let v = network.vlan.unwrap_or_default();
        if !ids.insert(v) || network.vlan == Some(0) {
            ambiguous.insert(v);
        }
    }
    for d in site.devices.iter().filter(|d| d.kind == DeviceKind::Switch) {
        let Some(sum) = summaries.get_mut(&d.name) else {
            continue;
        };
        let mut bridge = ControllerBridge::default();
        for p in ports(site, d) {
            let name = format!("port/{}", p.idx);
            let mut evidence = vec![SourceSpan::row(
                &files.devices,
                u32::try_from(d.index + 1).unwrap_or(u32::MAX),
            )];
            evidence.extend(
                p.profile_rows
                    .iter()
                    .map(|r| SourceSpan::row(&files.port_profiles, *r)),
            );
            let (native, tagged) = membership_of(site, &p);
            let mut local = PortVlans::default();
            let known_native = native.is_ok();
            if let Ok(Some(n)) = native {
                local.native = Some(n.vlan.unwrap_or_default());
                evidence.push(SourceSpan::row(
                    &files.networks,
                    u32::try_from(n.index + 1).unwrap_or(u32::MAX),
                ));
            }
            local.tagged = tagged.iter().filter_map(|n| n.vlan).collect();
            let exact = known_native
                && p.profile_not_read.is_none()
                && p.unhandled.is_empty()
                && tagged_not_known(&p).is_none()
                && p.disputed_tags.is_empty()
                && local
                    .native
                    .iter()
                    .chain(&local.tagged)
                    .all(|v| !ambiguous.contains(v));
            local.edge = p.stp_edge_port == Some(true);
            if !p.enabled || p.forward == Forward::Disabled || (p.up_known && !p.up) || p.blocked()
            {
                bridge.forwarding.insert(name.clone(), false);
            } else if p.forwarding()
                && port_not_known(d, &p).is_none()
                && !p.isolation
                && p.allowed_macs.is_none()
            {
                bridge.forwarding.insert(name.clone(), true);
            }
            bridge.ports.insert(name.clone(), exact.then_some(local));
            bridge.evidence.insert(name, evidence);
        }
        sum.controller = Some(Box::new(bridge));
    }
    for (a, b) in intra_links(site) {
        for ((d, p), far) in [(&a, &b), (&b, &a)] {
            if let Some(bridge) = summaries.get_mut(d).and_then(|s| s.controller.as_mut()) {
                bridge
                    .internal
                    .entry(p.clone())
                    .and_modify(|previous| *previous = None)
                    .or_insert_with(|| Some(far.clone()));
            }
        }
    }
}

/// The TPIDs of a VLAN tag that a port of a UniFi device reads: 0x8100.
/// The UniFi switch datasheets on techspecs.ui.com list "802.1Q VLAN", and
/// IEEE Std 802.1Q clause 9.3 gives 0x8100 as the TPID of the C-TAG. A
/// frame with another TPID is `Unknown`.
pub const PORT_TPIDS: &[u16] = &[rsim_core::bits::TPID_8021Q];

/// The largest Ethernet frame with the FCS of a port of a UniFi device with
/// the flag `jumboframe_enabled` off: not known. The UniFi switch pages of
/// techspecs.ui.com give no frame size, so the MTU of such a port is not
/// known.
pub const FRAME_BYTES: Option<u64> = None;

/// The largest Ethernet frame with the FCS of a port of a UniFi device with
/// the flag `jumboframe_enabled` on: not known. The UniFi switch pages of
/// techspecs.ui.com list "Jumbo Frames" with no size, so the MTU of such a
/// port is not known.
pub const JUMBO_FRAME_BYTES: Option<u64> = None;

/// The bytes of a frame with the FCS on top of the layer 3 packet: the
/// Ethernet header and the FCS.
pub const FRAME_OVERHEAD_BYTES: u64 = 18;

/// The MTU of each port of each device of a site with the flag
/// `jumboframe_enabled` and a known frame size for the value of the flag,
/// with the span of the device record.
pub fn mtus(site: &Site, files: &Files) -> crate::mtu::Mtus {
    let mut out = crate::mtu::Mtus::new();
    for d in &site.devices {
        let Some(jumbo) = d.jumbo else {
            continue;
        };
        let Some(frame) = (if jumbo {
            JUMBO_FRAME_BYTES
        } else {
            FRAME_BYTES
        }) else {
            continue;
        };
        let span = SourceSpan::row(
            &files.devices,
            u32::try_from(d.index + 1).unwrap_or(u32::MAX),
        );
        for p in ports(site, d) {
            out.insert(
                (device_name(d), format!("port/{}", p.idx)),
                crate::mtu::InterfaceMtu {
                    bytes: frame.saturating_sub(FRAME_OVERHEAD_BYTES),
                    span: span.clone(),
                    layer: false,
                },
            );
        }
    }
    out
}

/// The endpoint name of a client: its name and the end of its MAC.
pub fn endpoint_id(c: &Client) -> String {
    let tail: String = c.mac.chars().filter(|x| *x != ':').skip(6).collect();
    format!("{}-{tail}", c.name.replace(' ', "_"))
}
