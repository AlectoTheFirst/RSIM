//! The links between the devices of the estate from their neighbour
//! records and, for a device with no neighbour record and no MAC, from its
//! addresses, and the place of each endpoint across these links. The join
//! knows no vendor: each device gives a summary of its ports, its
//! neighbours, its MAC table, its ARP rows, its addresses and its next hops.
//! Both need all devices of the estate, so the estate runs them between a
//! first lowering of each device, which gives its summary, and the final
//! lowering.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use rsim_core::{FunctionId, Mac, Prefix, PrefixTable, SourceSpan, TriePrefixTable};
use rsim_functions::{HostMac, LinkEnd};

use crate::names::Names;

/// A neighbour record of a port, from LLDP, CDP or an uplink record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbour {
    /// The local port, with the name of the device.
    pub port: String,
    /// The name of the neighbour, without the domain and the serial.
    pub name: Option<String>,
    /// The port of the neighbour as it sends it.
    pub remote_port: Option<String>,
    /// The chassis MAC, and the remote port as a MAC if it is one.
    pub chassis: Option<Mac>,
    pub port_mac: Option<Mac>,
    pub span: SourceSpan,
}

/// An operator record that names the far end of a port: a device of the
/// store and its port, by the full name of the port in its config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    /// The local port.
    pub port: String,
    pub device: String,
    pub far_port: String,
    pub span: SourceSpan,
}

/// A link that the cables of a cable source state from a port of the
/// device to 1 far port, or to the 2 member port channels of 1 vPC on 2
/// switches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CableLink {
    /// The local port.
    pub port: String,
    /// The device and the port of each far end.
    pub far: Vec<(String, String)>,
    /// The id of each cable of each path of the link.
    pub cables: Vec<String>,
    pub spans: Vec<SourceSpan>,
}

/// The status of a row of the cable guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CableStatus {
    /// The cables give the link of the neighbour records or of a binding.
    Match,
    /// Only the cables give the link, and the join has it.
    CableOnly,
    /// A port of the cables is down, and the join has no link of them.
    CableDown,
    /// The neighbour records, a binding or a description give the port
    /// another far end, and the join has no link of the cables.
    Differ,
    /// A link of the neighbour records with no cable, between 2 devices of
    /// a cable source.
    OnlyObserved,
}

/// A row of the cable guard: a port, the far ends that the cables give it
/// and the far ends that the join has for it from another source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CableGuardRow {
    pub status: CableStatus,
    pub device: String,
    pub port: String,
    /// The far ends of the cables, empty for `OnlyObserved`.
    pub cabled: Vec<(String, String)>,
    /// The far ends of the neighbour records or of a binding, empty for
    /// `CableOnly` and `CableDown`.
    pub observed: Vec<(String, String)>,
    /// The id of each cable.
    pub cables: Vec<String>,
    pub cable_spans: Vec<SourceSpan>,
    /// The spans of the neighbour records or of the binding.
    pub observed_spans: Vec<SourceSpan>,
}

/// A Fabric port of a provider device, for the description rule of the
/// join: its port, its name and its cross connect ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FabricPortName {
    pub port: String,
    pub name: String,
    pub cross_connects: Vec<String>,
}

/// True if the description names the Fabric port `name`, ported from HST
/// `_fabric_port_matcher`. A name of only ASCII letters, digits and `-`
/// must be a whole run of these characters of the description; each other
/// name must have no such character on either side. Case does not count.
pub fn names_fabric_port(description: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let word = |c: char| c.is_ascii_alphanumeric() || c == '-';
    if name.chars().all(word) {
        return description
            .split(|c: char| !word(c))
            .any(|run| run.eq_ignore_ascii_case(name));
    }
    let d: Vec<char> = description.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    (0..d.len().saturating_sub(n.len() - 1)).any(|i| {
        d[i..].starts_with(&n)
            && (i == 0 || !word(d[i - 1]))
            && d.get(i + n.len()).is_none_or(|c| !word(*c))
    })
}

/// The cable ids that a description states, from HST
/// `\b(?:CABLE\s*ID|CCID)\s*:?\s*(\d+)` with case ignored.
pub fn cable_ids(description: &str) -> Vec<String> {
    let d: Vec<char> = description.to_ascii_uppercase().chars().collect();
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let skip_space = |mut i: usize| {
        while d.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        i
    };
    let at = |i: usize, w: &str| -> bool {
        w.chars().enumerate().all(|(k, c)| d.get(i + k) == Some(&c))
    };
    let mut out = Vec::new();
    for i in 0..d.len() {
        if i > 0 && is_word(d[i - 1]) {
            continue;
        }
        let after = if at(i, "CCID") {
            Some(i + 4)
        } else if at(i, "CABLE") {
            let j = skip_space(i + 5);
            at(j, "ID").then_some(j + 2)
        } else {
            None
        };
        let Some(mut j) = after else { continue };
        j = skip_space(j);
        if d.get(j) == Some(&':') {
            j = skip_space(j + 1);
        }
        let digits: String = d[j..].iter().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() {
            out.push(digits);
        }
    }
    out
}

/// A circuit of a device between 2 of its ports, with one tag at each end:
/// a frame with the tag of one end leaves the other end with the tag of
/// that end. A port-based circuit has `None` at both ends, and a frame
/// leaves the other end with its own tag, or with no tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transit {
    pub circuit: String,
    pub a: (String, Option<u16>),
    pub b: (String, Option<u16>),
    pub span: SourceSpan,
}

/// The layer 3 addresses of a port by VLAN, with their prefix lengths.
pub type VlanAddrs = BTreeMap<Option<u16>, Vec<(IpAddr, u8)>>;

/// A MAC that a device declares behind an uplink port, with its tag on the
/// uplink, `None` for an untagged frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declared {
    pub mac: Mac,
    pub tag: Option<u16>,
    pub span: SourceSpan,
}

/// The addresses and the MACs of a device behind one of its uplink ports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Behind {
    pub addresses: Vec<(IpAddr, SourceSpan)>,
    pub macs: Vec<Declared>,
}

/// A MAC that a device sees on a port, with its address when the row has
/// one. An ARP row of `Summary::arp` gives the MAC of an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sighting {
    pub port: String,
    pub mac: Mac,
    pub address: Option<IpAddr>,
    /// The port is an edge port: no device of the twin is below it and it
    /// has no router link.
    pub edge: bool,
    pub span: SourceSpan,
}

/// A local observation and the forwarding evidence for its VLAN.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Attachment {
    pub port: String,
    pub edge: bool,
    pub forwarding: Option<bool>,
    pub span: SourceSpan,
    pub tree: Option<SourceSpan>,
}

/// A binding and all candidate local ports for its MAC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalBinding {
    /// An unread table can identify a possible binding without proving it.
    pub unread: Option<String>,
    pub route: rsim_routing::bgp::MacIp,
    pub vlan: u16,
    pub ports: Arc<BTreeSet<Attachment>>,
}

/// The VLANs of a switch port.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortVlans {
    pub native: Option<u16>,
    pub tagged: BTreeSet<u16>,
    /// An access port with no LLDP or CDP neighbour.
    pub edge: bool,
}

/// A trunk with a validated one-to-one translation. The spanning tree
/// uses local VLANs. The link uses the corresponding wire tags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranslatedPort {
    pub local: PortVlans,
    pub wire: BTreeMap<u16, u16>,
    pub ingress: BTreeMap<u16, u16>,
}

/// The facts of a VLAN with an SVI on a switch, for the hosts of the VLAN.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VlanInfo {
    /// The SVI addresses and the active virtual addresses.
    pub hosts: TriePrefixTable<HostMac>,
    pub local: Vec<Prefix>,
    pub gateway: Option<HostMac>,
}

/// Controller-managed bridge links stay separate from the cable join.
/// The site lowering already supplies forwarding for these links.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ControllerBridge {
    pub ports: BTreeMap<String, Option<PortVlans>>,
    pub forwarding: BTreeMap<String, bool>,
    pub internal: BTreeMap<String, Option<(String, String)>>,
    pub evidence: BTreeMap<String, Vec<SourceSpan>>,
}

/// The summary of a switch from its first lowering.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Summary {
    pub host_name: Option<String>,
    /// The other names of the device in the inventory.
    pub other_names: BTreeSet<String>,
    pub names: Names,
    /// The port channel of each member port.
    pub channel: BTreeMap<String, String>,
    /// Members excluded from logical forwarding by the current report.
    /// Discovery can still identify their physical cables.
    pub inactive_members: BTreeMap<String, String>,
    /// Configured `min-links` threshold of each port channel / bundle (default
    /// 1 when absent).
    pub min_links: BTreeMap<String, u32>,
    /// The switch ports with their VLANs, or `None` for a port that gives
    /// `Unknown`.
    pub ports: BTreeMap<String, Option<PortVlans>>,
    /// Exact tag mappings for broadcast domain traversal. Host placement
    /// expects identical tags and still sees these ports as unknown.
    pub translated_ports: BTreeMap<String, TranslatedPort>,
    pub controller: Option<Box<ControllerBridge>>,
    /// Service ports and whether they admit untagged customer traffic.
    pub tunnel_ports: BTreeMap<String, bool>,
    /// Customer tag to service tag for selective Q-in-Q ports.
    pub selective_ports: BTreeMap<String, BTreeMap<u16, u16>>,
    /// VLANs mapped to VNIs do not carry a second tag.
    pub unstacked: BTreeSet<u16>,
    pub stacked_gateways: BTreeMap<String, (String, u16, u16)>,
    /// The physical port and wire tag of each routed gateway.
    pub gateway_ports: BTreeMap<String, (String, Option<u16>)>,
    /// The routed ports and port channels that can end a link.
    pub routed: BTreeSet<String>,
    /// The port of each MAC in each VLAN, with the span of its row.
    pub macs: BTreeMap<(u16, Mac), (String, SourceSpan)>,
    pub vlans: BTreeMap<u16, VlanInfo>,
    /// The ARP rows: the VLAN of the row, `None` for an untagged routed
    /// interface, the address, the MAC, the span.
    pub arp: Vec<(Option<u16>, IpAddr, Mac, SourceSpan)>,
    pub neighbours: Vec<Neighbour>,
    pub neighbour_section: bool,
    /// The discovery protocols with a readable section, including empty tables.
    pub neighbour_protocols: BTreeSet<&'static str>,
    /// Wire protocols for records where the collector can combine several.
    pub discovery_via: BTreeMap<SourceSpan, &'static str>,
    /// The ports whose neighbour record is an uplink record.
    pub uplink_records: BTreeSet<String>,
    /// The chassis MAC of the device in its LLDP frames.
    pub chassis: Option<Mac>,
    /// The next hops of the routes of the switch.
    pub next_hops: BTreeSet<IpAddr>,
    /// The physical facts of each port.
    pub facts: BTreeMap<String, LinkEnd>,
    pub vpc: Option<VpcSummary>,
    /// The function that a frame enters on each port that can end a link.
    pub entries: BTreeMap<String, FunctionId>,
    /// The MAC of each port, for a neighbour that names a port by its MAC.
    pub port_macs: BTreeMap<String, Mac>,
    /// The source row of a port, for the provenance of its links.
    pub port_spans: BTreeMap<String, SourceSpan>,
    /// The layer 3 addresses of a port by VLAN, `None` for the untagged
    /// interface.
    pub l3: BTreeMap<String, VlanAddrs>,
    /// The MAC of the routed sub-interface of each port and VLAN of `l3`,
    /// with the spans of its sources, or the reason that it is not known.
    pub sub_macs: BTreeMap<(String, u16), Result<HostMac, String>>,
    /// The port and the VLAN of each routed sub-interface on a port of a
    /// `link-add` layer whose MAC is the MAC of its port, with no collected
    /// row of its own.
    pub port_mac_subs: BTreeSet<(String, u16)>,
    /// The FHRP facts of each routed port and VLAN of `l3` whose interface
    /// has an HSRP or VRRP group, or the reason that the device is not the
    /// proven active router of its groups.
    pub fhrp: BTreeMap<(String, Option<u16>), Result<FhrpFacts, String>>,
    /// The sources and collected state of each IPv4 group, by the config
    /// name of the interface, `HSRP` or `VRRP`, and the group number.
    pub fhrp_sources: BTreeMap<(String, String, u32), Vec<SourceSpan>>,
    pub fhrp_states: BTreeMap<(String, String, u32), FhrpState>,
    /// The other router's primary IPv4 address in a collected group row.
    pub fhrp_peers: BTreeMap<(String, String, u32), std::net::Ipv4Addr>,
    /// The tunnel end of the switch, if it forwards.
    pub tunnel: Option<TunnelSummary>,
    /// The EVPN MAC/IP advertisement routes of the hosts that the switch
    /// learned on a local port of a layer 2 VNI.
    pub evpn_hosts: Vec<LocalBinding>,
    /// True if a layer of the scenario changes a stanza of the tunnel end
    /// of the switch.
    pub tunnel_changed: bool,
    /// Old and new transport addresses of a changed local tunnel end.
    pub changed_tunnel_addresses: BTreeSet<IpAddr>,
    /// The BGP peers of the device: one fact for each configured neighbour,
    /// each listen range and each observed peer with no neighbour.
    pub bgp_peers: Vec<BgpPeerFact>,
    /// All local addresses of the device for each VRF, loopbacks included.
    pub local_addresses: BTreeMap<String, BTreeSet<IpAddr>>,
    /// True if no BGP stanza that can hold a neighbour or a listen range is
    /// unhandled or not read, also where the collected route rows make the
    /// routing lines known-irrelevant, so a neighbour or a listen range that
    /// the peer facts do not hold is not in the config.
    pub bgp_read: bool,
    /// The collected routes of each VRF, for the egress interface of the
    /// route lookup on the address of a BGP peer. The estate takes them out
    /// after that lookup, so they are empty in the join.
    pub routes: crate::resolve::Resolver,
    /// True for a device with no neighbour record and no MAC: the join
    /// links its ports by their addresses, and the placement of the
    /// endpoints leaves out its addresses.
    pub by_address: bool,
    /// The layer 3 address of each port with its VLAN and its VRF, for the
    /// address rules of the join.
    pub port_addresses: Vec<PortAddress>,
    /// The addresses that the ports of a device that the join links by
    /// address name as their BGP neighbours and their gateways.
    pub address_peers: Vec<AddressPeer>,
    /// The addresses of the device after a NAT in front of it, which more
    /// than one device can share.
    pub shared_addresses: BTreeSet<IpAddr>,
    /// The VRFs of each next hop whose route states its VRF.
    pub next_hop_vrfs: BTreeMap<IpAddr, BTreeSet<String>>,
    /// The VRF of the SVI of each VLAN, for an SVI in a VRF other than the
    /// default VRF.
    pub vlan_vrfs: BTreeMap<u16, String>,
    /// The bindings of the ports. A binding is a link that needs no record
    /// at the far end, and it removes each other link of its 2 ends.
    pub bindings: Vec<Binding>,
    /// The cable links of the ports, for the cable guard of the join.
    pub cables: Vec<CableLink>,
    /// True for a device that a cable source has.
    pub cable_source: bool,
    /// The ports that are administratively or operationally down, for the
    /// cable guard of the join.
    pub down_ports: BTreeSet<String>,
    /// The circuits between the ports of the device, for the placement of
    /// the endpoints across them.
    pub transits: Vec<Transit>,
    /// The description of each port that can end a link, with its span.
    pub descriptions: BTreeMap<String, (String, SourceSpan)>,
    /// The Fabric ports of a provider device.
    pub fabric_ports: Vec<FabricPortName>,
    /// Fabric ports whose state explicitly rules out aggregation.
    pub unbundled_fabric: BTreeSet<String>,
    /// The addresses and the declared MACs behind each uplink port.
    pub behind: BTreeMap<String, Behind>,
    /// The MACs that the device sees on its ports.
    pub sightings: Vec<Sighting>,
}

/// A layer 3 address of a port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortAddress {
    pub port: String,
    pub address: IpAddr,
    /// The VLAN of a subinterface or an SVI, `None` for the untagged
    /// interface.
    pub vlan: Option<u16>,
    /// The VRF of the address, `None` for the default VRF.
    pub vrf: Option<String>,
    /// The name of the interface of the address, for example the
    /// sub-interface of the VLAN, or `None` if it is not known.
    pub interface: Option<String>,
    pub spans: Vec<SourceSpan>,
}

/// An address that a port names as its BGP neighbour or its gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressPeer {
    pub port: String,
    pub address: IpAddr,
    /// The VRF of the port, `None` for the default VRF.
    pub vrf: Option<String>,
    /// The config lines that name the address, and the rows of the observed
    /// BGP sessions with it.
    pub spans: Vec<SourceSpan>,
}

/// The peer of a BGP neighbour.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BgpPeer {
    Address(IpAddr),
    /// A listen range: the peers whose address is in the prefix.
    Range(Prefix),
    /// A neighbour named by its interface, with no address in the config.
    Interface(String),
}

impl std::fmt::Display for BgpPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BgpPeer::Address(a) => write!(f, "{a}"),
            BgpPeer::Range(p) => write!(f, "{p}"),
            BgpPeer::Interface(i) => write!(f, "{i}"),
        }
    }
}

/// Where a BGP peer fact comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerSource {
    /// A neighbour of the config.
    Configured,
    /// A listen range of the config.
    ListenRange,
    /// An observed peer in exactly one listen range whose inheritance
    /// resolves, with the settings of the range.
    Dynamic(Prefix),
    /// An observed peer with no neighbour and no single listen range.
    Observed,
}

impl PeerSource {
    pub fn name(&self) -> &'static str {
        match self {
            PeerSource::Configured => "configured",
            PeerSource::ListenRange => "listen-range",
            PeerSource::Dynamic(_) => "dynamic",
            PeerSource::Observed => "observed",
        }
    }
}

/// The AS numbers of one side of a BGP session, or the reason why they are
/// not known. A side has 2 numbers with `dual-as`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AsnValue {
    Known(Vec<u32>),
    Unknown(String),
}

/// An AS value with the spans of the lines that give it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asn {
    pub value: AsnValue,
    pub spans: Vec<SourceSpan>,
}

/// FRR summary counts can be compared only when the receiving family has
/// neither an import filter nor a prefix limit. An export filter on that
/// peer affects the opposite direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrrCountFilters {
    pub ipv4: bool,
    pub ipv6: bool,
}

/// One BGP peer of a device: the config side after the inheritance, joined
/// with the session rows of the device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BgpPeerFact {
    pub device: String,
    pub vrf: String,
    pub peer: BgpPeer,
    pub source: PeerSource,
    /// The interface or the address of the update-source or local address
    /// line.
    pub update_source: Option<String>,
    /// The local address of the session from the update-source or local
    /// address line, `None` when no such line gives one.
    pub local_address: Option<IpAddr>,
    /// The source address of the session: the local address, else the
    /// address of the egress interface of the route lookup on the peer
    /// address.
    pub source_address: AddressValue,
    /// The spans of the routes of that lookup.
    pub source_spans: Vec<SourceSpan>,
    /// The egress interfaces of the route lookup on the peer address of a
    /// configured neighbour, also with an update-source, in name order and
    /// each once. Empty for another fact and for a lookup that does not
    /// resolve.
    pub egress: Vec<String>,
    /// The AS that the device presents to the peer.
    pub local_asn: Asn,
    /// The AS of the peer from the config, or from the session row of an
    /// observed peer.
    pub peer_asn: Asn,
    /// The AS of the peer as the session row states it.
    pub observed_asn: Option<u32>,
    /// `None` when an inheritance gap can hide a `shutdown` line.
    pub shutdown: Option<bool>,
    /// The activated address families after the inheritance and the
    /// defaults of the vendor, for example `ipv4-unicast`.
    pub families: BTreeSet<String>,
    /// The reason why `families` can miss an activated family: an
    /// inheritance gap, or an address family that the reader does not name.
    /// `None` when the set is known in full.
    pub families_open: Option<String>,
    /// Present only on configured VyOS peers with resolved inheritance.
    pub frr_count_filters: Option<FrrCountFilters>,
    pub policy_in: Option<String>,
    pub policy_out: Option<String>,
    /// The peer groups, templates and session groups of the inheritance.
    pub inherits: Vec<String>,
    /// The reasons of an inheritance that does not resolve.
    pub gaps: Vec<String>,
    /// The session rows of the peer, one for each address family that the
    /// section states.
    pub sessions: Vec<crate::bgp::SessionRow>,
    /// The router ID of the peer as the device states it.
    pub router_id: Option<IpAddr>,
    /// The outcome of the session section of the device and its scope.
    pub section: crate::bgp::SectionOutcome,
    /// The config lines of the neighbour and of the lines that it inherits.
    pub spans: Vec<SourceSpan>,
    /// The far end of a configured neighbour with a peer address, from the
    /// join; `None` for another fact.
    pub far: Option<BgpFar>,
}

/// An address of one side of a BGP session, or the reason why it is not
/// known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressValue {
    Known(IpAddr),
    Unknown(String),
}

/// The far end of a configured BGP neighbour in the twin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BgpFar {
    /// No other device of the twin has the peer address.
    Outside,
    /// The peer address is a local address of the device itself, or of
    /// more than one device or VRF: each device and VRF.
    Ambiguous(Vec<(String, String)>),
    /// The device and the VRF that hold the peer address, with the side of
    /// that device.
    Device {
        device: String,
        vrf: String,
        side: FarSide,
    },
}

/// The side of the far device of a BGP neighbour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FarSide {
    /// The fact of the far device for the source address of the near side:
    /// a neighbour of that address whose own source address is the peer
    /// address of the near side, a dynamic peer of a listen range for that
    /// address, or the listen range that holds it. The index is the place of
    /// the fact in the BGP peers of the far device.
    Paired(usize),
    /// The neighbour of the far device for the source address of the near
    /// side, whose own source address is known and is not the peer address
    /// of the near side.
    SourceMismatch(usize),
    /// A neighbour of the far device that names another local address of
    /// the near device than the source address, while the BGP config of the
    /// far device is read in full and no other neighbour of the near device
    /// can be the far side of that neighbour.
    OtherAddress(usize),
    /// The far device has no neighbour and no listen range for the source
    /// address. `read` is true if the BGP config of the far device is read
    /// in full and no neighbour named by its interface can be the peer.
    Absent { read: bool },
    /// The pairing is not known, with the reason.
    Unresolved(String),
}

/// The start of the reason of a source address that is not known.
pub const SOURCE_NOT_RESOLVED: &str = "source address not resolved";

impl BgpPeerFact {
    /// The reason why the activated address families can be more than
    /// `families`: `families_open`, else the first inheritance gap.
    pub fn open_families(&self) -> Option<&str> {
        self.families_open
            .as_deref()
            .or_else(|| self.gaps.first().map(String::as_str))
    }

    /// A named active family lacking its own operational row. A transport
    /// summary without family labels does not confirm a dual-stack peer.
    pub fn missing_session_family(&self) -> Option<&str> {
        if self.families.len() == 1 && self.sessions.iter().any(|r| r.family.is_none()) {
            return None;
        }
        self.families
            .iter()
            .find(|f| !self.sessions.iter().any(|r| r.family.as_ref() == Some(*f)))
            .map(String::as_str)
    }

    /// The aggregate state is known when each configured family has a row
    /// and the rows agree about establishment.
    pub fn session_consensus(&self) -> Option<bool> {
        let first = self.sessions.first()?.established;
        (self.missing_session_family().is_none()
            && self.sessions.iter().all(|r| r.established == first))
        .then_some(first)
    }

    /// True if the scope of the session section covers each activated
    /// address family of the peer in its VRF. A configured peer with no
    /// activated family is not covered. An observed peer is covered.
    pub fn in_scope(&self) -> bool {
        match self.source {
            PeerSource::Observed => true,
            _ => {
                !self.families.is_empty()
                    && self
                        .families
                        .iter()
                        .all(|f| self.section.scope.covers(&self.vrf, f))
            }
        }
    }
}

/// The broadcast destinations of a local VLAN at a tunnel end.
#[derive(Clone, Debug, PartialEq)]
pub enum Flood {
    Down,
    Peers(BTreeSet<IpAddr>),
    /// Some destinations lack a usable address or peer state.
    PartialPeers {
        up: BTreeSet<IpAddr>,
        unresolved: BTreeMap<IpAddr, String>,
        /// Unread addresses could refer to any other peer except one known down.
        missing: Option<(BTreeSet<IpAddr>, String)>,
    },
    Multicast(IpAddr),
    Unknown(String),
}

/// The layer 2 tunnel end of a switch, for example a VXLAN tunnel end.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TunnelSummary {
    /// The address of the tunnel end.
    pub address: Option<IpAddr>,
    /// The peer tunnel ends that the switch knows.
    pub peers: BTreeSet<IpAddr>,
    /// Additional dependency addresses, including down peers and
    /// replication targets. A reference does not prove reachability.
    pub references: BTreeSet<IpAddr>,
    /// The segment identifier of each VLAN in the tunnel.
    pub segments: BTreeMap<u16, u32>,
    pub flood: BTreeMap<u16, (Flood, Vec<SourceSpan>)>,
    /// The address of the tunnel end of a routed packet, the next hop of
    /// its EVPN routes.
    pub routed: Option<IpAddr>,
    /// The local router MAC of each layer 3 VNI, or why it is not known.
    pub router_macs: BTreeMap<u32, Result<Mac, String>>,
    /// The source spans of the layer 3 VNIs.
    pub router_mac_spans: Vec<SourceSpan>,
    /// True for a device of an add-device layer.
    pub added: bool,
}

/// The router MACs of a tunnel end of the twin, by the address of its
/// routed packets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunnelEnd {
    /// The local router MAC of each layer 3 VNI, or why it is not known.
    pub router_macs: BTreeMap<u32, Result<Mac, String>>,
    /// The source spans of the layer 3 VNIs of the switches of the address.
    pub spans: Vec<SourceSpan>,
    /// True for a device of an add-device layer.
    pub added: bool,
}

/// The vPC facts of a switch.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VpcSummary {
    /// Proof that the peer link and this member forward the same VLAN,
    /// keyed by the vPC ID and VLAN.
    pub forwarding: BTreeMap<(u32, u16), Vec<SourceSpan>>,
    pub domain: u32,
    /// True if the domain is lowered: its config is read and its peer status
    /// is `peer-ok`.
    pub ok: bool,
    /// The vPC id of each member port channel.
    pub members: BTreeMap<String, u32>,
    /// The vPC ids whose member port channel is down.
    pub down: BTreeSet<u32>,
    /// The vPC ids whose member port channel is up.
    pub up: BTreeSet<u32>,
    /// The member command and observations proving each active vPC.
    pub up_sources: BTreeMap<u32, Vec<SourceSpan>>,
    /// The MAC of each SVI.
    pub svi_macs: BTreeMap<String, Mac>,
    /// The peer-link port channel.
    pub peer_link: Option<String>,
}

/// The vPC facts of the peer switch of a vPC pair.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VpcPeer {
    /// The peer's forwarding member and peer-link evidence by vPC ID and VLAN.
    pub forwarding: BTreeMap<(u32, u16), Vec<SourceSpan>>,
    /// The vPC ids whose member port channel is down on the peer.
    pub down: BTreeSet<u32>,
    /// The vPC ids whose member port channel is up on the peer.
    pub up: BTreeSet<u32>,
    /// Peer-side evidence by vPC id, independent of the local port name.
    pub up_sources: BTreeMap<u32, Vec<SourceSpan>>,
    /// The MAC of each SVI of the peer.
    pub svi_macs: BTreeMap<String, Mac>,
}

impl Summary {
    /// Partition the configured members once. A negative negotiation
    /// report removes a data path, not the physical port identifier.
    pub(crate) fn apply_members(&mut self, members: &crate::bundles::Members) -> Vec<String> {
        let configured = self.channel.clone();
        let notes = crate::bundles::keep_bundled(&mut self.channel, members);
        self.inactive_members.extend(
            configured
                .into_iter()
                .filter(|(p, _)| !self.channel.contains_key(p)),
        );
        notes
    }

    fn configured_channel(&self, port: &str) -> Option<&String> {
        self.channel
            .get(port)
            .or_else(|| self.inactive_members.get(port))
    }

    fn wire_protocol(&self, span: &SourceSpan) -> Option<&'static str> {
        self.discovery_via
            .get(span)
            .copied()
            .or_else(|| protocol(span))
    }

    fn requires_reply(&self, source: &Summary, evidence: &[SourceSpan]) -> bool {
        self.neighbour_section
            && (self.neighbour_protocols.is_empty()
                || evidence.iter().any(|span| {
                    source
                        .wire_protocol(span)
                        .is_none_or(|p| self.neighbour_protocols.contains(p))
                }))
    }

    /// The config name of a port that a section prints, with a member port
    /// as its port channel.
    pub fn port(&self, name: &str) -> String {
        let n = self.names.resolve(name);
        self.channel.get(&n).cloned().unwrap_or(n)
    }

    /// The host name and the other names of the device.
    pub fn names(&self) -> BTreeSet<&str> {
        self.host_name
            .as_deref()
            .into_iter()
            .chain(self.other_names.iter().map(String::as_str))
            .collect()
    }
}

/// The far end of a link from a port.
#[derive(Clone, Debug, PartialEq)]
pub struct Peer {
    /// The ingress or the hand-off function of the far end.
    pub target: FunctionId,
    /// The device and the port of the far end.
    pub far: (String, String),
    pub provenance: Vec<SourceSpan>,
    pub remote: Option<LinkEnd>,
}

/// An endpoint on a port of a switch, with the facts of its VLAN from the
/// switch with the SVI.
#[derive(Clone, Debug, PartialEq)]
pub struct Placed {
    pub id: String,
    pub port: String,
    pub mac: Mac,
    pub addrs: Vec<(IpAddr, SourceSpan)>,
    /// The spans of the MAC table rows on the way to the port.
    pub spans: Vec<SourceSpan>,
    /// The host table of the VLAN. The endpoints with the same SVIs share
    /// one table.
    pub hosts: Arc<TriePrefixTable<HostMac>>,
    pub conflicts: Arc<BTreeMap<Prefix, Vec<HostMac>>>,
    pub local: Vec<Prefix>,
    /// The gateway MACs of the SVIs, with no 2 of the same MAC, in the
    /// order of the MACs.
    pub gateway: Vec<HostMac>,
}

/// A synthetic neighbour entry inferred from the far port of a `link-add` layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddedNeighbour {
    pub interface: String,
    pub address: IpAddr,
    pub far_device: String,
    pub mac: Mac,
    pub spans: Vec<SourceSpan>,
    pub assumption: String,
}

/// The facts from outside a switch for its final lowering.
#[derive(Clone, Debug, Default)]
pub struct External {
    /// The peers of each port with a link: one, or 2 for a link to the 2
    /// switches of a vPC pair.
    pub peers: BTreeMap<String, Vec<Peer>>,
    /// Ports joined to another bridge, including vPC members.
    pub bridge_links: BTreeSet<String>,
    pub endpoints: Vec<Placed>,
    /// The peer switch of the vPC pair, if it is in the estate.
    pub vpc_peer: Option<VpcPeer>,
    /// The tunnel ends of the twin by the address of their routed packets,
    /// when a device of an add-device layer has a tunnel end or a layer
    /// changes a tunnel end. Else empty.
    pub tunnel_ends: Arc<BTreeMap<IpAddr, TunnelEnd>>,
    /// True if a layer changes the local tunnel end or one of its peers.
    pub tunnel_changed: bool,
    /// For a peer-only change, the exact remote ends that need a new
    /// decision. A local change affects all peers and leaves this empty.
    pub changed_tunnel_peers: BTreeSet<IpAddr>,
    /// The MAC of the far end of the link of each port with one peer, when
    /// the far end is a routed port: a port that is not a switch port and
    /// has layer 3 addresses.
    pub far_macs: BTreeMap<String, Mac>,
    /// The layer 3 addresses of the far end of each port of `far_macs`, by
    /// VLAN, `None` for the untagged interface. A VLAN is present only when
    /// the MAC of its addresses is the MAC of `far_macs`.
    pub far_addresses: BTreeMap<String, VlanAddrs>,
    /// The OSPF databases of the device, if its vendor reads OSPF.
    pub ospf: Option<crate::ospf::DeviceOspf>,
    /// The pass of the lowering of a router or a switch.
    pub pass: crate::scenario::Pass,
    /// The BGP routes of each VRF of an NX-OS switch or an IOS-XR or IOS-XE
    /// device from the BGP calculation.
    pub bgp: BTreeMap<String, crate::bgp_build::VrfBgp>,
    /// The MACs that the far device of the link of each port declares
    /// behind that link, each with its tag on the far port, with no MAC of
    /// `seen_elsewhere` of the far device.
    pub declared: BTreeMap<String, Vec<Declared>>,
    /// Raw sightings and ARP rows for each declared MAC. These observations
    /// alone do not establish address ownership on a segment.
    pub seen_addresses: BTreeMap<Mac, Vec<(IpAddr, SourceSpan)>>,
    /// The edge ports of other devices, other than the far port of the
    /// link, where a MAC that the device declares is seen, each with the
    /// span of its row.
    pub seen_elsewhere: BTreeMap<Mac, Vec<(String, String, SourceSpan)>>,
    /// Synthetic neighbours inferred from `link-add` layers.
    pub added_neighbours: Vec<AddedNeighbour>,
    /// The ports of the device on a link of a `link-add` layer.
    pub added_ports: BTreeSet<String>,
    /// The active router of each virtual address of an HSRP or VRRP group of
    /// the device whose active router a layer can change
    /// ([`crate::scenario::fhrp::elect`]). Empty in a snapshot.
    pub fhrp: Elections,
}

/// The collected state of an HSRP or VRRP group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FhrpState {
    Active,
    /// The HSRP state `Standby`.
    Standby,
    /// Another state that is not active.
    Other,
    Unknown(String),
}

/// The interface, protocol, group number and virtual address on one device.
pub type GatewayKey = (String, bool, u32, IpAddr);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub election: Election,
    pub sources: Arc<[SourceSpan]>,
}
pub type Elections = BTreeMap<GatewayKey, Decision>;

/// The active router of a group after the layers of a scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Election {
    Inactive,
    /// The device and the config name of the interface of the active
    /// router.
    Active {
        device: String,
        interface: String,
    },
    Unknown(String),
}

impl Election {
    /// The state of the group of `device` on `interface` with a virtual
    /// address of `fhrp`, if `fhrp` has one of `addresses`: `Ok(true)` for
    /// the active router, `Ok(false)` for another router, and `Err` with
    /// the reason when the active router is not known.
    pub fn of(
        fhrp: &Elections,
        device: &str,
        interface: &str,
        protocol: &str,
        group: u32,
        addresses: impl Iterator<Item = IpAddr>,
        spans: &mut Vec<SourceSpan>,
    ) -> Option<Result<bool, String>> {
        let mut results = addresses
            .filter_map(|a| fhrp.get(&(interface.to_string(), protocol == "HSRP", group, a)));
        let e = results.next()?;
        spans.extend_from_slice(&e.sources);
        let mut conflict = false;
        for other in results {
            spans.extend_from_slice(&other.sources);
            conflict |= other.election != e.election;
        }
        spans.sort();
        spans.dedup();
        if conflict {
            return Some(Err(
                "the virtual addresses have conflicting elections".into()
            ));
        }
        Some(match &e.election {
            Election::Inactive => Ok(false),
            Election::Active {
                device: d,
                interface: i,
            } => Ok(d == device && i == interface),
            Election::Unknown(why) => Err(why.clone()),
        })
    }
}

impl External {
    pub(crate) fn local_tunnel_changed(&self) -> bool {
        self.tunnel_changed && self.changed_tunnel_peers.is_empty()
    }

    /// The unique link of a declaration with no competing edge sighting.
    pub(crate) fn declared_peer(&self, port: &str, mac: Mac) -> Option<&Peer> {
        if self.seen_elsewhere.contains_key(&mac) {
            return None;
        }
        let [peer] = self.peers.get(port)?.as_slice() else {
            return None;
        };
        Some(peer)
    }

    /// True if `self` and `other` are equal in each field other than
    /// `ospf`, `pass` and `bgp`.
    pub(crate) fn same_joins(&self, other: &External) -> bool {
        let External {
            peers,
            bridge_links,
            endpoints,
            vpc_peer,
            tunnel_ends,
            tunnel_changed,
            changed_tunnel_peers,
            far_macs,
            far_addresses,
            ospf: _,
            pass: _,
            bgp: _,
            declared,
            seen_addresses,
            seen_elsewhere,
            added_neighbours,
            added_ports,
            fhrp,
        } = self;
        *peers == other.peers
            && *bridge_links == other.bridge_links
            && *endpoints == other.endpoints
            && *vpc_peer == other.vpc_peer
            && *tunnel_ends == other.tunnel_ends
            && *tunnel_changed == other.tunnel_changed
            && *changed_tunnel_peers == other.changed_tunnel_peers
            && *far_macs == other.far_macs
            && *far_addresses == other.far_addresses
            && *declared == other.declared
            && *seen_addresses == other.seen_addresses
            && *seen_elsewhere == other.seen_elsewhere
            && *added_neighbours == other.added_neighbours
            && *added_ports == other.added_ports
            && *fhrp == other.fhrp
    }
}

/// One end of a link: a device and a port.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct End(String, String);

/// The cable guard compares the whole vPC. A handoff uses one member.
#[derive(Clone, Default)]
struct VpcProof {
    all: Vec<SourceSpan>,
    members: BTreeMap<End, Vec<SourceSpan>>,
}

impl VpcProof {
    fn for_member(&self, end: &End) -> &[SourceSpan] {
        self.members.get(end).unwrap_or(&self.all)
    }

    fn add_cable(&mut self, span: &SourceSpan) {
        for spans in std::iter::once(&mut self.all).chain(self.members.values_mut()) {
            if !spans.contains(span) {
                spans.push(span.clone());
            }
        }
    }
}

/// The facts that the estate gives the lowering of each device.
#[derive(Clone, Default)]
pub struct Joined {
    pub devices: BTreeMap<String, External>,
    /// A neighbour observation can identify an internal device without
    /// proving its port. It cannot create a link or prove an outside exit.
    pub(crate) internal_peers: BTreeMap<String, BTreeMap<String, &'static str>>,
    /// Unambiguous physical endpoints of confirmed logical links.
    pub member_links: BTreeMap<(String, String), (String, String)>,
    pub notes: BTreeMap<String, Vec<String>>,
    /// The BGP peer facts of each device with one, each configured
    /// neighbour with a peer address with its far end.
    pub bgp: BTreeMap<String, Vec<BgpPeerFact>>,
    /// The peer addresses of the configured BGP neighbours whose peer is
    /// outside the twin.
    pub bgp_outside: BTreeSet<IpAddr>,
    /// The LLDP and CDP records that name a neighbour that is no device of
    /// the twin, by device and port.
    pub seen: Vec<SeenNeighbour>,
    /// The rows of the cable guard, in the order of device, port and
    /// status.
    pub cable_guard: Vec<CableGuardRow>,
}

/// An LLDP or CDP record of a port that names a neighbour with no device in
/// the twin: no device has its name, its host name or an other name, and
/// its MACs name no device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenNeighbour {
    /// The device of the record.
    pub device: String,
    /// The local port.
    pub port: String,
    /// The name of the neighbour.
    pub name: String,
    /// The port of the neighbour as it sends it.
    pub remote_port: Option<String>,
    /// `lldp` or `cdp`, the section of the record.
    pub protocol: &'static str,
    pub span: SourceSpan,
}

/// `lldp` or `cdp` for a span of a section of that name, `<device>/<section>@<blob>`.
fn protocol(span: &SourceSpan) -> Option<&'static str> {
    let (_, rest) = span.file.rsplit_once('/')?;
    let section = rest.split(['@', '#']).next()?;
    match section {
        "lldp" => Some("lldp"),
        "cdp" => Some("cdp"),
        _ => None,
    }
}

/// True if a span of the provenance of the link of `peer` is in an LLDP or
/// CDP section: a file `<device>/<section>` that can go on with `@<blob>`
/// or the row mark.
pub(crate) fn from_neighbour_record(peer: &Peer) -> bool {
    peer.provenance.iter().any(|s| protocol(s).is_some())
}

fn target(devices: &BTreeMap<String, Summary>, end: &End) -> Option<FunctionId> {
    devices.get(&end.0)?.entries.get(&end.1).cloned()
}

/// The links of the estate. A link needs one far end for all neighbour
/// records of a port. A record names the far device by its host name or an
/// other name, else by the MAC of the far port, else by its chassis MAC;
/// the far port is the port of the name or of the MAC. When the far device
/// has a neighbour section, it must report the link too. A binding links 2
/// lowered ports and removes each other link of its 2 ends, and 2 bindings
/// of the same 2 ports are 1 link. The bound links count for the vPC pairs and for the
/// walk of `address_links`. 2 links from the member ports of one vPC on the
/// 2 switches of a pair to one port of a device with no neighbour section
/// are 1 vPC link. The cable links of `Summary::cables` give the rows of
/// `Joined::cable_guard`. A cable link with no neighbour record, no binding
/// and no description of a Fabric port at its ends is a link, and its
/// ports are no edge ports. The ports of a device that the join links by
/// address link by the rules of `address_links`. A link with an end that is not a
/// lowered port is no link. An end that 2 links claim gets no link.
pub fn join(
    devices: &BTreeMap<String, Summary>,
    next_hops: &BTreeSet<IpAddr>,
    device_macs: &BTreeSet<Mac>,
) -> Joined {
    join_with(devices, next_hops, device_macs, &[])
}

/// An interface of a collected device whose MAC is not known: the device,
/// the port and the tag of the interface, the VLAN of an SVI, and the
/// reason. A port of `None` is an interface that is not known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownMac {
    pub device: String,
    pub port: Option<String>,
    pub tag: Option<u16>,
    /// The VLAN of the interface when it is an SVI of the device.
    pub svi: Option<u16>,
    pub reason: String,
}

/// [`join`] with the interfaces `macs_unknown` whose MAC is not known. A
/// host learned in a VLAN of a switch in the layer 2 component of such an
/// interface is not an endpoint. The layer 2 component of an SVI is the
/// component of its VLAN. The layer 2 component of another interface whose
/// port and tag give no VLAN is each component of its device.
pub fn join_with(
    devices: &BTreeMap<String, Summary>,
    next_hops: &BTreeSet<IpAddr>,
    device_macs: &BTreeSet<Mac>,
    macs_unknown: &[UnknownMac],
) -> Joined {
    let (mut out, placement) = join_ports(devices);
    placement.finish(devices, &mut out, next_hops, device_macs, macs_unknown);
    out
}

/// The link facts used for endpoint placement after gateway elections.
pub(crate) struct Placement {
    far: L2Far,
    pub(crate) transit: TransitMap,
    declared: BTreeSet<Mac>,
    addresses: BTreeSet<IpAddr>,
    pub(crate) tunnelled: Tunnels,
    pub(crate) replicated: Tunnels,
}

impl Placement {
    pub(crate) fn finish(
        self,
        switches: &BTreeMap<String, Summary>,
        out: &mut Joined,
        next_hops: &BTreeSet<IpAddr>,
        device_macs: &BTreeSet<Mac>,
        macs_unknown: &[UnknownMac],
    ) {
        let mut hops = next_hops.clone();
        hops.extend(out.bgp_outside.iter().copied());
        let leave = Leave {
            next_hops: &hops,
            device_macs,
            macs_unknown,
            declared: &self.declared,
            addresses: &self.addresses,
        };
        place(
            switches,
            out,
            &self.far,
            &self.transit,
            &self.tunnelled,
            &leave,
        );
    }
}

pub(crate) fn join_ports(devices: &BTreeMap<String, Summary>) -> (Joined, Placement) {
    let switches = devices;
    let mut out = Joined {
        bgp: bgp_pairs(devices),
        ..Joined::default()
    };
    for f in out.bgp.values().flatten() {
        if let (Some(BgpFar::Outside), BgpPeer::Address(a)) = (&f.far, &f.peer) {
            out.bgp_outside.insert(*a);
        }
    }
    // The device of each name. A name that more than one device has names
    // no device.
    let mut name_owners: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (d, s) in switches {
        for n in s.names() {
            name_owners.entry(n).or_default().push(d.as_str());
        }
    }
    // A neighbour name gives the device with the same full name, else the 1
    // device with the same name before the first dot when the neighbour
    // name or the name of the device has no domain.
    let short = |n: &str| n.split('.').next().unwrap_or(n).to_string();
    let mut short_owners: BTreeMap<String, Vec<(&str, bool)>> = BTreeMap::new();
    for (d, s) in switches {
        for n in s.names() {
            short_owners
                .entry(short(n))
                .or_default()
                .push((d.as_str(), n.contains('.')));
        }
    }
    let mut by_name: BTreeMap<&str, &str> = BTreeMap::new();
    let short_matches = |x: &str| -> BTreeSet<&str> {
        short_owners
            .get(&short(x))
            .into_iter()
            .flatten()
            .filter(|(_, domain)| !domain || !x.contains('.'))
            .map(|(d, _)| *d)
            .collect()
    };
    for (n, list) in &name_owners {
        match list.as_slice() {
            [one] => {
                by_name.insert(n, one);
            }
            _ => {
                for d in list {
                    let kind = if switches[*d].host_name.as_deref() == Some(*n) {
                        "host name"
                    } else {
                        "other name"
                    };
                    out.notes
                        .entry((*d).to_string())
                        .or_default()
                        .push(format!("{kind} {n} on more than one device, no neighbour"));
                }
            }
        }
    }
    // The device and the port of a port MAC. A MAC that more than one port
    // has, for example an anycast gateway MAC, proves no port.
    let mut owners: BTreeMap<Mac, Vec<(String, String)>> = BTreeMap::new();
    for (d, s) in switches {
        for (p, m) in &s.port_macs {
            owners.entry(*m).or_default().push((d.clone(), p.clone()));
        }
    }
    for (m, list) in &owners {
        if list.len() > 1 {
            for (d, p) in list {
                out.notes
                    .entry(d.clone())
                    .or_default()
                    .push(format!("{p}: MAC {m:?} on more than one port, no link"));
            }
        }
    }
    let port_of_mac = |m: Mac| -> Option<(String, String)> {
        match owners.get(&m).map(Vec::as_slice) {
            Some([one]) => Some(one.clone()),
            _ => None,
        }
    };
    // A chassis identifier names a device even when several of its ports
    // use that MAC. An anycast value shared across devices proves neither.
    let mut chassis = BTreeMap::<Mac, rsim_store::transport::Observation<&str>>::new();
    for (device, summary) in switches {
        for mac in summary.port_macs.values().copied().chain(summary.chassis) {
            chassis.entry(mac).or_default().record(device);
        }
    }

    let vpc_id = |e: &End| -> Option<(u32, u32)> {
        let v = switches[&e.0].vpc.as_ref().filter(|v| v.ok)?;
        Some((v.domain, *v.members.get(&e.1)?))
    };

    // The far end that each switch port names.
    let mut named: BTreeMap<End, (Option<End>, Vec<SourceSpan>)> = BTreeMap::new();
    let mut member_rows = BTreeMap::<End, BTreeMap<Option<End>, Vec<SourceSpan>>>::new();
    let mut vpc_named: BTreeMap<End, (Vec<End>, VpcProof)> = BTreeMap::new();
    // The ports with a neighbour record.
    let mut neighbour_rows = BTreeMap::<End, Vec<&Neighbour>>::new();
    let mut uplinks = BTreeSet::new();
    let mut with_rows: BTreeSet<End> = BTreeSet::new();
    for (d, s) in switches {
        let mut rows: BTreeMap<String, Vec<&Neighbour>> = BTreeMap::new();
        for n in &s.neighbours {
            rows.entry(s.port(&n.port)).or_default().push(n);
        }
        uplinks.extend(s.uplink_records.iter().map(|p| End(d.clone(), s.port(p))));
        for (port, list) in rows {
            neighbour_rows.insert(End(d.clone(), port.clone()), list.clone());
            let mut router_notes: Vec<String> = Vec::new();
            let mut far: BTreeMap<Option<End>, Vec<SourceSpan>> = BTreeMap::new();
            for n in &list {
                let mut ambiguous = false;
                let sw = n
                    .name
                    .as_deref()
                    .and_then(|name| {
                        if name_owners.contains_key(name) {
                            return by_name.get(name).copied();
                        }
                        let matches = short_matches(name);
                        ambiguous = matches.len() > 1;
                        if matches.len() == 1 {
                            matches.first().copied()
                        } else {
                            None
                        }
                    })
                    .filter(|x| *x != d.as_str());
                let chassis_device = n.chassis.and_then(|m| chassis.get(&m)?.value());
                let mac_port = n.port_mac.and_then(port_of_mac);
                let mut identity = rsim_store::transport::Observation::default();
                for device in [
                    sw,
                    chassis_device,
                    mac_port.as_ref().map(|(d, _)| d.as_str()),
                ]
                .into_iter()
                .flatten()
                {
                    identity.record(device);
                }
                // True when a name, a port MAC or a chassis MAC names a
                // device of the twin, with or without its port.
                let mut identified = sw.is_some();
                let end = match identity {
                    rsim_store::transport::Observation::Conflict => {
                        identified = true;
                        router_notes
                            .push(format!("{port}: conflicting neighbour identities, no link"));
                        None
                    }
                    _ => match sw {
                        Some(other) => {
                            // When the port name is no port of the named
                            // device, the far end is the port of the port MAC on
                            // that device.
                            let o = &switches[other];
                            let named = n.remote_port.as_deref().map(|rp| o.port(rp));
                            match named {
                                Some(p) if o.entries.contains_key(&p) => {
                                    Some(End(other.to_string(), p))
                                }
                                _ => n
                                    .port_mac
                                    .and_then(port_of_mac)
                                    .filter(|(dev, _)| dev == other)
                                    .map(|(dev, p)| End(dev, p))
                                    .or_else(|| named.map(|p| End(other.to_string(), p))),
                            }
                        }
                        None => {
                            // The port of the port MAC, else the device of the
                            // chassis MAC and its port of the port name. A
                            // chassis MAC names the device, not the port.
                            let by_port = mac_port.filter(|(o, _)| o != d);
                            let mut by_chassis = || {
                                let o = chassis_device?.to_owned();
                                if o == *d {
                                    return None;
                                }
                                let os = &switches[&o];
                                match n.remote_port.as_deref() {
                                    Some(rp)
                                        if os.entries.contains_key(&os.port(rp))
                                            || os
                                                .configured_channel(&os.names.resolve(rp))
                                                .is_some() =>
                                    {
                                        Some(Some(End(o.clone(), os.port(rp))))
                                    }
                                    _ => {
                                        router_notes.push(format!(
                                        "{port}: neighbour {o} names no port of its own, no link"
                                    ));
                                        Some(None)
                                    }
                                }
                            };
                            match by_port {
                                Some((o, p)) => {
                                    identified = true;
                                    Some(End(o, p))
                                }
                                None => by_chassis().and_then(|e| {
                                    identified = true;
                                    e
                                }),
                            }
                        }
                    },
                };
                if identified
                    || ambiguous
                    || n.name
                        .as_deref()
                        .is_some_and(|name| name_owners.contains_key(name))
                {
                    let why = if !s.port_macs.contains_key(&port) && !s.entries.contains_key(&port)
                    {
                        "internal neighbour observed, no MAC for the local port"
                    } else {
                        "internal neighbour observed, link unresolved"
                    };
                    out.internal_peers
                        .entry(d.clone())
                        .or_default()
                        .insert(port.clone(), why);
                }
                if !identified
                    && ambiguous
                    && let Some(name) = &n.name
                {
                    router_notes.push(format!(
                        "{port}: short name {name} on more than one device, no neighbour"
                    ));
                } else if !identified
                    && let (Some(name), Some(protocol)) =
                        (n.name.as_deref(), s.wire_protocol(&n.span))
                    && !name_owners.contains_key(name)
                    && !switches.contains_key(name)
                {
                    out.seen.push(SeenNeighbour {
                        device: d.clone(),
                        port: port.clone(),
                        name: name.to_string(),
                        remote_port: n.remote_port.clone(),
                        protocol,
                        span: n.span.clone(),
                    });
                }
                if !s.channel.is_empty() || !s.inactive_members.is_empty() {
                    let local = s.names.resolve(&n.port);
                    if s.configured_channel(&local).is_some() {
                        let member = end.as_ref().and_then(|End(device, _)| {
                            let remote = &switches[device];
                            let name = remote.names.resolve(n.remote_port.as_deref()?);
                            remote
                                .configured_channel(&name)
                                .map(|_| End(device.clone(), name))
                        });
                        let inactive = s.inactive_members.contains_key(&local);
                        member_rows
                            .entry(End(d.clone(), local))
                            .or_default()
                            .entry(member)
                            .or_default()
                            .push(n.span.clone());
                        if inactive {
                            continue;
                        }
                    }
                }
                far.entry(end).or_default().push(n.span.clone());
            }
            out.notes.entry(d.clone()).or_default().extend(router_notes);
            if far.is_empty() {
                continue;
            }
            let here = End(d.clone(), port.clone());
            with_rows.insert(here.clone());
            // The member ports of one vPC on the 2 switches of a vPC pair.
            let vpc_ends: Option<Vec<End>> = (far.len() == 2)
                .then(|| far.keys().cloned().collect::<Option<Vec<End>>>())
                .flatten()
                .filter(|ends| {
                    let [a, b] = ends.as_slice() else {
                        return false;
                    };
                    let id = vpc_id(a);
                    a.0 != b.0 && id.is_some() && id == vpc_id(b)
                });
            if far.len() == 1 {
                named.insert(here, far.pop_first().expect("one neighbour"));
            } else if let Some(ends) = vpc_ends {
                let proof = VpcProof {
                    all: list.iter().map(|n| n.span.clone()).collect(),
                    members: far
                        .into_iter()
                        .filter_map(|(end, rows)| Some((end?, rows)))
                        .collect(),
                };
                vpc_named.insert(here, (ends, proof));
            } else {
                out.notes.entry(d.clone()).or_default().push(format!(
                    "{port}: more than one neighbour in the LLDP and CDP rows, no link"
                ));
            }
        }
    }

    // The cable links, and the 2 ends of each cable link to 1 far port.
    let cables = cable_links(switches, &mut out);
    let cable_pairs: BTreeSet<(&End, &End)> = cables
        .iter()
        .filter_map(|c| match c.far.as_slice() {
            [far] => Some((&c.here, far)),
            _ => None,
        })
        .collect();

    // A readable section of the same protocol requires confirmation.
    // A conflicting record on the far port still prevents a one-sided link. An uplink record links a far port with no
    // neighbour row, and a far port whose rows all hold the chassis MAC of
    // the device of the record. A cable between the 2 ports confirms the
    // link when the far port has no neighbour record.
    let mut links: Vec<(End, End, Vec<SourceSpan>)> = Vec::new();
    for (here, (far, spans)) in &named {
        let Some(far) = far else {
            continue;
        };
        // A member port of a vPC that links to a port with 2 peers: the vPC
        // link below covers it.
        if vpc_named.get(far).is_some_and(|(e, _)| e.contains(here)) {
            continue;
        }
        let confirmed = if !with_rows.contains(far)
            && !switches[&far.0].requires_reply(&switches[&here.0], spans)
        {
            true
        } else {
            match named.get(far) {
                Some((Some(back), _)) => back == here,
                _ => {
                    let s = &switches[&here.0];
                    let rows = neighbour_rows
                        .get(far)
                        .map(Vec::as_slice)
                        .unwrap_or_default();
                    uplinks.contains(here)
                        && (rows.is_empty()
                            || (s.chassis.is_some() && rows.iter().all(|n| n.chassis == s.chassis)))
                }
            }
        };
        let pair = if here <= far {
            (here, far)
        } else {
            (far, here)
        };
        let cabled = !with_rows.contains(far) && cable_pairs.contains(&pair);
        if !confirmed && !cabled {
            let End(d, p) = here;
            out.notes.entry(d.clone()).or_default().push(format!(
                "{p}: link not reported back by the neighbour, no link"
            ));
            continue;
        }
        // Each link once: from the smaller end of 2 switches.
        if named.get(far).and_then(|x| x.0.as_ref()) == Some(here) && far < here {
            continue;
        }
        let mut spans = spans.clone();
        if let Some((_, back)) = named.get(far) {
            spans.extend(back.iter().cloned());
        }
        for e in [here, far] {
            if let Some(sp) = switches[&e.0].port_spans.get(&e.1) {
                spans.push(sp.clone());
            }
        }
        links.push((here.clone(), far.clone(), spans));
    }

    // The bindings: a link from each binding between 2 lowered ports of
    // devices of the twin. 2 bindings of the same 2 ports are 1 link with
    // the spans of both. A binding removes each other link of its 2 ends.
    let mut bound: Vec<LinkSpans> = Vec::new();
    let mut bound_at: BTreeMap<(End, End), usize> = BTreeMap::new();
    for (d, s) in switches {
        for b in &s.bindings {
            let here = End(d.clone(), b.port.clone());
            let far = End(b.device.clone(), b.far_port.clone());
            match switches.get(&b.device) {
                None => {
                    add_note(
                        &mut out.notes,
                        d,
                        format!(
                            "{}: the binding names the device {}, which is not in the twin",
                            b.port, b.device
                        ),
                    );
                    continue;
                }
                Some(fs) if !fs.entries.contains_key(&b.far_port) => {
                    add_note(
                        &mut out.notes,
                        d,
                        format!(
                            "{}: the binding names the port {} of {}, which is not a lowered port",
                            b.port, b.far_port, b.device
                        ),
                    );
                    continue;
                }
                Some(_) => {}
            }
            if !s.entries.contains_key(&b.port) {
                add_note(
                    &mut out.notes,
                    d,
                    format!("{}: the port of the binding is not a lowered port", b.port),
                );
                continue;
            }
            let mut spans = vec![b.span.clone()];
            if let Some(sp) = switches[&b.device].port_spans.get(&b.far_port) {
                spans.push(sp.clone());
            }
            let key = ordered(here.clone(), far.clone());
            match bound_at.get(&key) {
                Some(i) => {
                    for sp in spans {
                        if !bound[*i].2.contains(&sp) {
                            bound[*i].2.push(sp);
                        }
                    }
                }
                None => {
                    bound_at.insert(key, bound.len());
                    bound.push((here, far, spans));
                }
            }
        }
    }
    let (from_descriptions, candidates) = described(switches, &bound, &mut out.notes);
    bound.extend(from_descriptions);
    let bound_ends: BTreeSet<End> = bound
        .iter()
        .flat_map(|(a, b, _)| [a.clone(), b.clone()])
        .collect();
    // A bound port and each port whose description names a Fabric port
    // lose the links of the neighbour records.
    let cut = |e: &End| bound_ends.contains(e) || candidates.contains(e);
    cut_links(&mut links, &bound_ends, &candidates, &mut out.notes);

    // The cable guard of the cable links to 1 far port. A link of the
    // neighbour records or a bound link between the 2 ports takes the spans
    // of the cables. A port with another far end from the neighbour
    // records, a binding or a description keeps it, with a note. A cable
    // link with no such port and 2 lowered ports is a link.
    let mut matched: BTreeSet<(End, End)> = BTreeSet::new();
    let mut cable_only: BTreeSet<(End, End)> = BTreeSet::new();
    // First match in observed order, even when parallel evidence exists.
    let mut pair_at = BTreeMap::new();
    for (is_bound, group) in [(false, &links), (true, &bound)] {
        for (i, (a, b, _)) in group.iter().enumerate() {
            pair_at
                .entry(ordered(a.clone(), b.clone()))
                .or_insert((is_bound, i));
        }
    }
    let observations = ObservationIndex::new(&links, &bound, &[], &vpc_named, &cable_only);
    let mut differ: BTreeSet<End> = BTreeSet::new();
    for c in &cables {
        let [b] = c.far.as_slice() else {
            continue;
        };
        let a = &c.here;
        let key = (a.clone(), b.clone());
        if let Some(&(is_bound, i)) = pair_at.get(&key) {
            let spans = if is_bound {
                &mut bound[i].2
            } else {
                &mut links[i].2
            };
            let row = guard_row(
                CableStatus::Match,
                a,
                &c.far,
                Some(c),
                &c.far,
                spans.as_slice(),
            );
            out.cable_guard.push(row);
            for sp in &c.spans {
                if !spans.contains(sp) {
                    spans.push(sp.clone());
                }
            }
            matched.insert(key);
            continue;
        }
        let seen = Seen {
            links: &links,
            bound: &bound,
            vpc_links: &[],
            named: &named,
            vpc_named: &vpc_named,
            candidates: &candidates,
            with_rows: &with_rows,
            observations: &observations,
        };
        let found: Vec<(&End, &End, Observed)> = [(a, b), (b, a)]
            .into_iter()
            .filter_map(|(e, other)| Some((e, other, seen.at(e)?)))
            .filter(|(_, other, o)| o.far.as_slice() != std::slice::from_ref(*other))
            .collect();
        if !found.is_empty() {
            for (e, other, o) in found {
                add_note(
                    &mut out.notes,
                    &e.0,
                    format!(
                        "{}: the cable names {} {} and {}, no link of the cable",
                        e.1, other.0, other.1, o.text
                    ),
                );
                let cabled = std::slice::from_ref(other);
                let row = guard_row(CableStatus::Differ, e, cabled, Some(c), &o.far, &o.spans);
                out.cable_guard.push(row);
                differ.insert(e.clone());
            }
            continue;
        }
        if let Some(e) = [a, b].into_iter().find(|e| target(switches, e).is_none()) {
            add_note(&mut out.notes, &e.0, format!("{}: {NOT_LOWERED}", e.1));
            continue;
        }
        let mut spans = c.spans.clone();
        for e in [a, b] {
            if let Some(sp) = switches[&e.0].port_spans.get(&e.1) {
                spans.push(sp.clone());
            }
        }
        links.push((a.clone(), b.clone(), spans));
        cable_only.insert(key);
        let row = guard_row(CableStatus::CableOnly, a, &c.far, Some(c), &[], &[]);
        out.cable_guard.push(row);
    }

    // The vPC pairs: 2 switches of one lowered domain whose peer-link port
    // channels a link or a bound link joins.
    let peer_link = |e: &End| -> Option<(String, u32)> {
        let End(d, p) = e;
        let v = switches[d].vpc.as_ref().filter(|v| v.ok)?;
        (v.peer_link.as_deref() == Some(p.as_str())).then(|| (d.clone(), v.domain))
    };
    let mut pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for (a, b, _) in links.iter().chain(&bound) {
        if let (Some((da, x)), Some((db, y))) = (peer_link(a), peer_link(b))
            && x == y
            && da != db
        {
            pairs.insert((da.clone(), db.clone()));
            pairs.insert((db, da));
        }
    }

    // A link to a vPC pair: the 2 member ports are on a pair, and each must
    // report the link back if its switch has a neighbour section. A bound
    // port and a port whose description names a Fabric port end no vPC
    // link.
    let mut vpc_links: Vec<(End, Vec<End>, VpcProof)> = Vec::new();
    for (here, (ends, spans)) in &vpc_named {
        let devs: Vec<&str> = ends.iter().map(|End(d, _)| d.as_str()).collect();
        let paired = matches!(devs.as_slice(), [a, b] if pairs.contains(&((*a).to_string(), (*b).to_string())));
        let confirmed = paired
            && ends.iter().all(|f| {
                (!with_rows.contains(f)
                    && !switches[&f.0].requires_reply(&switches[&here.0], spans.for_member(f)))
                    || vpc_named.get(f).is_some_and(|(back, _)| {
                        back.contains(here)
                            && pairs.contains(&(back[0].0.clone(), back[1].0.clone()))
                    })
                    || matches!(named.get(f), Some((Some(back), _)) if back == here)
            });
        if !confirmed {
            let End(d, p) = here;
            out.notes.entry(d.clone()).or_default().push(format!(
                "{p}: link not reported back by the vPC pair, no link"
            ));
            continue;
        }
        if cut(here) || ends.iter().any(&cut) {
            continue;
        }
        let mut spans = spans.clone();
        for f in ends {
            if let Some((_, back)) = vpc_named.get(f) {
                let proof = back.for_member(here);
                spans.all.extend_from_slice(proof);
                spans
                    .members
                    .entry(f.clone())
                    .or_default()
                    .extend_from_slice(proof);
            }
            if let Some((_, back)) = named.get(f) {
                spans.all.extend(back.iter().cloned());
                spans
                    .members
                    .entry(f.clone())
                    .or_default()
                    .extend(back.iter().cloned());
            }
        }
        vpc_links.push((here.clone(), ends.clone(), spans));
    }
    // The member ports of a vPC link do not link on their own.
    let vpc_members: BTreeSet<&End> = vpc_links.iter().flat_map(|(_, e, _)| e.iter()).collect();
    links.retain(|(a, b, _)| !vpc_members.contains(a) && !vpc_members.contains(b));

    // 2 links of the neighbour records from the member ports of one vPC on
    // the 2 switches of a pair to one port of a device with no neighbour
    // section are 1 vPC link.
    let mut toward: BTreeMap<&End, Vec<usize>> = BTreeMap::new();
    for (i, (a, b, spans)) in links.iter().enumerate() {
        for here in [a, b] {
            if !with_rows.contains(here)
                && !switches[&here.0]
                    .requires_reply(&switches[if a == here { &b.0 } else { &a.0 }], spans)
            {
                toward.entry(here).or_default().push(i);
            }
        }
    }
    let mut folded: BTreeSet<usize> = BTreeSet::new();
    for (here, at) in &toward {
        let &[i, j] = at.as_slice() else {
            continue;
        };
        if folded.contains(&i) || folded.contains(&j) {
            continue;
        }
        let far = |k: usize| {
            let (a, b, _) = &links[k];
            if a == *here { b } else { a }
        };
        let mut ends = vec![far(i).clone(), far(j).clone()];
        ends.sort();
        let paired = pairs.contains(&(ends[0].0.clone(), ends[1].0.clone()));
        let id = vpc_id(&ends[0]);
        if !paired || id.is_none() || id != vpc_id(&ends[1]) {
            continue;
        }
        let spans = VpcProof {
            all: links[i].2.iter().chain(&links[j].2).cloned().collect(),
            members: [i, j].map(|k| (far(k).clone(), links[k].2.clone())).into(),
        };
        vpc_links.push(((*here).clone(), ends, spans));
        folded.extend([i, j]);
    }
    let mut next = 0;
    links.retain(|_| {
        next += 1;
        !folded.contains(&(next - 1))
    });

    // The cable guard of the cable links to the 2 member port channels of a
    // vPC, by the rules of the cable links to 1 far port. Such a cable link
    // is a vPC link only when its 2 far ports are the member ports of 1 vPC
    // on the 2 switches of a pair.
    // Folding a pair into a vPC changes the link ordinals.
    let observations = ObservationIndex::new(&links, &bound, &vpc_links, &vpc_named, &cable_only);
    let mut vpc_at = BTreeMap::new();
    for (i, (here, ends, _)) in vpc_links.iter().enumerate() {
        if let [a, b] = ends.as_slice() {
            vpc_at
                .entry((here.clone(), ordered(a.clone(), b.clone())))
                .or_insert(i);
        }
    }
    let mut vpc_guarded: BTreeSet<End> = BTreeSet::new();
    let mut cabled_vpc: Vec<(End, Vec<End>, VpcProof)> = Vec::new();
    for c in &cables {
        let [x, y] = c.far.as_slice() else {
            continue;
        };
        let a = &c.here;
        if let Some(&i) = vpc_at.get(&(a.clone(), ordered(x.clone(), y.clone()))) {
            let spans = &mut vpc_links[i].2;
            let row = guard_row(CableStatus::Match, a, &c.far, Some(c), &c.far, &spans.all);
            out.cable_guard.push(row);
            for sp in &c.spans {
                spans.add_cable(sp);
            }
            vpc_guarded.insert(a.clone());
            continue;
        }
        let seen = Seen {
            links: &links,
            bound: &bound,
            vpc_links: &vpc_links,
            named: &named,
            vpc_named: &vpc_named,
            candidates: &candidates,
            with_rows: &with_rows,
            observations: &observations,
        };
        let found: Vec<(&End, Vec<End>, Observed)> = std::iter::once(a)
            .chain(&c.far)
            .filter_map(|e| {
                let cabled = if e == a {
                    c.far.clone()
                } else {
                    vec![a.clone()]
                };
                let o = seen.at(e)?;
                (o.far != cabled).then_some((e, cabled, o))
            })
            .collect();
        if !found.is_empty() {
            for (e, cabled, o) in found {
                add_note(
                    &mut out.notes,
                    &e.0,
                    format!(
                        "{}: the cable names {} and {}, no link of the cable",
                        e.1,
                        end_names(&cabled),
                        o.text
                    ),
                );
                let row = guard_row(CableStatus::Differ, e, &cabled, Some(c), &o.far, &o.spans);
                out.cable_guard.push(row);
                differ.insert(e.clone());
            }
            continue;
        }
        let paired = pairs.contains(&(x.0.clone(), y.0.clone()));
        if !paired || vpc_id(x).is_none() || vpc_id(x) != vpc_id(y) {
            add_note(
                &mut out.notes,
                &a.0,
                format!(
                    "{}: the cable names {}, which are not the member ports of 1 vPC of a vPC pair, no link of the cable",
                    a.1,
                    end_names(&c.far)
                ),
            );
            continue;
        }
        let mut ends = std::iter::once(a).chain(&c.far);
        if let Some(e) = ends.find(|e| target(switches, e).is_none()) {
            add_note(&mut out.notes, &e.0, format!("{}: {NOT_LOWERED}", e.1));
            continue;
        }
        cabled_vpc.push((
            a.clone(),
            c.far.clone(),
            VpcProof {
                all: c.spans.clone(),
                ..Default::default()
            },
        ));
        vpc_guarded.insert(a.clone());
        let row = guard_row(CableStatus::CableOnly, a, &c.far, Some(c), &[], &[]);
        out.cable_guard.push(row);
    }
    // A link of the neighbour records with no cable, between devices of a
    // cable source.
    let sourced = |e: &End| switches[&e.0].cable_source;
    for (a, b, spans) in &links {
        let key = ordered(a.clone(), b.clone());
        let cabled = matched.contains(&key) || cable_only.contains(&key);
        if !cabled
            && [a, b]
                .into_iter()
                .all(|e| sourced(e) && !differ.contains(e))
        {
            let far = std::slice::from_ref(b);
            let row = guard_row(CableStatus::OnlyObserved, a, &[], None, far, spans);
            out.cable_guard.push(row);
        }
    }
    for (a, ends, spans) in &vpc_links {
        let mut all = std::iter::once(a).chain(ends);
        if !vpc_guarded.contains(a) && all.all(|e| sourced(e) && !differ.contains(e)) {
            let row = guard_row(CableStatus::OnlyObserved, a, &[], None, ends, &spans.all);
            out.cable_guard.push(row);
        }
    }
    // The ends of the links that only the cables give.
    let cable_ends: BTreeSet<End> = cable_only
        .iter()
        .flat_map(|(a, b)| [a, b])
        .chain(
            cabled_vpc
                .iter()
                .flat_map(|(a, ends, _)| std::iter::once(a).chain(ends)),
        )
        .cloned()
        .collect();
    vpc_links.extend(cabled_vpc);

    let mut far_of: BTreeMap<End, End> = BTreeMap::new();
    for (a, b, _) in links.iter().chain(&bound) {
        far_of.insert(a.clone(), b.clone());
        far_of.insert(b.clone(), a.clone());
    }
    let mut vpc_ends: BTreeSet<End> = BTreeSet::new();
    for (here, ends, _) in &vpc_links {
        for e in ends {
            far_of.insert(e.clone(), here.clone());
        }
        vpc_ends.insert(here.clone());
        vpc_ends.extend(ends.iter().cloned());
    }
    let mut more = address_links(switches, &far_of, &bound_ends, &vpc_ends, &mut out.notes);
    let (behind, elsewhere) = behind_links(switches, &cable_ends, &mut out.notes);
    more.extend(behind);
    for (d, seen) in elsewhere {
        out.devices.entry(d).or_default().seen_elsewhere = seen;
    }
    cut_links(&mut more, &bound_ends, &candidates, &mut out.notes);
    links.extend(more);
    let bound_list = bound.clone();
    links.extend(bound);
    let unavailable: BTreeSet<End> = links
        .iter()
        .flat_map(|(a, b, _)| [a.clone(), b.clone()])
        .chain(
            vpc_links
                .iter()
                .flat_map(|(a, ends, _)| std::iter::once(a.clone()).chain(ends.iter().cloned())),
        )
        .chain(candidates.iter().cloned())
        // A single unresolved neighbour leaves room for subnet inference.
        // Contradictory claims and rejected vPC pairs do not.
        .chain(
            with_rows
                .into_iter()
                .filter(|e| !matches!(named.get(e), Some((None, _)))),
        )
        .collect();
    links.extend(subnet_links(switches, &unavailable, &mut out.notes));

    // A link with an end that is not a lowered port is no link and claims
    // no port.
    links.retain(|(a, b, _)| {
        let lowered = target(switches, a).is_some() && target(switches, b).is_some();
        if !lowered {
            let End(d, p) = a;
            out.notes
                .entry(d.clone())
                .or_default()
                .push(format!("{p}: link end not a lowered port, no link"));
        }
        lowered
    });
    vpc_links.retain(|(a, ends, _)| {
        let mut lowered = true;
        for end in std::iter::once(a).chain(ends) {
            if target(switches, end).is_none() {
                add_note(
                    &mut out.notes,
                    &end.0,
                    format!("{}: link end not a lowered port, no link", end.1),
                );
                lowered = false;
            }
        }
        lowered
    });

    // An end that 2 links claim gets no link.
    let mut claims: BTreeMap<&End, u32> = BTreeMap::new();
    for (a, b, _) in &links {
        *claims.entry(a).or_default() += 1;
        *claims.entry(b).or_default() += 1;
    }
    // In a double-sided vPC each participating switch names a pair.
    // The matching reverse report confirms that link, not a second claim.
    let paired: BTreeMap<_, _> = vpc_links
        .iter()
        .map(|(a, ends, _)| (a.clone(), ends.clone()))
        .collect();
    for (a, ends, _) in &vpc_links {
        *claims.entry(a).or_default() += 1;
        for b in ends {
            if !paired.get(b).is_some_and(|back| back.contains(a)) {
                *claims.entry(b).or_default() += 1;
            }
        }
    }
    let doubled: BTreeSet<End> = claims
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(e, _)| (*e).clone())
        .collect();
    for e in &doubled {
        let End(dev, what) = e.clone();
        out.notes
            .entry(dev)
            .or_default()
            .push(format!("{what}: 2 links claim the port, no link"));
    }

    // The transit map of the circuits between 2 bound ports, and the notes
    // of a circuit whose VLAN the bound port does not carry. `bound_port`
    // holds the far end of each end of a bound link.
    let bound_port: BTreeMap<&End, &End> = bound_list
        .iter()
        .filter(|(a, b, _)| !doubled.contains(a) && !doubled.contains(b))
        .flat_map(|(a, b, _)| [(a, b), (b, a)])
        .collect();
    let mut transit: TransitMap = BTreeMap::new();
    for (d, s) in switches {
        for t in &s.transits {
            let ends = [&t.a, &t.b].map(|(p, v)| {
                bound_port
                    .get(&End(d.clone(), p.clone()))
                    .map(|e| ((*e).clone(), *v))
            });
            let [Some((ea, va)), Some((eb, vb))] = ends else {
                continue;
            };
            for (from, to) in [((&ea, va), (&eb, vb)), ((&eb, vb), (&ea, va))] {
                let key = (from.0.0.clone(), from.0.1.clone(), from.1);
                let far = (to.0.0.clone(), to.0.1.clone(), to.1);
                match transit.get(&key) {
                    None => {
                        transit.insert(key, Some(far));
                    }
                    Some(Some(x)) if *x == far => {}
                    Some(_) => {
                        let tag = from
                            .1
                            .map_or_else(|| "with no tag".to_string(), |v| format!("VLAN {v}"));
                        add_note(
                            &mut out.notes,
                            d,
                            format!(
                                "circuit {}: {} {} {tag} is the end of another circuit, no transit",
                                t.circuit, from.0.0, from.0.1
                            ),
                        );
                        transit.insert(key, None);
                    }
                }
            }
            // A tagged frame of a circuit needs the VLAN as a tag of a switch
            // port, or a sub-interface of the VLAN on a routed port.
            let carried = |e: &End, v: Option<u16>| -> Option<bool> {
                let v = v?;
                let s = switches.get(&e.0)?;
                match s.ports.get(&e.1) {
                    Some(pv) => Some(pv.as_ref()?.tagged.contains(&v)),
                    None => Some(s.l3.get(&e.1)?.contains_key(&Some(v))),
                }
            };
            let missing: Vec<String> = [(&ea, va), (&eb, vb)]
                .into_iter()
                .filter(|(e, v)| carried(e, *v) == Some(false))
                .map(|(e, v)| format!("VLAN {} on {} {}", v.unwrap_or_default(), e.0, e.1))
                .collect();
            match missing.len() {
                0 => {}
                1 => add_note(
                    &mut out.notes,
                    d,
                    format!(
                        "circuit {}: the bound port does not carry {}",
                        t.circuit, missing[0]
                    ),
                ),
                _ => add_note(
                    &mut out.notes,
                    d,
                    format!(
                        "circuit {}: no bound port carries its VLAN: {}",
                        t.circuit,
                        missing.join(", ")
                    ),
                ),
            }
        }
    }
    stretch_notes(
        switches,
        &links,
        &vpc_links,
        &bound_port,
        &doubled,
        &mut out.notes,
    );

    // Keep the cable separate from the logical forwarding edge. A match
    // between aggregates alone cannot identify the failed remote member.
    // One fresh report can identify both member ports if the other
    // device has no comparable table. A competing claim on either end
    // invalidates the pairing even if the aggregate names still agree.
    let mut claimed = BTreeMap::<&End, &End>::new();
    let mut ambiguous = BTreeSet::new();
    for (here, rows) in &member_rows {
        for far in rows.keys().flatten() {
            if claimed.insert(far, here).is_some() {
                ambiguous.insert(far);
            }
        }
    }
    for (here, rows) in &member_rows {
        let Some((Some(far), spans)) = rows.first_key_value().filter(|_| rows.len() == 1) else {
            continue;
        };
        if ambiguous.contains(here)
            || ambiguous.contains(far)
            || claimed.get(here).is_some_and(|other| *other != far)
        {
            continue;
        }
        let confirmed = match member_rows.get(far) {
            Some(back) => {
                back.len() == 1 && back.keys().next().and_then(Option::as_ref) == Some(here)
            }
            None => !switches[&far.0].requires_reply(&switches[&here.0], spans),
        };
        if !confirmed {
            continue;
        }
        let logical = |e: &End| {
            End(
                e.0.clone(),
                switches[&e.0]
                    .configured_channel(&e.1)
                    .expect("configured member")
                    .clone(),
            )
        };
        let (a, b) = (logical(here), logical(far));
        let shared = paired.get(&a).is_some_and(|ends| ends.contains(&b))
            || paired.get(&b).is_some_and(|ends| ends.contains(&a));
        if (shared
            || (far_of.get(&a).is_none_or(|peer| peer == &b)
                && far_of.get(&b).is_none_or(|peer| peer == &a)))
            && [&a, &b]
                .into_iter()
                .all(|e| !doubled.contains(e) && !differ.contains(e))
        {
            for (from, to) in [(here, far), (far, here)] {
                out.member_links.insert(
                    (from.0.clone(), from.1.clone()),
                    (to.0.clone(), to.1.clone()),
                );
            }
        }
    }

    let mut l2_far: L2Far = BTreeMap::new();
    let facts = |e: &End| -> Option<LinkEnd> {
        let mut end = switches
            .get(&e.0)?
            .facts
            .get(&e.1)
            .cloned()
            .unwrap_or_default();
        end.endpoint = Some((e.0.clone(), e.1.clone()));
        Some(end)
    };
    for (a, b, spans) in links {
        if doubled.contains(&a) || doubled.contains(&b) {
            continue;
        }
        let (Some(ta), Some(tb)) = (target(switches, &a), target(switches, &b)) else {
            continue;
        };
        // The far end of each switch port with a link, for the placement of
        // the endpoints.
        if switches[&a.0].ports.contains_key(&a.1) && switches[&b.0].ports.contains_key(&b.1) {
            l2_far
                .entry((a.0.clone(), a.1.clone()))
                .or_default()
                .push((b.0.clone(), b.1.clone()));
            l2_far
                .entry((b.0.clone(), b.1.clone()))
                .or_default()
                .push((a.0.clone(), a.1.clone()));
        }
        for (End(d, p), to, t) in [(&a, &b, tb), (&b, &a, ta)] {
            if let Some(bh) = switches[&to.0].behind.get(&to.1) {
                // A declared MAC that another edge port sees stays on that port.
                let elsewhere = out.devices.get(&to.0).map(|e| &e.seen_elsewhere);
                let kept: Vec<Declared> = bh
                    .macs
                    .iter()
                    .filter(|x| !elsewhere.is_some_and(|s| s.contains_key(&x.mac)))
                    .cloned()
                    .collect();
                out.devices
                    .entry(d.clone())
                    .or_default()
                    .declared
                    .entry(p.clone())
                    .or_default()
                    .extend(kept);
            }
            far_routed(switches, &mut out, d, p, to, &port_of_mac);
            out.devices
                .entry(d.clone())
                .or_default()
                .peers
                .entry(p.clone())
                .or_default()
                .push(Peer {
                    target: t,
                    far: (to.0.clone(), to.1.clone()),
                    provenance: spans.clone(),
                    remote: facts(to),
                });
        }
    }
    for (a, ends, spans) in vpc_links {
        if doubled.contains(&a) || ends.iter().any(|e| doubled.contains(e)) {
            continue;
        }
        let ta = target(switches, &a);
        let tb: Option<Vec<FunctionId>> = ends.iter().map(|e| target(switches, e)).collect();
        let (Some(ta), Some(tb), End(d, p)) = (ta, tb, &a) else {
            continue;
        };
        for (e, t) in ends.iter().zip(tb) {
            if e < &a && paired.get(e).is_some_and(|back| back.contains(&a)) {
                continue;
            }
            let spans = spans.for_member(e).to_vec();
            out.devices
                .entry(d.clone())
                .or_default()
                .peers
                .entry(p.clone())
                .or_default()
                .push(Peer {
                    target: t,
                    far: (e.0.clone(), e.1.clone()),
                    provenance: spans.clone(),
                    remote: facts(e),
                });
            {
                let End(d2, p2) = e;
                far_routed(switches, &mut out, d2, p2, &a, &port_of_mac);
                if switches[&a.0].ports.contains_key(&a.1) && switches[d2].ports.contains_key(p2) {
                    l2_far
                        .entry((d2.clone(), p2.clone()))
                        .or_default()
                        .push((a.0.clone(), a.1.clone()));
                    l2_far
                        .entry((a.0.clone(), a.1.clone()))
                        .or_default()
                        .push((d2.clone(), p2.clone()));
                }
                out.devices
                    .entry(d2.clone())
                    .or_default()
                    .peers
                    .entry(p2.clone())
                    .or_default()
                    .push(Peer {
                        target: ta.clone(),
                        far: (a.0.clone(), a.1.clone()),
                        provenance: spans,
                        remote: facts(&a),
                    });
            }
        }
    }

    // A switch port of a link that only the cables give is no place of an
    // endpoint.
    for End(d, p) in &cable_ends {
        if switches[d].ports.contains_key(p) {
            l2_far.entry((d.clone(), p.clone())).or_default();
        }
    }

    // The tunnel ends of the twin, when a device of an add-device layer has
    // one or a layer changes one. 2 tunnel ends with the same address and
    // different router MACs of a VNI make that router MAC not known.
    let mut changed = BTreeSet::new();
    for s in switches.values() {
        // A removed source can be known only to the base. A current
        // source is also available on the live summary at this boundary.
        changed.extend(s.changed_tunnel_addresses.iter().copied());
        if s.tunnel_changed
            && let Some(t) = &s.tunnel
        {
            changed.extend(t.address);
            changed.extend(t.routed);
        }
    }
    if !changed.is_empty()
        || switches.values().any(|s| s.tunnel_changed)
        || switches
            .values()
            .any(|s| s.tunnel.as_ref().is_some_and(|t| t.added))
    {
        let mut by_address: BTreeMap<IpAddr, Vec<&TunnelSummary>> = BTreeMap::new();
        for t in switches.values().filter_map(|s| s.tunnel.as_ref()) {
            if let Some(a) = t.routed {
                by_address.entry(a).or_default().push(t);
            }
        }
        let ends: BTreeMap<IpAddr, TunnelEnd> = by_address
            .into_iter()
            .map(|(a, ts)| {
                let vnis: BTreeSet<u32> = ts
                    .iter()
                    .flat_map(|t| t.router_macs.keys().copied())
                    .collect();
                let router_macs = vnis
                    .into_iter()
                    .map(|vni| {
                        let macs: BTreeSet<Option<&Result<Mac, String>>> =
                            ts.iter().map(|t| t.router_macs.get(&vni)).collect();
                        let m = match macs.into_iter().collect::<Vec<_>>().as_slice() {
                            [Some(m)] => (*m).clone(),
                            _ => Err(format!(
                                "router MACs of VNI {vni} of the switches of tunnel end {a} differ"
                            )),
                        };
                        (vni, m)
                    })
                    .collect();
                let added = ts.iter().any(|t| t.added);
                let spans = ts
                    .iter()
                    .flat_map(|t| t.router_mac_spans.iter().cloned())
                    .collect();
                (
                    a,
                    TunnelEnd {
                        router_macs,
                        spans,
                        added,
                    },
                )
            })
            .collect();
        let ends = Arc::new(ends);
        let additions = ends.values().any(|e| e.added);
        for (d, s) in switches {
            let Some(t) = &s.tunnel else { continue };
            let affected: BTreeSet<_> = changed
                .intersection(&t.peers)
                .chain(changed.intersection(&t.references))
                .copied()
                .collect();
            let local = s.tunnel_changed
                || t.address
                    .into_iter()
                    .chain(t.routed)
                    .any(|a| changed.contains(&a));
            if !local && !t.added && !additions && affected.is_empty() {
                continue;
            }
            let x = out.devices.entry(d.clone()).or_default();
            x.tunnel_ends = ends.clone();
            x.tunnel_changed = local || !affected.is_empty();
            if !local {
                x.changed_tunnel_peers = affected;
            }
        }
    }

    // The vPC peer of each switch of a pair.
    for (a, b) in &pairs {
        let v = switches[b].vpc.as_ref().expect("a domain");
        out.devices.entry(a.clone()).or_default().vpc_peer = Some(VpcPeer {
            forwarding: v.forwarding.clone(),
            down: v.down.clone(),
            up: v.up.clone(),
            up_sources: v.up_sources.clone(),
            svi_macs: v.svi_macs.clone(),
        });
    }
    let linked_by_address: BTreeSet<IpAddr> = switches
        .values()
        .filter(|s| s.by_address)
        .flat_map(|s| {
            s.port_addresses
                .iter()
                .map(|a| a.address)
                .chain(s.shared_addresses.iter().copied())
        })
        .collect();
    let mut linked_by_address = linked_by_address;
    let mut declared: BTreeSet<Mac> = BTreeSet::new();
    // The addresses of each MAC in the sightings and the ARP rows of all
    // devices, in the order of the devices, with the span of the first row of
    // each address.
    let mut addresses_of: BTreeMap<Mac, Vec<(IpAddr, &SourceSpan)>> = BTreeMap::new();
    for x in switches.values() {
        let rows = x
            .sightings
            .iter()
            .filter_map(|sg| Some((sg.mac, sg.address?, &sg.span)))
            .chain(x.arp.iter().map(|(_, a, m, sp)| (*m, *a, sp)));
        for (m, a, span) in rows {
            let list = addresses_of.entry(m).or_default();
            if !list.iter().any(|(y, _)| *y == a) {
                list.push((a, span));
            }
        }
    }
    for (d, s) in switches {
        let macs: BTreeSet<Mac> = s
            .behind
            .values()
            .flat_map(|b| b.macs.iter().map(|x| x.mac))
            .collect();
        for b in s.behind.values() {
            linked_by_address.extend(b.addresses.iter().map(|(a, _)| *a));
        }
        let seen: BTreeMap<Mac, Vec<(IpAddr, SourceSpan)>> = macs
            .iter()
            .filter_map(|m| {
                let list = addresses_of.get(m)?;
                Some((*m, list.iter().map(|(a, sp)| (*a, (*sp).clone())).collect()))
            })
            .collect();
        let elsewhere = out.devices.get(d).map(|e| &e.seen_elsewhere);
        declared.extend(
            macs.iter()
                .filter(|m| !elsewhere.is_some_and(|s| s.contains_key(*m))),
        );
        if !seen.is_empty() {
            out.devices.entry(d.clone()).or_default().seen_addresses = seen;
        }
    }
    out.cable_guard.sort_by(|x, y| {
        x.device
            .cmp(&y.device)
            .then_with(|| x.port.cmp(&y.port))
            .then_with(|| x.status.cmp(&y.status))
            .then_with(|| x.cabled.cmp(&y.cabled))
    });
    for ((device, port), ends) in &l2_far {
        if !ends.is_empty() {
            out.devices
                .entry(device.clone())
                .or_default()
                .bridge_links
                .insert(port.clone());
        }
    }
    let (tunnelled, replicated) = tunnels(switches);
    (
        out,
        Placement {
            far: l2_far,
            transit,
            declared,
            addresses: linked_by_address,
            tunnelled,
            replicated,
        },
    )
}

/// The note of a port of a cable link that is not a lowered port.
const NOT_LOWERED: &str = "the port of a cable is not a lowered port, no link of the cable";

/// A cable link of the join: its near end, its far ends in their order, the
/// cable ids and the spans. A link to 1 far end starts at its smaller end.
struct Cabled {
    here: End,
    far: Vec<End>,
    cables: Vec<String>,
    spans: Vec<SourceSpan>,
}

/// Adds a cable link to `list`, or its cable ids and its spans to the same
/// link of `list`.
fn add_cabled(
    list: &mut Vec<Cabled>,
    positions: &mut BTreeMap<(End, Vec<End>), usize>,
    mut c: Cabled,
) {
    if let [one] = c.far.as_slice() {
        let (a, b) = ordered(c.here.clone(), one.clone());
        c.here = a;
        c.far = vec![b];
    }
    let index = *positions
        .entry((c.here.clone(), c.far.clone()))
        .or_insert(list.len());
    match list.get_mut(index) {
        Some(x) => {
            for id in c.cables {
                if !x.cables.contains(&id) {
                    x.cables.push(id);
                }
            }
            for sp in c.spans {
                if !x.spans.contains(&sp) {
                    x.spans.push(sp);
                }
            }
        }
        None => list.push(c),
    }
}

/// The cable links of the summaries, each link once. A link that names a
/// device that is not in the twin, and a link with a number of far ends
/// other than 1 and 2, give a note and no link. A link whose near end is in
/// `Summary::down_ports` gives a `CableDown` row and no link. A far end in
/// `Summary::down_ports` gives a `CableDown` row, and the link keeps its
/// other far end.
fn cable_links(switches: &BTreeMap<String, Summary>, out: &mut Joined) -> Vec<Cabled> {
    let mut positions = BTreeMap::new();
    let mut all: Vec<Cabled> = Vec::new();
    for (d, s) in switches {
        for c in &s.cables {
            let mut far: Vec<End> = c
                .far
                .iter()
                .map(|(x, p)| End(x.clone(), p.clone()))
                .collect();
            far.sort();
            far.dedup();
            if let Some(End(x, _)) = far.iter().find(|e| !switches.contains_key(&e.0)) {
                add_note(
                    &mut out.notes,
                    d,
                    format!(
                        "{}: the cable names the device {x}, which is not in the twin",
                        c.port
                    ),
                );
                continue;
            }
            if !matches!(far.len(), 1 | 2) {
                add_note(
                    &mut out.notes,
                    d,
                    format!(
                        "{}: the cable link has {} far ports, no link of the cable",
                        c.port,
                        far.len()
                    ),
                );
                continue;
            }
            let here = End(d.clone(), c.port.clone());
            add_cabled(
                &mut all,
                &mut positions,
                Cabled {
                    here,
                    far,
                    cables: c.cables.clone(),
                    spans: c.spans.clone(),
                },
            );
        }
    }
    let down = |e: &End| switches[&e.0].down_ports.contains(&e.1);
    positions.clear();
    let mut up: Vec<Cabled> = Vec::new();
    for mut c in all {
        let gone: Vec<End> = if down(&c.here) {
            c.far.clone()
        } else {
            c.far.iter().filter(|e| down(e)).cloned().collect()
        };
        if !gone.is_empty() {
            let row = guard_row(CableStatus::CableDown, &c.here, &gone, Some(&c), &[], &[]);
            out.cable_guard.push(row);
            c.far.retain(|e| !gone.contains(e));
        }
        if !c.far.is_empty() {
            add_cabled(&mut up, &mut positions, c);
        }
    }
    up
}

/// A row of the cable guard for the port `at`.
fn guard_row(
    status: CableStatus,
    at: &End,
    cabled: &[End],
    cable: Option<&Cabled>,
    observed: &[End],
    observed_spans: &[SourceSpan],
) -> CableGuardRow {
    let pair = |e: &End| (e.0.clone(), e.1.clone());
    CableGuardRow {
        status,
        device: at.0.clone(),
        port: at.1.clone(),
        cabled: cabled.iter().map(pair).collect(),
        observed: observed.iter().map(pair).collect(),
        cables: cable.map(|c| c.cables.clone()).unwrap_or_default(),
        cable_spans: cable.map(|c| c.spans.clone()).unwrap_or_default(),
        observed_spans: observed_spans.to_vec(),
    }
}

/// The device and the port of each end, joined by `and`.
fn end_names(ends: &[End]) -> String {
    let list: Vec<String> = ends.iter().map(|End(d, p)| format!("{d} {p}")).collect();
    list.join(" and ")
}

/// The far ends that a source other than the cables gives a port, with the
/// spans of the source and the text of the source for a note.
struct Observed {
    far: Vec<End>,
    spans: Vec<SourceSpan>,
    text: String,
}

/// The first observation at either end of each link in source order.
/// Cable-only links never count as independent neighbour evidence.
#[derive(Default)]
struct ObservationIndex {
    links: BTreeMap<End, usize>,
    bound: BTreeMap<End, usize>,
    vpc: BTreeMap<End, usize>,
    named: BTreeMap<End, End>,
}

impl ObservationIndex {
    fn new(
        links: &[LinkSpans],
        bound: &[LinkSpans],
        vpc: &[(End, Vec<End>, VpcProof)],
        named: &BTreeMap<End, (Vec<End>, VpcProof)>,
        cable_only: &BTreeSet<(End, End)>,
    ) -> Self {
        let mut out = Self::default();
        for (i, (a, b, _)) in links.iter().enumerate() {
            if !cable_only.contains(&ordered(a.clone(), b.clone())) {
                for e in [a, b] {
                    out.links.entry(e.clone()).or_insert(i);
                }
            }
        }
        for (i, (a, b, _)) in bound.iter().enumerate() {
            for e in [a, b] {
                out.bound.entry(e.clone()).or_insert(i);
            }
        }
        for (i, (here, ends, _)) in vpc.iter().enumerate() {
            for e in std::iter::once(here).chain(ends) {
                out.vpc.entry(e.clone()).or_insert(i);
            }
        }
        for (here, (ends, _)) in named {
            for e in std::iter::once(here).chain(ends) {
                out.named.entry(e.clone()).or_insert_with(|| here.clone());
            }
        }
        out
    }
}

#[test]
fn indexed_observations_keep_the_first_non_cable_evidence_in_both_directions() {
    // Compare the index with a source-order scan on sparse and dense
    // fabrics. Ports, including two parallel legs, are separate identities.
    for width in [1, 15] {
        let mut links = Vec::new();
        let mut cable_only = BTreeSet::new();
        for src in 0..16 {
            for delta in 1..=width {
                let dst = (src + delta) % 16;
                for leg in 0..2 {
                    let a = End(format!("s{src}"), format!("to-{dst}-{leg}"));
                    let b = End(format!("s{dst}"), format!("to-{src}-{leg}"));
                    if (src + dst) % 5 == 0 && leg == 0 {
                        cable_only.insert(ordered(a.clone(), b.clone()));
                    }
                    links.push((
                        a.clone(),
                        b.clone(),
                        vec![SourceSpan::line("observed", links.len() as u32 + 1)],
                    ));
                    links.push((
                        b,
                        a,
                        vec![SourceSpan::line("duplicate", links.len() as u32 + 1)],
                    ));
                }
            }
        }
        let index = ObservationIndex::new(&links, &[], &[], &BTreeMap::new(), &cable_only);
        let mut scans = 0;
        let mut probes = 0;
        for (a, b, _) in &links {
            for endpoint in [a, b] {
                let first = links.iter().position(|(near, far, _)| {
                    scans += 1;
                    (endpoint == near || endpoint == far)
                        && !cable_only.contains(&ordered(near.clone(), far.clone()))
                });
                probes += 1;
                assert_eq!(index.links.get(endpoint).copied(), first);
            }
        }
        assert_eq!(probes, links.len() * 2);
        assert!(scans > probes * 10);
    }
}

/// The sources of the join other than the cables, for the cable guard.
struct Seen<'a> {
    /// The links of the neighbour records and the links that only the
    /// cables give.
    links: &'a [LinkSpans],
    bound: &'a [LinkSpans],
    vpc_links: &'a [(End, Vec<End>, VpcProof)],
    named: &'a BTreeMap<End, (Option<End>, Vec<SourceSpan>)>,
    vpc_named: &'a BTreeMap<End, (Vec<End>, VpcProof)>,
    /// The ports whose description names a Fabric port.
    candidates: &'a BTreeSet<End>,
    /// The ports with a neighbour record.
    with_rows: &'a BTreeSet<End>,
    observations: &'a ObservationIndex,
}

impl Seen<'_> {
    /// The far ends of the port `e` from the first of these sources that
    /// has the port: a bound link, a description that names a Fabric port,
    /// a link of the neighbour records, a vPC link of the neighbour
    /// records, and the neighbour records of the port.
    fn at(&self, e: &End) -> Option<Observed> {
        let other = |(a, b, spans): &LinkSpans| {
            let far = if a == e {
                b
            } else if b == e {
                a
            } else {
                return None;
            };
            Some((vec![far.clone()], spans.clone()))
        };
        let of_vpc = |here: &End, ends: &Vec<End>, spans: &VpcProof| {
            if here == e {
                Some((ends.clone(), spans.all.clone()))
            } else if ends.contains(e) {
                Some((vec![here.clone()], spans.for_member(e).to_vec()))
            } else {
                None
            }
        };
        if let Some((far, spans)) = self
            .observations
            .bound
            .get(e)
            .and_then(|&i| other(&self.bound[i]))
        {
            let text = format!("a binding names {}", end_names(&far));
            return Some(Observed { far, spans, text });
        }
        if self.candidates.contains(e) {
            return Some(Observed {
                far: Vec::new(),
                spans: Vec::new(),
                text: "the description names a Fabric port".into(),
            });
        }
        let found = self
            .observations
            .links
            .get(e)
            .and_then(|&i| other(&self.links[i]))
            .or_else(|| {
                let (here, ends, spans) = &self.vpc_links[*self.observations.vpc.get(e)?];
                of_vpc(here, ends, spans)
            })
            .or_else(|| {
                let here = self.observations.named.get(e)?;
                let (ends, spans) = self.vpc_named.get(here)?;
                of_vpc(here, ends, spans)
            })
            .or_else(|| {
                let (far, spans) = self.named.get(e)?;
                Some((far.iter().cloned().collect(), spans.clone()))
            });
        match found {
            Some((far, spans)) if far.is_empty() => Some(Observed {
                far,
                spans,
                text: "the neighbour records name no port of the twin".into(),
            }),
            Some((far, spans)) => {
                let text = format!("the neighbour records name {}", end_names(&far));
                Some(Observed { far, spans, text })
            }
            None => self.with_rows.contains(e).then(|| Observed {
                far: Vec::new(),
                spans: Vec::new(),
                text: "the neighbour records name 2 or more neighbours".into(),
            }),
        }
    }
}

/// The addresses and the MACs that are no endpoint.
struct Leave<'a> {
    next_hops: &'a BTreeSet<IpAddr>,
    device_macs: &'a BTreeSet<Mac>,
    /// The reasons why a MAC of a collected device is not known.
    macs_unknown: &'a [UnknownMac],
    /// The MACs that a device declares behind an uplink port, with no MAC
    /// of `External::seen_elsewhere`.
    declared: &'a BTreeSet<Mac>,
    /// The addresses of the devices that the join links by address.
    addresses: &'a BTreeSet<IpAddr>,
}

/// The ports of each address with their devices.
type Holders<'a> = BTreeMap<IpAddr, Vec<(&'a str, &'a PortAddress)>>;

/// The one port of a device other than `near` that has the address `addr`,
/// in the VRF `vrf` when both sides state one. `None` when no device has
/// the address; an error with the reason when the address is no evidence:
/// a shared address, an address of more than one port, or an address of a
/// port in another VRF only.
fn holder<'a>(
    holders: &Holders<'a>,
    shared: &BTreeSet<IpAddr>,
    addr: IpAddr,
    vrf: Option<&str>,
    near: &str,
) -> Result<Option<(&'a str, &'a PortAddress)>, String> {
    if shared.contains(&addr) {
        return Err("is a shared address".to_string());
    }
    let all: Vec<(&'a str, &'a PortAddress)> = holders
        .get(&addr)
        .map(|v| v.iter().filter(|(d, _)| *d != near).copied().collect())
        .unwrap_or_default();
    let same: Vec<(&'a str, &'a PortAddress)> = all
        .iter()
        .filter(|(_, a)| match (vrf, a.vrf.as_deref()) {
            (Some(x), Some(y)) => x == y,
            _ => true,
        })
        .copied()
        .collect();
    match same.as_slice() {
        [one] => Ok(Some(*one)),
        [] if all.is_empty() => Ok(None),
        [] => Err("is in another VRF".to_string()),
        _ => Err("is on more than one port".to_string()),
    }
}

/// The edge ports of other devices where a declared MAC is seen, by device
/// and MAC, each with the span of its row.
type SeenElsewhere = BTreeMap<String, BTreeMap<Mac, Vec<(String, String, SourceSpan)>>>;

/// The links of the uplinks of the devices with addresses or MACs behind
/// them. For an uplink with addresses, the edge ports of the other devices
/// where an address is seen decide the port: a sighting of the address, or
/// a sighting or a MAC table row of the MAC of an ARP row of the address.
/// An ARP row of another device gives the MAC of an address.
/// For an uplink with no address, the edge ports where a declared MAC is
/// seen decide the port. Exactly 1 port gives a link from that port to the
/// uplink. 0 ports or 2 or more ports give no link and a note. A declared
/// MAC of a linked uplink that another edge port sees gives a note and an
/// entry of the second value.
fn behind_links(
    switches: &BTreeMap<String, Summary>,
    cabled: &BTreeSet<End>,
    notes: &mut BTreeMap<String, Vec<String>>,
) -> (Vec<(End, End, Vec<SourceSpan>)>, SeenElsewhere) {
    let mut out = Vec::new();
    let edge = EdgeEvidence::new(switches, cabled);
    let mut elsewhere: SeenElsewhere = BTreeMap::new();
    for (d, s) in switches {
        for (uplink, b) in &s.behind {
            let declared: BTreeSet<Mac> = b.macs.iter().map(|x| x.mac).collect();
            let addrs: BTreeSet<IpAddr> = b.addresses.iter().map(|(a, _)| *a).collect();
            let macs: BTreeSet<Mac> = if addrs.is_empty() {
                declared.clone()
            } else {
                addrs
                    .iter()
                    .flat_map(|ip| edge.arp.get(ip).into_iter().flatten())
                    .filter(|(x, _)| x != d)
                    .map(|(_, m)| *m)
                    .collect()
            };
            let mut found = BTreeMap::<End, Vec<SourceSpan>>::new();
            for (_, end, span) in edge.rows(d, &macs, &addrs) {
                found.entry(end).or_default().push(span);
            }
            match found.len() {
                1 => {
                    let (far, mut spans) = found.into_iter().next().expect("1 port");
                    for e in [&far, &End(d.clone(), uplink.clone())] {
                        if let Some(sp) = switches[&e.0].port_spans.get(&e.1) {
                            spans.push(sp.clone());
                        }
                    }
                    let seen = edge.rows(d, &declared, &BTreeSet::new());
                    for (m, end, span) in seen.into_iter().filter(|(_, e, _)| *e != far) {
                        let End(x, p) = end;
                        add_note(
                            notes,
                            d,
                            format!("{uplink}: the declared MAC {m:?} is seen on {x} {p}"),
                        );
                        let list = elsewhere
                            .entry(d.clone())
                            .or_default()
                            .entry(m)
                            .or_default();
                        if !list.iter().any(|(y, q, _)| *y == x && *q == p) {
                            list.push((x, p, span));
                        }
                    }
                    out.push((far, End(d.clone(), uplink.clone()), spans));
                }
                0 => add_note(
                    notes,
                    d,
                    if addrs.is_empty() {
                        format!(
                            "{uplink}: no edge port of another device sees the MACs behind it, no link"
                        )
                    } else {
                        format!(
                            "{uplink}: no edge port of another device sees the addresses behind it, no link"
                        )
                    },
                ),
                _ => {
                    let ports: Vec<String> =
                        found.keys().map(|End(x, p)| format!("{x} {p}")).collect();
                    let what = if addrs.is_empty() {
                        "the MACs"
                    } else {
                        "the addresses"
                    };
                    add_note(
                        notes,
                        d,
                        format!(
                            "{uplink}: {what} behind it are seen on {} edge ports ({}), no link",
                            ports.len(),
                            ports.join(", ")
                        ),
                    );
                }
            }
        }
    }
    (out, elsewhere)
}

/// Ordinals keep the scan order and count a row matched by both address
/// and MAC once. Independent rows with identical text remain separate.
#[derive(Default)]
struct EdgeEvidence {
    arp: BTreeMap<IpAddr, Vec<(String, Mac)>>,
    by_mac: BTreeMap<Mac, Vec<usize>>,
    by_ip: BTreeMap<IpAddr, Vec<usize>>,
    evidence: Vec<(Mac, End, SourceSpan)>,
}
impl EdgeEvidence {
    fn new(switches: &BTreeMap<String, Summary>, cabled: &BTreeSet<End>) -> Self {
        let mut index = Self::default();
        if switches.values().all(|s| s.behind.is_empty()) {
            return index;
        }
        for (x, xs) in switches {
            for (_, ip, m, _) in &xs.arp {
                index.arp.entry(*ip).or_default().push((x.clone(), *m));
            }
            let mut add = |mac: Mac, ip: Option<IpAddr>, port: String, span: &SourceSpan| {
                let end = End(x.clone(), port);
                if cabled.contains(&end) {
                    return;
                }
                let i = index.evidence.len();
                index.by_mac.entry(mac).or_default().push(i);
                if let Some(ip) = ip {
                    index.by_ip.entry(ip).or_default().push(i);
                }
                index.evidence.push((mac, end, span.clone()));
            };
            for sg in xs.sightings.iter().filter(|sg| sg.edge) {
                add(sg.mac, sg.address, xs.port(&sg.port), &sg.span);
            }
            for ((_, mac), (port, span)) in &xs.macs {
                if matches!(xs.ports.get(port),Some(Some(pv)) if pv.edge) {
                    add(*mac, None, port.clone(), span);
                }
            }
        }
        index
    }

    fn rows(
        &self,
        near: &str,
        macs: &BTreeSet<Mac>,
        addresses: &BTreeSet<IpAddr>,
    ) -> Vec<(Mac, End, SourceSpan)> {
        let ids: BTreeSet<_> = macs
            .iter()
            .filter_map(|m| self.by_mac.get(m))
            .chain(addresses.iter().filter_map(|ip| self.by_ip.get(ip)))
            .flatten()
            .copied()
            .collect();
        ids.into_iter()
            .map(|i| &self.evidence[i])
            .filter(|(_, end, _)| end.0 != near)
            .cloned()
            .collect()
    }
}

/// The links of the description rule: a port whose description names one
/// Fabric port, with no stated cable id or with a stated cable id that is a
/// cross connect id of the Fabric port, links to it. A description that
/// names more than one Fabric port, a Fabric port that more than one port
/// names, and a stated cable id that is no cross connect id give a note
/// and no link. A port or a Fabric port of an operator binding takes no
/// link of this rule.
fn described(
    switches: &BTreeMap<String, Summary>,
    operator: &[(End, End, Vec<SourceSpan>)],
    notes: &mut BTreeMap<String, Vec<String>>,
) -> (Vec<LinkSpans>, BTreeSet<End>) {
    let taken: BTreeSet<&End> = operator.iter().flat_map(|(a, b, _)| [a, b]).collect();
    let fabric: Vec<(End, &FabricPortName)> = switches
        .iter()
        .flat_map(|(d, s)| {
            s.fabric_ports
                .iter()
                .map(move |f| (End(d.clone(), f.port.clone()), f))
        })
        .collect();
    if fabric.is_empty() {
        return (Vec::new(), BTreeSet::new());
    }
    // The Fabric ports by their name in lower case, for a name of word
    // characters, which `names_fabric_port` matches by a word of the
    // description. Match the other names together, including overlaps.
    let word = |c: char| c.is_ascii_alphanumeric() || c == '-';
    let mut by_word: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_scan: Vec<usize> = Vec::new();
    for (i, (_, f)) in fabric.iter().enumerate() {
        if f.name.is_empty() {
            continue;
        }
        if f.name.chars().all(word) {
            by_word
                .entry(f.name.to_ascii_lowercase())
                .or_default()
                .push(i);
        } else {
            by_scan.push(i);
        }
    }
    let patterns = (!by_scan.is_empty()).then(|| {
        aho_corasick::AhoCorasick::new(by_scan.iter().map(|&i| fabric[i].1.name.to_lowercase()))
    });
    let mut candidates = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut named: BTreeMap<End, Vec<(End, SourceSpan)>> = BTreeMap::new();
    for (d, s) in switches {
        for (member, (text, span)) in &s.descriptions {
            // The description of a member port is a description of its
            // port channel.
            let p = match s.channel.get(member) {
                Some(c) if !s.entries.contains_key(member) => c,
                _ => member,
            };
            if !s.entries.contains_key(p) {
                continue;
            }
            let mut found: Vec<usize> = text
                .split(|c: char| !word(c))
                .filter_map(|run| by_word.get(&run.to_ascii_lowercase()))
                .flatten()
                .copied()
                .collect();
            match &patterns {
                Some(Ok(index)) => {
                    let folded = text.to_lowercase();
                    let bytes = folded.as_bytes();
                    // Only ASCII letters, digits and hyphens block a boundary.
                    for m in index.find_overlapping_iter(bytes) {
                        if (m.start() == 0 || !word(char::from(bytes[m.start() - 1])))
                            && bytes.get(m.end()).is_none_or(|&b| !word(char::from(b)))
                        {
                            found.push(by_scan[m.pattern().as_usize()]);
                        }
                    }
                }
                // A pattern set over the size limit must still give the same links.
                Some(Err(_)) => found.extend(
                    by_scan
                        .iter()
                        .copied()
                        .filter(|&i| names_fabric_port(text, &fabric[i].1.name)),
                ),
                None => {}
            }
            found.sort_unstable();
            found.dedup();
            let hits: Vec<&(End, &FabricPortName)> = found.iter().map(|i| &fabric[*i]).collect();
            // An ambiguous description still rules out a direct cable.
            if hits.iter().any(|(fp, _)| !taken.contains(fp)) {
                candidates.insert(End(d.clone(), p.clone()));
            }
            let [(fp, f)] = hits.as_slice() else {
                if hits.len() > 1 {
                    let names: Vec<&str> = hits.iter().map(|(_, f)| f.name.as_str()).collect();
                    add_note(
                        notes,
                        d,
                        format!(
                            "{p}: the description names the Fabric ports {}, no link",
                            names.join(", ")
                        ),
                    );
                }
                continue;
            };
            let stated = cable_ids(text);
            if !stated.is_empty() && !stated.iter().any(|id| f.cross_connects.contains(id)) {
                add_note(
                    notes,
                    d,
                    format!(
                        "{p}: the description names the Fabric port {} with the cable id {}, which is no cross connect of the port, no link",
                        f.name,
                        stated.join(", ")
                    ),
                );
                continue;
            }
            let list = named.entry(fp.clone()).or_default();
            if seen.insert((fp, d, p)) {
                list.push((End(d.clone(), p.clone()), span.clone()));
            }
        }
    }
    let mut out = Vec::new();
    let names: BTreeMap<_, _> = fabric.iter().map(|(fp, f)| (fp, &f.name)).collect();
    for (fp, ports) in named {
        if taken.contains(&fp) {
            continue;
        }
        let name = names[&fp];
        let [(here, span)] = ports.as_slice() else {
            let list: Vec<String> = ports
                .iter()
                .map(|(e, _)| format!("{} {}", e.0, e.1))
                .collect();
            add_note(
                notes,
                &fp.0,
                format!(
                    "{}: the descriptions of {} name the Fabric port {name}, no link",
                    fp.1,
                    list.join(", ")
                ),
            );
            continue;
        };
        if taken.contains(here) {
            continue;
        }
        let mut spans = vec![span.clone()];
        if let Some(sp) = switches[&fp.0].port_spans.get(&fp.1) {
            spans.push(sp.clone());
        }
        out.push((fp, here.clone(), spans));
    }
    (out, candidates)
}

/// Removes each link with an end in `bound`, the ends of the bound links,
/// or in `candidates`, the ports whose description names a Fabric port,
/// with a note for each such end.
fn cut_links(
    links: &mut Vec<LinkSpans>,
    bound: &BTreeSet<End>,
    candidates: &BTreeSet<End>,
    notes: &mut BTreeMap<String, Vec<String>>,
) {
    let cut = |e: &End| bound.contains(e) || candidates.contains(e);
    links.retain(|(a, b, _)| {
        let hit = cut(a) || cut(b);
        if hit {
            for e in [a, b].into_iter().filter(|e| cut(e)) {
                let End(d, p) = e;
                let text = if bound.contains(e) {
                    format!("{p}: a binding replaces the link of the neighbour records")
                } else {
                    format!(
                        "{p}: the description names a Fabric port, no link of the neighbour records"
                    )
                };
                notes.entry(d.clone()).or_default().push(text);
            }
        }
        !hit
    });
}

/// The VLANs of a port: the tags and the native VLAN of a switch port, of
/// the port channel of a member port, or the VLANs of the sub-interfaces of
/// a routed port.
fn end_vlans(switches: &BTreeMap<String, Summary>, e: &End) -> BTreeSet<u16> {
    let Some(s) = switches.get(&e.0) else {
        return BTreeSet::new();
    };
    let port = s
        .ports
        .get(&e.1)
        .or_else(|| s.channel.get(&e.1).and_then(|c| s.ports.get(c)));
    match port {
        Some(Some(pv)) => pv.tagged.iter().copied().chain(pv.native).collect(),
        Some(None) => BTreeSet::new(),
        None => {
            s.l3.get(&e.1)
                .map(|a| a.keys().flatten().copied().collect())
                .unwrap_or_default()
        }
    }
}

/// The root of `x` in the device sets of `parent`.
fn root<'a>(parent: &'a BTreeMap<String, String>, mut x: &'a str) -> &'a str {
    while let Some(p) = parent.get(x) {
        x = p;
    }
    x
}

fn unite(parent: &mut BTreeMap<String, String>, a: &str, b: &str) {
    let (ra, rb) = (root(parent, a).to_string(), root(parent, b).to_string());
    if ra != rb {
        let (low, high) = if ra < rb { (ra, rb) } else { (rb, ra) };
        parent.insert(high, low);
    }
}

/// The note of each VLAN whose bound ports of the Fabric ports are on 2 or
/// more sites. A site is a set of devices that the links and the circuits
/// of the VLAN join. A link joins its 2 devices for each VLAN that both
/// ends have. A tagged circuit joins the devices of its 2 bound ports for
/// its tag when both ends have the same tag and both bound ports have the
/// VLAN. A port-based circuit joins them for each VLAN of both bound ports.
/// The note goes to each device of a Fabric port of the VLAN.
fn stretch_notes(
    switches: &BTreeMap<String, Summary>,
    links: &[LinkSpans],
    vpc_links: &[(End, Vec<End>, VpcProof)],
    bound_port: &BTreeMap<&End, &End>,
    doubled: &BTreeSet<End>,
    notes: &mut BTreeMap<String, Vec<String>>,
) {
    let mut at: BTreeMap<u16, Vec<(&str, &End)>> = BTreeMap::new();
    for (d, s) in switches {
        for f in &s.fabric_ports {
            let Some(e) = bound_port.get(&End(d.clone(), f.port.clone())) else {
                continue;
            };
            for v in end_vlans(switches, e) {
                at.entry(v).or_default().push((d.as_str(), *e));
            }
        }
    }
    at.retain(|_, ports| ports.len() > 1);
    if at.is_empty() {
        return;
    }
    let mut sets: BTreeMap<u16, BTreeMap<String, String>> = BTreeMap::new();
    let mut joins = |a: &End, b: &End, only: Option<u16>| {
        let va = end_vlans(switches, a);
        let vb = end_vlans(switches, b);
        for v in va.intersection(&vb) {
            if only.is_some_and(|o| o != *v) || !at.contains_key(v) {
                continue;
            }
            unite(sets.entry(*v).or_default(), &a.0, &b.0);
        }
    };
    for (a, b, _) in links {
        if !doubled.contains(a) && !doubled.contains(b) {
            joins(a, b, None);
        }
    }
    for (a, ends, _) in vpc_links {
        for b in ends {
            if !doubled.contains(a) && !doubled.contains(b) {
                joins(a, b, None);
            }
        }
    }
    for (d, s) in switches {
        for t in &s.transits {
            let [Some(ea), Some(eb)] =
                [&t.a.0, &t.b.0].map(|p| bound_port.get(&End(d.clone(), p.clone())).copied())
            else {
                continue;
            };
            match (t.a.1, t.b.1) {
                (Some(x), Some(y)) if x == y => joins(ea, eb, Some(x)),
                (None, None) => joins(ea, eb, None),
                _ => {}
            }
        }
    }
    for (v, ports) in &at {
        let parent = sets.remove(v).unwrap_or_default();
        let mut groups: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for (_, e) in ports {
            groups
                .entry(root(&parent, &e.0))
                .or_default()
                .insert(format!("{} {}", e.0, e.1));
        }
        if groups.len() < 2 {
            continue;
        }
        let mut sites: Vec<String> = groups
            .into_values()
            .map(|g| format!("[{}]", g.into_iter().collect::<Vec<_>>().join(", ")))
            .collect();
        sites.sort();
        let last = sites.pop().unwrap_or_default();
        let text = format!(
            "VLAN {v}: no circuit or link joins the sites {} and {last}",
            sites.join(", ")
        );
        for (d, _) in ports {
            add_note(notes, d, text.clone());
        }
    }
}

fn add_note(notes: &mut BTreeMap<String, Vec<String>>, device: &str, text: String) {
    let list = notes.entry(device.to_string()).or_default();
    if !list.contains(&text) {
        list.push(text);
    }
}

/// Records the MAC and the addresses of the far end `to` of the port `p` of
/// `d` in `out` when `to` is a routed port whose MAC no other port of the
/// estate has. An address whose MAC is not the MAC of the port gives a note.
fn far_routed(
    switches: &BTreeMap<String, Summary>,
    out: &mut Joined,
    d: &str,
    p: &str,
    to: &End,
    port_of_mac: &dyn Fn(Mac) -> Option<(String, String)>,
) {
    let far = &switches[&to.0];
    let Some(vlans) = far.l3.get(&to.1) else {
        return;
    };
    let Some(m) = far.port_macs.get(&to.1) else {
        return;
    };
    if far.ports.contains_key(&to.1)
        || port_of_mac(*m).as_ref() != Some(&(to.0.clone(), to.1.clone()))
    {
        return;
    }
    let mut addrs = VlanAddrs::new();
    for (tag, list) in vlans {
        match address_mac(far, &to.1, *tag) {
            Ok(_) => {
                addrs.insert(*tag, list.clone());
            }
            Err(why) => add_note(
                &mut out.notes,
                d,
                format!("{p}: {} {why}, no host entry", to.0),
            ),
        }
    }
    let ext = out.devices.entry(d.to_string()).or_default();
    ext.far_macs.insert(p.to_string(), *m);
    ext.far_addresses.insert(p.to_string(), addrs);
}

/// The 2 ends of a link in order, so that each link has one key.
fn ordered(a: End, b: End) -> (End, End) {
    if a <= b { (a, b) } else { (b, a) }
}

/// The links of the ports of the devices that the join links by address,
/// by 2 rules. `cable-from-arp-port`: an ARP row of another device gives
/// the MAC of an address of such a port, and the MAC table rows lead, across
/// the links of the neighbour records and the bound links, to the switch
/// port of the MAC. An
/// ARP row of a routed sub-interface gives no link.
/// `bgp-peer-from-address`: the address that such a port names as its BGP
/// neighbour or its gateway is in a subnet of an untagged address of the
/// port and is the address of a port of another device, and neither port
/// ends a link of the neighbour records or a vPC link. An
/// address is evidence only when exactly one port of one device has it, in
/// the same VRF when both sides state one, and a shared address is no
/// evidence; each other case gives no link and a note.
/// `far_of` holds the far end of each end of a link of the neighbour
/// records and of a bound link, and of each member end of a vPC link.
/// `bound` holds each end of a bound link. `vpc_ends` holds each end of a
/// vPC link.
fn address_links(
    devices: &BTreeMap<String, Summary>,
    far_of: &BTreeMap<End, End>,
    bound: &BTreeSet<End>,
    vpc_ends: &BTreeSet<End>,
    notes: &mut BTreeMap<String, Vec<String>>,
) -> Vec<(End, End, Vec<SourceSpan>)> {
    if !devices.values().any(|s| s.by_address) {
        return Vec::new();
    }
    let mut holders: Holders = BTreeMap::new();
    let mut shared: BTreeSet<IpAddr> = BTreeSet::new();
    for (d, s) in devices {
        for a in &s.port_addresses {
            holders.entry(a.address).or_default().push((d.as_str(), a));
        }
        shared.extend(s.shared_addresses.iter().copied());
    }
    let mut found: BTreeMap<(End, End), Vec<SourceSpan>> = BTreeMap::new();

    // cable-from-arp-port
    for (d, s) in devices.iter().filter(|(_, s)| !s.by_address) {
        for (vlan, ip, m, span) in &s.arp {
            let Some(vlan) = vlan else { continue };
            if !routed_ports(s, Some(*vlan), *ip).is_empty() {
                continue;
            }
            let of_address_device = holders
                .get(ip)
                .is_some_and(|v| v.iter().any(|(o, _)| devices[*o].by_address));
            if !of_address_device && !shared.contains(ip) {
                continue;
            }
            let vrf = s.vlan_vrfs.get(vlan).map(String::as_str);
            let (o, a) = match holder(&holders, &shared, *ip, vrf, d) {
                Ok(Some((o, a))) if devices[o].by_address => (o, a),
                Ok(_) => continue,
                Err(why) => {
                    add_note(notes, d, format!("ARP row {ip} {why}, no link"));
                    continue;
                }
            };
            // The MAC table rows from the device of the ARP row to the port
            // of the MAC.
            let mut dev = d.clone();
            let mut spans = vec![span.clone()];
            let mut seen = BTreeSet::new();
            let mut port = None;
            while seen.insert(dev.clone()) {
                let Some((p, row)) = devices[&dev].macs.get(&(*vlan, *m)) else {
                    break;
                };
                spans.push(row.clone());
                match far_of.get(&End(dev.clone(), p.clone())) {
                    Some(far) if devices[&far.0].ports.contains_key(&far.1) => {
                        dev = far.0.clone();
                    }
                    _ => {
                        port = Some(End(dev.clone(), p.clone()));
                        break;
                    }
                }
            }
            let carries = |e: &End| match devices[&e.0].ports.get(&e.1) {
                Some(Some(pv)) => pv.native == Some(*vlan) || pv.tagged.contains(vlan),
                _ => false,
            };
            let Some(here) = port.filter(carries) else {
                add_note(
                    notes,
                    d,
                    format!(
                        "ARP row {ip}: no switch port of VLAN {vlan} in the MAC table, no link"
                    ),
                );
                continue;
            };
            if vpc_ends.contains(&here) {
                add_note(
                    notes,
                    d,
                    format!(
                        "ARP row {ip}: the MAC table leads to {} {}, which ends a vPC link, no link",
                        here.0, here.1
                    ),
                );
                continue;
            }
            spans.extend(a.spans.iter().cloned());
            found
                .entry(ordered(here, End(o.to_string(), a.port.clone())))
                .or_default()
                .extend(spans);
        }
    }

    // bgp-peer-from-address
    for (d, s) in devices.iter().filter(|(_, s)| s.by_address) {
        for p in &s.address_peers {
            match holder(&holders, &shared, p.address, p.vrf.as_deref(), d) {
                Ok(None) => {}
                Ok(Some((o, a))) => match a.vlan {
                    Some(v) => add_note(
                        notes,
                        d,
                        format!("{}: {} on VLAN {v} of {o}, no link", p.port, p.address),
                    ),
                    None => {
                        let near = End(d.clone(), p.port.clone());
                        let far = End(o.to_string(), a.port.clone());
                        let on_link =
                            s.l3.get(&p.port)
                                .and_then(|v| v.get(&None))
                                .is_some_and(|list| {
                                    list.iter().any(|(x, len)| in_subnet(*x, *len, p.address))
                                });
                        // With untagged addresses on the far port, an
                        // untagged address of the near port is in one of
                        // their subnets.
                        let near_addrs: Vec<IpAddr> =
                            s.l3.get(&p.port)
                                .and_then(|v| v.get(&None))
                                .into_iter()
                                .flatten()
                                .map(|(x, _)| *x)
                                .collect();
                        let far_ok = devices[o]
                            .l3
                            .get(&a.port)
                            .and_then(|v| v.get(&None))
                            .is_none_or(|list| {
                                list.iter().any(|(x, len)| {
                                    near_addrs.iter().any(|n| in_subnet(*x, *len, *n))
                                })
                            });
                        let linked = |e: &End| {
                            if vpc_ends.contains(e) {
                                Some("a vPC link")
                            } else if far_of.contains_key(e) && !bound.contains(e) {
                                Some("a link of the neighbour records")
                            } else {
                                None
                            }
                        };
                        if !on_link {
                            add_note(
                                notes,
                                d,
                                format!(
                                    "{}: {} is in no subnet of the port, no link",
                                    p.port, p.address
                                ),
                            );
                        } else if !far_ok {
                            add_note(
                                notes,
                                d,
                                format!(
                                    "{}: no address of the port is in a subnet of {o} {}, no link",
                                    p.port, a.port
                                ),
                            );
                        } else if let Some(what) = linked(&near) {
                            add_note(
                                notes,
                                d,
                                format!(
                                    "{}: the port has {what}, no link to {}",
                                    p.port, p.address
                                ),
                            );
                        } else if let Some(what) = linked(&far) {
                            add_note(
                                notes,
                                d,
                                format!(
                                    "{}: {} is on {o} {}, which has {what}, no link",
                                    p.port, p.address, a.port
                                ),
                            );
                        } else {
                            let mut spans = p.spans.clone();
                            spans.extend(a.spans.iter().cloned());
                            found.entry(ordered(near, far)).or_default().extend(spans);
                        }
                    }
                },
                Err(why) => add_note(
                    notes,
                    d,
                    format!("{}: {} {why}, no link", p.port, p.address),
                ),
            }
        }
    }
    found
        .into_iter()
        .map(|((a, b), spans)| (a, b, spans))
        .collect()
}

/// The rule `subnet-and-arp`: the untagged addresses of the ports that can
/// end a link and that no other rule links or names, by subnet. When a
/// subnet holds exactly 2 such ports of 2 devices and no other port, an ARP
/// row of one device for the address of the other port with the MAC of
/// that port gives a link, unless an ARP row with no VLAN of one of the 2
/// devices holds a third address of the subnet. Each other port of a
/// subnet that a port of
/// another device shares gets a note. A link-local address and a host
/// prefix give no subnet.
fn subnet_links(
    devices: &BTreeMap<String, Summary>,
    unavailable: &BTreeSet<End>,
    notes: &mut BTreeMap<String, Vec<String>>,
) -> Vec<(End, End, Vec<SourceSpan>)> {
    // The ports of each subnet, each with its address.
    let mut subnets: BTreeMap<Prefix, BTreeMap<End, IpAddr>> = BTreeMap::new();
    // The number of ports of each subnet, also the linked and named ones.
    let mut all: BTreeMap<Prefix, BTreeSet<End>> = BTreeMap::new();
    for (d, s) in devices {
        for (port, vlans) in &s.l3 {
            if !s.entries.contains_key(port) {
                continue;
            }
            let Some(list) = vlans.get(&None) else {
                continue;
            };
            for (a, len) in list {
                let link_local = match a {
                    IpAddr::V4(v) => v.is_link_local(),
                    IpAddr::V6(v) => v.is_unicast_link_local(),
                };
                let host = *len == if a.is_ipv4() { 32 } else { 128 };
                if link_local || host {
                    continue;
                }
                let net = Prefix::new(*a, *len);
                let end = End(d.clone(), port.clone());
                all.entry(net).or_default().insert(end.clone());
                if !unavailable.contains(&end) {
                    subnets.entry(net).or_default().insert(end, *a);
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    for (net, ends) in &subnets {
        let members = &all[net];
        let devs: BTreeSet<&str> = members.iter().map(|End(d, _)| d.as_str()).collect();
        if devs.len() < 2 {
            continue;
        }
        let list: Vec<(&End, &IpAddr)> = ends.iter().collect();
        if let [(x, ax), (y, ay)] = list.as_slice()
            && members.len() == 2
            && x.0 != y.0
        {
            // An ARP row of `from` for the address and the MAC of `to`.
            let arp = |from: &End, to: &End, addr: IpAddr| -> Option<SourceSpan> {
                let mac = devices[&to.0].port_macs.get(&to.1)?;
                devices[&from.0]
                    .arp
                    .iter()
                    .find(|(vlan, ip, m, _)| vlan.is_none() && *ip == addr && m == mac)
                    .map(|(_, _, _, span)| span.clone())
            };
            let spans: Vec<SourceSpan> = [arp(x, y, **ay), arp(y, x, **ax)]
                .into_iter()
                .flatten()
                .collect();
            let other = [x, y].into_iter().find_map(|e| {
                devices[&e.0]
                    .arp
                    .iter()
                    .find(|(vlan, ip, ..)| {
                        vlan.is_none() && net.contains(*ip) && ip != *ax && ip != *ay
                    })
                    .map(|(_, ip, ..)| (e, *ip))
            });
            if let Some((e, ip)) = other {
                for f in [x, y] {
                    add_note(
                        notes,
                        &f.0,
                        format!(
                            "{}: subnet {net} has the address {ip} in an ARP row of {}, no link",
                            f.1, e.0
                        ),
                    );
                }
            } else if spans.is_empty() {
                for (e, f) in [(x, y), (y, x)] {
                    add_note(
                        notes,
                        &e.0,
                        format!(
                            "{}: subnet {net} shared with {} {}, no ARP row of the other port, no link",
                            e.1, f.0, f.1
                        ),
                    );
                }
            } else {
                out.entry(((*x).clone(), (*y).clone()))
                    .or_insert_with(Vec::new)
                    .extend(spans);
            }
            continue;
        }
        for (e, _) in &list {
            add_note(
                notes,
                &e.0,
                format!(
                    "{}: subnet {net} shared with {} other ports, no link",
                    e.1,
                    members.len() - 1
                ),
            );
        }
    }
    out.into_iter()
        .map(|((a, b), spans)| (a, b, spans))
        .collect()
}

/// Keep the first matching fact of each kind, as in the collected order.
/// Dynamic peers can appear before their configured counterpart.
#[derive(Default)]
struct PeerMatches {
    configured: Option<usize>,
    dynamic: Option<usize>,
    observed: bool,
}

type PeerIndex<'a> = BTreeMap<(&'a str, &'a str, IpAddr), PeerMatches>;

/// The BGP peer facts of each device with one, each configured neighbour
/// with a peer address with its far end. Two neighbours pair on the exact
/// transport addresses: the far device holds the peer address of the near
/// neighbour in a VRF, and in that VRF it has a neighbour whose peer
/// address is the source address of the near neighbour and whose source
/// address is the peer address of the near neighbour, or one listen range
/// that holds the source address. The VRF names of the 2 devices are not compared,
/// and the AS numbers are not part of the pairing.
pub fn bgp_pairs(devices: &BTreeMap<String, Summary>) -> BTreeMap<String, Vec<BgpPeerFact>> {
    let mut owners: BTreeMap<IpAddr, Vec<(&str, &str)>> = BTreeMap::new();
    let mut peers = PeerIndex::new();
    for (d, s) in devices {
        for (i, f) in s.bgp_peers.iter().enumerate() {
            let BgpPeer::Address(a) = f.peer else {
                continue;
            };
            let entry = peers.entry((d, &f.vrf, a)).or_default();
            match f.source {
                PeerSource::Configured => {
                    entry.configured.get_or_insert(i);
                }
                PeerSource::Dynamic(_) => {
                    entry.dynamic.get_or_insert(i);
                }
                PeerSource::Observed => entry.observed = true,
                PeerSource::ListenRange => {}
            }
        }
        for (vrf, addrs) in &s.local_addresses {
            for a in addrs {
                owners.entry(*a).or_default().push((d, vrf));
            }
        }
    }
    let mut out = BTreeMap::new();
    for (d, s) in devices {
        if s.bgp_peers.is_empty() {
            continue;
        }
        let facts = s
            .bgp_peers
            .iter()
            .map(|f| {
                let mut f = f.clone();
                f.far = match (&f.source, &f.peer) {
                    (PeerSource::Configured | PeerSource::Dynamic(_), BgpPeer::Address(a)) => {
                        Some(far_end(devices, &owners, &peers, d, &f, *a))
                    }
                    _ => None,
                };
                f
            })
            .collect();
        out.insert(d.clone(), facts);
    }
    out
}

/// The far end of the configured neighbour `f` of the device `near` with
/// the peer address `peer`.
fn far_end(
    devices: &BTreeMap<String, Summary>,
    owners: &BTreeMap<IpAddr, Vec<(&str, &str)>>,
    peers: &PeerIndex<'_>,
    near: &str,
    f: &BgpPeerFact,
    peer: IpAddr,
) -> BgpFar {
    let at: &[(&str, &str)] = owners.get(&peer).map_or(&[], Vec::as_slice);
    let (b, vrf) = match at {
        [] => return BgpFar::Outside,
        [(b, v)] if *b != near => (*b, *v),
        more => {
            return BgpFar::Ambiguous(
                more.iter()
                    .map(|(d, v)| ((*d).to_string(), (*v).to_string()))
                    .collect(),
            );
        }
    };
    let side = |side| BgpFar::Device {
        device: b.to_string(),
        vrf: vrf.to_string(),
        side,
    };
    let src = match &f.source_address {
        AddressValue::Known(a) => *a,
        AddressValue::Unknown(r) => return side(FarSide::Unresolved(r.clone())),
    };
    let far = &devices[b];
    let in_vrf = || {
        far.bgp_peers
            .iter()
            .enumerate()
            .filter(|(_, g)| g.vrf == vrf)
    };
    let exact = peers.get(&(b, vrf, src));
    if let Some(i) = exact.and_then(|m| m.configured.or(m.dynamic)) {
        let g = &far.bgp_peers[i];
        return side(match (&g.source, &g.source_address) {
            (PeerSource::Configured, AddressValue::Known(x)) if *x != peer => {
                FarSide::SourceMismatch(i)
            }
            (PeerSource::Configured, AddressValue::Unknown(r)) => FarSide::Unresolved(format!(
                "source address of the neighbour {src} of {b} not known: {r}"
            )),
            _ => FarSide::Paired(i),
        });
    }
    let ranges: Vec<usize> = in_vrf()
        .filter(|(_, g)| {
            g.source == PeerSource::ListenRange
                && matches!(&g.peer, BgpPeer::Range(p) if p.contains(src))
        })
        .map(|(i, _)| i)
        .collect();
    match ranges.as_slice() {
        [] => {}
        [i] => return side(FarSide::Paired(*i)),
        _ => {
            return side(FarSide::Unresolved(format!(
                "source address {src} in more than one listen range of {b}"
            )));
        }
    }
    if exact.is_some_and(|m| m.observed) {
        return side(FarSide::Unresolved(format!(
            "{b} has a session with {src}, no neighbour or listen range for it"
        )));
    }
    let read = far.bgp_read && !in_vrf().any(|(_, g)| matches!(g.peer, BgpPeer::Interface(_)));
    if !read {
        return side(FarSide::Absent { read });
    }
    // The other configured neighbours of the near device in the VRF whose
    // peer is an address of the far device in its VRF.
    let near_sum = &devices[near];
    let mine = near_sum.local_addresses.get(&f.vrf);
    let theirs = far.local_addresses.get(vrf);
    let others: Vec<&BgpPeerFact> = near_sum
        .bgp_peers
        .iter()
        .filter(|h| {
            h.source == PeerSource::Configured
                && h.vrf == f.vrf
                && h.peer != f.peer
                && matches!(&h.peer, BgpPeer::Address(p) if theirs.is_some_and(|t| t.contains(p)))
        })
        .collect();
    let mut unsure = None;
    for (i, g) in in_vrf() {
        let BgpPeer::Address(x) = g.peer else {
            continue;
        };
        if g.source != PeerSource::Configured || x == src || !mine.is_some_and(|m| m.contains(&x)) {
            continue;
        }
        // A neighbour of the far device for the source address of another
        // session of the near device belongs to that session.
        if others
            .iter()
            .any(|h| h.source_address == AddressValue::Known(x))
        {
            continue;
        }
        if let Some(h) = others
            .iter()
            .find(|h| matches!(h.source_address, AddressValue::Unknown(_)))
        {
            unsure.get_or_insert_with(|| {
                format!(
                    "neighbour {x} of {b} can pair with neighbour {} of {near}, source address not known",
                    h.peer
                )
            });
            continue;
        }
        return side(FarSide::OtherAddress(i));
    }
    match unsure {
        Some(r) => side(FarSide::Unresolved(r)),
        None => side(FarSide::Absent { read: true }),
    }
}

/// The places of the endpoints. From an ARP row of an SVI, the MAC table
/// rows lead across the links of switch ports to an edge access port. One
/// endpoint is one MAC on one port, with the addresses of all ARP rows that
/// lead there. A MAC of a collected device, a MAC with an address of a
/// device that the join links by address and a MAC with an address that is
/// a next hop are not an endpoint.
/// A link with the spans of its evidence.
type LinkSpans = (End, End, Vec<SourceSpan>);

/// The far end of each circuit end of a bound port: the device, the port
/// and the tag, `None` for a port-based circuit. The value is `None` for an
/// end of 2 circuits with different far ends.
pub(crate) type TransitMap =
    BTreeMap<(String, String, Option<u16>), Option<(String, String, Option<u16>)>>;

/// The place of an endpoint: the switch, the port and the VLAN.
type Place = (String, String, u16);

/// A VLAN of a switch, or the tag of a routed sub-interface of a router.
type VlanNode = (String, u16);

/// The root of the component of `n` in the forest `parent`.
fn vlan_root(parent: &BTreeMap<VlanNode, VlanNode>, n: VlanNode) -> VlanNode {
    let mut n = n;
    while let Some(p) = parent.get(&n) {
        n = p.clone();
    }
    n
}

/// Joins the components of `a` and `b` in `parent`, under the smaller root.
fn join_vlans(parent: &mut BTreeMap<VlanNode, VlanNode>, a: VlanNode, b: VlanNode) {
    let (ra, rb) = (vlan_root(parent, a), vlan_root(parent, b));
    match ra.cmp(&rb) {
        std::cmp::Ordering::Less => {
            parent.insert(rb, ra);
        }
        std::cmp::Ordering::Greater => {
            parent.insert(ra, rb);
        }
        std::cmp::Ordering::Equal => {}
    }
}

/// The far ends of each switch port with a link. A port that ends a vPC
/// link toward the 2 switches of a pair has 2 far ends.
type L2Far = BTreeMap<(String, String), Vec<(String, String)>>;

/// The walk of the MAC table rows of the MAC `m` from the device `dev` in
/// the VLAN `vlan` to an edge access port, across the links and the bound
/// circuits: the device, the port and the VLAN of the place. A port with 2
/// far ends gives a place only when both far ends give the same place.
fn walk(
    (switches, far, transit): (&BTreeMap<String, Summary>, &L2Far, &TransitMap),
    m: Mac,
    mut dev: String,
    mut vlan: u16,
    seen: &mut BTreeSet<String>,
    spans: &mut Vec<SourceSpan>,
) -> Option<(String, String, u16)> {
    while seen.insert(dev.clone()) {
        let here = &switches[&dev];
        let (port, row) = here.macs.get(&(vlan, m))?;
        spans.push(row.clone());
        let pv = here.ports.get(port)?.as_ref()?;
        let tagged = pv.tagged.contains(&vlan);
        let untagged = pv.native == Some(vlan);
        let Some(ends) = far.get(&(dev.clone(), port.clone())) else {
            // A port bound to a circuit leads on to the far bound port. A
            // tagged circuit takes only a frame with its tag, and a
            // port-based circuit keeps the tag of the frame.
            let t = |v: Option<u16>| transit.get(&(dev.clone(), port.clone(), v));
            let hop = if tagged {
                match t(Some(vlan)) {
                    Some(None) => return None,
                    Some(Some(x @ (_, _, Some(_)))) => Some((Some(vlan), x)),
                    _ => match t(None) {
                        Some(None) => return None,
                        Some(Some(x @ (_, _, None))) => Some((None, x)),
                        _ => None,
                    },
                }
            } else if untagged {
                match t(None) {
                    Some(None) => return None,
                    Some(Some(x @ (_, _, None))) => Some((None, x)),
                    _ => None,
                }
            } else {
                None
            };
            // The far end of a circuit leads back to this end, else the
            // frame has no place.
            let next = match hop {
                Some((from, (d2, q, far_tag))) => {
                    let back = (dev.clone(), port.clone(), from);
                    if transit.get(&(d2.clone(), q.clone(), *far_tag)) != Some(&Some(back)) {
                        return None;
                    }
                    let tag = match from {
                        Some(_) => *far_tag,
                        None => tagged.then_some(vlan),
                    };
                    Some((d2, q, tag))
                }
                None => None,
            };
            if let Some((d2, q, tag)) = next {
                let qv = switches.get(d2)?.ports.get(q)?.as_ref()?;
                vlan = match tag {
                    Some(v) if qv.tagged.contains(&v) => v,
                    None => qv.native?,
                    _ => return None,
                };
                dev = d2.clone();
                continue;
            }
            return (pv.edge && untagged).then(|| (dev.clone(), port.clone(), vlan));
        };
        // The tag of the frame on the link gives the VLAN on the far switch.
        let next: Vec<(String, u16)> = ends
            .iter()
            .filter_map(|(d2, q)| {
                let qv = switches[d2].ports.get(q)?.as_ref()?;
                let v = if tagged && qv.tagged.contains(&vlan) {
                    vlan
                } else if untagged {
                    qv.native?
                } else {
                    return None;
                };
                Some((d2.clone(), v))
            })
            .collect();
        match next.as_slice() {
            [(d2, v)] => {
                dev = d2.clone();
                vlan = *v;
            }
            [] => return None,
            several => {
                let mut found = Vec::new();
                for (d2, v) in several {
                    let mut s2 = seen.clone();
                    let mut sp = Vec::new();
                    found.push((
                        walk(
                            (switches, far, transit),
                            m,
                            d2.clone(),
                            *v,
                            &mut s2,
                            &mut sp,
                        ),
                        sp,
                    ));
                }
                let (first, sp) = found.first()?.clone();
                let first = first?;
                if found.iter().all(|(x, _)| x.as_ref() == Some(&first)) {
                    spans.extend(sp);
                    return Some(first);
                }
                return None;
            }
        }
    }
    None
}

/// The VLAN facts of the SVI of the VLAN `v` of the switch `s`, or of the
/// routed sub-interface of the tag `v` of the router `s` in `routed`.
fn vlan_facts<'a>(
    switches: &'a BTreeMap<String, Summary>,
    routed: &'a BTreeMap<(String, u16), VlanInfo>,
    s: &str,
    v: u16,
) -> Option<&'a VlanInfo> {
    switches
        .get(s)?
        .vlans
        .get(&v)
        .or_else(|| routed.get(&(s.to_string(), v)))
}

/// The active HSRP and VRRP groups of a routed interface.
#[derive(Clone, Debug, PartialEq)]
pub struct FhrpFacts {
    /// The virtual MAC, the gateway of the hosts of the interface.
    pub gateway: HostMac,
    /// Each virtual address with its virtual MAC.
    pub addresses: Vec<(IpAddr, HostMac)>,
}

/// The FHRP facts of the routed interface `name` from its active groups,
/// each with its virtual MAC, its virtual address and its spans. `Err`
/// holds the reason when no group is active or the active groups have 2 or
/// more virtual MACs.
pub fn fhrp_facts(
    name: &str,
    active: &[(Mac, IpAddr, Vec<SourceSpan>)],
) -> Result<FhrpFacts, String> {
    let macs: BTreeSet<Mac> = active.iter().map(|(m, _, _)| *m).collect();
    match (macs.len(), active.first()) {
        (1, Some((mac, _, spans))) => Ok(FhrpFacts {
            gateway: HostMac {
                mac: *mac,
                spans: spans.clone(),
            },
            addresses: active
                .iter()
                .map(|(m, ip, spans)| {
                    (
                        *ip,
                        HostMac {
                            mac: *m,
                            spans: spans.clone(),
                        },
                    )
                })
                .collect(),
        }),
        (0, _) | (_, None) => Err(format!("{name}: no active FHRP group")),
        (n, _) => Err(format!(
            "{name}: the active FHRP groups have {n} virtual MACs"
        )),
    }
}

/// The MAC of the routed sub-interface `name` from its collected row and
/// from its configured MAC line, each with its span. `configured` holds
/// `None` as the MAC of a line whose MAC is not read. `Err` holds the
/// reason when neither gives a MAC, when the line is not read or when the 2
/// differ.
pub fn sub_interface_mac(
    name: &str,
    collected: Option<(Mac, SourceSpan)>,
    configured: Option<(Option<Mac>, SourceSpan)>,
) -> Result<HostMac, String> {
    let configured = match configured {
        Some((None, _)) => {
            return Err(format!("{name}: the configured MAC is not read"));
        }
        Some((Some(m), span)) => Some((m, span)),
        None => None,
    };
    match (collected, configured) {
        (None, None) => Err(format!("{name}: no collected MAC")),
        (Some((a, _)), Some((b, _))) if a != b => Err(format!(
            "{name}: the configured MAC {b:?} is not the collected MAC {a:?}"
        )),
        (Some((mac, s1)), Some((_, s2))) => Ok(HostMac {
            mac,
            spans: vec![s1, s2],
        }),
        (Some((mac, span)), None) | (None, Some((mac, span))) => Ok(HostMac {
            mac,
            spans: vec![span],
        }),
    }
}

/// The MAC of the addresses of the tag `tag` of the routed port `port` of
/// `sum`: the MAC of the port for `None`, and for a tag the MAC of its
/// sub-interface when that MAC is the MAC of the port. `Err` holds the
/// reason that the addresses have no MAC.
pub(crate) fn address_mac(sum: &Summary, port: &str, tag: Option<u16>) -> Result<HostMac, String> {
    let Some(mac) = sum.port_macs.get(port).copied() else {
        return Err(format!("{port}: no MAC of the port"));
    };
    let Some(t) = tag else {
        return Ok(HostMac {
            mac,
            spans: sum.port_spans.get(port).cloned().into_iter().collect(),
        });
    };
    match sum.sub_macs.get(&(port.to_string(), t)) {
        None => Err(format!("{port} VLAN {t}: no MAC of the sub-interface")),
        Some(Err(why)) => Err(why.clone()),
        Some(Ok(h)) if h.mac == mac => Ok(h.clone()),
        Some(Ok(h)) => Err(format!(
            "{port} VLAN {t}: the MAC {:?} of the sub-interface is not the MAC {mac:?} of the port",
            h.mac
        )),
    }
}

/// True when `ip` is in the subnet of the address `a` with the prefix
/// length `len`, and `len` is shorter than a host prefix.
fn in_subnet(a: IpAddr, len: u8, ip: IpAddr) -> bool {
    len < if a.is_ipv4() { 32 } else { 128 } && Prefix::new(a, len).contains(ip)
}

/// The routed ports of `sum` with an address of the VLAN `vlan`, `None` for
/// the untagged interface, whose subnet holds `ip`.
fn routed_ports(sum: &Summary, vlan: Option<u16>, ip: IpAddr) -> Vec<&String> {
    sum.l3
        .iter()
        .filter(|(p, _)| !sum.ports.contains_key(*p))
        .filter(|(_, vlans)| {
            vlans
                .get(&vlan)
                .is_some_and(|list| list.iter().any(|(a, len)| in_subnet(*a, *len, ip)))
        })
        .map(|(p, _)| p)
        .collect()
}

/// The far switch of each peer of the routed port `port` of the device
/// `dev`, with the VLAN of the frames of the tag `tag` on the far switch
/// port. `None` when a far end is no switch port with known VLANs or does
/// not carry the tag.
fn far_vlans(
    switches: &BTreeMap<String, Summary>,
    out: &Joined,
    dev: &str,
    port: &str,
    tag: Option<u16>,
) -> Option<Vec<(String, u16)>> {
    out.devices
        .get(dev)
        .and_then(|x| x.peers.get(port))
        .into_iter()
        .flatten()
        .map(|p| {
            let pv = switches.get(&p.far.0)?.ports.get(&p.far.1)?.as_ref()?;
            let v = match tag {
                Some(t) => pv.tagged.contains(&t).then_some(t)?,
                None => pv.native?,
            };
            Some((p.far.0.clone(), v))
        })
        .collect()
}

/// The VLAN facts of the addresses of the tag `tag` of the routed port
/// `port` of `sum`: the addresses with their MAC of [`address_mac`] and
/// the virtual addresses of its active FHRP groups as hosts, their subnets,
/// and the gateway: the virtual MAC with an FHRP group, else the MAC of the
/// addresses. `Err` holds the reason when the addresses have no MAC.
fn routed_vlan(sum: &Summary, port: &str, tag: Option<u16>) -> Result<VlanInfo, String> {
    let own = address_mac(sum, port, tag)?;
    let list = sum
        .l3
        .get(port)
        .and_then(|x| x.get(&tag))
        .ok_or_else(|| format!("{port}: no address of the tag"))?;
    let mut hosts = TriePrefixTable::new();
    for (a, _) in list {
        hosts.insert(Prefix::host(*a), own.clone());
    }
    // With an FHRP group, the gateway is the virtual MAC of the active
    // router, and a device that is not the proven active router gives none.
    let gateway = match sum.fhrp.get(&(port.to_string(), tag)) {
        None => Some(own),
        Some(Ok(f)) => {
            for (ip, h) in &f.addresses {
                hosts.insert(Prefix::host(*ip), h.clone());
            }
            Some(f.gateway.clone())
        }
        Some(Err(_)) => None,
    };
    Ok(VlanInfo {
        hosts,
        local: list
            .iter()
            .filter(|(a, len)| *len < if a.is_ipv4() { 32 } else { 128 })
            .map(|(a, len)| Prefix::new(*a, *len))
            .collect(),
        gateway,
    })
}

/// A node of the layer 2 graph: a device with a VLAN, or with `None` the
/// device itself, which joins each VLAN of the device.
type L2Node = (String, Option<u16>);

/// The nodes of the far ends of the routed port `port` of the device `dev`
/// for the tag `tag`: the VLAN of a far switch port, and no node for a far
/// routed port. `None` when the port has no link, or when a far end is a
/// switch port with no known VLANs, a switch port that does not carry the
/// tag, or neither a switch port nor a routed port.
fn far_nodes(
    switches: &BTreeMap<String, Summary>,
    out: &Joined,
    dev: &str,
    port: &str,
    tag: Option<u16>,
) -> Option<Vec<L2Node>> {
    let peers = out
        .devices
        .get(dev)?
        .peers
        .get(port)
        .filter(|p| !p.is_empty())?;
    let mut nodes = Vec::new();
    for p in peers {
        let sum = switches.get(&p.far.0)?;
        match sum.ports.get(&p.far.1) {
            Some(Some(pv)) => {
                let v = match tag {
                    Some(t) => pv.tagged.contains(&t).then_some(t)?,
                    None => pv.native?,
                };
                nodes.push((p.far.0.clone(), Some(v)));
            }
            Some(None) => return None,
            None if sum.routed.contains(&p.far.1) => {}
            None => return None,
        }
    }
    Some(nodes)
}

/// The VLANs of the device `sum`: of its SVIs, its switch ports and its MAC
/// table rows.
fn device_vlans(sum: &Summary) -> BTreeSet<u16> {
    let mut out: BTreeSet<u16> = sum.vlans.keys().copied().collect();
    for pv in sum.ports.values().flatten() {
        out.extend(pv.native);
        out.extend(pv.tagged.iter().copied());
    }
    out.extend(sum.macs.keys().map(|(v, _)| *v));
    out
}

/// The VLANs of the switch port `pv` that frames of the tag `tag` take:
/// the tag, or each VLAN of the port with no tag. `None` when the port does
/// not carry the tag.
fn port_vlans(pv: &PortVlans, tag: Option<u16>) -> Option<Vec<u16>> {
    match tag {
        Some(t) => (pv.tagged.contains(&t) || pv.native == Some(t)).then(|| vec![t]),
        None => Some(
            pv.native
                .into_iter()
                .chain(pv.tagged.iter().copied())
                .collect(),
        ),
    }
}

/// The edges of the layer 2 graph across the port `(d, p)` of `switches`
/// and the far port `(d2, q)` for the tag `tag` and the far tag `tag2`. A
/// port with VLANs that are not known joins both devices.
fn l2_edges(
    switches: &BTreeMap<String, Summary>,
    (d, p): (&String, &String),
    (d2, q): (&String, &String),
    tags: Option<(u16, u16)>,
    edges: &mut Vec<(L2Node, L2Node)>,
) {
    let pv = switches
        .get(d)
        .and_then(|x| x.ports.get(p))
        .and_then(Option::as_ref);
    let qv = switches
        .get(d2)
        .and_then(|x| x.ports.get(q))
        .and_then(Option::as_ref);
    let (Some(pv), Some(qv)) = (pv, qv) else {
        edges.push(((d.clone(), None), (d2.clone(), None)));
        return;
    };
    match tags {
        Some((t, t2)) => edges.push(((d.clone(), Some(t)), (d2.clone(), Some(t2)))),
        None => {
            if let (Some(n), Some(n2)) = (pv.native, qv.native) {
                edges.push(((d.clone(), Some(n)), (d2.clone(), Some(n2))));
            }
            for v in pv.tagged.intersection(&qv.tagged) {
                edges.push(((d.clone(), Some(*v)), (d2.clone(), Some(*v))));
            }
        }
    }
}

/// The reason of each VLAN of a switch in the layer 2 component of an
/// interface of `unknown`. The components join the VLANs across the links
/// `far`, the bound circuits `transit` and the tunnel segments `tunnelled`.
fn unknown_mac_vlans(
    switches: &BTreeMap<String, Summary>,
    out: &Joined,
    far: &L2Far,
    transit: &TransitMap,
    tunnelled: &BTreeMap<(String, u16), BTreeSet<(String, u16)>>,
    unknown: &[UnknownMac],
) -> BTreeMap<(String, u16), String> {
    let mut found: BTreeMap<(String, u16), String> = BTreeMap::new();
    if unknown.is_empty() {
        return found;
    }
    let mut edges: Vec<(L2Node, L2Node)> = Vec::new();
    for ((d, p), ends) in far {
        for (d2, q) in ends {
            l2_edges(switches, (d, p), (d2, q), None, &mut edges);
        }
    }
    for ((d, p, tag), to) in transit {
        let Some((d2, q, tag2)) = to else {
            continue;
        };
        let tags = match (tag, tag2) {
            (Some(t), Some(t2)) => Some((*t, *t2)),
            (Some(t), None) => Some((*t, *t)),
            (None, _) => None,
        };
        l2_edges(switches, (d, p), (d2, q), tags, &mut edges);
    }
    for ((s, v), to) in tunnelled {
        for (s2, v2) in to {
            edges.push(((s.clone(), Some(*v)), (s2.clone(), Some(*v2))));
        }
    }
    // The device node of a device with an edge joins each VLAN of the device.
    let hubs: BTreeSet<String> = edges
        .iter()
        .flat_map(|(a, b)| [a, b])
        .filter(|(_, v)| v.is_none())
        .map(|(d, _)| d.clone())
        .collect();
    for d in &hubs {
        for v in switches.get(d).map(device_vlans).unwrap_or_default() {
            edges.push(((d.clone(), None), (d.clone(), Some(v))));
        }
    }
    let mut next: BTreeMap<L2Node, Vec<L2Node>> = BTreeMap::new();
    for (a, b) in edges {
        next.entry(a.clone()).or_default().push(b.clone());
        next.entry(b).or_default().push(a);
    }
    for u in unknown {
        let Some(sum) = switches.get(&u.device) else {
            continue;
        };
        // The nodes of the interface, else of the device.
        let at: Option<Vec<L2Node>> = match u.svi {
            Some(v) => Some(vec![(u.device.clone(), Some(v))]),
            None => u.port.as_ref().and_then(|p| match sum.ports.get(p) {
                Some(Some(pv)) => port_vlans(pv, u.tag).map(|vs| {
                    vs.into_iter()
                        .map(|v| (u.device.clone(), Some(v)))
                        .collect()
                }),
                Some(None) => None,
                None => far_nodes(switches, out, &u.device, p, u.tag),
            }),
        };
        let start: Vec<L2Node> = match at {
            Some(nodes) => nodes,
            None => {
                let mut nodes: Vec<L2Node> = device_vlans(sum)
                    .into_iter()
                    .map(|v| (u.device.clone(), Some(v)))
                    .collect();
                for (q, vlans) in sum.l3.iter().filter(|(q, _)| !sum.ports.contains_key(*q)) {
                    for tag in vlans.keys() {
                        for (d, v) in far_vlans(switches, out, &u.device, q, *tag)
                            .into_iter()
                            .flatten()
                        {
                            nodes.push((d, Some(v)));
                        }
                    }
                }
                nodes
            }
        };
        let mut seen: BTreeSet<L2Node> = BTreeSet::new();
        let mut todo = start;
        while let Some(n) = todo.pop() {
            if !seen.insert(n.clone()) {
                continue;
            }
            todo.extend(next.get(&n).into_iter().flatten().cloned());
        }
        for (d, v) in seen {
            if let Some(v) = v {
                found.entry((d, v)).or_insert_with(|| u.reason.clone());
            }
        }
    }
    found
}

pub(crate) type Tunnels = BTreeMap<VlanNode, BTreeSet<VlanNode>>;
fn tunnels(switches: &BTreeMap<String, Summary>) -> (Tunnels, Tunnels) {
    let mut replicated = Tunnels::new();
    // The VLANs of the switches that a tunnel joins into one segment: the
    // same segment identifier on 2 tunnel ends that know each other.
    let mut tunnelled: BTreeMap<(String, u16), BTreeSet<(String, u16)>> = BTreeMap::new();
    // The VLANs of each segment identifier of each switch with a tunnel end.
    let by_segment: BTreeMap<&String, BTreeMap<u32, Vec<u16>>> = switches
        .iter()
        .filter_map(|(s, sum)| {
            let t = sum.tunnel.as_ref()?;
            let mut m: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
            for (v, id) in &t.segments {
                m.entry(*id).or_default().push(*v);
            }
            Some((s, m))
        })
        .collect();
    // The switches of each tunnel end address, and the switches that list
    // each address as a peer.
    let mut by_address: BTreeMap<IpAddr, Vec<&String>> = BTreeMap::new();
    let mut by_peer: BTreeMap<IpAddr, Vec<&String>> = BTreeMap::new();
    for (s, sum) in switches {
        let Some(t) = &sum.tunnel else { continue };
        if let Some(x) = t.address {
            by_address.entry(x).or_default().push(s);
        }
        for x in &t.peers {
            by_peer.entry(*x).or_default().push(s);
        }
    }
    for (s, a) in switches {
        let Some(ta) = &a.tunnel else { continue };
        let known: BTreeSet<&String> = ta
            .peers
            .iter()
            .filter_map(|x| by_address.get(x))
            .chain(ta.address.and_then(|x| by_peer.get(&x)))
            .flatten()
            .copied()
            .filter(|s2| *s2 != s)
            .collect();
        // A static flood destination can be absent from learned NVE
        // peers. Reuse the address and segment indexes without adding
        // unicast reachability to endpoint placement.
        for (v, (flood, _)) in &ta.flood {
            let peers = match flood {
                Flood::Peers(ps) | Flood::PartialPeers { up: ps, .. } => ps,
                _ => continue,
            };
            let Some(id) = ta.segments.get(v) else {
                continue;
            };
            for peer in peers.iter().filter(|p| !ta.peers.contains(*p)) {
                for &far in by_address.get(peer).into_iter().flatten() {
                    if s == far || known.contains(far) {
                        continue;
                    }
                    for &v2 in by_segment[far].get(id).into_iter().flatten() {
                        let a = (s.clone(), *v);
                        let b = (far.clone(), v2);
                        replicated.entry(a.clone()).or_default().insert(b.clone());
                        replicated.entry(b).or_default().insert(a);
                    }
                }
            }
        }
        for s2 in known {
            let Some(vlans_b) = by_segment.get(s2) else {
                continue;
            };
            for (v, id) in &ta.segments {
                for v2 in vlans_b.get(id).into_iter().flatten() {
                    tunnelled
                        .entry((s.clone(), *v))
                        .or_default()
                        .insert((s2.clone(), *v2));
                }
            }
        }
    }
    (tunnelled, replicated)
}

fn place(
    switches: &BTreeMap<String, Summary>,
    out: &mut Joined,
    far: &L2Far,
    transit: &TransitMap,
    tunnelled: &Tunnels,
    leave: &Leave,
) {
    // Each ARP row leads to a place, or to none.
    struct At {
        vlan: u16,
        addrs: Vec<(IpAddr, SourceSpan)>,
        spans: Vec<SourceSpan>,
        /// The switches with an SVI that lead here, with their VLAN.
        svis: BTreeSet<(String, u16)>,
    }
    let mut at: BTreeMap<(String, String, Mac), At> = BTreeMap::new();
    // The VLAN facts of the routed sub-interface of each router and tag
    // from which an ARP row leads across a link to a switch.
    let mut routed_vlans: BTreeMap<(String, u16), VlanInfo> = BTreeMap::new();
    // The links from each such sub-interface to the VLANs of its far
    // switches.
    let mut routed_edges: Vec<(VlanNode, VlanNode)> = Vec::new();
    let mut notes: Vec<(String, String)> = Vec::new();
    for (s, sum) in switches {
        for (v, ip, m, span) in &sum.arp {
            let Some(v) = v else { continue };
            // The switches and their VLANs where the walk starts: the device
            // of the row, or the far switches of the link of the routed port
            // of the sub-interface of the row.
            let routed = routed_ports(sum, Some(*v), *ip);
            let starts: Vec<(String, u16)> = match routed.as_slice() {
                [] => vec![(s.clone(), *v)],
                [q] => {
                    let tagged = sum
                        .l3
                        .iter()
                        .filter(|(p, x)| !sum.ports.contains_key(*p) && x.contains_key(&Some(*v)))
                        .count();
                    let switch_vlan = sum.vlans.contains_key(v)
                        || sum.macs.contains_key(&(*v, *m))
                        || sum
                            .ports
                            .values()
                            .flatten()
                            .any(|pv| pv.native == Some(*v) || pv.tagged.contains(v));
                    let why = if switch_vlan {
                        Some(format!(
                            "VLAN {v} is the tag of a routed sub-interface and a VLAN of the switch"
                        ))
                    } else if tagged > 1 {
                        Some(format!("VLAN {v} is the tag of {tagged} routed ports"))
                    } else {
                        None
                    };
                    if let Some(why) = why {
                        notes.push((s.clone(), format!("ARP row {ip}: {why}, no endpoint")));
                        continue;
                    }
                    let list = match far_vlans(switches, out, s, q, Some(*v)) {
                        Some(list) if !list.is_empty() => list,
                        Some(_) => {
                            notes.push((
                                s.clone(),
                                format!("ARP row {ip}: {q} has no link, no endpoint"),
                            ));
                            continue;
                        }
                        None => {
                            notes.push((
                                s.clone(),
                                format!(
                                    "ARP row {ip}: a far end of {q} is no switch port that carries VLAN {v}, no endpoint"
                                ),
                            ));
                            continue;
                        }
                    };
                    match routed_vlan(sum, q, Some(*v)) {
                        Ok(info) => {
                            routed_vlans.insert((s.clone(), *v), info);
                            for x in &list {
                                routed_edges.push(((s.clone(), *v), x.clone()));
                            }
                            list
                        }
                        Err(why) => {
                            notes.push((s.clone(), format!("ARP row {ip}: {why}, no endpoint")));
                            continue;
                        }
                    }
                }
                several => {
                    notes.push((
                        s.clone(),
                        format!(
                            "ARP row {ip}: {} routed ports of VLAN {v} have its subnet, no endpoint",
                            several.len()
                        ),
                    ));
                    continue;
                }
            };
            let mut found: Vec<(Option<Place>, Vec<SourceSpan>)> = Vec::new();
            for (d0, v0) in starts {
                let mut sp = Vec::new();
                let place = walk(
                    (switches, far, transit),
                    *m,
                    d0,
                    v0,
                    &mut BTreeSet::new(),
                    &mut sp,
                );
                found.push((place, sp));
            }
            let places: BTreeSet<&Option<Place>> = found.iter().map(|(x, _)| x).collect();
            if places.len() > 1 {
                notes.push((
                    s.clone(),
                    format!(
                        "ARP row {ip}: the far switches of VLAN {v} lead to different places, no endpoint"
                    ),
                ));
                continue;
            }
            let Some((Some(first), spans)) = found.into_iter().next() else {
                continue;
            };
            let (dev, port, vlan) = first;
            let e = at.entry((dev, port, *m)).or_insert_with(|| At {
                vlan,
                addrs: Vec::new(),
                spans: spans.clone(),
                svis: BTreeSet::new(),
            });
            if !e.addrs.iter().any(|(x, _)| x == ip) {
                e.addrs.push((*ip, span.clone()));
            }
            e.svis.insert((s.clone(), *v));
        }
    }
    for (d, text) in notes {
        out.notes.entry(d).or_default().push(text);
    }
    let routed_vlans = &routed_vlans;
    let vlan_info = move |s: &str, v: u16| vlan_facts(switches, routed_vlans, s, v);
    // The addresses of the routed ports of the routers on each VLAN of a
    // switch whose port links to them, with the MACs of the routed port or
    // its sub-interface.
    // The layer 2 component of each VLAN of a switch: the VLANs that the
    // links between switch ports join, and the routed sub-interfaces of
    // `routed_edges`.
    let mut parent: BTreeMap<VlanNode, VlanNode> = BTreeMap::new();
    for (d, sum) in switches {
        for (port, pv) in &sum.ports {
            let Some(pv) = pv else { continue };
            let peers = out.devices.get(d).and_then(|x| x.peers.get(port));
            for p in peers.into_iter().flatten() {
                let Some(Some(qv)) = switches.get(&p.far.0).and_then(|x| x.ports.get(&p.far.1))
                else {
                    continue;
                };
                for v in pv.tagged.intersection(&qv.tagged) {
                    join_vlans(&mut parent, (d.clone(), *v), (p.far.0.clone(), *v));
                }
                if let (Some(a), Some(b)) = (pv.native, qv.native) {
                    join_vlans(&mut parent, (d.clone(), a), (p.far.0.clone(), b));
                }
            }
        }
    }
    for (a, b) in routed_edges {
        join_vlans(&mut parent, a, b);
    }
    let component = |n: VlanNode| vlan_root(&parent, n);
    let mut seen: BTreeMap<VlanNode, BTreeMap<IpAddr, Vec<HostMac>>> = BTreeMap::new();
    let mut fold_notes: Vec<(String, String)> = Vec::new();
    for (r, sum) in switches {
        for (q, vlans) in &sum.l3 {
            if sum.ports.contains_key(q) || !sum.port_macs.contains_key(q) {
                continue;
            }
            let peers = out.devices.get(r).and_then(|x| x.peers.get(q));
            for p in peers.into_iter().flatten() {
                let Some(Some(pv)) = switches.get(&p.far.0).and_then(|x| x.ports.get(&p.far.1))
                else {
                    continue;
                };
                for (tag, list) in vlans {
                    let v = match tag {
                        Some(t) if pv.tagged.contains(t) => *t,
                        Some(_) => continue,
                        None => match pv.native {
                            Some(n) => n,
                            None => continue,
                        },
                    };
                    let found = match address_mac(sum, q, *tag) {
                        Ok(h) => h,
                        Err(why) => {
                            fold_notes.push((
                                r.clone(),
                                format!("{why}, no host entry on {} VLAN {v}", p.far.0),
                            ));
                            continue;
                        }
                    };
                    let mut spans = p.provenance.clone();
                    if tag.is_some() {
                        spans.extend(found.spans);
                    }
                    let h = HostMac {
                        mac: found.mac,
                        spans,
                    };
                    let at = seen.entry(component((p.far.0.clone(), v))).or_default();
                    for (a, _) in list {
                        at.entry(*a).or_default().push(h.clone());
                    }
                }
            }
        }
    }
    // An address with more than one MAC has no entry.
    let mut folded: BTreeMap<(String, u16), Vec<(IpAddr, HostMac)>> = BTreeMap::new();
    for ((sw, v), by_ip) in seen {
        for (ip, list) in by_ip {
            let macs: BTreeSet<Mac> = list.iter().map(|h| h.mac).collect();
            if macs.len() > 1 {
                fold_notes.push((
                    sw.clone(),
                    format!(
                        "VLAN {v}: the routed ports of the address {ip} have {} MACs, no host entry",
                        macs.len()
                    ),
                ));
                continue;
            }
            if let Some(h) = list.into_iter().next() {
                folded.entry((sw.clone(), v)).or_default().push((ip, h));
            }
        }
    }
    for (d, text) in fold_notes {
        add_note(&mut out.notes, &d, text);
    }
    let unknown_at = unknown_mac_vlans(switches, out, far, transit, tunnelled, leave.macs_unknown);
    // The host table of each VLAN of a switch with an SVI: its own entries,
    // the addresses of the routed ports of the routers linked to it and the
    // addresses of the endpoints that its VLAN leads to.
    type Owners = BTreeMap<Prefix, BTreeMap<Mac, BTreeSet<SourceSpan>>>;
    let mut hosts: BTreeMap<(String, u16), Owners> = BTreeMap::new();
    let mut keep = Vec::new();
    for ((dev, port, m), a) in at {
        let id = format!("{dev}/vlan{}/{m:?}", a.vlan);
        let linked = out
            .devices
            .get(&dev)
            .and_then(|x| x.peers.get(&port))
            .is_some_and(|p| !p.is_empty());
        let why = if leave.device_macs.contains(&m) {
            Some("a MAC of a collected device".to_string())
        } else if leave.declared.contains(&m) {
            Some("a MAC that a device declares".to_string())
        } else if a.addrs.iter().any(|(ip, _)| leave.addresses.contains(ip)) {
            Some("an address of a device of the twin".to_string())
        } else if a.addrs.iter().any(|(ip, _)| leave.next_hops.contains(ip)) {
            Some("a next hop of a route".to_string())
        } else if linked {
            Some("a port with a link".to_string())
        } else {
            unknown_at
                .get(&(dev.clone(), a.vlan))
                .map(|u| format!("MAC of a collected device not known ({u})"))
        };
        if let Some(why) = why {
            out.notes
                .entry(dev.clone())
                .or_default()
                .push(format!("{id}: {why}, not an endpoint"));
            continue;
        }
        for (s, v) in &a.svis {
            let t = hosts.entry((s.clone(), *v)).or_insert_with(|| {
                let mut t = Owners::new();
                if let Some(info) = vlan_info(s, *v) {
                    for (p, h) in info.hosts.entries() {
                        t.entry(p)
                            .or_default()
                            .entry(h.mac)
                            .or_default()
                            .extend(h.spans.iter().cloned());
                    }
                }
                for (ip, h) in folded
                    .get(&component((s.clone(), *v)))
                    .into_iter()
                    .flatten()
                {
                    let p = Prefix::host(*ip);
                    t.entry(p)
                        .or_default()
                        .entry(h.mac)
                        .or_default()
                        .extend(h.spans.iter().cloned());
                }
                t
            });
            for (ip, span) in &a.addrs {
                let spans = t
                    .entry(Prefix::host(*ip))
                    .or_default()
                    .entry(m)
                    .or_default();
                spans.insert(span.clone());
                spans.extend(a.spans.iter().cloned());
            }
        }
        keep.push((id, dev, port, m, a));
    }
    // The merged host table of each set of switches with an SVI.
    type Tables = (
        Arc<TriePrefixTable<HostMac>>,
        Arc<BTreeMap<Prefix, Vec<HostMac>>>,
    );
    let mut merged: BTreeMap<BTreeSet<(String, u16)>, Tables> = BTreeMap::new();
    for (id, dev, port, m, a) in keep {
        // The host table of the first switch with an SVI, with the
        // endpoints of all of them. The networks are those of the SVIs with
        // VLAN facts when all have the same, else none. The gateways are the
        // gateway MACs of those SVIs when each has one, else none.
        let Some((s, v)) = a.svis.iter().next().cloned() else {
            continue;
        };
        let facts: Vec<(&(String, u16), &VlanInfo)> = a
            .svis
            .iter()
            .filter_map(|x| Some((x, vlan_info(x.0.as_str(), x.1)?)))
            .collect();
        let nets = |x: &VlanInfo| x.local.iter().copied().collect::<BTreeSet<Prefix>>();
        let (local, gateway) = match facts.first() {
            None => (Vec::new(), Vec::new()),
            Some((_, first)) => {
                let list = || {
                    facts
                        .iter()
                        .map(|((s, v), _)| format!("{s} VLAN {v}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                if !facts.iter().all(|(_, x)| nets(x) == nets(first)) {
                    out.notes.entry(dev.clone()).or_default().push(format!(
                        "{id}: the SVIs {} differ in their networks, no networks and no gateway",
                        list()
                    ));
                    (Vec::new(), Vec::new())
                } else if let Some(((s, v), _)) = facts
                    .iter()
                    .find(|(_, x)| x.gateway.is_none())
                    .filter(|_| facts.iter().any(|(_, x)| x.gateway.is_some()))
                {
                    out.notes.entry(dev.clone()).or_default().push(format!(
                        "{id}: the SVI {s} VLAN {v} has no gateway MAC, no gateway"
                    ));
                    (first.local.clone(), Vec::new())
                } else {
                    let mut by_mac: BTreeMap<Mac, HostMac> = BTreeMap::new();
                    for g in facts.iter().filter_map(|(_, x)| x.gateway.as_ref()) {
                        by_mac.entry(g.mac).or_insert_with(|| g.clone());
                    }
                    (first.local.clone(), by_mac.into_values().collect())
                }
            }
        };
        let (table, conflicts) = match merged.get(&a.svis) {
            Some(t) => t.clone(),
            None => {
                let mut table = hosts.get(&(s.clone(), v)).cloned().unwrap_or_default();
                let joined = tunnelled.get(&(s, v));
                for (s2, v2) in a.svis.iter().skip(1).chain(joined.into_iter().flatten()) {
                    if let Some(t) = hosts.get(&(s2.clone(), *v2)) {
                        for (prefix, owners) in t {
                            let at = table.entry(*prefix).or_default();
                            for (mac, spans) in owners {
                                at.entry(*mac).or_default().extend(spans.iter().cloned());
                            }
                        }
                    }
                }
                let mut unique = TriePrefixTable::new();
                let mut conflicts = BTreeMap::new();
                for (prefix, owners) in table {
                    let mut entries: Vec<_> = owners
                        .into_iter()
                        .map(|(mac, spans)| HostMac {
                            mac,
                            spans: spans.into_iter().collect(),
                        })
                        .collect();
                    if entries.len() == 1 {
                        unique.insert(prefix, entries.pop().unwrap());
                    } else {
                        conflicts.insert(prefix, entries);
                    }
                }
                let t = (Arc::new(unique), Arc::new(conflicts));
                merged.insert(a.svis.clone(), t.clone());
                t
            }
        };
        out.devices.entry(dev).or_default().endpoints.push(Placed {
            id,
            port,
            mac: m,
            addrs: a.addrs,
            spans: a.spans,
            hosts: table,
            conflicts,
            local,
            gateway,
        });
    }
}
