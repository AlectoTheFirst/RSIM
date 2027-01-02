//! Lowering of a VyOS configuration and its collected state into function
//! instances.

use crate::source::SourceFile;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use rsim_core::{
    AddrCond, Attr, FieldValue, FunctionId, InterfaceId, Mac, Match, MatchFields, NeighbourTarget,
    NetFunction, ObjectId, PortCond, Prefix, Rewrite, RulePredicate, SourceSpan, ValueCond, VrfId,
    ZoneId,
};
use rsim_engine::EdgeInterface;
use rsim_functions::{
    AclMatch, ConnState, DestinationNat, DeviceDelivery, Egress, EgressMode, ExitMark, Fib,
    FirewallPolicy, Ingress, Layer3HandOff, Link, LinkEnd, LinkFacts, LocalInput, LocalOutput,
    Meta, NatAction, Neighbour, NextHopResolution, PolicyRoute, QosNotEvaluated, Route, RouteKind,
    RouteLookup, RouteNextHop, Rule as FRule, RuleAction, SessionCommit, SessionLookup, SourceNat,
    StateAction, StateActions, Tag, VendorProfile, VrfSelection, WireguardDecap,
    WireguardDecapInterface, WireguardEncap, WireguardPeer, WireguardSettings, ZoneLookup,
    ZoneRole, ZoneScope,
};

use rsim_routing::{Candidate, Platform, install_with_profile};

use crate::ospf::routes::OspfRoutes;

use crate::collected::{Collected, ROUTES_NOT_READ, RouteProtocol, Typed};
use crate::resolve::{Origin, Path, Resolver, Target, through_default};
use crate::route_tables::{TABLE_NOT_COLLECTED, route_kind, unread_fib};
use crate::vyos::config::{Action, Config, Family, Interface, Kind, Lines, RuleMatch, Side};

/// The default VRF. It is the only VRF with a route table, so the packets
/// of an interface in another VRF are unknown at the route lookup.
pub(crate) const VRF: &str = "default";

/// The interface of `addrs` whose connected network holds `gw`.
fn interface_of(addrs: &Addrs, gw: IpAddr) -> Option<String> {
    addrs
        .iter()
        .find(|(_, v)| {
            v.iter()
                .any(|(a, len, _)| *len < max_len(*a) && Prefix::new(*a, *len).contains(gw))
        })
        .map(|(i, _)| i.clone())
}

/// The routing defaults of VyOS: FRR with its traditional profile.
pub(crate) const PLATFORM: Platform = Platform::FrrTraditional;

/// The words of `Interface::dynamic` of an address that the device gets at
/// run time from the access network.
const ACCESS_WORDS: &[&str] = &["pppoe", "dhcp", "dhcpv6", "ipv6-autoconf", "dhcpv6-pd"];

/// The guard class of a collected route of the protocol word `word`. The
/// connected, local and static routes are compared. Each other route is not
/// computed.
fn guard_route(word: &str) -> rsim_guard::CollectedRoute {
    let class = match word {
        "connected" | "local" | "static" => rsim_guard::Class::Compared,
        "kernel" => rsim_guard::Class::NotComputed("kernel route".into()),
        "table" => rsim_guard::Class::NotComputed("route of another table".into()),
        other => rsim_guard::Class::NotComputed(format!("{other} not computed")),
    };
    rsim_guard::CollectedRoute {
        protocol: word.to_string(),
        class,
        distance: None,
    }
}

/// The zone of an interface that is in no firewall zone.
pub const NO_ZONE: &str = "(no zone)";

/// The function instances, the edge interfaces, the endpoints, the
/// attachment records and the notes of one device.
#[derive(Default)]
pub struct Lowered {
    pub functions: Vec<Arc<dyn NetFunction>>,
    pub edges: Vec<EdgeInterface>,
    pub endpoints: Vec<rsim_engine::Endpoint>,
    pub attachments: Vec<rsim_engine::AttachmentRecord>,
    /// The parts that lowering could not change into a definite function,
    /// with the reason.
    pub notes: Vec<String>,
    pub validation: Vec<crate::estate::Validation>,
    /// The RIB guard rows of each VRF with collected route rows.
    pub guard: Vec<rsim_guard::Row>,
    /// The reason of each VRF of a route lookup whose table the RIB guard
    /// does not compare, by VRF.
    pub unguarded: BTreeMap<String, String>,
    /// The tables of each VRF with a guard, in the base pass of a scenario.
    pub base: Vec<(String, crate::scenario::BaseVrf)>,
    /// The computed route table of each VRF with a guard with no BGP
    /// candidate and with the OSPFv3 candidates, for the IGP view of the
    /// BGP calculation.
    pub igp: Vec<(String, crate::guard::IgpRoutes)>,
    /// The address of the tunnel end that is the next hop of the EVPN IP
    /// prefix routes of the device. `None` with no tunnel end that the
    /// lowering makes exact.
    pub evpn_next_hop: Option<std::net::IpAddr>,
    /// Whether the tables of the lowering in a base pass stay the tables of
    /// a scenario pass.
    pub steady: crate::scenario::Steady,
}

struct L<'a> {
    dev: &'a str,
    file: SourceFile<'a>,
    profile: &'a VendorProfile,
    cfg: &'a Config,
    pass: &'a crate::scenario::Pass,
    /// The BGP routes of each VRF from the BGP calculation.
    bgp: &'a BTreeMap<String, crate::bgp_build::VrfBgp>,
    /// The reason and the span of each gate of the collected rows that
    /// gives `Unknown` for each packet that enters the device.
    gates: Vec<(String, SourceSpan)>,
    /// The interface and the span of each gate of an interface
    /// ([`Collected::interface_gates`]).
    iface_gates: Vec<(String, SourceSpan)>,
    /// IPv4 sources for which the RIB cannot confirm the return interface.
    source_gaps: BTreeMap<String, Vec<Prefix>>,
    out: Lowered,
}

impl L<'_> {
    fn default_rules(&self) -> rsim_routing::DefaultRules {
        use rsim_routing::ThroughDefault;
        let rule = |v6| {
            self.cfg
                .invalid_nht_for(VRF, v6)
                .is_none()
                .then(|| self.cfg.nht_via_default(VRF, v6))
        };
        let ipv4 = rule(false);
        let ipv6 = rule(true);
        let convert = |v: Option<bool>| v.map_or(ThroughDefault::NotKnown, ThroughDefault::from);
        rsim_routing::DefaultRules {
            static_ipv4: convert(ipv4),
            static_ipv6: convert(ipv6),
            other: if ipv4 == ipv6 {
                convert(ipv4)
            } else {
                ThroughDefault::ByFamily { ipv4, ipv6 }
            },
        }
    }

    fn id(&self, f: &str) -> FunctionId {
        FunctionId::new(format!("{}/{f}", self.dev))
    }
    fn span(&self, l: Lines) -> SourceSpan {
        self.file.span(l.first.max(1), l.last.max(l.first).max(1))
    }
    /// A function at `f` that gives `Unknown` for each packet when the
    /// interface has an unhandled stanza. At an ingress, the unhandled
    /// stanzas of the device and an input QoS policy apply too.
    fn unhandled_sink(&self, i: &Interface, f: &str, addrs: &Addrs) -> Option<AclMatch> {
        let mut items: Vec<(String, String, Lines)> = i
            .unhandled
            .iter()
            .map(|(p, x)| (i.name.clone(), p.clone(), *x))
            .collect();
        if f.starts_with("in/") {
            items.extend(
                self.cfg
                    .device_unhandled
                    .iter()
                    .filter(|(_, lines)| {
                        self.cfg.invalid_nht.iter().all(|(vrf, _, _, loc)| {
                            loc != lines || vrf == i.vrf.as_deref().unwrap_or(VRF)
                        })
                    })
                    .map(|(p, x)| (self.dev.to_string(), p.clone(), *x)),
            );
            if let Some(p) = self.cfg.frr_profile.as_deref()
                && !super::profile::FRR_PROFILES.contains(&p)
            {
                items.push((
                    self.dev.to_string(),
                    format!("system/frr/profile {p}"),
                    self.cfg.frr_lines,
                ));
            }
            items.extend(
                self.cfg
                    .qos
                    .iter()
                    .filter(|q| q.direction != "egress")
                    .map(|q| {
                        let p = format!("qos interface {} {}", q.interface, q.direction);
                        (self.dev.to_string(), p, q.lines)
                    }),
            );
        }
        let gates: &[(String, SourceSpan)] = if f.starts_with("in/") {
            &self.gates
        } else {
            &[]
        };
        let iface_gates: Vec<&(String, SourceSpan)> = self
            .iface_gates
            .iter()
            .filter(|(g, _)| crate::collected::gates_interface(g, &i.name))
            .collect();
        if items.is_empty() && gates.is_empty() && iface_gates.is_empty() {
            return None;
        }
        let mut spans = Vec::new();
        let mut rules = Vec::new();
        for (name, path, x) in &items {
            let span = self.span(*x);
            let rname = format!("{name}: {path} not lowered");
            if let Some((_, ipv6, _, _)) = self
                .cfg
                .invalid_nht
                .iter()
                .find(|(_, _, _, lines)| lines == x)
            {
                rules.push(unhandled_in(
                    if *ipv6 { Family::V6 } else { Family::V4 },
                    rname,
                    span.clone(),
                ));
            } else {
                let Some(scope) = self.gate_scope(path, i, addrs) else {
                    continue;
                };
                if path == "vpn/ipsec" && self.cfg.service_interfaces.contains_key(path) {
                    let udp = MatchFields {
                        protocol: ValueCond::one(17),
                        dst_port: PortCond::In(super::profile::IPSEC_UDP_PORTS.to_vec()),
                        ..MatchFields::any()
                    };
                    rules.push(FRule::unhandled_within(
                        rname.clone(),
                        RulePredicate::exact(udp),
                        span.clone(),
                    ));
                }
                rules.push(FRule::unhandled_within(
                    rname,
                    RulePredicate::exact(scope),
                    span.clone(),
                ));
            }
            spans.push(span);
        }
        spans.extend(gates.iter().map(|(_, sp)| sp.clone()));
        spans.extend(iface_gates.iter().map(|(_, sp)| sp.clone()));
        rules.extend(
            gates
                .iter()
                .map(|(why, sp)| FRule::unhandled(format!("{}: {why}", self.dev), sp.clone())),
        );
        rules.extend(iface_gates.iter().map(|(g, sp)| {
            FRule::unhandled(
                format!("{g}: {}", crate::collected::LINKS_NOT_READ),
                sp.clone(),
            )
        }));
        if rules.is_empty() {
            return None;
        }
        Some(AclMatch {
            meta: self.meta(f, spans),
            acl: ObjectId::new(format!("{}:{f}", self.dev)),
            rules,
            default: RuleAction::Permit,
            next: self.id(f),
            skips_local: false,
        })
    }

    /// The upper bound on the traffic an unsupported stanza can affect.
    /// No match here means the feature is on another attachment.
    fn gate_scope(&self, path: &str, interface: &Interface, addrs: &Addrs) -> Option<Match> {
        if self
            .cfg
            .service_interfaces
            .get(path)
            .is_some_and(|names| !names.contains(&interface.name))
        {
            return None;
        }
        let mut m = MatchFields::any();
        match path {
            "service/broadcast-relay" => {
                m.protocol = ValueCond::one(17);
                let mut destinations = vec![Prefix::host(std::net::Ipv4Addr::BROADCAST.into())];
                for &(addr, len, _) in addrs.get(&interface.name).into_iter().flatten() {
                    if let IpAddr::V4(ip) = addr
                        && (1..=30).contains(&len)
                    {
                        let bcast = std::net::Ipv4Addr::from(u32::from(ip) | (u32::MAX >> len));
                        destinations.push(Prefix::host(bcast.into()));
                    }
                }
                m.dst_ip = AddrCond::In(destinations);
                if let Some(ports) = &self.cfg.broadcast_relay_ports
                    && !ports.is_empty()
                {
                    let ranges = ports
                        .iter()
                        .filter(|p| {
                            self.cfg
                                .relay_interfaces
                                .get(p)
                                .is_none_or(|names| names.contains(&interface.name))
                        })
                        .map(|p| (*p, *p))
                        .collect::<Vec<_>>();
                    if ranges.is_empty() {
                        return None;
                    }
                    m.dst_port = PortCond::In(ranges);
                }
            }
            "high-availability/virtual-server" => {
                if let Some(ports) = &self.cfg.server_ports {
                    m.dst_port = PortCond::In(ports.iter().map(|&port| (port, port)).collect());
                }
            }
            "interfaces/bonding" => {
                if let Some(nets) = &self.cfg.bond_networks {
                    m.dst_ip = AddrCond::In(nets.clone());
                }
            }
            "vrf/bind-to-all" => {
                let local = addrs
                    .values()
                    .flatten()
                    .map(|(ip, _, _)| Prefix::host(*ip))
                    .collect::<Vec<_>>();
                if !local.is_empty() {
                    m.dst_ip = AddrCond::In(local);
                }
            }
            "firewall/global-options/source-validation" if self.cfg.strict_validation => {
                m.src_ip = if interface.vrf.as_deref().unwrap_or(VRF) == VRF
                    && let Some(gaps) = self.source_gaps.get(&interface.name)
                {
                    if gaps.is_empty() {
                        return None;
                    }
                    AddrCond::In(gaps.clone())
                } else {
                    AddrCond::prefixes(&["0.0.0.0/0"])
                };
            }
            "vpn/ipsec" if self.cfg.service_interfaces.contains_key(path) => {
                m.protocol = ValueCond::In(super::profile::IPSEC_PROTOCOLS.into());
            }
            "protocols/mpls" if self.cfg.service_interfaces.contains_key(path) => {
                m.mpls_tc = ValueCond::In((0..8).collect());
            }
            _ => {
                if let Some((_, range)) =
                    super::profile::RELAY_PORTS.iter().find(|(p, _)| *p == path)
                {
                    m.protocol = ValueCond::one(17);
                    m.dst_port = PortCond::In(vec![*range]);
                    if path == "service/mdns" {
                        let AddrCond::In(mut groups) =
                            AddrCond::prefixes(&["224.0.0.251/32", "ff02::fb/128"])
                        else {
                            unreachable!()
                        };
                        groups.extend(addrs.values().flatten().map(|(ip, _, _)| Prefix::host(*ip)));
                        m.dst_ip = AddrCond::In(groups);
                    }
                }
            }
        }
        Some(m.into())
    }

    /// The span of line 1 of the config, in the base config for a candidate
    /// config.
    fn first_line(&self) -> SourceSpan {
        self.file.first_line()
    }
    /// The meta of the function `f` with the spans `spans`, else with
    /// line 1 of the config when `spans` is empty.
    fn meta(&self, f: &str, spans: Vec<SourceSpan>) -> Meta {
        let mut m = Meta::new(self.id(f), self.dev, self.profile);
        m.provenance = crate::source::or_span(spans, || self.first_line());
        m
    }
    fn add(&mut self, mut f: impl NetFunction + 'static) {
        f.shrink_to_fit();
        self.out.functions.push(Arc::new(f));
    }
    fn note(&mut self, s: String) {
        self.out.notes.push(s);
    }
}

/// The addresses of each interface, each with its prefix length and the
/// span of its collected row.
type Addrs = BTreeMap<String, Vec<(IpAddr, u8, Option<SourceSpan>)>>;

/// Evaluate strict reverse-path eligibility on intervals of constant
/// longest match. A more specific route can override a connected subnet.
fn unverified_sources(fib: &Fib) -> BTreeMap<String, Vec<Prefix>> {
    let mut boundaries = BTreeSet::from([0u64, 1u64 << 32]);
    for prefix in fib.prefixes() {
        let IpAddr::V4(addr) = prefix.addr() else {
            continue;
        };
        let start = u64::from(u32::from(addr));
        boundaries.extend([start, start + (1u64 << (32 - prefix.len()))]);
    }
    let ip = |n: u64| IpAddr::V4(std::net::Ipv4Addr::from(n as u32));
    let mut offsets = BTreeMap::<String, u64>::new();
    let mut gaps = BTreeMap::<String, Vec<Prefix>>::new();
    for (&start, &end) in boundaries.iter().zip(boundaries.iter().skip(1)) {
        let Some((_, group)) = fib.lookup(ip(start)) else {
            continue;
        };
        let Some(first) = group.next_hops.first() else {
            continue;
        };
        if group.unknown.is_some()
            || group.discard
            || group.withdrawal.is_some()
            || group
                .next_hops
                .iter()
                .any(|hop| hop.interface != first.interface)
        {
            continue;
        }
        let iface = first.interface.as_str();
        let next = offsets.entry(iface.into()).or_default();
        if *next < start {
            gaps.entry(iface.into())
                .or_default()
                .extend(rsim_functions::nat::prefixes_of_range(
                    ip(*next),
                    ip(start - 1),
                ));
        }
        *next = end;
    }
    for (iface, start) in offsets {
        let list = gaps.entry(iface).or_default();
        if start < 1 << 32 {
            list.extend(rsim_functions::nat::prefixes_of_range(
                ip(start),
                ip(u32::MAX.into()),
            ));
        }
    }
    gaps
}

/// An interface address: the address and the prefix length.
fn iface_addr(s: &str) -> Option<(IpAddr, u8)> {
    let (a, l) = s.split_once('/')?;
    Some((a.parse().ok()?, l.parse().ok()?))
}

fn max_len(a: IpAddr) -> u8 {
    if a.is_ipv4() { 32 } else { 128 }
}

/// The addresses of each interface: the config, then the collected rows.
/// Disables each interface whose collected link is administratively down or
/// in an operational state outside `OPER_UP` of `vyos/profile.rs`, and each
/// interface over such an interface. Gives the names of the interfaces that
/// it disables.
pub fn disable_down_links(cfg: &mut Config, links: &[crate::collected::LinkRow]) -> Vec<String> {
    let down: BTreeSet<&str> = links
        .iter()
        .filter(|l| {
            l.admin_up == Some(false)
                || l.oper_state
                    .as_deref()
                    .is_some_and(|s| !super::profile::OPER_UP.contains(&s))
        })
        .map(|l| &*l.interface)
        .collect();
    let unavailable = |name: &str| {
        down.contains(name)
            || name
                .match_indices('.')
                .any(|(at, _)| down.contains(&name[..at]))
    };
    let mut out = Vec::new();
    for i in &mut cfg.interfaces {
        let under = i.source_interface.as_deref().is_some_and(unavailable);
        if !i.disabled && (unavailable(&i.name) || under) {
            i.disabled = true;
            out.push(i.name.clone());
        }
    }
    out
}

/// A disabled interface has no addresses.
fn addresses(cfg: &Config, col: &Collected) -> Addrs {
    let mut m: Addrs = BTreeMap::new();
    let disabled: BTreeSet<&str> = cfg
        .interfaces
        .iter()
        .filter(|i| i.disabled)
        .map(|i| i.name.as_str())
        .collect();
    for i in cfg.interfaces.iter().filter(|i| !i.disabled) {
        let v = m.entry(i.name.clone()).or_default();
        for a in &i.addresses {
            if let Some((ip, len)) = iface_addr(a) {
                v.push((ip, len, None));
            }
        }
    }
    for row in col
        .addresses
        .iter()
        .filter(|r| !disabled.contains(&*r.interface))
    {
        if let Some((ip, len)) = iface_addr(&row.prefix).filter(|(ip, _)| !ip.is_loopback()) {
            let v = m.entry(row.interface.to_string()).or_default();
            if !v.iter().any(|(a, _, _)| *a == ip) {
                v.push((ip, len, Some(row.span.clone())));
            }
        }
    }
    m
}

/// The addresses of the interfaces of the default VRF.
fn main_addresses(cfg: &Config, addrs: &Addrs) -> Addrs {
    addrs
        .iter()
        .filter(|(n, _)| {
            !cfg.interfaces
                .iter()
                .any(|i| i.name == **n && i.vrf.is_some())
        })
        .map(|(n, v)| (n.clone(), v.clone()))
        .collect()
}

/// The computed route table of the main VRF with no BGP candidate, for the
/// IGP view of the BGP calculation. It is empty when the main VRF has no
/// collected route rows.
pub fn igp_tables(
    device: &str,
    file: SourceFile<'_>,
    profile: &VendorProfile,
    cfg: &Config,
    col: &Collected,
) -> Vec<(String, crate::guard::IgpRoutes)> {
    igp_tables_in(
        device,
        file,
        profile,
        cfg,
        col,
        &crate::scenario::Pass::Snapshot,
    )
}

/// The BGP next-hop calculation needs the same evidence for an access
/// default as the final route installation.
pub(crate) fn igp_tables_in(
    device: &str,
    file: SourceFile<'_>,
    profile: &VendorProfile,
    cfg: &Config,
    col: &Collected,
    pass: &crate::scenario::Pass,
) -> Vec<(String, crate::guard::IgpRoutes)> {
    let bgp = BTreeMap::new();
    let mut l = L {
        dev: device,
        file,
        profile,
        cfg,
        pass,
        bgp: &bgp,
        gates: Vec::new(),
        iface_gates: Vec::new(),
        source_gaps: BTreeMap::new(),
        out: Lowered::default(),
    };
    let addrs = addresses(cfg, col);
    let main = main_addresses(cfg, &addrs);
    let locals = local_routes(&main, cfg, col);
    l.main_fib(col, &main, &locals);
    l.out.igp
}

/// The layer 2 peer of each physical interface: the ingress function of
/// the switch port on the other end of the link, the provenance of the
/// link, and the physical facts of the switch port.
pub type Layer2Links = BTreeMap<String, (FunctionId, Vec<SourceSpan>, Option<LinkEnd>)>;

/// The physical facts of an interface from the collected link speeds.
pub fn interface_facts(col: &Collected, iface: &str) -> Option<LinkEnd> {
    let r = col.read_speeds().iter().find(|r| *r.interface == *iface)?;
    Some(LinkEnd {
        endpoint: None,
        speed_mbps: r.mbps,
        full_duplex: r.duplex.as_deref().map(|d| d == "full"),
        media: None,
        spans: vec![r.span.clone()],
    })
}

/// The physical interface and the VLAN of an interface name such as
/// `eth0.10`.
pub fn physical(name: &str) -> (&str, Option<u16>) {
    match name.split_once('.') {
        Some((p, v)) => (p, v.parse().ok()),
        None => (name, None),
    }
}

/// The VLAN of an interface in the link join. An interface with no tag and
/// no subinterface name gives `Some(None)`, and an interface with one tag
/// of TPID 0x8100 gives its VLAN. A subinterface with no tag, and an
/// interface with another tag or with 2 tags, gives `None` and is not in
/// the link join.
fn join_vlan(cfg: &Config, name: &str) -> Option<Option<u16>> {
    match cfg.interfaces.iter().find(|i| i.name == name) {
        Some(i) => match i.tags.as_slice() {
            [] if physical(&i.name).0 == i.name => Some(None),
            [t] if t.tpid == rsim_core::bits::TPID_8021Q => Some(Some(t.vlan)),
            _ => None,
        },
        None => Some(physical(name).1),
    }
}

/// Lowers one VyOS device. `l2` gives the switch port of each physical
/// interface with a layer 2 link. `twin` holds the addresses of the devices
/// of the twin, and `twin_read` is false when an address row of a device of
/// the twin is not read.
#[allow(clippy::too_many_arguments)]
pub fn lower(
    device: &str,
    file: SourceFile<'_>,
    profile: &VendorProfile,
    cfg: &Config,
    col: &Collected,
    l2: &Layer2Links,
    twin: &BTreeSet<IpAddr>,
    twin_read: bool,
) -> Lowered {
    lower_in(
        device,
        file,
        profile,
        cfg,
        col,
        l2,
        twin,
        twin_read,
        &crate::scenario::Pass::Snapshot,
        &BTreeMap::new(),
        &[],
    )
}

/// [`lower`] with the pass of the estate and the BGP routes of each VRF.
#[allow(clippy::too_many_arguments)]
pub fn lower_in(
    device: &str,
    file: SourceFile<'_>,
    profile: &VendorProfile,
    cfg: &Config,
    col: &Collected,
    l2: &Layer2Links,
    twin: &BTreeSet<IpAddr>,
    twin_read: bool,
    pass: &crate::scenario::Pass,
    bgp: &BTreeMap<String, crate::bgp_build::VrfBgp>,
    added_neighbours: &[crate::links::AddedNeighbour],
) -> Lowered {
    let mut l = L {
        dev: device,
        file,
        profile,
        cfg,
        pass,
        bgp,
        gates: col.device_gates(),
        iface_gates: col.interface_gates(),
        source_gaps: BTreeMap::new(),
        out: Lowered::default(),
    };
    if let Some(Err(e)) = &col.lldp {
        l.note(format!("section lldp not read: {e}"));
    }
    let active: Vec<&Interface> = cfg
        .interfaces
        .iter()
        .filter(|i| !i.disabled && i.name != "lo")
        .collect();
    // Only an ingress supplies the device and interface to the VRF,
    // zone and session lookups. A disconnected router has no such path.
    if active.is_empty() {
        return l.out;
    }
    let addrs = addresses(cfg, col);
    let main_addrs = main_addresses(cfg, &addrs);
    let local_zone = cfg.zones.iter().find(|z| z.local).map(|z| z.name.clone());
    let has_pbr = cfg.policy_routes.iter().any(|p| !p.rules.is_empty());
    let pbr_first = has_pbr && super::profile::PBR_BEFORE_DNAT;
    let after_nat = if has_pbr && !pbr_first {
        "pbr"
    } else {
        "route"
    };

    let local_routes = local_routes(&main_addrs, cfg, col);
    let main_fib = l.main_fib(col, &main_addrs, &local_routes);
    if cfg.strict_validation {
        l.source_gaps = unverified_sources(&main_fib);
    }

    // Ingress, VRF and source zone.
    for i in &active {
        let sink = l.unhandled_sink(i, &format!("in/{}/unhandled", i.name), &addrs);
        let span = l.span(i.lines);
        let meta = l.meta(&format!("in/{}", i.name), vec![span]);
        l.add(Ingress {
            meta,
            interface: InterfaceId::new(&i.name),
            next: match &sink {
                Some(s) => s.next.clone(),
                None => l.id("vrf"),
            },
        });
        if let Some(mut s) = sink {
            s.next = l.id("vrf");
            l.add(s);
        }
    }
    let vrf_meta = l.meta("vrf", vec![l.first_line()]);
    l.add(VrfSelection {
        meta: vrf_meta,
        by_interface: active
            .iter()
            .map(|i| {
                let vrf = i.vrf.as_deref().unwrap_or(VRF);
                (InterfaceId::new(&i.name), VrfId::new(vrf))
            })
            .collect(),
        default_vrf: profile.default_vrf.clone(),
        next: l.id("zone-src"),
    });
    let mut zone_of = BTreeMap::new();
    let zone_vrfs: BTreeSet<&str> = cfg
        .zones
        .iter()
        .flat_map(|z| z.member_vrfs.iter().map(String::as_str))
        .collect();
    for i in &active {
        if i.vrf.as_deref().is_some_and(|v| zone_vrfs.contains(v)) {
            l.note(format!(
                "{}: zone of VRF {} not lowered",
                i.name,
                i.vrf.as_deref().unwrap_or_default()
            ));
            continue;
        }
        let mut names = BTreeSet::new();
        let mut uncertain = false;
        for z in &cfg.zones {
            for member in &z.members {
                match super::profile::zone_member(member, &i.name) {
                    Some(true) => {
                        names.insert(z.name.as_str());
                    }
                    Some(false) => {}
                    None => uncertain = true,
                }
            }
        }
        if uncertain || names.len() > 1 {
            l.note(format!("{}: zone membership is not known", i.name));
            continue;
        }
        zone_of.insert(
            InterfaceId::new(&i.name),
            ZoneId::new(names.first().copied().unwrap_or(NO_ZONE)),
        );
    }
    let zone_spans: Vec<SourceSpan> = cfg.zones.iter().map(|z| l.span(z.lines)).collect();
    for (name, role, next) in [
        ("zone-src", ZoneRole::Source, "session-lookup"),
        ("zone-dst", ZoneRole::Destination, "local-out"),
    ] {
        let meta = l.meta(name, zone_spans.clone());
        l.add(ZoneLookup {
            meta,
            role,
            by_interface: zone_of.clone(),
            unzoned: profile.unzoned_interface,
            next: l.id(next),
        });
    }
    let sp = l.span(cfg.state_policy.lines);
    let states = l.state_actions();
    let meta = l.meta("session-lookup", vec![sp.clone()]);
    let lookup = SessionLookup {
        meta,
        next: l.id(if pbr_first { "pbr" } else { "dnat" }),
        states,
    };

    // Destination NAT.
    let mut dnat = Vec::new();
    let mut dnat_scopes = Vec::new();
    for r in cfg.destination_nat.iter().filter(|r| !r.disabled) {
        let name = format!("dnat/{}", r.number);
        let span = l.span(r.lines);
        let mut m = r.matches.clone();
        match interface_set(
            cfg,
            m.inbound_interface.as_deref(),
            m.inbound_group.as_deref(),
        ) {
            Ok(scope) => dnat_scopes.push(scope),
            Err(why) => {
                l.note(format!("{name}: inbound-interface {why}"));
                let p = l.predicate(&m, &r.unhandled, Some(Family::V4), &name);
                dnat.push(FRule::unhandled_within(name, p, span));
                dnat_scopes.push(None);
                continue;
            }
        }
        m.inbound_interface = None;
        m.inbound_group = None;
        let p = l.predicate(&m, &r.unhandled, Some(Family::V4), &name);
        let target = translation_port(r, &name, rsim_functions::PortTranslation::Preserve)
            .and_then(|port| {
                r.translation_address
                    .as_deref()
                    .and_then(|a| vyos_nat_action(a, port))
                    .ok_or_else(|| format!("{name}: translation not lowered"))
            });
        match target {
            Ok(action) => dnat.push(nat_rule(
                name,
                p,
                action,
                span,
                &m.destination,
                col,
                rsim_functions::PortTranslation::Preserve,
            )),
            Err(note) => {
                l.note(note);
                dnat.push(FRule::unhandled_within(name, p, span));
            }
        }
    }
    let meta = l.meta("dnat", crate::source::rule_spans(&dnat));
    l.add(DestinationNat {
        meta,
        table: ObjectId::new(format!("{device}:nat:destination")),
        rules: dnat.clone(),
        ingress: dnat_scopes.clone(),
        next: l.id(after_nat),
    });

    // Policy routes and route tables. With the policy route before the
    // destination NAT, each target of the policy route is a destination NAT
    // `dnat/<target>` with the rules of `dnat` and the route table as its
    // next function.
    let main = if pbr_first {
        l.id("dnat")
    } else {
        l.id("route")
    };
    let mut tables: BTreeSet<String> = BTreeSet::new();
    if has_pbr {
        let mut rules = Vec::new();
        let mut spans = Vec::new();
        for p in cfg.policy_routes.iter().filter(|p| p.family == Family::V4) {
            spans.push(l.span(p.lines));
            let scope: BTreeSet<InterfaceId> = p.interfaces.iter().map(InterfaceId::new).collect();
            for r in p.rules.iter().filter(|r| !r.disabled) {
                let name = format!("{}/{}", p.name, r.number);
                let span = l.span(r.lines);
                let target = match r.table.as_deref() {
                    Some("main") => Ok(main.clone()),
                    Some(t) => pbr_table(t, cfg).map(|t| {
                        tables.insert(t.to_string());
                        l.id(&if pbr_first {
                            format!("dnat/route-table-{t}")
                        } else {
                            format!("route-table-{t}")
                        })
                    }),
                    None => Err("action not a route table".to_string()),
                };
                let rule = match target {
                    Ok(_)
                        if r.unknown_set
                            || r.translation_address.is_some()
                            || r.translation_port.is_some() =>
                    {
                        l.note(format!("{name}: rule action not known"));
                        let pr = l.predicate(&r.matches, &r.unhandled, Some(Family::V4), &name);
                        FRule::unhandled_within(name, pr, span)
                    }
                    Ok(t) => {
                        let pr = l.predicate(&r.matches, &r.unhandled, Some(Family::V4), &name);
                        FRule::new(name, pr, t).with_span(span)
                    }
                    Err(why) => {
                        l.note(format!("{name}: {why}"));
                        // An invalid target still has the match conditions
                        // of its own rule. Disjoint flows can use the main table.
                        let pr = l.predicate(&r.matches, &r.unhandled, Some(Family::V4), &name);
                        FRule::unhandled_within(name, pr, span)
                    }
                };
                rules.push((Some(scope.clone()), rule));
            }
        }
        // An IPv6 policy is not lowered: the IPv4 packets of its interfaces
        // go on to the main table, and its IPv6 packets are unknown.
        for p in cfg
            .policy_routes
            .iter()
            .filter(|p| p.family == Family::V6 && !p.rules.is_empty())
        {
            let span = l.span(p.lines);
            spans.push(span.clone());
            l.note(format!("policy route6 {}: not lowered", p.name));
            let scope: BTreeSet<InterfaceId> = p.interfaces.iter().map(InterfaceId::new).collect();
            let v4 = RulePredicate::exact(family_match(Some(Family::V4)));
            let name = format!("route6 {}", p.name);
            rules.push((
                Some(scope.clone()),
                FRule::new(format!("{name} IPv4"), v4, main.clone()).with_span(span.clone()),
            ));
            rules.push((Some(scope), FRule::unhandled(name, span)));
        }
        let meta = l.meta("pbr", spans);
        l.add(PolicyRoute::new(
            meta,
            ObjectId::new(format!("{device}:policy:route")),
            rules,
            main.clone(),
        ));
        if pbr_first {
            for t in &tables {
                let spans = crate::source::rule_spans(&dnat);
                let meta = l.meta(&format!("dnat/route-table-{t}"), spans);
                l.add(DestinationNat {
                    meta,
                    table: ObjectId::new(format!("{device}:nat:destination")),
                    rules: dnat.clone(),
                    ingress: dnat_scopes.clone(),
                    next: l.id(&format!("route-table-{t}")),
                });
            }
        }
    }
    let main = l.id("route");
    if !twin_read {
        l.note("default route edges not marked: address rows of the twin not read".into());
    }
    let exits = exit_marks(&active, &main_fib, twin, twin_read, &addrs);
    // Unread links also exclude the listener. A classified interface gap
    // stops output here and input at the interface's own ingress gate.
    let mut gated: BTreeSet<&str> = active
        .iter()
        .filter(|i| {
            i.kind == Kind::Wireguard
                && l.iface_gates
                    .iter()
                    .any(|(g, _)| crate::collected::gates_interface(g, &i.name))
        })
        .map(|i| i.name.as_str())
        .collect();
    let wireguard: Vec<WireguardEncap> = active
        .iter()
        .filter(|i| i.kind == Kind::Wireguard && !gated.contains(i.name.as_str()))
        .map(|i| {
            let zone = local_zone.as_deref().filter(|_| local_zones(cfg) == 1);
            l.wireguard(i, &main_fib, &main_addrs, zone)
        })
        .collect();
    if let Some(observed) = rsim_functions::tunnel::WireguardLookup::new(&lookup, &wireguard) {
        l.add(observed);
    } else {
        l.add(lookup);
    }
    let local_id = l.id("local");
    let meta = l.meta("route", vec![l.first_line()]);
    l.add(RouteLookup {
        meta,
        tables: BTreeMap::from([(VrfId::new(VRF), main_fib)]),
        fallback: None,
        local: Some(local_id.clone()),
    });
    for t in &tables {
        let fib = l.table_fib(t, &main_addrs, &local_routes);
        let spans = cfg
            .static_routes
            .iter()
            .filter(|r| r.table.as_deref() == Some(t.as_str()))
            .map(|r| l.span(r.lines))
            .collect();
        let meta = l.meta(&format!("route-table-{t}"), spans);
        l.add(RouteLookup {
            meta,
            tables: BTreeMap::from([(VrfId::new(VRF), fib)]),
            fallback: Some(main.clone()),
            local: Some(local_id.clone()),
        });
    }

    // Zone policy, the local input and the delivery to the router.
    let (forward_rules, local_rules) = l.zone_rules(local_zone.as_deref());
    // The actions of the state policy for established, related and invalid
    // packets. With no action, the rules evaluate the packets.
    let evaluate = |p: FirewallPolicy| {
        p.with_established(states.established)
            .with_related(states.related)
            .with_invalid(states.invalid)
    };
    let meta = l.meta("policy", zone_spans.clone());
    l.add(evaluate(FirewallPolicy::new(
        meta,
        ObjectId::new(format!("{device}:firewall:zone")),
        forward_rules,
        profile.firewall_default,
        l.id("snat"),
    )));
    // Global forward filter at nftables priority `filter`, chained before
    // `VYOS_ZONE_FORWARD` (`policy`) when present.
    let forward_filter_rules = l.forward_filter_rules();
    let forward_entry = if forward_filter_rules.is_empty() {
        "policy"
    } else {
        let spans = cfg
            .forward_filters
            .iter()
            .map(|f| l.span(f.lines))
            .collect();
        let meta = l.meta("filter-forward", spans);
        l.add(evaluate(FirewallPolicy::new(
            meta,
            ObjectId::new(format!("{device}:firewall:forward")),
            forward_filter_rules,
            RuleAction::Permit,
            l.id("policy"),
        )));
        "filter-forward"
    };
    // Keep the kernel forwarding switch outside the stateful firewall:
    // accepting an established flow cannot override forwarding being off.
    let forward_entry = if let Some(lines) = cfg.ip_forwarding_disabled {
        let span = l.span(lines);
        let rule = FRule::new(
            "system ip disable-forwarding",
            RulePredicate::exact(family_match(Some(Family::V4))),
            RuleAction::Deny,
        )
        .with_span(span.clone());
        l.add(AclMatch {
            meta: l.meta("ip-forwarding", vec![span]),
            acl: ObjectId::new(format!("{device}:ip-forwarding")),
            rules: vec![rule],
            default: RuleAction::Permit,
            next: l.id(forward_entry),
            skips_local: false,
        });
        "ip-forwarding"
    } else {
        forward_entry
    };
    let has_dnat = !dnat.is_empty();
    let output_rules = l.zone_out_or_none(local_zone.as_deref());
    let filter_rules = l.output_rules();
    let out_chain = super::profile::output_chain(!filter_rules.is_empty(), output_rules.is_some());
    let meta = l.meta("local-out", vec![l.first_line()]);
    l.add(LocalOutput {
        meta,
        forward: l.id(forward_entry),
        local: l.id("session-out"),
    });
    if !filter_rules.is_empty() {
        let spans = cfg.output_filters.iter().map(|f| l.span(f.lines)).collect();
        let meta = l.meta("filter-out", spans);
        l.add(evaluate(FirewallPolicy::new(
            meta,
            ObjectId::new(format!("{device}:firewall:output")),
            filter_rules,
            RuleAction::Permit,
            l.id(out_chain[1]),
        )));
    }
    if let Some(rules) = output_rules {
        let at = out_chain
            .iter()
            .position(|f| *f == "policy-out")
            .unwrap_or(0);
        let meta = l.meta("policy-out", zone_spans.clone());
        l.add(evaluate(FirewallPolicy::new(
            meta,
            ObjectId::new(format!("{device}:firewall:zone:output")),
            rules,
            profile.firewall_default,
            l.id(out_chain[at + 1]),
        )));
    }
    let meta = l.meta("session-out", vec![sp.clone()]);
    l.add(SessionLookup {
        meta,
        next: l.id(out_chain[0]),
        states,
    });

    let meta = l.meta("local", zone_spans.clone());
    let input_filter_rules = l.input_filter_rules();
    let has_input_filter = !input_filter_rules.is_empty();
    let local_policy = local_zone.is_some() || has_input_filter;
    // Local delivery retains reverse DNAT and incoming transport bindings.
    let track_local = has_dnat || !wireguard.is_empty();
    let delivery = if track_local {
        "session-commit-local"
    } else {
        "deliver"
    };
    let local_entry = if local_zone.is_some() && has_input_filter {
        "filter-in"
    } else if local_policy {
        "policy-local"
    } else {
        delivery
    };
    l.add(LocalInput {
        meta,
        zone: local_policy.then(|| ZoneId::new(local_zone.as_deref().unwrap_or(NO_ZONE))),
        next: l.id(local_entry),
    });
    if local_zone.is_none() && has_input_filter {
        let spans = cfg.input_filters.iter().map(|f| l.span(f.lines)).collect();
        let meta = l.meta("policy-local", spans);
        l.add(evaluate(FirewallPolicy::new(
            meta,
            ObjectId::new(format!("{device}:firewall:input")),
            input_filter_rules,
            RuleAction::Permit,
            l.id(delivery),
        )));
    } else if local_zone.is_some() {
        if has_input_filter {
            let spans = cfg.input_filters.iter().map(|f| l.span(f.lines)).collect();
            let meta = l.meta("filter-in", spans);
            l.add(evaluate(FirewallPolicy::new(
                meta,
                ObjectId::new(format!("{device}:firewall:input")),
                input_filter_rules,
                RuleAction::Permit,
                l.id("policy-local"),
            )));
        }
        let meta = l.meta("policy-local", zone_spans);
        l.add(evaluate(FirewallPolicy::new(
            meta,
            ObjectId::new(format!("{device}:firewall:zone:local")),
            local_rules,
            profile.firewall_default,
            l.id(delivery),
        )));
    }
    if track_local {
        let meta = l.meta("session-commit-local", vec![sp.clone()]);
        l.add(rsim_functions::session::LocalSessionCommit {
            meta,
            next: l.id("deliver"),
            keep_untranslated: false,
        });
    }
    let wg_decap: Vec<_> = active
        .iter()
        .filter(|i| i.kind == Kind::Wireguard && !gated.contains(i.name.as_str()))
        .filter_map(|i| {
            let listen_port = i.port.as_deref()?.parse::<u16>().ok()?;
            let tunnel = wireguard.iter().find(|w| w.interface.as_str() == i.name)?;
            let allowed = tunnel.admission(VrfId::new(VRF));
            Some(WireguardDecapInterface {
                interface: InterfaceId::new(&i.name),
                listen_port,
                allowed,
                next: l.id(&format!("in/{}", i.name)),
                spans: std::iter::once(l.span(i.lines))
                    .chain(i.peers.iter().filter_map(|p| p.observation.clone()))
                    .chain(
                        i.peers
                            .iter()
                            .flat_map(|p| p.allowed_rows.iter().map(|(span, _)| span.clone())),
                    )
                    .collect(),
            })
        })
        .collect();
    let meta = l.meta("deliver", vec![l.first_line()]);
    if wg_decap.is_empty() {
        l.add(DeviceDelivery { meta });
    } else {
        l.add(WireguardDecap {
            meta,
            interfaces: wg_decap,
            plain: None,
        });
    }

    // Source NAT.
    let mut snat = Vec::new();
    let mut gateways = BTreeMap::new();
    for r in cfg.source_nat.iter().filter(|r| !r.disabled) {
        let name = format!("snat/{}", r.number);
        let span = l.span(r.lines);
        let mut m = r.matches.clone();
        let masquerade = r.translation_address.as_deref() == Some("masquerade");
        // The scope and the outbound interface of each rule of the NAT rule.
        // A masquerade gives one rule for each interface of its scope, with
        // the address of that interface.
        let targets: Vec<(Option<BTreeSet<InterfaceId>>, Option<String>)> = match interface_set(
            cfg,
            m.outbound_interface.as_deref(),
            m.outbound_group.as_deref(),
        ) {
            Err(why) => {
                l.note(format!("{name}: outbound-interface {why}"));
                let p = l.predicate(&m, &r.unhandled, Some(Family::V4), &name);
                snat.push((None, FRule::unhandled_within(name, p, span)));
                continue;
            }
            Ok(None) => vec![(None, None)],
            Ok(Some(set)) if masquerade => set
                .into_iter()
                .map(|i| {
                    let n = i.to_string();
                    (Some(BTreeSet::from([i])), Some(n))
                })
                .collect(),
            Ok(Some(set)) => {
                let one = (set.len() == 1)
                    .then(|| set.iter().next().map(ToString::to_string))
                    .flatten();
                vec![(Some(set), one)]
            }
        };
        m.outbound_interface = None;
        m.outbound_group = None;
        let port = translation_port(r, &name, profile.snat_port);
        if let Err(note) = &port {
            l.note(note.clone());
        }
        let several = targets.len() > 1;
        for (scope, out_if) in targets {
            let rname = match (&out_if, several) {
                (Some(i), true) => format!("{name} {i}"),
                _ => name.clone(),
            };
            let p = l.predicate(&m, &r.unhandled, Some(Family::V4), &rname);
            let action = if masquerade {
                let addresses = out_if.as_ref().and_then(|i| addrs.get(i));
                let candidates: Vec<_> = addresses
                    .into_iter()
                    .flatten()
                    .filter(|(a, _, _)| a.is_ipv4())
                    .collect();
                match candidates.as_slice() {
                    [one] => port.as_ref().ok().map(|p| NatAction::Translate {
                        addr: one.0,
                        port: *p,
                    }),
                    _ => {
                        if let (Some(iface), Ok(port)) = (
                            active.iter().find(|i| Some(&i.name) == out_if.as_ref()),
                            &port,
                        ) {
                            let vrf = VrfId::new(iface.vrf.as_deref().unwrap_or(VRF));
                            for (addr, network) in super::profile::masquerade_primaries(
                                candidates.iter().map(|(a, n, _)| (*a, *n)),
                            ) {
                                gateways.insert(snat.len(), (vrf.clone(), Some(network)));
                                snat.push((
                                    scope.clone(),
                                    FRule::new(
                                        rname.clone(),
                                        p.clone(),
                                        NatAction::Translate { addr, port: *port },
                                    )
                                    .with_span(span.clone())
                                    .with_span(l.span(iface.lines)),
                                ));
                            }
                        }
                        None
                    }
                }
            } else {
                r.translation_address
                    .as_deref()
                    .zip(port.as_ref().ok())
                    .and_then(|(a, port)| vyos_nat_action(a, *port))
            };
            let rule = match (action, &port) {
                (Some(action), Ok(_)) => nat_rule(
                    rname,
                    p,
                    action,
                    span.clone(),
                    &m.source,
                    col,
                    profile.snat_port,
                ),
                (_, Err(_)) => FRule::unhandled_within(rname, p, span.clone()),
                (None, Ok(_)) => {
                    l.note(format!(
                        "{rname}: translation address of {} not known",
                        out_if.as_deref().unwrap_or("the rule")
                    ));
                    FRule::unhandled_within(rname, p, span.clone())
                }
            };
            snat.push((scope, rule));
        }
    }
    let meta = l.meta("snat", crate::source::rule_spans(snat.iter().map(|x| &x.1)));
    l.add(
        SourceNat::new(
            meta,
            ObjectId::new(format!("{device}:nat:source")),
            snat,
            l.id("session-commit"),
        )
        .with_routes(gateways)
        .first_packet_only(),
    );
    let meta = l.meta("session-commit", vec![sp]);
    l.add(SessionCommit {
        meta,
        next: l.id("nexthop"),
        keep_untranslated: true,
    });

    // Next hops, QoS and egress.
    let mut rows: Vec<(std::net::IpAddr, Neighbour)> = Vec::new();
    for n in col.read_neighbours() {
        let failed = n
            .state
            .as_deref()
            .is_some_and(|s| s.contains("FAILED") || s.contains("INCOMPLETE"));
        let Some(ip) = n.ip.value() else {
            continue;
        };
        if failed {
            continue;
        }
        let Some(value) = &n.mac else { continue };
        let mac = value.value();
        rows.push((
            ip,
            Neighbour {
                interface: InterfaceId::new(&*n.interface),
                target: if mac.is_some() {
                    NeighbourTarget::Link
                } else {
                    NeighbourTarget::Unresolved
                },
                owner: mac.map_or_else(|| value.text(), |m| format!("{m:?}")),
                mac,
                spans: vec![n.span.clone()],
                assumption: None,
            },
        ));
    }
    let mut neighbours: rsim_functions::NeighbourTable = rows.into_iter().collect();
    for an in added_neighbours {
        let iface = InterfaceId::new(&an.interface);
        if !neighbours.get(an.address).any(|n| n.interface == iface) {
            neighbours.push(
                an.address,
                Neighbour {
                    interface: iface,
                    target: NeighbourTarget::Link,
                    owner: an.far_device.clone(),
                    mac: Some(an.mac),
                    spans: an.spans.clone(),
                    assumption: Some(an.assumption.clone()),
                },
            );
        }
    }
    let qos: BTreeMap<&str, &crate::vyos::config::Qos> = cfg
        .qos
        .iter()
        .filter(|q| q.direction == "egress")
        .map(|q| (q.interface.as_str(), q))
        .collect();
    let meta = l.meta("nexthop", vec![l.first_line()]);
    l.add(NextHopResolution {
        meta,
        neighbours,
        complete: false,
        egress: active
            .iter()
            .map(|i| {
                let f = if qos.contains_key(i.name.as_str()) {
                    format!("qos/{}", i.name)
                } else {
                    out_name(i)
                };
                (InterfaceId::new(&i.name), l.id(&f))
            })
            .collect(),
        point_to_point: active
            .iter()
            .filter_map(|i| match i.kind {
                Kind::Pppoe => Some((InterfaceId::new(&i.name), "PPPoE peer".to_string())),
                Kind::Wireguard => Some((InterfaceId::new(&i.name), "WireGuard peer".to_string())),
                _ => None,
            })
            .collect(),
    });
    for i in &active {
        if let Some(q) = qos.get(i.name.as_str()) {
            let span = l.span(q.lines);
            let meta = l.meta(&format!("qos/{}", i.name), vec![span]);
            l.add(QosNotEvaluated {
                meta,
                stanza: ObjectId::new(format!("{device}:qos:{}", q.policy)),
                next: l.id(&out_name(i)),
            });
        }
        if let Some(s) = l.unhandled_sink(i, &out_name(i), &addrs) {
            if i.kind == Kind::Wireguard {
                gated.insert(&i.name);
            }
            l.add(s);
            continue;
        }
        if i.kind == Kind::Wireguard {
            continue;
        }
        let span = l.span(i.lines);
        let mut spans = vec![span];
        let rows = col
            .links
            .iter()
            .filter(|row| row.interface.as_ref() == i.name.as_str());
        if rows.clone().nth(1).is_some() {
            spans.extend(rows.map(|row| row.span.clone()));
        }
        let meta = l.meta(&format!("out/{}", i.name), spans);
        let phys = physical(&i.name).0;
        let joined = l2.get(phys).zip(interface_mac(col, phys));
        let (link, rewrite, tag) = match joined {
            Some(((peer, prov, remote), m)) => (
                Some(Link {
                    peer: Some(peer.clone()),
                    delay_ns: None,
                    provenance: prov.clone(),
                    facts: Some(LinkFacts {
                        local: interface_facts(col, phys).unwrap_or_default(),
                        remote: remote.clone(),
                    }),
                }),
                Rewrite {
                    src_mac: Some(FieldValue::Known(m)),
                    ..Rewrite::default()
                },
                match i.tags.as_slice() {
                    [] => Tag::Untagged,
                    [t] => Tag::Vlan(*t),
                    [outer, inner, ..] => Tag::Two(*outer, *inner),
                },
            ),
            None => (None, Rewrite::default(), Tag::Keep),
        };
        l.add(Egress {
            mtu: None,
            meta,
            interface: InterfaceId::new(&i.name),
            mode: EgressMode::Routed,
            links: link.into_iter().collect(),
            rewrite,
            tag,
            exit: exits.get(i.name.as_str()).cloned(),
        });
    }
    for w in wireguard {
        if !gated.contains(w.interface.as_str()) {
            l.add(w);
        }
    }
    for (phys, (_, prov, _)) in l2 {
        let Some(m) = interface_mac(col, phys) else {
            l.note(format!(
                "{phys}: no collected MAC, layer 2 link not lowered"
            ));
            continue;
        };
        let has = |n: &str| active.iter().any(|i| i.name == n);
        let port = cfg
            .interfaces
            .iter()
            .find(|i| i.name == *phys && !i.disabled);
        if let Some(s) = port.and_then(|i| l.unhandled_sink(i, &format!("handoff/{phys}"), &addrs))
        {
            l.add(s);
            continue;
        }
        let meta = l.meta(&format!("handoff/{phys}"), prov.clone());
        let vrrp: Vec<&(String, Lines)> = cfg
            .vrrp
            .iter()
            .filter(|(i, _)| physical(i).0 == phys.as_str())
            .collect();
        let unknown_mac_reason = (!vrrp.is_empty()).then(|| {
            let names: Vec<&str> = vrrp.iter().map(|(i, _)| i.as_str()).collect();
            (
                format!(
                    "{phys}: virtual MAC not known: VRRP group of {}",
                    names.join(", ")
                ),
                vrrp.iter().map(|(_, x)| l.span(*x)).collect(),
            )
        });
        l.add(Layer3HandOff {
            compiled: Default::default(),
            tags: rsim_functions::TagRules::not_known(crate::vyos::profile::PORT_TPIDS, None),
            meta,
            macs: BTreeSet::from([m]),
            unknown_mac_reason,
            untagged: has(phys).then(|| l.id(&format!("in/{phys}"))),
            tagged: active
                .iter()
                .filter(|i| physical(&i.name).0 == phys)
                .filter_map(|i| match i.tags.as_slice() {
                    [t] => Some((*t, l.id(&format!("in/{}", i.name)))),
                    _ => None,
                })
                .collect(),
            stacked: active
                .iter()
                .filter(|i| physical(&i.name).0 == phys)
                .filter_map(|i| match i.tags.as_slice() {
                    [outer, inner] => Some(((*outer, *inner), l.id(&format!("in/{}", i.name)))),
                    _ => None,
                })
                .collect(),
        });
    }

    // Edge interfaces: each interface with a connected network.
    for i in &active {
        let nets: Vec<Prefix> = addrs
            .get(&i.name)
            .map(|v| {
                v.iter()
                    .filter(|(a, len, _)| *len < max_len(*a))
                    .map(|(a, len, _)| Prefix::new(*a, *len))
                    .collect()
            })
            .unwrap_or_default();
        if !nets.is_empty() {
            l.out.edges.push(EdgeInterface {
                device: device.into(),
                interface: InterfaceId::new(&i.name),
                networks: nets,
                provenance: vec![l.span(i.lines)],
            });
        }
    }
    let routed = [l.id("zone-dst")];
    let chain = [
        "local-out",
        "policy",
        "filter-out",
        "policy-out",
        "session-out",
        "snat",
        "session-commit",
        "nexthop",
    ]
    .map(|f| l.id(f));
    let egress = [l.id("qos/"), l.id("out/"), l.id("wireguard/")];
    if !crate::route_tables::has_predecessor(&l.out.functions, &routed) {
        crate::route_tables::prune_unreached(&mut l.out.functions, |id| {
            routed.contains(id)
                || chain.contains(id)
                || egress.iter().any(|e| id.as_str().starts_with(e.as_str()))
        });
    }
    l.out
}

/// The name of the function after the next-hop resolution and the QoS of
/// an interface: the egress, or the encapsulation of a WireGuard interface.
fn out_name(i: &Interface) -> String {
    match i.kind {
        Kind::Wireguard => format!("wireguard/{}", i.name),
        _ => format!("out/{}", i.name),
    }
}

/// The edge interfaces of the twin. A PPPoE interface is an access link.
/// An interface of a next hop of the default route of the main table is a
/// default route edge for the gateways of that route that are not
/// addresses of a device of the twin (`twin`) or of the router itself. A
/// next hop with no gateway, a link-local gateway and a WireGuard interface
/// give no mark, and no gateway gives a mark when `twin_read` is false. The
/// packets of an edge with no link leave the twin.
fn exit_marks<'a>(
    active: &[&'a Interface],
    main: &Fib,
    twin: &BTreeSet<IpAddr>,
    twin_read: bool,
    own: &Addrs,
) -> BTreeMap<&'a str, ExitMark> {
    let mine: BTreeSet<IpAddr> = own.values().flatten().map(|(a, _, _)| *a).collect();
    let mut gateways: BTreeMap<&'a str, BTreeSet<IpAddr>> = BTreeMap::new();
    for all in ["0.0.0.0/0", "::/0"] {
        let p: Prefix = all.parse().expect("a valid prefix");
        let Some(r) = main.get(&p) else {
            continue;
        };
        for h in r.next_hops() {
            let Some(g) = h.gateway else {
                continue;
            };
            let link_local = match g {
                IpAddr::V4(v) => v.is_link_local(),
                IpAddr::V6(v) => v.is_unicast_link_local(),
            };
            if link_local || !twin_read || twin.contains(&g) || mine.contains(&g) {
                continue;
            }
            if let Some(i) = active
                .iter()
                .find(|i| i.name == h.interface.as_str() && i.kind != Kind::Wireguard)
            {
                gateways.entry(i.name.as_str()).or_default().insert(g);
            }
        }
    }
    let mut out: BTreeMap<&'a str, ExitMark> = gateways
        .into_iter()
        .map(|(i, gateways)| (i, ExitMark::DefaultRoute { gateways }))
        .collect();
    for i in active.iter().filter(|i| i.kind == Kind::Pppoe) {
        out.insert(i.name.as_str(), ExitMark::AccessLink);
    }
    out
}

/// The source address of the packets of the router to `endpoint` and its
/// interface: the one address of the family of the endpoint on the one
/// interface of the route of the main table to it.
fn tunnel_source<'a>(
    main: &'a Fib,
    addrs: &Addrs,
    endpoint: IpAddr,
) -> Result<(IpAddr, &'a str), String> {
    let not_known = |why: String| Err(format!("source address not known: {why}"));
    let Some((p, g)) = main.lookup(endpoint) else {
        return not_known(format!("no route to {endpoint}"));
    };
    if g.unknown.is_some() {
        return not_known(format!("route {p} not known"));
    }
    let ifaces: BTreeSet<&str> = g.next_hops.iter().map(|h| h.interface.as_str()).collect();
    let [iface] = ifaces.into_iter().collect::<Vec<_>>()[..] else {
        return not_known(format!("route {p} with no single interface"));
    };
    let mine: Vec<IpAddr> = addrs
        .get(iface)
        .map(|v| {
            v.iter()
                .map(|(a, _, _)| *a)
                .filter(|a| a.is_ipv6() == endpoint.is_ipv6())
                .collect()
        })
        .unwrap_or_default();
    match mine[..] {
        [a] => Ok((a, iface)),
        [] => not_known(format!(
            "{iface} has no address of the family of {endpoint}"
        )),
        _ => not_known(format!("{iface} has more than one address")),
    }
}

/// The addresses of each interface with their prefix length: the config,
/// then the collected rows.
pub fn interface_addresses(cfg: &Config, col: &Collected) -> BTreeMap<String, Vec<(IpAddr, u8)>> {
    addresses(cfg, col)
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().map(|(a, l, _)| (a, l)).collect()))
        .collect()
}

/// The summary of a router for the join of the links: each physical
/// interface with a collected MAC can end a link, and a frame enters it at
/// its layer 3 hand-off. The source row of an interface is its row of the
/// links table. Its layer 3 addresses are the addresses of
/// the interface and of its VLAN subinterfaces. The MAC of a VLAN
/// subinterface is the MAC of its row of the links table. Each neighbour row with a
/// MAC and an address is an ARP row, with the VLAN of its subinterface. The
/// host name is `system host-name`. A router whose section `lldp` is read
/// has a neighbour section with its LLDP records. A section that is not
/// read gives no records and no neighbour section.
pub fn link_summary(
    device: &str,
    file: SourceFile<'_>,
    cfg: &Config,
    col: &Collected,
) -> crate::links::Summary {
    let mut s = crate::links::Summary {
        host_name: cfg
            .host_name
            .as_deref()
            .and_then(crate::nxos::state::neighbour_name),
        ..crate::links::Summary::default()
    };
    if let Some(Ok(rows)) = &col.lldp {
        s.neighbour_section = true;
        s.neighbour_protocols.insert("lldp");
        s.neighbour_protocols.extend(col.lldp_via.values().copied());
        s.discovery_via.clone_from(&col.lldp_via);
        s.neighbours.extend(rows.iter().cloned());
    }
    let addrs = interface_addresses(cfg, col);
    let mut by_prefix: BTreeMap<Prefix, Vec<&crate::collected::RouteRow>> = BTreeMap::new();
    for r in col.routes.iter().filter(|r| r.selected && *r.vrf == *VRF) {
        if let Some(prefix) = r.prefix.value() {
            by_prefix.entry(prefix).or_default().push(r);
        }
    }
    s.routes = resolver(&by_prefix, &[], col.routes_v1);
    let unread = col.unread_routes_of(VRF);
    if !unread.is_empty() {
        s.routes.unknown_vrf(VRF, unread);
    }
    for l in col.links.iter().filter(|l| l.parent.is_none()) {
        let Some(m) = l.mac.as_ref().and_then(Typed::value) else {
            continue;
        };
        let iface = l.interface.to_string();
        s.entries.insert(
            iface.clone(),
            FunctionId::new(format!("{device}/handoff/{iface}")),
        );
        s.port_macs.insert(iface.clone(), m);
        s.port_spans.insert(iface.clone(), l.span.clone());
        if let Some(f) = interface_facts(col, &iface) {
            s.facts.insert(iface.clone(), f);
        }
        let mut vlans = BTreeMap::new();
        for (i, list) in &addrs {
            if let (p, Some(vlan)) = (physical(i).0, join_vlan(cfg, i))
                && p == iface
            {
                vlans.insert(vlan, list.clone());
                if let Some(t) = vlan {
                    let collected = col
                        .links
                        .iter()
                        .find(|r| *r.interface == **i)
                        .and_then(|r| {
                            Some((r.mac.as_ref().and_then(Typed::value)?, r.span.clone()))
                        });
                    s.sub_macs.insert(
                        (iface.clone(), t),
                        crate::links::sub_interface_mac(i, collected, None),
                    );
                }
            }
        }
        s.l3.insert(iface, vlans);
    }
    for n in col.read_neighbours() {
        let (Some(m), Some(ip)) = (n.mac.as_ref().and_then(Typed::value), n.ip.value()) else {
            continue;
        };
        if let Some(vlan) = join_vlan(cfg, &n.interface) {
            s.arp.push((vlan, ip, m, n.span.clone()));
        }
    }
    for i in &cfg.interfaces {
        if let Some((text, lines)) = &i.description
            && s.entries.contains_key(&i.name)
        {
            s.descriptions.insert(
                i.name.clone(),
                (
                    text.clone(),
                    file.span(lines.first.max(1), lines.last.max(lines.first).max(1)),
                ),
            );
        }
    }
    s
}

/// The collected MAC of an interface.
pub fn interface_mac(col: &Collected, iface: &str) -> Option<Mac> {
    col.links
        .iter()
        .find(|r| *r.interface == *iface)
        .and_then(|r| r.mac.as_ref())
        .and_then(Typed::value)
}

/// The local routes: one host route for each interface address.
fn local_routes(addrs: &Addrs, cfg: &Config, col: &Collected) -> Vec<(Prefix, Route)> {
    let mut v = Vec::new();
    for list in addrs.values() {
        for (a, _, span) in list {
            v.push((
                Prefix::host(*a),
                Route::new(RouteKind::Local, Vec::new(), span.iter().cloned().collect()),
            ));
        }
    }
    // Observed loopback addresses are intentionally absent from link
    // resolution and connected networks. Keep their local host routes.
    if cfg
        .interfaces
        .iter()
        .any(|i| i.name == "lo" && !i.disabled && i.vrf.is_none())
    {
        for row in col.addresses.iter().filter(|r| *r.interface == *"lo") {
            if let Some((ip, _)) = iface_addr(&row.prefix).filter(|(ip, _)| ip.is_loopback()) {
                v.push((
                    Prefix::host(ip),
                    Route::new(RouteKind::Local, Vec::new(), vec![row.span.clone()]),
                ));
            }
        }
    }
    v
}

impl L<'_> {
    /// The WireGuard encapsulation of an interface. The outer source address
    /// toward a peer is the address of the interface of the route of the
    /// main table to the endpoint of the peer; with no such route, or with
    /// more than one interface or address of that family, it is not known.
    /// The encapsulated packets are packets of the router: they go to the
    /// route lookup of the main table, with the local zone as their source
    /// zone.
    fn wireguard(
        &mut self,
        i: &Interface,
        main: &Fib,
        addrs: &Addrs,
        local_zone: Option<&str>,
    ) -> WireguardEncap {
        let mut observations = BTreeMap::new();
        let mut gaps = BTreeSet::new();
        let mut alternatives = BTreeMap::new();
        let mut unread = BTreeSet::new();
        let mut peers = Vec::new();
        for (index, p) in i.peers.iter().enumerate() {
            if !p.allowed_rows.is_empty() {
                let lists = p
                    .allowed_rows
                    .iter()
                    .map(|(_, list)| {
                        list.iter()
                            .filter_map(|a| {
                                let prefix = a.parse::<Prefix>().ok();
                                if prefix.is_none() {
                                    unread.insert(index);
                                }
                                prefix
                            })
                            .collect()
                    })
                    .collect();
                alternatives.insert(index, lists);
            }
            let mut allowed = Vec::new();
            for a in &p.allowed_ips {
                match a.parse::<Prefix>() {
                    Ok(x) => allowed.push(x),
                    Err(_) => self.note(format!(
                        "{} peer {}: allowed IP {a} not valid",
                        i.name, p.name
                    )),
                }
            }
            let endpoint = p
                .address
                .as_deref()
                .and_then(|a| a.parse::<IpAddr>().ok())
                .zip(p.port.as_deref().and_then(|x| x.parse::<u16>().ok()));
            let (source, source_interface) = match endpoint {
                Some((ep, _)) => match tunnel_source(main, addrs, ep) {
                    Ok((a, i)) => (Ok(a), Some(InterfaceId::new(i))),
                    Err(why) => (Err(why), None),
                },
                None => (Err("endpoint not known".to_string()), None),
            };
            let mut spans = vec![self.span(p.lines)];
            if let Some(iface) = &source_interface
                && let Some(addresses) = addrs.get(iface.as_str())
            {
                spans.extend(
                    addresses
                        .iter()
                        .filter(|(addr, _, _)| source.as_ref().ok() == Some(addr))
                        .filter_map(|(_, _, span)| span.clone()),
                );
            }
            if !p.unread_allowed.is_empty() {
                unread.insert(index);
                spans.extend(p.unread_allowed.iter().map(|lines| self.span(*lines)));
            }
            spans.extend(p.observation.iter().cloned());
            spans.extend(p.endpoint_conflicts.iter().cloned());
            spans.extend(p.allowed_rows.iter().map(|(span, _)| span.clone()));
            spans.extend(p.transport_spans.iter().cloned());
            if p.transport_gap {
                gaps.insert(p.name.clone());
            }
            if !p.sessions.is_empty() {
                observations.insert(p.name.clone(), p.sessions.clone());
            }
            peers.push(WireguardPeer {
                name: p.name.clone(),
                allowed,
                endpoint,
                source,
                source_interface,
                spans,
            });
        }
        let unknown = if self.cfg.local_route {
            Some("policy routes of the router itself not lowered".to_string())
        } else {
            None
        };
        let src_zone = match local_zone {
            Some(z) => Attr::Known(ZoneId::new(z)),
            None if self.cfg.zones.is_empty() => Attr::Known(ZoneId::new(NO_ZONE)),
            None => Attr::Unknown,
        };
        let name = format!("wireguard/{}", i.name);
        let meta = self.meta(&name, vec![self.span(i.lines)]);
        WireguardEncap::new(
            meta,
            InterfaceId::new(&i.name),
            peers,
            WireguardSettings {
                dscp: FieldValue::Known(super::profile::WIREGUARD_OUTER_DSCP),
                overhead: super::profile::WIREGUARD_OVERHEAD,
                listen_port: i.port.as_deref().and_then(|x| x.parse().ok()),
                unknown,
                src_zone,
                underlay: VrfId::new(VRF),
                next: self.id("route"),
            },
        )
        .with_allowed_evidence(alternatives, unread)
        .with_observations(observations)
        .with_transport_gaps(gaps)
    }

    fn hop(&self, interface: &str, gateway: Option<IpAddr>) -> RouteNextHop {
        RouteNextHop {
            interface: InterfaceId::new(interface),
            gateway,
            next: self.id("zone-dst"),
        }
    }

    /// The connected routes of the addresses.
    fn connected(&self, addrs: &Addrs) -> Vec<Candidate> {
        let mut out = Vec::new();
        for (iface, list) in addrs {
            for (a, len, span) in list {
                if *len < max_len(*a) {
                    out.push(Candidate::new(
                        Prefix::new(*a, *len),
                        PLATFORM.distance(rsim_routing::Origin::Connected),
                        Route::new(
                            RouteKind::Connected,
                            vec![self.hop(iface, None)],
                            span.iter().cloned().collect(),
                        ),
                    ));
                }
            }
        }
        out
    }

    /// The connected routes and the static routes of the main table.
    fn config_candidates(&mut self, addrs: &Addrs) -> Vec<Candidate> {
        let mut out = self.connected(addrs);
        let statics: Vec<_> = self
            .cfg
            .static_routes
            .iter()
            .filter(|r| r.table.is_none())
            .cloned()
            .collect();
        for r in &statics {
            out.extend(self.static_route(r));
        }
        out
    }

    /// The RIB guard of the main VRF: the computed route table of the
    /// connected, static, local, OSPF and BGP routes against the collected
    /// route table `t`, whose routes it marks. The notes of the static
    /// routes are not kept, as the device forwards on `t`. The computed
    /// table has the IPv6 routes only with `v6`.
    fn guard(
        &mut self,
        t: &mut Fib,
        col: &Collected,
        selected_rows: &[&crate::collected::RouteRow],
        addrs: &Addrs,
        locals: &[(Prefix, Route)],
        collected: [bool; 2],
    ) {
        let covered = |p: Prefix| collected[usize::from(!p.is_ipv4())];
        let notes = self.out.notes.len();
        let mut cands = self.config_candidates(addrs);
        self.out.notes.truncate(notes);
        cands.extend(locals.iter().map(|(p, r)| {
            Candidate::new(
                *p,
                PLATFORM.distance(rsim_routing::Origin::Connected),
                r.clone(),
            )
        }));
        let ospf = OspfRoutes::of(col.ospf.as_ref(), VRF, PLATFORM);
        cands.extend(
            ospf.candidates(PLATFORM, true, &|i, gw| self.hop(i, gw), &|gw| {
                interface_of(addrs, gw)
            }),
        );
        cands.retain(|c| covered(c.prefix));
        let igp = cands.clone();
        let bgp = self.bgp.get(VRF).cloned();
        if let Some(b) = &bgp {
            cands.extend(b.candidates.iter().filter(|c| covered(c.prefix)).cloned());
        }
        let given: BTreeSet<Prefix> = cands.iter().map(|c| c.prefix).collect();
        // The interfaces whose address the device gets at run time by PPPoE,
        // DHCP, DHCPv6, IPv6 autoconfiguration or DHCPv6 prefix delegation.
        // A collected route of such an interface that the config does not
        // give is an access default or the address of the PPP peer, and the
        // calculation takes it from the collected table.
        let access: BTreeSet<&str> = self
            .cfg
            .interfaces
            .iter()
            .filter(|i| i.dynamic.iter().any(|d| ACCESS_WORDS.contains(&d.as_str())))
            .map(|i| i.name.as_str())
            .collect();
        // A PPPoE IPv6 default can be reported as a kernel route. Only
        // seed a single, interface-scoped gateway on the access link.
        let selected = || selected_rows.iter().copied();
        let default6 = Prefix::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0);
        let mut defaults = selected().filter(|r| r.prefix.value() == Some(default6));
        let ppp_default = defaults.next().is_some_and(|r| {
            r.protocol == RouteProtocol::Kernel
                && defaults.next().is_none()
                && r.active != Some(false)
                && matches!(r.next_hop.as_ref().and_then(Typed::value),
                    Some(IpAddr::V6(g)) if g.is_unicast_link_local())
                && self.cfg.interfaces.iter().any(|i| {
                    i.kind == Kind::Pppoe
                        && !i.disabled
                        && i.vrf.is_none()
                        && Some(i.name.as_str()) == r.interface.as_deref()
                })
                && t.get(&default6).is_some_and(|route| {
                    route.kind == RouteKind::Static && route.next_hops().len() == 1
                })
        });
        let mut routes = BTreeMap::new();
        for r in selected() {
            let Some(p) = r.prefix.value() else {
                continue;
            };
            // The snapshot identified a single link-local kernel default
            // learned over PPPoE. After that interface loses its underlay
            // the stale row must not become an unknown kernel candidate
            // and mask the withdrawal or a surviving backup.
            if p == default6
                && r.protocol == RouteProtocol::Kernel
                && let crate::scenario::Pass::Scenario(sc) = self.pass
                && sc
                    .base
                    .get(VRF)
                    .and_then(|b| b.routes.get(&p))
                    .is_some_and(|old| {
                        old.class == rsim_guard::Class::Seeded && old.protocol == "kernel"
                    })
                && self.cfg.interfaces.iter().any(|i| {
                    i.kind == Kind::Pppoe
                        && i.disabled
                        && r.interface.as_deref() == Some(i.name.as_str())
                })
            {
                continue;
            }
            let seeded = r.interface.as_deref().is_some_and(|i| access.contains(i))
                && !given.contains(&p)
                && (r.protocol != RouteProtocol::Kernel || (ppp_default && p == default6));
            routes.entry(p).or_insert_with(|| {
                if matches!(r.protocol, RouteProtocol::Ospf | RouteProtocol::Ospf6) {
                    rsim_guard::CollectedRoute {
                        protocol: r.protocol.to_string(),
                        class: ospf.class(p),
                        distance: None,
                    }
                } else if r.protocol == RouteProtocol::Bgp
                    && let Some(b) = &bgp
                {
                    rsim_guard::CollectedRoute {
                        protocol: r.protocol.to_string(),
                        class: b.class(p),
                        distance: None,
                    }
                } else if seeded {
                    rsim_guard::CollectedRoute {
                        protocol: r.protocol.to_string(),
                        class: rsim_guard::Class::Seeded,
                        distance: None,
                    }
                } else {
                    guard_route(r.protocol.as_str())
                }
            });
        }
        crate::guard::set_distances(
            &mut routes,
            selected_rows
                .iter()
                .copied()
                .filter_map(|r| Some((r.prefix.value()?, r.distance))),
        );
        let recursive_seeded = crate::guard::recursive_seeded(
            &routes,
            selected_rows.iter().copied().filter_map(|r| {
                Some((
                    r.prefix.value()?,
                    r.interface.is_some(),
                    r.next_hop.is_some(),
                ))
            }),
        );
        let mut igp = crate::guard::igp(igp, &routes, t, PLATFORM, self.default_rules());
        igp.missing_ipv4 = (collected[0] != collected[1]).then_some(!collected[0]);
        self.out.igp.push((VRF.to_string(), igp));
        let outside = crate::guard::outside(&routes, t, PLATFORM, &cands);
        cands.extend(outside);
        let install = |candidates: &[Candidate]| {
            crate::guard::install_for_guard(
                candidates.to_vec(),
                self.default_rules(),
                PLATFORM,
                selected_rows.iter().copied().filter_map(|r| {
                    let (d, m) = (r.distance.map(u64::from), r.metric.map(u64::from));
                    Some((r.prefix.value()?, d, m))
                }),
            )
        };
        let (mut computed, mut sides) = install(&cands);
        if cands.iter().any(|c| !c.gateways.is_empty()) {
            let backups = self.pass.recursive_backups(VRF, &computed, &sides);
            if !backups.is_empty() {
                cands.extend(backups);
                (computed, sides) = install(&cands);
            }
        }
        let backups = crate::scenario::collect_backups(col, VRF, |i, gw| self.hop(i, gw));
        crate::scenario::finish(
            self.pass,
            VRF,
            crate::scenario::ForwardingTable {
                selected: &mut *t,
                locals: Vec::new(),
                backups,
            },
            &routes,
            computed,
            &sides,
            &ospf,
            &recursive_seeded,
            self.default_rules(),
            &mut self.out.guard,
            &mut self.out.base,
            &mut self.out.steady,
        );
        crate::scenario::finish_imports(self.pass, bgp.as_ref(), t, &sides, PLATFORM);
    }

    /// The main FIB: per address family, the collected route rows of the
    /// main VRF, or else the connected and static routes of the config of
    /// that family. The local routes are always in it. A VRF of
    /// `Collected::route_vrfs` with no IPv4 route row has an empty collected
    /// IPv4 table, and a VRF of `Collected::route_vrfs_ipv6` with no IPv6
    /// route row an empty IPv6 table. The guard compares each collected
    /// family independently. A VRF with no IPv4 table or with an unread
    /// row adds its reason to
    /// `Lowered::unguarded`.
    fn main_fib(&mut self, col: &Collected, addrs: &Addrs, locals: &[(Prefix, Route)]) -> Fib {
        let mut t = Fib::new();
        let mut selected_rows = Vec::new();
        let rib: Vec<_> = col
            .routes
            .iter()
            .filter(|r| r.selected && *r.vrf == *VRF)
            .collect();
        let ipv6 =
            |r: &&crate::collected::RouteRow| *r.vrf == *VRF && r.prefix.text().contains(':');
        let collected =
            col.routes.iter().any(|r| *r.vrf == *VRF && !ipv6(&r)) || col.route_vrfs.contains(VRF);
        let collected6 = col.routes.iter().any(|r| ipv6(&r)) || col.route_vrfs_ipv6.contains(VRF);
        let unread = col.unread_routes_of(VRF);
        let added = matches!(self.pass, crate::scenario::Pass::Scenario(sc) if sc.added_device);
        if !unread.is_empty() {
            self.note(format!(
                "VRF {VRF}: {ROUTES_NOT_READ}, each route lookup unknown"
            ));
            self.out
                .unguarded
                .insert(VRF.to_string(), ROUTES_NOT_READ.to_string());
            t = unread_fib(&unread);
        } else {
            if !collected {
                self.out
                    .unguarded
                    .insert(VRF.to_string(), TABLE_NOT_COLLECTED.to_string());
            } else if !collected6 {
                let has_v6 = addrs.values().flatten().any(|(a, _, _)| a.is_ipv6())
                    || self
                        .cfg
                        .static_routes
                        .iter()
                        .any(|r| r.table.is_none() && r.prefix.contains(':'));
                if has_v6 {
                    self.out
                        .unguarded
                        .insert(format!("{VRF} (ipv6)"), TABLE_NOT_COLLECTED.to_string());
                }
            }
            if !(collected && collected6) {
                let mut cands = self.config_candidates(addrs);
                if added {
                    let ospf =
                        crate::ospf::routes::OspfRoutes::of(col.ospf.as_ref(), VRF, PLATFORM);
                    cands.extend(ospf.candidates(
                        PLATFORM,
                        true,
                        &|i, gw| self.hop(i, gw),
                        &|gw| interface_of(addrs, gw),
                    ));
                    if let Some(b) = self.bgp.get(VRF) {
                        cands.extend(b.candidates.iter().cloned());
                    }
                    t = install_with_profile(cands, self.default_rules(), PLATFORM);
                } else {
                    t = install_with_profile(cands, self.default_rules(), PLATFORM);
                    // A routing protocol can add a longer route for each address,
                    // so only the connected and the local routes stay definite.
                    let protocols = self.cfg.routing_protocols.clone();
                    if !protocols.is_empty() {
                        let names: Vec<&str> = protocols.iter().map(|(n, _)| n.as_str()).collect();
                        self.note(format!(
                        "protocols {} not lowered, no collected RIB, routes other than the connected and local routes unknown",
                        names.join(", ")
                    ));
                        let spans: Vec<SourceSpan> =
                            protocols.iter().map(|(_, l)| self.span(*l)).collect();
                        for (p, r) in t.entries() {
                            if r.kind != RouteKind::Connected {
                                let mut s = r.spans.clone();
                                s.extend(spans.iter().cloned());
                                t.insert(
                                    p,
                                    Route::unknown_with(
                                        RouteKind::Static,
                                        rsim_core::ReasonCode::NotCollected,
                                        TABLE_NOT_COLLECTED,
                                        s,
                                    ),
                                );
                            }
                        }
                        for all in ["0.0.0.0/0", "::/0"] {
                            let p: Prefix = all.parse().expect("a valid prefix");
                            if t.get(&p).is_none() {
                                t.insert(
                                    p,
                                    Route::unknown_with(
                                        RouteKind::Static,
                                        rsim_core::ReasonCode::NotCollected,
                                        TABLE_NOT_COLLECTED,
                                        spans.clone(),
                                    ),
                                );
                            }
                        }
                    }
                }
                // Access routes are learned at run time, independently of routing protocols.
                for (v6, present, default) in
                    [(false, collected, "0.0.0.0/0"), (true, collected6, "::/0")]
                {
                    let prefix: Prefix = default.parse().expect("a valid prefix");
                    if present || t.get(&prefix).is_some() {
                        continue;
                    }
                    let spans: Vec<_> = self
                        .cfg
                        .interfaces
                        .iter()
                        .filter(|i| {
                            !i.disabled
                                && i.vrf.as_deref().unwrap_or(VRF) == VRF
                                && i.dynamic
                                    .iter()
                                    .any(|d| super::profile::access_default(d, v6))
                        })
                        .map(|i| self.span(i.lines))
                        .collect();
                    if !spans.is_empty() {
                        if v6 && collected {
                            self.out
                                .unguarded
                                .insert(format!("{VRF} (ipv6)"), TABLE_NOT_COLLECTED.to_string());
                        }
                        t.insert(
                            prefix,
                            Route::unknown_with(
                                RouteKind::Static,
                                rsim_core::ReasonCode::NotCollected,
                                TABLE_NOT_COLLECTED,
                                spans,
                            ),
                        );
                    }
                }
                if collected || collected6 {
                    let mut kept = Fib::new();
                    for (p, r) in t.entries() {
                        if p.is_ipv4() != collected {
                            kept.insert(p, r);
                        }
                    }
                    t = kept;
                }
            }
            if collected || collected6 {
                let mut by_prefix: BTreeMap<Prefix, Vec<&crate::collected::RouteRow>> =
                    BTreeMap::new();
                for r in rib {
                    if let Some(prefix) = r.prefix.value() {
                        by_prefix.entry(prefix).or_default().push(r);
                    }
                }
                let resolver = resolver(&by_prefix, locals, col.routes_v1);
                for (p, rows) in by_prefix {
                    let spans: Vec<SourceSpan> = rows.iter().map(|r| r.span.clone()).collect();
                    let fallback = rows[0];
                    let mut rows = active_rows(&rows, col.routes_v1);
                    // Keep a guard row for an unknown prefix with no active path.
                    if rows.is_empty() {
                        selected_rows.push(fallback);
                    } else {
                        selected_rows.extend(rows.iter().copied());
                    }
                    if rows.iter().any(|r| r.protocol == RouteProtocol::Local)
                        && conflicting_dispositions(&rows, col.routes_v1)
                    {
                        t.insert(
                            p,
                            Route::unknown(
                                RouteKind::Static,
                                "conflicting selected route dispositions",
                                spans,
                            ),
                        );
                        continue;
                    }
                    if null_route(&rows, col.routes_v1) {
                        t.insert(p, Route::new(RouteKind::Null, Vec::new(), spans));
                        continue;
                    }
                    let count = rows.len();
                    rows.retain(|r| !null_route(&[*r], col.routes_v1));
                    let discard = count != rows.len();
                    let Some(first) = rows.first() else {
                        self.note(format!("route {p}: {NO_ACTIVE_HOP}"));
                        t.insert(p, Route::unknown(RouteKind::Static, NO_ACTIVE_HOP, spans));
                        continue;
                    };
                    let kind = match &first.protocol {
                        RouteProtocol::Connected => RouteKind::Connected,
                        RouteProtocol::Local => RouteKind::Local,
                        word => route_kind(
                            word.as_str(),
                            super::profile::LEARNED_WORDS,
                            super::profile::STATIC_WORDS,
                        ),
                    };
                    if kind == RouteKind::Local {
                        t.insert(p, Route::new(kind, Vec::new(), spans));
                        continue;
                    }
                    if v1_no_hop(&rows, col.routes_v1) {
                        self.note(format!("route {p}: {V1_NO_HOP}"));
                        t.insert(
                            p,
                            Route::unknown_with(
                                kind,
                                rsim_core::ReasonCode::NotCollected,
                                V1_NO_HOP,
                                spans,
                            ),
                        );
                        continue;
                    }
                    // A route whose next hop does not resolve stays in the table
                    // with no next hop, so its packets are unknown and do not
                    // fall to a shorter prefix.
                    let Some(paths) = forwarding_paths(&rows) else {
                        self.note(format!("route {p}: {INVALID_GATEWAY}"));
                        t.insert(p, Route::unknown(kind, INVALID_GATEWAY, spans));
                        continue;
                    };
                    let through = through_default(Origin::Collected, self.default_rules());
                    match resolver.resolve(VRF, &paths, through) {
                        Ok((found, more)) => {
                            let hops: Vec<RouteNextHop> = found
                                .iter()
                                .map(|h| self.hop(&h.interface, h.gateway))
                                .collect();
                            let mut all = spans;
                            all.extend(more);
                            t.insert(p, Route::new(kind, hops, all).with_discard(discard));
                        }
                        Err(u) => {
                            self.note(format!("route {p}: {}", u.why));
                            let mut all = spans;
                            all.extend(u.spans);
                            t.insert(p, Route::unknown(kind, u.reason, all));
                        }
                    }
                }
            }
        }
        for (p, r) in locals {
            t.insert(*p, r.clone());
        }
        if (collected || collected6) && unread.is_empty() {
            self.guard(
                &mut t,
                col,
                &selected_rows,
                addrs,
                locals,
                [collected, collected6],
            );
        }
        t
    }

    /// The FIB of a policy route table: its static routes and the local
    /// routes. The gateway of a static route takes the interface of its
    /// connected network. A static route with a gateway on no connected
    /// network is unknown.
    fn table_fib(&mut self, table: &str, addrs: &Addrs, locals: &[(Prefix, Route)]) -> Fib {
        self.out.unguarded.insert(
            format!("table {table}"),
            "policy route table not collected".to_string(),
        );
        let statics: Vec<_> = self
            .cfg
            .static_routes
            .iter()
            .filter(|r| r.table.as_deref() == Some(table))
            .cloned()
            .collect();
        let mut cands = Vec::new();
        for r in &statics {
            for c in self.static_route(r) {
                if c.gateways.is_empty() {
                    cands.push(c);
                    continue;
                }
                let hops: Option<Vec<RouteNextHop>> = c
                    .gateways
                    .iter()
                    .map(|gw| Some(self.hop(&interface_of(addrs, *gw)?, Some(*gw))))
                    .collect();
                let route = match hops {
                    Some(h) => Route::new(c.route.kind, h, c.route.spans.clone()),
                    None => {
                        self.note(format!(
                            "static route {} of table {table}: gateway on no connected network",
                            r.prefix
                        ));
                        Route::new(c.route.kind, Vec::new(), c.route.spans.clone())
                    }
                };
                cands.push(Candidate::new(c.prefix, c.distance, route));
            }
        }
        let mut t = install_with_profile(cands, self.default_rules(), PLATFORM);
        for (p, r) in locals {
            t.insert(*p, r.clone());
        }
        t
    }

    /// The candidates of a static route: one for each next hop, with the
    /// distance of the next hop, else 1. The install stage resolves the
    /// gateway of a `next-hop`. A route that is not fully lowered is one
    /// unknown candidate with the lowest distance of its next hops, so its
    /// packets are unknown and do not fall to a shorter prefix.
    fn static_route(&mut self, r: &crate::vyos::config::StaticRoute) -> Vec<Candidate> {
        let Ok(p) = r.prefix.parse::<Prefix>() else {
            self.note(format!("static route {}: prefix not valid", r.prefix));
            return Vec::new();
        };
        let span = vec![self.span(r.lines)];
        let static_distance = PLATFORM.distance(rsim_routing::Origin::Static);
        let distance_of = |key: &str| r.distances.get(key).copied().unwrap_or(static_distance);
        let keys: Vec<String> = r
            .blackhole
            .then(|| "blackhole".to_string())
            .into_iter()
            .chain(r.interfaces.iter().map(|i| format!("interface {i}")))
            .chain(r.gateways.iter().map(|g| format!("next-hop {g}")))
            .collect();
        let lowest = keys
            .iter()
            .map(|k| distance_of(k.as_str()))
            .min()
            .unwrap_or(static_distance);
        let unknown = |distance: u8| {
            Candidate::new(
                p,
                distance,
                Route::new(RouteKind::Static, Vec::new(), span.clone()),
            )
        };
        if !r.unhandled.is_empty() {
            self.note(format!(
                "static route {}: options not lowered: {}",
                r.prefix,
                r.unhandled.join(", ")
            ));
            return vec![unknown(lowest)];
        }
        let mut out = Vec::new();
        if r.blackhole {
            out.push(Candidate::new(
                p,
                distance_of("blackhole"),
                Route::new(RouteKind::Null, Vec::new(), span.clone()),
            ));
        }
        let mut down = false;
        for i in &r.interfaces {
            if self
                .cfg
                .interfaces
                .iter()
                .any(|x| x.name == *i && x.disabled)
            {
                down = true;
                continue;
            }
            out.push(Candidate::new(
                p,
                distance_of(&format!("interface {i}")),
                Route::new(RouteKind::Static, vec![self.hop(i, None)], span.clone()),
            ));
        }
        for g in &r.gateways {
            let distance = distance_of(&format!("next-hop {g}"));
            match g.parse::<IpAddr>() {
                Ok(gw) => out.push(Candidate::via(
                    p,
                    distance,
                    RouteKind::Static,
                    vec![gw],
                    span.clone(),
                )),
                Err(_) => {
                    self.note(format!("static route {}: gateway {g} not valid", r.prefix));
                    out.push(unknown(distance));
                }
            }
        }
        if out.is_empty() && !down {
            self.note(format!("static route {}: no next hop", r.prefix));
            return vec![unknown(lowest)];
        }
        out
    }

    /// The rules of the zone policy: the forward rules and the rules to the
    /// local zone.
    #[allow(clippy::type_complexity)]
    fn zone_rules(
        &mut self,
        local: Option<&str>,
    ) -> (
        Vec<(ZoneScope, FRule<RuleAction>)>,
        Vec<(ZoneScope, FRule<RuleAction>)>,
    ) {
        let mut forward = Vec::new();
        let mut to_local = Vec::new();
        let zones = self.cfg.zones.clone();
        for to in &zones {
            let out = if to.local || Some(to.name.as_str()) == local {
                &mut to_local
            } else {
                &mut forward
            };
            let mut pairs = Vec::new();
            // The chain `VZONE_<z>` of a zone that is not local jumps to no
            // rule set of a local source zone.
            let from_local = |f: &&crate::vyos::config::ZoneFrom| {
                !to.local && zones.iter().any(|z| z.local && z.name == f.from)
            };
            for f in to.from.iter().filter(|f| !from_local(f)) {
                let scope = ZoneScope::between(&f.from, &to.name);
                for (family, name) in [(Family::V4, &f.ipv4), (Family::V6, &f.ipv6)] {
                    match name {
                        Some(n) => pairs.extend(self.rule_set(family, n, false).into_iter().map(
                            |(ingress, egress, states, r)| {
                                let s = ZoneScope {
                                    ingress,
                                    egress,
                                    states,
                                    ..scope.clone()
                                };
                                (s, r)
                            },
                        )),
                        None => {
                            // No rule set for this family: the zone default.
                            let name =
                                format!("zone {} from {} {family:?} default", to.name, f.from);
                            let r = self.zone_default(to, &name, Some(family));
                            pairs.push((scope.clone(), r));
                        }
                    }
                }
            }
            if !to.local {
                let scope = ZoneScope::between(&to.name, &to.name);
                let name = format!("zone {} intra-zone", to.name);
                let span = self.span(to.lines);
                let r = match &to.intra_zone {
                    Some(Action::Accept) => {
                        FRule::new(name, RulePredicate::exact(Match::any()), RuleAction::Permit)
                            .with_span(span)
                    }
                    Some(Action::Drop | Action::Reject) => {
                        FRule::new(name, RulePredicate::exact(Match::any()), RuleAction::Deny)
                            .with_span(span)
                    }
                    Some(Action::Other(a)) => {
                        self.note(format!("{name}: action {a} not lowered"));
                        FRule::unhandled(name, span)
                    }
                    None => match self.profile.intra_zone_default {
                        Some(a) => {
                            FRule::new(name, RulePredicate::exact(Match::any()), a).with_span(span)
                        }
                        None => {
                            self.note(format!("{name}: action not known"));
                            FRule::unhandled(name, span)
                        }
                    },
                };
                pairs.push((scope, r));
            }
            // The packets of the other source zones: the zone default.
            let scope = ZoneScope {
                from: None,
                to: Some(BTreeSet::from([ZoneId::new(&to.name)])),
                ingress: None,
                egress: None,
                states: None,
            };
            let name = format!("zone {} default", to.name);
            let r = self.zone_default(to, &name, None);
            pairs.push((scope, r));
            out.extend(pairs);
        }
        // Traffic to an interface in no zone enters no zone chain, and the
        // forward hook accepts it.
        let span = self.profile.source.last().cloned();
        let mut r = FRule::new(
            format!("to {NO_ZONE}"),
            RulePredicate::exact(Match::any()),
            RuleAction::Permit,
        );
        if let Some(s) = span {
            r = r.with_span(s);
        }
        forward.push((
            ZoneScope {
                from: None,
                to: Some(BTreeSet::from([ZoneId::new(NO_ZONE)])),
                ingress: None,
                egress: None,
                states: None,
            },
            r,
        ));
        let whole = self.file.span(1, 1);
        if local_zones(self.cfg) > 1 {
            let span = zones
                .iter()
                .filter(|z| z.local)
                .nth(1)
                .map_or_else(|| whole.clone(), |z| self.span(z.lines));
            self.note("more than one local zone, policy to the router not lowered".to_string());
            let name = "more than one local zone".to_string();
            to_local.insert(0, (ZoneScope::default(), FRule::unhandled(name, span)));
        }
        (forward, to_local)
    }

    /// The rules of the global forward filters, and an unhandled rule for each
    /// family with a `forward` node child that the handlers do not read.
    fn forward_filter_rules(&mut self) -> Vec<(ZoneScope, FRule<RuleAction>)> {
        let mut out = Vec::new();
        let whole = self.file.span(1, 1);
        for f in self.cfg.forward_unhandled.clone() {
            self.note(format!("global {f:?} forward node not lowered"));
            out.push((
                ZoneScope::default(),
                unhandled_in(f, format!("firewall {f:?} forward"), whole.clone()),
            ));
        }
        for rs in self.cfg.forward_filters.clone() {
            for (ingress, egress, states, r) in self.rules_of(&rs, false) {
                let s = ZoneScope {
                    ingress,
                    egress,
                    states,
                    ..ZoneScope::default()
                };
                out.push((s, r));
            }
        }
        out
    }

    /// The rules of the global input filters, and an unhandled rule for each
    /// family with an `input` node child that the handlers do not read.
    fn input_filter_rules(&mut self) -> Vec<(ZoneScope, FRule<RuleAction>)> {
        let mut out = Vec::new();
        let whole = self.file.span(1, 1);
        for f in self.cfg.input_unhandled.clone() {
            self.note(format!("global {f:?} input node not lowered"));
            out.push((
                ZoneScope::default(),
                unhandled_in(f, format!("firewall {f:?} input"), whole.clone()),
            ));
        }
        for rs in self.cfg.input_filters.clone() {
            for (ingress, egress, states, r) in self.rules_of(&rs, false) {
                if egress.is_none() {
                    let s = ZoneScope {
                        ingress,
                        states,
                        ..ZoneScope::default()
                    };
                    out.push((s, r));
                }
            }
        }
        out
    }

    /// The rules of the packets of the router to the other zones, from the
    /// chain `VZONE_<local>_OUT` of the `vyos-1x` template
    /// `data/templates/firewall/nftables-zone.j2`: the rule set of `zone <z>
    /// from <local>` of each family for the packets to the interfaces of the
    /// zone `z`, then the default action of the local zone for each other
    /// packet.
    fn zone_out_rules(&mut self, local: &str) -> Vec<(ZoneScope, FRule<RuleAction>)> {
        let zones = self.cfg.zones.clone();
        let mut out = Vec::new();
        if local_zones(self.cfg) > 1 {
            let span = zones
                .iter()
                .filter(|z| z.local)
                .nth(1)
                .map_or_else(|| self.file.span(1, 1), |z| self.span(z.lines));
            let name = "more than one local zone".to_string();
            out.push((ZoneScope::default(), FRule::unhandled(name, span)));
        }
        for to in zones.iter().filter(|z| !z.local) {
            let Some(f) = to.from.iter().find(|f| f.from == local) else {
                continue;
            };
            let scope = ZoneScope {
                to: Some(BTreeSet::from([ZoneId::new(&to.name)])),
                ..ZoneScope::default()
            };
            for (family, name) in [(Family::V4, &f.ipv4), (Family::V6, &f.ipv6)] {
                let Some(n) = name else {
                    continue;
                };
                for (ingress, egress, states, r) in self.rule_set(family, n, true) {
                    if ingress.is_none() {
                        let s = ZoneScope {
                            egress,
                            states,
                            ..scope.clone()
                        };
                        out.push((s, r));
                    }
                }
            }
        }
        if let Some(z) = zones.iter().find(|z| z.name == local) {
            let name = format!("zone {local} default");
            let r = self.zone_default(z, &name, None);
            out.push((ZoneScope::default(), r));
        }
        out
    }

    /// The rules of [`Self::zone_out_rules`] with a local zone, `None` with
    /// no local zone. With no local zone, `VYOS_ZONE_OUTPUT` jumps to no
    /// chain and accepts each packet.
    fn zone_out_or_none(
        &mut self,
        local: Option<&str>,
    ) -> Option<Vec<(ZoneScope, FRule<RuleAction>)>> {
        local.map(|z| self.zone_out_rules(z))
    }

    /// The rules of the global output filters, and an unhandled rule for
    /// each family with an `output` node that the handlers do not read.
    fn output_rules(&mut self) -> Vec<(ZoneScope, FRule<RuleAction>)> {
        let mut out = Vec::new();
        let whole = self.file.span(1, 1);
        for f in self.cfg.output_unhandled.clone() {
            self.note(format!("global {f:?} output node not lowered"));
            out.push((
                ZoneScope::default(),
                unhandled_in(f, format!("firewall {f:?} output"), whole.clone()),
            ));
        }
        for rs in self.cfg.output_filters.clone() {
            for (ingress, egress, states, r) in self.rules_of(&rs, true) {
                if ingress.is_none() {
                    let s = ZoneScope {
                        egress,
                        states,
                        ..ZoneScope::default()
                    };
                    out.push((s, r));
                }
            }
        }
        out
    }

    /// The actions of the global state policy. A state with no action goes
    /// on to the zone policy.
    fn state_actions(&mut self) -> StateActions {
        let sp = self.cfg.state_policy.clone();
        let mut one = |state: &str, a: &Option<Action>| match a {
            None => StateAction::Continue,
            Some(Action::Accept) => StateAction::Accept,
            Some(Action::Drop | Action::Reject) => StateAction::Drop,
            Some(Action::Other(x)) => {
                self.note(format!("state-policy {state}: action {x} not lowered"));
                StateAction::Unknown
            }
        };
        StateActions {
            established: one("established", &sp.established),
            related: one("related", &sp.related),
            invalid: one("invalid", &sp.invalid),
            first_packet: super::profile::FIRST_PACKET,
        }
    }

    fn zone_default(
        &mut self,
        zone: &crate::vyos::config::Zone,
        name: &str,
        family: Option<Family>,
    ) -> FRule<RuleAction> {
        let span = self.span(zone.lines);
        let action = match &zone.default_action {
            Some(Action::Accept) => RuleAction::Permit,
            Some(Action::Drop | Action::Reject) => RuleAction::Deny,
            Some(Action::Other(a)) => {
                self.note(format!("{name}: action {a} not lowered"));
                return match family {
                    Some(f) => unhandled_in(f, name.to_string(), span),
                    None => FRule::unhandled(name.to_string(), span),
                };
            }
            None => self.profile.firewall_default,
        };
        FRule::new(
            name.to_string(),
            RulePredicate::exact(family_match(family)),
            action,
        )
        .with_span(span)
    }

    /// The rules of a rule set, with its default action as the last rule.
    /// Each rule has the ingress and the egress interfaces of its
    /// `inbound-interface` and `outbound-interface` options. With `local`,
    /// the rules are for the packets of the router, which have no inbound
    /// interface: a rule with a negated inbound interface has no ingress
    /// interfaces, and a rule with another inbound interface is left out.
    fn rule_set(&mut self, family: Family, name: &str, local: bool) -> Vec<ScopedRule> {
        let Some(rs) = self.cfg.rule_set(family, name).cloned() else {
            let msg = format!("rule set {name} does not exist");
            self.note(msg.clone());
            return vec![(
                None,
                None,
                None,
                unhandled_in(family, msg, self.file.span(1, 1)),
            )];
        };
        self.rules_of(&rs, local)
    }

    /// The rules of the rule set `rs`, with its default action as the last
    /// rule, as for [`Self::rule_set`].
    fn rules_of(&mut self, rs: &crate::vyos::config::RuleSet, local: bool) -> Vec<ScopedRule> {
        let (family, name) = (rs.family, rs.name.as_str());
        let mut out = Vec::new();
        for r in rs.rules.iter().filter(|r| !r.disabled) {
            let rname = format!("{name}/{}", r.number);
            let span = self.span(r.lines);
            let mut m = r.matches.clone();
            let states = match conn_states(&m.state) {
                Ok(s) => {
                    m.state.clear();
                    s
                }
                Err(e) => {
                    self.note(format!("{rname}: state {e} not lowered"));
                    None
                }
            };
            let mut scope =
                |name: &mut Option<String>, group: &mut Option<String>| match interface_set(
                    self.cfg,
                    name.as_deref(),
                    group.as_deref(),
                ) {
                    Ok(set) => {
                        *name = None;
                        *group = None;
                        set
                    }
                    Err(why) => {
                        self.note(format!("{rname}: {why}"));
                        None
                    }
                };
            let negated = m
                .inbound_interface
                .as_deref()
                .or(m.inbound_group.as_deref())
                .is_some_and(|n| n.starts_with('!'));
            let ingress = scope(&mut m.inbound_interface, &mut m.inbound_group);
            let egress = scope(&mut m.outbound_interface, &mut m.outbound_group);
            let ingress = match ingress {
                Some(_) if local && negated => None,
                Some(_) if local => continue,
                x => x,
            };
            let p = self.predicate(&m, &r.unhandled, Some(family), &rname);
            let action = match r.action {
                Some(Action::Accept) => RuleAction::Permit,
                Some(Action::Drop | Action::Reject) => RuleAction::Deny,
                ref a => {
                    self.note(format!("{rname}: action {a:?} not lowered"));
                    // An unsupported action qualifies every possible match.
                    // Its scope is the upper bound, even for an unknown option.
                    let within = RulePredicate::exact(p.upper().clone());
                    out.push((
                        ingress,
                        egress,
                        states,
                        FRule::unhandled_within(rname, within, span),
                    ));
                    continue;
                }
            };
            let rule =
                if r.unknown_set || r.translation_address.is_some() || r.translation_port.is_some()
                {
                    self.note(format!("{rname}: rule action not known"));
                    FRule::unhandled_within(rname, p, span)
                } else {
                    FRule::new(rname, p, action).with_span(span)
                };
            out.push((ingress, egress, states, rule));
        }
        let dname = format!("{name}/default");
        let span = self.span(rs.lines);
        let all = RulePredicate::exact(family_match(Some(family)));
        let rule = match rs.default_action {
            Some(Action::Accept) => FRule::new(dname, all, RuleAction::Permit).with_span(span),
            Some(Action::Drop | Action::Reject) => {
                FRule::new(dname, all, RuleAction::Deny).with_span(span)
            }
            _ => {
                self.note(format!("{dname}: default action not known"));
                unhandled_in(family, dname, span)
            }
        };
        out.push((None, None, None, rule));
        out
    }

    /// The predicate of a rule. An option that cannot be lowered gives match
    /// bounds: the rule matches nothing for certain, and at most the packets
    /// of its other options.
    fn predicate(
        &mut self,
        m: &RuleMatch,
        unhandled: &[String],
        family: Option<Family>,
        name: &str,
    ) -> RulePredicate {
        let (mut members, mut unsupported): (Vec<_>, Vec<_>) =
            unhandled.iter().cloned().partition(|key| {
                matches!(
                    key.as_str(),
                    "source address" | "destination address" | "source port" | "destination port"
                )
            });
        let mut upper = family_match(family);
        // A malformed value of a supported field is missing data.
        match protocol(m.protocol.as_deref()) {
            Ok(value) => upper.protocol = value,
            Err(_) => unsupported.push("protocol".into()),
        }
        for (role, side, ip, port) in [
            ("source", &m.source, &mut upper.src_ip, &mut upper.src_port),
            (
                "destination",
                &m.destination,
                &mut upper.dst_ip,
                &mut upper.dst_port,
            ),
        ] {
            match self.side_addr(side, family) {
                Ok(Some(value)) => *ip = value,
                Ok(None) => {}
                Err(_) => members.push(match (&side.address_group, &side.network_group) {
                    (Some(g), None) => crate::rule_group("address group", g),
                    (None, Some(g)) => crate::rule_group("network group", g),
                    _ => format!("{role} address"),
                }),
            }
            match self.side_port(side) {
                Ok(value) => *port = value,
                Err(_) => members.push(match &side.port_group {
                    Some(g) => crate::rule_group("port group", g),
                    None => format!("{role} port"),
                }),
            }
        }
        if m.inbound_interface.is_some() || m.inbound_group.is_some() {
            members.push("inbound-interface".into());
        }
        if m.outbound_interface.is_some() || m.outbound_group.is_some() {
            members.push("outbound-interface".into());
        }
        if let Some(ty) = &m.icmp_type_name {
            // Both the IPv4 and IPv6 nftables type expressions restrict
            // the protocol even when the rule has no explicit protocol.
            let (key, protocol, number) = if family == Some(Family::V6) {
                (
                    "icmpv6",
                    rsim_core::PROTO_ICMPV6,
                    super::profile::icmpv6_type(ty),
                )
            } else {
                ("icmp", rsim_core::PROTO_ICMP, super::profile::icmp_type(ty))
            };
            if matches!(m.protocol.as_deref(), None | Some("all")) {
                upper.protocol = ValueCond::one(protocol);
            }
            if let Some(n) = number {
                upper.icmp_type = ValueCond::one(n);
            } else {
                unsupported.push(format!("{key} type-name"));
            }
        }
        if !m.state.is_empty() {
            unsupported.push("state".into());
        }
        if members.is_empty() && unsupported.is_empty() {
            RulePredicate::exact(upper)
        } else {
            let problems = unsupported
                .iter()
                .chain(&members)
                .map(String::as_str)
                .collect::<Vec<_>>();
            self.note(format!("{name}: match bounds for {}", problems.join(", ")));
            let nothing = MatchFields {
                src_ip: AddrCond::In(Vec::new()),
                ..MatchFields::any()
            };
            let mut predicate = RulePredicate::bounded(nothing, upper);
            if !unsupported.is_empty() {
                predicate = predicate.with_unsupported_option(unsupported.join(", "));
            }
            if !members.is_empty() {
                predicate = predicate.with_unknown_members(members.join(", "));
            }
            predicate
        }
    }

    /// The addresses of a side. The groups of an IPv6 rule are the
    /// `ipv6-address-group` and `ipv6-network-group` groups.
    fn side_addr(&self, s: &Side, family: Option<Family>) -> Result<Option<AddrCond>, String> {
        let mut items: Vec<String> = Vec::new();
        let mut any = false;
        if let Some(a) = &s.address {
            items.push(a.clone());
            any = true;
        }
        let (addresses, networks) = match family {
            Some(Family::V6) => (&self.cfg.ipv6_address_groups, &self.cfg.ipv6_network_groups),
            _ => (&self.cfg.address_groups, &self.cfg.network_groups),
        };
        for (g, map) in [(&s.address_group, addresses), (&s.network_group, networks)] {
            if let Some(g) = g {
                if any {
                    return Err("an address and a group".into());
                }
                any = true;
                items.extend(
                    map.get(g)
                        .ok_or_else(|| format!("group {g} does not exist"))?
                        .clone()?,
                );
            }
        }
        if !any {
            return Ok(None);
        }
        let mut prefixes = Vec::new();
        for i in items {
            prefixes.extend(address_spec(&i)?);
        }
        Ok(Some(AddrCond::In(prefixes)))
    }

    fn side_port(&self, s: &Side) -> Result<PortCond, String> {
        let mut items: Vec<String> = Vec::new();
        if let Some(p) = &s.port {
            items.extend(p.split(',').map(str::to_string));
        }
        if let Some(g) = &s.port_group {
            items.extend(
                self.cfg
                    .port_groups
                    .get(g)
                    .ok_or_else(|| format!("port group {g} does not exist"))?
                    .clone()?,
            );
        }
        if s.port.is_none() && s.port_group.is_none() {
            return Ok(PortCond::Any);
        }
        let mut ranges = Vec::new();
        for i in items {
            let i = i.trim();
            let (a, b) = i.split_once('-').unwrap_or((i, i));
            let a: u16 = a.parse().map_err(|_| format!("port {i}"))?;
            let b: u16 = b.parse().map_err(|_| format!("port {i}"))?;
            if a > b {
                return Err(format!("invalid port range {i}"));
            }
            ranges.push((a, b));
        }
        Ok(PortCond::In(ranges))
    }
}

/// A rule with its ingress and egress interfaces and its connection states.
type ScopedRule = (
    Option<BTreeSet<InterfaceId>>,
    Option<BTreeSet<InterfaceId>>,
    Option<BTreeSet<ConnState>>,
    FRule<RuleAction>,
);

/// The connection states of the `state` option of a rule, `None` for no
/// option. `Err` names a state that is not known.
fn conn_states(names: &[String]) -> Result<Option<BTreeSet<ConnState>>, String> {
    if names.is_empty() {
        return Ok(None);
    }
    names
        .iter()
        .map(|n| match n.as_str() {
            "new" => Ok(ConnState::New),
            "established" => Ok(ConnState::Established),
            "related" => Ok(ConnState::Related),
            "invalid" => Ok(ConnState::Invalid),
            other => Err(other.to_string()),
        })
        .collect::<Result<BTreeSet<_>, _>>()
        .map(Some)
}

/// The interfaces of the device that an `inbound-interface` or
/// `outbound-interface` option matches, `None` with no option, or why the
/// lowering does not read the option. vyos-1x `python/vyos/nat.py`
/// (`parse_nat_rule`) and the firewall rules write `name <n>` as `iifname
/// {<n>}` and `group <g>` as `iifname @I_<g>`, and a leading `!` as `!=`.
/// A name with one `*` at its end matches each name with the text before
/// it (`interface-definitions/include/firewall/match-interface.xml.i`). The
/// set `I_<g>` of `data/templates/firewall/nftables-defines.j2` holds the
/// `interface` names of the group and of its `include` groups.
fn interface_set(
    cfg: &Config,
    name: Option<&str>,
    group: Option<&str>,
) -> Result<Option<BTreeSet<InterfaceId>>, String> {
    let (spec, is_group) = match (name, group) {
        (None, None) => return Ok(None),
        (Some(n), None) => (n, false),
        (None, Some(g)) => (g, true),
        (Some(_), Some(_)) => return Err("interface name and group".to_string()),
    };
    let (negated, spec) = match spec.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, spec),
    };
    let set = if is_group {
        match cfg.interface_groups.get(spec) {
            None => return Err(format!("interface group {spec} does not exist")),
            Some(Err(why)) => return Err(why.clone()),
            Some(Ok(members)) => {
                let mut set = BTreeSet::new();
                for m in members {
                    set.extend(interfaces_named(cfg, m)?);
                }
                set
            }
        }
    } else {
        interfaces_named(cfg, spec)?
    };
    if !negated {
        return Ok(Some(set));
    }
    Ok(Some(
        cfg.interfaces
            .iter()
            .map(|i| InterfaceId::new(&i.name))
            .filter(|i| !set.contains(i))
            .collect(),
    ))
}

/// The interfaces of the device that the interface name `n` matches: the
/// interface `n`, or with one `*` at the end, each interface whose name
/// starts with the text before it.
fn interfaces_named(cfg: &Config, n: &str) -> Result<BTreeSet<InterfaceId>, String> {
    if n == "any" {
        return Err("interface name any not lowered".to_string());
    }
    if cfg.interfaces.iter().any(|i| i.vrf.as_deref() == Some(n)) {
        return Err(format!("VRF name {n} not lowered"));
    }
    match n.split_once('*') {
        None => Ok(BTreeSet::from([InterfaceId::new(n)])),
        Some((prefix, "")) => Ok(cfg
            .interfaces
            .iter()
            .filter(|i| i.name.starts_with(prefix))
            .map(|i| InterfaceId::new(&i.name))
            .collect()),
        Some(_) => Err(format!("interface name {n} not lowered")),
    }
}

/// The number of zones with `local-zone`.
fn local_zones(cfg: &Config) -> usize {
    cfg.zones.iter().filter(|z| z.local).count()
}

/// A match of all packets of a family, or of all packets.
/// An unhandled rule for the packets of one address family.
/// The route table `t` of the action `set table` of a policy route rule,
/// or why the lowering does not read it ([`super::profile::PBR_TABLES`]).
fn pbr_table<'t>(t: &'t str, cfg: &Config) -> Result<&'t str, String> {
    match t.parse::<u32>() {
        Ok(n) if !super::profile::PBR_TABLES.contains(&n) => {
            Err(format!("route table {t} outside the policy route tables"))
        }
        Ok(_) if cfg.vrf_tables.iter().any(|v| v == t) => Err(format!("route table {t} of a VRF")),
        Ok(_) if cfg.vrf_without_table => Err(format!("route table {t} with a VRF with no table")),
        Ok(_) => Ok(t),
        Err(_) => Err("action not a route table".to_string()),
    }
}

fn unhandled_in<A>(family: Family, name: String, span: SourceSpan) -> FRule<A> {
    FRule::unhandled_within(name, RulePredicate::exact(family_match(Some(family))), span)
}

fn family_match(family: Option<Family>) -> MatchFields {
    let all = |s: &str| AddrCond::In(vec![s.parse().expect("a valid prefix")]);
    match family {
        Some(Family::V4) => MatchFields {
            src_ip: all("0.0.0.0/0"),
            ..MatchFields::any()
        },
        Some(Family::V6) => MatchFields {
            src_ip: all("::/0"),
            ..MatchFields::any()
        },
        None => MatchFields::any(),
    }
}

fn protocol(p: Option<&str>) -> Result<ValueCond, String> {
    let set = |v: &[u8]| Ok(ValueCond::In(v.iter().copied().collect()));
    match p {
        None | Some("all") => Ok(ValueCond::Any),
        Some("tcp") => set(&[6]),
        Some("udp") => set(&[17]),
        Some("tcp_udp") => set(&[6, 17]),
        Some("icmp") => set(&[1]),
        Some("ipv6-icmp" | "icmpv6") => set(&[58]),
        Some("gre") => set(&[47]),
        Some("esp") => set(&[50]),
        Some(other) => other
            .parse::<u8>()
            .map(|n| ValueCond::In([n].into_iter().collect()))
            .map_err(|_| format!("protocol {other}")),
    }
}

/// The prefixes of an address, a prefix or a range `a-b`.
fn address_spec(s: &str) -> Result<Vec<Prefix>, String> {
    if s.starts_with('!') {
        return Err(format!("negated address {s}"));
    }
    if let Some((a, b)) = s.split_once('-') {
        let a: IpAddr = a.parse().map_err(|_| format!("address {s}"))?;
        let b: IpAddr = b.parse().map_err(|_| format!("address {s}"))?;
        return range_prefixes(a, b).ok_or_else(|| format!("address range {s}"));
    }
    s.parse::<Prefix>()
        .map(|p| vec![p])
        .map_err(|_| format!("address {s}"))
}

/// The smallest set of prefixes that covers the addresses from `a` to `b`.
fn range_prefixes(a: IpAddr, b: IpAddr) -> Option<Vec<Prefix>> {
    let (lo, hi, bits, v4) = match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => (
            u128::from(u32::from(x)),
            u128::from(u32::from(y)),
            32u32,
            true,
        ),
        (IpAddr::V6(x), IpAddr::V6(y)) => (u128::from(x), u128::from(y), 128u32, false),
        _ => return None,
    };
    if lo > hi {
        return None;
    }
    let mut out = Vec::new();
    let mut cur = lo;
    loop {
        let mut size = if cur == 0 {
            bits
        } else {
            cur.trailing_zeros().min(bits)
        };
        while size > 0 && (size >= 128 || cur + ((1u128 << size) - 1) > hi) {
            size -= 1;
        }
        let addr = if v4 {
            IpAddr::V4(std::net::Ipv4Addr::from(u32::try_from(cur).ok()?))
        } else {
            IpAddr::V6(std::net::Ipv6Addr::from(cur))
        };
        out.push(Prefix::new(addr, u8::try_from(bits - size).ok()?));
        let step = if size >= 128 {
            return Some(out);
        } else {
            1u128 << size
        };
        match cur.checked_add(step) {
            Some(n) if n <= hi => cur = n,
            _ => break,
        }
    }
    Some(out)
}

const INVALID_GATEWAY: &str = "the next hop is not an IP address";

fn path_of(r: &crate::collected::RouteRow) -> Option<Path> {
    let gateway = match &r.next_hop {
        Some(g) => Some(g.value()?),
        None => None,
    };
    Some(Path {
        interface: r.interface.as_deref().map(str::to_string),
        gateway,
        vrf: None,
    })
}

/// The reason of a route whose rows all have the `active` flag false.
const NO_ACTIVE_HOP: &str = "each next hop of the route has active false";

/// The rows of a route without the rows whose `active` flag is false. A
/// row with no `active` flag stays.
fn active_rows<'a>(
    rows: &[&'a crate::collected::RouteRow],
    v1: bool,
) -> Vec<&'a crate::collected::RouteRow> {
    let mut active: Vec<_> = rows
        .iter()
        .copied()
        .filter(|r| r.active != Some(false))
        .collect();
    if active.iter().any(|r| null_route(&[*r], v1)) && !null_route(&active, v1) {
        let best = active.iter().filter_map(|r| r.distance).min();
        active.retain(|r| r.distance.is_none() || r.distance == best);
        active.sort_by_key(|r| null_route(&[*r], v1));
    }
    active
}

fn conflicting_dispositions(rows: &[&crate::collected::RouteRow], v1: bool) -> bool {
    let disposition =
        |r: &crate::collected::RouteRow| (r.protocol == RouteProtocol::Local, null_route(&[r], v1));
    rows.windows(2)
        .any(|pair| disposition(pair[0]) != disposition(pair[1]))
}

/// True when each row of a route is a next hop with no gateway that
/// discards the packets: its kind is a word of `NULL_HOPS` of
/// `vyos/profile.rs`, or in a row of a routes table of version 1 (`v1`)
/// its interface is such a word.
fn null_route(rows: &[&crate::collected::RouteRow], v1: bool) -> bool {
    !rows.is_empty()
        && rows.iter().all(|r| {
            let word = if v1 { &r.interface } else { &r.kind };
            r.next_hop.is_none()
                && word
                    .as_deref()
                    .is_some_and(|w| super::profile::NULL_HOPS.contains(&w))
        })
}

/// The reason of a route of a routes table of version 1 whose rows have no
/// next hop and no interface. Version 1 has no column `kind`, so such a row
/// can be a next hop that discards the packets.
const V1_NO_HOP: &str =
    "no next hop and no interface in a routes table of version 1, which has no kind of next hop";

/// True for a route of a routes table of version 1 (`v1`) whose rows have
/// no next hop and no interface.
fn v1_no_hop(rows: &[&crate::collected::RouteRow], v1: bool) -> bool {
    v1 && !rows.is_empty()
        && rows
            .iter()
            .all(|r| r.next_hop.is_none() && r.interface.is_none())
}

/// FRR lists a recursive gateway before the paths that resolve it. When
/// interfaces are present, only those paths decide forwarding. An invalid
/// gateway on any forwarding path leaves the prefix unresolved.
fn forwarding_paths(rows: &[&crate::collected::RouteRow]) -> Option<Vec<Path>> {
    let resolved = rows.iter().any(|r| r.interface.is_some());
    rows.iter()
        .copied()
        .filter(|r| !resolved || r.interface.is_some())
        .map(path_of)
        .collect()
}

/// The collected routes of the main VRF and the addresses of the device for
/// the resolution of a next hop: a local route gives no next hop.
fn resolver(
    by_prefix: &BTreeMap<Prefix, Vec<&crate::collected::RouteRow>>,
    locals: &[(Prefix, Route)],
    v1: bool,
) -> Resolver {
    let mut out = Resolver::new();
    for (p, r) in locals {
        out.add(VRF, *p, Target::Local, r.spans.clone());
    }
    for (&p, rows) in by_prefix {
        let spans: Vec<SourceSpan> = rows.iter().map(|r| r.span.clone()).collect();
        let active = active_rows(rows, v1);
        let target = if active.is_empty() || conflicting_dispositions(&active, v1) {
            Target::Unknown
        } else if active[0].protocol == RouteProtocol::Local {
            Target::Local
        } else if null_route(&active, v1) {
            Target::Null
        } else {
            forwarding_paths(&active).map_or(Target::Unknown, Target::Paths)
        };
        out.add(VRF, p, target, spans);
    }
    out
}

fn translation_port(
    r: &super::config::Rule,
    name: &str,
    default: rsim_functions::PortTranslation,
) -> Result<rsim_functions::PortTranslation, String> {
    // vyos-1x `src/conf_mode/nat.py` refuses a translation port
    // with a protocol other than `tcp`, `udp` and `tcp_udp`.
    match r.translation_port.as_deref() {
        None => Ok(default),
        Some(t) => match r.matches.protocol.as_deref() {
            Some("tcp" | "udp" | "tcp_udp") => match t.parse::<u16>() {
                Ok(0) => Err(format!("{name}: translation port {t} not lowered")),
                Ok(p) => Ok(rsim_functions::PortTranslation::To(p)),
                Err(_) if t.contains('-') => {
                    Err(format!("{name}: translation port range {t} not lowered"))
                }
                Err(_) => Err(format!("{name}: translation port {t} not lowered")),
            },
            Some(_) | None => Err(format!(
                "{name}: translation port with no tcp or udp protocol"
            )),
        },
    }
}

/// The release changes only a bare prefix with a fixed translation port.
/// A rule with a matching address uses a map, and a single target address
/// has its own port syntax.
fn nat_rule(
    name: String,
    predicate: RulePredicate,
    mut action: NatAction,
    span: SourceSpan,
    side: &Side,
    col: &Collected,
    default: rsim_functions::PortTranslation,
) -> FRule<NatAction> {
    if let NatAction::TranslatePrefix { port, .. } = &mut action
        && matches!(port, rsim_functions::PortTranslation::To(_))
        && side.address.is_none()
        && let Some((version, source)) = &col.vyos_version
        && super::profile::bare_prefix_omits_port(version)
    {
        *port = default;
        return FRule::new(name, predicate, action)
            .with_span(span)
            .with_span(source.clone());
    }
    FRule::new(name, predicate, action).with_span(span)
}

/// Parses a VyOS NAT translation address: a single IP, an inclusive range
/// `start-end`, or a CIDR prefix `addr/len`.
fn vyos_nat_action(text: &str, port: rsim_functions::PortTranslation) -> Option<NatAction> {
    if let Ok(addr) = text.parse::<IpAddr>() {
        return Some(NatAction::Translate { addr, port });
    }
    if let Some((a, b)) = text.split_once('-') {
        let start = a.trim().parse::<IpAddr>().ok()?;
        let end = b.trim().parse::<IpAddr>().ok()?;
        if start.is_ipv4() != end.is_ipv4() || start > end {
            return None;
        }
        return if start == end {
            Some(NatAction::Translate { addr: start, port })
        } else {
            Some(NatAction::TranslatePool { start, end, port })
        };
    }
    // vyos-1x python/vyos/nat.py emits a prefix map for a network.
    let prefix = text.parse::<Prefix>().ok()?;
    Some(if prefix == Prefix::host(prefix.addr()) {
        NatAction::Translate {
            addr: prefix.addr(),
            port,
        }
    } else {
        NatAction::TranslatePrefix { prefix, port }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_range_gives_the_covering_prefixes() {
        let p = |v: Vec<Prefix>| {
            v.iter()
                .map(|p| format!("{}/{}", p.addr(), p.len()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            p(address_spec("192.0.2.20-192.0.2.23").unwrap()),
            ["192.0.2.20/30"]
        );
        assert_eq!(
            p(address_spec("192.0.2.1-192.0.2.6").unwrap()),
            [
                "192.0.2.1/32",
                "192.0.2.2/31",
                "192.0.2.4/31",
                "192.0.2.6/32"
            ]
        );
        assert_eq!(p(address_spec("192.0.2.9").unwrap()), ["192.0.2.9/32"]);
        assert!(address_spec("!192.0.2.9").is_err());
        assert!(address_spec("192.0.2.9-192.0.2.1").is_err());
    }

    #[test]
    fn a_neighbour_row_is_an_arp_row_with_the_vlan_of_its_subinterface() {
        let row = |iface: &str, ip: &str, mac: &str, i| crate::collected::NeighbourRow {
            interface: iface.into(),
            ip: ip.into(),
            mac: Some(mac.into()),
            state: Some("REACHABLE".into()),
            span: crate::collected::row_span("r1", "neighbours", "b1", i),
        };
        let col = Collected {
            neighbours: vec![
                row("eth0", "192.0.2.20", "00:00:5e:00:53:20", 0),
                row("eth0.10", "192.0.2.30", "00:00:5e:00:53:30", 1),
            ],
            ..Collected::default()
        };
        let s = link_summary("r1", "r1/config".into(), &Config::default(), &col);
        let arp: Vec<(Option<u16>, String, String)> = s
            .arp
            .iter()
            .map(|(v, a, m, _)| (*v, a.to_string(), format!("{m:?}")))
            .collect();
        assert_eq!(
            arp,
            [
                (None, "192.0.2.20".into(), "00:00:5e:00:53:20".into()),
                (Some(10), "192.0.2.30".into(), "00:00:5e:00:53:30".into()),
            ]
        );
        assert!(s.sightings.is_empty());
    }

    #[test]
    fn an_unhandled_rule_of_an_ipv4_rule_set_holds_only_ipv4_packets() {
        let mut v: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../tests/fixtures/vyos/r1-config.json"))
                .unwrap();
        v["firewall"]["ipv4"]["name"]["WAN-LAN"]["rule"]["7"] =
            serde_json::json!({"action": "jump", "jump-target": "X"});
        let doc = crate::read_json(&serde_json::to_vec(&v).unwrap()).unwrap();
        let cfg = crate::vyos::read(&doc);
        let profile = crate::vyos::profile();
        let bgp = BTreeMap::new();
        let mut l = L {
            dev: "r1",
            file: "r1/config".into(),
            profile: &profile,
            cfg: &cfg,
            pass: &crate::scenario::Pass::Snapshot,
            bgp: &bgp,
            gates: Vec::new(),
            iface_gates: Vec::new(),
            source_gaps: BTreeMap::new(),
            out: Lowered::default(),
        };
        let rules = l.rule_set(Family::V4, "WAN-LAN", false);
        let r = rules.iter().find(|r| r.3.name == "WAN-LAN/7").unwrap();
        assert_eq!(
            r.3.body,
            rsim_functions::RuleBody::UnhandledWithin {
                within: RulePredicate::exact(family_match(Some(Family::V4))),
            }
        );
    }
}
