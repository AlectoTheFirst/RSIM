//! Lowering of an IOS-XR running config and its collected sections into the
//! layer 3 function instances of a router: the interfaces with their VRFs,
//! the input and output ACLs, the QoS policies, the route table of each VRF,
//! the next-hop resolution through ARP, the HSRP and VRRP groups, and the hand-off
//! and the egress of each port with a link. Gives the summary of the router
//! for the link join too.

use crate::source::SourceFile;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use rsim_core::{
    FieldValue, FunctionId, InterfaceId, Mac, MacCond, MatchFields, NeighbourTarget, ObjectId,
    PortCond, Prefix, Rewrite, RulePredicate, SourceSpan, VlanTag, VrfId,
};
use rsim_engine::EdgeInterface;
use rsim_functions::{
    AclMatch, Egress, EgressMode, Fib, Ingress, Layer3HandOff, Link, LinkEnd, LinkFacts, Neighbour,
    NextHopResolution, Route, RouteKind, RouteLookup, RouteNextHop, RouteProtocol, Rule as FRule,
    RuleAction, Tag, VendorProfile, VrfSelection,
};

use rsim_functions::forwarding::{IpIngress, IpProcessing};

use super::config::{Config, Interface};
use super::profile::{
    ALL_IPV4, CONNECTED_CODE, DEFAULT_VRF, HSRP_ACTIVE, HSRP_NOT_ACTIVE, LOCAL_CODE,
    UP_WITHOUT_SHUTDOWN, VRRP_MASTER, VRRP_NOT_MASTER,
};
use super::state::{self, HsrpRow, Rib, RoutePath, Section, UnreadRoute};
use crate::collected::ROUTES_NOT_READ;
use crate::links::{External, Summary, VlanAddrs};
use crate::nxos;
use crate::nxos::config::{Ace, AclAction, AddrSpec, Lines, PortSpec};
use crate::nxos::lower::{L, iface_addr};
use crate::resolve::{Origin, Path, Resolver, Target, through_default};
use crate::route_tables::{TABLE_NOT_COLLECTED, route_kind};
use crate::vyos::Lowered;
use rsim_routing::{Candidate, Platform, install};

/// The protocol word of the shared ACL functions for all IPv4 protocols.
const SHARED_ALL_IP: &str = "ip";

/// A layer 3 interface that is lowered, in the form of the shared ACL
/// functions.
pub(crate) struct Port {
    pub(crate) i: nxos::config::Interface,
    /// Per-family IP admission when the vendor supplies this evidence.
    pub(crate) processing: Option<(IpProcessing, IpProcessing)>,
    /// A fixed peer on a point-to-point interface needs no ARP or ND.
    pub(crate) peer: Option<String>,
    /// The span of its record in `show interfaces`.
    pub(crate) state: Option<SourceSpan>,
    pub(crate) oper_up: Option<bool>,
    /// The VLAN of `encapsulation dot1q` of a sub-interface with one tag.
    pub(crate) dot1q: Option<u16>,
    /// The outer tag and the inner tag of a sub-interface with
    /// `second-dot1q`.
    pub(crate) qinq: Option<(VlanTag, VlanTag)>,
    /// The IPv6 addresses of the config.
    pub(crate) ipv6: Vec<String>,
    /// The MAC of `show interfaces`.
    pub(crate) mac: Option<Mac>,
}

impl Port {
    /// Include the observation that supplied a dynamic address.
    fn address_spans(&self, l: &L, lines: Lines) -> Vec<SourceSpan> {
        let mut spans = vec![l.span(lines)];
        if let Some((IpProcessing::Observed(rows), _)) = &self.processing {
            spans.extend(rows.iter().cloned());
        }
        spans
    }

    pub(crate) fn vrf(&self) -> &str {
        self.i.vrf.as_deref().unwrap_or(DEFAULT_VRF)
    }
}

/// The port of an interface: the name without the sub-interface number.
pub(crate) fn parent(name: &str) -> &str {
    name.split_once('.').map_or(name, |x| x.0)
}

/// The interface types that cannot end a link, in lower case.
const NO_LINK: &[&str] = &["loopback", "null", "tunnel", "bvi"];

/// The state of an HSRP or a VRRP group from the config and its section.
pub(crate) enum GroupState {
    Active,
    NotActive,
    Unknown(String),
}

/// An IPv4 HSRP or VRRP group of a lowered interface.
pub(crate) struct Group {
    /// `HSRP` or `VRRP`.
    pub(crate) what: &'static str,
    pub(crate) group: u32,
    /// The virtual addresses, the primary first.
    pub(crate) addresses: Vec<Ipv4Addr>,
    /// The config name of the interface.
    pub(crate) interface: String,
    pub(crate) state: GroupState,
    pub(crate) vmac: Option<Mac>,
    pub(crate) spans: Vec<SourceSpan>,
    /// The collected state of the group, before the elections of a
    /// scenario.
    pub(crate) collected: crate::links::FhrpState,
    pub(crate) peer: Option<Ipv4Addr>,
}

/// The words of the state section of a group protocol.
pub(crate) struct GroupRules<'a> {
    /// `HSRP` or `VRRP`.
    pub(crate) what: &'static str,
    /// The command of the section, for the notes.
    pub(crate) command: &'a str,
    /// The state word of the router that owns the virtual address, in
    /// lower case.
    pub(crate) active: &'a str,
    /// The state words of a router that does not own it, in lower case.
    pub(crate) not_active: &'a [&'a str],
    /// Why a group with no MAC of the config has no known virtual MAC.
    pub(crate) no_vmac: &'a str,
}

/// A virtual address in the route table: a local route of an active group,
/// or a route with no next hop of a group whose state is not known.
pub(crate) struct Vip {
    pub(crate) vrf: String,
    pub(crate) ip: IpAddr,
    pub(crate) local: bool,
    pub(crate) spans: Vec<SourceSpan>,
}

/// Where the routes of a VRF go: the function of each next hop, and the
/// reason of a path whose next hop is in another VRF.
pub(crate) struct Hops<'a> {
    pub(crate) next: &'a str,
    pub(crate) other_vrf: &'a dyn Fn(&str) -> String,
    /// The route codes of the learned routes and of the static routes of
    /// the vendor profile.
    pub(crate) learned: &'a [(&'a str, RouteProtocol)],
    pub(crate) statics: &'a [&'a str],
    /// The VRFs with a dynamic routing protocol in the config.
    pub(crate) dynamic: &'a BTreeMap<String, Vec<(u32, u32)>>,
    /// The routes of the route table section of each VRF, for the
    /// resolution of a next hop with no interface.
    pub(crate) resolver: &'a Resolver,
    /// The rules of the vendor profile in a VRF for the next hop of a
    /// computed route whose longest match is a default route.
    pub(crate) rules: &'a dyn Fn(&str) -> rsim_routing::DefaultRules,
    /// The rules that the collected route table of the device shows for a
    /// next hop whose longest match is a default route.
    pub(crate) observed_rules: rsim_routing::DefaultRules,
    /// The static routes of the config and the routing defaults, for the
    /// computed route table of the RIB guard.
    pub(crate) config_statics: &'a [nxos::config::StaticRoute],
    /// The VRFs whose IPv6 route table is in the route table section. The
    /// IPv6 routes of each other VRF are not used.
    pub(crate) ipv6: &'a BTreeSet<String>,
    /// In IPv6 host mode only local addresses apply. The lines identify
    /// any dynamic assignments whose addresses the configuration omits.
    pub(crate) ipv6_host: Option<Vec<Lines>>,
    /// The interface names of the device, for the interface of a static
    /// route.
    pub(crate) names: &'a crate::names::Names,
    /// The interfaces of the config with an address. Such an interface that
    /// is not an active port is down.
    pub(crate) addressed: &'a BTreeSet<String>,
    pub(crate) platform: Platform,
    pub(crate) ospf: Option<&'a crate::ospf::DeviceOspf>,
    pub(crate) pass: &'a crate::scenario::Pass,
    /// The BGP routes of each VRF from the BGP calculation.
    pub(crate) bgp: &'a BTreeMap<String, crate::bgp_build::VrfBgp>,
}

/// An IPv6 address of the config with its prefix length, other than a
/// link-local address.
pub(crate) fn global_ipv6(text: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = iface_addr(text)?;
    matches!(ip, IpAddr::V6(a) if !a.is_unicast_link_local()).then_some((ip, len))
}

/// True for a static route of the config of `vrf` in a family that the
/// computed route table of the VRF holds.
fn static_of(r: &nxos::config::StaticRoute, vrf: &str, v6: bool) -> bool {
    r.vrf == vrf && (v6 || !r.prefix.contains(':'))
}

/// The IPv6 route codes of OSPF other than `O`.
const OSPF_IPV6_CODES: &[&str] = &["OI", "OE1", "OE2", "ON1", "ON2"];

/// The state of the interface of a static route.
pub(crate) enum StaticInterface {
    Up,
    Down,
    NotKnown,
}

/// The names of the interfaces of a config with an address.
pub(crate) fn addressed<'i, I>(interfaces: I) -> BTreeSet<String>
where
    I: IntoIterator<Item = &'i Interface>,
{
    interfaces
        .into_iter()
        .filter(|i| !i.addresses.is_empty())
        .map(|i| i.name.clone())
        .collect()
}

/// Use the same candidate and policy attributes for a configured device
/// and for the guard of a collected route table.
fn add_statics(
    l: &L,
    vrf: &str,
    active: &[Port],
    hops: &Hops,
    v6: bool,
    cands: &mut Vec<Candidate>,
) {
    for r in hops.config_statics.iter().filter(|r| static_of(r, vrf, v6)) {
        if hops.platform == Platform::Iosxe && r.preference == u8::MAX {
            continue;
        }
        let Ok(p) = r.prefix.parse::<Prefix>() else {
            continue;
        };
        let span = vec![l.span(r.lines)];
        let gw = r.next_hop.as_deref().and_then(|g| g.parse::<IpAddr>().ok());
        let mut cand = if !r.unhandled.is_empty() || (r.interface.is_none() && gw.is_none()) {
            Candidate::new(
                p,
                r.preference,
                Route::unknown(
                    RouteKind::Static,
                    if let Some(track) = r
                        .unhandled
                        .iter()
                        .find_map(|s| s.strip_prefix("track ")?.parse::<u32>().ok())
                    {
                        format!("static route {p} in VRF {vrf}, state of track {track} not known")
                    } else {
                        format!("static route {p} in VRF {vrf}, next hop not known")
                    },
                    span,
                ),
            )
        } else if r
            .interface
            .as_deref()
            .is_some_and(|i| i.eq_ignore_ascii_case("null0"))
        {
            Candidate::new(
                p,
                r.preference,
                Route::new(RouteKind::Null, Vec::new(), span),
            )
        } else if let Some(i) = &r.interface {
            let i = hops.names.resolve(i);
            match static_interface(&i, active, hops) {
                StaticInterface::Up => Candidate::new(
                    p,
                    r.preference,
                    Route::new(
                        RouteKind::Static,
                        vec![RouteNextHop {
                            interface: InterfaceId::new(&i),
                            gateway: gw,
                            next: l.id(hops.next),
                        }],
                        span,
                    ),
                ),
                StaticInterface::Down => continue,
                StaticInterface::NotKnown => Candidate::new(
                    p,
                    r.preference,
                    Route::unknown(
                        RouteKind::Static,
                        format!("static route {p} in VRF {vrf}, interface {i} not lowered"),
                        span,
                    ),
                ),
            }
        } else {
            Candidate::via(
                p,
                r.preference,
                RouteKind::Static,
                gw.into_iter().collect(),
                span,
            )
        };
        cand.tag = r.tag;
        cands.push(cand);
    }
}

/// The state of the interface `name` of a static route: up for an active
/// port, down for an interface of the config with an address, else not
/// known.
fn static_interface(name: &str, active: &[Port], hops: &Hops) -> StaticInterface {
    if active.iter().any(|p| p.i.name == name) {
        StaticInterface::Up
    } else if hops.addressed.contains(name) {
        StaticInterface::Down
    } else {
        StaticInterface::NotKnown
    }
}

fn port(i: &Interface) -> nxos::config::Interface {
    nxos::config::Interface {
        name: i.name.clone(),
        admin_up: Some(!i.shutdown),
        vrf: i.vrf.as_ref().map(|v| v.0.clone()),
        addresses: i
            .addresses
            .iter()
            .map(|a| nxos::config::Address {
                prefix: a.prefix.clone(),
                secondary: a.secondary,
                lines: a.lines,
            })
            .collect(),
        acl_in: i.acl_in.clone(),
        acl_out: i.acl_out.clone(),
        acl6_in: i.acl6_in.clone(),
        acl6_out: i.acl6_out.clone(),
        qos_in: i.qos_in.clone(),
        qos_out: i.qos_out.clone(),
        unhandled: i.unhandled.clone(),
        lines: i.lines,
        ..nxos::config::Interface::default()
    }
}

/// The IPv6 ACLs in the form of the shared ACL functions, with the entries
/// that the config reader cannot read placed by [`place_unreadable`].
fn acls6(cfg: &Config) -> BTreeMap<String, nxos::config::Acl> {
    cfg.acls6
        .iter()
        .map(|(name, acl)| {
            let mut acl = acl.clone();
            place_unreadable(&mut acl);
            (name.clone(), acl)
        })
        .collect()
}

/// The IPv4 ACLs in the form of the shared ACL functions, with the entries
/// that the config reader cannot read placed by [`place_unreadable`].
fn acls(cfg: &Config) -> BTreeMap<String, nxos::config::Acl> {
    cfg.acls
        .iter()
        .map(|(name, acl)| {
            let mut acl = acl.clone();
            for e in &mut acl.entries {
                if e.protocol == ALL_IPV4 {
                    e.protocol = SHARED_ALL_IP.to_string();
                }
            }
            place_unreadable(&mut acl);
            (name.clone(), acl)
        })
        .collect()
}

/// Places each entry of an ACL that the config reader cannot read and that
/// starts with a sequence number and an action at its place, as an entry
/// that is an unhandled rule for each IP packet that reaches it. The other
/// unreadable lines stay unreadable.
pub(crate) fn place_unreadable(acl: &mut nxos::config::Acl) {
    let seq = |s: &str| s.parse::<u64>().ok();
    let mut rest = Vec::new();
    for text in std::mem::take(&mut acl.unreadable) {
        let w: Vec<&str> = text.split_whitespace().collect();
        let (n, action) = match w.as_slice() {
            [s, a @ ("permit" | "deny"), ..] if seq(s).is_some() => (
                seq(s).unwrap_or_default(),
                if *a == "permit" {
                    AclAction::Permit
                } else {
                    AclAction::Deny
                },
            ),
            _ => {
                rest.push(text);
                continue;
            }
        };
        let at = acl
            .entries
            .iter()
            .position(|e| seq(&e.seq).is_some_and(|s| s > n))
            .unwrap_or(acl.entries.len());
        acl.entries.insert(
            at,
            Ace {
                seq: n.to_string(),
                action,
                protocol: SHARED_ALL_IP.to_string(),
                source: AddrSpec::Any,
                source_port: PortSpec::Any,
                destination: AddrSpec::Any,
                destination_port: PortSpec::Any,
                icmp: None,
                established: false,
                permit_later: false,
                fragments: false,
                dscp: None,
                tcp_flags: Vec::new(),
                unhandled: Vec::new(),
                other: vec![format!("entry not read: {text}")],
                lines: acl.lines,
            },
        );
    }
    acl.unreadable = rest;
}

pub(crate) fn error<T>(s: &Section<T>) -> Option<&str> {
    match s {
        Some(Err(e)) => Some(e),
        _ => None,
    }
}

/// The state of each interface of a router in `show interfaces`; empty if
/// the section is not in the snapshot or its template does not parse it.
pub fn interface_states(
    cfg: &Config,
    sections: &BTreeMap<String, (Vec<u8>, String)>,
) -> BTreeMap<String, state::IfState> {
    let only: BTreeMap<String, (Vec<u8>, String)> = sections
        .iter()
        .filter(|(k, _)| k.as_str() == "interfaces")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    state::read(&only, &super::names(cfg))
        .interfaces
        .and_then(Result::ok)
        .unwrap_or_default()
}

/// The parsed sections of an IOS-XR router for [`lower_state`] and
/// [`igp_tables`].
pub fn state_of(cfg: &Config, sections: &BTreeMap<String, (Vec<u8>, String)>) -> state::State {
    state::read(sections, &super::names(cfg))
}

/// The interface states of a device of an add-device layer with no
/// interface section: each interface that is not shut down is up, with a
/// synthetic MAC.
fn added_interfaces(l: &L, device: &str, cfg: &Config) -> BTreeMap<String, state::IfState> {
    let mut map = BTreeMap::new();
    for i in &cfg.interfaces {
        if i.shutdown {
            continue;
        }
        map.insert(
            i.name.clone(),
            state::IfState {
                evidence: Default::default(),
                ipv4: None,
                oper_up: Some(true),
                admin_down: false,
                mac: Some(crate::scenario::synthetic_mac(device, &i.name)),
                bia: None,
                speed_mbps: None,
                full_duplex: None,
                mtu: None,
                span: l.span(i.lines),
            },
        );
    }
    map
}

/// The XR network stack enables each family independently. A current
/// connected or local row can establish processing when a configuration
/// omits the address. It cannot describe a replacement attachment.
fn observed_families(st: &state::State) -> BTreeMap<(&str, &str, bool), &SourceSpan> {
    let mut families = BTreeMap::new();
    if let Some(Ok(rib)) = &st.rib {
        for route in &rib.paths {
            if !route.backup
                && route.gateway.is_none()
                && route.other_vrf.is_none()
                && matches!(code(&route.protocol), CONNECTED_CODE | LOCAL_CODE)
                && let Some(iface) = route.interface.as_deref()
            {
                families
                    .entry((iface, route.vrf.as_str(), route.prefix.is_ipv4()))
                    .or_insert(&route.span);
            }
        }
    }
    families
}

pub(crate) fn channels(
    cfg: &Config,
    st: &state::State,
    down: &std::collections::BTreeSet<String>,
) -> crate::bundles::Selection {
    let states = st.interfaces.as_ref().and_then(|x| x.as_ref().ok());
    let channel = cfg
        .interfaces
        .iter()
        .filter_map(|i| {
            Some((
                i.name.clone(),
                format!("Bundle-Ether{}", i.bundle.as_ref()?.0),
            ))
        })
        .collect();
    crate::bundles::select(&channel, st.bundles.as_ref(), &st.bundle_coverage, |name| {
        let mut port = crate::bundles::Port::router(states.and_then(|m| m.get(name)));
        let config = cfg.interfaces.iter().find(|i| i.name == name);
        if let Some(i) = config {
            port.shut |= i.shutdown || crate::scenario::is_down(down, name);
            port.minimum = i.min_links;
            port.maximum = i.max_links;
        }
        port
    })
}

/// The active routed interfaces, including interfaces with only a
/// link-local address and IPv6 interfaces without a route table.
fn active_ports(l: &mut L, cfg: &Config, st: &state::State, file: SourceFile<'_>) -> Vec<Port> {
    let families = observed_families(st);
    let states = st.interfaces.as_ref().and_then(|x| x.as_ref().ok());
    let mut active: Vec<Port> = Vec::new();
    l.channels = channels(cfg, st, &Default::default());
    for i in &cfg.interfaces {
        let s = states.and_then(|m| m.get(&i.name));
        let admin = if i.shutdown {
            Some(false)
        } else if UP_WITHOUT_SHUTDOWN {
            Some(true)
        } else {
            None
        };
        if admin == Some(false) || crate::scenario::is_down(&l.channels.down, &i.name) {
            continue;
        }
        if let Some(row) = s
            && i.bundle.is_none()
            && row.oper_up != Some(false)
        {
            l.channels.observe_port(&i.name, &row.evidence, &row.span);
        }
        if s.is_some_and(|s| s.admin_down) {
            l.note(format!(
                "{}: administratively down in show interfaces, no shutdown line in the config",
                i.name
            ));
        }
        // A bundle whose member state is not known stays when it is
        // operationally down.
        let down = s.and_then(|s| s.oper_up) == Some(false)
            && crate::bundles::reason(&l.channels.uncertain, &i.name).is_none();
        let vrf = i.vrf.as_ref().map_or(DEFAULT_VRF, |v| v.0.as_str());
        let observed = |ipv4: bool| {
            if file.addressing_changed(i.lines.first, ipv4) {
                return None;
            }
            families
                .get(&(i.name.as_str(), vrf, ipv4))
                .copied()
                .or_else(|| {
                    s.filter(|state| ipv4 && state.ipv4.is_some())
                        .map(|state| &state.span)
                })
        };
        let v4 = !i.addresses.is_empty();
        let v6 = i.ipv6_enable.is_some() || !i.ipv6.is_empty();
        if down || (!v4 && !v6 && observed(true).is_none() && observed(false).is_none()) {
            continue;
        }
        let processing = |ipv4: bool, enabled: bool| {
            if enabled {
                return IpProcessing::Enabled;
            }
            if let Some(row) = observed(ipv4) {
                return IpProcessing::Observed(vec![row.clone()]);
            }
            let family = if ipv4 { "ipv4" } else { "ipv6" };
            let unsupported = i.unhandled.iter().any(|line| {
                let mut words = line.split_whitespace();
                words.next() == Some(family)
                    && matches!(words.next(), Some("unnumbered" | "address"))
            });
            let spans = vec![l.span(i.lines)];
            if unsupported {
                IpProcessing::Unsupported(spans)
            } else {
                IpProcessing::Disabled(spans)
            }
        };
        let processing = (processing(true, v4), processing(false, v6));
        let mut p = port(i);
        p.gates = crate::gate::of(&cfg.gates, &p, DEFAULT_VRF);
        if admin.is_none() {
            p.unhandled.push("admin state not known".into());
        }
        let tag = |vlan| VlanTag {
            vlan,
            tpid: super::profile::SECOND_DOT1Q_TPID,
        };
        let qinq = i.dot1q.zip(i.second_dot1q).map(|(d, c)| (tag(d.0), tag(c)));
        if qinq.is_some()
            && let Some(up) = cfg.interfaces.iter().find(|x| x.name == parent(&i.name))
        {
            p.unhandled
                .extend(up.unhandled.iter().map(|u| format!("{}: {u}", up.name)));
        }
        active.push(Port {
            i: p,
            processing: Some(processing),
            peer: None,
            state: s.map(|s| s.span.clone()),
            oper_up: s.and_then(|s| s.oper_up),
            dot1q: i.dot1q.filter(|_| qinq.is_none()).map(|d| d.0),
            qinq,
            ipv6: i.ipv6.iter().map(|a| a.0.clone()).collect(),
            mac: s.and_then(|s| s.mac),
        });
    }
    active
}

/// The IGP candidates of each VRF of the route tables of [`lower_state`],
/// with no other function of the lowering.
pub fn igp_tables(
    device: &str,
    file: SourceFile<'_>,
    profile: &VendorProfile,
    cfg: &Config,
    st: &state::State,
    ext: &External,
) -> Vec<(String, crate::guard::IgpRoutes)> {
    let names = super::names(cfg);
    let shared = nxos::Config {
        marking: cfg.marking.clone(),
        acls: acls(cfg),
        acls6: acls6(cfg),
        acl6_implicit: super::profile::ACL6_IMPLICIT,
        ..nxos::Config::default()
    };
    let mut l = L::new(device, file, profile, &shared);
    let added;
    let st = if matches!(&ext.pass, crate::scenario::Pass::Scenario(sc) if sc.added_device)
        && st.interfaces.is_none()
    {
        let mut x = st.clone();
        x.interfaces = Some(Ok(added_interfaces(&l, device, cfg)));
        added = x;
        &added
    } else {
        st
    };
    let active = active_ports(&mut l, cfg, st, file);
    let mut groups = fhrp(
        &mut l,
        cfg,
        &cfg.hsrp,
        &st.hsrp,
        &HSRP_RULES,
        &active,
        &names,
        &ext.fhrp,
    );
    groups.extend(fhrp(
        &mut l,
        cfg,
        &cfg.vrrp,
        &st.vrrp,
        &VRRP_RULES,
        &active,
        &names,
        &ext.fhrp,
    ));
    if active.is_empty() {
        return Vec::new();
    }
    let rib = st.rib.as_ref().and_then(|x| x.as_ref().ok());
    let mut vrfs: BTreeSet<String> = cfg.vrfs.keys().cloned().collect();
    vrfs.insert(DEFAULT_VRF.to_string());
    vrfs.extend(active.iter().map(|p| p.vrf().to_string()));
    if let Some(r) = rib {
        vrfs.extend(r.paths.iter().map(|p| p.vrf.clone()));
        vrfs.extend(r.unread.iter().filter_map(|u| u.vrf.clone()));
        vrfs.extend(r.tables.iter().cloned());
    }
    let vips = vips(&groups, &active);
    let other_vrf =
        |v: &str| format!("next hop in VRF {v} through a label switched path, not lowered");
    let resolver = resolver(rib, &vrfs);
    let observed_rules = ext
        .pass
        .observed_rules(|| observed_rules(&cfg.static_routes, rib, super::profile::STATIC_CODES));
    let rules = |v: &str| {
        super::profile::computed_through_default(observed_rules, cfg.bgp_allow_default.contains(v))
    };
    let hops = Hops {
        next: "nexthop",
        other_vrf: &other_vrf,
        learned: super::profile::LEARNED_CODES,
        statics: super::profile::STATIC_CODES,
        dynamic: &cfg.dynamic_vrfs,
        resolver: &resolver,
        rules: &rules,
        observed_rules,
        config_statics: &cfg.static_routes,
        ipv6: &st.ipv6_vrfs,
        ipv6_host: None,
        names: &names,
        addressed: &addressed(&cfg.interfaces),
        ospf: ext.ospf.as_ref(),
        platform: Platform::Iosxr,
        pass: &ext.pass,
        bgp: &ext.bgp,
    };
    for v in &vrfs {
        fib(&mut l, v, &active, rib, &vips, &hops);
    }
    l.out.igp
}

/// Lowers one IOS-XR router. `sections` holds the text sections of
/// [`super::SECTIONS`], each with its file name. `ext` gives the links from
/// the estate. Gives the summary of the router for the estate too.
pub fn lower(
    device: &str,
    file: SourceFile<'_>,
    profile: &VendorProfile,
    cfg: &Config,
    sections: &BTreeMap<String, (Vec<u8>, String)>,
    ext: &External,
) -> (Lowered, Summary) {
    lower_state(device, file, profile, cfg, state_of(cfg, sections), ext)
}

/// [`lower`] with the sections parsed by [`state_of`].
pub fn lower_state(
    device: &str,
    file: SourceFile<'_>,
    profile: &VendorProfile,
    cfg: &Config,
    mut st: state::State,
    ext: &External,
) -> (Lowered, Summary) {
    let names = super::names(cfg);
    let shared = nxos::Config {
        marking: cfg.marking.clone(),
        acls: acls(cfg),
        acls6: acls6(cfg),
        acl6_implicit: super::profile::ACL6_IMPLICIT,
        ..nxos::Config::default()
    };
    let mut l = L::new(device, file, profile, &shared);
    if matches!(&ext.pass, crate::scenario::Pass::Scenario(sc) if sc.added_device)
        && st.interfaces.is_none()
    {
        st.interfaces = Some(Ok(added_interfaces(&l, device, cfg)));
    }
    for (name, e) in [
        ("interfaces", error(&st.interfaces)),
        ("vrfs", error(&st.vrfs)),
        ("rib", error(&st.rib)),
        ("arp", error(&st.arp)),
        ("lldp", error(&st.lldp)),
        ("cdp", error(&st.cdp)),
        ("hsrp", error(&st.hsrp)),
        ("vrrp", error(&st.vrrp)),
    ] {
        if let Some(e) = e {
            l.note(format!("section {name} not read: {e}"));
        }
    }
    for offset in &st.lldp_unread {
        l.note(format!(
            "section lldp partially read: entry starting at line {offset} not read"
        ));
    }
    let active = active_ports(&mut l, cfg, &st, file);
    cross_check(&mut l, cfg, &st);
    let mut groups = fhrp(
        &mut l,
        cfg,
        &cfg.hsrp,
        &st.hsrp,
        &HSRP_RULES,
        &active,
        &names,
        &ext.fhrp,
    );
    for group in &mut groups {
        if let Some(lines) = cfg
            .hsrp
            .iter()
            .find(|g| {
                g.group == group.group
                    && names.resolve(&g.interface) == group.interface
                    && g.mac.is_none()
            })
            .and_then(|g| g.use_bia)
        {
            group.spans.push(l.span(lines));
            group.vmac = st
                .interfaces
                .as_ref()
                .and_then(|s| s.as_ref().ok())
                .and_then(|s| s.get(&group.interface))
                .and_then(|row| {
                    group.spans.push(row.span.clone());
                    row.bia
                });
        }
    }
    groups.extend(fhrp(
        &mut l,
        cfg,
        &cfg.vrrp,
        &st.vrrp,
        &VRRP_RULES,
        &active,
        &names,
        &ext.fhrp,
    ));
    let mut sum = summary(&l, cfg, &st, &active, &names);
    sum.fhrp_states = fhrp_states(&groups);
    sum.fhrp_peers = fhrp_peers(&groups);
    sum.fhrp_sources = fhrp_sources(&groups);
    let unread: BTreeSet<String> = cfg
        .hsrp_other
        .iter()
        .chain(&cfg.vrrp_other)
        .map(|(i, _)| i.clone())
        .collect();
    fhrp_summary(&mut sum, &groups, &unread, &active);
    for n in keep_bundled(&mut sum, &st) {
        l.note(n);
    }
    for i in &cfg.interfaces {
        if let Some((text, lines)) = &i.description
            && (sum.entries.contains_key(&i.name) || sum.channel.contains_key(&i.name))
        {
            sum.descriptions
                .insert(i.name.clone(), (text.clone(), l.span(*lines)));
        }
    }
    if active.is_empty() {
        return (l.out, sum);
    }

    let vrfs = cfg.vrfs.values().map(|v| l.span(*v)).collect();
    inputs(&mut l, &active, profile.default_vrf.clone(), vrfs, "route");

    // The route lookup in the table of each VRF.
    let rib = st.rib.as_ref().and_then(|x| x.as_ref().ok());
    for n in rib.iter().flat_map(|r| &r.notes) {
        l.note(n.clone());
    }
    if let Some(Err(e)) = &st.nd {
        l.note(format!(
            "IPv6 neighbour section not read: {e}, IPv6 next hops not known"
        ));
    }
    if st.rib.is_none() {
        l.note("no route table section, each route lookup unknown".into());
    }
    let mut vrfs: BTreeSet<String> = cfg.vrfs.keys().cloned().collect();
    vrfs.insert(DEFAULT_VRF.to_string());
    vrfs.extend(active.iter().map(|p| p.vrf().to_string()));
    if let Some(r) = rib {
        vrfs.extend(r.paths.iter().map(|p| p.vrf.clone()));
        vrfs.extend(r.unread.iter().filter_map(|u| u.vrf.clone()));
        vrfs.extend(r.tables.iter().cloned());
    }
    let vips = vips(&groups, &active);
    let other_vrf =
        |v: &str| format!("next hop in VRF {v} through a label switched path, not lowered");
    let resolver = resolver(rib, &vrfs);
    sum.routes = resolver.clone();
    let observed_rules = ext
        .pass
        .observed_rules(|| observed_rules(&cfg.static_routes, rib, super::profile::STATIC_CODES));
    let rules = |v: &str| {
        super::profile::computed_through_default(observed_rules, cfg.bgp_allow_default.contains(v))
    };
    let hops = Hops {
        next: "nexthop",
        other_vrf: &other_vrf,
        learned: super::profile::LEARNED_CODES,
        statics: super::profile::STATIC_CODES,
        dynamic: &cfg.dynamic_vrfs,
        resolver: &resolver,
        rules: &rules,
        observed_rules,
        config_statics: &cfg.static_routes,
        ipv6: &st.ipv6_vrfs,
        ipv6_host: None,
        names: &names,
        addressed: &addressed(&cfg.interfaces),
        ospf: ext.ospf.as_ref(),
        platform: Platform::Iosxr,
        pass: &ext.pass,
        bgp: &ext.bgp,
    };
    let mut tables = BTreeMap::new();
    for v in &vrfs {
        let t = fib(&mut l, v, &active, rib, &vips, &hops);
        tables.insert(VrfId::new(v), t);
    }
    if st.ipv6_vrfs.is_empty() {
        l.note("IPv6 route table not collected".into());
    }
    // The next-hop resolution and the egress exist when a route has a next
    // hop.
    let forwards = tables.values().any(|t: &Fib| {
        t.active_groups()
            .into_iter()
            .any(|g| !g.next_hops.is_empty())
    });
    let meta = l.meta("route", vec![l.first_line()]);
    l.add(RouteLookup {
        meta,
        tables,
        fallback: None,
        local: Some(l.id("local")),
    });
    let management = cfg.management.rules(&l, &active, &names);
    l.local_input_with(
        &cfg.gates,
        None::<rsim_functions::PolicerNotEvaluated>,
        management,
    );

    if forwards {
        next_hops(
            &mut l,
            &active,
            &st,
            ext,
            &BTreeMap::new(),
            None,
            Vec::new(),
        );
    }
    // IPv6 VRRP owns a link-local MAC only. Never feed an IPv6 row
    // into the IPv4 gateway elections or local address table.
    for v in &cfg.vrrp6 {
        let iface = names.resolve(&v.interface);
        let rows: Vec<_> = st
            .vrrp
            .as_ref()
            .and_then(|s| s.as_ref().ok())
            .into_iter()
            .flatten()
            .filter(|row| {
                row.interface == iface
                    && row.group == u32::from(v.group)
                    && matches!(row.address, Some(IpAddr::V6(_)))
            })
            .collect();
        let mut spans = vec![l.span(v.lines)];
        spans.extend(rows.iter().map(|r| r.span.clone()));
        let state = match rows.as_slice() {
            [row]
                if v.address
                    .is_none_or(|ip| row.address == Some(IpAddr::V6(ip)))
                    && row.state.eq_ignore_ascii_case(VRRP_MASTER) =>
            {
                GroupState::Active
            }
            [row]
                if v.address
                    .is_none_or(|ip| row.address == Some(IpAddr::V6(ip)))
                    && VRRP_NOT_MASTER.contains(&row.state.to_ascii_lowercase().as_str()) =>
            {
                GroupState::NotActive
            }
            _ => GroupState::Unknown("no matching IPv6 VRRP state".into()),
        };
        groups.push(Group {
            what: "VRRPv3",
            group: u32::from(v.group),
            interface: iface,
            addresses: Vec::new(),
            spans,
            state,
            vmac: Some(super::profile::vrrp6_vmac(v.group)),
            peer: None,
            collected: crate::links::FhrpState::Other,
        });
    }
    handoffs(
        &mut l,
        &active,
        &groups,
        &sum,
        ext,
        &unlowered(cfg, &st, &active),
        &[
            ("HSRP", &cfg.hsrp_other, &cfg.hsrp_top),
            ("VRRP", &cfg.vrrp_other, &cfg.vrrp_top),
        ]
        .into_iter()
        .flat_map(|(w, other, top)| {
            other
                .iter()
                .map(move |(i, x)| (Some(i.clone()), format!("{w} group of {i}"), *x))
                .chain(
                    top.iter()
                        .map(move |(k, x)| (None, format!("{w} line {k}"), *x)),
                )
        })
        .collect::<Vec<_>>(),
    );
    edges(&mut l, device, &active);
    (l.out, sum)
}

/// The interfaces whose frames the hand-off of their port does not lower:
/// the `l2transport` sub-interfaces and ports, the lowered sub-interfaces with no
/// dot1q VLAN that the handlers read, and the interfaces that are not shut,
/// not down in `show interfaces` and not lowered, with an IPv6 address or
/// an unhandled line.
fn unlowered(cfg: &Config, st: &state::State, active: &[Port]) -> Vec<Unlowered> {
    let mut out: Vec<Unlowered> = cfg
        .l2transport
        .iter()
        .filter(|t| !t.shutdown)
        .map(|t| Unlowered {
            name: t.name.clone(),
            vlan: t.dot1q,
            stacked: false,
            routed: false,
            tagged: t.tagged,
            untagged: t.untagged,
            reason: format!("{} not lowered", t.key),
            lines: t.lines,
        })
        .collect();
    out.extend(
        active
            .iter()
            .filter(|p| p.i.name.contains('.') && p.dot1q.is_none() && p.qinq.is_none())
            .map(|p| {
                let outer = cfg
                    .interfaces
                    .iter()
                    .find(|i| i.name == p.i.name)
                    .and_then(|i| i.stacked_outer);
                Unlowered {
                    name: p.i.name.clone(),
                    vlan: outer,
                    stacked: outer.is_some(),
                    routed: true,
                    tagged: true,
                    untagged: false,
                    reason: format!("dot1q VLAN of {} not read", p.i.name),
                    lines: p.i.lines,
                }
            }),
    );
    let states = st.interfaces.as_ref().and_then(|x| x.as_ref().ok());
    for i in &cfg.interfaces {
        let s = states.and_then(|m| m.get(&i.name));
        if i.shutdown || i.bundle.is_some() || s.and_then(|s| s.oper_up) == Some(false) {
            continue;
        }
        let lowered = active.iter().any(|p| p.i.name == i.name);
        let l2 = cfg.l2transport.iter().any(|t| t.name == i.name);
        if lowered || l2 || (i.ipv6.is_empty() && i.unhandled.is_empty()) {
            continue;
        }
        let sub = i.name.contains('.');
        out.push(Unlowered {
            name: i.name.clone(),
            vlan: i.stacked_outer.or_else(|| i.dot1q.map(|d| d.0)),
            stacked: i.stacked_outer.is_some(),
            routed: true,
            tagged: sub,
            untagged: !sub,
            reason: format!("{} not lowered", i.name),
            lines: i.lines,
        });
    }
    out
}

/// An interface whose frames the hand-off of its port does not lower.
pub(crate) struct Unlowered {
    pub(crate) name: String,
    /// Its VLAN; with none, each VLAN of no lowered sub-interface.
    pub(crate) vlan: Option<u16>,
    pub(crate) stacked: bool,
    /// True when only its frames to a MAC of the router are affected.
    pub(crate) routed: bool,
    /// True when it can take a tagged frame.
    pub(crate) tagged: bool,
    /// True when it can take an untagged frame too.
    pub(crate) untagged: bool,
    pub(crate) reason: String,
    pub(crate) lines: nxos::config::Lines,
}

/// The VLANs from 0 to 4095 that are not in `taken`, as ranges.
fn other_vlans(taken: &BTreeSet<u16>) -> Vec<(u16, u16)> {
    let mut out = Vec::new();
    let mut lo: u16 = 0;
    for &v in taken {
        if v > lo {
            out.push((lo, v - 1));
        }
        lo = v + 1;
    }
    if lo <= 4095 {
        out.push((lo, 4095));
    }
    out
}

/// The ingress of each lowered interface, its input QoS and its input ACL,
/// and the VRF selection with the spans `vrfs` of the VRF stanzas, which
/// goes to `next`.
pub(crate) fn inputs(
    l: &mut L,
    active: &[Port],
    default_vrf: Option<VrfId>,
    vrfs: Vec<SourceSpan>,
    next: &str,
) {
    for p in active {
        let i = &p.i;
        let filtered = i.acl_in.is_some()
            || crate::bundles::reason(&l.channels.uncertain, &i.name).is_some()
            || i.acl6_in.is_some()
            || !i.unhandled.is_empty()
            || !i.gates.is_empty();
        let after_qos = if filtered {
            format!("acl-in/{}", i.name)
        } else {
            "vrf".to_string()
        };
        let mut spans = vec![l.span(i.lines)];
        spans.extend(p.state.clone());
        let meta = l.meta(&format!("in/{}", i.name), spans);
        let entry = Ingress {
            meta,
            interface: InterfaceId::new(&i.name),
            next: l.id(&match &i.qos_in {
                Some(_) => format!("qos-in/{}", i.name),
                None => after_qos.clone(),
            }),
        };
        match &p.processing {
            None | Some((IpProcessing::Enabled, IpProcessing::Enabled)) => l.add(entry),
            Some((ipv4, ipv6)) => l.add(IpIngress {
                entry,
                ipv4: ipv4.clone(),
                ipv6: ipv6.clone(),
            }),
        }
        if let Some((policy, lines)) = &i.qos_in {
            let f = l.qos(&format!("qos-in/{}", i.name), policy, *lines, &after_qos);
            l.add(f);
        }
        if filtered {
            let f = l.interface_acl(i, i.acl_in.as_ref(), "in", "vrf");
            l.add(f);
        }
    }
    let meta = l.meta("vrf", vrfs);
    l.add(VrfSelection {
        meta,
        by_interface: active
            .iter()
            .map(|p| (InterfaceId::new(&p.i.name), VrfId::new(p.vrf())))
            .collect(),
        default_vrf,
        next: l.id(next),
    });
}

/// The summary of the router for the link join.
fn summary(
    l: &L,
    cfg: &Config,
    st: &state::State,
    active: &[Port],
    names: &nxos::names::Names,
) -> Summary {
    let mut sum = Summary {
        host_name: cfg
            .hostname
            .as_deref()
            .and_then(nxos::state::neighbour_name),
        names: names.clone(),
        ..Summary::default()
    };
    let ports: Vec<RouterPort> = cfg
        .interfaces
        .iter()
        .map(|i| RouterPort {
            name: &i.name,
            channel: i.bundle.map(|(n, _)| format!("Bundle-Ether{n}")),
            shut: i.shutdown,
            l2transport: cfg
                .l2transport
                .iter()
                .any(|t| t.name == i.name && !t.shutdown),
        })
        .collect();
    routed_summary(l, &mut sum, &ports, NO_LINK, st, active);
    for i in &cfg.interfaces {
        if let Some(m) = i.min_links {
            sum.min_links.insert(i.name.clone(), m);
        }
    }
    sum
}

/// Keep possible members and negotiated spares in the channel map,
/// including their physical neighbours for subsequent failure scenarios.
pub(crate) fn keep_bundled(sum: &mut Summary, st: &state::State) -> Vec<String> {
    match &st.bundles {
        Some(m) => sum.apply_members(m),
        None => Vec::new(),
    }
}

/// An interface of a router for the summary: its config name, the bundle
/// or port channel of a member port, and true for a shut interface.
pub(crate) struct RouterPort<'a> {
    pub(crate) name: &'a str,
    pub(crate) channel: Option<String>,
    pub(crate) shut: bool,
    /// True for a port with `l2transport`.
    pub(crate) l2transport: bool,
}

/// Adds the FHRP facts of each routed port and sub-interface of `sum` with
/// an HSRP or VRRP group: the groups of `groups` in the active state, or
/// the reason when a group of the interface is in `unread`, has a state
/// that is not known or has no virtual MAC.
pub(crate) fn fhrp_summary(
    sum: &mut Summary,
    groups: &[Group],
    unread: &BTreeSet<String>,
    active: &[Port],
) {
    for p in active {
        let port = parent(&p.i.name);
        if let Some((outer, inner)) = p.qinq
            && groups.iter().any(|g| g.interface == p.i.name)
        {
            sum.stacked_gateways
                .insert(p.i.name.clone(), (port.to_string(), outer.vlan, inner.vlan));
        }
        let tag = if p.i.name == port {
            None
        } else if let Some(v) = p.dot1q {
            Some(v)
        } else {
            continue;
        };
        if !sum.l3.get(port).is_some_and(|v| v.contains_key(&tag)) {
            continue;
        }
        let mine: Vec<&Group> = groups.iter().filter(|g| g.interface == p.i.name).collect();
        let not_read = unread.contains(&p.i.name);
        if mine.is_empty() && !not_read {
            continue;
        }
        let mut why = not_read.then(|| format!("{}: an FHRP group not read", p.i.name));
        let mut up: Vec<(Mac, IpAddr, Vec<SourceSpan>)> = Vec::new();
        for g in mine {
            match (&g.state, g.vmac) {
                (GroupState::Active, Some(m)) => {
                    up.extend(
                        g.addresses
                            .iter()
                            .map(|a| (m, IpAddr::V4(*a), g.spans.clone())),
                    );
                }
                (GroupState::Active, None) if why.is_none() => {
                    why = Some(format!(
                        "{}: {} group {}: virtual MAC not known",
                        p.i.name, g.what, g.group
                    ));
                }
                (GroupState::Unknown(w), _) if why.is_none() => {
                    why = Some(format!("{}: {} group {}: {w}", p.i.name, g.what, g.group));
                }
                (GroupState::Active, None)
                | (GroupState::NotActive, _)
                | (GroupState::Unknown(_), _) => {}
            }
        }
        let facts = match why {
            Some(w) => Err(w),
            None => crate::links::fhrp_facts(&p.i.name, &up),
        };
        sum.gateway_ports
            .insert(p.i.name.clone(), (port.to_string(), tag));
        sum.fhrp.insert((port.to_string(), tag), facts);
    }
}

/// Adds the routed ports of a router to its summary. A port that can end a
/// link is a physical port or a bundle that is not a bundle member and not
/// shut, whose type is not in `no_link`, with a MAC in `show interfaces`,
/// and with `l2transport` or a lowered interface: the port or a
/// sub-interface. A frame enters it at its hand-off. Its layer 3 addresses
/// are the addresses of the port and of its sub-interfaces by their dot1q
/// VLAN. The MAC of a sub-interface is its MAC in `show interfaces` and
/// of its `mac-address` line. The ARP rows of
/// the sub-interfaces with a VLAN are ARP rows of the summary. The LLDP and
/// CDP rows and the next hops of the route table complete it.
pub(crate) fn routed_summary(
    l: &L,
    sum: &mut Summary,
    ports: &[RouterPort],
    no_link: &[&str],
    st: &state::State,
    active: &[Port],
) {
    let states = st.interfaces.as_ref().and_then(|x| x.as_ref().ok());
    for i in ports {
        if let Some(c) = &i.channel {
            if i.shut
                || states
                    .and_then(|m| m.get(i.name))
                    .is_some_and(|s| s.admin_down || s.oper_up == Some(false))
            {
                sum.down_ports.insert(i.name.to_string());
            }
            sum.channel.insert(i.name.to_string(), c.clone());
        }
    }
    for i in ports {
        let lower_name = i.name.to_ascii_lowercase();
        let s = states.and_then(|m| m.get(i.name));
        if i.name.contains('.')
            || i.channel.is_some()
            || i.shut
            || no_link.iter().any(|t| lower_name.starts_with(t))
            || s.and_then(|s| s.oper_up) == Some(false)
            || (!i.l2transport && !active.iter().any(|p| parent(&p.i.name) == i.name))
        {
            continue;
        }
        let Some((s, m)) = s.and_then(|s| Some((s, s.mac?))) else {
            continue;
        };
        sum.entries
            .insert(i.name.to_string(), l.id(&format!("handoff/{}", i.name)));
        sum.port_macs.insert(i.name.to_string(), m);
        sum.port_spans.insert(i.name.to_string(), s.span.clone());
        if s.speed_mbps.is_some() || s.full_duplex.is_some() {
            sum.facts.insert(
                i.name.to_string(),
                LinkEnd {
                    endpoint: None,
                    speed_mbps: s.speed_mbps,
                    full_duplex: s.full_duplex,
                    media: None,
                    spans: vec![s.span.clone()],
                },
            );
        }
        let mut vlans = VlanAddrs::new();
        for p in active.iter().filter(|p| parent(&p.i.name) == i.name) {
            let vlan = if p.i.name == i.name {
                None
            } else if let Some(v) = p.dot1q {
                Some(v)
            } else {
                continue;
            };
            if let Some(v) = vlan {
                let collected = p
                    .mac
                    .map(|m| (m, p.state.clone().unwrap_or_else(|| l.span(p.i.lines))));
                let configured = nxos::config::configured_mac(&p.i).map(|m| (m, l.span(p.i.lines)));
                sum.sub_macs.insert(
                    (i.name.to_string(), v),
                    crate::links::sub_interface_mac(&p.i.name, collected, configured),
                );
            }
            let list = vlans.entry(vlan).or_default();
            list.extend(p.i.addresses.iter().filter_map(|a| iface_addr(&a.prefix)));
            list.extend(p.ipv6.iter().filter_map(|a| iface_addr(a)));
        }
        sum.l3.insert(i.name.to_string(), vlans);
    }
    for (protocol, n) in [("lldp", &st.lldp), ("cdp", &st.cdp)] {
        if let Some(Ok(rows)) = n {
            if protocol != "lldp" || st.lldp_unread.is_empty() {
                sum.neighbour_section = true;
                sum.neighbour_protocols.insert(protocol);
            }
            sum.neighbours.extend(rows.iter().cloned());
        }
    }
    if let Some(Ok(rib)) = &st.rib {
        sum.next_hops = rib.paths.iter().filter_map(|p| p.gateway).collect();
        for p in &rib.paths {
            if let Some(g) = p.gateway {
                let vrf = p.other_vrf.as_ref().unwrap_or(&p.vrf);
                sum.next_hop_vrfs.entry(g).or_default().insert(vrf.clone());
            }
        }
    }
    let vlan_of: BTreeMap<&str, u16> = active
        .iter()
        .filter_map(|p| Some((p.i.name.as_str(), p.dot1q?)))
        .collect();
    for a in st.arp.iter().flatten().flatten() {
        if let Some(v) = vlan_of.get(a.interface.as_str()) {
            sum.arp.push((Some(*v), a.ip, a.mac, a.span.clone()));
        } else if sum.entries.contains_key(a.interface.as_str()) {
            sum.arp.push((None, a.ip, a.mac, a.span.clone()));
        }
    }
}

/// The state of a group from the rows of its section: the state word of the
/// IPv4 row of the interface and the group, with the primary virtual
/// address of the config. `spans` takes the span of the row. A group with a
/// line that is not read has a state that is not known.
pub(crate) fn group_state(
    group: u32,
    primary: Option<Ipv4Addr>,
    unhandled: &[String],
    iface: &str,
    rows: &Section<Vec<HsrpRow>>,
    rules: &GroupRules,
    spans: &mut Vec<SourceSpan>,
) -> GroupState {
    if !unhandled.is_empty() {
        return GroupState::Unknown(format!("lines {} not read", unhandled.join(", ")));
    }
    let Some(primary) = primary else {
        return GroupState::Unknown("no virtual address in the config".into());
    };
    let cmd = rules.command;
    let rows = match rows {
        None => return GroupState::Unknown(format!("no {cmd} section")),
        Some(Err(e)) => return GroupState::Unknown(format!("{cmd} not read: {e}")),
        Some(Ok(rows)) => rows,
    };
    let mine: Vec<&HsrpRow> = rows
        .iter()
        .filter(|r| r.interface == iface && r.group == group)
        .filter(|r| !r.address.is_some_and(|a| a.is_ipv6()))
        .collect();
    let [r] = mine.as_slice() else {
        return GroupState::Unknown(format!("{} IPv4 rows of the group in {cmd}", mine.len()));
    };
    spans.push(r.span.clone());
    if let Some(a) = r.address
        && a != IpAddr::V4(primary)
    {
        return GroupState::Unknown(format!("address {a} in {cmd}, {primary} in the config"));
    }
    let word = r.state.to_ascii_lowercase();
    if word == rules.active {
        GroupState::Active
    } else if rules.not_active.contains(&word.as_str()) {
        GroupState::NotActive
    } else {
        GroupState::Unknown(format!("state {:?} not known", r.state))
    }
}

/// The collected state of a group of the interface `iface` with the state
/// `state` from the rows `rows`: an HSRP group that is not active with the
/// state word `Standby` is `FhrpState::Standby`.
pub(crate) fn fhrp_state(
    state: &GroupState,
    rows: &Section<Vec<HsrpRow>>,
    iface: &str,
    group: u32,
) -> crate::links::FhrpState {
    use crate::links::FhrpState;
    match state {
        GroupState::Active => FhrpState::Active,
        GroupState::Unknown(why) => FhrpState::Unknown(why.clone()),
        GroupState::NotActive => {
            let standby = rows.iter().flatten().flatten().any(|r| {
                r.interface == iface
                    && r.group == group
                    && !r.address.is_some_and(|a| a.is_ipv6())
                    && r.state.eq_ignore_ascii_case("standby")
            });
            if standby {
                FhrpState::Standby
            } else {
                FhrpState::Other
            }
        }
    }
}

pub(crate) fn reported_peer(
    rows: &Section<Vec<HsrpRow>>,
    iface: &str,
    group: u32,
) -> Option<Ipv4Addr> {
    let mut matched = rows.as_ref()?.as_ref().ok()?.iter().filter(|r| {
        r.interface == iface && r.group == group && r.address.is_some_and(|a| a.is_ipv4())
    });
    let row = matched.next()?;
    if matched.next().is_some() {
        return None;
    }
    row.peer
}

pub(crate) fn fhrp_peers(groups: &[Group]) -> BTreeMap<(String, String, u32), Ipv4Addr> {
    groups
        .iter()
        .filter_map(|g| Some(((g.interface.clone(), g.what.into(), g.group), g.peer?)))
        .collect()
}

pub(crate) fn fhrp_sources(groups: &[Group]) -> BTreeMap<(String, String, u32), Vec<SourceSpan>> {
    groups
        .iter()
        .map(|g| {
            (
                (g.interface.clone(), g.what.to_string(), g.group),
                g.spans.clone(),
            )
        })
        .collect()
}

/// The collected state of each group, by the config name of its interface,
/// `HSRP` or `VRRP`, and the group number.
pub(crate) fn fhrp_states(
    groups: &[Group],
) -> BTreeMap<(String, String, u32), crate::links::FhrpState> {
    groups
        .iter()
        .map(|g| {
            (
                (g.interface.clone(), g.what.to_string(), g.group),
                g.collected.clone(),
            )
        })
        .collect()
}

/// The state of a group of the device `device` on the interface with the
/// config name `interface` and the virtual addresses `addresses`: the
/// election of `fhrp` of a virtual address, else `state`.
pub(crate) fn elected(
    state: GroupState,
    fhrp: &crate::links::Elections,
    device: &str,
    interface: &str,
    (protocol, group): (&str, u32),
    addresses: &[Ipv4Addr],
    spans: &mut Vec<SourceSpan>,
) -> GroupState {
    match crate::links::Election::of(
        fhrp,
        device,
        interface,
        protocol,
        group,
        addresses.iter().map(|a| IpAddr::V4(*a)),
        spans,
    ) {
        None => state,
        Some(Ok(true)) => GroupState::Active,
        Some(Ok(false)) => GroupState::NotActive,
        Some(Err(why)) => GroupState::Unknown(why),
    }
}

/// The note of a group whose state or virtual MAC is not known.
pub(crate) fn group_note(l: &mut L, g: &Group, rules: &GroupRules) {
    match (&g.state, g.vmac) {
        (GroupState::Unknown(why), _) => l.note(format!(
            "{}: {} group {}: {why}, virtual address and MAC unknown",
            g.interface, g.what, g.group
        )),
        (GroupState::Active, None) => l.note(format!(
            "{}: {} group {}: {}, virtual MAC not known",
            g.interface, g.what, g.group, rules.no_vmac
        )),
        _ => {}
    }
}

/// The virtual addresses of the groups in the route table: a local route
/// for an active group, and a route with no next hop for a group whose
/// state is not known.
pub(crate) fn vips(groups: &[Group], active: &[Port]) -> Vec<Vip> {
    groups
        .iter()
        .flat_map(|g| {
            let local = match g.state {
                GroupState::Active => true,
                GroupState::Unknown(_) => false,
                GroupState::NotActive => return Vec::new(),
            };
            let vrf = active
                .iter()
                .find(|p| p.i.name == g.interface)
                .map_or(DEFAULT_VRF, Port::vrf);
            g.addresses
                .iter()
                .map(|a| Vip {
                    vrf: vrf.to_string(),
                    ip: IpAddr::V4(*a),
                    local,
                    spans: g.spans.clone(),
                })
                .collect()
        })
        .collect()
}

/// The words of `show hsrp`.
const HSRP_RULES: GroupRules = GroupRules {
    what: "HSRP",
    command: "show hsrp",
    active: HSRP_ACTIVE,
    not_active: HSRP_NOT_ACTIVE,
    no_vmac: "no virtual MAC of the HSRP version and the group number",
};

/// The words of `show vrrp`.
const VRRP_RULES: GroupRules = GroupRules {
    what: "VRRP",
    command: "show vrrp",
    active: VRRP_MASTER,
    not_active: VRRP_NOT_MASTER,
    no_vmac: "group number outside 1 to 255",
};

/// The IPv4 HSRP or VRRP groups of the lowered interfaces with their state
/// and their virtual MAC. A group whose state cannot be read, or with a
/// line that is not read, has a state that is not known. The virtual MAC of
/// an HSRP group is `hsrp_vmac`. The virtual MAC of a VRRP group is
/// `profile::vrrp_vmac`. A group with a virtual address of `fhrp` takes the
/// state of its election ([`elected`]).
#[allow(clippy::too_many_arguments)]
fn fhrp(
    l: &mut L,
    cfg: &Config,
    list: &[super::config::FhrpGroup],
    rows: &Section<Vec<HsrpRow>>,
    rules: &GroupRules,
    active: &[Port],
    names: &nxos::names::Names,
    fhrp: &crate::links::Elections,
) -> Vec<Group> {
    let mut out = Vec::new();
    for g in list {
        let iface = names.resolve(&g.interface);
        if !active.iter().any(|p| p.i.name == iface) {
            if !cfg.interfaces.iter().any(|i| i.name == iface) {
                l.note(format!(
                    "{} group {} of {}: no such interface in the config",
                    rules.what, g.group, g.interface
                ));
            }
            continue;
        }
        let mut spans = vec![l.span(g.lines)];
        spans.extend(g.addresses.iter().map(|(_, x)| l.span(*x)));
        let vmac = if rules.what == VRRP_RULES.what {
            super::profile::vrrp_vmac(g.group)
        } else {
            hsrp_vmac(g).map(|(m, lines)| {
                spans.extend(lines.into_iter().map(|x| l.span(x)));
                m
            })
        };
        let state = group_state(
            g.group,
            g.addresses.first().map(|a| a.0),
            &g.unhandled,
            &iface,
            rows,
            rules,
            &mut spans,
        );
        let collected = fhrp_state(&state, rows, &iface, g.group);
        let addresses: Vec<Ipv4Addr> = g.addresses.iter().map(|a| a.0).collect();
        let state = elected(
            state,
            fhrp,
            l.dev,
            &g.interface,
            (rules.what, g.group),
            &addresses,
            &mut spans,
        );
        let group = Group {
            peer: reported_peer(rows, &iface, g.group),
            what: rules.what,
            group: g.group,
            addresses,
            interface: iface,
            state,
            vmac,
            spans,
            collected,
        };
        group_note(l, &group, rules);
        out.push(group);
    }
    out
}

/// The virtual MAC of an IPv4 HSRP group with the lines of its value other
/// than the group line: the MAC of the `mac-address` line, else
/// `profile::hsrp_vmac` of the version of the group, `HSRP_DEFAULT_VERSION`
/// with no version line. A version word that the reader cannot read gives
/// no virtual MAC.
fn hsrp_vmac(g: &super::config::FhrpGroup) -> Option<(Mac, Vec<Lines>)> {
    if let Some((m, x)) = g.mac {
        return Some((m, vec![x]));
    }
    let (version, lines) = match g.version {
        None => (super::profile::HSRP_DEFAULT_VERSION, Vec::new()),
        Some((v, x)) => (v?, if x == g.lines { Vec::new() } else { vec![x] }),
    };
    super::profile::hsrp_vmac(version, g.group).map(|m| (m, lines))
}

/// A virtual MAC is local only on the encapsulation of its group.
/// The caller checks double tags before single tags and untagged frames last.
fn group_rules(
    port: &Port,
    groups: &[&Group],
    active: &BTreeSet<Mac>,
    unread: Vec<(&str, SourceSpan)>,
    known: &BTreeSet<Mac>,
) -> Vec<FRule<RuleAction>> {
    let mut rules = Vec::new();
    let mut foreign = active.clone();
    let scoped = |dst_mac| {
        let mut fields = MatchFields {
            dst_mac,
            ..MatchFields::any()
        };
        if let Some((outer, inner)) = port.qinq {
            fields.vlan = PortCond::one(outer.vlan);
            fields.vlan_tpid = PortCond::one(outer.tpid);
            fields.inner_vlan = PortCond::one(inner.vlan);
            fields.inner_vlan_tpid = PortCond::one(inner.tpid);
        } else if let Some(v) = port.dot1q {
            fields.vlan = PortCond::one(v);
            fields.vlan_tpid = PortCond::one(VlanTag::dot1q(v).tpid);
        }
        fields
    };
    for g in groups.iter().filter(|g| g.interface == port.i.name) {
        if let Some(mac) = g.vmac
            && !matches!(g.state, GroupState::NotActive)
        {
            foreign.remove(&mac);
        }
        if g.vmac.is_none() && !matches!(g.state, GroupState::NotActive) {
            let mut rule = FRule::unhandled_within(
                format!(
                    "{}: virtual MAC not known for {} group {}",
                    g.interface, g.what, g.group
                ),
                RulePredicate::exact(scoped(MacCond::Any)),
                g.spans[0].clone(),
            );
            rule.spans = g.spans.clone();
            return vec![rule];
        }
        if let (GroupState::Unknown(_), Some(mac)) = (&g.state, g.vmac) {
            let mut rule = FRule::new(
                format!(
                    "{}: virtual MAC of an {} group of unknown state",
                    g.interface, g.what
                ),
                RulePredicate::bounded(
                    MatchFields {
                        dst_mac: MacCond::In(BTreeSet::new()),
                        ..MatchFields::any()
                    },
                    scoped(MacCond::In(BTreeSet::from([mac]))),
                ),
                RuleAction::Deny,
            );
            rule.spans = g.spans.clone();
            rules.push(rule);
        }
    }
    if !foreign.is_empty() {
        let fields = scoped(MacCond::In(foreign.clone()));
        let mut rule = if let Some((what, span)) = unread.first() {
            FRule::unhandled_within(
                format!("{}: virtual MAC ownership not known: {what}", port.i.name),
                RulePredicate::exact(fields),
                span.clone(),
            )
        } else {
            FRule::new(
                format!("{}: virtual MAC of another interface", port.i.name),
                RulePredicate::exact(fields),
                RuleAction::Deny,
            )
        };
        rule.spans = groups
            .iter()
            .filter(|g| g.vmac.is_some_and(|m| foreign.contains(&m)))
            .flat_map(|g| g.spans.clone())
            .chain(unread.iter().map(|(_, span)| span.clone()))
            .collect();
        rules.push(rule);
    }
    if let Some((what, span)) = unread.first() {
        // Preserve the interface MAC and active groups. An unread
        // group can affect other addresses only on this encapsulation.
        rules.push(FRule::new(
            format!("{}: known router address", port.i.name),
            RulePredicate::exact(scoped(MacCond::In(known.clone()))),
            RuleAction::Permit,
        ));
        let mut rule = FRule::unhandled_within(
            format!("{}: virtual MAC ownership not known: {what}", port.i.name),
            RulePredicate::exact(scoped(MacCond::Any)),
            span.clone(),
        );
        rule.spans = unread.into_iter().map(|(_, span)| span).collect();
        rules.push(rule);
    }
    rules
}

/// The hand-off of each port with a link: the MACs of the port, of its
/// sub-interfaces and of its active groups go to the ingress of the port or
/// of the sub-interface of the dot1q VLAN. A frame to the virtual MAC of a
/// group whose state is not known gives `Unknown`, as does a frame of an
/// interface in `unlowered`: each frame of its VLAN, or of a routed
/// interface each frame of its VLAN to a MAC of the router, if it can take
/// a tagged frame, and the untagged frames of an interface that can take
/// them. If an active group or a group whose state is not known has no
/// known virtual MAC, each frame of its encapsulation gives `Unknown`. Each entry of
/// `other_fhrp` holds an interface, `None` for each port, the text of the
/// group or the line, and its lines. A frame to a MAC of no router on the
/// port of the interface gives `Unknown`.
pub(crate) fn handoffs(
    l: &mut L,
    active: &[Port],
    groups: &[Group],
    sum: &Summary,
    ext: &External,
    unlowered: &[Unlowered],
    other_fhrp: &[(Option<String>, String, Lines)],
) {
    for (port, peers) in &ext.peers {
        if !sum.entries.contains_key(port) || peers.is_empty() {
            continue;
        }
        let f = format!("handoff/{port}");
        let mine: Vec<&Port> = active
            .iter()
            .filter(|p| parent(&p.i.name) == port)
            .collect();
        let mut spans: Vec<SourceSpan> = peers.iter().flat_map(|p| p.provenance.clone()).collect();
        spans.extend(mine.iter().map(|p| l.span(p.i.lines)));
        let on_port: Vec<&Group> = groups
            .iter()
            .filter(|g| mine.iter().any(|p| p.i.name == g.interface))
            .collect();
        let mut macs: BTreeSet<Mac> = sum.port_macs.get(port).copied().into_iter().collect();
        macs.extend(mine.iter().filter_map(|p| p.mac));
        let physical = macs.clone();
        let mut unknown: BTreeSet<Mac> = BTreeSet::new();
        let mut blind: Vec<String> = Vec::new();
        for g in &on_port {
            match (&g.state, g.vmac) {
                (GroupState::Active, Some(m)) => {
                    macs.insert(m);
                    spans.extend(g.spans.iter().cloned());
                }
                (GroupState::Unknown(_), Some(m)) => {
                    unknown.insert(m);
                }
                (GroupState::Unknown(_) | GroupState::Active, None) => {
                    if mine.iter().any(|p| {
                        p.i.name == g.interface
                            && p.i.name != *port
                            && p.dot1q.is_none()
                            && p.qinq.is_none()
                    }) {
                        blind.push(format!("{} group {} of {}", g.what, g.group, g.interface));
                    }
                }
                (GroupState::NotActive, _) => {}
            }
        }
        if !blind.is_empty() {
            let span = l.span(mine.first().map_or_else(Default::default, |p| p.i.lines));
            let s = l.sink(
                &f,
                format!("{port}: virtual MAC not known: {}", blind.join(", ")),
                span,
            );
            l.add(s);
            continue;
        }
        let tagged: BTreeSet<u16> = mine.iter().filter_map(|p| p.dot1q).collect();
        let mut rules: Vec<FRule<RuleAction>> = Vec::new();
        for u in unlowered
            .iter()
            .filter(|u| parent(&u.name) == port && u.tagged)
        {
            let vlans = u
                .vlan
                .map_or_else(|| other_vlans(&tagged), |v| vec![(v, v)]);
            let dst_mac = if u.routed {
                MacCond::In(macs.union(&unknown).copied().collect())
            } else {
                MacCond::Any
            };
            let mut rule = FRule::new(
                format!("{port}: {}", u.reason),
                RulePredicate::bounded(
                    MatchFields {
                        vlan: PortCond::In(Vec::new()),
                        ..MatchFields::any()
                    },
                    MatchFields {
                        dst_mac,
                        vlan: PortCond::In(vlans),
                        inner_vlan: if u.stacked {
                            PortCond::In(vec![(0, 4095)])
                        } else {
                            PortCond::Any
                        },
                        ..MatchFields::any()
                    },
                ),
                RuleAction::Deny,
            );
            rule.spans = vec![l.span(u.lines)];
            rules.push(rule);
        }
        let mut meta = l.meta(&f, spans);
        let virtual_macs = if meta.profile == "iosxr" {
            macs.difference(&physical).copied().collect()
        } else {
            BTreeSet::new()
        };
        let mut single = Vec::new();
        let mut untagged = Vec::new();
        for p in &mine {
            let unread = other_fhrp
                .iter()
                .filter(|(i, _, _)| i.as_ref().is_none_or(|name| name == &p.i.name))
                .map(|(_, what, lines)| (what.as_str(), l.span(*lines)))
                .collect();
            let scoped = group_rules(p, &on_port, &virtual_macs, unread, &macs);
            if p.qinq.is_some() {
                rules.extend(scoped);
            } else if p.dot1q.is_some() {
                single.extend(scoped);
            } else {
                untagged.extend(scoped);
            }
        }
        if !single.is_empty() {
            rules.push(FRule::new(
                format!("{port}: a double-tagged frame"),
                RulePredicate::exact(MatchFields {
                    inner_vlan: PortCond::In(vec![(0, 4095)]),
                    ..MatchFields::any()
                }),
                RuleAction::Permit,
            ));
            rules.extend(single);
        }
        // The untagged frames come after each tagged frame.
        let open: Vec<&Unlowered> = unlowered
            .iter()
            .filter(|u| parent(&u.name) == port && u.untagged)
            .collect();
        if !open.is_empty() || !untagged.is_empty() {
            rules.push(FRule::new(
                format!("{port}: a tagged frame"),
                RulePredicate::exact(MatchFields {
                    vlan: PortCond::In(vec![(0, 4095)]),
                    ..MatchFields::any()
                }),
                RuleAction::Permit,
            ));
        }
        rules.extend(untagged);
        for u in open {
            let dst_mac = if u.routed {
                MacCond::In(macs.union(&unknown).copied().collect())
            } else {
                MacCond::Any
            };
            let mut rule = FRule::new(
                format!("{port}: {}", u.reason),
                RulePredicate::bounded(
                    MatchFields {
                        dst_mac: MacCond::In(BTreeSet::new()),
                        ..MatchFields::any()
                    },
                    MatchFields {
                        dst_mac,
                        ..MatchFields::any()
                    },
                ),
                RuleAction::Deny,
            );
            rule.spans = vec![l.span(u.lines)];
            rules.push(rule);
        }
        if !rules.is_empty() {
            let next = format!("{f}/mac");
            meta.id = l.id(&next);
            let gate_spans = rules.iter().flat_map(|r| r.spans.clone()).collect();
            let meta = l.meta(&f, gate_spans);
            l.add(AclMatch {
                meta,
                acl: ObjectId::new(format!("{}:{f}", l.dev)),
                rules,
                default: RuleAction::Permit,
                next: l.id(&next),
                skips_local: false,
            });
        }
        let unread: Vec<&(Option<String>, String, Lines)> = other_fhrp
            .iter()
            .filter(|(i, _, _)| {
                i.as_deref()
                    .is_none_or(|i| parent(i) == port && !mine.iter().any(|p| p.i.name == i))
            })
            .collect();
        let unknown_mac_reason = (!unread.is_empty()).then(|| {
            let what: BTreeSet<String> = unread.iter().map(|(_, w, _)| w.clone()).collect();
            let what: Vec<String> = what.into_iter().collect();
            (
                format!("{port}: virtual MAC not known: {}", what.join(", ")),
                unread.iter().map(|(_, _, x)| l.span(*x)).collect(),
            )
        });
        l.add(Layer3HandOff {
            compiled: Default::default(),
            tags: rsim_functions::TagRules::not_known(l.port_tpids(), None),
            meta,
            macs,
            unknown_mac_reason,
            untagged: mine
                .iter()
                .find(|p| p.i.name == *port)
                .map(|p| l.id(&format!("in/{}", p.i.name))),
            tagged: mine
                .iter()
                .filter_map(|p| Some((VlanTag::dot1q(p.dot1q?), l.id(&format!("in/{}", p.i.name)))))
                .collect(),
            stacked: mine
                .iter()
                .filter_map(|p| Some((p.qinq?, l.id(&format!("in/{}", p.i.name)))))
                .collect(),
        });
    }
}

/// The next hops through ARP, the output ACLs, the output QoS and egress.
/// An egress whose port has one peer goes over the link, with the MAC of
/// the interface as the source MAC and the dot1q VLAN of a sub-interface as
/// the tag. The egress of an interface in `svis` goes untagged to the
/// function of its SVI port, with the MAC of the SVI as the source MAC.
pub(crate) fn next_hops(
    l: &mut L,
    active: &[Port],
    st: &state::State,
    ext: &External,
    svis: &BTreeMap<String, (FunctionId, Mac)>,
    vrfs: Option<BTreeMap<InterfaceId, VrfId>>,
    broadcasts: Vec<rsim_functions::routing::DirectedBroadcast>,
) {
    let mut rows: Vec<(std::net::IpAddr, Neighbour)> = Vec::new();
    for a in st
        .arp
        .iter()
        .flatten()
        .flatten()
        .chain(st.nd.iter().flatten().flatten())
    {
        rows.push((
            a.ip,
            Neighbour {
                interface: InterfaceId::new(&a.interface),
                target: NeighbourTarget::Link,
                owner: format!("{:?}", a.mac),
                mac: Some(a.mac),
                spans: vec![a.span.clone()],
                assumption: None,
            },
        ));
    }
    let mut neighbours: rsim_functions::NeighbourTable = rows.into_iter().collect();
    for rule in broadcasts {
        neighbours.set_broadcast(rule);
    }
    if let Some(vrfs) = vrfs {
        neighbours.scope_by_interface(vrfs);
    }
    for an in &ext.added_neighbours {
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
    let filtered_out = |i: &nxos::config::Interface, l: &L| {
        i.acl_out.is_some()
            || i.acl6_out.is_some()
            || !i.unhandled.is_empty()
            || crate::bundles::reason(&l.channels.uncertain, &i.name).is_some()
    };
    let meta = l.meta("nexthop", vec![l.first_line()]);
    l.add(NextHopResolution {
        meta,
        neighbours,
        complete: false,
        egress: active
            .iter()
            .map(|p| {
                let i = &p.i;
                let f = if filtered_out(i, l) {
                    format!("acl-out/{}", i.name)
                } else if i.qos_out.is_some() {
                    format!("qos-out/{}", i.name)
                } else {
                    format!("out/{}", i.name)
                };
                (InterfaceId::new(&i.name), l.id(&f))
            })
            .collect(),
        point_to_point: active
            .iter()
            .filter_map(|p| Some((InterfaceId::new(&p.i.name), p.peer.clone()?)))
            .collect(),
    });
    for p in active {
        let i = &p.i;
        let out = format!("out/{}", i.name);
        let after_acl = match &i.qos_out {
            Some(_) => format!("qos-out/{}", i.name),
            None => out.clone(),
        };
        if filtered_out(i, l) {
            let f = l.interface_acl(i, i.acl_out.as_ref(), "out", &after_acl);
            l.add(f);
        }
        if let Some((policy, lines)) = &i.qos_out {
            let f = l.qos(&after_acl, policy, *lines, &out);
            l.add(f);
        }
        let meta = l.meta(&out, vec![l.span(i.lines)]);
        let (link, rewrite, tag) = match svis.get(&i.name) {
            Some((port, m)) => (
                vec![Link {
                    peer: Some(port.clone()),
                    delay_ns: None,
                    provenance: vec![l.span(i.lines)],
                    facts: None,
                }],
                Rewrite {
                    src_mac: Some(FieldValue::Known(*m)),
                    ..Rewrite::default()
                },
                Tag::Untagged,
            ),
            None => egress_link(l, p, st, ext),
        };
        l.add(Egress {
            mtu: None,
            meta,
            interface: InterfaceId::new(&i.name),
            mode: EgressMode::Routed,
            links: link,
            rewrite,
            tag,
            exit: None,
        });
    }
}

/// The links, the rewrite and the tag of the egress of an interface: one
/// link for each peer of its port, for example 2 for a port to the 2
/// switches of a vPC pair. An interface whose port has no peer keeps the tag
/// and has no link.
fn egress_link(
    l: &mut L,
    p: &Port,
    st: &state::State,
    ext: &External,
) -> (Vec<Link>, Rewrite, Tag) {
    let name = &p.i.name;
    let port = parent(name);
    let none = (Vec::new(), Rewrite::default(), Tag::Keep);
    let peers = match ext.peers.get(port) {
        Some(list) if !list.is_empty() => list,
        _ => return none,
    };
    let tag = if name == port {
        Some(Tag::Untagged)
    } else if let Some((outer, inner)) = p.qinq {
        Some(Tag::Two(outer, inner))
    } else {
        p.dot1q.map(|v| Tag::Vlan(VlanTag::dot1q(v)))
    };
    let src = p.mac.or_else(|| {
        st.interfaces
            .as_ref()
            .and_then(|x| x.as_ref().ok())
            .and_then(|m| m.get(port)?.mac)
    });
    let (Some(tag), Some(m)) = (tag, src) else {
        let why = if tag.is_none() {
            "sub-interface with no dot1q VLAN"
        } else {
            "no MAC in show interfaces"
        };
        l.note(format!("{name}: {why}, no link"));
        return none;
    };
    let local = link_end(st, port).unwrap_or_default();
    (
        peers
            .iter()
            .map(|peer| Link {
                peer: Some(peer.target.clone()),
                delay_ns: None,
                provenance: peer.provenance.clone(),
                facts: Some(LinkFacts {
                    local: local.clone(),
                    remote: peer.remote.clone(),
                }),
            })
            .collect(),
        Rewrite {
            src_mac: Some(FieldValue::Known(m)),
            ..Rewrite::default()
        },
        tag,
    )
}

/// The physical facts of a port from `show interfaces`.
fn link_end(st: &state::State, port: &str) -> Option<LinkEnd> {
    let s = st.interfaces.as_ref()?.as_ref().ok()?.get(port)?;
    Some(LinkEnd {
        endpoint: None,
        speed_mbps: s.speed_mbps,
        full_duplex: s.full_duplex,
        media: None,
        spans: vec![s.span.clone()],
    })
}

/// The edge interfaces: each interface with a connected network.
pub(crate) fn edges(l: &mut L, device: &str, active: &[Port]) {
    for p in active {
        let nets: Vec<Prefix> =
            p.i.addresses
                .iter()
                .filter_map(|a| iface_addr(&a.prefix))
                .filter(|(_, len)| *len < 32)
                .chain(
                    p.ipv6
                        .iter()
                        .filter_map(|a| global_ipv6(a))
                        .filter(|(_, len)| *len < 128),
                )
                .map(|(a, len)| Prefix::new(a, len))
                .collect();
        if !nets.is_empty() {
            l.out.edges.push(EdgeInterface {
                device: device.into(),
                interface: InterfaceId::new(&p.i.name),
                networks: nets,
                provenance: p.address_spans(l, p.i.lines),
            });
        }
    }
}

/// Compares the VRF members of `show vrf all detail` with the `vrf` lines
/// of the config. Each difference gives a note; the config decides.
fn cross_check(l: &mut L, cfg: &Config, st: &state::State) {
    let Some(Ok(rows)) = &st.vrfs else {
        return;
    };
    let mut listed: BTreeMap<&str, &str> = BTreeMap::new();
    for r in rows {
        for i in &r.interfaces {
            listed.insert(i.as_str(), r.vrf.as_str());
        }
    }
    let configured: BTreeSet<&str> = cfg.interfaces.iter().map(|i| i.name.as_str()).collect();
    for i in &cfg.interfaces {
        let c = i.vrf.as_ref().map(|v| v.0.as_str());
        let s = listed.get(i.name.as_str()).copied();
        match (c, s) {
            (Some(c), None) => l.note(format!(
                "{}: VRF {c} in the config, not in show vrf all detail, config used",
                i.name
            )),
            (c, Some(s)) if c != Some(s) => l.note(format!(
                "{}: VRF {s} in show vrf all detail, {} in the config, config used",
                i.name,
                c.map_or("the default VRF".to_string(), |c| format!("VRF {c}"))
            )),
            _ => {}
        }
    }
    for (i, v) in &listed {
        if !configured.contains(i) {
            l.note(format!(
                "{i}: VRF {v} in show vrf all detail, no such interface in the config"
            ));
        }
    }
}

/// The route code of a path, without the `*` of a candidate default.
fn code(protocol: &str) -> &str {
    let first = protocol.split_whitespace().next().unwrap_or_default();
    first.split('*').next().unwrap_or_default()
}

/// The paths that are not backup paths.
fn primary<'a>(paths: &[&'a RoutePath]) -> Vec<&'a RoutePath> {
    let mut active: Vec<_> = paths.iter().copied().filter(|p| !p.backup).collect();
    if active.iter().any(|p| null_path(p)) && active.iter().any(|p| !null_path(p)) {
        let best = active.iter().filter_map(|p| p.distance).min();
        active.retain(|p| p.distance.is_none() || p.distance == best);
        active.sort_by_key(|p| null_path(p));
    }
    active
}

fn null_path(p: &RoutePath) -> bool {
    p.interface
        .as_deref()
        .is_some_and(|i| i.eq_ignore_ascii_case("null0"))
}

fn line_of(s: &SourceSpan) -> String {
    format!("{} line {}", s.file, s.first_line)
}

/// The FIB of a VRF from the route table section. A route table line that
/// is not read makes the lookup of its prefix unknown; such a line with no
/// prefix makes each lookup of the VRF unknown, as does a VRF that the
/// section does not have, with the reason that its route table is not
/// collected if its config has a dynamic routing protocol. The addresses of the interfaces of the VRF are
/// local routes, as are the virtual addresses of the active HSRP and VRRP groups; the
/// virtual address of a group whose state is not known has no next hop.
/// A VRF has an IPv4 table with an IPv4 route, an unread line that is not
/// IPv6 or a header in `Rib::tables`. In a VRF of `Hops::ipv6`, the IPv6
/// packets follow the IPv6 routes, and the IPv6 addresses of the interfaces
/// other than the link-local addresses are local routes, also with no IPv4
/// table. In host mode only local IPv6 addresses apply. With forwarding
/// enabled, an absent table leaves nonlocal IPv6 unresolved. Next hops go
/// to the function of `hops`. A VRF whose table header the section holds
/// with no route has an empty collected table. The guard compares each
/// collected family. A VRF with no IPv4 table or an unread line adds its
/// reason to `Lowered::unguarded`.
pub(crate) fn fib(
    l: &mut L,
    vrf: &str,
    active: &[Port],
    rib: Option<&Rib>,
    vips: &[Vip],
    hops: &Hops,
) -> Fib {
    let mut t = Fib::new();
    let mut ipv4_read = false;
    let mut ipv6_read = false;
    let mut gaps6 = Vec::new();
    let v6 = hops.ipv6.contains(vrf);
    let all: Prefix = "0.0.0.0/0".parse().expect("a valid prefix");
    let unknown_all =
        |spans: Vec<SourceSpan>| Route::unknown(RouteKind::Static, ROUTES_NOT_READ, spans);
    let not_collected = |l: &L| {
        let spans = match hops.dynamic.get(vrf) {
            Some(found) => found
                .iter()
                .map(|&(first, last)| l.span(Lines { first, last }))
                .collect(),
            None => active
                .iter()
                .filter(|p| p.i.vrf.as_deref().unwrap_or(DEFAULT_VRF) == vrf)
                .map(|p| l.span(p.i.lines))
                .collect(),
        };
        Route::unknown_with(
            RouteKind::Static,
            rsim_core::ReasonCode::NotCollected,
            TABLE_NOT_COLLECTED,
            spans,
        )
    };
    let added = matches!(hops.pass, crate::scenario::Pass::Scenario(sc) if sc.added_device);
    match rib {
        None if added => {
            l.out
                .unguarded
                .insert(vrf.to_string(), TABLE_NOT_COLLECTED.to_string());
            let mine: Vec<&Port> = active
                .iter()
                .filter(|p| p.i.vrf.as_deref().unwrap_or(DEFAULT_VRF) == vrf)
                .collect();
            let hop = |l: &L, iface: &str, gw: Option<IpAddr>| RouteNextHop {
                interface: InterfaceId::new(iface),
                gateway: gw,
                next: l.id(hops.next),
            };
            let mut cands = Vec::new();
            for p in &mine {
                for a in &p.i.addresses {
                    if let Some((ip, len)) = iface_addr(&a.prefix)
                        && len < 32
                    {
                        cands.push(Candidate::new(
                            Prefix::new(ip, len),
                            hops.platform.distance(rsim_routing::Origin::Connected),
                            Route::new(
                                RouteKind::Connected,
                                vec![hop(l, &p.i.name, None)],
                                vec![l.span(a.lines)],
                            ),
                        ));
                    }
                }
            }
            add_statics(l, vrf, active, hops, v6, &mut cands);
            let ospf = crate::ospf::routes::OspfRoutes::of(hops.ospf, vrf, hops.platform);
            let interface_of = |gw: IpAddr| {
                mine.iter()
                    .find(|p| {
                        p.i.addresses.iter().any(|a| {
                            iface_addr(&a.prefix).is_some_and(|(ip, len)| {
                                len < 32 && Prefix::new(ip, len).contains(gw)
                            })
                        })
                    })
                    .map(|p| p.i.name.clone())
            };
            cands.extend(ospf.candidates(
                hops.platform,
                false,
                &|i, gw| hop(l, i, gw),
                &interface_of,
            ));
            if let Some(b) = hops.bgp.get(vrf) {
                cands.extend(b.candidates.iter().cloned());
            }
            t = install(cands, (hops.rules)(vrf));
        }
        None => {
            l.out
                .unguarded
                .insert(vrf.to_string(), TABLE_NOT_COLLECTED.to_string());
            t.insert(all, not_collected(l));
        }
        Some(rib) => {
            let mine = |v: &Option<String>| v.as_deref().is_none_or(|v| v == vrf);
            let whole: Vec<&UnreadRoute> = rib
                .unread
                .iter()
                .filter(|u| u.ipv4 && u.prefix.is_none() && mine(&u.vrf))
                .collect();
            let present = rib.paths.iter().any(|p| p.vrf == vrf && p.prefix.is_ipv4())
                || rib
                    .unread
                    .iter()
                    .any(|u| u.vrf.as_deref() == Some(vrf) && u.ipv4)
                || rib.tables.contains(vrf);
            for u in rib
                .unread
                .iter()
                .filter(|u| !u.ipv4 && u.prefix.is_none() && mine(&u.vrf))
            {
                l.note(format!(
                    "VRF {vrf}: {} not read: {}, IPv6 route lookups unknown",
                    line_of(&u.span),
                    u.text
                ));
                gaps6.push(u.span.clone());
            }
            ipv6_read = v6 && gaps6.is_empty();
            if !whole.is_empty() {
                for u in &whole {
                    l.note(format!(
                        "VRF {vrf}: {} not read: {}, IPv4 route lookups unknown",
                        line_of(&u.span),
                        u.text
                    ));
                }
                t.insert(
                    all,
                    unknown_all(whole.iter().map(|u| u.span.clone()).collect()),
                );
                l.out
                    .unguarded
                    .insert(vrf.to_string(), ROUTES_NOT_READ.to_string());
            } else if !present {
                l.note(format!(
                    "VRF {vrf}: no IPv4 route table for this VRF, IPv4 route lookups unknown"
                ));
                t.insert(all, not_collected(l));
                l.out
                    .unguarded
                    .insert(vrf.to_string(), TABLE_NOT_COLLECTED.to_string());
            } else {
                ipv4_read = true;
            }
            if ipv4_read || ipv6_read {
                let observed = |p: Prefix| if p.is_ipv4() { ipv4_read } else { ipv6_read };
                routes(l, &mut t, vrf, rib, &mine, hops, &observed);
            }
        }
    }
    let mut owners = Vec::new();
    let mut locals = Vec::new();
    let mut local = |prefix, route| locals.push((prefix, route));
    for p in active.iter().filter(|p| p.vrf() == vrf) {
        let local_route = |ip, len, lines| {
            let host = Prefix::host(ip);
            let mut spans = if ip.is_ipv4() {
                p.address_spans(l, lines)
            } else {
                vec![l.span(lines)]
            };
            spans.extend_from_slice(l.channels.spans(&p.i.name));
            // Configured XR physical addresses become local only when
            // the port is live. A selected local or connected row on the
            // same port is independent evidence if show interfaces failed.
            if hops.platform == Platform::Iosxr
                && !added
                && p.oper_up != Some(true)
                && !p.i.name.to_ascii_lowercase().starts_with("loopback")
            {
                let proof = rib.and_then(|rib| {
                    rib.paths.iter().find(|r| {
                        !r.backup
                            && r.vrf == vrf
                            && r.interface.as_deref() == Some(p.i.name.as_str())
                            && ((code(&r.protocol) == LOCAL_CODE && r.prefix == host)
                                || (code(&r.protocol) == CONNECTED_CODE
                                    && r.prefix == Prefix::new(ip, len)))
                    })
                });
                if let Some(row) = proof {
                    spans.push(row.span.clone());
                } else {
                    spans.extend(p.state.clone());
                    return Route::unknown_with(
                        RouteKind::Local,
                        rsim_core::ReasonCode::NotCollected,
                        format!("interface state of {} not collected", p.i.name),
                        spans,
                    );
                }
            }
            Route::new(RouteKind::Local, Vec::new(), spans)
        };
        for a in &p.i.addresses {
            if let Some((ip, len)) = iface_addr(&a.prefix) {
                owners.push((Prefix::host(ip), p.i.name.as_str(), l.span(a.lines)));
                local(Prefix::host(ip), local_route(ip, len, a.lines));
            }
        }
        for (ip, len) in p.ipv6.iter().filter_map(|a| global_ipv6(a)) {
            owners.push((Prefix::host(ip), p.i.name.as_str(), l.span(p.i.lines)));
            local(Prefix::host(ip), local_route(ip, len, p.i.lines));
        }
    }
    for v in vips.iter().filter(|v| v.vrf == vrf) {
        let kind = if v.local {
            RouteKind::Local
        } else {
            RouteKind::Static
        };
        local(
            Prefix::host(v.ip),
            Route::new(kind, Vec::new(), v.spans.clone()),
        );
    }
    if let Some(dynamic) = &hops.ipv6_host {
        if !dynamic.is_empty() {
            t.insert(
                "::/0".parse().expect("a valid prefix"),
                Route::unknown_with(
                    RouteKind::Local,
                    rsim_core::ReasonCode::NotCollected,
                    "IPv6 forwarding disabled, a dynamic local address can receive the packet, other destinations drop",
                    dynamic.iter().map(|lines| l.span(*lines)).collect(),
                ),
            );
        }
    } else if !ipv6_read {
        let all: Prefix = "::/0".parse().expect("a valid prefix");
        let gap = if gaps6.is_empty() {
            not_collected(l)
        } else {
            unknown_all(gaps6)
        };
        t.insert(all, gap);
    }
    l.channels.attach_svis(hops.pass);
    let withdrawals = if (ipv4_read || ipv6_read)
        && let Some(rib) = rib
    {
        guard(
            l, &mut t, locals, &owners, vrf, active, rib, hops, ipv4_read, ipv6_read,
        )
    } else {
        for (p, r) in locals {
            t.insert(p, r);
        }
        Default::default()
    };
    l.channels.apply(&mut t, hops.pass, &owners, &withdrawals);
    t
}

/// The RIB guard of a VRF: the computed route table of the connected,
/// local and static routes of the config and of the OSPFv2 routes against
/// the collected route table `t`, whose routes it marks. The class of a
/// collected route comes from the code of its first path that is not a
/// backup path. In a VRF with no static route of the config, a collected
/// static route is seeded. With `v6`, the table also has the connected and
/// local routes of the IPv6 addresses, the IPv6 static routes and the
/// OSPFv3 routes, and the collected IPv6 routes are compared.
#[allow(clippy::too_many_arguments)]
fn guard(
    l: &mut L,
    t: &mut Fib,
    locals: Vec<(Prefix, Route)>,
    owners: &[(Prefix, &str, SourceSpan)],
    vrf: &str,
    active: &[Port],
    rib: &Rib,
    hops: &Hops,
    v4: bool,
    v6: bool,
) -> crate::bundles::Withdrawals {
    let hop = |l: &L, iface: &str, gw: Option<IpAddr>| RouteNextHop {
        interface: InterfaceId::new(iface),
        gateway: gw,
        next: l.id(hops.next),
    };
    let zero = hops.platform.distance(rsim_routing::Origin::Connected);
    let mut cands = Vec::new();
    let mine: Vec<&Port> = active.iter().filter(|p| p.vrf() == vrf).collect();
    for p in &mine {
        for a in &p.i.addresses {
            if let Some((ip, len)) = iface_addr(&a.prefix) {
                let span = p.address_spans(l, a.lines);
                // IOS XE can list an interface's own /32 as connected.
                let host = Prefix::host(ip);
                if len == 32
                    && hops.platform == Platform::Iosxe
                    && let Some(route) = t.get(&host)
                    && route.kind == RouteKind::Connected
                    && let [hop] = route.next_hops()
                    && hop.gateway.is_none()
                    && hop.interface.as_str() == p.i.name
                {
                    t.insert(host, Route::new(RouteKind::Local, Vec::new(), route.spans));
                }
                cands.push(Candidate::new(
                    host,
                    zero,
                    Route::new(RouteKind::Local, Vec::new(), span.clone()),
                ));
                if len < 32 {
                    cands.push(Candidate::new(
                        Prefix::new(ip, len),
                        zero,
                        Route::new(RouteKind::Connected, vec![hop(l, &p.i.name, None)], span),
                    ));
                }
            }
        }
        for (ip, len) in p.ipv6.iter().filter_map(|a| global_ipv6(a)).filter(|_| v6) {
            let span = vec![l.span(p.i.lines)];
            cands.push(Candidate::new(
                Prefix::host(ip),
                zero,
                Route::new(RouteKind::Local, Vec::new(), span.clone()),
            ));
            if len < 128 {
                cands.push(Candidate::new(
                    Prefix::new(ip, len),
                    zero,
                    Route::new(RouteKind::Connected, vec![hop(l, &p.i.name, None)], span),
                ));
            }
        }
    }
    add_statics(l, vrf, active, hops, v6, &mut cands);
    let ospf = crate::ospf::routes::OspfRoutes::of(hops.ospf, vrf, hops.platform);
    let interface_of = |gw: IpAddr| {
        mine.iter()
            .find(|p| {
                p.i.addresses.iter().any(|a| {
                    iface_addr(&a.prefix)
                        .is_some_and(|(ip, len)| len < 32 && Prefix::new(ip, len).contains(gw))
                }) || (v6
                    && p.ipv6
                        .iter()
                        .filter_map(|a| global_ipv6(a))
                        .any(|(ip, len)| len < 128 && Prefix::new(ip, len).contains(gw)))
            })
            .map(|p| p.i.name.clone())
    };
    let mut igp = cands.clone();
    igp.extend(ospf.candidates(
        hops.platform,
        hops.ipv6_host.is_none(),
        &|i, gw| hop(l, i, gw),
        &interface_of,
    ));
    cands.extend(ospf.candidates(hops.platform, v6, &|i, gw| hop(l, i, gw), &interface_of));
    let bgp = hops.bgp.get(vrf).cloned();
    if let Some(b) = &bgp {
        cands.extend(b.candidates.iter().cloned());
    }
    let observed = |p: Prefix| if p.is_ipv4() { v4 } else { v6 };
    cands.retain(|c| observed(c.prefix));
    // A VRF with no static route of the config takes its static routes from
    // the collected table.

    let config_statics = |ipv4: bool| {
        hops.config_statics
            .iter()
            .any(|r| r.vrf == vrf && r.prefix.contains(':') != ipv4)
    };
    let mut by_prefix: BTreeMap<Prefix, Vec<&RoutePath>> = BTreeMap::new();
    for p in rib
        .paths
        .iter()
        .filter(|p| p.vrf == vrf && observed(p.prefix))
    {
        by_prefix.entry(p.prefix).or_default().push(p);
    }
    let mut routes = BTreeMap::new();
    for (prefix, paths) in &by_prefix {
        let Some(head) = primary(paths).first().copied() else {
            continue;
        };
        let c = code(&head.protocol);
        let class = if c == "S"
            && hops
                .pass
                .seed_static(vrf, *prefix, !config_statics(prefix.is_ipv4()))
        {
            rsim_guard::Class::Seeded
        } else if c == CONNECTED_CODE || c == LOCAL_CODE || c == "S" {
            rsim_guard::Class::Compared
        } else if c == "O" || (!prefix.is_ipv4() && OSPF_IPV6_CODES.contains(&c)) {
            ospf.class(*prefix)
        } else if c == "B"
            && let Some(b) = &bgp
        {
            b.class(*prefix)
        } else {
            let name = route_kind(c, hops.learned, hops.statics).name();
            rsim_guard::Class::NotComputed(format!("{name} not computed"))
        };
        routes.insert(
            *prefix,
            rsim_guard::CollectedRoute {
                protocol: head.protocol.clone(),
                class,
                distance: None,
            },
        );
    }
    crate::guard::set_distances(
        &mut routes,
        by_prefix
            .iter()
            .flat_map(|(p, paths)| primary(paths).into_iter().map(|x| (*p, x.distance))),
    );
    let recursive_seeded = crate::guard::recursive_seeded(
        &routes,
        by_prefix.iter().flat_map(|(p, paths)| {
            primary(paths).into_iter().map(|x| {
                let gateway = x.gateway.is_some() || x.other_vrf.is_some();
                (*p, x.interface.is_some(), gateway)
            })
        }),
    );
    let mut input = crate::guard::igp(igp, &routes, t, hops.platform, (hops.rules)(vrf));
    if !v4 {
        input.cands.retain(|c| !c.prefix.is_ipv4());
        input.missing_ipv4 = Some(true);
    }
    l.out.igp.push((vrf.to_string(), input));
    let outside = crate::guard::outside(&routes, t, hops.platform, &cands);
    cands.extend(outside);
    let withdrawals = l.channels.withdrawals(
        hops.pass,
        vrf,
        &cands,
        (hops.rules)(vrf),
        hops.platform,
        owners,
    );
    let (computed, sides) = crate::guard::install_for_guard(
        cands,
        (hops.rules)(vrf),
        hops.platform,
        by_prefix.iter().flat_map(|(p, paths)| {
            primary(paths)
                .into_iter()
                .map(|x| (*p, x.distance.map(u64::from), x.metric.map(u64::from)))
        }),
    );
    crate::scenario::finish(
        hops.pass,
        vrf,
        crate::scenario::ForwardingTable {
            selected: t,
            locals,
            backups: BTreeMap::new(),
        },
        &routes,
        computed,
        &sides,
        &ospf,
        &recursive_seeded,
        hops.observed_rules,
        &mut l.out.guard,
        &mut l.out.base,
        &mut l.out.steady,
    );
    crate::scenario::finish_imports(hops.pass, bgp.as_ref(), t, &sides, hops.platform);
    withdrawals
}

/// The rules of the device for a next hop whose longest match is a default
/// route, from the static routes `statics` of the config and the route
/// table section `rib` ([`crate::resolve::observed_rules`]), with
/// `static_codes` the route codes of a static route. A VRF with a line of
/// the section that is not read gives no evidence, and a path with a next
/// hop in another VRF gives no gateway.
pub(crate) fn observed_rules(
    statics: &[nxos::config::StaticRoute],
    rib: Option<&Rib>,
    static_codes: &[&str],
) -> rsim_routing::DefaultRules {
    let Some(rib) = rib else {
        return rsim_routing::ThroughDefault::NotKnown.into();
    };
    let hops: Vec<crate::resolve::StaticHop> =
        statics.iter().filter_map(|s| s.static_hop()).collect();
    let mut by_prefix: BTreeMap<(&str, Prefix), Vec<&RoutePath>> = BTreeMap::new();
    for p in rib.paths.iter().filter(|p| !p.backup) {
        by_prefix.entry((&p.vrf, p.prefix)).or_default().push(p);
    }
    let routes: Vec<crate::resolve::TableRoute> = by_prefix
        .iter()
        .map(|((vrf, prefix), paths)| crate::resolve::TableRoute {
            vrf: (*vrf).to_string(),
            prefix: *prefix,
            is_static: paths
                .iter()
                .all(|p| static_codes.contains(&code(&p.protocol))),
            is_bgp: paths.iter().all(|p| code(&p.protocol) == "B"),
            gateways: paths
                .iter()
                .filter(|p| p.other_vrf.is_none())
                .filter_map(|p| p.gateway)
                .collect(),
        })
        .collect();
    crate::resolve::observed_family_rules(&hops, &routes, |v, ipv4| {
        !rib.unread
            .iter()
            .any(|u| u.ipv4 == ipv4 && u.vrf.as_deref().is_none_or(|x| x == v))
    })
}

/// The routes of the route table section for the resolution of a next hop:
/// a route with a line that is not read is unknown, as is a route with only
/// backup paths or with a next hop in another VRF; a line with no prefix
/// affects its address family in the named VRF, or in each VRF for a line
/// before the first VRF.
pub(crate) fn resolver(rib: Option<&Rib>, vrfs: &BTreeSet<String>) -> Resolver {
    let mut r = Resolver::new();
    let Some(rib) = rib else {
        return r;
    };
    let mut by_prefix: BTreeMap<(&str, Prefix), Vec<&RoutePath>> = BTreeMap::new();
    for p in &rib.paths {
        by_prefix.entry((&p.vrf, p.prefix)).or_default().push(p);
    }
    for ((vrf, prefix), paths) in &by_prefix {
        let spans: Vec<SourceSpan> = paths.iter().map(|p| p.span.clone()).collect();
        let first = primary(paths);
        let target = match first.first() {
            None => Target::Unknown,
            Some(head) if code(&head.protocol) == LOCAL_CODE => Target::Local,
            Some(_) if first.iter().all(|p| null_path(p)) => Target::Null,
            Some(_) if first.iter().any(|p| p.other_vrf.is_some()) => Target::Unknown,
            Some(_) => {
                let paths: Vec<_> = first
                    .iter()
                    .filter(|p| !null_path(p))
                    .map(|p| Path {
                        interface: p.interface.clone(),
                        gateway: p.gateway,
                        vrf: None,
                    })
                    .collect();
                if paths.len() == first.len() {
                    Target::Paths(paths)
                } else {
                    Target::Mixed(paths)
                }
            }
        };
        r.add(vrf, *prefix, target, spans);
    }
    for u in &rib.unread {
        let of: Vec<&str> = match &u.vrf {
            Some(v) => vec![v.as_str()],
            None => vrfs.iter().map(String::as_str).collect(),
        };
        for v in of {
            match u.prefix {
                Some(p) => r.add(v, p, Target::Unknown, vec![u.span.clone()]),
                None => r.unknown_family(v, u.ipv4, u.span.clone()),
            }
        }
    }
    r
}

/// The routes of the paths of a VRF, and the routes of the lines that are
/// not read.
fn routes(
    l: &mut L,
    t: &mut Fib,
    vrf: &str,
    rib: &Rib,
    mine: &dyn Fn(&Option<String>) -> bool,
    to: &Hops,
    observed: &dyn Fn(Prefix) -> bool,
) {
    let mut unread: BTreeMap<Prefix, Vec<&UnreadRoute>> = BTreeMap::new();
    for u in rib.unread.iter().filter(|u| mine(&u.vrf)) {
        if let Some(p) = u.prefix.filter(|p| observed(*p)) {
            unread.entry(p).or_default().push(u);
        }
    }
    let mut by_prefix: BTreeMap<Prefix, Vec<&RoutePath>> = BTreeMap::new();
    for p in rib
        .paths
        .iter()
        .filter(|p| p.vrf == vrf && observed(p.prefix))
    {
        by_prefix.entry(p.prefix).or_default().push(p);
    }
    let hop = |l: &L, iface: &str, gw: Option<IpAddr>| RouteNextHop {
        interface: InterfaceId::new(iface),
        gateway: gw,
        next: l.id(to.next),
    };
    let mut out: Vec<(Prefix, Route)> = Vec::new();
    let mut notes = Vec::new();
    for (prefix, paths) in &by_prefix {
        if unread.contains_key(prefix) {
            continue;
        }
        let spans: Vec<SourceSpan> = paths.iter().map(|p| p.span.clone()).collect();
        let mut first = primary(paths);
        let Some(head) = first.first() else {
            notes.push(format!("route {prefix} in VRF {vrf}, only backup paths"));
            out.push((*prefix, Route::new(RouteKind::Static, Vec::new(), spans)));
            continue;
        };
        let c = code(&head.protocol);
        if c == LOCAL_CODE {
            out.push((*prefix, Route::new(RouteKind::Local, Vec::new(), spans)));
            continue;
        }
        let count = first.len();
        first.retain(|p| !null_path(p));
        let Some(forward) = first.first() else {
            out.push((*prefix, Route::new(RouteKind::Null, Vec::new(), spans)));
            continue;
        };
        let discard = count != first.len();
        let c = code(&forward.protocol);
        let kind = if c == CONNECTED_CODE {
            RouteKind::Connected
        } else {
            route_kind(c, to.learned, to.statics)
        };
        if let Some(v) = first.iter().find_map(|p| p.other_vrf.as_ref()) {
            notes.push(format!(
                "route {prefix} in VRF {vrf}, {}",
                (to.other_vrf)(v)
            ));
            out.push((*prefix, Route::new(kind, Vec::new(), spans)));
            continue;
        }
        let paths: Vec<Path> = first
            .iter()
            .map(|p| Path {
                interface: p.interface.clone(),
                gateway: p.gateway,
                vrf: None,
            })
            .collect();
        let through = through_default(Origin::Collected, (to.rules)(vrf));
        match to.resolver.resolve_choices(vrf, &paths, through) {
            Ok((found, more, recursive_discard)) => {
                let kind = if found.is_empty() && !paths.is_empty() {
                    RouteKind::Null
                } else {
                    kind
                };
                let hops = found
                    .iter()
                    .map(|h| hop(l, &h.interface, h.gateway))
                    .collect();
                let mut all = spans;
                all.extend(more);
                out.push((
                    *prefix,
                    Route::new(kind, hops, all).with_discard(discard || recursive_discard),
                ));
            }
            Err(u) => {
                notes.push(format!("route {prefix} in VRF {vrf}, {}", u.why));
                let mut all = spans;
                all.extend(u.spans);
                out.push((*prefix, Route::unknown(kind, u.reason, all)));
            }
        }
    }
    for (prefix, lines) in &unread {
        for u in lines {
            notes.push(format!(
                "route {prefix} in VRF {vrf}, {} not read: {}",
                line_of(&u.span),
                u.text
            ));
        }
        out.push((
            *prefix,
            Route::new(
                RouteKind::Static,
                Vec::new(),
                lines.iter().map(|u| u.span.clone()).collect(),
            ),
        ));
    }
    for n in notes {
        l.note(n);
    }
    for (p, r) in out {
        t.insert(p, r);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route_tables::RouteTables;

    #[test]
    fn an_empty_show_vrrp_answer_has_no_row_and_a_configured_group_is_unknown() {
        for text in ["", "\n"] {
            let sections = BTreeMap::from([(
                "vrrp".to_string(),
                (text.as_bytes().to_vec(), "pe1/vrrp@x".to_string()),
            )]);
            let rows = state::read(&sections, &Default::default()).vrrp;
            assert!(matches!(&rows, Some(Ok(r)) if r.is_empty()), "{text:?}");
            let mut spans = Vec::new();
            let got = group_state(
                1,
                Some(Ipv4Addr::new(198, 51, 100, 1)),
                &[],
                "BE20.300",
                &rows,
                &VRRP_RULES,
                &mut spans,
            );
            assert!(
                matches!(&got, GroupState::Unknown(r) if r == "0 IPv4 rows of the group in show vrrp"),
                "{text:?}"
            );
            assert!(spans.is_empty());
        }
    }

    /// The IPv4 HSRP groups of `router hsrp` with the address family lines
    /// `body`, on `Bundle-Ether20.100`.
    fn hsrp_groups(body: &str) -> Vec<super::super::config::FhrpGroup> {
        let text = format!(
            "router hsrp\n interface Bundle-Ether20.100\n  address-family ipv4\n{body}  !\n !\n!\n"
        );
        let doc = crate::iosxr::read_text(text.as_bytes());
        let table = crate::iosxr::table(&RouteTables::uniform(true, Default::default()));
        crate::iosxr::read(&doc, &table).hsrp
    }

    fn vmac_of(g: &super::super::config::FhrpGroup) -> Option<String> {
        hsrp_vmac(g).map(|(m, _)| format!("{m:?}"))
    }

    #[test]
    fn a_version_1_hsrp_group_10_has_the_virtual_mac_0000_0c07_ac0a() {
        let groups = hsrp_groups("   hsrp 10\n    address 192.0.2.3\n   !\n");
        let [g] = groups.as_slice() else {
            panic!("{groups:#?}")
        };
        assert!(g.unhandled.is_empty(), "{g:#?}");
        assert_eq!(vmac_of(g).as_deref(), Some("00:00:0c:07:ac:0a"));
    }

    #[test]
    fn a_version_2_hsrp_group_300_has_the_virtual_mac_0000_0c9f_f12c() {
        crate::cases::check!(
            a_version_2_hsrp_group_300_has_the_virtual_mac_0000_0c9f_f12c_case,
            the_address_family_version_line_has_a_span_of_the_derived_mac,
        );
    }

    fn a_version_2_hsrp_group_300_has_the_virtual_mac_0000_0c9f_f12c_case() {
        for body in [
            "   hsrp version 2\n   hsrp 300\n    address 192.0.2.3\n   !\n",
            "   hsrp 300 version 2\n    address 192.0.2.3\n   !\n",
        ] {
            let groups = hsrp_groups(body);
            let [g] = groups.as_slice() else {
                panic!("{groups:#?}")
            };
            assert!(g.unhandled.is_empty(), "{g:#?}");
            assert_eq!(vmac_of(g).as_deref(), Some("00:00:0c:9f:f1:2c"), "{body}");
        }
    }

    fn the_address_family_version_line_has_a_span_of_the_derived_mac() {
        let groups = hsrp_groups("   hsrp version 2\n   hsrp 300\n    address 192.0.2.3\n   !\n");
        let (_, lines) = hsrp_vmac(&groups[0]).expect("a virtual MAC");
        assert_eq!(lines, [groups[0].version.unwrap().1]);
        assert_ne!(lines[0], groups[0].lines);
    }

    #[test]
    fn an_hsrp_group_with_a_mac_address_line_keeps_that_mac() {
        let groups = hsrp_groups(
            "   hsrp version 2\n   hsrp 300\n    address 192.0.2.3\n    mac-address 0000.5e00.53a1\n   !\n",
        );
        assert_eq!(vmac_of(&groups[0]).as_deref(), Some("00:00:5e:00:53:a1"));
    }

    #[test]
    fn a_version_1_hsrp_group_number_above_255_has_no_virtual_mac() {
        let groups = hsrp_groups("   hsrp 256\n    address 192.0.2.3\n   !\n");
        let [g] = groups.as_slice() else {
            panic!("{groups:#?}")
        };
        assert!(g.unhandled.is_empty(), "{g:#?}");
        assert_eq!(vmac_of(g), None);
        let valid = hsrp_groups("   hsrp 255\n    address 192.0.2.3\n   !\n");
        assert_eq!(vmac_of(&valid[0]).as_deref(), Some("00:00:0c:07:ac:ff"));
    }

    #[test]
    fn a_version_2_hsrp_group_number_above_4095_has_no_virtual_mac() {
        let groups = hsrp_groups("   hsrp version 2\n   hsrp 4096\n    address 192.0.2.3\n   !\n");
        assert_eq!(vmac_of(&groups[0]), None);
        let valid = hsrp_groups("   hsrp version 2\n   hsrp 4095\n    address 192.0.2.3\n   !\n");
        assert_eq!(vmac_of(&valid[0]).as_deref(), Some("00:00:0c:9f:ff:ff"));
    }

    #[test]
    fn an_hsrp_version_line_that_is_not_read_gives_no_virtual_mac_and_an_unhandled_line() {
        let groups = hsrp_groups("   hsrp version x\n   hsrp 10\n    address 192.0.2.3\n   !\n");
        let [g] = groups.as_slice() else {
            panic!("{groups:#?}")
        };
        assert_eq!(g.unhandled, ["hsrp version x"]);
        assert_eq!(vmac_of(g), None);
    }

    #[test]
    fn an_l2transport_sub_interface_takes_the_frames_of_its_encapsulation() {
        let text = "interface Bundle-Ether20.100 l2transport
 encapsulation dot1q 100
!
interface Bundle-Ether20.200 l2transport
 encapsulation untagged
!
interface Bundle-Ether20.300 l2transport
 encapsulation default
!
interface Bundle-Ether20.400 l2transport
 encapsulation dot1q 400 second-dot1q 5
!
interface Bundle-Ether20.500 l2transport
 shutdown
 encapsulation untagged
!
";
        let doc = crate::iosxr::read_text(text.as_bytes());
        let table = crate::iosxr::table(&RouteTables::uniform(true, Default::default()));
        let cfg = crate::iosxr::read(&doc, &table);
        let got: Vec<(String, Option<u16>, bool, bool)> =
            unlowered(&cfg, &state::State::default(), &[])
                .into_iter()
                .map(|u| (u.name, u.vlan, u.tagged, u.untagged))
                .collect();
        assert_eq!(
            got,
            [
                ("Bundle-Ether20.100".into(), Some(100), true, false),
                ("Bundle-Ether20.200".into(), None, false, true),
                ("Bundle-Ether20.300".into(), None, true, true),
                ("Bundle-Ether20.400".into(), None, true, true),
            ]
        );
    }
}
