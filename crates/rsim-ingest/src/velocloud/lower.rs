//! The lowering of the edges of an enterprise into function instances, and
//! the transport networks between their WAN links.
//!
//! An edge is one twin device. The packets of a LAN interface go through the
//! VRF of its segment, the session lookup, the firewall and the route lookup
//! of the segment. An overlay route goes to the tunnel selection of its far
//! edge, and the default route goes to the business policy of the segment.
//! A tunnel puts the packets into VCMP on a WAN link, and the outer packets
//! go through the transport network of the link to the far edge, where the
//! decapsulation gives them to the route lookup of their segment. A LAN or
//! WAN port with a link of the join leaves to the device of the estate at
//! the far end of the link. The outer packets of a WAN link with no link of
//! the join whose gateway is an address of the twin are unknown.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use rsim_core::{
    AddrCond, EndpointId, FieldValue, FunctionId, InterfaceId, Match, MatchFields, NeighbourTarget,
    NetFunction, NextHop, ObjectId, PortCond, Prefix, ReasonCode, Rewrite, RulePredicate,
    SourceSpan, ValueCond, VrfId,
};
use rsim_core::{PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
use rsim_engine::{AttachmentKind, AttachmentRecord, EdgeInterface, Endpoint};
use rsim_functions::{
    AclMatch, DestinationNat, DeviceDelivery, Egress, EgressMode, ExitMark, Fib, Ingress, Link,
    Meta, NatAction, Neighbour, NeighbourTable, NextHopResolution, OverlaySelect, OverlayTunnel,
    PolicyRoute, PortTranslation, QosNotEvaluated, Route, RouteKind, RouteLookup, RouteNextHop,
    RouteProtocol, Rule as FRule, RuleAction, SessionBypass, SessionCommit, SessionLookup,
    SourceNat, StateReason, TransportLookup, TunnelState, VCMP_PORT, VcmpDecap, VcmpEncap,
    VendorProfile, VrfSelection,
};
use rsim_store::HaSetting;

use crate::links::External;
use crate::route_tables::TABLE_NOT_COLLECTED;

use super::reader::{
    ArpState, Edge, EdgeSegment, Enterprise, HubRef, Interface, InterfaceKind, LinkKind, PathCount,
    Peers, StaticRoute, WanLink,
};
use super::routes::{RouteClass, order};
use super::rules::{
    AddrEntry, AddrMatch, BusinessAction, FirewallAction, Inbound, InboundKind, IpVersion,
    LinkPolicy, Match as RuleMatch, Policy, PortMatch, RouteAction, RoutePolicy, Rule, Target,
    Word,
};

/// The VRF of the WAN links of an edge.
pub const UNDERLAY: &str = "wan";

/// The VRF of each transport network.
const TRANSPORT_VRF: &str = "default";

/// The reason of the static, overlay and default routes of a segment with
/// a LAN BGP neighbour.
const LAN_LEARNED: &str = "lan learned routes not collected";

/// The business rules of a segment and the reason of the profile rules
/// that are not read.
type RuleSet<'a> = (&'a [Rule<BusinessAction>], Option<String>);

/// The action when the hub of a branch in a cluster is not collected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HubChoice {
    /// The packets to the cluster are unknown.
    #[default]
    None,
    /// Each hub of the cluster is a candidate.
    All,
    /// The first hub of the cluster by logicalId.
    One,
}

impl From<HaSetting> for HubChoice {
    fn from(ha: HaSetting) -> HubChoice {
        match ha {
            HaSetting::None => HubChoice::None,
            HaSetting::All => HubChoice::All,
            HaSetting::One => HubChoice::One,
        }
    }
}

/// The function instances, the edge interfaces and the notes of the edges
/// and the transport networks of an enterprise.
#[derive(Default)]
pub struct Lowered {
    pub functions: Vec<Arc<dyn NetFunction>>,
    pub edges: Vec<EdgeInterface>,
    pub endpoints: Vec<Endpoint>,
    pub attachments: Vec<AttachmentRecord>,
    /// The notes of each twin device.
    pub notes: BTreeMap<String, Vec<String>>,
    /// The reason of each VRF of a route lookup of each edge, by edge and
    /// VRF. The RIB guard compares no edge table.
    pub unguarded: BTreeMap<String, BTreeMap<String, String>>,
}

/// A WAN link of an edge in a transport network.
#[derive(Clone, Debug)]
struct Member {
    edge: String,
    /// The WAN interface of the edge.
    interface: String,
    /// The interface of the transport network, `<edge>:<link>`.
    port: String,
    address: Option<IpAddr>,
    spans: Vec<SourceSpan>,
}

/// A transport network: the WAN links of its edges, the gateways that the
/// tunnels of the edges reach through it, and the addresses of the WAN
/// links that the lowering leaves out, with the reason of each.
#[derive(Default)]
struct Transport {
    members: Vec<Member>,
    gateways: BTreeMap<String, (IpAddr, SourceSpan)>,
    left_out: Vec<(IpAddr, String, Vec<SourceSpan>)>,
}

/// A far end of the tunnels of a segment.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Far {
    Edge(String),
    /// The hubs of a cluster, each a candidate.
    Cluster {
        id: String,
        hubs: Vec<String>,
    },
    /// The gateways of the segment.
    Gateways,
}

impl Far {
    fn name(&self) -> &str {
        match self {
            Far::Edge(e) => e,
            Far::Cluster { id, .. } => id,
            Far::Gateways => "gateways",
        }
    }
}

/// The traffic of a tunnel selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Traffic {
    /// The packets of an overlay route, steered by the edge-to-edge route
    /// actions.
    Overlay,
    /// The internet packets of the business policy, steered by the
    /// edge-to-cloud route actions.
    Internet,
}

impl Traffic {
    fn business_rule(self, r: &Rule<BusinessAction>) -> (RulePredicate, Option<&RouteAction>) {
        let target = match self {
            Traffic::Overlay => Target::Edge,
            Traffic::Internet => Target::Cloud,
        };
        let action = r.action.routes.iter().find(|a| a.target == target);
        (predicate(&r.matches), action)
    }
}

/// The role of an edge in the text of a reason.
fn role(e: &Edge) -> &'static str {
    if e.hub { "hub" } else { "branch" }
}

/// The default routes of IPv4 and IPv6.
fn defaults() -> [Prefix; 2] {
    [
        Prefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        Prefix::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    ]
}

/// The VRF of a segment: its name, and its name with its id when the name
/// is the name of the underlay.
fn vrf_of(s: &EdgeSegment) -> VrfId {
    if s.name == UNDERLAY {
        VrfId::new(format!("{} {}", s.name, s.id))
    } else {
        VrfId::new(&s.name)
    }
}

/// The interface of a WAN link: its interface, else its logicalId.
pub(super) fn wan_iface(l: &WanLink) -> String {
    l.interface.clone().unwrap_or_else(|| l.logical_id.clone())
}

/// The WAN links of an edge that the lowering uses, one for each WAN
/// interface, and the links with one listing group that it leaves out,
/// each with the reason.
pub(super) fn usable_links(e: &Edge) -> (Vec<&WanLink>, Vec<(&WanLink, String)>) {
    let mut seen = BTreeSet::new();
    let mut used = Vec::new();
    let mut left = Vec::new();
    for l in e.links.iter().filter(|l| l.ambiguous.is_none()) {
        let i = wan_iface(l);
        if e.interfaces.iter().any(|x| !x.wan && x.name == i) {
            left.push((l, format!("interface {i} is a LAN interface")));
        } else if !seen.insert(i.clone()) {
            left.push((l, format!("interface {i} of another link")));
        } else {
            used.push(l);
        }
    }
    (used, left)
}

/// The address of a WAN link in the transport network: the listing
/// address, else the address of its interface.
fn link_address(l: &WanLink) -> Option<IpAddr> {
    l.address.or(l.local)
}

/// The state of a WAN link from `edge_state`: up, down, or not known.
fn link_up(state: Option<&str>) -> Option<bool> {
    match state {
        Some("STABLE" | "UNSTABLE") => Some(true),
        Some("DISCONNECTED") => Some(false),
        _ => None,
    }
}

/// The transport network of 2 WAN links that can form a tunnel: `public`
/// for 2 public links, or the name of the private network of 2 private
/// links of the same private network; none for each other pair.
fn pairable(a: &WanLink, b: &WanLink) -> Option<String> {
    match (&a.kind, &b.kind) {
        (LinkKind::Public { .. }, LinkKind::Public { .. }) => Some("public".to_string()),
        (LinkKind::Private { network: Some(x) }, LinkKind::Private { network: Some(y) })
            if x == y =>
        {
            Some(x.clone())
        }
        _ => None,
    }
}

/// The function id of the tunnel selection of a segment to a far end.
fn select_id(segment: u32, far: &Far, traffic: Traffic) -> String {
    match (traffic, far) {
        (Traffic::Internet, Far::Edge(_) | Far::Cluster { .. }) => {
            format!("sdwan/select/{segment}/{}/backhaul", far.name())
        }
        _ => format!("sdwan/select/{segment}/{}", far.name()),
    }
}

/// The text of a `linkPolicy` value that the lowering does not read.
fn link_policy_text(w: &Word<LinkPolicy>) -> String {
    match w {
        Word::Known(k) => {
            let k = format!("{k:?}").to_lowercase();
            format!("linkPolicy {k} not lowered")
        }
        Word::Other(t) => format!("linkPolicy {t} not known"),
        Word::NotStated => "linkPolicy not stated".to_string(),
    }
}

/// The QoS values of a business rule and the DSCP tags of its route action
/// `a`, as the text of a stanza. `None` when the rule has none.
fn qos_text(r: &Rule<BusinessAction>, a: Option<&RouteAction>) -> Option<String> {
    let tag = |w: &Word<u8>, side: &str| match w {
        Word::Known(v) => Some(format!("{side} DSCP {v}")),
        Word::Other(t) => Some(format!("{side} DSCP {t}")),
        Word::NotStated => None,
    };
    let q = r.action.qos.as_ref();
    let parts: Vec<String> = [
        q.and_then(|q| q.class.as_ref())
            .map(|c| format!("service class {c}")),
        q.and_then(|q| q.priority_tx.as_ref())
            .map(|p| format!("priority {p}")),
        q.and_then(|q| q.cap_tx)
            .map(|c| format!("rate limit {c} %")),
        a.and_then(|a| tag(&a.outer_dscp, "outer")),
        a.and_then(|a| tag(&a.inner_dscp, "inner")),
    ]
    .into_iter()
    .flatten()
    .collect();
    if q.is_none() && parts.is_empty() {
        return None;
    }
    Some(parts.join(", "))
}

/// A match that no packet meets.
fn nothing() -> MatchFields {
    MatchFields {
        src_ip: AddrCond::In(Vec::new()),
        ..MatchFields::any()
    }
}

/// The prefix of all addresses of a family.
fn family_all(v4: bool) -> Prefix {
    if v4 { defaults()[0] } else { defaults()[1] }
}

/// The definite and the upper address condition of one side of a rule. An
/// open field of one family beside a set field of the other family, with no
/// stated IP version, is a bound.
fn side(v4: &AddrMatch, v6: &AddrMatch, version: Option<IpVersion>) -> (AddrCond, AddrCond) {
    let allow4 = version != Some(IpVersion::V6);
    let allow6 = version != Some(IpVersion::V4);
    if *v4 == AddrMatch::Any && *v6 == AddrMatch::Any && allow4 && allow6 {
        return (AddrCond::Any, AddrCond::Any);
    }
    let mut definite = Vec::new();
    let mut upper = Vec::new();
    for (m, other, allow, is4) in [(v4, v6, allow4, true), (v6, v4, allow6, false)] {
        if !allow {
            continue;
        }
        match m {
            AddrMatch::Any => {
                upper.push(family_all(is4));
                if version.is_some() || *other == AddrMatch::Any {
                    definite.push(family_all(is4));
                }
            }
            AddrMatch::Set(entries) => {
                for e in entries {
                    match e {
                        AddrEntry::Prefix(p) => {
                            definite.push(*p);
                            upper.push(*p);
                        }
                        AddrEntry::Wildcard { .. } => upper.push(family_all(is4)),
                    }
                }
            }
        }
    }
    (AddrCond::In(definite), AddrCond::In(upper))
}

/// The port condition of a port match and the protocols of its ranges.
fn ports(p: &PortMatch) -> (PortCond, BTreeSet<Option<u8>>) {
    match p {
        PortMatch::Any => (PortCond::Any, BTreeSet::new()),
        PortMatch::Set(rs) => (
            PortCond::In(rs.iter().map(|r| (r.low, r.high)).collect()),
            rs.iter().map(|r| r.protocol).collect(),
        ),
    }
}

/// The predicate of the match of a rule. A bound of the rule, a source
/// interface, a source VLAN, a wildcard address and port ranges of
/// different protocols make the definite match set empty.
pub fn predicate(m: &RuleMatch) -> RulePredicate {
    let src = side(&m.source, &m.source_v6, m.ip_version);
    let dst = side(&m.destination, &m.destination_v6, m.ip_version);
    let (src_port, sp) = ports(&m.source_ports);
    let (dst_port, dp) = ports(&m.destination_ports);
    let protos: BTreeSet<Option<u8>> = sp.union(&dp).copied().collect();
    let named: BTreeSet<u8> = protos.iter().flatten().copied().collect();
    let mut bounded =
        !m.bounds.is_empty() || m.source_interface.is_some() || m.source_vlan.is_some();
    let protocol = match m.protocol {
        Some(p) => {
            if named.iter().any(|q| *q != p) {
                bounded = true;
            }
            ValueCond::one(p)
        }
        None => match (named.first(), named.len(), protos.contains(&None)) {
            (None, _, _) => ValueCond::Any,
            (Some(q), 1, false) => ValueCond::one(*q),
            (Some(_), _, true) => {
                bounded = true;
                ValueCond::Any
            }
            (Some(_), _, false) => {
                bounded = true;
                ValueCond::In(named.clone())
            }
        },
    };
    let upper = MatchFields {
        src_ip: src.1,
        dst_ip: dst.1,
        protocol,
        src_port,
        dst_port,
        dscp: m.dscp.map_or(ValueCond::Any, ValueCond::one),
        ..MatchFields::any()
    };
    let definite = if bounded {
        nothing()
    } else {
        MatchFields {
            src_ip: src.0,
            dst_ip: dst.0,
            ..upper.clone()
        }
    };
    RulePredicate::bounded(definite, upper)
}

/// The management traffic subject to Edge Access. Echo replies and ICMP
/// errors have separate session semantics.
fn access_matches(e: &Edge) -> Vec<(&'static str, MatchFields, Option<u16>)> {
    use super::profile::{LOCAL_UI_PORT, SNMP_PORT, SSH_PORT};
    let web = match &e.firewall {
        Policy::Read(fw) => fw.local_ui_port,
        Policy::NotRead(_) => Some(LOCAL_UI_PORT),
    };
    let service = |protocol, port: Option<u16>| MatchFields {
        protocol: ValueCond::one(protocol),
        dst_port: port.map_or(PortCond::Any, PortCond::one),
        ..MatchFields::any()
    };
    let echo = |protocol, kind| MatchFields {
        protocol: ValueCond::one(protocol),
        icmp_type: ValueCond::one(kind),
        ..MatchFields::any()
    };
    let mut matches = vec![
        ("localUi", service(PROTO_TCP, web), web),
        ("ssh", service(PROTO_TCP, Some(SSH_PORT)), Some(SSH_PORT)),
        ("icmp", echo(PROTO_ICMP, 8), None),
        ("icmp", echo(PROTO_ICMPV6, 128), None),
    ];
    let ports: BTreeSet<_> = e
        .snmp
        .iter()
        .map(|a| a.port)
        .chain([Some(SNMP_PORT)])
        .collect();
    for port in ports.into_iter().rev() {
        matches.push(("snmp", service(PROTO_UDP, port), port));
    }
    matches
}

fn access_rules(e: &Edge) -> Vec<FRule<RuleAction>> {
    let mut rules = Vec::new();
    for (name, fields, port) in access_matches(e) {
        let within = RulePredicate::exact(fields.clone());
        let agents: Vec<_> = e
            .snmp
            .iter()
            .filter(|a| name == "snmp" && (a.port == port || a.port.is_none()))
            .collect();
        let managed = name == "snmp" && !e.snmp.is_empty();
        // A missing Edge Access list cannot enable a disabled agent,
        // restore a moved port, or admit a source that no agent accepts.
        let possible = || {
            let active = agents.iter().filter(|a| a.enabled != Some(false));
            if !managed || active.clone().any(|a| a.any || a.incomplete) {
                return Some(within.clone());
            }
            let ips: Vec<_> = active
                .flat_map(|a| a.sources.iter().copied().map(Prefix::host))
                .collect();
            (!ips.is_empty()).then(|| {
                RulePredicate::exact(MatchFields {
                    src_ip: AddrCond::In(ips),
                    ..fields.clone()
                })
            })
        };
        let deny = |span: &SourceSpan| {
            let mut rule = FRule::new(
                format!("{name} access denied"),
                within.clone(),
                RuleAction::Deny,
            )
            .with_span(span.clone());
            if managed {
                rule.spans.extend(e.snmp.iter().map(|a| a.span.clone()));
            }
            rule
        };
        let setting = match &e.firewall {
            Policy::Read(fw) => fw.services.get(name).map(|service| (fw, service)),
            Policy::NotRead(_) => None,
        };
        let Some((fw, service)) = setting else {
            if let Some(bounds) = possible() {
                rules.push(FRule::unhandled_within(
                    format!("{name} access not collected"),
                    bounds,
                    e.span.clone(),
                ));
            }
            if managed {
                rules.push(deny(&e.span));
            }
            continue;
        };
        let span = &service.span;
        if name == "localUi" && matches!(fw.local_ui_port, None | Some(super::profile::SSH_PORT)) {
            rules.push(FRule::unhandled_within(
                "web UI port invalid or shared with SSH",
                within,
                span.clone(),
            ));
            continue;
        }
        let mut allowed = Vec::new();
        let mut undecided = Vec::new();
        if service.enabled == Some(true) {
            for &ip in &service.allowed {
                if !managed
                    || agents.iter().any(|a| {
                        a.enabled == Some(true)
                            && a.port.is_some()
                            && (a.any || a.sources.contains(&ip))
                    })
                {
                    allowed.push(Prefix::host(ip));
                } else if agents.iter().any(|a| {
                    a.enabled != Some(false) && (a.any || a.incomplete || a.sources.contains(&ip))
                }) {
                    undecided.push(Prefix::host(ip));
                }
            }
        }
        let from = |ips| {
            RulePredicate::exact(MatchFields {
                src_ip: AddrCond::In(ips),
                ..fields.clone()
            })
        };
        if !allowed.is_empty() {
            let mut rule = FRule::new(
                format!("{name} allowed source"),
                from(allowed),
                RuleAction::Permit,
            )
            .with_span(span.clone());
            rule.spans.extend(agents.iter().map(|a| a.span.clone()));
            rules.push(rule);
        }
        if !undecided.is_empty() {
            rules.push(FRule::unhandled_within(
                "SNMP agent access incomplete",
                from(undecided),
                span.clone(),
            ));
        }
        if (service.enabled.is_none() || (service.enabled == Some(true) && service.incomplete))
            && let Some(bounds) = possible()
        {
            rules.push(FRule::unhandled_within(
                format!("{name} access incomplete"),
                bounds,
                span.clone(),
            ));
            if !managed {
                continue;
            }
        }
        rules.push(deny(span));
    }
    if let Policy::Read(fw) = &e.firewall
        && fw
            .local_ui_port
            .is_some_and(|p| p != super::profile::LOCAL_UI_PORT)
    {
        rules.push(
            FRule::new(
                "web UI port moved",
                RulePredicate::exact(MatchFields {
                    protocol: ValueCond::one(PROTO_TCP),
                    dst_port: PortCond::one(super::profile::LOCAL_UI_PORT),
                    ..MatchFields::any()
                }),
                RuleAction::Deny,
            )
            .with_span(e.span.clone()),
        );
    }
    rules
}

/// A scenario can rule out a tunnel but cannot establish which of the
/// original pairs carried the live paths of a peer.
struct TunnelLinks {
    observed: Option<bool>,
    scenario_down: bool,
}

impl TunnelLinks {
    fn effective(&self) -> Option<bool> {
        if self.scenario_down {
            Some(false)
        } else {
            self.observed
        }
    }

    fn wan(link: &WanLink) -> Self {
        Self {
            observed: link_up(link.state.as_deref()),
            scenario_down: link.scenario_down,
        }
    }
}

impl PathCount {
    fn live(&self) -> Option<i64> {
        if self.stable.is_none() && self.unstable.is_none() {
            let total = self.total?;
            return (total > 0
                && self.dead == Some(total)
                && self.unknown.unwrap_or(0) == 0
                && self.standby.unwrap_or(0) == 0)
                .then_some(0);
        }
        let (stable, unstable) = (self.stable.unwrap_or(0), self.unstable.unwrap_or(0));
        if stable < 0 || unstable < 0 {
            return None;
        }
        stable.checked_add(unstable)
    }

    /// Compare the peer counts with the pairs before scenario changes.
    /// The peer can report every path dead even with its WAN links up.
    fn covers_inventory(&self, pairs: usize, observed_up: Option<usize>) -> bool {
        let Some(live) = self.live() else {
            return false;
        };
        let n = pairs as i64;
        if self.total.is_some_and(|total| total != n)
            || self
                .dead
                .is_some_and(|dead| dead < 0 || dead.checked_add(live) != Some(n))
            || self.unknown.unwrap_or(0) != 0
            || self.standby.unwrap_or(0) != 0
        {
            return false;
        }
        self.dead == Some(n) || observed_up.is_some_and(|up| usize::try_from(live) == Ok(up))
    }
}

/// The state of each tunnel to a far end with the reason of a state that
/// is not known, the number of the live paths of the far end and the spans
/// of the state.
type States = (
    Vec<(TunnelState, Option<StateReason>)>,
    Option<u32>,
    Vec<SourceSpan>,
);

/// A route of one prefix of a segment, with its place in the route order.
struct Candidate {
    class: RouteClass,
    cost: Option<i64>,
    route: Route,
}

/// The lowering of one edge.
struct L<'a> {
    ent: &'a Enterprise,
    e: &'a Edge,
    profile: &'a VendorProfile,
    hubs: HubChoice,
    /// The links of the ports of the edge from the join.
    ext: &'a External,
    /// The addresses of the devices of the twin.
    twin: &'a BTreeSet<IpAddr>,
    /// False when an address row of a device of the twin is not read.
    twin_read: bool,
    functions: Vec<Arc<dyn NetFunction>>,
    edges: Vec<EdgeInterface>,
    endpoints: Vec<Endpoint>,
    attachments: Vec<AttachmentRecord>,
    notes: Vec<String>,
    /// The WAN links with a known interface, one for each interface.
    wan: Vec<&'a WanLink>,
    selects: BTreeSet<(u32, Far, Traffic)>,
    /// The direct exits of each segment: all public links, or one link.
    directs: BTreeSet<(u32, Option<String>)>,
    /// The tunnel ends: the local link and the address of the far link, by
    /// function name.
    encaps: BTreeMap<String, (String, IpAddr)>,
    /// The number of the last function with a serial name.
    serial: usize,
    members: Vec<(String, Member)>,
    gateways: Vec<(String, String, IpAddr, SourceSpan)>,
    /// The transport network, the address and the reason of each WAN link
    /// that the lowering leaves out.
    left_out: Vec<(String, IpAddr, String, Vec<SourceSpan>)>,
}

impl<'a> L<'a> {
    fn id(&self, f: &str) -> FunctionId {
        FunctionId::new(format!("{}/{f}", self.e.device))
    }

    /// The meta of the function `f` with the spans `spans`, else with the
    /// span of the edge when `spans` is empty.
    fn meta(&self, f: &str, spans: Vec<SourceSpan>) -> Meta {
        let mut m = Meta::new(self.id(f), self.e.device.as_str(), self.profile);
        m.provenance = crate::source::or_span(spans, || self.e.span.clone());
        m
    }

    fn add(&mut self, mut f: impl NetFunction + 'static) {
        f.shrink_to_fit();
        self.functions.push(Arc::new(f));
    }

    fn note(&mut self, s: String) {
        if !self.notes.contains(&s) {
            self.notes.push(s);
        }
    }

    fn span(&self) -> Vec<SourceSpan> {
        vec![self.e.span.clone()]
    }

    fn nh(&self, iface: &str, gateway: Option<IpAddr>, next: &str) -> RouteNextHop {
        RouteNextHop {
            interface: InterfaceId::new(iface),
            gateway,
            next: self.id(next),
        }
    }

    fn segment(&self, id: u32) -> Option<&'a EdgeSegment> {
        let e = self.e;
        e.segments.iter().find(|s| s.id == id)
    }

    /// A reported LAN neighbour is behind the physical link when the
    /// join found one. On an open edge an unambiguous directly connected
    /// neighbour is the endpoint at the model boundary. Never substitute
    /// a host for an unjoined infrastructure address.
    fn lan_neighbours(&mut self, lan: &[(&Interface, &EdgeSegment)]) -> NeighbourTable {
        let vrfs: BTreeMap<_, _> = lan
            .iter()
            .map(|(i, segment)| (InterfaceId::new(&i.name), vrf_of(segment)))
            .collect();
        let mut rows = Vec::new();
        for row in &self.e.arp.rows {
            let interface = InterfaceId::new(&row.interface);
            if !vrfs.contains_key(&interface) {
                continue;
            }
            let address = row.address;
            let mut neighbour = Neighbour {
                interface: interface.clone(),
                target: NeighbourTarget::Unresolved,
                owner: address.to_string(),
                mac: None,
                spans: row.spans.clone(),
                assumption: None,
            };
            match row.state {
                ArpState::Dead => neighbour.target = NeighbourTarget::Dead,
                ArpState::Unread => {}
                ArpState::Forward(mac) => {
                    neighbour.mac = Some(mac);
                    neighbour.owner = format!("{mac:?}");
                    if self.link(&row.interface).is_some() {
                        neighbour.target = NeighbourTarget::Link;
                    } else if self.twin_read && !self.twin.contains(&address) {
                        let host =
                            format!("{}/neighbour/{interface}/{address}/{mac:?}", self.e.device);
                        let id = EndpointId::new(&host);
                        neighbour.target = NeighbourTarget::Endpoint(id.clone());
                        neighbour.assumption = Some(format!(
                            "ARP neighbour {address} owns the address on {interface}"
                        ));
                        self.endpoints.push(Endpoint {
                            id,
                            addresses: vec![address],
                        });
                        self.attachments.push(AttachmentRecord {
                            address,
                            host,
                            device: self.e.device.as_str().into(),
                            interface,
                            kind: AttachmentKind::Neighbour,
                            provenance: row.spans.clone(),
                        });
                    } else {
                        continue;
                    }
                }
            }
            rows.push((address, neighbour));
        }
        let mut table: NeighbourTable = rows.into_iter().collect();
        table.scope_by_interface(vrfs);
        table
    }

    /// The segment of an interface that is not a WAN interface.
    fn segment_of(&self, i: &Interface) -> Option<&'a EdgeSegment> {
        let e = self.e;
        let global = e.segments.iter().find(|s| s.global).map(|s| s.id);
        let id = i.segment.or(global)?;
        self.segment(id)
    }

    /// The transport network of a WAN link.
    fn transport(&self, l: &WanLink) -> Option<String> {
        let store = &self.ent.store_device;
        match &l.kind {
            LinkKind::Public { .. } => Some(format!("{store}/transport/public")),
            LinkKind::Private { network: Some(n) } => {
                Some(format!("{store}/transport/private/{n}"))
            }
            _ => None,
        }
    }

    /// The link of a port from the join: the far end of its one peer.
    fn link(&self, port: &str) -> Option<Link> {
        match self.ext.peers.get(port).map(Vec::as_slice) {
            Some([p]) => Some(Link {
                peer: Some(p.target.clone()),
                delay_ns: None,
                provenance: p.provenance.clone(),
                facts: None,
            }),
            _ => None,
        }
    }

    /// The device at the far end of the link of a port from the join.
    fn far_device(&self, port: &str) -> Option<String> {
        match self.ext.peers.get(port).map(Vec::as_slice) {
            Some([p]) => Some(p.far.0.clone()),
            _ => None,
        }
    }

    /// The gateway of a WAN link with no link of the join whose gateway is an
    /// address of a device of the twin, or with any gateway when an address
    /// row of the twin is not read, with the reason of the unknown packets.
    fn refused(&self, l: &WanLink) -> Option<(IpAddr, String)> {
        let g = l.gateway?;
        let why = if self.twin.contains(&g) {
            format!(
                "gateway {g} of link {} is an address of the twin with no link",
                l.logical_id
            )
        } else if !self.twin_read {
            format!(
                "gateway {g} of link {} with no link, address rows of the twin not read",
                l.logical_id
            )
        } else {
            return None;
        };
        if self.link(&wan_iface(l)).is_some() {
            return None;
        }
        Some((g, why))
    }

    /// A function that makes each packet to the WAN interface `iface`
    /// unknown, in the underlay and in each segment.
    fn refused_target(&mut self, iface: &str, why: &str, spans: &[SourceSpan]) -> FunctionId {
        let name = format!("wan/unknown/{iface}");
        let fib = || {
            let mut fib = Fib::new();
            for p in defaults() {
                fib.insert(
                    p,
                    Route::unknown_with(
                        RouteKind::Static,
                        ReasonCode::NotCollected,
                        why.to_string(),
                        spans.to_vec(),
                    ),
                );
            }
            fib
        };
        let tables = std::iter::once(VrfId::new(UNDERLAY))
            .chain(self.e.segments.iter().map(vrf_of))
            .map(|v| (v, fib()))
            .collect();
        let meta = self.meta(&name, spans.to_vec());
        self.add(RouteLookup {
            meta,
            tables,
            fallback: None,
            local: None,
        });
        self.id(&name)
    }

    /// The rewrite of a packet that leaves on a port with a link: the MAC of
    /// the far end as the destination MAC, when the join gives it.
    fn far_rewrite(&self, port: &str) -> Rewrite {
        match self.ext.far_macs.get(port) {
            Some(m) if self.link(port).is_some() => Rewrite {
                dst_mac: Some(FieldValue::Known(*m)),
                ..Rewrite::default()
            },
            _ => Rewrite::default(),
        }
    }

    fn lower(&mut self) {
        let e = self.e;
        let (used, left) = usable_links(e);
        self.wan = used;
        for (l, why) in left {
            self.note(format!("link {}: {why}", l.logical_id));
            if let (Some(t), Some(a)) = (self.transport(l), link_address(l)) {
                self.left_out.push((
                    t,
                    a,
                    format!("link {} of {} left out, {why}", l.logical_id, e.logical_id),
                    l.spans.clone(),
                ));
            }
        }

        // The LAN interfaces with their segments.
        let mut lan: Vec<(&'a Interface, &'a EdgeSegment)> = Vec::new();
        for i in &e.interfaces {
            if i.wan || i.kind == InterfaceKind::Loopback {
                continue;
            }
            match self.segment_of(i) {
                Some(s) => lan.push((i, s)),
                None => self.note(format!("interface {}: segment not known", i.name)),
            }
        }
        for (i, s) in &lan {
            let meta = self.meta(&format!("in/{}", i.name), vec![i.span.clone()]);
            self.add(Ingress {
                meta,
                interface: InterfaceId::new(&i.name),
                next: self.id(&format!("vrf/{}", s.id)),
            });
            if let Some((a, len)) = i.address
                && self.link(&i.name).is_none()
            {
                self.edges.push(EdgeInterface {
                    device: e.device.as_str().into(),
                    interface: InterfaceId::new(&i.name),
                    networks: vec![Prefix::new(a, len)],
                    provenance: vec![i.span.clone()],
                });
            }
        }
        for s in &e.segments {
            let ifs: Vec<&Interface> = lan
                .iter()
                .filter(|(_, x)| x.id == s.id)
                .map(|(i, _)| *i)
                .collect();
            if !ifs.is_empty() {
                self.lan_chain(s, &ifs);
            }
        }

        // The route lookup of the segments and the delivery to the edge.
        let mut tables = BTreeMap::new();
        for s in &e.segments {
            let ifs: Vec<&Interface> = lan
                .iter()
                .filter(|(_, x)| x.id == s.id)
                .map(|(i, _)| *i)
                .collect();
            let fib = self.fib(s, &ifs);
            tables.insert(vrf_of(s), fib);
        }
        let meta = self.meta("route", self.span());
        self.add(RouteLookup {
            meta,
            tables,
            fallback: None,
            local: Some(self.id("edge-access")),
        });
        self.local_access();
        let meta = self.meta("deliver", self.span());
        self.add(DeviceDelivery { meta });

        // The next hops and the egress of the LAN interfaces.
        if !lan.is_empty() {
            let mut spans = self.span();
            spans.extend(e.arp.damaged.iter().cloned());
            let meta = self.meta("nexthop", spans);
            let egress: BTreeMap<InterfaceId, FunctionId> = lan
                .iter()
                .map(|(i, _)| {
                    (
                        InterfaceId::new(&i.name),
                        self.id(&format!("out/{}", i.name)),
                    )
                })
                .collect();
            let neighbours = self.lan_neighbours(&lan);
            self.add(NextHopResolution {
                meta,
                neighbours,
                complete: false,
                egress,
                point_to_point: BTreeMap::new(),
            });
            if self.stateful() {
                let meta = self.meta("commit/lan", self.span());
                self.add(SessionCommit {
                    meta,
                    next: self.id("nexthop"),
                    keep_untranslated: true,
                });
            }
        }
        for (i, _) in &lan {
            let meta = self.meta(&format!("out/{}", i.name), vec![i.span.clone()]);
            let link = self.link(&i.name);
            self.add(Egress {
                mtu: None,
                meta,
                interface: InterfaceId::new(&i.name),
                mode: EgressMode::Routed,
                links: link.into_iter().collect(),
                rewrite: Default::default(),
                tag: Default::default(),
                exit: None,
            });
        }

        for s in &e.segments {
            self.policy(s);
        }
        self.wan_side();
        let selects = std::mem::take(&mut self.selects);
        for (sid, far, traffic) in &selects {
            if let Some(s) = self.segment(*sid) {
                self.select(s, far, *traffic);
            }
        }
        self.encaps();
        self.directs();
    }

    /// The VRF, the session lookup and the firewall of the LAN interfaces of
    /// a segment.
    fn lan_chain(&mut self, s: &EdgeSegment, ifs: &[&Interface]) {
        let sid = s.id;
        let firewall = self.firewall(s);
        let meta = self.meta(&format!("vrf/{sid}"), self.span());
        self.add(VrfSelection {
            meta,
            by_interface: ifs
                .iter()
                .map(|i| (InterfaceId::new(&i.name), vrf_of(s)))
                .collect(),
            default_vrf: None,
            next: self.id(&format!("session/{sid}")),
        });
        let mode = self.segment_stateful(s);
        let stateful = mode != Some(false);
        if mode.is_none() {
            self.note(format!("segment {sid}: firewall state flags disagree"));
        }
        let states = super::profile::session_states(mode);
        let after_session = match &firewall {
            Some(_) if stateful => format!("bypass/{sid}"),
            Some(_) => format!("firewall/{sid}"),
            None => "route".to_string(),
        };
        let meta = self.meta(&format!("session/{sid}"), self.span());
        self.add(SessionLookup {
            meta,
            next: self.id(&after_session),
            states,
        });
        let Some(rules) = firewall else {
            return;
        };
        if stateful {
            let meta = self.meta(&format!("bypass/{sid}"), self.span());
            self.add(SessionBypass {
                meta,
                established: self.id("route"),
                next: self.id(&format!("firewall/{sid}")),
            });
        }
        let meta = self.meta(&format!("firewall/{sid}"), self.span());
        self.add(AclMatch {
            meta,
            acl: ObjectId::new(format!("{}:firewall:{sid}", self.e.device)),
            rules,
            default: self.profile.acl_default,
            next: self.id("route"),
            skips_local: false,
        });
    }

    fn segment_stateful(&self, s: &EdgeSegment) -> Option<bool> {
        let Policy::Read(fw) = &self.e.firewall else {
            return Some(false);
        };
        if fw.enabled == Some(false) {
            return Some(false);
        }
        let segment = fw
            .segments
            .iter()
            .find(|x| x.segment == Some(s.id))
            .and_then(|x| x.stateful);
        match (fw.stateful, segment) {
            (Some(edge), Some(local)) if edge != local => None,
            (edge, local) => Some(local.or(edge).unwrap_or(false)),
        }
    }

    /// The function after a route to a LAN interface: the session commit of
    /// a stateful firewall, else the next hop.
    fn lan_next(&self, iface: &Interface) -> &'static str {
        if self
            .segment_of(iface)
            .is_some_and(|s| self.segment_stateful(s) != Some(false))
        {
            "commit/lan"
        } else {
            "nexthop"
        }
    }

    fn stateful(&self) -> bool {
        self.e
            .segments
            .iter()
            .any(|s| self.segment_stateful(s) != Some(false))
    }

    /// The outbound rules of the firewall of a segment. `None` when the
    /// firewall is off. The list ends with an unhandled rule.
    fn firewall(&mut self, s: &EdgeSegment) -> Option<Vec<FRule<RuleAction>>> {
        let e = self.e;
        let fw = match &e.firewall {
            Policy::NotRead(r) => {
                return Some(vec![FRule::unhandled(
                    format!("firewall, {r}"),
                    e.span.clone(),
                )]);
            }
            Policy::Read(f) => f,
        };
        if fw.enabled == Some(false) {
            return None;
        }
        let set = fw.segments.iter().find(|x| x.segment == Some(s.id));
        let mut rules = Vec::new();
        for r in set.map(|x| x.rules.as_slice()).unwrap_or_default() {
            let action = match &r.action {
                FirewallAction::Allow => Some(RuleAction::Permit),
                FirewallAction::Deny | FirewallAction::Drop | FirewallAction::Reject => {
                    Some(RuleAction::Deny)
                }
                FirewallAction::Skip | FirewallAction::NotStated | FirewallAction::Other(_) => None,
            };
            let mut rule = match action {
                Some(a) => {
                    FRule::new(r.id.clone(), predicate(&r.matches), a).with_span(r.span.clone())
                }
                None => {
                    self.note(format!(
                        "firewall rule {}: action {:?} not lowered",
                        r.id, r.action
                    ));
                    FRule::unhandled_within(r.id.clone(), predicate(&r.matches), r.span.clone())
                }
            };
            for bound in &r.matches.bounds {
                if matches!(
                    bound.key.as_str(),
                    "sAddressGroup" | "dAddressGroup" | "sPortGroup" | "dPortGroup"
                ) && let Some(group) = self.ent.object_groups.find(&bound.value)
                    && !rule.spans.contains(&group.span)
                {
                    rule.spans.push(group.span.clone());
                }
            }
            rules.push(rule);
        }
        let tail = set
            .and_then(|x| x.unknown_tail.clone())
            .or_else(|| fw.unknown_tail.clone());
        if let Some(t) = tail {
            rules.push(FRule::unhandled(
                format!("profile rules, {t}"),
                e.span.clone(),
            ));
        }
        rules.push(FRule::unhandled("firewall default", e.span.clone()));
        Some(rules)
    }

    /// A static route of a segment, through the LAN interface that it names
    /// or the LAN interface whose network holds its gateway.
    fn static_route(&self, st: &StaticRoute, ifs: &[&Interface]) -> Route {
        let spans = vec![st.span.clone()];
        let named = st
            .interface
            .as_deref()
            .and_then(|n| ifs.iter().copied().find(|i| i.name == n));
        let iface = named.or_else(|| {
            let g = st.gateway?;
            ifs.iter().copied().find(|i| {
                i.address
                    .is_some_and(|(a, l)| Prefix::new(a, l).contains(g))
            })
        });
        match (iface, st.gateway) {
            (Some(i), g) => Route::new(
                RouteKind::Static,
                vec![self.nh(&i.name, g, self.lan_next(i))],
                spans,
            ),
            (None, Some(g)) => Route::unknown(
                RouteKind::Static,
                format!("next hop not resolved: {g}"),
                spans,
            ),
            (None, None) => Route::unknown(
                RouteKind::Static,
                "static route with no gateway and no LAN interface",
                spans,
            ),
        }
    }

    /// The route table of a segment: one winner for each prefix by the route
    /// order, the addresses of the edge, and the default route to the
    /// business policy. In a segment with a LAN BGP neighbour, whose
    /// learned routes are not collected, only the connected and the local
    /// routes give an answer.
    fn fib(&mut self, s: &EdgeSegment, ifs: &[&Interface]) -> Fib {
        let e = self.e;
        let ent = self.ent;
        let lan = s.bgp.as_ref().is_some_and(|b| !b.neighbours.is_empty());
        let mut cands: BTreeMap<Prefix, Vec<Candidate>> = BTreeMap::new();
        for i in ifs {
            if let Some((a, len)) = i.address {
                cands
                    .entry(Prefix::new(a, len))
                    .or_default()
                    .push(Candidate {
                        class: RouteClass::LocalConnected,
                        cost: None,
                        route: Route::new(
                            RouteKind::Connected,
                            vec![self.nh(&i.name, None, self.lan_next(i))],
                            vec![i.span.clone()],
                        ),
                    });
            }
        }
        for st in &s.statics {
            let route = if lan {
                Route::unknown_with(
                    RouteKind::Static,
                    ReasonCode::NotCollected,
                    LAN_LEARNED,
                    vec![st.span.clone()],
                )
            } else {
                self.static_route(st, ifs)
            };
            cands.entry(st.prefix).or_default().push(Candidate {
                class: st.class(),
                cost: st.cost,
                route,
            });
        }
        let mut own = 0;
        if let Some(t) = &ent.overlay {
            for (p, segment, cause, span) in &t.incomplete {
                if segment.is_none_or(|id| id == s.id) {
                    cands.entry(*p).or_default().push(Candidate {
                        class: RouteClass::NotKnown,
                        cost: None,
                        route: Route::unknown(
                            RouteKind::Learned(RouteProtocol::Overlay),
                            format!("preferred exit of {p}: {cause}"),
                            vec![span.clone()],
                        ),
                    });
                }
            }
            for row in t.rows.iter().filter(|r| r.segment == s.id) {
                if row.edge.as_deref() == Some(e.logical_id.as_str()) {
                    own += 1;
                    continue;
                }
                let kind = RouteKind::Learned(RouteProtocol::Overlay);
                let spans = vec![row.span.clone()];
                let Some(far_edge) = &row.edge else {
                    let reason = match row.edge_id {
                        Some(n) => format!("edge {n} not known"),
                        None => "edge of the exit not known".to_string(),
                    };
                    cands.entry(row.prefix).or_default().push(Candidate {
                        class: row.class(&e.logical_id),
                        cost: row.cost,
                        route: Route::unknown(kind, reason, spans),
                    });
                    continue;
                };
                let route = match ent.edge(far_edge) {
                    None => Route::unknown(
                        kind,
                        format!("edge {far_edge} not in the enterprise"),
                        spans,
                    ),
                    Some(_) if lan => {
                        Route::unknown_with(kind, ReasonCode::NotCollected, LAN_LEARNED, spans)
                    }
                    Some(fe) if fe.hub == e.hub => Route::unknown_with(
                        kind,
                        ReasonCode::NotCollected,
                        format!(
                            "path from {} {} to {} {} not collected",
                            role(e),
                            e.logical_id,
                            role(fe),
                            fe.logical_id
                        ),
                        spans,
                    ),
                    Some(_) => {
                        let far = Far::Edge(far_edge.clone());
                        let next = self.use_select(s, far, Traffic::Overlay);
                        Route::new(kind, vec![self.nh("overlay", None, &next)], spans)
                    }
                };
                cands.entry(row.prefix).or_default().push(Candidate {
                    class: row.class(&e.logical_id),
                    cost: row.cost,
                    route,
                });
            }
        }
        if own > 0 {
            self.note(format!(
                "segment {}: {own} overlay rows of the edge itself not lowered",
                s.name
            ));
        }
        let mut fib = Fib::new();
        for (p, cs) in &cands {
            fib.insert(*p, winner(*p, cs));
        }
        for p in defaults() {
            if cands.contains_key(&p) {
                continue;
            }
            let route = if lan {
                Route::unknown_with(
                    RouteKind::Static,
                    ReasonCode::NotCollected,
                    LAN_LEARNED,
                    self.span(),
                )
            } else if ent.overlay.is_none() {
                Route::unknown_with(
                    RouteKind::Static,
                    ReasonCode::NotCollected,
                    "overlay route table not collected",
                    self.span(),
                )
            } else {
                Route::new(
                    RouteKind::Static,
                    vec![self.nh("policy", None, &format!("policy/{}", s.id))],
                    self.span(),
                )
            };
            fib.insert(p, route);
        }
        // The addresses of the edge in the segment, and in the Global
        // Segment the addresses of the WAN links.
        let mut local: Vec<(IpAddr, SourceSpan)> = e
            .interfaces
            .iter()
            .filter(|i| !i.wan && self.segment_of(i).is_some_and(|x| x.id == s.id))
            .filter_map(|i| Some((i.address?.0, i.span.clone())))
            .collect();
        if s.global {
            for l in &e.links {
                let span = l.spans.first().cloned().unwrap_or_else(|| e.span.clone());
                for a in [l.address, l.local].into_iter().flatten() {
                    local.push((a, span.clone()));
                }
            }
        }
        for (a, span) in local {
            fib.insert(
                Prefix::host(a),
                Route::new(RouteKind::Local, Vec::new(), vec![span]),
            );
        }
        fib
    }

    /// A function that makes each packet of a segment unknown.
    fn unknown_target(&mut self, s: &EdgeSegment, code: ReasonCode, why: String) -> FunctionId {
        self.unresolved_target(s, code, why, self.span())
    }

    fn unresolved_target(
        &mut self,
        s: &EdgeSegment,
        code: ReasonCode,
        why: String,
        spans: Vec<SourceSpan>,
    ) -> FunctionId {
        self.serial += 1;
        let name = format!("unknown/{}/{}", s.id, self.serial);
        let mut fib = Fib::new();
        for p in defaults() {
            fib.insert(
                p,
                Route::unknown_with(RouteKind::Static, code, why.clone(), spans.clone()),
            );
        }
        let meta = self.meta(&name, spans);
        self.add(RouteLookup {
            meta,
            tables: BTreeMap::from([(vrf_of(s), fib)]),
            fallback: None,
            local: None,
        });
        self.id(&name)
    }

    /// The business policy of a segment: each rule sends its packets to its
    /// route action for internet traffic. The list ends with an unhandled
    /// rule.
    fn policy(&mut self, s: &EdgeSegment) {
        let e = self.e;
        let sid = s.id;
        let mut rules: Vec<FRule<FunctionId>> = Vec::new();
        let mut assumptions = BTreeMap::new();
        match self.business_rules(s) {
            Err(r) => {
                rules.push(FRule::unhandled(
                    format!("business policy, {r}"),
                    e.span.clone(),
                ));
            }
            Ok((business, tail)) => {
                for r in business {
                    let (within, action) = Traffic::Internet.business_rule(r);
                    let mut assumption = None;
                    match self.policy_target(s, r, action, &mut assumption) {
                        Ok(next) => {
                            if let Some(text) = assumption {
                                assumptions.insert(rules.len(), text);
                            }
                            rules.push(
                                FRule::new(r.id.clone(), within, next).with_span(r.span.clone()),
                            );
                        }
                        Err(why) => {
                            self.note(format!("business rule {}: {why}", r.id));
                            rules.push(FRule::unhandled_within(
                                r.id.clone(),
                                within,
                                r.span.clone(),
                            ));
                        }
                    }
                }
                if let Some(t) = tail {
                    rules.push(FRule::unhandled(
                        format!("profile rules, {t}"),
                        e.span.clone(),
                    ));
                }
                rules.push(FRule::unhandled("business policy default", e.span.clone()));
            }
        }
        let meta = self.meta(&format!("policy/{sid}"), self.span());
        self.add(
            PolicyRoute::new(
                meta,
                ObjectId::new(format!("{}:business:{sid}", e.device)),
                rules.into_iter().map(|r| (None, r)).collect(),
                self.id("deliver"),
            )
            .with_rule_assumptions(assumptions),
        );
    }

    /// The next function of a business rule for internet traffic: the
    /// direct exit, the gateways or a backhaul hub, after the QoS stanza of
    /// the rule.
    fn policy_target(
        &mut self,
        s: &EdgeSegment,
        r: &Rule<BusinessAction>,
        action: Option<&RouteAction>,
        assumption: &mut Option<String>,
    ) -> Result<FunctionId, String> {
        if r.action.nat {
            return Err("NAT action not lowered".to_string());
        }
        let a = action.ok_or_else(|| "no route action for internet traffic".to_string())?;
        let next = match &a.route_policy {
            Word::Known(RoutePolicy::Direct) => self.direct(s, r, a),
            Word::Known(RoutePolicy::Gateway) => {
                let any = self.e.gateways.iter().any(|g| g.segments.contains(&s.id));
                if !any {
                    return Err("no gateway of the segment".to_string());
                }
                let entry = self.use_select(s, Far::Gateways, Traffic::Internet);
                self.id(&entry)
            }
            Word::Known(RoutePolicy::Backhaul) => {
                let first = a
                    .backhaul
                    .first()
                    .ok_or_else(|| "backhaul with no hub".to_string())?;
                self.hub_target(s, first, assumption)?
            }
            Word::Known(RoutePolicy::Auto) => return Err("route policy auto not lowered".into()),
            Word::NotStated => return Err("route policy not stated".to_string()),
            Word::Other(t) => return Err(format!("route policy {t} not known")),
        };
        let Some(text) = qos_text(r, Some(a)) else {
            return Ok(next);
        };
        self.serial += 1;
        let name = format!("policy/{}/qos/{}", s.id, self.serial);
        let meta = self.meta(&name, vec![r.span.clone()]);
        let stanza = if text.is_empty() {
            format!("{}:business:{}:{}", self.e.device, s.id, r.id)
        } else {
            format!("{}:business:{}:{}: {text}", self.e.device, s.id, r.id)
        };
        self.add(QosNotEvaluated {
            meta,
            stanza: ObjectId::new(stanza),
            next,
        });
        Ok(self.id(&name))
    }

    /// The local WAN links that a route action with the link policy `fixed`
    /// names by its WAN link, its internal id or its interface.
    fn pinned_links(&self, a: &RouteAction) -> Option<BTreeSet<String>> {
        if a.link_policy != Word::Known(LinkPolicy::Fixed) {
            return None;
        }
        let found: BTreeSet<String> = self
            .e
            .links
            .iter()
            .filter(|l| {
                a.wanlink
                    .as_deref()
                    .is_some_and(|w| w == l.logical_id || l.internal_id.as_deref() == Some(w))
                    || a.link_internal
                        .as_deref()
                        .is_some_and(|w| l.internal_id.as_deref() == Some(w))
                    || a.interface
                        .as_deref()
                        .is_some_and(|w| l.interface.as_deref() == Some(w))
            })
            .map(|l| l.logical_id.clone())
            .collect();
        (!found.is_empty()).then_some(found)
    }

    /// The direct exit of a segment for the route action `a` of the
    /// business rule `r`.
    fn direct(&mut self, s: &EdgeSegment, r: &Rule<BusinessAction>, a: &RouteAction) -> FunctionId {
        let link = match &a.link_policy {
            Word::Known(LinkPolicy::Fixed) => match self.pinned_links(a) {
                Some(p) => p.into_iter().next(),
                None => {
                    return self.unknown_target(
                        s,
                        ReasonCode::IncompleteTable,
                        format!("business rule {}: linkPolicy fixed names no WAN link", r.id),
                    );
                }
            },
            Word::Known(LinkPolicy::Auto) => None,
            w => {
                self.note(format!("business rule {}: {}", r.id, link_policy_text(w)));
                None
            }
        };
        let name = match &link {
            Some(l) => format!("direct/{}/{l}", s.id),
            None => format!("direct/{}", s.id),
        };
        self.directs.insert((s.id, link));
        self.id(&name)
    }

    /// The tunnel selection to a backhaul hub. A cluster whose hub is not
    /// collected follows the hub choice.
    fn hub_target(
        &mut self,
        s: &EdgeSegment,
        r: &HubRef,
        assumption: &mut Option<String>,
    ) -> Result<FunctionId, String> {
        let e = self.e;
        let label = r.name.clone().or_else(|| r.id.clone()).unwrap_or_default();
        if e.hub {
            return Ok(self.unknown_target(
                s,
                ReasonCode::NotCollected,
                format!(
                    "path from hub {} to hub {label} not collected",
                    e.logical_id
                ),
            ));
        }
        let far = match r.edges.as_slice() {
            [] => {
                // A policy reference can outlive a cluster move. The rule
                // still matches. Its installed destination is unresolved.
                let why = if let Some(n) = r.shared_name {
                    format!("backhaul hub {label} matches {n} names, selected edge not collected")
                } else {
                    format!(
                        "backhaul hub {label} names no current edge, installed binding not collected"
                    )
                };
                self.note(why.clone());
                return Ok(self.unresolved_target(
                    s,
                    ReasonCode::NotCollected,
                    why,
                    vec![r.span.clone(), e.span.clone()],
                ));
            }
            [one] if *one == e.logical_id => return Err("backhaul to the edge itself".into()),
            [one] => Far::Edge(one.clone()),
            many => {
                let cluster = r.cluster.clone().unwrap_or_else(|| label.clone());
                match &e.peers {
                    Peers::Read(rows) => {
                        let live: Vec<String> = many
                            .iter()
                            .filter(|m| {
                                rows.iter().any(|p| {
                                    p.logical_id.as_deref() == Some(m.as_str())
                                        && p.paths.live().is_some_and(|n| n > 0)
                                })
                            })
                            .cloned()
                            .collect();
                        match live.as_slice() {
                            // A missing hub and a hub with every path down both
                            // have no live path. Let the selector check each hub.
                            [] => Far::Cluster {
                                id: cluster,
                                hubs: many.to_vec(),
                            },
                            [one] => Far::Edge(one.clone()),
                            _ => Far::Cluster {
                                id: cluster,
                                hubs: live,
                            },
                        }
                    }
                    Peers::NotCollected | Peers::Gap(_) => match self.hubs {
                        HubChoice::None => {
                            return Ok(self.unknown_target(
                                s,
                                ReasonCode::NotCollected,
                                format!("hub of cluster {cluster} not collected"),
                            ));
                        }
                        HubChoice::All => Far::Cluster {
                            id: cluster,
                            hubs: many.to_vec(),
                        },
                        HubChoice::One => {
                            let text = format!("cluster {cluster}: hub {} assumed", many[0]);
                            self.note(text.clone());
                            *assumption = Some(text);
                            Far::Edge(many[0].clone())
                        }
                    },
                }
            }
        };
        let entry = self.use_select(s, far, Traffic::Internet);
        Ok(self.id(&entry))
    }

    /// The first function of the tunnel selection of a segment to a far
    /// end: the QoS stanza of the business rules for overlay traffic, the
    /// session commit of a stateful firewall, or the selection.
    fn select_entry(&self, s: &EdgeSegment, far: &Far, traffic: Traffic) -> String {
        let id = select_id(s.id, far, traffic);
        if traffic == Traffic::Overlay && self.overlay_qos(s).is_some() {
            format!("{id}/qos")
        } else if self.segment_stateful(s) != Some(false) {
            format!("{id}/commit")
        } else {
            id
        }
    }

    /// Adds the tunnel selection of a segment to a far end, and gives the
    /// name of its first function.
    fn use_select(&mut self, s: &EdgeSegment, far: Far, traffic: Traffic) -> String {
        let entry = self.select_entry(s, &far, traffic);
        self.selects.insert((s.id, far, traffic));
        entry
    }

    /// The business rules of a segment, or the reason of a business policy
    /// that is not read.
    fn business_rules(&self, s: &EdgeSegment) -> Result<RuleSet<'a>, String> {
        let e = self.e;
        match &e.business {
            Policy::NotRead(r) => Err(r.clone()),
            Policy::Read(b) => Ok(match b.segments.iter().find(|x| x.segment == Some(s.id)) {
                Some(x) => (
                    x.rules.as_slice(),
                    x.unknown_tail.clone().or_else(|| b.unknown_tail.clone()),
                ),
                None => (&[][..], b.unknown_tail.clone()),
            }),
        }
    }

    /// The QoS stanza of the overlay traffic of a segment: the QoS values
    /// and the edge-to-edge DSCP tags of each business rule that has them,
    /// with their spans. `None` when no rule has them.
    fn overlay_qos(&self, s: &EdgeSegment) -> Option<(String, Vec<SourceSpan>)> {
        let e = self.e;
        let (rules, tail) = match self.business_rules(s) {
            Err(r) => return Some((format!("business policy, {r}"), vec![e.span.clone()])),
            Ok(x) => x,
        };
        let mut parts = Vec::new();
        let mut spans = Vec::new();
        for r in rules {
            let a = r.action.routes.iter().find(|a| a.target == Target::Edge);
            if let Some(t) = qos_text(r, a) {
                parts.push(if t.is_empty() {
                    r.id.clone()
                } else {
                    format!("{} {t}", r.id)
                });
                spans.push(r.span.clone());
            }
        }
        if let Some(t) = tail {
            parts.push(format!("profile rules, {t}"));
            spans.push(e.span.clone());
        }
        (!parts.is_empty()).then(|| (parts.join("; "), spans))
    }

    /// Compare the peer's stable and unstable paths with the original
    /// pairs. A scenario outage affects eligibility only. The table keeps
    /// the observed live path count. An omitted peer has no count.
    fn states(&self, far: &str, links: &[TunnelLinks], complete: bool) -> States {
        let Peers::Read(rows) = &self.e.peers else {
            let st = links
                .iter()
                .map(|p| match p.effective() {
                    Some(false) => (TunnelState::Down, Some(StateReason::NotCollected)),
                    _ => (TunnelState::NotCollected, Some(StateReason::NotCollected)),
                })
                .collect();
            return (st, None, self.e.peer_span.iter().cloned().collect());
        };
        let observations = rows.iter().filter(|r| r.logical_id.as_deref() == Some(far));
        let up = links.iter().filter(|p| p.observed == Some(true)).count();
        let known = links.iter().all(|p| p.observed.is_some());
        let mut spans = Vec::new();
        let mut confirmed = complete;
        let counts: BTreeSet<_> = observations
            .map(|row| {
                spans.push(row.span.clone());
                confirmed &= row.paths.covers_inventory(links.len(), known.then_some(up));
                row.paths.live()
            })
            .collect();
        if counts.is_empty() {
            spans.extend(self.e.peer_span.iter().cloned());
        }
        let live = if counts.len() == 1 {
            counts.first().copied().flatten()
        } else {
            None
        };
        let st = links
            .iter()
            .map(|p| match (live, p.effective()) {
                (_, Some(false)) => (
                    TunnelState::Down,
                    (!confirmed || live.is_none()).then_some(StateReason::PathsDiffer),
                ),
                (Some(0), _) if confirmed => (TunnelState::Down, None),
                (_, None) => (
                    TunnelState::NotCollected,
                    Some(StateReason::LinkStateNotKnown),
                ),
                (None, _) => (
                    TunnelState::NotCollected,
                    Some(StateReason::PathsNotCollected),
                ),
                _ if !known => (
                    TunnelState::NotCollected,
                    Some(StateReason::LinkStateNotKnown),
                ),
                (Some(n), _) if confirmed && usize::try_from(n).ok() == Some(up) => {
                    (TunnelState::Up, None)
                }
                _ => (TunnelState::NotCollected, Some(StateReason::PathsDiffer)),
            })
            .collect();
        let paths = live.and_then(|n| u32::try_from(n).ok());
        (st, paths, spans)
    }

    /// The tunnels from the WAN links of the edge to the WAN links of a far
    /// edge.
    /// Returns whether all candidate pairs could be enumerated.
    fn edge_tunnels(&mut self, far: &str, out: &mut Vec<OverlayTunnel>) -> bool {
        let ent = self.ent;
        let Some(fe) = ent.edge(far) else {
            return false;
        };
        if matches!(fe.modules, super::reader::Modules::Read { stale: true }) {
            return false;
        }
        let mut complete = self.wan.len() == self.e.links.len()
            && self.e.links.iter().chain(&fe.links).all(|l| {
                l.ambiguous.is_none()
                    && !matches!(
                        l.kind,
                        LinkKind::NotKnown | LinkKind::Private { network: None }
                    )
            });
        let wan = self.wan.clone();
        let mut pairs: Vec<(&WanLink, &WanLink, IpAddr, String)> = Vec::new();
        for l in wan.iter().copied() {
            for fl in fe.links.iter().filter(|f| f.ambiguous.is_none()) {
                let Some(transport) = pairable(l, fl) else {
                    continue;
                };
                match (link_address(l), link_address(fl)) {
                    (Some(_), Some(peer)) => pairs.push((l, fl, peer, transport)),
                    _ => {
                        complete = false;
                        self.note(format!(
                            "tunnel {}~{far}:{}: address not known",
                            l.logical_id, fl.logical_id
                        ));
                    }
                }
            }
        }
        let links: Vec<_> = pairs
            .iter()
            .map(|(l, fl, _, _)| TunnelLinks {
                observed: match (link_up(l.state.as_deref()), link_up(fl.state.as_deref())) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                },
                scenario_down: l.scenario_down || fl.scenario_down,
            })
            .collect();
        let (states, paths, peer_spans) = self.states(far, &links, complete);
        for ((l, fl, peer, transport), (state, state_reason)) in pairs.into_iter().zip(states) {
            let (state, state_reason) =
                if state != TunnelState::Down && (l.attachment_gap || fl.attachment_gap) {
                    (TunnelState::NotCollected, Some(StateReason::Attachment))
                } else {
                    (state, state_reason)
                };
            let far_link = format!("{far}:{}", fl.logical_id);
            let name = format!("vcmp/{}~{far_link}", l.logical_id);
            self.encaps
                .insert(name.clone(), (l.logical_id.clone(), peer));
            let mut spans = l.spans.clone();
            spans.extend(fl.spans.iter().cloned());
            spans.extend(peer_spans.iter().cloned());
            out.push(OverlayTunnel {
                link: l.logical_id.clone(),
                far_link,
                transport,
                state,
                state_reason,
                far_paths: paths,
                next: self.id(&name),
                spans,
            });
        }
        complete && !links.is_empty()
    }

    /// The public WAN links to the gateways of a segment. A missing
    /// gateway address leaves a gap in the set of possible paths.
    fn gateway_tunnels(&mut self, s: &EdgeSegment, out: &mut Vec<OverlayTunnel>) -> bool {
        let e = self.e;
        let mut complete = e
            .links
            .iter()
            .all(|l| !matches!(l.kind, LinkKind::NotKnown));
        let public: Vec<&WanLink> = self
            .wan
            .iter()
            .copied()
            .filter(|l| matches!(l.kind, LinkKind::Public { .. }) && link_address(l).is_some())
            .collect();
        complete &= public.len()
            == e.links
                .iter()
                .filter(|l| matches!(l.kind, LinkKind::Public { .. }))
                .count();
        for g in e.gateways.iter().filter(|g| g.segments.contains(&s.id)) {
            let Some(addr) = g.address else {
                complete = false;
                self.note(format!("gateway {}: address not known", g.id));
                continue;
            };
            let links: Vec<_> = public.iter().map(|l| TunnelLinks::wan(l)).collect();
            let (states, paths, peer_spans) = self.states(&g.id, &links, complete);
            for (l, (state, state_reason)) in public.iter().zip(states) {
                let (state, state_reason) = if state != TunnelState::Down && (l.attachment_gap) {
                    (TunnelState::NotCollected, Some(StateReason::Attachment))
                } else {
                    (state, state_reason)
                };
                let far_link = format!("gateway/{}", g.id);
                let name = format!("vcmp/{}~{far_link}", l.logical_id);
                self.encaps
                    .insert(name.clone(), (l.logical_id.clone(), addr));
                if let Some(t) = self.transport(l) {
                    self.gateways.push((t, g.id.clone(), addr, g.span.clone()));
                }
                let mut spans = l.spans.clone();
                spans.push(g.span.clone());
                spans.extend(peer_spans.iter().cloned());
                out.push(OverlayTunnel {
                    link: l.logical_id.clone(),
                    far_link,
                    transport: "public".to_string(),
                    state,
                    state_reason,
                    far_paths: paths,
                    next: self.id(&name),
                    spans,
                });
            }
        }
        complete && !out.is_empty()
    }

    /// The steering rules of a tunnel selection: the business rules of the
    /// segment in order, each with the links that the route action of the
    /// traffic pins with the link policy `fixed`, else with an empty link
    /// set, which keeps each tunnel. A `linkPolicy` value that the lowering
    /// does not read is in the name of its rule. The selection omits the
    /// list only when every rule keeps all tunnels without a diagnostic.
    fn steering(&mut self, s: &EdgeSegment, traffic: Traffic) -> Vec<FRule<BTreeSet<String>>> {
        let e = self.e;
        let (rules, tail) = match self.business_rules(s) {
            Err(r) => {
                return vec![FRule::unhandled(
                    format!("business policy, {r}"),
                    e.span.clone(),
                )];
            }
            Ok(x) => x,
        };
        let mut steer = false;
        let mut out = Vec::new();
        for r in rules {
            let (within, action) = traffic.business_rule(r);
            if action.is_some() && r.action.nat {
                steer = true;
                out.push(FRule::unhandled_within(
                    r.id.clone(),
                    within,
                    r.span.clone(),
                ));
                continue;
            }
            let (name, links) = match action {
                None => (r.id.clone(), BTreeSet::new()),
                Some(a) => match &a.link_policy {
                    Word::Known(LinkPolicy::Auto) => (r.id.clone(), BTreeSet::new()),
                    Word::Known(LinkPolicy::Fixed) => match self.pinned_links(a) {
                        Some(l) => (r.id.clone(), l),
                        None => {
                            let text = format!("{}: linkPolicy fixed names no WAN link", r.id);
                            self.note(format!("business rule {text}"));
                            steer = true;
                            out.push(FRule::unhandled_within(text, within, r.span.clone()));
                            continue;
                        }
                    },
                    w => {
                        let text = format!("{}: {}", r.id, link_policy_text(w));
                        self.note(format!("business rule {text}"));
                        (text, BTreeSet::new())
                    }
                },
            };
            steer |= !links.is_empty() || name != r.id;
            out.push(FRule::new(name, within, links).with_span(r.span.clone()));
        }
        if let Some(t) = tail {
            steer = true;
            out.push(FRule::unhandled(
                format!("profile rules, {t}"),
                e.span.clone(),
            ));
        }
        if steer { out } else { Vec::new() }
    }

    /// The tunnel selection of a segment to a far end, after the session
    /// commit of a stateful firewall and, for overlay traffic, after the
    /// QoS stanza of the business rules.
    fn select(&mut self, s: &EdgeSegment, far: &Far, traffic: Traffic) {
        let targets = match far {
            Far::Edge(id) => std::slice::from_ref(id),
            Far::Cluster { hubs, .. } => hubs.as_slice(),
            Far::Gateways => &[],
        };
        let stale_modules: BTreeMap<_, _> = std::iter::once(self.e)
            .chain(targets.iter().filter_map(|id| self.ent.edge(id)))
            .filter(|edge| matches!(edge.modules, super::reader::Modules::Read { stale: true }))
            .map(|edge| {
                (
                    edge.device.clone(),
                    edge.module_span
                        .clone()
                        .unwrap_or_else(|| edge.span.clone()),
                )
            })
            .collect();
        let mut tunnels = Vec::new();
        let complete = !stale_modules.contains_key(&self.e.device)
            && match far {
                Far::Edge(x) => self.edge_tunnels(x, &mut tunnels),
                Far::Cluster { hubs, .. } => {
                    let mut complete = true;
                    for h in hubs {
                        complete &= self.edge_tunnels(h, &mut tunnels);
                    }
                    complete
                }
                Far::Gateways => self.gateway_tunnels(s, &mut tunnels),
            };
        if !complete {
            for tunnel in &mut tunnels {
                if tunnel.state == TunnelState::Down {
                    tunnel
                        .state_reason
                        .get_or_insert(StateReason::PathsNotCollected);
                }
            }
        }
        let steering = self.steering(s, traffic);
        let id = select_id(s.id, far, traffic);
        let mut spans = self.span();
        spans.extend(
            std::iter::once(self.e)
                .chain(targets.iter().filter_map(|id| self.ent.edge(id)))
                .filter_map(|edge| edge.module_span.clone()),
        );
        let meta = self.meta(&id, spans);
        self.add(OverlaySelect {
            inventory_complete: complete,
            meta,
            stale_modules,
            far: far.name().to_string(),
            segment: s.id,
            tunnels,
            steering,
            mandatory: BTreeSet::new(),
        });
        let mut next = self.id(&id);
        if self.segment_stateful(s) != Some(false) {
            let name = format!("{id}/commit");
            let meta = self.meta(&name, self.span());
            self.add(SessionCommit {
                meta,
                next,
                keep_untranslated: true,
            });
            next = self.id(&name);
        }
        if traffic == Traffic::Overlay
            && let Some((text, spans)) = self.overlay_qos(s)
        {
            let name = format!("{id}/qos");
            let meta = self.meta(&name, spans);
            self.add(QosNotEvaluated {
                meta,
                stanza: ObjectId::new(format!("{}:business:{}: {text}", self.e.device, s.id)),
                next,
            });
        }
    }

    /// The VCMP encapsulation of each tunnel.
    fn encaps(&mut self) {
        let e = self.e;
        let segments: BTreeMap<VrfId, u32> = e.segments.iter().map(|s| (vrf_of(s), s.id)).collect();
        let encaps = std::mem::take(&mut self.encaps);
        for (name, (lid, peer)) in encaps {
            let Some(l) = self.wan.iter().copied().find(|l| l.logical_id == lid) else {
                continue;
            };
            let Some(source) = link_address(l) else {
                continue;
            };
            let meta = self.meta(&name, l.spans.clone());
            self.add(VcmpEncap {
                meta,
                source,
                peer,
                segments: segments.clone(),
                src_port: FieldValue::Known(VCMP_PORT),
                dscp: FieldValue::Unknown,
                ecn: FieldValue::Unknown,
                underlay: VrfId::new(UNDERLAY),
                interface: InterfaceId::new(wan_iface(l)),
                gateway: match l.gateway {
                    Some(g) => NextHop::Gateway(g),
                    None => NextHop::Connected,
                },
                next: self.id("nexthop/wan"),
                overhead: super::profile::VCMP_OVERHEAD,
            });
        }
    }

    /// The direct exits: a default route of each family through the public
    /// WAN links, or through the pinned link, then the source NAT, the
    /// session commit, the next hop and an egress that leaves the twin. With
    /// a stateless firewall, the commit keeps a session only for a
    /// translated flow.
    fn directs(&mut self) {
        let e = self.e;
        let directs = std::mem::take(&mut self.directs);
        if directs.is_empty() {
            return;
        }
        let mut any_hop = false;
        for (sid, link) in &directs {
            let Some(s) = self.segment(*sid) else {
                continue;
            };
            let links: Vec<&WanLink> = self
                .wan
                .iter()
                .copied()
                .filter(|l| match link {
                    Some(x) => l.logical_id == *x,
                    None => matches!(l.kind, LinkKind::Public { .. }),
                })
                .collect();
            let spans: Vec<SourceSpan> = links.iter().flat_map(|l| l.spans.clone()).collect();
            let mut up = Vec::new();
            let mut not_known = None;
            for l in &links {
                match TunnelLinks::wan(l).effective() {
                    Some(true) => up.push(*l),
                    Some(false) if link.is_some() => {
                        not_known = Some(format!(
                            "WAN link {} of the rule is down, steering mode not collected",
                            l.logical_id
                        ));
                    }
                    Some(false) => {}
                    None => {
                        not_known =
                            Some(format!("state of WAN link {} not collected", l.logical_id));
                    }
                }
            }
            let mut fib = Fib::new();
            for (p, v4) in defaults().into_iter().zip([true, false]) {
                let hops: Vec<RouteNextHop> = up
                    .iter()
                    .filter(|l| l.gateway.map_or(v4, |g| g.is_ipv4() == v4))
                    .map(|l| self.nh(&wan_iface(l), l.gateway, "snat"))
                    .collect();
                let route = match &not_known {
                    Some(why) => Route::unknown_with(
                        RouteKind::Static,
                        ReasonCode::NotCollected,
                        why.clone(),
                        spans.clone(),
                    ),
                    None if hops.is_empty() => Route::unknown(
                        RouteKind::Static,
                        "no WAN link for direct traffic is up",
                        self.span()
                            .into_iter()
                            .chain(spans.iter().cloned())
                            .collect(),
                    ),
                    None => {
                        any_hop = true;
                        Route::new(RouteKind::Static, hops, spans.clone())
                    }
                };
                fib.insert(p, route);
            }
            let name = match link {
                Some(l) => format!("direct/{sid}/{l}"),
                None => format!("direct/{sid}"),
            };
            let meta = self.meta(&name, self.span());
            self.add(RouteLookup {
                meta,
                tables: BTreeMap::from([(vrf_of(s), fib)]),
                fallback: None,
                local: None,
            });
        }
        if !any_hop {
            return;
        }
        let mut rules = Vec::new();
        let mut routes = BTreeMap::new();
        for l in self.wan.clone() {
            let iface = wan_iface(l);
            let own = e.interfaces.iter().find(|i| i.wan && i.name == iface);
            let scope = Some(BTreeSet::from([InterfaceId::new(&iface)]));
            if let Policy::Read(fw) = &e.firewall
                && fw.enabled != Some(false)
            {
                for r in fw.inbound.iter().chain(&fw.inbound_v6) {
                    let a = &r.action;
                    if !matches!(a.kind, Word::Known(InboundKind::OneToOneNat))
                        || a.outbound == Some(false)
                        || !applies_to_wan(a, &iface)
                    {
                        continue;
                    }
                    let segment =
                        e.segments
                            .iter()
                            .find(|s| Some(s.id) == a.segment)
                            .or_else(|| {
                                (e.segments.len() == 1 && a.segment.is_none())
                                    .then(|| &e.segments[0])
                            });
                    if let Some(s) = segment
                        && !a.invalid_scope
                    {
                        routes.insert(rules.len(), (vrf_of(s), None));
                    }
                    let src = RulePredicate::exact(MatchFields {
                        src_ip: a
                            .lan_ip
                            .map_or(AddrCond::Any, |ip| AddrCond::In(vec![Prefix::host(ip)])),
                        ..MatchFields::any()
                    });
                    let name = format!("outbound/{}", r.id);
                    let outside = outside_host(r).filter(|_| {
                        r.matches.bounds.is_empty()
                            && segment.is_some()
                            && fw.unknown_tail.is_none()
                            && a.outbound == Some(true)
                            && !a.invalid_scope
                            && !a.invalid_lan_port
                            && a.interface.is_some()
                            && a.subinterface
                                .is_none_or(|n| n < 0 || iface.ends_with(&format!(":{n}")))
                            && own.and_then(|i| i.nat_direct) == Some(false)
                    });
                    let mapping = if let Some(addr) = outside {
                        FRule::new(
                            name,
                            src,
                            NatAction::Translate {
                                addr,
                                port: PortTranslation::Preserve,
                            },
                        )
                        .with_span(r.span.clone())
                    } else {
                        self.note(format!(
                            "{name}: outbound mapping or precedence is not known"
                        ));
                        FRule::unhandled_within(name, src, r.span.clone())
                    };
                    rules.push((scope.clone(), mapping));
                }
                if let Some(reason) = &fw.unknown_tail {
                    rules.push((
                        scope.clone(),
                        FRule::unhandled(
                            format!("outbound profile mappings, {reason}"),
                            e.span.clone(),
                        ),
                    ));
                }
            }
            let name = format!("nat-direct/{iface}");
            let span = own.map_or_else(|| e.span.clone(), |i| i.span.clone());
            let rule = match (own.and_then(|i| i.nat_direct), own.and_then(|i| i.address)) {
                (Some(true), Some((addr, _))) => FRule::new(
                    name,
                    RulePredicate::exact(Match::any()),
                    NatAction::Translate {
                        addr,
                        port: self.profile.snat_port,
                    },
                )
                .with_span(span),
                (Some(false), _) => FRule::new(
                    name,
                    RulePredicate::exact(Match::any()),
                    NatAction::NoTranslate,
                )
                .with_span(span),
                _ => {
                    self.note(format!("interface {iface}: NAT Direct not known"));
                    FRule::unhandled(name, span)
                }
            };
            rules.push((scope, rule));
        }
        let meta = self.meta("snat", self.span());
        self.add(
            SourceNat::new(
                meta,
                ObjectId::new(format!("{}:nat-direct", e.device)),
                rules,
                self.id("commit"),
            )
            .with_routes(routes),
        );
        let meta = self.meta("commit", self.span());
        let keep_untranslated = self.stateful();
        self.add(SessionCommit {
            meta,
            next: self.id("nexthop/direct"),
            keep_untranslated,
        });
        let meta = self.meta("nexthop/direct", self.span());
        let mut egress = BTreeMap::new();
        let mut p2p = BTreeMap::new();
        for l in self.wan.clone() {
            let iface = wan_iface(l);
            let (target, owner) = match self.refused(l) {
                // A public WAN address can be the address after provider
                // NAT. It identifies neither the gateway nor its owner.
                // Keep this check off the separate VCMP underlay path.
                None if l.gateway.is_none() && self.link(&iface).is_none() => {
                    let why = format!("direct WAN gateway of {iface} not collected");
                    (self.refused_target(&iface, &why, &l.spans), iface.clone())
                }
                Some((g, _)) => (
                    self.id(&format!("wan/unknown/{iface}")),
                    format!("gateway {g}"),
                ),
                None => (
                    self.id(&format!("exit/{iface}")),
                    self.far_device(&iface).unwrap_or_else(|| {
                        l.isp
                            .clone()
                            .or_else(|| l.name.clone())
                            .unwrap_or_else(|| "provider".to_string())
                    }),
                ),
            };
            egress.insert(InterfaceId::new(&iface), target);
            p2p.insert(InterfaceId::new(&iface), owner);
        }
        self.add(NextHopResolution {
            meta,
            neighbours: Default::default(),
            complete: false,
            egress,
            point_to_point: p2p,
        });
        for l in self.wan.clone() {
            let iface = wan_iface(l);
            let meta = self.meta(&format!("exit/{iface}"), l.spans.clone());
            let link = self.link(&iface);
            let exit = (link.is_none() && l.gateway.is_some() && self.refused(l).is_none())
                .then_some(ExitMark::AccessLink);
            let rewrite = self.far_rewrite(&iface);
            self.add(Egress {
                mtu: None,
                meta,
                interface: InterfaceId::new(&iface),
                mode: EgressMode::Routed,
                links: link.into_iter().collect(),
                rewrite,
                tag: Default::default(),
                exit,
            });
        }
    }

    fn wan_addresses(&self) -> AddrCond {
        AddrCond::In(
            self.wan
                .iter()
                .flat_map(|l| [l.address, l.local])
                .flatten()
                .map(Prefix::host)
                .collect(),
        )
    }

    /// Local routes after LAN ingress or overlay decapsulation use the
    /// same service settings as plain WAN traffic.
    fn local_access(&mut self) {
        let object = ObjectId::new(format!("{}:firewall:services", self.e.device));
        self.add(AclMatch {
            meta: self.meta("edge-access", self.span()),
            acl: object,
            rules: access_rules(self.e),
            default: super::profile::OTHER_LOCAL,
            next: self.id("deliver"),
            skips_local: false,
        });
    }

    /// The WAN side: the ingress, the route lookup of the underlay, the
    /// decapsulation, the inbound rules, the next hop and the egress of each
    /// WAN link.
    fn wan_side(&mut self) {
        let e = self.e;
        let wan = self.wan.clone();
        let mut underlay = Fib::new();
        if let Policy::Read(fw) = &e.firewall
            && fw.enabled != Some(false)
        {
            for r in fw.inbound.iter().chain(&fw.inbound_v6) {
                if matches!(
                    r.action.kind,
                    Word::Known(InboundKind::OneToOneNat | InboundKind::PortForwarding)
                ) && let Some(addr) = outside_host(r)
                    && wan
                        .iter()
                        .any(|link| applies_to_wan(&r.action, &wan_iface(link)))
                {
                    underlay.insert(
                        Prefix::host(addr),
                        Route::new(RouteKind::Local, Vec::new(), vec![r.span.clone()]),
                    );
                }
            }
        }
        let mut vrf = BTreeMap::new();
        let mut egress = BTreeMap::new();
        let mut p2p = BTreeMap::new();
        for l in &wan {
            let iface = wan_iface(l);
            let meta = self.meta(&format!("in/{iface}"), l.spans.clone());
            self.add(Ingress {
                meta,
                interface: InterfaceId::new(&iface),
                next: self.id("wan/vrf"),
            });
            vrf.insert(InterfaceId::new(&iface), VrfId::new(UNDERLAY));
            for a in [l.address, l.local].into_iter().flatten() {
                underlay.insert(
                    Prefix::host(a),
                    Route::new(RouteKind::Local, Vec::new(), l.spans.clone()),
                );
            }
            let transport = self.transport(l);
            // A gateway of the twin with no link of the join: the outer
            // packets are unknown, and the address of the link has an
            // unknown route in its transport network.
            if let Some((g, why)) = self.refused(l) {
                let target = self.refused_target(&iface, &why, &l.spans);
                egress.insert(InterfaceId::new(&iface), target);
                p2p.insert(InterfaceId::new(&iface), format!("gateway {g}"));
                if let (Some(t), Some(a)) = (transport, link_address(l)) {
                    self.left_out.push((t, a, why, l.spans.clone()));
                }
                continue;
            }
            let far = self.far_device(&iface);
            let owner = far
                .clone()
                .or_else(|| transport.clone())
                .unwrap_or_else(|| "provider".to_string());
            egress.insert(InterfaceId::new(&iface), self.id(&format!("out/{iface}")));
            p2p.insert(InterfaceId::new(&iface), owner);
            let port = format!("{}:{}", e.logical_id, l.logical_id);
            let link = self.link(&iface).or_else(|| {
                transport.as_ref().map(|t| Link {
                    peer: Some(FunctionId::new(format!("{t}/in/{port}"))),
                    delay_ns: None,
                    provenance: l.spans.clone(),
                    facts: None,
                })
            });
            match (&transport, &far) {
                // A WAN link with a link of the join is no member of its
                // transport network, and its address there has an unknown
                // route.
                (Some(t), Some(d)) => {
                    if let Some(a) = link_address(l) {
                        self.left_out.push((
                            t.clone(),
                            a,
                            format!("link {} of {} links to {d}", l.logical_id, e.logical_id),
                            l.spans.clone(),
                        ));
                    }
                }
                (Some(t), None) => self.members.push((
                    t.clone(),
                    Member {
                        edge: e.device.clone(),
                        interface: iface.clone(),
                        port,
                        address: link_address(l),
                        spans: l.spans.clone(),
                    },
                )),
                (None, Some(_)) => {}
                (None, None) => self.note(format!(
                    "link {}: no transport network for its kind",
                    l.logical_id
                )),
            }
            let meta = self.meta(&format!("out/{iface}"), l.spans.clone());
            let rewrite = self.far_rewrite(&iface);
            self.add(Egress {
                mtu: None,
                meta,
                interface: InterfaceId::new(&iface),
                mode: EgressMode::Routed,
                links: link.into_iter().collect(),
                rewrite,
                tag: Default::default(),
                exit: None,
            });
        }
        if wan.is_empty() {
            return;
        }
        let meta = self.meta("wan/vrf", self.span());
        self.add(VrfSelection {
            meta,
            by_interface: vrf,
            default_vrf: None,
            next: self.id("wan/route"),
        });
        let meta = self.meta("wan/route", self.span());
        self.add(RouteLookup {
            meta,
            tables: BTreeMap::from([(VrfId::new(UNDERLAY), underlay)]),
            fallback: None,
            local: Some(self.id("vcmp/decap")),
        });
        let meta = self.meta("nexthop/wan", self.span());
        self.add(NextHopResolution {
            meta,
            neighbours: Default::default(),
            complete: false,
            egress,
            point_to_point: p2p,
        });
        let mut plain = self.inbound().unwrap_or_else(|| self.id("edge-access"));
        let mut segments = BTreeMap::new();
        let mut lookups = BTreeMap::new();
        let mut modes = BTreeSet::new();
        for s in &e.segments {
            let mode = self.segment_stateful(s);
            let name = match mode {
                Some(true) => "overlay/session",
                Some(false) => "overlay/session/stateless",
                None => "overlay/session/uncertain",
            };
            let next = self.id(name);
            if modes.insert(mode) {
                self.add(SessionLookup {
                    meta: self.meta(name, self.span()),
                    next: self.id("route"),
                    states: super::profile::session_states(mode),
                });
            }
            segments.insert(s.id, (vrf_of(s), next.clone()));
            lookups.insert(vrf_of(s), next);
        }
        if !self.directs.is_empty() && wan.iter().any(|l| self.link(&wan_iface(l)).is_some()) {
            self.add(rsim_functions::ReturnVrf {
                meta: self.meta("wan/return", self.span()),
                commit: self.id("commit"),
                lookups,
                fallback: plain,
            });
            plain = self.id("wan/return");
        }
        let meta = self.meta("vcmp/decap", self.span());
        self.add(VcmpDecap {
            meta,
            segments,
            plain: Some(plain),
        });
    }

    /// The inbound rules of the firewall: port forwarding and 1:1 NAT of
    /// packets with no VCMP encapsulation into the selected LAN segment. With
    /// no inbound rule, the packets go to Edge Access. An enabled firewall
    /// denies other new packets that miss every configured inbound rule.
    fn inbound(&mut self) -> Option<FunctionId> {
        let e = self.e;
        let global = e.segments.iter().find(|s| s.global)?;
        let mut segment_rules = Vec::new();
        let mut targets = BTreeMap::new();
        let mut rules: Vec<FRule<NatAction>> = Vec::new();
        let mut scopes = Vec::new();
        match &e.firewall {
            Policy::NotRead(r) => {
                rules.push(FRule::unhandled(format!("firewall, {r}"), e.span.clone()));
                scopes.push(None);
            }
            Policy::Read(fw) if fw.enabled == Some(false) => return None,
            Policy::Read(fw) => {
                for r in fw.inbound.iter().chain(&fw.inbound_v6) {
                    let action = &r.action;
                    let mut eligible = inbound_action(action);
                    let segment = e
                        .segments
                        .iter()
                        .find(|s| s.id == action.segment.unwrap_or(global.id));
                    if action.invalid_scope
                        || segment.is_none()
                        || (action.interface.is_none() && outside_host(r).is_some())
                    {
                        eligible = None;
                    }
                    let mut iface = action.interface.clone();
                    if let Some(id) = action.subinterface.filter(|n| *n >= 0) {
                        let sub = iface.as_ref().map(|name| format!("{name}:{id}"));
                        if sub
                            .as_ref()
                            .is_some_and(|name| self.wan.iter().any(|l| wan_iface(l) == *name))
                        {
                            iface = sub;
                        } else {
                            eligible = None;
                        }
                    }
                    let scope = iface.map(|i| BTreeSet::from([InterfaceId::new(i)]));
                    // Classify the original tuple before looking up a session.
                    // Preserve the order of every rule, including earlier
                    // global rules that overlap an explicit LAN segment.
                    let target = match segment {
                        Some(s) if eligible.is_some() && s.id != global.id => {
                            targets.insert(s.id, s);
                            self.id(&format!("inbound/vrf/{}", s.id))
                        }
                        _ => self.id("inbound/vrf"),
                    };
                    segment_rules.push((
                        scope.clone(),
                        FRule::new(r.id.clone(), predicate(&r.matches), target)
                            .with_span(r.span.clone()),
                    ));
                    scopes.push(scope);
                    match eligible {
                        Some(a) => rules.push(
                            FRule::new(r.id.clone(), predicate(&r.matches), a)
                                .with_span(r.span.clone()),
                        ),
                        None => {
                            self.note(format!("inbound rule {}: action not lowered", r.id));
                            rules.push(FRule::unhandled_within(
                                r.id.clone(),
                                predicate(&r.matches),
                                r.span.clone(),
                            ));
                        }
                    }
                }
                if let Some(t) = &fw.unknown_tail {
                    rules.push(FRule::unhandled(
                        format!("profile rules, {t}"),
                        e.span.clone(),
                    ));
                    scopes.push(None);
                }
            }
        }
        if matches!(&e.firewall, Policy::Read(fw) if fw.enabled != Some(false)) {
            // The inbound firewall applies to transit. After explicit
            // translations, the edge's own addresses go to Edge Access.
            rules.push(
                FRule::new(
                    "local edge",
                    RulePredicate::exact(MatchFields {
                        dst_ip: self.wan_addresses(),
                        ..MatchFields::any()
                    }),
                    NatAction::NoTranslate,
                )
                .with_span(e.span.clone()),
            );
            scopes.push(None);
            rules.push(
                FRule::new(
                    "inbound default",
                    RulePredicate::exact(Match::any()),
                    super::profile::INBOUND_DEFAULT,
                )
                .with_span(e.span.clone()),
            );
            scopes.push(None);
        }
        if rules.is_empty() {
            return None;
        }
        let meta = self.meta("inbound/vrf", self.span());
        self.add(VrfSelection {
            meta,
            by_interface: BTreeMap::new(),
            default_vrf: Some(vrf_of(global)),
            next: self.id("inbound/session"),
        });
        let meta = self.meta("inbound/session", self.span());
        self.add(SessionLookup {
            meta,
            next: self.id("inbound/dnat"),
            states: super::profile::session_states(self.segment_stateful(global)),
        });
        let meta = self.meta("inbound/dnat", self.span());
        self.add(DestinationNat {
            meta,
            table: ObjectId::new(format!("{}:firewall:inbound", e.device)),
            rules,
            ingress: scopes,
            next: self.id("inbound/local"),
        });
        let local = MatchFields {
            dst_ip: self.wan_addresses(),
            ..MatchFields::any()
        };
        let wan = FRule::new(
            "WAN address",
            RulePredicate::exact(local),
            self.id("edge-access"),
        )
        .with_span(e.span.clone());
        self.add(PolicyRoute::new(
            self.meta("inbound/local", self.span()),
            ObjectId::new(format!("{}:firewall:services", e.device)),
            vec![(None, wan)],
            self.id("inbound/commit"),
        ));
        let meta = self.meta("inbound/commit", self.span());
        self.add(SessionCommit {
            meta,
            next: self.id("route"),
            keep_untranslated: true,
        });
        if targets.is_empty() {
            return Some(self.id("inbound/vrf"));
        }
        for (id, segment) in targets {
            let session = format!("inbound/session/{id}");
            self.add(VrfSelection {
                meta: self.meta(&format!("inbound/vrf/{id}"), self.span()),
                by_interface: BTreeMap::new(),
                default_vrf: Some(vrf_of(segment)),
                next: self.id(&session),
            });
            self.add(SessionLookup {
                meta: self.meta(&session, self.span()),
                next: self.id("inbound/dnat"),
                states: super::profile::session_states(self.segment_stateful(segment)),
            });
        }
        self.add(PolicyRoute::new(
            self.meta("inbound/segment", self.span()),
            ObjectId::new(format!("{}:firewall:inbound", e.device)),
            segment_rules,
            self.id("inbound/vrf"),
        ));
        Some(self.id("inbound/segment"))
    }
}

fn applies_to_wan(a: &Inbound, iface: &str) -> bool {
    let Some(parent) = &a.interface else {
        return true;
    };
    iface == parent
        || a.subinterface
            .is_some_and(|id| iface == format!("{parent}:{id}"))
}

fn outside_host(r: &Rule<Inbound>) -> Option<IpAddr> {
    let inside = r.action.lan_ip?;
    let addresses = if inside.is_ipv4() {
        &r.matches.destination
    } else {
        &r.matches.destination_v6
    };
    let AddrMatch::Set(entries) = addresses else {
        return None;
    };
    let [AddrEntry::Prefix(p)] = entries.as_slice() else {
        return None;
    };
    (*p == Prefix::host(p.addr()) && p.is_ipv4() == inside.is_ipv4()).then_some(p.addr())
}

/// The translation of an inbound rule: port forwarding to the LAN address
/// and port, or 1:1 NAT to the LAN address.
fn inbound_action(a: &Inbound) -> Option<NatAction> {
    if a.invalid_lan_port {
        return None;
    }
    let addr = a.lan_ip?;
    match a.kind {
        Word::Known(InboundKind::PortForwarding) => Some(NatAction::Translate {
            addr,
            port: a
                .lan_port
                .map_or(PortTranslation::Preserve, PortTranslation::To),
        }),
        Word::Known(InboundKind::OneToOneNat) => Some(NatAction::Translate {
            addr,
            port: PortTranslation::Preserve,
        }),
        _ => None,
    }
}

/// The route of a prefix from its candidates: the candidate that the route
/// order puts before each other candidate, or the next hops of the
/// candidates of the same place. A pair of candidates whose order is not
/// known gives a route whose packets are unknown.
fn winner(p: Prefix, cs: &[Candidate]) -> Route {
    // Route class comes first. Within a class, compare advertised
    // metrics before joining equal-cost next hops.
    let compare = |a: &Candidate, b: &Candidate| {
        let rank = order((p, a.class), (p, b.class))?;
        if rank != Ordering::Equal || a.class != b.class {
            return Some(rank);
        }
        match (a.cost, b.cost) {
            (Some(x), Some(y)) => Some(x.cmp(&y)),
            (None, None) => Some(Ordering::Equal),
            _ => None,
        }
    };
    let beaten = |i: usize| {
        cs.iter()
            .enumerate()
            .any(|(j, o)| j != i && compare(o, &cs[i]) == Some(Ordering::Less))
    };
    let best: Vec<&Candidate> = cs
        .iter()
        .enumerate()
        .filter(|(i, _)| !beaten(*i))
        .map(|(_, c)| c)
        .collect();
    let spans: Vec<SourceSpan> = best.iter().flat_map(|c| c.route.spans.clone()).collect();
    if let [one] = best.as_slice() {
        return one.route.clone();
    }
    let equal = !best.is_empty()
        && best
            .iter()
            .all(|a| best.iter().all(|b| compare(a, b) == Some(Ordering::Equal)));
    if !equal {
        let spans = cs.iter().flat_map(|c| c.route.spans.clone()).collect();
        return Route::unknown(
            RouteKind::Static,
            format!("route order of {p} not known"),
            spans,
        );
    }
    if best.iter().any(|c| c.route.next_hops().is_empty()) {
        return Route::unknown(
            RouteKind::Static,
            format!("a route of {p} not known"),
            spans,
        );
    }
    let kind = best.first().map_or(RouteKind::Static, |c| c.route.kind);
    let hops: Vec<RouteNextHop> = best
        .iter()
        .flat_map(|c| c.route.next_hops().to_vec())
        .collect();
    Route::new(kind, hops, spans)
}

/// Lowers the edges of an enterprise and the transport networks between
/// their WAN links. `hubs` gives the hub of a cluster whose hub is not
/// collected, `links` the links of the ports of each edge from the join,
/// and `twin` the addresses of the devices of the twin. `twin_read` is
/// false when an address row of a device of the twin is not read.
pub fn lower(
    ent: &Enterprise,
    profile: &VendorProfile,
    hubs: HubChoice,
    links: &BTreeMap<String, External>,
    twin: &BTreeSet<IpAddr>,
    twin_read: bool,
) -> Lowered {
    let mut out = Lowered::default();
    let mut transports: BTreeMap<String, Transport> = BTreeMap::new();
    let none = External::default();
    for e in &ent.edges {
        let mut l = L {
            ent,
            e,
            profile,
            hubs,
            ext: links.get(&e.device).unwrap_or(&none),
            twin,
            twin_read,
            functions: Vec::new(),
            edges: Vec::new(),
            endpoints: Vec::new(),
            attachments: Vec::new(),
            notes: e.notes.clone(),
            wan: Vec::new(),
            selects: BTreeSet::new(),
            directs: BTreeSet::new(),
            encaps: BTreeMap::new(),
            serial: 0,
            members: Vec::new(),
            gateways: Vec::new(),
            left_out: Vec::new(),
        };
        l.lower();
        let vrfs: BTreeMap<String, String> = l
            .functions
            .iter()
            .filter_map(|f| {
                let any: &dyn std::any::Any = f.as_ref();
                any.downcast_ref::<RouteLookup>()
            })
            .flat_map(|r| r.tables.keys())
            .map(|v| (v.to_string(), TABLE_NOT_COLLECTED.to_string()))
            .collect();
        if !vrfs.is_empty() {
            out.unguarded.insert(e.device.clone(), vrfs);
        }
        out.functions.extend(l.functions);
        out.edges.extend(l.edges);
        out.endpoints.extend(l.endpoints);
        out.attachments.extend(l.attachments);
        for (t, m) in l.members {
            transports.entry(t).or_default().members.push(m);
        }
        for (t, id, addr, span) in l.gateways {
            transports
                .entry(t)
                .or_default()
                .gateways
                .entry(id)
                .or_insert((addr, span));
        }
        for (t, addr, why, spans) in l.left_out {
            transports
                .entry(t)
                .or_default()
                .left_out
                .push((addr, why, spans));
        }
        out.notes.insert(e.device.clone(), l.notes);
    }
    for (name, t) in &transports {
        let notes = transport(name, t, profile, &mut out.functions);
        if !notes.is_empty() {
            out.notes.insert(name.clone(), notes);
        }
    }
    if !ent.notes.is_empty() {
        out.notes
            .entry(ent.store_device.clone())
            .or_default()
            .extend(ent.notes.iter().cloned());
    }
    out.functions = reachable(std::mem::take(&mut out.functions));
    out
}

/// The functions that a packet can reach from an ingress function.
fn reachable(functions: Vec<Arc<dyn NetFunction>>) -> Vec<Arc<dyn NetFunction>> {
    let by_id: BTreeMap<FunctionId, usize> = functions
        .iter()
        .enumerate()
        .map(|(i, f)| (f.id().clone(), i))
        .collect();
    let mut seen: BTreeSet<usize> = BTreeSet::new();
    let mut todo: Vec<usize> = functions
        .iter()
        .enumerate()
        .filter(|(_, f)| f.ingress_interface().is_some())
        .map(|(i, _)| i)
        .collect();
    while let Some(i) = todo.pop() {
        if !seen.insert(i) {
            continue;
        }
        for s in functions[i].successors() {
            if let Some(j) = by_id.get(&s) {
                todo.push(*j);
            }
        }
    }
    functions
        .into_iter()
        .enumerate()
        .filter(|(i, _)| seen.contains(i))
        .map(|(_, f)| f)
        .collect()
}

/// An end of a host route of a transport network: the interface, the
/// gateway and the spans.
type HostEnd = (String, Option<IpAddr>, Vec<SourceSpan>);

/// The functions of a transport network: an ingress and an egress for each
/// WAN link, a host route to each link address, a host route to each
/// gateway with an egress that leaves the twin, and an unknown host route
/// to the address of each WAN link that the lowering leaves out.
fn transport(
    name: &str,
    t: &Transport,
    profile: &VendorProfile,
    functions: &mut Vec<Arc<dyn NetFunction>>,
) -> Vec<String> {
    let id = |f: &str| FunctionId::new(format!("{name}/{f}"));
    let all: Vec<SourceSpan> = t.members.iter().flat_map(|m| m.spans.clone()).collect();
    // A function with no span of its own has the spans of each member.
    let meta = |f: &str, spans: Vec<SourceSpan>| {
        let mut m = Meta::new(id(f), name, profile);
        m.provenance = if spans.is_empty() { all.clone() } else { spans };
        m
    };
    let mut notes = Vec::new();
    let mut hosts: BTreeMap<Prefix, Vec<HostEnd>> = BTreeMap::new();
    let mut vrf = BTreeMap::new();
    let mut egress = BTreeMap::new();
    let mut p2p = BTreeMap::new();
    for m in &t.members {
        functions.push(Arc::new(Ingress {
            meta: meta(&format!("in/{}", m.port), m.spans.clone()),
            interface: InterfaceId::new(&m.port),
            next: id("vrf"),
        }));
        vrf.insert(InterfaceId::new(&m.port), VrfId::new(TRANSPORT_VRF));
        egress.insert(InterfaceId::new(&m.port), id(&format!("out/{}", m.port)));
        p2p.insert(InterfaceId::new(&m.port), m.edge.clone());
        functions.push(Arc::new(Egress {
            mtu: None,
            meta: meta(&format!("out/{}", m.port), m.spans.clone()),
            interface: InterfaceId::new(&m.port),
            mode: EgressMode::Routed,
            links: vec![Link {
                peer: Some(FunctionId::new(format!("{}/in/{}", m.edge, m.interface))),
                delay_ns: None,
                provenance: m.spans.clone(),
                facts: None,
            }],
            rewrite: Default::default(),
            tag: Default::default(),
            exit: None,
        }));
        match m.address {
            Some(a) => hosts.entry(Prefix::host(a)).or_default().push((
                m.port.clone(),
                None,
                m.spans.clone(),
            )),
            None => notes.push(format!("{}: address not known", m.port)),
        }
    }
    for (g, (addr, span)) in &t.gateways {
        let port = format!("gateway/{g}");
        egress.insert(InterfaceId::new(&port), id(&format!("out/{port}")));
        p2p.insert(InterfaceId::new(&port), format!("gateway {g}"));
        functions.push(Arc::new(Egress {
            mtu: None,
            meta: meta(&format!("out/{port}"), vec![span.clone()]),
            interface: InterfaceId::new(&port),
            mode: EgressMode::Routed,
            links: Vec::new(),
            rewrite: Default::default(),
            tag: Default::default(),
            exit: Some(ExitMark::AccessLink),
        }));
        hosts
            .entry(Prefix::host(*addr))
            .or_default()
            .push((port, Some(*addr), vec![span.clone()]));
    }
    let mut left: BTreeMap<Prefix, (String, Vec<SourceSpan>)> = BTreeMap::new();
    for (a, why, spans) in &t.left_out {
        let entry = left.entry(Prefix::host(*a)).or_default();
        if entry.0.is_empty() {
            entry.0.clone_from(why);
        }
        entry.1.extend(spans.iter().cloned());
    }
    let mut fib = Fib::new();
    for (p, (why, spans)) in &left {
        if hosts.contains_key(p) {
            notes.push(format!("{}: address of a link left out", p.addr()));
        }
        fib.insert(
            *p,
            Route::unknown(RouteKind::Connected, why.clone(), spans.clone()),
        );
    }
    for (p, ends) in hosts.iter().filter(|(p, _)| !left.contains_key(*p)) {
        let spans: Vec<SourceSpan> = ends.iter().flat_map(|e| e.2.clone()).collect();
        let route = match ends.as_slice() {
            [(port, gateway, _)] => Route::new(
                RouteKind::Connected,
                vec![RouteNextHop {
                    interface: InterfaceId::new(port),
                    gateway: *gateway,
                    next: id("nexthop"),
                }],
                spans,
            ),
            _ => {
                let ports: Vec<&str> = ends.iter().map(|e| e.0.as_str()).collect();
                notes.push(format!("{}: address of {}", p.addr(), ports.join(", ")));
                Route::unknown(
                    RouteKind::Connected,
                    format!("{} links with the address", ends.len()),
                    spans,
                )
            }
        };
        fib.insert(*p, route);
    }
    functions.push(Arc::new(VrfSelection {
        meta: meta("vrf", all.clone()),
        by_interface: vrf,
        default_vrf: Some(VrfId::new(TRANSPORT_VRF)),
        next: id("route"),
    }));
    let mut transport = TransportLookup {
        lookup: RouteLookup {
            meta: meta("route", all.clone()),
            tables: BTreeMap::from([(VrfId::new(TRANSPORT_VRF), fib)]),
            fallback: None,
            local: None,
        },
    };
    transport.shrink_to_fit();
    functions.push(Arc::new(transport));
    functions.push(Arc::new(NextHopResolution {
        meta: meta("nexthop", all.clone()),
        neighbours: Default::default(),
        complete: false,
        egress,
        point_to_point: p2p,
    }));
    notes
}
