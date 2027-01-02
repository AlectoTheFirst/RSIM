//! The lowering of an account: a gate and the circuits of each Fabric port.
//!
//! A frame enters the Fabric port `port/<uuid>` at its gate
//! `port/<uuid>/in`, an `AclMatch` with one rule for the tags of each leg of
//! the port and a last unhandled rule. The circuit function
//! `port/<uuid>/circuit` sends the frame with the tags of the far end to
//! the ingress function of the link peer of the far port, or to a sink
//! with the reason of an end that the twin does not follow.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsim_core::{FunctionId, Match, NetFunction, ObjectId, PortId, RulePredicate, SourceSpan};
use rsim_functions::{
    AclMatch, Circuit, CircuitLeg, FarEnd, Meta, Rule, RuleAction, TagOp, TagStack, Tags,
    VendorProfile, VlanTag,
};

use super::edge::{self, EdgePort};
use super::reader::{
    Account, Connection, CustomerTag, EdgeDevice, EdgeInterface, End, EndKind, Port,
};

/// Terminal connection states. HST also recognises legacy `DELETED` here.
/// The operation's Equinix status is a separate field.
pub const ENDED_STATES: &[&str] = &["DEPROVISIONED", "DELETED", "CANCELLED"];

/// The scenario inputs for the lowering of an account.
#[derive(Clone, Copy)]
pub struct Scenario<'a> {
    /// The down ports of each twin device.
    pub down: &'a BTreeMap<String, BTreeSet<String>>,
    /// The offline twin devices.
    pub off: &'a BTreeSet<String>,
    /// The spans of the layers of the scenario.
    pub spans: &'a [SourceSpan],
}

/// The result of a circuit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Both ends are on lowered Fabric ports of the account.
    Lowered,
    /// The state ends the circuit, so the twin has no leg of it.
    Ended,
    /// The frames of its ends are unknown for this reason.
    Unknown(String),
}

/// One circuit of the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CircuitRow {
    pub uuid: String,
    pub name: Option<String>,
    pub kind: Option<String>,
    pub state: Option<String>,
    /// The A end and the Z end as text.
    pub a: String,
    pub z: String,
    pub verdict: Verdict,
    /// Why the lowered circuit drops frames from both ends.
    pub down_reason: Option<String>,
    /// The spans of each item of the circuit.
    pub spans: Vec<SourceSpan>,
}

/// The lowering of one Fabric port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortPlan {
    pub name: String,
    /// The reason when the port is not lowered.
    pub reason: Option<String>,
    pub legs: Vec<CircuitLeg>,
    pub span: SourceSpan,
}

/// The functions of an account, the plan of each Fabric port by uuid, the
/// account port of each Network Edge interface that a circuit or a device
/// link group uses, the device of the store of each bound Network Edge
/// device by uuid, the circuits and the notes.
#[derive(Default)]
pub struct Lowered {
    pub functions: Vec<Arc<dyn NetFunction>>,
    pub ports: BTreeMap<String, PortPlan>,
    pub edge_ports: BTreeMap<String, EdgePort>,
    pub bound: BTreeMap<String, String>,
    pub circuits: Vec<CircuitRow>,
    pub notes: Vec<String>,
}

/// The tags of an end on a Fabric port.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Spec {
    Tags(Tags),
    /// Each frame of the port, with its tags unchanged.
    PortBased,
    /// The tags are not known for this reason.
    Bad(String),
}

/// Where an end of a circuit is.
#[derive(Clone, Debug)]
enum At<'a> {
    Port(&'a Port, Spec),
    /// An untagged end on an interface of a Network Edge device of the
    /// account, with the reason when the end is not handled.
    Edge(&'a EdgeDevice, &'a EdgeInterface, Option<String>),
    /// The end is not on a Fabric port or a Network Edge interface of the
    /// account, for this reason.
    Away(String),
    Conflict(&'a EdgeDevice, String),
}

/// The TPID of a port: `tagProtocolId` ([`read_tpid`]), else
/// [`super::profile::QINQ_DEFAULT_TPID`] for a QinQ port and
/// [`super::profile::DOT1Q_TPID`] for another port.
fn port_tpid(p: &Port) -> Result<u16, String> {
    let qinq = p.encapsulation.as_deref() == Some("QINQ");
    match &p.tpid {
        None if qinq => super::profile::QINQ_DEFAULT_TPID
            .ok_or_else(|| format!("the QINQ Fabric port {} has no tagProtocolId", p.name)),
        None => Ok(super::profile::DOT1Q_TPID),
        Some(t) => read_tpid(t)
            .ok_or_else(|| format!("the TPID {t} of the Fabric port {} does not read", p.name)),
    }
}

/// A TPID as hex with the prefix `0x` in any case, for example `0x88A8`, or
/// as a decimal number, for example `34984`. A decimal value below 33024
/// (0x8100) does not read, so a hex value with no prefix, such as `8100`,
/// gives `None`.
fn read_tpid(text: &str) -> Option<u16> {
    let t = text.trim();
    match t.get(..2) {
        Some(p) if p.eq_ignore_ascii_case("0x") => u16::from_str_radix(&t[2..], 16).ok(),
        _ => t
            .parse::<u16>()
            .ok()
            .filter(|v| *v >= rsim_core::bits::TPID_8021Q),
    }
}

/// The reason why a port is not lowered, or its TPID.
fn port_state(p: &Port) -> Result<u16, String> {
    if let Some(r) = &p.conflict {
        return Err(r.clone());
    }
    match p.state.as_deref() {
        Some("ACTIVE") => {}
        Some(s) => {
            return Err(format!(
                "the state {s} of the Fabric port {} is not handled",
                p.name
            ));
        }
        None => return Err(format!("the Fabric port {} has no state", p.name)),
    }
    match p.encapsulation.as_deref() {
        Some("DOT1Q" | "QINQ" | "UNTAGGED") => {}
        Some(e) => {
            return Err(format!(
                "the encapsulation {e} of the Fabric port {} is not handled",
                p.name
            ));
        }
        None => return Err(format!("the Fabric port {} has no encapsulation", p.name)),
    }
    match p.operational.as_deref() {
        Some(super::profile::OPERATIONAL_UP | super::profile::OPERATIONAL_DOWN) => {}
        Some(s) => {
            return Err(format!(
                "the operational status {s} of the Fabric port {} is not handled",
                p.name
            ));
        }
        None => {
            return Err(format!(
                "the Fabric port {} has no operational status",
                p.name
            ));
        }
    }
    port_tpid(p)
}

/// A VLAN from 1 to 4094.
fn vlan(v: Option<i64>) -> Option<u16> {
    v.filter(|x| (1..=4094).contains(x)).map(|x| x as u16)
}

/// The tags of an end on a port with the TPID `tpid`. The inner tag of a
/// QinQ end has the TPID `0x8100`.
fn spec(e: &End, tpid: u16, port: &Port) -> Spec {
    let outer = |v: u16| VlanTag { vlan: v, tpid };
    let encap = port.encapsulation.as_deref().unwrap_or_default();
    let protocol = e.protocol.as_deref().unwrap_or_default();
    let read = super::profile::LINK_PROTOCOLS
        .iter()
        .any(|(p, ends)| *p == encap && ends.contains(&protocol));
    let port = port.name.as_str();
    if e.protocol.is_some() && !read {
        return Spec::Bad(format!(
            "the link protocol {protocol} on the {encap} Fabric port {port} is not handled"
        ));
    }
    match e.protocol.as_deref() {
        Some("DOT1Q") => match vlan(e.tag) {
            Some(v) => Spec::Tags(Tags::one(outer(v))),
            None => Spec::Bad(format!(
                "the DOT1Q end on the Fabric port {port} has no tag"
            )),
        },
        Some("QINQ") => match (vlan(e.s_tag).or(vlan(e.tag)), e.c_tag) {
            (None, _) => Spec::Bad(format!(
                "the QINQ end on the Fabric port {port} has no outer tag"
            )),
            (Some(o), CustomerTag::Absent) => Spec::Tags(Tags::outer_only(outer(o))),
            (_, CustomerTag::Invalid) => Spec::Bad(format!(
                "the QINQ end on the Fabric port {port} has an invalid inner tag"
            )),
            (Some(o), CustomerTag::Value(c)) => match vlan(Some(c)) {
                Some(i) => Spec::Tags(Tags::two(outer(o), VlanTag::dot1q(i))),
                None => Spec::Bad(format!(
                    "the QINQ end on the Fabric port {port} has the inner tag {c} outside the VLANs 1 to 4094"
                )),
            },
        },
        Some("UNTAGGED" | "NULL") => Spec::PortBased,
        Some(t) => Spec::Bad(format!(
            "the link protocol {t} on the Fabric port {port} is not handled"
        )),
        None => Spec::Bad(format!(
            "the end on the Fabric port {port} has no link protocol"
        )),
    }
}

/// The text of an end.
fn end_text(e: &End, ports: &BTreeMap<&str, &Port>) -> String {
    let tags = |e: &End| -> String {
        let words: Vec<String> = [
            e.protocol.clone(),
            e.tag.map(|t| format!("tag {t}")),
            e.s_tag.map(|t| format!("S-tag {t}")),
            match e.c_tag {
                CustomerTag::Absent => None,
                CustomerTag::Invalid => Some("invalid C-tag".to_string()),
                CustomerTag::Value(t) => Some(format!("C-tag {t}")),
            },
        ]
        .into_iter()
        .flatten()
        .collect();
        if words.is_empty() {
            String::new()
        } else {
            format!(" {}", words.join(" "))
        }
    };
    match &e.kind {
        EndKind::Port(u) => match ports.get(u.as_str()) {
            Some(p) => format!("port {}{}", p.name, tags(e)),
            None => format!("port {u}{}", tags(e)),
        },
        EndKind::ServiceProfile(n) => format!("service profile {n}"),
        EndKind::Device { device, .. } => format!("Network Edge device {device}{}", tags(e)),
        EndKind::Other(t) => format!("end type {t}"),
        EndKind::Missing => "no end".to_string(),
    }
}

/// Two items of one circuit agree when they have the same type, the same
/// state, the same operation statuses and the same 2 ends with the same
/// tags, in either order.
fn agree(x: &Connection, y: &Connection) -> bool {
    x.kind == y.kind
        && x.state == y.state
        && x.operational == y.operational
        && x.equinix_status == y.equinix_status
        && x.provider_status == y.provider_status
        && ((x.a == y.a && x.z == y.z) || (x.a == y.z && x.z == y.a))
}

/// Where an end is, with the ports of the account by uuid and the TPID of
/// each lowered port.
fn at<'a>(
    e: &End,
    by_uuid: &BTreeMap<&str, &'a Port>,
    states: &BTreeMap<&str, Result<u16, String>>,
    edges: &'a [EdgeDevice],
) -> At<'a> {
    match &e.kind {
        EndKind::Port(u) => match (by_uuid.get(u.as_str()), states.get(u.as_str())) {
            (Some(p), Some(Ok(tpid))) => At::Port(p, spec(e, *tpid, p)),
            (Some(p), Some(Err(r))) => At::Port(p, Spec::Bad(r.clone())),
            _ => At::Away("the far end is outside the account".to_string()),
        },
        EndKind::ServiceProfile(n) => At::Away(format!("the far end is the service profile {n}")),
        EndKind::Device {
            device,
            interface,
            interface_id,
        } => match edges.iter().find(|d| d.uuid == *device) {
            None if edges.is_empty() => {
                At::Away("the Network Edge devices of the account are not collected".to_string())
            }
            None => At::Away("the far end is outside the account".to_string()),
            Some(d) => match d.resolve_interface(interface.as_deref(), interface_id.as_deref()) {
                Err(reason) => At::Conflict(d, reason),
                Ok(None) => At::Away(format!(
                    "the end names no interface of the Network Edge device {}",
                    d.name
                )),
                Ok(Some(i)) => {
                    let bad = e
                        .protocol
                        .as_ref()
                        .map(|t| {
                            format!(
                                "the link protocol {t} on the Network Edge device {} is not handled",
                                d.name
                            )
                        })
                        .or_else(|| edge::not_up(d, i));
                    At::Edge(d, i, bad)
                }
            },
        },
        EndKind::Other(t) => At::Away(format!("the end type {t} is not handled")),
        EndKind::Missing => At::Away("an end has no type or no port".to_string()),
    }
}

/// One circuit with its ends and its reason before the legs.
struct Plan<'a> {
    row: CircuitRow,
    ends: [At<'a>; 2],
    /// The Fabric port ends of the other items of a circuit whose items
    /// differ, with tags that the ends of the first item do not have.
    others: Vec<(&'a Port, Spec)>,
    /// The Network Edge interfaces that only the other items of a circuit
    /// whose items differ name.
    other_edges: Vec<(&'a EdgeDevice, &'a EdgeInterface)>,
    reason: Option<String>,
    /// Operational-down reason when the circuit or one of its ends is `DOWN`
    /// and should drop frames rather than return `Unknown`.
    down_reason: Option<String>,
}

/// The Network Edge interfaces of the ends of a circuit and of its other
/// items.
fn edge_ends<'a>(plan: &Plan<'a>) -> Vec<(&'a EdgeDevice, &'a EdgeInterface)> {
    plan.ends
        .iter()
        .filter_map(|e| match e {
            At::Edge(d, f, _) => Some((*d, *f)),
            _ => None,
        })
        .chain(plan.other_edges.iter().copied())
        .collect()
}

/// The id of a function of the account device.
fn fid(device: &str, f: &str) -> FunctionId {
    FunctionId::new(format!("{device}/{f}"))
}

/// A sink: an `AclMatch` whose one unhandled rule gives `Unknown` with the
/// reason and the spans of the evidence.
fn sink(
    device: &str,
    profile: &VendorProfile,
    f: &str,
    reason: &str,
    spans: &[SourceSpan],
) -> Arc<dyn NetFunction> {
    let id = fid(device, f);
    let mut meta = Meta::new(id.clone(), device, profile);
    meta.provenance.extend_from_slice(spans);
    let mut rule = Rule::unhandled(reason, spans[0].clone());
    rule.spans.extend_from_slice(&spans[1..]);
    Arc::new(AclMatch {
        meta,
        acl: ObjectId::new(format!("{device}:{f}")),
        rules: vec![rule],
        default: RuleAction::Deny,
        next: id,
        skips_local: false,
    })
}

/// The key of the tags of a leg on a port: `None` for a port-based leg.
fn tag_key(s: &Spec) -> Option<Option<Tags>> {
    match s {
        Spec::Tags(t) => Some(Some(*t)),
        Spec::PortBased => Some(None),
        Spec::Bad(_) => None,
    }
}

/// The leg of a circuit from a Fabric port to a Network Edge interface.
struct EdgeLeg<'a> {
    port: String,
    device: &'a EdgeDevice,
    tags: Tags,
    fabric: &'a Port,
    circuit: String,
    spans: Vec<SourceSpan>,
}

/// Lowers an account. `peers` gives the ingress function of the link peer
/// of each port of the account by its name, `port/<uuid>` for a Fabric port
/// and `ne-<device uuid>/<interface>` for a Network Edge interface. A port
/// with no peer sends the frames to a sink.
pub fn lower(
    account: &Account,
    profile: &VendorProfile,
    peers: &BTreeMap<String, FunctionId>,
) -> Lowered {
    lower_with(account, profile, peers, None)
}

/// Lowers an account with optional scenario down ports and offline devices.
pub fn lower_with(
    account: &Account,
    profile: &VendorProfile,
    peers: &BTreeMap<String, FunctionId>,
    scenario: Option<Scenario<'_>>,
) -> Lowered {
    let device = account.device.as_str();
    let sc_spans = scenario.map_or(&[][..], |s| s.spans);
    let acct_off = scenario.is_some_and(|s| s.off.contains(device));
    let mut op_down_ports: BTreeMap<String, String> = BTreeMap::new();
    for p in &account.ports {
        if p.conflict.is_none()
            && p.operational.as_deref() == Some(super::profile::OPERATIONAL_DOWN)
        {
            op_down_ports.insert(
                format!("port/{}", p.uuid),
                format!("operational status DOWN of the Fabric port {}", p.name),
            );
        }
    }
    for d in &account.edge_devices {
        for i in &d.interfaces {
            if d.conflict.is_none()
                && i.fallback_conflict.is_none()
                && i.operation_conflict.is_none()
                && i.operation_status
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(super::profile::OPERATIONAL_DOWN))
            {
                op_down_ports.insert(
                    edge::port_name(d, i),
                    format!(
                        "operational status DOWN of the Network Edge interface {} {}",
                        d.name, i.name
                    ),
                );
            }
        }
    }
    let is_port_down = |port: &str| {
        acct_off
            || op_down_ports.contains_key(port)
            || scenario.is_some_and(|s| {
                s.down
                    .get(device)
                    .is_some_and(|set| crate::scenario::is_down(set, port))
            })
    };
    let down_reason = |port: &str| {
        if acct_off {
            format!("device {device} is down")
        } else if let Some(why) = op_down_ports.get(port) {
            why.clone()
        } else {
            format!("port {port} is down")
        }
    };
    let mut out = Lowered {
        notes: account.notes.clone(),
        ..Lowered::default()
    };
    let by_uuid: BTreeMap<&str, &Port> =
        account.ports.iter().map(|p| (p.uuid.as_str(), p)).collect();
    let states: BTreeMap<&str, Result<u16, String>> = account
        .ports
        .iter()
        .map(|p| (p.uuid.as_str(), port_state(p)))
        .collect();

    // The items of each circuit, in uuid order.
    let mut groups: BTreeMap<&str, Vec<&Connection>> = BTreeMap::new();
    for c in &account.connections {
        groups.entry(c.uuid.as_str()).or_default().push(c);
    }
    let mut plans: Vec<Plan<'_>> = Vec::new();
    for (uuid, items) in &groups {
        let c = items[0];
        let row = CircuitRow {
            uuid: (*uuid).to_string(),
            name: c.name.clone(),
            kind: c.kind.clone(),
            state: c.state.clone(),
            a: end_text(&c.a, &by_uuid),
            z: end_text(&c.z, &by_uuid),
            verdict: Verdict::Lowered,
            down_reason: None,
            spans: items.iter().map(|x| x.span.clone()).collect(),
        };
        // A QinQ-to-QinQ EVPL owns the entire S-tag at each end.
        // Validate C-tag evidence before reserving the S-tags, including
        // for conflicting copies of a connection. Mixed ports still use
        // an explicit inner tag for their format conversion.
        let service = |c: &Connection| {
            let mut ends = [
                at(&c.a, &by_uuid, &states, &account.edge_devices),
                at(&c.z, &by_uuid, &states, &account.edge_devices),
            ];
            let mut conflict = None;
            if let [At::Port(p, Spec::Tags(a)), At::Port(q, Spec::Tags(z))] = &mut ends
                && p.encapsulation.as_deref() == Some("QINQ")
                && q.encapsulation.as_deref() == Some("QINQ")
            {
                if a.inner != z.inner {
                    conflict = Some(format!(
                        "QINQ circuit {uuid} cannot translate customer tags from {} to {}",
                        a.text(),
                        z.text()
                    ));
                }
                *a = Tags::outer_only(a.outer);
                *z = Tags::outer_only(z.outer);
            }
            (ends, conflict)
        };
        let (ends, customer_conflict) = service(c);
        let mut plan = Plan {
            row,
            ends,
            others: Vec::new(),
            other_edges: Vec::new(),
            reason: None,
            down_reason: None,
        };
        if c.state
            .as_deref()
            .is_some_and(|s| ENDED_STATES.contains(&s))
            && items.iter().all(|x| agree(x, c))
        {
            plan.row.verdict = Verdict::Ended;
            plans.push(plan);
            continue;
        }
        let reason = if !items.iter().all(|x| agree(x, c)) {
            let r = format!("the {} items of the circuit {uuid} differ", items.len());
            out.notes.push(r.clone());
            for e in items[1..].iter().flat_map(|x| service(x).0) {
                let (p, s) = match e {
                    At::Port(p, s) => (p, s),
                    At::Edge(d, f, _) => {
                        let port = edge::port_name(d, f);
                        let named = plan.ends.iter().any(
                            |e| matches!(e, At::Edge(d2, f2, _) if edge::port_name(d2, f2) == port),
                        ) || plan
                            .other_edges
                            .iter()
                            .any(|(d2, f2)| edge::port_name(d2, f2) == port);
                        if !named {
                            plan.other_edges.push((d, f));
                        }
                        continue;
                    }
                    At::Away(_) | At::Conflict(..) => continue,
                };
                // A port-based end shares its port with no other end.
                let covers = |q: &Port, t: &Spec| {
                    q.uuid == p.uuid && (*t == s || *t == Spec::PortBased || s == Spec::PortBased)
                };
                let known = tag_key(&s).is_none()
                    || plan
                        .ends
                        .iter()
                        .any(|e| matches!(e, At::Port(q, t) if covers(q, t)))
                    || plan.others.iter().any(|(q, t)| covers(q, t));
                if !known {
                    plan.others.push((p, s));
                }
            }
            Some(r)
        } else if c.kind.as_deref() != Some("EVPL_VC") {
            Some(match &c.kind {
                Some(k) => format!("the circuit type {k} is not handled"),
                None => "the circuit has no type".to_string(),
            })
        } else if c.state.as_deref() != Some("ACTIVE") {
            Some(match &c.state {
                Some(s) => format!("the circuit state {s} is not handled"),
                None => "the circuit has no state".to_string(),
            })
        } else if let Some(r) = plan.ends.iter().find_map(|end| match end {
            At::Port(p, _) => p.conflict.as_ref(),
            At::Edge(_, i, reason) if !i.inline_conflict.is_empty() => {
                plan.row.spans.extend(i.inline_conflict.iter().cloned());
                reason.as_ref()
            }
            At::Conflict(d, r) => {
                plan.row.spans.push(d.span.clone());
                Some(r)
            }
            _ => None,
        }) {
            Some(r.clone())
        } else if customer_conflict.is_some() {
            customer_conflict
        } else if c.operational.as_deref() == Some(super::profile::OPERATIONAL_DOWN) {
            plan.down_reason = Some("operational status DOWN of the circuit".to_string());
            None
        } else if c.operational.as_deref() != Some(super::profile::OPERATIONAL_UP) {
            Some(match &c.operational {
                Some(s) => format!("the operational status {s} of the circuit is not handled"),
                None => "the circuit has no operational status".to_string(),
            })
        } else if c.equinix_status.as_deref() != Some(super::profile::CONNECTION_PROVISIONED) {
            Some(match &c.equinix_status {
                Some(s) => format!("the equinixStatus {s} of the circuit is not handled"),
                None => "the circuit has no equinixStatus".to_string(),
            })
        } else if !provider_ready(c) {
            Some(match &c.provider_status {
                Some(s) => format!("the providerStatus {s} of the circuit is not handled"),
                None => "the circuit has no providerStatus".to_string(),
            })
        } else {
            match &plan.ends {
                [At::Port(p, _), At::Port(q, _)] if p.uuid == q.uuid => {
                    let r = format!("the circuit has both ends on the Fabric port {}", p.name);
                    out.notes.push(format!("{uuid}: {r}"));
                    Some(r)
                }
                [At::Port(_, Spec::Bad(r)), _] | [_, At::Port(_, Spec::Bad(r))] => Some(r.clone()),
                [At::Port(_, Spec::PortBased), At::Port(_, Spec::Tags(_))]
                | [At::Port(_, Spec::Tags(_)), At::Port(_, Spec::PortBased)] => {
                    Some("the circuit has a port-based end and a tagged end".to_string())
                }
                [At::Edge(..), At::Edge(..)] => {
                    Some("a circuit between 2 Network Edge interfaces is not handled".to_string())
                }
                [At::Edge(_, _, Some(r)), _] | [_, At::Edge(_, _, Some(r))] => Some(r.clone()),
                [At::Port(_, Spec::PortBased), At::Edge(..)]
                | [At::Edge(..), At::Port(_, Spec::PortBased)] => {
                    Some("the circuit has a port-based end and a Network Edge end".to_string())
                }
                [At::Port(_, Spec::Tags(a)), At::Port(_, Spec::Tags(b))]
                    if a.keep_inner != b.keep_inner =>
                {
                    Some(
                        "the circuit has a QINQ end with no inner tag and an end with fixed tags"
                            .to_string(),
                    )
                }
                [At::Port(_, Spec::Tags(t)), At::Edge(..)]
                | [At::Edge(..), At::Port(_, Spec::Tags(t))]
                    if t.keep_inner =>
                {
                    Some(
                        "the circuit has a QINQ end with no inner tag and a Network Edge end"
                            .to_string(),
                    )
                }
                [At::Port(_, Spec::Tags(t)), At::Edge(..)]
                | [At::Edge(..), At::Port(_, Spec::Tags(t))]
                    if t.inner.is_some() =>
                {
                    Some("the circuit has 2 tags at one end and a Network Edge end".to_string())
                }
                [At::Away(r), _] | [_, At::Away(r)] => {
                    if r.ends_with("outside the account") {
                        out.notes.push(format!("{uuid}: {r}"));
                    }
                    Some(r.clone())
                }
                _ => None,
            }
        };
        plan.reason = reason;
        plans.push(plan);
    }

    // A Network Edge interface with more than one circuit, or with a
    // circuit and a device link group, makes each of its circuits unknown.
    let group_ports = edge::group_ports(account);
    let mut edge_claims: BTreeMap<String, (String, Vec<usize>)> = BTreeMap::new();
    for (i, plan) in plans.iter().enumerate() {
        if plan.row.verdict == Verdict::Ended {
            continue;
        }
        for (d, f) in edge_ends(plan) {
            edge_claims
                .entry(edge::port_name(d, f))
                .or_insert_with(|| (format!("{} {}", d.name, f.name), Vec::new()))
                .1
                .push(i);
        }
    }
    for (port, (text, list)) in &edge_claims {
        if list.len() < 2 && !group_ports.contains(port) {
            continue;
        }
        let r = format!(
            "the Network Edge interface {text} is in more than one circuit or device link group"
        );
        for i in list {
            if plans[*i].reason.is_none() {
                out.notes.push(format!("{}: {r}", plans[*i].row.uuid));
                plans[*i].reason = Some(r.clone());
            }
        }
    }

    // Two legs with the same tags on one port, or a port-based leg with
    // another leg, make each of their circuits unknown.
    let mut claims: BTreeMap<&str, Vec<(Option<Tags>, usize)>> = BTreeMap::new();
    for (i, plan) in plans.iter().enumerate() {
        if plan.row.verdict == Verdict::Ended {
            continue;
        }
        for e in &plan.ends {
            if let At::Port(p, s) = e
                && let Some(k) = tag_key(s)
            {
                claims.entry(p.uuid.as_str()).or_default().push((k, i));
            }
        }
        for (p, s) in &plan.others {
            if let Some(k) = tag_key(s) {
                claims.entry(p.uuid.as_str()).or_default().push((k, i));
            }
        }
    }
    for (port, list) in &claims {
        let name = &by_uuid[port].name;
        // A port-based claim covers every frame. An outer-only claim
        // covers all inner tags of that outer tag. Keep distinct plans so
        // repeated records of a circuit never conflict with themselves.
        let mut all = BTreeSet::new();
        let mut port_based = BTreeSet::new();
        let mut by_outer: BTreeMap<VlanTag, BTreeSet<usize>> = BTreeMap::new();
        let mut outer_only: BTreeMap<VlanTag, BTreeSet<usize>> = BTreeMap::new();
        let mut exact: BTreeMap<Tags, BTreeSet<usize>> = BTreeMap::new();
        for &(k, i) in list {
            all.insert(i);
            if let Some(t) = k {
                by_outer.entry(t.outer).or_default().insert(i);
                if t.keep_inner {
                    outer_only.entry(t.outer).or_default().insert(i);
                } else {
                    exact.entry(t).or_default().insert(i);
                }
            } else {
                port_based.insert(i);
            }
        }
        for (k, i) in list {
            // At most two distinct plans need inspection.
            let other = |ids: &BTreeSet<usize>| ids.iter().any(|j| j != i);
            let others = other(&port_based)
                || match k {
                    None => other(&all),
                    Some(t) if t.keep_inner => other(&by_outer[&t.outer]),
                    Some(t) => other(&exact[t]) || outer_only.get(&t.outer).is_some_and(other),
                };
            if !others {
                continue;
            }
            let what = match k {
                Some(t) => t.text(),
                None => "each frame".to_string(),
            };
            let r = format!("2 circuits use {what} on the Fabric port {name}");
            out.notes.push(format!("{}: {r}", plans[*i].row.uuid));
            if plans[*i].reason.is_none() {
                plans[*i].reason = Some(r);
            }
        }
    }

    // A Network Edge end with no link protocol makes its circuit unknown.
    for plan in plans.iter_mut() {
        if plan.row.verdict == Verdict::Ended || plan.reason.is_some() || plan.down_reason.is_some()
        {
            continue;
        }
        if let Some(d) = plan.ends.iter().find_map(|e| match e {
            At::Edge(d, _, _) => Some(*d),
            _ => None,
        }) {
            if let Some(why) = plan.ends.iter().find_map(|e| match e {
                At::Edge(d, f, _) => op_down_ports.get(&edge::port_name(d, f)).cloned(),
                _ => None,
            }) {
                plan.down_reason = Some(why);
            } else {
                plan.reason = Some(format!(
                    "the end on the Network Edge device {} has no link protocol",
                    d.name
                ));
            }
        }
    }

    // The legs of each port.
    let mut legs: BTreeMap<&str, Vec<CircuitLeg>> = BTreeMap::new();
    let mut unbound: BTreeMap<&str, &Port> = BTreeMap::new();
    let mut sinks: Vec<(String, String, Vec<SourceSpan>)> = Vec::new();
    let mut circuit_down_sinks: Vec<(String, String, SourceSpan)> = Vec::new();
    let mut down_sinks: BTreeMap<String, SourceSpan> = BTreeMap::new();
    let mut edge_legs: Vec<EdgeLeg<'_>> = Vec::new();
    // The reason of each Network Edge interface of a circuit that is
    // unknown, with the span of the circuit.
    let mut edge_unknown: BTreeMap<String, (String, SourceSpan)> = BTreeMap::new();
    for plan in &mut plans {
        if plan.row.verdict == Verdict::Ended {
            continue;
        }
        let uuid = plan.row.uuid.clone();
        let sink_f = format!("circuit/{uuid}/sink");
        let down_f = format!("circuit/{uuid}/down");
        let mut used_sink = false;
        let mut used_down = false;
        for (i, e) in plan.ends.iter().enumerate() {
            let At::Port(p, s) = e else { continue };
            let &p = p;
            let (near, port_based) = match s {
                Spec::Tags(t) => (*t, false),
                Spec::PortBased => (Tags::one(VlanTag::dot1q(1)), true),
                Spec::Bad(_) => continue,
            };
            if states[p.uuid.as_str()].is_err() {
                continue;
            }
            let far = match (&plan.reason, &plan.down_reason, &plan.ends[1 - i]) {
                (None, Some(_), _) => {
                    used_down = true;
                    FarEnd::Sink(fid(device, &down_f))
                }
                (None, None, At::Port(q, qs)) => {
                    let &q = q;
                    let far_port = format!("port/{}", q.uuid);
                    if is_port_down(&far_port) {
                        down_sinks
                            .entry(far_port.clone())
                            .or_insert_with(|| q.span.clone());
                        FarEnd::Sink(fid(device, &format!("{far_port}/down")))
                    } else {
                        let tags = match qs {
                            Spec::Tags(t) => *t,
                            _ => near,
                        };
                        let peer = match peers.get(&far_port) {
                            Some(f) => f.clone(),
                            None => {
                                unbound.insert(q.uuid.as_str(), q);
                                fid(device, &format!("port/{}/unbound", q.uuid))
                            }
                        };
                        FarEnd::Port {
                            port: PortId::new(far_port),
                            tags,
                            peer,
                        }
                    }
                }
                (None, None, At::Edge(d, f, _)) => {
                    let port = edge::port_name(d, f);
                    let far = FarEnd::Port {
                        port: PortId::new(&port),
                        tags: near,
                        peer: fid(device, &format!("{port}/out")),
                    };
                    edge_legs.push(EdgeLeg {
                        port,
                        device: d,
                        tags: near,
                        fabric: p,
                        circuit: uuid.clone(),
                        spans: plan.row.spans.clone(),
                    });
                    far
                }
                _ => {
                    used_sink = true;
                    FarEnd::Sink(fid(device, &sink_f))
                }
            };
            legs.entry(p.uuid.as_str()).or_default().push(CircuitLeg {
                circuit: uuid.clone(),
                near,
                far,
                spans: plan.row.spans.clone(),
                port_based,
            });
        }
        if let Some(why) = &plan.down_reason
            && plan.reason.is_none()
        {
            plan.row.down_reason = Some(why.clone());
            if used_down {
                circuit_down_sinks.push((down_f, why.clone(), plan.row.spans[0].clone()));
            }
            for (d, f) in edge_ends(plan) {
                let port = edge::port_name(d, f);
                out.edge_ports.insert(
                    port.clone(),
                    EdgePort {
                        device: d.uuid.clone(),
                        interface: f.name.clone(),
                        mac: f.mac,
                        span: d.span.clone(),
                    },
                );
                let reason = if is_port_down(&port) {
                    down_reason(&port)
                } else {
                    why.clone()
                };
                out.functions.push(edge::drop_sink(
                    device,
                    profile,
                    &format!("{port}/in"),
                    &reason,
                    &plan.row.spans[0],
                    sc_spans,
                ));
            }
        }
        for &(p, ref s) in &plan.others {
            let (near, port_based) = match s {
                Spec::Tags(t) => (*t, false),
                Spec::PortBased => (Tags::one(VlanTag::dot1q(1)), true),
                Spec::Bad(_) => continue,
            };
            if states[p.uuid.as_str()].is_err() {
                continue;
            }
            used_sink = true;
            legs.entry(p.uuid.as_str()).or_default().push(CircuitLeg {
                circuit: uuid.clone(),
                near,
                far: FarEnd::Sink(fid(device, &sink_f)),
                spans: plan.row.spans.clone(),
                port_based,
            });
        }
        if let Some(r) = &plan.reason {
            plan.row.verdict = Verdict::Unknown(r.clone());
            if used_sink {
                sinks.push((sink_f, r.clone(), plan.row.spans.clone()));
            }
            for (d, f) in edge_ends(plan) {
                let port = edge::port_name(d, f);
                out.edge_ports.insert(
                    port.clone(),
                    EdgePort {
                        device: d.uuid.clone(),
                        interface: f.name.clone(),
                        mac: f.mac,
                        span: d.span.clone(),
                    },
                );
                if !group_ports.contains(&port) {
                    edge_unknown
                        .entry(port)
                        .or_insert_with(|| (r.clone(), plan.row.spans[0].clone()));
                }
            }
        }
    }

    // The functions of each port.
    for p in &account.ports {
        let port = format!("port/{}", p.uuid);
        let gate = format!("{port}/in");
        let circuit = format!("{port}/circuit");
        let port_legs = legs.remove(p.uuid.as_str()).unwrap_or_default();
        let reason = states[p.uuid.as_str()].as_ref().err().cloned();
        if is_port_down(&port) {
            out.functions.push(edge::drop_sink(
                device,
                profile,
                &gate,
                &down_reason(&port),
                &p.span,
                sc_spans,
            ));
            out.ports.insert(
                p.uuid.clone(),
                PortPlan {
                    name: p.name.clone(),
                    reason,
                    legs: port_legs,
                    span: p.span.clone(),
                },
            );
            continue;
        }
        if !account.connections_read && reason.is_none() && port_legs.is_empty() {
            let why = "Fabric connections not collected".to_string();
            out.functions.push(Arc::new(rsim_functions::HostPort {
                meta: Meta::new(fid(device, &gate), device, profile).with_span(p.span.clone()),
                port: PortId::new(&port),
                state: rsim_functions::PortState::NotCollected(why.clone()),
                addresses: Vec::new(),
                next: None,
                table: Default::default(),
            }));
            out.ports.insert(
                p.uuid.clone(),
                PortPlan {
                    name: p.name.clone(),
                    reason: Some(why),
                    legs: port_legs,
                    span: p.span.clone(),
                },
            );
            continue;
        }
        let mut rules: Vec<Rule<RuleAction>> = port_legs
            .iter()
            .map(|l| {
                let predicate = if l.port_based {
                    RulePredicate::exact(Match::any())
                } else {
                    l.near.predicate()
                };
                let mut r = Rule::new(l.circuit.clone(), predicate, RuleAction::Permit);
                r.spans = l.spans.clone();
                r
            })
            .collect();
        let last = reason.clone().unwrap_or_else(|| {
            if !account.connections_read {
                return "Fabric connections not collected".into();
            }
            format!(
                "no circuit for the frame tags on the Fabric port {}",
                p.name
            )
        });
        rules.push(Rule::unhandled(last, p.span.clone()));
        let next = if reason.is_some() { &gate } else { &circuit };
        out.functions.push(Arc::new(AclMatch {
            meta: Meta::new(fid(device, &gate), device, profile).with_span(p.span.clone()),
            acl: ObjectId::new(format!("{device}:{port}")),
            rules,
            default: RuleAction::Deny,
            next: fid(device, next),
            skips_local: false,
        }));
        if reason.is_none() {
            out.functions.push(Arc::new(Circuit {
                meta: Meta::new(fid(device, &circuit), device, profile).with_span(p.span.clone()),
                port: PortId::new(&port),
                legs: port_legs.clone(),
            }));
        }
        out.ports.insert(
            p.uuid.clone(),
            PortPlan {
                name: p.name.clone(),
                reason,
                legs: port_legs,
                span: p.span.clone(),
            },
        );
    }
    // The Network Edge interface of each circuit: the push of the tag of
    // the Fabric end and the circuit at the entry, and the pop of the tag
    // at the exit.
    for l in &edge_legs {
        let Some(f) = l
            .device
            .interfaces
            .iter()
            .find(|i| edge::port_name(l.device, i) == l.port)
        else {
            continue;
        };
        let e = EdgePort {
            device: l.device.uuid.clone(),
            interface: f.name.clone(),
            mac: f.mac,
            span: l.device.span.clone(),
        };
        let span = l.spans[0].clone();
        let entry = format!("{}/in", l.port);
        let circuit = format!("{}/circuit", l.port);
        let exit = format!("{}/out", l.port);
        if is_port_down(&l.port) {
            let reason = down_reason(&l.port);
            out.functions.push(edge::drop_sink(
                device, profile, &entry, &reason, &span, sc_spans,
            ));
            out.functions.push(edge::drop_sink(
                device, profile, &exit, &reason, &span, sc_spans,
            ));
            out.edge_ports.insert(l.port.clone(), e);
            continue;
        }
        out.functions.push(Arc::new(TagStack {
            meta: Meta::new(fid(device, &entry), device, profile).with_span(span.clone()),
            port: PortId::new(&l.port),
            op: TagOp::Push(l.tags.outer),
            next: fid(device, &circuit),
        }));
        let q = l.fabric;
        let far_port = format!("port/{}", q.uuid);
        let far = if is_port_down(&far_port) {
            down_sinks
                .entry(far_port.clone())
                .or_insert_with(|| q.span.clone());
            FarEnd::Sink(fid(device, &format!("{far_port}/down")))
        } else {
            let peer = match peers.get(&far_port) {
                Some(f) => f.clone(),
                None => {
                    unbound.insert(q.uuid.as_str(), q);
                    fid(device, &format!("port/{}/unbound", q.uuid))
                }
            };
            FarEnd::Port {
                port: PortId::new(far_port),
                tags: l.tags,
                peer,
            }
        };
        out.functions.push(Arc::new(Circuit {
            meta: Meta::new(fid(device, &circuit), device, profile).with_span(span.clone()),
            port: PortId::new(&l.port),
            legs: vec![CircuitLeg {
                circuit: l.circuit.clone(),
                near: l.tags,
                far,
                spans: l.spans.clone(),
                port_based: false,
            }],
        }));
        let next = edge::peer_of(
            device,
            profile,
            &l.port,
            &e,
            &l.device.name,
            peers,
            &mut out.functions,
        );
        out.functions.push(Arc::new(TagStack {
            meta: Meta::new(fid(device, &exit), device, profile).with_span(span),
            port: PortId::new(&l.port),
            op: TagOp::Untag(l.tags.outer),
            next,
        }));
        out.edge_ports.insert(l.port.clone(), e);
    }
    for (port, (r, span)) in &edge_unknown {
        if is_port_down(port) {
            out.functions.push(edge::drop_sink(
                device,
                profile,
                &format!("{port}/in"),
                &down_reason(port),
                span,
                sc_spans,
            ));
        } else {
            out.functions.push(sink(
                device,
                profile,
                &format!("{port}/in"),
                r,
                std::slice::from_ref(span),
            ));
        }
    }
    let circuit_ports: BTreeSet<String> = out.edge_ports.keys().cloned().collect();
    let groups = edge::groups(account, profile, peers, &circuit_ports, scenario);
    out.functions.extend(groups.functions);
    out.notes.extend(groups.notes);
    for (port, e) in groups.ports {
        out.edge_ports.entry(port).or_insert(e);
    }
    let (bound, refused, notes) = edge::bindings(account);
    out.notes.extend(notes);
    out.functions.extend(edge::unbound_devices(
        account, profile, &bound, &refused, scenario,
    ));
    out.bound = bound;
    for (f, r, spans) in &sinks {
        out.functions.push(sink(device, profile, f, r, spans));
    }
    for (f, r, span) in &circuit_down_sinks {
        out.functions
            .push(edge::drop_sink(device, profile, f, r, span, sc_spans));
    }
    for (port, span) in &down_sinks {
        out.functions.push(edge::drop_sink(
            device,
            profile,
            &format!("{port}/down"),
            &down_reason(port),
            span,
            sc_spans,
        ));
    }
    for (uuid, p) in unbound {
        out.functions.push(sink(
            device,
            profile,
            &format!("port/{uuid}/unbound"),
            &format!("the Fabric port {} has no binding", p.name),
            std::slice::from_ref(&p.span),
        ));
    }
    out.circuits = plans.into_iter().map(|p| p.row).collect();
    out
}

/// The access point type of an end: `COLO`, `SP` or `VD`.
fn access_point_type(e: &End) -> Option<&'static str> {
    match e.kind {
        EndKind::Port(_) => Some("COLO"),
        EndKind::ServiceProfile(_) => Some("SP"),
        EndKind::Device { .. } => Some("VD"),
        EndKind::Other(_) | EndKind::Missing => None,
    }
}

/// Whether the `providerStatus` of a circuit is a status of a circuit that
/// forwards: `CONNECTION_PROVISIONED`, or `PROVIDER_AVAILABLE` between the
/// access point types of `PROVIDER_AVAILABLE_ENDS` in either order.
fn provider_ready(c: &Connection) -> bool {
    use super::profile::{CONNECTION_PROVISIONED, PROVIDER_AVAILABLE, PROVIDER_AVAILABLE_ENDS};
    match c.provider_status.as_deref() {
        Some(CONNECTION_PROVISIONED) => true,
        Some(PROVIDER_AVAILABLE) => {
            let (Some(a), Some(z)) = (access_point_type(&c.a), access_point_type(&c.z)) else {
                return false;
            };
            PROVIDER_AVAILABLE_ENDS
                .iter()
                .any(|&(x, y)| (a, z) == (x, y) || (a, z) == (y, x))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::read_tpid;

    #[test]
    fn a_tpid_reads_as_hex_with_its_prefix_and_as_a_decimal_number() {
        for (text, tpid) in [
            ("0x8100", Some(0x8100)),
            ("0x88a8", Some(0x88a8)),
            ("0X88A8", Some(0x88a8)),
            ("33024", Some(0x8100)),
            ("34984", Some(0x88a8)),
            (" 37120 ", Some(0x9100)),
            ("8100", None),
            ("88a8", None),
            ("0x", None),
            ("0x1ffff", None),
            ("", None),
        ] {
            assert_eq!(read_tpid(text), tpid, "{text}");
        }
    }
}
