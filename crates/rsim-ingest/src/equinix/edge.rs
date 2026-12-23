//! The Network Edge part of an account: the bindings of the Network Edge
//! devices, the account port of each Network Edge interface that a circuit
//! or a device link group uses, the device link groups and the twin device
//! of each Network Edge device that no binding names.
//!
//! An account port is `ne-<device uuid>/<interface id>`, or
//! `ne-<device uuid>/<interface name>` for an interface with no id.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsim_core::{
    BridgeDomainId, FunctionId, Mac, MacCond, Match, MatchFields, NetFunction, ObjectId, PortCond,
    PortId, RulePredicate, SourceSpan,
};
use rsim_functions::{
    AclMatch, Flood, MacEntry, MacLookup, Meta, PortEgress, PortIngress, PortPeer, Rule,
    RuleAction, VendorProfile,
};

use super::lower::Scenario;
use super::profile::{DEVICE_STATUS, INTERFACE_OPERATION_STATUS, INTERFACE_STATUS, MEMBER_STATUS};
use super::reader::{Account, EdgeDevice, EdgeInterface, LinkGroup};

/// The status of a device link group that carries traffic, from the HST
/// comment in `reasoner/_constants.py`.
pub const GROUP_STATUS: &str = "PROVISIONED";

/// An account port of a Network Edge interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgePort {
    /// The uuid of the Network Edge device.
    pub device: String,
    /// The name of the interface.
    pub interface: String,
    pub mac: Option<Mac>,
    pub span: SourceSpan,
}

/// The account port of an interface of a Network Edge device.
pub fn port_name(d: &EdgeDevice, i: &EdgeInterface) -> String {
    format!("ne-{}/{}", d.uuid, i.id.as_deref().unwrap_or(&i.name))
}

/// The reason why an interface of a Network Edge device does not forward: 2
/// items of the device that differ, a status of the device or of the
/// interface other than [`DEVICE_STATUS`] and [`INTERFACE_STATUS`], 2
/// operational status keys of the interface that differ, or an operational
/// status other than [`INTERFACE_OPERATION_STATUS`], case ignored.
pub fn not_up(d: &EdgeDevice, i: &EdgeInterface) -> Option<String> {
    if let Some(r) = &d.conflict {
        return Some(r.clone());
    }
    match d.status.as_deref() {
        Some(DEVICE_STATUS) => {}
        Some(s) => {
            return Some(format!(
                "the status {s} of the Network Edge device {} is not handled",
                d.name
            ));
        }
        None => return Some(format!("the Network Edge device {} has no status", d.name)),
    }
    match i.status.as_deref() {
        Some(INTERFACE_STATUS) => {}
        Some(s) => {
            return Some(format!(
                "the status {s} of the Network Edge interface {} {} is not handled",
                d.name, i.name
            ));
        }
        None => {
            return Some(format!(
                "the Network Edge interface {} {} has no status",
                d.name, i.name
            ));
        }
    }
    if !i.inline_conflict.is_empty() {
        return Some(format!(
            "the Network Edge interface {} {} has conflicting operational states",
            d.name, i.name
        ));
    }
    if let Some(rows) = &i.fallback_conflict {
        return Some(format!(
            "the Network Edge interface {} {} has conflicting operational states ({rows})",
            d.name, i.name
        ));
    }
    if let Some((a, b)) = &i.operation_conflict {
        return Some(format!(
            "the operationalStatus {a} and the operationStatus {b} of the Network Edge interface {} {} differ",
            d.name, i.name
        ));
    }
    match i.operation_status.as_deref() {
        Some(s)
            if s.eq_ignore_ascii_case(INTERFACE_OPERATION_STATUS)
                || s.eq_ignore_ascii_case(super::profile::OPERATIONAL_DOWN) =>
        {
            None
        }
        Some(s) => Some(format!(
            "the operational status {s} of the Network Edge interface {} {} is not handled",
            d.name, i.name
        )),
        None => Some(format!(
            "the Network Edge interface {} {} has no operational status",
            d.name, i.name
        )),
    }
}

/// The twin device of a Network Edge device that no binding names.
pub fn twin_device(account: &str, d: &EdgeDevice) -> String {
    format!("{account}-ne-{}", d.uuid)
}

/// The device of the store that each bound Network Edge device names, by
/// the uuid of the Network Edge device, and the notes. A binding matches
/// the uuid first, then the name or the host name, with case ignored. A
/// Network Edge device with bindings to 2 devices, a Network Edge device of
/// a binding that names more than one, and 2 Network Edge devices bound to
/// one device, are not bound.
pub fn bound(account: &Account) -> (BTreeMap<String, String>, Vec<String>) {
    let (out, _, notes) = bindings(account);
    (out, notes)
}

/// The bound Network Edge devices as [`bound`] gives them, the reason of
/// each Network Edge device whose bindings are refused, by its uuid, and the
/// notes.
pub fn bindings(
    account: &Account,
) -> (
    BTreeMap<String, String>,
    BTreeMap<String, String>,
    Vec<String>,
) {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut refused: BTreeMap<String, String> = BTreeMap::new();
    let mut notes = Vec::new();
    for b in &account.edge_bindings {
        let key = b.edge_device.as_str();
        let mut found: Vec<&EdgeDevice> = account
            .edge_devices
            .iter()
            .filter(|d| d.uuid.eq_ignore_ascii_case(key))
            .collect();
        if found.is_empty() {
            found = account
                .edge_devices
                .iter()
                .filter(|d| {
                    d.name.eq_ignore_ascii_case(key)
                        || d.host_name
                            .as_deref()
                            .is_some_and(|h| h.eq_ignore_ascii_case(key))
                })
                .collect();
        }
        match found.as_slice() {
            [] => {
                if !account.edge_devices.is_empty() {
                    notes.push(format!(
                        "the binding of {key} names no Network Edge device of the account"
                    ));
                }
            }
            [d] => match out.get(&d.uuid) {
                Some(other) if *other != b.device => {
                    let r = format!(
                        "the Network Edge device {} has 2 bindings, to {other} and to {}",
                        d.name, b.device
                    );
                    notes.push(r.clone());
                    refused.entry(d.uuid.clone()).or_insert(r);
                }
                _ => {
                    out.insert(d.uuid.clone(), b.device.clone());
                }
            },
            many => {
                let r = format!(
                    "the binding of {key} names {} Network Edge devices",
                    many.len()
                );
                notes.push(r.clone());
                for d in many {
                    refused.entry(d.uuid.clone()).or_insert_with(|| r.clone());
                }
            }
        }
    }
    out.retain(|uuid, _| !refused.contains_key(uuid));
    let mut by_device: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (uuid, device) in &out {
        by_device.entry(device).or_default().push(uuid);
    }
    for (device, list) in by_device {
        if list.len() > 1 {
            let names: Vec<&str> = list
                .iter()
                .filter_map(|u| account.edge_devices.iter().find(|d| d.uuid == *u))
                .map(|d| d.name.as_str())
                .collect();
            let r = format!(
                "the Network Edge devices {} are bound to one device {device}",
                names.join(", ")
            );
            notes.push(r.clone());
            for u in list {
                refused.entry(u.to_string()).or_insert_with(|| r.clone());
            }
        }
    }
    out.retain(|uuid, _| !refused.contains_key(uuid));
    (out, refused, notes)
}

/// The account ports of the members of the device link groups that the
/// account has.
pub fn group_ports(account: &Account) -> BTreeSet<String> {
    let by_uuid: BTreeMap<&str, &EdgeDevice> = account
        .edge_devices
        .iter()
        .map(|d| (d.uuid.as_str(), d))
        .collect();
    account
        .link_groups
        .iter()
        .flat_map(|g| members(g, &by_uuid))
        .filter(|m| m.local.is_some())
        .map(|m| m.port)
        .collect()
}

/// The id of a function of a device.
fn fid(device: &str, f: &str) -> FunctionId {
    FunctionId::new(format!("{device}/{f}"))
}

/// A sink: an `AclMatch` whose one unhandled rule gives `Unknown` with the
/// reason and the span.
pub fn sink(
    device: &str,
    profile: &VendorProfile,
    f: &str,
    reason: &str,
    span: &SourceSpan,
) -> Arc<dyn NetFunction> {
    let id = fid(device, f);
    Arc::new(AclMatch {
        meta: Meta::new(id.clone(), device, profile).with_span(span.clone()),
        acl: ObjectId::new(format!("{device}:{f}")),
        rules: vec![Rule::unhandled(reason, span.clone())],
        default: RuleAction::Deny,
        next: id,
        skips_local: false,
    })
}

/// A drop sink: an `AclMatch` whose one deny rule drops each frame with the
/// reason and the spans.
pub fn drop_sink(
    device: &str,
    profile: &VendorProfile,
    f: &str,
    reason: &str,
    span: &SourceSpan,
    extra: &[SourceSpan],
) -> Arc<dyn NetFunction> {
    let id = fid(device, f);
    let mut spans = vec![span.clone()];
    spans.extend(extra.iter().cloned());
    let mut meta = Meta::new(id.clone(), device, profile);
    meta.provenance = spans.clone();
    let mut rule = Rule::new(reason, RulePredicate::exact(Match::any()), RuleAction::Deny);
    rule.spans = spans;
    Arc::new(AclMatch {
        meta,
        acl: ObjectId::new(format!("{device}:{f}")),
        rules: vec![rule],
        default: RuleAction::Deny,
        next: id,
        skips_local: false,
    })
}

/// The function after the account port `port` of a Network Edge interface:
/// the ingress function of its link peer, else a sink with the reason. The
/// sink goes into `functions`.
pub fn peer_of(
    device: &str,
    profile: &VendorProfile,
    port: &str,
    e: &EdgePort,
    edge_name: &str,
    peers: &BTreeMap<String, FunctionId>,
    functions: &mut Vec<Arc<dyn NetFunction>>,
) -> FunctionId {
    if let Some(p) = peers.get(port) {
        return p.clone();
    }
    let f = format!("{port}/unbound");
    functions.push(sink(
        device,
        profile,
        &f,
        &format!(
            "the Network Edge interface {edge_name} {} has no link",
            e.interface
        ),
        &e.span,
    ));
    fid(device, &f)
}

/// The predicate of a tagged frame as an upper bound with an empty definite
/// match: a rule with it gives `Unknown` for a tagged frame.
fn tagged_bound() -> RulePredicate {
    RulePredicate::bounded(
        MatchFields {
            vlan: PortCond::In(Vec::new()),
            ..MatchFields::any()
        },
        MatchFields {
            vlan: PortCond::In(vec![(0, 4095)]),
            ..MatchFields::any()
        },
    )
}

/// The functions of the device link groups and the notes.
pub struct Groups {
    pub functions: Vec<Arc<dyn NetFunction>>,
    /// The account ports of the members of the account.
    pub ports: BTreeMap<String, EdgePort>,
    pub notes: Vec<String>,
}

/// One member of a group: its account port, and its interface when the
/// account has it.
struct Member<'a> {
    port: String,
    local: Option<(&'a EdgeDevice, &'a EdgeInterface)>,
    /// The text of the member.
    text: String,
}

/// The members of a group.
fn members<'a>(g: &'a LinkGroup, by_uuid: &BTreeMap<&str, &'a EdgeDevice>) -> Vec<Member<'a>> {
    g.members
        .iter()
        .map(|m| {
            let d: Option<&'a EdgeDevice> = by_uuid.get(m.device.as_str()).copied();
            let local = d.and_then(|d| {
                d.interface(None, Some(m.interface_id.as_str()))
                    .map(|i| (d, i))
            });
            match local {
                Some((d, i)) => Member {
                    port: port_name(d, i),
                    local,
                    text: format!("{} {}", d.name, i.name),
                },
                None => Member {
                    port: format!("ne-{}/{}", m.device, m.interface_id),
                    local: None,
                    text: format!("{} interface {}", m.device, m.interface_id),
                },
            }
        })
        .collect()
}

/// Lowers the device link groups of an account. `circuit_ports` holds the
/// account ports that a circuit uses. A group whose state is not handled,
/// or with a member port that a circuit or another group uses, gives
/// `Unknown` for the frames of its members.
pub fn groups(
    account: &Account,
    profile: &VendorProfile,
    peers: &BTreeMap<String, FunctionId>,
    circuit_ports: &BTreeSet<String>,
    scenario: Option<Scenario<'_>>,
) -> Groups {
    let device = account.device.as_str();
    let sc_spans = scenario.map_or(&[][..], |s| s.spans);
    let acct_off = scenario.is_some_and(|s| s.off.contains(device));
    let is_port_down = |port: &str| {
        acct_off
            || scenario.is_some_and(|s| {
                s.down
                    .get(device)
                    .is_some_and(|set| crate::scenario::is_down(set, port))
            })
    };
    let down_reason = |port: &str| {
        if acct_off {
            format!("device {device} is down")
        } else {
            format!("port {port} is down")
        }
    };
    let mut out = Groups {
        functions: Vec::new(),
        ports: BTreeMap::new(),
        notes: Vec::new(),
    };
    let by_uuid: BTreeMap<&str, &EdgeDevice> = account
        .edge_devices
        .iter()
        .map(|d| (d.uuid.as_str(), d))
        .collect();
    // The one sink of each account port that does not forward, by its
    // function id.
    let mut port_sinks: BTreeMap<String, Arc<dyn NetFunction>> = BTreeMap::new();
    // The groups of each account port.
    let mut uses: BTreeMap<String, usize> = BTreeMap::new();
    for g in &account.link_groups {
        for m in members(g, &by_uuid) {
            if m.local.is_some() {
                *uses.entry(m.port).or_default() += 1;
            }
        }
    }
    for g in &account.link_groups {
        let name = g.name.clone().unwrap_or_else(|| g.uuid.clone());
        let members = members(g, &by_uuid);
        let shared = members
            .iter()
            .find(|m| m.local.is_some() && (uses[&m.port] > 1 || circuit_ports.contains(&m.port)));
        let reason = match (g.status.as_deref(), shared) {
            _ if g.conflict.is_some() => g.conflict.clone(),
            (_, Some(m)) => {
                let r = format!(
                    "the Network Edge interface {} is in more than one circuit or device link group",
                    m.text
                );
                out.notes.push(format!("{}: {r}", g.uuid));
                Some(r)
            }
            (Some(GROUP_STATUS), None) => None,
            (Some(s), None) => Some(format!(
                "the state {s} of the device link group {name} is not handled"
            )),
            (None, None) => Some(format!("the device link group {name} has no state")),
        };
        for m in &members {
            if let Some((d, i)) = m.local {
                out.ports.insert(
                    m.port.clone(),
                    EdgePort {
                        device: d.uuid.clone(),
                        interface: i.name.clone(),
                        mac: i.mac,
                        span: g.span.clone(),
                    },
                );
            }
        }
        if let Some(r) = reason {
            for m in members.iter().filter(|m| m.local.is_some()) {
                let f = format!("{}/in", m.port);
                if is_port_down(&m.port) {
                    port_sinks.entry(f.clone()).or_insert_with(|| {
                        drop_sink(
                            device,
                            profile,
                            &f,
                            &down_reason(&m.port),
                            &g.span,
                            sc_spans,
                        )
                    });
                } else {
                    port_sinks
                        .entry(f.clone())
                        .or_insert_with(|| sink(device, profile, &f, &r, &g.span));
                }
            }
            continue;
        }
        let bd = BridgeDomainId::new(format!("{device}/link-group/{}", g.uuid));
        let mac_f = fid(device, &format!("link-group/{}/mac", g.uuid));
        let unknown_f = fid(device, &format!("link-group/{}/unknown", g.uuid));
        let flood_f = fid(device, &format!("link-group/{}/flood", g.uuid));
        let mut egress: BTreeMap<PortId, FunctionId> = BTreeMap::new();
        let mut flood_ports: Vec<(PortId, FunctionId)> = Vec::new();
        let mut table: BTreeMap<Mac, MacEntry> = BTreeMap::new();
        let mut repeated: BTreeSet<Mac> = BTreeSet::new();
        for m in &members {
            let port = PortId::new(&m.port);
            if let Some((d, i)) = m.local {
                let gate = format!("{}/in", m.port);
                let op_down = d.conflict.is_none()
                    && i.fallback_conflict.is_none()
                    && i.operation_conflict.is_none()
                    && i.operation_status
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(super::profile::OPERATIONAL_DOWN));
                let down = is_port_down(&m.port) || op_down;
                let not_up = if down {
                    None
                } else {
                    member_not_up(g, m, d, i)
                };
                if down || not_up.is_some() {
                    let f = format!("link-group/{}/member/{}", g.uuid, m.port);
                    match &not_up {
                        Some(r) => {
                            port_sinks
                                .entry(gate.clone())
                                .or_insert_with(|| sink(device, profile, &gate, r, &g.span));
                            out.functions.push(sink(device, profile, &f, r, &g.span));
                            flood_ports.push((port.clone(), fid(device, &f)));
                        }
                        None => {
                            let r = if op_down && !is_port_down(&m.port) {
                                format!(
                                    "operational status DOWN of the Network Edge interface {} {}",
                                    d.name, i.name
                                )
                            } else {
                                down_reason(&m.port)
                            };
                            port_sinks.entry(gate.clone()).or_insert_with(|| {
                                drop_sink(device, profile, &gate, &r, &g.span, sc_spans)
                            });
                            out.functions
                                .push(drop_sink(device, profile, &f, &r, &g.span, sc_spans));
                        }
                    }
                    egress.insert(port.clone(), fid(device, &f));
                    if let Some(mac) = i.mac {
                        let entry = MacEntry {
                            port: port.clone(),
                            spans: vec![d.span.clone()],
                        };
                        if table.insert(mac, entry).is_some() {
                            repeated.insert(mac);
                        }
                    }
                    continue;
                }
            }
            let out_f = match m.local {
                Some((d, i)) => {
                    let e = &out.ports[&m.port];
                    let gate = format!("{}/in", m.port);
                    let ingress = format!("{}/ingress", m.port);
                    let out_name = format!("{}/out", m.port);
                    out.functions.push(Arc::new(AclMatch {
                        meta: Meta::new(fid(device, &gate), device, profile)
                            .with_span(g.span.clone()),
                        acl: ObjectId::new(format!("{device}:{}", m.port)),
                        rules: vec![
                            Rule::new("tagged frames", tagged_bound(), RuleAction::Deny)
                                .with_span(g.span.clone()),
                            Rule::new(
                                "untagged frames",
                                RulePredicate::exact(Match::any()),
                                RuleAction::Permit,
                            )
                            .with_span(g.span.clone()),
                        ],
                        default: RuleAction::Deny,
                        next: fid(device, &ingress),
                        skips_local: false,
                    }));
                    out.functions.push(Arc::new(PortIngress {
                        tags: rsim_functions::TagRules::not_known(
                            super::profile::EDGE_PORT_TPIDS,
                            None,
                        ),
                        meta: Meta::new(fid(device, &ingress), device, profile)
                            .with_span(g.span.clone()),
                        port: port.clone(),
                        native: Some(bd.clone()),
                        tagged: BTreeMap::new(),
                        next: mac_f.clone(),
                    }));
                    let target = peer_of(
                        device,
                        profile,
                        &m.port,
                        e,
                        &d.name,
                        peers,
                        &mut out.functions,
                    );
                    out.functions.push(Arc::new(PortEgress {
                        transparent: false,
                        stacked: Default::default(),
                        mtu: None,
                        meta: Meta::new(fid(device, &out_name), device, profile)
                            .with_span(g.span.clone()),
                        port: port.clone(),
                        native: Some(bd.clone()),
                        tagged: BTreeMap::new(),
                        peers: vec![PortPeer { target, link: None }],
                        hosts: BTreeMap::new(),
                    }));
                    if let Some(mac) = i.mac {
                        let entry = MacEntry {
                            port: port.clone(),
                            spans: vec![d.span.clone()],
                        };
                        if table.insert(mac, entry).is_some() {
                            repeated.insert(mac);
                        }
                    }
                    fid(device, &out_name)
                }
                None => {
                    let f = format!("link-group/{}/outside/{}", g.uuid, m.port);
                    out.functions.push(sink(
                        device,
                        profile,
                        &f,
                        &format!(
                            "the member {} of the device link group {name} is outside the account",
                            m.text
                        ),
                        &g.span,
                    ));
                    fid(device, &f)
                }
            };
            egress.insert(port.clone(), out_f.clone());
            flood_ports.push((port, out_f));
        }
        // Larger groups have a static mapping only for unicast member addresses.
        if members.len() > 2 {
            table.retain(|mac, _| mac.0[0] & 1 == 0);
        }
        for mac in &repeated {
            table.remove(mac);
            out.notes.push(format!(
                "{}: the MAC {mac:?} is on more than one member of the device link group {name}",
                g.uuid
            ));
        }
        out.functions.push(Arc::new(MacLookup {
            stacked: Default::default(),
            meta: Meta::new(mac_f.clone(), device, profile).with_span(g.span.clone()),
            tables: BTreeMap::from([(bd.clone(), table)]).into(),
            egress,
            flood: unknown_f.clone(),
            hairpin: BTreeSet::new(),
            blocked: BTreeMap::new(),
        }));
        let rules = if members.len() == 2 {
            vec![
                Rule::new(
                    "each frame to the other member",
                    RulePredicate::exact(Match::any()),
                    RuleAction::Permit,
                )
                .with_span(g.span.clone()),
            ]
        } else {
            let mut rules = Vec::new();
            if members.len() > 2 {
                rules.push(
                    Rule::new(
                        "broadcast flood",
                        RulePredicate::exact(MatchFields {
                            dst_mac: MacCond::In(BTreeSet::from([rsim_functions::BROADCAST])),
                            ..MatchFields::any()
                        }),
                        RuleAction::Permit,
                    )
                    .with_span(g.span.clone()),
                );
            }
            rules.push(Rule::unhandled(
                format!("the device link group {name} has {} members", members.len()),
                g.span.clone(),
            ));
            rules
        };
        out.functions.push(Arc::new(AclMatch {
            meta: Meta::new(unknown_f.clone(), device, profile).with_span(g.span.clone()),
            acl: ObjectId::new(format!("{device}:link-group/{}", g.uuid)),
            rules,
            default: RuleAction::Deny,
            next: flood_f.clone(),
            skips_local: false,
        }));
        out.functions.push(Arc::new(Flood {
            stacked: Default::default(),
            meta: Meta::new(flood_f, device, profile).with_span(g.span.clone()),
            ports: BTreeMap::from([(bd, flood_ports)]),
        }));
    }
    out.functions.extend(port_sinks.into_values());
    out
}

/// The reason why a member of the account of a device link group does not
/// forward: a member status other than [`MEMBER_STATUS`], or the reason of
/// [`not_up`].
fn member_not_up(
    g: &LinkGroup,
    m: &Member<'_>,
    d: &EdgeDevice,
    i: &EdgeInterface,
) -> Option<String> {
    let status = g
        .members
        .iter()
        .find(|x| x.device == d.uuid && i.id.as_deref() == Some(x.interface_id.as_str()))
        .and_then(|x| x.status.as_deref());
    match status {
        Some(MEMBER_STATUS) => not_up(d, i),
        Some(s) => Some(format!(
            "the status {s} of the member {} of the device link group {} is not handled",
            m.text,
            g.name.as_deref().unwrap_or(&g.uuid)
        )),
        None => Some(format!(
            "the member {} of the device link group {} has no status",
            m.text,
            g.name.as_deref().unwrap_or(&g.uuid)
        )),
    }
}

/// The functions of the twin device of each Network Edge device that no
/// binding names: a sink for each interface, with the reason of `refused`
/// for a device whose bindings are refused.
pub fn unbound_devices(
    account: &Account,
    profile: &VendorProfile,
    bound: &BTreeMap<String, String>,
    refused: &BTreeMap<String, String>,
    scenario: Option<Scenario<'_>>,
) -> Vec<Arc<dyn NetFunction>> {
    let sc_spans = scenario.map_or(&[][..], |s| s.spans);
    let mut out = Vec::new();
    for d in account
        .edge_devices
        .iter()
        .filter(|d| !bound.contains_key(&d.uuid))
    {
        let twin = twin_device(&account.device, d);
        let twin_off =
            scenario.is_some_and(|s| s.off.contains(&twin) || s.off.contains(&account.device));
        let mut done: BTreeSet<&str> = BTreeSet::new();
        for i in &d.interfaces {
            if !done.insert(i.name.as_str()) {
                continue;
            }
            let iface_down = twin_off
                || scenario.is_some_and(|s| {
                    s.down
                        .get(&twin)
                        .is_some_and(|set| crate::scenario::is_down(set, &i.name))
                });
            if iface_down {
                let reason = if twin_off {
                    format!("device {twin} is down")
                } else {
                    format!("port {} is down", i.name)
                };
                out.push(drop_sink(
                    &twin,
                    profile,
                    &format!("{}/in", i.name),
                    &reason,
                    &d.span,
                    sc_spans,
                ));
            } else {
                let reason = refused.get(&d.uuid).cloned().unwrap_or_else(|| {
                    format!("the Network Edge device {} is not collected", d.name)
                });
                out.push(sink(
                    &twin,
                    profile,
                    &format!("{}/in", i.name),
                    &reason,
                    &d.span,
                ));
            }
        }
    }
    out
}
