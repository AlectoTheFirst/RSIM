//! The read of the Fabric ports, the connections, the Network Edge devices
//! and the device link groups of an account.

use std::collections::BTreeMap;

use rsim_core::{Mac, SourceSpan};

use crate::velocloud::json::{J, Parsed};

/// A Fabric port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub uuid: String,
    /// The name, else the uuid.
    pub name: String,
    pub state: Option<String>,
    /// `operation.operationalStatus`.
    pub operational: Option<String>,
    /// `encapsulation.type`.
    pub encapsulation: Option<String>,
    /// `encapsulation.tagProtocolId` as written.
    pub tpid: Option<String>,
    pub ibx: Option<String>,
    pub metro: Option<String>,
    pub bandwidth: Option<i64>,
    pub lag: Option<String>,
    pub lag_enabled: Option<bool>,
    /// The cross connect ids: sorted, unique, uppercase, and cut at the
    /// first `-`, as in HST.
    pub cross_connects: Vec<String>,
    /// The reason when the repeated items of the port differ.
    pub conflict: Option<String>,
    pub span: SourceSpan,
}

/// The kind of a circuit end.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EndKind {
    /// A `COLO` end on the Fabric port with this uuid.
    Port(String),
    /// An `SP` end with the name of its service profile, else its uuid.
    ServiceProfile(String),
    /// A `VD` end on an interface of a Network Edge device.
    Device {
        /// The uuid of the device.
        device: String,
        /// The uuid of the interface.
        interface: Option<String>,
        /// The id of the interface.
        interface_id: Option<String>,
    },
    /// Another type.
    Other(String),
    /// An end with no type, a `COLO` end with no port uuid, a `VD` end with
    /// no device uuid, or an `SP` end with no profile name or uuid.
    Missing,
}

/// Only an omitted customer tag lets a circuit carry any inner tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CustomerTag {
    Absent,
    Invalid,
    Value(i64),
}

/// One end of a connection.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct End {
    pub kind: EndKind,
    /// `linkProtocol.type`.
    pub protocol: Option<String>,
    pub tag: Option<i64>,
    pub s_tag: Option<i64>,
    pub c_tag: CustomerTag,
}

/// A connection item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connection {
    pub uuid: String,
    pub name: Option<String>,
    /// `type`.
    pub kind: Option<String>,
    pub state: Option<String>,
    /// `operation.operationalStatus`.
    pub operational: Option<String>,
    /// `operation.equinixStatus`.
    pub equinix_status: Option<String>,
    /// `operation.providerStatus`.
    pub provider_status: Option<String>,
    pub bandwidth: Option<i64>,
    pub a: End,
    pub z: End,
    pub span: SourceSpan,
}

/// A binding of a Fabric port to a port of a device of the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    /// The uuid or the name of the Fabric port.
    pub fabric_port: String,
    pub device: String,
    pub port: String,
    pub span: SourceSpan,
}

/// A binding of a Network Edge device to a device of the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeBinding {
    /// The uuid, the name or the host name of the Network Edge device.
    pub edge_device: String,
    pub device: String,
    pub span: SourceSpan,
}

/// An interface of a Network Edge device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeInterface {
    pub id: Option<String>,
    pub uuid: Option<String>,
    pub name: String,
    /// `type`, for example `DATA` or `SSH`.
    pub kind: Option<String>,
    pub mac: Option<Mac>,
    pub status: Option<String>,
    /// `operationalStatus`, else `operationStatus`, for example `UP` or
    /// `DOWN`. It is `None` when the 2 keys differ.
    pub operation_status: Option<String>,
    /// `operationalStatus` and `operationStatus` when they differ, case
    /// ignored.
    pub operation_conflict: Option<(String, String)>,
    /// Conflicting interface observations from the fallback read.
    pub fallback_conflict: Option<String>,
    /// All conflicting rows for this interface on its device.
    pub inline_conflict: Vec<SourceSpan>,
}

/// A Network Edge device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeDevice {
    pub uuid: String,
    /// The name, else the host name, else the uuid.
    pub name: String,
    pub host_name: Option<String>,
    pub vendor: Option<String>,
    /// `deviceTypeCode`.
    pub model: Option<String>,
    /// `deviceTypeCategory`.
    pub category: Option<String>,
    pub status: Option<String>,
    pub version: Option<String>,
    pub ibx: Option<String>,
    pub metro: Option<String>,
    /// `redundancyType`.
    pub redundancy: Option<String>,
    /// The interfaces with a name.
    pub interfaces: Vec<EdgeInterface>,
    /// The reason when the repeated items of the device differ.
    pub conflict: Option<String>,
    pub span: SourceSpan,
}

impl EdgeDevice {
    /// The interface identified by the UUID or ID when the claims agree.
    pub fn interface(&self, uuid: Option<&str>, id: Option<&str>) -> Option<&EdgeInterface> {
        self.resolve_interface(uuid, id).ok().flatten()
    }

    pub(super) fn resolve_interface(
        &self,
        uuid: Option<&str>,
        id: Option<&str>,
    ) -> Result<Option<&EdgeInterface>, String> {
        let by_uuid = uuid.and_then(|u| {
            self.interfaces
                .iter()
                .find(|i| i.uuid.as_deref() == Some(u))
        });
        let by_id = id.and_then(|n| self.interfaces.iter().find(|i| i.id.as_deref() == Some(n)));
        match (by_uuid, by_id) {
            (Some(a), Some(b)) if a != b => Err(format!(
                "the interface UUID and ID disagree on Network Edge device {} ({} and {})",
                self.name, a.name, b.name
            )),
            _ => Ok(by_uuid.or(by_id)),
        }
    }
}

/// A member of a device link group: the uuid of its device and the id of
/// its interface.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LinkMember {
    pub device: String,
    pub interface_id: String,
    pub status: Option<String>,
}

/// A device link group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkGroup {
    pub uuid: String,
    pub name: Option<String>,
    pub status: Option<String>,
    /// `redundancyType`.
    pub redundancy: Option<String>,
    /// The members, sorted, with one member for each device and interface
    /// id.
    pub members: Vec<LinkMember>,
    /// The smallest `metroLinks[].throughput` with the unit `Mbps`.
    pub bandwidth_mbps: Option<i64>,
    /// Why the membership is incomplete or conflicting.
    pub conflict: Option<String>,
    pub span: SourceSpan,
}

/// The ports, the connections, the Network Edge devices, the device link
/// groups and the bindings of an account.
#[derive(Clone, Debug, Default)]
pub struct Account {
    pub device: String,
    pub ports: Vec<Port>,
    /// The items of `connections`, then the items of `edge_connections`.
    pub connections: Vec<Connection>,
    /// A valid empty connection list is affirmative evidence.
    pub connections_read: bool,
    pub bindings: Vec<Binding>,
    pub edge_devices: Vec<EdgeDevice>,
    pub link_groups: Vec<LinkGroup>,
    pub edge_bindings: Vec<EdgeBinding>,
    pub notes: Vec<String>,
}

fn end(j: Option<J<'_>>) -> End {
    let ap = j.and_then(|s| s.obj("accessPoint"));
    let link = ap.and_then(|a| a.obj("linkProtocol"));
    let kind = match ap.and_then(|a| a.str("type")) {
        Some("COLO") => match ap.and_then(|a| a.obj("port")).and_then(|p| p.text("uuid")) {
            Some(u) => EndKind::Port(u),
            None => EndKind::Missing,
        },
        Some("SP") => match ap
            .and_then(|a| a.obj("profile"))
            .and_then(|p| p.text("name").or_else(|| p.text("uuid")))
        {
            Some(n) => EndKind::ServiceProfile(n),
            None => EndKind::Missing,
        },
        Some("VD") => {
            let interface = ap.and_then(|a| a.obj("interface"));
            match ap
                .and_then(|a| a.obj("virtualDevice"))
                .and_then(|d| d.text("uuid"))
            {
                Some(device) => EndKind::Device {
                    device,
                    interface: interface.and_then(|i| i.text("uuid")),
                    interface_id: interface.and_then(|i| i.text("id")),
                },
                None => EndKind::Missing,
            }
        }
        Some(t) => EndKind::Other(t.to_string()),
        None => EndKind::Missing,
    };
    End {
        kind,
        protocol: link.and_then(|l| l.text("type")),
        tag: link.and_then(|l| l.int("vlanTag")),
        s_tag: link.and_then(|l| l.int("vlanSTag")),
        c_tag: match link.and_then(|l| l.v.get("vlanCTag")) {
            None => CustomerTag::Absent,
            Some(v) => {
                crate::velocloud::json::int(v).map_or(CustomerTag::Invalid, CustomerTag::Value)
            }
        },
    }
}

/// The cross connect ids of a port.
fn cross_connects(p: J<'_>) -> Vec<String> {
    let mut ids: Vec<String> = p
        .list("physicalPorts")
        .into_iter()
        .filter_map(|x| x.obj("tether")?.text("crossConnectId"))
        .map(|id| {
            let id = id.trim().to_uppercase();
            id.split('-').next().unwrap_or_default().to_string()
        })
        .filter(|id| !id.is_empty())
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// The first item of each uuid, in the order of the items. An item whose
/// repeated items differ in a field other than the span (`same` false) gets
/// the conflict `the <n> items of the <what> <uuid> differ` and a note.
/// The first item with no conflict of its own takes the conflict of the
/// first later item with one.
fn unique<T>(
    list: Vec<T>,
    uuid: impl Fn(&T) -> &str,
    same: impl Fn(&T, &T) -> bool,
    conflict: impl Fn(&mut T) -> &mut Option<String>,
    what: &str,
    notes: &mut Vec<String>,
) -> Vec<T> {
    let mut out: Vec<T> = Vec::new();
    // The count of the items of each entry of `out`, and whether they differ.
    let mut items: Vec<(usize, bool)> = Vec::new();
    let mut at: BTreeMap<String, usize> = BTreeMap::new();
    for mut x in list {
        match at.get(uuid(&x)) {
            Some(&i) => {
                let differ = !same(&out[i], &x);
                items[i].0 += 1;
                items[i].1 |= differ;
                let first = conflict(&mut out[i]);
                if first.is_none() {
                    *first = conflict(&mut x).take();
                }
            }
            None => {
                at.insert(uuid(&x).to_string(), out.len());
                out.push(x);
                items.push((1, false));
            }
        }
    }
    for (x, (n, differ)) in out.iter_mut().zip(items) {
        if differ {
            let r = format!("the {n} items of the {what} {} differ", uuid(x));
            notes.push(r.clone());
            *conflict(x) = Some(r);
        }
    }
    out
}

/// Reads the Fabric ports, the connections and the bindings of the sections
/// of an account. An item with no `uuid` is left out with a note, and so is
/// a binding with no Fabric port, device or port. A port has one entry for
/// each uuid.
pub fn read(device: &str, p: &Parsed) -> Account {
    let mut a = Account {
        device: device.to_string(),
        ..Account::default()
    };
    for (n, x) in p
        .root("ports")
        .map(J::rows)
        .unwrap_or_default()
        .into_iter()
        .enumerate()
    {
        let Some(uuid) = x.text("uuid") else {
            a.notes.push(format!("ports: item {} has no uuid", n + 1));
            continue;
        };
        let enc = x.obj("encapsulation");
        let loc = x.obj("location");
        a.ports.push(Port {
            name: x.text("name").unwrap_or_else(|| uuid.clone()),
            state: x.text("state"),
            operational: x.obj("operation").and_then(|o| o.text("operationalStatus")),
            encapsulation: enc.and_then(|e| e.text("type")),
            tpid: enc.and_then(|e| e.text("tagProtocolId")),
            ibx: loc.and_then(|l| l.text("ibx")),
            metro: loc.and_then(|l| l.text("metroCode")),
            bandwidth: x.int("bandwidth").filter(|b| *b > 0),
            lag: x.obj("lag").and_then(|l| l.text("name")),
            lag_enabled: x.obj("lag").and_then(|l| l.bool("enabled")),
            cross_connects: cross_connects(x),
            conflict: None,
            span: x.span(),
            uuid,
        });
    }
    a.ports = unique(
        std::mem::take(&mut a.ports),
        |p| &p.uuid,
        |x, y| {
            Port {
                span: x.span.clone(),
                ..y.clone()
            } == *x
        },
        |p| &mut p.conflict,
        "Fabric port",
        &mut a.notes,
    );
    a.connections_read = p
        .root("connections")
        .is_some_and(|x| x.v.is_array() || x.v.get("data").is_some_and(|d| d.is_array()));
    if !a.connections_read && !a.ports.is_empty() {
        a.notes.push("Fabric connections not collected".into());
    }
    for section in ["connections", "edge_connections"] {
        for (n, x) in p
            .root(section)
            .map(J::rows)
            .unwrap_or_default()
            .into_iter()
            .enumerate()
        {
            let Some(uuid) = x.text("uuid") else {
                a.notes
                    .push(format!("{section}: item {} has no uuid", n + 1));
                continue;
            };
            let operation = x.obj("operation");
            a.connections.push(Connection {
                uuid,
                name: x.text("name"),
                kind: x.text("type"),
                state: x.text("state"),
                operational: operation.and_then(|o| o.text("operationalStatus")),
                equinix_status: operation.and_then(|o| o.text("equinixStatus")),
                provider_status: operation.and_then(|o| o.text("providerStatus")),
                bandwidth: x.int("bandwidth").filter(|b| *b > 0),
                a: end(x.obj("aSide")),
                z: end(x.obj("zSide")),
                span: x.span(),
            });
        }
    }
    a.edge_devices = edge_devices(p, &mut a.notes);
    a.link_groups = link_groups(p, &mut a.notes);
    for (n, x) in p
        .root("bindings")
        .map(J::rows)
        .unwrap_or_default()
        .into_iter()
        .enumerate()
    {
        if let Some(edge_device) = x.text("edge_device") {
            match x.text("device") {
                Some(device) => a.edge_bindings.push(EdgeBinding {
                    edge_device,
                    device,
                    span: x.span(),
                }),
                None => a
                    .notes
                    .push(format!("bindings: item {} is not complete", n + 1)),
            }
            continue;
        }
        match (x.text("fabric_port"), x.text("device"), x.text("port")) {
            (Some(fabric_port), Some(device), Some(port)) => a.bindings.push(Binding {
                fabric_port,
                device,
                port,
                span: x.span(),
            }),
            _ => a
                .notes
                .push(format!("bindings: item {} is not complete", n + 1)),
        }
    }
    a
}

/// The Network Edge devices of `edge_devices`, one for each uuid. An item
/// with no uuid and an interface with no name are left out with a note.
fn edge_devices(p: &Parsed, notes: &mut Vec<String>) -> Vec<EdgeDevice> {
    let mut out: Vec<EdgeDevice> = Vec::new();
    for (n, x) in p
        .root("edge_devices")
        .map(J::rows)
        .unwrap_or_default()
        .into_iter()
        .enumerate()
    {
        let Some(uuid) = x.text("uuid") else {
            notes.push(format!("edge_devices: item {} has no uuid", n + 1));
            continue;
        };
        let mut interfaces = Vec::new();
        let mut observations = Vec::new();
        for (k, i) in x.list("interfaces").into_iter().enumerate() {
            let Some(name) = i.text("name") else {
                notes.push(format!(
                    "edge_devices: interface {} of the Network Edge device {uuid} has no name",
                    k + 1
                ));
                continue;
            };
            let (operation_status, operation_conflict) =
                match (i.text("operationalStatus"), i.text("operationStatus")) {
                    (Some(a), Some(b)) if !a.eq_ignore_ascii_case(&b) => (None, Some((a, b))),
                    (a, b) => (a.or(b), None),
                };
            let fallback_conflict = i.get("_fallbackStatuses").map(|rows| {
                rows.elems()
                    .into_iter()
                    .flat_map(|row| [row.text("operationalStatus"), row.text("operationStatus")])
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(", ")
            });
            interfaces.push(EdgeInterface {
                name,
                id: i.text("id"),
                uuid: i.text("uuid"),
                kind: i.text("type"),
                mac: i.str("macAddress").and_then(|m| m.trim().parse().ok()),
                status: i.text("status"),
                operation_status,
                operation_conflict,
                fallback_conflict,
                inline_conflict: Vec::new(),
            });
            observations.push(i.span());
        }
        let mut conflicts = vec![Vec::new(); interfaces.len()];
        for (j, a) in interfaces.iter().enumerate() {
            let same = |b: &EdgeInterface| {
                a.id.is_some() && a.id == b.id || a.uuid.is_some() && a.uuid == b.uuid
            };
            let rows = interfaces.iter().enumerate().filter(|(_, b)| same(b));
            if rows.clone().any(|(_, b)| {
                let state =
                    |i: &EdgeInterface| i.operation_status.as_ref().map(|s| s.to_ascii_uppercase());
                state(a) != state(b)
                    || a.operation_conflict != b.operation_conflict
                    || a.fallback_conflict != b.fallback_conflict
                    || a.status != b.status
            }) {
                conflicts[j] = rows.map(|(n, _)| observations[n].clone()).collect();
            }
        }
        for (iface, spans) in interfaces.iter_mut().zip(conflicts) {
            if !spans.is_empty() {
                iface.operation_status = None;
                iface.inline_conflict = spans;
            }
        }
        let host_name = x.text("hostName");
        out.push(EdgeDevice {
            name: x
                .text("name")
                .or_else(|| host_name.clone())
                .unwrap_or_else(|| uuid.clone()),
            host_name,
            vendor: x.text("deviceTypeVendor"),
            model: x.text("deviceTypeCode"),
            category: x.text("deviceTypeCategory"),
            status: x.text("status"),
            version: x.text("version"),
            ibx: x.text("ibx"),
            metro: x.text("metroCode"),
            redundancy: x.text("redundancyType"),
            interfaces,
            conflict: None,
            span: x.span(),
            uuid,
        });
    }
    unique(
        out,
        |d| &d.uuid,
        |x, y| {
            EdgeDevice {
                span: x.span.clone(),
                ..y.clone()
            } == *x
        },
        |d| &mut d.conflict,
        "Network Edge device",
        notes,
    )
}

/// The device link groups of `edge_links`. A member without an endpoint
/// makes the group incomplete even when the remaining members form a pair.
fn link_groups(p: &Parsed, notes: &mut Vec<String>) -> Vec<LinkGroup> {
    let mut out = Vec::new();
    for (n, x) in p
        .root("edge_links")
        .map(J::rows)
        .unwrap_or_default()
        .into_iter()
        .enumerate()
    {
        let Some(uuid) = x.text("uuid") else {
            notes.push(format!("edge_links: item {} has no uuid", n + 1));
            continue;
        };
        let mut members: Vec<LinkMember> = Vec::new();
        let mut conflict = None;
        let slots = x.get("linkDevices").map(J::elems).unwrap_or_default();
        for (k, m) in slots.into_iter().enumerate() {
            match (m.text("deviceUuid"), m.text("interfaceId")) {
                (Some(device), Some(interface_id)) => members.push(LinkMember {
                    device,
                    interface_id,
                    status: m.text("status"),
                }),
                _ => {
                    let r = format!(
                        "member {} of the device link group {uuid} has no device or interface id",
                        k + 1
                    );
                    notes.push(format!("edge_links: {r}"));
                    conflict.get_or_insert(r);
                }
            }
        }
        members.sort();
        members.dedup();
        for w in members.windows(2) {
            if (&w[0].device, &w[0].interface_id) == (&w[1].device, &w[1].interface_id) {
                let r = format!(
                    "the items of the member {} interface {} of the device link group {uuid} differ",
                    w[0].device, w[0].interface_id
                );
                notes.push(r.clone());
                conflict = Some(r);
                break;
            }
        }
        members.dedup_by(|x, y| (&x.device, &x.interface_id) == (&y.device, &y.interface_id));
        let bandwidth_mbps = x
            .list("metroLinks")
            .into_iter()
            .filter(|l| {
                l.str("throughputUnit")
                    .is_some_and(|u| u.eq_ignore_ascii_case("mbps"))
            })
            .filter_map(|l| l.int("throughput"))
            .filter(|t| *t > 0)
            .min();
        out.push(LinkGroup {
            name: x.text("groupName"),
            status: x.text("status"),
            redundancy: x.text("redundancyType"),
            members,
            bandwidth_mbps,
            conflict,
            span: x.span(),
            uuid,
        });
    }
    unique(
        out,
        |g| &g.uuid,
        |x, y| {
            LinkGroup {
                span: x.span.clone(),
                conflict: x.conflict.clone(),
                ..y.clone()
            } == *x
        },
        |g| &mut g.conflict,
        "device link group",
        notes,
    )
}
