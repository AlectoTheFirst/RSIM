//! The table providers: the rows of each table of a loaded twin as columns,
//! built once for each twin and table, and the table commands.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use arrow_array::cast::AsArray;
use arrow_array::types::UInt64Type;
use arrow_array::{Array, RecordBatch};
use rsim_contract::table::{
    self, ColumnType, SEARCH_ROWS, SearchFilter, SearchGroup, SearchKind, SearchOp, SearchOut,
    Selection, SummarizeOut, TableDef, TableDiffOut, TableOut, TablesOut, UniqueOut,
};
use rsim_core::{FunctionId, NetFunction, SourceSpan};
use rsim_functions::{
    Egress, LinkEnd, LinkFacts, OverlaySelect, PortEgress, PortIngress, RouteLookup, TunnelState,
    VcmpEncap,
};
use rsim_ingest::facts::{DeviceFacts, Reason};
use rsim_ingest::links::{AsnValue, BgpPeerFact, PeerSource};
use serde_json::{Value, json};

use crate::commands::Loaded;
use crate::error::{ErrorCode, QueryError};
use crate::frame::{self, Cell, Frame, FrameBuilder};
use crate::json::{VERSION, snake};

mod collected;
mod fib;

/// A text cell, or null.
fn text(v: Option<&str>) -> Cell<'_> {
    v.map_or(Cell::Null, Cell::Text)
}

fn spans(s: &[SourceSpan]) -> Vec<String> {
    s.iter()
        .map(|s| format!("{}:{}-{}", s.file, s.first_line, s.last_line))
        .collect()
}

/// The catalog of the tables.
pub fn catalog() -> TablesOut {
    TablesOut {
        rsim_json: VERSION,
        kind: "tables".into(),
        tables: table::TABLES,
    }
}

/// The definition of a table, or the error `unknown_table`.
pub fn def(name: &str) -> Result<&'static TableDef, QueryError> {
    table::table(name).ok_or_else(|| {
        let names: Vec<&str> = table::TABLES.iter().map(|t| t.name).collect();
        QueryError::new(
            ErrorCode::UnknownTable,
            format!("{name} is not a table; the tables are {}", names.join(", ")),
        )
    })
}

/// The join columns of each table of the collected state: columns from the
/// facts of the twin and of all devices, which no store table holds. A join
/// value is null with its reason `not_found` or `ambiguous` when it finds no
/// value or 2 or more values.
pub const JOINED: &[(&str, &[&str])] = &[
    (
        "interfaces",
        &["peer_device", "peer_interface", "peer_device_reason"],
    ),
    ("routes", &["next_hop_device", "next_hop_device_reason"]),
    (
        "mac",
        &[
            "host",
            "host_reason",
            "ip",
            "ip_reason",
            "peer_device",
            "peer_interface",
            "peer_device_reason",
            "bridge_domain",
            "bridge_domain_reason",
        ],
    ),
    (
        "arp",
        &[
            "host",
            "host_reason",
            "vlan",
            "vlan_reason",
            "access_device",
            "access_port",
            "access_device_reason",
        ],
    ),
];

/// The frames of the rows of each device that a table of the collected
/// state of a twin is made of, in the key order of the devices.
pub fn parts(t: &Loaded, name: &str) -> Result<Vec<Arc<Frame>>, QueryError> {
    let d = def(name)?;
    frame(t, d)?;
    let i = table::TABLES
        .iter()
        .position(|x| x.name == d.name)
        .expect("a table of the catalog");
    Ok(t.tables.frames[i]
        .get()
        .and_then(|b| b.as_ref().ok())
        .map(|(_, p)| p.clone())
        .unwrap_or_default())
}

/// A table of a twin: its columns, and for a table of the collected state
/// the frames of the rows of each device that it is made of.
type Built = Result<(Frame, Vec<Arc<Frame>>), String>;

/// Columns and indexes built on first use and owned by one immutable twin.
pub struct TableCache {
    frames: Vec<OnceLock<Built>>,
    fib: fib::InventoryCache,
    scopes: collected::Scopes,
    joins: collected::Joins,
    pager: frame::Pager,
    pub(crate) topology: crate::topology::Indexes,
}

impl Default for TableCache {
    fn default() -> Self {
        TableCache {
            frames: table::TABLES.iter().map(|_| OnceLock::new()).collect(),
            fib: Default::default(),
            scopes: Default::default(),
            joins: Default::default(),
            pager: Default::default(),
            topology: Default::default(),
        }
    }
}

/// The columns of a table of a loaded twin, or the error `store` if a
/// store table of the table is not readable.
pub fn frame<'a>(t: &'a Loaded, def: &'static TableDef) -> Result<&'a Frame, QueryError> {
    selected_frame(t, def, None)
}

fn selected_frame<'a>(
    t: &'a Loaded,
    def: &'static TableDef,
    selection: Option<&Selection>,
) -> Result<&'a Frame, QueryError> {
    let i = table::TABLES
        .iter()
        .position(|d| d.name == def.name)
        .expect("a table of the catalog");
    let f = t.tables.frames[i]
        .get_or_init(|| build(t, def))
        .as_ref()
        .map(|(f, _)| f)
        .map_err(|e| QueryError::new(ErrorCode::Store, e.clone()))?;
    collected::fill_joins(t, def, f, selection)
        .map_err(|e| QueryError::new(ErrorCode::Store, e))?;
    Ok(f)
}

enum Selected<'a> {
    Shared(&'a Frame),
    Scoped(Arc<Frame>),
}

impl std::ops::Deref for Selected<'_> {
    type Target = Frame;

    fn deref(&self) -> &Frame {
        match self {
            Self::Shared(f) => f,
            Self::Scoped(f) => f,
        }
    }
}

fn select<'a>(
    t: &'a Loaded,
    def: &'static TableDef,
    sel: &Selection,
) -> Result<Selected<'a>, QueryError> {
    if !def.collected.is_empty()
        && let Some(devices) = sel.filters.get("device")
        && let Some(source) = &t.source
    {
        let ids = devices
            .iter()
            .map(String::as_str)
            .filter(|id| source.snapshot.devices.contains_key(*id))
            .collect::<BTreeSet<_>>();
        if ids.len() < source.snapshot.devices.len() {
            let f = t
                .tables
                .scopes
                .get(t, def, ids)
                .map_err(|e| QueryError::new(ErrorCode::Store, e))?;
            collected::fill_joins(t, def, &f, Some(sel))
                .map_err(|e| QueryError::new(ErrorCode::Store, e))?;
            return Ok(Selected::Scoped(f));
        }
    }
    selected_frame(t, def, Some(sel)).map(Selected::Shared)
}

/// The text by which a prefix sorts in the key order: its family, its
/// address bits and its length, so the order of the prefixes is numeric.
pub fn key_text(s: &str) -> Option<String> {
    let p = s.parse::<rsim_core::Prefix>().ok()?;
    Some(format!(
        "{}{:039}/{:03}",
        if p.is_ipv4() { 4 } else { 6 },
        rsim_core::bits::ip_bits(p.addr()),
        p.len()
    ))
}

/// All rows of a table as columns, in key order.
fn build(t: &Loaded, def: &'static TableDef) -> Built {
    if !def.collected.is_empty() {
        return collected::build(t, def, None);
    }
    let mut b = FrameBuilder::new(def);
    match def.name {
        "devices" => {
            let mut names: BTreeSet<String> = t.devices().iter().map(ToString::to_string).collect();
            names.extend(t.facts.keys().cloned());
            for d in &names {
                let mut row = device_row(d, t.facts.get(d));
                let collection = t.collection(d);
                row.push(json!(collection.as_ref().map(|c| &c.state)));
                row.push(json!(
                    collection
                        .as_ref()
                        .and_then(|c| c.config_collected_at.as_ref())
                ));
                let failed: Vec<_> = collection
                    .iter()
                    .flat_map(|c| c.failed_sections.iter().map(|s| &s.section))
                    .collect();
                row.push(json!(failed));
                let checks = collection
                    .as_ref()
                    .map_or(&[][..], |c| c.acl_validation.as_slice());
                row.push(Value::String(
                    serde_json::to_string(checks).expect("ACL checks serialize"),
                ));
                b.push_values(&row);
            }
        }
        "functions" => {
            for f in t.functions() {
                let device = f.device().map(|d| d.to_string());
                b.push(&[
                    Cell::Text(&f.id().to_string()),
                    device.as_deref().map_or(Cell::Null, Cell::Text),
                    Cell::Text(&snake(&f.kind())),
                    Cell::List(&spans(f.provenance())),
                ]);
            }
        }
        "endpoints" => {
            for e in t.endpoints() {
                let addresses: Vec<String> = e.addresses.iter().map(ToString::to_string).collect();
                b.push(&[Cell::Text(&e.id.to_string()), Cell::List(&addresses)]);
            }
        }
        "attachments" => {
            for a in t.attachments() {
                b.push_values(&[
                    json!(a.address.to_string()),
                    json!(a.device.to_string()),
                    json!(a.interface.to_string()),
                    json!(snake(&a.kind)),
                    json!(a.host),
                ]);
            }
        }
        "edge-interfaces" => {
            for e in t.edge_interfaces() {
                let networks: Vec<String> = e.networks.iter().map(ToString::to_string).collect();
                b.push(&[
                    Cell::Text(&e.device.to_string()),
                    Cell::Text(&e.interface.to_string()),
                    Cell::List(&networks),
                ]);
            }
        }
        "fib" if !t.alternatives().is_empty() => fib::conditional(t, &mut b),
        "fib" => {
            let mut prefix = String::new();
            for f in t.functions() {
                let any: &dyn Any = f.as_ref();
                let Some(rl) = any.downcast_ref::<RouteLookup>() else {
                    continue;
                };
                let device = f.device().map(|d| d.to_string());
                let id = f.id().to_string();
                for (vrf, fib) in &rl.tables {
                    let vrf = vrf.to_string();
                    for (p, route) in fib.entries() {
                        prefix.clear();
                        let _ = write!(prefix, "{p}");
                        let hops = fib::hops(&route);
                        b.push(&[
                            device.as_deref().map_or(Cell::Null, Cell::Text),
                            Cell::Text(&vrf),
                            Cell::Text(&prefix),
                            Cell::Text(if route.unknown_reason().is_some() {
                                "unknown"
                            } else {
                                route.kind.name()
                            }),
                            Cell::Text(&id),
                            Cell::List(&hops),
                            Cell::List(&spans(&route.spans)),
                            route.unknown_reason().map_or(Cell::Null, Cell::Text),
                        ]);
                    }
                }
            }
        }
        "coverage" => {
            for (d, c) in &t.coverage {
                for (path, (stanzas, lines)) in &c.unhandled {
                    b.push_values(&[json!(d), json!(path), json!(stanzas), json!(lines)]);
                }
            }
        }
        "neighbours" => {
            for n in &t.seen {
                b.push(&[
                    Cell::Text(&n.device),
                    Cell::Text(&n.port),
                    Cell::Text(&n.name),
                    n.remote_port.as_deref().map_or(Cell::Null, Cell::Text),
                    Cell::Text(n.protocol),
                    Cell::List(&spans(std::slice::from_ref(&n.span))),
                ]);
            }
        }
        "fabric-connections" => {
            for (device, rows) in &t.fabric {
                for c in rows {
                    let (result, reason) = match &c.verdict {
                        rsim_ingest::equinix::Verdict::Lowered => {
                            ("lowered", c.down_reason.as_deref())
                        }
                        rsim_ingest::equinix::Verdict::Ended => ("ended", None),
                        rsim_ingest::equinix::Verdict::Unknown(r) => ("unknown", Some(r.as_str())),
                    };
                    b.push(&[
                        Cell::Text(device),
                        Cell::Text(&c.uuid),
                        c.name.as_deref().map_or(Cell::Null, Cell::Text),
                        c.kind.as_deref().map_or(Cell::Null, Cell::Text),
                        c.state.as_deref().map_or(Cell::Null, Cell::Text),
                        Cell::Text(&c.a),
                        Cell::Text(&c.z),
                        Cell::Text(result),
                        reason.map_or(Cell::Null, Cell::Text),
                        Cell::List(&spans(&c.spans)),
                    ]);
                }
            }
        }
        "guests" => {
            for g in &t.guests {
                let (switch_device, switch_port, switch_reason) = match &g.switch {
                    Ok((d, p)) => (Some(d.as_str()), Some(p.as_str()), None),
                    Err(r) => (None, None, Some(r.as_str())),
                };
                b.push(&[
                    Cell::Text(&g.device),
                    Cell::Text(&g.guest),
                    Cell::Text(&g.name),
                    Cell::Text(g.kind),
                    Cell::Text(&g.nic),
                    text(g.port.as_deref()),
                    text(g.mac.as_deref()),
                    text(g.bridge_domain.as_deref()),
                    g.vlan.map_or(Cell::Null, |v| Cell::Integer(u64::from(v))),
                    Cell::Text(g.state),
                    Cell::Text(g.link),
                    Cell::Boolean(g.firewall),
                    Cell::List(&g.addresses),
                    Cell::List(&g.address_sources),
                    text(g.endpoint.as_deref()),
                    text(switch_device),
                    text(switch_port),
                    text(switch_reason),
                    Cell::Text(if g.unknown.is_some() {
                        "unknown"
                    } else {
                        "lowered"
                    }),
                    text(g.unknown.as_deref()),
                    Cell::List(&spans(&g.provenance)),
                    Cell::List(&g.routed_destinations),
                ]);
            }
        }
        "bgp-sessions" => {
            let sessions: BTreeMap<_, _> = t
                .control
                .sessions
                .iter()
                .map(|session| {
                    (
                        (session.device.as_str(), session.vrf.as_str(), session.peer),
                        session,
                    )
                })
                .collect();
            for (device, facts) in &t.bgp {
                let coverage = t.control.bgp_coverage.get(device);
                let mut commands = BTreeMap::new();
                for command in coverage.into_iter().flat_map(|c| &c.commands) {
                    commands
                        .entry((command.vrf.as_str(), command.peer))
                        .or_insert_with(Vec::new)
                        .push(command);
                }
                for f in facts {
                    let session = match &f.peer {
                        rsim_ingest::links::BgpPeer::Address(a) => sessions
                            .get(&(f.device.as_str(), f.vrf.as_str(), *a))
                            .copied(),
                        _ => None,
                    };
                    let observed = match &f.peer {
                        rsim_ingest::links::BgpPeer::Address(a) => commands
                            .get(&(f.vrf.as_str(), *a))
                            .map_or(&[][..], Vec::as_slice),
                        _ => &[],
                    };
                    b.push_values(&bgp_row(f, session, coverage, observed));
                }
            }
        }
        "rib-guard" => {
            for (device, rows) in &t.guard {
                for r in rows {
                    b.push_values(&guard_row(device, r));
                }
            }
        }
        "ospf-guard" => {
            for (device, rows) in &t.ospf_guard {
                for r in rows {
                    b.push_values(&ospf_guard_row(device, r));
                }
            }
        }
        "sdwan-paths" => {
            for row in sdwan_rows(t) {
                b.push_values(&row);
            }
        }
        "links" => {
            let mtu = collected_mtu(t)?;
            for l in twin_links(t) {
                let (local, remote) = l.mtu(&mtu);
                let mut all = spans(&l.spans);
                all.extend(local.iter().chain(remote.iter()).map(|(_, s)| s.clone()));
                let speed = |e: Option<&LinkEnd>| e.and_then(|e| e.speed_mbps);
                let int = |v: Option<u64>| v.map_or(Cell::Null, Cell::Integer);
                b.push(&[
                    l.device.as_deref().map_or(Cell::Null, Cell::Text),
                    Cell::Text(&l.interface),
                    l.peer_device.as_deref().map_or(Cell::Null, Cell::Text),
                    l.peer_interface.as_deref().map_or(Cell::Null, Cell::Text),
                    int(local.and_then(|m| m.0)),
                    int(remote.and_then(|m| m.0)),
                    int(speed(l.facts.as_ref().map(|f| &f.local))),
                    int(speed(l.facts.as_ref().and_then(|f| f.remote.as_ref()))),
                    Cell::List(&all),
                ]);
            }
        }
        _ => {}
    }
    Ok((b.finish(&key_text), Vec::new()))
}

/// The collected MTU of each interface, with the span of its value, by
/// device and interface.
pub type Mtus = BTreeMap<(String, String), MtuRow>;

/// The collected MTU of an interface and the span of its value.
pub type MtuRow = (Option<u64>, String);

/// A link of the twin: an egress interface and the ingress function at the
/// far end of its link.
pub struct TwinLink {
    /// The egress function.
    pub function: FunctionId,
    pub device: Option<String>,
    pub interface: String,
    /// The ingress function at the far end.
    pub peer: FunctionId,
    pub peer_device: Option<String>,
    /// The joined far interface, or the direct ingress of a hand-built link.
    pub peer_interface: Option<String>,
    pub facts: Option<LinkFacts>,
    pub spans: Vec<SourceSpan>,
}

impl TwinLink {
    /// The collected MTU rows of the 2 ends.
    pub fn mtu<'a>(&self, mtu: &'a Mtus) -> (Option<&'a MtuRow>, Option<&'a MtuRow>) {
        let get = |d: Option<&String>, i: Option<&String>| {
            d.zip(i).and_then(|(d, i)| mtu.get(&(d.clone(), i.clone())))
        };
        (
            get(self.device.as_ref(), Some(&self.interface)),
            get(self.peer_device.as_ref(), self.peer_interface.as_ref()),
        )
    }
}

/// The links of the twin in the order of the functions: each `Egress` with
/// a peer, and each peer of each `PortEgress`.
pub fn twin_links(t: &Loaded) -> Vec<TwinLink> {
    links_of(t, t.functions().map(Arc::as_ref))
}

pub(crate) fn links_of<'a>(
    t: &Loaded,
    functions: impl Iterator<Item = &'a dyn NetFunction>,
) -> Vec<TwinLink> {
    let far = |id: &FunctionId, facts: Option<&LinkFacts>| -> (Option<String>, Option<String>) {
        if let Some((device, port)) = facts
            .and_then(|f| f.remote.as_ref())
            .and_then(|r| r.endpoint.as_ref())
        {
            return (Some(device.clone()), Some(port.clone()));
        }
        let Some(f) = t.function(id) else {
            return (None, None);
        };
        let any: &dyn Any = f.as_ref();
        let interface = if let Some(i) = f.ingress_interface() {
            Some(i.to_string())
        } else {
            any.downcast_ref::<PortIngress>()
                .map(|p| p.port.to_string())
        };
        (f.device().map(|d| d.to_string()), interface)
    };
    let mut out = Vec::new();
    for f in functions {
        let any: &dyn Any = f;
        let device = f.device().map(|d| d.to_string());
        if let Some(e) = any.downcast_ref::<Egress>() {
            for l in &e.links {
                let Some(peer) = &l.peer else { continue };
                let (peer_device, peer_interface) = far(peer, l.facts.as_ref());
                out.push(TwinLink {
                    function: f.id().clone(),
                    device: device.clone(),
                    interface: e.interface.to_string(),
                    peer: peer.clone(),
                    peer_device,
                    peer_interface,
                    facts: l.facts.clone(),
                    spans: l.provenance.clone(),
                });
            }
        } else if let Some(p) = any.downcast_ref::<PortEgress>() {
            for peer in &p.peers {
                let (peer_device, peer_interface) = far(&peer.target, peer.link.as_ref());
                let mut spans = f.provenance().to_vec();
                for span in peer.spans() {
                    if !spans.contains(&span) {
                        spans.push(span);
                    }
                }
                out.push(TwinLink {
                    function: f.id().clone(),
                    device: device.clone(),
                    interface: p.port.to_string(),
                    peer: peer.target.clone(),
                    peer_device,
                    peer_interface,
                    facts: peer.link.clone(),
                    spans,
                });
            }
        }
    }
    out
}

/// An egress interface of the twin with no far end: an `Egress` with no
/// peer, or a `PortEgress` with no peer.
pub struct OpenEnd {
    pub function: FunctionId,
    pub device: Option<String>,
    pub interface: String,
    pub spans: Vec<SourceSpan>,
}

/// The egress interfaces of the twin with no far end, in the order of the
/// functions.
pub fn open_ends(t: &Loaded) -> Vec<OpenEnd> {
    open_ends_of(t.functions().map(Arc::as_ref))
}

pub(crate) fn open_ends_of<'a>(
    functions: impl Iterator<Item = &'a dyn NetFunction>,
) -> Vec<OpenEnd> {
    let mut out = Vec::new();
    for f in functions {
        let any: &dyn Any = f;
        let interface = if let Some(e) = any.downcast_ref::<Egress>() {
            e.links
                .iter()
                .all(|l| l.peer.is_none())
                .then(|| e.interface.to_string())
        } else if let Some(p) = any.downcast_ref::<PortEgress>() {
            p.peers.is_empty().then(|| p.port.to_string())
        } else {
            None
        };
        if let Some(interface) = interface {
            out.push(OpenEnd {
                function: f.id().clone(),
                device: f.device().map(|d| d.to_string()),
                interface,
                spans: f.provenance().to_vec(),
            });
        }
    }
    out
}

/// The MTU of each interface of a twin: the values of the link-override
/// layers, then the `links` rows of its store, then the MTU of the devices
/// with no `links` rows (`Loaded::mtu`).
pub fn collected_mtu(t: &Loaded) -> Result<Mtus, String> {
    let mut out = Mtus::new();
    for (key, m) in t.mtu.iter().filter(|(_, m)| m.layer) {
        let span = spans(std::slice::from_ref(&m.span)).remove(0);
        out.insert(key.clone(), (Some(m.bytes), span));
    }
    if let Some(src) = &t.source {
        let batches = src
            .store
            .read_table(&src.snapshot, &rsim_store::LINKS)
            .map_err(|e| e.to_string())?;
        let mut conflicts = BTreeSet::new();
        for (device, batch) in &batches {
            let stale = rsim_ingest::collected::stale_blobs(&src.snapshot, device);
            for row in 0..batch.num_rows() {
                if stale_row(&stale, batch, row) {
                    continue;
                }
                let Some(interface) = store_value(batch, "interface", row).text() else {
                    continue;
                };
                let mtu = match store_value(batch, "mtu", row) {
                    Owned::Integer(n) => Some(n),
                    _ => None,
                };
                let key = (device.clone(), interface);
                if t.mtu.get(&key).is_some_and(|m| m.layer) || conflicts.contains(&key) {
                    continue;
                }
                let entry = out
                    .entry(key.clone())
                    .or_insert_with(|| (mtu, row_span(device, "links", batch, row)));
                if let Some(bytes) = mtu {
                    if entry.0.is_some_and(|v| v != bytes) {
                        conflicts.insert(key);
                        entry.0 = None;
                    } else if entry.0.is_none() {
                        *entry = (mtu, row_span(device, "links", batch, row));
                    }
                }
            }
        }
    }
    for (key, m) in &t.mtu {
        out.entry(key.clone()).or_insert_with(|| {
            let span = spans(std::slice::from_ref(&m.span)).remove(0);
            (Some(m.bytes), span)
        });
    }
    Ok(out)
}

/// A value of a store table.
enum Owned {
    Null,
    Text(String),
    Integer(u64),
    Boolean(bool),
    List(Vec<String>),
}

impl Owned {
    fn cell(&self) -> Cell<'_> {
        match self {
            Owned::Null => Cell::Null,
            Owned::Text(s) => Cell::Text(s),
            Owned::Integer(n) => Cell::Integer(*n),
            Owned::Boolean(v) => Cell::Boolean(*v),
            Owned::List(v) => Cell::List(v),
        }
    }

    /// The value as text, for a key and for a list column; none for null.
    fn text(&self) -> Option<String> {
        match self {
            Owned::Null | Owned::List(_) => None,
            Owned::Text(s) => Some(s.clone()),
            Owned::Integer(n) => Some(n.to_string()),
            Owned::Boolean(v) => Some(v.to_string()),
        }
    }
}

/// The value of the column `name` in a row of a store table: null if the
/// table has no such column or the cell is null.
fn store_value(batch: &RecordBatch, name: &str, row: usize) -> Owned {
    let Some(c) = batch.column_by_name(name) else {
        return Owned::Null;
    };
    if c.is_null(row) {
        return Owned::Null;
    }
    if let Some(a) = c.as_string_opt::<i32>() {
        Owned::Text(a.value(row).to_string())
    } else if let Some(a) = c.as_primitive_opt::<UInt64Type>() {
        Owned::Integer(a.value(row))
    } else if let Some(a) = c.as_boolean_opt() {
        Owned::Boolean(a.value(row))
    } else {
        Owned::Null
    }
}

/// The source span of a row of a store table, as text.
fn row_span(device: &str, table: &str, batch: &RecordBatch, row: usize) -> String {
    let blob = store_value(batch, "blob", row).text().unwrap_or_default();
    let index = match store_value(batch, "index", row) {
        Owned::Integer(n) => n,
        _ => 0,
    };
    spans(&[rsim_ingest::collected::row_span(
        device, table, &blob, index,
    )])
    .remove(0)
}

fn stale_row(stale: &BTreeSet<String>, batch: &RecordBatch, row: usize) -> bool {
    !stale.is_empty()
        && store_value(batch, "blob", row)
            .text()
            .is_some_and(|blob| stale.contains(&blob))
}

/// Adds the rows of a table of the collected state from the rows of its
/// store tables (`TableDef::collected`), in the order of the store tables.
fn rows_of(
    snapshot: &rsim_store::Snapshot,
    def: &TableDef,
    tables: &[(&str, Vec<(String, RecordBatch)>)],
    b: &mut FrameBuilder,
) {
    if let [(name, batches)] = tables {
        for (device, batch) in batches {
            let stale = rsim_ingest::collected::stale_blobs(snapshot, device);
            for row in 0..batch.num_rows() {
                if stale_row(&stale, batch, row) {
                    continue;
                }
                let values: Vec<Owned> = def
                    .columns
                    .iter()
                    .map(|c| match c.name {
                        "device" => Owned::Text(device.clone()),
                        "provenance" => Owned::List(vec![row_span(device, name, batch, row)]),
                        n => store_value(batch, n, row),
                    })
                    .collect();
                let cells: Vec<Cell> = values.iter().map(Owned::cell).collect();
                b.push(&cells);
            }
        }
        return;
    }
    // 2 or more store tables: the rows of each distinct key, in the order
    // of the store tables.
    let key: Vec<&str> = def.key.iter().copied().filter(|k| *k != "device").collect();
    type Rows<'a> = Vec<(&'a str, &'a RecordBatch, usize)>;
    let mut by_key: BTreeMap<(String, Vec<Option<String>>), Rows<'_>> = BTreeMap::new();
    for (name, batches) in tables {
        for (device, batch) in batches {
            let stale = rsim_ingest::collected::stale_blobs(snapshot, device);
            for row in 0..batch.num_rows() {
                if stale_row(&stale, batch, row) {
                    continue;
                }
                let k = key
                    .iter()
                    .map(|c| store_value(batch, c, row).text())
                    .collect();
                by_key
                    .entry((device.clone(), k))
                    .or_default()
                    .push((*name, batch, row));
            }
        }
    }
    for ((device, _), rows) in &by_key {
        let values: Vec<Owned> = def
            .columns
            .iter()
            .map(|c| match (c.name, c.kind) {
                ("device", _) => Owned::Text(device.clone()),
                ("provenance", _) => Owned::List(
                    rows.iter()
                        .map(|(name, batch, row)| row_span(device, name, batch, *row))
                        .collect(),
                ),
                ("mtu", _) => {
                    let mut sizes = rows.iter().filter_map(|(_, batch, row)| {
                        match store_value(batch, "mtu", *row) {
                            Owned::Integer(n) => Some(n),
                            _ => None,
                        }
                    });
                    match sizes.next() {
                        Some(n) if sizes.all(|other| other == n) => Owned::Integer(n),
                        _ => Owned::Null,
                    }
                }
                (n, table::ColumnType::List) => Owned::List(
                    rows.iter()
                        .filter_map(|(_, batch, row)| store_value(batch, n, *row).text())
                        .collect(),
                ),
                (n, _) => rows
                    .iter()
                    .find(|(_, batch, _)| batch.column_by_name(n).is_some())
                    .map_or(Owned::Null, |(_, batch, row)| store_value(batch, n, *row)),
            })
            .collect();
        let cells: Vec<Cell> = values.iter().map(Owned::cell).collect();
        b.push(&cells);
    }
}

/// The row of a device: its facts, each with its reason, or with no facts
/// each fact `not_collected`.
fn device_row(device: &str, facts: Option<&DeviceFacts>) -> Vec<Value> {
    let not_collected = json!(Reason::NotCollected.name());
    let Some(f) = facts else {
        let mut row = vec![json!(device)];
        for _ in 0..6 {
            row.push(Value::Null);
            row.push(not_collected.clone());
        }
        row.push(Value::Null);
        row.push(json!(Vec::<String>::new()));
        return row;
    };
    let mut row = vec![json!(device), json!(f.vendor), Value::Null];
    for fact in [&f.platform, &f.os_version, &f.serial, &f.management_address] {
        row.push(fact.value().map_or(Value::Null, |v| json!(v)));
        row.push(fact.reason().map_or(Value::Null, |r| json!(r.name())));
    }
    row.push(json!(utc_time(f.collected_at)));
    row.push(Value::Null);
    row.push(json!(f.store_device));
    let spans: Vec<SourceSpan> = f.spans().into_iter().cloned().collect();
    row.push(json!(self::spans(&spans)));
    row
}

/// A time in milliseconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn utc_time(ms: u64) -> String {
    let secs = ms / 1000;
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX / 2);
    let rest = secs % 86_400;
    // The civil date of a day number, from the algorithm of Howard Hinnant.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// The rows of the tunnels of each tunnel selection of an SD-WAN: the
/// encapsulation of the tunnel gives the WAN interface and the peer
/// address, the one device of the twin with the tunnel end of the peer is
/// the far device, and its VCMP encapsulation from the peer address gives
/// the far interface.
fn sdwan_rows(t: &Loaded) -> Vec<Vec<Value>> {
    let mut encaps: BTreeMap<&FunctionId, &VcmpEncap> = BTreeMap::new();
    let mut sources: BTreeMap<(String, IpAddr), String> = BTreeMap::new();
    let mut selects: Vec<(String, String, &OverlaySelect)> = Vec::new();
    for f in t.functions() {
        let any: &dyn Any = f.as_ref();
        let device = f.device().map(ToString::to_string).unwrap_or_default();
        if let Some(v) = any.downcast_ref::<VcmpEncap>() {
            encaps.insert(f.id(), v);
            sources
                .entry((device, v.source))
                .or_insert_with(|| v.interface.to_string());
        } else if let Some(s) = any.downcast_ref::<OverlaySelect>() {
            selects.push((device, f.id().to_string(), s));
        }
    }
    let ends = crate::topology::vcmp_ends(t);
    let mut rows = Vec::new();
    for (device, id, s) in selects {
        for (edge, span) in &s.stale_modules {
            rows.push(vec![
                json!(device),
                json!(id),
                json!(s.segment),
                json!(format!("modules/{edge}")),
                Value::Null,
                Value::Null,
                Value::Null,
                if edge == &device {
                    Value::Null
                } else {
                    json!(edge)
                },
                Value::Null,
                Value::Null,
                json!("stale_modules"),
                Value::Null,
                json!(spans(std::slice::from_ref(span))),
            ]);
        }
        for tunnel in &s.tunnels {
            let encap = encaps.get(&tunnel.next).copied();
            let far = encap.and_then(|v| {
                match crate::topology::vcmp_far(&ends, &device, v.peer).as_slice() {
                    [one] => Some(one.clone()),
                    _ => None,
                }
            });
            let far_interface = far
                .as_ref()
                .zip(encap)
                .and_then(|(d, v)| sources.get(&(d.clone(), v.peer)).cloned());
            let (state, reason) = match tunnel.state {
                TunnelState::Up | TunnelState::Down => (json!(snake(&tunnel.state)), Value::Null),
                TunnelState::NotCollected => (
                    Value::Null,
                    json!(match tunnel.state_reason {
                        Some(r) => snake(&r),
                        None => snake(&tunnel.state),
                    }),
                ),
            };
            rows.push(vec![
                json!(device),
                json!(id),
                json!(s.segment),
                json!(tunnel.label()),
                encap.map_or(Value::Null, |v| json!(v.interface.to_string())),
                json!(tunnel.transport),
                encap.map_or(Value::Null, |v| json!(v.peer.to_string())),
                far.map_or(Value::Null, Value::from),
                far_interface.map_or(Value::Null, Value::from),
                state,
                reason,
                tunnel.far_paths.map_or(Value::Null, |n| json!(n)),
                json!(spans(&tunnel.spans)),
            ]);
        }
    }
    rows
}

/// The row of one LSA of the OSPF database guard.
fn ospf_guard_row(device: &str, r: &rsim_guard::ospf::LsaRow) -> Vec<Value> {
    let text = |v: &Option<String>| v.as_ref().map_or(Value::Null, |v| json!(v));
    let mut spans_all = r.built_spans.clone();
    spans_all.extend(r.collected_spans.iter().cloned());
    vec![
        json!(device),
        json!(r.vrf),
        json!(r.version.name()),
        r.area.map_or(Value::Null, |a| json!(a.to_string())),
        json!(r.lsa_type.name(r.version)),
        json!(r.key),
        json!(r.category.name()),
        json!(r.fields),
        text(&r.built),
        text(&r.collected),
        text(&r.reason),
        json!(spans(&spans_all)),
    ]
}

/// The row of one route of the RIB guard.
fn guard_row(device: &str, r: &rsim_guard::Row) -> Vec<Value> {
    let kind = |v: &Option<rsim_guard::View>| v.as_ref().map_or(Value::Null, |v| json!(v.kind));
    let hops =
        |v: &Option<rsim_guard::View>| v.as_ref().map_or_else(|| json!([]), |v| json!(v.next_hops));
    vec![
        json!(device),
        json!(r.vrf),
        json!(r.prefix.to_string()),
        json!(r.category.name()),
        json!(r.protocol),
        kind(&r.computed),
        hops(&r.computed),
        kind(&r.collected),
        hops(&r.collected),
        json!(r.fields),
        if r.reason.is_empty() {
            Value::Null
        } else {
            json!(r.reason)
        },
        json!(spans(&r.spans)),
    ]
}

/// The row of a BGP peer fact.
fn bgp_row(
    f: &BgpPeerFact,
    session: Option<&rsim_ingest::control::Session>,
    coverage: Option<&rsim_ingest::bgp_routes::Coverage>,
    commands: &[&rsim_ingest::bgp_routes::Command],
) -> Vec<Value> {
    use rsim_ingest::control::SessionState;
    let opt = |v: Option<String>| v.map_or(Value::Null, Value::from);
    let (local, local_reason) = match &f.local_asn.value {
        AsnValue::Known(v) => (
            Value::from(v.iter().map(ToString::to_string).collect::<Vec<_>>()),
            Value::Null,
        ),
        AsnValue::Unknown(r) => (Value::from(Vec::<String>::new()), json!(r)),
    };
    let (peer, peer_device_reason) = match &f.peer_asn.value {
        AsnValue::Known(v) => (v.first().map_or(Value::Null, |a| json!(a)), Value::Null),
        AsnValue::Unknown(r) => (Value::Null, json!(r)),
    };
    // Keep the individual states even if they disagree. An aggregate is
    // unknown when a family or its counter is missing, or the sum cannot fit.
    let established = f.session_consensus();
    // IPv6 spellings and repeated summary commands can yield several
    // samples for one peer and family. The usual one-row or sorted case
    // needs no map. A conflicting sample invalidates only its own counter.
    let sorted_unique = f
        .sessions
        .windows(2)
        .all(|pair| pair[0].family < pair[1].family);
    let sum = |read: fn(&rsim_ingest::bgp::SessionRow) -> Option<u64>| {
        if established.is_none() {
            return Value::Null;
        }
        let mut samples = BTreeMap::new();
        f.sessions
            .iter()
            .try_fold(0_u64, |total, row| {
                let value = read(row)?;
                if !sorted_unique
                    && let Some(previous) = samples.insert(row.family.as_deref(), value)
                {
                    return (previous == value).then_some(total);
                }
                total.checked_add(value)
            })
            .map_or(Value::Null, Value::from)
    };
    let range = match &f.source {
        PeerSource::Dynamic(p) => json!(p.to_string()),
        _ => Value::Null,
    };
    let mut provenance: Vec<SourceSpan> = f.spans.clone();
    for r in &f.sessions {
        if !provenance.contains(&r.span) {
            provenance.push(r.span.clone());
        }
    }
    if !commands.is_empty()
        && let Some(rsim_ingest::bgp_routes::Capture::Fresh(span)) = coverage.map(|c| &c.capture)
    {
        provenance.push(span.clone());
    }
    let evidence: Vec<String> = commands
        .iter()
        .map(|command| {
            let status = format!(
                "{} {} {}",
                command.family_name(),
                command.direction.word(),
                command.outcome.name()
            );
            if matches!(
                command.outcome,
                rsim_ingest::bgp::Outcome::Complete
                    | rsim_ingest::bgp::Outcome::CompleteEmpty
                    | rsim_ingest::bgp::Outcome::Partial
            ) {
                format!("{status} {}", command.paths)
            } else {
                status
            }
        })
        .collect();
    vec![
        json!(f.device),
        json!(f.vrf),
        json!(f.peer.to_string()),
        json!(f.source.name()),
        range,
        opt(f.local_address.map(|a| a.to_string())),
        opt(f.update_source.clone()),
        local,
        local_reason,
        peer,
        peer_device_reason,
        f.observed_asn.map_or(Value::Null, |a| json!(a)),
        f.shutdown.map_or(Value::Null, Value::from),
        Value::from(f.families.iter().cloned().collect::<Vec<_>>()),
        opt(f.policy_in.clone()),
        opt(f.policy_out.clone()),
        Value::from(f.inherits.clone()),
        Value::from(f.gaps.clone()),
        Value::from(
            f.sessions
                .iter()
                .map(|r| r.state.clone())
                .collect::<Vec<_>>(),
        ),
        established.map_or(Value::Null, Value::from),
        sum(|r| r.prefixes_received),
        sum(|r| r.prefixes_sent),
        opt(f.router_id.map(|a| a.to_string())),
        json!(f.section.outcome.name()),
        json!(f.in_scope()),
        Value::from(spans(&provenance)),
        json!(coverage.and_then(|c| c.requested).map(|mode| mode.name())),
        json!(coverage.map(|c| c.capture.name())),
        json!(evidence),
        json!(session.map(|s| s.state.name())),
        json!(
            session
                .filter(|s| !s.cause.is_empty())
                .map(|s| s.cause.as_str())
        ),
        json!(session.and_then(|s| match s.state {
            SessionState::Unknown => None,
            SessionState::Up => established,
            SessionState::Down => established.map(|observed| !observed),
        })),
    ]
}

fn invalid(e: String) -> QueryError {
    QueryError::new(ErrorCode::InvalidFilter, e)
}

/// The rows of a page as the output of a table request.
fn rows_out(topology: &str, t: &Loaded, d: &TableDef, p: frame::Page) -> TableOut {
    TableOut {
        rsim_json: VERSION,
        kind: "table_rows".into(),
        topology: topology.to_string(),
        twin: t.identity.clone(),
        table: d.name.to_string(),
        columns: p.columns,
        rows: p.rows,
        total: p.total,
        next_cursor: p.next,
    }
}

/// The changes of the rows of a table from the twin `against` to the twin
/// `t`, in key order. A column of source spans is not compared.
pub fn diff(
    topology: &str,
    t: &Loaded,
    against: &Loaded,
    name: &str,
    sel: &Selection,
) -> Result<TableDiffOut, QueryError> {
    let d = def(name)?;
    let p = frame::diff_page_with(
        d,
        frame(against, d)?,
        frame(t, d)?,
        sel,
        &key_text,
        Some((&against.tables.pager, &t.tables.pager)),
    )
    .map_err(invalid)?;
    Ok(TableDiffOut {
        rsim_json: VERSION,
        kind: "table_diff".into(),
        topology: topology.to_string(),
        twin: t.identity.clone(),
        against: against.identity.clone(),
        table: d.name.to_string(),
        columns: p.columns,
        counts: p.counts,
        rows: p.rows,
        total: p.total,
        next_cursor: p.next,
    })
}

/// The verb `export`: all selected rows as the bytes of a file of the
/// format `csv` or `parquet`, with its media type.
pub fn export(
    t: &Loaded,
    name: &str,
    format: &str,
    sel: &Selection,
) -> Result<(Vec<u8>, &'static str), QueryError> {
    export_bounded(t, name, format, sel, usize::MAX)
}

/// Write into a bounded buffer. An oversized export never sends a partial file.
pub fn export_bounded(
    t: &Loaded,
    name: &str,
    format: &str,
    sel: &Selection,
    limit: usize,
) -> Result<(Vec<u8>, &'static str), QueryError> {
    let d = def(name)?;
    if !["csv", "parquet"].contains(&format) {
        return Err(QueryError::new(
            ErrorCode::InvalidQuery,
            format!("format {format} is not csv or parquet"),
        ));
    }
    let mut buffer = crate::service::Buffer::new(limit);
    let output = if name == "fib" && t.alternatives().is_empty() {
        fib::write(t, d, sel, format, &mut buffer)?
    } else {
        let f = &*select(t, d, sel)?;
        let e = frame::export(d, f, sel).map_err(invalid)?;
        if format == "csv" {
            frame::write_csv(f, &e, &mut buffer)
                .map(|()| "text/csv; charset=utf-8")
                .map_err(|e| e.to_string())
        } else {
            frame::write_parquet(f, &e, &mut buffer).map(|()| "application/vnd.apache.parquet")
        }
    };
    if buffer.exceeded {
        return Err(QueryError::new(
            ErrorCode::ResourceLimit,
            format!("export exceeds {limit} bytes, narrow the selection"),
        ));
    }
    let kind = output.map_err(|e| QueryError::new(ErrorCode::Internal, e))?;
    Ok((buffer.into_bytes(), kind))
}

/// The verb `show`: the selected rows.
pub fn show(
    topology: &str,
    t: &Loaded,
    name: &str,
    sel: &Selection,
) -> Result<TableOut, QueryError> {
    let d = def(name)?;
    if d.name == "fib" && t.alternatives().is_empty() {
        let p = fib::page(t, d, sel).map_err(invalid)?;
        return Ok(rows_out(topology, t, d, p));
    }
    let p = t
        .tables
        .pager
        .page(d, &*select(t, d, sel)?, sel, None)
        .map_err(invalid)?;
    Ok(rows_out(topology, t, d, p))
}

/// The verb `top`: the `n` rows with the largest values of a column, or
/// the smallest with `ascending`.
pub fn top(
    topology: &str,
    t: &Loaded,
    name: &str,
    column: &str,
    n: usize,
    ascending: bool,
    sel: &Selection,
) -> Result<TableOut, QueryError> {
    let mut s = sel.clone();
    s.sort = Some(vec![if ascending {
        column.to_string()
    } else {
        format!("-{column}")
    }]);
    s.limit = Some(n);
    s.cursor = None;
    show(topology, t, name, &s)
}

/// The verb `lpm`: the rows of the longest prefix of a prefix column that
/// contains an address.
pub fn lpm(
    topology: &str,
    t: &Loaded,
    name: &str,
    column: &str,
    address: &str,
    sel: &Selection,
) -> Result<TableOut, QueryError> {
    let d = def(name)?;
    let p = t
        .tables
        .pager
        .page(d, &*select(t, d, sel)?, sel, Some((column, address)))
        .map_err(invalid)?;
    Ok(rows_out(topology, t, d, p))
}

/// The verb `unique`: the distinct values of columns with their counts.
pub fn unique(
    topology: &str,
    t: &Loaded,
    name: &str,
    columns: &[String],
    sel: &Selection,
) -> Result<UniqueOut, QueryError> {
    let d = def(name)?;
    let projected = Selection {
        columns: Some(columns.to_vec()),
        ..sel.clone()
    };
    let rows = frame::unique(d, &*select(t, d, &projected)?, sel, columns).map_err(invalid)?;
    let mut cols = columns.to_vec();
    cols.push("count".into());
    Ok(UniqueOut {
        rsim_json: VERSION,
        kind: "table_unique".into(),
        topology: topology.to_string(),
        twin: t.identity.clone(),
        table: d.name.to_string(),
        columns: cols,
        rows,
    })
}

/// The verb `summarize`: the counts of the table and of each column.
pub fn summarize(
    topology: &str,
    t: &Loaded,
    name: &str,
    sel: &Selection,
) -> Result<SummarizeOut, QueryError> {
    let d = def(name)?;
    let all = Selection {
        columns: None,
        ..sel.clone()
    };
    let (total, columns) = frame::summarize(d, &*select(t, d, &all)?, sel).map_err(invalid)?;
    Ok(SummarizeOut {
        rsim_json: VERSION,
        kind: "table_summary".into(),
        topology: topology.to_string(),
        twin: t.identity.clone(),
        table: d.name.to_string(),
        total,
        columns,
    })
}

/// The semantic types of the columns that a search of text compares.
const TEXT_SEMANTICS: &[&str] = &[
    "device",
    "name",
    "function",
    "endpoint",
    "host",
    "interface",
    "vrf",
    "policy",
    "serial",
];

/// The prefixes of a search text that set its kind.
const SEARCH_PREFIXES: &[(&str, SearchKind)] = &[
    ("ip:", SearchKind::Address),
    ("prefix:", SearchKind::Prefix),
    ("mac:", SearchKind::Mac),
    ("device:", SearchKind::Device),
    ("text:", SearchKind::Text),
];

/// The kind of a search text and the value of its filters: the canonical
/// address, the prefix `<address>/<length>`, the MAC address in lower case
/// with colons, or the text. A prefix of [`SEARCH_PREFIXES`] sets the kind.
fn search_kind(q: &str) -> Result<(SearchKind, String), QueryError> {
    let invalid = |d: String| QueryError::new(ErrorCode::InvalidQuery, d);
    let address = |s: &str| s.parse::<IpAddr>().ok().map(|a| a.to_string());
    let prefix = |s: &str| {
        let (a, l) = s.split_once('/')?;
        let a = a.parse::<IpAddr>().ok()?;
        let width = if a.is_ipv4() { 32 } else { 128 };
        let l = l.parse::<u8>().ok().filter(|l| *l <= width)?;
        Some(format!("{a}/{l}"))
    };
    let mac = |s: &str| crate::query::parse_mac(s).ok().map(|m| format!("{m:?}"));
    let q = q.trim();
    let forced = SEARCH_PREFIXES
        .iter()
        .find_map(|(p, k)| q.strip_prefix(p).map(|rest| (*k, rest.trim())));
    let text = forced.map_or(q, |(_, rest)| rest);
    if text.is_empty() {
        return Err(invalid("the search text is empty".into()));
    }
    match forced.map(|(k, _)| k) {
        Some(SearchKind::Address) => address(text)
            .map(|v| (SearchKind::Address, v))
            .ok_or_else(|| invalid(format!("{text} is not an address"))),
        Some(SearchKind::Prefix) => prefix(text)
            .map(|v| (SearchKind::Prefix, v))
            .ok_or_else(|| invalid(format!("{text} is not a prefix <address>/<length>"))),
        Some(SearchKind::Mac) => mac(text)
            .map(|v| (SearchKind::Mac, v))
            .ok_or_else(|| invalid(format!("{text} is not a MAC address"))),
        Some(k) => Ok((k, text.to_string())),
        None => Ok(address(text)
            .map(|v| (SearchKind::Address, v))
            .or_else(|| prefix(text).map(|v| (SearchKind::Prefix, v)))
            .or_else(|| mac(text).map(|v| (SearchKind::Mac, v)))
            .unwrap_or_else(|| (SearchKind::Text, text.to_string()))),
    }
}

/// The filters of a search on the columns of a table: the column, the op
/// and the value. A next hop of an address is `in_prefix` of the address
/// with its full length. A text compares with `contains` when `contains`
/// is true, else with the equal value.
fn search_filters(
    def: &TableDef,
    kind: SearchKind,
    value: &str,
    contains: bool,
) -> Vec<(&'static str, SearchOp, String)> {
    let text_op = if contains {
        SearchOp::Contains
    } else {
        SearchOp::Eq
    };
    let mut out = Vec::new();
    for c in def.columns {
        let s = c.semantic;
        let filter = match kind {
            SearchKind::Address => match s {
                "address" => Some((SearchOp::Eq, value.to_string())),
                "next_hop" => {
                    let width = if value.contains(':') { 128 } else { 32 };
                    Some((SearchOp::InPrefix, format!("{value}/{width}")))
                }
                "prefix"
                    if c.kind == ColumnType::Prefix && ["fib", "routes"].contains(&def.name) =>
                {
                    Some((SearchOp::Lpm, value.to_string()))
                }
                _ => None,
            },
            SearchKind::Prefix => ["address", "next_hop", "prefix"]
                .contains(&s)
                .then(|| (SearchOp::InPrefix, value.to_string())),
            SearchKind::Mac => (s == "mac").then(|| (SearchOp::Eq, value.to_string())),
            SearchKind::Device => (s == "device").then(|| (text_op, value.to_string())),
            SearchKind::Text => TEXT_SEMANTICS
                .contains(&s)
                .then(|| (text_op, value.to_string())),
        };
        if let Some((op, v)) = filter {
            out.push((c.name, op, v));
        }
    }
    out
}

/// The groups of a search: one for each table with a matching row, in the
/// order of the catalog, with the filters that match and the first
/// [`SEARCH_ROWS`] rows in key order. The filters of each device of
/// `devices` compare its name with the device columns.
fn search_groups(
    t: &Loaded,
    kind: SearchKind,
    value: &str,
    contains: bool,
    devices: &[String],
    allowed: &impl Fn(&str) -> bool,
) -> Result<Vec<SearchGroup>, QueryError> {
    let mut groups = Vec::new();
    for d in table::TABLES {
        if !allowed(d.name) {
            continue;
        }
        let mut filters = search_filters(d, kind, value, contains);
        for device in devices {
            for f in search_filters(d, SearchKind::Device, device, false) {
                if !filters.contains(&f) {
                    filters.push(f);
                }
            }
        }
        if filters.is_empty() {
            continue;
        }
        let selection = Selection {
            columns: Some(
                filters
                    .iter()
                    .map(|(name, _, _)| (*name).to_string())
                    .collect(),
            ),
            ..Default::default()
        };
        let f = selected_frame(t, d, Some(&selection))?;
        if f.is_empty() {
            continue;
        }
        let mut all: Vec<u32> = Vec::new();
        let mut matched = Vec::new();
        for (column, op, v) in filters {
            let rows = if op == SearchOp::Lpm {
                frame::lpm_matching(d, f, column, &v)
            } else {
                let mut sel = Selection::default();
                match op {
                    SearchOp::Eq => {
                        sel.filters.insert(column.to_string(), vec![v.clone()]);
                    }
                    SearchOp::Contains => {
                        sel.typed.insert(format!("{column}.contains"), v.clone());
                    }
                    _ => {
                        sel.typed.insert(format!("{column}.in_prefix"), v.clone());
                    }
                }
                frame::matching(d, f, &sel)
            }
            .map_err(|e| QueryError::new(ErrorCode::Internal, e))?;
            if rows.is_empty() {
                continue;
            }
            matched.push(SearchFilter {
                column: column.to_string(),
                op,
                value: v,
                rows: rows.len(),
            });
            all.extend(rows);
        }
        if matched.is_empty() {
            continue;
        }
        all.sort_unstable();
        all.dedup();
        groups.push(SearchGroup {
            table: d.name.to_string(),
            filters: matched,
            total: all.len(),
            columns: d.columns.iter().map(|c| c.name.to_string()).collect(),
            rows: frame::rows_json(frame(t, d)?, &all[..all.len().min(SEARCH_ROWS)]),
        });
    }
    Ok(groups)
}

/// The devices of the store snapshot of a twin whose manifest has the
/// other name `name`, in name order.
fn other_name_devices(t: &Loaded, name: &str) -> Vec<String> {
    let Some(s) = &t.source else {
        return Vec::new();
    };
    s.snapshot
        .devices
        .iter()
        .filter(|(_, m)| m.other_names.iter().any(|n| n == name))
        .map(|(d, _)| d.clone())
        .collect()
}

/// The search of all tables of a twin. The kind of the text decides the
/// columns and the filters. A text of the kind `device` or `text` compares
/// with the equal value, and with `contains` when no table has an equal
/// value. A text of the kind `device` or `text` that is an other name of a
/// device of the store snapshot also compares the device columns with the
/// name of that device.
pub fn search(topology: &str, t: &Loaded, q: &str) -> Result<SearchOut, QueryError> {
    search_permitted(topology, t, q, |_| true)
}

/// Match exact values and then substrings within the visible catalogue.
pub fn search_permitted(
    topology: &str,
    t: &Loaded,
    q: &str,
    allowed: impl Fn(&str) -> bool,
) -> Result<SearchOut, QueryError> {
    let (kind, value) = search_kind(q)?;
    let devices = match kind {
        SearchKind::Device | SearchKind::Text => other_name_devices(t, &value),
        _ => Vec::new(),
    };
    let mut groups = search_groups(t, kind, &value, false, &devices, &allowed)?;
    if groups.is_empty() && matches!(kind, SearchKind::Device | SearchKind::Text) {
        groups = search_groups(t, kind, &value, true, &devices, &allowed)?;
    }
    Ok(SearchOut {
        rsim_json: VERSION,
        kind: "search".into(),
        topology: topology.to_string(),
        twin: t.identity.clone(),
        q: q.trim().to_string(),
        text_kind: kind,
        groups,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rsim_contract::table::Selection;
    use rsim_contract::twin::TwinJson;
    use serde_json::{Value, json};

    use super::utc_time;
    use crate::commands::Loaded;

    fn bgp_columns(summary: Value) -> BTreeMap<&'static str, Value> {
        use rsim_ingest::{bgp, bgp_peers, read_json, source::SourceFile, vyos};
        let config = json!({"protocols":{"bgp":{"system-as":"64500","neighbor":{
            "192.0.2.2":{"remote-as":"64501","address-family":{"ipv4-unicast":{},"ipv6-unicast":{}}}
        }}}});
        let cfg = vyos::read(&read_json(config.to_string().as_bytes()).unwrap());
        let data = bgp::vyos(bgp::Answer::Fresh(
            summary.to_string().as_bytes(),
            "a/bgp_sessions",
        ));
        let peers = bgp_peers::facts(
            "a",
            SourceFile::new("a/config"),
            &cfg.bgp,
            &data,
            &Default::default(),
        );
        assert_eq!(peers.len(), 1);
        let schema = rsim_contract::table::table("bgp-sessions").unwrap();
        let row = super::bgp_row(&peers[0], None, None, &[]);
        let simulated = rsim_ingest::control::Session {
            device: "a".into(),
            vrf: "default".into(),
            peer: "192.0.2.2".parse().unwrap(),
            far: None,
            state: rsim_ingest::control::SessionState::Down,
            cause: "interface down".into(),
            layer: true,
        };
        use rsim_ingest::bgp_routes::{Capture, Command, Coverage, Direction};
        let raw = b"NEIGHBOR: default 192.0.2.2 received-routes\nTotal number of prefixes 0\n";
        let tables =
            rsim_ingest::bgp_routes::read("iosxe", bgp::Answer::Fresh(raw, "a/bgp_routes"));
        assert_eq!(tables.len(), 1);
        let table = &tables[0];
        assert_eq!(table.direction, Direction::Received);
        let coverage = Coverage {
            cycle: Some(1),
            collected_at: Some(2),
            requested: Some(rsim_store::CaptureBgp::All),
            capture: Capture::Fresh(rsim_core::SourceSpan::new("a/bgp_routes", 1, 2)),
            commands: vec![Command {
                vrf: table.vrf.clone(),
                peer: table.peer,
                family: table.command_family(),
                direction: table.direction,
                outcome: table.outcome,
                paths: table.rows.len(),
                detail: None,
            }],
        };
        let observed = super::bgp_row(&peers[0], None, Some(&coverage), &[&coverage.commands[0]]);
        let observations: BTreeMap<_, _> = schema
            .columns
            .iter()
            .map(|c| c.name)
            .zip(observed)
            .collect();
        assert_eq!(observations["route_capture_mode"], "all");
        assert_eq!(observations["route_section"], "fresh");
        assert_eq!(
            observations["route_commands"],
            json!(["ipv4-unicast received-routes complete-empty 0"])
        );
        let forecast = super::bgp_row(&peers[0], Some(&simulated), None, &[]);
        assert_eq!(forecast[..row.len() - 3], row[..row.len() - 3]);
        assert_eq!(forecast[row.len() - 3], json!("down"));
        assert_eq!(forecast[row.len() - 2], json!("interface down"));
        assert_eq!(
            forecast[row.len() - 1],
            json!(peers[0].session_consensus().map(|state| !state))
        );
        assert_eq!(row.len(), schema.columns.len());
        schema.columns.iter().map(|c| c.name).zip(row).collect()
    }

    #[test]
    fn bgp_session_row_needs_consensus_and_complete_counts() {
        crate::cases::check!(
            bgp_session_row_needs_consensus_and_complete_counts_case,
            bgp_session_row_checked_totals_are_independent,
        );
    }

    fn bgp_session_row_needs_consensus_and_complete_counts_case() {
        let v4 = json!({"peers":{"192.0.2.2":{"state":"Established","pfxRcd":5,"pfxSnt":6}}});
        let missing = bgp_columns(json!({"ipv4Unicast":v4}));
        assert_eq!(missing["state"], json!(["Established"]));
        for key in ["established", "prefixes_received", "prefixes_sent"] {
            assert!(missing[key].is_null(), "{key} {missing:?}");
        }
        let v6 = json!({"peers":{"192.0.2.2":{"state":"Idle"}}});
        let mixed = bgp_columns(json!({"ipv4Unicast":v4,"ipv6Unicast":v6}));
        assert_eq!(mixed["state"], json!(["Established", "Idle"]));
        assert!(mixed["established"].is_null());
        let v6 = json!({"peers":{"192.0.2.2":{"state":"Established","pfxRcd":0}}});
        let partial = bgp_columns(json!({"ipv4Unicast":v4,"ipv6Unicast":v6}));
        assert_eq!(partial["established"], json!(true));
        assert_eq!(partial["prefixes_received"], json!(5));
        assert!(partial["prefixes_sent"].is_null());
    }

    fn bgp_session_row_checked_totals_are_independent() {
        let data = bgp_columns(json!({
            "ipv4Unicast":{"peers":{"192.0.2.2":{"state":"Established","pfxRcd":1,"pfxSnt":2}}},
            "ipv6Unicast":{"peers":{"192.0.2.2":{"state":"Established","pfxRcd":u64::MAX,"pfxSnt":5}}}
        }));
        assert!(data["prefixes_received"].is_null());
        assert_eq!(data["prefixes_sent"], json!(7));
        assert_eq!(data["established"], json!(true));
    }

    #[test]
    fn bgp_session_row_counts_each_peer_family_once_and_keeps_each_source() {
        use rsim_ingest::{bgp, bgp_peers, read_json, source::SourceFile, vyos};
        let config = json!({"protocols":{"bgp":{"system-as":"64500","neighbor":{
            "2001:db8::2":{"remote-as":"64501","address-family":{"ipv6-unicast":{}}}
        }}}});
        let cfg = vyos::read(&read_json(config.to_string().as_bytes()).unwrap());
        for (alias, expected) in [(7, json!(7)), (5, Value::Null)] {
            let summary = json!({"ipv6Unicast":{"peers":{
                "2001:db8::2":{"state":"Established","pfxRcd":7,"pfxSnt":9},
                "2001:db8:0:0:0:0:0:2":{"state":"Established","pfxRcd":alias,"pfxSnt":9}
            }}});
            let data = bgp::vyos(bgp::Answer::Fresh(
                summary.to_string().as_bytes(),
                "a/bgp_sessions",
            ));
            let mut peers = bgp_peers::facts(
                "a",
                SourceFile::new("a/config"),
                &cfg.bgp,
                &data,
                &Default::default(),
            );
            assert_eq!(peers.len(), 1);
            let f = &mut peers[0];
            assert_eq!(f.sessions.len(), 2);
            assert_ne!(f.sessions[0].span, f.sessions[1].span);
            let schema = rsim_contract::table::table("bgp-sessions").unwrap();
            for _ in 0..2 {
                let row = super::bgp_row(f, None, None, &[]);
                let columns: BTreeMap<_, _> =
                    schema.columns.iter().map(|c| c.name).zip(row).collect();
                assert_eq!(columns["prefixes_received"], expected);
                assert_eq!(columns["prefixes_sent"], json!(9));
                assert_eq!(columns["established"], json!(true));
                let spans = columns["provenance"].as_array().unwrap();
                for sample in &f.sessions {
                    assert!(spans.contains(&json!(format!(
                        "a/bgp_sessions:{}-{}",
                        sample.span.first_line, sample.span.last_line
                    ))));
                }
                f.sessions.reverse();
            }
        }
    }

    fn loaded(twin: rsim_engine::Twin, name: &str) -> Loaded {
        Loaded {
            twin,
            identity: TwinJson::builtin(name).unwrap(),
            coverage: BTreeMap::new(),
            bgp: BTreeMap::new(),
            facts: BTreeMap::new(),
            seen: Vec::new(),
            fabric: BTreeMap::new(),
            mtu: BTreeMap::new(),
            guard: BTreeMap::new(),
            unguarded: BTreeMap::new(),
            validation: Default::default(),
            ospf_guard: BTreeMap::new(),
            guests: Vec::new(),
            tables: Default::default(),
            source: None,
            previews: Vec::new(),
            control: Default::default(),
            links: Default::default(),
            channels: Default::default(),
            member_links: Default::default(),
            scenario_base: Default::default(),
        }
    }

    fn sdwan_paths(t: &Loaded) -> Vec<Vec<Value>> {
        super::show("sdwan", t, "sdwan-paths", &Selection::default())
            .unwrap()
            .rows
    }

    #[test]
    fn each_tunnel_of_a_tunnel_selection_is_a_row_with_its_far_end_and_its_state() {
        let twin = rsim_topologies::sdwan_site(rsim_topologies::SdwanOpts {
            private_tunnel: rsim_functions::TunnelState::Down,
            ..Default::default()
        })
        .build()
        .expect("the twin builds");
        let rows = sdwan_paths(&loaded(twin, "sdwan"));
        let row = |device: &str,
                   far: &str,
                   link: &str,
                   transport: &str,
                   peer: &str,
                   state: Option<&str>| {
            let line = if link == "wan1" { 23 } else { 24 };
            json!([
                device,
                format!("{device}/sdwan/select/0/{far}"),
                0,
                format!("{link}~{far}:{link}"),
                link,
                transport,
                peer,
                far,
                link,
                state,
                null,
                null,
                [format!("{device}.conf:{line}-{line}")],
            ])
        };
        let want = vec![
            row(
                "branch1",
                "hub1",
                "wan1",
                "public",
                "203.0.113.1",
                Some("up"),
            ),
            row(
                "branch1",
                "hub1",
                "wan2",
                "mpls",
                "172.16.9.1",
                Some("down"),
            ),
            row(
                "hub1",
                "branch1",
                "wan1",
                "public",
                "198.51.100.1",
                Some("up"),
            ),
            row("hub1", "branch1", "wan2", "mpls", "172.16.1.1", Some("up")),
        ];
        let got: Vec<Value> = rows.into_iter().map(Value::from).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn a_twin_with_no_sdwan_has_no_sdwan_path() {
        let twin = rsim_topologies::builtin("leaf-spine").unwrap();
        assert!(sdwan_paths(&loaded(twin, "leaf-spine")).is_empty());
    }

    #[test]
    fn a_time_prints_as_its_utc_date_and_time() {
        assert_eq!(utc_time(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_time(951_782_400_000), "2000-02-29T00:00:00Z");
        assert_eq!(utc_time(1_700_000_000_999), "2023-11-14T22:13:20Z");
        assert_eq!(utc_time(4_107_542_399_000), "2100-02-28T23:59:59Z");
    }
}
