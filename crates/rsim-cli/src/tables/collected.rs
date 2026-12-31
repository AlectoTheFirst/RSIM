//! The tables of the collected state: the frame of the rows of each device,
//! shared by the twins that hold the same rows, and the join columns.
//!
//! The rows of 1 device in 1 table are a frame of their own (a part), with
//! the key `PartKey`: the store folder, the table, the device and the
//! place of its rows in each store table. A twin holds the parts of its
//! tables, and a process-wide map holds a weak reference to each part, so
//! a twin of a newer snapshot builds only the parts of the devices whose
//! rows changed. The frame of the table is the parts in the key order of
//! their devices. The join columns are filled for each twin after that,
//! from the facts of all devices, so a change of 1 device changes the join
//! columns of the rows of other devices.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use arrow_array::RecordBatch;
use rayon::prelude::*;
use rsim_contract::table::{Selection, TableDef};
use rsim_functions::{Egress, Ingress, PortEgress, PortIngress};
use rsim_ingest::nxos::names::{Names, vendor_types};

use super::{Owned, key_text, rows_of, store_value, twin_links};
use crate::commands::Loaded;
use crate::frame::{self, Cell, Frame, FrameBuilder};

/// The place of the rows of 1 device in 1 table: the store folder, the
/// table, the device, and for each store table of the table its name, the
/// cycle of its file, the schema version, the first row and the number of
/// rows.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PartKey {
    store: PathBuf,
    table: &'static str,
    device: String,
    text_rib: Option<TextRib>,
    stale: BTreeSet<String>,
    rows: Vec<(&'static str, u64, u32, u64, u64)>,
}

/// Text RIBs have no Arrow table. Pin the exact usable observations
/// and include the platform in the identity of the cached part.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct TextRib {
    vendor: String,
    blobs: Vec<(&'static str, rsim_store::Hash)>,
}

impl TextRib {
    fn of(m: &rsim_store::DeviceManifest) -> Option<Self> {
        if !matches!(m.vendor.as_str(), "iosxe" | "iosxr") {
            return None;
        }
        let blobs: Vec<_> = ["rib", "rib_global"]
            .into_iter()
            .filter_map(|name| {
                let entry = m.section(name)?;
                if entry.status != rsim_store::SectionStatus::Fresh {
                    return None;
                }
                Some((name, entry.blob?))
            })
            .collect();
        (!blobs.is_empty()).then(|| Self {
            vendor: m.vendor.clone(),
            blobs,
        })
    }

    fn append(
        &self,
        device: &str,
        store: &rsim_store::Store,
        out: &mut FrameBuilder,
    ) -> Result<(), String> {
        let mut sections = BTreeMap::new();
        for (name, blob) in &self.blobs {
            let bytes = store.read_blob(blob).map_err(|e| e.to_string())?;
            let file = format!("{device}/{name}@{:.12}", blob.to_string());
            sections.insert(name.to_string(), (bytes, file));
        }
        let names = Names::default();
        let rib = match self.vendor.as_str() {
            "iosxe" => rsim_ingest::iosxe::state::read(&sections, &names).l3.rib,
            "iosxr" => rsim_ingest::iosxr::state::read(&sections, &names).rib,
            _ => unreachable!(),
        };
        if let Some(Ok(rib)) = rib {
            for path in rib.paths {
                out.push_values(&[
                    serde_json::json!(device),
                    serde_json::json!(path.vrf),
                    serde_json::json!(path.prefix.to_string()),
                    serde_json::json!(path.protocol),
                    serde_json::json!(!path.backup),
                    serde_json::json!(path.distance),
                    serde_json::json!(path.metric),
                    serde_json::json!(path.gateway),
                    serde_json::json!(path.interface),
                    serde_json::Value::Null,
                    serde_json::Value::Null,
                    serde_json::json!(super::spans(&[path.span])),
                ]);
            }
        }
        Ok(())
    }
}

/// The rows of each device in each store table of a table, by the name of
/// the store table.
type StoreRows = Vec<(&'static str, Vec<(String, RecordBatch)>)>;

struct Scope {
    devices: Vec<String>,
    frame: Arc<Frame>,
}

/// Retain just the last device selection of each collected table. The
/// frame shares its raw parts with every other selection and snapshot.
#[derive(Default)]
pub(super) struct Scopes(Mutex<HashMap<&'static str, Scope>>);

impl Scopes {
    pub(super) fn get(
        &self,
        t: &Loaded,
        def: &'static TableDef,
        ids: BTreeSet<&str>,
    ) -> Result<Arc<Frame>, String> {
        let lock = || self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(scope) = lock().get(def.name)
            && scope
                .devices
                .iter()
                .map(String::as_str)
                .eq(ids.iter().copied())
        {
            return Ok(Arc::clone(&scope.frame));
        }
        let frame = Arc::new(build(t, def, Some(&ids))?.0);
        let devices = ids.into_iter().map(str::to_string).collect();
        lock().insert(
            def.name,
            Scope {
                devices,
                frame: Arc::clone(&frame),
            },
        );
        Ok(frame)
    }
}

#[cfg(test)]
thread_local! {
    static BATCH_PROBES:std::cell::Cell<usize>=const {std::cell::Cell::new(0)};
}

/// Keep empty tables and multiple batches in their original schema and
/// row order. Index only the devices missing from this snapshot's cache.
fn index_batches<'a>(
    missing: &BTreeSet<&'a str>,
    tables: StoreRows,
) -> BTreeMap<&'a str, StoreRows> {
    let mut by_device: BTreeMap<&str, StoreRows> = missing
        .iter()
        .map(|&id| {
            (
                id,
                tables.iter().map(|(name, _)| (*name, Vec::new())).collect(),
            )
        })
        .collect();
    for (index, (_, batches)) in tables.into_iter().enumerate() {
        for (device, batch) in batches {
            #[cfg(test)]
            BATCH_PROBES.set(BATCH_PROBES.get() + 1);
            if let Some(own) = by_device.get_mut(device.as_str()) {
                own[index].1.push((device, batch));
            }
        }
    }
    by_device
}

#[test]
fn indexing_cold_batches_probes_once_per_batch_including_duplicates_and_missing_devices() {
    let ids: Vec<_> = (0..10_000).map(|id| format!("device-{id:05}")).collect();
    let missing = ids.iter().map(String::as_str).collect();
    let empty = RecordBatch::new_empty(Arc::new(arrow_schema::Schema::empty()));
    let mut batches: Vec<_> = ids
        .iter()
        .skip(1)
        .rev()
        .map(|d| (d.clone(), empty.clone()))
        .collect();
    batches.push((ids[1].clone(), empty.clone()));
    batches.push(("outside".into(), empty));
    BATCH_PROBES.set(0);
    let out = index_batches(&missing, vec![("links", batches), ("addresses", vec![])]);
    assert_eq!(BATCH_PROBES.get(), 10_001);
    assert_eq!(out.len(), 10_000);
    for ((id, tables), want) in out.iter().zip(&ids) {
        assert_eq!(*id, want);
        assert_eq!(tables[0].0, "links");
        let count = if want == &ids[0] {
            0
        } else if want == &ids[1] {
            2
        } else {
            1
        };
        assert_eq!(tables[0].1.len(), count);
        assert!(tables[0].1.iter().all(|(device, _)| device == want));
        assert_eq!(tables[1].0, "addresses");
        assert!(tables[1].1.is_empty());
    }
}

/// The far ends of the links of the twin, by device and interface: the
/// peer device and the peer interface, if the far end has one.
type Peers = HashMap<(String, String), BTreeSet<(String, Option<String>)>>;

/// The parts that a twin holds, by their key.
fn parts() -> &'static Mutex<HashMap<PartKey, Weak<Frame>>> {
    static PARTS: OnceLock<Mutex<HashMap<PartKey, Weak<Frame>>>> = OnceLock::new();
    PARTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The frame of a table of the collected state, with the parts that it is
/// made of. A twin with no store has no rows.
pub(super) fn build(
    t: &Loaded,
    def: &'static TableDef,
    only: Option<&BTreeSet<&str>>,
) -> Result<(Frame, Vec<Arc<Frame>>), String> {
    let Some(src) = &t.source else {
        let mut f = FrameBuilder::new(def).finish(&key_text);
        defer_joins(def, &mut f);
        return Ok((f, Vec::new()));
    };
    let schemas = def
        .collected
        .iter()
        .map(|n| rsim_store::table(n).ok_or_else(|| format!("{n} is not a store table")))
        .collect::<Result<Vec<_>, _>>()?;
    // The devices with rows, in the key order of the device.
    let mut devices: Vec<(String, PartKey)> = Vec::new();
    let selected = |d: &str| only.is_none_or(|ids| ids.contains(d));
    for (device, m) in &src.snapshot.devices {
        if !selected(device) {
            continue;
        }
        let rows: Vec<_> = schemas
            .iter()
            .filter_map(|s| {
                m.tables
                    .get(s.name)
                    .map(|r| (s.name, r.cycle, r.version, r.first_row, r.rows))
            })
            .collect();
        let text_rib = if def.name == "routes" && rows.is_empty() {
            TextRib::of(m)
        } else {
            None
        };
        if rows.is_empty() && text_rib.is_none() {
            continue;
        }
        let key = PartKey {
            text_rib,
            store: src.store.dir().to_path_buf(),
            table: def.name,
            device: device.clone(),
            // The store can retain the same rows when a section fails.
            // Every collected table excludes stale rows in rows_of.
            stale: rsim_ingest::collected::stale_blobs(&src.snapshot, device),
            rows,
        };
        devices.push((key_text(device).unwrap_or_else(|| device.clone()), key));
    }
    devices.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.device.cmp(&b.1.device)));
    let read = |keep: &dyn Fn(&str) -> bool| -> Result<StoreRows, String> {
        schemas
            .iter()
            .map(|s| {
                src.store
                    .read_table_of(&src.snapshot, s, keep)
                    .map(|b| (s.name, b))
                    .map_err(|e| e.to_string())
            })
            .collect()
    };
    if devices.windows(2).any(|w| w[0].0 == w[1].0) {
        // 2 devices with the same key text: the rows of all devices in 1
        // frame, in the key order of the rows.
        let mut b = FrameBuilder::new(def);
        rows_of(&src.snapshot, def, &read(&selected)?, &mut b);
        for (_, k) in &devices {
            if let Some(rib) = &k.text_rib {
                rib.append(&k.device, &src.store, &mut b)?;
            }
        }
        let mut f = b.finish(&key_text);
        defer_joins(def, &mut f);
        return Ok((f, Vec::new()));
    }
    let mut held: Vec<Option<Arc<Frame>>> = {
        let map = parts().lock().unwrap_or_else(|e| e.into_inner());
        devices
            .iter()
            .map(|(_, k)| map.get(k).and_then(Weak::upgrade))
            .collect()
    };
    let missing: BTreeSet<&str> = devices
        .iter()
        .zip(&held)
        .filter(|(_, h)| h.is_none())
        .map(|((_, k), _)| k.device.as_str())
        .collect();
    if !missing.is_empty() {
        let tables = read(&|d| missing.contains(d))?;
        let by_device = index_batches(&missing, tables);
        let text: BTreeMap<_, _> = devices
            .iter()
            .filter_map(|(_, k)| Some((k.device.as_str(), k.text_rib.as_ref()?)))
            .collect();
        let built: BTreeMap<&str, Arc<Frame>> = by_device
            .into_par_iter()
            .map(|(d, own)| {
                let mut b = FrameBuilder::new(def);
                rows_of(&src.snapshot, def, &own, &mut b);
                if let Some(rib) = text.get(d) {
                    rib.append(d, &src.store, &mut b)?;
                }
                Ok((d, Arc::new(b.finish(&key_text))))
            })
            .collect::<Result<_, String>>()?;
        let mut map = parts().lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, w| w.strong_count() > 0);
        for ((_, k), h) in devices.iter().zip(held.iter_mut()) {
            if h.is_none() {
                let f = built[k.device.as_str()].clone();
                map.insert(k.clone(), Arc::downgrade(&f));
                *h = Some(f);
            }
        }
    }
    let held: Vec<Arc<Frame>> = held.into_iter().flatten().collect();
    let mut f = frame::shared(def, &held);
    defer_joins(def, &mut f);
    Ok((f, held))
}

/// The reason of a join that finds no value.
const NOT_FOUND: &str = "not_found";
/// The reason of a join that finds 2 or more values.
const AMBIGUOUS: &str = "ambiguous";

/// The one value of a set, or the reason of the join.
fn one<T: Clone + Ord>(set: Option<&BTreeSet<T>>) -> Result<T, &'static str> {
    match set.map(|s| (s.len(), s.first())) {
        Some((1, Some(v))) => Ok(v.clone()),
        Some((n, _)) if n > 1 => Err(AMBIGUOUS),
        _ => Err(NOT_FOUND),
    }
}

type Lookup<K, V = String> = HashMap<K, BTreeSet<V>>;
type Lazy<T> = OnceLock<Result<T, String>>;

#[derive(Default)]
struct Ports {
    peers: Peers,
    names: HashMap<String, Names>,
}

#[derive(Default)]
struct Links {
    devices: Lookup<String>,
    vlans: Lookup<(String, String), u64>,
}

/// Each index is local to one snapshot and built only for a requested join.
#[derive(Default)]
pub(super) struct Joins {
    ports: OnceLock<Ports>,
    hosts: OnceLock<Lookup<IpAddr>>,
    domains: OnceLock<Lookup<(String, u64)>>,
    links: Lazy<Links>,
    addresses: Lazy<Lookup<IpAddr>>,
    neighbours: Lazy<HashMap<String, Vec<String>>>,
    access: Lazy<Lookup<String, (String, String)>>,
}

/// The address of an `<address>/<length>` or of an address.
fn address_of(s: &str) -> Option<IpAddr> {
    s.split('/').next()?.parse().ok()
}

fn text(v: Owned) -> Option<String> {
    match v {
        Owned::Text(s) => Some(s),
        _ => None,
    }
}

impl Ports {
    fn build(t: &Loaded) -> Self {
        let mut j = Self::default();
        for l in twin_links(t) {
            if let (Some(d), Some(pd)) = (l.device, l.peer_device) {
                j.peers
                    .entry((d, l.interface))
                    .or_default()
                    .insert((pd, l.peer_interface));
            }
        }
        let Some(src) = &t.source else {
            return j;
        };
        let mut interfaces: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for f in t.functions() {
            let any: &dyn std::any::Any = f.as_ref();
            let name = if let Some(i) = any.downcast_ref::<Ingress>() {
                i.interface.to_string()
            } else if let Some(e) = any.downcast_ref::<Egress>() {
                e.interface.to_string()
            } else if let Some(p) = any.downcast_ref::<PortIngress>() {
                p.port.to_string()
            } else if let Some(p) = any.downcast_ref::<PortEgress>() {
                p.port.to_string()
            } else {
                continue;
            };
            if let Some(d) = f.device() {
                interfaces.entry(d.to_string()).or_default().insert(name);
            }
        }
        for (device, m) in &src.snapshot.devices {
            if let (Some(types), Some(names)) = (vendor_types(&m.vendor), interfaces.get(device)) {
                j.names.insert(
                    device.clone(),
                    Names::with_types(types, names.iter().map(String::as_str)),
                );
            }
        }
        j
    }

    fn interface(&self, device: &str, name: &str) -> String {
        self.names
            .get(device)
            .map_or_else(|| name.to_string(), |n| n.resolve(name))
    }
}

fn collect<T: Default>(
    t: &Loaded,
    table: &str,
    mut add: impl FnMut(&mut T, &str, &RecordBatch, usize),
) -> Result<T, String> {
    let mut out = T::default();
    let Some(src) = &t.source else {
        return Ok(out);
    };
    let schema = rsim_store::table(table).ok_or_else(|| format!("{table} is not a store table"))?;
    for (device, batch) in src
        .store
        .read_table(&src.snapshot, schema)
        .map_err(|e| e.to_string())?
    {
        let stale = rsim_ingest::collected::stale_blobs(&src.snapshot, &device);
        for row in 0..batch.num_rows() {
            if !super::stale_row(&stale, &batch, row) {
                add(&mut out, &device, &batch, row);
            }
        }
    }
    Ok(out)
}

impl Joins {
    fn ports(&self, t: &Loaded) -> &Ports {
        self.ports.get_or_init(|| Ports::build(t))
    }

    fn hosts(&self, t: &Loaded) -> &Lookup<IpAddr> {
        self.hosts.get_or_init(|| {
            let mut hosts = Lookup::new();
            for a in t.attachments() {
                hosts.entry(a.address).or_default().insert(a.host.clone());
            }
            hosts
        })
    }

    fn domains(&self, t: &Loaded) -> &Lookup<(String, u64)> {
        self.domains.get_or_init(|| {
            let mut domains = Lookup::new();
            for f in t.functions() {
                let any: &dyn std::any::Any = f.as_ref();
                if let (Some(p), Some(d)) = (any.downcast_ref::<PortIngress>(), f.device()) {
                    for (vlan, bd) in &p.tagged {
                        domains
                            .entry((d.to_string(), u64::from(*vlan)))
                            .or_default()
                            .insert(bd.to_string());
                    }
                }
            }
            domains
        })
    }

    fn links(&self, t: &Loaded) -> Result<&Links, String> {
        self.links
            .get_or_init(|| {
                collect(t, "links", |out: &mut Links, device, b, r| {
                    if let Some(mac) = text(store_value(b, "mac", r)) {
                        out.devices
                            .entry(mac.to_ascii_lowercase())
                            .or_default()
                            .insert(device.into());
                    }
                    if let Owned::Integer(v) = store_value(b, "vlan", r) {
                        let interface = text(store_value(b, "interface", r)).unwrap_or_default();
                        out.vlans
                            .entry((device.into(), interface))
                            .or_default()
                            .insert(v);
                    }
                })
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    fn addresses(&self, t: &Loaded) -> Result<&Lookup<IpAddr>, String> {
        self.addresses
            .get_or_init(|| {
                collect(t, "addresses", |out: &mut Lookup<IpAddr>, device, b, r| {
                    if let Some(a) = text(store_value(b, "prefix", r))
                        .as_deref()
                        .and_then(address_of)
                    {
                        out.entry(a).or_default().insert(device.into());
                    }
                })
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    fn neighbours(&self, t: &Loaded) -> Result<&HashMap<String, Vec<String>>, String> {
        self.neighbours
            .get_or_init(|| {
                let addresses = collect(t, "neighbours", |out: &mut Lookup<String>, _, b, r| {
                    if let (Some(ip), Some(mac)) = (
                        text(store_value(b, "ip", r)),
                        text(store_value(b, "mac", r)),
                    ) {
                        out.entry(mac.to_ascii_lowercase()).or_default().insert(ip);
                    }
                })?;
                // The same MAC can occur on many ports. Keep one ordered
                // list per MAC that each of those rows can borrow.
                Ok(addresses
                    .into_iter()
                    .map(|(mac, ips)| (mac, ips.into_iter().collect()))
                    .collect())
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    fn access(&self, t: &Loaded) -> Result<&Lookup<String, (String, String)>, String> {
        self.access
            .get_or_init(|| {
                let ports = self.ports(t);
                collect(
                    t,
                    "mac_table",
                    |out: &mut Lookup<String, (String, String)>, device, b, r| {
                        if let (Some(mac), Some(port)) = (
                            text(store_value(b, "mac", r)),
                            text(store_value(b, "port", r)),
                        ) {
                            let key = (device.to_string(), ports.interface(device, &port));
                            if !ports.peers.contains_key(&key) {
                                out.entry(mac.to_ascii_lowercase()).or_default().insert(key);
                            }
                        }
                    },
                )
            })
            .as_ref()
            .map_err(Clone::clone)
    }
}

fn defer_joins(def: &TableDef, f: &mut Frame) {
    if let Some((_, names)) = super::JOINED.iter().find(|(n, _)| *n == def.name) {
        for (i, c) in def.columns.iter().enumerate() {
            if names.contains(&c.name) {
                f.defer_join(i);
            }
        }
    }
}

/// The value of a join for a row, or its reason; none for a row with no
/// input to the join.
type Join<T = String> = Option<Result<T, &'static str>>;

fn cell<'a>(v: &'a Result<String, &'static str>) -> Cell<'a> {
    v.as_deref().map_or(Cell::Null, Cell::Text)
}

fn reason<'a>(v: &'a Result<String, &'static str>) -> Cell<'a> {
    v.as_ref().err().map_or(Cell::Null, |r| Cell::Text(r))
}

/// Fills the columns `value` and `reason` of a frame from 1 join for each
/// row; a row with no input to the join has both null.
fn fill2(f: &Frame, def: &TableDef, value: &str, why: &str, rows: &[Join]) {
    let (v, w) = (
        def.columns.iter().position(|c| c.name == value),
        def.columns.iter().position(|c| c.name == why),
    );
    let (Some(v), Some(w)) = (v, w) else {
        return;
    };
    f.join(def, v, |r| rows[r].as_ref().map_or(Cell::Null, cell));
    f.join(def, w, |r| rows[r].as_ref().map_or(Cell::Null, reason));
}

/// Fills the join columns of a frame of a collected table.
pub(super) fn fill_joins(
    t: &Loaded,
    def: &'static TableDef,
    f: &Frame,
    selection: Option<&Selection>,
) -> Result<(), String> {
    let Some((_, joined)) = super::JOINED.iter().find(|(n, _)| *n == def.name) else {
        return Ok(());
    };
    let j = &t.tables.joins;
    let col = |name: &str| def.columns.iter().position(|c| c.name == name);
    let needed = |columns: &[&str]| {
        columns.iter().any(|&name| {
            col(name).is_some_and(|i| f.needs_join(i))
                && selection.is_none_or(|sel| {
                    sel.columns
                        .as_ref()
                        .is_none_or(|cs| cs.iter().any(|c| c == name))
                        || sel.filters.contains_key(name)
                        || sel
                            .typed
                            .keys()
                            .any(|k| k.rsplit_once('.').is_some_and(|(c, _)| c == name))
                        || sel
                            .sort
                            .iter()
                            .flatten()
                            .any(|c| c.strip_prefix('-').unwrap_or(c) == name)
                })
        })
    };
    if !needed(joined) {
        return Ok(());
    }
    if f.is_empty() {
        for name in *joined {
            if let Some(i) = col(name) {
                f.join(def, i, |_| Cell::Null);
            }
        }
        return Ok(());
    }
    let text_of =
        |f: &Frame, name: &str, r: usize| col(name).and_then(|c| f.text(r, c)).map(str::to_string);
    let n = f.len();
    let device = |r| text_of(f, "device", r).unwrap_or_default();
    let peer = |f: &Frame, port: &str| -> (Vec<Join>, Vec<Join>) {
        let j = j.ports(t);
        let found: Vec<Join<(String, Option<String>)>> = (0..n)
            .map(|r| {
                let p = j.interface(&device(r), &text_of(f, port, r)?);
                Some(one(j.peers.get(&(device(r), p))))
            })
            .collect();
        let devices = found
            .iter()
            .map(|x| x.as_ref().map(|x| x.clone().map(|(d, _)| d)))
            .collect();
        let interfaces = found
            .iter()
            .map(|x| {
                x.as_ref().map(|x| match x {
                    Ok((_, Some(i))) => Ok(i.clone()),
                    Ok((_, None)) => Err(NOT_FOUND),
                    Err(e) => Err(*e),
                })
            })
            .collect();
        (devices, interfaces)
    };
    match def.name {
        "interfaces" | "mac"
            if needed(&["peer_device", "peer_interface", "peer_device_reason"]) =>
        {
            let port = if def.name == "mac" {
                "port"
            } else {
                "interface"
            };
            let (d, i) = peer(f, port);
            fill_peer(f, def, &d, &i);
        }
        _ => {}
    }
    match def.name {
        "mac" => {
            let vlan = col("vlan");
            let mac = std::cell::LazyCell::new(|| {
                (0..n)
                    .map(|r| Some(f.text(r, col("mac")?)?.to_ascii_lowercase()))
                    .collect::<Vec<_>>()
            });
            if needed(&["host", "host_reason"]) {
                let mac_devices = &j.links(t)?.devices;
                let mac_addresses = j.neighbours(t)?;
                let address_devices = j.addresses(t)?;
                let address_hosts = j.hosts(t);
                let host: Vec<Join> = (0..n)
                    .map(|r| {
                        let m = mac[r].as_deref()?;
                        let by_mac = one(mac_devices.get(m));
                        if by_mac != Err(NOT_FOUND) {
                            return Some(by_mac);
                        }
                        let mut hosts = BTreeSet::new();
                        for a in mac_addresses.get(m).into_iter().flatten() {
                            if let Some(ip) = address_of(a) {
                                hosts.extend(
                                    address_devices.get(&ip).into_iter().flatten().cloned(),
                                );
                                hosts.extend(address_hosts.get(&ip).into_iter().flatten().cloned());
                            }
                        }
                        Some(one(Some(&hosts)))
                    })
                    .collect();
                fill2(f, def, "host", "host_reason", &host);
            }
            if needed(&["ip", "ip_reason"]) {
                let mac_addresses = j.neighbours(t)?;
                let ips: Vec<Option<&[String]>> = mac
                    .iter()
                    .map(|m| mac_addresses.get(m.as_deref()?).map(Vec::as_slice))
                    .collect();
                if let (Some(c), Some(w)) = (col("ip"), col("ip_reason")) {
                    f.join(def, c, |r| ips[r].map_or(Cell::Null, Cell::List));
                    f.join(def, w, |r| {
                        if mac[r].is_some() && ips[r].is_none() {
                            Cell::Text(NOT_FOUND)
                        } else {
                            Cell::Null
                        }
                    });
                }
            }
            if needed(&["bridge_domain", "bridge_domain_reason"]) {
                let domains = j.domains(t);
                let domain: Vec<Join> = (0..n)
                    .map(|r| {
                        let v = f.integer(r, vlan?)?;
                        Some(one(domains.get(&(device(r), v))))
                    })
                    .collect();
                fill2(f, def, "bridge_domain", "bridge_domain_reason", &domain);
            }
        }
        "arp" => {
            if needed(&["host", "host_reason"]) {
                let mac_devices = &j.links(t)?.devices;
                let address_devices = j.addresses(t)?;
                let address_hosts = j.hosts(t);
                let host: Vec<Join> = (0..n)
                    .map(|r| {
                        let ip = text_of(f, "ip", r).as_deref().and_then(address_of);
                        let mac = text_of(f, "mac", r).map(|m| m.to_ascii_lowercase());
                        if ip.is_none() && mac.is_none() {
                            return None;
                        }
                        let mut all = BTreeSet::new();
                        if let Some(ip) = ip {
                            all.extend(address_devices.get(&ip).into_iter().flatten().cloned());
                            all.extend(address_hosts.get(&ip).into_iter().flatten().cloned());
                        }
                        if let Some(mac) = mac {
                            all.extend(mac_devices.get(&mac).into_iter().flatten().cloned());
                        }
                        Some(one(Some(&all)))
                    })
                    .collect();
                fill2(f, def, "host", "host_reason", &host);
            }
            if needed(&["vlan", "vlan_reason"]) {
                let vlans = &j.links(t)?.vlans;
                let vlan: Vec<Join<u64>> = (0..n)
                    .map(|r| {
                        let i = text_of(f, "interface", r)?;
                        Some(one(vlans.get(&(device(r), i))))
                    })
                    .collect();
                if let (Some(c), Some(w)) = (col("vlan"), col("vlan_reason")) {
                    f.join(def, c, |r| match &vlan[r] {
                        Some(Ok(v)) => Cell::Integer(*v),
                        _ => Cell::Null,
                    });
                    f.join(def, w, |r| match &vlan[r] {
                        Some(Err(e)) => Cell::Text(e),
                        _ => Cell::Null,
                    });
                }
            }
            if needed(&["access_device", "access_port", "access_device_reason"]) {
                let ports = j.access(t)?;
                let access: Vec<Join<(String, String)>> = (0..n)
                    .map(|r| {
                        let m = text_of(f, "mac", r)?.to_ascii_lowercase();
                        Some(one(ports.get(&m)))
                    })
                    .collect();
                if let (Some(d), Some(p), Some(w)) = (
                    col("access_device"),
                    col("access_port"),
                    col("access_device_reason"),
                ) {
                    f.join(def, d, |r| match &access[r] {
                        Some(Ok((d, _))) => Cell::Text(d),
                        _ => Cell::Null,
                    });
                    f.join(def, p, |r| match &access[r] {
                        Some(Ok((_, p))) => Cell::Text(p),
                        _ => Cell::Null,
                    });
                    f.join(def, w, |r| match &access[r] {
                        Some(Err(e)) => Cell::Text(e),
                        _ => Cell::Null,
                    });
                }
            }
        }
        "routes" => {
            let address_devices = j.addresses(t)?;
            let hop: Vec<Join> = (0..n)
                .map(|r| {
                    let ip = address_of(&text_of(f, "next_hop", r)?)?;
                    Some(one(address_devices.get(&ip)))
                })
                .collect();
            fill2(f, def, "next_hop_device", "next_hop_device_reason", &hop);
        }
        _ => {}
    }
    Ok(())
}

/// Fills the columns `peer_device`, `peer_interface` and `peer_device_reason`.
fn fill_peer(f: &Frame, def: &TableDef, devices: &[Join], interfaces: &[Join]) {
    let col = |name: &str| def.columns.iter().position(|c| c.name == name);
    let (Some(d), Some(i), Some(w)) = (
        col("peer_device"),
        col("peer_interface"),
        col("peer_device_reason"),
    ) else {
        return;
    };
    f.join(def, d, |r| devices[r].as_ref().map_or(Cell::Null, cell));
    f.join(def, i, |r| match &devices[r] {
        Some(Ok(_)) => interfaces[r].as_ref().map_or(Cell::Null, cell),
        _ => Cell::Null,
    });
    f.join(def, w, |r| devices[r].as_ref().map_or(Cell::Null, reason));
}

#[test]
fn selective_mac_requests_share_only_matching_parts_and_keep_remote_addresses() {
    use super::{export, search_permitted, show};
    use rsim_test_support::fixture_store;
    use serde_json::json;

    let (root, _) = fixture_store::temporary();
    let dir = root.path().join("joins");
    fixture_store::write_mac_estate(&dir, 4, 20);
    let topology = format!("store:{}", dir.display());
    let t = crate::commands::load(&topology).unwrap();
    let query = |device: &str| Selection {
        filters: BTreeMap::from([("device".into(), vec![device.into()])]),
        columns: Some(vec![
            "device".into(),
            "mac".into(),
            "ip".into(),
            "ip_reason".into(),
        ]),
        sort: Some(vec!["mac".into()]),
        ..Default::default()
    };
    let allowed = |name: &str| name == "mac";
    let search = |q| search_permitted(&topology, &t, q, allowed).unwrap();
    let mac = "mac:02:00:00:00:00:10";
    assert!(
        search_permitted(&topology, &t, mac, |_| false)
            .unwrap()
            .groups
            .is_empty()
    );
    assert!(t.tables.frames.iter().all(|v| v.get().is_none()));

    let mut scoped = query("switch1");
    scoped.columns = Some(vec!["mac".into()]);
    let result = show(&topology, &t, "mac", &scoped).unwrap();
    assert_eq!(result.total, 20);
    assert_eq!(t.tables.scopes.0.lock().unwrap()["mac"].frame.len(), 20);
    assert!(t.tables.frames.iter().all(|v| v.get().is_none()));
    assert!(search("mac:02:00:00:00:00:ff").groups.is_empty());
    assert_eq!(
        t.tables.frames.iter().filter(|v| v.get().is_some()).count(),
        1
    );
    let joins = &t.tables.joins;
    assert!(joins.neighbours.get().is_none());
    assert!(joins.ports.get().is_none());
    assert!(joins.addresses.get().is_none());
    assert!(joins.links.get().is_none());
    assert!(joins.hosts.get().is_none());
    assert!(joins.domains.get().is_none());

    for d in ["switch1", "switch3", "switch1"] {
        let q = query(d);
        let result = show(&topology, &t, "mac", &q).unwrap();
        assert_eq!(result.total, 20);
        for row in &result.rows[..10] {
            assert_eq!(
                json!(row),
                json!([d, "02:00:00:00:00:10", ["192.0.2.10", "2001:db8::10"], null])
            );
        }
        for row in &result.rows[10..] {
            assert_eq!(
                json!(row),
                json!([d, "02:00:00:00:00:11", null, "not_found"])
            );
        }
        assert_eq!(t.tables.scopes.0.lock().unwrap().len(), 1);
        assert!(joins.links.get().is_none());
        assert!(joins.hosts.get().is_none());
        for format in ["csv", "parquet"] {
            let (bytes, _) = export(&t, "mac", format, &q).unwrap();
            let def = super::def("mac").unwrap();
            let global = super::selected_frame(&t, def, Some(&q)).unwrap();
            let e = frame::export(def, global, &q).unwrap();
            let expected = if format == "csv" {
                frame::csv(global, &e)
            } else {
                frame::parquet(global, &e).unwrap()
            };
            assert_eq!(bytes, expected);
        }
    }
    assert!(
        show(&topology, &t, "mac", &query("other"))
            .unwrap()
            .rows
            .is_empty()
    );
    let found = search(mac);
    assert_eq!(found.groups.len(), 1);
    assert_eq!(found.groups[0].table, "mac");
    assert_eq!(found.groups[0].total, 40);
    assert!(joins.links.get().is_some());
}
