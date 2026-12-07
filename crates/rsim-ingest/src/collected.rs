//! The collected state of a device: the rows of the tables of the snapshot
//! store.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use arrow_array::cast::AsArray;
use arrow_array::types::UInt64Type;
use arrow_array::{Array, BooleanArray, PrimitiveArray, RecordBatch, StringArray};
use rsim_core::{Mac, Prefix, SourceSpan};
use rsim_store::{
    ADDRESSES, LINK_SPEEDS, LINKS, MAC_TABLE, NEIGHBOURS, ROUTES, Snapshot, Store, StoreError,
    TableSchema,
};

/// A value with a canonical text.
pub trait Canonical: FromStr + Copy {
    /// The canonical text of the value.
    fn canonical(&self) -> String;
}

impl Canonical for Prefix {
    fn canonical(&self) -> String {
        self.to_string()
    }
}

impl Canonical for IpAddr {
    fn canonical(&self) -> String {
        self.to_string()
    }
}

impl Canonical for Mac {
    fn canonical(&self) -> String {
        format!("{self:?}")
    }
}

/// A cell of a typed column: the value when the text of the cell is the
/// canonical text of the value, else the text. 2 cells are equal when their
/// texts are equal.
#[derive(Clone, PartialEq, Eq)]
pub enum Typed<T> {
    Value(T),
    Text(Box<str>),
}

impl<T: Canonical> Typed<T> {
    /// The cell of the text `text`.
    pub fn new(text: &str) -> Self {
        match text.parse::<T>() {
            Ok(v) if v.canonical() == text => Typed::Value(v),
            _ => Typed::Text(text.into()),
        }
    }

    /// The value that the text of the cell gives, `None` for a text that is
    /// not a value.
    pub fn value(&self) -> Option<T> {
        match self {
            Typed::Value(v) => Some(*v),
            Typed::Text(t) => t.parse().ok(),
        }
    }

    /// The text of the cell.
    pub fn text(&self) -> String {
        match self {
            Typed::Value(v) => v.canonical(),
            Typed::Text(t) => t.to_string(),
        }
    }
}

impl<T: Canonical> fmt::Display for Typed<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Typed::Value(v) => f.write_str(&v.canonical()),
            Typed::Text(t) => f.write_str(t),
        }
    }
}

impl<T: Canonical> fmt::Debug for Typed<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.text())
    }
}

impl<T: Canonical> From<&str> for Typed<T> {
    fn from(text: &str) -> Self {
        Typed::new(text)
    }
}

impl<T: Canonical> From<String> for Typed<T> {
    fn from(text: String) -> Self {
        Typed::new(&text)
    }
}

impl<T: Canonical> From<&String> for Typed<T> {
    fn from(text: &String) -> Self {
        Typed::new(text)
    }
}

impl<T: Canonical> PartialEq<str> for Typed<T> {
    fn eq(&self, other: &str) -> bool {
        match self {
            Typed::Value(v) => v.canonical() == other,
            Typed::Text(t) => &**t == other,
        }
    }
}

impl<T: Canonical> PartialEq<&str> for Typed<T> {
    fn eq(&self, other: &&str) -> bool {
        *self == **other
    }
}

/// An address of an interface, for example `192.0.2.1/24`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressRow {
    pub interface: Arc<str>,
    pub prefix: String,
    pub span: SourceSpan,
}

/// A route of the collected RIB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteRow {
    pub vrf: Arc<str>,
    pub prefix: Typed<Prefix>,
    pub protocol: Arc<str>,
    pub selected: bool,
    /// The next hop. An NX-OS next hop with a `%vrf` suffix is a text.
    pub next_hop: Option<Typed<IpAddr>>,
    pub interface: Option<Arc<str>>,
    /// The kind of the next hop of the column `kind`: `forward`,
    /// `blackhole`, `reject` or `unreachable`. `None` in a row whose source
    /// does not give it and in a row of a routes table of version 1.
    pub kind: Option<Arc<str>>,
    /// The administrative distance, `None` in a row that does not hold it.
    pub distance: Option<u64>,
    /// The metric, `None` in a row that does not hold it.
    pub metric: Option<u64>,
    pub span: SourceSpan,
}

/// An entry of the ARP or the IPv6 neighbour table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeighbourRow {
    pub interface: Arc<str>,
    pub ip: Typed<IpAddr>,
    pub mac: Option<Typed<Mac>>,
    pub state: Option<Arc<str>>,
    pub span: SourceSpan,
}

/// A link of the device: the interface, its MAC and its parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkRow {
    pub interface: Arc<str>,
    pub mac: Option<Typed<Mac>>,
    /// `admin_up`, `None` in a row that does not hold it.
    pub admin_up: Option<bool>,
    /// `oper_state`, for example `UP`, `DOWN` or `UNKNOWN`.
    pub oper_state: Option<Arc<str>>,
    pub parent: Option<Arc<str>>,
    pub vlan: Option<u64>,
    pub span: SourceSpan,
}

/// The speed and the duplex of an interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpeedRow {
    pub interface: Arc<str>,
    pub mbps: Option<u64>,
    pub duplex: Option<Arc<str>>,
    pub span: SourceSpan,
}

/// An entry of the MAC table: the VLAN, the MAC, the port and the kind of
/// the entry, for example `dynamic` or `static`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacRow {
    pub vlan: u64,
    pub mac: Typed<Mac>,
    pub port: Option<Arc<str>>,
    pub kind: Option<Arc<str>>,
    pub span: SourceSpan,
}

/// The collected state of one device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Collected {
    pub addresses: Vec<AddressRow>,
    /// The routes. Empty if the device has no collected RIB.
    pub routes: Vec<RouteRow>,
    /// True if the route rows come from a routes table of version 1, which
    /// has no column `kind`.
    pub routes_v1: bool,
    pub neighbours: Vec<NeighbourRow>,
    pub links: Vec<LinkRow>,
    /// The MTU of each interface whose `links` row holds one.
    pub link_mtu: BTreeMap<String, u64>,
    pub speeds: Vec<SpeedRow>,
    pub macs: Vec<MacRow>,
    /// The LLDP neighbours of a VyOS router from its section `lldp`, or
    /// the error of a section that is not read. `None` with no section.
    pub lldp: Option<Result<Vec<crate::links::Neighbour>, String>>,
    /// The OSPF databases of the device, if its vendor reads OSPF.
    pub ospf: Option<crate::ospf::DeviceOspf>,
}

/// The row span of a row: the device, the table, the blob of its section
/// and its index in the section, from 1.
pub fn row_span(device: &str, table: &str, blob: &str, index: u64) -> SourceSpan {
    SourceSpan::row(format!("{device}/{table}@{blob}"), row_number(index))
}

fn row_number(index: u64) -> u32 {
    u32::try_from(index + 1).unwrap_or(u32::MAX)
}

/// One `Arc` for each text of the text columns of a read.
#[derive(Default)]
struct Words(BTreeSet<Arc<str>>);

impl Words {
    fn get(&mut self, s: &str) -> Arc<str> {
        if let Some(a) = self.0.get(s) {
            return a.clone();
        }
        let a: Arc<str> = Arc::from(s);
        self.0.insert(a.clone());
        a
    }
}

/// A text column of a batch, `None` if the batch has no such column.
#[derive(Clone, Copy)]
struct Text<'a>(Option<&'a StringArray>);

impl<'a> Text<'a> {
    fn get(&self, row: usize) -> Option<&'a str> {
        let c = self.0?;
        (!c.is_null(row)).then(|| c.value(row))
    }
}

/// A `u64` column of a batch.
#[derive(Clone, Copy)]
struct Num<'a>(Option<&'a PrimitiveArray<UInt64Type>>);

impl Num<'_> {
    fn get(&self, row: usize) -> Option<u64> {
        let c = self.0?;
        (!c.is_null(row)).then(|| c.value(row))
    }
}

/// A boolean column of a batch.
#[derive(Clone, Copy)]
struct Flag<'a>(Option<&'a BooleanArray>);

impl Flag<'_> {
    fn get(&self, row: usize) -> Option<bool> {
        let c = self.0?;
        (!c.is_null(row)).then(|| c.value(row))
    }
}

/// The columns of one batch, each resolved once.
struct Cols<'a> {
    batch: &'a RecordBatch,
    blob: Text<'a>,
    index: Num<'a>,
    /// The file of the row spans of each blob of the batch.
    files: BTreeMap<&'a str, Arc<str>>,
    device: &'a str,
    table: &'a str,
}

impl<'a> Cols<'a> {
    fn new(batch: &'a RecordBatch, device: &'a str, table: &'a str) -> Self {
        let mut c = Cols {
            batch,
            blob: Text(None),
            index: Num(None),
            files: BTreeMap::new(),
            device,
            table,
        };
        c.blob = c.text("blob");
        c.index = c.num("index");
        c
    }

    fn text(&self, name: &str) -> Text<'a> {
        Text(
            self.batch
                .column_by_name(name)
                .map(|c| c.as_string::<i32>()),
        )
    }

    fn num(&self, name: &str) -> Num<'a> {
        Num(self
            .batch
            .column_by_name(name)
            .map(|c| c.as_primitive::<UInt64Type>()))
    }

    fn flag(&self, name: &str) -> Flag<'a> {
        Flag(self.batch.column_by_name(name).map(|c| c.as_boolean()))
    }

    /// The row span of the row `row`, with one file `Arc` for each blob. The
    /// `Arc` is the one of [`rsim_core::share_span_files`] in such a call.
    fn span(&mut self, row: usize) -> SourceSpan {
        let blob = self.blob.get(row).unwrap_or_default();
        let (device, table) = (self.device, self.table);
        let file = self
            .files
            .entry(blob)
            .or_insert_with(|| row_span(device, table, blob, 0).file)
            .clone();
        let n = row_number(self.index.get(row).unwrap_or(0));
        SourceSpan::with_file(file, n, n)
    }
}

/// The rows of a table, grouped by device: of all devices, or of the
/// device `only`. `f` gives the rows of one batch.
fn rows<T>(
    store: &Store,
    snapshot: &Snapshot,
    table: &TableSchema,
    only: Option<&str>,
    words: &mut Words,
    f: impl Fn(&mut Cols, &mut Words) -> Vec<T>,
) -> Result<BTreeMap<String, Vec<T>>, StoreError> {
    let mut out: BTreeMap<String, Vec<T>> = BTreeMap::new();
    let keep = |d: &str| only.is_none_or(|x| x == d);
    for (d, batch) in store.read_table_of(snapshot, table, keep)? {
        let found = f(&mut Cols::new(&batch, &d, table.name), words);
        out.entry(d).or_default().extend(found);
    }
    Ok(out)
}

fn address_rows(c: &mut Cols, w: &mut Words) -> Vec<AddressRow> {
    let (interface, prefix) = (c.text("interface"), c.text("prefix"));
    (0..c.batch.num_rows())
        .filter_map(|i| {
            Some(AddressRow {
                interface: w.get(interface.get(i)?),
                prefix: prefix.get(i)?.to_string(),
                span: c.span(i),
            })
        })
        .collect()
}

fn route_rows(c: &mut Cols, w: &mut Words) -> Vec<RouteRow> {
    let (vrf, prefix, protocol) = (c.text("vrf"), c.text("prefix"), c.text("protocol"));
    let (selected, next_hop) = (c.flag("selected"), c.text("next_hop"));
    let (interface, kind) = (c.text("interface"), c.text("kind"));
    let (distance, metric) = (c.num("distance"), c.num("metric"));
    (0..c.batch.num_rows())
        .filter_map(|i| {
            Some(RouteRow {
                vrf: w.get(vrf.get(i)?),
                prefix: Typed::new(prefix.get(i)?),
                protocol: w.get(protocol.get(i)?),
                selected: selected.get(i).unwrap_or(false),
                next_hop: next_hop.get(i).map(Typed::new),
                interface: interface.get(i).map(|s| w.get(s)),
                kind: kind.get(i).map(|s| w.get(s)),
                distance: distance.get(i),
                metric: metric.get(i),
                span: c.span(i),
            })
        })
        .collect()
}

fn neighbour_rows(c: &mut Cols, w: &mut Words) -> Vec<NeighbourRow> {
    let (interface, ip) = (c.text("interface"), c.text("ip"));
    let (mac, state) = (c.text("mac"), c.text("state"));
    (0..c.batch.num_rows())
        .filter_map(|i| {
            Some(NeighbourRow {
                interface: w.get(interface.get(i)?),
                ip: Typed::new(ip.get(i)?),
                mac: mac.get(i).map(Typed::new),
                state: state.get(i).map(|s| w.get(s)),
                span: c.span(i),
            })
        })
        .collect()
}

fn link_rows(c: &mut Cols, w: &mut Words) -> Vec<(LinkRow, Option<u64>)> {
    let (interface, mac, admin_up) = (c.text("interface"), c.text("mac"), c.flag("admin_up"));
    let (oper_state, parent) = (c.text("oper_state"), c.text("parent"));
    let (vlan, mtu) = (c.num("vlan"), c.num("mtu"));
    (0..c.batch.num_rows())
        .filter_map(|i| {
            let row = LinkRow {
                interface: w.get(interface.get(i)?),
                mac: mac.get(i).map(Typed::new),
                admin_up: admin_up.get(i),
                oper_state: oper_state.get(i).map(|s| w.get(s)),
                parent: parent.get(i).map(|s| w.get(s)),
                vlan: vlan.get(i),
                span: c.span(i),
            };
            Some((row, mtu.get(i)))
        })
        .collect()
}

fn speed_rows(c: &mut Cols, w: &mut Words) -> Vec<SpeedRow> {
    let (interface, mbps, duplex) = (c.text("interface"), c.num("mbps"), c.text("duplex"));
    (0..c.batch.num_rows())
        .filter_map(|i| {
            Some(SpeedRow {
                interface: w.get(interface.get(i)?),
                mbps: mbps.get(i),
                duplex: duplex.get(i).map(|s| w.get(s)),
                span: c.span(i),
            })
        })
        .collect()
}

fn mac_rows(c: &mut Cols, w: &mut Words) -> Vec<MacRow> {
    let (vlan, mac) = (c.num("vlan"), c.text("mac"));
    let (port, kind) = (c.text("port"), c.text("kind"));
    (0..c.batch.num_rows())
        .filter_map(|i| {
            Some(MacRow {
                vlan: vlan.get(i)?,
                mac: Typed::new(mac.get(i)?),
                port: port.get(i).map(|s| w.get(s)),
                kind: kind.get(i).map(|s| w.get(s)),
                span: c.span(i),
            })
        })
        .collect()
}

/// Reads the collected state of a device at a snapshot.
pub fn read(store: &Store, snapshot: &Snapshot, device: &str) -> Result<Collected, StoreError> {
    let mut all = collect(store, snapshot, Some(device))?;
    Ok(all.remove(device).unwrap_or_default())
}

/// Reads the collected state of each device at a snapshot. Each table is
/// read once. A device with none of the tables has no entry.
pub fn read_all(
    store: &Store,
    snapshot: &Snapshot,
) -> Result<BTreeMap<String, Collected>, StoreError> {
    collect(store, snapshot, None)
}

fn collect(
    store: &Store,
    snapshot: &Snapshot,
    only: Option<&str>,
) -> Result<BTreeMap<String, Collected>, StoreError> {
    let mut out: BTreeMap<String, Collected> = BTreeMap::new();
    let mut w = Words::default();
    for (d, v) in rows(store, snapshot, &ADDRESSES, only, &mut w, address_rows)? {
        out.entry(d).or_default().addresses = v;
    }
    for (d, v) in rows(store, snapshot, &ROUTES, only, &mut w, route_rows)? {
        let v1 = snapshot
            .devices
            .get(&d)
            .and_then(|m| m.tables.get(ROUTES.name))
            .is_some_and(|r| r.version == 1);
        let c = out.entry(d).or_default();
        c.routes = v;
        c.routes_v1 = v1;
    }
    for (d, v) in rows(store, snapshot, &NEIGHBOURS, only, &mut w, neighbour_rows)? {
        out.entry(d).or_default().neighbours = v;
    }
    for (d, v) in rows(store, snapshot, &LINKS, only, &mut w, link_rows)? {
        let col = out.entry(d).or_default();
        for (row, mtu) in v {
            if let Some(m) = mtu {
                col.link_mtu.entry(row.interface.to_string()).or_insert(m);
            }
            col.links.push(row);
        }
    }
    for (d, v) in rows(store, snapshot, &LINK_SPEEDS, only, &mut w, speed_rows)? {
        out.entry(d).or_default().speeds = v;
    }
    for (d, v) in rows(store, snapshot, &MAC_TABLE, only, &mut w, mac_rows)? {
        out.entry(d).or_default().macs = v;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arrow_array::{ArrayRef, UInt64Array};

    fn text(v: &[Option<&str>]) -> ArrayRef {
        Arc::new(StringArray::from(v.to_vec()))
    }

    fn index(n: u64) -> ArrayRef {
        Arc::new(UInt64Array::from((0..n).collect::<Vec<u64>>()))
    }

    /// The prefix and the next hop of the route rows. The last row has no
    /// VRF.
    const PREFIXES: [&str; 6] = [
        "192.0.2.0/24",
        "192.0.2.1/24",
        "2001:DB8::/32",
        "2001:db8::/32",
        "not a prefix",
        "203.0.113.0/24",
    ];
    const HOPS: [Option<&str>; 6] = [
        Some("198.51.100.1"),
        Some("198.51.100.1%RED"),
        Some("2001:DB8::1"),
        None,
        Some("blackhole"),
        None,
    ];

    fn route_batch() -> RecordBatch {
        let mut vrf = vec![Some("default"); 5];
        vrf.push(None);
        let prefix: Vec<Option<&str>> = PREFIXES.iter().copied().map(Some).collect();
        RecordBatch::try_from_iter(vec![
            ("vrf", text(&vrf)),
            ("prefix", text(&prefix)),
            ("protocol", text(&[Some("bgp"); 6])),
            (
                "selected",
                Arc::new(BooleanArray::from(vec![true; 6])) as ArrayRef,
            ),
            ("next_hop", text(&HOPS)),
            ("blob", text(&[Some("b1"); 6])),
            ("index", index(6)),
        ])
        .unwrap()
    }

    #[test]
    fn a_typed_cell_keeps_the_text_and_gives_the_value_of_a_parse_of_the_text() {
        let batch = route_batch();
        let mut w = Words::default();
        let rows = route_rows(&mut Cols::new(&batch, "r1", "routes"), &mut w);
        // A row with no VRF is not read.
        assert_eq!(rows.len(), 5);
        for (i, r) in rows.iter().enumerate() {
            assert_eq!(r.prefix.to_string(), PREFIXES[i]);
            assert_eq!(r.prefix.value(), PREFIXES[i].parse::<Prefix>().ok());
            assert_eq!(
                r.next_hop.as_ref().map(Typed::text).as_deref(),
                HOPS[i],
                "{i}"
            );
            assert_eq!(
                r.next_hop.as_ref().and_then(Typed::value),
                HOPS[i].and_then(|h| h.parse::<IpAddr>().ok()),
                "{i}"
            );
            // The batch has no column `kind`.
            assert_eq!(r.kind, None);
            assert_eq!(r.span, row_span("r1", "routes", "b1", i as u64));
            assert!(Arc::ptr_eq(&r.span.file, &rows[0].span.file));
            assert!(Arc::ptr_eq(&r.vrf, &rows[0].vrf));
        }
        assert!(matches!(rows[0].prefix, Typed::Value(_)));
        assert!(matches!(rows[2].prefix, Typed::Text(_)));
        // 2 texts of one prefix are 2 cells.
        assert_ne!(rows[2].prefix, rows[3].prefix);
        assert_eq!(rows[2].prefix.value(), rows[3].prefix.value());
    }

    #[test]
    fn a_mac_cell_of_another_form_keeps_its_text_and_gives_no_value() {
        let macs = [
            Some("00:00:5e:00:53:01"),
            Some("0000.5e00.5302"),
            Some("00-00-5E-00-53-03"),
            None,
        ];
        let batch = RecordBatch::try_from_iter(vec![
            ("interface", text(&[Some("eth0"); 4])),
            (
                "ip",
                text(&[
                    Some("192.0.2.1"),
                    Some("192.0.2.2"),
                    Some("x"),
                    Some("192.0.2.4"),
                ]),
            ),
            ("mac", text(&macs)),
            ("blob", text(&[Some("b2"); 4])),
            ("index", index(4)),
        ])
        .unwrap();
        let mut w = Words::default();
        let rows = neighbour_rows(&mut Cols::new(&batch, "r1", "neighbours"), &mut w);
        assert_eq!(rows.len(), 4);
        for (r, m) in rows.iter().zip(macs) {
            assert_eq!(r.mac.as_ref().map(Typed::text).as_deref(), m);
            assert_eq!(
                r.mac.as_ref().and_then(Typed::value),
                m.and_then(|m| m.parse::<Mac>().ok())
            );
        }
        assert_eq!(rows[2].ip.value(), None);
        assert_eq!(rows[2].ip.to_string(), "x");
        // The state column is absent.
        assert!(rows.iter().all(|r| r.state.is_none()));
    }
}
