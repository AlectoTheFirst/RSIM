//! The collected state of a device: the rows of the tables of the snapshot
//! store.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::ops::Deref;
use std::str::FromStr;
use std::sync::Arc;

use arrow_array::cast::AsArray;
use arrow_array::types::UInt64Type;
use arrow_array::{Array, BooleanArray, PrimitiveArray, RecordBatch, StringArray};
use rsim_core::{Mac, Prefix, SourceSpan};
use rsim_store::{
    ADDRESSES, LINK_SPEEDS, LINKS, MAC_TABLE, NEIGHBOURS, ROUTES, SectionStatus, Snapshot, Store,
    StoreError, TableSchema,
};

/// A value with a canonical text. 2 values are equal exactly when their
/// canonical texts are equal.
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
#[derive(Clone)]
pub enum Typed<T> {
    Value(T),
    Text(Arc<str>),
}

impl<T: Canonical + PartialEq> PartialEq for Typed<T> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Typed::Value(a), Typed::Value(b)) => a == b,
            (Typed::Value(v), Typed::Text(t)) | (Typed::Text(t), Typed::Value(v)) => {
                v.canonical() == **t
            }
            (Typed::Text(a), Typed::Text(b)) => a == b,
        }
    }
}

impl<T: Canonical + Eq> Eq for Typed<T> {}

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

impl<T: Canonical> Typed<T> {
    /// The cell of the text `text`, with the text of a [`Typed::Text`] from
    /// `w`.
    fn read(text: &str, w: &mut Words) -> Self {
        match text.parse::<T>() {
            Ok(v) if v.canonical() == text => Typed::Value(v),
            _ => Typed::Text(w.get(text)),
        }
    }
}

/// A text of a text column. The handle is 1 pointer, and the rows of a read
/// share 1 handle for each text.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Word(Arc<Box<str>>);

impl Word {
    /// True if `a` and `b` are 1 handle.
    pub fn ptr_eq(a: &Word, b: &Word) -> bool {
        Arc::ptr_eq(&a.0, &b.0)
    }
}

impl Deref for Word {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for Word {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for Word {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Word {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Word {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self.0, f)
    }
}

impl From<&str> for Word {
    fn from(text: &str) -> Self {
        Word(Arc::new(text.into()))
    }
}

impl From<String> for Word {
    fn from(text: String) -> Self {
        Word(Arc::new(text.into_boxed_str()))
    }
}

impl From<&String> for Word {
    fn from(text: &String) -> Self {
        Word::from(text.as_str())
    }
}

impl PartialEq<str> for Word {
    fn eq(&self, other: &str) -> bool {
        **self.0 == *other
    }
}

impl PartialEq<&str> for Word {
    fn eq(&self, other: &&str) -> bool {
        **self.0 == **other
    }
}

/// The protocol of a route of the collected RIB. A variant is a protocol
/// word of FRR or an NX-OS client name. [`RouteProtocol::Other`] holds each
/// other text, for example the NX-OS client `ospf-1` or `bgp-65000`. The
/// text of a value is the text of the cell.
#[derive(Clone)]
pub enum RouteProtocol {
    Kernel,
    Connected,
    Direct,
    Local,
    Static,
    Rip,
    Ripng,
    Ospf,
    Ospf6,
    Isis,
    Eigrp,
    Bgp,
    Hsrp,
    Vrrp,
    Other(Word),
}

impl RouteProtocol {
    /// The variant of the text `text`, `None` for a text of no variant.
    fn known(text: &str) -> Option<Self> {
        Some(match text {
            "kernel" => RouteProtocol::Kernel,
            "connected" => RouteProtocol::Connected,
            "direct" => RouteProtocol::Direct,
            "local" => RouteProtocol::Local,
            "static" => RouteProtocol::Static,
            "rip" => RouteProtocol::Rip,
            "ripng" => RouteProtocol::Ripng,
            "ospf" => RouteProtocol::Ospf,
            "ospf6" => RouteProtocol::Ospf6,
            "isis" => RouteProtocol::Isis,
            "eigrp" => RouteProtocol::Eigrp,
            "bgp" => RouteProtocol::Bgp,
            "hsrp" => RouteProtocol::Hsrp,
            "vrrp" => RouteProtocol::Vrrp,
            _ => return None,
        })
    }

    /// The protocol of the text `text`, with the text of a
    /// [`RouteProtocol::Other`] from `w`.
    fn read(text: &str, w: &mut Words) -> Self {
        Self::known(text).unwrap_or_else(|| RouteProtocol::Other(w.word(text)))
    }

    /// The text of the cell.
    pub fn as_str(&self) -> &str {
        match self {
            RouteProtocol::Kernel => "kernel",
            RouteProtocol::Connected => "connected",
            RouteProtocol::Direct => "direct",
            RouteProtocol::Local => "local",
            RouteProtocol::Static => "static",
            RouteProtocol::Rip => "rip",
            RouteProtocol::Ripng => "ripng",
            RouteProtocol::Ospf => "ospf",
            RouteProtocol::Ospf6 => "ospf6",
            RouteProtocol::Isis => "isis",
            RouteProtocol::Eigrp => "eigrp",
            RouteProtocol::Bgp => "bgp",
            RouteProtocol::Hsrp => "hsrp",
            RouteProtocol::Vrrp => "vrrp",
            RouteProtocol::Other(w) => w,
        }
    }
}

/// 2 protocols are equal when their texts are equal.
impl PartialEq for RouteProtocol {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for RouteProtocol {}

impl fmt::Display for RouteProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for RouteProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl From<&str> for RouteProtocol {
    fn from(text: &str) -> Self {
        Self::known(text).unwrap_or_else(|| RouteProtocol::Other(text.into()))
    }
}

impl From<String> for RouteProtocol {
    fn from(text: String) -> Self {
        Self::known(&text).unwrap_or_else(|| RouteProtocol::Other(text.into()))
    }
}

impl From<&String> for RouteProtocol {
    fn from(text: &String) -> Self {
        RouteProtocol::from(text.as_str())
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
    pub vrf: Word,
    pub prefix: Typed<Prefix>,
    pub protocol: RouteProtocol,
    pub selected: bool,
    /// The next hop. An NX-OS next hop with a `%vrf` suffix is a text.
    pub next_hop: Option<Typed<IpAddr>>,
    pub interface: Option<Word>,
    /// The kind of the next hop of the column `kind`: `forward`,
    /// `blackhole`, `reject` or `unreachable`. `None` in a row whose source
    /// does not give it and in a row of a routes table of version 1.
    pub kind: Option<Word>,
    /// The `active` flag of the next hop of the column `active`. `None` in
    /// a row whose source does not give it and in a row of a routes table
    /// of version 1 or 2.
    pub active: Option<bool>,
    /// The administrative distance, `None` in a row that does not hold it
    /// and in a row whose value is above 255.
    pub distance: Option<u8>,
    /// The metric, `None` in a row that does not hold it and in a row whose
    /// value is above `u32::MAX`.
    pub metric: Option<u32>,
    pub span: SourceSpan,
}

/// A route row with no VRF, prefix, protocol or selected value. Each
/// route lookup of its VRF is unknown, and of each VRF for a row with no
/// VRF. A selected row whose prefix text is not a prefix is unread in its
/// VRF too, and each unread address row in each VRF
/// ([`Collected::unread_routes_of`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadRoute {
    /// The VRF of the row, `None` for a row with no VRF.
    pub vrf: Option<Word>,
    pub span: SourceSpan,
}

/// The reason of a route lookup in a VRF with an unread route row or an
/// unread address row.
pub const ROUTES_NOT_READ: &str = "collected route or address rows not read";

/// The reason of the `Unknown` result of each packet that enters a device
/// with an unread `links` row.
pub const LINKS_NOT_READ: &str = "collected links row not read";

/// The reason of the `Unknown` result of a frame that the MAC lookup of a
/// switch with an unread `mac_table` row does not find.
pub const MACS_NOT_READ: &str =
    "MAC table rows not read, port of a unicast or multicast frame not known";

/// A row of the table `addresses`, `neighbours`, `links`, `link_speeds` or
/// `mac_table` with no value in a column that the table requires: the
/// interface or the prefix of an address, the interface or the address of
/// a neighbour, the interface of a link or a speed, and the VLAN or the MAC
/// of a MAC table row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadRow {
    /// The name of the table.
    pub table: &'static str,
    /// The interface of the row. `None` for a row with no interface and for
    /// a row of the MAC table.
    pub interface: Option<Arc<str>>,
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

/// Collection state is separate from row validity. Partial extracts can
/// still provide complete paths for individual prefixes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    Partial,
    Stale,
    Missing,
    Absent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionHealth {
    pub state: Freshness,
    pub collected_at: Option<u64>,
    pub blob: Option<String>,
}

/// The collected state of one device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Collected {
    pub sections: BTreeMap<String, SectionHealth>,
    /// Only a fresh version observation may select a NAT generator.
    pub vyos_version: Option<(String, SourceSpan)>,
    /// A separately observed FRRouting banner. A VyOS version alone
    /// does not identify a custom routing package.
    pub frr_version: Option<(String, SourceSpan)>,
    /// Historical addresses can disqualify an external gateway. Never add
    /// these addresses to an interface, route, or active ownership table.
    pub retained_addresses: BTreeSet<IpAddr>,
    pub addresses: Vec<AddressRow>,
    /// The routes. Empty if the device has no collected RIB.
    pub routes: Vec<RouteRow>,
    /// True if the route rows come from a routes table of version 1, which
    /// has no column `kind`.
    pub routes_v1: bool,
    /// The route rows that are not read.
    pub unread_routes: Vec<UnreadRoute>,
    /// The VRFs of the IPv4 route section of a VyOS router, also with no
    /// route.
    pub route_vrfs: BTreeSet<String>,
    /// The VRFs of the IPv6 route section of a VyOS router, also with no
    /// route.
    pub route_vrfs_ipv6: BTreeSet<String>,
    /// The rows of the other tables that are not read.
    pub unread_rows: Vec<UnreadRow>,
    pub neighbours: Vec<NeighbourRow>,
    pub links: Vec<LinkRow>,
    /// The MTU of each interface whose reported values agree.
    pub link_mtu: BTreeMap<String, u64>,
    pub speeds: Vec<SpeedRow>,
    pub macs: Vec<MacRow>,
    /// The LLDP neighbours of a VyOS router from its section `lldp`, or
    /// the error of a section that is not read. `None` with no section.
    pub lldp: Option<Result<Vec<crate::links::Neighbour>, String>>,
    /// Discovery protocol per row when lldpd receives other protocols.
    pub lldp_via: BTreeMap<SourceSpan, &'static str>,
    /// The OSPF databases of the device, if its vendor reads OSPF.
    pub ospf: Option<crate::ospf::DeviceOspf>,
}

impl Collected {
    /// The spans of the unread route rows of the VRF `vrf`, of the unread
    /// route rows with no VRF, and of the selected route rows of `vrf`
    /// whose prefix text is not a prefix.
    pub fn unread_routes_of(&self, vrf: &str) -> Vec<SourceSpan> {
        let unread = self
            .unread_routes
            .iter()
            .filter(|u| u.vrf.as_deref().is_none_or(|v| v == vrf))
            .map(|u| u.span.clone());
        let unparsed = self
            .routes
            .iter()
            .filter(|r| r.selected && *r.vrf == *vrf && r.prefix.value().is_none())
            .map(|r| r.span.clone());
        let addresses = self.unread_of(ADDRESSES.name).map(|u| u.span.clone());
        unread.chain(unparsed).chain(addresses).collect()
    }

    /// The unread rows of the table `table`.
    pub fn unread_of<'a>(&'a self, table: &'a str) -> impl Iterator<Item = &'a UnreadRow> + 'a {
        self.unread_rows.iter().filter(move |u| u.table == table)
    }

    /// The neighbour rows of each interface with no unread neighbour row.
    /// An unread neighbour row with no interface leaves out each row.
    pub fn read_neighbours(&self) -> impl Iterator<Item = &NeighbourRow> + '_ {
        self.neighbours
            .iter()
            .filter(|n| self.unread_neighbours(&n.interface).next().is_none())
    }

    pub(crate) fn unread_neighbours<'a>(
        &'a self,
        interface: &'a str,
    ) -> impl Iterator<Item = &'a UnreadRow> {
        self.unread_of(NEIGHBOURS.name)
            .filter(move |u| u.interface.as_deref().is_none_or(|i| i == interface))
    }

    /// The speed rows. None with an unread speed row.
    pub fn read_speeds(&self) -> &[SpeedRow] {
        match self.unread_of(LINK_SPEEDS.name).next() {
            Some(_) => &[],
            None => &self.speeds,
        }
    }

    /// The MAC table rows. None with an unread MAC table row.
    pub fn read_macs(&self) -> &[MacRow] {
        match self.unread_of(MAC_TABLE.name).next() {
            Some(_) => &[],
            None => &self.macs,
        }
    }

    /// The spans of the unread MAC table rows.
    pub fn unread_macs(&self) -> Vec<SourceSpan> {
        self.unread_of(MAC_TABLE.name)
            .map(|u| u.span.clone())
            .collect()
    }

    /// The reason and the span of each unread `links` row with no
    /// interface. Each packet that enters the device is unknown with such a
    /// row.
    pub fn device_gates(&self) -> Vec<(String, SourceSpan)> {
        self.unread_of(LINKS.name)
            .filter(|u| u.interface.is_none())
            .map(|u| (LINKS_NOT_READ.to_string(), u.span.clone()))
            .collect()
    }

    /// The interface and the span of each unread `links` row with an
    /// interface. Each packet that enters or leaves the interface, or a
    /// sub-interface of it, is unknown with such a row.
    pub fn interface_gates(&self) -> Vec<(String, SourceSpan)> {
        self.unread_of(LINKS.name)
            .filter_map(|u| Some((u.interface.as_deref()?.to_string(), u.span.clone())))
            .collect()
    }

    /// A note for each unread row of a table other than `routes`.
    pub fn unread_notes(&self) -> Vec<String> {
        self.unread_rows
            .iter()
            .map(|u| match &u.interface {
                Some(i) => format!("row {} of {i} not read", u.span),
                None => format!("row {} not read", u.span),
            })
            .collect()
    }

    /// The address of each neighbour row on an interface of a VRF with an
    /// unread route row. `vrf_of` gives the VRF of an interface name, and
    /// `None` for an interface that is not known. A neighbour on such an
    /// interface counts when a VRF has an unread route row.
    pub fn gated_neighbours(&self, vrf_of: impl Fn(&str) -> Option<String>) -> Vec<IpAddr> {
        let any = !self.unread_route_vrfs().is_empty()
            || self.unread_routes.iter().any(|u| u.vrf.is_none())
            || self.unread_of(ADDRESSES.name).next().is_some();
        self.neighbours
            .iter()
            .filter(|n| match vrf_of(&n.interface) {
                Some(vrf) => !self.unread_routes_of(&vrf).is_empty(),
                None => any,
            })
            .filter_map(|n| n.ip.value())
            .collect()
    }

    /// The spans of [`Self::unread_routes_of`] for each VRF of the read and
    /// the unread route rows that has at least 1 unread row.
    pub fn unread_route_vrfs(&self) -> BTreeMap<String, Vec<SourceSpan>> {
        let vrfs: BTreeSet<&str> = self
            .routes
            .iter()
            .map(|r| &*r.vrf)
            .chain(self.unread_routes.iter().filter_map(|u| u.vrf.as_deref()))
            .collect();
        vrfs.into_iter()
            .filter_map(|v| {
                let spans = self.unread_routes_of(v);
                (!spans.is_empty()).then(|| (v.to_string(), spans))
            })
            .collect()
    }
}

/// The row span of a row: the device, the table, the blob of its section
/// and its index in the section, from 1.
pub fn row_span(device: &str, table: &str, blob: &str, index: u64) -> SourceSpan {
    SourceSpan::row(format!("{device}/{table}@{blob}"), row_number(index))
}

fn row_number(index: u64) -> u32 {
    u32::try_from(index + 1).unwrap_or(u32::MAX)
}

/// One `Arc` and one [`Word`] for each text of the text columns of a read.
#[derive(Default)]
struct Words {
    arcs: BTreeSet<Arc<str>>,
    words: BTreeSet<Word>,
}

impl Words {
    fn get(&mut self, s: &str) -> Arc<str> {
        if let Some(a) = self.arcs.get(s) {
            return a.clone();
        }
        let a: Arc<str> = Arc::from(s);
        self.arcs.insert(a.clone());
        a
    }

    fn word(&mut self, s: &str) -> Word {
        if let Some(a) = self.words.get(s) {
            return a.clone();
        }
        let a = Word::from(s);
        self.words.insert(a.clone());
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
    stale: BTreeSet<String>,
    /// The file of the row spans of each blob of the batch.
    files: BTreeMap<&'a str, Arc<str>>,
    device: &'a str,
    table: &'static str,
}

impl<'a> Cols<'a> {
    fn new(
        batch: &'a RecordBatch,
        device: &'a str,
        table: &'static str,
    ) -> Result<Self, StoreError> {
        let mut c = Cols {
            batch,
            blob: Text(None),
            index: Num(None),
            stale: BTreeSet::new(),
            files: BTreeMap::new(),
            device,
            table,
        };
        c.blob = c.text("blob")?;
        c.index = c.num("index")?;
        Ok(c)
    }

    /// True if row `row` came from a section whose manifest status is `Old`
    /// and is not backed by any `Fresh` section on the same device.
    fn is_stale(&self, row: usize) -> bool {
        !self.stale.is_empty() && self.blob.get(row).is_some_and(|b| self.stale.contains(b))
    }

    /// The error of the column `name` of another Arrow type than `kind`.
    fn mismatch(&self, name: &str, kind: &str) -> StoreError {
        StoreError::Table(format!(
            "{} of {}: column {name} is not a {kind} column",
            self.table, self.device
        ))
    }

    fn text(&self, name: &str) -> Result<Text<'a>, StoreError> {
        match self.batch.column_by_name(name) {
            None => Ok(Text(None)),
            Some(c) => c
                .as_string_opt::<i32>()
                .map(|a| Text(Some(a)))
                .ok_or_else(|| self.mismatch(name, "text")),
        }
    }

    fn num(&self, name: &str) -> Result<Num<'a>, StoreError> {
        match self.batch.column_by_name(name) {
            None => Ok(Num(None)),
            Some(c) => c
                .as_primitive_opt::<UInt64Type>()
                .map(|a| Num(Some(a)))
                .ok_or_else(|| self.mismatch(name, "u64")),
        }
    }

    fn flag(&self, name: &str) -> Result<Flag<'a>, StoreError> {
        match self.batch.column_by_name(name) {
            None => Ok(Flag(None)),
            Some(c) => c
                .as_boolean_opt()
                .map(|a| Flag(Some(a)))
                .ok_or_else(|| self.mismatch(name, "boolean")),
        }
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

    /// The unread row `row` with the interface `interface`.
    fn unread(&mut self, interface: Option<Arc<str>>, row: usize) -> UnreadRow {
        UnreadRow {
            table: self.table,
            interface,
            span: self.span(row),
        }
    }
}

/// True if the gate of the interface `gate` applies to the interface
/// `iface`: the same interface, or a sub-interface `<gate>.<tag>`.
pub fn gates_interface(gate: &str, iface: &str) -> bool {
    gate == iface
        || iface
            .strip_prefix(gate)
            .is_some_and(|tail| tail.starts_with('.'))
}

/// A row of a table, or the row with no value in a required column.
type Read<T> = Result<T, UnreadRow>;

/// Moves the rows of `cells` to `rows` and the unread rows to `unread`.
fn split<T>(cells: Vec<Read<T>>, rows: &mut Vec<T>, unread: &mut Vec<UnreadRow>) {
    for c in cells {
        match c {
            Ok(r) => rows.push(r),
            Err(u) => unread.push(u),
        }
    }
}

/// Blob hashes that belong only to `SectionStatus::Old` sections of `device`
/// in `snapshot`. Rows extracted from those blobs are skipped so a failed read
/// never feeds stale collected state into the twin.
pub fn stale_blobs(snapshot: &Snapshot, device: &str) -> BTreeSet<String> {
    let Some(m) = snapshot.devices.get(device) else {
        return BTreeSet::new();
    };
    let fresh: BTreeSet<String> = m
        .sections
        .iter()
        .filter(|s| s.status == SectionStatus::Fresh)
        .filter_map(|s| s.blob.map(|b| b.to_string()))
        .collect();
    m.sections
        .iter()
        .filter(|s| matches!(s.status, SectionStatus::Old { .. }))
        .filter_map(|s| s.blob.map(|b| b.to_string()))
        .filter(|b| !fresh.contains(b))
        .collect()
}

/// The rows of a table, grouped by device: of all devices, or of the
/// device `only`. `f` gives the rows of one batch.
fn rows<T>(
    store: &Store,
    snapshot: &Snapshot,
    table: &TableSchema,
    only: Option<&str>,
    words: &mut Words,
    mut f: impl FnMut(&mut Cols, &mut Words) -> Result<Vec<T>, StoreError>,
) -> Result<BTreeMap<String, Vec<T>>, StoreError> {
    let mut out: BTreeMap<String, Vec<T>> = BTreeMap::new();
    let keep = |d: &str| only.is_none_or(|x| x == d);
    for (d, batch) in store.read_table_of(snapshot, table, keep)? {
        let mut cols = Cols::new(&batch, &d, table.name)?;
        cols.stale = stale_blobs(snapshot, &d);
        let found = f(&mut cols, words)?;
        out.entry(d).or_default().extend(found);
    }
    Ok(out)
}

/// Interface identifiers and potential gateway addresses of devices whose
/// configuration failed to refresh. Historical rows only identify where
/// the trace must stop. No routes, status or MACs come from these rows.
fn retain_identity(
    cols: &mut Cols,
    unavailable: &mut BTreeMap<String, crate::estate::Unavailable>,
) -> Result<(), StoreError> {
    let Some(device) = unavailable.get_mut(cols.device) else {
        return Ok(());
    };
    let ports = cols.text("interface")?;
    let prefixes = cols.text("prefix")?;
    for i in 0..cols.batch.num_rows() {
        if let Some(port) = ports.get(i) {
            device.port(port, cols.span(i));
        }
        if let Some(prefix) = prefixes.get(i) {
            device.address(prefix);
        }
    }
    Ok(())
}

fn address_rows(c: &mut Cols, w: &mut Words) -> Result<Vec<Read<AddressRow>>, StoreError> {
    let (interface, prefix) = (c.text("interface")?, c.text("prefix")?);
    let mut out = Vec::with_capacity(c.batch.num_rows());
    for i in 0..c.batch.num_rows() {
        if c.is_stale(i) {
            continue;
        }
        out.push(match (interface.get(i), prefix.get(i)) {
            (Some(n), Some(p)) => Ok(AddressRow {
                interface: w.get(n),
                prefix: p.to_string(),
                span: c.span(i),
            }),
            (n, _) => Err(c.unread(n.map(|n| w.get(n)), i)),
        });
    }
    Ok(out)
}

/// A route row, or the row with no VRF, prefix, protocol or selected value.
type RouteCell = Result<RouteRow, UnreadRoute>;

fn route_rows(c: &mut Cols, w: &mut Words) -> Result<Vec<RouteCell>, StoreError> {
    let (vrf, prefix, protocol) = (c.text("vrf")?, c.text("prefix")?, c.text("protocol")?);
    let (selected, next_hop) = (c.flag("selected")?, c.text("next_hop")?);
    let (interface, kind) = (c.text("interface")?, c.text("kind")?);
    let active = c.flag("active")?;
    let (distance, metric) = (c.num("distance")?, c.num("metric")?);
    let mut out = Vec::with_capacity(c.batch.num_rows());
    for i in 0..c.batch.num_rows() {
        if c.is_stale(i) {
            continue;
        }
        let row_vrf = vrf.get(i);
        let (Some(v), Some(p), Some(proto), Some(sel)) =
            (row_vrf, prefix.get(i), protocol.get(i), selected.get(i))
        else {
            out.push(Err(UnreadRoute {
                vrf: row_vrf.map(|v| w.word(v)),
                span: c.span(i),
            }));
            continue;
        };
        out.push(Ok(RouteRow {
            vrf: w.word(v),
            prefix: Typed::read(p, w),
            protocol: RouteProtocol::read(proto, w),
            selected: sel,
            next_hop: next_hop.get(i).map(|s| Typed::read(s, w)),
            interface: interface.get(i).map(|s| w.word(s)),
            kind: kind.get(i).map(|s| w.word(s)),
            active: active.get(i),
            distance: distance.get(i).and_then(|d| u8::try_from(d).ok()),
            metric: metric.get(i).and_then(|m| u32::try_from(m).ok()),
            span: c.span(i),
        }));
    }
    Ok(out)
}

/// True for a routes table of version 1, false for version 2 or 3.
/// Another version and a device with no routes table in its manifest are
/// errors.
fn route_version(version: Option<u32>) -> Result<bool, StoreError> {
    match version {
        Some(1) => Ok(true),
        Some(2 | 3) => Ok(false),
        Some(found) => Err(StoreError::SchemaVersion {
            table: ROUTES.name.to_string(),
            found,
            expected: ROUTES.version,
        }),
        None => Err(StoreError::Integrity(format!(
            "{}: rows of a device with no such table in its manifest",
            ROUTES.name
        ))),
    }
}

fn neighbour_rows(c: &mut Cols, w: &mut Words) -> Result<Vec<Read<NeighbourRow>>, StoreError> {
    let (interface, ip) = (c.text("interface")?, c.text("ip")?);
    let (mac, state) = (c.text("mac")?, c.text("state")?);
    let mut out = Vec::with_capacity(c.batch.num_rows());
    for i in 0..c.batch.num_rows() {
        if c.is_stale(i) {
            continue;
        }
        out.push(match (interface.get(i), ip.get(i)) {
            (Some(n), Some(a)) => Ok(NeighbourRow {
                interface: w.get(n),
                ip: Typed::read(a, w),
                mac: mac.get(i).map(|s| Typed::read(s, w)),
                state: state.get(i).map(|s| w.get(s)),
                span: c.span(i),
            }),
            (n, _) => Err(c.unread(n.map(|n| w.get(n)), i)),
        });
    }
    Ok(out)
}

/// A link row with the MTU of its row.
type LinkCell = (LinkRow, Option<u64>);

fn add_links(col: &mut Collected, links: Vec<LinkCell>) {
    let mut conflicts = BTreeSet::new();
    for (row, mtu) in links {
        if let Some(m) = mtu
            && let Some(previous) = col.link_mtu.insert(row.interface.to_string(), m)
            && previous != m
        {
            conflicts.insert(row.interface.clone());
        }
        col.links.push(row);
    }
    for interface in conflicts {
        col.link_mtu.remove(interface.as_ref());
    }
}

fn link_rows(c: &mut Cols, w: &mut Words) -> Result<Vec<Read<LinkCell>>, StoreError> {
    let (interface, mac) = (c.text("interface")?, c.text("mac")?);
    let admin_up = c.flag("admin_up")?;
    let (oper_state, parent) = (c.text("oper_state")?, c.text("parent")?);
    let (vlan, mtu) = (c.num("vlan")?, c.num("mtu")?);
    let mut out = Vec::with_capacity(c.batch.num_rows());
    for i in 0..c.batch.num_rows() {
        if c.is_stale(i) {
            out.push(Err(c.unread(interface.get(i).map(|name| w.get(name)), i)));
            continue;
        }
        let Some(n) = interface.get(i) else {
            out.push(Err(c.unread(None, i)));
            continue;
        };
        let row = LinkRow {
            interface: w.get(n),
            mac: mac.get(i).map(|s| Typed::read(s, w)),
            admin_up: admin_up.get(i),
            oper_state: oper_state.get(i).map(|s| w.get(s)),
            parent: parent.get(i).map(|s| w.get(s)),
            vlan: vlan.get(i),
            span: c.span(i),
        };
        out.push(Ok((row, mtu.get(i))));
    }
    Ok(out)
}

fn speed_rows(c: &mut Cols, w: &mut Words) -> Result<Vec<Read<SpeedRow>>, StoreError> {
    let (interface, mbps, duplex) = (c.text("interface")?, c.num("mbps")?, c.text("duplex")?);
    let mut out = Vec::with_capacity(c.batch.num_rows());
    for i in 0..c.batch.num_rows() {
        if c.is_stale(i) {
            continue;
        }
        out.push(match interface.get(i) {
            Some(n) => Ok(SpeedRow {
                interface: w.get(n),
                mbps: mbps.get(i),
                duplex: duplex.get(i).map(|s| w.get(s)),
                span: c.span(i),
            }),
            None => Err(c.unread(None, i)),
        });
    }
    Ok(out)
}

fn mac_rows(c: &mut Cols, w: &mut Words) -> Result<Vec<Read<MacRow>>, StoreError> {
    let (vlan, mac) = (c.num("vlan")?, c.text("mac")?);
    let (port, kind) = (c.text("port")?, c.text("kind")?);
    let mut out = Vec::with_capacity(c.batch.num_rows());
    for i in 0..c.batch.num_rows() {
        if c.is_stale(i) {
            continue;
        }
        out.push(match (vlan.get(i), mac.get(i)) {
            (Some(v), Some(m)) => Ok(MacRow {
                vlan: v,
                mac: Typed::read(m, w),
                port: port.get(i).map(|s| w.get(s)),
                kind: kind.get(i).map(|s| w.get(s)),
                span: c.span(i),
            }),
            (None, _) | (_, None) => Err(c.unread(None, i)),
        });
    }
    Ok(out)
}

/// Reads the collected state of a device at a snapshot.
pub fn read(store: &Store, snapshot: &Snapshot, device: &str) -> Result<Collected, StoreError> {
    let mut all = collect(store, snapshot, Some(device), &mut BTreeMap::new())?;
    Ok(all.remove(device).unwrap_or_default())
}

/// Reads the collected state of each device at a snapshot. Each table is
/// read once. A router with no rows retains its section health.
pub fn read_all(
    store: &Store,
    snapshot: &Snapshot,
) -> Result<BTreeMap<String, Collected>, StoreError> {
    collect(store, snapshot, None, &mut BTreeMap::new())
}

/// Share the estate's table scan with the historical identity reader.
/// Only port names and potential addresses survive a failed configuration.
pub(crate) fn read_for_estate(
    store: &Store,
    snapshot: &Snapshot,
    unavailable: &mut BTreeMap<String, crate::estate::Unavailable>,
) -> Result<BTreeMap<String, Collected>, StoreError> {
    collect(store, snapshot, None, unavailable)
}

fn collect(
    store: &Store,
    snapshot: &Snapshot,
    only: Option<&str>,
    unavailable: &mut BTreeMap<String, crate::estate::Unavailable>,
) -> Result<BTreeMap<String, Collected>, StoreError> {
    let mut out: BTreeMap<String, Collected> = BTreeMap::new();
    let mut w = Words::default();
    for (device, manifest) in &snapshot.devices {
        if only.is_some_and(|d| d != device)
            || !crate::scenario::VENDORS.contains(&manifest.vendor.as_str())
        {
            continue;
        }
        let col = out.entry(device.clone()).or_default();
        for entry in &manifest.sections {
            let state = match entry.status {
                SectionStatus::Fresh if entry.partial() => Freshness::Partial,
                SectionStatus::Fresh => Freshness::Fresh,
                SectionStatus::Old { .. } => Freshness::Stale,
                SectionStatus::Missing { .. } => Freshness::Missing,
                SectionStatus::Absent { .. } => Freshness::Absent,
            };
            col.sections.insert(
                entry.name.clone(),
                SectionHealth {
                    state,
                    collected_at: entry.collected_at,
                    blob: entry.blob.map(|b| b.to_string()),
                },
            );
        }
    }
    let addresses = |c: &mut Cols<'_>, w: &mut Words| {
        retain_identity(c, unavailable)?;
        if !c.stale.is_empty() {
            let prefixes = c.text("prefix")?;
            let col = out.entry(c.device.to_string()).or_default();
            for i in 0..c.batch.num_rows() {
                if c.is_stale(i)
                    && let Some(prefix) = prefixes.get(i)
                    && let Some(ip) = prefix
                        .split('/')
                        .next()
                        .and_then(|a| a.parse::<IpAddr>().ok())
                {
                    col.retained_addresses.insert(ip);
                }
            }
        }
        address_rows(c, w)
    };
    for (d, v) in rows(store, snapshot, &ADDRESSES, only, &mut w, addresses)? {
        let c = out.entry(d).or_default();
        split(v, &mut c.addresses, &mut c.unread_rows);
    }
    for (d, v) in rows(store, snapshot, &ROUTES, only, &mut w, route_rows)? {
        let version = snapshot
            .devices
            .get(&d)
            .and_then(|m| m.tables.get(ROUTES.name))
            .map(|r| r.version);
        let v1 = route_version(version)?;
        let c = out.entry(d).or_default();
        for r in v {
            match r {
                Ok(r) => c.routes.push(r),
                Err(u) => c.unread_routes.push(u),
            }
        }
        c.routes_v1 = v1;
    }
    for (d, v) in rows(store, snapshot, &NEIGHBOURS, only, &mut w, neighbour_rows)? {
        let c = out.entry(d).or_default();
        split(v, &mut c.neighbours, &mut c.unread_rows);
    }
    let links = |c: &mut Cols<'_>, w: &mut Words| {
        retain_identity(c, unavailable)?;
        link_rows(c, w)
    };
    for (d, v) in rows(store, snapshot, &LINKS, only, &mut w, links)? {
        let manifest = &snapshot.devices[&d];
        let col = out.entry(d).or_default();
        let mut links = Vec::new();
        split(v, &mut links, &mut col.unread_rows);
        // NX-OS v1 filled an absent administrative field from the wire
        // state. Recover only the explicit report in this very blob.
        if manifest.vendor == "nxos"
            && manifest
                .tables
                .get(LINKS.name)
                .is_some_and(|t| t.version == 1)
        {
            let mut raw = crate::nxos::state::State::default();
            let mut file = String::new();
            if let Some(blob) = manifest
                .section("interfaces")
                .filter(|s| s.status == SectionStatus::Fresh)
                .and_then(|s| s.blob)
            {
                file = format!("{}/links@{blob}", manifest.device);
                let source = BTreeMap::from([(
                    "interfaces".to_owned(),
                    (store.read_blob(&blob)?, file.clone()),
                )]);
                raw = crate::nxos::state::read(&source, &Default::default());
            }
            for (row, _) in &mut links {
                row.admin_up = raw
                    .interfaces
                    .get(row.interface.as_ref())
                    .filter(|_| row.span.file.as_ref() == file)
                    .and_then(|r| r.admin_up);
            }
        }
        add_links(col, links);
    }
    for (d, v) in rows(store, snapshot, &LINK_SPEEDS, only, &mut w, speed_rows)? {
        let c = out.entry(d).or_default();
        split(v, &mut c.speeds, &mut c.unread_rows);
    }
    for (d, v) in rows(store, snapshot, &MAC_TABLE, only, &mut w, mac_rows)? {
        let c = out.entry(d).or_default();
        split(v, &mut c.macs, &mut c.unread_rows);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arrow_array::{ArrayRef, UInt64Array};

    #[test]
    fn conflicting_underlay_mtu() {
        for values in [
            [1400, 1492, 1492],
            [1492, 1400, 1492],
            [1492, 1492, 1400],
            [1492, 1492, 1492],
        ] {
            let mut col = Collected::default();
            let links = values
                .into_iter()
                .enumerate()
                .map(|(i, mtu)| {
                    (
                        LinkRow {
                            interface: "pppoe0".into(),
                            mac: None,
                            admin_up: Some(true),
                            oper_state: Some("UP".into()),
                            parent: None,
                            vlan: None,
                            span: row_span("r1", "links", "test", i as u64),
                        },
                        Some(mtu),
                    )
                })
                .collect();
            add_links(&mut col, links);
            assert_eq!(col.links.len(), 3);
            assert_eq!(
                col.link_mtu.get("pppoe0").copied(),
                (values == [1492; 3]).then_some(1492)
            );
        }
    }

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

    /// The read rows and the unread rows of a route batch.
    fn read_routes(batch: &RecordBatch) -> (Vec<RouteRow>, Vec<UnreadRoute>) {
        let mut w = Words::default();
        let mut c = Cols::new(batch, "r1", "routes").expect("the columns have their types");
        let (mut rows, mut unread) = (Vec::new(), Vec::new());
        for r in route_rows(&mut c, &mut w).expect("the columns have their types") {
            match r {
                Ok(r) => rows.push(r),
                Err(u) => unread.push(u),
            }
        }
        (rows, unread)
    }

    #[test]
    fn a_typed_cell_keeps_the_text_and_gives_the_value_of_a_parse_of_the_text() {
        let (rows, unread) = read_routes(&route_batch());
        // A row with no VRF is not read.
        assert_eq!(rows.len(), 5);
        assert_eq!(
            unread,
            [UnreadRoute {
                vrf: None,
                span: row_span("r1", "routes", "b1", 5),
            }]
        );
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
            // The batch has no column `kind` and no column `active`.
            assert_eq!(r.kind, None);
            assert_eq!(r.active, None);
            assert_eq!(r.span, row_span("r1", "routes", "b1", i as u64));
            assert!(Arc::ptr_eq(&r.span.file, &rows[0].span.file));
            assert!(Word::ptr_eq(&r.vrf, &rows[0].vrf));
        }
        assert!(matches!(rows[0].prefix, Typed::Value(_)));
        assert!(matches!(rows[2].prefix, Typed::Text(_)));
        // 2 texts of one prefix are 2 cells.
        assert_ne!(rows[2].prefix, rows[3].prefix);
        assert_eq!(rows[2].prefix.value(), rows[3].prefix.value());
    }

    #[test]
    fn a_route_row_reads_the_active_flag_and_a_null_flag_as_none() {
        let batch = RecordBatch::try_from_iter(vec![
            ("vrf", text(&[Some("default"); 3])),
            ("prefix", text(&[Some("192.0.2.0/24"); 3])),
            ("protocol", text(&[Some("static"); 3])),
            (
                "selected",
                Arc::new(BooleanArray::from(vec![true; 3])) as ArrayRef,
            ),
            (
                "active",
                Arc::new(BooleanArray::from(vec![Some(true), Some(false), None])) as ArrayRef,
            ),
            ("blob", text(&[Some("b8"); 3])),
            ("index", index(3)),
        ])
        .unwrap();
        let (rows, unread) = read_routes(&batch);
        assert!(unread.is_empty());
        let active: Vec<Option<bool>> = rows.iter().map(|r| r.active).collect();
        assert_eq!(active, [Some(true), Some(false), None]);
    }

    #[test]
    fn a_route_row_with_no_vrf_prefix_protocol_or_selected_value_is_unread_in_its_vrf() {
        let batch = RecordBatch::try_from_iter(vec![
            (
                "vrf",
                text(&[
                    Some("default"),
                    Some("default"),
                    Some("RED"),
                    Some("BLUE"),
                    None,
                ]),
            ),
            (
                "prefix",
                text(&[
                    Some("192.0.2.0/24"),
                    None,
                    Some("198.51.100.0/24"),
                    Some("203.0.113.0/24"),
                    Some("192.0.2.128/25"),
                ]),
            ),
            (
                "protocol",
                text(&[Some("bgp"), Some("bgp"), Some("bgp"), None, Some("bgp")]),
            ),
            (
                "selected",
                Arc::new(BooleanArray::from(vec![
                    Some(true),
                    Some(true),
                    None,
                    Some(true),
                    Some(true),
                ])) as ArrayRef,
            ),
            ("blob", text(&[Some("b5"); 5])),
            ("index", index(5)),
        ])
        .unwrap();
        let (rows, unread) = read_routes(&batch);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].prefix, "192.0.2.0/24");
        let vrfs: Vec<Option<&str>> = unread.iter().map(|u| u.vrf.as_deref()).collect();
        assert_eq!(vrfs, [Some("default"), Some("RED"), Some("BLUE"), None]);
        let col = Collected {
            routes: rows,
            unread_routes: unread,
            ..Collected::default()
        };
        let span = |i| row_span("r1", "routes", "b5", i);
        // A row with no VRF is unread in each VRF.
        assert_eq!(col.unread_routes_of("default"), [span(1), span(4)]);
        assert_eq!(col.unread_routes_of("RED"), [span(2), span(4)]);
        assert_eq!(col.unread_routes_of("GREEN"), [span(4)]);
    }

    #[test]
    fn a_selected_route_row_whose_prefix_does_not_parse_is_unread_in_its_vrf() {
        let row = |vrf: &str, prefix: &str, selected: bool, i: u64| RouteRow {
            vrf: vrf.into(),
            prefix: prefix.into(),
            protocol: "static".into(),
            selected,
            next_hop: None,
            interface: Some("eth0".into()),
            kind: None,
            active: None,
            span: row_span("r1", "routes", "b7", i),
            distance: None,
            metric: None,
        };
        let col = Collected {
            routes: vec![
                row("default", "192.0.2.0/24", true, 0),
                row("RED", "192.0.2.1/24", true, 1),
                row("BLUE", "not a prefix", false, 2),
            ],
            ..Collected::default()
        };
        assert!(col.unread_routes_of("default").is_empty());
        assert_eq!(
            col.unread_routes_of("RED"),
            [row_span("r1", "routes", "b7", 1)]
        );
        assert!(col.unread_routes_of("BLUE").is_empty());
        assert_eq!(
            col.unread_route_vrfs().into_keys().collect::<Vec<_>>(),
            ["RED"]
        );
    }

    #[test]
    fn a_column_of_another_arrow_type_is_an_error_of_the_read() {
        let n = 2;
        let numbers = || Arc::new(UInt64Array::from(vec![1u64; n])) as ArrayRef;
        let flags = || Arc::new(BooleanArray::from(vec![true; n])) as ArrayRef;
        let routes = |name: &str, column: ArrayRef| {
            let mut cols = vec![
                ("vrf", text(&[Some("default"); 2])),
                ("prefix", text(&[Some("192.0.2.0/24"); 2])),
                ("protocol", text(&[Some("bgp"); 2])),
                ("selected", flags()),
                ("distance", numbers()),
                ("blob", text(&[Some("b6"); 2])),
                ("index", index(n as u64)),
            ];
            for c in cols.iter_mut().filter(|c| c.0 == name) {
                c.1 = column.clone();
            }
            RecordBatch::try_from_iter(cols).unwrap()
        };
        let mut w = Words::default();
        for (name, column) in [
            ("prefix", numbers()),
            ("selected", text(&[Some("true"); 2])),
            ("distance", flags()),
        ] {
            let batch = routes(name, column);
            let mut c = Cols::new(&batch, "r1", "routes").expect("blob and index are read");
            assert!(
                matches!(route_rows(&mut c, &mut w), Err(StoreError::Table(_))),
                "{name}"
            );
        }
        for (name, column) in [("blob", numbers()), ("index", flags())] {
            let batch = routes(name, column);
            assert!(
                matches!(Cols::new(&batch, "r1", "routes"), Err(StoreError::Table(_))),
                "{name}"
            );
        }
        let batch = RecordBatch::try_from_iter(vec![
            ("interface", text(&[Some("eth0"); 2])),
            ("ip", text(&[Some("192.0.2.1"); 2])),
            ("mac", flags()),
            ("blob", text(&[Some("b6"); 2])),
            ("index", index(n as u64)),
        ])
        .unwrap();
        let mut c = Cols::new(&batch, "r1", "neighbours").unwrap();
        assert!(matches!(
            neighbour_rows(&mut c, &mut w),
            Err(StoreError::Table(_))
        ));
    }

    #[test]
    fn a_routes_table_of_a_version_other_than_1_2_or_3_is_an_error() {
        assert!(matches!(route_version(Some(1)), Ok(true)));
        assert!(matches!(route_version(Some(2)), Ok(false)));
        assert!(matches!(route_version(Some(3)), Ok(false)));
        for v in [0, 4, u32::MAX] {
            assert!(
                matches!(
                    route_version(Some(v)),
                    Err(StoreError::SchemaVersion { found, .. }) if found == v
                ),
                "{v}"
            );
        }
        assert!(route_version(None).is_err());
    }

    #[test]
    fn cells_with_one_text_are_equal() {
        let p: Prefix = "192.0.2.0/24".parse().unwrap();
        assert_eq!(
            Typed::<Prefix>::Text("192.0.2.0/24".into()),
            Typed::Value(p)
        );
        assert_eq!(
            Typed::Value(p),
            Typed::<Prefix>::Text("192.0.2.0/24".into())
        );
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(Typed::<IpAddr>::Text("2001:db8::1".into()), Typed::Value(a));
        assert_ne!(Typed::<IpAddr>::Text("2001:DB8::1".into()), Typed::Value(a));
        let m: Mac = "00:00:5e:00:53:01".parse().unwrap();
        assert_eq!(
            Typed::<Mac>::Text("00:00:5e:00:53:01".into()),
            Typed::Value(m)
        );
        let texts = [
            "192.0.2.0/24",
            "192.0.2.1/24",
            "2001:db8::/32",
            "2001:DB8::/32",
            "x",
        ];
        let cells = |t: &str| -> [Typed<Prefix>; 2] { [Typed::new(t), Typed::Text(t.into())] };
        for a in texts {
            for b in texts {
                for x in cells(a) {
                    for y in cells(b) {
                        assert_eq!(x == y, a == b, "{a} {b}");
                        assert_eq!(x == y, x.text() == y.text(), "{a} {b}");
                    }
                }
            }
        }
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
        let mut c = Cols::new(&batch, "r1", "neighbours").unwrap();
        let rows: Vec<NeighbourRow> = neighbour_rows(&mut c, &mut w)
            .unwrap()
            .into_iter()
            .collect::<Result<_, _>>()
            .expect("each row is read");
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

    #[test]
    fn a_route_protocol_keeps_the_text_of_the_cell() {
        let texts = [
            "kernel",
            "connected",
            "direct",
            "local",
            "static",
            "rip",
            "ripng",
            "ospf",
            "ospf6",
            "isis",
            "eigrp",
            "bgp",
            "hsrp",
            "vrrp",
            "ospf-1",
            "bgp-65000",
            "BGP",
            "am",
            "unknown",
            "",
        ];
        let n = texts.len();
        let batch = RecordBatch::try_from_iter(vec![
            ("vrf", text(&vec![Some("default"); n])),
            ("prefix", text(&vec![Some("192.0.2.0/24"); n])),
            (
                "protocol",
                text(&texts.iter().copied().map(Some).collect::<Vec<_>>()),
            ),
            (
                "selected",
                Arc::new(BooleanArray::from(vec![true; n])) as ArrayRef,
            ),
            (
                "distance",
                Arc::new(UInt64Array::from(
                    (0..n as u64).map(|i| 250 + i).collect::<Vec<u64>>(),
                )) as ArrayRef,
            ),
            (
                "metric",
                Arc::new(UInt64Array::from(
                    (0..n as u64)
                        .map(|i| u64::from(u32::MAX) - 1 + i)
                        .collect::<Vec<u64>>(),
                )) as ArrayRef,
            ),
            ("blob", text(&vec![Some("b3"); n])),
            ("index", index(n as u64)),
        ])
        .unwrap();
        let (rows, unread) = read_routes(&batch);
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!(rows.len(), n);
        for (i, (r, t)) in rows.iter().zip(texts).enumerate() {
            assert_eq!(r.protocol.as_str(), t);
            assert_eq!(r.protocol.to_string(), t);
            assert_eq!(r.protocol, RouteProtocol::from(t));
            let other = matches!(r.protocol, RouteProtocol::Other(_));
            assert_eq!(other, i >= 14, "{t}");
            // A distance above 255 and a metric above `u32::MAX` are not
            // held.
            assert_eq!(r.distance, u8::try_from(250 + i).ok(), "{i}");
            assert_eq!(
                r.metric,
                u32::try_from(u64::from(u32::MAX) - 1 + i as u64).ok(),
                "{i}"
            );
        }
        assert_eq!(rows[11].protocol, RouteProtocol::Bgp);
        assert_ne!(rows[11].protocol, rows[16].protocol);
    }

    #[test]
    fn the_rows_of_a_read_share_the_text_of_a_protocol_and_of_a_next_hop() {
        let batch = RecordBatch::try_from_iter(vec![
            ("vrf", text(&[Some("default"); 2])),
            ("prefix", text(&[Some("192.0.2.0/24"); 2])),
            ("protocol", text(&[Some("ospf-1"); 2])),
            (
                "selected",
                Arc::new(BooleanArray::from(vec![true; 2])) as ArrayRef,
            ),
            ("next_hop", text(&[Some("198.51.100.1%RED"); 2])),
            ("interface", text(&[Some("Eth1/1"); 2])),
            ("blob", text(&[Some("b4"); 2])),
            ("index", index(2)),
        ])
        .unwrap();
        let (rows, unread) = read_routes(&batch);
        assert!(unread.is_empty(), "{unread:?}");
        let (RouteProtocol::Other(a), RouteProtocol::Other(b)) =
            (&rows[0].protocol, &rows[1].protocol)
        else {
            panic!("ospf-1 is not a variant");
        };
        assert!(Word::ptr_eq(a, b));
        let (Some(Typed::Text(a)), Some(Typed::Text(b))) = (&rows[0].next_hop, &rows[1].next_hop)
        else {
            panic!("198.51.100.1%RED is not an address");
        };
        assert!(Arc::ptr_eq(a, b));
        assert!(Word::ptr_eq(
            rows[0].interface.as_ref().unwrap(),
            rows[1].interface.as_ref().unwrap()
        ));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn route_rows_stay_within_the_inline_and_shared_text_budgets() {
        use std::mem::size_of;
        assert!(size_of::<RouteRow>() <= 128);
        assert!(size_of::<RouteProtocol>() <= 16);
        assert!(size_of::<Option<Word>>() <= 8);
        assert!(size_of::<Typed<Prefix>>() <= 24);
        assert!(size_of::<Option<Typed<IpAddr>>>() <= 24);
        assert!(size_of::<Typed<Mac>>() <= 16);
        // Keep the number of rows constant and vary only the interface.
        // Count each live string payload once by allocation identity.
        for distinct in [false, true] {
            let names: Vec<_> = (0..32)
                .map(|i| format!("Eth1/{:02}", if distinct { i } else { 0 }))
                .collect();
            let batch = batch_of(
                vec![
                    ("vrf", text(&[Some("default"); 32])),
                    ("prefix", text(&[Some("192.0.2.0/24"); 32])),
                    ("protocol", text(&[Some("ospf-1"); 32])),
                    (
                        "selected",
                        Arc::new(BooleanArray::from(vec![true; 32])) as ArrayRef,
                    ),
                    ("next_hop", text(&[Some("198.51.100.1%RED"); 32])),
                    (
                        "interface",
                        text(&names.iter().map(|n| Some(n.as_str())).collect::<Vec<_>>()),
                    ),
                ],
                32,
            );
            let (rows, unread) = read_routes(&batch);
            assert!(unread.is_empty());
            assert_eq!(rows.len(), 32);
            let mut retained = std::collections::BTreeMap::new();
            for (r, name) in rows.iter().zip(names) {
                let iface = r.interface.as_deref().unwrap();
                assert_eq!(iface, name);
                let Some(Typed::Text(hop)) = &r.next_hop else {
                    panic!("text next hop")
                };
                for s in [iface, &r.vrf, r.protocol.as_str(), hop.as_ref()] {
                    retained.insert(s.as_ptr(), s.len());
                }
            }
            assert_eq!(
                retained.values().sum::<usize>(),
                "default".len()
                    + "ospf-1".len()
                    + "198.51.100.1%RED".len()
                    + "Eth1/00".len() * if distinct { 32 } else { 1 }
            );
        }
    }

    /// A batch with the columns `columns` and the blob and index columns of
    /// `n` rows.
    fn batch_of(mut columns: Vec<(&str, ArrayRef)>, n: u64) -> RecordBatch {
        columns.push(("blob", text(&vec![Some("b1"); n as usize])));
        columns.push(("index", index(n)));
        RecordBatch::try_from_iter(columns).unwrap()
    }

    /// The unread rows of the cells of a read.
    fn unread_cells<T>(cells: Vec<Read<T>>) -> (usize, Vec<UnreadRow>) {
        let read = cells.iter().filter(|c| c.is_ok()).count();
        (read, cells.into_iter().filter_map(Result::err).collect())
    }

    fn unread(table: &'static str, interface: Option<&str>, i: u64) -> UnreadRow {
        UnreadRow {
            table,
            interface: interface.map(Arc::from),
            span: row_span("r1", table, "b1", i),
        }
    }

    #[test]
    fn a_row_with_no_value_in_a_required_column_is_an_unread_row_of_its_table() {
        let mut w = Words::default();
        let b = batch_of(
            vec![
                ("interface", text(&[Some("eth0"), Some("eth1"), None])),
                (
                    "prefix",
                    text(&[Some("192.0.2.1/24"), None, Some("198.51.100.1/24")]),
                ),
            ],
            3,
        );
        let mut c = Cols::new(&b, "r1", ADDRESSES.name).unwrap();
        assert_eq!(
            unread_cells(address_rows(&mut c, &mut w).unwrap()),
            (
                1,
                vec![
                    unread("addresses", Some("eth1"), 1),
                    unread("addresses", None, 2)
                ]
            )
        );
        let b = batch_of(
            vec![
                ("interface", text(&[Some("eth0"), Some("eth1"), None])),
                ("ip", text(&[Some("192.0.2.2"), None, Some("198.51.100.2")])),
            ],
            3,
        );
        let mut c = Cols::new(&b, "r1", NEIGHBOURS.name).unwrap();
        assert_eq!(
            unread_cells(neighbour_rows(&mut c, &mut w).unwrap()),
            (
                1,
                vec![
                    unread("neighbours", Some("eth1"), 1),
                    unread("neighbours", None, 2)
                ]
            )
        );
        // The third row has no admin state.
        let b = batch_of(
            vec![
                ("interface", text(&[Some("eth0"), None, Some("eth2")])),
                (
                    "admin_up",
                    Arc::new(BooleanArray::from(vec![Some(true), Some(true), None])) as ArrayRef,
                ),
            ],
            3,
        );
        let mut c = Cols::new(&b, "r1", LINKS.name).unwrap();
        let links = link_rows(&mut c, &mut w).unwrap();
        let missing_admin = &links[2].as_ref().unwrap().0;
        assert_eq!(missing_admin.interface.as_ref(), "eth2");
        assert_eq!(missing_admin.admin_up, None);
        assert_eq!(unread_cells(links), (2, vec![unread("links", None, 1)]));
        let b = batch_of(vec![("interface", text(&[Some("eth0"), None]))], 2);
        let mut c = Cols::new(&b, "r1", LINK_SPEEDS.name).unwrap();
        assert_eq!(
            unread_cells(speed_rows(&mut c, &mut w).unwrap()),
            (1, vec![unread("link_speeds", None, 1)])
        );
        let b = batch_of(
            vec![
                (
                    "vlan",
                    Arc::new(UInt64Array::from(vec![Some(10), None, Some(20)])) as ArrayRef,
                ),
                (
                    "mac",
                    text(&[Some("00:00:5e:00:53:01"), Some("00:00:5e:00:53:02"), None]),
                ),
            ],
            3,
        );
        let mut c = Cols::new(&b, "r1", MAC_TABLE.name).unwrap();
        assert_eq!(
            unread_cells(mac_rows(&mut c, &mut w).unwrap()),
            (
                1,
                vec![unread("mac_table", None, 1), unread("mac_table", None, 2)]
            )
        );
    }

    #[test]
    fn an_unread_row_gates_the_rows_of_its_interface_or_of_its_table() {
        let neighbour = |interface: &str, ip: &str, i| NeighbourRow {
            interface: interface.into(),
            ip: Typed::new(ip),
            mac: None,
            state: None,
            span: row_span("r1", "neighbours", "b1", i),
        };
        let mut col = Collected {
            neighbours: vec![
                neighbour("eth0", "192.0.2.1", 0),
                neighbour("eth1", "198.51.100.1", 1),
            ],
            speeds: vec![SpeedRow {
                interface: "eth0".into(),
                mbps: Some(1000),
                duplex: None,
                span: row_span("r1", "link_speeds", "b1", 0),
            }],
            macs: vec![MacRow {
                vlan: 10,
                mac: Typed::new("00:00:5e:00:53:01"),
                port: Some("eth0".into()),
                kind: None,
                span: row_span("r1", "mac_table", "b1", 0),
            }],
            ..Collected::default()
        };
        assert_eq!(col.read_neighbours().count(), 2);
        assert_eq!(col.read_speeds().len(), 1);
        assert_eq!(col.read_macs().len(), 1);
        assert!(col.device_gates().is_empty());
        assert!(col.unread_routes_of("default").is_empty());
        col.unread_rows = vec![
            unread("neighbours", Some("eth1"), 2),
            unread("link_speeds", None, 1),
            unread("mac_table", None, 1),
            unread("links", None, 3),
            unread("links", Some("eth1"), 6),
            unread("addresses", Some("eth0"), 4),
        ];
        let kept: Vec<&str> = col.read_neighbours().map(|n| &*n.interface).collect();
        assert_eq!(kept, ["eth0"]);
        assert!(col.read_speeds().is_empty());
        assert!(col.read_macs().is_empty());
        assert_eq!(col.unread_macs(), [row_span("r1", "mac_table", "b1", 1)]);
        assert_eq!(
            col.device_gates(),
            [(LINKS_NOT_READ.to_string(), row_span("r1", "links", "b1", 3))]
        );
        // An unread address row is unread in each VRF.
        for vrf in ["default", "RED"] {
            assert_eq!(
                col.unread_routes_of(vrf),
                [row_span("r1", "addresses", "b1", 4)],
                "{vrf}"
            );
        }
        assert_eq!(
            col.interface_gates(),
            [("eth1".to_string(), row_span("r1", "links", "b1", 6))]
        );
        assert!(gates_interface("eth1", "eth1.10"));
        assert!(!gates_interface("eth1", "eth10"));
        assert_eq!(col.unread_notes().len(), 6);
        col.unread_rows.push(unread("neighbours", None, 5));
        assert_eq!(col.read_neighbours().count(), 0);
    }
}
