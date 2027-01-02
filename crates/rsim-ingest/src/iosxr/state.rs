//! The collected text sections of an IOS-XR router that the lowering reads,
//! each parsed by its TextFSM template: the interface state, the VRF
//! members, the route table, ARP, the LLDP and CDP neighbours and the HSRP
//! and VRRP groups. Each row keeps the line range of its record in the section.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::OnceLock;

use rsim_core::{Mac, Prefix, SourceSpan};
use rsim_textfsm::{Field, Library, Traced};

use super::profile::{
    ARP_OWN, BACKUP_MARK, DOT1Q_TAG_BYTES, ENCAP_ARPA, ENCAP_DOT1Q, ETHERNET_HEADER_BYTES,
    PLATFORM, STATE_ADMIN_DOWN, STATE_DOWN, STATE_UP,
};
use crate::links::Neighbour;
use crate::nxos::names::Names;
use crate::nxos::state::{mac, neighbour_name};

/// The sections that the lowering reads, each with the command that selects
/// its template in the index.
pub const SECTIONS: &[(&str, &str)] = &[
    ("interfaces", "show interfaces"),
    ("vrfs", "show vrf all detail"),
    ("rib", "show route vrf all ipv4"),
    ("arp", "show arp vrf all"),
    ("lldp", "show lldp neighbors detail"),
    ("cdp", "show cdp neighbors detail"),
    ("hsrp", "show hsrp"),
    ("vrrp", "show vrrp"),
];

/// The state of an interface from `show interfaces`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfState {
    pub evidence: crate::interface::Evidence,
    /// Operational IPv4 address and prefix length, when printed.
    pub ipv4: Option<(std::net::Ipv4Addr, u8)>,
    /// True if the interface and its line protocol are up, false if either
    /// is down, and `None` for another word.
    pub oper_up: Option<bool>,
    /// True if the interface state is `administratively down`.
    pub admin_down: bool,
    pub mac: Option<Mac>,
    pub bia: Option<Mac>,
    /// The speed in Mbit/s and the duplex, if the record prints them.
    pub speed_mbps: Option<u64>,
    pub full_duplex: Option<bool>,
    /// The layer 3 MTU in bytes, for an Ethernet interface whose record
    /// prints a nonzero MTU.
    pub mtu: Option<u64>,
    pub span: SourceSpan,
}

/// An HSRP group of `show hsrp`, or an HSRP or VRRP group of a brief
/// form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HsrpRow {
    pub interface: String,
    pub group: u32,
    /// The state word as printed, for example `Active`.
    pub state: String,
    /// The group address: an IPv4 address, an IPv6 address, or `None` for
    /// another word.
    pub address: Option<IpAddr>,
    pub peer: Option<std::net::Ipv4Addr>,
    pub span: SourceSpan,
}

/// The members of a VRF from `show vrf all detail`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VrfMembers {
    pub vrf: String,
    pub interfaces: Vec<String>,
    pub span: SourceSpan,
}

/// One path of a route of `show route vrf all ipv4`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutePath {
    pub vrf: String,
    pub prefix: Prefix,
    /// The route code as printed, for example `O E2` or `S*`.
    pub protocol: String,
    /// The next hop, or `None` for a directly connected path.
    pub gateway: Option<IpAddr>,
    /// The egress interface, if the line has one.
    pub interface: Option<String>,
    /// The VRF of a next hop in another VRF, `(nexthop in vrf <name>)`.
    pub other_vrf: Option<String>,
    /// True for a backup path, marked `(!)`.
    pub backup: bool,
    /// The administrative distance and the metric of `[<distance>/<metric>]`.
    pub distance: Option<u8>,
    pub metric: Option<u32>,
    pub span: SourceSpan,
}

/// A line of the route table section that the template did not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadRoute {
    pub ipv4: bool,
    /// The VRF of the line, if a `VRF:` line came before it.
    pub vrf: Option<String>,
    /// The prefix of the route of the line: the prefix on the line, or for
    /// a path line, the prefix of the route line above it.
    pub prefix: Option<Prefix>,
    pub text: String,
    pub span: SourceSpan,
}

/// The route table section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rib {
    pub paths: Vec<RoutePath>,
    pub unread: Vec<UnreadRoute>,
    /// The VRFs whose table header the section holds, also with no route.
    pub tables: BTreeSet<String>,
    /// The notes of a route table section that is not read, when another
    /// route table section of the device is read.
    pub notes: Vec<String>,
}

/// An ARP row with a MAC of a neighbour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArpRow {
    pub ip: IpAddr,
    pub mac: Mac,
    pub interface: String,
    pub span: SourceSpan,
}

/// A section that is not in the snapshot is `None`. A section that its
/// template cannot parse is an error with the reason.
pub type Section<T> = Option<Result<T, String>>;

/// The collected sections of a router.
#[derive(Clone, Debug, Default)]
pub struct State {
    pub interfaces: Section<BTreeMap<String, IfState>>,
    pub vrfs: Section<Vec<VrfMembers>>,
    pub rib: Section<Rib>,
    pub arp: Section<Vec<ArpRow>>,
    /// The rows of the IPv6 neighbour table.
    pub nd: Section<Vec<ArpRow>>,
    /// The VRFs whose IPv6 route table is in `rib`.
    pub ipv6_vrfs: BTreeSet<String>,
    pub lldp: Section<Vec<Neighbour>>,
    /// First source line of each LLDP record the parser could not read.
    pub lldp_unread: Vec<usize>,
    pub cdp: Section<Vec<Neighbour>>,
    pub hsrp: Section<Vec<HsrpRow>>,
    pub vrrp: Section<Vec<HsrpRow>>,
    /// The members of the section `bundle_members`, if it is in the
    /// snapshot.
    pub bundles: Option<Result<BTreeMap<String, crate::bundles::Member>, String>>,
    pub bundle_coverage: crate::bundles::Coverage,
}

/// The templates that the crate carries.
pub(crate) fn library() -> Result<&'static Library, String> {
    static LIB: OnceLock<Result<Library, String>> = OnceLock::new();
    LIB.get_or_init(|| Library::builtin().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(Clone::clone)
}

/// True for the time line that IOS-XR prints before each answer, for
/// example `Tue Nov 17 10:00:00.000 UTC`.
pub(crate) fn is_time_line(line: &str) -> bool {
    let w: Vec<&str> = line.split_whitespace().collect();
    matches!(
        w.first(),
        Some(&("Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun"))
    ) && w.len() >= 4
        && w[3].matches(':').count() == 2
}

/// The records of a section with the line ranges in the section.
pub(crate) struct Parsed {
    pub(crate) traced: Traced,
    /// The number of lines before the text that the template read.
    offset: usize,
    file: String,
}

impl Parsed {
    pub(crate) fn column(&self, name: &str) -> Option<usize> {
        self.traced.table.header.iter().position(|h| h == name)
    }

    pub(crate) fn text<'a>(&self, record: &'a [Field], name: &str) -> &'a str {
        self.column(name)
            .and_then(|i| record.get(i))
            .and_then(Field::as_text)
            .unwrap_or_default()
    }

    pub(crate) fn list(&self, record: &[Field], name: &str) -> Vec<String> {
        match self.column(name).and_then(|i| record.get(i)) {
            Some(Field::List(items)) => items
                .iter()
                .filter_map(|x| match x {
                    rsim_textfsm::Item::Text(t) => Some(t.clone()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn span(&self, first: usize, last: usize) -> SourceSpan {
        let n = |x: usize| u32::try_from(x + self.offset).unwrap_or(u32::MAX);
        SourceSpan::new(&self.file, n(first), n(last.max(first)))
    }

    /// Moves the spans down by `lines` lines, for a text that starts below
    /// the first line of its section.
    pub(crate) fn shift(&mut self, lines: usize) {
        self.offset += lines;
    }

    /// Each record with its span.
    pub(crate) fn records(&self) -> impl Iterator<Item = (&[Field], SourceSpan)> {
        self.traced
            .table
            .records
            .iter()
            .zip(&self.traced.lines)
            .map(|(r, (a, b))| (r.as_slice(), self.span(*a, *b)))
    }
}

/// Count actual decoder entries within one synchronous assembly test.
/// Calls on other harness threads never enter this sample.
#[cfg(test)]
pub(crate) mod decode_counts {
    use std::{cell::RefCell, collections::BTreeMap};

    pub(crate) type Counts = BTreeMap<(String, String), usize>;

    thread_local! {
        static ENTRIES: RefCell<Option<Counts>> = const { RefCell::new(None) };
    }

    pub(crate) fn record(platform: &str, file: &str) {
        ENTRIES.with_borrow_mut(|entries| {
            if let Some(counts) = entries {
                *counts
                    .entry((platform.to_string(), file.to_string()))
                    .or_default() += 1;
            }
        });
    }

    pub(crate) fn count<T>(f: impl FnOnce() -> T) -> (T, Counts) {
        ENTRIES.set(Some(Counts::new()));
        let value = f();
        (value, ENTRIES.take().unwrap())
    }
}

/// Parses a section with the template of its command. The time line before
/// the answer is removed first.
pub(crate) fn parse(command: &str, bytes: &[u8], file: &str) -> Result<Parsed, String> {
    parse_on(PLATFORM, command, bytes, file, is_time_line)
}

/// Parses a section with the template of a platform and a command. A first
/// line for which `skip` is true is removed first.
pub(crate) fn parse_on(
    platform: &str,
    command: &str,
    bytes: &[u8],
    file: &str,
    skip: fn(&str) -> bool,
) -> Result<Parsed, String> {
    #[cfg(test)]
    decode_counts::record(platform, file);
    let lib = library()?;
    let (name, template) = lib
        .find(platform, command)
        .ok_or_else(|| format!("no template for {command}"))?;
    let text = String::from_utf8_lossy(bytes);
    let mut lines = rsim_textfsm::split_lines(&text);
    let first = lines.next().unwrap_or_default();
    let (body, offset) = if skip(first) {
        let start = lines
            .next()
            .map_or(text.len(), |l| l.as_ptr() as usize - text.as_ptr() as usize);
        (&text[start..], 1)
    } else {
        (&text[..], 0)
    };
    let traced = if name == "cisco_ios_show_ip_route.textfsm" {
        template.parse_keyed(body, "NETWORK")
    } else {
        template.parse_traced(body)
    }
    .map_err(|e| format!("{name}: {e}"))?;
    Ok(Parsed {
        traced,
        offset,
        file: file.to_string(),
    })
}

/// The command of a section name.
fn command(section: &str) -> &'static str {
    SECTIONS
        .iter()
        .find(|(n, _)| *n == section)
        .map_or("", |(_, c)| c)
}

fn section<T>(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
    name: &str,
    read: impl FnOnce(&Parsed) -> Result<T, String>,
) -> Section<T> {
    let (bytes, file) = sections.get(name)?;
    Some(parse(command(name), bytes, file).and_then(|p| read(&p)))
}

/// Keep the public template strict. IOS XR can print a colon-delimited
/// chassis MAC, which identifies the same chassis. Convert that one field
/// without changing source lines. On a malformed block keep other records.
fn lldp_section(
    bytes: &[u8],
    file: &str,
    names: &Names,
    unread: &mut Vec<usize>,
) -> Result<Vec<Neighbour>, String> {
    let text = String::from_utf8_lossy(bytes);
    if text
        .lines()
        .any(|line| line.trim() == "% LLDP is not enabled")
    {
        return Err("LLDP not enabled on the device".into());
    }
    let mut body = String::new();
    let mut blocks = Vec::new();
    for (offset, line) in text.lines().enumerate() {
        if line.starts_with("--------------") {
            blocks.push((offset, body.len()));
        }
        if let Some(id) = line.strip_prefix("Chassis id:").map(str::trim)
            && id.contains(':')
            && mac(id).is_some()
        {
            let digits = id.replace(':', "");
            body.push_str(&format!(
                "Chassis id: {}.{}.{}",
                &digits[..4],
                &digits[4..8],
                &digits[8..]
            ));
        } else {
            body.push_str(line);
        }
        body.push('\n');
    }
    if blocks.is_empty()
        && text
            .lines()
            .any(|line| line.trim() == "Total entries displayed: 0")
    {
        return Ok(Vec::new());
    }
    let mut records = Vec::new();
    if let Ok(p) = parse(command("lldp"), body.as_bytes(), file) {
        records = lldp(&p, names);
        if !records.is_empty() && records.len() == blocks.len() {
            return Ok(records);
        }
        records.clear();
    }
    for (i, &(offset, start)) in blocks.iter().enumerate() {
        let end = blocks.get(i + 1).map_or(body.len(), |b| b.1);
        let mut rows = parse(command("lldp"), &body.as_bytes()[start..end], file)
            .map(|mut p| {
                p.shift(offset);
                lldp(&p, names)
            })
            .unwrap_or_default();
        if rows.len() == 1 {
            records.append(&mut rows);
        } else {
            unread.push(offset + 1);
        }
    }
    if records.is_empty() {
        return Err("no readable LLDP records or explicit empty table".into());
    }
    Ok(records)
}

/// Reads the collected sections. `names` resolves the interface names of
/// the sections to the names of the config.
pub fn read(sections: &BTreeMap<String, (Vec<u8>, String)>, names: &Names) -> State {
    read_with_routes(sections, names, rib_section(sections, &Names::default()))
}

pub(crate) fn read_with_routes(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
    names: &Names,
    mut rib: Section<Rib>,
) -> State {
    if let Some(Ok(routes)) = &mut rib {
        for path in &mut routes.paths {
            if let Some(interface) = &mut path.interface {
                *interface = names.resolve(interface);
            }
        }
    }
    let ipv6 = sections.get("rib_ipv6").map(|(bytes, file)| {
        Ok(super::ipv6::routes(
            &String::from_utf8_lossy(bytes),
            file,
            names,
        ))
    });
    let ipv6_vrfs = super::ipv6::merge(&mut rib, ipv6);
    let mut lldp_unread = Vec::new();
    let lldp = sections
        .get("lldp")
        .map(|(bytes, file)| lldp_section(bytes, file, names, &mut lldp_unread));
    let (bundles, mut bundle_coverage) = bundles(sections, &super::profile::BUNDLE, names);
    bundle_coverage.connected(&rib);
    State {
        interfaces: section(sections, "interfaces", |p| Ok(interfaces(p, names))),
        vrfs: section(sections, "vrfs", |p| Ok(vrfs(p, names))),
        rib,
        ipv6_vrfs,
        arp: section(sections, "arp", |p| Ok(arp(p, names))),
        nd: sections.get("ipv6_neighbors").map(|(bytes, file)| {
            super::ipv6::neighbours(&String::from_utf8_lossy(bytes), file, names)
        }),
        lldp,
        lldp_unread,
        cdp: section(sections, "cdp", |p| Ok(cdp(p, names))),
        hsrp: section(sections, "hsrp", |p| hsrp(p, names)),
        vrrp: section(sections, "vrrp", |p| hsrp(p, names)),
        bundles,
        bundle_coverage,
    }
}

/// IOS XR ASR 9000 show bundle reports the local active bandwidth
/// in kbps. A configured interface bandwidth is not a member speed.
#[derive(Clone)]
pub(crate) struct BundleCapacity {
    minimum: u64,
    speeds: Option<crate::bundles::Rates>,
}

impl BundleCapacity {
    pub(crate) fn survives(&self, down: &BTreeSet<String>) -> Option<bool> {
        let (low, high) = self.speeds.as_ref()?.remaining(down)?;
        if low >= self.minimum {
            Some(true)
        } else if high.is_some_and(|kbps| kbps < self.minimum) {
            Some(false)
        } else {
            None
        }
    }
}

/// A standby replaces a lost active slot. The operational port ID
/// includes the priority, with the lowest priority value selected first.
pub(crate) fn bundle_capacities(
    cfg: &super::Config,
    state: &State,
    sections: &BTreeMap<String, (Vec<u8>, String)>,
) -> BTreeMap<String, BundleCapacity> {
    let mut out: BTreeMap<_, _> = cfg
        .interfaces
        .iter()
        .filter_map(|i| {
            Some((
                i.name.clone(),
                BundleCapacity {
                    minimum: i.min_bandwidth?,
                    speeds: None,
                },
            ))
        })
        .collect();
    if out.is_empty() {
        return out;
    }
    let (Some(Ok(members)), Some((bytes, _))) = (&state.bundles, sections.get("bundle_members"))
    else {
        return out;
    };
    let mut disputed = BTreeSet::new();
    let mut current = String::new();
    for line in String::from_utf8_lossy(bytes).lines() {
        let line = line.trim();
        if let Some(id) = line.strip_prefix("Bundle-Ether") {
            current = format!("Bundle-Ether{}", id.trim());
        } else if line.starts_with("Minimum active links / bandwidth:")
            && let Some(limit) = out.get(&current)
        {
            let words: Vec<_> = line.split_whitespace().collect();
            let confirmed = matches!(words.as_slice(), [.., "/", n, "kbps"]
                if n.parse().ok() == Some(limit.minimum));
            if !confirmed {
                disputed.insert(current.clone());
            }
        }
    }
    let mut configured = BTreeMap::<_, BTreeSet<_>>::new();
    for i in &cfg.interfaces {
        if let Some((id, _)) = i.bundle {
            configured
                .entry(format!("Bundle-Ether{id}"))
                .or_default()
                .insert(i.name.clone());
        }
    }
    for (name, cap) in &mut out {
        let Some(ports) = configured.get(name) else {
            continue;
        };
        if disputed.contains(name)
            || members
                .iter()
                .any(|(port, m)| m.aggregate == *name && !ports.contains(port))
        {
            continue;
        }
        let Some(group) = state.bundle_coverage.groups.get(name) else {
            continue;
        };
        let mut measured = crate::bundles::Rates::default();
        let complete = ports.iter().all(|port| {
            let Some(m) = members.get(port).filter(|m| m.aggregate == *name) else {
                return false;
            };
            let (priority, rate) = group.rates.get(port).copied().unwrap_or_default();
            if m.bundled == Some(true) {
                measured.active.insert(port.clone(), rate);
            } else if m.standby() {
                measured.standby.insert(port.clone(), (priority, rate));
            } else {
                return m.bundled == Some(false);
            }
            true
        });
        cap.speeds = complete.then_some(measured);
    }
    out
}

/// The members of the section `bundle_members` by the rules `rules`.
pub(crate) fn bundles(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
    rules: &crate::bundles::Rules,
    names: &Names,
) -> (Option<crate::bundles::Members>, crate::bundles::Coverage) {
    let (mut members, mut coverage) = match sections.get("bundle_members") {
        Some((bytes, file)) => {
            let (rows, coverage) =
                crate::bundles::observe(&String::from_utf8_lossy(bytes), file, rules, names);
            (Some(rows), coverage)
        }
        None => (None, crate::bundles::Coverage::default()),
    };
    if rules.form == crate::bundles::Form::Summary
        && let Some((bytes, file)) = sections.get("bundle_detail")
    {
        let mut fallback = BTreeMap::new();
        let rows = members
            .as_mut()
            .and_then(|r| r.as_mut().ok())
            .unwrap_or(&mut fallback);
        crate::bundles::detail(
            &String::from_utf8_lossy(bytes),
            file,
            names,
            rows,
            &mut coverage,
        );
        if !fallback.is_empty() {
            coverage.incomplete |= members.is_some();
            members = Some(Ok(fallback));
        }
    }
    (members, coverage)
}

/// The VRFs with a path or a line of the route table section, if the
/// section is in the snapshot and its template parses it.
pub fn rib_vrfs(sections: &BTreeMap<String, (Vec<u8>, String)>) -> BTreeSet<String> {
    match rib_section(sections, &Names::default()) {
        Some(Ok(r)) => vrfs_of(&r),
        _ => BTreeSet::new(),
    }
}

/// The VRFs with a path or a line of a route table.
/// The VRFs and OSPF versions of the route table section with a default
/// route that is not an OSPF route, if the section is in the snapshot and
/// its template parses it.
pub fn rib_defaults(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
) -> BTreeSet<(String, rsim_routing::ospf::Version)> {
    match rib_section(sections, &Names::default()) {
        Some(Ok(r)) => defaults_of(&r),
        _ => BTreeSet::new(),
    }
}

/// The bandwidth in kbit/s of each interface of the section `interfaces`,
/// from the field `BW` of `show interfaces`.
pub fn interface_bandwidths(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
) -> BTreeMap<String, u64> {
    match section(sections, "interfaces", |p| Ok(bandwidths_of(p))) {
        Some(Ok(b)) => b,
        _ => BTreeMap::new(),
    }
}

/// The bandwidth of each record of a parsed `show interfaces` section.
pub(crate) fn bandwidths_of(p: &Parsed) -> BTreeMap<String, u64> {
    let names = Names::default();
    crate::interface::bandwidths(p.records().filter_map(|(r, _)| {
        let bw = kbit(p.text(r, "BANDWIDTH"))?;
        Some((names.resolve(p.text(r, "INTERFACE")), bw))
    }))
}

/// A bandwidth text such as `1000000 Kbit` in kbit/s.
fn kbit(s: &str) -> Option<u64> {
    let (n, unit) = s.trim().split_once(char::is_whitespace)?;
    let n: u64 = n.parse().ok()?;
    (unit.trim() == "Kbit" && n > 0).then_some(n)
}

/// The VRFs and OSPF versions of `r` with a default route whose route code
/// is not `O`.
pub(crate) fn defaults_of(r: &Rib) -> BTreeSet<(String, rsim_routing::ospf::Version)> {
    r.paths
        .iter()
        .filter(|p| !p.backup && p.prefix.len() == 0)
        .filter(|p| {
            let first = p.protocol.split_whitespace().next().unwrap_or_default();
            first.split('*').next().unwrap_or_default() != "O"
        })
        .map(|p| {
            let v = if p.prefix.addr().is_ipv4() {
                rsim_routing::ospf::Version::V2
            } else {
                rsim_routing::ospf::Version::V3
            };
            (p.vrf.clone(), v)
        })
        .collect()
}

pub(crate) fn vrfs_of(r: &Rib) -> BTreeSet<String> {
    r.paths
        .iter()
        .map(|p| p.vrf.clone())
        .chain(r.unread.iter().filter_map(|u| u.vrf.clone()))
        .chain(r.tables.iter().cloned())
        .collect()
}

/// The route table section `rib`, with the VRF of each line
/// `VRF: <name>` in [`Rib::tables`].
pub(crate) fn rib_section(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
    names: &Names,
) -> Section<Rib> {
    let text = sections
        .get("rib")
        .map(|(b, _)| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    section(sections, "rib", |p| {
        let headers = vrf_headers(&text);
        // As with IPv6, global routes can precede the named VRFs.
        // Never reinterpret an unlabelled block as a second global table.
        let first = rsim_textfsm::split_lines(&text)
            .position(|line| line.starts_with("VRF:"))
            .map_or(usize::MAX, |i| i + 1);
        let before = if headers.contains(super::profile::DEFAULT_VRF) {
            0
        } else {
            first
        };
        let mut r = rib(p, names, before);
        r.tables = headers;
        Ok(r)
    })
}

/// The name of each line `VRF: <name>` of a route table section, with a
/// name of 1 word.
fn vrf_headers(text: &str) -> BTreeSet<String> {
    rsim_textfsm::split_lines(text)
        .filter_map(|l| l.trim_end().strip_prefix(super::profile::RIB_VRF_HEADER))
        .map(str::trim)
        .filter(|n| !n.is_empty() && !n.contains(char::is_whitespace))
        .map(str::to_string)
        .collect()
}

pub(crate) fn interface_ipv4(ip: &str, len: &str) -> Option<(std::net::Ipv4Addr, u8)> {
    let ip = ip.parse::<std::net::Ipv4Addr>().ok()?;
    let len = len.parse::<u8>().ok()?;
    (len <= 32 && !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast())
        .then_some((ip, len))
}

#[derive(Default)]
pub(crate) struct InterfaceFields {
    pub admin: rsim_store::transport::Observation<bool>,
    pub oper: rsim_store::transport::Observation<bool>,
    pub ipv4: rsim_store::transport::Observation<(std::net::Ipv4Addr, u8)>,
    pub mac: rsim_store::transport::Observation<Mac>,
    pub bia: rsim_store::transport::Observation<Mac>,
    pub speed: rsim_store::transport::Observation<u64>,
    pub full: rsim_store::transport::Observation<bool>,
    pub mtu: rsim_store::transport::Observation<u64>,
}

pub(crate) fn resolve_interfaces(
    reports: BTreeMap<String, crate::interface::Report<InterfaceFields>>,
) -> BTreeMap<String, IfState> {
    reports
        .into_iter()
        .map(|(name, report)| {
            let admin = report.fields.admin;
            let oper = report.fields.oper;
            let (span, evidence, fields) = report.finish(admin, oper);
            (
                name,
                IfState {
                    evidence,
                    ipv4: fields.ipv4.value(),
                    oper_up: oper.value(),
                    admin_down: admin.value() == Some(false),
                    mac: fields.mac.value(),
                    bia: fields.bia.value(),
                    speed_mbps: fields.speed.value(),
                    full_duplex: fields.full.value(),
                    mtu: fields.mtu.value(),
                    span,
                },
            )
        })
        .collect()
}

fn interfaces(p: &Parsed, names: &Names) -> BTreeMap<String, IfState> {
    let mut out = BTreeMap::new();
    for (r, span) in p.records() {
        let link = p.text(r, "LINK_STATUS").trim();
        let protocol = p.text(r, "ADMIN_STATE").trim();
        let oper_up = match (link, protocol) {
            (STATE_UP, STATE_UP) => Some(true),
            (STATE_DOWN | STATE_ADMIN_DOWN, _) | (_, STATE_DOWN) => Some(false),
            _ => None,
        };
        let fields = crate::interface::Report::<InterfaceFields>::row(
            &mut out,
            names.resolve(p.text(r, "INTERFACE")),
            span,
        );
        if matches!(link, STATE_ADMIN_DOWN | STATE_UP | STATE_DOWN) {
            fields.admin.record(link != STATE_ADMIN_DOWN);
        }
        fields.oper.record_if_present(oper_up);
        fields.ipv4.record_if_present(
            p.text(r, "IP_ADDRESS")
                .trim()
                .split_once('/')
                .and_then(|(ip, len)| interface_ipv4(ip, len)),
        );
        fields.mac.record_if_present(mac(p.text(r, "MAC_ADDRESS")));
        fields.bia.record_if_present(mac(p.text(r, "BIA")));
        fields.speed.record_if_present(speed(p.text(r, "SPEED")));
        fields.full.record_if_present(
            match p.text(r, "DUPLEX").trim().to_ascii_lowercase().as_str() {
                "full" | "full-duplex" => Some(true),
                "half" | "half-duplex" => Some(false),
                _ => None,
            },
        );
        fields.mtu.record_if_present(layer3_mtu(
            p.text(r, "MTU"),
            p.text(r, "ENCAPSULATION"),
            p.text(r, "VLAN_ID"),
        ));
    }
    resolve_interfaces(out)
}

/// The layer 3 MTU of a record of `show interfaces`: the printed MTU less
/// the Ethernet header, and less one 802.1Q tag for a sub-interface with
/// one VLAN. Another encapsulation and an MTU of 0 give `None`.
fn layer3_mtu(mtu: &str, encapsulation: &str, vlan: &str) -> Option<u64> {
    let printed: u64 = mtu.trim().parse().ok()?;
    let overhead = match encapsulation.trim() {
        ENCAP_ARPA => ETHERNET_HEADER_BYTES,
        ENCAP_DOT1Q if !vlan.trim().is_empty() => ETHERNET_HEADER_BYTES + DOT1Q_TAG_BYTES,
        _ => return None,
    };
    printed.checked_sub(overhead).filter(|m| *m > 0)
}

fn vrfs(p: &Parsed, names: &Names) -> Vec<VrfMembers> {
    p.records()
        .filter(|(r, _)| !p.text(r, "VRF").is_empty())
        .map(|(r, span)| VrfMembers {
            vrf: p.text(r, "VRF").to_string(),
            interfaces: p
                .list(r, "INTERFACES")
                .iter()
                .map(|i| names.resolve(i))
                .collect(),
            span,
        })
        .collect()
}

fn arp(p: &Parsed, names: &Names) -> Vec<ArpRow> {
    p.records()
        .filter(|(r, _)| p.text(r, "STATE") != ARP_OWN)
        .filter_map(|(r, span)| {
            Some(ArpRow {
                ip: p.text(r, "IP_ADDRESS").parse().ok()?,
                mac: mac(p.text(r, "MAC_ADDRESS"))?,
                interface: names.resolve(p.text(r, "INTERFACE")),
                span,
            })
        })
        .collect()
}

/// A speed of `show interfaces`, for example `1000Mb/s`, `10Gb/s` or
/// `1000Mbps`, in Mbit/s.
pub(crate) fn speed(s: &str) -> Option<u64> {
    let s = s.trim();
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = n.parse().ok()?;
    match unit {
        "Kb/s" | "Kbps" => Some(n / 1000),
        "Mb/s" | "Mbps" => Some(n),
        "Gb/s" | "Gbps" => n.checked_mul(1000),
        _ => None,
    }
}

/// The LLDP neighbours. The port ID is the MAC of the far port if it has
/// the form of a MAC. The name is the field `NEIGHBOR`, else the field
/// `NEIGHBOR_NAME`.
pub(crate) fn lldp(p: &Parsed, names: &Names) -> Vec<Neighbour> {
    p.records()
        .filter(|(r, _)| !p.text(r, "LOCAL_INTERFACE").is_empty())
        .map(|(r, span)| {
            let remote = p.text(r, "NEIGHBOR_PORT_ID").trim();
            Neighbour {
                port: names.resolve(p.text(r, "LOCAL_INTERFACE")),
                name: neighbour_name(p.text(r, "NEIGHBOR"))
                    .or_else(|| neighbour_name(p.text(r, "NEIGHBOR_NAME"))),
                remote_port: (!remote.is_empty()).then(|| remote.to_string()),
                chassis: mac(p.text(r, "CHASSIS_ID")),
                port_mac: mac(remote),
                span,
            }
        })
        .collect()
}

/// The CDP neighbours. The name is the system name, else the device ID.
pub(crate) fn cdp(p: &Parsed, names: &Names) -> Vec<Neighbour> {
    p.records()
        .filter(|(r, _)| !p.text(r, "LOCAL_INTERFACE").trim().is_empty())
        .map(|(r, span)| {
            let remote = p.text(r, "NEIGHBOR_INTERFACE").trim();
            Neighbour {
                port: names.resolve(p.text(r, "LOCAL_INTERFACE").trim()),
                name: neighbour_name(p.text(r, "NEIGHBOR_NAME"))
                    .or_else(|| neighbour_name(p.text(r, "CHASSIS_ID"))),
                remote_port: (!remote.is_empty()).then(|| remote.to_string()),
                chassis: None,
                port_mac: mac(remote),
                span,
            }
        })
        .collect()
}

/// Only a remote address in the field for the opposite role is useful.
/// The IOS brief, detail and XR templates use different column names.
pub(crate) fn gateway_peer(p: &Parsed, r: &[Field]) -> Option<std::net::Ipv4Addr> {
    let columns: &[&str] = match p.text(r, "STATE").to_ascii_lowercase().as_str() {
        "active" => &["STANDBY", "STANDBY_ADDR", "STANDBY_ROUTER"],
        "standby" => &["ACTIVE", "ACTIVE_ADDR", "ACTIVE_ROUTER"],
        "backup" => &["MASTER_ADDR", "MASTER_IP_ADDRESS"],
        _ => return None,
    };
    columns.iter().find_map(|k| p.text(r, k).parse().ok())
}

/// The HSRP or VRRP groups. The group address is the field `GROUP_ADDR`,
/// else the field `VIRTUAL_IP_ADDRESS`. A record with a group number that
/// is not a number makes the section unread.
pub(crate) fn hsrp(p: &Parsed, names: &Names) -> Result<Vec<HsrpRow>, String> {
    p.records()
        .map(|(r, span)| {
            let group = p.text(r, "GROUP");
            let address: Option<IpAddr> = p
                .text(r, "GROUP_ADDR")
                .parse()
                .or_else(|_| p.text(r, "VIRTUAL_IP_ADDRESS").parse())
                .ok();
            let family = p.text(r, "FAMILY");
            match (family, address) {
                ("IPv4", Some(IpAddr::V4(_))) | ("IPv6", Some(IpAddr::V6(_))) | ("", _) => {}
                (f, a) => {
                    return Err(format!(
                        "row at line {} under {f} Virtual Routers has the address {}",
                        span.first_line,
                        a.map_or_else(|| "that is not read".to_string(), |a| a.to_string())
                    ));
                }
            }
            Ok(HsrpRow {
                interface: names.resolve(p.text(r, "INTERFACE")),
                group: group
                    .parse()
                    .map_err(|_| format!("group {group:?} not a number"))?,
                state: p.text(r, "STATE").to_string(),
                peer: gateway_peer(p, r),
                address,
                span,
            })
        })
        .collect()
}

/// The first IPv4 prefix among the first 3 words of a line.
pub(crate) fn prefix_on(line: &str) -> Option<Prefix> {
    line.split_whitespace().take(3).find_map(|w| {
        let (a, l) = w.split_once('/')?;
        a.parse::<std::net::Ipv4Addr>().ok()?;
        l.parse::<u8>().ok().filter(|l| *l <= 32)?;
        w.parse().ok()
    })
}

fn rib(p: &Parsed, names: &Names, before: usize) -> Rib {
    let global = |line: usize| (line < before).then(|| super::profile::DEFAULT_VRF.to_string());
    let mut out = Rib::default();
    // The VRF and the prefix of the record that ends on each line.
    let mut ends: BTreeMap<usize, (Option<String>, Option<Prefix>)> = BTreeMap::new();
    for ((r, span), (_, last)) in p.records().zip(&p.traced.lines) {
        let vrf = p.text(r, "VRF");
        let prefix = format!("{}/{}", p.text(r, "NETWORK"), p.text(r, "PREFIX_LENGTH"))
            .parse::<Prefix>()
            .ok();
        let vrf = (!vrf.is_empty())
            .then(|| vrf.to_string())
            .or_else(|| global(*last));
        ends.insert(*last, (vrf.clone(), prefix));
        let hop = p.text(r, "NEXT_HOP");
        let gateway = hop.parse::<IpAddr>().ok();
        let (Some(vrf), Some(prefix)) = (vrf.clone(), prefix) else {
            out.unread.push(UnreadRoute {
                ipv4: true,
                vrf,
                prefix,
                text: format!(
                    "{} {}/{} via {hop}",
                    p.text(r, "PROTOCOL"),
                    p.text(r, "NETWORK"),
                    p.text(r, "PREFIX_LENGTH")
                ),
                span,
            });
            continue;
        };
        if gateway.is_none() && hop != "connected" {
            out.unread.push(UnreadRoute {
                ipv4: true,
                vrf: Some(vrf),
                prefix: Some(prefix),
                text: format!("{} {prefix} via {hop}", p.text(r, "PROTOCOL")),
                span,
            });
            continue;
        }
        let iface = p.text(r, "INTERFACE").trim();
        let (interface, other_vrf) = match iface.strip_prefix("vrf ") {
            Some(v) => (None, Some(v.trim().to_string())),
            None if iface.is_empty() => (None, None),
            None => (Some(names.resolve(iface)), None),
        };
        out.paths.push(RoutePath {
            vrf,
            prefix,
            protocol: p.text(r, "PROTOCOL").to_string(),
            gateway,
            interface,
            other_vrf,
            backup: p.text(r, "BACKUP") == BACKUP_MARK,
            distance: p.text(r, "DISTANCE").parse().ok(),
            metric: p.text(r, "METRIC").parse().ok(),
            span,
        });
    }
    let vrf_col = p.column("VRF");
    let unread_lines: BTreeSet<usize> = p.traced.unread.iter().map(|u| u.line).collect();
    // The VRF and the prefix of each unread line, in the order of the input,
    // so a path line takes the prefix of the unread route line above it.
    let mut found: BTreeMap<usize, (Option<String>, Option<Prefix>)> = BTreeMap::new();
    for u in &p.traced.unread {
        let vrf = vrf_col
            .and_then(|i| u.values.get(i))
            .filter(|v| !v.is_empty())
            .cloned()
            .or_else(|| global(u.line));
        let prefix = prefix_on(&u.text).or_else(|| {
            if !u.text.starts_with(char::is_whitespace) || u.line < 2 {
                return None;
            }
            let above = u.line - 1;
            if unread_lines.contains(&above) {
                found.get(&above).and_then(|x| x.1)
            } else {
                ends.get(&above).and_then(|x| x.1)
            }
        });
        found.insert(u.line, (vrf.clone(), prefix));
        out.unread.push(UnreadRoute {
            ipv4: true,
            vrf,
            prefix,
            text: u.text.trim().to_string(),
            span: p.span(u.line, u.line),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_index_gives_a_template_to_each_command() {
        let lib = library().unwrap();
        for (section, command) in SECTIONS {
            let (name, _) = lib.find(PLATFORM, command).unwrap();
            let want = match *section {
                "interfaces" => "cisco_xr_show_interfaces.textfsm",
                "vrfs" => "cisco_xr_show_vrf_all_detail.textfsm",
                "rib" => "cisco_xr_show_ip_route.textfsm",
                "arp" => "cisco_xr_show_arp.textfsm",
                "lldp" => "cisco_xr_show_lldp_neighbors_detail.textfsm",
                "cdp" => "cisco_xr_show_cdp_neighbors_detail.textfsm",
                "hsrp" => "cisco_xr_show_hsrp.textfsm",
                "vrrp" => "cisco_xr_show_vrrp.textfsm",
                s => panic!("unlisted section {s}"),
            };
            assert_eq!(name, want, "{command}");
        }
        assert_eq!(
            SECTIONS,
            &[
                ("interfaces", "show interfaces"),
                ("vrfs", "show vrf all detail"),
                ("rib", "show route vrf all ipv4"),
                ("arp", "show arp vrf all"),
                ("lldp", "show lldp neighbors detail"),
                ("cdp", "show cdp neighbors detail"),
                ("hsrp", "show hsrp"),
                ("vrrp", "show vrrp")
            ]
        );
    }

    #[test]
    fn a_speed_in_mbit() {
        assert_eq!(speed("1000Mb/s"), Some(1000));
        assert_eq!(speed("10Gb/s"), Some(10_000));
        assert_eq!(speed("fast"), None);
    }

    #[test]
    fn a_record_span_serves_its_own_lines_with_a_form_feed_and_a_lone_cr() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/iosxr/arp.txt"
        ))
        .unwrap();
        let text = text
            .replacen("UTC\n", "UTC\x0c", 1)
            .replacen("\n0/0/CPU0\n", "\r0/0/CPU0\n", 1)
            .replacen("\n\n", "\n\x0c", 1);
        assert_eq!(text.matches('\x0c').count(), 2);
        assert_eq!(text.matches('\r').count(), 1);
        let p = parse(command("arp"), text.as_bytes(), "r1/arp@x").unwrap();
        let served =
            crate::mask::section_lines("iosxr", "arp", rsim_store::Format::Text, text.as_bytes())
                .unwrap();
        let records: Vec<_> = p.records().collect();
        assert!(records.len() > 10);
        for (r, span) in &records {
            let (a, b) = (span.first_line as usize, span.last_line as usize);
            assert!(b <= served.len(), "{a}-{b} past {}", served.len());
            let got = &served[a - 1..b];
            assert_eq!(got.len(), 1, "{a}-{b}");
            assert!(
                got[0].starts_with(&format!("{} ", p.text(r, "IP_ADDRESS"))),
                "{a}: {got:?}"
            );
        }
        let (r, span) = records.last().unwrap();
        assert_eq!(p.text(r, "IP_ADDRESS"), "203.0.113.254");
        assert_eq!(span.last_line as usize, served.len());
    }

    #[test]
    fn the_time_line() {
        assert!(is_time_line("Tue Nov 17 10:00:00.000 UTC"));
        assert!(!is_time_line("VRF: default"));
        assert!(!is_time_line("Tue is a day"));
    }

    fn vrrp_rows(text: &str) -> Section<Vec<HsrpRow>> {
        let sections = BTreeMap::from([(
            "vrrp".to_string(),
            (text.as_bytes().to_vec(), "pe1/vrrp@x".to_string()),
        )]);
        read(&sections, &Names::default()).vrrp
    }

    #[test]
    fn the_vrrp_rows_under_the_ipv4_and_ipv6_headers_are_read() {
        let text = include_str!(
            "../../../rsim-textfsm/tests/fixtures/conformance/cisco_xr_show_vrrp/families.txt"
        );
        let rows = vrrp_rows(text).unwrap().unwrap();
        let got: Vec<(&str, u32, &str, Option<IpAddr>)> = rows
            .iter()
            .map(|r| (r.interface.as_str(), r.group, r.state.as_str(), r.address))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "BE20.300",
                    1,
                    "Master",
                    Some("198.51.100.1".parse().unwrap())
                ),
                ("BE20.300", 1, "Master", Some("fe80::100".parse().unwrap())),
                ("Gi0/0/0/4", 2, "Init", Some("::".parse().unwrap())),
            ]
        );
    }

    #[test]
    fn a_vrrp_row_of_another_address_family_or_form_is_an_error() {
        let head = "Interface   vrID Prio A P State    Master addr     VRouter addr\n";
        for text in [
            format!(
                "IPv6 Virtual Routers:\n\n{head}BE20.300       1  110   P Master   local           198.51.100.1\n"
            ),
            format!(
                "IPv4 Virtual Routers:\n\n{head}BE20.300       1  110   P Master   local           2001:db8::1\n"
            ),
            format!(
                "{head}BE20.300       1  110   P Master   local           198.51.100.1 secondary\n"
            ),
            format!("IPv5 Virtual Routers:\n\n{head}"),
            format!("{head}BE20.300       1  110   P Master   local           1234\n"),
            format!("{head}BE20.300       1  110   P Master   local           198.51.100\n"),
        ] {
            assert!(matches!(vrrp_rows(&text), Some(Err(_))), "{text}");
        }
    }
}
