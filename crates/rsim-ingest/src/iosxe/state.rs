//! The collected text sections of an IOS-XE router or switch that the
//! lowering reads. The TextFSM readers cover the interface state,
//! the route table of each VRF, ARP of the global table and of each VRF, the
//! LLDP and CDP neighbours, the HSRP and VRRP groups, the
//! MAC table, the spanning tree and the VLANs. Each row keeps the line range
//! of its record in the section. The IPv4 filters use the same entry grammar
//! as the configuration, keeping row errors separate.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{Prefix, SourceSpan};

use rsim_core::Mac;

use super::profile::{
    ARP_OWN_AGE, ARP_VRF_FAILED, ARP_VRF_LINE, DEFAULT_VRF, HSRP_LOCAL, MTU_ENCAPSULATIONS,
    PLATFORM, ROUTE_FLAGS_NOT_LOWERED, STATE_ADMIN_DOWN, STATE_DOWN, STATE_UP, STP_FORWARDING,
    STP_MST_HEADER, STP_NOT_FORWARDING, TABLE_HEADERS, VRF_HEADER,
};
use crate::collected::MacRow;
use crate::iosxr::state::{
    ArpRow, HsrpRow, IfState, Parsed, Rib, RoutePath, Section, UnreadRoute, cdp, hsrp, lldp,
    parse_on, prefix_on, speed,
};
use crate::nxos::names::Names;
use crate::nxos::state::mac;

/// The sections that the lowering reads, each with the command that selects
/// its template in the index.
pub const SECTIONS: &[(&str, &str)] = &[
    ("interfaces", "show interfaces"),
    ("rib", "show ip route vrf *"),
    ("rib_global", "show ip route"),
    ("arp", "show ip arp"),
    ("acls", "show ip access-lists"),
    ("lldp", "show lldp neighbors detail"),
    ("cdp", "show cdp neighbors detail"),
    ("hsrp", "show standby brief"),
    ("vrrp", "show vrrp brief"),
    ("mac_table", "show mac address-table"),
    ("spanning_tree", "show spanning-tree"),
    ("vlans", "show vlan brief"),
    ("hsrp_detail", "show standby"),
    ("vrrp_detail", "show vrrp"),
    ("arp_vrfs", "show ip arp"),
];

/// An access list of `show ip access-lists`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclList {
    pub standard: bool,
    /// The entries in reported order, including duplicates and unread rows.
    pub ordered: Vec<ObservedEntry>,
    pub duplicate: bool,
    /// Legacy sequence and action projection. Use ordered for validation.
    pub entries: BTreeSet<(u64, String)>,
    pub span: Option<SourceSpan>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedEntry {
    pub sequence: Option<u64>,
    pub ace: Option<crate::nxos::config::Ace>,
    pub active: Option<bool>,
    pub span: SourceSpan,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub name: Option<String>,
    pub span: SourceSpan,
    pub conflict: bool,
}

pub type AclBindings = BTreeMap<(String, &'static str), Binding>;

/// An HSRP or VRRP group of `show standby` or `show vrrp`: the row of the
/// brief form, the virtual MAC, and for HSRP whether the active router is
/// the router itself (`None` if the section does not say).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupDetail {
    pub row: HsrpRow,
    pub vmac: Option<Mac>,
    pub active_local: Option<bool>,
}

/// The state of a port in the tree of a VLAN in `show spanning-tree`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StpState {
    Forwarding,
    NotForwarding,
    /// A state word that is not known.
    Unknown(String),
    /// The first row that disagrees with the original observation.
    Conflict(SourceSpan),
}

/// The state of each port in each VLAN: the port with the name of the
/// config, the VLAN, the state and the span of the row.
pub type Stp = BTreeMap<(String, u16), (StpState, SourceSpan)>;

/// A VLAN of `show vlan brief`: its number, its status word and its span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VlanRow {
    pub vlan: u16,
    pub status: String,
    pub span: SourceSpan,
}

/// The ARP table of each VRF of the section `arp_vrfs`. A VRF whose
/// command failed gives an error.
pub type VrfArp = BTreeMap<String, Result<Vec<ArpRow>, String>>;

/// A connected network supplies the mask and a local host supplies the
/// address. Keep the two kinds apart, including repeated source rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectedV4 {
    pub networks: BTreeMap<Prefix, Vec<SourceSpan>>,
    pub hosts: BTreeMap<Prefix, Vec<SourceSpan>>,
}

/// Positive and negative evidence of IP processing, independent of
/// whether the same reply covered both ACL directions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Processing {
    pub ipv4: BTreeMap<(std::net::Ipv4Addr, u8), Vec<SourceSpan>>,
    pub disabled: Option<SourceSpan>,
    pub ipv4_routes: BTreeMap<String, ConnectedV4>,
    /// Connected or local route evidence by VRF and family.
    pub connected: BTreeMap<(String, bool), SourceSpan>,
}

impl Processing {
    /// Reconcile the reports of a single dynamic client. Never turn
    /// the first local route into the primary address. A second host,
    /// another network or a disagreement with either interface report
    /// leaves the assignment unproved.
    pub(super) fn assignment(&self, vrf: &str) -> Option<(std::net::Ipv4Addr, u8)> {
        if self.disabled.is_some()
            || self.connected.keys().any(|(v, ipv4)| *ipv4 && v != vrf)
            || self.ipv4.len() > 1
        {
            return None;
        }
        let address = self.ipv4.keys().next().copied();
        let Some(routes) = self.ipv4_routes.get(vrf) else {
            return address;
        };
        if routes.hosts.len() > 1 || routes.networks.len() > 1 {
            return None;
        }
        let host = routes.hosts.keys().next();
        let network = routes.networks.keys().next();
        let (ip, len) = match address {
            Some(pair) => pair,
            None => {
                let IpAddr::V4(ip) = host?.addr() else {
                    return None;
                };
                if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
                    return None;
                }
                (ip, network?.len())
            }
        };
        let addr = IpAddr::V4(ip);
        if host.is_some_and(|p| *p != Prefix::host(addr))
            || network.is_some_and(|p| *p != Prefix::new(addr, len))
        {
            return None;
        }
        Some((ip, len))
    }

    pub(super) fn ipv4_spans(&self, vrf: &str) -> Vec<SourceSpan> {
        let mut spans: Vec<_> = self.ipv4.values().flatten().cloned().collect();
        if let Some(routes) = self.ipv4_routes.get(vrf) {
            spans.extend(
                routes
                    .hosts
                    .values()
                    .chain(routes.networks.values())
                    .flatten()
                    .cloned(),
            );
        }
        spans.sort();
        spans.dedup();
        spans
    }

    /// Only a complete host address and mask can supply a dynamic
    /// assignment. Preserve differing observations in either order.
    pub(super) fn address(&mut self, ip: &str, len: &str, span: SourceSpan) {
        if let Some(address) = crate::iosxr::state::interface_ipv4(ip, len) {
            self.ipv4.entry(address).or_default().push(span);
        }
    }
}

/// The collected sections of a router. The interface state, the route
/// table, ARP, the neighbours and the HSRP groups have the row types of
/// IOS-XR, so the lowering shares the route table, the next-hop resolution,
/// the summary and the hand-off.
#[derive(Clone, Debug, Default)]
pub struct State {
    pub(crate) catalyst: Option<(super::profile::Catalyst, SourceSpan)>,
    pub l3: crate::iosxr::state::State,
    pub acls: Section<BTreeMap<String, AclList>>,
    pub acl_bindings: Section<AclBindings>,
    pub processing: BTreeMap<String, Processing>,
    /// The VRRP groups of `show vrrp brief`.
    pub vrrp: Section<Vec<HsrpRow>>,
    /// The HSRP groups of `show standby`.
    pub hsrp_detail: Section<Vec<GroupDetail>>,
    /// The VRRP groups of `show vrrp`.
    pub vrrp_detail: Section<Vec<GroupDetail>>,
    pub mac_table: Section<Vec<MacRow>>,
    pub stp: Section<Stp>,
    pub vlans: Section<Vec<VlanRow>>,
    pub arp_vrfs: Section<VrfArp>,
    pub nd_vrfs: Section<VrfArp>,
    /// The status of each route read before combining the address families.
    pub ipv6_routes: super::ipv6::Evidence,
}

/// An IOS-XE answer has no line before it.
fn no_line(_: &str) -> bool {
    false
}

/// Parses the answer of a command with the template of its command.
pub(crate) fn parse_command(command: &str, bytes: &[u8], file: &str) -> Result<Parsed, String> {
    parse_on(PLATFORM, command, bytes, file, no_line)
}

fn parse(section: &str, bytes: &[u8], file: &str) -> Result<Parsed, String> {
    let command = SECTIONS
        .iter()
        .find(|(n, _)| *n == section)
        .map_or("", |(_, c)| c);
    parse_on(PLATFORM, command, bytes, file, no_line)
}

fn section<T>(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
    name: &str,
    read: impl FnOnce(&Parsed, &str) -> Result<T, String>,
) -> Section<T> {
    let (bytes, file) = sections.get(name)?;
    let text = String::from_utf8_lossy(bytes);
    Some(parse(name, bytes, file).and_then(|p| read(&p, &text)))
}

/// Reads the collected sections. `names` resolves the interface names of
/// the sections to the names of the config.
pub fn read(sections: &BTreeMap<String, (Vec<u8>, String)>, names: &Names) -> State {
    read_with_routes(sections, names, routes(sections, &Names::default()), None)
}

pub(crate) fn read_with_routes(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
    names: &Names,
    mut rib: Section<Rib>,
    mst: Option<&crate::stp::Mst>,
) -> State {
    if let Some(Ok(routes)) = &mut rib {
        for path in &mut routes.paths {
            if let Some(interface) = &mut path.interface {
                *interface = names.resolve(interface);
            }
        }
    }
    let mut ipv6_routes = super::ipv6::Evidence::default();
    let ipv6 = super::ipv6::select(sections, names, &mut ipv6_routes);
    let ipv6_vrfs = crate::iosxr::ipv6::merge(&mut rib, ipv6);
    let (bundles, mut bundle_coverage) =
        crate::iosxr::state::bundles(sections, &super::profile::BUNDLE, names);
    bundle_coverage.connected(&rib);
    let mut processing = BTreeMap::<String, Processing>::new();
    if let Some(Ok(table)) = &rib {
        for route in &table.paths {
            if matches!(route.protocol.as_str(), "C" | "L")
                && !route.backup
                && let Some(iface) = &route.interface
            {
                let observed = processing.entry(iface.clone()).or_default();
                if route.prefix.is_ipv4() {
                    if route.gateway.is_some()
                        || route.other_vrf.is_some()
                        || route.protocol == "L" && route.prefix.len() != 32
                    {
                        continue;
                    }
                    let routes = observed.ipv4_routes.entry(route.vrf.clone()).or_default();
                    let paths = if route.protocol == "L" {
                        &mut routes.hosts
                    } else {
                        &mut routes.networks
                    };
                    paths
                        .entry(route.prefix)
                        .or_default()
                        .push(route.span.clone());
                }
                observed
                    .connected
                    .entry((route.vrf.clone(), route.prefix.is_ipv4()))
                    .or_insert_with(|| route.span.clone());
            }
        }
    }
    let interfaces = section(sections, "interfaces", |p, _| {
        Ok(interfaces(p, names, &mut processing))
    });
    let bindings = sections.get("acl_bindings").map(|(bytes, file)| {
        super::acl::bindings(
            bytes,
            file,
            names,
            interfaces.as_ref().and_then(|i| i.as_ref().ok()),
            &mut processing,
        )
    });
    let no_filters = matches!(bindings, Some(Ok((_, true))));
    let stp = match mst {
        Some(m) => sections.get("spanning_tree").map(|s| m.ports(s, names)),
        None => section(sections, "spanning_tree", |p, text| stp(p, text, names)),
    };
    if let Some(Ok(ports)) = &stp {
        for ((port, _), (state, span)) in ports {
            if matches!(state, StpState::Forwarding) {
                bundle_coverage.working(port, span);
            }
        }
    }
    State {
        catalyst: sections
            .get("version")
            .and_then(|(bytes, file)| super::profile::catalyst(bytes, file)),
        ipv6_routes,
        processing,
        l3: crate::iosxr::state::State {
            interfaces,
            rib,
            ipv6_vrfs,
            nd: sections.get("ipv6_neighbors").map(|(bytes, file)| {
                let text = String::from_utf8_lossy(bytes);
                if text
                    .lines()
                    .any(|line| line.trim().starts_with(ARP_VRF_LINE))
                {
                    return Err("VRF header in the global neighbour table".into());
                }
                crate::iosxr::ipv6::neighbours(&text, file, names)
            }),
            arp: section(sections, "arp", |p, _| Ok(arp(p, names))),
            lldp: section(sections, "lldp", |p, text| {
                if text
                    .lines()
                    .any(|line| line.trim() == "% LLDP is not enabled")
                {
                    Err("LLDP not enabled on the device".into())
                } else {
                    Ok(lldp(p, names))
                }
            }),
            cdp: section(sections, "cdp", |p, _| Ok(cdp(p, names))),
            hsrp: section(sections, "hsrp", |p, _| hsrp(p, names)),
            bundles,
            bundle_coverage,
            ..Default::default()
        },
        acls: sections
            .get("acls")
            .map(|(bytes, file)| super::acl::lists(bytes, file, no_filters)),
        acl_bindings: bindings.map(|b| b.map(|(rows, _)| rows)),
        vrrp: section(sections, "vrrp", |p, _| hsrp(p, names)),
        hsrp_detail: section(sections, "hsrp_detail", |p, _| {
            groups(p, names, "VIRTUAL_IP", "ACTIVE_VIRTUAL_MAC")
        }),
        vrrp_detail: section(sections, "vrrp_detail", |p, _| {
            groups(p, names, "VIRTUAL_IP_ADDRESS", "VIRTUAL_MAC_ADDRESS")
        }),
        mac_table: section(sections, "mac_table", |p, _| Ok(mac_table(p))),
        stp,
        vlans: section(sections, "vlans", |p, _| vlans(p)),
        arp_vrfs: sections.get("arp_vrfs").map(|(bytes, file)| {
            neighbour_vrfs(&String::from_utf8_lossy(bytes), file, names, true)
        }),
        nd_vrfs: sections.get("ipv6_neighbors_vrfs").map(|(bytes, file)| {
            neighbour_vrfs(&String::from_utf8_lossy(bytes), file, names, false)
        }),
    }
}

/// The groups of `show standby` or `show vrrp` with the address field and
/// the virtual MAC field of the template. The HSRP field `ACTIVE_ROUTER`
/// gives whether the router itself is the active router.
fn groups(
    p: &Parsed,
    names: &Names,
    address: &str,
    vmac: &str,
) -> Result<Vec<GroupDetail>, String> {
    p.records()
        .map(|(r, span)| {
            let group = p.text(r, "GROUP");
            let active = p.text(r, "ACTIVE_ROUTER");
            Ok(GroupDetail {
                row: HsrpRow {
                    interface: names.resolve(p.text(r, "INTERFACE")),
                    group: group
                        .parse()
                        .map_err(|_| format!("group {group:?} not a number"))?,
                    state: p.text(r, "STATE").to_string(),
                    address: p.text(r, address).parse().ok(),
                    peer: crate::iosxr::state::gateway_peer(p, r),
                    span,
                },
                vmac: mac(p.text(r, vmac)),
                active_local: if active.eq_ignore_ascii_case(HSRP_LOCAL) {
                    Some(true)
                } else if active.parse::<IpAddr>().is_ok() {
                    Some(false)
                } else {
                    None
                },
            })
        })
        .collect()
}

/// The rows of the MAC table. A row whose VLAN is not a number, such as
/// `All`, is not a row of a bridge domain. A row with more than one port
/// has no port.
fn mac_table(p: &Parsed) -> Vec<MacRow> {
    p.records()
        .filter_map(|(r, span)| {
            let vlan = p.text(r, "VLAN_ID").parse().ok()?;
            let ports = p.list(r, "DESTINATION_PORT");
            Some(MacRow {
                vlan,
                mac: p.text(r, "DESTINATION_ADDRESS").into(),
                port: match ports.as_slice() {
                    [one] => Some(one.as_str().into()),
                    _ => None,
                },
                kind: Some(p.text(r, "TYPE").to_ascii_lowercase().into()),
                span,
            })
        })
        .collect()
}

/// The state of each port in the tree of each VLAN. The template carries
/// the VLAN of a tree down to the rows of the next tree, so a tree of
/// another form, such as an MST instance, makes the section not read.
fn stp(p: &Parsed, text: &str, names: &Names) -> Result<Stp, String> {
    if let Some(line) =
        rsim_textfsm::split_lines(text).find(|l| l.trim_start().starts_with(STP_MST_HEADER))
    {
        return Err(format!("tree {:?} not a VLAN tree", line.trim()));
    }
    let mut out = Stp::new();
    for (r, span) in p.records() {
        let vlan = p.text(r, "VLAN_ID");
        let Ok(vlan) = vlan.parse::<u16>() else {
            return Err(format!("row at line {} with no VLAN", span.first_line));
        };
        let word = p.text(r, "STATUS").to_ascii_lowercase();
        let state = if STP_FORWARDING.contains(&word.as_str()) {
            StpState::Forwarding
        } else if STP_NOT_FORWARDING.contains(&word.as_str()) {
            StpState::NotForwarding
        } else {
            StpState::Unknown(p.text(r, "STATUS").to_string())
        };
        let key = (names.resolve(p.text(r, "INTERFACE")), vlan);
        match out.entry(key) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert((state, span));
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let (first, _) = entry.get_mut();
                if *first != state && !matches!(first, StpState::Conflict(_)) {
                    *first = StpState::Conflict(span);
                }
            }
        }
    }
    Ok(out)
}

/// The VLANs of `show vlan brief`. An answer with no VLAN row is not read.
fn vlans(p: &Parsed) -> Result<Vec<VlanRow>, String> {
    let rows = p
        .records()
        .map(|(r, span)| {
            let vlan = p.text(r, "VLAN_ID");
            Ok(VlanRow {
                vlan: vlan
                    .parse()
                    .map_err(|_| format!("VLAN {vlan:?} not a number"))?,
                status: p.text(r, "STATUS").to_string(),
                span,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    if rows.is_empty() {
        return Err("no VLAN row".into());
    }
    Ok(rows)
}

/// Each neighbour table starts with a VRF header. The line
/// `VRF: <name>` starts the answer of a VRF, and the line
/// `VRF: <name> failed` gives a VRF whose command failed. A text before
/// the first such line makes the section not read.
fn neighbour_vrfs(text: &str, file: &str, names: &Names, ipv4: bool) -> Result<VrfArp, String> {
    let lines: Vec<&str> = rsim_textfsm::split_lines(text).collect();
    let starts: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].starts_with(ARP_VRF_LINE))
        .collect();
    let first = starts.first().copied().unwrap_or(lines.len());
    if let Some(l) = lines[..first].iter().find(|l| !l.trim().is_empty()) {
        return Err(format!("line {:?} before the first VRF", l.trim()));
    }
    let mut out = VrfArp::new();
    for (k, &at) in starts.iter().enumerate() {
        let end = starts.get(k + 1).copied().unwrap_or(lines.len());
        let head = lines[at][ARP_VRF_LINE.len()..].trim();
        if let Some(name) = head.strip_suffix(ARP_VRF_FAILED) {
            let name = name.trim();
            out.insert(
                name.to_string(),
                Err(format!(
                    "{} table command of VRF {name} failed",
                    if ipv4 { "ARP" } else { "IPv6 neighbour" }
                )),
            );
            continue;
        }
        let mut body = lines[at + 1..end].join("\n");
        body.push('\n');
        let rows = if ipv4 {
            parse("arp_vrfs", body.as_bytes(), file).map(|mut p| {
                p.shift(at + 1);
                arp(&p, names)
            })
        } else {
            crate::iosxr::ipv6::neighbours_from(&body, file, names, at + 1)
        };
        out.insert(head.to_string(), rows);
    }
    Ok(out)
}

/// The route tables. With the section `rib_global`, the global table comes
/// from it, and the section `rib` gives only the tables of the VRFs.
/// Without it, the global table is the table before the first VRF header
/// of `rib`.
pub(crate) fn routes(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
    names: &Names,
) -> Section<Rib> {
    let all = section(sections, "rib", |p, text| Ok(rib(p, text, names)));
    let global = section(sections, "rib_global", |p, text| Ok(rib(p, text, names)));
    let (mut global, all) = match (global, all) {
        (Some(Ok(g)), Some(Ok(a))) => (g, a),
        // The global table of `rib_global` stays when `rib` is not read, and
        // the other VRFs have no rows.
        (Some(Ok(mut g)), Some(Err(e))) => {
            g.notes.push(format!(
                "section rib not read: {e}, only the global table of the section rib_global"
            ));
            return Some(Ok(g));
        }
        (Some(Err(e)), Some(Ok(mut a))) => {
            a.notes.push(format!(
                "section rib_global not read: {e}, the global table of the section rib"
            ));
            return Some(Ok(a));
        }
        (Some(Ok(mut g)), None) => {
            g.notes.push(
                "section rib not collected, only the global table of the section rib_global".into(),
            );
            return Some(Ok(g));
        }
        (_, all) => return all,
    };
    // A CLI error is a valid text record for the template. Do not lose
    // the failed section when the other command supplies the default VRF.
    for u in &all.unread {
        if u.vrf.as_deref() == Some(DEFAULT_VRF) && u.text.starts_with('%') {
            let cause = if u.text.starts_with("% Invalid input detected") {
                "% Invalid input detected"
            } else {
                "device command error"
            };
            global.notes.push(format!(
                "section rib not read at {} line {} ({cause}), using rib_global",
                u.span.file, u.span.first_line
            ));
        }
    }
    let named = |vrf: &Option<String>| vrf.as_deref() != Some(DEFAULT_VRF);
    global
        .paths
        .extend(all.paths.into_iter().filter(|p| p.vrf != DEFAULT_VRF));
    global
        .unread
        .extend(all.unread.into_iter().filter(|u| named(&u.vrf)));
    global
        .tables
        .extend(all.tables.into_iter().filter(|v| v != DEFAULT_VRF));
    Some(Ok(global))
}

/// The VRFs with a path or a line of the route table section, if the
/// section is in the snapshot and its template parses it.
/// The VRFs and OSPF versions of the route table section with a default
/// route that is not an OSPF route.
pub fn rib_defaults(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
) -> BTreeSet<(String, rsim_routing::ospf::Version)> {
    match routes(sections, &Names::default()) {
        Some(Ok(r)) => crate::iosxr::state::defaults_of(&r),
        _ => BTreeSet::new(),
    }
}

/// The bandwidth in kbit/s of each interface of the section `interfaces`,
/// from the field `BW` of `show interfaces`.
pub fn interface_bandwidths(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
) -> BTreeMap<String, u64> {
    match section(sections, "interfaces", |p, _| {
        Ok(crate::iosxr::state::bandwidths_of(p))
    }) {
        Some(Ok(b)) => b,
        _ => BTreeMap::new(),
    }
}

pub fn rib_vrfs(sections: &BTreeMap<String, (Vec<u8>, String)>) -> BTreeSet<String> {
    match routes(sections, &Names::default()) {
        Some(Ok(r)) => crate::iosxr::state::vrfs_of(&r),
        _ => BTreeSet::new(),
    }
}

/// The first word of a state, so `up (connected)` is `up`; the whole state
/// for `administratively down`.
fn state_word(s: &str) -> &str {
    let s = s.trim();
    if s == STATE_ADMIN_DOWN {
        return s;
    }
    s.split_whitespace().next().unwrap_or_default()
}

fn interfaces(
    p: &Parsed,
    names: &Names,
    processing: &mut BTreeMap<String, Processing>,
) -> BTreeMap<String, IfState> {
    let mut out = BTreeMap::new();
    for (r, span) in p.records() {
        let link = state_word(p.text(r, "LINK_STATUS"));
        let protocol = state_word(p.text(r, "PROTOCOL_STATUS"));
        let oper_up = match (link, protocol) {
            (STATE_UP, STATE_UP) => Some(true),
            (STATE_DOWN | STATE_ADMIN_DOWN, _) | (_, STATE_DOWN) => Some(false),
            _ => None,
        };
        let duplex = p.text(r, "DUPLEX").trim().to_ascii_lowercase();
        let interface = names.resolve(p.text(r, "INTERFACE"));
        let address = p.text(r, "IP_ADDRESS");
        if !address.is_empty() {
            processing.entry(interface.clone()).or_default().address(
                address,
                p.text(r, "PREFIX_LENGTH"),
                span.clone(),
            );
        }
        let fields = crate::interface::Report::<crate::iosxr::state::InterfaceFields>::row(
            &mut out, interface, span,
        );
        if matches!(link, STATE_ADMIN_DOWN | STATE_UP | STATE_DOWN) {
            fields.admin.record(link != STATE_ADMIN_DOWN);
        }
        fields.oper.record_if_present(oper_up);
        fields
            .ipv4
            .record_if_present(crate::iosxr::state::interface_ipv4(
                address,
                p.text(r, "PREFIX_LENGTH"),
            ));
        fields.mac.record_if_present(mac(p.text(r, "MAC_ADDRESS")));
        fields.speed.record_if_present(speed(p.text(r, "SPEED")));
        fields
            .full
            .record_if_present(if duplex.starts_with("full") {
                Some(true)
            } else if duplex.starts_with("half") {
                Some(false)
            } else {
                None
            });
        fields.mtu.record_if_present(
            MTU_ENCAPSULATIONS
                .contains(&p.text(r, "ENCAPSULATION").trim())
                .then(|| p.text(r, "MTU").trim().parse().ok())
                .flatten()
                .filter(|m: &u64| *m > 0),
        );
    }
    crate::iosxr::state::resolve_interfaces(out)
}

fn arp(p: &Parsed, names: &Names) -> Vec<ArpRow> {
    p.records()
        .filter(|(r, _)| p.text(r, "AGE").trim() != ARP_OWN_AGE)
        .filter_map(|(r, span)| {
            let iface = p.text(r, "INTERFACE").trim();
            if iface.is_empty() {
                return None;
            }
            Some(ArpRow {
                ip: p.text(r, "IP_ADDRESS").parse().ok()?,
                mac: mac(p.text(r, "MAC_ADDRESS"))?,
                interface: names.resolve(iface),
                span,
            })
        })
        .collect()
}

/// The route table of each line of the route table section, from line 1:
/// the global table, a VRF, or `None` for a table whose VRF is not known.
/// The global table is the table before the first header line of a VRF. A
/// table header after the routes of a table with no header line of a VRF
/// before it starts a table whose VRF is not known, as does a header line of
/// a VRF that does not have the form `Routing Table: <name>`.
fn tables(text: &str) -> Vec<Option<String>> {
    let mut out = Vec::new();
    // The table so far: `None` before the first table, `Some(None)` for a
    // table whose VRF is not known.
    let mut current: Option<Option<String>> = None;
    let mut content = false;
    for line in rsim_textfsm::split_lines(text) {
        let t = line.trim_end();
        let words: Vec<&str> = t.split_whitespace().collect();
        let legend = t.starts_with(char::is_whitespace) && words.get(1) == Some(&"-");
        if let Some(rest) = t.strip_prefix(VRF_HEADER) {
            let name = rest.strip_prefix(' ').unwrap_or_default();
            let named = !name.is_empty() && !name.contains(char::is_whitespace);
            current = Some(named.then(|| name.to_string()));
            content = false;
        } else if TABLE_HEADERS.iter().any(|h| t.starts_with(h)) {
            if content || current.is_none() {
                current = Some(match current {
                    None => Some(DEFAULT_VRF.to_string()),
                    Some(_) => None,
                });
                content = false;
            }
        } else if !t.trim().is_empty() && !legend {
            if current.is_none() {
                current = Some(Some(DEFAULT_VRF.to_string()));
            }
            content = true;
        }
        out.push(current.clone().flatten());
    }
    out
}

/// The prefix of the route of an unread line: the prefix on the line, or
/// for a path line below a route line, the prefix of that route line. A
/// path line starts with a space and then `[` or `is directly connected`.
fn unread_prefix(lines: &[&str], line: usize) -> Option<Prefix> {
    let text = lines.get(line.checked_sub(1)?)?;
    if let Some(p) = prefix_on(text) {
        return Some(p);
    }
    let path = |t: &str| {
        t.starts_with(char::is_whitespace) && {
            let t = t.trim_start();
            t.starts_with('[') || t.starts_with("is directly connected")
        }
    };
    if !path(text) {
        return None;
    }
    let mut at = line - 1;
    while at > 0 {
        let above = lines[at - 1];
        if !path(above) {
            return if above.starts_with(char::is_whitespace) {
                None
            } else {
                prefix_on(above)
            };
        }
        at -= 1;
    }
    None
}

fn rib(p: &Parsed, text: &str, names: &Names) -> Rib {
    let lines: Vec<&str> = rsim_textfsm::split_lines(text).collect();
    let tables = tables(text);
    let table_of = |line: usize| {
        line.checked_sub(1)
            .and_then(|i| tables.get(i))
            .cloned()
            .flatten()
    };
    let mut out = Rib {
        // The codes legend starts a table but does not prove that the
        // device finished printing it. Paths also establish a VRF.
        tables: lines
            .iter()
            .zip(&tables)
            .filter(|(line, _)| line.starts_with("Gateway of last resort "))
            .filter_map(|(_, table)| table.clone())
            .collect(),
        ..Rib::default()
    };
    // The lines that no route path holds, each with its text.
    let mut unread: BTreeMap<usize, String> = BTreeMap::new();
    for ((r, span), (first, last)) in p.records().zip(&p.traced.lines) {
        let line_text = lines
            .get(first.saturating_sub(1))
            .map_or("", |l| l.trim())
            .to_string();
        if !p.text(r, "UNREAD").is_empty() {
            if first != last {
                out.unread.push(UnreadRoute {
                    ipv4: true,
                    vrf: table_of(*first),
                    prefix: unread_prefix(&lines, *first),
                    text: line_text,
                    span,
                });
            } else {
                unread.insert(*first, line_text);
            }
            continue;
        }
        let flag = p.text(r, "FLAG");
        let table = table_of(*first);
        let template_vrf = p.text(r, "VRF");
        let vrf = match table {
            Some(t) if t == DEFAULT_VRF && template_vrf.is_empty() => Some(t),
            Some(t) if t == template_vrf => Some(t),
            _ => None,
        };
        let prefix = format!("{}/{}", p.text(r, "NETWORK"), p.text(r, "PREFIX_LENGTH"))
            .parse::<Prefix>()
            .ok();
        let hop = p.text(r, "NEXTHOP_IP");
        let gateway = hop.parse::<IpAddr>().ok();
        let iface = p.text(r, "NEXTHOP_IF").trim();
        let (Some(vrf), Some(prefix)) = (vrf, prefix) else {
            unread.insert(*first, line_text);
            continue;
        };
        if ROUTE_FLAGS_NOT_LOWERED.contains(&flag)
            || (gateway.is_none() && (!hop.is_empty() || iface.is_empty()))
        {
            out.unread.push(UnreadRoute {
                ipv4: true,
                vrf: Some(vrf),
                prefix: Some(prefix),
                text: line_text,
                span,
            });
            continue;
        }
        let kind = p.text(r, "TYPE");
        let protocol = if kind.is_empty() {
            format!("{}{flag}", p.text(r, "PROTOCOL"))
        } else {
            format!("{}{flag} {kind}", p.text(r, "PROTOCOL"))
        };
        let other_vrf = p.text(r, "NEXTHOP_VRF");
        out.paths.push(RoutePath {
            other_vrf: (!other_vrf.is_empty() && other_vrf != vrf).then(|| other_vrf.to_string()),
            vrf,
            prefix,
            protocol,
            gateway,
            interface: (!iface.is_empty()).then(|| names.resolve(iface)),
            backup: false,
            distance: p.text(r, "DISTANCE").parse().ok(),
            metric: p.text(r, "METRIC").parse().ok(),
            span,
        });
    }
    for u in &p.traced.unread {
        let captured = |name| p.column(name).and_then(|i| u.values.get(i));
        if !u.unmatched
            && let (Some(ip), Some(len)) = (captured("NETWORK"), captured("PREFIX_LENGTH"))
            && let Ok(prefix) = format!("{ip}/{len}").parse::<Prefix>()
        {
            out.unread.push(UnreadRoute {
                ipv4: true,
                vrf: table_of(u.line),
                prefix: Some(prefix),
                text: u.text.trim().to_string(),
                span: p.span(u.line, u.line),
            });
        } else {
            unread.insert(u.line, u.text.trim().to_string());
        }
    }
    for (line, text) in unread {
        // The header line of a VRF that the template does not read starts a
        // table whose VRF is not known; its routes are unread lines.
        if text.starts_with(VRF_HEADER) {
            continue;
        }
        out.unread.push(UnreadRoute {
            ipv4: true,
            vrf: table_of(line),
            prefix: unread_prefix(&lines, line),
            text,
            span: p.span(line, line),
        });
    }
    out.unread.sort_by_key(|r| r.span.first_line);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_index_gives_a_template_to_each_command() {
        let lib = crate::iosxr::state::library().unwrap();
        for (section, command) in SECTIONS {
            let (name, _) = lib.find(PLATFORM, command).unwrap();
            let want = match *section {
                "interfaces" => "cisco_ios_show_interfaces.textfsm",
                "rib" | "rib_global" => "cisco_ios_show_ip_route.textfsm",
                "lldp" => "cisco_ios_show_lldp_neighbors_detail.textfsm",
                "cdp" => "cisco_ios_show_cdp_neighbors_detail.textfsm",
                "hsrp" => "cisco_ios_show_standby_brief.textfsm",
                "vrrp" => "cisco_ios_show_vrrp_brief.textfsm",
                "mac_table" => "cisco_ios_show_mac-address-table.textfsm",
                "spanning_tree" => "cisco_ios_show_spanning-tree.textfsm",
                "vlans" => "cisco_ios_show_vlan.textfsm",
                "hsrp_detail" => "cisco_ios_show_standby.textfsm",
                "vrrp_detail" => "cisco_ios_show_vrrp_all.textfsm",
                "arp" | "arp_vrfs" => "cisco_ios_show_ip_arp.textfsm",
                "acls" => "cisco_ios_show_ip_access-lists.textfsm",
                other => panic!("no template is expected for {other}"),
            };
            assert_eq!(name, want, "{command}");
        }
    }

    #[test]
    fn the_table_of_each_line() {
        crate::cases::check!(
            the_table_of_each_line_case,
            a_table_with_no_header_is_the_global_table,
        );
    }

    fn the_table_of_each_line_case() {
        let text = "Codes: L - local\n       C - connected\n\nGateway of last resort is not set\n\nC  192.0.2.0/24 is directly connected, Gi1\n\nRouting Table: RED\nCodes: L - local\n\nC  192.0.2.0/24 is directly connected, Gi2\nCodes: L - local\nC  192.0.2.0/24 is directly connected, Gi3\nRouting Table:RED\nC  192.0.2.0/24 is directly connected, Gi4\n";
        let t = tables(text);
        let d = Some(DEFAULT_VRF.to_string());
        let red = Some("RED".to_string());
        assert_eq!(t[0], d);
        assert_eq!(t[5], d);
        assert_eq!(t[7], red);
        assert_eq!(t[10], red);
        assert_eq!(t[11], None, "a second table with no VRF header");
        assert_eq!(t[12], None);
        assert_eq!(t[14], None, "a VRF header of another form");
    }

    fn a_table_with_no_header_is_the_global_table() {
        let t = tables("S*  0.0.0.0/0 [1/0] via 192.0.2.1\nRouting Table: RED\n");
        assert_eq!(t[0].as_deref(), Some(DEFAULT_VRF));
        assert_eq!(t[1].as_deref(), Some("RED"));
    }

    #[test]
    fn a_route_table_with_lone_cr_line_ends_gives_the_routes_of_lf_line_ends() {
        let lf = include_str!("../../tests/fixtures/iosxe/rib.txt");
        let read = |text: &str| {
            let sections = BTreeMap::from([(
                "rib".to_string(),
                (text.as_bytes().to_vec(), "f".to_string()),
            )]);
            routes(&sections, &Names::default()).unwrap().unwrap()
        };
        let want = read(lf);
        assert!(want.paths.iter().any(|p| p.vrf == "RED"));
        assert_eq!(read(&lf.replace('\n', "\r")), want);
    }
}
