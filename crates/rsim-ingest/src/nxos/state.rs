//! The collected sections of an NX-OS switch that the lowering reads: the
//! state of the interfaces, the HSRP and VRRP groups, the ports with an LLDP
//! or a CDP neighbour, the VLANs, the tunnel end and the spanning tree. Each
//! ROW_x of a JSON section is a list. The section `spanning_tree` is text.

use std::collections::{BTreeMap, BTreeSet};

use rsim_core::{Mac, SourceSpan};
use serde_json::Value;

use super::config::FhrpKind;
use super::names::Names;

/// The state of an interface from the kept fields of `show interface`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IfState {
    pub evidence: crate::interface::Evidence,
    pub admin_up: Option<bool>,
    pub oper_up: Option<bool>,
    /// The kept field `eth_mode`, for example `access`, `trunk` or
    /// `routed`, in lower case.
    pub mode: Option<String>,
    pub span: Option<SourceSpan>,
}

impl IfState {
    /// A working line needs an enabled port. A stopped line says
    /// nothing about a shutdown command.
    pub(crate) fn enabled(&self) -> Option<bool> {
        self.admin_up.or_else(|| {
            (self.oper_up == Some(true) && !self.evidence.admin_conflict).then_some(true)
        })
    }
}

/// The state of an HSRP or a VRRP group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupState {
    pub kind: FhrpKind,
    pub interface: String,
    pub group: u32,
    pub state: Option<String>,
    pub vip: Option<String>,
    pub vmac: Option<Mac>,
    pub peer: Option<std::net::Ipv4Addr>,
    pub span: SourceSpan,
}

pub use crate::links::Neighbour;

/// The name of a neighbour: the text without a serial number in
/// parentheses (CDP of NX-OS), with its domain, in lower case.
pub fn neighbour_name(s: &str) -> Option<String> {
    let s = s.trim();
    let s = match s.find('(') {
        Some(i) if s.ends_with(')') => s[..i].trim(),
        _ => s,
    };
    (!s.is_empty() && s != "null" && !s.starts_with('.')).then(|| s.to_ascii_lowercase())
}

/// A peer tunnel end of `show nve peers`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvePeer {
    pub address: std::net::IpAddr,
    /// `None` if the state word is not `Up` or `Down`.
    pub up: Option<bool>,
    /// The router MAC of the peer, from the key `router-mac`. `None` for a
    /// row with no MAC, such as `n/a`.
    pub router_mac: Option<Mac>,
    pub span: SourceSpan,
}

/// A VNI of `show nve vni`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NveVni {
    pub interface: Option<String>,
    pub vni: u32,
    /// `None` if the state word is not `Up` or `Down`.
    pub up: Option<bool>,
    pub span: SourceSpan,
}

/// The ingress replication peers of each VNI of
/// `show nve vni ingress-replication`, each with the span of the row of its
/// VNI, or why the peers of the VNI are not read.
pub type IrPeers = BTreeMap<u32, Result<Vec<(std::net::IpAddr, SourceSpan)>, String>>;

/// The readable destinations and one-based peer positions with no address
/// in a single ingress replication row. Its complete list remains an error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialIr {
    pub known: Vec<(std::net::IpAddr, SourceSpan)>,
    pub missing: Vec<usize>,
    pub span: SourceSpan,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ReplicationTable {
    lists: IrPeers,
    partial: BTreeMap<u32, PartialIr>,
}

/// The NX-OS 10.3(x) show command reference names this table and the
/// `vni` and `repl-ip` fields of `show nve vni ingress-replication`.
const IR_TABLE: &str = "nve_vni_ingr_repl";

/// The nested `TABLE_peer` and `ROW_peer` JSON layout still needs a
/// capture from the applicable release.
/// A missing table key is an error, never an empty list. A VNI with more
/// than one row has no peer list.
fn nve_ir(bytes: &[u8], file: &str) -> Result<ReplicationTable, String> {
    let v: Value =
        serde_json::from_slice(bytes).map_err(|_| "the section nve_ir is not JSON".to_string())?;
    let rows = table_rows(&v, IR_TABLE, "nve_ir")?;
    let mut out = ReplicationTable::default();
    let mut count: BTreeMap<u32, usize> = BTreeMap::new();
    for (i, r) in rows.iter().enumerate() {
        let vni = text(r, "vni")
            .and_then(|x| x.parse::<u32>().ok())
            .ok_or_else(|| format!("row {} of the section nve_ir has no VNI", i + 1))?;
        let span = SourceSpan::row(file, u32::try_from(i + 1).unwrap_or(u32::MAX));
        let peers = table_rows(r, "peer", "nve_ir").and_then(|ps| {
            let mut known = Vec::new();
            let mut missing = Vec::new();
            for (index, peer) in ps.iter().enumerate() {
                if let Some(address) = text(peer, "repl-ip").and_then(|a| a.parse().ok()) {
                    known.push((address, span.clone()));
                } else {
                    missing.push(index + 1);
                }
            }
            if missing.is_empty() {
                Ok(known)
            } else {
                out.partial.insert(
                    vni,
                    PartialIr {
                        known,
                        missing,
                        span,
                    },
                );
                Err(format!("a peer of VNI {vni} has no address"))
            }
        });
        *count.entry(vni).or_default() += 1;
        out.lists.insert(vni, peers);
    }
    for (vni, n) in count.into_iter().filter(|(_, n)| *n > 1) {
        out.partial.remove(&vni);
        out.lists.insert(
            vni,
            Err(format!("VNI {vni} has {n} rows in the section nve_ir")),
        );
    }
    Ok(out)
}

/// A multicast route of `show ip mroute`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MrouteRow {
    pub unread_source: bool,
    pub vrf: String,
    /// `None` for a (*,G) route.
    pub source: Option<std::net::IpAddr>,
    pub group: rsim_core::Prefix,
    pub iif: Option<String>,
    pub oifs: Vec<Option<String>>,
    pub span: SourceSpan,
}

/// The policy map attached to the control plane. Keep unrelated names
/// out of diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoppPolicy {
    Strict,
    Other,
    Unread,
}

fn copp_status(bytes: &[u8], file: &str) -> (CoppPolicy, SourceSpan) {
    let text = String::from_utf8_lossy(bytes);
    let mut attachment = None;
    for (i, line) in text.lines().enumerate() {
        let Some(value) = line
            .trim()
            .strip_prefix("Policy-map attached to the control-plane:")
        else {
            continue;
        };
        let row = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let policy = match value.trim() {
            super::profile::STRICT_COPP => CoppPolicy::Strict,
            "" => CoppPolicy::Unread,
            _ => CoppPolicy::Other,
        };
        if let Some((_, first)) = attachment {
            return (CoppPolicy::Unread, SourceSpan::new(file, first, row));
        }
        attachment = Some((policy, row));
    }
    let (policy, row) = attachment.unwrap_or((CoppPolicy::Unread, 1));
    (policy, SourceSpan::line(file, row))
}

/// The collected sections of a switch.
#[derive(Clone, Debug, Default)]
pub struct State {
    /// The attachment and its source when the switch supplied the section.
    pub copp: Option<(CoppPolicy, SourceSpan)>,
    pub interfaces: BTreeMap<String, IfState>,
    pub groups: Vec<GroupState>,
    /// True if the HSRP or VRRP section is in the snapshot.
    pub hsrp_collected: bool,
    pub vrrp_collected: bool,
    /// The ports with an LLDP or a CDP neighbour.
    pub neighbour_ports: BTreeSet<String>,
    /// True if LLDP or CDP can contradict a peer by omission.
    pub neighbours_collected: bool,
    /// Discovery sections that contain an unreadable table or row.
    pub neighbour_unread: BTreeSet<&'static str>,
    pub neighbour_protocols: BTreeSet<&'static str>,
    /// The LLDP and CDP rows.
    pub neighbours: Vec<Neighbour>,
    /// The kept field `host_name` of the version section, as a neighbour
    /// name.
    pub host_name: Option<String>,
    /// The kept field `chassis_id` of the version section, used to identify
    /// the Nexus platform family (e.g. Nexus 9000 vs Nexus 7000).
    pub chassis_id: Option<String>,
    /// Version and chassis spans for the Nexus 9000 ACL and NAT rules.
    pub n9k_release: Vec<SourceSpan>,
    /// The state of the vPC domain, if the section is in the snapshot.
    pub vpc: Option<VpcState>,
    /// The members of the section `bundle_members`, if it is in the
    /// snapshot.
    pub bundles: Option<Result<BTreeMap<String, crate::bundles::Member>, String>>,
    pub bundle_coverage: crate::bundles::Coverage,
    /// The VLAN state of the section `vlans`, with the allowed lists of the
    /// section `trunks`, if the section `vlans` is in the snapshot. An error
    /// is the reason why the section `vlans` is not read.
    pub vlan_ports: Option<Result<VlanPorts, String>>,
    /// IOS-XE status evidence for the affected VLAN alone. A configured
    /// VLAN omitted by the inventory has no observation row.
    pub vlan_issues: BTreeMap<u16, (String, Option<SourceSpan>)>,
    /// The peer tunnel ends, if the section was collected. An error names a
    /// row that is not read.
    pub nve_peers: Option<Result<Vec<NvePeer>, String>>,
    /// The VNIs of the NVE interface, if the section was collected. An error
    /// names a row that is not read.
    pub nve_vnis: Option<Result<Vec<NveVni>, String>>,
    pub nve_vni_problem: Option<SourceSpan>,
    /// The ingress replication peers of each VNI of the section `nve_ir`,
    /// if the section was collected. An error of the section is the reason
    /// why no VNI is read, and an error of a VNI the reason why its peers
    /// are not read.
    pub nve_ir: Option<Result<IrPeers, String>>,
    /// Surviving peers in a uniquely identified but incomplete VNI row.
    pub partial_ir: BTreeMap<u32, PartialIr>,
    /// The multicast routes, if the section was collected. An error names a
    /// row that is not read.
    pub mroutes: Option<Result<Vec<MrouteRow>, String>>,
    pub mroute_error_span: Option<SourceSpan>,
    /// The VNI of each route path with a VXLAN encapsulation, by VRF,
    /// prefix and next hop, from the IPv4 and IPv6 route table sections.
    pub vxlan_paths: BTreeMap<(String, String, String), (u32, SourceSpan)>,
    /// Unidentified routes by IP family (true for IPv4) and VRF. An empty
    /// name applies to every VRF of the family.
    pub unread_families: BTreeMap<bool, BTreeMap<String, Vec<SourceSpan>>>,
    /// Route prefixes whose path rows cannot be read, by VRF.
    pub unread_paths: BTreeMap<String, BTreeMap<rsim_core::Prefix, Vec<SourceSpan>>>,
    /// Stated and observed selected counts for structurally valid path lists.
    pub path_counts: BTreeMap<(String, rsim_core::Prefix), (u64, usize)>,
    /// True if the snapshot holds the section `rib_ipv6`: the collected
    /// route rows of a VRF then hold its IPv6 routes.
    pub ipv6_routes: bool,
    /// The VRFs of [`rib_vrfs`].
    pub rib_vrfs: BTreeSet<String>,
    /// The VRFs of [`rib_ipv6_vrfs`].
    pub rib_ipv6_vrfs: BTreeSet<String>,
    /// True if the switch has no collected MAC table: the MAC lookup then
    /// gives `Unknown` for a frame to a MAC that the twin does not place,
    /// except a broadcast frame, which floods.
    pub no_mac_table: bool,
    /// The spanning tree state of each port in each VLAN, if a section
    /// gives it: `Some(true)` for a port that forwards, `Some(false)` for a
    /// port that does not, and `None` for a state that is not known. With
    /// it, a flood copy goes to a port only if the port forwards in the
    /// VLAN; a port with no row in a VLAN gives `Unknown`, except an edge
    /// port.
    pub stp: Option<StpPorts>,
    /// The two rows that disagree on the state of a port in a VLAN.
    pub stp_conflicts: BTreeMap<(String, u16), [SourceSpan; 2]>,
    /// Why the section `spanning_tree` is not read, if it is in the
    /// snapshot and not read.
    pub stp_unread: Option<String>,
}

/// The spanning tree state of each port, by the port and the VLAN: whether
/// the port forwards, if known, and the span of the row.
pub type StpPorts = BTreeMap<(String, u16), (Option<bool>, SourceSpan)>;

/// The state of a vPC domain from `show vpc`, with the fields that HST
/// reads. HST marks these names as not confirmed on a device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VpcState {
    pub domain: Option<u32>,
    /// True for the peer status `peer-ok`.
    pub peer_ok: Option<bool>,
    pub peer_link: Option<String>,
    pub span: Option<SourceSpan>,
}

/// A MAC in the form of NX-OS, `0000.5e00.5301`, or with `:` or `-`.
pub fn mac(s: &str) -> Option<Mac> {
    let hex: String = s.chars().filter(char::is_ascii_hexdigit).collect();
    if hex.len() != 12
        || s.chars()
            .any(|c| !c.is_ascii_hexdigit() && !".:-".contains(c))
    {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(Mac(out))
}

/// True if the MAC table of a switch is collected: `has_rows` is true if
/// the collected table has rows of the switch, else the section
/// `mac_table` must be a table with no row that has a VLAN.
pub fn mac_table_collected(sections: &BTreeMap<String, (Vec<u8>, String)>, has_rows: bool) -> bool {
    if has_rows {
        return true;
    }
    let Some(v) = sections
        .get("mac_table")
        .and_then(|(b, _)| serde_json::from_slice::<Value>(b).ok())
    else {
        return false;
    };
    if v.as_object().is_some_and(|object| object.is_empty()) {
        return true;
    }
    v["TABLE_mac_address"]["ROW_mac_address"]
        .as_array()
        .is_some_and(|rs| {
            rs.iter().all(|r| {
                r.is_object()
                    && text(r, "disp_vlan")
                        .and_then(|x| x.trim().parse::<u64>().ok())
                        .is_none()
            })
        })
}

/// The rows of `TABLE_<t>/ROW_<t>` at the top of a section that must have
/// the table: `{}` is an empty table, and an object with other members is
/// an error.
fn top_rows<'a>(v: &'a Value, t: &str, section: &str) -> Result<&'a [Value], String> {
    let m = v
        .as_object()
        .ok_or_else(|| format!("{section} section not a JSON object"))?;
    if !m.is_empty() && !m.contains_key(&format!("TABLE_{t}")) {
        return Err(format!("no TABLE_{t} in the {section} section"));
    }
    rib_rows(v, t).ok_or_else(|| format!("invalid or absent ROW_{t} in the {section} section"))
}

/// The rows of `TABLE_<t>/ROW_<t>` at the top of a section.
/// The VLANs of `show vlan | json` and the VLANs of each port, after HST
/// `nxos.parse_vlan_ports`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VlanPorts {
    /// The VLANs of the section in the state `active`.
    pub active: BTreeSet<u16>,
    /// The VLANs of each port, by its config name: from the port list of
    /// each VLAN, and from the allowed list of each trunk of
    /// `show interface trunk | json` with only the VLANs of the section
    /// `vlans`.
    pub ports: BTreeMap<String, BTreeSet<u16>>,
    /// `None` when the section `trunks` is not in the snapshot, and an
    /// error when it is not read. `ports` holds the allowed lists only when
    /// the section is read.
    pub trunks: Option<Result<(), String>>,
}

/// The rows of `TABLE_<t>/ROW_<t>` at the top of a section whose JSON keys
/// are not confirmed on a device. A missing key is an error, also in `{}`.
fn table_rows<'a>(v: &'a Value, t: &str, section: &str) -> Result<&'a [Value], String> {
    let table = format!("TABLE_{t}");
    let row = format!("ROW_{t}");
    let missing = |key: &str| {
        format!("the expected JSON table key {key} is missing in the section {section}")
    };
    let rows = v.get(&table).ok_or_else(|| missing(&table))?;
    rows.get(&row)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| missing(&row))
}

/// Reads the sections `vlans` and `trunks` from their bytes. The port list
/// of a VLAN is in `vlanshowplist-ifidx`, else `vlanshowplist`, with ranges
/// on the last number, and the allowed list of a trunk is in
/// `ROW_allowed_vlans`.
fn vlan_ports(vlans: &[u8], trunks: Option<&[u8]>, names: &Names) -> Result<VlanPorts, String> {
    let parse = |b: &[u8], section: &str| {
        serde_json::from_slice::<Value>(b).map_err(|_| format!("the section {section} is not JSON"))
    };
    let vlans = parse(vlans, "vlans")?;
    let vlan_rows = table_rows(&vlans, "vlanbrief", "vlans")?;
    let trunks: Option<Result<Vec<Value>, String>> = trunks.map(|b| {
        let t = parse(b, "trunks")?;
        table_rows(&t, "allowed_vlans", "trunks").map(<[Value]>::to_vec)
    });
    let mut out = VlanPorts {
        trunks: trunks
            .as_ref()
            .map(|t| t.as_ref().map(|_| ()).map_err(Clone::clone)),
        ..VlanPorts::default()
    };
    let mut existing = BTreeSet::new();
    for r in vlan_rows {
        let Some(vid) = text(r, "vlanshowbr-vlanid").and_then(|t| t.parse::<u16>().ok()) else {
            continue;
        };
        existing.insert(vid);
        if text(r, "vlanshowbr-vlanstate") == Some("active") {
            out.active.insert(vid);
        }
        let list = text(r, "vlanshowplist-ifidx").or_else(|| text(r, "vlanshowplist"));
        for p in list.map(expand_port_list).unwrap_or_default() {
            out.ports.entry(names.resolve(&p)).or_default().insert(vid);
        }
    }
    for r in trunks.iter().flat_map(|t| t.iter().flatten()) {
        let Some(port) = text(r, "interface") else {
            continue;
        };
        let allowed =
            text(r, "allowedvlans").map_or_else(BTreeSet::new, |t| expand_vlan_list(t, &existing));
        out.ports
            .entry(names.resolve(port))
            .or_default()
            .extend(allowed);
    }
    Ok(out)
}

/// `Ethernet1/1,Ethernet1/3-4` as one name for each port. A range whose low
/// end is above its high end gives no port.
fn expand_port_list(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for item in text.split(',').map(str::trim).filter(|x| !x.is_empty()) {
        let range = item.rsplit_once('-').and_then(|(head, hi)| {
            let hi: u32 = hi.parse().ok()?;
            let digits = head.len() - head.trim_end_matches(|c: char| c.is_ascii_digit()).len();
            if digits == 0 {
                return None;
            }
            let (stem, lo) = head.split_at(head.len() - digits);
            Some((stem, lo.parse::<u32>().ok()?, hi))
        });
        match range {
            Some((stem, lo, hi)) => out.extend((lo..=hi).map(|n| format!("{stem}{n}"))),
            None => out.push(item.to_string()),
        }
    }
    out
}

/// `10,20,30-40` as the VLANs of the list that are in `existing`. `all`,
/// `1-4094` and `1-4093` give each VLAN of `existing`, and `none` gives no
/// VLAN.
fn expand_vlan_list(text: &str, existing: &BTreeSet<u16>) -> BTreeSet<u16> {
    let t = text.trim().to_ascii_lowercase();
    if matches!(t.as_str(), "all" | "1-4094" | "1-4093") {
        return existing.clone();
    }
    let mut out = BTreeSet::new();
    for item in t.split(',').map(str::trim) {
        let (lo, hi) = match item.split_once('-') {
            Some((a, b)) => (a.parse::<u16>(), b.parse::<u16>()),
            None => (item.parse::<u16>(), item.parse::<u16>()),
        };
        let (Ok(lo), Ok(hi)) = (lo, hi) else { continue };
        if lo > hi || hi > 4094 {
            continue;
        }
        out.extend(existing.range(lo..=hi).copied());
    }
    out
}

/// The VRF of each VRF row of the route table section `rib`, also with no
/// route, with `default` for a row with no name.
pub fn rib_vrfs(sections: &BTreeMap<String, (Vec<u8>, String)>) -> BTreeSet<String> {
    vrf_rows(sections, "rib")
}

/// The VRF of each VRF row of the route table section `rib_ipv6`, also with
/// no route, with `default` for a row with no name.
pub fn rib_ipv6_vrfs(sections: &BTreeMap<String, (Vec<u8>, String)>) -> BTreeSet<String> {
    vrf_rows(sections, "rib_ipv6")
}

fn vrf_rows(sections: &BTreeMap<String, (Vec<u8>, String)>, name: &str) -> BTreeSet<String> {
    let Some(v) = sections
        .get(name)
        .and_then(|(b, _)| serde_json::from_slice::<Value>(b).ok())
    else {
        return BTreeSet::new();
    };
    rib_rows(&v, "vrf")
        .unwrap_or_default()
        .iter()
        .filter(|r| r.is_object())
        .map(|r| {
            text(r, "vrf-name-out")
                .unwrap_or(super::lower::DEFAULT_VRF)
                .to_string()
        })
        .collect()
}

fn rib_rows<'a>(parent: &'a Value, table: &str) -> Option<&'a [Value]> {
    let Some(container) = parent.get(format!("TABLE_{table}")) else {
        return Some(&[]);
    };
    match container.get(format!("ROW_{table}"))? {
        Value::Array(list) => Some(list),
        row @ Value::Object(_) => Some(std::slice::from_ref(row)),
        Value::Null => Some(&[]),
        _ => None,
    }
}

fn selected(path: &Value) -> bool {
    match path.get("ubest") {
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true") || s == "1",
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        _ => true,
    }
}

impl State {
    /// Preserve duplicate observations from the IOS-XE and MST readers.
    pub(crate) fn set_stp(&mut self, ports: &crate::iosxe::state::Stp) {
        use crate::iosxe::state::StpState;
        let mut mapped = StpPorts::new();
        for (key, (state, span)) in ports {
            let forward = match state {
                StpState::Forwarding => Some(true),
                StpState::NotForwarding => Some(false),
                StpState::Unknown(_) => None,
                StpState::Conflict(other) => {
                    self.stp_conflicts
                        .insert(key.clone(), [span.clone(), other.clone()]);
                    None
                }
            };
            mapped.insert(key.clone(), (forward, span.clone()));
        }
        self.stp = Some(mapped);
    }

    pub fn unread_family(&self, vrf: &str, ipv4: bool) -> Option<&Vec<SourceSpan>> {
        let gaps = self.unread_families.get(&ipv4)?;
        gaps.get("").or_else(|| gaps.get(vrf))
    }

    fn read_rib(&mut self, ipv4: bool, v: &Value, bytes: &[u8], file: &str) {
        let mut document = None;
        let mut span = |indices: &[usize]| {
            let doc = document
                .get_or_insert_with(|| crate::read_json(bytes).expect("a parsed route section"));
            let mut row = &doc.root;
            for (table, &index) in ["vrf", "addrf", "prefix", "path"].iter().zip(indices) {
                let Some(container) = row.get(&format!("TABLE_{table}")) else {
                    break;
                };
                row = container;
                let Some(list) = container.get(&format!("ROW_{table}")) else {
                    break;
                };
                row = match &list.body {
                    crate::stanza::Body::Array(items) => items.get(index).unwrap_or(list),
                    _ => list,
                };
            }
            SourceSpan::new(file, row.first_line, row.last_line)
        };
        let mut gap = |name: &str, source: SourceSpan| {
            self.unread_families
                .entry(ipv4)
                .or_default()
                .entry(name.into())
                .or_default()
                .push(source);
        };
        if top_rows(v, "vrf", "rib").is_err() {
            gap("", span(&[]));
            return;
        }
        let Some(vrfs) = rib_rows(v, "vrf") else {
            gap("", span(&[0]));
            return;
        };
        for (i, vr) in vrfs.iter().enumerate() {
            if !vr.is_object() {
                gap("", span(&[i]));
                continue;
            }
            let name = text(vr, "vrf-name-out").unwrap_or(super::lower::DEFAULT_VRF);
            let Some(families) = rib_rows(vr, "addrf") else {
                gap(name, span(&[i, 0]));
                continue;
            };
            for (j, af) in families.iter().enumerate() {
                let family = if ipv4 { "ipv4" } else { "ipv6" };
                if af
                    .get("addrf")
                    .is_some_and(|v| v.as_str().is_none_or(|s| !s.eq_ignore_ascii_case(family)))
                {
                    gap(name, span(&[i, j]));
                    continue;
                }
                let Some(prefixes) = rib_rows(af, "prefix").filter(|_| af.is_object()) else {
                    gap(name, span(&[i, j, 0]));
                    continue;
                };
                for (k, p) in prefixes.iter().enumerate() {
                    let Some(raw) = p.get("ipprefix").and_then(Value::as_str) else {
                        gap(name, span(&[i, j, k]));
                        continue;
                    };
                    let Ok(prefix) = raw.parse::<rsim_core::Prefix>() else {
                        gap(name, span(&[i, j, k]));
                        continue;
                    };
                    if prefix.is_ipv4() != ipv4 {
                        gap(name, span(&[i, j, k]));
                        continue;
                    }
                    let hops = p
                        .get("ucast-nhops")
                        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.trim().parse().ok()));
                    let paths = rib_rows(p, "path");
                    let readable = paths.filter(|rows| rows.iter().all(Value::is_object));
                    let counts = readable.zip(hops).and_then(|(rows, expected)| {
                        let count = rows.iter().filter(|path| selected(path)).count();
                        (expected > count as u64).then_some((expected, count))
                    });
                    if let Some(counts) = counts {
                        self.path_counts.insert((name.into(), prefix), counts);
                    }
                    if readable.is_none() || counts.is_some() {
                        self.unread_paths
                            .entry(name.into())
                            .or_default()
                            .entry(prefix)
                            .or_default()
                            .push(span(&[i, j, k]));
                        continue;
                    }
                    let paths = paths.unwrap_or_default();
                    for (n, path) in paths.iter().enumerate() {
                        if !selected(path)
                            || !text(path, "encap").is_some_and(|e| e.eq_ignore_ascii_case("vxlan"))
                        {
                            continue;
                        }
                        let source = span(&[i, j, k, n]);
                        let segid = path
                            .get("segid")
                            .and_then(|g| g.as_u64().or_else(|| g.as_str()?.trim().parse().ok()))
                            .and_then(|g| u32::try_from(g).ok());
                        let mut conflict = Vec::new();
                        if let (Some(nh), Some(vni)) = (text(path, "ipnexthop"), segid) {
                            let key = (name.to_string(), raw.to_string(), nh.to_string());
                            let (other, prior) = self
                                .vxlan_paths
                                .entry(key)
                                .or_insert_with(|| (vni, source.clone()));
                            if *other != vni {
                                conflict.push(prior.clone());
                            }
                            for (m, sibling) in paths.iter().enumerate() {
                                if selected(sibling)
                                    && text(sibling, "ipnexthop") == Some(nh)
                                    && !text(sibling, "encap")
                                        .is_some_and(|e| e.eq_ignore_ascii_case("vxlan"))
                                {
                                    conflict.push(span(&[i, j, k, m]));
                                }
                            }
                            if conflict.is_empty() {
                                continue;
                            }
                        }
                        conflict.push(source);
                        self.unread_paths
                            .entry(name.into())
                            .or_default()
                            .entry(prefix)
                            .or_default()
                            .extend(conflict);
                    }
                }
            }
        }
    }
}

fn rows<'a>(v: &'a Value, t: &str) -> &'a [Value] {
    rib_rows(v, t).unwrap_or_default()
}

fn text<'a>(row: &'a Value, key: &str) -> Option<&'a str> {
    row.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|t| !t.is_empty() && *t != "null")
}

fn up(s: Option<&str>) -> Option<bool> {
    match s?.to_ascii_lowercase().as_str() {
        "up" => Some(true),
        "down" => Some(false),
        _ => None,
    }
}

/// The state of each port in the tree of each VLAN of the text section
/// `spanning_tree`. A tree of another form, such as an MST instance, and a
/// row with no VLAN make the section not read.
fn stp(bytes: &[u8], file: &str, names: &Names) -> Result<StpPorts, String> {
    use super::profile::{PLATFORM, STP_FORWARDING, STP_MST_HEADER, STP_NOT_FORWARDING};
    let text = String::from_utf8_lossy(bytes);
    if let Some(line) = text
        .lines()
        .find(|l| l.trim_start().starts_with(STP_MST_HEADER))
    {
        return Err(format!("tree {:?} not a VLAN tree", line.trim()));
    }
    let p = crate::iosxr::state::parse_on(PLATFORM, "show spanning-tree", bytes, file, |_| false)?;
    let mut out = StpPorts::new();
    for (r, span) in p.records() {
        let Ok(vlan) = p.text(r, "VLAN_ID").parse::<u16>() else {
            return Err(format!("row at line {} with no VLAN", span.first_line));
        };
        let word = p.text(r, "STATUS").to_ascii_lowercase();
        let forwards = if STP_FORWARDING.contains(&word.as_str()) {
            Some(true)
        } else if STP_NOT_FORWARDING.contains(&word.as_str())
            && p.text(r, "ROLE").eq_ignore_ascii_case("altn")
        {
            Some(false)
        } else {
            None
        };
        let port = names.resolve(p.text(r, "INTERFACE"));
        let line = span.first_line;
        if out.insert((port.clone(), vlan), (forwards, span)).is_some() {
            return Err(format!(
                "a second row of the port {port} in VLAN {vlan} at line {line}"
            ));
        }
    }
    Ok(out)
}

/// The bandwidth in kbit/s of each interface of the section `interfaces`,
/// from the key `eth_bw` or `svi_bw` of `show interface`.
pub fn interface_bandwidths(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
) -> BTreeMap<String, u64> {
    let Some(v) = sections
        .get("interfaces")
        .and_then(|(b, _)| serde_json::from_slice::<Value>(b).ok())
    else {
        return BTreeMap::new();
    };
    crate::interface::bandwidths(rows(&v, "interface").iter().flat_map(|r| {
        ["eth_bw", "svi_bw"].into_iter().filter_map(move |k| {
            let name = text(r, "interface")?;
            let x = r.get(k)?;
            let bw = x.as_u64().or_else(|| x.as_str()?.trim().parse().ok())?;
            (bw > 0).then(|| (name.to_owned(), bw))
        })
    }))
}

/// A recomputed operational bandwidth of a surviving NX-OS channel.
/// Nexus 9000 NX-OS 9.3(x), Configuring Port Channels, bases channel
/// bandwidth on the active links and STP cost on their aggregate.
pub(crate) struct ChannelRate {
    pub(crate) kbps: u64,
    pub(crate) unchanged: bool,
    pub(crate) spans: Vec<SourceSpan>,
}

impl ChannelRate {
    /// Rapid PVST+, Default Port Cost, table 10 of the 9.3(x) Layer 2
    /// guide. Do not interpolate unlisted short-method speeds.
    pub(crate) fn path_cost(&self, long: bool) -> Option<u32> {
        if long {
            return Some((20_000_000_000 / self.kbps).clamp(1, 200_000_000) as u32);
        }
        match self.kbps {
            10_000 => Some(100),
            100_000 => Some(19),
            1_000_000 => Some(4),
            10_000_000 => Some(2),
            40_000_000 | 100_000_000 | 400_000_000 => Some(1),
            _ => None,
        }
    }
}

/// Require a complete bundled set whose measured rates explain the
/// observed aggregate. A standby could replace a lost member, and a
/// one-ended link observation need not identify the remote member.
pub(crate) fn surviving_rate(
    cfg: &super::Config,
    state: &State,
    rates: &BTreeMap<String, Option<u64>>,
    channel: &str,
    down: &std::collections::BTreeSet<String>,
) -> Option<ChannelRate> {
    let members = state.bundles.as_ref()?.as_ref().ok()?;
    let configured = super::layer2::config_channel(cfg);
    let belongs = |port: &String| configured.get(port).is_some_and(|group| group == channel);
    if members
        .iter()
        .any(|(port, member)| member.aggregate.eq_ignore_ascii_case(channel) && !belongs(port))
    {
        return None;
    }
    let mut total = 0u64;
    let mut measured = crate::bundles::Rates::default();
    let mut spans = Vec::new();
    for port in configured.keys().filter(|p| belongs(p)) {
        let member = members.get(port)?;
        if !member.aggregate.eq_ignore_ascii_case(channel) {
            return None;
        }
        if member.bundled != Some(true) && !member.standby() {
            if member.bundled == Some(false) && matches!(member.status.as_str(), "s" | "D") {
                continue;
            }
            return None;
        }
        let status = state.interfaces.get(port)?;
        if status.oper_up != Some(true) || status.admin_up == Some(false) {
            return None;
        }
        spans.extend(status.span.iter().cloned());
        let rate = rates.get(port).copied().flatten();
        if member.standby() {
            measured.standby.insert(port.clone(), (None, rate));
        } else {
            total = total.checked_add(rate?)?;
            measured.active.insert(port.clone(), rate);
        }
    }
    let (remaining, upper) = measured.remaining(down)?;
    if remaining == 0 || upper != Some(remaining) || rates.get(channel).copied().flatten()? != total
    {
        return None;
    }
    Some(ChannelRate {
        kbps: remaining,
        unchanged: remaining == total,
        spans,
    })
}

/// Reads the sections. `sections` maps a section name to its bytes and its
/// file name. A section that is not JSON reads as absent, except the
/// sections `vlans` and `trunks`, which then give an error.
pub fn read(sections: &BTreeMap<String, (Vec<u8>, String)>, names: &Names) -> State {
    read_with_mst(sections, names, None)
}

pub(super) fn read_with_mst(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
    names: &Names,
    mst: Option<&crate::stp::Mst>,
) -> State {
    let (bundles, bundle_coverage) =
        crate::iosxr::state::bundles(sections, &super::profile::BUNDLE, names);
    let mut st = State {
        copp: sections
            .get("copp_status")
            .map(|(bytes, file)| copp_status(bytes, file)),
        bundles,
        bundle_coverage,
        ipv6_routes: sections.contains_key("rib_ipv6"),
        rib_vrfs: rib_vrfs(sections),
        rib_ipv6_vrfs: rib_ipv6_vrfs(sections),
        ..State::default()
    };
    let json = |n: &str| -> Option<(Value, &str)> {
        let (b, f) = sections.get(n)?;
        Some((serde_json::from_slice(b).ok()?, f.as_str()))
    };
    if let Some(section) = sections.get("spanning_tree") {
        match mst {
            Some(m) => match m.ports(section, names) {
                Ok(ports) => st.set_stp(&ports),
                Err(why) => st.stp_unread = Some(why),
            },
            None => match stp(&section.0, &section.1, names) {
                Ok(m) => st.stp = Some(m),
                Err(why) => st.stp_unread = Some(why),
            },
        }
    }
    if let Some((v, _)) = sections.get("vlans") {
        let trunks = sections.get("trunks").map(|(t, _)| t.as_slice());
        st.vlan_ports = Some(vlan_ports(v, trunks, names));
    }
    let line =
        |file: &str, i: usize| SourceSpan::row(file, u32::try_from(i + 1).unwrap_or(u32::MAX));
    if let Some((v, file)) = json("interfaces") {
        use crate::interface::{Report, SwitchFields};
        let mut reports = BTreeMap::new();
        for (i, r) in rows(&v, "interface").iter().enumerate() {
            let Some(name) = text(r, "interface") else {
                continue;
            };
            let fields =
                Report::<SwitchFields>::row(&mut reports, names.resolve(name), line(file, i));
            fields.status.observe(r);
            if let Some(mode) = text(r, "eth_mode") {
                fields.mode.record(mode.to_ascii_lowercase());
            }
        }
        for (name, report) in reports {
            let status = report.fields.status;
            let (span, evidence, fields) = report.finish(status.admin, status.oper);
            st.interfaces.insert(
                name,
                IfState {
                    admin_up: status.admin.value(),
                    oper_up: status.oper.value(),
                    mode: fields.mode.value(),
                    span: Some(span),
                    evidence,
                },
            );
        }
    }
    for (kind, section, table, ifk, groupk, vipk) in [
        (
            FhrpKind::Hsrp,
            "hsrp",
            "grp_detail",
            "sh_if_index",
            "sh_group_num",
            "sh_vip",
        ),
        (
            FhrpKind::Vrrp,
            "vrrp",
            "vrrp_group",
            "sh_if_name",
            "sh_group_id",
            "sh_vip_addr",
        ),
    ] {
        let Some((v, file)) = json(section) else {
            continue;
        };
        match kind {
            FhrpKind::Hsrp => st.hsrp_collected = true,
            FhrpKind::Vrrp => st.vrrp_collected = true,
        }
        for (i, r) in rows(&v, table).iter().enumerate() {
            let Some(iface) = text(r, ifk) else {
                continue;
            };
            let group = r
                .get(groupk)
                .and_then(|g| g.as_u64().or_else(|| g.as_str()?.trim().parse().ok()))
                .and_then(|g| u32::try_from(g).ok());
            let Some(group) = group else {
                continue;
            };
            st.groups.push(GroupState {
                kind,
                interface: names.resolve(iface),
                group,
                state: text(r, "sh_group_state").map(str::to_string),
                vip: text(r, vipk).map(str::to_string),
                vmac: text(r, "sh_vmac").and_then(mac),
                peer: match text(r, "sh_group_state")
                    .map(str::to_ascii_lowercase)
                    .as_deref()
                {
                    Some("active") => text(r, "sh_standby_router_addr"),
                    Some("standby") => text(r, "sh_active_router_addr"),
                    _ => None,
                }
                .and_then(|a| a.parse().ok()),
                span: line(file, i),
            });
        }
    }
    for (section, table, local, name, chassis) in [
        (
            "lldp",
            "nbor_detail",
            "l_port_id",
            "sys_name",
            Some("chassis_id"),
        ),
        (
            "cdp",
            "cdp_neighbor_brief_info",
            "intf_id",
            "device_id",
            None,
        ),
    ] {
        let Some((v, file)) = json(section) else {
            if sections.contains_key(section) {
                st.neighbour_unread.insert(section);
            }
            continue;
        };
        let observed = if v.as_object().is_some_and(serde_json::Map::is_empty) {
            &[][..]
        } else if let Some(rs) = v
            .get(format!("TABLE_{table}"))
            .and_then(|t| t.get(format!("ROW_{table}")))
            .and_then(Value::as_array)
        {
            rs.as_slice()
        } else {
            st.neighbour_unread.insert(section);
            continue;
        };
        // One unreadable local port means that the missing reply on
        // another port could be that row. Keep positive observations.
        for (i, r) in observed.iter().enumerate() {
            let Some(p) = text(r, local) else {
                st.neighbour_unread.insert(section);
                continue;
            };
            let port = names.resolve(p);
            st.neighbour_ports.insert(port.clone());
            let remote_port = text(r, "port_id").map(str::to_string);
            st.neighbours.push(Neighbour {
                port,
                name: text(r, name).and_then(neighbour_name),
                port_mac: remote_port.as_deref().and_then(mac),
                remote_port,
                chassis: chassis.and_then(|k| text(r, k)).and_then(mac),
                span: line(file, i),
            });
        }
        if !st.neighbour_unread.contains(section) {
            st.neighbours_collected = true;
            st.neighbour_protocols.insert(section);
        }
    }
    if let Some((v, file)) = json("vpc") {
        st.vpc = Some(VpcState {
            domain: v
                .get("vpc-domain-id")
                .and_then(|d| d.as_u64().or_else(|| d.as_str()?.trim().parse().ok()))
                .and_then(|d| u32::try_from(d).ok()),
            peer_ok: text(&v, "vpc-peer-status")
                .map(|t| t.eq_ignore_ascii_case(super::profile::STATE_WORDS[0])),
            peer_link: rows(&v, "peerlink")
                .first()
                .and_then(|r| text(r, "peerlink-ifindex"))
                .map(|p| names.resolve(p)),
            span: Some(line(file, 0)),
        });
    }
    // The keys of the NVE sections are not confirmed on a device. A section
    // with no table, or a row with no address or VNI, makes the section
    // unread.
    if let Some((v, file)) = json("nve_peers") {
        let peers = top_rows(&v, "nve_peers", "NVE peer").and_then(|rs| {
            rs.iter()
                .enumerate()
                .map(|(i, r)| {
                    Ok(NvePeer {
                        address: text(r, "peer-ip").and_then(|a| a.parse().ok()).ok_or_else(
                            || format!("row {} of the NVE peers has no peer address", i + 1),
                        )?,
                        up: up(text(r, "peer-state")),
                        router_mac: text(r, "router-mac").and_then(mac),
                        span: line(file, i),
                    })
                })
                .collect()
        });
        st.nve_peers = Some(peers);
    }
    if let Some((bytes, file)) = sections.get("nve_vnis") {
        let vnis = serde_json::from_slice::<Value>(bytes)
            .map_err(|_| "the section nve_vnis is not JSON".to_string())
            .and_then(|v| {
                let rs = top_rows(&v, "nve_vni", "NVE VNI")?;
                rs.iter()
                    .enumerate()
                    .map(|(i, r)| {
                        Ok(NveVni {
                            interface: text(r, "if-name").map(str::to_owned),
                            vni: text(r, "vni")
                                .and_then(|a| a.parse().ok())
                                .filter(|&v| v <= rsim_core::bits::VNI_MAX)
                                .ok_or_else(|| {
                                    format!("row {} of the NVE VNIs has no VNI", i + 1)
                                })?,
                            up: up(text(r, "vni-state")),
                            span: line(file, i),
                        })
                    })
                    .collect()
            });
        if vnis.is_err() {
            st.nve_vni_problem = Some(SourceSpan::line(file, 1));
        }
        st.nve_vnis = Some(vnis);
    }
    if let Some((bytes, file)) = sections.get("nve_ir") {
        st.nve_ir = Some(nve_ir(bytes, file).map(|table| {
            st.partial_ir = table.partial;
            table.lists
        }));
    }
    // The keys of the multicast route section are not confirmed on a
    // device. The source and the group come from `source-addr` and
    // `group-addr`, else from `mcast-addrs` such as `(*, 233.252.0.20/32)`.
    if let Some((v, file)) = json("mroutes") {
        let mut out: Result<Vec<MrouteRow>, String> = Ok(Vec::new());
        if !v["TABLE_vrf"]["ROW_vrf"].is_array() {
            st.mroute_error_span = Some(line(file, 0));
            out = Err("multicast route table not read".into());
        }
        let mut i = 0usize;
        'rows: for vrf in rows(&v, "vrf") {
            let name = text(vrf, "vrf-name").unwrap_or("default");
            for r in rows(vrf, "one_route") {
                i += 1;
                let pair = text(r, "mcast-addrs").and_then(|t| {
                    let t = t.trim_start_matches('(').trim_end_matches(')');
                    let (s, g) = t.split_once(',')?;
                    Some((s.trim().to_string(), g.trim().to_string()))
                });
                let src = text(r, "source-addr")
                    .map(str::to_string)
                    .or_else(|| pair.as_ref().map(|p| p.0.clone()));
                let grp = text(r, "group-addr")
                    .map(str::to_string)
                    .or_else(|| pair.as_ref().map(|p| p.1.clone()));
                // `Some(None)` for a (*,G) route, `None` for a row with no
                // readable source.
                let source: Option<Option<std::net::IpAddr>> = match src.as_deref() {
                    Some("*") => Some(None),
                    Some(s) => s.split('/').next().and_then(|a| a.parse().ok()).map(Some),
                    None => None,
                };
                let group = grp.as_deref().and_then(|g| {
                    if g.contains('/') {
                        g.parse().ok()
                    } else {
                        g.parse().ok().map(rsim_core::Prefix::host)
                    }
                });
                let Some(group) = group else {
                    st.mroute_error_span = Some(line(file, i - 1));
                    out = Err(format!("row {i} of the multicast routes not read"));
                    break 'rows;
                };
                if let Ok(v) = &mut out {
                    // Only an explicit empty array proves there are no outputs.
                    let oifs = match r["TABLE_oif"]["ROW_oif"].as_array() {
                        Some(outputs) => outputs
                            .iter()
                            .map(|o| text(o, "oif-name").map(|o| names.resolve(o)))
                            .collect(),
                        None => vec![None],
                    };
                    v.push(MrouteRow {
                        vrf: name.to_string(),
                        unread_source: source.is_none(),
                        source: source.flatten(),
                        group,
                        iif: text(r, "route-iif").map(|x| names.resolve(x)),
                        oifs,
                        span: line(file, i - 1),
                    });
                }
            }
        }
        st.mroutes = Some(out);
    } else if let Some((_, file)) = sections.get("mroutes") {
        st.mroute_error_span = Some(line(file, 0));
        st.mroutes = Some(Err("multicast route section not read".into()));
    }
    // The keys `segid` and `encap` are not confirmed on a device.
    for section in ["rib", "rib_ipv6"] {
        let Some((v, file)) = json(section) else {
            continue;
        };
        st.read_rib(section == "rib", &v, &sections[section].0, file);
    }
    if let Some((v, file)) = json("version") {
        st.host_name = text(&v, "host_name").and_then(neighbour_name);
        st.chassis_id = text(&v, "chassis_id").map(str::to_string);
        if let Some(id) = st.chassis_id.as_deref()
            && let Some((key, release)) = ["nxos_ver_str", "sys_ver_str"]
                .into_iter()
                .find_map(|k| text(&v, k).map(|release| (k, release)))
            && super::profile::documented_n9k(id, release)
            && let Ok(doc) = crate::read_json(&sections["version"].0)
        {
            for name in [key, "chassis_id"] {
                if let Some(s) = doc.root.get(name) {
                    st.n9k_release
                        .push(SourceSpan::new(file, s.first_line, s.last_line));
                }
            }
            st.n9k_release.dedup();
        }
    }
    st
}

#[cfg(test)]
mod tests {
    #[test]
    fn nxos_uses_only_the_occupied_lacp_slots_for_channel_speed() {
        let doc = crate::stanza::read_indented(
            "interface port-channel1\n  lacp max-bundle 1\n  lacp min-links 1\ninterface Ethernet1/1\n  channel-group 1 mode active\ninterface Ethernet1/2\n  channel-group 1 mode active\n",
        );
        let tables = crate::route_tables::RouteTables::uniform(true, Default::default());
        let cfg = crate::nxos::config::read(&doc, &crate::nxos::table(&tables));
        let names = Names::with_types(
            crate::nxos::names::TYPES,
            cfg.interfaces.iter().map(|i| i.name.as_str()),
        );
        let mut state = read(
            &BTreeMap::from([(
                "bundle_members".into(),
                (
                    b"1 Po1(SU) Eth LACP Eth1/1(P) Eth1/2(H)\n".to_vec(),
                    "members".into(),
                ),
            )]),
            &names,
        );
        let channel = "port-channel1";
        let mut rates = BTreeMap::new();
        for port in [channel, "Ethernet1/1", "Ethernet1/2"] {
            rates.insert(port.to_string(), Some(1_000_000));
            state.interfaces.insert(
                port.to_string(),
                IfState {
                    oper_up: Some(true),
                    ..IfState::default()
                },
            );
        }
        let channel_config = cfg.interfaces.iter().find(|i| i.name == channel).unwrap();
        assert_eq!(channel_config.max_links, Some(1));
        assert_eq!(channel_config.min_links, Some(1));
        for port in ["Ethernet1/1", "Ethernet1/2"] {
            let lost = BTreeSet::from([port.to_string()]);
            let selected = crate::nxos::layer2::channels(
                &cfg,
                state.bundles.as_ref(),
                &state.bundle_coverage,
                |p| crate::bundles::Port {
                    shut: p == port,
                    oper: Some(true),
                    ..crate::bundles::Port::default()
                },
            );
            assert!(selected.down.is_empty() && selected.uncertain.is_empty());
            let rate = surviving_rate(&cfg, &state, &rates, channel, &lost).unwrap();
            assert_eq!(rate.kbps, 1_000_000);
            assert_eq!(rate.path_cost(true), Some(20_000));
            assert_eq!(rate.path_cost(false), Some(4));
        }
        let lost = BTreeSet::from(["Ethernet1/1".into()]);
        rates.insert(channel.into(), Some(2_000_000));
        assert!(surviving_rate(&cfg, &state, &rates, channel, &lost).is_none());
        rates.insert(channel.into(), Some(1_000_000));
        assert!(surviving_rate(&cfg, &state, &rates, channel, &BTreeSet::new()).is_none());
        assert_eq!(
            surviving_rate(&cfg, &state, &rates, channel, &lost)
                .unwrap()
                .kbps,
            1_000_000
        );
    }

    #[test]
    fn nxos_show_interface_bandwidth_is_in_kbit_per_second_for_both_pathcost_methods() {
        // Nexus 9000 NX-OS 9.3(x), Configuring Rapid PVST+, table 10.
        for (rate, short, long) in [
            (10_000, Some(100), 2_000_000),
            (100_000, Some(19), 200_000),
            (1_000_000, Some(4), 20_000),
            (10_000_000, Some(2), 2_000),
            (20_000_000, None, 1_000),
            (40_000_000, Some(1), 500),
            (100_000_000, Some(1), 200),
            (400_000_000, Some(1), 50),
        ] {
            let json = serde_json::json!({"TABLE_interface":{"ROW_interface":[
                {"interface":"Ethernet1/1", "eth_bw": rate},
                {"interface":"port-channel1", "eth_bw": rate.to_string()}
            ]}});
            let sections = std::collections::BTreeMap::from([(
                "interfaces".into(),
                (json.to_string().into_bytes(), "leaf/interfaces".into()),
            )]);
            let bandwidths = super::interface_bandwidths(&sections);
            for name in ["Ethernet1/1", "port-channel1"] {
                let measured = super::ChannelRate {
                    kbps: bandwidths[name],
                    unchanged: false,
                    spans: vec![],
                };
                assert_eq!(measured.path_cost(false), short, "{name} {rate}");
                assert_eq!(measured.path_cost(true), Some(long), "{name} {rate}");
            }
        }
    }

    #[test]
    fn scope_bad_source() {
        let row = |vrf: &str, source: &str| serde_json::json!({"vrf-name":vrf,"TABLE_one_route":{"ROW_one_route":[{"source-addr":source,"group-addr":"233.252.0.20/32","route-iif":"Ethernet1/49","TABLE_oif":{"ROW_oif":[]}}]}});
        let mut rows = vec![row("TENANT", "?"), row("default", "192.0.2.1")];
        for _ in 0..2 {
            let data = serde_json::json!({"TABLE_vrf":{"ROW_vrf":rows}});
            let st = super::read(
                &std::collections::BTreeMap::from([(
                    "mroutes".into(),
                    (data.to_string().into_bytes(), "leaf2/mroutes".into()),
                )]),
                &Names::default(),
            );
            let routes = st.mroutes.unwrap().unwrap();
            assert_eq!(routes.len(), 2);
            for route in routes {
                assert_eq!(route.unread_source, route.vrf == "TENANT");
            }
            rows.reverse();
        }
    }

    #[test]
    fn the_vlans_of_a_port_come_from_the_vlan_rows_and_the_allowed_lists() {
        let vlans = serde_json::json!({"TABLE_vlanbrief": {"ROW_vlanbrief": [
            {"vlanshowbr-vlanid": "10", "vlanshowbr-vlanstate": "active",
             "vlanshowplist-ifidx": "Ethernet1/1,Ethernet1/3-4"},
            {"vlanshowbr-vlanid": "20", "vlanshowbr-vlanstate": "suspend"},
            {"vlanshowbr-vlanid": "30", "vlanshowbr-vlanstate": "active"},
        ]}});
        let trunks = serde_json::json!({"TABLE_allowed_vlans": {"ROW_allowed_vlans": [
            {"interface": "port-channel10", "allowedvlans": "1-25,40"},
            {"interface": "Ethernet1/2", "allowedvlans": "all"},
        ]}});
        let vp = vlan_ports(
            &serde_json::to_vec(&vlans).unwrap(),
            Some(&serde_json::to_vec(&trunks).unwrap()),
            &Names::default(),
        )
        .unwrap();
        assert_eq!(vp.active, BTreeSet::from([10, 30]));
        assert_eq!(vp.trunks, Some(Ok(())));
        let of = |p: &str| vp.ports[p].iter().copied().collect::<Vec<_>>();
        assert_eq!(of("Ethernet1/1"), [10]);
        assert_eq!(of("Ethernet1/3"), [10]);
        assert_eq!(of("Ethernet1/4"), [10]);
        assert_eq!(of("port-channel10"), [10, 20]);
        assert_eq!(of("Ethernet1/2"), [10, 20, 30]);
    }

    use super::*;

    #[test]
    fn a_vlans_section_with_no_table_key_or_no_json_is_an_error() {
        let names = Names::default();
        let missing = "the expected JSON table key TABLE_vlanbrief is missing in the section vlans";
        assert_eq!(
            vlan_ports(br#"{"TABLE_vlan": {}}"#, None, &names),
            Err(missing.to_string())
        );
        assert_eq!(vlan_ports(b"{}", None, &names), Err(missing.to_string()));
        assert_eq!(
            vlan_ports(b"% Invalid command", None, &names),
            Err("the section vlans is not JSON".to_string())
        );
        let vlans = br#"{"TABLE_vlanbrief": {"ROW_vlanbrief": []}}"#;
        let vp = vlan_ports(vlans, Some(b"{}"), &names).unwrap();
        assert_eq!(
            vp.trunks,
            Some(Err(
                "the expected JSON table key TABLE_allowed_vlans is missing in the section trunks"
                    .to_string()
            ))
        );
    }

    #[test]
    fn the_collector_fixture_gives_the_admin_state() {
        let bytes = include_bytes!("../../../rsim-collect/tests/fixtures/nxos/interface.json");
        let sections = BTreeMap::from([(
            "interfaces".to_string(),
            (bytes.to_vec(), "s1/interfaces".to_string()),
        )]);
        let names = crate::nxos::names::new(["Ethernet1/1", "Ethernet1/2", "Vlan10"]);
        let st = read(&sections, &names);
        for n in ["Ethernet1/1", "Ethernet1/2", "Vlan10"] {
            assert_eq!(st.interfaces[n].admin_up, Some(true), "{n}");
            assert_eq!(st.interfaces[n].oper_up, Some(true), "{n}");
        }
        let mut v: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        let rows = &mut v["TABLE_interface"]["ROW_interface"];
        rows[0]["admin_state"] = "down".into();
        rows[1]["state"] = "down".into();
        let sections = BTreeMap::from([(
            "interfaces".to_owned(),
            (v.to_string().into_bytes(), "s1/interfaces".to_owned()),
        )]);
        let st = read(&sections, &names);
        for (port, admin, oper) in [
            ("Ethernet1/1", false, true),
            ("Ethernet1/2", true, false),
            ("Vlan10", true, true),
        ] {
            let r = &st.interfaces[port];
            assert_eq!((r.admin_up, r.oper_up), (Some(admin), Some(oper)), "{port}");
        }
    }

    #[test]
    fn a_neighbour_name_keeps_its_domain_and_has_no_serial() {
        assert_eq!(
            neighbour_name("Leaf2.example.test(FDO1234)"),
            Some("leaf2.example.test".into())
        );
        assert_eq!(neighbour_name("Leaf2"), Some("leaf2".into()));
        assert_eq!(neighbour_name("null"), None);
    }

    #[test]
    fn a_mac_of_each_form_is_read() {
        let m = mac("0000.5e00.5301").unwrap();
        assert_eq!(Some(m), mac("00:00:5e:00:53:01"));
        assert_eq!(Some(m), mac("00-00-5E-00-53-01"));
        assert_eq!(mac("0000.5e00.530"), None);
        assert_eq!(mac("0000.5e00.53zz"), None);
        assert_eq!(m.0, [0, 0, 0x5e, 0, 0x53, 1]);
    }

    fn ir_peers_of(m: &IrPeers, vni: u32) -> Result<Vec<std::net::IpAddr>, String> {
        m[&vni]
            .clone()
            .map(|ps| ps.into_iter().map(|p| p.0).collect())
    }

    fn the_ingress_replication_rows_read_under_the_table_key() {
        let v = serde_json::json!({"TABLE_nve_vni_ingr_repl": {"ROW_nve_vni_ingr_repl": [
            {"vni": "10010", "TABLE_peer": {"ROW_peer": [{"repl-ip": "192.0.2.2"}]}},
        ]}});
        let m = nve_ir(&serde_json::to_vec(&v).unwrap(), "s1/nve_ir")
            .unwrap()
            .lists;
        assert_eq!(
            ir_peers_of(&m, 10010),
            Ok(vec!["192.0.2.2".parse().unwrap()])
        );
    }

    #[test]
    fn incomplete_replication_rows_keep_every_readable_address_and_missing_ordinal() {
        crate::cases::check!(
            incomplete_replication_rows_keep_every_readable_address_and_missing_ordinal_case,
            the_ingress_replication_rows_read_under_the_table_key,
        );
    }

    fn incomplete_replication_rows_keep_every_readable_address_and_missing_ordinal_case() {
        let v = serde_json::json!({"TABLE_nve_vni_ingr_repl": {"ROW_nve_vni_ingr_repl": [
            {"vni": "10010", "TABLE_peer": {"ROW_peer": [{}, {"repl-ip":"192.0.2.2"}, {"repl-ip":"bad"}]}},
            {"vni": "10020", "TABLE_peer": {"ROW_peer": [{"repl-ip":"192.0.2.9"}]}},
            {"vni": "10030", "TABLE_peer": {"ROW_peer": []}}
        ]}});
        let table = nve_ir(&serde_json::to_vec(&v).unwrap(), "s1/nve_ir").unwrap();
        assert_eq!(table.partial.len(), 1);
        let row = &table.partial[&10010];
        assert_eq!(row.span, SourceSpan::row("s1/nve_ir", 1));
        assert_eq!(row.missing, [1, 3]);
        assert_eq!(
            row.known,
            [(
                "192.0.2.2".parse::<std::net::IpAddr>().unwrap(),
                row.span.clone()
            )]
        );
        assert!(table.lists[&10010].is_err());
        assert_eq!(
            ir_peers_of(&table.lists, 10020),
            Ok(vec!["192.0.2.9".parse().unwrap()])
        );
        assert_eq!(ir_peers_of(&table.lists, 10030), Ok(vec![]));
    }

    fn the_ingress_replication_rows_under_another_table_key_are_an_error() {
        let v = serde_json::json!({"TABLE_nve_vni_ingress_replication": {
        "ROW_nve_vni_ingress_replication": [
            {"vni": "10010", "TABLE_peer": {"ROW_peer": [{"repl-ip": "192.0.2.2"}]}},
        ]}});
        assert_eq!(
            nve_ir(&serde_json::to_vec(&v).unwrap(), "s1/nve_ir"),
            Err(
                "the expected JSON table key TABLE_nve_vni_ingr_repl is missing in the section nve_ir"
                    .to_string()
            )
        );
    }

    fn an_empty_ingress_replication_table_has_no_vni() {
        let v = serde_json::json!({"TABLE_nve_vni_ingr_repl": {"ROW_nve_vni_ingr_repl": []}});
        let m = nve_ir(&serde_json::to_vec(&v).unwrap(), "s1/nve_ir")
            .unwrap()
            .lists;
        assert!(m.is_empty());
    }

    #[test]
    fn an_empty_spanning_tree_answer_has_no_port_state() {
        let names = Names::default();
        for text in ["", "\n\n"] {
            let m = stp(text.as_bytes(), "s1/spanning_tree", &names).unwrap();
            assert!(m.is_empty(), "{text:?}");
        }
    }

    #[test]
    fn an_ingress_replication_answer_of_another_schema_is_an_error() {
        crate::cases::check!(
            an_ingress_replication_answer_of_another_schema_is_an_error_case,
            the_ingress_replication_rows_under_another_table_key_are_an_error,
            an_empty_ingress_replication_table_has_no_vni,
        );
    }

    fn an_ingress_replication_answer_of_another_schema_is_an_error_case() {
        for v in [
            serde_json::json!({"TABLE_nve_vni": {"ROW_nve_vni": [{"vni": "10010"}]}}),
            serde_json::json!({"TABLE_nve_vni_ingr_repl": {"ROW_nve_vni": []}}),
            serde_json::json!({}),
        ] {
            assert!(
                nve_ir(&serde_json::to_vec(&v).unwrap(), "s1/nve_ir").is_err(),
                "{v}"
            );
        }
        assert!(nve_ir(b"% Invalid command", "s1/nve_ir").is_err());
    }

    #[test]
    fn a_vni_with_2_ingress_replication_rows_has_no_peer_list() {
        let v = serde_json::json!({"TABLE_nve_vni_ingr_repl": {
        "ROW_nve_vni_ingr_repl": [
            {"vni": "10010", "TABLE_peer": {"ROW_peer": [{"repl-ip": "192.0.2.2"}]}},
            {"vni": "10010", "TABLE_peer": {"ROW_peer": [{"repl-ip": "192.0.2.3"}]}},
            {"vni": "10020", "TABLE_peer": {"ROW_peer": [{"repl-ip": "192.0.2.4"}]}},
        ]}});
        let m = nve_ir(&serde_json::to_vec(&v).unwrap(), "s1/nve_ir")
            .unwrap()
            .lists;
        assert_eq!(
            ir_peers_of(&m, 10010),
            Err("VNI 10010 has 2 rows in the section nve_ir".to_string())
        );
        assert_eq!(
            ir_peers_of(&m, 10020),
            Ok(vec!["192.0.2.4".parse().unwrap()])
        );
    }

    const STP_HEAD: &str = "  Spanning tree enabled protocol rstp

Interface        Role Sts Cost      Prio.Nbr Type
---------------- ---- --- --------- -------- --------------------------------
";

    #[test]
    fn a_spanning_tree_block_that_is_not_read_is_an_error() {
        crate::cases::check!(
            a_spanning_tree_block_that_is_not_read_is_an_error_case,
            a_tree_block_with_another_header_is_an_error,
        );
    }

    fn a_spanning_tree_block_that_is_not_read_is_an_error_case() {
        let names = crate::nxos::names::new(["Ethernet1/45", "Ethernet1/46"]);
        let good = format!(
            "VLAN0010\n{STP_HEAD}Eth1/45          Desg FWD 2         128.177  Edge P2p\n\n\
             VLAN0020\n{STP_HEAD}Eth1/46          Altn BLK 2         128.178  P2p\n"
        );
        let m = stp(good.as_bytes(), "s1/spanning_tree", &names).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(m[&("Ethernet1/46".to_string(), 20)].0, Some(false));
        let inconsistent = good.replace("Altn BLK", "Desg BLK");
        let m = stp(inconsistent.as_bytes(), "s1/spanning_tree", &names).unwrap();
        assert_eq!(m[&("Ethernet1/46".to_string(), 20)].0, None);
        let vlan = format!(
            "VLAN0010\n{STP_HEAD}Eth1/45          Desg FWD 2         128.177  Edge P2p\n\n\
             VLAN 20\n{STP_HEAD}Eth1/46          Altn BLK 2         128.178  P2p\n"
        );
        assert!(stp(vlan.as_bytes(), "s1/spanning_tree", &names).is_err());
        let row = format!(
            "VLAN0010\n{STP_HEAD}Eth1/45          Desg FWD 2         128.177  Edge P2p\n\
             Eth1/46          Desg FWD\n"
        );
        assert!(stp(row.as_bytes(), "s1/spanning_tree", &names).is_err());
    }

    fn a_tree_block_with_another_header_is_an_error() {
        let names = crate::nxos::names::new(["Ethernet1/45", "Ethernet1/46"]);
        for header in ["Vlan0020", "PVST 20"] {
            let text = format!(
                "VLAN0010\n{STP_HEAD}Eth1/45          Desg FWD 2         128.177  Edge P2p\n\n\
                 {header}\n{STP_HEAD}Eth1/46          Altn BLK 2         128.178  P2p\n"
            );
            let e = stp(text.as_bytes(), "s1/spanning_tree", &names).unwrap_err();
            assert!(e.ends_with("with no VLAN"), "{header}: {e}");
        }
    }

    #[test]
    fn a_port_with_2_rows_in_a_vlan_is_an_error() {
        let names = crate::nxos::names::new(["Ethernet1/45"]);
        for text in [
            format!(
                "VLAN0010\n{STP_HEAD}Eth1/45          Altn BLK 2         128.177  P2p\n\
                 Eth1/45          Desg FWD 2         128.177  P2p\n"
            ),
            format!(
                "VLAN0010\n{STP_HEAD}Eth1/45          Altn BLK 2         128.177  P2p\n\n\
                 VLAN0010\n{STP_HEAD}Eth1/45          Desg FWD 2         128.177  P2p\n"
            ),
        ] {
            let e = stp(text.as_bytes(), "s1/spanning_tree", &names).unwrap_err();
            assert!(e.contains("Ethernet1/45") && e.contains("VLAN 10"), "{e}");
        }
    }
}
