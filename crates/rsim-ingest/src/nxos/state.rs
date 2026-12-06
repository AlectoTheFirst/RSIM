//! The collected JSON sections of an NX-OS switch that the lowering reads:
//! the state of the interfaces, the HSRP and VRRP groups, and the ports with
//! an LLDP or a CDP neighbour. Each ROW_x of a section is a list.

use std::collections::{BTreeMap, BTreeSet};

use rsim_core::{Mac, SourceSpan};
use serde_json::Value;

use super::config::FhrpKind;
use super::names::Names;

/// The state of an interface from the kept fields of `show interface`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IfState {
    pub admin_up: Option<bool>,
    pub oper_up: Option<bool>,
    /// The kept field `eth_mode`, for example `access`, `trunk` or
    /// `routed`, in lower case.
    pub mode: Option<String>,
    pub span: Option<SourceSpan>,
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
    pub span: SourceSpan,
}

/// A VNI of `show nve vni`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NveVni {
    pub vni: u32,
    /// `None` if the state word is not `Up` or `Down`.
    pub up: Option<bool>,
    pub span: SourceSpan,
}

/// A multicast route of `show ip mroute`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MrouteRow {
    pub vrf: String,
    /// `None` for a (*,G) route.
    pub source: Option<std::net::IpAddr>,
    pub group: rsim_core::Prefix,
    pub iif: Option<String>,
    pub oifs: Vec<String>,
    pub span: SourceSpan,
}

/// The collected sections of a switch.
#[derive(Clone, Debug, Default)]
pub struct State {
    pub interfaces: BTreeMap<String, IfState>,
    pub groups: Vec<GroupState>,
    /// True if the HSRP or VRRP section is in the snapshot.
    pub hsrp_collected: bool,
    pub vrrp_collected: bool,
    /// The ports with an LLDP or a CDP neighbour.
    pub neighbour_ports: BTreeSet<String>,
    /// True if the LLDP or the CDP section is in the snapshot.
    pub neighbours_collected: bool,
    /// The LLDP and CDP rows.
    pub neighbours: Vec<Neighbour>,
    /// The kept field `host_name` of the version section, as a neighbour
    /// name.
    pub host_name: Option<String>,
    /// The state of the vPC domain, if the section is in the snapshot.
    pub vpc: Option<VpcState>,
    /// The members of the section `bundle_members`, if it is in the
    /// snapshot.
    pub bundles: Option<Result<BTreeMap<String, crate::bundles::Member>, String>>,
    /// The VLAN state of the section `vlans`, with the allowed lists of the
    /// section `trunks`, if the section `vlans` is in the snapshot.
    pub vlan_ports: Option<VlanPorts>,
    /// The peer tunnel ends, if the section was collected. An error names a
    /// row that is not read.
    pub nve_peers: Option<Result<Vec<NvePeer>, String>>,
    /// The VNIs of the NVE interface, if the section was collected. An error
    /// names a row that is not read.
    pub nve_vnis: Option<Result<Vec<NveVni>, String>>,
    /// The multicast routes, if the section was collected. An error names a
    /// row that is not read.
    pub mroutes: Option<Result<Vec<MrouteRow>, String>>,
    /// The VNI of each route path with a VXLAN encapsulation, by VRF,
    /// prefix and next hop, from the route table section.
    pub vxlan_paths: BTreeMap<(String, String, String), (u32, SourceSpan)>,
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
    top_rows(&v, "mac_address", "MAC table").is_ok_and(|rs| {
        rs.iter().all(|r| {
            text(r, "disp_vlan")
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
    Ok(rows(v, t))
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
    /// True when the section `trunks` is in the snapshot.
    pub trunks: bool,
}

/// Reads the sections `vlans` and `trunks`. The port list of a VLAN is in
/// `vlanshowplist-ifidx`, else `vlanshowplist`, with ranges on the last
/// number, and the allowed list of a trunk is in `ROW_allowed_vlans`.
fn vlan_ports(vlans: &Value, trunks: Option<&Value>, names: &Names) -> VlanPorts {
    let mut out = VlanPorts {
        trunks: trunks.is_some(),
        ..VlanPorts::default()
    };
    let mut existing = BTreeSet::new();
    for r in rows(vlans, "vlanbrief") {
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
    for r in trunks.map_or(&[][..], |t| rows(t, "allowed_vlans")) {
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
    out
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

fn rows<'a>(v: &'a Value, t: &str) -> &'a [Value] {
    v.get(format!("TABLE_{t}"))
        .and_then(|x| x.get(format!("ROW_{t}")))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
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
    rows(&v, "interface")
        .iter()
        .filter_map(|r| {
            let name = text(r, "interface")?;
            let bw = ["eth_bw", "svi_bw"].iter().find_map(|k| {
                let x = r.get(*k)?;
                x.as_u64().or_else(|| x.as_str()?.trim().parse().ok())
            })?;
            (bw > 0).then(|| (Names::default().resolve(name), bw))
        })
        .collect()
}

/// Reads the sections. `sections` maps a section name to its bytes and its
/// file name. A section that is not JSON reads as absent.
pub fn read(sections: &BTreeMap<String, (Vec<u8>, String)>, names: &Names) -> State {
    let mut st = State {
        bundles: crate::iosxr::state::bundles(sections, &super::profile::BUNDLE, names),
        ..State::default()
    };
    let json = |n: &str| -> Option<(Value, &str)> {
        let (b, f) = sections.get(n)?;
        Some((serde_json::from_slice(b).ok()?, f.as_str()))
    };
    if let Some((v, _)) = json("vlans") {
        let trunks = json("trunks").map(|(t, _)| t);
        st.vlan_ports = Some(vlan_ports(&v, trunks.as_ref(), names));
    }
    let line =
        |file: &str, i: usize| SourceSpan::row(file, u32::try_from(i + 1).unwrap_or(u32::MAX));
    if let Some((v, file)) = json("interfaces") {
        for (i, r) in rows(&v, "interface").iter().enumerate() {
            let Some(name) = text(r, "interface") else {
                continue;
            };
            // The first of these fields that the row has decides, as in the
            // HST parser.
            let admin = ["admin_state", "svi_admin_state", "state", "svi_line_proto"]
                .iter()
                .find_map(|k| text(r, k))
                .map(|v| v == "up");
            let oper = up(text(r, "state")).or_else(|| up(text(r, "svi_line_proto")));
            st.interfaces.insert(
                names.resolve(name),
                IfState {
                    admin_up: admin,
                    oper_up: oper,
                    mode: text(r, "eth_mode").map(str::to_ascii_lowercase),
                    span: Some(line(file, i)),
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
            continue;
        };
        st.neighbours_collected = true;
        for (i, r) in rows(&v, table).iter().enumerate() {
            let Some(p) = text(r, local) else {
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
                        span: line(file, i),
                    })
                })
                .collect()
        });
        st.nve_peers = Some(peers);
    }
    if let Some((v, file)) = json("nve_vnis") {
        let vnis = top_rows(&v, "nve_vni", "NVE VNI").and_then(|rs| {
            rs.iter()
                .enumerate()
                .map(|(i, r)| {
                    Ok(NveVni {
                        vni: text(r, "vni")
                            .and_then(|a| a.parse().ok())
                            .ok_or_else(|| format!("row {} of the NVE VNIs has no VNI", i + 1))?,
                        up: up(text(r, "vni-state")),
                        span: line(file, i),
                    })
                })
                .collect()
        });
        st.nve_vnis = Some(vnis);
    }
    // The keys of the multicast route section are not confirmed on a
    // device. The source and the group come from `source-addr` and
    // `group-addr`, else from `mcast-addrs` such as `(*, 233.252.0.20/32)`.
    if let Some((v, file)) = json("mroutes") {
        let mut out: Result<Vec<MrouteRow>, String> = Ok(Vec::new());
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
                let (Some(source), Some(group)) = (source, group) else {
                    out = Err(format!("row {i} of the multicast routes not read"));
                    break 'rows;
                };
                if let Ok(v) = &mut out {
                    v.push(MrouteRow {
                        vrf: name.to_string(),
                        source,
                        group,
                        iif: text(r, "route-iif").map(|x| names.resolve(x)),
                        oifs: rows(r, "oif")
                            .iter()
                            .filter_map(|o| text(o, "oif-name"))
                            .map(|o| names.resolve(o))
                            .collect(),
                        span: line(file, i - 1),
                    });
                }
            }
        }
        st.mroutes = Some(out);
    }
    // The keys `segid` and `encap` are not confirmed on a device.
    if let Some((v, file)) = json("rib") {
        let mut i = 0usize;
        for vrf in rows(&v, "vrf") {
            let Some(name) = text(vrf, "vrf-name-out") else {
                continue;
            };
            for af in rows(vrf, "addrf") {
                for p in rows(af, "prefix") {
                    let Some(prefix) = text(p, "ipprefix") else {
                        continue;
                    };
                    for path in rows(p, "path") {
                        i += 1;
                        let vxlan =
                            text(path, "encap").is_some_and(|e| e.eq_ignore_ascii_case("vxlan"));
                        let segid = path
                            .get("segid")
                            .and_then(|g| g.as_u64().or_else(|| g.as_str()?.trim().parse().ok()))
                            .and_then(|g| u32::try_from(g).ok());
                        let (Some(nh), Some(segid), true) = (text(path, "ipnexthop"), segid, vxlan)
                        else {
                            continue;
                        };
                        st.vxlan_paths.insert(
                            (name.to_string(), prefix.to_string(), nh.to_string()),
                            (segid, line(file, i - 1)),
                        );
                    }
                }
            }
        }
    }
    if let Some((v, _)) = json("version") {
        st.host_name = text(&v, "host_name").and_then(neighbour_name);
    }
    st
}

#[cfg(test)]
mod tests {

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
        let vp = vlan_ports(&vlans, Some(&trunks), &Names::default());
        assert_eq!(vp.active, BTreeSet::from([10, 30]));
        assert!(vp.trunks);
        let of = |p: &str| vp.ports[p].iter().copied().collect::<Vec<_>>();
        assert_eq!(of("Ethernet1/1"), [10]);
        assert_eq!(of("Ethernet1/3"), [10]);
        assert_eq!(of("Ethernet1/4"), [10]);
        assert_eq!(of("port-channel10"), [10, 20]);
        assert_eq!(of("Ethernet1/2"), [10, 20, 30]);
    }

    use super::*;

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
    }
}
