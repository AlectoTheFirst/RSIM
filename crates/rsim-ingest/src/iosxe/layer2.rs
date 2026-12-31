//! The layer 2 part of a Catalyst switch in the form of the NX-OS layer 2
//! lowering: the switch ports, the VLANs of the config or of
//! `show vlan brief`, the SVIs with their gateway facts, the interface
//! state, the MAC table and the spanning tree state of each port.

use std::collections::BTreeMap;
use std::net::IpAddr;

use super::config::Config;
use super::profile::{
    DEFAULT_VLAN, MODE_WITHOUT_LINE, UP_WITHOUT_SHUTDOWN, VLAN_ACTIVE, VLAN_UNSUPPORTED,
    VTP_MODES_WITH_VLAN_LINES,
};
use super::state::{State, StpState};
use crate::collected::Collected;
use crate::iosxr::lower::{Group, GroupState, Port};
use crate::nxos;
use crate::nxos::config::PortMode;
use crate::nxos::layer2::{Gateway, svi_vlan};

/// True if the device has a layer 2 part: a switch port, a `vlan` line or
/// an SVI.
pub(super) fn has_layer2(cfg: &Config) -> bool {
    !cfg.vlans.is_empty()
        || cfg
            .interfaces
            .iter()
            .any(|i| i.switchport == Some(true) || svi_vlan(&i.name).is_some())
}

/// VLAN ranges.
type Ranges = Vec<(u16, u16)>;

/// True if the running config holds the VLANs of the switch, by its VTP
/// mode.
fn vlans_in_config(cfg: &Config) -> bool {
    matches!(&cfg.vtp_mode, Some((m, _)) if VTP_MODES_WITH_VLAN_LINES.contains(&m.as_str()))
}

/// The VLANs of the device as ranges, with the default VLAN, and the VLANs
/// that make a port `Unknown`: the VLANs of a `vlan` stanza with a line
/// that the lowering does not read, the VLANs of a `vlan filter` line, and
/// the VLANs of [`inactive_vlans`]. On a switch whose VLANs are not in the
/// running config, the VLANs are those of `show vlan brief`. A reserved
/// VLAN that the switch does not support is not a VLAN of the switch.
pub(super) fn vlans(cfg: &Config, st: &State) -> (Ranges, Ranges) {
    let mut all = vec![(DEFAULT_VLAN, DEFAULT_VLAN)];
    let mut unknown = cfg.filtered_vlans.clone();
    for v in &cfg.vlans {
        all.extend(v.ranges.iter().copied());
        if !v.unhandled.is_empty() {
            unknown.extend(v.ranges.iter().copied());
        }
    }
    if !vlans_in_config(cfg)
        && let Some(Ok(rows)) = &st.vlans
    {
        for r in rows.iter().filter(|r| supported(r)) {
            all.push((r.vlan, r.vlan));
        }
    }
    unknown.extend(inactive_vlans(cfg, st).into_iter().map(|(v, _)| (v, v)));
    (all, unknown)
}

/// The VLANs of `show vlan brief` that are not active, each with its
/// status. On a switch whose VLANs are in the running config, these are
/// the VLANs of the config with a status other than active, and the VLANs
/// of the config that the section does not list.
pub(super) fn inactive_vlans(cfg: &Config, st: &State) -> Vec<(u16, String)> {
    let Some(Ok(rows)) = &st.vlans else {
        return Vec::new();
    };
    let not_active = rows
        .iter()
        .filter(|r| supported(r) && !r.status.eq_ignore_ascii_case(VLAN_ACTIVE))
        .map(|r| (r.vlan, r.status.clone()));
    if !vlans_in_config(cfg) {
        return not_active.collect();
    }
    let in_config: std::collections::BTreeSet<u16> = cfg
        .vlans
        .iter()
        .flat_map(|v| v.ranges.iter().flat_map(|(a, b)| *a..=*b))
        .collect();
    let listed: std::collections::BTreeSet<u16> = rows.iter().map(|r| r.vlan).collect();
    let mut out: Vec<(u16, String)> = not_active.filter(|(v, _)| in_config.contains(v)).collect();
    out.extend(
        in_config
            .iter()
            .filter(|v| !listed.contains(v))
            .map(|v| (*v, "not listed".to_string())),
    );
    out.sort();
    out
}

/// The reason that makes the SVI of the VLAN `v` `Unknown`: a `vlan filter`
/// line of the VLAN, a status other than active in `show vlan brief`, or a
/// line of its `vlan` stanza that the lowering does not read. These are the
/// VLANs of the second list of [`vlans`].
pub(super) fn svi_unknown(cfg: &Config, st: &State, v: u16) -> Option<String> {
    let has = |r: &[(u16, u16)]| r.iter().any(|(a, b)| (*a..=*b).contains(&v));
    if has(cfg.filtered_vlans.as_slice()) {
        return Some(format!("vlan filter of VLAN {v}"));
    }
    if let Some((_, status)) = inactive_vlans(cfg, st).into_iter().find(|(x, _)| *x == v) {
        return Some(format!("VLAN {v}: status {status} in show vlan brief"));
    }
    cfg.vlans
        .iter()
        .any(|x| !x.unhandled.is_empty() && has(x.ranges.as_slice()))
        .then(|| format!("VLAN {v} with a line not lowered"))
}

/// False for a VLAN of `show vlan brief` with the status of a reserved
/// VLAN that the switch does not support.
fn supported(r: &super::state::VlanRow) -> bool {
    !r.status.eq_ignore_ascii_case(VLAN_UNSUPPORTED)
}

/// The interfaces in the form of the NX-OS layer 2 lowering. A port with an
/// IPv4 or IPv6 address, a sub-interface, a port with a sub-interface and a
/// port with `no switchport` are routed ports. A
/// switch port with no `switchport mode` line gets an unhandled line, so it
/// gives `Unknown`. So does each switch port of a switch whose VLANs are not
/// in the running config, unless the section `vlans` gives them, and each
/// trunk of a switch with `vlan dot1q tag native`.
pub(super) fn interfaces(cfg: &Config, st: &State) -> Vec<nxos::config::Interface> {
    let not_in_config = match &cfg.vtp_mode {
        Some((m, _)) => format!("VTP mode {m}, VLANs not in the running config"),
        None => "no vtp mode line, VLANs not in the running config".to_string(),
    };
    let vlans_unknown = match &st.vlans {
        _ if vlans_in_config(cfg) => None,
        Some(Ok(_)) => None,
        Some(Err(e)) => Some(format!("{not_in_config}, show vlan brief not read: {e}")),
        None => Some(not_in_config),
    };
    cfg.interfaces
        .iter()
        .map(|i| {
            let has_sub = cfg.interfaces.iter().any(|x| {
                x.name
                    .strip_prefix(i.name.as_str())
                    .is_some_and(|r| r.starts_with('.'))
            });
            let routed = i.switchport == Some(false)
                || !i.addresses.is_empty()
                || !i.ipv6.is_empty()
                || i.ipv6_dynamic.is_some()
                || i.dynamic_address.is_some()
                || i.name.contains('.')
                || has_sub;
            let switchport = if routed { Some(false) } else { i.switchport };
            let mut unhandled = i.unhandled.clone();
            if switchport == Some(true) && i.mode.is_none() {
                unhandled.push(MODE_WITHOUT_LINE.to_string());
            }
            if let (Some(true), Some(why)) = (switchport, &vlans_unknown) {
                unhandled.push(why.clone());
            }
            if let (Some(true), Some(PortMode::Trunk), Some(line)) =
                (switchport, i.mode, &cfg.native_tagging)
            {
                unhandled.push(line.clone());
            }
            let mut out = nxos::config::Interface {
                name: i.name.clone(),
                admin_up: i.admin_up.or(UP_WITHOUT_SHUTDOWN.then_some(true)),
                vrf: i.vrf.as_ref().map(|v| v.0.clone()),
                addresses: i.addresses.clone(),
                acl_in: i.acl_in.clone(),
                acl_out: i.acl_out.clone(),
                acl6_in: i.acl6_in.clone(),
                acl6_out: i.acl6_out.clone(),
                nat: i.nat,
                qos_in: i.qos_in.clone(),
                qos_out: i.qos_out.clone(),
                switchport,
                mode: i.mode,
                access_vlan: i.access_vlan,
                native_vlan: i.native_vlan,
                allowed: i.allowed.clone(),
                vlan_mapping: i.vlan_mapping.clone(),
                selective_qinq: i.selective_qinq.clone(),
                vlan_mapping_enabled: super::profile::VLAN_MAPPING_ENABLED,
                channel_group: i.channel_group.map(|c| c.0),
                lacp: i.lacp,
                min_links: i.min_links,
                fhrp_unread: i.glbp.iter().map(|x| ("GLBP", *x)).collect(),
                unhandled,
                lines: i.lines,
                ..nxos::config::Interface::default()
            };
            out.gates = crate::gate::of(&cfg.gates, &out, super::profile::DEFAULT_VRF);
            out
        })
        .collect()
}

/// The collected state in the form of the NX-OS layer 2 lowering: the
/// interface state, the ports with an LLDP or CDP neighbour and the
/// spanning tree state of each port. With no MAC table that the template
/// reads, the MAC lookup gives `Unknown` for a MAC that the twin does not
/// place.
pub(super) fn switch_state(st: &State) -> nxos::state::State {
    let mut stp_conflicts = BTreeMap::new();
    let mut out = nxos::state::State {
        no_mac_table: !matches!(st.mac_table, Some(Ok(_))),
        stp: match &st.stp {
            Some(Ok(m)) => Some(
                m.iter()
                    .map(|(k, (s, span))| {
                        let fwd = match s {
                            StpState::Forwarding => Some(true),
                            StpState::NotForwarding => Some(false),
                            StpState::Unknown(_) => None,
                            StpState::Conflict(other) => {
                                stp_conflicts.insert(k.clone(), [span.clone(), other.clone()]);
                                None
                            }
                        };
                        (k.clone(), (fwd, span.clone()))
                    })
                    .collect(),
            ),
            _ => None,
        },
        stp_conflicts,
        stp_unread: crate::iosxr::lower::error(&st.stp).map(str::to_string),
        bundles: st.l3.bundles.clone(),
        bundle_coverage: st.l3.bundle_coverage.clone(),
        ..nxos::state::State::default()
    };
    if let Some(Ok(m)) = &st.l3.interfaces {
        for (name, s) in m {
            out.interfaces.insert(
                name.clone(),
                nxos::state::IfState {
                    admin_up: Some(!s.admin_down),
                    oper_up: s.oper_up,
                    mode: None,
                    span: Some(s.span.clone()),
                },
            );
        }
    }
    for (protocol, n) in [("lldp", &st.l3.lldp), ("cdp", &st.l3.cdp)] {
        if let Some(Ok(rows)) = n {
            out.neighbours_collected = true;
            out.neighbour_protocols.insert(protocol);
            out.neighbour_ports
                .extend(rows.iter().map(|r| r.port.clone()));
        }
    }
    out
}

/// The collected tables in the form of the NX-OS layer 2 lowering: the rows
/// of the MAC table.
pub(super) fn collected(st: &State) -> Collected {
    Collected {
        macs: st.mac_table.iter().flatten().flatten().cloned().collect(),
        ..Collected::default()
    }
}

/// The gateway facts of each lowered layer 3 interface: its MAC in
/// `show interfaces`, and the virtual MAC and the virtual addresses of its
/// active groups. A group whose state or virtual MAC is not known makes the
/// hand-off of an SVI `Unknown`.
pub(super) fn gateways(active: &[Port], groups: &[Group], st: &State) -> BTreeMap<String, Gateway> {
    let states = st.l3.interfaces.as_ref().and_then(|x| x.as_ref().ok());
    active
        .iter()
        .map(|p| {
            let name = &p.i.name;
            let mut g = Gateway {
                svi_mac: states
                    .and_then(|m| m.get(name))
                    .and_then(|s| Some((s.mac?, s.span.clone()))),
                virtual_gateway: groups.iter().any(|x| &x.interface == name),
                ..Gateway::default()
            };
            for x in groups.iter().filter(|x| &x.interface == name) {
                match (&x.state, x.vmac) {
                    (GroupState::Active, Some(m)) => {
                        for a in &x.addresses {
                            g.active.push((m, IpAddr::V4(*a), x.spans.clone()));
                        }
                        g.vmac.get_or_insert((m, x.spans.clone()));
                    }
                    (GroupState::NotActive, Some(m)) => {
                        g.vmac.get_or_insert((m, x.spans.clone()));
                    }
                    (GroupState::NotActive, None) => {}
                    (GroupState::Active, None) => {
                        g.unknown = Some(format!(
                            "{} group {}: virtual MAC not known",
                            x.what, x.group
                        ));
                    }
                    (GroupState::Unknown(why), _) => {
                        g.unknown = Some(format!("{} group {}: {why}", x.what, x.group));
                    }
                }
            }
            (name.clone(), g)
        })
        .collect()
}
