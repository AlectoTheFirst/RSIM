//! Lowering of the layer 2 part of an NX-OS switch: the switch ports, the
//! MAC table, the flood, the SVI hand-off, HSRP and VRRP, and the endpoints.
//! The IOS-XE lowering gives its switch ports, VLANs and SVIs to the same
//! functions.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use rsim_core::{
    BridgeDomainId, EndpointId, FunctionId, InterfaceId, Mac, MacCond, Match, MatchFields,
    ObjectId, PortCond, PortId, Prefix, PrefixTable, RulePredicate, SourceSpan,
};
use rsim_engine::{AttachmentKind, AttachmentRecord, Endpoint};
use rsim_functions::{
    AclMatch, Flood, HostMac, HostResolution, Layer3HandOff, LinkEnd, MacEntry, MacLookup,
    PortEgress, PortIngress, PortPeer, Rule as FRule, RuleAction, TagOp, TagStack,
};

use super::config::{Config, FhrpKind, Interface, Lines, PortMode, VpcPort};
use super::lower::{L, iface_addr};
use super::names::Names;
use super::profile::{ACCESS_VLAN, DEFAULT_MODE_IS_ACCESS, NATIVE_VLAN, STATE_WORDS, VPC_GUIDE};
use super::state::{self, State};
use crate::collected::{Collected, MacRow, Typed};
use crate::links::{External, PortVlans, Summary, VlanInfo, VpcSummary};
use crate::scenario::Pass;

/// The gateway facts of a layer 3 interface.
#[derive(Clone, Debug, Default)]
pub(crate) struct Gateway {
    pub conflicts: BTreeMap<Mac, Vec<SourceSpan>>,
    /// The collected MAC of the interface.
    pub svi_mac: Option<(Mac, SourceSpan)>,
    /// The virtual MAC and the virtual address of each active group.
    pub active: Vec<(Mac, IpAddr, Vec<SourceSpan>)>,
    /// The virtual MAC of each group in the standby or backup state on a
    /// vPC pair, which forwards in the data plane too.
    pub passive: Vec<(Mac, Vec<SourceSpan>)>,
    /// A virtual MAC of a group of the interface, active or not.
    pub vmac: Option<(Mac, Vec<SourceSpan>)>,
    /// True if the interface has an FHRP group or an anycast gateway. The
    /// gateway of its hosts is then only the virtual MAC.
    pub virtual_gateway: bool,
    /// An unresolved anycast MAC affects virtual address resolution and
    /// frames for an unrecognised MAC, not the SVI's own collected MAC.
    pub(crate) missing_anycast: Option<SourceSpan>,
    /// Why the hand-off of the interface is not known.
    pub unknown: Option<String>,
    /// The collected state of each group with an IPv4 virtual address, by
    /// `HSRP` or `VRRP` and the group number.
    pub sources: BTreeMap<(String, String, u32), Vec<SourceSpan>>,
    pub peers: BTreeMap<(String, String, u32), std::net::Ipv4Addr>,
    pub states: Vec<(&'static str, u32, crate::links::FhrpState)>,
}

pub(super) fn kind(r: &MacRow, name: &str) -> bool {
    r.kind
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case(name))
}

/// Static forwarding survives a learning flush. Restrict the key to
/// the same VLAN and address as the MAC lookup.
pub(crate) fn fixed_destinations(rows: &[MacRow]) -> BTreeSet<(u16, Mac)> {
    rows.iter()
        .filter(|row| row.port.is_some() && kind(row, "static"))
        .filter_map(|row| Some((u16::try_from(row.vlan).ok()?, row.mac.value()?)))
        .collect()
}

/// The VLAN of an SVI name such as `Vlan10`.
pub(crate) fn svi_vlan(name: &str) -> Option<u16> {
    let lower = name.to_ascii_lowercase();
    lower.strip_prefix("vlan")?.parse().ok()
}

/// The bridge domain of a VLAN of a switch.
pub(super) fn bd_of(dev: &str, vlan: u16) -> BridgeDomainId {
    BridgeDomainId::new(format!("{dev}/vlan{vlan}"))
}

/// True for the name of a physical port or a port channel: `Ethernet1/1`
/// and `port-channel10` of NX-OS, and `GigabitEthernet1/0/1`,
/// `TwentyFiveGigE1/0/1` and `Port-channel1` of IOS-XE. A sub-interface
/// name, with a dot, is no switch port.
fn is_switch_port(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    !l.contains('.')
        && (l.starts_with("port-channel") || l.contains("ethernet") || l.contains("gige"))
}

/// The port channel of each member port of the config, with the name of the
/// port channel in the config.
pub(crate) fn config_channel(cfg: &Config) -> BTreeMap<String, String> {
    let mut channel = BTreeMap::new();
    for i in &cfg.interfaces {
        if let Some(n) = i.channel_group {
            let want = format!("port-channel{n}");
            let name = cfg
                .interfaces
                .iter()
                .find(|x| x.name.eq_ignore_ascii_case(&want))
                .map_or(want, |x| x.name.clone());
            channel.insert(i.name.clone(), name);
        }
    }
    channel
}

/// The same configured LACP threshold applies to routed and switched
/// ports, including IOS-XE ports lowered through this representation.
pub(crate) fn channels(
    cfg: &Config,
    members: Option<&crate::bundles::Members>,
    coverage: &crate::bundles::Coverage,
    state: impl Fn(&str) -> crate::bundles::Port,
) -> crate::bundles::Selection {
    let channel = config_channel(cfg);
    let lacp: BTreeSet<_> = cfg
        .interfaces
        .iter()
        .filter(|i| i.lacp)
        .filter_map(|i| channel.get(&i.name))
        .collect();
    crate::bundles::select(&channel, members, coverage, |name| {
        let mut port = state(name);
        if let Some(i) = cfg.interfaces.iter().find(|i| i.name == name) {
            port.shut |= i.admin_up == Some(false);
            port.lacp = i.channel_group.map(|_| i.lacp);
            if lacp.contains(&i.name) {
                port.minimum = i.min_links;
                port.maximum = i.max_links;
            }
        }
        port
    })
}

/// The plan of a switch port.
#[derive(Clone, Debug)]
enum Plan {
    Exact {
        native: Option<u16>,
        qos_in: Option<(String, super::config::Lines)>,
        qos_out: Option<(String, super::config::Lines)>,
        tagged: BTreeSet<u16>,
        trunk: bool,
        /// True for a `dot1q-tunnel` port, whose VLAN is `native`.
        tunnel: bool,
        /// The reason when an untagged frame at the port is `Unknown`.
        untagged_unknown: Option<String>,
        /// The tag on the wire of each translated VLAN of a VLAN mapping.
        mapped: BTreeMap<u16, u16>,
        /// Selective Q-in-Q mappings: customer VLAN -> outer service VLAN.
        selective: BTreeMap<u16, u16>,
        /// True for an access port or a tunnel port with no LLDP or CDP
        /// neighbour.
        edge: bool,
        lines: super::config::Lines,
    },
    /// A port whose frames give `Unknown`, with the reason and its span.
    Unknown(String, SourceSpan),
}

/// True if the vPC domain of the switch is lowered: the config has a domain
/// with no unhandled line, and the vPC section gives the peer status
/// `peer-ok` for the same domain.
pub(super) fn vpc_ok(cfg: &super::config::Config, st: &State) -> bool {
    cfg.vpc_domain.as_ref().is_some_and(|d| {
        d.unhandled.is_empty()
            && st
                .vpc
                .as_ref()
                .is_some_and(|v| v.peer_ok == Some(true) && v.domain.is_none_or(|x| x == d.id))
    })
}

/// The collected state of a group from its row `row`, with the active state
/// word `word` and the words `others` that are not active.
fn collected_state(
    row: Option<&state::GroupState>,
    word: &str,
    others: &[&str],
) -> crate::links::FhrpState {
    use crate::links::FhrpState;
    let Some(r) = row else {
        return FhrpState::Unknown("no collected state".into());
    };
    let state = r.state.as_deref().unwrap_or_default().to_ascii_lowercase();
    if state == word && r.vip.is_some() && r.vmac.is_some() {
        FhrpState::Active
    } else if state == "standby" {
        FhrpState::Standby
    } else if others.contains(&state.as_str()) {
        FhrpState::Other
    } else {
        FhrpState::Unknown(format!("state {state:?}"))
    }
}

/// The state words of a group that are neither active nor unknown.
const HSRP_OTHER: &[&str] = &["standby", "listen", "speak", "init", "initial", "learn"];
const VRRP_OTHER: &[&str] = &["backup", "init", "initialize"];

impl L<'_> {
    /// The gateway facts of each layer 3 interface. A group with a virtual
    /// address of `fhrp` takes the state of its election: the active router
    /// takes the virtual MAC of its row, another router forwards as a group
    /// that is not active, and an election that is not known makes its
    /// interface unknown.
    pub(super) fn gateways(
        &mut self,
        active: &[Interface],
        st: &State,
        col: &Collected,
        names: &Names,
        vpc_ok: bool,
        fhrp: &crate::links::Elections,
    ) -> BTreeMap<String, Gateway> {
        let mut out = BTreeMap::new();
        let macs = super::lower::link_macs(col, names);
        for i in active {
            let mut g = Gateway {
                svi_mac: macs
                    .get(&i.name)
                    .and_then(|r| Some((state::mac(&r.mac.as_ref()?.text())?, r.span.clone()))),
                virtual_gateway: !i.fhrp.is_empty() || i.anycast_gateway,
                ..Gateway::default()
            };
            for f in &i.fhrp {
                let (collected, word, others, what) = match f.kind {
                    FhrpKind::Hsrp => (st.hsrp_collected, STATE_WORDS[1], HSRP_OTHER, "HSRP"),
                    FhrpKind::Vrrp => (st.vrrp_collected, STATE_WORDS[3], VRRP_OTHER, "VRRP"),
                };
                let mut matching = st
                    .groups
                    .iter()
                    .filter(|r| r.kind == f.kind && r.interface == i.name && r.group == f.group);
                let row = matching.next();
                if collected
                    && let Some(first) = row
                    && matching.clone().any(|r| {
                        r.state != first.state || r.vip != first.vip || r.vmac != first.vmac
                    })
                {
                    let why = format!("{what} group {} has conflicting observations", f.group);
                    g.states
                        .push((what, f.group, crate::links::FhrpState::Unknown(why.clone())));
                    self.note(format!("{}: {why}", i.name));
                    let spans: Vec<_> = std::iter::once(first)
                        .chain(matching.clone())
                        .map(|r| r.span.clone())
                        .collect();
                    let macs: BTreeSet<_> = std::iter::once(first)
                        .chain(matching)
                        .filter_map(|r| r.vmac)
                        .collect();
                    if macs.len() == 1
                        && let Some(mac) = macs.first()
                    {
                        g.vmac.get_or_insert((*mac, spans.clone()));
                    }
                    for mac in macs {
                        g.conflicts.insert(mac, spans.clone());
                    }
                    continue;
                }
                let config_vip = f.vip.as_deref().and_then(|v| v.parse::<IpAddr>().ok());
                let row = row.filter(|_| collected);
                if config_vip.is_some_and(|v| v.is_ipv4()) {
                    if let Some(r) = row
                        && let Some(peer) = r.peer
                        && r.vip.as_ref().and_then(|v| v.parse::<IpAddr>().ok()) == config_vip
                        && matching.all(|other| other.peer == r.peer)
                    {
                        g.peers
                            .insert((i.name.clone(), what.to_owned(), f.group), peer);
                    }
                    g.states
                        .push((what, f.group, collected_state(row, word, others)));
                }
                let mut spans: Vec<SourceSpan> = std::iter::once(self.span(f.lines))
                    .chain(row.map(|r| r.span.clone()))
                    .collect();
                g.sources
                    .insert((i.name.clone(), what.to_owned(), f.group), spans.clone());
                let decided = config_vip.and_then(|v| {
                    crate::links::Election::of(
                        fhrp,
                        self.dev,
                        &i.name,
                        what,
                        f.group,
                        [v].into_iter(),
                        &mut spans,
                    )
                });
                if let Some(d) = decided {
                    match (d, row.and_then(|r| r.vmac), config_vip) {
                        (Err(why), _, _) => {
                            g.unknown = Some(format!("{what} group {}: {why}", f.group));
                        }
                        (Ok(true), Some(m), Some(vip)) => {
                            g.vmac.get_or_insert((m, spans.clone()));
                            g.active.push((m, vip, spans));
                        }
                        (Ok(true), _, _) => {
                            g.unknown = Some(format!(
                                "{what} group {}: the active router after the layers, virtual MAC not known",
                                f.group
                            ));
                        }
                        (Ok(false), Some(m), _) => {
                            g.vmac.get_or_insert((m, spans.clone()));
                            if vpc_ok {
                                g.passive.push((m, spans));
                            }
                        }
                        (Ok(false), None, _) => {}
                    }
                    continue;
                }
                let Some(r) = row else {
                    g.unknown = Some(format!("{what} group {}: no collected state", f.group));
                    continue;
                };
                let spans = vec![self.span(f.lines), r.span.clone()];
                if let Some(m) = r.vmac {
                    g.vmac.get_or_insert((m, spans.clone()));
                }
                let state = r.state.as_deref().unwrap_or_default().to_ascii_lowercase();
                let vip = r.vip.as_deref().and_then(|v| v.parse::<IpAddr>().ok());
                match (state.as_str(), vip, r.vmac) {
                    (s, Some(vip), Some(m)) if s == word => g.active.push((m, vip, spans)),
                    (s, _, Some(m)) if vpc_ok && (s == STATE_WORDS[2] || s == STATE_WORDS[4]) => {
                        g.passive.push((m, spans));
                    }
                    (s, _, _) if others.contains(&s) => {}
                    (s, _, _) => {
                        g.unknown = Some(format!(
                            "{what} group {}: state {s:?}, virtual address or virtual MAC not known",
                            f.group
                        ));
                    }
                }
            }
            // An anycast gateway: each leaf has the same address and the MAC
            // of `fabric forwarding anycast-gateway-mac`, and routes locally.
            if i.anycast_gateway {
                let amac = self
                    .cfg
                    .anycast_mac
                    .as_ref()
                    .and_then(|(m, lines)| Some((state::mac(m)?, *lines)));
                match amac {
                    Some((m, lines)) => {
                        let spans = vec![self.span(i.lines), self.span(lines)];
                        for a in i.addresses.iter().filter(|a| !a.secondary) {
                            if let Some((ip, _)) = iface_addr(&a.prefix) {
                                g.active.push((m, ip, spans.clone()));
                            }
                        }
                        g.vmac.get_or_insert((m, spans));
                    }
                    None => {
                        self.note(format!(
                            "{}: an anycast gateway with no anycast gateway MAC",
                            i.name
                        ));
                        g.missing_anycast = Some(self.span(i.lines));
                    }
                }
            }
            if let Some(why) = &g.unknown {
                self.note(format!("{}: {why}", i.name));
            }
            out.insert(i.name.clone(), g);
        }
        out
    }

    /// A function that gives `Unknown` for each packet, in place of a port
    /// function that the lowering cannot make exact.
    pub(crate) fn sink(&self, f: &str, why: String, span: SourceSpan) -> AclMatch {
        AclMatch {
            meta: self.meta(f, vec![span.clone()]),
            acl: ObjectId::new(format!("{}:{f}", self.dev)),
            rules: vec![FRule::unhandled(why, span)],
            default: RuleAction::Deny,
            next: self.id(f),
            skips_local: false,
        }
    }

    /// The tag rules of a switch port of the vendor of the profile.
    fn port_tags(&self, trunk: bool, native: Option<u16>) -> rsim_functions::TagRules {
        if self.profile.name == "iosxe" {
            crate::iosxe::profile::port_tags(trunk, native)
        } else {
            super::profile::port_tags(trunk, native)
        }
    }

    /// True if the vendor of the profile drops an untagged frame on a trunk
    /// whose native VLAN `native` is not in its allowed VLANs.
    fn untagged_dropped(&self, native: u16) -> bool {
        if self.profile.name == "iosxe" {
            crate::iosxe::profile::UNTAGGED_DROP_VLANS.contains(&native)
        } else {
            super::profile::UNTAGGED_DROP_VLANS.contains(&native)
        }
    }

    /// The spans of the `vlan` stanzas of the config.
    fn vlan_spans(&self) -> Vec<SourceSpan> {
        self.cfg.vlan_lines.iter().map(|x| self.span(*x)).collect()
    }

    fn bd(&self, vlan: u16) -> BridgeDomainId {
        bd_of(self.dev, vlan)
    }

    /// The TPID of the tag that a `dot1q-tunnel` port of the vendor of the
    /// profile pushes.
    fn tunnel_tpid(&self) -> u16 {
        if self.profile.name == "iosxe" {
            crate::iosxe::profile::TUNNEL_TPID
        } else {
            super::profile::TUNNEL_TPID
        }
    }

    /// True if a `dot1q-tunnel` port of the vendor of the profile puts an
    /// untagged frame in its access VLAN.
    fn tunnel_takes_untagged(&self) -> bool {
        if self.profile.name == "iosxe" {
            crate::iosxe::profile::TUNNEL_TAKES_UNTAGGED
        } else {
            super::profile::TUNNEL_TAKES_UNTAGGED
        }
    }

    /// Why the VLAN mapping of a port is not lowered, or `None` for a port
    /// with no mapping or with a mapping that the lowering reads: on a
    /// trunk with the mapping on, each translated VLAN carried tagged by
    /// the port and no tunnel VLAN, each VLAN in one mapping only, no
    /// mapped VLAN carried as itself, and no native or reserved VLAN.
    fn mapping_problem(
        &self,
        i: &Interface,
        mode: PortMode,
        native: Option<u16>,
        tagged: &BTreeSet<u16>,
        tunnel_vlans: &BTreeSet<u16>,
    ) -> Option<String> {
        if i.vlan_mapping.is_empty() && i.selective_qinq.is_empty() {
            return None;
        }
        if mode != PortMode::Trunk {
            return Some("VLAN mapping on a port that is not a trunk".into());
        }
        if !i.vlan_mapping_enabled {
            return Some("VLAN mapping not enabled".into());
        }
        let reserved = if self.profile.name == "iosxe" {
            crate::iosxe::profile::VLAN_MAPPING_RESERVED
        } else {
            super::profile::VLAN_MAPPING_RESERVED
        };
        let mut seen = BTreeSet::new();
        for (a, b) in &i.vlan_mapping {
            for v in [a, b] {
                if !seen.insert(*v) {
                    return Some(format!("VLAN {v} in 2 VLAN mappings"));
                }
                if Some(*v) == native {
                    return Some(format!("VLAN mapping of the native VLAN {v}"));
                }
                if reserved.iter().any(|(lo, hi)| (*lo..=*hi).contains(v)) {
                    return Some(format!("VLAN mapping of the reserved VLAN {v}"));
                }
            }
            if !tagged.contains(b) {
                return Some(format!("translated VLAN {b} not carried on the port"));
            }
            if tagged.contains(a) {
                return Some(format!("VLAN {a} both carried and mapped on the port"));
            }
            if tunnel_vlans.contains(b) {
                return Some(format!("VLAN mapping to the tunnel VLAN {b}"));
            }
        }
        let mut selective_cvlans = BTreeSet::new();
        for (ranges, outer) in &i.selective_qinq {
            if seen.contains(outer) {
                return Some(format!("VLAN {outer} in 2 VLAN mappings"));
            }
            if Some(*outer) == native {
                return Some(format!("VLAN mapping of the native VLAN {outer}"));
            }
            if reserved.iter().any(|(lo, hi)| (*lo..=*hi).contains(outer)) {
                return Some(format!("VLAN mapping of the reserved VLAN {outer}"));
            }
            if !tagged.contains(outer) {
                return Some(format!("translated VLAN {outer} not carried on the port"));
            }
            for &(lo, hi) in ranges {
                for c in lo..=hi {
                    if !selective_cvlans.insert(c) || seen.contains(&c) {
                        return Some(format!("VLAN {c} in 2 VLAN mappings"));
                    }
                    if Some(c) == native {
                        return Some(format!("VLAN mapping of the native VLAN {c}"));
                    }
                    if reserved.iter().any(|(rlo, rhi)| (*rlo..=*rhi).contains(&c)) {
                        return Some(format!("VLAN mapping of the reserved VLAN {c}"));
                    }
                    if tagged.contains(&c) {
                        return Some(format!("VLAN {c} both carried and mapped on the port"));
                    }
                }
            }
        }
        None
    }

    /// Lowers the layer 2 part. Gives the ingress function of the SVI port
    /// and the MAC of each SVI that has one, for the routed egress of the
    /// SVI.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn layer2(
        &mut self,
        active: &[Interface],
        gws: &BTreeMap<String, Gateway>,
        st: &State,
        col: &Collected,
        names: &Names,
        ext: &External,
        tunnel: &super::vxlan::Plan,
        sum: &mut Summary,
    ) -> BTreeMap<String, (FunctionId, Mac)> {
        let cfg = self.cfg;
        let vlans: BTreeSet<u16> = cfg.vlans.iter().flat_map(|(a, b)| *a..=*b).collect();
        let unknown_vlans: BTreeSet<u16> = cfg
            .unknown_vlans
            .iter()
            .flat_map(|(a, b)| *a..=*b)
            .collect();
        let l3: BTreeSet<&str> = active.iter().map(|i| i.name.as_str()).collect();

        sum.channel = config_channel(cfg);
        if let Some(m) = &st.bundles {
            for n in sum.apply_members(m) {
                self.note(n);
            }
        }
        let channel = sum.channel.clone();
        for i in &cfg.interfaces {
            if let Some(minimum) = i.min_links
                && cfg
                    .interfaces
                    .iter()
                    .any(|m| m.lacp && channel.get(&m.name) == Some(&i.name))
            {
                sum.min_links.insert(i.name.clone(), minimum);
            }
        }
        let port_of = |name: &str| -> String {
            let n = names.resolve(name);
            channel.get(&n).cloned().unwrap_or(n)
        };
        let neighbour: BTreeSet<String> = st.neighbour_ports.iter().map(|p| port_of(p)).collect();
        let vpc_ok = vpc_ok(cfg, st);
        let peer_links: BTreeSet<String> = cfg
            .interfaces
            .iter()
            .filter(|i| i.vpc == Some(VpcPort::PeerLink))
            .map(|i| i.name.clone())
            .collect();
        let members: BTreeMap<String, u32> = cfg
            .interfaces
            .iter()
            .filter_map(|i| match i.vpc {
                Some(VpcPort::Member(n)) => Some((i.name.clone(), n)),
                _ => None,
            })
            .collect();
        sum.names = names.clone();
        for i in &cfg.interfaces {
            let state = st.interfaces.get(&i.name);
            if i.channel_group.is_some()
                && (i.admin_up == Some(false)
                    || state.is_some_and(|s| s.admin_up == Some(false) || s.oper_up == Some(false)))
            {
                sum.down_ports.insert(i.name.clone());
            }
        }
        sum.neighbours = st.neighbours.clone();
        sum.neighbour_section = st.neighbours_collected;
        sum.neighbour_protocols.clone_from(&st.neighbour_protocols);
        sum.host_name = st.host_name.clone().or_else(|| {
            cfg.hostname
                .as_deref()
                .and_then(super::state::neighbour_name)
        });
        let mac_ports: BTreeSet<String> = col
            .macs
            .iter()
            .filter_map(|r| r.port.as_deref())
            .map(port_of)
            .collect();

        if !st.neighbours_collected {
            self.note("no LLDP or CDP section, each access port an edge port".into());
        }
        for line in &cfg.unreadable_vlans {
            self.note(format!("{line}: VLAN list not read"));
        }

        // The VLANs of the `dot1q-tunnel` ports and selective Q-in-Q outer
        // VLANs. Their frames can have an inner tag on each port that carries
        // them tagged.
        let mut tunnel_vlans: BTreeSet<u16> = cfg
            .interfaces
            .iter()
            .filter(|i| i.mode == Some(PortMode::Tunnel) && is_switch_port(&i.name))
            .map(|i| i.access_vlan.unwrap_or(ACCESS_VLAN))
            .collect();
        for i in &cfg.interfaces {
            if is_switch_port(&i.name) {
                for (_, outer) in &i.selective_qinq {
                    tunnel_vlans.insert(*outer);
                }
            }
        }

        // The plan of each switch port.
        let mut plans: BTreeMap<String, Plan> = BTreeMap::new();
        let mut inactive = BTreeSet::new();
        for i in &cfg.interfaces {
            if !is_switch_port(&i.name)
                || l3.contains(i.name.as_str())
                || i.channel_group.is_some()
                || i.switchport == Some(false)
            {
                continue;
            }
            let collected = st.interfaces.get(&i.name);
            let added = matches!(&ext.pass, Pass::Scenario(sc) if sc.added_device);
            let admin = i
                .admin_up
                .or(collected.and_then(|s| s.enabled()))
                .or_else(|| added.then_some(true));
            let oper = collected.and_then(|s| s.oper_up);
            // A port channel whose member state is not known stays when it is
            // operationally down.
            let down = oper == Some(false)
                && crate::bundles::reason(&self.channels.uncertain, &i.name).is_none();
            if admin == Some(false)
                || down
                || crate::scenario::is_down(&self.channels.down, &i.name)
            {
                inactive.insert(i.name.as_str());
                continue;
            }
            let relevant = mac_ports.contains(&i.name) || neighbour.contains(&i.name);
            // The mode: the config, else the collected `eth_mode`.
            let collected_mode = collected.and_then(|s| s.mode.as_deref());
            let l2 = i
                .switchport
                .or(cfg.default_switchport)
                .or(match collected_mode {
                    Some("access" | "trunk") => Some(true),
                    Some("routed") => Some(false),
                    _ => None,
                });
            let plan = match l2 {
                None if !relevant => continue,
                Some(false) => continue,
                _ if let Some((why, span)) = self.gates.first() => {
                    Plan::Unknown(why.clone(), span.clone())
                }
                _ if let Some((_, span)) = self
                    .iface_gates
                    .iter()
                    .find(|(g, _)| crate::collected::gates_interface(g, &i.name)) =>
                {
                    Plan::Unknown(crate::collected::LINKS_NOT_READ.into(), span.clone())
                }
                None => Plan::Unknown("port mode not known".into(), self.span(i.lines)),
                Some(true)
                    if let Some(why) =
                        crate::bundles::reason(&self.channels.uncertain, &i.name) =>
                {
                    Plan::Unknown(
                        why.clone(),
                        self.channels
                            .spans(&i.name)
                            .first()
                            .cloned()
                            .unwrap_or_else(|| self.span(i.lines)),
                    )
                }
                Some(true) if i.vpc.is_some() && !vpc_ok => {
                    Plan::Unknown("vPC domain not known".into(), self.span(i.lines))
                }
                Some(true) if admin.is_none() => {
                    Plan::Unknown("port admin state not known".into(), self.span(i.lines))
                }
                Some(true)
                    if let Some(g) = i
                        .gates
                        .iter()
                        .find(|g| g.scope == crate::gate::Scope::Device) =>
                {
                    Plan::Unknown(g.reason(), self.span(g.lines))
                }
                Some(true) if !i.unhandled.is_empty() => Plan::Unknown(
                    format!("options not lowered: {}", i.unhandled.join(", ")),
                    self.span(i.lines),
                ),
                Some(true)
                    if i.acl_in.is_some()
                        || i.acl_out.is_some()
                        || i.acl6_in.is_some()
                        || i.acl6_out.is_some()
                        || !i.epbr.is_empty()
                        || i.nat.is_some()
                        || i.vrf.is_some() =>
                {
                    Plan::Unknown(
                        "layer 3 option on a switch port not lowered".into(),
                        self.span(i.lines),
                    )
                }
                Some(true) => {
                    let from_state = match collected_mode {
                        Some("access") => Some(PortMode::Access),
                        Some("trunk") => Some(PortMode::Trunk),
                        _ => None,
                    };
                    let mode = i.mode.or(from_state).unwrap_or(if DEFAULT_MODE_IS_ACCESS {
                        PortMode::Access
                    } else {
                        PortMode::Trunk
                    });
                    let mut untagged_unknown = None;
                    let (native, tagged) = match mode {
                        PortMode::Access | PortMode::Tunnel => {
                            (Some(i.access_vlan.unwrap_or(ACCESS_VLAN)), BTreeSet::new())
                        }
                        PortMode::Trunk => {
                            let native = i.native_vlan.unwrap_or(NATIVE_VLAN);
                            let allowed: BTreeSet<u16> = match &i.allowed {
                                Some(r) => r.iter().flat_map(|(a, b)| *a..=*b).collect(),
                                None => vlans.clone(),
                            };
                            // An explicit list keeps its VLANs with no `vlan`
                            // line; the flood of such a VLAN gives `Unknown`.
                            // `all` means the VLANs of the config.
                            let explicit = i.allowed.as_deref().is_some_and(|r| r != [(1, 4094)]);
                            if !allowed.contains(&native) && !self.untagged_dropped(native) {
                                let why =
                                    format!("native VLAN {native} not allowed, untagged frame");
                                untagged_unknown = Some(why);
                            }
                            let native = allowed.contains(&native).then_some(native);
                            let tagged = allowed
                                .iter()
                                .copied()
                                .filter(|v| (explicit || vlans.contains(v)) && Some(*v) != native)
                                .collect();
                            (native, tagged)
                        }
                    };
                    let used: Vec<u16> = native.into_iter().chain(tagged.iter().copied()).collect();
                    let native_tagged = cfg
                        .native_tagging
                        .as_ref()
                        .filter(|_| mode == PortMode::Trunk && native.is_some());
                    let vlan_gate = cfg.gates.iter().find(|g| {
                        g.scope == crate::gate::Scope::Vlan
                            && used
                                .iter()
                                .any(|v| g.vlans.iter().any(|(a, b)| (*a..=*b).contains(v)))
                    });
                    let mapping = self.mapping_problem(i, mode, native, &tagged, &tunnel_vlans);
                    match (
                        native.filter(|v| !vlans.contains(v)),
                        used.first()
                            .filter(|_| used.iter().all(|v| unknown_vlans.contains(v))),
                        native_tagged,
                    ) {
                        (Some(v), _, _) => {
                            Plan::Unknown(format!("VLAN {v} not in the config"), self.span(i.lines))
                        }
                        (None, Some(v), _) => match st.vlan_issues.get(v) {
                            Some((why, row)) => Plan::Unknown(
                                why.clone(),
                                row.clone().unwrap_or_else(|| self.span(i.lines)),
                            ),
                            None => Plan::Unknown(
                                format!("VLAN {v} with a line not lowered"),
                                self.span(i.lines),
                            ),
                        },
                        (None, None, _) if let Some(g) = vlan_gate => {
                            Plan::Unknown(g.reason(), self.span(g.lines))
                        }
                        (None, None, Some(line)) => {
                            Plan::Unknown(format!("{line} not lowered"), self.span(i.lines))
                        }
                        (None, None, None) if let Some(why) = mapping => {
                            Plan::Unknown(why, self.span(i.lines))
                        }
                        (None, None, None)
                            if let Some(why) = st.vlan_ports.as_ref().and_then(|vp| match vp {
                                Ok(vp) => vlan_state_differs(
                                    vp,
                                    &i.name,
                                    mode == PortMode::Trunk,
                                    &used,
                                    &vlans,
                                ),
                                Err(why) => Some(why.clone()),
                            }) =>
                        {
                            Plan::Unknown(why, self.span(i.lines))
                        }
                        (None, None, None) => Plan::Exact {
                            native,
                            qos_in: i.qos_in.clone(),
                            qos_out: i.qos_out.clone(),
                            tagged,
                            trunk: mode == PortMode::Trunk,
                            tunnel: mode == PortMode::Tunnel,
                            untagged_unknown,
                            mapped: i.vlan_mapping.iter().map(|(a, b)| (*b, *a)).collect(),
                            selective: i
                                .selective_qinq
                                .iter()
                                .flat_map(|(ranges, outer)| {
                                    ranges.iter().flat_map(move |(lo, hi)| {
                                        (*lo..=*hi).map(move |c| (c, *outer))
                                    })
                                })
                                .collect(),
                            edge: mode != PortMode::Trunk && !neighbour.contains(&i.name),
                            lines: i.lines,
                        },
                    }
                }
            };
            if let Plan::Unknown(why, _)
            | Plan::Exact {
                untagged_unknown: Some(why),
                ..
            } = &plan
            {
                self.note(format!("{}: {why}", i.name));
            }
            plans.insert(i.name.clone(), plan);
        }

        // The MAC of the SVI of the vPC peer, which `peer-gateway` hands to
        // layer 3 too.
        let peer_gateway = |name: &str| -> Option<Mac> {
            cfg.vpc_domain
                .as_ref()
                .filter(|d| d.peer_gateway && vpc_ok)?;
            ext.vpc_peer.as_ref()?.svi_macs.get(name).copied()
        };

        // The SVIs and their MACs.
        let mut svis: BTreeMap<String, (u16, Mac, SourceSpan)> = BTreeMap::new();
        let mut no_mac: Vec<(String, u16, SourceSpan)> = Vec::new();
        for i in active {
            let Some(v) = svi_vlan(&i.name) else {
                continue;
            };
            if !vlans.contains(&v) {
                self.note(format!("{}: VLAN {v} not in the config", i.name));
                continue;
            }
            match gws.get(&i.name).and_then(|g| g.svi_mac.clone()) {
                Some((m, span)) => {
                    svis.insert(i.name.clone(), (v, m, span));
                }
                None => {
                    self.note(format!(
                        "{}: no collected MAC, SVI not joined to the VLAN",
                        i.name
                    ));
                    no_mac.push((i.name.clone(), v, self.span(i.lines)));
                }
            }
        }
        // The MACs of the switch itself in each VLAN: the MAC of each SVI and
        // each active virtual MAC. The lowering adds them, so their MAC table
        // rows are not used.
        let mut own: BTreeSet<(u16, Mac)> = BTreeSet::new();
        // The MACs that another switch owns too: the standby virtual MACs and
        // the SVI MACs of the peer.
        let mut foreign: BTreeSet<(u16, Mac)> = BTreeSet::new();
        for (name, (v, m, _)) in &svis {
            own.insert((*v, *m));
            if let Some(g) = gws.get(name) {
                own.extend(g.conflicts.keys().map(|m| (*v, *m)));
                own.extend(g.active.iter().map(|a| (*v, a.0)));
                foreign.extend(g.passive.iter().map(|a| (*v, a.0)));
            }
            if let Some(pm) = peer_gateway(name) {
                foreign.insert((*v, pm));
            }
        }
        own.extend(foreign.iter().copied());
        // Peer links have their own lookup and flood. SVIs with a foreign
        // gateway MAC have their own lookup but share the normal flood.
        // A gated port stops at its sink and cannot feed either lookup.
        let has_mac = (!svis.is_empty() && foreign.is_empty())
            || plans
                .iter()
                .any(|(name, p)| matches!(p, Plan::Exact { .. }) && !peer_links.contains(name));
        let has_flood = has_mac || !foreign.is_empty();
        let miss = if st.no_mac_table && has_flood {
            self.mac_miss("flood")
        } else {
            self.id("flood")
        };

        // The summary: the ports, the next hops, the ARP rows of the SVIs and
        // the facts of each VLAN with an SVI. The link join reads the tag of a
        // frame on a link as its VLAN, so a tunnel port and a port with a VLAN
        // mapping keep separate facts for the gateway traversal.
        sum.unstacked.extend(cfg.segments.keys().copied());
        for (name, plan) in &plans {
            let v = match plan {
                Plan::Exact {
                    native,
                    tagged,
                    edge,
                    tunnel,
                    mapped,
                    selective,
                    ..
                } => {
                    if *tunnel {
                        sum.tunnel_ports
                            .insert(name.clone(), self.tunnel_takes_untagged());
                    }
                    if !selective.is_empty() {
                        sum.selective_ports.insert(name.clone(), selective.clone());
                    }
                    let local = PortVlans {
                        native: *native,
                        tagged: tagged.clone(),
                        edge: *edge,
                    };
                    if !*tunnel && selective.is_empty() && mapped.is_empty() {
                        Some(local)
                    } else {
                        sum.translated_ports.insert(
                            name.clone(),
                            crate::links::TranslatedPort {
                                local,
                                wire: mapped.clone(),
                                ingress: mapped.iter().map(|(v, t)| (*t, *v)).collect(),
                            },
                        );
                        None
                    }
                }
                _ => None,
            };
            sum.ports.insert(name.clone(), v);
        }
        sum.next_hops = col
            .routes
            .iter()
            .filter_map(|r| r.next_hop.as_ref().map(Typed::text))
            .filter_map(|g| g.split('%').next()?.parse().ok())
            .collect();
        sum.next_hops.extend(
            cfg.static_routes
                .iter()
                .filter_map(|r| r.next_hop.as_deref()?.parse::<IpAddr>().ok()),
        );
        // A neighbour address in a VRF with an unread route row is a next
        // hop.
        sum.next_hops.extend(col.gated_neighbours(|name| {
            let iface = names.resolve(name);
            active.iter().find(|i| i.name == iface).map(|i| {
                i.vrf
                    .clone()
                    .unwrap_or_else(|| super::lower::DEFAULT_VRF.to_string())
            })
        }));
        for n in col.read_neighbours() {
            let iface = names.resolve(&n.interface);
            if let (Some(v), Some(ip), Some(m)) = (
                svi_vlan(&iface).filter(|_| svis.contains_key(&iface)),
                n.ip.value(),
                n.mac.as_ref().and_then(|m| state::mac(&m.text())),
            ) {
                sum.arp.push((Some(v), ip, m, n.span.clone()));
            }
        }
        for i in active {
            let Some((v, m, span)) = svis.get(&i.name) else {
                continue;
            };
            let mut info = VlanInfo::default();
            let missing_anycast = gws
                .get(&i.name)
                .is_some_and(|g| g.missing_anycast.is_some());
            let v4 = i.addresses.iter().filter_map(|a| {
                let (ip, len) = iface_addr(&a.prefix)?;
                Some((ip, len, a.secondary || !missing_anycast))
            });
            let v6 = super::lower::ipv6_addresses(i).map(|(ip, len, _)| (ip, len, true));
            for (ip, len, known) in v4.chain(v6) {
                // Keep the connected network even when a fresh lookup of
                // the anycast address has no provable MAC.
                if known {
                    info.hosts.insert(
                        Prefix::host(ip),
                        HostMac {
                            mac: *m,
                            spans: vec![span.clone()],
                        },
                    );
                }
                if len < if ip.is_ipv4() { 32 } else { 128 } {
                    info.local.push(Prefix::new(ip, len));
                }
            }
            if let Some(g) = gws.get(&i.name) {
                for (vm, vip, spans) in &g.active {
                    info.hosts.insert(
                        Prefix::host(*vip),
                        HostMac {
                            mac: *vm,
                            spans: spans.clone(),
                        },
                    );
                }
                info.gateway = g
                    .vmac
                    .clone()
                    .or_else(|| {
                        g.svi_mac
                            .clone()
                            .filter(|_| !g.virtual_gateway)
                            .map(|(m, s)| (m, vec![s]))
                    })
                    .map(|(mac, spans)| HostMac { mac, spans });
            }
            sum.vlans.insert(*v, info);
        }
        for r in col.read_speeds() {
            let port = names.resolve(&r.interface);
            sum.facts.insert(
                port,
                LinkEnd {
                    endpoint: None,
                    speed_mbps: r.mbps,
                    full_duplex: r.duplex.as_deref().map(|d| d == "full"),
                    media: None,
                    spans: vec![r.span.clone()],
                },
            );
        }

        // A VLAN with a VNI is not stacked: the VXLAN encapsulation keeps
        // each tag of a frame. All other VLANs allow double-tagged frames
        // on trunk/tunnel ports so transit Q-in-Q switches forward cleanly.
        let stacked_bds: BTreeSet<BridgeDomainId> = vlans
            .iter()
            .chain(tunnel_vlans.iter())
            .filter(|v| !cfg.segments.contains_key(v))
            .map(|v| self.bd(*v))
            .collect();
        let mut tables: BTreeMap<BridgeDomainId, BTreeMap<Mac, MacEntry>> = BTreeMap::new();
        let mut flood: BTreeMap<BridgeDomainId, Vec<(PortId, FunctionId)>> = BTreeMap::new();
        let mut egress: BTreeMap<PortId, FunctionId> = BTreeMap::new();
        let mut peer_vlans = BTreeMap::new();
        let mut member_vlans = BTreeMap::new();
        let mac_id = self.id("mac");

        // The switch ports.
        let mut direct = BTreeMap::new();
        for (name, plan) in &plans {
            let pid = PortId::new(name);
            let in_f = format!("port/{name}/in");
            let out_f = format!("port/{name}/out");
            match plan {
                Plan::Unknown(why, span) => {
                    let f = self.sink(&in_f, format!("{name}: {why}"), span.clone());
                    self.add(f);
                    let f = self.sink(&out_f, format!("{name}: {why}"), span.clone());
                    self.add(f);
                    let out_id = self.id(&out_f);
                    egress.insert(pid.clone(), out_id.clone());
                    for v in &vlans {
                        flood
                            .entry(self.bd(*v))
                            .or_default()
                            .push((pid.clone(), out_id.clone()));
                    }
                }
                Plan::Exact {
                    native,
                    qos_in,
                    qos_out,
                    tagged,
                    trunk,
                    tunnel,
                    untagged_unknown,
                    mapped,
                    selective,
                    edge,
                    lines,
                } => {
                    let span = self.span(*lines);
                    let qin_f = format!("port/{name}/qos-in");
                    // The tag of each VLAN on the wire, and the VLANs whose
                    // frames can have an inner tag.
                    let wire = |v: u16| mapped.get(&v).copied().unwrap_or(v);
                    let selective_outers: BTreeSet<u16> = selective.values().copied().collect();
                    let stacked: BTreeSet<u16> = if *tunnel {
                        native.iter().copied().collect()
                    } else {
                        tagged
                            .iter()
                            .copied()
                            .filter(|v| {
                                !cfg.segments.contains_key(v) && !selective_outers.contains(v)
                            })
                            .map(wire)
                            .collect()
                    };
                    let egress_stacked: BTreeSet<BridgeDomainId> = if *tunnel {
                        native.iter().map(|v| self.bd(*v)).collect()
                    } else {
                        tagged
                            .iter()
                            .copied()
                            .filter(|v| !cfg.segments.contains_key(v))
                            .map(|v| self.bd(v))
                            .collect()
                    };
                    let mut tags = self.port_tags(*trunk, *native);
                    let (ingress_f, ingress_native, ingress_tagged) = match native {
                        Some(v) if *tunnel => {
                            let tag = rsim_core::VlanTag {
                                vlan: *v,
                                tpid: self.tunnel_tpid(),
                            };
                            let tun_f = format!("port/{name}/tunnel");
                            let push_f = if self.tunnel_takes_untagged() {
                                in_f.clone()
                            } else {
                                let push_f = format!("port/{name}/push");
                                let tagged_rule = FRule::new(
                                    "tagged frame",
                                    RulePredicate::exact(MatchFields {
                                        vlan: PortCond::In(vec![(1, 4094)]),
                                        ..MatchFields::any()
                                    }),
                                    RuleAction::Permit,
                                );
                                let untagged_rule = FRule::unhandled(
                                    format!("untagged frame on the dot1q-tunnel port {name}"),
                                    span.clone(),
                                );
                                self.add(AclMatch {
                                    meta: self.meta(&in_f, vec![span.clone()]),
                                    acl: ObjectId::new(format!("{}:{in_f}", self.dev)),
                                    rules: vec![tagged_rule, untagged_rule],
                                    default: RuleAction::Deny,
                                    next: self.id(&push_f),
                                    skips_local: false,
                                });
                                push_f
                            };
                            self.add(TagStack {
                                meta: self.meta(&push_f, vec![span.clone()]),
                                port: pid.clone(),
                                op: TagOp::Push(tag),
                                next: self.id(&tun_f),
                            });
                            tags = self.port_tags(false, None);
                            tags.tpids = BTreeSet::from([tag.tpid]);
                            (tun_f, None, BTreeMap::from([(*v, self.bd(*v))]))
                        }
                        _ => {
                            let ingress_f = match untagged_unknown {
                                Some(why) => {
                                    let tags_f = format!("port/{name}/tags");
                                    let tagged_rule = FRule::new(
                                        "tagged frame",
                                        RulePredicate::exact(MatchFields {
                                            vlan: PortCond::In(vec![(0, 4095)]),
                                            ..MatchFields::any()
                                        }),
                                        RuleAction::Permit,
                                    );
                                    let untagged_rule =
                                        FRule::unhandled(format!("{name}: {why}"), span.clone());
                                    self.add(AclMatch {
                                        meta: self.meta(&in_f, vec![span.clone()]),
                                        acl: ObjectId::new(format!("{}:{in_f}", self.dev)),
                                        rules: vec![tagged_rule, untagged_rule],
                                        default: RuleAction::Deny,
                                        next: self.id(&tags_f),
                                        skips_local: false,
                                    });
                                    tags_f
                                }
                                None => in_f.clone(),
                            };
                            (
                                ingress_f,
                                native.map(|v| self.bd(v)),
                                tagged
                                    .iter()
                                    .filter(|v| !selective_outers.contains(v))
                                    .map(|v| (wire(*v), self.bd(*v)))
                                    .collect(),
                            )
                        }
                    };
                    tags.stacked = stacked.clone();
                    tags.selective_push = selective
                        .iter()
                        .map(|(&c, &s)| {
                            (
                                c,
                                (
                                    rsim_core::VlanTag {
                                        vlan: s,
                                        tpid: self.tunnel_tpid(),
                                    },
                                    self.bd(s),
                                ),
                            )
                        })
                        .collect();
                    tags.unknown = mapped
                        .keys()
                        .chain(selective_outers.iter())
                        .map(|b| {
                            (
                                *b,
                                format!("frame with the translated VLAN {b} of a VLAN mapping"),
                            )
                        })
                        .collect();
                    let open = *edge && !ext.peers.contains_key(name);
                    // The join records a far MAC only for a routed peer.
                    // That peer cannot relay BPDUs or offer another root
                    // path. Keep the port's own observed state even when a
                    // different link in this VLAN is lost.
                    let routed_peer = ext.far_macs.contains_key(name);
                    let mut blocked = BTreeMap::new();
                    use rsim_functions::layer2::BridgePortDecision;
                    let mut decisions = BTreeMap::new();
                    let mut copies = Vec::new();
                    let mut stale_down = Vec::new();
                    let mut stale_topo = Vec::new();
                    for &v in native.iter().chain(tagged.iter()) {
                        let key = (name.clone(), v);
                        // A partially lowered VLAN on a trunk cannot affect
                        // frames in other bridge domains. Gate both directions
                        // and flood copies after classifying the wire tag.
                        if unknown_vlans.contains(&v) {
                            let mut spans = vec![span.clone()];
                            let reason = match st.vlan_issues.get(&v) {
                                Some((why, row)) => {
                                    spans.extend(row.iter().cloned());
                                    format!("{name}: {why}")
                                }
                                None => format!("{name}: VLAN {v} with a line not lowered"),
                            };
                            self.note(reason.clone());
                            decisions.insert(
                                self.bd(v),
                                BridgePortDecision {
                                    forwarding: None,
                                    reason,
                                    spans,
                                },
                            );
                            copies.push((v, true));
                            continue;
                        }
                        // A disabled tree leaves this VLAN without a
                        // validated forwarding graph. Keep other VLANs
                        // on the same trunk independent.
                        if let Some((_, _, line)) = cfg
                            .disabled_trees
                            .iter()
                            .find(|&&(a, b, _)| a <= v && v <= b)
                        {
                            decisions.insert(
                                self.bd(v),
                                BridgePortDecision {
                                    forwarding: None,
                                    reason: format!("{name}: spanning tree disabled for VLAN {v}"),
                                    spans: vec![self.span(*line)],
                                },
                            );
                            copies.push((v, true));
                            continue;
                        }
                        if let Some(rows) = st.stp_conflicts.get(&key) {
                            let why =
                                format!("{name}: conflicting spanning tree states in VLAN {v}");
                            decisions.insert(
                                self.bd(v),
                                BridgePortDecision {
                                    forwarding: None,
                                    reason: why,
                                    spans: rows.to_vec(),
                                },
                            );
                            copies.push((v, true));
                            continue;
                        }
                        let state = st.stp.as_ref().and_then(|m| m.get(&key));
                        if !open
                            && !routed_peer
                            && let Pass::Scenario(sc) = &ext.pass
                            && sc.stp.has(v)
                        {
                            let tree = sc.stp.tree(v);
                            if let Some(Ok(tree)) = tree
                                && let Some(decision) = tree.decision(self.dev, name, v)
                            {
                                // The same decision gates ingress and each
                                // flood copy whose path may still be open.
                                if decision.forwarding != Some(false) {
                                    copies.push((v, true));
                                }
                                decisions.insert(self.bd(v), decision);
                                continue;
                            }
                            let (stale, reason) = if sc.stp.has_topology(v) {
                                (&mut stale_topo, crate::scenario::STP_AFTER_TOPOLOGY_CHANGE)
                            } else {
                                (&mut stale_down, crate::scenario::STP_AFTER_LINK_DOWN)
                            };
                            let row = state.map_or(&span, |(_, row)| row);
                            let mut spans: Vec<_> = std::iter::once(row.clone())
                                .chain(sc.stp.causes(v).map(|i| sc.spans[i].clone()))
                                .collect();
                            let mut why = format!("{name}: {reason} in VLAN {v}");
                            if let Some(Err(issue)) = tree {
                                why.push_str(&format!(" ({})", issue.description()));
                                spans.extend_from_slice(&issue.spans);
                            }
                            decisions.insert(
                                self.bd(v),
                                BridgePortDecision {
                                    forwarding: None,
                                    reason: why,
                                    spans,
                                },
                            );
                            // A row with an unread state already has a
                            // VLAN-specific cause. An MST instance has no
                            // per-VLAN row, so keep the calculation's cause.
                            if matches!(state, Some((Some(_), _)))
                                || matches!(tree, Some(Err(issue)) if issue.is_mst_instance())
                            {
                                stale.push((v, row.clone()));
                            } else {
                                copies.push((v, false));
                            }
                            continue;
                        }
                        if let Some(mst) = &cfg.mst {
                            let instance = mst.instance(v);
                            let mut spans = vec![span.clone()];
                            if let Some((_, row)) = state {
                                spans.push(row.clone());
                            }
                            if let Some((_, lines)) = instance {
                                spans.push(self.span(lines));
                            }
                            let forwarding = state.and_then(|(f, _)| *f);
                            let reason = match (forwarding, instance) {
                                (Some(fwd), Some((id, _))) => format!(
                                    "{name}: MST{id} {} in VLAN {v}",
                                    if fwd { "forwarding" } else { "blocked" }
                                ),
                                _ => format!(
                                    "{name}: MST port state or mapping not known in VLAN {v}"
                                ),
                            };
                            decisions.insert(
                                self.bd(v),
                                BridgePortDecision {
                                    forwarding,
                                    reason,
                                    spans,
                                },
                            );
                            if forwarding != Some(false) {
                                copies.push((v, true));
                            }
                            continue;
                        }
                        match state {
                            Some((Some(false), row)) => {
                                blocked.insert(self.bd(v), row.clone());
                            }
                            Some((Some(true), _)) => copies.push((v, true)),
                            None if open => copies.push((v, true)),
                            _ => {
                                // With no section, require forwarding evidence on
                                // bridge links. A routed peer cannot relay a frame.
                                // A learned destination cannot bypass an
                                // incomplete vPC role observation. Gate the
                                // same port and VLAN on ingress and egress.
                                let partial = st.stp.is_some() || st.stp_unread.is_some();
                                if self.profile.name == "iosxe"
                                    && (partial || ext.bridge_links.contains(name))
                                    || partial
                                        && (members.contains_key(name) || peer_links.contains(name))
                                {
                                    let reason = match &st.stp_unread {
                                        Some(why) => format!(
                                            "{name}: spanning tree state not read in VLAN {v}: {why}"
                                        ),
                                        None => format!(
                                            "{name}: spanning tree state not known in VLAN {v}"
                                        ),
                                    };
                                    decisions.insert(
                                        self.bd(v),
                                        BridgePortDecision {
                                            forwarding: None,
                                            reason,
                                            spans: vec![
                                                state.map_or(&span, |(_, row)| row).clone(),
                                            ],
                                        },
                                    );
                                }
                                copies.push((v, false));
                            }
                        }
                    }
                    // A CFS move requires the particular VLAN to forward
                    // across the peer link and out the matching member.
                    // A known port-channel status alone cannot prove this.
                    if peer_links.contains(name) || members.contains_key(name) {
                        for &(v, known) in &copies {
                            if !known {
                                continue;
                            }
                            let mut proof = vec![span.clone()];
                            if let Some(decision) = decisions.get(&self.bd(v)) {
                                if decision.forwarding != Some(true) {
                                    continue;
                                }
                                proof.extend_from_slice(&decision.spans);
                            } else if let Some((_, row)) = st
                                .stp
                                .as_ref()
                                .and_then(|ports| ports.get(&(name.clone(), v)))
                            {
                                proof.push(row.clone());
                            }
                            if let Some(&id) = members.get(name) {
                                member_vlans.insert((id, v), proof);
                            } else if peer_links.len() == 1 {
                                peer_vlans.insert(v, proof);
                            }
                        }
                    }
                    let gate = |l: &mut L<'_>, direction: &str, next: FunctionId| {
                        if blocked.is_empty() && decisions.is_empty() {
                            return next;
                        }
                        let f = format!("port/{name}/stp-{direction}");
                        l.add(rsim_functions::layer2::BridgePortState {
                            meta: l.meta(&f, vec![span.clone()]),
                            port: pid.clone(),
                            blocked: blocked.clone(),
                            decisions: decisions.clone(),
                            next,
                        });
                        l.id(&f)
                    };
                    let next = if qos_in.is_some() {
                        self.id(&qin_f)
                    } else if peer_links.contains(name) {
                        self.id("mac-peer")
                    } else {
                        mac_id.clone()
                    };
                    let mut unchanged = BTreeSet::new();
                    if !decisions.is_empty()
                        && !native.iter().chain(tagged).any(|&v| {
                            matches!(
                                st.stp.as_ref().and_then(|m| m.get(&(name.clone(), v))),
                                Some((Some(false), _))
                            )
                        })
                    {
                        for &v in native.iter().chain(tagged) {
                            let bd = self.bd(v);
                            if !decisions.contains_key(&bd) {
                                unchanged.insert(bd.clone());
                                tags.direct.insert(bd, next.clone());
                            }
                        }
                    }
                    let next = gate(self, "in", next);
                    let meta = self.meta(&ingress_f, vec![span.clone()]);
                    self.add(PortIngress {
                        tags,
                        meta,
                        port: pid.clone(),
                        native: ingress_native,
                        tagged: ingress_tagged,
                        next,
                    });
                    if let Some((policy, l)) = qos_in {
                        let next = if peer_links.contains(name) {
                            "mac-peer"
                        } else {
                            "mac"
                        };
                        let f = self.qos(&qin_f, policy, *l, next);
                        self.add(f);
                    }
                    let port_hosts: BTreeMap<Mac, EndpointId> = ext
                        .endpoints
                        .iter()
                        .filter(|e| e.port == *name)
                        .map(|e| (e.mac, EndpointId::new(&e.id)))
                        .collect();
                    let peer = ext.peers.get(name);
                    let meta = self.meta(&out_f, vec![span.clone()]);
                    self.add(PortEgress {
                        transparent: false,
                        stacked: egress_stacked,
                        mtu: None,
                        meta,
                        port: pid.clone(),
                        native: native.map(|v| self.bd(v)),
                        tagged: tagged
                            .iter()
                            .filter(|v| !selective_outers.contains(v))
                            .map(|v| (self.bd(*v), rsim_core::VlanTag::dot1q(wire(*v))))
                            .collect(),
                        peers: peer
                            .into_iter()
                            .flatten()
                            .map(|p| {
                                PortPeer::joined(
                                    p.target.clone(),
                                    sum.facts.get(name).cloned().unwrap_or_default(),
                                    p.remote.clone(),
                                    &p.provenance,
                                )
                            })
                            .collect(),
                        hosts: port_hosts,
                    });
                    let out_id = match qos_out {
                        Some((policy, l)) => {
                            let f = format!("port/{name}/qos-out");
                            let q = self.qos(&f, policy, *l, &out_f);
                            self.add(q);
                            self.id(&f)
                        }
                        None => self.id(&out_f),
                    };
                    let gated_out = gate(self, "out", out_id.clone());
                    if !unchanged.is_empty() {
                        direct.insert(gated_out.clone(), (unchanged, out_id.clone()));
                    }
                    egress.insert(pid.clone(), gated_out.clone());
                    let unsure: Vec<String> = copies
                        .iter()
                        .filter(|c| !c.1)
                        .map(|c| c.0.to_string())
                        .collect();
                    let stp_id = self.id(&format!("port/{name}/stp"));
                    if !unsure.is_empty() {
                        let why = match (&st.stp, &st.stp_unread) {
                            (Some(_), _) => format!(
                                "{name}: spanning tree state not known in VLAN {}",
                                unsure.join(", ")
                            ),
                            (None, Some(e)) => {
                                format!("{name}: spanning tree state not read: {e}")
                            }
                            (None, None) => format!("{name}: spanning tree state not collected"),
                        };
                        let s = self.sink(&format!("port/{name}/stp"), why, span);
                        self.add(s);
                    }
                    for (v, known) in copies {
                        let f = if known && decisions.contains_key(&self.bd(v)) {
                            gated_out.clone()
                        } else if known {
                            out_id.clone()
                        } else {
                            stp_id.clone()
                        };
                        flood.entry(self.bd(v)).or_default().push((pid.clone(), f));
                    }
                    for (stale, suffix, reason) in [
                        (
                            &stale_down,
                            "stp-link-down",
                            crate::scenario::STP_AFTER_LINK_DOWN,
                        ),
                        (
                            &stale_topo,
                            "stp-topology-change",
                            crate::scenario::STP_AFTER_TOPOLOGY_CHANGE,
                        ),
                    ] {
                        if let (Some((_, row)), Pass::Scenario(sc)) = (stale.first(), &ext.pass) {
                            let list: Vec<String> = stale.iter().map(|c| c.0.to_string()).collect();
                            let f = format!("port/{name}/{suffix}");
                            let mut why = format!("{name}: {reason} in VLAN {}", list.join(", "));
                            let mut issues = BTreeMap::<_, Vec<_>>::new();
                            for (v, _) in stale {
                                if let Some(Err(issue)) = sc.stp.tree(*v) {
                                    issues
                                        .entry(issue.description())
                                        .or_default()
                                        .push(v.to_string());
                                }
                            }
                            for (detail, vlans) in issues {
                                why.push_str(&format!(", VLAN {} ({detail})", vlans.join(", ")));
                            }
                            let mut s = self.sink(&f, why, row.clone());
                            s.meta = self.meta(
                                &f,
                                stale
                                    .iter()
                                    .flat_map(|(v, _)| {
                                        decisions[&self.bd(*v)].spans.iter().cloned()
                                    })
                                    .collect::<BTreeSet<_>>()
                                    .into_iter()
                                    .collect(),
                            );
                            self.add(s);
                            let id = self.id(&f);
                            for (v, _) in stale {
                                flood
                                    .entry(self.bd(*v))
                                    .or_default()
                                    .push((pid.clone(), id.clone()));
                            }
                        }
                    }
                }
            }
        }

        // A VLAN that a trunk allows and that has no `vlan` line: its flood
        // gives `Unknown`.
        let unlisted: BTreeSet<u16> = plans
            .values()
            .filter_map(|p| match p {
                Plan::Exact { tagged, .. } => Some(tagged.iter().copied()),
                Plan::Unknown(..) => None,
            })
            .flatten()
            .filter(|v| !vlans.contains(v))
            .collect();
        for v in unlisted {
            let f = format!("vlan{v}/unknown");
            let span = self.first_line();
            let sink = self.sink(&f, format!("VLAN {v} has no vlan line"), span);
            self.add(sink);
            flood
                .entry(self.bd(v))
                .or_default()
                .push((PortId::new(format!("vlan{v}")), self.id(&f)));
            self.note(format!("VLAN {v}: allowed on a trunk, no vlan line"));
        }

        // The ports of the VXLAN tunnel end.
        let dev = self.dev;
        let bdf = move |v: u16| bd_of(dev, v);
        let (nve, remote) = match tunnel {
            super::vxlan::Plan::Exact(t) => {
                let macs = ext
                    .bgp
                    .get(crate::bgp_peers::DEFAULT_VRF)
                    .map(|b| b.macs.as_slice())
                    .unwrap_or_default();
                (t.nve.clone(), super::evpn::remote(self, cfg, t, macs))
            }
            _ => (String::new(), Vec::new()),
        };
        let added = matches!(&ext.pass, Pass::Scenario(sc) if sc.added_device);
        sum.tunnel = super::vxlan::summary(cfg, st, active, col, tunnel, added);
        // A flood copy toward an SVI with no collected MAC gives `Unknown`.
        for (name, v, span) in no_mac {
            let f = format!("svi/{name}/no-mac");
            let sink = self.sink(&f, format!("{name}: no collected MAC of the SVI"), span);
            self.add(sink);
            flood
                .entry(self.bd(v))
                .or_default()
                .push((PortId::new(format!("svi-no-mac/{name}")), self.id(&f)));
        }
        // With no local bridge input, an encapsulator would be an entry
        // point with no bridge domain. Keep the receiving side independent.
        if has_flood {
            let remote_peers: BTreeSet<IpAddr> = remote
                .iter()
                .filter_map(|r| r.tunnel_end.as_ref().ok().copied())
                .collect();
            let vx = self.vxlan_layer2(tunnel, col, &bdf, &remote_peers);
            egress.extend(vx.egress);
            for (b, ports) in vx.flood {
                flood.entry(b).or_default().extend(ports);
            }
        }

        // The SVI ports and the hand-off to layer 3.
        let mut links = BTreeMap::new();
        for (name, (v, m, span)) in &svis {
            let pid = PortId::new(format!("svi/{name}"));
            let in_f = format!("svi/{name}/in");
            let out_f = format!("svi/{name}/out");
            let meta = self.meta(&in_f, vec![span.clone()]);
            self.add(PortIngress {
                tags: rsim_functions::TagRules::not_known(self.port_tpids(), None),
                meta,
                port: pid.clone(),
                native: Some(self.bd(*v)),
                tagged: BTreeMap::new(),
                next: if foreign.is_empty() {
                    mac_id.clone()
                } else {
                    self.id("mac-svi")
                },
            });
            let g = gws.get(name).cloned().unwrap_or_default();
            match &g.unknown {
                Some(why) => {
                    let f = self.sink(&out_f, format!("{name}: {why}"), span.clone());
                    self.add(f);
                }
                None => {
                    let handoff = format!("handoff/{name}");
                    let meta = self.meta(&out_f, vec![span.clone()]);
                    self.add(PortEgress {
                        transparent: false,
                        stacked: Default::default(),
                        mtu: None,
                        meta,
                        port: pid.clone(),
                        native: Some(self.bd(*v)),
                        tagged: BTreeMap::new(),
                        peers: vec![PortPeer {
                            target: self.id(&handoff),
                            link: None,
                        }],
                        hosts: BTreeMap::new(),
                    });
                    let mut spans = vec![span.clone()];
                    spans.extend(g.active.iter().flat_map(|a| a.2.clone()));
                    let meta = self.meta(&handoff, spans);
                    let unread: Vec<Lines> = cfg
                        .interfaces
                        .iter()
                        .filter(|i| i.name == *name)
                        .flat_map(|i| i.fhrp_unread.iter())
                        .map(|(_, x)| *x)
                        .collect();
                    let what: BTreeSet<&str> = cfg
                        .interfaces
                        .iter()
                        .filter(|i| i.name == *name)
                        .flat_map(|i| i.fhrp_unread.iter().map(|(w, _)| *w))
                        .collect();
                    let unknown_mac_reason = if let Some(span) = &g.missing_anycast {
                        Some((
                            format!("{name}: anycast gateway MAC not known"),
                            vec![span.clone()],
                        ))
                    } else if !unread.is_empty() {
                        let what: Vec<&str> = what.into_iter().collect();
                        Some((
                            format!(
                                "{name}: virtual MAC not known: {} group",
                                what.join(" and ")
                            ),
                            unread.iter().map(|x| self.span(*x)).collect(),
                        ))
                    } else {
                        None
                    };
                    self.add(Layer3HandOff {
                        compiled: Default::default(),
                        tags: rsim_functions::TagRules::not_known(self.port_tpids(), None),
                        meta,
                        unknown_mac_reason,
                        macs: std::iter::once(*m)
                            .chain(g.active.iter().map(|a| a.0))
                            .chain(g.passive.iter().map(|a| a.0))
                            .chain(peer_gateway(name))
                            .collect(),
                        untagged: Some(self.id(&format!("in/{name}"))),
                        tagged: BTreeMap::new(),
                        stacked: BTreeMap::new(),
                    });
                }
            }
            let out_id = self.id(&out_f);
            egress.insert(pid.clone(), out_id.clone());
            flood
                .entry(self.bd(*v))
                .or_default()
                .push((pid.clone(), out_id));
            let table = tables.entry(self.bd(*v)).or_default();
            for mac in std::iter::once(*m)
                .chain(g.active.iter().map(|a| a.0))
                .chain(g.passive.iter().map(|a| a.0))
                .chain(peer_gateway(name))
            {
                table.insert(
                    mac,
                    MacEntry {
                        port: pid.clone(),
                        spans: vec![span.clone()],
                    },
                );
            }
            for (mac, spans) in &g.conflicts {
                let f = format!("mac-fhrp/vlan{v}/{mac:?}");
                let mut sink = self.sink(
                    &f,
                    format!("{name} has conflicting gateway observations"),
                    spans[0].clone(),
                );
                sink.meta.provenance.clone_from(spans);
                sink.rules[0].spans.clone_from(spans);
                self.add(sink);
                let port = PortId::new(&f);
                egress.insert(port.clone(), self.id(&f));
                table.insert(
                    *mac,
                    MacEntry {
                        port,
                        spans: spans.clone(),
                    },
                );
            }
            links.insert(name.clone(), (self.id(&in_f), *m));
        }

        // The collected MAC table.
        let mut missing: BTreeSet<u16> = BTreeSet::new();
        let mut own_rows: BTreeMap<(u16, Mac), (String, SourceSpan)> = BTreeMap::new();
        let mut rows: BTreeMap<(u16, Mac), Vec<(String, &MacRow)>> = BTreeMap::new();
        for r in col.read_macs() {
            let (Ok(v), Some(m)) = (u16::try_from(r.vlan), state::mac(&r.mac.text())) else {
                continue;
            };
            if !vlans.contains(&v) {
                missing.insert(v);
                continue;
            }
            let Some(port) = r.port.as_deref().map(port_of) else {
                continue;
            };
            let dynamic = kind(r, "dynamic");
            if dynamic
                && !inactive.contains(port.as_str())
                && matches!(&ext.pass, Pass::Scenario(sc) if sc.stp.flushes(&port,v))
            {
                continue;
            }
            if own.contains(&(v, m)) {
                if !dynamic || !inactive.contains(port.as_str()) {
                    own_rows.insert((v, m), (port, r.span.clone()));
                }
                continue;
            }
            rows.entry((v, m)).or_default().push((port, r));
        }
        // A vPC id, rather than the port-channel number, names the same
        // member on both switches. Keep only the proof for this member.
        let mut member_sources = BTreeMap::new();
        for i in &cfg.interfaces {
            if matches!(i.vpc, Some(VpcPort::Member(_))) {
                let mut spans = vec![self.span(i.vpc_lines.unwrap_or(i.lines))];
                spans.extend(st.vpc.as_ref().and_then(|v| v.span.clone()));
                spans.extend(st.interfaces.get(&i.name).and_then(|s| s.span.clone()));
                member_sources.insert(i.name.clone(), spans);
            }
        }
        let vpc_peer = ext.vpc_peer.as_ref();
        // A MAC with rows on 2 or more ports of one VLAN goes to a sink that
        // gives `Unknown`.
        for ((v, m), mut list) in rows {
            // A static binding takes precedence over learned rows. A stale
            // learned row cannot compete with a surviving attachment.
            let fixed = list.iter().any(|(_, r)| kind(r, "static"));
            if fixed {
                list.retain(|(_, r)| kind(r, "static"));
            } else if list.len() > 1 && list.iter().any(|(port, _)| plans.contains_key(port)) {
                list.retain(|(port, _)| !inactive.contains(port.as_str()));
            }
            let ports: BTreeSet<&String> = list.iter().map(|(p, _)| p).collect();
            let mut spans: Vec<SourceSpan> = list.iter().map(|(_, row)| row.span.clone()).collect();
            let port = if ports.len() > 1 {
                let names: Vec<&str> = ports.iter().map(|p| p.as_str()).collect();
                let why = format!(
                    "VLAN {v} MAC {m:?}: rows of the MAC table on the ports {}",
                    names.join(", ")
                );
                self.note(format!("{why}, not known"));
                let f = format!("mac-dup/vlan{v}/{m:?}");
                let sink = self.sink(&f, why, spans[0].clone());
                self.add(sink);
                egress.insert(PortId::new(&f), self.id(&f));
                PortId::new(&f)
            } else {
                let (port, row) = &list[0];
                let span = &row.span;
                // When a scenario downs a local vPC member while the peer
                // switch still carries the same vPC ID and the peer-link is
                // up in this VLAN, NX-OS vPC CFS moves learned vPC MACs to
                // the peer-link so orphan return traffic reaches the peer.
                let disabled =
                    matches!(&ext.pass, Pass::Scenario(_)) && inactive.contains(port.as_str());
                let dynamic = list.iter().all(|(_, r)| kind(r, "dynamic"));
                let failover = if disabled
                    && dynamic
                    && vpc_ok
                    && let Some(&vpc_id) = members.get(port.as_str())
                    && let Some(peer) = vpc_peer
                    && peer.up.contains(&vpc_id)
                    && let Some(remote_vlan) = peer.forwarding.get(&(vpc_id, v))
                    && let Some(local_vlan) = peer_vlans.get(&v)
                    && let Some(pl) = peer_links.first()
                {
                    if let Some(src) = member_sources.get(port.as_str()) {
                        spans.extend_from_slice(src);
                    }
                    if let Some(remote) = peer.up_sources.get(&vpc_id) {
                        spans.extend_from_slice(remote);
                    }
                    spans.extend_from_slice(local_vlan);
                    spans.extend_from_slice(remote_vlan);
                    spans.push(SourceSpan::line(VPC_GUIDE, 7));
                    Some(pl.clone())
                } else if disabled && dynamic {
                    // No learned destination survives. A lookup miss sends
                    // a copy to each remaining eligible port of this VLAN.
                    continue;
                } else {
                    None
                };
                if disabled && fixed {
                    let f = format!("mac-static-down/{port}");
                    let id = PortId::new(&f);
                    egress.entry(id.clone()).or_insert_with(|| {
                        let mut cause = self.channels.spans(port).to_vec();
                        if let Pass::Scenario(sc) = &ext.pass {
                            cause.extend_from_slice(&sc.spans);
                        }
                        cause.extend(st.interfaces.get(port).and_then(|s| s.span.clone()));
                        let rule = FRule::new(
                            format!("static MAC bound to disabled port {port}"),
                            RulePredicate::exact(Match::any()),
                            RuleAction::Deny,
                        )
                        .with_span(cause.first().cloned().unwrap_or_else(|| self.first_line()));
                        self.add(AclMatch {
                            meta: self.meta(&f, cause),
                            acl: ObjectId::new(format!("{}:{f}", self.dev)),
                            rules: vec![rule],
                            default: RuleAction::Deny,
                            next: self.id(&f),
                            skips_local: false,
                        });
                        self.id(&f)
                    });
                    id
                } else {
                    let target = failover.as_deref().unwrap_or(port.as_str());
                    if !disabled || failover.is_some() {
                        sum.macs.insert((v, m), (target.to_string(), span.clone()));
                    }
                    PortId::new(target)
                }
            };
            tables
                .entry(self.bd(v))
                .or_default()
                .insert(m, MacEntry { port, spans });
        }

        // A MAC of a MAC/IP route of the BGP calculation replaces a row of
        // the MAC table on a tunnel port. A row on another port stays.
        for r in remote {
            let (v, m) = (r.vlan, r.mac);
            if !vlans.contains(&v) || own.contains(&(v, m)) {
                continue;
            }
            let bd = self.bd(v);
            if tables
                .get(&bd)
                .and_then(|t| t.get(&m))
                .is_some_and(|e| !super::vxlan::is_tunnel(&nve, e.port.as_str()))
            {
                continue;
            }
            let port = match &r.tunnel_end {
                Ok(peer) => PortId::new(format!("{nve}({peer})")),
                Err(why) => {
                    let f = format!("mac-evpn/vlan{v}/{m:?}");
                    let why = format!("VLAN {v} MAC {m:?}: EVPN MAC/IP route not known: {why}");
                    let span = r
                        .spans
                        .first()
                        .cloned()
                        .unwrap_or_else(|| self.first_line());
                    let sink = self.sink(&f, why, span);
                    self.add(sink);
                    egress.insert(PortId::new(&f), self.id(&f));
                    PortId::new(&f)
                }
            };
            tables.entry(bd).or_default().insert(
                m,
                MacEntry {
                    port,
                    spans: r.spans,
                },
            );
        }
        for v in missing {
            self.note(format!("VLAN {v} in the MAC table, not in the config"));
        }
        // A frame from the peer link does not leave on a vPC member port,
        // unless the member port of that vPC is down on the peer: the vPC
        // loop avoidance rule. It has its own MAC lookup and flood.
        let mut peer_forwarding = None;
        if peer_links
            .iter()
            .any(|p| matches!(plans.get(p), Some(Plan::Exact { .. })))
        {
            let peer = ext.vpc_peer.clone().unwrap_or_default();
            // The member ports of the vPCs that are up on the peer, and the
            // member ports whose state on the peer is not known.
            let blocked: BTreeSet<String> = members
                .iter()
                .filter(|(p, n)| peer.up.contains(n) && plans.contains_key(*p))
                .map(|(p, _)| p.clone())
                .collect();
            let unsure: BTreeSet<String> = members
                .iter()
                .filter(|(p, n)| {
                    !peer.up.contains(n) && !peer.down.contains(n) && plans.contains_key(*p)
                })
                .map(|(p, _)| p.clone())
                .collect();
            let mut egress_peer = egress.clone();
            // A frame from the peer link to a tunnel port: the peer sends a
            // frame into the tunnel itself, and no source states this case.
            if let Some(n) = &cfg.nve {
                let tunnel: Vec<PortId> = egress_peer
                    .keys()
                    .filter(|p| super::vxlan::is_tunnel(&n.name, p.as_str()))
                    .cloned()
                    .collect();
                if !tunnel.is_empty() {
                    let f = "vpc/tunnel";
                    let s = self.sink(
                        f,
                        "frame from the peer link into the tunnel not lowered".into(),
                        SourceSpan::line(VPC_GUIDE, 7),
                    );
                    self.add(s);
                    for p in tunnel {
                        egress_peer.insert(p, self.id(f));
                    }
                }
            }
            for p in &unsure {
                let f = format!("vpc/unknown/{p}");
                let s = self.sink(
                    &f,
                    format!("{p}: vPC state on the peer not known"),
                    SourceSpan::line(VPC_GUIDE, 7),
                );
                self.add(s);
                egress_peer.insert(PortId::new(p), self.id(&f));
            }
            for p in &blocked {
                let f = format!("vpc/loop/{p}");
                let span = SourceSpan::line(VPC_GUIDE, 7);
                let mut sources = member_sources[p].clone();
                if let Some(remote) = peer.up_sources.get(&members[p]) {
                    sources.extend_from_slice(remote);
                }
                let rule = FRule::new(
                    "vPC loop avoidance",
                    RulePredicate::exact(Match::any()),
                    RuleAction::Deny,
                )
                .with_span(span);
                self.add(AclMatch {
                    meta: self.meta(&f, sources),
                    acl: ObjectId::new(format!("{}:vpc:loop", self.dev)),
                    rules: vec![rule],
                    default: RuleAction::Deny,
                    next: self.id(&f),
                    skips_local: false,
                });
                egress_peer.insert(PortId::new(p), self.id(&f));
            }
            let flood_peer: BTreeMap<BridgeDomainId, Vec<(PortId, FunctionId)>> = flood
                .iter()
                .map(|(bd, ports)| {
                    // The vPC peer sent its own copy into the tunnel.
                    let kept = ports
                        .iter()
                        .filter(|(p, _)| !blocked.contains(&p.to_string()))
                        .filter(|(p, _)| {
                            !cfg.nve
                                .as_ref()
                                .is_some_and(|n| super::vxlan::is_tunnel(&n.name, p.as_str()))
                        })
                        .map(|(p, f)| {
                            let name = p.to_string();
                            let to = if unsure.contains(&name) {
                                self.id(&format!("vpc/unknown/{name}"))
                            } else {
                                f.clone()
                            };
                            (p.clone(), to)
                        })
                        .collect();
                    (bd.clone(), kept)
                })
                .collect();
            let miss_peer = if st.no_mac_table {
                self.mac_miss("flood-peer")
            } else {
                self.id("flood-peer")
            };
            let meta = self.meta("mac-peer", vec![SourceSpan::line(VPC_GUIDE, 7)]);
            peer_forwarding = Some(Arc::new(rsim_functions::layer2::PeerForwarding {
                egress: egress_peer
                    .iter()
                    .filter(|(p, f)| egress.get(*p) != Some(*f))
                    .map(|(p, f)| (p.clone(), f.clone()))
                    .collect(),
                flood: miss_peer.clone(),
            }));
            self.out.functions.push(Arc::new(MacLookup {
                stacked: stacked_bds.clone(),
                meta,
                tables: rsim_functions::layer2::MacTables::from(&tables)
                    .with_direct(direct.clone())
                    .with_peer_ingress(),
                egress: egress_peer,
                flood: miss_peer,
                hairpin: BTreeSet::new(),
                blocked: BTreeMap::new(),
            }));
            let meta = self.meta("flood-peer", self.vlan_spans());
            self.out.functions.push(Arc::new(Flood {
                stacked: stacked_bds.clone(),
                meta,
                ports: flood_peer,
            }));
        }
        // A frame that this switch routes into a VLAN: the standby virtual
        // MACs and the MAC of the SVI of the peer go by their collected rows,
        // not to the hand-off of this switch.
        if !foreign.is_empty() {
            let mut tables_svi = tables.clone();
            for (v, m) in &foreign {
                let t = tables_svi.entry(self.bd(*v)).or_default();
                t.remove(m);
                if let Some((port, span)) = own_rows.get(&(*v, *m)) {
                    t.insert(
                        *m,
                        MacEntry {
                            port: PortId::new(port),
                            spans: vec![span.clone()],
                        },
                    );
                }
            }
            let meta = self.meta("mac-svi", self.vlan_spans());
            self.out.functions.push(Arc::new(MacLookup {
                stacked: Default::default(),
                meta,
                tables: rsim_functions::layer2::MacTables::from(tables_svi)
                    .with_direct(direct.clone())
                    .with_peer_forwarding(peer_forwarding.clone()),
                egress: egress.clone(),
                flood: miss.clone(),
                hairpin: BTreeSet::new(),
                blocked: BTreeMap::new(),
            }));
        }
        if let Some(d) = &cfg.vpc_domain {
            let up_sources: BTreeMap<_, _> = members
                .iter()
                .filter(|(p, _)| {
                    matches!(plans.get(*p), Some(Plan::Exact { .. }))
                        && !inactive.contains(p.as_str())
                        && st
                            .interfaces
                            .get(*p)
                            .is_some_and(|s| s.oper_up == Some(true) && s.enabled() == Some(true))
                })
                .map(|(p, n)| (*n, member_sources[p].clone()))
                .collect();
            sum.vpc = Some(VpcSummary {
                forwarding: member_vlans
                    .into_iter()
                    .filter_map(|((id, v), mut proof)| {
                        proof.extend_from_slice(peer_vlans.get(&v)?);
                        Some(((id, v), proof))
                    })
                    .collect(),
                domain: d.id,
                ok: vpc_ok,
                members: members
                    .iter()
                    .filter(|(p, _)| plans.contains_key(*p))
                    .map(|(p, n)| (p.clone(), *n))
                    .collect(),
                down: members
                    .iter()
                    .filter(|(p, _)| {
                        let st = st.interfaces.get(*p);
                        inactive.contains(p.as_str())
                            || st.and_then(|s| s.oper_up) == Some(false)
                            || st.and_then(|s| s.admin_up) == Some(false)
                    })
                    .map(|(_, n)| *n)
                    .collect(),
                up: up_sources.keys().copied().collect(),
                up_sources,
                svi_macs: svis.iter().map(|(n, (_, m, _))| (n.clone(), *m)).collect(),
                peer_link: peer_links.iter().next().cloned(),
            });
        }
        if st.no_mac_table && has_flood {
            self.far_macs(&plans, &own, ext, &mut tables);
        }
        self.vxlan_split_horizon(tunnel, &tables, &egress, &flood, &bdf, st.no_mac_table);
        if has_mac {
            let meta = self.meta("mac", self.vlan_spans());
            self.out.functions.push(Arc::new(MacLookup {
                stacked: stacked_bds.clone(),
                meta,
                tables: rsim_functions::layer2::MacTables::from(tables)
                    .with_direct(direct)
                    .with_peer_forwarding(peer_forwarding),
                egress,
                flood: miss,
                hairpin: BTreeSet::new(),
                blocked: BTreeMap::new(),
            }));
        }
        if has_flood {
            let meta = self.meta("flood", self.vlan_spans());
            self.out.functions.push(Arc::new(Flood {
                meta,
                ports: flood,
                stacked: stacked_bds.clone(),
            }));
        }

        // The endpoints that the estate placed on the ports of this switch,
        // their attachment records and the host resolution of their ports.
        let mut points: BTreeSet<String> = BTreeSet::new();
        for e in &ext.endpoints {
            self.out.endpoints.push(Endpoint {
                id: EndpointId::new(&e.id),
                addresses: e.addrs.iter().map(|a| a.0).collect(),
            });
            for (ip, span) in &e.addrs {
                let mut provenance = vec![span.clone()];
                provenance.extend(e.spans.iter().cloned());
                self.out.attachments.push(AttachmentRecord {
                    address: *ip,
                    device: self.dev.into(),
                    interface: InterfaceId::new(&e.port),
                    kind: AttachmentKind::Client,
                    host: e.id.clone(),
                    provenance,
                });
            }
            if !points.insert(e.port.clone()) {
                continue;
            }
            if e.gateway.is_empty() {
                self.note(format!(
                    "{}: no gateway MAC for the hosts of the port",
                    e.port
                ));
            }
            let meta = self.meta(&format!("host/{}", e.port), e.spans.clone());
            let next = self.id(&format!("port/{}/in", e.port));
            let resolution = HostResolution {
                meta,
                interface: InterfaceId::new(&e.port),
                hosts: (*e.hosts).clone(),
                local: e.local.clone(),
                gateway: e.gateway.clone(),
                next,
            };
            if e.conflicts.is_empty() {
                self.add(resolution);
            } else {
                let mut hosts = rsim_core::TriePrefixTable::new();
                for (p, h) in resolution.hosts.entries() {
                    hosts.insert(p, vec![h.clone()]);
                }
                for (p, owners) in e.conflicts.iter() {
                    hosts.insert(*p, owners.clone());
                }
                self.add(HostResolution {
                    hosts,
                    meta: resolution.meta,
                    interface: resolution.interface,
                    local: resolution.local,
                    gateway: resolution.gateway,
                    next: resolution.next,
                });
            }
        }
        links
    }

    /// With no collected MAC table: the MAC of the routed port at the far
    /// end of the link of an exact switch port with one peer is on that
    /// port, in each VLAN of the port. A MAC that 2 ports claim in one VLAN,
    /// or a MAC of the switch, gets no entry.
    fn far_macs(
        &mut self,
        plans: &BTreeMap<String, Plan>,
        own: &BTreeSet<(u16, Mac)>,
        ext: &External,
        tables: &mut BTreeMap<BridgeDomainId, BTreeMap<Mac, MacEntry>>,
    ) {
        // The ports that claim each MAC in each VLAN, with the spans of their
        // links.
        type Claims<'a> = BTreeMap<(u16, Mac), Vec<(&'a str, Vec<SourceSpan>)>>;
        let mut claims: Claims = BTreeMap::new();
        for (name, plan) in plans {
            let Plan::Exact { native, tagged, .. } = plan else {
                continue;
            };
            let (Some([peer]), Some(m)) = (
                ext.peers.get(name).map(Vec::as_slice),
                ext.far_macs.get(name),
            ) else {
                continue;
            };
            for v in native.iter().chain(tagged.iter()) {
                if !own.contains(&(*v, *m)) {
                    claims
                        .entry((*v, *m))
                        .or_default()
                        .push((name.as_str(), peer.provenance.clone()));
                }
            }
        }
        for ((v, m), list) in claims {
            match list.as_slice() {
                [(port, spans)] => {
                    tables.entry(self.bd(v)).or_default().insert(
                        m,
                        MacEntry {
                            port: PortId::new(*port),
                            spans: spans.clone(),
                        },
                    );
                }
                _ => self.note(format!(
                    "VLAN {v}: MAC {m:?} at the far end of more than one port, no entry"
                )),
            }
        }
    }

    /// The function of a frame that a MAC lookup does not find, with no
    /// collected MAC table: a broadcast frame goes to the flood `flood`, and
    /// each other frame gives `Unknown`, because its port or its flood is not
    /// known. The flood `flood-<x>` has the function `mac-miss-<x>`.
    pub(super) fn mac_miss(&mut self, flood: &str) -> FunctionId {
        let f = &format!("mac-miss{}", flood.strip_prefix("flood").unwrap_or(""));
        let (why, first, spans) = match self.unread_macs.as_slice() {
            [] => (
                "MAC table not collected, port of a unicast or multicast frame not known",
                self.first_line(),
                vec![self.first_line()],
            ),
            unread @ [first, ..] => (
                crate::collected::MACS_NOT_READ,
                first.clone(),
                unread.to_vec(),
            ),
        };
        let broadcast = FRule::new(
            "broadcast flood",
            RulePredicate::exact(MatchFields {
                dst_mac: MacCond::In(BTreeSet::from([rsim_functions::layer2::BROADCAST])),
                ..MatchFields::any()
            }),
            RuleAction::Permit,
        );
        let mut rest = FRule::unhandled(why, first);
        rest.spans = spans.clone();
        self.add(AclMatch {
            meta: self.meta(f, spans),
            acl: ObjectId::new(format!("{}:{f}", self.dev)),
            rules: vec![broadcast, rest],
            default: RuleAction::Deny,
            next: self.id(flood),
            skips_local: false,
        });
        self.id(f)
    }

    /// Lowers the switch ports, the VLANs and the SVIs of a switch with no
    /// tunnel end. Gives the ingress function of the SVI port and the MAC of
    /// each SVI that has one, for the routed egress of the SVI.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn switch_layer2(
        &mut self,
        active: &[Interface],
        gws: &BTreeMap<String, Gateway>,
        st: &State,
        col: &Collected,
        names: &Names,
        ext: &External,
        sum: &mut Summary,
    ) -> BTreeMap<String, (FunctionId, Mac)> {
        let none = super::vxlan::Plan::None;
        self.layer2(active, gws, st, col, names, ext, &none, sum)
    }
}

/// The reason when the collected VLAN state of the port `port` differs from
/// the VLANs `used` of its config: a VLAN of the config `vlans` that is not
/// active, or other active VLANs on the port. A trunk is compared only when
/// the section `trunks` is in the snapshot, and a section `trunks` that is
/// not read gives its reason for a trunk.
fn vlan_state_differs(
    vp: &super::state::VlanPorts,
    port: &str,
    trunk: bool,
    used: &[u16],
    vlans: &BTreeSet<u16>,
) -> Option<String> {
    if let Some(v) = used
        .iter()
        .find(|v| vlans.contains(v) && !vp.active.contains(v))
    {
        return Some(format!("VLAN {v} not active in the section vlans"));
    }
    if trunk {
        match &vp.trunks {
            None => return None,
            Some(Err(why)) => return Some(why.clone()),
            Some(Ok(())) => {}
        }
    }
    let config: BTreeSet<u16> = used
        .iter()
        .copied()
        .filter(|v| vp.active.contains(v))
        .collect();
    let collected: BTreeSet<u16> = vp
        .ports
        .get(port)
        .into_iter()
        .flatten()
        .copied()
        .filter(|v| vp.active.contains(v))
        .collect();
    (config != collected).then(|| {
        let list = |s: &BTreeSet<u16>| {
            if s.is_empty() {
                "none".to_string()
            } else {
                s.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
            }
        };
        format!(
            "the VLANs {} of the collected state differ from the VLANs {} of the config",
            list(&collected),
            list(&config)
        )
    })
}
