//! Lowering of an IOS-XE running config and its collected sections into the
//! function instances of a router or a Catalyst switch: the interfaces with
//! their VRFs, the input and output ACLs, the QoS policies, the NAT, the
//! route table of each VRF, the next-hop resolution through the ARP table of
//! the global table and of each VRF, the HSRP and VRRP groups, the hand-off
//! and the egress of each port with a link, and the switch ports, the VLANs,
//! the SVIs, the MAC table, the spanning tree state and the endpoints. The chain of an interface
//! is the chain of NX-OS: ingress, input QoS, input ACL, VRF selection,
//! session lookup, outside NAT, route lookup, inside NAT, session commit,
//! next-hop resolution, output ACL, output QoS and egress. Gives the summary
//! of the device for the link join too.

use crate::source::SourceFile;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use rsim_core::{InterfaceId, ObjectId, SourceSpan, VrfId};
use rsim_functions::{
    DestinationNat, LinkEnd, RouteLookup, SessionCommit, SessionLookup, SourceNat, StateActions,
    VendorProfile,
};

use super::config::{Config, Interface};
use super::profile::{
    DEFAULT_VRF, HSRP_ACTIVE, HSRP_NOT_ACTIVE, KEEPS_UNTRANSLATED_FLOWS, NO_LINK,
    UP_WITHOUT_SHUTDOWN, VRRP_MASTER, VRRP_NOT_MASTER,
};
use super::state::{self, State};
use crate::iosxr::lower::{
    Group, GroupRules, GroupState, Hops, Port, RouterPort, Unlowered, edges, error, fib,
    group_note, group_state, handoffs, inputs, next_hops, place_unreadable, routed_summary, vips,
};
use crate::iosxr::state::HsrpRow;
use crate::links::{External, Summary};
use crate::nxos;
use crate::nxos::config::{FhrpKind, Lines, NatRole};
use crate::nxos::lower::L;
use crate::vyos::Lowered;
use rsim_routing::Platform;

/// The words of `show standby brief`.
const HSRP_RULES: GroupRules = GroupRules {
    what: "HSRP",
    command: "show standby brief",
    active: HSRP_ACTIVE,
    not_active: HSRP_NOT_ACTIVE,
    no_vmac: "no mac-address line, none in show standby brief",
};

/// The words of `show vrrp brief`.
const VRRP_RULES: GroupRules = GroupRules {
    what: "VRRP",
    command: "show vrrp brief",
    active: VRRP_MASTER,
    not_active: VRRP_NOT_MASTER,
    no_vmac: "none in show vrrp brief",
};

/// The words of `show standby`.
const HSRP_DETAIL_RULES: GroupRules = GroupRules {
    what: "HSRP",
    command: "show standby",
    active: HSRP_ACTIVE,
    not_active: HSRP_NOT_ACTIVE,
    no_vmac: "no mac-address line, none in show standby",
};

/// The words of `show vrrp`.
const VRRP_DETAIL_RULES: GroupRules = GroupRules {
    what: "VRRP",
    command: "show vrrp",
    active: VRRP_MASTER,
    not_active: VRRP_NOT_MASTER,
    no_vmac: "none in show vrrp",
};

/// The state of each interface of a router or a switch in `show
/// interfaces`; empty if the section is not in the snapshot or its template
/// does not parse it.
pub fn interface_states(
    cfg: &Config,
    sections: &BTreeMap<String, (Vec<u8>, String)>,
) -> BTreeMap<String, crate::iosxr::state::IfState> {
    let only: BTreeMap<String, (Vec<u8>, String)> = sections
        .iter()
        .filter(|(k, _)| k.as_str() == "interfaces")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    state::read(&only, &super::names(cfg))
        .l3
        .interfaces
        .and_then(Result::ok)
        .unwrap_or_default()
}

/// Lowers one IOS-XE router or switch. `sections` holds the text sections
/// of [`super::SECTIONS`], each with its file name. `ext` gives the links
/// from the estate. Gives the summary of the device for the estate too.
pub fn lower(
    device: &str,
    file: SourceFile<'_>,
    profile: &VendorProfile,
    cfg: &Config,
    sections: &BTreeMap<String, (Vec<u8>, String)>,
    ext: &External,
) -> (Lowered, Summary) {
    lower_state(device, file, profile, cfg, state_of(cfg, sections), ext)
}

/// The parsed sections of an IOS-XE device for [`lower_state`] and
/// [`igp_tables`].
pub fn state_of(cfg: &Config, sections: &BTreeMap<String, (Vec<u8>, String)>) -> State {
    state::read(sections, &super::names(cfg))
}

/// The config that the functions of the lowering share with NX-OS.
fn shared_config(cfg: &Config, st: &State) -> nxos::Config {
    let mut acls = cfg.acls.clone();
    for acl in acls.values_mut() {
        place_unreadable(acl);
    }
    let mut acls6 = cfg.acls6.clone();
    for acl in acls6.values_mut() {
        place_unreadable(acl);
    }
    let (vlans, unknown_vlans) = super::layer2::vlans(cfg, st);
    nxos::Config {
        acls,
        acls6,
        match_local: cfg.match_local,
        acl6_implicit: super::profile::ACL6_IMPLICIT,
        nat_rules: cfg.nat_rules.clone(),
        nat_pools: cfg.nat_pools.clone(),
        interfaces: super::layer2::interfaces(cfg, st),
        vlans,
        vlan_lines: cfg.vlans.iter().map(|v| v.lines).collect(),
        unknown_vlans,
        unreadable_vlans: cfg.unreadable_vlans.clone(),
        disabled_trees: cfg.disabled_trees.clone(),
        hostname: cfg.hostname.clone(),
        gates: cfg.gates.clone(),
        ..nxos::Config::default()
    }
}

/// The interface states of a device of an add-device layer with no
/// interface section: each interface that is not shut down is up, with a
/// synthetic MAC.
fn added_interfaces(
    l: &L,
    device: &str,
    cfg: &Config,
) -> BTreeMap<String, crate::iosxr::state::IfState> {
    let mut map = BTreeMap::new();
    for i in &cfg.interfaces {
        if i.admin_up == Some(false) {
            continue;
        }
        map.insert(
            i.name.clone(),
            crate::iosxr::state::IfState {
                oper_up: Some(true),
                admin_down: false,
                mac: Some(crate::scenario::synthetic_mac(device, &i.name)),
                speed_mbps: None,
                full_duplex: None,
                mtu: None,
                span: l.span(i.lines),
            },
        );
    }
    map
}

/// The IGP candidates of each VRF of the route tables of [`lower_state`],
/// with no other function of the lowering.
pub fn igp_tables(
    device: &str,
    file: SourceFile<'_>,
    profile: &VendorProfile,
    cfg: &Config,
    st: &State,
    ext: &External,
) -> Vec<(String, crate::guard::IgpRoutes)> {
    let names = super::names(cfg);
    let shared = shared_config(cfg, st);
    let mut l = L::new(device, file, profile, &shared);
    let added;
    let st = if matches!(&ext.pass, crate::scenario::Pass::Scenario(sc) if sc.added_device)
        && st.l3.interfaces.is_none()
    {
        let mut x = st.clone();
        x.l3.interfaces = Some(Ok(added_interfaces(&l, device, cfg)));
        added = x;
        &added
    } else {
        st
    };
    let active = ports(&mut l, cfg, st);
    let groups = groups(&mut l, cfg, st, &active, &names, &ext.fhrp);
    let vips = vips(&groups, &active);
    if active.is_empty() {
        return Vec::new();
    }
    let rib = st.l3.rib.as_ref().and_then(|x| x.as_ref().ok());
    let mut vrfs: BTreeSet<String> = cfg.vrfs.keys().cloned().collect();
    vrfs.insert(DEFAULT_VRF.to_string());
    vrfs.extend(active.iter().map(|p| p.vrf().to_string()));
    if let Some(r) = rib {
        vrfs.extend(r.paths.iter().map(|p| p.vrf.clone()));
        vrfs.extend(r.unread.iter().filter_map(|u| u.vrf.clone()));
        vrfs.extend(r.tables.iter().cloned());
    }
    let other_vrf = |v: &str| format!("next hop in VRF {v} not lowered");
    let resolver = crate::iosxr::lower::resolver(rib, &vrfs);
    let ipv6 = ipv6_vrfs(cfg, st);
    let addressed: BTreeSet<String> = cfg
        .interfaces
        .iter()
        .filter(|i| !i.addresses.is_empty())
        .map(|i| i.name.clone())
        .collect();
    let observed_rules = ext.pass.observed_rules(|| {
        crate::iosxr::lower::observed_rules(&cfg.static_routes, rib, super::profile::STATIC_CODES)
    });
    let rules = |v: &str| super::profile::computed_through_default(cfg, v, observed_rules);
    for v in &vrfs {
        let next = vrf_next(cfg, st, v);
        let hops = Hops {
            next: &next,
            other_vrf: &other_vrf,
            learned: super::profile::LEARNED_CODES,
            statics: super::profile::STATIC_CODES,
            dynamic: &cfg.dynamic_vrfs,
            resolver: &resolver,
            rules: &rules,
            observed_rules,
            config_statics: &cfg.static_routes,
            ipv6: &ipv6,
            inactive_ipv6: (!cfg.ipv6_routing).then_some(&st.l3.ipv6_vrfs),
            names: &names,
            addressed: &addressed,
            ospf: ext.ospf.as_ref(),
            platform: Platform::Iosxe,
            pass: &ext.pass,
            bgp: &ext.bgp,
        };
        fib(&mut l, v, &active, rib, &vips, &hops);
    }
    l.out.igp
}

/// True when a NAT rule of the config names the VRF and the config has the
/// VRF.
fn vrf_has_nat(cfg: &Config, vrf: &str) -> bool {
    cfg.vrfs.contains_key(vrf) && cfg.nat_rules.iter().any(|r| r.vrf.as_deref() == Some(vrf))
}

/// The route successor checks ARP availability only for IPv4 next hops.
fn vrf_next(cfg: &Config, st: &State, vrf: &str) -> String {
    if vrf != DEFAULT_VRF && vrf_arp_state(st, vrf).is_err() {
        format!("arp/{vrf}")
    } else {
        after_arp(cfg, vrf).to_string()
    }
}

fn after_arp(cfg: &Config, vrf: &str) -> &'static str {
    if vrf == DEFAULT_VRF || vrf_has_nat(cfg, vrf) {
        "snat"
    } else {
        "nexthop"
    }
}

/// A routed interface belongs to one VRF. Only rows of that VRF can resolve its neighbours.
fn scoped_neighbours(active: &[Port], st: &mut State) {
    let vrfs: BTreeMap<_, _> = active
        .iter()
        .map(|p| (p.i.name.as_str(), p.vrf()))
        .collect();
    for (global, scoped, ipv4) in [
        (&mut st.l3.arp, &st.arp_vrfs, true),
        (&mut st.l3.nd, &st.nd_vrfs, false),
    ] {
        let matches = |a: &crate::iosxr::state::ArpRow, vrf: &str| {
            a.ip.is_ipv4() == ipv4 && vrfs.get(a.interface.as_str()).copied() == Some(vrf)
        };
        let mut rows: Vec<_> = global
            .iter()
            .flatten()
            .flatten()
            .filter(|a| matches(a, DEFAULT_VRF))
            .cloned()
            .collect();
        for (vrf, result) in scoped.iter().flatten().flatten() {
            if vrf != DEFAULT_VRF
                && let Ok(entries) = result
            {
                rows.extend(entries.iter().filter(|a| matches(a, vrf)).cloned());
            }
        }
        *global = Some(Ok(rows));
    }
}

/// [`lower`] with the sections parsed by [`state_of`].
pub fn lower_state(
    device: &str,
    file: SourceFile<'_>,
    profile: &VendorProfile,
    cfg: &Config,
    mut st: State,
    ext: &External,
) -> (Lowered, Summary) {
    let names = super::names(cfg);
    let shared = shared_config(cfg, &st);
    let mut l = L::new(device, file, profile, &shared);
    if matches!(&ext.pass, crate::scenario::Pass::Scenario(sc) if sc.added_device)
        && st.l3.interfaces.is_none()
    {
        st.l3.interfaces = Some(Ok(added_interfaces(&l, device, cfg)));
    }
    for (name, e) in [
        ("interfaces", error(&st.l3.interfaces)),
        ("rib", error(&st.l3.rib)),
        ("arp", error(&st.l3.arp)),
        ("acls", error(&st.acls)),
        ("lldp", error(&st.l3.lldp)),
        ("cdp", error(&st.l3.cdp)),
        ("hsrp", error(&st.l3.hsrp)),
        ("vrrp", error(&st.vrrp)),
        ("hsrp_detail", error(&st.hsrp_detail)),
        ("vrrp_detail", error(&st.vrrp_detail)),
        ("mac_table", error(&st.mac_table)),
        ("spanning_tree", error(&st.stp)),
        ("vlans", error(&st.vlans)),
        ("arp_vrfs", error(&st.arp_vrfs)),
        ("ipv6_neighbors_vrfs", error(&st.nd_vrfs)),
    ] {
        if let Some(e) = e {
            l.note(format!("section {name} not read: {e}"));
        }
    }
    for (source, gaps) in &st.ipv6_routes.unread {
        for gap in gaps {
            let vrf = gap.vrf.as_deref().unwrap_or(DEFAULT_VRF);
            let selected = st.ipv6_routes.selected.get(vrf).map_or("no table", |s| *s);
            l.note(format!(
                "VRF {vrf} IPv6 section {source} at {} lines {} to {}, {}. Selected {selected}.",
                gap.span.file, gap.span.first_line, gap.span.last_line, gap.text
            ));
        }
    }
    for (v, status) in super::layer2::inactive_vlans(cfg, &st) {
        l.note(format!(
            "VLAN {v}: status {status} in show vlan brief, each port that carries it unknown"
        ));
    }
    let active = ports(&mut l, cfg, &st);
    if let Some(Err(e)) = &st.l3.nd {
        l.note(format!(
            "IPv6 neighbour section not read: {e}, IPv6 next hops not known"
        ));
    }
    for (vrf, rows) in st.nd_vrfs.iter().flatten().flatten() {
        if let Err(e) = rows {
            l.note(format!("IPv6 neighbours of VRF {vrf} not read: {e}"));
        }
    }
    scoped_neighbours(&active, &mut st);
    let groups = groups(&mut l, cfg, &st, &active, &names, &ext.fhrp);
    let vips = vips(&groups, &active);
    cross_check_acls(&mut l, &shared, &st);
    cross_check_routes(&mut l, cfg, &st);

    // The summary: the switch ports from the layer 2 part, then the routed
    // ports.
    let mut sum = Summary {
        fhrp_states: crate::iosxr::lower::fhrp_states(&groups),
        fhrp_peers: crate::iosxr::lower::fhrp_peers(&groups),
        fhrp_sources: crate::iosxr::lower::fhrp_sources(&groups),
        ..Summary::default()
    };
    let states = st.l3.interfaces.as_ref().and_then(|x| x.as_ref().ok());
    for (name, s) in states.into_iter().flatten() {
        if s.speed_mbps.is_some() || s.full_duplex.is_some() {
            sum.facts.insert(
                name.clone(),
                LinkEnd {
                    speed_mbps: s.speed_mbps,
                    full_duplex: s.full_duplex,
                    media: None,
                    spans: vec![s.span.clone()],
                },
            );
        }
    }
    let mut svi_links = BTreeMap::new();
    if super::layer2::has_layer2(cfg) {
        let nst = super::layer2::switch_state(&st);
        let gws = super::layer2::gateways(&active, &groups, &st);
        let shared_active: Vec<nxos::config::Interface> =
            active.iter().map(|p| p.i.clone()).collect();
        svi_links = l.switch_layer2(
            &shared_active,
            &gws,
            &nst,
            &super::layer2::collected(&st),
            &names,
            ext,
            &mut sum,
        );
        for p in sum.ports.keys() {
            sum.entries.insert(p.clone(), l.id(&format!("port/{p}/in")));
            if let Some(s) = states.and_then(|m| m.get(p)) {
                if let Some(m) = s.mac {
                    sum.port_macs.insert(p.clone(), m);
                }
                sum.port_spans.insert(p.clone(), s.span.clone());
            }
        }
    }
    sum.names = names.clone();
    sum.host_name = cfg
        .hostname
        .as_deref()
        .and_then(nxos::state::neighbour_name);
    let channel = |n: u32| {
        let want = format!("port-channel{n}");
        cfg.interfaces
            .iter()
            .find(|i| i.name.eq_ignore_ascii_case(&want))
            .map_or_else(|| format!("Port-channel{n}"), |i| i.name.clone())
    };
    let router_ports: Vec<RouterPort> = cfg
        .interfaces
        .iter()
        .map(|i| RouterPort {
            name: &i.name,
            channel: i.channel_group.map(|(n, _)| channel(n)),
            shut: i.admin_up == Some(false),
            l2transport: false,
        })
        .collect();
    routed_summary(&l, &mut sum, &router_ports, NO_LINK, &st.l3, &active);
    let unread: BTreeSet<String> = cfg
        .interfaces
        .iter()
        .filter(|i| !i.glbp.is_empty())
        .map(|i| names.resolve(&i.name))
        .collect();
    crate::iosxr::lower::fhrp_summary(&mut sum, &groups, &unread, &active);
    for n in crate::iosxr::lower::keep_bundled(&mut sum, &st.l3) {
        if !l.out.notes.contains(&n) {
            l.note(n);
        }
    }
    sum.next_hops.extend(
        cfg.static_routes
            .iter()
            .filter_map(|r| r.next_hop.as_deref()?.parse::<IpAddr>().ok()),
    );
    for a in st.l3.arp.iter().flatten().flatten().chain(
        st.l3
            .nd
            .iter()
            .flatten()
            .flatten()
            .filter(|a| matches!(a.ip, IpAddr::V6(x) if !x.is_unicast_link_local())),
    ) {
        if let Some(v) = nxos::layer2::svi_vlan(&a.interface)
            && svi_links.contains_key(&a.interface)
        {
            sum.arp.push((Some(v), a.ip, a.mac, a.span.clone()));
        }
    }
    // Catalyst 9300 and ASR 1000 use different LACP minimum
    // commands. Neither defines an activation threshold for PAgP.
    let lacp: BTreeSet<_> = cfg
        .interfaces
        .iter()
        .filter(|i| i.lacp)
        .filter_map(|i| i.channel_group.map(|(n, _)| channel(n)))
        .collect();
    for i in &cfg.interfaces {
        if let Some(m) = i.min_links
            && lacp.contains(&i.name)
        {
            sum.min_links.insert(i.name.clone(), m);
        }
        if let Some((text, lines)) = &i.description
            && (sum.entries.contains_key(&i.name) || sum.channel.contains_key(&i.name))
        {
            sum.descriptions
                .insert(i.name.clone(), (text.clone(), l.span(*lines)));
        }
    }
    if active.is_empty() {
        return (l.out, sum);
    }
    let nat_ifs = |vrf: &str, role: NatRole| -> BTreeSet<InterfaceId> {
        active
            .iter()
            .filter(|p| p.vrf() == vrf && p.i.nat.map(|n| n.0) == Some(role))
            .map(|p| InterfaceId::new(&p.i.name))
            .collect()
    };
    let inside = nat_ifs(DEFAULT_VRF, NatRole::Inside);
    let outside = nat_ifs(DEFAULT_VRF, NatRole::Outside);
    let nat_vrfs: nxos::lower::NatVrfs = cfg
        .vrfs
        .keys()
        .map(|v| {
            (
                v.clone(),
                (nat_ifs(v, NatRole::Inside), nat_ifs(v, NatRole::Outside)),
            )
        })
        .collect();

    let vrfs = cfg.vrfs.values().map(|v| l.span(v.lines)).collect();
    inputs(
        &mut l,
        &active,
        profile.default_vrf.clone(),
        vrfs,
        "session-lookup",
    );
    let meta = l.meta("session-lookup", vec![l.first_line()]);
    l.add(SessionLookup {
        meta,
        next: l.id("dnat"),
        states: StateActions::default(),
    });
    // The NAT of the outside to inside direction, before the route lookup.
    let (dnat, scopes) = l.destination_nat(&outside, &nat_vrfs);
    let meta = l.meta("dnat", crate::source::rule_spans(&dnat));
    l.add(DestinationNat {
        meta,
        table: ObjectId::new(format!("{device}:nat:outside")),
        rules: dnat,
        ingress: scopes,
        next: l.id("route"),
    });

    let rib = st.l3.rib.as_ref().and_then(|x| x.as_ref().ok());
    for n in rib.iter().flat_map(|r| &r.notes) {
        l.note(n.clone());
    }
    if st.l3.rib.is_none() {
        l.note(
            "no route table section, each route lookup unknown, static routes of the config not lowered"
                .into(),
        );
    }
    let mut vrfs: BTreeSet<String> = cfg.vrfs.keys().cloned().collect();
    vrfs.insert(DEFAULT_VRF.to_string());
    vrfs.extend(active.iter().map(|p| p.vrf().to_string()));
    if let Some(r) = rib {
        vrfs.extend(r.paths.iter().map(|p| p.vrf.clone()));
        vrfs.extend(r.unread.iter().filter_map(|u| u.vrf.clone()));
        vrfs.extend(r.tables.iter().cloned());
    }
    let other_vrf = |v: &str| format!("next hop in VRF {v} not lowered");
    let resolver = crate::iosxr::lower::resolver(rib, &vrfs);
    sum.routes = resolver.clone();
    let ipv6 = ipv6_vrfs(cfg, &st);
    if !cfg.ipv6_routing && !st.l3.ipv6_vrfs.is_empty() {
        l.note("no ipv6 unicast-routing line in the config, IPv6 routes not used".into());
    }
    let mut tables = BTreeMap::new();
    let mut forwards = false;
    let mut vrf_forwards = false;
    let mut nat_forwards = false;
    let addressed: BTreeSet<String> = cfg
        .interfaces
        .iter()
        .filter(|i| !i.addresses.is_empty())
        .map(|i| i.name.clone())
        .collect();
    let observed_rules = ext.pass.observed_rules(|| {
        crate::iosxr::lower::observed_rules(&cfg.static_routes, rib, super::profile::STATIC_CODES)
    });
    let rules = |v: &str| super::profile::computed_through_default(cfg, v, observed_rules);
    for v in &vrfs {
        let arp_of_vrf = vrf_arp_state(&st, v);
        let next = vrf_next(cfg, &st, v);
        let hops = Hops {
            next: &next,
            other_vrf: &other_vrf,
            learned: super::profile::LEARNED_CODES,
            statics: super::profile::STATIC_CODES,
            dynamic: &cfg.dynamic_vrfs,
            resolver: &resolver,
            rules: &rules,
            observed_rules,
            config_statics: &cfg.static_routes,
            ipv6: &ipv6,
            inactive_ipv6: (!cfg.ipv6_routing).then_some(&st.l3.ipv6_vrfs),
            names: &names,
            addressed: &addressed,
            ospf: ext.ospf.as_ref(),
            platform: Platform::Iosxe,
            pass: &ext.pass,
            bgp: &ext.bgp,
        };
        let t = fib(&mut l, v, &active, rib, &vips, &hops);
        let has_hops = t
            .active_groups()
            .into_iter()
            .any(|g| !g.next_hops.is_empty());
        if has_hops && v == DEFAULT_VRF {
            forwards = true;
        } else if has_hops {
            vrf_forwards = true;
            nat_forwards |= vrf_has_nat(cfg, v);
            if let Err(why) = arp_of_vrf {
                let span = vrf_span(&l, cfg, rib, v);
                let mut meta = l.meta(&next, vec![span]);
                meta.processing_delay_ns = Some(0);
                l.add(rsim_functions::routing::MissingArp {
                    meta,
                    reason: why,
                    next: l.id(after_arp(cfg, v)),
                });
            }
        }
        tables.insert(VrfId::new(v), t);
    }
    if ipv6.is_empty() {
        l.note("IPv6 not lowered".into());
    }
    let meta = l.meta("route", vec![l.first_line()]);
    l.add(RouteLookup {
        meta,
        tables,
        fallback: None,
        local: Some(l.id("local")),
    });
    l.local_input(&cfg.gates, cfg.control_plane_policy.as_ref());

    if forwards || nat_forwards {
        // The NAT of the inside to outside direction, after the route
        // lookup, and the session of the reply.
        let shared_active: Vec<nxos::config::Interface> =
            active.iter().map(|p| p.i.clone()).collect();
        let snat = l.source_nat(&shared_active, &inside, &outside, &nat_vrfs);
        let meta = l.meta("snat", crate::source::rule_spans(snat.iter().map(|x| &x.1)));
        l.add(SourceNat::with_scopes(
            meta,
            ObjectId::new(format!("{device}:nat:inside")),
            snat,
            l.id("session-commit"),
        ));
        let meta = l.meta("session-commit", vec![l.first_line()]);
        l.add(SessionCommit {
            meta,
            next: l.id("nexthop"),
            keep_untranslated: KEEPS_UNTRANSLATED_FLOWS,
        });
    }
    if forwards || vrf_forwards {
        let vrfs = active
            .iter()
            .filter(|p| p.vrf() == DEFAULT_VRF || cfg.vrfs.contains_key(p.vrf()))
            .map(|p| (InterfaceId::new(&p.i.name), VrfId::new(p.vrf())))
            .collect();
        next_hops(&mut l, &active, &st.l3, ext, &svi_links, Some(vrfs));
    }
    handoffs(
        &mut l,
        &active,
        &groups,
        &sum,
        ext,
        &unlowered(cfg, &st, &active),
        &cfg.interfaces
            .iter()
            .flat_map(|i| {
                i.glbp.iter().map(|x| {
                    (
                        Some(i.name.clone()),
                        format!("GLBP group of {}", i.name),
                        *x,
                    )
                })
            })
            .collect::<Vec<_>>(),
    );
    edges(&mut l, device, &active);
    (l.out, sum)
}

/// The interfaces whose frames the hand-off of their port does not lower.
/// A lowered sub-interface of a native VLAN takes the frames of its VLAN
/// and the untagged frames, and a lowered sub-interface with no dot1q VLAN
/// that the handlers read can take the frames of each VLAN of no other
/// sub-interface and the untagged frames. A layer 3 interface that is not
/// shut, not down in `show interfaces` and not lowered, with an address
/// that the config does not state, an IPv6 address or an unhandled line,
/// takes the frames of its VLAN, and the untagged frames for a port, a
/// native VLAN or a sub-interface with no dot1q VLAN that the handlers read.
fn unlowered(cfg: &Config, st: &State, active: &[Port]) -> Vec<Unlowered> {
    let mut out: Vec<Unlowered> = active
        .iter()
        .filter(|p| p.i.name.contains('.') && p.dot1q.is_none() && p.qinq.is_none())
        .map(|p| {
            let native = cfg
                .interfaces
                .iter()
                .find(|i| i.name == p.i.name)
                .and_then(|i| i.dot1q)
                .filter(|d| d.1);
            match native {
                Some((v, _, lines)) => Unlowered {
                    name: p.i.name.clone(),
                    vlan: Some(v),
                    routed: true,
                    tagged: true,
                    untagged: true,
                    reason: format!("native VLAN of {} not lowered", p.i.name),
                    lines,
                },
                None => Unlowered {
                    name: p.i.name.clone(),
                    vlan: None,
                    routed: true,
                    tagged: true,
                    untagged: true,
                    reason: format!("dot1q VLAN of {} not read", p.i.name),
                    lines: p.i.lines,
                },
            }
        })
        .collect();
    let states = st.l3.interfaces.as_ref().and_then(|x| x.as_ref().ok());
    for i in &cfg.interfaces {
        let s = states.and_then(|m| m.get(&i.name));
        let skip = i.admin_up == Some(false) || i.switchport == Some(true);
        if skip || i.channel_group.is_some() || s.and_then(|s| s.oper_up) == Some(false) {
            continue;
        }
        let lowered = active.iter().any(|p| p.i.name == i.name);
        let l3 = i.dynamic_address.is_some()
            || !i.ipv6.is_empty()
            || i.ipv6_enable.is_some()
            || i.ipv6_dynamic.is_some()
            || !i.unhandled.is_empty();
        if lowered || !l3 {
            continue;
        }
        let sub = i.name.contains('.');
        out.push(Unlowered {
            name: i.name.clone(),
            vlan: i.dot1q.map(|d| d.0),
            routed: true,
            tagged: sub,
            untagged: !sub || i.dot1q.is_none_or(|d| d.1),
            reason: format!("{} not lowered", i.name),
            lines: i.lines,
        });
    }
    out
}

/// The VRFs whose IPv6 routes the lowering uses: the VRFs of the IPv6 route
/// tables of the sections, with the line `ipv6 unicast-routing` in the
/// config.
fn ipv6_vrfs(cfg: &Config, st: &State) -> BTreeSet<String> {
    if cfg.ipv6_routing {
        st.l3.ipv6_vrfs.clone()
    } else {
        BTreeSet::new()
    }
}

/// Whether the section `arp_vrfs` gives the ARP table of a VRF other than
/// the default VRF, or why it does not.
fn vrf_arp_state(st: &State, vrf: &str) -> Result<(), String> {
    match &st.arp_vrfs {
        None => Err(format!("ARP table of VRF {vrf} not collected")),
        Some(Err(e)) => Err(format!(
            "section arp_vrfs not read: {e}, ARP table of VRF {vrf} not known"
        )),
        Some(Ok(m)) => match m.get(vrf) {
            None => Err(format!("no ARP table of VRF {vrf} in the section arp_vrfs")),
            Some(Err(e)) => Err(e.clone()),
            Some(Ok(_)) => Ok(()),
        },
    }
}

/// The span of a VRF: its stanza in the config, else its first route in the
/// route table section, else the first line of the config.
fn vrf_span(l: &L, cfg: &Config, rib: Option<&crate::iosxr::state::Rib>, vrf: &str) -> SourceSpan {
    if let Some(v) = cfg.vrfs.get(vrf) {
        return l.span(v.lines);
    }
    rib.and_then(|r| r.paths.iter().find(|p| p.vrf == vrf))
        .map_or_else(|| l.span(Lines { first: 1, last: 1 }), |p| p.span.clone())
}

/// The layer 3 interfaces that are lowered. A layer 3 interface has an IPv4
/// address of the config, is not a switch port, is not shut and is not down
/// in `show interfaces`. A line of an interface that the lowering does not
/// model makes each packet in or out of it `Unknown`.
fn ports(l: &mut L, cfg: &Config, st: &State) -> Vec<Port> {
    let states = st.l3.interfaces.as_ref().and_then(|x| x.as_ref().ok());
    let mut active = Vec::new();
    let bundle_unknown = match &st.l3.bundles {
        Some(m) => {
            let channel: BTreeMap<String, String> = cfg
                .interfaces
                .iter()
                .filter_map(|i| {
                    let n = i.channel_group.as_ref()?.0;
                    let want = format!("port-channel{n}");
                    let name = cfg
                        .interfaces
                        .iter()
                        .find(|x| x.name.eq_ignore_ascii_case(&want))
                        .map_or_else(|| format!("Port-channel{n}"), |x| x.name.clone());
                    Some((i.name.clone(), name))
                })
                .collect();
            crate::bundles::unknown(&channel, m)
        }
        None => BTreeMap::new(),
    };
    let shut_parents: BTreeSet<&str> = cfg
        .interfaces
        .iter()
        .filter(|i| i.admin_up == Some(false))
        .map(|i| i.name.as_str())
        .collect();
    for i in &cfg.interfaces {
        if i.switchport == Some(true) {
            continue;
        }
        let s = states.and_then(|m| m.get(&i.name));
        let parent_shut = i
            .name
            .split_once('.')
            .is_some_and(|(parent, _)| shut_parents.contains(parent));
        let admin = if parent_shut {
            Some(false)
        } else {
            match i.admin_up {
                Some(up) => Some(up),
                None if UP_WITHOUT_SHUTDOWN => Some(true),
                None => None,
            }
        };
        if admin == Some(false) {
            continue;
        }
        if s.is_some_and(|s| s.admin_down) {
            l.note(format!(
                "{}: administratively down in show interfaces, no shutdown line in the config",
                i.name
            ));
        }
        // A port channel whose member state is not known stays when it is
        // operationally down.
        if s.and_then(|s| s.oper_up) == Some(false)
            && crate::bundles::reason(&bundle_unknown, &i.name).is_none()
        {
            continue;
        }
        if i.dynamic_address.is_some() {
            l.note(format!(
                "{}: address not in the config, not lowered",
                i.name
            ));
        }
        let ipv6 = !ipv6_vrfs(cfg, st).is_empty()
            && i.ipv6
                .iter()
                .any(|a| crate::iosxr::lower::global_ipv6(&a.0).is_some());
        if i.addresses.is_empty() && !(ipv6 && i.dynamic_address.is_none()) {
            continue;
        }
        let mut lowered = port(i, admin, cfg, st);
        if let Some(why) = crate::bundles::reason(&bundle_unknown, &i.name) {
            lowered.unhandled.push(why.clone());
        }
        active.push(Port {
            i: lowered,
            state: s.map(|s| s.span.clone()),
            oper_up: s.and_then(|s| s.oper_up),
            dot1q: i
                .dot1q
                .filter(|d| !d.1 && i.second_dot1q.is_none())
                .map(|d| d.0),
            qinq: i.dot1q.zip(i.second_dot1q).map(|(d, c)| {
                let tag = |vlan| rsim_core::VlanTag {
                    vlan,
                    tpid: super::profile::SECOND_DOT1Q_TPID,
                };
                (tag(d.0), tag(c))
            }),
            ipv6: i.ipv6.iter().map(|a| a.0.clone()).collect(),
            mac: s.and_then(|s| s.mac),
        });
    }
    active
}

/// The IPv4 HSRP and VRRP groups of the lowered interfaces with their state
/// from `show standby` and `show vrrp` when the template reads them, else
/// from `show standby brief` and `show vrrp brief`. The virtual MAC is the
/// MAC of
/// `standby <group> mac-address`, else the virtual MAC of `show standby` or
/// `show vrrp`; the brief forms give none. A virtual MAC of the section that
/// differs from the MAC of the config, and an HSRP state that contradicts
/// the active router of `show standby`, make the state `Unknown`. A group
/// with a virtual address of `fhrp` takes the state of its election.
fn groups(
    l: &mut L,
    cfg: &Config,
    st: &State,
    active: &[Port],
    names: &nxos::names::Names,
    fhrp: &crate::links::Elections,
) -> Vec<Group> {
    let mut out = Vec::new();
    for i in &cfg.interfaces {
        let iface = names.resolve(&i.name);
        if !active.iter().any(|p| p.i.name == iface) {
            continue;
        }
        for g in &i.fhrp {
            let (brief_rules, detail_rules, brief, detail) = match g.kind {
                FhrpKind::Hsrp => (
                    &HSRP_RULES,
                    &HSRP_DETAIL_RULES,
                    &st.l3.hsrp,
                    &st.hsrp_detail,
                ),
                FhrpKind::Vrrp => (&VRRP_RULES, &VRRP_DETAIL_RULES, &st.vrrp, &st.vrrp_detail),
            };
            let detail_rows: Option<Result<Vec<HsrpRow>, String>> = detail.as_ref().map(|d| {
                d.as_ref()
                    .map(|v| v.iter().map(|x| x.row.clone()).collect())
                    .map_err(Clone::clone)
            });
            // The detail form decides when its template reads it; else the
            // brief form, if it is in the snapshot.
            let (rules, rows) = match (&detail_rows, brief) {
                (Some(Ok(_)), _) | (Some(Err(_)), None) => (detail_rules, &detail_rows),
                _ => (brief_rules, brief),
            };
            let mut spans = vec![l.span(g.lines)];
            spans.extend(g.addresses.iter().map(|(_, x)| l.span(*x)));
            let mut vmac = g.mac.map(|(m, x)| {
                spans.push(l.span(x));
                m
            });
            let mut state = group_state(
                g.group,
                g.addresses.first().map(|a| a.0),
                &g.unhandled,
                &iface,
                rows,
                rules,
                &mut spans,
            );
            let row = detail.iter().flatten().flatten().find(|x| {
                x.row.interface == iface
                    && x.row.group == g.group
                    && !x.row.address.is_some_and(|a| a.is_ipv6())
            });
            if let (Some(x), false) = (row, matches!(state, GroupState::Unknown(_))) {
                let cmd = rules.command;
                match (vmac, x.vmac) {
                    (None, Some(m)) => vmac = Some(m),
                    (Some(c), Some(m)) if c != m => {
                        state = GroupState::Unknown(format!(
                            "virtual MAC {m:?} in {cmd}, {c:?} in the config"
                        ));
                    }
                    _ => {}
                }
                match (&state, x.active_local) {
                    (GroupState::Active, Some(false)) => {
                        state = GroupState::Unknown(format!(
                            "state {} and another active router in {cmd}",
                            x.row.state
                        ));
                    }
                    (GroupState::NotActive, Some(true)) => {
                        state = GroupState::Unknown(format!(
                            "state {} and the router itself as the active router in {cmd}",
                            x.row.state
                        ));
                    }
                    _ => {}
                }
            }
            let collected = crate::iosxr::lower::fhrp_state(&state, rows, &iface, g.group);
            let addresses: Vec<Ipv4Addr> = g.addresses.iter().map(|a| a.0).collect();
            let state = crate::iosxr::lower::elected(
                state,
                fhrp,
                l.dev,
                &i.name,
                (rules.what, g.group),
                &addresses,
                &mut spans,
            );
            let group = Group {
                peer: crate::iosxr::lower::reported_peer(rows, &iface, g.group),
                what: rules.what,
                group: g.group,
                addresses,
                interface: iface.clone(),
                state,
                vmac,
                spans,
                collected,
            };
            group_note(l, &group, rules);
            out.push(group);
        }
    }
    out
}

/// An interface in the form of the shared ACL and NAT functions. The lines
/// that the lowering does not model go to the unhandled lines: a NAT role
/// in a VRF that no NAT rule names, a VRF with no IPv4 or not in the config, a native VLAN of a
/// sub-interface, an admin state that is not known, `no ip routing`, the
/// unhandled lines of the parent port of a sub-interface and the reason of
/// [`super::layer2::svi_unknown`] for an SVI. A sub-interface
/// with no QoS policy of its own in a direction takes the policy of its
/// parent port.
fn port(i: &Interface, admin: Option<bool>, cfg: &Config, st: &State) -> nxos::config::Interface {
    let vrf = i.vrf.as_ref().map(|v| v.0.clone());
    let mut unhandled = i.unhandled.clone();
    let parent = i
        .name
        .split_once('.')
        .and_then(|(p, _)| cfg.interfaces.iter().find(|x| x.name == p));
    if let Some(p) = parent {
        unhandled.extend(p.unhandled.iter().map(|u| format!("{}: {u}", p.name)));
    }
    if admin.is_none() {
        unhandled.push("admin state not known".into());
    }
    if let (Some((role, _)), Some(v)) = (i.nat, &vrf)
        && !cfg.nat_rules.iter().any(|r| r.vrf.as_ref() == Some(v))
    {
        let r = match role {
            NatRole::Inside => "inside",
            NatRole::Outside => "outside",
        };
        unhandled.push(format!("ip nat {r} in VRF {v}"));
    }
    if let Some(v) = &vrf {
        match cfg.vrfs.get(v) {
            None => unhandled.push(format!("VRF {v} not in the config")),
            Some(x) if x.ipv4.is_none() => {
                unhandled.push(format!("VRF {v} has no IPv4 address family"));
            }
            Some(_) => {}
        }
    }
    if i.dot1q.is_some_and(|d| d.1) {
        unhandled.push("encapsulation dot1Q native".into());
    }
    if cfg.ip_routing.as_ref().is_some_and(|r| !r.0) {
        unhandled.push("no ip routing".into());
    }
    if let Some(why) =
        nxos::layer2::svi_vlan(&i.name).and_then(|v| super::layer2::svi_unknown(cfg, st, v))
    {
        unhandled.push(why);
    }
    let mut out = nxos::config::Interface {
        name: i.name.clone(),
        admin_up: admin,
        vrf,
        addresses: i.addresses.clone(),
        acl_in: i.acl_in.clone(),
        acl_out: i.acl_out.clone(),
        acl6_in: i.acl6_in.clone(),
        acl6_out: i.acl6_out.clone(),
        nat: i.nat,
        qos_in: i
            .qos_in
            .clone()
            .or_else(|| parent.and_then(|p| p.qos_in.clone())),
        qos_out: i
            .qos_out
            .clone()
            .or_else(|| parent.and_then(|p| p.qos_out.clone())),
        unhandled,
        lines: i.lines,
        ..nxos::config::Interface::default()
    };
    out.gates = crate::gate::of(&cfg.gates, &out, DEFAULT_VRF);
    out
}

/// Compares the entries of `show ip access-lists` with the ACLs of the
/// config by their numbers and actions. Each difference gives a note; the
/// config decides.
fn cross_check_acls(l: &mut L, shared: &nxos::Config, st: &State) {
    let Some(Ok(lists)) = &st.acls else {
        return;
    };
    let entries = |acl: &nxos::config::Acl| -> BTreeSet<(u64, String)> {
        acl.entries
            .iter()
            .filter_map(|e| {
                let action = match e.action {
                    nxos::config::AclAction::Permit => "permit",
                    nxos::config::AclAction::Deny => "deny",
                };
                Some((e.seq.parse().ok()?, action.to_string()))
            })
            .collect()
    };
    let show = |set: &BTreeSet<(u64, String)>| {
        set.iter()
            .map(|(n, a)| format!("{n} {a}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    for (name, acl) in &shared.acls {
        match lists.get(name) {
            None => l.note(format!(
                "ACL {name}: not in show ip access-lists, config used"
            )),
            Some(list) => {
                let mine = entries(acl);
                if mine != list.entries {
                    l.note(format!(
                        "ACL {name}: entries {} in show ip access-lists, {} in the config, config used",
                        show(&list.entries),
                        show(&mine)
                    ));
                }
            }
        }
    }
    for name in lists.keys() {
        if !shared.acls.contains_key(name) {
            l.note(format!(
                "ACL {name}: in show ip access-lists, not in the config"
            ));
        }
    }
}

/// Compares the VRFs and the static routes of the config with the route
/// table section. A VRF of the route table that the config does not have,
/// and a static route of the config with no static path of its prefix and
/// its next hop in the route table, give a note.
fn cross_check_routes(l: &mut L, cfg: &Config, st: &State) {
    let Some(Ok(rib)) = &st.l3.rib else {
        return;
    };
    let listed: BTreeSet<&str> = rib.paths.iter().map(|p| p.vrf.as_str()).collect();
    for v in listed {
        if v != DEFAULT_VRF && !cfg.vrfs.contains_key(v) {
            l.note(format!(
                "VRF {v} in the route table section, not in the config"
            ));
        }
    }
    for r in &cfg.static_routes {
        let Ok(prefix) = r.prefix.parse::<rsim_core::Prefix>() else {
            continue;
        };
        if !prefix.is_ipv4() && !(cfg.ipv6_routing && st.l3.ipv6_vrfs.contains(&r.vrf)) {
            continue;
        }
        let gateway = r.next_hop.as_deref().and_then(|g| g.parse::<IpAddr>().ok());
        let installed = rib.paths.iter().any(|p| {
            p.vrf == r.vrf
                && p.prefix == prefix
                && p.protocol.starts_with('S')
                && (gateway.is_none() || p.gateway == gateway)
        });
        if !installed {
            let via = r
                .next_hop
                .as_deref()
                .or(r.interface.as_deref())
                .unwrap_or_default();
            l.note(format!(
                "static route {} via {via} in VRF {}, no such static path in the route table",
                r.prefix, r.vrf
            ));
        }
    }
}
