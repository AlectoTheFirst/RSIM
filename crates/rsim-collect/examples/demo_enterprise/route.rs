//! The state of the demo estate that the devices learn: the route tables
//! from the connected and static routes, the OSPF calculation and the BGP
//! calculation of `bgpsim.rs`, the ARP tables, the MAC tables and the
//! spanning tree.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv4Addr;

use super::model::*;

/// The kind of a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Connected,
    Local,
    Static,
    Ospf,
    Ebgp,
    Ibgp,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Path {
    pub next_hop: Option<Ipv4Addr>,
    pub iface: Option<String>,
    /// The VNI of a path through a VXLAN tunnel.
    pub vxlan: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub vrf: String,
    pub prefix: (Ipv4Addr, u8),
    pub kind: Kind,
    /// The OSPF route is a route of an AS-external LSA.
    pub external: bool,
    pub metric: u32,
    pub paths: Vec<Path>,
}

#[derive(Clone, Debug)]
pub struct Arp {
    pub iface: String,
    pub ip: Ipv4Addr,
    pub mac: Mac,
    /// An address of the device itself.
    pub own: bool,
}

#[derive(Clone, Debug)]
pub struct MacEntry {
    pub vlan: u16,
    pub mac: Mac,
    pub port: String,
}

#[derive(Clone, Debug)]
pub struct StpPort {
    pub port: String,
    pub root: bool,
    pub blocked: bool,
    pub edge: bool,
}

/// The learned state of each device, by device index.
pub struct Tables {
    pub ribs: Vec<Vec<Route>>,
    pub arp: Vec<Vec<Arp>>,
    pub macs: Vec<Vec<MacEntry>>,
    pub stp: Vec<BTreeMap<u16, Vec<StpPort>>>,
    pub redistributed: super::ospf::Redistributed,
    pub bgp: super::bgpsim::Bgp,
}

/// The connected and local routes of the up interfaces of a device, and
/// its static routes that do not leave on a down interface.
fn own_routes(e: &Estate, d: usize) -> Vec<Route> {
    let dev = &e.devs[d];
    let mut out = Vec::new();
    for i in dev.ifaces.iter().filter(|i| i.up) {
        for (a, l) in i.addr.iter().chain(i.secondary.iter()) {
            if *l < 32 {
                out.push(Route {
                    vrf: i.vrf.clone(),
                    prefix: (network(*a, *l), *l),
                    kind: Kind::Connected,
                    external: false,
                    metric: 0,
                    paths: vec![Path {
                        next_hop: None,
                        iface: Some(i.name.clone()),
                        vxlan: None,
                    }],
                });
            }
            out.push(Route {
                vrf: i.vrf.clone(),
                prefix: (*a, 32),
                kind: if *l == 32 && dev.os == Os::Iosxe {
                    Kind::Connected
                } else {
                    Kind::Local
                },
                external: false,
                metric: 0,
                paths: vec![Path {
                    next_hop: None,
                    iface: Some(i.name.clone()),
                    vxlan: None,
                }],
            });
        }
    }
    for s in &dev.statics {
        let out_iface = dev.ifaces.iter().find(|i| {
            i.vrf == s.vrf
                && i.addr
                    .is_some_and(|(a, l)| network(a, l) == network(s.next_hop, l))
        });
        if out_iface.is_some_and(|i| !i.up) {
            continue;
        }
        let iface = out_iface.map(|i| i.name.clone());
        out.push(Route {
            vrf: s.vrf.clone(),
            prefix: s.prefix,
            kind: Kind::Static,
            external: false,
            metric: 0,
            paths: vec![Path {
                next_hop: (!s.null()).then_some(s.next_hop),
                iface: if s.null() {
                    Some("Null0".to_string())
                } else {
                    iface
                },
                vxlan: None,
            }],
        });
    }
    out
}

/// The administrative distance of a kind of route.
fn distance(k: Kind) -> u8 {
    match k {
        Kind::Connected | Kind::Local => 0,
        Kind::Static => 1,
        Kind::Ebgp => 20,
        Kind::Ospf => 110,
        Kind::Ibgp => 200,
    }
}

/// The routes of `own`, `ospf` and `bgp` that a route table installs: the
/// routes of the lowest distance of each prefix.
fn install(own: &[Route], ospf: &[Route], bgp: &[Route]) -> Vec<Route> {
    let all: Vec<&Route> = own.iter().chain(ospf).chain(bgp).collect();
    let mut low: BTreeMap<(&str, (Ipv4Addr, u8)), u8> = BTreeMap::new();
    for r in &all {
        let k = (r.vrf.as_str(), r.prefix);
        let d = distance(r.kind);
        low.entry(k).and_modify(|x| *x = (*x).min(d)).or_insert(d);
    }
    let mut out: Vec<Route> = all
        .into_iter()
        .filter(|r| low[&(r.vrf.as_str(), r.prefix)] == distance(r.kind))
        .cloned()
        .collect();
    out.sort_by(|a, b| {
        (&a.vrf, a.prefix.0, a.prefix.1, a.kind).cmp(&(&b.vrf, b.prefix.0, b.prefix.1, b.kind))
    });
    out
}

/// The route tables of all devices, the prefixes that each router
/// redistributes from BGP into OSPF, and the BGP state. Each round runs the
/// OSPF calculation with the BGP routes of the round before and the BGP
/// calculation with the installed routes of the round before, until the
/// route tables do not change.
fn ribs(
    e: &Estate,
) -> (
    Vec<Vec<Route>>,
    super::ospf::Redistributed,
    super::bgpsim::Bgp,
) {
    let n = e.devs.len();
    let own: Vec<Vec<Route>> = (0..n).map(|d| own_routes(e, d)).collect();
    let mut rib = own.clone();
    for _ in 0..20 {
        let redistributed = super::ospf::redistributed(e, &rib);
        let ospf: Vec<Vec<Route>> = (0..n)
            .map(|d| super::ospf::routes(e, d, e.devs[d].os, &redistributed).unwrap_or_default())
            .collect();
        let igp: Vec<Vec<Route>> = (0..n).map(|d| install(&own[d], &ospf[d], &[])).collect();
        let bgp = super::bgpsim::run(e, &igp, &rib);
        let next: Vec<Vec<Route>> = (0..n)
            .map(|d| install(&own[d], &ospf[d], &bgp.routes(e, d)))
            .collect();
        if next == rib {
            return (next, redistributed, bgp);
        }
        rib = next;
    }
    panic!("the route tables of the demo do not converge");
}

/// The layer 2 port of a port: the port channel of a member.
fn l2_port(dev: &Dev, port: &str) -> Option<String> {
    let i = dev.iface(port);
    match &i.mode {
        Mode::Member(n, _) => Some(
            dev.ifaces
                .iter()
                .find(|x| {
                    matches!(x.mode, Mode::PortChannel(_)) && x.name.ends_with(&format!("{n}"))
                })
                .map(|x| x.name.clone())
                .unwrap_or_else(|| panic!("{}: no port channel {n}", dev.name)),
        ),
        Mode::Trunk(_) | Mode::PortChannel(_) | Mode::Access(_) => Some(port.to_string()),
        _ => None,
    }
}

fn carries(i: &Iface, v: u16) -> bool {
    match &i.mode {
        Mode::Trunk(l) | Mode::PortChannel(l) | Mode::Member(_, l) => l.contains(&v),
        Mode::Access(a) => *a == v,
        _ => false,
    }
}

/// The forwarding links of the switches in a VLAN: for each switch, its
/// layer 2 ports that lead to another switch with the far switch.
fn l2_links(e: &Estate, v: u16) -> BTreeMap<usize, BTreeMap<String, usize>> {
    let mut out: BTreeMap<usize, BTreeMap<String, usize>> = BTreeMap::new();
    for l in &e.links {
        let (da, db) = (&e.devs[l.a.0], &e.devs[l.b.0]);
        let (ia, ib) = (da.iface(&l.a.1), db.iface(&l.b.1));
        if !carries(ia, v) || !carries(ib, v) || ia.blocked || ib.blocked {
            continue;
        }
        if matches!(ia.mode, Mode::Access(_)) || matches!(ib.mode, Mode::Access(_)) {
            continue;
        }
        let (Some(pa), Some(pb)) = (l2_port(da, &l.a.1), l2_port(db, &l.b.1)) else {
            continue;
        };
        out.entry(l.a.0).or_default().insert(pa, l.b.0);
        out.entry(l.b.0).or_default().insert(pb, l.a.0);
    }
    out
}

/// The port of switch `from` that leads to switch `to` in a VLAN, if any.
fn toward(
    links: &BTreeMap<usize, BTreeMap<String, usize>>,
    from: usize,
    to: usize,
) -> Option<String> {
    let mut seen = BTreeSet::from([from]);
    let mut queue: VecDeque<(usize, String)> = VecDeque::new();
    for (p, n) in links.get(&from).into_iter().flatten() {
        if seen.insert(*n) {
            queue.push_back((*n, p.clone()));
        }
    }
    while let Some((n, first)) = queue.pop_front() {
        if n == to {
            return Some(first);
        }
        for m in links.get(&n).into_iter().flat_map(|x| x.values()) {
            if seen.insert(*m) {
                queue.push_back((*m, first.clone()));
            }
        }
    }
    None
}

/// The MACs in a VLAN with the switch that has them: on a port for a host,
/// or on the switch itself for an SVI and the virtual MAC of an active
/// HSRP group.
fn owners(e: &Estate, v: u16) -> Vec<(Mac, usize, Option<String>)> {
    let mut out = Vec::new();
    for h in &e.hosts {
        if h.vlan == v {
            out.push((h.mac, h.dev, Some(h.port.clone())));
        }
    }
    for (d, dev) in e.devs.iter().enumerate() {
        for i in &dev.ifaces {
            if i.svi_vlan() != Some(v) || i.anycast || i.ip_forward {
                continue;
            }
            if let Some(m) = i.mac {
                out.push((m, d, None));
            }
            if let Some(h) = &i.hsrp
                && h.active
            {
                out.push((hsrp_mac(h.group), d, None));
            }
        }
    }
    out
}

fn macs(e: &Estate) -> Vec<Vec<MacEntry>> {
    let mut out: Vec<Vec<MacEntry>> = vec![Vec::new(); e.devs.len()];
    let vlans: BTreeSet<u16> = e
        .devs
        .iter()
        .flat_map(|d| d.vlans.iter().map(|v| v.id))
        .collect();
    for v in vlans {
        let links = l2_links(e, v);
        let owners = owners(e, v);
        for (s, dev) in e.devs.iter().enumerate() {
            if !dev.has_vlan(v) || dev.l3vnis.iter().any(|x| x.2 == v) {
                continue;
            }
            for (m, at, port) in &owners {
                let port = if *at == s {
                    port.clone()
                } else {
                    toward(&links, s, *at)
                };
                if let Some(port) = port {
                    out[s].push(MacEntry {
                        vlan: v,
                        mac: *m,
                        port,
                    });
                }
            }
        }
    }
    for x in &mut out {
        x.sort_by_key(|m| (m.vlan, m.mac));
    }
    out
}

/// The spanning tree state of the ports of each IOS-XE switch, with the
/// switch of the lowest priority as the root.
fn stp(e: &Estate) -> Vec<BTreeMap<u16, Vec<StpPort>>> {
    let mut out = vec![BTreeMap::new(); e.devs.len()];
    for (s, dev) in e.devs.iter().enumerate() {
        if dev.os != Os::Iosxe {
            continue;
        }
        for v in dev.vlans.iter().map(|x| x.id) {
            let links = l2_links(e, v);
            // The root of the tree of the switch.
            let mut tree = BTreeSet::from([s]);
            let mut queue = VecDeque::from([s]);
            while let Some(n) = queue.pop_front() {
                for m in links.get(&n).into_iter().flat_map(|x| x.values()) {
                    if tree.insert(*m) {
                        queue.push_back(*m);
                    }
                }
            }
            let root = *tree
                .iter()
                .min_by_key(|d| (e.devs[**d].stp_priority, e.devs[**d].base_mac))
                .expect("the switch itself");
            let root_port = (root != s).then(|| toward(&links, s, root)).flatten();
            let mut ports = Vec::new();
            for i in &dev.ifaces {
                if !carries(i, v) || matches!(i.mode, Mode::Member(..)) {
                    continue;
                }
                let edge = matches!(i.mode, Mode::Access(_));
                ports.push(StpPort {
                    port: i.name.clone(),
                    root: root_port.as_deref() == Some(i.name.as_str()),
                    blocked: i.blocked,
                    edge,
                });
            }
            if !ports.is_empty() {
                out[s].insert(v, ports);
            }
        }
    }
    out
}

/// The address and the MAC of each SVI, HSRP group and host in a VLAN of
/// the layer 2 domain of a switch.
fn segment(e: &Estate, s: usize, v: u16) -> Vec<(Ipv4Addr, Mac, usize)> {
    let links = l2_links(e, v);
    let reach = |d: usize| d == s || toward(&links, s, d).is_some();
    let mut out = Vec::new();
    for (d, dev) in e.devs.iter().enumerate() {
        if !reach(d) {
            continue;
        }
        for i in &dev.ifaces {
            if i.svi_vlan() != Some(v) || i.anycast {
                continue;
            }
            if let (Some((a, _)), Some(m)) = (i.addr, i.mac) {
                out.push((a, m, d));
            }
            if let Some(h) = &i.hsrp
                && h.active
            {
                out.push((h.vip, hsrp_mac(h.group), d));
            }
        }
    }
    for h in &e.hosts {
        if h.vlan == v && reach(h.dev) && e.devs[s].site == e.devs[h.dev].site {
            out.push((h.ip, h.mac, usize::MAX));
        }
    }
    out
}

fn arp(e: &Estate) -> Vec<Vec<Arp>> {
    let mut out = vec![Vec::new(); e.devs.len()];
    for (d, dev) in e.devs.iter().enumerate() {
        let mut rows = Vec::new();
        for i in &dev.ifaces {
            let Some((a, _)) = i.addr else { continue };
            if matches!(i.mode, Mode::Loopback | Mode::Nve) {
                continue;
            }
            let own_mac = i.mac.unwrap_or(0);
            match &i.mode {
                Mode::Routed => {
                    rows.push(Arp {
                        iface: i.name.clone(),
                        ip: a,
                        mac: own_mac,
                        own: true,
                    });
                    if let Some((f, port)) = e.far(d, &i.name) {
                        let fi = e.devs[f].iface(&port);
                        if let (Some((fa, _)), Some(fm)) = (fi.addr, fi.mac) {
                            rows.push(Arp {
                                iface: i.name.clone(),
                                ip: fa,
                                mac: fm,
                                own: false,
                            });
                        }
                    }
                    for x in e
                        .externals
                        .iter()
                        .filter(|x| x.dev == d && x.port == i.name && i.up)
                    {
                        rows.push(Arp {
                            iface: i.name.clone(),
                            ip: x.ip,
                            mac: x.mac,
                            own: false,
                        });
                    }
                }
                Mode::Mgmt => {
                    rows.push(Arp {
                        iface: i.name.clone(),
                        ip: a,
                        mac: own_mac,
                        own: true,
                    });
                    rows.push(Arp {
                        iface: i.name.clone(),
                        ip: ip(10, 255, u8::try_from(dev.site + 1).expect("2"), 1),
                        mac: 0x025e_fe00_0000 + u64::try_from(dev.site).expect("2"),
                        own: false,
                    });
                }
                Mode::Svi(v) => {
                    if !i.anycast {
                        rows.push(Arp {
                            iface: i.name.clone(),
                            ip: a,
                            mac: own_mac,
                            own: true,
                        });
                    }
                    if let Some(h) = &i.hsrp
                        && h.active
                    {
                        rows.push(Arp {
                            iface: i.name.clone(),
                            ip: h.vip,
                            mac: hsrp_mac(h.group),
                            own: true,
                        });
                    }
                    for (ip, mac, at) in segment(e, d, *v) {
                        if at == d {
                            continue;
                        }
                        rows.push(Arp {
                            iface: i.name.clone(),
                            ip,
                            mac,
                            own: false,
                        });
                    }
                }
                _ => {}
            }
        }
        rows.sort_by_key(|r| (r.iface.clone(), r.ip));
        rows.dedup_by_key(|r| (r.iface.clone(), r.ip));
        out[d] = rows;
    }
    out
}

pub fn tables(e: &Estate) -> Tables {
    let (ribs, redistributed, bgp) = ribs(e);
    Tables {
        ribs,
        redistributed,
        bgp,
        arp: arp(e),
        macs: macs(e),
        stp: stp(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The address of the interface `Loopback0` of a device.
    fn loopback(e: &Estate, name: &str) -> Ipv4Addr {
        e.devs
            .iter()
            .find(|d| d.name == name)
            .and_then(|d| d.ifaces.iter().find(|i| i.name == "Loopback0"))
            .and_then(|i| i.addr)
            .unwrap_or_else(|| panic!("{name}: no Loopback0"))
            .0
    }

    #[test]
    fn a_campus_core_has_the_routes_of_the_other_site_and_of_the_fabric_as_external_ospf_routes() {
        let e = super::super::build::estate(1);
        let t = tables(&e);
        let d = e.devs.iter().position(|x| x.name == "fra-core1").unwrap();
        for prefix in [(loopback(&e, "par-core1"), 32), (ip(10, 11, 10, 0), 24)] {
            let r = t.ribs[d]
                .iter()
                .find(|r| r.vrf == "default" && r.prefix == prefix)
                .unwrap_or_else(|| panic!("fra-core1 has no route to {prefix:?}"));
            assert_eq!((r.kind, r.external, r.metric), (Kind::Ospf, true, 1));
        }
    }

    #[test]
    fn each_ospf_route_of_the_default_vrf_is_a_route_of_the_ospf_calculation() {
        let e = super::super::build::estate(1);
        let t = tables(&e);
        for (d, rib) in t.ribs.iter().enumerate() {
            let Some(computed) = super::super::ospf::routes(&e, d, e.devs[d].os, &t.redistributed)
            else {
                continue;
            };
            for r in rib
                .iter()
                .filter(|r| r.vrf == "default" && r.kind == Kind::Ospf)
            {
                assert!(
                    computed.iter().any(|c| c.prefix == r.prefix),
                    "{}: {:?}",
                    e.devs[d].name,
                    r.prefix
                );
            }
        }
    }

    #[test]
    fn a_wan_router_redistributes_its_ebgp_prefixes_and_no_other_router_redistributes() {
        let e = super::super::build::estate(1);
        let t = tables(&e);
        for (d, dev) in e.devs.iter().enumerate() {
            assert_eq!(
                t.redistributed.contains_key(&d),
                dev.role == Role::Wan,
                "{}",
                dev.name
            );
        }
        let w = e.devs.iter().position(|x| x.name == "fra-wan1").unwrap();
        let list = &t.redistributed[&w];
        assert!(list.contains(&(ip(10, 11, 10, 0), 24)), "{list:?}");
        assert!(list.iter().all(|p| p.1 > 0));
    }
}
