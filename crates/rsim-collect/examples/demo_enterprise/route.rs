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

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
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
    pub cost: u32,
    pub number: usize,
    pub distance: u32,
    pub root_device: usize,
}

/// The learned state of each device, by device index.
pub struct Tables {
    pub ribs: Vec<Vec<Route>>,
    pub arp: Vec<Vec<Arp>>,
    pub macs: Vec<Vec<MacEntry>>,
    pub stp: Vec<BTreeMap<u16, Vec<StpPort>>>,
    pub redistributed: super::ospf::Redistributed,
    pub bgp: super::bgpsim::Bgp,
    pub history: super::bgp::History,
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

/// Per-VLAN bridge vectors and links. The demo has no standby or
/// minimum-link policy, and uses the long path cost method throughout.
#[derive(Default)]
struct Segment {
    peer: BTreeMap<(usize, String), (usize, String)>,
    rate: BTreeMap<(usize, String), u32>,
}

type Forest = Vec<BTreeMap<u16, Vec<StpPort>>>;
type SwitchLinks = BTreeMap<usize, BTreeMap<String, usize>>;
type Forwarding = BTreeMap<u16, SwitchLinks>;

pub(super) fn port_number(dev: &Dev, name: &str) -> usize {
    dev.ifaces
        .iter()
        .position(|i| i.name == name)
        .expect("STP port")
        + 1
}

pub(super) fn long_cost(rate: u32) -> u32 {
    (20_000_000 / rate).max(1)
}

impl Segment {
    fn new(e: &Estate, v: u16) -> Self {
        let mut segment = Self::default();
        for l in &e.links {
            let ends = [&l.a, &l.b].map(|(d, p)| {
                let dev = &e.devs[*d];
                let i = dev.iface(p);
                if !i.up || !carries(i, v) || matches!(i.mode, Mode::Access(_)) {
                    return None;
                }
                let port = l2_port(dev, p)?;
                (dev.iface(&port).up && carries(dev.iface(&port), v)).then_some((*d, port))
            });
            let [Some(a), Some(b)] = ends else {
                continue;
            };
            let speed = e.devs[l.a.0].iface(&l.a.1).speed;
            for (here, there) in [(&a, &b), (&b, &a)] {
                let peer = segment
                    .peer
                    .entry(here.clone())
                    .or_insert_with(|| there.clone());
                assert_eq!(
                    peer, there,
                    "members must terminate on the same logical port"
                );
                *segment.rate.entry(here.clone()).or_default() += speed;
            }
        }
        segment
    }
}

fn stp(e: &Estate) -> (Forest, Forwarding) {
    let mut forest = vec![BTreeMap::new(); e.devs.len()];
    let mut forwarding = BTreeMap::new();
    let vlans: BTreeSet<_> = e
        .devs
        .iter()
        .flat_map(|d| d.vlans.iter().map(|v| v.id))
        .collect();
    for v in vlans {
        let wire = Segment::new(e, v);
        let mut links = SwitchLinks::new();
        // Compare root ID, total cost, transmitting bridge, transmitting
        // port and finally the receiving port. No VLAN crosses a cable
        // whose member or logical port is down.
        let id = |d: usize| (e.devs[d].stp_priority, e.devs[d].base_mac, d);
        let mut best: BTreeMap<_, _> = e
            .devs
            .iter()
            .enumerate()
            .filter(|(_, dev)| dev.has_vlan(v))
            .map(|(d, _)| (d, (id(d), 0, id(d), 0, 0)))
            .collect();
        loop {
            let mut changed = false;
            for ((d, port), (peer, their_port)) in &wire.peer {
                let from = best[peer];
                let cost = e.devs[*d]
                    .iface(port)
                    .stp_cost
                    .unwrap_or_else(|| long_cost(wire.rate[&(*d, port.clone())]));
                let candidate = (
                    from.0,
                    from.1 + cost,
                    id(*peer),
                    port_number(&e.devs[*peer], their_port),
                    port_number(&e.devs[*d], port),
                );
                if candidate < best[d] {
                    best.insert(*d, candidate);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        for (&d, &(root, distance, _, _, parent)) in &best {
            let dev = &e.devs[d];
            let mut ports = Vec::new();
            for i in &dev.ifaces {
                if !i.up || !carries(i, v) || matches!(i.mode, Mode::Member(..)) {
                    continue;
                }
                let edge = matches!(i.mode, Mode::Access(_));
                let at = (d, i.name.clone());
                let number = port_number(dev, &i.name);
                let is_root = number == parent;
                let (blocked, rate) = if let Some((peer, their_port)) = wire.peer.get(&at) {
                    let their_number = port_number(&e.devs[*peer], their_port);
                    let their = best[peer];
                    let blocked =
                        !is_root && (distance, id(d), number) > (their.1, id(*peer), their_number);
                    if is_root || their.4 == their_number {
                        links.entry(d).or_default().insert(i.name.clone(), *peer);
                    }
                    (blocked, wire.rate[&at])
                } else if edge {
                    (false, i.speed)
                } else {
                    continue;
                };
                ports.push(StpPort {
                    port: i.name.clone(),
                    root: is_root,
                    blocked,
                    edge,
                    cost: i.stp_cost.unwrap_or_else(|| long_cost(rate)),
                    number,
                    distance,
                    root_device: root.2,
                });
            }
            if !ports.is_empty() {
                forest[d].insert(v, ports);
            }
        }
        forwarding.insert(v, links);
    }
    (forest, forwarding)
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

fn macs(e: &Estate, forwarding: &Forwarding) -> Vec<Vec<MacEntry>> {
    let mut out: Vec<Vec<MacEntry>> = vec![Vec::new(); e.devs.len()];
    let vlans: BTreeSet<u16> = e
        .devs
        .iter()
        .flat_map(|d| d.vlans.iter().map(|v| v.id))
        .collect();
    for v in vlans {
        let links = &forwarding[&v];
        let owners = owners(e, v);
        for (s, dev) in e.devs.iter().enumerate() {
            if !dev.has_vlan(v) || dev.l3vnis.iter().any(|x| x.2 == v) {
                continue;
            }
            for (m, at, port) in &owners {
                let port = if *at == s {
                    port.clone()
                } else {
                    toward(links, s, *at)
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

/// The address and the MAC of each SVI, HSRP group and host in a VLAN of
/// the layer 2 domain of a switch.
fn segment(e: &Estate, s: usize, v: u16, forwarding: &Forwarding) -> Vec<(Ipv4Addr, Mac, usize)> {
    let links = &forwarding[&v];
    let reach = |d: usize| d == s || toward(links, s, d).is_some();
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

fn arp(e: &Estate, forwarding: &Forwarding) -> Vec<Vec<Arp>> {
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
                    for (ip, mac, at) in segment(e, d, *v, forwarding) {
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
    after(e, &super::bgp::History::default())
}

pub fn after(e: &Estate, previous: &super::bgp::History) -> Tables {
    let (ribs, redistributed, bgp) = ribs(e);
    let (stp, forwarding) = stp(e);
    let mut t = Tables {
        history: Default::default(),
        ribs,
        redistributed,
        bgp,
        arp: arp(e, &forwarding),
        macs: macs(e, &forwarding),
        stp,
    };
    t.history = previous.next(e, &t);
    t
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
        let mut routers = std::collections::BTreeSet::new();
        let mut proven = false;
        for (d, rib) in t.ribs.iter().enumerate() {
            let Some(computed) = super::super::ospf::routes(&e, d, e.devs[d].os, &t.redistributed)
            else {
                continue;
            };
            for r in rib
                .iter()
                .filter(|r| r.vrf == "default" && r.kind == Kind::Ospf)
            {
                routers.insert(e.devs[d].name.as_str());
                if e.devs[d].name == "fra-core1" && r.prefix == (ip(10, 18, 255, 2), 32) {
                    assert!(!proven);
                    assert_eq!((r.external, r.metric), (false, 11));
                    assert_eq!(
                        r.paths,
                        [Path {
                            next_hop: Some(ip(10, 12, 250, 2)),
                            iface: Some("Vlan900".into()),
                            vxlan: None
                        }]
                    );
                    proven = true;
                }
                assert!(
                    computed.iter().any(|c| c.prefix == r.prefix),
                    "{}: {:?}",
                    e.devs[d].name,
                    r.prefix
                );
            }
        }
        assert!(proven, "missing Frankfurt loopback");
        for dev in ["fra-core1", "fra-core2", "par-core1", "par-core2"] {
            assert!(routers.contains(dev), "empty OSPF RIB at {dev}");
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

#[cfg(test)]
mod independent_tests {
    use super::super::{build, global};
    use super::*;
    use std::str::FromStr;

    fn expected(prefix: &str, cost: u32, hops: &[(&str, &str)]) -> Route {
        let (a, l) = prefix.split_once('/').unwrap();
        Route {
            vrf: "default".into(),
            prefix: (Ipv4Addr::from_str(a).unwrap(), l.parse().unwrap()),
            kind: Kind::Ospf,
            external: false,
            metric: cost,
            paths: hops
                .iter()
                .map(|(port, hop)| Path {
                    next_hop: Some(Ipv4Addr::from_str(hop).unwrap()),
                    iface: Some((*port).to_string()),
                    vxlan: None,
                })
                .collect(),
        }
    }

    fn selected(rows: &[Route]) -> Vec<Route> {
        let mut rows: Vec<_> = rows
            .iter()
            .filter(|r| r.kind == Kind::Ospf && r.vrf == "default")
            .cloned()
            .collect();
        for row in &mut rows {
            row.paths.sort();
        }
        rows.sort_by_key(|r| r.prefix);
        rows
    }

    #[test]
    fn frankfurt_and_the_triangle_have_the_exact_routes_and_multiplicity() {
        let e = build::estate(1);
        let d = e.devs.iter().position(|d| d.name == "fra-core1").unwrap();
        let routes = tables(&e);
        let target = expected("10.18.255.2/32", 11, &[("Vlan900", "10.12.250.2")]);
        let actual: Vec<_> = routes.ribs[d]
            .iter()
            .filter(|r| r.prefix == target.prefix)
            .collect();
        assert_eq!(actual, [&target]);

        // A-B .1/.2, A-C .5/.6, B-C .9/.10. All links cost ten.
        let mut b = build::Builder {
            e: Estate::default(),
            p2p: Default::default(),
        };
        for n in 1..=3 {
            let router = b.dev(&format!("r{n}"), Os::Iosxe, Role::Core, 0, "C9500-48Y4C");
            b.loopback(router, "Loopback0", ip(10, 0, 1, n), true);
        }
        for (x, y, px, py, a, z) in [
            (0, 1, "AB", "BA", 1, 2),
            (0, 2, "AC", "CA", 5, 6),
            (1, 2, "BC", "CB", 9, 10),
        ] {
            for (here, port, last) in [(x, px, a), (y, py, z)] {
                let i = b.add(here, Iface::new(port, "", Mode::Routed));
                i.addr = Some((ip(10, 0, 0, last), 30));
                i.ospf = true;
                i.ospf_cost = 10;
            }
            b.link(x, px, y, py);
        }
        let lan = b.add(1, Iface::new("LAN", "", Mode::Routed));
        lan.addr = Some((ip(192, 0, 2, 1), 24));
        lan.ospf = true;
        lan.ospf_passive = true;
        lan.ospf_cost = 10;
        let ab = ("AB", "10.0.0.2");
        let ac = ("AC", "10.0.0.6");
        for up in [true, false, true] {
            for (d, port) in [(0, "AB"), (1, "BA")] {
                b.e.devs[d]
                    .ifaces
                    .iter_mut()
                    .find(|i| i.name == port)
                    .unwrap()
                    .up = up;
            }
            let actual = selected(&tables(&b.e).ribs[0]);
            let (hop, distance) = if up { (ab, 10) } else { (ac, 20) };
            let paths = if up { vec![ab, ac] } else { vec![ac] };
            let wanted = selected(&[
                expected("10.0.0.8/30", 20, &paths),
                expected("10.0.1.2/32", distance + 1, &[hop]),
                expected("10.0.1.3/32", 11, &[ac]),
                expected("192.0.2.0/24", distance + 10, &[hop]),
            ]);
            assert_eq!(actual, wanted);
            let mut changed = actual.clone();
            changed.pop();
            assert_ne!(changed, wanted);
            let mut changed = actual.clone();
            changed.push(actual[0].clone());
            assert_ne!(changed, wanted);
            let mut changed = actual.clone();
            changed[0].metric += 1;
            assert_ne!(changed, wanted);
            let mut changed = actual.clone();
            changed[0].paths[0].next_hop = Some(ip(10, 0, 0, 99));
            assert_ne!(changed, wanted);
        }
    }

    #[test]
    fn the_cost_override_wins_after_one_channel_member_fails() {
        let mut e = build::estate(1);
        let [a, b] = ["fra-core1", "fra-core2"]
            .map(|name| e.devs.iter().position(|d| d.name == name).unwrap());
        let trunk = "TenGigabitEthernet1/0/46";
        for d in [a, b] {
            let mut port = Iface::new(trunk, "alternate", Mode::Trunk(vec![900]));
            port.stp_cost = Some(1500);
            e.devs[d].ifaces.push(port);
        }
        e.links.push(Link {
            a: (a, trunk.to_string()),
            b: (b, trunk.to_string()),
        });
        for (up, wanted, blocked, cost) in [
            (true, "Port-channel1", trunk, 1000),
            (false, trunk, "Port-channel1", 1500),
            (true, "Port-channel1", trunk, 1000),
        ] {
            for d in [a, b] {
                e.devs[d]
                    .ifaces
                    .iter_mut()
                    .find(|i| i.name == "TenGigabitEthernet1/0/47")
                    .unwrap()
                    .up = up;
            }
            let (forest, forwarding) = stp(&e);
            let ports = &forest[b][&900];
            let root = ports.iter().find(|p| p.root).unwrap();
            assert_eq!(root.root_device, a);
            assert_eq!(
                (root.port.as_str(), root.cost, root.distance),
                (wanted, cost, cost)
            );
            assert_eq!(ports.iter().find(|p| p.blocked).unwrap().port, blocked);
            assert_eq!(toward(&forwarding[&900], b, a).as_deref(), Some(wanted));
        }
    }

    #[test]
    fn explicit_costs_add_along_two_hops() {
        let mut e = global::with_population(1, Some(global::population("100").unwrap()));
        let [access, distribution] = ["lon-access1", "lon-dist1"]
            .map(|name| e.devs.iter().position(|d| d.name == name).unwrap());
        for (d, port) in [
            (access, "TenGigabitEthernet1/1/1"),
            (distribution, "TenGigabitEthernet1/0/47"),
        ] {
            e.devs[d]
                .ifaces
                .iter_mut()
                .find(|i| i.name == port)
                .unwrap()
                .stp_cost = Some(2);
        }
        let (forest, _) = stp(&e);
        for (d, distance) in [(distribution, 2), (access, 4)] {
            let root = forest[d][&200].iter().find(|p| p.root).unwrap();
            assert_eq!((root.cost, root.distance), (2, distance));
        }
    }

    #[test]
    fn long_cost_follows_active_members_and_the_entire_london_path() {
        let mut e = build::estate(1);
        let d = e.devs.iter().position(|d| d.name == "fra-core2").unwrap();
        for (up, cost) in [(true, 1000), (false, 2000), (true, 1000)] {
            e.devs[d]
                .ifaces
                .iter_mut()
                .find(|i| i.name == "TenGigabitEthernet1/0/47")
                .unwrap()
                .up = up;
            let (forest, _) = stp(&e);
            let root = forest[d][&900].iter().find(|p| p.root).unwrap();
            assert_eq!(root.port, "Port-channel1");
            assert_eq!((root.cost, root.distance), (cost, cost));
        }
        for size in ["100", "1000", "10000", "50000"] {
            let mut e = global::with_population(1, Some(global::population(size).unwrap()));
            let [acc, dist, root] = ["lon-access1", "lon-dist1", "lon-core1"]
                .map(|name| e.devs.iter().position(|d| d.name == name).unwrap());
            for up in [true, false, true] {
                e.devs[dist]
                    .ifaces
                    .iter_mut()
                    .find(|i| i.name == "TenGigabitEthernet1/0/47")
                    .unwrap()
                    .up = up;
                let (forest, forward) = stp(&e);
                let top = |d: usize| forest[d][&200].iter().find(|p| p.root).unwrap();
                assert_eq!(top(acc).root_device, root);
                assert_eq!(top(acc).cost, 2000);
                assert_eq!(top(acc).distance, if up { 4000 } else { 5000 });
                assert_eq!(top(dist).distance, if up { 2000 } else { 3000 });
                let port = if up {
                    "TenGigabitEthernet1/0/47"
                } else {
                    "TenGigabitEthernet1/0/48"
                };
                assert_eq!(top(dist).port, port);
                assert_eq!(
                    toward(&forward[&200], acc, root).as_deref(),
                    Some("TenGigabitEthernet1/1/1")
                );
                assert_eq!(toward(&forward[&200], dist, root).as_deref(), Some(port));
                let alternate = forest[dist][&200]
                    .iter()
                    .find(|p| p.port == "TenGigabitEthernet1/0/48")
                    .unwrap();
                assert_eq!(alternate.blocked, up);
                let gateway = e.devs[root].iface("Vlan200");
                let group = gateway.hsrp.as_ref().unwrap();
                assert!(gateway.up && group.active);
                assert_eq!(group.vip, ip(10, 10, 32, 1));
                assert!(
                    own_routes(&e, root)
                        .iter()
                        .any(|r| r.kind == Kind::Connected
                            && r.prefix == (ip(10, 10, 32, 0), 24)
                            && r.paths[0].iface.as_deref() == Some("Vlan200"))
                );
                if size == "100" {
                    // The synthetic observation follows an exchange from
                    // the first access host and the active HSRP gateway.
                    let learned = macs(&e, &forward);
                    let learned_at = |d: usize, mac| {
                        learned[d]
                            .iter()
                            .filter(|m| m.vlan == 200 && m.mac == mac)
                            .map(|m| m.port.as_str())
                            .collect::<Vec<_>>()
                    };
                    assert_eq!(learned_at(dist, 0x0000_0c07_acc8), [port]);
                    assert_eq!(
                        learned_at(root, 0x025e_0a0a_200a),
                        [if up {
                            "TenGigabitEthernet1/0/20"
                        } else {
                            "Port-channel1"
                        }]
                    );
                }
            }
        }
    }
}
