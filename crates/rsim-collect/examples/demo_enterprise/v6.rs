//! The IPv6 underlay of the fabrics of the global estate. Each switch with
//! `Dev::ipv6` has an IPv6 address on each loopback of the default VRF and
//! on each fabric link to another such switch, and an eBGP session of IPv6
//! unicast beside each IPv4 session of those links. The IPv6 address of an
//! interface holds its IPv4 address, so the IPv6 routes of the underlay are
//! the IPv4 routes of the loopbacks with the addresses of `Map`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::{Value, json};

use super::bgp::Path;
use super::model::*;
use super::nxos::pretty;
use super::route::{Kind, Route, Tables};

/// The IPv4 addresses with an IPv6 address: the loopbacks and the ends of
/// the fabric links.
pub struct Map {
    hosts: BTreeSet<Ipv4Addr>,
    links: BTreeSet<Ipv4Addr>,
}

/// The IPv6 address of a loopback with the IPv4 address `a.b.c.d`:
/// `2001:db8:<a b>:<c d>::1`.
fn host(a: Ipv4Addr) -> Ipv6Addr {
    let [a, b, c, d] = a.octets();
    Ipv6Addr::new(
        0x2001,
        0xdb8,
        u16::from_be_bytes([a, b]),
        u16::from_be_bytes([c, d]),
        0,
        0,
        0,
        1,
    )
}

/// The IPv6 address of an end of a /31 link: the /64 of the IPv4 network,
/// with the interface identifier 1 for the first address and 2 for the
/// second.
fn link(a: Ipv4Addr) -> Ipv6Addr {
    let [a, b, c, d] = a.octets();
    Ipv6Addr::new(
        0x2001,
        0xdb8,
        u16::from_be_bytes([a, b]),
        u16::from_be_bytes([c, d & 0xfe]),
        0,
        0,
        0,
        u16::from(d & 1) + 1,
    )
}

/// The first 64 bits of an address.
fn net64(a: Ipv6Addr) -> Ipv6Addr {
    let s = a.segments();
    Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0)
}

impl Map {
    pub fn new(e: &Estate) -> Map {
        let (mut hosts, mut links) = (BTreeSet::new(), BTreeSet::new());
        for (d, dev) in e.devs.iter().enumerate().filter(|x| x.1.ipv6) {
            for i in dev.ifaces.iter().filter(|i| i.vrf == "default") {
                let Some((a, l)) = i.addr else {
                    continue;
                };
                let far = e.far(d, &i.name).is_some_and(|(f, _)| e.devs[f].ipv6);
                match i.mode {
                    Mode::Loopback => {
                        hosts.insert(a);
                    }
                    Mode::Routed if far => {
                        assert_eq!(l, 31, "{}: {} is not a /31 link", dev.name, i.name);
                        links.insert(a);
                    }
                    _ => {}
                }
            }
        }
        let nets: BTreeSet<Ipv6Addr> = links.iter().map(|a| net64(link(*a))).collect();
        for h in &hosts {
            assert!(!nets.contains(&net64(host(*h))), "{h} is in a link network");
        }
        Map { hosts, links }
    }

    /// The IPv6 address of an IPv4 address of the underlay.
    pub fn addr(&self, a: Ipv4Addr) -> Option<Ipv6Addr> {
        if self.hosts.contains(&a) {
            Some(host(a))
        } else {
            self.links.contains(&a).then(|| link(a))
        }
    }

    /// The IPv6 address and the prefix length of an interface.
    pub fn iface(&self, i: &Iface) -> Option<(Ipv6Addr, u8)> {
        let (a, _) = i.addr.filter(|_| i.vrf == "default")?;
        let len = if self.hosts.contains(&a) { 128 } else { 64 };
        Some((self.addr(a)?, len))
    }

    /// The IPv6 prefix of an IPv4 prefix: the /128 of a loopback or of an
    /// end of a link, and the /64 of the /31 of a link.
    pub fn prefix(&self, (a, l): (Ipv4Addr, u8)) -> Option<(Ipv6Addr, u8)> {
        match l {
            32 => Some((self.addr(a)?, 128)),
            31 => Some((net64(self.addr(a)?), 64)),
            _ => None,
        }
    }

    /// The IPv4 sessions of the fabric links of a switch, each with the IPv6
    /// address of the neighbour.
    pub fn neighbors<'a>(&self, dev: &'a Dev) -> Vec<(&'a Neighbor, Ipv6Addr)> {
        let Some(bgp) = dev.bgp.as_ref().filter(|_| dev.ipv6) else {
            return Vec::new();
        };
        bgp.neighbors
            .iter()
            .filter(|n| n.vrf == "default" && !n.evpn && self.links.contains(&n.addr))
            .map(|n| {
                assert!(
                    n.out.is_none() && n.inbound.is_none() && n.prepend == 0,
                    "{}: a policy on the fabric session to {}",
                    dev.name,
                    n.addr
                );
                (n, link(n.addr))
            })
            .collect()
    }

    /// The IPv6 `network` statements of the default VRF.
    pub fn networks(&self, dev: &Dev) -> Vec<(Ipv6Addr, u8)> {
        dev.bgp
            .iter()
            .filter(|_| dev.ipv6)
            .flat_map(|b| &b.networks)
            .filter(|x| x.0 == "default")
            .filter_map(|x| self.prefix(x.1))
            .collect()
    }
}

/// The answer of `show ipv6 route vrf all | json`: the routes of the
/// default VRF with an IPv6 prefix and each explicitly empty VRF.
pub fn rib(m: &Map, dev: &Dev, routes: &[Route]) -> String {
    let asn = dev.bgp.as_ref().map_or(0, |b| b.asn);
    let mut prefixes: Vec<Value> = Vec::new();
    let mut rows: BTreeMap<(Ipv6Addr, u8), &Route> = BTreeMap::new();
    for r in routes.iter().filter(|r| dev.ipv6 && r.vrf == "default") {
        if let Some(p) = m.prefix(r.prefix) {
            rows.insert(p, r);
        }
    }
    for ((a, l), r) in rows {
        let (name, pref) = match r.kind {
            Kind::Connected => ("direct".to_string(), 0),
            Kind::Local => ("local".to_string(), 0),
            Kind::Ebgp => (format!("bgp-{asn}"), 20),
            Kind::Ibgp => (format!("bgp-{asn}"), 200),
            k => panic!("{}: an IPv6 route of the kind {k:?}", dev.name),
        };
        let own = dev
            .ifaces
            .iter()
            .find(|i| Some(i.name.as_str()) == r.paths[0].iface.as_deref())
            .and_then(|i| m.iface(i))
            .map(|x| x.0);
        let paths: Vec<Value> = r
            .paths
            .iter()
            .map(|p| {
                let nh = match p.next_hop {
                    Some(n) => m.addr(n).expect("a next hop of the underlay"),
                    None => own.expect("the address of the interface"),
                };
                let mut x = serde_json::Map::new();
                x.insert("ipnexthop".into(), json!(nh.to_string()));
                if let Some(i) = &p.iface {
                    x.insert("ifname".into(), json!(i));
                }
                x.insert("uptime".into(), json!("P41DT3H12M"));
                x.insert("pref".into(), json!(pref));
                x.insert("metric".into(), json!(r.metric));
                x.insert("clientname".into(), json!(name));
                x.insert("ubest".into(), json!("true"));
                Value::Object(x)
            })
            .collect();
        prefixes.push(json!({
            "ipprefix": format!("{a}/{l}"),
            "ucast-nhops": r.paths.len(),
            "mcast-nhops": 0,
            "attached": matches!(r.kind, Kind::Connected | Kind::Local),
            "TABLE_path": {"ROW_path": paths},
        }));
    }
    let table = |name: &str, rows: Vec<Value>| {
        json!({
            "vrf-name-out": name,
            "TABLE_addrf": {"ROW_addrf": [{"addrf": "ipv6", "TABLE_prefix": {"ROW_prefix": rows}}]},
        })
    };
    let mut vrfs = vec![table("default", prefixes), table("management", Vec::new())];
    vrfs.extend(
        dev.l3vnis
            .iter()
            .map(|(name, _, _)| table(name, Vec::new())),
    );
    pretty(&json!({"TABLE_vrf": {"ROW_vrf": vrfs}}))
}

/// The answer of `show ipv6 neighbor vrf all | json`: the far end of each
/// fabric link.
pub fn neighbors(m: &Map, t: &Tables, d: usize) -> String {
    let adj: Vec<Value> = t.arp[d]
        .iter()
        .filter(|a| !a.own && m.links.contains(&a.ip))
        .map(|a| {
            json!({
                "intf-out": a.iface,
                "ipv6-addr": link(a.ip).to_string(),
                "time-stamp": "00:04:12",
                "mac": dotted(a.mac),
                "pref": "50",
                "owner": "icmpv6",
            })
        })
        .collect();
    pretty(&json!({"TABLE_vrf": {"ROW_vrf": [{
        "vrf-name-out": "default",
        "TABLE_afi": {"ROW_afi": [{
            "afi": "ipv6",
            "count": adj.len(),
            "TABLE_adj": {"ROW_adj": adj},
        }]},
    }]}}))
}

/// A table of an IPv6 neighbour of the default VRF: the paths of the table
/// of its IPv4 session whose prefix has an IPv6 prefix.
pub fn bgp_table(m: &Map, paths: &[Path]) -> String {
    let mut by: BTreeMap<(Ipv6Addr, u8), Vec<&Path>> = BTreeMap::new();
    for p in paths {
        if let Some(k) = m.prefix(p.prefix) {
            by.entry(k).or_default().push(p);
        }
    }
    if by.is_empty() {
        return "{}\n".to_string();
    }
    let rows: Vec<Value> = by
        .iter()
        .map(|((a, l), ps)| {
            let list: Vec<Value> = ps
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let nh = if p.next_hop.is_unspecified() {
                        Ipv6Addr::UNSPECIFIED
                    } else {
                        m.addr(p.next_hop).expect("a next hop of the underlay")
                    };
                    json!({
                        "pathnr": i.to_string(),
                        "ipnexthop": nh.to_string(),
                        "aspath": p.as_path.iter().map(ToString::to_string).collect::<Vec<_>>().join(" "),
                        "origin": p.origin.to_string(),
                        "localpref": p.local_pref.unwrap_or(100).to_string(),
                        "metric": p.med.map(|m| m.to_string()).unwrap_or_default(),
                        "weight": p.weight.to_string(),
                        "best": p.best.to_string(),
                    })
                })
                .collect();
            json!({
                "ipprefix": format!("{a}/{l}"),
                "TABLE_path": {"ROW_path": list},
            })
        })
        .collect();
    pretty(&json!({
        "TABLE_vrf": {"ROW_vrf": [{
            "vrf-name-out": "default",
            "TABLE_afi": {"ROW_afi": [{
                "afi": "2",
                "TABLE_safi": {"ROW_safi": [{
                    "safi": "1",
                    "af-name": "IPv6 Unicast",
                    "TABLE_prefix": {"ROW_prefix": rows},
                }]},
            }]},
        }]},
    }))
}
