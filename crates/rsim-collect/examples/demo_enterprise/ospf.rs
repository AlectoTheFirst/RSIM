//! The OSPF link-state database of each OSPF router of the demo estate, in
//! area 0 of the default VRF, and its OSPF sections in the formats that the
//! NX-OS, IOS-XE and IOS-XR readers of `rsim-ingest` read.
//!
//! An OSPF interface is an interface with `ospf` in the default VRF: on
//! NX-OS a routed port or a loopback. Its cost is `ospf_cost`. A routed
//! port of NX-OS and IOS-XE and each port of IOS-XR other than a loopback
//! is point-to-point. An IOS-XE SVI is a broadcast segment whose designated
//! router is elected from eligible participants. A loopback is a stub link of its /32. A
//! passive interface is a stub link of its network. The secondary address
//! of a loopback is a stub link of its /32 with the cost 1. A router of the
//! internet edge originates the default route as an external LSA of type 2
//! with the metric 1. A router with `ospf_redistribute_bgp` originates an
//! external LSA of type 2 with the metric 1 for each prefix of its eBGP
//! routes in the default VRF. The database of a router holds the LSAs of
//! the routers that its adjacencies reach.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write;
use std::net::Ipv4Addr;

use serde_json::{Value, json};

use super::model::*;

const AGE: u32 = 100;
const SEQ: u32 = 0x8000_0001;
const BACKBONE: &str = "0.0.0.0";
/// The metric of a route that IOS-XR redistributes from BGP with no metric
/// in the statement.
const BGP_METRIC: u32 = 1;

/// The prefixes that each router with `ospf_redistribute_bgp` redistributes
/// from BGP, by device index.
pub type Redistributed = BTreeMap<usize, Vec<(Ipv4Addr, u8)>>;

/// The prefixes of the eBGP routes of the default VRF of `ribs` of each
/// router with `ospf_redistribute_bgp`, other than the default route.
/// IOS-XR redistributes an iBGP route only with `bgp
/// redistribute-internal`.
pub fn redistributed(e: &Estate, ribs: &[Vec<super::route::Route>]) -> Redistributed {
    let mut out = Redistributed::new();
    for (d, dev) in e.devs.iter().enumerate() {
        if !dev.ospf_redistribute_bgp {
            continue;
        }
        let mut list: Vec<(Ipv4Addr, u8)> = ribs[d]
            .iter()
            .filter(|r| r.vrf == "default" && r.kind == super::route::Kind::Ebgp && r.prefix.1 > 0)
            .map(|r| r.prefix)
            .collect();
        list.sort();
        list.dedup();
        out.insert(d, list);
    }
    out
}

/// An AS-external LSA of type 2.
#[derive(Clone, Debug)]
struct AsExternal {
    adv: Ipv4Addr,
    net: Ipv4Addr,
    len: u8,
    metric: u32,
    tag: u32,
}

/// A link of a router LSA.
#[derive(Clone, Debug)]
enum Link {
    P2p {
        nbr: Ipv4Addr,
        own: Ipv4Addr,
        metric: u32,
    },
    Transit {
        dr: Ipv4Addr,
        own: Ipv4Addr,
        metric: u32,
    },
    Stub {
        net: Ipv4Addr,
        len: u8,
        metric: u32,
    },
}

/// A network LSA of a broadcast segment.
#[derive(Clone, Debug)]
struct Network {
    dr: Ipv4Addr,
    adv: Ipv4Addr,
    len: u8,
    attached: Vec<Ipv4Addr>,
}

/// An OSPF interface of a router.
#[derive(Clone, Debug)]
struct OIface {
    name: String,
    addr: Ipv4Addr,
    len: u8,
    cost: u32,
    p2p: bool,
    loopback: bool,
    passive: bool,
    ip_mtu: u16,
    priority: u8,
    joined: u8,
}

/// Startup order, priority and router ID determine which eligible
/// routers fill the two vacancies. Late arrivals cannot displace them.
struct Election {
    dr: Option<usize>,
    bdr: Option<usize>,
    p2p: bool,
}

impl Election {
    fn new(members: &[(usize, OIface)], rids: &BTreeMap<usize, Ipv4Addr>) -> Self {
        let mut eligible: Vec<_> = members
            .iter()
            .filter(|(_, i)| !i.p2p && i.priority != 0)
            .collect();
        eligible.sort_by_key(|(x, i)| (i.joined, std::cmp::Reverse((i.priority, rids[x]))));
        Self {
            dr: eligible.first().map(|(x, _)| *x),
            bdr: eligible.get(1).map(|(x, _)| *x),
            p2p: members.len() == 2 && members.iter().all(|(_, i)| i.p2p),
        }
    }

    /// Fresh exchange without an MTU-ignore override.
    fn full(&self, x: usize, i: &OIface, y: usize, j: &OIface) -> bool {
        x != y
            && i.ip_mtu == j.ip_mtu
            && (self.p2p
                || [self.dr, self.bdr]
                    .iter()
                    .any(|d| *d == Some(x) || *d == Some(y)))
    }
}

/// The OSPF state of one router.
pub struct Ospf {
    rid: Ipv4Addr,
    ifaces: Vec<OIface>,
    /// The router ID, the address, the interface and the state word of each
    /// neighbour.
    neighbors: Vec<(Ipv4Addr, Ipv4Addr, String, &'static str, u8)>,
    routers: BTreeMap<Ipv4Addr, Vec<Link>>,
    networks: Vec<Network>,
    /// The AS-external LSAs in the order of the prefix and the advertising
    /// router.
    externals: Vec<AsExternal>,
}

fn router_id(dev: &Dev) -> Option<Ipv4Addr> {
    match dev.os {
        Os::Iosxe => dev
            .ifaces
            .iter()
            .find(|i| i.name == "Loopback0")
            .and_then(|i| i.addr)
            .map(|a| a.0),
        _ => dev.bgp.as_ref().map(|b| b.router_id),
    }
}

fn ospf_ifaces(dev: &Dev) -> Vec<OIface> {
    dev.ifaces
        .iter()
        .filter(|i| i.up && i.ospf && i.vrf == "default")
        .filter(|i| dev.os != Os::Nxos || matches!(i.mode, Mode::Routed | Mode::Loopback))
        .filter_map(|i| {
            let (addr, len) = i.addr?;
            let loopback = i.mode == Mode::Loopback;
            let p2p = !loopback
                && match dev.os {
                    Os::Nxos | Os::Iosxe => i.mode == Mode::Routed,
                    Os::Iosxr => true,
                };
            Some(OIface {
                name: i.name.clone(),
                addr,
                len,
                cost: i.ospf_cost,
                p2p,
                loopback,
                passive: i.ospf_passive,
                ip_mtu: i.ip_mtu,
                priority: i.ospf_priority,
                joined: i.joined,
            })
        })
        .collect()
}

/// The OSPF state of the router `d`, or `None` for a device with no OSPF.
pub fn of(e: &Estate, d: usize, redistributed: &Redistributed) -> Option<Ospf> {
    let mut rids: BTreeMap<usize, Ipv4Addr> = BTreeMap::new();
    let mut ifaces: BTreeMap<usize, Vec<OIface>> = BTreeMap::new();
    for (x, dev) in e.devs.iter().enumerate() {
        let list = ospf_ifaces(dev);
        if let (false, Some(rid)) = (list.is_empty(), router_id(dev)) {
            rids.insert(x, rid);
            ifaces.insert(x, list);
        }
    }
    rids.get(&d)?;
    let mut segments: BTreeMap<(Ipv4Addr, u8), Vec<(usize, OIface)>> = BTreeMap::new();
    for (x, list) in &ifaces {
        for i in list.iter().filter(|i| !i.loopback && !i.passive) {
            segments
                .entry((network(i.addr, i.len), i.len))
                .or_default()
                .push((*x, i.clone()));
        }
    }
    let mut routers: BTreeMap<usize, Vec<Link>> = BTreeMap::new();
    let mut networks = Vec::new();
    let mut adjacent: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for ((net, len), members) in &segments {
        let election = Election::new(members, &rids);
        let dr = members.iter().find(|(x, _)| Some(*x) == election.dr);
        for (x, i) in members {
            let others: Vec<&(usize, OIface)> = members
                .iter()
                .filter(|(y, j)| election.full(*x, i, *y, j))
                .collect();
            let links = routers.entry(*x).or_default();
            if others.is_empty() {
                links.push(Link::Stub {
                    net: *net,
                    len: *len,
                    metric: i.cost,
                });
                continue;
            }
            adjacent
                .entry(*x)
                .or_default()
                .extend(others.iter().map(|(y, _)| *y));
            if election.p2p {
                links.push(Link::P2p {
                    nbr: rids[&others[0].0],
                    own: i.addr,
                    metric: i.cost,
                });
                links.push(Link::Stub {
                    net: *net,
                    len: *len,
                    metric: i.cost,
                });
            } else {
                links.push(Link::Transit {
                    dr: dr.expect("broadcast segment has an eligible router").1.addr,
                    own: i.addr,
                    metric: i.cost,
                });
            }
        }
        if let Some((at, i)) = dr {
            let mut attached: Vec<Ipv4Addr> = members
                .iter()
                .filter(|(y, j)| *y == *at || election.full(*at, i, *y, j))
                .map(|(x, _)| rids[x])
                .collect();
            if attached.len() < 2 {
                continue;
            }
            attached.sort();
            attached.dedup();
            networks.push(Network {
                dr: i.addr,
                adv: rids[at],
                len: *len,
                attached,
            });
        }
    }
    for (x, list) in &ifaces {
        for i in list.iter().filter(|i| i.loopback) {
            routers.entry(*x).or_default().push(Link::Stub {
                net: i.addr,
                len: 32,
                metric: i.cost,
            });
        }
        for i in e.devs[*x]
            .ifaces
            .iter()
            .filter(|i| i.vrf == "default" && i.mode != Mode::Mgmt)
        {
            let links = routers.entry(*x).or_default();
            if let Some(o) = list.iter().find(|o| o.passive && o.name == i.name) {
                links.push(Link::Stub {
                    net: network(o.addr, o.len),
                    len: o.len,
                    metric: o.cost,
                });
            }
            if let (Some((a, l)), true) = (i.secondary, list.iter().any(|o| o.name == i.name)) {
                links.push(Link::Stub {
                    net: network(a, l),
                    len: l,
                    metric: 1,
                });
            }
        }
    }
    let mut reach = BTreeSet::from([d]);
    let mut queue = VecDeque::from([d]);
    while let Some(x) = queue.pop_front() {
        for y in adjacent.get(&x).into_iter().flatten() {
            if reach.insert(*y) {
                queue.push_back(*y);
            }
        }
    }
    let in_area: BTreeSet<Ipv4Addr> = reach.iter().map(|x| rids[x]).collect();
    let mut externals = Vec::new();
    for x in &reach {
        if e.devs[*x].role == Role::Inet || e.devs[*x].ospf_default {
            externals.push(AsExternal {
                adv: rids[x],
                net: Ipv4Addr::UNSPECIFIED,
                len: 0,
                metric: 1,
                tag: 0,
            });
        }
        for (net, len) in redistributed.get(x).into_iter().flatten() {
            externals.push(AsExternal {
                adv: rids[x],
                net: *net,
                len: *len,
                metric: BGP_METRIC,
                tag: 0,
            });
        }
    }
    externals.sort_by_key(|x| (x.net, x.len, x.adv));
    let own = &ifaces[&d];
    let mut neighbors = Vec::new();
    for i in own.iter().filter(|i| !i.loopback && !i.passive) {
        let seg = &segments[&(network(i.addr, i.len), i.len)];
        let election = Election::new(seg, &rids);
        for (y, j) in seg.iter().filter(|(y, _)| *y != d) {
            let state = if !election.full(d, i, *y, j) {
                if i.ip_mtu != j.ip_mtu {
                    "EXSTART/-"
                } else {
                    "2WAY/DROTHER"
                }
            } else if election.p2p {
                "FULL/  -"
            } else if Some(*y) == election.dr {
                "FULL/DR"
            } else if Some(*y) == election.bdr {
                "FULL/BDR"
            } else {
                "FULL/DROTHER"
            };
            neighbors.push((rids[y], j.addr, i.name.clone(), state, j.priority));
        }
    }
    Some(Ospf {
        rid: rids[&d],
        ifaces: own.clone(),
        neighbors,
        routers: reach
            .iter()
            .map(|x| (rids[x], routers.get(x).cloned().unwrap_or_default()))
            .collect(),
        networks: networks
            .into_iter()
            .filter(|n| in_area.contains(&n.adv))
            .collect(),
        externals,
    })
}

fn mask(len: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0))
}

// NX-OS: `| json` for all VRFs, the process `UNDERLAY`.

fn nx_ctx(extra: Value) -> String {
    let mut ctx = json!({"ptag": "UNDERLAY", "cname": "default"});
    if let (Value::Object(c), Value::Object(x)) = (&mut ctx, extra) {
        c.extend(x);
    }
    super::nxos::pretty(&json!({"TABLE_ctx": {"ROW_ctx": [ctx]}}))
}

fn nx_head(lsid: Ipv4Addr, adv: Ipv4Addr) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("lsid".into(), json!(lsid.to_string()));
    m.insert("advrouter".into(), json!(adv.to_string()));
    m.insert("seqno".into(), json!(format!("{SEQ:#010x}")));
    m.insert("age".into(), json!(AGE.to_string()));
    m
}

fn nx_area(lsas: Vec<Value>) -> Value {
    json!({"TABLE_area": {"ROW_area": [{"aid": BACKBONE, "TABLE_lsdb": {"ROW_lsdb": lsas}}]}})
}

/// The OSPF sections of an NX-OS switch. A switch with no OSPF, and each
/// OSPFv3 section, has the answer of a feature that is not on.
pub fn nxos(
    e: &Estate,
    d: usize,
    redistributed: &Redistributed,
    out: &mut BTreeMap<&'static str, String>,
) {
    let no = super::nxos::NO_FEATURE;
    for n in rsim_collect::ospf::V3 {
        out.insert(n, no.to_string());
    }
    let Some(o) = of(e, d, redistributed) else {
        for n in rsim_collect::ospf::V2 {
            out.insert(n, no.to_string());
        }
        return;
    };
    out.insert(
        "ospf",
        nx_ctx(json!({"rid": o.rid.to_string(), "TABLE_area": {"ROW_area": [{"aid": BACKBONE}]}})),
    );
    let intf: Vec<Value> = o
        .ifaces
        .iter()
        .map(|i| {
            json!({"ifname": i.name, "addr": i.addr.to_string(), "masklen": i.len.to_string(),
                   "area": BACKBONE, "cost": i.cost.to_string()})
        })
        .collect();
    out.insert(
        "ospf_interfaces",
        nx_ctx(json!({"TABLE_intf": {"ROW_intf": intf}})),
    );
    let nbr: Vec<Value> = o
        .neighbors
        .iter()
        .map(|(r, a, i, state, _)| {
            json!({"rid": r.to_string(), "addr": a.to_string(), "intf": i, "state": state.split('/').next()})
        })
        .collect();
    out.insert(
        "ospf_neighbors",
        nx_ctx(json!({"TABLE_nbr": {"ROW_nbr": nbr}})),
    );
    let routers: Vec<Value> = o
        .routers
        .iter()
        .map(|(rid, links)| {
            let mut m = nx_head(*rid, *rid);
            let rows: Vec<Value> = links
                .iter()
                .map(|l| match l {
                    Link::P2p { nbr, own, metric } => json!({"type": "p2p", "id": nbr.to_string(),
                        "data": own.to_string(), "metric": metric.to_string()}),
                    Link::Transit { dr, own, metric } => {
                        json!({"type": "transit", "id": dr.to_string(),
                        "data": own.to_string(), "metric": metric.to_string()})
                    }
                    Link::Stub { net, len, metric } => {
                        json!({"type": "stub", "id": net.to_string(),
                        "data": mask(*len).to_string(), "metric": metric.to_string()})
                    }
                })
                .collect();
            m.insert("TABLE_link".into(), json!({"ROW_link": rows}));
            Value::Object(m)
        })
        .collect();
    out.insert("ospf_lsdb_router", nx_ctx(nx_area(routers)));
    let nets: Vec<Value> = o
        .networks
        .iter()
        .map(|n| {
            let mut m = nx_head(n.dr, n.adv);
            m.insert("netmask".into(), json!(mask(n.len).to_string()));
            let rtr: Vec<Value> = n
                .attached
                .iter()
                .map(|r| json!({"rtr": r.to_string()}))
                .collect();
            m.insert("TABLE_rtr".into(), json!({"ROW_rtr": rtr}));
            Value::Object(m)
        })
        .collect();
    out.insert("ospf_lsdb_network", nx_ctx(nx_area(nets)));
    for n in [
        "ospf_lsdb_summary",
        "ospf_lsdb_asbr_summary",
        "ospf_lsdb_nssa_external",
    ] {
        out.insert(n, nx_ctx(nx_area(Vec::new())));
    }
    let ext: Vec<Value> = o
        .externals
        .iter()
        .map(|x| {
            let mut m = nx_head(x.net, x.adv);
            m.insert("netmask".into(), json!(mask(x.len).to_string()));
            m.insert("metric".into(), json!(x.metric.to_string()));
            m.insert("metrictype".into(), json!("2"));
            m.insert("tag".into(), json!(x.tag.to_string()));
            m.insert("fwdaddr".into(), json!("0.0.0.0"));
            Value::Object(m)
        })
        .collect();
    out.insert(
        "ospf_lsdb_external",
        nx_ctx(json!({"TABLE_lsdb": {"ROW_lsdb": ext}})),
    );
}

// IOS-XE and IOS-XR: the text of `show ip ospf ...` and `show ospf ...`.

/// Encode the OSPFv2 bodies (RFC 2328, appendix A.4) before displaying
/// their length and Fletcher checksum. Each router link has zero TOS metrics.
enum LsaBody<'a> {
    Router(&'a [Link], bool),
    Network(&'a Network),
    External(&'a AsExternal),
}

impl LsaBody<'_> {
    fn encode(&self, lsid: Ipv4Addr, adv: Ipv4Addr) -> Vec<u8> {
        // The age is excluded from the checksum. These demo routers
        // support external routing and demand circuits (E and DC).
        let mut bytes = vec![0, 0, 0x22, 0];
        bytes.extend(lsid.octets());
        bytes.extend(adv.octets());
        bytes.extend(SEQ.to_be_bytes());
        bytes.extend([0; 4]);
        match self {
            Self::Router(links, asbr) => {
                bytes[3] = 1;
                bytes.extend([if *asbr { 2 } else { 0 }, 0]);
                bytes.extend(u16::try_from(links.len()).unwrap().to_be_bytes());
                for link in *links {
                    let (id, data, kind, metric) = match *link {
                        Link::P2p { nbr, own, metric } => (nbr, own, 1, metric),
                        Link::Transit { dr, own, metric } => (dr, own, 2, metric),
                        Link::Stub { net, len, metric } => (net, mask(len), 3, metric),
                    };
                    bytes.extend(id.octets());
                    bytes.extend(data.octets());
                    bytes.extend([kind, 0]);
                    bytes.extend(u16::try_from(metric).expect("OSPFv2 cost").to_be_bytes());
                }
            }
            Self::Network(n) => {
                bytes[3] = 2;
                bytes.extend(mask(n.len).octets());
                for r in &n.attached {
                    bytes.extend(r.octets());
                }
            }
            Self::External(x) => {
                bytes[3] = 5;
                bytes.extend(mask(x.len).octets());
                bytes.extend((0x8000_0000 | x.metric).to_be_bytes());
                bytes.extend([0; 4]);
                bytes.extend(x.tag.to_be_bytes());
            }
        }
        let length = u16::try_from(bytes.len()).expect("OSPFv2 LSA length");
        bytes[18..20].copy_from_slice(&length.to_be_bytes());
        bytes[..2].copy_from_slice(&u16::try_from(AGE).unwrap().to_be_bytes());
        let (mut sum, mut weighted) = (0, 0);
        for b in &bytes[2..] {
            sum = (sum + i32::from(*b)) % 255;
            weighted = (weighted + sum) % 255;
        }
        let x = ((i32::from(length) - 17) * sum - weighted - 1).rem_euclid(255) + 1;
        let y = (-sum - x - 1).rem_euclid(255) + 1;
        bytes[16] = u8::try_from(x).unwrap();
        bytes[17] = u8::try_from(y).unwrap();
        bytes
    }
}

fn lsa_head(
    s: &mut String,
    kind: &str,
    lsid: Ipv4Addr,
    adv: Ipv4Addr,
    suffix: &str,
    body: LsaBody<'_>,
) {
    let bytes = body.encode(lsid, adv);
    let checksum = u16::from_be_bytes([bytes[16], bytes[17]]);
    let length = bytes.len();
    let _ = writeln!(
        s,
        "  LS age: {AGE}\n  Options: (No TOS-capability, External, DC)\n  LS Type: {kind}\n  Link State ID: {lsid}{suffix}\n  \
         Advertising Router: {adv}\n  LS Seq Number: {SEQ:X}\n  Checksum: 0x{checksum:04X}\n  Length: {length}"
    );
}

fn header(stamp: &str, o: &Ospf, process: &str, title: &str) -> String {
    let mut s = String::from(stamp);
    let _ = writeln!(
        s,
        "\n            OSPF Router with ID ({}) (Process ID {process})\n\n                {title} (Area 0)\n",
        o.rid
    );
    s
}

/// The OSPF sections of an IOS-XE or IOS-XR router. `stamp` is the time
/// line before each IOS-XR answer. A router with no OSPF answers each
/// command with the stamp alone, as does each OSPFv3 command.
pub fn cisco(
    e: &Estate,
    d: usize,
    stamp: &str,
    process: &str,
    redistributed: &Redistributed,
    out: &mut BTreeMap<&'static str, String>,
) {
    for n in rsim_collect::ospf::V3 {
        out.insert(n, stamp.to_string());
    }
    let Some(o) = of(e, d, redistributed) else {
        for n in rsim_collect::ospf::V2 {
            out.insert(n, stamp.to_string());
        }
        return;
    };
    let mut p = String::from(stamp);
    let _ = writeln!(
        p,
        " Routing Process \"ospf {process}\" with ID {}\n Supports only single TOS(TOS0) routes\n \
         Area BACKBONE(0)\n    Number of interfaces in this area is {}\n",
        o.rid,
        o.ifaces.len()
    );
    out.insert("ospf", p);
    let mut s = String::from(stamp);
    for i in &o.ifaces {
        let kind = if i.loopback {
            "LOOPBACK"
        } else if i.p2p {
            "POINT_TO_POINT"
        } else {
            "BROADCAST"
        };
        let _ = writeln!(
            s,
            "{} is up, line protocol is up\n  Internet Address {}/{}, Area 0, Attached via Interface Enable\n  \
             Process ID {process}, Router ID {}, Network Type {kind}, Cost: {}",
            i.name, i.addr, i.len, o.rid, i.cost
        );
    }
    out.insert("ospf_interfaces", s);
    let mut s = String::from(stamp);
    s.push_str("Neighbor ID     Pri   State           Dead Time   Address         Interface\n");
    for (r, a, i, state, priority) in &o.neighbors {
        let _ = writeln!(
            s,
            "{r:<15} {priority:>3}   {state:<15} 00:00:35    {a:<15} {i}"
        );
    }
    out.insert("ospf_neighbors", s);
    let mut s = header(stamp, &o, process, "Router Link States");
    for (rid, links) in &o.routers {
        let asbr = o.externals.iter().any(|x| x.adv == *rid);
        lsa_head(
            &mut s,
            "Router Links",
            *rid,
            *rid,
            "",
            LsaBody::Router(links, asbr),
        );
        let _ = writeln!(s, "  Number of Links: {}", links.len());
        for l in links {
            s.push('\n');
            let (desc, id, data, metric) = match l {
                Link::P2p { nbr, own, metric } => (
                    "another Router (point-to-point)\n     (Link ID) Neighboring Router ID:",
                    *nbr,
                    format!("(Link Data) Router Interface address: {own}"),
                    metric,
                ),
                Link::Transit { dr, own, metric } => (
                    "a Transit Network\n     (Link ID) Designated Router address:",
                    *dr,
                    format!("(Link Data) Router Interface address: {own}"),
                    metric,
                ),
                Link::Stub { net, len, metric } => (
                    "a Stub Network\n     (Link ID) Network/subnet number:",
                    *net,
                    format!("(Link Data) Network Mask: {}", mask(*len)),
                    metric,
                ),
            };
            let _ = writeln!(
                s,
                "    Link connected to: {desc} {id}\n     {data}\n      Number of MTID metrics: 0\n       TOS 0 Metrics: {metric}"
            );
        }
        s.push('\n');
    }
    out.insert("ospf_lsdb_router", s);
    let mut s = header(stamp, &o, process, "Net Link States");
    for n in &o.networks {
        lsa_head(
            &mut s,
            "Network Links",
            n.dr,
            n.adv,
            " (address of Designated Router)",
            LsaBody::Network(n),
        );
        let _ = writeln!(s, "  Network Mask: /{}", n.len);
        for r in &n.attached {
            let _ = writeln!(s, "        Attached Router: {r}");
        }
        s.push('\n');
    }
    out.insert("ospf_lsdb_network", s);
    out.insert(
        "ospf_lsdb_summary",
        header(stamp, &o, process, "Summary Net Link States"),
    );
    out.insert(
        "ospf_lsdb_asbr_summary",
        header(stamp, &o, process, "Summary ASB Link States"),
    );
    out.insert(
        "ospf_lsdb_nssa_external",
        header(stamp, &o, process, "Type-7 AS External Link States"),
    );
    let mut s = String::from(stamp);
    let _ = writeln!(
        s,
        "\n            OSPF Router with ID ({}) (Process ID {process})\n\n                Type-5 AS External Link States\n",
        o.rid
    );
    for x in &o.externals {
        lsa_head(
            &mut s,
            "AS External Link",
            x.net,
            x.adv,
            " (External Network Number )",
            LsaBody::External(x),
        );
        let _ = write!(
            s,
            "  Network Mask: /{}\n        Metric Type: 2 (Larger than any link state path)\n        MTID: 0\n        \
             Metric: {}\n        Forward Address: 0.0.0.0\n        External Route Tag: {}\n\n",
            x.len, x.metric, x.tag
        );
    }
    out.insert("ospf_lsdb_external", s);
}

/// The link-state database of a router for the OSPF calculation of
/// `rsim-routing`, in area 0 of the default VRF.
fn database(o: &Ospf) -> rsim_routing::ospf::Database {
    use rsim_routing::ospf::{
        BACKBONE, Body, Database, Interface, LinkKind, Lsa, LsaType, RouterLink, Version,
    };
    let span = rsim_core::SourceSpan::line("demo", 1);
    let mut db = Database::new(Version::V2, "default", "1");
    db.router_id = Some(o.rid);
    for i in &o.ifaces {
        db.interfaces.push(Interface {
            name: i.name.clone(),
            area: Some(BACKBONE),
            address: Some((std::net::IpAddr::V4(i.addr), Some(i.len))),
            prefixes: Vec::new(),
            extra_addresses: Vec::new(),
            interface_id: None,
            cost: Some(i.cost),
            span: span.clone(),
        });
    }
    let lsa = |lsa_type, lsid, adv_router, body| Lsa {
        lsa_type,
        area: Some(BACKBONE),
        lsid,
        adv_router,
        seq: Some(SEQ),
        checksum: None,
        generated: true,
        virtual_link_endpoint: false,
        age: Some(AGE),
        body,
        span: span.clone(),
    };
    for (rid, links) in &o.routers {
        let links = links
            .iter()
            .map(|l| {
                let (kind, id, data, metric) = match l {
                    Link::P2p { nbr, own, metric } => {
                        (LinkKind::PointToPoint, *nbr, Some(*own), *metric)
                    }
                    Link::Transit { dr, own, metric } => {
                        (LinkKind::Transit, *dr, Some(*own), *metric)
                    }
                    Link::Stub { net, len, metric } => {
                        (LinkKind::Stub, *net, Some(mask(*len)), *metric)
                    }
                };
                RouterLink {
                    kind,
                    id,
                    data,
                    metric,
                    interface_id: None,
                    neighbor_interface_id: None,
                }
            })
            .collect();
        db.insert(lsa(LsaType::Router, *rid, *rid, Body::Router { links }));
    }
    for n in &o.networks {
        db.insert(lsa(
            LsaType::Network,
            n.dr,
            n.adv,
            Body::Network {
                mask: Some(mask(n.len)),
                attached: n.attached.clone(),
            },
        ));
    }
    for x in &o.externals {
        db.insert(lsa(
            LsaType::External,
            x.net,
            x.adv,
            Body::External {
                prefix: rsim_core::Prefix::new(std::net::IpAddr::V4(x.net), x.len),
                metric: x.metric,
                metric_type: Some(2),
                forwarding: None,
                tag: Some(x.tag),
                p_bit: false,
            },
        ));
    }
    db
}

/// The OSPF routes of the router `d` from the calculation of `rsim-routing`
/// on its database, or `None` for a device with no OSPF. A route with no
/// next hop or that depends on a gap is left out.
pub fn routes(
    e: &Estate,
    d: usize,
    os: Os,
    redistributed: &Redistributed,
) -> Option<Vec<super::route::Route>> {
    use rsim_routing::Platform;
    use rsim_routing::ospf::{OspfProfile, PathType, compute};
    let o = of(e, d, redistributed)?;
    let platform = match os {
        Os::Nxos => Platform::Nxos,
        Os::Iosxe => Platform::Iosxe,
        Os::Iosxr => Platform::Iosxr,
    };
    let calc = compute(&database(&o), o.rid, &OspfProfile::of(platform));
    let mut out = Vec::new();
    for r in calc.routes.iter().filter(|r| r.unknown.is_none()) {
        let std::net::IpAddr::V4(net) = r.prefix.addr() else {
            continue;
        };
        let paths: Vec<super::route::Path> = r
            .next_hops
            .iter()
            .map(|h| super::route::Path {
                next_hop: match h.gateway {
                    std::net::IpAddr::V4(g) => Some(g),
                    std::net::IpAddr::V6(_) => None,
                },
                iface: h.interface.clone(),
                vxlan: None,
            })
            .collect();
        if paths.is_empty() {
            continue;
        }
        out.push(super::route::Route {
            vrf: "default".to_string(),
            prefix: (net, r.prefix.len()),
            kind: super::route::Kind::Ospf,
            external: matches!(r.path_type, PathType::External1 | PathType::External2),
            metric: r.metric,
            paths,
        });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::super::build;
    use super::*;

    fn valid_lsa(frame: &[u8]) -> bool {
        if frame.len() < 20
            || usize::from(u16::from_be_bytes([frame[18], frame[19]])) != frame.len()
        {
            return false;
        }
        let mut sums = (0usize, 0usize);
        for (index, b) in frame.iter().enumerate().skip(2) {
            sums.0 += usize::from(*b);
            sums.1 += (frame.len() - index) * usize::from(*b);
        }
        sums.0.is_multiple_of(255) && sums.1.is_multiple_of(255)
    }

    #[test]
    fn lsas_have_a_complete_length_and_a_valid_checksum() {
        let a = ip(10, 18, 255, 1);
        let b = ip(10, 18, 255, 2);
        let mut n = Network {
            dr: ip(10, 12, 250, 2),
            adv: b,
            len: 24,
            attached: vec![a, b],
        };
        let mut links = vec![
            Link::Stub {
                net: a,
                len: 32,
                metric: 1
            };
            6
        ];
        let x = AsExternal {
            adv: a,
            net: ip(0, 0, 0, 0),
            len: 0,
            metric: 1,
            tag: 0,
        };
        for (mut bytes, expected, kind) in [
            (LsaBody::Network(&n).encode(n.dr, b), 32, 2),
            (LsaBody::Router(&links, false).encode(a, a), 96, 1),
            (LsaBody::External(&x).encode(x.net, a), 36, 5),
        ] {
            assert_eq!(bytes.len(), expected);
            assert_eq!(bytes[3], kind);
            assert_eq!(&bytes[..2], &[0, 100]);
            assert_eq!(&bytes[12..16], &[0x80, 0, 0, 1]);
            assert!(valid_lsa(&bytes));
            bytes[16] ^= 1;
            assert!(!valid_lsa(&bytes));
            bytes[16] ^= 1;
            bytes[19] ^= 1;
            assert!(!valid_lsa(&bytes));
        }
        n.attached.push(ip(10, 18, 255, 3));
        assert_eq!(LsaBody::Network(&n).encode(n.dr, b).len(), 36);
        links[0] = Link::Stub {
            net: a,
            len: 32,
            metric: 200,
        };
        assert_eq!(LsaBody::Router(&links, false).encode(a, a).len(), 96);
        links.push(Link::P2p {
            nbr: b,
            own: a,
            metric: 10,
        });
        assert_eq!(LsaBody::Router(&links, false).encode(a, a).len(), 108);
    }

    fn iface<'a>(e: &'a mut Estate, d: usize, port: &str) -> &'a mut Iface {
        e.devs[d]
            .ifaces
            .iter_mut()
            .find(|i| i.name == port)
            .unwrap()
    }

    fn rendered(e: &Estate, d: usize) -> BTreeMap<&'static str, String> {
        let mut rows = BTreeMap::new();
        cisco(e, d, "", "1", &Redistributed::new(), &mut rows);
        rows
    }

    #[test]
    fn both_cores_agree_on_the_dr_backup_and_network_lsa() {
        let mut e = build::estate(1);
        let [a, b] = ["fra-core1", "fra-core2"]
            .map(|name| e.devs.iter().position(|d| d.name == name).unwrap());
        for (pri, joined, a_role, b_role, dr) in [
            (1, 0, "FULL/BDR", "FULL/DR", "10.12.250.2"),
            (0, 0, "FULL/DROTHER", "FULL/DR", "10.12.250.2"),
            (1, 1, "FULL/DR", "FULL/BDR", "10.12.250.1"),
            (1, 0, "FULL/BDR", "FULL/DR", "10.12.250.2"),
        ] {
            iface(&mut e, a, "Vlan900").ospf_priority = pri;
            iface(&mut e, b, "Vlan900").joined = joined;
            for (here, role) in [(a, b_role), (b, a_role)] {
                let rows = rendered(&e, here);
                assert!(
                    rows["ospf_neighbors"]
                        .lines()
                        .any(|line| line.ends_with("Vlan900") && line.contains(role))
                );
                let network = &rows["ospf_lsdb_network"];
                assert!(network.contains(&format!("Link State ID: {dr} ")));
                assert!(network.contains("Attached Router: 10.18.255.1"));
                assert!(network.contains("Attached Router: 10.18.255.2"));
                assert!(network.contains("Length: 32"));
            }
        }
    }

    #[test]
    fn xr_ethernet_includes_the_mac_header_in_the_mtu() {
        for (mut e, names, xe_port, xr_port) in [
            (
                build::estate(1),
                ["fra-core1", "fra-wan1"],
                "TenGigabitEthernet1/0/1",
                "TenGigE0/0/0/2",
            ),
            (
                super::super::global::estate(1),
                ["lon-core1", "ams-wan1"],
                "TenGigabitEthernet1/1/1",
                "TenGigE0/0/0/3",
            ),
        ] {
            let [xe, xr] = names.map(|name| e.devs.iter().position(|d| d.name == name).unwrap());
            assert_eq!(e.far(xe, xe_port), Some((xr, xr_port.into())));
            let baseline = super::super::route::tables(&e);
            for (ip_mtu, media, full) in
                [(1500, 1514, true), (9202, 9216, false), (1500, 1514, true)]
            {
                iface(&mut e, xr, xr_port).ip_mtu = ip_mtu;
                assert_eq!(e.devs[xr].iface(xr_port).xr_mtu(), media);
                let raw = super::super::iosxr::render(&e, &baseline, xr);
                let cfg = raw["config"]
                    .split_once(&format!("interface {xr_port}\n"))
                    .unwrap()
                    .1
                    .split("!\n")
                    .next()
                    .unwrap();
                assert!(cfg.contains(&format!(" mtu {media}\n")));
                let show = raw["interfaces"]
                    .split_once(&format!("{xr_port} is "))
                    .unwrap()
                    .1
                    .split("\n\n")
                    .next()
                    .unwrap();
                assert!(show.contains(&format!("MTU {media} bytes")));
                for (d, port) in [(xe, xe_port), (xr, xr_port)] {
                    let rows = rendered(&e, d);
                    let line = rows["ospf_neighbors"]
                        .lines()
                        .find(|l| l.ends_with(port))
                        .unwrap();
                    assert_eq!(line.contains("FULL/"), full, "{line}");
                    let paths = routes(&e, d, e.devs[d].os, &Redistributed::new()).unwrap();
                    assert_eq!(
                        paths
                            .iter()
                            .flat_map(|r| &r.paths)
                            .any(|p| p.iface.as_deref() == Some(port)),
                        full
                    );
                }
            }
        }
    }
}
