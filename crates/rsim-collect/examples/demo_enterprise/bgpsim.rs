//! The BGP calculation of the demo estate, from the BGP config of the
//! model and the routes of the other protocols.
//!
//! A speaker is one VRF of a device with BGP. Each speaker originates the
//! routes of its `redistribute` statements, selects the best path of each
//! prefix by the decision steps of Cisco document 13753, and sends it to
//! its neighbours. The rounds repeat until no best path changes.
//!
//! - A WAN router redistributes its connected and static routes, with the
//!   MED 0, and its installed OSPF routes of no AS-external LSA, with the
//!   OSPF metric as the MED. A leaf redistributes the connected routes of
//!   its tenant VRF with the MED 0. A redistributed path has the origin
//!   `?` and the weight 32768.
//! - A leaf sends the best paths of its tenant VRF that it originates or
//!   learns over eBGP to the spines as EVPN IP prefix routes, with its
//!   tunnel end as the next hop. A spine reflects them to the other
//!   leaves. A leaf selects 1 path of each route distinguisher, that is
//!   each originating leaf, and imports it into the tenant VRF as an iBGP
//!   path.
//! - A path is not valid when its next hop is an address of the speaker
//!   or does not resolve in the routes of the other protocols. Its IGP cost
//!   is the metric of the route that resolves the next hop.
//! - An eBGP send prepends the AS, sets the next hop to the local address
//!   and removes the local preference, and the MED of a path that the
//!   speaker does not originate. An iBGP send of a WAN router sets the next
//!   hop to its loopback. A path is not sent back to its neighbour, an
//!   iBGP path is sent to an iBGP neighbour only by a reflector, and a path
//!   whose AS path holds the AS of an eBGP neighbour is not sent to it.
//! - IOS-XR and NX-OS compare the MED in groups of 1 neighbour AS. The
//!   steps after the IGP cost compare the router ID, the ORIGINATOR_ID in
//!   place of the router ID of a reflected path, the length of the cluster
//!   list and the neighbour address. A real router compares the age of 2
//!   eBGP paths before the router ID, so the collected best flag of such a
//!   tie is one of the possible choices.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use super::model::*;
use super::route::{Kind, Route};

/// The VRF of the EVPN table of a speaker.
const EVPN: &str = "evpn";

/// An EVPN route by its originating leaf and its prefix.
type EvpnKey = (Ipv4Addr, (Ipv4Addr, u8));

/// A BGP path at a speaker.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rx {
    pub prefix: (Ipv4Addr, u8),
    /// The next hop, `None` for a path that the speaker originates.
    pub next_hop: Option<Ipv4Addr>,
    pub as_path: Vec<u32>,
    pub origin: char,
    pub med: Option<u32>,
    pub local_pref: Option<u32>,
    pub weight: u32,
    /// The neighbour that sent the path, `None` for an originated path.
    pub from: Option<Ipv4Addr>,
    pub ebgp: bool,
    /// The router ID of the neighbour that sent the path.
    pub router_id: Ipv4Addr,
    pub originator: Option<Ipv4Addr>,
    pub cluster: Vec<Ipv4Addr>,
    /// The originating leaf of an EVPN path, by its router ID.
    pub rd: Option<Ipv4Addr>,
    /// The path is imported from EVPN into the tenant VRF.
    pub imported: bool,
}

/// One neighbour of a speaker.
#[derive(Clone, Debug)]
struct Nb {
    addr: Ipv4Addr,
    remote_as: u32,
    /// The speaker of the far end and the address of this speaker at the
    /// far end.
    far: Option<(usize, Ipv4Addr)>,
    ibgp: bool,
    /// The neighbour is a route-reflector client of this speaker.
    client: bool,
    evpn: bool,
    up: bool,
}

/// One VRF of a device with BGP.
#[derive(Clone, Debug)]
struct Speaker {
    d: usize,
    vrf: String,
    asn: u32,
    rid: Ipv4Addr,
    nbs: Vec<Nb>,
}

/// The BGP state of the estate.
#[derive(Clone, Debug, Default)]
pub struct Bgp {
    /// The paths that each speaker receives from each neighbour, by device,
    /// VRF and neighbour address.
    pub received: BTreeMap<(usize, String, Ipv4Addr), Vec<Rx>>,
    /// The paths that each speaker sends to each neighbour.
    pub sent: BTreeMap<(usize, String, Ipv4Addr), Vec<Rx>>,
    /// The best path of each prefix of each speaker, by device and VRF.
    pub best: BTreeMap<(usize, String), BTreeMap<(Ipv4Addr, u8), Rx>>,
}

impl Bgp {
    /// True if `p` is the best path of its prefix at the VRF `vrf` of `d`.
    pub fn is_best(&self, d: usize, vrf: &str, p: &Rx) -> bool {
        self.best
            .get(&(d, vrf.to_string()))
            .and_then(|b| b.get(&p.prefix))
            .is_some_and(|b| b.from == p.from && b.next_hop == p.next_hop)
    }

    /// The BGP routes that the route table of `d` gets, before the
    /// selection between the protocols.
    pub fn routes(&self, e: &Estate, d: usize) -> Vec<Route> {
        let dev = &e.devs[d];
        let mut out = Vec::new();
        for ((x, vrf), table) in &self.best {
            if *x != d || vrf == EVPN {
                continue;
            }
            for p in table.values() {
                let Some(nh) = p.next_hop else {
                    continue;
                };
                let iface = dev
                    .ifaces
                    .iter()
                    .filter(|i| &i.vrf == vrf && i.mode != Mode::Mgmt)
                    .find(|i| i.addr.is_some_and(|(a, l)| network(a, l) == network(nh, l)))
                    .map(|i| i.name.clone());
                let vxlan = p
                    .imported
                    .then(|| dev.l3vni.as_ref().map(|x| x.1))
                    .flatten();
                out.push(Route {
                    vrf: vrf.clone(),
                    prefix: p.prefix,
                    kind: if p.ebgp { Kind::Ebgp } else { Kind::Ibgp },
                    external: false,
                    metric: p.med.unwrap_or(0),
                    paths: vec![super::route::Path {
                        next_hop: Some(nh),
                        iface: if p.imported { None } else { iface },
                        vxlan,
                    }],
                });
            }
        }
        out
    }
}

/// The device and the VRF of each address of an interface, a shared tunnel
/// end to the first device of its pair.
fn owners(e: &Estate) -> BTreeMap<Ipv4Addr, (usize, String)> {
    super::bgp::owners(e)
}

fn speakers(e: &Estate) -> Vec<Speaker> {
    let owners = owners(e);
    let mut out: Vec<Speaker> = Vec::new();
    for (d, dev) in e.devs.iter().enumerate() {
        let Some(b) = &dev.bgp else {
            continue;
        };
        let mut vrfs: BTreeSet<String> = b.neighbors.iter().map(|n| n.vrf.clone()).collect();
        if let Some((v, _, _)) = &dev.l3vni {
            vrfs.insert(v.clone());
        }
        if b.neighbors.iter().any(|n| n.evpn) {
            vrfs.insert(EVPN.to_string());
        }
        for vrf in vrfs {
            out.push(Speaker {
                d,
                vrf,
                asn: b.asn,
                rid: b.router_id,
                nbs: Vec::new(),
            });
        }
    }
    let index: BTreeMap<(usize, String), usize> = out
        .iter()
        .enumerate()
        .map(|(i, s)| ((s.d, s.vrf.clone()), i))
        .collect();
    for sp in &mut out {
        let (d, vrf) = (sp.d, sp.vrf.clone());
        let b = e.devs[d].bgp.as_ref().expect("a speaker has BGP");
        for n in &b.neighbors {
            let table = if n.evpn { EVPN } else { n.vrf.as_str() };
            if table != vrf {
                continue;
            }
            let far = owners.get(&n.addr).and_then(|(fd, fvrf)| {
                let fb = e.devs[*fd].bgp.as_ref()?;
                let back = fb.neighbors.iter().find(|m| {
                    m.evpn == n.evpn
                        && m.up
                        && owners
                            .get(&m.addr)
                            .is_some_and(|(x, xv)| *x == d && *xv == n.vrf)
                        && &m.vrf == fvrf
                })?;
                let ftable = if n.evpn { EVPN } else { fvrf.as_str() };
                let fi = *index.get(&(*fd, ftable.to_string()))?;
                Some((fi, back.addr))
            });
            sp.nbs.push(Nb {
                addr: n.addr,
                remote_as: n.remote_as,
                far,
                ibgp: n.remote_as == b.asn,
                client: n.rr_client,
                evpn: n.evpn,
                up: n.up,
            });
        }
    }
    out
}

/// The route of the longest prefix of `rib` in `vrf` that holds `a`.
fn lookup<'a>(rib: &'a [Route], vrf: &str, a: Ipv4Addr) -> Option<&'a Route> {
    rib.iter()
        .filter(|r| r.vrf == vrf && r.prefix.1 > 0 && network(a, r.prefix.1) == r.prefix.0)
        .max_by_key(|r| r.prefix.1)
}

/// The addresses of the interfaces of `d` in `vrf`, with the tunnel end.
fn own_addresses(e: &Estate, d: usize, vrf: &str) -> BTreeSet<Ipv4Addr> {
    let dev = &e.devs[d];
    let mut out: BTreeSet<Ipv4Addr> = dev
        .ifaces
        .iter()
        .filter(|i| i.vrf == vrf || vrf == EVPN)
        .flat_map(|i| i.addr.iter().chain(i.secondary.iter()).map(|x| x.0))
        .collect();
    out.extend(dev.vtep);
    out
}

/// The neighbour AS of a path for the MED step, `None` for a path of the
/// local AS.
fn neighbour_as(p: &Rx) -> Option<u32> {
    p.as_path.first().copied()
}

/// The order of 2 valid paths by the decision steps, with their IGP costs:
/// `Less` when `a` is better.
fn compare(a: &(Rx, u32), b: &(Rx, u32), med: bool) -> Ordering {
    let (x, cx) = a;
    let (y, cy) = b;
    let origin = |c: char| match c {
        'i' => 0,
        'e' => 1,
        _ => 2,
    };
    y.weight
        .cmp(&x.weight)
        .then(
            y.local_pref
                .unwrap_or(100)
                .cmp(&x.local_pref.unwrap_or(100)),
        )
        .then(y.from.is_none().cmp(&x.from.is_none()))
        .then(x.as_path.len().cmp(&y.as_path.len()))
        .then(origin(x.origin).cmp(&origin(y.origin)))
        .then(if med && neighbour_as(x) == neighbour_as(y) {
            x.med.unwrap_or(0).cmp(&y.med.unwrap_or(0))
        } else {
            Ordering::Equal
        })
        .then(y.ebgp.cmp(&x.ebgp))
        .then(cx.cmp(cy))
        .then(
            x.originator
                .unwrap_or(x.router_id)
                .cmp(&y.originator.unwrap_or(y.router_id)),
        )
        .then(x.cluster.len().cmp(&y.cluster.len()))
        .then(x.from.cmp(&y.from))
}

/// The best of `cands`: the best of each group of 1 neighbour AS, then the
/// best of those with no MED step.
fn select(cands: Vec<(Rx, u32)>) -> Option<Rx> {
    let mut groups: BTreeMap<Option<u32>, Vec<(Rx, u32)>> = BTreeMap::new();
    for c in cands {
        groups.entry(neighbour_as(&c.0)).or_default().push(c);
    }
    groups
        .into_values()
        .filter_map(|g| g.into_iter().min_by(|a, b| compare(a, b, true)))
        .min_by(|a, b| compare(a, b, false))
        .map(|(p, _)| p)
}

/// The paths that speaker `s` originates in its VRF, from the installed
/// routes `rib`.
fn originated(e: &Estate, s: &Speaker, rib: &[Route]) -> Vec<Rx> {
    let dev = &e.devs[s.d];
    let wan = dev.role == Role::Wan;
    let tenant = dev.l3vni.as_ref().is_some_and(|(v, _, _)| *v == s.vrf);
    if !(wan && s.vrf == "default") && !tenant {
        return Vec::new();
    }
    let mut out: Vec<Rx> = rib
        .iter()
        .filter(|r| r.vrf == s.vrf)
        .filter(|r| match r.kind {
            Kind::Connected => true,
            Kind::Static | Kind::Ospf => wan && !r.external,
            _ => false,
        })
        .map(|r| Rx {
            prefix: r.prefix,
            next_hop: None,
            as_path: Vec::new(),
            origin: '?',
            med: Some(if r.kind == Kind::Ospf { r.metric } else { 0 }),
            local_pref: None,
            weight: 32_768,
            from: None,
            ebgp: false,
            router_id: s.rid,
            originator: None,
            cluster: Vec::new(),
            rd: None,
            imported: false,
        })
        .collect();
    out.sort();
    out.dedup_by(|a, b| a.prefix == b.prefix);
    out
}

/// The path that speaker `s` sends to its neighbour `n` for its best path
/// `p`, with the local address `local`.
fn export(s: &Speaker, n: &Nb, local: Ipv4Addr, p: &Rx, vtep: Option<Ipv4Addr>) -> Option<Rx> {
    if !n.up || p.from == Some(n.addr) {
        return None;
    }
    let learned_ibgp = p.from.is_some() && !p.ebgp;
    if n.ibgp && learned_ibgp {
        let from_client = s.nbs.iter().any(|m| Some(m.addr) == p.from && m.client);
        if !from_client && !n.client {
            return None;
        }
    }
    let mut q = p.clone();
    q.weight = 0;
    q.imported = false;
    if n.ibgp {
        q.local_pref = Some(p.local_pref.unwrap_or(100));
        if learned_ibgp {
            q.originator = Some(p.originator.unwrap_or(p.router_id));
            q.cluster.insert(0, s.rid);
        } else if n.evpn {
            q.next_hop = vtep;
            q.rd = Some(s.rid);
        } else {
            q.next_hop = Some(local);
        }
    } else {
        if p.as_path.contains(&n.remote_as) {
            return None;
        }
        q.as_path.insert(0, s.asn);
        q.next_hop = Some(local);
        q.local_pref = None;
        if p.from.is_some() {
            q.med = None;
        }
        q.originator = None;
        q.cluster.clear();
        q.rd = None;
    }
    q.router_id = s.rid;
    q.from = Some(local);
    q.ebgp = !n.ibgp;
    Some(q)
}

/// The BGP state of the estate with the route tables `igp` of the other
/// protocols of each device, which resolve the next hops, and the installed
/// routes `rib`, which the `redistribute` statements read.
pub fn run(e: &Estate, igp: &[Vec<Route>], rib: &[Vec<Route>]) -> Bgp {
    let sp = speakers(e);
    let origins: Vec<Vec<Rx>> = sp.iter().map(|s| originated(e, s, &rib[s.d])).collect();
    let own: Vec<BTreeSet<Ipv4Addr>> = sp.iter().map(|s| own_addresses(e, s.d, &s.vrf)).collect();
    let tenant_of = |s: &Speaker| -> Option<usize> {
        let (v, _, _) = e.devs[s.d].l3vni.as_ref()?;
        sp.iter().position(|x| x.d == s.d && &x.vrf == v)
    };
    let evpn_of =
        |s: &Speaker| -> Option<usize> { sp.iter().position(|x| x.d == s.d && x.vrf == EVPN) };
    // The paths of each speaker from each neighbour, by neighbour address.
    let mut inbox: Vec<BTreeMap<Ipv4Addr, Vec<Rx>>> = vec![BTreeMap::new(); sp.len()];
    let mut best: Vec<BTreeMap<(Ipv4Addr, u8), Rx>> = vec![BTreeMap::new(); sp.len()];
    let mut evpn_best: Vec<BTreeMap<EvpnKey, Rx>> = vec![BTreeMap::new(); sp.len()];
    let mut rounds = 0;
    loop {
        rounds += 1;
        assert!(
            rounds < 200,
            "the BGP calculation of the demo does not converge"
        );
        // The selection of each speaker from the paths of the round before.
        let mut next_best = Vec::with_capacity(sp.len());
        let mut next_evpn = Vec::with_capacity(sp.len());
        for (i, s) in sp.iter().enumerate() {
            let resolve_vrf = if s.vrf == EVPN {
                "default"
            } else {
                s.vrf.as_str()
            };
            let cost = |p: &Rx, vrf: &str| -> Option<u32> {
                let Some(nh) = p.next_hop else {
                    return Some(0);
                };
                if own[i].contains(&nh) {
                    return None;
                }
                let r = lookup(&igp[s.d], vrf, nh)?;
                Some(match r.kind {
                    Kind::Connected | Kind::Local => 0,
                    _ => r.metric,
                })
            };
            if s.vrf == EVPN {
                let mut by: BTreeMap<EvpnKey, Vec<(Rx, u32)>> = BTreeMap::new();
                for p in inbox[i].values().flatten() {
                    if p.rd == Some(s.rid) || p.originator == Some(s.rid) {
                        continue;
                    }
                    if let (Some(rd), Some(c)) = (p.rd, cost(p, resolve_vrf)) {
                        by.entry((rd, p.prefix)).or_default().push((p.clone(), c));
                    }
                }
                next_evpn.push(
                    by.into_iter()
                        .filter_map(|(k, c)| select(c).map(|p| (k, p)))
                        .collect::<BTreeMap<_, _>>(),
                );
                next_best.push(BTreeMap::new());
                continue;
            }
            let mut by: BTreeMap<(Ipv4Addr, u8), Vec<(Rx, u32)>> = BTreeMap::new();
            for p in origins[i].iter().cloned() {
                by.entry(p.prefix).or_default().push((p, 0));
            }
            for p in inbox[i].values().flatten() {
                if let Some(c) = cost(p, resolve_vrf) {
                    by.entry(p.prefix).or_default().push((p.clone(), c));
                }
            }
            if tenant_of(s) == Some(i)
                && let Some(ev) = evpn_of(s)
            {
                for p in evpn_best[ev].values() {
                    let mut q = p.clone();
                    q.imported = true;
                    if let Some(c) = cost(&q, "default") {
                        by.entry(q.prefix).or_default().push((q, c));
                    }
                }
            }
            next_best.push(
                by.into_iter()
                    .filter_map(|(k, c)| select(c).map(|p| (k, p)))
                    .collect::<BTreeMap<_, _>>(),
            );
            next_evpn.push(BTreeMap::new());
        }
        // The sends of each speaker from its new selection.
        let mut next_inbox: Vec<BTreeMap<Ipv4Addr, Vec<Rx>>> = vec![BTreeMap::new(); sp.len()];
        for (i, s) in sp.iter().enumerate() {
            let vtep = e.devs[s.d].vtep;
            let paths: Vec<Rx> = if s.vrf == EVPN {
                let mut v: Vec<Rx> = next_evpn[i].values().cloned().collect();
                if let Some(t) = tenant_of(s) {
                    v.extend(
                        next_best[t]
                            .values()
                            .filter(|p| !p.imported && (p.from.is_none() || p.ebgp))
                            .cloned(),
                    );
                }
                v
            } else {
                next_best[i].values().cloned().collect()
            };
            for n in &s.nbs {
                let Some((fi, local)) = n.far else {
                    continue;
                };
                let mut out: Vec<Rx> = paths
                    .iter()
                    .filter_map(|p| export(s, n, local, p, vtep))
                    .collect();
                out.sort();
                next_inbox[fi].insert(local, out);
            }
        }
        let done = next_best == best && next_evpn == evpn_best && next_inbox == inbox;
        best = next_best;
        evpn_best = next_evpn;
        inbox = next_inbox;
        if done {
            break;
        }
    }
    let mut out = Bgp::default();
    for (i, s) in sp.iter().enumerate() {
        if s.vrf == EVPN {
            continue;
        }
        for n in &s.nbs {
            out.received.insert(
                (s.d, s.vrf.clone(), n.addr),
                inbox[i].get(&n.addr).cloned().unwrap_or_default(),
            );
            let sent = match n.far {
                Some((fi, local)) => inbox[fi].get(&local).cloned().unwrap_or_default(),
                None => Vec::new(),
            };
            out.sent.insert((s.d, s.vrf.clone(), n.addr), sent);
        }
        out.best.insert((s.d, s.vrf.clone()), best[i].clone());
    }
    out
}
