//! The topology of a loaded twin, and the drawing of the paths of an
//! answer.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::sync::OnceLock;

use rsim_contract::args::TopologyViewArgs;
use rsim_contract::claim;
use rsim_contract::topology::{TopoEdge, TopoNode, TopologyOut, UnderlayChoices};
use rsim_core::FunctionKind;
use rsim_engine::Answer;
use rsim_functions::{
    Egress, LinkFacts, OverlaySelect, PortEgress, RouteKind, RouteLookup, TransportLookup,
    TunnelPeer, TunnelState, VCMP_PORT, VcmpDecap, VcmpEncap, VxlanEncap, WireguardEncap,
    WireguardPeer,
};
use rsim_ingest::control::Adjacency;
use rsim_ingest::links::{AddressValue, BgpFar, BgpPeer, BgpPeerFact, FarSide, PeerSource};
use serde_json::{Value, json};

use crate::claims::speed_duplex;
use crate::commands::Loaded;
use crate::error::{ErrorCode, QueryError};
use crate::json::{VERSION, snake};

/// The largest number of nodes of one response.
pub const MAX_NODES: usize = 2000;

type TunnelEnds = BTreeMap<IpAddr, BTreeSet<String>>;

/// Only facts of the immutable twin. Filters, claims and path answers are
/// specific to a request and never enter these indexes.
#[derive(Default)]
pub(crate) struct Indexes {
    devices: OnceLock<BTreeMap<String, TopoNode>>,
    physical: OnceLock<Physical>,
    wireguard: OnceLock<TunnelEnds>,
    vcmp: OnceLock<TunnelEnds>,
    overlay: OnceLock<OverlayIndex>,
}

#[derive(Default)]
struct OverlayIndex {
    functions: BTreeMap<String, Vec<rsim_core::FunctionId>>,
    ends: TunnelEnds,
    gateways: BTreeMap<String, BTreeSet<IpAddr>>,
    states: BTreeMap<String, TunnelState>,
    external: BTreeMap<String, BTreeSet<String>>,
    peers: BTreeMap<String, TopoNode>,
}

#[derive(Default)]
struct Physical {
    neighbours: BTreeMap<String, BTreeSet<String>>,
    // Both directions of a pair are filed under its smaller endpoint.
    pairs: BTreeMap<String, BTreeMap<String, Vec<Cable>>>,
}

struct Cable {
    subject: String,
    facts: Option<LinkFacts>,
}

fn invalid(d: String) -> QueryError {
    QueryError::new(ErrorCode::InvalidFilter, d)
}

/// Index the same directed egress links used for the evidence of a pair.
fn links(t: &Loaded) -> Physical {
    let device_of = |f: &rsim_core::FunctionId| {
        t.function(f)
            .and_then(|x| x.device())
            .map(ToString::to_string)
    };
    let mut out = Physical::default();
    for f in t.functions() {
        let Some(device) = f.device() else {
            continue;
        };
        let any: &dyn Any = f.as_ref();
        let peers: Vec<(&rsim_core::FunctionId, Option<&LinkFacts>)> =
            if let Some(e) = any.downcast_ref::<Egress>() {
                e.links
                    .iter()
                    .filter_map(|l| Some((l.peer.as_ref()?, l.facts.as_ref())))
                    .collect()
            } else if let Some(p) = any.downcast_ref::<PortEgress>() {
                p.peers
                    .iter()
                    .map(|x| (&x.target, x.link.as_ref()))
                    .collect()
            } else {
                Vec::new()
            };
        let d = device.as_str();
        for (peer, facts) in peers {
            if let Some(pd) = device_of(peer)
                && pd != d
            {
                out.neighbours
                    .entry(d.to_string())
                    .or_default()
                    .insert(pd.clone());
                out.neighbours
                    .entry(pd.clone())
                    .or_default()
                    .insert(d.to_string());
                let (a, b) = if d <= pd.as_str() {
                    (d.to_string(), pd)
                } else {
                    (pd, d.to_string())
                };
                out.pairs
                    .entry(a)
                    .or_default()
                    .entry(b)
                    .or_default()
                    .push(Cable {
                        subject: format!("{} to {peer}", f.id()),
                        facts: facts.cloned(),
                    });
            }
        }
    }
    out
}

/// The node of each device: the kind `network` for a transport network
/// with a `TransportLookup`, else the kind `device`.
fn device_nodes(t: &Loaded) -> BTreeMap<String, TopoNode> {
    let mut count: BTreeMap<String, usize> = BTreeMap::new();
    let mut networks: BTreeSet<String> = BTreeSet::new();
    let mut edges: BTreeSet<String> = BTreeSet::new();
    let mut routers: BTreeSet<String> = BTreeSet::new();
    for f in t.functions() {
        if let Some(d) = f.device() {
            *count.entry(d.to_string()).or_default() += 1;
            let any: &dyn Any = f.as_ref();
            if any.is::<TransportLookup>() {
                networks.insert(d.to_string());
            }
            if any.downcast_ref::<Egress>().is_some_and(|e| {
                e.exit
                    .as_ref()
                    .is_some_and(rsim_functions::ExitMark::has_exit)
                    && e.links.iter().all(|l| l.peer.is_none())
            }) {
                edges.insert(d.to_string());
            }
            if any.is::<RouteLookup>() {
                routers.insert(d.to_string());
            }
        }
    }
    t.devices()
        .iter()
        .map(|d| {
            let id = d.to_string();
            (
                id.clone(),
                TopoNode {
                    id: id.clone(),
                    kind: if networks.contains(&id) {
                        "network".into()
                    } else {
                        "device".into()
                    },
                    label: id.clone(),
                    device: Some(id.clone()),
                    functions: count.get(&id).copied(),
                    edge: edges.contains(&id).then_some(true),
                    router: routers.contains(&id).then_some(true),
                },
            )
        })
        .collect()
}

fn edge(id: String, layer: &str, from: String, to: String) -> TopoEdge {
    TopoEdge {
        id,
        layer: layer.into(),
        from,
        to,
        facts: Value::Null,
        provenance: Vec::new(),
        claims: BTreeMap::new(),
        branches: Vec::new(),
        overlay: None,
    }
}

/// The physical edges between devices: one edge for each pair of devices,
/// with the links between them.
fn physical(index: &Physical, keep: &BTreeSet<String>, want_claim: bool) -> Vec<TopoEdge> {
    keep.iter()
        .filter_map(|a| index.pairs.get(a).map(|pairs| (a, pairs)))
        .flat_map(|(a, pairs)| pairs.iter().map(move |(b, cables)| (a, b, cables)))
        .filter(|(_, b, _)| keep.contains(*b))
        .map(|(a, b, cables)| {
            let ev: Vec<_> = cables
                .iter()
                .map(|c| speed_duplex(c.subject.clone(), c.facts.as_ref()))
                .collect();
            let mut e = edge(
                format!("physical:{a}|{b}"),
                "physical",
                a.clone(),
                b.clone(),
            );
            e.facts = json!({
                "links": ev.iter().map(|x| json!({
                    "link": x.subject,
                    "local": x.expected,
                    "remote": x.observed
                })).collect::<Vec<_>>()
            });
            e.provenance = ev.iter().flat_map(|x| x.provenance.clone()).collect();
            if want_claim {
                e.claims
                    .insert("link-speed-duplex".into(), claim::combine(&ev).0);
            }
            e
        })
        .collect()
}

/// The node of a WireGuard peer outside the twin: `peer:<endpoint address>`,
/// or `peer:<device>/<interface>/<peer>` for a peer with no endpoint.
fn peer_node_id(device: &str, w: &WireguardEncap, p: &WireguardPeer) -> String {
    match p.endpoint {
        Some((a, _)) => format!("peer:{a}"),
        None => format!("peer:{device}/{}/{}", w.interface, p.name),
    }
}

/// The devices of the twin whose WireGuard source address is the endpoint
/// of a peer, other than `device`.
fn wireguard_far(
    ends: &BTreeMap<std::net::IpAddr, BTreeSet<String>>,
    device: &str,
    p: &WireguardPeer,
) -> Vec<String> {
    p.endpoint
        .and_then(|(a, _)| ends.get(&a))
        .into_iter()
        .flatten()
        .filter(|d| *d != device)
        .cloned()
        .collect()
}

/// The devices of each address of a VCMP tunnel end: the source address of
/// each VCMP encapsulation, and each local host route of a route lookup
/// whose local function is a VCMP decapsulation.
pub(crate) fn vcmp_ends(t: &Loaded) -> BTreeMap<IpAddr, BTreeSet<String>> {
    let is_decap = |id: &rsim_core::FunctionId| {
        t.function(id).is_some_and(|f| {
            let any: &dyn Any = f.as_ref();
            any.is::<VcmpDecap>()
        })
    };
    let mut ends: BTreeMap<IpAddr, BTreeSet<String>> = BTreeMap::new();
    for f in t.functions() {
        let Some(d) = f.device() else {
            continue;
        };
        let any: &dyn Any = f.as_ref();
        if let Some(v) = any.downcast_ref::<VcmpEncap>() {
            ends.entry(v.source).or_default().insert(d.to_string());
        }
        if let Some(rl) = any.downcast_ref::<RouteLookup>()
            && rl.local.as_ref().is_some_and(is_decap)
        {
            for fib in rl.tables.values() {
                for (p, route) in fib.entries() {
                    let host = if p.is_ipv4() { 32 } else { 128 };
                    if route.kind == RouteKind::Local && p.len() == host {
                        ends.entry(p.addr()).or_default().insert(d.to_string());
                    }
                }
            }
        }
    }
    ends
}

/// The devices of the twin with the tunnel end `peer`, other than `device`.
pub(crate) fn vcmp_far(
    ends: &BTreeMap<IpAddr, BTreeSet<String>>,
    device: &str,
    peer: IpAddr,
) -> Vec<String> {
    ends.get(&peer)
        .into_iter()
        .flatten()
        .filter(|d| *d != device)
        .cloned()
        .collect()
}

/// The node `peer:<address>` of the far end of a VCMP tunnel outside the
/// twin.
fn vcmp_peer_node(v: &VcmpEncap) -> TopoNode {
    TopoNode {
        id: format!("peer:{}", v.peer),
        kind: "peer".into(),
        label: v.peer.to_string(),
        device: None,
        functions: None,
        edge: None,
        router: None,
    }
}

/// Refuse topology views that exceed the node limit, including their size in the error.
pub fn check_nodes(count: usize) -> Result<(), QueryError> {
    if count > MAX_NODES {
        let mut error = invalid(format!(
            "the view has {count} nodes, more than {MAX_NODES}; use the level device, the filter devices or around"
        ));
        error.node_count = Some(count);
        return Err(error);
    }
    Ok(())
}

// Store each encapsulation once, without expanding an address shared by
// many devices into a quadratic number of edges. Preserve the first label
// for a peer in twin order, with WireGuard taking precedence over VCMP.
fn overlay_index(t: &Loaded, wg: &TunnelEnds, vcmp: &TunnelEnds) -> OverlayIndex {
    let mut index = OverlayIndex::default();
    let mut vcmp_peers = BTreeMap::new();
    let outside = |ends: &TunnelEnds, peer: IpAddr, device: &str| {
        ends.get(&peer)
            .is_none_or(|ds| ds.iter().all(|other| other == device))
    };
    for f in t.functions() {
        let any: &dyn Any = f.as_ref();
        if let Some(s) = any.downcast_ref::<OverlaySelect>() {
            for tunnel in &s.tunnels {
                index.states.insert(tunnel.next.to_string(), tunnel.state);
            }
        }
        let Some(device) = f.device() else {
            continue;
        };
        let d = device.as_str();
        if let Some(e) = any.downcast_ref::<VxlanEncap>() {
            index.ends.entry(e.source).or_default().insert(d.into());
            if matches!(e.peer, TunnelPeer::NextHop) {
                index.gateways.entry(f.id().to_string()).or_default();
            }
        } else if let Some(w) = any.downcast_ref::<WireguardEncap>() {
            for p in w.peers() {
                if p.endpoint
                    .is_some_and(|(address, _)| !outside(wg, address, d))
                {
                    continue;
                }
                let id = peer_node_id(d, w, p);
                index
                    .external
                    .entry(d.into())
                    .or_default()
                    .insert(id.clone());
                index.peers.entry(id.clone()).or_insert_with(|| TopoNode {
                    id,
                    kind: "peer".into(),
                    label: p.name.clone(),
                    device: None,
                    functions: None,
                    edge: None,
                    router: None,
                });
            }
        } else if let Some(v) = any.downcast_ref::<VcmpEncap>() {
            if outside(vcmp, v.peer, d) {
                let node = vcmp_peer_node(v);
                index
                    .external
                    .entry(d.into())
                    .or_default()
                    .insert(node.id.clone());
                vcmp_peers.entry(node.id.clone()).or_insert(node);
            }
        } else {
            continue;
        }
        index
            .functions
            .entry(d.into())
            .or_default()
            .push(f.id().clone());
    }
    for (id, node) in vcmp_peers {
        index.peers.entry(id).or_insert(node);
    }
    if !index.gateways.is_empty() {
        for f in t.functions() {
            let any: &dyn Any = f.as_ref();
            let Some(rl) = any.downcast_ref::<RouteLookup>() else {
                continue;
            };
            for fib in rl.tables.values() {
                for (_, route) in fib.entries() {
                    for nh in route.next_hops() {
                        if let Some(g) = nh.gateway
                            && let Some(peers) = index.gateways.get_mut(nh.next.as_str())
                        {
                            peers.insert(g);
                        }
                    }
                }
            }
        }
    }
    index
}

/// The tunnel edges: from each device with a VXLAN encapsulation to each
/// device whose tunnel end is the peer, and from each device with a
/// WireGuard interface to each peer: the device of the twin whose WireGuard
/// source address is the endpoint of the peer, else a node `peer` outside
/// the twin. A VCMP tunnel goes to the device whose WAN link has the peer
/// address or a local address of the route lookup before its VCMP
/// decapsulation, else to a node `peer`, and has the state of its tunnel in
/// the selection of the overlay. The nodes of the peers outside the twin come
/// with the edges.
fn overlay(
    t: &Loaded,
    keep: &BTreeSet<String>,
) -> Result<(Vec<TopoEdge>, Vec<TopoNode>), QueryError> {
    let index = &t.tables.topology;
    let wg_ends = index.wireguard.get_or_init(|| wireguard_ends(t));
    let vends = index.vcmp.get_or_init(|| vcmp_ends(t));
    let overlay = index
        .overlay
        .get_or_init(|| overlay_index(t, wg_ends, vends));
    let peers: BTreeSet<_> = keep
        .iter()
        .flat_map(|d| overlay.external.get(d).into_iter().flatten())
        .collect();
    check_nodes(keep.len() + peers.len())?;
    let ends = &overlay.ends;
    let gateways = &overlay.gateways;
    let vcmp_states = &overlay.states;
    let mut encaps = Vec::new();
    let mut wgs = Vec::new();
    let mut vcmps = Vec::new();
    for d in keep {
        for id in overlay.functions.get(d).into_iter().flatten() {
            let f = t
                .function(id)
                .expect("the index belongs to the immutable twin");
            let any: &dyn Any = f.as_ref();
            if let Some(e) = any.downcast_ref::<VxlanEncap>() {
                encaps.push((d.clone(), id.to_string(), e));
            } else if let Some(w) = any.downcast_ref::<WireguardEncap>() {
                wgs.push((d.clone(), id.to_string(), w));
            } else if let Some(v) = any.downcast_ref::<VcmpEncap>() {
                vcmps.push((d.clone(), id.to_string(), v));
            }
        }
    }
    let mut out: BTreeMap<String, TopoEdge> = BTreeMap::new();
    // The tunnels of each edge, keyed by the encapsulation function and the
    // peer address, so each edge lists each tunnel once and in order.
    let mut tunnels: BTreeMap<String, BTreeMap<(String, String), serde_json::Value>> =
        BTreeMap::new();
    let pairs = encaps.iter().flat_map(|(d, id, e)| {
        let peers: Vec<std::net::IpAddr> = match e.peer {
            TunnelPeer::Fixed(p) => vec![p],
            TunnelPeer::NextHop => gateways.get(id).into_iter().flatten().copied().collect(),
        };
        peers
            .into_iter()
            .map(move |p| (d.clone(), id.clone(), *e, p))
    });
    for (d, encap, e, peer) in pairs {
        for pd in ends.get(&peer).into_iter().flatten() {
            if *pd == d || !keep.contains(pd) {
                continue;
            }
            let id = format!("overlay:{d}>{pd}");
            out.entry(id.clone())
                .or_insert_with(|| edge(id.clone(), "overlay", d.clone(), pd.clone()));
            let vnis: BTreeSet<u32> = e.vnis.values().copied().collect();
            let mode = match e.peer {
                TunnelPeer::Fixed(_) => "fixed",
                TunnelPeer::NextHop => "next-hop",
            };
            tunnels.entry(id).or_default().insert(
                (encap.clone(), peer.to_string()),
                json!({
                    "encap": encap,
                    "peer_from": mode,
                    "source": e.source.to_string(),
                    "peer": peer.to_string(),
                    "vnis": vnis,
                }),
            );
        }
    }
    for (d, encap, w) in &wgs {
        for p in w.peers() {
            let far = wireguard_far(wg_ends, d, p);
            let targets = if far.is_empty() {
                let id = peer_node_id(d, w, p);
                vec![id]
            } else {
                far
            };
            for to in targets {
                if !(keep.contains(&to) || peers.contains(&to)) {
                    continue;
                }
                let id = format!("overlay:{d}>{to}");
                out.entry(id.clone())
                    .or_insert_with(|| edge(id.clone(), "overlay", d.clone(), to.clone()));
                tunnels.entry(id).or_default().insert(
                    (encap.clone(), p.name.clone()),
                    json!({
                        "encap": encap,
                        "peer_from": "fixed",
                        "name": p.name,
                        "source": p.source.as_ref().ok().map(ToString::to_string),
                        "peer": p.endpoint.map(|(a, _)| a.to_string()),
                        "port": p.endpoint.map(|(_, port)| port),
                        "vnis": [],
                    }),
                );
            }
        }
    }
    for (d, encap, v) in &vcmps {
        let far = vcmp_far(vends, d, v.peer);
        let targets = if far.is_empty() {
            vec![vcmp_peer_node(v).id]
        } else {
            far
        };
        let segments: BTreeSet<u32> = v.segments.values().copied().collect();
        for to in targets {
            if !(keep.contains(&to) || peers.contains(&to)) {
                continue;
            }
            let id = format!("overlay:{d}>{to}");
            out.entry(id.clone())
                .or_insert_with(|| edge(id.clone(), "overlay", d.clone(), to.clone()));
            tunnels.entry(id).or_default().insert(
                (encap.clone(), v.peer.to_string()),
                json!({
                    "encap": encap,
                    "peer_from": "fixed",
                    "source": v.source.to_string(),
                    "peer": v.peer.to_string(),
                    "port": VCMP_PORT,
                    "interface": v.interface.to_string(),
                    "state": vcmp_states.get(encap).map(snake),
                    "segments": segments,
                    "vnis": [],
                }),
            );
        }
    }
    for (id, x) in &mut out {
        let list: Vec<serde_json::Value> = tunnels
            .remove(id)
            .map(|m| m.into_values().collect())
            .unwrap_or_default();
        x.facts = json!({ "tunnels": list });
    }
    Ok((
        out.into_values().collect(),
        peers
            .into_iter()
            .map(|id| overlay.peers[id].clone())
            .collect(),
    ))
}

/// The WireGuard peer of an encapsulation step: the peer of the function
/// whose spans are the deciding spans of the step, and the node of the
/// peer, a device of the twin or a node `peer`.
fn wireguard_step(
    t: &Loaded,
    ends: &BTreeMap<std::net::IpAddr, BTreeSet<String>>,
    s: &rsim_core::TraceStep,
) -> Option<(String, Option<TopoNode>)> {
    let f = t.function(&s.function)?;
    let any: &dyn Any = f.as_ref();
    let w = any.downcast_ref::<WireguardEncap>()?;
    let d = f.device()?.to_string();
    let p = w
        .peers()
        .iter()
        .find(|p| !p.spans.is_empty() && p.spans.iter().all(|x| s.provenance.contains(x)))?;
    if let Some(far) = wireguard_far(ends, &d, p).into_iter().next() {
        return Some((far, None));
    }
    let id = peer_node_id(&d, w, p);
    let node = TopoNode {
        id: id.clone(),
        kind: "peer".into(),
        label: p.name.clone(),
        device: None,
        functions: None,
        edge: None,
        router: None,
    };
    Some((id, Some(node)))
}

/// The node `peer` of a VCMP encapsulation step whose peer address is the
/// tunnel end of no other device of the twin; none for a peer address of a
/// device of the twin.
fn vcmp_step(
    t: &Loaded,
    ends: &BTreeMap<IpAddr, BTreeSet<String>>,
    s: &rsim_core::TraceStep,
) -> Option<(String, Option<TopoNode>)> {
    let f = t.function(&s.function)?;
    let any: &dyn Any = f.as_ref();
    let v = any.downcast_ref::<VcmpEncap>()?;
    let d = f.device()?.to_string();
    if !vcmp_far(ends, &d, v.peer).is_empty() {
        return None;
    }
    let node = vcmp_peer_node(v);
    Some((node.id.clone(), Some(node)))
}

/// The source address of each WireGuard peer of the twin, with its devices.
fn wireguard_ends(t: &Loaded) -> BTreeMap<std::net::IpAddr, BTreeSet<String>> {
    let mut ends: BTreeMap<std::net::IpAddr, BTreeSet<String>> = BTreeMap::new();
    for f in t.functions() {
        let any: &dyn Any = f.as_ref();
        if let Some(w) = any.downcast_ref::<WireguardEncap>()
            && let Some(d) = f.device()
        {
            for p in w.peers() {
                if let Ok(s) = p.source {
                    ends.entry(s).or_default().insert(d.to_string());
                }
            }
        }
    }
    ends
}

/// The VRF of the BGP sessions of the layer `underlay`.
const UNDERLAY_VRF: &str = "default";

/// The protocols of the layer `underlay`.
const UNDERLAY_PROTOCOLS: [&str; 2] = ["bgp", "ospf"];

/// The state words of the session rows of a BGP fact, or `unknown` for a
/// side with no fact or no row.
fn bgp_state(f: Option<&BgpPeerFact>) -> String {
    let words: BTreeSet<&str> = f
        .into_iter()
        .flat_map(|f| &f.sessions)
        .map(|r| r.state.as_str())
        .collect();
    if words.is_empty() {
        return "unknown".into();
    }
    words.into_iter().collect::<Vec<_>>().join(", ")
}

/// One end of a link: the device and the port.
type PortEnd = (String, String);

/// A link between 2 ports, with the ends in order.
type PortLink = (PortEnd, PortEnd);

/// A BGP session or an OSPF adjacency of an underlay edge: its JSON, the
/// BGP families of a session and the links that it uses.
struct Entry {
    json: Value,
    families: BTreeSet<String>,
    links: BTreeSet<PortLink>,
}

/// The sessions and the adjacencies of a device pair, `a` before `b`.
struct Underlay {
    a: String,
    b: String,
    sessions: Vec<Entry>,
    adjacencies: Vec<Entry>,
}

/// The links of the ports `ports` of `device` in `Loaded.links`: each link to
/// a port of another device, and of the device `far` when it is given.
fn port_links<'a>(
    t: &Loaded,
    device: &str,
    ports: impl IntoIterator<Item = &'a String>,
    far: Option<&str>,
) -> BTreeSet<PortLink> {
    let mut out = BTreeSet::new();
    for port in ports {
        let near = (device.to_string(), port.clone());
        for end in t.links.get(&near).into_iter().flatten() {
            if end.0 == device || far.is_some_and(|f| end.0 != f) {
                continue;
            }
            let pair = if near <= *end {
                (near.clone(), end.clone())
            } else {
                (end.clone(), near.clone())
            };
            out.insert(pair);
        }
    }
    out
}

/// The pairing value of the far side of a BGP neighbour, and the index of
/// the fact of the far device.
fn bgp_pairing(s: &FarSide) -> (&'static str, Option<usize>) {
    match s {
        FarSide::Paired(i) => ("paired", Some(*i)),
        FarSide::SourceMismatch(i) => ("source-mismatch", Some(*i)),
        FarSide::OtherAddress(i) => ("other-address", Some(*i)),
        FarSide::Absent { .. } => ("absent", None),
        FarSide::Unresolved(_) => ("unresolved", None),
    }
}

/// The BGP sessions of the default VRF by device pair, `a` before `b`: one
/// entry for each configured neighbour with a peer address whose far end is
/// one device of the twin, and one entry for the 2 facts of a session. The
/// address of the far side is the peer address of the near side. A far side
/// with no fact has the state `unknown`. The links of a session are the
/// links of the egress interfaces of the facts of both sides.
fn underlay_bgp(t: &Loaded, keep: &BTreeSet<String>) -> BTreeMap<(String, String), Vec<Entry>> {
    let states: BTreeMap<(&str, &str, IpAddr), &rsim_ingest::control::Session> = t
        .control
        .sessions
        .iter()
        .filter(|s| keep.contains(&s.device))
        .map(|s| ((s.device.as_str(), s.vrf.as_str(), s.peer), s))
        .collect();
    let mut seen: BTreeSet<Vec<(&str, usize)>> = BTreeSet::new();
    let mut out: BTreeMap<(String, String), Vec<Entry>> = BTreeMap::new();
    for (device, facts) in &t.bgp {
        if !keep.contains(device) {
            continue;
        }
        for (i, a) in facts.iter().enumerate() {
            let (
                PeerSource::Configured,
                BgpPeer::Address(peer),
                Some(BgpFar::Device {
                    device: far, side, ..
                }),
            ) = (&a.source, &a.peer, &a.far)
            else {
                continue;
            };
            if a.vrf != UNDERLAY_VRF || far == device || !keep.contains(far) {
                continue;
            }
            let (pairing, j) = bgp_pairing(side);
            let b = j.and_then(|j| t.bgp.get(far).and_then(|v| v.get(j)));
            let mut key = vec![(device.as_str(), i)];
            if let (Some(j), Some(_)) = (j, b) {
                key.push((far.as_str(), j));
            }
            key.sort();
            if !seen.insert(key) {
                continue;
            }
            let near = json!({
                "device": device,
                "address": match &a.source_address {
                    AddressValue::Known(x) => x.to_string(),
                    AddressValue::Unknown(_) => "unknown".into(),
                },
                "state": bgp_state(Some(a)),
            });
            let other = json!({
                "device": far,
                "address": peer.to_string(),
                "state": bgp_state(b),
            });
            let families: BTreeSet<String> = a
                .families
                .iter()
                .chain(b.into_iter().flat_map(|b| &b.families))
                .cloned()
                .collect();
            let mut links = port_links(t, device, &a.egress, None);
            if let Some(b) = b {
                links.extend(port_links(t, far, &b.egress, None));
            }
            let (state, cause) = match states.get(&(device.as_str(), a.vrf.as_str(), *peer)) {
                Some(s) => (s.state.name(), s.cause.as_str()),
                None => ("unknown", ""),
            };
            let (pair, first, second) = if device <= far {
                ((device.clone(), far.clone()), near, other)
            } else {
                ((far.clone(), device.clone()), other, near)
            };
            out.entry(pair).or_default().push(Entry {
                json: json!({
                    "vrf": a.vrf,
                    "families": families,
                    "a": first,
                    "b": second,
                    "state": state,
                    "cause": cause,
                    "pairing": pairing,
                }),
                families,
                links,
            });
        }
    }
    out
}

/// One side of an OSPF adjacency: the device, the interface, the router ID
/// of the neighbour that the side states, and the state word.
fn ospf_side(a: &Adjacency) -> Value {
    let state = if a.state.is_empty() {
        "unknown"
    } else {
        a.state.as_str()
    };
    json!({
        "device": a.device,
        "vrf": a.vrf,
        "process": a.process.name,
        "interface": a.interface,
        "neighbor": a.neighbor,
        "state": state,
    })
}

/// The OSPF adjacencies by device pair, `a` before `b`. The far device of
/// an adjacency is the one device at the far end of the links of its
/// interface. The far side is the one adjacency of that device on a far
/// port: `paired`. A far device with no adjacency on a far port gives
/// `absent`, and more than one gives `unresolved`, each with a far side of
/// state `unknown`. An adjacency whose interface has no link, or links to
/// more than one device, has no entry. The links of an adjacency are the
/// links between the 2 devices of the interface of each side.
fn underlay_ospf(t: &Loaded, keep: &BTreeSet<String>) -> BTreeMap<(String, String), Vec<Entry>> {
    let all = &t.control.adjacencies;
    // Keep every candidate. A second match makes the far side unresolved.
    let mut by_port: BTreeMap<(&str, &str, &str), Vec<usize>> = BTreeMap::new();
    for (i, a) in all.iter().enumerate() {
        if keep.contains(&a.device) {
            by_port
                .entry((&a.device, a.process.version, &a.interface))
                .or_default()
                .push(i);
        }
    }
    let mut seen: BTreeSet<Vec<usize>> = BTreeSet::new();
    let mut out: BTreeMap<(String, String), Vec<Entry>> = BTreeMap::new();
    for (i, a) in all.iter().enumerate() {
        if !keep.contains(&a.device) {
            continue;
        }
        let ends = t
            .links
            .get(&(a.device.clone(), a.interface.clone()))
            .map(Vec::as_slice)
            .unwrap_or_default();
        let fars: BTreeSet<&str> = ends
            .iter()
            .map(|(d, _)| d.as_str())
            .filter(|d| *d != a.device)
            .collect();
        let [far] = fars.into_iter().collect::<Vec<_>>()[..] else {
            continue;
        };
        if !keep.contains(far) {
            continue;
        }
        let ports: BTreeSet<&str> = ends
            .iter()
            .filter(|(d, _)| d == far)
            .map(|(_, p)| p.as_str())
            .collect();
        let found: Vec<usize> = ports
            .iter()
            .filter_map(|port| by_port.get(&(far, a.process.version, *port)))
            .flatten()
            .copied()
            .take(2)
            .collect();
        let (pairing, key) = match found[..] {
            [j] => ("paired", vec![i.min(j), i.max(j)]),
            [] => ("absent", vec![i]),
            _ => ("unresolved", vec![i]),
        };
        if !seen.insert(key) {
            continue;
        }
        let mut links = port_links(t, &a.device, [&a.interface], Some(far));
        if let [j] = found[..] {
            links.extend(port_links(
                t,
                &all[j].device,
                [&all[j].interface],
                Some(a.device.as_str()),
            ));
        }
        let near = ospf_side(a);
        let other = match found[..] {
            [j] => ospf_side(&all[j]),
            _ => json!({
                "device": far,
                "vrf": "unknown",
                "process": "unknown",
                "interface": ports.into_iter().collect::<Vec<_>>().join(", "),
                "neighbor": "unknown",
                "state": "unknown",
            }),
        };
        let (pair, first, second) = if a.device.as_str() <= far {
            ((a.device.clone(), far.to_string()), near, other)
        } else {
            ((far.to_string(), a.device.clone()), other, near)
        };
        out.entry(pair).or_default().push(Entry {
            json: json!({
                "a": first,
                "b": second,
                "pairing": pairing,
            }),
            families: BTreeSet::new(),
            links,
        });
    }
    out
}

/// The device pairs with a BGP session of the default VRF or an OSPF
/// adjacency.
fn underlay_pairs(t: &Loaded, keep: &BTreeSet<String>) -> Vec<Underlay> {
    let mut bgp = underlay_bgp(t, keep);
    let mut ospf = underlay_ospf(t, keep);
    let pairs: BTreeSet<(String, String)> = bgp.keys().chain(ospf.keys()).cloned().collect();
    pairs
        .into_iter()
        .map(|key| Underlay {
            sessions: bgp.remove(&key).unwrap_or_default(),
            adjacencies: ospf.remove(&key).unwrap_or_default(),
            a: key.0,
            b: key.1,
        })
        .collect()
}

/// The protocols and the BGP families of underlay pairs.
fn underlay_choices(pairs: &[Underlay]) -> UnderlayChoices {
    let mut protocols = BTreeSet::new();
    let mut families = BTreeSet::new();
    for p in pairs {
        if !p.sessions.is_empty() {
            protocols.insert("bgp".to_string());
        }
        if !p.adjacencies.is_empty() {
            protocols.insert("ospf".to_string());
        }
        for s in &p.sessions {
            families.extend(s.families.iter().cloned());
        }
    }
    UnderlayChoices {
        protocols: protocols.into_iter().collect(),
        families: families.into_iter().collect(),
    }
}

/// Keeps the sessions and adjacencies of an underlay pair that the filter
/// keeps: the protocols of `protocol`, and the BGP sessions with a family of
/// `family`. Gives false for a pair with no session and no adjacency left.
fn underlay_filter(
    u: &mut Underlay,
    protocol: Option<&[String]>,
    family: Option<&[String]>,
) -> bool {
    let wants = |p: &str| protocol.is_none_or(|l| l.iter().any(|x| x == p));
    if !wants("bgp") {
        u.sessions.clear();
    }
    if let Some(fams) = family {
        u.sessions
            .retain(|s| fams.iter().any(|f| s.families.contains(f)));
    }
    if !wants("ospf") {
        u.adjacencies.clear();
    }
    !u.sessions.is_empty() || !u.adjacencies.is_empty()
}

/// The edge `underlay:<a>|<b>` of a pair: the sessions in `facts.sessions`,
/// the adjacencies in `facts.adjacencies` and the links of both in
/// `facts.links`. A link is in `facts.links` once, in the order of its ends,
/// with the id of the `physical` edge of its 2 devices, its 2 ends, and the
/// indexes of the sessions and the adjacencies that use it.
fn underlay_edge(u: Underlay) -> TopoEdge {
    let mut used: BTreeMap<&PortLink, (Vec<usize>, Vec<usize>)> = BTreeMap::new();
    for (i, s) in u.sessions.iter().enumerate() {
        for l in &s.links {
            used.entry(l).or_default().0.push(i);
        }
    }
    for (i, a) in u.adjacencies.iter().enumerate() {
        for l in &a.links {
            used.entry(l).or_default().1.push(i);
        }
    }
    let links: Vec<Value> = used
        .into_iter()
        .map(|((x, y), (sessions, adjacencies))| {
            json!({
                "physical": format!("physical:{}|{}", x.0, y.0),
                "a": { "device": x.0, "interface": x.1 },
                "b": { "device": y.0, "interface": y.1 },
                "sessions": sessions,
                "adjacencies": adjacencies,
            })
        })
        .collect();
    let mut e = edge(format!("underlay:{}|{}", u.a, u.b), "underlay", u.a, u.b);
    e.facts = json!({
        "sessions": u.sessions.into_iter().map(|s| s.json).collect::<Vec<_>>(),
        "adjacencies": u.adjacencies.into_iter().map(|a| a.json).collect::<Vec<_>>(),
        "links": links,
    });
    e
}

/// The topology of a twin.
pub fn topology(
    topology: &str,
    t: &Loaded,
    args: &TopologyViewArgs,
) -> Result<TopologyOut, QueryError> {
    topology_with_centres(topology, t, args, &[])
}

/// One induced graph for the union of the physical neighbourhoods.
/// The HTTP API can supply several centres by repeating `around`.
pub fn topology_with_centres(
    topology: &str,
    t: &Loaded,
    args: &TopologyViewArgs,
    centres: &[&str],
) -> Result<TopologyOut, QueryError> {
    let level = args.level.as_deref().unwrap_or("device");
    let all_layers: &[&str] = match level {
        "device" => &["physical", "overlay", "underlay"],
        "function" => &["function"],
        l => return Err(invalid(format!("{l} is not a level: device or function"))),
    };
    for p in args.protocol.iter().flatten() {
        if !UNDERLAY_PROTOCOLS.contains(&p.as_str()) {
            return Err(invalid(format!(
                "{p} is not a protocol of the layer underlay: {}",
                UNDERLAY_PROTOCOLS.join(", ")
            )));
        }
    }
    let layers: Vec<String> = match &args.layers {
        Some(l) => {
            for x in l {
                if !all_layers.contains(&x.as_str()) {
                    return Err(invalid(format!(
                        "{x} is not a layer of the level {level}: {}",
                        all_layers.join(", ")
                    )));
                }
            }
            l.clone()
        }
        None => all_layers
            .iter()
            .filter(|s| **s != "underlay")
            .map(|s| s.to_string())
            .collect(),
    };
    let claims = args.claims.clone().unwrap_or_default();
    for c in &claims {
        if c != "link-speed-duplex" {
            return Err(invalid(format!(
                "{c} is not a claim of an edge: link-speed-duplex"
            )));
        }
    }
    let index = &t.tables.topology;
    let devices = index.devices.get_or_init(|| device_nodes(t));
    let physical_index = || index.physical.get_or_init(|| links(t));
    // The devices of the view: the filter, then the neighbourhood.
    let mut keep: BTreeSet<String> = match &args.devices {
        Some(names) => {
            if let Some(name) = names.iter().find(|name| !devices.contains_key(*name)) {
                return Err(invalid(format!("{name} is not a device")));
            }
            names.iter().cloned().collect()
        }
        None if args.around.is_none() && centres.is_empty() => devices.keys().cloned().collect(),
        None => BTreeSet::new(),
    };
    if args.around.is_some() || !centres.is_empty() {
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        for centre in args
            .around
            .as_deref()
            .into_iter()
            .chain(centres.iter().copied())
        {
            if !devices.contains_key(centre) {
                return Err(invalid(format!("{centre} is not a device")));
            }
            if seen.insert(centre.to_string()) {
                queue.push_back((centre.to_string(), 0usize));
            }
        }
        let hops = args.hops.unwrap_or(1);
        while let Some((d, n)) = queue.pop_front() {
            if n == hops {
                continue;
            }
            for other in physical_index().neighbours.get(&d).into_iter().flatten() {
                if seen.insert(other.clone()) {
                    queue.push_back((other.clone(), n + 1));
                }
            }
        }
        if args.devices.is_some() {
            keep.retain(|d| seen.contains(d));
        } else {
            seen.retain(|d| devices.contains_key(d));
            keep = seen;
        }
    }
    let eligible = if level == "device" {
        keep.len()
    } else {
        keep.iter().filter_map(|d| devices[d].functions).sum()
    };
    check_nodes(eligible)?;
    let mut choices = None;
    let (nodes, mut edges): (Vec<TopoNode>, Vec<TopoEdge>) = if level == "device" {
        let mut nodes: Vec<TopoNode> = keep.iter().map(|d| devices[d].clone()).collect();
        let mut e = Vec::new();
        if layers.iter().any(|l| l == "physical") {
            e.extend(physical(
                physical_index(),
                &keep,
                claims.iter().any(|c| c == "link-speed-duplex"),
            ));
        }
        if layers.iter().any(|l| l == "overlay") {
            let (tunnels, peers) = overlay(t, &keep)?;
            nodes.extend(peers);
            e.extend(tunnels);
        }
        if layers.iter().any(|l| l == "underlay") {
            let mut pairs = underlay_pairs(t, &keep);
            choices = Some(underlay_choices(&pairs));
            pairs.retain_mut(|x| {
                underlay_filter(x, args.protocol.as_deref(), args.family.as_deref())
            });
            e.extend(pairs.into_iter().map(underlay_edge));
        }
        (nodes, e)
    } else {
        let mut nodes = Vec::new();
        let mut e = Vec::new();
        for f in t.functions() {
            let Some(d) = f.device().map(ToString::to_string) else {
                continue;
            };
            if !keep.contains(&d) {
                continue;
            }
            nodes.push(TopoNode {
                id: f.id().to_string(),
                kind: snake(&f.kind()),
                label: f.id().to_string(),
                device: Some(d),
                functions: None,
                edge: None,
                router: None,
            });
            for s in f.successors() {
                e.push(edge(
                    format!("function:{}>{s}", f.id()),
                    "function",
                    f.id().to_string(),
                    s.to_string(),
                ));
            }
        }
        (nodes, e)
    };
    check_nodes(nodes.len())?;
    let ids: BTreeSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    edges.retain(|e| ids.contains(e.from.as_str()) && ids.contains(e.to.as_str()));
    edges.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(TopologyOut {
        rsim_json: VERSION,
        kind: "topology".into(),
        topology: topology.to_string(),
        twin: t.identity.clone(),
        level: level.into(),
        layers,
        nodes,
        edges,
        underlay: choices,
    })
}

/// The underlay edges of the hops of a tunnel from `start`: the id, the 2
/// devices of the hop and the overlay edge of the tunnel when it ends at
/// `end`.
fn underlay(
    start: &str,
    end: Option<&str>,
    hops: Vec<(String, String)>,
) -> impl Iterator<Item = (String, String, String, Option<String>)> {
    let tag = match end {
        Some(e) => format!("{start}>{e}"),
        None => start.to_string(),
    };
    let over = end.map(|e| format!("overlay:{start}>{e}"));
    hops.into_iter()
        .map(move |(p, d)| (format!("underlay:{p}>{d}:{tag}"), p, d, over.clone()))
}

/// A tunnel of a branch with no decapsulation yet.
struct OpenTunnel {
    /// The device that encapsulated the packets.
    start: String,
    /// The hops of the outer packet since the encapsulation.
    hops: Vec<(String, String)>,
    /// The far end of a WireGuard tunnel, or the node `peer` of a VCMP
    /// tunnel; none for another tunnel.
    far: Option<String>,
}

/// Adds the edges of a tunnel from `start`: the overlay edge to `end` when
/// the tunnel end is known, and the underlay edges of its hops.
fn close(
    add: &mut impl FnMut(String, &str, &str, &str, usize, Option<String>),
    start: &str,
    end: Option<&str>,
    hops: Vec<(String, String)>,
    b: usize,
) {
    if let Some(e) = end {
        add(format!("overlay:{start}>{e}"), "overlay", start, e, b, None);
    }
    for (id, p, x, over) in underlay(start, end, hops) {
        add(id, "underlay", &p, &x, b, over);
    }
}

/// The drawing of the paths of an answer at the device level. A hop
/// between 2 devices is a `physical` edge; inside a tunnel it is an
/// `underlay` edge that names its `overlay` edge, from the device that
/// encapsulates to the device that decapsulates. The id of an underlay
/// edge holds both tunnel ends. A WireGuard tunnel with no decapsulation in
/// the branch ends at its peer: the device of the twin whose WireGuard
/// source address is the endpoint, else a node `peer`, and a VCMP tunnel
/// whose peer address is the tunnel end of no device of the twin ends at a
/// node `peer`. Another tunnel with no decapsulation in the branch gives
/// underlay edges with only the start device and no overlay edge.
pub fn drawing(topology: &str, t: &Loaded, a: &Answer) -> TopologyOut {
    let index = &t.tables.topology;
    let devices = index.devices.get_or_init(|| device_nodes(t));
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut peers: BTreeMap<String, TopoNode> = BTreeMap::new();
    let mut edges: BTreeMap<String, TopoEdge> = BTreeMap::new();
    let mut add =
        |id: String, layer: &str, from: &str, to: &str, b: usize, over: Option<String>| {
            let e = edges
                .entry(id.clone())
                .or_insert_with(|| edge(id, layer, from.to_string(), to.to_string()));
            // Branches visit an edge in index order, sometimes more than once.
            if e.branches.last() != Some(&b) {
                e.branches.push(b);
            }
            if e.overlay.is_none() {
                e.overlay = over;
            }
        };
    for b in a.branches().take(crate::json::LISTED_BRANCHES) {
        let mut prev: Option<String> = None;
        let mut tunnel: Option<OpenTunnel> = None;
        for s in &b.steps {
            let Some(d) = s.device.as_ref().map(ToString::to_string) else {
                continue;
            };
            used.insert(d.clone());
            if let Some(p) = &prev
                && *p != d
            {
                match &mut tunnel {
                    Some(o) => o.hops.push((p.clone(), d.clone())),
                    None => add(
                        format!("physical:{p}>{d}"),
                        "physical",
                        p,
                        &d,
                        b.index,
                        None,
                    ),
                }
            }
            let forwards = matches!(s.outcome, rsim_core::Outcome::Forward(_));
            if s.kind == FunctionKind::Encapsulation && forwards {
                if let Some(o) = tunnel.take() {
                    close(&mut add, &o.start, o.far.as_deref(), o.hops, b.index);
                }
                let far = wireguard_step(t, index.wireguard.get_or_init(|| wireguard_ends(t)), s)
                    .or_else(|| vcmp_step(t, index.vcmp.get_or_init(|| vcmp_ends(t)), s))
                    .map(|(far, node)| {
                        if let Some(n) = node {
                            peers.entry(n.id.clone()).or_insert(n);
                        }
                        far
                    });
                tunnel = Some(OpenTunnel {
                    start: d.clone(),
                    hops: Vec::new(),
                    far,
                });
            }
            if s.kind == FunctionKind::Decapsulation
                && forwards
                && let Some(o) = tunnel.take()
            {
                close(&mut add, &o.start, Some(&d), o.hops, b.index);
            }
            prev = Some(d);
        }
        if let Some(o) = tunnel {
            close(&mut add, &o.start, o.far.as_deref(), o.hops, b.index);
        }
    }
    let mut nodes: Vec<TopoNode> = used
        .iter()
        .filter_map(|d| devices.get(d).cloned())
        .collect();
    for (id, n) in peers {
        if edges.values().any(|e| e.to == id) {
            nodes.push(n);
        }
    }
    let mut layers: Vec<String> = edges.values().map(|e| e.layer.clone()).collect();
    layers.sort();
    layers.dedup();
    TopologyOut {
        rsim_json: VERSION,
        kind: if a.branch_count() > crate::json::LISTED_BRANCHES {
            "path_drawing_partial"
        } else {
            "path_drawing"
        }
        .into(),
        topology: topology.to_string(),
        twin: t.identity.clone(),
        level: "device".into(),
        layers,
        nodes,
        edges: edges.into_values().collect(),
        underlay: None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use rsim_contract::args::TopologyViewArgs;
    use rsim_contract::twin::TwinJson;
    use rsim_core::{Attr, InterfaceId, VrfId};
    use rsim_engine::TwinBuilder;
    use rsim_functions::{DeviceDelivery, Meta, WireguardEncap, WireguardPeer, WireguardSettings};
    use serde_json::{Value, json};

    use crate::commands::Loaded;

    fn peer(name: &str, endpoint: &str, source: &str) -> WireguardPeer {
        WireguardPeer {
            name: name.into(),
            allowed: vec!["0.0.0.0/0".parse().unwrap()],
            endpoint: Some((endpoint.parse().unwrap(), 51820)),
            source: Ok(source.parse().unwrap()),
            source_interface: None,
            spans: Vec::new(),
        }
    }

    fn router(b: &mut TwinBuilder, d: &str, peers: Vec<WireguardPeer>) {
        let profile = rsim_topologies::generic_router();
        let next = format!("{d}/route");
        b.add(DeviceDelivery {
            meta: Meta::new(next.as_str(), d, &profile),
        });
        b.add_arc(Arc::new(WireguardEncap::new(
            Meta::new(format!("{d}/wireguard/wg0").as_str(), d, &profile),
            InterfaceId::new("wg0"),
            peers,
            WireguardSettings {
                dscp: rsim_core::FieldValue::Known(0),
                overhead: rsim_functions::Overhead::default(),
                listen_port: Some(51820),
                unknown: None,
                src_zone: Attr::Unset,
                underlay: VrfId::new("default"),
                next: next.as_str().into(),
            },
        )));
    }

    fn twin() -> Loaded {
        let mut b = TwinBuilder::new();
        router(
            &mut b,
            "r1",
            vec![
                peer("remote", "203.0.113.5", "198.51.100.1"),
                peer("r2", "198.51.100.2", "198.51.100.1"),
            ],
        );
        router(
            &mut b,
            "r2",
            vec![peer("r1", "198.51.100.1", "198.51.100.2")],
        );
        Loaded {
            twin: b.build().expect("the twin builds"),
            identity: TwinJson::builtin("vpn").unwrap(),
            coverage: BTreeMap::new(),
            bgp: BTreeMap::new(),
            facts: BTreeMap::new(),
            seen: Vec::new(),
            fabric: BTreeMap::new(),
            mtu: BTreeMap::new(),
            guard: BTreeMap::new(),
            unguarded: BTreeMap::new(),
            validation: Default::default(),
            ospf_guard: BTreeMap::new(),
            guests: Vec::new(),
            tables: Default::default(),
            source: None,
            previews: Vec::new(),
            control: Default::default(),
            links: Default::default(),
            channels: Default::default(),
            member_links: Default::default(),
            scenario_base: Default::default(),
        }
    }

    #[test]
    fn only_eligible_nodes_count_towards_the_limit_before_expanding_the_graph() {
        let mut b = TwinBuilder::new();
        let profile = rsim_topologies::generic_router();
        let names: Vec<_> = (0..=super::MAX_NODES).map(|i| format!("r{i}")).collect();
        for d in &names {
            b.add(DeviceDelivery {
                meta: Meta::new(format!("{d}/route").as_str(), d.as_str(), &profile),
            });
        }
        let t = loaded(b.build().unwrap(), "vpn");
        let index = &t.tables.topology;
        for level in ["device", "function"] {
            let args = TopologyViewArgs {
                level: Some(level.into()),
                ..Default::default()
            };
            let e = super::topology("vpn", &t, &args).unwrap_err();
            assert!(e.detail.contains("2001 nodes"));
            assert!(index.overlay.get().is_none());
            assert!(index.physical.get().is_none());
        }
        for n in [1999, 2000] {
            let mut selected = names[..n].to_vec();
            selected.push(names[0].clone());
            let mut args = TopologyViewArgs {
                devices: Some(selected),
                ..Default::default()
            };
            assert_eq!(super::topology("vpn", &t, &args).unwrap().nodes.len(), n);
            args.level = Some("function".into());
            assert_eq!(super::topology("vpn", &t, &args).unwrap().nodes.len(), n);
        }
        let args = TopologyViewArgs {
            around: Some(names[0].clone()),
            devices: Some(names),
            ..Default::default()
        };
        assert_eq!(super::topology("vpn", &t, &args).unwrap().nodes.len(), 1);
    }

    #[test]
    fn dense_overlay_scopes_preserve_shared_peer_labels_and_deduplicate_edges() {
        let mut b = TwinBuilder::new();
        for i in 1..=16 {
            let source = format!("192.0.2.{i}");
            let mut peers: Vec<_> = (1..=16)
                .filter(|j| *j != i)
                .map(|j| peer(&format!("r{j}"), &format!("192.0.2.{j}"), &source))
                .collect();
            peers.push(peer(&format!("outside-{i}"), "203.0.113.1", &source));
            router(&mut b, &format!("r{i}"), peers);
        }
        let t = loaded(b.build().unwrap(), "vpn");
        let args = TopologyViewArgs {
            devices: Some(vec!["r2".into(), "r3".into(), "r2".into()]),
            ..Default::default()
        };
        let narrow = super::topology("vpn", &t, &args).unwrap();
        assert_eq!(narrow.nodes.len(), 3);
        assert_eq!(narrow.nodes[2].label, "outside-1");
        assert_eq!(narrow.edges.len(), 4);
        let all = super::topology("vpn", &t, &TopologyViewArgs::default()).unwrap();
        assert_eq!(all.nodes.len(), 17);
        assert_eq!(all.edges.len(), 16 * 16);
        let subset: Vec<_> = all
            .edges
            .iter()
            .filter(|e| {
                matches!(e.from.as_str(), "r2" | "r3")
                    && matches!(e.to.as_str(), "r2" | "r3" | "peer:203.0.113.1")
            })
            .collect();
        assert_eq!(json!(narrow.edges), json!(subset));
        assert_eq!(
            json!(narrow),
            json!(super::topology("vpn", &t, &args).unwrap())
        );
    }

    #[test]
    fn external_peers_also_count_towards_the_limit() {
        let mut b = TwinBuilder::new();
        let peers = (0..super::MAX_NODES)
            .map(|i| {
                peer(
                    &format!("p{i}"),
                    &format!("198.18.{}.{}", i / 256, i % 256),
                    "192.0.2.1",
                )
            })
            .collect();
        router(&mut b, "r1", peers);
        let t = loaded(b.build().unwrap(), "vpn");
        let e = super::topology("vpn", &t, &TopologyViewArgs::default()).unwrap_err();
        assert!(e.detail.contains("2001 nodes"));
        let args = TopologyViewArgs {
            layers: Some(vec!["physical".into()]),
            ..Default::default()
        };
        assert_eq!(super::topology("vpn", &t, &args).unwrap().nodes.len(), 1);
    }

    #[test]
    fn a_wireguard_peer_is_a_device_of_the_twin_or_a_peer_node_outside_it() {
        let out = super::topology("vpn", &twin(), &TopologyViewArgs::default()).unwrap();
        let peers: Vec<(&str, &str)> = out
            .nodes
            .iter()
            .filter(|n| n.kind == "peer")
            .map(|n| (n.id.as_str(), n.label.as_str()))
            .collect();
        assert_eq!(peers, [("peer:203.0.113.5", "remote")]);
        let tunnels: Vec<(&str, &str)> = out
            .edges
            .iter()
            .filter(|e| e.layer == "overlay")
            .map(|e| (e.from.as_str(), e.to.as_str()))
            .collect();
        assert_eq!(
            tunnels,
            [("r1", "peer:203.0.113.5"), ("r1", "r2"), ("r2", "r1")]
        );
        let remote = out
            .edges
            .iter()
            .find(|e| e.to == "peer:203.0.113.5")
            .unwrap();
        assert_eq!(remote.facts["tunnels"][0]["name"], "remote");
        assert_eq!(remote.facts["tunnels"][0]["port"], 51820);
    }

    fn loaded(twin: rsim_engine::Twin, name: &str) -> Loaded {
        Loaded {
            twin,
            identity: TwinJson::builtin(name).unwrap(),
            coverage: BTreeMap::new(),
            bgp: BTreeMap::new(),
            facts: BTreeMap::new(),
            seen: Vec::new(),
            fabric: BTreeMap::new(),
            mtu: BTreeMap::new(),
            guard: BTreeMap::new(),
            unguarded: BTreeMap::new(),
            validation: Default::default(),
            ospf_guard: BTreeMap::new(),
            guests: Vec::new(),
            tables: Default::default(),
            source: None,
            previews: Vec::new(),
            control: Default::default(),
            links: Default::default(),
            channels: Default::default(),
            member_links: Default::default(),
            scenario_base: Default::default(),
        }
    }

    #[test]
    fn path_drawing_marks_an_incomplete_branch_list() {
        let t = loaded(rsim_topologies::fan_stages(25, 2).build().unwrap(), "fan");
        let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
        let q = rsim_engine::Query::path(&t.twin, &h)
            .with_ingress("r1", "eth0")
            .without_reply();
        let a = rsim_engine::Executor::new(&t.twin).run(&q).unwrap();
        let drawing = super::drawing("fan", &t, &a);
        assert_eq!(drawing.kind, "path_drawing_partial");
    }

    fn sdwan(opts: rsim_topologies::SdwanOpts) -> Loaded {
        let twin = rsim_topologies::sdwan_site(opts)
            .build()
            .expect("the twin builds");
        loaded(twin, "sdwan")
    }

    #[test]
    fn a_vcmp_tunnel_is_an_overlay_edge_with_its_link_and_its_state() {
        let t = sdwan(rsim_topologies::SdwanOpts {
            private_tunnel: rsim_functions::TunnelState::Down,
            ..Default::default()
        });
        let out = super::topology("sdwan", &t, &TopologyViewArgs::default()).unwrap();
        assert!(out.nodes.iter().all(|n| n.kind == "device"));
        let overlay: Vec<(&str, &str)> = out
            .edges
            .iter()
            .filter(|e| e.layer == "overlay")
            .map(|e| (e.from.as_str(), e.to.as_str()))
            .collect();
        assert_eq!(overlay, [("branch1", "hub1"), ("hub1", "branch1")]);
        let edge = out
            .edges
            .iter()
            .find(|e| e.id == "overlay:branch1>hub1")
            .unwrap();
        let tunnels = edge.facts["tunnels"].as_array().unwrap();
        let facts: Vec<(&str, &str, &str, &str)> = tunnels
            .iter()
            .map(|x| {
                (
                    x["interface"].as_str().unwrap(),
                    x["source"].as_str().unwrap(),
                    x["peer"].as_str().unwrap(),
                    x["state"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            facts,
            [
                ("wan1", "198.51.100.1", "203.0.113.1", "up"),
                ("wan2", "172.16.1.1", "172.16.9.1", "down"),
            ]
        );
        assert_eq!(tunnels[0]["port"], 2426);
        assert_eq!(tunnels[0]["segments"], serde_json::json!([0]));
        let physical: Vec<(&str, &str)> = out
            .edges
            .iter()
            .filter(|e| e.layer == "physical")
            .map(|e| (e.from.as_str(), e.to.as_str()))
            .collect();
        for pair in [
            ("branch1", "internet"),
            ("branch1", "mpls"),
            ("hub1", "internet"),
            ("hub1", "mpls"),
        ] {
            assert!(
                physical.contains(&pair) || physical.contains(&(pair.1, pair.0)),
                "{pair:?} is not in {physical:?}"
            );
        }
    }

    #[test]
    fn the_drawing_of_a_path_has_the_tunnel_and_its_underlay_hops() {
        let t = sdwan(rsim_topologies::SdwanOpts::default());
        let h = rsim_topologies::tcp("10.1.0.10", 40000, "10.9.0.10", 443);
        let a = rsim_engine::Executor::new(&t.twin)
            .run(&rsim_engine::Query::path(&t.twin, &h))
            .expect("the query runs");
        let out = super::drawing("sdwan", &t, &a);
        let tunnel = out
            .edges
            .iter()
            .find(|e| e.id == "overlay:branch1>hub1")
            .expect("the overlay edge");
        assert_eq!(tunnel.layer, "overlay");
        assert_eq!(tunnel.branches, [0, 1]);
        let underlay: Vec<(&str, &str, &[usize], Option<&str>)> = out
            .edges
            .iter()
            .filter(|e| e.layer == "underlay")
            .map(|e| {
                (
                    e.from.as_str(),
                    e.to.as_str(),
                    e.branches.as_slice(),
                    e.overlay.as_deref(),
                )
            })
            .collect();
        let over = Some("overlay:branch1>hub1");
        for hop in [
            ("branch1", "internet", &[0usize][..], over),
            ("internet", "hub1", &[0usize][..], over),
            ("branch1", "mpls", &[1usize][..], over),
            ("mpls", "hub1", &[1usize][..], over),
        ] {
            assert!(underlay.contains(&hop), "{hop:?} is not in {underlay:?}");
        }
        assert_eq!(underlay.len(), 4);
        assert!(out.edges.iter().all(|e| e.layer != "physical"));
    }

    fn web(t: &Loaded) -> rsim_engine::Answer {
        let h = rsim_topologies::tcp("10.1.0.10", 40000, "10.9.0.10", 443);
        rsim_engine::Executor::new(&t.twin)
            .run(&rsim_engine::Query::path(&t.twin, &h))
            .expect("the query runs")
    }

    #[test]
    fn a_vcmp_tunnel_whose_outer_packet_stops_before_the_far_edge_has_no_overlay_edge() {
        let t = sdwan(rsim_topologies::SdwanOpts {
            internet_denies_vcmp: true,
            ..Default::default()
        });
        let out = super::drawing("sdwan", &t, &web(&t));
        let tunnel = out
            .edges
            .iter()
            .find(|e| e.id == "overlay:branch1>hub1")
            .expect("the overlay edge");
        assert_eq!(tunnel.branches, [1]);
        let first: Vec<(&str, &str, &str, Option<&str>)> = out
            .edges
            .iter()
            .filter(|e| e.branches.contains(&0))
            .map(|e| {
                (
                    e.layer.as_str(),
                    e.from.as_str(),
                    e.to.as_str(),
                    e.overlay.as_deref(),
                )
            })
            .collect();
        assert_eq!(first, [("underlay", "branch1", "internet", None)]);
        assert!(out.nodes.iter().all(|n| n.kind == "device"));
    }

    #[test]
    fn a_vcmp_tunnel_to_an_address_of_no_device_of_the_twin_ends_at_a_peer_node() {
        let t = sdwan(rsim_topologies::SdwanOpts::default());
        let a = web(&t);
        let branches: Vec<_> = a.branches().collect();
        let step = branches
            .iter()
            .flat_map(|b| b.steps.iter().copied())
            .find(|s| {
                t.function(&s.function).is_some_and(|f| {
                    let any: &dyn std::any::Any = f.as_ref();
                    any.is::<rsim_functions::VcmpEncap>()
                })
            })
            .expect("an encapsulation step");
        assert!(super::vcmp_step(&t, &super::vcmp_ends(&t), step).is_none());
        let (id, node) = super::vcmp_step(&t, &BTreeMap::new(), step).expect("the peer");
        let node = node.expect("the node of the peer");
        assert!(id.starts_with("peer:"), "{id}");
        assert_eq!(node.id, id);
        assert_eq!(node.kind, "peer");
    }

    #[test]
    fn a_view_of_one_device_has_only_the_peers_of_its_tunnels() {
        let args = TopologyViewArgs {
            devices: Some(vec!["r2".into()]),
            ..Default::default()
        };
        let out = super::topology("vpn", &twin(), &args).unwrap();
        assert_eq!(out.nodes.len(), 1);
        assert_eq!(out.nodes[0].id, "r2");
        assert_eq!(out.nodes[0].kind, "device");
        assert!(out.edges.is_empty());
    }

    #[test]
    fn device_nodes_mark_edge_exits_and_layer3_routers() {
        let role = |out: &rsim_contract::topology::TopologyOut, id: &str| {
            let n = out.nodes.iter().find(|n| n.id == id).unwrap();
            (n.edge, n.router)
        };

        let sdwan_twin = sdwan(rsim_topologies::SdwanOpts::default());
        let sdwan_out =
            super::topology("sdwan", &sdwan_twin, &TopologyViewArgs::default()).unwrap();
        assert_eq!(role(&sdwan_out, "hub1"), (Some(true), Some(true)));
        assert_eq!(role(&sdwan_out, "branch1"), (None, Some(true)));

        let l2 = loaded(
            rsim_topologies::layer2_site()
                .build()
                .expect("the twin builds"),
            "layer2",
        );
        let l2_out = super::topology("layer2", &l2, &TopologyViewArgs::default()).unwrap();
        assert_eq!(role(&l2_out, "r1"), (None, Some(true)));
        assert_eq!(role(&l2_out, "sw1"), (None, None));
        assert_eq!(role(&l2_out, "ap1"), (None, None));

        let profile = rsim_topologies::generic_router();
        let mut b = TwinBuilder::new();
        b.add(rsim_functions::Egress {
            mtu: None,
            meta: Meta::new("edge1/out/wan0", "edge1", &profile),
            interface: InterfaceId::new("wan0"),
            mode: rsim_functions::EgressMode::Transparent,
            links: Vec::new(),
            rewrite: Default::default(),
            tag: Default::default(),
            exit: Some(rsim_functions::ExitMark::AccessLink),
        });
        b.add(rsim_functions::Egress {
            mtu: None,
            meta: Meta::new("r1/out/eth0", "r1", &profile),
            interface: InterfaceId::new("eth0"),
            mode: rsim_functions::EgressMode::Transparent,
            links: vec![rsim_functions::Link {
                peer: Some("sw1/local".into()),
                delay_ns: None,
                provenance: Vec::new(),
                facts: None,
            }],
            rewrite: Default::default(),
            tag: Default::default(),
            exit: Some(rsim_functions::ExitMark::Owner),
        });
        b.add(DeviceDelivery {
            meta: Meta::new("sw1/local", "sw1", &profile),
        });
        let exits = loaded(b.build().expect("the twin builds"), "exits");
        let exits_out = super::topology("exits", &exits, &TopologyViewArgs::default()).unwrap();
        assert_eq!(role(&exits_out, "edge1"), (Some(true), None));
        assert_eq!(role(&exits_out, "r1"), (None, None));
        assert_eq!(role(&exits_out, "sw1"), (None, None));
    }

    /// A configured neighbour of `device` in `vrf` with a peer address, one
    /// family and one session row in `state`, and its far end.
    fn neighbour(
        device: &str,
        vrf: &str,
        peer: &str,
        source: &str,
        family: &str,
        state: Option<&str>,
        far: rsim_ingest::links::BgpFar,
    ) -> rsim_ingest::links::BgpPeerFact {
        use rsim_core::SourceSpan;
        use rsim_ingest::bgp::{Outcome, Scope, SectionOutcome, SessionRow};
        use rsim_ingest::links::{AddressValue, Asn, AsnValue, BgpPeer, BgpPeerFact, PeerSource};
        let asn = || Asn {
            value: AsnValue::Known(vec![65000]),
            spans: Vec::new(),
        };
        BgpPeerFact {
            device: device.into(),
            vrf: vrf.into(),
            peer: BgpPeer::Address(peer.parse().unwrap()),
            source: PeerSource::Configured,
            update_source: None,
            local_address: None,
            source_address: AddressValue::Known(source.parse().unwrap()),
            source_spans: Vec::new(),
            egress: Vec::new(),
            local_asn: asn(),
            peer_asn: asn(),
            observed_asn: None,
            shutdown: Some(false),
            families: [family.to_string()].into(),
            families_open: None,
            frr_count_filters: None,
            policy_in: None,
            policy_out: None,
            inherits: Vec::new(),
            gaps: Vec::new(),
            sessions: state
                .map(|w| SessionRow {
                    vrf: vrf.into(),
                    peer: peer.parse().unwrap(),
                    family: Some(family.into()),
                    peer_asn: None,
                    state: w.into(),
                    established: w == "Established",
                    prefixes_received: None,
                    prefixes_sent: None,
                    span: SourceSpan::line(format!("{device}/bgp_sessions"), 1),
                })
                .into_iter()
                .collect(),
            router_id: None,
            section: SectionOutcome {
                outcome: Outcome::Complete,
                scope: Scope(Default::default()),
                detail: None,
            },
            spans: Vec::new(),
            far: Some(far),
        }
    }

    fn devices(names: &[&str]) -> Loaded {
        let mut b = TwinBuilder::new();
        for d in names {
            router(&mut b, d, Vec::new());
        }
        loaded(b.build().expect("the twin builds"), "underlay")
    }

    fn view(layers: &[&str], protocol: &[&str], family: &[&str]) -> TopologyViewArgs {
        let list = |l: &[&str]| (!l.is_empty()).then(|| l.iter().map(|x| x.to_string()).collect());
        TopologyViewArgs {
            layers: list(layers),
            protocol: list(protocol),
            family: list(family),
            ..Default::default()
        }
    }

    fn underlay_edges(
        out: &rsim_contract::topology::TopologyOut,
    ) -> Vec<&rsim_contract::topology::TopoEdge> {
        out.edges.iter().filter(|e| e.layer == "underlay").collect()
    }

    /// A leaf and a spine with an IPv4, an IPv6 and an EVPN session, a
    /// spine with a neighbour that leaf2 does not configure, a peer outside
    /// the twin, an ambiguous peer and a session of another VRF. The IPv4
    /// session is down in a scenario that takes the spine down.
    fn bgp_twin() -> Loaded {
        use rsim_ingest::control::{Session, SessionState};
        use rsim_ingest::links::{BgpFar, FarSide};
        let at = |d: &str, side: FarSide| BgpFar::Device {
            device: d.into(),
            vrf: "default".into(),
            side,
        };
        let up = Some("Established");
        let mut t = devices(&["leaf1", "leaf2", "spine1"]);
        t.bgp.insert(
            "leaf1".into(),
            vec![
                neighbour(
                    "leaf1",
                    "default",
                    "10.0.0.0",
                    "10.0.0.1",
                    "ipv4-unicast",
                    up,
                    at("spine1", FarSide::Paired(0)),
                ),
                neighbour(
                    "leaf1",
                    "default",
                    "2001:db8::",
                    "2001:db8::1",
                    "ipv6-unicast",
                    up,
                    at("spine1", FarSide::Paired(1)),
                ),
                neighbour(
                    "leaf1",
                    "default",
                    "192.0.2.1",
                    "192.0.2.11",
                    "l2vpn-evpn",
                    up,
                    at("spine1", FarSide::Paired(2)),
                ),
                neighbour(
                    "leaf1",
                    "default",
                    "203.0.113.9",
                    "10.0.0.1",
                    "ipv4-unicast",
                    Some("Active"),
                    BgpFar::Outside,
                ),
                neighbour(
                    "leaf1",
                    "default",
                    "198.51.100.1",
                    "10.0.0.1",
                    "ipv4-unicast",
                    None,
                    BgpFar::Ambiguous(vec![
                        ("leaf2".into(), "default".into()),
                        ("spine1".into(), "default".into()),
                    ]),
                ),
                neighbour(
                    "leaf1",
                    "red",
                    "10.9.0.0",
                    "10.9.0.1",
                    "ipv4-unicast",
                    up,
                    at("spine1", FarSide::Paired(4)),
                ),
            ],
        );
        t.bgp.insert(
            "spine1".into(),
            vec![
                neighbour(
                    "spine1",
                    "default",
                    "10.0.0.1",
                    "10.0.0.0",
                    "ipv4-unicast",
                    up,
                    at("leaf1", FarSide::Paired(0)),
                ),
                neighbour(
                    "spine1",
                    "default",
                    "2001:db8::1",
                    "2001:db8::",
                    "ipv6-unicast",
                    up,
                    at("leaf1", FarSide::Paired(1)),
                ),
                neighbour(
                    "spine1",
                    "default",
                    "192.0.2.11",
                    "192.0.2.1",
                    "l2vpn-evpn",
                    up,
                    at("leaf1", FarSide::Paired(2)),
                ),
                neighbour(
                    "spine1",
                    "default",
                    "10.0.0.3",
                    "10.0.0.2",
                    "ipv4-unicast",
                    Some("Idle"),
                    at("leaf2", FarSide::Absent { read: true }),
                ),
                neighbour(
                    "spine1",
                    "red",
                    "10.9.0.1",
                    "10.9.0.0",
                    "ipv4-unicast",
                    up,
                    at("leaf1", FarSide::Paired(5)),
                ),
            ],
        );
        t.control.sessions = vec![Session {
            device: "leaf1".into(),
            vrf: "default".into(),
            peer: "10.0.0.0".parse().unwrap(),
            far: Some("spine1".into()),
            state: SessionState::Down,
            cause: "device-down spine1".into(),
            layer: true,
        }];
        t
    }

    fn the_layer_underlay_is_not_a_default_layer() {
        let out = super::topology("underlay", &bgp_twin(), &TopologyViewArgs::default()).unwrap();
        assert_eq!(out.layers, ["physical", "overlay"]);
        assert!(underlay_edges(&out).is_empty());
        assert_eq!(out.underlay, None);
        let text = serde_json::to_string(&out).unwrap();
        assert!(!text.contains("\"underlay\":"));
    }

    #[test]
    fn an_underlay_edge_has_the_bgp_sessions_of_a_device_pair() {
        crate::cases::check!(
            an_underlay_edge_has_the_bgp_sessions_of_a_device_pair_case,
            the_layer_underlay_is_not_a_default_layer,
        );
    }

    fn an_underlay_edge_has_the_bgp_sessions_of_a_device_pair_case() {
        let out = super::topology("underlay", &bgp_twin(), &view(&["underlay"], &[], &[])).unwrap();
        let edges = underlay_edges(&out);
        let ids: Vec<&str> = edges.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["underlay:leaf1|spine1", "underlay:leaf2|spine1"]);
        let pair = &edges[0].facts;
        assert_eq!(pair["adjacencies"], serde_json::json!([]));
        let sessions = pair["sessions"].as_array().unwrap();
        let families: Vec<&str> = sessions
            .iter()
            .map(|s| s["families"][0].as_str().unwrap())
            .collect();
        assert_eq!(families, ["ipv4-unicast", "ipv6-unicast", "l2vpn-evpn"]);
        assert_eq!(
            sessions[0],
            serde_json::json!({
                "vrf": "default",
                "families": ["ipv4-unicast"],
                "a": {"device": "leaf1", "address": "10.0.0.1", "state": "Established"},
                "b": {"device": "spine1", "address": "10.0.0.0", "state": "Established"},
                "state": "down",
                "cause": "device-down spine1",
                "pairing": "paired",
            })
        );
        assert_eq!(sessions[1]["state"], "unknown");
        // The neighbour of spine1 that leaf2 does not configure.
        let one = &edges[1].facts["sessions"];
        assert_eq!(one.as_array().unwrap().len(), 1);
        assert_eq!(one[0]["pairing"], "absent");
        assert_eq!(
            one[0]["a"],
            serde_json::json!({"device": "leaf2", "address": "10.0.0.3", "state": "unknown"})
        );
        assert_eq!(one[0]["b"]["state"], "Idle");
        let choices = out.underlay.unwrap();
        assert_eq!(choices.protocols, ["bgp"]);
        assert_eq!(
            choices.families,
            ["ipv4-unicast", "ipv6-unicast", "l2vpn-evpn"]
        );
    }

    #[test]
    fn the_underlay_filter_keeps_the_protocols_and_families_of_the_request() {
        let t = bgp_twin();
        let out =
            super::topology("underlay", &t, &view(&["underlay"], &[], &["ipv6-unicast"])).unwrap();
        let edges = underlay_edges(&out);
        assert_eq!(edges.len(), 1);
        let sessions = edges[0].facts["sessions"].as_array().unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0]["families"], serde_json::json!(["ipv6-unicast"]));
        assert_eq!(out.underlay.unwrap().families.len(), 3);
        let out = super::topology("underlay", &t, &view(&["underlay"], &["ospf"], &[])).unwrap();
        assert!(underlay_edges(&out).is_empty());
        assert_eq!(out.underlay.unwrap().protocols, ["bgp"]);
        let err =
            super::topology("underlay", &t, &view(&["underlay"], &["isis"], &[])).unwrap_err();
        assert!(
            err.detail
                .contains("isis is not a protocol of the layer underlay")
        );
    }

    #[test]
    fn an_underlay_edge_has_the_ospf_adjacencies_of_a_device_pair() {
        use rsim_ingest::control::Adjacency;
        let adj =
            |d: &str, process: &str, interface: &str, neighbor: &str, state: &str| Adjacency {
                device: d.into(),
                vrf: "default".into(),
                process: process.into(),
                interface: interface.into(),
                neighbor: neighbor.into(),
                state: state.into(),
            };
        let mut t = devices(&["r1", "r2", "r3"]);
        let port = |d: &str, p: &str| (d.to_string(), p.to_string());
        t.links = BTreeMap::from([
            (port("r1", "Gi1"), vec![port("r2", "Gi1")]),
            (port("r2", "Gi1"), vec![port("r1", "Gi1")]),
            (port("r1", "Gi2"), vec![port("r3", "Gi2")]),
            (port("r1", "Gi3"), vec![port("r2", "Gi3")]),
            (port("r2", "Gi3"), vec![port("r1", "Gi3")]),
            (
                port("r1", "Vl9"),
                vec![port("r2", "Vl9"), port("r3", "Vl9")],
            ),
        ]);
        t.control.adjacencies = vec![
            adj("r1", "1", "Gi1", "10.255.0.2", "FULL/  -"),
            adj("r1", "1", "Gi2", "10.255.0.3", "INIT"),
            adj("r1", "v3", "Gi3", "10.255.0.2", "FULL"),
            adj("r1", "1", "Vl9", "10.255.0.3", "FULL/DR"),
            adj("r2", "1", "Gi1", "10.255.0.1", "FULL/  -"),
            adj("r2", "v3", "Gi3", "10.255.0.1", ""),
        ];
        let out = super::topology("ospf", &t, &view(&["underlay"], &[], &[])).unwrap();
        let edges = underlay_edges(&out);
        let ids: Vec<&str> = edges.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["underlay:r1|r2", "underlay:r1|r3"]);
        let pair = edges[0].facts["adjacencies"].as_array().unwrap();
        assert_eq!(pair.len(), 2);
        assert_eq!(
            pair[0],
            serde_json::json!({
                "a": {"device": "r1", "vrf": "default", "process": "1", "interface": "Gi1", "neighbor": "10.255.0.2", "state": "FULL/  -"},
                "b": {"device": "r2", "vrf": "default", "process": "1", "interface": "Gi1", "neighbor": "10.255.0.1", "state": "FULL/  -"},
                "pairing": "paired",
            })
        );
        assert_eq!(pair[1]["b"]["state"], "unknown");
        assert_eq!(pair[1]["b"]["process"], "v3");
        let absent = &edges[1].facts["adjacencies"][0];
        assert_eq!(absent["pairing"], "absent");
        assert_eq!(
            absent["b"],
            serde_json::json!({"device": "r3", "vrf": "unknown", "process": "unknown", "interface": "Gi2", "neighbor": "unknown", "state": "unknown"})
        );
        let choices = out.underlay.unwrap();
        assert_eq!(choices.protocols, ["ospf"]);
        assert!(choices.families.is_empty());
    }

    /// The ports `a` of `x` and `b` of `y` as the 2 entries of a link in
    /// `Loaded.links`.
    fn wire(t: &mut Loaded, x: &str, a: &str, y: &str, b: &str) {
        let x = (x.to_string(), a.to_string());
        let y = (y.to_string(), b.to_string());
        t.links.entry(x.clone()).or_default().push(y.clone());
        t.links.entry(y).or_default().push(x);
    }

    fn ospf_adjacency(d: &str, interface: &str, neighbor: &str) -> rsim_ingest::control::Adjacency {
        rsim_ingest::control::Adjacency {
            device: d.into(),
            vrf: "default".into(),
            process: "1".into(),
            interface: interface.into(),
            neighbor: neighbor.into(),
            state: "FULL".into(),
        }
    }

    #[test]
    fn ospf_pairing_keeps_ambiguous_ports_and_separates_protocol_versions() {
        let mut t = devices(&["r1", "r2", "r3"]);
        wire(&mut t, "r1", "Gi1", "r2", "Gi2");
        wire(&mut t, "r1", "Gi3", "r3", "Gi4");
        let mut v3 = ospf_adjacency("r2", "Gi2", "10.0.0.1");
        v3.process.version = "ospfv3";
        t.control.adjacencies = vec![
            ospf_adjacency("r1", "Gi1", "10.0.0.2"),
            ospf_adjacency("r2", "Gi2", "10.0.0.1"),
            v3,
            ospf_adjacency("r1", "Gi3", "10.0.0.3"),
            ospf_adjacency("r3", "Gi4", "10.0.0.1"),
            ospf_adjacency("r3", "Gi4", "10.0.0.4"),
        ];
        let mut args = view(&["underlay"], &[], &[]);
        let out = super::topology("ospf", &t, &args).unwrap();
        let edges = underlay_edges(&out);
        assert_eq!(edges[0].facts["adjacencies"][0]["pairing"], "paired");
        assert_eq!(edges[0].facts["adjacencies"][1]["pairing"], "absent");
        assert_eq!(edges[1].facts["adjacencies"][0]["pairing"], "unresolved");
        args.devices = Some(vec!["r1".into(), "r3".into()]);
        let scoped = super::topology("ospf", &t, &args).unwrap();
        assert_eq!(underlay_edges(&scoped)[0].facts, edges[1].facts);
    }

    /// The fact `f` with the egress interfaces `e`.
    fn egress(
        mut f: rsim_ingest::links::BgpPeerFact,
        e: &[&str],
    ) -> rsim_ingest::links::BgpPeerFact {
        f.egress = e.iter().map(|x| x.to_string()).collect();
        f
    }

    /// 2 leaves and 2 spines, each leaf with a link to each spine. leaf1 and
    /// spine1 have an IPv4 and an IPv6 session and an OSPF adjacency on
    /// their link. leaf1 and leaf2 have a multihop EVPN session between
    /// their loopbacks, with an egress interface to each spine. The egress
    /// interface `Vlan9` of spine1 has no link.
    fn fabric_twin() -> Loaded {
        use rsim_ingest::links::{BgpFar, FarSide};
        let at = |d: &str, i: usize| BgpFar::Device {
            device: d.into(),
            vrf: "default".into(),
            side: FarSide::Paired(i),
        };
        let up = Some("Established");
        let mut t = devices(&["leaf1", "leaf2", "spine1", "spine2"]);
        wire(&mut t, "leaf1", "Eth1", "spine1", "Eth1");
        wire(&mut t, "leaf1", "Eth2", "spine2", "Eth1");
        wire(&mut t, "leaf2", "Eth1", "spine1", "Eth2");
        wire(&mut t, "leaf2", "Eth2", "spine2", "Eth2");
        t.bgp.insert(
            "leaf1".into(),
            vec![
                egress(
                    neighbour(
                        "leaf1",
                        "default",
                        "10.0.0.0",
                        "10.0.0.1",
                        "ipv4-unicast",
                        up,
                        at("spine1", 0),
                    ),
                    &["Eth1"],
                ),
                egress(
                    neighbour(
                        "leaf1",
                        "default",
                        "2001:db8::",
                        "2001:db8::1",
                        "ipv6-unicast",
                        up,
                        at("spine1", 1),
                    ),
                    &["Eth1"],
                ),
                egress(
                    neighbour(
                        "leaf1",
                        "default",
                        "192.0.2.2",
                        "192.0.2.1",
                        "l2vpn-evpn",
                        up,
                        at("leaf2", 0),
                    ),
                    &["Eth1", "Eth2"],
                ),
            ],
        );
        t.bgp.insert(
            "spine1".into(),
            vec![
                egress(
                    neighbour(
                        "spine1",
                        "default",
                        "10.0.0.1",
                        "10.0.0.0",
                        "ipv4-unicast",
                        up,
                        at("leaf1", 0),
                    ),
                    &["Eth1"],
                ),
                egress(
                    neighbour(
                        "spine1",
                        "default",
                        "2001:db8::1",
                        "2001:db8::",
                        "ipv6-unicast",
                        up,
                        at("leaf1", 1),
                    ),
                    &["Eth1", "Vlan9"],
                ),
            ],
        );
        t.bgp.insert(
            "leaf2".into(),
            vec![egress(
                neighbour(
                    "leaf2",
                    "default",
                    "192.0.2.1",
                    "192.0.2.2",
                    "l2vpn-evpn",
                    up,
                    at("leaf1", 2),
                ),
                &["Eth1", "Eth2"],
            )],
        );
        t.control.adjacencies = vec![
            ospf_adjacency("leaf1", "Eth1", "10.255.0.11"),
            ospf_adjacency("spine1", "Eth1", "10.255.0.1"),
        ];
        t
    }

    fn link(
        physical: &str,
        a: (&str, &str),
        b: (&str, &str),
        sessions: &[usize],
        adjacencies: &[usize],
    ) -> Value {
        json!({
            "physical": physical,
            "a": {"device": a.0, "interface": a.1},
            "b": {"device": b.0, "interface": b.1},
            "sessions": sessions,
            "adjacencies": adjacencies,
        })
    }

    #[test]
    fn an_underlay_edge_names_the_links_of_its_sessions_and_adjacencies() {
        let out =
            super::topology("fabric", &fabric_twin(), &view(&["underlay"], &[], &[])).unwrap();
        let edges = underlay_edges(&out);
        let ids: Vec<&str> = edges.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["underlay:leaf1|leaf2", "underlay:leaf1|spine1"]);
        // The multihop session between the loopbacks uses the 4 links of
        // the leaves to the spines.
        assert_eq!(
            edges[0].facts["links"],
            json!([
                link(
                    "physical:leaf1|spine1",
                    ("leaf1", "Eth1"),
                    ("spine1", "Eth1"),
                    &[0],
                    &[]
                ),
                link(
                    "physical:leaf1|spine2",
                    ("leaf1", "Eth2"),
                    ("spine2", "Eth1"),
                    &[0],
                    &[]
                ),
                link(
                    "physical:leaf2|spine1",
                    ("leaf2", "Eth1"),
                    ("spine1", "Eth2"),
                    &[0],
                    &[]
                ),
                link(
                    "physical:leaf2|spine2",
                    ("leaf2", "Eth2"),
                    ("spine2", "Eth2"),
                    &[0],
                    &[]
                ),
            ])
        );
        assert_eq!(
            edges[0].facts["sessions"][0]["families"],
            json!(["l2vpn-evpn"])
        );
        // The 2 sessions and the adjacency of leaf1 and spine1 use their one
        // link, and the egress interface Vlan9 has no link.
        assert_eq!(
            edges[1].facts["links"],
            json!([link(
                "physical:leaf1|spine1",
                ("leaf1", "Eth1"),
                ("spine1", "Eth1"),
                &[0, 1],
                &[0]
            )])
        );
        assert_eq!(edges[1].facts["sessions"].as_array().unwrap().len(), 2);
        assert_eq!(edges[1].facts["adjacencies"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn the_underlay_filter_keeps_the_links_of_the_kept_entries() {
        let t = fabric_twin();
        let out =
            super::topology("fabric", &t, &view(&["underlay"], &[], &["ipv6-unicast"])).unwrap();
        let edges = underlay_edges(&out);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].id, "underlay:leaf1|spine1");
        assert_eq!(
            edges[0].facts["links"],
            json!([link(
                "physical:leaf1|spine1",
                ("leaf1", "Eth1"),
                ("spine1", "Eth1"),
                &[0],
                &[0]
            )])
        );
        let out = super::topology("fabric", &t, &view(&["underlay"], &["ospf"], &[])).unwrap();
        let edges = underlay_edges(&out);
        assert_eq!(edges.len(), 1);
        assert_eq!(
            edges[0].facts["links"],
            json!([link(
                "physical:leaf1|spine1",
                ("leaf1", "Eth1"),
                ("spine1", "Eth1"),
                &[],
                &[0]
            )])
        );
    }

    #[test]
    fn an_ospf_adjacency_uses_the_link_of_its_interface_to_the_far_device() {
        let mut t = devices(&["r1", "r2", "r3"]);
        wire(&mut t, "r1", "Gi1", "r2", "Gi1");
        wire(&mut t, "r1", "Gi2", "r3", "Gi2");
        t.control.adjacencies = vec![
            ospf_adjacency("r1", "Gi1", "10.255.0.2"),
            ospf_adjacency("r2", "Gi1", "10.255.0.1"),
            ospf_adjacency("r1", "Gi2", "10.255.0.3"),
        ];
        let out = super::topology("ospf", &t, &view(&["underlay"], &[], &[])).unwrap();
        let edges = underlay_edges(&out);
        assert_eq!(
            edges[0].facts["links"],
            json!([link(
                "physical:r1|r2",
                ("r1", "Gi1"),
                ("r2", "Gi1"),
                &[],
                &[0]
            )])
        );
        // The far side of r3 is absent, and the link of r1 still names it.
        assert_eq!(edges[1].facts["adjacencies"][0]["pairing"], "absent");
        assert_eq!(
            edges[1].facts["links"],
            json!([link(
                "physical:r1|r3",
                ("r1", "Gi2"),
                ("r3", "Gi2"),
                &[],
                &[0]
            )])
        );
    }
}
