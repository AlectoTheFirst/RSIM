//! The OSPF route calculation of one router over its link-state database.
//!
//! - RFC 2328 16.1 runs Dijkstra in each attached area over the router and
//!   network LSAs. A vertex is entered only when its own LSA links back. At
//!   equal cost a network vertex leaves the candidate list before a router
//!   vertex. The second stage adds the stub links and the network prefixes,
//!   and for OSPFv3 the prefixes of the intra-area-prefix LSAs. Over a
//!   point-to-point link the next hop is the address of the neighbour from
//!   its link back, for OSPFv3 the link-local address of its link LSA. Over
//!   a directly attached transit network it is the address of the
//!   neighbour on the segment. Each other vertex takes the next hops of its
//!   parent. A vertex with more than one parent at equal cost takes the
//!   next hops of each parent.
//! - RFC 2328 16.2 gives the inter-area routes from the summary and
//!   ASBR-summary LSAs. An area border router reads only the summary LSAs of
//!   the backbone. A router with no active backbone attachment reads the
//!   summary LSAs of each attached area (RFC 3509). A summary LSA that the
//!   router originates into the same area for the same prefix is an active
//!   area range, and the copy of another border router is ignored.
//! - RFC 2328 16.4 and RFC 3101 2.5 give the external routes from the
//!   AS-external LSAs and, in each attached NSSA, the NSSA LSAs.
//! - A virtual link of the calculating router is not computed (16.3). It
//!   is a gap of the backbone from the cost of the link.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use rsim_core::{Prefix, PrefixTable, SourceSpan, TriePrefixTable};

use super::{
    AreaId, AreaType, BACKBONE, Body, Calculation, Database, ExternalOrder, Gap, GapReach,
    LS_INFINITY, LinkKind, Lsa, LsaType, NextHop, Note, OspfProfile, PathType, Reference, Route,
    RouterId, RouterLink, Version,
};

/// A missing OSPFv3 Link LSA hides the first-hop address, while the
/// router graph still fixes the shortest paths. Carry its identity
/// through SPF so only routes using that first hop inherit the gap.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum Hop {
    Known(NextHop),
    MissingLink(AreaId, Ipv4Addr),
    AddedAdjacency,
}

type Hops = BTreeSet<Hop>;

/// The key of a network vertex: the link-state ID of an OSPFv2 network LSA,
/// the designated router and its interface ID for OSPFv3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum NetKey {
    V2(Ipv4Addr),
    V3(RouterId, u32),
}

impl NetKey {
    fn transit(version: Version, link: &RouterLink) -> Option<Self> {
        match version {
            Version::V2 => Some(Self::V2(link.id)),
            Version::V3 => link.neighbor_interface_id.map(|i| Self::V3(link.id, i)),
        }
    }

    fn lsid(self) -> Ipv4Addr {
        match self {
            NetKey::V2(a) => a,
            NetKey::V3(_, i) => Ipv4Addr::from(i),
        }
    }
}

/// A vertex of the shortest path tree. A network ranks before a router at
/// equal cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Vid {
    Network(NetKey),
    Router(RouterId),
}

/// The router LSAs of one router in one area. OSPFv3 joins the links of
/// all router LSAs of the router.
#[derive(Debug)]
struct RouterV {
    links: Vec<RouterLink>,
    /// Ordered by neighbour and then by position across active LSAs.
    reverse: Option<Box<[(Vid, usize)]>>,
    expired: bool,
    span: SourceSpan,
}

impl RouterV {
    fn peer(version: Version, link: &RouterLink) -> Option<Vid> {
        Some(match link.kind {
            LinkKind::Stub => return None,
            LinkKind::Transit => Vid::Network(NetKey::transit(version, link)?),
            LinkKind::PointToPoint | LinkKind::Virtual => Vid::Router(link.id),
        })
    }

    fn links_to(&self, version: Version, peer: Vid) -> impl Iterator<Item = &RouterLink> {
        let mut scan = self.links.iter();
        let mut indexed = self.reverse.as_ref().map(|entries| {
            let start = entries.partition_point(|(id, _)| *id < peer);
            entries[start..]
                .iter()
                .take_while(move |(id, _)| *id == peer)
        });
        std::iter::from_fn(move || match &mut indexed {
            Some(entries) => entries.next().map(|&(_, i)| &self.links[i]),
            None => scan.find(|link| Self::peer(version, link) == Some(peer)),
        })
    }
}

/// The router, network and link LSAs of one area while a store is read.
#[derive(Default)]
struct AreaLsas {
    routers: BTreeMap<RouterId, RouterV>,
    /// The newest instance of each network LSA.
    networks: BTreeMap<NetKey, Lsa>,
    /// The link LSAs that are not expired, by advertising router and
    /// interface ID. Of 2 LSAs with one key, the later one in the store
    /// stays.
    links: BTreeMap<(RouterId, u32), Lsa>,
}

impl AreaLsas {
    fn add(&mut self, version: Version, lsa: &Lsa) {
        match (&lsa.body, lsa.lsa_type) {
            (Body::Router { links }, LsaType::Router) => {
                let e = self
                    .routers
                    .entry(lsa.adv_router)
                    .or_insert_with(|| RouterV {
                        links: Vec::new(),
                        reverse: None,
                        expired: true,
                        span: lsa.span.clone(),
                    });
                if !lsa.expired() {
                    if e.expired {
                        e.span = lsa.span.clone();
                    }
                    e.expired = false;
                    e.links.extend(links.iter().cloned());
                }
            }
            (Body::Network { .. }, LsaType::Network) => {
                let key = match version {
                    Version::V2 => NetKey::V2(lsa.lsid),
                    Version::V3 => NetKey::V3(lsa.adv_router, u32::from(lsa.lsid)),
                };
                let newer = self.networks.get(&key).is_none_or(|held| lsa.fresher(held));
                if newer {
                    self.networks.insert(key, lsa.clone());
                }
            }
            (Body::Link { .. }, LsaType::Link) if !lsa.expired() => {
                self.links
                    .insert((lsa.adv_router, u32::from(lsa.lsid)), lsa.clone());
            }
            _ => {}
        }
    }

    fn index(mut self, version: Version) -> AreaIndex {
        // A chain needs only a few comparisons per neighbour. Keep those
        // links inline and index the routers with longer adjacency lists.
        for router in self.routers.values_mut().filter(|r| r.links.len() > 8) {
            let mut entries: Vec<_> = router
                .links
                .iter()
                .enumerate()
                .filter_map(|(i, link)| Some((RouterV::peer(version, link)?, i)))
                .collect();
            entries.sort_unstable();
            router.reverse = Some(entries.into_boxed_slice());
        }
        AreaIndex {
            networks: self.networks.into_iter().collect(),
            routers: self.routers.into_iter().collect(),
            links: self.links,
        }
    }
}

/// The index of the router, network and link LSAs of one area of an LSA
/// store. A vertex of the shortest path tree has a number: the networks in
/// the order of their keys, then the routers in the order of their router
/// IDs. The order of the numbers is the order of `Vid`.
#[derive(Debug, Default)]
pub struct AreaIndex {
    /// The newest instance of each network LSA, by key.
    networks: Vec<(NetKey, Lsa)>,
    /// The router LSAs of each router, by router ID.
    routers: Vec<(RouterId, RouterV)>,
    /// The link LSAs that are not expired, by advertising router and
    /// interface ID. Of 2 LSAs with one key, the later one in the store
    /// stays.
    links: BTreeMap<(RouterId, u32), Lsa>,
}

impl AreaIndex {
    /// True when the area has a router or a network vertex.
    fn has_vertices(&self) -> bool {
        !self.routers.is_empty() || !self.networks.is_empty()
    }

    fn vertices(&self) -> usize {
        self.networks.len() + self.routers.len()
    }

    pub(super) fn router_vertex(&self, rid: RouterId) -> Option<usize> {
        self.routers
            .binary_search_by_key(&rid, |(r, _)| *r)
            .ok()
            .map(|i| self.networks.len() + i)
    }

    fn network_vertex(&self, key: NetKey) -> Option<usize> {
        self.networks.binary_search_by_key(&key, |(k, _)| *k).ok()
    }

    fn router(&self, rid: RouterId) -> Option<&RouterV> {
        self.router_vertex(rid)
            .map(|v| &self.routers[v - self.networks.len()].1)
    }

    fn network(&self, key: NetKey) -> Option<&Lsa> {
        self.network_vertex(key).map(|v| &self.networks[v].1)
    }

    fn vid(&self, v: usize) -> Vid {
        match v.checked_sub(self.networks.len()) {
            None => Vid::Network(self.networks[v].0),
            Some(r) => Vid::Router(self.routers[r].0),
        }
    }
}

/// The index of an LSA store: the index of each area of its LSAs, the areas
/// with an NSSA LSA and the routers of its ASBR-summary LSAs.
#[derive(Debug)]
pub struct StoreIndex {
    version: Version,
    areas: BTreeMap<AreaId, Arc<AreaIndex>>,
    nssa: BTreeSet<AreaId>,
    asbr_summaries: BTreeSet<RouterId>,
}

impl StoreIndex {
    /// The index of `lsas`, in their order, for the databases of `version`.
    pub fn new<'a>(version: Version, lsas: impl Iterator<Item = &'a Lsa>) -> StoreIndex {
        let mut areas: BTreeMap<AreaId, AreaLsas> = BTreeMap::new();
        let mut nssa = BTreeSet::new();
        let mut asbr_summaries = BTreeSet::new();
        for lsa in lsas {
            if let Body::AsbrSummary { router, .. } = &lsa.body {
                asbr_summaries.insert(*router);
            }
            let Some(area) = lsa.area else { continue };
            if lsa.lsa_type == LsaType::NssaExternal {
                nssa.insert(area);
            }
            areas.entry(area).or_default().add(version, lsa);
        }
        StoreIndex {
            version,
            areas: areas
                .into_iter()
                .map(|(a, x)| (a, Arc::new(x.index(version))))
                .collect(),
            nssa,
            asbr_summaries,
        }
    }

    pub fn version(&self) -> Version {
        self.version
    }

    /// The index of an area of the store.
    pub fn area(&self, area: AreaId) -> Option<&Arc<AreaIndex>> {
        self.areas.get(&area)
    }
}

/// The index of a database for one calculation: the stores of the database,
/// its own LSAs first, and the index of each area. An area whose router and
/// network LSAs are in one store takes the index of that store. An area with
/// router or network LSAs in 2 or more stores gets an index of its LSAs in
/// the order of `Database::iter_lsas`.
struct Index {
    sources: Vec<Arc<StoreIndex>>,
    areas: BTreeMap<AreaId, Arc<AreaIndex>>,
    area_types: BTreeMap<AreaId, AreaType>,
}

impl Index {
    fn new(db: &Database) -> Index {
        let mut sources = vec![Arc::new(StoreIndex::new(db.version, db.lsas.values()))];
        sources.extend(db.shared.iter().map(|s| s.index(db.version)));
        let mut area_types = db.area_types.clone();
        let mut ids: BTreeSet<AreaId> = BTreeSet::new();
        for s in &sources {
            for a in &s.nssa {
                area_types.insert(*a, AreaType::Nssa);
            }
            ids.extend(s.areas.keys().copied());
        }
        let areas = ids
            .into_iter()
            .map(|a| {
                let with: Vec<&Arc<AreaIndex>> = sources
                    .iter()
                    .filter_map(|s| s.areas.get(&a))
                    .filter(|x| x.has_vertices())
                    .collect();
                let index = match with.as_slice() {
                    [] => Arc::default(),
                    [one] => Arc::clone(one),
                    _ => {
                        let mut merged = AreaLsas::default();
                        for lsa in db.iter_lsas().filter(|l| l.area == Some(a)) {
                            merged.add(db.version, lsa);
                        }
                        Arc::new(merged.index(db.version))
                    }
                };
                (a, index)
            })
            .collect();
        Index {
            sources,
            areas,
            area_types,
        }
    }

    fn area_type(&self, area: AreaId) -> AreaType {
        self.area_types
            .get(&area)
            .copied()
            .unwrap_or(AreaType::Normal)
    }

    fn router(&self, area: AreaId, rid: RouterId) -> Option<&RouterV> {
        self.areas.get(&area)?.router(rid)
    }

    /// The link LSA of a router and an interface ID. Of 2 stores with the
    /// LSA, the later store gives it.
    fn link(&self, area: AreaId, rid: RouterId, id: u32) -> Option<&Lsa> {
        self.sources
            .iter()
            .rev()
            .find_map(|s| s.areas.get(&area)?.links.get(&(rid, id)))
    }

    /// True when a router LSA of `rid` is in an area of the database.
    fn has_router(&self, rid: RouterId) -> bool {
        self.areas.values().any(|a| a.router(rid).is_some())
    }

    fn asbr_summary(&self, rid: RouterId) -> bool {
        self.sources.iter().any(|s| s.asbr_summaries.contains(&rid))
    }
}

/// The fixed inputs of one calculation.
struct Cx<'a> {
    db: &'a Database,
    index: Index,
    root: RouterId,
    profile: OspfProfile,
    by_address: BTreeMap<IpAddr, &'a str>,
    by_id: BTreeMap<u32, &'a str>,
    own_addresses: BTreeSet<IpAddr>,
    /// The links that the calculation adds in each area: the router, the far
    /// router and the cost. Empty except in the calculation of
    /// [`adjacency_reach`].
    extra: BTreeMap<AreaId, Vec<(RouterId, RouterId, u32)>>,
}

impl Cx<'_> {
    fn version(&self) -> Version {
        self.db.version
    }

    /// The interface of the calculating router at the root end of a link.
    fn own_interface(&self, link: &RouterLink) -> Option<String> {
        match self.version() {
            Version::V2 => link
                .data
                .and_then(|d| {
                    if index(d) {
                        self.by_id.get(&u32::from(d))
                    } else {
                        self.by_address.get(&IpAddr::V4(d))
                    }
                })
                .map(|s| s.to_string()),
            Version::V3 => link
                .interface_id
                .and_then(|i| self.by_id.get(&i))
                .map(|s| s.to_string()),
        }
    }

    /// The interface of the calculating router in a prefix.
    fn interface_in(&self, prefix: Prefix) -> Option<String> {
        let matches =
            |p: Prefix| p == prefix || (p.len() >= prefix.len() && prefix.contains(p.addr()));
        if let Some(name) = self
            .db
            .interfaces
            .iter()
            .find(|i| {
                i.address.is_some_and(|(a, _)| prefix.contains(a))
                    || i.prefixes.iter().any(|p| matches(*p))
            })
            .map(|i| i.name.clone())
        {
            return Some(name);
        }
        if self.version() == Version::V3 {
            return self.db.iter_lsas().find_map(|l| {
                if l.lsa_type != LsaType::Link || l.adv_router != self.root || l.expired() {
                    return None;
                }
                match &l.body {
                    Body::Link {
                        prefixes,
                        interface: Some(name),
                        ..
                    } if prefixes.iter().any(|p| matches(*p)) => Some(name.clone()),
                    _ => None,
                }
            });
        }
        None
    }

    fn rfc1583(&self) -> bool {
        self.profile.rfc1583_compatible
    }
}

/// The routes that a gap reaches, while the gaps are collected.
enum Reach {
    All,
    Cost(u32),
    NextHop(u32),
    Prefixes(Vec<Prefix>),
}

struct GapEntry {
    detail: String,
    all: bool,
    bound: Option<u32>,
    missing_vertex: bool,
    prefixes: BTreeSet<Prefix>,
}

/// The key of a gap: the type, the link-state ID, true for no area, and
/// the area.
type GapKey = (LsaType, Ipv4Addr, bool, AreaId);

/// A gap of known prefixes for the check of a forwarding address: a gap of
/// the calculation by its key, or the gap of `Database::gaps` at an index.
#[derive(Clone, Copy)]
enum GapRef {
    Out(GapKey),
    Builder(usize),
}

/// The gaps by type, link-state ID and area, each listed once, and the
/// notes of the calculation.
#[derive(Default)]
struct Out {
    /// Alternate external winners grouped by destination. Each entry is
    /// valid for a separate assignment of the observed E bits.
    external_choices: BTreeMap<Prefix, Vec<NetEntry>>,
    gaps: BTreeMap<GapKey, GapEntry>,
    notes: Vec<Note>,
    /// The index in `Database::gaps` and the prefix of each external route
    /// whose forwarding address a gap of the builder covers.
    covered: Vec<(usize, Prefix)>,
}

impl Out {
    fn gap(
        &mut self,
        version: Version,
        lsa_type: LsaType,
        lsid: Ipv4Addr,
        area: Option<AreaId>,
        detail: &str,
        reach: Reach,
    ) {
        let key = (lsa_type, lsid, area.is_none(), area.unwrap_or(BACKBONE));
        let e = self.gaps.entry(key).or_insert_with(|| {
            let place = area.map(|a| format!(" in area {a}")).unwrap_or_default();
            GapEntry {
                detail: format!("{} LSA {lsid}{place}, {detail}", lsa_type.name(version)),
                all: false,
                bound: None,
                missing_vertex: false,
                prefixes: BTreeSet::new(),
            }
        });
        match reach {
            Reach::All => e.all = true,
            Reach::Cost(c) | Reach::NextHop(c) => {
                e.bound = Some(e.bound.map_or(c, |b| b.min(c)));
                e.missing_vertex |= matches!(reach, Reach::Cost(_));
            }
            Reach::Prefixes(p) => e.prefixes.extend(p),
        }
    }

    /// The gaps that reach only prefixes, with their prefixes.
    fn prefix_gaps(&self) -> Vec<(GapKey, Vec<Prefix>)> {
        self.gaps
            .iter()
            .filter(|(_, e)| !e.all && e.bound.is_none())
            .map(|(k, e)| (*k, e.prefixes.iter().copied().collect()))
            .collect()
    }

    fn note(&mut self, kind: &str, subject: String, detail: String) {
        self.notes.push(Note::new(kind, subject, detail));
    }

    fn gap_list(&self) -> Vec<Gap> {
        self.gaps
            .iter()
            .map(|(&(lsa_type, lsid, no_area, area), e)| Gap {
                lsa_type,
                lsid,
                area: (!no_area).then_some(area),
                detail: e.detail.clone(),
                reach: if e.all {
                    GapReach::All
                } else if let Some(b) = e.bound {
                    GapReach::FromCost(b)
                } else {
                    GapReach::Prefixes(e.prefixes.iter().copied().collect())
                },
            })
            .collect()
    }
}

/// The number of a next-hop set in its `HopPool`.
type HopId = u32;

/// The next-hop sets of one calculation. A set has the number of its first
/// entry, and the empty set is 0.
struct HopPool {
    sets: Vec<Hops>,
    ids: HashMap<Hops, HopId>,
    unions: HashMap<(HopId, HopId), HopId>,
}

impl HopPool {
    const EMPTY: HopId = 0;

    fn new() -> HopPool {
        HopPool {
            sets: vec![Hops::new()],
            ids: HashMap::from([(Hops::new(), HopPool::EMPTY)]),
            unions: HashMap::new(),
        }
    }

    fn get(&self, id: HopId) -> &Hops {
        &self.sets[id as usize]
    }

    fn intern(&mut self, hops: Hops) -> HopId {
        if let Some(id) = self.ids.get(&hops) {
            return *id;
        }
        let id = HopId::try_from(self.sets.len()).expect("fewer than 2^32 next-hop sets");
        self.sets.push(hops.clone());
        self.ids.insert(hops, id);
        id
    }

    fn union(&mut self, a: HopId, b: HopId) -> HopId {
        if a == b || b == HopPool::EMPTY {
            return a;
        }
        if a == HopPool::EMPTY {
            return b;
        }
        let key = (a.min(b), a.max(b));
        if let Some(id) = self.unions.get(&key) {
            return *id;
        }
        let mut set = self.get(a).clone();
        set.extend(self.get(b).iter().cloned());
        let id = self.intern(set);
        self.unions.insert(key, id);
        id
    }
}

#[derive(Clone, Copy, Debug)]
struct Vertex {
    cost: u32,
    hops: HopId,
    /// True for a network with a shortest path that is the direct link of
    /// the calculating router.
    direct: bool,
}

/// An intra-area path to a prefix in one area.
#[derive(Clone, Debug)]
struct Entry {
    cost: u32,
    hops: Hops,
    /// True for a subnet of the calculating router. The route table holds it
    /// as a connected route, and it resolves forwarding addresses.
    direct: bool,
    spans: BTreeSet<SourceSpan>,
}

/// The shortest path tree of one area, by the vertex numbers of its
/// `AreaIndex`.
struct Tree {
    area: Arc<AreaIndex>,
    placed: Vec<Option<Vertex>>,
    prefixes: BTreeMap<Prefix, Entry>,
}

impl Tree {
    fn new(area: Arc<AreaIndex>) -> Tree {
        Tree {
            placed: vec![None; area.vertices()],
            area,
            prefixes: BTreeMap::new(),
        }
    }

    /// The placed routers by router ID.
    fn routers(&self) -> impl Iterator<Item = (RouterId, &Vertex)> {
        let n = self.area.networks.len();
        self.placed[n..]
            .iter()
            .zip(&self.area.routers)
            .filter_map(|(v, (rid, _))| v.as_ref().map(|v| (*rid, v)))
    }

    /// The placed networks by key.
    fn networks(&self) -> impl Iterator<Item = (NetKey, &Vertex)> {
        let n = self.area.networks.len();
        self.placed[..n]
            .iter()
            .zip(&self.area.networks)
            .filter_map(|(v, (key, _))| v.as_ref().map(|v| (*key, v)))
    }

    fn router(&self, rid: RouterId) -> Option<&Vertex> {
        self.placed[self.area.router_vertex(rid)?].as_ref()
    }

    fn network(&self, key: NetKey) -> Option<&Vertex> {
        self.placed[self.area.network_vertex(key)?].as_ref()
    }
}

/// The candidate list of the shortest path tree. The heap orders the
/// candidates by cost and vertex number.
struct Frontier {
    candidates: Vec<Option<Vertex>>,
    heap: BinaryHeap<Reverse<(u32, usize)>>,
}

impl Frontier {
    fn new(vertices: usize) -> Frontier {
        Frontier {
            candidates: vec![None; vertices],
            heap: BinaryHeap::new(),
        }
    }

    fn offer(
        &mut self,
        tree: &Tree,
        pool: &mut HopPool,
        v: usize,
        cost: u32,
        hops: HopId,
        direct: bool,
    ) {
        if tree.placed[v].is_some() {
            return;
        }
        match &mut self.candidates[v] {
            Some(held) if cost == held.cost => {
                held.hops = pool.union(held.hops, hops);
                held.direct |= direct;
            }
            Some(held) if cost > held.cost => {}
            slot => {
                *slot = Some(Vertex { cost, hops, direct });
                self.heap.push(Reverse((cost, v)));
            }
        }
    }
}

/// The prefix length of a mask, or `None` for a mask that is not
/// contiguous.
pub fn mask_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let len = bits.leading_ones();
    (bits.checked_shl(len).unwrap_or(0) == 0).then_some(len as u8)
}

pub(crate) fn v2_prefix(id: Ipv4Addr, mask: Option<Ipv4Addr>) -> Option<Prefix> {
    mask.and_then(mask_len)
        .map(|len| Prefix::new(IpAddr::V4(id), len))
}

fn attached(net: &Lsa) -> &[RouterId] {
    match &net.body {
        Body::Network { attached, .. } => attached,
        _ => &[],
    }
}

/// True if the link data of a point-to-point link is an interface index
/// (RFC 2328 12.4.1.1).
fn index(data: Ipv4Addr) -> bool {
    data.octets()[0] == 0
}

/// The next hop over an unnumbered link from the calculating router to the
/// router `far`: the address of the neighbour `far` on the interface
/// `interface` of the calculating router, from `Database::neighbors`.
fn unnumbered_hop(cx: &Cx<'_>, far: RouterId, interface: Option<&str>) -> Option<NextHop> {
    let interface = interface?;
    let mut addrs = cx
        .db
        .neighbors
        .iter()
        .filter(|n| n.router_id == far && n.interface.as_deref() == Some(interface))
        .filter_map(|n| n.address.filter(IpAddr::is_ipv4))
        .collect::<BTreeSet<_>>()
        .into_iter();
    match (addrs.next(), addrs.next()) {
        (Some(gateway), None) => Some(NextHop {
            gateway,
            interface: Some(interface.to_string()),
        }),
        _ => None,
    }
}

/// The next hops over a point-to-point link from the calculating router
/// (RFC 2328 16.1.1). OSPFv2 takes the interface address of the neighbour
/// from the link data of its link back, and pairs parallel links by the
/// stub subnet of the own end. An own link whose link data is an interface
/// index takes the address of the neighbour on that interface from
/// `Database::neighbors`, and gives a gap with no such address. OSPFv3
/// takes the link-local address of the link LSA of the neighbour on the
/// link back.
fn p2p_hops(
    cx: &Cx<'_>,
    out: &mut Out,
    area: AreaId,
    link: &RouterLink,
    backs: &[&RouterLink],
    bound: u32,
) -> Hops {
    let root = cx.root;
    let far = link.id;
    let version = cx.version();
    let interface = cx.own_interface(link);
    match version {
        Version::V2 => {
            if let Some(own) = link.data
                && index(own)
            {
                if let Some(hop) = unnumbered_hop(cx, far, interface.as_deref()) {
                    return Hops::from([Hop::Known(hop)]);
                }
                out.note(
                    "ospf-unnumbered-link",
                    format!("{area}/{far}"),
                    format!(
                        "the link from {root} to {far} in area {area} is unnumbered, and its link data {own} is an interface index"
                    ),
                );
                out.gap(
                    version,
                    LsaType::Router,
                    far,
                    Some(area),
                    &format!(
                        "the link from {root} to {far} is unnumbered, and its link data {own} is an interface index"
                    ),
                    Reach::NextHop(bound),
                );
                return Hops::new();
            }
            let mut addrs: Vec<Ipv4Addr> = backs
                .iter()
                .filter_map(|b| b.data)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if addrs.is_empty() {
                out.gap(
                    version,
                    LsaType::Router,
                    far,
                    Some(area),
                    &format!("the link back of router {far} to {root} has no interface address"),
                    Reach::NextHop(bound),
                );
                return Hops::new();
            }
            if addrs.len() > 1
                && let Some(own) = link.data
            {
                let root_links = cx
                    .index
                    .router(area, root)
                    .map(|r| r.links.as_slice())
                    .unwrap_or_default();
                if let Some(p) = root_links
                    .iter()
                    .filter(|s| s.kind == LinkKind::Stub)
                    .filter_map(|s| v2_prefix(s.id, s.data))
                    .filter(|p| {
                        p.contains(IpAddr::V4(own))
                            && addrs.iter().any(|a| p.contains(IpAddr::V4(*a)))
                    })
                    .max_by_key(|p| (p.len(), *p))
                {
                    let paired: Vec<Ipv4Addr> = addrs
                        .iter()
                        .copied()
                        .filter(|a| p.contains(IpAddr::V4(*a)))
                        .collect();
                    if !paired.is_empty() {
                        addrs = paired;
                    }
                }
                if addrs.len() > 1 {
                    out.gap(
                        version,
                        LsaType::Router,
                        far,
                        Some(area),
                        &format!(
                            "routers {root} and {far} share {} point-to-point links in area {area}, and no stub link pairs {own} with one of them",
                            addrs.len()
                        ),
                        Reach::NextHop(bound),
                    );
                    return Hops::new();
                }
            }
            let mut numbered = Vec::new();
            for a in addrs {
                if index(a) {
                    out.note(
                        "ospf-unnumbered-link",
                        format!("{area}/{far}"),
                        format!(
                            "the link from {root} to {far} in area {area} is unnumbered, and its link data {a} is an interface index"
                        ),
                    );
                    out.gap(
                        version,
                        LsaType::Router,
                        far,
                        Some(area),
                        &format!(
                            "the link back of router {far} to {root} is unnumbered, and its link data {a} is an interface index"
                        ),
                        Reach::NextHop(bound),
                    );
                } else {
                    numbered.push(a);
                }
            }
            numbered
                .into_iter()
                .map(|a| NextHop {
                    gateway: IpAddr::V4(a),
                    interface: interface.clone(),
                })
                .map(Hop::Known)
                .collect()
        }
        Version::V3 => {
            let paired: Vec<&RouterLink> = match link.neighbor_interface_id {
                Some(n) => backs
                    .iter()
                    .copied()
                    .filter(|b| b.interface_id == Some(n))
                    .collect(),
                None => backs.to_vec(),
            };
            if paired.is_empty() {
                return Hops::new();
            }
            v3_hops(cx, out, area, far, &paired, interface, bound)
        }
    }
}

/// The link-local addresses of a neighbour on its links back, from its link
/// LSAs. A link LSA that the database lacks is a gap.
fn v3_hops(
    cx: &Cx<'_>,
    out: &mut Out,
    area: AreaId,
    far: RouterId,
    backs: &[&RouterLink],
    interface: Option<String>,
    bound: u32,
) -> Hops {
    let mut hops = Hops::new();
    for b in backs {
        let Some(id) = b.interface_id else {
            out.gap(
                Version::V3,
                LsaType::Router,
                far,
                Some(area),
                &format!(
                    "the link back of router {far} to {} has no interface ID",
                    cx.root
                ),
                Reach::NextHop(bound),
            );
            continue;
        };
        let link_lsa = cx.index.link(area, far, id);
        let address = link_lsa.and_then(|l| match &l.body {
            Body::Link { address, .. } => *address,
            _ => None,
        });
        let Some(address) = address else {
            out.gap(
                Version::V3,
                LsaType::Link,
                Ipv4Addr::from(id),
                Some(area),
                &format!(
                    "the link-local address of router {far} on its link to {}",
                    cx.root
                ),
                Reach::Prefixes(Vec::new()),
            );
            hops.insert(Hop::MissingLink(area, Ipv4Addr::from(id)));
            continue;
        };
        let interface = interface.clone().or_else(|| {
            link_lsa.and_then(|l| match &l.body {
                Body::Link { interface, .. } => interface.clone(),
                _ => None,
            })
        });
        hops.insert(Hop::Known(NextHop {
            gateway: IpAddr::V6(address),
            interface,
        }));
    }
    hops
}

/// The next hops to the routers on a transit network that the calculating
/// router is attached to.
fn direct_hops(
    cx: &Cx<'_>,
    out: &mut Out,
    area: AreaId,
    key: NetKey,
    far: RouterId,
    backs: &[&RouterLink],
    bound: u32,
) -> Hops {
    let own = cx
        .index
        .router(area, cx.root)
        .and_then(|r| r.links_to(cx.version(), Vid::Network(key)).next())
        .and_then(|l| cx.own_interface(l));
    match cx.version() {
        Version::V2 => {
            let hops: Hops = backs
                .iter()
                .filter_map(|b| b.data)
                .map(|a| NextHop {
                    gateway: IpAddr::V4(a),
                    interface: own.clone(),
                })
                .map(Hop::Known)
                .collect();
            if hops.is_empty() {
                out.gap(
                    Version::V2,
                    LsaType::Router,
                    far,
                    Some(area),
                    &format!(
                        "the link of router {far} to network {} has no interface address",
                        key.lsid()
                    ),
                    Reach::NextHop(bound),
                );
            }
            hops
        }
        Version::V3 => v3_hops(cx, out, area, far, backs, own, bound),
    }
}

/// An adjacency that is not known: its area, and the router ID and the cost
/// of the interface of each end.
type Adjacency = (AreaId, Vec<(RouterId, u32)>);

/// The prefixes whose route differs between `a` and `b`: a prefix with a
/// route in only one table, or with another path type, cost, next hop,
/// area, origin or forwarding address.
fn changed(a: &BTreeMap<Prefix, NetEntry>, b: &BTreeMap<Prefix, NetEntry>) -> BTreeSet<Prefix> {
    let key = |e: &NetEntry| {
        (
            e.path_type,
            e.cost,
            e.forward_cost,
            e.hops.clone(),
            e.area,
            e.advertising_router,
            e.lsa_type,
            e.tag,
            e.forwarding,
            e.direct,
        )
    };
    a.keys()
        .chain(b.keys())
        .filter(|p| a.get(*p).map(key) != b.get(*p).map(key))
        .copied()
        .collect()
}

/// The gaps of the database `db` for the calculation of `root`, in the order
/// of `Database::gaps`. A gap of an adjacency in an attached area gets the
/// reach `Prefixes` with each prefix whose route differs between `base`, the
/// table of the calculation, and the table of the calculation over `db` and
/// the stores of `Database::beyond` with a link from each end of the
/// adjacency to each other end at the cost of the first end. Of 2 or more
/// adjacencies, each gap also gets each prefix that differs only with the
/// links of all adjacencies. With a gap of `Database::beyond_gaps` that is
/// neither one of these adjacencies nor an external prefix gap, a gap
/// of an adjacency gets the reach
/// `FromCost` with the least cost of an end in `routers` plus the cost of
/// its link, and it is `None` with no end in `routers`. A gap of an
/// adjacency in an area that is not attached is `None`.
fn adjacency_reach(
    db: &Database,
    root: RouterId,
    profile: &OspfProfile,
    attached: &[AreaId],
    base: &BTreeMap<Prefix, NetEntry>,
    routers: &RouterTable,
) -> Vec<Option<Gap>> {
    let mut groups: BTreeMap<Adjacency, BTreeSet<Prefix>> = BTreeMap::new();
    for g in &db.gaps {
        if let (GapReach::Adjacency(ends), Some(area)) = (&g.reach, g.area)
            && attached.contains(&area)
        {
            groups.insert((area, ends.clone()), BTreeSet::new());
        }
    }
    let foreign = db.beyond_gaps.iter().any(|g| match (&g.reach, g.area) {
        (GapReach::Adjacency(ends), Some(area)) => !groups.contains_key(&(area, ends.clone())),
        // A missing external prefix cannot change the path to its ASBR.
        // Keep its cause on that prefix even if the adjacency is uncertain.
        (GapReach::Prefixes(_), _) if g.lsa_type == LsaType::External => false,
        _ => true,
    });
    if foreign {
        return db
            .gaps
            .iter()
            .map(|g| {
                let GapReach::Adjacency(ends) = &g.reach else {
                    return Some(g.clone());
                };
                let area = g.area.filter(|a| attached.contains(a))?;
                let bound = ends
                    .iter()
                    .filter_map(|(rid, metric)| {
                        Some(routers.get(rid)?.get(&area)?.cost.saturating_add(*metric))
                    })
                    .min()?;
                Some(Gap {
                    reach: GapReach::FromCost(bound),
                    ..g.clone()
                })
            })
            .collect();
    }
    if !groups.is_empty() {
        let mut joined = db.clone();
        joined.shared.extend(db.beyond.iter().cloned());
        let mut cx = context(&joined, root, profile);
        let edges = |(area, ends): &Adjacency| {
            let mut out = Vec::new();
            for &(a, cost) in ends {
                for &(b, _) in ends {
                    if a != b {
                        out.push((*area, (a, b, cost)));
                    }
                }
            }
            out
        };
        let mut run = |list: Vec<(AreaId, (RouterId, RouterId, u32))>| {
            cx.extra.clear();
            for (area, e) in list {
                cx.extra.entry(area).or_default().push(e);
            }
            let (table, _, _) = tables(&cx, &mut Out::default(), &mut HopPool::new(), attached);
            changed(base, &table)
        };
        let keys: Vec<Adjacency> = groups.keys().cloned().collect();
        for k in &keys {
            let set = run(edges(k));
            groups.insert(k.clone(), set);
        }
        if keys.len() > 1 {
            let mut rest = run(keys.iter().flat_map(edges).collect());
            for set in groups.values() {
                rest.retain(|p| !set.contains(p));
            }
            for set in groups.values_mut() {
                set.extend(rest.iter().copied());
            }
        }
    }
    db.gaps
        .iter()
        .map(|g| {
            let GapReach::Adjacency(ends) = &g.reach else {
                return Some(g.clone());
            };
            let set = groups.get(&(g.area?, ends.clone()))?;
            Some(Gap {
                reach: GapReach::Prefixes(set.iter().copied().collect()),
                ..g.clone()
            })
        })
        .collect()
}

/// RFC 2328 16.1 over one area.
fn spf(cx: &Cx<'_>, out: &mut Out, pool: &mut HopPool, area: AreaId) -> Tree {
    let root = cx.root;
    let version = cx.version();
    let ax = Arc::clone(&cx.index.areas[&area]);
    let mut tree = Tree::new(Arc::clone(&ax));
    let mut front = Frontier::new(ax.vertices());
    let start = ax
        .router_vertex(root)
        .expect("an attached area has the router LSA of the root");
    front.offer(&tree, pool, start, 0, HopPool::EMPTY, false);
    while let Some(Reverse((cost, v))) = front.heap.pop() {
        rsim_core::work::tick();
        if tree.placed[v].is_some() || front.candidates[v].is_none_or(|c| c.cost != cost) {
            continue;
        }
        let vertex = front.candidates[v].take().expect("the candidate is held");
        tree.placed[v] = Some(vertex);
        match ax.vid(v) {
            Vid::Router(rid) => {
                let rv = &ax.routers[v - ax.networks.len()].1;
                for link in &rv.links {
                    let next = cost.saturating_add(link.metric);
                    match link.kind {
                        LinkKind::Stub => {}
                        LinkKind::Virtual if rid == root => {
                            out.note(
                                "ospf-virtual-link-not-modeled",
                                format!("{area}/{}", link.id),
                                format!(
                                    "the virtual link of router {root} to {} in area {area} is not computed",
                                    link.id
                                ),
                            );
                            out.gap(
                                version,
                                LsaType::Router,
                                root,
                                Some(area),
                                &format!("the virtual link to {} is not computed", link.id),
                                Reach::Cost(next),
                            );
                        }
                        LinkKind::Transit => {
                            let Some(key) = NetKey::transit(version, link) else {
                                out.note(
                                    "malformed-lsa",
                                    format!("{rid}"),
                                    format!(
                                        "the transit link of router {rid} to {} has no interface ID of the designated router",
                                        link.id
                                    ),
                                );
                                continue;
                            };
                            let Some(nv) = ax.network_vertex(key) else {
                                out.gap(
                                    version,
                                    LsaType::Network,
                                    key.lsid(),
                                    Some(area),
                                    &format!("named by a transit link of router {rid}"),
                                    Reach::Cost(next),
                                );
                                continue;
                            };
                            let net = &ax.networks[nv].1;
                            if net.expired() || !attached(net).contains(&rid) {
                                continue;
                            }
                            let hops = if rid == root {
                                HopPool::EMPTY
                            } else {
                                vertex.hops
                            };
                            front.offer(&tree, pool, nv, next, hops, rid == root);
                        }
                        LinkKind::PointToPoint | LinkKind::Virtual => {
                            let Some(fv) = ax.router_vertex(link.id) else {
                                out.gap(
                                    version,
                                    LsaType::Router,
                                    link.id,
                                    Some(area),
                                    &format!(
                                        "named by a {} link of router {rid}",
                                        link.kind.name()
                                    ),
                                    Reach::Cost(next),
                                );
                                continue;
                            };
                            let far = &ax.routers[fv - ax.networks.len()].1;
                            if far.expired {
                                continue;
                            }
                            let mut backs = far.links_to(version, Vid::Router(rid)).peekable();
                            if backs.peek().is_none() {
                                continue;
                            }
                            let hops = if rid == root {
                                let backs: Vec<_> = backs.collect();
                                pool.intern(p2p_hops(cx, out, area, link, &backs, next))
                            } else {
                                vertex.hops
                            };
                            if hops == HopPool::EMPTY {
                                continue;
                            }
                            front.offer(&tree, pool, fv, next, hops, false);
                        }
                    }
                }
                for &(_, far, metric) in cx
                    .extra
                    .get(&area)
                    .into_iter()
                    .flatten()
                    .filter(|(near, ..)| *near == rid)
                {
                    let Some(fv) = ax.router_vertex(far) else {
                        continue;
                    };
                    if ax.routers[fv - ax.networks.len()].1.expired {
                        continue;
                    }
                    let hops = if rid == root {
                        pool.intern(BTreeSet::from([Hop::AddedAdjacency]))
                    } else {
                        vertex.hops
                    };
                    front.offer(&tree, pool, fv, cost.saturating_add(metric), hops, false);
                }
            }
            Vid::Network(key) => {
                let net = &ax.networks[v].1;
                let direct = vertex.direct;
                let members: BTreeSet<RouterId> = attached(net).iter().copied().collect();
                for rid in members {
                    if rid == root {
                        continue;
                    }
                    let Some(fv) = ax.router_vertex(rid) else {
                        out.gap(
                            version,
                            LsaType::Router,
                            rid,
                            Some(area),
                            &format!("attached to network {}", key.lsid()),
                            Reach::Cost(cost),
                        );
                        continue;
                    };
                    let far = &ax.routers[fv - ax.networks.len()].1;
                    if far.expired {
                        continue;
                    }
                    let mut backs = far.links_to(cx.version(), Vid::Network(key)).peekable();
                    if backs.peek().is_none() {
                        continue;
                    }
                    let mut hops = vertex.hops;
                    if direct {
                        let backs: Vec<_> = backs.collect();
                        let own = pool.intern(direct_hops(cx, out, area, key, rid, &backs, cost));
                        hops = pool.union(hops, own);
                    }
                    if hops == HopPool::EMPTY {
                        continue;
                    }
                    front.offer(&tree, pool, fv, cost, hops, false);
                }
            }
        }
    }
    prefixes(cx, out, pool, area, &mut tree);
    tree
}

/// The second stage of 16.1: the stub links and the network prefixes of
/// OSPFv2, and the prefixes of the intra-area-prefix LSAs of OSPFv3.
fn prefixes(cx: &Cx<'_>, out: &mut Out, pool: &HopPool, area: AreaId, tree: &mut Tree) {
    let root = cx.root;
    let mut found = BTreeMap::new();
    match cx.version() {
        Version::V2 => {
            for (rid, v) in tree.routers() {
                let Some(rv) = tree.area.router(rid) else {
                    continue;
                };
                for link in rv.links.iter().filter(|l| l.kind == LinkKind::Stub) {
                    let Some(p) = v2_prefix(link.id, link.data) else {
                        continue;
                    };
                    offer_prefix(
                        &mut found,
                        p,
                        v.cost.saturating_add(link.metric),
                        pool.get(v.hops),
                        rid == root,
                        &rv.span,
                    );
                }
            }
            for (key, v) in tree.networks() {
                let Some(net) = tree.area.network(key) else {
                    continue;
                };
                let mask = match &net.body {
                    Body::Network { mask, .. } => *mask,
                    _ => None,
                };
                let Some(p) = v2_prefix(key.lsid(), mask) else {
                    out.note(
                        "malformed-lsa",
                        key.lsid().to_string(),
                        format!(
                            "{} has no usable mask, and its prefix is left out",
                            net.describe(Version::V2)
                        ),
                    );
                    continue;
                };
                offer_prefix(&mut found, p, v.cost, pool.get(v.hops), v.direct, &net.span);
            }
        }
        Version::V3 => {
            for lsa in cx.db.iter_lsas() {
                if lsa.area != Some(area)
                    || lsa.lsa_type != LsaType::IntraAreaPrefix
                    || lsa.expired()
                {
                    continue;
                }
                let Body::IntraAreaPrefix {
                    reference,
                    router,
                    prefixes,
                } = &lsa.body
                else {
                    continue;
                };
                let vertex = match reference {
                    Reference::Router => tree.router(*router).map(|v| (v, *router == root)),
                    Reference::Network(id) => tree
                        .network(NetKey::V3(*router, *id))
                        .map(|v| (v, v.direct)),
                };
                let Some((v, direct)) = vertex else { continue };
                for (p, metric) in prefixes {
                    offer_prefix(
                        &mut found,
                        *p,
                        v.cost.saturating_add(*metric),
                        pool.get(v.hops),
                        direct,
                        &lsa.span,
                    );
                }
            }
        }
    }
    tree.prefixes = found;
}

fn offer_prefix(
    prefixes: &mut BTreeMap<Prefix, Entry>,
    prefix: Prefix,
    cost: u32,
    hops: &Hops,
    direct: bool,
    span: &SourceSpan,
) {
    let new = || Entry {
        cost,
        hops: hops.clone(),
        direct,
        spans: BTreeSet::from([span.clone()]),
    };
    match prefixes.get_mut(&prefix) {
        None => {
            prefixes.insert(prefix, new());
        }
        Some(held) => {
            if held.direct {
                if direct && cost < held.cost {
                    *held = new();
                }
            } else if direct || cost < held.cost {
                *held = new();
            } else if cost == held.cost {
                held.hops.extend(hops.iter().cloned());
                held.spans.insert(span.clone());
            }
        }
    }
}

/// A routing table entry of destination type router (RFC 2328 section 11)
/// in one area.
#[derive(Clone, Debug)]
struct RouterPath {
    cost: u32,
    hops: Hops,
    area: AreaId,
    path_type: PathType,
}

#[derive(Clone, Debug)]
struct NetEntry {
    path_type: PathType,
    cost: u32,
    hops: Hops,
    area: Option<AreaId>,
    advertising_router: Option<RouterId>,
    lsa_type: Option<LsaType>,
    tag: Option<u32>,
    tag_choices: Option<Arc<[u32]>>,
    p_bit: bool,
    forward_cost: Option<u32>,
    direct: bool,
    /// The intra-area path in each area, for RFC 2328 16.4.1.
    by_area: BTreeMap<AreaId, Entry>,
    forwarding: Option<IpAddr>,
    /// The class of RFC 2328 16.4.1: 0 when the path to the ASBR or the
    /// forwarding address is intra-area through an area other than the
    /// backbone, 1 for each other path.
    asbr_class: u8,
    spans: BTreeSet<SourceSpan>,
    advertisers: BTreeSet<RouterId>,
}

impl NetEntry {
    fn intra(entry: &Entry, area: AreaId) -> NetEntry {
        NetEntry {
            path_type: PathType::IntraArea,
            cost: entry.cost,
            hops: entry.hops.clone(),
            area: Some(area),
            advertising_router: None,
            lsa_type: None,
            tag: None,
            tag_choices: None,
            p_bit: false,
            forward_cost: None,
            direct: entry.direct,
            by_area: BTreeMap::from([(area, entry.clone())]),
            forwarding: None,
            asbr_class: 1,
            spans: entry.spans.clone(),
            advertisers: BTreeSet::new(),
        }
    }
}

type RouterTable = BTreeMap<RouterId, BTreeMap<AreaId, RouterPath>>;

fn install_intra(
    table: &mut BTreeMap<Prefix, NetEntry>,
    prefix: Prefix,
    entry: &Entry,
    area: AreaId,
) {
    let Some(held) = table.get_mut(&prefix) else {
        table.insert(prefix, NetEntry::intra(entry, area));
        return;
    };
    held.by_area.insert(area, entry.clone());
    if held.direct {
        return;
    }
    if entry.direct || entry.cost < held.cost {
        held.cost = entry.cost;
        held.hops = entry.hops.clone();
        held.area = Some(area);
        held.direct = entry.direct;
        held.spans = entry.spans.clone();
    } else if entry.cost == held.cost {
        held.hops.extend(entry.hops.iter().cloned());
        held.spans.extend(entry.spans.iter().cloned());
    }
}

/// The prefixes of the external LSAs of an ASBR.
fn external_prefixes(db: &Database, asbr: RouterId) -> Vec<Prefix> {
    db.iter_lsas()
        .filter(|l| l.adv_router == asbr)
        .filter_map(|l| match &l.body {
            Body::External { prefix, .. } => Some(*prefix),
            _ => None,
        })
        .collect()
}

/// RFC 2328 16.2 over the summary and ASBR-summary LSAs of one area.
fn inter_area(
    cx: &Cx<'_>,
    out: &mut Out,
    area: AreaId,
    table: &mut BTreeMap<Prefix, NetEntry>,
    routers: &mut RouterTable,
) {
    let root = cx.root;
    let version = cx.version();
    let lsas: Vec<&Lsa> = cx
        .db
        .iter_lsas()
        .filter(|l| {
            l.area == Some(area) && matches!(l.lsa_type, LsaType::Summary | LsaType::AsbrSummary)
        })
        .collect();
    let own: BTreeSet<Prefix> = lsas
        .iter()
        .filter(|l| l.adv_router == root && !l.expired())
        .filter_map(|l| match &l.body {
            Body::Summary { prefix, metric } if *metric < LS_INFINITY => Some(*prefix),
            _ => None,
        })
        .collect();
    for lsa in lsas {
        let metric = match &lsa.body {
            Body::Summary { metric, .. } | Body::AsbrSummary { metric, .. } => *metric,
            _ => continue,
        };
        let adv = lsa.adv_router;
        if adv == root || lsa.expired() || metric >= LS_INFINITY {
            continue;
        }
        let border = routers
            .get(&adv)
            .and_then(|m| m.get(&area))
            .filter(|b| b.path_type == PathType::IntraArea)
            .cloned();
        let Some(border) = border else {
            if cx.index.router(area, adv).is_none() {
                let reach: Vec<Prefix> = match &lsa.body {
                    Body::Summary { prefix, .. } => {
                        if table
                            .get(prefix)
                            .is_some_and(|h| h.path_type == PathType::IntraArea)
                        {
                            Vec::new()
                        } else {
                            vec![*prefix]
                        }
                    }
                    Body::AsbrSummary { router, .. } => external_prefixes(cx.db, *router)
                        .into_iter()
                        .filter(|p| {
                            !table.get(p).is_some_and(|h| {
                                matches!(h.path_type, PathType::IntraArea | PathType::InterArea)
                            })
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                if !reach.is_empty() {
                    out.gap(
                        version,
                        LsaType::Router,
                        adv,
                        Some(area),
                        &format!(
                            "the area border router that advertises {}",
                            lsa.describe(version)
                        ),
                        Reach::Prefixes(reach),
                    );
                }
            }
            continue;
        };
        let cost = border.cost.saturating_add(metric);
        match &lsa.body {
            Body::Summary { prefix, .. } => {
                if own.contains(prefix) {
                    continue;
                }
                match table.get_mut(prefix) {
                    Some(h) if h.path_type == PathType::IntraArea => {}
                    Some(h) if h.path_type == PathType::InterArea && cost == h.cost => {
                        h.hops.extend(border.hops.iter().cloned());
                        h.spans.insert(lsa.span.clone());
                    }
                    Some(h) if h.path_type == PathType::InterArea && cost > h.cost => {}
                    _ => {
                        table.insert(
                            *prefix,
                            NetEntry {
                                path_type: PathType::InterArea,
                                cost,
                                hops: border.hops.clone(),
                                area: Some(area),
                                advertising_router: Some(adv),
                                lsa_type: Some(LsaType::Summary),
                                tag: None,
                                tag_choices: None,
                                p_bit: false,
                                forward_cost: None,
                                direct: false,
                                by_area: BTreeMap::new(),
                                forwarding: None,
                                asbr_class: 1,
                                spans: BTreeSet::from([lsa.span.clone()]),
                                advertisers: BTreeSet::new(),
                            },
                        );
                    }
                }
            }
            Body::AsbrSummary { router, .. } => {
                let entries = routers.entry(*router).or_default();
                match entries.get_mut(&area) {
                    Some(h) if h.path_type == PathType::IntraArea => {}
                    Some(h) if cost == h.cost => h.hops.extend(border.hops.iter().cloned()),
                    Some(h) if cost > h.cost => {}
                    _ => {
                        entries.insert(
                            area,
                            RouterPath {
                                cost,
                                hops: border.hops.clone(),
                                area,
                                path_type: PathType::InterArea,
                            },
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

/// The cost, the next hops and the ASBR class of the best path (RFC 2328
/// 16.4.1). Without RFC 1583 compatibility, only the intra-area paths
/// through areas other than the backbone are candidates when one exists.
fn pick(paths: &[RouterPath], rfc1583: bool, asbr: bool) -> (u32, Hops, u8) {
    let preferred: Vec<&RouterPath> = paths
        .iter()
        .filter(|p| p.path_type == PathType::IntraArea && p.area != BACKBONE)
        .collect();
    let (paths, class): (Vec<&RouterPath>, u8) = if !rfc1583 && !preferred.is_empty() {
        (preferred, 0)
    } else {
        (paths.iter().collect(), 1)
    };
    let best = paths.iter().map(|p| p.cost).min().unwrap_or(0);
    let area = paths
        .iter()
        .filter(|p| p.cost == best)
        .map(|p| p.area)
        .max();
    let hops = paths
        .iter()
        .filter(|p| p.cost == best && (!asbr || Some(p.area) == area))
        .flat_map(|p| p.hops.iter().cloned())
        .collect();
    (best, hops, class)
}

/// The longest-prefix lookup of a forwarding address over the intra-area
/// and inter-area routes.
struct Resolver {
    trie: TriePrefixTable<NetEntry>,
}

impl Resolver {
    fn new(table: &BTreeMap<Prefix, NetEntry>) -> Resolver {
        let mut trie = TriePrefixTable::new();
        for (p, e) in table {
            if matches!(e.path_type, PathType::IntraArea | PathType::InterArea) {
                trie.insert(*p, e.clone());
            }
        }
        Resolver { trie }
    }

    fn lookup(&self, address: IpAddr) -> Option<(Prefix, &NetEntry)> {
        self.trie.longest_match(address)
    }
}

/// The internal distance, the next hops and the ASBR class of the path to
/// the ASBR or to the forwarding address of an external LSA (RFC 2328 16.4
/// step 3 with RFC 3101 2.5), or `None` when the LSA is not usable. An ASBR
/// whose router LSA the database holds and that the calculation does not
/// reach makes the LSA not usable. A gap of `prefix_gaps` with a prefix that
/// can give the route of the forwarding address also reaches `prefix`. On
/// a platform with `ignores_unresolved_forwarding_address` false, a
/// forwarding address in no intra-area and no inter-area route, and the
/// forwarding address of an NSSA LSA in no intra-area route of its area,
/// are a gap of `prefix`.
#[allow(clippy::too_many_arguments)]
fn external_path(
    cx: &Cx<'_>,
    out: &mut Out,
    lsa: &Lsa,
    prefix: Prefix,
    forwarding: Option<IpAddr>,
    resolver: &Resolver,
    routers: &RouterTable,
    prefix_gaps: &[(GapRef, LsaType, Vec<Prefix>)],
) -> Option<(u32, Hops, u8)> {
    let nssa = lsa.lsa_type == LsaType::NssaExternal;
    let db = cx.db;
    let entries = routers.get(&lsa.adv_router);
    let paths: Vec<RouterPath> = entries
        .map(|m| {
            m.iter()
                .filter(|(a, e)| {
                    if nssa {
                        Some(**a) == lsa.area && e.path_type == PathType::IntraArea
                    } else {
                        forwarding.is_some() || cx.index.area_type(**a) == AreaType::Normal
                    }
                })
                .map(|(_, e)| e.clone())
                .collect()
        })
        .unwrap_or_default();
    if paths.is_empty() {
        let adv = lsa.adv_router;
        let known = cx.index.has_router(adv) || cx.index.asbr_summary(adv);
        if !known && entries.is_none_or(BTreeMap::is_empty) {
            out.gap(
                    db.version,
                    LsaType::Router,
                    lsa.adv_router,
                    lsa.area,
                    &format!(
                        "the AS boundary router that advertises {}, with no router LSA and no ASBR-summary LSA",
                        lsa.describe(db.version)
                    ),
                    Reach::Prefixes(vec![prefix]),
                );
        }
        // A missing advertiser leaves a gap. Keep the candidate via its
        // forwarding address so the gap can qualify the calculated route.
        if known || forwarding.is_none() {
            return None;
        }
    }
    let Some(fa) = forwarding else {
        return Some(pick(&paths, cx.rfc1583(), true));
    };
    if cx.own_addresses.contains(&fa) {
        return None;
    }
    let found = resolver.lookup(fa);
    for (key, gap_type, gap_prefixes) in prefix_gaps {
        let summary = matches!(
            gap_type,
            LsaType::Summary | LsaType::AsbrSummary | LsaType::External | LsaType::NssaExternal
        );
        let covers = gap_prefixes.iter().any(|m| {
            m.contains(fa)
                && found.is_none_or(|(net, e)| {
                    m.len() > net.len()
                        || (*m == net
                            && (e.path_type == PathType::InterArea
                                || (e.path_type == PathType::IntraArea && !e.direct && !summary)))
                })
        });
        if covers {
            match key {
                GapRef::Out(k) => {
                    if let Some(e) = out.gaps.get_mut(k) {
                        e.prefixes.insert(prefix);
                    }
                }
                GapRef::Builder(i) => out.covered.push((*i, prefix)),
            }
        }
    }
    let unresolved = |out: &mut Out, why: &str| {
        if !cx.profile.ignores_unresolved_forwarding_address {
            out.gap(
                db.version,
                lsa.lsa_type,
                lsa.lsid,
                lsa.area,
                &format!(
                    "the forwarding address {fa} is in {why}, and the platform routes through the AS boundary router when another route reaches the address"
                ),
                Reach::Prefixes(vec![prefix]),
            );
        }
    };
    let Some((net, entry)) = found else {
        unresolved(out, "no intra-area and no inter-area route");
        return None;
    };
    if entry.path_type == PathType::IntraArea {
        let paths: Vec<RouterPath> = entry
            .by_area
            .iter()
            .filter(|(a, _)| !nssa || Some(**a) == lsa.area)
            .map(|(a, e)| RouterPath {
                cost: e.cost,
                hops: if e.direct {
                    Hops::from([Hop::Known(NextHop {
                        gateway: fa,
                        interface: cx.interface_in(net),
                    })])
                } else {
                    e.hops.clone()
                },
                area: *a,
                path_type: PathType::IntraArea,
            })
            .collect();
        if paths.is_empty() {
            unresolved(out, "no intra-area route of the area of the NSSA LSA");
            return None;
        }
        return Some(pick(&paths, cx.rfc1583(), false));
    }
    let area = entry.area?;
    if nssa {
        unresolved(out, "an inter-area route, which an NSSA LSA does not use");
        return None;
    }
    Some(pick(
        &[RouterPath {
            cost: entry.cost,
            hops: entry.hops.clone(),
            area,
            path_type: PathType::InterArea,
        }],
        cx.rfc1583(),
        false,
    ))
}

/// Compares 2 external paths (RFC 2328 16.4 step 6): negative when `new` is
/// preferred, positive when `held` is preferred, zero at equal preference.
fn compare_external(new: &NetEntry, held: &NetEntry, rfc1583: bool) -> i8 {
    if new.path_type != held.path_type {
        return if new.path_type == PathType::External1 {
            -1
        } else {
            1
        };
    }
    if new.path_type == PathType::External2 && new.cost != held.cost {
        return if new.cost < held.cost { -1 } else { 1 };
    }
    if !rfc1583 && new.asbr_class != held.asbr_class {
        return if new.asbr_class < held.asbr_class {
            -1
        } else {
            1
        };
    }
    let distance = |e: &NetEntry| {
        if e.path_type == PathType::External1 {
            e.cost
        } else {
            e.forward_cost.unwrap_or(0)
        }
    };
    match distance(new).cmp(&distance(held)) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Greater => 1,
        std::cmp::Ordering::Equal => 0,
    }
}

/// The rank of an LSA among LSAs of the same destination, cost and
/// forwarding address (RFC 3101 2.5 step 6e): an NSSA LSA with the P bit
/// set, then an AS-external LSA, then an NSSA LSA with the P bit clear, then
/// the higher advertising router. The lower rank is preferred.
fn lsa_rank(e: &NetEntry) -> (u8, Reverse<u32>) {
    let tier = match (e.lsa_type, e.p_bit) {
        (Some(LsaType::NssaExternal), true) => 0,
        (Some(LsaType::External), _) => 1,
        _ => 2,
    };
    (tier, Reverse(e.advertising_router.map_or(0, u32::from)))
}

/// RFC 2328 16.4 and RFC 3101 2.5.
fn externals(
    cx: &Cx<'_>,
    out: &mut Out,
    abr: bool,
    attached: &[AreaId],
    table: &mut BTreeMap<Prefix, NetEntry>,
    routers: &RouterTable,
) {
    let resolver = Resolver::new(table);
    let mut prefix_gaps: Vec<(GapRef, LsaType, Vec<Prefix>)> = out
        .prefix_gaps()
        .into_iter()
        .map(|(k, p)| (GapRef::Out(k), k.0, p))
        .collect();
    for (i, g) in cx.db.gaps.iter().enumerate() {
        if let GapReach::Prefixes(p) = &g.reach {
            prefix_gaps.push((GapRef::Builder(i), g.lsa_type, p.clone()));
        }
    }
    let mut candidates: Vec<&Lsa> = cx
        .db
        .iter_lsas()
        .filter(|l| l.lsa_type == LsaType::External)
        .collect();
    for a in attached {
        candidates.extend(
            cx.db
                .iter_lsas()
                .filter(|l| l.lsa_type == LsaType::NssaExternal && l.area == Some(*a)),
        );
    }
    let mut best_by_prefix: BTreeMap<Prefix, Vec<NetEntry>> = BTreeMap::new();
    let mut optional_type1 = BTreeMap::<Prefix, Vec<NetEntry>>::new();
    for lsa in candidates {
        let Body::External {
            prefix,
            metric,
            metric_type,
            forwarding,
            tag,
            p_bit,
        } = &lsa.body
        else {
            continue;
        };
        if lsa.adv_router == cx.root || lsa.expired() || *metric >= LS_INFINITY {
            continue;
        }
        // RFC 3101 2.5 step 3. A border router must not learn a
        // non-propagating default from another border router.
        if abr
            && lsa.lsa_type == LsaType::NssaExternal
            && prefix.len() == 0
            && (!*p_bit || lsa.area.is_some_and(|a| cx.db.no_summary.contains(&a)))
        {
            continue;
        }
        if table
            .get(prefix)
            .is_some_and(|h| matches!(h.path_type, PathType::IntraArea | PathType::InterArea))
        {
            continue;
        }
        let fa = forwarding.filter(|a| !a.is_unspecified());
        let Some((distance, hops, asbr_class)) =
            external_path(cx, out, lsa, *prefix, fa, &resolver, routers, &prefix_gaps)
        else {
            continue;
        };
        let type1 = *metric_type == Some(1);
        let new = NetEntry {
            path_type: if type1 {
                PathType::External1
            } else {
                PathType::External2
            },
            cost: if type1 {
                distance.saturating_add(*metric)
            } else {
                *metric
            },
            hops,
            area: None,
            advertising_router: Some(lsa.adv_router),
            lsa_type: Some(lsa.lsa_type),
            tag: *tag,
            tag_choices: cx
                .db
                .default_evidence(lsa)
                .and_then(|e| e.tag_choices.clone()),
            p_bit: *p_bit,
            forward_cost: Some(distance),
            direct: false,
            by_area: BTreeMap::new(),
            forwarding: fa,
            asbr_class,
            spans: std::iter::once(lsa.span.clone())
                .chain(cx.db.companion_spans(lsa))
                .collect(),
            advertisers: BTreeSet::from([lsa.adv_router]),
        };
        if !matches!(metric_type, Some(1 | 2)) {
            out.note(
                "malformed-lsa",
                lsa.lsid.to_string(),
                format!(
                    "{} at {} has no usable metric type",
                    lsa.describe(cx.version()),
                    lsa.span
                ),
            );
            optional_type1.entry(*prefix).or_default().push(NetEntry {
                path_type: PathType::External1,
                cost: distance.saturating_add(*metric),
                ..new.clone()
            });
        }
        let list = best_by_prefix.entry(*prefix).or_default();
        if let Some(first) = list.first() {
            match compare_external(&new, first, cx.rfc1583()) {
                v if v < 0 => {
                    list.clear();
                    list.push(new);
                }
                0 => list.push(new),
                _ => {}
            }
        } else {
            list.push(new);
        }
    }
    for (prefix, entries) in best_by_prefix {
        let order = cx.profile.external_order;
        if let Some(mut pending) = optional_type1.remove(&prefix) {
            // With all unknown E bits set, entries contains the normal
            // winners. Otherwise the best enabled E1 tier wins. Lower
            // tiers cannot participate in its ECMP set.
            let rfc = cx.rfc1583();
            pending.sort_by(|x, y| compare_external(x, y, rfc).cmp(&0));
            for tier in pending.chunk_by(|x, y| compare_external(x, y, rfc) == 0) {
                let rank = compare_external(&tier[0], &entries[0], rfc);
                if rank > 0 {
                    break;
                }
                let fixed = if rank == 0 { entries.as_slice() } else { &[] };
                let choices = out.external_choices.entry(prefix).or_default();
                // Only tied optional advertisements can vary together.
                // Keep each distinct set of enabled advertisers.
                let mut enabled = vec![false; tier.len()];
                while let Some(i) = enabled.iter().position(|v| !*v) {
                    enabled[..i].fill(false);
                    enabled[i] = true;
                    let group = fixed
                        .iter()
                        .chain(
                            tier.iter()
                                .zip(&enabled)
                                .filter_map(|(e, use_it)| use_it.then_some(e)),
                        )
                        .cloned()
                        .collect();
                    choices.push(merge_externals(group, order));
                }
            }
        }
        table.insert(prefix, merge_externals(entries, order));
    }
}

/// A finite union is justified only when every surviving route supplies
/// its entire set. One unread tag or a withdrawal leaves that proof open.
fn tag_union<'a>(
    routes: impl Iterator<Item = (Option<u32>, Option<&'a [u32]>)>,
) -> Option<Arc<[u32]>> {
    let mut tags = BTreeSet::new();
    for (tag, choices) in routes {
        if let Some(tag) = tag {
            tags.insert(tag);
        } else {
            tags.extend(choices?.iter().copied());
        }
    }
    (tags.len() > 1).then(|| tags.into_iter().collect())
}

fn merge_externals(entries: Vec<NetEntry>, order: ExternalOrder) -> NetEntry {
    let mut by_fa: BTreeMap<IpAddr, (NetEntry, bool)> = BTreeMap::new();
    let mut no_fa: Vec<(NetEntry, bool)> = Vec::new();
    for e in entries {
        let is_type5 = e.lsa_type == Some(LsaType::External);
        if let Some(fa) = e.forwarding {
            match by_fa.get_mut(&fa) {
                Some((held, has_type5)) => {
                    *has_type5 |= is_type5;
                    if lsa_rank(&e) < lsa_rank(held) {
                        *held = e;
                    }
                }
                None => {
                    by_fa.insert(fa, (e, is_type5));
                }
            }
        } else {
            no_fa.push((e, is_type5));
        }
    }
    let mut ranked: Vec<(NetEntry, bool)> = no_fa;
    ranked.extend(by_fa.into_values());
    let mut survivors: Vec<NetEntry> = match order {
        ExternalOrder::Type5First => {
            if ranked.iter().any(|(_, has_type5)| *has_type5) {
                ranked.retain(|(_, has_type5)| *has_type5);
            }
            ranked.into_iter().map(|(e, _)| e).collect()
        }
        ExternalOrder::Rfc3101 => {
            // Router ID breaks ties at one forwarding address. Keep
            // equal-cost paths through distinct routers in the best tier.
            let best = ranked.iter().map(|(e, _)| lsa_rank(e).0).min();
            ranked
                .into_iter()
                .filter(|(e, _)| Some(lsa_rank(e).0) == best)
                .map(|(e, _)| e)
                .collect()
        }
        ExternalOrder::Merge => ranked.into_iter().map(|(e, _)| e).collect(),
    };
    survivors.sort_by_key(lsa_rank);
    let tag_choices = if survivors.len() > 1 {
        tag_union(survivors.iter().map(|r| (r.tag, r.tag_choices.as_deref())))
    } else {
        survivors.first().and_then(|e| e.tag_choices.clone())
    };
    let mut merged = survivors
        .into_iter()
        .reduce(|mut acc, e| {
            if acc.tag != e.tag {
                acc.tag = None;
            }
            acc.hops.extend(e.hops);
            acc.spans.extend(e.spans);
            acc.advertisers.extend(e.advertisers);
            acc
        })
        .expect("at least one eligible external");
    merged.tag_choices = tag_choices;
    if let Some(adv) = merged.advertising_router {
        merged.advertisers.insert(adv);
    }
    merged
}

/// The own interface addresses of `router_id` known from `db.interfaces` and
/// from its own non-expired LSAs.
fn own_addresses(db: &Database, index: &Index, router_id: RouterId) -> BTreeSet<IpAddr> {
    let mut out = BTreeSet::new();
    for i in &db.interfaces {
        if let Some((a, _)) = i.address {
            out.insert(a);
        }
        out.extend(i.extra_addresses.iter().copied());
        for p in &i.prefixes {
            let max = if p.addr().is_ipv4() { 32 } else { 128 };
            if p.len() == max {
                out.insert(p.addr());
            }
        }
    }
    match db.version {
        Version::V2 => {
            for rv in index.areas.values().filter_map(|a| a.router(router_id)) {
                if rv.expired {
                    continue;
                }
                for l in &rv.links {
                    match l.kind {
                        LinkKind::PointToPoint | LinkKind::Transit | LinkKind::Virtual => {
                            if let Some(d) = l.data
                                && d.octets()[0] != 0
                            {
                                out.insert(IpAddr::V4(d));
                            }
                        }
                        LinkKind::Stub => {
                            if l.data == Some(Ipv4Addr::BROADCAST) {
                                out.insert(IpAddr::V4(l.id));
                            }
                        }
                    }
                }
            }
        }
        Version::V3 => {
            for lsa in db.iter_lsas() {
                if lsa.expired() {
                    continue;
                }
                match &lsa.body {
                    Body::Link {
                        address: Some(a), ..
                    } if lsa.adv_router == router_id => {
                        out.insert(IpAddr::V6(*a));
                    }
                    Body::IntraAreaPrefix {
                        reference: Reference::Router,
                        router,
                        prefixes,
                    } if *router == router_id => {
                        for (p, _) in prefixes {
                            if p.len() == 128 {
                                out.insert(p.addr());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    out
}

/// The routing table of the calculation over the areas `attached`, the
/// routers of each area, and true if the router is an area border router:
/// the trees of 16.1, the inter-area routes of 16.2 and the external routes
/// of 16.4.
fn tables(
    cx: &Cx<'_>,
    out: &mut Out,
    pool: &mut HopPool,
    attached: &[AreaId],
) -> (BTreeMap<Prefix, NetEntry>, RouterTable, bool) {
    let trees: BTreeMap<AreaId, Tree> = attached
        .iter()
        .map(|a| (*a, spf(cx, out, pool, *a)))
        .collect();
    let mut table: BTreeMap<Prefix, NetEntry> = BTreeMap::new();
    let mut routers: RouterTable = BTreeMap::new();
    for (area, tree) in &trees {
        for (rid, v) in tree.routers() {
            routers.entry(rid).or_default().insert(
                *area,
                RouterPath {
                    cost: v.cost,
                    hops: pool.get(v.hops).clone(),
                    area: *area,
                    path_type: PathType::IntraArea,
                },
            );
        }
        for (prefix, entry) in &tree.prefixes {
            install_intra(&mut table, *prefix, entry, *area);
        }
    }
    let active_backbone = trees
        .get(&BACKBONE)
        .is_some_and(|t| t.routers().nth(1).is_some());
    let abr = attached.len() > 1 && active_backbone;
    let summary_areas = if abr {
        vec![BACKBONE]
    } else {
        attached.to_vec()
    };
    for area in summary_areas {
        inter_area(cx, out, area, &mut table, &mut routers);
    }
    if abr && !cx.db.virtual_link_endpoints.is_empty() {
        let transit = cx
            .db
            .virtual_link_endpoints
            .iter()
            .filter_map(|(a, rid)| {
                (*a != BACKBONE && trees.get(a)?.router(*rid).is_some()).then_some(*a)
            })
            .collect::<BTreeSet<_>>();
        transit_summaries(cx, &transit, &mut table, &mut routers);
    }
    externals(cx, out, abr, attached, &mut table, &routers);
    (table, routers, abr)
}

/// RFC 2328 16.3. A transit area can improve a route through the
/// backbone. It cannot change the path type or introduce a destination.
fn transit_summaries(
    cx: &Cx<'_>,
    transit: &BTreeSet<AreaId>,
    table: &mut BTreeMap<Prefix, NetEntry>,
    routers: &mut RouterTable,
) {
    for lsa in cx.db.iter_lsas() {
        let Some(area) = lsa.area else { continue };
        if !transit.contains(&area) || lsa.adv_router == cx.root || lsa.expired() {
            continue;
        }
        let Some(border) = routers
            .get(&lsa.adv_router)
            .and_then(|paths| paths.get(&area))
            .cloned()
        else {
            continue;
        };
        match &lsa.body {
            Body::Summary { prefix, metric } if *metric < LS_INFINITY => {
                let Some(path) = table.get_mut(prefix) else {
                    continue;
                };
                let cost = border.cost.saturating_add(*metric);
                if path.area != Some(BACKBONE) || cost > path.cost {
                    continue;
                }
                if cost < path.cost {
                    path.cost = cost;
                    path.hops.clear();
                    path.direct = false;
                    path.advertising_router = Some(lsa.adv_router);
                }
                path.hops.extend(border.hops);
                path.spans.insert(lsa.span.clone());
            }
            Body::AsbrSummary { router, metric } if *metric < LS_INFINITY => {
                let Some(path) = routers
                    .get_mut(router)
                    .and_then(|paths| paths.get_mut(&BACKBONE))
                else {
                    continue;
                };
                let cost = border.cost.saturating_add(*metric);
                if cost < path.cost {
                    path.cost = cost;
                    path.hops = border.hops;
                } else if cost == path.cost {
                    path.hops.extend(border.hops);
                }
            }
            _ => {}
        }
    }
}

/// The context of the calculation of the router `router_id` over `db`.
fn context<'a>(db: &'a Database, router_id: RouterId, profile: &OspfProfile) -> Cx<'a> {
    let index = Index::new(db);
    let own = own_addresses(db, &index, router_id);
    Cx {
        db,
        index,
        root: router_id,
        profile: *profile,
        by_address: db
            .interfaces
            .iter()
            .filter_map(|i| i.address.map(|(a, _)| (a, i.name.as_str())))
            .collect(),
        by_id: db
            .interfaces
            .iter()
            .filter_map(|i| i.interface_id.map(|id| (id, i.name.as_str())))
            .collect(),
        own_addresses: own,
        extra: BTreeMap::new(),
    }
}

/// The OSPF routes that the router `router_id` computes from its database
/// `db`, with the defaults of `profile`. A database with no router LSA of
/// the router gives no route and a gap. The gaps of the calculation include
/// the gaps of the database.
pub fn compute(db: &Database, router_id: RouterId, profile: &OspfProfile) -> Calculation {
    rsim_core::work::tick();
    let conflicts: Vec<_> = db.conflicts().collect();
    if conflicts.is_empty() {
        return compute_selected(db, router_id, profile);
    }
    let mut resolved = db.clone();
    // Resolve router flags per choice. Keep the external headers for
    // evidence even when a different key has conflicting reports.
    resolved
        .alternatives
        .retain(|key, _| key.lsa_type != LsaType::Router);
    let mut positions = vec![0; conflicts.len()];
    let mut first = None;
    let mut routes = BTreeMap::<Prefix, Vec<Option<Route>>>::new();
    loop {
        for ((key, choices), pos) in conflicts.iter().zip(&positions) {
            resolved.select(*key, choices[*pos].clone());
        }
        let mut calc = compute_selected(&resolved, router_id, profile);
        for prefix in routes.keys().copied().collect::<Vec<_>>() {
            if calc.route(prefix).is_none() {
                let found = routes.get_mut(&prefix).unwrap();
                if !found.contains(&None) {
                    found.push(None);
                }
            }
        }
        for r in std::mem::take(&mut calc.routes) {
            let found = routes.entry(r.prefix).or_insert_with(|| {
                if first.is_some() {
                    vec![None]
                } else {
                    Vec::new()
                }
            });
            let one = Some(r);
            if !found.contains(&one) {
                found.push(one);
            }
        }
        let base = first.get_or_insert_with(|| calc.clone());
        base.router_costs
            .retain(|k, c| calc.router_costs.get(k) == Some(c));
        base.external_advertisers
            .retain(|k, c| calc.external_advertisers.get(k) == Some(c));
        base.notes.extend(calc.notes);
        let mut more = false;
        for (pos, (_, choices)) in positions.iter_mut().zip(&conflicts) {
            *pos += 1;
            if *pos < choices.len() {
                more = true;
                break;
            }
            *pos = 0;
        }
        if !more {
            break;
        }
    }
    let mut calc = first.unwrap();
    let mut evidence = Vec::new();
    for (_, choices) in conflicts {
        let detail = choices[0].describe(db.version);
        let spans = choices
            .iter()
            .map(|l| l.span.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        calc.notes.push(Note::new(
            "conflicting-lsa",
            detail,
            format!("conflicting instances at {spans}"),
        ));
        evidence.extend(choices.iter().map(|l| l.span.clone()));
    }
    calc.notes.sort();
    calc.notes.dedup();
    for outcomes in routes.into_values() {
        calc.routes
            .push(reconcile(outcomes, "conflicting LSA instances", &evidence));
    }
    calc
}

/// Project forwarding separately from the attributes used to rank and
/// redistribute the route. Two alternative winners are never ECMP peers.
fn reconcile(mut outcomes: Vec<Option<Route>>, reason: &str, evidence: &[SourceSpan]) -> Route {
    if outcomes.len() == 1 {
        return outcomes.pop().unwrap().unwrap();
    }
    let mut route = outcomes.iter().flatten().next().unwrap().clone();
    let mut spans = BTreeSet::new();
    for other in &outcomes {
        let Some(r) = other else {
            route.unknown = Some(format!("{reason} could withdraw {}", route.prefix));
            continue;
        };
        spans.extend(r.spans.iter().cloned());
        if r.advertising_router != route.advertising_router {
            route.advertising_router = None;
        }
        if r.tag != route.tag {
            route.tag = None;
        }
        if r.unknown != route.unknown
            || r.next_hops != route.next_hops
            || r.selection != route.selection
        {
            route.unknown = Some(format!("{reason} give different paths to {}", route.prefix));
        }
    }
    if route.unknown.is_some() {
        route.tag_choices = None;
        route.next_hops.clear();
        route.advertising_router = None;
        route.selection = None;
    } else if route.tag.is_none() {
        route.tag_choices = tag_union(
            outcomes
                .iter()
                .flatten()
                .map(|r| (r.tag, r.tag_choices.as_deref())),
        );
    }
    spans.extend(evidence.iter().cloned());
    route.spans = spans.into_iter().collect();
    route.alternatives = outcomes;
    route
}

fn compute_selected(db: &Database, router_id: RouterId, profile: &OspfProfile) -> Calculation {
    rsim_core::work::tick();
    let cx = context(db, router_id, profile);
    // Keep diagnostics from the source database, including a contradictory
    // external type that the reader represented as alternate instances.
    let mut out = Out {
        notes: db.notes.clone(),
        ..Out::default()
    };
    let root = router_id;
    let attached: Vec<AreaId> = cx
        .index
        .areas
        .keys()
        .copied()
        .filter(|a| cx.index.router(*a, root).is_some())
        .collect();
    let mut calc = Calculation {
        router_id,
        version: db.version,
        routes: Vec::new(),
        router_costs: BTreeMap::new(),
        gaps: Vec::new(),
        notes: Vec::new(),
        area_border_router: false,
        external_advertisers: BTreeMap::new(),
    };
    if attached.is_empty() {
        out.gap(
            db.version,
            LsaType::Router,
            root,
            None,
            "the router LSA of the calculating router",
            Reach::All,
        );
        calc.gaps = out.gap_list();
        calc.gaps.extend(
            db.gaps
                .iter()
                .filter(|g| !matches!(g.reach, GapReach::Adjacency(_)))
                .cloned(),
        );
        calc.notes = out.notes;
        return calc;
    }
    let mut pool = HopPool::new();
    let (table, routers, abr) = tables(&cx, &mut out, &mut pool, &attached);
    let covered = std::mem::take(&mut out.covered);

    let mut db_gaps = adjacency_reach(db, root, profile, &attached, &table, &routers);
    for (i, prefix) in covered {
        if let Some(g) = &mut db_gaps[i]
            && let GapReach::Prefixes(p) = &mut g.reach
            && !p.contains(&prefix)
        {
            p.push(prefix);
            p.sort();
        }
    }
    if out.gaps.keys().any(|k| k.0 == LsaType::Link) {
        for (prefix, entry) in &table {
            for path in
                std::iter::once(entry).chain(out.external_choices.get(prefix).into_iter().flatten())
            {
                for hop in &path.hops {
                    if let Hop::MissingLink(area, id) = hop {
                        out.gaps
                            .get_mut(&(LsaType::Link, *id, false, *area))
                            .expect("an unresolved hop records its Link LSA")
                            .prefixes
                            .insert(*prefix);
                    }
                }
            }
        }
    }
    let mut gaps = out.gap_list();
    if db.gaps.iter().any(|g| {
        matches!(g.reach, GapReach::Adjacency(_)) && g.area.is_some_and(|a| attached.contains(&a))
    }) {
        gaps.extend(
            db.beyond_gaps
                .iter()
                .filter(|g| {
                    g.lsa_type == LsaType::External && matches!(g.reach, GapReach::Prefixes(_))
                })
                .cloned(),
        );
    }
    // An unknown type in a remote area affects summaries and external
    // routes. Intra-area paths within the root's own area do not cross it.
    let missing_type = |gap: &Gap| {
        db.version == Version::V3
            && gap.reach == GapReach::All
            && gap.area.is_some_and(|area| {
                !db.area_types.contains_key(&area) && *gap == Gap::missing_v3_area_type(area)
            })
    };
    for mut gap in db_gaps.into_iter().flatten() {
        if missing_type(&gap) && gap.area.is_some_and(|a| !attached.contains(&a)) {
            gap.reach = GapReach::InterArea;
        }
        gaps.push(gap);
    }
    let all = gaps
        .iter()
        .find(|g| g.reach == GapReach::All && !missing_type(g));
    let area_gaps = gaps.iter().filter(|g| missing_type(g)).collect::<Vec<_>>();
    let unknown_area = |e: &NetEntry| {
        area_gaps
            .iter()
            .copied()
            .find(|g| e.path_type != PathType::IntraArea || e.area == g.area)
    };
    // A missing vertex can conceal an intra-area route, which wins
    // over an inter-area or external route regardless of cost. Missing
    // first-hop addresses leave the graph and its distances intact.
    let vertex = out
        .gaps
        .values()
        .position(|g| g.missing_vertex)
        .map(|i| &gaps[i])
        .or_else(|| {
            gaps[out.gaps.len()..]
                .iter()
                .find(|g| matches!(g.reach, GapReach::FromCost(_)))
        });
    let bound = gaps
        .iter()
        .filter_map(|g| match g.reach {
            GapReach::FromCost(b) => Some((b, g)),
            _ => None,
        })
        .min_by_key(|(b, _)| *b);
    for (prefix, mut e) in table {
        if e.direct || db.own_stubs.contains(&prefix) {
            continue;
        }
        if !e.advertisers.is_empty() {
            calc.external_advertisers.insert(
                prefix,
                std::mem::take(&mut e.advertisers).into_iter().collect(),
            );
        }
        let make_route = |e: NetEntry| {
            let gap = all
                .or_else(|| unknown_area(&e))
                .or_else(|| match e.path_type {
                    PathType::IntraArea => bound
                        .filter(|(b, _)| e.cost >= *b)
                        .map(|(_, g)| g)
                        .or_else(|| {
                            gaps.iter().find(|g| {
                            !matches!(
                                g.lsa_type,
                                LsaType::Summary
                                    | LsaType::AsbrSummary
                                    | LsaType::External
                                    | LsaType::NssaExternal
                            ) && matches!(&g.reach, GapReach::Prefixes(p) if p.contains(&prefix))
                        })
                        }),
                    path_type => vertex
                        .or_else(|| {
                            bound
                                .filter(|(b, _)| e.forward_cost.unwrap_or(e.cost) >= *b)
                                .map(|(_, g)| g)
                        })
                        .or_else(|| {
                            gaps.iter().find(|g| match &g.reach {
                                GapReach::Prefixes(p) => p.contains(&prefix),
                                GapReach::InterArea => true,
                                GapReach::External => path_type != PathType::InterArea,
                                GapReach::Import(range) => {
                                    path_type != PathType::InterArea && range.includes(prefix)
                                }
                                GapReach::All | GapReach::FromCost(_) | GapReach::Adjacency(_) => {
                                    false
                                }
                            })
                        }),
                });
            let next_hops: Vec<NextHop> = e
                .hops
                .into_iter()
                .filter_map(|hop| match hop {
                    Hop::Known(next) => Some(next),
                    Hop::MissingLink(..) => None,
                    Hop::AddedAdjacency => {
                        unreachable!("added links belong to alternate calculations")
                    }
                })
                .collect();
            let limit = db
                .max_paths
                .unwrap_or_else(|| profile.max_paths(db.version));
            let selection = (next_hops.len() > limit as usize).then(|| {
                format!(
                    "the router installs {limit} of the {} equal-cost paths",
                    next_hops.len()
                )
            });
            Route {
                alternatives: Vec::new(),
                prefix,
                path_type: e.path_type,
                metric: e.cost,
                forward_metric: e.forward_cost,
                area: e.area,
                advertising_router: e.advertising_router,
                lsa_type: e.lsa_type,
                tag: e.tag,
                tag_choices: e.tag_choices,
                next_hops,
                spans: e.spans.into_iter().collect(),
                unknown: gap.map(|g| format!("database gap: {}", g.detail)),
                selection,
            }
        };
        let mut route = make_route(e);
        if let Some(choices) = out.external_choices.remove(&prefix) {
            let mut outcomes = vec![Some(route)];
            for entry in choices {
                if calc
                    .external_advertisers
                    .get(&prefix)
                    .is_some_and(|primary| !primary.iter().eq(entry.advertisers.iter()))
                {
                    calc.external_advertisers.remove(&prefix);
                }
                let alternate = Some(make_route(entry));
                if !outcomes.contains(&alternate) {
                    outcomes.push(alternate);
                }
            }
            route = reconcile(outcomes, "external metric types 1 and 2", &[]);
            if route.advertising_router.is_none() {
                calc.external_advertisers.remove(&prefix);
            }
        }
        calc.routes.push(route);
    }
    for (rid, m) in &routers {
        if *rid == root {
            continue;
        }
        for (area, p) in m {
            calc.router_costs.insert((*area, *rid), p.cost);
        }
    }
    calc.gaps = gaps;
    calc.notes = out.notes;
    calc.area_border_router = abr;
    calc
}

/// The calculations of `jobs`, each a database, the router ID and the
/// profile of [`compute`], in the order of the jobs. Up to `threads` threads
/// run them. Each thread takes the next job by its number, and each result
/// goes to the place of its job.
pub fn compute_all(
    jobs: &[(&Database, RouterId, OspfProfile)],
    threads: usize,
) -> Vec<Calculation> {
    let threads = threads.clamp(1, jobs.len().max(1));
    if threads == 1 {
        return jobs
            .iter()
            .map(|(db, rid, profile)| compute(db, *rid, profile))
            .collect();
    }
    let next = AtomicUsize::new(0);
    let stop = rsim_core::work::Stop::current();
    let parts: Vec<Vec<(usize, Calculation)>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    stop.scope(|| {
                        let mut done = Vec::new();
                        loop {
                            let i = next.fetch_add(1, AtomicOrdering::Relaxed);
                            let Some((db, rid, profile)) = jobs.get(i) else {
                                break;
                            };
                            done.push((i, compute(db, *rid, profile)));
                        }
                        done
                    })
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    });
    let mut out: Vec<Option<Calculation>> = (0..jobs.len()).map(|_| None).collect();
    for (i, calc) in parts.into_iter().flatten() {
        out[i] = Some(calc);
    }
    out.into_iter()
        .map(|c| c.expect("each job has a calculation"))
        .collect()
}

/// The thread count of [`compute_all`] for `jobs` calculations: the
/// available parallelism of the host, at most `jobs`.
pub fn threads_for(jobs: usize) -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(jobs.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::Platform;

    fn v4(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn router_lsa(rid: &str, area: &str, links: Vec<RouterLink>) -> Lsa {
        Lsa {
            lsa_type: LsaType::Router,
            area: Some(v4(area)),
            lsid: v4(rid),
            adv_router: v4(rid),
            seq: None,
            checksum: None,
            generated: true,
            virtual_link_endpoint: false,
            age: None,
            body: Body::Router { links },
            span: SourceSpan::line("lsdb", 1),
        }
    }

    fn p2p_link(peer: &str, own: &str, metric: u32) -> RouterLink {
        RouterLink {
            kind: LinkKind::PointToPoint,
            id: v4(peer),
            data: Some(v4(own)),
            metric,
            interface_id: None,
            neighbor_interface_id: None,
        }
    }

    fn stub_link(net: &str, mask: &str, metric: u32) -> RouterLink {
        RouterLink {
            kind: LinkKind::Stub,
            id: v4(net),
            data: Some(v4(mask)),
            metric,
            interface_id: None,
            neighbor_interface_id: None,
        }
    }

    #[test]
    fn reverse_links_preserve_lsa_order_and_only_match_the_right_vertex() {
        let rid = "192.0.2.1";
        let peer = "192.0.2.2";
        let area = "0.0.0.1";
        let first = p2p_link(peer, "198.51.100.1", 30);
        let second = RouterLink {
            kind: LinkKind::Virtual,
            metric: 10,
            ..first.clone()
        };
        let transit = |id| RouterLink {
            kind: LinkKind::Transit,
            neighbor_interface_id: id,
            ..first.clone()
        };
        let mut expired = router_lsa(rid, area, vec![first.clone()]);
        expired.age = Some(3600);
        let mut lsas = vec![
            router_lsa(
                rid,
                area,
                vec![transit(Some(3)), first.clone(), transit(None)],
            ),
            expired,
            router_lsa(
                rid,
                area,
                vec![second.clone(), transit(Some(2)), transit(Some(3))],
            ),
            router_lsa(rid, "0.0.0.0", vec![second.clone()]),
        ];
        for indexed in [false, true] {
            if indexed {
                lsas.push(router_lsa(
                    rid,
                    area,
                    vec![p2p_link("192.0.2.4", "203.0.113.1", 1); 8],
                ));
            }
            for version in [Version::V2, Version::V3] {
                let index = StoreIndex::new(version, lsas.iter());
                let router = index.area(v4(area)).unwrap().router(v4(rid)).unwrap();
                assert_eq!(router.reverse.is_some(), indexed);
                let backs = |peer| router.links_to(version, peer).cloned().collect::<Vec<_>>();
                assert_eq!(
                    backs(Vid::Router(v4(peer))),
                    [first.clone(), second.clone()]
                );
                assert!(backs(Vid::Router(v4("192.0.2.3"))).is_empty());
                if version == Version::V2 {
                    assert_eq!(
                        backs(Vid::Network(NetKey::V2(v4(peer)))),
                        [
                            transit(Some(3)),
                            transit(None),
                            transit(Some(2)),
                            transit(Some(3))
                        ]
                    );
                } else {
                    assert_eq!(
                        backs(Vid::Network(NetKey::V3(v4(peer), 3))),
                        [transit(Some(3)), transit(Some(3))]
                    );
                    assert_eq!(
                        backs(Vid::Network(NetKey::V3(v4(peer), 2))),
                        [transit(Some(2))]
                    );
                }
            }
        }
    }

    #[test]
    fn type5_preferred_over_non_equivalent_type7_at_equal_cost() {
        let r1 = "198.51.100.1";
        let r2 = "198.51.100.2";
        let r3 = "198.51.100.3";
        let area1 = "0.0.0.1";
        let base_lsas = vec![
            router_lsa(
                r1,
                area1,
                vec![
                    p2p_link(r2, "192.0.2.1", 10),
                    stub_link("192.0.2.0", "255.255.255.252", 10),
                    p2p_link(r3, "192.0.2.5", 10),
                    stub_link("192.0.2.4", "255.255.255.252", 10),
                ],
            ),
            router_lsa(
                r2,
                area1,
                vec![
                    p2p_link(r1, "192.0.2.2", 10),
                    stub_link("192.0.2.0", "255.255.255.252", 10),
                ],
            ),
            router_lsa(
                r3,
                area1,
                vec![
                    p2p_link(r1, "192.0.2.6", 10),
                    stub_link("192.0.2.4", "255.255.255.252", 10),
                ],
            ),
        ];
        let ext_pfx: Prefix = "203.0.113.0/24".parse().unwrap();
        let make_ext = |lsa_type: LsaType, adv: &str, fa: Option<&str>, p_bit: bool| Lsa {
            lsa_type,
            area: (lsa_type == LsaType::NssaExternal).then_some(v4(area1)),
            lsid: v4("203.0.113.0"),
            adv_router: v4(adv),
            seq: None,
            checksum: None,
            generated: true,
            virtual_link_endpoint: false,
            age: None,
            body: Body::External {
                prefix: ext_pfx,
                metric: 20,
                metric_type: Some(2),
                forwarding: fa.map(|s| IpAddr::V4(v4(s))),
                tag: None,
                p_bit,
            },
            span: SourceSpan::line("lsdb", 1),
        };

        let mut ecmp = Database::new(Version::V2, "default", "1");
        for l in base_lsas.iter().cloned() {
            ecmp.insert(l);
        }
        for router in [r2, r3] {
            ecmp.insert(make_ext(LsaType::External, router, None, false));
        }
        let xe = compute(&ecmp, v4(r1), &OspfProfile::of(Platform::Iosxe));
        assert_eq!(xe.route(ext_pfx).unwrap().next_hops.len(), 2);

        // At equal cost:
        // - IOS-XR (RFC 1587 §3.5): Type-5 LSA with FA 192.0.2.2 wins over Type-7 LSA with FA 192.0.2.6.
        // - IOS-XE (Cisco doc 212608 / RFC 3101 §2.5 step 6e): Type-7 LSA with P-bit wins over Type-5.
        // - FRR/VyOS (ospf_route_copy_nexthops): merges equal-cost Type-5 and Type-7 next hops.
        let mut db1 = Database::new(Version::V2, "default", "1");
        for l in base_lsas.iter().cloned() {
            db1.insert(l);
        }
        db1.insert(make_ext(LsaType::External, r2, Some("192.0.2.2"), false));
        db1.insert(make_ext(LsaType::NssaExternal, r3, Some("192.0.2.6"), true));
        let c1_xr = compute(&db1, v4(r1), &OspfProfile::of(Platform::Iosxr));
        let route1_xr = c1_xr.route(ext_pfx).unwrap();
        assert_eq!(route1_xr.lsa_type, Some(LsaType::External));
        assert_eq!(route1_xr.next_hops.len(), 1);
        assert_eq!(route1_xr.next_hops[0].gateway, IpAddr::V4(v4("192.0.2.2")));

        let c1_xe = compute(&db1, v4(r1), &OspfProfile::of(Platform::Iosxe));
        let route1_xe = c1_xe.route(ext_pfx).unwrap();
        assert_eq!(route1_xe.lsa_type, Some(LsaType::NssaExternal));
        assert_eq!(route1_xe.next_hops.len(), 1);
        assert_eq!(route1_xe.next_hops[0].gateway, IpAddr::V4(v4("192.0.2.6")));

        let mut xe_rfc1587 = OspfProfile::of(Platform::Iosxe);
        xe_rfc1587.external_order = ExternalOrder::Type5First;
        let c1_xe_1587 = compute(&db1, v4(r1), &xe_rfc1587);
        let route1_xe_1587 = c1_xe_1587.route(ext_pfx).unwrap();
        assert_eq!(route1_xe_1587.lsa_type, Some(LsaType::External));
        assert_eq!(
            route1_xe_1587.next_hops[0].gateway,
            IpAddr::V4(v4("192.0.2.2"))
        );

        let c1_frr = compute(&db1, v4(r1), &OspfProfile::of(Platform::FrrTraditional));
        let route1_frr = c1_frr.route(ext_pfx).unwrap();
        assert_eq!(route1_frr.next_hops.len(), 2);

        // On IOS-XR, the Type-5 LSA and the P-bit Type-7 LSA with FA 192.0.2.2 win over the Type-7 LSA with FA 192.0.2.6.
        let mut db2 = Database::new(Version::V2, "default", "1");
        for l in base_lsas {
            db2.insert(l);
        }
        db2.insert(make_ext(LsaType::External, r2, Some("192.0.2.2"), false));
        db2.insert(make_ext(LsaType::NssaExternal, r2, Some("192.0.2.2"), true));
        db2.insert(make_ext(LsaType::NssaExternal, r3, Some("192.0.2.6"), true));
        let c2 = compute(&db2, v4(r1), &OspfProfile::of(Platform::Iosxr));
        let route2 = c2.route(ext_pfx).unwrap();
        assert_eq!(route2.lsa_type, Some(LsaType::NssaExternal));
        assert_eq!(route2.next_hops.len(), 1);
        assert_eq!(route2.next_hops[0].gateway, IpAddr::V4(v4("192.0.2.2")));

        let expected = ["192.0.2.2", "192.0.2.6"].map(|a| NextHop {
            gateway: IpAddr::V4(v4(a)),
            interface: None,
        });
        for r in [xe.route(ext_pfx).unwrap(), route1_frr] {
            assert_eq!(r.next_hops, expected);
            assert_eq!(r.known_metric(), Some(20));
        }
        assert_eq!(route1_xe_1587.next_hops, route1_xr.next_hops);
    }

    #[test]
    fn ios_xr_routes_through_a_forwarding_address_in_ospf_and_an_unresolved_one_is_unknown() {
        let r1 = "198.51.100.1";
        let r2 = "198.51.100.2";
        let area0 = "0.0.0.0";
        let ext_pfx: Prefix = "192.0.2.128/25".parse().unwrap();
        let make = |fa: &str| {
            let mut db = Database::new(Version::V2, "default", "1");
            db.insert(router_lsa(
                r1,
                area0,
                vec![
                    p2p_link(r2, "192.0.2.1", 10),
                    stub_link("192.0.2.0", "255.255.255.252", 10),
                ],
            ));
            db.insert(router_lsa(
                r2,
                area0,
                vec![
                    p2p_link(r1, "192.0.2.2", 10),
                    stub_link("192.0.2.0", "255.255.255.252", 10),
                    stub_link("192.0.2.64", "255.255.255.192", 10),
                ],
            ));
            db.insert(Lsa {
                lsa_type: LsaType::External,
                area: None,
                lsid: v4("192.0.2.128"),
                adv_router: v4(r2),
                seq: None,
                checksum: None,
                generated: true,
                virtual_link_endpoint: false,
                age: None,
                body: Body::External {
                    prefix: ext_pfx,
                    metric: 20,
                    metric_type: Some(2),
                    forwarding: Some(IpAddr::V4(v4(fa))),
                    tag: None,
                    p_bit: false,
                },
                span: SourceSpan::line("lsdb", 1),
            });
            db
        };
        let in_ospf = make("192.0.2.70");
        for platform in [Platform::Iosxr, Platform::Iosxe] {
            let c = compute(&in_ospf, v4(r1), &OspfProfile::of(platform));
            let route = c
                .route(ext_pfx)
                .expect("a route through the forwarding address");
            assert_eq!(route.unknown, None, "{platform:?}");
            assert_eq!(
                route.next_hops[0].gateway,
                IpAddr::V4(v4("192.0.2.2")),
                "{platform:?}"
            );
        }
        let outside = make("203.0.113.9");
        let xr = compute(&outside, v4(r1), &OspfProfile::of(Platform::Iosxr));
        assert!(xr.route(ext_pfx).is_none());
        assert!(xr.absent_gap(ext_pfx).is_some(), "{:?}", xr.gaps);
        let xe = compute(&outside, v4(r1), &OspfProfile::of(Platform::Iosxe));
        assert!(xe.route(ext_pfx).is_none());
        assert!(xe.absent_gap(ext_pfx).is_none(), "{:?}", xe.gaps);

        let [g] = xr.gaps.as_slice() else {
            panic!("{:?}", xr.gaps)
        };
        assert_eq!(
            (g.lsa_type, g.lsid, g.area, &g.reach),
            (
                LsaType::External,
                v4("192.0.2.128"),
                None,
                &GapReach::Prefixes(vec![ext_pfx])
            )
        );
        assert!(g.detail.contains("forwarding address 203.0.113.9"));
        let mut repaired = outside;
        let Body::Router { links } = &mut repaired
            .lsas
            .values_mut()
            .find(|l| l.lsa_type == LsaType::Router && l.adv_router == v4(r2))
            .unwrap()
            .body
        else {
            unreachable!()
        };
        links.push(stub_link("203.0.113.0", "255.255.255.0", 10));
        let c = compute(&repaired, v4(r1), &OspfProfile::of(Platform::Iosxr));
        assert!(c.gaps.is_empty());
        let r = c.route(ext_pfx).unwrap();
        assert_eq!((r.known_metric(), r.forward_metric), (Some(20), Some(20)));
        assert_eq!(
            r.next_hops,
            [NextHop {
                gateway: IpAddr::V4(v4("192.0.2.2")),
                interface: None
            }]
        );
    }

    #[test]
    fn p2p_hops_uses_longest_prefix_stub_match() {
        let r1 = "198.51.100.1";
        let r2 = "198.51.100.2";
        let area0 = "0.0.0.0";
        let mut db = Database::new(Version::V2, "default", "1");
        db.insert(router_lsa(
            r1,
            area0,
            vec![
                p2p_link(r2, "10.0.0.1", 10),
                p2p_link(r2, "10.0.0.5", 20),
                // The /24 stub link comes before the /30 stub links.
                stub_link("10.0.0.0", "255.255.255.0", 50),
                stub_link("10.0.0.0", "255.255.255.252", 10),
                stub_link("10.0.0.4", "255.255.255.252", 20),
            ],
        ));
        db.insert(router_lsa(
            r2,
            area0,
            vec![
                p2p_link(r1, "10.0.0.2", 10),
                p2p_link(r1, "10.0.0.6", 20),
                stub_link("10.0.0.0", "255.255.255.252", 10),
                stub_link("10.0.0.4", "255.255.255.252", 20),
                stub_link("198.51.100.2", "255.255.255.255", 1),
            ],
        ));
        let calc = compute(&db, v4(r1), &OspfProfile::of(Platform::Iosxe));
        let route = calc.route("198.51.100.2/32".parse().unwrap()).unwrap();
        assert_eq!(route.next_hops.len(), 1);
        assert_eq!(route.next_hops[0].gateway, IpAddr::V4(v4("10.0.0.2")));
        assert!(route.unknown.is_none());
    }

    #[test]
    fn parallel_point_to_point_links_with_no_stub_link_that_pairs_them_make_the_far_router_unknown()
    {
        let r1 = "198.51.100.1";
        let r2 = "198.51.100.2";
        let area0 = "0.0.0.0";
        let mut db = Database::new(Version::V2, "default", "1");
        db.insert(router_lsa(
            r1,
            area0,
            vec![
                p2p_link(r2, "10.0.0.1", 10),
                p2p_link(r2, "10.0.0.5", 20),
                p2p_link("198.51.100.3", "10.0.0.9", 1),
                stub_link("10.0.0.8", "255.255.255.252", 1),
            ],
        ));
        db.insert(router_lsa(
            r2,
            area0,
            vec![
                p2p_link(r1, "10.0.0.2", 10),
                p2p_link(r1, "10.0.0.6", 20),
                stub_link("198.51.100.2", "255.255.255.255", 1),
            ],
        ));
        db.insert(router_lsa(
            "198.51.100.3",
            area0,
            vec![
                p2p_link(r1, "10.0.0.10", 1),
                stub_link("10.0.0.8", "255.255.255.252", 1),
                stub_link("198.51.100.3", "255.255.255.255", 1),
            ],
        ));
        let calc = compute(&db, v4(r1), &OspfProfile::of(Platform::Iosxe));
        let p = "198.51.100.2/32".parse().unwrap();
        assert!(
            calc.route(p).is_none_or(|r| r.unknown.is_some()),
            "{:#?}",
            calc.routes
        );
        assert!(calc.route(p).is_some() || calc.absent_gap(p).is_some());

        let [gap] = calc.gaps.as_slice() else {
            panic!("{:?}", calc.gaps)
        };
        assert_eq!(
            (gap.lsa_type, gap.lsid, gap.area, &gap.reach),
            (
                LsaType::Router,
                v4(r2),
                Some(v4(area0)),
                &GapReach::FromCost(10)
            )
        );
        assert!(
            gap.detail.contains(r1)
                && gap.detail.contains("no stub link pairs")
                && gap.detail.contains("10.0.0.1")
        );
        let other = "198.51.100.3/32".parse().unwrap();
        assert_eq!(calc.route(other).unwrap().known_metric(), Some(2));
        let Body::Router { links } = &mut db
            .lsas
            .values_mut()
            .find(|l| l.adv_router == v4(r1))
            .unwrap()
            .body
        else {
            unreachable!()
        };
        links.extend([
            stub_link("10.0.0.0", "255.255.255.252", 10),
            stub_link("10.0.0.4", "255.255.255.252", 20),
        ]);
        let clean = compute(&db, v4(r1), &OspfProfile::of(Platform::Iosxe));
        assert!(clean.gaps.is_empty());
        assert_eq!(clean.route(other), calc.route(other));
        let target = clean.route(p).unwrap();
        assert_eq!(target.known_metric(), Some(11));
        assert_eq!(
            target.next_hops,
            [NextHop {
                gateway: IpAddr::V4(v4("10.0.0.2")),
                interface: None
            }]
        );
    }

    #[test]
    fn the_parallel_calculations_of_an_area_with_equal_cost_paths_equal_the_sequential_ones() {
        const SIDE: u8 = 4;
        let rid = |r: u8, c: u8| v4(&format!("203.0.113.{}", r * SIDE + c + 1));
        let mut links: BTreeMap<Ipv4Addr, Vec<RouterLink>> = BTreeMap::new();
        let mut k = 0u8;
        for r in 0..SIDE {
            for c in 0..SIDE {
                for (r2, c2) in [(r + 1, c), (r, c + 1)] {
                    if r2 == SIDE || c2 == SIDE {
                        continue;
                    }
                    let (a, b) = (rid(r, c), rid(r2, c2));
                    let net = format!("192.0.2.{}", 4 * k);
                    let near = format!("192.0.2.{}", 4 * k + 1);
                    let far = format!("192.0.2.{}", 4 * k + 2);
                    links.entry(a).or_default().extend([
                        p2p_link(&b.to_string(), &near, 10),
                        stub_link(&net, "255.255.255.252", 10),
                    ]);
                    links.entry(b).or_default().extend([
                        p2p_link(&a.to_string(), &far, 10),
                        stub_link(&net, "255.255.255.252", 10),
                    ]);
                    k += 1;
                }
            }
        }
        let mut db = Database::new(Version::V2, "default", "1");
        for (r, mut l) in links {
            l.push(stub_link(&r.to_string(), "255.255.255.255", 1));
            db.insert(router_lsa(&r.to_string(), "0.0.0.0", l));
        }
        let profile = OspfProfile::of(Platform::Iosxe);
        let jobs: Vec<(&Database, RouterId, OspfProfile)> = (0..SIDE)
            .flat_map(|r| (0..SIDE).map(move |c| (r, c)))
            .map(|(r, c)| (&db, rid(r, c), profile))
            .collect();
        let sequential: Vec<Calculation> = jobs.iter().map(|(d, r, p)| compute(d, *r, p)).collect();
        let opposite: Prefix = "203.0.113.16/32".parse().unwrap();
        assert_eq!(sequential[0].route(opposite).unwrap().next_hops.len(), 2);
        assert_eq!(compute_all(&jobs, 1), sequential);
        assert_eq!(compute_all(&jobs, 4), sequential);
    }

    #[test]
    fn the_hop_pool_gives_one_number_to_each_set_and_the_union_in_each_order() {
        let hop = |a: &str| {
            Hop::Known(NextHop {
                gateway: IpAddr::V4(v4(a)),
                interface: None,
            })
        };
        let mut pool = HopPool::new();
        assert_eq!(pool.intern(Hops::new()), HopPool::EMPTY);
        let a = pool.intern(Hops::from([hop("192.0.2.1")]));
        let b = pool.intern(Hops::from([hop("192.0.2.2")]));
        assert_ne!(a, b);
        assert_eq!(pool.intern(Hops::from([hop("192.0.2.1")])), a);
        let ab = pool.union(a, b);
        assert_eq!(pool.union(b, a), ab);
        assert_eq!(
            pool.get(ab),
            &Hops::from([hop("192.0.2.1"), hop("192.0.2.2")])
        );
        assert_eq!(pool.union(a, HopPool::EMPTY), a);
        assert_eq!(pool.union(HopPool::EMPTY, b), b);
        assert_eq!(pool.union(ab, a), ab);
    }

    #[test]
    fn area_vertices_round_trip_and_networks_win_equal_cost_ties() {
        let network = |dr: &str, attached: &[&str]| Lsa {
            lsa_type: LsaType::Network,
            area: Some(v4("0.0.0.0")),
            lsid: v4(dr),
            adv_router: v4(attached[0]),
            seq: None,
            checksum: None,
            generated: true,
            virtual_link_endpoint: false,
            age: None,
            body: Body::Network {
                mask: Some(v4("255.255.255.0")),
                attached: attached.iter().map(|a| v4(a)).collect(),
            },
            span: SourceSpan::line("lsdb", 1),
        };
        let lsas = [
            router_lsa("203.0.113.9", "0.0.0.0", Vec::new()),
            network("198.51.100.9", &["203.0.113.9", "203.0.113.1"]),
            router_lsa("203.0.113.1", "0.0.0.0", Vec::new()),
            network("198.51.100.1", &["203.0.113.1", "203.0.113.9"]),
        ];
        let store = StoreIndex::new(Version::V2, lsas.iter());
        let area = store.area(v4("0.0.0.0")).unwrap();
        assert_eq!(area.vertices(), 4);
        let tree = Tree::new(area.clone());
        let mut pool = HopPool::new();
        let mut frontier = Frontier::new(area.vertices());
        let router = area.router_vertex(v4("203.0.113.1")).unwrap();
        let network = area.network_vertex(NetKey::V2(v4("198.51.100.9"))).unwrap();
        for suffix in [1, 9] {
            let r = v4(&format!("203.0.113.{suffix}"));
            let n = NetKey::V2(v4(&format!("198.51.100.{suffix}")));
            assert_eq!(area.vid(area.router_vertex(r).unwrap()), Vid::Router(r));
            assert_eq!(area.vid(area.network_vertex(n).unwrap()), Vid::Network(n));
        }
        let hop = |addr| {
            Hop::Known(NextHop {
                gateway: IpAddr::V4(v4(addr)),
                interface: None,
            })
        };
        let first = pool.intern(Hops::from([hop("192.0.2.1")]));
        let later = pool.intern(Hops::from([hop("192.0.2.2")]));
        frontier.offer(&tree, &mut pool, router, 10, first, false);
        frontier.offer(&tree, &mut pool, network, 10, later, true);
        assert_eq!(frontier.heap.pop(), Some(Reverse((10, network))));
        frontier.offer(&tree, &mut pool, router, 10, later, false);
        assert_eq!(frontier.heap.pop(), Some(Reverse((10, router))));
        assert_eq!(
            pool.get(frontier.candidates[router].as_ref().unwrap().hops),
            &Hops::from([hop("192.0.2.1"), hop("192.0.2.2")])
        );
    }
}
