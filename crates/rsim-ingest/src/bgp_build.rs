//! The BGP calculation of the twin: the processes of the lowered devices,
//! the sessions between them from the far ends of the link join, the seeds
//! from the peers outside the twin, the IGP view of the computed route
//! tables with no BGP candidate, the gaps and the BGP routes of each device
//! and VRF for the RIB guard.
//!
//! A configured neighbour with a peer address is one of 3 things. With a
//! paired far end whose neighbour is lowered too, it is one end of a
//! session. With a far end outside the twin, it gives seeds from one
//! source: the paths of its received table of the section `bgp_routes`,
//! which go through the import policy, else the paths of its accepted
//! table, else the collected BGP routes of its VRF whose next hop is its
//! address, with attributes that are not collected. A table is a source
//! only when it is read whole and holds each collected BGP route of the VRF
//! whose next hop is the address of the neighbour. The router ID of an
//! eBGP seed is the router ID of the neighbour of the section
//! `bgp_neighbors`, else not known. An iBGP seed has no router ID. Each other neighbour is a gap of its VRF.
//!
//! The `redistribute` statements read the installed routes of the IGP view
//! of their VRF other than BGP routes. A route of a prefix whose BGP route
//! the route table of the round before installs is not offered, and a route
//! of a prefix whose installed BGP route was unknown is unknown. The EVPN
//! IP prefix routes of a VRF have the tunnel end of the device as their
//! next hop.
//!
//! A next hop resolves through a BGP route that the route table of the round
//! before installs, when the cost of the next hops of that route in the IGP
//! view is its MED. The first round has no such route.
//!
//! A gap covers each process in the component of its VRF over the sessions,
//! the far ends of the neighbours and the leaks between the VRFs of a
//! device, for the families of the gap. A
//! computed BGP route under a gap is unknown with the reason of the gap,
//! and a collected BGP route under a gap is not computed, unless it is
//! seeded. A collected BGP route is seeded when the computed best path and
//! each multipath path of its device and VRF come from a peer outside the
//! twin and their next hops are the collected next hops. A collected BGP
//! route whose computed route is unknown is not computed with the reason of
//! the computed route.
//!
//! The collected selection of a key at a process decides a tie of the
//! selection: the neighbours of the read received and accepted tables of
//! the section `bgp_routes` that mark a path of the key best, and the next
//! hops of its collected BGP route.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use rsim_core::{Prefix, SourceSpan};
use rsim_functions::{Route, RouteKind, RouteProtocol};
use rsim_guard::Class;
use rsim_routing::bgp::NetworkRoute;
use rsim_routing::bgp::{
    AsPath, Asn, AttributeEvidence, BgpInput, BgpPath, BgpProcess, BgpResult, Convergence,
    DEFAULT_VRF as ROUTING_DEFAULT, Event, Family, IgpRoute, IgpSource, IgpView, LocalAs,
    LocalOrigin, MacIp, Neighbor, Observed, OverlayCandidate, Peer, PeerSubnet, Resolution,
    RouteKey, RouteState, ScalarEvidence, Seed, Session, SessionEnd, SessionKind, installation,
};
use rsim_routing::{Candidate, Origin, Platform};

use crate::bgp_config::{DeviceBgp, GAP, Gap, UNICAST};
use crate::bgp_peers::DEFAULT_VRF;
use crate::bgp_routes::{Direction, PathRow, Table};
use crate::links::{BgpFar, BgpPeer, BgpPeerFact, FarSide, PeerSource};
use crate::scenario::{ExternalRoute, RouteAttributes, RouteChange};

/// The device and the VRF of a process.
type Node = (String, String);

/// An edge between 2 processes of the components of the gaps.
type Edge = (Node, Node);

/// The kind of a BGP route.
pub const BGP: RouteKind = RouteKind::Learned(RouteProtocol::Bgp);

/// The IGP view of a VRF: the install stage of the candidates other than BGP
/// with an unknown candidate of each BGP prefix of the VRF at the lowest BGP
/// distance of the platform, the metric of each computed OSPF route, the
/// reason why the OSPF of a family is not computed in full, and the next
/// hops of the BGP routes of the round before.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IgpTable {
    /// The candidates other than BGP.
    pub cands: Vec<Candidate>,
    /// The rules of the vendor profile for a next hop whose longest match
    /// is a default route.
    pub through_default: rsim_routing::DefaultRules,
    /// Platform used for both IGP and combined installation.
    pub platform: Option<Platform>,
    /// The lowest BGP distance of the platform.
    pub bgp_distance: u8,
    /// The installed routes of `cands` and of the BGP prefixes, after
    /// [`IgpTable::install`].
    pub routes: BTreeMap<Prefix, Route>,
    /// The installed routes of `cands` alone, after [`IgpTable::install`].
    pub plain: BTreeMap<Prefix, Route>,
    /// Sources of the plain routes after gateway resolution.
    pub plain_sources: BTreeMap<Prefix, rsim_routing::InstalledSource>,
    /// The metric of each computed OSPF route, or the reason why the route
    /// is unknown.
    pub ospf: BTreeMap<Prefix, Result<u32, String>>,
    /// The reason of each family, `true` for IPv4, whose OSPF version runs
    /// in the VRF and is not computed in full.
    pub incomplete: BTreeMap<bool, String>,
    /// The prefixes that an OSPF gap of a version that runs in the VRF
    /// reaches alone, with the reason. A route of such a prefix can be
    /// missing from `cands`.
    pub gap_prefixes: BTreeMap<Prefix, String>,
    /// Possible external routes in the OSPF flooding scope of this VRF.
    pub import_ranges: Arc<[rsim_routing::ospf::ImportRange]>,
    /// The process and the route type of each computed OSPF route, or the
    /// reason why the route is unknown.
    pub ospf_types: BTreeMap<Prefix, crate::ospf::routes::RouteType>,
    /// The external route tag of each computed OSPF route.
    pub ospf_tags: BTreeMap<Prefix, Option<u32>>,
    /// Only prefixes with a finite dispute and no unread alternative.
    pub ospf_tag_choices: BTreeMap<Prefix, Arc<[u32]>>,
    /// The next hops and the MED of each BGP route of the round before
    /// that resolves a next hop, after [`IgpTable::install`].
    pub bgp_hops: BTreeMap<Prefix, (BTreeSet<IpAddr>, u32)>,
}

/// The lowest BGP distance of a platform: its eBGP or its iBGP distance.
pub fn bgp_distance(platform: Platform) -> u8 {
    platform
        .distance(Origin::Ebgp)
        .min(platform.distance(Origin::Ibgp))
}

/// True if a route of the computed table is unknown.
fn unknown_route(r: &Route) -> bool {
    r.unknown_reason().is_some()
        || (r.next_hops().is_empty() && !matches!(r.kind, RouteKind::Local | RouteKind::Null))
}

#[cfg(test)]
thread_local! {
    static BGP_PREFIX_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl IgpTable {
    /// A table of the candidates `cands`, with no route before
    /// [`IgpTable::install`].
    pub fn new(
        cands: Vec<Candidate>,
        through_default: impl Into<rsim_routing::DefaultRules>,
        bgp_distance: u8,
    ) -> IgpTable {
        IgpTable {
            cands,
            through_default: through_default.into(),
            bgp_distance,
            ..IgpTable::default()
        }
    }

    /// Installs the candidates with an unknown BGP candidate of each prefix
    /// of `bgp` into `routes`, and the candidates alone into `plain`.
    /// `held` is the installed BGP state of the VRF in the round before.
    /// Keep the next hops of the previous BGP winners even when the
    /// underlying table has a less preferred route of the same prefix.
    pub fn install(&mut self, bgp: &BTreeSet<Prefix>, held: Option<&Installed>) {
        self.install_mask(bgp.iter().copied(), held, false);
    }

    /// The component contributes the same prefixes to each VRF. Merge
    /// local additions in key order without copying the component set.
    pub fn install_component(
        &mut self,
        component: &BTreeSet<Prefix>,
        local: &BTreeSet<Prefix>,
        held: Option<&Installed>,
    ) {
        // With no recursive next hop, a placeholder with no competing
        // route cannot influence another prefix's choice. Keep every tie
        // and every recursive lookup in the ordinary installer.
        let direct = self.cands.iter().all(|c| c.gateways.is_empty());
        self.install_mask(component.union(local).copied(), held, direct);
    }

    fn install_mask(
        &mut self,
        bgp: impl Iterator<Item = Prefix>,
        held: Option<&Installed>,
        direct: bool,
    ) {
        let (fib, sources) = rsim_routing::install_with_profile_sources(
            self.cands.clone(),
            self.through_default,
            self.platform,
        );
        self.plain = fib.entries().into_iter().collect();
        self.plain_sources = sources;
        self.bgp_hops = held
            .into_iter()
            .flat_map(|h| {
                h.metrics
                    .iter()
                    .filter(|(q, _)| !h.unknown.contains(q))
                    .filter_map(|(q, m)| Some((*q, (h.next_hops.get(q)?.clone(), *m))))
            })
            .collect();
        let mut all = self.cands.clone();
        let mut isolated = Vec::new();
        for q in bgp {
            let mut reason = format!("bgp route {q}");
            if direct && !self.plain.contains_key(&q) {
                reason.shrink_to_fit();
                isolated.push((q, Route::unknown(BGP, reason, Vec::new())));
            } else {
                all.push(Candidate::new(
                    q,
                    self.bgp_distance,
                    Route::unknown(BGP, reason, Vec::new()),
                ));
            }
        }
        let masked = rsim_routing::install_with_profile(all, self.through_default, self.platform);
        // Bulk construction packs the sorted prefixes. Incremental insertion
        // would leave partially filled tree nodes in every retained VRF.
        self.routes = masked.entries().into_iter().chain(isolated).collect();
    }

    /// Longest forwarding match, before BGP next-hop policy. An unresolved
    /// BGP default placeholder cannot establish its own session.
    pub fn lookup(&self, addr: IpAddr) -> Option<(Prefix, &Route)> {
        self.lookup_with(addr, None)
    }

    fn lookup_with<'a>(
        &'a self,
        addr: IpAddr,
        shared: Option<&'a BTreeMap<Prefix, Route>>,
    ) -> Option<(Prefix, &'a Route)> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (0..=max).rev().find_map(|len| {
            let p = Prefix::new(addr, len);
            let r = self.routes.get(&p).or_else(|| shared?.get(&p))?;
            (len != 0 || r.kind != BGP || self.bgp_hops.contains_key(&p)).then_some((p, r))
        })
    }

    /// True if `addr` is an address of the device: the table holds a local
    /// host route of `addr`.
    pub fn owns(&self, addr: IpAddr) -> bool {
        self.routes
            .get(&Prefix::host(addr))
            .is_some_and(|r| r.kind == RouteKind::Local)
    }

    /// The resolution of `addr`. A connected or a local route gives the
    /// cost 0. With the OSPF of the family not computed in full, each other
    /// lookup is unknown. A prefix of `gap_prefixes` that holds `addr` and
    /// is longer than the route of the lookup, or of the same length as a
    /// route other than an OSPF route, makes the lookup unknown.
    /// A static route gives the cost 0 and an OSPF route its metric. A BGP
    /// route of `bgp_hops` gives the cost of its next hops in this table
    /// when each next hop has that cost and the MED of the route is that
    /// cost. Each other route, an unknown route and no route give an
    /// unknown resolution.
    pub fn resolve(&self, addr: IpAddr) -> Resolution {
        self.resolve_from(addr, self.through_default.other)
    }

    /// Evaluate each BGP prefix at most once in this lookup. Always
    /// check the address-specific gaps and default rule before sharing a
    /// prefix cost. Nothing survives a change of table, VRF or round.
    fn resolve_from(&self, addr: IpAddr, default: rsim_routing::ThroughDefault) -> Resolution {
        self.resolve_with(addr, default, None)
    }

    fn resolve_with(
        &self,
        addr: IpAddr,
        default: rsim_routing::ThroughDefault,
        shared: Option<&BTreeMap<Prefix, Route>>,
    ) -> Resolution {
        self.resolve_paths(addr, default, shared, |_, _| {})
    }

    /// Report each terminal lookup while proving a recursive resolution.
    /// A completed subtree contributes the same egresses wherever reused.
    /// Callers must discard partial observations if the proof fails.
    fn resolve_paths(
        &self,
        mut addr: IpAddr,
        mut default: rsim_routing::ThroughDefault,
        shared: Option<&BTreeMap<Prefix, Route>>,
        mut terminal: impl FnMut(IpAddr, &Route),
    ) -> Resolution {
        use std::collections::btree_map::Entry;
        use std::ops::ControlFlow::{Break, Continue};

        struct Frame<'a> {
            prefix: Prefix,
            med: u32,
            remaining: std::collections::btree_set::Iter<'a, IpAddr>,
            cost: Option<u32>,
        }
        let mut stack = Vec::<Frame<'_>>::new();
        // None is an active ancestor. Only completed prefixes have a cost.
        let mut seen = BTreeMap::<Prefix, Option<u32>>::new();
        'lookup: loop {
            let cost = match self.resolve_step(addr, default, shared, |route| terminal(addr, route))
            {
                Break(Resolution::Resolved { cost }) => cost,
                Break(Resolution::Unresolved) => {
                    return match stack.last() {
                        None => Resolution::Unresolved,
                        Some(parent) => Resolution::Unknown(format!(
                            "next hop {addr} of the bgp route {} not resolved",
                            parent.prefix
                        )),
                    };
                }
                Break(u @ Resolution::Unknown(_)) => return u,
                Continue((p, hops, med)) => match seen.entry(p) {
                    Entry::Occupied(slot) => match *slot.get() {
                        Some(cost) => cost,
                        None => {
                            return Resolution::Unknown(format!(
                                "bgp route {p} resolves through itself"
                            ));
                        }
                    },
                    Entry::Vacant(slot) => {
                        slot.insert(None);
                        #[cfg(test)]
                        BGP_PREFIX_VISITS.set(BGP_PREFIX_VISITS.get() + 1);
                        let mut remaining = hops.iter();
                        let Some(&first) = remaining.next() else {
                            return Resolution::Unknown(format!(
                                "cost of the bgp route {p} not known"
                            ));
                        };
                        stack.push(Frame {
                            prefix: p,
                            med,
                            remaining,
                            cost: None,
                        });
                        addr = first;
                        default = self.through_default.other;
                        continue;
                    }
                },
            };
            while let Some(parent) = stack.last_mut() {
                let p = parent.prefix;
                if parent.cost.is_some_and(|c| c != cost) {
                    return Resolution::Unknown(format!(
                        "the next hops of the bgp route {p} have different costs"
                    ));
                }
                parent.cost = Some(cost);
                if let Some(&next) = parent.remaining.next() {
                    addr = next;
                    continue 'lookup;
                }
                if parent.med != cost {
                    return Resolution::Unknown(format!("cost of the bgp route {p} not known"));
                }
                seen.insert(p, Some(cost));
                stack.pop();
            }
            return Resolution::Resolved { cost };
        }
    }

    fn resolve_step(
        &self,
        addr: IpAddr,
        default: rsim_routing::ThroughDefault,
        shared: Option<&BTreeMap<Prefix, Route>>,
        terminal: impl FnOnce(&Route),
    ) -> std::ops::ControlFlow<Resolution, (Prefix, &BTreeSet<IpAddr>, u32)> {
        use std::ops::ControlFlow::{Break, Continue};
        let found = self.lookup_with(addr, shared);
        if let Some((p, r)) = found
            && p.len() != 0
            && matches!(r.kind, RouteKind::Connected | RouteKind::Local)
            && !unknown_route(r)
        {
            terminal(r);
            return Break(Resolution::Resolved { cost: 0 });
        }
        if let Some(why) = self.incomplete.get(&addr.is_ipv4()) {
            return Break(Resolution::Unknown(why.clone()));
        }
        let min_len = found.map_or(0, |(p, r)| {
            p.len() + u8::from(r.kind == RouteKind::Learned(RouteProtocol::Ospf))
        });
        if let Some((g, why)) = self.first_gap(addr, min_len) {
            return Break(Resolution::Unknown(format!("route {g} unknown: {why}")));
        }
        if let Some(gap) = self.import_gap(addr, min_len) {
            return Break(Resolution::Unknown(format!(
                "OSPF import in {} unknown: {}",
                gap.prefix, gap.reason
            )));
        }
        let Some((p, r)) = found else {
            return Break(Resolution::Unknown("no computed route".to_string()));
        };
        if p.len() == 0 {
            match default.allows(addr) {
                Some(false) => return Break(Resolution::Unresolved),
                None => {
                    return Break(Resolution::Unknown(format!(
                        "resolution through default route {p} not known"
                    )));
                }
                Some(true) => {}
            }
        }
        if r.kind == BGP
            && let Some((hops, med)) = self.bgp_hops.get(&p)
        {
            return Continue((p, hops, *med));
        }
        if unknown_route(r) {
            let why = r.unknown_reason().unwrap_or("a route with no next hop");
            return Break(Resolution::Unknown(format!("route {p} unknown: {why}")));
        }
        terminal(r);
        Break(match r.kind {
            RouteKind::Static | RouteKind::Connected | RouteKind::Local => {
                Resolution::Resolved { cost: 0 }
            }
            RouteKind::Learned(RouteProtocol::Ospf) => match self.ospf.get(&p) {
                Some(Ok(m)) => Resolution::Resolved { cost: *m },
                Some(Err(why)) => Resolution::Unknown(format!("route {p} unknown: {why}")),
                None => Resolution::Unknown(format!("no OSPF metric of route {p}")),
            },
            // RFC 5635 (RTBH): a BGP next hop that resolves through a discard
            // route is valid with IGP cost 0 and installs as a discard route.
            RouteKind::Null => Resolution::Resolved { cost: 0 },
            k => Resolution::Unknown(format!("cost of the {} route {p} not known", k.name())),
        })
    }

    /// Matching prefixes form one chain. Shorter prefixes have a lower
    /// network address or the same address and a shorter length. Probing
    /// them from shortest to longest preserves the map's first reason.
    fn first_gap(&self, addr: IpAddr, min_len: u8) -> Option<(&Prefix, &String)> {
        let max_len = Prefix::host(addr).len();
        if self.gap_prefixes.is_empty() || min_len > max_len {
            return None;
        }
        // In the gap benchmark a tree lookup costs about as much as
        // scanning 16 entries. Bound the direct scan by the number of
        // possible ancestors, even when every gap is unrelated.
        const ENTRIES_PER_PROBE: usize = 16;
        if self.gap_prefixes.len() <= ENTRIES_PER_PROBE * usize::from(max_len - min_len + 1) {
            // These bounds exclude the other family and any network
            // outside the shortest eligible ancestor.
            return self
                .gap_prefixes
                .range(Prefix::new(addr, min_len)..=Prefix::host(addr))
                .find(|(gap, _)| gap.contains(addr));
        }
        (min_len..=max_len).find_map(|len| self.gap_prefixes.get_key_value(&Prefix::new(addr, len)))
    }

    /// A more specific external route can supersede an existing lookup.
    /// For an OSPF winner, SPF already considered the exact prefix.
    fn import_gap(&self, addr: IpAddr, min_len: u8) -> Option<&rsim_routing::ospf::ImportRange> {
        self.import_ranges
            .iter()
            .find(|r| r.max_len >= min_len && r.prefix.contains(addr))
    }

    /// True if there is no transport route and no OSPF gap can hide one.
    pub fn no_route(&self, addr: IpAddr) -> bool {
        self.lookup(addr).is_none()
            && !self.incomplete.contains_key(&addr.is_ipv4())
            && self.first_gap(addr, 0).is_none()
            && self.import_gap(addr, 0).is_none()
    }

    /// The TCP destination uses ordinary forwarding. Each recursive
    /// next hop must still satisfy the platform's default-route rule.
    fn transport_route(
        &self,
        peer: IpAddr,
        mut forward: impl FnMut(IpAddr, &Route),
    ) -> TransportRoute {
        let mut discarded = false;
        let mut forwarded = false;
        let resolution = self.resolve_paths(
            peer,
            rsim_routing::ThroughDefault::Resolves,
            None,
            |gateway, route| {
                discarded |= route.kind == RouteKind::Null || route.has_discard();
                if route.kind != RouteKind::Null {
                    forwarded = true;
                    forward(gateway, route);
                }
            },
        );
        match resolution {
            Resolution::Unknown(why) => TransportRoute::Unknown(why),
            Resolution::Unresolved => TransportRoute::Discard,
            Resolution::Resolved { .. } if discarded && forwarded => TransportRoute::Mixed,
            Resolution::Resolved { .. } if discarded => TransportRoute::Discard,
            Resolution::Resolved { .. } => TransportRoute::Forward,
        }
    }

    /// A pure discard cannot carry TCP. Do not lose one leg of a mixed
    /// result or treat a partly resolved set of next hops as complete.
    fn transport_hops(&self, address: IpAddr) -> Result<Option<Vec<(String, IpAddr)>>, ()> {
        let mut hops = BTreeSet::new();
        let route = self.transport_route(address, |target, route| {
            for hop in route.next_hops() {
                hops.insert((
                    hop.interface.as_str().to_owned(),
                    hop.gateway.unwrap_or(target),
                ));
            }
        });
        match route {
            TransportRoute::Discard => Ok(None),
            TransportRoute::Forward if !hops.is_empty() => Ok(Some(hops.into_iter().collect())),
            _ => Err(()),
        }
    }

    /// Whether the routes of the candidates alone hold a route of `prefix`.
    /// With the OSPF of the family not computed in full, only a connected or
    /// a local route gives an answer. A prefix of `gap_prefixes` with no
    /// route gives no answer.
    pub fn has_route(&self, prefix: Prefix) -> Option<bool> {
        let r = self.plain.get(&prefix);
        if let Some(r) = r
            && matches!(r.kind, RouteKind::Connected | RouteKind::Local)
            && !unknown_route(r)
        {
            return Some(true);
        }
        if self.incomplete.contains_key(&prefix.is_ipv4()) {
            return None;
        }
        match r {
            Some(r) if unknown_route(r) => None,
            Some(_) => Some(true),
            None if self.gap_prefixes.contains_key(&prefix)
                || self.import_ranges.iter().any(|r| r.includes(prefix)) =>
            {
                None
            }
            None => Some(false),
        }
    }
}

impl IgpTable {
    /// The longest connected prefix of `cands` that holds `addr`.
    pub fn subnet_of(&self, addr: IpAddr) -> PeerSubnet {
        let found = self
            .cands
            .iter()
            .filter(|c| c.route.kind == RouteKind::Connected && c.prefix.contains(addr))
            .max_by_key(|c| c.prefix.len());
        match found {
            Some(c) if c.route.unknown_reason().is_some() => PeerSubnet::NotKnown,
            Some(c) => PeerSubnet::Connected(c.prefix),
            None => PeerSubnet::Unconnected,
        }
    }

    /// The route of `prefix` for a `network` statement, by
    /// [`IgpTable::has_route`], with the IGP metric 0 of a connected, a
    /// local, a static or a discard route and the metric of an OSPF route.
    pub fn network_route(&self, prefix: Prefix) -> NetworkRoute {
        match self.has_route(prefix) {
            None => NetworkRoute::Unknown,
            Some(false) => NetworkRoute::Absent,
            Some(true) => {
                let metric = self.plain.get(&prefix).and_then(|r| match r.kind {
                    RouteKind::Connected
                    | RouteKind::Local
                    | RouteKind::Static
                    | RouteKind::Null => Some(0),
                    RouteKind::Learned(RouteProtocol::Ospf) => self
                        .ospf
                        .get(&prefix)
                        .and_then(|m| m.as_ref().ok().copied()),
                    _ => None,
                });
                if self.platform == Some(Platform::Iosxe)
                    && let Some(route) = self.plain.get(&prefix)
                    && matches!(
                        route.kind,
                        RouteKind::Static | RouteKind::Learned(RouteProtocol::Ospf)
                    )
                    && let [hop] = route.next_hops()
                    && let Some(gateway) = hop.gateway
                {
                    return NetworkRoute::Via { metric, gateway };
                }
                NetworkRoute::Present { metric }
            }
        }
    }
}

/// The IGP view of the BGP calculation over the installed tables of each
/// device and VRF.
pub struct Igp<'a> {
    pub tables: &'a BTreeMap<(String, String), IgpTable>,
}

impl IgpView for Igp<'_> {
    fn resolve(&self, device: &str, vrf: &str, next_hop: IpAddr) -> Resolution {
        match self.tables.get(&(device.to_string(), vrf.to_string())) {
            Some(t) => t.resolve(next_hop),
            None => Resolution::Unknown("no computed route table of the VRF".to_string()),
        }
    }

    fn network_route(&self, device: &str, vrf: &str, prefix: Prefix) -> NetworkRoute {
        self.tables
            .get(&(device.to_string(), vrf.to_string()))
            .map_or(NetworkRoute::Unknown, |t| t.network_route(prefix))
    }

    fn owns(&self, device: &str, vrf: &str, addr: IpAddr) -> bool {
        self.tables
            .get(&(device.to_string(), vrf.to_string()))
            .is_some_and(|t| t.owns(addr))
    }
}

/// A collected BGP route of a VRF with its next hops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectedBgp {
    pub vrf: String,
    pub prefix: Prefix,
    pub next_hops: Vec<IpAddr>,
    /// False if any selected row lacks a readable gateway.
    pub next_hops_complete: bool,
    pub spans: Vec<SourceSpan>,
}

impl CollectedBgp {
    pub(crate) fn new(vrf: String, prefix: Prefix) -> Self {
        Self {
            vrf,
            prefix,
            next_hops: Vec::new(),
            next_hops_complete: true,
            spans: Vec::new(),
        }
    }

    pub(crate) fn add_path(&mut self, hop: Option<IpAddr>, span: SourceSpan) {
        if let Some(hop) = hop {
            if !self.next_hops.contains(&hop) {
                self.next_hops.push(hop);
            }
        } else {
            self.next_hops_complete = false;
        }
        self.spans.push(span);
    }
}

/// Snapshot and section clock. Legacy input has neither value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObservationTime {
    pub snapshot: Option<u64>,
    pub collected_at: Option<u64>,
}

/// A specific source of a reconstructed AS path. The containing VRF and
/// prefix identify the installed route and its address family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathSource {
    pub observed: PathRow,
    pub sender: Option<SessionEnd>,
    pub receiver: SessionEnd,
    pub time: ObservationTime,
    /// The local observation that was paired with this source.
    pub local_time: ObservationTime,
    /// Base policies examined for this observation, including applied policies.
    pub export_policies: Arc<[String]>,
    pub import_policies: Arc<[String]>,
    pub direction: Direction,
}

pub type PathSources = BTreeMap<(String, String, Prefix, IpAddr), Arc<[PathSource]>>;

/// The input of one lowered device.
#[derive(Clone, Debug)]
pub struct DeviceInput {
    pub observation: ObservationTime,
    pub platform: Platform,
    pub bgp: DeviceBgp,
    /// The computed IGP table of each VRF.
    pub igp: BTreeMap<String, IgpTable>,
    pub collected: Vec<CollectedBgp>,
    /// The address of the tunnel end of the EVPN IP prefix routes of the
    /// VRFs of the device.
    pub evpn_next_hop: Option<IpAddr>,
    /// The EVPN MAC/IP advertisement routes of the process of the default
    /// VRF of the device.
    pub evpn_hosts: Vec<MacIp>,
    /// The tables of the neighbours of the section `bgp_routes`.
    pub tables: Vec<crate::bgp_routes::Table>,
    /// The router ID of each neighbour by VRF and address, from the section
    /// `bgp_neighbors`.
    pub router_ids: crate::bgp_neighbors::RouterIdEvidence,
}

/// A possible import range that could not be enumerated as route keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportGap {
    pub max_len: u8,
    pub reason: Arc<str>,
}

/// The BGP routes of one device and VRF for the RIB guard.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VrfBgp {
    /// Bounds and provenance retained across redistribution rounds.
    pub imports: Arc<[rsim_routing::ospf::ImportRange]>,
    pub import_sources: Arc<BTreeMap<Prefix, Arc<[SourceSpan]>>>,
    /// Scope shared by members of a routing component. These are lookup
    /// uncertainties, never advertisements or redistributed routes.
    pub unseen: Arc<BTreeMap<Prefix, ImportGap>>,
    /// The install candidates of the computed BGP routes.
    pub candidates: Vec<Candidate>,
    /// The EVPN IP prefix routes that the VRF imports. A VRF lowers them
    /// to its tunnel.
    pub overlay: Vec<OverlayCandidate>,
    /// The class of each collected BGP route that is not compared.
    pub classes: BTreeMap<Prefix, Class>,
    /// Host prefixes with an EVPN MAC/IP binding eligible for this tenant
    /// by router MAC and import route target.
    pub hosts: Arc<BTreeSet<Prefix>>,
    /// The MACs of the EVPN MAC/IP advertisement routes of other devices
    /// that the process of the default VRF selects.
    pub macs: Vec<rsim_routing::bgp::RemoteMac>,
}

impl VrfBgp {
    pub(crate) fn include_import(&mut self, range: &rsim_routing::ospf::ImportRange) {
        if self
            .unseen
            .get(&range.prefix)
            .is_some_and(|g| g.max_len >= range.max_len)
        {
            return;
        }
        Arc::make_mut(&mut self.import_sources).insert(range.prefix, range.spans.clone());
        Arc::make_mut(&mut self.unseen).insert(
            range.prefix,
            ImportGap {
                max_len: range.max_len,
                reason: range.reason.clone(),
            },
        );
    }

    /// The class of the collected BGP route of `prefix`.
    pub fn class(&self, prefix: Prefix) -> Class {
        self.classes
            .get(&prefix)
            .cloned()
            .unwrap_or(Class::Compared)
    }
}

/// The BGP routes of the route table of a VRF in a round: the routes that
/// the install stage selects over the routes of the other protocols.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Installed {
    /// Source AS used by IOS XE for the default external tag.
    pub remote_as: BTreeMap<Prefix, u32>,
    /// The prefix of each installed BGP route, with true for a route from
    /// an iBGP or a confederation session or a local aggregate.
    pub routes: BTreeMap<Prefix, bool>,
    /// The prefix of each unknown BGP route that can be installed.
    pub unknown: BTreeSet<Prefix>,
    /// The next hops of the best path and the multipath paths of each
    /// route of `routes`.
    pub next_hops: BTreeMap<Prefix, BTreeSet<std::net::IpAddr>>,
    /// The MED, 0 for none, of each route of `next_hops` whose paths have
    /// one MED and resolve their next hops in the VRF.
    pub metrics: BTreeMap<Prefix, u32>,
}

/// The installed BGP routes of each device and VRF: the state of a round of
/// the routing calculation.
pub type Rounds = BTreeMap<(String, String), Installed>;

/// The bound on the calculations of the first round.
pub const FIRST_ROUND_CALCULATIONS: usize = 8;

/// The routes of `state` that resolve a next hop: the next hops and the MED
/// of each route of [`Installed::metrics`] that is not unknown, with no
/// installed prefix.
pub fn resolving(state: &Rounds) -> Rounds {
    state
        .iter()
        .filter_map(|(key, held)| {
            let metrics: BTreeMap<Prefix, u32> = held
                .metrics
                .iter()
                .filter(|(p, _)| !held.unknown.contains(p) && held.next_hops.contains_key(p))
                .map(|(p, m)| (*p, *m))
                .collect();
            let next_hops = held
                .next_hops
                .iter()
                .filter(|(p, _)| metrics.contains_key(p))
                .map(|(p, hops)| (*p, hops.clone()))
                .collect();
            (!metrics.is_empty()).then(|| {
                (
                    key.clone(),
                    Installed {
                        next_hops,
                        metrics,
                        ..Installed::default()
                    },
                )
            })
        })
        .collect()
}

/// The BGP calculation of the twin with its input.
#[derive(Clone, Debug)]
pub struct BgpBuild {
    /// Operational restrictions and their original transport inputs,
    /// before the solver masks a down transport as shutdown.
    pub inactive_inputs: BTreeMap<SessionEnd, InactivePeer>,
    /// Installed prefix and outside peer to source observations, retained
    /// after the per-VRF installation tables move to forwarding.
    pub as_path_sources: PathSources,
    pub input: BgpInput,
    /// The computed IGP table of each device and VRF.
    pub igp: BTreeMap<(String, String), IgpTable>,
    /// The result, or the reason why the calculation did not run. `None`
    /// with no process.
    pub result: Option<Arc<Result<BgpResult, String>>>,
    /// The BGP routes of each device and VRF.
    pub vrfs: BTreeMap<String, BTreeMap<String, VrfBgp>>,
    /// The gaps of each device with their reasons.
    pub gaps: BTreeMap<String, Vec<String>>,
    /// The notes of each device, and of the estate under `estate`.
    pub notes: BTreeMap<String, Vec<String>>,
    /// The installed BGP routes of each device and VRF.
    pub installed: Rounds,
    /// The layers of a scenario that the calculation refuses, each with the
    /// reason.
    pub refused: Vec<(usize, String)>,
    /// The states that a scenario gives to the sessions, one for each end.
    pub changed: Vec<SessionChange>,
    /// What each calculation of the pass reads, in the order of the
    /// calculations. Only the base pass of a scenario holds it.
    pub reads: Vec<Read>,
}

/// Configuration and source resolution that can affect OPEN or the
/// negotiated address families. Changing route preference in an import
/// policy does not by itself establish an inactive peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InactivePeer {
    shutdown: Option<bool>,
    source: crate::links::AddressValue,
    update_source: Option<String>,
    egress: Vec<String>,
    families: BTreeSet<String>,
    families_open: Option<String>,
}

impl From<&BgpPeerFact> for InactivePeer {
    fn from(f: &BgpPeerFact) -> Self {
        Self {
            shutdown: f.shutdown,
            source: f.source_address.clone(),
            update_source: f.update_source.clone(),
            egress: f.egress.clone(),
            families: f.families.clone(),
            families_open: f.families_open.clone(),
        }
    }
}

/// Compare the installed TCP route, including recursive next-hop
/// resolution. The IGP metric can change without moving any packet.
fn same_peer_route(base: &IgpTable, now: &rsim_functions::Fib, peer: IpAddr) -> bool {
    let old = (0..=if peer.is_ipv4() { 32 } else { 128 })
        .rev()
        .find_map(|len| {
            let p = Prefix::new(peer, len);
            base.plain.get(&p).map(|r| (p, rsim_guard::View::of(r)))
        });
    let current = now
        .lookup(peer)
        .and_then(|(p, _)| now.get(&p).map(|r| (p, rsim_guard::View::of(&r))));
    old == current
}

/// The state that a scenario gives to the session of an end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionChange {
    pub end: SessionEnd,
    pub state: crate::control::SessionState,
    pub cause: String,
}

/// Adds the state `state` with the reason `cause` for each end of `ends`.
fn mark(
    out: &mut Vec<SessionChange>,
    ends: &[&SessionEnd],
    state: crate::control::SessionState,
    cause: &str,
) {
    for end in ends {
        out.push(SessionChange {
            end: (*end).clone(),
            state,
            cause: cause.to_string(),
        });
    }
}

/// Retain per-family operational evidence separately from activation. A
/// peer with no observed family remains governed by the session model.
fn unavailable_families<'a>(
    facts: impl IntoIterator<Item = &'a BgpPeerFact>,
) -> BTreeMap<Family, Vec<SourceSpan>> {
    let mut down = BTreeMap::<Family, Vec<SourceSpan>>::new();
    for row in facts
        .into_iter()
        .flat_map(|f| &f.sessions)
        .filter(|r| !r.established)
    {
        let family = match row.family.as_deref() {
            Some(crate::bgp::IPV4_UNICAST) => Family::Ipv4Unicast,
            Some(crate::bgp::IPV6_UNICAST) => Family::Ipv6Unicast,
            Some("l2vpn-evpn") => Family::EvpnIpPrefix,
            _ => continue,
        };
        down.entry(family).or_default().push(row.span.clone());
    }
    for spans in down.values_mut() {
        spans.sort();
        spans.dedup();
    }
    down
}

/// The state word of the first session row of `f` when `f` has session
/// rows and none is Established.
fn not_established(f: &BgpPeerFact) -> Option<String> {
    match f.sessions.first() {
        Some(r) if f.session_consensus() == Some(false) => Some(r.state.clone()),
        _ => None,
    }
}

/// A layer that takes a BGP session down or up.
#[derive(Clone, Debug)]
pub struct SessionEdit {
    pub device: String,
    pub vrf: String,
    pub neighbor: IpAddr,
    pub up: bool,
    /// The text of the layer.
    pub layer: String,
    /// The position of the layer in the scenario, from 0.
    pub index: usize,
}

/// A layer that changes a route of a peer outside the twin.
#[derive(Clone, Debug)]
pub struct RouteEdit {
    pub route: ExternalRoute,
    /// The text of the layer.
    pub layer: String,
    /// The position of the layer in the scenario, from 0.
    pub index: usize,
    pub span: SourceSpan,
}

/// The settings of the BGP calculation of an estate: the rounds of the
/// forward pass give the notes of the groups at each device.
const ROUND_EVENTS: rsim_routing::bgp::ComputeOptions = rsim_routing::bgp::ComputeOptions {
    limit: rsim_routing::bgp::converge::SEARCH_STEP_LIMIT,
    round_events: true,
};

/// What one BGP calculation reads, with its result.
#[derive(Clone, Debug)]
pub struct Read {
    /// The input with the collected selection.
    pub input: BgpInput,
    pub igp: Arc<BTreeMap<(String, String), IgpTable>>,
    /// The collected selection and the result of the calculation. `None`
    /// for a pass that does not keep them.
    pub result: Option<Computed>,
}

/// The collected selection of a BGP calculation and its result.
#[derive(Clone, Debug)]
pub struct Computed {
    pub observed: Vec<rsim_routing::bgp::Observed>,
    pub result: Option<Arc<Result<BgpResult, String>>>,
}

impl Read {
    /// The result of the calculation, if it read `input` and `igp`.
    fn result_of(
        &self,
        input: &BgpInput,
        igp: &BTreeMap<(String, String), IgpTable>,
    ) -> Option<Option<Arc<Result<BgpResult, String>>>> {
        let BgpInput {
            processes,
            sessions,
            seeds,
            igp_routes,
            observed,
        } = input;
        let held = self.result.as_ref()?;
        let same = self.input.processes == *processes
            && self.input.sessions == *sessions
            && self.input.seeds == *seeds
            && self.input.igp_routes == *igp_routes
            && held.observed == *observed
            && *self.igp == *igp;
        same.then(|| held.result.clone())
    }

    /// Takes the IGP tables and the result of `earlier` in place of its
    /// own, where they are equal. Gives the result.
    pub(crate) fn share(&mut self, earlier: &Read) -> Option<Arc<Result<BgpResult, String>>> {
        if self.igp == earlier.igp {
            self.igp = earlier.igp.clone();
        }
        let (mine, held) = (self.result.as_mut()?, earlier.result.as_ref()?);
        if mine.result == held.result {
            mine.result = held.result.clone();
        }
        mine.result.clone()
    }
}

impl BgpBuild {
    /// What the calculation reads, with the collected selection. With
    /// `result`, also the result.
    pub fn read(&self, result: bool) -> Read {
        Read {
            result: result.then(|| Computed {
                observed: self.input.observed.clone(),
                result: self.result.clone(),
            }),
            input: BgpInput {
                processes: self.input.processes.clone(),
                sessions: self.input.sessions.clone(),
                seeds: self.input.seeds.clone(),
                igp_routes: self.input.igp_routes.clone(),
                observed: self.input.observed.clone(),
            },
            igp: Arc::new(self.igp.clone()),
        }
    }
}

/// A graceful-shutdown edit of one BGP neighbour.
#[derive(Clone, Debug)]
pub struct GracefulEdit {
    pub device: String,
    pub vrf: String,
    pub neighbor: IpAddr,
    pub layer: String,
    pub index: usize,
    pub span: SourceSpan,
}

/// A session endpoint on a VLAN affected by a spanning tree calculation.
#[derive(Clone, Debug)]
pub struct BridgeInterface {
    pub interface: String,
    /// The validated VLAN and first bridge, if known.
    pub island: Option<(u16, String)>,
}

/// The input of the BGP calculation of a scenario.
#[derive(Clone, Copy, Debug)]
pub struct Scenario<'a> {
    /// The calculation of the base.
    pub base: Option<&'a BgpBuild>,
    /// The position of the calculation in the pass, from 0.
    pub call: usize,
    /// The addresses of the interfaces of each device that the scenario
    /// takes down.
    pub down_addresses: &'a BTreeMap<String, BTreeSet<(String, IpAddr)>>,
    /// The addresses of the port channels of each device whose state the
    /// scenario does not know ([`crate::scenario::DeviceScenario::uncertain`]).
    pub uncertain_addresses: &'a BTreeMap<String, BTreeSet<(String, IpAddr)>>,
    /// By device, VRF and local address. None denotes ambiguous ownership.
    pub bridge_ends: &'a BTreeMap<(String, String, IpAddr), Option<BridgeInterface>>,
    pub sessions: &'a [SessionEdit],
    pub graceful: &'a [GracefulEdit],
    /// The sessions that the filters of the scenario take down, and the
    /// sessions whose state the filter check does not decide.
    pub filters: &'a [crate::session_check::FilterCheck],
    /// The sessions that the base does not have and whose packets the
    /// filter check lets through.
    pub cleared: &'a [Session],
    /// True if the filter check ran. A session that the base does not have
    /// and that the check neither clears nor takes down is then a gap.
    pub checked: bool,
    pub routes: &'a [RouteEdit],
    /// The spans of the layers of the scenario.
    pub spans: &'a [SourceSpan],
    /// The devices with a source layer.
    pub sourced: &'a BTreeSet<String>,
}

/// The state of the transport of a session in a scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Transport {
    Up,
    Down,
    /// The route tables do not settle the state, with the reason.
    Unknown(String),
}

enum TransportRoute {
    Forward,
    Discard,
    Mixed,
    Unknown(String),
}

type BridgeInterfaces = BTreeMap<(String, String, IpAddr), Option<BridgeInterface>>;

pub(crate) type GatewayPaths = BTreeMap<(Node, IpAddr), Node>;
pub(crate) type GatewayOwners = BTreeMap<(String, IpAddr), Option<Node>>;

/// Cable and bridge evidence for TCP between two managed BGP speakers.
pub(crate) struct TransportPaths<'a> {
    pub links: &'a BTreeMap<Node, Vec<Node>>,
    pub reciprocal: &'a GatewayPaths,
    pub attachments: &'a crate::estate::BridgeEnds,
    pub owners: &'a GatewayOwners,
    pub interfaces: &'a BTreeMap<String, crate::bgp_peers::InterfaceAddresses>,
    pub bridges: &'a BridgeInterfaces,
}

impl TransportPaths<'_> {
    /// Follow a covering route to its destination. A route on the first
    /// router alone cannot prove transport between loopbacks.
    fn routed(
        &self,
        source: &SessionEnd,
        target: &SessionEnd,
        igp: &BTreeMap<Node, IgpTable>,
        ttl: Option<u8>,
    ) -> Transport {
        let address = source.neighbor;
        let start = (source.device.clone(), source.vrf.clone());
        let Some((prefix, route)) = igp.get(&start).and_then(|table| table.lookup(address)) else {
            return Transport::Up;
        };
        if route.kind == RouteKind::Null {
            return Transport::Down;
        }
        // Connected routes use the bridge check. A computed OSPF host
        // route requires the exact destination. A summary can survive
        // when the destination underneath it has been withdrawn.
        if route.kind != RouteKind::Static
            && (!matches!(route.kind, RouteKind::Learned(_))
                || (ttl.is_none() && prefix == Prefix::host(address)))
        {
            return Transport::Up;
        }
        let mut pending = vec![(start, false, ttl)];
        let mut active = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let mut reached = false;
        let mut failed = false;
        while let Some((node, returning, remaining)) = pending.pop() {
            if returning {
                active.remove(&node);
                visited.insert((node, remaining));
                continue;
            }
            if visited.contains(&(node.clone(), remaining)) {
                // Equal-cost alternatives can reconverge with different TTLs.
                continue;
            }
            if !active.insert(node.clone()) {
                failed = true;
                continue;
            }
            pending.push((node.clone(), true, remaining));
            let Some(table) = igp.get(&node) else {
                return Transport::Unknown(format!("no routing table at {} for {address}", node.0));
            };
            if node.0 == target.device && node.1 == target.vrf && table.owns(address) {
                reached = true;
                continue;
            }
            // The destination may receive the packet with TTL 1. Only a
            // transit router needs another hop. Switches do not count.
            if remaining == Some(0) || table.no_route(address) {
                failed = true;
                continue;
            }
            if table.lookup(address).is_none() {
                return Transport::Unknown(format!("route to {address} not known at {}", node.0));
            }
            let hops = match table.transport_hops(address) {
                Ok(None) => {
                    failed = true;
                    continue;
                }
                Ok(Some(hops)) => hops,
                Err(()) => {
                    return Transport::Unknown(format!(
                        "route to {address} not proven at {}",
                        node.0
                    ));
                }
            };
            for (interface, gateway) in hops {
                let key = (node.0.clone(), interface);
                let far = if let Some(here) = self.attachments.get(&key) {
                    // The physical neighbour is the switch. The routed
                    // next hop is the gateway across its forwarding tree.
                    let Some(far) = self
                        .owners
                        .get(&(node.1.clone(), gateway))
                        .and_then(Option::as_ref)
                    else {
                        return Transport::Unknown(format!(
                            "no unique bridge endpoint for {gateway}"
                        ));
                    };
                    let Some((here, there)) = here
                        .as_ref()
                        .zip(self.attachments.get(far).and_then(Option::as_ref))
                    else {
                        return Transport::Unknown(format!(
                            "bridge path to {gateway} not established"
                        ));
                    };
                    if here != there {
                        failed = true;
                        continue;
                    }
                    Some(far)
                } else {
                    match self.links.get(&key).map(Vec::as_slice) {
                        Some([far]) => Some(far),
                        None => self.reciprocal.get(&(key.clone(), gateway)),
                        _ => None,
                    }
                };
                let Some(far) = far else {
                    return Transport::Unknown(format!(
                        "no proven path to {gateway} on {} {}",
                        key.0, key.1
                    ));
                };
                let Some((vrf, _)) = self
                    .interfaces
                    .get(&far.0)
                    .and_then(|all| all.get(&far.1))
                    .filter(|(_, addresses)| addresses.contains(&gateway))
                else {
                    return Transport::Unknown(format!(
                        "gateway {gateway} not confirmed on {} {}",
                        far.0, far.1
                    ));
                };
                pending.push((
                    (far.0.clone(), vrf.clone()),
                    false,
                    remaining.map(|v| v - 1),
                ));
            }
        }
        match (reached, failed) {
            (true, false) => Transport::Up,
            (false, true) => Transport::Down,
            _ => Transport::Unknown(format!("transport alternatives to {address} not resolved")),
        }
    }
}

/// A connected transport through a bridge requires both attachments.
fn bridge_transport(
    bridges: &BridgeInterfaces,
    session: &Session,
    igp: &BTreeMap<Node, IgpTable>,
) -> Transport {
    let (a, b) = (&session.a, &session.b);
    let lookup = |near: &SessionEnd, far: &SessionEnd| {
        bridges.get(&(near.device.clone(), near.vrf.clone(), far.neighbor))
    };
    let (left, right) = (lookup(a, b), lookup(b, a));
    if left.is_none() && right.is_none() {
        return Transport::Up;
    }
    let mut uncertain = false;
    for (end, source, far) in [(a, left, right), (b, right, left)] {
        let route = igp
            .get(&(end.device.clone(), end.vrf.clone()))
            .and_then(|table| table.lookup(end.neighbor));
        let Some((_, route)) = route.filter(|(_, route)| !unknown_route(route)) else {
            uncertain = true;
            continue;
        };
        if route.kind != RouteKind::Connected {
            continue;
        }
        let Some(Some(source)) = source else {
            uncertain = true;
            continue;
        };
        let uses_bridge = |hop: &rsim_functions::RouteNextHop| {
            hop.interface.as_str() == source.interface && hop.gateway.is_none()
        };
        if !route.next_hops().iter().any(uses_bridge) {
            continue;
        }
        let Some((here, there)) = source
            .island
            .as_ref()
            .zip(far.and_then(Option::as_ref).and_then(|x| x.island.as_ref()))
        else {
            uncertain = true;
            continue;
        };
        if here != there {
            if route.next_hops().iter().all(uses_bridge) {
                return Transport::Down;
            }
            uncertain = true;
        }
    }
    if uncertain {
        Transport::Unknown(format!(
            "bridge path between {} and {} not established",
            a.device, b.device
        ))
    } else {
        Transport::Up
    }
}

fn path_transport(
    paths: Option<&TransportPaths<'_>>,
    bridges: &BridgeInterfaces,
    session: &Session,
    igp: &BTreeMap<Node, IgpTable>,
    ttl: impl Fn(&SessionEnd) -> Option<u8>,
) -> (Transport, &'static str) {
    let mut status = bridge_transport(bridges, session, igp);
    if status == Transport::Down {
        return (status, "interfaces in separate bridge components");
    }
    if let Some(paths) = paths {
        for (src, dst) in [(&session.a, &session.b), (&session.b, &session.a)] {
            match paths.routed(src, dst, igp, ttl(src)) {
                Transport::Down => return (Transport::Down, "no forwarding path to the peer"),
                Transport::Up => {}
                unknown => status = unknown,
            }
        }
    }
    (status, "")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenGate {
    Connected,
    Tracking,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveOpen {
    Allowed,
    Blocked(OpenGate),
    Unknown,
}

/// Apply the default hop budget to the sender as well as an explicit
/// multihop setting. The other end can initiate TCP but cannot increase
/// the return packet's TTL.
fn outbound_ttl(p: &BgpProcess, peer: IpAddr) -> Option<u8> {
    let n = &p.neighbors[&peer];
    n.ebgp_multihop.or_else(|| {
        (p.platform == Some(Platform::Nxos)
            && p.session_kind(n) == SessionKind::Ebgp
            && !n.connected_check_unknown)
            .then_some(1)
    })
}

/// FRR 10.5 bgp_fsm.c registers a connected nexthop for single-hop
/// external peers and waits for nexthop validity before an active open.
/// This is separate from TCP forwarding and established session evidence.
fn active_open(process: &BgpProcess, neighbor: &Neighbor, table: Option<&IgpTable>) -> ActiveOpen {
    match process.platform {
        Some(Platform::FrrTraditional | Platform::FrrDatacenter) => {}
        // NX-OS performs a connected check for single-hop eBGP.
        Some(Platform::Nxos)
            if process.session_kind(neighbor) == SessionKind::Ebgp
                && neighbor.ebgp_multihop.is_none() => {}
        None => return ActiveOpen::Unknown,
        _ => return ActiveOpen::Allowed,
    }
    if process.session_kind(neighbor) == SessionKind::Ebgp {
        if neighbor.connected_check_unknown || neighbor.ebgp_multihop.is_some() {
            return ActiveOpen::Unknown;
        }
        return match neighbor.subnet {
            PeerSubnet::Connected(_) => ActiveOpen::Allowed,
            PeerSubnet::Unconnected => ActiveOpen::Blocked(OpenGate::Connected),
            PeerSubnet::NotKnown => ActiveOpen::Unknown,
        };
    }
    let Some(t) = table else {
        return ActiveOpen::Unknown;
    };
    if t.lookup(neighbor.address)
        .is_some_and(|(p, _)| p.len() == 0)
    {
        return match t.through_default.other.allows(neighbor.address) {
            Some(true) => ActiveOpen::Allowed,
            Some(false) => ActiveOpen::Blocked(OpenGate::Tracking),
            None => ActiveOpen::Unknown,
        };
    }
    ActiveOpen::Allowed
}

/// A peer can present a configured local AS, both AS numbers under
/// dual-as, or the outward confederation AS. Compare the resolved sets.
fn incompatible_as(near: &BgpPeerFact, far: &BgpPeerFact) -> bool {
    use crate::links::AsnValue;
    match (&near.peer_asn.value, &far.local_asn.value) {
        (AsnValue::Known(want), AsnValue::Known(sent)) => !want.iter().any(|a| sent.contains(a)),
        _ => false,
    }
}

fn same_outside_as(
    old: &BgpProcess,
    before: &Neighbor,
    current: &BgpProcess,
    now: &Neighbor,
) -> bool {
    let presented = |p: &BgpProcess, n: &Neighbor| {
        n.local_as.map_or_else(
            || {
                if p.session_kind(n) == SessionKind::Ebgp {
                    p.confederation_id.unwrap_or(p.asn)
                } else {
                    p.asn
                }
            },
            |l| l.asn,
        )
    };
    before.remote_as == now.remote_as
        && before.local_as == now.local_as
        && presented(old, before) == presented(current, now)
        && (now.local_as.is_none_or(|l| !l.dual_as) || old.asn == current.asn)
}

/// The AS numbers of one end of a session in a scenario.
struct EndAs {
    /// The AS of the process.
    asn: Asn,
    /// True with no confederation and no local AS.
    plain: bool,
    /// The remote AS of the neighbour.
    remote: Asn,
    local: Option<LocalAs>,
}

/// An observed session can bridge unchanged missing evidence. Compare all
/// longest matches under the peer route because the BGP placeholder alone
/// carries neither its recursive next hops nor their reachability.
fn same_transport(base: &IgpTable, now: &IgpTable, peer: IpAddr) -> bool {
    use rsim_routing::ThroughDefault;
    use std::ops::ControlFlow::{Break, Continue};
    let mut pending = Vec::new();
    let mut seen = BTreeSet::new();
    let mut addr = peer;
    let mut old_default = ThroughDefault::Resolves;
    let mut new_default = ThroughDefault::Resolves;
    loop {
        let route = |t: &IgpTable| t.lookup(addr).map(|(p, r)| (p, rsim_guard::View::of(r)));
        if route(base) != route(now) {
            return false;
        }
        match (
            base.resolve_step(addr, old_default, None, |_| {}),
            now.resolve_step(addr, new_default, None, |_| {}),
        ) {
            (Break(old), Break(new)) if old == new => {}
            (Continue((p, hops, m)), Continue((q, current, n))) if p == q && m == n => {
                if seen.insert(p) {
                    if hops != current {
                        return false;
                    }
                    pending.push(hops.iter());
                }
            }
            _ => return false,
        }
        loop {
            let Some(children) = pending.last_mut() else {
                return true;
            };
            if let Some(&next) = children.next() {
                addr = next;
                break;
            }
            pending.pop();
        }
        old_default = base.through_default.other;
        new_default = now.through_default.other;
    }
}

/// The state of the transport of a session of a VRF to the address `peer`,
/// from the IGP view `base` of the VRF in the base and the IGP view `now`
/// in the scenario. `was_up` is true for a session of the base.
///
/// - A peer with no route in the scenario is down. A peer of a session of
///   the base with no route in the base too is up.
/// - A peer whose resolution is unknown in the scenario is unknown. A peer
///   of a session of the base with the same recursive lookups in the base
///   is up.
/// - A peer outside the twin on a connected route of the base and on
///   another route in the scenario is unknown.
/// - A VRF with a view in only one of the 2 is unknown, except a VRF with
///   a view only in the scenario for a session that the base does not
///   have to a peer of the twin, which takes the rules above on the view
///   of the scenario. A VRF with no view is unknown, and up for a session
///   of the base.
/// - Each other peer is up.
fn transport(
    base: Option<&IgpTable>,
    now: Option<&IgpTable>,
    peer: IpAddr,
    outside: bool,
    was_up: bool,
) -> Transport {
    let (base, now) = match (base, now) {
        (Some(b), Some(n)) => (Some(b), n),
        (None, Some(n)) if !was_up && !outside => (None, n),
        (None, None) if was_up => return Transport::Up,
        _ => return Transport::Unknown("no computed route table of the VRF".to_string()),
    };
    if now.no_route(peer) {
        return if was_up && base.is_some_and(|b| b.no_route(peer)) {
            Transport::Up
        } else {
            Transport::Down
        };
    }
    let connected = |t: &IgpTable| {
        t.lookup(peer)
            .is_some_and(|(_, r)| r.kind == RouteKind::Connected)
    };
    match now.transport_route(peer, |_, _| {}) {
        TransportRoute::Unknown(why)
            if !was_up || !base.is_some_and(|b| same_transport(b, now, peer)) =>
        {
            Transport::Unknown(why)
        }
        TransportRoute::Mixed => {
            Transport::Unknown("peer route has forwarding and discard paths".into())
        }
        TransportRoute::Discard => Transport::Down,
        TransportRoute::Forward if outside && base.is_some_and(connected) && !connected(now) => {
            Transport::Unknown("the connected route of the peer is not in the scenario".into())
        }
        _ => Transport::Up,
    }
}

/// The reason of a gap of a device.
pub fn reason(device: &str, g: &Gap) -> String {
    if g.vrf == DEFAULT_VRF {
        format!("{GAP}: {} on {device}", g.text)
    } else {
        format!("{GAP}: {} in vrf {} on {device}", g.text, g.vrf)
    }
}

fn family(p: Prefix) -> Family {
    if p.is_ipv4() {
        Family::Ipv4Unicast
    } else {
        Family::Ipv6Unicast
    }
}

/// The session between the neighbour `a` of the process `d` `v` and the
/// neighbour `x` of the process `fd` `fv`, with the lower end first.
fn session(d: &str, v: &str, a: IpAddr, fd: &str, fv: &str, x: IpAddr) -> Session {
    let one = SessionEnd {
        device: d.to_string(),
        vrf: v.to_string(),
        neighbor: a,
    };
    let two = SessionEnd {
        device: fd.to_string(),
        vrf: fv.to_string(),
        neighbor: x,
    };
    if one <= two {
        Session { a: one, b: two }
    } else {
        Session { a: two, b: one }
    }
}

/// Families covered by a transport-level session gap in [`Components`].
/// An EVPN-only session affects EVPN-importing VRFs (and peers receiving
/// routes from them) without poisoning an unrelated underlay VRF.
fn session_gap_families(p: &BgpProcess, n: &rsim_routing::bgp::Neighbor) -> &'static [Family] {
    if let Some(active) = p.families(n) {
        if active.len() == 1 && active.first() == Some(&Family::EvpnIpPrefix) {
            return &[Family::EvpnIpPrefix];
        }
        if active.contains(&Family::EvpnIpPrefix) {
            return &crate::bgp_config::FAMILIES;
        }
    }
    crate::bgp_config::transport_families(p, n)
}

/// The components of the processes over the edges, with the gaps of each.
struct Components {
    root: BTreeMap<(String, String), usize>,
    /// The gaps of each component, by device, VRF and text.
    gaps: BTreeMap<usize, Vec<(String, Gap)>>,
    /// VRFs that import EVPN or receive unicast routes from one via non-EVPN edges.
    evpn_affected: BTreeSet<(String, String)>,
}

impl Components {
    fn new(
        nodes: impl IntoIterator<Item = (String, String)>,
        edges: &[Edge],
        gaps: &[(String, Gap)],
        evpn_affected: BTreeSet<(String, String)>,
    ) -> Components {
        let mut ids: BTreeMap<(String, String), usize> = BTreeMap::new();
        let all = nodes
            .into_iter()
            .chain(edges.iter().flat_map(|(a, b)| [a.clone(), b.clone()]))
            .chain(gaps.iter().map(|(d, g)| (d.clone(), g.vrf.clone())));
        for n in all {
            let next = ids.len();
            ids.entry(n).or_insert(next);
        }
        let mut parent: Vec<usize> = (0..ids.len()).collect();
        fn find(parent: &mut [usize], mut i: usize) -> usize {
            while parent[i] != i {
                parent[i] = parent[parent[i]];
                i = parent[i];
            }
            i
        }
        for (a, b) in edges {
            let (x, y) = (find(&mut parent, ids[a]), find(&mut parent, ids[b]));
            if x != y {
                parent[x.max(y)] = x.min(y);
            }
        }
        let root: BTreeMap<(String, String), usize> = ids
            .iter()
            .map(|(k, i)| (k.clone(), find(&mut parent, *i)))
            .collect();
        let mut by: BTreeMap<usize, Vec<(String, Gap)>> = BTreeMap::new();
        for (d, g) in gaps {
            by.entry(root[&(d.clone(), g.vrf.clone())])
                .or_default()
                .push((d.clone(), g.clone()));
        }
        for list in by.values_mut() {
            list.sort();
        }
        Components {
            root,
            gaps: by,
            evpn_affected,
        }
    }

    /// The component of `d` `v`.
    fn of(&self, d: &str, v: &str) -> Option<usize> {
        self.root.get(&(d.to_string(), v.to_string())).copied()
    }

    /// The reason of the first gap of the component of `d` `v` that
    /// reaches `f`.
    fn cover(&self, d: &str, v: &str, f: Family) -> Option<String> {
        self.first_gap(d, v, f).map(|(dev, g)| reason(dev, g))
    }

    fn first_gap(&self, d: &str, v: &str, f: Family) -> Option<&(String, Gap)> {
        let evpn = self.evpn_affected.contains(&(d.to_string(), v.to_string()));
        self.gaps.get(&self.of(d, v)?)?.iter().find(|(_, g)| {
            g.families.contains(&f) || (evpn && g.families.contains(&Family::EvpnIpPrefix))
        })
    }
}

#[cfg(any(test, feature = "routing-metrics"))]
pub mod component_mask;
mod edit_index;
mod imports;
mod observed;

fn event_notes(r: &BgpResult, notes: &mut BTreeMap<String, Vec<String>>) {
    // The rounds and the changed routes of each group at each device.
    let mut rounds: BTreeMap<(String, usize), (usize, usize)> = BTreeMap::new();
    for e in &r.events {
        match e {
            Event::Round { group, changed, .. } => {
                let mut per: BTreeMap<&str, usize> = BTreeMap::new();
                for &at in changed {
                    match r.position(*group, at) {
                        Ok(position) => *per.entry(position.device()).or_default() += 1,
                        Err(error) => notes.entry("estate".into()).or_default().push(format!(
                            "bgp group {group}: round change unavailable, {error}"
                        )),
                    }
                }
                for (d, n) in per {
                    let x = rounds.entry((d.to_string(), *group)).or_default();
                    x.0 += 1;
                    x.1 += n;
                }
            }
            Event::Search {
                group,
                outcomes,
                result,
                wheels,
            } => {
                let estate = notes.entry("estate".to_string()).or_default();
                if *result == rsim_routing::bgp::ConvergenceKind::Unknown {
                    estate.push(format!(
                        "bgp group {group}: search incomplete, stable outcome count unavailable"
                    ));
                } else {
                    estate.push(format!(
                        "bgp group {group}: search with {outcomes} stable outcomes, {result:?}"
                    ));
                }
                for wheel in wheels {
                    let spokes = wheel
                        .iter()
                        .map(|w| {
                            let at = r.position(*group, w.at)?;
                            let through = r.position(*group, w.through)?;
                            Ok(format!(
                                "{} in vrf {} for {} through {} in vrf {}",
                                at.device(),
                                at.vrf(),
                                at.key().prefix,
                                through.device(),
                                through.vrf(),
                            ))
                        })
                        .collect::<Result<Vec<_>, rsim_routing::bgp::RouteIndexError>>();
                    match spokes {
                        Ok(spokes) => estate.push(format!(
                            "bgp group {group}: dispute wheel with preferences {}",
                            spokes.join(", ")
                        )),
                        Err(error) => estate.push(format!(
                            "bgp group {group}: dispute wheel unavailable, {error}"
                        )),
                    }
                }
            }
        }
    }
    for ((d, g), (n, changed)) in rounds {
        notes.entry(d).or_default().push(format!(
            "bgp group {g}: {n} rounds with a change, {changed} route changes"
        ));
    }
    for (group, result) in r.groups.iter().enumerate() {
        for &at in result.parts.iter().flat_map(|p| &p.observed) {
            match r.position(group, at) {
                Ok(at) => notes
                    .entry(at.device().to_string())
                    .or_default()
                    .push(format!(
                        "bgp route {} in vrf {}: the collected selection decides the tie",
                        at.key().prefix,
                        at.vrf()
                    )),
                Err(error) => notes.entry("estate".into()).or_default().push(format!(
                    "bgp group {group}: observation unavailable, {error}"
                )),
            }
        }
    }
}

/// The text of a convergence result.
pub(crate) fn describe(group: &rsim_routing::bgp::GroupResult) -> String {
    let summary = match &group.convergence {
        Convergence::Converged { note: None } => "converged".to_string(),
        Convergence::Converged { note: Some(n) } => format!("converged, {}", n.text),
        Convergence::MultipleStableOutcomes { outcomes } => match group.outcome_count() {
            Some(total) if total > 1 && outcomes.len() == 1 => {
                format!("multiple stable outcomes: {total}, 1 example")
            }
            Some(total) if total > outcomes.len() => format!(
                "multiple stable outcomes: {total}, {} examples",
                outcomes.len()
            ),
            Some(total) => format!("multiple stable outcomes: {total}"),
            None => "multiple stable outcomes, count unavailable".to_string(),
        },
        Convergence::NoConvergence { cycle } => format!(
            "no convergence: a cycle of {} rounds from round {}",
            cycle.length, cycle.first_round
        ),
        Convergence::Unknown { reason } => format!("unknown: {reason}"),
    };
    if matches!(group.convergence, Convergence::NoConvergence { .. }) {
        return summary;
    }
    let mut cycles = group.forward_cycles();
    let Some(cycle) = cycles.next() else {
        return summary;
    };
    let detail = format!(
        "{summary}, synchronous cycle of {} rounds from round {}",
        cycle.length, cycle.first_round
    );
    match cycles.count() {
        0 => detail,
        n => format!("{detail} in the first of {} cycling components", n + 1),
    }
}

/// The route of `prefix` of an IGP view for a redistribution, `None` for a
/// kind that no statement reads.
fn igp_route(d: &str, v: &str, t: &IgpTable, prefix: Prefix, r: &Route) -> Option<IgpRoute> {
    let mut unknown = unknown_route(r).then(|| {
        r.unknown_reason()
            .unwrap_or("a route with no next hop")
            .to_string()
    });
    let (source, metric, tag) = match r.kind {
        RouteKind::Connected => (IgpSource::Connected, 0, None),
        RouteKind::Static | RouteKind::Null => {
            let selected = t.plain_sources.get(&prefix).filter(|s| s.kind == r.kind);
            (
                IgpSource::Static,
                selected.and_then(|s| s.metric).unwrap_or(0),
                selected.and_then(|s| s.tag),
            )
        }
        RouteKind::Learned(RouteProtocol::Ospf) => {
            let metric = match t.ospf.get(&prefix) {
                Some(Ok(m)) => *m,
                Some(Err(why)) => {
                    unknown.get_or_insert_with(|| why.clone());
                    0
                }
                None => 0,
            };
            let tag = t.ospf_tags.get(&prefix).copied().flatten();
            match t.ospf_types.get(&prefix) {
                Some(Ok((process, route_type))) => (
                    match t.ospf_tag_choices.get(&prefix) {
                        Some(tags) => IgpSource::OspfTags {
                            process: process.clone(),
                            route_type: *route_type,
                            tags: tags.clone(),
                        },
                        None => IgpSource::Ospf {
                            process: process.clone(),
                            route_type: *route_type,
                        },
                    },
                    metric,
                    tag,
                ),
                Some(Err(why)) => {
                    unknown.get_or_insert_with(|| why.clone());
                    (IgpSource::OspfNotKnown, metric, None)
                }
                None => return None,
            }
        }
        _ => return None,
    };
    let gateways: Vec<IpAddr> = r.next_hops().iter().filter_map(|h| h.gateway).collect();
    Some(IgpRoute {
        distance: t
            .plain_sources
            .get(&prefix)
            .filter(|s| s.kind == r.kind)
            .map(|s| s.distance),
        device: d.to_string(),
        vrf: v.to_string(),
        prefix,
        source,
        metric,
        tag,
        next_hop: match gateways.as_slice() {
            [g] => Some(*g),
            _ => None,
        },
        unknown,
        spans: r.spans.clone(),
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Winner {
    Bgp,
    Other,
    Unknown,
}

/// Combine the candidates once per VRF when the plain installation
/// has no settled source or when FRR needs metrics and observed RIB
/// order to break an equal-distance tie with BGP. Appending BGP to
/// the candidate vector supplies no evidence about installation age.
fn combined_winners(table: &IgpTable, bgp: &VrfBgp) -> BTreeMap<Prefix, Winner> {
    let mut candidates = table.cands.clone();
    candidates.extend_from_slice(&bgp.candidates);
    // Tunnel installation belongs to the later device lowering. Its
    // distance is known, but its final reachability is not available here.
    candidates.extend(bgp.overlay.iter().map(|overlay| {
        Candidate::new(
            overlay.prefix,
            overlay.distance,
            Route::unknown(BGP, "tunnel resolution pending", overlay.spans.clone()),
        )
    }));
    let (combined, distances) = rsim_routing::install_with_profile_distances(
        candidates,
        table.through_default,
        table.platform,
    );
    // Both a static discard and a BGP aggregate install as Null.
    // Retain the origin of settled discards at their winning distance.
    let mut discards = BTreeMap::new();
    for (list, source) in [
        (&table.cands, Winner::Other),
        (&bgp.candidates, Winner::Bgp),
    ] {
        for candidate in list {
            if candidate.route.kind == RouteKind::Null
                && distances.get(&candidate.prefix) == Some(&candidate.distance)
            {
                let entry = discards.entry(candidate.prefix).or_insert(source);
                if *entry != source {
                    *entry = Winner::Unknown;
                }
            }
        }
    }
    table
        .plain
        .keys()
        .filter(|prefix| {
            !table.plain_sources.contains_key(prefix)
                || matches!(
                    table.platform,
                    Some(Platform::FrrTraditional | Platform::FrrDatacenter)
                )
        })
        .map(|&prefix| {
            let winner = match combined.get(&prefix) {
                Some(r) if unknown_route(&r) => Winner::Unknown,
                Some(r) if r.kind == BGP => Winner::Bgp,
                Some(r) if r.kind == RouteKind::Null => {
                    discards.get(&prefix).copied().unwrap_or(Winner::Unknown)
                }
                _ => Winner::Other,
            };
            (prefix, winner)
        })
        .collect()
}

/// The calculation rejected its input. Preserve the affected prefixes
/// so a failed run cannot withdraw a compared route or enable a backup.
/// A more preferred route can still beat the unresolved candidate.
fn failed_round(
    reason: &str,
    devices: &BTreeMap<String, DeviceInput>,
    before: &Rounds,
    base: Option<&BgpBuild>,
    vrfs: &mut BTreeMap<String, BTreeMap<String, VrfBgp>>,
) -> Rounds {
    let mut affected = BTreeMap::<Node, BTreeMap<Prefix, Vec<SourceSpan>>>::new();
    for (device, x) in devices {
        for c in &x.collected {
            affected
                .entry((device.clone(), c.vrf.clone()))
                .or_default()
                .insert(c.prefix, c.spans.clone());
        }
    }
    for (node, state) in before
        .iter()
        .chain(base.into_iter().flat_map(|b| &b.installed))
    {
        let prefixes = affected.entry(node.clone()).or_default();
        for p in state.routes.keys().chain(&state.unknown) {
            prefixes.entry(*p).or_default();
        }
    }
    let mut round = Rounds::new();
    let why = format!("bgp calculation not run: {reason}");
    for (node, prefixes) in affected {
        let Some(device) = devices.get(&node.0) else {
            continue;
        };
        let vrf = vrfs
            .entry(node.0.clone())
            .or_default()
            .entry(node.1.clone())
            .or_default();
        for (prefix, spans) in prefixes {
            vrf.candidates.push(Candidate::new(
                prefix,
                unknown_distance(device.platform),
                Route::unknown(BGP, why.clone(), spans),
            ));
            vrf.classes.insert(prefix, Class::NotComputed(why.clone()));
            round
                .entry(node.clone())
                .or_default()
                .unknown
                .insert(prefix);
        }
    }
    round
}

/// The installed BGP routes of each device and VRF of `result`, using
/// the actual settled distance or a combined installation when needed.
fn installed(
    result: &BgpResult,
    processes: &[BgpProcess],
    igp: &BTreeMap<(String, String), IgpTable>,
    vrfs: &BTreeMap<String, BTreeMap<String, VrfBgp>>,
    cover: &dyn Fn(&str, &str, Family) -> Option<String>,
) -> Rounds {
    let mut out = Rounds::new();
    let mut rechecked = BTreeMap::new();
    let routes = &result.routes;
    let mut profiles = BTreeMap::new();
    let mut lowest_by_device = BTreeMap::new();
    for p in processes {
        profiles
            .entry((p.device.as_str(), p.vrf.as_str()))
            .or_insert_with(|| p.profile());
        lowest_by_device
            .entry(p.device.as_str())
            .or_insert_with(|| p.platform.map_or(20, unknown_distance));
    }
    for (at, state) in routes.iter_by_table() {
        let position = routes.resolve(at).expect("position from this table");
        let at_key = position.key();
        if at_key.family.is_evpn() {
            continue;
        }
        let (at_device, at_vrf) = (position.device(), position.vrf());
        let profile = profiles.get(&(at_device, at_vrf)).and_then(Option::as_ref);
        let lowest = || lowest_by_device.get(at_device).copied().unwrap_or(20);
        let state = &*state;
        let (distance, internal) = match state {
            RouteState::Selected(sel) if sel.advertises_only() => continue,
            RouteState::Selected(sel) => {
                let kind = sel.best.peer.kind;
                (
                    profile.map_or_else(lowest, |p| p.distance(kind)),
                    kind != SessionKind::Ebgp,
                )
            }
            RouteState::Unknown(_) => {
                let Some(distance) = result.unknown_install_distance(at, profile, lowest()) else {
                    continue;
                };
                (distance, false)
            }
        };
        let prefix = at_key.prefix;
        let key = (at_device.to_string(), at_vrf.to_string());
        if let Some(t) = igp.get(&key)
            && t.plain.contains_key(&prefix)
        {
            // On NX-OS the simulator's HST ranking puts Static before
            // BGP at equal distance. Only the FRR profiles require Zebra's
            // metric and arrival-order comparison for this tie.
            if let Some(held) = t.plain_sources.get(&prefix)
                && (held.distance != distance
                    || !matches!(
                        t.platform,
                        Some(Platform::FrrTraditional | Platform::FrrDatacenter)
                    ))
            {
                if held.distance <= distance {
                    continue;
                }
            } else {
                let winners = rechecked.entry(key.clone()).or_insert_with(|| {
                    vrfs.get(at_device)
                        .and_then(|v| v.get(at_vrf))
                        .map(|bgp| combined_winners(t, bgp))
                        .unwrap_or_default()
                });
                match winners.get(&prefix) {
                    Some(Winner::Other) => continue,
                    Some(Winner::Bgp) => {}
                    Some(Winner::Unknown) | None => {
                        out.entry(key).or_default().unknown.insert(prefix);
                        continue;
                    }
                }
            }
        }
        let entry = out.entry(key).or_default();
        let unknown = match state {
            RouteState::Unknown(_) => true,
            RouteState::Selected(s) => {
                s.capacity_unknown
                    || s.mixed_resolution()
                    || s.best.leaked.as_ref().is_some_and(|leak| !leak.evpn)
                    || cover(at_device, at_vrf, family(prefix)).is_some()
            }
        };
        if unknown {
            entry.unknown.insert(prefix);
        } else {
            entry.routes.insert(prefix, internal);
            if profile.is_some_and(|p| p.platform == Platform::Iosxe)
                && let RouteState::Selected(sel) = state
                && sel.multipath().all(|p| {
                    p.leaked.is_none()
                        && p.peer.kind == SessionKind::Ebgp
                        && p.peer.asn == sel.best.peer.asn
                })
            {
                entry.remote_as.insert(prefix, sel.best.peer.asn.0);
            }
            if let RouteState::Selected(sel) = state {
                let hops: BTreeSet<std::net::IpAddr> =
                    sel.multipath().filter_map(|p| p.next_hop).collect();
                if !hops.is_empty() {
                    if sel.multipath().all(|p| p.leaked.is_none())
                        && let Some(metric) = sel.common_metric()
                    {
                        entry.metrics.insert(prefix, metric);
                    }
                    entry.next_hops.insert(prefix, hops);
                }
            }
        }
    }
    out
}

/// The collected selection of `prefix` at the process of `device` and
/// `vrf` in `observed`.
fn observed_at<'a>(
    observed: &'a mut BTreeMap<(String, String, Prefix), Observed>,
    device: &str,
    vrf: &str,
    prefix: Prefix,
) -> &'a mut Observed {
    observed
        .entry((device.to_string(), vrf.to_string(), prefix))
        .or_insert_with(|| Observed {
            device: device.to_string(),
            vrf: vrf.to_string(),
            key: RouteKey::unicast(prefix),
            peers: BTreeSet::new(),
            next_hops: BTreeSet::new(),
        })
}

/// The BGP calculation of the lowered devices with the BGP peer facts of
/// the link join. `before` holds the installed BGP routes of the round
/// before, empty for the first round.
///
/// With `scenario`, the calculation is the one of a scenario:
///
/// - It uses no collected selection.
/// - A session layer sets the shutdown state of the neighbour at each end
///   of its session.
/// - A neighbour outside the twin that the base does not have, or has shut
///   down, is a gap, and so is one whose AS or local AS differs from the
///   base. A neighbour outside the twin whose import policy differs from
///   the base and whose seeds are not paths of its received table is a gap
///   with the text `received table not collected`.
/// - A route layer adds, changes or removes the seeds of its neighbour and
///   prefix. A changed seed that is not a path of the received table goes
///   through the receipt of a neighbour with no import policy, and is a gap
///   of a neighbour with one.
/// - A session with an end address on an interface that the scenario takes
///   down is down. A session with an AS, a local AS or a remote AS that
///   differs from the base is down when the remote AS of an end is not the
///   AS of the other end, and a gap with a confederation or a local AS.
///   Each other session takes the state of [`transport`] of each end, and
///   an unknown state is a gap. A down session sends no path and gives no
///   seed.
pub fn build(
    devices: &BTreeMap<String, DeviceInput>,
    facts: &BTreeMap<String, Vec<BgpPeerFact>>,
    before: &Rounds,
    scenario: Option<&Scenario<'_>>,
    held: Option<&Read>,
) -> BgpBuild {
    build_round(
        devices,
        facts,
        before,
        if before.is_empty() {
            Stage::Initial
        } else {
            Stage::Later
        },
        scenario,
        held,
        None,
        None,
        &mut Default::default(),
    )
    .continue_value()
    .expect("a standalone calculation always returns the full result")
}

/// Only a full calculation can supply a retained read or a final result.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    SnapshotStart,
    Initial,
    Later,
}

/// Compute only the state consumed by the first recursive retry. When
/// no retry is justified, the caller runs the complete calculation.
fn underlay(
    input: &BgpInput,
    igp: &BTreeMap<(String, String), IgpTable>,
    comps: &Components,
    budget: &mut rsim_routing::bgp::RoundBudget,
) -> Option<Rounds> {
    // An already reachable tunnel needs no preliminary BGP calculation.
    let tunnels: BTreeSet<_> = input
        .processes
        .iter()
        .flat_map(|p| &p.mac_ips)
        .filter_map(|m| m.next_hop)
        .collect();
    if !tunnels.iter().any(|&hop| {
        igp.values()
            .any(|t| t.lookup(hop).is_some_and(|(_, r)| r.kind == BGP))
    }) {
        return None;
    }
    let view = Igp { tables: igp };
    budget.underlay(input, &view, &ROUND_EVENTS, |result, deferred| {
        // Combined installation can resolve a recursive gateway through
        // a host route. Keep those calculations on the full input.
        let via_host = |c: &Candidate| {
            c.gateways
                .iter()
                .any(|a| deferred.contains(&Prefix::host(*a)))
        };
        if igp.values().flat_map(|t| &t.cands).any(via_host) {
            return None;
        }
        let mut vrfs = BTreeMap::<String, BTreeMap<String, VrfBgp>>::new();
        let projection = installation(result, input, false);
        for ((d, v), mut candidates) in projection.unicast {
            if candidates.iter().any(via_host) {
                return None;
            }
            for c in &mut candidates {
                if let Some(why) = comps.cover(&d, &v, family(c.prefix)) {
                    *c = Candidate::new(c.prefix, c.distance, Route::unknown(BGP, why, Vec::new()));
                }
            }
            vrfs.entry(d).or_default().entry(v).or_default().candidates = candidates;
        }
        for ((d, v), overlay) in projection.overlay {
            vrfs.entry(d).or_default().entry(v).or_default().overlay = overlay;
        }
        let state = installed(result, &input.processes, igp, &vrfs, &|d, v, f| {
            comps.cover(d, v, f)
        });
        if state.values().all(|i| i.unknown.is_empty()) {
            return None;
        }
        let next = resolving(&state);
        (!next.is_empty()).then_some(next)
    })
}

/// A process represents one device and VRF. The loss check needs the
/// existence of a matching network statement. The solver still evaluates
/// every statement, including duplicates with different policy or evidence.
#[derive(Clone, Default)]
struct LocalNetworks(Option<BTreeSet<RouteKey>>);

impl LocalNetworks {
    fn contains(&mut self, networks: &[rsim_routing::bgp::Network], key: RouteKey) -> bool {
        #[cfg(feature = "routing-metrics")]
        crate::routing_metrics::record(|work| work.origin_lookups += 1);
        self.0
            .get_or_insert_with(|| {
                #[cfg(feature = "routing-metrics")]
                crate::routing_metrics::record(|work| work.network_statements += networks.len());
                networks.iter().map(|n| n.key).collect()
            })
            .contains(&key)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_round(
    devices: &BTreeMap<String, DeviceInput>,
    facts: &BTreeMap<String, Vec<BgpPeerFact>>,
    before: &Rounds,
    stage: Stage,
    scenario: Option<&Scenario<'_>>,
    held: Option<&Read>,
    previous: Option<&BgpBuild>,
    paths: Option<&TransportPaths<'_>>,
    budget: &mut rsim_routing::bgp::RoundBudget,
) -> std::ops::ControlFlow<Rounds, BgpBuild> {
    #[cfg(feature = "routing-metrics")]
    let prepare = crate::routing_metrics::phase("bgp_inputs");
    let mut refused: Vec<(usize, String)> = Vec::new();
    let mut changed: Vec<SessionChange> = Vec::new();
    let mut processes: Vec<BgpProcess> = Vec::new();
    let mut gaps: Vec<(String, Gap)> = Vec::new();
    let mut igp = BTreeMap::new();
    for (d, x) in devices {
        for p in &x.bgp.processes {
            let mut p = p.clone();
            p.device.clone_from(d);
            if p.vrf != DEFAULT_VRF {
                p.targets.evpn_next_hop = x.evpn_next_hop;
            } else {
                p.mac_ips.clone_from(&x.evpn_hosts);
            }
            processes.push(p);
        }
        for g in &x.bgp.gaps {
            gaps.push((d.clone(), g.clone()));
        }
        for (vrf, t) in &x.igp {
            igp.insert((d.clone(), vrf.clone()), t.clone());
        }
    }
    for p in &mut processes {
        let t = igp.get(&(p.device.clone(), p.vrf.clone()));
        for n in p.neighbors.values_mut() {
            n.subnet = t.map_or(PeerSubnet::NotKnown, |t| t.subnet_of(n.address));
        }
    }
    let index: BTreeMap<(String, String), usize> = processes
        .iter()
        .enumerate()
        .map(|(i, p)| ((p.device.clone(), p.vrf.clone()), i))
        .collect();
    let mut edges: Vec<Edge> = Vec::new();
    let mut sessions: BTreeSet<Session> = BTreeSet::new();
    let mut outside: BTreeSet<(String, String, IpAddr)> = BTreeSet::new();
    // The ends of the sessions whose collected rows of an end are not
    // Established, with the state word of the first row.
    let mut collected_down: Vec<(SessionEnd, String)> = Vec::new();
    let mut established = BTreeSet::new();
    let mut mismatched = BTreeSet::new();
    let mut family_down = BTreeMap::new();
    let mut multihop_gaps = Vec::new();
    for (d, list) in facts {
        if !devices.contains_key(d) {
            continue;
        }
        for f in list {
            let (PeerSource::Configured | PeerSource::Dynamic(_), BgpPeer::Address(a), Some(far)) =
                (&f.source, &f.peer, &f.far)
            else {
                continue;
            };
            let near = (d.clone(), f.vrf.clone());
            let gap = |why: String| Gap {
                vrf: f.vrf.clone(),
                families: UNICAST.into_iter().collect(),
                text: format!("neighbor {a}: {why}"),
                spans: f.spans.clone(),
            };
            if let Some(local) = f.local_address
                && let Some(&i) = index.get(&near)
                && let Some(n) = processes[i].neighbors.get_mut(a)
            {
                n.local_address = Some(local);
            }
            // An unpaired peer that cannot send routes must not join two
            // calculation components or invalidate a working session.
            if let BgpFar::Device { device, side, .. } = far
                && !matches!(side, FarSide::Paired(_))
                && !f.sessions.iter().any(|r| r.established)
            {
                let reason = if f.shutdown == Some(true) {
                    Some("neighbor administratively shut down")
                } else if matches!(side, FarSide::Absent { read: true }) {
                    Some("no configured or dynamic neighbor at the far end")
                } else if let FarSide::SourceMismatch(i) | FarSide::OtherAddress(i) = side
                    && let Some(remote) = facts.get(device).and_then(|peers| peers.get(*i))
                    && !remote.sessions.iter().any(|r| r.established)
                {
                    // The join proved two different addresses. Unresolved
                    // sources and conflicting live observations still need
                    // a gap, but this pair cannot exchange any routes.
                    Some("configured peer and transport source addresses differ")
                } else {
                    None
                };
                let end = SessionEnd {
                    device: d.clone(),
                    vrf: f.vrf.clone(),
                    neighbor: *a,
                };
                if let Some(why) = reason {
                    mark(
                        &mut changed,
                        &[&end],
                        crate::control::SessionState::Down,
                        why,
                    );
                    continue;
                }
                if let Some(state) = not_established(f) {
                    collected_down.push((end, state));
                    continue;
                }
            }
            // An Established transport demonstrates that its configured
            // TTL sufficed at collection. It says nothing about a new path.
            if let Some(&i) = index.get(&near)
                && let Some(n) = processes[i].neighbors.get(a)
                && let Some(ttl) = n.ebgp_multihop
            {
                let observed = f.section.outcome == crate::bgp::Outcome::Complete
                    && f.sessions.iter().any(|row| row.established)
                    && f.observed_asn == Some(n.remote_as.0);
                if !observed || scenario.is_some() {
                    multihop_gaps.push((i, *a, ttl, observed));
                }
            }
            let has = |d: &str, v: &str, a: IpAddr| {
                index
                    .get(&(d.to_string(), v.to_string()))
                    .is_some_and(|&i| processes[i].neighbors.contains_key(&a))
            };
            match far {
                BgpFar::Outside => {
                    let end = SessionEnd {
                        device: d.clone(),
                        vrf: f.vrf.clone(),
                        neighbor: *a,
                    };
                    if let Some(state) = not_established(f) {
                        collected_down.push((end, state));
                    } else if f.sessions.iter().any(|r| !r.established) {
                        family_down.insert(end, unavailable_families([f]));
                    }
                    outside.insert((d.clone(), f.vrf.clone(), *a));
                }
                BgpFar::Ambiguous(ends) => {
                    gaps.push((
                        d.clone(),
                        gap("peer address on more than one device or VRF".to_string()),
                    ));
                    for e in ends {
                        edges.push((near.clone(), e.clone()));
                    }
                }
                BgpFar::Device {
                    device: fd,
                    vrf: fv,
                    side,
                } => {
                    edges.push((near.clone(), (fd.clone(), fv.clone())));
                    let why = match side {
                        FarSide::Paired(i) => match facts.get(fd).and_then(|l| l.get(*i)) {
                            Some(g) => match (&g.source, &g.peer) {
                                (
                                    PeerSource::Configured | PeerSource::Dynamic(_),
                                    BgpPeer::Address(x),
                                ) => {
                                    if !devices.contains_key(fd) {
                                        Some(format!("far end {fd} not lowered"))
                                    } else {
                                        if has(d, &f.vrf, *a) && has(fd, fv, *x) {
                                            let s = session(d, &f.vrf, *a, fd, fv, *x);
                                            if incompatible_as(f, g) || incompatible_as(g, f) {
                                                mismatched.insert(s.clone());
                                            }
                                            // A current Established observation proves
                                            // base TCP reachability even across an
                                            // uncollected transit network.
                                            if f.section.outcome == crate::bgp::Outcome::Complete
                                                && f.sessions.iter().any(|r| r.established)
                                                && f.observed_asn
                                                    == Some(
                                                        processes[index[&near]].neighbors[a]
                                                            .remote_as
                                                            .0,
                                                    )
                                            {
                                                established.insert(s.clone());
                                            }
                                            if let Some(state) =
                                                not_established(f).or_else(|| not_established(g))
                                            {
                                                for end in [&s.a, &s.b] {
                                                    collected_down
                                                        .push((end.clone(), state.clone()));
                                                }
                                            } else if f
                                                .sessions
                                                .iter()
                                                .chain(&g.sessions)
                                                .any(|r| !r.established)
                                            {
                                                let down = unavailable_families([f, g]);
                                                if !down.is_empty() {
                                                    family_down.insert(s.a.clone(), down.clone());
                                                    family_down.insert(s.b.clone(), down);
                                                }
                                            }
                                            sessions.insert(s);
                                        }
                                        None
                                    }
                                }
                                _ => Some(format!(
                                    "far end {fd} has no observed address for the listen range"
                                )),
                            },
                            None => Some(format!("far end {fd} not found")),
                        },
                        FarSide::SourceMismatch(_) => Some(format!(
                            "source address is not the neighbor address of {fd}"
                        )),
                        FarSide::OtherAddress(_) => {
                            Some(format!("{fd} names another address of {d}"))
                        }
                        FarSide::Absent { .. } => {
                            Some(format!("no neighbor of {fd} for the source address"))
                        }
                        FarSide::Unresolved(r) => Some(r.clone()),
                    };
                    if let Some(w) = why {
                        gaps.push((d.clone(), gap(w)));
                    }
                }
            }
        }
    }
    collected_down.sort_by(|x, y| x.0.cmp(&y.0));
    collected_down.dedup_by(|x, y| x.0 == y.0);
    let was: BTreeMap<(&str, &str), &BgpProcess> = scenario
        .and_then(|sc| sc.base)
        .into_iter()
        .flat_map(|b| &b.input.processes)
        .map(|p| ((p.device.as_str(), p.vrf.as_str()), p))
        .collect();
    let mut inactive_inputs = BTreeMap::new();
    let mut current_routes = BTreeMap::new();
    let mut changed_ends = BTreeSet::new();
    for end in collected_down
        .iter()
        .map(|(e, _)| e)
        .chain(family_down.keys())
    {
        let fact = facts.get(&end.device).and_then(|list| {
            list.iter()
                .find(|f| f.vrf == end.vrf && f.peer == BgpPeer::Address(end.neighbor))
        });
        if let Some(f) = fact {
            inactive_inputs.insert(end.clone(), InactivePeer::from(f));
        }
        let Some(sc) = scenario.filter(|sc| sc.sourced.contains(&end.device)) else {
            continue;
        };
        let node = (end.device.clone(), end.vrf.clone());
        let mut unchanged = || {
            let base = sc.base?;
            let old = *was.get(&(end.device.as_str(), end.vrf.as_str()))?;
            let before = old.neighbors.get(&end.neighbor)?;
            let p = &processes[*index.get(&node)?];
            let n = p.neighbors.get(&end.neighbor)?;
            let route = igp.get(&node)?;
            let held = base.igp.get(&node)?;
            let current = current_routes.entry(node.clone()).or_insert_with(|| {
                rsim_routing::install_with_profile(
                    route.cands.clone(),
                    route.through_default,
                    route.platform,
                )
            });
            Some(
                n.shutdown
                    || (inactive_inputs.get(end)? == base.inactive_inputs.get(end)?
                        && same_outside_as(old, before, p, n)
                        && old.router_id == p.router_id
                        && n.local_address == before.local_address
                        && n.ebgp_multihop == before.ebgp_multihop
                        && n.connected_check_unknown == before.connected_check_unknown
                        && n.subnet == before.subnet
                        && same_peer_route(held, current, end.neighbor)),
            )
        };
        if unchanged() != Some(true) {
            changed_ends.insert(end.clone());
        }
    }
    for s in &sessions {
        if changed_ends.contains(&s.a) || changed_ends.contains(&s.b) {
            changed_ends.extend([s.a.clone(), s.b.clone()]);
        }
    }
    for (end, down) in family_down {
        if let Some(&i) = index.get(&(end.device.clone(), end.vrf.clone()))
            && let Some(n) = processes[i].neighbors.get_mut(&end.neighbor)
        {
            if changed_ends.contains(&end) {
                for (family, spans) in down {
                    gaps.push((
                        end.device.clone(),
                        Gap {
                            vrf: end.vrf.clone(),
                            families: BTreeSet::from([family]),
                            text: format!(
                                "neighbor {}: collected family inactive before a source edit",
                                end.neighbor
                            ),
                            spans,
                        },
                    ));
                }
            } else {
                n.inactive_families = down;
            }
        }
    }
    collected_down.retain(|(end, state)| {
        if !changed_ends.contains(end) {
            return true;
        }
        let why = format!("observed {state}, session dependencies changed");
        mark(
            &mut changed,
            &[end],
            crate::control::SessionState::Unknown,
            &why,
        );
        // Outside imports are bounded separately after the transport and
        // import policy checks. A component-wide gap would hide the bounds.
        if !outside.contains(&(end.device.clone(), end.vrf.clone(), end.neighbor)) {
            gaps.push((
                end.device.clone(),
                Gap {
                    vrf: end.vrf.clone(),
                    families: UNICAST.into_iter().collect(),
                    text: format!("neighbor {}: {why}", end.neighbor),
                    spans: scenario.map_or_else(Vec::new, |sc| sc.spans.to_vec()),
                },
            ));
        }
        false
    });
    for (end, _) in &collected_down {
        if let Some(&i) = index.get(&(end.device.clone(), end.vrf.clone()))
            && let Some(n) = processes[i].neighbors.get_mut(&end.neighbor)
        {
            n.shutdown = true;
        }
    }
    // The neighbours outside the twin whose import policy differs from the
    // base.
    let mut broad_imports = Vec::new();
    let mut outside_gaps = Vec::new();
    let mut policy_changed: BTreeSet<(String, String, IpAddr)> = BTreeSet::new();
    if let Some(sc) = scenario {
        let at = |x: &SessionEnd| index.get(&(x.device.clone(), x.vrf.clone())).copied();
        for e in sc.sessions {
            let near = SessionEnd {
                device: e.device.clone(),
                vrf: e.vrf.clone(),
                neighbor: e.neighbor,
            };
            let Some(i) = at(&near) else {
                refused.push((
                    e.index,
                    format!(
                        "{}: no bgp process of the vrf {} on {}",
                        e.layer, e.vrf, e.device
                    ),
                ));
                continue;
            };
            if !processes[i].neighbors.contains_key(&e.neighbor) {
                refused.push((
                    e.index,
                    format!(
                        "{}: no neighbor {} in the vrf {} of {}",
                        e.layer, e.neighbor, e.vrf, e.device
                    ),
                ));
                continue;
            }
            let far = sessions.iter().find_map(|s| {
                if s.a == near {
                    Some(s.b.clone())
                } else if s.b == near {
                    Some(s.a.clone())
                } else {
                    None
                }
            });
            let ends: Vec<(usize, IpAddr)> = std::iter::once(near)
                .chain(far)
                .filter_map(|x| Some((at(&x)?, x.neighbor)))
                .collect();
            let shut = |p: &[BgpProcess], (i, a): &(usize, IpAddr)| {
                p[*i].neighbors.get(a).is_some_and(|n| n.shutdown)
            };
            if e.up && !ends.iter().any(|x| shut(&processes, x)) {
                refused.push((
                    e.index,
                    format!("{}: the session is not shut down", e.layer),
                ));
                continue;
            }
            for (i, a) in ends {
                if let Some(n) = processes[i].neighbors.get_mut(&a) {
                    // An administrative restart does not establish a family
                    // that failed negotiation on an otherwise live session.
                    n.shutdown = !e.up;
                }
                changed.push(SessionChange {
                    end: SessionEnd {
                        device: processes[i].device.clone(),
                        vrf: processes[i].vrf.clone(),
                        neighbor: a,
                    },
                    state: if e.up {
                        crate::control::SessionState::Up
                    } else {
                        crate::control::SessionState::Down
                    },
                    cause: e.layer.clone(),
                });
            }
        }
        for e in sc.graceful {
            let near = SessionEnd {
                device: e.device.clone(),
                vrf: e.vrf.clone(),
                neighbor: e.neighbor,
            };
            let Some(i) = at(&near) else {
                refused.push((
                    e.index,
                    format!(
                        "{}: no bgp process of the vrf {} on {}",
                        e.layer, e.vrf, e.device
                    ),
                ));
                continue;
            };
            let Some(n) = processes[i].neighbors.get_mut(&e.neighbor) else {
                refused.push((
                    e.index,
                    format!(
                        "{}: no neighbor {} in the vrf {} of {}",
                        e.layer, e.neighbor, e.vrf, e.device
                    ),
                ));
                continue;
            };
            n.graceful_shutdown = true;
            n.spans.push(e.span.clone());
        }
        let mut unchanged = BTreeMap::new();
        for (d, v, a) in &outside {
            let Some(&i) = index.get(&(d.clone(), v.clone())) else {
                continue;
            };
            let p = &processes[i];
            let Some(n) = p.neighbors.get(a).filter(|n| !n.shutdown) else {
                continue;
            };
            let old = was
                .get(&(d.as_str(), v.as_str()))
                .and_then(|b| Some((*b, b.neighbors.get(a)?)));
            let why = match old {
                Some((_, o)) if o.shutdown => {
                    Some("the peer was inactive, future advertisements are unknown")
                }
                None => Some("the routes of the peer are not collected"),
                Some((b, o)) if !same_outside_as(b, o, p, n) => {
                    Some("the AS of the session differs from the base")
                }
                Some((b, o)) => {
                    if o.import_policy != n.import_policy
                        || n.import_policy.as_deref().is_some_and(|name| {
                            !*unchanged
                                .entry((i, name))
                                .or_insert_with(|| b.same_policy(p, name))
                        })
                    {
                        policy_changed.insert((d.clone(), v.clone(), *a));
                    }
                    None
                }
            };
            if let Some(why) = why {
                outside_gaps.push((
                    i,
                    *a,
                    Gap {
                        vrf: v.clone(),
                        families: UNICAST.into_iter().collect(),
                        text: format!("neighbor {a}: {why}"),
                        spans: sc.spans.to_vec(),
                    },
                ));
            }
        }
    }
    // The leaks between the VRFs of a device join their components.
    // Track non-EVPN edges so an EVPN-only gap covers tenant VRFs (and peers
    // receiving routes from them) without poisoning an unrelated underlay VRF.
    let mut non_evpn_adj: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
    for (a, b) in &edges {
        non_evpn_adj.entry(a.clone()).or_default().push(b.clone());
        non_evpn_adj.entry(b.clone()).or_default().push(a.clone());
    }
    for (i, a) in processes.iter().enumerate() {
        for b in processes
            .iter()
            .skip(i + 1)
            .filter(|b| b.device == a.device)
        {
            let evpn = |vrf: &BgpProcess, default: &BgpProcess| {
                default.vrf == ROUTING_DEFAULT
                    && (vrf.targets.advertise_evpn || vrf.targets.imports_evpn())
            };
            let leaks = a.targets.leaks_to(&b.targets) || b.targets.leaks_to(&a.targets);
            if evpn(a, b) || evpn(b, a) || leaks {
                let left = (a.device.clone(), a.vrf.clone());
                let right = (b.device.clone(), b.vrf.clone());
                edges.push((left.clone(), right.clone()));
                if leaks {
                    non_evpn_adj
                        .entry(left.clone())
                        .or_default()
                        .push(right.clone());
                    non_evpn_adj.entry(right).or_default().push(left);
                }
            }
        }
    }
    let mut evpn_affected = BTreeSet::new();
    let mut queue: Vec<(String, String)> = processes
        .iter()
        .filter(|p| p.targets.imports_evpn())
        .map(|p| (p.device.clone(), p.vrf.clone()))
        .collect();
    while let Some(node) = queue.pop() {
        if !evpn_affected.insert(node.clone()) {
            continue;
        }
        if let Some(nexts) = non_evpn_adj.get(&node) {
            for next in nexts {
                if !evpn_affected.contains(next) {
                    queue.push(next.clone());
                }
            }
        }
    }
    // A redistribution of an OSPF version that is not computed in full is a
    // gap of its family.
    for p in &processes {
        let Some(t) = igp.get(&(p.device.clone(), p.vrf.clone())) else {
            continue;
        };
        for r in &p.redistributions {
            if matches!(r.source, rsim_routing::bgp::RedistSource::Ospf(_))
                && let Some(why) = t.incomplete.get(&(r.family == Family::Ipv4Unicast))
            {
                gaps.push((
                    p.device.clone(),
                    Gap {
                        vrf: p.vrf.clone(),
                        families: BTreeSet::from([r.family]),
                        text: format!("redistribute ospf: {why}"),
                        spans: r.spans.clone(),
                    },
                ));
            }
        }
    }
    let mut seeds = Vec::new();
    let mut as_path_sources = PathSources::new();
    let mut vrfs: BTreeMap<String, BTreeMap<String, VrfBgp>> = BTreeMap::new();
    // The neighbours outside the twin whose seeds come from a table.
    let mut from_tables = BTreeMap::new();
    // A command may be complete while individual paths are historical or
    // unusable. Keep those rows as evidence, never as current offers.
    let mut restricted = BTreeMap::<_, Vec<_>>::new();
    let mut missing_hops = BTreeSet::new();
    let mut received_tables = BTreeMap::new();
    let evidence: BTreeMap<_, _> = devices
        .iter()
        .map(|(d, x)| {
            (
                d.as_str(),
                Evidence {
                    device: d,
                    time: x.observation,
                    ..Evidence::new(&x.tables)
                },
            )
        })
        .collect();
    let mut incident: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for session in &sessions {
        for (mine, far) in [(&session.a, &session.b), (&session.b, &session.a)] {
            incident
                .entry((mine.device.as_str(), mine.vrf.as_str()))
                .or_default()
                .push((mine, far));
        }
    }
    let peers = PeerTables {
        processes: &processes,
        index: &index,
        evidence: &evidence,
        incident,
    };
    let mut by_device: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for (d, v, a) in &outside {
        by_device.entry(d).or_default().push((v, *a));
    }
    for (d, neighbors) in by_device {
        let x = &devices[d];
        let mut through: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for c in &x.collected {
            for &nh in &c.next_hops {
                through
                    .entry((c.vrf.as_str(), nh))
                    .or_default()
                    .push(c.prefix);
            }
        }
        for (vrf, nh) in neighbors {
            let Some(&i) = index.get(&(d.clone(), vrf.clone())) else {
                continue;
            };
            let p = &processes[i];
            let Some(n) = p.neighbors.get(&nh) else {
                continue;
            };
            if n.shutdown {
                continue;
            }
            // The collected BGP routes through the neighbour, which a table
            // of the neighbour must hold to be a source.
            let prefixes = through
                .get(&(vrf.as_str(), nh))
                .map_or(&[][..], Vec::as_slice);
            let table = |dir| evidence[d.as_str()].source(vrf, nh, dir, prefixes);
            let (t, received) = match (
                table(crate::bgp_routes::Direction::Received),
                table(crate::bgp_routes::Direction::Accepted),
            ) {
                (Some(t), _) => (t, true),
                (None, Some(t)) => (t, false),
                (None, None) => {
                    for accepted in evidence[d.as_str()].peer(vrf, nh).iter().filter(|a| {
                        a.table.direction == Direction::Accepted
                            && a.table.outcome == crate::bgp::Outcome::Partial
                    }) {
                        for &row in &accepted.rows {
                            if !row.status.uncertain() {
                                restricted
                                    .entry((i, row.prefix, nh))
                                    .or_default()
                                    .push(("partial accepted table", &row.span));
                            }
                        }
                    }
                    continue;
                }
            };
            if n.inactive_families.contains_key(&t.command_family()) {
                continue;
            }
            from_tables.insert((d.clone(), vrf.clone(), nh), t.command_family());
            if received {
                received_tables.insert((d.clone(), vrf.clone(), nh), t.command_family());
            }
            // The received path predates the receiver's eligibility checks.
            // Retain a later restriction when no current accepted sibling
            // exists for that prefix. An absent row says nothing here.
            let mut blocked_by_accepted = BTreeSet::new();
            if received {
                for accepted in evidence[d.as_str()].peer(vrf, nh).iter().filter(|a| {
                    a.table.direction == Direction::Accepted
                        && a.table.command_family() == t.command_family()
                        && (a.table.complete() || a.table.outcome == crate::bgp::Outcome::Partial)
                }) {
                    for rows in accepted.rows.chunk_by(|x, y| x.prefix == y.prefix) {
                        if rows.iter().all(|r| r.status.uncertain()) {
                            blocked_by_accepted.insert(rows[0].prefix);
                            let key = (i, rows[0].prefix, nh);
                            restricted.entry(key).or_default().extend(
                                rows.iter()
                                    .filter_map(|r| r.status.detail().map(|why| (why, &r.span))),
                            );
                        }
                    }
                }
            }
            let kind = p.session_kind(n);
            let ids = x.router_ids.get(&(vrf.clone(), nh));
            let tables = if received
                && kind == SessionKind::Ibgp
                && p.platform == Some(Platform::Nxos)
                && n.local_as.is_none()
                && n.remote_as == p.asn
                && (scenario.is_none()
                    || was.get(&(d.as_str(), vrf.as_str())).is_some_and(|b| {
                        b.platform == p.platform
                            && b.router_id == p.router_id
                            && b.cluster_id() == p.cluster_id()
                            && b.asn == p.asn
                            && b.neighbors.get(&nh).is_some_and(|old| {
                                !old.shutdown
                                    && old.local_as.is_none()
                                    && old.remote_as == n.remote_as
                            })
                    })) {
                evidence[d.as_str()].receipt_tables(vrf, nh)
            } else {
                None
            };
            for r in &t.rows {
                if let Some(why) = r.status.detail() {
                    restricted
                        .entry((i, r.prefix, nh))
                        .or_default()
                        .push((why, &r.span));
                    continue;
                }
                if blocked_by_accepted.contains(&r.prefix) {
                    continue;
                }
                let peer = Peer {
                    address: Some(nh),
                    router_id: None,
                    asn: n.remote_as,
                    kind,
                };
                let Some(next_hop) = r.next_hop.filter(|h| !h.is_unspecified()) else {
                    // A route reflector or third-party next hop can differ
                    // from the session address. Preserve that missing fact.
                    missing_hops.insert((i, r.prefix, nh));
                    restricted
                        .entry((i, r.prefix, nh))
                        .or_default()
                        .push(("next hop not collected", &r.span));
                    continue;
                };
                let next_hop = Some(next_hop);
                let as_path = r.as_path.clone().unwrap_or_default();
                let mut path = BgpPath::new(peer, next_hop, as_path);
                if let Some(o) = r.origin {
                    path.origin = o;
                }
                path.med = r.med;
                path.local_pref = r.local_pref;
                if !received {
                    path.weight = r.weight.unwrap_or(0);
                }
                path.communities_known = r.communities.is_some();
                if let Some(c) = &r.communities {
                    path.communities.clone_from(c);
                }
                path.attributes_collected =
                    r.as_path.is_some() && r.origin.is_some() && r.communities.is_some();
                path.set_community_evidence(rsim_routing::bgp::CommunityEvidence {
                    extended: r.status.extended,
                    large: AttributeEvidence::Unread,
                });
                path.as_path_known = r.as_path.is_some();
                // The peer summary tables omit both RFC 4456 fields.
                // An accepted path passed the receiver's loop checks
                // but can still need them for a tie or reflection.
                if kind == SessionKind::Ibgp {
                    path.set_reflection(rsim_routing::bgp::ReflectionEvidence::UNREAD);
                }
                // Optional table columns can be absent or unread. Only a
                // session rule or a policy replacement can settle those fields.
                let field = |present| {
                    if present {
                        AttributeEvidence::Known
                    } else {
                        AttributeEvidence::Unread
                    }
                };
                path.set_scalars(ScalarEvidence {
                    origin: field(r.origin.is_some()),
                    med: field(r.med.is_some() || r.med_absent),
                    local_pref: field(r.local_pref.is_some()),
                    weight: field(received || r.weight.is_some()),
                });
                path.spans = vec![r.span.clone()];
                if let Some((before, after)) = tables
                    && let Some(span) = receipt_span(before, after, r)
                {
                    path.record_ibgp_receipt(p, RouteKey::unicast(r.prefix));
                    path.spans.push(span.clone());
                }
                apply_peer_ids(&mut path, ids);
                seeds.push(Seed {
                    device: d.clone(),
                    vrf: vrf.clone(),
                    neighbor: nh,
                    key: RouteKey::unicast(r.prefix),
                    path,
                    received,
                });
            }
        }
    }
    // A peer table describes the advertisement under the base policies.
    // Reuse only the base derivation for the same installed observation.
    // An edited export may look invertible even when the original was not.
    let mut observed_paths = BTreeMap::new();
    if let Some(base) = scenario.and_then(|sc| sc.base) {
        for seed in &base.input.seeds {
            if !seed.received {
                let key = (
                    seed.device.as_str(),
                    seed.vrf.as_str(),
                    seed.neighbor,
                    seed.key,
                );
                observed_paths
                    .entry(key)
                    .and_modify(|previous| *previous = None)
                    .or_insert(Some(&seed.path));
            }
        }
    }
    for (d, x) in devices {
        for c in &x.collected {
            let Some(&i) = index.get(&(d.clone(), c.vrf.clone())) else {
                continue;
            };
            let p = &processes[i];
            for nh in &c.next_hops {
                if !outside.contains(&(d.clone(), c.vrf.clone(), *nh))
                    || from_tables.get(&(d.clone(), c.vrf.clone(), *nh)) == Some(&family(c.prefix))
                {
                    continue;
                }
                let Some(n) = p.neighbors.get(nh) else {
                    continue;
                };
                if n.shutdown || n.inactive_families.contains_key(&family(c.prefix)) {
                    continue;
                }
                let kind = p.session_kind(n);
                let ids = x.router_ids.get(&(c.vrf.clone(), *nh));
                let mut spans = c.spans.clone();
                let mut export_witness = None;
                let mut dependencies = None;
                let as_path = if scenario.is_some() {
                    observed_paths
                        .get(&(d.as_str(), c.vrf.as_str(), *nh, RouteKey::unicast(c.prefix)))
                        .copied()
                        .flatten()
                        .filter(|path| {
                            path.as_path_known
                                && !c.spans.is_empty()
                                && path.spans.starts_with(&c.spans)
                                && path.peer.asn == n.remote_as
                                && path.peer.kind == kind
                                && path.next_hop == Some(*nh)
                        })
                        .and_then(|path| {
                            let base = scenario?.base?;
                            let rows = base.as_path_sources.get(&(
                                d.clone(),
                                c.vrf.clone(),
                                c.prefix,
                                *nh,
                            ))?;
                            if !rows.iter().all(|source| {
                                let end = &source.receiver;
                                let Some(origin) = evidence.get(end.device.as_str()) else {
                                    return false;
                                };
                                source.time == origin.time
                                    && source.local_time == x.observation
                                    && source.time.snapshot == x.observation.snapshot
                                    && origin.retains(source, c.prefix)
                            }) {
                                return None;
                            }
                            dependencies = Some(Arc::clone(rows));
                            // Only the base observation can establish the
                            // incoming path. Carry its original witnesses.
                            spans.clone_from(&path.spans);
                            if c.next_hops_complete
                                && c.next_hops.len() == 1
                                && !policy_changed.contains(&(d.clone(), c.vrf.clone(), *nh))
                            {
                                export_witness.clone_from(&path.export_witness);
                            }
                            Some(path.as_path.clone())
                        })
                } else {
                    match evidence[d.as_str()].row_proof(
                        &c.vrf,
                        *nh,
                        c.prefix,
                        false,
                        n.import_policy.is_some(),
                    ) {
                        Ok(None) if c.next_hops_complete && c.next_hops.len() == 1 => {
                            peers.peer_as_path(d, &c.vrf, c.prefix, *nh)
                        }
                        Ok(proof) => proof,
                        Err(()) => None,
                    }
                    .map(|proof| {
                        spans.extend(proof.sources);
                        dependencies = Some(proof.rows.into());
                        export_witness = proof.export_witness;
                        proof.path
                    })
                };
                let peer = Peer {
                    address: Some(*nh),
                    router_id: None,
                    asn: n.remote_as,
                    kind,
                };
                let known = as_path.is_some();
                let mut path = BgpPath::new(peer, Some(*nh), as_path.unwrap_or_default());
                path.attributes_collected = false;
                path.as_path_known = known;
                path.communities_known = false;
                if let Some(rows) = dependencies {
                    as_path_sources.insert((d.clone(), c.vrf.clone(), c.prefix, *nh), rows);
                }
                path.export_witness = export_witness;
                path.spans = spans;
                apply_peer_ids(&mut path, ids);
                seeds.push(Seed {
                    device: d.clone(),
                    vrf: c.vrf.clone(),
                    neighbor: *nh,
                    key: RouteKey::unicast(c.prefix),
                    path,
                    received: false,
                });
            }
        }
    }
    drop(peers);
    // A missing received table is relevant even if the old policy
    // admitted no routes. Limit new keys across all peers in this build.
    let mut remaining = 4096usize;
    let mut ranges_left = 4096usize;
    let stated: BTreeSet<_> = scenario
        .into_iter()
        .flat_map(|sc| sc.routes)
        .filter_map(|edit| {
            let r = &edit.route;
            matches!(r.change, RouteChange::Inject(_) | RouteChange::Withdraw).then_some((
                r.device.as_str(),
                r.vrf.as_str(),
                r.neighbor,
                r.prefix,
            ))
        })
        .collect();
    // A readable NLRI with no next hop cannot become an UPDATE or a
    // withdrawal. Carry its peer and prefix through the same uncertainty
    // path as other incomplete observations, including in the snapshot.
    for (i, prefix, peer) in missing_hops {
        let p = &mut processes[i];
        if !stated.contains(&(p.device.as_str(), p.vrf.as_str(), peer, prefix)) {
            p.uncovered.entry(prefix).or_default().insert(peer);
        }
    }
    let mut cover_imports = |i: usize,
                             p: &mut BgpProcess,
                             a: IpAddr,
                             families: &BTreeSet<Family>,
                             cause: Option<String>| {
        let name = p.neighbors[&a].import_policy.as_deref();
        if let Some(prefixes) = name.and_then(|name| import_prefixes(p, name, &mut remaining)) {
            for prefix in prefixes {
                if families.contains(&family(prefix))
                    && !stated.contains(&(p.device.as_str(), p.vrf.as_str(), a, prefix))
                {
                    p.uncovered.entry(prefix).or_default().insert(a);
                }
            }
        } else {
            let mut sources = Vec::new();
            let ranges = import_ranges(p, name, families, &mut ranges_left, &mut sources);
            broad_imports.push((i, a, ranges, cause, sources));
        }
    };
    if let Some(sc) = scenario {
        let mut not_received = policy_changed.clone();
        let mut positions = edit_index::Positions::new(
            &seeds,
            sc.routes.iter().map(|e| {
                let r = &e.route;
                (
                    RouteKey::unicast(r.prefix),
                    r.neighbor,
                    r.device.as_str(),
                    r.vrf.as_str(),
                )
            }),
        );
        let mut removed = Vec::new();
        for e in sc.routes {
            let r = &e.route;
            let at = (r.device.clone(), r.vrf.clone(), r.neighbor);
            let key = RouteKey::unicast(r.prefix);
            let found = index
                .get(&(r.device.clone(), r.vrf.clone()))
                .map(|&i| &processes[i])
                .and_then(|p| Some((p, p.neighbors.get(&r.neighbor)?)))
                .filter(|_| outside.contains(&at));
            let Some((p, n)) = found else {
                refused.push((
                    e.index,
                    format!(
                        "{}: {} is not a neighbor outside the twin in the vrf {} of {}",
                        e.layer, r.neighbor, r.vrf, r.device
                    ),
                ));
                continue;
            };
            if n.shutdown {
                refused.push((e.index, format!("{}: the session is shut down", e.layer)));
                continue;
            }
            if n.inactive_families.contains_key(&key.family) {
                refused.push((
                    e.index,
                    format!("{}: the address family is not established", e.layer),
                ));
                continue;
            }
            let target = (key, r.neighbor, r.device.as_str(), r.vrf.as_str());
            let paths = positions.paths(&seeds, target);
            let held = !paths.is_empty();
            match &r.change {
                RouteChange::Inject(_) if held => refused.push((
                    e.index,
                    format!("{}: the neighbor sends the route in the base", e.layer),
                )),
                RouteChange::Modify(_) | RouteChange::Withdraw if !held => refused.push((
                    e.index,
                    format!("{}: the neighbor sends no such route in the base", e.layer),
                )),
                RouteChange::Inject(a) => {
                    let kind = p.session_kind(n);
                    let ids = devices
                        .get(&r.device)
                        .and_then(|x| x.router_ids.get(&(r.vrf.clone(), r.neighbor)));
                    let proof = if a.as_path.is_some() {
                        None
                    } else {
                        evidence.get(r.device.as_str()).and_then(|x| {
                            x.row_proof(
                                &r.vrf,
                                r.neighbor,
                                r.prefix,
                                true,
                                n.import_policy.is_some(),
                            )
                            .ok()
                            .flatten()
                        })
                    };
                    let peer = Peer {
                        address: Some(r.neighbor),
                        router_id: None,
                        asn: n.remote_as,
                        kind,
                    };
                    let mut spans = vec![e.span.clone()];
                    let as_path = proof.map(|p| {
                        as_path_sources.insert(
                            (r.device.clone(), r.vrf.clone(), r.prefix, r.neighbor),
                            p.rows.into(),
                        );
                        spans.extend(p.sources);
                        p.path
                    });
                    let known = as_path.is_some();
                    let mut path =
                        BgpPath::new(peer, Some(r.neighbor), as_path.unwrap_or_default());
                    path.as_path_known = known;
                    set_attributes(&mut path, a);
                    path.spans = spans;
                    apply_peer_ids(&mut path, ids);
                    paths.push(seeds.len());
                    seeds.push(Seed {
                        device: r.device.clone(),
                        vrf: r.vrf.clone(),
                        neighbor: r.neighbor,
                        key,
                        path,
                        received: true,
                    });
                }
                RouteChange::Modify(a) => {
                    if a.as_path.is_some() {
                        as_path_sources.remove(&(
                            r.device.clone(),
                            r.vrf.clone(),
                            r.prefix,
                            r.neighbor,
                        ));
                    }
                    for &i in paths.iter() {
                        let s = &mut seeds[i];
                        s.path.export_witness = None;
                        if !s.received {
                            if n.import_policy.is_some() {
                                not_received.insert(at.clone());
                            } else {
                                s.received = true;
                            }
                        }
                        set_attributes(&mut s.path, a);
                        if a.as_path.is_some() && a.origin.is_some() && a.communities.is_some() {
                            // A complete edit of the basic columns says nothing
                            // about reflector fields or other community families.
                            let fields = s.path.scalars();
                            let reflection = s.path.reflection();
                            let communities = s.path.community_evidence();
                            s.path.attributes_collected = true;
                            s.path.set_scalars(fields);
                            s.path.set_reflection(reflection);
                            s.path.set_community_evidence(communities);
                        }
                        s.path.spans.push(e.span.clone());
                    }
                }
                RouteChange::Withdraw => {
                    as_path_sources.remove(&(
                        r.device.clone(),
                        r.vrf.clone(),
                        r.prefix,
                        r.neighbor,
                    ));
                    positions.withdraw(&mut seeds, target, &mut removed);
                }
            }
        }
        edit_index::compact(&mut seeds, removed);
        let mut invalidated = BTreeSet::new();
        for (d, v, a) in not_received {
            let Some(&i) = index.get(&(d.clone(), v.clone())) else {
                continue;
            };
            let p = &mut processes[i];
            let Some(n) = p.neighbors.get(&a).filter(|n| !n.shutdown) else {
                continue;
            };
            let active = p.families(n);
            let received = received_tables.get(&(d.clone(), v.clone(), a));
            let families: BTreeSet<_> = UNICAST
                .into_iter()
                .filter(|f| Some(f) != received && active.as_ref().is_none_or(|fs| fs.contains(f)))
                .collect();
            if families.is_empty() {
                continue;
            }
            if policy_changed.contains(&(d.clone(), v.clone(), a)) {
                for &f in &families {
                    invalidated.insert((d.clone(), v.clone(), a, f));
                }
                cover_imports(i, p, a, &families, None);
                continue;
            }
            gaps.push((
                d,
                Gap {
                    vrf: v,
                    families,
                    text: format!("neighbor {a}: received table not collected"),
                    spans: sc.spans.to_vec(),
                },
            ));
        }
        if !invalidated.is_empty() {
            seeds.retain(|s| {
                s.received
                    || !invalidated.contains(&(
                        s.device.clone(),
                        s.vrf.clone(),
                        s.neighbor,
                        s.key.family,
                    ))
            });
        }
    }
    let mut comps = Components::new(index.keys().cloned(), &edges, &gaps, evpn_affected.clone());
    // The keys of the BGP calculation of each component, and the BGP
    // prefixes of each process for the IGP view.
    #[cfg(feature = "routing-metrics")]
    let masking = crate::routing_metrics::phase("component_masks");
    let mut comp_keys: BTreeMap<usize, BTreeSet<Prefix>> = BTreeMap::new();
    if stage != Stage::Later {
        for p in &processes {
            if let Some(r) = comps.of(&p.device, &p.vrf) {
                let keys = comp_keys.entry(r).or_default();
                keys.extend(p.uncovered.keys().copied());
                keys.extend(p.networks.iter().map(|n| n.key.prefix));
                keys.extend(p.aggregates.iter().map(|a| a.key.prefix));
            }
        }
        for s in &seeds {
            if let Some(r) = comps.of(&s.device, &s.vrf) {
                comp_keys.entry(r).or_default().insert(s.key.prefix);
            }
        }
    }
    let empty = BTreeSet::new();
    // Only the first calculation lacks a previous installation. Later
    // rounds must not let a losing iBGP path mask an OSPF winner at the
    // minimum (external) BGP distance.
    for ((d, v), t) in igp.iter_mut() {
        let component = comps
            .of(d, v)
            .and_then(|r| comp_keys.get(&r))
            .unwrap_or(&empty);
        let mut set = BTreeSet::new();
        if let Some(x) = devices.get(d) {
            set.extend(x.collected.iter().filter(|c| &c.vrf == v).map(|c| c.prefix));
        }
        if let Some(held) = before.get(&(d.clone(), v.clone())) {
            set.extend(held.routes.keys().chain(&held.unknown).copied());
            // First-round retries carry recursive next hops without
            // changing the routes available for redistribution.
            set.extend(held.metrics.keys().copied());
        }
        set.insert(Prefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        set.insert(Prefix::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0));
        t.install_component(component, &set, before.get(&(d.clone(), v.clone())));
    }
    #[cfg(feature = "routing-metrics")]
    drop(masking);
    // The ends whose session the filters of the scenario take down.
    let mut filtered: Vec<SessionEnd> = Vec::new();
    // The installed routes of the processes with a `redistribute`
    // statement, other than the prefixes of the BGP routes that the round
    // before installs.
    let mut igp_routes = Vec::new();
    for p in processes.iter().filter(|p| !p.redistributions.is_empty()) {
        let key = (p.device.clone(), p.vrf.clone());
        let Some(t) = igp.get(&key) else {
            continue;
        };
        let held = before.get(&key);
        for (prefix, r) in &t.plain {
            if held.is_some_and(|h| h.routes.contains_key(prefix)) {
                continue;
            }
            if let Some(mut route) = igp_route(&p.device, &p.vrf, t, *prefix, r) {
                if held.is_some_and(|h| h.unknown.contains(prefix)) {
                    route.unknown.get_or_insert_with(|| {
                        "the bgp route of the round before is unknown".to_string()
                    });
                }
                // An OSPF route that the view does not hold can replace a
                // static route of the prefix.
                if r.kind == RouteKind::Static
                    && let Some(why) = t.gap_prefixes.get(prefix)
                {
                    route.unknown.get_or_insert_with(|| why.clone());
                }
                igp_routes.push(route);
            }
        }
        // A missing OSPF route could also displace a floating static.
        // Keep both sources so an OSPF-only policy sees the uncertainty.
        for (prefix, why) in &t.gap_prefixes {
            if t.plain
                .get(prefix)
                .is_some_and(|r| r.kind != RouteKind::Static)
                || held.is_some_and(|h| h.routes.contains_key(prefix))
            {
                continue;
            }
            igp_routes.push(IgpRoute {
                device: p.device.clone(),
                vrf: p.vrf.clone(),
                prefix: *prefix,
                source: IgpSource::OspfNotKnown,
                distance: None,
                metric: 0,
                tag: None,
                next_hop: None,
                unknown: Some(why.clone()),
                spans: Vec::new(),
            });
        }
    }
    if scenario.is_none()
        && let Some(paths) = paths
    {
        sessions.retain(|session| {
            if established.contains(session) {
                return true;
            }
            let ends = [&session.a, &session.b];
            if ends.iter().any(|end| {
                index
                    .get(&(end.device.clone(), end.vrf.clone()))
                    .and_then(|&i| processes[i].neighbors.get(&end.neighbor))
                    .is_none_or(|n| n.shutdown)
            }) {
                return true;
            }
            if mismatched.contains(session) {
                mark(
                    &mut changed,
                    &ends,
                    crate::control::SessionState::Down,
                    "AS mismatch",
                );
                return false;
            }
            // No established session was observed. A fresh capture after a
            // cut must reject the same unreachable peer as a link edit.
            // A missing table or a gap covering the peer cannot prove loss.
            if ends.iter().any(|end| {
                igp.get(&(end.device.clone(), end.vrf.clone()))
                    .is_some_and(|table| table.no_route(end.neighbor))
            }) {
                mark(
                    &mut changed,
                    &ends,
                    crate::control::SessionState::Down,
                    "no forwarding path to the peer",
                );
                return false;
            }
            if ends.iter().all(|end| {
                let key = (end.device.clone(), end.vrf.clone());
                let p = &processes[index[&key]];
                p.platform == Some(Platform::Nxos)
                    && active_open(p, &p.neighbors[&end.neighbor], igp.get(&key))
                        == ActiveOpen::Blocked(OpenGate::Connected)
            }) {
                mark(
                    &mut changed,
                    &ends,
                    crate::control::SessionState::Down,
                    "single-hop eBGP requires connected reachability",
                );
                return false;
            }
            match path_transport(Some(paths), paths.bridges, session, &igp, |end| {
                let i = index[&(end.device.clone(), end.vrf.clone())];
                outbound_ttl(&processes[i], end.neighbor)
            }) {
                (Transport::Up, _) => true,
                (Transport::Down, cause) => {
                    mark(
                        &mut changed,
                        &ends,
                        crate::control::SessionState::Down,
                        cause,
                    );
                    false
                }
                (Transport::Unknown(why), _) => {
                    let cause = format!("session transport not known: {why}");
                    mark(
                        &mut changed,
                        &ends,
                        crate::control::SessionState::Unknown,
                        &cause,
                    );
                    for end in ends {
                        let p = &processes[index[&(end.device.clone(), end.vrf.clone())]];
                        let n = &p.neighbors[&end.neighbor];
                        gaps.push((
                            end.device.clone(),
                            Gap {
                                vrf: end.vrf.clone(),
                                families: session_gap_families(p, n).iter().copied().collect(),
                                text: format!("neighbor {}: {cause}", end.neighbor),
                                spans: n.spans.clone(),
                            },
                        ));
                    }
                    false
                }
            }
        });
        if !changed.is_empty() {
            comps = Components::new(index.keys().cloned(), &edges, &gaps, evpn_affected.clone());
        }
    }
    if let Some(sc) = scenario {
        let dead = |d: &str, vrf: &str, a: IpAddr| {
            sc.down_addresses
                .get(d)
                .is_some_and(|s| s.contains(&(vrf.to_string(), a)))
        };
        let doubt = |d: &str, vrf: &str, a: IpAddr| {
            sc.uncertain_addresses
                .get(d)
                .is_some_and(|s| s.contains(&(vrf.to_string(), a)))
        };
        let base_igp = sc.base.map(|b| &b.igp);
        let state = |d: &str, v: &str, peer: IpAddr, outside: bool, was_up: bool| {
            let key = (d.to_string(), v.to_string());
            transport(
                base_igp.and_then(|t| t.get(&key)),
                igp.get(&key),
                peer,
                outside,
                was_up,
            )
        };
        let was_sessions: BTreeSet<&Session> =
            sc.base.iter().flat_map(|b| &b.input.sessions).collect();
        // The process and the neighbour of an end, in the base and in the
        // scenario.
        let old = |x: &SessionEnd| {
            let p = was.get(&(x.device.as_str(), x.vrf.as_str()))?;
            Some((*p, p.neighbors.get(&x.neighbor)?))
        };
        let new = |p: &[BgpProcess], x: &SessionEnd| {
            let i = *index.get(&(x.device.clone(), x.vrf.clone()))?;
            let n = p[i].neighbors.get(&x.neighbor)?;
            Some(EndAs {
                asn: p[i].asn,
                plain: p[i].confederation_id.is_none() && n.local_as.is_none(),
                remote: n.remote_as,
                local: n.local_as,
            })
        };
        let as_gap = |x: &SessionEnd| {
            (
                x.device.clone(),
                Gap {
                    vrf: x.vrf.clone(),
                    families: UNICAST.into_iter().collect(),
                    text: format!(
                        "neighbor {}: the AS of the session differs from the base",
                        x.neighbor
                    ),
                    spans: sc.spans.to_vec(),
                },
            )
        };
        let shut = |p: &[BgpProcess], x: &SessionEnd| {
            index
                .get(&(x.device.clone(), x.vrf.clone()))
                .and_then(|&i| p[i].neighbors.get(&x.neighbor))
                .is_none_or(|n| n.shutdown)
        };
        let session_families = |x: &SessionEnd| {
            index
                .get(&(x.device.clone(), x.vrf.clone()))
                .and_then(|&i| {
                    let p = &processes[i];
                    p.neighbors
                        .get(&x.neighbor)
                        .map(|n| session_gap_families(p, n))
                })
                .unwrap_or(&UNICAST)
                .iter()
                .copied()
                .collect()
        };
        let unknown = |x: &SessionEnd, why: &str| {
            let families = session_families(x);
            (
                x.device.clone(),
                Gap {
                    vrf: x.vrf.clone(),
                    families,
                    text: format!(
                        "neighbor {}: session transport not known: {why}",
                        x.neighbor
                    ),
                    spans: sc.spans.to_vec(),
                },
            )
        };
        // The ends whose session is down.
        let mut down: Vec<SessionEnd> = Vec::new();
        let mut unproven = BTreeSet::new();
        for s in &sessions {
            if shut(&processes, &s.a) || shut(&processes, &s.b) {
                continue;
            }
            if dead(&s.a.device, &s.a.vrf, s.b.neighbor)
                || dead(&s.b.device, &s.b.vrf, s.a.neighbor)
            {
                mark(
                    &mut changed,
                    &[&s.a, &s.b],
                    crate::control::SessionState::Down,
                    "interface down",
                );
                down.extend([s.a.clone(), s.b.clone()]);
                continue;
            }
            if doubt(&s.a.device, &s.a.vrf, s.b.neighbor)
                || doubt(&s.b.device, &s.b.vrf, s.a.neighbor)
            {
                mark(
                    &mut changed,
                    &[&s.a, &s.b],
                    crate::control::SessionState::Unknown,
                    crate::scenario::CHANNEL_NOT_KNOWN,
                );
                for x in [&s.a, &s.b] {
                    gaps.push(unknown(x, crate::scenario::CHANNEL_NOT_KNOWN));
                }
            }
            let same = |f: &&crate::session_check::FilterCheck| {
                (f.session.a == s.a && f.session.b == s.b)
                    || (f.session.a == s.b && f.session.b == s.a)
            };
            let was_up = was_sessions.contains(s)
                && [&s.a, &s.b]
                    .iter()
                    .all(|x| old(x).is_some_and(|(_, o)| !o.shutdown));
            match sc.filters.iter().find(same) {
                Some(f) if f.down => {
                    mark(
                        &mut changed,
                        &[&s.a, &s.b],
                        crate::control::SessionState::Down,
                        "filters of the scenario",
                    );
                    filtered.extend([s.a.clone(), s.b.clone()]);
                    down.extend([s.a.clone(), s.b.clone()]);
                    continue;
                }
                Some(f) => {
                    // A candidate session with no established predecessor
                    // cannot export routes until its filters permit an open.
                    if !was_up {
                        unproven.insert(s.clone());
                    }
                    let why = format!("session filters not decided: {}", f.text);
                    mark(
                        &mut changed,
                        &[&s.a, &s.b],
                        crate::control::SessionState::Unknown,
                        &why,
                    );
                    for x in [&s.a, &s.b] {
                        gaps.push((
                            x.device.clone(),
                            Gap {
                                vrf: x.vrf.clone(),
                                families: session_families(x),
                                text: format!(
                                    "neighbor {}: session filters not decided: {}",
                                    x.neighbor, f.text
                                ),
                                spans: f.spans.clone(),
                            },
                        ));
                    }
                }
                None if sc.checked && !was_sessions.contains(s) && !sc.cleared.contains(s) => {
                    unproven.insert(s.clone());
                    let why = "session filters not decided: the base does not have the session";
                    mark(
                        &mut changed,
                        &[&s.a, &s.b],
                        crate::control::SessionState::Unknown,
                        why,
                    );
                    for x in [&s.a, &s.b] {
                        gaps.push((
                            x.device.clone(),
                            Gap {
                                vrf: x.vrf.clone(),
                                families: session_families(x),
                                text: format!(
                                    "neighbor {}: session filters not decided: the base does not have the session",
                                    x.neighbor
                                ),
                                spans: sc.spans.to_vec(),
                            },
                        ));
                    }
                }
                None => {}
            }
            let (Some(a), Some(b)) = (new(&processes, &s.a), new(&processes, &s.b)) else {
                continue;
            };
            // An end whose AS, local AS or remote AS differs from the base,
            // or that the base does not have.
            let differs = |x: &SessionEnd, n: &EndAs| {
                old(x).is_none_or(|(p, o)| {
                    p.asn != n.asn || o.remote_as != n.remote || o.local_as != n.local
                })
            };
            if differs(&s.a, &a) || differs(&s.b, &b) {
                if !a.plain || !b.plain {
                    let why = "the AS of the session differs from the base";
                    mark(
                        &mut changed,
                        &[&s.a, &s.b],
                        crate::control::SessionState::Unknown,
                        why,
                    );
                    gaps.push(as_gap(&s.a));
                } else if a.remote != b.asn || b.remote != a.asn {
                    mark(
                        &mut changed,
                        &[&s.a, &s.b],
                        crate::control::SessionState::Down,
                        "AS mismatch",
                    );
                    down.extend([s.a.clone(), s.b.clone()]);
                    continue;
                }
            }
            if mismatched.contains(s)
                && !established.contains(s)
                && !differs(&s.a, &a)
                && !differs(&s.b, &b)
            {
                mark(
                    &mut changed,
                    &[&s.a, &s.b],
                    crate::control::SessionState::Down,
                    "AS mismatch",
                );
                down.extend([s.a.clone(), s.b.clone()]);
                continue;
            }
            let ends =
                [&s.a, &s.b].map(|x| (x, state(&x.device, &x.vrf, x.neighbor, false, was_up)));
            if ends.iter().any(|(_, t)| *t == Transport::Down) {
                mark(
                    &mut changed,
                    &[&s.a, &s.b],
                    crate::control::SessionState::Down,
                    "no route to the peer",
                );
                down.extend([s.a.clone(), s.b.clone()]);
                continue;
            }
            let (path, reason) = if sc.spans.is_empty() && was_up && established.contains(s) {
                (Transport::Up, "")
            } else {
                path_transport(paths, sc.bridge_ends, s, &igp, |end| {
                    let i = index[&(end.device.clone(), end.vrf.clone())];
                    outbound_ttl(&processes[i], end.neighbor)
                })
            };
            match path {
                Transport::Down => {
                    mark(
                        &mut changed,
                        &[&s.a, &s.b],
                        crate::control::SessionState::Down,
                        reason,
                    );
                    down.extend([s.a.clone(), s.b.clone()]);
                    continue;
                }
                Transport::Unknown(why) => {
                    mark(
                        &mut changed,
                        &[&s.a, &s.b],
                        crate::control::SessionState::Unknown,
                        &format!("session transport not known: {why}"),
                    );
                    for x in [&s.a, &s.b] {
                        gaps.push(unknown(x, &why));
                    }
                    // Report the uncertainty without a synthetic shutdown
                    // or a definite export across the missing path.
                    unproven.insert(s.clone());
                    continue;
                }
                Transport::Up => {}
            }
            // FRR gates active opens on next-hop tracking. A connected
            // session already has transport evidence. A peer can also
            // initiate from the opposite end if only one side is gated.
            if !was_up && ends.iter().all(|(_, t)| *t == Transport::Up) {
                let opens = [&s.a, &s.b].map(|x| {
                    let key = (x.device.clone(), x.vrf.clone());
                    let process = &processes[index[&key]];
                    let neighbor = &process.neighbors[&x.neighbor];
                    active_open(process, neighbor, igp.get(&key))
                });
                if opens.iter().all(|v| matches!(v, ActiveOpen::Blocked(_))) {
                    let why = if opens.contains(&ActiveOpen::Blocked(OpenGate::Connected)) {
                        "neither peer can initiate a session and single-hop eBGP requires connected reachability"
                    } else {
                        "both peers suppress next-hop tracking through the default route"
                    };
                    mark(
                        &mut changed,
                        &[&s.a, &s.b],
                        crate::control::SessionState::Down,
                        why,
                    );
                    down.extend([s.a.clone(), s.b.clone()]);
                    continue;
                }
                if opens != [ActiveOpen::Allowed; 2] {
                    let why = if opens.contains(&ActiveOpen::Unknown) {
                        "peer initiation rule is not known"
                    } else {
                        "one peer cannot initiate and passive establishment is not known"
                    };
                    mark(
                        &mut changed,
                        &[&s.a, &s.b],
                        crate::control::SessionState::Unknown,
                        why,
                    );
                    for x in [&s.a, &s.b] {
                        gaps.push(unknown(x, why));
                    }
                }
            }
            for (x, t) in ends {
                if let Transport::Unknown(why) = t {
                    let text = format!("session transport not known: {why}");
                    mark(
                        &mut changed,
                        &[x],
                        crate::control::SessionState::Unknown,
                        &text,
                    );
                    gaps.push(unknown(x, &why));
                }
            }
        }
        for (d, v, a) in &outside {
            let x = SessionEnd {
                device: d.clone(),
                vrf: v.clone(),
                neighbor: *a,
            };
            if shut(&processes, &x) {
                continue;
            }
            let current = index.get(&(d.clone(), v.clone())).and_then(|&i| {
                let p = &processes[i];
                Some((p, p.neighbors.get(a)?))
            });
            let local = current.and_then(|(_, n)| n.local_address);
            if local.is_some_and(|l| dead(d, v, l)) {
                mark(
                    &mut changed,
                    &[&x],
                    crate::control::SessionState::Down,
                    "interface down",
                );
                down.push(x);
                continue;
            }
            if local.is_some_and(|l| doubt(d, v, l)) {
                mark(
                    &mut changed,
                    &[&x],
                    crate::control::SessionState::Unknown,
                    crate::scenario::CHANNEL_NOT_KNOWN,
                );
                gaps.push(unknown(&x, crate::scenario::CHANNEL_NOT_KNOWN));
            }
            let previous = old(&x);
            let was_up = previous.is_some_and(|(old_process, before)| {
                !before.shutdown
                    && before.local_address == local
                    && current.is_some_and(|(p, n)| same_outside_as(old_process, before, p, n))
            });
            // The route to the peer proves only the outbound leg. An
            // outside peer may not accept a session from a new address.
            let transport = match state(d, v, *a, true, was_up) {
                Transport::Up if previous.is_some_and(|(_, n)| n.local_address != local) => {
                    Transport::Unknown("outside session source address changed".into())
                }
                other => other,
            };
            match transport {
                Transport::Up
                    if previous.zip(current).is_some_and(|((base, old), (p, n))| {
                        !old.shutdown && !same_outside_as(base, old, p, n)
                    }) =>
                {
                    mark(
                        &mut changed,
                        &[&x],
                        crate::control::SessionState::Unknown,
                        "the AS of the session differs from the base",
                    );
                }
                Transport::Up => {}
                Transport::Down => {
                    mark(
                        &mut changed,
                        &[&x],
                        crate::control::SessionState::Down,
                        "no route to the peer",
                    );
                    down.push(x);
                }
                Transport::Unknown(why) => {
                    let text = format!("session transport not known: {why}");
                    mark(
                        &mut changed,
                        &[&x],
                        crate::control::SessionState::Unknown,
                        &text,
                    );
                    let mut gap = unknown(&x, &why);
                    if let Some((p, n)) = current {
                        gap.1.families = session_gap_families(p, n).iter().copied().collect();
                    }
                    gaps.push(gap);
                }
            }
        }
        for x in &down {
            if let Some(&i) = index.get(&(x.device.clone(), x.vrf.clone()))
                && let Some(n) = processes[i].neighbors.get_mut(&x.neighbor)
            {
                n.shutdown = true;
                processes[i].uncovered.retain(|_, peers| {
                    peers.remove(&x.neighbor);
                    !peers.is_empty()
                });
            }
        }
        // Uncollected advertisements cannot affect the result once the
        // new peer is known to have no transport.
        for (i, peer, mut gap) in outside_gaps {
            let p = &mut processes[i];
            if let Some(n) = p.neighbors.get(&peer).filter(|n| !n.shutdown) {
                if let Some(active) = p.families(n) {
                    gap.families.retain(|f| active.contains(f));
                }
                gap.spans.extend_from_slice(&n.spans);
                let cause = reason(&p.device, &gap);
                cover_imports(i, p, peer, &gap.families, Some(cause));
                gaps.push((p.device.clone(), gap));
            }
        }
        let inactive: BTreeSet<_> = down
            .iter()
            .map(|x| (x.device.as_str(), x.vrf.as_str(), x.neighbor))
            .collect();
        sessions.retain(|s| {
            !unproven.contains(s)
                && !inactive.contains(&(s.a.device.as_str(), s.a.vrf.as_str(), s.a.neighbor))
        });
        seeds.retain(|s| !inactive.contains(&(s.device.as_str(), s.vrf.as_str(), s.neighbor)));
        if let Some(base) = sc.base {
            let present: BTreeSet<_> = seeds
                .iter()
                .map(|s| (s.device.as_str(), s.vrf.as_str(), s.neighbor, s.key))
                .collect();
            let withdrawn: BTreeSet<_> = base
                .input
                .seeds
                .iter()
                .filter(|s| {
                    !present.contains(&(s.device.as_str(), s.vrf.as_str(), s.neighbor, s.key))
                })
                .map(|s| (s.device.as_str(), s.vrf.as_str(), s.neighbor, s.key))
                .collect();
            // A backup may enter through a different border router.
            // Restrict the check to keys affected by the layer.
            let mut affected = BTreeMap::<usize, BTreeSet<RouteKey>>::new();
            let mut mark = |device: &str, vrf: &str, key: RouteKey| {
                if !key.family.is_evpn()
                    && let Some(root) = comps.of(device, vrf)
                {
                    affected.entry(root).or_default().insert(key);
                }
            };
            for &(device, vrf, _, key) in &withdrawn {
                mark(device, vrf, key);
            }
            for edit in sc.routes {
                let r = &edit.route;
                if matches!(r.change, RouteChange::Modify(_)) {
                    mark(&r.device, &r.vrf, RouteKey::unicast(r.prefix));
                }
            }
            let mut lost: BTreeSet<_> = policy_changed
                .iter()
                .map(|(d, v, peer)| (d.as_str(), v.as_str(), *peer))
                .collect();
            for session in &base.input.sessions {
                for (near, far) in [(&session.a, &session.b), (&session.b, &session.a)] {
                    if !sessions.contains(session)
                        || session_path_changed(near, true, &was, &index, &processes)
                        || session_path_changed(far, false, &was, &index, &processes)
                    {
                        lost.insert((near.device.as_str(), near.vrf.as_str(), near.neighbor));
                    }
                }
            }
            if (!lost.is_empty() || !sc.sourced.is_empty())
                && let Some(Ok(old)) = base.result.as_deref()
            {
                let mut offers = BTreeSet::new();
                for route in &igp_routes {
                    let Some(&i) = index.get(&(route.device.clone(), route.vrf.clone())) else {
                        continue;
                    };
                    let p = &processes[i];
                    let key = RouteKey::unicast(route.prefix);
                    if p.redistributions.iter().any(|statement| {
                        matches!(
                            rsim_routing::bgp::redistribute_offer(p, statement, &key, route),
                            rsim_routing::bgp::Offer::Path(_)
                        )
                    }) {
                        offers.insert((i, key));
                    }
                }
                let mut networks = vec![LocalNetworks::default(); processes.len()];
                for (at, state) in old.routes.iter_by_table() {
                    let RouteState::Selected(selected) = &*state else {
                        continue;
                    };
                    let pos = old.routes.resolve(at).expect("position from this table");
                    let (device, vrf, key) = (pos.device(), pos.vrf(), pos.key());
                    let Some(&i) = index.get(&(device.to_string(), vrf.to_string())) else {
                        continue;
                    };
                    let p = &processes[i];
                    if selected.multipath().any(|path| match path.peer.address {
                        Some(peer) => lost.contains(&(device, vrf, peer)),
                        None => match path.peer.kind {
                            SessionKind::Local(LocalOrigin::Network) => {
                                !networks[i].contains(&p.networks, key)
                            }
                            SessionKind::Local(LocalOrigin::Redistribute)
                                if path.leaked.is_none() =>
                            {
                                !offers.contains(&(i, key))
                            }
                            _ => false,
                        },
                    }) {
                        mark(device, vrf, key);
                    }
                }
            }
            for (i, p) in processes.iter_mut().enumerate() {
                let Some(keys) = comps
                    .of(&p.device, &p.vrf)
                    .and_then(|root| affected.get(&root))
                else {
                    continue;
                };
                let (device, vrf) = (p.device.as_str(), p.vrf.as_str());
                for (&peer, n) in &p.neighbors {
                    let at = (p.device.clone(), p.vrf.clone(), peer);
                    if n.shutdown || !outside.contains(&at) {
                        continue;
                    }
                    let families = p.families(n);
                    for &key in keys {
                        let route = (device, vrf, peer, key);
                        if withdrawn.contains(&route)
                            || present.contains(&route)
                            || (from_tables.get(&at) == Some(&key.family)
                                && !restricted.contains_key(&(i, key.prefix, peer)))
                            || families
                                .as_ref()
                                .is_some_and(|fs| !fs.contains(&key.family))
                        {
                            continue;
                        }
                        if let Some(name) = &n.import_policy {
                            let mut possible = false;
                            if import_bounds(p, name, |e| {
                                possible |= e.matches(key.prefix);
                                Some(())
                            })
                            .is_some()
                                && !possible
                            {
                                continue;
                            }
                        }
                        p.uncovered.entry(key.prefix).or_default().insert(peer);
                    }
                }
            }
        }
    }
    // Only an active transport needs a TTL proof. Collected state, session
    // edits and transport checks can each change the configured shutdown.
    // A proven failure in either direction precludes TCP. Do not turn
    // that withdrawal back into a gap for lack of a successful TTL proof.
    let end_states: BTreeMap<_, _> = changed
        .iter()
        .map(|change| {
            (
                (
                    change.end.device.as_str(),
                    change.end.vrf.as_str(),
                    change.end.neighbor,
                ),
                change.state,
            )
        })
        .collect();
    let before_multihop = gaps.len();
    for (i, peer, ttl, observed) in multihop_gaps {
        let p = &processes[i];
        if end_states.get(&(p.device.as_str(), p.vrf.as_str(), peer))
            == Some(&crate::control::SessionState::Down)
        {
            continue;
        }
        if let Some(n) = p.neighbors.get(&peer).filter(|n| !n.shutdown) {
            // A surviving managed session has passed both directional
            // path checks, including the configured eBGP hop limit.
            let managed = paths.is_some()
                && sessions.iter().any(|session| {
                    [&session.a, &session.b].iter().any(|end| {
                        end.device == p.device && end.vrf == p.vrf && end.neighbor == peer
                    })
                });
            if managed
                && igp
                    .get(&(p.device.clone(), p.vrf.clone()))
                    .and_then(|table| table.lookup(peer))
                    .is_some()
            {
                continue;
            }
            if observed
                && let Some(sc) = scenario
                && let Some(base) = sc.base
                && !sc.down_addresses.contains_key(&p.device)
                && !sc.uncertain_addresses.contains_key(&p.device)
                && !sc
                    .sessions
                    .iter()
                    .any(|e| e.device == p.device && e.vrf == p.vrf && e.neighbor == peer)
                && let Some(old) = was.get(&(p.device.as_str(), p.vrf.as_str()))
                && let Some(before) = old.neighbors.get(&peer)
                && !before.shutdown
                && before.ebgp_multihop == Some(ttl)
                && before.local_address == n.local_address
                && same_outside_as(old, before, p, n)
            {
                let key = (p.device.clone(), p.vrf.clone());
                if let Some((a, b)) = base.igp.get(&key).zip(igp.get(&key))
                    && matches!(b.lookup(peer), Some((_, r)) if r.kind == RouteKind::Connected)
                    && same_transport(a, b, peer)
                {
                    continue;
                }
            }
            gaps.push((
                p.device.clone(),
                Gap {
                    vrf: p.vrf.clone(),
                    families: session_gap_families(p, n).iter().copied().collect(),
                    text: format!(
                        "neighbor {peer}: ebgp-multihop {ttl}: transport hop count not known"
                    ),
                    spans: n.spans.clone(),
                },
            ));
        }
    }
    if scenario.is_some() || gaps.len() != before_multihop {
        comps = Components::new(index.keys().cloned(), &edges, &gaps, evpn_affected.clone());
    }
    // Session edits and transport resolution must precede the check
    // against the collected set. A changed set is ranked normally.
    let mut members = BTreeMap::<_, Vec<_>>::new();
    for (at, seed) in seeds.iter().enumerate() {
        if seed.received
            || seed.path.peer.kind != SessionKind::Ebgp
            || seed.path.next_hop != Some(seed.neighbor)
        {
            continue;
        }
        let Some(row) = evidence[seed.device.as_str()].accepted_member(seed) else {
            continue;
        };
        let node = (seed.device.clone(), seed.vrf.clone());
        let Some(&i) = index.get(&node) else { continue };
        let Some(n) = processes[i].neighbors.get(&seed.neighbor) else {
            continue;
        };
        if !matches!(n.subnet, PeerSubnet::Connected(_)) || n.graceful_shutdown {
            continue;
        }
        if let Some(sc) = scenario {
            let Some((old, now)) = sc.base.and_then(|b| b.igp.get(&node)).zip(igp.get(&node))
            else {
                continue;
            };
            if sc.sourced.contains(&seed.device)
                || !same_transport(old, now, seed.neighbor)
                || sc.routes.iter().any(|e| {
                    e.route.device == seed.device
                        && e.route.vrf == seed.vrf
                        && e.route.prefix == seed.key.prefix
                })
            {
                continue;
            }
        }
        members
            .entry((i, seed.key.prefix))
            .or_default()
            .push((at, row.best));
    }
    drop(evidence);
    // The collected selection of each key: the neighbours of the read
    // received and accepted tables that mark a path best, and the next hops
    // of the collected BGP route.
    let mut observed: BTreeMap<(String, String, Prefix), Observed> = BTreeMap::new();
    for (d, x) in devices {
        for t in x.tables.iter().filter(|t| {
            t.complete()
                && matches!(
                    t.direction,
                    crate::bgp_routes::Direction::Received | crate::bgp_routes::Direction::Accepted
                )
        }) {
            for row in t.rows.iter().filter(|r| r.best && !r.status.uncertain()) {
                observed_at(&mut observed, d, &t.vrf, row.prefix)
                    .peers
                    .insert(t.peer);
            }
        }
        for c in x
            .collected
            .iter()
            .filter(|c| c.next_hops_complete && !c.next_hops.is_empty())
        {
            if c.next_hops.len() > 1
                && let Some(&i) = index.get(&(d.clone(), c.vrf.clone()))
                && let Some(paths) = members.get(&(i, c.prefix))
                && paths.len() == c.next_hops.len()
                && paths.iter().filter(|(_, best)| *best).count() == 1
                && paths
                    .iter()
                    .map(|&(at, _)| seeds[at].neighbor)
                    .collect::<BTreeSet<_>>()
                    == c.next_hops.iter().copied().collect()
                && let Ok(width) = u32::try_from(paths.len())
            {
                for &(at, best) in paths {
                    seeds[at].path.record_accepted_ecmp(width, best);
                }
            }
            observed_at(&mut observed, d, &c.vrf, c.prefix)
                .next_hops
                .extend(c.next_hops.iter().copied());
        }
    }
    let observed = observed.into_values().collect();
    let mut input = BgpInput {
        processes,
        sessions: sessions.into_iter().collect(),
        seeds,
        igp_routes,
        observed,
    };
    if stage == Stage::SnapshotStart
        && let Some(next) = underlay(&input, &igp, &comps, budget)
    {
        return std::ops::ControlFlow::Break(next);
    }
    // Independent components can require different numbers of rounds.
    // Beyond the base history, check the last dependencies again before
    // allowing any current observation to settle a tie.
    let base_read = scenario.and_then(|sc| {
        let b = sc.base?;
        b.reads.get(sc.call).or_else(|| b.reads.last())
    });
    if scenario.is_some() {
        if let Some(base) = base_read {
            observed::retain(&mut input, &igp, base, &comps);
        } else {
            input.observed.clear();
        }
    }
    #[cfg(feature = "routing-metrics")]
    drop(prepare);
    #[cfg(feature = "routing-metrics")]
    let validate = crate::routing_metrics::phase("round_validation");
    // A held scenario can also consult its immediately preceding round.
    // Keep the baseline read for deciding incumbent observations. Borrow
    // the previous calculation only when it has a search to save.
    let prior = previous.and_then(|p| {
        let r = p.result.as_deref()?.as_ref().ok()?;
        r.groups
            .iter()
            .any(|g| g.parts.iter().any(|part| part.steps > 0))
            .then_some((p, r))
    });
    let cached = held
        .and_then(|r| r.result_of(&input, &igp))
        .or_else(|| {
            let (p, _) = prior?;
            (p.input == input && p.igp == igp).then(|| p.result.clone())
        })
        .filter(|cached| {
            cached
                .as_deref()
                .and_then(|r| r.as_ref().ok())
                .is_none_or(|r| budget.admit_cached(r))
        });
    #[cfg(feature = "routing-metrics")]
    if let Some(Some(Ok(result))) = cached.as_ref().map(|r| r.as_deref()) {
        for group in &result.groups {
            rsim_routing::bgp::converge::search_metrics::group(&group.keys, "exact_round");
        }
    }
    #[cfg(feature = "routing-metrics")]
    drop(validate);
    let result = match cached {
        Some(result) => result,
        None => (!input.processes.is_empty()).then(|| {
            // Different IGP tables require the full per-group equivalence
            // check and normal admission, including unexamined groups.
            let reference = prior.map(|(p, r)| (&p.input, &p.igp, r)).or_else(|| {
                let br = base_read?;
                let res = br.result.as_ref()?.result.as_deref()?.as_ref().ok()?;
                Some((&br.input, br.igp.as_ref(), res))
            });
            let r = match reference {
                Some((previous, tables, result)) => budget.compute(
                    &input,
                    &Igp { tables: &igp },
                    &ROUND_EVENTS,
                    Some(&rsim_routing::bgp::BaseBgp {
                        input: previous,
                        igp: &Igp { tables },
                        result,
                    }),
                ),
                None => budget.compute(&input, &Igp { tables: &igp }, &ROUND_EVENTS, None),
            };
            Arc::new(r.map_err(|e| e.to_string()))
        }),
    };

    // Resolve an external incumbent only after the unrestricted search
    // has proved its continuity. Charge the same pass-wide budget and
    // skip this optional refinement if it could displace another group.
    let result = if let (Some(base), Some(Ok(probe))) = (base_read, result.as_deref()) {
        let restored = observed::incumbents(&input, &igp, base, probe);
        if restored.is_empty() || !budget.can_repeat(probe) {
            result
        } else {
            let previous = input.clone();
            input.observed.extend(restored);
            let view = Igp { tables: &igp };
            let next = budget.compute(
                &input,
                &view,
                &ROUND_EVENTS,
                Some(&rsim_routing::bgp::BaseBgp {
                    input: &previous,
                    igp: &view,
                    result: probe,
                }),
            );
            Some(Arc::new(next.map_err(|e| e.to_string())))
        }
    } else {
        result
    };

    #[cfg(feature = "routing-metrics")]
    let projection = crate::routing_metrics::phase("projection");
    if !broad_imports.is_empty() {
        use rsim_routing::ospf::ImportRange;
        let mut scopes = BTreeMap::<usize, Vec<ImportRange>>::new();
        for (i, peer, ranges, cause, sources) in broad_imports {
            let p = &input.processes[i];
            if p.neighbors.get(&peer).is_none_or(|n| n.shutdown) {
                continue;
            }
            let Some(root) = comps.of(&p.device, &p.vrf) else {
                continue;
            };
            let scope = scopes.entry(root).or_default();
            let reason: Arc<str> = cause
                .unwrap_or_else(|| {
                    format!(
                        "BGP alternatives not collected from neighbor {peer} on {} in vrf {}",
                        p.device, p.vrf
                    )
                })
                .into();
            let spans: Arc<[_]> = scenario
                .into_iter()
                .flat_map(|s| s.spans)
                .chain(&p.neighbors[&peer].spans)
                .chain(&sources)
                .cloned()
                .collect();
            for (prefix, min_len, max_len) in ranges {
                scope.push(ImportRange {
                    prefix,
                    min_len,
                    max_len,
                    reason: reason.clone(),
                    spans: spans.clone(),
                });
            }
        }
        // A permitted more specific prefix can create a summary even
        // when there was no contributor in the collected table.
        for p in &input.processes {
            let Some(scope) = comps
                .of(&p.device, &p.vrf)
                .and_then(|root| scopes.get_mut(&root))
            else {
                continue;
            };
            for aggregate in &p.aggregates {
                let prefix = aggregate.key.prefix;
                if let Some(gap) = scope.iter().find(|g| {
                    g.max_len > prefix.len()
                        && (prefix.contains(g.prefix.addr()) || g.prefix.contains(prefix.addr()))
                }) {
                    let spans = gap.spans.iter().chain(&aggregate.spans).cloned().collect();
                    scope.push(ImportRange {
                        prefix,
                        min_len: prefix.len(),
                        max_len: prefix.len(),
                        reason: gap.reason.clone(),
                        spans,
                    });
                }
            }
        }
        let mut shared = BTreeMap::new();
        for (root, ranges) in scopes {
            let mut view = VrfBgp::default();
            for range in &ranges {
                view.include_import(range);
            }
            view.imports = ranges.into();
            shared.insert(root, view);
        }
        for ((device, vrf), root) in &comps.root {
            if let Some(scope) = shared.get(root) {
                let view = vrfs
                    .entry(device.clone())
                    .or_default()
                    .entry(vrf.clone())
                    .or_default();
                view.unseen = scope.unseen.clone();
                view.import_sources = scope.import_sources.clone();
                view.imports = scope.imports.clone();
            }
        }
    }
    if let Some(Ok(r)) = result.as_deref() {
        let projection = installation(r, &input, true);
        #[cfg(feature = "routing-metrics")]
        crate::routing_metrics::record(|work| {
            fn slots<K, V>(m: &BTreeMap<K, Vec<V>>) -> usize {
                m.values().map(|v| v.capacity() * size_of::<V>()).sum()
            }
            work.installation_rows += r.routes.len();
            work.projection_slots_bytes +=
                slots(&projection.unicast) + slots(&projection.overlay) + slots(&projection.macs);
        });
        for ((d, v), cands) in projection.overlay {
            let entry = vrfs
                .entry(d.clone())
                .or_default()
                .entry(v.clone())
                .or_default();
            for c in cands {
                match comps
                    .cover(&d, &v, family(c.prefix))
                    .or_else(|| comps.cover(&d, &v, Family::EvpnIpPrefix))
                {
                    Some(why) => entry.candidates.push(Candidate::new(
                        c.prefix,
                        c.distance,
                        Route::unknown(BGP, why, c.spans.clone()),
                    )),
                    None => entry.overlay.push(c),
                }
            }
        }
        for (d, macs) in projection.macs {
            vrfs.entry(d)
                .or_default()
                .entry(DEFAULT_VRF.to_string())
                .or_default()
                .macs = macs;
        }
        // A missing command and an incomplete answer can both leave a peer
        // uncovered. Index command scope only when that distinction is needed.
        let mut captured = BTreeSet::new();
        if input.processes.iter().any(|p| !p.uncovered.is_empty()) {
            for (device, x) in devices {
                for t in &x.tables {
                    if t.direction == Direction::Advertised
                        || t.outcome == crate::bgp::Outcome::NotCaptured
                    {
                        continue;
                    }
                    if t.direction == Direction::Accepted
                        && policy_changed.contains(&(device.clone(), t.vrf.clone(), t.peer))
                    {
                        continue;
                    }
                    captured.insert((device.as_str(), t.vrf.as_str(), t.peer, t.command_family()));
                }
            }
        }
        for ((d, v), cands) in projection.unicast {
            let entry = vrfs
                .entry(d.clone())
                .or_default()
                .entry(v.clone())
                .or_default();
            let process = index.get(&(d.clone(), v.clone())).copied();
            for mut c in cands {
                if let Some((code, detail)) = c.route.unknown_code()
                    && code.is_routing_failure()
                {
                    entry
                        .classes
                        .insert(c.prefix, Class::NotComputed(detail.to_owned()));
                    entry.candidates.push(c);
                    continue;
                }
                match comps.first_gap(&d, &v, family(c.prefix)) {
                    Some((device, gap)) => {
                        let mut spans = c.route.spans;
                        for span in &gap.spans {
                            if !spans.contains(span) {
                                spans.push(span.clone());
                            }
                        }
                        entry.candidates.push(Candidate::new(
                            c.prefix,
                            c.distance,
                            Route::unknown(BGP, reason(device, gap), spans),
                        ));
                    }
                    None => {
                        if let Some((rsim_core::ReasonCode::IncompleteTable, detail)) =
                            c.route.unknown_code()
                            && let Some(i) = process
                            && let Some(peers) = input.processes[i].uncovered.get(&c.prefix)
                            && !peers.is_empty()
                            && matches!(r.routes.route(&d, &v, &RouteKey::unicast(c.prefix)).as_deref(),
                                Some(RouteState::Unknown(u)) if u.reason == rsim_routing::bgp::Reason::AlternativesNotCollected)
                        {
                            let mut cause = detail.to_owned();
                            let mut spans = c.route.spans.clone();
                            let mut missing = true;
                            for &peer in peers {
                                missing &= !captured.contains(&(
                                    d.as_str(),
                                    v.as_str(),
                                    peer,
                                    family(c.prefix),
                                ));
                                if let Some(rows) = restricted.get(&(i, c.prefix, peer)) {
                                    for &(why, span) in rows {
                                        cause.push_str(&format!(", {peer} {why}"));
                                        spans.push(span.clone());
                                    }
                                }
                            }
                            if cause != detail {
                                entry
                                    .classes
                                    .insert(c.prefix, Class::NotComputed(cause.clone()));
                            }
                            let code = if missing {
                                rsim_core::ReasonCode::NotCollected
                            } else {
                                rsim_core::ReasonCode::IncompleteTable
                            };
                            c.route = Route::unknown_with(BGP, code, cause, spans);
                        }
                        entry.candidates.push(c);
                    }
                }
            }
        }
    }
    for (d, x) in devices {
        for c in &x.collected {
            let entry = vrfs
                .entry(d.clone())
                .or_default()
                .entry(c.vrf.clone())
                .or_default();
            // The computed best path and each multipath path come from a
            // peer outside the twin, and their next hops are the collected
            // next hops.
            let from_seed = |b: &BgpPath| {
                b.peer
                    .address
                    .is_some_and(|a| outside.contains(&(d.clone(), c.vrf.clone(), a)))
            };
            let same_hops = |sel: &rsim_routing::bgp::Selection| {
                c.next_hops_complete
                    && sel.matches_next_hops(&c.next_hops.iter().copied().collect())
            };
            let key = RouteKey::unicast(c.prefix);
            let seeded = matches!(result.as_deref(), Some(Ok(r)) if matches!(
                r.routes.route(d, &c.vrf, &key).as_deref(),
                Some(RouteState::Selected(sel))
                    if from_seed(&sel.best)
                        && sel.multipath().all(from_seed)
                        && same_hops(sel)
            ));
            let class = if let Some(why) = comps.cover(d, &c.vrf, family(c.prefix)) {
                Class::NotComputed(why)
            } else if seeded {
                Class::Seeded
            } else if !index.contains_key(&(d.clone(), c.vrf.clone())) {
                Class::NotComputed("no bgp process of the vrf".to_string())
            } else {
                match result.as_deref() {
                    Some(Ok(r)) => match r.routes.route(d, &c.vrf, &key).as_deref() {
                        Some(RouteState::Unknown(u)) => Class::NotComputed(u.to_string()),
                        _ => Class::Compared,
                    },
                    Some(Err(e)) => Class::NotComputed(format!("bgp calculation not run: {e}")),
                    None => Class::NotComputed("no bgp process".to_string()),
                }
            };
            if class != Class::Compared {
                entry.classes.entry(c.prefix).or_insert(class);
            }
        }
    }
    // Share one host index per import set, including across switches.
    let mut by_target = BTreeMap::<_, BTreeSet<Prefix>>::new();
    for m in input.processes.iter().flat_map(|p| &p.mac_ips) {
        if m.router_mac.is_some() {
            for target in &m.route_targets {
                by_target.entry(*target).or_default().insert(m.key.prefix);
            }
        }
    }
    let mut coverage = BTreeMap::new();
    for p in &input.processes {
        let imports = (
            &p.targets.evpn_import,
            p.targets.evpn_import_for(Family::Ipv6Unicast),
        );
        if p.targets.imports_evpn()
            && let Some(entry) = vrfs.get_mut(&p.device).and_then(|v| v.get_mut(&p.vrf))
        {
            let hosts = coverage.entry(imports).or_insert_with(|| {
                Arc::new(
                    [
                        (Family::Ipv4Unicast, imports.0),
                        (Family::Ipv6Unicast, imports.1),
                    ]
                    .into_iter()
                    .flat_map(|(f, targets)| {
                        targets
                            .iter()
                            .filter_map(|rt| by_target.get(rt))
                            .flatten()
                            .copied()
                            .filter(move |prefix| family(*prefix) == f)
                    })
                    .collect(),
                )
            });
            entry.hosts = Arc::clone(hosts);
        }
    }
    let mut notes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (end, state) in &collected_down {
        notes.entry(end.device.clone()).or_default().push(format!(
            "bgp neighbor {}: the collected session state is {state}, and the session sends no route",
            end.neighbor
        ));
    }
    for x in &filtered {
        notes.entry(x.device.clone()).or_default().push(format!(
            "bgp neighbor {}: the filters of the scenario take the session down",
            x.neighbor
        ));
    }
    for (d, x) in devices {
        for t in x.tables.iter().filter(|t| !t.complete()) {
            notes.entry(d.clone()).or_default().push(format!(
                "bgp table {} of {} in vrf {}: {}{}",
                t.direction.word(),
                t.peer,
                t.vrf,
                t.outcome.name(),
                t.detail
                    .as_deref()
                    .map(|x| format!(", {x}"))
                    .unwrap_or_default()
            ));
        }
    }
    let mut gap_texts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (d, g) in &gaps {
        gap_texts.entry(d.clone()).or_default().push(reason(d, g));
    }
    for list in gap_texts.values_mut() {
        list.sort();
        list.dedup();
    }
    match result.as_deref() {
        Some(Ok(r)) => {
            event_notes(r, &mut notes);
            // The method that decides each component of each group.
            for (i, g) in r.groups.iter().enumerate() {
                let mut by: BTreeMap<&str, usize> = BTreeMap::new();
                for p in &g.parts {
                    *by.entry(p.method.text()).or_default() += 1;
                }
                let methods: Vec<String> =
                    by.iter().map(|(m, n)| format!("{n} by the {m}")).collect();
                let steps: usize = g.parts.iter().map(|p| p.steps).sum();
                notes.entry("estate".to_string()).or_default().push(format!(
                    "bgp group {i}: {} components, {}, {steps} search steps",
                    g.parts.len(),
                    methods.join(", ")
                ));
                for p in g
                    .parts
                    .iter()
                    .filter(|p| p.convergence != rsim_routing::bgp::ConvergenceKind::Converged)
                {
                    let prefixes: BTreeSet<String> =
                        p.keys.iter().map(|k| k.prefix.to_string()).collect();
                    let list: Vec<String> = prefixes.into_iter().collect();
                    notes.entry("estate".to_string()).or_default().push(format!(
                        "bgp group {i}, component of {}: {:?} by the {} with {} search steps",
                        list.join(" "),
                        p.convergence,
                        p.method.text(),
                        p.steps
                    ));
                }
            }
            for (i, g) in r.groups.iter().enumerate() {
                if !matches!(g.convergence, Convergence::Converged { note: None }) {
                    notes.entry("estate".to_string()).or_default().push(format!(
                        "bgp group {i} of {} keys: {}",
                        g.keys.len(),
                        describe(g)
                    ));
                }
            }
        }
        Some(Err(e)) => notes
            .entry("estate".to_string())
            .or_default()
            .push(format!("bgp calculation not run: {e}")),
        None => {}
    }
    #[cfg(feature = "routing-metrics")]
    drop(projection);
    #[cfg(feature = "routing-metrics")]
    let _install = crate::routing_metrics::phase("installation");
    let installed = match result.as_deref() {
        Some(Ok(r)) => installed(r, &input.processes, &igp, &vrfs, &|d, v, f| {
            comps.cover(d, v, f)
        }),
        Some(Err(e)) => failed_round(e, devices, before, scenario.and_then(|s| s.base), &mut vrfs),
        None => Rounds::new(),
    };
    std::ops::ControlFlow::Continue(BgpBuild {
        inactive_inputs,
        as_path_sources,
        input,
        igp,
        result,
        vrfs,
        gaps: gap_texts,
        notes,
        installed,
        refused,
        changed,
        reads: Vec::new(),
    })
}

/// Compare one direction of an established session, including policy calls.
fn session_path_changed(
    end: &SessionEnd,
    import: bool,
    was: &BTreeMap<(&str, &str), &BgpProcess>,
    index: &BTreeMap<Node, usize>,
    processes: &[BgpProcess],
) -> bool {
    let Some(old) = was.get(&(end.device.as_str(), end.vrf.as_str())) else {
        return true;
    };
    let Some(&i) = index.get(&(end.device.clone(), end.vrf.clone())) else {
        return true;
    };
    let current = &processes[i];
    let (Some(a), Some(b)) = (
        old.neighbors.get(&end.neighbor),
        current.neighbors.get(&end.neighbor),
    ) else {
        return true;
    };
    let (left, right) = if import {
        (&a.import_policy, &b.import_policy)
    } else {
        (&a.export_policy, &b.export_policy)
    };
    (!a.shutdown && b.shutdown)
        || left != right
        || right
            .as_deref()
            .is_some_and(|name| !old.same_policy(current, name))
}

/// Every permitting clause needs a positive prefix restriction. Other
/// predicates can only reduce the set. Stop if a clause is unrestricted.
fn import_bounds(
    p: &BgpProcess,
    name: &str,
    mut visit: impl FnMut(&rsim_routing::bgp::PrefixListEntry) -> Option<()>,
) -> Option<()> {
    use rsim_routing::bgp::{MatchTerm, PolicyBody, PrefixList};
    let PolicyBody::RouteMap(clauses) = &p.policy.policies.get(name)?.body else {
        return None;
    };
    let mut include = |list: &PrefixList| {
        for entry in list.entries.iter().filter(|e| e.permit) {
            visit(entry)?;
        }
        Some(())
    };
    for clause in clauses.iter().filter(|clause| clause.permit) {
        let term = clause
            .matches
            .iter()
            .find(|t| matches!(t, MatchTerm::PrefixList(_) | MatchTerm::PrefixSet(_)))?;
        match term {
            MatchTerm::PrefixList(names) => {
                for n in names {
                    include(p.policy.prefix_lists.get(n)?)?;
                }
            }
            MatchTerm::PrefixSet(list) => include(list)?,
            _ => return None,
        }
    }
    Some(())
}

fn import_ranges(
    p: &BgpProcess,
    name: Option<&str>,
    families: &BTreeSet<Family>,
    remaining: &mut usize,
    spans: &mut Vec<SourceSpan>,
) -> Vec<(Prefix, u8, u8)> {
    if let Some(name) = name
        && let Some(ranges) = imports::project(p, name, families, remaining, spans)
    {
        return ranges;
    }
    let mut ranges = Vec::new();
    if let Some(name) = name
        && import_bounds(p, name, |entry| {
            if families.contains(&family(entry.prefix)) {
                *remaining = remaining.checked_sub(1)?;
                ranges.push((
                    entry.prefix,
                    entry.min_len.max(entry.prefix.len()),
                    entry.max_len,
                ));
            }
            Some(())
        })
        .is_some()
    {
        return ranges;
    }
    families
        .iter()
        .filter_map(|f| match f {
            Family::Ipv4Unicast => Some((Prefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0), 0, 32)),
            Family::Ipv6Unicast => Some((
                Prefix::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
                0,
                128,
            )),
            _ => None,
        })
        .collect()
}

fn import_prefixes(p: &BgpProcess, name: &str, remaining: &mut usize) -> Option<BTreeSet<Prefix>> {
    let mut prefixes = BTreeSet::new();
    import_bounds(p, name, |entry| {
        let root = entry.prefix;
        let bits = if root.is_ipv4() { 32 } else { 128 };
        for len in root.len().max(entry.min_len)..=entry.max_len.min(bits) {
            let count = 1usize.checked_shl(u32::from(len - root.len()))?;
            *remaining = remaining.checked_sub(count)?;
            for offset in 0..count {
                let suffix = (offset as u128)
                    .checked_shl(u32::from(bits - len))
                    .unwrap_or(0);
                let addr = match root.addr() {
                    IpAddr::V4(a) => {
                        IpAddr::V4(Ipv4Addr::from(u32::from(a) | u32::try_from(suffix).ok()?))
                    }
                    IpAddr::V6(a) => IpAddr::V6((u128::from(a) | suffix).into()),
                };
                prefixes.insert(Prefix::new(addr, len));
            }
        }
        Some(())
    })?;
    Some(prefixes)
}

/// Sets the stated attributes of `a` on the path.
fn set_attributes(path: &mut BgpPath, a: &RouteAttributes) {
    if let Some(h) = a.next_hop {
        path.next_hop = Some(h);
    }
    if let Some(p) = &a.as_path {
        path.as_path = AsPath::sequence(p);
        path.as_path_known = true;
    }
    if let Some(o) = a.origin {
        path.replace_origin(o);
    }
    if let Some(m) = a.med {
        path.replace_med(Some(m));
    }
    if let Some(l) = a.local_pref {
        path.replace_local_pref(Some(l));
    }
    if let Some(c) = &a.communities {
        path.communities.clone_from(c);
        path.communities_known = true;
    }
}

/// One build's received and accepted evidence. Only references are sorted.
/// Seeding still walks the original table in collection order.
struct IndexedTable<'a> {
    table: &'a Table,
    rows: Vec<&'a PathRow>,
}

impl<'a> IndexedTable<'a> {
    fn matching(&self, prefix: Prefix) -> &[&'a PathRow] {
        let start = self.rows.partition_point(|r| r.prefix < prefix);
        let rest = &self.rows[start..];
        &rest[..rest.partition_point(|r| r.prefix == prefix)]
    }
}

// A duplicate on either side cannot identify the received path. An
// unparsed AS path is never interchangeable with another unparsed value.
fn receipt_span<'a>(
    before: &IndexedTable<'_>,
    after: &IndexedTable<'a>,
    row: &PathRow,
) -> Option<&'a SourceSpan> {
    let ([_], [accepted]) = (before.matching(row.prefix), after.matching(row.prefix)) else {
        return None;
    };
    (accepted.status == crate::bgp_routes::PathStatus::Valid
        && row.next_hop.is_some_and(|h| !h.is_unspecified())
        && accepted.next_hop == row.next_hop
        && (row.as_path.is_some() || row.unread_as_path.is_some())
        && accepted.as_path == row.as_path
        && accepted.unread_as_path == row.unread_as_path
        && row.origin.is_some()
        && accepted.origin == row.origin
        && row.communities.is_some()
        && accepted.communities == row.communities
        && accepted.status.extended == row.status.extended
        && accepted.med_absent == row.med_absent
        && accepted.med == row.med
        && accepted.local_pref == row.local_pref
        && accepted.weight == row.weight)
        .then_some(&accepted.span)
}

#[derive(Default)]
struct Evidence<'a> {
    device: &'a str,
    time: ObservationTime,
    tables: BTreeMap<&'a str, BTreeMap<IpAddr, Vec<IndexedTable<'a>>>>,
}

/// A recovered AS path and the source rows and configuration that justify it.
struct PathProof {
    rows: Vec<PathSource>,
    path: AsPath,
    sources: BTreeSet<SourceSpan>,
    export_witness: Option<Arc<rsim_routing::bgp::ExportWitness>>,
}

impl<'a> Evidence<'a> {
    fn new(tables: &'a [Table]) -> Self {
        let mut result = Self::default();
        for table in tables
            .iter()
            .filter(|t| t.direction != Direction::Advertised)
        {
            let mut rows: Vec<_> = table.rows.iter().collect();
            rows.sort_by_key(|r| r.prefix);
            result
                .tables
                .entry(&table.vrf)
                .or_default()
                .entry(table.peer)
                .or_default()
                .push(IndexedTable { table, rows });
        }
        result
    }

    fn peer(&self, vrf: &str, peer: IpAddr) -> &[IndexedTable<'a>] {
        self.tables
            .get(vrf)
            .and_then(|peers| peers.get(&peer))
            .map_or(&[], Vec::as_slice)
    }

    fn accepted_member(&self, seed: &Seed) -> Option<&'a PathRow> {
        let table = self
            .peer(&seed.vrf, seed.neighbor)
            .iter()
            .find(|t| t.table.direction == Direction::Accepted && t.table.complete())?;
        let [row] = table.matching(seed.key.prefix) else {
            return None;
        };
        (row.status == crate::bgp_routes::PathStatus::Valid
            && row.status.multipath
            && row.next_hop == Some(seed.neighbor)
            && seed.path.spans.first() == Some(&row.span))
        .then_some(*row)
    }

    // A row at the same offset does not establish identity. A new
    // conflicting sibling also invalidates the original consensus.
    fn retains(&self, source: &PathSource, prefix: Prefix) -> bool {
        let end = &source.receiver;
        let mut matched = false;
        for table in self
            .peer(&end.vrf, end.neighbor)
            .iter()
            .filter(|t| t.table.direction == source.direction)
        {
            if source.sender.is_some() && !table.table.complete() {
                return false;
            }
            for &row in table.matching(prefix) {
                if row.status.uncertain() || row.as_path != source.observed.as_path {
                    return false;
                }
                if row == &source.observed {
                    if matched {
                        return false;
                    }
                    matched = true;
                }
            }
        }
        matched
    }

    fn receipt_tables(
        &self,
        vrf: &str,
        peer: IpAddr,
    ) -> Option<(&IndexedTable<'a>, &IndexedTable<'a>)> {
        let [a, b] = self.peer(vrf, peer) else {
            return None;
        };
        if !a.table.complete()
            || !b.table.complete()
            || a.table.command_family() != b.table.command_family()
        {
            return None;
        }
        match (a.table.direction, b.table.direction) {
            (Direction::Received, Direction::Accepted) => Some((a, b)),
            (Direction::Accepted, Direction::Received) => Some((b, a)),
            _ => None,
        }
    }

    fn source(
        &self,
        vrf: &str,
        peer: IpAddr,
        direction: Direction,
        through: &[Prefix],
    ) -> Option<&'a Table> {
        self.peer(vrf, peer)
            .iter()
            .find(|t| {
                t.table.direction == direction
                    && t.table.complete()
                    // A current accepted path must have been received, even
                    // when another neighbour won or a sibling row was unread.
                    && (direction != Direction::Received
                        || self.peer(vrf, peer).iter().filter(|a| {
                            a.table.direction == Direction::Accepted
                                && a.table.command_family() == t.table.command_family()
                        }).all(|a| a.rows.iter().all(|r| {
                            r.status.uncertain() || !t.matching(r.prefix).is_empty()
                        })))
                    && through
                        .iter()
                        .filter(|&&p| family(p) == t.table.command_family())
                        .all(|&p| !t.matching(p).is_empty())
            })
            .map(|t| t.table)
    }

    /// Distinguish an absent witness from unread or contradictory rows.
    /// A remote observation cannot override contradictory local evidence.
    fn row_proof(
        &self,
        vrf: &str,
        peer: IpAddr,
        prefix: Prefix,
        received: bool,
        import_policy: bool,
    ) -> Result<Option<PathProof>, ()> {
        use crate::bgp_routes::Direction;
        let own = if received {
            Direction::Received
        } else {
            Direction::Accepted
        };
        let mut rows = self
            .peer(vrf, peer)
            .iter()
            .filter(|t| t.table.direction == own || !import_policy)
            .flat_map(|t| {
                t.matching(prefix)
                    .iter()
                    .map(move |row| (t.table.direction, row))
            });
        let Some((direction, first)) = rows.next() else {
            return Ok(None);
        };
        if first.status.uncertain() {
            return Err(());
        }
        let path = first.as_path.as_ref().ok_or(())?;
        let mut sources = BTreeSet::from([first.span.clone()]);
        let origin = |direction, row: &PathRow| PathSource {
            observed: row.clone(),
            sender: None,
            receiver: SessionEnd {
                device: self.device.to_owned(),
                vrf: vrf.to_owned(),
                neighbor: peer,
            },
            time: self.time,
            local_time: self.time,
            export_policies: Arc::default(),
            import_policies: Arc::default(),
            direction,
        };
        let mut observations = vec![origin(direction, first)];
        for (dir, row) in rows {
            observations.push(origin(dir, row));
            if row.status.uncertain() || row.as_path.as_ref() != Some(path) {
                return Err(());
            }
            sources.insert(row.span.clone());
        }
        Ok(Some(PathProof {
            rows: observations,
            path: path.clone(),
            sources,
            export_witness: None,
        }))
    }

    #[cfg(test)]
    fn row_as_path(
        &self,
        vrf: &str,
        peer: IpAddr,
        prefix: Prefix,
        received: bool,
        import_policy: bool,
    ) -> Option<AsPath> {
        self.row_proof(vrf, peer, prefix, received, import_policy)
            .ok()
            .flatten()
            .map(|p| p.path)
    }
}

#[cfg(test)]
fn row_as_path(
    tables: &[crate::bgp_routes::Table],
    vrf: &str,
    peer: IpAddr,
    prefix: Prefix,
    received: bool,
    import_policy: bool,
) -> Option<AsPath> {
    Evidence::new(tables).row_as_path(vrf, peer, prefix, received, import_policy)
}

/// The processes, the devices and the sessions of the twin, for the AS
/// path of a seed from the tables of the peers of its process.
type Incident<'a> = BTreeMap<(&'a str, &'a str), Vec<(&'a SessionEnd, &'a SessionEnd)>>;

struct PeerTables<'a> {
    processes: &'a [BgpProcess],
    index: &'a BTreeMap<(String, String), usize>,
    evidence: &'a BTreeMap<&'a str, Evidence<'a>>,
    incident: Incident<'a>,
}

impl PeerTables<'_> {
    /// The AS path of the best path of `prefix` at the process of `device`
    /// and `vrf`, from the rows of the prefix in the tables of each peer of
    /// a session of the twin with the process: the received table, and the
    /// accepted table when the import policy of the neighbour of the peer
    /// keeps the AS path.
    /// A session is a source only when the neighbour of the process has no
    /// `local-as`, no `remove-private-as` and an export policy that keeps
    /// the AS path (`keeps_as_path`), the neighbour of the peer has no
    /// `local-as`, and the session is an iBGP or an eBGP session. Over eBGP,
    /// the first AS of the row is the confederation ID or the AS of the
    /// process, and the AS path is the row without it. `None` when no row
    /// holds the prefix, a row gives no AS path, or 2 rows give different
    /// AS paths.
    fn peer_as_path(
        &self,
        device: &str,
        vrf: &str,
        prefix: Prefix,
        source: IpAddr,
    ) -> Option<PathProof> {
        use crate::bgp_routes::Direction;
        let p = &self.processes[*self.index.get(&(device.to_string(), vrf.to_string()))?];
        let mut found = None;
        let mut sources = BTreeSet::new();
        let mut export_witness: Option<Arc<rsim_routing::bgp::ExportWitness>> = None;
        let mut ambiguous = false;
        let mut observations = Vec::new();
        let af = family(prefix);
        for &(mine, far) in self.incident.get(&(device, vrf))? {
            let Some(out) = p.neighbors.get(&mine.neighbor) else {
                continue;
            };
            let kind = p.session_kind(out);
            let keeps = out
                .export_policy
                .as_deref()
                .is_none_or(|n| rsim_routing::bgp::keeps_as_path(&p.policy, n));
            if out.shutdown
                || !p.families(out).is_some_and(|fs| fs.contains(&af))
                || !keeps
                || out.local_as.is_some()
                || out.remove_private_as != rsim_routing::bgp::RemovePrivateAs::Off
                || !matches!(kind, SessionKind::Ebgp | SessionKind::Ibgp)
            {
                continue;
            }
            let Some(fp) = self
                .index
                .get(&(far.device.clone(), far.vrf.clone()))
                .map(|&i| &self.processes[i])
            else {
                continue;
            };
            let (Some(back), Some(x)) = (
                fp.neighbors.get(&far.neighbor),
                self.evidence.get(far.device.as_str()),
            ) else {
                continue;
            };
            let local_time = self.evidence.get(device)?.time;
            if x.time.snapshot != local_time.snapshot
                || back.local_as.is_some()
                || back.shutdown
                || !fp.families(back).is_some_and(|fs| fs.contains(&af))
            {
                continue;
            }
            let import_keeps = back
                .import_policy
                .as_deref()
                .is_none_or(|n| rsim_routing::bgp::keeps_as_path(&fp.policy, n));
            let own = p.confederation_id.unwrap_or(p.asn);
            for t in x.peer(&far.vrf, far.neighbor).iter().filter(|t| {
                t.table.complete()
                    && t.table.command_family() == af
                    && (t.table.direction == Direction::Received
                        || (t.table.direction == Direction::Accepted && import_keeps))
            }) {
                let rows = t.matching(prefix);
                if rows.is_empty() {
                    continue;
                }
                sources.extend(out.spans.iter().chain(&back.spans).cloned());
                let mut record = |process: &BgpProcess, name: Option<&str>| -> Arc<[String]> {
                    let Some(name) = name else {
                        return Arc::default();
                    };
                    let mut names = Vec::new();
                    rsim_routing::bgp::as_path_dependencies(&process.policy, name, |policy| {
                        names.push(policy.name.clone());
                        sources.extend(policy.spans.iter().cloned());
                        if let rsim_routing::bgp::PolicyBody::RouteMap(clauses) = &policy.body {
                            for clause in clauses {
                                sources.extend(clause.spans.iter().cloned());
                            }
                        }
                    });
                    names.into()
                };
                let export_policies = record(p, out.export_policy.as_deref());
                let import_policies = if t.table.direction == Direction::Accepted {
                    record(fp, back.import_policy.as_deref())
                } else {
                    Arc::default()
                };
                for r in rows {
                    if r.status.uncertain() {
                        return None;
                    }
                    let path = r.as_path.as_ref()?;
                    let candidate = match kind {
                        SessionKind::Ebgp => without_first(path, own)?,
                        _ => path.clone(),
                    };
                    if found.as_ref().is_some_and(|a| a != &candidate) {
                        return None;
                    }
                    observations.push(PathSource {
                        observed: (*r).clone(),
                        sender: Some(mine.clone()),
                        receiver: far.clone(),
                        time: x.time,
                        local_time,
                        export_policies: export_policies.clone(),
                        import_policies: import_policies.clone(),
                        direction: t.table.direction,
                    });
                    found = Some(candidate);
                    sources.insert(r.span.clone());
                    // This row proves transmission on this link only. Do not
                    // infer that the sender's community list was empty.
                    if kind == SessionKind::Ebgp
                        && out.export_policy.is_none()
                        && !out.send_community
                        && out.remote_as == fp.asn
                        && back.remote_as == p.asn
                        && rows.len() == 1
                        && r.best
                        && r.next_hop == Some(far.neighbor)
                    {
                        let witness = rsim_routing::bgp::ExportWitness {
                            key: RouteKey::unicast(prefix),
                            source,
                            sender: mine.clone(),
                            receiver: far.clone(),
                            receiver_as: fp.asn,
                            wire_path: path.clone(),
                        };
                        if let Some(previous) = &export_witness {
                            ambiguous |= **previous != witness;
                        } else {
                            export_witness = Some(Arc::new(witness));
                        }
                    }
                }
            }
        }
        Some(PathProof {
            rows: observations,
            path: found?,
            sources,
            export_witness: if ambiguous { None } else { export_witness },
        })
    }
}

/// `path` without its first AS when the path starts with an AS_SEQUENCE
/// whose first AS is `asn`, else `None`.
fn without_first(path: &AsPath, asn: Asn) -> Option<AsPath> {
    let mut out = path.clone();
    let first = out.segments.first_mut()?;
    if first.kind != rsim_routing::bgp::SegmentKind::Sequence || first.asns.first() != Some(&asn) {
        return None;
    }
    first.asns.remove(0);
    if first.asns.is_empty() {
        out.segments.remove(0);
    }
    Some(out)
}

fn apply_peer_ids(path: &mut BgpPath, ids: Option<&BTreeMap<Ipv4Addr, Vec<SourceSpan>>>) {
    let Some(ids) = ids.filter(|ids| !ids.is_empty() && path.peer.kind != SessionKind::Ibgp) else {
        return;
    };
    if ids.len() == 1 {
        path.peer.router_id = seed_router_id(path.peer.kind, ids.keys().next().copied());
    } else {
        path.set_peer_id_choices(ids.keys().copied().collect());
    }
    // A held path can already carry this observation.
    for span in ids.values().flatten() {
        if !path.spans.contains(span) {
            path.spans.push(span.clone());
        }
    }
}

/// The router ID of a seed from a neighbour of the session kind `kind`
/// with the router ID `collected` of the neighbour detail. An iBGP seed has
/// no router ID.
fn seed_router_id(kind: SessionKind, collected: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
    if kind == SessionKind::Ibgp {
        None
    } else {
        collected
    }
}

/// The distance of an unknown BGP candidate of a platform: its eBGP
/// distance.
pub fn unknown_distance(platform: Platform) -> u8 {
    platform.distance(Origin::Ebgp)
}

#[cfg(test)]
mod gap_tests;
#[cfg(test)]
mod med_tests;

#[cfg(test)]
mod tests {
    mod underlay;
    use super::*;
    use rsim_core::{FunctionId, InterfaceId};
    use rsim_functions::Fib;
    use rsim_functions::RouteNextHop;

    const OSPF: RouteKind = RouteKind::Learned(RouteProtocol::Ospf);

    #[test]
    fn local_networks_index_once_per_process_and_round() {
        use rsim_routing::bgp::Network;
        let statement = |key| Network {
            key,
            policy: None,
            spans: Vec::new(),
        };
        let key = |n: u32| RouteKey::unicast(format!("2001:db8:{n:x}::/48").parse().unwrap());
        let v4 = RouteKey::unicast("192.0.2.0/24".parse().unwrap());
        let mut statements: Vec<_> = (0..10000).map(|i| statement(key(i))).collect();
        statements.extend([statement(v4), statement(key(10))]);
        let mut index = LocalNetworks::default();
        #[cfg(feature = "routing-metrics")]
        crate::routing_metrics::take();
        for i in 0..10001 {
            assert_eq!(index.contains(&statements, key(i)), i < 10000);
        }
        assert!(index.contains(&statements, v4));
        #[cfg(feature = "routing-metrics")]
        {
            let work = crate::routing_metrics::take();
            assert_eq!(work.origin_lookups, 10002);
            assert_eq!(work.network_statements, 10002);
        }
        assert!(!LocalNetworks::default().contains(&[], v4));
        assert!(LocalNetworks::default().contains(&statements, v4));
        assert_eq!(statements.iter().filter(|n| n.key == key(10)).count(), 2);
    }

    #[test]
    fn search_notes_distinguish_incomplete_counts_from_no_solutions() {
        use rsim_routing::bgp::{ConvergenceKind, Routes};
        let result = BgpResult {
            routes: Routes::default(),
            groups: Vec::new(),
            affected: BTreeSet::new(),
            worst: ConvergenceKind::Unknown,
            events: [ConvergenceKind::Unknown, ConvergenceKind::NoConvergence]
                .into_iter()
                .enumerate()
                .map(|(group, result)| Event::Search {
                    group,
                    result,
                    outcomes: 0,
                    wheels: Vec::new(),
                })
                .collect(),
        };
        let mut notes = BTreeMap::new();
        event_notes(&result, &mut notes);
        assert!(notes["estate"][0].contains("count unavailable"));
        assert!(!notes["estate"][0].contains("0 stable outcomes"));
        assert!(notes["estate"][1].contains("0 stable outcomes"));
    }

    #[test]
    fn invalid_round_positions_are_reported_without_indexing_another_table() {
        use rsim_routing::bgp::{RouteAt, compute};
        let prefix = pfx("203.0.113.0/24");
        let input = one_external_winner(prefix);
        let tables = [(
            ("edge".into(), ROUTING_DEFAULT.into()),
            view(
                vec![connected("192.0.2.0/30", "peer")],
                &[],
                &["203.0.113.0/24"],
            ),
        )]
        .into();
        let mut result = compute(&input, &Igp { tables: &tables }).unwrap();
        result.events = vec![Event::Round {
            group: 0,
            round: 1,
            changed: BTreeSet::from([
                RouteAt {
                    process: u32::MAX,
                    key: 0,
                },
                RouteAt { process: 0, key: 0 },
            ]),
        }];
        let mut notes = BTreeMap::new();
        event_notes(&result, &mut notes);
        assert_eq!(
            notes,
            BTreeMap::from([
                (
                    "estate".to_string(),
                    vec![
                        "bgp group 0: round change unavailable, unknown BGP process index"
                            .to_string()
                    ]
                ),
                (
                    "edge".to_string(),
                    vec!["bgp group 0: 1 rounds with a change, 1 route changes".to_string()]
                ),
            ])
        );
    }

    #[test]
    fn report_keeps_proven_count_when_global_examples_are_abbreviated() {
        crate::cases::check!(
            report_keeps_proven_count_when_global_examples_are_abbreviated_case,
            report_distinguishes_stable_outcomes_from_synchronous_repetition,
        );
    }

    fn report_keeps_proven_count_when_global_examples_are_abbreviated_case() {
        use rsim_routing::bgp::{ConvergenceKind, GroupResult, Method, Outcome, PartResult};
        let keys = BTreeSet::from([RouteKey::unicast(pfx("192.0.2.0/24"))]);
        let mut group = GroupResult {
            keys: keys.clone(),
            convergence: Convergence::MultipleStableOutcomes { outcomes: vec![] },
            rounds: 2,
            fixed_point: true,
            used_observed: false,
            parts: vec![
                PartResult {
                    keys,
                    variables: 1,
                    method: Method::CompleteSearch,
                    steps: 4,
                    outcomes: 2,
                    convergence: ConvergenceKind::MultipleStableOutcomes,
                    observed: BTreeSet::new(),
                    forward_cycle: None,
                };
                5
            ],
        };
        let counts = |report: &str| {
            report
                .split(|c: char| !c.is_ascii_digit())
                .filter_map(|s| s.parse::<usize>().ok())
                .collect::<Vec<_>>()
        };
        assert_eq!(group.outcome_count(), Some(32));
        assert_eq!(counts(&describe(&group)), [32, 0]);
        group.convergence = Convergence::MultipleStableOutcomes {
            outcomes: vec![Outcome {
                routes: BTreeMap::new(),
            }],
        };
        assert_eq!(group.outcome_count(), Some(32));
        assert_eq!(counts(&describe(&group)), [32, 1]);
    }

    fn report_distinguishes_stable_outcomes_from_synchronous_repetition() {
        use rsim_routing::bgp::{ConvergenceKind, CycleWitness, GroupResult, Method, PartResult};
        let keys = BTreeSet::from([RouteKey::unicast(pfx("192.0.2.0/24"))]);
        let mut group = GroupResult {
            keys: keys.clone(),
            convergence: Convergence::MultipleStableOutcomes { outcomes: vec![] },
            rounds: 5,
            fixed_point: false,
            used_observed: false,
            parts: vec![PartResult {
                keys,
                variables: 3,
                method: Method::CompleteSearch,
                steps: 4,
                outcomes: 2,
                convergence: ConvergenceKind::MultipleStableOutcomes,
                observed: BTreeSet::new(),
                forward_cycle: Some(Box::new(CycleWitness {
                    first_round: 2,
                    length: 2,
                    changing: BTreeMap::new(),
                })),
            }],
        };
        assert_eq!(
            describe(&group),
            "multiple stable outcomes: 2, 0 examples, synchronous cycle of 2 rounds from round 2"
        );
        group.parts[0].forward_cycle = None;
        group.fixed_point = true;
        assert_eq!(describe(&group), "multiple stable outcomes: 2, 0 examples");
    }

    #[test]
    fn the_read_of_a_calculation_keeps_the_collected_selection() {
        let observed = rsim_routing::bgp::Observed {
            device: "r1".to_string(),
            vrf: "default".to_string(),
            key: rsim_routing::bgp::RouteKey::unicast(pfx("198.51.100.0/24")),
            peers: BTreeSet::from([ip("192.0.2.1")]),
            next_hops: BTreeSet::new(),
        };
        let b = BgpBuild {
            inactive_inputs: Default::default(),
            as_path_sources: Default::default(),
            input: BgpInput {
                processes: Vec::new(),
                sessions: Vec::new(),
                seeds: Vec::new(),
                igp_routes: Vec::new(),
                observed: vec![observed.clone()],
            },
            igp: BTreeMap::new(),
            result: None,
            vrfs: BTreeMap::new(),
            gaps: BTreeMap::new(),
            notes: BTreeMap::new(),
            installed: Rounds::new(),
            refused: Vec::new(),
            changed: Vec::new(),
            reads: Vec::new(),
        };
        assert_eq!(b.read(false).input.observed, vec![observed.clone()]);
        assert_eq!(b.read(true).input.observed, vec![observed]);
    }

    fn pfx(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn hop(i: &str, gw: Option<&str>) -> RouteNextHop {
        RouteNextHop {
            interface: InterfaceId::new(i),
            gateway: gw.map(ip),
            next: FunctionId::new("r1/next"),
        }
    }

    fn connected(p: &str, i: &str) -> Candidate {
        Candidate::new(
            pfx(p),
            0,
            Route::new(RouteKind::Connected, vec![hop(i, None)], Vec::new()),
        )
    }

    fn ospf(p: &str, gw: &str) -> Candidate {
        Candidate::new(
            pfx(p),
            110,
            Route::new(OSPF, vec![hop("eth1", Some(gw))], Vec::new()),
        )
    }

    fn static_via(p: &str, distance: u8, gw: &str) -> Candidate {
        Candidate::via(
            pfx(p),
            distance,
            RouteKind::Static,
            vec![ip(gw)],
            Vec::new(),
        )
    }

    fn static_on(p: &str, distance: u8, i: &str) -> Candidate {
        Candidate::new(
            pfx(p),
            distance,
            Route::new(RouteKind::Static, vec![hop(i, None)], Vec::new()),
        )
    }

    #[test]
    fn component_masks_preserve_platform_rules_for_static_ties_and_defaults() {
        let local = BTreeSet::from([pfx("::/0"), pfx("0.0.0.0/0"), pfx("192.0.2.0/24")]);
        let component = BTreeSet::from([
            pfx("192.0.2.0/24"),
            pfx("198.51.100.0/24"),
            pfx("203.0.113.0/24"),
            pfx("2001:db8:1::/48"),
            pfx("2001:db8:2::/48"),
        ]);
        let masks = local.union(&component).copied().collect();
        let mut held = Installed::default();
        held.metrics.insert(pfx("0.0.0.0/0"), 5);
        held.next_hops
            .insert(pfx("0.0.0.0/0"), BTreeSet::from([ip("192.0.2.1")]));
        for recursive in [false, true] {
            for distance in [1, 20, 200] {
                for platform in [
                    Platform::Iosxr,
                    Platform::Nxos,
                    Platform::FrrTraditional,
                    Platform::FrrDatacenter,
                ] {
                    let mut cands = vec![
                        connected("192.0.2.0/24", "eth0"),
                        static_on("198.51.100.0/24", distance, "eth1"),
                        static_on("::/0", distance, "eth2"),
                    ];
                    cands[1].route.spans.push(SourceSpan::line("edge", 3));
                    if recursive {
                        cands.push(static_via("192.0.2.7/32", 1, "203.0.113.1"));
                        cands.push(static_via("2001:db8:7::/48", 1, "2001:db8:8::1"));
                    }
                    let mut expected = IgpTable::new(cands, true, 20);
                    expected.platform = Some(platform);
                    let mut actual = expected.clone();
                    for state in [None, Some(&held), None] {
                        expected.install(&masks, state);
                        actual.install_component(&component, &local, state);
                        assert_eq!(actual, expected);
                        assert_eq!(
                            actual.routes[&pfx("192.0.2.0/24")].kind,
                            RouteKind::Connected
                        );
                        assert_eq!(
                            actual.resolve(ip("192.0.2.1")),
                            Resolution::Resolved { cost: 0 }
                        );
                        // This mask represents an unknown BGP candidate. At
                        // distance 20 its metric is unavailable to Zebra.
                        let static_wins = distance == 1
                            || (distance == 20
                                && matches!(platform, Platform::Nxos | Platform::Iosxr));
                        let winner = &actual.routes[&pfx("198.51.100.0/24")];
                        if static_wins {
                            assert_eq!(winner.kind, RouteKind::Static);
                            assert_eq!(winner.spans, [SourceSpan::line("edge", 3)]);
                            assert_eq!(
                                actual.resolve(ip("198.51.100.3")),
                                Resolution::Resolved { cost: 0 }
                            );
                        } else {
                            assert!(winner.unknown_reason().is_some());
                        }
                        assert_eq!(
                            actual.lookup(ip("10.0.0.1")).map(|x| x.0),
                            state.map(|_| pfx("0.0.0.0/0"))
                        );
                        assert_eq!(
                            actual.resolve(ip("10.0.0.1")),
                            Resolution::Unknown(
                                if state.is_some() {
                                    "cost of the bgp route 0.0.0.0/0 not known"
                                } else {
                                    "no computed route"
                                }
                                .into()
                            )
                        );
                        for addr in ["192.0.2.7", "203.0.113.1", "2001:db8:7::1", "10.0.0.1"] {
                            assert_eq!(actual.lookup(ip(addr)), expected.lookup(ip(addr)));
                        }
                    }
                    expected.install(&local, None);
                    actual.install_component(&BTreeSet::new(), &local, None);
                    assert!(actual.bgp_hops.is_empty());
                    assert!(actual.lookup(ip("203.0.113.1")).is_none());
                    assert_eq!(
                        actual.routes[&pfx("198.51.100.0/24")].kind,
                        RouteKind::Static
                    );
                    assert_eq!(
                        actual.resolve(ip("198.51.100.3")),
                        Resolution::Resolved { cost: 0 }
                    );
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    /// The IGP view of `cands` on IOS-XR with the OSPF metrics `metrics`,
    /// installed with the BGP prefixes `bgp` and the default routes.
    fn view(cands: Vec<Candidate>, metrics: &[(&str, u32)], bgp: &[&str]) -> IgpTable {
        view_with(cands, metrics, bgp, false)
    }

    fn view_with(
        cands: Vec<Candidate>,
        metrics: &[(&str, u32)],
        bgp: &[&str],
        through_default: bool,
    ) -> IgpTable {
        let mut t = IgpTable::new(cands, through_default, bgp_distance(Platform::Iosxr));
        t.ospf = metrics.iter().map(|(p, m)| (pfx(p), Ok(*m))).collect();
        let mut set: BTreeSet<Prefix> = bgp.iter().map(|p| pfx(p)).collect();
        set.insert(pfx("0.0.0.0/0"));
        set.insert(pfx("::/0"));
        t.install(&set, None);
        t
    }

    fn one_external_winner(prefix: Prefix) -> BgpInput {
        use rsim_routing::bgp::Neighbor;
        let mut origin = BgpProcess::new(
            "edge",
            ROUTING_DEFAULT,
            Some(Platform::Iosxr),
            Asn(65100),
            Ipv4Addr::new(192, 0, 2, 2),
        );
        let address = ip("192.0.2.1");
        let mut neighbor = Neighbor::new(address, Asn(64500));
        neighbor.activated.insert(Family::Ipv4Unicast);
        origin.neighbors.insert(address, neighbor);
        let peer = Peer {
            address: Some(address),
            asn: Asn(64500),
            router_id: Some(Ipv4Addr::new(192, 0, 2, 1)),
            kind: SessionKind::Ebgp,
        };
        let seed = Seed {
            device: "edge".into(),
            vrf: ROUTING_DEFAULT.into(),
            key: RouteKey::unicast(prefix),
            neighbor: address,
            path: BgpPath::new(peer, Some(address), AsPath::sequence(&[64500])),
            received: false,
        };
        BgpInput {
            processes: vec![origin],
            seeds: vec![seed],
            ..Default::default()
        }
    }

    #[test]
    fn a_valid_external_incumbent_survives_only_with_its_peer_and_unchanged_tied_path() {
        use rsim_routing::bgp::{
            Clause, Community, Network, PolicyBody, RoutePolicy, SetAction, compute,
        };
        let vrf = ROUTING_DEFAULT;
        let dest = "203.0.113.0/24";
        let independent = "198.51.100.0/24";
        let control = RouteKey::unicast(pfx(independent));
        let key = RouteKey::unicast(pfx(dest));
        let peer = |address, local, asn, subnet| {
            let mut n = Neighbor::new(ip(address), Asn(asn));
            n.local_address = Some(ip(local));
            n.subnet = PeerSubnet::Connected(pfx(subnet));
            n.send_community = true;
            n.activated.insert(Family::Ipv4Unicast);
            n
        };
        let mut edge = BgpProcess::new(
            "edge",
            vrf,
            Some(Platform::Nxos),
            Asn(65000),
            Ipv4Addr::new(192, 0, 2, 1),
        );
        let mut input = BgpInput::default();
        let mut links = Vec::new();
        let mut tables = BTreeMap::new();
        for (name, id, remote, local, subnet) in [
            ("a", 2, "10.1.0.2", "10.1.0.1", "10.1.0.0/30"),
            ("b", 3, "10.2.0.2", "10.2.0.1", "10.2.0.0/30"),
        ] {
            let asn = 65000 + u32::from(id);
            let mut sender = BgpProcess::new(
                name,
                vrf,
                Some(Platform::Nxos),
                Asn(asn),
                Ipv4Addr::new(192, 0, 2, id),
            );
            sender.networks.push(Network {
                key,
                policy: None,
                spans: Vec::new(),
            });
            let mut attached = vec![connected(subnet, "edge"), connected(dest, "lan")];
            if name == "a" {
                sender.networks.push(Network {
                    key: control,
                    policy: None,
                    spans: Vec::new(),
                });
                attached.push(connected(independent, "other"));
            }
            sender
                .neighbors
                .insert(ip(local), peer(local, remote, 65000, subnet));
            edge.neighbors
                .insert(ip(remote), peer(remote, local, asn, subnet));
            input
                .sessions
                .push(session("edge", vrf, ip(remote), name, vrf, ip(local)));
            input.processes.push(sender);
            links.push(connected(subnet, name));
            tables.insert(
                (name.into(), vrf.into()),
                view(attached, &[], &[dest, independent]),
            );
        }
        tables.insert(
            ("edge".into(), vrf.into()),
            view(links, &[], &[dest, independent]),
        );
        input.processes.push(edge);
        let selected = ip("10.2.0.2");
        let observation = Observed {
            device: "edge".into(),
            vrf: vrf.into(),
            key,
            peers: [selected].into(),
            next_hops: [selected].into(),
        };
        let mut snapshot = input.clone();
        snapshot.observed.push(observation.clone());
        let view = Igp { tables: &tables };
        let first = compute(&snapshot, &view).unwrap();
        let base = Read {
            igp: Arc::new(tables.clone()),
            result: Some(Computed {
                observed: snapshot.observed.clone(),
                result: Some(Arc::new(Ok(first))),
            }),
            input: snapshot,
        };
        let probe = compute(&input, &view).unwrap();
        let restored = observed::incumbents(&input, &tables, &base, &probe);
        assert_eq!(restored, [observation]);
        let mut confirmed = input.clone();
        confirmed.observed = restored;
        let check = compute(&confirmed, &view).unwrap();
        assert!(matches!(check.routes.route("edge", vrf, &key).as_deref(),
            Some(RouteState::Selected(s)) if s.best.next_hop == Some(selected)));
        let unaffected = check.routes.route("edge", vrf, &control).unwrap();
        assert!(
            matches!(&*unaffected, RouteState::Selected(s) if s.best.next_hop == Some(ip("10.1.0.2")))
        );
        let mut incomplete = probe.clone();
        for group in &mut incomplete.groups {
            if let Convergence::MultipleStableOutcomes { outcomes } = &mut group.convergence {
                outcomes.pop();
            }
        }
        assert!(observed::incumbents(&input, &tables, &base, &incomplete).is_empty());
        let mut edited = input.clone();
        edited.processes[2].options.compare_routerid = true;
        assert!(
            observed::incumbents(&edited, &tables, &base, &compute(&edited, &view).unwrap())
                .is_empty()
        );
        let mut withdrawn = input.clone();
        withdrawn.sessions.pop();
        let after = compute(&withdrawn, &view).unwrap();
        assert!(observed::incumbents(&withdrawn, &tables, &base, &after).is_empty());
        let winner = after.routes.route("edge", vrf, &key).unwrap();
        assert!(
            matches!(&*winner, RouteState::Selected(s) if s.best.next_hop == Some(ip("10.1.0.2")))
        );

        // A changed origin can leave the same receiver tied with the
        // same two addresses. The previous choice no longer proves it.
        let mut replaced = input;
        let sender = &mut replaced.processes[1];
        let mut clause = Clause::new(10, true);
        clause
            .sets
            .push(SetAction::CommunityAdd(vec![Community::new(65003, 1)]));
        sender.policy.policies.insert(
            "ADD".into(),
            RoutePolicy {
                name: "ADD".into(),
                body: PolicyBody::RouteMap(vec![clause]),
                spans: Vec::new(),
            },
        );
        sender.networks[0].policy = Some("ADD".into());
        let changed = compute(&replaced, &view).unwrap();
        assert!(matches!(
            changed.routes.route("edge", vrf, &key).as_deref(),
            Some(RouteState::Unknown(_))
        ));
        assert!(observed::incumbents(&replaced, &tables, &base, &changed).is_empty());
        for computed in [&probe, &after, &changed] {
            assert_eq!(
                computed.routes.route("edge", vrf, &control).unwrap(),
                unaffected
            );
        }
    }

    #[test]
    fn installed_projection_cannot_redistribute_an_unsupported_vrf_leak() {
        let dest = "203.0.113.64/26";
        let prefix = pfx(dest);
        let mut input = one_external_winner(prefix);
        let target = "65100:100".parse().unwrap();
        input.processes[0].targets.export = [target].into();
        let mut red = BgpProcess::new(
            "edge",
            "red",
            Some(Platform::Iosxr),
            Asn(65100),
            Ipv4Addr::new(192, 0, 2, 2),
        );
        red.targets.import = [target].into();
        input.processes.push(red);
        let default: Node = ("edge".into(), ROUTING_DEFAULT.into());
        let tenant: Node = ("edge".into(), "red".into());
        for overridden in [false, true] {
            let local = view(vec![connected("192.0.2.0/30", "peer")], &[], &[dest]);
            let cands = if overridden {
                vec![static_on(dest, 1, "primary")]
            } else {
                vec![]
            };
            let remote = view(cands, &[], &[dest]);
            let tables = [(default.clone(), local), (tenant.clone(), remote)].into();
            let result = rsim_routing::bgp::compute(&input, &Igp { tables: &tables }).unwrap();
            let candidates = rsim_routing::bgp::install_candidates(&result, &input.processes);
            let leak = &candidates[&tenant][0];
            assert!(
                leak.route
                    .unknown_reason()
                    .is_some_and(|s| s.contains("next hop in vrf"))
            );
            let outer = installed(
                &result,
                &input.processes,
                &tables,
                &BTreeMap::new(),
                &|_, _, _| None,
            );
            assert_eq!(outer[&default].routes.get(&prefix), Some(&false));
            if overridden {
                assert!(!outer.contains_key(&tenant));
            } else {
                let held = &outer[&tenant];
                assert!(held.unknown.contains(&prefix), "{held:?}");
                assert!(
                    held.routes.is_empty() && held.next_hops.is_empty() && held.metrics.is_empty()
                );
            }
        }
    }

    #[test]
    fn installed_projection_uses_zebra_10_7_1_ties_and_the_nxos_static_ranking_assumption() {
        let prefix = pfx("203.0.113.0/24");
        let node: Node = ("edge".into(), ROUTING_DEFAULT.into());
        for platform in [
            Platform::FrrTraditional,
            Platform::FrrDatacenter,
            Platform::Nxos,
        ] {
            for (metric, static_order, bgp_order, zebra) in [
                (0, None, None, Winner::Other),
                (30, None, None, Winner::Bgp),
                (20, None, None, Winner::Unknown),
                (20, Some(1), None, Winner::Unknown),
                (20, Some(1), Some(2), Winner::Other),
                (20, Some(2), Some(1), Winner::Bgp),
            ] {
                let mut input = one_external_winner(prefix);
                input.processes[0].platform = Some(platform);
                input.seeds[0].path.replace_med(Some(20));
                let mut fixed = static_on("203.0.113.0/24", 20, "static").with_metric(metric);
                fixed.rib_order = static_order;
                let mut table =
                    IgpTable::new(vec![connected("192.0.2.0/30", "peer"), fixed], false, 20);
                table.platform = Some(platform);
                table.install(&BTreeSet::from([prefix]), None);
                assert_eq!(table.plain_sources[&prefix].distance, 20);
                let tables = [(node.clone(), table)].into();
                let result = rsim_routing::bgp::compute(&input, &Igp { tables: &tables }).unwrap();
                let mut candidates =
                    rsim_routing::bgp::install_candidates(&result, &input.processes)
                        .remove(&node)
                        .unwrap();
                let [peer] = candidates.as_mut_slice() else {
                    panic!("expected one external BGP route")
                };
                assert_eq!(
                    (peer.prefix, peer.distance, peer.metric, peer.rib_order),
                    (prefix, 20, Some(20), None)
                );
                peer.rib_order = bgp_order;
                let vrf = VrfBgp {
                    candidates,
                    ..Default::default()
                };
                let vrfs = [(node.0.clone(), [(node.1.clone(), vrf)].into())].into();
                let outer = installed(&result, &input.processes, &tables, &vrfs, &|_, _, _| None);
                let installed = outer.get(&node);
                let expected = if platform == Platform::Nxos {
                    Winner::Other
                } else {
                    zebra
                };
                let case = format!(
                    "{platform:?} static metric {metric}, order {static_order:?}/{bgp_order:?}"
                );
                assert_eq!(
                    installed.is_some_and(|i| i.unknown.contains(&prefix)),
                    expected == Winner::Unknown,
                    "{case}"
                );
                assert_eq!(
                    installed.and_then(|i| i.routes.get(&prefix)).copied(),
                    (expected == Winner::Bgp).then_some(false),
                    "{case}"
                );
                assert_eq!(
                    installed.and_then(|i| i.next_hops.get(&prefix)).cloned(),
                    (expected == Winner::Bgp).then(|| BTreeSet::from([ip("192.0.2.1")])),
                    "{case}"
                );
            }
        }
    }

    #[test]
    fn installed_projection_distinguishes_static_and_aggregate_discards() {
        let prefix = pfx("203.0.113.0/24");
        let discard = |distance| {
            Candidate::new(
                prefix,
                distance,
                Route::new(RouteKind::Null, vec![], vec![]),
            )
        };
        let mut table = view(vec![discard(100)], &[], &[]);
        // Exercise the fallback after the plain source became unavailable.
        table.plain_sources.remove(&prefix);
        for distance in [20, 100, 200] {
            let vrf = VrfBgp {
                candidates: vec![discard(distance)],
                ..Default::default()
            };
            let winner = combined_winners(&table, &vrf)[&prefix];
            assert!(
                matches!(
                    (distance, winner),
                    (20, Winner::Bgp) | (100, Winner::Unknown) | (200, Winner::Other)
                ),
                "{distance}"
            );
        }
    }

    #[test]
    fn installed_projection_keeps_an_unsettled_static_competitor_uncertain() {
        use rsim_routing::install::PASSES;
        let dest = format!("10.0.{PASSES}.0/24");
        let prefix = pfx(&dest);
        let input = one_external_winner(prefix);
        let node: Node = ("edge".into(), ROUTING_DEFAULT.into());
        for distance in [1, 250] {
            let mut cands = vec![
                connected("192.0.2.0/30", "peer"),
                connected("10.0.0.0/24", "far"),
            ];
            for i in 1..=PASSES {
                cands.push(static_via(
                    &format!("10.0.{i}.0/24"),
                    distance,
                    &format!("10.0.{}.1", i - 1),
                ));
            }
            let table = view(cands.clone(), &[], &[&dest]);
            assert!(table.plain[&prefix].unknown_reason().is_some());
            assert!(!table.plain_sources.contains_key(&prefix));
            let tables = [(node.clone(), table)].into();
            let result = rsim_routing::bgp::compute(&input, &Igp { tables: &tables }).unwrap();
            let mut candidates = rsim_routing::bgp::install_candidates(&result, &input.processes);
            cands.extend_from_slice(&candidates[&node]);
            let vrf = VrfBgp {
                candidates: candidates.remove(&node).unwrap(),
                ..Default::default()
            };
            let vrfs = [(node.0.clone(), [(node.1.clone(), vrf)].into())].into();
            let combined = rsim_routing::install(cands, false).get(&prefix).unwrap();
            let outer = installed(&result, &input.processes, &tables, &vrfs, &|_, _, _| None);
            if distance == 1 {
                assert!(combined.unknown_reason().is_some());
                assert!(
                    outer
                        .get(&node)
                        .is_some_and(|v| v.unknown.contains(&prefix)),
                    "{outer:?}"
                );
            } else {
                assert_eq!(combined.kind, BGP);
                assert_eq!(combined.next_hops(), [hop("peer", Some("192.0.2.1"))]);
                assert_eq!(
                    outer.get(&node).and_then(|v| v.routes.get(&prefix)),
                    Some(&false)
                );
            }
        }
    }

    #[test]
    fn a_failed_bgp_calculation_does_not_withdraw_the_previous_routes() {
        let process = BgpProcess::new(
            "r1",
            ROUTING_DEFAULT,
            Some(Platform::Iosxe),
            Asn(65001),
            Ipv4Addr::new(192, 0, 2, 1),
        );
        let known = pfx("203.0.113.0/25");
        let previous = pfx("203.0.113.128/25");
        let node = ("r1".to_string(), ROUTING_DEFAULT.to_string());
        let device = DeviceInput {
            observation: Default::default(),
            platform: Platform::Iosxe,
            // Deliberately induce InputError::DuplicateProcess at the
            // calculation boundary, independent of the vendor reader.
            bgp: DeviceBgp {
                processes: vec![process.clone(), process],
                gaps: vec![],
            },
            igp: BTreeMap::from([(node.1.clone(), IgpTable::new(vec![], false, 20))]),
            collected: vec![CollectedBgp::new(node.1.clone(), known)],
            evpn_next_hop: None,
            evpn_hosts: vec![],
            tables: vec![],
            router_ids: BTreeMap::new(),
        };
        let before = Rounds::from([(
            node.clone(),
            Installed {
                routes: [(previous, false)].into(),
                ..Default::default()
            },
        )]);
        let result = build(
            &[(node.0.clone(), device)].into(),
            &BTreeMap::new(),
            &before,
            None,
            None,
        );
        assert!(matches!(result.result.as_deref(), Some(Err(_))));
        let routes = &result.vrfs[&node.0][&node.1].candidates;
        for prefix in [known, previous] {
            assert!(result.installed[&node].unknown.contains(&prefix));
            assert!(routes.iter().any(|c| {
                c.prefix == prefix
                    && c.route
                        .unknown_reason()
                        .is_some_and(|s| s.contains("bgp calculation not run"))
            }));
        }
    }

    #[test]
    fn ospf_redistribution_keeps_a_gap_over_a_floating_static() {
        use rsim_routing::bgp::{RedistSource, Redistribution};
        let prefix = pfx("10.9.0.0/16");
        let mut process = BgpProcess::new(
            "r1",
            ROUTING_DEFAULT,
            Some(Platform::Iosxe),
            Asn(65001),
            Ipv4Addr::new(192, 0, 2, 1),
        );
        process.redistributions.push(Redistribution {
            family: Family::Ipv4Unicast,
            source: RedistSource::Ospf(Some("1".into())),
            ospf_match: None,
            policy: None,
            metric: None,
            spans: Vec::new(),
        });
        for gap in [false, true] {
            let mut table = IgpTable::new(
                vec![static_on("10.9.0.0/16", 200, "eth1")],
                false,
                bgp_distance(Platform::Iosxe),
            );
            if gap {
                table
                    .gap_prefixes
                    .insert(prefix, "missing external LSA".into());
            }
            let device = DeviceInput {
                observation: Default::default(),
                platform: Platform::Iosxe,
                bgp: DeviceBgp {
                    processes: vec![process.clone()],
                    gaps: vec![],
                },
                igp: BTreeMap::from([(ROUTING_DEFAULT.into(), table)]),
                collected: vec![],
                evpn_next_hop: None,
                evpn_hosts: vec![],
                tables: vec![],
                router_ids: BTreeMap::new(),
            };
            let built = build(
                &BTreeMap::from([("r1".into(), device)]),
                &BTreeMap::new(),
                &Rounds::new(),
                None,
                None,
            );
            let result = built.result.as_deref().unwrap().as_ref().unwrap();
            let state = result
                .routes
                .route("r1", ROUTING_DEFAULT, &RouteKey::unicast(prefix))
                .map(|r| r.into_owned());
            if gap {
                assert!(matches!(state, Some(RouteState::Unknown(_))), "{state:?}");
            } else {
                assert!(state.is_none(), "{state:?}");
            }
        }
    }

    #[test]
    fn a_discard_static_route_is_a_static_route_of_a_redistribution() {
        let t = view(Vec::new(), &[], &[]);
        let null = Route::new(RouteKind::Null, Vec::new(), Vec::new());
        let r = igp_route("r1", "default", &t, pfx("203.0.113.0/24"), &null).unwrap();
        assert_eq!((r.source, r.unknown), (IgpSource::Static, None));
    }

    fn unknown(r: Resolution) -> bool {
        matches!(r, Resolution::Unknown(_))
    }

    #[test]
    fn a_session_that_the_base_does_not_have_needs_a_known_route_of_its_peer() {
        // 198.51.100.9 has no route, and the OSPF route of 192.0.2.9 has no
        // metric.
        let t = || {
            view(
                vec![
                    connected("192.0.2.0/30", "eth1"),
                    ospf("192.0.2.9/32", "192.0.2.2"),
                ],
                &[],
                &[],
            )
        };
        let (base, now) = (t(), t());
        let state =
            |peer: &str, was_up: bool| transport(Some(&base), Some(&now), ip(peer), false, was_up);
        assert_eq!(state("198.51.100.9", true), Transport::Up);
        assert_eq!(state("198.51.100.9", false), Transport::Down);
        assert_eq!(state("192.0.2.9", true), Transport::Up);
        assert_eq!(
            state("192.0.2.9", false),
            Transport::Unknown("no OSPF metric of route 192.0.2.9/32".into())
        );
        assert_eq!(state("192.0.2.2", false), Transport::Up);
        // A VRF with no route table.
        let none = "no computed route table of the VRF";
        assert_eq!(
            transport(None, None, ip("192.0.2.2"), false, true),
            Transport::Up
        );
        assert_eq!(
            transport(None, None, ip("192.0.2.2"), false, false),
            Transport::Unknown(none.into())
        );
        assert_eq!(
            transport(None, Some(&now), ip("192.0.2.2"), false, true),
            Transport::Unknown(none.into())
        );
    }

    #[test]
    fn a_bgp_prefix_over_a_floating_static_and_a_static_that_does_not_resolve_is_unknown() {
        let cands = vec![
            connected("192.0.2.0/30", "eth1"),
            static_on("10.1.0.0/16", 250, "eth1"),
            static_via("10.1.0.0/16", 1, "198.51.100.99"),
        ];
        let t = view(cands.clone(), &[], &["10.1.0.0/16"]);
        assert!(unknown(t.resolve(ip("10.1.2.3"))));
        // With no BGP prefix, the floating static route installs.
        let t = view(cands, &[], &[]);
        assert_eq!(t.resolve(ip("10.1.2.3")), Resolution::Resolved { cost: 0 });
    }

    #[test]
    fn a_recursive_static_route_through_a_bgp_prefix_is_unknown() {
        let cands = vec![
            connected("192.0.2.0/30", "eth1"),
            ospf("10.2.0.0/15", "192.0.2.2"),
            static_via("10.3.0.0/16", 1, "10.9.0.1"),
            static_via("10.9.0.0/16", 1, "198.51.100.1"),
        ];
        let t = view(cands, &[("10.2.0.0/15", 50)], &["198.51.100.0/24"]);
        assert!(unknown(t.resolve(ip("10.3.0.1"))));
        assert_eq!(t.resolve(ip("10.2.0.1")), Resolution::Resolved { cost: 50 });
    }

    #[test]
    fn default_resolution_separates_bgp_eligibility_from_session_transport() {
        use rsim_routing::{DefaultRules, ThroughDefault::*};
        for (prefix, peer) in [("0.0.0.0/0", "198.51.100.9"), ("::/0", "2001:db8:20::9")] {
            let addr = ip(peer);
            let make = |other, specific| {
                let mut cands = vec![static_on(prefix, 1, "eth0")];
                if specific {
                    cands.push(static_on(&Prefix::host(addr).to_string(), 1, "eth1"));
                }
                let mut t = IgpTable::new(
                    cands,
                    DefaultRules {
                        other,
                        ..DefaultRules::default()
                    },
                    20,
                );
                t.install(&BTreeSet::new(), None);
                t
            };
            for rule in [
                Resolves,
                DoesNotResolve,
                NotKnown,
                ByFamily {
                    ipv4: Some(true),
                    ipv6: Some(false),
                },
                ByFamily {
                    ipv4: Some(false),
                    ipv6: Some(true),
                },
            ] {
                let before = make(rule, true);
                let now = make(rule, false);
                assert_eq!(before.resolve(addr), Resolution::Resolved { cost: 0 });
                let got = now.resolve(addr);
                match rule {
                    Resolves => assert_eq!(got, Resolution::Resolved { cost: 0 }),
                    DoesNotResolve => assert_eq!(got, Resolution::Unresolved),
                    ByFamily { ipv4, ipv6 } => {
                        let permitted = if addr.is_ipv4() { ipv4 } else { ipv6 }.unwrap();
                        assert_eq!(
                            got,
                            if permitted {
                                Resolution::Resolved { cost: 0 }
                            } else {
                                Resolution::Unresolved
                            }
                        );
                    }
                    NotKnown => assert!(
                        matches!(got,Resolution::Unknown(ref why) if why.contains("default")),
                        "{got:?}"
                    ),
                }
                assert_eq!(
                    transport(Some(&before), Some(&now), addr, false, true),
                    Transport::Up
                );
                assert_eq!(
                    transport(None, Some(&now), addr, false, false),
                    Transport::Up
                );
                let mut incomplete = now;
                incomplete
                    .incomplete
                    .insert(addr.is_ipv4(), "OSPF not collected".into());
                assert!(
                    matches!(incomplete.resolve(addr),Resolution::Unknown(why) if why.contains("OSPF"))
                );
            }
        }
    }
    #[test]
    fn a_static_route_whose_gateway_is_only_under_a_bgp_default_route_is_unknown() {
        let cands = vec![
            connected("192.0.2.0/30", "eth1"),
            static_via("10.5.0.0/16", 1, "198.51.100.7"),
        ];
        let t = view_with(cands.clone(), &[], &[], true);
        assert!(unknown(t.resolve(ip("10.5.0.1"))));
        assert!(t.routes.contains_key(&pfx("10.5.0.0/16")));
        // With no resolution through a default route, the static route is
        // not installed.
        let t = view_with(cands, &[], &[], false);
        assert!(!t.routes.contains_key(&pfx("10.5.0.0/16")));
    }

    #[test]
    fn a_connected_route_and_an_ospf_route_longer_than_the_bgp_prefixes_resolve() {
        crate::cases::check!(
            a_connected_route_and_an_ospf_route_longer_than_the_bgp_prefixes_resolve_case,
            a_floating_static_route_leaves_the_ospf_route_and_its_metric,
        );
    }

    fn a_connected_route_and_an_ospf_route_longer_than_the_bgp_prefixes_resolve_case() {
        let cands = vec![
            connected("192.0.2.0/30", "eth1"),
            ospf("10.6.0.1/32", "192.0.2.2"),
        ];
        let t = view(
            cands,
            &[("10.6.0.1/32", 30)],
            &["192.0.2.0/30", "10.6.0.0/16"],
        );
        assert_eq!(t.resolve(ip("192.0.2.2")), Resolution::Resolved { cost: 0 });
        assert_eq!(t.resolve(ip("10.6.0.1")), Resolution::Resolved { cost: 30 });
        assert!(unknown(t.resolve(ip("10.6.0.2"))));
    }

    fn a_floating_static_route_leaves_the_ospf_route_and_its_metric() {
        let cands = vec![
            connected("192.0.2.0/30", "eth1"),
            static_on("10.1.0.0/16", 250, "eth0"),
            ospf("10.1.0.0/16", "192.0.2.2"),
        ];
        let t = view(cands, &[("10.1.0.0/16", 30)], &[]);
        assert_eq!(t.resolve(ip("10.1.2.3")), Resolution::Resolved { cost: 30 });
    }

    #[test]
    fn a_static_route_whose_next_hop_does_not_resolve_is_not_in_the_view() {
        let cands = vec![
            connected("192.0.2.0/30", "eth1"),
            static_via("10.2.0.0/16", 1, "198.51.100.99"),
            ospf("10.2.0.0/16", "192.0.2.2"),
        ];
        let t = view(cands, &[("10.2.0.0/16", 20)], &[]);
        assert_eq!(t.resolve(ip("10.2.0.1")), Resolution::Resolved { cost: 20 });
        let t = view(
            vec![
                connected("192.0.2.0/30", "eth1"),
                static_via("10.2.0.0/16", 1, "198.51.100.99"),
            ],
            &[],
            &[],
        );
        assert!(unknown(t.resolve(ip("10.2.0.1"))));
        assert_eq!(t.has_route(pfx("10.2.0.0/16")), Some(false));
    }

    #[test]
    fn an_ospf_version_not_computed_in_full_leaves_only_the_connected_and_local_routes() {
        let cands = vec![
            connected("192.0.2.0/30", "eth1"),
            static_on("10.0.0.0/16", 1, "eth1"),
        ];
        let mut t = view(cands, &[], &[]);
        assert_eq!(t.resolve(ip("10.0.1.1")), Resolution::Resolved { cost: 0 });
        assert_eq!(t.has_route(pfx("10.0.0.0/16")), Some(true));
        t.incomplete
            .insert(true, "ospfv2 database not read in full".to_string());
        assert_eq!(
            t.resolve(ip("10.0.1.1")),
            Resolution::Unknown("ospfv2 database not read in full".to_string())
        );
        assert_eq!(t.resolve(ip("192.0.2.2")), Resolution::Resolved { cost: 0 });
        assert_eq!(t.has_route(pfx("10.0.0.0/16")), None);
        assert_eq!(t.has_route(pfx("10.9.0.0/16")), None);
        assert_eq!(t.has_route(pfx("192.0.2.0/30")), Some(true));
    }

    #[test]
    fn a_local_host_route_makes_its_address_an_address_of_the_device() {
        let local = Candidate::new(
            pfx("192.0.2.1/32"),
            0,
            Route::new(RouteKind::Local, Vec::new(), Vec::new()),
        );
        let t = view(vec![connected("192.0.2.0/30", "eth1"), local], &[], &[]);
        assert!(t.owns(ip("192.0.2.1")));
        assert!(!t.owns(ip("192.0.2.2")));
        let tables = BTreeMap::from([(("r1".to_string(), "default".to_string()), t)]);
        let igp = Igp { tables: &tables };
        assert!(igp.owns("r1", "default", ip("192.0.2.1")));
        assert!(!igp.owns("r1", "blue", ip("192.0.2.1")));
    }

    #[test]
    fn a_gap_of_known_prefixes_makes_only_the_lookups_of_those_prefixes_unknown() {
        let cands = vec![
            connected("192.0.2.0/30", "eth1"),
            ospf("10.0.0.0/16", "192.0.2.2"),
        ];
        let mut t = view(cands, &[("10.0.0.0/16", 20)], &[]);
        let why = "ospfv2 database gap: an external LSA is left out";
        t.gap_prefixes.insert(pfx("10.0.5.0/24"), why.to_string());
        assert_eq!(t.resolve(ip("10.0.1.1")), Resolution::Resolved { cost: 20 });
        assert_eq!(
            t.resolve(ip("10.0.5.1")),
            Resolution::Unknown(format!("route 10.0.5.0/24 unknown: {why}"))
        );
        assert_eq!(t.resolve(ip("192.0.2.2")), Resolution::Resolved { cost: 0 });
        assert_eq!(t.has_route(pfx("10.0.0.0/16")), Some(true));
        assert_eq!(t.has_route(pfx("10.0.5.0/24")), None);
        assert_eq!(t.has_route(pfx("10.0.6.0/24")), Some(false));
    }

    #[test]
    fn transport_distinguishes_a_missing_import_from_proven_absence() {
        use rsim_routing::ospf::ImportRange;
        let mut table = IgpTable::new(vec![static_on("10.1.0.128/25", 1, "eth0")], false, 20);
        table.install(&BTreeSet::new(), None);
        let base = table.clone();
        let peer = ip("10.1.0.1");
        assert!(base.no_route(peer));
        table.import_ranges = vec![ImportRange {
            prefix: pfx("10.1.0.0/16"),
            min_len: 20,
            max_len: 24,
            reason: "missing alternatives".into(),
            spans: vec![SourceSpan::line("export", 3)].into(),
        }]
        .into();
        let state = |addr| transport(Some(&base), Some(&table), addr, true, false);
        assert!(!table.no_route(peer));
        assert!(
            matches!(state(peer), Transport::Unknown(why) if why.contains("missing alternatives"))
        );
        assert_eq!(state(ip("10.1.0.129")), Transport::Up);
        assert_eq!(state(ip("10.2.0.1")), Transport::Down);
        assert_eq!(state(ip("2001:db8::1")), Transport::Down);
        for len in 0..=32 {
            let prefix = Prefix::new(peer, len);
            assert_eq!(
                table.has_route(prefix),
                (!(20..=24).contains(&len)).then_some(false)
            );
        }
    }

    #[test]
    fn the_route_of_a_network_statement_has_the_igp_metric_of_its_kind() {
        crate::cases::check!(
            the_route_of_a_network_statement_has_the_igp_metric_of_its_kind_case,
            a_bgp_prefix_does_not_count_for_the_route_of_a_network_statement,
        );
    }

    fn the_route_of_a_network_statement_has_the_igp_metric_of_its_kind_case() {
        let t = view(
            vec![
                connected("192.0.2.0/30", "eth1"),
                ospf("10.1.0.0/16", "192.0.2.2"),
                ospf("10.2.0.0/16", "192.0.2.2"),
            ],
            &[("10.1.0.0/16", 20)],
            &[],
        );
        let route = |p: &str| t.network_route(pfx(p));
        assert_eq!(
            route("192.0.2.0/30"),
            NetworkRoute::Present { metric: Some(0) }
        );
        assert_eq!(
            route("10.1.0.0/16"),
            NetworkRoute::Present { metric: Some(20) }
        );
        assert_eq!(route("10.2.0.0/16"), NetworkRoute::Present { metric: None });
        assert_eq!(route("10.3.0.0/16"), NetworkRoute::Absent);
    }

    fn a_bgp_prefix_does_not_count_for_the_route_of_a_network_statement() {
        let t = view(
            vec![connected("192.0.2.0/30", "eth1")],
            &[],
            &["10.7.0.0/16"],
        );
        assert_eq!(t.has_route(pfx("10.7.0.0/16")), Some(false));
    }

    /// The candidates of the collected routes `routes` of the table
    /// `collected` with `cands`, on IOS-XR.
    fn with_collected(
        cands: Vec<Candidate>,
        routes: &BTreeMap<Prefix, rsim_guard::CollectedRoute>,
        collected: &Fib,
    ) -> IgpTable {
        let r = crate::guard::igp(cands, routes, collected, Platform::Iosxr, false);
        let mut t = IgpTable::new(r.cands, r.through_default, bgp_distance(Platform::Iosxr));
        t.install(&BTreeSet::new(), None);
        t
    }

    #[test]
    fn a_collected_ospf_route_that_is_not_computed_inside_a_connected_route_is_unknown() {
        let lo = pfx("10.0.5.5/32");
        let mut collected = Fib::new();
        collected.insert(
            lo,
            Route::new(OSPF, vec![hop("eth1", Some("10.0.0.2"))], Vec::new()),
        );
        let routes = BTreeMap::from([(
            lo,
            rsim_guard::CollectedRoute {
                protocol: "ospf".to_string(),
                class: Class::NotComputed("ospfv2 database not read in full".to_string()),
                distance: None,
            },
        )]);
        let cands = || vec![connected("10.0.0.0/16", "eth1")];
        assert!(unknown(
            with_collected(cands(), &routes, &collected).resolve(ip("10.0.5.5"))
        ));
        assert_eq!(
            with_collected(cands(), &BTreeMap::new(), &collected).resolve(ip("10.0.5.5")),
            Resolution::Resolved { cost: 0 }
        );
    }

    #[test]
    fn a_collected_route_of_a_protocol_not_modelled_hides_the_ospf_route() {
        let p = pfx("10.4.0.0/16");
        let mut collected = Fib::new();
        collected.insert(
            p,
            Route::new(
                RouteKind::Learned(RouteProtocol::Isis),
                vec![hop("eth1", Some("192.0.2.2"))],
                Vec::new(),
            ),
        );
        let routes = BTreeMap::from([(
            p,
            rsim_guard::CollectedRoute {
                protocol: "isis".to_string(),
                class: Class::NotComputed("isis not computed".to_string()),
                distance: None,
            },
        )]);
        let cands = || {
            vec![
                connected("192.0.2.0/30", "eth1"),
                ospf("10.4.0.0/16", "192.0.2.2"),
            ]
        };
        let mut t = with_collected(cands(), &routes, &collected);
        t.ospf.insert(p, Ok(30));
        let blocked = t.resolve(ip("10.4.0.1"));
        assert!(
            matches!(&blocked, Resolution::Unknown(cause) if cause.contains("isis not computed")),
            "{blocked:?}"
        );
        let mut clear = with_collected(cands(), &BTreeMap::new(), &Fib::new());
        clear.ospf.insert(p, Ok(30));
        assert_eq!(
            clear.resolve(ip("10.4.0.1")),
            Resolution::Resolved { cost: 30 }
        );
    }

    #[test]
    fn indexed_peer_rows_preserve_provenance_and_coverage() {
        use crate::bgp::Outcome;
        let peer = ip("203.0.113.2");
        for count in [1_000u32, 10_000, 100_000] {
            let prefix = |n: u32| Prefix::host(IpAddr::V4(Ipv4Addr::from(0x0a000000 + n)));
            let row = |i: u32| PathRow {
                unread_as_path: None,
                status: Default::default(),
                prefix: prefix(i),
                next_hop: None,
                as_path: None,
                origin: None,
                med: None,
                med_absent: false,
                path_number: None,
                local_pref: None,
                weight: None,
                communities: None,
                best: false,
                span: SourceSpan::new("table", i, i + 1),
            };
            let mut rows: Vec<_> = (0..count).rev().map(row).collect();
            let mut duplicate = row(count);
            duplicate.prefix = prefix(0);
            rows.push(duplicate);
            let mut tables = [Table {
                vrf: "blue".into(),
                peer,
                direction: Direction::Received,
                outcome: Outcome::Complete,
                detail: None,
                rows,
            }];
            let mut through: Vec<_> = (0..count).map(prefix).collect();
            let index = Evidence::new(&tables);
            let source =
                |prefixes: &[Prefix]| index.source("blue", peer, Direction::Received, prefixes);
            assert_eq!(source(&through).unwrap(), &tables[0]);
            let indexed = &index.peer("blue", peer)[0];
            assert_eq!(
                indexed.matching(prefix(0)),
                [
                    &tables[0].rows[count as usize - 1],
                    &tables[0].rows[count as usize]
                ]
            );
            through.push(prefix(count));
            assert!(source(&through).is_none());
            through.pop();
            tables[0].outcome = Outcome::Partial;
            assert!(
                Evidence::new(&tables)
                    .source("blue", peer, Direction::Received, &through)
                    .is_none()
            );
        }
    }

    #[test]
    fn received_coverage_includes_nonwinning_accepted_prefixes() {
        crate::cases::check!(
            received_coverage_includes_nonwinning_accepted_prefixes_case,
            partial_accepted_rows_contradict_empty_received_coverage_in_either_order,
        );
    }

    fn received_coverage_includes_nonwinning_accepted_prefixes_case() {
        use crate::bgp::Answer;
        use crate::bgp_table::{HEADER, print_row};
        let peer = ip("192.0.2.6");
        let row = print_row(" *", "203.0.113.0/24", "192.0.2.6", "0", "", "0", "64500 i");
        for (received, accepted, usable) in [
            ("", row.as_str(), false),
            ("", "", true),
            (row.as_str(), row.as_str(), true),
        ] {
            let body = format!(
                "NEIGHBOR: default {peer} received-routes\n{HEADER}\n{received}\nProcessed {n} prefixes, {n} paths\nNEIGHBOR: default {peer} routes\n{HEADER}\n{accepted}\nProcessed {m} prefixes, {m} paths\n",
                n = usize::from(!received.is_empty()),
                m = usize::from(!accepted.is_empty()),
            );
            let tables = crate::bgp_routes::read("iosxr", Answer::Fresh(body.as_bytes(), "routes"));
            let evidence = Evidence::new(&tables);
            assert_eq!(
                evidence
                    .source("default", peer, Direction::Received, &[])
                    .is_some(),
                usable
            );
            let backup = evidence
                .source("default", peer, Direction::Accepted, &[])
                .unwrap();
            assert_eq!(backup.rows.len(), usize::from(!accepted.is_empty()));
        }
    }

    fn partial_accepted_rows_contradict_empty_received_coverage_in_either_order() {
        use crate::bgp::{Answer, Outcome};
        use crate::bgp_table::{HEADER, print_row};
        let peer = ip("192.0.2.6");
        let row = print_row(
            " *",
            "198.51.100.128/25",
            "192.0.2.6",
            "0",
            "",
            "0",
            "64500 i",
        );
        let cut = " *>  203.0.113.0/24";
        for rows in [format!("{row}\n{cut}"), format!("{cut}\n{row}")] {
            let body = format!(
                "NEIGHBOR: default {peer} received-routes\n{HEADER}\nTotal number of prefixes 0\nNEIGHBOR: default {peer} routes\n{HEADER}\n{rows}\n"
            );
            let tables = crate::bgp_routes::read("iosxe", Answer::Fresh(body.as_bytes(), "routes"));
            assert_eq!(tables[0].outcome, Outcome::CompleteEmpty);
            assert_eq!(tables[1].outcome, Outcome::Partial);
            assert!(!tables[1].rows[0].best);
            let evidence = Evidence::new(&tables);
            for direction in [Direction::Received, Direction::Accepted] {
                assert!(evidence.source("default", peer, direction, &[]).is_none());
            }
        }
    }

    #[test]
    fn held_proof_requires_the_original_advertisement_and_consensus() {
        use crate::bgp::Outcome;
        let peer = ip("203.0.113.2");
        let prefix = pfx("198.51.100.0/25");
        let row = PathRow {
            prefix,
            next_hop: Some(peer),
            as_path: Some(AsPath::sequence(&[64501])),
            unread_as_path: None,
            origin: None,
            med: None,
            med_absent: false,
            path_number: Some(1),
            local_pref: None,
            weight: None,
            communities: None,
            status: Default::default(),
            best: true,
            span: SourceSpan::new("peer", 2, 3),
        };
        let mut tables = [Table {
            vrf: "blue".into(),
            peer,
            direction: Direction::Received,
            outcome: Outcome::Complete,
            detail: None,
            rows: vec![row.clone()],
        }];
        let proof = Evidence::new(&tables)
            .row_proof("blue", peer, prefix, true, true)
            .unwrap()
            .unwrap();
        let source = &proof.rows[0];
        assert!(Evidence::new(&tables).retains(source, prefix));
        tables[0].rows[0].path_number = Some(2);
        assert!(!Evidence::new(&tables).retains(source, prefix));
        tables[0].rows[0] = row.clone();
        tables[0].rows.push(PathRow {
            as_path: Some(AsPath::sequence(&[64502])),
            span: SourceSpan::new("peer", 3, 4),
            ..row
        });
        assert!(!Evidence::new(&tables).retains(source, prefix));
    }

    #[test]
    fn contradictory_peer_rows_survive_direction_and_prefix_lookup() {
        use crate::bgp::Outcome;
        use crate::bgp_routes::{Direction, PathRow, Table};
        let peer = ip("203.0.113.2");
        let row = |line, asn| PathRow {
            unread_as_path: None,
            status: Default::default(),
            prefix: pfx("198.51.100.0/25"),
            next_hop: None,
            as_path: Some(AsPath::sequence(&[asn])),
            origin: None,
            med: None,
            med_absent: false,
            path_number: None,
            local_pref: None,
            weight: None,
            communities: None,
            best: false,
            span: SourceSpan::new("peer", line, line + 1),
        };
        let received = Table {
            vrf: "blue".into(),
            peer,
            direction: Direction::Received,
            outcome: Outcome::Partial,
            detail: None,
            rows: vec![row(2, 64501), row(4, 64502)],
        };
        let accepted = Table {
            direction: Direction::Accepted,
            outcome: Outcome::Complete,
            rows: vec![row(5, 64501)],
            ..received.clone()
        };
        let tables = [received, accepted];
        let prefix = tables[0].rows[0].prefix;
        assert_eq!(row_as_path(&tables, "blue", peer, prefix, true, true), None);
        assert_eq!(
            row_as_path(&tables, "blue", peer, prefix, false, true),
            Some(AsPath::sequence(&[64501]))
        );
        assert_eq!(
            row_as_path(&tables, "blue", peer, prefix, false, false),
            None
        );
        assert_eq!(row_as_path(&tables, "red", peer, prefix, false, true), None);
    }

    #[test]
    fn a_seed_takes_the_as_path_of_a_row_of_the_tables_of_its_neighbour() {
        use crate::bgp::Outcome;
        use crate::bgp_routes::{Direction, PathRow, Table};
        let row = |prefix: &str, as_path: Option<&[u32]>| PathRow {
            unread_as_path: None,
            status: Default::default(),
            prefix: pfx(prefix),
            next_hop: None,
            as_path: as_path.map(AsPath::sequence),
            origin: None,
            med: None,
            med_absent: false,
            path_number: None,
            local_pref: None,
            weight: None,
            communities: None,
            best: true,
            span: SourceSpan::new("n1/bgp_routes", 0, 1),
        };
        let table = |direction, outcome, rows| Table {
            vrf: "default".to_string(),
            peer: ip("203.0.113.2"),
            direction,
            outcome,
            detail: None,
            rows,
        };
        let tables = [
            table(
                Direction::Received,
                Outcome::Partial,
                vec![
                    row("198.51.100.0/25", Some(&[64499, 64511][..])),
                    row("198.51.100.128/25", Some(&[64499][..])),
                ],
            ),
            table(
                Direction::Accepted,
                Outcome::Complete,
                vec![
                    row("198.51.100.0/25", Some(&[64499, 64511][..])),
                    row("198.51.100.128/25", None),
                ],
            ),
        ];
        let got = |prefix: &str, received: bool, policy: bool| {
            row_as_path(
                &tables,
                "default",
                ip("203.0.113.2"),
                pfx(prefix),
                received,
                policy,
            )
        };
        let path = Some(AsPath::sequence(&[64499, 64511]));
        assert_eq!(got("198.51.100.0/25", false, false), path);
        assert_eq!(got("198.51.100.0/25", true, true), path);
        assert_eq!(
            got("198.51.100.128/25", true, true),
            Some(AsPath::sequence(&[64499]))
        );
        // The accepted row holds no AS path.
        assert_eq!(got("198.51.100.128/25", true, false), None);
        assert_eq!(got("198.51.100.128/25", false, true), None);
        assert_eq!(got("203.0.113.0/24", true, false), None);
        let other = row_as_path(
            &tables,
            "RED",
            ip("203.0.113.2"),
            pfx("198.51.100.0/25"),
            true,
            false,
        );
        assert_eq!(other, None);
    }

    #[test]
    fn the_first_as_of_a_row_of_a_peer_is_removed_only_when_it_is_the_as_of_the_sender() {
        let path = AsPath::sequence(&[64510, 64999]);
        assert_eq!(
            without_first(&path, Asn(64510)),
            Some(AsPath::sequence(&[64999]))
        );
        assert_eq!(
            without_first(&AsPath::sequence(&[64510]), Asn(64510)),
            Some(AsPath::default())
        );
        assert_eq!(without_first(&path, Asn(64999)), None);
        assert_eq!(without_first(&AsPath::default(), Asn(64510)), None);
    }

    #[test]
    fn an_ibgp_seed_has_no_router_id() {
        let id = Some("198.51.100.1".parse::<Ipv4Addr>().unwrap());
        assert_eq!(seed_router_id(SessionKind::Ibgp, id), None);
        assert_eq!(seed_router_id(SessionKind::Ebgp, id), id);
    }

    /// The view of `cands` with the BGP routes `held` of the round before:
    /// each a prefix, its next hops and its MED, `None` for a route with no
    /// entry in [`Installed::metrics`].
    fn view_over(cands: Vec<Candidate>, held: &[(&str, &[&str], Option<u32>)]) -> IgpTable {
        let mut before = Installed::default();
        for (p, hops, med) in held {
            before.routes.insert(pfx(p), false);
            before
                .next_hops
                .insert(pfx(p), hops.iter().map(|h| ip(h)).collect());
            if let Some(m) = med {
                before.metrics.insert(pfx(p), *m);
            }
        }
        let mut t = IgpTable::new(cands, false, bgp_distance(Platform::Nxos));
        t.ospf = BTreeMap::from([(pfx("192.0.2.64/26"), Ok(7))]);
        let set: BTreeSet<Prefix> = held.iter().map(|(p, _, _)| pfx(p)).collect();
        t.install(&set, Some(&before));
        t
    }

    fn recursive_hop(v6: bool, level: u16, host: u8) -> IpAddr {
        if v6 {
            std::net::Ipv6Addr::new(0x2001, 0xdb8, level, 0, 0, 0, 0, host.into()).into()
        } else {
            let [a, b] = level.to_be_bytes();
            Ipv4Addr::new(10, a, b, host).into()
        }
    }

    fn recursive_diamond(v6: bool, depth: u16) -> IgpTable {
        let network = |i| Prefix::new(recursive_hop(v6, i, 0), if v6 { 64 } else { 24 });
        let mut table = IgpTable::new(
            vec![connected(&network(0).to_string(), "uplink")],
            false,
            bgp_distance(Platform::Nxos),
        );
        let mut held = Installed::default();
        for i in 1..=depth {
            let p = network(i);
            held.metrics.insert(p, 0);
            held.next_hops.insert(
                p,
                [recursive_hop(v6, i - 1, 1), recursive_hop(v6, i - 1, 2)].into(),
            );
        }
        table.install(&held.metrics.keys().copied().collect(), Some(&held));
        table
    }

    #[test]
    fn recursive_fanout_expands_each_bgp_prefix_once_per_lookup() {
        for depth in [10, 4096] {
            for v6 in [false, true] {
                let mut table = recursive_diamond(v6, depth);
                let root = recursive_hop(v6, depth, 1);
                BGP_PREFIX_VISITS.set(0);
                assert_eq!(table.resolve(root), Resolution::Resolved { cost: 0 });
                assert!(BGP_PREFIX_VISITS.get() <= usize::from(depth));
                let first = table.lookup(recursive_hop(v6, 1, 1)).unwrap().0;
                table.bgp_hops.get_mut(&first).unwrap().1 = 7;
                assert!(unknown(table.resolve(root)));
                table.bgp_hops.get_mut(&first).unwrap().1 = 0;
                // Both addresses hit the same prefix. A more specific gap
                // on the second address cannot borrow the first one's cost.
                table.gap_prefixes.insert(
                    Prefix::host(recursive_hop(v6, 4, 2)),
                    "missing child".into(),
                );
                assert!(
                    matches!(table.resolve(root),Resolution::Unknown(why) if why.contains("missing child"))
                );
                table.gap_prefixes.clear();
                table.bgp_hops.get_mut(&first).unwrap().0.insert(root);
                assert!(
                    matches!(table.resolve(root),Resolution::Unknown(why) if why.contains("resolves through itself"))
                );
            }
        }
    }

    #[test]
    fn a_recursively_discarded_bgp_route_cannot_keep_a_peer_up() {
        let peer = ip("198.51.100.42");
        let primary = "198.51.100.0/24";
        let null = Candidate::new(
            pfx("192.0.2.0/26"),
            1,
            Route::new(RouteKind::Null, vec![], vec![]),
        );
        let make = |gateways: &[&str]| {
            view_over(
                vec![null.clone(), connected("192.0.2.128/26", "up")],
                &[(primary, gateways, Some(0))],
            )
        };
        let up = make(&["192.0.2.129"]);
        let lost = make(&["192.0.2.1"]);
        let mixed = make(&["192.0.2.1", "192.0.2.129"]);
        let check = |table: &IgpTable| {
            assert_eq!(table.resolve(peer), Resolution::Resolved { cost: 0 });
            transport(Some(&up), Some(table), peer, true, true)
        };
        assert_eq!(check(&up), Transport::Up);
        assert_eq!(check(&lost), Transport::Down);
        assert!(matches!(check(&mixed), Transport::Unknown(_)));
        assert_eq!(check(&up), Transport::Up);
    }

    #[test]
    fn recursive_transport_keeps_reconverging_gateways_and_rejects_a_real_cycle() {
        for v6 in [false, true] {
            // Both recursive addresses match the same route at each level.
            // The final two addresses are separate connected neighbours.
            let mut table = recursive_diamond(v6, 3);
            let root = recursive_hop(v6, 3, 1);
            let first = table.lookup(recursive_hop(v6, 1, 1)).unwrap().0;
            let expected = vec![
                ("uplink".to_owned(), recursive_hop(v6, 0, 1)),
                ("uplink".to_owned(), recursive_hop(v6, 0, 2)),
            ];
            let check = |table: &IgpTable| {
                let mut actual = table.transport_hops(root).unwrap().unwrap();
                actual.sort();
                assert_eq!(actual, expected);
            };
            check(&table);
            table.bgp_hops.get_mut(&first).unwrap().0.insert(root);
            assert!(table.transport_hops(root).is_err());
            table.bgp_hops.get_mut(&first).unwrap().0.remove(&root);
            check(&table);

            let peer = session("r1", "red", root, "r2", "red", recursive_hop(v6, 0, 3));
            let mut destination = IgpTable::new(vec![], false, bgp_distance(Platform::Nxos));
            destination.routes.insert(
                Prefix::host(root),
                Route::new(RouteKind::Local, vec![], vec![]),
            );
            let tables = BTreeMap::from([
                (("r1".into(), "red".into()), table),
                (("r2".into(), "red".into()), destination),
            ]);
            let links = BTreeMap::from([(
                ("r1".into(), "uplink".into()),
                vec![("r2".into(), "lan".into())],
            )]);
            let addresses = BTreeMap::from([(
                "r2".into(),
                BTreeMap::from([(
                    "lan".into(),
                    ("red".into(), expected.iter().map(|(_, ip)| *ip).collect()),
                )]),
            )]);
            let paths = TransportPaths {
                links: &links,
                reciprocal: &BTreeMap::new(),
                attachments: &BTreeMap::new(),
                owners: &BTreeMap::new(),
                interfaces: &addresses,
                bridges: &BTreeMap::new(),
            };
            // Recursive lookups cost no TTL. The cable costs one.
            assert_eq!(
                paths.routed(&peer.a, &peer.b, &tables, Some(1)),
                Transport::Up
            );
            assert_eq!(
                paths.routed(&peer.a, &peer.b, &tables, Some(0)),
                Transport::Down
            );
        }
    }

    #[test]
    fn recursive_transport_does_not_inherit_up_after_an_underlay_change() {
        for v6 in [false, true] {
            let peer = recursive_hop(v6, 2, 1);
            let base = recursive_diamond(v6, 2);
            let mut lost = base.clone();
            let connected = base.lookup(recursive_hop(v6, 0, 1)).unwrap().0;
            lost.routes.remove(&connected);
            assert_eq!(base.lookup(peer), lost.lookup(peer));
            assert_eq!(base.resolve(peer), Resolution::Resolved { cost: 0 });
            assert_eq!(
                lost.resolve(peer),
                Resolution::Unknown("no computed route".into())
            );
            let check = |before: &IgpTable, now: &IgpTable, up: bool| {
                transport(Some(before), Some(now), peer, false, up)
            };
            let gap = Transport::Unknown("no computed route".into());
            assert_eq!(check(&base, &lost, true), gap);
            assert_eq!(check(&lost, &lost, true), Transport::Up);
            assert_eq!(check(&lost, &lost, false), gap);
            assert_eq!(check(&lost, &base, false), Transport::Up);
            let mut fallback = lost.clone();
            let default = Prefix::new(peer, 0);
            fallback.routes.insert(
                default,
                static_on(&default.to_string(), 1, "fallback").route,
            );
            // A direct transport lookup may use the default. A recursive
            // BGP route must still respect suppression on the second hop.
            fallback.through_default.other = rsim_routing::ThroughDefault::DoesNotResolve;
            let direct = recursive_hop(v6, 0, 1);
            assert_eq!(
                transport(None, Some(&fallback), direct, false, false),
                Transport::Up
            );
            assert!(
                matches!(check(&base,&fallback,true), Transport::Unknown(why) if why.contains("not resolved"))
            );
            fallback.through_default.other = rsim_routing::ThroughDefault::Resolves;
            assert_eq!(check(&base, &fallback, true), Transport::Up);
            // Same outer prefix and same error detail. Losing a distinct
            // specific route still invalidates the session observation.
            let mut another = lost.clone();
            let child = another.lookup(recursive_hop(v6, 1, 1)).unwrap().0;
            another.routes.remove(&child);
            assert_eq!(check(&lost, &another, true), gap);
            // Outside the lookup chain an edit has no effect.
            let mut unrelated = lost.clone();
            unrelated.routes.insert(
                Prefix::host(recursive_hop(v6, 9, 1)),
                base.routes[&connected].clone(),
            );
            assert_eq!(check(&lost, &unrelated, true), Transport::Up);
        }
    }

    #[test]
    fn a_next_hop_resolves_through_a_bgp_route_of_the_round_before() {
        let links = || {
            vec![
                connected("192.0.2.0/31", "eth1"),
                connected("192.0.2.2/31", "eth2"),
                connected("2001:db8:0:1::/64", "eth1"),
            ]
        };
        // An IPv4 and an IPv6 tunnel end behind 2 connected next hops.
        let t = view_over(
            links(),
            &[
                ("198.51.100.1/32", &["192.0.2.1", "192.0.2.3"], Some(0)),
                ("2001:db8:ff::1/128", &["2001:db8:0:1::2"], Some(0)),
                ("198.51.100.2/32", &["198.51.100.1"], Some(0)),
            ],
        );
        let done = Resolution::Resolved { cost: 0 };
        assert_eq!(t.resolve(ip("198.51.100.1")), done);
        assert_eq!(t.resolve(ip("2001:db8:ff::1")), done);
        // A BGP route through a BGP route.
        assert_eq!(t.resolve(ip("198.51.100.2")), done);
        // The first round has no BGP route of the round before.
        let first = view_over(links(), &[]);
        assert!(unknown(first.resolve(ip("198.51.100.1"))));
    }

    #[test]
    fn a_next_hop_through_a_bgp_route_with_no_known_cost_is_unknown() {
        let links = || {
            vec![
                connected("192.0.2.0/31", "eth1"),
                ospf("192.0.2.64/26", "192.0.2.1"),
            ]
        };
        for (held, cause) in [
            // The MED is not the cost of the next hop.
            [("198.51.100.1/32", &["192.0.2.1"][..], Some(5))],
            // The paths of the route have no single MED.
            [("198.51.100.1/32", &["192.0.2.1"][..], None)],
            // The next hops have the costs 0 and 7.
            [("198.51.100.1/32", &["192.0.2.1", "192.0.2.65"][..], Some(0))],
            // The next hop has no route.
            [("198.51.100.1/32", &["203.0.113.1"][..], Some(0))],
            // The route resolves through itself.
            [("198.51.100.0/24", &["198.51.100.9"][..], Some(0))],
        ]
        .into_iter()
        .zip([
            "cost of the bgp route 198.51.100.1/32 not known",
            "route 198.51.100.1/32 unknown: bgp route 198.51.100.1/32",
            "the next hops of the bgp route 198.51.100.1/32 have different costs",
            "no computed route",
            "bgp route 198.51.100.0/24 resolves through itself",
        ]) {
            let t = view_over(links(), &held);
            let r = t.resolve(ip("198.51.100.1"));
            assert_eq!(r, Resolution::Unknown(cause.into()), "{held:?}");
        }
        // A prefix with a route of another protocol keeps that route.
        let mut cands = links();
        cands.push(connected("198.51.100.0/24", "eth3"));
        let t = view_over(cands, &[("198.51.100.0/24", &["203.0.113.1"], Some(0))]);
        assert_eq!(
            t.resolve(ip("198.51.100.1")),
            Resolution::Resolved { cost: 0 }
        );
    }

    #[test]
    fn bounded_import_projection_expands_only_permitted_lengths() {
        use rsim_routing::bgp::{
            Clause, MatchTerm, PolicyBody, PrefixList, PrefixListEntry, RoutePolicy,
        };
        let mut p = BgpProcess::new("edge", "blue", None, Asn(64500), None);
        let mut clause = Clause::new(10, true);
        clause
            .matches
            .push(MatchTerm::PrefixList(vec!["BLUE".into()]));
        p.policy.policies.insert(
            "IN".into(),
            RoutePolicy {
                name: "IN".into(),
                body: PolicyBody::RouteMap(vec![clause]),
                spans: vec![],
            },
        );
        let rows = [
            ("198.51.100.128/25", 26, 27),
            ("2001:db8::/126", 128, 128),
            ("::/0", 0, 0),
        ];
        p.policy.prefix_lists.insert(
            "BLUE".into(),
            PrefixList::new(
                rows.into_iter()
                    .map(|(root, min, max)| {
                        PrefixListEntry::new(
                            5,
                            true,
                            root.parse().unwrap(),
                            Some(min),
                            Some(max),
                            None,
                        )
                    })
                    .collect(),
            ),
        );
        let want: BTreeSet<Prefix> = [
            "198.51.100.128/26",
            "198.51.100.192/26",
            "198.51.100.128/27",
            "198.51.100.160/27",
            "198.51.100.192/27",
            "198.51.100.224/27",
            "2001:db8::/128",
            "2001:db8::1/128",
            "2001:db8::2/128",
            "2001:db8::3/128",
            "::/0",
        ]
        .into_iter()
        .map(|s| s.parse().unwrap())
        .collect();
        for mut remaining in [want.len() - 1, want.len(), want.len() + 1] {
            let enough = remaining >= want.len();
            let keys = import_prefixes(&p, "IN", &mut remaining);
            assert_eq!(keys.as_ref(), enough.then_some(&want));
        }
        let mut small = 4096;
        p.policy.prefix_lists.get_mut("BLUE").unwrap().entries[2].max_len = 128;
        assert!(import_prefixes(&p, "IN", &mut small).is_none());
    }

    #[test]
    fn a_discard_can_resolve_a_blackhole_but_cannot_carry_bgp() {
        let peer = ip("192.0.2.1");
        let before = view(vec![connected("192.0.2.0/30", "eth1")], &[], &[]);
        let after = view(
            vec![Candidate::new(
                Prefix::host(peer),
                1,
                Route::new(RouteKind::Null, vec![], vec![]),
            )],
            &[],
            &[],
        );
        assert_eq!(after.resolve(peer), Resolution::Resolved { cost: 0 });
        assert_eq!(
            transport(Some(&before), Some(&after), peer, false, true),
            Transport::Down
        );
    }
}
