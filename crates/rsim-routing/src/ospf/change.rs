//! The changes of an OSPFv2 or OSPFv3 database: an interface cost, an
//! adjacency down, an interface in another area. Each change gives a new
//! database and a flag that is false when the change alters nothing. The
//! database that a change reads stays the same. An OSPFv2 change selects
//! the interface by its address, and an OSPFv3 change by its interface ID.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use rsim_core::{Prefix, SourceSpan};

use super::spf::v2_prefix;
use super::{
    AreaId, AreaType, BACKBONE, Body, Database, Gap, GapReach, LinkKind, Lsa, LsaKey, LsaType,
    Neighbor, Reference, RouterId, RouterLink, Version,
};

/// True when the interface of a router at `address` with subnet `prefix` gives
/// `link`. For a point-to-point, transit or virtual link, the link data equals
/// `address`. For a stub link, the link prefix equals `prefix`.
fn link_of_interface(link: &RouterLink, address: Ipv4Addr, prefix: Option<Prefix>) -> bool {
    if link.kind == LinkKind::Stub {
        prefix.is_some() && v2_prefix(link.id, link.data) == prefix
    } else {
        link.data == Some(address)
    }
}

fn links(lsa: &Lsa) -> &[RouterLink] {
    match &lsa.body {
        Body::Router { links } => links,
        _ => &[],
    }
}

fn with_links(lsa: &Lsa, links: Vec<RouterLink>) -> Lsa {
    Lsa {
        body: Body::Router { links },
        ..lsa.clone()
    }
}

fn ipv4_mask(len: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0))
}

fn router_key(area: AreaId, router: RouterId) -> LsaKey {
    LsaKey {
        no_area: false,
        area,
        lsa_type: LsaType::Router,
        lsid: router,
        adv_router: router,
    }
}

/// The stub link that a router advertises for a segment on which it has
/// no adjacency (RFC 2328 12.4.1.2), in place of its transit link to the
/// network. The second element is true when `net` has no usable mask for a
/// matching transit link.
fn restubbed(links: &[RouterLink], net: &Lsa) -> (Vec<RouterLink>, bool) {
    let mask = match &net.body {
        Body::Network { mask, .. } => *mask,
        _ => None,
    };
    let mut missing_mask = false;
    let out = links
        .iter()
        .filter_map(|l| {
            if l.kind == LinkKind::Transit && l.id == net.lsid {
                let Some(p) = v2_prefix(net.lsid, mask) else {
                    missing_mask = true;
                    return None;
                };
                let IpAddr::V4(id) = p.addr() else {
                    missing_mask = true;
                    return None;
                };
                Some(RouterLink {
                    kind: LinkKind::Stub,
                    id,
                    data: mask,
                    metric: l.metric,
                    interface_id: None,
                    neighbor_interface_id: None,
                })
            } else {
                Some(l.clone())
            }
        })
        .collect();
    (out, missing_mask)
}

impl Database {
    fn router_lsas(&self, router: RouterId) -> Vec<Lsa> {
        self.iter_lsas()
            .filter(|l| l.lsa_type == LsaType::Router && l.adv_router == router && !l.expired())
            .cloned()
            .collect()
    }

    fn freshest_network_lsa(&self, area: AreaId, lsid: Ipv4Addr) -> Option<&Lsa> {
        let mut best: Option<&Lsa> = None;
        for lsa in self.iter_lsas() {
            if lsa.lsa_type == LsaType::Network
                && lsa.area == Some(area)
                && lsa.lsid == lsid
                && !lsa.expired()
                && best.is_none_or(|held| lsa.fresher(held))
            {
                best = Some(lsa);
            }
        }
        best
    }

    fn interface_prefix(&self, lsa: &Lsa, address: Ipv4Addr) -> Option<Prefix> {
        if let Some(p) = self.interfaces.iter().find_map(|i| match i.address {
            Some((IpAddr::V4(a), Some(len))) if a == address && len <= 32 => {
                Some(Prefix::new(IpAddr::V4(a), len))
            }
            _ => None,
        }) {
            let host = Prefix::host(IpAddr::V4(address));
            let has_subnet = links(lsa)
                .iter()
                .any(|l| l.kind == LinkKind::Stub && v2_prefix(l.id, l.data) == Some(p));
            if !has_subnet
                && links(lsa)
                    .iter()
                    .any(|l| l.kind == LinkKind::Stub && v2_prefix(l.id, l.data) == Some(host))
            {
                return Some(host);
            }
            return Some(p);
        }
        if let Some(area) = lsa.area {
            for l in links(lsa) {
                if l.kind == LinkKind::Transit
                    && l.data == Some(address)
                    && let Some(net) = self.freshest_network_lsa(area, l.id)
                    && let Body::Network { mask, .. } = &net.body
                    && let Some(p) = v2_prefix(net.lsid, *mask)
                {
                    return Some(p);
                }
            }
        }
        links(lsa)
            .iter()
            .filter(|l| l.kind == LinkKind::Stub)
            .filter_map(|l| v2_prefix(l.id, l.data))
            .filter(|p| p.contains(IpAddr::V4(address)))
            .max_by_key(|p| p.len())
    }

    fn missing_mask_gap(&mut self, net: &Lsa, area: AreaId) {
        self.gaps.push(Gap {
            lsa_type: LsaType::Network,
            lsid: net.lsid,
            area: Some(area),
            detail: format!(
                "network LSA {} in area {area} has no usable mask for stub conversion",
                net.lsid
            ),
            reach: GapReach::FromCost(0),
        });
    }

    fn invalidate_derived(&mut self, force_summary_gap: bool, force_external_gap: bool) {
        let mut had_summary = false;
        let mut had_external = false;
        self.lsas.retain(|_, l| match l.lsa_type {
            LsaType::Summary | LsaType::AsbrSummary => {
                had_summary = true;
                false
            }
            LsaType::External | LsaType::NssaExternal => {
                had_external = true;
                false
            }
            _ => true,
        });
        if had_summary || force_summary_gap {
            self.gaps.push(Gap {
                lsa_type: LsaType::Summary,
                lsid: Ipv4Addr::UNSPECIFIED,
                area: None,
                detail: "summary LSAs are stale after a topology change".to_string(),
                reach: GapReach::InterArea,
            });
        }
        if had_external || force_external_gap {
            self.gaps.push(Gap {
                lsa_type: LsaType::External,
                lsid: Ipv4Addr::UNSPECIFIED,
                area: None,
                detail: "external LSAs are stale after a topology change".to_string(),
                reach: GapReach::External,
            });
        }
    }

    /// The database in which the links that `router` originates from its
    /// interface at `address` have the metric `cost`: the point-to-point,
    /// transit or virtual link of the interface and the stub link of its
    /// subnet, in each area. An OSPFv3 database has no interface at an
    /// IPv4 address and stays the same.
    pub fn with_interface_cost(
        &self,
        router: RouterId,
        address: Ipv4Addr,
        cost: u32,
    ) -> (Database, bool) {
        if self.version != Version::V2 {
            return (self.clone(), false);
        }
        let mut new = self.clone();
        new.materialize_lsas();
        let mut changed = false;
        for lsa in new.router_lsas(router) {
            let prefix = new.interface_prefix(&lsa, address);
            if !links(&lsa)
                .iter()
                .any(|l| link_of_interface(l, address, prefix))
            {
                continue;
            }
            changed = true;
            let links = links(&lsa)
                .iter()
                .map(|l| {
                    let mut l = l.clone();
                    if link_of_interface(&l, address, prefix) {
                        l.metric = cost;
                    }
                    l
                })
                .collect();
            new.lsas.insert(lsa.key(), with_links(&lsa, links));
        }
        if changed {
            if new.router_id == Some(router) {
                for iface in &mut new.interfaces {
                    if matches!(iface.address, Some((IpAddr::V4(a), _)) if a == address) {
                        iface.cost = Some(cost);
                    }
                }
            }
            new.invalidate_derived(false, false);
        }
        (new, changed)
    }

    /// The database with no adjacency between 2 routers. Over a
    /// point-to-point or virtual link, each end drops its link to the other
    /// and keeps the stub link of the subnet. On a transit network, the
    /// router that is not the designated router leaves the network LSA and
    /// advertises the segment as a stub link (RFC 2328 12.4.1.2). A
    /// designated router with no adjacent neighbour left withdraws the
    /// network LSA and advertises the segment as a stub link (12.4.2). A
    /// transit network on which neither router is the designated router
    /// stays the same. An OSPFv3 database follows the same rules with the
    /// addressing of RFC 5340 (`v3_without_adjacency`).
    pub fn without_adjacency(&self, a: RouterId, b: RouterId) -> (Database, bool) {
        if self.version == Version::V3 {
            return self.v3_without_adjacency(a, b);
        }
        let mut new = self.clone();
        new.materialize_lsas();
        let mut changed = false;
        for area in new.areas() {
            let (Some(la), Some(lb)) = (
                new.lsas
                    .get(&router_key(area, a))
                    .filter(|l| !l.expired())
                    .cloned(),
                new.lsas
                    .get(&router_key(area, b))
                    .filter(|l| !l.expired())
                    .cloned(),
            ) else {
                continue;
            };
            for (lsa, other) in [(&la, b), (&lb, a)] {
                let kept: Vec<RouterLink> = links(lsa)
                    .iter()
                    .filter(|l| {
                        !(matches!(l.kind, LinkKind::PointToPoint | LinkKind::Virtual)
                            && l.id == other)
                    })
                    .cloned()
                    .collect();
                if kept.len() != links(lsa).len() {
                    new.lsas.insert(lsa.key(), with_links(lsa, kept));
                    changed = true;
                }
            }
            let nets: Vec<Lsa> = new
                .lsas
                .values()
                .filter(|l| l.lsa_type == LsaType::Network && l.area == Some(area) && !l.expired())
                .cloned()
                .collect();
            for net in nets {
                let Body::Network { attached, .. } = &net.body else {
                    continue;
                };
                if !attached.contains(&a) || !attached.contains(&b) {
                    continue;
                }
                let leaving = if net.adv_router == a {
                    b
                } else if net.adv_router == b {
                    a
                } else {
                    continue;
                };
                new.detach(&net, area, leaving);
                changed = true;
            }
        }
        if changed {
            if new.router_id == Some(a) {
                new.neighbors.retain(|n| n.router_id != b);
            } else if new.router_id == Some(b) {
                new.neighbors.retain(|n| n.router_id != a);
            }
            new.invalidate_derived(false, false);
        }
        (new, changed)
    }

    /// Detaches `leaving` from the network LSA `net` in this database.
    fn detach(&mut self, net: &Lsa, area: AreaId, leaving: RouterId) {
        if let Some(leaver) = self
            .lsas
            .get(&router_key(area, leaving))
            .filter(|l| !l.expired())
            .cloned()
        {
            let (links, missing) = restubbed(links(&leaver), net);
            if missing {
                self.missing_mask_gap(net, area);
            }
            self.lsas.insert(leaver.key(), with_links(&leaver, links));
        }
        let Body::Network { mask, attached } = &net.body else {
            return;
        };
        let remaining: Vec<RouterId> = attached.iter().copied().filter(|r| *r != leaving).collect();
        if remaining.len() >= 2 {
            let kept = Lsa {
                body: Body::Network {
                    mask: *mask,
                    attached: remaining,
                },
                ..net.clone()
            };
            self.lsas.insert(net.key(), kept);
            return;
        }
        self.lsas.remove(&net.key());
        if let Some(dr) = self
            .lsas
            .get(&router_key(area, net.adv_router))
            .filter(|l| !l.expired())
            .cloned()
        {
            let (links, missing) = restubbed(links(&dr), net);
            if missing {
                self.missing_mask_gap(net, area);
            }
            self.lsas.insert(dr.key(), with_links(&dr, links));
        }
    }

    /// The database in which the interface at `address` of `router` is in
    /// `area`. The links of the interface move from the router LSA of their
    /// area to the router LSA of `area`, which the change makes when the
    /// router has none there. A router LSA with no link left is removed. A
    /// moved transit link becomes a stub link in `area`, and `router` is
    /// detached from the network LSA of the old area. Each far end of the
    /// segment moves with its own change. An OSPFv3 database has no
    /// interface at an IPv4 address and stays the same.
    pub fn with_interface_in_area(
        &self,
        router: RouterId,
        address: Ipv4Addr,
        area: AreaId,
    ) -> (Database, bool) {
        if self.version != Version::V2 {
            return (self.clone(), false);
        }
        let mut new = self.clone();
        new.materialize_lsas();
        let snapshot = new.clone();
        let mut moved: Vec<RouterLink> = Vec::new();
        let mut moved_prefixes: Vec<Prefix> = Vec::new();
        let mut detached_peers: BTreeSet<RouterId> = BTreeSet::new();
        let mut template: Option<Lsa> = None;
        for lsa in snapshot.router_lsas(router) {
            if lsa.area == Some(area) {
                continue;
            }
            let prefix = snapshot.interface_prefix(&lsa, address);
            let (mut taken, stay): (Vec<RouterLink>, Vec<RouterLink>) = links(&lsa)
                .iter()
                .cloned()
                .partition(|l| link_of_interface(l, address, prefix));
            if taken.is_empty() {
                continue;
            }
            if let Some(p) = prefix {
                moved_prefixes.push(p);
            }
            if stay.is_empty() {
                new.lsas.remove(&lsa.key());
            } else {
                new.lsas.insert(lsa.key(), with_links(&lsa, stay.clone()));
            }
            if let Some(old_area) = lsa.area {
                let p2p_moved: Vec<(RouterId, u32)> = taken
                    .iter()
                    .filter(|l| l.kind == LinkKind::PointToPoint)
                    .map(|l| (l.id, l.metric))
                    .collect();
                if !p2p_moved.is_empty() {
                    taken.retain(|l| l.kind != LinkKind::PointToPoint);
                    if !taken.iter().any(|l| l.kind == LinkKind::Stub)
                        && let Some(p) = prefix
                        && let IpAddr::V4(net_addr) = p.addr()
                    {
                        taken.push(RouterLink {
                            kind: LinkKind::Stub,
                            id: net_addr,
                            data: Some(ipv4_mask(p.len())),
                            metric: p2p_moved[0].1,
                            interface_id: None,
                            neighbor_interface_id: None,
                        });
                    }
                    for (peer_id, _) in p2p_moved {
                        detached_peers.insert(peer_id);
                        if let Some(peer) = new
                            .lsas
                            .get(&router_key(old_area, peer_id))
                            .filter(|l| !l.expired())
                            .cloned()
                        {
                            let still_linked = stay
                                .iter()
                                .any(|l| l.kind == LinkKind::PointToPoint && l.id == peer_id);
                            let mut dropped_by_prefix = false;
                            let kept: Vec<RouterLink> = links(&peer)
                                .iter()
                                .filter(|l| {
                                    if l.kind == LinkKind::PointToPoint
                                        && l.id == router
                                        && let Some(p) = prefix
                                        && l.data.is_some_and(|d| p.contains(IpAddr::V4(d)))
                                    {
                                        dropped_by_prefix = true;
                                        return false;
                                    }
                                    true
                                })
                                .cloned()
                                .collect();
                            let kept = if !dropped_by_prefix && !still_linked {
                                links(&peer)
                                    .iter()
                                    .filter(|l| {
                                        !(l.kind == LinkKind::PointToPoint && l.id == router)
                                    })
                                    .cloned()
                                    .collect()
                            } else {
                                kept
                            };
                            if kept.len() != links(&peer).len() {
                                new.lsas.insert(peer.key(), with_links(&peer, kept));
                            }
                        }
                    }
                }
                let transit_ids: Vec<Ipv4Addr> = taken
                    .iter()
                    .filter(|l| l.kind == LinkKind::Transit)
                    .map(|l| l.id)
                    .collect();
                for net_id in transit_ids {
                    let Some(net) = snapshot.freshest_network_lsa(old_area, net_id).cloned() else {
                        continue;
                    };
                    let (converted, missing) = restubbed(&taken, &net);
                    taken = converted;
                    if missing {
                        new.missing_mask_gap(&net, old_area);
                    }
                    let Body::Network { mask, attached } = &net.body else {
                        continue;
                    };
                    let remaining: Vec<RouterId> =
                        attached.iter().copied().filter(|r| *r != router).collect();
                    detached_peers.extend(remaining.iter().copied());
                    if net.adv_router == router {
                        new.lsas.remove(&net.key());
                        if remaining.len() == 1 {
                            if let Some(peer) = new
                                .lsas
                                .get(&router_key(old_area, remaining[0]))
                                .filter(|l| !l.expired())
                                .cloned()
                            {
                                let (peer_links, peer_missing) = restubbed(links(&peer), &net);
                                if peer_missing {
                                    new.missing_mask_gap(&net, old_area);
                                }
                                new.lsas.insert(peer.key(), with_links(&peer, peer_links));
                            }
                        } else if remaining.len() >= 2 {
                            new.gaps.push(Gap {
                                lsa_type: LsaType::Network,
                                lsid: net.lsid,
                                area: Some(old_area),
                                detail: format!(
                                    "designated router {router} moved interface {address} out of area {old_area}"
                                ),
                                reach: GapReach::FromCost(0),
                            });
                        }
                    } else if remaining.len() >= 2 {
                        let kept = Lsa {
                            body: Body::Network {
                                mask: *mask,
                                attached: remaining,
                            },
                            ..net
                        };
                        new.lsas.insert(kept.key(), kept);
                    } else {
                        new.lsas.remove(&net.key());
                        if let Some(dr) = new
                            .lsas
                            .get(&router_key(old_area, net.adv_router))
                            .filter(|l| !l.expired())
                            .cloned()
                        {
                            let (dr_links, dr_missing) = restubbed(links(&dr), &net);
                            if dr_missing {
                                new.missing_mask_gap(&net, old_area);
                            }
                            new.lsas.insert(dr.key(), with_links(&dr, dr_links));
                        }
                    }
                }
            }
            moved.extend(taken);
            template.get_or_insert(lsa);
        }
        let Some(template) = template else {
            return (new, false);
        };
        if !moved.is_empty() {
            let target = new
                .lsas
                .get(&router_key(area, router))
                .filter(|l| !l.expired())
                .cloned()
                .unwrap_or_else(|| Lsa {
                    area: Some(area),
                    age: None,
                    seq: None,
                    checksum: None,
                    generated: true,
                    virtual_link_endpoint: false,
                    body: Body::Router { links: Vec::new() },
                    ..template
                });
            let mut all = links(&target).to_vec();
            all.extend(moved);
            new.lsas
                .insert(router_key(area, router), with_links(&target, all));
        }
        if new.router_id == Some(router) {
            let mut moved_ifaces: Vec<String> = Vec::new();
            for iface in &mut new.interfaces {
                if matches!(iface.address, Some((IpAddr::V4(a), _)) if a == address) {
                    iface.area = Some(area);
                    moved_ifaces.push(iface.name.clone());
                }
            }
            new.neighbors.retain(|n| {
                let on_moved_iface = n
                    .interface
                    .as_ref()
                    .is_some_and(|name| moved_ifaces.iter().any(|m| m == name));
                let in_moved_prefix = n
                    .address
                    .is_some_and(|a| moved_prefixes.iter().any(|p| p.contains(a)));
                let detached_only = detached_peers.contains(&n.router_id)
                    && (n.interface.is_none() || moved_ifaces.is_empty())
                    && (n.address.is_none() || moved_prefixes.is_empty());
                !(on_moved_iface || in_moved_prefix || detached_only)
            });
        } else if let Some(self_rid) = new.router_id
            && detached_peers.contains(&self_rid)
        {
            new.neighbors.retain(|n| {
                if n.router_id != router {
                    return true;
                }
                if moved_prefixes.is_empty() {
                    return false;
                }
                !n.address
                    .is_none_or(|a| moved_prefixes.iter().any(|p| p.contains(a)))
            });
        }
        let router_areas: BTreeSet<AreaId> = new
            .router_lsas(router)
            .iter()
            .filter_map(|l| l.area)
            .collect();
        if new.router_id == Some(router) {
            new.area_types.retain(|a, _| router_areas.contains(a));
            if !new.area_types.contains_key(&area) {
                new.gaps.push(Gap {
                    lsa_type: LsaType::Router,
                    lsid: router,
                    area: Some(area),
                    detail: format!("the type of area {area} is not known"),
                    reach: GapReach::All,
                });
            }
        }
        new.invalidate_derived(router_areas.len() > 1, false);
        (new, true)
    }
}

fn network_lsid(interface_id: u32) -> Ipv4Addr {
    Ipv4Addr::from(interface_id)
}

fn prefix_entries(lsa: &Lsa) -> &[(Prefix, u32)] {
    match &lsa.body {
        Body::IntraAreaPrefix { prefixes, .. } => prefixes,
        _ => &[],
    }
}

fn with_prefix_entries(lsa: &Lsa, entries: Vec<(Prefix, u32)>) -> Lsa {
    let mut out = lsa.clone();
    if let Body::IntraAreaPrefix { prefixes, .. } = &mut out.body {
        *prefixes = entries;
    }
    out
}

/// The changes of an OSPFv3 database (RFC 5340). A router LSA has the
/// link-state ID 0 or the IDs of its fragments, a network LSA has the
/// interface ID of the designated router as its link-state ID, and the
/// prefixes of a router and of a network are in its intra-area-prefix LSAs.
impl Database {
    /// The router LSAs of `router` in `area`, in key order.
    fn v3_router_lsas(&self, area: AreaId, router: RouterId) -> Vec<Lsa> {
        self.iter_lsas()
            .filter(|l| {
                l.lsa_type == LsaType::Router
                    && l.area == Some(area)
                    && l.adv_router == router
                    && !l.expired()
            })
            .cloned()
            .collect()
    }

    /// The intra-area-prefix LSAs of `router` that refer to its router
    /// LSAs, in `area` or in each area.
    fn v3_router_prefix_lsas(&self, area: Option<AreaId>, router: RouterId) -> Vec<Lsa> {
        self.iter_lsas()
            .filter(|l| {
                l.lsa_type == LsaType::IntraAreaPrefix
                    && area.is_none_or(|a| l.area == Some(a))
                    && l.adv_router == router
                    && !l.expired()
                    && matches!(
                        &l.body,
                        Body::IntraAreaPrefix { reference: Reference::Router, router: r, .. }
                            if *r == router
                    )
            })
            .cloned()
            .collect()
    }

    /// The intra-area-prefix LSAs of the designated router `dr` that refer
    /// to its network LSA with the link-state ID `dr_if`.
    fn v3_network_prefix_lsas(&self, area: AreaId, dr: RouterId, dr_if: u32) -> Vec<Lsa> {
        self.iter_lsas()
            .filter(|l| {
                l.lsa_type == LsaType::IntraAreaPrefix
                    && l.area == Some(area)
                    && l.adv_router == dr
                    && !l.expired()
                    && matches!(
                        &l.body,
                        Body::IntraAreaPrefix { reference: Reference::Network(id), router: r, .. }
                            if *id == dr_if && *r == dr
                    )
            })
            .cloned()
            .collect()
    }

    /// The prefixes of the intra-area-prefix LSAs of a network, in order.
    fn v3_network_prefixes(&self, area: AreaId, dr: RouterId, dr_if: u32) -> Vec<Prefix> {
        self.v3_network_prefix_lsas(area, dr, dr_if)
            .iter()
            .flat_map(|l| prefix_entries(l).iter().map(|(p, _)| *p))
            .collect::<BTreeSet<Prefix>>()
            .into_iter()
            .collect()
    }

    /// The freshest network LSA of the designated router `dr` with the
    /// interface ID `dr_if` in `area`.
    fn v3_network(&self, area: AreaId, dr: RouterId, dr_if: u32) -> Option<Lsa> {
        let mut best: Option<&Lsa> = None;
        for lsa in self.iter_lsas() {
            if lsa.lsa_type == LsaType::Network
                && lsa.area == Some(area)
                && lsa.adv_router == dr
                && lsa.lsid == network_lsid(dr_if)
                && !lsa.expired()
                && best.is_none_or(|held| lsa.fresher(held))
            {
                best = Some(lsa);
            }
        }
        best.cloned()
    }

    /// The prefixes of the interface `interface_id` of `router` from the
    /// interfaces of the calculating router, else from the link LSA of the
    /// interface. `None` when the database holds neither.
    fn v3_own_prefixes(&self, router: RouterId, interface_id: u32) -> Option<Vec<Prefix>> {
        if self.router_id == Some(router)
            && let Some(iface) = self
                .interfaces
                .iter()
                .find(|i| i.interface_id == Some(interface_id))
        {
            return Some(iface.prefixes.clone());
        }
        self.iter_lsas().find_map(|l| match &l.body {
            Body::Link { prefixes, .. }
                if l.lsa_type == LsaType::Link
                    && l.adv_router == router
                    && l.lsid == network_lsid(interface_id)
                    && !l.expired() =>
            {
                Some(prefixes.clone())
            }
            _ => None,
        })
    }

    /// The prefixes of the interface of `router` on a transit network:
    /// `v3_own_prefixes`, else the prefix of the intra-area-prefix LSA of
    /// the network when it holds exactly 1 prefix.
    fn v3_segment_prefixes(
        &self,
        router: RouterId,
        interface_id: Option<u32>,
        net_prefixes: &[Prefix],
    ) -> Option<Vec<Prefix>> {
        interface_id
            .and_then(|id| self.v3_own_prefixes(router, id))
            .or_else(|| (net_prefixes.len() == 1).then(|| net_prefixes.to_vec()))
    }

    /// The interface ID of the transit link of `router` to the network of
    /// `dr` with the interface ID `dr_if`.
    fn v3_transit_interface(
        &self,
        area: AreaId,
        router: RouterId,
        dr: RouterId,
        dr_if: u32,
    ) -> Option<u32> {
        self.v3_router_lsas(area, router).iter().find_map(|lsa| {
            links(lsa)
                .iter()
                .find(|l| {
                    l.kind == LinkKind::Transit
                        && l.id == dr
                        && l.neighbor_interface_id == Some(dr_if)
                })
                .and_then(|l| l.interface_id)
        })
    }

    /// Removes the transit links of `router` to the network of `dr` with
    /// the interface ID `dr_if`. Gives the interface ID and the metric of
    /// the first removed link.
    fn v3_remove_transit(
        &mut self,
        area: AreaId,
        router: RouterId,
        dr: RouterId,
        dr_if: u32,
    ) -> Option<(Option<u32>, u32)> {
        let mut first = None;
        for lsa in self.v3_router_lsas(area, router) {
            let (taken, kept): (Vec<RouterLink>, Vec<RouterLink>) =
                links(&lsa).iter().cloned().partition(|l| {
                    l.kind == LinkKind::Transit
                        && l.id == dr
                        && l.neighbor_interface_id == Some(dr_if)
                });
            if let Some(l) = taken.first() {
                first.get_or_insert((l.interface_id, l.metric));
                self.lsas.insert(lsa.key(), with_links(&lsa, kept));
            }
        }
        first
    }

    /// Adds `prefixes` with `metric` to the intra-area-prefix LSA of
    /// `router` in `area` that refers to its router LSAs. The change makes
    /// that LSA with the link-state ID 0 and the span of the router LSA of
    /// the router in `area`, else `span`, when the router has none. A
    /// prefix that the router already advertises keeps the lower metric.
    fn v3_add_router_prefixes(
        &mut self,
        area: AreaId,
        router: RouterId,
        prefixes: &[Prefix],
        metric: u32,
        span: &SourceSpan,
    ) {
        let mut pending: Vec<Prefix> = prefixes.to_vec();
        for lsa in self.v3_router_prefix_lsas(Some(area), router) {
            let mut entries = prefix_entries(&lsa).to_vec();
            let mut touched = false;
            for (p, m) in &mut entries {
                if let Some(i) = pending.iter().position(|q| q == p) {
                    pending.remove(i);
                    *m = (*m).min(metric);
                    touched = true;
                }
            }
            if touched {
                self.lsas
                    .insert(lsa.key(), with_prefix_entries(&lsa, entries));
            }
        }
        if pending.is_empty() {
            return;
        }
        let target = match self
            .v3_router_prefix_lsas(Some(area), router)
            .into_iter()
            .next()
        {
            Some(lsa) => lsa,
            None => Lsa {
                lsa_type: LsaType::IntraAreaPrefix,
                area: Some(area),
                lsid: Ipv4Addr::UNSPECIFIED,
                adv_router: router,
                seq: None,
                checksum: None,
                generated: true,
                virtual_link_endpoint: false,
                age: None,
                body: Body::IntraAreaPrefix {
                    reference: Reference::Router,
                    router,
                    prefixes: Vec::new(),
                },
                span: self
                    .v3_router_lsas(area, router)
                    .first()
                    .map_or_else(|| span.clone(), |l| l.span.clone()),
            },
        };
        let mut entries = prefix_entries(&target).to_vec();
        entries.extend(pending.into_iter().map(|p| (p, metric)));
        entries.sort();
        entries.dedup_by(|b, a| a.0 == b.0);
        self.lsas
            .insert(target.key(), with_prefix_entries(&target, entries));
    }

    /// Removes `prefixes` from the intra-area-prefix LSAs of `router` in
    /// `area` that refer to its router LSAs, and removes an LSA with no
    /// prefix left. Gives the metric of the first removed prefix.
    fn v3_remove_router_prefixes(
        &mut self,
        area: AreaId,
        router: RouterId,
        prefixes: &[Prefix],
    ) -> Option<u32> {
        let mut first = None;
        for lsa in self.v3_router_prefix_lsas(Some(area), router) {
            let entries = prefix_entries(&lsa);
            let Some((_, m)) = entries.iter().find(|(p, _)| prefixes.contains(p)) else {
                continue;
            };
            let kept: Vec<(Prefix, u32)> = entries
                .iter()
                .copied()
                .filter(|(p, _)| !prefixes.contains(p))
                .collect();
            first.get_or_insert(*m);
            if kept.is_empty() {
                self.lsas.remove(&lsa.key());
            } else {
                self.lsas.insert(lsa.key(), with_prefix_entries(&lsa, kept));
            }
        }
        first
    }

    /// A gap of the prefixes of an interface that the database does not
    /// hold.
    fn v3_prefix_gap(&mut self, area: AreaId, router: RouterId, interface_id: Option<u32>) {
        let interface = interface_id.map_or_else(
            || "an interface".to_string(),
            |id| format!("interface {id}"),
        );
        self.gaps.push(Gap {
            lsa_type: LsaType::IntraAreaPrefix,
            lsid: Ipv4Addr::UNSPECIFIED,
            area: Some(area),
            detail: format!(
                "the prefixes of {interface} of router {router} in area {area} are not known"
            ),
            reach: GapReach::FromCost(0),
        });
    }

    fn v3_unbound_stub(
        &mut self,
        area: AreaId,
        router: RouterId,
        id: u32,
        prefixes: BTreeSet<Prefix>,
    ) {
        if prefixes.is_empty() {
            self.v3_prefix_gap(area, router, Some(id));
            return;
        }
        self.gaps.push(Gap{
            lsa_type:LsaType::IntraAreaPrefix,
            lsid:Ipv4Addr::UNSPECIFIED,
            area:Some(area),
            detail:format!("the stub prefixes of interface {id} of router {router} in area {area} are not known"),
            reach:GapReach::Prefixes(prefixes.into_iter().collect()),
        });
    }

    /// Removes `leaving` from the network LSA `net` of `area`. The transit
    /// link of `leaving` is removed before this call. A network with 2 or
    /// more routers left keeps its LSA, and its intra-area-prefix LSA
    /// loses each prefix of `leaver_prefixes` that no router left on the
    /// network has, and is removed with no prefix left. A prefix whose
    /// routers left on the network the database does not show is a gap of
    /// that prefix. A network with 1 router left
    /// loses its network LSA and its intra-area-prefix LSA, and the
    /// designated router advertises its prefixes on the segment with the
    /// metric of its removed transit link (RFC 5340 4.4.3.2 and 4.4.3.9).
    fn v3_leave_network(
        &mut self,
        net: &Lsa,
        area: AreaId,
        leaving: RouterId,
        leaver_prefixes: Option<&[Prefix]>,
    ) {
        let Body::Network { attached, .. } = &net.body else {
            return;
        };
        let dr = net.adv_router;
        let dr_if = u32::from(net.lsid);
        let net_lsas = self.v3_network_prefix_lsas(area, dr, dr_if);
        let net_prefixes = self.v3_network_prefixes(area, dr, dr_if);
        let remaining: Vec<RouterId> = attached.iter().copied().filter(|r| *r != leaving).collect();
        if remaining.len() >= 2 {
            self.lsas.insert(
                net.key(),
                Lsa {
                    body: Body::Network {
                        mask: None,
                        attached: remaining.clone(),
                    },
                    ..net.clone()
                },
            );
            let Some(leaver_prefixes) = leaver_prefixes else {
                return;
            };
            let mut owned: Vec<Prefix> = Vec::new();
            let mut ambiguous: Vec<Prefix> = Vec::new();
            for p in leaver_prefixes.iter().filter(|p| net_prefixes.contains(p)) {
                let mut held = false;
                let mut all_known = true;
                for r in &remaining {
                    let id = if *r == dr {
                        Some(dr_if)
                    } else {
                        self.v3_transit_interface(area, *r, dr, dr_if)
                    };
                    match id.and_then(|id| self.v3_own_prefixes(*r, id)) {
                        Some(own) => held |= own.contains(p),
                        None => all_known = false,
                    }
                }
                if held {
                    continue;
                }
                if all_known {
                    owned.push(*p);
                } else {
                    ambiguous.push(*p);
                }
            }
            for lsa in &net_lsas {
                let kept: Vec<(Prefix, u32)> = prefix_entries(lsa)
                    .iter()
                    .copied()
                    .filter(|(p, _)| !owned.contains(p))
                    .collect();
                if kept.is_empty() {
                    self.lsas.remove(&lsa.key());
                } else if kept.len() != prefix_entries(lsa).len() {
                    self.lsas.insert(lsa.key(), with_prefix_entries(lsa, kept));
                }
            }
            if !ambiguous.is_empty() {
                self.gaps.push(Gap {
                    lsa_type: LsaType::IntraAreaPrefix,
                    lsid: net.lsid,
                    area: Some(area),
                    detail: format!(
                        "the routers of the prefixes of network {} of router {dr} in area {area} are not known after router {leaving} left it",
                        net.lsid
                    ),
                    reach: GapReach::Prefixes(ambiguous),
                });
            }
            return;
        }
        self.lsas.remove(&net.key());
        for lsa in &net_lsas {
            self.lsas.remove(&lsa.key());
        }
        if let Some((dr_link_if, metric)) = self.v3_remove_transit(area, dr, dr, dr_if) {
            match self.v3_segment_prefixes(dr, dr_link_if.or(Some(dr_if)), &net_prefixes) {
                Some(ps) => self.v3_add_router_prefixes(area, dr, &ps, metric, &net.span),
                None => self.v3_prefix_gap(area, dr, Some(dr_if)),
            }
        }
    }

    /// The OSPFv3 form of `without_adjacency`. Over a point-to-point or
    /// virtual link, each end drops its link to the other and keeps its
    /// prefixes in its intra-area-prefix LSA. On a transit network, the
    /// router that is not the designated router drops its transit link,
    /// advertises its prefixes on the segment in its intra-area-prefix LSA
    /// with the metric of that link, and leaves the network
    /// (`v3_leave_network`). Its prefixes come from `v3_segment_prefixes`,
    /// and with none the change is a gap of its prefixes. The calculating
    /// router drops the link LSAs of the other router on the interfaces of
    /// their adjacency.
    fn v3_without_adjacency(&self, a: RouterId, b: RouterId) -> (Database, bool) {
        let mut new = self.clone();
        new.materialize_lsas();
        let mut changed = false;
        for area in new.areas() {
            for (router, other) in [(a, b), (b, a)] {
                for lsa in new.v3_router_lsas(area, router) {
                    let kept: Vec<RouterLink> = links(&lsa)
                        .iter()
                        .filter(|l| {
                            !(matches!(l.kind, LinkKind::PointToPoint | LinkKind::Virtual)
                                && l.id == other)
                        })
                        .cloned()
                        .collect();
                    if kept.len() != links(&lsa).len() {
                        new.lsas.insert(lsa.key(), with_links(&lsa, kept));
                        changed = true;
                    }
                }
            }
            let nets: Vec<Lsa> = new
                .lsas
                .values()
                .filter(|l| l.lsa_type == LsaType::Network && l.area == Some(area) && !l.expired())
                .cloned()
                .collect();
            for net in nets {
                let Body::Network { attached, .. } = &net.body else {
                    continue;
                };
                if !attached.contains(&a) || !attached.contains(&b) {
                    continue;
                }
                let leaving = if net.adv_router == a {
                    b
                } else if net.adv_router == b {
                    a
                } else {
                    continue;
                };
                let dr_if = u32::from(net.lsid);
                let net_prefixes = new.v3_network_prefixes(area, net.adv_router, dr_if);
                let removed = new.v3_remove_transit(area, leaving, net.adv_router, dr_if);
                let leaver_prefixes = removed.and_then(|(leaver_if, metric)| {
                    let ps = new.v3_segment_prefixes(leaving, leaver_if, &net_prefixes);
                    match &ps {
                        Some(ps) => {
                            new.v3_add_router_prefixes(area, leaving, ps, metric, &net.span)
                        }
                        None => new.v3_prefix_gap(area, leaving, leaver_if),
                    }
                    ps
                });
                new.v3_leave_network(&net, area, leaving, leaver_prefixes.as_deref());
                changed = true;
            }
        }
        if changed {
            let far = if new.router_id == Some(a) {
                Some(b)
            } else if new.router_id == Some(b) {
                Some(a)
            } else {
                None
            };
            if let Some(far) = far {
                let names: BTreeSet<String> = new
                    .neighbors
                    .iter()
                    .filter(|n| n.router_id == far)
                    .filter_map(|n| n.interface.clone())
                    .collect();
                new.lsas.retain(|_, l| {
                    !(l.lsa_type == LsaType::Link
                        && l.adv_router == far
                        && matches!(&l.body, Body::Link { interface: Some(i), .. } if names.contains(i)))
                });
                new.neighbors.retain(|n| n.router_id != far);
            }
            new.invalidate_derived(false, false);
        }
        (new, changed)
    }

    /// Removes the link LSAs that each router of `severed` advertises on
    /// the interface of the calculating router that `severed` names with it.
    fn v3_drop_link_lsas(&mut self, severed: &[(RouterId, String)]) {
        self.lsas.retain(|_, l| {
            !(l.lsa_type == LsaType::Link
                && matches!(&l.body, Body::Link { interface: Some(i), .. }
                    if severed.iter().any(|(r, n)| *r == l.adv_router && n == i)))
        });
    }

    /// The prefixes of the interface `interface_id` of `router`:
    /// `prefixes`, else those of the interface of the calculating router,
    /// else those of the link LSA of the interface.
    fn v3_prefixes(
        &self,
        router: RouterId,
        interface_id: u32,
        prefixes: Option<&[Prefix]>,
    ) -> Option<Vec<Prefix>> {
        prefixes
            .map(<[Prefix]>::to_vec)
            .or_else(|| self.v3_own_prefixes(router, interface_id))
    }

    /// The prefixes of `prefixes` that the database shows on another
    /// interface of `router`: an interface of the calculating router, or a
    /// link LSA of `router` with another interface ID.
    fn v3_shared_prefixes(
        &self,
        router: RouterId,
        interface_id: u32,
        prefixes: &[Prefix],
    ) -> Vec<Prefix> {
        let mut other: BTreeSet<Prefix> = BTreeSet::new();
        if self.router_id == Some(router) {
            for iface in &self.interfaces {
                if iface.interface_id.is_some_and(|id| id != interface_id) {
                    other.extend(iface.prefixes.iter().copied());
                }
            }
        }
        for l in self.iter_lsas() {
            if let Body::Link { prefixes: ps, .. } = &l.body
                && l.lsa_type == LsaType::Link
                && l.adv_router == router
                && l.lsid != network_lsid(interface_id)
                && !l.expired()
            {
                other.extend(ps.iter().copied());
            }
        }
        prefixes
            .iter()
            .copied()
            .filter(|p| other.contains(p))
            .collect::<BTreeSet<Prefix>>()
            .into_iter()
            .collect()
    }

    /// A gap of the prefixes of `router` that are also on another interface
    /// of the router.
    fn v3_shared_gap(
        &mut self,
        area: AreaId,
        router: RouterId,
        interface_id: u32,
        shared: Vec<Prefix>,
    ) {
        self.gaps.push(Gap {
            lsa_type: LsaType::IntraAreaPrefix,
            lsid: Ipv4Addr::UNSPECIFIED,
            area: Some(area),
            detail: format!(
                "the prefixes of interface {interface_id} of router {router} in area {area} are also on another interface, and their metrics are not known"
            ),
            reach: GapReach::Prefixes(shared),
        });
    }

    /// The OSPFv3 database in which the interface `interface_id` of
    /// `router` has the cost `cost`. Each link of the interface in the
    /// router LSAs of the router gets the metric. The prefixes of a
    /// point-to-point, virtual or stub interface also get the metric in the
    /// intra-area-prefix LSAs of the router. The prefixes of a transit
    /// interface are in the intra-area-prefix LSA of the network with the
    /// metric 0 (RFC 5340 4.4.3.9). The prefixes of the interface are
    /// `prefixes`, else those of the interface of the calculating router,
    /// else those of the link LSA of the interface. With none of these, the
    /// change of a point-to-point, virtual or stub interface is a gap of the
    /// prefixes in each area of the interface. A prefix that the database
    /// shows on another interface of the router keeps its metric and is a
    /// gap of that prefix. An OSPFv2 database stays the same.
    pub fn with_v3_interface_cost(
        &self,
        router: RouterId,
        interface_id: u32,
        prefixes: Option<&[Prefix]>,
        cost: u32,
    ) -> (Database, bool) {
        if self.version != Version::V3 {
            return (self.clone(), false);
        }
        let mut new = self.clone();
        new.materialize_lsas();
        let resolved = new.v3_prefixes(router, interface_id, prefixes);
        let mut changed = false;
        let mut transit = false;
        let mut link_areas: BTreeSet<AreaId> = BTreeSet::new();
        for lsa in new.router_lsas(router) {
            if !links(&lsa)
                .iter()
                .any(|l| l.interface_id == Some(interface_id))
            {
                continue;
            }
            changed = true;
            let links: Vec<RouterLink> = links(&lsa)
                .iter()
                .map(|l| {
                    let mut l = l.clone();
                    if l.interface_id == Some(interface_id) {
                        l.metric = cost;
                        transit |= l.kind == LinkKind::Transit;
                    }
                    l
                })
                .collect();
            link_areas.extend(lsa.area);
            new.lsas.insert(lsa.key(), with_links(&lsa, links));
        }
        let prefix_lsas = new.v3_router_prefix_lsas(None, router);
        match &resolved {
            Some(ps) => {
                let shared = new.v3_shared_prefixes(router, interface_id, ps);
                let own: Vec<Prefix> = ps
                    .iter()
                    .copied()
                    .filter(|p| !transit && !shared.contains(p))
                    .collect();
                for lsa in &prefix_lsas {
                    let mut touched = false;
                    let entries: Vec<(Prefix, u32)> = prefix_entries(lsa)
                        .iter()
                        .map(|&(p, m)| {
                            if own.contains(&p) {
                                touched = true;
                                (p, cost)
                            } else {
                                (p, m)
                            }
                        })
                        .collect();
                    if touched {
                        changed = true;
                        new.lsas
                            .insert(lsa.key(), with_prefix_entries(lsa, entries));
                    }
                }
                if !shared.is_empty() {
                    let areas: BTreeSet<AreaId> = if link_areas.is_empty() {
                        prefix_lsas.iter().filter_map(|l| l.area).collect()
                    } else {
                        link_areas
                    };
                    for area in areas {
                        new.v3_shared_gap(area, router, interface_id, shared.clone());
                        changed = true;
                    }
                }
            }
            None if transit => {}
            None => {
                let areas: BTreeSet<AreaId> = if link_areas.is_empty() {
                    prefix_lsas.iter().filter_map(|l| l.area).collect()
                } else {
                    link_areas
                };
                for area in areas {
                    new.v3_prefix_gap(area, router, Some(interface_id));
                    changed = true;
                }
            }
        }
        if changed {
            if new.router_id == Some(router) {
                for iface in &mut new.interfaces {
                    if iface.interface_id == Some(interface_id) {
                        iface.cost = Some(cost);
                    }
                }
            }
            new.invalidate_derived(false, false);
        }
        (new, changed)
    }

    /// The OSPFv3 database in which the interface `interface_id` of
    /// `router` is in `area`. In each other area, the router drops the
    /// links of the interface, the far end of a point-to-point or virtual
    /// link drops its link back, and the router leaves a transit network
    /// as in `v3_leave_network`. A designated router that leaves a network
    /// with 1 other router withdraws the network, and that router
    /// advertises its prefixes on the segment. A designated router that
    /// leaves a network with 2 or more other routers withdraws the network,
    /// and the network is a gap of the area. The link LSA of the interface
    /// moves to `area`, and the prefixes of the interface move to the
    /// intra-area-prefix LSA of the router in `area` with the cost of the
    /// interface. The change makes a router LSA of the router in `area`
    /// when the router has none there, and removes a router LSA with no
    /// link and no prefix left. The prefixes of the interface come from the
    /// sources of `with_v3_interface_cost`, and with none the change is a
    /// gap of the prefixes in the old area and in `area`, and so is a move
    /// of a router with no router LSA in the old area. A move of an
    /// interface with no known prefixes that the database does not show,
    /// such as a loopback of another router, is a gap of the prefixes in
    /// each area of the router and in `area`. A prefix that the
    /// database shows on another interface of the router stays in the old
    /// area and is a gap of that prefix. The calculating router drops the
    /// neighbours that the move separates from it and their link LSAs on
    /// its interface. A move into an area with a router
    /// LSA of another router is a gap of the shortest path tree from the
    /// cost 0 (`GapReach::FromCost(0)`). A move of an interface of the
    /// calculating router keeps the area types of the areas of its router
    /// LSAs. An area other than the backbone with no known type is a gap of
    /// each route. A move from or into an area other than the backbone
    /// whose type is not known to be normal is a gap of the external routes.
    /// An OSPFv2 database stays the same.
    pub fn with_v3_interface_in_area(
        &self,
        router: RouterId,
        interface_id: u32,
        prefixes: Option<&[Prefix]>,
        area: AreaId,
    ) -> (Database, bool) {
        if self.version != Version::V3 {
            return (self.clone(), false);
        }
        let mut new = self.clone();
        new.materialize_lsas();
        let resolved = new.v3_prefixes(router, interface_id, prefixes);
        let mut old_areas: BTreeSet<AreaId> = new
            .iter_lsas()
            .filter(|l| {
                l.adv_router == router
                    && !l.expired()
                    && matches!(
                        l.lsa_type,
                        LsaType::Router | LsaType::IntraAreaPrefix | LsaType::Link
                    )
            })
            .filter_map(|l| l.area)
            .collect();
        old_areas.remove(&area);
        let crosses = old_areas
            .iter()
            .chain([&area])
            .any(|a| *a != BACKBONE && new.area_types.get(a) != Some(&AreaType::Normal));
        let populated = new.iter_lsas().any(|l| {
            l.lsa_type == LsaType::Router
                && l.area == Some(area)
                && l.adv_router != router
                && !l.expired()
        });
        let shared = resolved
            .as_deref()
            .map(|ps| new.v3_shared_prefixes(router, interface_id, ps))
            .unwrap_or_default();
        let mut moved: Vec<(Vec<Prefix>, u32)> = Vec::new();
        let mut unknown = false;
        let mut any = false;
        let mut peers: BTreeSet<RouterId> = BTreeSet::new();
        let mut own_link_ifaces: Vec<u32> = Vec::new();
        let mut template: Option<Lsa> = None;
        let searched: Vec<AreaId> = old_areas.iter().copied().collect();
        for old in old_areas {
            let mut taken: Vec<RouterLink> = Vec::new();
            for lsa in new.v3_router_lsas(old, router) {
                template.get_or_insert(lsa.clone());
                let (t, stay): (Vec<RouterLink>, Vec<RouterLink>) = links(&lsa)
                    .iter()
                    .cloned()
                    .partition(|l| l.interface_id == Some(interface_id));
                if !t.is_empty() {
                    new.lsas.insert(lsa.key(), with_links(&lsa, stay));
                    taken.extend(t);
                }
            }
            let mut found = !taken.is_empty();
            let mut metric = taken.first().map(|l| l.metric);
            let mut segment: Option<Option<Vec<Prefix>>> = None;
            for l in &taken {
                match l.kind {
                    LinkKind::PointToPoint | LinkKind::Virtual => {
                        peers.insert(l.id);
                        for peer in new.v3_router_lsas(old, l.id) {
                            let (back, kept): (Vec<RouterLink>, Vec<RouterLink>) =
                                links(&peer).iter().cloned().partition(|b| {
                                    b.kind == l.kind
                                        && b.id == router
                                        && b.neighbor_interface_id == Some(interface_id)
                                });
                            if back.is_empty() {
                                continue;
                            }
                            if new.router_id == Some(l.id) {
                                own_link_ifaces.extend(back.iter().filter_map(|b| b.interface_id));
                            }
                            new.lsas.insert(peer.key(), with_links(&peer, kept));
                        }
                    }
                    LinkKind::Transit => {
                        let Some(dr_if) = l.neighbor_interface_id else {
                            continue;
                        };
                        let Some(net) = new.v3_network(old, l.id, dr_if) else {
                            continue;
                        };
                        let Body::Network { attached, .. } = &net.body else {
                            continue;
                        };
                        let others: Vec<RouterId> =
                            attached.iter().copied().filter(|r| *r != router).collect();
                        peers.extend(others.iter().copied());
                        if let Some(own) = new.router_id
                            && others.contains(&own)
                            && let Some(id) = new.v3_transit_interface(old, own, l.id, dr_if)
                        {
                            own_link_ifaces.push(id);
                        }
                        let net_prefixes = new.v3_network_prefixes(old, l.id, dr_if);
                        let ps = resolved.clone().or_else(|| {
                            new.v3_segment_prefixes(router, Some(interface_id), &net_prefixes)
                        });
                        if net.adv_router != router {
                            new.v3_leave_network(&net, old, router, ps.as_deref());
                        } else {
                            new.lsas.remove(&net.key());
                            for x in new.v3_network_prefix_lsas(old, router, dr_if) {
                                new.lsas.remove(&x.key());
                            }
                            if let [peer] = others[..] {
                                if let Some((peer_if, m)) =
                                    new.v3_remove_transit(old, peer, router, dr_if)
                                {
                                    match new.v3_segment_prefixes(peer, peer_if, &net_prefixes) {
                                        Some(pp) => {
                                            new.v3_add_router_prefixes(old, peer, &pp, m, &net.span)
                                        }
                                        None => new.v3_prefix_gap(old, peer, peer_if),
                                    }
                                }
                            } else if others.len() >= 2 {
                                new.gaps.push(Gap {
                                    lsa_type: LsaType::Network,
                                    lsid: net.lsid,
                                    area: Some(old),
                                    detail: format!(
                                        "designated router {router} moved interface {interface_id} out of area {old}"
                                    ),
                                    reach: GapReach::FromCost(0),
                                });
                            }
                        }
                        segment = Some(ps);
                    }
                    LinkKind::Stub => {}
                }
            }
            let prefixes_here = match segment {
                Some(ps) => ps,
                None => resolved.clone(),
            };
            let link_key = LsaKey {
                no_area: false,
                area: old,
                lsa_type: LsaType::Link,
                lsid: network_lsid(interface_id),
                adv_router: router,
            };
            let has_link = new.lsas.contains_key(&link_key);
            if let Some(ps) = &prefixes_here {
                let removable: Vec<Prefix> =
                    ps.iter().copied().filter(|p| !shared.contains(p)).collect();
                if let Some(m) = new.v3_remove_router_prefixes(old, router, &removable) {
                    found = true;
                    metric.get_or_insert(m);
                }
                let kept: Vec<Prefix> = ps.iter().copied().filter(|p| shared.contains(p)).collect();
                let existing = new
                    .v3_router_prefix_lsas(Some(old), router)
                    .iter()
                    .flat_map(|l| prefix_entries(l).to_vec())
                    .find(|(p, _)| kept.contains(p));
                if let Some((_, m)) = existing {
                    found = true;
                    metric.get_or_insert(m);
                }
                if has_link {
                    found = true;
                }
                if found && !kept.is_empty() {
                    new.v3_shared_gap(old, router, interface_id, kept);
                }
            }
            if let Some(link) = new.lsas.remove(&link_key) {
                found = true;
                new.lsas.insert(
                    LsaKey { area, ..link_key },
                    Lsa {
                        area: Some(area),
                        ..link
                    },
                );
            }
            if !found {
                continue;
            }
            any = true;
            match prefixes_here {
                Some(ps) => {
                    let own_cost = new
                        .interfaces
                        .iter()
                        .filter(|_| new.router_id == Some(router))
                        .find(|i| i.interface_id == Some(interface_id))
                        .and_then(|i| i.cost);
                    moved.push((ps, metric.or(own_cost).unwrap_or(0)));
                }
                None => {
                    new.v3_prefix_gap(old, router, Some(interface_id));
                    unknown = true;
                }
            }
            let has_links = new
                .v3_router_lsas(old, router)
                .iter()
                .any(|l| !links(l).is_empty());
            if !has_links && new.v3_router_prefix_lsas(Some(old), router).is_empty() {
                for lsa in new.v3_router_lsas(old, router) {
                    new.lsas.remove(&lsa.key());
                }
            }
        }
        if new.router_id == Some(router)
            && new
                .interfaces
                .iter()
                .any(|i| i.interface_id == Some(interface_id) && i.area != Some(area))
        {
            any = true;
        }
        if !any && resolved.is_none() && !searched.is_empty() {
            // There was no matching link in any old area. A remote
            // loopback or stub can only withdraw the router's advertised
            // stub prefixes. It cannot change paths through another router.
            let mut candidates = BTreeSet::new();
            for old in &searched {
                let possible = new
                    .v3_router_prefix_lsas(Some(*old), router)
                    .iter()
                    .flat_map(|l| prefix_entries(l).iter().map(|(p, _)| *p))
                    .collect::<BTreeSet<_>>();
                candidates.extend(&possible);
                new.v3_unbound_stub(*old, router, interface_id, possible);
            }
            new.v3_unbound_stub(area, router, interface_id, candidates);
            any = true;
        }
        if !any {
            // Materializing a shared database alone is not a change.
            return (self.clone(), false);
        }
        if let Some(template) = &template {
            if new.v3_router_lsas(area, router).is_empty() {
                let lsa = Lsa {
                    lsa_type: LsaType::Router,
                    area: Some(area),
                    lsid: Ipv4Addr::UNSPECIFIED,
                    adv_router: router,
                    seq: None,
                    checksum: None,
                    generated: true,
                    virtual_link_endpoint: false,
                    age: None,
                    body: Body::Router { links: Vec::new() },
                    span: template.span.clone(),
                };
                new.lsas.insert(lsa.key(), lsa);
            }
            for (ps, m) in moved {
                new.v3_add_router_prefixes(area, router, &ps, m, &template.span);
            }
        } else if !moved.is_empty() {
            unknown = true;
        }
        if populated {
            new.gaps.push(Gap {
                lsa_type: LsaType::Router,
                lsid: router,
                area: Some(area),
                detail: format!(
                    "interface {interface_id} of router {router} moved into area {area}, and its adjacencies in the area are not known"
                ),
                reach: GapReach::FromCost(0),
            });
        }
        if unknown {
            new.v3_prefix_gap(area, router, Some(interface_id));
        }
        if new.router_id == Some(router) {
            let mut names: Vec<String> = Vec::new();
            for iface in &mut new.interfaces {
                if iface.interface_id == Some(interface_id) {
                    iface.area = Some(area);
                    names.push(iface.name.clone());
                }
            }
            let severed: Vec<(RouterId, String)> = new
                .neighbors
                .iter()
                .filter_map(|n| n.interface.clone().map(|i| (n.router_id, i)))
                .filter(|(_, i)| names.contains(i))
                .collect();
            new.neighbors.retain(|n| {
                !n.interface
                    .as_ref()
                    .is_some_and(|name| names.iter().any(|m| m == name))
            });
            new.v3_drop_link_lsas(&severed);
        } else if let Some(own) = new.router_id
            && peers.contains(&own)
        {
            let names: Vec<String> = new
                .interfaces
                .iter()
                .filter(|i| {
                    i.interface_id
                        .is_some_and(|id| own_link_ifaces.contains(&id))
                })
                .map(|i| i.name.clone())
                .collect();
            let severs = |n: &Neighbor| {
                n.router_id == router
                    && (names.is_empty()
                        || n.interface
                            .as_ref()
                            .is_none_or(|name| names.iter().any(|m| m == name)))
            };
            let severed: Vec<(RouterId, String)> = new
                .neighbors
                .iter()
                .filter(|n| severs(n))
                .filter_map(|n| n.interface.clone().map(|i| (n.router_id, i)))
                .collect();
            new.neighbors.retain(|n| !severs(n));
            new.v3_drop_link_lsas(&severed);
        }
        if new.router_id == Some(router) {
            let router_areas: BTreeSet<AreaId> = new
                .router_lsas(router)
                .iter()
                .filter_map(|l| l.area)
                .collect();
            new.area_types.retain(|a, _| router_areas.contains(a));
        }
        if area != BACKBONE && !new.area_types.contains_key(&area) {
            new.gaps.push(Gap::missing_v3_area_type(area));
        }
        new.invalidate_derived(true, crosses);
        (new, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ospf::{Interface, MAX_AGE, Neighbor};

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

    fn p2p(peer: &str, own: &str, metric: u32) -> RouterLink {
        RouterLink {
            kind: LinkKind::PointToPoint,
            id: v4(peer),
            data: Some(v4(own)),
            metric,
            interface_id: None,
            neighbor_interface_id: None,
        }
    }

    fn stub(net: &str, mask: &str, metric: u32) -> RouterLink {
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
    fn loopback_slash32_stub_matches_non_slash32_interface_config() {
        let mut db = Database::new(Version::V2, "default", "1");
        db.router_id = Some(v4("10.1.1.1"));
        db.interfaces.push(Interface {
            name: "Loopback0".to_string(),
            area: Some(v4("0.0.0.0")),
            address: Some((IpAddr::V4(v4("10.1.1.1")), Some(24))),
            prefixes: Vec::new(),
            extra_addresses: Vec::new(),
            interface_id: None,
            cost: Some(1),
            span: SourceSpan::line("if", 1),
        });
        db.insert(router_lsa(
            "10.1.1.1",
            "0.0.0.0",
            vec![
                stub("10.1.1.1", "255.255.255.255", 1),
                stub("192.0.2.0", "255.255.255.252", 10),
            ],
        ));

        let (costed, touched) = db.with_interface_cost(v4("10.1.1.1"), v4("10.1.1.1"), 42);
        assert!(touched);
        let r = costed
            .lsas
            .get(&router_key(v4("0.0.0.0"), v4("10.1.1.1")))
            .unwrap();
        assert!(
            links(r)
                .iter()
                .any(|l| l.kind == LinkKind::Stub && l.id == v4("10.1.1.1") && l.metric == 42)
        );
        assert_eq!(costed.interfaces[0].cost, Some(42));

        let (moved, touched) =
            db.with_interface_in_area(v4("10.1.1.1"), v4("10.1.1.1"), v4("0.0.0.1"));
        assert!(touched);
        let r_a1 = moved
            .lsas
            .get(&router_key(v4("0.0.0.1"), v4("10.1.1.1")))
            .unwrap();
        assert!(
            links(r_a1)
                .iter()
                .any(|l| l.kind == LinkKind::Stub && l.id == v4("10.1.1.1"))
        );
        assert_eq!(moved.interfaces[0].area, Some(v4("0.0.0.1")));
        assert!(moved.gaps.iter().any(|g| g.reach == GapReach::InterArea));
    }

    #[test]
    fn a_move_keeps_the_area_types_of_the_areas_of_the_router_and_an_area_of_no_known_type_is_a_gap()
     {
        let mut db = Database::new(Version::V2, "default", "1");
        db.router_id = Some(v4("10.0.0.1"));
        db.area_types = [
            (v4("0.0.0.0"), crate::ospf::AreaType::Normal),
            (v4("0.0.0.1"), crate::ospf::AreaType::Stub),
        ]
        .into_iter()
        .collect();
        db.insert(router_lsa(
            "10.0.0.1",
            "0.0.0.0",
            vec![stub("192.0.2.0", "255.255.255.252", 10)],
        ));
        let (moved, _) = db.with_interface_in_area(v4("10.0.0.1"), v4("192.0.2.1"), v4("0.0.0.1"));
        assert_eq!(
            moved.area_types.keys().collect::<Vec<_>>(),
            [&v4("0.0.0.1")]
        );
        assert!(moved.gaps.iter().all(|g| g.reach != GapReach::All));
        assert_eq!(moved.area_types[&v4(AREA1)], crate::ospf::AreaType::Stub);
        let (moved, _) = db.with_interface_in_area(v4("10.0.0.1"), v4("192.0.2.1"), v4("0.0.0.2"));
        assert!(moved.gaps.iter().any(|g| g.reach == GapReach::All
            && g.area == Some(v4("0.0.0.2"))
            && g.lsa_type == LsaType::Router
            && g.detail.contains("type")
            && g.detail.contains("0.0.0.2")));
    }

    #[test]
    fn move_p2p_interface_drops_dangling_p2p_updates_neighbors_and_marks_abr_summary_gap() {
        let mut db = Database::new(Version::V2, "default", "1");
        db.router_id = Some(v4("10.0.0.1"));
        db.interfaces.push(Interface {
            name: "eth0".to_string(),
            area: Some(v4("0.0.0.0")),
            address: Some((IpAddr::V4(v4("192.0.2.1")), Some(30))),
            prefixes: Vec::new(),
            extra_addresses: Vec::new(),
            interface_id: None,
            cost: Some(10),
            span: SourceSpan::line("if", 1),
        });
        db.neighbors.push(Neighbor {
            router_id: v4("10.0.0.2"),
            address: Some(IpAddr::V4(v4("192.0.2.2"))),
            interface: Some("eth0".to_string()),
            state: Some("FULL".to_string()),
            span: SourceSpan::line("nb", 1),
        });
        db.insert(router_lsa(
            "10.0.0.1",
            "0.0.0.0",
            vec![
                p2p("10.0.0.2", "192.0.2.1", 10),
                stub("192.0.2.0", "255.255.255.252", 10),
                stub("10.0.0.1", "255.255.255.255", 1),
            ],
        ));
        db.insert(router_lsa(
            "10.0.0.2",
            "0.0.0.0",
            vec![
                p2p("10.0.0.1", "192.0.2.2", 10),
                stub("192.0.2.0", "255.255.255.252", 10),
            ],
        ));

        let (moved, touched) =
            db.with_interface_in_area(v4("10.0.0.1"), v4("192.0.2.1"), v4("0.0.0.1"));
        assert!(touched);
        let r1_a1 = moved
            .lsas
            .get(&router_key(v4("0.0.0.1"), v4("10.0.0.1")))
            .unwrap();
        assert!(
            links(r1_a1)
                .iter()
                .all(|l| l.kind != LinkKind::PointToPoint)
        );
        assert!(
            links(r1_a1)
                .iter()
                .any(|l| l.kind == LinkKind::Stub && l.id == v4("192.0.2.0"))
        );
        let r2_a0 = moved
            .lsas
            .get(&router_key(v4("0.0.0.0"), v4("10.0.0.2")))
            .unwrap();
        assert!(
            links(r2_a0)
                .iter()
                .all(|l| l.kind != LinkKind::PointToPoint)
        );
        assert!(moved.neighbors.is_empty());
        assert!(moved.gaps.iter().any(|g| g.reach == GapReach::InterArea));

        let first = &moved.lsas[&router_key(v4(AREA0), v4("10.0.0.1"))];
        assert_eq!(links(first), [stub("10.0.0.1", "255.255.255.255", 1)]);
    }

    #[test]
    fn expired_router_lsas_are_skipped_by_changes() {
        let mut db = Database::new(Version::V2, "default", "1");
        let mut r = router_lsa(
            "10.0.0.1",
            "0.0.0.0",
            vec![stub("192.0.2.0", "255.255.255.252", 10)],
        );
        r.age = Some(MAX_AGE);
        db.insert(r);
        assert!(
            !db.with_interface_cost(v4("10.0.0.1"), v4("192.0.2.1"), 20)
                .1
        );
        assert!(
            !db.with_interface_in_area(v4("10.0.0.1"), v4("192.0.2.1"), v4("0.0.0.1"))
                .1
        );
    }

    const R1: &str = "203.0.113.1";
    const R2: &str = "203.0.113.2";
    const R3: &str = "203.0.113.3";
    const R4: &str = "203.0.113.4";
    const AREA0: &str = "0.0.0.0";
    const AREA1: &str = "0.0.0.1";

    fn pfx(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn v3_link(kind: LinkKind, peer: &str, own_if: u32, peer_if: u32, metric: u32) -> RouterLink {
        RouterLink {
            kind,
            id: v4(peer),
            data: None,
            metric,
            interface_id: Some(own_if),
            neighbor_interface_id: Some(peer_if),
        }
    }

    fn v3_lsa(lsa_type: LsaType, rid: &str, area: &str, lsid: u32, body: Body) -> Lsa {
        Lsa {
            lsa_type,
            area: Some(v4(area)),
            lsid: Ipv4Addr::from(lsid),
            adv_router: v4(rid),
            seq: None,
            checksum: None,
            generated: true,
            virtual_link_endpoint: false,
            age: None,
            body,
            span: SourceSpan::line(rid, 1),
        }
    }

    fn v3_router_lsa(rid: &str, area: &str, links: Vec<RouterLink>) -> Lsa {
        v3_lsa(LsaType::Router, rid, area, 0, Body::Router { links })
    }

    fn v3_prefix_lsa(rid: &str, area: &str, reference: Reference, prefixes: &[(&str, u32)]) -> Lsa {
        let lsid = match reference {
            Reference::Router => 0,
            Reference::Network(id) => id,
        };
        v3_lsa(
            LsaType::IntraAreaPrefix,
            rid,
            area,
            lsid,
            Body::IntraAreaPrefix {
                reference,
                router: v4(rid),
                prefixes: prefixes.iter().map(|(p, m)| (pfx(p), *m)).collect(),
            },
        )
    }

    fn v3_link_lsa(rid: &str, area: &str, if_id: u32, prefix: &str) -> Lsa {
        v3_lsa(
            LsaType::Link,
            rid,
            area,
            if_id,
            Body::Link {
                address: None,
                prefixes: vec![pfx(prefix)],
                interface: None,
            },
        )
    }

    fn v3_network_lsa(dr: &str, area: &str, dr_if: u32, attached: &[&str]) -> Lsa {
        v3_lsa(
            LsaType::Network,
            dr,
            area,
            dr_if,
            Body::Network {
                mask: None,
                attached: attached.iter().map(|r| v4(r)).collect(),
            },
        )
    }

    fn v3_iface(name: &str, area: &str, if_id: u32, prefix: &str, cost: u32) -> Interface {
        Interface {
            name: name.to_string(),
            area: Some(v4(area)),
            address: None,
            prefixes: vec![pfx(prefix)],
            extra_addresses: Vec::new(),
            interface_id: Some(if_id),
            cost: Some(cost),
            span: SourceSpan::line(name, 1),
        }
    }

    fn v3_neighbor(rid: &str, iface: &str) -> Neighbor {
        Neighbor {
            router_id: v4(rid),
            address: None,
            interface: Some(iface.to_string()),
            state: Some("FULL".to_string()),
            span: SourceSpan::line("nb", 1),
        }
    }

    fn get(db: &Database, area: &str, lsa_type: LsaType, lsid: u32, adv: &str) -> Option<Lsa> {
        db.lsas
            .get(&LsaKey {
                no_area: false,
                area: v4(area),
                lsa_type,
                lsid: Ipv4Addr::from(lsid),
                adv_router: v4(adv),
            })
            .cloned()
    }

    fn router_links(db: &Database, area: &str, rid: &str) -> Vec<RouterLink> {
        links(&get(db, area, LsaType::Router, 0, rid).unwrap()).to_vec()
    }

    fn router_prefixes(db: &Database, area: &str, rid: &str) -> Vec<(Prefix, u32)> {
        get(db, area, LsaType::IntraAreaPrefix, 0, rid)
            .map(|l| prefix_entries(&l).to_vec())
            .unwrap_or_default()
    }

    /// R1 and R2 on a point-to-point link with the prefix
    /// 2001:db8:12::/64, interface 1 at each end, and the loopback of R1.
    fn v3_p2p_pair(root: &str) -> Database {
        let mut db = Database::new(Version::V3, "default", "1");
        db.router_id = Some(v4(root));
        if root == R1 {
            db.interfaces
                .push(v3_iface("eth0", AREA0, 1, "2001:db8:12::/64", 10));
            db.interfaces
                .push(v3_iface("lo0", AREA0, 2, "2001:db8:ffff::1/128", 0));
            db.neighbors.push(v3_neighbor(R2, "eth0"));
        }
        db.insert(v3_router_lsa(
            R1,
            AREA0,
            vec![v3_link(LinkKind::PointToPoint, R2, 1, 1, 10)],
        ));
        db.insert(v3_router_lsa(
            R2,
            AREA0,
            vec![v3_link(LinkKind::PointToPoint, R1, 1, 1, 10)],
        ));
        db.insert(v3_prefix_lsa(
            R1,
            AREA0,
            Reference::Router,
            &[("2001:db8:12::/64", 10), ("2001:db8:ffff::1/128", 0)],
        ));
        db.insert(v3_prefix_lsa(
            R2,
            AREA0,
            Reference::Router,
            &[("2001:db8:12::/64", 10)],
        ));
        db
    }

    /// A broadcast segment 2001:db8:a::/64 with R3 as the designated
    /// router on its interface 1 and each router in `attached` on its
    /// interface 2 with the cost 10. R3 has the cost 5.
    fn v3_lan(root: &str, attached: &[&str], link_lsas: bool) -> Database {
        let mut db = Database::new(Version::V3, "default", "1");
        db.router_id = Some(v4(root));
        for r in attached {
            let (own_if, metric) = if *r == R3 { (1, 5) } else { (2, 10) };
            db.insert(v3_router_lsa(
                r,
                AREA0,
                vec![v3_link(LinkKind::Transit, R3, own_if, 1, metric)],
            ));
            if link_lsas {
                db.insert(v3_link_lsa(r, AREA0, own_if, "2001:db8:a::/64"));
            }
            if *r == root {
                db.interfaces
                    .push(v3_iface("eth1", AREA0, own_if, "2001:db8:a::/64", metric));
                for other in attached.iter().filter(|o| *o != r) {
                    db.neighbors.push(v3_neighbor(other, "eth1"));
                }
            }
        }
        db.insert(v3_network_lsa(R3, AREA0, 1, attached));
        db.insert(v3_prefix_lsa(
            R3,
            AREA0,
            Reference::Network(1),
            &[("2001:db8:a::/64", 0)],
        ));
        db
    }

    #[test]
    fn an_ospfv3_point_to_point_cost_sets_the_link_and_the_prefix_metric() {
        let db = v3_p2p_pair(R1);
        assert_eq!(
            db.with_interface_cost(v4(R1), v4("192.0.2.1"), 25),
            (db.clone(), false)
        );
        let (new, touched) = db.with_v3_interface_cost(v4(R1), 1, None, 25);
        assert!(touched);
        assert_eq!(
            router_links(&new, AREA0, R1),
            vec![v3_link(LinkKind::PointToPoint, R2, 1, 1, 25)]
        );
        assert_eq!(
            router_prefixes(&new, AREA0, R1),
            vec![
                (pfx("2001:db8:12::/64"), 25),
                (pfx("2001:db8:ffff::1/128"), 0)
            ]
        );
        assert_eq!(
            router_links(&new, AREA0, R2),
            vec![v3_link(LinkKind::PointToPoint, R1, 1, 1, 10)]
        );
        assert_eq!(new.interfaces[0].cost, Some(25));
        assert!(new.gaps.is_empty());

        let remote = v3_p2p_pair(R2);
        let (new, touched) = remote.with_v3_interface_cost(v4(R1), 1, None, 25);
        assert!(touched);
        assert_eq!(
            router_prefixes(&new, AREA0, R1),
            vec![
                (pfx("2001:db8:12::/64"), 10),
                (pfx("2001:db8:ffff::1/128"), 0)
            ]
        );
        assert_eq!(
            new.gaps,
            vec![Gap {
                lsa_type: LsaType::IntraAreaPrefix,
                lsid: Ipv4Addr::UNSPECIFIED,
                area: Some(v4(AREA0)),
                detail: format!(
                    "the prefixes of interface 1 of router {R1} in area {AREA0} are not known"
                ),
                reach: GapReach::FromCost(0),
            }]
        );

        let mut with_link = remote.clone();
        with_link.insert(v3_link_lsa(R1, AREA0, 1, "2001:db8:12::/64"));
        let given = [pfx("2001:db8:12::/64")];
        for (new, _) in [
            with_link.with_v3_interface_cost(v4(R1), 1, None, 25),
            remote.with_v3_interface_cost(v4(R1), 1, Some(&given), 25),
        ] {
            assert_eq!(
                router_prefixes(&new, AREA0, R1)[0],
                (pfx("2001:db8:12::/64"), 25)
            );
            assert!(new.gaps.is_empty());
        }

        let (new, touched) = db.with_v3_interface_cost(v4(R1), 2, None, 7);
        assert!(touched);
        assert_eq!(
            router_prefixes(&new, AREA0, R1)[1],
            (pfx("2001:db8:ffff::1/128"), 7)
        );
    }

    #[test]
    fn an_ospfv3_transit_cost_sets_only_the_transit_link() {
        let db = v3_lan(R1, &[R1, R3, R4], true);
        let (new, touched) = db.with_v3_interface_cost(v4(R1), 2, None, 30);
        assert!(touched);
        assert_eq!(
            router_links(&new, AREA0, R1),
            vec![v3_link(LinkKind::Transit, R3, 2, 1, 30)]
        );
        assert_eq!(
            get(&new, AREA0, LsaType::IntraAreaPrefix, 1, R3),
            get(&db, AREA0, LsaType::IntraAreaPrefix, 1, R3)
        );
        assert!(router_prefixes(&new, AREA0, R1).is_empty());
        assert!(new.gaps.is_empty());
        assert_eq!(new.interfaces[0].cost, Some(30));
    }

    #[test]
    fn an_ospfv3_point_to_point_adjacency_down_drops_both_links_and_keeps_the_prefixes() {
        crate::cases::check!(
            an_ospfv3_point_to_point_adjacency_down_drops_both_links_and_keeps_the_prefixes_case,
            an_ospfv3_adjacency_down_drops_the_link_lsa_of_the_neighbour,
        );
    }

    fn an_ospfv3_point_to_point_adjacency_down_drops_both_links_and_keeps_the_prefixes_case() {
        let db = v3_p2p_pair(R1);
        let (new, touched) = db.without_adjacency(v4(R2), v4(R1));
        assert!(touched);
        assert!(router_links(&new, AREA0, R1).is_empty());
        assert!(router_links(&new, AREA0, R2).is_empty());
        assert_eq!(
            router_prefixes(&new, AREA0, R1),
            router_prefixes(&db, AREA0, R1)
        );
        assert_eq!(
            router_prefixes(&new, AREA0, R2),
            router_prefixes(&db, AREA0, R2)
        );
        assert!(new.neighbors.is_empty());
        assert!(new.gaps.is_empty());
    }

    #[test]
    fn an_ospfv3_router_that_leaves_a_network_of_3_routers_keeps_the_designated_router() {
        crate::cases::check!(
            an_ospfv3_router_that_leaves_a_network_of_3_routers_keeps_the_designated_router_case,
            an_ospfv3_network_prefix_lsa_with_no_prefix_left_is_removed,
        );
    }

    fn an_ospfv3_router_that_leaves_a_network_of_3_routers_keeps_the_designated_router_case() {
        let db = v3_lan(R1, &[R1, R3, R4], true);
        let (new, touched) = db.without_adjacency(v4(R1), v4(R3));
        assert!(touched);
        assert!(router_links(&new, AREA0, R1).is_empty());
        assert_eq!(
            router_prefixes(&new, AREA0, R1),
            vec![(pfx("2001:db8:a::/64"), 10)]
        );
        assert_eq!(
            get(&new, AREA0, LsaType::Network, 1, R3).unwrap().body,
            Body::Network {
                mask: None,
                attached: vec![v4(R3), v4(R4)],
            }
        );
        assert_eq!(
            get(&new, AREA0, LsaType::IntraAreaPrefix, 1, R3),
            get(&db, AREA0, LsaType::IntraAreaPrefix, 1, R3)
        );
        assert_eq!(
            router_links(&new, AREA0, R4),
            vec![v3_link(LinkKind::Transit, R3, 2, 1, 10)]
        );
        assert_eq!(new.neighbors, vec![v3_neighbor(R4, "eth1")]);
        assert!(new.gaps.is_empty());

        let mut remote = v3_lan(R2, &[R1, R3, R4], false);
        remote.insert(v3_router_lsa(R2, AREA0, Vec::new()));
        let (new, _) = remote.without_adjacency(v4(R1), v4(R3));
        assert_eq!(
            router_prefixes(&new, AREA0, R1),
            vec![(pfx("2001:db8:a::/64"), 10)]
        );
        assert_eq!(
            new.gaps
                .iter()
                .map(|g| (g.lsa_type, g.reach.clone()))
                .collect::<Vec<_>>(),
            vec![(
                LsaType::IntraAreaPrefix,
                GapReach::Prefixes(vec![pfx("2001:db8:a::/64")])
            )]
        );

        assert!(new.gaps[0].detail.contains(R1) && new.gaps[0].detail.contains(R3));
        remote.insert(v3_link_lsa(R4, AREA0, 2, "2001:db8:a::/64"));
        let (known, changed) = remote.without_adjacency(v4(R1), v4(R3));
        assert!(changed);
        assert!(known.gaps.is_empty(), "{:?}", known.gaps);
        assert_eq!(
            new.lsas,
            known
                .lsas
                .iter()
                .filter(|(k, _)| k.lsa_type != LsaType::Link)
                .map(|(k, v)| (*k, v.clone()))
                .collect()
        );
        assert_eq!(
            router_prefixes(&known, AREA0, R1),
            [(pfx("2001:db8:a::/64"), 10)]
        );
    }

    #[test]
    fn an_ospfv3_network_of_2_routers_collapses_and_each_router_advertises_the_segment() {
        let db = v3_lan(R1, &[R1, R3], true);
        let (new, touched) = db.without_adjacency(v4(R3), v4(R1));
        assert!(touched);
        assert_eq!(get(&new, AREA0, LsaType::Network, 1, R3), None);
        assert_eq!(get(&new, AREA0, LsaType::IntraAreaPrefix, 1, R3), None);
        assert!(router_links(&new, AREA0, R1).is_empty());
        assert!(router_links(&new, AREA0, R3).is_empty());
        assert_eq!(
            router_prefixes(&new, AREA0, R1),
            vec![(pfx("2001:db8:a::/64"), 10)]
        );
        assert_eq!(
            router_prefixes(&new, AREA0, R3),
            vec![(pfx("2001:db8:a::/64"), 5)]
        );
        assert!(new.neighbors.is_empty());
        assert!(new.gaps.is_empty());
    }

    #[test]
    fn an_ospfv3_interface_in_another_area_moves_its_link_lsa_and_its_prefixes() {
        let mut db = v3_p2p_pair(R1);
        db.area_types
            .insert(v4(AREA0), crate::ospf::AreaType::Normal);
        db.area_types
            .insert(v4(AREA1), crate::ospf::AreaType::Normal);
        db.insert(v3_link_lsa(R1, AREA0, 1, "2001:db8:12::/64"));
        let (new, touched) = db.with_v3_interface_in_area(v4(R1), 1, None, v4(AREA1));
        assert!(touched);
        assert!(router_links(&new, AREA0, R1).is_empty());
        assert!(router_links(&new, AREA0, R2).is_empty());
        assert_eq!(
            router_prefixes(&new, AREA0, R1),
            vec![(pfx("2001:db8:ffff::1/128"), 0)]
        );
        assert_eq!(
            router_prefixes(&new, AREA0, R2),
            vec![(pfx("2001:db8:12::/64"), 10)]
        );
        assert!(router_links(&new, AREA1, R1).is_empty());
        assert_eq!(
            router_prefixes(&new, AREA1, R1),
            vec![(pfx("2001:db8:12::/64"), 10)]
        );
        assert_eq!(get(&new, AREA0, LsaType::Link, 1, R1), None);
        assert_eq!(
            get(&new, AREA1, LsaType::Link, 1, R1).map(|l| l.body),
            Some(v3_link_lsa(R1, AREA1, 1, "2001:db8:12::/64").body)
        );
        assert_eq!(new.interfaces[0].area, Some(v4(AREA1)));
        assert!(new.neighbors.is_empty());
        assert_eq!(
            new.area_types.get(&v4(AREA1)),
            Some(&crate::ospf::AreaType::Normal)
        );
        assert!(new.gaps.iter().all(|g| g.reach == GapReach::InterArea));
        assert!(!new.gaps.is_empty());

        let (moved, touched) = new.with_v3_interface_in_area(v4(R1), 2, None, v4(AREA1));
        assert!(touched);
        assert_eq!(get(&moved, AREA0, LsaType::Router, 0, R1), None);
        assert_eq!(get(&moved, AREA0, LsaType::IntraAreaPrefix, 0, R1), None);
        assert_eq!(
            router_prefixes(&moved, AREA1, R1),
            vec![
                (pfx("2001:db8:12::/64"), 10),
                (pfx("2001:db8:ffff::1/128"), 0)
            ]
        );
    }

    #[test]
    fn an_ospfv3_move_into_an_area_of_no_known_type_is_a_gap_of_each_route() {
        crate::cases::check!(
            an_ospfv3_move_into_an_area_of_no_known_type_is_a_gap_of_each_route_case,
            an_ospfv3_move_into_a_stub_area_is_a_gap_of_the_external_routes,
            an_ospfv3_move_of_another_router_into_an_area_of_no_known_type_is_a_gap_of_each_route,
        );
    }

    fn an_ospfv3_move_into_an_area_of_no_known_type_is_a_gap_of_each_route_case() {
        let type_gap = |db: &Database, area: &str| {
            db.gaps.iter().any(|g| {
                g.reach == GapReach::All
                    && g.area == Some(v4(area))
                    && g.lsa_type == LsaType::Router
                    && g.detail.contains("type")
                    && g.detail.contains(area)
            })
        };
        let mut db = v3_p2p_pair(R1);
        db.area_types
            .insert(v4(AREA0), crate::ospf::AreaType::Normal);
        let (moved, touched) = db.with_v3_interface_in_area(v4(R1), 1, None, v4(AREA1));
        assert!(touched);
        assert!(type_gap(&moved, AREA1));
        assert_eq!(
            moved
                .gaps
                .iter()
                .map(|g| g.reach.clone())
                .collect::<Vec<_>>(),
            [GapReach::All, GapReach::InterArea, GapReach::External]
        );
        assert_eq!(moved.area_types.get(&v4(AREA1)), None);

        db.area_types.insert(v4(AREA1), crate::ospf::AreaType::Stub);
        let (moved, _) = db.with_v3_interface_in_area(v4(R1), 1, None, v4(AREA1));
        assert!(!type_gap(&moved, AREA1));
        assert_eq!(
            moved
                .gaps
                .iter()
                .map(|g| g.reach.clone())
                .collect::<Vec<_>>(),
            [GapReach::InterArea, GapReach::External]
        );
        assert_eq!(
            moved.area_types.get(&v4(AREA1)),
            Some(&crate::ospf::AreaType::Stub)
        );

        let mut in_area1 = Database::new(Version::V3, "default", "1");
        in_area1.router_id = Some(v4(R1));
        in_area1
            .interfaces
            .push(v3_iface("lo0", AREA1, 2, "2001:db8:ffff::1/128", 0));
        in_area1.insert(v3_router_lsa(R1, AREA1, Vec::new()));
        in_area1.insert(v3_prefix_lsa(
            R1,
            AREA1,
            Reference::Router,
            &[("2001:db8:ffff::1/128", 0)],
        ));
        let (moved, touched) = in_area1.with_v3_interface_in_area(v4(R1), 2, None, v4(AREA0));
        assert!(touched);
        assert!(moved.gaps.iter().all(|g| g.reach != GapReach::All));

        assert_eq!(
            moved
                .gaps
                .iter()
                .map(|g| g.reach.clone())
                .collect::<Vec<_>>(),
            [GapReach::InterArea, GapReach::External]
        );
    }

    #[test]
    fn an_ospfv3_designated_router_that_moves_out_of_a_network_of_2_routers_collapses_it() {
        let db = v3_lan(R3, &[R1, R3], true);
        let (new, touched) = db.with_v3_interface_in_area(v4(R3), 1, None, v4(AREA1));
        assert!(touched);
        assert_eq!(get(&new, AREA0, LsaType::Network, 1, R3), None);
        assert_eq!(get(&new, AREA0, LsaType::IntraAreaPrefix, 1, R3), None);
        assert!(router_links(&new, AREA0, R1).is_empty());
        assert_eq!(
            router_prefixes(&new, AREA0, R1),
            vec![(pfx("2001:db8:a::/64"), 10)]
        );
        assert_eq!(get(&new, AREA0, LsaType::Router, 0, R3), None);
        assert_eq!(
            router_prefixes(&new, AREA1, R3),
            vec![(pfx("2001:db8:a::/64"), 5)]
        );
        assert!(new.neighbors.is_empty());
    }

    #[test]
    fn an_ospfv3_cost_of_an_interface_whose_prefix_is_on_a_second_interface_is_a_gap() {
        let check = |d: &Database, moved: bool| {
            let expected = GapReach::Prefixes(vec![pfx("2001:db8:12::/64")]);
            assert_eq!(d.gaps.len(), 1 + usize::from(moved), "{:?}", d.gaps);
            let g = &d.gaps[0];
            assert_eq!(
                (g.lsa_type, g.area, &g.reach),
                (LsaType::IntraAreaPrefix, Some(v4(AREA0)), &expected)
            );
            assert!(g.detail.contains(R1) && g.detail.contains("interface 1"));
            if moved {
                assert_eq!(d.gaps[1].reach, GapReach::InterArea);
            }
        };
        let mut db = v3_p2p_pair(R1);
        db.interfaces
            .push(v3_iface("eth9", AREA0, 3, "2001:db8:12::/64", 5));
        let (new, _) = db.with_v3_interface_cost(v4(R1), 1, None, 25);
        check(&new, false);
        db.interfaces.last_mut().unwrap().prefixes = vec![pfx("2001:db8:99::/64")];
        let (clean, touched) = db.with_v3_interface_cost(v4(R1), 1, None, 25);
        assert!(touched && clean.gaps.is_empty());
        assert!(router_prefixes(&clean, AREA0, R1).contains(&(pfx("2001:db8:12::/64"), 25)));

        let mut remote = v3_p2p_pair(R2);
        remote.insert(v3_link_lsa(R1, AREA0, 1, "2001:db8:12::/64"));
        remote.insert(v3_link_lsa(R1, AREA0, 3, "2001:db8:12::/64"));
        let (new, _) = remote.with_v3_interface_cost(v4(R1), 1, None, 25);
        check(&new, false);
        remote
            .area_types
            .insert(v4(AREA1), crate::ospf::AreaType::Normal);
        let (new, _) = remote.with_v3_interface_in_area(v4(R1), 1, None, v4(AREA1));
        check(&new, true);
        let distinct = v3_link_lsa(R1, AREA0, 3, "2001:db8:99::/64");
        remote.lsas.insert(distinct.key(), distinct);
        let (clean, touched) = remote.with_v3_interface_in_area(v4(R1), 1, None, v4(AREA1));
        assert!(touched);
        assert_eq!(clean.gaps.len(), 1);
        assert_eq!(clean.gaps[0].reach, GapReach::InterArea);
        assert_eq!(
            router_prefixes(&clean, AREA0, R1),
            [(pfx("2001:db8:ffff::1/128"), 0)]
        );
    }

    fn an_ospfv3_move_into_a_stub_area_is_a_gap_of_the_external_routes() {
        let mut db = v3_p2p_pair(R1);
        db.area_types
            .insert(v4(AREA0), crate::ospf::AreaType::Normal);
        // R4 and its host remain reachable over an independent backbone link.
        let mut local = router_links(&db, AREA0, R1);
        local.push(v3_link(LinkKind::PointToPoint, R4, 3, 1, 7));
        let own = v3_router_lsa(R1, AREA0, local);
        db.lsas.insert(own.key(), own);
        db.insert(v3_router_lsa(
            R4,
            AREA0,
            vec![v3_link(LinkKind::PointToPoint, R1, 1, 3, 7)],
        ));
        db.insert(v3_prefix_lsa(
            R4,
            AREA0,
            Reference::Router,
            &[("2001:db8:ffff::4/128", 0)],
        ));
        let mut peer = v3_link_lsa(R4, AREA0, 1, "2001:db8:14::/64");
        let Body::Link { address, .. } = &mut peer.body else {
            unreachable!()
        };
        *address = Some("fe80::4".parse().unwrap());
        db.insert(peer);
        db.area_types.insert(v4(AREA1), crate::ospf::AreaType::Stub);
        let (moved, touched) = db.with_v3_interface_in_area(v4(R1), 1, None, v4(AREA1));
        assert!(touched);
        assert!(
            moved.gaps.iter().any(|g| g.reach == GapReach::External),
            "{:#?}",
            moved.gaps
        );

        assert_eq!(moved.gaps.len(), 2);
        assert_eq!(moved.gaps[0].reach, GapReach::InterArea);
        let g = &moved.gaps[1];
        assert_eq!(
            (g.lsa_type, g.area, &g.reach),
            (LsaType::External, None, &GapReach::External)
        );
        assert!(g.detail.contains("external") && g.detail.contains("stale"));
        db.area_types
            .insert(v4(AREA1), crate::ospf::AreaType::Normal);
        let (normal, touched) = db.with_v3_interface_in_area(v4(R1), 1, None, v4(AREA1));
        assert!(touched);
        assert_eq!(normal.gaps, [moved.gaps[0].clone()]);
        for view in [&normal, &moved] {
            let result = crate::ospf::compute(
                view,
                v4(R1),
                &crate::ospf::OspfProfile::of(crate::Platform::Iosxe),
            );
            let r = result.route(pfx("2001:db8:ffff::4/128")).unwrap();
            assert_eq!(r.known_metric(), Some(7));
            assert_eq!(r.next_hops.len(), 1);
            assert_eq!(r.next_hops[0].gateway.to_string(), "fe80::4");
        }
    }

    fn an_ospfv3_move_of_another_router_into_an_area_of_no_known_type_is_a_gap_of_each_route() {
        let mut remote = v3_p2p_pair(R2);
        remote
            .area_types
            .insert(v4(AREA0), crate::ospf::AreaType::Normal);
        remote.insert(v3_link_lsa(R1, AREA0, 1, "2001:db8:12::/64"));
        let (moved, touched) = remote.with_v3_interface_in_area(v4(R1), 1, None, v4(AREA1));
        assert!(touched);
        assert!(
            moved
                .gaps
                .iter()
                .any(|g| g.reach == GapReach::All && g.area == Some(v4(AREA1))),
            "{:#?}",
            moved.gaps
        );

        assert_eq!(
            moved
                .gaps
                .iter()
                .filter(|g| g.reach == GapReach::All)
                .map(|g| g.area)
                .collect::<Vec<_>>(),
            [Some(v4(AREA1))]
        );
        remote
            .area_types
            .insert(v4(AREA1), crate::ospf::AreaType::Normal);
        let (known, touched) = remote.with_v3_interface_in_area(v4(R1), 1, None, v4(AREA1));
        assert!(touched);
        assert_eq!(known.gaps.len(), 1);
        assert_eq!(known.gaps[0].reach, GapReach::InterArea);
        assert_eq!(known.lsas, moved.lsas);
    }

    #[test]
    fn an_ospfv3_move_into_an_area_with_another_router_is_a_gap_of_the_area() {
        let mut db = v3_p2p_pair(R1);
        db.area_types
            .insert(v4(AREA0), crate::ospf::AreaType::Normal);
        db.area_types
            .insert(v4(AREA1), crate::ospf::AreaType::Normal);
        db.insert(v3_router_lsa(R4, AREA1, Vec::new()));
        let (moved, _) = db.with_v3_interface_in_area(v4(R1), 1, None, v4(AREA1));
        assert!(
            moved
                .gaps
                .iter()
                .any(|g| g.reach == GapReach::FromCost(0) && g.area == Some(v4(AREA1))),
            "{:#?}",
            moved.gaps
        );

        assert_eq!(moved.gaps.len(), 2);
        let g = &moved.gaps[0];
        assert_eq!(
            (g.lsa_type, g.area, g.lsid, &g.reach),
            (
                LsaType::Router,
                Some(v4(AREA1)),
                v4(R1),
                &GapReach::FromCost(0)
            )
        );
        assert!(g.detail.contains("adjacencies") && g.detail.contains("interface 1"));
        assert_eq!(moved.gaps[1].reach, GapReach::InterArea);
        db.lsas.retain(|_, l| l.adv_router != v4(R4));
        let (empty, touched) = db.with_v3_interface_in_area(v4(R1), 1, None, v4(AREA1));
        assert!(touched);
        assert_eq!(empty.gaps, [moved.gaps[1].clone()]);
    }

    fn an_ospfv3_adjacency_down_drops_the_link_lsa_of_the_neighbour() {
        let mut db = v3_p2p_pair(R1);
        let mut far = v3_link_lsa(R2, AREA0, 1, "2001:db8:12::/64");
        if let Body::Link { interface, .. } = &mut far.body {
            *interface = Some("eth0".to_string());
        }
        db.insert(far);
        let independent = v3_link_lsa(R2, AREA0, 2, "2001:db8:24::/64");
        db.insert(independent.clone());
        assert!(get(&db, AREA0, LsaType::Link, 1, R2).is_some());
        let (new, touched) = db.without_adjacency(v4(R1), v4(R2));
        assert!(touched);
        assert_eq!(get(&new, AREA0, LsaType::Link, 1, R2), None);

        assert_eq!(get(&new, AREA0, LsaType::Link, 2, R2), Some(independent));
        assert!(new.neighbors.is_empty());
        assert!(router_links(&new, AREA0, R2).is_empty());
    }

    fn an_ospfv3_network_prefix_lsa_with_no_prefix_left_is_removed() {
        let mut db = v3_lan(R1, &[R1, R3, R4], true);
        db.interfaces[0].prefixes = vec![pfx("2001:db8:1a::/64")];
        let net = v3_prefix_lsa(R3, AREA0, Reference::Network(1), &[("2001:db8:1a::/64", 0)]);
        db.lsas.insert(net.key(), net);
        let (new, touched) = db.without_adjacency(v4(R1), v4(R3));
        assert!(touched);
        assert_eq!(get(&new, AREA0, LsaType::IntraAreaPrefix, 1, R3), None);

        assert_eq!(
            get(&new, AREA0, LsaType::Network, 1, R3).unwrap().body,
            Body::Network {
                mask: None,
                attached: vec![v4(R3), v4(R4)]
            }
        );
        assert_eq!(
            router_prefixes(&new, AREA0, R1),
            [(pfx("2001:db8:1a::/64"), 10)]
        );
        assert_eq!(
            router_links(&new, AREA0, R4),
            [v3_link(LinkKind::Transit, R3, 2, 1, 10)]
        );
    }
}
