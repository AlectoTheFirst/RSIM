//! The changes of an OSPFv2 database: an interface cost, an adjacency
//! down, an interface in another area. Each change gives a new database and
//! a flag that is false when the change alters nothing. The database that
//! a change reads stays the same. A change of an OSPFv3 database gives a
//! gap of each route.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use rsim_core::Prefix;

use super::spf::v2_prefix;
use super::{
    AreaId, Body, Database, Gap, GapReach, LinkKind, Lsa, LsaKey, LsaType, RouterId, RouterLink,
    Version,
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

    /// The database with a gap of each route, for a change of an OSPFv3
    /// database.
    fn not_modelled(&self) -> Database {
        let mut new = self.clone();
        new.gaps.push(Gap {
            lsa_type: LsaType::Router,
            lsid: Ipv4Addr::UNSPECIFIED,
            area: None,
            detail: "a change of an OSPFv3 database is not modelled".to_string(),
            reach: GapReach::All,
        });
        new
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

    fn invalidate_derived(&mut self, force_summary_gap: bool) {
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
        if had_external {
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
    /// subnet, in each area.
    pub fn with_interface_cost(
        &self,
        router: RouterId,
        address: Ipv4Addr,
        cost: u32,
    ) -> (Database, bool) {
        if self.version != Version::V2 {
            return (self.not_modelled(), true);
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
            new.invalidate_derived(false);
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
    /// stays the same.
    pub fn without_adjacency(&self, a: RouterId, b: RouterId) -> (Database, bool) {
        if self.version != Version::V2 {
            return (self.not_modelled(), true);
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
            new.invalidate_derived(false);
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
    /// segment moves with its own change.
    pub fn with_interface_in_area(
        &self,
        router: RouterId,
        address: Ipv4Addr,
        area: AreaId,
    ) -> (Database, bool) {
        if self.version != Version::V2 {
            return (self.not_modelled(), true);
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
        new.invalidate_derived(router_areas.len() > 1);
        (new, true)
    }
}

#[cfg(test)]
mod tests {
    use rsim_core::SourceSpan;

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
        let (moved, _) = db.with_interface_in_area(v4("10.0.0.1"), v4("192.0.2.1"), v4("0.0.0.2"));
        assert!(moved.gaps.iter().any(
            |g| g.reach == GapReach::All && g.detail == "the type of area 0.0.0.2 is not known"
        ));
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
}
