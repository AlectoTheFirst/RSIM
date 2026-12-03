//! The changes of an OSPFv2 database: an interface cost, an adjacency
//! down, an interface in another area. Each change gives a new database and
//! a flag that is false when the change alters nothing. The database that
//! a change reads stays the same.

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
            .filter(|l| l.lsa_type == LsaType::Router && l.adv_router == router)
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

    fn invalidate_derived(&mut self) {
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
        if had_summary {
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
            new.invalidate_derived();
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
            return (self.clone(), false);
        }
        let mut new = self.clone();
        new.materialize_lsas();
        let mut changed = false;
        for area in new.areas() {
            let (Some(la), Some(lb)) = (
                new.lsas.get(&router_key(area, a)).cloned(),
                new.lsas.get(&router_key(area, b)).cloned(),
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
                .filter(|l| l.lsa_type == LsaType::Network && l.area == Some(area))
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
            new.invalidate_derived();
        }
        (new, changed)
    }

    /// Detaches `leaving` from the network LSA `net` in this database.
    fn detach(&mut self, net: &Lsa, area: AreaId, leaving: RouterId) {
        if let Some(leaver) = self.lsas.get(&router_key(area, leaving)).cloned() {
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
        if let Some(dr) = self.lsas.get(&router_key(area, net.adv_router)).cloned() {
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
            return (self.clone(), false);
        }
        let mut new = self.clone();
        new.materialize_lsas();
        let snapshot = new.clone();
        let mut moved: Vec<RouterLink> = Vec::new();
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
            if stay.is_empty() {
                new.lsas.remove(&lsa.key());
            } else {
                new.lsas.insert(lsa.key(), with_links(&lsa, stay));
            }
            if let Some(old_area) = lsa.area {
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
                    if net.adv_router == router {
                        new.lsas.remove(&net.key());
                        if remaining.len() == 1 {
                            if let Some(peer) =
                                new.lsas.get(&router_key(old_area, remaining[0])).cloned()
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
                        if let Some(dr) =
                            new.lsas.get(&router_key(old_area, net.adv_router)).cloned()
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
        let target = new
            .lsas
            .get(&router_key(area, router))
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
        new.invalidate_derived();
        (new, true)
    }
}
