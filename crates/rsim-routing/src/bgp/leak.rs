//! The transfers of a path between the processes of one device.
//!
//! - With `advertise l2vpn evpn`, the unicast selection of a VRF is an EVPN
//!   IP prefix route (RFC 9136) of the process of the default VRF with the
//!   route distinguisher of the VRF. The path is a local path with the
//!   attributes of the selection, the local weight, the EVPN export route
//!   targets of the VRF and the address of the tunnel end as its next hop.
//!   A selection from an EVPN import or a VRF leak is not advertised.
//! - A VRF imports an EVPN IP prefix route of the process of the default VRF
//!   whose route targets hold an EVPN import route target of the VRF. A path
//!   whose route distinguisher equals the VRF's own route distinguisher and a
//!   path whose next hop is the tunnel end of the VRF, as a local path of
//!   another VRF or a path from the other switch of a vPC pair with a shared
//!   tunnel end, are not imported (RFC 4271 section 5.1.3). The import of a
//!   path with a next hop into a VRF with no tunnel end is unknown. The
//!   imported path clears the weight and the ORIGINATOR_ID, keeps the
//!   CLUSTER_LIST and the address of the peer, rewrites `peer.kind` when
//!   local, and resolves its next hop in the VRF of the underlay
//!   (`VrfTargets::evpn_underlay`).
//! - A VRF imports an EVPN MAC/IP advertisement route of another device by
//!   the same route targets when the path has the router MAC extended
//!   community of symmetric IRB (RFC 9135 section 8.1). The imported path
//!   is the host route of the IP address of the route.
//! - A VRF imports the unicast selection of another VRF of the device when
//!   an export route target of that VRF is an import route target of the
//!   importing VRF. The leaked path has the weight 0 and the export route
//!   targets, as in HST `simul/rib.py`, and its next hop resolves in the
//!   exporting VRF. A leaked path is not leaked again.

use std::collections::BTreeSet;

use super::process::BgpProcess;
use super::session::Offer;
use super::stage::{ObjectRef, RoutingStage};
use super::{
    BgpPath, DEFAULT_VRF, ExtCommunity, Family, Leaked, LocalOrigin, Peer, Reason, RouteKey,
    SessionKind, Unknown,
};

/// The EVPN IP prefix path at the process `default` of the default VRF for
/// the best path `best` of the process `vrf` of the same device.
pub fn evpn_export(
    vrf: &BgpProcess,
    default: &BgpProcess,
    best: &BgpPath,
    key: &RouteKey,
) -> Offer {
    if best.leaked.is_some()
        || !vrf.targets.advertises(RouteKey::unicast(key.prefix).family)
        || vrf.targets.rd.is_none()
    {
        return Offer::None;
    }
    let Some(profile) = default.profile() else {
        return Offer::Unknown(Unknown::new(Reason::NoBgpProfile, default.device.clone()));
    };
    let Some(next_hop) = vrf.targets.evpn_next_hop else {
        return Offer::Unknown(Unknown::new(
            Reason::TunnelEndNotKnown,
            format!("vrf {} at {}", vrf.vrf, vrf.device),
        ));
    };
    let mut p = best.clone();
    p.redistributed_distance = None;
    p.peer_id_choices = None;
    p.peer = Peer {
        address: None,
        router_id: default.router_id,
        asn: default.asn,
        kind: SessionKind::Local(LocalOrigin::Redistribute),
    };
    p.next_hop = Some(next_hop);
    p.replace_weight(profile.local_weight);
    p.igp_cost = 0;
    p.tag = None;
    p.tag_choices = None;
    p.tag_evidence = super::AttributeEvidence::Known;
    p.originator_id = None;
    p.cluster_list.clear();
    p.set_reflection(Default::default());
    p.ext_communities.extend(
        vrf.targets
            .evpn_export_for(RouteKey::unicast(key.prefix).family)
            .iter()
            .map(|t| ExtCommunity::RouteTarget(*t)),
    );
    p.spans.extend(vrf.targets.spans.iter().cloned());
    Offer::Path(p)
}

/// Only a local origination can use the importing process's ID.
/// A remote path keeps its originator or advertising peer ID when
/// the import clears ORIGINATOR_ID. An uncollected ID stays unknown.
fn imported_peer(vrf: &BgpProcess, best: &BgpPath) -> Peer {
    let mut peer = best.peer;
    peer.router_id = if best.reflection().originator_id.resolved() {
        best.originator_id.or(peer.router_id)
    } else {
        None
    };
    if matches!(peer.kind, SessionKind::Local(_)) {
        peer.router_id = peer.router_id.or(vrf.router_id);
        peer.asn = vrf.asn;
        peer.kind = SessionKind::Ibgp;
    }
    peer
}

/// The path that the process `vrf` imports for the best path `best` of the
/// EVPN route `key` of the process of the default VRF of its device.
pub fn evpn_import(vrf: &BgpProcess, best: &BgpPath, key: &RouteKey) -> Offer {
    if vrf.vrf == DEFAULT_VRF {
        return Offer::None;
    }
    let rd = key.rd;
    if key.family == Family::EvpnMacIp && matches!(best.peer.kind, SessionKind::Local(_)) {
        return Offer::None;
    }
    if matches!(best.peer.kind, SessionKind::Local(_)) && (rd.is_none() || rd == vrf.targets.rd) {
        return Offer::None;
    }
    if best.next_hop.is_some() && best.next_hop == vrf.targets.evpn_next_hop {
        return Offer::None;
    }
    let imports = vrf
        .targets
        .evpn_import_for(RouteKey::unicast(key.prefix).family);
    if imports.is_empty() {
        return Offer::None;
    }
    let missing_mac = key.family == Family::EvpnMacIp && best.router_mac().is_none();
    if missing_mac || !best.route_targets().any(|t| imports.contains(&t)) {
        if best.community_evidence().extended.resolved() {
            return Offer::None;
        }
        return Offer::Unknown(Unknown::new(
            Reason::PathAttributesNotCollected,
            format!(
                "extended communities for {} in vrf {} at {}",
                key.prefix, vrf.vrf, vrf.device
            ),
        ));
    }
    if best.next_hop.is_some() && vrf.targets.evpn_next_hop.is_none() {
        return Offer::Unknown(Unknown::new(
            Reason::TunnelEndNotKnown,
            format!("vrf {} at {}", vrf.vrf, vrf.device),
        ));
    }
    let mut p = best.clone();
    p.redistributed_distance = None;
    p.replace_weight(0);
    p.originator_id = None;
    p.peer = imported_peer(vrf, best);
    p.set_reflection(super::ReflectionEvidence {
        cluster_list: best.reflection().cluster_list,
        ..Default::default()
    });
    p.leaked = Some(Box::new(Leaked {
        vrf: vrf
            .targets
            .evpn_underlay
            .clone()
            .unwrap_or_else(|| DEFAULT_VRF.to_string()),
        evpn: true,
    }));
    p.spans.extend(vrf.targets.spans.iter().cloned());
    Offer::Path(p)
}

/// The path that the process `to` imports for the best path `best` of the
/// process `from` of another VRF of the same device.
pub fn vrf_leak(from: &BgpProcess, to: &BgpProcess, best: &BgpPath, key: &RouteKey) -> Offer {
    if best.leaked.is_some()
        || from.vrf == to.vrf
        || from
            .targets
            .export_for(key.family)
            .is_disjoint(to.targets.import_for(key.family))
    {
        return Offer::None;
    }
    let mut p = best.clone();
    p.redistributed_distance = None;
    p.replace_weight(0);
    p.originator_id = None;
    p.cluster_list.clear();
    // A redistribution tag describes a local RIB, not an attribute
    // advertised with the VPN route. Preserve the export targets.
    p.tag = None;
    p.tag_choices = None;
    p.tag_evidence = super::AttributeEvidence::Known;
    p.peer = imported_peer(to, best);
    p.set_reflection(Default::default());
    p.peer.address = None;
    p.ext_communities.extend(
        from.targets
            .export_for(key.family)
            .iter()
            .map(|t| ExtCommunity::RouteTarget(*t)),
    );
    p.leaked = Some(Box::new(Leaked {
        vrf: from.vrf.clone(),
        evpn: false,
    }));
    p.spans.extend(to.targets.spans.iter().cloned());
    Offer::Path(p)
}

/// The form of a transfer between 2 processes of one device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LeakKind {
    /// A VRF selection to an EVPN IP prefix route of the default VRF.
    EvpnExport,
    /// An EVPN IP prefix route of the default VRF to a VRF.
    EvpnImport,
    /// A VRF selection to another VRF by the route targets.
    Vrf,
}

/// The stage of one transfer between 2 processes of one device for one
/// route.
pub struct LeakStage<'a> {
    pub from: &'a BgpProcess,
    pub to: &'a BgpProcess,
    pub kind: LeakKind,
    /// The key of the route at `from`.
    pub key: RouteKey,
}

impl RoutingStage for LeakStage<'_> {
    type Input = BgpPath;
    type Output = Offer;

    fn name(&self) -> &'static str {
        match self.kind {
            LeakKind::EvpnExport => "bgp evpn export",
            LeakKind::EvpnImport => "bgp evpn import",
            LeakKind::Vrf => "bgp vrf leak",
        }
    }

    /// The profile and the process of both ends.
    fn reads(&self) -> BTreeSet<ObjectRef> {
        let mut out = BTreeSet::new();
        for p in [self.from, self.to] {
            out.insert(ObjectRef::Profile(p.platform));
            out.insert(ObjectRef::Process {
                device: p.device.clone(),
                vrf: p.vrf.clone(),
            });
        }
        out
    }

    fn run(&self, best: &BgpPath) -> Offer {
        match self.kind {
            LeakKind::EvpnExport => evpn_export(self.from, self.to, best, &self.key),
            LeakKind::EvpnImport => evpn_import(self.to, best, &self.key),
            LeakKind::Vrf => vrf_leak(self.from, self.to, best, &self.key),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::{AsPath, Asn, AttributeEvidence, RouteDistinguisher, ScalarEvidence};
    use crate::platform::Platform;

    #[test]
    fn unread_extended_communities_cannot_exclude_a_possible_evpn_import() {
        let mut tenant = BgpProcess::new(
            "leaf",
            "blue",
            Some(Platform::Nxos),
            Asn(65100),
            std::net::Ipv4Addr::new(192, 0, 2, 1),
        );
        let rd = RouteDistinguisher("192.0.2.2:42".parse().unwrap());
        let prefix = "203.0.113.1/32".parse().unwrap();
        let mut host = RouteKey::evpn_mac_ip(rd, prefix);
        host.binding = Some((0, [2, 0, 0, 0, 0, 1]));
        let remote = "192.0.2.2".parse().unwrap();
        let peer = Peer {
            address: Some(remote),
            router_id: None,
            asn: Asn(65001),
            kind: SessionKind::Ebgp,
        };
        let rt = "65100:1".parse().unwrap();
        tenant.targets.evpn_next_hop = Some("192.0.2.1".parse().unwrap());
        for key in [host, RouteKey::evpn_ip_prefix(rd, prefix)] {
            for known in [true, false] {
                for target in [false, true] {
                    for router in [false, true] {
                        let mut path = BgpPath::new(peer, Some(remote), AsPath::sequence(&[65001]));
                        path.attributes_collected = known;
                        if target {
                            path.ext_communities.insert(ExtCommunity::RouteTarget(rt));
                        }
                        if router {
                            path.ext_communities
                                .insert(ExtCommunity::router_mac([2, 0, 0, 0, 0, 2]));
                        }
                        tenant.targets.evpn_import.clear();
                        assert_eq!(evpn_import(&tenant, &path, &key), Offer::None);
                        tenant.targets.evpn_import.insert(rt);
                        let offer = evpn_import(&tenant, &path, &key);
                        if target && (router || key != host) {
                            assert!(matches!(offer, Offer::Path(_)), "{offer:?}");
                        } else if known {
                            assert_eq!(offer, Offer::None);
                        } else {
                            assert!(
                                matches!(&offer,Offer::Unknown(u) if u.reason==Reason::PathAttributesNotCollected),
                                "{key:?} {target} {router} {offer:?}"
                            );
                        }
                        path.next_hop = tenant.targets.evpn_next_hop;
                        assert_eq!(evpn_import(&tenant, &path, &key), Offer::None);
                    }
                }
            }
        }
    }

    #[test]
    fn leak_weight_replacement_preserves_only_unrelated_gaps() {
        let process = |vrf: &str| {
            BgpProcess::new(
                "leaf",
                vrf,
                Some(Platform::Nxos),
                Asn(65100),
                "192.0.2.1".parse::<std::net::Ipv4Addr>().unwrap(),
            )
        };
        let default = process(DEFAULT_VRF);
        let mut blue = process("blue");
        let mut green = process("green");
        let rt = "65100:1".parse().unwrap();
        let rd = RouteDistinguisher("192.0.2.1:42".parse().unwrap());
        blue.targets.rd = Some(rd);
        blue.targets.advertise_evpn = true;
        blue.targets.evpn_next_hop = Some("192.0.2.1".parse().unwrap());
        blue.targets.export = [rt].into();
        blue.targets.evpn_export = [rt].into();
        green.targets.import = [rt].into();
        green.targets.evpn_import = [rt].into();
        green.targets.evpn_next_hop = Some("192.0.2.2".parse().unwrap());
        let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
        let evpn = RouteKey::evpn_ip_prefix(rd, key.prefix);
        let peer = Peer {
            address: Some("192.0.2.3".parse().unwrap()),
            router_id: None,
            kind: SessionKind::Ebgp,
            asn: Asn(65001),
        };
        let mut best = BgpPath::new(peer, peer.address, AsPath::sequence(&[65001]));
        best.ext_communities.insert(ExtCommunity::RouteTarget(rt));
        let expected = ScalarEvidence {
            med: AttributeEvidence::Unread,
            ..Default::default()
        };
        best.set_scalars(ScalarEvidence {
            weight: AttributeEvidence::Unread,
            ..expected
        });
        for weight in [0, 42] {
            best.weight = weight;
            for (offer, want) in [
                (vrf_leak(&blue, &green, &best, &key), 0),
                (evpn_import(&green, &best, &evpn), 0),
                (
                    evpn_export(&blue, &default, &best, &key),
                    default.profile().unwrap().local_weight,
                ),
            ] {
                let Offer::Path(path) = offer else {
                    panic!("{offer:?}")
                };
                assert_eq!(path.weight, want);
                assert_eq!(path.scalars(), expected);
            }
        }
    }
}
