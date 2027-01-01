//! Project the ordered routing result once for all installation consumers.
use super::super::{AdminValue, profile::BgpProfile};
use super::*;

const PLATFORMS: [Platform; 5] = [
    Platform::Iosxe,
    Platform::Iosxr,
    Platform::Nxos,
    Platform::FrrTraditional,
    Platform::FrrDatacenter,
];

/// An EVPN IP prefix route that a VRF imports, for the install: the next
/// hops are tunnel ends, and the route enters the tunnel of the VRF.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayCandidate {
    pub prefix: Prefix,
    pub distance: u8,
    /// The tunnel ends of the best path and its multipath.
    pub tunnel_ends: Vec<IpAddr>,
    pub spans: Vec<SourceSpan>,
}

/// The install candidates of the EVPN IP prefix routes that the VRFs of
/// `result` import, by device and VRF, with the distance of the session of
/// the best path.
pub fn overlay_candidates(
    result: &BgpResult,
    processes: &[BgpProcess],
) -> BTreeMap<(String, String), Vec<OverlayCandidate>> {
    project::<false, true, false>(result, processes, None).overlay
}

/// A MAC of an EVPN MAC/IP advertisement route of another device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteMac {
    pub mac: [u8; 6],
    /// The layer 2 VNI of the route.
    pub vni: u32,
    /// The route targets of the best path, or of the originated route for
    /// an unknown route.
    pub route_targets: BTreeSet<AdminValue>,
    /// The next hop of the best path, or the reason of an unknown route.
    pub tunnel_end: Result<IpAddr, String>,
    pub spans: Vec<SourceSpan>,
}

/// The MACs of the EVPN MAC/IP advertisement routes of `result` at each
/// device other than the originating device, by device. A route whose best
/// path is local or has no next hop gives no MAC.
pub fn remote_macs(
    result: &BgpResult,
    processes: &[BgpProcess],
) -> BTreeMap<String, Vec<RemoteMac>> {
    project::<false, false, true>(result, processes, None).macs
}

/// The lowest eBGP distance of any platform.
fn lowest_ebgp() -> u8 {
    PLATFORMS
        .iter()
        .map(|p| p.distance(Origin::Ebgp))
        .min()
        .unwrap_or(0)
}

/// Bound the installation of an unresolved decision from every offer
/// in its final replay. A missing peer alternative occupies the network
/// slot. Its session can still establish the source of the route.
pub(super) fn sources(
    g: &Group<'_, '_>,
    v: usize,
    picks: &[BestPath],
    offers: &[Cand],
) -> Option<RowEvidence> {
    let (p, key) = g.at(v);
    if key.family.is_evpn() || offers.is_empty() {
        return None;
    }
    let mut internal = false;
    if let Some(peers) = p.uncovered.get(&key.prefix) {
        if peers.is_empty()
            || peers.iter().any(|a| {
                p.neighbors
                    .get(a)
                    .is_none_or(|n| !p.session_kind(n).is_internal())
            })
        {
            return None;
        }
        internal = true;
    }
    let mut aggregate = false;
    for c in offers {
        if matches!(&c.offer, Err(u) if matches!(u.reason, Reason::ResourceLimit | Reason::Internal | Reason::NoConvergence))
        {
            return None;
        }
        let kind = match c.source {
            Source::Network | Source::Redistribute(_) => continue,
            Source::Aggregate => {
                aggregate = true;
                continue;
            }
            Source::Seed(i) => p.session_kind(&p.neighbors[&g.net.seeds[i].neighbor]),
            Source::Link(i) => p.session_kind(&p.neighbors[&g.net.links[i].to_neighbor]),
            Source::Leak(i) => {
                // A leak of a local path becomes internal. Preserve an
                // external sender's distance, including when the import
                // fails to resolve its next hop.
                let (_, w) = g.inleaks[v][i];
                let (from, k) = g.at(w);
                match &picks[w] {
                    BestPath::Path(path) => path.peer.kind,
                    BestPath::Unknown(_)
                        // Only actual offers for this prefix can change
                        // the import distance. A peer can have a winner
                        // learned from us without advertising it back.
                        if g.candidates(w,&|u|Some(picks[u].clone())).is_some_and(|offers|offers.iter().all(|candidate| match candidate.source {
                            Source::Seed(si)=>from.session_kind(&from.neighbors[&g.net.seeds[si].neighbor]).is_internal(),
                            Source::Link(li)=>from.session_kind(&from.neighbors[&g.net.links[li].to_neighbor]).is_internal(),
                            Source::Network | Source::Redistribute(_) | Source::Aggregate=>true,
                            Source::Leak(_)=>false,
                        }))
                            && !from.uncovered.contains_key(&k.prefix) =>
                    {
                        SessionKind::Ibgp
                    }
                    _ => return None,
                }
            }
        };
        if kind == SessionKind::Ebgp {
            return None;
        }
        internal = true;
    }
    Some(RowEvidence::Sources {
        internal,
        aggregate,
    })
}

/// The install candidates of the unicast routes of `result`, by device and
/// VRF. A best path from a session gives a BGP route through the next hops
/// of its multipath with the distance of the profile. An aggregate gives a
/// discard route with the distance of a local path. A `network` or a
/// redistributed path gives no candidate. An EVPN IP prefix route that a
/// VRF imports gives no candidate here, and [`overlay_candidates`] gives
/// it. A path that a VRF leaks from another VRF gives an unknown BGP route
/// with the distance of the profile. A checked choice or an exhaustive set
/// of stable outcomes can exclude some or all installation sources.
pub fn install_candidates(
    result: &BgpResult,
    processes: &[BgpProcess],
) -> BTreeMap<(String, String), Vec<Candidate>> {
    project::<true, false, false>(result, processes, None).unicast
}

#[derive(Default)]
pub struct Installation {
    pub unicast: BTreeMap<(String, String), Vec<Candidate>>,
    pub overlay: BTreeMap<(String, String), Vec<OverlayCandidate>>,
    pub macs: BTreeMap<String, Vec<RemoteMac>>,
}

/// The underlay probe has no MAC consumer.
pub fn installation(result: &BgpResult, input: &BgpInput, include_macs: bool) -> Installation {
    if include_macs {
        project::<true, true, true>(result, &input.processes, Some(input))
    } else {
        project::<true, true, false>(result, &input.processes, Some(input))
    }
}

type Evidence<'a> = BTreeMap<(&'a str, &'a str, Prefix), BTreeSet<SourceSpan>>;

fn route_evidence<'a>(processes: &'a [BgpProcess], input: Option<&'a BgpInput>) -> Evidence<'a> {
    let mut sources = Evidence::new();
    for p in processes {
        for (key, spans) in p
            .networks
            .iter()
            .map(|n| (n.key, &n.spans))
            .chain(p.aggregates.iter().map(|a| (a.key, &a.spans)))
        {
            if !key.family.is_evpn() {
                sources
                    .entry((&p.device, &p.vrf, key.prefix))
                    .or_default()
                    .extend(spans.iter().cloned());
            }
        }
    }
    if let Some(input) = input {
        for seed in &input.seeds {
            if !seed.key.family.is_evpn() {
                sources
                    .entry((&seed.device, &seed.vrf, seed.key.prefix))
                    .or_default()
                    .extend(seed.path.spans.iter().cloned());
            }
        }
        for r in &input.igp_routes {
            sources
                .entry((&r.device, &r.vrf, r.prefix))
                .or_default()
                .extend(r.spans.iter().cloned());
        }
    }
    sources
}

fn project<const UNICAST: bool, const OVERLAY: bool, const MACS: bool>(
    result: &BgpResult,
    processes: &[BgpProcess],
    input: Option<&BgpInput>,
) -> Installation {
    let mut out = Installation::default();
    let mut evidence = None;
    let routes = &result.routes;
    let mut origins = BTreeMap::<RouteKey, Vec<_>>::new();
    if MACS
        && routes
            .keys()
            .binary_search_by_key(&Family::EvpnMacIp, |k| k.family)
            .is_ok()
    {
        for p in processes {
            for m in &p.mac_ips {
                origins
                    .entry(m.nlri())
                    .or_default()
                    .push((p.device.as_str(), m));
            }
        }
    } else if !UNICAST && !OVERLAY {
        return out;
    }
    let profiles: BTreeMap<(&str, &str), BgpProfile> = processes
        .iter()
        .filter(|_| UNICAST || OVERLAY)
        .filter_map(|p| {
            p.profile()
                .map(|pr| ((p.device.as_str(), p.vrf.as_str()), pr))
        })
        .collect();
    let lowest = lowest_ebgp();
    for (position, state) in routes.iter_resolved() {
        let key = position.key();
        if MACS && key.family == Family::EvpnMacIp {
            let device = position.device();
            let Some((_, mac)) = key.binding else {
                continue;
            };
            match &*state {
                RouteState::Selected(sel) => {
                    if matches!(sel.best.peer.kind, SessionKind::Local(_)) {
                        continue;
                    }
                    if let (Some(nh), Some(vni)) = (sel.best.next_hop, sel.best.mac_vni) {
                        out.macs
                            .entry(device.to_string())
                            .or_default()
                            .push(RemoteMac {
                                mac,
                                vni,
                                route_targets: sel.best.route_targets().collect(),
                                tunnel_end: Ok(nh),
                                spans: sel.best.spans.clone(),
                            });
                    }
                }
                RouteState::Unknown(u) => {
                    let mut bindings = routes
                        .mac_sources
                        .get(&position.indices())
                        .cloned()
                        .unwrap_or_default();
                    // The receiver's pre-resolution path already includes
                    // the wire and import policies. Reconstruct from the
                    // origin only when no such path could be recovered.
                    if bindings.is_empty() {
                        for &(origin, m) in origins.get(&key).into_iter().flatten() {
                            if origin != device {
                                bindings
                                    .entry((m.vni, m.route_targets.clone()))
                                    .or_insert_with(BTreeSet::new)
                                    .extend(m.spans.iter().cloned());
                            }
                        }
                    }
                    for ((vni, targets), spans) in bindings {
                        out.macs
                            .entry(device.to_string())
                            .or_default()
                            .push(RemoteMac {
                                mac,
                                vni,
                                route_targets: targets,
                                tunnel_end: Err(u.to_string()),
                                spans: spans.into_iter().collect(),
                            });
                    }
                }
            }
        }
        if key.family.is_evpn() {
            continue;
        }
        let (device, vrf) = (position.device(), position.vrf());
        let profile = profiles.get(&(device, vrf));
        if OVERLAY
            && let RouteState::Selected(sel) = &*state
            && !sel.capacity_unknown
            && !sel.mixed_resolution()
            && sel.best.leaked.as_ref().is_some_and(|l| l.evpn)
        {
            let mut tunnel_ends: Vec<IpAddr> = sel.multipath().filter_map(|p| p.next_hop).collect();
            tunnel_ends.sort();
            tunnel_ends.dedup();
            out.overlay
                .entry((device.to_string(), vrf.to_string()))
                .or_default()
                .push(OverlayCandidate {
                    prefix: key.prefix,
                    distance: profile.map_or(lowest, |p| p.distance(sel.best.peer.kind)),
                    tunnel_ends,
                    spans: sel
                        .multipath()
                        .flat_map(|p| p.spans.iter().cloned())
                        .collect(),
                });
            continue;
        }
        if !UNICAST {
            continue;
        }
        let prefix = key.prefix;
        let cand = match &*state {
            RouteState::Selected(sel) if sel.advertises_only() => continue,
            RouteState::Selected(sel) => {
                let kind = sel.best.peer.kind;
                let distance = profile.map_or(lowest, |p| p.distance(kind));
                let spans: Vec<_> = sel
                    .multipath()
                    .flat_map(|p| p.spans.iter().cloned())
                    .collect();
                match (kind, &sel.best.leaked) {
                    _ if sel.capacity_unknown => Candidate::new(
                        prefix,
                        distance,
                        Route::unknown(
                            RouteKind::Learned(RouteProtocol::Bgp),
                            "BGP multipath installation limit unknown",
                            spans,
                        ),
                    ),
                    _ if sel.mixed_resolution() => Candidate::new(
                        prefix,
                        distance,
                        Route::unknown(
                            RouteKind::Learned(RouteProtocol::Bgp),
                            "BGP multipath with different next-hop resolution contexts",
                            spans,
                        ),
                    ),
                    (_, Some(l)) if l.evpn => continue,
                    (_, Some(l)) => Candidate::new(
                        prefix,
                        distance,
                        Route::unknown(
                            RouteKind::Learned(RouteProtocol::Bgp),
                            format!("next hop in vrf {} not installed", l.vrf),
                            spans,
                        ),
                    ),
                    (SessionKind::Local(LocalOrigin::Aggregate), _) => Candidate::new(
                        prefix,
                        distance,
                        Route::new(RouteKind::Null, Vec::new(), spans),
                    ),
                    (SessionKind::Local(_), _) => continue,
                    _ => {
                        let mut gateways: Vec<_> =
                            sel.multipath().filter_map(|p| p.next_hop).collect();
                        gateways.dedup();
                        let mut candidate = Candidate::via(
                            prefix,
                            distance,
                            RouteKind::Learned(RouteProtocol::Bgp),
                            gateways,
                            spans,
                        );
                        candidate.metric = sel.common_metric();
                        candidate
                    }
                }
            }
            RouteState::Unknown(u) => {
                let Some(distance) =
                    result.unknown_install_distance(position.indices(), profile, lowest)
                else {
                    continue;
                };
                use rsim_core::ReasonCode;
                let code = match u.reason {
                    Reason::ResourceLimit => ReasonCode::RoutingBudget,
                    Reason::NoConvergence => ReasonCode::RoutingCycle,
                    Reason::Internal => ReasonCode::RoutingInternal,
                    Reason::ConvergenceNotDetermined
                        if position.evidence() == Some(RowEvidence::StepLimit) =>
                    {
                        ReasonCode::RoutingBudget
                    }
                    _ => ReasonCode::IncompleteTable,
                };
                let mut spans = Vec::new();
                let mut detail = u.to_string();
                if code != ReasonCode::IncompleteTable {
                    let evidence = evidence.get_or_insert_with(|| route_evidence(processes, input));
                    if let Some(sources) = evidence.get(&(device, vrf, prefix)) {
                        spans.extend(sources.iter().cloned());
                    }
                    detail.push_str(&format!(", {device} {vrf} {prefix}"));
                }
                Candidate::new(
                    prefix,
                    distance,
                    Route::unknown_with(
                        RouteKind::Learned(RouteProtocol::Bgp),
                        code,
                        detail,
                        spans,
                    ),
                )
            }
        };
        out.unicast
            .entry((device.to_string(), vrf.to_string()))
            .or_default()
            .push(cand);
    }
    out
}
