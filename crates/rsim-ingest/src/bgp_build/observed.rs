//! Scope a collected tie-break to the routing inputs that can affect it.
use super::*;

type Node = (String, String);

#[derive(Default, PartialEq)]
struct Reads<'a> {
    process: Option<&'a BgpProcess>,
    sessions: Vec<&'a Session>,
    seeds: Vec<&'a Seed>,
    routes: Vec<&'a IgpRoute>,
    igp: Option<&'a IgpTable>,
}

fn by_node<'a>(
    input: &'a BgpInput,
    igp: &'a BTreeMap<Node, IgpTable>,
) -> BTreeMap<Node, Reads<'a>> {
    let mut by = BTreeMap::<Node, Reads<'a>>::new();
    for p in &input.processes {
        let node = (p.device.clone(), p.vrf.clone());
        let local = by.entry(node.clone()).or_default();
        local.process = Some(p);
        local.igp = igp.get(&node);
    }
    for s in &input.sessions {
        for end in [&s.a, &s.b] {
            by.entry((end.device.clone(), end.vrf.clone()))
                .or_default()
                .sessions
                .push(s);
        }
    }
    for seed in &input.seeds {
        by.entry((seed.device.clone(), seed.vrf.clone()))
            .or_default()
            .seeds
            .push(seed);
    }
    for route in &input.igp_routes {
        by.entry((route.device.clone(), route.vrf.clone()))
            .or_default()
            .routes
            .push(route);
    }
    by
}

/// A border with a single managed eBGP neighbour cannot learn a path
/// back from that neighbour if the only origins are local outside peers.
/// A change beyond the border cannot break a tie between those peers.
fn local_only<'a>(
    before: &'a BgpInput,
    now: &'a BgpInput,
) -> BTreeMap<RouteKey, Option<(&'a str, &'a str)>> {
    let mut sources = BTreeMap::new();
    for input in [before, now] {
        for p in &input.processes {
            for key in p
                .networks
                .iter()
                .map(|n| n.key)
                .chain(p.aggregates.iter().map(|a| a.key))
            {
                sources.insert(key, None);
            }
            for &prefix in p.uncovered.keys() {
                sources.insert(RouteKey::unicast(prefix), None);
            }
        }
        for r in &input.igp_routes {
            sources.insert(RouteKey::unicast(r.prefix), None);
        }
        for s in &input.seeds {
            let at = Some((s.device.as_str(), s.vrf.as_str()));
            let entry = sources.entry(s.key).or_insert(at);
            if *entry != at || s.path.peer.kind != SessionKind::Ebgp {
                *entry = None;
            }
        }
    }
    sources
}

pub(super) fn retain(
    input: &mut BgpInput,
    igp: &BTreeMap<Node, IgpTable>,
    base: &Read,
    comps: &Components,
) {
    if input.observed.is_empty() {
        return;
    }
    let mut observed = std::mem::take(&mut input.observed);
    let old = by_node(&base.input, &base.igp);
    let now = by_node(input, igp);
    let changed: BTreeSet<_> = old
        .keys()
        .chain(now.keys())
        .filter(|node| old.get(*node) != now.get(*node))
        .filter_map(|node| comps.root.get(node).copied())
        .collect();
    let local = local_only(&base.input, input);
    let mut borders = BTreeSet::new();
    for (node, current) in &now {
        let Some(prior) = old.get(node) else { continue };
        let Some(p) = current.process else { continue };
        if prior.process == current.process
            && prior.sessions == current.sessions
            && current.sessions.len() == 1
            && prior.seeds == current.seeds
            && p.confederation_id.is_none()
            && p.targets.import.is_empty()
            && p.targets.evpn_import.is_empty()
            && p.neighbors.values().all(|n| {
                n.local_as.is_none() && p.session_kind(n) == SessionKind::Ebgp
            })
            && let Some((a, b)) = prior.igp.zip(current.igp)
            && current.seeds.iter().all(|seed| {
                seed.path.next_hop == Some(seed.neighbor)
                    && matches!(b.lookup(seed.neighbor), Some((_, r)) if r.kind == RouteKind::Connected)
                    && same_transport(a, b, seed.neighbor)
            })
        {
            borders.insert((node.0.as_str(), node.1.as_str()));
        }
    }
    observed.retain(|o| {
        let node = (o.device.as_str(), o.vrf.as_str());
        comps
            .of(node.0, node.1)
            .is_some_and(|root| !changed.contains(&root))
            || (borders.contains(&node) && local.get(&o.key) == Some(&Some(node)))
    });
    input.observed = observed;
}

/// XR 7.11 and NX-OS 10.2 suppress a best-path change between tied
/// external paths when the incumbent is still valid. First solve without
/// the expired observations. Only a complete set of outcomes can prove
/// that the incumbent is still offered, independent of the receiver's
/// choice. An incomplete search or a collected multipath proves no such
/// thing. A fresh calculation will check each reinstated choice again.
pub(super) fn incumbents(
    input: &BgpInput,
    igp: &BTreeMap<Node, IgpTable>,
    base: &Read,
    result: &BgpResult,
) -> Vec<Observed> {
    let Some(Ok(before)) = base.result.as_ref().and_then(|b| b.result.as_deref()) else {
        return Vec::new();
    };
    let mut groups = BTreeMap::new();
    for group in &result.groups {
        if let Convergence::MultipleStableOutcomes { outcomes } = &group.convergence
            && outcomes.len() > 1
            && group.outcome_count() == Some(outcomes.len())
        {
            for &key in &group.keys {
                if !key.family.is_evpn() {
                    groups.insert(key, outcomes);
                }
            }
        }
    }
    if groups.is_empty() {
        return Vec::new();
    }
    let old = by_node(&base.input, &base.igp);
    let now = by_node(input, igp);
    let retained: BTreeSet<_> = input
        .observed
        .iter()
        .map(|o| (&o.device, &o.vrf, o.key))
        .collect();
    let mut restored = Vec::new();
    for observation in &base.input.observed {
        let key = observation.key;
        let Some(outcomes) = groups.get(&key) else {
            continue;
        };
        if observation.next_hops.len() != 1
            || observation.peers.len() > 1
            || retained.contains(&(&observation.device, &observation.vrf, key))
        {
            continue;
        }
        let node = (observation.device.clone(), observation.vrf.clone());
        let Some((prior, current)) = old.get(&node).zip(now.get(&node)) else {
            continue;
        };
        let Some(process) = current.process else {
            continue;
        };
        if !matches!(process.platform, Some(Platform::Iosxr | Platform::Nxos))
            || process.options.compare_routerid
            || process.confederation_id.is_some()
            || prior.process != current.process
        {
            continue;
        }
        let Some(row) = before.routes.route(&node.0, &node.1, &key) else {
            continue;
        };
        let RouteState::Selected(s) = &*row else {
            continue;
        };
        let incumbent = &s.best;
        let Some(peer) = incumbent.peer.address else {
            continue;
        };
        if incumbent.peer.kind != SessionKind::Ebgp
            || incumbent.next_hop != Some(peer)
            || incumbent.leaked.is_some()
            || !s.others.is_empty()
            || !s.matches_next_hops(&observation.next_hops)
            || !observation.marks(incumbent)
        {
            continue;
        }
        let Some(at) = result.routes.at(&node.0, &node.1, &key) else {
            continue;
        };
        let mut seen = false;
        let mut other = false;
        let tied = outcomes.iter().all(|outcome| {
            let Some(RouteState::Selected(choice)) = outcome.routes.get(&at) else {
                return false;
            };
            let path = &choice.best;
            if !choice.others.is_empty()
                || choice.capacity_unknown
                || path.leaked.is_some()
                || path.peer.kind != SessionKind::Ebgp
                || path.peer.address.is_none()
                || path.peer.address != path.next_hop
                || path.weight != incumbent.weight
                || path.local_pref != incumbent.local_pref
                || path.origin != incumbent.origin
                || path.igp_cost != incumbent.igp_cost
                || path.as_path.len() != incumbent.as_path.len()
            {
                return false;
            }
            if path.peer.address == Some(peer) {
                seen = true;
                path.attr == incumbent.attr && path.peer == incumbent.peer
            } else {
                other = true;
                true
            }
        });
        if !tied || !seen || !other {
            continue;
        }
        // Verify both ends of a directly connected session. A session
        // down, a changed next hop, or a peer whose export depends on
        // the unresolved choice cannot carry an incumbent.
        let connected = |node: &Node, address| {
            let a = old.get(node)?.igp?;
            let b = now.get(node)?.igp?;
            (b.lookup(address)?.1.kind == RouteKind::Connected && same_transport(a, b, address))
                .then_some(())
        };
        let valid = current.sessions.iter().any(|session| {
            let (near, far) = if session.a.device == node.0 && session.a.vrf == node.1 {
                (&session.a, &session.b)
            } else {
                (&session.b, &session.a)
            };
            if near.neighbor != peer || !prior.sessions.contains(session) {
                return false;
            }
            let sender = (far.device.clone(), far.vrf.clone());
            connected(&node, peer).is_some()
                && connected(&sender, far.neighbor).is_some()
                && matches!(
                    result.routes.route(&sender.0, &sender.1, &key).as_deref(),
                    Some(RouteState::Selected(_))
                )
        });
        if valid {
            restored.push(observation.clone());
        }
    }
    restored
}
