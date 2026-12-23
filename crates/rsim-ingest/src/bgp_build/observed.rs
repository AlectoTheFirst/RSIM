//! Scope a collected tie-break to the routing inputs that can affect it.
use super::*;

type Node = (String, String);

#[derive(Default, PartialEq, Eq)]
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
