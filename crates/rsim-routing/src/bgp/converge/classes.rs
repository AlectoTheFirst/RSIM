//! Classify equivalent prefixes and check their evidence mapping.
use super::*;

#[cfg(test)]
pub(super) fn prefix_matchers<'a>(net: &'a Net<'a>) -> Vec<&'a super::super::lists::PrefixList> {
    class_matchers(net, &mut ClassBudget::default()).unwrap().0
}

/// Collect the prefix predicates once. Each signature pays the worst-case
/// scan of every list, including a visit for an empty list.
pub(super) fn class_matchers<'a>(
    net: &'a Net<'a>,
    budget: &mut ClassBudget,
) -> Option<(Vec<&'a super::super::lists::PrefixList>, usize)> {
    use super::super::policy::{MatchTerm, PolicyBody, Statement, guard_terms};
    let mut out = Vec::new();
    let mut checks = 0usize;
    let mut add = |list: &'a super::super::lists::PrefixList, budget: &mut ClassBudget| {
        checks = checks.checked_add(1)?.checked_add(list.entries.len())?;
        if checks > DOMAIN_VISITS {
            return None;
        }
        budget.visit(1).ok()?;
        budget
            .charge(1, size_of::<&super::super::lists::PrefixList>())
            .ok()?;
        out.try_reserve(1).ok()?;
        out.push(list);
        Some(())
    };
    for p in &net.procs {
        for list in p.policy.prefix_lists.values() {
            add(list, budget)?;
        }
        for pol in p.policy.policies.values() {
            budget.visit(1).ok()?;
            match &pol.body {
                PolicyBody::RouteMap(clauses) => {
                    budget.visit(clauses.len()).ok()?;
                    for c in clauses {
                        budget.visit(c.matches.len()).ok()?;
                        for t in &c.matches {
                            if let MatchTerm::PrefixSet(pl) = t {
                                add(pl, budget)?;
                            }
                        }
                    }
                }
                PolicyBody::Rpl(stmts) => {
                    let mut pending = vec![stmts.as_slice()];
                    while let Some(body) = pending.pop() {
                        budget.visit(body.len()).ok()?;
                        for statement in body {
                            let Statement::If {
                                branches,
                                otherwise,
                            } = statement
                            else {
                                continue;
                            };
                            let count = branches.len().checked_add(1)?;
                            budget.visit(count).ok()?;
                            budget.charge(count, size_of::<&[Statement]>()).ok()?;
                            pending.try_reserve(count).ok()?;
                            pending.push(otherwise);
                            for (guard, branch) in branches {
                                for term in guard_terms(guard) {
                                    budget.visit(1).ok()?;
                                    if let MatchTerm::PrefixSet(list) = term {
                                        add(list, budget)?;
                                    }
                                }
                                pending.push(branch);
                            }
                        }
                    }
                }
            }
        }
    }
    // Several processes can use identical lists. A single decision for
    // each distinct ordered list gives the same partition of prefixes.
    // Charge for comparing the lists before reducing the per-group cost.
    if out.len() > 1 {
        let levels = out.len().ilog2() as usize + 1;
        budget.visit(checks.checked_mul(levels)?).ok()?;
        out.sort_unstable_by(|a, b| a.entries.cmp(&b.entries));
        out.dedup();
        checks = out.iter().map(|list| list.entries.len().max(1)).sum();
    }
    Some((out, checks))
}

impl WorkBudget<false> {
    pub(super) fn reserve<T>(&mut self, values: &mut Vec<T>, count: usize) -> Option<()> {
        self.visit(count).ok()?;
        self.charge(count, size_of::<T>()).ok()?;
        values.try_reserve_exact(count).ok()
    }
}

/// A `network` statement of the prefix of a class, with the count of its
/// spans.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct PecNetwork {
    proc_idx: usize,
    policy: Option<String>,
    has_route: super::super::propagate::NetworkRoute,
    spans: usize,
}

/// An installed route of the prefix of a class at a process with a
/// redistribution, with the count of its spans.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct PecIgp {
    proc_idx: usize,
    source: super::super::IgpSource,
    metric: u32,
    distance: Option<u8>,
    tag: Option<u32>,
    next_hop: Option<IpAddr>,
    unknown: Option<String>,
    spans: usize,
}

/// A seed of the prefix of a class: its path with no span, and the count of
/// the spans of its path.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct PecSeed {
    proc_idx: usize,
    neighbor: IpAddr,
    family: Family,
    rd: Option<super::super::RouteDistinguisher>,
    received: bool,
    path: BgpPath,
    spans: usize,
}

/// The collected selection of a key of the prefix of a class at a process.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct PecObserved {
    proc_idx: usize,
    family: Family,
    rd: Option<super::super::RouteDistinguisher>,
    peers: BTreeSet<IpAddr>,
    next_hops: BTreeSet<IpAddr>,
}

/// Routing inputs of a single, known local Type-2 origin. Its host MAC
/// identifies the route. The router MAC, in contrast, affects import.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct PecHost {
    proc_idx: usize,
    tag: u32,
    vni: u32,
    next_hop: IpAddr,
    route_targets: Vec<super::super::AdminValue>,
    router_mac: Option<[u8; 6]>,
    spans: usize,
}

/// The identity to restore on every key of a class member. A Type-2
/// binding belongs only on that key, never on a related unicast key.
#[derive(Clone, Copy)]
pub(super) struct PecTarget {
    pub(super) prefix: Prefix,
    pub(super) binding: Option<(u32, [u8; 6])>,
    pub(super) host_only: bool,
}

impl PecTarget {
    pub(super) fn key(self, k: RouteKey) -> RouteKey {
        RouteKey {
            prefix: self.prefix,
            binding: if k.family == Family::EvpnMacIp {
                self.binding
            } else {
                None
            },
            ..k
        }
    }
}

/// The signature of a prefix equivalence class: a group of keys of 1
/// prefix with no aggregate. The groups with 1 signature have the same
/// result up to the host identity and source spans.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct PecSig {
    is_ipv4: bool,
    host: Option<PecHost>,
    key_shape: Vec<(Family, Option<super::super::RouteDistinguisher>)>,
    policy_bits: Vec<bool>,
    networks: Vec<PecNetwork>,
    igp_routes: Vec<PecIgp>,
    seeds: Vec<PecSeed>,
    observed: Vec<PecObserved>,
}

impl PecSig {
    pub(super) fn host_only(&self) -> bool {
        self.host.is_some()
            && self.networks.is_empty()
            && self.igp_routes.is_empty()
            && self.seeds.is_empty()
    }
}

/// The spans of the prefix of a class, in the order of the `network`
/// statements, the installed routes and the seeds, after any local host.
pub(super) type PecSpans<'a> = Vec<&'a [SourceSpan]>;

pub(super) fn pec_signature<'a>(
    net: &Net<'a>,
    keys: &BTreeSet<RouteKey>,
    matchers: &[&super::super::lists::PrefixList],
    checks: usize,
    budget: &mut ClassBudget,
) -> Option<(PecTarget, PecSig, PecSpans<'a>)> {
    let first = *keys.iter().next()?;
    let prefix = first.prefix;
    if prefix.len() == 0
        || keys.iter().any(|k| k.prefix != prefix)
        || net.uncovered.contains_key(&prefix)
        || net.aggregate_prefixes.contains(&prefix)
    {
        return None;
    }
    budget.visit(checks).ok()?;
    budget.charge(1, size_of::<PecSig>()).ok()?;
    let mut key_shape = Vec::new();
    budget.reserve(&mut key_shape, keys.len())?;
    key_shape.extend(keys.iter().map(|k| (k.family, k.rd)));
    // An ambiguous list entry cannot share a representative with either
    // a known permit or a known deny.
    let mut policy_bits = Vec::new();
    budget.charge(matchers.len(), size_of::<bool>()).ok()?;
    policy_bits.try_reserve_exact(matchers.len()).ok()?;
    for list in matchers {
        policy_bits.push(list.decision(prefix)?);
    }
    let mut spans: PecSpans<'a> = Vec::new();
    let mut target = PecTarget {
        prefix,
        binding: None,
        host_only: false,
    };
    let mut host = None;
    for key in keys {
        if key.family != Family::EvpnMacIp {
            if key.binding.is_some() {
                return None;
            }
            continue;
        }
        // Never conflate competing origins, two bindings of one prefix,
        // or a received advertisement with a local one.
        let &[(pi, mi)] = net.mac_ips_by_prefix.get(&prefix)?.as_slice() else {
            return None;
        };
        let p = net.procs[pi];
        let m = &p.mac_ips[mi];
        if host.is_some() || m.nlri() != *key || p.uncertain_attachments.contains_key(key) {
            return None;
        }
        let mut route_targets = Vec::new();
        budget.reserve(&mut route_targets, m.route_targets.len())?;
        route_targets.extend(m.route_targets.iter().copied());
        budget.reserve(&mut spans, 1)?;
        budget.visit(m.spans.len()).ok()?;
        spans.push(&m.spans);
        target.binding = key.binding;
        host = Some(PecHost {
            proc_idx: pi,
            tag: key.binding?.0,
            vni: m.vni,
            next_hop: m.next_hop?,
            route_targets,
            router_mac: m.router_mac,
            spans: m.spans.len(),
        });
    }
    let mut networks = Vec::new();
    if let Some(ns) = net.networks_by_prefix.get(&prefix) {
        budget.reserve(&mut networks, ns.len())?;
        budget.reserve(&mut spans, ns.len())?;
        for &(pi, ni) in ns {
            let p: &'a BgpProcess = net.procs[pi];
            let n = &p.networks[ni];
            if let Some(name) = &n.policy {
                budget.charge(name.len(), 1).ok()?;
            }
            let has_route = net.igp.network_route(&p.device, &p.vrf, prefix);
            networks.push(PecNetwork {
                proc_idx: pi,
                policy: n.policy.clone(),
                has_route,
                spans: n.spans.len(),
            });
            spans.push(&n.spans);
        }
    }
    let mut igp_routes = Vec::new();
    if let Some(ps) = net.igp_by_prefix.get(&prefix) {
        budget.reserve(&mut igp_routes, ps.len())?;
        budget.reserve(&mut spans, ps.len())?;
        for &pi in ps {
            if net.igp_conflicts.contains_key(&(pi, prefix)) {
                return None;
            }
            if let Some(&r) = net.igp_routes.get(&(pi, prefix)) {
                if let super::super::IgpSource::Ospf { process, .. }
                | super::super::IgpSource::OspfTags { process, .. } = &r.source
                {
                    budget.charge(process.len(), 1).ok()?;
                }
                if let super::super::IgpSource::OspfTags { tags, .. } = &r.source {
                    budget.charge(tags.len(), size_of::<u32>()).ok()?;
                }
                if let Some(why) = &r.unknown {
                    budget.charge(why.len(), 1).ok()?;
                }
                igp_routes.push(PecIgp {
                    proc_idx: pi,
                    source: r.source.clone(),
                    metric: r.metric,
                    distance: r.distance,
                    tag: r.tag,
                    next_hop: r.next_hop,
                    unknown: r.unknown.clone(),
                    spans: r.spans.len(),
                });
                spans.push(&r.spans);
            }
        }
    }
    let mut seeds = Vec::new();
    if let Some(sis) = net.seeds_by_prefix.get(&prefix) {
        budget.reserve(&mut seeds, sis.len())?;
        budget.reserve(&mut spans, sis.len())?;
        for &si in sis {
            let s: &'a super::super::propagate::Seed = net.seeds[si];
            if s.key.family == Family::EvpnMacIp {
                return None;
            }
            budget.path(&s.path).ok()?;
            let pi = net
                .procs
                .binary_search_by(|p| {
                    (p.device.as_str(), p.vrf.as_str()).cmp(&(s.device.as_str(), s.vrf.as_str()))
                })
                .ok()?;
            seeds.push(PecSeed {
                proc_idx: pi,
                neighbor: s.neighbor,
                family: s.key.family,
                rd: s.key.rd,
                received: s.received,
                path: plain(&s.path),
                spans: s.path.spans.len(),
            });
            spans.push(&s.path.spans);
        }
    }
    let mut observed = Vec::new();
    let marked = net
        .observed_by_prefix
        .get(&prefix)
        .map_or(&[][..], Vec::as_slice);
    budget.reserve(&mut observed, marked.len())?;
    for &(pi, k) in marked {
        if k.family == Family::EvpnMacIp {
            return None;
        }
        let o = net.observed[&(pi, k)];
        let count = o.peers.len().checked_add(o.next_hops.len())?;
        budget.visit(count).ok()?;
        budget.charge(count, size_of::<IpAddr>()).ok()?;
        observed.push(PecObserved {
            proc_idx: pi,
            family: k.family,
            rd: k.rd,
            peers: o.peers.clone(),
            next_hops: o.next_hops.clone(),
        });
    }
    let signature = PecSig {
        host,
        is_ipv4: prefix.is_ipv4(),
        key_shape,
        policy_bits,
        networks,
        igp_routes,
        seeds,
        observed,
    };
    target.host_only = signature.host_only();
    Some((target, signature, spans))
}

/// The spans of the routes and of the paths of `net` that do not come from
/// the prefix of a route: the spans of the `redistribute` and `aggregate`
/// statements and of the route targets of each process.
pub(super) fn prefix_free_spans<'a>(net: &Net<'a>) -> BTreeSet<&'a SourceSpan> {
    let mut out = BTreeSet::new();
    for &p in &net.procs {
        for r in &p.redistributions {
            out.extend(r.spans.iter());
        }
        for a in &p.aggregates {
            out.extend(a.spans.iter());
        }
        out.extend(p.targets.spans.iter());
        // Route maps append only spans that are not already on the path.
        for policy in p.policy.policies.values() {
            if let super::super::policy::PolicyBody::RouteMap(clauses) = &policy.body {
                for clause in clauses {
                    out.extend(clause.spans.iter());
                }
            }
        }
    }
    out
}

/// The map of the spans of the first group of a class, `from`, to the spans
/// of another group of the class, `to`, with each span that changes, in
/// the order of the span. `None` when a span of `from` takes 2 spans, or
/// takes another span and is a span of `fixed`.
pub(super) fn span_map(
    from: &PecSpans<'_>,
    to: &PecSpans<'_>,
    fixed: &BTreeSet<&SourceSpan>,
    host: bool,
) -> Option<Vec<(SourceSpan, SourceSpan)>> {
    let mut map: BTreeMap<&SourceSpan, &SourceSpan> = BTreeMap::new();
    let mut reverse = BTreeMap::new();
    for (f, t) in from.iter().zip(to) {
        for (a, b) in f.iter().zip(t.iter()) {
            // Keep host evidence one-to-one and preserve the solver's
            // byte charges for paths containing file names.
            if host && (a.file.len() != b.file.len() || *reverse.entry(b).or_insert(a) != a) {
                return None;
            }
            if *map.entry(a).or_insert(b) != b {
                return None;
            }
        }
    }
    let mut out = Vec::new();
    for (a, b) in map {
        if a != b {
            if fixed.contains(a) || (host && fixed.contains(b)) {
                return None;
            }
            out.push((a.clone(), b.clone()));
        }
    }
    Some(out)
}
