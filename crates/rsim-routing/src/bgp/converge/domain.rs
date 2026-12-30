//! Build the bounded domains of candidate paths for each component.
use super::*;

/// An unfixed domain always includes the empty path. A fixed source has
/// just its assigned value. Borrow both without copying path attributes.
fn domain_values<'a>(
    dom: &'a [BTreeSet<BestPath>],
    fixed: &'a [Option<BestPath>],
    w: usize,
) -> impl Iterator<Item = &'a BestPath> {
    fixed[w]
        .iter()
        .chain(fixed[w].is_none().then_some(&dom[w]).into_iter().flatten())
}

/// A partial AS set retains the common sequence and the union of the
/// remaining AS numbers. Extending it can only shorten the sequence.
/// Confederation numbers and communities combine by union, origin by
/// maximum, and the first unknown contributor stays unknown.
fn aggregate_states(
    g: &Group<'_, '_>,
    v: usize,
    dom: &[BTreeSet<BestPath>],
    fixed: &[Option<BestPath>],
    budget: &mut DomainBudget,
) -> Result<Option<BTreeSet<BestPath>>, &'static str> {
    if !g.has_aggregate[v] {
        return Ok(None);
    }
    let (process, key) = g.at(v);
    let Some(aggregate) = process.aggregates.iter().find(|a| a.key == key && a.as_set) else {
        return Ok(None);
    };
    budget.charge(1, size_of::<BestPath>())?;
    let mut states = BTreeSet::from([BestPath::None]);
    for &w in &g.contributors[v] {
        let count = if fixed[w].is_some() { 1 } else { dom[w].len() };
        let pairs = states
            .len()
            .checked_mul(count)
            .ok_or("aggregate combinations")?;
        budget.visit(pairs).map_err(|_| "aggregate combinations")?;
        let mut next = BTreeSet::new();
        for left in &states {
            for right in domain_values(dom, fixed, w) {
                // Include repeated input reads even when the result is a duplicate.
                for input in [left, right] {
                    budget.value(input)?;
                }
                let state = match super::super::propagate::aggregate_from(
                    process,
                    aggregate,
                    [left, right].into_iter(),
                ) {
                    Offer::None => BestPath::None,
                    Offer::Path(p) => BestPath::Path(p),
                    Offer::Unknown(u) => BestPath::Unknown(u),
                };
                if !next.contains(&state) {
                    budget.value(&state)?;
                    next.insert(state);
                }
            }
        }
        states = next;
    }
    Ok(Some(states))
}

/// The possible candidates of `v` when each variable can hold each value
/// of its set in `dom`. A variable in `fixed` holds its fixed value only.
/// Each candidate has the variable that it depends on, `None` for a
/// candidate that depends on fixed variables only.
pub(super) fn possible(
    g: &Group<'_, '_>,
    v: usize,
    dom: &[BTreeSet<BestPath>],
    fixed: &[Option<BestPath>],
) -> Vec<(Option<usize>, Cand)> {
    let mut out = Vec::new();
    let Ok(()) = collect_possible(g, v, dom, fixed, &mut out, |_, _, _| {
        Ok::<_, std::convert::Infallible>(())
    });
    out
}

pub(super) type Candidates = Vec<(Option<usize>, Cand)>;

/// Check each offer before cloning a local source or growing the vector.
/// Later solver passes read the domains accepted during closure.
pub(super) fn collect_possible<E>(
    g: &Group<'_, '_>,
    v: usize,
    dom: &[BTreeSet<BestPath>],
    fixed: &[Option<BestPath>],
    out: &mut Candidates,
    admit: impl FnMut(&mut Candidates, Source, &Offer) -> Result<(), E>,
) -> Result<(), E> {
    let aggregate = if g.has_aggregate[v] {
        aggregate_states(g, v, dom, fixed, &mut DomainBudget::default()).unwrap_or_else(|phase| {
            Some(BTreeSet::from([BestPath::Unknown(Unknown::new(
                Reason::ResourceLimit,
                phase,
            ))]))
        })
    } else {
        None
    };
    collect_offers(g, v, dom, fixed, aggregate, out, admit)
}

fn collect_offers<E>(
    g: &Group<'_, '_>,
    v: usize,
    dom: &[BTreeSet<BestPath>],
    fixed: &[Option<BestPath>],
    aggregate: Option<BTreeSet<BestPath>>,
    out: &mut Candidates,
    mut admit: impl FnMut(&mut Candidates, Source, &Offer) -> Result<(), E>,
) -> Result<(), E> {
    let values = |w| domain_values(dom, fixed, w);
    let mut push = |dep, source, value: Cow<'_, Offer>| {
        if matches!(value.as_ref(), Offer::None) {
            return Ok(());
        }
        admit(out, source, &value)?;
        let offer = match value.into_owned() {
            Offer::None => return Ok(()),
            Offer::Path(p) => Ok(p),
            Offer::Unknown(u) => Err(u),
        };
        out.push((dep, Cand { source, offer }));
        Ok(())
    };
    if let Some(n) = &g.network[v] {
        push(None, Source::Network, Cow::Borrowed(n))?;
    }
    for (ri, o) in &g.redistributed[v] {
        push(None, Source::Redistribute(*ri), Cow::Borrowed(o))?;
    }
    for (si, o) in &g.seeds[v] {
        push(None, Source::Seed(*si), Cow::Borrowed(o))?;
    }
    for (pos, &(li, w)) in g.inleaks[v].iter().enumerate() {
        match &fixed[w] {
            Some(BestPath::None) => {}
            Some(x) => push(None, Source::Leak(pos), Cow::Owned(g.leak(li, w, x)))?,
            None => {
                for x in values(w) {
                    if matches!(x, BestPath::None) {
                        continue;
                    }
                    push(Some(w), Source::Leak(pos), Cow::Owned(g.leak(li, w, x)))?;
                }
            }
        }
    }
    if g.has_aggregate[v] {
        let cs = &g.contributors[v];
        let dep = cs.iter().copied().find(|&c| fixed[c].is_none());
        if let Some(states) = aggregate {
            for state in states {
                let offer = match state {
                    BestPath::None => continue,
                    BestPath::Path(p) => Offer::Path(p),
                    BestPath::Unknown(u) => Offer::Unknown(u),
                };
                push(dep, Source::Aggregate, Cow::Owned(offer))?;
            }
        } else {
            // Without `as_set`, `aggregate_offer` depends only on whether any
            // contributor holds a `Path` or an `Unknown`.
            let mut seen = BTreeSet::new();
            let has_definite_path = cs
                .iter()
                .any(|&w| matches!(fixed[w], Some(BestPath::Path(_))));
            let agg_dep = if has_definite_path { None } else { dep };
            if let Some(sample_path) = cs
                .iter()
                .flat_map(|&w| values(w))
                .find(|b| matches!(b, BestPath::Path(_)))
            {
                let o = g.aggregate(v, std::slice::from_ref(sample_path));
                if seen.insert(o.clone()) {
                    push(agg_dep, Source::Aggregate, Cow::Owned(o))?;
                }
            }
            if !has_definite_path {
                for b in cs.iter().flat_map(|&w| values(w)) {
                    if matches!(b, BestPath::Unknown(_)) {
                        let o = g.aggregate(v, std::slice::from_ref(b));
                        if seen.insert(o.clone()) {
                            push(dep, Source::Aggregate, Cow::Owned(o))?;
                        }
                    }
                }
            }
        }
    }
    for &(l, w) in &g.inlinks[v] {
        let suppressed_definite = g.suppressors[w]
            .iter()
            .any(|&s| matches!(fixed[s], Some(BestPath::Path(_))));
        if suppressed_definite {
            continue;
        }
        let dep = std::iter::once(w)
            .chain(g.suppressors[w].iter().copied())
            .find(|&x| fixed[x].is_none());
        let suppressor_can_unknown = g.suppressors[w]
            .iter()
            .any(|&s| values(s).any(|b| matches!(b, BestPath::Unknown(_))));
        let suppressor_definitely_unknown = g.suppressors[w]
            .iter()
            .any(|&s| matches!(fixed[s], Some(BestPath::Unknown(_))));
        let suppressor_can_clear = g.suppressors[w]
            .iter()
            .all(|&s| matches!(fixed[s], None | Some(BestPath::None)));
        let mut any_non_none = false;
        for x in values(w) {
            if matches!(x, BestPath::None) {
                continue;
            }
            let o = g.transfer(l, w, x);
            if !matches!(o, Offer::None) {
                any_non_none = true;
                if !suppressor_definitely_unknown && suppressor_can_clear {
                    push(dep, Source::Link(l), Cow::Owned(o))?;
                }
            }
        }
        let no_suppressor_can_suppress = g.suppressors[w]
            .iter()
            .all(|&s| !values(s).any(|b| matches!(b, BestPath::Path(_))));
        if suppressor_can_unknown && any_non_none {
            let u_dep = if suppressor_definitely_unknown
                && no_suppressor_can_suppress
                && fixed[w].is_some()
            {
                None
            } else {
                dep
            };
            push(
                u_dep,
                Source::Link(l),
                Cow::Owned(Offer::Unknown(Unknown::new(
                    Reason::SelectionNotKnown,
                    "summary-only aggregate".to_string(),
                ))),
            )?;
        }
    }
    Ok(())
}

/// An `Unknown` decision when a subset of `cands` from distinct sources gives
/// `Decision::Unknown` at the variable `v`.
pub(super) fn decision_unknown(
    g: &Group<'_, '_>,
    v: usize,
    cands: &[(Option<usize>, Cand)],
    mut charge: impl FnMut(usize) -> Result<(), &'static str>,
) -> Result<Option<Unknown>, &'static str> {
    let ok_cands: Vec<(Source, &BgpPath)> = cands
        .iter()
        .filter_map(|(_, c)| c.offer.as_ref().ok().map(|p| (c.source, p)))
        .collect();
    if ok_cands.is_empty() {
        return Ok(None);
    }
    let (p, key) = g.at(v);
    let options = p.options.of_family(key.family);
    let Some(profile) = p.profile() else {
        return Ok(Some(Unknown::new(Reason::NoBgpProfile, "the platform")));
    };
    let sources: BTreeSet<Source> = ok_cands.iter().map(|&(s, _)| s).collect();
    if sources.len() < 2 {
        return Ok(None);
    }
    for &(src, path) in &ok_cands {
        if path.ranking_known() {
            continue;
        }
        charge(ok_cands.len())?;
        for &(other_source, other) in &ok_cands {
            if src != other_source
                && let Decision::Unknown(u) =
                    decide(&[path.clone(), other.clone()], &options, Some(&profile))
            {
                return Ok(Some(u));
            }
        }
    }
    // A shutdown path and an ordinary path can disagree on the order
    // of preference even when a third path beats both.
    for &(source, path) in &ok_cands {
        if !path
            .communities
            .contains(&super::super::Community::GRACEFUL_SHUTDOWN)
        {
            continue;
        }
        charge(ok_cands.len())?;
        for &(other_source, other) in &ok_cands {
            if source != other_source
                && !other
                    .communities
                    .contains(&super::super::Community::GRACEFUL_SHUTDOWN)
                && let Decision::Unknown(u) =
                    decide(&[path.clone(), other.clone()], &options, Some(&profile))
            {
                return Ok(Some(u));
            }
        }
    }
    if sources.len() > super::super::decision::ORDER_WINNERS_LIMIT
        && !profile.deterministic_med(&options)
        && !var_order_transitive(p, cands)
    {
        return Ok(Some(Unknown::new(
            Reason::SelectionNotKnown,
            "the possible paths exceed the limit for checking arrival orders",
        )));
    }
    let missing_rid: Vec<bool> = ok_cands
        .iter()
        .map(|(_, path)| {
            !path.reflection().resolved() || path.originator_id.or(path.peer.router_id).is_none()
        })
        .collect();
    if !missing_rid.iter().any(|&m| m) {
        return Ok(None);
    }
    for i in 0..ok_cands.len() {
        charge(ok_cands.len() - i - 1)?;
        for j in i + 1..ok_cands.len() {
            if ok_cands[i].0 == ok_cands[j].0 || (!missing_rid[i] && !missing_rid[j]) {
                continue;
            }
            if let Decision::Unknown(u) = decide(
                &[ok_cands[i].1.clone(), ok_cands[j].1.clone()],
                &options,
                Some(&profile),
            ) {
                return Ok(Some(u));
            }
        }
    }
    let paths: Vec<BgpPath> = ok_cands.iter().map(|(_, path)| (*path).clone()).collect();
    for (i, path) in paths.iter().enumerate() {
        if profile
            .maximum_paths(path.peer.kind, &options)
            .is_some_and(|n| n > 1 && sources.len() > n as usize)
        {
            charge(paths.len())?;
            if let Err(u) = multipath_for(&paths, i, &options, &profile) {
                return Ok(Some(u));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
pub(super) fn domains(g: &Group<'_, '_>, readers: &[Vec<usize>]) -> Vec<BTreeSet<BestPath>> {
    bounded_domains(g, readers, DomainBudget::default()).unwrap()
}

/// The possible best paths of each variable: `BestPath::None` and each
/// possible candidate, from a closure over the possible candidates of the
/// other variables.
pub(super) fn bounded_domains(
    g: &Group<'_, '_>,
    readers: &[Vec<usize>],
    mut budget: DomainBudget,
) -> Result<Vec<BTreeSet<BestPath>>, &'static str> {
    expand_domains(g, readers, &mut budget)
}

pub(super) fn expand_domains(
    g: &Group<'_, '_>,
    readers: &[Vec<usize>],
    budget: &mut DomainBudget,
) -> Result<Vec<BTreeSet<BestPath>>, &'static str> {
    expand_parts(g, readers, budget, None)
}

pub(super) struct Isolation<'a> {
    pub(super) parts: &'a [Vec<usize>],
    pub(super) stopped: &'a mut [Option<&'static str>],
}

pub(super) fn expand_parts(
    g: &Group<'_, '_>,
    readers: &[Vec<usize>],
    budget: &mut DomainBudget,
    isolation: Option<Isolation<'_>>,
) -> Result<Vec<BTreeSet<BestPath>>, &'static str> {
    let n = g.vars.len();
    // At most one queued copy per variable. Account for the fixed-value
    // slots, domain headers, initial empty paths, queue and membership.
    let per_variable = size_of::<Option<BestPath>>()
        + size_of::<BTreeSet<BestPath>>()
        + size_of::<BestPath>()
        + size_of::<usize>()
        + size_of::<bool>();
    budget.charge(n, per_variable)?;
    let mut none = Vec::new();
    let mut dom = Vec::new();
    let mut queue = std::collections::VecDeque::new();
    let mut in_queue = Vec::new();
    let allocation = "candidate domain reservation";
    none.try_reserve_exact(n).map_err(|_| allocation)?;
    dom.try_reserve_exact(n).map_err(|_| allocation)?;
    queue.try_reserve_exact(n).map_err(|_| allocation)?;
    in_queue.try_reserve_exact(n).map_err(|_| allocation)?;
    none.resize(n, None);
    dom.resize_with(n, || BTreeSet::from([BestPath::None]));
    in_queue.resize(n, false);
    let mut drain = |vars: &mut dyn Iterator<Item = usize>,
                     budget: &mut DomainBudget|
     -> Result<(), &'static str> {
        queue.clear();
        for v in vars {
            if has_local_source(g, v) {
                budget.visit(1)?;
                in_queue[v] = true;
                queue.push_back(v);
            }
        }
        while let Some(v) = queue.pop_front() {
            in_queue[v] = false;
            let mut grew = false;
            budget.visit(g.seeds[v].len())?;
            budget.visit(g.redistributed[v].len())?;
            for w in dependencies(g, v) {
                budget.visit(dom[w].len())?;
            }
            // Export and leak can clone the input before the receiving
            // policy rejects it. A rejected transfer has no candidate
            // on which to charge that payload afterwards.
            for &(_, w) in g.inlinks[v].iter().chain(&g.inleaks[v]) {
                for value in &dom[w] {
                    budget.value_payload(value)?;
                }
            }
            let mut cands = Vec::new();
            let aggregate = aggregate_states(g, v, &dom, &none, budget)?;
            collect_offers(
                g,
                v,
                &dom,
                &none,
                aggregate,
                &mut cands,
                |storage, source, offer| budget.admit(storage, source, offer),
            )?;
            if !dom[v].iter().any(|b| matches!(b, BestPath::Unknown(_)))
                && !cands.iter().any(|(_, c)| c.offer.is_err())
                && let Some(u) = decision_unknown(g, v, &cands, |n| budget.visit(n))?
            {
                budget.charge(1, size_of::<BestPath>())?;
                for detail in &u.details {
                    budget.charge(detail.len(), 1)?;
                }
                grew |= dom[v].insert(BestPath::Unknown(u));
            }
            for (_, c) in cands {
                let b = match c.offer {
                    Ok(p) => BestPath::Path(p),
                    Err(u) => BestPath::Unknown(u),
                };
                grew |= dom[v].insert(b);
            }
            if grew {
                for &r in &readers[v] {
                    if !in_queue[r] {
                        budget.visit(1)?;
                        in_queue[r] = true;
                        queue.push_back(r);
                    }
                }
            }
        }
        Ok(())
    };
    if let Some(isolation) = isolation {
        // Only after a group failure, retry under one further allowance.
        // Divide it by variable count so a looping component cannot spend
        // another component's share. Readers never cross these boundaries.
        let visits = budget.visits / n;
        let bytes = budget.bytes / n;
        for (part, stopped) in isolation.parts.iter().zip(isolation.stopped) {
            if stopped.is_none() {
                *stopped = budget
                    .with_share(visits * part.len(), bytes * part.len(), |budget| {
                        drain(&mut part.iter().copied(), budget)
                    })
                    .err();
            }
        }
    } else {
        drain(&mut (0..n), budget)?;
    }
    Ok(dom)
}
