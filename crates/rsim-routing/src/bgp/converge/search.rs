//! Residual assignments, grounding and stability checks for one component.
use super::*;
use std::cell::RefCell;
use std::rc::Rc;

/// The source of a variable in the search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Assign {
    Empty,
    Unknown,
    From(Source),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fail {
    /// A variable that the derivation reads has no source yet.
    Missing,
    /// The sources give no path.
    Invalid,
}

#[derive(Clone)]
pub(super) enum Memo {
    Todo,
    Busy,
    Done(Result<Rc<BestPath>, Fail>),
}

// A single stack of assignments owns all entries. Each level only fills
// previously empty slots. A successful derivation has read its chosen
// source and every prerequisite, so it remains valid until that level
// returns. A verified choice also needs all competing offers to be known.
struct BranchMemo {
    entries: RefCell<Vec<Memo>>,
    derived_at: Vec<u8>,
    verified_at: Vec<u8>,
}

impl BranchMemo {
    const UNSET: u8 = u8::MAX;

    fn new(count: usize) -> Self {
        Self {
            entries: RefCell::new(vec![Memo::Todo; count]),
            derived_at: vec![Self::UNSET; count],
            verified_at: vec![Self::UNSET; count],
        }
    }

    // Before filling one slot, preserve only successful reads. An assignment
    // can make a missing read succeed or change the first failure of a cycle.
    fn extend(&mut self, level: u8, reuse: bool) {
        for (i, entry) in self.entries.get_mut().iter_mut().enumerate() {
            if reuse && matches!(entry, Memo::Done(Ok(_))) {
                if self.derived_at[i] == Self::UNSET {
                    self.derived_at[i] = level;
                }
            } else {
                *entry = Memo::Todo;
            }
        }
    }

    // Discard every child-specific path and proof before its sibling runs.
    // Unmarked entries were read during the last scan at this level.
    fn leave(&mut self, level: u8) {
        for (i, entry) in self.entries.get_mut().iter_mut().enumerate() {
            if self.derived_at[i] >= level {
                *entry = Memo::Todo;
                self.derived_at[i] = Self::UNSET;
            }
            if self.verified_at[i] >= level {
                self.verified_at[i] = Self::UNSET;
            }
        }
    }
}

/// Fixed paths belong to the immutable component. A derived path is shared
/// only within an assignment and retains all its evidence.
enum PathView<'a> {
    Fixed(&'a BestPath),
    Derived(Rc<BestPath>),
}

impl std::ops::Deref for PathView<'_> {
    type Target = BestPath;
    fn deref(&self) -> &BestPath {
        match self {
            Self::Fixed(p) => p,
            Self::Derived(p) => p,
        }
    }
}

impl std::borrow::Borrow<BestPath> for PathView<'_> {
    fn borrow(&self) -> &BestPath {
        self
    }
}

/// The best paths that an assignment of sources gives for one component.
pub(super) struct Derive<'s, 'g, 'n, 'a> {
    pub(super) g: &'g Group<'n, 'a>,
    pub(super) fixed: &'s [Option<BestPath>],
    /// Maps each variable in the component to its local index in `assign` and
    /// `memo`.
    pub(super) local_of: &'s BTreeMap<usize, usize>,
    pub(super) assign: &'s [Option<Assign>],
    /// The links and leaks into a variable that give no path for each
    /// possible value of their source variable.
    pub(super) silent: &'s BTreeSet<(usize, Source)>,
    pub(super) memo: &'s RefCell<Vec<Memo>>,
}

impl Derive<'_, '_, '_, '_> {
    fn path(offer: &Offer) -> Result<BestPath, Fail> {
        match offer {
            Offer::Path(p) => Ok(BestPath::Path(p.clone())),
            _ => Err(Fail::Invalid),
        }
    }

    pub(super) fn best(&self, v: usize) -> Result<BestPath, Fail> {
        #[cfg(feature = "bgp-metrics")]
        super::search_metrics::record(|m| m.owned_copies += 1);
        self.view(v).map(|p| (*p).clone())
    }

    fn view(&self, v: usize) -> Result<PathView<'_>, Fail> {
        let Some(&li) = self.local_of.get(&v) else {
            return Ok(PathView::Fixed(
                self.fixed[v].as_ref().unwrap_or(&BestPath::None),
            ));
        };
        match &self.memo.borrow()[li] {
            Memo::Busy => return Err(Fail::Invalid),
            Memo::Done(r) => {
                #[cfg(feature = "bgp-metrics")]
                super::search_metrics::record(|m| m.hits += 1);
                return r.clone().map(PathView::Derived);
            }
            Memo::Todo => {}
        }
        // The search depth counts branches, not forced sources. A single
        // branch can therefore contain a chain as long as the component.
        // Suspend at most one cursor per busy variable on the heap.
        let mut parents = Vec::new();
        let (mut current, mut local, mut inputs) = (v, li, self.inputs(v, li));
        self.memo.borrow_mut()[li] = Memo::Busy;
        'derive: loop {
            rsim_core::work::tick();
            for w in inputs.by_ref() {
                let Some(&next) = self.local_of.get(&w) else {
                    continue;
                };
                let mut memo = self.memo.borrow_mut();
                match &memo[next] {
                    Memo::Todo => {
                        memo[next] = Memo::Busy;
                        parents.push((current, local, inputs));
                        (current, local, inputs) = (w, next, self.inputs(w, next));
                        continue 'derive;
                    }
                    Memo::Busy => break,
                    Memo::Done(r) if r.is_err() => break,
                    Memo::Done(_) => {}
                }
            }
            let result = self.compute(current, local).map(Rc::new);
            #[cfg(feature = "bgp-metrics")]
            super::search_metrics::record(|m| {
                m.derived += 1;
                m.path_allocations += usize::from(result.is_ok());
            });
            let Some(parent) = parents.pop() else {
                self.memo.borrow_mut()[local] = Memo::Done(result.clone());
                return result.map(PathView::Derived);
            };
            self.memo.borrow_mut()[local] = Memo::Done(result);
            (current, local, inputs) = parent;
        }
    }

    /// Read only the assigned source and its prerequisites, in the order
    /// used by `compute`. Unselected sources can form unrelated cycles.
    fn inputs(&self, v: usize, li: usize) -> impl Iterator<Item = usize> + '_ {
        let g = self.g;
        let (first, rest): (Option<usize>, &[usize]) = match self.assign[li] {
            Some(Assign::From(Source::Aggregate)) => (None, &g.contributors[v]),
            Some(Assign::From(Source::Leak(pos))) => (g.inleaks[v].get(pos).map(|p| p.1), &[]),
            Some(Assign::From(Source::Link(l))) => {
                match g.inlinks[v].iter().find(|(x, _)| *x == l) {
                    Some(&(_, w)) => (Some(w), &g.suppressors[w]),
                    None => (None, &[]),
                }
            }
            _ => (None, &[]),
        };
        first.into_iter().chain(rest.iter().copied())
    }

    fn cached(&self, v: usize) -> Result<PathView<'_>, Fail> {
        let Some(&li) = self.local_of.get(&v) else {
            return Ok(PathView::Fixed(
                self.fixed[v].as_ref().unwrap_or(&BestPath::None),
            ));
        };
        match &self.memo.borrow()[li] {
            Memo::Done(r) => r.clone().map(PathView::Derived),
            Memo::Busy => Err(Fail::Invalid),
            Memo::Todo => unreachable!("a source is evaluated after its inputs"),
        }
    }

    fn compute(&self, v: usize, li: usize) -> Result<BestPath, Fail> {
        let g = self.g;
        match self.assign[li].ok_or(Fail::Missing)? {
            Assign::Empty => Ok(BestPath::None),
            Assign::Unknown => {
                let (p, key) = g.at(v);
                Ok(BestPath::Unknown(Unknown::new(
                    Reason::SelectionNotKnown,
                    format!("{} at {} {}", key.prefix, p.device, p.vrf),
                )))
            }
            Assign::From(Source::Network) => {
                Self::path(g.network[v].as_ref().ok_or(Fail::Invalid)?)
            }
            Assign::From(Source::Aggregate) => {
                let cs: Vec<BestPath> = g.contributors[v]
                    .iter()
                    .map(|&c| self.cached(c).map(|p| (*p).clone()))
                    .collect::<Result<_, _>>()?;
                Self::path(&g.aggregate(v, &cs))
            }
            Assign::From(Source::Redistribute(ri)) => {
                let (_, o) = g.redistributed[v]
                    .iter()
                    .find(|(r, _)| *r == ri)
                    .ok_or(Fail::Invalid)?;
                Self::path(o)
            }
            Assign::From(Source::Seed(si)) => {
                let (_, o) = g.seeds[v]
                    .iter()
                    .find(|(s, _)| *s == si)
                    .ok_or(Fail::Invalid)?;
                Self::path(o)
            }
            Assign::From(Source::Leak(pos)) => {
                let &(li, w) = g.inleaks[v].get(pos).ok_or(Fail::Invalid)?;
                let b = self.cached(w)?;
                Self::path(&g.leak(li, w, &b))
            }
            Assign::From(Source::Link(l)) => {
                let &(_, w) = g.inlinks[v]
                    .iter()
                    .find(|(x, _)| *x == l)
                    .ok_or(Fail::Invalid)?;
                let b = self.cached(w)?;
                for &s in &g.suppressors[w] {
                    if !matches!(*self.cached(s)?, BestPath::None) {
                        return Err(Fail::Invalid);
                    }
                }
                Self::path(&g.transfer(l, w, &b))
            }
        }
    }

    /// Partial stability check when some dependencies are still unassigned:
    /// returns `Ok(true)` if all dependencies are known and `v` is stable,
    /// `Ok(false)` if `v` is provably unstable under ANY completion of the
    /// unassigned variables, or `Err(Fail::Missing)` if still undecided.
    #[cfg(test)]
    pub(super) fn partial_stable(&self, v: usize, transitive: bool) -> Result<bool, Fail> {
        self.check(v, transitive, &mut false)
    }

    fn check(&self, v: usize, transitive: bool, complete: &mut bool) -> Result<bool, Fail> {
        #[cfg(feature = "bgp-metrics")]
        super::search_metrics::record(|m| m.stability_checks += 1);
        let cur = match self.view(v) {
            Ok(b) => b,
            Err(Fail::Missing) => return Err(Fail::Missing),
            Err(Fail::Invalid) => return Ok(false),
        };
        let fail = RefCell::new(None);
        let get = |w: usize| match self.view(w) {
            Ok(b) => Some(b),
            Err(f) => {
                fail.borrow_mut().get_or_insert(f);
                None
            }
        };
        let skip = |s: Source| self.silent.contains(&(v, s));
        if let Some(cands) = self.g.candidates_with(v, &get, &skip) {
            *complete = true;
            let a = self.assign[self.local_of[&v]].expect("an assigned variable");
            return Ok(match (self.g.choose(v, &cands), a) {
                (Choice::None, Assign::Empty) => true,
                (Choice::Unknown(_), Assign::Unknown) => true,
                (Choice::Best(s, _), Assign::From(t)) => s == t,
                (Choice::Tie(opts), Assign::From(t)) => opts.iter().any(|(s, _)| *s == t),
                _ => false,
            });
        }
        if matches!(fail.into_inner(), Some(Fail::Invalid)) {
            return Ok(false);
        }
        let known = self.known_candidates(v);
        let a = self.assign[self.local_of[&v]].expect("an assigned variable");
        if known.iter().any(|c| c.offer.is_err()) {
            return if matches!(a, Assign::Unknown) {
                Ok(true)
            } else {
                Ok(false)
            };
        }
        if matches!(a, Assign::Empty) && known.iter().any(|c| c.offer.is_ok()) {
            return Ok(false);
        }
        if transitive
            && let (Assign::From(chosen), BestPath::Path(cur_p)) = (a, &*cur)
            && !known.is_empty()
        {
            let mut check = known;
            if !check.iter().any(|c| c.source == chosen) {
                check.push(Cand {
                    source: chosen,
                    offer: Ok(cur_p.clone()),
                });
            }
            match self.g.choose_unobserved(v, &check) {
                Choice::Best(s, _) if s != chosen => return Ok(false),
                Choice::Tie(opts) if !opts.iter().any(|(s, _)| *s == chosen) => {
                    return Ok(false);
                }
                _ => {}
            }
        }
        Err(Fail::Missing)
    }

    /// Candidates of `v` whose own sources are already derived (`Ok`).
    fn known_candidates(&self, v: usize) -> Vec<Cand> {
        let g = self.g;
        let mut out = Vec::new();
        let mut push = |source: Source, offer: Offer| match offer {
            Offer::None => {}
            Offer::Path(p) => out.push(Cand {
                source,
                offer: Ok(p),
            }),
            Offer::Unknown(u) => out.push(Cand {
                source,
                offer: Err(u),
            }),
        };
        if let Some(o) = &g.network[v] {
            push(Source::Network, o.clone());
        }
        if g.has_aggregate[v]
            && let Ok(cs) = g.contributors[v]
                .iter()
                .map(|&c| self.best(c))
                .collect::<Result<Vec<_>, _>>()
        {
            push(Source::Aggregate, g.aggregate(v, &cs));
        }
        for (ri, o) in &g.redistributed[v] {
            push(Source::Redistribute(*ri), o.clone());
        }
        for (si, o) in &g.seeds[v] {
            push(Source::Seed(*si), o.clone());
        }
        for (pos, &(li, w)) in g.inleaks[v].iter().enumerate() {
            if self.silent.contains(&(v, Source::Leak(pos))) {
                continue;
            }
            if let Ok(b) = self.view(w) {
                push(Source::Leak(pos), g.leak(li, w, &b));
            }
        }
        for &(l, w) in &g.inlinks[v] {
            if self.silent.contains(&(v, Source::Link(l))) {
                continue;
            }
            let Ok(b) = self.view(w) else {
                continue;
            };
            let sup: Result<Vec<_>, _> = g.suppressors[w].iter().map(|&s| self.view(s)).collect();
            let Ok(sup) = sup else {
                continue;
            };
            if sup.iter().any(|x| matches!(**x, BestPath::Path(_))) {
                continue;
            }
            if sup.iter().any(|x| matches!(**x, BestPath::Unknown(_))) {
                if !matches!(g.transfer(l, w, &b), Offer::None) {
                    push(
                        Source::Link(l),
                        Offer::Unknown(Unknown::new(
                            Reason::SelectionNotKnown,
                            "summary-only aggregate".to_string(),
                        )),
                    );
                }
            } else {
                push(Source::Link(l), g.transfer(l, w, &b));
            }
        }
        out
    }

    /// Forced options for `v` when all its non-silent dependencies are already
    /// derived (`Ok`). Returns `None` if any dependency is still `Missing`.
    pub(super) fn forced_options(&self, v: usize) -> Option<Vec<Assign>> {
        let fail = RefCell::new(None);
        let get = |w: usize| match self.view(w) {
            Ok(b) => Some(b),
            Err(f) => {
                fail.borrow_mut().get_or_insert(f);
                None
            }
        };
        let skip = |s: Source| self.silent.contains(&(v, s));
        let cands = self.g.candidates_with(v, &get, &skip)?;
        Some(match self.g.choose(v, &cands) {
            Choice::None => vec![Assign::Empty],
            Choice::Unknown(_) => vec![Assign::Unknown],
            Choice::Best(s, _) => vec![Assign::From(s)],
            Choice::Tie(opts) => opts.into_iter().map(|(s, _)| Assign::From(s)).collect(),
        })
    }
}

/// True if each variable in `free` with an unknown source is unknown from the
/// other variables. `assign` and `picks` are indexed by position in `free`.
pub(super) fn grounded(
    g: &Group<'_, '_>,
    free: &[usize],
    local_of: &BTreeMap<usize, usize>,
    fixed: &[Option<BestPath>],
    assign: &[Option<Assign>],
    picks: &mut [BestPath],
    scans: &mut usize,
) -> Result<bool, &'static str> {
    let k = free.len();
    let unknown: Vec<usize> = (0..k)
        .filter(|&li| assign[li] == Some(Assign::Unknown))
        .collect();
    if unknown.is_empty() {
        return Ok(true);
    }
    let charge = |left: &mut usize| {
        *left = left.checked_sub(k).ok_or("unknown source verification")?;
        Ok(())
    };
    charge(scans)?;
    let mut done = vec![false; k];
    let mut trial = vec![BestPath::None; k];
    // Brent's cycle check needs only one previous state. Grounded sources
    // never become ungrounded, so restart the check whenever one settles.
    let mut checkpoint = trial.clone();
    let (mut power, mut distance) = (1usize, 0usize);
    loop {
        rsim_core::work::tick();
        let value = |w: usize| {
            Some(if let Some(&li) = local_of.get(&w) {
                if assign[li] == Some(Assign::Unknown) && !done[li] {
                    trial[li].clone()
                } else {
                    picks[li].clone()
                }
            } else {
                fixed[w].clone().unwrap_or(BestPath::None)
            })
        };
        let mut next = trial.clone();
        let mut found = Vec::new();
        for &li in unknown.iter().filter(|&&li| !done[li]) {
            let v = free[li];
            let cands = g.candidates(v, &value).expect("a full assignment");
            match g.choose(v, &cands) {
                Choice::Unknown(u) => found.push((li, u)),
                c => next[li] = c.pick(),
            }
        }
        let progress = !found.is_empty();
        for (li, u) in found {
            picks[li] = BestPath::Unknown(u);
            done[li] = true;
        }
        if unknown.iter().all(|&li| done[li]) {
            return Ok(true);
        }
        if !progress && next == checkpoint {
            return Ok(false);
        }
        charge(scans)?;
        distance += 1;
        if progress || distance == power {
            checkpoint.clone_from(&next);
            power = if progress { 1 } else { power.saturating_mul(2) };
            distance = 0;
        }
        trial = next;
    }
}

pub(super) const RESIDUAL_WITNESSES: &str = "residual outcome witnesses";
pub(super) type WitnessBudget = WorkBudget<false>;

#[cfg(test)]
pub(super) fn outcome_key_part(
    g: &Group<'_, '_>,
    free: &[usize],
    local_of: &BTreeMap<usize, usize>,
    fixed: &[Option<BestPath>],
    picks: &[BestPath],
) -> Option<OutcomeKey> {
    bounded_outcome_key(
        g,
        free,
        local_of,
        fixed,
        picks,
        &mut WitnessBudget::default(),
    )
    .unwrap()
}

/// Validate a complete assignment and account for its effect key before
/// retention. Rejected advertisements still distinguish two outcomes.
pub(super) fn bounded_outcome_key(
    g: &Group<'_, '_>,
    free: &[usize],
    local_of: &BTreeMap<usize, usize>,
    fixed: &[Option<BestPath>],
    picks: &[BestPath],
    budget: &mut WitnessBudget,
) -> Result<Option<OutcomeKey>, &'static str> {
    let get = |w: usize| {
        Some(if let Some(&li) = local_of.get(&w) {
            picks[li].clone()
        } else {
            fixed[w].clone().unwrap_or(BestPath::None)
        })
    };
    budget.charge(free.len(), size_of::<OutcomeRow>())?;
    budget.charge(1, size_of::<OutcomeKey>() + size_of::<Vec<BestPath>>())?;
    for p in picks {
        budget.value(p)?;
    }
    let mut key = Vec::new();
    key.try_reserve_exact(free.len())
        .map_err(|_| RESIDUAL_WITNESSES)?;
    for (li, &v) in free.iter().enumerate() {
        let pick = &picks[li];
        let cands = g.candidates(v, &get).expect("a full assignment");
        let choice = g.choose(v, &cands);
        let Ok((route, source)) = checked_effect(pick, choice) else {
            return Ok(None);
        };
        key.push(effect_row(g, v, &source, route.as_ref(), &get, budget)?);
    }
    Ok(Some(key))
}

/// The variables that the candidates of `v` read.
pub(super) fn dependencies<'a>(g: &'a Group<'_, '_>, v: usize) -> impl Iterator<Item = usize> + 'a {
    g.contributors[v]
        .iter()
        .copied()
        .chain(
            g.inlinks[v]
                .iter()
                .flat_map(|&(_, w)| std::iter::once(w).chain(g.suppressors[w].iter().copied())),
        )
        .chain(g.inleaks[v].iter().map(|&(_, w)| w))
}

/// The free variables of `fixed` in the components over the dependencies
/// of their candidates, each in the order of the variables.
pub(super) fn components(g: &Group<'_, '_>, fixed: &[Option<BestPath>]) -> Vec<Vec<usize>> {
    let n = g.vars.len();
    let mut parent: Vec<usize> = (0..n).collect();
    fn root(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    for v in (0..n).filter(|&v| fixed[v].is_none()) {
        for w in dependencies(g, v) {
            if fixed[w].is_none() {
                let (a, b) = (root(&mut parent, v), root(&mut parent, w));
                if a != b {
                    parent[a.max(b)] = a.min(b);
                }
            }
        }
    }
    let mut by: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for v in (0..n).filter(|&v| fixed[v].is_none()) {
        let r = root(&mut parent, v);
        by.entry(r).or_default().push(v);
    }
    by.into_values().collect()
}

/// The variables of component `sub` in the order of the search: a
/// breadth-first walk from the variables with an origination, a
/// redistribution or a seed, and from the variables whose dependencies are
/// fixed, along the variables that read them, then the other variables in
/// their order.
pub(super) fn search_order(g: &Group<'_, '_>, sub: &[usize]) -> Vec<usize> {
    let k = sub.len();
    let pos_of: BTreeMap<usize, usize> = sub.iter().enumerate().map(|(li, &v)| (v, li)).collect();
    let mut readers: Vec<Vec<usize>> = vec![Vec::new(); k];
    let mut fixed_readers: Vec<(usize, usize)> = Vec::new();
    for (li, &v) in sub.iter().enumerate() {
        for w in dependencies(g, v) {
            if let Some(&wi) = pos_of.get(&w) {
                readers[wi].push(li);
            } else {
                fixed_readers.push((w, li));
            }
        }
    }
    fixed_readers.sort_unstable();
    let mut seen = vec![false; k];
    let mut queue = std::collections::VecDeque::new();
    for (li, &v) in sub.iter().enumerate() {
        let sourced = g.network[v].is_some()
            || g.has_aggregate[v]
            || !g.redistributed[v].is_empty()
            || !g.seeds[v].is_empty()
            || dependencies(g, v).all(|w| !pos_of.contains_key(&w));
        if sourced {
            seen[li] = true;
            queue.push_back(li);
        }
    }
    for (_, li) in fixed_readers {
        if !seen[li] {
            seen[li] = true;
            queue.push_back(li);
        }
    }
    let mut out = Vec::with_capacity(k);
    while let Some(li) = queue.pop_front() {
        rsim_core::work::tick();
        out.push(sub[li]);
        for &r in &readers[li] {
            if !seen[r] {
                seen[r] = true;
                queue.push_back(r);
            }
        }
    }
    out.extend((0..k).filter(|&li| !seen[li]).map(|li| sub[li]));
    out
}

/// The variables in `free` that can have an unknown selection, indexed by
/// position in `free`: a variable with an unknown possible candidate of the
/// domains `dom`, a variable whose decision over 1, 2 or all of its possible
/// paths is unknown, a variable whose multipath limit cuts an equal-cost
/// subset containing a path with an unknown router ID, and each variable that
/// reads one of them or a fixed unknown variable through a source of
/// `dependencies` that is not in `silent`.
pub(super) fn unknowable(
    g: &Group<'_, '_>,
    free: &[usize],
    local_of: &BTreeMap<usize, usize>,
    fixed: &[Option<BestPath>],
    dom: &[BTreeSet<BestPath>],
    silent: &BTreeSet<(usize, Source)>,
) -> Vec<bool> {
    let k = free.len();
    let mut can = vec![false; k];
    for (li, &v) in free.iter().enumerate() {
        let cands: Vec<Cand> = possible(g, v, dom, fixed)
            .into_iter()
            .map(|(_, c)| c)
            .collect();
        if dom[v].iter().any(|b| matches!(b, BestPath::Unknown(_)))
            || cands.iter().any(|c| c.offer.is_err())
        {
            can[li] = true;
            continue;
        }
        let m = cands.len();
        if m == 0 {
            continue;
        }
        if matches!(g.choose(v, &cands), Choice::Unknown(_)) {
            can[li] = true;
            continue;
        }
        let mut hit = false;
        'pair: for i in 0..m {
            if matches!(g.choose(v, &cands[i..=i]), Choice::Unknown(_)) {
                hit = true;
                break;
            }
            for j in i + 1..m {
                let pair = [cands[i].clone(), cands[j].clone()];
                if matches!(g.choose(v, &pair), Choice::Unknown(_)) {
                    hit = true;
                    break 'pair;
                }
            }
        }
        if !hit && let Some(profile) = g.net.procs[g.vars[v].0].profile() {
            let paths: Vec<BgpPath> = cands
                .iter()
                .filter_map(|c| c.offer.as_ref().ok().cloned())
                .collect();
            let (p, key) = g.at(v);
            let options = p.options.of_family(key.family);
            if (0..paths.len()).any(|i| multipath_for(&paths, i, &options, &profile).is_err()) {
                hit = true;
            }
        }
        can[li] = hit;
    }
    let reads = |v: usize| -> Vec<usize> {
        let mut out = g.contributors[v].clone();
        for &(l, w) in &g.inlinks[v] {
            if !silent.contains(&(v, Source::Link(l))) {
                out.push(w);
                out.extend(g.suppressors[w].iter().copied());
            }
        }
        for (pos, &(_, w)) in g.inleaks[v].iter().enumerate() {
            if !silent.contains(&(v, Source::Leak(pos))) {
                out.push(w);
            }
        }
        out
    };
    let dep_unknown = |w: usize, can: &[bool]| -> bool {
        if let Some(&wi) = local_of.get(&w) {
            can[wi]
        } else {
            matches!(fixed[w], Some(BestPath::Unknown(_)))
        }
    };
    loop {
        rsim_core::work::tick();
        let mut changed = false;
        for (li, &v) in free.iter().enumerate() {
            if !can[li] && reads(v).iter().any(|&w| dep_unknown(w, &can)) {
                can[li] = true;
                changed = true;
            }
        }
        if !changed {
            return can;
        }
    }
}

/// The result of the search of one component.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Searched {
    pub(super) resource: Option<&'static str>,
    /// The stable assignments with distinct outcomes, each indexed by position
    /// in the component `sub`, in the order of the search.
    pub(super) distinct: Vec<Vec<BestPath>>,
    pub(super) steps: usize,
    /// True if the search stops at the step limit.
    pub(super) limited: bool,
}

// One scan inspects one variable in a unit or grounding pass. Splitting
// the component or retrying without fixed values shares this allowance.
pub(super) const UNIT_SCAN_LIMIT: usize = 16_000_000;

#[cfg(test)]
pub(super) fn search(
    g: &Group<'_, '_>,
    sub: &[usize],
    fixed: &[Option<BestPath>],
    dom: &[BTreeSet<BestPath>],
    limit: usize,
) -> Searched {
    let mut scans = UNIT_SCAN_LIMIT;
    search_residual(g, sub, fixed, dom, limit, &mut scans)
}

#[cfg(test)]
pub(super) fn search_residual(
    g: &Group<'_, '_>,
    sub: &[usize],
    fixed: &[Option<BestPath>],
    dom: &[BTreeSet<BestPath>],
    limit: usize,
    scans: &mut usize,
) -> Searched {
    let mut budget = WitnessBudget {
        visits: *scans,
        bytes: DOMAIN_BYTES,
    };
    let result = bounded_search(g, sub, fixed, dom, limit, &mut budget);
    *scans = budget.visits;
    result
}

/// The stable assignments of the component `sub` of free variables in `fixed`,
/// with distinct outcomes over `sub`. The options of a variable are no path,
/// and with a possible candidate of the domains `dom` each source of a
/// possible candidate and, for a variable of [`unknowable`], an unknown
/// selection. The search stops after `limit` steps.
pub(super) fn bounded_search(
    g: &Group<'_, '_>,
    sub: &[usize],
    fixed: &[Option<BestPath>],
    dom: &[BTreeSet<BestPath>],
    limit: usize,
    budget: &mut WitnessBudget,
) -> Searched {
    // The reference repeats all derivations and checks after every assignment.
    // Compare the entire ordered result and both budgets on all test inputs.
    #[cfg(test)]
    let mut baseline = budget.clone();
    #[cfg(test)]
    let before = g.observed_used.get();
    #[cfg(test)]
    let ties = g.observed_ties.clone();
    *g.transfers.borrow_mut() = Some(Transfers::new(budget.bytes));
    let result = solve::<true>(g, sub, fixed, dom, limit, budget);
    g.transfers.borrow_mut().take();
    #[cfg(test)]
    {
        let observed = g.observed_used.replace(before);
        for (old, used) in ties.iter().zip(&g.observed_ties) {
            old.swap(used);
        }
        let expected = solve::<false>(g, sub, fixed, dom, limit, &mut baseline);
        assert_eq!(observed, g.observed_used.get());
        assert_eq!(ties, g.observed_ties);
        assert_eq!(result, expected);
        assert_eq!(
            (budget.visits, budget.bytes),
            (baseline.visits, baseline.bytes)
        );
    }
    result
}

pub(super) fn solve<const REUSE: bool>(
    g: &Group<'_, '_>,
    sub: &[usize],
    fixed: &[Option<BestPath>],
    dom: &[BTreeSet<BestPath>],
    limit: usize,
    budget: &mut WitnessBudget,
) -> Searched {
    #[cfg(feature = "bgp-metrics")]
    let _counter = super::search_metrics::begin(sub.first().map(|&v| g.vars[v].1));
    if limit == 0 {
        return Searched {
            resource: None,
            distinct: Vec::new(),
            steps: 0,
            limited: true,
        };
    }
    let free = search_order(g, sub);
    let k = free.len();
    let local_of: BTreeMap<usize, usize> =
        free.iter().enumerate().map(|(li, &v)| (v, li)).collect();
    // A link or a leak whose source gives no path for each value of its
    // domain and for an unknown value gives no candidate, so the check of a
    // variable does not wait for that source.
    let probe = BestPath::Unknown(Unknown::new(Reason::SelectionNotKnown, String::new()));
    let mut silent: BTreeSet<(usize, Source)> = BTreeSet::new();
    for &v in &free {
        for &(l, w) in &g.inlinks[v] {
            if g.suppressors[w].is_empty()
                && dom[w]
                    .iter()
                    .chain([&probe])
                    .all(|x| matches!(g.transfer(l, w, x), Offer::None))
            {
                silent.insert((v, Source::Link(l)));
            }
        }
        for (pos, &(li, w)) in g.inleaks[v].iter().enumerate() {
            if dom[w]
                .iter()
                .chain([&probe])
                .all(|x| matches!(g.leak(li, w, x), Offer::None))
            {
                silent.insert((v, Source::Leak(pos)));
            }
        }
    }
    let can = unknowable(g, &free, &local_of, fixed, dom, &silent);
    let mut transitive = Vec::with_capacity(k);
    let domains: Vec<Vec<Assign>> = free
        .iter()
        .enumerate()
        .map(|(li, &v)| {
            let cands = possible(g, v, dom, fixed);
            transitive.push(var_order_transitive(g.at(v).0, &cands));
            let sources: BTreeSet<Source> = cands
                .iter()
                .filter(|(_, c)| c.offer.is_ok())
                .map(|(_, c)| c.source)
                .collect();
            let mut d = vec![Assign::Empty];
            if !cands.is_empty() && can[li] {
                d.push(Assign::Unknown);
            }
            if g.network[v].is_some() {
                d.push(Assign::From(Source::Network));
            }
            if g.has_aggregate[v] {
                d.push(Assign::From(Source::Aggregate));
            }
            d.extend(
                g.redistributed[v]
                    .iter()
                    .map(|(r, _)| Assign::From(Source::Redistribute(*r))),
            );
            d.extend(
                g.seeds[v]
                    .iter()
                    .map(|(s, _)| Assign::From(Source::Seed(*s))),
            );
            d.extend((0..g.inleaks[v].len()).map(|pos| Assign::From(Source::Leak(pos))));
            d.extend(
                g.inlinks[v]
                    .iter()
                    .map(|(l, _)| Assign::From(Source::Link(*l))),
            );
            d.retain(|a| match a {
                Assign::From(s) => sources.contains(s),
                _ => true,
            });
            d
        })
        .collect();
    let sub_to_free: Vec<usize> = sub.iter().map(|v| local_of[v]).collect();
    struct Walk<'w, 'g, 'n, 'a> {
        reuse: bool,
        memo: BranchMemo,
        resource: Option<&'static str>,
        budget: &'w mut WitnessBudget,
        g: &'g Group<'n, 'a>,
        fixed: &'w [Option<BestPath>],
        transitive: &'w [bool],
        free: &'w [usize],
        local_of: &'w BTreeMap<usize, usize>,
        sub_to_free: &'w [usize],
        domains: &'w [Vec<Assign>],
        silent: &'w BTreeSet<(usize, Source)>,
        distinct: Vec<Vec<BestPath>>,
        keys: BTreeSet<OutcomeKey>,
        steps: usize,
        limit: usize,
        limited: bool,
    }
    impl Walk<'_, '_, '_, '_> {
        /// Returns filtered candidate options for unassigned variable `li`,
        /// pruned using already-known candidates (soundly).
        fn options_for(&self, d: &Derive<'_, '_, '_, '_>, li: usize) -> Vec<Assign> {
            let v = self.free[li];
            if let Some(forced) = d.forced_options(v) {
                return forced
                    .into_iter()
                    .filter(|opt| self.domains[li].contains(opt))
                    .collect();
            }
            let known = d.known_candidates(v);
            if known.iter().any(|c| c.offer.is_err()) {
                return if self.domains[li].contains(&Assign::Unknown) {
                    vec![Assign::Unknown]
                } else {
                    Vec::new()
                };
            }
            let has_known_path = known.iter().any(|c| c.offer.is_ok());
            let known_choice = if self.transitive[li] && !known.is_empty() {
                Some(self.g.choose_unobserved(v, &known))
            } else {
                None
            };
            self.domains[li]
                .iter()
                .copied()
                .filter(|&opt| match opt {
                    Assign::Empty => !has_known_path,
                    Assign::From(s) => {
                        // If source `s` is already present in `known` and
                        // strictly beaten by another known candidate under a
                        // transitive order, it can never win.
                        if let Some(kc) = &known_choice
                            && known.iter().any(|c| c.source == s)
                        {
                            match kc {
                                Choice::Best(best_s, _) => *best_s == s,
                                Choice::Tie(opts) => opts.iter().any(|(bs, _)| *bs == s),
                                _ => true,
                            }
                        } else {
                            true
                        }
                    }
                    Assign::Unknown => true,
                })
                .collect()
        }

        fn walk(&mut self, assigned_count: usize, assign: &mut Vec<Option<Assign>>, depth: usize) {
            rsim_core::work::tick();
            if depth > 128 {
                self.resource = Some("search branch depth");
                return;
            }
            if self.steps >= self.limit {
                self.limited = true;
                return;
            }
            self.steps += 1;
            let level = depth as u8; // The depth limit is 128.
            self.scan(assigned_count, assign, level);
            self.memo.leave(level);
        }

        fn scan(&mut self, assigned_count: usize, assign: &mut Vec<Option<Assign>>, level: u8) {
            let g = self.g;
            let k = self.free.len();
            // Unit-propagate variables whose dependencies are all resolved and
            // have <= 1 valid option, recording pushed indices to undo on return.
            let mut trail: Vec<usize> = Vec::new();
            let mut count = assigned_count;
            loop {
                rsim_core::work::tick();
                let Some(left) = self.budget.visits.checked_sub(k) else {
                    self.resource = Some("unit propagation variables");
                    return;
                };
                self.budget.visits = left;
                let d = Derive {
                    g,
                    fixed: self.fixed,
                    local_of: self.local_of,
                    assign: &assign[..],
                    silent: self.silent,
                    memo: &self.memo.entries,
                };
                let mut complete = true;
                for (li, &u) in self.free.iter().enumerate() {
                    if assign[li].is_none() {
                        complete = false;
                        continue;
                    }
                    if self.memo.verified_at[li] != BranchMemo::UNSET {
                        #[cfg(feature = "bgp-metrics")]
                        super::search_metrics::record(|m| m.stability_reuses += 1);
                        continue;
                    }
                    let mut settled = false;
                    match d.check(u, self.transitive[li], &mut settled) {
                        Ok(true) => {
                            // A partial check can also accept an unknown.
                            // Only a complete offer set proves stability
                            // under every extension of this assignment.
                            if self.reuse && settled {
                                self.memo.verified_at[li] = level;
                            }
                        }
                        Ok(false) => {
                            for li in trail {
                                assign[li] = None;
                            }
                            return;
                        }
                        Err(_) => complete = false,
                    }
                }
                if count == k {
                    if complete {
                        let picks: Result<Vec<BestPath>, Fail> =
                            self.free.iter().map(|&v| d.best(v)).collect();
                        if let Ok(mut p) = picks
                            && grounded(
                                g,
                                self.free,
                                self.local_of,
                                self.fixed,
                                assign,
                                &mut p,
                                &mut self.budget.visits,
                            )
                            .unwrap_or_else(|phase| {
                                self.resource = Some(phase);
                                false
                            })
                            && let Some(key) = bounded_outcome_key(
                                g,
                                self.free,
                                self.local_of,
                                self.fixed,
                                &p,
                                self.budget,
                            )
                            .unwrap_or_else(|_| {
                                self.resource = Some(RESIDUAL_WITNESSES);
                                None
                            })
                            && !self.keys.contains(&key)
                        {
                            let mut ordered = Vec::new();
                            if self.keys.len() >= 64
                                || self.keys.len() >= 262_144 / k.max(1)
                                || self.distinct.try_reserve(1).is_err()
                                || ordered.try_reserve_exact(k).is_err()
                            {
                                self.resource = Some(RESIDUAL_WITNESSES);
                                return;
                            }
                            self.keys.insert(key);
                            ordered.extend(self.sub_to_free.iter().map(|&fi| p[fi].clone()));
                            self.distinct.push(ordered);
                        }
                    }
                    for li in trail {
                        assign[li] = None;
                    }
                    return;
                }
                // Find any forced unassigned variable (0 options -> conflict,
                // 1 option -> propagate) and track the best branching variable
                // (fewest options, tie-broken by lowest index in `free`).
                let mut unit: Option<(usize, Assign)> = None;
                let mut conflict = false;
                let mut best_pick: Option<(usize, Vec<Assign>)> = None;
                for (li, slot) in assign.iter().enumerate().take(k) {
                    if slot.is_some() {
                        continue;
                    }
                    let opts = self.options_for(&d, li);
                    if opts.is_empty() {
                        conflict = true;
                        break;
                    }
                    if opts.len() == 1 {
                        unit = Some((li, opts[0]));
                        break;
                    }
                    if best_pick.is_none() {
                        best_pick = Some((li, opts));
                    }
                }
                if conflict {
                    for idx in trail {
                        assign[idx] = None;
                    }
                    return;
                }
                self.memo.extend(level, self.reuse);
                if let Some((li, opt)) = unit {
                    assign[li] = Some(opt);
                    trail.push(li);
                    count += 1;
                    continue;
                }
                if let Some((pick_li, opts)) = best_pick {
                    for opt in opts {
                        assign[pick_li] = Some(opt);
                        self.walk(count + 1, assign, usize::from(level) + 1);
                        if self.limited || self.resource.is_some() {
                            break;
                        }
                    }
                    assign[pick_li] = None;
                }
                for li in trail {
                    assign[li] = None;
                }
                return;
            }
        }
    }
    let mut w = Walk {
        reuse: REUSE,
        memo: BranchMemo::new(k),
        resource: None,
        budget,
        g,
        fixed,
        transitive: &transitive,
        free: &free,
        local_of: &local_of,
        sub_to_free: &sub_to_free,
        domains: &domains,
        silent: &silent,
        distinct: Vec::new(),
        keys: BTreeSet::new(),
        steps: 0,
        limit,
        limited: false,
    };
    let mut assign: Vec<Option<Assign>> = vec![None; k];
    w.walk(0, &mut assign, 0);
    if w.limited || w.resource.is_some() {
        // A partial assignment of this residual cannot certify a count
        // or supply a representative for the whole component.
        w.distinct.clear();
    }
    Searched {
        resource: w.resource,
        distinct: w.distinct,
        steps: w.steps,
        limited: w.limited,
    }
}
