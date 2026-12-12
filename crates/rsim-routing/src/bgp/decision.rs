//! The decision function: the best path of one route from its candidates
//! (RFC 4271 9.1.2.2 with the vendor steps of the profile).
//!
//! With always-compare-med, the candidates form a total preorder and the
//! result does not depend on their order. With deterministic MED, the
//! candidates are grouped by their neighbour AS, the best of each group is
//! selected, and the group winners are compared. This result does not
//! depend on the order either. With neither, `decide` compares the
//! candidates in their input order, each with the best so far, as a device
//! compares them in its list order. MED then makes the comparison
//! non-transitive, and the result can depend on the input order.
//! `order_winners` gives each candidate that is the best path in some order.
//!
//! The oldest-path step is not modelled. Two eBGP paths that are equal
//! through the IGP cost give a tie, unless compare-routerid is set. A
//! comparison that reaches the router-ID step with a router ID that is not
//! known gives `Unknown`.
//!
//! Under `GshutReceive::LowestPreference`, a path with the
//! GRACEFUL_SHUTDOWN community that ranks above a path with none by the
//! weight, or by the local preference at the same weight, gives `Unknown`
//! in `decide` and in `order_winners`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use super::process::{BgpOptions, BgpProcess};
use super::profile::{BgpProfile, ConfedMed, GshutReceive};
use super::stage::{ObjectRef, RoutingStage};
use super::{BgpOrigin, BgpPath, LocalOrigin, NeighbourAs, Reason, RouteKey, SessionKind, Unknown};

/// One step of the decision, in the order of [`super::profile::DECISION_ORDER`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DecisionStep {
    /// A path with no GRACEFUL_SHUTDOWN community ranks above a path with
    /// it, under [`super::profile::GshutReceive::LowestPreference`] with
    /// `graceful-shutdown aware`.
    GracefulShutdown,
    Weight,
    LocalPreference,
    LocallyOriginated,
    AsPathLength,
    Origin,
    Med,
    ExternalOverInternal,
    IgpCost,
    OldestPath,
    RouterId,
    ClusterListLength,
    NeighborAddress,
}

/// The result of the decision. The numbers are indexes into the
/// candidates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    NoCandidate,
    Best {
        best: usize,
        /// The last step that separates the best path from another
        /// candidate. `None` for a sole candidate.
        step: Option<DecisionStep>,
        /// The best path and the paths that a multipath installs with it:
        /// the best path first, then by router ID, cluster-list length and
        /// neighbour address.
        multipath: Vec<usize>,
        /// The maximum paths. `None` when it is a build value of the
        /// platform: `multipath` then holds each eligible path.
        multipath_limit: Option<u32>,
    },
    /// The decision reaches `step` with more than one path. `OldestPath`
    /// for eBGP paths with no compare-routerid, `NeighborAddress` for paths
    /// that are equal in each step.
    Tie {
        /// In ascending index order.
        tied: Vec<usize>,
        step: DecisionStep,
        /// The multipath of the first tied path.
        multipath: Vec<usize>,
        multipath_limit: Option<u32>,
    },
    Unknown(Unknown),
}

/// The result of the comparison of path `a` with path `b`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rank {
    Better(DecisionStep),
    Worse(DecisionStep),
    /// The comparison stops at the step with no result.
    Same(DecisionStep),
    /// The comparison reaches the router-ID step, and a router ID is not
    /// known.
    Unknown,
}

/// The router ID of the decision: the ORIGINATOR_ID, else the router ID of
/// the peer.
fn router_id(p: &BgpPath) -> Option<std::net::Ipv4Addr> {
    p.originator_id.or(p.peer.router_id)
}

/// True if the router-ID step of `a` and `b` has no known result: a router
/// ID is not known, and the 2 paths do not come from the same peer or from
/// local origination on the same process.
fn router_id_unknown(a: &BgpPath, b: &BgpPath) -> bool {
    let same_local = matches!(a.peer.kind, SessionKind::Local(_))
        && matches!(b.peer.kind, SessionKind::Local(_));
    let same_peer = a.originator_id.is_none()
        && b.originator_id.is_none()
        && (same_local || (a.peer.address.is_some() && a.peer.address == b.peer.address));
    (router_id(a).is_none() || router_id(b).is_none()) && !same_peer
}

/// The reason of a decision that needs a router ID that is not known.
fn router_id_reason(c: &[BgpPath]) -> Unknown {
    Unknown {
        reason: Reason::RouterIdNotKnown,
        details: c
            .iter()
            .filter(|p| router_id(p).is_none())
            .map(|p| match p.peer.address {
                Some(a) => format!("path from {a}"),
                None => "local path".to_string(),
            })
            .collect(),
    }
}

/// The MED used for ranking. Keep an absent attribute absent on export.
pub(super) fn effective_med(path: &BgpPath, missing_worst: bool) -> u32 {
    path.med.unwrap_or(if missing_worst { u32::MAX } else { 0 })
}

struct Comparator<'a> {
    profile: &'a BgpProfile,
    gshut_lowest: bool,
    always_med: bool,
    med_confed: bool,
    missing_worst: bool,
    compare_routerid: bool,
    default_lp: u32,
}

impl Comparator<'_> {
    fn local_rank(&self, p: &BgpPath) -> u8 {
        match p.peer.kind {
            SessionKind::Local(LocalOrigin::Aggregate) if self.profile.aggregate_below_network => 1,
            SessionKind::Local(_) => 2,
            _ => 0,
        }
    }

    fn med(&self, p: &BgpPath) -> u32 {
        effective_med(p, self.missing_worst)
    }

    fn med_as(&self, p: &BgpPath) -> NeighbourAs {
        med_group(self.profile, self.med_confed, p)
    }

    fn med_compares(&self, a: &BgpPath, b: &BgpPath) -> bool {
        if self.always_med {
            return true;
        }
        let (x, y) = (self.med_as(a), self.med_as(b));
        x == y && x != NeighbourAs::Set
    }

    /// `Greater` when `a` ranks above `b` in `step`.
    fn step(&self, step: DecisionStep, a: &BgpPath, b: &BgpPath) -> Option<Ordering> {
        let origin = |p: &BgpPath| match p.origin {
            BgpOrigin::Igp => 2,
            BgpOrigin::Egp => 1,
            BgpOrigin::Incomplete => 0,
        };
        let gshut = |p: &BgpPath| p.communities.contains(&super::Community::GRACEFUL_SHUTDOWN);
        Some(match step {
            DecisionStep::GracefulShutdown if self.gshut_lowest => gshut(b).cmp(&gshut(a)),
            DecisionStep::GracefulShutdown => Ordering::Equal,
            DecisionStep::Weight => a.weight.cmp(&b.weight),
            DecisionStep::LocalPreference => a
                .local_pref
                .unwrap_or(self.default_lp)
                .cmp(&b.local_pref.unwrap_or(self.default_lp)),
            DecisionStep::LocallyOriginated => self.local_rank(a).cmp(&self.local_rank(b)),
            DecisionStep::AsPathLength => b.as_path.len().cmp(&a.as_path.len()),
            DecisionStep::Origin => origin(a).cmp(&origin(b)),
            DecisionStep::Med if self.med_compares(a, b) => self.med(b).cmp(&self.med(a)),
            DecisionStep::Med => Ordering::Equal,
            DecisionStep::ExternalOverInternal => {
                (a.peer.kind == SessionKind::Ebgp).cmp(&(b.peer.kind == SessionKind::Ebgp))
            }
            DecisionStep::IgpCost => b.igp_cost.cmp(&a.igp_cost),
            DecisionStep::OldestPath => {
                if a.peer.kind == SessionKind::Ebgp
                    && b.peer.kind == SessionKind::Ebgp
                    && !self.compare_routerid
                {
                    return None;
                }
                Ordering::Equal
            }
            DecisionStep::RouterId => router_id(b).cmp(&router_id(a)),
            DecisionStep::ClusterListLength => b.cluster_list.len().cmp(&a.cluster_list.len()),
            DecisionStep::NeighborAddress => b.peer.address.cmp(&a.peer.address),
        })
    }

    fn compare(&self, a: &BgpPath, b: &BgpPath) -> Rank {
        let mut last = DecisionStep::NeighborAddress;
        for &step in self.profile.order {
            last = step;
            if step == DecisionStep::RouterId && router_id_unknown(a, b) {
                return Rank::Unknown;
            }
            match self.step(step, a, b) {
                None => return Rank::Same(step),
                Some(Ordering::Greater) => return Rank::Better(step),
                Some(Ordering::Less) => return Rank::Worse(step),
                Some(Ordering::Equal) => {}
            }
        }
        Rank::Same(last)
    }

    /// True if `a` and `b` are equal in each step up to the IGP cost.
    fn equal_through_igp(&self, a: &BgpPath, b: &BgpPath) -> bool {
        match self.compare(a, b) {
            Rank::Same(_) | Rank::Unknown => true,
            Rank::Better(s) | Rank::Worse(s) => s > DecisionStep::IgpCost,
        }
    }

    /// Compares `a` and `b` on the steps before `DecisionStep::Med`.
    fn pre_med_cmp(&self, a: &BgpPath, b: &BgpPath) -> Ordering {
        for &step in self.profile.order {
            if step == DecisionStep::Med {
                break;
            }
            if let Some(ord) = self.step(step, a, b)
                && ord != Ordering::Equal
            {
                return ord;
            }
        }
        Ordering::Equal
    }

    /// The indices of the candidates that no candidate beats in a step before
    /// `DecisionStep::Med`.
    fn pre_med_maxima(&self, c: &[BgpPath]) -> Vec<usize> {
        let mut best: Vec<usize> = Vec::new();
        for (i, p) in c.iter().enumerate() {
            match best.first() {
                None => best.push(i),
                Some(&b) => match self.pre_med_cmp(p, &c[b]) {
                    Ordering::Greater => {
                        best.clear();
                        best.push(i);
                    }
                    Ordering::Equal => best.push(i),
                    Ordering::Less => {}
                },
            }
        }
        best
    }

    /// Compares `a` and `b` on `ExternalOverInternal` and `IgpCost`.
    fn ext_igp_cmp(&self, a: &BgpPath, b: &BgpPath) -> Ordering {
        for &step in self.profile.order {
            if matches!(
                step,
                DecisionStep::ExternalOverInternal | DecisionStep::IgpCost
            ) && let Some(ord) = self.step(step, a, b)
                && ord != Ordering::Equal
            {
                return ord;
            }
        }
        Ordering::Equal
    }

    /// The indices in `indices` that no other index beats on
    /// `ExternalOverInternal` or `IgpCost`.
    fn ext_igp_maxima(&self, c: &[BgpPath], indices: &[usize]) -> Vec<usize> {
        let mut best: Vec<usize> = Vec::new();
        for &i in indices {
            match best.first() {
                None => best.push(i),
                Some(&b) => match self.ext_igp_cmp(&c[i], &c[b]) {
                    Ordering::Greater => {
                        best.clear();
                        best.push(i);
                    }
                    Ordering::Equal => best.push(i),
                    Ordering::Less => {}
                },
            }
        }
        best
    }

    /// The best paths of `group`, each compared with the best so far, in
    /// the order of `group`, and the earliest tie step when more than 1 path
    /// survives. `None` when a comparison needs a router ID that is not known.
    fn fold(
        &self,
        c: &[BgpPath],
        group: impl IntoIterator<Item = usize>,
    ) -> Option<(Vec<usize>, Option<DecisionStep>)> {
        let mut win: Vec<usize> = Vec::new();
        let mut tie_step: Option<DecisionStep> = None;
        for idx in group {
            if win.is_empty() {
                win.push(idx);
                continue;
            }
            let mut any_better = false;
            let mut any_same = false;
            let mut any_worse = false;
            let mut kept: Vec<usize> = Vec::with_capacity(win.len() + 1);
            for &w in &win {
                match self.compare(&c[idx], &c[w]) {
                    Rank::Better(_) => any_better = true,
                    Rank::Same(s) => {
                        any_same = true;
                        tie_step = Some(tie_step.map_or(s, |prev| prev.min(s)));
                        kept.push(w);
                    }
                    Rank::Worse(_) => {
                        any_worse = true;
                        kept.push(w);
                    }
                    Rank::Unknown => return None,
                }
            }
            if any_better || any_same || !any_worse {
                kept.push(idx);
            }
            win = kept;
            if win.len() <= 1 {
                tie_step = None;
            }
        }
        Some((win, tie_step))
    }
}

/// The group of `p` for the MED step: 2 paths of the same group other than
/// `Set` compare their MED. A path with only confederation segments is in
/// `Local` under [`ConfedMed::Local`]. Under [`ConfedMed::Knob`] it is in
/// `Confed` of AS 0, which RFC 7607 reserves, with `med_confed`, and else in
/// `Set`.
pub fn med_group(profile: &BgpProfile, med_confed: bool, p: &BgpPath) -> NeighbourAs {
    match (p.as_path.neighbour_as(), profile.confed_med) {
        (NeighbourAs::Confed(_), ConfedMed::Local) => NeighbourAs::Local,
        (NeighbourAs::Confed(_), ConfedMed::Knob) if med_confed => {
            NeighbourAs::Confed(super::Asn(0))
        }
        (NeighbourAs::Confed(_), ConfedMed::Knob) => NeighbourAs::Set,
        (n, _) => n,
    }
}

/// `Unknown` when the step `GracefulShutdown` compares and a path with the
/// GRACEFUL_SHUTDOWN community ranks above a path with none by the weight,
/// or by the local preference at the same weight. The place of the step
/// against these 2 steps is not known.
fn gshut_order(cmp: &Comparator<'_>, c: &[BgpPath]) -> Option<Unknown> {
    if !cmp.gshut_lowest {
        return None;
    }
    let gshut = |p: &BgpPath| p.communities.contains(&super::Community::GRACEFUL_SHUTDOWN);
    let rank = |p: &BgpPath| (p.weight, p.local_pref.unwrap_or(cmp.default_lp));
    let above = c
        .iter()
        .filter(|&g| gshut(g))
        .any(|g| c.iter().filter(|&n| !gshut(n)).any(|n| rank(g) > rank(n)));
    above.then(|| {
        Unknown::new(
            Reason::VendorRuleNotKnown,
            "order of the graceful shutdown step, the weight and the local preference",
        )
    })
}

fn comparator<'a>(profile: &'a BgpProfile, options: &BgpOptions) -> Comparator<'a> {
    Comparator {
        profile,
        gshut_lowest: profile.gshut_receive == GshutReceive::LowestPreference
            && options.graceful_shutdown_aware != Some(false),
        always_med: options.always_compare_med,
        med_confed: options.med_confed,
        missing_worst: profile.missing_as_worst(options),
        compare_routerid: options.compare_routerid,
        default_lp: profile.default_local_pref(options),
    }
}

/// The multipath of `base` among `candidates`, as [`Decision`] gives it for
/// a best path, with `base` first.
pub(crate) fn multipath_for(
    candidates: &[BgpPath],
    base: usize,
    options: &BgpOptions,
    profile: &BgpProfile,
) -> Result<Vec<usize>, Unknown> {
    let cmp = comparator(profile, options);
    let limit = profile.maximum_paths(candidates[base].peer.kind, options);
    multipath(candidates, base, &cmp, options, limit)
}

/// The pairwise comparison matrix of `top` under `cmp`.
fn rank_matrix(cmp: &Comparator<'_>, candidates: &[BgpPath], top: &[usize]) -> Vec<Vec<Rank>> {
    let m = top.len();
    let mut mat = vec![vec![Rank::Same(DecisionStep::NeighborAddress); m]; m];
    for i in 0..m {
        for j in i + 1..m {
            let r = cmp.compare(&candidates[top[i]], &candidates[top[j]]);
            mat[i][j] = r;
            mat[j][i] = match r {
                Rank::Better(s) => Rank::Worse(s),
                Rank::Worse(s) => Rank::Better(s),
                Rank::Same(s) => Rank::Same(s),
                Rank::Unknown => Rank::Unknown,
            };
        }
    }
    mat
}

/// The Smith set (unique source strongly connected component) of `mat`, where
/// an edge from `u` to `v` holds when `mat[u][v]` is not `Rank::Worse(_)`.
/// Returned indices are in ascending order.
fn smith_set(mat: &[Vec<Rank>]) -> Vec<usize> {
    let m = mat.len();
    if m <= 1 {
        return (0..m).collect();
    }
    let mut index = vec![usize::MAX; m];
    let mut low = vec![0usize; m];
    let mut on_stack = vec![false; m];
    let mut tarjan_stack = Vec::with_capacity(m);
    let mut call_stack: Vec<(usize, usize)> = Vec::with_capacity(m);
    let mut next_index = 0usize;
    let mut last_scc = Vec::new();

    for start in 0..m {
        if index[start] != usize::MAX {
            continue;
        }
        index[start] = next_index;
        low[start] = next_index;
        next_index += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((u, next_v)) = call_stack.last_mut() {
            let u = *u;
            let mut descended = false;
            while *next_v < m {
                let v = *next_v;
                *next_v += 1;
                if v == u || matches!(mat[u][v], Rank::Worse(_)) {
                    continue;
                }
                if index[v] == usize::MAX {
                    index[v] = next_index;
                    low[v] = next_index;
                    next_index += 1;
                    tarjan_stack.push(v);
                    on_stack[v] = true;
                    call_stack.push((v, 0));
                    descended = true;
                    break;
                } else if on_stack[v] {
                    low[u] = low[u].min(index[v]);
                }
            }
            if descended {
                continue;
            }
            call_stack.pop();
            if let Some(&(parent, _)) = call_stack.last() {
                low[parent] = low[parent].min(low[u]);
            }
            if low[u] == index[u] {
                last_scc.clear();
                while let Some(w) = tarjan_stack.pop() {
                    on_stack[w] = false;
                    last_scc.push(w);
                    if w == u {
                        break;
                    }
                }
            }
        }
    }
    last_scc.sort_unstable();
    last_scc
}

/// The largest Smith set for which [`order_winners`] runs the calculation
/// over its subsets, which has 2^k states for k candidates.
pub const ORDER_WINNERS_LIMIT: usize = 16;

/// The candidates that are a best path of [`decide`] in some order of
/// `candidates`, in ascending index order. `Ok(None)` when the result does
/// not depend on the order: with always-compare-med, with deterministic
/// MED, with no profile, and when no pair of the top candidates is decided
/// by the MED or each top candidate has the same neighbour AS. The top
/// candidates are the candidates that no candidate beats in a step before
/// the MED. They are the only candidates that can win in an order.
///
/// The set is exact. The Smith set of the top candidates holds every possible
/// winner and dominates all other top candidates. When the Smith set is a
/// strict tournament, every element of the Smith set can win. When the Smith
/// set has a tie edge, subset dynamic programming tracks the reachable single
/// winners over subsets of the Smith set. A comparison inside the Smith set
/// that needs a router ID that is not known gives `Unknown` with the reason
/// "router id not known". A Smith set with a tie and more than
/// [`ORDER_WINNERS_LIMIT`] candidates gives `Unknown` with the reason
/// "selection not known". The candidates that [`decide`] refuses for the
/// order of the GRACEFUL_SHUTDOWN step give the same `Unknown`.
pub fn order_winners(
    candidates: &[BgpPath],
    options: &BgpOptions,
    profile: Option<&BgpProfile>,
) -> Result<Option<Vec<usize>>, Unknown> {
    let Some(profile) = profile else {
        return Ok(None);
    };
    let cmp = comparator(profile, options);
    if let Some(u) = gshut_order(&cmp, candidates) {
        return Err(u);
    }
    if cmp.always_med || profile.deterministic_med(options) {
        return Ok(None);
    }
    let top = cmp.pre_med_maxima(candidates);
    if top.len() <= 1 {
        return Ok(None);
    }
    let med_pair = top.iter().enumerate().any(|(i, &a)| {
        top[i + 1..].iter().any(|&b| {
            matches!(
                cmp.compare(&candidates[a], &candidates[b]),
                Rank::Better(DecisionStep::Med) | Rank::Worse(DecisionStep::Med)
            )
        })
    });
    if !med_pair {
        return Ok(None);
    }
    let first = cmp.med_as(&candidates[top[0]]);
    if first != NeighbourAs::Set && top.iter().all(|&x| cmp.med_as(&candidates[x]) == first) {
        return Ok(None);
    }
    let mat = rank_matrix(&cmp, candidates, &top);
    let smith = smith_set(&mat);
    let mut has_unknown = false;
    let mut has_tie = false;
    for (ai, &i) in smith.iter().enumerate() {
        for &j in &smith[ai + 1..] {
            match mat[i][j] {
                Rank::Unknown => has_unknown = true,
                Rank::Same(_) => has_tie = true,
                Rank::Better(_) | Rank::Worse(_) => {}
            }
        }
    }
    if has_unknown {
        return Err(router_id_reason(candidates));
    }
    if smith.len() == 1 || !has_tie {
        let mut out: Vec<usize> = smith.into_iter().map(|i| top[i]).collect();
        out.sort_unstable();
        return Ok(Some(out));
    }
    let k = smith.len();
    if k > ORDER_WINNERS_LIMIT {
        return Err(Unknown {
            reason: Reason::SelectionNotKnown,
            details: BTreeSet::from([format!(
                "the best path in each order of {k} candidates is not calculated, the limit is {ORDER_WINNERS_LIMIT}"
            )]),
        });
    }
    let winners: BTreeSet<usize> = {
        let mut layer: BTreeMap<u64, u64> = (0..k).map(|x| (1u64 << x, 1u64 << x)).collect();
        for _ in 1..k {
            let mut next: BTreeMap<u64, u64> = BTreeMap::new();
            for (&mask, &wins) in &layer {
                for (x, &sx) in smith.iter().enumerate() {
                    let bit = 1u64 << x;
                    if mask & bit != 0 {
                        continue;
                    }
                    let mut out_wins = 0u64;
                    let mut rem = wins;
                    while rem != 0 {
                        let w = rem.trailing_zeros() as usize;
                        rem &= rem - 1;
                        match mat[sx][smith[w]] {
                            Rank::Better(_) => out_wins |= 1u64 << x,
                            Rank::Worse(_) => out_wins |= 1u64 << w,
                            Rank::Same(_) => out_wins |= (1u64 << x) | (1u64 << w),
                            Rank::Unknown => unreachable!("unknown checked in smith set"),
                        }
                    }
                    *next.entry(mask | bit).or_default() |= out_wins;
                }
            }
            layer = next;
        }
        let full = layer.into_values().fold(0u64, |a, b| a | b);
        (0..k)
            .filter(|&i| full & (1u64 << i) != 0)
            .map(|i| top[smith[i]])
            .collect()
    };
    Ok(Some(winners.into_iter().collect()))
}

/// The best path of a route from its candidates under the options of the
/// process and the profile of the platform.
///
/// Each candidate is a path whose next hop resolves, with its IGP cost.
/// More than one candidate with a path whose attributes or AS path are not
/// collected gives `Unknown` with the reason "path attributes not
/// collected". No
/// profile gives `Unknown` with the reason "no bgp profile". A comparison
/// that needs a router ID that is not known, and a multipath whose limit
/// cuts paths in an order of router IDs that are not known, give `Unknown`
/// with the reason "router id not known".
pub fn decide(
    candidates: &[BgpPath],
    options: &BgpOptions,
    profile: Option<&BgpProfile>,
) -> Decision {
    if candidates.is_empty() {
        return Decision::NoCandidate;
    }
    let Some(profile) = profile else {
        return Decision::Unknown(Unknown::new(Reason::NoBgpProfile, "the platform"));
    };
    if candidates.len() > 1 {
        let not_collected: BTreeSet<String> = candidates
            .iter()
            .filter(|p| !p.attributes_collected || !p.as_path_known || !p.communities_known)
            .map(|p| match p.peer.address {
                Some(a) => format!("path from {a}"),
                None => "local path".to_string(),
            })
            .collect();
        if !not_collected.is_empty() {
            return Decision::Unknown(Unknown {
                reason: Reason::PathAttributesNotCollected,
                details: not_collected,
            });
        }
    }
    let cmp = comparator(profile, options);
    if let Some(u) = gshut_order(&cmp, candidates) {
        return Decision::Unknown(u);
    }
    let top = cmp.pre_med_maxima(candidates);
    let win = if top.len() == 1 {
        Some((top, None))
    } else if cmp.always_med {
        let min_med = top.iter().map(|&i| cmp.med(&candidates[i])).min().unwrap();
        let med_best: Vec<usize> = top
            .into_iter()
            .filter(|&i| cmp.med(&candidates[i]) == min_med)
            .collect();
        let pre_rid = cmp.ext_igp_maxima(candidates, &med_best);
        cmp.fold(candidates, pre_rid)
    } else if profile.deterministic_med(options) {
        let mut groups: BTreeMap<(NeighbourAs, Option<usize>), Vec<usize>> = BTreeMap::new();
        for &i in &top {
            let n = cmp.med_as(&candidates[i]);
            let own = (n == NeighbourAs::Set).then_some(i);
            groups.entry((n, own)).or_default().push(i);
        }
        let mut med_winners: Vec<usize> = Vec::new();
        for g in groups.into_values() {
            let min_med = g.iter().map(|&i| cmp.med(&candidates[i])).min().unwrap();
            med_winners.extend(
                g.into_iter()
                    .filter(|&i| cmp.med(&candidates[i]) == min_med),
            );
        }
        let pre_rid = cmp.ext_igp_maxima(candidates, &med_winners);
        cmp.fold(candidates, pre_rid)
    } else {
        let mat = rank_matrix(&cmp, candidates, &top);
        let smith = smith_set(&mat);
        if smith.len() == 1 {
            Some((vec![top[smith[0]]], None))
        } else {
            cmp.fold(candidates, smith.into_iter().map(|i| top[i]))
        }
    };
    let Some((mut win, tie_step)) = win else {
        return Decision::Unknown(router_id_reason(candidates));
    };
    win.sort_unstable();
    let base = win[0];
    let limit = profile.maximum_paths(candidates[base].peer.kind, options);
    let mp = match multipath(candidates, base, &cmp, options, limit) {
        Ok(m) => m,
        Err(u) => return Decision::Unknown(u),
    };
    if win.len() > 1 {
        for &t in &win[1..] {
            let t_limit = profile.maximum_paths(candidates[t].peer.kind, options);
            if let Err(u) = multipath(candidates, t, &cmp, options, t_limit) {
                return Decision::Unknown(u);
            }
        }
        let step = match cmp.compare(&candidates[win[0]], &candidates[win[1]]) {
            Rank::Same(s) => s,
            Rank::Better(_) | Rank::Worse(_) => tie_step.unwrap_or(DecisionStep::OldestPath),
            Rank::Unknown => DecisionStep::RouterId,
        };
        return Decision::Tie {
            tied: win,
            step,
            multipath: mp,
            multipath_limit: limit,
        };
    }
    let step = (0..candidates.len())
        .filter(|&j| j != base)
        .filter_map(|j| match cmp.compare(&candidates[base], &candidates[j]) {
            Rank::Better(s) => Some(s),
            _ => None,
        })
        .max();
    Decision::Best {
        best: base,
        step,
        multipath: mp,
        multipath_limit: limit,
    }
}

/// The paths that a multipath installs with `base`, `base` first: the
/// paths of the same session class (eBGP, or iBGP and confederation eBGP)
/// that are equal to `base` through the IGP cost, with the same AS path
/// (the same length under multipath-relax) and a next hop that no earlier
/// path of the list has. Cut to `limit` when it is known. A cut of a list
/// with a path after `base` whose router ID is not known is `Unknown`.
fn multipath(
    c: &[BgpPath],
    base: usize,
    cmp: &Comparator<'_>,
    options: &BgpOptions,
    limit: Option<u32>,
) -> Result<Vec<usize>, Unknown> {
    let b = &c[base];
    let class = |k: SessionKind| match k {
        SessionKind::Ebgp => Some(0),
        SessionKind::Ibgp | SessionKind::ConfedEbgp => Some(1),
        SessionKind::Local(_) => None,
    };
    let mut out = vec![base];
    if class(b.peer.kind).is_none() {
        return Ok(out);
    }
    let mut eligible: Vec<usize> = (0..c.len())
        .filter(|&j| {
            j != base
                && class(c[j].peer.kind) == class(b.peer.kind)
                && cmp.equal_through_igp(b, &c[j])
                && (if options.multipath_relax {
                    c[j].as_path.len() == b.as_path.len()
                } else {
                    c[j].as_path == b.as_path
                })
        })
        .collect();
    eligible.sort_by_key(|&j| {
        let p = &c[j];
        (router_id(p), p.cluster_list.len(), p.peer.address, j)
    });
    let mut hops = BTreeSet::from([(b.next_hop, b.leaked.as_deref())]);
    for j in eligible {
        if hops.insert((c[j].next_hop, c[j].leaked.as_deref())) {
            out.push(j);
        }
    }
    if let Some(n) = limit {
        let n = n.max(1) as usize;
        if n > 1 && out.len() > n && out[1..].iter().any(|&j| router_id(&c[j]).is_none()) {
            let paths: Vec<BgpPath> = out.iter().map(|&j| c[j].clone()).collect();
            return Err(router_id_reason(&paths));
        }
        out.truncate(n);
    }
    Ok(out)
}

/// The decision stage of one route at one process.
pub struct DecisionStage<'a> {
    pub process: &'a BgpProcess,
    pub key: RouteKey,
}

impl RoutingStage for DecisionStage<'_> {
    type Input = Vec<BgpPath>;
    type Output = Decision;

    fn name(&self) -> &'static str {
        "bgp decision"
    }

    fn reads(&self) -> BTreeSet<ObjectRef> {
        let (device, vrf) = (self.process.device.clone(), self.process.vrf.clone());
        BTreeSet::from([
            ObjectRef::Profile(self.process.platform),
            ObjectRef::Process {
                device: device.clone(),
                vrf: vrf.clone(),
            },
            ObjectRef::Candidates {
                device,
                vrf,
                key: self.key,
            },
        ])
    }

    fn run(&self, input: &Vec<BgpPath>) -> Decision {
        decide(
            input,
            &self.process.options,
            self.process.profile().as_ref(),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::bgp::{AsPath, Asn, Peer};
    use crate::platform::Platform;

    fn make_path(
        kind: SessionKind,
        addr: Ipv4Addr,
        rid: Option<Ipv4Addr>,
        asn: u32,
        med: u32,
        igp_cost: u32,
    ) -> BgpPath {
        let peer = Peer {
            address: Some(IpAddr::V4(addr)),
            router_id: rid,
            asn: Asn(asn),
            kind,
        };
        let mut p = BgpPath::new(peer, Some(IpAddr::V4(addr)), AsPath::sequence(&[asn]));
        p.med = Some(med);
        p.igp_cost = igp_cost;
        p
    }

    #[test]
    fn order_winners_keeps_both_sides_of_oldest_path_tie() {
        let p0 = make_path(
            SessionKind::Ebgp,
            Ipv4Addr::new(192, 0, 2, 1),
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            100,
            20,
            5,
        );
        let p1 = make_path(
            SessionKind::Ebgp,
            Ipv4Addr::new(192, 0, 2, 2),
            Some(Ipv4Addr::new(192, 0, 2, 2)),
            100,
            10,
            10,
        );
        let p2 = make_path(
            SessionKind::Ebgp,
            Ipv4Addr::new(192, 0, 2, 3),
            Some(Ipv4Addr::new(192, 0, 2, 3)),
            200,
            0,
            5,
        );
        let profile = BgpProfile::of(Platform::Iosxe);
        let options = BgpOptions {
            always_compare_med: false,
            deterministic_med: Some(false),
            compare_routerid: false,
            ..BgpOptions::default()
        };
        let winners = order_winners(
            &[p0.clone(), p1.clone(), p2.clone()],
            &options,
            Some(&profile),
        )
        .unwrap()
        .unwrap();
        assert_eq!(winners, vec![0, 1, 2]);
        let d = decide(&[p2, p1, p0], &options, Some(&profile));
        assert!(
            matches!(&d, Decision::Tie { tied, step: DecisionStep::OldestPath, .. } if tied == &[0, 2]),
            "{d:?}"
        );
    }

    #[test]
    fn decide_mixed_session_classes_in_med_cycle_tie() {
        let p0 = make_path(
            SessionKind::Ibgp,
            Ipv4Addr::new(192, 0, 2, 1),
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            100,
            10,
            5,
        );
        let p1 = make_path(
            SessionKind::Ebgp,
            Ipv4Addr::new(192, 0, 2, 2),
            Some(Ipv4Addr::new(192, 0, 2, 2)),
            100,
            20,
            5,
        );
        let p2 = make_path(
            SessionKind::Ebgp,
            Ipv4Addr::new(192, 0, 2, 3),
            Some(Ipv4Addr::new(192, 0, 2, 3)),
            200,
            0,
            5,
        );
        let profile = BgpProfile::of(Platform::Iosxe);
        let options = BgpOptions {
            always_compare_med: false,
            deterministic_med: Some(false),
            compare_routerid: false,
            ..BgpOptions::default()
        };
        let d = decide(
            &[p2.clone(), p1.clone(), p0.clone()],
            &options,
            Some(&profile),
        );
        assert!(
            matches!(&d, Decision::Tie { tied, step: DecisionStep::OldestPath, .. } if tied == &[0, 2]),
            "{d:?}"
        );
        let winners = order_winners(&[p0, p1, p2], &options, Some(&profile))
            .unwrap()
            .unwrap();
        assert_eq!(winners, vec![0, 1, 2]);
    }

    #[test]
    fn decide_neighbor_address_tie_in_med_cycle_reports_neighbor_address_step() {
        let addr = Ipv4Addr::new(192, 0, 2, 1);
        let p0 = make_path(SessionKind::Ibgp, addr, Some(addr), 200, 0, 5);
        let p1 = make_path(SessionKind::Ibgp, addr, Some(addr), 100, 20, 5);
        let p2 = make_path(
            SessionKind::Ibgp,
            Ipv4Addr::new(192, 0, 2, 2),
            Some(Ipv4Addr::new(192, 0, 2, 2)),
            100,
            10,
            10,
        );
        let profile = BgpProfile::of(Platform::Iosxe);
        let options = BgpOptions {
            always_compare_med: false,
            deterministic_med: Some(false),
            compare_routerid: true,
            ..BgpOptions::default()
        };
        let d = decide(&[p0, p1, p2], &options, Some(&profile));
        assert!(
            matches!(&d, Decision::Tie { tied, step: DecisionStep::NeighborAddress, .. } if tied == &[0, 2]),
            "{d:?}"
        );
    }

    #[test]
    fn decide_checks_multipath_unknown_router_id_on_all_tied_winners() {
        let e0 = make_path(
            SessionKind::Ebgp,
            Ipv4Addr::new(192, 0, 2, 1),
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            200,
            20,
            5,
        );
        let e1 = make_path(
            SessionKind::Ebgp,
            Ipv4Addr::new(192, 0, 2, 2),
            Some(Ipv4Addr::new(192, 0, 2, 2)),
            100,
            20,
            5,
        );
        let i2 = make_path(
            SessionKind::Ibgp,
            Ipv4Addr::new(192, 0, 2, 3),
            Some(Ipv4Addr::new(192, 0, 2, 3)),
            100,
            10,
            5,
        );
        let i3 = make_path(
            SessionKind::Ibgp,
            Ipv4Addr::new(192, 0, 2, 4),
            Some(Ipv4Addr::new(192, 0, 2, 4)),
            200,
            10,
            5,
        );
        let e4 = make_path(
            SessionKind::Ebgp,
            Ipv4Addr::new(192, 0, 2, 5),
            Some(Ipv4Addr::new(192, 0, 2, 5)),
            200,
            20,
            5,
        );
        let e5 = make_path(
            SessionKind::Ebgp,
            Ipv4Addr::new(192, 0, 2, 6),
            None,
            200,
            20,
            5,
        );
        let profile = BgpProfile::of(Platform::Iosxe);
        let options = BgpOptions {
            always_compare_med: false,
            deterministic_med: Some(false),
            compare_routerid: false,
            maximum_paths_ibgp: Some(1),
            maximum_paths_ebgp: Some(2),
            ..BgpOptions::default()
        };
        let d = decide(&[e0, e1, i2, i3, e4, e5], &options, Some(&profile));
        assert!(
            matches!(d, Decision::Unknown(ref u) if u.reason == Reason::RouterIdNotKnown),
            "{d:?}"
        );
    }
}
