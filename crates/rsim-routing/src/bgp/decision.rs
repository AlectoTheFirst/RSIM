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
    /// FRR 10.6 compares the installed distance of a redistributed route
    /// with the administrative distance of a BGP peer path before weight.
    RedistributionDistance,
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
    /// An identifier or cluster length needed by this comparison is unknown.
    Unknown,
}

/// The router ID of the decision: the ORIGINATOR_ID, else the router ID of
/// the peer.
fn router_id(p: &BgpPath) -> Option<std::net::Ipv4Addr> {
    if p.reflection().originator_id.resolved() {
        p.originator_id.or(p.peer.router_id)
    } else {
        None
    }
}

/// Two paths from one session use the same identifier. For independent
/// sessions the extreme comparisons bound every feasible pair of IDs.
fn router_id_order(a: &BgpPath, b: &BgpPath) -> Option<Ordering> {
    if !a.reflection().originator_id.resolved() || !b.reflection().originator_id.resolved() {
        return None;
    }
    if let (Some(a), Some(b)) = (router_id(a), router_id(b)) {
        return Some(b.cmp(&a));
    }
    let same_local = matches!(a.peer.kind, SessionKind::Local(_))
        && matches!(b.peer.kind, SessionKind::Local(_));
    let same_peer = a.originator_id.is_none()
        && b.originator_id.is_none()
        && (same_local || (a.peer.address.is_some() && a.peer.address == b.peer.address));
    if same_peer {
        return Some(Ordering::Equal);
    }
    let bounds = |p: &BgpPath| {
        if let Some(id) = router_id(p) {
            return Some((id, id));
        }
        let choices = p.peer_id_choices.as_deref()?;
        Some((*choices.first()?, *choices.last()?))
    };
    let (a_min, a_max) = bounds(a)?;
    let (b_min, b_max) = bounds(b)?;
    let first = b_min.cmp(&a_max);
    (first == b_max.cmp(&a_min)).then_some(first)
}

/// The reason of a decision that needs a router ID that is not known.
fn router_id_reason(c: &[BgpPath]) -> Unknown {
    Unknown {
        reason: Reason::RouterIdNotKnown,
        details: c
            .iter()
            .filter(|p| router_id(p).is_none())
            .map(|p| match p.peer.address {
                Some(a) => match &p.peer_id_choices {
                    Some(ids) => format!("conflicting router IDs {ids:?} for {a}"),
                    None => format!("path from {a}"),
                },
                None => "local path".to_string(),
            })
            .collect(),
    }
}

/// The MED used for ranking. Keep an absent attribute absent on export.
pub(super) fn effective_med(path: &BgpPath, missing_worst: bool) -> u32 {
    path.med.unwrap_or(if missing_worst { u32::MAX } else { 0 })
}

fn late_reason(all: &[BgpPath], a: &BgpPath, b: &BgpPath) -> Unknown {
    let field =
        if !a.reflection().originator_id.resolved() || !b.reflection().originator_id.resolved() {
            "originator id"
        } else if router_id_order(a, b).is_none() {
            return router_id_reason(all);
        } else {
            "cluster list"
        };
    let peer = |p: &BgpPath| {
        p.peer
            .address
            .map_or_else(|| "local path".to_owned(), |addr| addr.to_string())
    };
    Unknown::new(
        Reason::PathAttributesNotCollected,
        format!("{field} comparing {} and {}", peer(a), peer(b)),
    )
}

struct Comparator<'a> {
    profile: &'a BgpProfile,
    distance_first: Option<bool>,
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

    fn med_groups(&self, p: &BgpPath) -> impl Iterator<Item = NeighbourAs> {
        std::iter::once(self.med_as(p))
            .filter(|&n| n != NeighbourAs::Set)
            .chain(confed_group(self.profile, p))
    }

    fn med_compares(&self, a: &BgpPath, b: &BgpPath) -> bool {
        if self.always_med {
            return true;
        }
        let (x, y) = (self.med_as(a), self.med_as(b));
        (x == y && x != NeighbourAs::Set)
            || confed_group(self.profile, a)
                .is_some_and(|n| Some(n) == confed_group(self.profile, b))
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
            DecisionStep::RedistributionDistance => {
                if self.distance_first == Some(true) {
                    match (a.redistributed_distance, b.redistributed_distance) {
                        (Some(ad), None) if !matches!(b.peer.kind, SessionKind::Local(_)) => {
                            self.profile.distance(b.peer.kind).cmp(&ad)
                        }
                        (None, Some(bd)) if !matches!(a.peer.kind, SessionKind::Local(_)) => {
                            bd.cmp(&self.profile.distance(a.peer.kind))
                        }
                        _ => Ordering::Equal,
                    }
                } else {
                    Ordering::Equal
                }
            }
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
                let rank = |p: &BgpPath| match p.peer.kind {
                    SessionKind::Ebgp => 2,
                    SessionKind::ConfedEbgp if self.profile.prefer_confed_external => 1,
                    _ => 0,
                };
                rank(a).cmp(&rank(b))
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
            DecisionStep::RouterId => router_id_order(a, b)?,
            DecisionStep::ClusterListLength => b.cluster_list.len().cmp(&a.cluster_list.len()),
            DecisionStep::NeighborAddress => b.peer.address.cmp(&a.peer.address),
        })
    }

    fn compare(&self, a: &BgpPath, b: &BgpPath) -> Rank {
        let mut last = DecisionStep::NeighborAddress;
        for &step in self.profile.order {
            last = step;
            if step == DecisionStep::RouterId && router_id_order(a, b).is_none() {
                return Rank::Unknown;
            }
            if step == DecisionStep::ClusterListLength
                && (!a.reflection().cluster_list.resolved()
                    || !b.reflection().cluster_list.resolved())
            {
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
    /// survives. Report the first comparison that needs missing evidence.
    fn fold(
        &self,
        c: &[BgpPath],
        group: impl IntoIterator<Item = usize>,
    ) -> Result<(Vec<usize>, Option<DecisionStep>), Unknown> {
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
                    Rank::Unknown => return Err(late_reason(c, &c[idx], &c[w])),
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
        Ok((win, tie_step))
    }
}

/// FRR also compares the first member AS of leading confederation
/// sequences, independently of the first ordinary AS.
pub(super) fn confed_group(profile: &BgpProfile, p: &BgpPath) -> Option<NeighbourAs> {
    let first = p.as_path.segments.first()?;
    if profile.confed_med == ConfedMed::Local && first.kind == super::SegmentKind::ConfedSequence {
        first.asns.first().copied().map(NeighbourAs::Confed)
    } else {
        None
    }
}

/// The group of `p` for the MED step: 2 paths of the same group other than
/// `Set` compare their MED. A path with only confederation segments is in
/// `Local` under [`ConfedMed::Local`]. Under [`ConfedMed::Knob`] it is in
/// `Confed` of AS 0, which RFC 7607 reserves, with `med_confed`, and else in
/// `Set`. XR and NX-OS treat a leading AS_SET as internal. A
/// leading confederation sequence or AS_CONFED_SET is a distinct case.
pub fn med_group(profile: &BgpProfile, med_confed: bool, p: &BgpPath) -> NeighbourAs {
    match (p.as_path.neighbour_as(), profile.confed_med) {
        (NeighbourAs::Set, _)
            if profile.internal_set_med()
                && p.as_path
                    .segments
                    .iter()
                    .find(|s| !s.asns.is_empty())
                    .is_some_and(|s| s.kind == super::SegmentKind::Set) =>
        {
            NeighbourAs::Local
        }
        (NeighbourAs::Confed(_), ConfedMed::Local) => NeighbourAs::Local,
        (NeighbourAs::Confed(_), ConfedMed::Knob) if med_confed => {
            NeighbourAs::Confed(super::Asn(0))
        }
        (NeighbourAs::Confed(_), ConfedMed::Knob) => NeighbourAs::Set,
        (n, _) => n,
    }
}

/// A disputed placement of GRACEFUL_SHUTDOWN matters only when
/// a draining path could outrank the best non-draining path.
fn gshut_order(cmp: &Comparator<'_>, c: &[BgpPath]) -> Option<Unknown> {
    if !cmp.gshut_lowest {
        return None;
    }
    let gshut = |p: &BgpPath| p.communities.contains(&super::Community::GRACEFUL_SHUTDOWN);
    let rank = |p: &BgpPath| (p.weight, p.local_pref.unwrap_or(cmp.default_lp));
    let best = |draining| c.iter().filter(|p| gshut(p) == draining).map(rank).max();
    let above = best(true).zip(best(false)).is_some_and(|(g, n)| g > n);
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
        distance_first: if profile.frr_distance_order() {
            options.frr_release.map(|v| v >= (10, 6))
        } else {
            Some(false)
        },
        gshut_lowest: profile.gshut_receive == GshutReceive::LowestPreference
            && options.graceful_shutdown_aware != Some(false),
        always_med: options.always_compare_med,
        med_confed: options.med_confed,
        missing_worst: profile.missing_as_worst(options),
        compare_routerid: options.compare_routerid,
        default_lp: profile.default_local_pref(options),
    }
}

pub(super) fn missing_attributes<'a>(paths: impl Iterator<Item = &'a BgpPath>) -> Unknown {
    Unknown {
        reason: Reason::PathAttributesNotCollected,
        details: paths
            .map(|p| match p.peer.address {
                Some(a) => format!("path from {a}"),
                None => "local path".to_string(),
            })
            .collect(),
    }
}

/// A later comparison cannot change a strict win on an earlier step.
/// Check evidence only among contenders still tied at the step that reads it.
/// The shutdown order check can also read weight and preference across groups.
fn evidence_gap(cmp: &Comparator<'_>, paths: &[BgpPath]) -> Option<Unknown> {
    if cmp.distance_first.is_none()
        && paths.len() > 1
        && paths.iter().any(|p| p.redistributed_distance.is_some())
    {
        let newer = Comparator {
            distance_first: Some(true),
            ..*cmp
        };
        if newer.pre_med_maxima(paths) != cmp.pre_med_maxima(paths) {
            return Some(Unknown::new(
                Reason::VendorRuleNotKnown,
                "FRR release determines whether redistribution distance precedes weight",
            ));
        }
    }
    if paths.len() < 2 || paths.iter().all(BgpPath::ranking_known) {
        return None;
    }
    let shutdown = cmp.gshut_lowest
        && paths
            .iter()
            .any(|p| p.communities.contains(&super::Community::GRACEFUL_SHUTDOWN));
    let mut tied: Vec<_> = paths.iter().collect();
    for &step in cmp.profile.order {
        if tied.len() < 2 {
            break;
        }
        let mut med_groups = BTreeMap::new();
        if step == DecisionStep::Med && !cmp.always_med {
            for p in &tied {
                for group in cmp.med_groups(p) {
                    *med_groups.entry(group).or_insert(0usize) += 1;
                }
            }
        }
        // A shutdown community can only demote a path. A clean path
        // with greater weight beats it with either community value.
        let clean_weight = if step == DecisionStep::GracefulShutdown {
            tied.iter()
                .filter(|p| {
                    p.communities_known
                        && p.scalars().weight.resolved()
                        && !p.communities.contains(&super::Community::GRACEFUL_SHUTDOWN)
                })
                .map(|p| p.weight)
                .max()
        } else {
            None
        };
        let missing = |p: &BgpPath| {
            let e = p.scalars();
            match step {
                DecisionStep::GracefulShutdown => {
                    let reads_community = match cmp.profile.gshut_receive {
                        GshutReceive::Ignore => false,
                        GshutReceive::LowestPreference => cmp.gshut_lowest,
                        GshutReceive::EbgpLowest => p.peer.kind == SessionKind::Ebgp,
                        GshutReceive::NotKnown => true,
                    };
                    let dominated =
                        e.weight.resolved() && clean_weight.is_some_and(|weight| weight > p.weight);
                    (reads_community && !p.communities_known && !dominated)
                        || (shutdown && (!e.weight.resolved() || !e.local_pref.resolved()))
                }
                DecisionStep::Weight => !e.weight.resolved(),
                DecisionStep::LocalPreference => !e.local_pref.resolved(),
                DecisionStep::AsPathLength => !p.as_path_known,
                DecisionStep::Origin => !e.origin.resolved(),
                DecisionStep::Med => {
                    !e.med.resolved()
                        && (cmp.always_med
                            || cmp
                                .med_groups(p)
                                .any(|g| med_groups.get(&g).is_some_and(|&n| n > 1)))
                }
                _ => false,
            }
        };
        if tied.iter().any(|p| missing(p)) {
            return Some(missing_attributes(
                tied.iter().copied().filter(|p| missing(p)),
            ));
        }
        if step == DecisionStep::Med {
            break;
        }
        let rank = |a: &BgpPath, b: &BgpPath| cmp.step(step, a, b).unwrap_or(Ordering::Equal);
        let best = *tied.iter().max_by(|a, b| rank(a, b))?;
        tied.retain(|p| rank(p, best) == Ordering::Equal);
    }
    None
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
    if let Some(u) = evidence_gap(&cmp, candidates) {
        return Err(u);
    }
    let limit = profile.maximum_paths(candidates[base].peer.kind, options);
    multipath(candidates, base, &cmp, options, limit)
}

/// Validate an independently observed ECMP set against every known
/// ranking field and the configured capacity. The caller has checked that
/// the unread fields tied at collection and no candidate has changed.
pub(super) fn accepted_multipath(
    paths: &[BgpPath],
    best: usize,
    options: &BgpOptions,
    profile: &BgpProfile,
) -> Option<Vec<usize>> {
    let limit = profile.maximum_paths(SessionKind::Ebgp, options)?;
    if paths.len() > limit as usize || options.compare_routerid {
        return None;
    }
    let mp = multipath(
        paths,
        best,
        &comparator(profile, options),
        options,
        Some(limit),
    )
    .ok()?;
    (mp.len() == paths.len()).then_some(mp)
}

/// The Smith set of a complete ranking, with ties and unknown comparisons
/// giving an edge in each direction. Every member of the source component
/// strictly beats every outsider. Once the scan encounters such a member,
/// the running winner can therefore never leave that component.
///
/// Find all vertices that can reach the winner by following edges in
/// reverse. Each vertex is queued at most once. Storage is linear even
/// when the preferences form one large cycle.
fn smith_set(count: usize, mut rank: impl FnMut(usize, usize) -> Rank) -> Vec<usize> {
    if count < 2 {
        return (0..count).collect();
    }
    let mut winner = 0;
    for i in 1..count {
        if matches!(rank(i, winner), Rank::Better(_)) {
            winner = i;
        }
    }
    let mut unseen: Vec<_> = (0..count).filter(|&i| i != winner).collect();
    let mut members = vec![winner];
    let mut next = 0;
    while next < members.len() && !unseen.is_empty() {
        let v = members[next];
        next += 1;
        unseen.retain(|&i| {
            if matches!(rank(i, v), Rank::Worse(_)) {
                true
            } else {
                members.push(i);
                false
            }
        });
    }
    members.sort_unstable();
    members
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
    if let Some(u) = evidence_gap(&cmp, candidates).or_else(|| gshut_order(&cmp, candidates)) {
        return Err(u);
    }
    if cmp.always_med || profile.deterministic_med(options) {
        return Ok(None);
    }
    let top = cmp.pre_med_maxima(candidates);
    if top.len() <= 1 {
        return Ok(None);
    }
    // The top candidates tie on every earlier step. A MED decision is
    // possible precisely when one comparable group has distinct values.
    let mut meds = BTreeMap::new();
    let med_pair = top.iter().any(|&i| {
        let med = cmp.med(&candidates[i]);
        cmp.med_groups(&candidates[i])
            .any(|g| *meds.entry(g).or_insert(med) != med)
    });
    if !med_pair {
        return Ok(None);
    }
    let first = cmp.med_as(&candidates[top[0]]);
    if first != NeighbourAs::Set && top.iter().all(|&x| cmp.med_as(&candidates[x]) == first) {
        return Ok(None);
    }
    let rank = |i: usize, j: usize| cmp.compare(&candidates[top[i]], &candidates[top[j]]);
    let smith = smith_set(top.len(), rank);
    let mut has_tie = false;
    for (ai, &i) in smith.iter().enumerate() {
        for &j in &smith[ai + 1..] {
            match rank(i, j) {
                Rank::Unknown => {
                    return Err(late_reason(
                        candidates,
                        &candidates[top[i]],
                        &candidates[top[j]],
                    ));
                }
                Rank::Same(_) => has_tie = true,
                Rank::Better(_) | Rank::Worse(_) => {}
            }
        }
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
        // Only the bounded subset search reuses comparisons.
        let mut ranks = [[Rank::Unknown; ORDER_WINNERS_LIMIT]; ORDER_WINNERS_LIMIT];
        for (i, &a) in smith.iter().enumerate() {
            for (j, &b) in smith.iter().enumerate() {
                if i != j {
                    ranks[i][j] = rank(a, b);
                }
            }
        }
        let mut layer: BTreeMap<u64, u64> = (0..k).map(|x| (1u64 << x, 1u64 << x)).collect();
        for _ in 1..k {
            let mut next: BTreeMap<u64, u64> = BTreeMap::new();
            for (&mask, &wins) in &layer {
                for (x, row) in ranks[..k].iter().enumerate() {
                    let bit = 1u64 << x;
                    if mask & bit != 0 {
                        continue;
                    }
                    let mut out_wins = 0u64;
                    let mut rem = wins;
                    while rem != 0 {
                        let w = rem.trailing_zeros() as usize;
                        rem &= rem - 1;
                        match row[w] {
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
/// A comparison that reaches unread attributes gives `Unknown` with the
/// reason "path attributes not collected". No profile gives `Unknown` with the reason "no bgp profile". A comparison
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
    let cmp = comparator(profile, options);
    if let Some(u) = evidence_gap(&cmp, candidates).or_else(|| gshut_order(&cmp, candidates)) {
        return Decision::Unknown(u);
    }
    let top = cmp.pre_med_maxima(candidates);
    let win = if top.len() == 1 {
        Ok((top, None))
    } else if cmp.always_med {
        let min_med = top.iter().map(|&i| cmp.med(&candidates[i])).min().unwrap();
        let med_best: Vec<usize> = top
            .into_iter()
            .filter(|&i| cmp.med(&candidates[i]) == min_med)
            .collect();
        let pre_rid = cmp.ext_igp_maxima(candidates, &med_best);
        cmp.fold(candidates, pre_rid)
    } else if profile.deterministic_med(options)
        && top
            .iter()
            .any(|&i| confed_group(profile, &candidates[i]).is_some())
    {
        // FRR compares each unchecked path with the peers of that path.
        // An overlapping AS match does not join two groups transitively.
        let mut members = BTreeMap::<NeighbourAs, Vec<usize>>::new();
        for &i in &top {
            for group in cmp.med_groups(&candidates[i]) {
                members.entry(group).or_default().push(i);
            }
        }
        let mut used = vec![false; candidates.len()];
        let mut winners = Vec::new();
        for i in top {
            if used[i] {
                continue;
            }
            let mut group = vec![i];
            used[i] = true;
            for key in cmp.med_groups(&candidates[i]) {
                for j in members.remove(&key).into_iter().flatten() {
                    if !std::mem::replace(&mut used[j], true) {
                        group.push(j);
                    }
                }
            }
            group.sort_unstable();
            match cmp.fold(candidates, group) {
                Ok((best, _)) => winners.extend(best),
                Err(u) => return Decision::Unknown(u),
            }
        }
        cmp.fold(candidates, winners)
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
        let smith = smith_set(top.len(), |i, j| {
            cmp.compare(&candidates[top[i]], &candidates[top[j]])
        });
        if smith.len() == 1 {
            Ok((vec![top[smith[0]]], None))
        } else {
            cmp.fold(candidates, smith.into_iter().map(|i| top[i]))
        }
    };
    let (mut win, tie_step) = match win {
        Ok(win) => win,
        Err(why) => return Decision::Unknown(why),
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
        // A single observed gateway can settle age before any export
        // reads the communities of the selected path.
        if win.iter().any(|&i| !candidates[i].communities_known)
            && !(step == DecisionStep::OldestPath
                && profile.gshut_receive == GshutReceive::Ignore
                && win
                    .iter()
                    .all(|&i| profile.maximum_paths(candidates[i].peer.kind, options) == Some(1)))
        {
            return Decision::Unknown(missing_attributes(
                win.iter()
                    .map(|&i| &candidates[i])
                    .filter(|p| !p.communities_known),
            ));
        }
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
/// that are equal to `base` through the IGP cost, meet the profile's AS
/// path rule and have a next hop that no earlier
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
        SessionKind::ConfedEbgp if cmp.profile.frr_multipath() => Some(0),
        SessionKind::Ibgp | SessionKind::ConfedEbgp => Some(1),
        SessionKind::Local(_) => None,
    };
    let mut out = vec![base];
    if class(b.peer.kind).is_none() || limit == Some(1) {
        return Ok(out);
    }
    let mut eligible: Vec<usize> = (0..c.len())
        .filter(|&j| {
            j != base
                && class(c[j].peer.kind) == class(b.peer.kind)
                && cmp.equal_through_igp(b, &c[j])
                && (if options.multipath_relax {
                    c[j].as_path.len() == b.as_path.len()
                } else if cmp.profile.ebgp_multipath_by_peer_as && class(b.peer.kind) == Some(0) {
                    c[j].peer.asn == b.peer.asn
                } else {
                    c[j].as_path == b.as_path
                })
        })
        .collect();
    let path_count = eligible.len() + 1;
    let legacy_frr =
        cmp.profile.frr_multipath() && options.frr_release.is_some_and(|v| v <= (9, 1));
    // FRR 10.7.1 bgp_route.c:3697-3739 marks equal paths in best-path
    // order. bgp_mpath.c:477-542 counts marked records, even two which
    // project onto the same forwarding next hop. FRR 9.1 sorted by next hop.
    let ordered_frr = cmp.profile.frr_multipath() && options.frr_release == Some((10, 7));
    eligible.sort_by_key(|&j| {
        let p = &c[j];
        (
            legacy_frr.then_some(p.next_hop),
            router_id(p),
            p.cluster_list.len(),
            p.peer.address,
            j,
        )
    });
    let mut hops = BTreeSet::from([(b.next_hop, b.leaked.as_deref())]);
    for &j in &eligible {
        if hops.insert((c[j].next_hop, c[j].leaked.as_deref())) {
            out.push(j);
        }
    }
    if let Some(n) = limit {
        let n = n.max(1) as usize;
        if n > 1
            && !legacy_frr
            && (out.len() > n || (ordered_frr && path_count > n && out.len() > 1))
        {
            let order = if ordered_frr {
                std::iter::once(base)
                    .chain(eligible.iter().copied())
                    .collect::<Vec<_>>()
            } else {
                out.clone()
            };
            let out = &order;
            if out[1..]
                .iter()
                .any(|&j| !c[j].reflection().originator_id.resolved())
            {
                return Err(Unknown::new(
                    Reason::PathAttributesNotCollected,
                    "originator id at multipath limit",
                ));
            }
            if out[1..].iter().any(|&j| router_id(&c[j]).is_none()) {
                let paths: Vec<BgpPath> = out.iter().map(|&j| c[j].clone()).collect();
                return Err(router_id_reason(&paths));
            }
            let cut = router_id(&c[out[n]]);
            if router_id(&c[out[n - 1]]) == cut
                && out[1..]
                    .iter()
                    .any(|&j| router_id(&c[j]) == cut && !c[j].reflection().cluster_list.resolved())
            {
                return Err(Unknown::new(
                    Reason::PathAttributesNotCollected,
                    "cluster list at multipath limit",
                ));
            }
        }
        if ordered_frr && path_count > n {
            let mut used = BTreeSet::from([(b.next_hop, b.leaked.as_deref())]);
            out.truncate(1);
            out.extend(
                eligible
                    .into_iter()
                    .take(n - 1)
                    .filter(|&j| used.insert((c[j].next_hop, c[j].leaked.as_deref()))),
            );
        } else if n > 1
            && path_count > n
            && out.len() > 1
            && cmp.profile.frr_multipath()
            && !legacy_frr
        {
            // FRR 9.1 cuts a next-hop ordered list. Newer builds can
            // count path records before eliminating duplicate next hops.
            return Err(Unknown::new(
                Reason::VendorRuleNotKnown,
                "FRR release and path order at maximum-paths limit",
            ));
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
            &self.process.options.of_family(self.key.family),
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

    #[test]
    fn a_wide_tie_has_a_linear_bound_for_the_smith_set() {
        for n in [2, 17, 256, 10_000] {
            let mut comparisons = 0;
            let members = smith_set(n, |i, j| {
                assert_ne!(i, j);
                comparisons += 1;
                Rank::Same(DecisionStep::OldestPath)
            });
            assert_eq!(members, (0..n).collect::<Vec<_>>());
            assert!(comparisons <= 2 * (n - 1), "{n}: {comparisons}");
        }
    }

    #[test]
    fn smith_members_reach_every_vertex_in_all_four_vertex_rankings() {
        let step = DecisionStep::IgpCost;
        // A strict preference is one directed edge, a tie has both.
        // Compute transitive closure independently of winner selection.
        for mut code in 0..729 {
            let mut ranks = [[Rank::Same(step); 4]; 4];
            let mut reach = [[true; 4]; 4];
            for i in 0..4 {
                for j in i + 1..4 {
                    if code % 3 != 0 {
                        let (a, b) = if code % 3 == 1 { (i, j) } else { (j, i) };
                        ranks[a][b] = Rank::Better(step);
                        ranks[b][a] = Rank::Worse(step);
                        reach[b][a] = false;
                    }
                    code /= 3;
                }
            }
            for via in 0..4 {
                for i in 0..4 {
                    for j in 0..4 {
                        reach[i][j] |= reach[i][via] && reach[via][j];
                    }
                }
            }
            let expected: Vec<_> = (0..4).filter(|&i| reach[i].iter().all(|&b| b)).collect();
            assert_eq!(smith_set(4, |i, j| ranks[i][j]), expected);
        }
    }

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
    fn a_conflicting_external_router_id_only_affects_comparisons_it_can_reverse() {
        let profile = BgpProfile::of(Platform::Iosxe);
        let addr = |n| Ipv4Addr::new(192, 0, 2, n);
        let id = |n| Ipv4Addr::new(198, 51, 100, n);
        let path = |n, rid| make_path(SessionKind::Ebgp, addr(n), Some(id(rid)), 64502, 0, 0);
        let mut paths = [path(1, 1), path(3, 50)];
        let options = BgpOptions {
            compare_routerid: true,
            ..Default::default()
        };
        let choose = |paths: &[BgpPath]| decide(paths, &options, Some(&profile));
        assert!(matches!(choose(&paths), Decision::Best { best: 0, .. }));
        paths[0] = path(1, 99);
        assert!(matches!(choose(&paths), Decision::Best { best: 1, .. }));
        paths[0].set_peer_id_choices(BTreeSet::from([id(1), id(99)]));
        for _ in 0..2 {
            assert!(
                matches!(choose(&paths), Decision::Unknown(u) if u.reason == Reason::RouterIdNotKnown && u.details.iter().any(|d| d.contains("198.51.100.99")))
            );
            paths.reverse();
        }
        paths[1].as_path = AsPath::sequence(&[64502, 64502]);
        assert!(matches!(choose(&paths), Decision::Best { best: 0, .. }));
        paths[1] = path(3, 100);
        assert!(matches!(choose(&paths), Decision::Best { best: 0, .. }));
    }

    #[test]
    fn unread_reflector_fields_cannot_borrow_the_advertising_router_id() {
        let profile = BgpProfile::of(Platform::Iosxe);
        let addr = |n| Ipv4Addr::new(192, 0, 2, n);
        let path = |n| make_path(SessionKind::Ibgp, addr(n), Some(addr(n)), 64512, 5, 0);
        let mut paths = [path(2), path(3)];
        let choose = |paths: &[BgpPath]| decide(paths, &BgpOptions::default(), Some(&profile));
        assert!(matches!(choose(&paths), Decision::Best { best: 0, .. }));
        paths[1].originator_id = Some(addr(1));
        assert!(matches!(choose(&paths), Decision::Best { best: 1, .. }));
        paths[1].originator_id = None;
        paths[1].attributes_collected = false;
        paths[1].set_scalars(Default::default());
        assert!(
            matches!(choose(&paths),Decision::Unknown(u) if u.reason==Reason::PathAttributesNotCollected)
        );
        paths[0].replace_weight(1);
        assert!(matches!(choose(&paths), Decision::Best { best: 0, .. }));
    }

    #[test]
    fn unread_reflector_fields_affect_only_reached_cluster_ties() {
        use crate::bgp::{AttributeEvidence, ReflectionEvidence};
        let profile = BgpProfile::of(Platform::Iosxe);
        let addr = |n| Ipv4Addr::new(192, 0, 2, n);
        let path = |n| make_path(SessionKind::Ibgp, addr(n), Some(addr(n)), 64512, 5, 0);
        let mut paths = [path(2), path(3)];
        let choose = |paths: &[BgpPath]| decide(paths, &BgpOptions::default(), Some(&profile));
        paths[1].set_reflection(ReflectionEvidence {
            cluster_list: AttributeEvidence::Unread,
            ..Default::default()
        });
        assert!(matches!(choose(&paths), Decision::Best { best: 0, .. }));
        paths[1].originator_id = Some(addr(2));
        assert!(
            matches!(choose(&paths),Decision::Unknown(u) if u.reason==Reason::PathAttributesNotCollected)
        );
        paths[1].set_reflection(Default::default());
        paths[0].cluster_list.push(addr(9));
        assert!(matches!(choose(&paths), Decision::Best { best: 1, .. }));
    }

    #[test]
    fn unread_med_only_matters_inside_a_comparable_group() {
        use crate::bgp::{AttributeEvidence, ScalarEvidence};
        let profile = BgpProfile::of(Platform::Iosxe);
        let mut paths = [
            make_path(
                SessionKind::Ebgp,
                Ipv4Addr::new(192, 0, 2, 1),
                None,
                64512,
                5,
                0,
            ),
            make_path(
                SessionKind::Ebgp,
                Ipv4Addr::new(192, 0, 2, 2),
                None,
                64513,
                10,
                5,
            ),
        ];
        paths[1].set_scalars(ScalarEvidence {
            med: AttributeEvidence::Unread,
            ..Default::default()
        });
        for deterministic in [true, false] {
            let mut options = BgpOptions {
                deterministic_med: Some(deterministic),
                ..Default::default()
            };
            assert!(matches!(
                decide(&paths, &options, Some(&profile)),
                Decision::Best {
                    best: 0,
                    step: Some(DecisionStep::IgpCost),
                    ..
                }
            ));
            options.always_compare_med = true;
            assert!(
                matches!(decide(&paths,&options,Some(&profile)),Decision::Unknown(u) if u.reason==Reason::PathAttributesNotCollected)
            );
        }
    }

    #[test]
    fn only_a_reached_scalar_or_path_comparison_needs_its_evidence() {
        use crate::bgp::{AttributeEvidence, ScalarEvidence};
        let profile = BgpProfile::of(Platform::Iosxe);
        let options = BgpOptions::default();
        let best = make_path(
            SessionKind::Ebgp,
            Ipv4Addr::new(192, 0, 2, 1),
            None,
            64512,
            5,
            0,
        );
        let mut other = make_path(
            SessionKind::Ebgp,
            Ipv4Addr::new(192, 0, 2, 2),
            None,
            64512,
            10,
            0,
        );
        for field in 0..4 {
            let mut first = best.clone();
            let mut second = other.clone();
            let mut evidence = ScalarEvidence::default();
            match field {
                0 => evidence.med = AttributeEvidence::Unread,
                1 => evidence.origin = AttributeEvidence::Unread,
                2 => evidence.local_pref = AttributeEvidence::Unread,
                _ => second.as_path_known = false,
            }
            second.set_scalars(evidence);
            let decide_pair = |a: &BgpPath, b: &BgpPath| {
                decide(&[a.clone(), b.clone()], &options, Some(&profile))
            };
            assert!(
                matches!(decide_pair(&first,&second),Decision::Unknown(u) if u.reason==Reason::PathAttributesNotCollected),
                "{field}"
            );
            assert!(
                matches!(order_winners(&[first.clone(),second.clone()],&options,Some(&profile)),Err(u) if u.reason==Reason::PathAttributesNotCollected)
            );
            first.weight = 1;
            assert!(
                matches!(decide_pair(&first, &second), Decision::Best { best: 0, .. }),
                "{field}"
            );
            assert!(
                matches!(decide_pair(&second, &first), Decision::Best { best: 1, .. }),
                "{field}"
            );
        }
        other.set_scalars(ScalarEvidence {
            med: AttributeEvidence::Unread,
            ..Default::default()
        });
        other.replace_med(Some(10));
        assert!(matches!(
            decide(&[best, other], &options, Some(&profile)),
            Decision::Best { best: 0, .. }
        ));
    }

    #[test]
    fn order_winners_keeps_both_sides_of_oldest_path_tie() {
        crate::cases::check!(
            order_winners_keeps_both_sides_of_oldest_path_tie_case,
            decide_mixed_session_classes_in_med_cycle_tie,
        );
    }

    fn order_winners_keeps_both_sides_of_oldest_path_tie_case() {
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
        let mut paths = [e0, e1, i2, i3, e4, e5];
        let choose = |paths: &[BgpPath]| decide(paths, &options, Some(&profile));
        let d = choose(&paths);
        assert!(
            matches!(d, Decision::Unknown(ref u) if u.reason == Reason::RouterIdNotKnown && u.details.contains("path from 192.0.2.6")),
            "{d:?}"
        );
        // The first tied winner is internal and has no multipath cut.
        // Putting the external winner first exposes its second gateway.
        for (rid, alternate) in [(0, 5), (6, 0)] {
            paths[5].peer.router_id = Some(Ipv4Addr::new(192, 0, 2, rid));
            assert_eq!(
                choose(&paths),
                Decision::Tie {
                    tied: vec![3, 4, 5],
                    step: DecisionStep::OldestPath,
                    multipath: vec![3],
                    multipath_limit: Some(1),
                }
            );
            paths.swap(2, 3);
            assert_eq!(
                choose(&paths),
                Decision::Tie {
                    tied: vec![4, 5],
                    step: DecisionStep::OldestPath,
                    multipath: vec![4, alternate],
                    multipath_limit: Some(2),
                }
            );
            paths.swap(2, 3);
        }
    }
}
