//! The convergence detection of each prefix group and the result of the
//! BGP calculation.
//!
//! A prefix group holds the keys that depend on each other: an aggregate
//! with the keys inside it, and each key whose prefix holds a possible next
//! hop with all keys. Each group runs alone, in the order of its first key.
//!
//! A tie of a selection gives the tied path whose next hop is a collected
//! next hop of [`BgpInput::observed`], when exactly 1 tied path has one.
//! The result of a component lists these routes.
//!
//! 1. The forward pass runs synchronous rounds from the state with no best
//!    path. Each round computes the best path of each variable from the
//!    best paths of the round before. Brent's algorithm finds the fixed
//!    point or the cycle by exact comparison of the states.
//! 2. The uniqueness check builds the possible candidates of each variable
//!    by a closure over the sessions. It runs on each component of the
//!    variables over the dependencies of their candidates, and it applies to
//!    a component when no candidate is unknown and no pair of candidates
//!    of a variable from 2 sources is decided by the MED with no
//!    always-compare-med, or by a tie that the collected
//!    next hops do not decide. A pair that
//!    the IGP cost, the cluster list, the originator ID or the neighbour
//!    address decides has a strict order, also at a route reflector. The greedy
//!    construction of Griffin, Shepherd and Wilfong then fixes a variable
//!    when its selection from the fixed variables does not change by any
//!    possible candidate from a variable that is not fixed. A fixed point
//!    with each variable fixed to its value is `Converged`.
//!    A component where the check does not apply takes the state of the
//!    rounds with the collected selection, with no search, when the
//!    collected selection confirms it. In these rounds, a variable with a
//!    collected selection takes the candidate that it marks, when it marks
//!    exactly 1. The state is confirmed when a variable of the component has
//!    a collected selection, the selection of each variable from the state
//!    is its best path and no tie, and the collected selection of each
//!    variable marks its best path. Its method is the check of the
//!    collected state, and the group gets the note "another stable state is
//!    possible" when the forward pass reaches a fixed point. Else the detail
//!    of the component holds the reason why the check stops.
//! 3. Else the search assigns each variable that is not fixed a source:
//!    no path, an unknown path, the `network` path, the aggregate path, a
//!    seed, a session or a leak. The path of a variable follows from its
//!    source and the path of the sender. An assignment is stable when the
//!    source of each variable gives its selection, or a tied path of it.
//!    A variable with no possible candidate has no path. The search runs on
//!    each component of the variables over the dependencies of their
//!    candidates, from the variables with an origination, a redistribution
//!    or a seed, and the stable assignments are the combinations of the
//!    components. A variable has an unknown source only when it can be
//!    unknown, and a check does not wait for a link or a leak that gives no
//!    path for each possible value of its source. The search of a component
//!    stops after `limit` steps. A step is one node of the walk.
//! 4. 2 stable assignments are distinct when they differ in the paths that
//!    a variable installs or in a path that a variable sends. 0 distinct
//!    outcomes give `NoConvergence` with the cycle of the forward pass, and
//!    each variable with a possible candidate is unknown. 1 with no
//!    unknown route gives `Converged` with a note: "not safe under all
//!    timings" when the greedy construction stops at a dispute wheel or the
//!    forward pass cycles, and "safety under all timings not checked"
//!    otherwise. 1 with an unknown route gives the result `Unknown` with
//!    the reason "convergence not determined" and the text of each unknown
//!    route of the outcome as its details, and each variable with a
//!    possible candidate is unknown. More give `MultipleStableOutcomes`,
//!    and the routes of the component are unknown. The routes of the other
//!    components keep their result.
//!    0 outcomes with a fixed point of the forward pass give the result
//!    `Unknown` with the reason "internal error".
//! 5. A component whose search stops at the limit gives the result
//!    `Unknown` with the reason "convergence not determined", the count of
//!    variables and the prefixes of the component, the limit and the steps.
//!    It never gives one of the 3 results.

use std::borrow::Cow;
#[cfg(test)]
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use rsim_core::{Prefix, SourceSpan};
use rsim_functions::{Route, RouteKind, RouteProtocol};

use super::decision::{Decision, DecisionStep, decide, multipath_for};
use super::process::BgpProcess;
use super::propagate::{
    BestPath, BgpInput, Cand, Choice, Group, IgpView, InputError, Net, Selection, Source,
    check_table_size, inside,
};
use super::session::Offer;
use super::{
    BgpAttr, BgpPath, Family, LocalOrigin, NeighbourAs, Reason, RouteKey, SessionKind, Unknown,
};
use crate::install::Candidate;
use crate::platform::{Origin, Platform};

/// The note of a group with one stable outcome and a dispute wheel, or
/// with one stable outcome and a cycle of the forward pass.
pub const NOT_SAFE: &str = "not safe under all timings";

/// The note of a group with one stable outcome of the search, a fixed point
/// of the forward pass and no dispute wheel.
pub const NOT_CHECKED: &str = "safety under all timings not checked";

/// The note of a group with a component whose state the collected
/// selection confirms.
pub const OTHER_STATE: &str = "another stable state is possible";

/// The steps of the search of one component in [`compute`].
pub const SEARCH_STEP_LIMIT: usize = 1_000_000;

/// A route key at a process: the index of the process in
/// [`Routes::processes`] and the index of the key in [`Routes::keys`]. The
/// order of the indices is the order of the device, the VRF and the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteAt {
    pub process: u32,
    pub key: u32,
}

impl RouteAt {
    /// Check the compact index range. Use [`Routes::resolve`] to check
    /// that both indices belong to a particular table.
    pub fn try_from_indices(process: usize, key: usize) -> Result<Self, RouteIndexError> {
        fn index(i: usize) -> Option<u32> {
            u32::try_from(i).ok().filter(|&value| value != u32::MAX)
        }
        Ok(Self {
            process: index(process).ok_or(RouteIndexError::Process)?,
            key: index(key).ok_or(RouteIndexError::Key)?,
        })
    }
}

/// The part of a route position that its table cannot resolve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteIndexError {
    Process,
    Key,
    Table,
    Group,
}

impl std::fmt::Display for RouteIndexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Process => "unknown BGP process index",
            Self::Key => "unknown BGP route key index",
            Self::Table => "missing BGP route table",
            Self::Group => "BGP route position belongs to another group",
        })
    }
}

impl std::error::Error for RouteIndexError {}

/// A checked route position bound to the snapshot that supplied it.
/// A valid position can have no selected path.
#[derive(Clone, Copy)]
pub struct RoutePosition<'a> {
    owner: &'a Routes,
    at: RouteAt,
    table: &'a Table,
}

impl<'a> RoutePosition<'a> {
    /// Compact indices in this position's owner. For another snapshot
    /// use [`RoutePosition::in_routes`] before taking its indices.
    pub fn indices(self) -> RouteAt {
        self.at
    }

    pub fn device(self) -> &'a str {
        &self.owner.processes[self.at.process as usize].0
    }

    pub fn vrf(self) -> &'a str {
        &self.owner.processes[self.at.process as usize].1
    }

    pub fn key(self) -> RouteKey {
        self.owner.keys[self.at.key as usize]
    }

    fn row_index(self) -> Option<usize> {
        let probe = RouteAt {
            process: self.at.process,
            key: self.table.to_rows(self.at.key),
        };
        self.table
            .rows
            .binary_search_by(|(a, _)| a.cmp(&probe))
            .ok()
    }

    fn evidence(self) -> Option<RowEvidence> {
        self.table
            .evidence
            .as_ref()?
            .get(&self.row_index()?)
            .copied()
    }

    pub fn state(self) -> Option<Cow<'a, RouteState>> {
        Some(self.table.state(self.row_index()?))
    }

    /// Find this exact process, VRF and route key in another calculation.
    pub fn in_routes(self, other: &Routes) -> Option<RoutePosition<'_>> {
        let at = other.at(self.device(), self.vrf(), &self.key())?;
        let position = other.resolve(at).ok()?;
        (position.key() == self.key()).then_some(position)
    }
}

/// The computed state of a route at a process. The routes of a
/// [`BgpResult`] share 1 `Selection` of each value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteState {
    Selected(Arc<Selection>),
    Unknown(Unknown),
}

/// One stable outcome of a group: the state of each route with a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub routes: BTreeMap<RouteAt, RouteState>,
}

/// One spoke of a dispute wheel: the route `at` prefers the path
/// `prefers` through the route `through` over its selection from the fixed
/// routes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WheelSpoke {
    pub at: RouteAt,
    pub through: RouteAt,
    pub prefers: BgpPath,
}

/// A timing qualification and any independent collected-state qualification.
/// `wheel` is the dispute wheel where the greedy construction stops,
/// and empty when it finds none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub text: &'static str,
    pub wheel: Vec<WheelSpoke>,
}

/// The cycle of the forward pass: it starts at round `first_round` and
/// repeats after `length` rounds. `changing` holds the best path in each
/// round of the cycle of each route that changes in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CycleWitness {
    pub first_round: usize,
    pub length: usize,
    pub changing: BTreeMap<RouteAt, Vec<BestPath>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Convergence {
    Converged {
        note: Option<Note>,
    },
    MultipleStableOutcomes {
        /// Representative assignments. GroupResult::outcome_count gives
        /// the full count when the independent components have more.
        /// Storage limits can leave even a complete count with no examples.
        outcomes: Vec<Outcome>,
    },
    NoConvergence {
        cycle: CycleWitness,
    },
    /// The calculation reaches no result.
    Unknown {
        reason: Unknown,
    },
}

/// The kind of a [`Convergence`], from the best to the worst.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConvergenceKind {
    Converged,
    MultipleStableOutcomes,
    NoConvergence,
    Unknown,
}

impl Convergence {
    pub fn kind(&self) -> ConvergenceKind {
        match self {
            Convergence::Converged { .. } => ConvergenceKind::Converged,
            Convergence::MultipleStableOutcomes { .. } => ConvergenceKind::MultipleStableOutcomes,
            Convergence::NoConvergence { .. } => ConvergenceKind::NoConvergence,
            Convergence::Unknown { .. } => ConvergenceKind::Unknown,
        }
    }
}

/// The result of one prefix group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupResult {
    pub keys: BTreeSet<RouteKey>,
    pub convergence: Convergence,
    /// The rounds that the forward pass runs until Brent's algorithm finds
    /// the fixed point or the cycle.
    pub rounds: usize,
    /// True if the forward pass reaches a fixed point.
    pub fixed_point: bool,
    /// The result of each component of the group, with the method that
    /// decides it.
    pub parts: Vec<PartResult>,
    /// True if the collected selection decides a tie of a variable, a pair
    /// of the uniqueness check or the stable state of a component.
    pub used_observed: bool,
}

/// The method that decides the result of a component of a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    /// The uniqueness check fixes each variable, so the component has
    /// exactly 1 stable outcome.
    UniquenessCheck,
    /// A collected best peer resolves a tie. This does not confirm the
    /// installed set or prove uniqueness without the observation.
    ObservedTie,
    /// The search walks each assignment of the variables that the check
    /// does not fix and finds each stable outcome.
    CompleteSearch,
    /// The search stops at the step limit.
    StepLimit,
    /// A limit outside the search stopped the calculation.
    ResourceLimit,
    /// Each variable has 1 possible value, so the component has exactly 1
    /// stable outcome.
    OneValue,
    /// The stable state of the rounds with the collected selection is the
    /// state that the collected selection confirms. Another stable state is
    /// possible.
    CollectedState,
}

impl Method {
    pub fn text(self) -> &'static str {
        match self {
            Method::UniquenessCheck => "uniqueness check",
            Method::ObservedTie => "tie decided by the collected peer",
            Method::CompleteSearch => "complete search",
            Method::ResourceLimit => "calculation resource limit",
            Method::StepLimit => "search to the step limit",
            Method::OneValue => "one possible value of each variable",
            Method::CollectedState => "check of the collected state",
        }
    }
}

impl GroupResult {
    /// Repeated synchronous states, independent of how many stable
    /// assignments the subsequent search establishes.
    pub fn forward_cycles(&self) -> impl Iterator<Item = &CycleWitness> {
        self.parts.iter().filter_map(|p| p.forward_cycle.as_deref())
    }

    /// Distinct effects of independent components, when the calculation finished.
    pub fn outcome_count(&self) -> Option<usize> {
        match self.convergence {
            Convergence::Unknown { .. } => None,
            Convergence::NoConvergence { .. } => Some(0),
            _ => self
                .parts
                .iter()
                .try_fold(1usize, |n, part| n.checked_mul(part.outcomes)),
        }
    }
}

/// The result of one component of a group: the variables whose candidates
/// read each other, and no other variable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartResult {
    /// A witnessed synchronous cycle. Absence alone does not establish
    /// a fixed point when the forward pass exhausted its budget.
    pub forward_cycle: Option<Box<CycleWitness>>,
    pub keys: BTreeSet<RouteKey>,
    pub variables: usize,
    pub method: Method,
    /// The nodes that the search walks.
    pub steps: usize,
    /// The count of distinct stable outcomes. An unfinished search
    /// reports zero here and a limit in `method`.
    pub outcomes: usize,
    pub convergence: ConvergenceKind,
    /// The routes of the result whose tie the collected next hops decide.
    pub observed: BTreeSet<RouteAt>,
}

/// An event of the calculation for the 3D view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A round of the forward pass of group `group` and the routes whose
    /// best path changed in it.
    Round {
        group: usize,
        round: usize,
        changed: BTreeSet<RouteAt>,
    },
    /// The search of group `group` with the number of distinct stable
    /// outcomes and its result.
    Search {
        group: usize,
        outcomes: usize,
        result: ConvergenceKind,
        /// A blocking cycle from each strict ranking check that found one.
        /// These preferences alone do not witness a repeating schedule.
        wheels: Vec<Vec<WheelSpoke>>,
    },
}

/// The result of the BGP calculation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BgpResult {
    /// The state of each route with a path. The routes of a component with
    /// a result other than `Converged` are unknown.
    pub routes: Routes,
    pub groups: Vec<GroupResult>,
    pub events: Vec<Event>,
    /// The worst result over the groups. `Converged` with no group.
    pub worst: ConvergenceKind,
    /// The keys of the groups with a result other than `Converged`.
    pub affected: BTreeSet<RouteKey>,
}

impl BgpResult {
    /// The distance bound or [`crate::UNKNOWN_DISTANCE`] if the unresolved
    /// selection cannot install. Use [`Self::unknown_install_distance`] for
    /// installation so an advertisement alone creates no route.
    pub fn unknown_distance(&self, at: RouteAt, profile: &super::BgpProfile) -> u8 {
        let minimum = profile.distance(SessionKind::Ebgp);
        self.unknown_install_distance(at, Some(profile), minimum)
            .unwrap_or(crate::UNKNOWN_DISTANCE)
    }

    /// The lowest possible distance of an unresolved BGP installation.
    /// A network or redistribution can advertise the route already in the
    /// RIB without competing with it. Return `None` if no other offer can
    /// install. A missing profile uses the caller's minimum distance.
    pub fn unknown_install_distance(
        &self,
        at: RouteAt,
        profile: Option<&super::BgpProfile>,
        minimum: u8,
    ) -> Option<u8> {
        let distance = |kind| profile.map_or(minimum, |p| p.distance(kind));
        let external = distance(SessionKind::Ebgp);
        let Ok(position) = self.routes.resolve(at) else {
            return Some(external);
        };
        if let Some(RowEvidence::Sources {
            internal,
            aggregate,
        }) = position.evidence()
        {
            return internal
                .then(|| distance(SessionKind::Ibgp))
                .into_iter()
                .chain(aggregate.then(|| distance(SessionKind::Local(LocalOrigin::Aggregate))))
                .min();
        }
        let group = &self.groups[self.routes.table_of[at.key as usize] as usize];
        let Convergence::MultipleStableOutcomes { outcomes } = &group.convergence else {
            return Some(external);
        };
        if outcomes.is_empty()
            || group.outcome_count() != Some(outcomes.len())
            || !matches!(position.state().as_deref(), Some(RouteState::Unknown(u))
                if u.reason == Reason::MultipleStableOutcomes)
        {
            return Some(external);
        }
        outcomes
            .iter()
            .filter_map(|outcome| match outcome.routes.get(&at)? {
                RouteState::Selected(s) if s.advertises_only() => None,
                RouteState::Selected(s) => Some(distance(s.best.peer.kind)),
                RouteState::Unknown(_) => Some(external),
            })
            .min()
    }

    /// Resolve a diagnostic position in the group that produced it.
    pub fn position(
        &self,
        group: usize,
        at: RouteAt,
    ) -> Result<RoutePosition<'_>, RouteIndexError> {
        let position = self.routes.resolve(at)?;
        if self.routes.table_of[at.key as usize] as usize != group
            || !self
                .groups
                .get(group)
                .is_some_and(|g| g.keys.contains(&position.key()))
        {
            return Err(RouteIndexError::Group);
        }
        Ok(position)
    }
}

/// Evidence tied to the exact row of a group. For an unfinished search
/// retain the limit. For a checked decision that excludes external offers,
/// retain the other possible installation sources.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RowEvidence {
    StepLimit,
    Sources { internal: bool, aggregate: bool },
}

/// The routes of one prefix group: rows that the groups of a prefix
/// equivalence class share, with the keys of the group.
#[derive(Clone, Debug)]
struct Table {
    /// The routes in the order of [`RouteAt`], with the key indices of the
    /// group that computes them.
    rows: Arc<Vec<(RouteAt, RouteState)>>,
    evidence: Option<Arc<BTreeMap<usize, RowEvidence>>>,
    /// The key index of the rows and the key index of this group of each
    /// key that differs, in the order of the key. The map keeps the order.
    keys: Vec<(u32, u32)>,
    /// The span of the rows and the span of this group of each span that
    /// differs, in the order of the span of the rows.
    spans: Option<Arc<Vec<(SourceSpan, SourceSpan)>>>,
}

impl Table {
    fn own(rows: Vec<(RouteAt, RouteState)>) -> Table {
        Table {
            rows: Arc::new(rows),
            evidence: None,
            keys: Vec::new(),
            spans: None,
        }
    }

    /// The state of row `i` with the spans of this group.
    fn state(&self, i: usize) -> Cow<'_, RouteState> {
        let s = &self.rows[i].1;
        match &self.spans {
            Some(map) => Cow::Owned(mapped_state(s, map)),
            None => Cow::Borrowed(s),
        }
    }

    fn to_own(&self, key: u32) -> u32 {
        self.keys
            .iter()
            .find(|&&(r, _)| r == key)
            .map_or(key, |&(_, o)| o)
    }

    fn to_rows(&self, key: u32) -> u32 {
        self.keys
            .iter()
            .find(|&&(_, o)| o == key)
            .map_or(key, |&(r, _)| r)
    }
}

/// The state of each route of a [`BgpResult`] by process and key. 2
/// `Routes` are equal when they hold the same processes, the same keys and
/// the same state and binding evidence of each route, with the rows of a
/// class shared or not.
#[derive(Clone, Debug, Default)]
pub struct Routes {
    /// Options under which the held tables and events were calculated.
    options: ComputeOptions,
    /// The device and the VRF of each process, in this order.
    processes: Vec<(String, String)>,
    /// The keys of the calculation, in their order.
    keys: Vec<RouteKey>,
    /// The table of each key, `u32::MAX` for a key with no table.
    table_of: Vec<u32>,
    /// The table of each group, by the index of the group.
    tables: Vec<Table>,
    /// Direct Type-2 bindings of unresolved routes, from this calculation.
    mac_sources: BTreeMap<RouteAt, MacSources>,
}

impl PartialEq for Routes {
    fn eq(&self, other: &Routes) -> bool {
        self.processes == other.processes
            && self.keys == other.keys
            && self.mac_sources == other.mac_sources
            && self.evidence().eq(other.evidence())
            && self.iter().eq(other.iter())
    }
}

impl Eq for Routes {}

impl Routes {
    fn evidence(&self) -> impl Iterator<Item = (RouteAt, RowEvidence)> + '_ {
        self.tables.iter().flat_map(|t| {
            t.evidence
                .iter()
                .flat_map(|rows| rows.iter())
                .map(|(&i, &e)| {
                    let mut at = t.rows[i].0;
                    at.key = t.to_own(at.key);
                    (at, e)
                })
        })
    }

    /// The device and the VRF of each process, in their order.
    pub fn processes(&self) -> &[(String, String)] {
        &self.processes
    }

    /// The keys of the calculation, in their order.
    pub fn keys(&self) -> &[RouteKey] {
        &self.keys
    }

    /// Device of a checked process and key in this snapshot.
    pub fn device(&self, at: RouteAt) -> Result<&str, RouteIndexError> {
        self.resolve(at).map(RoutePosition::device)
    }

    /// VRF of a checked process and key in this snapshot.
    pub fn vrf(&self, at: RouteAt) -> Result<&str, RouteIndexError> {
        self.resolve(at).map(RoutePosition::vrf)
    }

    /// Key of a checked process and key in this snapshot.
    pub fn key(&self, at: RouteAt) -> Result<RouteKey, RouteIndexError> {
        self.resolve(at).map(RoutePosition::key)
    }

    /// The indices of `key` at the process of `device` and `vrf`, when the
    /// calculation has both.
    pub fn at(&self, device: &str, vrf: &str, key: &RouteKey) -> Option<RouteAt> {
        let process = self
            .processes
            .binary_search_by(|(d, v)| (d.as_str(), v.as_str()).cmp(&(device, vrf)))
            .ok()?;
        let key = match self.keys.binary_search(key) {
            Ok(i) => i,
            // Older callers supply just RD and IP. Resolve only a unique binding.
            Err(i) if key.family == Family::EvpnMacIp && key.binding.is_none() => {
                let same = |k: &RouteKey| {
                    RouteKey {
                        binding: None,
                        ..*k
                    } == *key
                };
                if !self.keys.get(i).is_some_and(same) || self.keys.get(i + 1).is_some_and(same) {
                    return None;
                }
                i
            }
            Err(_) => return None,
        };
        RouteAt::try_from_indices(process, key).ok()
    }

    /// Bind raw indices to their owning calculation. For another
    /// calculation use [`RoutePosition::in_routes`] on the bound position.
    pub fn resolve(&self, at: RouteAt) -> Result<RoutePosition<'_>, RouteIndexError> {
        self.processes
            .get(at.process as usize)
            .ok_or(RouteIndexError::Process)?;
        let key = at.key as usize;
        self.keys.get(key).ok_or(RouteIndexError::Key)?;
        let index = *self.table_of.get(key).ok_or(RouteIndexError::Table)?;
        let table = self
            .tables
            .get(index as usize)
            .ok_or(RouteIndexError::Table)?;
        let row_key = table.to_rows(at.key);
        if table.to_own(row_key) != at.key || self.keys.get(row_key as usize).is_none() {
            return Err(RouteIndexError::Table);
        }
        Ok(RoutePosition {
            owner: self,
            at,
            table,
        })
    }

    /// Resolve a position from another result by device, VRF and route key.
    pub fn translate(&self, owner: &Routes, at: RouteAt) -> Option<RouteAt> {
        Some(owner.resolve(at).ok()?.in_routes(self)?.at)
    }

    /// The state of a position in this result. Use [`Routes::resolve`]
    /// to distinguish an invalid position from an absent path.
    pub fn get(&self, at: RouteAt) -> Option<Cow<'_, RouteState>> {
        self.resolve(at).ok()?.state()
    }

    /// The state of the route of `key` at the process of `device` and `vrf`.
    pub fn route(&self, device: &str, vrf: &str, key: &RouteKey) -> Option<Cow<'_, RouteState>> {
        self.get(self.at(device, vrf, key)?)
    }

    pub fn contains(&self, device: &str, vrf: &str, key: &RouteKey) -> bool {
        self.route(device, vrf, key).is_some()
    }

    /// Update an existing path, ignoring invalid or absent positions.
    /// See [`Routes::try_set`] for a checked update.
    pub fn set(&mut self, at: RouteAt, state: RouteState) {
        let _ = self.try_set(at, state);
    }

    /// Replace the path at a position in this result. Returns `Ok(false)`
    /// when the position is valid but has no path. For a position from
    /// another snapshot, first call [`Routes::translate`] with its owner.
    pub fn try_set(&mut self, at: RouteAt, state: RouteState) -> Result<bool, RouteIndexError> {
        let Some(i) = self.resolve(at)?.row_index() else {
            return Ok(false);
        };
        let ti = self.table_of[at.key as usize];
        let t = &mut self.tables[ti as usize];
        if let Some(map) = t.spans.take() {
            let rows = t.rows.iter().map(|(a, s)| (*a, mapped_state(s, &map)));
            t.rows = Arc::new(rows.collect());
        }
        if self.keys[at.key as usize].family == Family::EvpnMacIp {
            if matches!(state, RouteState::Selected(_)) {
                self.mac_sources.remove(&at);
            } else if let RouteState::Selected(sel) = &t.rows[i].1
                && !matches!(sel.best.peer.kind, SessionKind::Local(_))
                && let Some(vni) = sel.best.mac_vni
            {
                self.mac_sources
                    .entry(at)
                    .or_default()
                    .entry((vni, sel.best.route_targets().collect()))
                    .or_default()
                    .extend(sel.best.spans.iter().cloned());
            }
        }
        if let Some(rows) = &mut t.evidence
            && t.rows[i].1 != state
        {
            Arc::make_mut(rows).remove(&i);
        }
        Arc::make_mut(&mut t.rows)[i].1 = state;
        Ok(true)
    }

    /// The count of routes.
    pub fn len(&self) -> usize {
        self.tables.iter().map(|t| t.rows.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.tables.iter().all(|t| t.rows.is_empty())
    }

    /// Visit each table directly for reductions independent of row order.
    /// The public key and source spans still belong to this group.
    pub fn iter_by_table(&self) -> impl Iterator<Item = (RouteAt, Cow<'_, RouteState>)> + '_ {
        self.tables.iter().flat_map(|t| {
            t.rows.iter().enumerate().map(move |(i, (at, _))| {
                (
                    RouteAt {
                        process: at.process,
                        key: t.to_own(at.key),
                    },
                    t.state(i),
                )
            })
        })
    }

    /// Each route with its state, in the order of [`RouteAt`]. The key
    /// mapping preserves order, so only one cursor per table is needed.
    pub fn iter(&self) -> impl Iterator<Item = (RouteAt, Cow<'_, RouteState>)> + '_ {
        self.iter_resolved()
            .map(|(position, state)| (position.indices(), state))
    }

    /// Iterate in the same order as [`Routes::iter`] with each position
    /// bound to the table that supplied its row and key translation.
    pub fn iter_resolved(
        &self,
    ) -> impl Iterator<Item = (RoutePosition<'_>, Cow<'_, RouteState>)> + '_ {
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;
        let cursor = |ti: u32, ri: u32| {
            let t = &self.tables[ti as usize];
            let at = t.rows.get(ri as usize)?.0;
            Some(Reverse((
                RouteAt {
                    process: at.process,
                    key: t.to_own(at.key),
                },
                ti,
                ri,
            )))
        };
        // The builder checks table and row counts against u32::MAX.
        // Reserve one cursor per nonempty table and build the heap once.
        let count = self.tables.iter().filter(|t| !t.rows.is_empty()).count();
        let mut initial = Vec::with_capacity(count);
        let tables = u32::try_from(self.tables.len()).expect("checked table count");
        initial.extend((0..tables).filter_map(|ti| cursor(ti, 0)));
        let mut heads = BinaryHeap::from(initial);
        std::iter::from_fn(move || {
            let Reverse((at, ti, ri)) = heads.pop()?;
            // A present row's index is at most u32::MAX - 1.
            if let Some(next) = cursor(ti, ri + 1) {
                heads.push(next);
            }
            // Only the checked builder and checked key translations can
            // populate these private tables. Their indices are immutable.
            let table = &self.tables[ti as usize];
            Some((
                RoutePosition {
                    owner: self,
                    at,
                    table,
                },
                table.state(ri as usize),
            ))
        })
    }
}

fn join_aggregates(
    keys: &[RouteKey],
    aggregates: impl Iterator<Item = RouteKey>,
    mut join: impl FnMut(usize, usize),
) {
    let mut aggregates = aggregates.peekable();
    if aggregates.peek().is_none() {
        return;
    }
    let mut summary = vec![false; keys.len()];
    for aggregate in aggregates {
        if let Ok(i) = keys.binary_search(&aggregate) {
            summary[i] = true;
        }
    }

    // RouteKey sorts by family, RD, network address, length and binding.
    // The more-specific keys therefore form one consecutive range after
    // the equal prefixes. The outermost summary connects all nested
    // summaries to that range, so no child needs another scan.
    let mut i = 0;
    while i < keys.len() {
        if !summary[i] {
            i += 1;
            continue;
        }
        let outer = &keys[i];
        let mut j = i + 1;
        while j < keys.len()
            && keys[j].family == outer.family
            && keys[j].rd == outer.rd
            && keys[j].prefix == outer.prefix
        {
            j += 1;
        }
        // Equal prefixes with different bindings are not contributors.
        // Two such summaries share a group only via a common descendant.
        if j < keys.len() && inside(&keys[j], outer) {
            for (offset, &also_summary) in summary[i + 1..j].iter().enumerate() {
                if also_summary {
                    join(i + 1 + offset, j);
                }
            }
            while j < keys.len() && inside(&keys[j], outer) {
                join(i, j);
                j += 1;
            }
        }
        i = j;
    }
}

/// The prefix groups of the input, in the order of their first key.
#[cfg(test)]
pub(crate) fn key_groups(net: &Net<'_>) -> Vec<BTreeSet<RouteKey>> {
    sparse_groups(net, &super::propagate::Exports::default())
}

fn sparse_groups(net: &Net<'_>, exports: &super::propagate::Exports) -> Vec<BTreeSet<RouteKey>> {
    let keys = &net.key_list;
    let mut parent: Vec<usize> = (0..keys.len()).collect();
    fn root(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    fn union(parent: &mut [usize], a: usize, b: usize) {
        let (ra, rb) = (root(parent, a), root(parent, b));
        if ra != rb {
            parent[ra.max(rb)] = ra.min(rb);
        }
    }
    let aggregates = net
        .procs
        .iter()
        .flat_map(|p| p.aggregates.iter().map(|a| a.key));
    // A type 5 summary also covers generated children of its RD.
    // Those children already belong to their unicast groups.
    for a in aggregates.clone().filter(|a| {
        a.family == Family::EvpnIpPrefix
            && a.rd.is_some_and(|rd| exports.rds(a.prefix).contains(&rd))
    }) {
        let i = keys.binary_search(&a).expect("an explicit aggregate");
        let u = RouteKey::unicast(a.prefix);
        let mut j = keys.partition_point(|k| *k <= u);
        while j < keys.len() && inside(&keys[j], &u) {
            union(&mut parent, i, j);
            j += 1;
        }
    }
    join_aggregates(keys, aggregates, |i, j| union(&mut parent, i, j));
    for (j, k) in keys.iter().enumerate() {
        if k.family.is_evpn()
            && let Ok(u) = keys.binary_search(&RouteKey::unicast(k.prefix))
        {
            union(&mut parent, u, j);
        }
    }
    let mut groups: BTreeMap<usize, BTreeSet<RouteKey>> = BTreeMap::new();
    for (j, k) in keys.iter().enumerate() {
        let r = root(&mut parent, j);
        groups.entry(r).or_default().insert(*k);
    }
    groups.into_values().collect()
}

fn route_at(g: &Group<'_, '_>, v: usize) -> RouteAt {
    let (i, key) = g.vars[v];
    RouteAt {
        process: u32::try_from(i).expect("Net::new validated the process count"),
        key: g.net.key_id(&key),
    }
}

fn plain(p: &BgpPath) -> BgpPath {
    let mut q = p.clone();
    q.spans.clear();
    q
}

fn plain_offer(o: Offer) -> BestPath {
    match o {
        Offer::None => BestPath::None,
        Offer::Path(mut p) => {
            p.spans = Vec::new();
            BestPath::Path(p)
        }
        Offer::Unknown(u) => BestPath::Unknown(u),
    }
}

/// The part of an outcome that tells 2 outcomes apart, for each variable:
/// the installed paths and the sent paths.
type OutcomeRow = (Option<BTreeSet<BgpPath>>, Vec<BestPath>);
type OutcomeKey = Vec<OutcomeRow>;

/// A grounded unknown can have a different immediate cause after its
/// neighbours settle. The complete choice supplies the current cause.
fn checked_route(pick: &BestPath, choice: &Choice) -> Result<Option<RouteState>, ()> {
    match (pick, choice) {
        (BestPath::None, Choice::None) => Ok(None),
        (BestPath::Unknown(_), Choice::Unknown(u)) => Ok(Some(RouteState::Unknown(u.clone()))),
        (BestPath::Path(p), c) => c
            .selection_of(p)
            .map(|s| Some(RouteState::Selected(Arc::new(s.clone()))))
            .ok_or(()),
        _ => Err(()),
    }
}

fn installed_paths(route: Option<&RouteState>) -> Option<BTreeSet<BgpPath>> {
    match route {
        None => Some(BTreeSet::new()),
        Some(RouteState::Unknown(_)) => None,
        Some(RouteState::Selected(s)) => Some(s.multipath().map(plain).collect()),
    }
}

#[cfg(test)]
fn sent_paths(
    g: &Group<'_, '_>,
    v: usize,
    pick: &BestPath,
    get: &dyn Fn(usize) -> Option<BestPath>,
) -> Vec<BestPath> {
    sent_values(g, v, pick, get).collect()
}

fn sent_values<'a>(
    g: &'a Group<'_, '_>,
    v: usize,
    pick: &'a BestPath,
    get: &dyn Fn(usize) -> Option<BestPath>,
) -> impl Iterator<Item = BestPath> + 'a {
    let held = g.suppressed(v, get).expect("a full state");
    g.outlinks[v]
        .iter()
        .map(move |&l| match held {
            Some(true) => BestPath::None,
            Some(false) => plain_offer(g.sent(l, v, pick)),
            None => match g.sent(l, v, pick) {
                Offer::None => BestPath::None,
                _ => BestPath::Unknown(Unknown::new(
                    Reason::SelectionNotKnown,
                    "summary-only aggregate".to_string(),
                )),
            },
        })
        .chain(
            g.outleaks[v]
                .iter()
                .map(move |&(li, _)| plain_offer(g.leak(li, v, pick))),
        )
}

/// Grounding can precede the final decision of another dependency. Use
/// the complete cause for both the installed route and the sent update.
/// A tied path still needs the particular member chosen by the assignment.
fn checked_effect(
    pick: &BestPath,
    choice: Choice,
) -> Result<(Option<RouteState>, std::borrow::Cow<'_, BestPath>), ()> {
    let route = checked_route(pick, &choice)?;
    let source = match choice {
        Choice::Unknown(u) => std::borrow::Cow::Owned(BestPath::Unknown(u)),
        _ => std::borrow::Cow::Borrowed(pick),
    };
    Ok((route, source))
}

#[cfg(test)]
fn outcome(
    g: &Group<'_, '_>,
    picks: &[BestPath],
    invalid: &mut BTreeSet<usize>,
) -> (OutcomeKey, BTreeMap<RouteAt, RouteState>) {
    outcome_where(g, picks, invalid, |_| true)
}

#[cfg(test)]
fn outcome_where(
    g: &Group<'_, '_>,
    picks: &[BestPath],
    invalid: &mut BTreeSet<usize>,
    include: impl Fn(usize) -> bool,
) -> (OutcomeKey, BTreeMap<RouteAt, RouteState>) {
    let (key, rows) = replay_where(
        g,
        picks,
        invalid,
        include,
        Some(&mut WitnessBudget::default()),
        |_, _| {},
    );
    (key.unwrap(), rows)
}

fn effect_row(
    g: &Group<'_, '_>,
    v: usize,
    source: &BestPath,
    route: Option<&RouteState>,
    get: &dyn Fn(usize) -> Option<BestPath>,
    budget: &mut WitnessBudget,
) -> Result<OutcomeRow, &'static str> {
    let fanout = g.outlinks[v]
        .len()
        .checked_add(g.outleaks[v].len())
        .ok_or(RESIDUAL_WITNESSES)?;
    budget.visit(fanout)?;
    budget.charge(fanout, size_of::<BestPath>())?;
    if let Some(RouteState::Selected(selection)) = route {
        for path in selection.multipath() {
            budget.charge(1, size_of::<BgpPath>())?;
            budget.path(path)?;
        }
    }
    let installed = installed_paths(route);
    let mut sent = Vec::new();
    sent.try_reserve_exact(fanout)
        .map_err(|_| RESIDUAL_WITNESSES)?;
    for value in sent_values(g, v, source, get) {
        budget.value_payload(&value)?;
        sent.push(value);
    }
    Ok((installed, sent))
}

// Routes are mandatory for the decision replay. Effect keys and example
// maps are optional once the disjoint residual projections are counted.
// An incomplete key is discarded, never compared with a complete one.
fn replay_where(
    g: &Group<'_, '_>,
    picks: &[BestPath],
    invalid: &mut BTreeSet<usize>,
    include: impl Fn(usize) -> bool,
    budget: Option<&mut WitnessBudget>,
    mut unresolved: impl FnMut(usize, &[Cand]),
) -> (Option<OutcomeKey>, BTreeMap<RouteAt, RouteState>) {
    let mut routes = BTreeMap::new();
    let mut recording = budget.and_then(|budget| {
        budget
            .charge(1, size_of::<OutcomeKey>() + size_of::<Outcome>())
            .ok()?;
        budget
            .charge(
                picks.len(),
                size_of::<OutcomeRow>() + size_of::<(RouteAt, RouteState)>(),
            )
            .ok()?;
        let mut key = Vec::new();
        key.try_reserve_exact(picks.len()).ok()?;
        Some((budget, key))
    });
    let get = |w: usize| Some(picks[w].clone());
    for (v, pick) in picks.iter().enumerate() {
        if !include(v) {
            continue;
        }
        let choice = g.choice_with_offers(v, picks, |offers| unresolved(v, offers));
        let Ok((route, source)) = checked_effect(pick, choice) else {
            invalid.insert(v);
            continue;
        };
        if let Some((budget, key)) = &mut recording {
            match effect_row(g, v, &source, route.as_ref(), &get, budget) {
                Ok(row) => key.push(row),
                Err(_) => recording = None,
            }
        }
        if let Some(route) = route {
            routes.insert(route_at(g, v), route);
        }
    }
    (recording.map(|(_, key)| key), routes)
}

/// The cycle of one component from the forward pass: the first round of the
/// cycle and the states of the cycle.
type PartCycle = Option<Box<CycleWitness>>;

/// Replay states use component-local positions. Retain only the changing
/// paths, with their original process and key identities.
fn cycle_witness(
    g: &Group<'_, '_>,
    vars: impl Iterator<Item = usize>,
    first_round: usize,
    mut states: Vec<Vec<BestPath>>,
) -> Box<CycleWitness> {
    let length = states.len();
    let mut changing = BTreeMap::new();
    for (i, v) in vars.enumerate() {
        if states.iter().skip(1).any(|s| s[i] != states[0][i]) {
            changing.insert(
                route_at(g, v),
                states
                    .iter_mut()
                    .map(|s| std::mem::replace(&mut s[i], BestPath::None))
                    .collect(),
            );
        }
    }
    Box::new(CycleWitness {
        first_round,
        length,
        changing,
    })
}

/// For each variable `w`, the sorted unique variables `v` whose candidates read
/// `w`.
fn readers_graph(g: &Group<'_, '_>) -> Vec<Vec<usize>> {
    let n = g.vars.len();
    let mut readers: Vec<Vec<usize>> = vec![Vec::new(); n];
    for v in 0..n {
        for w in dependencies(g, v) {
            readers[w].push(v);
        }
    }
    for rs in &mut readers {
        rs.sort_unstable();
        rs.dedup();
    }
    readers
}

fn has_local_source(g: &Group<'_, '_>, v: usize) -> bool {
    g.network[v].is_some() || !g.redistributed[v].is_empty() || !g.seeds[v].is_empty()
}

const FORWARD_BYTES: &str = "forward and replay bytes";
const FORWARD_VISITS: &str = "forward and replay source visits";

/// Account for each input before constructing candidates. Include
/// unsuccessful transfers and all potential summary suppressors.
fn round_candidates(
    g: &Group<'_, '_>,
    v: usize,
    pos: &dyn Fn(usize) -> usize,
    state: &[BestPath],
    budget: &mut DomainBudget,
) -> Result<Vec<Cand>, &'static str> {
    let locals = g.network[v]
        .iter()
        .chain(g.redistributed[v].iter().map(|(_, o)| o))
        .chain(g.seeds[v].iter().map(|(_, o)| o));
    for offer in locals {
        budget.visit(1).map_err(|_| FORWARD_VISITS)?;
        budget
            .charge(1, size_of::<Cand>())
            .map_err(|_| FORWARD_BYTES)?;
        match offer {
            Offer::Path(p) => budget.path(p).map_err(|_| FORWARD_BYTES)?,
            Offer::Unknown(u) => {
                for detail in &u.details {
                    budget.charge(detail.len(), 1).map_err(|_| FORWARD_BYTES)?;
                }
            }
            Offer::None => (),
        }
    }
    for w in dependencies(g, v) {
        budget.visit(1).map_err(|_| FORWARD_VISITS)?;
        budget.value(&state[pos(w)]).map_err(|_| FORWARD_BYTES)?;
    }
    let get = |w: usize| Some(state[pos(w)].clone());
    Ok(g.candidates(v, &get).expect("a full state"))
}

#[derive(Clone, Copy)]
enum RoundSelection {
    Protocol,
    Collected,
}

fn round_pick(
    g: &Group<'_, '_>,
    v: usize,
    pos: &dyn Fn(usize) -> usize,
    state: &[BestPath],
    budget: &mut DomainBudget,
    selection: RoundSelection,
) -> Result<BestPath, &'static str> {
    let cands = round_candidates(g, v, pos, state, budget)?;
    let pick = match selection {
        RoundSelection::Protocol => g.choose(v, &cands).pick(),
        RoundSelection::Collected => collected_pick(g, v, &cands),
    };
    budget.value(&pick).map_err(|_| FORWARD_BYTES)?;
    Ok(pick)
}

/// One synchronous round of the forward pass on `state` in place. The
/// variables of `dirty` take their selection from the state before the
/// round, and `dirty` becomes the readers of the variables that change.
/// `pos` gives the position of a variable in `state`. Gives the variables
/// that change, in the order of `dirty`.
fn round_in_place(
    g: &Group<'_, '_>,
    readers: &[Vec<usize>],
    pos: &dyn Fn(usize) -> usize,
    state: &mut [BestPath],
    dirty: &mut Vec<usize>,
    budget: &mut DomainBudget,
    selection: RoundSelection,
) -> Result<Vec<usize>, &'static str> {
    let mut picks = Vec::new();
    for &v in dirty.iter() {
        let pick = round_pick(g, v, pos, state, budget, selection)?;
        if pick != state[pos(v)] {
            budget.visit(readers[v].len()).map_err(|_| FORWARD_VISITS)?;
            picks
                .try_reserve(1)
                .map_err(|_| "forward pick reservation")?;
            picks.push((v, pick));
        }
    }
    let mut next = BTreeSet::new();
    let mut changed = Vec::with_capacity(picks.len());
    for (v, pick) in picks {
        state[pos(v)] = pick;
        changed.push(v);
        next.extend(readers[v].iter().copied());
    }
    *dirty = next.into_iter().collect();
    Ok(changed)
}

type ForwardResult = (
    Vec<PartCycle>,
    usize,
    Vec<Option<Vec<BestPath>>>,
    Vec<Option<&'static str>>,
);

// Charge dirty variables on the forward pass and full states during
// replay. All components of a prefix group share the same allowance.
fn charge_round(remaining: &mut usize, variables: usize) -> Result<(), &'static str> {
    *remaining = remaining
        .checked_sub(variables)
        .ok_or("forward and replay variables")?;
    Ok(())
}

/// The forward pass of each component of `parts`. With `round_events`, each
/// round gives an [`Event::Round`].
fn forward(
    g: &Group<'_, '_>,
    gi: usize,
    parts: &[Vec<usize>],
    readers: &[Vec<usize>],
    events: &mut Vec<Event>,
    round_events: bool,
    budget: &mut DomainBudget,
) -> Result<ForwardResult, &'static str> {
    let (visits, bytes) = (budget.visits, budget.bytes);
    let start = events.len();
    let result = forward_attempt(
        g,
        gi,
        parts,
        readers,
        events,
        round_events,
        ForwardWork {
            budget,
            isolated: false,
        },
    );
    if result.is_ok() || parts.len() < 2 {
        return result;
    }
    events.truncate(start);
    let mut reserve = DomainBudget { visits, bytes };
    forward_attempt(
        g,
        gi,
        parts,
        readers,
        events,
        round_events,
        ForwardWork {
            budget: &mut reserve,
            isolated: true,
        },
    )
}

struct ForwardWork<'a> {
    budget: &'a mut DomainBudget,
    isolated: bool,
}

fn forward_attempt(
    g: &Group<'_, '_>,
    gi: usize,
    parts: &[Vec<usize>],
    readers: &[Vec<usize>],
    events: &mut Vec<Event>,
    round_events: bool,
    work: ForwardWork<'_>,
) -> Result<ForwardResult, &'static str> {
    let ForwardWork { budget, isolated } = work;
    let mut remaining = 1_000_000usize;
    let n = g.vars.len();
    if parts.is_empty() {
        return Ok((Vec::new(), 0, Vec::new(), Vec::new()));
    }
    // Two live states, plus the position and dirty lists. One
    // component already has the variable order of the whole group.
    budget
        .charge(n, 2 * size_of::<BestPath>() + 2 * size_of::<usize>())
        .map_err(|_| FORWARD_BYTES)?;
    let single = parts.len() == 1;
    let mut max_rounds = 0usize;
    let mut round_changed: BTreeMap<usize, BTreeSet<RouteAt>> = BTreeMap::new();
    let mut cycles: Vec<PartCycle> = vec![None; parts.len()];
    let mut fixed_states: Vec<Option<Vec<BestPath>>> = vec![None; parts.len()];
    let mut stopped = vec![None; parts.len()];
    let visits = budget.visits / n;
    let bytes = budget.bytes / n;
    let rounds_per_var = remaining / n;
    let mut pos_of = if single {
        Vec::new()
    } else {
        vec![usize::MAX; n]
    };
    for (pi, part) in parts.iter().enumerate() {
        rsim_core::work::tick();
        let m = part.len();
        if !single {
            for (idx, &v) in part.iter().enumerate() {
                pos_of[v] = idx;
            }
        }
        let pos = |v: usize| if single { v } else { pos_of[v] };
        let replay =
            |s: &[BestPath], budget: &mut DomainBudget| -> Result<Vec<BestPath>, &'static str> {
                budget
                    .charge(m, size_of::<BestPath>())
                    .map_err(|_| FORWARD_BYTES)?;
                let mut next = Vec::new();
                next.try_reserve_exact(m)
                    .map_err(|_| "replay state reservation")?;
                for &v in part {
                    next.push(round_pick(g, v, &pos, s, budget, RoundSelection::Protocol)?);
                }
                Ok(next)
            };
        let mut staged = Vec::new();
        let mut run =
            |budget: &mut DomainBudget, remaining: &mut usize| -> Result<usize, &'static str> {
                let mut dirty: Vec<usize> = part
                    .iter()
                    .copied()
                    .filter(|&v| has_local_source(g, v))
                    .collect();
                let mut rounds = 0usize;
                let mut step =
                    |state: &mut [BestPath], dirty: &mut Vec<usize>, budget: &mut DomainBudget| {
                        let changed = round_in_place(
                            g,
                            readers,
                            &pos,
                            state,
                            dirty,
                            budget,
                            RoundSelection::Protocol,
                        )?;
                        rounds += 1;
                        let same = changed.is_empty();
                        if round_events {
                            if single {
                                events.push(Event::Round {
                                    group: gi,
                                    round: rounds,
                                    changed: changed.into_iter().map(|v| route_at(g, v)).collect(),
                                });
                            } else if isolated {
                                staged.push(changed);
                            } else {
                                round_changed
                                    .entry(rounds)
                                    .or_default()
                                    .extend(changed.into_iter().map(|v| route_at(g, v)));
                            }
                        }
                        Ok::<_, &'static str>(same)
                    };
                let mut power = 1usize;
                let mut lam = 1usize;
                let mut tortoise = vec![BestPath::None; m];
                let mut hare = vec![BestPath::None; m];
                charge_round(remaining, dirty.len())?;
                let mut same = step(&mut hare, &mut dirty, budget)?;
                while !same && tortoise != hare {
                    if power == lam && !dirty.is_empty() {
                        for value in &hare {
                            budget.value(value).map_err(|_| FORWARD_BYTES)?;
                        }
                        tortoise.clone_from(&hare);
                        power *= 2;
                        lam = 0;
                    }
                    charge_round(remaining, dirty.len())?;
                    same = step(&mut hare, &mut dirty, budget)?;
                    lam += 1;
                }
                if same {
                    lam = 1;
                }
                if lam == 1 {
                    fixed_states[pi] = Some(hare);
                } else if lam > 1 {
                    drop(tortoise);
                    drop(hare);
                    let mut t = vec![BestPath::None; m];
                    let mut h = vec![BestPath::None; m];
                    charge_round(remaining, lam.saturating_mul(m))?;
                    for _ in 0..lam {
                        h = replay(&h, budget)?;
                    }
                    let mut mu = 0usize;
                    while t != h {
                        charge_round(remaining, m.saturating_mul(2))?;
                        t = replay(&t, budget)?;
                        h = replay(&h, budget)?;
                        mu += 1;
                    }
                    charge_round(remaining, lam.saturating_mul(m))?;
                    budget
                        .charge(lam, size_of::<Vec<BestPath>>())
                        .map_err(|_| FORWARD_BYTES)?;
                    let mut states = Vec::new();
                    states
                        .try_reserve_exact(lam)
                        .map_err(|_| "cycle witness reservation")?;
                    for _ in 0..lam {
                        let next = replay(&t, budget)?;
                        states.push(t);
                        t = next;
                    }
                    cycles[pi] = Some(cycle_witness(g, part.iter().copied(), mu, states));
                }
                Ok(rounds)
            };
        let rounds = if isolated {
            let result = budget.with_share(visits * m, bytes * m, |budget| {
                let mut local = rounds_per_var * m;
                run(budget, &mut local)
            });
            match result {
                Ok(rounds) => {
                    for (i, changed) in staged.into_iter().enumerate() {
                        round_changed
                            .entry(i + 1)
                            .or_default()
                            .extend(changed.into_iter().map(|v| route_at(g, v)));
                    }
                    rounds
                }
                Err(phase) => {
                    stopped[pi] = Some(phase);
                    continue;
                }
            }
        } else {
            run(budget, &mut remaining)?
        };
        max_rounds = max_rounds.max(rounds);
    }
    for (round, changed) in round_changed {
        events.push(Event::Round {
            group: gi,
            round,
            changed: changed.into_iter().collect(),
        });
    }
    Ok((cycles, max_rounds, fixed_states, stopped))
}

mod domain;
use domain::*;

mod budget;
#[cfg(feature = "bgp-metrics")]
pub use budget::domain_metrics;
use budget::{ClassBudget, DOMAIN_BYTES, DOMAIN_VISITS, DomainBudget, WorkBudget};

// Per dependency component, one unit per pair inspected by the
// uniqueness check or candidate passed to a greedy decision.
const PROBE_LIMIT: usize = 16_000_000;

fn charge_probe(remaining: &mut usize, count: usize) -> Result<(), &'static str> {
    *remaining = remaining
        .checked_sub(count)
        .ok_or("uniqueness and greedy decisions")?;
    Ok(())
}

/// `Ok(None)` if the uniqueness check applies to the variables `part` of the
/// group with the domains `dom`: no possible candidate is unknown, and each
/// pair of possible candidates from different sources has a best path that
/// no MED with no always-compare-med decides unless each possible candidate
/// of the variable has the same neighbour AS. A tie that the observed next
/// hops decide applies. 2 candidates from one source never compete, because
/// a source sends 1 path at a time. `Ok(Some)` holds the first variable and pair
/// where the check does not apply. An error means the comparison limit was reached.
fn strict(
    g: &Group<'_, '_>,
    dom: &[BTreeSet<BestPath>],
    part: &[usize],
    fixed: &[Option<BestPath>],
    remaining: &mut usize,
) -> Result<Option<String>, &'static str> {
    for &v in part {
        let (p, k) = g.at(v);
        let at = format!("{} in vrf {} for {}", p.device, p.vrf, k.prefix);
        let cands = possible(g, v, dom, fixed);
        let mut held: Vec<(Source, &BgpPath)> = Vec::with_capacity(cands.len());
        for (_, c) in &cands {
            match &c.offer {
                Ok(x) => held.push((c.source, x)),
                Err(u) => return Ok(Some(format!("{at}: a candidate is unknown: {u}"))),
            }
        }
        if held.is_empty() {
            continue;
        }
        let Some(profile) = p.profile() else {
            return Ok(Some(format!("{at}: no bgp profile")));
        };
        let group = |x: &BgpPath| super::decision::med_group(&profile, p.options.med_confed, x);
        let first = group(held[0].1);
        let confed = |x: &BgpPath| super::decision::confed_group(&profile, x);
        let one_as = (first != NeighbourAs::Set && held.iter().all(|(_, x)| group(x) == first))
            || confed(held[0].1).is_some_and(|n| held.iter().all(|(_, x)| confed(x) == Some(n)));
        let hop = |x: &BgpPath| x.next_hop.map_or("none".to_string(), |h| h.to_string());
        for i in 0..held.len() {
            for j in i + 1..held.len() {
                charge_probe(remaining, 1)?;
                if held[i].0 == held[j].0 {
                    continue;
                }
                let (a, b) = (held[i].1, held[j].1);
                let pair = [a.clone(), b.clone()];
                let what = match decide(&pair, &p.options.of_family(k.family), Some(&profile)) {
                    Decision::Tie { .. } if g.observed_between(v, a, b) => continue,
                    Decision::Tie { .. } if g.same_effect_paths(v, a, b) => continue,
                    Decision::Best { step, .. } => match step {
                        Some(DecisionStep::Med) if !p.options.always_compare_med && !one_as => {
                            "the med decides and the candidates have more than 1 neighbour as"
                        }
                        _ => continue,
                    },
                    Decision::Tie { .. } => "a tie with no observed next hop of 1 of the paths",
                    _ => "the decision is not known",
                };
                return Ok(Some(format!(
                    "{at}: {what} between the paths with the next hops {} and {}",
                    hop(a),
                    hop(b)
                )));
            }
        }
    }
    Ok(None)
}

#[derive(Debug)]
enum ConfirmationFailure {
    Resource(&'static str),
    Unconfirmed(String),
}

impl From<&'static str> for ConfirmationFailure {
    fn from(phase: &'static str) -> Self {
        Self::Resource(match phase {
            FORWARD_VISITS => "collected selection source visits",
            FORWARD_BYTES => "collected selection bytes",
            other => other,
        })
    }
}

/// The selection of `v` in a round of [`collected_pass`]: the candidate
/// that the collected selection of `v` marks, when it marks exactly 1, else
/// the selection of the decision.
fn collected_pick(g: &Group<'_, '_>, v: usize, cands: &[Cand]) -> BestPath {
    if let Some(o) = g.net.observed.get(&g.vars[v]) {
        let mut hit = cands
            .iter()
            .filter_map(|c| c.offer.as_ref().ok())
            .filter(|x| o.marks(x));
        if let (Some(x), None) = (hit.next(), hit.next()) {
            return BestPath::Path(x.clone());
        }
    }
    g.choose(v, cands).pick()
}

/// The rounds of the forward pass for component `part` in which a variable
/// with a collected selection takes the candidate that it marks, when it marks
/// exactly 1 candidate. The fixed point indexed by position in `part`, or
/// `Err` after `4 * m + 16` rounds for `m = part.len()` variables with no
/// fixed point.
fn collected_pass(
    g: &Group<'_, '_>,
    part: &[usize],
    readers: &[Vec<usize>],
    budget: &mut DomainBudget,
) -> Result<Vec<BestPath>, ConfirmationFailure> {
    let m = part.len();
    let pos_of: BTreeMap<usize, usize> =
        part.iter().enumerate().map(|(idx, &v)| (v, idx)).collect();
    let limit = m
        .checked_mul(4)
        .and_then(|n| n.checked_add(16))
        .ok_or("collected selection rounds")?;
    budget
        .charge(m, 2 * size_of::<BestPath>() + size_of::<usize>())
        .map_err(|_| FORWARD_BYTES)?;
    let mut state = vec![BestPath::None; m];
    // The variables whose candidates read a variable that changed in the
    // round before. The first round takes each variable.
    let mut dirty: Vec<usize> = part.to_vec();
    let pos = |w: usize| pos_of[&w];
    let mut step = |state: &mut [BestPath], budget: &mut DomainBudget| {
        round_in_place(
            g,
            readers,
            &pos,
            state,
            &mut dirty,
            budget,
            RoundSelection::Collected,
        )
        .map(|changed| changed.is_empty())
    };
    // Brent's algorithm on the states of the rounds. `tortoise` is the
    // state of round `power` before the last doubling.
    let mut tortoise = state.clone();
    let (mut power, mut lam) = (1usize, 0usize);
    let mut round = 0;
    while round < limit {
        if step(&mut state, budget)? {
            return Ok(state);
        }
        round += 1;
        lam += 1;
        if state == tortoise {
            // The rounds repeat with the period `lam`. The state of round
            // `limit` is the state `(limit - round) % lam` rounds later.
            for _ in 0..(limit - round) % lam {
                step(&mut state, budget)?;
            }
            break;
        }
        if power == lam {
            for value in &state {
                budget.value(value).map_err(|_| FORWARD_BYTES)?;
            }
            tortoise.clone_from(&state);
            power *= 2;
            lam = 0;
        }
    }
    let mut by: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for (idx, &v) in part.iter().enumerate() {
        if round_pick(g, v, &pos, &state, budget, RoundSelection::Protocol)? != state[idx] {
            let (p, key) = g.at(v);
            by.entry((p.device.clone(), p.vrf.clone()))
                .or_default()
                .insert(key.prefix.to_string());
        }
    }
    let list: Vec<String> = by
        .into_iter()
        .map(|((d, vrf), p)| {
            format!(
                "{d} in vrf {vrf} for {}",
                p.into_iter().collect::<Vec<_>>().join(" ")
            )
        })
        .collect();
    Err(ConfirmationFailure::Unconfirmed(format!(
        "the rounds with the collected selection reach no fixed point, and the routes that change \
         are {}",
        list.join(", ")
    )))
}

/// `Ok` if `state` (indexed by position in `part`) is a stable state that the
/// collected selection confirms for the variables `part`: a variable of `part`
/// has a collected selection, the selection of each variable from `state` is
/// its best path and no tie, and the collected selection of each variable
/// marks its best path. An unknown path cannot confirm a mark. `Err` holds the first
/// variable where the check stops.
fn confirmed(
    g: &Group<'_, '_>,
    part: &[usize],
    state: &[BestPath],
    budget: &mut DomainBudget,
) -> Result<(), ConfirmationFailure> {
    let pos_of: BTreeMap<usize, usize> =
        part.iter().enumerate().map(|(idx, &v)| (v, idx)).collect();
    let pos = |w: usize| pos_of[&w];
    let mut any = false;
    for (idx, &v) in part.iter().enumerate() {
        let (p, k) = g.at(v);
        let at = format!("{} in vrf {} for {}", p.device, p.vrf, k.prefix);
        let cands = round_candidates(g, v, &pos, state, budget)?;
        let choice = g.choose(v, &cands);
        if matches!(choice, Choice::Tie(_)) {
            return Err(ConfirmationFailure::Unconfirmed(format!(
                "{at}: a tie with no collected selection"
            )));
        }
        if choice.pick() != state[idx] {
            return Err(ConfirmationFailure::Unconfirmed(format!(
                "{at}: the state is not stable"
            )));
        }
        if let Some(o) = g.net.observed.get(&g.vars[v]) {
            any = true;
            match &state[idx] {
                BestPath::Path(b) if o.marks(b) => {
                    let Some(selection) = choice.selection_of(b) else {
                        return Err(ConfirmationFailure::Unconfirmed(format!(
                            "{at}: no selected paths for the marked best path"
                        )));
                    };
                    // A marker can break a decision tie. It cannot certify
                    // additional installed paths or a different next-hop set.
                    if selection.capacity_unknown {
                        return Err(ConfirmationFailure::Unconfirmed(format!(
                            "{at}: BGP multipath installation limit unknown"
                        )));
                    }
                    if o.next_hops.is_empty() {
                        if !selection.others.is_empty() {
                            return Err(ConfirmationFailure::Unconfirmed(format!(
                                "{at}: no collected next hops to confirm multipath membership"
                            )));
                        }
                    } else if !selection.matches_next_hops(&o.next_hops) {
                        return Err(ConfirmationFailure::Unconfirmed(format!(
                            "{at}: selected next hops differ from the collected set"
                        )));
                    }
                }
                BestPath::Unknown(u) => {
                    return Err(ConfirmationFailure::Unconfirmed(format!(
                        "{at}: cannot confirm the collected selection: {u}"
                    )));
                }
                BestPath::Path(b) => {
                    return Err(ConfirmationFailure::Unconfirmed(format!(
                        "{at}: the collected selection does not mark the best path with the next \
                         hop {}",
                        b.next_hop.map_or("none".to_string(), |h| h.to_string())
                    )));
                }
                BestPath::None => {
                    return Err(ConfirmationFailure::Unconfirmed(format!(
                        "{at}: a collected selection and no best path"
                    )));
                }
            }
        }
    }
    if any {
        Ok(())
    } else {
        Err(ConfirmationFailure::Unconfirmed(
            "no variable has a collected selection".to_string(),
        ))
    }
}

/// True if the decision order of `p` over `all` is a transitive total preorder:
/// no candidate is unknown, and either `always_compare_med` is set, all paths
/// share one non-set neighbour AS, or all paths rank equally on MED.
fn var_order_transitive(p: &BgpProcess, all: &[(Option<usize>, Cand)]) -> bool {
    if p.options.always_compare_med {
        return true;
    }
    let Some(profile) = p.profile() else {
        return false;
    };
    let mut first_as: Option<NeighbourAs> = None;
    let mut one_as = true;
    let missing_worst = profile.missing_as_worst(&p.options);
    let mut first_med = None;
    let mut one_med = true;
    for (_, c) in all {
        let Ok(path) = &c.offer else {
            return false;
        };
        let nas = super::decision::med_group(&profile, p.options.med_confed, path);
        if !path.as_path_known || nas == NeighbourAs::Set {
            one_as = false;
        } else {
            match first_as {
                None => first_as = Some(nas),
                Some(f) if f != nas => one_as = false,
                _ => {}
            }
        }
        if !path.scalars().med.resolved() {
            one_med = false;
            continue;
        }
        let med = super::decision::effective_med(path, missing_worst);
        match first_med {
            None => first_med = Some(med),
            Some(m) if m != med => one_med = false,
            _ => {}
        }
    }
    one_as || one_med || all.iter().all(|(_, c)| c.source == all[0].1.source)
}

/// The greedy construction for component `part`: writes fixed values into
/// `fixed` and returns the dispute wheel where it stops. When
/// `check_transitive` is true, a variable is only fixed if its own decision
/// order over its possible candidates is transitive (sound even when another
/// variable in `part` has a tie or non-transitive MED).
fn greedy(
    g: &Group<'_, '_>,
    dom: &[BTreeSet<BestPath>],
    part: &[usize],
    readers: &[Vec<usize>],
    fixed: &mut [Option<BestPath>],
    check_transitive: bool,
    remaining: &mut usize,
) -> Result<Option<Vec<WheelSpoke>>, &'static str> {
    let m = part.len();
    let pos_of: BTreeMap<usize, usize> =
        part.iter().enumerate().map(|(idx, &v)| (v, idx)).collect();
    let mut blocks: Vec<Option<(usize, BgpPath)>> = vec![None; m];
    let mut queue: std::collections::VecDeque<usize> = (0..m).collect();
    let mut in_queue = vec![true; m];
    while let Some(idx) = queue.pop_front() {
        in_queue[idx] = false;
        let v = part[idx];
        if fixed[v].is_some() {
            continue;
        }
        blocks[idx] = None;
        let all = possible(g, v, dom, fixed);
        if all.iter().any(|(_, c)| c.offer.is_err()) {
            continue;
        }
        if (dom[v].iter().any(|b| matches!(b, BestPath::Unknown(_)))
            && decision_unknown(g, v, &all, |n| charge_probe(remaining, n))?.is_some())
            || (check_transitive && !var_order_transitive(g.at(v).0, &all))
        {
            continue;
        }
        let count = all.iter().filter(|(d, _)| d.is_none()).count();
        charge_probe(remaining, count)?;
        let mut definite = Vec::new();
        definite
            .try_reserve_exact(count + 1)
            .map_err(|_| "greedy candidate reservation")?;
        definite.extend(
            all.iter()
                .filter(|(d, _)| d.is_none())
                .map(|(_, c)| c.clone()),
        );
        let base = g.choose(v, &definite);
        if matches!(base, Choice::Tie(_) | Choice::Unknown(_)) {
            continue;
        }
        let mut block = None;
        for (dep, c) in all {
            let Some(d) = dep else { continue };
            charge_probe(remaining, count + 1)?;
            definite.push(c);
            let changed = match (g.choose(v, &definite), &base) {
                (Choice::Best(_, a), Choice::Best(_, b)) => a != *b,
                (Choice::None, Choice::None) => false,
                _ => true,
            };
            let candidate = definite.pop().expect("just pushed");
            if changed {
                block = Some((d, candidate.offer.expect("a path")));
                break;
            }
        }
        match block {
            Some(b) => blocks[idx] = Some(b),
            None => {
                fixed[v] = Some(base.pick());
                for &r in &readers[v] {
                    if let Some(&r_idx) = pos_of.get(&r)
                        && fixed[r].is_none()
                        && !in_queue[r_idx]
                    {
                        in_queue[r_idx] = true;
                        queue.push_back(r_idx);
                    }
                }
            }
        }
    }
    if blocks.iter().all(Option::is_none) {
        return Ok(None);
    }
    let cycle = first_wheel(m, |idx| {
        let (w, _) = blocks[idx].as_ref()?;
        if fixed[part[idx]].is_some() || fixed[*w].is_some() {
            return None;
        }
        pos_of.get(w).copied()
    });
    Ok(cycle.map(|indices| {
        indices
            .into_iter()
            .map(|idx| {
                let (w, prefers) = blocks[idx].take().expect("a blocked variable");
                WheelSpoke {
                    at: route_at(g, part[idx]),
                    through: route_at(g, w),
                    prefers,
                }
            })
            .collect()
    }))
}

fn first_wheel(count: usize, mut next: impl FnMut(usize) -> Option<usize>) -> Option<Vec<usize>> {
    // A blocker has at most one successor. Reaching an earlier walk
    // cannot reveal a new wheel. A repeat within this walk closes one.
    let mut positions = vec![None; count];
    let mut order = Vec::with_capacity(count);
    for start in 0..count {
        let first = order.len();
        let mut cur = start;
        loop {
            if let Some(pos) = positions[cur] {
                if pos >= first {
                    return Some(order.split_off(pos));
                }
                break;
            }
            positions[cur] = Some(order.len());
            order.push(cur);
            let Some(w) = next(cur) else { break };
            cur = w;
        }
    }
    None
}

mod search;
mod transfers;
use search::*;
pub(super) use transfers::Transfers;
#[cfg(feature = "bgp-metrics")]
pub mod search_metrics;

/// The method, the steps, the count of distinct outcomes and the stop at
/// the step limit of the search of one component of a group.
#[derive(Clone)]
struct Searching {
    method: Method,
    resource: Option<&'static str>,
    steps: usize,
    budget: WitnessBudget,
    outcomes: usize,
    limited: bool,
    /// The first variable and pair where the uniqueness check does not
    /// apply.
    blocked: Option<String>,
    /// The reason why the check of the collected state does not apply.
    unconfirmed: Option<String>,
}

impl Searching {
    fn exhausted(&mut self, phase: &'static str) {
        self.method = Method::ResourceLimit;
        self.limited = true;
        self.resource = Some(phase);
        self.outcomes = 0;
    }

    fn record(&mut self, r: &Searched) {
        self.steps += r.steps;
        self.resource = r.resource;
        self.limited = r.limited || r.resource.is_some();
        self.method = if r.resource.is_some() {
            Method::ResourceLimit
        } else if r.limited {
            Method::StepLimit
        } else {
            Method::CompleteSearch
        };
    }
}

fn resource_limited(
    g: &Group<'_, '_>,
    parts: &[Vec<usize>],
    phase: &str,
    rounds: usize,
    cycles: Option<Vec<PartCycle>>,
    forward_complete: bool,
) -> (GroupResult, BTreeMap<RouteAt, RouteState>) {
    let reason = Unknown::new(Reason::ResourceLimit, phase);
    let routes = (0..g.vars.len())
        .map(|v| (route_at(g, v), RouteState::Unknown(reason.clone())))
        .collect();
    let result = GroupResult {
        keys: g.vars.iter().map(|&(_, key)| key).collect(),
        convergence: Convergence::Unknown { reason },
        rounds,
        fixed_point: forward_complete
            && cycles
                .as_ref()
                .is_some_and(|cs| cs.iter().all(Option::is_none)),
        used_observed: g.observed_used.get(),
        parts: parts
            .iter()
            .zip(cycles.unwrap_or_else(|| vec![None; parts.len()]))
            .map(|(part, forward_cycle)| PartResult {
                forward_cycle,
                keys: part.iter().map(|&v| g.vars[v].1).collect(),
                variables: part.len(),
                method: Method::ResourceLimit,
                steps: 0,
                outcomes: 0,
                convergence: ConvergenceKind::Unknown,
                observed: BTreeSet::new(),
            })
            .collect(),
    };
    (result, routes)
}

#[cfg(test)]
fn run_group(
    net: &Net<'_>,
    gi: usize,
    keys: &BTreeSet<RouteKey>,
    options: &ComputeOptions,
    events: &mut Vec<Event>,
    probe_limit: usize,
) -> (GroupResult, BTreeMap<RouteAt, RouteState>) {
    run_with_domains(
        net,
        gi,
        keys,
        options,
        events,
        probe_limit,
        DomainBudget::default(),
    )
}

#[cfg(test)]
fn run_with_domains(
    net: &Net<'_>,
    gi: usize,
    keys: &BTreeSet<RouteKey>,
    options: &ComputeOptions,
    events: &mut Vec<Event>,
    probe_limit: usize,
    budget: DomainBudget,
) -> (GroupResult, BTreeMap<RouteAt, RouteState>) {
    solve_group(
        net,
        gi,
        keys,
        options,
        events,
        (probe_limit, budget),
        |_| {},
    )
}

/// A fixed unicast import can survive a downstream export gap when one
/// fixed seed supplies it and every other peer can only learn this key
/// from the importing router. Such a peer cannot advertise it back. The
/// caller has checked the selected route against the simultaneous state.
fn independent_import(
    g: &Group<'_, '_>,
    v: usize,
    fixed: &[Option<BestPath>],
    dom: &[BTreeSet<BestPath>],
    route: Option<&RouteState>,
) -> bool {
    let (Some(BestPath::Path(path)), Some(RouteState::Selected(selection))) = (&fixed[v], route)
    else {
        return false;
    };
    let key = g.vars[v].1;
    let external_only = |w: usize| {
        g.network[w].is_none()
            && !g.has_aggregate[w]
            && g.redistributed[w].is_empty()
            && g.inleaks[w].is_empty()
            && g.suppressors[w].is_empty()
    };
    if key.family.is_evpn()
        || g.observed_used.get()
        || g.net.uncovered.contains_key(&key.prefix)
        || !external_only(v)
        || !g.seeds[v].is_empty()
        || selection.best.as_ref() != path
        || !selection.others.is_empty()
        || selection.capacity_unknown
    {
        return false;
    }
    let mut supplied = false;
    for &(link, w) in &g.inlinks[v] {
        rsim_core::work::tick();
        if !external_only(w) {
            return false;
        }
        let edge = &g.net.links[link];
        if Some(edge.to_neighbor) == path.peer.address {
            if supplied
                || !matches!(g.seeds[w].as_slice(), [(_, Offer::Path(seed))]
                    if matches!(&fixed[w], Some(BestPath::Path(p)) if p == seed))
                || !dom[w]
                    .iter()
                    .all(|b| *b == BestPath::None || Some(b) == fixed[w].as_ref())
            {
                return false;
            }
            supplied = true;
        } else if !g.seeds[w].is_empty()
            || !matches!(g.inlinks[w].as_slice(), [(_, source)] if *source == v)
        {
            return false;
        }
    }
    supplied
}

#[cfg(test)]
fn solve_group(
    net: &Net<'_>,
    gi: usize,
    keys: &BTreeSet<RouteKey>,
    options: &ComputeOptions,
    events: &mut Vec<Event>,
    (probe_limit, budget): (usize, DomainBudget),
    adjust_fixes: impl FnOnce(&mut [Option<BestPath>]),
) -> (GroupResult, BTreeMap<RouteAt, RouteState>) {
    solve_group_with_replay(
        net,
        gi,
        keys,
        options,
        events,
        (probe_limit, budget, DOMAIN_BYTES),
        adjust_fixes,
    )
}

#[cfg(test)]
fn solve_group_with_replay(
    net: &Net<'_>,
    gi: usize,
    keys: &BTreeSet<RouteKey>,
    options: &ComputeOptions,
    events: &mut Vec<Event>,
    (probe_limit, budget, witness_bytes): (usize, DomainBudget, usize),
    adjust_fixes: impl FnOnce(&mut [Option<BestPath>]),
) -> (GroupResult, BTreeMap<RouteAt, RouteState>) {
    solve_group_recording(
        net,
        gi,
        keys,
        options,
        events,
        (probe_limit, budget, witness_bytes, &mut BTreeSet::new()),
        (adjust_fixes, |_: &[Outcome]| {}),
    )
}

fn solve_group_recording(
    net: &Net<'_>,
    gi: usize,
    keys: &BTreeSet<RouteKey>,
    options: &ComputeOptions,
    events: &mut Vec<Event>,
    (probe_limit, budget, witness_bytes, evidence): (
        usize,
        DomainBudget,
        usize,
        &mut BTreeSet<(RouteAt, RowEvidence)>,
    ),
    #[cfg(test)] (adjust_fixes, recorded): (
        impl FnOnce(&mut [Option<BestPath>]),
        impl FnOnce(&[Outcome]),
    ),
) -> (GroupResult, BTreeMap<RouteAt, RouteState>) {
    let limit = options.limit;
    let g = Group::new(net, keys);
    let n = g.vars.len();
    let parts = components(&g, &vec![None; n]);
    let readers = readers_graph(&g);
    let event_start = events.len();
    let (mut cycles, rounds, fixed_states, mut stopped) = match forward(
        &g,
        gi,
        &parts,
        &readers,
        events,
        options.round_events,
        &mut DomainBudget::default(),
    ) {
        Ok(result) => result,
        Err(phase) => {
            events.truncate(event_start);
            return resource_limited(&g, &parts, phase, 0, None, false);
        }
    };
    let forward_complete = stopped.iter().all(Option::is_none);
    let (visits, bytes) = (budget.visits, budget.bytes);
    let mut isolated = |mut budget| {
        let isolation = Isolation {
            parts: &parts,
            stopped: &mut stopped,
        };
        expand_parts(&g, &readers, &mut budget, Some(isolation))
    };
    let domains = if forward_complete {
        bounded_domains(&g, &readers, budget).or_else(|phase| {
            if parts.len() > 1 {
                isolated(DomainBudget { visits, bytes })
            } else {
                Err(phase)
            }
        })
    } else {
        // Do not re-expand the components that already failed in forward.
        isolated(budget)
    };
    let dom = match domains {
        Ok(dom) => dom,
        Err(phase) => {
            return resource_limited(&g, &parts, phase, rounds, Some(cycles), forward_complete);
        }
    };
    let possible_path = |v: usize| dom[v].iter().any(|b| *b != BestPath::None);
    // The uniqueness check runs on each component of the variables where it
    // applies.
    let mut fixed: Vec<Option<BestPath>> = vec![None; n];
    let mut wheels = Vec::new();
    let mut searched: Vec<Searching> = Vec::with_capacity(parts.len());
    for (pi, part) in parts.iter().enumerate() {
        rsim_core::work::tick();
        // A variable reads only its own component, whose fixed slots
        // are still empty. Reuse the array instead of clearing n slots
        // for every disjoint component.
        let mut remaining = probe_limit;
        searched.push(Searching {
            // The component shares both allowances across residuals and
            // retries. Its logical storage share cannot consume a sibling's.
            budget: WitnessBudget {
                visits: UNIT_SCAN_LIMIT,
                bytes: (DOMAIN_BYTES / n.max(1)) * part.len(),
            },
            resource: None,
            method: Method::OneValue,
            steps: 0,
            outcomes: 1,
            limited: false,
            blocked: None,
            unconfirmed: None,
        });
        let e = searched.last_mut().expect("just pushed");
        if let Some(phase) = stopped[pi] {
            e.exhausted(phase);
            for &v in part {
                fixed[v] = Some(BestPath::None);
            }
            continue;
        }
        // A transient tie in a forward round is not a uniqueness premise.
        for &v in part {
            g.observed_ties[v].set(false);
        }
        e.blocked = match strict(&g, &dom, part, &fixed, &mut remaining) {
            Ok(why) => why,
            Err(phase) => {
                e.exhausted(phase);
                continue;
            }
        };
        let check_transitive = e.blocked.is_some();
        if check_transitive {
            let has_obs = part
                .iter()
                .any(|&v| g.net.observed.contains_key(&g.vars[v]));
            let mut budget = DomainBudget::default();
            let check = if !has_obs && let Some(fp) = &fixed_states[pi] {
                confirmed(&g, part, fp, &mut budget).map(|()| fp.clone())
            } else {
                collected_pass(&g, part, &readers, &mut budget)
                    .and_then(|state| confirmed(&g, part, &state, &mut budget).map(|()| state))
            };
            match check {
                Ok(state) => {
                    g.observed_used.set(true);
                    for (idx, &v) in part.iter().enumerate() {
                        fixed[v] = Some(state[idx].clone());
                    }
                    e.method = Method::CollectedState;
                    continue;
                }
                Err(ConfirmationFailure::Unconfirmed(why)) => e.unconfirmed = Some(why),
                Err(ConfirmationFailure::Resource(phase)) => {
                    e.exhausted(phase);
                    continue;
                }
            }
        }
        match greedy(
            &g,
            &dom,
            part,
            &readers,
            &mut fixed,
            check_transitive,
            &mut remaining,
        ) {
            Ok(wheel) => {
                if !check_transitive || part.iter().all(|&v| fixed[v].is_some()) {
                    e.method = Method::UniquenessCheck;
                }
                if !check_transitive && let Some(w) = wheel {
                    wheels.push(w);
                }
            }
            Err(phase) => e.exhausted(phase),
        }
    }
    // A variable with no possible candidate has its domain of no path only,
    // and has no path in each stable assignment.
    for (v, f) in fixed.iter_mut().enumerate() {
        if f.is_none() && dom[v].len() == 1 {
            *f = dom[v].iter().next().cloned();
        }
    }
    // Exercise recovery from an invalid shortcut without weakening the
    // decision or the domain used by the fallback.
    #[cfg(test)]
    adjust_fixes(&mut fixed);
    // The search of the variables that the check does not fix, for each
    // component of them alone, with the free variables of the other
    // components at no path. The candidates of a variable read only the
    // variables of its component, so the stable assignments are the
    // combinations of the outcomes of the components.
    let mut part_of = vec![0; n];
    for (pi, part) in parts.iter().enumerate() {
        rsim_core::work::tick();
        for &v in part {
            part_of[v] = pi;
        }
    }
    let mut retried = BTreeSet::new();
    let mut subs = components(&g, &fixed);
    let mut found = Vec::with_capacity(subs.len());
    let mut picks: Vec<_> = fixed
        .iter()
        .map(|f| f.clone().unwrap_or(BestPath::None))
        .collect();
    for sub in &subs {
        rsim_core::work::tick();
        let e = &mut searched[part_of[sub[0]]];
        if e.limited {
            found.push(Vec::new());
            continue;
        }
        let r = bounded_search(&g, sub, &fixed, &dom, limit - e.steps, &mut e.budget);
        e.record(&r);
        let Some(count) = e.outcomes.checked_mul(r.distinct.len()) else {
            e.exhausted("stable outcome count overflow");
            found.push(Vec::new());
            continue;
        };
        e.outcomes = count;
        if let Some(first) = r.distinct.first() {
            for (li, &v) in sub.iter().enumerate() {
                picks[v] = first[li].clone();
            }
        }
        found.push(r.distinct);
    }

    let mut replay = WitnessBudget {
        visits: UNIT_SCAN_LIMIT,
        bytes: witness_bytes,
    };
    let (mut routes, witnesses, invalid_parts, collapsed, sources) = loop {
        let mut sources = BTreeMap::new();
        let mut invalid = BTreeSet::new();
        let mut witnesses = Vec::new();
        let mut collapsed = false;
        let multiple = searched.iter().any(|e| e.outcomes > 1);
        let (first_key, routes) = replay_where(
            &g,
            &picks,
            &mut invalid,
            |v| !searched[part_of[v]].limited,
            multiple.then_some(&mut replay),
            |v, offers| {
                if searched[part_of[v]].outcomes == 1
                    && let Some(bound) = installation::sources(&g, v, &picks, offers)
                {
                    sources.insert(v, bound);
                }
            },
        );
        if multiple {
            // Validate every alternative within its original component,
            // even if an independent component is unfinished or the global
            // count overflows. Only complete groups can publish witnesses.
            const MAX_WITNESSES: usize = 64;
            const MAX_WITNESS_ROWS: usize = 262_144;
            for e in &mut searched {
                if e.outcomes > MAX_WITNESSES {
                    e.exhausted("stable outcome witnesses");
                }
            }
            let total = searched
                .iter()
                .try_fold(1usize, |n, part| n.checked_mul(part.outcomes));
            let complete = total.is_some_and(|n| n > 1)
                && searched.iter().all(|e| !e.limited)
                && !picks.iter().enumerate().any(|(v, p)| {
                    searched[part_of[v]].outcomes == 1 && matches!(p, BestPath::Unknown(_))
                });
            let retain = if complete {
                MAX_WITNESSES.min(MAX_WITNESS_ROWS / n.max(1))
            } else {
                0
            };
            let combine = complete && total.is_some_and(|n| n <= retain);
            let mut seen = BTreeSet::new();
            if retain > 0
                && let Some(key) = first_key
                && witnesses.try_reserve_exact(retain).is_ok()
            {
                seen.insert(key);
                witnesses.push(Outcome {
                    routes: routes.clone(),
                });
            }
            let mut recording = !witnesses.is_empty();
            let mut assignment = picks.clone();
            let mut sets = BTreeMap::<usize, Vec<usize>>::new();
            for (i, sub) in subs.iter().enumerate() {
                let pi = part_of[sub[0]];
                if found[i].len() > 1 && searched[pi].outcomes > 1 {
                    let factor = if combine { 0 } else { pi };
                    sets.entry(factor).or_default().push(i);
                }
            }
            for (pi, factors) in sets {
                let combinations = if combine {
                    total.expect("combined counts fit the witness budget")
                } else {
                    searched[pi].outcomes
                };
                for mut index in 1..combinations {
                    rsim_core::work::tick();
                    for &i in factors.iter().rev() {
                        let option = &found[i][index % found[i].len()];
                        index /= found[i].len();
                        for (&v, p) in subs[i].iter().zip(option) {
                            assignment[v] = p.clone();
                        }
                    }
                    if recording && witnesses.len() < retain {
                        let (key, rows) = replay_where(
                            &g,
                            &assignment,
                            &mut invalid,
                            |_| true,
                            Some(&mut replay),
                            |_, _| {},
                        );
                        if let Some(key) = key {
                            if seen.insert(key) {
                                witnesses.push(Outcome { routes: rows });
                            } else {
                                collapsed = true;
                            }
                        } else {
                            recording = false;
                        }
                    } else if combine {
                        // Each residual was deduplicated on installed and
                        // sent paths. Different combinations differ on at
                        // least one free projection, but every fixed choice
                        // still has to hold simultaneously.
                        for (v, pick) in assignment.iter().enumerate() {
                            if checked_route(pick, &g.choice(v, &assignment)).is_err() {
                                invalid.insert(v);
                            }
                        }
                    } else {
                        // Only this component changed. Its fixed variables
                        // can read more than one residual assignment.
                        for &v in &parts[pi] {
                            if checked_route(&assignment[v], &g.choice(v, &assignment)).is_err() {
                                invalid.insert(v);
                            }
                        }
                    }
                }
                for i in factors {
                    for &v in &subs[i] {
                        rsim_core::work::tick();
                        assignment[v] = picks[v].clone();
                    }
                }
            }
        }
        let mut failed: BTreeSet<_> = invalid
            .into_iter()
            .map(|v| part_of[v])
            .filter(|&pi| !searched[pi].limited && searched[pi].outcomes > 0)
            .collect();
        // A residual with no solution supplies no assignment against
        // which to check the fixed choices. Before reporting a cycle or
        // an internal error, search that component without those choices.
        // A singleton domain removes no alternative.
        for (pi, e) in searched.iter().enumerate() {
            if !e.limited
                && e.outcomes == 0
                && parts[pi]
                    .iter()
                    .any(|&v| fixed[v].is_some() && dom[v].len() > 1)
            {
                failed.insert(pi);
            }
        }
        let retry: Vec<_> = failed.difference(&retried).copied().collect();
        if retry.is_empty() {
            break (routes, witnesses, failed, collapsed, sources);
        }
        for pi in retry {
            retried.insert(pi);
            let part = &parts[pi];
            for &v in part {
                fixed[v] = None;
                picks[v] = BestPath::None;
            }
            for i in (0..subs.len()).rev() {
                if part_of[subs[i][0]] == pi {
                    subs.remove(i);
                    found.remove(i);
                }
            }
            let e = &mut searched[pi];
            let r = bounded_search(&g, part, &fixed, &dom, limit - e.steps, &mut e.budget);
            e.record(&r);
            e.outcomes = r.distinct.len();
            if let Some(first) = r.distinct.first() {
                for (&v, p) in part.iter().zip(first) {
                    picks[v] = p.clone();
                }
            }
            subs.push(part.clone());
            found.push(r.distinct);
        }
    };
    #[cfg(test)]
    recorded(&witnesses);
    // Read the final residuals after retries. A retained witness need
    // not include every alternative of an independent component.
    let mut uncertain = vec![BTreeSet::new(); parts.len()];
    for (sub, alternatives) in subs.iter().zip(&found) {
        let pi = part_of[sub[0]];
        if searched[pi].outcomes > 1 {
            for pick in alternatives.iter().flatten() {
                if let BestPath::Unknown(u) = pick {
                    uncertain[pi].insert(u.to_string());
                }
            }
        }
    }
    let mut results = Vec::new();
    let mut not_determined: BTreeSet<String> = BTreeSet::new();
    let mut exhausted = BTreeSet::new();
    for (pi, part) in parts.iter().enumerate() {
        rsim_core::work::tick();
        let Searching {
            method,
            resource,
            steps,
            outcomes,
            limited,
            ref blocked,
            ref unconfirmed,
            ..
        } = searched[pi];
        let mut unknown = std::mem::take(&mut uncertain[pi]);
        unknown.extend(
            part.iter()
                .filter_map(|&v| match routes.get(&route_at(&g, v)) {
                    Some(RouteState::Unknown(u)) => Some(u.to_string()),
                    _ => None,
                }),
        );
        let (kind, reason) = match (outcomes, &cycles[pi]) {
            _ if invalid_parts.contains(&pi) => (
                ConvergenceKind::Unknown,
                Some(Unknown::new(
                    Reason::Internal,
                    "the assignment disagrees with the complete BGP decision",
                )),
            ),
            _ if let Some(phase) = resource => {
                exhausted.insert(phase.to_owned());
                (
                    ConvergenceKind::Unknown,
                    Some(Unknown::new(Reason::ResourceLimit, phase)),
                )
            }
            _ if limited => {
                let prefixes: BTreeSet<String> = part
                    .iter()
                    .map(|&v| g.vars[v].1.prefix.to_string())
                    .collect();
                let mut text = format!(
                    "the search of the component of {} variables with the prefixes {} ends at \
                     the limit of {limit} steps after {steps} steps",
                    part.len(),
                    prefixes.into_iter().collect::<Vec<_>>().join(" ")
                );
                if let Some(b) = blocked {
                    text.push_str(&format!(", the uniqueness check stops at {b}"));
                }
                if let Some(c) = unconfirmed {
                    text.push_str(&format!(", the check of the collected state stops: {c}"));
                }
                not_determined.insert(text.clone());
                (
                    ConvergenceKind::Unknown,
                    Some(Unknown::new(Reason::ConvergenceNotDetermined, text)),
                )
            }
            (0, Some(cycle)) => (
                ConvergenceKind::NoConvergence,
                Some(Unknown::new(
                    Reason::NoConvergence,
                    format!(
                        "a cycle of {} rounds from round {}",
                        cycle.length, cycle.first_round
                    ),
                )),
            ),
            (0, None) => (
                ConvergenceKind::Unknown,
                Some(Unknown::new(
                    Reason::Internal,
                    "no stable outcome at the fixed point of the forward pass",
                )),
            ),
            (_, _) if !unknown.is_empty() => {
                not_determined.extend(unknown.iter().cloned());
                (
                    ConvergenceKind::Unknown,
                    Some(Unknown {
                        reason: Reason::ConvergenceNotDetermined,
                        details: unknown,
                    }),
                )
            }
            (1, _) => (ConvergenceKind::Converged, None),
            (k, _) => (
                ConvergenceKind::MultipleStableOutcomes,
                Some(Unknown::new(
                    Reason::MultipleStableOutcomes,
                    format!("{k} outcomes found by the {}", method.text()),
                )),
            ),
        };
        if let Some(u) = &reason {
            let checked =
                resource.is_none() && outcomes == 1 && !limited && !invalid_parts.contains(&pi);
            let exhaustive = checked && method != Method::CollectedState;
            for &v in part {
                let at = route_at(&g, v);
                let bound = if exhaustive {
                    sources.get(&v).copied()
                } else {
                    None
                };
                // Keep direct evidence on the route while the component records
                // the broader convergence uncertainty.
                if checked
                    && matches!(routes.get(&at), Some(RouteState::Unknown(direct))
                        if direct.reason == Reason::AlternativesNotCollected)
                {
                    if let Some(bound) = bound {
                        evidence.insert((at, bound));
                    }
                    continue;
                }
                // A proof of absence after suppression is stronger than the
                // initial domain. A replay of one observed state is not a proof.
                if exhaustive
                    && matches!(fixed[v], Some(BestPath::None))
                    && !routes.contains_key(&at)
                {
                    continue;
                }
                // A direct seed or its verified import is independent when
                // no transfer can replace it or add a multipath member.
                let fixed_source = g.vars[v].1.family != Family::EvpnIpPrefix
                    && exhaustive
                    && dom[v].iter().all(|b| *b == BestPath::None || Some(b) == fixed[v].as_ref())
                    && (g.seeds[v].iter().any(|(_, offer)| {
                        matches!((&fixed[v], offer), (Some(BestPath::Path(p)), Offer::Path(s)) if s == p)
                    }) || independent_import(&g, v, &fixed, &dom, routes.get(&at)));
                // A fixed local winner with no unknown in its domain is independent
                // of a missing observation elsewhere in the component.
                // A verified path on the unique origin tree that
                // resolves up to this receiver is independent of an
                // unresolved tunnel farther down that tree.
                let independent_mac = exhaustive
                    && g.vars[v].1.family == Family::EvpnMacIp
                    && matches!(routes.get(&at),Some(RouteState::Selected(s)) if s.others.is_empty()
                        && !s.capacity_unknown && g.mac_paths(g.vars[v].1).is_some_and(|paths|
                            matches!(paths.get(&v),Some((Offer::Path(p),false)) if p==s.best.as_ref())));
                // A failed replay clears speculative fixes before the
                // exhaustive retry. A selected external seed can still
                // prove its own row if no other path can compete.
                let replayed_seed = retried.contains(&pi)
                    && exhaustive
                    && g.vars[v].1.family != Family::EvpnIpPrefix
                    && matches!((&picks[v],routes.get(&at)),(BestPath::Path(p),Some(RouteState::Selected(s)))
                        if s.best.as_ref()==p && s.others.is_empty() && !s.capacity_unknown
                        && dom[v].iter().all(|b|*b==BestPath::None || *b==picks[v])
                        && g.seeds[v].iter().any(|(_,offer)|matches!(offer,Offer::Path(seed) if seed==p)));
                if fixed_source
                    || replayed_seed
                    || independent_mac
                    || (outcomes == 1
                        && !limited
                        && !invalid_parts.contains(&pi)
                        && matches!(&fixed[v], Some(BestPath::Path(p)) if matches!(p.peer.kind, super::SessionKind::Local(_)))
                        && !dom[v].iter().any(|b| matches!(b, BestPath::Unknown(_))))
                {
                    continue;
                }
                if stopped[pi].is_some() || possible_path(v) || invalid_parts.contains(&pi) {
                    if limited && u.reason == Reason::ConvergenceNotDetermined {
                        evidence.insert((at, RowEvidence::StepLimit));
                    } else if let Some(bound) = bound {
                        evidence.insert((at, bound));
                    }
                    routes.insert(at, RouteState::Unknown(u.clone()));
                } else {
                    routes.remove(&at);
                }
            }
        }
        let observed = if kind == ConvergenceKind::Converged {
            part.iter()
                .filter(|&&v| {
                    if g.observed_ties[v].get() {
                        return true;
                    }
                    let get = |w: usize| Some(picks[w].clone());
                    g.candidates(v, &get)
                        .is_some_and(|c| match g.choose_unobserved(v, &c) {
                            Choice::Tie(t) => matches!(g.observe(v, t), Choice::Best(..)),
                            _ => false,
                        })
                })
                .map(|&v| route_at(&g, v))
                .collect()
        } else {
            BTreeSet::new()
        };
        let method = match method {
            Method::UniquenessCheck | Method::OneValue if !observed.is_empty() => {
                Method::ObservedTie
            }
            other => other,
        };
        results.push(PartResult {
            forward_cycle: cycles[pi].take(),
            keys: part.iter().map(|&v| g.vars[v].1).collect(),
            variables: part.len(),
            method,
            steps,
            outcomes: if kind == ConvergenceKind::Unknown && outcomes > 1 {
                0
            } else {
                outcomes
            },
            convergence: kind,
            observed,
        });
    }
    let worst = results
        .iter()
        .map(|r| r.convergence)
        .max()
        .unwrap_or(ConvergenceKind::Converged);
    let searched_any = results.iter().any(|r| {
        matches!(
            r.method,
            Method::CompleteSearch | Method::StepLimit | Method::ResourceLimit
        )
    });
    let by_collected = results
        .iter()
        .any(|r| r.method == Method::CollectedState || !r.observed.is_empty());
    let any_cycle = results.iter().any(|r| r.forward_cycle.is_some());
    let total = results
        .iter()
        .try_fold(1usize, |n, part| n.checked_mul(part.outcomes));
    let convergence = match worst {
        ConvergenceKind::Converged => Convergence::Converged {
            note: {
                let disputed = any_cycle || !wheels.is_empty();
                let text = match (disputed, searched_any, by_collected) {
                    (true, _, true) => {
                        Some("not safe under all timings and another stable state is possible")
                    }
                    (true, _, false) => Some(NOT_SAFE),
                    (false, true, true) => Some(
                        "safety under all timings not checked and another stable state is possible",
                    ),
                    (false, true, false) => Some(NOT_CHECKED),
                    (false, false, true) => Some(OTHER_STATE),
                    (false, false, false) => None,
                };
                text.map(|text| Note {
                    text,
                    wheel: wheels.first().cloned().unwrap_or_default(),
                })
            },
        },
        ConvergenceKind::MultipleStableOutcomes if total.is_none() => Convergence::Unknown {
            reason: Unknown::new(Reason::ResourceLimit, "stable outcome count overflow"),
        },
        ConvergenceKind::MultipleStableOutcomes if collapsed => Convergence::Unknown {
            reason: Unknown::new(
                Reason::Internal,
                "distinct residual assignments produced the same stable effect",
            ),
        },
        ConvergenceKind::MultipleStableOutcomes => Convergence::MultipleStableOutcomes {
            outcomes: witnesses,
        },
        ConvergenceKind::NoConvergence => {
            let witness = results
                .iter()
                .filter(|r| r.convergence == ConvergenceKind::NoConvergence)
                .find_map(|r| r.forward_cycle.as_deref());
            match witness {
                Some(cycle) => Convergence::NoConvergence {
                    cycle: cycle.clone(),
                },
                None => Convergence::Unknown {
                    reason: Unknown::new(
                        Reason::Internal,
                        "no stable outcome at the fixed point of the forward pass",
                    ),
                },
            }
        }
        ConvergenceKind::Unknown => Convergence::Unknown {
            reason: if !invalid_parts.is_empty() {
                Unknown::new(
                    Reason::Internal,
                    "the assignment disagrees with the complete BGP decision",
                )
            } else if !exhausted.is_empty() {
                Unknown {
                    reason: Reason::ResourceLimit,
                    details: exhausted,
                }
            } else if not_determined.is_empty() {
                Unknown::new(
                    Reason::Internal,
                    "no stable outcome at the fixed point of the forward pass",
                )
            } else {
                Unknown {
                    reason: Reason::ConvergenceNotDetermined,
                    details: not_determined,
                }
            },
        },
    };
    // Only exhaustive witnesses justify keeping invariant selections.
    // Equality includes all exported attributes and multipath members.
    if let Convergence::MultipleStableOutcomes { outcomes } = &convergence
        && total == Some(outcomes.len())
        && let Some(first) = outcomes.first()
    {
        for (at, row) in &first.routes {
            if matches!(row, RouteState::Selected(_))
                && outcomes.iter().all(|o| o.routes.get(at) == Some(row))
            {
                routes.insert(*at, row.clone());
            }
        }
    }
    if searched_any {
        events.push(Event::Search {
            group: gi,
            wheels,
            outcomes: if matches!(
                convergence,
                Convergence::Unknown { .. } | Convergence::NoConvergence { .. }
            ) {
                0
            } else {
                total.unwrap_or_default()
            },
            result: convergence.kind(),
        });
    }
    // Only the final decision establishes which advertisement arrived.
    if !net.received_macs.is_empty() && keys.iter().any(|k| net.received_macs.contains_key(k)) {
        record_received_macs(&g, &routes);
    }
    let fixed_point = forward_complete && !any_cycle;
    (
        GroupResult {
            keys: keys.clone(),
            convergence,
            rounds,
            fixed_point,
            parts: results,
            used_observed: g.observed_used.get(),
        },
        routes,
    )
}

fn record_received_macs(g: &Group<'_, '_>, routes: &BTreeMap<RouteAt, RouteState>) {
    for vars in g.vars.chunk_by(|a, b| a.1 == b.1) {
        let Some(slot) = g.net.received_macs.get(&vars[0].1) else {
            continue;
        };
        slot.get_or_init(|| {
            let mut sources = BTreeMap::<usize, MacSources>::new();
            // The originating VTEP itself can be awaiting resolution.
            // In that case there is no selected sender to inspect below.
            // Keep the conditional binding obtained *after* export/import
            // and record a local witness without creating a remote MAC.
            let possible = std::cell::OnceCell::new();
            for var in vars {
                let v = g.index[var];
                let Some(RouteState::Unknown(u)) = routes.get(&route_at(g, v)) else {
                    continue;
                };
                if !matches!(
                    u.reason,
                    Reason::NextHopNotResolved | Reason::ConvergenceNotDetermined
                ) {
                    continue;
                }
                if let Some(paths) = possible.get_or_init(|| g.mac_paths(var.1))
                    && let Some((Offer::Path(path), true)) = paths.get(&v)
                    && let Some(vni) = path.mac_vni
                {
                    let bindings = sources.entry(var.0).or_default();
                    if !matches!(path.peer.kind, SessionKind::Local(_)) {
                        bindings
                            .entry((vni, path.route_targets().collect()))
                            .or_default()
                            .extend(path.spans.iter().cloned());
                    }
                    continue;
                }
                for &(l, w) in &g.inlinks[v] {
                    rsim_core::work::tick();
                    let Some(RouteState::Selected(sel)) = routes.get(&route_at(g, w)) else {
                        continue;
                    };
                    if !g.suppressors[w]
                        .iter()
                        .any(|&s| routes.contains_key(&route_at(g, s)))
                        && let Some(source) = g.received_mac(l, w, &sel.best)
                    {
                        sources
                            .entry(var.0)
                            .or_default()
                            .entry((source.vni, source.targets))
                            .or_default()
                            .extend(source.spans);
                    }
                }
            }
            sources
        });
    }
}

/// A previous BGP calculation whose unchanged prefix groups can be reused.
pub struct BaseBgp<'a> {
    pub input: &'a BgpInput,
    pub igp: &'a dyn IgpView,
    pub result: &'a BgpResult,
}

/// The settings of a BGP calculation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComputeOptions {
    /// The steps of the search of one component.
    pub limit: usize,
    /// True to list each round of the forward pass as an [`Event::Round`].
    pub round_events: bool,
}

impl Default for ComputeOptions {
    fn default() -> ComputeOptions {
        ComputeOptions {
            limit: SEARCH_STEP_LIMIT,
            round_events: false,
        }
    }
}

/// The BGP calculation: the selection of each route at each process, with
/// the convergence result of each prefix group.
pub fn compute(input: &BgpInput, igp: &dyn IgpView) -> Result<BgpResult, InputError> {
    compute_with(input, igp, &ComputeOptions::default(), None)
}

/// [`compute`] with `options`, and with the groups of `base` as
/// [`compute_on`] takes them.
pub fn compute_with(
    input: &BgpInput,
    igp: &dyn IgpView,
    options: &ComputeOptions,
    base: Option<&BaseBgp<'_>>,
) -> Result<BgpResult, InputError> {
    compute_classes(input, igp, options, base, true)
}

/// [`compute`] reusing each prefix group whose participating processes,
/// sessions, leaks, originations, seeds, redistributed routes and resolved
/// candidate domains are equal to those of `base`, when the collected
/// selection decides nothing in the result of the group in `base`.
pub fn compute_on(
    input: &BgpInput,
    igp: &dyn IgpView,
    base: &BaseBgp<'_>,
) -> Result<BgpResult, InputError> {
    compute_with(input, igp, &ComputeOptions::default(), Some(base))
}

mod classes;
use classes::*;

/// `spans` with each span that `map` holds changed.
fn mapped_spans(spans: &[SourceSpan], map: &[(SourceSpan, SourceSpan)]) -> Vec<SourceSpan> {
    spans
        .iter()
        .map(|s| match map.binary_search_by(|(a, _)| a.cmp(s)) {
            Ok(i) => map[i].1.clone(),
            Err(_) => s.clone(),
        })
        .collect()
}

/// `p` with the spans that `map` changes.
fn mapped_path(p: &BgpPath, map: &[(SourceSpan, SourceSpan)]) -> BgpPath {
    let mut q = p.clone();
    q.spans = mapped_spans(&p.spans, map);
    q
}

/// True if `map` changes a span of `p`.
fn spans_change(p: &BgpPath, map: &[(SourceSpan, SourceSpan)]) -> bool {
    p.spans
        .iter()
        .any(|s| map.binary_search_by(|(from, _)| from.cmp(s)).is_ok())
}

/// The shared path `p` with the spans that `map` changes. A path with no
/// such span stays shared.
fn mapped_shared(p: &Arc<BgpPath>, map: &[(SourceSpan, SourceSpan)]) -> Arc<BgpPath> {
    if spans_change(p, map) {
        Arc::new(mapped_path(p, map))
    } else {
        p.clone()
    }
}

/// `s` with the spans that `map` changes. A selection with no such span
/// stays shared.
fn mapped_state(s: &RouteState, map: &[(SourceSpan, SourceSpan)]) -> RouteState {
    match s {
        RouteState::Selected(sel) if !sel.multipath().any(|p| spans_change(p, map)) => {
            RouteState::Selected(sel.clone())
        }
        RouteState::Selected(sel) => RouteState::Selected(Arc::new(Selection {
            best: mapped_shared(&sel.best, map),
            capacity_unknown: sel.capacity_unknown,
            others: sel.others.iter().map(|p| mapped_shared(p, map)).collect(),
        })),
        RouteState::Unknown(u) => RouteState::Unknown(u.clone()),
    }
}

/// `b` with the spans that `map` changes.
fn mapped_best(b: &BestPath, map: &[(SourceSpan, SourceSpan)]) -> BestPath {
    match b {
        BestPath::Path(p) => BestPath::Path(mapped_path(p, map)),
        other => other.clone(),
    }
}

/// A map of the indices of the routes of one group to the indices of the
/// routes of another group: the process of each process index, and the
/// key of each key index that differs. Each map keeps the order of
/// [`RouteAt`].
struct AtMap<'a> {
    /// `None` when each process index stays.
    processes: Option<&'a [u32]>,
    keys: Vec<(u32, u32)>,
    /// The spans that change, in the order of the span.
    spans: Vec<(SourceSpan, SourceSpan)>,
}

impl AtMap<'_> {
    fn at(&self, a: RouteAt) -> RouteAt {
        RouteAt {
            process: self
                .processes
                .as_ref()
                .map_or(a.process, |m| m[a.process as usize]),
            key: self
                .keys
                .iter()
                .find(|&&(from, _)| from == a.key)
                .map_or(a.key, |&(_, to)| to),
        }
    }

    fn cycle(&self, cycle: &CycleWitness) -> CycleWitness {
        CycleWitness {
            first_round: cycle.first_round,
            length: cycle.length,
            changing: cycle
                .changing
                .iter()
                .map(|(a, bs)| {
                    let bs = bs.iter().map(|b| mapped_best(b, &self.spans));
                    (self.at(*a), bs.collect())
                })
                .collect(),
        }
    }

    fn wheel(&self, spokes: &[WheelSpoke]) -> Vec<WheelSpoke> {
        spokes
            .iter()
            .map(|w| WheelSpoke {
                at: self.at(w.at),
                through: self.at(w.through),
                prefers: mapped_path(&w.prefers, &self.spans),
            })
            .collect()
    }

    fn convergence(&self, c: &Convergence) -> Convergence {
        match c {
            Convergence::Converged { note } => Convergence::Converged {
                note: note.as_ref().map(|n| Note {
                    text: n.text,
                    wheel: self.wheel(&n.wheel),
                }),
            },
            Convergence::MultipleStableOutcomes { outcomes } => {
                Convergence::MultipleStableOutcomes {
                    outcomes: outcomes
                        .iter()
                        .map(|o| Outcome {
                            routes: o
                                .routes
                                .iter()
                                .map(|(a, s)| (self.at(*a), mapped_state(s, &self.spans)))
                                .collect(),
                        })
                        .collect(),
                }
            }
            Convergence::NoConvergence { cycle } => Convergence::NoConvergence {
                cycle: self.cycle(cycle),
            },
            Convergence::Unknown { reason } => Convergence::Unknown {
                reason: reason.clone(),
            },
        }
    }

    /// The result of the group `res` with each key changed by `keys`.
    fn group(&self, res: &GroupResult, keys: impl Fn(RouteKey) -> RouteKey) -> GroupResult {
        GroupResult {
            keys: res.keys.iter().map(|&k| keys(k)).collect(),
            convergence: self.convergence(&res.convergence),
            rounds: res.rounds,
            fixed_point: res.fixed_point,
            parts: res
                .parts
                .iter()
                .map(|p| PartResult {
                    forward_cycle: p.forward_cycle.as_ref().map(|c| Box::new(self.cycle(c))),
                    keys: p.keys.iter().map(|&k| keys(k)).collect(),
                    observed: p.observed.iter().map(|&a| self.at(a)).collect(),
                    variables: p.variables,
                    method: p.method,
                    steps: p.steps,
                    outcomes: p.outcomes,
                    convergence: p.convergence,
                })
                .collect(),
            used_observed: res.used_observed,
        }
    }

    /// The events `events` as the events of group `gi`.
    fn events<'e>(&self, events: impl IntoIterator<Item = &'e Event>, gi: usize) -> Vec<Event> {
        events
            .into_iter()
            .map(|e| match e {
                Event::Round { round, changed, .. } => Event::Round {
                    group: gi,
                    round: *round,
                    changed: changed.iter().map(|&a| self.at(a)).collect(),
                },
                Event::Search {
                    outcomes,
                    result,
                    wheels,
                    ..
                } => Event::Search {
                    group: gi,
                    wheels: wheels.iter().map(|w| self.wheel(w)).collect(),
                    outcomes: *outcomes,
                    result: *result,
                },
            })
            .collect()
    }
}

/// The map of the key indices of the group `from` of `net` to the key
/// indices of the group of the same keys at the prefix `to`.
fn key_map(net: &Net<'_>, from: &BTreeSet<RouteKey>, to: PecTarget) -> Vec<(u32, u32)> {
    from.iter()
        .map(|k| (net.key_id(k), net.key_id(&to.key(*k))))
        .collect()
}

#[cfg(test)]
fn same_group_inputs(
    net: &Net<'_>,
    keys: &BTreeSet<RouteKey>,
    base_net: &Net<'_>,
    base: &GroupResult,
) -> bool {
    reusable_with_budget(net, keys, base_net, base, DomainBudget::default())
}

#[cfg(test)]
fn reusable_with_budget(
    net: &Net<'_>,
    keys: &BTreeSet<RouteKey>,
    base_net: &Net<'_>,
    base: &GroupResult,
    budget: DomainBudget,
) -> bool {
    let mut processes = vec![None; net.procs.len()];
    reusable_group(net, keys, base_net, base, budget, &mut processes)
}

/// True if the prefix group `keys` has the same variable set, domains,
/// EVPN route-target metadata, participating processes, links, leaks,
/// originations, seeds, redistributed routes and aggregate dependencies in
/// `net` as in `base_net`, and the collected selection decides nothing in
/// `base`, the result of the group in `base_net`. Only removal of an unused
/// observation from a group with an unqualified uniqueness result can
/// bypass a fresh calculation when the observations differ.
fn reusable_group(
    net: &Net<'_>,
    keys: &BTreeSet<RouteKey>,
    base_net: &Net<'_>,
    base: &GroupResult,
    mut budget: DomainBudget,
    equal_processes: &mut [Option<bool>],
) -> bool {
    if base.used_observed {
        #[cfg(feature = "bgp-metrics")]
        search_metrics::group(keys, "observed_decision");
        return false;
    }
    if keys.iter().any(|k| k.family.is_evpn()) {
        if net.evpn_policy_adds_rt != base_net.evpn_policy_adds_rt {
            return false;
        }
        fn rd_origs<'a>(
            n: &Net<'a>,
            scope: (super::RouteDistinguisher, Family),
        ) -> Option<BTreeSet<(&'a str, &'a str)>> {
            n.rd_originators.get(&scope).map(|set| {
                set.iter()
                    .map(|&i| (n.procs[i].device.as_str(), n.procs[i].vrf.as_str()))
                    .collect()
            })
        }
        for (rd, family) in keys
            .iter()
            .filter_map(|k| Some((k.rd?, RouteKey::unicast(k.prefix).family)))
        {
            if net.unicast_seed_rts.get(&family) != base_net.unicast_seed_rts.get(&family)
                || net.rd_targets.get(&(rd, family)) != base_net.rd_targets.get(&(rd, family))
                || rd_origs(net, (rd, family)) != rd_origs(base_net, (rd, family))
            {
                return false;
            }
        }
    }

    let g = Group::new(net, keys);
    let bg = Group::new(base_net, keys);
    if g.vars.len() != bg.vars.len() {
        #[cfg(feature = "bgp-metrics")]
        search_metrics::group(keys, "domain_size");
        return false;
    }
    // Both nets require unique device and VRF pairs. After identity
    // agrees, every occurrence of this process in another prefix group
    // has the same base counterpart, even if its index changed.
    for v in 0..g.vars.len() {
        if var_id(net, &g, v) != var_id(base_net, &bg, v) {
            #[cfg(feature = "bgp-metrics")]
            search_metrics::group(keys, "variable_order");
            return false;
        }
        let pi = g.vars[v].0;
        let bpi = bg.vars[v].0;
        if !*equal_processes[pi].get_or_insert_with(|| net.procs[pi] == base_net.procs[bpi]) {
            #[cfg(feature = "bgp-metrics")]
            search_metrics::group(keys, "process");
            return false;
        }
    }
    // The candidate sets coexist during comparison. Decline reuse when
    // either expansion would exceed their joint allowance.
    let Ok(dom) = expand_domains(&g, &readers_graph(&g), &mut budget) else {
        #[cfg(feature = "bgp-metrics")]
        search_metrics::group(keys, "expansion_budget");
        return false;
    };
    let Ok(base_dom) = expand_domains(&bg, &readers_graph(&bg), &mut budget) else {
        #[cfg(feature = "bgp-metrics")]
        search_metrics::group(keys, "prior_expansion_budget");
        return false;
    };

    fn var_id<'a>(n: &Net<'a>, grp: &Group<'_, 'a>, v: usize) -> (&'a str, &'a str, RouteKey) {
        let (pi, k) = grp.vars[v];
        let p = n.procs[pi];
        (p.device.as_str(), p.vrf.as_str(), k)
    }
    fn outlinks<'a>(
        n: &Net<'a>,
        grp: &Group<'_, 'a>,
        idx: usize,
    ) -> Vec<(&'a str, &'a str, IpAddr, IpAddr)> {
        let mut list: Vec<_> = grp.outlinks[idx]
            .iter()
            .map(|&l| {
                let link = &n.links[l];
                let to = n.procs[link.to];
                (
                    to.device.as_str(),
                    to.vrf.as_str(),
                    link.from_neighbor,
                    link.to_neighbor,
                )
            })
            .collect();
        list.sort_unstable();
        list
    }
    fn seed_entries<'a>(
        n: &'a Net<'_>,
        grp: &'a Group<'_, '_>,
        idx: usize,
    ) -> impl Iterator<Item = (IpAddr, &'a BgpPath, bool, &'a Offer)> {
        grp.seeds[idx].iter().map(move |(si, offer)| {
            let s = n.seeds[*si];
            (s.neighbor, &s.path, s.received, offer)
        })
    }

    let unique = matches!(base.convergence, Convergence::Converged { note: None })
        && base
            .parts
            .iter()
            .all(|p| p.method == Method::UniquenessCheck && p.observed.is_empty());
    for v in 0..g.vars.len() {
        // Even a marker that does not change the winner can confirm a
        // collected state or change the explanation of a search limit.
        let observed = net.observed.get(&g.vars[v]);
        if observed != base_net.observed.get(&bg.vars[v]) && (!unique || observed.is_some()) {
            #[cfg(feature = "bgp-metrics")]
            search_metrics::group(keys, "observation");
            return false;
        }
        // Variable identities already agree at every position, so
        // predecessor indices are comparable across calculations.
        if dom[v] != base_dom[v]
            || g.contributors[v] != bg.contributors[v]
            || g.suppressors[v] != bg.suppressors[v]
            || g.network[v] != bg.network[v]
            || g.redistributed[v] != bg.redistributed[v]
            || seed_entries(net, &g, v).ne(seed_entries(base_net, &bg, v))
            || g.has_aggregate[v] != bg.has_aggregate[v]
            || outlinks(net, &g, v) != outlinks(base_net, &bg, v)
            || g.inlinks[v].len() != bg.inlinks[v].len()
            || g.inleaks[v].len() != bg.inleaks[v].len()
        {
            #[cfg(feature = "bgp-metrics")]
            search_metrics::group(keys, "candidate_inputs");
            return false;
        }
    }
    // A union of possible paths loses which predecessor produced each
    // offer. Compare transfers in candidate order under both IGP views.
    for v in 0..g.vars.len() {
        for (&(l, w), &(bl, bw)) in g.inlinks[v].iter().zip(&bg.inlinks[v]) {
            let link = &net.links[l];
            let base_link = &base_net.links[bl];
            if w != bw
                || link.from_neighbor != base_link.from_neighbor
                || link.to_neighbor != base_link.to_neighbor
                || budget.visit(dom[w].len()).is_err()
                || dom[w]
                    .iter()
                    .any(|p| g.transfer(l, w, p) != bg.transfer(bl, bw, p))
            {
                #[cfg(feature = "bgp-metrics")]
                search_metrics::group(keys, "transfer");
                return false;
            }
        }
        for (&(l, w), &(bl, bw)) in g.inleaks[v].iter().zip(&bg.inleaks[v]) {
            if w != bw
                || net.leaks[l].kind != base_net.leaks[bl].kind
                || budget.visit(dom[w].len()).is_err()
                || dom[w].iter().any(|p| g.leak(l, w, p) != bg.leak(bl, bw, p))
            {
                #[cfg(feature = "bgp-metrics")]
                search_metrics::group(keys, "leak");
                return false;
            }
        }
    }
    true
}

/// [`compute`] with `limit` steps for the search of each component.
pub fn compute_with_limit(
    input: &BgpInput,
    igp: &dyn IgpView,
    limit: usize,
) -> Result<BgpResult, InputError> {
    let options = ComputeOptions {
        limit,
        ..ComputeOptions::default()
    };
    compute_with(input, igp, &options, None)
}

/// The routes of one group: its own table, or the rows of the group `rep`
/// with the key map `keys` and the span map `spans`.
enum Rows {
    Own(Table),
    Of {
        rep: usize,
        keys: Vec<(u32, u32)>,
        spans: Vec<(SourceSpan, SourceSpan)>,
    },
}

/// The result of one group: the group result, its routes and its events.
type Slot = (GroupResult, Rows, Vec<Event>);

/// Group reports and events are public. Check their positions against
/// the original private table before applying any process or key map.
fn valid_positions(group: &GroupResult, events: &[Event], valid: impl Fn(RouteAt) -> bool) -> bool {
    let wheel = |spokes: &[WheelSpoke]| spokes.iter().all(|w| valid(w.at) && valid(w.through));
    let cycle = |c: &CycleWitness| c.changing.keys().copied().all(&valid);
    let witnesses = match &group.convergence {
        Convergence::Converged { note } => note.as_ref().is_none_or(|n| wheel(&n.wheel)),
        Convergence::NoConvergence { cycle: c } => cycle(c),
        Convergence::MultipleStableOutcomes { outcomes } => outcomes
            .iter()
            .all(|o| o.routes.keys().copied().all(&valid)),
        Convergence::Unknown { .. } => true,
    };
    witnesses
        && group.parts.iter().all(|part| {
            part.observed.iter().copied().all(&valid)
                && part.forward_cycle.as_deref().is_none_or(cycle)
        })
        && events.iter().all(|e| match e {
            Event::Round { changed, .. } => changed.iter().copied().all(&valid),
            Event::Search { wheels, .. } => wheels.iter().all(|w| wheel(w)),
        })
}

fn event_group(e: &Event) -> usize {
    let (Event::Round { group, .. } | Event::Search { group, .. }) = e;
    *group
}

impl BaseBgp<'_> {
    /// Each private key position identifies one table. Verify the public
    /// report against the complete key set before using that table.
    fn prior(&self, keys: &BTreeSet<RouteKey>) -> Option<(usize, &GroupResult)> {
        let routes = &self.result.routes;
        let key = routes.keys.binary_search(keys.first()?).ok()?;
        let i = *routes.table_of.get(key)? as usize;
        let group = self.result.groups.get(i)?;
        (&group.keys == keys).then_some((i, group))
    }

    /// Reconstructing the entire prior network for one isolated prefix
    /// costs more than a forward pass. Keep validation for dense changes
    /// and for groups with a prior search to save. Keep unclassified
    /// groups such as defaults and aggregates on their original path.
    fn validate(&self, units: &[Vec<Member<'_>>], keys: &[BTreeSet<RouteKey>]) -> bool {
        let mut independent = units.iter().filter(|u| u.len() == 1).peekable();
        if independent.peek().is_none() {
            return false;
        }
        #[cfg(feature = "bgp-metrics")]
        if search_metrics::validating_sparse() {
            return true;
        }
        independent.clone().count() >= keys.len().div_ceil(2)
            || independent.any(|u| {
                u[0].1.is_none()
                    || self
                        .prior(&keys[u[0].0])
                        .is_some_and(|(_, g)| g.parts.iter().any(|p| p.steps > 0))
            })
    }
}

/// The slots of the groups of `net` that take the result of their group in
/// `b`, by group.
fn reused(
    net: &Net<'_>,
    groups_keys: &[BTreeSet<RouteKey>],
    b: &BaseBgp<'_>,
    independent: impl Iterator<Item = usize>,
) -> Vec<OnceLock<Slot>> {
    #[cfg(feature = "bgp-metrics")]
    let _validate = search_metrics::phase("validation");
    let mut slots: Vec<OnceLock<Slot>> = (0..groups_keys.len()).map(|_| OnceLock::new()).collect();
    #[cfg(feature = "bgp-metrics")]
    let prior = search_metrics::phase("prior_network");
    let Ok(base_net) = Net::new(b.input, b.igp) else {
        return slots;
    };
    #[cfg(feature = "bgp-metrics")]
    drop(prior);
    let routes = &b.result.routes;
    if routes.keys != base_net.key_list
        || routes.processes.len() != base_net.procs.len()
        || routes
            .processes
            .iter()
            .zip(&base_net.procs)
            .any(|((d, v), p)| *d != p.device || *v != p.vrf)
    {
        return slots;
    }
    let processes = (routes.processes.len() != net.procs.len()
        || routes
            .processes
            .iter()
            .zip(&net.procs)
            .any(|((d, v), p)| *d != p.device || *v != p.vrf))
    .then(|| {
        routes
            .processes
            .iter()
            .map(|(d, v)| {
                net.procs
                    .binary_search_by(|p| (p.device.as_str(), p.vrf.as_str()).cmp(&(d, v)))
                    .ok()
                    .and_then(|i| u32::try_from(i).ok())
                    .unwrap_or(u32::MAX)
            })
            .collect::<Vec<u32>>()
    });
    // Emission follows group order. An edited report may violate it.
    let events = &b.result.events;
    if !events.is_sorted_by_key(event_group) {
        return slots;
    }
    let mut equal_processes = vec![None; net.procs.len()];
    for gi in independent {
        let keys = &groups_keys[gi];
        let Some((bgi, res)) = b.prior(keys) else {
            continue;
        };
        #[cfg(feature = "bgp-metrics")]
        search_metrics::group(keys, "candidate");
        if matches!(&res.convergence, Convergence::Unknown { reason }
            if reason.reason == Reason::ResourceLimit && reason.details.contains(UNEXAMINED))
        {
            continue;
        }
        let Some(t) = routes.tables.get(bgi) else {
            continue;
        };
        // A held unknown has no selected path recording its received
        // binding. Re-evaluate the exact sources of a seeded Type-2 key.
        if !net.received_macs.is_empty()
            && keys.iter().any(|k| net.received_macs.contains_key(k))
            && t.rows
                .iter()
                .any(|(_, s)| matches!(s, RouteState::Unknown(_)))
        {
            continue;
        }
        let owns = |key: u32| {
            routes
                .table_of
                .get(key as usize)
                .is_some_and(|&i| i as usize == bgi)
        };
        let mut changed_keys = Vec::new();
        if !keys.iter().all(|k| {
            let Ok(i) = routes.keys.binary_search(k) else {
                return false;
            };
            let Ok(from) = u32::try_from(i) else {
                return false;
            };
            if !owns(from) {
                return false;
            }
            let to = net.key_id(k);
            if from != to {
                changed_keys.push((from, to));
            }
            true
        }) {
            continue;
        }
        let tail = &events[events.partition_point(|e| event_group(e) < bgi)..];
        let evs = &tail[..tail.partition_point(|e| event_group(e) == bgi)];
        let retained = |at: RouteAt| {
            owns(at.key)
                && (at.process as usize) < routes.processes.len()
                && processes
                    .as_ref()
                    .is_none_or(|m| m[at.process as usize] != u32::MAX)
        };
        if !valid_positions(res, evs, retained)
            || !reusable_group(
                net,
                keys,
                &base_net,
                res,
                DomainBudget::default(),
                &mut equal_processes,
            )
        {
            continue;
        }
        let map = AtMap {
            processes: processes.as_deref(),
            spans: Vec::new(),
            keys: changed_keys,
        };
        let table = if map.processes.is_none() && map.keys.is_empty() {
            t.clone()
        } else {
            let mut rows = Vec::with_capacity(t.rows.len());
            for (i, (at, _)) in t.rows.iter().enumerate() {
                let at = RouteAt {
                    process: at.process,
                    key: t.to_own(at.key),
                };
                if !retained(at) {
                    break;
                }
                rows.push((map.at(at), t.state(i).into_owned()));
            }
            if rows.len() != t.rows.len() {
                continue;
            }
            // The mapping preserves row order.
            Table {
                evidence: t.evidence.clone(),
                ..Table::own(rows)
            }
        };
        slots[gi] = OnceLock::from((
            map.group(res, |k| k),
            Rows::Own(table),
            map.events(evs.iter(), gi),
        ));
    }
    slots
}

/// Sharing unresolved hosts requires a concrete received binding for
/// every unresolved MAC and the same cause at each dependent import.
/// A generic convergence diagnostic alone says nothing about a tunnel.
fn witnessed_tunnel(net: &Net<'_>, table: &Table) -> bool {
    let mut witnesses = BTreeSet::new();
    for (at, row) in table.rows.iter() {
        let RouteState::Unknown(u) = row else {
            continue;
        };
        let key = net.key_list[at.key as usize];
        if key.family == Family::EvpnMacIp {
            if !net
                .received_macs
                .get(&key)
                .and_then(OnceLock::get)
                .is_some_and(|m| m.contains_key(&(at.process as usize)))
            {
                return false;
            }
            witnesses.insert(u);
        }
    }
    !witnesses.is_empty()
        && table.rows.iter().all(|(_, row)| match row {
            RouteState::Selected(_) => true,
            RouteState::Unknown(u) => witnesses.contains(u),
        })
}

/// A pending next hop is a property of the tunnel, not of its individual
/// local hosts. The signature proves identical input to every transfer
/// (including the IGP lookup), with no seed or independent unicast origin.
/// A bounded or cyclic search cannot supply this proof.
fn pending_hosts(res: &GroupResult, t: &Table) -> bool {
    res.fixed_point
        && matches!(
            &res.convergence,
            Convergence::Unknown { reason } if reason.reason == Reason::ConvergenceNotDetermined
        )
        && !t
            .evidence
            .as_ref()
            .is_some_and(|e| e.values().any(|v| matches!(v, RowEvidence::StepLimit)))
        && res.parts.iter().all(|p| {
            p.outcomes > 0
                && p.forward_cycle.is_none()
                && !matches!(p.method, Method::StepLimit | Method::ResourceLimit)
        })
}

/// Never translate a diagnostic by replacing a prefix inside its text.
fn shareable(res: &GroupResult, rows: &Rows, target: PecTarget) -> bool {
    let Rows::Own(t) = rows else {
        return false;
    };
    let text = target.prefix.to_string();
    let has_macs = res.keys.iter().any(|k| k.family == Family::EvpnMacIp);
    let pending = target.host_only && pending_hosts(res, t);
    if has_macs
        && !pending
        && (!res.fixed_point || !matches!(res.convergence, Convergence::Converged { .. }))
    {
        return false;
    }
    (pending || !matches!(res.convergence, Convergence::Unknown { .. }))
        && !res.forward_cycles().any(|cycle| {
            cycle.changing.values().flatten().any(
                |b| matches!(b,BestPath::Unknown(u) if u.details.iter().any(|d|d.contains(&text))),
            )
        })
        && !format!("{:?}", res.convergence).contains(&text)
        && t.rows.iter().all(|(_, s)| match s {
            RouteState::Selected(_) => true,
            RouteState::Unknown(u) => {
                let per_tunnel = pending
                    && matches!(
                        u.reason,
                        Reason::NextHopNotResolved | Reason::ConvergenceNotDetermined
                    );
                (per_tunnel || (!has_macs && !matches!(u.reason, Reason::ConvergenceNotDetermined)))
                    && !u.details.iter().any(|d| d.contains(&text))
            }
        })
}

/// [`compute_with`]. With `classes` false, each group runs alone.
fn compute_classes(
    input: &BgpInput,
    igp: &dyn IgpView,
    options: &ComputeOptions,
    base: Option<&BaseBgp<'_>>,
    classes: bool,
) -> Result<BgpResult, InputError> {
    compute_with_workers(input, igp, options, base, classes, || {
        std::thread::available_parallelism().map_or(1, |n| n.get())
    })
}

// At most eight simultaneous domain closures per calculation, including
// the calling thread. Each has a separate logical byte allowance.
const MAX_GROUP_WORKERS: usize = 8;

fn worker_count(units: usize, workers: impl FnOnce() -> usize) -> usize {
    #[cfg(feature = "bgp-metrics")]
    if let Some(count) = search_metrics::schedule(units) {
        return count;
    }
    if units >= 4 {
        workers().clamp(1, MAX_GROUP_WORKERS).min(units)
    } else {
        1
    }
}

mod admission;
use admission::{Member, UNEXAMINED, admit_group, plan_groups};

// Use the same holder and reachability restrictions as Group::new without
// building its links, offers or domains. An unexamined group cannot supply
// a withdrawal or a winner, even if a held table has a definite answer.
fn unexamined(net: &Net<'_>, keys: &BTreeSet<RouteKey>) -> Result<Slot, InputError> {
    let reason = Unknown::new(Reason::ResourceLimit, UNEXAMINED);
    let reached = net.reached(keys);
    let mut rows = Vec::new();
    for key in keys {
        let id = net.key_id(key);
        for i in net.holders(key) {
            if reached[i] {
                rows.try_reserve(1)
                    .map_err(|_| InputError::TableAllocation)?;
                let at = RouteAt {
                    process: u32::try_from(i).map_err(|_| InputError::IndexLimit)?,
                    key: id,
                };
                rows.push((at, RouteState::Unknown(reason.clone())));
            }
        }
    }
    rows.sort_unstable_by_key(|(at, _)| *at);
    let part = PartResult {
        keys: keys.clone(),
        forward_cycle: None,
        variables: rows.len(),
        method: Method::ResourceLimit,
        steps: 0,
        outcomes: 0,
        convergence: ConvergenceKind::Unknown,
        observed: BTreeSet::new(),
    };
    Ok((
        GroupResult {
            keys: keys.clone(),
            convergence: Convergence::Unknown { reason },
            rounds: 0,
            fixed_point: false,
            parts: vec![part],
            used_observed: false,
        },
        Rows::Own(Table::own(rows)),
        Vec::new(),
    ))
}

fn compute_with_workers(
    input: &BgpInput,
    igp: &dyn IgpView,
    options: &ComputeOptions,
    base: Option<&BaseBgp<'_>>,
    classes: bool,
    workers: impl FnOnce() -> usize,
) -> Result<BgpResult, InputError> {
    compute_admitted(
        input,
        igp,
        options,
        base,
        classes,
        workers,
        WorkBudget::default(),
    )
}

/// Admission for one routing pass, including recursive next-hop retries,
/// redistribution rounds and the final cycle calculation. Each key and
/// its logical queue storage count again on every round, even on a hit.
#[derive(Default)]
pub struct RoundBudget(WorkBudget<false>, Option<InputError>);

mod underlay;

impl RoundBudget {
    /// A complete result cannot be represented, even with rejected groups.
    /// No later round can certify forwarding without this transition.
    pub fn storage_error(&self) -> Option<&InputError> {
        self.1.as_ref()
    }

    /// Whether a second solve of these groups fits without displacing any
    /// prefix. Only the subsequent solve consumes the allowance.
    pub fn can_repeat(&self, result: &BgpResult) -> bool {
        Self(self.0.clone(), None).admit_cached(result)
    }

    /// A failed replay must leave the entire allowance for a fresh solve.
    pub fn admit_cached(&mut self, result: &BgpResult) -> bool {
        let mut trial = self.0.clone();
        for group in &result.groups {
            if matches!(&group.convergence, Convergence::Unknown { reason }
                if reason.reason == Reason::ResourceLimit && reason.details.contains(UNEXAMINED))
                || !admit_group(group.keys.len(), &mut trial)
            {
                return false;
            }
        }
        self.0 = trial;
        true
    }

    pub fn compute(
        &mut self,
        input: &BgpInput,
        igp: &dyn IgpView,
        options: &ComputeOptions,
        base: Option<&BaseBgp<'_>>,
    ) -> Result<BgpResult, InputError> {
        if let Some(error) = &self.1 {
            return Err(error.clone());
        }
        let result = compute_round(
            input,
            igp,
            options,
            base,
            true,
            || std::thread::available_parallelism().map_or(1, |n| n.get()),
            &mut self.0,
        );
        if let Err(
            e @ (InputError::ResultLimit | InputError::TableAllocation | InputError::IndexLimit),
        ) = &result
        {
            self.1 = Some(e.clone());
        }
        result
    }
}

fn compute_admitted(
    input: &BgpInput,
    igp: &dyn IgpView,
    options: &ComputeOptions,
    base: Option<&BaseBgp<'_>>,
    classes: bool,
    workers: impl FnOnce() -> usize,
    mut jobs: WorkBudget<false>,
) -> Result<BgpResult, InputError> {
    compute_round(input, igp, options, base, classes, workers, &mut jobs)
}

fn compute_round(
    input: &BgpInput,
    igp: &dyn IgpView,
    options: &ComputeOptions,
    base: Option<&BaseBgp<'_>>,
    classes: bool,
    workers: impl FnOnce() -> usize,
    jobs: &mut WorkBudget<false>,
) -> Result<BgpResult, InputError> {
    #[cfg(feature = "bgp-metrics")]
    let grouping = search_metrics::phase("grouping");
    let (net, groups_keys, admitted) = plan_groups(input, igp, jobs)?;
    let total = groups_keys.len();
    // When the previous calculation had no shared tables, compare its
    // groups first. Classifying them all again would repeat IGP and
    // policy reads and retain signatures even for unchanged groups.
    let base = base.filter(|b| b.result.routes.options == *options);
    let prefilled = base
        .filter(|b| b.result.routes.tables.iter().all(|t| t.keys.is_empty()))
        .map(|b| reused(&net, &groups_keys, b, (0..total).filter(|&i| admitted[i])));
    // Classification can save a search only for two or more groups.
    // Keep the independent calculation free of signature reads.
    let classify = classes
        && total > 1
        && prefilled
            .as_ref()
            .is_none_or(|slots| slots.iter().any(|slot| slot.get().is_none()));
    let mut allowance = ClassBudget::default();
    let matchers = classify
        .then(|| class_matchers(&net, &mut allowance))
        .flatten();
    let mut pec_map: BTreeMap<PecSig, Vec<Member<'_>>> = BTreeMap::new();
    let mut work_units: Vec<Vec<Member<'_>>> = Vec::new();
    for (gi, keys) in groups_keys.iter().enumerate() {
        rsim_core::work::tick();
        if !admitted[gi]
            || prefilled
                .as_ref()
                .is_some_and(|slots| slots[gi].get().is_some())
        {
            continue;
        }
        match matchers
            .as_ref()
            .and_then(|(lists, checks)| pec_signature(&net, keys, lists, *checks, &mut allowance))
        {
            Some((target, sig, spans)) => {
                pec_map
                    .entry(sig)
                    .or_default()
                    .push((gi, Some((target, spans))));
            }
            None => {
                work_units.push(vec![(gi, None)]);
            }
        }
    }
    let fixed = if pec_map.values().any(|unit| unit.len() > 1) {
        prefix_free_spans(&net)
    } else {
        BTreeSet::new()
    };
    work_units.extend(pec_map.into_values());
    #[cfg(feature = "bgp-metrics")]
    drop(grouping);

    // Comparing two domains for each class member can cost more than
    // solving one fresh representative. Reuse held tables only for
    // independent groups. A fresh representative also keeps span and
    // key translation to a single step.
    let slots: Vec<OnceLock<Slot>> = match (prefilled, base) {
        (Some(slots), _) => slots,
        (None, Some(b)) if b.validate(&work_units, &groups_keys) => {
            let independent = work_units.iter().filter_map(|unit| match unit.as_slice() {
                [(gi, _)] => Some(*gi),
                _ => None,
            });
            let slots = reused(&net, &groups_keys, b, independent);
            work_units.retain(|unit| slots[unit[0].0].get().is_none());
            slots
        }
        _ => (0..total).map(|_| OnceLock::new()).collect(),
    };

    let from_base: Vec<bool> = slots.iter().map(|slot| slot.get().is_some()).collect();
    for (gi, allowed) in admitted.into_iter().enumerate() {
        rsim_core::work::tick();
        #[cfg(feature = "bgp-metrics")]
        search_metrics::group(
            &groups_keys[gi],
            if !allowed {
                "rejected"
            } else if from_base[gi] {
                "reused"
            } else {
                "fresh"
            },
        );
        if !allowed {
            assert!(slots[gi].set(unexamined(&net, &groups_keys[gi])?).is_ok());
        }
    }
    let interner = std::sync::Mutex::new(Interner::default());
    let run = |gi: usize| -> Slot {
        let mut ev = Vec::new();
        let mut evidence = BTreeSet::new();
        let (r, rs) = solve_group_recording(
            &net,
            gi,
            &groups_keys[gi],
            options,
            &mut ev,
            (
                PROBE_LIMIT,
                DomainBudget::default(),
                DOMAIN_BYTES,
                &mut evidence,
            ),
            #[cfg(test)]
            (|_: &mut [Option<BestPath>]| {}, |_: &[Outcome]| {}),
        );
        let mut rows: Vec<(RouteAt, RouteState)> = rs.into_iter().collect();
        interner
            .lock()
            .expect("no thread panics while it holds the interner")
            .rows(&mut rows);
        let mut table = Table::own(rows);
        if !evidence.is_empty() {
            // The final rows and the evidence use the same RouteAt order.
            let mut rows = table.rows.iter().enumerate();
            let positions = evidence
                .into_iter()
                .map(|(at, e)| {
                    let (i, _) = rows
                        .find(|(_, (a, _))| *a == at)
                        .expect("evidence of a final row");
                    (i, e)
                })
                .collect();
            table.evidence = Some(Arc::new(positions));
        }
        (r, Rows::Own(table), ev)
    };
    // Every group has one writer. Publish straight to its final position
    // so workers need no private list of completed groups.
    let publish = |gi: usize, slot| {
        assert!(slots[gi].set(slot).is_ok(), "a prefix group ran twice");
    };
    let solve_unit = |unit: &[Member<'_>]| {
        let (rep_gi, rep_class) = &unit[0];
        let rep_gi = *rep_gi;
        let (rep_res, rep_rows, rep_events) = run(rep_gi);
        let reusable = unit.len() > 1
            && (!matches!(rep_res.convergence, Convergence::Unknown { .. })
                || matches!(&rep_rows, Rows::Own(t) if witnessed_tunnel(&net,t)))
            && rep_class
                .as_ref()
                .is_some_and(|(p, _)| shareable(&rep_res, &rep_rows, *p));
        for (gi, class) in &unit[1..] {
            let gi = *gi;
            let shared = reusable
                .then_some(())
                .and(rep_class.as_ref().zip(class.as_ref()))
                .and_then(|((_, from), (to, spans))| {
                    span_map(from, spans, &fixed, to.binding.is_some()).map(|m| (*to, m))
                });
            let Some((to, spans)) = shared else {
                publish(gi, run(gi));
                continue;
            };
            let map = AtMap {
                processes: None,
                keys: key_map(&net, &groups_keys[rep_gi], to),
                spans,
            };
            // The mapping of a shared host also applies to the actual
            // receiver's pre-resolution attributes, including its spans.
            if let Some(key) = groups_keys[rep_gi]
                .iter()
                .find(|k| k.family == Family::EvpnMacIp)
                && let Some(sources) = net.received_macs.get(key).and_then(OnceLock::get)
                && !sources.is_empty()
            {
                let slot = &net.received_macs[&to.key(*key)];
                let remapped = sources
                    .iter()
                    .map(|(&pi, bindings)| {
                        let entries = bindings
                            .iter()
                            .map(|(binding, spans)| {
                                let spans = spans
                                    .iter()
                                    .map(|s| {
                                        map.spans
                                            .binary_search_by(|(from, _)| from.cmp(s))
                                            .map_or_else(|_| s.clone(), |i| map.spans[i].1.clone())
                                    })
                                    .collect();
                                (binding.clone(), spans)
                            })
                            .collect();
                        (pi, entries)
                    })
                    .collect();
                assert!(slot.set(remapped).is_ok(), "duplicate receiver evidence");
            }
            let res = map.group(&rep_res, |k| to.key(k));
            let events = map.events(&rep_events, gi);
            publish(
                gi,
                (
                    res,
                    Rows::Of {
                        rep: rep_gi,
                        keys: map.keys,
                        spans: map.spans,
                    },
                    events,
                ),
            );
        }
        publish(rep_gi, (rep_res, rep_rows, rep_events));
    };

    #[cfg(feature = "bgp-metrics")]
    let solving = search_metrics::phase("solving");
    let num_threads = worker_count(work_units.len(), workers);
    if num_threads == 1 {
        for unit in &work_units {
            rsim_core::work::tick();
            solve_unit(unit);
        }
    } else {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let next = AtomicUsize::new(0);
        let stop = rsim_core::work::Stop::current();
        let work = || {
            stop.run(|| {
                while let Some(unit) = work_units.get(next.fetch_add(1, Ordering::Relaxed)) {
                    rsim_core::work::check();
                    solve_unit(unit);
                }
            })
        };
        let stopped = std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for _ in 1..num_threads {
                match std::thread::Builder::new().spawn_scoped(scope, work) {
                    Ok(handle) => workers.push(handle),
                    Err(_) => break,
                }
            }
            let mut stopped = work().is_err();
            for worker in workers {
                stopped |= worker
                    .join()
                    .unwrap_or_else(|e| std::panic::resume_unwind(e))
                    .is_err();
            }
            stopped
        });
        if stopped {
            rsim_core::work::check();
        }
    }
    drop(work_units);
    #[cfg(feature = "bgp-metrics")]
    drop(solving);
    #[cfg(feature = "bgp-metrics")]
    let _transfer = search_metrics::phase("evidence_transfer");

    let mut table_of = vec![u32::MAX; net.key_list.len()];
    let mut groups = Vec::with_capacity(total);
    let mut events = Vec::new();
    let mut attrs = interner
        .into_inner()
        .expect("no thread panics while it holds the interner");
    let mut rows: Vec<Rows> = Vec::with_capacity(total);
    for (gi, slot) in slots.into_iter().enumerate() {
        let (r, mut t, ev) = slot.into_inner().expect("every prefix group ran");
        for k in &groups_keys[gi] {
            table_of[net.key_id(k) as usize] =
                u32::try_from(gi).map_err(|_| InputError::IndexLimit)?;
        }
        if let Rows::Own(table) = &t {
            check_table_size::<(RouteAt, RouteState)>(table.rows.len())?;
        }
        if from_base[gi]
            && let Rows::Own(t) = &mut t
            && let Some(rs) = Arc::get_mut(&mut t.rows)
        {
            attrs.rows(rs);
        }
        rows.push(t);
        groups.push(r);
        events.extend(ev);
    }
    let mut tables: Vec<Table> = Vec::with_capacity(total);
    for r in &rows {
        tables.push(match r {
            Rows::Own(t) => t.clone(),
            Rows::Of { rep, keys, spans } => {
                let Rows::Own(t) = &rows[*rep] else {
                    unreachable!("a class shares the rows of its first group");
                };
                Table {
                    rows: t.rows.clone(),
                    evidence: t.evidence.clone(),
                    keys: keys.clone(),
                    spans: (!spans.is_empty()).then(|| Arc::new(spans.clone())),
                }
            }
        });
    }
    drop(rows);
    let worst = groups
        .iter()
        .map(|g| g.convergence.kind())
        .max()
        .unwrap_or(ConvergenceKind::Converged);
    let affected = groups
        .iter()
        .filter(|g| g.convergence.kind() != ConvergenceKind::Converged)
        .flat_map(|g| g.keys.iter().copied())
        .collect();
    let mut routes = Routes {
        options: *options,
        processes: net
            .procs
            .iter()
            .map(|p| (p.device.clone(), p.vrf.clone()))
            .collect(),
        keys: net.key_list.clone(),
        table_of,
        tables,
        mac_sources: BTreeMap::new(),
    };
    for (key, slot) in net.received_macs {
        let Some(sources) = slot.into_inner() else {
            continue;
        };
        for (i, source) in sources {
            let p = net.procs[i];
            if let Some(at) = routes.at(&p.device, &p.vrf, &key) {
                routes.mac_sources.insert(at, source);
            }
        }
    }
    for (si, source) in net.mac_sources {
        let Some(source) = source.into_inner() else {
            continue;
        };
        let seed = net.seeds[si];
        let Some(at) = routes.at(&seed.device, &seed.vrf, &seed.key) else {
            continue;
        };
        if matches!(routes.get(at).as_deref(), Some(RouteState::Unknown(_))) {
            routes
                .mac_sources
                .entry(at)
                .or_default()
                .entry((source.vni, source.targets))
                .or_default()
                .extend(source.spans);
        }
    }
    Ok(BgpResult {
        routes,
        groups,
        events,
        worst,
        affected,
    })
}

/// The shared selections, paths and attributes of the routes of a result,
/// 1 value of each.
#[derive(Default)]
struct Interner {
    attrs: BTreeSet<Arc<BgpAttr>>,
    paths: BTreeSet<Arc<BgpPath>>,
    selections: BTreeSet<Arc<Selection>>,
}

impl Interner {
    fn path(&mut self, p: &mut Arc<BgpPath>) {
        if let Some(held) = self.paths.get(p) {
            *p = held.clone();
            return;
        }
        match self.attrs.get(&p.attr) {
            Some(a) if !Arc::ptr_eq(a, &p.attr) => Arc::make_mut(p).attr = a.clone(),
            Some(_) => {}
            None => {
                self.attrs.insert(p.attr.clone());
            }
        }
        self.paths.insert(p.clone());
    }

    fn selection(&mut self, sel: &mut Arc<Selection>) {
        if let Some(held) = self.selections.get(sel) {
            *sel = held.clone();
            return;
        }
        let s = Arc::make_mut(sel);
        self.path(&mut s.best);
        for p in &mut s.others {
            self.path(p);
        }
        self.selections.insert(sel.clone());
    }

    fn rows(&mut self, rows: &mut [(RouteAt, RouteState)]) {
        for (_, s) in rows {
            if let RouteState::Selected(sel) = s {
                self.selection(sel);
            }
        }
    }
}

type MacSources = super::propagate::MacSources;

mod installation;
pub use installation::{
    Installation, OverlayCandidate, RemoteMac, install_candidates, installation,
    overlay_candidates, remote_macs,
};

#[cfg(test)]
mod tests {
    mod accounting;
    mod admission;
    mod classification;
    mod effects;
    mod evpn_classes;
    mod reuse;
    mod stable_effects;
    mod underlay;
    mod witness_budget;

    use std::net::Ipv4Addr;

    use super::*;
    use crate::bgp::lists::{CommunityLine, CommunityList, CommunityTerm};
    use crate::bgp::policy::{Clause, MatchTerm, NextHopSet, PolicyBody, RoutePolicy, SetAction};
    use crate::bgp::process::Neighbor;
    use crate::bgp::propagate::{Observed, Resolution, Seed};
    use crate::bgp::session::{Session, SessionEnd};
    use crate::bgp::{AdminValue, AsPath, Asn, Community, DEFAULT_VRF, Peer, RouteDistinguisher};

    struct FlatIgp;

    impl IgpView for FlatIgp {
        fn resolve(&self, _: &str, _: &str, _: IpAddr) -> Resolution {
            Resolution::Resolved { cost: 1 }
        }

        fn network_route(
            &self,
            _: &str,
            _: &str,
            _: Prefix,
        ) -> super::super::propagate::NetworkRoute {
            super::super::propagate::NetworkRoute::Present { metric: Some(0) }
        }
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(v4(a, b, c, d))
    }

    #[test]
    fn pruning_across_neighbour_ases_uses_the_effective_med() {
        let mut p = BgpProcess::new(
            "r1",
            DEFAULT_VRF,
            Some(Platform::Iosxr),
            Asn(65000),
            v4(10, 0, 0, 1),
        );
        let candidate = |id: u8, asn, med| {
            let addr = ip4(192, 0, 2, id);
            let peer = Peer {
                address: Some(addr),
                router_id: Some(v4(10, 0, 0, id)),
                asn: Asn(asn),
                kind: SessionKind::Ebgp,
            };
            let mut path = BgpPath::new(peer, Some(addr), AsPath::sequence(&[asn]));
            path.med = med;
            let i = usize::from(id);
            (
                Some(i),
                Cand {
                    source: Source::Link(i),
                    offer: Ok(path),
                },
            )
        };
        let paths = |med| {
            [
                candidate(2, 65001, None),
                candidate(3, 65001, Some(med)),
                candidate(4, 65002, Some(med)),
            ]
        };
        assert!(var_order_transitive(&p, &paths(0)));
        assert!(!var_order_transitive(&p, &paths(11)));
        p.options.missing_as_worst = Some(true);
        assert!(!var_order_transitive(&p, &paths(0)));
        assert!(var_order_transitive(&p, &paths(u32::MAX)));
    }

    /// r1, r2 and r3 in a chain of eBGP sessions. r1 originates each prefix
    /// of `prefixes` with a `network` statement with the spans `spans`.
    fn chain(prefixes: &[(&str, Vec<SourceSpan>)]) -> BgpInput {
        let mut procs = Vec::new();
        for i in 1..=3u8 {
            let mut p = BgpProcess::new(
                format!("r{i}"),
                DEFAULT_VRF,
                Some(Platform::Iosxe),
                Asn(65000 + u32::from(i)),
                v4(10, 255, 0, i),
            );
            let mut peer = |addr: u8, local: u8, asn: u32| {
                let mut n = Neighbor::new(ip4(192, 0, 2, addr), Asn(asn));
                n.local_address = Some(ip4(192, 0, 2, local));
                n.subnet = crate::bgp::PeerSubnet::Unconnected;
                n.activated = [Family::Ipv4Unicast].into();
                p.neighbors.insert(ip4(192, 0, 2, addr), n);
            };
            if i > 1 {
                peer(2 * i - 3, 2 * i - 2, 65000 + u32::from(i) - 1);
            }
            if i < 3 {
                peer(2 * i, 2 * i - 1, 65000 + u32::from(i) + 1);
            }
            procs.push(p);
        }
        for (prefix, spans) in prefixes {
            procs[0].networks.push(crate::bgp::process::Network {
                key: RouteKey::unicast(prefix.parse().unwrap()),
                policy: None,
                spans: spans.clone(),
            });
        }
        let end = |d: &str, n: IpAddr| SessionEnd {
            device: d.to_string(),
            vrf: DEFAULT_VRF.to_string(),
            neighbor: n,
        };
        BgpInput {
            processes: procs,
            sessions: vec![
                Session {
                    a: end("r1", ip4(192, 0, 2, 2)),
                    b: end("r2", ip4(192, 0, 2, 1)),
                },
                Session {
                    a: end("r2", ip4(192, 0, 2, 4)),
                    b: end("r3", ip4(192, 0, 2, 3)),
                },
            ],
            ..BgpInput::default()
        }
    }

    /// The routes of `r` with their states.
    fn rows(r: &BgpResult) -> Vec<(RouteAt, RouteState)> {
        r.routes.iter().map(|(a, s)| (a, s.into_owned())).collect()
    }

    /// The result with the classes and the result with each group alone.
    fn with_and_without_classes(input: &BgpInput) -> (BgpResult, BgpResult) {
        let options = ComputeOptions {
            round_events: true,
            ..ComputeOptions::default()
        };
        (
            compute_classes(input, &FlatIgp, &options, None, true).unwrap(),
            compute_classes(input, &FlatIgp, &options, None, false).unwrap(),
        )
    }

    #[test]
    fn held_classes_match_individual_groups_through_withdrawal_and_reindexing() {
        let span = |i| vec![SourceSpan::new("origins", i, i)];
        let mut original = chain(&[
            ("0.0.0.0/0", span(1)),
            ("192.0.2.0/25", span(2)),
            ("192.0.2.128/25", span(3)),
            ("198.51.100.0/24", span(4)),
            ("203.0.113.0/24", span(5)),
        ]);
        original.processes[0]
            .aggregates
            .push(crate::bgp::Aggregate {
                key: RouteKey::unicast("192.0.2.0/24".parse().unwrap()),
                summary_only: true,
                as_set: true,
                spans: span(6),
            });
        let mut withdrawn = original.clone();
        withdrawn.processes[0].networks.drain(1..3);
        let mut changed = original.clone();
        changed.processes[0].aggregates[0].summary_only = false;
        changed.processes[0].networks[3].spans = span(9);
        let mut reindexed = original.clone();
        reindexed.processes.reverse();
        reindexed.sessions.reverse();
        reindexed.processes[2].networks.reverse();
        let mut missing = original.clone();
        missing.processes[0].networks[4].policy = Some("missing".into());
        for round_events in [false, true] {
            let options = ComputeOptions {
                round_events,
                ..ComputeOptions::default()
            };
            for (from, to) in [
                (&original, &withdrawn),
                (&withdrawn, &original),
                (&original, &changed),
                (&changed, &reindexed),
                (&reindexed, &missing),
                (&missing, &original),
            ] {
                let prior = compute_classes(from, &FlatIgp, &options, None, true).unwrap();
                let base = BaseBgp {
                    input: from,
                    igp: &FlatIgp,
                    result: &prior,
                };
                let expected =
                    compute_with_workers(to, &FlatIgp, &options, None, false, || 1).unwrap();
                for workers in [1, 4] {
                    for held in [None, Some(&base)] {
                        let got =
                            compute_with_workers(to, &FlatIgp, &options, held, true, || workers)
                                .unwrap();
                        assert_eq!(rows(&got), rows(&expected));
                        assert_eq!(got, expected);
                        assert_eq!(
                            install_candidates(&got, &to.processes),
                            install_candidates(&expected, &to.processes)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn ordered_iteration_matches_individual_lookups_across_shared_tables() {
        let span = |i| vec![SourceSpan::new("origins", i, i)];
        let input = chain(&[
            ("203.0.113.0/24", span(1)),
            ("192.0.2.0/24", span(2)),
            ("198.51.100.0/24", span(3)),
        ]);
        let (shared, separate) = with_and_without_classes(&input);
        for r in [&shared, &separate] {
            let mut expected = Vec::new();
            for (device, vrf) in r.routes.processes() {
                for key in r.routes.keys() {
                    if let Some(state) = r.routes.route(device, vrf, key) {
                        expected.push((r.routes.at(device, vrf, key).unwrap(), state.into_owned()));
                    }
                }
            }
            assert!(!expected.is_empty());
            assert_eq!(rows(r), expected);
        }
        assert_eq!(rows(&shared), rows(&separate));
        assert_eq!(Routes::default().iter().count(), 0);
    }

    fn a_broken_shared_key_cannot_look_like_a_withdrawal() {
        let input = chain(&[("192.0.2.0/24", vec![]), ("203.0.113.0/24", vec![])]);
        let mut routes = compute(&input, &FlatIgp).unwrap().routes;
        let at = routes.iter().next().unwrap().0;
        let index = routes.table_of[at.key as usize] as usize;
        routes.tables[index].keys = vec![(u32::MAX, at.key)];
        assert!(matches!(routes.resolve(at), Err(RouteIndexError::Table)));
    }

    #[test]
    fn raw_route_metadata_checks_both_indices_and_the_owning_table() {
        crate::cases::check!(
            raw_route_metadata_checks_both_indices_and_the_owning_table_case,
            a_broken_shared_key_cannot_look_like_a_withdrawal,
        );
    }

    fn raw_route_metadata_checks_both_indices_and_the_owning_table_case() {
        let mut result = compute(&chain(&[("203.0.113.0/24", vec![])]), &FlatIgp).unwrap();
        let routes = &mut result.routes;
        assert_eq!(routes.iter().count(), routes.len());
        assert_eq!(routes.iter_resolved().count(), routes.len());
        for ((at, state), (position, bound)) in routes.iter().zip(routes.iter_resolved()) {
            assert_eq!(position.indices(), at);
            assert_eq!(routes.device(at), Ok(position.device()));
            assert_eq!(routes.vrf(at), Ok(position.vrf()));
            assert_eq!(routes.key(at), Ok(position.key()));
            assert_eq!(state, bound);
            assert_eq!(position.state(), Some(bound));
        }
        let check = |routes: &Routes, at, error| {
            assert_eq!(routes.device(at), Err(error));
            assert_eq!(routes.vrf(at), Err(error));
            assert_eq!(routes.key(at), Err(error));
        };
        let at = routes.iter().next().unwrap().0;
        for process in [routes.processes.len() as u32, u32::MAX] {
            check(routes, RouteAt { process, ..at }, RouteIndexError::Process);
        }
        for key in [routes.keys.len() as u32, u32::MAX] {
            check(routes, RouteAt { key, ..at }, RouteIndexError::Key);
        }
        routes.table_of[at.key as usize] = u32::MAX;
        check(routes, at, RouteIndexError::Table);
    }

    #[test]
    fn route_lookup_checks_missing_tables_and_remaps_by_identity() {
        let prefix = "203.0.113.0/24";
        let before = compute(&chain(&[(prefix, vec![])]), &FlatIgp).unwrap();
        let key = RouteKey::unicast(prefix.parse().unwrap());
        let at = before.routes.at("r1", DEFAULT_VRF, &key).unwrap();
        let mut after = compute(
            &chain(&[("192.0.2.0/24", vec![]), (prefix, vec![])]),
            &FlatIgp,
        )
        .unwrap();
        let moved = after.routes.translate(&before.routes, at).unwrap();
        assert_ne!(at, moved);
        assert_eq!(after.routes.key(moved).unwrap(), key);
        let invalid = RouteAt {
            process: u32::MAX,
            key: at.key,
        };
        assert!(after.routes.translate(&before.routes, invalid).is_none());
        assert!(before.routes.get(invalid).is_none());
        after.routes.table_of[moved.key as usize] = u32::MAX;
        assert!(after.routes.get(moved).is_none());
    }

    #[test]
    fn domain_accounting_charges_the_peer_witness_and_its_wire_path() {
        use crate::bgp::{AsPath, ExportWitness};
        let input = tie(&[("203.0.113.0/24", ip4(192, 0, 2, 1))]);
        let seed = &input.seeds[0];
        let mut path = seed.path.clone();
        let mut baseline = DomainBudget::default();
        baseline.path(&path).unwrap();
        let bare = DomainBudget::default().bytes - baseline.bytes;
        let session = chain(&[]).sessions.remove(0);
        let strings = [&session.a, &session.b]
            .iter()
            .map(|end| end.device.len() + end.vrf.len())
            .sum::<usize>();
        path.export_witness = Some(std::sync::Arc::new(ExportWitness {
            source: seed.neighbor,
            key: seed.key,
            sender: session.a,
            receiver: session.b,
            receiver_as: crate::bgp::Asn(65002),
            wire_path: AsPath::sequence(&[65001, 64500]),
        }));
        let cost = bare
            + size_of::<ExportWitness>()
            + strings
            + size_of::<crate::bgp::AsSegment>()
            + 2 * size_of::<crate::bgp::Asn>();
        for bytes in [cost - 1, cost] {
            let mut budget = DomainBudget {
                bytes,
                ..Default::default()
            };
            assert_eq!(budget.path(&path).is_ok(), bytes == cost);
        }
    }

    #[test]
    fn domain_accounting_rejects_the_first_excess_visit_or_byte() {
        let mut budget = DomainBudget {
            visits: 3,
            bytes: 12,
        };
        budget.visit(2).unwrap();
        budget.visit(1).unwrap();
        assert!(budget.visit(1).is_err());
        assert!(budget.charge(usize::MAX, 2).is_err());
        budget.charge(11, 1).unwrap();
        budget.charge(1, 1).unwrap();
        assert!(budget.charge(1, 1).is_err());
        let mut remaining = 3;
        charge_round(&mut remaining, 2).unwrap();
        charge_round(&mut remaining, 1).unwrap();
        assert!(charge_round(&mut remaining, 1).is_err());
    }

    #[test]
    fn completed_export_uses_the_cause_of_the_simultaneous_decision() {
        // At grounding the other source has not settled. Its provisional
        // cause cannot label the export of the completed selection.
        let mut input = tie(&[("203.0.113.0/24", ip4(192, 0, 2, 1))]);
        input.observed.clear();
        let mut link = chain(&[]);
        let mut sender = link.processes.remove(0);
        sender.neighbors.append(&mut input.processes[0].neighbors);
        input.processes = vec![sender, link.processes.remove(0)];
        input.sessions.push(link.sessions.remove(0));
        input.seeds[1].path.attributes_collected = false;
        let net = Net::new(&input, &FlatIgp).unwrap();
        let g = Group::new(&net, &BTreeSet::from([input.seeds[0].key]));
        let picks = [
            BestPath::Unknown(Unknown::new(Reason::SelectionNotKnown, "unsettled")),
            BestPath::None,
        ];
        let choice = g.choice(0, &picks);
        let Choice::Unknown(cause) = choice else {
            panic!("the unread exit can change the choice")
        };
        assert_eq!(cause.reason, Reason::PathAttributesNotCollected);
        let expected = vec![BestPath::Unknown(cause.clone())];
        let mut invalid = BTreeSet::new();
        let (all, rows) = outcome_where(&g, &picks, &mut invalid, |v| v == 0);
        assert!(invalid.is_empty());
        assert_eq!(rows[&route_at(&g, 0)], RouteState::Unknown(cause));
        assert_eq!(all[0].1, expected);
        let part = outcome_key_part(
            &g,
            &[0],
            &BTreeMap::from([(0, 0)]),
            &[None, Some(BestPath::None)],
            &picks[..1],
        )
        .unwrap();
        assert_eq!(part, all);
    }

    /// With every subset of origins on a three-router line the nearest
    /// origin wins. At the middle router either equidistant origin is
    /// stable unless an observation selects one. Every projection of a
    /// stable assignment must survive partial evaluation.
    #[test]
    fn pruning_preserves_every_completion_of_the_line_reference() {
        let prefix = "203.0.113.0/24";
        let key = RouteKey::unicast(prefix.parse().unwrap());
        for mask in 0..8usize {
            for mark in [None, Some(1), Some(4), Some(9)] {
                let mut input = chain(&[(prefix, vec![])]);
                let network = input.processes[0].networks.pop().unwrap();
                for (i, p) in input.processes.iter_mut().enumerate() {
                    if mask & (1 << i) != 0 {
                        p.networks.push(network.clone());
                    }
                }
                if let Some(last) = mark {
                    input.observed.push(Observed {
                        device: "r2".into(),
                        vrf: DEFAULT_VRF.into(),
                        key,
                        peers: [ip4(192, 0, 2, last)].into(),
                        next_hops: BTreeSet::new(),
                    });
                }
                let net = Net::new(&input, &FlatIgp).unwrap();
                let g = Group::new(&net, &BTreeSet::from([key]));
                if mask == 0 {
                    assert!(g.vars.is_empty());
                    assert!(readers_graph(&g).is_empty());
                    assert!(compute(&input, &FlatIgp).unwrap().routes.is_empty());
                    continue;
                }
                assert_eq!(g.vars.len(), 3);
                assert_eq!(readers_graph(&g), vec![vec![1], vec![0, 2], vec![1]]);
                let dom = domains(&g, &readers_graph(&g));
                let local_of = BTreeMap::from([(0, 0), (1, 1), (2, 2)]);
                let fixed = [None, None, None];
                let silent = BTreeSet::new();
                let mut expected = BTreeSet::new();
                for prefer_right in [false, true] {
                    let origins: [Option<usize>; 3] = std::array::from_fn(|i| {
                        let right = match mark {
                            Some(1) => false,
                            Some(4) => true,
                            _ => prefer_right,
                        };
                        (0..3usize)
                            .filter(|j| mask & (1 << j) != 0)
                            .min_by_key(|&j| (i.abs_diff(j), if right { 2 - j } else { j }))
                    });
                    if !expected.insert(origins) {
                        continue;
                    }
                    let solution: [Assign; 3] = std::array::from_fn(|i| match origins[i] {
                        None => Assign::Empty,
                        Some(j) if j == i => Assign::From(Source::Network),
                        Some(j) => {
                            let from = if j < i { i - 1 } else { i + 1 };
                            let (link, _) = g.inlinks[i].iter().find(|(_, w)| *w == from).unwrap();
                            Assign::From(Source::Link(*link))
                        }
                    });
                    for assigned in 0..8usize {
                        let assign: [Option<Assign>; 3] = std::array::from_fn(|i| {
                            (assigned & (1 << i) != 0).then_some(solution[i])
                        });
                        for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2]] {
                            let d = Derive {
                                g: &g,
                                fixed: &fixed,
                                local_of: &local_of,
                                assign: &assign,
                                silent: &silent,
                                memo: &RefCell::new(vec![Memo::Todo; 3]),
                            };
                            for i in order {
                                if assign[i].is_some() {
                                    for transitive in [false, true] {
                                        let verdict = d.partial_stable(i, transitive);
                                        assert_ne!(
                                            verdict,
                                            Ok(false),
                                            "{mask} {mark:?} {assign:?} {i}"
                                        );
                                        if assigned == 7 {
                                            assert_eq!(verdict, Ok(true));
                                        }
                                    }
                                    if let Ok(p) = d.best(i) {
                                        assert!(dom[i].contains(&p));
                                    }
                                } else if let Some(options) = d.forced_options(i) {
                                    assert!(
                                        options.contains(&solution[i]),
                                        "{mask} {mark:?} {assign:?} {i}"
                                    );
                                }
                            }
                        }
                    }
                }
                let searched = search(&g, &[0, 1, 2], &fixed, &dom, SEARCH_STEP_LIMIT);
                assert!(!searched.limited);
                assert_eq!(searched.distinct.len(), expected.len());
            }
        }
    }

    /// Compare the normal result with a single search over every key and
    /// process, without prefix classes, fixed variables or component splits.
    /// The caller supplies the expected installed and advertised routes.
    fn ungrouped(
        input: &BgpInput,
        check: impl FnOnce(&Group<'_, '_>, &[BestPath], &[Vec<usize>]),
    ) -> BgpResult {
        let net = Net::new(input, &FlatIgp).unwrap();
        let keys = net.key_list.iter().copied().collect();
        let g = Group::new(&net, &keys);
        let readers = readers_graph(&g);
        let dom = domains(&g, &readers);
        let all: Vec<_> = (0..g.vars.len()).collect();
        let raw = search(&g, &all, &vec![None; all.len()], &dom, SEARCH_STEP_LIMIT);
        assert!(!raw.limited);
        assert_eq!(raw.distinct.len(), 1);
        let picks = &raw.distinct[0];
        let mut invalid = BTreeSet::new();
        let (_, expected) = outcome(&g, picks, &mut invalid);
        assert!(invalid.is_empty());
        let (shared, individual) = with_and_without_classes(input);
        assert_eq!(shared, individual);
        assert_eq!(shared.worst, ConvergenceKind::Converged);
        assert_eq!(rows(&shared), expected.into_iter().collect::<Vec<_>>());
        for (i, pick) in picks.iter().enumerate() {
            assert!(dom[i].contains(pick));
        }
        check(&g, picks, &readers);
        shared
    }

    #[test]
    fn ungrouped_summary_reads_contributors_and_suppresses_only_their_exports() {
        use crate::bgp::Aggregate;
        let summary = RouteKey::unicast("198.51.100.0/24".parse().unwrap());
        let other = "203.0.113.0/24";
        for mask in 0..4 {
            for summary_only in [false, true] {
                let mut input = chain(&[(other, vec![])]);
                let mut keys = BTreeSet::from([summary]);
                for (bit, prefix) in [(1, "198.51.100.0/25"), (2, "198.51.100.128/25")] {
                    if mask & bit != 0 {
                        let mut n = input.processes[0].networks[0].clone();
                        n.key = RouteKey::unicast(prefix.parse().unwrap());
                        keys.insert(n.key);
                        input.processes[0].networks.push(n);
                    }
                }
                input.processes[0].aggregates.push(Aggregate {
                    key: summary,
                    summary_only,
                    as_set: false,
                    spans: vec![],
                });
                let result = ungrouped(&input, |g, picks, readers| {
                    let summary_var = g.index[&(0, summary)];
                    for (i, &(router, k)) in g.vars.iter().enumerate() {
                        let contributor = k != summary && keys.contains(&k);
                        let present = if k == summary {
                            mask != 0
                        } else {
                            router == 0 || !contributor || !summary_only
                        };
                        assert_eq!(
                            matches!(picks[i], BestPath::Path(_)),
                            present,
                            "{mask} {summary_only} {router} {k:?}"
                        );
                        if router == 0 {
                            assert_eq!(readers[i].contains(&summary_var), contributor);
                            let receiver = g.index[&(1, k)];
                            assert!(readers[i].contains(&receiver));
                            if k != summary {
                                assert_eq!(
                                    readers[summary_var].contains(&receiver),
                                    contributor && summary_only
                                );
                            }
                            let sent = sent_paths(g, i, &picks[i], &|w| Some(picks[w].clone()));
                            assert_eq!(sent.len(), 1);
                            assert_eq!(
                                matches!(sent[0], BestPath::Path(_)),
                                present && !(contributor && summary_only)
                            );
                        }
                    }
                });
                assert_eq!(result.groups.len(), 2);
                assert!(result.groups.iter().any(|g| g.keys == keys));
                let installed = install_candidates(&result, &input.processes);
                let local = installed
                    .get(&("r1".into(), DEFAULT_VRF.into()))
                    .map_or(&[][..], Vec::as_slice);
                assert_eq!(local.len(), usize::from(mask != 0));
                if let Some(c) = local.first() {
                    assert_eq!(c.prefix, summary.prefix);
                    assert_eq!(c.route.kind, rsim_functions::RouteKind::Null);
                }
            }
        }
    }

    #[test]
    fn ungrouped_evpn_tracks_export_session_import_and_withdrawal() {
        let rd = RouteDistinguisher("10.0.0.1:100".parse().unwrap());
        let target: AdminValue = "65100:100".parse().unwrap();
        let other: AdminValue = "65100:200".parse().unwrap();
        let a = ip4(192, 0, 2, 1);
        let b = ip4(192, 0, 2, 2);
        let mut input = chain(&[]);
        input.sessions.truncate(1);
        input.processes.truncate(2);
        for (i, p) in input.processes.iter_mut().enumerate() {
            p.platform = Some(Platform::Nxos);
            p.asn = Asn(65100);
            p.neighbors
                .retain(|ip, _| *ip == if i == 0 { b } else { a });
            for n in p.neighbors.values_mut() {
                n.remote_as = Asn(65100);
                n.activated = [Family::EvpnIpPrefix].into();
                n.send_community_extended = true;
            }
        }
        let mut blue = BgpProcess::new(
            "r1",
            "blue",
            Some(Platform::Nxos),
            Asn(65100),
            v4(10, 255, 0, 1),
        );
        blue.targets.rd = Some(rd);
        blue.targets.advertise_evpn = true;
        blue.targets.evpn_export = [target].into();
        blue.targets.evpn_next_hop = Some(a);
        let mut green = BgpProcess::new(
            "r2",
            "green",
            Some(Platform::Nxos),
            Asn(65100),
            v4(10, 255, 0, 2),
        );
        green.targets.rd = Some(RouteDistinguisher("10.0.0.2:100".parse().unwrap()));
        green.targets.evpn_import = [target].into();
        green.targets.evpn_next_hop = Some(b);
        let prefixes = ["198.51.100.0/24", "203.0.113.0/24"].map(|p| p.parse::<Prefix>().unwrap());
        for (line, prefix) in prefixes.into_iter().enumerate() {
            blue.networks.push(crate::bgp::Network {
                key: RouteKey::unicast(prefix),
                policy: None,
                spans: vec![SourceSpan::new("blue", line as u32, line as u32 + 1)],
            });
        }
        input.processes.extend([blue, green]);
        let base = compute(&input, &FlatIgp).unwrap();
        let held = BaseBgp {
            input: &input,
            igp: &FlatIgp,
            result: &base,
        };
        for import in [target, other] {
            for withdraw in [false, true] {
                let mut changed = input.clone();
                changed.processes[3].targets.evpn_import = [import].into();
                if withdraw {
                    changed.processes[2].networks.remove(0);
                }
                let result = ungrouped(&changed, |g, picks, readers| {
                    let var = |device: &str, vrf: &str, key| {
                        g.vars.iter().position(|&(i, k)| {
                            let p = g.net.procs[i];
                            p.device == device && p.vrf == vrf && k == key
                        })
                    };
                    for prefix in prefixes {
                        let key = RouteKey::unicast(prefix);
                        let overlay = RouteKey::evpn_ip_prefix(rd, prefix);
                        if withdraw && prefix == prefixes[0] {
                            assert!(!g.vars.iter().any(|(_, k)| k.prefix == prefix));
                            continue;
                        }
                        let source = var("r1", "blue", key).unwrap();
                        let export = var("r1", DEFAULT_VRF, overlay).unwrap();
                        let remote = var("r2", DEFAULT_VRF, overlay).unwrap();
                        assert!(readers[source].contains(&export));
                        assert!(readers[export].contains(&remote));
                        for i in [export, remote] {
                            let BestPath::Path(p) = &picks[i] else {
                                panic!("{:?}", picks[i])
                            };
                            assert_eq!(p.next_hop, Some(a));
                            assert_eq!(p.route_targets().collect::<Vec<_>>(), vec![target]);
                        }
                        let dst = var("r2", "green", key);
                        if import == target {
                            let dst = dst.unwrap();
                            assert!(readers[remote].contains(&dst));
                            assert!(matches!(&picks[dst],BestPath::Path(p) if p.next_hop==Some(a)));
                        } else if let Some(dst) = dst {
                            assert_eq!(picks[dst], BestPath::None);
                        }
                    }
                });
                assert_eq!(result.groups.len(), if withdraw { 1 } else { 2 });
                let fresh = compute(&changed, &FlatIgp).unwrap();
                assert_eq!(compute_on(&changed, &FlatIgp, &held).unwrap(), fresh);
                let overlay = overlay_candidates(&result, &changed.processes);
                let installed = overlay
                    .get(&("r2".into(), "green".into()))
                    .map_or(&[][..], Vec::as_slice);
                let want: Vec<_> = prefixes
                    .into_iter()
                    .filter(|p| import == target && (!withdraw || *p != prefixes[0]))
                    .collect();
                assert_eq!(installed.iter().map(|c| c.prefix).collect::<Vec<_>>(), want);
                assert!(installed.iter().all(|c| c.tunnel_ends == [a]));
            }
        }
    }

    #[test]
    fn three_speakers_agree_with_enumerated_paths_and_advertisements() {
        let prefix = "203.0.113.0/24";
        let key = RouteKey::unicast(prefix.parse().unwrap());
        for origins in 1..8 {
            for mark in [None, Some(1), Some(4), Some(9)] {
                let mut input = chain(&[(prefix, vec![])]);
                let network = input.processes[0].networks.pop().unwrap();
                for (i, p) in input.processes.iter_mut().enumerate() {
                    if origins & (1 << i) != 0 {
                        p.networks.push(network.clone());
                    }
                }
                if let Some(last) = mark {
                    input.observed.push(Observed {
                        device: "r2".into(),
                        vrf: DEFAULT_VRF.into(),
                        key,
                        peers: [ip4(192, 0, 2, last)].into(),
                        next_hops: BTreeSet::new(),
                    });
                }
                // Each value is the origin of the selected path. In this
                // connected line every node has a path in a stable state.
                let mut expected = BTreeSet::new();
                for code in 0..27usize {
                    let origin = [code % 3, code / 3 % 3, code / 9];
                    let stable = (0..3usize).all(|i| {
                        if origins & (1 << i) != 0 {
                            return origin[i] == i;
                        }
                        let mut offers: Vec<_> = (0..3usize)
                            .filter(|&j| i.abs_diff(j) == 1)
                            .filter(|&j| (j < i && origin[j] < i) || (j > i && origin[j] > i))
                            .map(|j| origin[j])
                            .collect();
                        offers.sort_by_key(|&o| i.abs_diff(o));
                        if offers.len() == 2 && i.abs_diff(offers[0]) == i.abs_diff(offers[1]) {
                            match mark {
                                Some(1) => origin[i] == 0,
                                Some(4) => origin[i] == 2,
                                _ => offers.contains(&origin[i]),
                            }
                        } else {
                            offers.first() == Some(&origin[i])
                        }
                    });
                    if stable {
                        expected.insert(origin);
                    }
                }
                let net = Net::new(&input, &FlatIgp).unwrap();
                let keys = BTreeSet::from([key]);
                let g = Group::new(&net, &keys);
                let dom = domains(&g, &readers_graph(&g));
                let exhaustive =
                    search(&g, &[0, 1, 2], &[None, None, None], &dom, SEARCH_STEP_LIMIT);
                assert!(!exhaustive.limited);
                let result = compute(&input, &FlatIgp).unwrap();
                let fast: Vec<Vec<_>> = match &result.groups[0].convergence {
                    Convergence::Converged { .. } => {
                        vec![result.routes.iter().map(|(_, r)| r.into_owned()).collect()]
                    }
                    Convergence::MultipleStableOutcomes { outcomes } => outcomes
                        .iter()
                        .map(|o| o.routes.values().cloned().collect())
                        .collect(),
                    other => panic!("{other:?}"),
                };
                let fast: Vec<Vec<_>> = fast
                    .into_iter()
                    .map(|rows| {
                        rows.into_iter()
                            .map(|r| match r {
                                RouteState::Selected(s) => BestPath::Path((*s.best).clone()),
                                other => panic!("{other:?}"),
                            })
                            .collect()
                    })
                    .collect();
                for solutions in [&exhaustive.distinct, &fast] {
                    assert_eq!(solutions.len(), expected.len(), "{origins} {mark:?}");
                    for origin in &expected {
                        let path = |i: usize| {
                            let mut hops: Vec<_> = (i.min(origin[i])..=i.max(origin[i]))
                                .filter(|&j| j != i)
                                .map(|j| 65001 + j as u32)
                                .collect();
                            if origin[i] < i {
                                hops.reverse();
                            }
                            hops
                        };
                        let solution=solutions.iter().find(|picks| (0..3).all(|i| matches!(&picks[i],BestPath::Path(p) if p.as_path==AsPath::sequence(&path(i))))).unwrap();
                        for (i, pick) in solution.iter().enumerate() {
                            assert!(dom[i].contains(pick));
                            for &link in &g.outlinks[i] {
                                let to = net.links[link].to;
                                let ad = g.sent(link, i, pick);
                                if (to < i && origin[i] < i) || (to > i && origin[i] > i) {
                                    assert_eq!(ad, Offer::None);
                                } else {
                                    let mut hops = path(i);
                                    hops.insert(0, 65001 + i as u32);
                                    assert!(
                                        matches!(ad,Offer::Path(p) if p.as_path==AsPath::sequence(&hops))
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_groups_of_a_class_share_the_rows_of_its_first_group() {
        let input = chain(&[
            ("198.51.100.0/24", Vec::new()),
            ("203.0.113.0/24", Vec::new()),
            ("192.0.2.128/25", Vec::new()),
        ]);
        let (on, off) = with_and_without_classes(&input);
        assert_eq!(on.routes.len(), 9);
        assert_eq!(rows(&on), rows(&off));
        assert_eq!(on.groups, off.groups);
        assert_eq!(on.events, off.events);
        assert_eq!(
            install_candidates(&on, &input.processes),
            install_candidates(&off, &input.processes)
        );
        let t = &on.routes.tables;
        assert_eq!(t.len(), 3);
        assert!(t.iter().all(|x| Arc::ptr_eq(&x.rows, &t[0].rows)));
        let u = &off.routes.tables;
        assert!(!Arc::ptr_eq(&u[0].rows, &u[1].rows));
        let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
        let r3 = on.routes.route("r3", DEFAULT_VRF, &key);
        let Some(RouteState::Selected(s)) = r3.as_deref() else {
            panic!("{:?}", on.routes);
        };
        assert_eq!(s.best.as_path, AsPath::sequence(&[65002, 65001]));
    }

    /// The table of the group of `prefix` in `r`.
    fn table<'r>(r: &'r BgpResult, prefix: &str) -> &'r Table {
        let key = RouteKey::unicast(prefix.parse().unwrap());
        let gi = r.groups.iter().position(|g| g.keys.contains(&key)).unwrap();
        &r.routes.tables[gi]
    }

    /// The next hop of the best path of `prefix` at `device`.
    fn next_hop(r: &BgpResult, device: &str, prefix: &str) -> Option<IpAddr> {
        let key = RouteKey::unicast(prefix.parse().unwrap());
        match r.routes.route(device, DEFAULT_VRF, &key).as_deref() {
            Some(RouteState::Selected(s)) => s.best.next_hop,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_class_shares_the_rows_and_each_group_takes_the_spans_of_its_prefix() {
        crate::cases::check!(
            a_class_shares_the_rows_and_each_group_takes_the_spans_of_its_prefix_case,
            routes_with_shared_rows_equal_the_routes_of_each_group_alone,
        );
    }

    fn a_class_shares_the_rows_and_each_group_takes_the_spans_of_its_prefix_case() {
        let span = |l: u32| SourceSpan::new("r1.cfg", l, l);
        let input = chain(&[
            ("198.51.100.0/24", vec![span(10)]),
            ("203.0.113.0/24", vec![span(11)]),
        ]);
        let (on, off) = with_and_without_classes(&input);
        assert_eq!(rows(&on), rows(&off));
        assert_eq!(on.groups, off.groups);
        assert_eq!(on.events, off.events);
        assert_eq!(
            install_candidates(&on, &input.processes),
            install_candidates(&off, &input.processes)
        );
        let (p, q) = (table(&on, "198.51.100.0/24"), table(&on, "203.0.113.0/24"));
        assert!(Arc::ptr_eq(&p.rows, &q.rows));
        let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
        let r3 = on.routes.route("r3", DEFAULT_VRF, &key);
        let Some(RouteState::Selected(s)) = r3.as_deref() else {
            panic!("{:?}", on.routes);
        };
        assert_eq!(s.best.spans, vec![span(11)]);
    }

    fn routes_with_shared_rows_equal_the_routes_of_each_group_alone() {
        let span = |l: u32| SourceSpan::new("r1.cfg", l, l);
        let input = chain(&[
            ("198.51.100.0/24", vec![span(10)]),
            ("203.0.113.0/24", vec![span(11)]),
        ]);
        let (on, off) = with_and_without_classes(&input);
        let (p, q) = (table(&on, "198.51.100.0/24"), table(&on, "203.0.113.0/24"));
        assert!(Arc::ptr_eq(&p.rows, &q.rows));
        assert_eq!(on.routes, off.routes);
        let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
        let at = off.routes.at("r3", DEFAULT_VRF, &key).unwrap();
        let mut changed = off.routes.clone();
        changed.set(
            at,
            RouteState::Unknown(Unknown::new(Reason::Internal, "a changed route")),
        );
        assert_ne!(on.routes, changed);
    }

    #[test]
    fn a_span_that_takes_2_spans_runs_its_group_alone() {
        let span = |l: u32| SourceSpan::new("r1.cfg", l, l);
        let input = chain(&[
            ("198.51.100.0/24", vec![span(10), span(10)]),
            ("203.0.113.0/24", vec![span(11), span(12)]),
        ]);
        let (on, off) = with_and_without_classes(&input);
        assert_eq!(rows(&on), rows(&off));
        let (p, q) = (table(&on, "198.51.100.0/24"), table(&on, "203.0.113.0/24"));
        assert!(!Arc::ptr_eq(&p.rows, &q.rows));
    }

    /// The best path of the route of `prefix` at `device`, as the rows of
    /// `r` hold it.
    fn held<'r>(r: &'r BgpResult, device: &str, prefix: &str) -> &'r BgpPath {
        let key = RouteKey::unicast(prefix.parse().unwrap());
        let at = r.routes.at(device, DEFAULT_VRF, &key).unwrap();
        let t = &r.routes.tables[r.routes.table_of[at.key as usize] as usize];
        let probe = RouteAt {
            process: at.process,
            key: t.to_rows(at.key),
        };
        let i = t.rows.binary_search_by(|(a, _)| a.cmp(&probe)).unwrap();
        match &t.rows[i].1 {
            RouteState::Selected(s) => &s.best,
            other => panic!("{other:?}"),
        }
    }

    /// The spans of the best path of the route of `prefix` at `device` on
    /// lookup.
    fn spans_at(r: &BgpResult, device: &str, prefix: &str) -> Vec<SourceSpan> {
        let key = RouteKey::unicast(prefix.parse().unwrap());
        match r.routes.route(device, DEFAULT_VRF, &key).as_deref() {
            Some(RouteState::Selected(s)) => s.best.spans.clone(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn routes_with_equal_attributes_share_1_attribute_value_and_1_path() {
        let (p, q) = ("198.51.100.0/24", "203.0.113.0/24");
        let mut input = chain(&[(p, Vec::new()), (q, Vec::new())]);
        input.observed.push(Observed {
            device: "r3".to_string(),
            vrf: DEFAULT_VRF.to_string(),
            key: RouteKey::unicast(q.parse().unwrap()),
            peers: BTreeSet::from([ip4(192, 0, 2, 3)]),
            next_hops: BTreeSet::new(),
        });
        let (on, off) = with_and_without_classes(&input);
        assert_eq!(rows(&on), rows(&off));
        assert!(!Arc::ptr_eq(&table(&on, p).rows, &table(&on, q).rows));
        for d in ["r2", "r3"] {
            let (a, b) = (held(&on, d, p), held(&on, d, q));
            assert_eq!(a, b);
            assert!(std::ptr::eq(a, b), "{d}");
            assert!(Arc::ptr_eq(&a.attr, &b.attr), "{d}");
        }
    }

    #[test]
    fn the_routes_of_2_prefixes_of_1_class_share_their_paths() {
        let span = |l: u32| SourceSpan::new("r1.cfg", l, l);
        let (p, q) = ("198.51.100.0/24", "203.0.113.0/24");
        let mut input = chain(&[(p, vec![span(10)]), (q, vec![span(11)])]);
        let ext = ip4(192, 0, 2, 9);
        let mut n = Neighbor::new(ext, Asn(64500));
        n.activated = [Family::Ipv4Unicast].into();
        input.processes[2].neighbors.insert(ext, n);
        for prefix in [p, q] {
            input.seeds.push(Seed {
                device: "r3".to_string(),
                vrf: DEFAULT_VRF.to_string(),
                neighbor: ext,
                key: RouteKey::unicast(prefix.parse().unwrap()),
                path: BgpPath::new(
                    Peer {
                        address: Some(ext),
                        router_id: Some(v4(10, 255, 1, 9)),
                        asn: Asn(64500),
                        kind: SessionKind::Ebgp,
                    },
                    Some(ext),
                    AsPath::sequence(&[64500]),
                ),
                received: false,
            });
        }
        let (on, off) = with_and_without_classes(&input);
        assert_eq!(rows(&on), rows(&off));
        assert!(Arc::ptr_eq(&table(&on, p).rows, &table(&on, q).rows));
        assert_eq!(spans_at(&on, "r1", p), vec![span(10)]);
        assert_eq!(spans_at(&on, "r1", q), vec![span(11)]);
        let at = |prefix: &str| {
            let key = RouteKey::unicast(prefix.parse().unwrap());
            on.routes.route("r3", DEFAULT_VRF, &key).unwrap()
        };
        let (a, b) = (at(p), at(q));
        let (RouteState::Selected(a), RouteState::Selected(b)) = (&*a, &*b) else {
            panic!("{a:?} {b:?}");
        };
        let (pa, pb): (&BgpPath, &BgpPath) = (&a.best, &b.best);
        assert_eq!(pa.next_hop, Some(ext));
        assert!(std::ptr::eq(pa, pb));
    }

    /// r1 with 2 eBGP seeds of each prefix of `marked` that tie, from
    /// 192.0.2.1 and 192.0.2.5, and the collected selection of each prefix
    /// that marks the neighbour of `marked`.
    fn tie(marked: &[(&str, IpAddr)]) -> BgpInput {
        let mut r1 = BgpProcess::new(
            "r1",
            DEFAULT_VRF,
            Some(Platform::Iosxe),
            Asn(65000),
            v4(10, 255, 0, 1),
        );
        let peers = [ip4(192, 0, 2, 1), ip4(192, 0, 2, 5)];
        for n in peers {
            r1.neighbors.insert(n, Neighbor::new(n, Asn(64500)));
        }
        let mut seeds = Vec::new();
        let mut observed = Vec::new();
        for (prefix, peer) in marked {
            let key = RouteKey::unicast(prefix.parse().unwrap());
            for (i, n) in peers.into_iter().enumerate() {
                seeds.push(Seed {
                    device: "r1".to_string(),
                    vrf: DEFAULT_VRF.to_string(),
                    neighbor: n,
                    key,
                    path: BgpPath::new(
                        Peer {
                            address: Some(n),
                            router_id: Some(v4(10, 255, 1, i as u8 + 1)),
                            asn: Asn(64500),
                            kind: SessionKind::Ebgp,
                        },
                        Some(n),
                        AsPath::sequence(&[64500]),
                    ),
                    received: false,
                });
            }
            observed.push(Observed {
                device: "r1".to_string(),
                vrf: DEFAULT_VRF.to_string(),
                key,
                peers: BTreeSet::from([*peer]),
                next_hops: BTreeSet::new(),
            });
        }
        BgpInput {
            processes: vec![r1],
            seeds,
            observed,
            ..BgpInput::default()
        }
    }

    #[test]
    fn an_optional_incumbent_pass_cannot_displace_unrelated_groups_at_the_budget_limit() {
        let input = chain(&[("192.0.2.0/24", vec![]), ("203.0.113.0/24", vec![])]);
        let result = compute(&input, &FlatIgp).unwrap();
        let mut trial = RoundBudget::default();
        assert!(trial.admit_cached(&result));
        let needed = DOMAIN_BYTES - trial.0.bytes;
        for (visits, bytes, fits) in [
            (1, needed, false),
            (2, needed - 1, false),
            (2, needed, true),
        ] {
            let mut budget = RoundBudget(WorkBudget { visits, bytes }, None);
            assert_eq!(budget.can_repeat(&result), fits);
            assert_eq!((budget.0.visits, budget.0.bytes), (visits, bytes));
            if fits {
                assert_eq!(
                    budget
                        .compute(&input, &FlatIgp, &ComputeOptions::default(), None)
                        .unwrap(),
                    result
                );
                assert!(!budget.can_repeat(&result));
            }
        }
    }

    #[test]
    fn outer_rounds_charge_cached_and_fresh_groups_identically() {
        let input = chain(&[("192.0.2.0/24", vec![]), ("203.0.113.0/24", vec![])]);
        let options = ComputeOptions::default();
        let full = compute(&input, &FlatIgp).unwrap();
        assert_eq!(full.groups.len(), 2);
        for visits in [3, 4, 5] {
            let mut fresh = RoundBudget(
                WorkBudget {
                    visits,
                    bytes: DOMAIN_BYTES,
                },
                None,
            );
            let mut cached = RoundBudget(fresh.0.clone(), None);
            assert!(cached.admit_cached(&full));
            assert_eq!(
                fresh.compute(&input, &FlatIgp, &options, None).unwrap(),
                full
            );
            let second = fresh.compute(&input, &FlatIgp, &options, None).unwrap();
            assert_eq!(cached.admit_cached(&full), visits >= 4);
            if visits < 4 {
                assert_eq!(second.affected.len(), 1);
                assert!(!cached.admit_cached(&second));
                assert_eq!(
                    cached.compute(&input, &FlatIgp, &options, None).unwrap(),
                    second
                );
            } else {
                assert_eq!(second, full);
            }
            assert_eq!(fresh.0.visits, cached.0.visits);
        }
    }

    #[test]
    fn group_admission_is_ordered_scoped_and_recovers_on_a_held_build() {
        let names: Vec<_> = (0..8).map(|i| format!("203.0.113.{i}/32")).collect();
        let marks: Vec<_> = names
            .iter()
            .map(|p| (p.as_str(), ip4(192, 0, 2, 1)))
            .collect();
        let input = tie(&marks);
        let options = ComputeOptions {
            round_events: true,
            ..Default::default()
        };
        let calculate = |workers, classes, base: Option<&BaseBgp<'_>>, visits| {
            compute_admitted(
                &input,
                &FlatIgp,
                &options,
                base,
                classes,
                || workers,
                WorkBudget {
                    visits,
                    bytes: DOMAIN_BYTES,
                },
            )
            .unwrap()
        };
        let full = compute_with_workers(&input, &FlatIgp, &options, None, false, || 1).unwrap();
        for capacity in [7, 8, 9] {
            let result = calculate(1, false, None, capacity);
            for workers in [1, 4] {
                let base = BaseBgp {
                    input: &input,
                    igp: &FlatIgp,
                    result: &full,
                };
                assert_eq!(calculate(workers, true, Some(&base), capacity), result);
                assert_eq!(calculate(workers, true, None, capacity), result);
                let held = BaseBgp {
                    input: &input,
                    igp: &FlatIgp,
                    result: &result,
                };
                assert_eq!(calculate(workers, true, Some(&held), 8), full);
            }
            if capacity >= 8 {
                assert_eq!(result, full);
                continue;
            }
            assert_eq!(result.groups[..7], full.groups[..7]);
            let omitted = &result.groups[7];
            assert_eq!(result.affected, omitted.keys);
            assert_eq!(omitted.outcome_count(), None);
            assert_eq!(omitted.rounds, 0);
            assert_eq!(omitted.parts[0].method, Method::ResourceLimit);
            assert!(
                matches!(&omitted.convergence, Convergence::Unknown { reason }
                if reason.reason == Reason::ResourceLimit && reason.details.contains(UNEXAMINED))
            );
            let at = result
                .routes
                .at("r1", DEFAULT_VRF, omitted.keys.first().unwrap())
                .unwrap();
            assert!(
                matches!(result.routes.get(at).as_deref(), Some(RouteState::Unknown(u))
                if u.reason == Reason::ResourceLimit && u.details.contains(UNEXAMINED))
            );
            assert!(!result.events.iter().any(|e| matches!(
                e,
                Event::Round { group: 7, .. } | Event::Search { group: 7, .. }
            )));
        }
        let mut budget = WorkBudget {
            visits: 2,
            bytes: DOMAIN_BYTES,
        };
        assert!(!admit_group(usize::MAX, &mut budget));
        assert!(admit_group(2, &mut budget));
        let cost = DOMAIN_BYTES - budget.bytes;
        for bytes in [cost - 1, cost, cost + 1] {
            let mut budget = WorkBudget { visits: 2, bytes };
            assert_eq!(admit_group(2, &mut budget), bytes >= cost);
            if bytes < cost {
                assert_eq!(budget.visits, 2);
                assert!(admit_group(1, &mut budget));
            }
        }
    }

    #[test]
    fn prefix_admission_at_the_default_pass_limit_charges_every_round() {
        // Charge both rounds of 500,000 independent prefixes, including
        // per-group queue storage. No route allocations are needed here.
        let mut budget = RoundBudget::default();
        for left in [500_000, 0] {
            for _ in 0..500_000 {
                assert!(admit_group(1, &mut budget.0));
            }
            assert_eq!(budget.0.visits, left);
        }
        let bytes = budget.0.bytes;
        assert!(!admit_group(1, &mut budget.0));
        assert_eq!(budget.0.bytes, bytes);
    }

    #[test]
    fn a_best_marker_cannot_confirm_a_different_installed_multipath_set() {
        let a = ip4(192, 0, 2, 1);
        let b = ip4(192, 0, 2, 5);
        let c = ip4(192, 0, 2, 9);
        let p = "203.0.113.0/24";
        for (hops, compatible) in [
            (vec![a, b], true),
            (vec![a, c], false),
            (vec![a], false),
            (vec![b, c], false),
        ] {
            let mut input = tie(&[(p, a)]);
            input.processes[0].options.maximum_paths_ebgp = Some(2);
            input.observed[0].next_hops = hops.iter().copied().collect();
            let net = Net::new(&input, &FlatIgp).unwrap();
            let keys = BTreeSet::from([input.observed[0].key]);
            let g = Group::new(&net, &keys);
            let mut budget = DomainBudget::default();
            let state = collected_pass(&g, &[0], &readers_graph(&g), &mut budget).unwrap();
            let cands = round_candidates(&g, 0, &|_| 0, &state, &mut budget).unwrap();
            let choice = g.choose(0, &cands);
            let BestPath::Path(best) = &state[0] else {
                panic!("missing selected path")
            };
            let selected = choice.selection_of(best).unwrap();
            assert_eq!(
                selected
                    .multipath()
                    .filter_map(|path| path.next_hop)
                    .collect::<BTreeSet<_>>(),
                BTreeSet::from([a, b])
            );
            assert_eq!(
                confirmed(&g, &[0], &state, &mut budget).is_ok(),
                compatible,
                "{hops:?}"
            );
        }
    }
    #[test]
    fn seeded_mac_bindings_keep_their_own_keys_when_groups_share_attributes() {
        let a = ip4(192, 0, 2, 1);
        let mut input = tie(&[("198.51.100.1/32", a), ("198.51.100.2/32", a)]);
        input.seeds.retain(|s| s.neighbor == a);
        input.observed.clear();
        let process = &mut input.processes[0];
        process.platform = Some(Platform::Nxos);
        process
            .neighbors
            .get_mut(&a)
            .unwrap()
            .activated
            .insert(Family::EvpnIpPrefix);
        let rd = RouteDistinguisher("192.0.2.1:42".parse().unwrap());
        for (i, s) in input.seeds.iter_mut().enumerate() {
            s.key = RouteKey::evpn_mac_ip(rd, s.key.prefix);
            s.key.binding = Some((42, [2, 0, 0, 0, 0, i as u8 + 1]));
        }
        let (shared, individual) = with_and_without_classes(&input);
        assert_eq!(shared.groups, individual.groups);
        assert_eq!(shared.events, individual.events);
        assert_eq!(shared.routes, individual.routes);
        for s in &input.seeds {
            assert!(matches!(
                shared.routes.route("r1", DEFAULT_VRF, &s.key).as_deref(),
                Some(RouteState::Unknown(_))
            ));
        }
        for (i, s) in input.seeds.iter_mut().enumerate() {
            s.path.mac_vni = Some(10042 + i as u32);
            s.path.spans.push(SourceSpan::line("hosts", i as u32 + 1));
        }
        let (shared, individual) = with_and_without_classes(&input);
        assert_eq!(shared, individual);
        let remote = remote_macs(&shared, &input.processes);
        assert_eq!(remote["r1"].len(), 2);
        for s in &input.seeds {
            let state = shared.routes.route("r1", DEFAULT_VRF, &s.key).unwrap();
            let RouteState::Selected(sel) = state.as_ref() else {
                panic!("{state:?}")
            };
            assert_eq!(sel.best.mac_vni, s.path.mac_vni);
            assert_eq!(sel.best.next_hop, Some(a));
            let m = remote["r1"]
                .iter()
                .find(|r| r.mac == s.key.binding.unwrap().1)
                .unwrap();
            assert_eq!(m.tunnel_end, Ok(a));
            assert_eq!(Some(m.vni), s.path.mac_vni);
            assert_eq!(m.spans, s.path.spans);
        }
    }

    #[test]
    fn prefixes_with_another_collected_selection_share_no_class() {
        let (a, b) = (ip4(192, 0, 2, 1), ip4(192, 0, 2, 5));
        let input = tie(&[
            ("198.51.100.0/24", a),
            ("203.0.113.0/24", b),
            ("192.0.2.128/25", a),
        ]);
        let (on, off) = with_and_without_classes(&input);
        assert_eq!(rows(&on), rows(&off));
        assert_eq!(on.groups, off.groups);
        assert_eq!(next_hop(&on, "r1", "198.51.100.0/24"), Some(a));
        assert_eq!(next_hop(&on, "r1", "203.0.113.0/24"), Some(b));
        assert_eq!(next_hop(&on, "r1", "192.0.2.128/25"), Some(a));
        let p = table(&on, "198.51.100.0/24");
        assert!(Arc::ptr_eq(&p.rows, &table(&on, "192.0.2.128/25").rows));
        assert!(!Arc::ptr_eq(&p.rows, &table(&on, "203.0.113.0/24").rows));
        assert!(on.groups.iter().all(|g| g.used_observed));
    }

    #[test]
    fn multi_path_observed_does_not_prune_valid_tied_outcome() {
        let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
        let shared_nh = ip4(198, 51, 100, 1);
        let alt_nh = ip4(198, 51, 100, 2);
        let comm: Community = "65001:1".parse().unwrap();

        let mut r1 = BgpProcess::new(
            "r1",
            DEFAULT_VRF,
            Some(Platform::Iosxe),
            Asn(65000),
            v4(10, 0, 0, 1),
        );
        r1.options.always_compare_med = true;
        r1.neighbors.insert(
            ip4(192, 0, 2, 1),
            Neighbor::new(ip4(192, 0, 2, 1), Asn(65001)),
        );
        r1.neighbors.insert(
            ip4(192, 0, 2, 2),
            Neighbor::new(ip4(192, 0, 2, 2), Asn(65001)),
        );
        let mut to_r2 = Neighbor::new(ip4(192, 0, 2, 3), Asn(65001));
        to_r2.subnet = crate::bgp::PeerSubnet::Connected("192.0.2.0/24".parse().unwrap());
        r1.neighbors.insert(ip4(192, 0, 2, 3), to_r2);

        let mut r2 = BgpProcess::new(
            "r2",
            DEFAULT_VRF,
            Some(Platform::Iosxe),
            Asn(65001),
            v4(10, 0, 0, 2),
        );
        r2.neighbors.insert(
            ip4(192, 0, 2, 10),
            Neighbor::new(ip4(192, 0, 2, 10), Asn(65002)),
        );
        r2.neighbors.insert(
            ip4(192, 0, 2, 11),
            Neighbor::new(ip4(192, 0, 2, 11), Asn(65002)),
        );
        let mut to_r1 = Neighbor::new(ip4(192, 0, 2, 4), Asn(65000));
        to_r1.export_policy = Some("ONLY_TAGGED".to_string());
        to_r1.subnet = crate::bgp::PeerSubnet::Connected("192.0.2.0/24".parse().unwrap());
        r2.neighbors.insert(ip4(192, 0, 2, 4), to_r1);
        r2.policy.community_lists.insert(
            "TAGGED".to_string(),
            CommunityList::new(vec![CommunityLine {
                seq: 10,
                permit: true,
                term: CommunityTerm::All(vec![comm]),
            }]),
        );
        let mut clause = Clause::new(10, true);
        clause.matches.push(MatchTerm::CommunityList {
            names: vec!["TAGGED".to_string()],
            every: false,
        });
        clause
            .sets
            .push(SetAction::NextHop(NextHopSet::Address(shared_nh)));
        r2.policy.policies.insert(
            "ONLY_TAGGED".to_string(),
            RoutePolicy {
                name: "ONLY_TAGGED".to_string(),
                body: PolicyBody::RouteMap(vec![clause]),
                spans: Vec::new(),
            },
        );

        let seed_a = Seed {
            device: "r1".to_string(),
            vrf: DEFAULT_VRF.to_string(),
            neighbor: ip4(192, 0, 2, 1),
            key,
            path: BgpPath::new(
                Peer {
                    address: Some(ip4(192, 0, 2, 1)),
                    router_id: Some(v4(192, 0, 2, 1)),
                    asn: Asn(65001),
                    kind: SessionKind::Ebgp,
                },
                Some(shared_nh),
                AsPath::sequence(&[65001, 65002]),
            ),
            received: false,
        };
        let seed_b = Seed {
            device: "r1".to_string(),
            vrf: DEFAULT_VRF.to_string(),
            neighbor: ip4(192, 0, 2, 2),
            key,
            path: BgpPath::new(
                Peer {
                    address: Some(ip4(192, 0, 2, 2)),
                    router_id: Some(v4(192, 0, 2, 2)),
                    asn: Asn(65001),
                    kind: SessionKind::Ebgp,
                },
                Some(alt_nh),
                AsPath::sequence(&[65001, 65002]),
            ),
            received: false,
        };
        let mut s1_path = BgpPath::new(
            Peer {
                address: Some(ip4(192, 0, 2, 10)),
                router_id: Some(v4(192, 0, 2, 10)),
                asn: Asn(65002),
                kind: SessionKind::Ebgp,
            },
            Some(ip4(198, 51, 100, 10)),
            AsPath::sequence(&[65002]),
        );
        s1_path.communities.insert(comm);
        let seed_r2_1 = Seed {
            device: "r2".to_string(),
            vrf: DEFAULT_VRF.to_string(),
            neighbor: ip4(192, 0, 2, 10),
            key,
            path: s1_path,
            received: false,
        };
        let seed_r2_2 = Seed {
            device: "r2".to_string(),
            vrf: DEFAULT_VRF.to_string(),
            neighbor: ip4(192, 0, 2, 11),
            key,
            path: BgpPath::new(
                Peer {
                    address: Some(ip4(192, 0, 2, 11)),
                    router_id: Some(v4(192, 0, 2, 11)),
                    asn: Asn(65002),
                    kind: SessionKind::Ebgp,
                },
                Some(ip4(198, 51, 100, 11)),
                AsPath::sequence(&[65002]),
            ),
            received: false,
        };

        let input = BgpInput {
            processes: vec![r1, r2],
            sessions: vec![Session {
                a: SessionEnd {
                    device: "r2".to_string(),
                    vrf: DEFAULT_VRF.to_string(),
                    neighbor: ip4(192, 0, 2, 4),
                },
                b: SessionEnd {
                    device: "r1".to_string(),
                    vrf: DEFAULT_VRF.to_string(),
                    neighbor: ip4(192, 0, 2, 3),
                },
            }],
            seeds: vec![seed_a, seed_b, seed_r2_1, seed_r2_2],
            igp_routes: Vec::new(),
            observed: vec![Observed {
                device: "r1".to_string(),
                vrf: DEFAULT_VRF.to_string(),
                key,
                peers: BTreeSet::new(),
                next_hops: BTreeSet::from([shared_nh]),
            }],
        };

        let res = compute(&input, &FlatIgp).unwrap();
        let Convergence::MultipleStableOutcomes { outcomes } = &res.groups[0].convergence else {
            panic!(
                "expected multiple outcomes, got {:?}",
                res.groups[0].convergence
            );
        };
        let r1_at = res.routes.at("r1", DEFAULT_VRF, &key).unwrap();
        let has_alt = outcomes.iter().any(|o| {
            matches!(
                o.routes.get(&r1_at),
                Some(RouteState::Selected(sel)) if sel.best.next_hop == Some(alt_nh)
            )
        });
        assert!(has_alt, "expected outcome with alt next hop: {outcomes:?}");
        let r2_at = res.routes.at("r2", DEFAULT_VRF, &key).unwrap();
        let pairs = outcomes
            .iter()
            .map(|o| {
                let RouteState::Selected(up) = &o.routes[&r2_at] else {
                    panic!("{o:?}")
                };
                let RouteState::Selected(down) = &o.routes[&r1_at] else {
                    panic!("{o:?}")
                };
                let peer = down.best.peer.address.unwrap();
                assert_eq!(
                    down.best.next_hop,
                    Some(if peer == ip4(192, 0, 2, 2) {
                        alt_nh
                    } else {
                        shared_nh
                    })
                );
                (up.best.peer.address.unwrap(), peer)
            })
            .collect::<BTreeSet<_>>();
        // The untagged choice at .11 removes .3's advertisement.
        // The observation now uniquely identifies .1, excluding .2.
        let addr = |n| ip4(192, 0, 2, n);
        assert_eq!(
            pairs,
            [
                (addr(10), addr(1)),
                (addr(10), addr(2)),
                (addr(10), addr(3)),
                (addr(11), addr(1))
            ]
            .into()
        );
        assert_eq!(outcomes.len(), pairs.len());
    }

    #[test]
    fn domains_propagates_decision_level_unknown_to_downstream() {
        let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
        let mut r1 = BgpProcess::new(
            "r1",
            DEFAULT_VRF,
            Some(Platform::Iosxe),
            Asn(65000),
            v4(10, 0, 0, 1),
        );
        r1.neighbors.insert(
            ip4(192, 0, 2, 1),
            Neighbor::new(ip4(192, 0, 2, 1), Asn(65000)),
        );
        r1.neighbors.insert(
            ip4(192, 0, 2, 2),
            Neighbor::new(ip4(192, 0, 2, 2), Asn(65000)),
        );
        r1.neighbors.insert(
            ip4(192, 0, 2, 10),
            Neighbor::new(ip4(192, 0, 2, 10), Asn(65001)),
        );

        r1.neighbors.get_mut(&ip4(192, 0, 2, 10)).unwrap().subnet =
            crate::bgp::PeerSubnet::Connected("192.0.2.0/24".parse().unwrap());
        let mut r2 = BgpProcess::new(
            "r2",
            DEFAULT_VRF,
            Some(Platform::Iosxe),
            Asn(65001),
            v4(10, 0, 0, 2),
        );
        r2.neighbors.insert(
            ip4(192, 0, 2, 9),
            Neighbor::new(ip4(192, 0, 2, 9), Asn(65000)),
        );

        let s1 = Seed {
            device: "r1".to_string(),
            vrf: DEFAULT_VRF.to_string(),
            neighbor: ip4(192, 0, 2, 1),
            key,
            path: BgpPath::new(
                Peer {
                    address: Some(ip4(192, 0, 2, 1)),
                    router_id: None,
                    asn: Asn(65000),
                    kind: SessionKind::Ibgp,
                },
                Some(ip4(198, 51, 100, 1)),
                AsPath::sequence(&[65099]),
            ),
            received: false,
        };
        let s2 = Seed {
            device: "r1".to_string(),
            vrf: DEFAULT_VRF.to_string(),
            neighbor: ip4(192, 0, 2, 2),
            key,
            path: BgpPath::new(
                Peer {
                    address: Some(ip4(192, 0, 2, 2)),
                    router_id: Some(v4(192, 0, 2, 2)),
                    asn: Asn(65000),
                    kind: SessionKind::Ibgp,
                },
                Some(ip4(198, 51, 100, 2)),
                AsPath::sequence(&[65099]),
            ),
            received: false,
        };

        let input = BgpInput {
            processes: vec![r1, r2],
            sessions: vec![Session {
                a: SessionEnd {
                    device: "r1".to_string(),
                    vrf: DEFAULT_VRF.to_string(),
                    neighbor: ip4(192, 0, 2, 10),
                },
                b: SessionEnd {
                    device: "r2".to_string(),
                    vrf: DEFAULT_VRF.to_string(),
                    neighbor: ip4(192, 0, 2, 9),
                },
            }],
            seeds: vec![s1, s2],
            ..BgpInput::default()
        };
        let igp = FlatIgp;
        let net = Net::new(&input, &igp).unwrap();
        let keys = BTreeSet::from([key]);
        let g = Group::new(&net, &keys);
        let dom = domains(&g, &readers_graph(&g));
        let p1 = net.procs.iter().position(|p| p.device == "r1").unwrap();
        let p2 = net.procs.iter().position(|p| p.device == "r2").unwrap();
        let v1 = g.index[&(p1, key)];
        let v2 = g.index[&(p2, key)];
        assert!(dom[v1].iter().any(|b| matches!(b, BestPath::Unknown(_))));
        assert!(dom[v2].iter().any(|b| matches!(b, BestPath::Unknown(_))));
        for v in [v1, v2] {
            assert!(
                dom[v].iter().any(
                    |b| matches!(b, BestPath::Unknown(u) if u.reason==Reason::RouterIdNotKnown)
                ),
                "{:?}",
                dom[v]
            );
        }
        for (id, hop) in [(1, 1), (3, 2)] {
            let mut complete = input.clone();
            complete.seeds[0].path.peer.router_id = Some(v4(192, 0, 2, id));
            let r = compute(&complete, &igp).unwrap();
            for (device, expected) in [("r1", ip4(198, 51, 100, hop)), ("r2", ip4(192, 0, 2, 9))] {
                let state = r.routes.route(device, DEFAULT_VRF, &key).unwrap();
                assert!(
                    matches!(state.as_ref(),RouteState::Selected(s) if s.best.next_hop==Some(expected)),
                    "{device} {id} {state:?}"
                );
            }
        }
    }

    #[test]
    fn same_group_inputs_ignores_unused_observed_entries_and_unreached_processes_and_detects_evpn_rt_changes()
     {
        let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
        let mut r1 = BgpProcess::new(
            "r1",
            DEFAULT_VRF,
            Some(Platform::Iosxe),
            Asn(65000),
            v4(10, 0, 0, 1),
        );
        r1.neighbors.insert(
            ip4(192, 0, 2, 1),
            Neighbor::new(ip4(192, 0, 2, 1), Asn(65001)),
        );
        let seed = Seed {
            device: "r1".to_string(),
            vrf: DEFAULT_VRF.to_string(),
            neighbor: ip4(192, 0, 2, 1),
            key,
            path: BgpPath::new(
                Peer {
                    address: Some(ip4(192, 0, 2, 1)),
                    router_id: Some(v4(192, 0, 2, 1)),
                    asn: Asn(65001),
                    kind: SessionKind::Ebgp,
                },
                Some(ip4(192, 0, 2, 1)),
                AsPath::sequence(&[65001]),
            ),
            received: false,
        };
        let base_input = BgpInput {
            processes: vec![r1],
            seeds: vec![seed],
            ..BgpInput::default()
        };
        let igp = FlatIgp;
        let base_net = Net::new(&base_input, &igp).unwrap();
        let base_res = compute(&base_input, &igp).unwrap();
        let base_group = &base_res.groups[0];
        assert!(!base_group.used_observed);
        let keys = BTreeSet::from([key]);
        assert!(same_group_inputs(&base_net, &keys, &base_net, base_group));

        // The base holds an observed entry that decides nothing, and the
        // scenario holds none.
        let mut with_obs = base_input.clone();
        with_obs.observed.push(Observed {
            device: "r1".to_string(),
            vrf: DEFAULT_VRF.to_string(),
            key,
            peers: BTreeSet::new(),
            next_hops: BTreeSet::from([ip4(192, 0, 2, 1)]),
        });
        let obs_net = Net::new(&with_obs, &igp).unwrap();
        let obs_res = compute(&with_obs, &igp).unwrap();
        assert!(!obs_res.groups[0].used_observed);
        assert!(same_group_inputs(
            &base_net,
            &keys,
            &obs_net,
            &obs_res.groups[0]
        ));

        // A base group whose result the collected selection decides.
        let mut used = obs_res.groups[0].clone();
        used.used_observed = true;
        assert!(!same_group_inputs(&base_net, &keys, &obs_net, &used));

        // The scenario adds a process that no path of the group reaches.
        let mut with_extra = base_input.clone();
        let mut r2 = BgpProcess::new(
            "r2",
            DEFAULT_VRF,
            Some(Platform::Iosxe),
            Asn(65002),
            v4(10, 0, 0, 2),
        );
        r2.neighbors.insert(
            ip4(192, 0, 2, 20),
            Neighbor::new(ip4(192, 0, 2, 20), Asn(65003)),
        );
        with_extra.processes.push(r2);
        let extra_net = Net::new(&with_extra, &igp).unwrap();
        assert!(same_group_inputs(&extra_net, &keys, &base_net, base_group));

        // The scenario changes the EVPN route targets of the net.
        let rt_a: AdminValue = "65100:10".parse().unwrap();
        let rt_b: AdminValue = "65100:20".parse().unwrap();
        let rd = RouteDistinguisher("10.0.0.1:100".parse().unwrap());
        let evpn_key = RouteKey::evpn_ip_prefix(rd, key.prefix);
        let evpn_keys = BTreeSet::from([evpn_key, key]);

        let def = BgpProcess::new(
            "r1",
            DEFAULT_VRF,
            Some(Platform::Nxos),
            Asn(65100),
            v4(10, 0, 0, 1),
        );
        let mut vrf_a =
            BgpProcess::new("r1", "A", Some(Platform::Nxos), Asn(65100), v4(10, 0, 0, 1));
        vrf_a.targets.rd = Some(rd);
        vrf_a.targets.advertise_evpn = true;
        vrf_a.targets.evpn_export = BTreeSet::from([rt_a]);
        vrf_a.targets.evpn_next_hop = Some(ip4(10, 0, 0, 1));
        let mut vrf_b =
            BgpProcess::new("r1", "B", Some(Platform::Nxos), Asn(65100), v4(10, 0, 0, 1));
        vrf_b.targets.evpn_import = BTreeSet::from([rt_b]);
        vrf_b.targets.evpn_next_hop = Some(ip4(10, 0, 0, 1));
        vrf_a.networks.push(crate::bgp::Network {
            key,
            policy: None,
            spans: vec![],
        });
        let evpn_base = BgpInput {
            processes: vec![def, vrf_a, vrf_b],
            ..BgpInput::default()
        };
        let mut evpn_changed = evpn_base.clone();
        let mut add_rt = Clause::new(10, true);
        add_rt.sets.push(SetAction::RouteTargetAdd(vec![rt_b]));
        evpn_changed.processes[1].networks[0].policy = Some("ADD_RT".into());
        evpn_changed.processes[1].policy.policies.insert(
            "ADD_RT".to_string(),
            RoutePolicy {
                name: "ADD_RT".to_string(),
                body: PolicyBody::RouteMap(vec![add_rt]),
                spans: Vec::new(),
            },
        );
        let evpn_base_net = Net::new(&evpn_base, &igp).unwrap();
        let previous = compute(&evpn_base, &igp).unwrap();
        let base_group = previous
            .groups
            .iter()
            .find(|g| g.keys == evpn_keys)
            .unwrap();
        assert!(same_group_inputs(
            &evpn_base_net,
            &evpn_keys,
            &evpn_base_net,
            base_group
        ));
        let base = BaseBgp {
            input: &evpn_base,
            igp: &igp,
            result: &previous,
        };
        let fresh = compute(&evpn_changed, &igp).unwrap();
        assert_eq!(compute_on(&evpn_changed, &igp, &base).unwrap(), fresh);
        let evpn_changed_net = Net::new(&evpn_changed, &igp).unwrap();
        assert!(!same_group_inputs(
            &evpn_changed_net,
            &evpn_keys,
            &evpn_base_net,
            base_group
        ));
    }

    #[test]
    fn a_group_is_not_reused_when_the_input_adds_a_collected_selection_of_a_tie() {
        let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
        let mut r1 = BgpProcess::new(
            "r1",
            DEFAULT_VRF,
            Some(Platform::Iosxe),
            Asn(64496),
            v4(192, 0, 2, 100),
        );
        let mut seeds = Vec::new();
        for (addr, id, asn) in [
            (ip4(192, 0, 2, 1), v4(192, 0, 2, 1), 64497),
            (ip4(192, 0, 2, 2), v4(192, 0, 2, 2), 64498),
        ] {
            r1.neighbors.insert(addr, Neighbor::new(addr, Asn(asn)));
            seeds.push(Seed {
                device: "r1".to_string(),
                vrf: DEFAULT_VRF.to_string(),
                neighbor: addr,
                key,
                path: BgpPath::new(
                    Peer {
                        address: Some(addr),
                        router_id: Some(id),
                        asn: Asn(asn),
                        kind: SessionKind::Ebgp,
                    },
                    Some(addr),
                    AsPath::sequence(&[asn]),
                ),
                received: false,
            });
        }
        let base_input = BgpInput {
            processes: vec![r1],
            seeds,
            ..BgpInput::default()
        };
        let igp = FlatIgp;
        let base_res = compute(&base_input, &igp).unwrap();
        assert!(!base_res.groups[0].used_observed);
        let mut new_input = base_input.clone();
        new_input.observed.push(Observed {
            device: "r1".to_string(),
            vrf: DEFAULT_VRF.to_string(),
            key,
            peers: BTreeSet::new(),
            next_hops: BTreeSet::from([ip4(192, 0, 2, 1)]),
        });
        let fresh = compute(&new_input, &igp).unwrap();
        let base = BaseBgp {
            input: &base_input,
            igp: &igp,
            result: &base_res,
        };
        let reused =
            compute_with(&new_input, &igp, &ComputeOptions::default(), Some(&base)).unwrap();
        assert_eq!(reused.groups, fresh.groups);
        assert_eq!(reused.routes, fresh.routes);
        let net = Net::new(&new_input, &igp).unwrap();
        let base_net = Net::new(&base_input, &igp).unwrap();
        let keys = BTreeSet::from([key]);
        assert!(!same_group_inputs(
            &net,
            &keys,
            &base_net,
            &base_res.groups[0]
        ));
    }
}
