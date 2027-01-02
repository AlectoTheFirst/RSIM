//! Route policies: route-maps with `continue`, and IOS-XR RPL as boolean
//! guards with `if`, `elseif` and `else`, `pass`, `drop`, `done` and
//! `apply`.
//!
//! A route-map walks its clauses in ascending sequence number. A clause
//! matches when each of its match terms matches. A term with more than one
//! name matches when one of the names matches. The first matching deny
//! clause denies the route. A matching permit clause applies its set
//! actions and permits the route, or with `continue` goes on to the target
//! clause, or to the next clause with no target. A route that no clause
//! matches is denied. A jump past the end keeps the permit. On FRR, an
//! evaluated clause that misses clears the permit until another match.
//!
//! An RPL policy runs its statements in order. A set action or `pass`
//! marks the route as passed. `drop` denies the route and `done` permits
//! it, and both end the evaluation of each applied policy. At the end, a
//! passed route is permitted and each other route is denied.
//!
//! A match term with an unhandled construct, or a reference to a list that
//! the policy set does not hold, has an unknown match. The evaluation runs
//! once with the term matching and once with the term not matching, for
//! each such term that it reaches. The result is `Unknown` with the reason
//! "policy clause not evaluated" only when these runs give different
//! results. An unhandled action that a run reaches gives `Unknown`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{Prefix, SourceSpan};

use super::lists::{Cmp, ListLimit, ListWork, PrefixList};
use super::process::{BgpProcess, Neighbor, PolicySet};
use super::profile::{BgpProfile, MatchReads, UndefinedPolicy};
use super::stage::{ObjectRef, RoutingStage};
use super::{
    AdminValue, Asn, BgpOrigin, BgpPath, Community, ExtCommunity, Reason, RouteKey, SegmentKind,
    SessionKind, Unknown,
};

/// The direction of a policy: a neighbour policy, or the route-map of a
/// redistribution between protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    Import,
    Export,
    /// A route-map of a redistribution. A `match route-type` term is
    /// unknown under it.
    Redistribute,
}

/// A next-hop match term.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NextHopMatch {
    /// One of the prefix lists permits the next hop as a host prefix.
    PrefixList(Vec<String>),
    /// The next hop is one of the addresses.
    Address(Vec<IpAddr>),
}

/// `match route-type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteTypeMatch {
    /// A local origination.
    Local,
    /// A path from an iBGP or a confederation eBGP session.
    Internal,
    /// A path from an eBGP session.
    External,
}

/// A match term.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MatchTerm {
    /// One of the named prefix lists permits the prefix of the route.
    PrefixList(Vec<String>),
    /// An inline prefix set permits the prefix of the route.
    PrefixSet(PrefixList),
    /// One of the named community lists permits the communities, or with
    /// `every`, each line of one of the lists matches.
    CommunityList {
        names: Vec<String>,
        every: bool,
    },
    /// One of the named AS-path lists permits the AS path.
    AsPathList(Vec<String>),
    NextHop(NextHopMatch),
    RouteType(RouteTypeMatch),
    /// The tag is one of the values.
    Tag(Vec<u32>),
    /// The local preference compares to the value. A path with none has
    /// the default local preference.
    LocalPref(Cmp, u32),
    /// The MED compares to the value. A path with none has the MED 0.
    Med(Cmp, u32),
    Origin(BgpOrigin),
    /// The decision length of the AS path compares to the value.
    AsPathLength(Cmp, u32),
    /// An unread predicate identified within the policy set by its reader.
    /// The text is safe to report and need not uniquely identify the line.
    Opaque {
        id: usize,
        text: String,
    },
    /// A term with an unhandled construct, with its text.
    Unhandled(String),
}

/// `set metric`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MedSet {
    Value(u32),
    /// The MED plus the value, at most `u32::MAX`. A path with no MED has 0.
    Add(u32),
    /// The MED minus the value, at least 0.
    Subtract(u32),
}

/// `set ip next-hop`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NextHopSet {
    Address(IpAddr),
    /// The local address of the session.
    SelfAddress,
    /// The address of the peer on import, the local address on export.
    PeerAddress,
    /// `set ip next-hop unchanged`: the export keeps the next hop of the
    /// path.
    Unchanged,
}

/// A set action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetAction {
    LocalPref(u32),
    Med(MedSet),
    Weight(u32),
    Origin(BgpOrigin),
    /// `set community ... additive`.
    CommunityAdd(Vec<Community>),
    /// `set community` with no `additive`: the standard communities become
    /// the values.
    CommunityReplace(Vec<Community>),
    /// `set comm-list <name> delete`: the communities that the list
    /// permits are removed.
    CommunityDelete(String),
    /// `set extcommunity rt ... additive`.
    RouteTargetAdd(Vec<AdminValue>),
    AsPathPrepend(Vec<Asn>),
    /// `set as-path prepend last-as <n>`: the leftmost AS `n` times.
    AsPathPrependLastAs(u8),
    NextHop(NextHopSet),
    Tag(u32),
    /// An action with an unhandled construct, with its text.
    Unhandled(String),
}

/// The target of a `continue`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Continue {
    /// The next clause.
    Next,
    /// The first clause with a sequence number of at least the value.
    Seq(u32),
}

/// One clause of a route-map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clause {
    pub seq: u32,
    pub permit: bool,
    pub matches: Vec<MatchTerm>,
    pub sets: Vec<SetAction>,
    pub continue_to: Option<Continue>,
    pub spans: Vec<SourceSpan>,
}

impl Clause {
    /// A clause with no match term, no set action and no `continue`.
    pub fn new(seq: u32, permit: bool) -> Clause {
        Clause {
            seq,
            permit,
            matches: Vec::new(),
            sets: Vec::new(),
            continue_to: None,
            spans: Vec::new(),
        }
    }
}

/// An RPL guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Guard {
    Term(MatchTerm),
    Not(Box<Guard>),
    And(Vec<Guard>),
    Or(Vec<Guard>),
}

/// An RPL statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Statement {
    /// `if`, each `elseif`, and `else`.
    If {
        branches: Vec<(Guard, Vec<Statement>)>,
        otherwise: Vec<Statement>,
    },
    Set(SetAction),
    Pass,
    Drop,
    Done,
    /// `apply <policy>`.
    Apply(String),
    /// A statement with an unhandled construct, with its text.
    Unhandled(String),
}

/// The body of a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyBody {
    /// A route-map of IOS-XE, NX-OS or FRR.
    RouteMap(Vec<Clause>),
    /// An IOS-XR route policy.
    Rpl(Vec<Statement>),
}

/// A route policy with its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutePolicy {
    pub name: String,
    pub body: PolicyBody,
    pub spans: Vec<SourceSpan>,
}

/// The data that an evaluation reads besides the route.
#[derive(Clone, Copy, Debug)]
pub struct PolicyContext<'a> {
    pub set: &'a PolicySet,
    pub direction: Direction,
    pub local_address: Option<IpAddr>,
    pub peer_address: Option<IpAddr>,
    pub default_local_pref: u32,
    pub match_reads: MatchReads,
}

/// The result of a policy on a route.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "the path variant is the common value, and a box adds an allocation to each copy"
)]
pub enum PolicyResult {
    /// The route is permitted with the path after the set actions.
    Permit(BgpPath),
    Deny,
    Unknown(Unknown),
}

/// Side effects of a permitting policy run that the session export reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PolicyEffects {
    pub next_hop_set: bool,
    pub med_set: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    Permit(Box<BgpPath>, PolicyEffects),
    Deny,
}

/// The mutable inputs of an unread predicate. Source spans alone never
/// change its answer. Arithmetic and deletes can change unread attributes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PredicateInput {
    attributes: std::sync::Arc<super::BgpAttr>,
    evidence: super::ScalarEvidence,
    next_hop: Option<IpAddr>,
    tag: Option<u32>,
    tag_evidence: super::AttributeEvidence,
    communities_known: bool,
    med_changes: usize,
    deletes: usize,
}

/// Key for an unknown match decision in policy exploration.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ChoiceKey {
    Med(Cmp, u32, usize),
    PrefixList(Vec<String>),
    CommunityList(Vec<String>, bool, BTreeSet<Community>, usize),
    AsPathList(Vec<String>, super::AsPath),
    AsPathLength(Cmp, u32, super::AsPath),
    Opaque(usize, Box<PredicateInput>),
    NextHop(Vec<String>, Option<IpAddr>),
    RouteType(RouteTypeMatch),
    Tag(Vec<u32>),
    Unhandled(String),
}

enum Stop {
    Limit,
    Tags,
    Choice(ChoiceKey, String),
    Unhandled(String),
}

const MAX_EXPLORE_STEPS: usize = 256;

#[derive(Clone, Copy)]
enum Flow {
    Next,
    Done,
    Drop,
}

// The same budget applies across both branches of an uncertain match.
#[derive(Default)]
struct PolicyWork {
    frr_route_map: bool,
    lists: ListWork,
    steps: usize,
    statements: usize,
    prepends: usize,
    limited: bool,
    unread_attribute: bool,
}

impl PolicyWork {
    fn prepend(&mut self, count: usize) -> Result<(), Stop> {
        if count > 4096 - self.prepends {
            return Err(Stop::Limit);
        }
        self.prepends += count;
        Ok(())
    }

    fn statement(&mut self) -> Result<(), Stop> {
        if self.statements >= 65536 {
            return Err(Stop::Limit);
        }
        self.statements += 1;
        Ok(())
    }
}

struct Run<'a> {
    work: &'a mut PolicyWork,
    ctx: &'a PolicyContext<'a>,
    key: &'a RouteKey,
    input: &'a BgpPath,
    choices: &'a BTreeMap<ChoiceKey, bool>,
    applied: Vec<String>,
    effects: PolicyEffects,
    med_changes: usize,
    community_deletes: usize,
}

impl From<ListLimit> for Stop {
    fn from(_: ListLimit) -> Self {
        Stop::Limit
    }
}

fn any_list(
    names: &[String],
    work: &mut ListWork,
    mut read: impl FnMut(&str, &mut ListWork) -> Result<Option<bool>, ListLimit>,
) -> Result<Option<bool>, ListLimit> {
    let mut unknown = false;
    for name in names {
        work.charge(1)?;
        match read(name, work)? {
            Some(true) => return Ok(Some(true)),
            None => unknown = true,
            Some(false) => {}
        }
    }
    Ok((!unknown).then_some(false))
}

impl<'a> Run<'a> {
    fn decide(
        &mut self,
        value: Option<bool>,
        key: impl FnOnce() -> ChoiceKey,
        detail: impl FnOnce() -> String,
    ) -> Result<bool, Stop> {
        if let Some(v) = value {
            return Ok(v);
        }
        let k = key();
        if let Some(&c) = self.choices.get(&k) {
            return Ok(c);
        }
        Err(Stop::Choice(k, detail()))
    }

    fn term(&mut self, t: &MatchTerm, path: &BgpPath, at: &str) -> Result<bool, Stop> {
        let set = self.ctx.set;
        let lists = &mut self.work.lists;
        let prefix_lists = |names: &[String], p: Prefix, work: &mut ListWork| {
            any_list(names, work, |n, w| {
                let Some(l) = set.prefix_lists.get(n) else {
                    return Ok(None);
                };
                w.charge(l.entries.len())?;
                Ok(l.decision(p))
            })
        };
        let fields = path.scalars();
        let mut unread = match t {
            MatchTerm::LocalPref(..) => !fields.local_pref.resolved(),
            MatchTerm::Med(..) => !fields.med.resolved(),
            MatchTerm::Origin(_) => !fields.origin.resolved(),
            MatchTerm::AsPathLength(..) => !path.as_path_known,
            _ => false,
        };
        let value = match t {
            _ if unread => None,
            MatchTerm::PrefixList(names) => prefix_lists(names, self.key.prefix, lists)?,
            MatchTerm::PrefixSet(list) => {
                lists.charge(list.entries.len())?;
                list.decision(self.key.prefix)
            }
            MatchTerm::CommunityList { names, every } => any_list(names, lists, |n, w| {
                let Some(l) = set.community_lists.get(n) else {
                    return Ok(None);
                };
                l.evaluate_members(
                    &path.communities,
                    path.communities_known,
                    *every,
                    w,
                    &mut unread,
                )
            })?,
            MatchTerm::AsPathList(names) => any_list(names, lists, |n, w| {
                let Some(l) = set.as_path_lists.get(n) else {
                    return Ok(None);
                };
                if !path.as_path_known {
                    return l.permits_partial(path, w, &mut unread);
                }
                l.permits_with(&path.as_path, w)
            })?,
            MatchTerm::NextHop(NextHopMatch::PrefixList(names)) => match path.next_hop {
                Some(nh) => prefix_lists(names, Prefix::host(nh), lists)?,
                None => Some(false),
            },
            MatchTerm::NextHop(NextHopMatch::Address(addrs)) => {
                Some(path.next_hop.is_some_and(|nh| addrs.contains(&nh)))
            }
            MatchTerm::RouteType(_) if self.ctx.direction == Direction::Redistribute => None,
            MatchTerm::RouteType(rt) => Some(match rt {
                RouteTypeMatch::Local => matches!(path.peer.kind, SessionKind::Local(_)),
                RouteTypeMatch::Internal => path.peer.kind.is_internal(),
                RouteTypeMatch::External => path.peer.kind == SessionKind::Ebgp,
            }),
            MatchTerm::Tag(tags) => {
                if path.tag_choices.is_some() {
                    return Err(Stop::Tags);
                }
                if !path.tag_evidence.resolved() {
                    None
                } else {
                    Some(path.tag.is_some_and(|t| tags.contains(&t)))
                }
            }
            MatchTerm::LocalPref(cmp, v) => {
                Some(cmp.holds(path.local_pref.unwrap_or(self.ctx.default_local_pref), *v))
            }
            MatchTerm::Med(cmp, v) => Some(cmp.holds(path.med.unwrap_or(0), *v)),
            MatchTerm::Origin(o) => Some(path.origin == *o),
            MatchTerm::AsPathLength(cmp, v) => Some(cmp.holds(path.as_path.len(), *v)),
            MatchTerm::Unhandled(_) | MatchTerm::Opaque { .. } => None,
        };
        self.work.unread_attribute |= unread && value.is_none();
        // An input guard keeps reading the same value. A continued
        // route map can instead see a new, still unread, MED.
        let (med_changes, deletes) = if std::ptr::eq(path, self.input) {
            (0, 0)
        } else {
            (self.med_changes, self.community_deletes)
        };
        let choice_key = || match t {
            MatchTerm::Med(c, v) => ChoiceKey::Med(*c, *v, med_changes),
            MatchTerm::PrefixList(names) => ChoiceKey::PrefixList(names.clone()),
            MatchTerm::CommunityList { names, every } => {
                // A delete can change a missing member without changing
                // the observed subset. Original-input guards still see it.
                ChoiceKey::CommunityList(names.clone(), *every, path.communities.clone(), deletes)
            }
            MatchTerm::AsPathList(names) => {
                ChoiceKey::AsPathList(names.clone(), path.as_path.clone())
            }
            MatchTerm::AsPathLength(c, v) => ChoiceKey::AsPathLength(*c, *v, path.as_path.clone()),
            MatchTerm::NextHop(NextHopMatch::PrefixList(names)) => {
                ChoiceKey::NextHop(names.clone(), path.next_hop)
            }
            MatchTerm::RouteType(rt) => ChoiceKey::RouteType(*rt),
            MatchTerm::Tag(tags) => ChoiceKey::Tag(tags.clone()),
            MatchTerm::Opaque { id, .. } => ChoiceKey::Opaque(
                *id,
                Box::new(PredicateInput {
                    attributes: path.attr.clone(),
                    evidence: fields,
                    next_hop: path.next_hop,
                    tag: path.tag,
                    tag_evidence: path.tag_evidence,
                    communities_known: path.communities_known,
                    med_changes,
                    deletes,
                }),
            ),
            MatchTerm::Unhandled(s) => ChoiceKey::Unhandled(format!("{at}: {s}")),
            _ => ChoiceKey::Unhandled(format!("{t:?}")),
        };
        self.decide(value, choice_key, || match t {
            MatchTerm::Opaque { text, .. } => format!("{at}: {text}"),
            _ => format!("{at}: {t:?}"),
        })
    }

    fn set(&mut self, a: &SetAction, out: &mut BgpPath, at: &str) -> Result<(), Stop> {
        let unhandled = |what: &str| Stop::Unhandled(format!("{at}: {what}"));
        match a {
            SetAction::LocalPref(v) => out.replace_local_pref(Some(*v)),
            SetAction::Med(MedSet::Value(v)) => {
                out.replace_med(Some(*v));
                self.effects.med_set = true;
            }
            SetAction::Med(MedSet::Add(v)) => {
                self.med_changes += usize::from(*v != 0);
                out.med = Some(out.med.unwrap_or(0).saturating_add(*v));
                self.effects.med_set = true;
            }
            SetAction::Med(MedSet::Subtract(v)) => {
                self.med_changes += usize::from(*v != 0);
                out.med = Some(out.med.unwrap_or(0).saturating_sub(*v));
                self.effects.med_set = true;
            }
            SetAction::Weight(v) => out.replace_weight(*v),
            SetAction::Origin(o) => out.replace_origin(*o),
            SetAction::CommunityAdd(cs) => out.communities.extend(cs.iter().copied()),
            SetAction::CommunityReplace(cs) => {
                out.communities = cs.iter().copied().collect();
                out.communities_known = true;
            }
            SetAction::CommunityDelete(name) => {
                let Some(list) = self.ctx.set.community_lists.get(name) else {
                    return Err(unhandled(&format!("community list {name} not defined")));
                };
                self.community_deletes +=
                    usize::from(!out.communities_known && !list.lines.is_empty());
                let mut kept = BTreeSet::new();
                for &c in &out.communities {
                    match list.deletes_with(c, &mut self.work.lists)? {
                        Some(true) => {}
                        Some(false) => {
                            kept.insert(c);
                        }
                        None => return Err(unhandled(&format!("delete by community list {name}"))),
                    }
                }
                out.communities = kept;
            }
            SetAction::RouteTargetAdd(rts) => out
                .ext_communities
                .extend(rts.iter().map(|&r| ExtCommunity::RouteTarget(r))),
            SetAction::AsPathPrepend(asns) => {
                self.work.prepend(asns.len())?;
                out.as_path = out.as_path.prepend(asns);
            }
            SetAction::AsPathPrependLastAs(n) => {
                let last = if self.work.frr_route_map {
                    if !out.as_path_known {
                        return Err(unhandled("prepend last-as on an unread AS path"));
                    }
                    let Some(&asn) = out
                        .as_path
                        .segments
                        .first()
                        .filter(|s| s.kind == SegmentKind::Sequence)
                        .and_then(|s| s.asns.first())
                        .filter(|a| a.0 != 0)
                    else {
                        return Ok(());
                    };
                    asn
                } else {
                    let Some(&asn) = out.as_path.without_confed().flat().first() else {
                        return Err(unhandled("prepend last-as on an empty AS path"));
                    };
                    asn
                };
                self.work.prepend(usize::from(*n))?;
                out.as_path = out.as_path.prepend(&vec![last; usize::from(*n)]);
            }
            SetAction::NextHop(NextHopSet::Unchanged) => {
                self.effects.next_hop_set = true;
            }
            SetAction::NextHop(nh) => {
                let addr = match (nh, self.ctx.direction) {
                    (NextHopSet::Unchanged, _) => out.next_hop,
                    (NextHopSet::Address(a), _) => Some(*a),
                    (NextHopSet::SelfAddress, _) | (NextHopSet::PeerAddress, Direction::Export) => {
                        self.ctx.local_address
                    }
                    (NextHopSet::PeerAddress, Direction::Import | Direction::Redistribute) => {
                        self.ctx.peer_address
                    }
                };
                match addr {
                    Some(a) => {
                        out.next_hop = Some(a);
                        self.effects.next_hop_set = true;
                    }
                    None => return Err(unhandled("next hop address of the session not known")),
                }
            }
            SetAction::Tag(v) => {
                out.tag = Some(*v);
                out.tag_evidence = super::AttributeEvidence::Known;
                out.tag_choices = None;
            }
            SetAction::Unhandled(text) => return Err(unhandled(text)),
        }
        Ok(())
    }

    fn read<'b>(&self, out: &'b BgpPath) -> &'b BgpPath
    where
        'a: 'b,
    {
        match self.ctx.match_reads {
            MatchReads::Input => self.input,
            MatchReads::Output => out,
        }
    }

    fn route_map(&mut self, name: &str, clauses: &[Clause]) -> Result<Outcome, Stop> {
        let mut order: Vec<&Clause> = clauses.iter().collect();
        order.sort_by_key(|c| c.seq);
        let mut out = self.input.clone();
        let mut permit = false;
        let mut i = 0;
        'clauses: while i < order.len() {
            self.work.statement()?;
            let c = order[i];
            let at = format!("{name} {}", c.seq);
            for t in &c.matches {
                let read = self.read(&out);
                if !self.term(t, read, &at)? {
                    if self.work.frr_route_map {
                        permit = false;
                    }
                    i += 1;
                    continue 'clauses;
                }
            }
            if !c.permit {
                return Ok(Outcome::Deny);
            }
            for a in &c.sets {
                self.set(a, &mut out, &at)?;
            }
            for span in &c.spans {
                if !out.spans.contains(span) {
                    out.spans.push(span.clone());
                }
            }
            permit = true;
            match c.continue_to {
                None => return Ok(Outcome::Permit(Box::new(out), self.effects)),
                Some(Continue::Next) => i += 1,
                Some(Continue::Seq(s)) => {
                    if s <= c.seq {
                        return Err(Stop::Unhandled(format!("{at}: continue to {s}")));
                    }
                    i = order.iter().position(|d| d.seq >= s).unwrap_or(order.len());
                }
            }
        }
        Ok(if permit {
            Outcome::Permit(Box::new(out), self.effects)
        } else {
            Outcome::Deny
        })
    }

    fn guard(&mut self, g: &Guard, path: &BgpPath, at: &str, depth: usize) -> Result<bool, Stop> {
        if depth > 64 {
            return Err(Stop::Limit);
        }
        self.work.statement()?;
        match g {
            Guard::Term(t) => self.term(t, path, at),
            Guard::Not(inner) => Ok(!self.guard(inner, path, at, depth + 1)?),
            Guard::And(gs) => {
                for g in gs {
                    if !self.guard(g, path, at, depth + 1)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Guard::Or(gs) => {
                for g in gs {
                    if self.guard(g, path, at, depth + 1)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    }

    fn rpl(
        &mut self,
        name: &str,
        stmts: &[Statement],
        out: &mut BgpPath,
        passed: &mut bool,
        depth: usize,
    ) -> Result<Flow, Stop> {
        if depth >= 64 {
            return Err(Stop::Limit);
        }
        for s in stmts {
            self.work.statement()?;
            match s {
                Statement::Set(a) => {
                    self.set(a, out, name)?;
                    *passed = true;
                }
                Statement::Pass => *passed = true,
                Statement::Drop => return Ok(Flow::Drop),
                Statement::Done => {
                    *passed = true;
                    return Ok(Flow::Done);
                }
                Statement::If {
                    branches,
                    otherwise,
                } => {
                    let mut body = otherwise;
                    for (g, b) in branches {
                        // IOS XR RPL comparisons see the original route,
                        // including inside applied policies. Sets accumulate
                        // on the separate output until policy evaluation ends.
                        if self.guard(g, self.input, name, 0)? {
                            body = b;
                            break;
                        }
                    }
                    match self.rpl(name, body, out, passed, depth + 1)? {
                        Flow::Next => {}
                        f => return Ok(f),
                    }
                }
                Statement::Apply(callee) => {
                    if self.applied.iter().any(|a| a == callee) {
                        return Err(Stop::Unhandled(format!(
                            "{name}: apply loop through {callee}"
                        )));
                    }
                    let Some(RoutePolicy {
                        body: PolicyBody::Rpl(body),
                        ..
                    }) = self.ctx.set.policies.get(callee)
                    else {
                        return Err(Stop::Unhandled(format!("{name}: apply {callee}")));
                    };
                    self.applied.push(callee.clone());
                    let flow = self.rpl(callee, body, out, passed, depth + 1)?;
                    self.applied.pop();
                    match flow {
                        Flow::Next => {}
                        Flow::Done => {
                            *passed = true;
                            return Ok(Flow::Done);
                        }
                        Flow::Drop => return Ok(Flow::Drop),
                    }
                }
                Statement::Unhandled(text) => {
                    return Err(Stop::Unhandled(format!("{name}: {text}")));
                }
            }
        }
        Ok(Flow::Next)
    }

    fn policy(&mut self, policy: &RoutePolicy) -> Result<Outcome, Stop> {
        match &policy.body {
            PolicyBody::RouteMap(clauses) => self.route_map(&policy.name, clauses),
            PolicyBody::Rpl(stmts) => {
                let mut out = self.input.clone();
                let mut passed = false;
                self.applied.push(policy.name.clone());
                let flow = self.rpl(&policy.name, stmts, &mut out, &mut passed, 0)?;
                Ok(match flow {
                    Flow::Drop => Outcome::Deny,
                    Flow::Done => Outcome::Permit(Box::new(out), self.effects),
                    Flow::Next if passed => Outcome::Permit(Box::new(out), self.effects),
                    Flow::Next => Outcome::Deny,
                })
            }
        }
    }
}

/// Only clauses reached on both branches are proven. Source lines
/// alone never distinguish otherwise equal policy results.
fn agree(left: Outcome, right: Outcome) -> Option<Outcome> {
    match (left, right) {
        (Outcome::Deny, Outcome::Deny) => Some(Outcome::Deny),
        (Outcome::Permit(mut a, ea), Outcome::Permit(mut b, eb)) if ea == eb => {
            let mut spans = std::mem::take(&mut a.spans);
            let other = std::mem::take(&mut b.spans);
            if a != b {
                return None;
            }
            spans.retain(|span| other.contains(span));
            a.spans = spans;
            Some(Outcome::Permit(a, ea))
        }
        _ => None,
    }
}

fn explore(
    policy: &RoutePolicy,
    key: &RouteKey,
    path: &BgpPath,
    ctx: &PolicyContext<'_>,
    choices: &mut BTreeMap<ChoiceKey, bool>,
    work: &mut PolicyWork,
    details: &mut BTreeSet<String>,
) -> Option<Outcome> {
    if work.steps >= MAX_EXPLORE_STEPS {
        work.limited = true;
        details.insert("policy exploration step limit reached".to_string());
        return None;
    }
    work.steps += 1;
    let result = {
        let mut run = Run {
            work,
            ctx,
            key,
            input: path,
            choices,
            applied: Vec::new(),
            effects: PolicyEffects::default(),
            med_changes: 0,
            community_deletes: 0,
        };
        run.policy(policy)
    };
    match result {
        Ok(o) => Some(o),
        Err(Stop::Tags) => {
            // Split only at a reachable tag read. Each run keeps its
            // concrete value across the entire ordered policy, including
            // continue and apply. All runs share the exploration budget.
            let tags = path.tag_choices()?;
            let mut agreed = None;
            let mut outputs = BTreeSet::new();
            for &tag in tags {
                let mut concrete = path.clone();
                concrete.tag = Some(tag);
                concrete.tag_choices = None;
                concrete.tag_evidence = super::AttributeEvidence::Known;
                let mut result = explore(policy, key, &concrete, ctx, choices, work, details)?;
                if let Outcome::Permit(p, _) = &mut result {
                    outputs.insert(p.tag.take()?);
                }
                if let Some(previous) = agreed {
                    let why = match (&previous, &result) {
                        (Outcome::Deny, Outcome::Permit(..)) => "deny and permit",
                        (Outcome::Permit(..), Outcome::Deny) => "permit and deny",
                        _ => "different path attributes or effects",
                    };
                    agreed = agree(previous, result);
                    if agreed.is_none() {
                        details.insert(format!(
                            "{}: OSPF tags {} and {tag} yield {why}",
                            policy.name, tags[0]
                        ));
                        return None;
                    }
                } else {
                    agreed = Some(result);
                }
            }
            if let Some(Outcome::Permit(p, _)) = &mut agreed {
                if outputs.len() == 1 {
                    p.tag = outputs.pop_first();
                } else {
                    p.tag_choices = Some(outputs.into_iter().collect());
                    p.tag_evidence = super::AttributeEvidence::Contradicted;
                }
            }
            agreed
        }
        Err(Stop::Limit) => {
            work.limited = true;
            details.insert("policy execution limit reached".into());
            None
        }
        Err(Stop::Unhandled(d)) => {
            details.insert(d);
            None
        }
        Err(Stop::Choice(choice_key, d)) => {
            details.insert(d);
            choices.insert(choice_key.clone(), false);
            let without = explore(policy, key, path, ctx, choices, work, details);
            if without.is_none() {
                choices.remove(&choice_key);
                return None;
            }
            choices.insert(choice_key.clone(), true);
            let with = explore(policy, key, path, ctx, choices, work, details);
            choices.remove(&choice_key);
            agree(without?, with?)
        }
    }
}

/// Evaluate a standalone policy. A continued permit survives a later
/// miss in this context. Process policies use the platform profile.
pub fn evaluate(
    policy: &RoutePolicy,
    key: &RouteKey,
    path: &BgpPath,
    ctx: &PolicyContext<'_>,
) -> PolicyResult {
    evaluate_with(policy, key, path, ctx, None).0
}

/// The policy result and the side effects of a permit.
pub(super) fn evaluate_with(
    policy: &RoutePolicy,
    key: &RouteKey,
    path: &BgpPath,
    ctx: &PolicyContext<'_>,
    profile: Option<&BgpProfile>,
) -> (PolicyResult, PolicyEffects) {
    let mut details = BTreeSet::new();
    let mut work = PolicyWork {
        frr_route_map: profile.is_some_and(BgpProfile::frr_route_map),
        ..PolicyWork::default()
    };
    match explore(
        policy,
        key,
        path,
        ctx,
        &mut BTreeMap::new(),
        &mut work,
        &mut details,
    ) {
        Some(Outcome::Permit(p, effects)) => (PolicyResult::Permit(*p), effects),
        Some(Outcome::Deny) => (PolicyResult::Deny, PolicyEffects::default()),
        None => (
            PolicyResult::Unknown(Unknown {
                reason: if work.limited {
                    Reason::ResourceLimit
                } else if work.unread_attribute {
                    Reason::PathAttributesNotCollected
                } else {
                    Reason::PolicyClauseNotEvaluated
                },
                details,
            }),
            PolicyEffects::default(),
        ),
    }
}

/// An explicit policy can exclude every possible update even when the
/// sender cannot establish a best path. Inspect only the first decision.
pub(super) fn denies_all(process: &BgpProcess, name: Option<&str>) -> bool {
    let Some(policy) = name.and_then(|n| process.policy.policies.get(n)) else {
        return false;
    };
    process.profile().is_some()
        && match &policy.body {
            PolicyBody::RouteMap(clauses) => clauses
                .iter()
                .min_by_key(|c| c.seq)
                .is_none_or(|first| !first.permit && first.matches.is_empty()),
            PolicyBody::Rpl(body) => matches!(body.first(), Some(Statement::Drop)),
        }
}

/// The result of the policy of `neighbor` in `direction` on a route.
///
/// A neighbour with no policy in the direction permits the route, except
/// an eBGP session under the `ebgp-requires-policy` rule of the profile and
/// the options. A policy name that the process does not define gives the
/// `undefined_policy` result of the profile. No profile gives `Unknown`
/// with the reason "no bgp profile".
pub fn neighbor_policy(
    process: &BgpProcess,
    neighbor: &Neighbor,
    direction: Direction,
    key: &RouteKey,
    path: &BgpPath,
    profile: Option<&BgpProfile>,
) -> PolicyResult {
    neighbor_policy_next_hop(
        process,
        neighbor,
        direction,
        key,
        path,
        profile,
        neighbor.local_address,
    )
    .0
}

/// The result of [`neighbor_policy`], and the side effects of a permit.
pub(crate) fn neighbor_policy_next_hop(
    process: &BgpProcess,
    neighbor: &Neighbor,
    direction: Direction,
    key: &RouteKey,
    path: &BgpPath,
    profile: Option<&BgpProfile>,
    local_address: Option<IpAddr>,
) -> (PolicyResult, PolicyEffects) {
    let Some(profile) = profile else {
        return (
            PolicyResult::Unknown(Unknown::new(Reason::NoBgpProfile, "the platform")),
            PolicyEffects::default(),
        );
    };
    let kind = process.session_kind(neighbor);
    let no_policy = || {
        let r = if profile.no_policy_permits(kind, &process.options) {
            PolicyResult::Permit(path.clone())
        } else {
            PolicyResult::Deny
        };
        (r, PolicyEffects::default())
    };
    let name = match direction {
        Direction::Import => &neighbor.import_policy,
        Direction::Export => &neighbor.export_policy,
        Direction::Redistribute => return no_policy(),
    };
    let Some(name) = name else {
        return no_policy();
    };
    let Some(policy) = process.policy.policies.get(name) else {
        return match profile.undefined_policy {
            UndefinedPolicy::Deny => (PolicyResult::Deny, PolicyEffects::default()),
            UndefinedPolicy::NoPolicy => no_policy(),
        };
    };
    let ctx = PolicyContext {
        set: &process.policy,
        direction,
        local_address: local_address.or(neighbor.local_address),
        peer_address: Some(neighbor.address),
        default_local_pref: profile.default_local_pref(&process.options),
        match_reads: profile.match_reads,
    };
    evaluate_with(policy, key, path, &ctx, Some(profile))
}

/// The import or the export policy stage of one neighbour.
pub struct PolicyStage<'a> {
    pub process: &'a BgpProcess,
    pub neighbor: IpAddr,
    pub direction: Direction,
}

fn term_reads(t: &MatchTerm, device: &str, vrf: &str, out: &mut BTreeSet<ObjectRef>) {
    let (d, v) = (device.to_string(), vrf.to_string());
    match t {
        MatchTerm::PrefixList(names) | MatchTerm::NextHop(NextHopMatch::PrefixList(names)) => {
            for name in names {
                out.insert(ObjectRef::PrefixList {
                    device: d.clone(),
                    vrf: v.clone(),
                    name: name.clone(),
                });
            }
        }
        MatchTerm::CommunityList { names, .. } => {
            for name in names {
                out.insert(ObjectRef::CommunityList {
                    device: d.clone(),
                    vrf: v.clone(),
                    name: name.clone(),
                });
            }
        }
        MatchTerm::AsPathList(names) => {
            for name in names {
                out.insert(ObjectRef::AsPathList {
                    device: d.clone(),
                    vrf: v.clone(),
                    name: name.clone(),
                });
            }
        }
        _ => {}
    }
}

fn set_reads(a: &SetAction, device: &str, vrf: &str, out: &mut BTreeSet<ObjectRef>) {
    if let SetAction::CommunityDelete(name) = a {
        out.insert(ObjectRef::CommunityList {
            device: device.to_string(),
            vrf: vrf.to_string(),
            name: name.clone(),
        });
    }
}

/// Traverse syntax without consuming call stack for nested guards.
pub(super) fn guard_terms(root: &Guard) -> impl Iterator<Item = &MatchTerm> {
    let mut pending = vec![root];
    std::iter::from_fn(move || {
        while let Some(g) = pending.pop() {
            match g {
                Guard::Term(t) => return Some(t),
                Guard::Not(inner) => pending.push(inner),
                Guard::And(gs) | Guard::Or(gs) => pending.extend(gs.iter().rev()),
            }
        }
        None
    })
}

/// True if the policy `name`, or a policy that it applies, has a term that
/// matches the AS path: an AS-path list or the length of the AS path.
pub(crate) fn matches_as_path(set: &PolicySet, name: &str) -> bool {
    fn term(t: &MatchTerm) -> bool {
        matches!(t, MatchTerm::AsPathList(_) | MatchTerm::AsPathLength(..))
    }
    fn guard(g: &Guard) -> bool {
        guard_terms(g).any(term)
    }
    let mut seen = BTreeSet::new();
    let mut names = vec![name];
    while let Some(n) = names.pop() {
        if !seen.insert(n) {
            continue;
        }
        let Some(policy) = set.policies.get(n) else {
            continue;
        };
        match &policy.body {
            PolicyBody::RouteMap(clauses) => {
                if clauses.iter().any(|c| c.matches.iter().any(term)) {
                    return true;
                }
            }
            PolicyBody::Rpl(stmts) => {
                let mut stack: Vec<&Statement> = stmts.iter().collect();
                while let Some(s) = stack.pop() {
                    match s {
                        Statement::If {
                            branches,
                            otherwise,
                        } => {
                            for (g, b) in branches {
                                if guard(g) {
                                    return true;
                                }
                                stack.extend(b);
                            }
                            stack.extend(otherwise);
                        }
                        Statement::Apply(callee) => names.push(callee),
                        _ => {}
                    }
                }
            }
        }
    }
    false
}

/// Adds the policy `name`, the lists that it references and the policies
/// that it applies to `out`.
pub(crate) fn policy_reads(
    set: &PolicySet,
    name: &str,
    device: &str,
    vrf: &str,
    out: &mut BTreeSet<ObjectRef>,
) {
    let mut pending = vec![name];
    while let Some(name) = pending.pop() {
        let me = ObjectRef::Policy {
            device: device.to_string(),
            vrf: vrf.to_string(),
            name: name.to_string(),
        };
        if !out.insert(me) {
            continue;
        }
        let Some(policy) = set.policies.get(name) else {
            continue;
        };
        match &policy.body {
            PolicyBody::RouteMap(clauses) => {
                for c in clauses {
                    c.matches
                        .iter()
                        .for_each(|t| term_reads(t, device, vrf, out));
                    c.sets.iter().for_each(|a| set_reads(a, device, vrf, out));
                }
            }
            PolicyBody::Rpl(stmts) => {
                let mut stack: Vec<&Statement> = stmts.iter().collect();
                while let Some(s) = stack.pop() {
                    match s {
                        Statement::If {
                            branches,
                            otherwise,
                        } => {
                            for (g, b) in branches {
                                for t in guard_terms(g) {
                                    term_reads(t, device, vrf, out);
                                }
                                stack.extend(b);
                            }
                            stack.extend(otherwise);
                        }
                        Statement::Set(a) => set_reads(a, device, vrf, out),
                        Statement::Apply(callee) => pending.push(callee.as_str()),
                        _ => {}
                    }
                }
            }
        }
    }
}

impl BgpProcess {
    /// Compare the behaviour of one policy and its reachable dependencies.
    /// Source locations still belong to their respective snapshots.
    pub fn same_policy(&self, other: &Self, name: &str) -> bool {
        fn same_body(a: &PolicyBody, b: &PolicyBody) -> bool {
            match (a, b) {
                (PolicyBody::RouteMap(a), PolicyBody::RouteMap(b)) => {
                    a.len() == b.len()
                        && a.iter().zip(b).all(|(a, b)| {
                            a.seq == b.seq
                                && a.permit == b.permit
                                && a.matches == b.matches
                                && a.sets == b.sets
                                && a.continue_to == b.continue_to
                        })
                }
                _ => a == b,
            }
        }
        let a = &self.policy;
        let b = &other.policy;
        let mut reads = BTreeSet::new();
        policy_reads(a, name, &self.device, &self.vrf, &mut reads);
        // Equal bodies name equal dependencies, so walking one side suffices.
        reads.iter().all(|r| match r {
            ObjectRef::Policy { name, .. } => match (a.policies.get(name), b.policies.get(name)) {
                (Some(a), Some(b)) => same_body(&a.body, &b.body),
                (None, None) => true,
                _ => false,
            },
            ObjectRef::PrefixList { name, .. } => {
                a.prefix_lists.get(name) == b.prefix_lists.get(name)
            }
            ObjectRef::CommunityList { name, .. } => {
                a.community_lists.get(name) == b.community_lists.get(name)
            }
            ObjectRef::AsPathList { name, .. } => {
                a.as_path_lists.get(name) == b.as_path_lists.get(name)
            }
            _ => false,
        })
    }
}

impl RoutingStage for PolicyStage<'_> {
    type Input = (RouteKey, BgpPath);
    type Output = PolicyResult;

    fn name(&self) -> &'static str {
        match self.direction {
            Direction::Import => "bgp import policy",
            Direction::Export => "bgp export policy",
            Direction::Redistribute => "redistribution policy",
        }
    }

    fn reads(&self) -> BTreeSet<ObjectRef> {
        let p = self.process;
        let mut out = BTreeSet::from([
            ObjectRef::Profile(p.platform),
            ObjectRef::Process {
                device: p.device.clone(),
                vrf: p.vrf.clone(),
            },
            ObjectRef::Neighbor {
                device: p.device.clone(),
                vrf: p.vrf.clone(),
                address: self.neighbor,
            },
        ]);
        let name = p
            .neighbors
            .get(&self.neighbor)
            .and_then(|n| match self.direction {
                Direction::Import => n.import_policy.as_ref(),
                Direction::Export => n.export_policy.as_ref(),
                Direction::Redistribute => None,
            });
        if let Some(name) = name {
            policy_reads(&p.policy, name, &p.device, &p.vrf, &mut out);
        }
        out
    }

    /// A neighbour that the process does not hold denies each route.
    fn run(&self, input: &(RouteKey, BgpPath)) -> PolicyResult {
        let Some(n) = self.process.neighbors.get(&self.neighbor) else {
            return PolicyResult::Deny;
        };
        let profile = self.process.profile();
        neighbor_policy(
            self.process,
            n,
            self.direction,
            &input.0,
            &input.1,
            profile.as_ref(),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::bgp::{AsPath, Peer};

    fn test_path() -> BgpPath {
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        BgpPath::new(
            Peer {
                address: Some(addr),
                router_id: Some(Ipv4Addr::new(192, 0, 2, 1)),
                asn: Asn(64500),
                kind: SessionKind::Ebgp,
            },
            Some(addr),
            AsPath::sequence(&[64500]),
        )
    }

    fn test_ctx(set: &PolicySet) -> PolicyContext<'_> {
        PolicyContext {
            set,
            direction: Direction::Import,
            local_address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            peer_address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            default_local_pref: 100,
            match_reads: MatchReads::Output,
        }
    }

    #[test]
    fn repeated_acyclic_apply_stops_at_the_work_limit() {
        let mut set = PolicySet::default();
        for i in 0..=17 {
            let name = format!("level{i}");
            let statements = if i == 0 {
                vec![Statement::Pass]
            } else {
                vec![Statement::Apply(format!("level{}", i - 1)); 2]
            };
            set.policies.insert(
                name.clone(),
                RoutePolicy {
                    name,
                    body: PolicyBody::Rpl(statements),
                    spans: vec![],
                },
            );
        }
        let key = RouteKey::unicast("198.51.100.0/24".parse().unwrap());
        let run = |name: &str| evaluate(&set.policies[name], &key, &test_path(), &test_ctx(&set));
        assert!(matches!(run("level3"), PolicyResult::Permit(_)));
        assert!(
            matches!(run("level17"),PolicyResult::Unknown(u) if u.reason==Reason::ResourceLimit)
        );
    }

    #[test]
    fn rpl_done_in_applied_policy_ends_caller_hierarchy() {
        let mut set = PolicySet::default();
        set.policies.insert(
            "INNER".to_string(),
            RoutePolicy {
                name: "INNER".to_string(),
                body: PolicyBody::Rpl(vec![
                    Statement::Set(SetAction::Weight(10)),
                    Statement::Done,
                    Statement::Set(SetAction::Weight(20)),
                ]),
                spans: Vec::new(),
            },
        );
        set.policies.insert(
            "MIDDLE".to_string(),
            RoutePolicy {
                name: "MIDDLE".to_string(),
                body: PolicyBody::Rpl(vec![
                    Statement::Apply("INNER".to_string()),
                    Statement::Set(SetAction::Med(MedSet::Value(50))),
                ]),
                spans: Vec::new(),
            },
        );
        let outer = RoutePolicy {
            name: "OUTER".to_string(),
            body: PolicyBody::Rpl(vec![
                Statement::Apply("MIDDLE".to_string()),
                Statement::Drop,
            ]),
            spans: Vec::new(),
        };
        let key = RouteKey::unicast("198.51.100.0/24".parse().unwrap());
        let res = evaluate(&outer, &key, &test_path(), &test_ctx(&set));
        let PolicyResult::Permit(out) = res else {
            panic!("expected permit, got {res:?}");
        };
        assert_eq!(out.weight, 10);
        assert_eq!(out.med, None);
    }

    #[test]
    fn an_additive_med_write_changes_the_question_asked_of_an_unread_value() {
        crate::cases::check!(
            an_additive_med_write_changes_the_question_asked_of_an_unread_value_case,
            match_med_treats_missing_med_as_zero,
        );
    }

    fn an_additive_med_write_changes_the_question_asked_of_an_unread_value_case() {
        let set = PolicySet::default();
        let key = RouteKey::unicast("198.51.100.0/24".parse().unwrap());
        let mut path = test_path();
        path.attributes_collected = false;
        let mut increment = Clause::new(10, true);
        increment.matches.push(MatchTerm::Med(Cmp::Eq, 0));
        increment.sets.push(SetAction::Med(MedSet::Add(1)));
        increment.continue_to = Some(Continue::Next);
        let mut deny_zero = Clause::new(20, false);
        deny_zero.matches = increment.matches.clone();
        let policy = RoutePolicy {
            name: "increment".into(),
            spans: vec![],
            body: PolicyBody::RouteMap(vec![increment, deny_zero]),
        };
        let mut ctx = test_ctx(&set);
        assert!(
            matches!(evaluate(&policy,&key,&path,&ctx),PolicyResult::Unknown(u) if u.reason==Reason::PathAttributesNotCollected)
        );
        ctx.match_reads = MatchReads::Input;
        assert_eq!(evaluate(&policy, &key, &path, &ctx), PolicyResult::Deny);
        ctx.match_reads = MatchReads::Output;
        path.replace_med(Some(0));
        assert!(
            matches!(evaluate(&policy,&key,&path,&ctx),PolicyResult::Permit(out) if out.med==Some(1))
        );
        path.replace_med(Some(1));
        assert_eq!(evaluate(&policy, &key, &path, &ctx), PolicyResult::Deny);
    }

    #[test]
    fn unread_attributes_do_not_match_defaults_until_replaced() {
        let set = PolicySet::default();
        let key = RouteKey::unicast("198.51.100.0/24".parse().unwrap());
        let mut path = test_path();
        path.attributes_collected = false;
        for (term, replacement) in [
            (
                MatchTerm::LocalPref(Cmp::Eq, 100),
                SetAction::LocalPref(100),
            ),
            (MatchTerm::Med(Cmp::Eq, 0), SetAction::Med(MedSet::Value(0))),
            (
                MatchTerm::Origin(BgpOrigin::Igp),
                SetAction::Origin(BgpOrigin::Igp),
            ),
        ] {
            let mut clause = Clause::new(10, true);
            clause.matches.push(term);
            let policy = |clauses| RoutePolicy {
                name: "check".into(),
                body: PolicyBody::RouteMap(clauses),
                spans: vec![],
            };
            let run = |clauses| evaluate(&policy(clauses), &key, &path, &test_ctx(&set));
            assert!(
                matches!(run(vec![clause.clone()]),PolicyResult::Unknown(u) if u.reason==Reason::PathAttributesNotCollected),
                "{:?}",
                clause.matches
            );
            let mut overwrite = Clause::new(5, true);
            let opposite = match replacement {
                SetAction::LocalPref(_) => SetAction::LocalPref(101),
                SetAction::Med(_) => SetAction::Med(MedSet::Value(1)),
                SetAction::Origin(_) => SetAction::Origin(BgpOrigin::Incomplete),
                _ => unreachable!(),
            };
            overwrite.sets.push(replacement);
            overwrite.continue_to = Some(Continue::Next);
            clause.permit = false;
            let mut changed = overwrite.clone();
            changed.sets = vec![opposite.clone()];
            let PolicyResult::Permit(out) =
                run(vec![changed, clause.clone(), Clause::new(20, true)])
            else {
                panic!("{opposite:?}")
            };
            match opposite {
                SetAction::LocalPref(_) => assert_eq!(out.local_pref, Some(101)),
                SetAction::Med(_) => assert_eq!(out.med, Some(1)),
                SetAction::Origin(_) => assert_eq!(out.origin, BgpOrigin::Incomplete),
                _ => unreachable!(),
            }
            assert_eq!(run(vec![overwrite, clause.clone()]), PolicyResult::Deny);
            assert_eq!(run(vec![clause]), PolicyResult::Deny);
        }
    }

    fn match_med_treats_missing_med_as_zero() {
        let set = PolicySet::default();
        let mut c = Clause::new(10, true);
        c.matches.push(MatchTerm::Med(Cmp::Eq, 0));
        let rm = RoutePolicy {
            name: "MED0".to_string(),
            body: PolicyBody::RouteMap(vec![c]),
            spans: Vec::new(),
        };
        let key = RouteKey::unicast("198.51.100.0/24".parse().unwrap());
        let mut p = test_path();
        p.med = None;
        assert!(matches!(
            evaluate(&rm, &key, &p, &test_ctx(&set)),
            PolicyResult::Permit(_)
        ));
        p.med = Some(5);
        assert_eq!(evaluate(&rm, &key, &p, &test_ctx(&set)), PolicyResult::Deny);
    }

    #[test]
    fn oversized_pattern_subjects_stop_only_the_policy_that_reads_them() {
        use crate::bgp::{AsPathLine, AsPathList, CommunityLine, CommunityList};

        let mut set = PolicySet::default();
        set.as_path_lists.insert(
            "AS".into(),
            AsPathList::new(vec![AsPathLine::regex(1, true, "^64500")]),
        );
        set.community_lists.insert(
            "CS".into(),
            CommunityList::new(vec![CommunityLine::expanded(1, true, ".*")]),
        );
        let key = RouteKey::unicast("198.51.100.0/24".parse().unwrap());
        let mut large = test_path();
        large.as_path = AsPath::sequence(&vec![64500; 11000]);
        large.communities = (0..12000).map(Community).collect();
        for term in [
            MatchTerm::AsPathList(vec!["AS".into()]),
            MatchTerm::CommunityList {
                names: vec!["CS".into()],
                every: true,
            },
            MatchTerm::CommunityList {
                names: vec!["CS".into()],
                every: false,
            },
        ] {
            let mut clause = Clause::new(10, true);
            clause.matches.push(term);
            let mut policy = RoutePolicy {
                name: "CHECK".into(),
                body: PolicyBody::RouteMap(vec![clause.clone()]),
                spans: vec![],
            };
            assert!(
                matches!(evaluate(&policy, &key, &large, &test_ctx(&set)),PolicyResult::Unknown(u) if u.reason == Reason::ResourceLimit)
            );
            assert!(matches!(
                evaluate(&policy, &key, &test_path(), &test_ctx(&set)),
                PolicyResult::Permit(_)
            ));
            policy.body = PolicyBody::RouteMap(vec![Clause::new(5, false), clause]);
            assert_eq!(
                evaluate(&policy, &key, &large, &test_ctx(&set)),
                PolicyResult::Deny
            );
        }
    }

    #[test]
    fn long_policy_read_chains_keep_terminal_list_dependencies_and_terminate_on_cycles() {
        let mut set = PolicySet::default();
        for i in 0..10_000 {
            let name = format!("level{i}");
            let body = if i == 9_999 {
                vec![
                    Statement::Set(SetAction::CommunityDelete("edge-list".into())),
                    Statement::Apply("level0".into()),
                ]
            } else {
                vec![Statement::Apply(format!("level{}", i + 1))]
            };
            set.policies.insert(
                name.clone(),
                RoutePolicy {
                    name,
                    body: PolicyBody::Rpl(body),
                    spans: vec![],
                },
            );
        }
        let mut reads = BTreeSet::new();
        policy_reads(&set, "level0", "edge", "blue", &mut reads);
        assert_eq!(reads.len(), 10_001);
        assert!(reads.contains(&ObjectRef::CommunityList {
            device: "edge".into(),
            vrf: "blue".into(),
            name: "edge-list".into()
        }));
        for i in 0..10_000 {
            assert!(
                reads.contains(&ObjectRef::Policy {
                    device: "edge".into(),
                    vrf: "blue".into(),
                    name: format!("level{i}")
                }),
                "level {i}"
            );
        }
    }

    #[test]
    fn excessive_guard_depth_is_a_policy_resource_limit() {
        let set = PolicySet::default();
        let key = RouteKey::unicast("198.51.100.0/24".parse().unwrap());
        for depth in [63, 64, 65] {
            let mut guard = Guard::Term(MatchTerm::Med(Cmp::Eq, 0));
            for _ in 0..depth {
                guard = Guard::Not(Box::new(guard));
            }
            let policy = RoutePolicy {
                name: "DEEP".into(),
                body: PolicyBody::Rpl(vec![Statement::If {
                    branches: vec![(guard, vec![Statement::Done])],
                    otherwise: vec![Statement::Drop],
                }]),
                spans: vec![],
            };
            let result = evaluate(&policy, &key, &test_path(), &test_ctx(&set));
            match depth {
                63 => assert_eq!(result, PolicyResult::Deny),
                64 => assert!(matches!(result, PolicyResult::Permit(_))),
                _ => assert!(
                    matches!(result,PolicyResult::Unknown(u) if u.reason==Reason::ResourceLimit)
                ),
            }
        }
    }

    #[test]
    fn policy_comparison_follows_indirect_reads_and_detects_missing_lists() {
        let mut a = BgpProcess::new("edge", "red", None, Asn(64500), None);
        for (name, stmt) in [
            ("A", Statement::Apply("B".into())),
            (
                "B",
                Statement::Set(SetAction::CommunityDelete("filter".into())),
            ),
        ] {
            a.policy.policies.insert(
                name.into(),
                RoutePolicy {
                    name: name.into(),
                    body: PolicyBody::Rpl(vec![stmt]),
                    spans: vec![],
                },
            );
        }
        let mut b = a.clone();
        b.policy
            .prefix_lists
            .insert("other".into(), PrefixList::default());
        assert!(a.same_policy(&b, "A"));
        b.policy
            .community_lists
            .insert("filter".into(), Default::default());
        assert!(!a.same_policy(&b, "A"));
        assert!(!b.same_policy(&a, "A"));
        b.policy.policies.remove("B");
        assert!(!a.same_policy(&b, "A"));
    }
}
