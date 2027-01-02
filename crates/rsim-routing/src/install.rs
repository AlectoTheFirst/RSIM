//! The install stage. It selects the route of each prefix from its
//! candidates by the administrative distance, and it resolves the next hops
//! of the candidates over the routes that it installs.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;

use rsim_core::{Prefix, PrefixTable, Reason, ReasonCode, SourceSpan, TriePrefixTable};
use rsim_functions::{Fib, Route, RouteKind, RouteNextHop, RouteProtocol};

/// A candidate route of one prefix and its administrative distance.
/// `gateways` holds the next hops with no interface. The install stage
/// resolves each of them over the routes that it installs, and adds the
/// resolved next hops to the next hops of `route`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub prefix: Prefix,
    pub distance: u8,
    pub route: Route,
    pub gateways: Vec<IpAddr>,
    /// The metric of the route, if the calculation knows it.
    pub metric: Option<u32>,
    /// Recorded insertion order in the Zebra RIB, if observed. Lower is older.
    /// Enumeration order and snapshot timestamps do not establish this.
    pub rib_order: Option<u64>,
    /// A tag explicitly supplied by the source of the route.
    pub tag: Option<u32>,
}

impl Candidate {
    /// A candidate with no gateway to resolve.
    pub fn new(prefix: Prefix, distance: u8, route: Route) -> Candidate {
        Candidate {
            prefix,
            distance,
            route,
            gateways: Vec::new(),
            metric: None,
            rib_order: None,
            tag: None,
        }
    }

    /// The candidate with the metric `metric`.
    pub fn with_metric(mut self, metric: u32) -> Candidate {
        self.metric = Some(metric);
        self
    }

    /// A candidate of the kind `kind` whose next hops are the resolutions of
    /// the gateways `gateways`.
    pub fn via(
        prefix: Prefix,
        distance: u8,
        kind: RouteKind,
        gateways: Vec<IpAddr>,
        spans: Vec<rsim_core::SourceSpan>,
    ) -> Candidate {
        Candidate {
            prefix,
            distance,
            route: Route::new(kind, Vec::new(), spans),
            gateways,
            metric: None,
            rib_order: None,
            tag: None,
        }
    }
}

/// The resolution of a gateway whose longest match is a default route.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ThroughDefault {
    /// The default route resolves the gateway.
    Resolves,
    /// The gateway does not resolve.
    DoesNotResolve,
    /// Family-specific tracking. An unread rule affects only its own family.
    ByFamily {
        ipv4: Option<bool>,
        ipv6: Option<bool>,
    },
    /// The rule of the vendor is not known, and the route of the gateway is
    /// unknown.
    #[default]
    NotKnown,
}

impl ThroughDefault {
    /// Apply the address family of the actual gateway, including on recursive hops.
    pub fn allows(self, gateway: IpAddr) -> Option<bool> {
        match self {
            Self::Resolves => Some(true),
            Self::DoesNotResolve => Some(false),
            Self::NotKnown => None,
            Self::ByFamily { ipv4, ipv6 } => {
                if gateway.is_ipv4() {
                    ipv4
                } else {
                    ipv6
                }
            }
        }
    }

    /// True if a default route can be the longest match of a gateway.
    fn matches_default(self) -> bool {
        self != ThroughDefault::DoesNotResolve
    }
}

impl From<bool> for ThroughDefault {
    fn from(resolves: bool) -> ThroughDefault {
        if resolves {
            ThroughDefault::Resolves
        } else {
            ThroughDefault::DoesNotResolve
        }
    }
}

/// The rules for a gateway whose longest match is a default route, by the
/// kind of the candidate and the address family of its prefix.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DefaultRules {
    /// The rule for a static candidate of an IPv4 prefix.
    pub static_ipv4: ThroughDefault,
    /// The rule for a static candidate of an IPv6 prefix.
    pub static_ipv6: ThroughDefault,
    /// The rule for a candidate of each other kind.
    pub other: ThroughDefault,
}

impl DefaultRules {
    /// The rule for a candidate of `kind` for `prefix`.
    pub fn of(self, kind: RouteKind, prefix: Prefix) -> ThroughDefault {
        match kind {
            RouteKind::Static if prefix.is_ipv4() => self.static_ipv4,
            RouteKind::Static => self.static_ipv6,
            _ => self.other,
        }
    }

    /// True if a default route can be the longest match of a gateway of
    /// some candidate.
    fn matches_default(self) -> bool {
        self.static_ipv4.matches_default()
            || self.static_ipv6.matches_default()
            || self.other.matches_default()
    }
}

impl From<ThroughDefault> for DefaultRules {
    fn from(rule: ThroughDefault) -> DefaultRules {
        DefaultRules {
            static_ipv4: rule,
            static_ipv6: rule,
            other: rule,
        }
    }
}

impl From<bool> for DefaultRules {
    fn from(resolves: bool) -> DefaultRules {
        ThroughDefault::from(resolves).into()
    }
}

/// An explicit cause also applies to local and discard routes.
fn unknown(r: &Route) -> bool {
    r.unknown_code().is_some()
        || (r.next_hops().is_empty() && !matches!(r.kind, RouteKind::Local | RouteKind::Null))
}

/// The order of the kinds within one distance, after HST `simul/rib.py`:
/// connected, static, OSPF, BGP, then each other kind. A local route ranks
/// with the connected routes. A static discard has the rank of a static
/// forwarding path at the same distance. For NX-OS this is an explicit
/// simulator assumption. The Nexus 9000 9.3(x) documentation leaves
/// equal-distance Static versus BGP precedence unspecified.
fn rank(kind: RouteKind) -> (u8, u8) {
    match kind {
        RouteKind::Connected => (0, 0),
        RouteKind::Local => (0, 1),
        RouteKind::Static | RouteKind::Null => (1, 0),
        RouteKind::Learned(RouteProtocol::Ospf) => (2, 0),
        RouteKind::Learned(RouteProtocol::Bgp) => (3, 0),
        RouteKind::Learned(_) => (9, 0),
    }
}

fn same_source(a: RouteKind, b: RouteKind) -> bool {
    a == b
        || matches!(
            (a, b),
            (RouteKind::Static, RouteKind::Null) | (RouteKind::Null, RouteKind::Static)
        )
}

/// The result of the resolution of one gateway.
enum Resolved<'a> {
    /// The next hops, the spans, the dependencies and the selection of the
    /// route of the gateway.
    Hops(
        Vec<RouteNextHop>,
        &'a [SourceSpan],
        BTreeSet<Prefix>,
        Option<String>,
        bool,
    ),
    /// The resolving route is a discard route (RFC 5635 BGP RTBH).
    Null(&'a [SourceSpan], BTreeSet<Prefix>),
    /// No route, a local route, a discard route, or a dependency cycle.
    No,
    Unknown(Reason, &'a [SourceSpan], BTreeSet<Prefix>),
}

fn unknown_cause(r: &Route) -> (ReasonCode, &str) {
    r.unknown_code()
        .unwrap_or((ReasonCode::IncompleteTable, "a route with no next hop"))
}

fn add_spans(spans: &mut Vec<SourceSpan>, sources: &[SourceSpan]) {
    for source in sources {
        rsim_core::work::tick();
        if !spans.contains(source) {
            spans.push(source.clone());
        }
    }
}

type Installed = (Route, BTreeSet<Prefix>);
type Priority = (u8, (u8, u8));

/// Attributes selected alongside the installed route and its usable next
/// hops. A missing metric or tag cannot be inferred from rejected candidates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledSource {
    pub distance: u8,
    pub kind: RouteKind,
    pub metric: Option<u32>,
    pub tag: Option<u32>,
    pub dependencies: BTreeSet<Prefix>,
}

#[derive(Clone, PartialEq, Eq)]
struct Winner {
    priority: Priority,
    origin: Option<RouteKind>,
    metric: Option<u32>,
    mixed: Option<Arc<BTreeSet<Option<u32>>>>,
    tag: Option<u32>,
}

impl Winner {
    fn unknown(priority: Priority) -> Self {
        Self {
            priority,
            origin: None,
            metric: None,
            mixed: None,
            tag: None,
        }
    }
}

fn addr_bit(addr: IpAddr, bit: u8) -> usize {
    match addr {
        IpAddr::V4(v4) => ((u32::from(v4) >> (31 - bit)) & 1) as usize,
        IpAddr::V6(v6) => ((u128::from(v6) >> (127 - bit)) & 1) as usize,
    }
}

fn max_bits(addr: IpAddr) -> u8 {
    if addr.is_ipv4() { 32 } else { 128 }
}

/// The longest prefix in `trie` whose value satisfies `accept` that contains
/// `gw`, excluding `own` and excluding `/0` unless `through_default` is true.
fn trie_longest_other<V>(
    trie: &TriePrefixTable<V>,
    gw: IpAddr,
    own: Prefix,
    through_default: bool,
    accept: impl Fn(&V) -> bool,
) -> Option<(Prefix, &V)> {
    let mut node = trie.walk_root(gw.is_ipv6())?;
    let mut best: Option<(Prefix, &V)> = None;
    let limit = max_bits(gw);
    loop {
        let wn = trie.walk_node(node);
        if wn.depth > 0 && !Prefix::new(wn.key, wn.depth).contains(gw) {
            break;
        }
        if let Some((_, p, v)) = wn.entry
            && p != own
            && (through_default || p.len() > 0)
            && accept(v)
        {
            best = Some((p, v));
        }
        if wn.depth >= limit {
            break;
        }
        let bit = addr_bit(gw, wn.depth);
        match wn.children[bit] {
            Some(child) => node = child,
            None => break,
        }
    }
    best
}

fn hash_installed(prefix: Prefix, (route, deps): &Installed) -> u64 {
    let mut h = DefaultHasher::new();
    prefix.hash(&mut h);
    route.has_discard().hash(&mut h);
    route.next_hops().len().hash(&mut h);
    for hop in route.next_hops() {
        hop.interface.as_str().hash(&mut h);
        hop.gateway.hash(&mut h);
        hop.next.as_str().hash(&mut h);
    }
    route.unknown_code().hash(&mut h);
    route.spans.len().hash(&mut h);
    deps.hash(&mut h);
    h.finish()
}

#[derive(Clone, Copy, Default)]
struct InstallRules {
    static_through_null: bool,
    metric_before_age: bool,
}

impl InstallRules {
    fn of(platform: Option<crate::Platform>) -> Self {
        match platform {
            Some(crate::Platform::FrrTraditional | crate::Platform::FrrDatacenter) => Self {
                static_through_null: true,
                metric_before_age: true,
            },
            _ => Self::default(),
        }
    }
}

/// The installed routes, with the longest prefix match over a prefix trie.
struct Table<'a> {
    routes: &'a BTreeMap<Prefix, Installed>,
    trie: &'a TriePrefixTable<bool>,
    through_default: DefaultRules,
    rules: InstallRules,
}

impl Table<'_> {
    /// The resolution of `gw` for a candidate of `kind` for `own`. The
    /// route of `own` does not resolve it, a route that transitively depends
    /// on `own` does not resolve it, and a default route resolves it by the
    /// rule of `through_default` for `kind` and `own`.
    fn resolve(&self, gw: IpAddr, own: Prefix, kind: RouteKind) -> Resolved<'_> {
        let rule = self.through_default.of(kind, own);
        let Some((p, _)) =
            trie_longest_other(self.trie, gw, own, rule.allows(gw) != Some(false), |&on| on)
        else {
            return Resolved::No;
        };
        let Some((r, deps)) = self.routes.get(&p) else {
            return Resolved::No;
        };
        if deps.contains(&own) {
            return Resolved::No;
        }
        if r.unknown_code().is_none() && r.kind == RouteKind::Local {
            return Resolved::No;
        }
        let mut next_deps = deps.clone();
        next_deps.insert(p);
        let accepts_discard = kind == RouteKind::Learned(RouteProtocol::Bgp)
            || (self.rules.static_through_null && kind == RouteKind::Static);
        let discard = r.unknown_code().is_none() && r.kind == RouteKind::Null;
        if discard && !accepts_discard {
            return Resolved::No;
        }
        if p.len() == 0 && rule.allows(gw).is_none() {
            return Resolved::Unknown(
                Reason::new(
                    ReasonCode::IncompleteTable,
                    format!(
                        "next hop {gw} matches only the default route {p}, resolution through a default route not known"
                    ),
                ),
                &r.spans,
                next_deps,
            );
        }
        if discard {
            return Resolved::Null(&r.spans, next_deps);
        }
        if r.next_hops().is_empty() {
            let (code, why) = unknown_cause(r);
            return Resolved::Unknown(
                Reason::new(code, format!("next hop {gw} resolves through {p}: {why}")),
                &r.spans,
                next_deps,
            );
        }
        let hops = r
            .next_hops()
            .iter()
            .map(|h| RouteNextHop {
                interface: h.interface.clone(),
                gateway: h.gateway.or(Some(gw)),
                next: h.next.clone(),
            })
            .collect();
        Resolved::Hops(
            hops,
            &r.spans,
            next_deps,
            r.selection().map(str::to_string),
            r.has_discard() && accepts_discard,
        )
    }
}

/// The state of one candidate in a pass.
enum State {
    /// The route that the candidate gives, with its transitive prefix dependencies.
    Route(Route, BTreeSet<Prefix>),
    /// The candidate has no next hop that resolves.
    Absent,
    Unknown(Route, BTreeSet<Prefix>),
}

fn state(c: &Candidate, table: &Table<'_>) -> State {
    if c.gateways.is_empty() {
        return if unknown(&c.route) {
            State::Unknown(c.route.clone(), BTreeSet::new())
        } else {
            State::Route(c.route.clone(), BTreeSet::new())
        };
    }
    let mut hops: Vec<RouteNextHop> = c.route.next_hops().to_vec();
    let mut spans = c.route.spans.clone();
    let mut deps = BTreeSet::new();
    let mut selection = c.route.selection().map(str::to_string);
    let mut null = c.route.has_discard();
    for gw in &c.gateways {
        rsim_core::work::tick();
        match table.resolve(*gw, c.prefix, c.route.kind) {
            Resolved::Hops(h, s, d, sel, discard) => {
                null |= discard;
                hops.extend(h);
                deps.extend(d);
                selection = selection.or(sel);
                add_spans(&mut spans, s);
            }
            Resolved::Null(s, d) => {
                null = true;
                deps.extend(d);
                add_spans(&mut spans, s);
            }
            Resolved::No => {}
            Resolved::Unknown(reason, s, d) => {
                deps.extend(d);
                add_spans(&mut spans, s);
                return State::Unknown(
                    Route::unknown_with(c.route.kind, reason.code, reason.detail, spans),
                    deps,
                );
            }
        }
    }
    if null && hops.is_empty() {
        State::Route(Route::new(RouteKind::Null, Vec::new(), spans), deps)
    } else if hops.is_empty() {
        State::Absent
    } else {
        let r = Route::new(c.route.kind, hops, spans).with_discard(null);
        let r = match selection {
            Some(why) => r.with_selection(why),
            None => r,
        };
        State::Route(r, deps)
    }
}

/// FRR 10.7.1 zebra/zebra_rib.c:1276-1286, 4070. A new entry goes
/// at the head and an equal metric replaces the choice as the list is
/// traversed, so the oldest surviving entry wins. After distance, compare
/// metrics of different protocols, then prefer the older route. Input
/// ordering does not carry arrival time. The later FRR default protocol
/// distance comparison is absent in 10.7.1. A connected route has its own
/// precedence and a single protocol can still install multiple paths.
fn by_metric(
    level: &[&Candidate],
    states: &[State],
    table: &Table<'_>,
) -> Option<(Installed, Winner)> {
    let metric = |c: &Candidate| {
        c.metric
            .or_else(|| matches!(c.route.kind, RouteKind::Static | RouteKind::Null).then_some(0))
    };
    let mut viable = Vec::new();
    for (&c, s) in level.iter().zip(states) {
        if matches!(s, State::Absent) {
            continue;
        }
        if matches!(c.route.kind, RouteKind::Connected | RouteKind::Local) {
            return None;
        }
        viable.push((c, s));
    }
    let first = viable.first()?.0;
    if viable
        .iter()
        .all(|(c, _)| same_source(c.route.kind, first.route.kind))
    {
        return None;
    }
    let best = viable
        .iter()
        .filter_map(|(c, s)| matches!(s, State::Route(_, _)).then(|| metric(c)).flatten())
        .min();
    viable.retain(|(c, _)| metric(c).is_none_or(|m| best.is_none_or(|b| m <= b)));
    // Only the lowest metric still eligible for installation can reach
    // this tie. Missing order on even one tied entry leaves both possible.
    if viable.len() > 1
        && viable.iter().all(|(c, s)| {
            c.rib_order.is_some() && metric(c).is_some() && matches!(s, State::Route(..))
        })
    {
        let oldest = viable.iter().filter_map(|(c, _)| c.rib_order).min()?;
        // Several paths can belong to the same RIB entry.
        viable.retain(|(c, _)| c.rib_order == Some(oldest));
    }
    let chosen = viable.first()?.0;
    let kind = chosen.route.kind;
    if viable.iter().all(|(c, _)| same_source(c.route.kind, kind)) {
        let list = viable.iter().map(|(c, _)| (*c).clone()).collect::<Vec<_>>();
        return choose(&list, table);
    }
    let mut deps = BTreeSet::new();
    let mut spans = Vec::new();
    let mut why = "equal distance and metric, route arrival order not known";
    for (c, state) in viable {
        if metric(c).is_none() {
            why = "equal distance, route metric not known";
        }
        if let State::Route(r, d) | State::Unknown(r, d) = state {
            deps.extend(d.iter().copied());
            add_spans(&mut spans, &r.spans);
            if let State::Unknown(_, _) = state {
                let (code, cause) = unknown_cause(r);
                return Some((
                    (
                        Route::unknown_with(kind, code, cause.to_string(), spans),
                        deps,
                    ),
                    Winner::unknown((chosen.distance, rank(kind))),
                ));
            }
        }
    }
    Some((
        (Route::unknown(kind, why, spans), deps),
        Winner::unknown((chosen.distance, rank(kind))),
    ))
}

/// The route of one prefix from its candidates, in the order of
/// [`order`]. The lowest distance with a candidate that resolves or that is
/// unknown gives the route. An unknown candidate makes the route unknown
/// unless a resolved candidate at the same distance has a strictly better
/// kind rank. Else the candidates of the first kind give one route with all
/// their next hops. `None` if no candidate resolves.
fn choose(list: &[Candidate], table: &Table<'_>) -> Option<(Installed, Winner)> {
    let mut i = 0;
    while i < list.len() {
        rsim_core::work::tick();
        let distance = list[i].distance;
        let level: Vec<&Candidate> = list[i..]
            .iter()
            .take_while(|c| c.distance == distance)
            .collect();
        i += level.len();
        let states: Vec<State> = level.iter().map(|c| state(c, table)).collect();
        if table.rules.metric_before_age
            && level.len() > 1
            && let Some(choice) = by_metric(&level, &states, table)
        {
            return Some(choice);
        }
        // A recursive discard changes the forwarding action of a BGP
        // candidate without changing its priority or protocol.
        let best_route_rank = level
            .iter()
            .zip(&states)
            .find_map(|(c, s)| matches!(s, State::Route(_, _)).then(|| rank(c.route.kind)));
        let first_unknown = states.iter().find_map(|s| match s {
            State::Unknown(r, d) => Some((r, d)),
            _ => None,
        });
        if let Some((u, u_deps)) = first_unknown
            && best_route_rank.is_none_or(|rr| rr >= rank(u.kind))
        {
            let key = Winner::unknown((distance, rank(u.kind)));
            if level.len() == 1 {
                return Some(((u.clone(), u_deps.clone()), key));
            }
            let mut spans: Vec<_> = level
                .iter()
                .flat_map(|c| c.route.spans.iter().cloned())
                .collect();
            let mut deps = BTreeSet::new();
            for s in &states {
                if let State::Route(_, d) | State::Unknown(_, d) = s {
                    deps.extend(d.iter().copied());
                }
            }
            add_spans(&mut spans, &u.spans);
            let (code, why) = unknown_cause(u);
            return Some((
                (
                    Route::unknown_with(
                        u.kind,
                        code,
                        format!("a route of distance {distance}: {why}"),
                        spans,
                    ),
                    deps,
                ),
                key,
            ));
        }
        let Some(best_rank) = best_route_rank else {
            continue;
        };
        let mut selected = level
            .iter()
            .zip(&states)
            .filter_map(|(c, state)| match state {
                State::Route(_, _) if rank(c.route.kind) == best_rank => Some(*c),
                _ => None,
            });
        let Some(first) = selected.next() else {
            continue;
        };
        let mut choice = Winner {
            priority: (distance, best_rank),
            origin: Some(first.route.kind),
            metric: first.metric,
            mixed: None,
            tag: first.tag,
        };
        // Different learned protocols can share a rank. The forwarding
        // route takes only the first usable kind at that rank.
        for other in selected.filter(|c| same_source(c.route.kind, first.route.kind)) {
            if choice.tag != other.tag {
                choice.tag = None;
            }
            if first.metric != other.metric {
                let metrics = choice
                    .mixed
                    .get_or_insert_with(|| Arc::new(BTreeSet::from([first.metric])));
                Arc::make_mut(metrics).insert(other.metric);
                choice.metric = None;
            }
        }
        let same: Vec<_> = level
            .iter()
            .zip(&states)
            .filter_map(|(c, s)| match s {
                State::Route(r, d) if same_source(c.route.kind, first.route.kind) => Some((r, d)),
                _ => None,
            })
            .collect();
        let kind = same
            .iter()
            .find_map(|(r, _)| (r.kind != RouteKind::Null).then_some(r.kind))
            .unwrap_or(RouteKind::Null);
        let hops = same
            .iter()
            .flat_map(|(r, _)| r.next_hops().iter().cloned())
            .collect();
        let spans = same
            .iter()
            .flat_map(|(r, _)| r.spans.iter().cloned())
            .collect();
        let deps = same.iter().flat_map(|(_, d)| d.iter().copied()).collect();
        let route = Route::new(kind, hops, spans).with_discard(
            same.iter()
                .any(|(r, _)| r.kind == RouteKind::Null || r.has_discard()),
        );
        let route = match same.iter().find_map(|(r, _)| r.selection()) {
            Some(why) => route.with_selection(why),
            None => route,
        };
        return Some(((route, deps), choice));
    }
    None
}

/// An unread default rule can affect several candidates of the same family.
/// Resolve the rule consistently across the whole prefix, including backups.
fn select(list: &[Candidate], table: &Table<'_>) -> Option<(Installed, Winner)> {
    let mut decision = choose(list, table)?;
    if !unknown(&decision.0.0) {
        return Some(decision);
    }
    for candidate in list {
        rsim_core::work::tick();
        let rule = table
            .through_default
            .of(candidate.route.kind, candidate.prefix);
        for &gw in &candidate.gateways {
            if rule.allows(gw).is_some()
                || !matches!(trie_longest_other(table.trie, gw, candidate.prefix, true, |&on| on),
                    Some((p, _)) if p.len() == 0)
            {
                continue;
            }
            let alternative = |allowed| {
                let mut through_default = table.through_default;
                let slot = match candidate.route.kind {
                    RouteKind::Static if candidate.prefix.is_ipv4() => {
                        &mut through_default.static_ipv4
                    }
                    RouteKind::Static => &mut through_default.static_ipv6,
                    _ => &mut through_default.other,
                };
                *slot = match rule {
                    ThroughDefault::ByFamily { ipv4, ipv6 } => ThroughDefault::ByFamily {
                        ipv4: if gw.is_ipv4() { Some(allowed) } else { ipv4 },
                        ipv6: if gw.is_ipv6() { Some(allowed) } else { ipv6 },
                    },
                    _ => ThroughDefault::from(allowed),
                };
                select(
                    list,
                    &Table {
                        through_default,
                        ..*table
                    },
                )
            };
            let allowed = alternative(true);
            let forbidden = alternative(false);
            for ((route, deps), _) in allowed.iter().chain(&forbidden) {
                add_spans(&mut decision.0.0.spans, &route.spans);
                decision.0.1.extend(deps);
            }
            if let (Some(((mut a, mut deps), winner)), Some(((b, other), second))) =
                (allowed, forbidden)
                && !unknown(&a)
                && a.kind == b.kind
                && a.next_hops() == b.next_hops()
                && a.has_discard() == b.has_discard()
                && a.selection() == b.selection()
                && !unknown(&b)
            {
                deps.extend(other);
                add_spans(&mut a.spans, &b.spans);
                let choice = if winner == second {
                    winner
                } else {
                    Winner::unknown(decision.1.priority)
                };
                return Some(((a, deps), choice));
            }
            return Some(decision);
        }
    }
    Some(decision)
}

/// True if `gw` of a candidate for `own` matches a prefix in `unsettled`
/// before any settled installed route in `closure_trie`, with `through_default`
/// the rule of the candidate.
fn gateway_touches_unsettled(
    gw: IpAddr,
    own: Prefix,
    closure_trie: &TriePrefixTable<bool>,
    through_default: ThroughDefault,
) -> bool {
    trie_longest_other(
        closure_trie,
        gw,
        own,
        through_default.allows(gw) != Some(false),
        |_| true,
    )
    .is_some_and(|(_, &is_unsettled)| is_unsettled)
}

/// The candidates of a prefix in the order of the selection: by distance,
/// then by the kind (see [`rank`]), then in the order of the input.
fn order(list: &mut [Candidate]) {
    list.sort_by_key(|c| (c.distance, rank(c.route.kind)));
}

/// The bound on the passes of the next hop resolution.
pub const PASSES: usize = 64;

/// The distances and the metrics of the installed candidates of each known
/// route of `fib`, the install of `candidates`. The installed candidates of
/// a prefix have the kind of its route and the distance at which the
/// selection over the routes of `fib` gives that route, with
/// [`ThroughDefault::DoesNotResolve`] or [`ThroughDefault::Resolves`] for
/// each candidate. If neither selection gives the route, they are the
/// candidates of its kind at each distance. A candidate with no next hop
/// that resolves in that selection, or in neither selection, is not
/// installed. A candidate with no metric adds
/// `None` to the metrics.
pub fn installed_attributes(
    candidates: &[Candidate],
    fib: &Fib,
) -> BTreeMap<Prefix, (BTreeSet<u8>, BTreeSet<Option<u32>>)> {
    let mut by_prefix: BTreeMap<Prefix, Vec<Candidate>> = BTreeMap::new();
    for c in candidates {
        rsim_core::work::tick();
        by_prefix.entry(c.prefix).or_default().push(c.clone());
    }
    for list in by_prefix.values_mut() {
        order(list);
    }
    let routes: BTreeMap<Prefix, Installed> = fib
        .entries()
        .into_iter()
        .map(|(p, r)| (p, (r, BTreeSet::new())))
        .collect();
    let mut trie: TriePrefixTable<bool> = TriePrefixTable::new();
    for p in routes.keys() {
        trie.insert(*p, true);
    }
    let mut out = BTreeMap::new();
    for (&p, (r, _)) in &routes {
        if unknown(r) {
            continue;
        }
        let list = by_prefix.get(&p).map(Vec::as_slice).unwrap_or(&[]);
        let table = |resolves: bool, rules| Table {
            routes: &routes,
            trie: &trie,
            through_default: resolves.into(),
            rules,
        };
        let selected = [None, Some(crate::Platform::FrrTraditional)]
            .into_iter()
            .find_map(|platform| {
                [false, true].into_iter().find_map(|through_default| {
                    select(list, &table(through_default, InstallRules::of(platform)))
                        .filter(|((route, _), _)| route == r)
                        .map(|(_, winner)| winner)
                })
            });
        if let Some(winner) = selected {
            if winner.origin.is_some() {
                out.insert(
                    p,
                    (
                        BTreeSet::from([winner.priority.0]),
                        winner
                            .mixed
                            .map_or_else(|| BTreeSet::from([winner.metric]), Arc::unwrap_or_clone),
                    ),
                );
            }
            continue;
        }
        let same: Vec<&Candidate> = list
            .iter()
            .filter(|c| {
                c.route.kind == r.kind || r.has_discard() && same_source(c.route.kind, r.kind)
            })
            .filter(|c| {
                let absent = |through_default| {
                    matches!(
                        state(c, &table(through_default, InstallRules::default())),
                        State::Absent
                    )
                };
                !(absent(false) && absent(true))
            })
            .collect();
        let distances = same.iter().map(|c| c.distance).collect();
        let metrics = same.iter().map(|c| c.metric).collect();
        out.insert(p, (distances, metrics));
    }
    out
}

/// Attributes of a proven winner. The origin can differ from the forwarding
/// action when a gateway resolves to a discard. Only heterogeneous ECMP
/// groups need storage for more than one metric.
pub struct WinningAttributes {
    pub origin: RouteKind,
    pub distance: u8,
    pub metric: Option<u32>,
    pub mixed: Option<BTreeSet<Option<u32>>>,
}

/// Produce guard attributes in the same selection that constructs the FIB.
pub fn install_with_profile_attributes(
    candidates: Vec<Candidate>,
    through_default: DefaultRules,
    platform: crate::Platform,
) -> (Fib, impl Iterator<Item = (Prefix, WinningAttributes)>) {
    let (fib, winners) = install_ranked(
        candidates,
        through_default,
        InstallRules::of(Some(platform)),
    );
    let attributes = winners.into_iter().filter_map(|(p, w)| {
        Some((
            p,
            WinningAttributes {
                origin: w.origin?,
                distance: w.priority.0,
                metric: w.metric,
                mixed: w.mixed.map(Arc::unwrap_or_clone),
            },
        ))
    });
    (fib, attributes)
}

/// The route table of the candidates. The install stage runs up to [`PASSES`]
/// synchronous passes over the routes of the round before and tracks prefix
/// dependencies. Each prefix that oscillates, does not settle, or depends on
/// one becomes unknown. `through_default` holds the rules of the vendor
/// profile for a gateway whose longest match is a default route.
pub fn install(candidates: Vec<Candidate>, through_default: impl Into<DefaultRules>) -> Fib {
    install_ranked(candidates, through_default.into(), InstallRules::default()).0
}

/// Like [`install`], with explicit control over whether static routes whose
/// gateway resolves to a discard (`Null`) route install as a discard route
/// (FRR/VyOS behaviour).
pub fn install_with_null_static(
    candidates: Vec<Candidate>,
    through_default: impl Into<DefaultRules>,
    static_through_null: bool,
) -> Fib {
    install_ranked(
        candidates,
        through_default.into(),
        InstallRules {
            static_through_null,
            ..InstallRules::default()
        },
    )
    .0
}

/// Apply the platform's gateway resolution and inter-protocol tie rules.
pub fn install_with_profile(
    candidates: Vec<Candidate>,
    through_default: impl Into<DefaultRules>,
    platform: impl Into<Option<crate::Platform>>,
) -> Fib {
    install_ranked(
        candidates,
        through_default.into(),
        InstallRules::of(platform.into()),
    )
    .0
}

/// Return the forwarding table and the selected administrative distances.
/// Unsettled prefixes have no proven winner.
pub fn install_with_distances(
    candidates: Vec<Candidate>,
    through_default: impl Into<DefaultRules>,
) -> (Fib, BTreeMap<Prefix, u8>) {
    install_with_profile_distances(candidates, through_default.into(), None)
}

/// Retain the winning distances under the platform's static recursion rule.
pub fn install_with_profile_distances(
    candidates: Vec<Candidate>,
    through_default: DefaultRules,
    platform: Option<crate::Platform>,
) -> (Fib, BTreeMap<Prefix, u8>) {
    let (fib, priorities) = install_ranked(candidates, through_default, InstallRules::of(platform));
    (
        fib,
        priorities
            .into_iter()
            .map(|(p, w)| (p, w.priority.0))
            .collect(),
    )
}

/// Preserve the source of each settled route for redistribution. The FIB
/// contains the resolved alternatives and spans from this same selection.
pub fn install_with_sources(
    candidates: Vec<Candidate>,
    through_default: impl Into<DefaultRules>,
) -> (Fib, BTreeMap<Prefix, InstalledSource>) {
    install_with_profile_sources(candidates, through_default.into(), None)
}

/// Retain the selected sources under the platform's static recursion rule.
pub fn install_with_profile_sources(
    candidates: Vec<Candidate>,
    through_default: DefaultRules,
    platform: Option<crate::Platform>,
) -> (Fib, BTreeMap<Prefix, InstalledSource>) {
    let mut sources = BTreeMap::new();
    let (fib, _) = install_recording(
        candidates,
        through_default,
        InstallRules::of(platform),
        |p, kind, choice, deps| {
            sources.insert(
                p,
                InstalledSource {
                    distance: choice.priority.0,
                    kind,
                    metric: choice.metric,
                    tag: choice.tag,
                    dependencies: deps,
                },
            );
        },
    );
    (fib, sources)
}

#[cfg(any(test, feature = "bgp-metrics"))]
thread_local! {
    static CLOSURE_WORK: std::cell::Cell<(bool, usize)> = const { std::cell::Cell::new((false, 0)) };
}

/// Count candidate inspections in a single calculation. The reference
/// walks all prefixes until a complete pass adds none.
#[cfg(any(test, feature = "bgp-metrics"))]
pub fn measure_closure<T>(reference: bool, run: impl FnOnce() -> T) -> (T, usize) {
    struct Reset((bool, usize));
    impl Drop for Reset {
        fn drop(&mut self) {
            CLOSURE_WORK.set(self.0);
        }
    }
    let _reset = Reset(CLOSURE_WORK.replace((reference, 0)));
    (run(), CLOSURE_WORK.get().1)
}

struct Dependencies<'a> {
    by_prefix: &'a BTreeMap<Prefix, Vec<Candidate>>,
    by_gateway: &'a BTreeMap<IpAddr, Vec<Prefix>>,
    routes: &'a BTreeMap<Prefix, Installed>,
    priority: &'a BTreeMap<Prefix, Winner>,
    through_default: DefaultRules,
    rules: InstallRules,
}

impl Dependencies<'_> {
    fn candidate_hit(&self, prefix: Prefix, trie: &TriePrefixTable<bool>) -> bool {
        let installed = self.priority.get(&prefix);
        self.by_prefix[&prefix].iter().any(|c| {
            #[cfg(any(test, feature = "bgp-metrics"))]
            CLOSURE_WORK.update(|(scan, n)| (scan, n + 1));
            let priority = (c.distance, rank(c.route.kind));
            installed.is_none_or(|ip| {
                priority <= ip.priority
                    || (self.rules.metric_before_age && c.distance == ip.priority.0)
            }) && c.gateways.iter().any(|gw| {
                gateway_touches_unsettled(
                    *gw,
                    prefix,
                    trie,
                    self.through_default.of(c.route.kind, prefix),
                )
            })
        })
    }

    fn propagate(&self, unsettled: &mut BTreeSet<Prefix>, trie: &mut TriePrefixTable<bool>) {
        #[cfg(any(test, feature = "bgp-metrics"))]
        if CLOSURE_WORK.get().0 {
            self.scan(unsettled, trie);
            return;
        }
        // A winning route can already depend on a prefix that no longer
        // covers its gateway. Keep that evidence separate from possible
        // replacements, which must pass a new longest-match check.
        let mut readers = BTreeMap::<Prefix, Vec<Prefix>>::new();
        for (&prefix, (_, deps)) in self.routes {
            for dep in deps {
                readers.entry(*dep).or_default().push(prefix);
            }
        }
        let mut queue: std::collections::VecDeque<_> = unsettled.iter().copied().collect();
        while let Some(p) = queue.pop_front() {
            for &reader in readers.get(&p).into_iter().flatten() {
                if unsettled.insert(reader) {
                    trie.insert(reader, true);
                    queue.push_back(reader);
                }
            }
            // Only a gateway in this range can now see a different flag.
            // A more specific settled prefix still shields that gateway.
            for (&gw, users) in self.by_gateway.range(p.addr()..) {
                if !p.contains(gw) {
                    break;
                }
                for &user in users {
                    if !unsettled.contains(&user) && self.candidate_hit(user, trie) {
                        unsettled.insert(user);
                        trie.insert(user, true);
                        queue.push_back(user);
                    }
                }
            }
        }
    }

    #[cfg(any(test, feature = "bgp-metrics"))]
    fn scan(&self, unsettled: &mut BTreeSet<Prefix>, trie: &mut TriePrefixTable<bool>) {
        loop {
            let before = unsettled.len();
            for &prefix in self.by_prefix.keys() {
                if unsettled.contains(&prefix) {
                    continue;
                }
                let installed = self
                    .routes
                    .get(&prefix)
                    .is_some_and(|(_, deps)| deps.iter().any(|d| unsettled.contains(d)));
                if installed || self.candidate_hit(prefix, trie) {
                    unsettled.insert(prefix);
                    trie.insert(prefix, true);
                }
            }
            if unsettled.len() == before {
                return;
            }
        }
    }
}

fn install_ranked(
    candidates: Vec<Candidate>,
    through_default: DefaultRules,
    rules: InstallRules,
) -> (Fib, BTreeMap<Prefix, Winner>) {
    install_recording(candidates, through_default, rules, |_, _, _, _| {})
}

fn install_recording(
    candidates: Vec<Candidate>,
    through_default: DefaultRules,
    rules: InstallRules,
    mut record: impl FnMut(Prefix, RouteKind, &Winner, BTreeSet<Prefix>),
) -> (Fib, BTreeMap<Prefix, Winner>) {
    let mut by_prefix: BTreeMap<Prefix, Vec<Candidate>> = BTreeMap::new();
    for c in candidates {
        rsim_core::work::tick();
        by_prefix.entry(c.prefix).or_default().push(c);
    }
    let mut by_gateway: BTreeMap<IpAddr, Vec<Prefix>> = BTreeMap::new();
    for (&prefix, list) in &mut by_prefix {
        order(list);
        let mut gws = BTreeSet::new();
        for c in list.iter() {
            gws.extend(c.gateways.iter().copied());
        }
        for gw in gws {
            by_gateway.entry(gw).or_default().push(prefix);
        }
    }
    let mut routes: BTreeMap<Prefix, Installed> = BTreeMap::new();
    let mut priority: BTreeMap<Prefix, Winner> = BTreeMap::new();
    let mut trie: TriePrefixTable<bool> = TriePrefixTable::new();
    let mut state_hashes: Vec<u64> = vec![0];
    let mut pass_undo: Vec<Vec<(Prefix, Option<Installed>)>> = Vec::new();
    let mut current_hash: u64 = 0;
    let mut dirty: Vec<Prefix> = by_prefix.keys().copied().collect();
    let mut unsettled: BTreeSet<Prefix> = BTreeSet::new();
    let mut cycle_length = None;

    for pass in 0..PASSES {
        let table = Table {
            routes: &routes,
            trie: &trie,
            through_default,
            rules,
        };
        let mut updates: Vec<(Prefix, Option<(Installed, Winner)>)> = Vec::new();
        for &prefix in &dirty {
            let next_val = select(&by_prefix[&prefix], &table);
            let same = match (next_val.as_ref().map(|(i, _)| i), routes.get(&prefix)) {
                (Some(a), Some(b)) => a == b,
                (None, None) => true,
                _ => false,
            };
            if !same {
                updates.push((prefix, next_val));
            } else if let Some((_, rank)) = next_val {
                // A different candidate can resolve to the same forwarding state.
                priority.insert(prefix, rank);
            }
        }
        if updates.is_empty() {
            break;
        }
        let mut undo: Vec<(Prefix, Option<Installed>)> = Vec::with_capacity(updates.len());
        let mut changed_trie: TriePrefixTable<()> = TriePrefixTable::new();
        let mut changed_prefixes: Vec<Prefix> = Vec::with_capacity(updates.len());
        for (prefix, next_val) in updates {
            let old = routes.remove(&prefix);
            if let Some(ref o) = old {
                current_hash ^= hash_installed(prefix, o);
            }
            match next_val {
                Some((inst, prio)) => {
                    current_hash ^= hash_installed(prefix, &inst);
                    routes.insert(prefix, inst);
                    priority.insert(prefix, prio);
                    trie.insert(prefix, true);
                }
                None => {
                    priority.remove(&prefix);
                    trie.insert(prefix, false);
                }
            }
            undo.push((prefix, old));
            changed_prefixes.push(prefix);
            if through_default.matches_default() || prefix.len() > 0 {
                changed_trie.insert(prefix, ());
            }
        }
        pass_undo.push(undo);

        for (first, &h) in state_hashes.iter().enumerate() {
            if h != current_hash {
                continue;
            }
            let mut first_old: BTreeMap<Prefix, &Option<Installed>> = BTreeMap::new();
            for step in &pass_undo[first..] {
                for (prefix, old) in step {
                    first_old.entry(*prefix).or_insert(old);
                }
            }
            if first_old
                .iter()
                .all(|(p, old)| routes.get(p) == old.as_ref())
            {
                unsettled.extend(first_old.keys().copied());
                cycle_length = Some(pass_undo.len() - first);
                break;
            }
        }
        if cycle_length.is_some() {
            break;
        }
        if pass + 1 == PASSES {
            unsettled.extend(changed_prefixes.iter().copied());
            break;
        }
        state_hashes.push(current_hash);

        let mut next_dirty = BTreeSet::new();
        if !changed_trie.is_empty() {
            for (&gw, ps) in &by_gateway {
                if changed_trie.longest_match(gw).is_some() {
                    next_dirty.extend(ps.iter().copied());
                }
            }
        }
        dirty = next_dirty.into_iter().collect();
        if dirty.is_empty() {
            break;
        }
    }

    if !unsettled.is_empty() {
        let (code, why) = match cycle_length {
            Some(length) => (
                ReasonCode::RoutingCycle,
                format!("next hop resolution repeats a cycle of {length} passes"),
            ),
            None => (
                ReasonCode::RoutingBudget,
                format!("next hop resolution reached the limit of {PASSES} passes"),
            ),
        };
        let mut closure_trie: TriePrefixTable<bool> = TriePrefixTable::new();
        for &p in routes.keys() {
            closure_trie.insert(p, false);
        }
        for &p in &unsettled {
            closure_trie.insert(p, true);
        }
        Dependencies {
            by_prefix: &by_prefix,
            by_gateway: &by_gateway,
            routes: &routes,
            priority: &priority,
            through_default,
            rules,
        }
        .propagate(&mut unsettled, &mut closure_trie);
        for p in &unsettled {
            priority.remove(p);
            let list = &by_prefix[p];
            let spans = list
                .iter()
                .flat_map(|c| c.route.spans.iter().cloned())
                .collect();
            routes.insert(
                *p,
                (
                    Route::unknown_with(list[0].route.kind, code, why.clone(), spans),
                    BTreeSet::new(),
                ),
            );
        }
    }
    let mut fib = Fib::new();
    for (p, (r, deps)) in routes {
        if let Some(choice) = priority.get(&p) {
            record(p, r.kind, choice, deps);
        }
        fib.insert(p, r);
    }
    (fib, priority)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::{FunctionId, InterfaceId, SourceSpan};

    fn hop(i: &str) -> RouteNextHop {
        RouteNextHop {
            interface: InterfaceId::new(i),
            gateway: None,
            next: FunctionId::new("r/next"),
        }
    }

    fn via(i: &str, gw: &str) -> RouteNextHop {
        RouteNextHop {
            gateway: Some(gw.parse().unwrap()),
            ..hop(i)
        }
    }

    fn span() -> Vec<SourceSpan> {
        vec![SourceSpan::new("r/config", 1, 1)]
    }

    fn cand(p: &str, d: u8, kind: RouteKind, hops: &[&str]) -> Candidate {
        Candidate::new(
            p.parse().unwrap(),
            d,
            Route::new(kind, hops.iter().map(|h| hop(h)).collect(), span()),
        )
    }

    fn gw(p: &str, d: u8, gateway: &str) -> Candidate {
        Candidate::via(
            p.parse().unwrap(),
            d,
            RouteKind::Static,
            vec![gateway.parse().unwrap()],
            span(),
        )
    }

    fn get(fib: &Fib, p: &str) -> Option<Route> {
        fib.get(&p.parse().unwrap())
    }

    #[test]
    fn explicit_uncertainty_survives_terminal_kinds_and_recursive_resolution() {
        let span = SourceSpan::line("routes", 5);
        for kind in [RouteKind::Null, RouteKind::Local] {
            let code = rsim_core::ReasonCode::NotCollected;
            let origin = "192.0.2.0/24";
            let via = "198.51.100.0/24";
            let r = Route::unknown_with(kind, code, "missing distance", vec![span.clone()]);
            let fib = install(
                vec![
                    Candidate::new(origin.parse().unwrap(), 1, r),
                    gw(via, 1, "192.0.2.1"),
                ],
                false,
            );
            for p in [origin, via] {
                let r = get(&fib, p).unwrap();
                let (actual, why) = r.unknown_code().unwrap();
                assert_eq!(actual, code);
                assert!(why.contains("missing distance"));
                assert!(r.spans.contains(&span));
            }
        }
    }

    #[test]
    fn frr_10_7_1_compares_equal_distance_routes_by_metric_then_observed_rib_order() {
        let p = "203.0.113.0/24";
        let bgp = RouteKind::Learned(RouteProtocol::Bgp);
        for platform in [
            crate::Platform::FrrTraditional,
            crate::Platform::FrrDatacenter,
        ] {
            for reverse in [false, true] {
                for (a, b, by_metric) in [
                    (0, 0, None),
                    (20, 20, None),
                    (0, 20, Some(RouteKind::Static)),
                    (30, 20, Some(bgp)),
                ] {
                    for (left, right, by_age) in [
                        (None, None, None),
                        (Some(42), None, None),
                        (None, Some(43), None),
                        (Some(42), Some(42), None),
                        (Some(42), Some(43), Some(RouteKind::Static)),
                        (Some(43), Some(42), Some(bgp)),
                    ] {
                        let mut fixed = cand(p, 20, RouteKind::Static, &["static"]).with_metric(a);
                        let mut peer = cand(p, 20, bgp, &["peer"]).with_metric(b);
                        fixed.rib_order = left;
                        peer.rib_order = right;
                        let mut list = vec![fixed, peer];
                        if reverse {
                            list.reverse();
                        }
                        let case = format!(
                            "{platform:?} metrics {a}/{b}, order {left:?}/{right:?}, reverse {reverse}"
                        );
                        let f = install_with_profile(list, false, platform);
                        let route = get(&f, p).unwrap();
                        if let Some(winner) = by_metric.or(by_age) {
                            assert_eq!(route.kind, winner, "{case}");
                            assert_eq!(
                                route.next_hops(),
                                [hop(if winner == bgp { "peer" } else { "static" })],
                                "{case}"
                            );
                            assert!(!unknown(&route), "{case}");
                        } else {
                            assert_eq!(
                                route.unknown_code(),
                                Some((
                                    rsim_core::ReasonCode::IncompleteTable,
                                    "equal distance and metric, route arrival order not known"
                                )),
                                "{case}"
                            );
                            assert!(route.next_hops().is_empty(), "{case}");
                        }
                    }
                }
                // A failed recursive next hop removes even the oldest entry.
                let mut absent = gw(p, 20, "192.0.2.99").with_metric(0);
                absent.rib_order = Some(1);
                let mut paths = vec![absent, cand(p, 20, bgp, &["peer"]).with_metric(0)];
                if reverse {
                    paths.reverse();
                }
                let route = get(&install_with_profile(paths, false, platform), p).unwrap();
                assert_eq!(route.kind, bgp);
                assert_eq!(route.next_hops(), [hop("peer")]);
            }
        }
    }

    #[test]
    fn nxos_model_ranks_static_before_bgp_at_equal_distance_independent_of_metric_and_age() {
        let p = "203.0.113.0/24";
        let bgp = RouteKind::Learned(RouteProtocol::Bgp);
        // HST simul/rib.py ranking. Hardware parity remains unverified.
        for (a, b) in [(0, 0), (0, 20), (30, 20), (20, 20)] {
            for (left, right) in [(None, None), (Some(42), Some(43)), (Some(43), Some(42))] {
                for reverse in [false, true] {
                    let mut fixed = cand(p, 20, RouteKind::Static, &["static"]).with_metric(a);
                    let mut peer = cand(p, 20, bgp, &["peer"]).with_metric(b);
                    fixed.rib_order = left;
                    peer.rib_order = right;
                    let mut list = vec![fixed, peer];
                    if reverse {
                        list.reverse();
                    }
                    let control = install_with_profile(list, false, crate::Platform::Nxos);
                    let route = get(&control, p).unwrap();
                    assert_eq!(
                        route.kind,
                        RouteKind::Static,
                        "{a}/{b} order {left:?}/{right:?} reverse {reverse}"
                    );
                    assert_eq!(route.next_hops(), [hop("static")]);
                    assert!(!unknown(&route));
                }
            }
        }
    }

    #[test]
    fn installation_preserves_typed_unknowns_through_equal_distance_and_recursive_routes() {
        use rsim_core::ReasonCode;
        let origin = "192.0.2.0/24";
        let first = "198.51.100.0/24";
        let second = "203.0.113.0/24";
        let kind = RouteKind::Learned(RouteProtocol::Bgp);
        let evidence = SourceSpan::new("r/bgp", 5, 6);
        for code in [
            ReasonCode::NotCollected,
            ReasonCode::IncompleteTable,
            ReasonCode::RoutingBudget,
            ReasonCode::RoutingCycle,
            ReasonCode::RoutingInternal,
        ] {
            for tied in [false, true] {
                let mut candidates = vec![
                    Candidate::new(
                        origin.parse().unwrap(),
                        20,
                        Route::unknown_with(kind, code, "peer coverage", vec![evidence.clone()]),
                    ),
                    gw(first, 1, "192.0.2.1"),
                    gw(second, 1, "198.51.100.1"),
                    cand("0.0.0.0/0", 1, RouteKind::Static, &["fallback"]),
                ];
                if tied {
                    candidates.push(cand(origin, 20, kind, &["alternate"]));
                    candidates.push(cand(first, 1, RouteKind::Static, &["alternate"]));
                }
                for _ in 0..2 {
                    let fib = install(candidates.clone(), false);
                    for prefix in [origin, first, second] {
                        let route = get(&fib, prefix).unwrap();
                        let (actual, why) = route.unknown_code().unwrap();
                        assert_eq!(actual, code, "{prefix} tied={tied}");
                        assert!(why.contains("peer coverage"));
                        assert!(route.spans.contains(&evidence), "{prefix} tied={tied}");
                    }
                    assert!(get(&fib, "0.0.0.0/0").unwrap().unknown_code().is_none());
                    candidates.reverse();
                }
            }
        }
    }

    #[test]
    fn installed_source_matches_the_independent_static_bgp_transition_table() {
        let p = "203.0.113.64/26";
        let prefix: Prefix = p.parse().unwrap();
        let kind = RouteKind::Learned(RouteProtocol::Bgp);
        let via_source = |kind, distance, gateway, metric, tag, line| {
            let mut c = gw(p, distance, gateway).with_metric(metric);
            c.route.kind = kind;
            c.route.spans = vec![SourceSpan::line("routes", line)];
            c.tag = Some(tag);
            c
        };
        let primary = via_source(RouteKind::Static, 1, "192.0.2.1", 11, 7, 1);
        let floating = via_source(RouteKind::Static, 250, "192.0.2.13", 13, 42, 2);
        let external = via_source(kind, 20, "192.0.2.5", 31, 91, 3);
        let second = via_source(kind, 20, "192.0.2.9", 37, 91, 4);
        let mut tied = primary.clone();
        tied.distance = 20;
        let mut drop = cand(p, 1, RouteKind::Null, &[]).with_metric(0);
        drop.tag = Some(27);
        let mut fixed = cand("192.0.2.4/30", 0, RouteKind::Connected, &["peer"]);
        fixed.route.spans = vec![SourceSpan::line("connected", 5)];
        let control = cand("198.51.100.0/24", 0, RouteKind::Connected, &["control"]);
        let backup = cand("192.0.2.12/30", 0, RouteKind::Connected, &["backup"]);
        let link = cand("192.0.2.0/30", 0, RouteKind::Connected, &["primary"]);
        let alternate = cand("192.0.2.8/30", 0, RouteKind::Connected, &["alternate"]);
        let base = vec![
            primary.clone(),
            floating.clone(),
            external.clone(),
            second.clone(),
            fixed.clone(),
            backup.clone(),
            control.clone(),
        ];
        let verify = |mut candidates: Vec<Candidate>,
                      winner: &Candidate,
                      hops: Vec<RouteNextHop>,
                      deps: Vec<Prefix>,
                      metric: Option<u32>| {
            for _ in 0..2 {
                let (fib, sources) = install_with_sources(candidates.clone(), false);
                let actual = &sources[&prefix];
                let route = get(&fib, p).unwrap();
                assert_eq!(actual.distance, winner.distance);
                assert_eq!(actual.kind, winner.route.kind);
                assert_eq!(route.kind, actual.kind);
                assert_eq!(actual.tag, winner.tag);
                assert_eq!(actual.metric, metric);
                assert_eq!(route.next_hops(), hops);
                assert_eq!(actual.dependencies, deps.iter().copied().collect());
                assert!(route.spans.contains(&winner.route.spans[0]));
                assert_eq!(fib.get(&control.prefix).unwrap(), control.route);
                candidates.reverse();
            }
        };
        // The distance-1 and second BGP gateways are absent.
        verify(
            base.clone(),
            &external,
            vec![via("peer", "192.0.2.5")],
            vec![fixed.prefix],
            Some(31),
        );
        let mut restored = base.clone();
        restored.push(link.clone());
        verify(
            restored.clone(),
            &primary,
            vec![via("primary", "192.0.2.1")],
            vec![link.prefix],
            Some(11),
        );
        restored[0] = tied.clone();
        verify(
            restored,
            &tied,
            vec![via("primary", "192.0.2.1")],
            vec![link.prefix],
            Some(11),
        );
        let mut both = base.clone();
        both.push(alternate.clone());
        verify(
            both,
            &external,
            vec![via("alternate", "192.0.2.9"), via("peer", "192.0.2.5")],
            vec![fixed.prefix, alternate.prefix],
            None,
        );
        let mut withdrawn = base.clone();
        withdrawn.retain(|c| c.route.kind != kind);
        verify(
            withdrawn.clone(),
            &floating,
            vec![via("backup", "192.0.2.13")],
            vec![backup.prefix],
            Some(13),
        );
        withdrawn.retain(|c| c.distance != 250);
        let (fib, sources) = install_with_sources(withdrawn, false);
        assert!(fib.get(&prefix).is_none());
        assert!(!sources.contains_key(&prefix));
        let mut discarded = base.clone();
        discarded.push(drop.clone());
        verify(discarded, &drop, vec![], vec![], Some(0));
        let mut unknown = base;
        unknown.push(Candidate::new(
            link.prefix,
            0,
            Route::unknown(RouteKind::Connected, "primary unresolved", vec![]),
        ));
        let (fib, sources) = install_with_sources(unknown, false);
        assert!(
            fib.get(&prefix)
                .unwrap()
                .unknown_reason()
                .unwrap()
                .contains("primary unresolved")
        );
        assert_eq!(sources[&prefix].metric, None);
        assert_eq!(sources[&prefix].tag, None);
        assert_eq!(sources[&prefix].dependencies, [link.prefix].into());
    }

    #[test]
    fn equal_rank_alternatives_do_not_merge_attributes_between_protocols() {
        let p = "203.0.113.64/26";
        let overlay = RouteKind::Learned(RouteProtocol::Overlay);
        let other = RouteKind::Learned(RouteProtocol::Other);
        let tagged = |kind, interface, metric, tag| {
            let mut c = cand(p, 20, kind, &[interface]).with_metric(metric);
            c.tag = Some(tag);
            c
        };
        for distance in [19, 20, 21] {
            let mut candidates = [
                tagged(overlay, "eth0", 11, 42),
                tagged(other, "eth1", 17, 7),
            ];
            candidates[0].distance = distance;
            for _ in 0..2 {
                let (fib, sources) = install_with_sources(candidates.to_vec(), false);
                let route = get(&fib, p).unwrap();
                let selected = candidates
                    .iter()
                    .find(|c| c.route.kind == route.kind)
                    .unwrap();
                assert_eq!(selected.distance, distance.min(20));
                assert_eq!(route.next_hops(), selected.route.next_hops());
                let source = &sources[&selected.prefix];
                assert_eq!(source.kind, route.kind);
                assert_eq!(source.metric, selected.metric);
                assert_eq!(source.tag, selected.tag);
                candidates.reverse();
            }
        }
    }

    #[test]
    fn only_usable_winners_contribute_attributes_and_dependencies() {
        let p = "203.0.113.0/24";
        let tagged = |distance, hop, metric, tag| {
            let mut c = gw(p, distance, hop).with_metric(metric);
            c.tag = Some(tag);
            c
        };
        let base = vec![
            cand("192.0.2.0/24", 0, RouteKind::Connected, &["eth0"]),
            tagged(1, "198.51.100.1", 1, 7),
            tagged(250, "192.0.2.1", 11, 42),
            tagged(250, "198.51.100.2", 2, 3),
        ];
        for extra in [false, true] {
            let mut inputs = base.clone();
            if extra {
                inputs.push(tagged(250, "192.0.2.2", 11, 43));
            }
            for reverse in [false, true] {
                if reverse {
                    inputs.reverse();
                }
                let (fib, sources) = install_with_sources(inputs.clone(), false);
                let src = &sources[&p.parse::<Prefix>().unwrap()];
                assert_eq!(src.distance, 250);
                assert_eq!(src.kind, RouteKind::Static);
                assert_eq!(src.metric, Some(11));
                assert_eq!(src.tag, (!extra).then_some(42));
                assert_eq!(
                    src.dependencies,
                    BTreeSet::from(["192.0.2.0/24".parse().unwrap()])
                );
                let mut expected = vec![via("eth0", "192.0.2.1")];
                if extra {
                    expected.push(via("eth0", "192.0.2.2"));
                }
                assert_eq!(get(&fib, p).unwrap().next_hops(), expected);
            }
        }
    }
    #[test]
    fn the_lowest_distance_wins_and_a_floating_static_route_installs_alone() {
        let fib = install(
            vec![
                cand("192.0.2.0/24", 1, RouteKind::Static, &["eth1"]),
                cand("192.0.2.0/24", 0, RouteKind::Connected, &["eth0"]),
                cand("198.51.100.0/24", 250, RouteKind::Static, &["eth2"]),
            ],
            false,
        );
        let r = get(&fib, "192.0.2.0/24").unwrap();
        assert_eq!(r.kind, RouteKind::Connected);
        assert_eq!(r.next_hops(), [hop("eth0")]);
        let f = get(&fib, "198.51.100.0/24").unwrap();
        assert_eq!(f.next_hops(), [hop("eth2")]);
        for (left, right, winner) in [(10, 20, "a"), (20, 10, "b")] {
            let net = "203.0.113.0/24";
            let (f, src) = install_with_sources(
                vec![
                    cand(net, left, RouteKind::Static, &["a"]),
                    cand(net, right, RouteKind::Static, &["b"]),
                ],
                false,
            );
            assert_eq!(get(&f, net).unwrap().next_hops(), [hop(winner)]);
            assert_eq!(src[&net.parse::<Prefix>().unwrap()].distance, 10);
        }
    }

    #[test]
    fn candidates_of_one_distance_merge_their_next_hops_and_an_unknown_one_makes_the_route_unknown()
    {
        let fib = install(
            vec![
                cand("192.0.2.0/24", 1, RouteKind::Static, &["eth1"]),
                cand("192.0.2.0/24", 1, RouteKind::Static, &["eth0"]),
                cand("198.51.100.0/24", 1, RouteKind::Static, &["eth1"]),
                cand("198.51.100.0/24", 1, RouteKind::Static, &[]),
                cand("198.51.100.0/24", 5, RouteKind::Static, &["eth2"]),
            ],
            false,
        );
        let r = get(&fib, "192.0.2.0/24").unwrap();
        assert_eq!(r.next_hops(), [hop("eth0"), hop("eth1")]);
        assert!(get(&fib, "198.51.100.0/24").unwrap().next_hops().is_empty());
        let gap = get(&fib, "198.51.100.0/24").unwrap();
        assert!(!gap.has_discard());
        assert_eq!(
            gap.unknown_code(),
            Some((
                ReasonCode::IncompleteTable,
                "a route of distance 1: a route with no next hop"
            ))
        );
        let null = install(
            vec![cand("198.51.100.0/24", 1, RouteKind::Null, &[])],
            false,
        );
        let r = get(&null, "198.51.100.0/24").unwrap();
        assert_eq!(r.kind, RouteKind::Null);
        assert!(r.unknown_code().is_none());
    }

    #[test]
    fn only_a_selected_discard_joins_the_forwarding_group() {
        let p = "203.0.113.0/24";
        for distance in [1, 2, 3] {
            for reverse in [false, true] {
                let mut candidates = vec![
                    cand(p, distance, RouteKind::Null, &[]),
                    cand(p, 2, RouteKind::Static, &["eth0"]),
                ];
                if reverse {
                    candidates.reverse();
                }
                let fib = install(candidates, false);
                let r = get(&fib, p).unwrap();
                assert_eq!(r.kind == RouteKind::Null, distance == 1);
                assert_eq!(r.has_discard(), distance == 2);
                if distance >= 2 {
                    assert_eq!(r.next_hops(), [hop("eth0")]);
                }
                assert_eq!(r.next_hops().is_empty(), distance == 1);
            }
        }
        for reverse in [false, true] {
            let mut candidates = vec![
                cand("203.0.113.0/24", 1, RouteKind::Null, &[]),
                cand("203.0.113.0/24", 1, RouteKind::Static, &["eth1"]),
                cand(
                    "198.51.100.0/24",
                    20,
                    RouteKind::Learned(RouteProtocol::Bgp),
                    &["eth2"],
                ),
                cand(
                    "198.51.100.0/24",
                    20,
                    RouteKind::Learned(RouteProtocol::Ospf),
                    &["eth1"],
                ),
            ];
            if reverse {
                candidates.reverse();
            }
            let fib = install(candidates, false);
            let s = get(&fib, "203.0.113.0/24").unwrap();
            assert_eq!(s.kind, RouteKind::Static);
            assert_eq!(s.next_hops(), [hop("eth1")]);
            let o = get(&fib, "198.51.100.0/24").unwrap();
            assert_eq!(o.kind, RouteKind::Learned(RouteProtocol::Ospf));
            assert_eq!(o.next_hops(), [hop("eth1")]);
            assert!(s.has_discard());
            assert!(!o.has_discard());
        }
    }

    #[test]
    fn a_gateway_resolves_recursively_and_a_floating_static_route_installs_when_the_better_one_does_not_resolve()
     {
        crate::cases::check!(
        a_gateway_resolves_recursively_and_a_floating_static_route_installs_when_the_better_one_does_not_resolve_case,
        a_gateway_resolves_through_the_route_of_a_later_prefix,
        );
    }

    fn a_gateway_resolves_recursively_and_a_floating_static_route_installs_when_the_better_one_does_not_resolve_case()
     {
        let fib = install(
            vec![
                cand("192.0.2.0/24", 0, RouteKind::Connected, &["eth0"]),
                // 198.51.100.9 resolves through 198.51.100.0/24, which
                // resolves through the connected network of eth0.
                gw("203.0.113.0/24", 1, "198.51.100.9"),
                gw("198.51.100.0/24", 1, "192.0.2.1"),
                // 10.0.0.1 is in no route, so the route of distance 250 wins.
                gw("100.64.0.0/10", 1, "10.0.0.1"),
                gw("100.64.0.0/10", 250, "192.0.2.2"),
            ],
            false,
        );
        assert_eq!(
            get(&fib, "198.51.100.0/24").unwrap().next_hops(),
            [via("eth0", "192.0.2.1")]
        );
        assert_eq!(
            get(&fib, "203.0.113.0/24").unwrap().next_hops(),
            [via("eth0", "192.0.2.1")]
        );
        assert_eq!(
            get(&fib, "100.64.0.0/10").unwrap().next_hops(),
            [via("eth0", "192.0.2.2")]
        );
    }

    #[test]
    fn a_gateway_does_not_resolve_through_the_route_itself_and_a_default_route_needs_the_profile_flag()
     {
        let cands = || {
            vec![
                cand("192.0.2.0/24", 0, RouteKind::Connected, &["eth0"]),
                gw("0.0.0.0/0", 1, "192.0.2.1"),
                gw("198.51.100.0/24", 1, "198.51.100.1"),
                gw("203.0.113.0/24", 1, "10.0.0.1"),
            ]
        };
        let off = install(cands(), false);
        assert!(get(&off, "198.51.100.0/24").is_none());
        assert!(get(&off, "203.0.113.0/24").is_none());
        let on = install(cands(), true);
        assert_eq!(
            get(&on, "198.51.100.0/24").unwrap().next_hops(),
            [via("eth0", "192.0.2.1")]
        );
        assert_eq!(
            get(&on, "203.0.113.0/24").unwrap().next_hops(),
            [via("eth0", "192.0.2.1")]
        );
    }

    #[test]
    fn recursive_discard_requires_default_permission_and_preserves_a_common_action() {
        use crate::Platform::{FrrTraditional, Nxos};
        for (prefix, via, default, specific) in [
            (
                "198.51.100.0/24",
                "203.0.113.5",
                "0.0.0.0/0",
                "203.0.113.0/24",
            ),
            (
                "2001:db8:1::/48",
                "2001:db8:2::5",
                "::/0",
                "2001:db8:2::/48",
            ),
        ] {
            let inputs = |gateway: &str, backup: Candidate| {
                vec![
                    cand(gateway, 1, RouteKind::Null, &[]),
                    gw(prefix, 1, via).with_metric(5),
                    backup,
                ]
            };
            let backup = cand(prefix, 200, RouteKind::Static, &["backup"]);
            for (gateway, rule, platform, expected) in [
                (default, ThroughDefault::NotKnown, FrrTraditional, None),
                (
                    default,
                    ThroughDefault::Resolves,
                    FrrTraditional,
                    Some(RouteKind::Null),
                ),
                (
                    default,
                    ThroughDefault::DoesNotResolve,
                    FrrTraditional,
                    Some(RouteKind::Static),
                ),
                (
                    default,
                    ThroughDefault::NotKnown,
                    Nxos,
                    Some(RouteKind::Static),
                ),
                (
                    specific,
                    ThroughDefault::NotKnown,
                    FrrTraditional,
                    Some(RouteKind::Null),
                ),
            ] {
                let (fib, mut attrs) = install_with_profile_attributes(
                    inputs(gateway, backup.clone()),
                    rule.into(),
                    platform,
                );
                let route = get(&fib, prefix).unwrap();
                let winner = attrs.find(|(p, _)| p.to_string() == prefix).map(|(_, w)| w);
                match expected {
                    Some(kind) => {
                        assert_eq!(route.kind, kind);
                        assert!(route.unknown_code().is_none());
                        let w = winner.unwrap();
                        assert_eq!(w.origin, RouteKind::Static);
                        assert_eq!(w.distance, if kind == RouteKind::Null { 1 } else { 200 });
                    }
                    None => {
                        assert_eq!(route.unknown_code().unwrap().0, ReasonCode::IncompleteTable);
                        assert!(winner.is_none());
                    }
                }
            }
            let (fib, mut attrs) = install_with_profile_attributes(
                inputs(default, cand(prefix, 200, RouteKind::Null, &[])),
                ThroughDefault::NotKnown.into(),
                FrrTraditional,
            );
            let route = get(&fib, prefix).unwrap();
            assert_eq!(route.kind, RouteKind::Null);
            assert!(route.unknown_code().is_none());
            assert!(!attrs.any(|(p, _)| p.to_string() == prefix));
        }
    }

    #[test]
    fn guard_projection_includes_only_usable_ecmp_members() {
        let prefix = "198.51.100.0/24";
        let candidates = vec![
            cand("203.0.113.0/24", 1, RouteKind::Null, &[]),
            gw(prefix, 1, "203.0.113.5").with_metric(5),
            gw(prefix, 1, "192.0.2.1").with_metric(30),
            cand(prefix, 1, RouteKind::Static, &["backup"]),
            cand(prefix, 200, RouteKind::Static, &["worse"]).with_metric(40),
        ];
        let (fib, mut attrs) = install_with_profile_attributes(
            candidates.clone(),
            false.into(),
            crate::Platform::FrrTraditional,
        );
        let route = get(&fib, prefix).unwrap();
        assert!(route.has_discard());
        assert_eq!(route.next_hops(), [hop("backup")]);
        let p = prefix.parse::<Prefix>().unwrap();
        let (_, winner) = attrs.find(|(q, _)| *q == p).unwrap();
        let metrics = BTreeSet::from([None, Some(5)]);
        assert_eq!(winner.mixed.as_ref(), Some(&metrics));
        assert_eq!(
            installed_attributes(&candidates, &fib)[&p],
            (BTreeSet::from([1]), metrics)
        );
    }

    #[test]
    fn a_gateway_that_only_a_default_route_covers_is_unknown_with_no_known_rule() {
        let fib = install(
            vec![
                cand("192.0.2.0/26", 0, RouteKind::Connected, &["eth0"]),
                gw("0.0.0.0/0", 1, "192.0.2.1"),
                gw("198.51.100.0/24", 1, "192.0.2.200"),
                gw("203.0.113.0/24", 1, "198.51.100.1"),
            ],
            ThroughDefault::NotKnown,
        );
        assert_eq!(
            get(&fib, "0.0.0.0/0").unwrap().next_hops(),
            [via("eth0", "192.0.2.1")]
        );
        let r = get(&fib, "198.51.100.0/24").unwrap();
        assert!(r.next_hops().is_empty());
        let (code, detail) = r.unknown_code().unwrap();
        assert_eq!(code, ReasonCode::IncompleteTable);
        assert!(
            detail.contains("192.0.2.200")
                && detail.contains("0.0.0.0/0")
                && detail.contains("default")
        );
        assert_eq!(r.spans, span());
        let d = get(&fib, "203.0.113.0/24").unwrap();
        assert!(d.next_hops().is_empty());
        assert!(
            d.unknown_reason()
                .unwrap()
                .starts_with("next hop 198.51.100.1 resolves through 198.51.100.0/24")
        );
        assert_eq!(d.unknown_code().unwrap().0, ReasonCode::IncompleteTable);
        assert_eq!(d.spans, span());
        for allow in [true, false] {
            let f = install(
                vec![
                    cand("192.0.2.0/26", 0, RouteKind::Connected, &["eth0"]),
                    gw("0.0.0.0/0", 1, "192.0.2.1"),
                    gw("198.51.100.0/24", 1, "192.0.2.200"),
                    gw("203.0.113.0/24", 1, "198.51.100.1"),
                ],
                allow,
            );
            for prefix in ["198.51.100.0/24", "203.0.113.0/24"] {
                let route = get(&f, prefix);
                if allow {
                    assert_eq!(route.unwrap().next_hops(), [via("eth0", "192.0.2.1")]);
                } else {
                    assert!(route.is_none());
                }
            }
        }
    }

    #[test]
    fn the_rule_of_a_gateway_through_a_default_route_follows_the_kind_and_the_family() {
        let bgp = |p: &str, gateway: &str| {
            Candidate::via(
                p.parse().unwrap(),
                20,
                RouteKind::Learned(RouteProtocol::Bgp),
                vec![gateway.parse().unwrap()],
                span(),
            )
        };
        let fib = install(
            vec![
                cand("192.0.2.0/26", 0, RouteKind::Connected, &["eth0"]),
                cand("2001:db8::/64", 0, RouteKind::Connected, &["eth0"]),
                gw("0.0.0.0/0", 1, "192.0.2.1"),
                gw("::/0", 1, "2001:db8::1"),
                gw("198.51.100.0/24", 1, "192.0.2.200"),
                gw("2001:db8:1::/48", 1, "2001:db8:ff::1"),
                bgp("203.0.113.0/24", "192.0.2.201"),
            ],
            DefaultRules {
                static_ipv4: ThroughDefault::DoesNotResolve,
                static_ipv6: ThroughDefault::Resolves,
                other: ThroughDefault::NotKnown,
            },
        );
        assert!(get(&fib, "198.51.100.0/24").is_none());
        assert_eq!(
            get(&fib, "2001:db8:1::/48").unwrap().next_hops(),
            [via("eth0", "2001:db8::1")]
        );
        let b = get(&fib, "203.0.113.0/24").unwrap();
        assert!(b.next_hops().is_empty());
        let (code, detail) = b.unknown_code().unwrap();
        assert_eq!(code, ReasonCode::IncompleteTable);
        assert!(
            detail.contains("192.0.2.201")
                && detail.contains("0.0.0.0/0")
                && detail.contains("default")
        );
        assert_eq!(b.spans, span());
    }

    #[test]
    fn a_gateway_through_an_unknown_route_is_unknown_and_through_a_discard_route_does_not_resolve()
    {
        let fib = install(
            vec![
                cand("192.0.2.0/24", 1, RouteKind::Static, &[]),
                gw("198.51.100.0/24", 1, "192.0.2.1"),
                gw("198.51.100.0/24", 200, "203.0.113.1"),
                cand("10.0.0.0/8", 1, RouteKind::Null, &[]),
                cand("203.0.113.0/24", 0, RouteKind::Connected, &["eth1"]),
                gw("100.64.0.0/10", 1, "10.0.0.1"),
                gw("100.64.0.0/10", 200, "203.0.113.1"),
            ],
            false,
        );
        let u = get(&fib, "198.51.100.0/24").unwrap();
        assert!(u.next_hops().is_empty());
        assert!(
            u.unknown_reason()
                .unwrap()
                .starts_with("next hop 192.0.2.1 resolves through 192.0.2.0/24")
        );
        assert_eq!(
            get(&fib, "100.64.0.0/10").unwrap().next_hops(),
            [via("eth1", "203.0.113.1")]
        );
    }

    #[test]
    fn a_bgp_route_whose_next_hop_resolves_through_a_discard_route_installs_as_null() {
        let rtbh = Candidate::via(
            "203.0.113.50/32".parse().unwrap(),
            20,
            RouteKind::Learned(RouteProtocol::Bgp),
            vec!["192.0.2.1".parse().unwrap()],
            Vec::new(),
        );
        let fib = install(
            vec![cand("192.0.2.1/32", 1, RouteKind::Null, &[]), rtbh],
            false,
        );
        let r = get(&fib, "203.0.113.50/32").unwrap();
        assert_eq!(r.kind, RouteKind::Null);
        assert!(r.next_hops().is_empty());
        assert!(r.unknown_code().is_none());
    }

    #[test]
    fn a_gateway_through_a_route_with_a_selection_keeps_the_selection() {
        let why = "the router installs 1 of the 2 equal-cost paths";
        let mut ospf = cand(
            "198.51.100.0/24",
            110,
            RouteKind::Learned(rsim_functions::RouteProtocol::Ospf),
            &["eth0", "eth1"],
        );
        ospf.route = ospf.route.with_selection(why);
        let fib = install(vec![ospf, gw("192.0.2.0/24", 1, "198.51.100.1")], false);
        let r = get(&fib, "192.0.2.0/24").unwrap();
        assert_eq!(
            r.next_hops(),
            [via("eth0", "198.51.100.1"), via("eth1", "198.51.100.1")]
        );
        assert_eq!(r.selection(), Some(why));
    }

    fn a_gateway_resolves_through_the_route_of_a_later_prefix() {
        let fib = install(
            vec![
                gw("192.0.2.0/24", 1, "203.0.113.1"),
                gw("203.0.113.0/24", 1, "198.51.100.1"),
                cand("198.51.100.0/24", 0, RouteKind::Connected, &["eth0"]),
            ],
            false,
        );
        assert_eq!(
            get(&fib, "192.0.2.0/24").unwrap().next_hops(),
            [via("eth0", "198.51.100.1")]
        );
    }

    #[test]
    fn mutual_recursive_gateways_cannot_self_justify_after_overwriting_backup() {
        let fib = install(
            vec![
                gw("198.51.100.0/24", 1, "203.0.113.1"),
                cand("198.51.100.0/24", 200, RouteKind::Static, &["eth0"]),
                gw("203.0.113.0/24", 1, "198.51.100.1"),
            ],
            false,
        );
        // 198.51.100.0/24 keeps its grounded AD 200 direct route on eth0
        // rather than forming an ungrounded cycle through 203.0.113.0/24.
        assert_eq!(
            get(&fib, "198.51.100.0/24").unwrap().next_hops(),
            [hop("eth0")]
        );
        assert_eq!(
            get(&fib, "203.0.113.0/24").unwrap().next_hops(),
            [via("eth0", "198.51.100.1")]
        );
    }

    #[test]
    fn lower_ranked_unknown_at_same_distance_does_not_poison_better_kind() {
        let fib = install(
            vec![
                cand("198.51.100.0/24", 20, RouteKind::Static, &["eth0"]),
                Candidate::new(
                    "198.51.100.0/24".parse().unwrap(),
                    20,
                    Route::unknown(
                        RouteKind::Learned(RouteProtocol::Bgp),
                        "bgp unknown",
                        span(),
                    ),
                ),
            ],
            false,
        );
        let r = get(&fib, "198.51.100.0/24").unwrap();
        assert_eq!(r.kind, RouteKind::Static);
        assert_eq!(r.next_hops(), [hop("eth0")]);
    }

    #[test]
    fn pass_limit_cutoff_marks_dependent_prefix_with_backup_route_unknown() {
        for depth in [60, 62, 63, 64, 65, 66] {
            let origin = "10.0.0.0/24";
            let mut cands = vec![cand(origin, 0, RouteKind::Connected, &["eth0"])];
            for i in 1..=depth {
                let p = format!("10.0.{i}.0/24");
                let prev = format!("10.0.{}.1", i - 1);
                cands.push(gw(&p, 1, &prev));
            }
            let last = format!("10.0.{depth}.0/24");
            cands.push(cand(&last, 200, RouteKind::Static, &["eth_backup"]));
            let fib = install(cands, false);
            assert_eq!(get(&fib, origin).unwrap().next_hops(), [hop("eth0")]);
            let r = get(&fib, &last).unwrap();
            if depth <= 62 {
                assert_eq!(r.next_hops(), [via("eth0", "10.0.0.1")]);
                assert!(r.unknown_code().is_none());
                assert_eq!(r.next_hops()[0].interface.as_str(), "eth0");
            } else {
                assert!(r.next_hops().is_empty());
                assert_eq!(
                    r.unknown_code(),
                    Some((
                        ReasonCode::RoutingBudget,
                        "next hop resolution reached the limit of 64 passes"
                    ))
                );
                assert!(!r.spans.is_empty());
            }
        }
    }

    #[test]
    fn reverse_closure_matches_full_scans_for_chains_replacements_and_default_shields() {
        for descending in [false, true] {
            let at = |i| format!("172.16.0.{}", if descending { 200 - i } else { i });
            let route = |i| format!("{}/32", at(i));
            let tail = at(160);
            let mut candidates = vec![cand(&route(1), 0, RouteKind::Connected, &["direct"])];
            for i in 2..=160 {
                candidates.push(gw(&route(i), 1, &at(i - 1)));
            }
            candidates.extend([
                gw("192.0.2.0/24", 1, &tail),
                cand("192.0.2.0/25", 0, RouteKind::Connected, &["shield"]),
                gw("0.0.0.0/0", 1, &tail),
                gw("203.0.113.1/32", 1, "192.0.2.1"),
                gw("203.0.113.2/32", 1, "192.0.2.200"),
                gw("203.0.113.3/32", 1, "198.51.100.1"),
                cand("203.0.113.3/32", 200, RouteKind::Static, &["backup"]),
                gw("203.0.113.4/32", 200, &tail),
                cand("203.0.113.4/32", 1, RouteKind::Static, &["winner"]),
                cand("2001:db8::/32", 0, RouteKind::Connected, &["v6"]),
            ]);
            for through in [
                ThroughDefault::Resolves,
                ThroughDefault::DoesNotResolve,
                ThroughDefault::NotKnown,
            ] {
                let (expected, scans) =
                    measure_closure(true, || install(candidates.clone(), through));
                let (actual, visits) =
                    measure_closure(false, || install(candidates.clone(), through));
                assert_eq!(actual.entries(), expected.entries());
                assert!(visits < scans, "order={descending} {visits} vs {scans}");
                let check = |prefix: &str| {
                    let r = get(&actual, prefix).unwrap();
                    assert_eq!(
                        r.unknown_code(),
                        Some((
                            ReasonCode::RoutingBudget,
                            "next hop resolution reached the limit of 64 passes"
                        ))
                    );
                    let expected: Vec<_> = candidates
                        .iter()
                        .filter(|c| c.prefix == prefix.parse::<Prefix>().unwrap())
                        .flat_map(|c| c.route.spans.iter().cloned())
                        .collect();
                    assert_eq!(r.spans, expected);
                };
                check(&route(160));
                check("192.0.2.0/24");
                check("203.0.113.2/32");
                check("0.0.0.0/0");
                if through == ThroughDefault::DoesNotResolve {
                    assert_eq!(
                        get(&actual, "203.0.113.3/32").unwrap().next_hops(),
                        [hop("backup")]
                    );
                } else {
                    check("203.0.113.3/32");
                }
                assert_eq!(
                    get(&actual, "203.0.113.1/32").unwrap().next_hops(),
                    [via("shield", "192.0.2.1")]
                );
                assert_eq!(
                    get(&actual, "203.0.113.4/32").unwrap().next_hops(),
                    [hop("winner")]
                );
                assert_eq!(
                    get(&actual, "2001:db8::/32").unwrap().next_hops(),
                    [hop("v6")]
                );
            }
        }
    }

    #[test]
    fn a_cycle_propagates_only_to_unshielded_readers_and_clears_after_replacement() {
        let candidates = vec![
            gw("192.0.2.0/24", 1, "198.51.100.1"),
            gw("198.51.100.0/24", 1, "192.0.2.200"),
            cand("192.0.2.0/24", 200, RouteKind::Static, &["fallback"]),
            cand("198.51.100.0/24", 200, RouteKind::Static, &["backup"]),
            cand("192.0.2.0/25", 0, RouteKind::Connected, &["stable"]),
            gw("203.0.113.1/32", 1, "192.0.2.200"),
            gw("203.0.113.2/32", 1, "192.0.2.1"),
        ];
        for recover in [false, true, false] {
            let mut next = candidates.clone();
            if recover {
                next[1] = gw("198.51.100.0/24", 1, "192.0.2.1");
            }
            let (full, _) = measure_closure(true, || install(next.clone(), false));
            let (queued, _) = measure_closure(false, || install(next, false));
            assert_eq!(full.entries(), queued.entries());
            assert_eq!(
                get(&queued, "203.0.113.2/32").unwrap().next_hops(),
                [via("stable", "192.0.2.1")]
            );
            for p in ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.1/32"] {
                let r = get(&queued, p).unwrap();
                if recover {
                    assert!(r.unknown_code().is_none());
                    assert_eq!(r.next_hops()[0].interface.as_str(), "stable");
                } else {
                    assert_eq!(
                        r.unknown_code(),
                        Some((
                            ReasonCode::RoutingCycle,
                            "next hop resolution repeats a cycle of 2 passes"
                        ))
                    );
                }
            }
        }
    }

    #[test]
    fn mutually_recursive_primaries_alternate_with_backups() {
        let a = "192.0.2.0/24";
        let b = "198.51.100.0/24";
        let dependent = "203.0.113.0/24";
        let stable = "10.0.0.0/24";
        let mut candidates = vec![
            gw(a, 1, "198.51.100.1"),
            gw(b, 1, "192.0.2.1"),
            gw(dependent, 1, "192.0.2.2"),
            cand(a, 200, RouteKind::Static, &["eth1"]),
            cand(b, 200, RouteKind::Static, &["eth2"]),
            cand(stable, 0, RouteKind::Connected, &["eth0"]),
        ];
        for _ in 0..2 {
            let fib = install(candidates.clone(), false);
            assert_eq!(get(&fib, stable).unwrap().next_hops(), [hop("eth0")]);
            for prefix in [a, b, dependent] {
                let r = get(&fib, prefix).unwrap();
                assert!(r.next_hops().is_empty());
                assert_eq!(
                    r.unknown_code(),
                    Some((
                        ReasonCode::RoutingCycle,
                        "next hop resolution repeats a cycle of 2 passes"
                    ))
                );
                assert!(!r.spans.is_empty());
            }
            candidates.reverse();
        }
    }
}
