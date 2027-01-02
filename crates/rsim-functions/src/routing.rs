//! Route lookup and next-hop resolution.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use rsim_core::{
    AddrField, Alternative, AlternativeKind, Attr, Branch, Context, ContextAttr, Dependency,
    Destination, FieldValue, FlowState, FunctionId, FunctionKind, InterfaceId, Mac,
    NeighbourTarget, NetFunction, NextHop, ObjectId, Outcome, PacketSet, Prefix, Reason,
    ReasonCode, Rewrite, RibGuardFlag, RulePredicate, SourceSpan, Tri, VrfId,
};

use crate::common::{Derived, Meta, push_nonempty};
use crate::fib::{Fib, GroupRoutes};
use crate::forwarding::meta_methods;
use crate::rules::{Decision, Rule, RuleBody, RuleRef, evaluate_flow};

/// The routing protocol of a learned route. The vendor word stays in the
/// collected row and in the span of the route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteProtocol {
    Bgp,
    Ospf,
    Isis,
    Eigrp,
    Rip,
    /// A route of another device that the overlay of an SD-WAN gave.
    Overlay,
    Other,
}

impl RouteProtocol {
    /// The name in the tables and in the step text, for example `bgp`.
    pub fn name(self) -> &'static str {
        match self {
            RouteProtocol::Bgp => "bgp",
            RouteProtocol::Ospf => "ospf",
            RouteProtocol::Isis => "isis",
            RouteProtocol::Eigrp => "eigrp",
            RouteProtocol::Rip => "rip",
            RouteProtocol::Overlay => "overlay",
            RouteProtocol::Other => "other",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteKind {
    Connected,
    Static,
    /// An address of the device itself.
    Local,
    /// A discard route.
    Null,
    /// A route that a routing protocol gave.
    Learned(RouteProtocol),
}

impl RouteKind {
    /// The name in the tables: `connected`, `static`, `local`, `null` or
    /// the name of the protocol of a learned route.
    pub fn name(self) -> &'static str {
        match self {
            RouteKind::Connected => "connected",
            RouteKind::Static => "static",
            RouteKind::Local => "local",
            RouteKind::Null => "null",
            RouteKind::Learned(p) => p.name(),
        }
    }

    /// The kind that decides the forwarding. A learned route forwards as a
    /// static route with the same next hops.
    pub fn forwarding(self) -> RouteKind {
        match self {
            RouteKind::Learned(_) => RouteKind::Static,
            k => k,
        }
    }

    /// The protocol of a learned route.
    pub fn protocol(self) -> Option<RouteProtocol> {
        match self {
            RouteKind::Learned(p) => Some(p),
            _ => None,
        }
    }
}

/// One next hop of a route.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RouteNextHop {
    pub interface: InterfaceId,
    /// `None` for a connected network.
    pub gateway: Option<IpAddr>,
    /// The function that comes next for this egress interface.
    pub next: FunctionId,
}

/// The physical conditions that can keep one VLAN interface up.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SviCarriers {
    pub interface: InterfaceId,
    /// An active group in this set is sufficient to keep the SVI up.
    pub forwarding: Vec<InterfaceId>,
    /// An active group in this set might still be blocked in this VLAN.
    pub possible: Vec<InterfaceId>,
    /// A further unresolved port can carry the VLAN independently.
    pub independent: bool,
}

impl SviCarriers {
    fn status<'a>(
        &'a self,
        device: &rsim_core::DeviceId,
        state: &FlowState,
    ) -> Result<bool, &'a InterfaceId> {
        let active = |id: &InterfaceId| state.link_state(device, id) == Some(true);
        let pending = |id: &&InterfaceId| state.link_state(device, id).is_none();
        if self.forwarding.iter().any(active) {
            return Ok(true);
        }
        if let Some(link) = self.forwarding.iter().find(pending) {
            return Err(link);
        }
        if self.independent || self.possible.iter().any(active) {
            // The disjunction of the remaining VLAN-specific roles
            // can be true or false. Both choices respect the group state.
            return Err(&self.interface);
        }
        if let Some(link) = self.possible.iter().find(pending) {
            return Err(link);
        }
        Ok(false)
    }
}

/// The lookup after losing the aggregate. The replacement can be a
/// floating route for the same prefix or a less specific route.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Withdrawal {
    pub interface: InterfaceId,
    /// Independent conditional members of the same forwarding group.
    /// The replacement is installed only when all these links are down.
    pub additional: Vec<InterfaceId>,
    pub autostate: Vec<SviCarriers>,
    pub replacement: Option<(Prefix, Route)>,
}

enum LinkCase<'a> {
    Select(&'a InterfaceId),
    Active,
    Withdrawn,
}

impl Withdrawal {
    fn links(&self) -> impl Iterator<Item = &InterfaceId> {
        std::iter::once(&self.interface).chain(&self.additional)
    }

    /// Record every SVI state forced by the carrier choices already made.
    /// The egress policy and reply must observe those same decisions.
    fn resolve<'a>(
        &self,
        device: &rsim_core::DeviceId,
        state: &'a FlowState,
    ) -> std::borrow::Cow<'a, FlowState> {
        let mut result = std::borrow::Cow::Borrowed(state);
        for svi in &self.autostate {
            if state.link_state(device, &svi.interface).is_none()
                && let Ok(active) = svi.status(device, state)
            {
                result.to_mut().choose_link(device, &svi.interface, active);
            }
        }
        result
    }

    fn decision(&self, device: &rsim_core::DeviceId, state: &FlowState) -> LinkCase<'_> {
        let mut active = false;
        for link in self.links() {
            match state.link_state(device, link) {
                Some(up) => active |= up,
                None => {
                    let unresolved = self
                        .autostate
                        .iter()
                        .find(|s| s.interface == *link)
                        .and_then(|s| s.status(device, state).err());
                    return LinkCase::Select(unresolved.unwrap_or(link));
                }
            }
        }
        if active {
            LinkCase::Active
        } else {
            LinkCase::Withdrawn
        }
    }

    /// Every lower-ranked or less-specific route in order of selection.
    pub fn replacements(&self) -> impl Iterator<Item = &(Prefix, Route)> {
        std::iter::successors(self.replacement.as_ref(), |(_, r)| {
            r.withdrawal()?.replacement.as_ref()
        })
    }

    /// The alternative to the installed next hops in tables and comparisons.
    pub fn description(&self) -> String {
        let Some((prefix, route)) = &self.replacement else {
            return format!("{} inactive, no route", self.names());
        };
        let actions = route
            .next_hops()
            .iter()
            .map(|hop| match hop.gateway {
                Some(gw) => format!("{gw}@{}", hop.interface),
                None => hop.interface.to_string(),
            })
            .chain(route.has_discard().then(|| "discard".into()))
            .chain(route.unknown_reason().map(str::to_string))
            .chain(route.withdrawal().map(Self::description))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{} inactive, {prefix} {} {actions}",
            self.names(),
            route.kind.name()
        )
        .trim_end()
        .to_owned()
    }

    fn names(&self) -> String {
        self.links()
            .map(InterfaceId::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.additional.capacity() * std::mem::size_of::<InterfaceId>()
            + self.autostate.capacity() * std::mem::size_of::<SviCarriers>()
            + self
                .autostate
                .iter()
                .map(|s| {
                    (s.forwarding.capacity() + s.possible.capacity())
                        * std::mem::size_of::<InterfaceId>()
                })
                .sum::<usize>()
            + 2 * std::mem::size_of::<usize>()
            + self.replacement.as_ref().map_or(0, |(_, r)| {
                r.next_hops.capacity() * std::mem::size_of::<RouteNextHop>()
                    + r.spans.capacity() * std::mem::size_of::<SourceSpan>()
                    + r.unknown.as_ref().map_or(0, |(_, why)| why.capacity())
                    + r.selection.as_ref().map_or(0, String::capacity)
                    + r.withdrawal().map_or(0, Self::retained_bytes)
            })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    pub kind: RouteKind,
    /// The next hops in the fixed order of the alternatives: sorted by
    /// interface, then by gateway.
    next_hops: Vec<RouteNextHop>,
    /// An installed discard alternative alongside the forwarding hops.
    discard: bool,
    pub(crate) withdrawal: Option<Arc<Withdrawal>>,
    pub spans: Vec<SourceSpan>,
    /// The code and the text of the reason of a route with no next hop.
    /// `None` gives the reason that the route has no next hop.
    unknown: Option<(ReasonCode, String)>,
    /// The assumption of a route whose device installs a selection of the
    /// next hops that is not collected. The next hops are then candidates.
    pub(crate) selection: Option<String>,
}

impl Route {
    pub fn new(kind: RouteKind, mut next_hops: Vec<RouteNextHop>, spans: Vec<SourceSpan>) -> Self {
        next_hops.sort();
        next_hops.dedup();
        Route {
            kind,
            next_hops,
            discard: false,
            withdrawal: None,
            spans,
            unknown: None,
            selection: None,
        }
    }

    /// The route with the next hops as candidates of a selection that is not
    /// collected, with the assumption `why`. A route with no next hop does
    /// not change.
    pub fn with_selection(mut self, why: impl Into<String>) -> Self {
        if !self.next_hops.is_empty() {
            self.selection = Some(why.into());
        }
        self
    }

    /// The assumption of a selection of the next hops, if the route has one.
    pub fn selection(&self) -> Option<&str> {
        self.selection.as_deref()
    }

    /// A route with no next hop whose packets are unknown for the reason
    /// `why`, with the code `IncompleteTable`.
    pub fn unknown(kind: RouteKind, why: impl Into<String>, spans: Vec<SourceSpan>) -> Self {
        Route::unknown_with(kind, ReasonCode::IncompleteTable, why, spans)
    }

    /// A route with no next hop whose packets are unknown for the reason
    /// `why`, with the code `code`.
    pub fn unknown_with(
        kind: RouteKind,
        code: ReasonCode,
        why: impl Into<String>,
        spans: Vec<SourceSpan>,
    ) -> Self {
        Route {
            kind,
            next_hops: Vec::new(),
            discard: false,
            withdrawal: None,
            spans,
            unknown: Some((code, why.into())),
            selection: None,
        }
    }

    /// Record a discard alternative in a group with forwarding hops.
    /// A pure discard route has kind Null.
    pub fn with_discard(mut self, discard: bool) -> Self {
        self.discard = discard && !self.next_hops.is_empty();
        self
    }

    /// True for a group with both forwarding and discard alternatives.
    pub fn has_discard(&self) -> bool {
        self.discard
    }

    /// Record the two outcomes of a conditional single-egress lookup.
    /// The caller has checked the inactive table for replacement routes.
    pub fn with_withdrawal(self, why: impl Into<String>) -> Self {
        assert!(self.next_hops.len() == 1 && !self.discard);
        let link = self.next_hops[0].interface.clone();
        self.with_link_choice(link, why, None)
    }

    /// The primary and replacement are mutually exclusive. The same
    /// interface decides this choice on re-entry and on the reply.
    pub fn with_link_choice(
        self,
        interface: InterfaceId,
        why: impl Into<String>,
        replacement: Option<(Prefix, Route)>,
    ) -> Self {
        self.with_link_choices(interface, Vec::new(), why, replacement)
    }

    /// Conditional ECMP members remain independent. A replacement can
    /// itself depend on another aggregate at a lower preference.
    pub fn with_link_choices(
        mut self,
        interface: InterfaceId,
        additional: Vec<InterfaceId>,
        why: impl Into<String>,
        replacement: Option<(Prefix, Route)>,
    ) -> Self {
        assert!(self.unknown.is_none() && self.selection.is_none());
        self.withdrawal = Some(Arc::new(Withdrawal {
            interface,
            additional,
            autostate: Vec::new(),
            replacement,
        }));
        self.selection = Some(why.into());
        self
    }

    /// Bind an SVI to the physical choices of the same captured tree.
    pub fn with_svi_carriers(mut self, carriers: Vec<SviCarriers>) -> Self {
        if !carriers.is_empty() {
            let loss = Arc::make_mut(self.withdrawal.as_mut().expect("conditional SVI route"));
            assert!(
                carriers
                    .iter()
                    .all(|s| loss.links().any(|id| id == &s.interface))
            );
            loss.autostate = carriers;
        }
        self
    }

    pub fn may_withdraw(&self) -> bool {
        self.withdrawal.is_some()
    }

    pub fn withdrawal(&self) -> Option<&Withdrawal> {
        self.withdrawal.as_deref()
    }

    pub fn next_hops(&self) -> &[RouteNextHop] {
        &self.next_hops
    }

    /// The reason of a route with no next hop, if it has one.
    pub fn unknown_reason(&self) -> Option<&str> {
        self.unknown.as_ref().map(|(_, why)| why.as_str())
    }

    /// The code and the text of the reason of a route with no next hop, if
    /// it has one.
    pub fn unknown_code(&self) -> Option<(ReasonCode, &str)> {
        self.unknown.as_ref().map(|(c, why)| (*c, why.as_str()))
    }
}

/// Longest-prefix match in the FIB of the VRF. Equal-cost next hops are a
/// forwarding choice.
#[derive(Clone, Debug, PartialEq)]
pub struct RouteLookup {
    pub meta: Meta,
    pub tables: BTreeMap<VrfId, Fib>,
    /// The function that gets the packets with no route, for example the
    /// lookup of the main table after a policy route table. `None` drops
    /// them.
    pub fallback: Option<FunctionId>,
    /// The function that gets the packets of a local route, for example the
    /// input policy of the device. `None` delivers them to the device.
    pub local: Option<FunctionId>,
}

impl RouteLookup {
    pub fn heap_bytes(&self) -> usize {
        self.tables.values().map(Fib::heap_bytes).sum()
    }

    /// Retention charge including indexes that a later lookup can build.
    pub fn cache_bytes(&self) -> usize {
        self.tables
            .values()
            .map(Fib::cache_bytes)
            .fold(0, usize::saturating_add)
    }
}

impl NetFunction for RouteLookup {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn shrink_to_fit(&mut self) {
        for t in self.tables.values_mut() {
            t.shrink_to_fit();
        }
    }
    meta_methods!(FunctionKind::RouteLookup);

    fn each_span(&self, f: &mut dyn FnMut(&rsim_core::SourceSpan)) {
        for s in &self.meta.provenance {
            f(s);
        }
        for t in self.tables.values() {
            t.each_span(f);
        }
    }

    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Vrf]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::EgressInterface, ContextAttr::NextHop]
    }
    /// The branches of the packets with no route and of a local route keep
    /// the context.
    fn provides_to(&self, next: &FunctionId) -> Vec<ContextAttr> {
        if self.fallback.as_ref() == Some(next)
            || self.local.as_ref() == Some(next)
            || next == &self.meta.id
        {
            Vec::new()
        } else {
            self.provides()
        }
    }
    fn reads(&self) -> Vec<Dependency> {
        self.tables
            .keys()
            .map(|v| Dependency::RouteTable(self.meta.device.clone(), v.clone()))
            .collect()
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut v: Vec<_> = self.fallback.iter().chain(&self.local).cloned().collect();
        for g in self.tables.values().flat_map(Fib::active_groups) {
            v.extend(g.next_hops.iter().map(|n| n.next.clone()));
            if let Some(loss) = &g.withdrawal {
                v.push(self.meta.id.clone());
                for (_, route) in loss.replacements() {
                    v.extend(route.next_hops().iter().map(|n| n.next.clone()));
                }
            }
        }
        v.sort();
        v.dedup();
        v
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        self.apply_with_room(input, ctx, state, usize::MAX)
    }

    fn apply_bounded(
        &self,
        input: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        room: usize,
    ) -> Option<Vec<Branch>> {
        let out = self.apply_with_room(input, ctx, state, room);
        self.meta.bounded(input, ctx, state, room, out)
    }
}

impl RouteLookup {
    fn apply_with_room(
        &self,
        input: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        room: usize,
    ) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let Some(vrf) = ctx.vrf.known() else {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::UnknownAttribute,
                "VRF not known",
                ctx,
                state,
            )];
        };
        let Some(table) = self.tables.get(vrf) else {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::IncompleteTable,
                format!("no FIB of VRF {vrf}"),
                ctx,
                state,
            )];
        };
        let mcast = input.split(&crate::multicast::MULTICAST);
        let mut out = Vec::new();
        if !mcast.matched.is_empty() {
            out.push(if table.missing_multicast {
                self.meta.unknown(
                    mcast.matched,
                    ReasonCode::IncompleteTable,
                    format!("no multicast route section in VRF {vrf}"),
                    ctx,
                    state,
                )
            } else {
                self.meta.drop(
                    mcast.matched,
                    ReasonCode::NoRoute,
                    "multicast destination is not forwarded by unicast route lookup",
                    ctx,
                    state,
                )
            });
        }
        let mut uncertain = mcast.uncertain;
        let different = table.computed_difference(&mcast.unmatched);
        let rest = match &different {
            Some(set) => mcast.unmatched.difference(set),
            None => mcast.unmatched,
        };
        for (packets, differs) in
            std::iter::once((rest, false)).chain(different.map(|set| (set, true)))
        {
            if packets.is_empty() {
                continue;
            }
            let first = out.len();
            let (groups, unmatched, route_uncertain) = table.split(&packets, SAMPLE);
            for g in groups {
                if out.len() > room {
                    return out;
                }
                let count = self.action_count(g.group, state);
                if g.group.unknown.is_none()
                    && (g.group.withdrawal.is_some()
                        || matches!(
                            g.group.kind,
                            RouteKind::Connected | RouteKind::Static | RouteKind::Learned(_)
                        ))
                    && count > room.saturating_sub(out.len())
                {
                    out.push(
                        self.meta
                            .over_limit(g.packets, ctx, state)
                            .with_spans(g.spans),
                    );
                    continue;
                }
                self.route_branches(&mut out, vrf, g, ctx, state);
            }
            let no_route = self.miss(unmatched, vrf, ctx, state);
            push_nonempty(&mut out, no_route);
            if differs {
                for branch in &mut out[first..] {
                    branch.rib_guard = Some(RibGuardFlag::DiffersFromCollected);
                }
            }
            if !route_uncertain.is_empty() {
                uncertain = if uncertain.is_empty() {
                    route_uncertain
                } else {
                    uncertain.union(&route_uncertain)
                };
            }
        }
        push_nonempty(
            &mut out,
            self.meta.unknown(
                uncertain,
                ReasonCode::UnknownAttribute,
                "destination address not known",
                ctx,
                state,
            ),
        );
        out
    }
}

/// The number of routes that a step names for a group of routes.
const SAMPLE: usize = 5;

impl RouteLookup {
    /// The branches of one next-hop group. A group with one route names its
    /// prefix; a group with more routes names their number and the first of
    /// them.
    fn route_branches(
        &self,
        out: &mut Vec<Branch>,
        vrf: &VrfId,
        g: GroupRoutes<'_>,
        ctx: &Context,
        state: &FlowState,
    ) {
        let resolved = g
            .group
            .withdrawal
            .as_ref()
            .map(|loss| loss.resolve(&self.meta.device, state));
        let state = resolved.as_deref().unwrap_or(state);
        if let Some(loss) = &g.group.withdrawal {
            match loss.decision(&self.meta.device, state) {
                LinkCase::Select(link) => {
                    // Resolve membership before making any independent ECMP
                    // choice. Re-entry consumes the decision on either path.
                    // Charge the lookup once, when the next hop is known.
                    let why = g.group.selection.as_deref().expect("conditional route");
                    let key = Arc::<str>::from(format!("{vrf} {link} {:?}", g.sample));
                    for (index, label) in [(0, "active"), (1, "inactive")] {
                        let detail = format!("{why} ({link} {label})");
                        let mut b = self
                            .meta
                            .forward(
                                g.packets.clone(),
                                &self.meta.id,
                                ReasonCode::Classified,
                                detail.clone(),
                                ctx.clone(),
                                state,
                            )
                            .with_spans(g.spans.clone())
                            .with_assumption(why)
                            .with_alternative(Alternative {
                                kind: AlternativeKind::Candidate,
                                choice: self.meta.id.clone(),
                                key: Arc::clone(&key),
                                index,
                                count: 2,
                                label: detail,
                            });
                        b.delay = rsim_core::Delay::zero();
                        b.state.choose_link(&self.meta.device, link, index == 0);
                        out.push(b);
                    }
                    return;
                }
                LinkCase::Withdrawn => {
                    let Some((prefix, replacement)) = &loss.replacement else {
                        out.push(
                            self.miss(g.packets, vrf, ctx, state)
                                .with_spans(g.spans)
                                .with_rib_guard(RibGuardFlag::NotChecked),
                        );
                        return;
                    };
                    let mut spans = g.spans;
                    spans.extend_from_slice(&replacement.spans);
                    let group = crate::NextHopGroup::from(replacement);
                    let next = GroupRoutes {
                        group: &group,
                        count: 1,
                        exact: true,
                        sample: vec![*prefix],
                        protocols: vec![replacement.kind.protocol()],
                        guards: vec![RibGuardFlag::NotChecked],
                        differs: false,
                        matches_collected: false,
                        spans,
                        packets: g.packets,
                    };
                    self.route_branches(out, vrf, next, ctx, state);
                    return;
                }
                LinkCase::Active => {}
            }
        }
        let flag = group_guard(&g);
        let start = out.len();
        self.group_branches(out, vrf, g, ctx, state);
        for b in &mut out[start..] {
            b.rib_guard = Some(flag);
        }
    }

    fn miss(&self, packets: PacketSet, vrf: &VrfId, ctx: &Context, state: &FlowState) -> Branch {
        match &self.fallback {
            Some(next) => self.meta.forward(
                packets,
                next,
                ReasonCode::NoRoute,
                format!("no route in VRF {vrf}, next table"),
                ctx.clone(),
                state,
            ),
            None => self.meta.drop(
                packets,
                ReasonCode::NoRoute,
                format!("no route in VRF {vrf}"),
                ctx,
                state,
            ),
        }
    }

    fn active_hops<'a>(
        &'a self,
        group: &'a crate::NextHopGroup,
        state: &'a FlowState,
    ) -> impl Iterator<Item = &'a RouteNextHop> + Clone {
        group.next_hops.iter().filter(move |hop| {
            group.withdrawal.as_ref().is_none_or(|loss| {
                loss.additional.is_empty()
                    || !loss.links().any(|link| {
                        let name = hop.interface.as_str();
                        (name == link.as_str()
                            || name
                                .strip_prefix(link.as_str())
                                .is_some_and(|s| s.starts_with('.')))
                            && state.link_state(&self.meta.device, link) == Some(false)
                    })
            })
        })
    }

    fn action_count(&self, group: &crate::NextHopGroup, state: &FlowState) -> usize {
        if let Some(loss) = &group.withdrawal {
            let resolved = loss.resolve(&self.meta.device, state);
            let state = resolved.as_ref();
            match loss.decision(&self.meta.device, state) {
                LinkCase::Select(_) => return 2,
                LinkCase::Withdrawn => {
                    return loss.replacement.as_ref().map_or(1, |(_, r)| {
                        self.action_count(&crate::NextHopGroup::from(r), state)
                            .max(1)
                    });
                }
                LinkCase::Active if !loss.additional.is_empty() => {
                    return self.active_hops(group, state).count() + usize::from(group.discard);
                }
                LinkCase::Active => {}
            }
        }
        group.next_hops.len() + usize::from(group.discard)
    }

    fn group_branches(
        &self,
        out: &mut Vec<Branch>,
        vrf: &VrfId,
        g: GroupRoutes<'_>,
        ctx: &Context,
        state: &FlowState,
    ) {
        let list: Vec<String> = g
            .sample
            .iter()
            .zip(&g.protocols)
            .map(|(p, proto)| match proto {
                Some(x) => format!("{p} ({})", x.name()),
                None => p.to_string(),
            })
            .collect();
        let what = if g.count == 1 && g.exact && !list.is_empty() {
            list[0].clone()
        } else if g.exact {
            let more = g.count.saturating_sub(list.len());
            if more > 0 {
                format!("{} routes ({} and {more} more)", g.count, list.join(", "))
            } else {
                format!("{} routes ({})", g.count, list.join(", "))
            }
        } else {
            format!("up to {} routes ({} and others)", g.count, list.join(", "))
        };
        let set = g.packets;
        let spans = g.spans;
        if let Some((code, why)) = &g.group.unknown {
            out.push(
                self.meta
                    .unknown(
                        set,
                        *code,
                        format!("route {what} in VRF {vrf}, {why}"),
                        ctx,
                        state,
                    )
                    .with_spans(spans),
            );
            return;
        }
        match g.group.kind {
            RouteKind::Local => {
                let detail = format!("{what}, address of {}", self.meta.device);
                if let Some(next) = &self.local {
                    out.push(
                        self.meta
                            .forward(set, next, ReasonCode::Routed, detail, ctx.clone(), state)
                            .with_spans(spans),
                    );
                    return;
                }
                let plain = set.decapsulate().plain;
                let encapsulated = set.difference(&plain);
                let wireguard = encapsulated.wireguard();
                let other = encapsulated.difference(&wireguard);
                push_nonempty(
                    out,
                    self.meta
                        .branch(
                            plain,
                            Outcome::Deliver(Destination::Device(self.meta.device.clone())),
                            Reason::new(ReasonCode::Delivered, detail),
                            ctx.clone(),
                            state,
                        )
                        .with_spans(spans.clone()),
                );
                for (enc, kind) in [(wireguard, "WireGuard"), (other, "encapsulated")] {
                    push_nonempty(
                        out,
                        self.meta
                            .unknown(
                                enc,
                                ReasonCode::UnhandledStanza,
                                format!(
                                    "{kind} packet at {}, decapsulation not modelled",
                                    self.meta.device
                                ),
                                ctx,
                                state,
                            )
                            .with_spans(spans.clone()),
                    );
                }
                return;
            }
            RouteKind::Null => {
                out.push(
                    self.meta
                        .drop(
                            set,
                            ReasonCode::NullRoute,
                            format!("discard route {what} in VRF {vrf}"),
                            ctx,
                            state,
                        )
                        .with_spans(spans),
                );
                return;
            }
            RouteKind::Connected | RouteKind::Static | RouteKind::Learned(_) => {}
        }
        let hops = self.active_hops(g.group, state);
        let count = u32::try_from(self.action_count(g.group, state)).expect("too many next hops");
        if count == 0 {
            let (code, detail) = match &g.group.unknown {
                Some((code, why)) => (*code, format!("route {what} in VRF {vrf}, {why}")),
                None => (
                    ReasonCode::IncompleteTable,
                    format!("route {what} in VRF {vrf}, no next hop"),
                ),
            };
            out.push(
                self.meta
                    .unknown(set, code, detail, ctx, state)
                    .with_spans(spans),
            );
            return;
        }
        // The key of the choice comes from the content of the group, so it
        // is the same in each run.
        let key = (count > 1).then(|| {
            let key = if g.count == 1 && g.exact {
                format!("{vrf} {what}")
            } else {
                let mut key = format!("{vrf:?} group {:?}", g.group.selection);
                for nh in hops.clone() {
                    use std::fmt::Write;
                    write!(
                        &mut key,
                        " {:?}@{:?}->{:?}",
                        nh.gateway,
                        nh.interface.as_str(),
                        nh.next.as_str()
                    )
                    .expect("writing to a string");
                }
                if g.group.discard {
                    key.push_str(" discard");
                }
                key
            };
            std::sync::Arc::<str>::from(key)
        });
        let emit = |mut b: Branch, index: u32, label: String| {
            if let Some(key) = &key {
                let candidate = g.group.withdrawal.is_none() && g.group.selection.is_some();
                if let Some(why) = g.group.selection.as_ref().filter(|_| candidate) {
                    b = b.with_assumption(why.clone());
                }
                b = b.with_alternative(Alternative {
                    kind: if candidate {
                        AlternativeKind::Candidate
                    } else {
                        AlternativeKind::Choice
                    },
                    choice: self.meta.id.clone(),
                    key: key.clone(),
                    index,
                    count,
                    label,
                });
            }
            b
        };
        for (i, nh) in hops.enumerate() {
            let mut c = ctx.clone();
            c.egress_interface = Attr::Known(nh.interface.clone());
            c.next_hop = Attr::Known(match nh.gateway {
                Some(gw) => NextHop::Gateway(gw),
                None => NextHop::Connected,
            });
            let via = match nh.gateway {
                Some(gw) => format!("via {gw} on {}", nh.interface),
                None => format!("connected on {}", nh.interface),
            };
            let b = self
                .meta
                .forward(
                    set.clone(),
                    &nh.next,
                    ReasonCode::Routed,
                    format!("{what} in VRF {vrf} {via}"),
                    c,
                    state,
                )
                .with_spans(spans.clone());
            out.push(emit(b, u32::try_from(i).expect("too many next hops"), via));
        }
        if g.group.discard {
            let b = self
                .meta
                .drop(
                    set,
                    ReasonCode::NullRoute,
                    format!("discard route {what} in VRF {vrf}"),
                    ctx,
                    state,
                )
                .with_spans(spans);
            out.push(emit(b, count - 1, "discard".into()));
        }
    }
}

/// The comparison covers all longest matches in the group, including
/// those omitted from the bounded list of prefixes shown in the trace.
fn group_guard(g: &GroupRoutes<'_>) -> RibGuardFlag {
    if g.differs {
        RibGuardFlag::DiffersFromCollected
    } else if g.matches_collected {
        RibGuardFlag::MatchesCollected
    } else {
        RibGuardFlag::NotChecked
    }
}

/// The destination address of a set whose members all have the same known
/// destination address.
pub(crate) fn single_destination(set: &PacketSet) -> Option<IpAddr> {
    set.single_address(AddrField::Dst)
}

/// One neighbour entry, from the collected ARP or neighbour table, or
/// synthesized from a `link-add` layer.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Neighbour {
    pub interface: InterfaceId,
    pub target: NeighbourTarget,
    /// The owner, for the reason text when two owners exist.
    pub owner: String,
    /// The MAC of the neighbour. The resolution sets it as the destination
    /// MAC.
    pub mac: Option<Mac>,
    pub spans: Vec<SourceSpan>,
    /// Optional assumption recorded on the trace step when this neighbour is
    /// synthesized (e.g. for an added link or added device).
    pub assumption: Option<String>,
}

/// A failed ARP read affects gateways and connected destinations that need IPv4 resolution.
#[derive(Clone, Debug, PartialEq)]
pub struct MissingArp {
    pub meta: Meta,
    pub reason: String,
    pub next: FunctionId,
    /// Directed broadcasts have a forwarding rule independent of ARP.
    pub directed: BTreeMap<InterfaceId, Vec<IpAddr>>,
}

impl NetFunction for MissingArp {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::NextHopResolution);

    fn requires(&self) -> Vec<ContextAttr> {
        let mut required = vec![ContextAttr::NextHop];
        if !self.directed.is_empty() {
            required.push(ContextAttr::EgressInterface);
        }
        required
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        let mut dependencies = vec![Dependency::NeighbourTable(self.meta.device.clone())];
        if !self.directed.is_empty() {
            dependencies.push(Dependency::VendorProfile(self.meta.profile.clone()));
            dependencies.extend(
                self.directed
                    .keys()
                    .map(|port| Dependency::Interface(self.meta.device.clone(), port.clone())),
            );
        }
        dependencies
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let (arp, nd) = match ctx.next_hop.known() {
            Some(NextHop::Gateway(g)) if g.is_ipv4() => (input.clone(), input.empty()),
            Some(NextHop::Gateway(_)) => (input.empty(), input.clone()),
            Some(NextHop::Connected) => {
                let split =
                    input.split_prefix(AddrField::Dst, "0.0.0.0/0".parse().expect("IPv4 default"));
                push_nonempty(
                    &mut out,
                    self.meta.unknown(
                        split.uncertain,
                        ReasonCode::UnknownAttribute,
                        "next-hop family not known",
                        ctx,
                        state,
                    ),
                );
                let mut ipv4 = split.matched;
                if let Some(addresses) = ctx
                    .egress_interface
                    .known()
                    .and_then(|i| self.directed.get(i))
                {
                    let parts = ipv4.partition_by_address(AddrField::Dst, addresses, &|_| 0);
                    for part in parts.groups {
                        push_nonempty(
                            &mut out,
                            self.meta.forward(
                                part.packets,
                                &self.next,
                                ReasonCode::Classified,
                                "IPv4 directed broadcast",
                                ctx.clone(),
                                state,
                            ),
                        );
                    }
                    ipv4 = parts.unmatched.union(&parts.uncertain);
                }
                (ipv4, split.unmatched)
            }
            None => {
                return vec![self.meta.unknown(
                    input.clone(),
                    ReasonCode::UnknownAttribute,
                    "next hop not known",
                    ctx,
                    state,
                )];
            }
        };
        push_nonempty(
            &mut out,
            self.meta.unknown(
                arp,
                ReasonCode::IncompleteTable,
                self.reason.clone(),
                ctx,
                state,
            ),
        );
        push_nonempty(
            &mut out,
            self.meta.forward(
                nd,
                &self.next,
                ReasonCode::Classified,
                "IPv6 next hop",
                ctx.clone(),
                state,
            ),
        );
        out
    }
}

/// An IPv4 directed broadcast on the selected connected network.
#[derive(Clone, Debug, PartialEq)]
pub struct DirectedBroadcast {
    pub interface: InterfaceId,
    pub address: IpAddr,
    /// An unread broadcast ACL leaves the translation unresolved.
    pub enabled: Option<bool>,
    pub spans: Vec<SourceSpan>,
}

/// The neighbour entries of host addresses, in address order. The entries
/// of one address keep their order of insertion.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NeighbourTable {
    /// A scoped table accepts only lookups from the VRF of the egress interface.
    vrfs: Option<BTreeMap<InterfaceId, VrfId>>,
    broadcasts: BTreeMap<IpAddr, BTreeMap<InterfaceId, DirectedBroadcast>>,
    /// Source rows which left an interface's neighbour table incomplete.
    unread: BTreeMap<InterfaceId, Vec<SourceSpan>>,
    rows: Vec<(IpAddr, Neighbour)>,
    /// The distinct addresses of `rows`, in address order.
    addrs: Derived<Vec<IpAddr>>,
}

impl FromIterator<(IpAddr, Neighbour)> for NeighbourTable {
    fn from_iter<I: IntoIterator<Item = (IpAddr, Neighbour)>>(iter: I) -> Self {
        let mut rows: Vec<(IpAddr, Neighbour)> = iter.into_iter().collect();
        rows.sort_by_key(|(a, _)| *a);
        NeighbourTable {
            vrfs: None,
            broadcasts: BTreeMap::new(),
            unread: BTreeMap::new(),
            rows,
            addrs: Derived::default(),
        }
    }
}

impl NeighbourTable {
    pub fn new() -> Self {
        NeighbourTable::default()
    }

    pub fn scope_by_interface(&mut self, vrfs: BTreeMap<InterfaceId, VrfId>) {
        self.vrfs = Some(vrfs);
    }

    /// Record the reason that a failed lookup on this interface is uncertain.
    pub fn unread_row(&mut self, interface: InterfaceId, span: SourceSpan) {
        self.unread.entry(interface).or_default().push(span);
    }

    pub fn set_broadcast(&mut self, rule: DirectedBroadcast) {
        self.broadcasts
            .entry(rule.address)
            .or_default()
            .insert(rule.interface.clone(), rule);
        self.addrs = Derived::default();
    }

    /// The range of the rows of `a`.
    fn range(&self, a: IpAddr) -> std::ops::Range<usize> {
        let s = self.rows.partition_point(|(x, _)| *x < a);
        let e = s + self.rows[s..].partition_point(|(x, _)| *x == a);
        s..e
    }

    /// The entries of the address `a`.
    pub fn get(&self, a: IpAddr) -> impl Iterator<Item = &Neighbour> {
        self.rows[self.range(a)].iter().map(|(_, n)| n)
    }

    /// Sets the entries of the address `a`.
    pub fn insert(&mut self, a: IpAddr, entries: Vec<Neighbour>) {
        let r = self.range(a);
        self.rows.splice(r, entries.into_iter().map(|n| (a, n)));
        self.addrs = Derived::default();
    }

    /// Adds an entry after the entries of its address.
    pub fn push(&mut self, a: IpAddr, n: Neighbour) {
        let r = self.range(a);
        self.rows.insert(r.end, (a, n));
        self.addrs = Derived::default();
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// The rows in address order.
    pub fn rows(&self) -> &[(IpAddr, Neighbour)] {
        &self.rows
    }

    /// The distinct addresses, in address order.
    pub fn addresses(&self) -> &[IpAddr] {
        self.addrs.get_or_init(|| {
            let mut v: Vec<IpAddr> = self.rows.iter().map(|(a, _)| *a).collect();
            if !self.broadcasts.is_empty() {
                v.extend(self.broadcasts.keys().copied());
                v.sort_unstable();
            }
            v.dedup();
            v
        })
    }

    pub fn shrink_to_fit(&mut self) {
        self.rows.shrink_to_fit();
    }
}

/// Resolves the next-hop address to a neighbour on the egress interface.
#[derive(Clone, Debug, PartialEq)]
pub struct NextHopResolution {
    pub meta: Meta,
    /// The neighbour entries of the host addresses.
    pub neighbours: NeighbourTable,
    /// True if the neighbour table was collected completely. Only a complete
    /// table can prove that a neighbour does not exist.
    pub complete: bool,
    /// The egress function of each interface.
    pub egress: BTreeMap<InterfaceId, FunctionId>,
    /// The point-to-point interfaces, for example PPPoE or a tunnel, with
    /// the owner of the peer. The next hop on such an interface is always
    /// the peer, so it needs no neighbour entry.
    pub point_to_point: BTreeMap<InterfaceId, String>,
}

impl NextHopResolution {
    #[allow(clippy::too_many_arguments)]
    fn resolve(
        &self,
        out: &mut Vec<Branch>,
        addr: String,
        entries: Vec<&Neighbour>,
        iface: &InterfaceId,
        set: PacketSet,
        ctx: &Context,
        state: &FlowState,
    ) {
        let mut entries: Vec<&Neighbour> = entries
            .into_iter()
            .filter(|n| &n.interface == iface)
            .collect();
        entries.sort_by(|a, b| {
            (&a.target, &a.owner, &a.mac, &a.assumption).cmp(&(
                &b.target,
                &b.owner,
                &b.mac,
                &b.assumption,
            ))
        });
        let mut owners: Vec<Neighbour> = Vec::new();
        for e in entries {
            if let Some(last) = owners.last_mut()
                && last.target == e.target
                && last.owner == e.owner
                && last.mac == e.mac
                && last.assumption == e.assumption
            {
                for s in &e.spans {
                    if !last.spans.contains(s) {
                        last.spans.push(s.clone());
                    }
                }
            } else {
                owners.push(e.clone());
            }
        }
        if owners
            .iter()
            .any(|n| n.target == NeighbourTarget::Unresolved)
        {
            let spans = owners.into_iter().flat_map(|n| n.spans).collect();
            push_nonempty(
                out,
                self.meta
                    .unknown(
                        set,
                        ReasonCode::IncompleteTable,
                        format!("invalid neighbour MAC for {addr} on {iface}"),
                        ctx,
                        state,
                    )
                    .with_spans(spans),
            );
            return;
        }
        match owners.as_slice() {
            [] if self.complete => push_nonempty(
                out,
                self.meta.drop(
                    set,
                    ReasonCode::NoNeighbour,
                    format!("no neighbour {addr} on {iface}"),
                    ctx,
                    state,
                ),
            ),
            [] => {
                let table = match addr.parse::<IpAddr>() {
                    Ok(IpAddr::V4(_)) => "ARP table",
                    Ok(IpAddr::V6(_)) => "neighbour table",
                    Err(_) => "ARP or neighbour table",
                };
                push_nonempty(
                    out,
                    self.meta
                        .unknown(
                            set,
                            ReasonCode::IncompleteTable,
                            format!(
                                "{addr} not in the {table} of {} on {iface}, table incomplete",
                                self.meta.device
                            ),
                            ctx,
                            state,
                        )
                        .with_spans(
                            self.neighbours
                                .unread
                                .get(iface)
                                .cloned()
                                .unwrap_or_default(),
                        ),
                );
            }
            [one] if one.target == NeighbourTarget::Dead => push_nonempty(
                out,
                self.meta
                    .drop(
                        set,
                        ReasonCode::NoNeighbour,
                        format!(
                            "dead neighbour {addr} on {iface}, packet dropped during resolution"
                        ),
                        ctx,
                        state,
                    )
                    .with_spans(one.spans.clone()),
            ),
            [one] => {
                let Some(next) = self.egress.get(iface) else {
                    push_nonempty(
                        out,
                        self.meta.unknown(
                            set,
                            ReasonCode::IncompleteTable,
                            format!("no egress function of {iface}"),
                            ctx,
                            state,
                        ),
                    );
                    return;
                };
                let set = match one.mac {
                    Some(m) => set.rewrite(&Rewrite {
                        dst_mac: Some(FieldValue::Known(m)),
                        ..Rewrite::default()
                    }),
                    None => set,
                };
                let mut c = ctx.clone();
                c.neighbour = Attr::Known(one.target.clone());
                let detail = if self.point_to_point.contains_key(iface) {
                    format!("next hop of {iface}, {}", one.owner)
                } else {
                    format!("{addr}, {} on {iface}", one.owner)
                };
                let mut branch = self
                    .meta
                    .forward(set, next, ReasonCode::Resolved, detail, c, state)
                    .with_spans(one.spans.clone());
                if let Some(a) = &one.assumption {
                    branch = branch.with_assumption(a.clone());
                }
                push_nonempty(out, branch);
            }
            many => {
                let names: Vec<&str> = many.iter().map(|n| n.owner.as_str()).collect();
                let spans = many.iter().flat_map(|n| n.spans.iter().cloned()).collect();
                push_nonempty(
                    out,
                    self.meta
                        .unknown(
                            set,
                            ReasonCode::AmbiguousOwner,
                            format!(
                                "{addr} on {iface}, {} owners: {}",
                                names.len(),
                                names.join(", ")
                            ),
                            ctx,
                            state,
                        )
                        .with_spans(spans),
                );
            }
        }
    }
}

impl NetFunction for NextHopResolution {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::NextHopResolution);

    fn each_span(&self, f: &mut dyn FnMut(&rsim_core::SourceSpan)) {
        for s in &self.meta.provenance {
            f(s);
        }
        for (_, n) in self.neighbours.rows() {
            for s in &n.spans {
                f(s);
            }
        }
        for rule in self
            .neighbours
            .broadcasts
            .values()
            .flat_map(|by_port| by_port.values())
        {
            for span in &rule.spans {
                f(span);
            }
        }
    }

    fn shrink_to_fit(&mut self) {
        self.neighbours.shrink_to_fit();
    }

    fn requires(&self) -> Vec<ContextAttr> {
        let mut attrs = vec![ContextAttr::EgressInterface, ContextAttr::NextHop];
        if self.neighbours.vrfs.is_some() {
            attrs.push(ContextAttr::Vrf);
        }
        attrs
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::NeighbourTarget]
    }
    fn reads(&self) -> Vec<Dependency> {
        let mut deps = vec![Dependency::NeighbourTable(self.meta.device.clone())];
        if !self.neighbours.broadcasts.is_empty() {
            deps.push(Dependency::VendorProfile(self.meta.profile.clone()));
            let ports: BTreeSet<_> = self
                .neighbours
                .broadcasts
                .values()
                .flat_map(|m| m.keys())
                .collect();
            let mut vrfs = BTreeSet::new();
            for port in ports {
                deps.push(Dependency::Interface(
                    self.meta.device.clone(),
                    port.clone(),
                ));
                if let Some(vrf) = self.neighbours.vrfs.as_ref().and_then(|v| v.get(port)) {
                    vrfs.insert(vrf.clone());
                }
            }
            deps.extend(
                vrfs.into_iter()
                    .map(|v| Dependency::RouteTable(self.meta.device.clone(), v)),
            );
        }
        deps
    }
    fn successors(&self) -> Vec<FunctionId> {
        self.egress.values().cloned().collect()
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let (Some(iface), Some(nh)) = (ctx.egress_interface.known(), ctx.next_hop.known()) else {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::UnknownAttribute,
                "egress interface or next hop not known",
                ctx,
                state,
            )];
        };
        if let Some(vrfs) = &self.neighbours.vrfs
            && ctx
                .vrf
                .known()
                .is_none_or(|vrf| vrfs.get(iface) != Some(vrf))
        {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::IncompleteTable,
                format!("VRF of next hop on {iface} not established"),
                ctx,
                state,
            )];
        }
        let mut out = Vec::new();
        if let Some(owner) = self.point_to_point.get(iface) {
            let peer = Neighbour {
                interface: iface.clone(),
                target: NeighbourTarget::Link,
                owner: owner.clone(),
                mac: None,
                spans: self.meta.provenance.clone(),
                assumption: None,
            };
            self.resolve(
                &mut out,
                "the peer".to_string(),
                vec![&peer],
                iface,
                input.clone(),
                ctx,
                state,
            );
            return out;
        }
        match nh {
            NextHop::Gateway(g) => {
                let entries: Vec<&Neighbour> = self.neighbours.get(*g).collect();
                self.resolve(
                    &mut out,
                    g.to_string(),
                    entries,
                    iface,
                    input.clone(),
                    ctx,
                    state,
                );
            }
            NextHop::Connected => {
                let addrs = self.neighbours.addresses();
                let key = |i: usize| u32::try_from(i).expect("fewer addresses than u32::MAX");
                let part = input.partition_by_address(AddrField::Dst, addrs, &key);
                for g in part.groups {
                    let a = addrs[g.key as usize];
                    if let Some(rule) = self
                        .neighbours
                        .broadcasts
                        .get(&a)
                        .and_then(|ports| ports.get(iface))
                    {
                        match rule.enabled {
                            Some(false) => out.push(self.meta.drop(
                                g.packets, ReasonCode::Denied, format!("IPv4 directed broadcast to {a} is disabled on {iface}"), ctx, state
                            ).with_spans(rule.spans.clone())),
                            None => out.push(self.meta.unknown(
                                g.packets, ReasonCode::UnhandledStanza, format!("IPv4 directed broadcast filter on {iface} is unresolved"), ctx, state
                            ).with_spans(rule.spans.clone())),
                            Some(true) => {
                                let broadcast = Neighbour {
                                    interface: iface.clone(),
                                    target: NeighbourTarget::Link,
                                    owner: "physical broadcast".into(),
                                    mac: Some(Mac([255; 6])),
                                    spans: rule.spans.clone(),
                                    assumption: None,
                                };
                                self.resolve(&mut out, a.to_string(), vec![&broadcast], iface, g.packets, ctx, state);
                            }
                        }
                        continue;
                    }
                    self.resolve(
                        &mut out,
                        a.to_string(),
                        self.neighbours.get(a).collect(),
                        iface,
                        g.packets,
                        ctx,
                        state,
                    );
                }
                let dest = single_destination(&part.unmatched)
                    .map_or_else(|| "destination".to_string(), |a| a.to_string());
                self.resolve(
                    &mut out,
                    dest,
                    Vec::new(),
                    iface,
                    part.unmatched,
                    ctx,
                    state,
                );
                push_nonempty(
                    &mut out,
                    self.meta.unknown(
                        part.uncertain,
                        ReasonCode::UnknownAttribute,
                        "destination address not known",
                        ctx,
                        state,
                    ),
                );
            }
        }
        out
    }
}

/// Policy routing: ordered rules that select a route table for the packets
/// that they match. The packets of no rule go to the main route lookup.
///
/// The action of a rule is the route lookup of its table. A rule applies
/// only to the packets of its ingress interfaces, or to all packets if it
/// has no interface set.
#[derive(Clone, Debug, PartialEq)]
pub struct PolicyRoute {
    pub meta: Meta,
    pub policy: ObjectId,
    scopes: Vec<Option<BTreeSet<InterfaceId>>>,
    rules: Vec<Rule<FunctionId>>,
    assumptions: BTreeMap<usize, String>,
    main: FunctionId,
}

impl PolicyRoute {
    pub fn new(
        meta: Meta,
        policy: ObjectId,
        rules: Vec<(Option<BTreeSet<InterfaceId>>, Rule<FunctionId>)>,
        main: FunctionId,
    ) -> Self {
        let (scopes, rules) = rules.into_iter().unzip();
        PolicyRoute {
            meta,
            policy,
            scopes,
            rules,
            assumptions: BTreeMap::new(),
            main,
        }
    }

    /// Assumptions of individual policy rules, indexed in evaluation order.
    /// Two rules may share a next hop while only one depends on a default.
    pub fn with_rule_assumptions(mut self, assumptions: BTreeMap<usize, String>) -> Self {
        self.assumptions = assumptions;
        self
    }

    pub fn rules(&self) -> &[Rule<FunctionId>] {
        &self.rules
    }
}

impl NetFunction for PolicyRoute {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::RouteLookup
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        Some(&self.meta.device)
    }
    fn provenance(&self) -> &[rsim_core::SourceSpan] {
        &self.meta.provenance
    }
    fn each_span(&self, f: &mut dyn FnMut(&rsim_core::SourceSpan)) {
        crate::rules::each_rule_span(&self.meta.provenance, &self.rules, f);
    }
    fn qos_reads(&self) -> Vec<rsim_core::HeaderField> {
        crate::policy::qos_reads_of(&self.rules)
    }
    fn qos_writes(&self) -> Vec<rsim_core::HeaderField> {
        Vec::new()
    }

    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::IngressInterface]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![Dependency::Object(self.policy.clone())]
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut v: Vec<FunctionId> = self
            .rules
            .iter()
            .filter_map(|r| match &r.body {
                RuleBody::Handled { action, .. } => Some(action.clone()),
                RuleBody::Unhandled | RuleBody::UnhandledWithin { .. } => None,
            })
            .chain([self.main.clone()])
            .collect();
        v.sort();
        v.dedup();
        v
    }
    fn predicates(&self) -> Vec<&RulePredicate> {
        self.rules
            .iter()
            .filter_map(|r| match &r.body {
                RuleBody::Handled { predicate, .. } => Some(predicate),
                RuleBody::UnhandledWithin { within } => Some(within),
                RuleBody::Unhandled => None,
            })
            .collect()
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let scope = |i: usize| match &self.scopes[i] {
            None => Tri::True,
            Some(s) => match &ctx.ingress_interface {
                Attr::Known(e) => Tri::from(s.contains(e)),
                _ => Tri::Unknown,
            },
        };
        let mut out = Vec::new();
        let what = format!("policy {}", self.policy);
        for (set, decision) in evaluate_flow(state, &self.rules, &self.main, input, &scope) {
            let b = match decision {
                Decision::Action { action, decided_by } => {
                    let spans = crate::rules::spans_of(&self.rules, &decided_by);
                    let detail = if decided_by.len() == 1 && decided_by[0] == RuleRef::Default {
                        format!("{what}, no rule, main table")
                    } else {
                        let by = crate::rules::describe_all(&self.rules, &what, &decided_by);
                        format!("{by}, table {action}")
                    };
                    let branch = self
                        .meta
                        .forward(
                            set,
                            &action,
                            ReasonCode::Classified,
                            detail,
                            ctx.clone(),
                            state,
                        )
                        .with_spans(spans);
                    let assumptions = decided_by
                        .iter()
                        .filter_map(|r| match r {
                            RuleRef::Rule(i) => self.assumptions.get(i).map(String::as_str),
                            _ => None,
                        })
                        .collect::<BTreeSet<_>>();
                    if assumptions.is_empty() {
                        branch
                    } else {
                        branch
                            .with_assumption(assumptions.into_iter().collect::<Vec<_>>().join(", "))
                    }
                }
                Decision::Unknown { cause } => {
                    let (code, text, spans) =
                        crate::rules::explain(&self.rules, &what, &cause, &set);
                    self.meta
                        .unknown(set, code, text, ctx, state)
                        .with_spans(spans)
                }
            };
            push_nonempty(&mut out, b);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::{SetArena, SetSpec};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn n(iface: &str, owner: &str) -> Neighbour {
        Neighbour {
            interface: InterfaceId::new(iface),
            target: NeighbourTarget::Link,
            owner: owner.into(),
            mac: None,
            spans: Vec::new(),
            assumption: None,
        }
    }

    fn owners(t: &NeighbourTable, a: &str) -> Vec<String> {
        t.get(ip(a)).map(|x| x.owner.clone()).collect()
    }

    #[test]
    fn a_neighbour_table_keeps_the_entries_of_an_address_in_their_order() {
        let mut t: NeighbourTable = [
            (ip("192.0.2.9"), n("eth1", "c")),
            (ip("192.0.2.1"), n("eth1", "a")),
            (ip("192.0.2.9"), n("eth1", "d")),
        ]
        .into_iter()
        .collect();
        t.push(ip("192.0.2.1"), n("eth2", "b"));
        t.push(ip("2001:db8::1"), n("eth1", "e"));
        assert_eq!(owners(&t, "192.0.2.1"), ["a", "b"]);
        assert_eq!(owners(&t, "192.0.2.9"), ["c", "d"]);
        assert_eq!(
            t.addresses(),
            [ip("192.0.2.1"), ip("192.0.2.9"), ip("2001:db8::1")]
        );
        t.insert(ip("192.0.2.9"), vec![n("eth1", "f")]);
        assert_eq!(owners(&t, "192.0.2.9"), ["f"]);
        assert_eq!(t.len(), 4);
    }

    #[test]
    fn a_dead_neighbour_drops_only_its_packet_on_the_observed_interface() {
        let span = SourceSpan::new("e/edge_arp", 7, 11);
        let mut dead = n("eth1", "a");
        dead.target = NeighbourTarget::Dead;
        dead.spans.push(span.clone());
        let addr = ip("192.0.2.1");
        let live = n("eth1", "a");
        let mut f = NextHopResolution {
            meta: Meta {
                id: FunctionId::new("r1/nexthop"),
                device: "r1".into(),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "test".into(),
            },
            neighbours: [
                (ip("192.0.2.2"), n("eth1", "b")),
                (addr, n("eth2", "c")),
                (addr, dead.clone()),
            ]
            .into_iter()
            .collect(),
            complete: false,
            egress: BTreeMap::from([(InterfaceId::new("eth1"), FunctionId::new("r1/out/eth1"))]),
            point_to_point: BTreeMap::new(),
        };
        let input = PacketSet::from_spec(
            &SetArena::standalone(),
            &SetSpec {
                dst_ip: Some(vec!["192.0.2.0/30".parse().unwrap()]),
                ..SetSpec::default()
            },
        );
        let mut ctx = Context {
            egress_interface: Attr::Known(InterfaceId::new("eth1")),
            next_hop: Attr::Known(NextHop::Connected),
            ..Context::default()
        };
        let out = f.apply(&input, &ctx, &FlowState::default());
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].outcome, Outcome::Drop);
        assert_eq!(out[0].spans, [span]);
        let dead_set = input.in_prefix(AddrField::Dst, &Prefix::host(addr));
        let live_set = input.in_prefix(AddrField::Dst, &Prefix::host(ip("192.0.2.2")));
        assert_eq!(out[0].packets, dead_set);
        assert_eq!(out[0].reason.code, ReasonCode::NoNeighbour);
        assert_eq!(out[1].packets, live_set);
        assert_eq!(
            out[1].outcome,
            Outcome::Forward(FunctionId::new("r1/out/eth1"))
        );
        assert_eq!(out[1].reason.code, ReasonCode::Resolved);
        assert_eq!(out[2].packets, input.difference(&dead_set.union(&live_set)));
        assert_eq!(out[2].reason.code, ReasonCode::IncompleteTable);
        assert_eq!(
            out[0].packets.witness().unwrap().current.dst_ip,
            FieldValue::Known(addr)
        );
        assert!(matches!(out[1].outcome, Outcome::Forward(_)));
        assert_eq!(out[2].outcome, Outcome::Unknown);
        ctx.next_hop = Attr::Known(NextHop::Gateway(addr));
        for rows in [vec![dead.clone(), live.clone()], vec![live.clone(), dead]] {
            f.neighbours.insert(addr, rows);
            let out = f.apply(&input, &ctx, &FlowState::default());
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].outcome, Outcome::Unknown);
            assert_eq!(out[0].packets, input);
            assert_eq!(out[0].reason.code, ReasonCode::AmbiguousOwner);
        }
        f.neighbours.insert(addr, vec![live]);
        let out = f.apply(&input, &ctx, &FlowState::default());
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("r1/out/eth1"))
        );
        assert_eq!(out[0].packets, input);
        assert_eq!(out[0].reason.code, ReasonCode::Resolved);
    }

    #[test]
    fn a_connected_next_hop_resolves_each_destination_by_its_neighbour() {
        let f = NextHopResolution {
            meta: Meta {
                id: FunctionId::new("r1/nexthop"),
                device: "r1".into(),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "test".into(),
            },
            neighbours: [
                (ip("192.0.2.2"), n("eth1", "b")),
                (ip("192.0.2.1"), n("eth1", "a")),
            ]
            .into_iter()
            .collect(),
            complete: true,
            egress: BTreeMap::from([(InterfaceId::new("eth1"), FunctionId::new("r1/out/eth1"))]),
            point_to_point: BTreeMap::new(),
        };
        let input = PacketSet::from_spec(
            &SetArena::standalone(),
            &SetSpec {
                dst_ip: Some(vec!["192.0.2.0/30".parse().unwrap()]),
                ..SetSpec::default()
            },
        );
        let ctx = Context {
            egress_interface: Attr::Known(InterfaceId::new("eth1")),
            next_hop: Attr::Known(NextHop::Connected),
            ..Context::default()
        };
        let out = f.apply(&input, &ctx, &FlowState::default());
        let dst = |b: &Branch| b.packets.witness().unwrap().current.dst_ip;
        assert_eq!(out.len(), 3, "{out:?}");
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("r1/out/eth1"))
        );
        assert_eq!(dst(&out[0]), FieldValue::Known(ip("192.0.2.1")));
        assert_eq!(
            out[1].outcome,
            Outcome::Forward(FunctionId::new("r1/out/eth1"))
        );
        assert_eq!(dst(&out[1]), FieldValue::Known(ip("192.0.2.2")));
        assert_eq!(out[2].outcome, Outcome::Drop);
        let mut remaining = input.clone();
        for (b, addr, owner) in [(&out[0], "192.0.2.1", "a"), (&out[1], "192.0.2.2", "b")] {
            let singleton = input.in_prefix(AddrField::Dst, &Prefix::host(ip(addr)));
            assert_eq!(b.packets, singleton);
            assert_eq!(b.reason.code, ReasonCode::Resolved);
            assert!(b.reason.detail.contains(&format!("{owner} on eth1")));
            remaining = remaining.difference(&singleton);
        }
        assert_eq!(out[2].packets, remaining);
        assert_eq!(out[2].reason.code, ReasonCode::NoNeighbour);
    }
}
