//! Source NAT and destination NAT with ordered rules.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rsim_core::{
    AddrCond, AddrField, Alternative, AlternativeKind, Attr, Branch, Context, ContextAttr,
    Dependency, FieldValue, FlowState, FunctionId, FunctionKind, HeaderField, InterfaceId,
    MatchFields, NetFunction, ObjectId, PacketSet, Prefix, ReasonCode, Rewrite, RulePredicate,
    SessionMatch, Tri,
};

use crate::common::{Meta, push_nonempty};
use crate::profile::PortTranslation;
use crate::rules::{
    Decision, Rule, RuleBody, RuleRef, UnknownCause, describe_all, each_rule_span, evaluate_flow,
    explain, predicates_of, spans_of,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NatAction {
    /// An inbound firewall can deny a packet when no translation applies.
    Deny,
    NoTranslate,
    Translate {
        addr: IpAddr,
        port: PortTranslation,
    },
    /// Replace the network bits and keep the host bits of the current address.
    TranslatePrefix {
        prefix: Prefix,
        port: PortTranslation,
    },
    /// Translate to any address in an inclusive IPv4 or IPv6 pool range
    /// (`start..=end`).
    TranslatePool {
        start: IpAddr,
        end: IpAddr,
        port: PortTranslation,
    },
}

/// Decomposes an inclusive IP range `start..=end` into minimal exact CIDR
/// prefixes. Returns an empty `Vec` if the address families differ or
/// `start > end`.
pub fn prefixes_of_range(start: IpAddr, end: IpAddr) -> Vec<Prefix> {
    match (start, end) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mut cur = u32::from(a);
            let last = u32::from(b);
            let mut out = Vec::new();
            while cur <= last {
                let mut len: u8 = 32;
                while len > 0 {
                    let next_len = len - 1;
                    let size = 1u64 << (32 - next_len);
                    let mask = !((size - 1) as u32);
                    if (cur & mask) != cur {
                        break;
                    }
                    let block_end = u64::from(cur) + size - 1;
                    if block_end > u64::from(last) {
                        break;
                    }
                    len = next_len;
                }
                out.push(Prefix::new(IpAddr::V4(Ipv4Addr::from(cur)), len));
                let step = 1u64 << (32 - len);
                let next = u64::from(cur) + step;
                if next > u64::from(u32::MAX) {
                    break;
                }
                cur = next as u32;
            }
            out
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mut cur = u128::from(a);
            let last = u128::from(b);
            let mut out = Vec::new();
            while cur <= last {
                let mut len: u8 = 128;
                while len > 0 {
                    let next_len = len - 1;
                    let shift = 128 - u32::from(next_len);
                    if shift == 128 {
                        if cur != 0 || last != u128::MAX {
                            break;
                        }
                        len = 0;
                        break;
                    }
                    let mask = (1u128 << shift) - 1;
                    if (cur & mask) != 0 || cur + mask > last {
                        break;
                    }
                    len = next_len;
                }
                out.push(Prefix::new(IpAddr::V6(Ipv6Addr::from(cur)), len));
                let shift = 128 - u32::from(len);
                if shift == 128 {
                    break;
                }
                let step = 1u128 << shift;
                match cur.checked_add(step) {
                    Some(n) => cur = n,
                    None => break,
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Source,
    Destination,
}

fn rewrite_for(side: Side, addr: Option<IpAddr>, port: PortTranslation) -> Rewrite {
    let port = match port {
        PortTranslation::Preserve => None,
        PortTranslation::Allocate => Some(FieldValue::Unknown),
        PortTranslation::To(p) => Some(FieldValue::Known(p)),
    };
    match side {
        Side::Source => Rewrite {
            src_ip: addr.map(FieldValue::Known),
            src_port: port,
            ..Rewrite::default()
        },
        Side::Destination => Rewrite {
            dst_ip: addr.map(FieldValue::Known),
            dst_port: port,
            ..Rewrite::default()
        },
    }
}

fn rewrite_prefix(set: &PacketSet, side: Side, prefix: Prefix, port: PortTranslation) -> PacketSet {
    let rw = rewrite_for(side, None, port);
    let field = match side {
        Side::Source => AddrField::Src,
        Side::Destination => AddrField::Dst,
    };
    set.rewrite_prefix(field, prefix).rewrite(&rw)
}

fn rewrite_pool(
    set: &PacketSet,
    side: Side,
    start: IpAddr,
    end: IpAddr,
    port: PortTranslation,
) -> PacketSet {
    let port_val = match port {
        PortTranslation::Preserve => None,
        PortTranslation::Allocate => Some(FieldValue::Unknown),
        PortTranslation::To(p) => Some(FieldValue::Known(p)),
    };
    let unknown_rw = match side {
        Side::Source => Rewrite {
            src_ip: Some(FieldValue::Unknown),
            src_port: port_val,
            ..Rewrite::default()
        },
        Side::Destination => Rewrite {
            dst_ip: Some(FieldValue::Unknown),
            dst_port: port_val,
            ..Rewrite::default()
        },
    };
    let prefixes = prefixes_of_range(start, end);
    if prefixes.is_empty() {
        return set.rewrite(&unknown_rw);
    }
    let wide_rw = match side {
        Side::Source => Rewrite {
            src_ip: Some(FieldValue::Unstated),
            src_port: port_val,
            ..Rewrite::default()
        },
        Side::Destination => Rewrite {
            dst_ip: Some(FieldValue::Unstated),
            dst_port: port_val,
            ..Rewrite::default()
        },
    };
    let wide = set.rewrite(&wide_rw);
    let pool_pred = RulePredicate::exact(match side {
        Side::Source => MatchFields {
            src_ip: AddrCond::In(prefixes),
            ..MatchFields::any()
        },
        Side::Destination => MatchFields {
            dst_ip: AddrCond::In(prefixes),
            ..MatchFields::any()
        },
    });
    let matched = wide.split(&pool_pred).matched;
    let other_af = Prefix::new(
        if start.is_ipv6() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        },
        0,
    );
    let other_pred = RulePredicate::exact(match side {
        Side::Source => MatchFields {
            src_ip: AddrCond::In(vec![other_af]),
            ..MatchFields::any()
        },
        Side::Destination => MatchFields {
            dst_ip: AddrCond::In(vec![other_af]),
            ..MatchFields::any()
        },
    });
    let other = wide.split(&other_pred).matched;
    if other.is_empty() {
        matched
    } else {
        matched.union(&other.rewrite(&unknown_rw))
    }
}

/// The preimage of a change to the current header. A fixed address, prefix
/// or port rewrite is idempotent. Every pair in its image is a fixed point,
/// so exactly the input pairs outside the image change. A pool with several
/// choices can change every input even when its image equals the input.
fn changed_by(set: &PacketSet, side: Side, action: NatAction) -> PacketSet {
    let (mapped, port) = match action {
        NatAction::NoTranslate => return set.empty(),
        NatAction::Deny => return set.clone(),
        NatAction::Translate { addr, port } => {
            (set.rewrite(&rewrite_for(side, Some(addr), port)), port)
        }
        NatAction::TranslatePrefix { prefix, port } => {
            (rewrite_prefix(set, side, prefix, port), port)
        }
        NatAction::TranslatePool { start, end, port } if start == end => {
            (rewrite_pool(set, side, start, end, port), port)
        }
        NatAction::TranslatePool { .. } => return set.clone(),
    };
    let changed = set.difference(&mapped);
    if port == PortTranslation::Allocate {
        // Reallocating an unknown port need not preserve its value.
        let (unknown, _) = set.by_unknown_port(side == Side::Source);
        changed.union(&unknown)
    } else {
        changed
    }
}

/// The NAT of the rules `rules`. With `first_packet_only`, the reply of the
/// device ([`SessionMatch::Local`]) is not translated. Without it, the
/// packets of that reply that a rule translates are unknown.
#[allow(clippy::too_many_arguments)]
fn nat_apply(
    meta: &Meta,
    side: Side,
    first_packet_only: bool,
    table: &ObjectId,
    rules: &[Rule<NatAction>],
    scope: &dyn Fn(usize) -> Tri,
    next: &FunctionId,
    input: &PacketSet,
    ctx: &Context,
    state: &FlowState,
) -> Vec<Branch> {
    if input.is_empty() {
        return Vec::new();
    }
    let what = match side {
        Side::Source => format!("source NAT {table}"),
        Side::Destination => format!("destination NAT {table}"),
    };
    if matches!(&ctx.session, Attr::Unknown | Attr::Unset) {
        return vec![meta.unknown(
            input.clone(),
            ReasonCode::UnknownAttribute,
            format!("session state not known, {what}"),
            ctx,
            state,
        )];
    }
    if matches!(ctx.session, Attr::Known(SessionMatch::Exempt)) {
        return vec![meta.forward(
            input.clone(),
            next,
            ReasonCode::NotTranslated,
            format!("tracking exemption, {what}"),
            ctx.clone(),
            state,
        )];
    }
    if let Attr::Known(SessionMatch::Local) = &ctx.session
        && first_packet_only
    {
        return vec![meta.forward(
            input.clone(),
            next,
            ReasonCode::NotTranslated,
            format!("reply of the device, {what}"),
            ctx.clone(),
            state,
        )];
    }
    if let Attr::Known(
        SessionMatch::Forward { device, index } | SessionMatch::Reply { device, index },
    ) = &ctx.session
        && device == &meta.device
        && let Some((packets, next_state, changed)) = state.translate_at(
            device,
            *index,
            match side {
                Side::Source => AddrField::Src,
                Side::Destination => AddrField::Dst,
            },
            input,
        )
    {
        let code = if changed {
            ReasonCode::Translated
        } else {
            ReasonCode::NotTranslated
        };
        return vec![meta.forward(
            packets,
            next,
            code,
            format!("session {index}, {what}"),
            ctx.clone(),
            &next_state,
        )];
    }
    if let Attr::Known(
        SessionMatch::Forward { .. } | SessionMatch::Reply { .. } | SessionMatch::Related { .. },
    ) = &ctx.session
    {
        return vec![meta.forward(
            input.clone(),
            next,
            ReasonCode::NotTranslated,
            format!("translated by session, {what}"),
            ctx.clone(),
            state,
        )];
    }
    if let Attr::Known(SessionMatch::Invalid) = &ctx.session {
        return vec![meta.forward(
            input.clone(),
            next,
            ReasonCode::NotTranslated,
            format!("invalid, not translated, {what}"),
            ctx.clone(),
            state,
        )];
    }
    let untracked = matches!(&ctx.session, Attr::Known(SessionMatch::Untracked { .. }));
    let local = matches!(&ctx.session, Attr::Known(SessionMatch::Local));
    let mut out = Vec::new();
    for (set, d) in evaluate_flow(state, rules, &NatAction::NoTranslate, input, scope) {
        // A flow with no session tracking is new, and translated by its
        // rule, or established by the far end, and not translated. A rule
        // that denies the packet or changes its header gives 2 possible results.
        let field = match side {
            Side::Source => HeaderField::SrcPort,
            Side::Destination => HeaderField::DstPort,
        };
        let set = if untracked || local {
            let changed = match &d {
                Decision::Action { action, .. } => changed_by(&set, side, *action),
                Decision::Unknown { .. } => set.clone(),
            };
            if !changed.is_empty() {
                let detail = if local {
                    format!("reply of the device, translation not known, {what}")
                } else {
                    format!("flow new or established, {what}")
                };
                let spans = match &d {
                    Decision::Action { decided_by, .. } => spans_of(rules, decided_by),
                    Decision::Unknown { cause } => explain(rules, &what, cause, &changed).2,
                };
                out.push(
                    meta.unknown(
                        changed.clone(),
                        ReasonCode::UnknownAttribute,
                        detail,
                        ctx,
                        state,
                    )
                    .with_spans(spans),
                );
            }
            let unchanged = set.difference(&changed);
            if unchanged.is_empty() {
                continue;
            }
            unchanged
        } else {
            set
        };
        let apply = |set: PacketSet, d: Decision<NatAction>| match d {
            Decision::Action { action, decided_by } => {
                let by = describe_all(rules, &what, &decided_by);
                let spans = spans_of(rules, &decided_by);
                let rebound = |port, packets: &PacketSet| match port {
                    PortTranslation::Allocate if !packets.unknown_flow_key(field).is_empty() => {
                        Some(state.with_unknown_rebound(&set, field))
                    }
                    PortTranslation::To(_) if !set.unknown_flow_key(field).is_empty() => {
                        Some(state.with_unknown_rebound(&set, field))
                    }
                    _ => None,
                };
                match action {
                    NatAction::Deny => meta.drop(set, ReasonCode::Denied, by, ctx, state),
                    NatAction::NoTranslate => meta.forward(
                        set,
                        next,
                        ReasonCode::NotTranslated,
                        format!("not translated, {by}"),
                        ctx.clone(),
                        state,
                    ),
                    NatAction::Translate { addr, port } => {
                        let packets = set.rewrite(&rewrite_for(side, Some(addr), port));
                        let rebound = rebound(port, &packets);
                        let mut branch = meta.forward(
                            packets,
                            next,
                            ReasonCode::Translated,
                            format!("translated to {addr}, {by}"),
                            ctx.clone(),
                            rebound.as_ref().unwrap_or(state),
                        );
                        branch.state.fix_address(match side {
                            Side::Source => HeaderField::SrcIp,
                            Side::Destination => HeaderField::DstIp,
                        });
                        branch
                    }
                    NatAction::TranslatePrefix { prefix, port } => {
                        let packets = rewrite_prefix(&set, side, prefix, port);
                        let rebound = rebound(port, &packets);
                        let mut branch = meta.forward(
                            packets,
                            next,
                            ReasonCode::Translated,
                            format!("translated to prefix {prefix}, {by}"),
                            ctx.clone(),
                            rebound.as_ref().unwrap_or(state),
                        );
                        // A shorter prefix preserves any upstream choice of host bits.
                        let address = match side {
                            Side::Source => HeaderField::SrcIp,
                            Side::Destination => HeaderField::DstIp,
                        };
                        if prefix == Prefix::host(prefix.addr()) {
                            branch.state.fix_address(address);
                        } else {
                            branch.state.rewrite_pool_prefix(address, prefix.len());
                        }
                        branch
                    }
                    NatAction::TranslatePool { start, end, port } => {
                        let packets = rewrite_pool(&set, side, start, end, port);
                        let rebound = rebound(port, &packets);
                        let mut branch = meta.forward(
                            packets,
                            next,
                            ReasonCode::Translated,
                            format!("translated to {start}-{end}, {by}"),
                            ctx.clone(),
                            rebound.as_ref().unwrap_or(state),
                        );
                        let address = match side {
                            Side::Source => HeaderField::SrcIp,
                            Side::Destination => HeaderField::DstIp,
                        };
                        if start < end && start.is_ipv4() == end.is_ipv4() {
                            branch.state.allocate_address(address, meta.id.clone());
                        } else {
                            branch.state.fix_address(address);
                        }
                        branch
                    }
                }
                .with_spans(spans)
            }
            Decision::Unknown { cause } => {
                let (code, text, spans) = explain(rules, &what, &cause, &set);
                meta.unknown(set, code, text, ctx, state).with_spans(spans)
            }
        };
        // A port selected upstream can decide between two complete NAT actions.
        // Keep each address and port together through the remaining hooks.
        if let Decision::Unknown {
            cause: UnknownCause::Uncertain { rule },
        } = &d
            && let RuleBody::Handled { predicate, action } = &rules[*rule].body
            && scope(*rule) == Tri::True
            && set
                .open_fields(predicate)
                .iter()
                .any(|f| matches!(f, HeaderField::SrcPort | HeaderField::DstPort))
        {
            let start = *rule + 1;
            let suffix = evaluate_flow(
                state,
                &rules[start..],
                &NatAction::NoTranslate,
                &set,
                &|i| scope(start + i),
            );
            for (part, tail) in suffix {
                let Decision::Action {
                    action: other,
                    mut decided_by,
                } = tail
                else {
                    push_nonempty(&mut out, apply(part, d.clone()));
                    continue;
                };
                for reference in &mut decided_by {
                    if let RuleRef::Rule(i) = reference {
                        *i += start;
                    }
                }
                let key: std::sync::Arc<str> =
                    format!("{what} rule {rule} group {}", out.len()).into();
                for (index, action, decided_by, label) in [
                    (0, *action, vec![RuleRef::Rule(*rule)], "matches"),
                    (1, other, decided_by, "does not match"),
                ] {
                    let b = apply(part.clone(), Decision::Action { action, decided_by });
                    let label = format!("{} {label}", rules[*rule].name);
                    push_nonempty(
                        &mut out,
                        b.with_assumption(label.clone())
                            .with_alternative(Alternative {
                                kind: AlternativeKind::Candidate,
                                choice: meta.id.clone(),
                                key: key.clone(),
                                index,
                                count: 2,
                                label,
                            }),
                    );
                }
            }
            continue;
        }
        let mut b = apply(set, d);
        if untracked || local {
            // An identity mapping leaves any upstream allocation active.
            b.state = state.clone();
        }
        push_nonempty(&mut out, b);
    }
    out
}

/// The interfaces of a NAT rule. `None` means any interface.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NatScope {
    pub ingress: Option<BTreeSet<InterfaceId>>,
    pub egress: Option<BTreeSet<InterfaceId>>,
}

/// True if the interface of the context is in the set. An interface that
/// the context does not know gives `Unknown`.
fn in_scope(set: Option<&BTreeSet<InterfaceId>>, attr: &Attr<InterfaceId>) -> Tri {
    match set {
        None => Tri::True,
        Some(s) => match attr {
            Attr::Known(i) => Tri::from(s.contains(i)),
            _ => Tri::Unknown,
        },
    }
}

/// Source NAT. A rule can be limited to ingress and egress interfaces.
#[derive(Clone, Debug, PartialEq)]
pub struct SourceNat {
    pub meta: Meta,
    pub table: ObjectId,
    scopes: Vec<NatScope>,
    routes: BTreeMap<usize, (rsim_core::VrfId, Option<rsim_core::Prefix>)>,
    rules: Vec<Rule<NatAction>>,
    pub next: FunctionId,
    /// True if the rules apply only to the first packet of a flow.
    pub first_packet_only: bool,
}

impl SourceNat {
    /// A source NAT whose rules are limited to egress interfaces.
    pub fn new(
        meta: Meta,
        table: ObjectId,
        rules: Vec<(Option<BTreeSet<InterfaceId>>, Rule<NatAction>)>,
        next: FunctionId,
    ) -> Self {
        let rules = rules
            .into_iter()
            .map(|(egress, r)| {
                (
                    NatScope {
                        ingress: None,
                        egress,
                    },
                    r,
                )
            })
            .collect();
        Self::with_scopes(meta, table, rules, next)
    }

    /// A source NAT with the ingress and the egress interfaces of each rule.
    pub fn with_scopes(
        meta: Meta,
        table: ObjectId,
        rules: Vec<(NatScope, Rule<NatAction>)>,
        next: FunctionId,
    ) -> Self {
        let (scopes, rules) = rules.into_iter().unzip();
        SourceNat {
            meta,
            table,
            scopes,
            routes: BTreeMap::new(),
            rules,
            next,
            first_packet_only: false,
        }
    }

    /// Limits the indexed rules to a VRF and an optional next-hop prefix.
    pub fn with_routes(
        mut self,
        routes: BTreeMap<usize, (rsim_core::VrfId, Option<rsim_core::Prefix>)>,
    ) -> Self {
        self.routes = routes;
        self
    }

    /// The source NAT whose rules apply only to the first packet of a
    /// flow.
    pub fn first_packet_only(mut self) -> Self {
        self.first_packet_only = true;
        self
    }
}

impl NetFunction for SourceNat {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::SourceNat
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        Some(&self.meta.device)
    }
    fn provenance(&self) -> &[rsim_core::SourceSpan] {
        &self.meta.provenance
    }
    fn qos_reads(&self) -> Vec<rsim_core::HeaderField> {
        crate::policy::qos_reads_of(&self.rules)
    }
    fn qos_writes(&self) -> Vec<rsim_core::HeaderField> {
        Vec::new()
    }

    fn each_span(&self, f: &mut dyn FnMut(&rsim_core::SourceSpan)) {
        each_rule_span(&self.meta.provenance, &self.rules, f);
    }

    fn requires(&self) -> Vec<ContextAttr> {
        let mut v = vec![ContextAttr::Session, ContextAttr::EgressInterface];
        if !self.routes.is_empty() {
            v.push(ContextAttr::Vrf);
            if self.routes.values().any(|(_, p)| p.is_some()) {
                v.push(ContextAttr::NextHop);
            }
        }
        if self.scopes.iter().any(|s| s.ingress.is_some()) {
            v.push(ContextAttr::IngressInterface);
        }
        v
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![Dependency::Object(self.table.clone())]
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn predicates(&self) -> Vec<&RulePredicate> {
        predicates_of(&self.rules)
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if !self.routes.values().any(|(_, p)| p.is_some())
            || !matches!(ctx.next_hop.known(), Some(rsim_core::NextHop::Connected))
        {
            return self.apply_part(input, ctx, state);
        }
        // On a connected route the current destination is the next hop.
        let mut parts = vec![input.clone()];
        let prefixes: BTreeSet<_> = self
            .routes
            .iter()
            .filter_map(|(i, (vrf, p))| {
                let scope = self.scopes.get(*i)?;
                if ctx.vrf.known() != Some(vrf)
                    || in_scope(scope.egress.as_ref(), &ctx.egress_interface) == Tri::False
                {
                    return None;
                }
                *p
            })
            .collect();
        for prefix in prefixes {
            parts = parts
                .into_iter()
                .flat_map(|part| {
                    let split = part.split_prefix(rsim_core::AddrField::Dst, prefix);
                    [split.matched, split.unmatched, split.uncertain]
                })
                .filter(|part| !part.is_empty())
                .collect();
        }
        parts
            .iter()
            .flat_map(|part| self.apply_part(part, ctx, state))
            .collect()
    }
}

impl SourceNat {
    fn apply_part(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let scope = |i: usize| {
            let s = &self.scopes[i];
            if let Some((vrf, prefix)) = self.routes.get(&i) {
                match ctx.vrf.known() {
                    Some(v) if v != vrf => return Tri::False,
                    None => {
                        return in_scope(s.egress.as_ref(), &ctx.egress_interface)
                            .and(Tri::Unknown);
                    }
                    _ => {}
                }
                if let Some(prefix) = prefix {
                    match ctx.next_hop.known() {
                        Some(rsim_core::NextHop::Gateway(g)) if prefix.contains(*g) => {}
                        Some(rsim_core::NextHop::Connected)
                            if !input
                                .split_prefix(rsim_core::AddrField::Dst, *prefix)
                                .matched
                                .is_empty() => {}
                        _ => return Tri::False,
                    }
                }
            }
            in_scope(s.ingress.as_ref(), &ctx.ingress_interface)
                .and(in_scope(s.egress.as_ref(), &ctx.egress_interface))
        };
        nat_apply(
            &self.meta,
            Side::Source,
            self.first_packet_only,
            &self.table,
            &self.rules,
            &scope,
            &self.next,
            input,
            ctx,
            state,
        )
    }
}

/// Destination NAT. A rule can be limited to ingress interfaces.
#[derive(Clone, Debug, PartialEq)]
pub struct DestinationNat {
    pub meta: Meta,
    pub table: ObjectId,
    pub rules: Vec<Rule<NatAction>>,
    /// The ingress interfaces of each rule, by the index of the rule. A rule
    /// with no entry, or with `None`, applies on each interface.
    pub ingress: Vec<Option<BTreeSet<InterfaceId>>>,
    pub next: FunctionId,
}

impl NetFunction for DestinationNat {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::DestinationNat
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        Some(&self.meta.device)
    }
    fn provenance(&self) -> &[rsim_core::SourceSpan] {
        &self.meta.provenance
    }
    fn qos_reads(&self) -> Vec<rsim_core::HeaderField> {
        crate::policy::qos_reads_of(&self.rules)
    }
    fn qos_writes(&self) -> Vec<rsim_core::HeaderField> {
        Vec::new()
    }

    fn each_span(&self, f: &mut dyn FnMut(&rsim_core::SourceSpan)) {
        each_rule_span(&self.meta.provenance, &self.rules, f);
    }

    fn requires(&self) -> Vec<ContextAttr> {
        let mut v = vec![ContextAttr::Session];
        if self.ingress.iter().any(Option::is_some) {
            v.push(ContextAttr::IngressInterface);
        }
        v
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![Dependency::Object(self.table.clone())]
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn predicates(&self) -> Vec<&RulePredicate> {
        predicates_of(&self.rules)
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let scope = |i: usize| {
            in_scope(
                self.ingress.get(i).and_then(Option::as_ref),
                &ctx.ingress_interface,
            )
        };
        nat_apply(
            &self.meta,
            Side::Destination,
            false,
            &self.table,
            &self.rules,
            &scope,
            &self.next,
            input,
            ctx,
            state,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{SessionCommit, SessionLookup, StateActions};
    use rsim_core::{DeviceId, Header, MatchFields, Outcome, PROTO_UDP, SetArena, VrfId};

    fn meta(device: &str, name: &str) -> Meta {
        Meta {
            id: FunctionId::new(format!("{device}/{name}")),
            device: device.into(),
            provenance: Vec::new(),
            processing_delay_ns: None,
            profile: "test".into(),
        }
    }

    fn ctx(device: &str) -> Context {
        Context {
            device: Attr::Known(DeviceId::new(device)),
            vrf: Attr::Known(VrfId::new("default")),
            ..Context::default()
        }
    }

    fn lookup(device: &str) -> SessionLookup {
        SessionLookup {
            meta: meta(device, "lookup"),
            next: FunctionId::new(format!("{device}/nat")),
            states: StateActions::default(),
        }
    }

    /// The packets and the flow state after the session lookup, the source
    /// NAT to `addr` with an allocated port and the session commit of
    /// `device`.
    fn through(device: &str, addr: &str, input: &PacketSet, state: &FlowState) -> Branch {
        translated(device, addr, input, state, PortTranslation::Allocate)
    }

    fn translated(
        device: &str,
        addr: &str,
        input: &PacketSet,
        state: &FlowState,
        port: PortTranslation,
    ) -> Branch {
        let nat = SourceNat::new(
            meta(device, "nat"),
            ObjectId::new("snat"),
            vec![(
                None,
                Rule::new(
                    "1",
                    RulePredicate::exact(MatchFields::any()),
                    NatAction::Translate {
                        addr: addr.parse().unwrap(),
                        port,
                    },
                ),
            )],
            FunctionId::new(format!("{device}/commit")),
        );
        let commit = SessionCommit {
            meta: meta(device, "commit"),
            next: FunctionId::new(format!("{device}/out")),
            keep_untranslated: true,
        };
        let mut b = lookup(device).apply(input, &ctx(device), state);
        assert_eq!(b.len(), 1);
        let first = b.remove(0);
        let mut b = nat.apply(&first.packets, &first.ctx, &first.state);
        assert_eq!(b.len(), 1);
        let second = b.remove(0);
        let mut b = commit.apply(&second.packets, &second.ctx, &second.state);
        assert_eq!(b.len(), 1);
        b.remove(0)
    }

    #[test]
    fn transport_allocations_preserve_inner_writers_and_reuse_only_the_selected_peer() {
        let arena = SetArena::standalone();
        let packet = Header::request(
            "192.0.2.10".parse().unwrap(),
            "203.0.113.1".parse().unwrap(),
            PROTO_UDP,
        )
        .with_src_port(40000)
        .with_dst_port(51820);
        let request = PacketSet::single(&arena, &packet);
        let inner = through("fw", "198.51.100.1", &request, &FlowState::new());
        let id = rsim_core::TransportId {
            device: "fw".into(),
            interface: InterfaceId::new("wg0"),
            vrf: VrfId::new("default"),
            peer: "a".into(),
        };
        let outer = inner.state.transport(id.clone());
        assert_eq!(outer.session_count(), 0);
        let sent = through("fw", "198.51.100.2", &request, &outer);
        let restored = sent.state.inner();
        assert_eq!(restored.session_count(), 1);
        assert!(restored.rebound(&DeviceId::new("fw"), 0).is_none());
        let reply = lookup("fw").apply(&inner.packets.reply(), &ctx("fw"), &restored);
        assert_eq!(reply[0].packets, request.reply());
        let again = restored.transport(id.clone());
        let reused = lookup("fw").apply(&request, &ctx("fw"), &again);
        assert_eq!(reused[0].reason.code, ReasonCode::SessionMatched);
        assert_eq!(reused[0].packets, sent.packets);
        let second =
            PacketSet::single(&arena, &packet.clone().with_src_port(40001)).rewrite(&Rewrite {
                src_port: Some(FieldValue::Known(40000)),
                ..Rewrite::default()
            });
        let shared = lookup("fw").apply(&second, &ctx("fw"), &again);
        assert_eq!(shared[0].reason.code, ReasonCode::SessionMatched);
        assert_eq!(
            shared[0].packets.project_original(),
            second.project_original()
        );
        assert_ne!(
            shared[0].packets.project_original(),
            sent.packets.project_original()
        );
        let other = restored.transport(rsim_core::TransportId {
            peer: "b".into(),
            ..id
        });
        assert_eq!(other.session_count(), 0);
        assert_eq!(inner.state.session_count(), 1);
        let mut exempt = ctx("fw");
        exempt.session = Attr::Known(SessionMatch::Exempt);
        let skipped = lookup("fw").apply(&request, &exempt, &again);
        assert_eq!(skipped[0].ctx.session, exempt.session);
        assert_eq!(skipped[0].packets, request);
    }

    #[test]
    fn an_unknown_port_keeps_each_destination_with_its_own_translation_port() {
        let arena = SetArena::standalone();
        let packet = Header::request(
            "192.0.2.10".parse().unwrap(),
            "203.0.113.1".parse().unwrap(),
            PROTO_UDP,
        )
        .with_src_port(40000)
        .with_dst_port(53);
        let request = PacketSet::single(&arena, &packet);
        let sent = through("one", "198.51.100.1", &request, &FlowState::new());
        let new = lookup("two")
            .apply(&sent.packets, &ctx("two"), &sent.state)
            .remove(0);
        let rule = |name: &str, m, addr: &str, port| {
            Rule::new(
                name,
                RulePredicate::exact(m),
                NatAction::Translate {
                    addr: addr.parse().unwrap(),
                    port: PortTranslation::To(port),
                },
            )
            .with_span(rsim_core::SourceSpan::line(
                "two/nat",
                if name == "first" { 10 } else { 20 },
            ))
        };
        let nat = DestinationNat {
            meta: meta("two", "dnat"),
            table: ObjectId::new("destinations"),
            rules: vec![
                rule(
                    "first",
                    MatchFields {
                        src_port: rsim_core::PortCond::one(40000),
                        ..MatchFields::any()
                    },
                    "192.0.2.1",
                    53,
                ),
                rule("rest", MatchFields::any(), "192.0.2.2", 5353),
            ],
            ingress: Vec::new(),
            next: FunctionId::new("two/out"),
        };
        let parts = nat.apply(&new.packets, &new.ctx, &new.state);
        assert_eq!(parts.len(), 2);
        for (i, (b, (ip, port))) in parts
            .iter()
            .zip([("192.0.2.1", 53), ("192.0.2.2", 5353)])
            .enumerate()
        {
            let alternative = b.alternative.as_ref().unwrap();
            assert_eq!((alternative.index, alternative.count), (i as u32, 2));
            assert_eq!(b.outcome, Outcome::Forward(FunctionId::new("two/out")));
            assert_eq!(
                b.spans,
                [rsim_core::SourceSpan::line(
                    "two/nat",
                    if i == 0 { 10 } else { 20 }
                )]
            );
            assert_eq!(b.state, new.state);
            let image = Rewrite {
                dst_ip: Some(FieldValue::Known(ip.parse().unwrap())),
                dst_port: Some(FieldValue::Known(port)),
                ..Default::default()
            };
            assert_eq!(b.packets, new.packets.rewrite(&image));
            let fixed = new.packets.rewrite(&Rewrite {
                src_port: Some(FieldValue::Known(40000 + i as u16)),
                ..Default::default()
            });
            let exact = nat.apply(&fixed, &new.ctx, &new.state);
            assert_eq!(exact.len(), 1);
            assert!(exact[0].alternative.is_none());
            assert_eq!(exact[0].packets, fixed.rewrite(&image));
            assert_eq!(exact[0].spans, b.spans);
            assert_eq!(
                b.alternative.as_ref().unwrap().kind,
                AlternativeKind::Candidate
            );
            let h = b.packets.witness().unwrap().current;
            assert_eq!(h.dst_ip, FieldValue::Known(ip.parse().unwrap()));
            assert_eq!(h.dst_port, FieldValue::Known(port));
            assert_eq!(h.src_port, FieldValue::Unknown);
        }
    }

    #[test]
    fn a_reply_to_a_port_that_a_later_nat_allocated_again_is_unknown_at_the_first_session() {
        let h = Header::request(
            "192.0.2.10".parse().unwrap(),
            "203.0.113.53".parse().unwrap(),
            PROTO_UDP,
        )
        .with_src_port(40000)
        .with_dst_port(53);
        let input = PacketSet::single(&SetArena::standalone(), &h);
        let one = through("fw1", "198.51.100.1", &input, &FlowState::new());
        let two = through("fw2", "198.51.100.1", &one.packets, &one.state);
        let reply = two.packets.reply();
        let out = lookup("fw1").apply(&reply, &ctx("fw1"), &two.state);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].reason.code, ReasonCode::MatchUnknown);
        assert_eq!(out[0].packets, reply);
        let first = translated(
            "fw1",
            "198.51.100.1",
            &input,
            &FlowState::new(),
            PortTranslation::To(41000),
        );
        for (sport, hit) in [(41000, true), (41001, false)] {
            let second = translated(
                "fw2",
                "198.51.100.1",
                &first.packets,
                &first.state,
                PortTranslation::To(sport),
            );
            let reverse = second.packets.reply();
            let branch = lookup("fw1").apply(&reverse, &ctx("fw1"), &second.state);
            assert_eq!(branch.len(), 1);
            assert_eq!(branch[0].reason.code == ReasonCode::SessionMatched, hit);
            if hit {
                assert_eq!(branch[0].packets, input.reply());
            } else {
                assert_eq!(branch[0].packets, reverse);
                assert!(matches!(
                    branch[0].ctx.session,
                    Attr::Known(SessionMatch::New { .. })
                ));
            }
        }
        for b in &out {
            assert_ne!(
                b.reason.code,
                ReasonCode::SessionMatched,
                "{}",
                b.reason.detail
            );
            assert_eq!(b.outcome, Outcome::Unknown, "{}", b.reason.detail);
        }
    }

    #[test]
    fn each_hook_applies_only_its_side_of_a_two_port_binding() {
        let arena = SetArena::standalone();
        let request = PacketSet::single(
            &arena,
            &Header::request(
                "192.0.2.10".parse().unwrap(),
                "203.0.113.10".parse().unwrap(),
                PROTO_UDP,
            )
            .with_src_port(42000)
            .with_dst_port(443),
        );
        let rule = |address: &str| {
            Rule::new(
                "one",
                RulePredicate::exact(MatchFields::any()),
                NatAction::Translate {
                    addr: address.parse().unwrap(),
                    port: PortTranslation::Allocate,
                },
            )
        };
        let mut lookup = lookup("fw");
        lookup.states.first_packet = crate::session::FirstPacket::Netfilter;
        let destination = DestinationNat {
            meta: meta("fw", "nat"),
            table: ObjectId::new("destination"),
            rules: vec![rule("198.51.100.8")],
            ingress: Vec::new(),
            next: FunctionId::new("fw/source"),
        };
        let source = SourceNat::new(
            meta("fw", "source"),
            ObjectId::new("source"),
            vec![(None, rule("198.51.100.1"))],
            FunctionId::new("fw/commit"),
        );
        let commit = SessionCommit {
            meta: meta("fw", "commit"),
            next: FunctionId::new("fw/out"),
            keep_untranslated: true,
        };
        let apply = |function: &dyn NetFunction, b: &Branch| {
            let mut out = function.apply(&b.packets, &b.ctx, &b.state);
            assert_eq!(out.len(), 1);
            out.remove(0)
        };
        let mut untracked = ctx("fw");
        untracked.session = Attr::Known(SessionMatch::Untracked {
            entry: request.clone(),
        });
        let uncertain = destination.apply(&request, &untracked, &FlowState::new());
        assert_eq!(uncertain.len(), 1);
        assert_eq!(uncertain[0].outcome, Outcome::Unknown);
        assert_eq!(uncertain[0].reason.code, ReasonCode::UnknownAttribute);
        assert_eq!(uncertain[0].ctx, untracked);
        assert_eq!(uncertain[0].packets, request);
        let new = lookup
            .apply(&request, &ctx("fw"), &FlowState::new())
            .remove(0);
        let translated = apply(&source, &apply(&destination, &new));
        let sent = apply(&commit, &translated);
        let reply = sent.packets.reply();
        let matched = lookup.apply(&reply, &ctx("fw"), &sent.state).remove(0);
        assert_eq!(matched.reason.code, ReasonCode::SessionMatched);
        assert_eq!(matched.packets, reply);
        assert_eq!(
            matched.ctx,
            Context {
                session: Attr::Known(SessionMatch::Reply {
                    device: "fw".into(),
                    index: 0
                }),
                ..ctx("fw")
            }
        );
        let routed = apply(&destination, &matched);
        assert_eq!(
            routed.packets,
            reply.rewrite(&Rewrite {
                dst_ip: Some(FieldValue::Known("192.0.2.10".parse().unwrap())),
                dst_port: Some(FieldValue::Known(42000)),
                ..Default::default()
            })
        );
        assert_eq!(routed.ctx, matched.ctx);
        assert_eq!(routed.state.session_count(), 1);
        let h = routed.packets.witness().unwrap().current;
        assert_eq!(h.src_ip, FieldValue::Known("198.51.100.8".parse().unwrap()));
        assert_eq!(h.src_port, FieldValue::Unknown);
        assert_eq!(h.dst_ip, FieldValue::Known("192.0.2.10".parse().unwrap()));
        assert_eq!(h.dst_port, FieldValue::Known(42000));
        let result = apply(&source, &routed);
        assert_eq!(result.packets, request.reply());
        assert_eq!(apply(&commit, &result).state.session_count(), 1);
    }

    #[test]
    fn nested_allocations_restore_each_client_only_after_the_inverse() {
        use rsim_core::{HoldsSets, PortCond};
        let arena = SetArena::standalone();
        let client = |a: &str| {
            PacketSet::single(
                &arena,
                &Header::request(
                    a.parse().unwrap(),
                    "203.0.113.53".parse().unwrap(),
                    PROTO_UDP,
                )
                .with_src_port(42000)
                .with_dst_port(53),
            )
        };
        let a = client("192.0.2.10");
        let b = client("192.0.2.11");
        for input in [a.union(&b), a, b] {
            let outer = through("fw1", "198.51.100.1", &input, &FlowState::new());
            for fixed in [false, true] {
                let prior = if fixed {
                    let context = lookup("fixed")
                        .apply(&outer.packets, &ctx("fixed"), &outer.state)
                        .remove(0);
                    let nat = SourceNat::new(
                        meta("fixed", "nat"),
                        ObjectId::new("source"),
                        vec![(
                            None,
                            Rule::new(
                                "one",
                                RulePredicate::exact(MatchFields::any()),
                                NatAction::Translate {
                                    addr: "198.51.100.1".parse().unwrap(),
                                    port: PortTranslation::To(5000),
                                },
                            ),
                        )],
                        FunctionId::new("fixed/commit"),
                    );
                    let applied = nat
                        .apply(&context.packets, &context.ctx, &context.state)
                        .remove(0);
                    SessionCommit {
                        meta: meta("fixed", "commit"),
                        next: FunctionId::new("fixed/out"),
                        keep_untranslated: true,
                    }
                    .apply(&applied.packets, &applied.ctx, &applied.state)
                    .remove(0)
                } else {
                    outer.clone()
                };
                let inner = through("fw2", "198.51.100.1", &prior.packets, &prior.state);
                let filter = inner.packets.split(&RulePredicate::exact(MatchFields {
                    src_port: PortCond::one(46000),
                    ..MatchFields::any()
                }));
                assert_eq!(filter.uncertain, inner.packets);
                let run = arena.scratch(None);
                let state = inner.state.copy_to(&run);
                let reply = inner.packets.reply().copy_to(&run);
                run.sweep(|f| {
                    f(&reply);
                    state.each_set(f);
                });
                let reverse = |device, packets: &PacketSet, state: &FlowState| {
                    let mut out = lookup(device).apply(packets, &ctx(device), state);
                    assert_eq!(out.len(), 1);
                    out.remove(0)
                };
                assert_eq!(reverse("fw1", &reply, &state).outcome, Outcome::Unknown);
                let mut other = ctx("fw2");
                other.vrf = Attr::Known(VrfId::new("other"));
                let miss = lookup("fw2").apply(&reply, &other, &state).remove(0);
                assert!(matches!(
                    miss.ctx.session,
                    Attr::Known(SessionMatch::New { .. })
                ));
                let mut undo = reverse("fw2", &reply, &state);
                assert_eq!(undo.packets, prior.packets.reply().copy_to(&run));
                if fixed {
                    undo = reverse("fixed", &undo.packets, &undo.state);
                    assert_eq!(undo.packets, outer.packets.reply().copy_to(&run));
                }
                let end = reverse("fw1", &undo.packets, &undo.state);
                assert_eq!(end.reason.code, ReasonCode::SessionMatched);
                assert_eq!(end.packets, input.reply().copy_to(&run));
            }
        }
    }

    /// A source NAT of `fw1` with a rule that translates the packets from
    /// 192.0.2.10 to 198.51.100.1.
    fn snat_of_192_0_2_10() -> SourceNat {
        SourceNat::new(
            meta("fw1", "nat"),
            ObjectId::new("snat"),
            vec![(
                None,
                Rule::new(
                    "1",
                    RulePredicate::exact(MatchFields {
                        src_ip: rsim_core::AddrCond::prefixes(&["192.0.2.10/32"]),
                        ..MatchFields::any()
                    }),
                    NatAction::Translate {
                        addr: "198.51.100.1".parse().unwrap(),
                        port: PortTranslation::Preserve,
                    },
                ),
            )],
            FunctionId::new("fw1/commit"),
        )
    }

    /// The reply of `fw1` from `src`, and its context.
    fn device_reply(src: &str) -> (PacketSet, Context) {
        let h = Header::request(
            src.parse().unwrap(),
            "203.0.113.53".parse().unwrap(),
            PROTO_UDP,
        )
        .with_src_port(53)
        .with_dst_port(40000);
        let ctx = Context {
            session: Attr::Known(SessionMatch::Local),
            ..ctx("fw1")
        };
        (PacketSet::single(&SetArena::standalone(), &h), ctx)
    }

    #[test]
    fn untracked_destinations_keep_identity_ports_and_rule_order() {
        let arena = SetArena::standalone();
        let addr = "192.0.2.10".parse().unwrap();
        let input = |dst, port| {
            PacketSet::single(
                &arena,
                &Header::request("203.0.113.99".parse().unwrap(), dst, PROTO_UDP)
                    .with_src_port(40000)
                    .with_dst_port(port),
            )
        };
        let one = input(addr, 53);
        let other = input("192.0.2.11".parse().unwrap(), 53);
        let changed = input(addr, 54);
        let all = one.union(&other).union(&changed);
        let nat = DestinationNat {
            meta: meta("fw", "dnat"),
            table: "service".into(),
            ingress: vec![None, None],
            rules: vec![
                Rule::new(
                    "first",
                    RulePredicate::exact(MatchFields::any()),
                    NatAction::Translate {
                        addr,
                        port: PortTranslation::To(53),
                    },
                )
                .with_span(rsim_core::SourceSpan::line("fw", 8)),
                Rule::new(
                    "later",
                    RulePredicate::exact(MatchFields::any()),
                    NatAction::NoTranslate,
                ),
            ],
            next: FunctionId::new("fw/after"),
        };
        let mut c = ctx("fw");
        c.session = Attr::Known(SessionMatch::Untracked { entry: all.clone() });
        let out = nat.apply(&all, &c, &FlowState::new());
        assert_eq!(out.len(), 2);
        assert!(out.iter().any(|b| b.packets == one
            && b.outcome == Outcome::Forward("fw/after".into())
            && b.reason.code == ReasonCode::Translated));
        assert!(out.iter().any(|b| b.packets == other.union(&changed)
            && b.outcome == Outcome::Unknown
            && b.reason.code == ReasonCode::UnknownAttribute));
        for b in out {
            assert_eq!(b.spans, [rsim_core::SourceSpan::line("fw", 8)]);
            match b.reason.code {
                ReasonCode::Translated => assert_eq!(b.packets, one),
                ReasonCode::UnknownAttribute => assert_eq!(b.packets, other.union(&changed)),
                code => panic!("{code:?}"),
            }
        }
        let fixed = |packet: &PacketSet, dst| {
            packet.rewrite(&Rewrite {
                dst_ip: Some(FieldValue::Known(dst)),
                ..Default::default()
            })
        };
        let swapped = fixed(&one, "192.0.2.11".parse().unwrap()).union(&fixed(&other, addr));
        assert_eq!(
            swapped.forget_original(),
            one.union(&other).forget_original()
        );
        assert_ne!(swapped, one.union(&other));
        let to_first = NatAction::Translate {
            addr,
            port: PortTranslation::Preserve,
        };
        assert_eq!(
            changed_by(&swapped, Side::Destination, to_first),
            fixed(&one, "192.0.2.11".parse().unwrap())
        );
        assert_eq!(
            changed_by(&one.union(&other), Side::Destination, to_first),
            other
        );
        let all = one.union(&other);
        let pool = all.forget_original().filter_original(&all);
        let action = NatAction::TranslatePool {
            start: addr,
            end: "192.0.2.11".parse().unwrap(),
            port: PortTranslation::Preserve,
        };
        assert_eq!(changed_by(&pool, Side::Destination, action), pool);
    }

    #[test]
    fn a_device_reply_that_a_rule_translates_is_unknown() {
        crate::cases::check!(
            a_device_reply_that_a_rule_translates_is_unknown_case,
            a_device_reply_that_no_rule_translates_passes_untranslated,
            a_nat_of_the_first_packet_only_does_not_translate_a_device_reply,
        );
    }

    fn a_device_reply_that_a_rule_translates_is_unknown_case() {
        let (input, ctx) = device_reply("192.0.2.10");
        let out = snat_of_192_0_2_10().apply(&input, &ctx, &FlowState::new());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(
            out[0].reason.detail,
            "reply of the device, translation not known, source NAT snat"
        );
        assert_eq!(out[0].reason.code, ReasonCode::UnknownAttribute);
        assert_eq!(out[0].packets, input);
        assert_eq!(out[0].ctx, ctx);
    }

    fn a_device_reply_that_no_rule_translates_passes_untranslated() {
        let (input, ctx) = device_reply("192.0.2.20");
        let out = snat_of_192_0_2_10().apply(&input, &ctx, &FlowState::new());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].reason.code, ReasonCode::NotTranslated);
        assert_eq!(out[0].packets, input);
    }

    fn a_nat_of_the_first_packet_only_does_not_translate_a_device_reply() {
        let (input, ctx) = device_reply("192.0.2.10");
        let nat = snat_of_192_0_2_10().first_packet_only();
        let out = nat.apply(&input, &ctx, &FlowState::new());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].reason.code, ReasonCode::NotTranslated);
        assert_eq!(out[0].reason.detail, "reply of the device, source NAT snat");
        assert_eq!(out[0].packets, input);
        assert_eq!(out[0].ctx.session, Attr::Known(SessionMatch::Local));
    }

    #[test]
    fn a_nat_pool_translates_to_the_exact_address_range() {
        let start: IpAddr = "198.51.100.1".parse().unwrap();
        let end: IpAddr = "198.51.100.2".parse().unwrap();
        assert_eq!(
            prefixes_of_range(start, end),
            vec![Prefix::host(start), Prefix::host(end)]
        );
        let nat = SourceNat::new(
            meta("fw1", "snat"),
            ObjectId::new("snat"),
            vec![(
                None,
                Rule::new(
                    "pool",
                    RulePredicate::exact(MatchFields::any()),
                    NatAction::TranslatePool {
                        start,
                        end,
                        port: PortTranslation::Allocate,
                    },
                ),
            )],
            FunctionId::new("fw1/out"),
        );
        let h = Header::request(
            "192.0.2.10".parse().unwrap(),
            "203.0.113.10".parse().unwrap(),
            rsim_core::PROTO_TCP,
        )
        .with_src_port(40000)
        .with_dst_port(443);
        let input = PacketSet::single(&SetArena::standalone(), &h);
        let ctx = Context {
            session: Attr::Known(SessionMatch::New {
                entry: input.clone(),
            }),
            egress_interface: Attr::Known(InterfaceId::new("eth1")),
            ..ctx("fw1")
        };
        let out = nat.apply(&input, &ctx, &FlowState::new());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].reason.code, ReasonCode::Translated);
        assert!(out[0].reason.detail.contains("198.51.100.1-198.51.100.2"));
        let p1 = RulePredicate::exact(MatchFields {
            src_ip: AddrCond::In(vec![Prefix::host(start)]),
            ..MatchFields::any()
        });
        let p2 = RulePredicate::exact(MatchFields {
            src_ip: AddrCond::In(vec![Prefix::host(end)]),
            ..MatchFields::any()
        });
        let allocated = |a| {
            input.rewrite(&Rewrite {
                src_ip: Some(FieldValue::Known(a)),
                src_port: Some(FieldValue::Unknown),
                ..Default::default()
            })
        };
        assert_eq!(out[0].packets, allocated(start).union(&allocated(end)));
        assert_eq!(out[0].packets.project_original(), input);
        let s1 = out[0].packets.split(&p1);
        assert!(s1.uncertain.is_empty());
        assert!(!s1.matched.is_empty());
        let s2 = s1.unmatched.split(&p2);
        assert!(!s2.matched.is_empty());
        assert!(s2.unmatched.is_empty());
    }
}
