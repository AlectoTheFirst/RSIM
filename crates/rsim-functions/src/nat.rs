//! Source NAT and destination NAT with ordered rules.

use std::collections::BTreeSet;
use std::net::IpAddr;

use rsim_core::{
    Attr, Branch, Context, ContextAttr, Dependency, FieldValue, FlowState, FunctionId,
    FunctionKind, HeaderField, InterfaceId, NetFunction, ObjectId, PacketSet, ReasonCode, Rewrite,
    RulePredicate, SessionMatch, Tri,
};

use crate::common::{Meta, push_nonempty};
use crate::profile::PortTranslation;
use crate::rules::{
    Decision, Rule, UnknownCause, describe_all, each_rule_span, evaluate, explain, predicates_of,
    spans_of,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatAction {
    NoTranslate,
    Translate { addr: IpAddr, port: PortTranslation },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Source,
    Destination,
}

fn rewrite_for(side: Side, addr: IpAddr, port: PortTranslation) -> Rewrite {
    let port = match port {
        PortTranslation::Preserve => None,
        PortTranslation::Allocate => Some(FieldValue::Unknown),
        PortTranslation::To(p) => Some(FieldValue::Known(p)),
    };
    match side {
        Side::Source => Rewrite {
            src_ip: Some(FieldValue::Known(addr)),
            src_port: port,
            ..Rewrite::default()
        },
        Side::Destination => Rewrite {
            dst_ip: Some(FieldValue::Known(addr)),
            dst_port: port,
            ..Rewrite::default()
        },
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
    for (set, d) in evaluate(rules, &NatAction::NoTranslate, input, scope) {
        // A flow with no session tracking is new, and translated by its
        // rule, or established by the far end, and not translated. A rule
        // that changes the header gives 2 possible results.
        let changes = match &d {
            Decision::Action {
                action: NatAction::Translate { addr, port },
                ..
            } => set.rewrite(&rewrite_for(side, *addr, *port)) != set,
            Decision::Action { .. } => false,
            Decision::Unknown { .. } => true,
        };
        if (untracked || local) && changes {
            let detail = if local {
                format!("reply of the device, translation not known, {what}")
            } else {
                format!("flow new or established, {what}")
            };
            push_nonempty(
                &mut out,
                meta.unknown(set, ReasonCode::UnknownAttribute, detail, ctx, state),
            );
            continue;
        }
        let b = match d {
            Decision::Action { action, decided_by } => {
                let by = describe_all(rules, &what, &decided_by);
                let spans = spans_of(rules, &decided_by);
                match action {
                    NatAction::NoTranslate => meta.forward(
                        set,
                        next,
                        ReasonCode::NotTranslated,
                        format!("not translated, {by}"),
                        ctx.clone(),
                        state,
                    ),
                    NatAction::Translate { addr, port } => {
                        let rebound = match (port, side) {
                            (PortTranslation::Allocate, Side::Source) => {
                                Some(state.with_unknown_rebound(&set, HeaderField::SrcPort))
                            }
                            (PortTranslation::Allocate, Side::Destination) => {
                                Some(state.with_unknown_rebound(&set, HeaderField::DstPort))
                            }
                            (PortTranslation::Preserve | PortTranslation::To(_), _) => None,
                        };
                        meta.forward(
                            set.rewrite(&rewrite_for(side, addr, port)),
                            next,
                            ReasonCode::Translated,
                            format!("translated to {addr}, {by}"),
                            ctx.clone(),
                            rebound.as_ref().unwrap_or(state),
                        )
                    }
                }
                .with_spans(spans)
            }
            Decision::Unknown { cause } => {
                let (text, spans) = explain(rules, &what, &cause, &set);
                let code = match cause {
                    UnknownCause::Unhandled { .. } => ReasonCode::UnhandledStanza,
                    UnknownCause::Uncertain { .. } => ReasonCode::MatchUnknown,
                };
                meta.unknown(set, code, text, ctx, state).with_spans(spans)
            }
        };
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
            rules,
            next,
            first_packet_only: false,
        }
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
        let scope = |i: usize| {
            let s = &self.scopes[i];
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
                        port: PortTranslation::Allocate,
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
        assert!(!out.is_empty());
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
    fn a_device_reply_that_a_rule_translates_is_unknown() {
        let (input, ctx) = device_reply("192.0.2.10");
        let out = snat_of_192_0_2_10().apply(&input, &ctx, &FlowState::new());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(
            out[0].reason.detail,
            "reply of the device, translation not known, source NAT snat"
        );
    }

    #[test]
    fn a_device_reply_that_no_rule_translates_passes_untranslated() {
        let (input, ctx) = device_reply("192.0.2.20");
        let out = snat_of_192_0_2_10().apply(&input, &ctx, &FlowState::new());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].reason.code, ReasonCode::NotTranslated);
        assert_eq!(out[0].packets, input);
    }

    #[test]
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
}
