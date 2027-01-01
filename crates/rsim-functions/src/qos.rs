//! Ordered packet marking, unevaluated QoS and policing.

use rsim_core::{
    Attr, Branch, Context, ContextAttr, Dependency, FieldValue, FlowState, FunctionId,
    FunctionKind, HeaderField, NetFunction, ObjectId, PacketSet, ReasonCode, Rewrite,
    RulePredicate, SourceSpan, Tri,
};

use crate::common::{Meta, push_nonempty};
use crate::rules::{
    Decision, Rule, RuleBody, describe_all, each_rule_span, evaluate_flow, explain, predicates_of,
    spans_of,
};

/// Forwards the packets and makes the DSCP, the ECN, the traffic class and
/// the queue unknown. It stands for a QoS stanza that is not evaluated, so
/// the trace names the stanza. A later function that reads the marking uses
/// the match bounds.
#[derive(Clone, Debug, PartialEq)]
pub struct QosNotEvaluated {
    pub meta: Meta,
    /// The QoS policy or stanza.
    pub stanza: ObjectId,
    pub next: FunctionId,
}

impl NetFunction for QosNotEvaluated {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::Shaping
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        Some(&self.meta.device)
    }
    fn provenance(&self) -> &[rsim_core::SourceSpan] {
        &self.meta.provenance
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        Vec::new()
    }
    fn qos_writes(&self) -> Vec<HeaderField> {
        HeaderField::QOS.to_vec()
    }
    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![
            ContextAttr::TrafficClass,
            ContextAttr::DropPrecedence,
            ContextAttr::Queue,
        ]
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![Dependency::Object(self.stanza.clone())]
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let rewrite = Rewrite {
            dscp: Some(FieldValue::Unknown),
            ecn: Some(FieldValue::Unknown),
            l2_priority: Some(FieldValue::Unknown),
            inner_l2_priority: Some(FieldValue::Unknown),
            mpls_tc: Some(FieldValue::Unknown),
            ..Rewrite::default()
        };
        let mut ctx = ctx.clone();
        ctx.traffic_class = Attr::Unknown;
        ctx.drop_precedence = Attr::Unknown;
        ctx.queue = Attr::Unknown;
        let mut out = Vec::new();
        push_nonempty(
            &mut out,
            self.meta.forward(
                input.rewrite(&rewrite),
                &self.next,
                ReasonCode::Passed,
                format!(
                    "QoS {} not evaluated, marking and class unknown",
                    self.stanza
                ),
                ctx,
                state,
            ),
        );
        out
    }
}

/// The effect on an IP packet of the first matching policy class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mark {
    Keep,
    Dscp(u8),
    UnknownDscp,
    Police,
}

/// Class selection and marking are independent of queue scheduling. An
/// absent definition retains the complete unevaluated QoS contract.
#[derive(Clone, Debug, PartialEq)]
pub struct MarkingPolicy {
    pub attachment: QosNotEvaluated,
    pub classes: Option<Vec<Rule<Mark>>>,
    pub class_maps: Vec<ObjectId>,
}

/// A class can affect forwarding as well as marking. When its match
/// is unresolved, isolate the packets that can reach a policer before
/// forwarding any packet on the strength of a marking decision.
fn possible_policing(classes: &[Rule<Mark>], packets: &PacketSet, state: &FlowState) -> PacketSet {
    if !classes.iter().any(|rule| {
        matches!(
            rule.body,
            RuleBody::Handled {
                action: Mark::Police,
                ..
            }
        )
    }) {
        return packets.empty();
    }
    let mut effects = classes.to_vec();
    for rule in &mut effects {
        if let RuleBody::Handled { action, .. } = &mut rule.body
            && *action != Mark::Police
        {
            *action = Mark::Keep;
        }
    }
    let mut possible = packets.empty();
    for (set, decision) in evaluate_flow(state, &effects, &Mark::Keep, packets, &|_| Tri::True) {
        if !matches!(
            decision,
            Decision::Action {
                action: Mark::Keep,
                ..
            }
        ) {
            possible = possible.union(&set);
        }
    }
    possible
}

impl NetFunction for MarkingPolicy {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        self.attachment.id()
    }
    fn kind(&self) -> FunctionKind {
        self.attachment.kind()
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        self.attachment.device()
    }
    fn provenance(&self) -> &[SourceSpan] {
        self.attachment.provenance()
    }
    fn each_span(&self, visit: &mut dyn FnMut(&SourceSpan)) {
        each_rule_span(
            self.provenance(),
            self.classes.as_deref().unwrap_or_default(),
            visit,
        );
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        crate::policy::qos_reads_of(self.classes.as_deref().unwrap_or_default())
    }
    fn qos_writes(&self) -> Vec<HeaderField> {
        match &self.classes {
            None => self.attachment.qos_writes(),
            Some(classes)
                if classes.iter().any(|r| {
                    matches!(
                        r.body,
                        RuleBody::Handled {
                            action: Mark::Dscp(_) | Mark::UnknownDscp,
                            ..
                        }
                    )
                }) =>
            {
                vec![HeaderField::Dscp]
            }
            Some(_) => Vec::new(),
        }
    }
    fn requires(&self) -> Vec<ContextAttr> {
        self.attachment.requires()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        self.attachment.provides()
    }
    fn reads(&self) -> Vec<Dependency> {
        let mut deps = self.attachment.reads();
        deps.extend(self.class_maps.iter().cloned().map(Dependency::Object));
        deps
    }
    fn successors(&self) -> Vec<FunctionId> {
        self.attachment.successors()
    }
    fn predicates(&self) -> Vec<&RulePredicate> {
        predicates_of(self.classes.as_deref().unwrap_or_default())
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let Some(classes) = &self.classes else {
            return self.attachment.apply(input, ctx, state);
        };
        let mut out = Vec::new();
        let policy = &self.attachment;
        let name = format!("QoS {}", policy.stanza);
        for (mut packets, choice) in
            evaluate_flow(state, classes, &Mark::Keep, input, &|_| Tri::True)
        {
            let (action, why, spans) = match choice {
                Decision::Action { action, decided_by } => (
                    action,
                    describe_all(classes, &name, &decided_by),
                    spans_of(classes, &decided_by),
                ),
                Decision::Unknown { cause } => {
                    let (_, detail, spans) = explain(classes, &name, &cause, &packets);
                    let policed = possible_policing(classes, &packets, state);
                    if !policed.is_empty() {
                        packets = packets.difference(&policed);
                        out.push(
                            policy
                                .meta
                                .unknown(
                                    policed,
                                    ReasonCode::MatchUnknown,
                                    format!("{detail}, possible policer not evaluated"),
                                    ctx,
                                    state,
                                )
                                .with_spans(spans.clone()),
                        );
                        if packets.is_empty() {
                            continue;
                        }
                    }
                    (Mark::UnknownDscp, detail, spans)
                }
            };
            let (dscp, detail) = match action {
                Mark::Keep => (None, "DSCP unchanged".to_string()),
                Mark::Dscp(value) => (Some(FieldValue::Known(value)), format!("set DSCP {value}")),
                Mark::UnknownDscp => (Some(FieldValue::Unknown), "DSCP unknown".to_string()),
                Mark::Police => {
                    out.push(
                        policy
                            .meta
                            .unknown(
                                packets,
                                ReasonCode::MatchUnknown,
                                format!("{why}, policer not evaluated"),
                                ctx,
                                state,
                            )
                            .with_spans(spans),
                    );
                    continue;
                }
            };
            let mut ctx = ctx.clone();
            ctx.traffic_class = Attr::Unknown;
            ctx.drop_precedence = Attr::Unknown;
            ctx.queue = Attr::Unknown;
            let packets = if dscp.is_some() {
                packets.rewrite(&Rewrite {
                    dscp,
                    ..Rewrite::default()
                })
            } else {
                packets
            };
            out.push(
                policy
                    .meta
                    .forward(
                        packets,
                        &policy.next,
                        ReasonCode::Passed,
                        format!("{why}, {detail}"),
                        ctx,
                        state,
                    )
                    .with_spans(spans),
            );
        }
        out
    }
}

/// A hardware control-plane policer. The management interface reaches
/// the CPU without passing through this hardware.
#[derive(Clone, Debug, PartialEq)]
pub struct InBandPolicer {
    pub meta: Meta,
    pub policy: ObjectId,
    pub management: rsim_core::InterfaceId,
    pub action: PolicingAction,
    pub next: FunctionId,
}

/// Outcomes common to all classes of a control-plane policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicingAction {
    /// Conforming packets pass and violating packets drop. A point-in-time
    /// capture does not establish the class bucket at packet arrival.
    TransmitOrDrop,
    ConflictingAttachment,
    UnreadAttachment,
    UnsupportedPolicy,
}

impl NetFunction for InBandPolicer {
    crate::forwarding::meta_methods!(FunctionKind::Policing);

    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn optional_reads(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::IngressInterface]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![Dependency::Object(self.policy.clone())]
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        if ctx.ingress_interface.known() == Some(&self.management) {
            return vec![self.meta.forward(
                input.clone(),
                &self.next,
                ReasonCode::Passed,
                format!(
                    "management ingress {} bypasses policer {}",
                    self.management, self.policy
                ),
                ctx.clone(),
                state,
            )];
        }
        let (reason, detail) = match self.action {
            PolicingAction::TransmitOrDrop => (
                ReasonCode::MatchUnknown,
                "class tokens at arrival unknown, enough tokens transmit to the CPU, an exhausted bucket drops the packet",
            ),
            PolicingAction::ConflictingAttachment => (
                ReasonCode::MatchUnknown,
                "configured and observed attachments differ, the strict policy can transmit or drop according to class tokens at arrival",
            ),
            PolicingAction::UnreadAttachment => (
                ReasonCode::NotCollected,
                "attachment unread, a conforming packet can reach the CPU and a violation can drop",
            ),
            PolicingAction::UnsupportedPolicy => (
                ReasonCode::UnhandledStanza,
                "observed control-plane policy is unsupported",
            ),
        };
        vec![self.meta.unknown(
            input.clone(),
            reason,
            format!("policer {} {detail}", self.policy),
            ctx,
            state,
        )]
    }
}

/// Gives `Unknown` for each packet. It stands for a policer whose classes
/// and rates the engine does not evaluate. `next` is the function after the
/// policer.
#[derive(Clone, Debug, PartialEq)]
pub struct PolicerNotEvaluated {
    pub meta: Meta,
    /// The policy of the policer.
    pub policy: ObjectId,
    pub next: FunctionId,
}

impl NetFunction for PolicerNotEvaluated {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::Policing
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        Some(&self.meta.device)
    }
    fn provenance(&self) -> &[rsim_core::SourceSpan] {
        &self.meta.provenance
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        Vec::new()
    }
    fn qos_writes(&self) -> Vec<HeaderField> {
        Vec::new()
    }
    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![Dependency::Object(self.policy.clone())]
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        vec![self.meta.unknown(
            input.clone(),
            ReasonCode::MatchUnknown,
            format!("policer {} not evaluated", self.policy),
            ctx,
            state,
        )]
    }
}
