//! ACL match and firewall policy.

use std::collections::BTreeSet;

use rsim_core::{
    Attr, Branch, Context, ContextAttr, Dependency, FlowState, FunctionId, FunctionKind,
    HEADER_FIELDS, HeaderField, InterfaceId, NetFunction, ObjectId, PacketSet, ReasonCode, Rewrite,
    RulePredicate, SessionMatch, SourceSpan, Tri, ZoneId,
};

use crate::common::{Meta, push_nonempty};
use crate::profile::RuleAction;
use crate::rules::{
    Decision, Rule, RuleBody, describe_all, each_rule_span, evaluate_flow, explain, predicates_of,
    spans_of,
};
use crate::session::StateAction;

pub(crate) fn qos_reads_of<A>(rules: &[Rule<A>]) -> Vec<HeaderField> {
    let mut v: Vec<HeaderField> = rules
        .iter()
        .flat_map(|r| match &r.body {
            crate::rules::RuleBody::Handled { predicate, .. } => predicate.reads(),
            crate::rules::RuleBody::UnhandledWithin { within } => within.reads(),
            crate::rules::RuleBody::Unhandled => Vec::new(),
        })
        .filter(|f| HeaderField::QOS.contains(f))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Turns the decisions of ordered permit or deny rules into branches.
fn branches_of(
    meta: &Meta,
    rules: &[Rule<RuleAction>],
    what: &str,
    parts: Vec<(PacketSet, Decision<RuleAction>)>,
    next: &FunctionId,
    ctx: &Context,
    state: &FlowState,
) -> Vec<Branch> {
    let mut out = Vec::new();
    for (set, d) in parts {
        let b = match d {
            Decision::Action { action, decided_by } => {
                let by = describe_all(rules, what, &decided_by);
                let spans = spans_of(rules, &decided_by);
                match action {
                    RuleAction::Permit => meta
                        .forward(
                            set,
                            next,
                            ReasonCode::Permitted,
                            format!("permitted, {by}"),
                            ctx.clone(),
                            state,
                        )
                        .with_spans(spans),
                    RuleAction::Deny => {
                        use crate::rules::RuleRef;
                        let mut branch = meta
                            .drop(set, ReasonCode::Denied, format!("denied, {by}"), ctx, state)
                            .with_spans(spans);
                        branch.reason.denied_by =
                            Some(Box::new(rsim_core::outcome::PolicyDenial {
                                policy: what.into(),
                                rules: decided_by
                                    .iter()
                                    .filter_map(|r| match r {
                                        RuleRef::Rule(i) => Some(rules[*i].name.clone()),
                                        _ => None,
                                    })
                                    .collect(),
                                default: decided_by.contains(&RuleRef::Default),
                                aggregate: decided_by.contains(&RuleRef::Aggregate),
                            }));
                        branch
                    }
                }
            }
            Decision::Unknown { cause } => {
                let (code, text, spans) = explain(rules, what, &cause, &set);
                meta.unknown(set, code, text, ctx, state).with_spans(spans)
            }
        };
        push_nonempty(&mut out, b);
    }
    out
}

/// A stateless ACL with ordered rules.
#[derive(Clone, Debug, PartialEq)]
pub struct AclMatch {
    pub meta: Meta,
    pub acl: ObjectId,
    pub rules: Vec<Rule<RuleAction>>,
    /// From the vendor profile.
    pub default: RuleAction,
    pub next: FunctionId,
    /// True if only the unhandled rules apply to the reply of the device
    /// ([`SessionMatch::Local`]).
    pub skips_local: bool,
}

impl AclMatch {
    fn evaluate_acl(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let parts = evaluate_flow(state, &self.rules, &self.default, input, &|_| Tri::True);
        let mut branches = branches_of(
            &self.meta,
            &self.rules,
            &format!("ACL {}", self.acl),
            parts,
            &self.next,
            ctx,
            state,
        );
        for branch in &mut branches {
            if branch.reason.code == ReasonCode::MatchUnknown {
                self.dscp_witnesses(branch, state);
            }
        }
        branches
    }

    /// Show two feasible first matches for the same packet when the
    /// unknown DSCP alone can change the action. The assignment is
    /// temporary. The original marking stays unknown in the answer.
    fn dscp_witnesses(&self, branch: &mut Branch, state: &FlowState) {
        use rsim_core::FieldValue;
        let (unknown, _) = branch.packets.by_unknown_field(HeaderField::Dscp);
        if unknown.is_empty() || !self.qos_reads().contains(&HeaderField::Dscp) {
            return;
        }
        let expand = Rewrite {
            dscp: Some(FieldValue::Unstated),
            ..Rewrite::default()
        };
        let restore = Rewrite {
            dscp: Some(FieldValue::Unknown),
            ..Rewrite::default()
        };
        let all = unknown.rewrite(&expand);
        let mut permitted = all.empty();
        let mut denied = all.empty();
        let choices = evaluate_flow(state, &self.rules, &self.default, &all, &|_| Tri::True);
        for (packets, choice) in &choices {
            if let Decision::Action { action, .. } = choice {
                let set = match action {
                    RuleAction::Permit => &mut permitted,
                    RuleAction::Deny => &mut denied,
                };
                *set = set.union(packets);
            }
        }
        let common = permitted
            .rewrite(&restore)
            .intersect(&denied.rewrite(&restore));
        if common.is_empty() {
            return;
        }
        let mut same = common.rewrite(&expand);
        for action in [RuleAction::Permit, RuleAction::Deny] {
            for (packets, choice) in &choices {
                let Decision::Action {
                    action: result,
                    decided_by,
                } = choice
                else {
                    continue;
                };
                if *result != action {
                    continue;
                }
                let candidate = same.intersect(packets);
                if let Some(pair) = candidate.witness()
                    && let FieldValue::Known(mark) = pair.current.dscp
                {
                    let matched = candidate
                        .split(&RulePredicate::exact(
                            rsim_core::Match::any().with_dscp(rsim_core::ValueCond::one(mark)),
                        ))
                        .matched;
                    same = matched.rewrite(&restore).rewrite(&expand);
                    let why = describe_all(&self.rules, "ACL", decided_by);
                    branch
                        .reason
                        .detail
                        .push_str(&format!(", DSCP {mark} gives {action:?} at {why}"));
                    for span in spans_of(&self.rules, decided_by) {
                        if !branch.spans.contains(&span) {
                            branch.spans.push(span);
                        }
                    }
                    break;
                }
            }
        }
    }

    /// The branches of the reply of the device: the unhandled rules apply,
    /// and the ACL passes the other packets.
    fn local(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let rules: Vec<Rule<RuleAction>> = self
            .rules
            .iter()
            .filter(|r| !matches!(r.body, RuleBody::Handled { .. }))
            .cloned()
            .collect();
        let mut out = Vec::new();
        let mut unknown = Vec::new();
        for (set, d) in evaluate_flow(state, &rules, &RuleAction::Permit, input, &|_| Tri::True) {
            match d {
                Decision::Action { .. } => push_nonempty(
                    &mut out,
                    self.meta.forward(
                        set,
                        &self.next,
                        ReasonCode::Passed,
                        format!("reply of the device, ACL {} not applied", self.acl),
                        ctx.clone(),
                        state,
                    ),
                ),
                Decision::Unknown { .. } => unknown.push((set, d)),
            }
        }
        out.extend(branches_of(
            &self.meta,
            &rules,
            &format!("ACL {}", self.acl),
            unknown,
            &self.next,
            ctx,
            state,
        ));
        out
    }
}

impl NetFunction for AclMatch {
    fn optional_reads(&self) -> Vec<ContextAttr> {
        if self.skips_local {
            vec![ContextAttr::Session]
        } else {
            Vec::new()
        }
    }
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::AclMatch
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        Some(&self.meta.device)
    }
    fn provenance(&self) -> &[SourceSpan] {
        &self.meta.provenance
    }
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        each_rule_span(&self.meta.provenance, &self.rules, f);
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        qos_reads_of(&self.rules)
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
        vec![
            Dependency::Object(self.acl.clone()),
            Dependency::VendorProfile(self.meta.profile.clone()),
        ]
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn predicates(&self) -> Vec<&RulePredicate> {
        predicates_of(&self.rules)
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if self.skips_local && matches!(ctx.session, Attr::Known(SessionMatch::Local)) {
            return self.local(input, ctx, state);
        }
        self.evaluate_acl(input, ctx, state)
    }
}

/// A rule can be limited to a set of receiving interfaces. None selects
/// all arrivals, including an arrival whose interface is unknown.
pub type IngressRule = (Option<BTreeSet<InterfaceId>>, Rule<RuleAction>);

/// A stateless input filter after the route lookup has selected local
/// reception. The ingress is the logical interface that received the packet,
/// independent of which interface owns the destination address.
#[derive(Clone, Debug, PartialEq)]
pub struct IngressAcl {
    filter: AclMatch,
    ingress: Vec<Option<BTreeSet<InterfaceId>>>,
}

impl IngressAcl {
    /// Local packets outside the filtered services continue to delivery.
    pub fn new(meta: Meta, acl: ObjectId, scoped: Vec<IngressRule>, next: FunctionId) -> Self {
        let (ingress, rules) = scoped.into_iter().unzip();
        Self {
            filter: AclMatch {
                meta,
                acl,
                rules,
                default: RuleAction::Permit,
                next,
                skips_local: false,
            },
            ingress,
        }
    }
}

impl NetFunction for IngressAcl {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        self.filter.id()
    }
    fn kind(&self) -> FunctionKind {
        self.filter.kind()
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        self.filter.device()
    }
    fn provenance(&self) -> &[SourceSpan] {
        self.filter.provenance()
    }
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        self.filter.each_span(f);
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        self.filter.qos_reads()
    }
    fn qos_writes(&self) -> Vec<HeaderField> {
        self.filter.qos_writes()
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
        self.filter.reads()
    }
    fn successors(&self) -> Vec<FunctionId> {
        self.filter.successors()
    }
    fn predicates(&self) -> Vec<&RulePredicate> {
        self.filter.predicates()
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let filter = &self.filter;
        let scope = |i: usize| match (&ctx.ingress_interface, &self.ingress[i]) {
            // Locally generated packets have no arrival interface.
            (Attr::Unset, _) => Tri::False,
            (_, None) => Tri::True,
            (Attr::Known(interface), Some(allowed)) => Tri::from(allowed.contains(interface)),
            (Attr::Unknown, Some(_)) => Tri::Unknown,
        };
        let parts = evaluate_flow(state, &filter.rules, &filter.default, input, &scope);
        branches_of(
            &filter.meta,
            &filter.rules,
            &format!("ACL {}", filter.acl),
            parts,
            &filter.next,
            ctx,
            state,
        )
    }
}

/// An independent operational filter for the same interface and direction.
/// The bindings and rule spans refer to the current snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedAcl {
    pub rule: Option<u64>,
    pub name: String,
    pub interface: String,
    pub direction: String,
    pub rules: Vec<Rule<RuleAction>>,
    pub default: RuleAction,
    pub family: RulePredicate,
    pub fields: Vec<&'static str>,
    pub spans: Vec<SourceSpan>,
}

impl ObservedAcl {
    /// Compare on the packets as they enter this ACL, before a later rewrite.
    /// Keep a configured branch intact when both filters take the same action.
    fn compare(&self, branch: Branch, state: &FlowState, out: &mut Vec<Branch>) {
        let configured = match branch.reason.code {
            ReasonCode::Permitted => "permit",
            ReasonCode::Denied => "deny",
            _ => {
                out.push(branch);
                return;
            }
        };
        let input = branch.packets.split(&self.family).matched;
        if input.is_empty() {
            out.push(branch);
            return;
        }
        let mut unchanged = branch;
        for (packets, d) in evaluate_flow(state, &self.rules, &self.default, &input, &|_| Tri::True)
        {
            let (observed, spans) = match d {
                Decision::Action { action, decided_by } => {
                    let action = match action {
                        RuleAction::Permit => "permit",
                        RuleAction::Deny => "deny",
                    };
                    if action == configured {
                        continue;
                    }
                    (action, spans_of(&self.rules, &decided_by))
                }
                Decision::Unknown { .. } => ("unverified", Vec::new()),
            };
            let mut part = unchanged.clone();
            unchanged.packets = unchanged.packets.difference(&packets);
            part.packets = packets;
            part.spans.extend(self.spans.iter().cloned());
            for span in spans {
                if !part.spans.contains(&span) {
                    part.spans.push(span);
                }
            }
            part.reason.detail = format!(
                "configured {}. Observed IPv4 ACL {} on {} {} gives {observed}. Check {}.",
                part.reason.detail,
                self.name,
                self.interface,
                self.direction,
                self.fields.join(", ")
            );
            part.reason.acl = Some(Box::new(rsim_core::AclDecision {
                list: self.name.clone(),
                rule: self.rule,
                interface: self.interface.clone(),
                direction: self.direction.clone(),
                configured,
                observed,
                fields: self.fields.clone(),
            }));
            push_nonempty(out, part);
        }
        push_nonempty(out, unchanged);
    }
}

/// Bundle evidence that must be resolved before crossing an interface.
/// A conditional route may already have selected its live branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingLink {
    pub interface: InterfaceId,
    pub reason: String,
    pub spans: Vec<SourceSpan>,
}

/// The ACLs on an interface. The local filter selects which packets from
/// the device take the same rules as transit packets.
#[derive(Clone, Debug, PartialEq)]
pub struct InterfaceAcl {
    /// Bundle evidence that must be resolved before crossing the port.
    /// A conditional route may already have selected its live branch.
    pub pending_link: Option<Box<PendingLink>>,
    pub observed: Option<std::sync::Arc<ObservedAcl>>,
    pub filter: AclMatch,
    pub dependencies: Vec<ObjectId>,
    pub filter_local: Option<RulePredicate>,
}

impl NetFunction for InterfaceAcl {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        self.filter.id()
    }
    fn kind(&self) -> FunctionKind {
        self.filter.kind()
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        self.filter.device()
    }
    fn provenance(&self) -> &[SourceSpan] {
        self.filter.provenance()
    }
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        self.filter.each_span(f);
        if let Some(link) = &self.pending_link {
            link.spans.iter().for_each(&mut *f);
        }
        if let Some(obs) = &self.observed {
            each_rule_span(&obs.spans, &obs.rules, f);
        }
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        let mut reads = self.filter.qos_reads();
        if let Some(obs) = &self.observed {
            reads.extend(qos_reads_of(&obs.rules));
            reads.sort();
            reads.dedup();
        }
        reads
    }
    fn qos_writes(&self) -> Vec<HeaderField> {
        self.filter.qos_writes()
    }
    fn requires(&self) -> Vec<ContextAttr> {
        self.filter.requires()
    }
    fn optional_reads(&self) -> Vec<ContextAttr> {
        if self.filter_local.is_some() {
            vec![ContextAttr::Session]
        } else {
            self.filter.optional_reads()
        }
    }
    fn provides(&self) -> Vec<ContextAttr> {
        self.filter.provides()
    }
    fn reads(&self) -> Vec<Dependency> {
        let mut v = self.filter.reads();
        v.extend(self.dependencies.iter().cloned().map(Dependency::Object));
        v
    }
    fn successors(&self) -> Vec<FunctionId> {
        self.filter.successors()
    }
    fn predicates(&self) -> Vec<&RulePredicate> {
        let mut v = self.filter.predicates();
        v.extend(&self.filter_local);
        if let Some(obs) = &self.observed {
            v.push(&obs.family);
            v.extend(predicates_of(&obs.rules));
        }
        v
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if let Some(link) = &self.pending_link
            && state.link_state(&self.filter.meta.device, &link.interface) != Some(true)
        {
            if state.link_state(&self.filter.meta.device, &link.interface) == Some(false) {
                return vec![
                    self.filter
                        .meta
                        .drop(
                            input.clone(),
                            ReasonCode::NoRoute,
                            format!("{} inactive, {}", link.interface, link.reason),
                            ctx,
                            state,
                        )
                        .with_spans(link.spans.clone()),
                ];
            }
            return vec![
                self.filter
                    .meta
                    .unknown(
                        input.clone(),
                        ReasonCode::NotCollected,
                        link.reason.clone(),
                        ctx,
                        state,
                    )
                    .with_spans(link.spans.clone()),
            ];
        }
        let configured = self.configured(input, ctx, state);
        let Some(observed) = &self.observed else {
            return configured;
        };
        let mut out = Vec::with_capacity(configured.len());
        for branch in configured {
            observed.compare(branch, state, &mut out);
        }
        out
    }
}

impl InterfaceAcl {
    fn configured(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if let Some(select) = &self.filter_local
            && matches!(ctx.session, Attr::Known(SessionMatch::Local))
        {
            let split = input.split(select);
            let mut out = self.filter.evaluate_acl(&split.matched, ctx, state);
            out.extend(self.filter.local(&split.unmatched, ctx, state));
            push_nonempty(
                &mut out,
                self.filter.meta.unknown(
                    split.uncertain,
                    ReasonCode::MatchUnknown,
                    "local ACL family not known",
                    ctx,
                    state,
                ),
            );
            return out;
        }
        self.filter.apply(input, ctx, state)
    }
}

/// The packets of a NAT rule at an ACL whose order to the NAT is not known.
#[derive(Clone, Debug, PartialEq)]
pub struct NatOrder {
    pub name: String,
    /// The packets that the rule translates. `None` holds each packet.
    pub within: Option<RulePredicate>,
    /// The rewrite of the rule. `None` makes each packet of `within`
    /// unknown.
    pub rewrite: Option<Rewrite>,
    /// `true` makes only the packets that the ACL denies before the rewrite
    /// unknown.
    pub only_denied: bool,
    pub spans: Vec<SourceSpan>,
}

/// A stateless ACL with ordered rules whose order to the NAT rules `nat` is
/// not known. A packet of a NAT rule whose ACL action before the rewrite of
/// the rule differs from its ACL action after the rewrite is unknown. Each
/// other packet gets the action of the ACL.
#[derive(Clone, Debug, PartialEq)]
pub struct NatOrderAcl {
    pub meta: Meta,
    pub acl: ObjectId,
    pub rules: Vec<Rule<RuleAction>>,
    /// From the vendor profile.
    pub default: RuleAction,
    pub next: FunctionId,
    pub nat: Vec<NatOrder>,
    pub dependencies: Vec<ObjectId>,
}

impl NatOrderAcl {
    /// The members of `a` whose ACL action is `Deny`, or `Permit` with
    /// `only_denied` false, before the rewrite `rw` and is another action or
    /// unknown after it.
    fn differ(
        &self,
        a: &PacketSet,
        rw: &Rewrite,
        only_denied: bool,
        state: &FlowState,
    ) -> PacketSet {
        let actions = |parts: Vec<(PacketSet, Decision<RuleAction>)>| {
            let (mut deny, mut permit, mut unknown) = (a.empty(), a.empty(), a.empty());
            for (s, d) in parts {
                match d {
                    Decision::Action {
                        action: RuleAction::Deny,
                        ..
                    } => deny = deny.union(&s),
                    Decision::Action {
                        action: RuleAction::Permit,
                        ..
                    } => permit = permit.union(&s),
                    Decision::Unknown { .. } => unknown = unknown.union(&s),
                }
            }
            (deny, permit, unknown)
        };
        let (pre_deny, pre_permit, _) =
            actions(evaluate_flow(state, &self.rules, &self.default, a, &|_| {
                Tri::True
            }));
        let after = a.rewrite(rw);
        let (deny, permit, unknown) = actions(evaluate_flow(
            state,
            &self.rules,
            &self.default,
            &after,
            &|_| Tri::True,
        ));
        // The ACL action after the rewrite reads only the fields that the
        // rewrite keeps. The projection to those fields maps it back to the
        // members of `a`.
        let written = rewritten_fields(rw);
        let kept: Vec<HeaderField> = HEADER_FIELDS
            .iter()
            .copied()
            .filter(|f| !written.contains(f))
            .collect();
        let back = |s: &PacketSet| a.intersect(&s.project(&kept));
        let (deny, permit, unknown) = (back(&deny), back(&permit), back(&unknown));
        let same_deny = pre_deny
            .intersect(&deny)
            .difference(&permit)
            .difference(&unknown);
        let same_permit = pre_permit
            .intersect(&permit)
            .difference(&deny)
            .difference(&unknown);
        if only_denied {
            pre_deny.difference(&same_deny)
        } else {
            pre_deny
                .union(&pre_permit)
                .difference(&same_deny.union(&same_permit))
        }
    }
}

/// The header fields that `rw` writes.
fn rewritten_fields(rw: &Rewrite) -> Vec<HeaderField> {
    let Rewrite {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        dscp,
        ecn,
        src_mac,
        dst_mac,
        vlan,
        l2_priority,
        inner_l2_priority,
        mpls_tc,
    } = rw;
    [
        (src_ip.is_some(), HeaderField::SrcIp),
        (dst_ip.is_some(), HeaderField::DstIp),
        (src_port.is_some(), HeaderField::SrcPort),
        (dst_port.is_some(), HeaderField::DstPort),
        (dscp.is_some(), HeaderField::Dscp),
        (ecn.is_some(), HeaderField::Ecn),
        (src_mac.is_some(), HeaderField::SrcMac),
        (dst_mac.is_some(), HeaderField::DstMac),
        (vlan.is_some(), HeaderField::Vlan),
        (l2_priority.is_some(), HeaderField::L2Priority),
        (inner_l2_priority.is_some(), HeaderField::InnerL2Priority),
        (mpls_tc.is_some(), HeaderField::MplsTrafficClass),
    ]
    .into_iter()
    .filter_map(|(w, f)| w.then_some(f))
    .collect()
}

impl NetFunction for NatOrderAcl {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::AclMatch
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        Some(&self.meta.device)
    }
    fn provenance(&self) -> &[SourceSpan] {
        &self.meta.provenance
    }
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        each_rule_span(&self.meta.provenance, &self.rules, f);
        for s in self.nat.iter().flat_map(|n| &n.spans) {
            f(s);
        }
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        qos_reads_of(&self.rules)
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
        let mut v = vec![
            Dependency::Object(self.acl.clone()),
            Dependency::VendorProfile(self.meta.profile.clone()),
        ];
        v.extend(self.dependencies.iter().cloned().map(Dependency::Object));
        v
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn predicates(&self) -> Vec<&RulePredicate> {
        let mut v = predicates_of(&self.rules);
        v.extend(self.nat.iter().filter_map(|n| n.within.as_ref()));
        v
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let what = format!("ACL {}", self.acl);
        let mut out = Vec::new();
        let mut rest = input.clone();
        for n in &self.nat {
            if rest.is_empty() {
                break;
            }
            let a = match &n.within {
                None => rest.clone(),
                Some(p) => {
                    let s = rest.split(p);
                    s.matched.union(&s.uncertain)
                }
            };
            if a.is_empty() {
                continue;
            }
            let unknown = match &n.rewrite {
                None => a,
                Some(rw) => self.differ(&a, rw, n.only_denied, state),
            };
            if unknown.is_empty() {
                continue;
            }
            rest = rest.difference(&unknown);
            let rule = Rule::<RuleAction> {
                name: n.name.clone(),
                body: crate::rules::RuleBody::Unhandled,
                spans: n.spans.clone(),
            };
            let (code, text, spans) = explain(
                std::slice::from_ref(&rule),
                &what,
                &crate::rules::UnknownCause::Unhandled { rule: 0 },
                &unknown,
            );
            let b = self
                .meta
                .unknown(unknown, code, text, ctx, state)
                .with_spans(spans);
            push_nonempty(&mut out, b);
        }
        let parts = evaluate_flow(state, &self.rules, &self.default, &rest, &|_| Tri::True);
        out.extend(branches_of(
            &self.meta,
            &self.rules,
            &what,
            parts,
            &self.next,
            ctx,
            state,
        ));
        out
    }
}

/// A connection state that a firewall rule can match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConnState {
    /// The packets of no session.
    New,
    /// The packets of a session, in either direction.
    Established,
    /// The ICMP and ICMPv6 errors of a session.
    Related,
    /// The packets of no session that the connection tracking refuses.
    Invalid,
}

/// The zones, the interfaces and the connection states to which a firewall
/// rule applies. `None` means any zone, any interface or any state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZoneScope {
    pub from: Option<BTreeSet<ZoneId>>,
    pub to: Option<BTreeSet<ZoneId>>,
    pub ingress: Option<BTreeSet<InterfaceId>>,
    pub egress: Option<BTreeSet<InterfaceId>>,
    pub states: Option<BTreeSet<ConnState>>,
}

impl ZoneScope {
    pub fn between(from: &str, to: &str) -> Self {
        ZoneScope {
            from: Some([ZoneId::new(from)].into_iter().collect()),
            to: Some([ZoneId::new(to)].into_iter().collect()),
            ingress: None,
            egress: None,
            states: None,
        }
    }

    fn eval(&self, ctx: &Context) -> Tri {
        self.eval_as(ctx, None)
    }

    /// The scope with the connection state `as_state` in place of the state
    /// of the session of `ctx`, if it is given.
    fn eval_as(&self, ctx: &Context, as_state: Option<ConnState>) -> Tri {
        fn one<T: Ord>(scope: &Option<BTreeSet<T>>, z: &Attr<T>) -> Tri {
            match scope {
                None => Tri::True,
                Some(s) => match z {
                    Attr::Known(z) => Tri::from(s.contains(z)),
                    _ => Tri::Unknown,
                },
            }
        }
        let state = match &self.states {
            None => Tri::True,
            Some(s) if as_state.is_some() => Tri::from(as_state.is_some_and(|a| s.contains(&a))),
            Some(s) => match &ctx.session {
                Attr::Known(SessionMatch::Exempt) => Tri::False,
                Attr::Known(SessionMatch::New { .. }) => Tri::from(s.contains(&ConnState::New)),
                Attr::Known(SessionMatch::Invalid) => Tri::from(s.contains(&ConnState::Invalid)),
                Attr::Known(SessionMatch::Related { .. }) => {
                    Tri::from(s.contains(&ConnState::Related))
                }
                Attr::Known(
                    SessionMatch::Forward { .. } | SessionMatch::Reply { .. } | SessionMatch::Local,
                ) => Tri::from(s.contains(&ConnState::Established)),
                _ => Tri::Unknown,
            },
        };
        one(&self.from, &ctx.src_zone)
            .and(one(&self.to, &ctx.dst_zone))
            .and(one(&self.ingress, &ctx.ingress_interface))
            .and(one(&self.egress, &ctx.egress_interface))
            .and(state)
    }
}

/// A stateful firewall policy between zones. Packets of an existing session
/// and the reply of the device ([`SessionMatch::Local`]) have the state
/// established. They pass without a policy check, unless the action of the
/// state established (`established`) is `Continue`; then the rules evaluate
/// them too. The action of the state invalid (`invalid`) applies to the
/// invalid packets, and with `Continue` the rules evaluate them. The action
/// of the state related (`related`) applies to the related packets in the
/// same way. The packets of an untracked flow are new or established: the
/// policy gives the result of both, and the packets for which the two differ
/// are unknown.
#[derive(Clone, Debug, PartialEq)]
pub struct FirewallPolicy {
    pub meta: Meta,
    pub policy: ObjectId,
    /// The zone scope of each rule, at the same position as the rule.
    scopes: Vec<ZoneScope>,
    rules: Vec<Rule<RuleAction>>,
    /// From the vendor profile.
    pub default: RuleAction,
    pub next: FunctionId,
    /// The action of the state policy of the device for the packets of a
    /// session.
    pub established: StateAction,
    /// The action of the state policy of the device for the invalid
    /// packets.
    pub invalid: StateAction,
    /// The action of the state policy of the device for the related
    /// packets.
    pub related: StateAction,
}

impl FirewallPolicy {
    pub fn new(
        meta: Meta,
        policy: ObjectId,
        rules: Vec<(ZoneScope, Rule<RuleAction>)>,
        default: RuleAction,
        next: FunctionId,
    ) -> Self {
        let (scopes, rules) = rules.into_iter().unzip();
        FirewallPolicy {
            meta,
            policy,
            scopes,
            rules,
            default,
            next,
            established: StateAction::Accept,
            invalid: StateAction::Continue,
            related: StateAction::Accept,
        }
    }

    /// The policy with the action `a` of the state policy for the packets
    /// of a session.
    pub fn with_established(mut self, a: StateAction) -> Self {
        self.established = a;
        self
    }

    /// The policy with the action `a` of the state policy for the invalid
    /// packets.
    pub fn with_invalid(mut self, a: StateAction) -> Self {
        self.invalid = a;
        self
    }

    /// The policy with the action `a` of the state policy for the related
    /// packets.
    pub fn with_related(mut self, a: StateAction) -> Self {
        self.related = a;
        self
    }

    /// The branches of the packets of an untracked flow: the rules as for a
    /// new connection, and the packets for which an established connection
    /// gives another result are unknown.
    fn untracked(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let new = evaluate_flow(state, &self.rules, &self.default, input, &|i| {
            self.scopes[i].eval_as(ctx, Some(ConnState::New))
        });
        let empty = input.empty();
        let (permit, deny) = match self.established {
            StateAction::Accept => (input.clone(), empty.clone()),
            StateAction::Drop => (empty.clone(), input.clone()),
            StateAction::Unknown => (empty.clone(), empty.clone()),
            StateAction::Continue => {
                let mut permit = empty.clone();
                let mut deny = empty.clone();
                let parts = evaluate_flow(state, &self.rules, &self.default, input, &|i| {
                    self.scopes[i].eval_as(ctx, Some(ConnState::Established))
                });
                for (set, d) in parts {
                    match d {
                        Decision::Action {
                            action: RuleAction::Permit,
                            ..
                        } => permit = permit.union(&set),
                        Decision::Action {
                            action: RuleAction::Deny,
                            ..
                        } => deny = deny.union(&set),
                        Decision::Unknown { .. } => {}
                    }
                }
                (permit, deny)
            }
        };
        let mut agree = Vec::new();
        let mut differ = empty;
        for (set, d) in new {
            let same = match &d {
                Decision::Action {
                    action: RuleAction::Permit,
                    ..
                } => set.intersect(&permit),
                Decision::Action {
                    action: RuleAction::Deny,
                    ..
                } => set.intersect(&deny),
                Decision::Unknown { .. } => set.clone(),
            };
            differ = differ.union(&set.difference(&same));
            if !same.is_empty() {
                agree.push((same, d));
            }
        }
        let mut out = branches_of(
            &self.meta,
            &self.rules,
            &format!("policy {}", self.policy),
            agree,
            &self.next,
            ctx,
            state,
        );
        push_nonempty(
            &mut out,
            self.meta.unknown(
                differ,
                ReasonCode::MatchUnknown,
                format!(
                    "policy {}, new and established give different results, connection state not collected",
                    self.policy
                ),
                ctx,
                state,
            ),
        );
        out
    }
}

impl NetFunction for FirewallPolicy {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::FirewallPolicy
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        Some(&self.meta.device)
    }
    fn provenance(&self) -> &[SourceSpan] {
        &self.meta.provenance
    }
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        each_rule_span(&self.meta.provenance, &self.rules, f);
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        qos_reads_of(&self.rules)
    }
    fn qos_writes(&self) -> Vec<HeaderField> {
        Vec::new()
    }

    fn requires(&self) -> Vec<ContextAttr> {
        let mut v = vec![
            ContextAttr::SrcZone,
            ContextAttr::DstZone,
            ContextAttr::Session,
        ];
        if self.scopes.iter().any(|s| s.ingress.is_some()) {
            v.push(ContextAttr::IngressInterface);
        }
        if self.scopes.iter().any(|s| s.egress.is_some()) {
            v.push(ContextAttr::EgressInterface);
        }
        v
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![
            Dependency::Object(self.policy.clone()),
            Dependency::VendorProfile(self.meta.profile.clone()),
        ]
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn predicates(&self) -> Vec<&RulePredicate> {
        predicates_of(&self.rules)
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        if matches!(
            &ctx.session,
            Attr::Known(SessionMatch::Untracked { .. }) | Attr::Unknown | Attr::Unset
        ) {
            return self.untracked(input, ctx, state);
        }
        let new_forward = matches!(
            &ctx.session,
            Attr::Known(SessionMatch::Forward { device, index })
                if state.phase(device, *index).awaiting_reply() || state
                    .sessions(device)
                    .get(*index as usize)
                    .and_then(|s| s.ingress_interface.as_ref())
                    .is_some_and(|created| {
                        ctx.ingress_interface
                            .known()
                            .is_some_and(|cur| created != cur)
                    })
        );
        let session = match &ctx.session {
            Attr::Known(SessionMatch::Forward { .. }) if new_forward => None,
            Attr::Known(
                SessionMatch::Forward { index, .. } | SessionMatch::Reply { index, .. },
            ) => Some(format!("session {index}")),
            Attr::Known(SessionMatch::Local) => Some("reply of the device".to_string()),
            _ => None,
        };
        if let Some(session) = &session {
            match self.established {
                StateAction::Accept => {
                    return vec![self.meta.forward(
                        input.clone(),
                        &self.next,
                        ReasonCode::SessionMatched,
                        format!("policy {}, {session} passes", self.policy),
                        ctx.clone(),
                        state,
                    )];
                }
                StateAction::Drop => {
                    return vec![self.meta.drop(
                        input.clone(),
                        ReasonCode::Denied,
                        format!("policy {}, state policy drops {session}", self.policy),
                        ctx,
                        state,
                    )];
                }
                StateAction::Unknown => {
                    return vec![self.meta.unknown(
                        input.clone(),
                        ReasonCode::MatchUnknown,
                        format!(
                            "policy {}, state policy action for {session} not known",
                            self.policy
                        ),
                        ctx,
                        state,
                    )];
                }
                StateAction::Continue => {}
            }
        }
        if let Attr::Known(SessionMatch::Related { index, .. }) = &ctx.session {
            match self.related {
                StateAction::Accept => {
                    return vec![self.meta.forward(
                        input.clone(),
                        &self.next,
                        ReasonCode::SessionMatched,
                        format!("policy {}, related to session {index} passes", self.policy),
                        ctx.clone(),
                        state,
                    )];
                }
                StateAction::Drop => {
                    return vec![self.meta.drop(
                        input.clone(),
                        ReasonCode::Denied,
                        format!("policy {}, state policy drops related", self.policy),
                        ctx,
                        state,
                    )];
                }
                StateAction::Unknown => {
                    return vec![self.meta.unknown(
                        input.clone(),
                        ReasonCode::MatchUnknown,
                        format!(
                            "policy {}, state policy action for related not known",
                            self.policy
                        ),
                        ctx,
                        state,
                    )];
                }
                StateAction::Continue => {}
            }
        }
        if let Attr::Known(SessionMatch::Invalid) = &ctx.session {
            match self.invalid {
                StateAction::Accept => {
                    return vec![self.meta.forward(
                        input.clone(),
                        &self.next,
                        ReasonCode::Passed,
                        format!("policy {}, state policy accepts invalid", self.policy),
                        ctx.clone(),
                        state,
                    )];
                }
                StateAction::Drop => {
                    return vec![self.meta.drop(
                        input.clone(),
                        ReasonCode::Denied,
                        format!("policy {}, state policy drops invalid", self.policy),
                        ctx,
                        state,
                    )];
                }
                StateAction::Unknown => {
                    return vec![self.meta.unknown(
                        input.clone(),
                        ReasonCode::MatchUnknown,
                        format!(
                            "policy {}, state policy action for invalid not known",
                            self.policy
                        ),
                        ctx,
                        state,
                    )];
                }
                StateAction::Continue => {}
            }
        }
        let parts = evaluate_flow(state, &self.rules, &self.default, input, &|i| {
            if new_forward {
                self.scopes[i].eval_as(ctx, Some(ConnState::New))
            } else {
                self.scopes[i].eval(ctx)
            }
        });
        branches_of(
            &self.meta,
            &self.rules,
            &format!("policy {}", self.policy),
            parts,
            &self.next,
            ctx,
            state,
        )
    }
}
