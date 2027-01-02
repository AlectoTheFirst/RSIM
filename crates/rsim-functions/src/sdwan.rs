//! The overlay of an SD-WAN: the selection of the tunnels to a far end, and
//! the VCMP encapsulation and decapsulation.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{
    Alternative, AlternativeKind, Attr, Branch, Context, ContextAttr, Dependency, Destination,
    Encap, FieldValue, FlowState, Fragment, FunctionId, FunctionKind, Header, HeaderField,
    InterfaceId, MtuCondition, NetFunction, NextHop, ObjectId, Outcome, PROTO_UDP, PacketSet,
    Reason, ReasonCode, RulePredicate, SourceSpan, Tri, VrfId,
};

use crate::common::{Meta, push_nonempty};
use crate::profile::Overhead;
use crate::routing::RouteLookup;
use crate::rules::{Decision, Rule, RuleBody, RuleRef, UnknownCause, evaluate_flow};

/// The UDP port of VCMP.
pub const VCMP_PORT: u16 = 2426;

/// The identity methods of a VCMP tunnel end. A tunnel end writes the
/// marking: the outer header has its own DSCP and ECN.
macro_rules! vcmp_methods {
    ($kind:expr) => {
        fn id(&self) -> &FunctionId {
            &self.meta.id
        }
        fn kind(&self) -> FunctionKind {
            $kind
        }
        fn device(&self) -> Option<&rsim_core::DeviceId> {
            Some(&self.meta.device)
        }
        fn provenance(&self) -> &[SourceSpan] {
            &self.meta.provenance
        }
        fn qos_reads(&self) -> Vec<HeaderField> {
            Vec::new()
        }
        fn qos_writes(&self) -> Vec<HeaderField> {
            HeaderField::QOS.to_vec()
        }
    };
}

/// The object of the overlay of a device.
fn overlay_object(meta: &Meta) -> Dependency {
    Dependency::Object(ObjectId::new(format!("{}/sdwan", meta.device)))
}

/// The collected state of a tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TunnelState {
    Up,
    Down,
    NotCollected,
}

/// A gap in the evidence for a tunnel or for the inventory of paths to its peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StateReason {
    /// The SD-WAN peers of the device are not collected.
    NotCollected,
    /// The state of a WAN link of the tunnels to the far end is not known.
    LinkStateNotKnown,
    /// The WAN settings do not identify a usable tunnel attachment.
    Attachment,
    /// The peer row of the far end has no path count.
    PathsNotCollected,
    /// The live paths of the far end differ from the tunnels whose links
    /// are up.
    PathsDiffer,
}

/// One tunnel to a far end: a pair of WAN links.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayTunnel {
    /// The local WAN link.
    pub link: String,
    /// The WAN link of the far end.
    pub far_link: String,
    /// The transport network of the 2 links: `public` or the name of a
    /// private network.
    pub transport: String,
    pub state: TunnelState,
    /// The reason for `NotCollected`. A down tunnel can also have a gap
    /// when its state alone cannot establish loss of all paths to the peer.
    pub state_reason: Option<StateReason>,
    /// The number of stable and unstable paths of the far end of the tunnel
    /// in the collected state, when the state gives it.
    pub far_paths: Option<u32>,
    /// The encapsulation of the tunnel.
    pub next: FunctionId,
    pub spans: Vec<SourceSpan>,
}

impl OverlayTunnel {
    /// The 2 links of the tunnel.
    pub fn label(&self) -> String {
        format!("{}~{}", self.link, self.far_link)
    }
}

/// Selects the tunnels that carry the packets to one far end of the
/// overlay. The device sends a flow on one or more of the tunnels that are
/// up, and the selection is not collected, so each such tunnel is a
/// candidate. A steering rule keeps only the tunnels of its local links.
#[derive(Clone, Debug, PartialEq)]
pub struct OverlaySelect {
    pub meta: Meta,
    /// The far edge or gateway of the tunnels.
    pub far: String,
    /// The segment of the packets.
    pub segment: u32,
    pub tunnels: Vec<OverlayTunnel>,
    /// Whether all eligible local and remote link pairs are represented.
    pub inventory_complete: bool,
    /// Retained module settings cannot establish a tunnel to these edges.
    pub stale_modules: BTreeMap<String, SourceSpan>,
    /// The steering rules, in rule order. The action of a rule is the set
    /// of the local links to which it pins its packets; an empty set keeps
    /// each tunnel.
    pub steering: Vec<Rule<BTreeSet<String>>>,
    /// The indexes of the steering rules with Mandatory steering. The
    /// packets of such a rule with no tunnel up on its links are dropped;
    /// the packets of another rule with no tunnel up on its links are
    /// unknown.
    pub mandatory: BTreeSet<usize>,
}

impl OverlaySelect {
    /// The branches of the packets `set`, which the steering rule `rule`
    /// pins to `links`. With no rule or an empty `links`, each tunnel is
    /// kept.
    #[allow(clippy::too_many_arguments)]
    fn select(
        &self,
        set: PacketSet,
        links: &BTreeSet<String>,
        mandatory: bool,
        rule: Option<(usize, &str)>,
        spans: &[SourceSpan],
        ctx: &Context,
        state: &FlowState,
        out: &mut Vec<Branch>,
        room: usize,
    ) {
        let pinned = rule.is_some() && !links.is_empty();
        let kept: Vec<&OverlayTunnel> = self
            .tunnels
            .iter()
            .filter(|t| !pinned || links.contains(&t.link))
            .collect();
        let by = match rule {
            Some((_, r)) => format!("steering rule {r}"),
            None => "no steering rule".to_string(),
        };
        let alt_key = match rule {
            Some((idx, r)) if self.steering.iter().filter(|x| x.name == r).count() > 1 => {
                format!("{}, steering rule {r}#{idx}", self.far)
            }
            _ => format!("{}, {by}", self.far),
        };
        let attach = |mut b: Branch| -> Branch {
            b.spans.extend(spans.iter().cloned());
            b
        };
        if !self.stale_modules.is_empty() {
            let edges = self
                .stale_modules
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            let detail = format!(
                "stale edge modules on {edges}, WAN settings may allow or prevent the tunnel to {}",
                self.far
            );
            let spans = self.stale_modules.values().cloned().collect();
            let branch = self
                .meta
                .unknown(set, ReasonCode::NotCollected, detail, ctx, state);
            out.push(attach(branch.with_spans(spans)));
            return;
        }
        // With a confirmed usable tunnel, absence of an optional tunnel
        // adds no outcome beyond selecting one of the confirmed paths.
        let can_compare = self.inventory_complete
            && kept.iter().any(|t| t.state == TunnelState::Up)
            && kept.iter().all(|t| {
                t.state != TunnelState::NotCollected
                    || matches!(
                        t.state_reason,
                        None | Some(StateReason::NotCollected | StateReason::LinkStateNotKnown)
                    )
            });
        if !can_compare && kept.iter().any(|t| t.state == TunnelState::NotCollected) {
            let evidence = kept
                .iter()
                .filter(|t| t.state == TunnelState::NotCollected)
                .flat_map(|t| t.spans.iter().cloned())
                .collect();
            out.push(attach(
                self.meta
                    .unknown(
                        set,
                        ReasonCode::NotCollected,
                        if kept
                            .iter()
                            .any(|t| t.state_reason == Some(StateReason::Attachment))
                        {
                            format!("WAN attachment to {} unresolved", self.far)
                        } else {
                            format!("tunnel state to {} not collected", self.far)
                        },
                        ctx,
                        state,
                    )
                    .with_spans(evidence),
            ));
            return;
        }
        let up: Vec<_> = kept
            .iter()
            .copied()
            .filter(|t| t.state != TunnelState::Down)
            .collect();
        match up.as_slice() {
            [] if pinned && mandatory => out.push(attach(self.meta.drop(
                set,
                ReasonCode::NoNeighbour,
                format!("no tunnel to {} is up on the links of {by}", self.far),
                ctx,
                state,
            ))),
            [] if pinned => out.push(attach(self.meta.unknown(
                set,
                ReasonCode::NotCollected,
                format!(
                    "no tunnel to {} is up on the links of {by}, steering mode not collected",
                    self.far
                ),
                ctx,
                state,
            ))),
            [] => {
                let evidence = kept
                    .iter()
                    .flat_map(|t| t.spans.iter().cloned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                // Producers mark missing peer or link data incomplete.
                // A confirmed empty inventory has no possible tunnel.
                let result = if self.inventory_complete {
                    self.meta.drop(
                        set,
                        ReasonCode::NoNeighbour,
                        format!("no tunnel to {} is up", self.far),
                        ctx,
                        state,
                    )
                } else {
                    self.meta.unknown(
                        set,
                        ReasonCode::IncompleteTable,
                        format!("incomplete tunnel inventory to {}", self.far),
                        ctx,
                        state,
                    )
                };
                out.push(attach(result.with_spans(evidence)));
            }
            [t] => out.push(attach(
                self.meta
                    .forward(
                        set,
                        &t.next,
                        ReasonCode::Routed,
                        format!("tunnel {} to {}, {by}", t.label(), self.far),
                        ctx.clone(),
                        state,
                    )
                    .with_spans(t.spans.clone()),
            )),
            many if many.len() > room.saturating_sub(out.len()) => {
                out.push(attach(self.meta.over_limit(set, ctx, state)));
            }
            many => {
                let count = u32::try_from(many.len()).expect("too many tunnels");
                let alt_key: std::sync::Arc<str> = alt_key.into();
                for (i, t) in many.iter().enumerate() {
                    out.push(attach(
                        self.meta
                            .forward(
                                set.clone(),
                                &t.next,
                                ReasonCode::Routed,
                                format!("tunnel {} to {}, {by}", t.label(), self.far),
                                ctx.clone(),
                                state,
                            )
                            .with_spans(t.spans.clone())
                            .with_alternative(Alternative {
                                kind: AlternativeKind::Candidate,
                                choice: self.meta.id.clone(),
                                key: alt_key.clone(),
                                index: u32::try_from(i).expect("too many tunnels"),
                                count,
                                label: t.label(),
                            })
                            .with_assumption(if t.state == TunnelState::NotCollected {
                                format!(
                                    "tunnel state to {} not collected, assuming {} is up",
                                    self.far,
                                    t.label()
                                )
                            } else if many
                                .iter()
                                .any(|other| other.state == TunnelState::NotCollected)
                            {
                                format!(
                                    "{} selects the confirmed tunnel {} to {}",
                                    self.meta.device,
                                    t.label(),
                                    self.far
                                )
                            } else {
                                format!(
                                    "{} sends the flow on one or more of its {count} tunnels to {}",
                                    self.meta.device, self.far
                                )
                            }),
                    ));
                }
            }
        }
    }
}

impl NetFunction for OverlaySelect {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::TunnelSelection
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        Some(&self.meta.device)
    }
    fn provenance(&self) -> &[SourceSpan] {
        &self.meta.provenance
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        crate::policy::qos_reads_of(&self.steering)
    }
    fn qos_writes(&self) -> Vec<HeaderField> {
        Vec::new()
    }

    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        for s in &self.meta.provenance {
            f(s);
        }
        for s in self.stale_modules.values() {
            f(s);
        }
        for s in self.tunnels.iter().flat_map(|t| &t.spans) {
            f(s);
        }
        for s in self.steering.iter().flat_map(|r| &r.spans) {
            f(s);
        }
    }

    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![overlay_object(&self.meta)]
    }
    fn predicates(&self) -> Vec<&RulePredicate> {
        self.steering
            .iter()
            .filter_map(|r| match &r.body {
                RuleBody::Handled { predicate, .. } => Some(predicate),
                RuleBody::UnhandledWithin { within } => Some(within),
                RuleBody::Unhandled => None,
            })
            .collect()
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut v: Vec<FunctionId> = self.tunnels.iter().map(|t| t.next.clone()).collect();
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

impl OverlaySelect {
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
        let rules: Vec<Rule<(BTreeSet<String>, bool)>> = self
            .steering
            .iter()
            .enumerate()
            .map(|(idx, r)| {
                let mandatory = self.mandatory.contains(&idx);
                Rule {
                    name: r.name.clone(),
                    body: match &r.body {
                        RuleBody::Handled { predicate, action } => RuleBody::Handled {
                            predicate: predicate.clone(),
                            action: (action.clone(), mandatory),
                        },
                        RuleBody::Unhandled => RuleBody::Unhandled,
                        RuleBody::UnhandledWithin { within } => RuleBody::UnhandledWithin {
                            within: within.clone(),
                        },
                    },
                    spans: r.spans.clone(),
                }
            })
            .collect();
        let each = (BTreeSet::new(), false);
        let mut out = Vec::new();
        for (set, decision) in evaluate_flow(state, &rules, &each, input, &|_| Tri::True) {
            if out.len() > room {
                return out;
            }
            match decision {
                Decision::Action {
                    action: (links, mandatory),
                    decided_by,
                } => {
                    let rule = match decided_by.first() {
                        Some(RuleRef::Rule(i)) => Some((*i, self.steering[*i].name.as_str())),
                        _ => None,
                    };
                    let spans = crate::rules::spans_of(&self.steering, &decided_by);
                    let start = out.len();
                    self.select(
                        set, &links, mandatory, rule, &spans, ctx, state, &mut out, room,
                    );
                    if decided_by.contains(&RuleRef::Aggregate) {
                        for branch in &mut out[start..] {
                            branch
                                .reason
                                .detail
                                .push_str(", rule evidence covers the packet group");
                        }
                    }
                }
                Decision::Unknown { cause } => {
                    let (code, detail, spans) = match cause {
                        UnknownCause::Unhandled { rule } => (
                            ReasonCode::UnhandledStanza,
                            format!("steering rule {} not handled", self.steering[rule].name),
                            self.steering[rule].spans.clone(),
                        ),
                        UnknownCause::Uncertain { rule } => (
                            ReasonCode::MatchUnknown,
                            format!(
                                "steering rule {}, match not known",
                                self.steering[rule].name
                            ),
                            self.steering[rule].spans.clone(),
                        ),
                    };
                    out.push(
                        self.meta
                            .unknown(set, code, detail, ctx, state)
                            .with_spans(spans),
                    );
                }
            }
        }
        out
    }
}

/// Puts the packets of a segment into the VCMP tunnel of one pair of WAN
/// links. The encapsulated packets leave on the WAN interface of the local
/// link, in the VRF of the underlay.
#[derive(Clone, Debug, PartialEq)]
pub struct VcmpEncap {
    pub meta: Meta,
    /// The address of the local WAN link.
    pub source: IpAddr,
    /// The address of the WAN link of the far end.
    pub peer: IpAddr,
    /// The segment of each VRF.
    pub segments: BTreeMap<VrfId, u32>,
    /// The UDP source port of the outer header.
    pub src_port: FieldValue<u16>,
    pub dscp: FieldValue<u8>,
    pub ecn: FieldValue<u8>,
    /// The VRF of the underlay.
    pub underlay: VrfId,
    /// The WAN interface of the local link.
    pub interface: InterfaceId,
    /// The next hop of the outer packets on the WAN interface.
    pub gateway: NextHop,
    /// The next-hop resolution of the underlay.
    pub next: FunctionId,
    /// The bytes that the encapsulation adds, from the vendor profile.
    pub overhead: Overhead,
}

impl VcmpEncap {
    /// The outer header of the segment `segment`. The MAC addresses are
    /// unknown until the next-hop resolution of the underlay; the outer
    /// header has no 802.1Q tag.
    fn outer(&self, segment: u32) -> Header {
        let mut h = Header::request(self.source, self.peer, PROTO_UDP).with_dst_port(VCMP_PORT);
        h.src_port = self.src_port;
        h.dscp = self.dscp;
        h.ecn = self.ecn;
        h.fragment = FieldValue::Known(Fragment::Unfragmented);
        h.src_mac = FieldValue::Unknown;
        h.dst_mac = FieldValue::Unknown;
        h = h.untagged();
        h.encap = vec![Encap::Vcmp {
            src: self.source,
            dst: self.peer,
            segment,
        }];
        h
    }
}

impl NetFunction for VcmpEncap {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    vcmp_methods!(FunctionKind::Encapsulation);
    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Vrf]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![
            ContextAttr::Device,
            ContextAttr::Vrf,
            ContextAttr::EgressInterface,
            ContextAttr::NextHop,
        ]
    }
    fn clears(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::NeighbourTarget, ContextAttr::Session]
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![
            overlay_object(&self.meta),
            Dependency::Interface(self.meta.device.clone(), self.interface.clone()),
            Dependency::RouteTable(self.meta.device.clone(), self.underlay.clone()),
        ]
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let Some(vrf) = ctx.vrf.known() else {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::UnknownAttribute,
                "segment not known",
                ctx,
                state,
            )];
        };
        let Some(&segment) = self.segments.get(vrf) else {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::IncompleteTable,
                format!("no segment of VRF {vrf}"),
                ctx,
                state,
            )];
        };
        if segment > rsim_core::bits::VNI_MAX {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::IncompleteTable,
                format!(
                    "segment {segment} of VRF {vrf} above {}",
                    rsim_core::bits::VNI_MAX
                ),
                ctx,
                state,
            )];
        }
        if self.peer.is_ipv6() != self.source.is_ipv6() {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::IncompleteTable,
                format!(
                    "peer {} and source {} in different address families",
                    self.peer, self.source
                ),
                ctx,
                state,
            )];
        }
        let e = input.encapsulate(&self.outer(segment));
        let mut c = ctx.clone();
        c.device = Attr::Known(self.meta.device.clone());
        c.vrf = Attr::Known(self.underlay.clone());
        c.egress_interface = Attr::Known(self.interface.clone());
        c.next_hop = Attr::Known(self.gateway);
        c.session = Attr::Unset;
        c.neighbour = Attr::Unset;
        let mut out = Vec::new();
        push_nonempty(
            &mut out,
            self.meta
                .forward(
                    e.done,
                    &self.next,
                    ReasonCode::Encapsulated,
                    format!(
                        "VCMP segment {segment} from {} to {} on {}",
                        self.source, self.peer, self.interface
                    ),
                    c,
                    &state.overlay(&self.meta.id, &self.underlay, self.peer, segment),
                )
                .with_mtu(MtuCondition::Encapsulation(
                    self.overhead.bytes(self.peer.is_ipv6()),
                )),
        );
        push_nonempty(
            &mut out,
            self.meta.unknown(
                e.nested,
                ReasonCode::Nested,
                "packets already encapsulated",
                ctx,
                state,
            ),
        );
        out
    }
}

/// Takes the VCMP packets to a WAN link of the device out of the tunnel.
/// The segment selects the VRF. Packets with no VCMP encapsulation are for
/// the device itself.
#[derive(Clone, Debug, PartialEq)]
pub struct VcmpDecap {
    pub meta: Meta,
    /// The VRF and the next function of each segment.
    pub segments: BTreeMap<u32, (VrfId, FunctionId)>,
    /// The function that gets the packets with no VCMP encapsulation.
    /// `None` delivers them to the device.
    pub plain: Option<FunctionId>,
}

impl NetFunction for VcmpDecap {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    vcmp_methods!(FunctionKind::Decapsulation);
    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        if self.segments.is_empty() {
            Vec::new()
        } else {
            vec![ContextAttr::Vrf]
        }
    }
    fn clears(&self) -> Vec<ContextAttr> {
        vec![
            ContextAttr::Session,
            ContextAttr::EgressInterface,
            ContextAttr::NextHop,
            ContextAttr::NeighbourTarget,
        ]
    }
    /// The branch of the packets with no VCMP encapsulation keeps the
    /// context. The successor of that branch is not the successor of a
    /// segment.
    fn provides_to(&self, next: &FunctionId) -> Vec<ContextAttr> {
        if self.plain.as_ref() == Some(next) {
            Vec::new()
        } else {
            self.provides()
        }
    }
    fn clears_to(&self, next: &FunctionId) -> Vec<ContextAttr> {
        if self.plain.as_ref() == Some(next) {
            Vec::new()
        } else {
            self.clears()
        }
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![overlay_object(&self.meta)]
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut v: Vec<FunctionId> = self
            .segments
            .values()
            .map(|(_, n)| n.clone())
            .chain(self.plain.clone())
            .collect();
        v.sort();
        v.dedup();
        v
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let vcmp = input.vcmp();
        let plain = input.difference(&vcmp);
        let mut out = Vec::new();
        let mut rest =
            crate::tunnel::udp_listener(&self.meta, VCMP_PORT, vcmp, ctx, state, &mut out);
        for (&segment, (vrf, next)) in &self.segments {
            let part = rest.vcmp_segment(segment);
            if part.is_empty() {
                continue;
            }
            rest = rest.difference(&part);
            if self.plain.as_ref() == Some(next) {
                out.push(self.meta.unknown(
                    part,
                    ReasonCode::UnhandledStanza,
                    format!(
                        "VCMP segment {segment} with the next function {next} of the packets with no encapsulation"
                    ),
                    ctx,
                    state,
                ));
                continue;
            }
            let mut c = ctx.clone();
            c.vrf = Attr::Known(vrf.clone());
            c.egress_interface = Attr::Unset;
            c.next_hop = Attr::Unset;
            c.session = Attr::Unset;
            c.neighbour = Attr::Unset;
            out.push(
                self.meta
                    .forward(
                        part.decapsulate().done,
                        next,
                        ReasonCode::Decapsulated,
                        format!("VCMP segment {segment}, VRF {vrf}"),
                        c,
                        &state.inner(),
                    )
                    .with_mtu(MtuCondition::Decapsulation),
            );
        }
        push_nonempty(
            &mut out,
            self.meta.drop(
                rest,
                ReasonCode::NoSegment,
                format!("no segment of the packets on {}", self.meta.device),
                ctx,
                state,
            ),
        );
        match &self.plain {
            Some(next) => push_nonempty(
                &mut out,
                self.meta.forward(
                    plain,
                    next,
                    ReasonCode::Passed,
                    "no VCMP encapsulation",
                    ctx.clone(),
                    state,
                ),
            ),
            None => {
                let d = plain.decapsulate();
                let other_encap = plain.difference(&d.plain);
                push_nonempty(
                    &mut out,
                    self.meta.branch(
                        d.plain,
                        Outcome::Deliver(Destination::Device(self.meta.device.clone())),
                        Reason::new(ReasonCode::Delivered, format!("to {}", self.meta.device)),
                        ctx.clone(),
                        state,
                    ),
                );
                push_nonempty(
                    &mut out,
                    self.meta.unknown(
                        other_encap,
                        ReasonCode::UnhandledStanza,
                        format!(
                            "encapsulated packets reach {} with no decapsulation",
                            self.meta.device
                        ),
                        ctx,
                        state,
                    ),
                );
            }
        }
        out
    }
}

/// The route lookup of a transport network outside the twin, for example
/// the internet or the private network of a carrier. Each branch to an
/// egress interface has the assumption that the network carries the VCMP
/// packets between the ingress and the egress interface.
#[derive(Clone, Debug, PartialEq)]
pub struct TransportLookup {
    pub lookup: RouteLookup,
}

impl NetFunction for TransportLookup {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn shrink_to_fit(&mut self) {
        self.lookup.shrink_to_fit();
    }
    fn id(&self) -> &FunctionId {
        self.lookup.id()
    }
    fn kind(&self) -> FunctionKind {
        self.lookup.kind()
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        self.lookup.device()
    }
    fn provenance(&self) -> &[SourceSpan] {
        self.lookup.provenance()
    }
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        self.lookup.each_span(f);
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        self.lookup.qos_reads()
    }
    fn qos_writes(&self) -> Vec<HeaderField> {
        self.lookup.qos_writes()
    }
    fn requires(&self) -> Vec<ContextAttr> {
        self.lookup.requires()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        self.lookup.provides()
    }
    fn clears(&self) -> Vec<ContextAttr> {
        self.lookup.clears()
    }
    fn provides_to(&self, next: &FunctionId) -> Vec<ContextAttr> {
        self.lookup.provides_to(next)
    }
    fn clears_to(&self, next: &FunctionId) -> Vec<ContextAttr> {
        self.lookup.clears_to(next)
    }
    fn reads(&self) -> Vec<Dependency> {
        self.lookup.reads()
    }
    fn successors(&self) -> Vec<FunctionId> {
        self.lookup.successors()
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let from = ctx
            .ingress_interface
            .known()
            .map_or_else(|| "a link".to_string(), ToString::to_string);
        self.lookup
            .apply(input, ctx, state)
            .into_iter()
            .map(|b| {
                let to = match (&b.outcome, b.ctx.egress_interface.known()) {
                    (Outcome::Forward(_), Some(i)) => Some(i.to_string()),
                    _ => None,
                };
                match to {
                    Some(to) => {
                        let text = format!(
                            "{} carries UDP {VCMP_PORT} from {from} to {to}",
                            self.lookup.meta.device
                        );
                        b.with_assumption(text)
                    }
                    None => b,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use rsim_core::{DeviceId, SetArena};

    use super::*;

    #[test]
    fn a_segment_above_24_bits_is_unknown() {
        let e = VcmpEncap {
            meta: Meta {
                id: FunctionId::new("edge1/vcmp/encap"),
                device: "edge1".into(),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "test".into(),
            },
            source: "192.0.2.1".parse().unwrap(),
            peer: "198.51.100.1".parse().unwrap(),
            segments: BTreeMap::from([(VrfId::new("global"), 1 << 24)]),
            src_port: FieldValue::Unknown,
            dscp: FieldValue::Unknown,
            ecn: FieldValue::Unknown,
            underlay: VrfId::new("default"),
            interface: InterfaceId::new("GE3"),
            gateway: NextHop::Gateway("192.0.2.254".parse().unwrap()),
            next: FunctionId::new("edge1/nexthop/wan"),
            overhead: Overhead::default(),
        };
        let h = Header::request(
            "203.0.113.10".parse().unwrap(),
            "203.0.113.20".parse().unwrap(),
            PROTO_UDP,
        );
        let input = PacketSet::single(&SetArena::standalone(), &h);
        let ctx = Context {
            device: Attr::Known(DeviceId::new("edge1")),
            vrf: Attr::Known(VrfId::new("global")),
            ..Context::default()
        };
        let out = e.apply(&input, &ctx, &FlowState::default());
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(
            out[0].reason.detail,
            "segment 16777216 of VRF global above 16777215"
        );
        assert_eq!(out[0].reason.code, ReasonCode::IncompleteTable);
        assert_eq!(out[0].packets, input);
        let mut valid = e;
        valid.segments.insert(VrfId::new("global"), 16_777_215);
        let out = valid.apply(&input, &ctx, &FlowState::new());
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("edge1/nexthop/wan"))
        );
        assert_eq!(
            out[0].ctx.egress_interface,
            Attr::Known(InterfaceId::new("GE3"))
        );
        assert_eq!(
            out[0].ctx.next_hop,
            Attr::Known(NextHop::Gateway("192.0.2.254".parse().unwrap()))
        );
        assert_eq!(out[0].ctx.vrf, Attr::Known(VrfId::new("default")));
        assert_eq!(out[0].packets.vcmp_segment(16_777_215), out[0].packets);
        assert_eq!(out[0].packets.decapsulate().done, input);
        assert_eq!(input.arena().fault(), None);
    }
}
