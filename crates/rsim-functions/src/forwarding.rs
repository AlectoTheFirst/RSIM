//! Ingress, VRF selection, zone lookup and egress.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{
    AddrCond, Alternative, AlternativeKind, Attr, Branch, Context, ContextAttr, Delay, DelayGap,
    Dependency, Destination, ExitPoint, FlowState, FunctionId, FunctionKind, HeaderField,
    InterfaceId, MatchFields, MtuCondition, NeighbourTarget, NetFunction, NextHop, Outcome,
    PacketSet, Prefix, Reason, ReasonCode, Rewrite, RulePredicate, SourceSpan, VlanTag, VrfId,
    ZoneId,
};

use crate::common::{Meta, push_nonempty};
use crate::profile::UnzonedInterface;

macro_rules! meta_methods {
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
        fn provenance(&self) -> &[rsim_core::SourceSpan] {
            &self.meta.provenance
        }
        fn qos_reads(&self) -> Vec<rsim_core::HeaderField> {
            Vec::new()
        }
        fn qos_writes(&self) -> Vec<rsim_core::HeaderField> {
            Vec::new()
        }
    };
}
pub(crate) use meta_methods;

/// Packets enter a device on an interface.
#[derive(Clone, Debug, PartialEq)]
pub struct Ingress {
    pub meta: Meta,
    pub interface: InterfaceId,
    pub next: FunctionId,
}

impl NetFunction for Ingress {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::Ingress);

    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Device, ContextAttr::IngressInterface]
    }
    fn enters_device(&self) -> bool {
        true
    }
    fn ingress_interface(&self) -> Option<&InterfaceId> {
        Some(&self.interface)
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![Dependency::Interface(
            self.meta.device.clone(),
            self.interface.clone(),
        )]
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let c = ctx.enter_device(self.meta.device.clone(), self.interface.clone());
        vec![self.enter(input.clone(), c, state)]
    }
}

impl Ingress {
    fn enter(&self, input: PacketSet, ctx: Context, state: &FlowState) -> Branch {
        self.meta.forward(
            input,
            &self.next,
            ReasonCode::Passed,
            format!("enter {} on {}", self.meta.device, self.interface),
            ctx,
            state,
        )
    }
}

/// Admission of one IP family on a routed interface. Conflicting reports
/// admit two possible states of the same interface.
#[derive(Clone, Debug, PartialEq)]
pub enum IpProcessing {
    Enabled,
    Observed(Vec<SourceSpan>),
    Unsupported(Vec<SourceSpan>),
    Disabled(Vec<SourceSpan>),
    Conflict(Vec<SourceSpan>),
}

/// A routed ingress with per-family processing evidence. The decision
/// uses the current header, before input QoS, ACLs and translation.
#[derive(Clone, Debug, PartialEq)]
pub struct IpIngress {
    pub entry: Ingress,
    pub ipv4: IpProcessing,
    pub ipv6: IpProcessing,
}

impl NetFunction for IpIngress {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        self.entry.id()
    }
    fn kind(&self) -> FunctionKind {
        self.entry.kind()
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        self.entry.device()
    }
    fn provenance(&self) -> &[SourceSpan] {
        self.entry.provenance()
    }
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        self.entry.each_span(f);
        for family in [&self.ipv4, &self.ipv6] {
            if let IpProcessing::Observed(spans)
            | IpProcessing::Unsupported(spans)
            | IpProcessing::Disabled(spans)
            | IpProcessing::Conflict(spans) = family
            {
                for span in spans {
                    f(span);
                }
            }
        }
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        self.entry.qos_reads()
    }
    fn qos_writes(&self) -> Vec<HeaderField> {
        self.entry.qos_writes()
    }
    fn requires(&self) -> Vec<ContextAttr> {
        self.entry.requires()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        self.entry.provides()
    }
    fn enters_device(&self) -> bool {
        self.entry.enters_device()
    }
    fn ingress_interface(&self) -> Option<&InterfaceId> {
        self.entry.ingress_interface()
    }
    fn reads(&self) -> Vec<Dependency> {
        self.entry.reads()
    }
    fn successors(&self) -> Vec<FunctionId> {
        self.entry.successors()
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let i = &self.entry;
        let c = ctx.enter_device(i.meta.device.clone(), i.interface.clone());
        // A /0 tests only the family even when the address bits are unknown.
        let v4 = input.split_prefix(
            rsim_core::AddrField::Dst,
            Prefix::new(IpAddr::from([0; 4]), 0),
        );
        let mut out = Vec::new();
        for (family, packets, status) in [
            ("IPv4", v4.matched, &self.ipv4),
            ("IPv6", v4.unmatched, &self.ipv6),
        ] {
            if packets.is_empty() {
                continue;
            }
            let spans = match status {
                IpProcessing::Enabled => {
                    out.push(i.enter(packets, c.clone(), state));
                    continue;
                }
                IpProcessing::Observed(spans) => {
                    out.push(i.enter(packets, c.clone(), state).with_spans(spans.clone()));
                    continue;
                }
                IpProcessing::Unsupported(spans) => {
                    out.push(
                        i.meta
                            .unknown(
                                packets,
                                ReasonCode::UnhandledStanza,
                                format!("{family} address of {} not lowered", i.interface),
                                &c,
                                state,
                            )
                            .with_spans(spans.clone()),
                    );
                    continue;
                }
                IpProcessing::Disabled(s) | IpProcessing::Conflict(s) => s,
            };
            let drop = i
                .meta
                .drop(
                    packets.clone(),
                    ReasonCode::Denied,
                    format!("{family} processing disabled on {}", i.interface),
                    &c,
                    state,
                )
                .with_spans(spans.clone());
            if matches!(status, IpProcessing::Disabled(_)) {
                out.push(drop);
                continue;
            }
            let enter = i.enter(packets, c.clone(), state).with_spans(spans.clone());
            for (index, label, branch) in [(0, "disabled", drop), (1, "enabled", enter)] {
                let label = format!(
                    "conflicting {family} reports on {}, processing {label}",
                    i.interface
                );
                out.push(
                    branch
                        .with_assumption(label.clone())
                        .with_alternative(Alternative {
                            kind: AlternativeKind::Candidate,
                            choice: i.meta.id.clone(),
                            key: family.into(),
                            index,
                            count: 2,
                            label,
                        }),
                );
            }
        }
        out
    }
}

/// Traffic that reaches a device without a current configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct UnavailableIngress {
    pub meta: Meta,
    /// Absent if the collector has never seen a port of this device.
    pub interface: Option<InterfaceId>,
    pub detail: String,
}

impl NetFunction for UnavailableIngress {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::Ingress);

    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        if self.interface.is_some() {
            vec![ContextAttr::Device, ContextAttr::IngressInterface]
        } else {
            Vec::new()
        }
    }
    fn enters_device(&self) -> bool {
        self.interface.is_some()
    }
    fn ingress_interface(&self) -> Option<&InterfaceId> {
        self.interface.as_ref()
    }
    fn reads(&self) -> Vec<Dependency> {
        self.interface
            .iter()
            .map(|i| Dependency::Interface(self.meta.device.clone(), i.clone()))
            .collect()
    }
    fn successors(&self) -> Vec<FunctionId> {
        Vec::new()
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let entered = self
            .interface
            .as_ref()
            .map(|interface| ctx.enter_device(self.meta.device.clone(), interface.clone()));
        vec![self.meta.unknown(
            input.clone(),
            ReasonCode::NotCollected,
            &self.detail,
            entered.as_ref().unwrap_or(ctx),
            state,
        )]
    }
}

/// Selects the VRF from the ingress interface.
#[derive(Clone, Debug, PartialEq)]
pub struct VrfSelection {
    pub meta: Meta,
    pub by_interface: BTreeMap<InterfaceId, VrfId>,
    /// From the vendor profile: the VRF of an interface with no VRF statement.
    pub default_vrf: Option<VrfId>,
    pub next: FunctionId,
}

impl NetFunction for VrfSelection {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::VrfSelection);

    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::IngressInterface]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Vrf]
    }
    fn reads(&self) -> Vec<Dependency> {
        self.by_interface
            .keys()
            .map(|i| Dependency::Interface(self.meta.device.clone(), i.clone()))
            .collect()
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let Some(iface) = ctx.ingress_interface.known() else {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::UnknownAttribute,
                "ingress interface not known",
                ctx,
                state,
            )];
        };
        let vrf = self.by_interface.get(iface).or(self.default_vrf.as_ref());
        match vrf {
            Some(v) => {
                let mut c = ctx.clone();
                c.vrf = Attr::Known(v.clone());
                vec![self.meta.forward(
                    input.clone(),
                    &self.next,
                    ReasonCode::Classified,
                    format!("interface {iface} in VRF {v}"),
                    c,
                    state,
                )]
            }
            None => vec![self.meta.unknown(
                input.clone(),
                ReasonCode::IncompleteTable,
                format!("no VRF for interface {iface}"),
                ctx,
                state,
            )],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneRole {
    /// The zone of the ingress interface.
    Source,
    /// The zone of the egress interface.
    Destination,
}

/// Finds the firewall zone of an interface.
#[derive(Clone, Debug, PartialEq)]
pub struct ZoneLookup {
    pub meta: Meta,
    pub role: ZoneRole,
    pub by_interface: BTreeMap<InterfaceId, ZoneId>,
    /// From the vendor profile.
    pub unzoned: UnzonedInterface,
    pub next: FunctionId,
}

impl NetFunction for ZoneLookup {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::ZoneLookup);

    fn requires(&self) -> Vec<ContextAttr> {
        match self.role {
            ZoneRole::Source => vec![ContextAttr::IngressInterface],
            ZoneRole::Destination => vec![ContextAttr::EgressInterface],
        }
    }
    fn provides(&self) -> Vec<ContextAttr> {
        match self.role {
            ZoneRole::Source => vec![ContextAttr::SrcZone],
            ZoneRole::Destination => vec![ContextAttr::DstZone],
        }
    }
    fn reads(&self) -> Vec<Dependency> {
        self.by_interface
            .keys()
            .map(|i| Dependency::Interface(self.meta.device.clone(), i.clone()))
            .collect()
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let iface = match self.role {
            ZoneRole::Source => &ctx.ingress_interface,
            ZoneRole::Destination => &ctx.egress_interface,
        };
        let mut c = ctx.clone();
        let slot = match self.role {
            ZoneRole::Source => &mut c.src_zone,
            ZoneRole::Destination => &mut c.dst_zone,
        };
        match iface {
            Attr::Known(i) => match self.by_interface.get(i) {
                Some(z) => {
                    *slot = Attr::Known(z.clone());
                    vec![self.meta.forward(
                        input.clone(),
                        &self.next,
                        ReasonCode::Classified,
                        format!("interface {i} in zone {z}"),
                        c,
                        state,
                    )]
                }
                None => match self.unzoned {
                    UnzonedInterface::Drop => vec![self.meta.drop(
                        input.clone(),
                        ReasonCode::NotInZone,
                        format!("interface {i} in no zone"),
                        ctx,
                        state,
                    )],
                    UnzonedInterface::Unknown => vec![self.meta.unknown(
                        input.clone(),
                        ReasonCode::NotInZone,
                        format!("interface {i} in no zone, not in vendor profile"),
                        ctx,
                        state,
                    )],
                },
            },
            _ => match self.unzoned {
                UnzonedInterface::Drop => vec![self.meta.unknown(
                    input.clone(),
                    ReasonCode::UnknownAttribute,
                    "interface not known, unzoned interfaces drop",
                    ctx,
                    state,
                )],
                UnzonedInterface::Unknown => vec![self.meta.unknown(
                    input.clone(),
                    ReasonCode::UnknownAttribute,
                    "interface not known, unzoned interfaces are unknown",
                    ctx,
                    state,
                )],
            },
        }
    }
}

/// The physical or logical link after an egress interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// The ingress function at the other end. `None` for a link to an
    /// endpoint, where the packets are delivered.
    pub peer: Option<FunctionId>,
    /// The link delay in nanoseconds. `None` if there is no data.
    pub delay_ns: Option<u64>,
    pub provenance: Vec<SourceSpan>,
    /// The physical facts of the link.
    pub facts: Option<crate::layer2::LinkFacts>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressMode {
    /// The neighbour comes from next-hop resolution.
    Routed,
    /// An inline device: the packets always go to the link.
    Transparent,
}

/// Packets leave a device on an interface.
#[derive(Clone, Debug, PartialEq)]
pub struct Egress {
    pub meta: Meta,
    pub interface: InterfaceId,
    pub mode: EgressMode,
    /// The links of the interface. The packets go to each link with a peer
    /// as an alternative of a forwarding choice, in the order of the peers,
    /// for example on a port channel to the 2 switches of a vPC pair.
    pub links: Vec<Link>,
    /// The rewrite of the frames that leave on the link, for example the
    /// source MAC of the interface.
    pub rewrite: Rewrite,
    /// The 802.1Q tag of the frames that leave on the link.
    pub tag: Tag,
    /// Why the interface is an edge of the twin, if it is one. With no
    /// link, the packets of an edge leave the twin; the packets of an
    /// interface that is not an edge, and the packets of a default route
    /// edge with another next hop, are unknown.
    pub exit: Option<ExitMark>,
    /// The layer 3 MTU of the interface in bytes. `None` if it is not
    /// collected.
    pub mtu: Option<u64>,
}

/// Missing or unread evidence for one default gateway. These rows
/// apply only to packets that selected this next hop.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GatewayGap {
    pub detail: String,
    pub spans: Vec<SourceSpan>,
}

impl From<String> for GatewayGap {
    fn from(detail: String) -> Self {
        Self {
            detail,
            spans: Vec::new(),
        }
    }
}

/// Why an interface with no link is an edge of the twin.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExitMark {
    /// An access link to a provider, for example PPPoE.
    AccessLink,
    /// The interface carries a default route to the next hops `gateways`,
    /// which are outside the twin. Only the packets whose next hop is one
    /// of them leave the twin.
    DefaultRoute { gateways: BTreeSet<IpAddr> },
    /// Evidence for a main-table default on this interface. A policy or
    /// another VRF can select the same IP without inheriting that evidence.
    GatewayEvidence {
        vrf: VrfId,
        external: BTreeSet<IpAddr>,
        unavailable: BTreeMap<IpAddr, GatewayGap>,
    },
    /// The owner marks the interface as an edge.
    Owner,
}

impl ExitMark {
    pub fn has_exit(&self) -> bool {
        match self {
            Self::GatewayEvidence { external, .. } => !external.is_empty(),
            Self::DefaultRoute { gateways } => !gateways.is_empty(),
            Self::Owner | Self::AccessLink => true,
        }
    }

    fn text(&self) -> &'static str {
        match self {
            ExitMark::AccessLink => "access link",
            ExitMark::DefaultRoute { .. } | ExitMark::GatewayEvidence { .. } => "default route",
            ExitMark::Owner => "owner mark",
        }
    }

    /// The address family constraint for exit on `next_hop`.
    /// `Some(None)` exits both families, `Some(Some(true))` exits IPv6 only,
    /// `Some(Some(false))` exits IPv4 only, and `None` does not exit.
    fn exit_family(&self, next_hop: &Attr<NextHop>) -> Option<Option<bool>> {
        match self {
            ExitMark::AccessLink | ExitMark::Owner => Some(None),
            ExitMark::DefaultRoute { gateways }
            | ExitMark::GatewayEvidence {
                external: gateways, ..
            } => match next_hop {
                Attr::Known(NextHop::Gateway(g)) if gateways.contains(g) => Some(Some(g.is_ipv6())),
                _ => None,
            },
        }
    }
}

/// What an egress does with the VLAN tags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tag {
    /// The tags stay as they are.
    #[default]
    Keep,
    /// The frames leave without a tag.
    Untagged,
    /// The frames leave with this tag and no inner tag.
    Vlan(VlanTag),
    /// The frames leave with the outer tag and the inner tag.
    Two(VlanTag, VlanTag),
}

impl Egress {
    /// The delay of the one link of the interface. With no link or with 2
    /// or more links, the delay is not known.
    fn link_delay(&self) -> Delay {
        self.delay_of(match self.links.as_slice() {
            [l] => l.delay_ns,
            _ => None,
        })
    }

    fn delay_of(&self, ns: Option<u64>) -> Delay {
        Delay::from_option(ns, DelayGap::Link(self.meta.id.clone()))
    }

    fn to_link(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let mut peered: Vec<(&Link, &FunctionId)> = self
            .links
            .iter()
            .filter_map(|l| l.peer.as_ref().map(|p| (l, p)))
            .collect();
        peered.sort_by(|a, b| a.1.cmp(b.1));
        if peered.is_empty() {
            return self.no_link(input, ctx, state);
        }
        let set = match self.tag {
            Tag::Keep => input.rewrite(&self.rewrite),
            Tag::Untagged => input.rewrite(&self.rewrite).set_vlan(None),
            Tag::Vlan(t) => input
                .rewrite(&self.rewrite)
                .set_vlan(Some(t))
                .clear_inner_vlan(),
            Tag::Two(outer, inner) => {
                crate::circuit::Tags::two(outer, inner).put(&input.rewrite(&self.rewrite))
            }
        };
        let count = u32::try_from(peered.len()).expect("too many links");
        let key = (count > 1).then(|| std::sync::Arc::<str>::from(self.interface.as_str()));
        peered
            .into_iter()
            .enumerate()
            .map(|(i, (l, peer))| {
                let facts = l
                    .facts
                    .as_ref()
                    .map_or(String::new(), |f| format!(", {}", f.text()));
                let mut b = self.meta.forward(
                    set.clone(),
                    peer,
                    ReasonCode::LinkHandOff,
                    format!("leave on {} to {peer}{facts}", self.interface),
                    ctx.clone(),
                    state,
                );
                b.delay = b.delay.add(&self.delay_of(l.delay_ns));
                b.spans = l.provenance.clone();
                if let Some(f) = &l.facts {
                    b.spans.extend(f.spans());
                }
                if let Some(key) = &key {
                    b = b.with_alternative(Alternative {
                        kind: AlternativeKind::Choice,
                        choice: self.meta.id.clone(),
                        key: key.clone(),
                        index: u32::try_from(i).expect("too many links"),
                        count,
                        label: peer.to_string(),
                    });
                }
                b
            })
            .collect()
    }

    /// The packets of an interface with no link: they leave the twin at an
    /// edge, else they are unknown.
    fn no_link(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if let Some(ExitMark::GatewayEvidence { vrf, .. }) = &self.exit
            && ctx.vrf.known() != Some(vrf)
        {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::NoLink,
                format!(
                    "no external handoff on {} outside VRF {vrf}",
                    self.interface
                ),
                ctx,
                state,
            )];
        }
        if let Some(ExitMark::GatewayEvidence { unavailable, .. }) = &self.exit
            && let Attr::Known(NextHop::Gateway(ip)) = &ctx.next_hop
            && let Some(gap) = unavailable.get(ip)
        {
            return vec![
                self.meta
                    .unknown(
                        input.clone(),
                        ReasonCode::NotCollected,
                        format!("gateway {ip} on {}: {}", self.interface, gap.detail),
                        ctx,
                        state,
                    )
                    .with_spans(gap.spans.clone()),
            ];
        }
        match self
            .exit
            .as_ref()
            .and_then(|mark| mark.exit_family(&ctx.next_hop).map(|fam| (mark, fam)))
        {
            Some((mark, None)) => {
                let at = ExitPoint {
                    device: self.meta.device.clone(),
                    interface: self.interface.clone(),
                };
                let detail = format!("exit at {at}, {}", mark.text());
                vec![self.meta.branch(
                    input.clone(),
                    Outcome::Exit(at),
                    Reason::new(ReasonCode::Exited, detail),
                    ctx.clone(),
                    state,
                )]
            }
            Some((mark, Some(v6))) => {
                let prefix: Prefix = if v6 { "::/0" } else { "0.0.0.0/0" }
                    .parse()
                    .expect("valid default prefix");
                let pred = RulePredicate::exact(MatchFields {
                    dst_ip: AddrCond::In(vec![prefix]),
                    ..MatchFields::any()
                });
                let s = input.split(&pred);
                let at = ExitPoint {
                    device: self.meta.device.clone(),
                    interface: self.interface.clone(),
                };
                let detail = format!("exit at {at}, {}", mark.text());
                let mut out = Vec::new();
                push_nonempty(
                    &mut out,
                    self.meta.branch(
                        s.matched,
                        Outcome::Exit(at),
                        Reason::new(ReasonCode::Exited, detail),
                        ctx.clone(),
                        state,
                    ),
                );
                push_nonempty(
                    &mut out,
                    self.meta.unknown(
                        s.unmatched.union(&s.uncertain),
                        ReasonCode::NoLink,
                        format!("no link on interface {}", self.interface),
                        ctx,
                        state,
                    ),
                );
                out
            }
            None => vec![self.meta.unknown(
                input.clone(),
                ReasonCode::NoLink,
                format!("no link on interface {}", self.interface),
                ctx,
                state,
            )],
        }
    }
}

impl NetFunction for Egress {
    fn apply_bounded(
        &self,
        input: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        room: usize,
    ) -> Option<Vec<Branch>> {
        let links = matches!(self.mode, EgressMode::Transparent)
            || matches!(ctx.neighbour, Attr::Known(NeighbourTarget::Link));
        if links
            && self.links.len() > room
            && !input.is_empty()
            && self
                .links
                .iter()
                .filter(|l| l.peer.is_some())
                .nth(room)
                .is_some()
        {
            return None;
        }
        Some(self.apply(input, ctx, state))
    }

    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::Egress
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
        let r = &self.rewrite;
        let tag = self.tag != Tag::Keep;
        [
            (HeaderField::Dscp, r.dscp.is_some()),
            (HeaderField::Ecn, r.ecn.is_some()),
            (HeaderField::L2Priority, tag || r.l2_priority.is_some()),
            (
                HeaderField::InnerL2Priority,
                tag || r.inner_l2_priority.is_some(),
            ),
            (HeaderField::MplsTrafficClass, r.mpls_tc.is_some()),
        ]
        .into_iter()
        .filter_map(|(h, written)| written.then_some(h))
        .collect()
    }

    fn each_span(&self, f: &mut dyn FnMut(&rsim_core::SourceSpan)) {
        for s in &self.meta.provenance {
            f(s);
        }
        for l in &self.links {
            for s in &l.provenance {
                f(s);
            }
            for s in l.facts.iter().flat_map(crate::layer2::LinkFacts::spans) {
                f(&s);
            }
        }
    }

    fn requires(&self) -> Vec<ContextAttr> {
        let mut req = match self.mode {
            EgressMode::Routed => vec![ContextAttr::NeighbourTarget],
            EgressMode::Transparent => Vec::new(),
        };
        if matches!(
            self.exit,
            Some(ExitMark::DefaultRoute { .. } | ExitMark::GatewayEvidence { .. })
        ) {
            req.push(ContextAttr::NextHop);
        }
        if matches!(self.exit, Some(ExitMark::GatewayEvidence { .. })) {
            req.push(ContextAttr::Vrf);
        }
        req
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![Dependency::Interface(
            self.meta.device.clone(),
            self.interface.clone(),
        )]
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut peers: Vec<FunctionId> = self.links.iter().filter_map(|l| l.peer.clone()).collect();
        peers.sort();
        peers
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let mut out = self.leave(input, ctx, state);
        for b in &mut out {
            if matches!(
                b.outcome,
                Outcome::Forward(_) | Outcome::Deliver(_) | Outcome::Exit(_)
            ) {
                if matches!(b.outcome, Outcome::Exit(_)) {
                    b.delay = b.delay.add(&self.link_delay());
                }
                b.delay = b
                    .delay
                    .add(&Delay::unknown(DelayGap::Queueing(self.meta.id.clone())));
                b.mtu = Some(MtuCondition::Link(self.mtu));
            }
        }
        out
    }
}

impl Egress {
    fn leave(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        match self.mode {
            EgressMode::Transparent => self.to_link(input, ctx, state),
            EgressMode::Routed => match &ctx.neighbour {
                Attr::Known(NeighbourTarget::Endpoint(e)) => {
                    let mut b = self.meta.branch(
                        input.clone(),
                        Outcome::Deliver(Destination::Endpoint(e.clone())),
                        Reason::new(
                            ReasonCode::Delivered,
                            format!("deliver to {e} on {}", self.interface),
                        ),
                        ctx.clone(),
                        state,
                    );
                    b.delay = b.delay.add(&self.link_delay());
                    vec![b]
                }
                Attr::Known(NeighbourTarget::Link) => self.to_link(input, ctx, state),
                _ => vec![self.meta.unknown(
                    input.clone(),
                    ReasonCode::UnknownAttribute,
                    "neighbour not known",
                    ctx,
                    state,
                )],
            },
        }
    }
}

/// Packets to an address of the device itself, before the input policy.
/// It sets the destination zone to the zone of the device, if it has one.
#[derive(Clone, Debug, PartialEq)]
pub struct LocalInput {
    pub meta: Meta,
    pub zone: Option<ZoneId>,
    pub next: FunctionId,
}

impl NetFunction for LocalInput {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::ZoneLookup);

    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn optional_reads(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::IngressInterface]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        if self.zone.is_some() {
            vec![ContextAttr::DstZone, ContextAttr::IngressInterface]
        } else {
            Vec::new()
        }
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let mut c = ctx.clone();
        let detail = match &self.zone {
            Some(z) => {
                // An outer packet generated here can route back to local
                // input. Preserve an observed ingress. Without one only
                // rules depending on it need an uncertain match.
                if matches!(c.ingress_interface, Attr::Unset) {
                    c.ingress_interface = Attr::Unknown;
                }
                c.dst_zone = Attr::Known(z.clone());
                format!("to the device, zone {z}")
            }
            None => "to the device".to_string(),
        };
        vec![self.meta.forward(
            input.clone(),
            &self.next,
            ReasonCode::Classified,
            detail,
            c,
            state,
        )]
    }
}

/// Selects the segment of an established WAN return before the ordinary
/// inbound rules or delivery to the device.
#[derive(Clone, Debug, PartialEq)]
pub struct ReturnVrf {
    pub meta: Meta,
    pub commit: FunctionId,
    pub lookups: BTreeMap<VrfId, FunctionId>,
    pub fallback: FunctionId,
}

impl NetFunction for ReturnVrf {
    meta_methods!(FunctionKind::VrfSelection);
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Device]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Vrf]
    }
    fn provides_to(&self, next: &FunctionId) -> Vec<ContextAttr> {
        if self.lookups.values().any(|id| id == next) {
            self.provides()
        } else {
            Vec::new()
        }
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut next = self.lookups.values().cloned().collect::<BTreeSet<_>>();
        next.insert(self.fallback.clone());
        next.into_iter().collect()
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let device = &self.meta.device;
        let mut matches = BTreeMap::<VrfId, PacketSet>::new();
        let mut uncertain = input.empty();
        let mut known = input.empty();
        for (index, session) in state.sessions(device).iter().enumerate() {
            if session.created_by != self.commit {
                continue;
            }
            let split = state.match_session(
                device,
                u32::try_from(index).expect("too many sessions"),
                input,
                rsim_core::SessionDirection::Reply,
                false,
            );
            uncertain = uncertain
                .union(&split.ambiguous)
                .union(&split.uncertain)
                .union(&known.intersect(&split.matched));
            if let Some(vrf) = &session.vrf
                && self.lookups.contains_key(vrf)
            {
                known = known.union(&split.matched);
                if !split.matched.is_empty() {
                    let matched = matches.entry(vrf.clone()).or_insert_with(|| input.empty());
                    *matched = matched.union(&split.matched);
                }
            } else {
                uncertain = uncertain.union(&split.matched);
            }
        }
        let mut out = Vec::new();
        for (vrf, packets) in matches {
            let mut c = ctx.clone();
            c.vrf = Attr::Known(vrf.clone());
            push_nonempty(
                &mut out,
                self.meta.forward(
                    packets.difference(&uncertain),
                    &self.lookups[&vrf],
                    ReasonCode::Classified,
                    format!("return in VRF {vrf}"),
                    c,
                    state,
                ),
            );
        }
        push_nonempty(
            &mut out,
            self.meta.forward(
                input.difference(&known).difference(&uncertain),
                &self.fallback,
                ReasonCode::Passed,
                "no matching return",
                ctx.clone(),
                state,
            ),
        );
        push_nonempty(
            &mut out,
            self.meta.unknown(
                uncertain,
                ReasonCode::MatchUnknown,
                "return binding not known",
                ctx,
                state,
            ),
        );
        out
    }
}

/// Sends the packets that the device sends itself to `local` and the
/// forwarded packets to `forward`, after the route lookup. The packets of
/// the device have no ingress interface in the context. The function reads
/// whether the ingress interface is set and requires no attribute.
#[derive(Clone, Debug, PartialEq)]
pub struct LocalOutput {
    pub meta: Meta,
    pub forward: FunctionId,
    pub local: FunctionId,
}

impl NetFunction for LocalOutput {
    fn optional_reads(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::IngressInterface]
    }
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::ZoneLookup);

    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::IngressInterface]
    }
    fn provides_to(&self, next: &FunctionId) -> Vec<ContextAttr> {
        // Only a known ingress takes the forwarding branch.
        if next == &self.forward && next != &self.local {
            self.provides()
        } else {
            Vec::new()
        }
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.forward.clone(), self.local.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        match &ctx.ingress_interface {
            Attr::Known(i) => vec![self.meta.forward(
                input.clone(),
                &self.forward,
                ReasonCode::Classified,
                format!("forwarded from {i}"),
                ctx.clone(),
                state,
            )],
            Attr::Unset => vec![self.meta.forward(
                input.clone(),
                &self.local,
                ReasonCode::Classified,
                "from the device",
                ctx.clone(),
                state,
            )],
            Attr::Unknown => vec![self.meta.unknown(
                input.clone(),
                ReasonCode::UnknownAttribute,
                "ingress interface not known, origin of the packets not known",
                ctx,
                state,
            )],
        }
    }
}

/// Delivers the packets to the device itself. An encapsulated packet that
/// reaches it is unknown: the device has no decapsulation for it here, and
/// what the inner packet does after a decapsulation is not modelled.
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceDelivery {
    pub meta: Meta,
}

impl NetFunction for DeviceDelivery {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::Egress);

    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        Vec::new()
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let plain = input.decapsulate().plain;
        let encapsulated = input.difference(&plain);
        let wireguard = encapsulated.wireguard();
        let other = encapsulated.difference(&wireguard);
        let dev = &self.meta.device;
        let mut out = Vec::new();
        push_nonempty(
            &mut out,
            self.meta.branch(
                plain,
                Outcome::Deliver(Destination::Device(dev.clone())),
                Reason::new(ReasonCode::Delivered, format!("to {dev}")),
                ctx.clone(),
                state,
            ),
        );
        for (set, what) in [(wireguard, "WireGuard"), (other, "encapsulated")] {
            push_nonempty(
                &mut out,
                self.meta.unknown(
                    set,
                    ReasonCode::UnhandledStanza,
                    format!("{what} packet at {dev}, decapsulation not modelled"),
                    ctx,
                    state,
                ),
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use rsim_core::{Encap, FieldValue, Fragment, Header, PROTO_UDP, SetArena};

    use super::*;

    fn deliver() -> DeviceDelivery {
        DeviceDelivery {
            meta: Meta {
                id: FunctionId::new("r1/deliver"),
                device: rsim_core::DeviceId::new("r1"),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "test".to_string(),
            },
        }
    }

    #[test]
    fn an_encapsulated_packet_at_the_delivery_is_unknown() {
        let arena = SetArena::standalone();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let inner = PacketSet::single(
            &arena,
            &Header::request(ip("192.0.2.10"), ip("192.0.2.200"), PROTO_UDP).with_dst_port(53),
        );
        let src = ip("198.51.100.1");
        let dst = ip("198.51.100.2");
        let mut outer = Header::request(src, dst, PROTO_UDP)
            .with_src_port(51820)
            .with_dst_port(51820);
        outer.dscp = FieldValue::Known(0);
        outer.ecn = FieldValue::Unknown;
        outer.fragment = FieldValue::Known(Fragment::Unfragmented);
        outer.src_mac = FieldValue::Unknown;
        outer.dst_mac = FieldValue::Unknown;
        outer = outer.untagged();
        outer.encap = vec![Encap::Wireguard { src, dst }];
        let plain = PacketSet::single(
            &arena,
            &Header::request(ip("192.0.2.11"), dst, PROTO_UDP).with_dst_port(53),
        );
        let input = inner.encapsulate(&outer).done.union(&plain);
        let out = deliver().apply(&input, &Context::default(), &FlowState::default());
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!(out[0].packets, plain);
        assert!(
            matches!(out[0].outcome, Outcome::Deliver(_)),
            "{:?}",
            out[0].outcome
        );
        assert_eq!(out[1].packets, input.difference(&plain));
        assert_eq!(out[1].outcome, Outcome::Unknown);
        assert_eq!(
            out[1].reason.detail,
            "WireGuard packet at r1, decapsulation not modelled"
        );
    }

    #[test]
    fn an_egress_with_a_tag_sets_its_vlan_and_its_tpid() {
        let tag = VlanTag {
            vlan: 100,
            tpid: 0x9100,
        };
        let f = Egress {
            mtu: None,
            meta: Meta {
                id: FunctionId::new("r1/out/eth0.100"),
                device: rsim_core::DeviceId::new("r1"),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "test".to_string(),
            },
            interface: InterfaceId::new("eth0.100"),
            mode: EgressMode::Transparent,
            links: vec![Link {
                peer: Some(FunctionId::new("sw1/port/1/in")),
                delay_ns: None,
                provenance: Vec::new(),
                facts: None,
            }],
            rewrite: Rewrite::default(),
            tag: Tag::Vlan(tag),
            exit: None,
        };
        let arena = SetArena::standalone();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let input = PacketSet::single(
            &arena,
            &Header::request(ip("192.0.2.10"), ip("198.51.100.1"), PROTO_UDP).with_dst_port(53),
        );
        let out = f.apply(&input, &Context::default(), &FlowState::default());
        assert_eq!(out.len(), 1);
        let w = out[0].packets.witness().unwrap().current;
        assert_eq!(w.vlan, FieldValue::Known(100));
        assert_eq!(w.vlan_tpid, FieldValue::Known(0x9100));
        assert_eq!(out[0].packets, input.set_vlan(Some(tag)));
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("sw1/port/1/in"))
        );
        assert_eq!(out[0].ctx, Context::default());
        for prior in [None, Some(3), Some(7)] {
            let mut h = Header::request(ip("192.0.2.10"), ip("198.51.100.1"), PROTO_UDP)
                .with_dst_port(53)
                .untagged();
            if let Some(priority) = prior {
                h.vlan = FieldValue::Known(10);
                h.vlan_tpid = FieldValue::Known(0x8100);
                h.l2_priority = FieldValue::Known(priority);
            }
            let original = PacketSet::single(&arena, &h);
            h.vlan = FieldValue::Known(100);
            h.vlan_tpid = FieldValue::Known(0x9100);
            h.l2_priority = prior.map_or(FieldValue::Unknown, FieldValue::Known);
            let image = out[0].packets.filter_original(&original);
            assert_eq!(image.project_original(), original);
            assert_eq!(
                image.forget_original(),
                PacketSet::single(&arena, &h).forget_original()
            );
        }
    }

    #[test]
    fn an_egress_with_2_tags_sets_the_outer_and_the_inner_tag() {
        let outer = VlanTag {
            vlan: 100,
            tpid: 0x88a8,
        };
        let inner = VlanTag::dot1q(20);
        let f = Egress {
            mtu: None,
            meta: Meta {
                id: FunctionId::new("r1/out/eth0.100.20"),
                device: rsim_core::DeviceId::new("r1"),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "test".to_string(),
            },
            interface: InterfaceId::new("eth0.100.20"),
            mode: EgressMode::Transparent,
            links: vec![Link {
                peer: Some(FunctionId::new("sw1/port/1/in")),
                delay_ns: None,
                provenance: Vec::new(),
                facts: None,
            }],
            rewrite: Rewrite::default(),
            tag: Tag::Two(outer, inner),
            exit: None,
        };
        let arena = SetArena::standalone();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let input = PacketSet::single(
            &arena,
            &Header::request(ip("192.0.2.10"), ip("198.51.100.1"), PROTO_UDP).with_dst_port(53),
        );
        let out = f.apply(&input, &Context::default(), &FlowState::default());
        assert_eq!(out.len(), 1);
        let w = out[0].packets.witness().unwrap().current;
        assert_eq!(w.vlan, FieldValue::Known(100));
        assert_eq!(w.vlan_tpid, FieldValue::Known(0x88a8));
        assert_eq!(w.inner_vlan, FieldValue::Known(20));
        assert_eq!(w.inner_vlan_tpid, FieldValue::Known(0x8100));
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("sw1/port/1/in"))
        );
        let mut frame =
            Header::request(ip("192.0.2.10"), ip("198.51.100.1"), PROTO_UDP).with_dst_port(53);
        frame.vlan = FieldValue::Known(100);
        frame.vlan_tpid = FieldValue::Known(0x88a8);
        frame.l2_priority = FieldValue::Unknown;
        frame.inner_vlan = FieldValue::Known(20);
        frame.inner_vlan_tpid = FieldValue::Known(0x8100);
        frame.inner_l2_priority = FieldValue::Unknown;
        assert_eq!(out[0].packets.project_original(), input);
        assert_eq!(
            out[0].packets.forget_original(),
            PacketSet::single(&arena, &frame).forget_original()
        );
        let prior = input.push_vlan(15, 0x9100).done;
        let replaced = f.apply(&prior, &Context::default(), &FlowState::new());
        assert_eq!(replaced, out);
    }

    fn egress(mode: EgressMode, peer: Option<&str>, mtu: Option<u64>) -> Egress {
        Egress {
            mtu,
            meta: Meta {
                id: FunctionId::new("r1/out/eth0"),
                device: rsim_core::DeviceId::new("r1"),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "test".to_string(),
            },
            interface: InterfaceId::new("eth0"),
            mode,
            links: peer
                .map(|p| Link {
                    peer: Some(FunctionId::new(p)),
                    delay_ns: None,
                    provenance: Vec::new(),
                    facts: None,
                })
                .into_iter()
                .collect(),
            rewrite: Rewrite::default(),
            tag: Tag::Keep,
            exit: Some(ExitMark::Owner),
        }
    }

    #[test]
    fn each_branch_that_leaves_an_egress_has_the_mtu_of_the_interface() {
        let arena = SetArena::standalone();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let input = PacketSet::single(
            &arena,
            &Header::request(ip("192.0.2.10"), ip("198.51.100.1"), PROTO_UDP).with_dst_port(53),
        );
        let link = egress(EgressMode::Transparent, Some("sw1/port/1/in"), Some(1500));
        let out = link.apply(&input, &Context::default(), &FlowState::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mtu, Some(MtuCondition::Link(Some(1500))));
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("sw1/port/1/in"))
        );
        assert_eq!(out[0].packets, input);
        let exit = egress(EgressMode::Transparent, None, None);
        let out = exit.apply(&input, &Context::default(), &FlowState::default());
        assert!(matches!(out[0].outcome, Outcome::Exit(_)));
        assert_eq!(out[0].mtu, Some(MtuCondition::Link(None)));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].packets, input);
        let routed = egress(EgressMode::Routed, Some("sw1/port/1/in"), Some(9000));
        let out = routed.apply(&input, &Context::default(), &FlowState::default());
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(out[0].mtu, None);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].packets, input);
        assert_eq!(out[0].reason.code, ReasonCode::UnknownAttribute);
    }

    #[test]
    fn local_output_sends_the_packets_with_no_ingress_interface_to_the_local_path() {
        let meta = |id: &str| Meta {
            id: FunctionId::new(id),
            device: rsim_core::DeviceId::new("r1"),
            provenance: Vec::new(),
            processing_delay_ns: None,
            profile: "test".to_string(),
        };
        let f = LocalOutput {
            meta: meta("r1/local-out"),
            forward: FunctionId::new("r1/policy"),
            local: FunctionId::new("r1/policy-out"),
        };
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let input = PacketSet::single(
            &SetArena::standalone(),
            &Header::request(ip("192.0.2.1"), ip("198.51.100.7"), PROTO_UDP).with_dst_port(53),
        );
        let next = |ctx: &Context| {
            let out = f.apply(&input, ctx, &FlowState::default());
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].packets, input);
            out[0].outcome.clone()
        };
        assert_eq!(
            next(&Context::default()),
            Outcome::Forward(FunctionId::new("r1/policy-out"))
        );
        let forwarded = Context {
            ingress_interface: Attr::Known(InterfaceId::new("eth0")),
            ..Context::default()
        };
        assert_eq!(
            next(&forwarded),
            Outcome::Forward(FunctionId::new("r1/policy"))
        );
        let unknown = Context {
            ingress_interface: Attr::Unknown,
            ..Context::default()
        };
        assert_eq!(next(&unknown), Outcome::Unknown);
    }
}
