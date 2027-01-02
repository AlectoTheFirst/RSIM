//! VXLAN encapsulation and decapsulation, and the WireGuard encapsulation.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use rsim_core::{
    AddrCond, AddrField, Attr, Branch, BridgeDomainId, Context, ContextAttr, Dependency,
    Destination, Encap, FieldValue, FlowState, Fragment, FunctionId, FunctionKind, Header,
    HeaderField, InterfaceId, Mac, MatchFields, MtuCondition, NetFunction, NextHop, Outcome,
    PROTO_UDP, PacketSet, PortCond, PortId, Prefix, PrefixTable, Reason, ReasonCode, Rewrite,
    RulePredicate, SourceSpan, TransportId, TriePrefixTable, ValueCond, VrfId, ZoneId,
};

use crate::common::{Meta, push_nonempty};
use crate::profile::Overhead;

/// The identity methods of a tunnel function. A tunnel end writes the
/// marking: the outer header has its own DSCP and ECN.
macro_rules! tunnel_methods {
    ($kind:expr $(, $read:expr)*) => {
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
        fn qos_reads(&self) -> Vec<HeaderField> {
            vec![$($read),*]
        }
        fn qos_writes(&self) -> Vec<HeaderField> {
            HeaderField::QOS.to_vec()
        }
    };
}

/// The segment of a VNI on a device: a VRF for a layer 3 VNI, a bridge
/// domain for a layer 2 VNI.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Segment {
    Vrf(VrfId),
    BridgeDomain(BridgeDomainId),
}

impl std::fmt::Display for Segment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Segment::Vrf(v) => write!(f, "VRF {v}"),
            Segment::BridgeDomain(b) => write!(f, "bridge domain {b}"),
        }
    }
}

/// Where the encapsulation finds the remote tunnel end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TunnelPeer {
    /// The gateway of the next hop that the route lookup selected.
    NextHop,
    /// One fixed peer, for example the tunnel end of a MAC table row.
    Fixed(IpAddr),
}

/// The fields of the outer header that the device sets. Each value is
/// stated; a value that the device calculates for each packet is unknown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OuterFields {
    /// The UDP destination port of the tunnel.
    pub udp_port: u16,
    /// The UDP source port. The device usually calculates it from the inner
    /// header for each packet.
    pub src_port: FieldValue<u16>,
    pub dscp: FieldValue<u8>,
    pub ecn: FieldValue<u8>,
}

impl OuterFields {
    /// The outer header from `src` to `dst` with the network identifier
    /// `vni`. The MAC addresses are unknown until the next-hop resolution of
    /// the underlay; the outer header has no 802.1Q tag.
    pub fn header(&self, src: IpAddr, dst: IpAddr, vni: u32) -> Header {
        let mut h = Header::request(src, dst, PROTO_UDP).with_dst_port(self.udp_port);
        h.src_port = self.src_port;
        h.dscp = self.dscp;
        h.ecn = self.ecn;
        h.fragment = FieldValue::Known(Fragment::Unfragmented);
        h.src_mac = FieldValue::Unknown;
        h.dst_mac = FieldValue::Unknown;
        h = h.untagged();
        h.encap = vec![Encap::Vxlan { src, dst, vni }];
        h
    }
}

/// The router MACs of the inner header of a routed packet to a layer 3 VNI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouterMacs {
    /// The router MAC of the local tunnel end in each VRF, or why it is not
    /// known. A packet of a VRF with no entry or with an error gives
    /// `Unknown`.
    pub local: BTreeMap<VrfId, Result<Mac, String>>,
    /// The router MAC of each peer tunnel end, or why the peer takes no
    /// packet.
    pub peers: BTreeMap<IpAddr, Result<Mac, String>>,
    /// The router MAC of a peer tunnel end in each VRF from the twin, or why
    /// it is not known. A packet to a peer of `twin` takes its MAC from
    /// there, and its branch has the assumption that the peer advertises
    /// that MAC. A VRF with no entry gives `Unknown`.
    pub twin: BTreeMap<IpAddr, BTreeMap<VrfId, Result<Mac, String>>>,
}

/// Operational evidence for one configured VNI. An unresolved status
/// prevents both sending and receiving on that VNI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VniObservation {
    pub spans: Vec<SourceSpan>,
    pub unresolved: Option<String>,
}

/// Puts the packets of a segment into a VXLAN tunnel to a peer tunnel end.
/// The encapsulated packets continue in the VRF of the underlay.
#[derive(Clone, Debug, PartialEq)]
pub struct VxlanEncap {
    pub meta: Meta,
    /// The local tunnel end.
    pub source: IpAddr,
    pub peer: TunnelPeer,
    /// The VNI of each segment.
    pub vnis: BTreeMap<Segment, u32>,
    pub observations: std::sync::Arc<BTreeMap<u32, VniObservation>>,
    pub outer: OuterFields,
    /// The VRF of the underlay.
    pub underlay: VrfId,
    /// The route lookup of the underlay.
    pub next: FunctionId,
    /// The router MACs of the packets of a VRF segment: the inner
    /// destination MAC becomes the router MAC of the peer, and the inner
    /// source MAC the local router MAC. A peer with no router MAC gives
    /// `Unknown`. `None` keeps the inner MACs.
    pub router_macs: Option<RouterMacs>,
    /// The bytes that the encapsulation adds, from the vendor profile.
    pub overhead: Overhead,
}

impl VxlanEncap {
    fn segment(&self, ctx: &Context) -> Option<Segment> {
        let has_bd = self
            .vnis
            .keys()
            .any(|s| matches!(s, Segment::BridgeDomain(_)));
        let has_vrf = self.vnis.keys().any(|s| matches!(s, Segment::Vrf(_)));
        if let Some(b) = ctx.bridge_domain.known() {
            let seg = Segment::BridgeDomain(b.clone());
            if self.vnis.contains_key(&seg) || !has_vrf {
                return Some(seg);
            }
        }
        if let Some(v) = ctx.vrf.known() {
            let seg = Segment::Vrf(v.clone());
            if self.vnis.contains_key(&seg) || !has_bd {
                return Some(seg);
            }
        }
        if has_bd && let Some(b) = ctx.bridge_domain.known() {
            return Some(Segment::BridgeDomain(b.clone()));
        }
        if has_vrf && let Some(v) = ctx.vrf.known() {
            return Some(Segment::Vrf(v.clone()));
        }
        None
    }
}

impl NetFunction for VxlanEncap {
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        for span in self
            .meta
            .provenance
            .iter()
            .chain(self.observations.values().flat_map(|o| &o.spans))
        {
            f(span);
        }
    }
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    tunnel_methods!(FunctionKind::Encapsulation);
    fn requires(&self) -> Vec<ContextAttr> {
        let mut v = Vec::new();
        if !self.vnis.is_empty() && self.vnis.keys().all(|s| matches!(s, Segment::Vrf(_))) {
            v.push(ContextAttr::Vrf);
        } else if !self.vnis.is_empty()
            && self
                .vnis
                .keys()
                .all(|s| matches!(s, Segment::BridgeDomain(_)))
        {
            v.push(ContextAttr::BridgeDomain);
        }
        if self.peer == TunnelPeer::NextHop {
            v.push(ContextAttr::NextHop);
        }
        v
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Device, ContextAttr::Vrf]
    }
    fn clears(&self) -> Vec<ContextAttr> {
        vec![
            ContextAttr::Session,
            ContextAttr::EgressInterface,
            ContextAttr::NextHop,
            ContextAttr::NeighbourTarget,
            ContextAttr::IngressInterface,
            ContextAttr::BridgeDomain,
            ContextAttr::IngressPort,
        ]
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![
            Dependency::RouteTable(self.meta.device.clone(), self.underlay.clone()),
            Dependency::Object(rsim_core::ObjectId::new(format!(
                "{}/vxlan",
                self.meta.device
            ))),
        ]
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let peer = match (&self.peer, &ctx.next_hop) {
            (TunnelPeer::Fixed(p), _) => *p,
            (TunnelPeer::NextHop, Attr::Known(NextHop::Gateway(g))) => *g,
            (TunnelPeer::NextHop, _) => {
                return vec![self.meta.unknown(
                    input.clone(),
                    ReasonCode::UnknownAttribute,
                    "peer tunnel end not known",
                    ctx,
                    state,
                )];
            }
        };
        let Some(segment) = self.segment(ctx) else {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::UnknownAttribute,
                "segment not known",
                ctx,
                state,
            )];
        };
        let Some(&vni) = self.vnis.get(&segment) else {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::IncompleteTable,
                format!("no VNI of {segment}"),
                ctx,
                state,
            )];
        };
        let observation = self.observations.get(&vni);
        if let Some(VniObservation {
            unresolved: Some(why),
            spans,
        }) = observation
        {
            return vec![
                self.meta
                    .unknown(
                        input.clone(),
                        ReasonCode::IncompleteTable,
                        why.clone(),
                        ctx,
                        state,
                    )
                    .with_spans(spans.clone()),
            ];
        }
        if vni > rsim_core::bits::VNI_MAX {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::IncompleteTable,
                format!("VNI {vni} of {segment} above {}", rsim_core::bits::VNI_MAX),
                ctx,
                state,
            )];
        }
        if peer.is_ipv6() != self.source.is_ipv6() {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::IncompleteTable,
                format!(
                    "peer {peer} and source {} in different address families",
                    self.source
                ),
                ctx,
                state,
            )];
        }
        let mut assumption = None;
        let inner = match (&segment, &self.router_macs) {
            (Segment::Vrf(vrf), Some(rm)) => {
                let peer_mac = match (rm.twin.get(&peer), rm.peers.get(&peer)) {
                    (Some(by_vrf), _) => match by_vrf.get(vrf) {
                        Some(Ok(m)) => {
                            assumption = Some(format!("peer {peer} advertises router MAC {m:?}"));
                            *m
                        }
                        Some(Err(why)) => {
                            return vec![self.meta.unknown(
                                input.clone(),
                                ReasonCode::NotCollected,
                                format!("peer {peer}: {why}"),
                                ctx,
                                state,
                            )];
                        }
                        None => {
                            return vec![self.meta.unknown(
                                input.clone(),
                                ReasonCode::NotCollected,
                                format!("router MAC of peer {peer} in VRF {vrf} not known"),
                                ctx,
                                state,
                            )];
                        }
                    },
                    (None, Some(Ok(m))) => *m,
                    (None, Some(Err(why))) => {
                        return vec![self.meta.unknown(
                            input.clone(),
                            ReasonCode::NotCollected,
                            why.clone(),
                            ctx,
                            state,
                        )];
                    }
                    (None, None) => {
                        return vec![self.meta.unknown(
                            input.clone(),
                            ReasonCode::NotCollected,
                            format!("router MAC of peer {peer} not collected"),
                            ctx,
                            state,
                        )];
                    }
                };
                let local_mac = match rm.local.get(vrf) {
                    Some(Ok(m)) => *m,
                    Some(Err(why)) => {
                        return vec![self.meta.unknown(
                            input.clone(),
                            ReasonCode::NotCollected,
                            why.clone(),
                            ctx,
                            state,
                        )];
                    }
                    None => {
                        return vec![self.meta.unknown(
                            input.clone(),
                            ReasonCode::NotCollected,
                            format!("local router MAC in VRF {vrf} not known"),
                            ctx,
                            state,
                        )];
                    }
                };
                input.rewrite(&Rewrite {
                    dst_mac: Some(FieldValue::Known(peer_mac)),
                    src_mac: Some(FieldValue::Known(local_mac)),
                    ..Rewrite::default()
                })
            }
            _ => input.clone(),
        };
        let e = inner.encapsulate(&self.outer.header(self.source, peer, vni));
        let mut c = ctx.clone();
        c.device = Attr::Known(self.meta.device.clone());
        c.vrf = Attr::Known(self.underlay.clone());
        c.session = Attr::Unset;
        c.egress_interface = Attr::Unset;
        c.next_hop = Attr::Unset;
        c.neighbour = Attr::Unset;
        c.ingress_interface = Attr::Unset;
        c.bridge_domain = Attr::Unset;
        c.ingress_port = Attr::Unset;
        let mut out = Vec::new();
        let mut done = self.meta.forward(
            e.done,
            &self.next,
            ReasonCode::Encapsulated,
            format!("VXLAN VNI {vni} from {} to {peer}, {segment}", self.source),
            c,
            &state.overlay(&self.meta.id, &self.underlay, peer, vni),
        );
        if let Some(obs) = observation {
            done.spans.extend_from_slice(&obs.spans);
        }
        push_nonempty(&mut out, {
            let done = done.with_mtu(MtuCondition::Encapsulation(
                self.overhead.bytes(peer.is_ipv6()),
            ));
            match assumption {
                Some(a) => done.with_assumption(a),
                None => done,
            }
        });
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

/// Only the current outer header determines which UDP service receives the packet.
pub(crate) fn udp_listener(
    meta: &Meta,
    port: u16,
    input: PacketSet,
    ctx: &Context,
    state: &FlowState,
    out: &mut Vec<Branch>,
) -> PacketSet {
    if input.is_empty() {
        return input;
    }
    let split = input.split(&RulePredicate::exact(MatchFields {
        protocol: ValueCond::one(PROTO_UDP),
        dst_port: PortCond::one(port),
        ..MatchFields::any()
    }));
    if !split.uncertain.is_empty() {
        out.push(meta.unknown(
            split.uncertain,
            ReasonCode::MatchUnknown,
            format!("the outer packet may match UDP port {port}"),
            ctx,
            state,
        ));
    }
    if !split.unmatched.is_empty() {
        out.push(meta.unknown(
            split.unmatched,
            ReasonCode::UnhandledStanza,
            format!("local handling outside UDP port {port} is unknown"),
            ctx,
            state,
        ));
    }
    split.matched
}

/// Takes the VXLAN packets in the VRF of the underlay to a local tunnel end
/// out of the tunnel. The VNI selects the segment. The other packets are for
/// the device itself.
#[derive(Clone, Debug, PartialEq)]
pub struct VxlanDecap {
    pub meta: Meta,
    /// The VRF of the underlay.
    pub underlay: VrfId,
    /// The addresses of the local tunnel end and the multicast groups of
    /// its VNIs. `None` takes each destination.
    pub local_ends: Option<Vec<IpAddr>>,
    /// The segment and the next function of each VNI.
    pub vnis: BTreeMap<u32, (Segment, FunctionId)>,
    pub observations: std::sync::Arc<BTreeMap<u32, VniObservation>>,
    /// The function that gets the packets with no encapsulation. `None`
    /// delivers them to the device.
    pub plain: Option<FunctionId>,
    /// The port of the tunnel in a bridge domain. A frame out of the tunnel
    /// comes in on it.
    pub port: Option<PortId>,
    /// What happens to the packets of a VNI that is not in `vnis`.
    pub unmatched: Unmatched,
    /// The router MACs that the tunnel end accepts for each VRF segment, or
    /// why they are not known. A decapsulated packet of a VRF segment goes
    /// on only when its inner destination MAC is one of the MACs, and
    /// another MAC drops it. A VRF with no entry or an empty list, and MACs
    /// that are not known give `Unknown`. `None` checks no inner MAC.
    pub router_macs: Option<BTreeMap<VrfId, Result<Vec<Mac>, String>>>,
}

/// What a decapsulation does with the packets of a VNI that it does not
/// have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unmatched {
    Drop,
    /// The packets are `Unknown` with this reason.
    Unknown(String),
    /// The packets go on, still encapsulated, to this function, for
    /// example a decapsulation of the VNIs of another kind.
    Next(FunctionId),
}

impl VxlanDecap {
    fn segment_attrs(&self, segment: &Segment) -> Vec<ContextAttr> {
        match segment {
            Segment::Vrf(_) => vec![ContextAttr::Vrf],
            Segment::BridgeDomain(_) if self.port.is_some() => {
                vec![ContextAttr::BridgeDomain, ContextAttr::IngressPort]
            }
            Segment::BridgeDomain(_) => vec![ContextAttr::BridgeDomain],
        }
    }

    /// True if a branch that keeps the context goes to `next`.
    fn passes_to(&self, next: &FunctionId) -> bool {
        self.plain.as_ref() == Some(next)
            || matches!(&self.unmatched, Unmatched::Next(n) if n == next)
    }

    /// The packets of `inner` whose destination MAC is a router MAC of
    /// `vrf`. The other packets go to `out` as a drop or as `Unknown`.
    /// `None` when no packet goes on.
    fn check_router_mac(
        &self,
        out: &mut Vec<Branch>,
        inner: PacketSet,
        vrf: &VrfId,
        macs: &BTreeMap<VrfId, Result<Vec<Mac>, String>>,
        ctx: &Context,
        state: &FlowState,
    ) -> Option<PacketSet> {
        let list = match macs.get(vrf) {
            Some(Ok(m)) if !m.is_empty() => m,
            Some(Err(why)) => {
                push_nonempty(
                    out,
                    self.meta
                        .unknown(inner, ReasonCode::NotCollected, why.clone(), ctx, state),
                );
                return None;
            }
            Some(Ok(_)) | None => {
                push_nonempty(
                    out,
                    self.meta.unknown(
                        inner,
                        ReasonCode::NotCollected,
                        format!("router MAC of VRF {vrf} not known"),
                        ctx,
                        state,
                    ),
                );
                return None;
            }
        };
        let table: BTreeMap<Mac, ()> = list.iter().map(|m| (*m, ())).collect();
        let p = inner.partition_by_dst_mac(&table);
        let why = match list.as_slice() {
            [mac] => format!("inner destination MAC not the router MAC {mac:?}"),
            _ => format!("inner destination MAC not a router MAC of {list:?}"),
        };
        push_nonempty(
            out,
            self.meta
                .drop(p.unmatched, ReasonCode::Denied, why, ctx, state),
        );
        push_nonempty(
            out,
            self.meta.unknown(
                p.uncertain,
                ReasonCode::UnknownAttribute,
                "inner destination MAC not known",
                ctx,
                state,
            ),
        );
        p.matched
            .into_iter()
            .map(|m| m.2)
            .reduce(|a, b| a.union(&b))
    }
}

impl NetFunction for VxlanDecap {
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        for span in self
            .meta
            .provenance
            .iter()
            .chain(self.observations.values().flat_map(|o| &o.spans))
        {
            f(span);
        }
    }
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    tunnel_methods!(FunctionKind::Decapsulation);
    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Vrf]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        let mut vrf = false;
        let mut bridge = false;
        for (segment, _) in self.vnis.values() {
            match segment {
                Segment::Vrf(_) => vrf = true,
                Segment::BridgeDomain(_) => bridge = true,
            }
            if vrf && bridge {
                break;
            }
        }
        let mut attrs = Vec::new();
        if vrf {
            attrs.push(ContextAttr::Vrf);
        }
        if bridge {
            attrs.push(ContextAttr::BridgeDomain);
            if self.port.is_some() {
                attrs.push(ContextAttr::IngressPort);
            }
        }
        attrs.sort();
        attrs
    }
    fn clears(&self) -> Vec<ContextAttr> {
        vec![
            ContextAttr::Session,
            ContextAttr::EgressInterface,
            ContextAttr::NextHop,
            ContextAttr::NeighbourTarget,
        ]
    }
    /// A branch of a VNI sets the attribute of its segment. The branches of
    /// the packets with no VXLAN encapsulation and of the other VNIs keep the
    /// context.
    fn provides_to(&self, next: &FunctionId) -> Vec<ContextAttr> {
        if self.passes_to(next) {
            return Vec::new();
        }
        let mut segments = self
            .vnis
            .values()
            .filter(|(_, n)| n == next)
            .map(|(s, _)| s);
        let Some(first) = segments.next() else {
            return Vec::new();
        };
        if segments.any(|other| std::mem::discriminant(first) != std::mem::discriminant(other)) {
            return Vec::new();
        }
        self.segment_attrs(first)
    }
    fn provided_by_successor(&self) -> BTreeMap<&FunctionId, Vec<ContextAttr>> {
        let mut indexed = BTreeMap::new();
        for (segment, next) in self.vnis.values() {
            let attrs = indexed.entry(next).or_insert_with(|| {
                if self.passes_to(next) {
                    Vec::new()
                } else {
                    self.segment_attrs(segment)
                }
            });
            if !attrs.is_empty()
                && (attrs[0] == ContextAttr::Vrf) != matches!(segment, Segment::Vrf(_))
            {
                attrs.clear();
            }
        }
        indexed
    }
    fn clears_to(&self, next: &FunctionId) -> Vec<ContextAttr> {
        if self.passes_to(next) {
            Vec::new()
        } else {
            self.clears()
        }
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![
            Dependency::RouteTable(self.meta.device.clone(), self.underlay.clone()),
            Dependency::Object(rsim_core::ObjectId::new(format!(
                "{}/vxlan",
                self.meta.device
            ))),
        ]
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut v: Vec<FunctionId> = self
            .vnis
            .values()
            .map(|(_, n)| n.clone())
            .chain(self.plain.clone())
            .chain(match &self.unmatched {
                Unmatched::Next(n) => Some(n.clone()),
                _ => None,
            })
            .collect();
        v.sort();
        v.dedup();
        v
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let all_vxlan = input.vxlan();
        let mut unclear = PacketSet::empty(input);
        let vxlan = match &ctx.vrf {
            Attr::Known(v) if *v == self.underlay => match &self.local_ends {
                None => all_vxlan.clone(),
                Some(ends) => {
                    let s = all_vxlan.split(&RulePredicate::exact(MatchFields {
                        dst_ip: AddrCond::In(ends.iter().map(|a| Prefix::host(*a)).collect()),
                        ..MatchFields::any()
                    }));
                    unclear = s.uncertain;
                    s.matched
                }
            },
            Attr::Known(_) => PacketSet::empty(input),
            _ => {
                push_nonempty(
                    &mut out,
                    self.meta.unknown(
                        all_vxlan.clone(),
                        ReasonCode::UnknownAttribute,
                        "VRF not known",
                        ctx,
                        state,
                    ),
                );
                PacketSet::empty(input)
            }
        };
        let non_vxlan = match &ctx.vrf {
            Attr::Known(_) => input.difference(&vxlan).difference(&unclear),
            _ => input.difference(&all_vxlan),
        };
        push_nonempty(
            &mut out,
            self.meta.unknown(
                unclear,
                ReasonCode::UnknownAttribute,
                "outer destination address not known",
                ctx,
                state,
            ),
        );
        let vxlan = udp_listener(
            &self.meta,
            crate::profile::VXLAN_UDP_PORT,
            vxlan,
            ctx,
            state,
            &mut out,
        );
        // The VNIs with the same segment and the same next function form one
        // group, in the order of the first VNI of each group.
        let mut vnis = Vec::new();
        let invalid = self
            .vnis
            .keys()
            .next_back()
            .filter(|&&v| v > rsim_core::bits::VNI_MAX);
        let mut targets: Vec<(&Segment, &FunctionId)> = Vec::new();
        let mut ids = BTreeMap::new();
        let keys: Vec<u32> = self
            .vnis
            .range(..=rsim_core::bits::VNI_MAX)
            .map(|(&vni, (segment, next))| {
                vnis.push(vni);
                // An unresolved VNI needs its own outcome even when it
                // would otherwise reach the same segment.
                let pending = self
                    .observations
                    .get(&vni)
                    .is_some_and(|o| o.unresolved.is_some());
                *ids.entry((segment, next, pending.then_some(vni)))
                    .or_insert_with(|| {
                        targets.push((segment, next));
                        u32::try_from(targets.len() - 1).expect("fewer VNIs than u32::MAX")
                    })
            })
            .collect();
        let parts = vxlan.partition_by_vxlan_vni(&vnis, &|i| keys[i]);
        let rest = parts.unmatched;
        for g in parts.groups {
            let (segment, next) = targets[g.key as usize];
            let part = g.packets;
            let evidence = g
                .values
                .iter()
                .filter_map(|&i| self.observations.get(&vnis[i]));
            let spans = evidence
                .clone()
                .flat_map(|o| o.spans.iter().cloned())
                .collect();
            if let Some(why) = evidence.filter_map(|o| o.unresolved.as_ref()).next() {
                push_nonempty(
                    &mut out,
                    self.meta
                        .unknown(part, ReasonCode::IncompleteTable, why.clone(), ctx, state)
                        .with_spans(spans),
                );
                continue;
            }
            if self.passes_to(next) {
                push_nonempty(
                    &mut out,
                    self.meta.unknown(
                        part,
                        ReasonCode::UnhandledStanza,
                        format!(
                            "VXLAN VNI of {segment} with the next function {next} of the packets with no decapsulation"
                        ),
                        ctx,
                        state,
                    ),
                );
                continue;
            }
            let shown = match g.values.as_slice() {
                [i] => format!("VXLAN VNI {}", vnis[*i]),
                v => format!(
                    "VXLAN VNIs {}",
                    v.iter()
                        .map(|i| vnis[*i].to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            };
            let mut c = ctx.clone();
            match segment {
                Segment::Vrf(v) => c.vrf = Attr::Known(v.clone()),
                Segment::BridgeDomain(b) => {
                    c.bridge_domain = Attr::Known(b.clone());
                    if let Some(p) = &self.port {
                        c.ingress_port = Attr::Known(p.clone());
                    }
                }
            }
            c.session = Attr::Unset;
            c.egress_interface = Attr::Unset;
            c.next_hop = Attr::Unset;
            c.neighbour = Attr::Unset;
            let inner = part.decapsulate().done;
            let inner = match (segment, &self.router_macs) {
                (Segment::Vrf(vrf), Some(macs)) => {
                    match self.check_router_mac(&mut out, inner, vrf, macs, &c, state) {
                        Some(ok) => ok,
                        None => continue,
                    }
                }
                _ => inner,
            };
            push_nonempty(
                &mut out,
                self.meta
                    .forward(
                        inner,
                        next,
                        ReasonCode::Decapsulated,
                        format!("{shown}, {segment}"),
                        c,
                        &state.inner(),
                    )
                    .with_spans(spans)
                    .with_mtu(MtuCondition::Decapsulation),
            );
        }
        let other = if let Some(vni) = invalid {
            self.meta.unknown(
                rest,
                ReasonCode::IncompleteTable,
                format!("VNI {vni} above {}", rsim_core::bits::VNI_MAX),
                ctx,
                state,
            )
        } else {
            match &self.unmatched {
                Unmatched::Drop => self.meta.drop(
                    rest,
                    ReasonCode::NoSegment,
                    format!("no VNI of the packets on {}", self.meta.device),
                    ctx,
                    state,
                ),
                Unmatched::Unknown(why) => {
                    self.meta
                        .unknown(rest, ReasonCode::UnhandledStanza, why.clone(), ctx, state)
                }
                Unmatched::Next(next) => self.meta.forward(
                    rest,
                    next,
                    ReasonCode::Passed,
                    "another VNI",
                    ctx.clone(),
                    state,
                ),
            }
        };
        push_nonempty(&mut out, other);
        match &self.plain {
            Some(next) => {
                let refused = non_vxlan.intersect(&all_vxlan);
                push_nonempty(
                    &mut out,
                    self.meta.forward(
                        non_vxlan.difference(&refused),
                        next,
                        ReasonCode::Passed,
                        "no VXLAN encapsulation",
                        ctx.clone(),
                        state,
                    ),
                );
                push_nonempty(
                    &mut out,
                    self.meta.forward(
                        refused,
                        next,
                        ReasonCode::Passed,
                        format!(
                            "VXLAN packets outside the VRF {} or to no tunnel end of {}",
                            self.underlay, self.meta.device
                        ),
                        ctx.clone(),
                        state,
                    ),
                );
            }
            None => {
                let d = non_vxlan.decapsulate();
                let other_encap = non_vxlan.difference(&d.plain);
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

/// A peer of a WireGuard interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireguardPeer {
    pub name: String,
    /// The allowed IPs of the peer.
    pub allowed: Vec<Prefix>,
    /// The address and the UDP port of the endpoint of the peer. `None` for
    /// a peer whose endpoint the device learns at run time.
    pub endpoint: Option<(IpAddr, u16)>,
    /// The source address of the outer header toward the endpoint, or the
    /// reason why it is not known.
    pub source: Result<IpAddr, String>,
    /// The interface whose address is the source.
    pub source_interface: Option<InterfaceId>,
    pub spans: Vec<SourceSpan>,
}

/// A bidirectional UDP binding in the selected snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObservedTransport {
    pub original: [SocketAddr; 2],
    pub reply: [SocketAddr; 2],
    /// Older captures cannot distinguish missing status from an accounting reset.
    pub seen_reply: Option<bool>,
    pub remaining_ms: Option<u64>,
}

impl ObservedTransport {
    fn bind(
        &self,
        state: &FlowState,
        device: &rsim_core::DeviceId,
        session: rsim_core::Session,
    ) -> FlowState {
        let mut next = state.clone();
        let phase = if self.seen_reply == Some(false) {
            rsim_core::SessionPhase::UdpUnreplied
        } else {
            rsim_core::SessionPhase::Tuple
        };
        next.begin_session(device, phase);
        next.with_session(device, session).0
    }
}

/// Puts the packets that a device routes to a WireGuard interface into the
/// tunnel to one peer. The peer is the peer with the longest allowed IP
/// that contains the destination. When more than one peer has that allowed
/// IP, the device gives it to one of them by an order that is not
/// collected, so its packets are unknown. A destination that no allowed IP
/// contains is dropped. The encapsulated packets are packets of
/// the device itself: they continue at the route lookup of the underlay
/// with the source zone of the device, and the inner header stays as the
/// inner level.
#[derive(Clone, Debug, PartialEq)]
pub struct WireguardEncap {
    pub meta: Meta,
    pub interface: InterfaceId,
    peers: Vec<WireguardPeer>,
    observations: BTreeMap<String, Vec<ObservedTransport>>,
    transport_gaps: BTreeSet<String>,
    /// The peers of each allowed IP, by their index in `peers`.
    allowed: TriePrefixTable<PeerOwners>,
    /// The UDP source port of the outer header: the listen port of the
    /// interface. `None` if the device picks it at run time.
    pub listen_port: Option<u16>,
    /// A reason that makes each encapsulated packet `Unknown`, for example
    /// a filter of the packets of the device itself that is not lowered.
    pub unknown: Option<String>,
    /// The source zone of the packets of the device itself.
    pub src_zone: Attr<ZoneId>,
    /// The VRF of the underlay.
    pub underlay: VrfId,
    /// The route lookup of the underlay.
    pub next: FunctionId,
    /// The DSCP of the outer header, from the vendor profile.
    pub dscp: FieldValue<u8>,
    /// The bytes that the encapsulation adds, from the vendor profile.
    pub overhead: Overhead,
}

/// The settings of a WireGuard encapsulation other than its peers.
#[derive(Clone, Debug, PartialEq)]
pub struct WireguardSettings {
    pub dscp: FieldValue<u8>,
    pub overhead: Overhead,
    pub listen_port: Option<u16>,
    pub unknown: Option<String>,
    pub src_zone: Attr<ZoneId>,
    pub underlay: VrfId,
    pub next: FunctionId,
}

impl WireguardEncap {
    pub fn new(
        meta: Meta,
        interface: InterfaceId,
        peers: Vec<WireguardPeer>,
        s: WireguardSettings,
    ) -> Self {
        let allowed = allowed_peers(&peers);
        WireguardEncap {
            meta,
            interface,
            peers,
            observations: BTreeMap::new(),
            transport_gaps: BTreeSet::new(),
            allowed,
            listen_port: s.listen_port,
            unknown: s.unknown,
            src_zone: s.src_zone,
            underlay: s.underlay,
            next: s.next,
            dscp: s.dscp,
            overhead: s.overhead,
        }
    }

    /// Reconcile alternate lists at each possible longest-prefix boundary.
    /// A peer with an unread entry could have a host route anywhere.
    pub fn with_allowed_evidence(
        mut self,
        alternatives: BTreeMap<usize, Vec<Vec<Prefix>>>,
        unread: std::collections::BTreeSet<usize>,
    ) -> Self {
        if alternatives.is_empty() && unread.is_empty() {
            return self;
        }
        let mut keys: std::collections::BTreeSet<_> = self
            .peers
            .iter()
            .flat_map(|p| p.allowed.iter().copied())
            .chain(alternatives.values().flatten().flatten().copied())
            .collect();
        if !unread.is_empty() {
            keys.insert(Prefix::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0));
            keys.insert(Prefix::new(std::net::Ipv6Addr::UNSPECIFIED.into(), 0));
        }
        for key in keys {
            let longest = |list: &Vec<Prefix>| {
                list.iter()
                    .filter(|p| p.len() <= key.len() && p.contains(key.addr()))
                    .map(Prefix::len)
                    .max()
            };
            let mut possible = Vec::new();
            let mut guaranteed = None;
            for (i, peer) in self.peers.iter().enumerate() {
                let (min, mut max) = if let Some(lists) = alternatives.get(&i) {
                    let lengths = lists.iter().map(longest);
                    (lengths.clone().min().flatten(), lengths.max().flatten())
                } else {
                    let len = longest(&peer.allowed);
                    (len, len)
                };
                guaranteed = guaranteed.max(min);
                if unread.contains(&i) {
                    max = Some(if key.is_ipv4() { 32 } else { 128 });
                }
                if let Some(len) = max {
                    possible.push((i, len));
                }
            }
            // A possible winner must at least tie every other peer's
            // shortest guaranteed match, even if it is the only candidate.
            let peers = possible
                .into_iter()
                .filter_map(|(i, len)| (Some(len) >= guaranteed).then_some(i))
                .collect();
            self.allowed.insert(
                key,
                PeerOwners {
                    peers,
                    may_miss: guaranteed.is_none(),
                },
            );
        }
        self
    }

    pub fn admission(&self, vrf: VrfId) -> WireguardAdmission {
        WireguardAdmission {
            vrf,
            peers: self.peers.clone(),
            owners: self.allowed.clone(),
            authenticated: BTreeMap::new(),
        }
    }

    pub fn with_observations(
        mut self,
        observations: BTreeMap<String, Vec<ObservedTransport>>,
    ) -> Self {
        self.observations = observations;
        self
    }

    pub fn with_transport_gaps(mut self, gaps: BTreeSet<String>) -> Self {
        self.transport_gaps = gaps;
        self
    }

    fn observed(
        &self,
        peer: &WireguardPeer,
        local: IpAddr,
        remote: SocketAddr,
        packet: &PacketSet,
        state: &FlowState,
    ) -> Result<Option<FlowState>, &'static str> {
        let Some(port) = self.listen_port else {
            return if self.transport_gaps.contains(&peer.name) {
                Err("WireGuard listen port not known")
            } else {
                Ok(None)
            };
        };
        let rows = self.observations.get(&peer.name).into_iter().flatten();
        if !state.sessions(&self.meta.device).is_empty() {
            return Ok(None);
        }
        let local = SocketAddr::new(local, port);
        let mut matched = None;
        for row in rows {
            if row.remaining_ms == Some(0) {
                continue;
            }
            let (wire, reverse) = if row.original == [local, remote] && row.reply[0] == remote {
                (row.reply[1], false)
            } else if row.reply == [local, remote] && row.original[0] == remote {
                (row.original[1], true)
            } else {
                continue;
            };
            if !reverse && row.seen_reply.is_none() {
                return Err("UDP reply status not known");
            }
            let binding = (wire, reverse, row);
            if matched
                .replace(binding)
                .is_some_and(|(old_wire, old_reverse, old)| {
                    old_wire != wire
                        || old_reverse != reverse
                        || (!reverse && old.seen_reply != row.seen_reply)
                })
            {
                return Err("conflicting observed UDP bindings");
            }
        }
        let Some((wire, reverse, row)) = matched else {
            return if self.transport_gaps.contains(&peer.name) {
                Err("UDP session lookup incomplete")
            } else {
                Ok(None)
            };
        };
        if wire.is_ipv4() != local.is_ipv4() || wire.port() == 0 {
            return Err("invalid observed UDP binding");
        }
        let sent = packet.rewrite(&Rewrite {
            src_ip: Some(FieldValue::Known(wire.ip())),
            src_port: Some(FieldValue::Known(wire.port())),
            ..Rewrite::default()
        });
        let (entry_flow, commit_flow) = if reverse {
            sent.reply().session_binding(&packet.reply())
        } else {
            packet.session_binding(&sent)
        };
        let session = rsim_core::Session {
            entry_flow,
            commit_flow,
            translated: wire != local,
            vrf: Some(self.underlay.clone()),
            ingress_interface: None,
            created_by: self.meta.id.clone(),
        };
        Ok(Some(row.bind(state, &self.meta.device, session)))
    }

    pub fn peers(&self) -> &[WireguardPeer] {
        &self.peers
    }

    fn outer(&self, src: IpAddr, dst: IpAddr, port: u16) -> Header {
        let mut h = Header::request(src, dst, PROTO_UDP).with_dst_port(port);
        h.src_port = self
            .listen_port
            .map_or(FieldValue::Unknown, FieldValue::Known);
        h.dscp = self.dscp;
        h.ecn = FieldValue::Unknown;
        h.fragment = FieldValue::Known(Fragment::Unfragmented);
        h.src_mac = FieldValue::Unknown;
        h.dst_mac = FieldValue::Unknown;
        h = h.untagged();
        h.encap = vec![Encap::Wireguard { src, dst }];
        h
    }

    // The ECN codepoint changes the marking within one transport flow.
    // Keep the correlation with the inner header on the same branch.
    fn encapsulate(set: PacketSet, mut outer: Header) -> rsim_core::Encapsulated {
        let marking = |n| FieldValue::Known(if n == 3 { 2 } else { n });
        match set.ecn() {
            rsim_core::Uniform::Varies => {}
            rsim_core::Uniform::Value(FieldValue::Known(n)) => {
                outer.ecn = marking(n);
                return set.encapsulate(&outer);
            }
            _ => return set.encapsulate(&outer),
        }
        let mut rest = set;
        let mut result = rsim_core::Encapsulated {
            done: rest.empty(),
            nested: rest.empty(),
        };
        for n in 0..=3 {
            let part = rest.split(&RulePredicate::exact(MatchFields {
                ecn: ValueCond::one(n),
                ..MatchFields::any()
            }));
            if !part.matched.is_empty() {
                outer.ecn = marking(n);
                let marked = part.matched.encapsulate(&outer);
                result.done = result.done.union(&marked.done);
                result.nested = result.nested.union(&marked.nested);
            }
            rest = part.unmatched.union(&part.uncertain);
        }
        if !rest.is_empty() {
            outer.ecn = FieldValue::Unknown;
            let unknown = rest.encapsulate(&outer);
            result.done = result.done.union(&unknown.done);
            result.nested = result.nested.union(&unknown.nested);
        }
        result
    }

    fn to_peer(
        &self,
        out: &mut Vec<Branch>,
        peer: &WireguardPeer,
        set: PacketSet,
        ctx: &Context,
        state: &FlowState,
    ) {
        let name = format!("WireGuard {} peer {}", self.interface, peer.name);
        let unknown = |out: &mut Vec<Branch>, set: PacketSet, code: ReasonCode, why: String| {
            let mut b = self
                .meta
                .unknown(set, code, format!("{name}, {why}"), ctx, state);
            b.spans = peer.spans.clone();
            push_nonempty(out, b);
        };
        let Some((dst, port)) = peer.endpoint else {
            unknown(
                out,
                set,
                ReasonCode::IncompleteTable,
                "endpoint not known".to_string(),
            );
            return;
        };
        let src = match &peer.source {
            Ok(s) if s.is_ipv6() == dst.is_ipv6() => *s,
            Ok(s) => {
                let why = format!("source {s} and endpoint {dst} in different address families");
                unknown(out, set, ReasonCode::IncompleteTable, why);
                return;
            }
            Err(why) => {
                unknown(out, set, ReasonCode::IncompleteTable, why.clone());
                return;
            }
        };
        let e = Self::encapsulate(set, self.outer(src, dst, port));
        let mut detail = format!(
            "{name}, endpoint {dst} port {port}, source {src}, VRF {}",
            self.underlay
        );
        match &self.unknown {
            Some(why) => unknown(
                out,
                e.done,
                ReasonCode::UnhandledStanza,
                format!("endpoint {dst} port {port}, source {src}, {why}"),
            ),
            None => {
                let mut c = ctx.clone();
                c.device = Attr::Known(self.meta.device.clone());
                c.ingress_interface = Attr::Unset;
                c.vrf = Attr::Known(self.underlay.clone());
                c.src_zone = self.src_zone.clone();
                c.dst_zone = Attr::Unset;
                c.session = Attr::Unknown;
                let transport = state.transport(TransportId {
                    device: self.meta.device.clone(),
                    vrf: self.underlay.clone(),
                    interface: self.interface.clone(),
                    peer: peer.name.clone(),
                });
                let transport =
                    match self.observed(peer, src, SocketAddr::new(dst, port), &e.done, &transport)
                    {
                        Ok(Some(bound)) => {
                            detail.push_str(", observed UDP binding");
                            bound
                        }
                        Ok(None) => transport,
                        Err(why) => {
                            unknown(out, e.done, ReasonCode::MatchUnknown, why.to_owned());
                            push_nonempty(
                                out,
                                self.meta.unknown(
                                    e.nested,
                                    ReasonCode::Nested,
                                    "packets already encapsulated",
                                    ctx,
                                    state,
                                ),
                            );
                            return;
                        }
                    };
                c.egress_interface = Attr::Unset;
                c.next_hop = Attr::Unset;
                c.neighbour = Attr::Unset;
                c.ingress_port = Attr::Unset;
                c.bridge_domain = Attr::Unset;
                let mut b = self.meta.forward(
                    e.done,
                    &self.next,
                    ReasonCode::Encapsulated,
                    detail,
                    c,
                    &transport,
                );
                b.spans = peer.spans.clone();
                b.mtu = Some(MtuCondition::Encapsulation(
                    self.overhead.bytes(dst.is_ipv6()),
                ));
                push_nonempty(out, b);
            }
        }
        push_nonempty(
            out,
            self.meta.unknown(
                e.nested,
                ReasonCode::Nested,
                "packets already encapsulated",
                ctx,
                state,
            ),
        );
    }
}

impl NetFunction for WireguardEncap {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    tunnel_methods!(FunctionKind::Encapsulation, HeaderField::Ecn);
    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    /// The source zone is provided when `src_zone` is set, and cleared
    /// otherwise.
    fn provides(&self) -> Vec<ContextAttr> {
        let mut v = vec![ContextAttr::Device, ContextAttr::Vrf, ContextAttr::Session];
        if self.src_zone.is_set() {
            v.push(ContextAttr::SrcZone);
        }
        v
    }
    fn clears(&self) -> Vec<ContextAttr> {
        let mut v = vec![
            ContextAttr::IngressInterface,
            ContextAttr::DstZone,
            ContextAttr::EgressInterface,
            ContextAttr::NextHop,
            ContextAttr::NeighbourTarget,
            ContextAttr::IngressPort,
            ContextAttr::BridgeDomain,
        ];
        if !self.src_zone.is_set() {
            v.push(ContextAttr::SrcZone);
        }
        v
    }
    fn reads(&self) -> Vec<Dependency> {
        let dev = &self.meta.device;
        let mut ifaces: Vec<&InterfaceId> = std::iter::once(&self.interface)
            .chain(
                self.peers
                    .iter()
                    .filter_map(|p| p.source_interface.as_ref()),
            )
            .collect();
        ifaces.sort();
        ifaces.dedup();
        ifaces
            .into_iter()
            .map(|i| Dependency::Interface(dev.clone(), i.clone()))
            .chain([
                Dependency::RouteTable(dev.clone(), self.underlay.clone()),
                Dependency::Object(rsim_core::ObjectId::new(format!(
                    "{dev}:wireguard:{}",
                    self.interface
                ))),
                Dependency::VendorProfile(self.meta.profile.clone()),
            ])
            .collect()
    }
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        for s in self
            .meta
            .provenance
            .iter()
            .chain(self.peers.iter().flat_map(|p| p.spans.iter()))
        {
            f(s);
        }
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let part = input.partition_by_prefix(AddrField::Dst, &self.allowed);
        let mut by_peer: BTreeMap<usize, PacketSet> = BTreeMap::new();
        let mut out = Vec::new();
        for (prefix, owners, set) in part.matched {
            let Some(i) = owners.unique() else {
                let mut b = self.meta.unknown(
                    set,
                    ReasonCode::AmbiguousOwner,
                    if owners.may_miss {
                        format!("WireGuard allowed IPs uncertain for {prefix}")
                    } else {
                        format!("more than one WireGuard peer allows {prefix}")
                    },
                    ctx,
                    state,
                );
                b.spans = owners
                    .peers
                    .iter()
                    .flat_map(|&i| self.peers[i].spans.iter().cloned())
                    .collect();
                push_nonempty(&mut out, b);
                continue;
            };
            let s = match by_peer.remove(&i) {
                Some(s) => s.union(&set),
                None => set,
            };
            by_peer.insert(i, s);
        }
        for (i, set) in by_peer {
            self.to_peer(&mut out, &self.peers[i], set, ctx, state);
        }
        push_nonempty(
            &mut out,
            self.meta.drop(
                part.unmatched,
                ReasonCode::NoRoute,
                format!(
                    "no WireGuard peer of {} allows the destination",
                    self.interface
                ),
                ctx,
                state,
            ),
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
        out
    }
}

#[derive(Clone, Debug, PartialEq)]
struct PeerOwners {
    peers: Vec<usize>,
    may_miss: bool,
}

impl PeerOwners {
    fn unique(&self) -> Option<usize> {
        match self.peers.as_slice() {
            [i] if !self.may_miss => Some(*i),
            _ => None,
        }
    }
}

fn allowed_peers(peers: &[WireguardPeer]) -> TriePrefixTable<PeerOwners> {
    let mut by_prefix: BTreeMap<Prefix, Vec<usize>> = BTreeMap::new();
    for (i, p) in peers.iter().enumerate() {
        for a in &p.allowed {
            let v = by_prefix.entry(*a).or_default();
            if !v.contains(&i) {
                v.push(i);
            }
        }
    }
    let mut allowed = TriePrefixTable::new();
    for (a, v) in by_prefix {
        allowed.insert(
            a,
            PeerOwners {
                peers: v,
                may_miss: false,
            },
        );
    }
    allowed
}

type IncomingBindings =
    BTreeMap<(VrfId, [SocketAddr; 2]), BTreeMap<ObservedTransport, Vec<SourceSpan>>>;

/// Observed incoming UDP tuples are available before the input filter.
/// Each binding belongs to the receiver, independently of the sender's session.
#[derive(Clone, Debug, PartialEq)]
pub struct WireguardLookup {
    lookup: crate::SessionLookup,
    incoming: IncomingBindings,
}

impl WireguardLookup {
    pub fn new(lookup: &crate::SessionLookup, tunnels: &[WireguardEncap]) -> Option<Self> {
        let mut result = Self {
            lookup: lookup.clone(),
            incoming: BTreeMap::new(),
        };
        for tunnel in tunnels {
            let Some(port) = tunnel.listen_port else {
                continue;
            };
            for peer in &tunnel.peers {
                let (Some((ip, remote_port)), Some(rows)) =
                    (peer.endpoint, tunnel.observations.get(&peer.name))
                else {
                    continue;
                };
                let remote = SocketAddr::new(ip, remote_port);
                for row in rows {
                    if row.remaining_ms == Some(0) {
                        continue;
                    }
                    let tuple = if row.original[0] == remote
                        && row.reply[1] == remote
                        && row.reply[0].port() == port
                    {
                        row.original
                    } else if row.reply[0] == remote
                        && row.original[1] == remote
                        && row.original[0].port() == port
                    {
                        row.reply
                    } else {
                        continue;
                    };
                    result
                        .incoming
                        .entry((tunnel.underlay.clone(), tuple))
                        .or_default()
                        .entry(*row)
                        .or_default()
                        .extend(peer.spans.iter().cloned());
                }
            }
        }
        (!result.incoming.is_empty()).then_some(result)
    }
}

impl NetFunction for WireguardLookup {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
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
    fn requires(&self) -> Vec<ContextAttr> {
        self.lookup.requires()
    }
    fn optional_reads(&self) -> Vec<ContextAttr> {
        self.lookup.optional_reads()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        self.lookup.provides()
    }
    fn reads(&self) -> Vec<Dependency> {
        self.lookup.reads()
    }
    fn successors(&self) -> Vec<FunctionId> {
        self.lookup.successors()
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        self.lookup.qos_reads()
    }
    fn qos_writes(&self) -> Vec<HeaderField> {
        self.lookup.qos_writes()
    }
    fn provenance(&self) -> &[SourceSpan] {
        self.lookup.provenance()
    }
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        self.lookup.each_span(f);
        for rows in self.incoming.values() {
            for span in rows.values().flatten() {
                f(span);
            }
        }
    }

    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let meta = &self.lookup.meta;
        if !state.is_transport() || !state.sessions(&meta.device).is_empty() {
            return self.lookup.apply(input, ctx, state);
        }
        let mut rest = input.clone();
        let mut outer = input.wireguard();
        let mut out = Vec::new();
        for ((vrf, [source, dest]), rows) in &self.incoming {
            if outer.is_empty() {
                break;
            }
            if ctx.vrf.known() != Some(vrf) {
                continue;
            }
            let split = outer.split(&RulePredicate::exact(MatchFields {
                src_ip: AddrCond::In(vec![Prefix::host(source.ip())]),
                dst_ip: AddrCond::In(vec![Prefix::host(dest.ip())]),
                src_port: PortCond::one(source.port()),
                dst_port: PortCond::one(dest.port()),
                protocol: ValueCond::one(PROTO_UDP),
                ..MatchFields::any()
            }));
            outer = split.unmatched;
            if !split.uncertain.is_empty() {
                rest = rest.difference(&split.uncertain);
                out.push(meta.unknown(
                    split.uncertain,
                    ReasonCode::MatchUnknown,
                    "incoming UDP binding uncertain",
                    ctx,
                    state,
                ));
            }
            if split.matched.is_empty() {
                continue;
            }
            rest = rest.difference(&split.matched);
            if rows.len() != 1 {
                out.push(
                    meta.unknown(
                        split.matched,
                        ReasonCode::MatchUnknown,
                        "conflicting incoming UDP bindings",
                        ctx,
                        state,
                    )
                    .with_spans(rows.values().flatten().cloned().collect()),
                );
                continue;
            }
            let (row, spans) = rows.first_key_value().expect("observed binding");
            let tuple = |[src, dst]: [SocketAddr; 2]| {
                split.matched.rewrite(&Rewrite {
                    src_ip: Some(FieldValue::Known(src.ip())),
                    dst_ip: Some(FieldValue::Known(dst.ip())),
                    src_port: Some(FieldValue::Known(src.port())),
                    dst_port: Some(FieldValue::Known(dst.port())),
                    ..Rewrite::default()
                })
            };
            let sent = [row.reply[1], row.reply[0]];
            let (entry_flow, commit_flow) = tuple(row.original).session_binding(&tuple(sent));
            if row.original == [*source, *dest] && row.seen_reply.is_none() {
                out.push(
                    meta.unknown(
                        split.matched,
                        ReasonCode::MatchUnknown,
                        "UDP reply status not known",
                        ctx,
                        state,
                    )
                    .with_spans(spans.clone()),
                );
                continue;
            }
            let bound = row.bind(
                state,
                &meta.device,
                rsim_core::Session {
                    entry_flow,
                    commit_flow,
                    translated: row.original != sent,
                    vrf: Some(vrf.clone()),
                    ingress_interface: None,
                    created_by: meta.id.clone(),
                },
            );
            out.extend(
                self.lookup
                    .apply(&split.matched, ctx, &bound)
                    .into_iter()
                    .map(|b| b.with_spans(spans.clone())),
            );
        }
        out.extend(self.lookup.apply(&rest, ctx, state));
        out
    }
}

/// A receiving interface uses the same prefix selection as encapsulation.
#[derive(Clone, Debug, PartialEq)]
pub struct WireguardAdmission {
    authenticated: BTreeMap<TransportId, String>,
    vrf: VrfId,
    peers: Vec<WireguardPeer>,
    owners: TriePrefixTable<PeerOwners>,
}

impl WireguardAdmission {
    pub fn new(vrf: VrfId, peers: Vec<WireguardPeer>) -> Self {
        Self {
            authenticated: BTreeMap::new(),
            vrf,
            owners: allowed_peers(&peers),
            peers,
        }
    }

    /// An independent two-ended association maps the sender's transport
    /// identity to a peer on this interface. NAT and roaming preserve it.
    pub fn authenticate(&mut self, sender: TransportId, peer: impl Into<String>) {
        self.authenticated.insert(sender, peer.into());
    }

    /// A socket can corroborate an otherwise unique sender. A mismatch
    /// leaves transport unresolved and cannot exclude a roaming peer.
    fn sender_groups(&self, outer: PacketSet) -> Vec<(PacketSet, bool)> {
        let [peer] = self.peers.as_slice() else {
            return vec![(outer, false)];
        };
        let Some((addr, port)) = peer.endpoint else {
            return vec![(outer, false)];
        };
        let split = outer.split(&RulePredicate::exact(MatchFields {
            src_ip: AddrCond::In(vec![Prefix::host(addr)]),
            src_port: PortCond::one(port),
            ..MatchFields::any()
        }));
        [
            (split.matched, true),
            (split.unmatched.union(&split.uncertain), false),
        ]
        .into_iter()
        .filter(|(p, _)| !p.is_empty())
        .collect()
    }

    fn check<A>(
        &self,
        meta: &Meta,
        iface: &WireguardDecapInterface<A>,
        outer: PacketSet,
        ctx: &Context,
        state: &FlowState,
        out: &mut Vec<Branch>,
    ) {
        let sender = state.wireguard_sender();
        let authenticated = sender.and_then(|id| self.authenticated.get(id));
        let groups = if authenticated.is_some() {
            vec![(outer, true)]
        } else {
            self.sender_groups(outer)
        };
        for (packets, corroborated) in groups {
            let inner = packets.decapsulate().done;
            let part = inner.partition_by_prefix(AddrField::Src, &self.owners);
            let name = format!("WireGuard {}", iface.interface);
            for (prefix, owners, set) in part.matched {
                let branch = if authenticated.is_none() && (!corroborated || sender.is_none()) {
                    meta.unknown(
                        set,
                        ReasonCode::IncompleteTable,
                        format!("{name}, sending peer identity not known"),
                        ctx,
                        state,
                    )
                } else if authenticated
                    .is_some_and(|id| !owners.peers.iter().any(|&i| self.peers[i].name == *id))
                {
                    meta.drop(
                        set,
                        ReasonCode::Denied,
                        format!("{name}, sending peer does not own {prefix}"),
                        ctx,
                        state,
                    )
                } else if owners.unique().is_none() {
                    meta.unknown(
                        set,
                        ReasonCode::AmbiguousOwner,
                        format!("{name}, sending peer or owner of {prefix} ambiguous"),
                        ctx,
                        state,
                    )
                } else {
                    let peer = &self.peers[owners.peers[0]];
                    let receiver = TransportId {
                        device: meta.device.clone(),
                        interface: iface.interface.clone(),
                        vrf: self.vrf.clone(),
                        peer: peer.name.clone(),
                    };
                    meta.forward(
                        set,
                        &iface.next,
                        ReasonCode::Decapsulated,
                        format!("decapsulated {name} peer {}, source in {prefix}", peer.name),
                        ctx.clone(),
                        &state.inner_at(receiver),
                    )
                    .with_mtu(MtuCondition::Decapsulation)
                };
                push_nonempty(out, branch.with_spans(iface.spans.clone()));
            }
            push_nonempty(
                out,
                meta.drop(
                    part.unmatched,
                    ReasonCode::Denied,
                    format!("{name}, inner source not in allowed-ips"),
                    ctx,
                    state,
                )
                .with_spans(iface.spans.clone()),
            );
            push_nonempty(
                out,
                meta.unknown(
                    part.uncertain,
                    ReasonCode::MatchUnknown,
                    format!("{name}, inner source not known"),
                    ctx,
                    state,
                )
                .with_spans(iface.spans.clone()),
            );
        }
    }
}

trait Admission {
    fn prefixes(&self) -> Vec<Prefix>;
    fn association(&self) -> Option<&WireguardAdmission>;
}

impl Admission for Vec<Prefix> {
    fn prefixes(&self) -> Vec<Prefix> {
        self.clone()
    }
    fn association(&self) -> Option<&WireguardAdmission> {
        None
    }
}

impl Admission for WireguardAdmission {
    fn prefixes(&self) -> Vec<Prefix> {
        Vec::new()
    }
    fn association(&self) -> Option<&WireguardAdmission> {
        Some(self)
    }
}

/// One WireGuard interface accepting encrypted UDP packets on `listen_port`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireguardDecapInterface<A = Vec<Prefix>> {
    pub interface: InterfaceId,
    pub listen_port: u16,
    /// Peer associations or a single set of allowed source prefixes.
    pub allowed: A,
    /// Ingress function of the WireGuard interface (for example `<dev>/in/wg0`).
    pub next: FunctionId,
    pub spans: Vec<SourceSpan>,
}

/// Decapsulates WireGuard UDP packets arriving at a device's listen port and
/// hands the decrypted inner packets to the WireGuard interface's ingress
/// function after checking inner source addresses against peer `allowed-ips`.
/// Plain packets are delivered to the device (when `plain` is `None`) or
/// forwarded to `plain`.
#[derive(Clone, Debug, PartialEq)]
pub struct WireguardDecap<A = Vec<Prefix>> {
    pub meta: Meta,
    pub interfaces: Vec<WireguardDecapInterface<A>>,
    pub plain: Option<FunctionId>,
}

impl WireguardDecap<WireguardAdmission> {
    /// Outer sender groups that the receiver distinguishes before removing
    /// the transport. Each group can still contain many allocated addresses.
    pub fn sender_partitions(&self, input: &PacketSet) -> Vec<PacketSet> {
        let mut out = Vec::new();
        let wg = input.wireguard();
        for iface in &self.interfaces {
            if self
                .interfaces
                .iter()
                .filter(|other| other.listen_port == iface.listen_port)
                .nth(1)
                .is_some()
            {
                continue;
            }
            let port = RulePredicate::exact(MatchFields {
                protocol: ValueCond::one(PROTO_UDP),
                dst_port: PortCond::one(iface.listen_port),
                ..MatchFields::any()
            });
            let outer = wg.split(&port).matched;
            if !outer.is_empty() {
                for (group, _) in iface.allowed.sender_groups(outer) {
                    out.push(group);
                }
            }
        }
        out
    }
}

impl<A: Admission + std::fmt::Debug + PartialEq + Send + Sync + 'static> NetFunction
    for WireguardDecap<A>
{
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    tunnel_methods!(FunctionKind::Decapsulation);
    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        let dev = &self.meta.device;
        self.interfaces
            .iter()
            .flat_map(|i| {
                [
                    Dependency::Interface(dev.clone(), i.interface.clone()),
                    Dependency::Object(rsim_core::ObjectId::new(format!(
                        "{dev}:wireguard:{}",
                        i.interface
                    ))),
                ]
            })
            .collect()
    }
    fn clears(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Session]
    }
    fn clears_to(&self, next: &FunctionId) -> Vec<ContextAttr> {
        if self.plain.as_ref() == Some(next) {
            Vec::new()
        } else {
            self.clears()
        }
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut v: Vec<FunctionId> = self
            .interfaces
            .iter()
            .map(|i| i.next.clone())
            .chain(self.plain.clone())
            .collect();
        v.sort();
        v.dedup();
        v
    }
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        for s in &self.meta.provenance {
            f(s);
        }
        for i in &self.interfaces {
            for s in &i.spans {
                f(s);
            }
        }
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let plain = input.decapsulate().plain;
        let encapsulated = input.difference(&plain);
        let mut wg_rest = encapsulated.wireguard();
        let other = encapsulated.difference(&wg_rest);
        let dev = &self.meta.device;
        let mut out = Vec::new();
        if !plain.is_empty() {
            let b = match &self.plain {
                Some(next) => self.meta.forward(
                    plain,
                    next,
                    ReasonCode::Passed,
                    "not a WireGuard packet",
                    ctx.clone(),
                    state,
                ),
                None => self.meta.branch(
                    plain,
                    Outcome::Deliver(Destination::Device(dev.clone())),
                    Reason::new(ReasonCode::Delivered, format!("to {dev}")),
                    ctx.clone(),
                    state,
                ),
            };
            push_nonempty(&mut out, b);
        }
        for iface in &self.interfaces {
            if wg_rest.is_empty() {
                break;
            }
            let port_pred = RulePredicate::exact(MatchFields {
                protocol: ValueCond::one(PROTO_UDP),
                dst_port: PortCond::one(iface.listen_port),
                ..MatchFields::any()
            });
            let split = wg_rest.split(&port_pred);
            wg_rest = split.unmatched;
            push_nonempty(
                &mut out,
                self.meta
                    .unknown(
                        split.uncertain,
                        ReasonCode::MatchUnknown,
                        format!(
                            "WireGuard {}: outer destination port not known",
                            iface.interface
                        ),
                        ctx,
                        state,
                    )
                    .with_spans(iface.spans.clone()),
            );
            if split.matched.is_empty() {
                continue;
            }
            if self
                .interfaces
                .iter()
                .filter(|other| other.listen_port == iface.listen_port)
                .nth(1)
                .is_some()
            {
                push_nonempty(
                    &mut out,
                    self.meta
                        .unknown(
                            split.matched,
                            ReasonCode::AmbiguousOwner,
                            format!(
                                "multiple WireGuard interfaces listen on UDP port {}",
                                iface.listen_port
                            ),
                            ctx,
                            state,
                        )
                        .with_spans(iface.spans.clone()),
                );
                continue;
            }
            let mut inner_ctx = ctx.clone();
            inner_ctx.session = Attr::Unset;
            if let Some(admission) = iface.allowed.association() {
                admission.check(
                    &self.meta,
                    iface,
                    split.matched,
                    &inner_ctx,
                    state,
                    &mut out,
                );
                continue;
            }
            let inner = split.matched.decapsulate().done;
            let allowed_pred = RulePredicate::exact(MatchFields {
                src_ip: AddrCond::In(iface.allowed.prefixes()),
                ..MatchFields::any()
            });
            let rpf = inner.split(&allowed_pred);
            push_nonempty(
                &mut out,
                self.meta
                    .forward(
                        rpf.matched,
                        &iface.next,
                        ReasonCode::Passed,
                        format!(
                            "decapsulated WireGuard on {} port {}",
                            iface.interface, iface.listen_port
                        ),
                        inner_ctx,
                        &state.inner(),
                    )
                    .with_mtu(MtuCondition::Decapsulation)
                    .with_spans(iface.spans.clone()),
            );
            push_nonempty(
                &mut out,
                self.meta
                    .drop(
                        rpf.unmatched,
                        ReasonCode::Denied,
                        format!(
                            "WireGuard {}: inner source not in allowed-ips",
                            iface.interface
                        ),
                        ctx,
                        state,
                    )
                    .with_spans(iface.spans.clone()),
            );
            push_nonempty(
                &mut out,
                self.meta
                    .unknown(
                        rpf.uncertain,
                        ReasonCode::MatchUnknown,
                        format!(
                            "WireGuard {}: inner source address not known",
                            iface.interface
                        ),
                        ctx,
                        state,
                    )
                    .with_spans(iface.spans.clone()),
            );
        }
        for (set, what) in [(wg_rest, "WireGuard"), (other, "encapsulated")] {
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
    use rsim_core::{DeviceId, SetArena};

    use super::*;

    const TENANT: &str = "RED";
    const LOCAL: &str = "00:00:5e:00:53:71";
    const PEER: &str = "00:00:5e:00:53:72";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn mac(s: &str) -> Mac {
        s.parse().unwrap()
    }

    fn meta(id: &str) -> Meta {
        Meta {
            id: FunctionId::new(id),
            device: "leaf1".into(),
            provenance: Vec::new(),
            processing_delay_ns: None,
            profile: "test".into(),
        }
    }

    fn encap(peers: &[(&str, &str)]) -> VxlanEncap {
        VxlanEncap {
            observations: Default::default(),
            meta: meta("leaf1/vxlan/encap-l3"),
            source: ip("192.0.2.1"),
            peer: TunnelPeer::Fixed(ip("192.0.2.2")),
            vnis: BTreeMap::from([(Segment::Vrf(VrfId::new(TENANT)), 50001)]),
            outer: OuterFields {
                udp_port: 4789,
                src_port: FieldValue::Unknown,
                dscp: FieldValue::Unknown,
                ecn: FieldValue::Unknown,
            },
            underlay: VrfId::new("default"),
            next: FunctionId::new("leaf1/vxlan/route"),
            overhead: Overhead::default(),
            router_macs: Some(RouterMacs {
                local: BTreeMap::from([(VrfId::new(TENANT), Ok(mac(LOCAL)))]),
                peers: peers.iter().map(|(a, m)| (ip(a), Ok(mac(m)))).collect(),
                twin: BTreeMap::new(),
            }),
        }
    }

    /// The encapsulation with the collected router MAC `PEER` of the peer
    /// and the router MAC `twin` of the peer from the twin.
    fn encap_twin(twin: Result<&str, &str>) -> VxlanEncap {
        let mut e = encap(&[("192.0.2.2", PEER)]);
        if let Some(rm) = e.router_macs.as_mut() {
            rm.twin = BTreeMap::from([(
                ip("192.0.2.2"),
                BTreeMap::from([(VrfId::new(TENANT), twin.map(mac).map_err(str::to_string))]),
            )]);
        }
        e
    }

    fn decap(rmac: Result<&str, &str>) -> VxlanDecap {
        VxlanDecap {
            observations: Default::default(),
            meta: meta("leaf2/vxlan-decap"),
            underlay: VrfId::new("default"),
            local_ends: Some(vec![ip("192.0.2.2")]),
            vnis: BTreeMap::from([(
                50001,
                (
                    Segment::Vrf(VrfId::new(TENANT)),
                    FunctionId::new("leaf2/in/Vlan3001"),
                ),
            )]),
            plain: None,
            port: None,
            unmatched: Unmatched::Drop,
            router_macs: Some(BTreeMap::from([(
                VrfId::new(TENANT),
                rmac.map(|m| vec![mac(m)]).map_err(str::to_string),
            )])),
        }
    }

    #[test]
    fn a_successor_index_keeps_common_segment_attributes_and_pass_through_edges() {
        let mut d = decap(Ok(PEER));
        d.vnis.clear();
        d.port = Some("vxlan".into());
        for v in 0..1024u32 {
            let next = FunctionId::new(format!("leaf2/{v}"));
            d.vnis.insert(v, (Segment::Vrf("red".into()), next.clone()));
            d.vnis.insert(v + 1024, (Segment::Vrf("blue".into()), next));
        }
        d.vnis
            .insert(2048, (Segment::BridgeDomain("bd".into()), "leaf2/1".into()));
        d.plain = Some("leaf2/2".into());
        d.unmatched = Unmatched::Next("leaf2/3".into());
        let index = d.provided_by_successor();
        assert_eq!(index.len(), 1024);
        for (next, attrs) in index {
            assert_eq!(attrs, d.provides_to(next));
            if !matches!(next.as_str(), "leaf2/1" | "leaf2/2" | "leaf2/3") {
                assert_eq!(attrs, [ContextAttr::Vrf]);
            }
            assert_eq!(
                attrs.is_empty(),
                matches!(next.as_str(), "leaf2/1" | "leaf2/2" | "leaf2/3")
            );
        }
    }

    fn routed() -> PacketSet {
        let mut h = Header::request(ip("198.51.100.11"), ip("203.0.113.12"), PROTO_UDP);
        h.src_mac = FieldValue::Known(mac("00:00:5e:00:53:11"));
        h.dst_mac = FieldValue::Known(mac("00:00:5e:00:53:00"));
        PacketSet::single(&SetArena::standalone(), &h)
    }

    fn tenant() -> Context {
        Context {
            device: Attr::Known(DeviceId::new("leaf1")),
            vrf: Attr::Known(VrfId::new(TENANT)),
            ..Context::default()
        }
    }

    fn underlay() -> Context {
        Context {
            vrf: Attr::Known(VrfId::new("default")),
            ..Context::default()
        }
    }

    fn routed_image(input: &PacketSet) -> PacketSet {
        input.rewrite(&rsim_core::Rewrite {
            src_mac: Some(FieldValue::Known(mac(LOCAL))),
            dst_mac: Some(FieldValue::Known(mac(PEER))),
            ..Default::default()
        })
    }

    #[test]
    fn a_routed_packet_gets_the_router_macs_and_the_peer_takes_it() {
        let s = FlowState::default();
        let input = routed();
        let out = encap(&[("192.0.2.2", PEER)]).apply(&input, &tenant(), &s);
        assert_eq!(out.len(), 1);
        assert!(matches!(out[0].outcome, Outcome::Forward(_)));
        let sent = out;
        assert_eq!(
            sent[0].outcome,
            Outcome::Forward(FunctionId::new("leaf1/vxlan/route"))
        );
        assert_eq!(sent[0].ctx.vrf, Attr::Known("default".into()));
        let wire = &sent[0].packets;
        assert_eq!(wire.vxlan_vni(50001), *wire);
        let outer = wire.witness().unwrap().current;
        assert_eq!(outer.src_ip, FieldValue::Known(ip("192.0.2.1")));
        assert_eq!(outer.dst_ip, FieldValue::Known(ip("192.0.2.2")));
        assert_eq!(outer.protocol, FieldValue::Known(PROTO_UDP));
        assert_eq!(outer.src_port, FieldValue::Unknown);
        assert_eq!(outer.dst_port, FieldValue::Known(4789));
        let out = decap(Ok("00:00:5e:00:53:99")).apply(&sent[0].packets, &underlay(), &s);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].outcome, Outcome::Drop);
        let why = "router MAC of the layer 3 VNI not known";
        let out = decap(Err(why)).apply(&sent[0].packets, &underlay(), &s);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(out[0].reason.detail, why);
        let out = decap(Ok(PEER)).apply(&sent[0].packets, &underlay(), &s);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("leaf2/in/Vlan3001"))
        );
        let w = out[0].packets.witness().unwrap();
        assert_eq!(w.current.dst_mac, FieldValue::Known(mac(PEER)));
        assert_eq!(w.current.src_mac, FieldValue::Known(mac(LOCAL)));
        assert_eq!(out[0].ctx.vrf, Attr::Known("RED".into()));
        assert_eq!(out[0].packets, routed_image(&input));
    }

    #[test]
    fn a_packet_set_with_unstated_macs_gets_the_router_macs() {
        let s = FlowState::default();
        let spec = rsim_core::SetSpec {
            src_ip: Some(vec!["198.51.100.0/24".parse().unwrap()]),
            dst_ip: Some(vec!["203.0.113.12/32".parse().unwrap()]),
            ..rsim_core::SetSpec::default()
        };
        let input = PacketSet::from_spec(&SetArena::standalone(), &spec);
        let out = encap(&[("192.0.2.2", PEER)]).apply(&input, &tenant(), &s);
        assert_eq!(out.len(), 1, "{out:?}");
        let out = decap(Ok(PEER)).apply(&out[0].packets, &underlay(), &s);
        assert_eq!(out.len(), 1, "{out:?}");
        assert!(matches!(out[0].outcome, Outcome::Forward(_)), "{out:?}");
        assert_eq!(out[0].packets.single_dst_mac(), Some(mac(PEER)));
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("leaf2/in/Vlan3001"))
        );
        assert_eq!(out[0].ctx.vrf, Attr::Known("RED".into()));
        assert_eq!(out[0].packets, routed_image(&input));
    }

    #[test]
    fn a_vni_above_24_bits_is_unknown() {
        let mut e = encap(&[("192.0.2.2", PEER)]);
        e.vnis = BTreeMap::from([(Segment::Vrf(VrfId::new(TENANT)), 1 << 24)]);
        let input = routed();
        let out = e.apply(&input, &tenant(), &FlowState::default());
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(
            out[0].reason.detail,
            "VNI 16777216 of VRF RED above 16777215"
        );
        assert_eq!(out[0].reason.code, ReasonCode::IncompleteTable);
        assert_eq!(out[0].packets, input);
        e.vnis.insert(Segment::Vrf("RED".into()), 16_777_215);
        let out = e.apply(&input, &tenant(), &FlowState::new());
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("leaf1/vxlan/route"))
        );
        assert_eq!(out[0].packets.vxlan_vni(16_777_215), out[0].packets);
        assert_eq!(out[0].packets.decapsulate().done, routed_image(&input));
        assert_eq!(input.arena().fault(), None);
    }

    #[test]
    fn a_peer_with_no_router_mac_is_unknown() {
        let input = routed();
        let out = encap(&[]).apply(&input, &tenant(), &FlowState::default());
        assert_eq!(out[0].packets, input);
        assert_eq!(out[0].reason.code, ReasonCode::NotCollected);
        let receiver = decap(Ok(PEER));
        for (peer, want) in [
            (PEER, Outcome::Forward(FunctionId::new("leaf2/in/Vlan3001"))),
            ("00:00:5e:00:53:99", Outcome::Drop),
        ] {
            let sent = encap(&[("192.0.2.2", peer)]).apply(&input, &tenant(), &FlowState::new());
            let received = receiver.apply(&sent[0].packets, &underlay(), &FlowState::new());
            assert_eq!(received.len(), 1);
            assert_eq!(received[0].outcome, want);
        }
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(
            out[0].reason.detail,
            "router MAC of peer 192.0.2.2 not collected"
        );
    }

    #[test]
    fn a_router_mac_of_the_twin_goes_before_the_collected_one_with_an_assumption() {
        crate::cases::check!(
            a_router_mac_of_the_twin_goes_before_the_collected_one_with_an_assumption_case,
            a_router_mac_of_the_twin_that_is_not_known_is_unknown,
        );
    }

    fn a_router_mac_of_the_twin_goes_before_the_collected_one_with_an_assumption_case() {
        let twin = "00:00:5e:00:53:a2";
        let out = encap_twin(Ok(twin)).apply(&routed(), &tenant(), &FlowState::default());
        assert_eq!(out.len(), 1, "{out:?}");
        assert!(matches!(out[0].outcome, Outcome::Forward(_)));
        assert_eq!(
            out[0].assumption.as_deref(),
            Some("peer 192.0.2.2 advertises router MAC 00:00:5e:00:53:a2")
        );
        let out = decap(Ok(twin)).apply(&out[0].packets, &underlay(), &FlowState::default());
        assert_eq!(out.len(), 1, "{out:?}");
        assert!(matches!(out[0].outcome, Outcome::Forward(_)), "{out:?}");
        assert_eq!(out[0].packets.single_dst_mac(), Some(mac(twin)));
    }

    fn a_router_mac_of_the_twin_that_is_not_known_is_unknown() {
        let why = "router MAC of a vPC tunnel end with no peer-gateway not known";
        let out = encap_twin(Err(why)).apply(&routed(), &tenant(), &FlowState::default());
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(out[0].reason.detail, format!("peer 192.0.2.2: {why}"));
        assert_eq!(out[0].assumption, None);
    }

    #[test]
    fn the_decapsulation_gives_1_branch_for_the_vnis_of_each_segment_and_function() {
        let s = FlowState::default();
        let mut h = Header::request(ip("198.51.100.11"), ip("203.0.113.12"), PROTO_UDP);
        h.src_mac = FieldValue::Known(mac("00:00:5e:00:53:11"));
        h.dst_mac = FieldValue::Known(mac("00:00:5e:00:53:00"));
        let input = PacketSet::single(&SetArena::standalone(), &h);
        let mut sent: Option<PacketSet> = None;
        let mut origins = Vec::new();
        for vni in [50001, 50002, 50003] {
            let input = PacketSet::single(input.arena(), &h.clone().with_src_port(vni as u16));
            origins.push(routed_image(&input));
            let mut e = encap(&[("192.0.2.2", PEER)]);
            e.vnis = BTreeMap::from([(Segment::Vrf(VrfId::new(TENANT)), vni)]);
            let out = e.apply(&input, &tenant(), &s);
            let p = out[0].packets.clone();
            sent = Some(sent.map_or(p.clone(), |a| a.union(&p)));
        }
        let mut d = decap(Ok(PEER));
        let next = |n: &str| (Segment::Vrf(VrfId::new(TENANT)), FunctionId::new(n));
        d.vnis = BTreeMap::from([
            (50001, next("leaf2/in/Vlan3001")),
            (50002, next("leaf2/in/Vlan3001")),
            (50003, next("leaf2/in/Vlan3003")),
        ]);
        let out = d.apply(&sent.unwrap(), &underlay(), &s);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].packets, origins[0].union(&origins[1]));
        assert_eq!(out[1].packets, origins[2]);
        assert!(out[0].packets.intersect(&out[1].packets).is_empty());
        let forward: Vec<(Outcome, String)> = out
            .iter()
            .filter(|b| matches!(b.outcome, Outcome::Forward(_)))
            .map(|b| (b.outcome.clone(), b.reason.detail.clone()))
            .collect();
        assert_eq!(
            forward,
            [
                (
                    Outcome::Forward(FunctionId::new("leaf2/in/Vlan3001")),
                    format!("VXLAN VNIs 50001, 50002, VRF {TENANT}")
                ),
                (
                    Outcome::Forward(FunctionId::new("leaf2/in/Vlan3003")),
                    format!("VXLAN VNI 50003, VRF {TENANT}")
                ),
            ],
            "{out:?}"
        );
    }

    #[test]
    fn oversized_vnis_cannot_select_a_segment_by_their_low_bits() {
        let state = FlowState::default();
        let mut e = encap(&[("192.0.2.2", PEER)]);
        e.vnis = BTreeMap::from([(Segment::Vrf(VrfId::new(TENANT)), 1)]);
        let sent = e.apply(&routed(), &tenant(), &state);
        let mut d = decap(Ok(PEER));
        let target = d.vnis.remove(&50001).unwrap();
        let run = |d: &VxlanDecap| d.apply(&sent[0].packets, &underlay(), &state);
        assert_eq!(run(&d)[0].reason.code, ReasonCode::NoSegment);
        d.vnis.insert(16_777_217, target.clone());
        let out = run(&d);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(out[0].reason.code, ReasonCode::IncompleteTable);
        d.vnis.insert(1, target);
        assert!(matches!(run(&d)[0].outcome, Outcome::Forward(_)));
    }

    #[test]
    fn wireguard_disagreement_preserves_common_and_more_specific_owners() {
        let local = ip("192.0.2.1");
        let sender = ip("192.0.2.2");
        let wg = InterfaceId::new("wg0");
        let peer = |name: &str, endpoint, allowed| WireguardPeer {
            name: name.into(),
            endpoint: Some((endpoint, 51820)),
            allowed,
            source: Ok(local),
            source_interface: None,
            spans: vec![],
        };
        let encap = WireguardEncap::new(
            meta("leaf1/wg0"),
            wg.clone(),
            vec![
                peer("vpn", sender, vec![]),
                peer(
                    "other",
                    ip("192.0.2.3"),
                    vec!["198.51.100.1/32".parse().unwrap()],
                ),
            ],
            WireguardSettings {
                dscp: FieldValue::Known(0),
                overhead: Overhead::default(),
                listen_port: Some(51820),
                unknown: None,
                src_zone: Attr::Unset,
                underlay: VrfId::new("default"),
                next: FunctionId::new("leaf1/route"),
            },
        )
        .with_allowed_evidence(
            BTreeMap::from([(
                0,
                vec![
                    vec!["0.0.0.0/0".parse().unwrap()],
                    vec!["198.51.100.0/26".parse().unwrap()],
                ],
            )]),
            Default::default(),
        );
        let next = FunctionId::new("leaf1/in/wg0");
        let sender_id = TransportId {
            device: "leaf2".into(),
            vrf: "default".into(),
            interface: "wg0".into(),
            peer: "leaf1".into(),
        };
        let mut allowed = encap.admission("default".into());
        allowed.authenticate(sender_id.clone(), "vpn");
        let state = FlowState::new().transport(sender_id);
        let decap = WireguardDecap {
            meta: meta("leaf1/deliver"),
            plain: None,
            interfaces: vec![WireguardDecapInterface {
                interface: wg,
                listen_port: 51820,
                allowed,
                next: next.clone(),
                spans: vec![],
            }],
        };
        let arena = SetArena::standalone();
        for (src, expected) in [
            ("198.51.100.10", Outcome::Forward(next)),
            ("198.51.100.1", Outcome::Drop),
            ("203.0.113.99", Outcome::Unknown),
            ("2001:db8::1", Outcome::Drop),
        ] {
            let dst = if ip(src).is_ipv4() {
                "203.0.113.1"
            } else {
                "2001:db8::2"
            };
            let inner = PacketSet::single(&arena, &Header::request(ip(src), ip(dst), PROTO_UDP));
            let input = inner.encapsulate(&encap.outer(sender, local, 51820)).done;
            let parts = decap.apply(&input, &Context::default(), &state);
            assert_eq!(parts.len(), 1);
            assert_eq!(parts[0].outcome, expected, "{src}");
            assert_eq!(parts[0].packets, inner);
            if expected == Outcome::Unknown {
                assert_eq!(parts[0].reason.code, ReasonCode::AmbiguousOwner);
                for (prefix, decision) in [
                    ("0.0.0.0/0", Outcome::Forward("leaf1/in/wg0".into())),
                    ("198.51.100.0/26", Outcome::Drop),
                ] {
                    let mut fixed = decap.clone();
                    let mut allowed = WireguardAdmission::new(
                        "default".into(),
                        vec![peer("vpn", sender, vec![prefix.parse().unwrap()])],
                    );
                    allowed.authenticate(state.wireguard_sender().unwrap().clone(), "vpn");
                    fixed.interfaces[0].allowed = allowed;
                    let result = fixed.apply(&input, &Context::default(), &state);
                    assert_eq!(result.len(), 1);
                    assert_eq!(result[0].outcome, decision);
                    assert_eq!(result[0].packets, inner);
                }
            }
        }
    }

    #[test]
    fn wireguard_admission_uses_the_most_specific_owner_and_the_udp_sender() {
        let arena = SetArena::standalone();
        let peer = |name: &str, endpoint, prefix: &str| WireguardPeer {
            name: name.into(),
            endpoint,
            allowed: vec![prefix.parse().unwrap()],
            source: Ok(ip("192.0.2.1")),
            source_interface: None,
            spans: vec![],
        };
        let local = ip("192.0.2.1");
        let sender = ip("192.0.2.2");
        let encap = WireguardEncap::new(
            meta("leaf1/wg0"),
            InterfaceId::new("wg0"),
            vec![],
            WireguardSettings {
                dscp: FieldValue::Known(0),
                overhead: Overhead::default(),
                listen_port: Some(51820),
                unknown: None,
                src_zone: Attr::Unset,
                underlay: VrfId::new("default"),
                next: FunctionId::new("leaf1/route"),
            },
        );
        let inner = PacketSet::single(
            &arena,
            &Header::request(ip("198.51.100.10"), ip("203.0.113.1"), PROTO_UDP),
        );
        let input = inner.encapsulate(&encap.outer(sender, local, 51820)).done;
        let id = TransportId {
            device: "leaf2".into(),
            vrf: "default".into(),
            interface: "wg0".into(),
            peer: "leaf1".into(),
        };
        let transport = FlowState::new().transport(id.clone());
        for endpoint in [Some((ip("192.0.2.3"), 51820)), None, Some((sender, 51820))] {
            let peers = vec![
                peer("default", Some((sender, 51820)), "0.0.0.0/0"),
                peer("specific", endpoint, "198.51.100.0/24"),
            ];
            let mut decap = WireguardDecap {
                meta: meta("leaf1/deliver"),
                plain: None,
                interfaces: vec![WireguardDecapInterface {
                    interface: InterfaceId::new("wg0"),
                    listen_port: 51820,
                    allowed: WireguardAdmission::new(VrfId::new("default"), peers),
                    next: FunctionId::new("leaf1/in/wg0"),
                    spans: vec![],
                }],
            };
            for state in [&FlowState::new(), &transport] {
                let parts = decap.apply(&input, &Context::default(), state);
                assert_eq!(parts.len(), 1);
                assert_eq!(parts[0].outcome, Outcome::Unknown);
                assert_eq!(parts[0].reason.code, ReasonCode::IncompleteTable);
                assert!(parts[0].reason.detail.contains("identity"));
                assert_eq!(&parts[0].state, state);
                assert_eq!(parts[0].packets, inner);
            }
            for (bound, expected) in [
                ("specific", Outcome::Forward("leaf1/in/wg0".into())),
                ("default", Outcome::Drop),
            ] {
                decap.interfaces[0].allowed.authenticate(id.clone(), bound);
                let parts = decap.apply(&input, &Context::default(), &transport);
                assert_eq!(parts.len(), 1);
                assert_eq!(parts[0].outcome, expected);
                assert_eq!(parts[0].packets, inner);
                if bound == "specific" {
                    assert_eq!(parts[0].reason.code, ReasonCode::Decapsulated);
                    assert!(!parts[0].state.is_transport());
                    assert_eq!(
                        parts[0].state,
                        transport.inner_at(TransportId {
                            device: "leaf1".into(),
                            vrf: "default".into(),
                            interface: "wg0".into(),
                            peer: "specific".into()
                        })
                    );
                } else {
                    assert_eq!(parts[0].reason.code, ReasonCode::Denied);
                    assert_eq!(parts[0].state, transport);
                }
            }
        }
    }

    #[test]
    fn wireguard_admission_requires_a_definite_sender_even_after_dynamic_nat() {
        use crate::{NatAction, PortTranslation, Rule, SourceNat};
        use rsim_core::{ObjectId, SessionMatch};

        let arena = SetArena::standalone();
        let local = ip("192.0.2.1");
        let sender = ip("192.0.2.2");
        let vrf = VrfId::new("default");
        let interface = InterfaceId::new("wg0");
        let peer = |name: &str, endpoint, prefix: &str| WireguardPeer {
            name: name.into(),
            endpoint,
            allowed: vec![prefix.parse().unwrap()],
            source: Ok(local),
            source_interface: None,
            spans: vec![],
        };
        let receiver = |peers| WireguardDecap {
            meta: meta("leaf1/deliver"),
            plain: None,
            interfaces: vec![WireguardDecapInterface {
                interface: interface.clone(),
                listen_port: 51820,
                allowed: WireguardAdmission::new(vrf.clone(), peers),
                next: FunctionId::new("leaf1/in/wg0"),
                spans: vec![],
            }],
        };
        let fixed = peer("fixed", Some((sender, 51820)), "198.51.100.0/24");
        let other = peer("other", Some((ip("192.0.2.3"), 51820)), "198.51.100.10/32");
        let single = receiver(vec![fixed.clone()]);
        let specific = receiver(vec![fixed, other]);
        let inner = PacketSet::single(
            &arena,
            &Header::request(ip("198.51.100.10"), ip("203.0.113.1"), PROTO_UDP),
        );
        let send = |inner: &PacketSet, addr, listen_port| {
            let encap = WireguardEncap::new(
                meta("leaf2/wg0"),
                interface.clone(),
                vec![],
                WireguardSettings {
                    dscp: FieldValue::Known(0),
                    overhead: Overhead::default(),
                    listen_port,
                    unknown: None,
                    src_zone: Attr::Unset,
                    underlay: vrf.clone(),
                    next: FunctionId::new("leaf2/route"),
                },
            );
            inner.encapsulate(&encap.outer(addr, local, 51820)).done
        };
        let state = FlowState::new().transport(TransportId {
            device: DeviceId::new("leaf2"),
            interface: interface.clone(),
            vrf: vrf.clone(),
            peer: "leaf1".into(),
        });
        let check = |decap: &WireguardDecap<WireguardAdmission>,
                     input: &PacketSet,
                     state: &FlowState,
                     code| {
            let parts = decap.apply(input, &Context::default(), state);
            assert_eq!(parts.len(), 1);
            let b = &parts[0];
            assert_eq!(b.reason.code, code);
            assert_eq!(b.packets, inner);
            if code == ReasonCode::Decapsulated {
                assert!(matches!(b.outcome, Outcome::Forward(_)));
                assert!(!b.state.is_transport());
            } else {
                assert_eq!(&b.state, state);
                let outcome = if code == ReasonCode::Denied {
                    Outcome::Drop
                } else {
                    Outcome::Unknown
                };
                assert_eq!(b.outcome, outcome);
            }
        };
        let matched = send(&inner, sender, Some(51820));
        check(&single, &matched, &state, ReasonCode::Decapsulated);
        check(&specific, &matched, &state, ReasonCode::IncompleteTable);
        let mut authenticated = specific.clone();
        authenticated.interfaces[0]
            .allowed
            .authenticate(state.wireguard_sender().unwrap().clone(), "fixed");
        check(&authenticated, &matched, &state, ReasonCode::Denied);
        for port in [Some(51821), None] {
            let input = send(&inner, sender, port);
            check(&single, &input, &state, ReasonCode::IncompleteTable);
            check(&specific, &input, &state, ReasonCode::IncompleteTable);
        }
        let second = PacketSet::single(
            &arena,
            &Header::request(ip("198.51.100.11"), ip("203.0.113.1"), PROTO_UDP),
        );
        let mixed = matched.union(&send(&second, sender, None));
        let parts = single.apply(&mixed, &Context::default(), &state);
        assert_eq!(parts.len(), 2);
        assert!(parts.iter().any(|b| b.packets == inner
            && b.outcome == Outcome::Forward("leaf1/in/wg0".into())
            && !b.state.is_transport()));
        assert!(
            parts
                .iter()
                .any(|b| b.packets == second && b.outcome == Outcome::Unknown && b.state == state)
        );
        for b in parts {
            match b.reason.code {
                ReasonCode::Decapsulated => assert_eq!(b.packets, inner),
                ReasonCode::IncompleteTable => assert_eq!(b.packets, second),
                code => panic!("{code:?}"),
            }
        }
        let roaming = receiver(vec![peer("roam", None, "198.51.100.0/24")]);
        check(&roaming, &matched, &state, ReasonCode::IncompleteTable);

        let nat = SourceNat::new(
            meta("leaf1/snat"),
            ObjectId::new("snat"),
            vec![(
                None,
                Rule::new(
                    "1",
                    RulePredicate::exact(MatchFields::any()),
                    NatAction::Translate {
                        addr: sender,
                        port: PortTranslation::Allocate,
                    },
                ),
            )],
            FunctionId::new("leaf1/commit"),
        );
        let before = send(&inner, ip("192.0.2.4"), Some(51820));
        let ctx = Context {
            vrf: Attr::Known(vrf.clone()),
            session: Attr::Known(SessionMatch::New {
                entry: before.clone(),
            }),
            ..Context::default()
        };
        let translated = nat.apply(&before, &ctx, &state).remove(0);
        let current = translated.packets.witness().unwrap().current;
        assert_eq!(current.src_ip, FieldValue::Known(sender));
        assert_eq!(current.src_port, FieldValue::Unknown);
        check(
            &authenticated,
            &translated.packets,
            &translated.state,
            ReasonCode::Denied,
        );
        for decap in [&single, &specific] {
            check(
                decap,
                &translated.packets,
                &translated.state,
                ReasonCode::IncompleteTable,
            );
        }
    }

    #[test]
    fn observed_wireguard_at_receiver() {
        let local = SocketAddr::new(ip("192.0.2.1"), 51820);
        let remote = SocketAddr::new(ip("192.0.2.2"), 51820);
        let vrf = VrfId::new("default");
        let ctx = Context {
            vrf: Attr::Known(vrf.clone()),
            device: Attr::Known("leaf1".into()),
            ..Context::default()
        };
        let state = FlowState::new().transport(TransportId {
            device: "leaf2".into(),
            vrf: vrf.clone(),
            interface: InterfaceId::new("wg0"),
            peer: "leaf1".into(),
        });
        let tunnel = WireguardEncap::new(
            meta("leaf1/wg0"),
            InterfaceId::new("wg0"),
            vec![WireguardPeer {
                name: "leaf2".into(),
                allowed: vec![],
                endpoint: Some((remote.ip(), remote.port())),
                source: Ok(local.ip()),
                source_interface: None,
                spans: vec![],
            }],
            WireguardSettings {
                dscp: FieldValue::Known(0),
                overhead: Overhead::default(),
                listen_port: Some(local.port()),
                unknown: None,
                src_zone: Attr::Unset,
                underlay: vrf,
                next: FunctionId::new("leaf1/route"),
            },
        )
        .with_observations(BTreeMap::from([(
            "leaf2".into(),
            vec![ObservedTransport {
                original: [remote, local],
                reply: [local, remote],
                seen_reply: Some(true),
                remaining_ms: Some(30_000),
            }],
        )]));
        let lookup = crate::SessionLookup {
            meta: meta("leaf1/lookup"),
            next: FunctionId::new("leaf1/policy"),
            states: Default::default(),
        };
        let arena = SetArena::standalone();
        let inner = PacketSet::single(
            &arena,
            &Header::request(ip("198.51.100.10"), ip("203.0.113.1"), PROTO_UDP),
        );
        let input = inner
            .encapsulate(&tunnel.outer(remote.ip(), local.ip(), local.port()))
            .done;
        assert_ne!(
            lookup.apply(&input, &ctx, &state)[0].reason.code,
            ReasonCode::SessionMatched
        );
        let saved = state.clone();
        let bound = WireguardLookup::new(&lookup, std::slice::from_ref(&tunnel)).unwrap();
        let result = |packets: &PacketSet, ctx: &Context, row| {
            let observation = tunnel
                .clone()
                .with_observations(BTreeMap::from([("leaf2".into(), vec![row])]));
            WireguardLookup::new(&lookup, &[observation]).map_or_else(
                || lookup.apply(packets, ctx, &state),
                |bound| bound.apply(packets, ctx, &state),
            )
        };
        let observed = tunnel.observations["leaf2"][0];
        for elapsed in [0u64, 29999, 30000, 30001] {
            let row = ObservedTransport {
                remaining_ms: Some(30000u64.saturating_sub(elapsed)),
                ..observed
            };
            let out = result(&input, &ctx, row);
            assert_eq!(out.len(), 1);
            assert_eq!(
                out[0].reason.code == ReasonCode::SessionMatched,
                elapsed < 30000
            );
            assert_eq!(out[0].packets, input);
        }
        let other = input.rewrite(&rsim_core::Rewrite {
            src_port: Some(FieldValue::Known(51821)),
            ..Default::default()
        });
        let blue = Context {
            vrf: Attr::Known("blue".into()),
            ..ctx.clone()
        };
        for (set, scope) in [(&other, &ctx), (&input, &blue)] {
            assert_eq!(
                result(set, scope, observed),
                lookup.apply(set, scope, &state)
            );
        }
        let uncertain = result(
            &input,
            &ctx,
            ObservedTransport {
                seen_reply: None,
                ..observed
            },
        );
        assert_eq!(uncertain.len(), 1);
        assert_eq!(uncertain[0].reason.code, ReasonCode::MatchUnknown);
        assert_eq!(uncertain[0].outcome, Outcome::Unknown);
        let one_way = result(
            &input,
            &ctx,
            ObservedTransport {
                seen_reply: Some(false),
                ..observed
            },
        );
        assert_eq!(one_way.len(), 1);
        assert_eq!(one_way[0].reason.code, ReasonCode::SessionMatched);
        assert_eq!(state, saved);
        let out = bound.apply(&input, &ctx, &state);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].reason.code, ReasonCode::SessionMatched);
        assert!(state.sessions(&"leaf1".into()).is_empty());
    }

    #[test]
    fn wireguard_prefix_mtu() {
        let mut outer = Header::request(ip("192.0.2.2"), ip("192.0.2.1"), PROTO_UDP)
            .with_src_port(51820)
            .with_dst_port(51820)
            .untagged();
        outer.encap = vec![Encap::Wireguard {
            src: ip("192.0.2.2"),
            dst: ip("192.0.2.1"),
        }];
        outer.src_mac = FieldValue::Unknown;
        outer.dst_mac = FieldValue::Unknown;
        outer.dscp = FieldValue::Known(0);
        outer.ecn = FieldValue::Known(0);
        let arena = SetArena::standalone();
        let inner = Header::request(ip("198.51.100.10"), ip("203.0.113.1"), PROTO_UDP);
        let input = PacketSet::single(&arena, &inner).encapsulate(&outer).done;
        let decap = WireguardDecap {
            meta: meta("leaf1/deliver"),
            plain: None,
            interfaces: vec![WireguardDecapInterface {
                interface: InterfaceId::new("wg0"),
                listen_port: 51820,
                allowed: vec!["198.51.100.10/32".parse::<Prefix>().unwrap()],
                next: FunctionId::new("leaf1/in/wg0"),
                spans: vec![],
            }],
        };
        let out = decap.apply(&input, &Context::default(), &FlowState::new());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mtu, Some(MtuCondition::Decapsulation));
        let plain = PacketSet::single(&arena, &inner);
        assert_eq!(out[0].outcome, Outcome::Forward("leaf1/in/wg0".into()));
        assert_eq!(out[0].packets, plain);
        let bad = PacketSet::single(
            &arena,
            &Header::request(ip("198.51.100.11"), ip("203.0.113.1"), PROTO_UDP),
        );
        let denied = decap.apply(
            &bad.encapsulate(&outer).done,
            &Context::default(),
            &FlowState::new(),
        );
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].outcome, Outcome::Drop);
        assert_eq!(denied[0].reason.code, ReasonCode::Denied);
        assert_eq!(denied[0].packets, bad);
        let native = decap.apply(&plain, &Context::default(), &FlowState::new());
        assert_eq!(native.len(), 1);
        assert_eq!(
            native[0].outcome,
            Outcome::Deliver(Destination::Device("leaf1".into()))
        );
        assert_eq!(native[0].mtu, None);
    }

    #[test]
    fn wireguard_decap_decapsulates_allowed_peers_and_drops_disallowed_inner_sources() {
        let arena = SetArena::standalone();
        let inner_ok = Header::request(ip("198.51.100.10"), ip("192.0.2.50"), rsim_core::PROTO_TCP);
        let inner_bad = Header::request(ip("203.0.113.99"), ip("192.0.2.50"), rsim_core::PROTO_TCP);
        let outer = |port: u16| {
            let mut h = Header::request(ip("192.0.2.2"), ip("192.0.2.1"), PROTO_UDP);
            h.src_port = FieldValue::Known(51820);
            h.dst_port = FieldValue::Known(port);
            h.src_mac = FieldValue::Unknown;
            h.dst_mac = FieldValue::Unknown;
            h = h.untagged();
            h.encap = vec![Encap::Wireguard {
                src: ip("192.0.2.2"),
                dst: ip("192.0.2.1"),
            }];
            h.dscp = FieldValue::Known(0);
            h.ecn = FieldValue::Known(0);
            h.fragment = FieldValue::Known(Fragment::Unfragmented);
            h
        };
        let decap = WireguardDecap {
            meta: Meta {
                id: FunctionId::new("r1/deliver"),
                device: DeviceId::new("r1"),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "profile".to_string(),
            },
            interfaces: vec![WireguardDecapInterface {
                interface: InterfaceId::new("wg0"),
                listen_port: 51820,
                allowed: vec!["198.51.100.0/24".parse().unwrap()],
                next: FunctionId::new("r1/in/wg0"),
                spans: Vec::new(),
            }],
            plain: None,
        };
        let state = FlowState::default();
        let ctx = Context::default();
        // Plain packet delivers to device.
        let plain = PacketSet::single(&arena, &inner_ok);
        let out = decap.apply(&plain, &ctx, &state);
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].outcome,
            Outcome::Deliver(Destination::Device(DeviceId::new("r1")))
        );
        // Allowed inner source on listen port decapsulates to r1/in/wg0.
        let wg_ok = PacketSet::single(&arena, &inner_ok)
            .encapsulate(&outer(51820))
            .done;
        let out = decap.apply(&wg_ok, &ctx, &state);
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("r1/in/wg0"))
        );
        assert_eq!(
            out[0].packets.witness().unwrap().current.src_ip,
            FieldValue::Known(ip("198.51.100.10"))
        );
        // Disallowed inner source drops.
        let wg_bad = PacketSet::single(&arena, &inner_bad)
            .encapsulate(&outer(51820))
            .done;
        let out = decap.apply(&wg_bad, &ctx, &state);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Drop);
        // Unknown UDP port stays Unknown.
        let wg_other = PacketSet::single(&arena, &inner_ok)
            .encapsulate(&outer(51821))
            .done;
        let out = decap.apply(&wg_other, &ctx, &state);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(out[0].reason.code, ReasonCode::UnhandledStanza);
        assert_eq!(out[0].packets, wg_other);
        let mut mapped = decap;
        mapped.interfaces[0].listen_port = 51821;
        let recovered = mapped.apply(&wg_other, &ctx, &state);
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].outcome, Outcome::Forward("r1/in/wg0".into()));
        assert_eq!(recovered[0].packets, plain);
    }
}
