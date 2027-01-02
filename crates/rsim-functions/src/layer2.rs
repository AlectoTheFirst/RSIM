//! Layer 2: host resolution, port ingress, wireless attachment, MAC lookup,
//! flood, port egress and the hand-off to a router.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsim_core::{
    AddrField, Alternative, AlternativeKind, Attr, Branch, BridgeDomainId, Context, ContextAttr,
    Dependency, Destination, EndpointId, FieldValue, FloodCopy, FlowState, FunctionId,
    FunctionKind, InterfaceId, Mac, MacCond, Match, MatchFields, MtuCondition, NetFunction,
    Outcome, PacketSet, PortCond, PortId, Prefix, PrefixTable, Reason, ReasonCode, Rewrite,
    RulePredicate, SourceSpan, TriePrefixTable, VlanTag,
};

use crate::circuit::Tags;
use crate::common::{Derived, Meta, push_nonempty};
use crate::forwarding::meta_methods;

/// The physical facts of one end of a link: the speed, the duplex and the
/// media of the port, from collected state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkEnd {
    /// Device and interface selected by the physical join, before any
    /// ingress policy or handoff functions are inserted.
    pub endpoint: Option<(String, String)>,
    pub speed_mbps: Option<u64>,
    pub full_duplex: Option<bool>,
    /// The media, for example `GE` or `SFP+`.
    pub media: Option<String>,
    pub spans: Vec<SourceSpan>,
}

impl LinkEnd {
    fn text(&self) -> String {
        let mut v = Vec::new();
        v.push(match self.speed_mbps {
            Some(s) => format!("{s} Mbit/s"),
            None => "speed not known".to_string(),
        });
        match self.full_duplex {
            Some(true) => v.push("full duplex".into()),
            Some(false) => v.push("half duplex".into()),
            None => {}
        }
        if let Some(m) = &self.media {
            v.push(m.clone());
        }
        v.join(" ")
    }
}

/// The physical facts of a link: the local end and, if it is known, the
/// remote end.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkFacts {
    pub local: LinkEnd,
    pub remote: Option<LinkEnd>,
}

impl LinkFacts {
    /// The facts as text for a trace step, with a mismatch of the 2 ends.
    pub fn text(&self) -> String {
        let mut t = format!("link {}", self.local.text());
        if let Some(r) = &self.remote {
            t.push_str(&format!(" to {}", r.text()));
            if let (Some(a), Some(b)) = (self.local.speed_mbps, r.speed_mbps)
                && a != b
            {
                t.push_str(", speed mismatch");
            }
            if let (Some(a), Some(b)) = (self.local.full_duplex, r.full_duplex)
                && a != b
            {
                t.push_str(", duplex mismatch");
            }
        }
        if self.local.full_duplex == Some(false) {
            t.push_str(", half duplex");
        }
        t
    }

    /// The provenance of both ends.
    pub fn spans(&self) -> Vec<SourceSpan> {
        let mut v = self.local.spans.clone();
        if let Some(r) = &self.remote {
            v.extend(r.spans.iter().cloned());
        }
        v
    }
}

/// The broadcast MAC address.
pub const BROADCAST: Mac = Mac([0xff; 6]);

fn exact(m: impl Into<Match>) -> RulePredicate {
    RulePredicate::exact(m)
}

/// The frames with the outer VLAN `v` and a TPID in `tpids`.
fn vlan_is(v: u16, tpids: &BTreeSet<u16>) -> RulePredicate {
    exact(MatchFields {
        vlan: PortCond::In(vec![(v, v)]),
        vlan_tpid: PortCond::In(tpids.iter().map(|t| (*t, *t)).collect()),
        ..MatchFields::any()
    })
}

fn any_tag() -> RulePredicate {
    exact(MatchFields {
        vlan: PortCond::In(vec![(0, 4095)]),
        ..MatchFields::any()
    })
}

/// What a port does with a frame of a tag that it does not carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TagAction {
    /// The port removes the tag, and the frame is in the native VLAN.
    Native,
    Drop,
    /// The device behaviour is not known, with the reason.
    Unknown(String),
}

/// The reading of the outer tag of a frame at a port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagRules {
    /// Carry unmatched tags unchanged through a VLAN-unaware bridge.
    pub transparent: bool,
    /// The TPIDs of a VLAN tag. A frame with another TPID is `Unknown`.
    pub tpids: BTreeSet<u16>,
    /// The VLAN of the untagged frames, when the port has one.
    pub native_vlan: Option<u16>,
    /// A frame with the tag of the native VLAN.
    pub native_tagged: TagAction,
    /// A frame with the VLAN 0, a priority tag.
    pub priority_tagged: TagAction,
    /// The VLANs of the port whose frames can have an inner tag. A frame
    /// with 2 tags whose outer tag is one of these VLANs goes to the bridge
    /// domain of that VLAN with both tags.
    pub stacked: BTreeSet<u16>,
    /// The tags whose frames are unknown at the port, each with the reason.
    pub unknown: BTreeMap<u16, String>,
    /// Remaining tags in this range depend on an unavailable membership list.
    pub unknown_range: Option<((u16, u16), String)>,
    /// Domains whose ingress keeps the original path when another VLAN
    /// on the port acquires a spanning tree gate.
    pub direct: BTreeMap<BridgeDomainId, FunctionId>,
    /// Selective Q-in-Q mappings: customer VLAN ID -> (outer service tag to
    /// push, bridge domain of the service VLAN).
    pub selective_push: BTreeMap<u16, (VlanTag, BridgeDomainId)>,
}

impl TagRules {
    /// The TPIDs `tpids` of the vendor profile, and `Unknown` for a frame
    /// with the tag of the native VLAN and for a frame of VLAN 0. With no
    /// TPID, each tagged frame is `Unknown`.
    pub fn not_known(tpids: &[u16], native_vlan: Option<u16>) -> Self {
        TagRules {
            transparent: false,
            tpids: tpids.iter().copied().collect(),
            native_vlan,
            native_tagged: TagAction::Unknown(
                "tagged frame of the native VLAN, device behaviour not known".into(),
            ),
            priority_tagged: TagAction::Unknown(
                "frame of VLAN 0, device behaviour not known".into(),
            ),
            stacked: BTreeSet::new(),
            unknown: BTreeMap::new(),
            unknown_range: None,
            direct: BTreeMap::new(),
            selective_push: BTreeMap::new(),
        }
    }
}

/// The values from 0 to 65535 that are not in `set`, as ranges.
fn outside(set: &BTreeSet<u16>) -> Vec<(u16, u16)> {
    let mut out = Vec::new();
    let mut lo: u32 = 0;
    for &v in set {
        if u32::from(v) > lo {
            out.push((lo as u16, v - 1));
        }
        lo = u32::from(v) + 1;
    }
    if lo <= 65535 {
        out.push((lo as u16, 65535));
    }
    out
}

/// Sorts the tagged frames of `rest` that no VLAN of the port takes by the
/// tag rules. It puts the branches of the frames that end at the port in
/// `out`, and gives the frames of the native VLAN with no tag and the frames
/// with no tag. `no_vlan` is the reason of a drop of a tag of no VLAN of the
/// port.
fn other_tags(
    meta: &Meta,
    rules: &TagRules,
    rest: PacketSet,
    ctx: &Context,
    state: &FlowState,
    no_vlan: &str,
    out: &mut Vec<Branch>,
) -> PacketSet {
    let not_known = |set: PacketSet, why: &str, out: &mut Vec<Branch>| {
        push_nonempty(
            out,
            meta.unknown(
                set,
                ReasonCode::UnknownAttribute,
                why.to_string(),
                ctx,
                state,
            ),
        );
    };
    let s = rest.split(&exact(MatchFields {
        vlan: PortCond::In(vec![(0, 4095)]),
        vlan_tpid: PortCond::In(outside(&rules.tpids)),
        ..MatchFields::any()
    }));
    not_known(s.matched, "TPID of the frame not read by the port", out);
    not_known(s.uncertain, "frame tag not known", out);
    let mut rest = s.unmatched;
    for (v, why) in &rules.unknown {
        let s = rest.split(&vlan_is(*v, &rules.tpids));
        not_known(s.matched, why, out);
        not_known(s.uncertain, "frame tag not known", out);
        rest = s.unmatched;
    }
    if let Some((range, why)) = &rules.unknown_range {
        let s = rest.split(&exact(MatchFields {
            vlan: PortCond::In(vec![*range]),
            ..MatchFields::any()
        }));
        not_known(s.matched, why, out);
        not_known(s.uncertain, "frame tag not known", out);
        rest = s.unmatched;
    }
    let mut native = rest.empty();
    let special = rules
        .native_vlan
        .filter(|v| *v != 0)
        .map(|v| (v, &rules.native_tagged, "tagged frame of the native VLAN"))
        .into_iter()
        .chain([(0, &rules.priority_tagged, "frame of VLAN 0")]);
    for (v, action, what) in special {
        let s = rest.split(&vlan_is(v, &rules.tpids));
        not_known(s.uncertain, "frame tag not known", out);
        rest = s.unmatched;
        match action {
            TagAction::Native => native = native.union(&s.matched.set_vlan(None)),
            TagAction::Drop => push_nonempty(
                out,
                meta.drop(s.matched, ReasonCode::Denied, what.to_string(), ctx, state),
            ),
            TagAction::Unknown(why) => not_known(s.matched, why, out),
        }
    }
    let s = rest.split(&any_tag());
    push_nonempty(
        out,
        meta.drop(
            s.matched,
            ReasonCode::Denied,
            no_vlan.to_string(),
            ctx,
            state,
        ),
    );
    not_known(s.uncertain, "frame tag not known", out);
    s.unmatched.union(&native)
}

/// The branches of a layer 2 function: the function runs on the frames
/// with no inner VLAN tag, and a frame with an inner tag is unknown.
pub(crate) fn with_inner_tag(
    meta: &Meta,
    input: &PacketSet,
    ctx: &Context,
    state: &FlowState,
    f: impl FnOnce(&PacketSet) -> Vec<Branch>,
) -> Vec<Branch> {
    with_two_tags(meta, input, ctx, state, |two, _| two.clone(), f)
}

/// The branches of a layer 2 function. `f` runs on the frames with no inner
/// VLAN tag. `two` adds the branches of the frames with an inner tag that it
/// takes and returns the other frames with an inner tag, which are unknown.
pub(crate) fn with_two_tags(
    meta: &Meta,
    input: &PacketSet,
    ctx: &Context,
    state: &FlowState,
    two: impl FnOnce(&PacketSet, &mut Vec<Branch>) -> PacketSet,
    f: impl FnOnce(&PacketSet) -> Vec<Branch>,
) -> Vec<Branch> {
    if input.is_empty() {
        return Vec::new();
    }
    let (inner, rest) = input.split_inner_vlan();
    if inner.is_empty() {
        return f(input);
    }
    let mut out = if rest.is_empty() {
        Vec::new()
    } else {
        f(&rest)
    };
    let inner = two(&inner, &mut out);
    push_nonempty(
        &mut out,
        meta.unknown(
            inner,
            ReasonCode::UnknownAttribute,
            "2 VLAN tags, device behaviour not known",
            ctx,
            state,
        ),
    );
    out
}

/// The branches of a layer 2 function of a bridge domain. `f` runs on each
/// frame of a bridge domain in `stacked`, and on the frames with no inner
/// VLAN tag of each other bridge domain.
fn in_bridge_domain(
    meta: &Meta,
    stacked: &BTreeSet<BridgeDomainId>,
    input: &PacketSet,
    ctx: &Context,
    state: &FlowState,
    f: impl FnOnce(&PacketSet) -> Vec<Branch>,
) -> Vec<Branch> {
    if ctx
        .bridge_domain
        .known()
        .is_some_and(|bd| stacked.contains(bd))
    {
        if input.is_empty() {
            return Vec::new();
        }
        f(input)
    } else {
        with_inner_tag(meta, input, ctx, state, f)
    }
}

/// A MAC with its provenance and the packets that it applies to.
type Resolved = (Mac, Vec<SourceSpan>, PacketSet);

/// A destination MAC of a host resolution with its provenance, its packets,
/// the word of the trace and the candidate of a gateway.
type Target = (
    Mac,
    Vec<SourceSpan>,
    PacketSet,
    &'static str,
    Option<Alternative>,
);

/// A host with its MAC address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostMac {
    pub mac: Mac,
    pub spans: Vec<SourceSpan>,
}

impl AsRef<[HostMac]> for HostMac {
    fn as_ref(&self) -> &[HostMac] {
        std::slice::from_ref(self)
    }
}

mod owners;
pub use owners::{HostOwners, SharedHosts};

/// Host resolution backed by an independently owned table.
pub type HostResolution<H = HostMac> = HostAttachment<TriePrefixTable<H>>;

/// The attachment point of hosts on a port or an SSID. It sets the source
/// MAC from the source address and the destination MAC from the destination
/// address: the MAC of a host on a local network, or else the MAC of the
/// gateway. With 2 or more gateways, the packets to a remote address go to
/// each gateway as a candidate with the assumption of its MAC. The frame
/// leaves the host without a tag.
#[derive(Clone, Debug, PartialEq)]
pub struct HostAttachment<T> {
    pub meta: Meta,
    /// The attachment point, for example `port/15` or `wlan/office`.
    pub interface: InterfaceId,
    /// The MAC of each known host address.
    pub hosts: T,
    /// The networks of the attachment point.
    pub local: Vec<Prefix>,
    /// The MACs of the gateways of the attachment point, with no 2 of the
    /// same MAC, in the order of the MACs.
    pub gateway: Vec<HostMac>,
    pub next: FunctionId,
}

impl<T: HostOwners> HostAttachment<T> {
    fn by_address(
        &self,
        field: AddrField,
        input: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        out: &mut Vec<Branch>,
    ) -> (Vec<Resolved>, PacketSet, PacketSet) {
        let (unknown, known) = input.by_unknown_address(field);
        let part = known.partition_by_prefix(field, self.hosts.table());
        let mut found = Vec::new();
        for (prefix, entry, packets) in part.matched {
            let owners = entry.as_ref();
            if let [h] = owners {
                found.push((h.mac, self.hosts.evidence(prefix, h).to_vec(), packets));
                continue;
            }
            if field == AddrField::Src
                && let Some(local) = self.hosts.source(prefix)
                && let Some(h) = owners.iter().find(|h| h.mac == local)
            {
                found.push((h.mac, self.hosts.evidence(prefix, h).to_vec(), packets));
                continue;
            }
            let names = owners
                .iter()
                .map(|h| format!("{:?}", h.mac))
                .collect::<Vec<_>>()
                .join(", ");
            let spans = owners
                .iter()
                .flat_map(|h| self.hosts.evidence(prefix, h).iter().cloned())
                .collect();
            out.push(
                self.meta
                    .unknown(
                        packets,
                        ReasonCode::AmbiguousOwner,
                        format!("the owners of {prefix} have MAC addresses {names}"),
                        ctx,
                        state,
                    )
                    .with_spans(spans),
            );
        }
        (found, part.unmatched, unknown.union(&part.uncertain))
    }
}

impl<T> NetFunction for HostAttachment<T>
where
    T: HostOwners + std::fmt::Debug + PartialEq + Send + Sync + 'static,
{
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::Ingress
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
        vec![
            rsim_core::HeaderField::L2Priority,
            rsim_core::HeaderField::InnerL2Priority,
        ]
    }
    fn enters_device(&self) -> bool {
        true
    }

    fn each_span(&self, f: &mut dyn FnMut(&rsim_core::SourceSpan)) {
        for s in &self.meta.provenance {
            f(s);
        }
        for (prefix, h) in self.hosts.table().entries() {
            for s in h
                .as_ref()
                .iter()
                .flat_map(|h| self.hosts.evidence(prefix, h))
            {
                f(s);
            }
        }
        for s in self.gateway.iter().flat_map(|g| &g.spans) {
            f(s);
        }
    }

    fn ingress_interface(&self) -> Option<&InterfaceId> {
        Some(&self.interface)
    }
    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Device, ContextAttr::IngressInterface]
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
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

impl<T: HostOwners> HostAttachment<T> {
    fn apply_with_room(
        &self,
        input: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        room: usize,
    ) -> Vec<Branch> {
        let c = ctx.enter_device(self.meta.device.clone(), self.interface.clone());
        with_inner_tag(&self.meta, input, &c, state, |input| {
            let mut out = Vec::new();
            let unknown = |set: PacketSet, detail: String, out: &mut Vec<Branch>| {
                push_nonempty(
                    out,
                    self.meta
                        .unknown(set, ReasonCode::UnknownAttribute, detail, &c, state),
                );
            };
            let (sources, src_none, src_unc) =
                self.by_address(AddrField::Src, input, &c, state, &mut out);
            unknown(src_none, "no MAC of the source address".into(), &mut out);
            unknown(src_unc, "source address not known".into(), &mut out);
            let local_trie: Option<TriePrefixTable<()>> = (self.local.len() > 1).then(|| {
                let mut t = TriePrefixTable::new();
                for p in &self.local {
                    t.insert(*p, ());
                }
                t
            });
            for (src_mac, src_spans, set) in sources {
                if out.len() > room {
                    return out;
                }
                let (on_links, unmatched, unc) = match self.local.as_slice() {
                    [] => (Vec::new(), set, input.empty()),
                    [only] => {
                        let s = set.split_prefix(AddrField::Dst, *only);
                        let matched = if s.matched.is_empty() {
                            Vec::new()
                        } else {
                            vec![s.matched]
                        };
                        (matched, s.unmatched, s.uncertain)
                    }
                    _ => {
                        let part = set.partition_by_prefix(
                            AddrField::Dst,
                            local_trie.as_ref().expect("built for len > 1"),
                        );
                        (
                            part.matched.into_iter().map(|(_, _, s)| s).collect(),
                            part.unmatched,
                            part.uncertain,
                        )
                    }
                };
                unknown(unc, "destination address not known".into(), &mut out);
                let mut targets: Vec<Target> = Vec::new();
                for on_link in on_links {
                    let (dst, none, unc) =
                        self.by_address(AddrField::Dst, &on_link, &c, state, &mut out);
                    unknown(none, "no MAC of the local destination".into(), &mut out);
                    unknown(unc, "destination address not known".into(), &mut out);
                    targets.extend(dst.into_iter().map(|(m, s, p)| (m, s, p, "the host", None)));
                }
                let count = u32::try_from(self.gateway.len()).expect("too many gateways");
                match self.gateway.as_slice() {
                    [] => unknown(unmatched, "no gateway".into(), &mut out),
                    [g] => targets.push((g.mac, g.spans.clone(), unmatched, "the gateway", None)),
                    _ if unmatched.is_empty() => {}
                    many if many.len()
                        > room.saturating_sub(out.len()).saturating_sub(targets.len()) =>
                    {
                        out.push(
                            self.meta
                                .over_limit(unmatched, &c, state)
                                .with_spans(src_spans.clone()),
                        );
                    }
                    many => {
                        let key: std::sync::Arc<str> = format!("gateway from {src_mac:?}").into();
                        for (i, g) in many.iter().enumerate() {
                            let alt = Alternative {
                                kind: AlternativeKind::Candidate,
                                choice: self.meta.id.clone(),
                                key: key.clone(),
                                index: u32::try_from(i).expect("too many gateways"),
                                count,
                                label: format!("gateway {:?}", g.mac),
                            };
                            targets.push((
                                g.mac,
                                g.spans.clone(),
                                unmatched.clone(),
                                "the gateway",
                                Some(alt),
                            ));
                        }
                    }
                }
                for (dst_mac, dst_spans, set, what, alt) in targets {
                    let rw = Rewrite {
                        src_mac: Some(FieldValue::Known(src_mac)),
                        dst_mac: Some(FieldValue::Known(dst_mac)),
                        ..Rewrite::default()
                    };
                    let mut b = self.meta.forward(
                        set.rewrite(&rw).set_vlan(None),
                        &self.next,
                        ReasonCode::Resolved,
                        format!("from {src_mac:?} to {what} {dst_mac:?}"),
                        c.clone(),
                        state,
                    );
                    b.spans = src_spans.iter().chain(&dst_spans).cloned().collect();
                    if let Some(a) = alt {
                        b = b.with_alternative(a).with_assumption(format!(
                            "the host sends to the gateway MAC {dst_mac:?}"
                        ));
                    }
                    push_nonempty(&mut out, b);
                }
            }
            out
        })
    }
}

/// The attachment point of a host whose place is not known, for example a
/// client of the controller whose network is not the network of its port.
/// Each packet from the host is unknown.
#[derive(Clone, Debug, PartialEq)]
pub struct Unplaced {
    pub meta: Meta,
    /// The attachment point, for example `unplaced/h1-005351`.
    pub interface: InterfaceId,
    /// Why the host is not placed.
    pub detail: String,
}

impl NetFunction for Unplaced {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::Ingress);

    fn ingress_interface(&self) -> Option<&InterfaceId> {
        Some(&self.interface)
    }
    fn enters_device(&self) -> bool {
        true
    }
    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Device, ContextAttr::IngressInterface]
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        Vec::new()
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let c = ctx.enter_device(self.meta.device.clone(), self.interface.clone());
        let mut out = Vec::new();
        push_nonempty(
            &mut out,
            self.meta.unknown(
                input.clone(),
                ReasonCode::UnknownAttribute,
                self.detail.clone(),
                &c,
                state,
            ),
        );
        out
    }
}

/// A frame enters a switch port. It sets the ingress port and the bridge
/// domain from the tag of the frame.
#[derive(Clone, Debug, PartialEq)]
pub struct PortIngress {
    pub meta: Meta,
    pub port: PortId,
    /// The bridge domain of an untagged frame.
    pub native: Option<BridgeDomainId>,
    /// The bridge domain of each tag.
    pub tagged: BTreeMap<u16, BridgeDomainId>,
    pub tags: TagRules,
    pub next: FunctionId,
}

impl NetFunction for PortIngress {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::PortIngress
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
    /// A frame of VLAN 0 or with the tag of the native VLAN loses its tag
    /// and its priority.
    fn qos_writes(&self) -> Vec<rsim_core::HeaderField> {
        vec![
            rsim_core::HeaderField::L2Priority,
            rsim_core::HeaderField::InnerL2Priority,
        ]
    }

    fn enters_device(&self) -> bool {
        true
    }
    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![
            ContextAttr::Device,
            ContextAttr::IngressPort,
            ContextAttr::BridgeDomain,
        ]
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut successors = vec![self.next.clone()];
        successors.extend(self.tags.direct.values().cloned());
        successors.sort();
        successors.dedup();
        successors
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let mut c = ctx.cross_device();
        c.device = Attr::Known(self.meta.device.clone());
        c.ingress_port = Attr::Known(self.port.clone());
        let to = |set: PacketSet, bd: &BridgeDomainId, tag: String, out: &mut Vec<Branch>| {
            let mut c = c.clone();
            c.bridge_domain = Attr::Known(bd.clone());
            push_nonempty(
                out,
                self.meta.forward(
                    set,
                    self.tags.direct.get(bd).unwrap_or(&self.next),
                    ReasonCode::Classified,
                    format!("port {} {tag}, bridge domain {bd}", self.port),
                    c,
                    state,
                ),
            );
        };
        let stacked = |two: &PacketSet, out: &mut Vec<Branch>| {
            let mut rest = two.clone();
            for v in &self.tags.stacked {
                let Some(bd) = self.tagged.get(v) else {
                    continue;
                };
                let s = rest.split(&vlan_is(*v, &self.tags.tpids));
                to(s.matched, bd, format!("VLAN {v} over an inner tag"), out);
                push_nonempty(
                    out,
                    self.meta.unknown(
                        s.uncertain,
                        ReasonCode::UnknownAttribute,
                        "frame tag not known",
                        &c,
                        state,
                    ),
                );
                rest = s.unmatched;
            }
            if self.tags.transparent
                && let Some(bd) = &self.native
            {
                to(rest, bd, "without VLAN filtering".into(), out);
                return two.empty();
            }
            rest
        };
        with_two_tags(&self.meta, input, &c, state, stacked, |input| {
            let mut out = Vec::new();
            let mut rest = input.clone();
            let mut unclear = input.empty();
            for (cvlan, (stag, bd)) in &self.tags.selective_push {
                let s = rest.split(&vlan_is(*cvlan, &self.tags.tpids));
                if !s.matched.is_empty() {
                    let pushed = s.matched.push_vlan(stag.vlan, stag.tpid);
                    to(
                        pushed.done,
                        bd,
                        format!("VLAN {cvlan} pushed {}", stag.text()),
                        &mut out,
                    );
                    push_nonempty(
                        &mut out,
                        self.meta.unknown(
                            pushed.full,
                            ReasonCode::UnknownAttribute,
                            format!("2 VLAN tags before the push on port {}", self.port),
                            &c,
                            state,
                        ),
                    );
                }
                unclear = unclear.union(&s.uncertain);
                rest = s.unmatched;
            }
            for (v, bd) in &self.tagged {
                let s = rest.split(&vlan_is(*v, &self.tags.tpids));
                to(s.matched, bd, format!("VLAN {v}"), &mut out);
                unclear = unclear.union(&s.uncertain);
                rest = s.unmatched;
            }
            push_nonempty(
                &mut out,
                self.meta.unknown(
                    unclear,
                    ReasonCode::UnknownAttribute,
                    "frame tag not known",
                    &c,
                    state,
                ),
            );
            if self.tags.transparent
                && let Some(bd) = &self.native
            {
                to(rest, bd, "without VLAN filtering".into(), &mut out);
                return out;
            }
            let untagged = other_tags(
                &self.meta,
                &self.tags,
                rest,
                &c,
                state,
                &format!("VLAN not on port {}", self.port),
                &mut out,
            );
            match &self.native {
                Some(bd) => to(untagged, bd, "untagged".into(), &mut out),
                None => push_nonempty(
                    &mut out,
                    self.meta.drop(
                        untagged,
                        ReasonCode::Denied,
                        format!("no native VLAN on port {}", self.port),
                        &c,
                        state,
                    ),
                ),
            }
            out
        })
    }
}

/// The stable port state or the evidence gap preventing a decision.
#[derive(Clone, Debug, PartialEq)]
pub struct BridgePortDecision {
    pub forwarding: Option<bool>,
    pub reason: String,
    pub spans: Vec<SourceSpan>,
}

/// The spanning tree state of a port by bridge domain.
#[derive(Clone, Debug, PartialEq)]
pub struct BridgePortState {
    pub meta: Meta,
    pub port: PortId,
    pub blocked: BTreeMap<BridgeDomainId, SourceSpan>,
    pub decisions: BTreeMap<BridgeDomainId, BridgePortDecision>,
    pub next: FunctionId,
}

impl NetFunction for BridgePortState {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::BridgeDomainSelection);

    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::BridgeDomain]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![Dependency::Interface(
            self.meta.device.clone(),
            InterfaceId::new(self.port.as_str()),
        )]
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        for span in self.meta.provenance.iter().chain(self.blocked.values()) {
            f(span);
        }
        for decision in self.decisions.values() {
            for span in &decision.spans {
                f(span);
            }
        }
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        let Some(bd) = ctx.bridge_domain.known() else {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::UnknownAttribute,
                "bridge domain not known",
                ctx,
                state,
            )];
        };
        if let Some(decision) = self.decisions.get(bd) {
            let branch = match decision.forwarding {
                Some(true) => self.meta.forward(
                    input.clone(),
                    &self.next,
                    ReasonCode::Passed,
                    &decision.reason,
                    ctx.clone(),
                    state,
                ),
                Some(false) => self.meta.drop(
                    input.clone(),
                    ReasonCode::Denied,
                    &decision.reason,
                    ctx,
                    state,
                ),
                None => self.meta.unknown(
                    input.clone(),
                    ReasonCode::IncompleteTable,
                    &decision.reason,
                    ctx,
                    state,
                ),
            };
            return vec![branch.with_spans(decision.spans.clone())];
        }
        if let Some(span) = self.blocked.get(bd) {
            return vec![
                self.meta
                    .drop(
                        input.clone(),
                        ReasonCode::Denied,
                        format!(
                            "spanning tree blocks port {} in bridge domain {bd}",
                            self.port
                        ),
                        ctx,
                        state,
                    )
                    .with_spans(vec![span.clone()]),
            ];
        }
        vec![self.meta.forward(
            input.clone(),
            &self.next,
            ReasonCode::Passed,
            format!("port {} in bridge domain {bd}", self.port),
            ctx.clone(),
            state,
        )]
    }
}

/// A wireless client joins the bridge domain of its SSID.
#[derive(Clone, Debug, PartialEq)]
pub struct WirelessAttachment {
    pub meta: Meta,
    /// The SSID as a port, for example `wlan/office`.
    pub port: PortId,
    pub bridge_domain: BridgeDomainId,
    pub next: FunctionId,
}

impl NetFunction for WirelessAttachment {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::WirelessAttachment);

    fn enters_device(&self) -> bool {
        true
    }
    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![
            ContextAttr::Device,
            ContextAttr::IngressPort,
            ContextAttr::BridgeDomain,
        ]
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let mut c = ctx.cross_device();
        c.device = Attr::Known(self.meta.device.clone());
        c.ingress_port = Attr::Known(self.port.clone());
        c.bridge_domain = Attr::Known(self.bridge_domain.clone());
        with_inner_tag(&self.meta, input, &c, state, |input| {
            vec![self.meta.forward(
                input.clone(),
                &self.next,
                ReasonCode::Classified,
                format!("{}, bridge domain {}", self.port, self.bridge_domain),
                c.clone(),
                state,
            )]
        })
    }
}

/// An entry of a MAC table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacEntry {
    pub port: PortId,
    pub spans: Vec<SourceSpan>,
}

/// The MACs of one bridge domain of a [`MacTables`] in MAC order, each with
/// the index of its port and the index of its spans.
#[derive(Clone, Debug, Default, PartialEq)]
struct MacDomain {
    macs: Vec<Mac>,
    /// The index of the port and of the spans of each MAC.
    rows: Vec<(u32, u32)>,
}

/// The member restrictions and eligible flood copies for frames received
/// over a vPC peer link. Each switch computes these once for its lookups.
#[derive(Clone, Debug, PartialEq)]
pub struct PeerForwarding {
    pub egress: BTreeMap<PortId, FunctionId>,
    pub flood: FunctionId,
}

/// The MAC tables of a [`MacLookup`]. The ports and the span lists are
/// interned in sorted order, so 2 tables with the same entries are equal.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MacTables {
    from_peer: bool,
    peer_forwarding: Option<Arc<PeerForwarding>>,
    unresolved_local: BTreeMap<BridgeDomainId, Vec<(Prefix, String, SourceSpan)>>,
    direct: BTreeMap<FunctionId, (BTreeSet<BridgeDomainId>, FunctionId)>,
    domains: BTreeMap<BridgeDomainId, MacDomain>,
    conflicts: BTreeMap<BridgeDomainId, BTreeSet<Mac>>,
    denied: BTreeMap<(BridgeDomainId, Mac), String>,
    ports: Vec<PortId>,
    spans: Vec<Vec<SourceSpan>>,
}

impl From<&BTreeMap<BridgeDomainId, BTreeMap<Mac, MacEntry>>> for MacTables {
    fn from(tables: &BTreeMap<BridgeDomainId, BTreeMap<Mac, MacEntry>>) -> Self {
        let entries = || tables.values().flat_map(BTreeMap::values);
        let ports: BTreeSet<&PortId> = entries().map(|e| &e.port).collect();
        let ports: Vec<PortId> = ports.into_iter().cloned().collect();
        let spans: BTreeSet<&Vec<SourceSpan>> = entries().map(|e| &e.spans).collect();
        let spans: Vec<Vec<SourceSpan>> = spans.into_iter().cloned().collect();
        let index = |i: usize| u32::try_from(i).expect("fewer entries than u32::MAX");
        let domains = tables
            .iter()
            .map(|(bd, t)| {
                // Broadcast is never a learned unicast destination.
                let unicast = |m: &&Mac| m.0 != [0xff; 6];
                let rows = t
                    .iter()
                    .filter(|(m, _)| unicast(m))
                    .map(|(_, e)| {
                        let port = ports.binary_search(&e.port).expect("an interned port");
                        let sp = spans
                            .binary_search(&e.spans)
                            .expect("an interned span list");
                        (index(port), index(sp))
                    })
                    .collect();
                let domain = MacDomain {
                    macs: t.keys().filter(unicast).copied().collect(),
                    rows,
                };
                (bd.clone(), domain)
            })
            .collect();
        MacTables {
            from_peer: false,
            peer_forwarding: None,
            unresolved_local: BTreeMap::new(),
            direct: BTreeMap::new(),
            domains,
            conflicts: BTreeMap::new(),
            denied: BTreeMap::new(),
            ports,
            spans,
        }
    }
}

impl From<BTreeMap<BridgeDomainId, BTreeMap<Mac, MacEntry>>> for MacTables {
    fn from(tables: BTreeMap<BridgeDomainId, BTreeMap<Mac, MacEntry>>) -> Self {
        MacTables::from(&tables)
    }
}

impl MacTables {
    /// Mark frames at the lookup dedicated to peer-link ingress.
    pub fn with_peer_ingress(mut self) -> Self {
        self.from_peer = true;
        self
    }

    /// A frame can come back to this table after routing on the same
    /// switch. Apply peer-link restrictions to its new destination too.
    pub fn with_peer_forwarding(mut self, paths: Option<Arc<PeerForwarding>>) -> Self {
        self.peer_forwarding = paths;
        self
    }

    /// Local addresses with no observed MAC. On a lookup miss the bridge
    /// might itself accept this destination instead of flooding it.
    pub fn with_unresolved_local(
        mut self,
        addresses: BTreeMap<BridgeDomainId, Vec<(Prefix, String, SourceSpan)>>,
    ) -> Self {
        self.unresolved_local = addresses;
        self
    }

    /// Keep a port's original egress for domains outside a new gate.
    /// Key by next function so that a policy overriding an egress still runs.
    pub fn with_direct(
        mut self,
        paths: BTreeMap<FunctionId, (BTreeSet<BridgeDomainId>, FunctionId)>,
    ) -> Self {
        self.direct = paths;
        self
    }

    /// Each possible owner of the entry rejects the frame.
    pub fn with_denied_owners(mut self, denied: BTreeMap<(BridgeDomainId, Mac), String>) -> Self {
        self.denied = denied;
        self
    }

    /// Multiple ports claim these entries in the same domain.
    pub fn with_conflicts(mut self, conflicts: BTreeMap<BridgeDomainId, BTreeSet<Mac>>) -> Self {
        self.conflicts = conflicts;
        self
    }

    /// The entry of a MAC in a bridge domain.
    pub fn get(&self, bd: &BridgeDomainId, mac: &Mac) -> Option<MacEntry> {
        if self.conflicts.get(bd).is_some_and(|ms| ms.contains(mac)) {
            return None;
        }
        let d = self.domains.get(bd)?;
        let i = d.macs.binary_search(mac).ok()?;
        Some(self.entry(d.rows[i]))
    }

    /// The entries of a bridge domain, in MAC order.
    pub fn entries(&self, bd: &BridgeDomainId) -> Vec<(Mac, MacEntry)> {
        self.domains
            .get(bd)
            .into_iter()
            .flat_map(|d| d.macs.iter().zip(&d.rows))
            .filter(|(m, _)| !self.conflicts.get(bd).is_some_and(|ms| ms.contains(*m)))
            .map(|(m, r)| (*m, self.entry(*r)))
            .collect()
    }

    fn entry(&self, (port, spans): (u32, u32)) -> MacEntry {
        MacEntry {
            port: self.ports[port as usize].clone(),
            spans: self.spans[spans as usize].clone(),
        }
    }

    /// True if no bridge domain has a MAC.
    pub fn is_empty(&self) -> bool {
        self.domains.values().all(|d| d.macs.is_empty())
    }

    pub fn shrink_to_fit(&mut self) {
        for d in self.domains.values_mut() {
            d.macs.shrink_to_fit();
            d.rows.shrink_to_fit();
        }
        self.ports.shrink_to_fit();
        self.spans.shrink_to_fit();
    }
}

/// The number of MACs of a branch of a [`MacLookup`] whose spans the branch
/// holds.
const MAC_SAMPLE: usize = 8;

/// Looks up the destination MAC in the bridge domain. A broadcast or an
/// unknown MAC goes to the flood. A frame to its own ingress port is
/// dropped, except on a hairpin port such as an SSID, where the clients
/// share one port.
#[derive(Clone, Debug, PartialEq)]
pub struct MacLookup {
    pub meta: Meta,
    pub tables: MacTables,
    /// The egress function of each port.
    pub egress: BTreeMap<PortId, FunctionId>,
    pub flood: FunctionId,
    /// The ports that can send a frame back out of the port it came in on.
    pub hairpin: BTreeSet<PortId>,
    /// The MACs whose reach from an ingress port is not known, for example
    /// the clients of an SSID. A frame of the ingress port to such a MAC is
    /// `Unknown`.
    pub blocked: BTreeMap<PortId, BTreeSet<Mac>>,
    /// The bridge domains whose frames can have an inner tag.
    pub stacked: BTreeSet<BridgeDomainId>,
}

impl NetFunction for MacLookup {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::MacLookup);

    fn each_span(&self, f: &mut dyn FnMut(&rsim_core::SourceSpan)) {
        for s in &self.meta.provenance {
            f(s);
        }
        for s in self.tables.spans.iter().flatten() {
            f(s);
        }
    }

    fn shrink_to_fit(&mut self) {
        self.tables.shrink_to_fit();
    }

    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::BridgeDomain, ContextAttr::IngressPort]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut v: Vec<FunctionId> = self.egress.values().cloned().collect();
        if let Some(peer) = &self.tables.peer_forwarding {
            v.extend(peer.egress.values().cloned());
            v.push(peer.flood.clone());
        }
        v.extend(
            self.egress
                .values()
                .filter_map(|id| self.tables.direct.get(id).map(|p| p.1.clone())),
        );
        v.push(self.flood.clone());
        v.sort();
        v.dedup();
        v
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        in_bridge_domain(&self.meta, &self.stacked, input, ctx, state, |input| {
            let Some(bd) = ctx.bridge_domain.known() else {
                return vec![self.meta.unknown(
                    input.clone(),
                    ReasonCode::UnknownAttribute,
                    "bridge domain not known",
                    ctx,
                    state,
                )];
            };
            let mut out = Vec::new();
            let peer = self
                .tables
                .peer_forwarding
                .as_ref()
                .filter(|_| state.peer_ingress() == Some(&self.meta.device));
            let domain = self.tables.domains.get(bd).filter(|d| !d.macs.is_empty());
            let (rest, unclear) = if let Some(domain) = domain {
                let inport = ctx.ingress_port.known();
                let blocked = inport.and_then(|p| self.blocked.get(p));
                let conflicts = self.tables.conflicts.get(bd);
                // The group after the last port holds the contested addresses.
                let conflict = u32::try_from(self.tables.ports.len()).expect("port count") * 2;
                let key = |i: usize| {
                    let mac = &domain.macs[i];
                    if conflicts.is_some_and(|ms| ms.contains(mac)) {
                        if self.tables.denied.contains_key(&(bd.clone(), *mac)) {
                            return conflict + 1 + u32::try_from(i).expect("MAC index");
                        }
                        return conflict;
                    }
                    let isolated = blocked.is_some_and(|m| m.contains(mac));
                    domain.rows[i].0 * 2 + u32::from(isolated)
                };
                let mp = input.partition_by_dst_mac_groups(&domain.macs, &key);
                for g in mp.groups {
                    let matched = g.packets;
                    if matched.is_empty() {
                        continue;
                    }
                    let named = match g.values.as_slice() {
                        [i] => format!("{:?}", domain.macs[*i]),
                        v => format!("{} MACs", v.len()),
                    };
                    let mut span_ids: Vec<u32> = Vec::new();
                    for &i in g.values.iter().take(MAC_SAMPLE) {
                        if !span_ids.contains(&domain.rows[i].1) {
                            span_ids.push(domain.rows[i].1);
                        }
                    }
                    let spans: Vec<SourceSpan> = span_ids
                        .iter()
                        .flat_map(|&i| self.tables.spans[i as usize].iter().cloned())
                        .collect();
                    if g.key > conflict {
                        let mac = domain.macs[g.values[0]];
                        let why = &self.tables.denied[&(bd.clone(), mac)];
                        out.push(
                            self.meta
                                .drop(
                                    matched,
                                    ReasonCode::Denied,
                                    format!(
                                        "{named} on multiple ports in {bd}. All are down. {why}"
                                    ),
                                    ctx,
                                    state,
                                )
                                .with_spans(spans),
                        );
                        continue;
                    }
                    if g.key == conflict {
                        out.push(
                            self.meta
                                .unknown(
                                    matched,
                                    ReasonCode::AmbiguousOwner,
                                    format!("{named} on multiple ports in bridge domain {bd}"),
                                    ctx,
                                    state,
                                )
                                .with_spans(spans),
                        );
                        continue;
                    }
                    let port = &self.tables.ports[(g.key / 2) as usize];
                    let isolated = g.key % 2 == 1;
                    let b = if !matches!(ctx.ingress_port, Attr::Known(_))
                        && (!self.blocked.is_empty() || !self.hairpin.contains(port))
                    {
                        self.meta.unknown(
                            matched,
                            ReasonCode::UnknownAttribute,
                            "ingress port not known",
                            ctx,
                            state,
                        )
                    } else if isolated {
                        self.meta.unknown(
                            matched,
                            ReasonCode::UnhandledStanza,
                            format!(
                                "{named}: reach from port {} not known",
                                inport.expect("an isolated port is known")
                            ),
                            ctx,
                            state,
                        )
                    } else if inport == Some(port) && !self.hairpin.contains(port) {
                        self.meta.drop(
                            matched,
                            ReasonCode::Denied,
                            format!("{named} on ingress port {port}"),
                            ctx,
                            state,
                        )
                    } else if let Some(next) = peer
                        .and_then(|p| p.egress.get(port))
                        .or_else(|| self.egress.get(port))
                    {
                        let next = self
                            .tables
                            .direct
                            .get(next)
                            .filter(|(domains, _)| domains.contains(bd))
                            .map_or(next, |(_, id)| id);
                        self.meta.forward(
                            matched,
                            next,
                            ReasonCode::Resolved,
                            format!("{named} on port {port}, bridge domain {bd}"),
                            ctx.clone(),
                            state,
                        )
                    } else {
                        self.meta.unknown(
                            matched,
                            ReasonCode::IncompleteTable,
                            format!("no egress function of port {port}"),
                            ctx,
                            state,
                        )
                    };
                    push_nonempty(&mut out, b.with_spans(spans));
                }
                (mp.unmatched, mp.uncertain)
            } else {
                (input.clone(), input.empty())
            };
            let mut rest = rest;
            for (p, reason, span) in self.tables.unresolved_local.get(bd).into_iter().flatten() {
                let s = rest.split_prefix(AddrField::Dst, *p);
                push_nonempty(
                    &mut out,
                    self.meta
                        .unknown(
                            s.matched.union(&s.uncertain),
                            ReasonCode::UnknownAttribute,
                            reason.clone(),
                            ctx,
                            state,
                        )
                        .with_spans(vec![span.clone()]),
                );
                rest = s.unmatched;
            }
            push_nonempty(
                &mut out,
                self.meta.forward(
                    rest,
                    peer.map_or(&self.flood, |p| &p.flood),
                    ReasonCode::Classified,
                    format!("broadcast or unknown MAC, bridge domain {bd}"),
                    ctx.clone(),
                    state,
                ),
            );
            push_nonempty(
                &mut out,
                self.meta.unknown(
                    unclear,
                    ReasonCode::UnknownAttribute,
                    "destination MAC not known",
                    ctx,
                    state,
                ),
            );
            if self.tables.from_peer {
                for branch in &mut out {
                    branch.state.enter_peer_link(&self.meta.device);
                }
            }
            out
        })
    }
}

/// Sends one copy of the frames to each forwarding port of the bridge
/// domain, except the ingress port.
#[derive(Clone, Debug, PartialEq)]
pub struct Flood {
    pub meta: Meta,
    /// The forwarding ports of each bridge domain with their egress
    /// function, in port order.
    pub ports: BTreeMap<BridgeDomainId, Vec<(PortId, FunctionId)>>,
    /// The bridge domains whose frames can have an inner tag.
    pub stacked: BTreeSet<BridgeDomainId>,
}

impl NetFunction for Flood {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::Flood);

    fn apply_bounded(
        &self,
        input: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        room: usize,
    ) -> Option<Vec<Branch>> {
        if let (Some(bd), Some(port)) = (ctx.bridge_domain.known(), ctx.ingress_port.known())
            && let Some(ports) = self.ports.get(bd)
            && ports.iter().filter(|(p, _)| p != port).nth(room).is_some()
        {
            return None;
        }
        Some(self.apply(input, ctx, state))
    }

    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::BridgeDomain, ContextAttr::IngressPort]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut v: Vec<FunctionId> = self
            .ports
            .values()
            .flat_map(|p| p.iter().map(|x| x.1.clone()))
            .collect();
        v.sort();
        v.dedup();
        v
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        in_bridge_domain(&self.meta, &self.stacked, input, ctx, state, |input| {
            let Some(bd) = ctx.bridge_domain.known() else {
                return vec![self.meta.unknown(
                    input.clone(),
                    ReasonCode::UnknownAttribute,
                    "bridge domain not known",
                    ctx,
                    state,
                )];
            };
            if !matches!(ctx.ingress_port, Attr::Known(_))
                && self.ports.get(bd).is_some_and(|v| !v.is_empty())
            {
                return vec![self.meta.unknown(
                    input.clone(),
                    ReasonCode::UnknownAttribute,
                    "ingress port not known",
                    ctx,
                    state,
                )];
            }
            let ports: Vec<&(PortId, FunctionId)> = self
                .ports
                .get(bd)
                .map(|v| {
                    v.iter()
                        .filter(|(p, _)| ctx.ingress_port.known() != Some(p))
                        .collect()
                })
                .unwrap_or_default();
            if ports.is_empty() {
                return vec![self.meta.drop(
                    input.clone(),
                    ReasonCode::Denied,
                    format!("no other forwarding port, bridge domain {bd}"),
                    ctx,
                    state,
                )];
            }
            let count = u32::try_from(ports.len()).expect("too many ports");
            let key: std::sync::Arc<str> = "".into();
            ports
                .iter()
                .enumerate()
                .map(|(i, (port, next))| {
                    rsim_core::work::tick();
                    let mut b = self.meta.forward(
                        input.clone(),
                        next,
                        ReasonCode::Classified,
                        format!("flood copy to port {port}, bridge domain {bd}"),
                        ctx.clone(),
                        state,
                    );
                    b.flood_copy = Some(FloodCopy {
                        flood: self.meta.id.clone(),
                        key: key.clone(),
                        port: port.clone(),
                        index: u32::try_from(i).expect("too many ports"),
                        count,
                    });
                    b
                })
                .collect()
        })
    }
}

/// The far end of the link of a switch port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortPeer {
    /// The ingress function of the far end.
    pub target: FunctionId,
    /// The physical facts and the adjacency evidence for this peer.
    pub link: Option<LinkFacts>,
}

impl PortPeer {
    /// The link proof belongs to the selected peer, even on a shared port.
    pub fn joined(
        target: FunctionId,
        mut local: LinkEnd,
        remote: Option<LinkEnd>,
        proof: &[SourceSpan],
    ) -> Self {
        for span in proof {
            if !local.spans.contains(span)
                && !remote.as_ref().is_some_and(|r| r.spans.contains(span))
            {
                local.spans.push(span.clone());
            }
        }
        Self {
            target,
            link: Some(LinkFacts { local, remote }),
        }
    }

    pub fn spans(&self) -> Vec<SourceSpan> {
        self.link.as_ref().map(LinkFacts::spans).unwrap_or_default()
    }
}

/// A frame leaves a switch port. It sets the tag of the bridge domain, then
/// goes to the peer of the link, or to the host with its destination MAC.
/// A port with more than one peer, for example a port channel to 2 switches,
/// is a forwarding choice: one alternative for each peer, in the order of
/// the target.
#[derive(Clone, Debug, PartialEq)]
pub struct PortEgress {
    /// Preserve any tags of the native domain of a VLAN-unaware bridge.
    pub transparent: bool,
    pub meta: Meta,
    pub port: PortId,
    pub native: Option<BridgeDomainId>,
    /// The tag of each tagged bridge domain.
    pub tagged: BTreeMap<BridgeDomainId, VlanTag>,
    /// The peers of the link of the port.
    pub peers: Vec<PortPeer>,
    /// The hosts on the port.
    pub hosts: BTreeMap<Mac, EndpointId>,
    /// The bridge domains whose frames can have an inner tag. A frame of
    /// such a bridge domain keeps its inner tag. In the native bridge domain
    /// the port removes the outer tag only.
    pub stacked: BTreeSet<BridgeDomainId>,
    /// The layer 3 MTU of the port in bytes. `None` if it is not
    /// collected.
    pub mtu: Option<u64>,
}

impl NetFunction for PortEgress {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::PortEgress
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
        vec![
            rsim_core::HeaderField::L2Priority,
            rsim_core::HeaderField::InnerL2Priority,
        ]
    }

    fn each_span(&self, f: &mut dyn FnMut(&rsim_core::SourceSpan)) {
        for s in &self.meta.provenance {
            f(s);
        }
        for l in self.peers.iter().filter_map(|p| p.link.as_ref()) {
            for s in l
                .local
                .spans
                .iter()
                .chain(l.remote.iter().flat_map(|r| &r.spans))
            {
                f(s);
            }
        }
    }

    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::BridgeDomain]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        if self.peers.is_empty() {
            vec![ContextAttr::Device, ContextAttr::EgressInterface]
        } else {
            Vec::new()
        }
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        self.peers.iter().map(|p| p.target.clone()).collect()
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

impl PortEgress {
    fn apply_with_room(
        &self,
        input: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        room: usize,
    ) -> Vec<Branch> {
        let mut branches =
            in_bridge_domain(&self.meta, &self.stacked, input, ctx, state, |input| {
                let Some(bd) = ctx.bridge_domain.known() else {
                    return vec![self.meta.unknown(
                        input.clone(),
                        ReasonCode::UnknownAttribute,
                        "bridge domain not known",
                        ctx,
                        state,
                    )];
                };
                let tag = if self.native.as_ref() == Some(bd)
                    || (self.stacked.contains(bd) && !self.tagged.contains_key(bd))
                {
                    None
                } else if let Some(v) = self.tagged.get(bd) {
                    Some(*v)
                } else {
                    return vec![self.meta.drop(
                        input.clone(),
                        ReasonCode::Denied,
                        format!("bridge domain {bd} not on port {}", self.port),
                        ctx,
                        state,
                    )];
                };
                let preserve = self.transparent && self.native.as_ref() == Some(bd);
                let pop = !preserve && tag.is_none() && self.stacked.contains(bd);
                let link = if pop {
                    MtuCondition::TagPopLink(self.mtu)
                } else {
                    MtuCondition::Link(self.mtu)
                };
                let set = if preserve {
                    input.clone()
                } else if pop {
                    input.pop_vlan()
                } else {
                    input.set_vlan(tag)
                };
                let shown = match tag {
                    Some(t) => t.text(),
                    None if preserve => "without VLAN filtering".to_string(),
                    None if pop => "with the outer tag removed".to_string(),
                    None => "untagged".to_string(),
                };
                if self.peers.len() > room {
                    return vec![self.meta.over_limit(input.clone(), ctx, state)];
                }
                if !self.peers.is_empty() {
                    let mut peers: Vec<&PortPeer> = self.peers.iter().collect();
                    peers.sort_by(|a, b| a.target.cmp(&b.target));
                    let count = u32::try_from(peers.len()).expect("too many peers");
                    let key = (count > 1).then(|| std::sync::Arc::<str>::from(self.port.as_str()));
                    let mut out = Vec::new();
                    for (i, p) in peers.into_iter().enumerate() {
                        let facts = p
                            .link
                            .as_ref()
                            .map_or(String::new(), |l| format!(", {}", l.text()));
                        let mut b = self.meta.forward(
                            set.clone(),
                            &p.target,
                            ReasonCode::LinkHandOff,
                            format!("leave port {} {shown} to {}{facts}", self.port, p.target),
                            ctx.clone(),
                            state,
                        );
                        b = b.with_spans(p.spans()).with_mtu(link);
                        if let Some(key) = &key {
                            b = b.with_alternative(Alternative {
                                kind: AlternativeKind::Choice,
                                choice: self.meta.id.clone(),
                                key: key.clone(),
                                index: u32::try_from(i).expect("too many peers"),
                                count,
                                label: p.target.to_string(),
                            });
                        }
                        out.push(b);
                    }
                    return out;
                }
                // The reply of a host starts on the port, which is also the
                // interface of the attachment point of the host.
                let mut delivered = ctx.clone();
                delivered.device = Attr::Known(self.meta.device.clone());
                delivered.egress_interface = Attr::Known(InterfaceId::new(self.port.to_string()));
                let mut out = Vec::new();
                let rest = if self.hosts.is_empty() {
                    set
                } else {
                    let mut ends: Vec<&EndpointId> = self.hosts.values().collect();
                    ends.sort();
                    ends.dedup();
                    let index = |e: &EndpointId| {
                        let i = ends.binary_search(&e).expect("an endpoint of a host");
                        u32::try_from(i).expect("fewer endpoints than u32::MAX")
                    };
                    let macs: Vec<Mac> = self.hosts.keys().copied().collect();
                    let keys: Vec<u32> = self.hosts.values().map(index).collect();
                    let mp = set.partition_by_dst_mac_groups(&macs, &|i| keys[i]);
                    for g in mp.groups {
                        let e = ends[g.key as usize];
                        let matched = g.packets;
                        push_nonempty(
                            &mut out,
                            self.meta
                                .branch(
                                    matched,
                                    Outcome::Deliver(Destination::Endpoint(e.clone())),
                                    Reason::new(
                                        ReasonCode::Delivered,
                                        format!("deliver to {e} on port {} {shown}", self.port),
                                    ),
                                    delivered.clone(),
                                    state,
                                )
                                .with_mtu(link),
                        );
                    }
                    push_nonempty(
                        &mut out,
                        self.meta.unknown(
                            mp.uncertain,
                            ReasonCode::UnknownAttribute,
                            "destination MAC not known",
                            ctx,
                            state,
                        ),
                    );
                    mp.unmatched
                };
                push_nonempty(
                    &mut out,
                    self.meta.unknown(
                        rest,
                        ReasonCode::NoLink,
                        format!("no known host or link on port {}", self.port),
                        ctx,
                        state,
                    ),
                );
                out
            });
        for branch in &mut branches {
            if branch.mtu.is_some() {
                use rsim_core::{Delay, DelayGap};
                branch.delay = branch
                    .delay
                    .add(&Delay::unknown(DelayGap::Link(self.meta.id.clone())))
                    .add(&Delay::unknown(DelayGap::Queueing(self.meta.id.clone())));
            }
        }
        branches
    }
}

/// The router side of a link to a switch. A frame to a MAC of the router
/// goes to the ingress of the router interface of its tag or of its 2 tags.
/// For a configured tag pair, a known non-router MAC is denied. Other
/// unsupported tag pairs stay unknown.
#[derive(Clone, Debug, PartialEq)]
pub struct Layer3HandOff {
    pub meta: Meta,
    /// The MACs of the router on the link.
    pub macs: BTreeSet<Mac>,
    /// The ingress function of the interface of an untagged frame.
    pub untagged: Option<FunctionId>,
    /// The ingress function of the interface of each tag.
    pub tagged: BTreeMap<VlanTag, FunctionId>,
    /// The ingress function of the interface of each outer tag and inner
    /// tag.
    pub stacked: BTreeMap<(VlanTag, VlanTag), FunctionId>,
    pub tags: TagRules,
    /// The reason and the spans when the router can have a MAC on the link
    /// that `macs` does not hold, for example the virtual MAC of a VRRP
    /// group. A frame to another MAC is uncertain only if its tags could be admitted.
    pub unknown_mac_reason: Option<(String, Vec<rsim_core::SourceSpan>)>,
    /// MAC admission rules and their cached predicates.
    pub compiled: HandOffRules,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct HandOffRules {
    multicast: bool,
    predicates: Derived<HandOffPredicates>,
}

/// The predicates of a [`Layer3HandOff`]: the MACs of the router, the
/// tags of `tagged` grouped by their next function and their TPID, in the
/// order of the first tag of each group, and the 2 tags of each entry of
/// `stacked`, in the order of `stacked`.
#[derive(Debug)]
pub struct HandOffPredicates {
    mine: RulePredicate,
    tagged: Vec<(Vec<VlanTag>, FunctionId, RulePredicate)>,
    stacked: Vec<RulePredicate>,
}

impl Layer3HandOff {
    /// A multicast group can receive traffic before its route is collected.
    pub fn with_multicast(mut self, enabled: bool) -> Self {
        self.compiled.multicast = enabled;
        self
    }

    fn compiled(&self) -> &HandOffPredicates {
        self.compiled.predicates.get_or_init(|| {
            let mine = exact(MatchFields {
                dst_mac: MacCond::In(self.macs.clone()),
                ..MatchFields::any()
            });
            let mut groups: BTreeMap<(&FunctionId, u16), Vec<VlanTag>> = BTreeMap::new();
            for (tag, next) in &self.tagged {
                groups.entry((next, tag.tpid)).or_default().push(*tag);
            }
            let mut tagged: Vec<(Vec<VlanTag>, FunctionId, RulePredicate)> = groups
                .into_iter()
                .map(|((next, tpid), tags)| {
                    let mut ranges: Vec<(u16, u16)> = Vec::new();
                    for t in &tags {
                        match ranges.last_mut() {
                            Some(r) if r.1.checked_add(1) == Some(t.vlan) => r.1 = t.vlan,
                            _ => ranges.push((t.vlan, t.vlan)),
                        }
                    }
                    let p = exact(MatchFields {
                        vlan: PortCond::In(ranges),
                        vlan_tpid: PortCond::one(tpid),
                        ..MatchFields::any()
                    });
                    (tags, next.clone(), p)
                })
                .collect();
            tagged.sort_by_key(|(tags, _, _)| tags[0]);
            let stacked = self
                .stacked
                .keys()
                .map(|(outer, inner)| Tags::two(*outer, *inner).predicate())
                .collect();
            HandOffPredicates {
                mine,
                tagged,
                stacked,
            }
        })
    }
}

impl NetFunction for Layer3HandOff {
    fn shrink_to_fit(&mut self) {
        self.compiled.predicates = Derived::default();
    }

    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::Layer3HandOff
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        Some(&self.meta.device)
    }
    fn provenance(&self) -> &[rsim_core::SourceSpan] {
        &self.meta.provenance
    }
    fn each_span(&self, f: &mut dyn FnMut(&rsim_core::SourceSpan)) {
        for s in self
            .meta
            .provenance
            .iter()
            .chain(self.unknown_mac_reason.iter().flat_map(|(_, spans)| spans))
        {
            f(s);
        }
    }
    fn qos_reads(&self) -> Vec<rsim_core::HeaderField> {
        Vec::new()
    }
    fn qos_writes(&self) -> Vec<rsim_core::HeaderField> {
        vec![
            rsim_core::HeaderField::L2Priority,
            rsim_core::HeaderField::InnerL2Priority,
        ]
    }
    fn enters_device(&self) -> bool {
        true
    }

    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn predicates(&self) -> Vec<&RulePredicate> {
        let c = self.compiled();
        std::iter::once(&c.mine)
            .chain(
                self.compiled
                    .multicast
                    .then_some(&*crate::multicast::MULTICAST),
            )
            .chain(c.tagged.iter().map(|(_, _, p)| p))
            .chain(&c.stacked)
            .collect()
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut v: Vec<FunctionId> = self.tagged.values().cloned().collect();
        v.extend(self.stacked.values().cloned());
        v.extend(self.untagged.clone());
        v.sort();
        v.dedup();
        v
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let fresh = ctx.cross_device();
        let compiled = self.compiled();
        let stacked = |two: &PacketSet, out: &mut Vec<Branch>| {
            if self.stacked.is_empty() {
                return two.clone();
            }
            let s = two.split(&compiled.mine);
            let mut other = s.unmatched;
            let mut rest = s.uncertain;
            let mut left = s.matched;
            // `two` holds only frames with an inner tag.
            for (((outer, inner), next), p) in self.stacked.iter().zip(&compiled.stacked) {
                if self.unknown_mac_reason.is_none() && !other.is_empty() {
                    let denied = other.split(p);
                    push_nonempty(
                        out,
                        self.meta.drop(
                            denied.matched,
                            ReasonCode::Denied,
                            "destination MAC not a MAC of the router",
                            &fresh,
                            state,
                        ),
                    );
                    rest = rest.union(&denied.uncertain);
                    other = denied.unmatched;
                }
                let t = left.split(p);
                push_nonempty(
                    out,
                    self.meta.forward(
                        t.matched.set_vlan(None),
                        next,
                        ReasonCode::LinkHandOff,
                        format!("{} to {next}", Tags::two(*outer, *inner).text()),
                        fresh.clone(),
                        state,
                    ),
                );
                rest = rest.union(&t.uncertain);
                left = t.unmatched;
            }
            rest.union(&left).union(&other)
        };
        with_two_tags(&self.meta, input, &fresh, state, stacked, |input| {
            let mut s = input.split(&compiled.mine);
            let mut out = Vec::new();
            if self.compiled.multicast && !s.unmatched.is_empty() {
                let groups = s.unmatched.split(&crate::multicast::MULTICAST).matched;
                if !groups.is_empty() {
                    let admitted = groups.multicast_mac(false);
                    s.matched = s.matched.union(&admitted);
                    s.unmatched = s.unmatched.difference(&admitted);
                }
            }
            // A missing MAC cannot rescue a frame rejected on every interface.
            let possible = if self.unknown_mac_reason.is_some() {
                s.unmatched.union(&s.uncertain)
            } else {
                s.uncertain.clone()
            };
            if !possible.is_empty() {
                let mut disallowed = possible;
                for (_, _, predicate) in &compiled.tagged {
                    disallowed = disallowed.split(predicate).unmatched;
                }
                let mut classified = Vec::new();
                other_tags(
                    &self.meta,
                    &self.tags,
                    disallowed.clone(),
                    &fresh,
                    state,
                    "no router interface for the VLAN",
                    &mut classified,
                );
                let mut denied = if self.untagged.is_none() {
                    disallowed
                } else {
                    input.empty()
                };
                for branch in classified {
                    if branch.outcome == Outcome::Drop {
                        denied = denied.union(&branch.packets);
                    } else {
                        denied = denied.difference(&branch.packets);
                    }
                }
                s.unmatched = s.unmatched.difference(&denied);
                s.uncertain = s.uncertain.difference(&denied);
                push_nonempty(
                    &mut out,
                    self.meta.drop(
                        denied,
                        ReasonCode::Denied,
                        "no router interface accepts the frame",
                        &fresh,
                        state,
                    ),
                );
            }
            let other = match &self.unknown_mac_reason {
                Some((why, spans)) => self
                    .meta
                    .unknown(
                        s.unmatched,
                        ReasonCode::UnhandledStanza,
                        why.clone(),
                        &fresh,
                        state,
                    )
                    .with_spans(spans.clone()),
                None => self.meta.drop(
                    s.unmatched,
                    ReasonCode::Denied,
                    "destination MAC not a MAC of the router",
                    &fresh,
                    state,
                ),
            };
            push_nonempty(&mut out, other);
            push_nonempty(
                &mut out,
                self.meta.unknown(
                    s.uncertain,
                    ReasonCode::UnknownAttribute,
                    "destination MAC not known",
                    &fresh,
                    state,
                ),
            );
            let mut rest = s.matched;
            let mut unclear = input.empty();
            for (tags, next, predicate) in &compiled.tagged {
                let t = rest.split(predicate);
                unclear = unclear.union(&t.uncertain);
                rest = t.unmatched;
                let shown: Vec<String> = tags.iter().map(VlanTag::text).collect();
                push_nonempty(
                    &mut out,
                    self.meta.forward(
                        t.matched.set_vlan(None),
                        next,
                        ReasonCode::LinkHandOff,
                        format!("{} to {next}", shown.join(", ")),
                        fresh.clone(),
                        state,
                    ),
                );
            }
            push_nonempty(
                &mut out,
                self.meta.unknown(
                    unclear,
                    ReasonCode::UnknownAttribute,
                    "frame tag not known",
                    &fresh,
                    state,
                ),
            );
            let untagged = other_tags(
                &self.meta,
                &self.tags,
                rest,
                &fresh,
                state,
                "no router interface for the VLAN",
                &mut out,
            );
            match &self.untagged {
                Some(next) => push_nonempty(
                    &mut out,
                    self.meta.forward(
                        untagged,
                        next,
                        ReasonCode::LinkHandOff,
                        format!("untagged to {next}"),
                        fresh.clone(),
                        state,
                    ),
                ),
                None => push_nonempty(
                    &mut out,
                    self.meta.drop(
                        untagged,
                        ReasonCode::Denied,
                        "no router interface for untagged frames",
                        &fresh,
                        state,
                    ),
                ),
            }
            out
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::{Attr, DeviceId, SetArena, SetSpec};

    #[test]
    fn the_hand_off_keeps_the_qos_class_and_clears_the_rest() {
        let mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]);
        let f = Layer3HandOff {
            compiled: Default::default(),
            tags: TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
            meta: Meta {
                id: FunctionId::new("r1/handoff"),
                device: "r1".into(),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "test".into(),
            },
            macs: BTreeSet::from([mac]),
            untagged: None,
            unknown_mac_reason: None,
            tagged: BTreeMap::from([(VlanTag::dot1q(20), FunctionId::new("r1/in/eth0.20"))]),
            stacked: BTreeMap::new(),
        };
        let spec = SetSpec {
            dst_mac: Some(vec![mac]),
            vlan: Some(vec![(20, 20)]),
            ..SetSpec::default()
        };
        let input = PacketSet::from_spec(&SetArena::standalone(), &spec);
        let ctx = Context {
            device: Attr::Known(DeviceId::new("sw1")),
            traffic_class: Attr::Known(3),
            drop_precedence: Attr::Unknown,
            queue: Attr::Known(2),
            ..Context::default()
        };
        let out = f.apply(&input, &ctx, &FlowState::default());
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("r1/in/eth0.20"))
        );
        assert_eq!(out[0].packets, input.set_vlan(None));
        let c = &out[0].ctx;
        assert_eq!(c.traffic_class, Attr::Known(3));
        assert_eq!(c.drop_precedence, Attr::Unknown);
        assert_eq!(c.queue, Attr::Known(2));
        assert_eq!(c.device, Attr::Unset);
    }

    #[test]
    fn a_missing_virtual_mac_matters_only_for_an_admissible_vlan() {
        let mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]);
        let vrrp = Mac([0x00, 0x00, 0x5e, 0x00, 0x01, 0x01]);
        let f = Layer3HandOff {
            compiled: Default::default(),
            tags: TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
            meta: Meta {
                id: FunctionId::new("r1/handoff"),
                device: "r1".into(),
                provenance: Vec::new(),
                processing_delay_ns: None,
                profile: "test".into(),
            },
            macs: BTreeSet::from([mac]),
            untagged: Some(FunctionId::new("r1/in/eth0")),
            tagged: BTreeMap::new(),
            stacked: BTreeMap::new(),
            unknown_mac_reason: None,
        };
        let spec = SetSpec {
            dst_mac: Some(vec![vrrp]),
            vlan: Some(vec![(20, 20)]),
            ..SetSpec::default()
        };
        let input = PacketSet::from_spec(&SetArena::standalone(), &spec);
        let out = f.apply(&input, &Context::default(), &FlowState::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Drop);
        let span = rsim_core::SourceSpan::line("r1/config", 7);
        let next = FunctionId::new("r1/in/eth0.20");
        for configured in [false, true] {
            for active in [Some(false), Some(true), None] {
                let mut router = f.clone();
                router.compiled = HandOffRules::default();
                if configured {
                    router.tagged.insert(VlanTag::dot1q(20), next.clone());
                }
                if active == Some(true) {
                    router.macs.insert(vrrp);
                } else if active.is_none() {
                    router.unknown_mac_reason =
                        Some(("eth0: virtual MAC not known".into(), vec![span.clone()]));
                }
                let out = router.apply(&input, &Context::default(), &FlowState::default());
                assert_eq!(out.len(), 1);
                let b = &out[0];
                match (configured, active) {
                    (true, Some(true)) => {
                        assert_eq!(b.outcome, Outcome::Forward(next.clone()));
                        assert_eq!(b.packets, input.set_vlan(None));
                    }
                    (true, None) => {
                        assert_eq!(b.outcome, Outcome::Unknown);
                        assert_eq!(b.packets, input);
                        assert_eq!(b.reason.code, ReasonCode::UnhandledStanza);
                        assert_eq!(b.reason.detail, "eth0: virtual MAC not known");
                        assert_eq!(b.spans, std::slice::from_ref(&span));
                    }
                    _ => {
                        assert_eq!(b.outcome, Outcome::Drop, "{configured} {active:?}");
                        assert_eq!(b.packets, input);
                    }
                }
            }
        }
        assert!(input.arena().fault().is_none());
    }

    #[test]
    fn the_spans_of_the_hand_off_hold_the_spans_of_the_unknown_mac_reason() {
        let span = rsim_core::SourceSpan::line("r1/config", 7);
        let f = Layer3HandOff {
            compiled: Default::default(),
            tags: TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
            meta: test_meta("r1/handoff"),
            macs: BTreeSet::from([Mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01])]),
            untagged: Some(FunctionId::new("r1/in/eth0")),
            tagged: BTreeMap::new(),
            stacked: BTreeMap::new(),
            unknown_mac_reason: Some(("eth0: virtual MAC not known".into(), vec![span.clone()])),
        };
        let mut spans = Vec::new();
        f.each_span(&mut |s| spans.push(s.clone()));
        assert!(spans.contains(&span), "{spans:?}");
    }

    fn test_meta(id: &str) -> Meta {
        Meta {
            id: FunctionId::new(id),
            device: "sw1".into(),
            provenance: Vec::new(),
            processing_delay_ns: None,
            profile: "test".into(),
        }
    }

    fn frames(vlan: u16, tpid: u16) -> PacketSet {
        let spec = SetSpec {
            vlan: Some(vec![(vlan, vlan)]),
            vlan_tpid: Some(vec![(tpid, tpid)]),
            ..SetSpec::default()
        };
        PacketSet::from_spec(&SetArena::standalone(), &spec)
    }

    /// The outcome and the reason of each branch.
    fn outcomes(out: &[Branch]) -> Vec<(Outcome, String)> {
        out.iter()
            .map(|b| (b.outcome.clone(), b.reason.detail.clone()))
            .collect()
    }

    fn port(tags: TagRules) -> PortIngress {
        PortIngress {
            meta: test_meta("sw1/port/1/in"),
            port: PortId::new("port/1"),
            native: Some(BridgeDomainId::new("sw1/vlan/1")),
            tagged: BTreeMap::from([(20, BridgeDomainId::new("sw1/vlan/20"))]),
            tags,
            next: FunctionId::new("sw1/mac"),
        }
    }

    #[test]
    fn a_frame_with_a_tpid_that_the_port_does_not_read_is_unknown() {
        let f = port(TagRules::not_known(&[rsim_core::bits::TPID_8021Q], Some(1)));
        let unread = frames(20, 0x88a8);
        let out = f.apply(&unread, &Context::default(), &FlowState::default());
        assert_eq!(
            outcomes(&out),
            [(
                Outcome::Unknown,
                "TPID of the frame not read by the port".into()
            )]
        );
        assert_eq!(out[0].packets, unread);
        assert_eq!(out[0].reason.code, ReasonCode::UnknownAttribute);
        let mac = doc_mac(1);
        let mut h = Layer3HandOff {
            compiled: Default::default(),
            meta: test_meta("r1/handoff/eth0"),
            macs: BTreeSet::from([mac]),
            untagged: None,
            unknown_mac_reason: None,
            tagged: BTreeMap::from([(VlanTag::dot1q(20), FunctionId::new("r1/in/eth0.20"))]),
            stacked: BTreeMap::new(),
            tags: TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
        };
        let spec = SetSpec {
            dst_mac: Some(vec![mac]),
            vlan: Some(vec![(20, 20)]),
            vlan_tpid: Some(vec![(0x88a8, 0x88a8)]),
            ..SetSpec::default()
        };
        let input = PacketSet::from_spec(&SetArena::standalone(), &spec);
        let out = h.apply(&input, &Context::default(), &FlowState::default());
        assert_eq!(
            outcomes(&out),
            [(
                Outcome::Unknown,
                "TPID of the frame not read by the port".into()
            )]
        );
        assert_eq!(out[0].packets, input);
        assert_eq!(out[0].reason.code, ReasonCode::UnknownAttribute);
        let mut f = f;
        for tpid in [0x8100, 0x88a8] {
            if tpid == 0x88a8 {
                f.tags.tpids.insert(tpid);
                h.tags.tpids.insert(tpid);
                h.tagged
                    .insert(VlanTag { vlan: 20, tpid }, FunctionId::new("r1/in/eth0.20"));
                h.compiled = Default::default();
            }
            let known = PacketSet::from_spec(
                &SetArena::standalone(),
                &SetSpec {
                    vlan_tpid: Some(vec![(tpid, tpid)]),
                    ..spec.clone()
                },
            );
            let port_out = f.apply(&known, &Context::default(), &FlowState::default());
            assert_eq!(port_out.len(), 1);
            assert_eq!(
                port_out[0].outcome,
                Outcome::Forward(FunctionId::new("sw1/mac"))
            );
            assert_eq!(port_out[0].ctx.bridge_domain, in_bd(20).bridge_domain);
            assert_eq!(port_out[0].packets, known);
            let accepted = h.apply(&known, &Context::default(), &FlowState::default());
            assert_eq!(accepted.len(), 1);
            assert_eq!(
                accepted[0].outcome,
                Outcome::Forward(FunctionId::new("r1/in/eth0.20"))
            );
            assert_eq!(accepted[0].packets, known.set_vlan(None));
        }
    }

    /// Frames to `mac` with the outer tag `outer` and the inner tag `inner`.
    fn two_tags(mac: Mac, outer: VlanTag, inner: VlanTag) -> PacketSet {
        let spec = SetSpec {
            dst_mac: Some(vec![mac]),
            vlan: Some(vec![(outer.vlan, outer.vlan)]),
            vlan_tpid: Some(vec![(outer.tpid, outer.tpid)]),
            inner_vlan: Some(vec![(inner.vlan, inner.vlan)]),
            inner_vlan_tpid: Some(vec![(inner.tpid, inner.tpid)]),
            ..SetSpec::default()
        };
        PacketSet::from_spec(&SetArena::standalone(), &spec)
    }

    #[test]
    fn the_hand_off_takes_a_frame_with_the_2_tags_of_a_stacked_interface() {
        let mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]);
        let outer = VlanTag {
            vlan: 100,
            tpid: 0x88a8,
        };
        let h = Layer3HandOff {
            compiled: Default::default(),
            meta: test_meta("r1/handoff/eth0"),
            macs: BTreeSet::from([mac]),
            untagged: None,
            unknown_mac_reason: None,
            tagged: BTreeMap::from([(VlanTag::dot1q(100), FunctionId::new("r1/in/eth0.100"))]),
            stacked: BTreeMap::from([(
                (outer, VlanTag::dot1q(20)),
                FunctionId::new("r1/in/eth0.100.20"),
            )]),
            tags: TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
        };
        let input = two_tags(mac, outer, VlanTag::dot1q(20));
        let out = h.apply(&input, &Context::default(), &FlowState::default());
        assert_eq!(
            outcomes(&out),
            [(
                Outcome::Forward(FunctionId::new("r1/in/eth0.100.20")),
                "VLAN 100 TPID 0x88a8, inner VLAN 20 to r1/in/eth0.100.20".into()
            )]
        );
        assert_eq!(out[0].packets, input.set_vlan(None));
        let wrong = two_tags(doc_mac(2), outer, VlanTag::dot1q(20));
        let denied = h.apply(&wrong, &Context::default(), &FlowState::default());
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].outcome, Outcome::Drop);
        assert_eq!(denied[0].reason.code, ReasonCode::Denied);
        assert_eq!(denied[0].packets, wrong);
        // Unsupported tag combinations stay unknown.
        for input in [
            two_tags(mac, outer, VlanTag::dot1q(21)),
            two_tags(mac, VlanTag::dot1q(100), VlanTag::dot1q(20)),
        ] {
            let out = h.apply(&input, &Context::default(), &FlowState::default());
            assert_eq!(
                outcomes(&out),
                [(
                    Outcome::Unknown,
                    "2 VLAN tags, device behaviour not known".into()
                )]
            );
            assert_eq!(out[0].packets, input);
        }
    }

    #[test]
    fn the_branches_of_the_hand_off_partition_frames_with_any_tags() {
        let mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]);
        let h = Layer3HandOff {
            compiled: Default::default(),
            meta: test_meta("r1/handoff/eth0"),
            macs: BTreeSet::from([mac]),
            untagged: Some(FunctionId::new("r1/in/eth0")),
            unknown_mac_reason: None,
            tagged: BTreeMap::from([(VlanTag::dot1q(100), FunctionId::new("r1/in/eth0.100"))]),
            stacked: BTreeMap::from([
                (
                    (VlanTag::dot1q(100), VlanTag::dot1q(20)),
                    FunctionId::new("r1/in/eth0.100.20"),
                ),
                (
                    (VlanTag::dot1q(100), VlanTag::dot1q(21)),
                    FunctionId::new("r1/in/eth0.100.21"),
                ),
            ]),
            tags: TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
        };
        let arena = SetArena::standalone();
        let two = SetSpec {
            inner_vlan: Some(vec![(0, 4095)]),
            ..SetSpec::default()
        };
        let input = PacketSet::from_spec(&arena, &SetSpec::default())
            .union(&PacketSet::from_spec(&arena, &two));
        let out = h.apply(&input, &Context::default(), &FlowState::default());
        let parts: Vec<PacketSet> = out.iter().map(|b| b.packets.project_original()).collect();
        let mut union = input.empty();
        for (i, a) in parts.iter().enumerate() {
            assert!(!a.is_empty());
            for b in &parts[i + 1..] {
                assert!(a.intersect(b).is_empty());
            }
            union = union.union(a);
        }
        assert_eq!(union, input.project_original());
        let forwarded: BTreeSet<String> = out
            .iter()
            .filter_map(|b| match &b.outcome {
                Outcome::Forward(f) => Some(f.to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(
            forwarded,
            BTreeSet::from([
                "r1/in/eth0".to_string(),
                "r1/in/eth0.100".to_string(),
                "r1/in/eth0.100.20".to_string(),
                "r1/in/eth0.100.21".to_string(),
            ])
        );
        let single = |lo, hi| {
            PacketSet::from_spec(
                &arena,
                &SetSpec {
                    dst_mac: Some(vec![mac]),
                    vlan: Some(vec![(lo, hi)]),
                    ..Default::default()
                },
            )
        };
        let tagged = single(0, 4095);
        let ours = mac_frames(&arena, &[1]);
        let plain = ours.difference(&tagged);
        let one = single(100, 100);
        let stacked = |vid| {
            PacketSet::from_spec(
                &arena,
                &SetSpec {
                    dst_mac: Some(vec![mac]),
                    vlan: Some(vec![(100, 100)]),
                    inner_vlan: Some(vec![(vid, vid)]),
                    ..Default::default()
                },
            )
        };
        let mut supported = input.empty();
        for (next, set) in [
            ("r1/in/eth0", plain),
            ("r1/in/eth0.100", one.clone()),
            ("r1/in/eth0.100.20", stacked(20)),
            ("r1/in/eth0.100.21", stacked(21)),
        ] {
            let branches: Vec<_> = out
                .iter()
                .filter(|b| b.outcome == Outcome::Forward(FunctionId::new(next)))
                .collect();
            assert_eq!(branches.len(), 1, "{next}");
            assert_eq!(branches[0].packets, set.set_vlan(None), "{next}");
            supported = supported.union(&set);
        }
        let other_mac = PacketSet::from_spec(&arena, &SetSpec::default()).difference(&ours);
        let other_stacked = PacketSet::from_spec(
            &arena,
            &SetSpec {
                vlan: Some(vec![(100, 100)]),
                inner_vlan: Some(vec![(20, 21)]),
                ..Default::default()
            },
        )
        .difference(&stacked(20))
        .difference(&stacked(21));
        let dropped = other_mac
            .union(&other_stacked)
            .union(&single(1, 4095).difference(&one));
        let mut denied = input.empty();
        let mut unclear = input.empty();
        for b in &out {
            match b.outcome {
                Outcome::Forward(_) => {}
                Outcome::Drop => {
                    assert_eq!(b.reason.code, ReasonCode::Denied);
                    denied = denied.union(&b.packets);
                }
                Outcome::Unknown => {
                    assert_eq!(b.reason.code, ReasonCode::UnknownAttribute);
                    unclear = unclear.union(&b.packets);
                }
                _ => panic!("{:?}", b.outcome),
            }
        }
        assert_eq!(denied, dropped);
        assert_eq!(unclear, input.difference(&supported).difference(&dropped));
    }

    #[test]
    fn the_hand_off_gives_the_frames_of_the_tag_split_to_each_stacked_interface() {
        let mac = doc_mac(0x01);
        let qinq = VlanTag {
            vlan: 100,
            tpid: 0x88a8,
        };
        let stacked = BTreeMap::from([
            (
                (VlanTag::dot1q(100), VlanTag::dot1q(20)),
                FunctionId::new("r1/in/eth0.100.20"),
            ),
            (
                (VlanTag::dot1q(100), VlanTag::dot1q(21)),
                FunctionId::new("r1/in/eth0.100.21"),
            ),
            (
                (qinq, VlanTag::dot1q(20)),
                FunctionId::new("r1/in/eth0.s100.20"),
            ),
        ]);
        let h = Layer3HandOff {
            compiled: Default::default(),
            meta: test_meta("r1/handoff/eth0"),
            macs: BTreeSet::from([mac]),
            untagged: None,
            unknown_mac_reason: None,
            tagged: BTreeMap::from([(VlanTag::dot1q(100), FunctionId::new("r1/in/eth0.100"))]),
            stacked: stacked.clone(),
            tags: TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
        };
        assert_eq!(h.predicates().len(), 2 + stacked.len());
        let arena = SetArena::standalone();
        let two = SetSpec {
            dst_mac: Some(vec![mac]),
            vlan: Some(vec![(99, 101)]),
            vlan_tpid: Some(vec![(0x8100, 0x8100), (0x88a8, 0x88a8)]),
            inner_vlan: Some(vec![(0, 4095)]),
            inner_vlan_tpid: Some(vec![(0x8100, 0x8100), (0x88a8, 0x88a8)]),
            ..SetSpec::default()
        };
        let input = PacketSet::from_spec(&arena, &two);
        let out = h.apply(&input, &Context::default(), &FlowState::default());
        let mut left = input.clone();
        assert_eq!(out.len(), 4);
        for (tpid, inner, target) in [
            (0x8100, 20, "r1/in/eth0.100.20"),
            (0x8100, 21, "r1/in/eth0.100.21"),
            (0x88a8, 20, "r1/in/eth0.s100.20"),
        ] {
            let next = FunctionId::new(target);
            let matched = PacketSet::from_spec(
                &arena,
                &SetSpec {
                    dst_mac: Some(vec![mac]),
                    vlan: Some(vec![(100, 100)]),
                    vlan_tpid: Some(vec![(tpid, tpid)]),
                    inner_vlan: Some(vec![(inner, inner)]),
                    inner_vlan_tpid: Some(vec![(0x8100, 0x8100)]),
                    ..Default::default()
                },
            );
            let got: Vec<&Branch> = out
                .iter()
                .filter(|b| b.outcome == Outcome::Forward(next.clone()))
                .collect();
            assert_eq!(got.len(), 1, "{next}");
            assert_eq!(got[0].packets, matched.set_vlan(None), "{next}");
            left = left.difference(&matched);
        }
        let rest: Vec<&Branch> = out
            .iter()
            .filter(|b| !matches!(b.outcome, Outcome::Forward(_)))
            .collect();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].outcome, Outcome::Unknown);
        assert_eq!(rest[0].reason.code, ReasonCode::UnknownAttribute);
        assert_eq!(
            rest[0].reason.detail,
            "2 VLAN tags, device behaviour not known"
        );
        assert_eq!(rest[0].packets, left);
    }

    #[test]
    fn a_frame_of_vlan_0_and_a_tagged_frame_of_the_native_vlan_follow_the_tag_rules() {
        let native = Outcome::Forward(FunctionId::new("sw1/mac"));
        let rules = TagRules {
            native_tagged: TagAction::Native,
            priority_tagged: TagAction::Native,
            ..TagRules::not_known(&[rsim_core::bits::TPID_8021Q], Some(1))
        };
        for v in [0, 1] {
            let input = frames(v, 0x8100);
            let out = port(rules.clone()).apply(&input, &Context::default(), &FlowState::default());
            assert_eq!(
                outcomes(&out),
                [(
                    native.clone(),
                    "port port/1 untagged, bridge domain sw1/vlan/1".into()
                )]
            );
            assert_eq!(out[0].packets, input.set_vlan(None));
            assert_eq!(out[0].ctx.bridge_domain, in_bd(1).bridge_domain);
        }
        let rules = TagRules {
            priority_tagged: TagAction::Drop,
            ..TagRules::not_known(&[rsim_core::bits::TPID_8021Q], Some(1))
        };
        let priority = frames(0, 0x8100);
        let out = port(rules).apply(&priority, &Context::default(), &FlowState::default());
        assert_eq!(outcomes(&out), [(Outcome::Drop, "frame of VLAN 0".into())]);
        assert_eq!(out[0].packets, priority);
        let tagged = frames(1, 0x8100);
        let out = port(TagRules::not_known(&[rsim_core::bits::TPID_8021Q], Some(1))).apply(
            &tagged,
            &Context::default(),
            &FlowState::default(),
        );
        assert_eq!(
            outcomes(&out),
            [(
                Outcome::Unknown,
                "tagged frame of the native VLAN, device behaviour not known".into()
            )]
        );
        assert_eq!(out[0].packets, tagged);
    }

    #[test]
    fn a_port_that_reads_a_second_tpid_takes_a_frame_of_its_vlan_with_that_tpid() {
        let rules = TagRules {
            tpids: BTreeSet::from([0x8100, 0x88a8]),
            ..TagRules::not_known(&[rsim_core::bits::TPID_8021Q], Some(1))
        };
        let out = port(rules.clone()).apply(
            &frames(20, 0x88a8),
            &Context::default(),
            &FlowState::default(),
        );
        assert_eq!(
            outcomes(&out),
            [(
                Outcome::Forward(FunctionId::new("sw1/mac")),
                "port port/1 VLAN 20, bridge domain sw1/vlan/20".into()
            )]
        );
    }

    #[test]
    fn a_port_egress_sets_the_tpid_of_the_tag_of_the_bridge_domain() {
        let bd = BridgeDomainId::new("sw1/vlan/20");
        let tag = VlanTag {
            vlan: 300,
            tpid: 0x88a8,
        };
        let f = PortEgress {
            transparent: false,
            stacked: Default::default(),
            mtu: None,
            meta: test_meta("sw1/port/1/out"),
            port: PortId::new("port/1"),
            native: None,
            tagged: BTreeMap::from([(bd.clone(), tag)]),
            peers: vec![PortPeer {
                target: FunctionId::new("sw2/port/1/in"),
                link: None,
            }],
            hosts: BTreeMap::new(),
        };
        let ctx = Context {
            bridge_domain: Attr::Known(bd),
            ..Context::default()
        };
        let input = frames(20, 0x8100);
        let out = f.apply(&input, &ctx, &FlowState::default());
        assert_eq!(
            outcomes(&out),
            [(
                Outcome::Forward(FunctionId::new("sw2/port/1/in")),
                "leave port port/1 VLAN 300 TPID 0x88a8 to sw2/port/1/in".into()
            )]
        );
        assert_eq!(out[0].packets, input.set_vlan(Some(tag)));
        let w = out[0].packets.witness().unwrap().current;
        assert_eq!(w.vlan_tpid, FieldValue::Known(0x88a8));
    }

    /// Frames with the outer VLAN `vlan` and the inner VLAN `inner`.
    fn two_frames(arena: &std::sync::Arc<SetArena>, vlan: u16, inner: u16) -> PacketSet {
        let spec = SetSpec {
            vlan: Some(vec![(vlan, vlan)]),
            inner_vlan: Some(vec![(inner, inner)]),
            ..SetSpec::default()
        };
        PacketSet::from_spec(arena, &spec)
    }

    fn in_bd(vlan: u16) -> Context {
        Context {
            bridge_domain: Attr::Known(BridgeDomainId::new(format!("sw1/vlan/{vlan}"))),
            ingress_port: Attr::Known(PortId::new("port/1")),
            ..Context::default()
        }
    }

    #[test]
    fn a_port_takes_a_frame_with_2_tags_only_in_a_stacked_vlan() {
        let a = SetArena::standalone();
        let input = two_frames(&a, 20, 7);
        let plain = TagRules::not_known(&[rsim_core::bits::TPID_8021Q], Some(1));
        let out = port(plain.clone()).apply(&input, &Context::default(), &FlowState::default());
        assert!(
            outcomes(&out).contains(&(
                Outcome::Unknown,
                "2 VLAN tags, device behaviour not known".into()
            )),
            "{out:?}"
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].packets, input);
        assert_eq!(out[0].reason.code, ReasonCode::UnknownAttribute);
        let stacked = TagRules {
            stacked: BTreeSet::from([20]),
            ..plain
        };
        let input = two_frames(&a, 20, 7).union(&two_frames(&a, 21, 7));
        let out = port(stacked).apply(&input, &Context::default(), &FlowState::default());
        assert_eq!(
            outcomes(&out),
            [
                (
                    Outcome::Forward(FunctionId::new("sw1/mac")),
                    "port port/1 VLAN 20 over an inner tag, bridge domain sw1/vlan/20".into()
                ),
                (
                    Outcome::Unknown,
                    "2 VLAN tags, device behaviour not known".into()
                ),
            ]
        );
        assert_eq!(out[0].packets, two_frames(&a, 20, 7));
        assert_eq!(out[1].packets, two_frames(&a, 21, 7));
        assert_eq!(out[1].reason.code, ReasonCode::UnknownAttribute);
    }

    #[test]
    fn a_frame_with_a_tag_of_the_unknown_tags_is_unknown() {
        let rules = TagRules {
            unknown: BTreeMap::from([(30, "frame with the translated VLAN 30".to_string())]),
            ..TagRules::not_known(&[rsim_core::bits::TPID_8021Q], Some(1))
        };
        let a = SetArena::standalone();
        let set = |v| {
            PacketSet::from_spec(
                &a,
                &SetSpec {
                    vlan: Some(vec![(v, v)]),
                    ..Default::default()
                },
            )
        };
        let input = set(20).union(&set(30));
        let mut f = port(rules);
        for repaired in [false, true] {
            if repaired {
                f.tags.unknown.clear();
                f.tagged.insert(30, BridgeDomainId::new("sw1/vlan/30"));
            }
            let out = f.apply(&input, &Context::default(), &FlowState::default());
            assert_eq!(out.len(), 2);
            for (b, v) in out.iter().zip([20, 30]) {
                assert_eq!(b.packets, set(v));
                if v == 30 && !repaired {
                    assert_eq!(b.outcome, Outcome::Unknown);
                    assert_eq!(b.reason.code, ReasonCode::UnknownAttribute);
                    assert_eq!(b.reason.detail, "frame with the translated VLAN 30");
                } else {
                    assert_eq!(b.outcome, Outcome::Forward(FunctionId::new("sw1/mac")));
                    assert_eq!(b.ctx.bridge_domain, in_bd(v).bridge_domain);
                }
            }
        }
    }

    fn doc_mac(b: u8) -> Mac {
        Mac([0x00, 0x00, 0x5e, 0x00, 0x53, b])
    }

    fn mac_frames(a: &std::sync::Arc<SetArena>, macs: &[u8]) -> PacketSet {
        PacketSet::from_spec(
            a,
            &SetSpec {
                dst_mac: Some(macs.iter().map(|b| doc_mac(*b)).collect()),
                ..SetSpec::default()
            },
        )
    }

    #[test]
    fn a_mac_lookup_gives_1_branch_for_each_port_and_each_isolation() {
        let bd = BridgeDomainId::new("sw1/vlan/20");
        let entry = |port: &str, line: u32| MacEntry {
            port: PortId::new(port),
            spans: vec![SourceSpan::line("sw1/mac", line)],
        };
        let table = BTreeMap::from([
            (doc_mac(0x10), entry("port/2", 1)),
            (doc_mac(0x11), entry("port/2", 2)),
            (doc_mac(0x12), entry("port/2", 3)),
            (doc_mac(0x20), entry("port/3", 4)),
            (doc_mac(0x21), entry("port/3", 5)),
        ]);
        let lookup = MacLookup {
            meta: test_meta("sw1/mac"),
            tables: BTreeMap::from([(bd.clone(), table)]).into(),
            egress: BTreeMap::from([
                (PortId::new("port/2"), FunctionId::new("sw1/port/2/out")),
                (PortId::new("port/3"), FunctionId::new("sw1/port/3/out")),
            ]),
            flood: FunctionId::new("sw1/flood"),
            hairpin: BTreeSet::new(),
            blocked: BTreeMap::from([(PortId::new("port/1"), BTreeSet::from([doc_mac(0x21)]))]),
            stacked: BTreeSet::new(),
        };
        let a = SetArena::standalone();
        let input = mac_frames(&a, &[0x10, 0x11, 0x12, 0x20, 0x21, 0x30]);
        let out = lookup.apply(&input, &in_bd(20), &FlowState::default());
        assert_eq!(
            outcomes(&out)[..3],
            [
                (
                    Outcome::Forward(FunctionId::new("sw1/port/2/out")),
                    "3 MACs on port port/2, bridge domain sw1/vlan/20".to_string()
                ),
                (
                    Outcome::Forward(FunctionId::new("sw1/port/3/out")),
                    format!(
                        "{:?} on port port/3, bridge domain sw1/vlan/20",
                        doc_mac(0x20)
                    )
                ),
                (
                    Outcome::Unknown,
                    format!("{:?}: reach from port port/1 not known", doc_mac(0x21))
                ),
            ]
        );
        assert_eq!(out.len(), 4);
        assert_eq!(out[0].packets, mac_frames(&a, &[0x10, 0x11, 0x12]));
        assert_eq!(
            out[0].spans,
            [1, 2, 3].map(|i| SourceSpan::line("sw1/mac", i))
        );
        assert_eq!(out[1].packets, mac_frames(&a, &[0x20]));
        assert_eq!(out[1].spans, [SourceSpan::line("sw1/mac", 4)]);
        assert_eq!(out[2].packets, mac_frames(&a, &[0x21]));
        assert_eq!(out[2].spans, [SourceSpan::line("sw1/mac", 5)]);
        assert_eq!(
            out[3].outcome,
            Outcome::Forward(FunctionId::new("sw1/flood"))
        );
        assert_eq!(out[3].packets, mac_frames(&a, &[0x30]));
        let mut lookup = lookup;
        lookup.blocked.clear();
        let open = lookup.apply(&input, &in_bd(20), &FlowState::default());
        assert_eq!(open.len(), 3);
        assert_eq!(
            open[1].outcome,
            Outcome::Forward(FunctionId::new("sw1/port/3/out"))
        );
        assert_eq!(open[1].packets, mac_frames(&a, &[0x20, 0x21]));
        assert_eq!(
            open[1].spans,
            [4, 5].map(|line| SourceSpan::line("sw1/mac", line))
        );
        for (after, before) in [(0, 0), (2, 3)] {
            assert_eq!(open[after].packets, out[before].packets);
            assert_eq!(open[after].outcome, out[before].outcome);
        }
    }

    #[test]
    fn a_port_egress_gives_1_branch_for_each_endpoint() {
        let bd = BridgeDomainId::new("sw1/vlan/20");
        let egress = PortEgress {
            transparent: false,
            meta: test_meta("sw1/port/2/out"),
            port: PortId::new("port/2"),
            tagged: BTreeMap::new(),
            native: Some(bd),
            peers: Vec::new(),
            hosts: BTreeMap::from([
                (doc_mac(0x10), EndpointId::new("host-a")),
                (doc_mac(0x11), EndpointId::new("host-a")),
                (doc_mac(0x12), EndpointId::new("host-b")),
            ]),
            stacked: BTreeSet::new(),
            mtu: None,
        };
        let a = SetArena::standalone();
        let input = mac_frames(&a, &[0x10, 0x11, 0x12, 0x30]);
        let out = egress.apply(&input, &in_bd(20), &FlowState::default());
        let delivered: Vec<(Outcome, PacketSet)> = out
            .iter()
            .filter(|b| matches!(b.outcome, Outcome::Deliver(_)))
            .map(|b| (b.outcome.clone(), b.packets.clone()))
            .collect();
        let to = |e: &str| Outcome::Deliver(Destination::Endpoint(EndpointId::new(e)));
        assert_eq!(out.len(), 3);
        assert_eq!(out[2].outcome, Outcome::Unknown);
        assert_eq!(out[2].reason.code, ReasonCode::NoLink);
        assert_eq!(out[2].packets, mac_frames(&a, &[0x30]).set_vlan(None));
        assert_eq!(
            delivered,
            [
                (to("host-a"), mac_frames(&a, &[0x10, 0x11]).set_vlan(None)),
                (to("host-b"), mac_frames(&a, &[0x12]).set_vlan(None)),
            ]
        );
    }

    #[test]
    fn a_hand_off_gives_1_branch_for_the_tags_of_each_interface() {
        let mac = doc_mac(0x01);
        let tag = VlanTag::dot1q;
        let f = Layer3HandOff {
            compiled: Default::default(),
            tags: TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
            meta: test_meta("r1/handoff"),
            macs: BTreeSet::from([mac]),
            untagged: None,
            unknown_mac_reason: None,
            tagged: BTreeMap::from([
                (tag(20), FunctionId::new("r1/in/eth0.20")),
                (tag(21), FunctionId::new("r1/in/eth0.20")),
                (tag(30), FunctionId::new("r1/in/eth0.30")),
            ]),
            stacked: BTreeMap::new(),
        };
        assert_eq!(f.predicates().len(), 3);
        assert!(std::ptr::eq(f.predicates()[1], f.predicates()[1]));
        let input = PacketSet::from_spec(
            &SetArena::standalone(),
            &SetSpec {
                dst_mac: Some(vec![mac]),
                vlan: Some(vec![(20, 21), (30, 30)]),
                ..SetSpec::default()
            },
        );
        let ctx = Context {
            device: Attr::Known(DeviceId::new("sw1")),
            ..Context::default()
        };
        let out = f.apply(&input, &ctx, &FlowState::default());
        assert_eq!(
            outcomes(&out),
            [
                (
                    Outcome::Forward(FunctionId::new("r1/in/eth0.20")),
                    format!("{}, {} to r1/in/eth0.20", tag(20).text(), tag(21).text())
                ),
                (
                    Outcome::Forward(FunctionId::new("r1/in/eth0.30")),
                    format!("{} to r1/in/eth0.30", tag(30).text())
                ),
            ]
        );
        let cell = |lo, hi| {
            PacketSet::from_spec(
                input.arena(),
                &SetSpec {
                    dst_mac: Some(vec![mac]),
                    vlan: Some(vec![(lo, hi)]),
                    ..Default::default()
                },
            )
        };
        for (b, original) in out.iter().zip([cell(20, 21), cell(30, 30)]) {
            assert_eq!(b.reason.code, ReasonCode::LinkHandOff);
            assert_eq!(b.packets.project_original(), original.project_original());
            assert_eq!(b.packets, original.set_vlan(None));
        }
        let denied = f.apply(&cell(22, 22), &ctx, &FlowState::default());
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].outcome, Outcome::Drop);
        assert_eq!(denied[0].packets, cell(22, 22));
    }

    #[test]
    fn a_stacked_bridge_domain_keeps_the_inner_tag_through_the_lookup_and_the_egress() {
        let bd = BridgeDomainId::new("sw1/vlan/20");
        let mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x41]);
        let input = PacketSet::from_spec(
            &SetArena::standalone(),
            &SetSpec {
                dst_mac: Some(vec![mac]),
                vlan: Some(vec![(20, 20)]),
                inner_vlan: Some(vec![(7, 7)]),
                ..SetSpec::default()
            },
        );
        let lookup = |stacked: BTreeSet<BridgeDomainId>| MacLookup {
            meta: test_meta("sw1/mac"),
            tables: BTreeMap::from([(
                bd.clone(),
                BTreeMap::from([(
                    mac,
                    MacEntry {
                        port: PortId::new("port/2"),
                        spans: Vec::new(),
                    },
                )]),
            )])
            .into(),
            egress: BTreeMap::from([(PortId::new("port/2"), FunctionId::new("sw1/port/2/out"))]),
            flood: FunctionId::new("sw1/flood"),
            hairpin: BTreeSet::new(),
            blocked: BTreeMap::new(),
            stacked,
        };
        let unsupported = |out: Vec<Branch>| {
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].outcome, Outcome::Unknown);
            assert_eq!(out[0].reason.code, ReasonCode::UnknownAttribute);
            assert_eq!(
                out[0].reason.detail,
                "2 VLAN tags, device behaviour not known"
            );
            assert_eq!(out[0].packets, input);
        };
        unsupported(lookup(BTreeSet::new()).apply(&input, &in_bd(20), &FlowState::default()));
        let out =
            lookup(BTreeSet::from([bd.clone()])).apply(&input, &in_bd(20), &FlowState::default());
        assert_eq!(
            outcomes(&out),
            [(
                Outcome::Forward(FunctionId::new("sw1/port/2/out")),
                format!("{mac:?} on port port/2, bridge domain sw1/vlan/20")
            )]
        );
        assert_eq!(out[0].packets, input);
        let flood = |stacked: BTreeSet<BridgeDomainId>| Flood {
            meta: test_meta("sw1/flood"),
            ports: BTreeMap::from([(
                bd.clone(),
                vec![(PortId::new("port/2"), FunctionId::new("sw1/port/2/out"))],
            )]),
            stacked,
        };
        unsupported(flood(BTreeSet::new()).apply(&input, &in_bd(20), &FlowState::default()));
        let out =
            flood(BTreeSet::from([bd.clone()])).apply(&input, &in_bd(20), &FlowState::default());
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(FunctionId::new("sw1/port/2/out"))
        );

        assert_eq!(out.len(), 1);
        assert_eq!(out[0].packets, input);
        let egress =
            |native: Option<BridgeDomainId>, stacked: BTreeSet<BridgeDomainId>| PortEgress {
                transparent: false,
                meta: test_meta("sw1/port/2/out"),
                port: PortId::new("port/2"),
                tagged: if native.is_some() {
                    BTreeMap::new()
                } else {
                    BTreeMap::from([(bd.clone(), VlanTag::dot1q(300))])
                },
                native,
                peers: vec![PortPeer {
                    target: FunctionId::new("sw2/port/1/in"),
                    link: None,
                }],
                hosts: BTreeMap::new(),
                stacked,
                mtu: None,
            };
        unsupported(egress(None, BTreeSet::new()).apply(&input, &in_bd(20), &FlowState::default()));
        // A trunk sets the outer tag and keeps the inner tag.
        let out = egress(None, BTreeSet::from([bd.clone()])).apply(
            &input,
            &in_bd(20),
            &FlowState::default(),
        );
        assert_eq!(
            outcomes(&out),
            [(
                Outcome::Forward(FunctionId::new("sw2/port/1/in")),
                "leave port port/2 VLAN 300 to sw2/port/1/in".into()
            )]
        );
        assert_eq!(out[0].mtu, Some(MtuCondition::Link(None)));
        assert_eq!(out[0].packets, input.set_vlan(Some(VlanTag::dot1q(300))));
        let w = out[0].packets.witness().unwrap().current;
        assert_eq!(
            (w.vlan, w.inner_vlan),
            (FieldValue::Known(300), FieldValue::Known(7))
        );
        // The native bridge domain removes the outer tag only.
        let out = egress(Some(bd.clone()), BTreeSet::from([bd.clone()])).apply(
            &input,
            &in_bd(20),
            &FlowState::default(),
        );
        assert_eq!(
            outcomes(&out),
            [(
                Outcome::Forward(FunctionId::new("sw2/port/1/in")),
                "leave port port/2 with the outer tag removed to sw2/port/1/in".into()
            )]
        );
        assert_eq!(out[0].packets, input.pop_vlan());
        assert_eq!(out[0].mtu, Some(MtuCondition::TagPopLink(None)));
        let w = out[0].packets.witness().unwrap().current;
        assert_eq!(
            (w.vlan, w.inner_vlan),
            (FieldValue::Known(7), FieldValue::Absent)
        );
    }
}
