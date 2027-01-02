//! Firewall session: lookup and commit. The session state is in the flow
//! state value, never in the function.

use std::net::IpAddr;

use rsim_core::{
    AddrField, Alternative, AlternativeKind, Attr, Branch, Context, ContextAttr, Dependency,
    FieldValue, FlagsCond, FlowState, Fragment, FragmentCond, FunctionId, FunctionKind,
    HeaderField, MatchFields, NetFunction, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PacketSet,
    ReasonCode, Rewrite, RulePredicate, Session, SessionDirection, SessionMatch, SessionPhase,
    ValueCond,
};

use crate::common::{Meta, push_nonempty};
use crate::forwarding::meta_methods;

/// What the session lookup does with the packets of one connection state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateAction {
    /// The packets go on, and the firewall policy passes them.
    Accept,
    /// The packets are dropped at the session lookup.
    Drop,
    /// The packets go on, and the firewall policy evaluates them.
    Continue,
    /// The action is not known, so the packets are unknown.
    Unknown,
}

/// The connection state of a packet with no session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstPacket {
    /// Each packet with no session is new.
    New,
    /// Tracked datagrams with policy routing before destination NAT and
    /// filtering before source NAT. ICMP errors require the quoted flow.
    Netfilter,
    /// The Linux connection tracking with `nf_conntrack_tcp_loose` 1
    /// (`net/netfilter/nf_conntrack_proto_tcp.c`, `nf_conntrack_proto_icmp.c`
    /// and `nf_conntrack_proto_icmpv6.c`):
    ///
    /// - A TCP packet is new if its flags without ECE, CWR and PSH are SYN,
    ///   SYN and URG, ACK, or ACK and URG (`tcp_valid_flags`, the state
    ///   `sNO` of `tcp_conntracks` and `tcp_new`). Each other TCP packet is
    ///   invalid. A TCP packet with no TCP flags, a later fragment, is
    ///   unknown.
    /// - An ICMP packet of the types 8, 13, 15 and 17 is new (`valid_new`).
    ///   An ICMP packet of each other type that is not an error is invalid.
    /// - An ICMPv6 packet of the types 128 and 139 is new, and of the types
    ///   129 and 140 invalid. An ICMPv6 packet of each other type from 128
    ///   is invalid or untracked, so it is unknown. An ICMP or ICMPv6 packet
    ///   with no type is unknown.
    /// - An ICMP error of the types 3, 4, 5, 11 and 12 (`icmp_is_err`) and
    ///   an ICMPv6 error of the types 0 to 127 assume an association
    ///   with a session at the matching address. This mode is for
    ///   simulations with a trusted association.
    /// - A later fragment has the state of the whole packet
    ///   (`nf_defrag_ipv4`, `nf_defrag_ipv6`). It is unknown if its
    ///   protocol and addresses are those of a session, and if it is a TCP,
    ///   ICMP or ICMPv6 fragment. Each other later fragment is new.
    /// - Each other packet is new.
    Conntrack,
    /// The stateful firewall of a VeloCloud Edge. A TCP packet with only
    /// SYN is new. A TCP packet with SYN, no ACK and other flags is unknown.
    /// Each other TCP packet with flags is invalid. An ICMP error of the
    /// types 3, 4, 5, 11 and 12, an ICMPv6 error of the types 0 to 127 and a
    /// TCP packet with no TCP flags are unknown. Each other packet is new.
    TcpSyn,
}

/// The configured action follows classification. Netfilter checks the
/// phase and direction before it grants an established exemption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateActions {
    pub established: StateAction,
    pub related: StateAction,
    pub invalid: StateAction,
    pub first_packet: FirstPacket,
}

impl Default for StateActions {
    /// The packets of a session pass the firewall policy, and each packet
    /// with no session is new.
    fn default() -> Self {
        StateActions {
            established: StateAction::Accept,
            related: StateAction::Accept,
            invalid: StateAction::Continue,
            first_packet: FirstPacket::New,
        }
    }
}

/// The packets with no session, by connection state.
struct FirstStates {
    new: PacketSet,
    invalid: PacketSet,
    /// The packets whose state is not known, with the reason.
    unknown: Vec<(PacketSet, &'static str)>,
}

/// The packets of the predicate `m`, removed from `set`. The packets for
/// which `m` is not known go to `uncertain`.
fn take(set: &mut PacketSet, uncertain: &mut PacketSet, m: MatchFields) -> PacketSet {
    let s = set.split(&RulePredicate::exact(m));
    *uncertain = uncertain.union(&s.uncertain);
    *set = s.unmatched;
    s.matched
}

fn proto(p: u8) -> MatchFields {
    MatchFields {
        protocol: ValueCond::one(p),
        ..MatchFields::any()
    }
}

fn tcp_flags(mask: u8, value: u8) -> MatchFields {
    MatchFields {
        protocol: ValueCond::one(PROTO_TCP),
        tcp_flags: FlagsCond::Bits { mask, value },
        ..MatchFields::any()
    }
}

fn icmp_types(protocol: u8, types: impl IntoIterator<Item = u8>) -> MatchFields {
    MatchFields {
        protocol: ValueCond::one(protocol),
        icmp_type: ValueCond::In(types.into_iter().collect()),
        ..MatchFields::any()
    }
}

/// The ICMP errors (`icmp_is_err`).
const ICMP_ERRORS: [u8; 5] = [3, 4, 5, 11, 12];

/// The ICMPv6 errors: the types 0 to 127.
const ICMPV6_ERRORS: std::ops::RangeInclusive<u8> = 0..=127;

/// The input of the session lookup of [`FirstPacket::Conntrack`] and
/// [`FirstPacket::TcpSyn`], by the step that decides its state.
struct Parts {
    /// The packets that the session match decides.
    rest: PacketSet,
    /// The ICMP and ICMPv6 errors.
    errors: PacketSet,
    /// The later fragments.
    later: PacketSet,
    /// The packets whose fragment state or ICMP type is not known.
    uncertain: PacketSet,
}

impl Parts {
    fn of(input: &PacketSet) -> Parts {
        let mut rest = input.clone();
        let mut uncertain = input.empty();
        let later = take(
            &mut rest,
            &mut uncertain,
            MatchFields {
                fragment: FragmentCond::In([Fragment::Later].into_iter().collect()),
                ..MatchFields::any()
            },
        );
        let errors = take(
            &mut rest,
            &mut uncertain,
            icmp_types(PROTO_ICMP, ICMP_ERRORS),
        );
        let errors6 = take(
            &mut rest,
            &mut uncertain,
            icmp_types(PROTO_ICMPV6, ICMPV6_ERRORS),
        );
        Parts {
            rest,
            errors: errors.union(&errors6),
            later,
            uncertain,
        }
    }
}

impl FirstPacket {
    /// The states of the packets `input` with no session. For
    /// [`FirstPacket::Conntrack`], `input` holds no ICMP error and no later
    /// fragment.
    fn states(self, input: &PacketSet) -> FirstStates {
        let mut out = FirstStates {
            new: input.empty(),
            invalid: input.empty(),
            unknown: Vec::new(),
        };
        let mut rest = input.clone();
        let mut uncertain = input.empty();
        let any_type = |p: u8| icmp_types(p, 0..=u8::MAX);
        match self {
            FirstPacket::New => {
                out.new = rest;
                return out;
            }
            FirstPacket::Conntrack | FirstPacket::Netfilter => {
                for value in TCP_NEW_FLAGS {
                    let new = take(
                        &mut rest,
                        &mut uncertain,
                        tcp_flags(TCP_CONNTRACK_FLAGS, value),
                    );
                    out.new = out.new.union(&new);
                }
                let with_flags = take(&mut rest, &mut uncertain, tcp_flags(0, 0));
                out.invalid = out.invalid.union(&with_flags);
                let tcp = take(&mut rest, &mut uncertain, proto(PROTO_TCP));
                out.unknown.push((tcp, "no session, TCP flags not known"));

                let new = take(
                    &mut rest,
                    &mut uncertain,
                    icmp_types(PROTO_ICMP, [8, 13, 15, 17]),
                );
                out.new = out.new.union(&new);
                let other = take(&mut rest, &mut uncertain, any_type(PROTO_ICMP));
                out.invalid = out.invalid.union(&other);
                let icmp = take(&mut rest, &mut uncertain, proto(PROTO_ICMP));
                out.unknown.push((icmp, "no session, ICMP type not known"));

                let new = take(
                    &mut rest,
                    &mut uncertain,
                    icmp_types(PROTO_ICMPV6, [128, 139]),
                );
                out.new = out.new.union(&new);
                let replies = take(
                    &mut rest,
                    &mut uncertain,
                    icmp_types(PROTO_ICMPV6, [129, 140]),
                );
                out.invalid = out.invalid.union(&replies);
                let other = take(&mut rest, &mut uncertain, any_type(PROTO_ICMPV6));
                out.unknown
                    .push((other, "no session, ICMPv6 packet invalid or untracked"));
                let icmp6 = take(&mut rest, &mut uncertain, proto(PROTO_ICMPV6));
                out.unknown
                    .push((icmp6, "no session, ICMPv6 type not known"));
            }
            FirstPacket::TcpSyn => {
                let new = take(&mut rest, &mut uncertain, tcp_flags(TCP_SYN_FLAGS, TCP_SYN));
                out.new = out.new.union(&new);
                let syn = take(&mut rest, &mut uncertain, tcp_flags(TCP_SYN_ACK, TCP_SYN));
                out.unknown
                    .push((syn, "no session, TCP SYN with other flags"));
                let with_flags = take(&mut rest, &mut uncertain, tcp_flags(0, 0));
                out.invalid = out.invalid.union(&with_flags);
                let tcp = take(&mut rest, &mut uncertain, proto(PROTO_TCP));
                out.unknown.push((tcp, "no session, TCP flags not known"));
                let errors = take(
                    &mut rest,
                    &mut uncertain,
                    icmp_types(PROTO_ICMP, ICMP_ERRORS),
                );
                out.unknown
                    .push((errors, "no session, ICMP error state not known"));
                let errors6 = take(
                    &mut rest,
                    &mut uncertain,
                    icmp_types(PROTO_ICMPV6, ICMPV6_ERRORS),
                );
                out.unknown
                    .push((errors6, "no session, ICMPv6 error state not known"));
            }
        }
        out.new = out.new.union(&rest);
        out.unknown
            .push((uncertain, "no session, connection state not known"));
        out.unknown.retain(|(s, _)| !s.is_empty());
        out
    }
}

/// The TCP flags FIN, SYN, RST, PSH, ACK and URG.
const TCP_SYN_FLAGS: u8 = 0x3f;

/// The TCP flag SYN.
const TCP_SYN: u8 = 0x02;

/// The TCP flags SYN and ACK.
const TCP_SYN_ACK: u8 = 0x12;

/// The TCP flags that the Linux connection tracking reads for the state of
/// a packet with no session: FIN, SYN, RST, ACK and URG.
const TCP_CONNTRACK_FLAGS: u8 = 0x37;

/// The flags, under [`TCP_CONNTRACK_FLAGS`], of a new TCP packet with no
/// session: SYN, SYN and URG, ACK, and ACK and URG.
const TCP_NEW_FLAGS: [u8; 4] = [0x02, 0x22, 0x10, 0x30];

/// Linux tcp_conntracks, after tcp_valid_flags. Sequence numbers and
/// windows are assumed valid. A closing flow needs additional history.
fn transitions(
    phase: SessionPhase,
    direction: SessionDirection,
    packets: PacketSet,
    invalid: &mut PacketSet,
) -> Vec<(PacketSet, SessionPhase)> {
    use SessionDirection::{Forward, Reply};
    use SessionPhase::*;
    if packets.is_empty() {
        return Vec::new();
    }
    match phase {
        Tuple => return vec![(packets, Tuple)],
        UdpUnreplied => return vec![(packets, if direction == Reply { Tuple } else { phase })],
        Closing => return vec![(packets, Closing)],
        _ => {}
    }
    let mut parts = Vec::new();
    let mut remaining = packets;
    // RST, SYN-ACK, SYN and FIN are disjoint after the syntax check.
    // The remaining packets carry ACK, possibly with URG.
    for (mask, flags) in [(4, 4), (0x12, 0x12), (2, 2), (1, 1), (0, 0)] {
        if remaining.is_empty() {
            break;
        }
        let split = remaining.split(&RulePredicate::exact(tcp_flags(mask, flags)));
        remaining = split.unmatched;
        debug_assert!(split.uncertain.is_empty());
        if split.matched.is_empty() {
            continue;
        }
        let next = match (direction, phase, flags) {
            (_, _, 4) => Closing,
            (Reply, SynSent | SynSentReply | SimultaneousOpen, 0x12) => SynReceived,
            (Forward, SimultaneousOpen | SynReceived, 0x12) => SynReceived,
            (Forward, _, 0x12) => {
                *invalid = invalid.union(&split.matched);
                continue;
            }
            (Reply, SynSent | SynSentReply | SimultaneousOpen, 2) => SimultaneousOpen,
            (Reply, _, 2)
            | (_, SynSent | SynSentReply | SimultaneousOpen, 1)
            | (Forward, SynSent | SynSentReply | SimultaneousOpen, 0) => {
                *invalid = invalid.union(&split.matched);
                continue;
            }
            (_, _, 1) => Closing,
            (Forward, SynReceived, 0) | (Reply, LooseAck, _) => Established,
            (Reply, SynSent, 0) => SynSentReply,
            _ => phase,
        };
        parts.push((split.matched, next));
    }
    parts
}

/// Looks up the sessions of the device. A reply reverses the binding and
/// a forward match reapplies it. With [`FirstPacket::Netfilter`], each NAT
/// hook applies its side after recognition. The established action applies
/// to matched packets. Packets with no match keep the session state
/// [`SessionMatch::Local`] or [`SessionMatch::Untracked`]. Other packets with
/// no match are new or invalid by `states.first_packet`. The flow key of the
/// new packets is kept in the context for the commit. The action of the state
/// invalid applies to the invalid packets.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionLookup {
    pub meta: Meta,
    pub next: FunctionId,
    pub states: StateActions,
}

impl SessionLookup {
    /// The sessions of the device in the VRF of `ctx`, with their index.
    fn sessions_in_vrf<'s>(
        &self,
        ctx: &Context,
        state: &'s FlowState,
    ) -> impl Iterator<Item = (u32, &'s Session)> {
        let vrf = ctx.vrf.known().cloned();
        state
            .sessions(&self.meta.device)
            .iter()
            .enumerate()
            .filter(move |(_, s)| s.vrf == vrf)
            .map(|(i, s)| (u32::try_from(i).expect("too many sessions"), s))
    }

    /// Adds the states of the later fragments `later` to `first`. A later
    /// fragment has the state of the whole packet.
    fn later_fragments(
        &self,
        later: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        first: &mut FirstStates,
        out: &mut Vec<Branch>,
    ) {
        if later.is_empty() {
            return;
        }
        let key = [
            HeaderField::Protocol,
            HeaderField::SrcIp,
            HeaderField::DstIp,
        ];
        let mut rest = later.clone();
        let mut of_session = later.empty();
        for (_, s) in self.sessions_in_vrf(ctx, state) {
            for (flow, reply) in [(&s.entry_flow, false), (&s.commit_flow, true)] {
                let split = rest.split_by_flow(flow, &key, reply);
                of_session = of_session.union(&split.matched).union(&split.uncertain);
                rest = split.unmatched;
            }
        }
        let mut uncertain = later.empty();
        let mut tcp = take(&mut rest, &mut uncertain, proto(PROTO_TCP));
        let icmp = take(&mut rest, &mut uncertain, proto(PROTO_ICMP));
        let icmp6 = take(&mut rest, &mut uncertain, proto(PROTO_ICMPV6));
        if self.states.first_packet == FirstPacket::Netfilter {
            rest = rest.reassemble_later_udp();
            if !tcp.is_empty() {
                let whole = tcp.reassemble_later_tcp();
                let states = FirstPacket::Netfilter.states(&whole);
                let mut candidates = Vec::new();
                self.classified(states, ctx, state, true, &mut candidates);
                candidates.push(self.meta.drop(
                    tcp.clone(),
                    ReasonCode::Denied,
                    "TCP reassembly failed",
                    ctx,
                    state,
                ));
                let count = u32::try_from(candidates.len()).expect("bounded TCP states");
                for (index, b) in candidates.into_iter().enumerate() {
                    let label = match b.ctx.session {
                        Attr::Known(SessionMatch::Invalid) => {
                            "Reassembled TCP packet is invalid".to_owned()
                        }
                        _ => b.reason.detail.clone(),
                    };
                    out.push(
                        b.with_assumption(label.clone())
                            .with_alternative(Alternative {
                                choice: self.meta.id.clone(),
                                kind: AlternativeKind::Candidate,
                                key: "TCP fragment reassembly".into(),
                                index: index as u32,
                                count,
                                label,
                            }),
                    );
                }
                tcp = tcp.empty();
            }
        }
        first.new = first.new.union(&rest);
        for (set, reason) in [
            (
                of_session,
                "later fragment, session of the whole packet not known",
            ),
            (
                tcp,
                "later fragment, TCP flags of the whole packet not known",
            ),
            (
                icmp.union(&icmp6),
                "later fragment, ICMP type of the whole packet not known",
            ),
            (uncertain, "later fragment, protocol not known"),
        ] {
            if !set.is_empty() {
                first.unknown.push((set, reason));
            }
        }
    }

    /// A matching address identifies a candidate. Netfilter needs the
    /// quoted flow to confirm it. Errors with no candidate are invalid.
    fn related(
        &self,
        errors: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        out: &mut Vec<Branch>,
    ) -> PacketSet {
        if errors.is_empty() {
            return errors.empty();
        }
        let mut uncertain = errors.empty();
        let mut matches = Vec::new();
        for (index, s) in self.sessions_in_vrf(ctx, state) {
            for dir in [SessionDirection::Reply, SessionDirection::Forward] {
                let split = match dir {
                    SessionDirection::Reply => {
                        errors.split_by_flow(&s.commit_flow, &[HeaderField::SrcIp], true)
                    }
                    SessionDirection::Forward => {
                        errors.split_by_flow(&s.entry_flow, &[HeaderField::DstIp], false)
                    }
                };
                uncertain = uncertain.union(&split.uncertain);
                if self.states.first_packet == FirstPacket::Netfilter {
                    uncertain = uncertain.union(&split.matched);
                } else if !split.matched.is_empty() {
                    matches.push((index, related_rewrite(s, dir), split.matched));
                }
            }
        }
        push_nonempty(
            out,
            self.meta.unknown(
                uncertain.clone(),
                ReasonCode::MatchUnknown,
                if self.states.first_packet == FirstPacket::Netfilter {
                    "ICMP error, quoted flow not known"
                } else {
                    "ICMP error, session address not known"
                },
                ctx,
                state,
            ),
        );
        let mut done = uncertain;
        for (k, (index, rewrite, set)) in matches.iter().enumerate() {
            let mut mine = set.difference(&done);
            done = done.union(set);
            for (other, other_rewrite, other_set) in &matches[k + 1..] {
                if other_rewrite == rewrite {
                    continue;
                }
                let both = mine.intersect(other_set);
                push_nonempty(
                    out,
                    self.meta.unknown(
                        both.clone(),
                        ReasonCode::MatchUnknown,
                        format!(
                            "ICMP error related to session {index} or {other}, translations differ"
                        ),
                        ctx,
                        state,
                    ),
                );
                mine = mine.difference(&both);
            }
            if mine.is_empty() {
                continue;
            }
            let Some(rewrite) = rewrite else {
                out.push(self.meta.unknown(
                    mine,
                    ReasonCode::MatchUnknown,
                    format!("ICMP error related to session {index}, translated address not known"),
                    ctx,
                    state,
                ));
                continue;
            };
            let mut c = ctx.clone();
            c.session = Attr::Known(SessionMatch::Related {
                device: self.meta.device.clone(),
                index: *index,
            });
            let packets = mine.rewrite(rewrite);
            let detail = format!("ICMP error related to session {index}");
            out.push(match self.states.related {
                StateAction::Accept => self.meta.forward(
                    packets,
                    &self.next,
                    ReasonCode::SessionMatched,
                    detail,
                    c,
                    state,
                ),
                StateAction::Continue => self.meta.forward(
                    packets,
                    &self.next,
                    ReasonCode::SessionMatched,
                    format!("{detail}, no state policy action for related"),
                    c,
                    state,
                ),
                StateAction::Drop => self.meta.drop(
                    packets,
                    ReasonCode::Denied,
                    format!("{detail}, state policy drops related"),
                    &c,
                    state,
                ),
                StateAction::Unknown => self.meta.unknown(
                    packets,
                    ReasonCode::MatchUnknown,
                    format!("{detail}, state policy action for related not known"),
                    &c,
                    state,
                ),
            });
        }
        errors.difference(&done)
    }
}

/// The address translation of a related ICMP error of the session `s` in
/// the direction `dir`, or `None` if an address of a translated session is
/// not one known address. An error to the client gets the client address
/// as destination and, with a destination NAT, the original destination
/// as source. An error to the server gets the translated source and
/// destination of the session.
fn related_rewrite(s: &Session, dir: SessionDirection) -> Option<Rewrite> {
    if !s.translated {
        return Some(Rewrite::default());
    }
    let entry_src = s.entry_flow.single_address(AddrField::Src)?;
    let entry_dst = s.entry_flow.single_address(AddrField::Dst)?;
    let commit_src = s.commit_flow.single_address(AddrField::Src)?;
    let commit_dst = s.commit_flow.single_address(AddrField::Dst)?;
    let changed = |a: IpAddr, b: IpAddr, to: IpAddr| (a != b).then_some(FieldValue::Known(to));
    Some(match dir {
        SessionDirection::Reply => Rewrite {
            src_ip: changed(entry_dst, commit_dst, entry_dst),
            dst_ip: changed(entry_src, commit_src, entry_src),
            ..Rewrite::default()
        },
        SessionDirection::Forward => Rewrite {
            src_ip: changed(entry_src, commit_src, commit_src),
            dst_ip: changed(entry_dst, commit_dst, commit_dst),
            ..Rewrite::default()
        },
    })
}

impl NetFunction for SessionLookup {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::FirewallSession);

    fn optional_reads(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Session, ContextAttr::IngressInterface]
    }
    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Device, ContextAttr::Vrf]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Session]
    }
    fn reads(&self) -> Vec<Dependency> {
        vec![Dependency::VendorProfile(self.meta.profile.clone())]
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        if matches!(ctx.session, Attr::Known(SessionMatch::Exempt)) {
            return vec![self.meta.forward(
                input.clone(),
                &self.next,
                ReasonCode::Passed,
                "tracking exemption",
                ctx.clone(),
                state,
            )];
        }
        let dev = &self.meta.device;
        let sessions = state.sessions(dev);
        if matches!(ctx.vrf, Attr::Unknown) && !sessions.is_empty() {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::UnknownAttribute,
                "VRF not known for session lookup",
                ctx,
                state,
            )];
        }
        let mut out = Vec::new();
        let kept = match &ctx.session {
            Attr::Known(SessionMatch::Local) => Some("reply of the device, no session"),
            Attr::Known(SessionMatch::Untracked { .. }) => Some("no session, flow not tracked"),
            _ => None,
        };
        let parts = match self.states.first_packet {
            _ if kept.is_some() => Parts {
                rest: input.clone(),
                errors: input.empty(),
                later: input.empty(),
                uncertain: input.empty(),
            },
            FirstPacket::New | FirstPacket::TcpSyn => Parts {
                rest: input.clone(),
                errors: input.empty(),
                later: input.empty(),
                uncertain: input.empty(),
            },
            FirstPacket::Conntrack | FirstPacket::Netfilter => Parts::of(input),
        };
        let mut rest = parts.rest;
        // A tuple hit cannot make an invalid flag combination established.
        // Check before matching so no binding rewrites an invalid packet.
        let mut bad_flags = input.empty();
        let mut unknown_flags = input.empty();
        if self.states.first_packet == FirstPacket::Netfilter && !sessions.is_empty() {
            let mut tcp = take(&mut rest, &mut unknown_flags, proto(PROTO_TCP));
            if !tcp.is_empty() {
                for value in [0x02, 0x22, 0x12, 0x04, 0x14, 0x11, 0x31, 0x10, 0x30] {
                    rest = rest.union(&take(
                        &mut tcp,
                        &mut unknown_flags,
                        tcp_flags(TCP_CONNTRACK_FLAGS, value),
                    ));
                }
                bad_flags = take(&mut tcp, &mut unknown_flags, tcp_flags(0, 0));
                unknown_flags = unknown_flags.union(&tcp);
            }
        }
        for (i, s) in sessions.iter().enumerate() {
            if s.vrf.as_ref() != ctx.vrf.known() {
                continue;
            }
            let index = u32::try_from(i).expect("too many sessions");
            for dir in [SessionDirection::Reply, SessionDirection::Forward] {
                if rest.is_empty() {
                    break;
                }
                let defer = s.translated && self.states.first_packet == FirstPacket::Netfilter;
                let split = state.match_session(dev, index, &rest, dir, !defer);
                let (name, m) = match dir {
                    SessionDirection::Reply => (
                        "reply",
                        SessionMatch::Reply {
                            device: dev.clone(),
                            index,
                        },
                    ),
                    SessionDirection::Forward => (
                        "forward",
                        SessionMatch::Forward {
                            device: dev.clone(),
                            index,
                        },
                    ),
                };
                let mut c = ctx.clone();
                c.session = Attr::Known(m);
                let mut detail = if defer {
                    format!("session {index}, {name}, binding matched")
                } else if s.translated {
                    format!("session {index}, {name}, translated")
                } else {
                    format!("session {index}, {name}")
                };
                let returning_forward = self.states.first_packet == FirstPacket::Netfilter
                    && dir == SessionDirection::Forward
                    && s.ingress_interface
                        .as_ref()
                        .zip(ctx.ingress_interface.known())
                        .is_some_and(|(created, current)| created != current);
                let phase = state.phase(dev, index);
                let awaiting = dir == SessionDirection::Forward && phase.awaiting_reply();
                let action = if returning_forward || awaiting {
                    StateAction::Continue
                } else {
                    self.states.established
                };
                if !split.matched.is_empty() {
                    if phase == SessionPhase::Closing {
                        out.push(self.meta.unknown(
                            split.matched,
                            ReasonCode::MatchUnknown,
                            "closing TCP session needs further packet history",
                            ctx,
                            state,
                        ));
                    } else {
                        let (outcome, code) = match action {
                            StateAction::Accept | StateAction::Continue => {
                                if action == StateAction::Continue {
                                    detail.push_str(if awaiting {
                                        ", no reply yet, new"
                                    } else if returning_forward {
                                        ", forward packet on another ingress"
                                    } else {
                                        ", no state policy action for established"
                                    });
                                }
                                (
                                    rsim_core::Outcome::Forward(self.next.clone()),
                                    ReasonCode::SessionMatched,
                                )
                            }
                            StateAction::Drop => {
                                detail.push_str(", state policy drops established");
                                (rsim_core::Outcome::Drop, ReasonCode::Denied)
                            }
                            StateAction::Unknown => {
                                detail.push_str(", state policy action for established not known");
                                (rsim_core::Outcome::Unknown, ReasonCode::MatchUnknown)
                            }
                        };
                        for (packets, next) in
                            transitions(phase, dir, split.matched, &mut bad_flags)
                        {
                            let mut updated = state.matched(dev, index, dir, defer);
                            updated.advance_phase(dev, index, next);
                            out.push(Branch::new(
                                packets,
                                outcome.clone(),
                                rsim_core::Reason::new(code, detail.clone()),
                                c.clone(),
                                updated,
                                self.meta.delay(),
                            ));
                        }
                    }
                }
                push_nonempty(
                    &mut out,
                    self.meta.unknown(
                        split.uncertain,
                        ReasonCode::MatchUnknown,
                        format!("session {index}, flow field not known"),
                        ctx,
                        state,
                    ),
                );
                push_nonempty(
                    &mut out,
                    self.meta.unknown(
                        split.ambiguous,
                        ReasonCode::MatchUnknown,
                        format!("session {index}, {name} flow with more than one binding"),
                        ctx,
                        state,
                    ),
                );
                rest = split.unmatched;
            }
        }
        if let Some(detail) = kept {
            push_nonempty(
                &mut out,
                self.meta.forward(
                    rest,
                    &self.next,
                    ReasonCode::Passed,
                    detail,
                    ctx.clone(),
                    state,
                ),
            );
            if bad_flags.is_empty() && unknown_flags.is_empty() {
                return out;
            }
            rest = input.empty();
        }
        let mut first = self.states.first_packet.states(&rest);
        first.invalid = first.invalid.union(&bad_flags);
        if !unknown_flags.is_empty() {
            first.unknown.push((unknown_flags, "TCP flags not known"));
        }
        if !parts.uncertain.is_empty() {
            first
                .unknown
                .push((parts.uncertain, "fragment state or ICMP type not known"));
        }
        self.later_fragments(&parts.later, ctx, state, &mut first, &mut out);
        let invalid = self.related(&parts.errors, ctx, state, &mut out);
        first.invalid = first.invalid.union(&invalid);
        self.classified(first, ctx, state, false, &mut out);
        out
    }
}

impl SessionLookup {
    fn classified(
        &self,
        first: FirstStates,
        ctx: &Context,
        state: &FlowState,
        reassembled: bool,
        out: &mut Vec<Branch>,
    ) {
        let new = |packets: PacketSet, phase| {
            let mut c = ctx.clone();
            c.session = Attr::Known(SessionMatch::New {
                entry: packets.clone(),
            });
            let detail = match phase {
                SessionPhase::SynSent if reassembled => "Reassembled TCP packet starts with a SYN",
                SessionPhase::LooseAck if reassembled => {
                    "Reassembled TCP packet starts with an ACK"
                }
                _ => "no session, new",
            };
            let mut b =
                self.meta
                    .forward(packets, &self.next, ReasonCode::Passed, detail, c, state);
            b.state.begin_session(&self.meta.device, phase);
            b
        };
        let mut rest = first.new;
        if !rest.is_empty() && self.states.first_packet == FirstPacket::Netfilter {
            // The flow key omits flags. Separate these histories before that projection.
            let tcp = rest.split(&RulePredicate::exact(proto(PROTO_TCP))).matched;
            if !tcp.is_empty() {
                rest = rest.difference(&tcp);
                let split = tcp.split(&RulePredicate::exact(tcp_flags(TCP_SYN, TCP_SYN)));
                push_nonempty(out, new(split.matched, SessionPhase::SynSent));
                push_nonempty(out, new(split.unmatched, SessionPhase::LooseAck));
            }
        }
        if !rest.is_empty() {
            out.push(new(rest, SessionPhase::Tuple));
        }
        if !first.invalid.is_empty() {
            let mut c = ctx.clone();
            c.session = Attr::Known(SessionMatch::Invalid);
            out.push(match self.states.invalid {
                StateAction::Accept | StateAction::Continue => self.meta.forward(
                    first.invalid,
                    &self.next,
                    ReasonCode::Passed,
                    "no session, invalid",
                    c,
                    state,
                ),
                StateAction::Drop => self.meta.drop(
                    first.invalid,
                    ReasonCode::Denied,
                    "no session, invalid, dropped",
                    &c,
                    state,
                ),
                StateAction::Unknown => self.meta.unknown(
                    first.invalid,
                    ReasonCode::MatchUnknown,
                    "no session, invalid, state policy action for invalid not known",
                    &c,
                    state,
                ),
            });
        }
        for (set, reason) in first.unknown {
            out.push(
                self.meta
                    .unknown(set, ReasonCode::MatchUnknown, reason, ctx, state),
            );
        }
    }
}

/// Forwarding follows the device's session policy even on tunnel transit hops.
pub type SessionCommit = SessionCommitAt<false>;

/// Local delivery also keeps the incoming transport binding for the return tunnel.
pub type LocalSessionCommit = SessionCommitAt<true>;

/// Creates the session of new packets, with the NAT binding of the device.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionCommitAt<const LOCAL: bool> {
    pub meta: Meta,
    pub next: FunctionId,
    /// Keep untranslated flows in addition to NAT and local transport bindings.
    pub keep_untranslated: bool,
}

impl<const LOCAL: bool> NetFunction for SessionCommitAt<LOCAL> {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::FirewallSession);

    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Session, ContextAttr::Vrf]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Session]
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
        if !matches!(ctx.session, Attr::Known(_)) {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::UnknownAttribute,
                "session state not known",
                ctx,
                state,
            )];
        }
        if let Attr::Known(SessionMatch::Untracked { .. } | SessionMatch::Exempt) = &ctx.session {
            return vec![self.meta.forward(
                input.clone(),
                &self.next,
                ReasonCode::Passed,
                "flow with no session tracking",
                ctx.clone(),
                state,
            )];
        }
        if let Attr::Known(SessionMatch::Local) = &ctx.session {
            return vec![self.meta.forward(
                input.clone(),
                &self.next,
                ReasonCode::Passed,
                "reply of the device, no session",
                ctx.clone(),
                state,
            )];
        }
        if let Attr::Known(SessionMatch::Invalid) = &ctx.session {
            return vec![self.meta.forward(
                input.clone(),
                &self.next,
                ReasonCode::Passed,
                "invalid, no session",
                ctx.clone(),
                state,
            )];
        }
        if let Attr::Known(SessionMatch::Related { index, .. }) = &ctx.session {
            return vec![self.meta.forward(
                input.clone(),
                &self.next,
                ReasonCode::Passed,
                format!("related to session {index}, no session"),
                ctx.clone(),
                state,
            )];
        }
        let Attr::Known(SessionMatch::New { entry }) = &ctx.session else {
            return vec![self.meta.forward(
                input.clone(),
                &self.next,
                ReasonCode::Passed,
                "existing session",
                ctx.clone(),
                state,
            )];
        };
        let (mut entry_flow, mut commit_flow) = entry.session_binding(input);
        // The keys of the original requests whose flow the device changed.
        let changed = entry_flow
            .difference(&commit_flow)
            .union(&commit_flow.difference(&entry_flow))
            .union(&state.replaced_unknown(&commit_flow));
        let translated = !changed.is_empty();
        let mut out = Vec::new();
        let mut input = input.clone();
        if !(self.keep_untranslated || (LOCAL && state.is_transport())) {
            let moved = input.filter_original(&changed);
            push_nonempty(
                &mut out,
                self.meta.forward(
                    input.difference(&moved),
                    &self.next,
                    ReasonCode::Passed,
                    "not translated, no session",
                    ctx.clone(),
                    state,
                ),
            );
            if moved.is_empty() {
                return out;
            }
            entry_flow = entry_flow.filter_original(&changed);
            commit_flow = commit_flow.filter_original(&changed);
            input = moved;
        }
        if matches!(ctx.vrf, Attr::Unknown) {
            out.push(self.meta.unknown(
                input,
                ReasonCode::UnknownAttribute,
                "VRF not known for session commit",
                ctx,
                state,
            ));
            return out;
        }
        let (next_state, index) = state.with_session(
            &self.meta.device,
            Session {
                entry_flow,
                commit_flow,
                translated,
                vrf: ctx.vrf.known().cloned(),
                ingress_interface: ctx.ingress_interface.known().cloned(),
                created_by: self.meta.id.clone(),
            },
        );
        let mut c = ctx.clone();
        c.session = Attr::Known(SessionMatch::Forward {
            device: self.meta.device.clone(),
            index,
        });
        let mut detail = format!("session {index} created");
        if input.has_unknown_flow_field() {
            detail.push_str(", translated field not known");
        }
        out.push(Branch::new(
            input,
            rsim_core::Outcome::Forward(self.next.clone()),
            rsim_core::Reason::new(ReasonCode::SessionCreated, detail),
            c,
            next_state,
            self.meta.delay(),
        ));
        out
    }
}

/// Sends the packets of a session to `established` and the other packets
/// to `next`, for example past the rules of a stateful firewall.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionBypass {
    pub meta: Meta,
    /// The function of the packets of a session.
    pub established: FunctionId,
    pub next: FunctionId,
}

impl NetFunction for SessionBypass {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::FirewallSession);

    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Session]
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.established.clone(), self.next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        if input.is_empty() {
            return Vec::new();
        }
        match &ctx.session {
            Attr::Known(
                SessionMatch::Forward { index, .. }
                | SessionMatch::Reply { index, .. }
                | SessionMatch::Related { index, .. },
            ) => {
                vec![self.meta.forward(
                    input.clone(),
                    &self.established,
                    ReasonCode::SessionMatched,
                    format!("session {index} passes"),
                    ctx.clone(),
                    state,
                )]
            }
            Attr::Known(
                SessionMatch::New { .. } | SessionMatch::Invalid | SessionMatch::Exempt,
            ) => {
                vec![self.meta.forward(
                    input.clone(),
                    &self.next,
                    ReasonCode::Passed,
                    "no session",
                    ctx.clone(),
                    state,
                )]
            }
            _ => vec![self.meta.unknown(
                input.clone(),
                ReasonCode::UnknownAttribute,
                "session state not known",
                ctx,
                state,
            )],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::{NatAction, SourceNat};
    use crate::profile::PortTranslation;
    use crate::rules::Rule;
    use rsim_core::{DeviceId, Header, ObjectId, Outcome, PROTO_UDP, SetArena, VrfId};

    fn meta(name: &str) -> Meta {
        Meta {
            id: FunctionId::new(format!("fw/{name}")),
            device: "fw".into(),
            provenance: Vec::new(),
            processing_delay_ns: None,
            profile: "test".into(),
        }
    }

    fn ctx() -> Context {
        Context {
            device: Attr::Known(DeviceId::new("fw")),
            vrf: Attr::Known(VrfId::new("default")),
            ..Context::default()
        }
    }

    fn lookup(invalid: StateAction, first_packet: FirstPacket) -> SessionLookup {
        SessionLookup {
            meta: meta("lookup"),
            next: FunctionId::new("fw/next"),
            states: StateActions {
                invalid,
                first_packet,
                ..StateActions::default()
            },
        }
    }

    /// A TCP packet from 198.51.100.20 port 443 to 192.0.2.10 port 40000.
    fn tcp(flags: Option<u8>) -> Header {
        let h = Header::request(
            "198.51.100.20".parse().unwrap(),
            "192.0.2.10".parse().unwrap(),
            PROTO_TCP,
        )
        .with_src_port(443)
        .with_dst_port(40000);
        match flags {
            Some(f) => h.with_tcp_flags(f),
            None => h,
        }
    }

    fn icmp(protocol: u8, kind: u8) -> Header {
        let (src, dst) = if protocol == PROTO_ICMP {
            ("198.51.100.20", "192.0.2.10")
        } else {
            ("2001:db8::20", "2001:db8::10")
        };
        let mut h = Header::request(src.parse().unwrap(), dst.parse().unwrap(), protocol);
        h.icmp_type = FieldValue::Known(kind);
        h.icmp_code = FieldValue::Known(0);
        h
    }

    /// The state that the lookup with the connection tracking gives to the
    /// packet `h` with no session: `new`, `invalid` or `unknown`.
    fn state_of(h: &Header) -> &'static str {
        let arena = SetArena::standalone();
        lookup_state(&arena, FirstPacket::Conntrack, h, &FlowState::new()).0
    }

    /// The state that the lookup with `first_packet` gives to the packet
    /// `h` in the flow state `state`: `new`, `related`, `invalid` or
    /// `unknown`, with the branch.
    fn lookup_state(
        arena: &std::sync::Arc<SetArena>,
        first_packet: FirstPacket,
        h: &Header,
        state: &FlowState,
    ) -> (&'static str, Branch) {
        let input = PacketSet::single(arena, h);
        let mut out = lookup(StateAction::Continue, first_packet).apply(&input, &ctx(), state);
        assert_eq!(out.len(), 1, "{h:?}");
        let b = out.remove(0);
        let name = match (&b.outcome, &b.ctx.session) {
            (Outcome::Unknown, _) => "unknown",
            (_, Attr::Known(SessionMatch::New { .. })) => "new",
            (_, Attr::Known(SessionMatch::Related { .. })) => "related",
            (_, Attr::Known(SessionMatch::Invalid)) => "invalid",
            (o, s) => panic!("{o:?} {s:?}"),
        };
        (name, b)
    }

    #[test]
    fn the_connection_tracking_gives_each_packet_with_no_session_the_state_of_linux() {
        for (flags, state) in [
            (0x02, "new"),
            (0x22, "new"),
            (0x0a, "new"),
            (0xc2, "new"),
            (0x10, "new"),
            (0x18, "new"),
            (0x30, "new"),
            (0x12, "invalid"),
            (0x11, "invalid"),
            (0x19, "invalid"),
            (0x04, "invalid"),
            (0x14, "invalid"),
            (0x01, "invalid"),
            (0x03, "invalid"),
            (0x00, "invalid"),
        ] {
            assert_eq!(state_of(&tcp(Some(flags))), state, "TCP flags {flags:#04x}");
        }
        for (protocol, kind, state) in [
            (PROTO_ICMP, 8, "new"),
            (PROTO_ICMP, 13, "new"),
            (PROTO_ICMP, 0, "invalid"),
            (PROTO_ICMP, 14, "invalid"),
            (PROTO_ICMP, 3, "invalid"),
            (PROTO_ICMP, 11, "invalid"),
            (PROTO_ICMPV6, 128, "new"),
            (PROTO_ICMPV6, 129, "invalid"),
            (PROTO_ICMPV6, 1, "invalid"),
            (PROTO_ICMPV6, 135, "unknown"),
            (PROTO_ICMPV6, 136, "unknown"),
            (PROTO_ICMPV6, 139, "new"),
            (PROTO_ICMPV6, 140, "invalid"),
        ] {
            assert_eq!(state_of(&icmp(protocol, kind)), state, "type {kind}");
            if state == "unknown" {
                let (_, b) = lookup_state(
                    &SetArena::standalone(),
                    FirstPacket::Conntrack,
                    &icmp(protocol, kind),
                    &FlowState::new(),
                );
                assert_eq!(b.reason.code, ReasonCode::MatchUnknown);
                assert!(b.reason.detail.contains("invalid or untracked"));
            }
        }
        let udp = Header::request(
            "198.51.100.20".parse().unwrap(),
            "192.0.2.10".parse().unwrap(),
            PROTO_UDP,
        );
        assert_eq!(state_of(&udp), "new");
    }

    #[test]
    fn a_syn_ack_with_no_session_is_dropped_by_the_action_of_the_state_invalid() {
        let input = PacketSet::single(&SetArena::standalone(), &tcp(Some(0x12)));
        let out = lookup(StateAction::Drop, FirstPacket::Conntrack).apply(
            &input,
            &ctx(),
            &FlowState::new(),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Drop, "{}", out[0].reason.detail);
        let out =
            lookup(StateAction::Drop, FirstPacket::New).apply(&input, &ctx(), &FlowState::new());
        assert_eq!(out.len(), 1);
        assert!(
            matches!(out[0].ctx.session, Attr::Known(SessionMatch::New { .. })),
            "{:?}",
            out[0].ctx.session
        );
    }

    #[test]
    fn the_lookup_splits_a_set_of_all_tcp_flags_into_new_and_invalid_packets() {
        let input = PacketSet::single(&SetArena::standalone(), &tcp(None));
        let out = lookup(StateAction::Continue, FirstPacket::Conntrack).apply(
            &input,
            &ctx(),
            &FlowState::new(),
        );
        assert_eq!(out.len(), 2);
        let union = out[0].packets.union(&out[1].packets);
        assert_eq!(union, input);
        assert!(out[0].packets.intersect(&out[1].packets).is_empty());
        let syn = PacketSet::single(input.arena(), &tcp(Some(0x02)));
        let syn_ack = PacketSet::single(input.arena(), &tcp(Some(0x12)));
        let new = out
            .iter()
            .find(|b| matches!(b.ctx.session, Attr::Known(SessionMatch::New { .. })))
            .unwrap();
        let invalid = out
            .iter()
            .find(|b| b.ctx.session == Attr::Known(SessionMatch::Invalid))
            .unwrap();
        assert!(syn.is_subset(&new.packets));
        assert!(syn_ack.is_subset(&invalid.packets));
        let mut valid = input.empty();
        for flags in 0..=u8::MAX {
            // New TCP connections have either SYN or a loose ACK. FIN and
            // RST exclude both, while PSH, URG, ECE and CWR are immaterial.
            if matches!(flags & 0x17, 0x02 | 0x10) {
                valid = valid.union(&PacketSet::single(input.arena(), &tcp(Some(flags))));
            }
        }
        assert_eq!(new.packets, valid);
        assert_eq!(invalid.packets, input.difference(&valid));
    }

    #[test]
    fn stateless_transit_keeps_only_translated_flows_and_local_delivery_keeps_transport() {
        use rsim_core::{Encap, InterfaceId, TransportId};

        let arena = SetArena::standalone();
        let inner = PacketSet::single(&arena, &tcp(Some(0x02)));
        let transit = SessionCommit {
            meta: meta("commit"),
            next: FunctionId::new("fw/out"),
            keep_untranslated: false,
        };
        let local = LocalSessionCommit {
            meta: meta("commit-local"),
            next: FunctionId::new("fw/deliver"),
            keep_untranslated: false,
        };
        let lookup = lookup(StateAction::Continue, FirstPacket::New);
        let check = |commit: &dyn NetFunction, b: &Branch, packets: &PacketSet, keep: bool| {
            let out = commit.apply(packets, &b.ctx, &b.state);
            assert_eq!(out.len(), 1);
            assert_eq!(&out[0].packets, packets);
            let sessions = out[0].state.sessions(&DeviceId::new("fw"));
            if keep {
                assert_eq!(out[0].reason.code, ReasonCode::SessionCreated);
                assert_eq!(sessions.len(), 1);
                assert_eq!(sessions[0].translated, packets != &b.packets);
            } else {
                assert_eq!(out[0].reason.code, ReasonCode::Passed);
                assert_eq!(out[0].state, b.state);
            }
        };
        let plain = lookup.apply(&inner, &ctx(), &FlowState::new()).remove(0);
        check(&local, &plain, &inner, false);

        let src = "192.0.2.1".parse().unwrap();
        let dst = "192.0.2.2".parse().unwrap();
        let vrf = VrfId::new("default");
        let overlay = FlowState::new().overlay(&FunctionId::new("a/vxlan"), &vrf, dst, 10);
        let transport = FlowState::new().transport(TransportId {
            device: DeviceId::new("a"),
            interface: InterfaceId::new("wg0"),
            vrf,
            peer: "b".into(),
        });
        for (encap, port, state) in [
            (Encap::Vxlan { src, dst, vni: 10 }, 4789, overlay),
            (Encap::Wireguard { src, dst }, 51820, transport),
        ] {
            let mut outer = Header::request(src, dst, PROTO_UDP)
                .with_src_port(51820)
                .with_dst_port(port)
                .untagged();
            outer.dscp = FieldValue::Known(0);
            outer.ecn = FieldValue::Unknown;
            outer.fragment = FieldValue::Known(Fragment::Unfragmented);
            outer.src_mac = FieldValue::Unknown;
            outer.dst_mac = FieldValue::Unknown;
            outer.encap = vec![encap];
            let input = inner.encapsulate(&outer).done;
            let new = lookup.apply(&input, &ctx(), &state).remove(0);
            check(&transit, &new, &input, false);
            let translated = input.rewrite(&Rewrite {
                src_ip: Some(FieldValue::Known("198.51.100.1".parse().unwrap())),
                ..Rewrite::default()
            });
            check(&transit, &new, &translated, true);
            if port == 51820 {
                check(&local, &new, &input, true);
            }
        }
    }

    /// The branches of the session lookup, a source NAT to 198.51.100.1 and
    /// the commit of a device that keeps no session of an untranslated flow.
    fn commit_after_nat(input: &PacketSet) -> Vec<Branch> {
        let nat = SourceNat::new(
            meta("nat"),
            ObjectId::new("snat"),
            vec![(
                None,
                Rule::new(
                    "1",
                    RulePredicate::exact(MatchFields::any()),
                    NatAction::Translate {
                        addr: "198.51.100.1".parse().unwrap(),
                        port: PortTranslation::Preserve,
                    },
                ),
            )],
            FunctionId::new("fw/commit"),
        );
        let commit = SessionCommit {
            meta: meta("commit"),
            next: FunctionId::new("fw/out"),
            keep_untranslated: false,
        };
        let mut b = SessionLookup {
            meta: meta("lookup"),
            next: FunctionId::new("fw/nat"),
            states: StateActions::default(),
        }
        .apply(input, &ctx(), &FlowState::new());
        assert_eq!(b.len(), 1);
        let first = b.remove(0);
        let mut b = nat.apply(&first.packets, &first.ctx, &first.state);
        assert_eq!(b.len(), 1);
        let second = b.remove(0);
        commit.apply(&second.packets, &second.ctx, &second.state)
    }

    #[test]
    fn the_commit_of_a_set_keeps_a_session_only_for_the_translated_members_as_each_member_alone() {
        let arena = SetArena::standalone();
        let member = |src: &str| {
            let h = Header::request(
                src.parse().unwrap(),
                "203.0.113.53".parse().unwrap(),
                PROTO_UDP,
            )
            .with_src_port(40000)
            .with_dst_port(53);
            PacketSet::single(&arena, &h)
        };
        let translated = member("192.0.2.10");
        let same = member("198.51.100.1");
        let alone_translated = commit_after_nat(&translated);
        let alone_same = commit_after_nat(&same);
        assert_eq!(alone_translated.len(), 1);
        assert_eq!(alone_translated[0].reason.code, ReasonCode::SessionCreated);
        assert_eq!(alone_same.len(), 1);
        assert_eq!(alone_same[0].reason.detail, "not translated, no session");
        assert!(
            alone_same[0]
                .state
                .sessions(&DeviceId::new("fw"))
                .is_empty()
        );

        let both = commit_after_nat(&translated.union(&same));
        assert_eq!(both.len(), 2);
        let kept = both
            .iter()
            .find(|b| b.reason.detail == "not translated, no session")
            .expect("the untranslated member");
        assert_eq!(kept.packets, alone_same[0].packets);
        assert!(kept.state.sessions(&DeviceId::new("fw")).is_empty());
        let created = both
            .iter()
            .find(|b| b.reason.code == ReasonCode::SessionCreated)
            .expect("the translated member");
        assert_eq!(created.packets, alone_translated[0].packets);
        let dev = DeviceId::new("fw");
        let (set, one) = (
            created.state.sessions(&dev),
            alone_translated[0].state.sessions(&dev),
        );
        assert_eq!(set.len(), 1);
        assert_eq!(one.len(), 1);
        assert_eq!(set[0].entry_flow, one[0].entry_flow);
        assert_eq!(set[0].commit_flow, one[0].commit_flow);
        assert!(set[0].translated);
    }

    /// The flow state after a UDP packet from 192.0.2.10 port 40000 to
    /// 203.0.113.53 port 53 with a source NAT to 198.51.100.1.
    fn translated_session(arena: &std::sync::Arc<SetArena>) -> FlowState {
        let h = Header::request(
            "192.0.2.10".parse().unwrap(),
            "203.0.113.53".parse().unwrap(),
            PROTO_UDP,
        )
        .with_src_port(40000)
        .with_dst_port(53);
        let b = commit_after_nat(&PacketSet::single(arena, &h));
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].reason.code, ReasonCode::SessionCreated);
        b[0].state.clone()
    }

    fn icmp_error(protocol: u8, kind: u8, src: &str, dst: &str) -> Header {
        let mut h = Header::request(src.parse().unwrap(), dst.parse().unwrap(), protocol);
        h.icmp_type = FieldValue::Known(kind);
        h.icmp_code = FieldValue::Known(0);
        h
    }

    #[test]
    fn netfilter_needs_the_quoted_flow_before_translating_an_icmp_error() {
        let arena = SetArena::standalone();
        let state = translated_session(&arena);
        let h = icmp_error(PROTO_ICMP, 3, "198.51.100.99", "198.51.100.1");
        let (name, b) = lookup_state(&arena, FirstPacket::Netfilter, &h, &state);
        assert_eq!(name, "unknown");
        assert_eq!(b.reason.code, ReasonCode::MatchUnknown);
        assert!(b.reason.detail.contains("quoted flow"));
        assert_eq!(b.packets, PacketSet::single(&arena, &h));
        let (name, _) = lookup_state(&arena, FirstPacket::Netfilter, &h, &FlowState::new());
        assert_eq!(name, "invalid");
    }

    #[test]
    fn icmp_members_distinguish_pairs_from_independent_lists() {
        let arena = SetArena::standalone();
        let pair = |kind, code| {
            let mut h = icmp(PROTO_ICMP, kind).untagged();
            h.icmp_code = FieldValue::Known(code);
            PacketSet::single(&arena, &h)
        };
        let pairs = pair(3, 3).union(&pair(11, 0));
        let product = PacketSet::from_spec(
            &arena,
            &rsim_core::SetSpec {
                src_ip: Some(vec!["198.51.100.20/32".parse().unwrap()]),
                dst_ip: Some(vec!["192.0.2.10/32".parse().unwrap()]),
                protocol: Some(vec![(PROTO_ICMP, PROTO_ICMP)]),
                fragment: Some(vec![Fragment::Unfragmented]),
                icmp_type: Some(vec![(3, 3), (11, 11)]),
                icmp_code: Some(vec![(0, 0), (3, 3)]),
                ..rsim_core::SetSpec::default()
            },
        );
        let members = pairs.describe();
        let mut points = members
            .iter()
            .map(|m| {
                (
                    m.original.get(HeaderField::IcmpType).single().unwrap(),
                    m.original.get(HeaderField::IcmpCode).single().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        points.sort_unstable();
        assert_eq!(points, [(3, 3), (11, 0)]);
        for (kind, code) in [(3, 3), (11, 0), (3, 0), (11, 3)] {
            let one = pair(kind, code);
            assert_eq!(
                one.is_subset(&pairs),
                matches!((kind, code), (3, 3) | (11, 0))
            );
            assert!(!one.intersect(&product).is_empty());
        }
    }

    #[test]
    fn error_types_on_a_synthetic_reply_need_evidence_but_echo_replies_match() {
        let arena = SetArena::standalone();
        let lookup = lookup(StateAction::Continue, FirstPacket::Netfilter);
        let commit = SessionCommit {
            meta: meta("commit"),
            next: FunctionId::new("fw/out"),
            keep_untranslated: true,
        };
        for (proto, kind) in [(PROTO_ICMP, 8), (PROTO_ICMPV6, 128), (PROTO_ICMP, 13)] {
            let input = PacketSet::single(&arena, &icmp(proto, kind));
            let new = lookup.apply(&input, &ctx(), &FlowState::new()).remove(0);
            let session = commit.apply(&new.packets, &new.ctx, &new.state).remove(0);
            assert_eq!(session.reason.code, ReasonCode::SessionCreated);
            let reply = session.packets.reply();
            let parts = lookup.apply(&reply, &ctx(), &session.state);
            if kind == 13 {
                let errors = reply
                    .split(&RulePredicate::exact(icmp_types(PROTO_ICMP, ICMP_ERRORS)))
                    .matched;
                assert!(!errors.is_empty());
                let unknown = parts
                    .iter()
                    .filter(|b| b.outcome == Outcome::Unknown)
                    .fold(reply.empty(), |s, b| s.union(&b.packets));
                let literal = reply
                    .split(&RulePredicate::exact(icmp_types(
                        PROTO_ICMP,
                        [3, 4, 5, 11, 12],
                    )))
                    .matched;
                assert_eq!(errors, literal);
                assert_eq!(unknown, errors);
                let mut covered = reply.empty();
                for b in &parts {
                    assert!(covered.intersect(&b.packets).is_empty());
                    covered = covered.union(&b.packets);
                    if b.outcome == Outcome::Unknown {
                        assert_eq!(b.reason.code, ReasonCode::MatchUnknown);
                        assert!(b.reason.detail.contains("quoted flow"));
                    } else {
                        assert_eq!(b.outcome, Outcome::Forward(FunctionId::new("fw/next")));
                        assert_eq!(b.reason.code, ReasonCode::SessionMatched);
                    }
                }
                assert_eq!(covered, reply);
            } else {
                assert_eq!(parts.len(), 1);
                assert_eq!(parts[0].reason.code, ReasonCode::SessionMatched);
            }
        }
    }

    #[test]
    fn tracked_udp_fragments_keep_the_original_and_test_the_datagram_ports() {
        use crate::profile::RuleAction;
        use rsim_core::PortCond;
        let arena = SetArena::standalone();
        let lookup = lookup(StateAction::Continue, FirstPacket::Netfilter);
        let rule = Rule::new(
            "dns",
            RulePredicate::exact(MatchFields {
                protocol: ValueCond::one(PROTO_UDP),
                dst_port: PortCond::one(53),
                ..MatchFields::any()
            }),
            RuleAction::Deny,
        );
        for (port, later, code) in [
            (53, false, ReasonCode::Denied),
            (54, false, ReasonCode::Permitted),
            (54, true, ReasonCode::MatchUnknown),
        ] {
            let mut h = Header::request(
                "192.0.2.1".parse().unwrap(),
                "198.51.100.1".parse().unwrap(),
                PROTO_UDP,
            )
            .with_src_port(42000)
            .with_dst_port(port);
            if later {
                h = h.as_later_fragment();
            }
            let input = PacketSet::single(&arena, &h);
            let new = lookup.apply(&input, &ctx(), &FlowState::new()).remove(0);
            if later {
                let pair = new.packets.witness().unwrap();
                assert_eq!(pair.original.dst_port, FieldValue::Absent);
                assert_eq!(pair.current.dst_port, FieldValue::Unknown);
            }
            for default in [RuleAction::Deny, RuleAction::Permit] {
                let acl = crate::policy::FirewallPolicy::new(
                    meta("policy"),
                    ObjectId::new("zone"),
                    vec![(crate::policy::ZoneScope::default(), rule.clone())],
                    default,
                    FunctionId::new("fw/out"),
                );
                let out = acl.apply(&new.packets, &new.ctx, &new.state);
                assert_eq!(out.len(), 1);
                assert_eq!(
                    out[0].reason.code,
                    if default == RuleAction::Deny {
                        ReasonCode::Denied
                    } else {
                        code
                    }
                );
            }
        }
    }

    #[test]
    fn an_icmp_error_to_the_address_of_a_session_is_related_and_gets_the_translation_of_the_session()
     {
        let arena = SetArena::standalone();
        let state = translated_session(&arena);
        let addr = |s: &str| -> std::net::IpAddr { s.parse().unwrap() };

        let to_client = icmp_error(PROTO_ICMP, 3, "198.51.100.99", "198.51.100.1");
        let (name, b) = lookup_state(&arena, FirstPacket::Conntrack, &to_client, &state);
        assert_eq!(name, "related", "{}", b.reason.detail);
        assert!(matches!(b.outcome, Outcome::Forward(_)), "{:?}", b.outcome);
        assert_eq!(
            b.packets.single_address(AddrField::Dst),
            Some(addr("192.0.2.10"))
        );
        assert_eq!(
            b.packets.single_address(AddrField::Src),
            Some(addr("198.51.100.99"))
        );

        let to_server = icmp_error(PROTO_ICMP, 11, "192.0.2.1", "203.0.113.53");
        let (name, b) = lookup_state(&arena, FirstPacket::Conntrack, &to_server, &state);
        assert_eq!(name, "related", "{}", b.reason.detail);
        assert_eq!(
            b.packets.single_address(AddrField::Src),
            Some(addr("198.51.100.1"))
        );
        assert_eq!(
            b.packets.single_address(AddrField::Dst),
            Some(addr("203.0.113.53"))
        );

        let other = icmp_error(PROTO_ICMP, 3, "198.51.100.99", "198.51.100.2");
        let (name, _) = lookup_state(&arena, FirstPacket::Conntrack, &other, &state);
        assert_eq!(name, "invalid");
        let (name, _) = lookup_state(&arena, FirstPacket::New, &to_client, &state);
        assert_eq!(name, "new");
    }

    #[test]
    fn the_action_of_the_state_related_applies_to_a_related_icmp_error() {
        let arena = SetArena::standalone();
        let state = translated_session(&arena);
        let h = icmp_error(PROTO_ICMP, 3, "198.51.100.99", "198.51.100.1");
        let input = PacketSet::single(&arena, &h);
        let mut l = lookup(StateAction::Continue, FirstPacket::Conntrack);
        l.states.related = StateAction::Drop;
        let out = l.apply(&input, &ctx(), &state);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Drop, "{}", out[0].reason.detail);

        l.states.related = StateAction::Continue;
        let out = l.apply(&input, &ctx(), &state);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Forward(FunctionId::new("fw/next")));
        assert_eq!(
            out[0].ctx.session,
            Attr::Known(SessionMatch::Related {
                device: "fw".into(),
                index: 0
            })
        );
        let policy = crate::policy::FirewallPolicy::new(
            meta("policy"),
            ObjectId::new("zone"),
            Vec::new(),
            crate::profile::RuleAction::Permit,
            FunctionId::new("fw/out"),
        )
        .with_related(StateAction::Drop);
        let b = policy.apply(&out[0].packets, &out[0].ctx, &out[0].state);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].outcome, Outcome::Drop, "{}", b[0].reason.detail);
        assert_eq!(b[0].reason.code, ReasonCode::Denied);
        assert!(b[0].reason.detail.contains("related"));
        let allowed = policy.with_related(StateAction::Accept).apply(
            &out[0].packets,
            &out[0].ctx,
            &out[0].state,
        );
        assert_eq!(allowed.len(), 1);
        assert_eq!(
            allowed[0].outcome,
            Outcome::Forward(FunctionId::new("fw/out"))
        );
        assert_eq!(allowed[0].reason.code, ReasonCode::SessionMatched);
        assert_eq!(allowed[0].packets, out[0].packets);
    }

    #[test]
    fn a_later_fragment_has_the_state_of_the_whole_packet() {
        let arena = SetArena::standalone();
        let state = translated_session(&arena);
        let udp = |src: &str, dst: &str| {
            Header::request(src.parse().unwrap(), dst.parse().unwrap(), PROTO_UDP)
                .with_src_port(40000)
                .with_dst_port(53)
                .as_later_fragment()
        };
        for (h, expected) in [
            (udp("192.0.2.10", "203.0.113.53"), "unknown"),
            (udp("203.0.113.53", "198.51.100.1"), "unknown"),
            (udp("192.0.2.11", "203.0.113.53"), "new"),
            (tcp(Some(0x02)).as_later_fragment(), "unknown"),
            (icmp(PROTO_ICMP, 8).as_later_fragment(), "unknown"),
        ] {
            let (name, b) = lookup_state(&arena, FirstPacket::Conntrack, &h, &state);
            assert_eq!(name, expected, "{h:?}: {}", b.reason.detail);
            if expected == "unknown" {
                assert_eq!(b.reason.code, ReasonCode::MatchUnknown);
                let field = match h.protocol {
                    FieldValue::Known(PROTO_UDP) => "session",
                    FieldValue::Known(PROTO_TCP) => "TCP flags",
                    _ => "ICMP type",
                };
                assert!(
                    b.reason.detail.contains(field) && b.reason.detail.contains("whole packet")
                );
            }
        }
        let track = lookup(StateAction::Continue, FirstPacket::Conntrack);
        for (src, dst, sport, dport) in [
            ("192.0.2.10", "203.0.113.53", 40000, 53),
            ("203.0.113.53", "198.51.100.1", 53, 40000),
        ] {
            for delta in [0, 1] {
                let original_dst = if sport == 53 { "192.0.2.10" } else { dst };
                let packet = Header::request(
                    src.parse().unwrap(),
                    original_dst.parse().unwrap(),
                    PROTO_UDP,
                )
                .with_src_port(sport)
                .with_dst_port(dport);
                // Keep the initiating tuple as the original header, reversed
                // for a reply. Only the current tuple reflects the NAT.
                let current = PacketSet::single(&arena, &packet).rewrite(&Rewrite {
                    dst_ip: Some(FieldValue::Known(dst.parse().unwrap())),
                    dst_port: Some(FieldValue::Known(dport + delta)),
                    ..Default::default()
                });
                let full = track.apply(&current, &ctx(), &state);
                assert_eq!(full.len(), 1);
                assert_eq!(
                    full[0].reason.code == ReasonCode::SessionMatched,
                    delta == 0,
                    "{src} {dst} {delta} {:?}",
                    full[0].reason
                );
            }
        }
        for (valid, invalid) in [
            (tcp(Some(2)), tcp(Some(0x12))),
            (icmp(PROTO_ICMP, 8), icmp(PROTO_ICMP, 0)),
        ] {
            assert_eq!(
                lookup_state(&arena, FirstPacket::Conntrack, &valid, &state).0,
                "new"
            );
            assert_eq!(
                lookup_state(&arena, FirstPacket::Conntrack, &invalid, &state).0,
                "invalid"
            );
        }
    }

    #[test]
    fn the_stateful_firewall_of_a_velocloud_edge_drops_a_tcp_packet_with_no_session_and_no_syn() {
        let arena = SetArena::standalone();
        let none = FlowState::new();
        for (flags, expected) in [
            (0x02, "new"),
            (0xc2, "new"),
            (0x12, "invalid"),
            (0x10, "invalid"),
            (0x11, "invalid"),
            (0x04, "invalid"),
            (0x03, "unknown"),
            (0x0a, "unknown"),
        ] {
            let (name, b) = lookup_state(&arena, FirstPacket::TcpSyn, &tcp(Some(flags)), &none);
            if expected == "unknown" {
                assert_eq!(b.reason.code, ReasonCode::MatchUnknown);
                assert!(b.reason.detail.contains("SYN with other flags"));
            }
            assert_eq!(name, expected, "TCP flags {flags:#04x}");
        }
        for (protocol, kind, expected) in [
            (PROTO_ICMP, 8, "new"),
            (PROTO_ICMP, 3, "unknown"),
            (PROTO_ICMPV6, 1, "unknown"),
            (PROTO_ICMPV6, 128, "new"),
        ] {
            let (name, b) = lookup_state(&arena, FirstPacket::TcpSyn, &icmp(protocol, kind), &none);
            if expected == "unknown" {
                assert_eq!(b.reason.code, ReasonCode::MatchUnknown);
                assert!(b.reason.detail.contains("error state not known"));
            }
            assert_eq!(name, expected, "type {kind}");
        }
        let input = PacketSet::single(&arena, &tcp(Some(0x10)));
        let mut l = lookup(StateAction::Drop, FirstPacket::TcpSyn);
        l.states.related = StateAction::Accept;
        let out = l.apply(&input, &ctx(), &none);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Drop);
    }

    #[test]
    fn netfilter_checks_all_reply_flags_before_established_accept() {
        let arena = SetArena::standalone();
        let lookup = lookup(StateAction::Drop, FirstPacket::Netfilter);
        let input = PacketSet::single(&arena, &tcp(Some(0xc2)));
        let first = lookup.apply(&input, &ctx(), &FlowState::new()).remove(0);
        let commit = SessionCommit {
            meta: meta("commit"),
            next: FunctionId::new("fw/out"),
            keep_untranslated: true,
        };
        let session = commit
            .apply(&first.packets, &first.ctx, &first.state)
            .remove(0);
        // A valid in-window SYN opens SYN_SENT. No ACK has completed the handshake.
        let dev = DeviceId::new("fw");
        assert_eq!(session.state.phase(&dev, 0), SessionPhase::SynSent);
        let reply = session.packets.reply();
        let parts = lookup.apply(&reply, &ctx(), &session.state);
        let dropped = parts
            .iter()
            .filter(|b| b.outcome == Outcome::Drop)
            .fold(reply.empty(), |s, b| s.union(&b.packets));
        let accepted = parts
            .iter()
            .filter(|b| b.reason.code == ReasonCode::SessionMatched)
            .fold(reply.empty(), |s, b| s.union(&b.packets));
        assert_eq!(accepted.union(&dropped), reply);
        assert!(accepted.intersect(&dropped).is_empty());
        for flags in 0..=u8::MAX {
            let one = reply
                .split(&RulePredicate::exact(tcp_flags(255, flags)))
                .matched;
            assert!(!one.is_empty());
            // Linux tcp_valid_flags and tcp_conntracks, REPLY / SYN_SENT.
            // RST and RST+ACK close, a second SYN opens simultaneously,
            // SYN+ACK advances, and an ACK is ignored by TCP tracking.
            let (fin, syn, rst, ack, urg) = (
                flags & 1 != 0,
                flags & 2 != 0,
                flags & 4 != 0,
                flags & 16 != 0,
                flags & 32 != 0,
            );
            let expected = match (fin, syn, rst, ack, urg) {
                (false, false, true, _, false) => Some(SessionPhase::Closing),
                (false, true, false, false, _) => Some(SessionPhase::SimultaneousOpen),
                (false, true, false, true, false) => Some(SessionPhase::SynReceived),
                (false, false, false, true, _) => Some(SessionPhase::SynSentReply),
                _ => None,
            };
            assert_eq!(one.is_subset(&accepted), expected.is_some(), "{flags:#x}");
            let single = lookup.apply(&one, &ctx(), &session.state);
            assert_eq!(single.len(), 1);
            let b = &single[0];
            if let Some(phase) = expected {
                assert_eq!(b.reason.code, ReasonCode::SessionMatched);
                assert_eq!(b.state.phase(&dev, 0), phase);
            } else {
                assert_eq!(b.outcome, Outcome::Drop);
                assert_eq!(b.ctx.session, Attr::Known(SessionMatch::Invalid));
                assert_eq!(b.state, session.state);
            }
        }
        let packet = |flags| {
            reply
                .split(&RulePredicate::exact(tcp_flags(255, flags)))
                .matched
        };
        let syn_ack = lookup
            .apply(&packet(0x12), &ctx(), &session.state)
            .remove(0);
        let ack = PacketSet::single(&arena, &tcp(Some(0x10)));
        let ready = lookup.apply(&ack, &ctx(), &syn_ack.state).remove(0);
        assert_eq!(ready.state.phase(&dev, 0), SessionPhase::Established);
        assert!(!ready.state.same_shape(&session.state));
        for flags in [0x11, 0x31] {
            let fin = packet(flags);
            let mut other = ctx();
            other.vrf = Attr::Known("red".into());
            for (context, state, accepted) in [
                (ctx(), &ready.state, true),
                (other, &ready.state, false),
                (ctx(), &session.state, false),
                (ctx(), &FlowState::new(), false),
            ] {
                let b = lookup.apply(&fin, &context, state).remove(0);
                assert_eq!(b.reason.code == ReasonCode::SessionMatched, accepted);
                assert_eq!(b.outcome == Outcome::Drop, !accepted);
            }
        }
    }

    #[test]
    fn a_first_fin_ack_cannot_use_the_inverse_of_a_translated_syn() {
        let arena = SetArena::standalone();
        let dev = DeviceId::new("fw");
        let input = PacketSet::single(&arena, &tcp(Some(2)));
        let mut policy = lookup(StateAction::Drop, FirstPacket::Netfilter);
        let opening = policy.apply(&input, &ctx(), &FlowState::new()).remove(0);
        let translated = opening.packets.rewrite(&Rewrite {
            src_ip: Some(FieldValue::Known("203.0.113.7".parse().unwrap())),
            src_port: Some(FieldValue::Known(42000)),
            ..Default::default()
        });
        let commit = SessionCommit {
            meta: meta("commit"),
            next: FunctionId::new("fw/out"),
            keep_untranslated: false,
        };
        let mut state = commit
            .apply(&translated, &opening.ctx, &opening.state)
            .remove(0)
            .state;
        state.start_reply();
        assert_eq!(state.phase(&dev, 0), SessionPhase::SynSent);
        let fin = translated.trace_reply(Some(0x11));
        for action in [
            StateAction::Drop,
            StateAction::Continue,
            StateAction::Accept,
        ] {
            policy.states.invalid = action;
            let results = policy.apply(&fin, &ctx(), &state);
            assert_eq!(results.len(), 1);
            let branch = &results[0];
            assert_eq!(branch.ctx.session, Attr::Known(SessionMatch::Invalid));
            if action == StateAction::Drop {
                assert_eq!(branch.outcome, Outcome::Drop);
                assert_eq!(branch.reason.code, ReasonCode::Denied);
            } else {
                assert_eq!(branch.outcome, Outcome::Forward(FunctionId::new("fw/next")));
                assert_eq!(branch.reason.code, ReasonCode::Passed);
            }
            assert_eq!(branch.packets, fin);
            assert_eq!(branch.state, state);
            assert!(
                branch
                    .state
                    .translate_at(&dev, 0, AddrField::Dst, &fin)
                    .is_none()
            );
        }
        let syn_ack = translated.trace_reply(Some(0x12));
        let valid = policy.apply(&syn_ack, &ctx(), &state).remove(0);
        assert_eq!(valid.reason.code, ReasonCode::SessionMatched);
        assert_eq!(valid.packets, syn_ack);
        let (original, _, changed) = valid
            .state
            .translate_at(&dev, 0, AddrField::Dst, &syn_ack)
            .unwrap();
        assert!(changed);
        assert_eq!(original, input.trace_reply(Some(0x12)));
        assert!(arena.fault().is_none());
    }

    #[test]
    fn a_forward_revisit_on_another_ingress_survives_established_drop() {
        let arena = SetArena::standalone();
        let mut lookup = lookup(StateAction::Drop, FirstPacket::Netfilter);
        lookup.states.established = StateAction::Drop;
        let h = Header::request(
            "192.0.2.10".parse().unwrap(),
            "203.0.113.99".parse().unwrap(),
            PROTO_UDP,
        )
        .with_src_port(40000)
        .with_dst_port(53);
        let input = PacketSet::single(&arena, &h);
        let mut c = ctx();
        c.ingress_interface = Attr::Known("eth0".into());
        let first = lookup.apply(&input, &c, &FlowState::new()).remove(0);
        let commit = SessionCommit {
            meta: meta("commit"),
            next: FunctionId::new("fw/out"),
            keep_untranslated: true,
        };
        let session = commit
            .apply(&first.packets, &first.ctx, &first.state)
            .remove(0);
        c.ingress_interface = Attr::Known("eth2".into());
        let dev = DeviceId::new("fw");
        let revisit = lookup.apply(&input, &c, &session.state);
        assert_eq!(revisit.len(), 1);
        assert_eq!(
            revisit[0].outcome,
            Outcome::Forward(FunctionId::new("fw/next"))
        );
        assert_eq!(revisit[0].packets, input);
        let response = lookup.apply(&input.reply(), &c, &session.state);
        assert_eq!(response.len(), 1);
        assert_eq!(response[0].packets, input.reply());
        assert_eq!(response[0].reason.code, ReasonCode::Denied);
        assert_eq!(response[0].state.phase(&dev, 0), SessionPhase::Tuple);
        let mut same = c.clone();
        same.ingress_interface = Attr::Known("eth0".into());
        let again = lookup.apply(&input, &same, &response[0].state);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].outcome, Outcome::Drop);
        assert_eq!(again[0].state.phase(&dev, 0), SessionPhase::Tuple);
        assert!(matches!(
            lookup.apply(&input, &c, &session.state)[0].ctx.session,
            Attr::Known(SessionMatch::Forward { .. })
        ));
        assert_ne!(
            lookup.apply(&input, &c, &session.state)[0].outcome,
            Outcome::Drop
        );
        assert_eq!(
            lookup.apply(&input.reply(), &c, &session.state)[0].outcome,
            Outcome::Drop
        );
    }
}
