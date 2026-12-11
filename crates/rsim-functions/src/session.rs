//! Firewall session: lookup and commit. The session state is in the flow
//! state value, never in the function.

use rsim_core::{
    Attr, Branch, Context, ContextAttr, Dependency, FlagsCond, FlowState, FunctionId, FunctionKind,
    MatchFields, NetFunction, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PacketSet, ReasonCode,
    RulePredicate, Session, SessionDirection, SessionMatch, ValueCond,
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
    ///   An ICMP error of the types 3, 4, 5, 11 and 12 (`icmp_is_err`) is
    ///   related or invalid by the session of its inner packet, so it is
    ///   unknown. An ICMP packet of each other type is invalid.
    /// - An ICMPv6 packet of the types 128 and 139 is new, and of the types
    ///   129 and 140 invalid. An ICMPv6 packet of each other type is related,
    ///   invalid or untracked, so it is unknown. An ICMP or ICMPv6 packet
    ///   with no type is unknown.
    /// - Each other packet is new.
    Conntrack,
}

/// The action of each connection state. The packets of a session have the
/// state established. A packet with no session has the state new or
/// invalid by `first_packet`. The lookup gives no packet the state related.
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

impl FirstPacket {
    fn states(self, input: &PacketSet) -> FirstStates {
        let mut out = FirstStates {
            new: input.empty(),
            invalid: input.empty(),
            unknown: Vec::new(),
        };
        if self == FirstPacket::New {
            out.new = input.clone();
            return out;
        }
        let mut rest = input.clone();
        let mut uncertain = input.empty();
        let mut take = |set: &mut PacketSet, m: MatchFields| {
            let s = set.split(&RulePredicate::exact(m));
            uncertain = uncertain.union(&s.uncertain);
            *set = s.unmatched;
            s.matched
        };
        let proto = |p: u8| MatchFields {
            protocol: ValueCond::one(p),
            ..MatchFields::any()
        };
        let flags = |value: u8| MatchFields {
            tcp_flags: FlagsCond::Bits {
                mask: TCP_CONNTRACK_FLAGS,
                value,
            },
            ..MatchFields::any()
        };
        let types = |t: &[u8]| MatchFields {
            icmp_type: ValueCond::In(t.iter().copied().collect()),
            ..MatchFields::any()
        };
        let any_type = MatchFields {
            icmp_type: ValueCond::In((0..=u8::MAX).collect()),
            ..MatchFields::any()
        };

        let mut tcp = take(&mut rest, proto(PROTO_TCP));
        for value in TCP_NEW_FLAGS {
            let new = take(&mut tcp, flags(value));
            out.new = out.new.union(&new);
        }
        let with_flags = take(
            &mut tcp,
            MatchFields {
                tcp_flags: FlagsCond::Bits { mask: 0, value: 0 },
                ..MatchFields::any()
            },
        );
        out.invalid = out.invalid.union(&with_flags);
        out.unknown.push((tcp, "no session, TCP flags not known"));

        let mut icmp = take(&mut rest, proto(PROTO_ICMP));
        let new = take(&mut icmp, types(&[8, 13, 15, 17]));
        out.new = out.new.union(&new);
        let errors = take(&mut icmp, types(&[3, 4, 5, 11, 12]));
        out.unknown
            .push((errors, "no session, ICMP error related or invalid"));
        let other = take(&mut icmp, any_type.clone());
        out.invalid = out.invalid.union(&other);
        out.unknown.push((icmp, "no session, ICMP type not known"));

        let mut icmp6 = take(&mut rest, proto(PROTO_ICMPV6));
        let new = take(&mut icmp6, types(&[128, 139]));
        out.new = out.new.union(&new);
        let replies = take(&mut icmp6, types(&[129, 140]));
        out.invalid = out.invalid.union(&replies);
        let other = take(&mut icmp6, any_type);
        out.unknown.push((
            other,
            "no session, ICMPv6 packet related, invalid or untracked",
        ));
        out.unknown
            .push((icmp6, "no session, ICMPv6 type not known"));

        out.new = out.new.union(&rest);
        out.unknown
            .push((uncertain, "no session, connection state not known"));
        out.unknown.retain(|(s, _)| !s.is_empty());
        out
    }
}

/// The TCP flags that the Linux connection tracking reads for the state of
/// a packet with no session: FIN, SYN, RST, ACK and URG.
const TCP_CONNTRACK_FLAGS: u8 = 0x37;

/// The flags, under [`TCP_CONNTRACK_FLAGS`], of a new TCP packet with no
/// session: SYN, SYN and URG, ACK, and ACK and URG.
const TCP_NEW_FLAGS: [u8; 4] = [0x02, 0x22, 0x10, 0x30];

/// Looks up the sessions of the device. A match in the reply direction undoes
/// the NAT binding of the session. A match in the forward direction applies
/// it again. The action of the state established then applies to the
/// matched packets. Packets with no match are new or invalid by
/// `states.first_packet`. The flow key of the new packets is kept in the
/// context for the commit. The action of the state invalid applies to the
/// invalid packets.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionLookup {
    pub meta: Meta,
    pub next: FunctionId,
    pub states: StateActions,
}

impl NetFunction for SessionLookup {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    meta_methods!(FunctionKind::FirewallSession);

    fn requires(&self) -> Vec<ContextAttr> {
        vec![ContextAttr::Device, ContextAttr::Vrf]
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
        let mut rest = input.clone();
        for (i, s) in sessions.iter().enumerate() {
            if s.vrf.as_ref() != ctx.vrf.known() {
                continue;
            }
            let index = u32::try_from(i).expect("too many sessions");
            for dir in [SessionDirection::Reply, SessionDirection::Forward] {
                if rest.is_empty() {
                    break;
                }
                let split = rest.session_lookup_rebound(
                    &s.entry_flow,
                    &s.commit_flow,
                    state.rebound(dev, index),
                    dir,
                );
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
                let mut detail = if s.translated {
                    format!("session {index}, {name}, translated")
                } else {
                    format!("session {index}, {name}")
                };
                let matched = match self.states.established {
                    StateAction::Accept => self.meta.forward(
                        split.matched,
                        &self.next,
                        ReasonCode::SessionMatched,
                        detail,
                        c,
                        state,
                    ),
                    StateAction::Continue => {
                        detail.push_str(", no state policy action for established");
                        self.meta.forward(
                            split.matched,
                            &self.next,
                            ReasonCode::SessionMatched,
                            detail,
                            c,
                            state,
                        )
                    }
                    StateAction::Drop => {
                        detail.push_str(", state policy drops established");
                        self.meta
                            .drop(split.matched, ReasonCode::Denied, detail, &c, state)
                    }
                    StateAction::Unknown => {
                        detail.push_str(", state policy action for established not known");
                        self.meta.unknown(
                            split.matched,
                            ReasonCode::MatchUnknown,
                            detail,
                            &c,
                            state,
                        )
                    }
                };
                push_nonempty(&mut out, matched);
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
        if rest.is_empty() {
            return out;
        }
        let first = self.states.first_packet.states(&rest);
        if !first.new.is_empty() {
            let mut c = ctx.clone();
            c.session = Attr::Known(SessionMatch::New {
                entry: first.new.clone(),
            });
            out.push(self.meta.forward(
                first.new,
                &self.next,
                ReasonCode::Passed,
                "no session, new",
                c,
                state,
            ));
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
                    "no session, invalid, state policy drops invalid",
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
        out
    }
}

/// Creates the session of new packets, with the NAT binding of the device.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionCommit {
    pub meta: Meta,
    pub next: FunctionId,
    /// False on a device that keeps a session only for a translated flow,
    /// for example a stateless router with NAT: an untranslated flow gets no
    /// session.
    pub keep_untranslated: bool,
}

impl NetFunction for SessionCommit {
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
        if let Attr::Known(SessionMatch::Untracked { .. }) = &ctx.session {
            return vec![self.meta.forward(
                input.clone(),
                &self.next,
                ReasonCode::Passed,
                "flow with no session tracking",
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
            .union(&commit_flow.difference(&entry_flow));
        let translated = !changed.is_empty();
        let mut out = Vec::new();
        let mut input = input.clone();
        if !self.keep_untranslated {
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
        let mut b = self.meta.forward(
            input,
            &self.next,
            ReasonCode::SessionCreated,
            detail,
            c,
            state,
        );
        b.state = next_state;
        out.push(b);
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
                SessionMatch::Forward { index, .. } | SessionMatch::Reply { index, .. },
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
            Attr::Known(SessionMatch::New { .. } | SessionMatch::Invalid) => {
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
    use rsim_core::{DeviceId, FieldValue, Header, ObjectId, Outcome, PROTO_UDP, SetArena, VrfId};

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
        let input = PacketSet::single(&SetArena::standalone(), h);
        let out = lookup(StateAction::Continue, FirstPacket::Conntrack).apply(
            &input,
            &ctx(),
            &FlowState::new(),
        );
        assert_eq!(out.len(), 1, "{h:?}");
        match (&out[0].outcome, &out[0].ctx.session) {
            (Outcome::Unknown, _) => "unknown",
            (_, Attr::Known(SessionMatch::New { .. })) => "new",
            (_, Attr::Known(SessionMatch::Invalid)) => "invalid",
            (o, s) => panic!("{o:?} {s:?}"),
        }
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
            (PROTO_ICMP, 3, "unknown"),
            (PROTO_ICMP, 11, "unknown"),
            (PROTO_ICMPV6, 128, "new"),
            (PROTO_ICMPV6, 129, "invalid"),
            (PROTO_ICMPV6, 1, "unknown"),
            (PROTO_ICMPV6, 135, "unknown"),
        ] {
            assert_eq!(state_of(&icmp(protocol, kind)), state, "type {kind}");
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
        assert!(syn.is_subset(&out[0].packets));
        assert!(syn_ack.is_subset(&out[1].packets));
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
}
