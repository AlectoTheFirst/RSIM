//! Firewall session: lookup and commit. The session state is in the flow
//! state value, never in the function.

use rsim_core::{
    Attr, Branch, Context, ContextAttr, Dependency, FlowState, FunctionId, FunctionKind,
    NetFunction, PacketSet, ReasonCode, Session, SessionDirection, SessionMatch,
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

/// The action of each connection state. The packets of a session have the
/// state established, and all other packets have the state new. The lookup
/// gives no packet the state related or invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateActions {
    pub established: StateAction,
    pub related: StateAction,
    pub invalid: StateAction,
}

impl Default for StateActions {
    /// The packets of a session pass the firewall policy.
    fn default() -> Self {
        StateActions {
            established: StateAction::Accept,
            related: StateAction::Accept,
            invalid: StateAction::Continue,
        }
    }
}

/// Looks up the sessions of the device. A match in the reply direction undoes
/// the NAT binding of the session. A match in the forward direction applies
/// it again. The action of the state established then applies to the
/// matched packets. Packets with no match are new; their flow key is kept in
/// the context for the commit. Packets with no match keep the session state
/// [`SessionMatch::Local`] or [`SessionMatch::Untracked`].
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
        let kept = match &ctx.session {
            Attr::Known(SessionMatch::Local) => Some("reply of the device, no session"),
            Attr::Known(SessionMatch::Untracked { .. }) => Some("no session, flow not tracked"),
            _ => None,
        };
        if let (false, Some(detail)) = (rest.is_empty(), kept) {
            out.push(self.meta.forward(
                rest,
                &self.next,
                ReasonCode::Passed,
                detail,
                ctx.clone(),
                state,
            ));
        } else if !rest.is_empty() {
            let mut c = ctx.clone();
            c.session = Attr::Known(SessionMatch::New {
                entry: rest.clone(),
            });
            out.push(self.meta.forward(
                rest,
                &self.next,
                ReasonCode::Passed,
                "no session, new",
                c,
                state,
            ));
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
        let (entry_flow, commit_flow) = entry.session_binding(input);
        let translated = entry_flow != commit_flow;
        if !translated && !self.keep_untranslated {
            return vec![self.meta.forward(
                input.clone(),
                &self.next,
                ReasonCode::Passed,
                "not translated, no session",
                ctx.clone(),
                state,
            )];
        }
        if matches!(ctx.vrf, Attr::Unknown) {
            return vec![self.meta.unknown(
                input.clone(),
                ReasonCode::UnknownAttribute,
                "VRF not known for session commit",
                ctx,
                state,
            )];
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
            input.clone(),
            &self.next,
            ReasonCode::SessionCreated,
            detail,
            c,
            state,
        );
        b.state = next_state;
        vec![b]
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
            Attr::Known(SessionMatch::New { .. }) => vec![self.meta.forward(
                input.clone(),
                &self.next,
                ReasonCode::Passed,
                "no session",
                ctx.clone(),
                state,
            )],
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
