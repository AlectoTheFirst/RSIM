//! The sets that a value holds, for the sweep of an arena
//! (`SetArena::sweep`).

use crate::branch::Branch;
use crate::context::{Attr, Context, SessionMatch};
use crate::flow_state::{FlowState, Session};
use crate::packet_set::PacketSet;
use crate::trace::TraceStep;

/// A value that holds packet sets. `each_set` calls `f` with each set that
/// the value holds. Each implementation names each field, so a new field
/// is a compile error until the implementation reads it.
pub trait HoldsSets {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet));
}

impl HoldsSets for PacketSet {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        f(self);
    }
}

impl<T: HoldsSets> HoldsSets for [T] {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        for x in self {
            x.each_set(f);
        }
    }
}

impl<T: HoldsSets> HoldsSets for Vec<T> {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        self.as_slice().each_set(f);
    }
}

impl<T: HoldsSets + ?Sized> HoldsSets for std::sync::Arc<T> {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        T::each_set(self, f);
    }
}

impl<T: HoldsSets> HoldsSets for Option<T> {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        if let Some(x) = self {
            x.each_set(f);
        }
    }
}

impl HoldsSets for Session {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        let Session {
            entry_flow,
            commit_flow,
            translated: _,
            vrf: _,
            ingress_interface: _,
            created_by: _,
        } = self;
        f(entry_flow);
        f(commit_flow);
    }
}

impl HoldsSets for FlowState {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        self.each_held_set(f);
    }
}

impl HoldsSets for SessionMatch {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        match self {
            SessionMatch::New { entry } | SessionMatch::Untracked { entry } => f(entry),
            SessionMatch::Forward { .. }
            | SessionMatch::Reply { .. }
            | SessionMatch::Local
            | SessionMatch::Related { .. }
            | SessionMatch::Exempt
            | SessionMatch::Invalid => {}
        }
    }
}

impl HoldsSets for Context {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        let Context {
            device: _,
            ingress_interface: _,
            vrf: _,
            src_zone: _,
            dst_zone: _,
            session,
            egress_interface: _,
            next_hop: _,
            neighbour: _,
            application: _,
            traffic_class: _,
            drop_precedence: _,
            queue: _,
            ingress_port: _,
            bridge_domain: _,
        } = self;
        if let Attr::Known(s) = session {
            s.each_set(f);
        }
    }
}

impl HoldsSets for Branch {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        let Branch {
            packets,
            outcome: _,
            reason: _,
            ctx,
            state,
            delay: _,
            alternative: _,
            flood_copy: _,
            rate_condition: _,
            mtu: _,
            assumption: _,
            rib_guard: _,
            spans: _,
        } = self;
        f(packets);
        ctx.each_set(f);
        state.each_set(f);
    }
}

impl HoldsSets for TraceStep {
    fn each_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        let TraceStep {
            function: _,
            kind: _,
            device: _,
            input,
            output,
            outcome: _,
            reason: _,
            provenance: _,
            delay: _,
            alternative: _,
            flood_copy: _,
            qos: _,
            rate_condition: _,
            mtu: _,
            assumption: _,
            rib_guard: _,
            reply_session: _,
        } = self;
        f(input);
        f(output);
    }
}
