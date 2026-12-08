//! Flow state: the session and NAT state that the forward pass creates. It
//! goes into a function and comes out of a function as a value.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::header::HeaderField;
use crate::id::{DeviceId, FunctionId, VrfId};
use crate::packet_set::PacketSet;
use crate::set::SetArena;
use crate::sweep::HoldsSets;

/// One firewall session with its NAT binding.
///
/// `entry_flow` holds the forward flow at the session lookup of the device and
/// `commit_flow` holds the forward flow at the session commit, each keyed by
/// the original request without the reply-varied fields.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Session {
    pub entry_flow: PacketSet,
    pub commit_flow: PacketSet,
    /// True if the binding changes a flow field.
    pub translated: bool,
    /// The VRF in which the session was created, when known.
    pub vrf: Option<VrfId>,
    pub created_by: FunctionId,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowState {
    sessions: BTreeMap<DeviceId, Vec<Session>>,
    /// For a session, by device and index: the original requests, without
    /// the reply-varied fields, whose unknown flow field a translation after
    /// the commit of the session set to a new unknown value.
    rebound: BTreeMap<(DeviceId, u32), PacketSet>,
}

impl FlowState {
    pub fn new() -> Self {
        Self::default()
    }

    /// The sessions of a device, in creation order.
    pub fn sessions(&self, device: &DeviceId) -> &[Session] {
        self.sessions.get(device).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Calls `f` with each packet set of the flow state.
    pub(crate) fn each_held_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        let FlowState { sessions, rebound } = self;
        for s in sessions.values().flatten() {
            s.each_set(f);
        }
        for s in rebound.values() {
            f(s);
        }
    }

    /// The original requests of the session `index` of `device` whose
    /// unknown flow field a later translation set to a new unknown value.
    pub fn rebound(&self, device: &DeviceId, index: u32) -> Option<&PacketSet> {
        self.rebound.get(&(device.clone(), index))
    }

    /// The flow state after a translation that sets `field` of `packets` to
    /// a new unknown value. Each session that exists holds the original
    /// requests of the packets whose `field` is unknown already, because an
    /// unknown value of the session can differ from the new unknown value.
    /// `field` is a flow field: an address or a port.
    pub fn with_unknown_rebound(&self, packets: &PacketSet, field: HeaderField) -> FlowState {
        if self.sessions.is_empty() {
            return self.clone();
        }
        let key = packets.unknown_flow_key(field);
        if key.is_empty() {
            return self.clone();
        }
        let mut next = self.clone();
        for (device, list) in &self.sessions {
            for i in 0..list.len() {
                let index = u32::try_from(i).expect("too many sessions");
                let slot = (device.clone(), index);
                let joined = match next.rebound.get(&slot) {
                    Some(old) => old.union(&key),
                    None => key.clone(),
                };
                next.rebound.insert(slot, joined);
            }
        }
        next
    }

    pub fn session(&self, device: &DeviceId, index: u32) -> Option<&Session> {
        self.sessions.get(device)?.get(index as usize)
    }

    /// Returns a new flow state with `s` on `device`, and its index.
    /// If an equal session is already present on `device`, returns its index.
    pub fn with_session(&self, device: &DeviceId, s: Session) -> (FlowState, u32) {
        if let Some(existing) = self.sessions.get(device)
            && let Some(pos) = existing.iter().position(|x| x == &s)
        {
            let idx = u32::try_from(pos).expect("too many sessions");
            return (self.clone(), idx);
        }
        let mut next = self.clone();
        let v = next.sessions.entry(device.clone()).or_default();
        v.push(s);
        let idx = u32::try_from(v.len() - 1).expect("too many sessions");
        (next, idx)
    }

    /// Copies all session packet sets into `arena`.
    pub fn copy_to(&self, arena: &Arc<SetArena>) -> FlowState {
        let sessions = self
            .sessions
            .iter()
            .map(|(dev, list)| {
                let copied = list
                    .iter()
                    .map(|s| Session {
                        entry_flow: s.entry_flow.copy_to(arena),
                        commit_flow: s.commit_flow.copy_to(arena),
                        translated: s.translated,
                        vrf: s.vrf.clone(),
                        created_by: s.created_by.clone(),
                    })
                    .collect();
                (dev.clone(), copied)
            })
            .collect();
        let rebound = self
            .rebound
            .iter()
            .map(|(k, s)| (k.clone(), s.copy_to(arena)))
            .collect();
        FlowState { sessions, rebound }
    }

    pub fn session_count(&self) -> usize {
        self.sessions.values().map(Vec::len).sum()
    }
}
