//! Flow state: the session and NAT state that the forward pass creates. It
//! goes into a function and comes out of a function as a value.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::context::{Attr, Context, SessionMatch};
use crate::header::HeaderField;
use crate::id::{DeviceId, FunctionId, InterfaceId, VrfId};
use crate::packet_set::{AddrField, PacketSet, SessionDirection, SessionSplit};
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
    /// The ingress interface on which the forward session was created, when
    /// known. Prevents a second forward traversal entering another interface
    /// of the same device and VRF from matching its own session as established.
    pub ingress_interface: Option<InterfaceId>,
    pub created_by: FunctionId,
}

type Slot = (DeviceId, u32);
type Suspended = BTreeMap<Option<Arc<HeaderScope>>, Arc<FlowState>>;
type Writers = BTreeMap<HeaderField, Slot>;
type Pools = BTreeMap<(HeaderField, Option<Slot>), Pool>;

/// The tracking phase of one binding in the direction in which it was opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionPhase {
    /// The profile only needs tuple matching.
    #[default]
    Tuple,
    UdpUnreplied,
    SynSent,
    SynSentReply,
    SimultaneousOpen,
    SynReceived,
    LooseAck,
    Established,
    Closing,
}

impl SessionPhase {
    pub fn awaiting_reply(self) -> bool {
        matches!(self, Self::UdpUnreplied | Self::SynSent | Self::LooseAck)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct LinkStates {
    selected: BTreeMap<(DeviceId, InterfaceId), bool>,
    peer_ingress: Option<DeviceId>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Pool {
    function: FunctionId,
    reply: bool,
    /// Network bits replaced since allocation. The executor separates
    /// distinct input networks before a rewrite can erase their identity.
    network: u8,
}

/// The last writer of each field on the two sides of a binding. The session
/// flow sets restrict the correspondence to the originals of this branch.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Binding {
    phase: SessionPhase,
    /// The current header has the ports of this binding in reverse order.
    reversed: bool,
    entry: Writers,
    commit: Writers,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowState {
    /// Path-wide aggregate choices and the frame's peer-link ingress.
    /// Only the aggregate choices survive the start of a reply.
    selected_links: Option<Arc<LinkStates>>,
    /// Inactive headers retain their own sessions, writers and pending NAT hooks.
    inactive: Arc<Suspended>,
    active: Option<Arc<HeaderScope>>,
    sessions: BTreeMap<DeviceId, Vec<Session>>,
    /// Netfilter classifies a packet before NAT removes its original tuple.
    pending: Option<(DeviceId, SessionPhase)>,
    /// The first slots on each device were created by the original walk.
    inherited: Arc<BTreeMap<DeviceId, usize>>,
    /// The NAT functions that allocated addresses on this header.
    pools: Pools,
    writers: Writers,
    bindings: Arc<BTreeMap<Slot, Binding>>,
    /// The original keys whose reply field no longer has the writer of
    /// the binding. Unchanged branches share the index.
    rebound: Arc<BTreeMap<Slot, PacketSet>>,
    /// Writes since entry into the device, before session commit.
    writes: BTreeSet<HeaderField>,
    /// A matched binding whose destination and source apply at separate hooks.
    deferred: Option<(Slot, SessionDirection)>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum HeaderScope {
    Wireguard(TransportId),
    Overlay(FunctionId, VrfId, std::net::IpAddr, u32),
}

/// The local end of a tunnel in its routing context.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportId {
    pub device: DeviceId,
    pub vrf: VrfId,
    pub interface: InterfaceId,
    pub peer: String,
}

impl FlowState {
    pub fn selected_link(&self, device: &DeviceId, interface: &InterfaceId) -> bool {
        self.link_state(device, interface) == Some(true)
    }

    /// The observed alternatives share one aggregate across all its
    /// subinterfaces. An unselected link still admits either outcome.
    pub fn link_state(&self, device: &DeviceId, interface: &InterfaceId) -> Option<bool> {
        self.selected_links
            .as_ref()?
            .selected
            .get(&(device.clone(), interface.clone()))
            .copied()
    }

    pub fn select_link(&mut self, device: &DeviceId, interface: &InterfaceId) {
        self.choose_link(device, interface, true);
    }

    pub fn choose_link(&mut self, device: &DeviceId, interface: &InterfaceId, active: bool) {
        Arc::make_mut(self.selected_links.get_or_insert_with(Arc::default))
            .selected
            .insert((device.clone(), interface.clone()), active);
    }

    /// The switch that received this frame on its vPC peer link. Routing
    /// through a local SVI preserves the restriction on member egress.
    pub fn peer_ingress(&self) -> Option<&DeviceId> {
        self.selected_links.as_ref()?.peer_ingress.as_ref()
    }

    pub fn enter_peer_link(&mut self, device: &DeviceId) {
        Arc::make_mut(self.selected_links.get_or_insert_with(Arc::default)).peer_ingress =
            Some(device.clone());
    }

    /// The next switch and the reply have their own ingress. Aggregate
    /// choices still belong to the same observation on both paths.
    pub fn clear_peer_ingress(&mut self) {
        if let Some(links) = &mut self.selected_links
            && links.peer_ingress.is_some()
        {
            if links.selected.is_empty() {
                self.selected_links = None;
            } else {
                Arc::make_mut(links).peer_ingress = None;
            }
        }
    }

    fn switch_header(&self, target: Option<Arc<HeaderScope>>) -> Self {
        if self.active == target {
            return self.clone();
        }
        let mut current = self.clone();
        let mut saved = std::mem::take(&mut current.inactive);
        let headers = Arc::make_mut(&mut saved);
        let mut next = headers
            .remove(&target)
            .map(Arc::unwrap_or_clone)
            .unwrap_or_default();
        next.selected_links = current.selected_links.take();
        headers.insert(current.active.take(), Arc::new(current));
        next.active = target;
        next.inactive = saved;
        next
    }

    pub fn transport(&self, id: TransportId) -> Self {
        self.switch_header(Some(Arc::new(HeaderScope::Wireguard(id))))
    }

    /// The sending interface and its selected peer on the active outer header.
    pub fn wireguard_sender(&self) -> Option<&TransportId> {
        match self.active.as_deref() {
            Some(HeaderScope::Wireguard(id)) => Some(id),
            _ => None,
        }
    }

    /// Overlay transports keep their adapter's segment and peer identity.
    pub fn overlay(
        &self,
        function: &FunctionId,
        vrf: &VrfId,
        peer: std::net::IpAddr,
        segment: u32,
    ) -> Self {
        self.switch_header(Some(Arc::new(HeaderScope::Overlay(
            function.clone(),
            vrf.clone(),
            peer,
            segment,
        ))))
    }

    pub fn inner(&self) -> Self {
        self.switch_header(None)
    }

    /// The original header without switching the active transport.
    pub fn inner_state(&self) -> Option<&Self> {
        if self.is_transport() {
            self.inactive.get(&None).map(Arc::as_ref)
        } else {
            Some(self)
        }
    }

    /// The same allocation must have the same header scope and writer
    /// on the common path before a flood and on the selected copy.
    pub fn shares_pool(&self, other: &Self, field: HeaderField) -> bool {
        let before = self.pool_writer(field);
        let after = other.pool_writer(field);
        // The allocating function may precede the flood while its commit
        // follows it. A committed writer never changes slots.
        self.active == other.active
            && (before.is_none() || before == after)
            && self.pools.get(&(field, before)).is_some_and(|pool| {
                other
                    .pools
                    .get(&(field, after))
                    .is_some_and(|next| pool.function == next.function && pool.reply == next.reply)
            })
    }

    /// Replace the suspended inner bindings after selecting a subset of
    /// the inner packets. The active transport and its peers stay unchanged.
    pub fn with_inner(&self, mut inner: Self) -> Self {
        debug_assert!(self.is_transport() && !inner.is_transport());
        inner.inactive = Arc::default();
        let mut next = self.clone();
        Arc::make_mut(&mut next.inactive).insert(None, Arc::new(inner));
        next
    }

    /// The receiving end uses its own peer name for the return transport.
    pub fn inner_at(&self, receiver: TransportId) -> Self {
        let mut next = self.inner();
        if let Some(sender) = &self.active
            && let Some(binding) = next.inactive.get(&Some(sender.clone())).cloned()
        {
            Arc::make_mut(&mut next.inactive)
                .insert(Some(Arc::new(HeaderScope::Wireguard(receiver))), binding);
        }
        next
    }

    pub fn is_transport(&self) -> bool {
        self.active.is_some()
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Records a symbolic allocation without changing the port writers.
    pub fn allocate_address(&mut self, field: HeaderField, function: FunctionId) {
        self.pools.insert(
            (field, None),
            Pool {
                function,
                reply: false,
                network: 0,
            },
        );
        self.writes.insert(field);
    }

    fn pool_writer(&self, field: HeaderField) -> Option<Slot> {
        if self.writes.contains(&field) {
            None
        } else {
            self.writers.get(&field).cloned()
        }
    }

    /// The network bits outside the allocation key of this writer.
    pub fn pool_network(&self, field: HeaderField) -> u8 {
        self.pools
            .get(&(field, self.pool_writer(field)))
            .map_or(0, |p| p.network)
    }

    fn pool_field(&self, current: HeaderField) -> Option<HeaderField> {
        self.address_pools().find_map(|(field, _, reply)| {
            let address = if reply {
                crate::bits::reply_field(field)
            } else {
                field
            };
            (address == current).then_some(field)
        })
    }

    /// A prefix rewrite retains the host bits of the current allocation.
    pub fn rewrite_pool_prefix(&mut self, current: HeaderField, length: u8) {
        if let Some(field) = self.pool_field(current) {
            let writer = self.pool_writer(field);
            if let Some(pool) = self.pools.get_mut(&(field, writer)) {
                pool.network = pool.network.max(length);
            }
        }
    }

    /// A fixed translation displaces the pool writer until the inverse.
    pub fn fix_address(&mut self, current: HeaderField) {
        if let Some(field) = self.pool_field(current) {
            self.pools.remove(&(field, None));
            self.writes.insert(field);
        }
    }

    /// The active writer is pending until commit. A matched session restores
    /// the writers of the opposite side at the appropriate hooks.
    pub fn address_pools(&self) -> impl Iterator<Item = (HeaderField, &FunctionId, bool)> {
        self.pools.iter().filter_map(move |((field, slot), pool)| {
            let active = match slot {
                None => self.writes.contains(field),
                Some(writer) => {
                    !self.writes.contains(field) && self.writers.get(field) == Some(writer)
                }
            };
            active.then_some((*field, &pool.function, pool.reply))
        })
    }

    /// A port written by NAT has a single value throughout an ordered
    /// policy. An unread port on the input has no such writer.
    pub fn has_port_writer(&self, source: bool) -> bool {
        use HeaderField::{DstPort, SrcPort};
        let current = if source { SrcPort } else { DstPort };
        self.writes.contains(&current)
            || [SrcPort, DstPort].into_iter().any(|field| {
                self.writers
                    .get(&field)
                    .and_then(|slot| self.bindings.get(slot))
                    .is_some_and(|binding| (field == current) != binding.reversed)
            })
    }

    /// The packet headers of a reply have the source and destination swapped.
    pub fn start_reply(&mut self) {
        self.pending = None;
        self.clear_peer_ingress();
        self.inherited = Arc::new(
            self.sessions
                .iter()
                .map(|(d, v)| (d.clone(), v.len()))
                .collect(),
        );
        for binding in Arc::make_mut(&mut self.bindings).values_mut() {
            binding.reversed = true;
        }
        for pool in self.pools.values_mut() {
            pool.reply = true;
        }
        for state in Arc::make_mut(&mut self.inactive).values_mut() {
            Arc::make_mut(state).start_reply();
        }
    }

    /// Restrict the binding sides that still refer to the selected writer.
    pub fn select_address(
        &self,
        field: HeaderField,
        packets: &PacketSet,
        reply: bool,
        ctx: &mut Context,
    ) -> Self {
        let mut next = self.clone();
        if self.writes.contains(&field) {
            return next;
        }
        let Some(writer) = self.writers.get(&field) else {
            return next;
        };
        let network = self.pool_network(field);
        // A later device may still hold the uncommitted lookup side.
        if let Attr::Known(SessionMatch::New { entry } | SessionMatch::Untracked { entry }) =
            &mut ctx.session
        {
            let current = match (field, reply) {
                (HeaderField::SrcIp, true) => HeaderField::DstIp,
                (HeaderField::DstIp, true) => HeaderField::SrcIp,
                _ => field,
            };
            *entry = entry.intersect(&packets.project_allocations(&[(current, network)]));
        }
        let selection = packets.address_binding(field, reply, network);
        let keys = selection.flow_keys();
        let restrict = |s: &PacketSet| s.difference(&keys).union(&s.intersect(&selection));
        for ((device, index), binding) in self.bindings.iter() {
            let session =
                &mut next.sessions.get_mut(device).expect("bound session")[*index as usize];
            if binding.entry.get(&field) == Some(writer) {
                session.entry_flow = restrict(&session.entry_flow);
            }
            if binding.commit.get(&field) == Some(writer) {
                session.commit_flow = restrict(&session.commit_flow);
            }
        }
        next
    }

    /// The sessions of a device, in creation order.
    pub fn sessions(&self, device: &DeviceId) -> &[Session] {
        self.sessions.get(device).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Calls `f` with each packet set of the flow state.
    pub(crate) fn each_held_set(&self, f: &mut dyn FnMut(&PacketSet)) {
        let FlowState {
            selected_links: _,
            inactive,
            active: _,
            inherited: _,
            pools: _,
            sessions,
            pending: _,
            writers: _,
            bindings: _,
            rebound,
            writes: _,
            deferred: _,
        } = self;
        for header in inactive.values() {
            header.each_set(f);
        }
        for s in sessions.values().flatten() {
            s.each_set(f);
        }
        for keys in rebound.values() {
            f(keys);
        }
    }

    /// The original requests whose allocated field no longer has the writer
    /// that the lookup side of this binding expects.
    pub fn rebound_for(
        &self,
        device: &DeviceId,
        index: u32,
        dir: SessionDirection,
    ) -> Option<PacketSet> {
        if dir == SessionDirection::Reply {
            return self.rebound(device, index).cloned();
        }
        let session = self.session(device, index)?;
        let binding = self.bindings.get(&(device.clone(), index));
        self.displaced(&session.entry_flow, binding.map(|b| &b.entry))
    }

    fn displaced(&self, flow: &PacketSet, expected: Option<&Writers>) -> Option<PacketSet> {
        [
            HeaderField::SrcPort,
            HeaderField::DstPort,
            HeaderField::SrcIp,
            HeaderField::DstIp,
        ]
        .into_iter()
        .filter(|f| {
            self.writes.contains(f) || self.writers.get(f) != expected.and_then(|m| m.get(f))
        })
        .map(|field| flow.unknown_flow_key(field))
        .filter(|keys| !keys.is_empty())
        .reduce(|a, b| a.union(&b))
    }

    /// The original requests with a displaced allocation on the reply side.
    pub fn rebound(&self, device: &DeviceId, index: u32) -> Option<&PacketSet> {
        self.rebound.get(&(device.clone(), index))
    }

    /// The inverse of a later binding can restore an earlier allocation.
    fn restore_allocations(&mut self, previous: &Writers) {
        if &self.writers == previous {
            return;
        }
        let mut rebound = BTreeMap::new();
        for (device, sessions) in &self.sessions {
            for (i, session) in sessions.iter().enumerate() {
                let slot = (device.clone(), u32::try_from(i).expect("too many sessions"));
                let expected = self.bindings.get(&slot).map(|b| &b.commit);
                if let Some(keys) = self.displaced(&session.commit_flow, expected) {
                    rebound.insert(slot, keys);
                }
            }
        }
        self.rebound = Arc::new(rebound);
    }

    /// Records a write that can replace an allocated field. A fixed port
    /// between two allocations also breaks their correspondence.
    pub fn with_unknown_rebound(&self, packets: &PacketSet, field: HeaderField) -> FlowState {
        let mut next = self.clone();
        if packets.is_empty() {
            return next;
        }
        next.writes.insert(field);
        if self.sessions.is_empty() {
            return next;
        }
        let originals = packets.flow_keys();
        for (device, sessions) in &self.sessions {
            for (i, session) in sessions.iter().enumerate() {
                let key = session
                    .commit_flow
                    .unknown_flow_key(field)
                    .intersect(&originals);
                if !key.is_empty() {
                    let slot = (device.clone(), u32::try_from(i).expect("too many sessions"));
                    Arc::make_mut(&mut next.rebound)
                        .entry(slot)
                        .and_modify(|old| *old = old.union(&key))
                        .or_insert(key);
                }
            }
        }
        next
    }

    /// Allocations that replace another unknown value can have equal flow
    /// sets at entry and commit.
    pub fn replaced_unknown(&self, flow: &PacketSet) -> PacketSet {
        self.writes.iter().fold(flow.empty(), |set, field| {
            set.union(&flow.unknown_flow_key(*field))
        })
    }

    fn preserved_addresses(&self, slot: &Slot, dir: SessionDirection) -> Vec<(HeaderField, u8)> {
        let Some(binding) = self.bindings.get(slot) else {
            return Vec::new();
        };
        binding
            .entry
            .iter()
            .filter_map(|(&field, writer)| {
                if binding.commit.get(&field) != Some(writer) {
                    return None;
                }
                let pool = self.pools.get(&(field, Some(writer.clone())))?;
                let current = match dir {
                    SessionDirection::Forward => field,
                    SessionDirection::Reply => crate::bits::reply_field(field),
                };
                Some((current, pool.network))
            })
            .collect()
    }

    /// Match a stored session with any unchanged allocation in its key.
    pub fn match_session(
        &self,
        device: &DeviceId,
        index: u32,
        packets: &PacketSet,
        dir: SessionDirection,
        translate: bool,
    ) -> SessionSplit {
        let session = self.session(device, index).expect("stored session");
        let rebound = self.rebound_for(device, index, dir);
        let preserved = self.preserved_addresses(&(device.clone(), index), dir);
        packets.session_match_on(
            &session.entry_flow,
            &session.commit_flow,
            rebound.as_ref(),
            dir,
            translate,
            &preserved,
        )
    }

    /// Applies a proven binding immediately or at its two NAT hooks.
    pub fn matched(
        &self,
        device: &DeviceId,
        index: u32,
        dir: SessionDirection,
        defer: bool,
    ) -> Self {
        let slot = (device.clone(), index);
        let mut next = self.clone();
        next.deferred = defer.then(|| (slot.clone(), dir));
        if !defer && let Some(binding) = self.bindings.get(&slot) {
            next.writers = match dir {
                SessionDirection::Forward => binding.commit.clone(),
                SessionDirection::Reply => binding.entry.clone(),
            };
            next.restore_allocations(&self.writers);
        }
        next
    }

    /// Applies one side of a matched binding to the packets at its hook.
    /// The flag records a change to the tuple or the allocation identity.
    pub fn translate_at(
        &self,
        device: &DeviceId,
        index: u32,
        side: AddrField,
        input: &PacketSet,
    ) -> Option<(PacketSet, Self, bool)> {
        let (slot, dir) = self.deferred.as_ref()?;
        if &slot.0 != device || slot.1 != index {
            return None;
        }
        let session = self.session(device, index)?;
        let reply = *dir == SessionDirection::Reply;
        let target = if reply {
            &session.entry_flow
        } else {
            &session.commit_flow
        };
        let preserved = self.preserved_addresses(slot, *dir);
        let packets = input.session_translation(target, *dir, side, &preserved);
        let mut next = self.clone();
        if let Some(binding) = self.bindings.get(slot) {
            let writers = if reply {
                &binding.entry
            } else {
                &binding.commit
            };
            let fields = if (side == AddrField::Src) != reply {
                [HeaderField::SrcIp, HeaderField::SrcPort]
            } else {
                [HeaderField::DstIp, HeaderField::DstPort]
            };
            for field in fields {
                if let Some(writer) = writers.get(&field) {
                    next.writers.insert(field, writer.clone());
                } else {
                    next.writers.remove(&field);
                }
            }
        }
        next.restore_allocations(&self.writers);
        if side == AddrField::Src {
            next.deferred = None;
        }
        let changed = &packets != input || self.writers != next.writers;
        Some((packets, next, changed))
    }

    pub fn session(&self, device: &DeviceId, index: u32) -> Option<&Session> {
        self.sessions.get(device)?.get(index as usize)
    }

    pub fn begin_session(&mut self, device: &DeviceId, phase: SessionPhase) {
        self.pending = (phase != SessionPhase::Tuple).then(|| (device.clone(), phase));
    }

    pub fn phase(&self, device: &DeviceId, index: u32) -> SessionPhase {
        self.bindings
            .get(&(device.clone(), index))
            .map(|b| b.phase)
            .unwrap_or_default()
    }

    pub fn advance_phase(&mut self, device: &DeviceId, index: u32, phase: SessionPhase) {
        if self.phase(device, index) != phase {
            Arc::make_mut(&mut self.bindings)
                .get_mut(&(device.clone(), index))
                .expect("tracked binding")
                .phase = phase;
        }
    }

    /// Returns a new flow state with `s` on `device`, and its index.
    /// If an equal session is already present on `device`, returns its index.
    pub fn with_session(&self, device: &DeviceId, mut s: Session) -> (FlowState, u32) {
        let phase = self
            .pending
            .as_ref()
            .filter(|(owner, _)| owner == device)
            .map_or(SessionPhase::Tuple, |(_, phase)| *phase);
        // Only a single tuple pair is independent of the inner request.
        // Leave pools and request-dependent translations correlated.
        if matches!(self.active.as_deref(), Some(HeaderScope::Wireguard(_)))
            && let Some(entry) = s.entry_flow.unique_transport_tuple()
            && let Some(commit) = s.commit_flow.unique_transport_tuple()
        {
            s.entry_flow = entry;
            s.commit_flow = commit;
        }
        if let Some(existing) = self.sessions.get(device)
            && self.writes.is_empty()
            && let Some(pos) = existing.iter().enumerate().position(|(i, x)| {
                let slot = (device.clone(), u32::try_from(i).expect("too many sessions"));
                x == &s
                    && match self.bindings.get(&slot) {
                        Some(b) => {
                            b.phase == phase && b.entry == self.writers && b.commit == self.writers
                        }
                        None => phase == SessionPhase::Tuple && self.writers.is_empty(),
                    }
            })
        {
            let idx = u32::try_from(pos).expect("too many sessions");
            let mut next = self.clone();
            next.pending = None;
            return (next, idx);
        }
        let mut next = self.clone();
        next.pending = None;
        let v = next.sessions.entry(device.clone()).or_default();
        v.push(s);
        let idx = u32::try_from(v.len() - 1).expect("too many sessions");
        let slot = (device.clone(), idx);
        for field in std::mem::take(&mut next.writes) {
            if let Some(pool) = next.pools.remove(&(field, None)) {
                next.pools.insert((field, Some(slot.clone())), pool);
            }
            next.writers.insert(field, slot.clone());
        }
        if !next.writers.is_empty() || phase != SessionPhase::Tuple {
            Arc::make_mut(&mut next.bindings).insert(
                slot,
                Binding {
                    phase,
                    reversed: false,
                    entry: self.writers.clone(),
                    commit: next.writers.clone(),
                },
            );
        }
        (next, idx)
    }

    /// Copies all session packet sets into `arena`.
    pub fn copy_to(&self, arena: &Arc<SetArena>) -> FlowState {
        let mut source = None;
        let mut mixed = false;
        self.each_held_set(&mut |set| {
            let first = source.get_or_insert_with(|| Arc::clone(set.arena()));
            mixed |= !Arc::ptr_eq(first, set.arena());
        });
        let Some(source) = source else {
            return self.clone();
        };
        if mixed {
            // Preserve first-fault order without acquiring a third lock.
            return self.map_sets(&mut |s, _| s.copy_to(arena));
        }
        if Arc::ptr_eq(&source, arena) {
            return self.clone();
        }
        PacketSet::with_copier(&source, arena, |copy| self.map_sets(&mut |s, _| copy(s)))
    }

    /// The binding state for a subset of the original forward requests.
    /// Keep session slots and writer identities stable across projections.
    pub fn for_requests(&self, requests: &PacketSet) -> FlowState {
        let keys = requests.flow_keys();
        self.map_sets(&mut |set, _| set.intersect(&keys))
    }

    /// Restrict every header scope before a split branch can inspect a
    /// session. Reply-created slots already use the reply orientation.
    pub fn for_branch(&self, packets: &PacketSet) -> FlowState {
        let mut keys = None;
        let mut reverse = None;
        self.map_sets(&mut |set, inherited| {
            let domain = if inherited {
                reverse.get_or_insert_with(|| packets.reverse_flow_keys())
            } else {
                keys.get_or_insert_with(|| packets.flow_keys())
            };
            set.intersect(domain)
        })
    }

    fn map_sets<'a>(&'a self, map: &mut impl FnMut(&'a PacketSet, bool) -> PacketSet) -> FlowState {
        let sessions = self
            .sessions
            .iter()
            .map(|(dev, list)| {
                let copied = list
                    .iter()
                    .enumerate()
                    .map(|(index, s)| {
                        let inherited = self.inherited.get(dev).is_some_and(|n| index < *n);
                        Session {
                            entry_flow: map(&s.entry_flow, inherited),
                            commit_flow: map(&s.commit_flow, inherited),
                            translated: s.translated,
                            vrf: s.vrf.clone(),
                            ingress_interface: s.ingress_interface.clone(),
                            created_by: s.created_by.clone(),
                        }
                    })
                    .collect();
                (dev.clone(), copied)
            })
            .collect();
        FlowState {
            selected_links: self.selected_links.clone(),
            active: self.active.clone(),
            inherited: Arc::clone(&self.inherited),
            pools: self.pools.clone(),
            inactive: Arc::new(
                self.inactive
                    .iter()
                    .map(|(key, state)| (key.clone(), Arc::new(state.map_sets(map))))
                    .collect(),
            ),
            sessions,
            pending: self.pending.clone(),
            writers: self.writers.clone(),
            bindings: Arc::clone(&self.bindings),
            rebound: Arc::new(
                self.rebound
                    .iter()
                    .map(|(slot, keys)| {
                        (
                            slot.clone(),
                            map(
                                keys,
                                self.inherited
                                    .get(&slot.0)
                                    .is_some_and(|n| (slot.1 as usize) < *n),
                            ),
                        )
                    })
                    .collect(),
            ),
            writes: self.writes.clone(),
            deferred: self.deferred.clone(),
        }
    }

    pub fn session_count(&self) -> usize {
        self.sessions.values().map(Vec::len).sum()
    }

    /// True if `self` and `other` have the same non-packet-set fields and
    /// session/rebound slot layout, so narrowing cannot distinguish them.
    pub fn same_shape(&self, other: &FlowState) -> bool {
        let FlowState {
            selected_links,
            inactive,
            active,
            sessions,
            pending,
            inherited,
            pools,
            writers,
            bindings,
            rebound,
            writes,
            deferred,
        } = self;
        selected_links == &other.selected_links
            && pending == &other.pending
            && active == &other.active
            && inherited == &other.inherited
            && pools == &other.pools
            && writers == &other.writers
            && bindings == &other.bindings
            && writes == &other.writes
            && deferred == &other.deferred
            && sessions.len() == other.sessions.len()
            && sessions
                .iter()
                .zip(other.sessions.iter())
                .all(|((d1, v1), (d2, v2))| {
                    d1 == d2
                        && v1.len() == v2.len()
                        && v1.iter().zip(v2.iter()).all(|(s1, s2)| {
                            s1.translated == s2.translated
                                && s1.vrf == s2.vrf
                                && s1.ingress_interface == s2.ingress_interface
                                && s1.created_by == s2.created_by
                        })
                })
            && rebound.len() == other.rebound.len()
            && rebound.keys().eq(other.rebound.keys())
            && inactive.len() == other.inactive.len()
            && inactive
                .iter()
                .zip(other.inactive.iter())
                .all(|((k1, f1), (k2, f2))| k1 == k2 && f1.same_shape(f2))
    }

    /// Returns the subset of `packets` for which `self` and `other` hold
    /// identical per-packet session and rebind state, ignoring entries that
    /// belong only to other branches.
    pub fn same_for_branch(&self, other: &FlowState, packets: &PacketSet) -> PacketSet {
        if self == other {
            return packets.clone();
        }
        if !self.same_shape(other) {
            return packets.empty();
        }
        let mut remaining = packets.clone();
        let mut keys = None;
        let mut reverse = None;
        self.restrict_same(other, &mut remaining, &mut keys, &mut reverse);
        remaining
    }

    fn restrict_same(
        &self,
        other: &FlowState,
        remaining: &mut PacketSet,
        keys: &mut Option<PacketSet>,
        reverse: &mut Option<PacketSet>,
    ) {
        let mut check = |a: &PacketSet, b: &PacketSet, inherited: bool| {
            if remaining.is_empty() || a == b {
                return;
            }
            let domain = if inherited {
                reverse.get_or_insert_with(|| remaining.reverse_flow_keys())
            } else {
                keys.get_or_insert_with(|| remaining.flow_keys())
            };
            let a_dom = a.intersect(domain);
            let b_dom = b.intersect(domain);
            if a_dom == b_dom {
                return;
            }
            let diff = a_dom.difference(&b_dom).union(&b_dom.difference(&a_dom));
            let bad = if inherited {
                diff.reverse_flow_keys()
            } else {
                diff.flow_keys()
            };
            *remaining = remaining.difference(&remaining.filter_original(&bad));
            *keys = None;
            *reverse = None;
        };
        for ((dev, v1), (_, v2)) in self.sessions.iter().zip(other.sessions.iter()) {
            let inherited_count = self.inherited.get(dev).copied().unwrap_or(0);
            for (index, (s1, s2)) in v1.iter().zip(v2.iter()).enumerate() {
                let inherited = index < inherited_count;
                check(&s1.entry_flow, &s2.entry_flow, inherited);
                check(&s1.commit_flow, &s2.commit_flow, inherited);
            }
        }
        for ((slot, r1), (_, r2)) in self.rebound.iter().zip(other.rebound.iter()) {
            let inherited = self
                .inherited
                .get(&slot.0)
                .is_some_and(|n| (slot.1 as usize) < *n);
            check(r1, r2, inherited);
        }
        for ((_, f1), (_, f2)) in self.inactive.iter().zip(other.inactive.iter()) {
            f1.restrict_same(f2, remaining, keys, reverse);
        }
    }
}
