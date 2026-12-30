//! The function contract.

use std::fmt::Debug;

use crate::branch::Branch;
use crate::context::{Context, ContextAttr};
use crate::flow_state::FlowState;
use crate::header::HeaderField;
use crate::id::{DeviceId, FunctionId, InterfaceId, ObjectId, VrfId};
use crate::packet_set::PacketSet;
use crate::predicate::RulePredicate;
use crate::provenance::SourceSpan;

/// The function types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FunctionKind {
    // Forwarding.
    Ingress,
    VrfSelection,
    ZoneLookup,
    AclMatch,
    FirewallPolicy,
    FirewallSession,
    SourceNat,
    DestinationNat,
    RouteLookup,
    NextHopResolution,
    Egress,
    // QoS.
    Classification,
    Marking,
    Policing,
    Shaping,
    QueueSelection,
    // Layer 2.
    PortIngress,
    BridgeDomainSelection,
    MacLookup,
    Flood,
    PortEgress,
    WirelessAttachment,
    Layer3HandOff,
    /// The state of a host port and the addresses of the host behind it.
    HostPort,
    /// A point-to-point circuit of a provider between 2 ports.
    Circuit,
    /// A push or a pop of one VLAN tag.
    TagStack,
    // Tunnels.
    TunnelSelection,
    Encapsulation,
    Decapsulation,
    // Multicast.
    MulticastLookup,
}

/// An object that a function reads. Delta recompilation uses it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dependency {
    Object(ObjectId),
    Interface(DeviceId, InterfaceId),
    RouteTable(DeviceId, VrfId),
    NeighbourTable(DeviceId),
    VendorProfile(String),
}

/// A network function.
///
/// Invariants:
/// - The branches partition the input. No packet is lost and no packet is
///   duplicated. At a forwarding choice, the rule applies in each
///   alternative, and the alternatives of one choice carry the same packets.
///   At a flood, the rule applies in each copy.
/// - The function is deterministic and has no side effects. Flow state goes
///   in and comes out as a value.
/// - A function with no declared QoS write passes the marking and the class
///   unchanged.
/// - If part of the function came from an unhandled stanza, the affected
///   packets get `Unknown`.
pub trait NetFunction: Debug + Send + Sync + std::any::Any {
    fn id(&self) -> &FunctionId;
    fn kind(&self) -> FunctionKind;
    fn device(&self) -> Option<&DeviceId>;
    /// The context attributes that must be set before this function.
    fn requires(&self) -> Vec<ContextAttr>;
    /// Attributes that the function reads even when their value is unset.
    fn optional_reads(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    /// The context attributes that are set after this function.
    fn provides(&self) -> Vec<ContextAttr>;
    /// The context attributes that this function clears to `Attr::Unset`.
    fn clears(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    /// The context attributes that each `Forward` branch to `next` sets. They
    /// are a subset of `provides`.
    fn provides_to(&self, next: &FunctionId) -> Vec<ContextAttr> {
        let _ = next;
        self.provides()
    }
    /// Optional index of `provides_to` for functions with many successors.
    /// Missing entries use the per-edge method.
    fn provided_by_successor(&self) -> std::collections::BTreeMap<&FunctionId, Vec<ContextAttr>> {
        std::collections::BTreeMap::new()
    }
    /// The context attributes that each `Forward` branch to `next` clears,
    /// other than the attributes of `provides_to`. They are a subset of
    /// `clears`. A `Forward` branch to `next` clears no other attribute.
    fn clears_to(&self, next: &FunctionId) -> Vec<ContextAttr> {
        let _ = next;
        self.clears()
    }
    /// True if the function clears the context when packets enter a device.
    /// Only the attributes in [`ContextAttr::CROSS_DEVICE`] and the provided
    /// attributes are then set.
    fn enters_device(&self) -> bool {
        false
    }
    fn reads(&self) -> Vec<Dependency>;
    /// The predicates of the function. The twin build compiles them into
    /// the frozen base of the packet sets.
    fn predicates(&self) -> Vec<&RulePredicate> {
        Vec::new()
    }
    /// The interface where packets enter the device, for an ingress
    /// function.
    fn ingress_interface(&self) -> Option<&InterfaceId> {
        None
    }
    fn qos_reads(&self) -> Vec<HeaderField>;
    fn qos_writes(&self) -> Vec<HeaderField>;
    fn provenance(&self) -> &[SourceSpan];
    /// Calls `f` with each source span that a trace step of the function
    /// can name: the provenance and the spans of the parts of the function
    /// that decide a branch, such as its rules, routes and table entries.
    fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        for s in self.provenance() {
            f(s);
        }
    }
    /// All functions that a `Forward` outcome of this function can name.
    fn successors(&self) -> Vec<FunctionId>;
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch>;
    /// A function with a large fan-out can stop before it materialises the
    /// branches. None leaves the entire input unresolved.
    fn apply_bounded(
        &self,
        input: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        _room: usize,
    ) -> Option<Vec<Branch>> {
        Some(self.apply(input, ctx, state))
    }
    /// True if `other` has the type and the content of this function.
    fn same(&self, other: &dyn NetFunction) -> bool;
    /// Frees the room of the tables of the function beyond their length.
    /// A build calls it before it shares the function.
    fn shrink_to_fit(&mut self) {}
}

/// True if `other` has the type of `a` and is equal to it.
pub fn same<T: NetFunction + PartialEq>(a: &T, other: &dyn NetFunction) -> bool {
    let other: &dyn std::any::Any = other;
    other.downcast_ref::<T>().is_some_and(|o| o == a)
}
