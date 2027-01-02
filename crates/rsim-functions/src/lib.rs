//! The network function library of rsim: ingress, VRF selection, zone lookup,
//! ACL match, firewall policy, firewall session, source NAT, destination NAT,
//! route lookup, next-hop resolution, egress, the tunnel ends, the overlay
//! of an SD-WAN, the circuits of a provider and the host ports of a bridge.

pub mod circuit;
pub mod common;
pub mod fib;
pub mod forwarding;
pub mod host_port;
pub mod layer2;
pub mod multicast;
pub mod nat;
pub mod policy;
pub mod profile;
pub mod qos;
pub mod routing;
pub mod rules;
pub mod sdwan;
pub mod session;
pub mod tunnel;

pub use circuit::{Circuit, CircuitLeg, FarEnd, TagOp, TagStack, Tags, VlanTag};
pub use common::Meta;
pub use fib::{Fib, GroupRoutes, NextHopGroup};
pub use forwarding::{
    DeviceDelivery, Egress, EgressMode, ExitMark, GatewayGap, Ingress, Link, LocalInput,
    LocalOutput, ReturnVrf, Tag, VrfSelection, ZoneLookup, ZoneRole,
};
pub use host_port::{HostPort, PortState};
pub use layer2::{
    BROADCAST, Flood, HostMac, HostResolution, Layer3HandOff, LinkEnd, LinkFacts, MacEntry,
    MacLookup, MacTables, PortEgress, PortIngress, PortPeer, TagAction, TagRules, Unplaced,
    WirelessAttachment,
};
pub use multicast::{McastRoute, MulticastLookup, group_mac};
pub use nat::{DestinationNat, NatAction, NatScope, SourceNat};
pub use policy::{
    AclMatch, ConnState, FirewallPolicy, InterfaceAcl, NatOrder, NatOrderAcl, ZoneScope,
};
pub use profile::{Overhead, PortTranslation, RuleAction, UnzonedInterface, VendorProfile};
pub use qos::{PolicerNotEvaluated, QosNotEvaluated};
pub use routing::{
    Neighbour, NeighbourTable, NextHopResolution, PolicyRoute, Route, RouteKind, RouteLookup,
    RouteNextHop, RouteProtocol,
};
pub use rules::{Rule, RuleBody};
pub use sdwan::{
    OverlaySelect, OverlayTunnel, StateReason, TransportLookup, TunnelState, VCMP_PORT, VcmpDecap,
    VcmpEncap,
};
pub use session::{
    FirstPacket, SessionBypass, SessionCommit, SessionLookup, StateAction, StateActions,
};
pub use tunnel::{
    ObservedTransport, OuterFields, RouterMacs, Segment, TunnelPeer, Unmatched, VniObservation,
    VxlanDecap, VxlanEncap, WireguardAdmission, WireguardDecap, WireguardDecapInterface,
    WireguardEncap, WireguardPeer, WireguardSettings,
};

#[cfg(test)]
#[path = "../../../tests/cases.rs"]
mod cases;
