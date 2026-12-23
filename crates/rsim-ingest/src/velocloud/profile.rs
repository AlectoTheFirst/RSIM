//! The vendor behaviour profile of a VeloCloud edge.

use rsim_core::SourceSpan;
use rsim_functions::{PortTranslation, RuleAction, UnzonedInterface, VendorProfile};

/// A VeloCloud edge of release 6.4 or later.
///
/// - `acl_default`: the rule list of each firewall ends with an unhandled
///   rule, so the default action decides no packet.
/// - `snat_port`: NAT Direct allocates the source port.
///
/// The values come from the Administration Guide 7.0.1, sections 22 and 23.
/// They are not confirmed against an edge.
pub fn profile() -> VendorProfile {
    VendorProfile {
        name: "velocloud".to_string(),
        acl_default: RuleAction::Deny,
        firewall_default: RuleAction::Deny,
        unzoned_interface: UnzonedInterface::Unknown,
        snat_port: PortTranslation::Allocate,
        intra_zone_default: None,
        default_vrf: None,
        processing_delay_ns: None,
        source: vec![SourceSpan::line(
            "VC-SD-WAN-7.0.1-Administration-Guide.pdf",
            1,
        )],
    }
}

/// Edge Access in the VeloCloud Administration Guide 6.4, Firewall Overview.
pub(super) const LOCAL_UI_PORT: u16 = 80;
pub(super) const SSH_PORT: u16 = 22;
pub(super) const SNMP_PORT: u16 = 161;

/// Packets outside the management services continue to device delivery.
pub(super) const OTHER_LOCAL: RuleAction = RuleAction::Permit;

/// The default for an enabled inbound firewall after the translation rules.
pub(super) const INBOUND_DEFAULT: rsim_functions::NatAction = rsim_functions::NatAction::Deny;

/// The connection states of the session lookup of an edge with a stateful
/// firewall. A TCP packet that starts a flow without SYN is dropped: the
/// Firewall Overview of the Administration Guide 7.0 gives that a stateful
/// firewall does not allow a SYN-ACK or an ACK to start a session.
pub const STATEFUL_STATES: rsim_functions::StateActions = rsim_functions::StateActions {
    established: rsim_functions::StateAction::Accept,
    related: rsim_functions::StateAction::Accept,
    invalid: rsim_functions::StateAction::Drop,
    first_packet: rsim_functions::FirstPacket::TcpSyn,
};

/// A conflict between edge and segment flags leaves state-dependent
/// actions unresolved. A new SYN takes the ordinary rules in both modes.
pub(super) fn session_states(stateful: Option<bool>) -> rsim_functions::StateActions {
    match stateful {
        Some(true) => STATEFUL_STATES,
        Some(false) => rsim_functions::StateActions::default(),
        None => rsim_functions::StateActions {
            invalid: rsim_functions::StateAction::Unknown,
            established: rsim_functions::StateAction::Unknown,
            ..STATEFUL_STATES
        },
    }
}

/// The bytes that a VCMP encapsulation adds to a packet. No published
/// document gives the VCMP header, so the value is not known.
pub const VCMP_OVERHEAD: rsim_functions::Overhead = rsim_functions::Overhead {
    ipv4: None,
    ipv6: None,
};
