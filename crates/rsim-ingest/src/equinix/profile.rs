//! The vendor behaviour profile of an Equinix Fabric account.

use rsim_core::SourceSpan;
use rsim_functions::{PortTranslation, RuleAction, UnzonedInterface, VendorProfile};

/// An Equinix Fabric account.
///
/// - The handled port state is `ACTIVE`, and the handled circuit state is
///   `ACTIVE`. `DEPROVISIONED`, `DELETED` and `CANCELLED` end a circuit.
/// - The handled circuit type is `EVPL_VC`.
/// - The link protocols `UNTAGGED` and `NULL` are port-based.
/// - A `VD` end with no link protocol carries untagged frames on its
///   Network Edge interface.
/// - The handled state of a device link group is `PROVISIONED`.
/// - A device link group of more than 2 members sends a frame to the member
///   with its destination MAC and floods a broadcast frame.
///
/// The values come from HST `reasoner/_constants.py`, the HST fixtures in
/// `tests/test_equinix_network_edge.py` and the decisions of the owner. No
/// capture of an account confirms them.
pub fn profile() -> VendorProfile {
    VendorProfile {
        name: "equinix".to_string(),
        acl_default: RuleAction::Deny,
        firewall_default: RuleAction::Deny,
        unzoned_interface: UnzonedInterface::Unknown,
        snat_port: PortTranslation::Preserve,
        intra_zone_default: None,
        default_vrf: None,
        processing_delay_ns: None,
        source: vec![SourceSpan::line("hst/reasoner/_constants.py", 1)],
    }
}

/// The link protocols of an end that the lowering reads on a Fabric port of
/// each encapsulation. No source names the permitted pairs, so an end with
/// another pair is `Unknown`.
pub const LINK_PROTOCOLS: &[(&str, &[&str])] = &[
    ("DOT1Q", &["DOT1Q"]),
    ("QINQ", &["QINQ"]),
    ("UNTAGGED", &["UNTAGGED", "NULL"]),
];

/// The TPID of a `DOT1Q` port with no `tagProtocolId`: 0x8100, the TPID of
/// 802.1Q in the Equinix Community answer on the TPIDs of Fabric ports. A
/// `QINQ` port with no `tagProtocolId` has no source for its TPID and is not
/// lowered.
pub const DOT1Q_TPID: u16 = rsim_core::bits::TPID_8021Q;

/// The status of a Network Edge device that forwards. A device with another
/// status or with no status is `Unknown`. HST
/// `tests/test_equinix_network_edge.py` gives the value. No capture of an
/// account confirms it.
pub const DEVICE_STATUS: &str = "PROVISIONED";

/// The status of a Network Edge interface that forwards. HST
/// `tests/test_equinix_network_edge.py` gives `ASSIGNED` to the interface of
/// a circuit and `AVAILABLE` to an interface with no circuit. An interface
/// with another status or with no status is `Unknown`.
pub const INTERFACE_STATUS: &str = "ASSIGNED";

/// The status of a member of a device link group that forwards. HST
/// `tests/test_equinix_network_edge.py` gives the value. A member with
/// another status or with no status is `Unknown`.
pub const MEMBER_STATUS: &str = "PROVISIONED";

/// The operational status of a Fabric port and of a connection that
/// forwards: `operation.operationalStatus` of `PortOperation` and of
/// `ConnectionOperation` in the Equinix Fabric v4 models of
/// `equinix-sdk-go`. A port of `PARTIAL` or `DOWN`, a connection of `DOWN`,
/// and an item with no operational status are `Unknown`.
pub const OPERATIONAL_UP: &str = "UP";
