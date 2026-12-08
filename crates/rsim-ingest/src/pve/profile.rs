//! The vendor behaviour profile of a Proxmox VE cluster.

use rsim_core::SourceSpan;
use rsim_functions::{PortTranslation, RuleAction, UnzonedInterface, VendorProfile};

/// The datacenter firewall with no `enable` key in `cluster.fw`.
pub const DATACENTER_FIREWALL: bool = false;

/// The host firewall with no `enable` key in `host.fw`.
pub const HOST_FIREWALL: bool = true;

/// The guest firewall with no `enable` key in `<vmid>.fw`.
pub const GUEST_FIREWALL: bool = false;

/// The TPIDs of a VLAN tag that a bridge port of Proxmox VE reads: 0x8100,
/// the TPID of IEEE 802.1Q. The network chapter of the PVE documents,
/// section "VLAN 802.1Q". A frame with another TPID is `Unknown`.
pub const PORT_TPIDS: &[u16] = &[rsim_core::bits::TPID_8021Q];

/// The PVID of a VLAN-aware bridge.
pub const VLAN_AWARE_PVID: u16 = 1;

/// The VLANs of a VLAN-aware bridge with no `bridge_vids` key.
pub const VLAN_AWARE_VIDS: (u16, u16) = (2, 4094);

/// A Proxmox VE cluster. The firewall defaults come from the firewall
/// chapter of the PVE 9.3.1 documents, and the VLAN defaults from the
/// network chapter.
pub fn profile() -> VendorProfile {
    VendorProfile {
        name: "pve".to_string(),
        acl_default: RuleAction::Deny,
        firewall_default: RuleAction::Deny,
        unzoned_interface: UnzonedInterface::Unknown,
        snat_port: PortTranslation::Preserve,
        intra_zone_default: None,
        default_vrf: None,
        processing_delay_ns: None,
        source: vec![SourceSpan::line("pve-docs/pve-firewall.adoc", 1)],
    }
}
