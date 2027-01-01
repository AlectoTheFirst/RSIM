//! Cisco NX-OS: the running config as indented text.

pub mod bgp;
pub mod bgp_config;
pub mod config;
mod evpn;
pub(crate) mod layer2;
pub mod lower;
pub mod marking;
mod mask;
mod mcast;
pub mod names;
pub mod ospf_config;
pub(crate) mod profile;
pub mod state;
mod table;
mod vxlan;

use std::collections::BTreeSet;

use crate::coverage::Table;
use crate::stanza::{Document, read_indented};
pub use config::{Config, read};
pub use lower::lower;
pub use mask::{JSON as JSON_MASK, TEXT as TEXT_MASK, mask};
pub use profile::profile;
pub use state::{interface_bandwidths, rib_vrfs};
pub use table::{dynamic_vrfs, table};

/// The channel summary, channel database, CoPP status and spanning tree sections
/// are text. The other switch sections are JSON.
pub const SECTIONS: &[&str] = &[
    "bundle_members",
    "bundle_detail",
    "copp_status",
    "spanning_tree",
    "vlans",
    "trunks",
    "interfaces",
    "hsrp",
    "vrrp",
    "lldp",
    "cdp",
    "version",
    "vpc",
    "nve_peers",
    "nve_vnis",
    "nve_ir",
    "rib",
    "rib_ipv6",
    "mroutes",
    "mac_table",
];

/// Reads the bytes of a running config into a stanza tree. A byte sequence
/// that is not UTF-8 becomes the replacement character.
pub fn read_text(bytes: &[u8]) -> Document {
    read_indented(&String::from_utf8_lossy(bytes))
}

/// The paths of the handled stanzas that no handler read, each key through
/// the mask. A correct handler set gives an empty list.
pub fn unread(doc: &Document, table: &Table, read: &BTreeSet<u32>) -> Vec<String> {
    crate::coverage::unread(doc, table, read)
}
