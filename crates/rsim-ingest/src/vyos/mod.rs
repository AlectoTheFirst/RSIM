//! VyOS 1.4 and 1.5.

pub mod bgp;
pub mod bgp_config;
pub mod config;
pub mod lldp;
pub mod lower;
pub mod mask;
pub mod ospf_config;
pub(crate) mod profile;
mod table;
pub(crate) mod wireguard;

use std::collections::BTreeSet;

use crate::coverage::Table;
use crate::stanza::Document;
pub use config::{Config, read};
pub use lower::{
    Layer2Links, Lowered, interface_addresses, interface_facts, interface_mac, link_summary, lower,
    lower_in, physical,
};
pub use profile::profile;
pub use table::{dynamic_vrfs, table};

/// The sections of `show ip route vrf all json` and
/// `show ipv6 route vrf all json`.
pub const ROUTE_SECTIONS: [&str; 2] = ["routes_ipv4", "routes_ipv6"];

/// The VRFs of an answer of `show ip route vrf all json` or
/// `show ipv6 route vrf all json` of FRR, also with no route: each key of
/// an object of VRFs, or `default` for one object of prefixes. An answer
/// that is not a JSON object gives no VRF.
pub fn route_vrfs(bytes: &[u8]) -> BTreeSet<String> {
    let Ok(serde_json::Value::Object(top)) = serde_json::from_slice(bytes) else {
        return BTreeSet::new();
    };
    if top.values().all(serde_json::Value::is_array) {
        return BTreeSet::from([lower::VRF.to_string()]);
    }
    top.into_iter()
        .filter(|(_, v)| v.is_object())
        .map(|(k, _)| k)
        .collect()
}

/// The paths of the handled stanzas that no handler read. An OSPF line that
/// the OSPF reader puts into `Process::unhandled` is not read. A correct
/// handler set gives an empty list for a config with no such line.
pub fn unread(doc: &Document, table: &Table, read: &BTreeSet<u32>) -> Vec<String> {
    crate::coverage::unread(doc, table, read)
}
