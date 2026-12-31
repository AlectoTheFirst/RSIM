//! Cisco IOS-XE: the running config as indented text, and the collected
//! text sections through the TextFSM templates.

mod acl;
pub mod bgp;
pub mod bgp_config;
pub mod config;
pub mod ipv6;
mod layer2;
pub mod lower;
mod mask;
pub mod ospf_config;
pub(crate) mod profile;
pub mod state;
mod table;

use std::collections::BTreeSet;

use crate::coverage::Table;
use crate::stanza::{Document, nest_banners, read_indented};
pub use config::{Config, read};
pub use lower::{interface_states, lower};
pub use mask::{TEXT as TEXT_MASK, mask};
pub use ospf_config::router_config;
pub use profile::profile;
pub use state::{interface_bandwidths, rib_defaults, rib_vrfs};
pub use table::{dynamic_vrfs, table};

/// The text sections of a router or a switch that the lowering reads.
pub const SECTIONS: &[&str] = &[
    "interfaces",
    "rib",
    "rib_global",
    "arp",
    "rib_ipv6",
    "rib_ipv6_global",
    "rib_ipv6_vrfs",
    "ipv6_neighbors",
    "ipv6_neighbors_vrfs",
    "acls",
    "acl_bindings",
    "lldp",
    "cdp",
    "hsrp",
    "vrrp",
    "mac_table",
    "spanning_tree",
    "vlans",
    "hsrp_detail",
    "vrrp_detail",
    "bundle_members",
    "bundle_detail",
    "arp_vrfs",
];

pub use profile::INTERFACE_TYPES;

/// The resolver of the interface names of the sections to the names of the
/// config.
pub fn names(cfg: &Config) -> crate::nxos::names::Names {
    crate::nxos::names::Names::with_types(
        profile::INTERFACE_TYPES,
        cfg.interfaces.iter().map(|i| i.name.as_str()),
    )
}

/// Reads the bytes of a running config into a stanza tree. A byte sequence
/// that is not UTF-8 becomes the replacement character. The text lines of a
/// banner are children of its `banner` stanza.
pub fn read_text(bytes: &[u8]) -> Document {
    read_indented(&nest_banners(&String::from_utf8_lossy(bytes)))
}

/// The paths of the handled stanzas that no handler read, each key through
/// the mask. A correct handler set gives an empty list.
pub fn unread(doc: &Document, table: &Table, read: &BTreeSet<u32>) -> Vec<String> {
    crate::coverage::unread(doc, table, read)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn top(text: &str) -> Vec<String> {
        read_text(text.as_bytes())
            .root
            .children()
            .iter()
            .map(|s| s.key.clone())
            .collect()
    }

    #[test]
    fn the_lines_of_a_banner_are_below_it() {
        let text = "hostname r1\nbanner exec ^C\nAuthorized access only.\n\n! no comment\nSecond line\n^C\nbanner motd ^COne line.^C\nline vty 0 4\n";
        assert_eq!(
            top(text),
            [
                "hostname r1",
                "banner exec ^C",
                "banner motd ^COne line.^C",
                "line vty 0 4"
            ]
        );
        let doc = read_text(text.as_bytes());
        let b = doc.root.get("banner exec ^C").unwrap();
        assert_eq!((b.first_line, b.last_line), (2, 7));
        let kids: Vec<&str> = b.children().iter().map(|c| c.key.as_str()).collect();
        assert_eq!(kids, ["Authorized access only.", "Second line", "^C"]);
        assert_eq!(doc.lines, 9);
    }

    #[test]
    fn another_delimiter_and_a_text_after_the_delimiter() {
        let text = "banner login #Welcome\nto r1#\nend\n";
        assert_eq!(top(text), ["banner login #Welcome", "end"]);
    }

    #[test]
    fn a_banner_with_no_end_changes_nothing() {
        let text =
            "banner motd ^C\nhello\ninterface Loopback0\n ip address 192.0.2.1 255.255.255.255\n";
        assert_eq!(
            top(text),
            ["banner motd ^C", "hello", "interface Loopback0"]
        );
        assert_eq!(read_text(text.as_bytes()).lines, 4);
    }
}
