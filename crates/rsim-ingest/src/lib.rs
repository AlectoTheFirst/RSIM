//! The ingestion of rsim. It reads the snapshot store and gives the function
//! instances of the twin. It has no network code, no async runtime, no
//! clock and no randomness.

pub mod bgp;
pub mod bgp_build;
pub mod bgp_config;
pub mod bgp_neighbors;
pub mod bgp_peers;
pub mod bgp_routes;
pub mod bgp_table;
pub mod bundles;
pub mod collected;
pub mod control;
pub mod coverage;
pub mod equinix;
pub mod estate;
pub mod facts;
pub mod gate;
pub mod guard;
pub mod infrahub;
pub mod interface;
pub mod iosxe;
pub mod iosxr;
pub mod links;
pub mod mask;
pub mod mtu;
pub mod names;
pub mod nxos;
pub mod ospf;
pub mod pve;
pub mod resolve;
pub mod route_tables;
#[cfg(feature = "routing-metrics")]
pub mod routing_metrics;
pub mod scenario;
pub mod session_check;
pub mod source;
pub mod stanza;
pub mod stp;
pub mod unifi;
pub mod velocloud;
pub mod vyos;

pub use coverage::{Coverage, Entry, Reach, State, Table, classify, unread};
pub use stanza::{Body, Document, Stanza, read_indented, read_json};

#[cfg(test)]
fn consumed(
    doc: &Document,
    table: &Table,
    read: &std::collections::BTreeSet<u32>,
    paths: &[&[&str]],
) {
    for path in paths {
        let line = doc
            .root
            .at(path)
            .unwrap_or_else(|| panic!("missing {path:?}"))
            .first_line;
        assert_eq!(table.state(path), State::Handled, "{path:?}");
        assert!(read.contains(&line), "unread {path:?} at {line}");
    }
}

/// Only a rule's parsed identifier is public. A malformed field can hold
/// arbitrary text. Preserve the affected match kind without echoing it.
fn rule_group(kind: &str, name: &str) -> String {
    if !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
    {
        format!("{kind} {name}")
    } else {
        kind.into()
    }
}

#[cfg(test)]
#[path = "../../../tests/cases.rs"]
mod cases;
