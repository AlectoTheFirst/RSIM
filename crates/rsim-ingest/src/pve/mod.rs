//! Proxmox VE: one store device for each cluster, and one twin device for
//! each node of the cluster.

pub mod coverage;
pub mod lower;
pub mod mask;
pub mod profile;
pub mod read;

pub use lower::{
    Joins, Lowered, Scenario, guest_addresses, link_summary, lower, lower_with, port_names,
};
pub use mask::MASK;
pub use profile::profile;
pub use read::{Cluster, read};

/// The sections of a cluster device.
pub const SECTIONS: &[&str] = &[
    "version",
    "cluster_status",
    "resources",
    "network",
    "guest_config",
    "guest_interfaces",
    "firewall",
    "sdn",
];

/// The twin device of a node of the store device of a cluster.
pub fn device_name(store_device: &str, node: &str) -> String {
    format!("{store_device}/node/{node}")
}
