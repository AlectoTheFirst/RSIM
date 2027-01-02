//! Hand-built topologies for the tests, the benchmarks, `rsim-cli` and
//! `rsim-mcp`.
//!
//! All vendor profile values here are hand-built test data. They are not
//! confirmed against a device.

#![allow(clippy::type_complexity)]

mod builders;
mod chain;
mod ecmp;
mod edge_dnat;
mod equinix_fabric;
mod fan_stages;
mod hairpin;
mod helpers;
mod layer2_site;
mod leaf_spine;
mod mini_enterprise;
mod profiles;
mod routing_loop;
mod scale;
mod sdwan_site;
mod wide_flood;

pub use builders::*;
pub use chain::chain;
pub use ecmp::ecmp;
pub use edge_dnat::{EdgeOpts, edge_dnat};
pub use equinix_fabric::equinix_fabric;
pub use fan_stages::fan_stages;
pub use hairpin::hairpin;
pub use helpers::*;
pub use layer2_site::*;
pub use leaf_spine::leaf_spine;
pub use mini_enterprise::{MiniOpts, mini_enterprise};
pub use profiles::*;
pub use routing_loop::routing_loop;
pub use scale::*;
pub use sdwan_site::{SdwanOpts, sdwan_site};
pub use wide_flood::wide_flood;

use rsim_engine::{Twin, TwinBuilder};

/// The built-in topologies by name, in a fixed order.
const BUILTIN: [(&str, fn() -> TwinBuilder); 8] = [
    ("mini-enterprise", || mini_enterprise(MiniOpts::default())),
    ("edge-dnat", || edge_dnat(EdgeOpts::default())),
    ("ecmp", ecmp),
    ("routing-loop", routing_loop),
    ("hairpin", hairpin),
    ("chain", || chain(10, 20, 100)),
    ("leaf-spine", leaf_spine),
    ("equinix-fabric", equinix_fabric),
];

/// The names of the built-in topologies, in a fixed order.
pub fn names() -> Vec<&'static str> {
    BUILTIN.iter().map(|(n, _)| *n).collect()
}

/// The twin of a built-in topology, or `None` for a name that is not in
/// [`names`].
///
/// # Panics
///
/// Panics if a built-in topology does not build. A test of this crate
/// builds each one.
pub fn builtin(name: &str) -> Option<Twin> {
    let (_, make) = BUILTIN.iter().find(|(n, _)| *n == name)?;
    Some(
        make()
            .build()
            .unwrap_or_else(|e| panic!("built-in topology {name} does not build: {e:?}")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_builtin_topology_builds_and_each_function_has_a_device() {
        let cases = [
            (
                "mini-enterprise",
                "guest-client",
                "172.31.10.20",
                "fra01-fgt-01",
                "port2",
            ),
            ("edge-dnat", "server-clone", "10.20.0.11", "edge-01", "eth1"),
            ("ecmp", "server", "10.4.0.10", "r4", "eth9"),
            ("routing-loop", "client", "10.1.0.10", "r1", "eth0"),
            ("hairpin", "server", "10.1.0.20", "r1", "eth0"),
            ("chain", "client", "10.254.0.10", "r0", "west"),
            ("leaf-spine", "host1", "10.1.0.10", "leaf1", "eth9"),
            ("equinix-fabric", "ha", "192.0.2.10", "sw-a", "port/2"),
        ];
        assert_eq!(names(), cases.map(|c| c.0));
        for (name, host, address, device, interface) in cases {
            let twin = builtin(name).expect("listed name");
            assert!(twin.function_count() > 0, "{name}");
            let attachments = twin
                .attachments()
                .iter()
                .filter(|a| a.host == host)
                .collect::<Vec<_>>();
            assert_eq!(attachments.len(), 1, "{name}");
            let seen = attachments[0];
            assert_eq!(
                (seen.address, seen.device.as_str(), seen.interface.as_str()),
                (ip(address), device, interface),
                "{name}"
            );
            assert!(twin.functions().all(|f| f.device().is_some()), "{name}");
        }
    }

    #[test]
    fn a_name_that_is_not_listed_gives_no_twin() {
        assert!(builtin("no-such-topology").is_none());
    }
}

#[cfg(test)]
#[path = "../../../tests/cases.rs"]
mod cases;
