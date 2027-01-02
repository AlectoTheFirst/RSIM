//! The routing calculation: the route table of each device and VRF.

pub mod bgp;
pub mod install;
pub mod ospf;
pub mod platform;
pub mod rounds;

pub use install::{
    Candidate, DefaultRules, InstalledSource, ThroughDefault, install, install_with_distances,
    install_with_null_static, install_with_profile, install_with_profile_distances,
    install_with_profile_sources, install_with_sources, installed_attributes,
};
pub use platform::{Origin, Platform, UNKNOWN_DISTANCE};

// These suites compare historical database edits with full builds. Run
// them only in the library test target so the edits cannot ship.
#[cfg(test)]
extern crate self as rsim_routing;
#[cfg(test)]
#[path = "../tests/integration/bgp_common/mod.rs"]
mod bgp_common;
#[cfg(test)]
#[path = "../tests/integration/ospf_build.rs"]
mod ospf_build;
#[cfg(test)]
#[path = "../tests/integration/ospf.rs"]
mod ospf_database;

#[cfg(test)]
#[path = "../../../tests/cases.rs"]
mod cases;
