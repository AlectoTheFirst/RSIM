//! The routing calculation: the route table of each device and VRF.

pub mod bgp;
pub mod install;
pub mod ospf;
pub mod platform;
pub mod rounds;

pub use install::{
    Candidate, DefaultRules, InstalledSource, ThroughDefault, install, install_with_distances,
    install_with_null_static, install_with_sources, installed_attributes,
};
pub use platform::{Origin, Platform, UNKNOWN_DISTANCE};
