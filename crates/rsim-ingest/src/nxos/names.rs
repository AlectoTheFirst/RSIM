//! The interface types of NX-OS and of the other Cisco vendors of the
//! store, for the name resolution of `crate::names`.

pub use crate::names::{Names, Types};

/// The interface types of NX-OS with their short forms, in lower case.
pub const TYPES: Types = &[
    ("ethernet", &["eth", "et", "e"]),
    ("port-channel", &["po"]),
    ("vlan", &["vl"]),
    ("loopback", &["lo"]),
    ("mgmt", &["mgmt", "management", "mg"]),
    ("tunnel", &["tu"]),
    ("nve", &["nv"]),
    ("null", &["nu"]),
];

/// The interface types of a vendor of the store: `nxos`, `iosxe` or
/// `iosxr`. Other vendors print each name in full.
pub fn vendor_types(vendor: &str) -> Option<Types> {
    match vendor {
        "nxos" => Some(TYPES),
        "iosxe" => Some(crate::iosxe::INTERFACE_TYPES),
        "iosxr" => Some(crate::iosxr::INTERFACE_TYPES),
        _ => None,
    }
}

/// The names of an NX-OS switch.
pub fn new<'a>(names: impl IntoIterator<Item = &'a str>) -> Names {
    Names::with_types(TYPES, names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_name_resolves_to_the_config_name() {
        let n = new([
            "Ethernet1/1",
            "Ethernet1/2.10",
            "port-channel10",
            "Vlan10",
            "loopback0",
            "mgmt0",
        ]);
        assert_eq!(n.resolve("Eth1/1"), "Ethernet1/1");
        assert_eq!(n.resolve("Ethernet1/1"), "Ethernet1/1");
        assert_eq!(n.resolve("Po10"), "port-channel10");
        assert_eq!(n.resolve("Vlan10"), "Vlan10");
        assert_eq!(n.resolve("Lo0"), "loopback0");
        assert_eq!(n.resolve("Eth1/2.10"), "Ethernet1/2.10");
        // A different number does not resolve.
        assert_eq!(n.resolve("Eth1/2"), "Eth1/2");
        // An unknown type stays.
        assert_eq!(n.resolve("Null0"), "Null0");
        assert_eq!(n.resolve("sup-eth1"), "sup-eth1");
    }
}
