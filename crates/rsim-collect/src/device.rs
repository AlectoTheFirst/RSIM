use std::fmt;
use std::time::Duration;

use crate::path::Route;

/// The vendor of a device. Each vendor has one source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Vendor {
    Vyos,
    Unifi,
    Nxos,
    Iosxr,
    Iosxe,
    Velocloud,
    Equinix,
    Pve,
    Infrahub,
}

impl Vendor {
    /// All vendors.
    pub const ALL: [Vendor; 9] = [
        Vendor::Vyos,
        Vendor::Unifi,
        Vendor::Nxos,
        Vendor::Iosxr,
        Vendor::Iosxe,
        Vendor::Velocloud,
        Vendor::Equinix,
        Vendor::Pve,
        Vendor::Infrahub,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Vendor::Vyos => "vyos",
            Vendor::Unifi => "unifi",
            Vendor::Nxos => "nxos",
            Vendor::Iosxr => "iosxr",
            Vendor::Iosxe => "iosxe",
            Vendor::Velocloud => "velocloud",
            Vendor::Equinix => "equinix",
            Vendor::Pve => "pve",
            Vendor::Infrahub => "infrahub",
        }
    }

    /// True for a vendor whose source reads the device over SSH.
    pub fn ssh(self) -> bool {
        matches!(
            self,
            Vendor::Vyos | Vendor::Nxos | Vendor::Iosxr | Vendor::Iosxe
        )
    }
}

impl fmt::Display for Vendor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A device to collect. For UniFi, the device is one site of a console,
/// and one read of the site gives all its switches and access points. For
/// VeloCloud, the device is one enterprise of an orchestrator, and one read
/// of the enterprise gives all its edges. For Equinix, the device is one
/// Fabric account. For Proxmox VE, the device is one cluster or one node
/// with no cluster. For Infrahub, the device is one branch of one instance.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Device {
    /// The unique name of the device in the store.
    pub id: String,
    pub vendor: Vendor,
    /// The host name or the address of the management plane.
    pub address: String,
    /// The name of the credential in the credential source. The store does
    /// not hold credentials.
    pub credential: String,
    /// The geographic site of an SSH device, the UniFi console site or
    /// the VeloCloud enterprise logicalId.
    pub site: Option<String>,
    /// The BGP sections of a router. UniFi has none.
    pub capture_bgp: CaptureBgp,
    /// The proxy and the jump hosts to the device.
    pub route: Route,
    /// The time between 2 collections of the device.
    pub interval: Duration,
}

impl Device {
    /// An API selector identifies the captured data. A geographic site
    /// only affects later topology joins.
    pub(crate) fn console_site(&self) -> Option<&str> {
        match self.vendor {
            Vendor::Unifi => Some(self.site.as_deref().unwrap_or("default")),
            Vendor::Velocloud => Some(self.site.as_deref().unwrap_or_default()),
            _ => None,
        }
    }

    /// Reuse a previous capture only within its original API scope. Before
    /// the selector was persisted, the site-qualified request paths were
    /// the only section metadata that proved it, even on a failed read.
    pub(crate) fn owns(&self, m: &rsim_store::DeviceManifest) -> bool {
        if m.vendor != self.vendor.name() {
            return false;
        }
        let Some(site) = self.console_site() else {
            return m.console_site.is_none();
        };
        if self.id != m.device
            || m.management_address
                .as_ref()
                .is_some_and(|a| a != &self.address)
        {
            return false;
        }
        // A failed initial read can have no management address. Preserve
        // that failure, but never reuse unbound successful observations.
        if m.management_address.is_none() && m.sections.iter().any(|s| s.blob.is_some()) {
            return false;
        }
        if let Some(recorded) = &m.console_site {
            return recorded == site;
        }
        let mut matched = false;
        for s in &m.sections {
            let agrees = match (self.vendor, s.name.as_str()) {
                (Vendor::Velocloud, "edges_v2" | "bgp_sessions") => {
                    let path = if s.name == "edges_v2" {
                        "edges"
                    } else {
                        "bgpSessions"
                    };
                    s.command.starts_with("GET ")
                        && s.command
                            .rsplit_once("/enterprises/")
                            .is_some_and(|(_, tail)| tail == format!("{site}/{path}"))
                }
                (Vendor::Unifi, "networks") => {
                    s.command == format!("/proxy/network/api/s/{site}/rest/networkconf")
                }
                (Vendor::Unifi, "devices") => {
                    s.command == format!("/proxy/network/api/s/{site}/stat/device")
                }
                _ => continue,
            };
            if !agrees {
                return false;
            }
            matched = true;
        }
        matched
    }
}

/// The time between 2 collections of a device with no setting.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(60);

pub use rsim_store::CaptureBgp;

/// The devices to collect.
pub trait Inventory: Send + Sync {
    fn devices(&self) -> Vec<Device>;

    /// The version of the inventory database that gave the devices. The
    /// snapshot manifest records it. `None` with no inventory database.
    fn version(&self) -> Option<u64> {
        None
    }
}

impl Inventory for Vec<Device> {
    fn devices(&self) -> Vec<Device> {
        self.clone()
    }
}

/// The devices of one read of the inventory database, with its version.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InventoryList {
    pub devices: Vec<Device>,
    pub version: Option<u64>,
}

impl Inventory for InventoryList {
    fn devices(&self) -> Vec<Device> {
        self.devices.clone()
    }

    fn version(&self) -> Option<u64> {
        self.version
    }
}

#[cfg(test)]
mod tests {
    use super::Vendor;
    use std::collections::BTreeSet;

    #[test]
    fn the_inventory_names_the_vendors_of_the_collector() {
        let here: BTreeSet<&str> = Vendor::ALL.iter().map(|v| v.name()).collect();
        let inventory: BTreeSet<&str> = rsim_inventory::COLLECTOR_VENDORS
            .iter()
            .map(|(v, _)| *v)
            .collect();
        assert_eq!(here, inventory);
        let https: Vec<&str> = rsim_inventory::COLLECTOR_VENDORS
            .iter()
            .filter(|(_, t)| *t == rsim_inventory::CollectorTransport::Https)
            .map(|(v, _)| *v)
            .collect();
        assert_eq!(
            https,
            [
                Vendor::Equinix.name(),
                Vendor::Infrahub.name(),
                Vendor::Pve.name(),
                Vendor::Unifi.name(),
                Vendor::Velocloud.name()
            ]
        );
        for v in Vendor::ALL {
            assert_eq!(v.ssh(), !https.contains(&v.name()), "{v}");
        }
    }
}
