mod bgp;
mod collect;
#[cfg(all(feature = "nxos", feature = "iosxe", feature = "iosxr"))]
mod demo;
#[cfg(feature = "equinix")]
mod equinix;
#[cfg(feature = "https")]
mod https;
#[cfg(feature = "infrahub")]
mod infrahub;
#[cfg(feature = "infrahub")]
mod infrahub_sync;
#[cfg(feature = "iosxe")]
mod iosxe;
#[cfg(feature = "iosxr")]
mod iosxr;
#[allow(dead_code)]
mod keys;
#[cfg(feature = "nxos")]
mod nxos;
#[cfg(all(feature = "nxos", feature = "iosxe", feature = "vyos"))]
mod ospf;
#[cfg(feature = "pve")]
mod pve;
mod replay;
#[cfg(any(feature = "https", feature = "ssh"))]
mod route;
#[cfg(all(
    feature = "vyos",
    feature = "nxos",
    feature = "iosxe",
    feature = "iosxr",
    feature = "unifi",
    feature = "infrahub",
    feature = "pve",
    feature = "velocloud",
    feature = "equinix",
))]
mod section_inventory;
#[cfg(feature = "ssh")]
mod ssh;
#[cfg(feature = "velocloud")]
mod velocloud;

#[cfg(any(feature = "equinix", feature = "infrahub", feature = "pve"))]
mod refresh;

#[path = "../../../../tests/cases.rs"]
mod cases;
