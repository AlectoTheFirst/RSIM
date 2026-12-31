use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{Format, Hash};

/// Each cycle with a number that is a multiple of this value is a
/// checkpoint. A checkpoint lists the manifests of all devices.
pub const CHECKPOINT_INTERVAL: u64 = 60;

/// The class of a section. It controls the work that a change causes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// The device compiles again.
    Configuration,
    /// The collected state of the device changes.
    Observation,
    /// No work. Stored only with a forced full collection.
    Volatile,
}

/// The state of a section in a device manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum SectionStatus {
    /// The read of `collected_at` gave the blob.
    Fresh,
    /// The last read failed. The blob is the last good read.
    Old { error: String },
    /// No read was successful. The section has no blob.
    Missing { error: String },
    /// The device does not have the section, for example an API path of a
    /// model that the device does not run. The section has no blob.
    Absent { reason: String },
}

/// One section of a device manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionEntry {
    /// The name of the section, unique in the device.
    pub name: String,
    /// The command or the API path that read the section.
    pub command: String,
    pub class: Class,
    pub format: Format,
    /// The hash of the canonical form without the volatile parts.
    pub change_hash: Option<Hash>,
    /// The name of the blob with the raw bytes.
    pub blob: Option<Hash>,
    pub status: SectionStatus,
    /// The time of the read that gave the blob, in milliseconds since the
    /// Unix epoch.
    pub collected_at: Option<u64>,
}

impl SectionEntry {
    /// A partial extract retains usable rows. The collector withholds the
    /// change hash so a later complete answer cannot reuse the partial one.
    pub fn partial(&self) -> bool {
        self.status == SectionStatus::Fresh
            && self.blob.is_some()
            && self.change_hash.is_none()
            && self.class != Class::Volatile
    }
}

/// The rows of one device in one table file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableRef {
    /// The cycle that wrote the file `tables/<table>/<cycle>.parquet`.
    pub cycle: u64,
    /// The schema version of the file.
    pub version: u32,
    pub first_row: u64,
    pub rows: u64,
}

/// The SSH host key that the collector pinned for a device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyPin {
    /// The host name or the address of the device, with no port.
    pub address: String,
    pub port: u16,
    /// The algorithm of the key, for example `ssh-ed25519`.
    pub key_type: String,
    /// The SHA-256 fingerprint of the key in the OpenSSH form
    /// `SHA256:<base64>`.
    pub fingerprint: String,
}

/// The HA setting of a device in the inventory: the action when the active
/// node of an HA pair is not collected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaSetting {
    /// The packets to the pair are unknown.
    #[default]
    None,
    /// Each node of the pair is a candidate.
    All,
    /// One node of the pair, chosen in a fixed order.
    One,
}

impl HaSetting {
    pub fn is_none(&self) -> bool {
        *self == HaSetting::None
    }
}

/// What the collector reads of the BGP of a router.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum CaptureBgp {
    /// No BGP section.
    Off,
    /// The summary of each session.
    Sessions,
    /// The summaries, the neighbour detail and the tables of each neighbour.
    #[default]
    All,
}

impl CaptureBgp {
    /// The setting of a word: `off`, `sessions` or `all`.
    pub fn parse(word: &str) -> Option<CaptureBgp> {
        match word {
            "off" => Some(CaptureBgp::Off),
            "sessions" => Some(CaptureBgp::Sessions),
            "all" => Some(CaptureBgp::All),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            CaptureBgp::Off => "off",
            CaptureBgp::Sessions => "sessions",
            CaptureBgp::All => "all",
        }
    }

    /// True if the source reads the session sections.
    pub fn sessions(self) -> bool {
        self != CaptureBgp::Off
    }

    /// True if the source reads the neighbour detail and the tables.
    pub fn all(self) -> bool {
        self == CaptureBgp::All
    }
}

/// The manifest of one device collection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceManifest {
    pub device: String,
    pub vendor: String,
    /// The time of the collection that made this manifest, in milliseconds
    /// since the Unix epoch.
    pub collected_at: u64,
    pub sections: Vec<SectionEntry>,
    /// The rows of the device in each table, by table name.
    pub tables: BTreeMap<String, TableRef>,
    /// The host name or the address to which the collector connected.
    /// `None` when the manifest does not record it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_address: Option<String>,
    /// The logical selector of an API collection. Absent for geographic
    /// sites and for captures written before selectors were recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_site: Option<String>,
    /// The pinned SSH host key of the device. `None` for a device with no
    /// pin and when the manifest does not record it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_key: Option<HostKeyPin>,
    /// The other names of the device in the inventory. Empty for a device
    /// with none and when the manifest does not record them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_names: Vec<String>,
    /// The HA setting of the device in the inventory. `None` for a device
    /// with the setting `none` and when the manifest does not record it.
    #[serde(default, skip_serializing_if = "HaSetting::is_none")]
    pub ha: HaSetting,
    /// The requested BGP mode of this collection. Older manifests and
    /// sources without BGP collection have no recorded mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_bgp: Option<CaptureBgp>,
}

impl DeviceManifest {
    pub fn section(&self, name: &str) -> Option<&SectionEntry> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// True if the 2 manifests differ in more than the collection time.
    pub fn differs(&self, other: &DeviceManifest) -> bool {
        self.device != other.device
            || self.vendor != other.vendor
            || self.sections != other.sections
            || self.tables != other.tables
            || self.management_address != other.management_address
            || self.console_site != other.console_site
            || self.ssh_host_key != other.ssh_host_key
            || self.other_names != other.other_names
            || self.ha != other.ha
            || self.capture_bgp != other.capture_bgp
    }
}

/// The manifest of one snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub cycle: u64,
    /// The time of the cycle, in milliseconds since the Unix epoch.
    pub time: u64,
    pub parent: Option<u64>,
    /// True if `devices` lists all devices. Otherwise it lists the devices
    /// that changed since the parent.
    pub checkpoint: bool,
    /// The schema version of each table that this build writes.
    pub schemas: BTreeMap<String, u32>,
    /// The manifest of each listed device, by device.
    pub devices: BTreeMap<String, Hash>,
    /// The devices that leave the snapshot. They are in the parent and in
    /// neither `devices` nor the snapshots after this one, until a later
    /// manifest lists them again.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub removed: BTreeSet<String>,
    /// The version of the inventory database that the cycle read. `None`
    /// for a cycle with no inventory database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory_version: Option<u64>,
    /// Inventory sites of the collected network devices in this snapshot.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sites: BTreeMap<String, String>,
}
