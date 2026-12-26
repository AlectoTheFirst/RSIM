use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Medium {
    Live,
    HistoricalWrap,
    Pin,
    Escrow,
    Replica,
    Backup,
    Rollback,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub medium: Medium,
    pub object: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Active,
    ReadOnly,
    RecoveryOnly,
    Revoked,
    Destroyed,
}

struct Entry {
    pin: Pin,
    status: Status,
    dependencies: BTreeSet<Dependency>,
}

/// A view of the authenticated registry, including retained offline copies.
/// An empty dependency list alone cannot authorize key destruction.
pub struct Inventory {
    installation: InstallationId,
    entries: BTreeMap<[u8; 32], Entry>,
}

impl Inventory {
    pub fn new(installation: InstallationId) -> Self {
        Self {
            installation,
            entries: BTreeMap::new(),
        }
    }

    pub fn register(&mut self, pin: Pin, status: Status) -> Result<()> {
        pin.key.check()?;
        if pin.key.installation != self.installation || pin.fingerprint.0 == [0; 32] {
            return Err(Error::Denied);
        }
        let entry = self
            .entries
            .entry(pin.key.index())
            .or_insert_with(|| Entry {
                pin,
                status,
                dependencies: BTreeSet::new(),
            });
        if entry.pin != pin || entry.status != status {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    pub fn reference(&mut self, key: KeyRef, dependency: Dependency) -> Result<()> {
        let entry = self
            .entries
            .get_mut(&key.index())
            .ok_or(Error::MissingVersion)?;
        if entry.status == Status::Destroyed || dependency.object == [0; 32] {
            return Err(Error::Integrity);
        }
        entry.dependencies.insert(dependency);
        Ok(())
    }

    pub fn dependencies(&self, key: KeyRef) -> Result<impl Iterator<Item = &Dependency>> {
        Ok(self
            .entries
            .get(&key.index())
            .ok_or(Error::MissingVersion)?
            .dependencies
            .iter())
    }

    /// The caller loads only keys assigned to the workload.
    pub(super) fn live(&self, key: KeyRef, write: bool) -> Result<Pin> {
        if key.installation != self.installation {
            return Err(Error::Denied);
        }
        let entry = self
            .entries
            .get(&key.index())
            .ok_or(Error::MissingVersion)?;
        match entry.status {
            Status::Active => Ok(entry.pin),
            Status::ReadOnly if !write => Ok(entry.pin),
            _ => Err(Error::Denied),
        }
    }
}
