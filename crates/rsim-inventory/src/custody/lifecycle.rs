//! Exact-version retention and exposure accounting. The signed job or incident
//! review pins the survey, independent escrow verifier and recovery recipient.
//! This module never removes files, changes grants or exports key material.
use super::{
    provision::{Archived, Recovery, Slot},
    *,
};
use rsim_store::Hash as Id;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod tests;

const MEDIA: [Medium; 7] = [
    Medium::Live,
    Medium::HistoricalWrap,
    Medium::Pin,
    Medium::Escrow,
    Medium::Replica,
    Medium::Backup,
    Medium::Rollback,
];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionRecord {
    pub slot: Slot,
    pub fingerprint: Id,
    pub status: Status,
    pub escrow: Option<Archived>,
    pub copies: Vec<Dependency>,
    /// Includes all versions opened through old wraps, even if a newer
    /// wrapper is the only one referenced in the current registry.
    pub opens: Vec<Slot>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Survey {
    pub site: [u8; 16],
    pub archive: [u8; 32],
    pub recovery: Recovery,
    pub media: BTreeMap<Medium, Id>,
    pub versions: Vec<VersionRecord>,
    pub required: Vec<Slot>,
    pub suspected: Vec<Slot>,
}

#[derive(Serialize)]
pub struct Exposure {
    pub version: u64,
    pub status: Status,
    pub receipt: Option<Id>,
    pub affected: bool,
    pub counts: BTreeMap<Medium, u64>,
    pub dependents: u64,
}

#[derive(Serialize)]
pub struct Report {
    pub versions: BTreeMap<Id, Exposure>,
    pub missing: BTreeSet<Id>,
    pub unavailable: BTreeSet<Id>,
    pub exposed: BTreeSet<Id>,
    pub quarantine: BTreeSet<Id>,
    pub unrecoverable: BTreeSet<Id>,
}

fn identity(slot: Slot, site: [u8; 16]) -> Result<Id> {
    let key = slot.key()?;
    if key.installation.0 != site {
        return Err(Error::Denied);
    }
    Ok(Id(key.index()))
}

impl Survey {
    pub fn report(&self, live: Option<&crate::rotation::Dependencies>) -> Result<Report> {
        if self.site == [0; 16]
            || self.archive == [0; 32]
            || self.site != self.recovery.site
            || self.recovery.recipient()?.public_key() == self.archive
            || self.required.is_empty()
            || self.versions.is_empty()
            || self.versions.len() > 4096
            || MEDIA
                .iter()
                .any(|m| self.media.get(m).is_none_or(|v| v.0 == [0; 32]))
        {
            return Err(Error::Denied);
        }
        let mut inventory = Inventory::new(InstallationId(self.site));
        let mut records = BTreeMap::new();
        let mut result = Report {
            versions: BTreeMap::new(),
            missing: BTreeSet::new(),
            unavailable: BTreeSet::new(),
            exposed: BTreeSet::new(),
            quarantine: BTreeSet::new(),
            unrecoverable: BTreeSet::new(),
        };
        for v in &self.versions {
            let id = identity(v.slot, self.site)?;
            let pin = Pin {
                key: v.slot.key()?,
                fingerprint: Digest(v.fingerprint.0),
            };
            if records.insert(id, v).is_some() {
                return Err(Error::Integrity);
            }
            inventory.register(pin, v.status)?;
            let mut receipt = None;
            if let Some(record) = &v.escrow {
                let (checked, r) = record.verified(
                    pin.key.installation,
                    pin.key.purpose,
                    self.recovery,
                    self.archive,
                )?;
                if checked.pin != pin {
                    return Err(Error::Integrity);
                }
                receipt = Some(Id(r.0));
                inventory.reference(
                    pin.key,
                    Dependency {
                        medium: Medium::Escrow,
                        object: r.0,
                    },
                )?;
            }
            for &d in &v.copies {
                inventory.reference(pin.key, d)?;
            }
            if let Some(scan) = live
                && matches!(
                    pin.key.purpose,
                    Purpose::Store
                        | Purpose::RegistryBootstrap
                        | Purpose::IndexBootstrap
                        | Purpose::ContentNaming
                )
                && let Ok(items) = scan.dependencies(pin.key)
            {
                for &d in items {
                    inventory.reference(pin.key, d)?;
                }
            }
            let mut counts = BTreeMap::new();
            for dep in inventory.dependencies(pin.key)? {
                *counts.entry(dep.medium).or_insert(0u64) += 1;
                if matches!(v.status, Status::Destroyed) || receipt.is_none() {
                    result.unrecoverable.insert(Id(dep.object));
                }
            }
            if receipt.is_none()
                && (!counts.is_empty()
                    || !v.opens.is_empty()
                    || matches!(
                        v.status,
                        Status::Active | Status::ReadOnly | Status::RecoveryOnly
                    ))
            {
                result.missing.insert(id);
            }
            if !matches!(v.status, Status::Active | Status::ReadOnly)
                && [Medium::Live, Medium::Pin]
                    .iter()
                    .any(|k| counts.contains_key(k))
            {
                result.unavailable.insert(id);
            }
            result.versions.insert(
                id,
                Exposure {
                    version: v.slot.version,
                    status: v.status,
                    receipt,
                    affected: false,
                    counts,
                    dependents: v.opens.len() as u64,
                },
            );
        }
        if let Some(scan) = live {
            for key in scan.keys() {
                if !records.contains_key(&Id(key.index())) {
                    result.missing.insert(Id(key.index()));
                }
            }
        }
        for slot in &self.required {
            let id = identity(*slot, self.site)?;
            if !records.contains_key(&id) {
                result.missing.insert(id);
            } else {
                let entry = result.versions.get_mut(&id).ok_or(Error::Integrity)?;
                entry.dependents = entry.dependents.checked_add(1).ok_or(Error::Integrity)?;
                if matches!(records[&id].status, Status::Revoked | Status::Destroyed) {
                    result.unavailable.insert(id);
                }
            }
        }
        for (&id, v) in &records {
            let mut seen = BTreeSet::new();
            for slot in &v.opens {
                let target = identity(*slot, self.site)?;
                if target == id || !seen.insert(target) {
                    return Err(Error::Integrity);
                }
                if !records.contains_key(&target) {
                    result.missing.insert(target);
                } else {
                    let entry = result.versions.get_mut(&target).ok_or(Error::Integrity)?;
                    entry.dependents = entry.dependents.checked_add(1).ok_or(Error::Integrity)?;
                }
            }
        }
        let mut pending = self
            .suspected
            .iter()
            .map(|s| identity(*s, self.site))
            .collect::<Result<Vec<_>>>()?;
        while let Some(id) = pending.pop() {
            if !result.exposed.insert(id) {
                continue;
            }
            let Some(record) = records.get(&id) else {
                result.missing.insert(id);
                continue;
            };
            result
                .versions
                .get_mut(&id)
                .ok_or(Error::Integrity)?
                .affected = true;
            for dep in inventory.dependencies(record.slot.key()?)? {
                if matches!(
                    dep.medium,
                    Medium::Backup
                        | Medium::Rollback
                        | Medium::Replica
                        | Medium::Escrow
                        | Medium::HistoricalWrap
                ) {
                    result.quarantine.insert(Id(dep.object));
                }
            }
            for slot in &record.opens {
                pending.push(identity(*slot, self.site)?);
            }
        }
        Ok(result)
    }

    pub fn exact(&self, pin: Pin) -> Result<&VersionRecord> {
        let v = self
            .versions
            .iter()
            .find(|r| r.slot.key() == Ok(pin.key))
            .ok_or(Error::MissingVersion)?;
        if v.fingerprint.0 != pin.fingerprint.0 {
            return Err(Error::Integrity);
        }
        Ok(v)
    }
}
impl Report {
    pub fn recovery_ready(&self) -> Result<()> {
        if !self.missing.is_empty() || !self.unrecoverable.is_empty() {
            return Err(Error::MissingVersion);
        }
        if !self.unavailable.is_empty() || !self.exposed.is_empty() {
            return Err(Error::Denied);
        }
        Ok(())
    }
    /// Eligibility for a separate, manual last-copy review. Never an erase operation.
    pub fn disposal_review(&self, key: KeyRef, restore: Id, approval: Id) -> Result<()> {
        let id = Id(key.index());
        let v = self.versions.get(&id).ok_or(Error::MissingVersion)?;
        if !self.missing.is_empty()
            || !self.unavailable.is_empty()
            || !self.unrecoverable.is_empty()
            || !v.counts.is_empty()
            || v.dependents != 0
            || v.status != Status::Revoked
            || restore.0 == [0; 32]
            || approval.0 == [0; 32]
            || restore == approval
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}
