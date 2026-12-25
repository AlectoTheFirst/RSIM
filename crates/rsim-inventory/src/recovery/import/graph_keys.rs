//! Release the dump and its graph dependencies under one custodian decision.
mod reader;
mod rewrap;
pub use rewrap::{Prepared, Rewrap};
mod successor;
use crate::{
    custody::{
        Escrow, FileProvider, Inventory, Mount, Pin, Provider, Purpose, RecoveredKey,
        ReleaseRequest, Status,
        provision::{Archived, Recovery},
    },
    pilot,
    runtime::Manifest,
    security::{Fault, InstallationId},
};
pub use reader::Reader;
use rsim_store::codec::sha256;
use serde::Deserialize;
use std::path::Path;
pub use successor::{Candidate, Successor};

type Result<T> = std::result::Result<T, Fault>;

#[derive(serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphKeys {
    pub source: Manifest,
    pub recovery: Recovery,
    archive_key: [u8; 32],
    records: [Archived; 4],
}

fn denied<T>(_: T) -> Fault {
    Fault::Forbidden
}

impl GraphKeys {
    /// The digest comes from the independently pinned operation configuration.
    pub fn load(path: &Path, digest: [u8; 32]) -> Result<Self> {
        let bytes = pilot::credential(path)?;
        if digest == [0; 32] || sha256(&bytes) != digest {
            return Err(Fault::Integrity);
        }
        let keys: Self = serde_json::from_slice(&bytes).map_err(denied)?;
        keys.source.validate(None)?;
        Ok(keys)
    }

    pub fn release_records(&self, package: &Escrow) -> Result<Vec<Escrow>> {
        let site = InstallationId(self.source.site);
        let recipient = self.recovery.recipient().map_err(denied)?;
        if package.pin.key.installation != site
            || package.pin.key.purpose != Purpose::Backup
            || package.recipient != recipient
            || recipient.key().installation != site
        {
            return Err(Fault::Forbidden);
        }
        let mut records = vec![Escrow {
            pin: package.pin,
            recipient,
            ciphertext: package.ciphertext.clone(),
        }];
        records.extend(self.deposits()?);
        Ok(records)
    }

    fn deposits(&self) -> Result<Vec<Escrow>> {
        let site = InstallationId(self.source.site);
        let mut records = Vec::with_capacity(4);
        for (entry, pin) in self.records.iter().zip(self.source.roots().all()) {
            let (record, _) = entry
                .verified(site, pin.key.purpose, self.recovery, self.archive_key)
                .map_err(denied)?;
            if record.pin != pin {
                return Err(Fault::Integrity);
            }
            records.push(record);
        }
        Ok(records)
    }

    fn replacement_for(&self, source: &Manifest, writer: [u8; 16]) -> Result<()> {
        self.source.validate(None)?;
        let m = self.source;
        if m.site != source.site
            || writer == source.instance
            || m.instance != writer
            || m.generation != source.generation
            || m.registry.id != source.registry.id
            || m.index.id != source.index.id
            || m.registry.envelope == source.registry.envelope
            || m.index.envelope == source.index.envelope
            || m.max_objects != source.max_objects
            || m.max_bytes != source.max_bytes
            || m.roots()
                .all()
                .into_iter()
                .zip(source.roots().all())
                .any(|(new, old)| new.key.version <= old.key.version)
        {
            return Err(Fault::Integrity);
        }
        self.deposits()?;
        Ok(())
    }

    /// Check the independently provisioned replacement against the signed
    /// target and the original graph custody record before releasing any keys.
    pub fn replacement(
        &self,
        source: &GraphKeys,
        writer: [u8; 16],
        mount: Mount,
        successor: &Manifest,
    ) -> Result<FileProvider> {
        self.replacement_for(&source.source, writer)?;
        if self.recovery.recipient().map_err(denied)?
            != source.recovery.recipient().map_err(denied)?
            || self.recovery.root.fingerprint != source.recovery.root.fingerprint
            || self.archive_key != source.archive_key
            || serde_json::to_vec(&self.source).map_err(denied)?
                != serde_json::to_vec(successor).map_err(denied)?
        {
            return Err(Fault::Forbidden);
        }
        let mut inventory = Inventory::new(InstallationId(successor.site));
        for pin in successor.roots().all() {
            inventory.register(pin, Status::ReadOnly).map_err(denied)?;
        }
        let keys = FileProvider::open(mount, inventory).map_err(denied)?;
        for pin in successor.roots().all() {
            keys.validate(pin.key).map_err(denied)?;
        }
        Ok(keys)
    }

    pub fn destination(
        &self,
        mount: &Mount,
        custody: &Mount,
        offline: Pin,
        successor: &Manifest,
    ) -> Result<()> {
        self.check_destination(mount, custody, offline, successor, false)
    }

    pub fn replacement_destination(
        &self,
        mount: &Mount,
        custody: &Mount,
        offline: Pin,
        replacement: &GraphKeys,
        writer: [u8; 16],
    ) -> Result<()> {
        replacement.replacement_for(&self.source, writer)?;
        self.check_destination(mount, custody, offline, &replacement.source, true)
    }

    fn check_destination(
        &self,
        mount: &Mount,
        custody: &Mount,
        offline: Pin,
        successor: &Manifest,
        changed: bool,
    ) -> Result<()> {
        let key = self.recovery.recipient().map_err(denied)?.key();
        successor.validate(None)?;
        let prior = [self.source.publication_key, self.source.registry_key];
        if offline.key != key
            || offline.fingerprint.0 != self.recovery.root.fingerprint
            || mount.mount_id == custody.mount_id
            || (mount.device, mount.inode) == (custody.device, custody.inode)
            || mount.owner != custody.owner
            || (!changed && self.source.roots() != successor.roots())
            || prior.contains(&successor.publication_key)
            || prior.contains(&successor.registry_key)
            || self.source.generation != successor.generation
            || self.source.registry.id != successor.registry.id
            || self.source.index.id != successor.index.id
            || (!changed
                && (self.source.registry.envelope != successor.registry.envelope
                    || self.source.index.envelope != successor.index.envelope))
        {
            return Err(Fault::Forbidden);
        }
        mount.empty_destination().map_err(denied)
    }

    /// The dump key stays in memory. Partial installs stay private and are
    /// ineligible for a subsequent attempt.
    pub fn install(
        &self,
        mount: Mount,
        request: ReleaseRequest,
        mut keys: Vec<RecoveredKey>,
        check: impl Fn() -> Result<()>,
    ) -> Result<(RecoveredKey, FileProvider)> {
        let pins = self.source.roots().all();
        if keys.len() != 5
            || keys[0].pin().key.purpose != Purpose::Backup
            || keys.iter().any(|key| key.request() != request)
            || keys[1..]
                .iter()
                .zip(pins)
                .any(|(key, pin)| key.pin() != pin)
        {
            return Err(Fault::Integrity);
        }
        mount.empty_destination().map_err(denied)?;
        let dump = keys.remove(0);
        let mut inventory = Inventory::new(request.installation);
        for key in keys {
            check()?;
            let pin = key.install(&mount).map_err(denied)?;
            inventory.register(pin, Status::ReadOnly).map_err(denied)?;
        }
        let provider = FileProvider::open(mount, inventory).map_err(denied)?;
        for pin in pins {
            check()?;
            provider.validate(pin.key).map_err(denied)?;
        }
        Ok((dump, provider))
    }
}
