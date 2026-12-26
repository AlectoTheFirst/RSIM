//! Sign an unpublished successor without the recovery device or graph openers.
use super::*;
use crate::{custody::KeyRef, runtime::MountConfig};
use rsim_store::{
    codec::{self, Descriptor, Registry},
    immutable::Store,
};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Successor {
    graph: PathBuf,
    graph_digest: [u8; 32],
    root: MountConfig,
    registrar: MountConfig,
    publication: Archived,
    registry: Archived,
    recovery: Recovery,
    archive_key: [u8; 32],
    parent: [u8; 32],
    source_counter: u64,
    writer_epoch: u64,
    recovery_epoch: u64,
}

#[derive(Serialize)]
pub struct Candidate {
    parent: [u8; 32],
    successor: [u8; 32],
    counter: u64,
    registry_revision: u64,
    registry_digest: [u8; 32],
    index_digest: [u8; 32],
    writer_epoch: u64,
    recovery_epoch: u64,
    manifest: Manifest,
    #[serde(skip_serializing_if = "Option::is_none")]
    graph: Option<GraphKeys>,
}

fn signer(mount: Mount, pin: Pin) -> Result<(FileProvider, [u8; 32])> {
    let mut inventory = Inventory::new(pin.key.installation);
    inventory.register(pin, Status::Active).map_err(denied)?;
    let provider = FileProvider::open(mount, inventory).map_err(denied)?;
    let public = provider.verification_key(pin.key).map_err(denied)?;
    Ok((provider, public))
}

impl Successor {
    pub fn stage(
        &self,
        publisher: Mount,
        key: KeyRef,
        valid: impl Fn() -> bool,
    ) -> Result<Candidate> {
        self.sign(publisher, key, None, valid)
    }

    pub fn replacement(
        &self,
        publisher: Mount,
        key: KeyRef,
        prepared: Prepared,
        set: [u8; 32],
        primary: [u8; 16],
        valid: impl Fn() -> bool,
    ) -> Result<Candidate> {
        if prepared.set != set
            || set == [0; 32]
            || prepared.primary != primary
            || primary == [0; 16]
            || prepared.parent != self.parent
            || prepared.counter != self.source_counter
            || primary == key.recipient.0
        {
            return Err(Fault::Forbidden);
        }
        self.sign(publisher, key, Some(prepared), valid)
    }

    fn sign(
        &self,
        publisher: Mount,
        key: KeyRef,
        prepared: Option<Prepared>,
        valid: impl Fn() -> bool,
    ) -> Result<Candidate> {
        let roots = GraphKeys::load(&self.graph, self.graph_digest)?;
        roots.deposits()?;
        let source = roots.source;
        let output = if let Some(p) = &prepared {
            if p.graph.recovery.recipient().map_err(denied)?
                != roots.recovery.recipient().map_err(denied)?
                || p.graph.archive_key != roots.archive_key
                || p.graph.recovery.root.fingerprint != roots.recovery.root.fingerprint
            {
                return Err(Fault::Integrity);
            }
            p.graph.replacement_for(&source, key.recipient.0)?;
            p.graph.source
        } else {
            source
        };
        let site = InstallationId(source.site);
        let publication = self
            .publication
            .verified(
                site,
                Purpose::PublicationSignature,
                self.recovery,
                self.archive_key,
            )
            .map_err(denied)?
            .0
            .pin;
        let registry = self
            .registry
            .verified(
                site,
                Purpose::RegistrySignature,
                self.recovery,
                self.archive_key,
            )
            .map_err(denied)?
            .0
            .pin;
        let root: Mount = self.root.clone().into();
        let registrar: Mount = self.registrar.clone().into();
        let dirs = [&root, &registrar, &publisher];
        if !valid()
            || key != publication.key
            || registry.key.id == key.id
            || self.parent == [0; 32]
            || self.recovery.site != source.site
            || registry.key.recipient.0 != output.instance
            || dirs.iter().enumerate().any(|(i, m)| {
                dirs[..i]
                    .iter()
                    .any(|p| (m.device, m.inode) == (p.device, p.inode))
            })
        {
            return Err(Fault::Forbidden);
        }
        let _dir = root.directory().map_err(denied)?;
        let store = Store::open(&root.path).map_err(denied)?;
        let identity = (root.device, root.inode);
        let (old, prior) = store
            .signed_roots(&source.trust(), identity, self.source_counter, self.parent)
            .map_err(denied)?;
        let (publication_keys, publication_key) = signer(publisher, publication)?;
        let (registry_keys, registry_key) = signer(registrar, registry)?;
        let previous = [source.publication_key, source.registry_key];
        let manifest = Manifest {
            publication_key,
            registry_key,
            ..output
        };
        manifest.validate(Some(publication))?;
        let counter = self.source_counter.checked_add(1).ok_or(Fault::Integrity)?;
        let revision = prior
            .record()
            .revision
            .checked_add(1)
            .ok_or(Fault::Integrity)?;
        if previous.contains(&publication_key)
            || previous.contains(&registry_key)
            || self.writer_epoch <= old.record().writer_epoch
            || self.recovery_epoch <= old.record().recovery_epoch
            || [self.writer_epoch, self.recovery_epoch, counter, revision]
                .iter()
                .any(|&v| v > i64::MAX as u64)
            || !valid()
        {
            return Err(Fault::Forbidden);
        }
        let registry_bytes = Registry {
            revision,
            root: match prepared.as_ref() {
                Some(p) => p.page()?,
                None => prior.record().root,
            },
            ..*prior.record()
        }
        .sign(|data| {
            registry_keys
                .sign(registry.key, data)
                .map_err(|_| codec::Error::Signature)
        })
        .map_err(denied)?;
        let desc = Descriptor {
            parent: Some(self.parent),
            counter,
            registry_revision: revision,
            registry_digest: sha256(&registry_bytes),
            writer_epoch: self.writer_epoch,
            recovery_epoch: self.recovery_epoch,
            ..*old.record()
        };
        let descriptor_bytes = desc
            .sign(|data| {
                publication_keys
                    .sign(key, data)
                    .map_err(|_| codec::Error::Signature)
            })
            .map_err(denied)?;
        if !valid()
            || store.put_registry(&registry_bytes).map_err(denied)? != desc.registry_digest
            || !valid()
        {
            return Err(Fault::Forbidden);
        }
        let successor = store.put_descriptor(&descriptor_bytes).map_err(denied)?;
        store
            .signed_roots(&manifest.trust(), identity, counter, successor)
            .map_err(denied)?;
        if !valid() {
            return Err(Fault::Forbidden);
        }
        Ok(Candidate {
            parent: self.parent,
            successor,
            counter,
            registry_revision: desc.registry_revision,
            registry_digest: desc.registry_digest,
            index_digest: desc.index.digest,
            writer_epoch: self.writer_epoch,
            recovery_epoch: self.recovery_epoch,
            manifest,
            graph: prepared.map(|p| GraphKeys {
                source: manifest,
                ..p.graph
            }),
        })
    }
}

#[cfg(test)]
mod tests;
