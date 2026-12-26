//! Stage the signed empty roots before the installation transaction.
//! Provisioning must explicitly create and witness the initial database row.
use super::{Result, invalid};
use crate::custody::{FileProvider, KeyRef, Purpose};
use crate::security::Fault;
use rsim_store::{
    codec::{self, Descriptor, IndexPage, Registry, RegistryPage, Scope},
    immutable::{Access, StagedGraph, Store, Trust},
};

pub struct InitialGraph {
    pub trust: Trust,
    pub recovery_epoch: u64,
    pub writer_epoch: u64,
    pub inventory_version: u64,
    pub publication_signer: KeyRef,
    pub registry_signer: KeyRef,
    pub registry_bootstrap: [u8; 32],
    pub index_bootstrap: [u8; 32],
}

impl InitialGraph {
    pub fn stage(
        &self,
        store: &Store,
        access: &impl Access,
        publication_keys: &FileProvider,
        registry_keys: &FileProvider,
        page: &RegistryPage,
    ) -> Result<StagedGraph> {
        let trust = self.trust;
        let publisher = self.publication_signer;
        let registrar = self.registry_signer;
        if publisher.purpose != Purpose::PublicationSignature
            || registrar.purpose != Purpose::RegistrySignature
            || publisher.installation.0 != trust.installation
            || registrar.installation.0 != trust.installation
            || publisher.id == registrar.id
            || trust.publication_key == trust.registry_key
            || self.registry_bootstrap == self.index_bootstrap
            || publication_keys
                .verification_key(publisher)
                .map_err(invalid)?
                != trust.publication_key
            || registry_keys.verification_key(registrar).map_err(invalid)? != trust.registry_key
        {
            return Err(Fault::Integrity);
        }
        let check = || access.check().map_err(|_| Fault::Authority);
        check()?;
        let root = access
            .generation(Scope::RegistryBootstrap, self.registry_bootstrap)
            .map_err(invalid)?
            .seal(
                codec::Purpose::RegistryPage,
                &page.encode().map_err(invalid)?,
            )
            .map_err(invalid)?;
        check()?;
        store.put(&root).map_err(invalid)?;
        let registry = Registry {
            installation: trust.installation,
            revision: 1,
            root: root.reference,
        };
        let signed = registry
            .sign(|message| {
                registry_keys
                    .sign(registrar, message)
                    .map_err(|_| codec::Error::Signature)
            })
            .map_err(invalid)?;
        check()?;
        let registry_digest = store.put_registry(&signed).map_err(invalid)?;
        let index = IndexPage {
            level: 0,
            entries: Vec::new(),
        };
        let sealed = access
            .generation(Scope::IndexBootstrap, self.index_bootstrap)
            .map_err(invalid)?
            .seal(codec::Purpose::IndexPage, &index.encode().map_err(invalid)?)
            .map_err(invalid)?;
        check()?;
        store.put(&sealed).map_err(invalid)?;
        let descriptor = Descriptor {
            installation: trust.installation,
            recovery_epoch: self.recovery_epoch,
            writer_epoch: self.writer_epoch,
            counter: 0,
            parent: None,
            snapshot: None,
            inventory_version: self.inventory_version,
            registry_revision: registry.revision,
            registry_digest,
            index: sealed.reference,
        };
        let bytes = descriptor
            .sign(|message| {
                publication_keys
                    .sign(publisher, message)
                    .map_err(|_| codec::Error::Signature)
            })
            .map_err(invalid)?;
        check()?;
        let digest = store.put_descriptor(&bytes).map_err(invalid)?;
        let staged = store.verify(&trust, access, 0, digest).map_err(invalid)?;
        check()?;
        Ok(staged)
    }
}
