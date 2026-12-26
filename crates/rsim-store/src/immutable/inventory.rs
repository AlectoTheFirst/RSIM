//! A ciphertext copier has no graph reading interface. A separate verified
//! reader supplies its bounded reference inventory over an authenticated pipe.
use super::*;

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::StagedGraph {}
    impl Sealed for super::CopyInventory {}
}

pub trait CopySource: sealed::Sealed + Sync {
    fn trust(&self) -> &Trust;
    fn descriptor(&self) -> &Verified<Descriptor>;
    fn registry(&self) -> &Verified<Registry>;
    fn descriptor_bytes(&self) -> &[u8];
    fn registry_bytes(&self) -> &[u8];
    fn references(&self) -> std::collections::btree_map::Values<'_, ObjectId, Reference>;
    fn check_member(&self, source: &Store, reference: &Reference) -> Result<()>;
}

pub struct CopyInventory {
    trust: Trust,
    identity: (u64, u64),
    descriptor: Verified<Descriptor>,
    registry: Verified<Registry>,
    descriptor_bytes: Vec<u8>,
    registry_bytes: Vec<u8>,
    references: BTreeMap<ObjectId, Reference>,
}
macro_rules! copy_source {
    ($ty:ty) => {
        impl CopySource for $ty {
            fn trust(&self) -> &Trust {
                &self.trust
            }
            fn descriptor(&self) -> &Verified<Descriptor> {
                &self.descriptor
            }
            fn registry(&self) -> &Verified<Registry> {
                &self.registry
            }
            fn descriptor_bytes(&self) -> &[u8] {
                &self.descriptor_bytes
            }
            fn registry_bytes(&self) -> &[u8] {
                &self.registry_bytes
            }
            fn references(&self) -> std::collections::btree_map::Values<'_, ObjectId, Reference> {
                self.references.values()
            }
            fn check_member(&self, source: &Store, r: &Reference) -> Result<()> {
                if source.identity != self.identity || self.references.get(&r.object) != Some(r) {
                    return Err(Error::Integrity);
                }
                Ok(())
            }
        }
    };
}
copy_source!(StagedGraph);
copy_source!(CopyInventory);

impl Store {
    /// Resolve only the two signed files. Eligibility still requires an
    /// independent restore and full graph traversal, including all descendants.
    pub fn copy_inventory(
        &self,
        trust: Trust,
        counter: u64,
        digest: Digest,
        refs: Vec<Reference>,
    ) -> Result<CopyInventory> {
        if refs.is_empty() || refs.len() > trust.max_objects {
            return Err(Error::Limit);
        }
        let descriptor_bytes = self.signed(false, digest)?;
        let descriptor = Descriptor::verify(
            &descriptor_bytes,
            &trust.publication_key,
            trust.installation,
            counter,
            digest,
        )?;
        let registry_bytes = self.signed(true, descriptor.record().registry_digest)?;
        let registry = descriptor.verify_registry(&registry_bytes, &trust.registry_key)?;
        let mut references = BTreeMap::new();
        let mut remaining = trust.max_bytes;
        for r in refs {
            remaining = remaining
                .checked_sub(r.plaintext_length()?)
                .ok_or(Error::Limit)?;
            if references
                .last_key_value()
                .is_some_and(|(previous, _)| *previous >= r.object)
                || matches!(r.purpose, Purpose::BackupChunk | Purpose::BackupManifest)
            {
                return Err(Error::Integrity);
            }
            references.insert(r.object, r);
        }
        for r in [&descriptor.record().index, &registry.record().root] {
            if references.get(&r.object) != Some(r) {
                return Err(Error::Integrity);
            }
        }
        Ok(CopyInventory {
            identity: self.identity,
            trust,
            descriptor,
            registry,
            descriptor_bytes,
            registry_bytes,
            references,
        })
    }
}
