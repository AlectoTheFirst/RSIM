//! Maintenance uses the same pinned graph and witnessed publication path as
//! collection. The active role changes at separately witnessed writer epochs.
mod progress;
pub mod provider;
mod scan;
mod transfer;
mod trust;
pub use progress::Checkpoints;
pub use scan::Dependencies;
pub use transfer::{Transfer, reconcile_transfer};

use crate::{
    Db,
    authority::Journal,
    custody::{self, Binding, FileProvider, KeyMaterial, KeyRef, Provider, Purpose},
    lease::Lease,
    publication::{
        Operation, PinKind, PinnedGraph, Publication, WitnessedReceipt, commit_publication,
    },
    security::{Digest, Fault},
};
use rsim_store::{
    codec::{self, Generation, Scope, WrappedGeneration, sha256},
    immutable::{
        self, Access, StagedGraph, Store,
        rotation::{Progress, Rotation},
    },
    parts,
};
use std::{collections::BTreeMap, sync::OnceLock};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Fault>;

fn provider_fault(e: custody::Error) -> Fault {
    match e {
        custody::Error::Denied => Fault::Forbidden,
        custody::Error::Integrity => Fault::Integrity,
        custody::Error::MissingVersion => Fault::MissingVersion,
        custody::Error::ProviderUnavailable => Fault::ProviderUnavailable,
    }
}
fn lost<T>(_: T) -> Fault {
    Fault::Authority
}
fn invalid(e: immutable::Error) -> Fault {
    match e {
        immutable::Error::Authority => Fault::Authority,
        immutable::Error::Capacity => Fault::Limited,
        immutable::Error::Storage => Fault::ProviderUnavailable,
        immutable::Error::Limit => Fault::Oversize,
        _ => Fault::Integrity,
    }
}

struct Opened {
    envelope: [u8; 32],
    key: Zeroizing<[u8; 32]>,
}

/// A cold reader is configured with exactly one approved Store KEK and a set
/// of allowed generation IDs. Bootstrap access cannot supply a data key.
pub struct Current<'a, A> {
    bootstrap: &'a A,
    provider: &'a dyn Provider,
    key: KeyRef,
    generations: BTreeMap<[u8; 32], OnceLock<Opened>>,
    grant: Option<&'a Lease>,
}

impl<'a, A: Access> Current<'a, A> {
    pub fn new(
        bootstrap: &'a A,
        provider: &'a dyn Provider,
        key: KeyRef,
        allowed: impl IntoIterator<Item = [u8; 32]>,
    ) -> Result<Self> {
        bootstrap.check().map_err(invalid)?;
        if key.purpose != Purpose::Store {
            return Err(Fault::Forbidden);
        }
        provider.validate(key).map_err(provider_fault)?;
        let mut generations = BTreeMap::new();
        for id in allowed {
            if id == [0; 32] || generations.insert(id, OnceLock::new()).is_some() {
                return Err(Fault::Integrity);
            }
        }
        if generations.is_empty() {
            return Err(Fault::MissingVersion);
        }
        Ok(Self {
            bootstrap,
            provider,
            key,
            generations,
            grant: None,
        })
    }

    /// Bind the independently issued destination lease throughout rewrapping.
    pub(crate) fn with_grant(mut self, grant: &'a Lease) -> Result<Self> {
        if grant.key() != self.key || grant.service() != "rsim_rotation" {
            return Err(Fault::Forbidden);
        }
        grant.check()?;
        self.grant = Some(grant);
        Ok(self)
    }

    fn accepts(&self, entry: &WrappedGeneration) -> bool {
        entry.recipient == self.key.recipient.0
            && entry.key_id == self.key.id
            && entry.key_version == self.key.version
            && self.generations.contains_key(&entry.generation)
    }
}

impl<A: Access> Access for Current<'_, A> {
    fn check(&self) -> immutable::Result<()> {
        let guard = || {
            if let Some(grant) = self.grant {
                grant.check().map_err(|_| immutable::Error::Authority)?;
            }
            self.bootstrap.check()
        };
        guard()?;
        self.provider
            .validate(self.key)
            .map_err(|_| immutable::Error::Authority)?;
        guard()
    }

    fn validate(&self, entry: &WrappedGeneration) -> immutable::Result<()> {
        self.check()?;
        if !self.accepts(entry) {
            return Err(immutable::Error::Authority);
        }
        let slot = self
            .generations
            .get(&entry.generation)
            .ok_or(immutable::Error::Authority)?;
        let digest = sha256(&entry.envelope);
        if slot.get().is_none() {
            let binding = Binding {
                object: entry.generation,
                version: 1,
            };
            let material = self
                .provider
                .unwrap(self.key, binding, &entry.envelope)
                .map_err(|_| immutable::Error::Integrity)?;
            self.check()?;
            slot.get_or_init(|| Opened {
                envelope: digest,
                key: material.with_bytes(|k| Zeroizing::new(*k)),
            });
        }
        if slot.get().is_none_or(|k| k.envelope != digest) {
            return Err(immutable::Error::Integrity);
        }
        self.check()
    }

    fn generation(&self, scope: Scope, id: [u8; 32]) -> immutable::Result<Generation<'_>> {
        self.check()?;
        match scope {
            Scope::Generation => {
                let opened = self
                    .generations
                    .get(&id)
                    .and_then(OnceLock::get)
                    .ok_or(immutable::Error::Authority)?;
                Ok(Generation::new(
                    self.key.installation.0,
                    id,
                    scope,
                    &opened.key,
                )?)
            }
            Scope::IndexBootstrap | Scope::RegistryBootstrap => {
                self.bootstrap.generation(scope, id)
            }
            Scope::Backup => Err(immutable::Error::Authority),
        }
    }

    fn naming_key(&self) -> immutable::Result<&[u8; 32]> {
        self.check()?;
        self.bootstrap.naming_key()
    }
    fn table_reader(&self) -> immutable::Result<(&parts::Request, &parts::Decoder)> {
        self.check()?;
        self.bootstrap.table_reader()
    }
}

pub struct Retirement<'a> {
    pub source: Digest,
    pub next: Digest,
    /// The caller retains the independently protected destination key
    /// through interruption and recovery. No fresh key on ordinary resume.
    pub material: &'a KeyMaterial,
}

pub struct Plan<'a> {
    pub registry_bootstrap: Digest,
    pub inventory_version: u64,
    pub retirement: Option<Retirement<'a>>,
}

pub struct Maintenance<'a> {
    pub store: &'a Store,
    pub parent: &'a StagedGraph,
    pub pin: &'a PinnedGraph,
    pub publisher: &'a Lease,
    pub registrar: &'a Lease,
    pub publication_keys: &'a FileProvider,
    pub registry_keys: &'a FileProvider,
}

// Transitively carry every maintenance lease through storage, decoding,
// provider calls and per-object progress. A denied operation cannot sign.
struct Guarded<'a, A> {
    roots: &'a A,
    grants: [&'a Lease; 3],
}
impl<A: Access> Access for Guarded<'_, A> {
    fn check(&self) -> immutable::Result<()> {
        for grant in self.grants {
            grant.check().map_err(|_| immutable::Error::Authority)?;
        }
        self.roots.check()?;
        for grant in self.grants {
            grant.check().map_err(|_| immutable::Error::Authority)?;
        }
        Ok(())
    }
    fn generation(&self, scope: Scope, id: [u8; 32]) -> immutable::Result<Generation<'_>> {
        self.check()?;
        let key = self.roots.generation(scope, id)?;
        self.check()?;
        Ok(key)
    }
    fn validate(&self, entry: &WrappedGeneration) -> immutable::Result<()> {
        self.check()?;
        self.roots.validate(entry)?;
        self.check()
    }
    fn naming_key(&self) -> immutable::Result<&[u8; 32]> {
        self.check()?;
        self.roots.naming_key()
    }
    fn table_reader(&self) -> immutable::Result<(&parts::Request, &parts::Decoder)> {
        self.check()?;
        self.roots.table_reader()
    }
}

impl Maintenance<'_> {
    fn guarded<'a, A: Access>(&'a self, roots: &'a A) -> Guarded<'a, A> {
        Guarded {
            roots,
            grants: [self.pin.lease(), self.publisher, self.registrar],
        }
    }

    fn check(&self) -> Result<()> {
        let lease = self.pin.lease();
        lease.check()?;
        self.publisher.check()?;
        self.registrar.check()?;
        if self.pin.kind() != PinKind::Rotation
            || self.pin.descriptor().digest() != self.parent.descriptor().digest()
            || self.pin.trust() != self.parent.trust()
            || lease.service() != "rsim_rotation"
            || lease.tuple().writer != lease.instance()
            || lease.tuple().publication.digest.0 != self.parent.descriptor().digest()
            || lease.tuple().writer_epoch <= self.parent.descriptor().record().writer_epoch
            || self.publisher.key().purpose != Purpose::PublicationSignature
            || self.registrar.key().purpose != Purpose::RegistrySignature
            || [self.publisher, self.registrar].iter().any(|signer| {
                signer.service() != lease.service()
                    || signer.instance() != lease.instance()
                    || signer.tuple() != lease.tuple()
                    || signer.boot() != lease.boot()
            })
            || self.publisher.verification_key()? != self.pin.trust().publication_key
            || self.registrar.verification_key()? != self.pin.trust().registry_key
        {
            return Err(Fault::Forbidden);
        }
        Ok(())
    }

    pub fn stage(
        &self,
        source: &Current<'_, impl Access>,
        destination: &Current<'_, impl Access>,
        plan: Plan<'_>,
        progress: &mut impl Progress,
    ) -> Result<StagedGraph> {
        self.stage_with(source, destination, plan, progress, None)
    }

    pub(crate) fn stage_with(
        &self,
        source: &Current<'_, impl Access>,
        destination: &Current<'_, impl Access>,
        plan: Plan<'_>,
        progress: &mut impl Progress,
        change: Option<&provider::Transition>,
    ) -> Result<StagedGraph> {
        self.check()?;
        if self.pin.lease().key() != source.key
            || source.key.installation != destination.key.installation
            || (source.key == destination.key && plan.retirement.is_none())
        {
            return Err(Fault::Forbidden);
        }
        let mut entries = Vec::new();
        for old in self
            .store
            .registry_entries(self.parent, &self.guarded(source))
            .map_err(invalid)?
        {
            self.check()?;
            if !source.accepts(&old) {
                return Err(Fault::MissingVersion);
            }
            let previous = Binding {
                object: old.generation,
                version: 1,
            };
            let opened = source
                .provider
                .unwrap(source.key, previous, &old.envelope)
                .map_err(provider_fault)?;
            self.check()?;
            let (generation, material) = match &plan.retirement {
                Some(r) if r.source.0 == old.generation => (r.next.0, r.material),
                _ => (old.generation, &opened),
            };
            let binding = Binding {
                object: generation,
                version: 1,
            };
            destination.check().map_err(invalid)?;
            let envelope = match change {
                Some(t) => t.move_wrap(
                    source.key,
                    destination.key,
                    destination.provider,
                    &old,
                    binding,
                    material,
                )?,
                None => destination
                    .provider
                    .wrap(destination.key, binding, material)
                    .map_err(provider_fault)?,
            };
            destination.check().map_err(invalid)?;
            self.check()?;
            let entry = WrappedGeneration {
                generation,
                key_id: destination.key.id,
                key_version: destination.key.version,
                recipient: destination.key.recipient.0,
                envelope,
            };
            destination.validate(&entry).map_err(invalid)?;
            entries.push(entry);
        }
        entries.sort_by_key(|e| e.generation);
        if entries
            .iter()
            .map(|e| e.generation)
            .ne(destination.generations.keys().copied())
        {
            return Err(Fault::Integrity);
        }
        let request = Rotation {
            writer_epoch: self.pin.lease().tuple().writer_epoch,
            inventory_version: plan.inventory_version,
            registry_bootstrap: plan.registry_bootstrap.0,
            entries,
            retirement: plan.retirement.map(|r| (r.source.0, r.next.0)),
        };
        let registry = |bytes: &[u8]| {
            self.check().map_err(|_| codec::Error::Context)?;
            self.registry_keys
                .sign(self.registrar.key(), bytes)
                .map_err(|_| codec::Error::Signature)
        };
        let publication = |bytes: &[u8]| {
            self.check().map_err(|_| codec::Error::Context)?;
            self.publication_keys
                .sign(self.publisher.key(), bytes)
                .map_err(|_| codec::Error::Signature)
        };
        let graph = self
            .store
            .rotate(
                self.parent,
                &self.guarded(source),
                &self.guarded(destination),
                request,
                progress,
                (registry, publication),
            )
            .map_err(invalid)?;
        self.check()?;
        Ok(graph)
    }

    pub async fn publish(
        &self,
        writer: &Db,
        authority: &Db,
        journal: &mut Journal,
        graph: &StagedGraph,
        operation: Operation,
    ) -> Result<WitnessedReceipt> {
        self.check()?;
        graph.check_rotation(self.parent, true).map_err(invalid)?;
        self.verify_trust(writer, graph).await?;
        let request = Publication {
            parent: self.pin,
            parent_graph: self.parent,
            graph,
            publication_signer: self.publisher,
            registry_signer: Some(self.registrar),
            operation,
        };
        commit_publication(writer, authority, journal, request).await
    }
}
