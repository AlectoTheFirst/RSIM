//! Durable staging for one immutable store. The caller selects an exact signed
//! descriptor under a pin and supplies the authority checks for each read.
//! This module cannot select a current publication or replace a stored file.

use crate::codec::{
    self, Capture, Descriptor, Digest, Generation, IndexEntry, IndexPage, Installation, ObjectId,
    Purpose, Reference, Registry, RegistryPage, Scope, Sealed, Snapshot, SnapshotGraph, TablePage,
    Verified, WRAP_LENGTH, WrappedGeneration, sha256,
};
use crate::parts;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use zeroize::Zeroizing;

mod files;
pub use files::Cut;
mod inventory;
pub use inventory::{CopyInventory, CopySource};
mod graph;
pub mod rotation;
mod tables;
#[cfg(test)]
mod tests;

pub use graph::{snapshot_key, table_key};
pub use tables::{TableSource, TableStage};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Authority,
    /// The table reader could not reserve a worker or memory for this request.
    Capacity,
    Conflict,
    Integrity,
    Limit,
    Storage,
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<codec::Error> for Error {
    fn from(error: codec::Error) -> Self {
        match error {
            codec::Error::Oversize => Self::Limit,
            codec::Error::Entropy => Self::Storage,
            _ => Self::Integrity,
        }
    }
}

/// The limits cover one complete traversal, including shared pages and scratch.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Trust {
    pub installation: Installation,
    pub publication_key: Digest,
    pub registry_key: Digest,
    pub max_objects: usize,
    pub max_bytes: usize,
}

/// The runtime supplies the live lease and checks pinned provider versions.
/// Validation binds the exact registry entry to the resolved generation.
pub trait Access {
    fn check(&self) -> Result<()>;
    fn generation(&self, scope: Scope, id: Digest) -> Result<Generation<'_>>;
    fn validate(&self, entry: &WrappedGeneration) -> Result<()>;

    fn naming_key(&self) -> Result<&Digest> {
        Err(Error::Authority)
    }

    fn table_reader(&self) -> Result<(&parts::Request, &parts::Decoder)> {
        Err(Error::Authority)
    }
}

pub struct Store {
    root: File,
    identity: (u64, u64),
    shared: bool,
    #[cfg(test)]
    fault: std::sync::Mutex<Option<files::Fault>>,
}

/// Evidence that every reachable file matched the signed roots at verification.
/// The runtime holds the corresponding pin and lease for the full handle lifetime.
pub struct StagedGraph {
    descriptor: Verified<Descriptor>,
    registry: Verified<Registry>,
    descriptor_bytes: Vec<u8>,
    registry_bytes: Vec<u8>,
    trust: Trust,
    identity: (u64, u64),
    references: BTreeMap<ObjectId, Reference>,
    generations: BTreeSet<Digest>,
    redirects: BTreeMap<ObjectId, codec::rotation::Redirect>,
    expired_redirects: bool,
    snapshots: BTreeMap<u64, (Snapshot, Reference)>,
    contents: BTreeMap<u64, Digest>,
    devices: BTreeMap<u64, BTreeMap<String, Reference>>,
    tables: BTreeMap<(u64, String), Reference>,
    untyped: BTreeSet<u64>,
}

impl StagedGraph {
    pub fn descriptor(&self) -> &Verified<Descriptor> {
        &self.descriptor
    }

    pub fn registry(&self) -> &Verified<Registry> {
        &self.registry
    }

    pub fn descriptor_bytes(&self) -> &[u8] {
        &self.descriptor_bytes
    }

    pub fn registry_bytes(&self) -> &[u8] {
        &self.registry_bytes
    }

    pub fn trust(&self) -> &Trust {
        &self.trust
    }

    pub fn references(&self) -> impl Iterator<Item = &Reference> {
        self.references.values()
    }

    pub fn snapshots(&self) -> impl DoubleEndedIterator<Item = &(Snapshot, Reference)> {
        self.snapshots.values()
    }

    fn contains(&self, store: &Store, reference: &Reference) -> Result<()> {
        if store.identity != self.identity
            || self.references.get(&reference.object) != Some(reference)
        {
            return Err(Error::Integrity);
        }
        Ok(())
    }
}
