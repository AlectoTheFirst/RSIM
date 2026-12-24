//! Each protected read holds the pin and observes the same eviction signal.
use rsim_inventory::publication::PinnedGraph;
use rsim_store::{
    codec::{Digest, Generation, Scope, WrappedGeneration},
    immutable::{Access, Error, Result, StagedGraph, Store},
    parts,
};
use std::sync::Arc;
use tokio::sync::watch;

pub(super) struct Gate<A> {
    pub pin: PinnedGraph,
    pub access: Arc<A>,
    pub retired: watch::Receiver<bool>,
}

impl<A: Access> Gate<A> {
    pub fn verify(&self, store: &Store) -> Result<StagedGraph> {
        self.check()?;
        let head = self.pin.lease().tuple().publication;
        if self.pin.descriptor().digest() != head.digest.0 {
            return Err(Error::Integrity);
        }
        let graph = store.verify(self.pin.trust(), self, head.revision, head.digest.0)?;
        if graph.registry().digest() != self.pin.registry().digest() {
            return Err(Error::Integrity);
        }
        self.check()?;
        Ok(graph)
    }
}

impl<A: Access> Access for Gate<A> {
    fn check(&self) -> Result<()> {
        if *self.retired.borrow() || self.retired.has_changed().is_err() {
            return Err(Error::Authority);
        }
        self.pin.lease().check().map_err(|_| Error::Authority)?;
        self.access.check()?;
        self.pin.lease().check().map_err(|_| Error::Authority)?;
        if *self.retired.borrow() || self.retired.has_changed().is_err() {
            return Err(Error::Authority);
        }
        Ok(())
    }

    fn generation(&self, scope: Scope, id: Digest) -> Result<Generation<'_>> {
        self.check()?;
        let key = self.access.generation(scope, id)?;
        self.check()?;
        Ok(key)
    }

    fn validate(&self, entry: &WrappedGeneration) -> Result<()> {
        self.check()?;
        self.access.validate(entry)?;
        self.check()
    }

    fn naming_key(&self) -> Result<&Digest> {
        self.check()?;
        let key = self.access.naming_key()?;
        self.check()?;
        Ok(key)
    }

    fn table_reader(&self) -> Result<(&parts::Request, &parts::Decoder)> {
        self.check()?;
        let reader = self.access.table_reader()?;
        self.check()?;
        Ok(reader)
    }
}
