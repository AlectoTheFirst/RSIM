//! Lower one immutable snapshot through the same vendor readers as a collected
//! estate. The caller retains the verified graph and checks all key grants.

use super::Loaded;
use crate::sources::Reader;
use arrow_array::RecordBatch;
use rsim_ingest::estate::{self, SnapshotReader};
use rsim_store::{
    Hash, Snapshot, StoreError, TableRef, TableSchema,
    codec::Capture,
    immutable::{self, Access, StagedGraph, Store},
    parts,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadError {
    Read(immutable::Error),
    Compilation,
    Capacity,
}

impl From<immutable::Error> for LoadError {
    fn from(value: immutable::Error) -> Self {
        Self::Read(value)
    }
}

struct Source<A> {
    store: Arc<Store>,
    graph: Arc<StagedGraph>,
    access: Arc<A>,
    cycle: u64,
    captures: BTreeMap<Hash, Capture>,
    ranges: BTreeMap<String, BTreeMap<String, TableRef>>,
    failure: Mutex<Option<LoadError>>,
}

impl<A: Access> Source<A> {
    fn failed(&self, error: LoadError) -> StoreError {
        self.failure
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert(error);
        StoreError::Integrity("snapshot unavailable".into())
    }

    fn table(
        &self,
        snapshot: &Snapshot,
        schema: &TableSchema,
        keep: &dyn Fn(&str) -> bool,
    ) -> Result<Vec<(String, RecordBatch)>, LoadError> {
        self.access.check()?;
        let table = rsim_store::table(schema.name)
            .filter(|table| *table == schema)
            .ok_or(immutable::Error::Integrity)?;
        if snapshot.manifest.cycle != self.cycle || snapshot.devices.len() != self.ranges.len() {
            return Err(immutable::Error::Integrity.into());
        }
        let source = self.store.table_source(&self.graph, self.access.as_ref());
        let mut pages = BTreeMap::new();
        let mut rows = Vec::new();
        for (device, manifest) in &snapshot.devices {
            let ranges = self.ranges.get(device).ok_or(immutable::Error::Integrity)?;
            if ranges != &manifest.tables {
                return Err(immutable::Error::Integrity.into());
            }
            let Some(range) = ranges.get(table.name).filter(|_| keep(device)) else {
                continue;
            };
            self.access.check()?;
            let page = match pages.entry(range.cycle) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(self.store.table_page(
                        &self.graph,
                        self.access.as_ref(),
                        range.cycle,
                        table.name,
                    )?)
                }
            };
            let (request, decoder) = self.access.table_reader()?;
            let batches = request
                .read(decoder, &source, page, table, range)
                .map_err(|error| {
                    if error == parts::Error::Capacity {
                        LoadError::Capacity
                    } else {
                        LoadError::Read(error.into())
                    }
                })?;
            rows.extend(batches.into_iter().map(|batch| (device.clone(), batch)));
        }
        self.access.check()?;
        Ok(rows)
    }
}

impl<A: Access + Send + Sync> SnapshotReader for Source<A> {
    fn check(&self) -> Result<(), StoreError> {
        self.access.check().map_err(|e| self.failed(e.into()))?;
        if self
            .failure
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return Err(StoreError::Integrity("snapshot unavailable".into()));
        }
        Ok(())
    }

    fn read_blob(&self, name: &Hash) -> Result<Vec<u8>, StoreError> {
        self.check()?;
        let capture = self
            .captures
            .get(name)
            .ok_or_else(|| self.failed(immutable::Error::Integrity.into()))?;
        let mut bytes = self
            .store
            .capture(
                &self.graph,
                self.access.as_ref(),
                capture,
                self.graph.trust().max_bytes,
            )
            .map_err(|error| self.failed(error.into()))?;
        Ok(std::mem::take(&mut *bytes))
    }

    fn read_table_of(
        &self,
        snapshot: &Snapshot,
        table: &TableSchema,
        keep: &dyn Fn(&str) -> bool,
    ) -> Result<Vec<(String, RecordBatch)>, StoreError> {
        self.check()?;
        self.table(snapshot, table, keep)
            .map_err(|error| self.failed(error))
    }
}

/// Access checks also cover lazy tables, source spans and scenario rebuilds.
pub fn load<A: Access + Send + Sync + 'static>(
    store: Arc<Store>,
    graph: Arc<StagedGraph>,
    access: Arc<A>,
    cycle: u64,
) -> Result<Loaded, LoadError> {
    access.check()?;
    let manifest = store.snapshot_manifest(&graph, access.as_ref(), cycle)?;
    let records = store.observations(&graph, access.as_ref(), cycle)?;
    let mut captures = BTreeMap::new();
    let mut devices = BTreeMap::new();
    let mut ranges = BTreeMap::new();
    for (device, record) in records {
        for evidence in record.evidence {
            if let Some(capture) = evidence.capture {
                let digest = capture.digest;
                let length = capture.length;
                if let Some(prior) = captures.insert(capture.logical_name, capture)
                    && (prior.digest != digest || prior.length != length)
                {
                    return Err(immutable::Error::Integrity.into());
                }
            }
        }
        ranges.insert(device.clone(), record.manifest.tables.clone());
        devices.insert(device, record.manifest);
    }
    let snapshot = Snapshot { manifest, devices };
    let source = Arc::new(Source {
        store,
        graph,
        access,
        cycle,
        captures,
        ranges,
        failure: Mutex::default(),
    });
    let estate = estate::build(source.as_ref(), &snapshot);
    if let Some(error) = *source.failure.lock().unwrap_or_else(|e| e.into_inner()) {
        return Err(error);
    }
    let estate = estate.map_err(|_| LoadError::Read(immutable::Error::Integrity))?;
    source.access.check()?;
    let loaded = super::loaded(
        Ok(estate),
        Reader::pinned(source.clone()),
        snapshot,
        &[],
        None,
    );
    source.access.check()?;
    loaded.map_err(|_| LoadError::Compilation)
}
