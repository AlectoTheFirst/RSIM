//! A live scan proves which generations and provider versions a verified graph
//! still needs. Retained and offline records remain separate obligations.
use super::{Result, invalid};
use crate::{
    custody::{Dependency, Inventory, KeyRef, Medium, Purpose},
    security::{Digest, Fault, InstanceId},
};
use rsim_store::{
    codec::Scope,
    immutable::{Access, StagedGraph, Store},
};
use std::collections::{BTreeMap, BTreeSet};

pub struct Dependencies {
    roots: BTreeMap<([u8; 32], u64), KeyRef>,
    generations: BTreeMap<[u8; 32], KeyRef>,
    uses: BTreeMap<([u8; 32], u64), BTreeSet<Dependency>>,
}

impl Dependencies {
    /// Resolve authenticated registry entries against an independent allowlist.
    /// No identifier in the graph selects a provider or adds a new root.
    pub fn scan(
        store: &Store,
        graph: &StagedGraph,
        access: &impl Access,
        allowed: &[KeyRef],
    ) -> Result<Self> {
        Self::scan_with(store, graph, access, allowed, None)
    }

    /// The bootstrap generation ID in a wrap is distinct from the versioned
    /// KEK ID. Resolve the former through the pinned runtime manifest.
    pub fn from_manifest(
        store: &Store,
        graph: &StagedGraph,
        access: &impl Access,
        manifest: &crate::runtime::Manifest,
    ) -> Result<Self> {
        if manifest.trust() != *graph.trust() {
            return Err(Fault::Integrity);
        }
        let keys = manifest.roots().all().map(|pin| pin.key);
        let mut report = Self::scan_with(store, graph, access, &keys, Some(manifest))?;
        let roots = manifest.roots();
        for (key, object) in [
            (roots.registry.key, manifest.registry.envelope),
            (roots.index.key, manifest.index.envelope),
            (roots.naming.key, graph.descriptor().digest()),
        ] {
            report.note(
                key,
                Dependency {
                    medium: Medium::Live,
                    object,
                },
            )?;
        }
        Ok(report)
    }
    fn scan_with(
        store: &Store,
        graph: &StagedGraph,
        access: &impl Access,
        allowed: &[KeyRef],
        manifest: Option<&crate::runtime::Manifest>,
    ) -> Result<Self> {
        let mut roots = BTreeMap::new();
        for &key in allowed {
            if key.installation.0 != graph.trust().installation
                || key.id == [0; 32]
                || key.version == 0
                || key.recipient == InstanceId([0; 16])
                || roots.insert((key.id, key.version), key).is_some()
            {
                return Err(Fault::Integrity);
            }
        }
        let mut report = Self {
            roots,
            generations: BTreeMap::new(),
            uses: BTreeMap::new(),
        };
        for wrapped in store.registry_entries(graph, access).map_err(invalid)? {
            let key = report
                .roots
                .get(&(wrapped.key_id, wrapped.key_version))
                .copied()
                .ok_or(Fault::MissingVersion)?;
            if key.purpose != Purpose::Store
                || key.recipient.0 != wrapped.recipient
                || report.generations.insert(wrapped.generation, key).is_some()
            {
                return Err(Fault::Integrity);
            }
            report.note(
                key,
                Dependency {
                    medium: Medium::Live,
                    object: wrapped.generation,
                },
            )?;
        }
        for r in graph.references() {
            let (scope, id) = store.wrap_owner(graph, access, r).map_err(invalid)?;
            let key = match scope {
                Scope::Generation => *report.generations.get(&id).ok_or(Fault::MissingVersion)?,
                Scope::RegistryBootstrap | Scope::IndexBootstrap => {
                    let purpose = if scope == Scope::RegistryBootstrap {
                        Purpose::RegistryBootstrap
                    } else {
                        Purpose::IndexBootstrap
                    };
                    let mut matching = report.roots.values().filter(|k| {
                        k.purpose == purpose
                            && match manifest {
                                Some(m) if purpose == Purpose::RegistryBootstrap => {
                                    id == m.registry.id && **k == m.roots().registry.key
                                }
                                Some(m) => id == m.index.id && **k == m.roots().index.key,
                                None => k.id == id,
                            }
                    });
                    let root = *matching.next().ok_or(Fault::MissingVersion)?;
                    if matching.next().is_some() {
                        return Err(Fault::Integrity);
                    }
                    root
                }
                Scope::Backup => return Err(Fault::Integrity),
            };
            report.note(
                key,
                Dependency {
                    medium: Medium::Live,
                    object: r.object,
                },
            )?;
        }
        access.check().map_err(invalid)?;
        Ok(report)
    }

    pub fn keys(&self) -> impl Iterator<Item = KeyRef> + '_ {
        self.roots.values().copied()
    }

    pub fn note(&mut self, key: KeyRef, dependency: Dependency) -> Result<()> {
        let id = (key.id, key.version);
        if self.roots.get(&id) != Some(&key) || dependency.object == [0; 32] {
            return Err(Fault::Integrity);
        }
        self.uses.entry(id).or_default().insert(dependency);
        Ok(())
    }

    /// Merge separately authenticated pin, escrow, replica and retention records.
    /// A scan never removes dependencies reported by another inventory.
    pub fn include(&mut self, inventory: &Inventory) -> Result<()> {
        for (&idx, &key) in &self.roots {
            let uses = inventory.dependencies(key).map_err(super::provider_fault)?;
            self.uses.entry(idx).or_default().extend(uses.copied());
        }
        Ok(())
    }

    pub fn dependencies(&self, key: KeyRef) -> Result<impl Iterator<Item = &Dependency>> {
        let id = (key.id, key.version);
        if self.roots.get(&id) != Some(&key) {
            return Err(Fault::MissingVersion);
        }
        Ok(self.uses.get(&id).into_iter().flatten())
    }

    pub fn requires_generation(&self, generation: Digest) -> bool {
        self.generations.contains_key(&generation.0)
    }

    /// A zero result is necessary for last-copy removal. The independent
    /// restore and explicit destruction decision are still required.
    pub fn require_empty(&self, key: KeyRef) -> Result<()> {
        if self.dependencies(key)?.next().is_some() {
            return Err(Fault::Forbidden);
        }
        Ok(())
    }
}
