//! Import into a new, empty registry. There is deliberately no publication
//! procedure here. The owner must approve a separately verified cutover.
pub mod incident;
mod tables;

use crate::{
    Failure::*,
    Result,
    journal::Journal,
    legacy::{self, Evidence, History},
    require,
};
use rsim_store::{
    Hash as Id, Store as SourceStore,
    codec::{
        self, Capture, CapturePart, Descriptor, Digest, IndexEntry, IndexPage, Observation,
        Purpose, Reference, Scope, SectionEvidence, Snapshot, SnapshotGraph, device_key, sha256,
    },
    immutable::{Access, StagedGraph, Store, snapshot_key, table_key},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Physical {
    purpose: u8,
    object: Id,
    length: u64,
    digest: Id,
    wrap_version: u64,
    wrap_digest: Id,
}
impl From<Reference> for Physical {
    fn from(r: Reference) -> Self {
        Self {
            purpose: r.purpose as u8,
            object: Id(r.object),
            length: r.length,
            digest: Id(r.digest),
            wrap_version: r.wrap_version,
            wrap_digest: Id(r.wrap_digest),
        }
    }
}
impl Physical {
    fn verify(&self, out: &Target<'_, impl Access>, purpose: Purpose) -> Result<Reference> {
        require(self.purpose == purpose as u8, crate::Failure::Journal)?;
        let r = Reference {
            purpose,
            object: self.object.0,
            length: self.length,
            digest: self.digest.0,
            wrap_version: self.wrap_version,
            wrap_digest: self.wrap_digest.0,
        };
        out.check(&r)?;
        Ok(r)
    }
}

pub struct Target<'a, A> {
    pub store: &'a Store,
    pub access: &'a A,
    pub initial: &'a StagedGraph,
    pub generation: Digest,
    pub index: Digest,
    pub journal: &'a Journal,
}

impl<A: Access> Target<'_, A> {
    fn check(&self, r: &Reference) -> Result<()> {
        self.store
            .verify_staged(self.access, r)
            .map_err(|_| Integrity)
    }

    fn seal(&self, purpose: Purpose, plain: &[u8]) -> Result<Reference> {
        self.seal_at(purpose, plain, &[])
    }

    fn seal_at(&self, purpose: Purpose, plain: &[u8], position: &[u8]) -> Result<Reference> {
        self.access.check().map_err(|_| Admission)?;
        let label = [
            b"sealed\0".as_slice(),
            &[purpose as u8],
            &sha256(plain),
            position,
        ]
        .concat();
        if let Some(record) = self.journal.get::<Physical>(&label)? {
            return record.verify(self, purpose);
        }
        let (scope, id) = if purpose == Purpose::IndexPage {
            (Scope::IndexBootstrap, self.index)
        } else {
            (Scope::Generation, self.generation)
        };
        let key = self.access.generation(scope, id).map_err(|_| Destination)?;
        let encrypted = key.seal(purpose, plain).map_err(|_| Budget)?;
        self.access.check().map_err(|_| Admission)?;
        self.store.put(&encrypted).map_err(|_| Destination)?;
        self.check(&encrypted.reference)?;
        self.journal
            .put(&label, &Physical::from(encrypted.reference))?;
        Ok(encrypted.reference)
    }

    fn index(&self, mut entries: Vec<IndexEntry>) -> Result<Reference> {
        entries.sort_by_key(|e| e.name);
        require(entries.windows(2).all(|p| p[0].name < p[1].name), Integrity)?;
        let mut level = 0u8;
        loop {
            if entries.len() <= 4096 {
                return self.seal(
                    Purpose::IndexPage,
                    &IndexPage { entries, level }
                        .encode()
                        .map_err(|_| Integrity)?,
                );
            }
            let mut next = Vec::new();
            let mut iter = entries.into_iter();
            loop {
                let entries: Vec<_> = iter.by_ref().take(4096).collect();
                if entries.is_empty() {
                    break;
                }
                let name = entries[0].name;
                let data = IndexPage { entries, level }
                    .encode()
                    .map_err(|_| Integrity)?;
                next.push(IndexEntry {
                    name,
                    reference: self.seal(Purpose::IndexPage, &data)?,
                });
            }
            level = level.checked_add(1).ok_or(Budget)?;
            entries = next;
        }
    }

    fn raw(
        &self,
        load: impl Fn(&Id) -> Result<Zeroizing<Vec<u8>>>,
        verify_change: impl Fn(&legacy::Rule, &[u8]) -> Result<Id>,
        plan: &Evidence,
        history: &History,
    ) -> Result<BTreeMap<Id, Rekeyed>> {
        let mut translated = BTreeMap::new();
        let naming = self.access.naming_key().map_err(|_| Admission)?;
        for (&old, rules) in &history.uses {
            self.access.check().map_err(|_| Admission)?;
            let label = [b"capture\0".as_slice(), &old.0].concat();
            let completed = if let Some(done) = self.journal.get::<Rekeyed>(&label)? {
                let capture = done.capture()?;
                for part in &capture.parts {
                    self.check(&part.reference)?;
                }
                require(
                    done.changes.keys().eq(rules.keys()),
                    crate::Failure::Journal,
                )?;
                done
            } else {
                let plain = load(&old)?;
                let name = Id(*blake3::keyed_hash(naming, &plain).as_bytes());
                require(old != name, Destination)?;
                let mut changes = BTreeMap::new();
                for (&revision, expected) in rules {
                    let rule = plan.rules.get(&revision).ok_or(Rules)?;
                    let change = if let Some(previous) = expected {
                        require(verify_change(rule, &plain)? == *previous, Rules)?;
                        Some(rule.new_change(naming, &plain)?)
                    } else {
                        None
                    };
                    changes.insert(revision, change);
                }
                let mut parts = Vec::new();
                for i in 0..plain.len().div_ceil(codec::MAX_PLAINTEXT).max(1) {
                    let start = i * codec::MAX_PLAINTEXT;
                    let end = (start + codec::MAX_PLAINTEXT).min(plain.len());
                    parts.push(CapturePart {
                        first_byte: start as u64,
                        reference: self.seal_at(
                            Purpose::RawSection,
                            &plain[start..end],
                            &(i as u64).to_be_bytes(),
                        )?,
                    });
                }
                let capture = Capture {
                    logical_name: name,
                    parts,
                    length: plain.len() as u64,
                    digest: sha256(&plain),
                };
                let done = Rekeyed {
                    new: name,
                    changes,
                    encoded: capture.encode().map_err(|_| Integrity)?,
                };
                self.journal.put(&label, &done)?;
                done
            };
            translated.insert(old, completed);
        }
        Ok(translated)
    }
}

#[derive(Serialize, Deserialize)]
struct Rekeyed {
    new: Id,
    changes: BTreeMap<Id, Option<Id>>,
    encoded: Vec<u8>,
}
impl Rekeyed {
    fn capture(&self) -> Result<Capture> {
        let c =
            Capture::decode(&self.encoded, self.encoded.len() * 3 + 4096).map_err(|_| Integrity)?;
        require(c.logical_name == self.new, Integrity)?;
        Ok(c)
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct Section {
    pub old: Id,
    pub new: Id,
    pub old_change: Option<Id>,
    pub new_change: Option<Id>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct Device {
    pub old: Id,
    pub new: Id,
    pub sections: BTreeMap<String, Section>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct Mappings {
    pub cycle: u64,
    pub time_ms: u64,
    pub devices: BTreeMap<String, Device>,
    pub removed: BTreeSet<String>,
    pub sites: BTreeMap<String, String>,
    pub inventory_version: Option<u64>,
    pub schemas: BTreeMap<String, u32>,
}

fn mapping(cycle: u64) -> Vec<u8> {
    [b"cycle\0".as_slice(), &cycle.to_be_bytes()].concat()
}

pub fn mappings(journal: &Journal, cycle: u64) -> Result<Mappings> {
    let map = journal
        .get::<Mappings>(&mapping(cycle))?
        .ok_or(Provenance)?;
    require(map.cycle == cycle, Integrity)?;
    Ok(map)
}

struct Converted<'a> {
    plan: &'a Evidence,
    history: &'a History,
    captures: BTreeMap<Id, Rekeyed>,
    tables: tables::Tables,
}

impl Converted<'_> {
    fn device(
        &self,
        old: Id,
        site: Option<String>,
        naming: &Digest,
    ) -> Result<(Device, Observation)> {
        let mut manifest = self.history.devices.get(&old).ok_or(Integrity)?.clone();
        let approval = self.plan.manifests.get(&old).ok_or(Provenance)?;
        let mut evidence = Vec::new();
        let mut sections = BTreeMap::new();
        for section in &mut manifest.sections {
            let rule_id = approval.sections.get(&section.name).ok_or(Rules)?;
            let rule = self.plan.rules.get(rule_id).ok_or(Rules)?;
            let capture = if let Some(id) = section.blob {
                let entry = self.captures.get(&id).ok_or(Integrity)?;
                let old_change = section.change_hash;
                if old_change.is_some() {
                    section.change_hash =
                        Some(entry.changes.get(rule_id).copied().flatten().ok_or(Rules)?);
                }
                section.blob = Some(entry.new);
                sections.insert(
                    section.name.clone(),
                    Section {
                        old: id,
                        new: entry.new,
                        old_change,
                        new_change: section.change_hash,
                    },
                );
                Some(entry.capture()?)
            } else {
                None
            };
            evidence.push(SectionEvidence {
                classifier: rule.classifier.0,
                extractor: rule.extractor.0,
                capture,
            });
        }
        for (name, range) in &mut manifest.tables {
            self.tables.translate(&manifest.device, name, range)?;
        }
        let obs = Observation {
            manifest,
            site,
            trust_revision: approval.trust_revision,
            trust_digest: approval.trust_receipt.0,
            evidence,
        };
        let new = obs.logical_name(naming).map_err(|_| Integrity)?;
        Ok((Device { old, new, sections }, obs))
    }

    fn graph(&self, out: &Target<'_, impl Access>) -> Result<Descriptor> {
        let naming = out.access.naming_key().map_err(|_| Admission)?;
        let mut snapshots = Vec::<IndexEntry>::new();
        let mut last = None;
        for cycle in &self.history.cycles {
            let m = &cycle.manifest;
            let mut devices = Vec::new();
            let mut pages = BTreeMap::new();
            let mut identities = BTreeMap::new();
            for (name, &previous) in &cycle.devices {
                let (mapped, obs) = self.device(previous, m.sites.get(name).cloned(), naming)?;
                for (table, r) in &obs.manifest.tables {
                    let page = self.tables.reference(table, r.cycle)?;
                    pages.insert(table_key(table, r.cycle), page);
                }
                let data = Zeroizing::new(obs.encode().map_err(|_| Integrity)?);
                let reference = out.seal(Purpose::DeviceManifest, &data)?;
                devices.push(IndexEntry {
                    name: device_key(naming, name),
                    reference,
                });
                identities.insert(name.clone(), mapped);
            }
            let mapped = Mappings {
                cycle: m.cycle,
                time_ms: m.time,
                devices: identities,
                removed: m.removed.clone(),
                sites: m.sites.clone(),
                inventory_version: m.inventory_version,
                schemas: m.schemas.clone(),
            };
            let label = mapping(m.cycle);
            match out.journal.get::<Mappings>(&label)? {
                Some(previous) => require(mapped == previous, crate::Failure::Journal)?,
                None => out.journal.put(&label, &mapped)?,
            }
            let inventory_version = m.inventory_version.unwrap_or_default();
            let s = Snapshot {
                cycle: m.cycle,
                time_ms: m.time,
                inventory_version,
                checkpoint: m.checkpoint,
            };
            let graph = SnapshotGraph {
                devices: out.index(devices)?,
                tables: out.index(
                    pages
                        .into_iter()
                        .map(|(name, reference)| IndexEntry { name, reference })
                        .collect(),
                )?,
                parent: if s.checkpoint {
                    None
                } else {
                    Some(snapshots.last().ok_or(Integrity)?.reference)
                },
            };
            let purpose = if s.checkpoint {
                Purpose::Checkpoint
            } else {
                Purpose::SnapshotManifest
            };
            let reference = out.seal(purpose, &graph.encode(m).map_err(|_| Integrity)?)?;
            snapshots.push(IndexEntry {
                name: snapshot_key(s),
                reference,
            });
            last = Some(s);
        }
        let initial = out.initial.descriptor();
        let head = last.ok_or(Provenance)?;
        Ok(Descriptor {
            counter: 1,
            parent: Some(initial.digest()),
            snapshot: Some(head),
            inventory_version: head.inventory_version,
            index: out.index(snapshots)?,
            ..*initial.record()
        })
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct Report {
    pub graph: Id,
    pub source: Id,
    pub evidence: Id,
    pub snapshots: usize,
    pub blobs: usize,
    pub rows: u64,
    pub excluded: BTreeSet<u64>,
    pub requires_collection: bool,
}

pub fn convert<A: Access>(
    plan: &Evidence,
    source: &SourceStore,
    out: &Target<'_, A>,
    sign: impl FnOnce(&Descriptor) -> Result<Vec<u8>>,
) -> Result<Report> {
    let first = out.initial.descriptor();
    plan.validate(out.initial.trust().installation, first.digest())?;
    require(
        first.record().counter == 0
            && first.record().snapshot.is_none()
            && out.initial.snapshots().next().is_none(),
        Destination,
    )?;
    let history = plan.inspect(source)?;
    let captures = out.raw(
        |id| Ok(Zeroizing::new(source.read_blob(id).map_err(|_| Integrity)?)),
        |rule, plain| rule.changed(source.keys(), plain),
        plan,
        &history,
    )?;
    finish(
        plan,
        history,
        captures,
        tables::Input::Legacy(source),
        source.dir(),
        out,
        sign,
    )
}

fn finish<A: Access>(
    plan: &Evidence,
    history: History,
    captures: BTreeMap<Id, Rekeyed>,
    input: tables::Input<'_, A>,
    root: &std::path::Path,
    out: &Target<'_, A>,
    sign: impl FnOnce(&Descriptor) -> Result<Vec<u8>>,
) -> Result<Report> {
    let tables = tables::build(out, input, &history, &captures)?;
    let data = Converted {
        plan,
        history: &history,
        captures,
        tables,
    };
    let descriptor = data.graph(out)?;
    require(legacy::inventory(root)? == plan.source, Provenance)?;
    let signed = sign(&descriptor)?;
    let digest = out
        .store
        .stage_import_descriptor(&signed)
        .map_err(|_| Destination)?;
    let graph = out
        .store
        .verify(out.initial.trust(), out.access, 1, digest)
        .map_err(|_| Integrity)?;
    require(
        *graph.descriptor().record() == descriptor
            && graph.snapshots().count() == history.cycles.len(),
        Integrity,
    )?;
    for cycle in &history.cycles {
        let c = cycle.manifest.cycle;
        let stored = out
            .store
            .observations(&graph, out.access, c)
            .map_err(|_| Integrity)?;
        let map = mappings(out.journal, c)?;
        require(stored.keys().eq(cycle.devices.keys()), Integrity)?;
        for (name, obs) in stored {
            let naming = out.access.naming_key().map_err(|_| Admission)?;
            require(
                obs.logical_name(naming).map_err(|_| Integrity)?
                    == map.devices.get(&name).ok_or(Integrity)?.new,
                Integrity,
            )?;
        }
    }
    let report = Report {
        graph: Id(digest),
        source: plan.source.digest,
        evidence: legacy::identity(plan)?,
        snapshots: history.cycles.len(),
        blobs: history.uses.len(),
        rows: data.tables.rows,
        requires_collection: !history.quarantined.is_empty(),
        excluded: history.quarantined,
    };
    match out.journal.get::<Report>(b"verified")? {
        Some(saved) => require(saved == report, crate::Failure::Journal)?,
        None => out.journal.put(b"verified", &report)?,
    }
    Ok(report)
}
