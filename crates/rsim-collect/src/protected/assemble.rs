use super::*;
use crate::classify::{Naming, classify_named};
use rsim_store::{Format, SectionEntry, StoreError};
use zeroize::Zeroizing;

struct Names<'a>(&'a Digest);
impl Naming for Names<'_> {
    fn hash(&self, bytes: &[u8]) -> Hash {
        Hash(*blake3::keyed_hash(self.0, bytes).as_bytes())
    }
    fn change(&self, spec: &SectionSpec, bytes: &[u8]) -> std::result::Result<Hash, StoreError> {
        let stripped = rsim_store::strip_volatile(spec.format, bytes, spec.volatile)?;
        if spec.keep.is_empty() || spec.format != Format::Json {
            return Ok(self.hash(&stripped));
        }
        let value = rsim_store::keep_only(&serde_json::from_slice(&stripped)?, spec.keep);
        Ok(self.hash(&rsim_store::canonical(
            Format::Json,
            &serde_json::to_vec(&value)?,
        )?))
    }
}

pub struct Config {
    pub generation: Digest,
    pub index: Digest,
    pub recovery_epoch: u64,
    pub writer_epoch: u64,
    pub inventory_version: u64,
    pub time_ms: u64,
    pub history_days: u32,
    pub max_capture_bytes: usize,
    pub rows_per_part: usize,
    pub rules: Rules,
}

pub struct Assembly<'a, A> {
    store: &'a Store,
    parent: &'a StagedGraph,
    access: &'a A,
    config: Config,
    policy: &'a Policy,
    snapshot: Snapshot,
    previous: BTreeMap<String, Observation>,
    devices: BTreeMap<String, Reference>,
    tables: BTreeMap<Digest, Reference>,
    pages: BTreeMap<String, Writer<'a, immutable::TableStage<'a, A>>>,
    captures: BTreeMap<Hash, codec::Capture>,
    last: Option<String>,
    changed: bool,
}

fn duplicate(c: &codec::Capture) -> codec::Capture {
    codec::Capture {
        length: c.length,
        digest: c.digest,
        logical_name: c.logical_name,
        parts: c
            .parts
            .iter()
            .map(|p| CapturePart {
                first_byte: p.first_byte,
                reference: p.reference,
            })
            .collect(),
    }
}

impl<'a, A: Access> Assembly<'a, A> {
    pub fn new(
        store: &'a Store,
        parent: &'a StagedGraph,
        access: &'a A,
        policy: &'a Policy,
        config: Config,
    ) -> Result<Self> {
        access.check().map_err(storage)?;
        rsim_inventory::Collection {
            history_days: config.history_days,
        }
        .check()
        .map_err(integrity)?;
        let prior = parent.descriptor().record();
        if config.generation == config.index
            || config.writer_epoch < prior.writer_epoch
            || config.recovery_epoch != prior.recovery_epoch
            || config.max_capture_bytes == 0
            || config.inventory_version < prior.inventory_version
            || config.rows_per_part == 0
            || config.rows_per_part > 65536
            || config.rules.classifier == [0; 32]
            || config.rules.extractor == [0; 32]
        {
            return Err(Fault::Integrity);
        }
        let (cycle, previous) = match prior.snapshot {
            None => (0, BTreeMap::new()),
            Some(last) => {
                if last.time_ms / 1000 >= config.time_ms / 1000 {
                    return Err(Fault::Integrity);
                }
                (
                    last.cycle.checked_add(1).ok_or(Fault::Oversize)?,
                    store
                        .observations(parent, access, last.cycle)
                        .map_err(storage)?,
                )
            }
        };
        let snapshot = Snapshot {
            cycle,
            time_ms: config.time_ms,
            inventory_version: config.inventory_version,
            checkpoint: cycle.is_multiple_of(rsim_store::CHECKPOINT_INTERVAL),
        };
        let mut captures = BTreeMap::new();
        for observation in previous.values() {
            for ev in &observation.evidence {
                if let Some(c) = &ev.capture {
                    captures
                        .entry(c.logical_name)
                        .or_insert_with(|| duplicate(c));
                }
            }
        }
        Ok(Self {
            store,
            parent,
            access,
            policy,
            snapshot,
            previous,
            captures,
            devices: BTreeMap::new(),
            pages: BTreeMap::new(),
            tables: BTreeMap::new(),
            last: None,
            changed: config.inventory_version != prior.inventory_version,
            config,
        })
    }

    fn seal(&self, purpose: Purpose, bytes: &[u8]) -> Result<Reference> {
        self.access.check().map_err(storage)?;
        let (scope, id) = if purpose == Purpose::IndexPage {
            (Scope::IndexBootstrap, self.config.index)
        } else {
            (Scope::Generation, self.config.generation)
        };
        let key = self.access.generation(scope, id).map_err(storage)?;
        self.access.check().map_err(storage)?;
        let encrypted = key.seal(purpose, bytes).map_err(integrity)?;
        self.access.check().map_err(storage)?;
        self.store.put(&encrypted).map_err(storage)?;
        self.access.check().map_err(storage)?;
        Ok(encrypted.reference)
    }

    fn capture(&mut self, hash: Hash, bytes: &[u8]) -> Result<()> {
        if bytes.len() > self.config.max_capture_bytes {
            return Err(Fault::Oversize);
        }
        let digest = sha256(bytes);
        if let Some(original) = self.captures.get(&hash) {
            if original.digest != digest || original.length != bytes.len() as u64 {
                return Err(Fault::Integrity);
            }
            return Ok(());
        }
        let mut parts = Vec::new();
        for i in 0..bytes.len().div_ceil(codec::MAX_PLAINTEXT).max(1) {
            if i >= 4096 {
                return Err(Fault::Oversize);
            }
            let start = i * codec::MAX_PLAINTEXT;
            let end = (start + codec::MAX_PLAINTEXT).min(bytes.len());
            parts.push(CapturePart {
                first_byte: start as u64,
                reference: self.seal(Purpose::RawSection, &bytes[start..end])?,
            });
        }
        self.captures.insert(
            hash,
            codec::Capture {
                length: bytes.len() as u64,
                digest,
                logical_name: hash,
                parts,
            },
        );
        Ok(())
    }

    fn index(&self, mut entries: Vec<IndexEntry>) -> Result<Reference> {
        entries.sort_by_key(|e| e.name);
        let mut level = 0;
        loop {
            if entries.len() <= 4096 {
                return self.seal(
                    Purpose::IndexPage,
                    &IndexPage { level, entries }.encode().map_err(integrity)?,
                );
            }
            let mut next = Vec::new();
            let mut iter = entries.into_iter();
            loop {
                let page: Vec<_> = iter.by_ref().take(4096).collect();
                if page.is_empty() {
                    break;
                }
                let name = page[0].name;
                let reference = self.seal(
                    Purpose::IndexPage,
                    &IndexPage {
                        level,
                        entries: page,
                    }
                    .encode()
                    .map_err(integrity)?,
                )?;
                next.push(IndexEntry { name, reference });
            }
            level = level.checked_add(1).ok_or(Fault::Oversize)?;
            entries = next;
        }
    }

    fn table(
        &mut self,
        name: &str,
        device: &str,
        sections: &[SectionEntry],
        groups: Vec<(usize, Vec<rsim_store::Row>)>,
    ) -> Result<TableRef> {
        let table = rsim_store::table(name).ok_or(Fault::Integrity)?;
        let writer = match self.pages.entry(name.to_owned()) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                let (memory, decoder) = self.access.table_reader().map_err(storage)?;
                let stage = self.store.table_stage(self.access, self.config.generation);
                let writer = Writer::packed(
                    memory,
                    decoder,
                    stage,
                    table,
                    self.snapshot.cycle,
                    table.version,
                    self.config.rows_per_part,
                )
                .map_err(table_error)?;
                e.insert(writer)
            }
        };
        let first_row = writer.rows().map_err(table_error)?;
        for (i, rows) in groups {
            let blob = sections
                .get(i)
                .and_then(|s| s.blob)
                .ok_or(Fault::Integrity)?;
            for (index, cells) in rows.iter().enumerate() {
                writer
                    .push(InputRow {
                        device,
                        blob,
                        index: index as u64,
                        cells,
                    })
                    .map_err(table_error)?;
            }
        }

        Ok(TableRef {
            cycle: self.snapshot.cycle,
            version: table.version,
            first_row,
            rows: writer
                .rows()
                .map_err(table_error)?
                .checked_sub(first_row)
                .ok_or(Fault::Integrity)?,
        })
    }

    fn retain_pages(&mut self, manifest: &DeviceManifest) -> Result<()> {
        for (name, range) in &manifest.tables {
            if range.cycle != self.snapshot.cycle {
                let r = self
                    .parent
                    .table_reference(range.cycle, name)
                    .ok_or(Fault::Integrity)?;
                self.tables.insert(table_key(name, range.cycle), r);
            }
        }
        Ok(())
    }

    /// The caller processes a device at a time in canonical inventory order.
    /// On any error the entire candidate is discarded.
    pub(crate) fn apply(&mut self, device: &Device, read: Option<(Capture, bool)>) -> Result<()> {
        self.access.check().map_err(storage)?;
        if self.last.as_ref().is_some_and(|id| id >= &device.id) {
            return Err(Fault::Integrity);
        }
        self.last = Some(device.id.clone());
        let prior = self.previous.remove(&device.id);
        let prior = prior.filter(|o| o.manifest.vendor == device.vendor.name());
        let naming = self.access.naming_key().map_err(storage)?;
        let approval = self.policy.for_device(device)?;
        let trust = self.policy.digest();
        let site = device.vendor.ssh().then(|| device.site.clone()).flatten();
        let mut current = if let Some((capture, forced)) = read {
            if &capture.device != device
                || capture
                    .sections
                    .iter()
                    .filter_map(|s| s.result.as_ref().ok())
                    .try_fold(0usize, |n, b| n.checked_add(b.len()))
                    .is_none_or(|n| n > self.config.max_capture_bytes)
            {
                return Err(Fault::Integrity);
            }
            let specs: Vec<_> = capture
                .sections
                .iter()
                .map(|s| self.config.rules.section(device, &s.spec))
                .collect();
            let old_rules = |i: usize| {
                let old = prior.as_ref()?;
                let name = capture.sections[i].spec.name;
                let at = old.manifest.sections.iter().position(|s| s.name == name)?;
                old.evidence.get(at)
            };
            let revised =
                |i: usize| old_rules(i).is_some_and(|ev| (ev.classifier, ev.extractor) != specs[i]);
            let old = |h: &Hash| {
                let c = self.captures.get(h).ok_or(Fault::Integrity)?;
                let data = self
                    .store
                    .capture(self.parent, self.access, c, self.config.max_capture_bytes)
                    .map_err(storage)?;
                Ok::<_, Fault>(Some(data.to_vec()))
            };
            let classified = classify_named(
                &Names(naming),
                &capture,
                prior.as_ref().map(|o| &o.manifest),
                forced,
                &old,
                &revised,
            )?;
            for (i, data) in classified.blobs {
                let hash = classified.sections[i].blob.ok_or(Fault::Integrity)?;
                self.capture(hash, &Zeroizing::new(data))?;
            }
            let mut evidence = Vec::new();
            for (i, entry) in classified.sections.iter().enumerate() {
                let (classifier, extractor) = if matches!(entry.status, SectionStatus::Old { .. }) {
                    let old = old_rules(i).ok_or(Fault::Integrity)?;
                    (old.classifier, old.extractor)
                } else {
                    specs[i]
                };
                let capture = entry
                    .blob
                    .map(|name| {
                        self.captures
                            .get(&name)
                            .map(duplicate)
                            .ok_or(Fault::Integrity)
                    })
                    .transpose()?;
                evidence.push(SectionEvidence {
                    classifier,
                    extractor,
                    capture,
                });
            }
            let mut tables = prior
                .as_ref()
                .map(|o| o.manifest.tables.clone())
                .unwrap_or_default();
            for (name, groups) in classified.tables {
                let range = self.table(&name, &device.id, &classified.sections, groups)?;
                tables.insert(name, range);
            }
            let address = if classified.failed {
                prior
                    .as_ref()
                    .and_then(|o| o.manifest.management_address.clone())
            } else {
                Some(device.address.clone())
            };
            Observation {
                manifest: DeviceManifest {
                    device: device.id.clone(),
                    vendor: device.vendor.name().into(),
                    collected_at: classified.collected_at,
                    sections: classified.sections,
                    tables,
                    management_address: address,
                    ssh_host_key: approval.host_key.clone(),
                    other_names: approval.aliases.clone(),
                    ha: approval.ha,
                    capture_bgp: device.vendor.ssh().then_some(device.capture_bgp),
                },
                trust_revision: self.policy.revision,
                trust_digest: trust,
                site,
                evidence,
            }
        } else {
            let Some(mut old) = prior else {
                return Ok(());
            };
            let changed = old.manifest.other_names != approval.aliases
                || old.manifest.ha != approval.ha
                || old.site != site;
            if !changed {
                self.retain_pages(&old.manifest)?;
                let previous = self
                    .parent
                    .device_reference(self.snapshot.cycle - 1, &device.id)
                    .ok_or(Fault::Integrity)?;
                self.devices.insert(device.id.clone(), previous);
                return Ok(());
            }
            old.manifest.other_names = approval.aliases.clone();
            old.manifest.ha = approval.ha;
            old.site = site;
            self.retain_pages(&old.manifest)?;
            let reference = self.seal(
                Purpose::DeviceManifest,
                &Zeroizing::new(old.encode().map_err(integrity)?),
            )?;
            self.devices.insert(device.id.clone(), reference);
            self.changed = true;
            return Ok(());
        };
        self.retain_pages(&current.manifest)?;
        let reference = if let Some(old) = prior.as_ref()
            && !current.manifest.differs(&old.manifest)
            && current.site == old.site
            && current.trust_digest == old.trust_digest
            && current.trust_revision == old.trust_revision
        {
            current.manifest.collected_at = old.manifest.collected_at;
            if current.logical_name(naming).map_err(integrity)?
                == old.logical_name(naming).map_err(integrity)?
            {
                self.parent
                    .device_reference(self.snapshot.cycle - 1, &device.id)
                    .ok_or(Fault::Integrity)?
            } else {
                self.changed = true;
                self.seal(
                    Purpose::DeviceManifest,
                    &Zeroizing::new(current.encode().map_err(integrity)?),
                )?
            }
        } else {
            self.changed = true;
            self.seal(
                Purpose::DeviceManifest,
                &Zeroizing::new(current.encode().map_err(integrity)?),
            )?
        };
        self.devices.insert(device.id.clone(), reference);
        Ok(())
    }

    fn snapshot_entry(&self, snapshot: Snapshot, links: SnapshotGraph) -> Result<IndexEntry> {
        let purpose = if snapshot.checkpoint {
            Purpose::Checkpoint
        } else {
            Purpose::SnapshotManifest
        };
        Ok(IndexEntry {
            name: snapshot_key(snapshot),
            reference: self.seal(
                purpose,
                &links.encode(&snapshot.manifest()).map_err(integrity)?,
            )?,
        })
    }

    fn retained_history(&self) -> Result<Vec<IndexEntry>> {
        let cutoff = self
            .snapshot
            .time_ms
            .saturating_sub(u64::from(self.config.history_days) * 86_400_000);
        let mut history: Vec<IndexEntry> = Vec::new();
        let mut relink = false;
        for &(mut snapshot, reference) in
            self.parent.snapshots().filter(|(s, _)| s.time_ms >= cutoff)
        {
            // Each snapshot indexes the full device and table sets. Only the
            // parent links through the next checkpoint need new manifests.
            if snapshot.checkpoint {
                relink = false;
            } else if history.is_empty() {
                relink = true;
            }
            if relink {
                let bytes = self
                    .store
                    .read(self.parent, self.access, &reference, codec::MAX_PLAINTEXT)
                    .map_err(storage)?;
                let mut links =
                    SnapshotGraph::decode(&bytes, &snapshot.manifest()).map_err(integrity)?;
                snapshot.checkpoint = history.is_empty();
                links.parent = history.last().map(|entry| entry.reference);
                history.push(self.snapshot_entry(snapshot, links)?);
            } else {
                history.push(IndexEntry {
                    name: snapshot_key(snapshot),
                    reference,
                });
            }
        }
        Ok(history)
    }

    pub(crate) fn finish(
        mut self,
        sign: impl FnOnce(&[u8]) -> codec::Result<[u8; 64]>,
    ) -> Result<Option<StagedGraph>> {
        self.access.check().map_err(storage)?;
        if !self.changed && self.previous.is_empty() {
            return Ok(None);
        }
        let naming = self.access.naming_key().map_err(storage)?;
        let devices = self.index(
            self.devices
                .iter()
                .map(|(id, r)| IndexEntry {
                    name: device_key(naming, id),
                    reference: *r,
                })
                .collect(),
        )?;
        for (_, writer) in std::mem::take(&mut self.pages) {
            let staged = writer.finish().map_err(table_error)?;
            let page = staged.page();
            let reference = self.seal(Purpose::TablePart, &page.encode().map_err(integrity)?)?;
            self.tables
                .insert(table_key(&page.table, page.cycle), reference);
        }
        let tables = self.index(
            self.tables
                .iter()
                .map(|(name, r)| IndexEntry {
                    name: *name,
                    reference: *r,
                })
                .collect(),
        )?;
        let mut history = self.retained_history()?;
        self.snapshot.checkpoint |= history.is_empty();
        let graph = SnapshotGraph {
            devices,
            tables,
            parent: if self.snapshot.checkpoint {
                None
            } else {
                Some(history.last().ok_or(Fault::Integrity)?.reference)
            },
        };
        history.push(self.snapshot_entry(self.snapshot, graph)?);
        let index = self.index(history)?;
        let parent = self.parent.descriptor();
        let descriptor = Descriptor {
            recovery_epoch: self.config.recovery_epoch,
            writer_epoch: self.config.writer_epoch,
            inventory_version: self.config.inventory_version,
            counter: parent
                .record()
                .counter
                .checked_add(1)
                .ok_or(Fault::Oversize)?,
            parent: Some(parent.digest()),
            snapshot: Some(self.snapshot),
            index,
            ..*parent.record()
        };
        descriptor.check_parent(parent).map_err(integrity)?;
        self.access.check().map_err(storage)?;
        let signed = descriptor.sign(sign).map_err(integrity)?;
        self.access.check().map_err(storage)?;
        let digest = self.store.put_descriptor(&signed).map_err(storage)?;
        let staged = self
            .store
            .verify(self.parent.trust(), self.access, descriptor.counter, digest)
            .map_err(storage)?;
        staged.check_parent(self.parent).map_err(storage)?;
        Ok(Some(staged))
    }
}
