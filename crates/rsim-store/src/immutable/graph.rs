use super::*;
use crate::{
    SnapshotManifest, TableRef,
    codec::{Observation, device_key},
};

const MAX_DEPTH: usize = 32;

/// Ordered key for a snapshot in the encrypted history index.
pub fn snapshot_key(snapshot: Snapshot) -> Digest {
    let mut name = [0; 32];
    name[..8].copy_from_slice(&snapshot.cycle.to_be_bytes());
    name[8..16].copy_from_slice(&snapshot.time_ms.to_be_bytes());
    name[16..24].copy_from_slice(&snapshot.inventory_version.to_be_bytes());
    name[24] = u8::from(snapshot.checkpoint);
    name
}

fn snapshot_from_key(name: Digest) -> Result<Snapshot> {
    let snapshot = Snapshot {
        cycle: u64::from_be_bytes(name[..8].try_into().unwrap()),
        time_ms: u64::from_be_bytes(name[8..16].try_into().unwrap()),
        inventory_version: u64::from_be_bytes(name[16..24].try_into().unwrap()),
        checkpoint: name[24] == 1,
    };
    if snapshot_key(snapshot) != name
        || (snapshot.cycle.is_multiple_of(crate::CHECKPOINT_INTERVAL) && !snapshot.checkpoint)
    {
        return Err(Error::Integrity);
    }
    Ok(snapshot)
}

pub fn table_key(table: &str, cycle: u64) -> Digest {
    sha256(&[&cycle.to_be_bytes()[..], table.as_bytes()].concat())
}

impl Snapshot {
    /// The manifest fields shared by the snapshot index and its graph links.
    pub fn manifest(self) -> SnapshotManifest {
        SnapshotManifest {
            cycle: self.cycle,
            time: self.time_ms,
            inventory_version: Some(self.inventory_version),
            parent: if self.checkpoint {
                None
            } else {
                self.cycle.checked_sub(1)
            },
            checkpoint: self.checkpoint,
            devices: BTreeMap::new(),
            schemas: BTreeMap::new(),
            sites: BTreeMap::new(),
            removed: BTreeSet::new(),
        }
    }
}

impl Store {
    fn seal(
        &self,
        generation: &Generation<'_>,
        purpose: Purpose,
        bytes: &[u8],
    ) -> Result<Reference> {
        let sealed = generation.seal(purpose, bytes)?;
        self.put(&sealed)?;
        Ok(sealed.reference)
    }

    /// Build the first checkpoint of a collection with no devices.
    /// The caller signs its publication only after staging succeeds.
    pub fn stage_checkpoint(
        &self,
        snapshot: Snapshot,
        generation: &Generation<'_>,
        index: &Generation<'_>,
    ) -> Result<Reference> {
        if snapshot.cycle != 0 || !snapshot.checkpoint {
            return Err(Error::Integrity);
        }
        let empty = IndexPage {
            level: 0,
            entries: vec![],
        }
        .encode()?;
        let links = SnapshotGraph {
            devices: self.seal(index, Purpose::IndexPage, &empty)?,
            tables: self.seal(index, Purpose::IndexPage, &empty)?,
            parent: None,
        };
        let reference = self.seal(
            generation,
            Purpose::Checkpoint,
            &links.encode(&snapshot.manifest())?,
        )?;
        let root = IndexPage {
            level: 0,
            entries: vec![IndexEntry {
                name: snapshot_key(snapshot),
                reference,
            }],
        };
        self.seal(index, Purpose::IndexPage, &root.encode()?)
    }

    /// Authenticate only the public descriptor and registry for offline
    /// signing. Reading the payloads still requires a complete graph walk.
    pub fn signed_roots(
        &self,
        trust: &Trust,
        expected: (u64, u64),
        counter: u64,
        digest: Digest,
    ) -> Result<(Verified<Descriptor>, Verified<Registry>)> {
        if self.identity != expected || trust.publication_key == trust.registry_key {
            return Err(Error::Integrity);
        }
        let bytes = self.signed(false, digest)?;
        let descriptor = Descriptor::verify(
            &bytes,
            &trust.publication_key,
            trust.installation,
            counter,
            digest,
        )?;
        let bytes = self.signed(true, descriptor.record().registry_digest)?;
        let registry = descriptor.verify_registry(&bytes, &trust.registry_key)?;
        Ok((descriptor, registry))
    }

    /// The expected digest comes from a signed candidate or a pinned primary row.
    pub fn verify(
        &self,
        trust: &Trust,
        access: &impl Access,
        counter: u64,
        digest: Digest,
    ) -> Result<StagedGraph> {
        access.check()?;
        let remaining = trust.max_bytes.checked_sub(16 * 1024).ok_or(Error::Limit)?;
        if trust.publication_key == trust.registry_key {
            return Err(Error::Integrity);
        }
        let descriptor_bytes = self.signed(false, digest)?;
        access.check()?;
        let descriptor = Descriptor::verify(
            &descriptor_bytes,
            &trust.publication_key,
            trust.installation,
            counter,
            digest,
        )?;
        let registry_bytes = self.signed(true, descriptor.record().registry_digest)?;
        access.check()?;
        let registry = descriptor.verify_registry(&registry_bytes, &trust.registry_key)?;
        let mut graph = StagedGraph {
            descriptor,
            registry,
            descriptor_bytes,
            registry_bytes,
            trust: *trust,
            identity: self.identity,
            references: BTreeMap::new(),
            generations: BTreeSet::new(),
            redirects: BTreeMap::new(),
            expired_redirects: false,
            snapshots: BTreeMap::new(),
            contents: BTreeMap::new(),
            devices: BTreeMap::new(),
            tables: BTreeMap::new(),
            untyped: BTreeSet::new(),
        };
        let root = graph.registry.record().root;
        let mut walk = Traversal {
            store: self,
            access,
            graph: &mut graph,
            remaining,
            visits: trust.max_objects,
        };
        walk.registry(root, 0)?;
        walk.history()?;
        // The signed registry is shared across collections. Only live links
        // can resolve a wrap or enter the next registry.
        if graph
            .snapshots
            .first_key_value()
            .is_some_and(|(&cycle, _)| cycle > 0)
        {
            let count = graph.redirects.len();
            graph
                .redirects
                .retain(|id, _| graph.references.contains_key(id));
            graph.expired_redirects = count != graph.redirects.len();
        }
        if graph
            .redirects
            .values()
            .any(|r| graph.references.get(&r.current.object) != Some(&r.current))
        {
            return Err(Error::Integrity);
        }
        self.sync()?;
        access.check()?;
        Ok(graph)
    }

    /// Authenticate one exact object retained by the caller's pin.
    pub fn read(
        &self,
        graph: &StagedGraph,
        access: &impl Access,
        reference: &Reference,
        plaintext_budget: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        access.check()?;
        let resolved = graph.resolve(*reference)?;
        let reference = &resolved;
        graph.contains(self, reference)?;
        if reference.plaintext_length()? > plaintext_budget {
            return Err(Error::Limit);
        }
        self.decrypt(graph, access, reference)
    }

    fn decrypt(
        &self,
        graph: &StagedGraph,
        access: &impl Access,
        reference: &Reference,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let length = reference.plaintext_length()?;
        let mut payload = vec![0; length + codec::PAYLOAD_OVERHEAD];
        let mut wrap = [0; WRAP_LENGTH];
        self.files(access, reference, &mut payload, &mut wrap)?;
        if wrap[6..22] != graph.trust.installation {
            return Err(Error::Integrity);
        }
        let id = reference.generation_id(&wrap)?;
        let scope = match reference.purpose {
            Purpose::IndexPage => Scope::IndexBootstrap,
            Purpose::RegistryPage => Scope::RegistryBootstrap,
            Purpose::BackupManifest | Purpose::BackupChunk => return Err(Error::Integrity),
            _ if graph.generations.contains(&id) => Scope::Generation,
            _ => return Err(Error::Authority),
        };
        access.check()?;
        let generation = access.generation(scope, id)?;
        access.check()?;
        let bytes = generation.open(reference, &payload, &wrap, length)?;
        access.check()?;
        Ok(bytes)
    }
}

impl StagedGraph {
    pub fn check_parent(&self, parent: &Self) -> Result<()> {
        self.descriptor.record().check_parent(parent.descriptor())?;
        if self.identity != parent.identity || self.trust != parent.trust {
            return Err(Error::Integrity);
        }
        let oldest = self.snapshots.keys().next().copied();
        let advanced = oldest > parent.snapshots.keys().next().copied();
        // Retention removes a prefix. Every surviving cycle must still
        // describe the same devices and tables, including the new checkpoint.
        if let (Some(first), Some(&last)) = (oldest, parent.contents.keys().next_back())
            && self
                .contents
                .range(..=last)
                .ne(parent.contents.range(first..))
        {
            return Err(Error::Integrity);
        }
        // A new registry must bind every redirect to a live object. With
        // the same registry, expiration may only remove existing bindings.
        if self.registry.digest() != parent.registry.digest() {
            if self.expired_redirects {
                return Err(Error::Integrity);
            }
        } else if (!advanced && self.redirects.len() != parent.redirects.len())
            || self
                .redirects
                .iter()
                .any(|(id, link)| parent.redirects.get(id) != Some(link))
        {
            return Err(Error::Integrity);
        }
        for r in self.references() {
            if let Some(old) = parent.references.get(&r.object)
                && old != r
                && (old.digest != r.digest
                    || old.purpose != r.purpose
                    || old.length != r.length
                    || old.wrap_version.checked_add(1) != Some(r.wrap_version)
                    || old.wrap_digest == r.wrap_digest)
            {
                return Err(Error::Integrity);
            }
        }
        // A key change can replace the encrypted metadata. Its logical
        // history and every retained snapshot must remain the same.
        if self.descriptor.record().snapshot == parent.descriptor.record().snapshot
            && self.contents != parent.contents
        {
            return Err(Error::Integrity);
        }
        for (cycle, (snapshot, _)) in &self.snapshots {
            if let Some((old, _)) = parent.snapshots.get(cycle)
                && (snapshot.time_ms != old.time_ms
                    || snapshot.inventory_version != old.inventory_version
                    || snapshot.checkpoint != (old.checkpoint || oldest == Some(*cycle)))
            {
                return Err(Error::Integrity);
            }
        }
        Ok(())
    }
}

struct Traversal<'a, A> {
    store: &'a Store,
    access: &'a A,
    graph: &'a mut StagedGraph,
    remaining: usize,
    visits: usize,
}

impl<A: Access> Traversal<'_, A> {
    fn open(&mut self, r: Reference, depth: usize) -> Result<Zeroizing<Vec<u8>>> {
        if depth >= MAX_DEPTH {
            return Err(Error::Limit);
        }
        let r = self.graph.resolve(r)?;
        self.visits = self.visits.checked_sub(1).ok_or(Error::Limit)?;
        // Charge both wire buffers, parsed metadata, the retained index and
        // traversal scratch up front. Repeated links also consume the budget.
        let cost = r
            .plaintext_length()?
            .checked_mul(6)
            .and_then(|n| n.checked_add(4096))
            .ok_or(Error::Limit)?;
        self.remaining = self.remaining.checked_sub(cost).ok_or(Error::Limit)?;
        if self
            .graph
            .references
            .insert(r.object, r)
            .is_some_and(|old| old != r)
        {
            return Err(Error::Integrity);
        }
        self.store.decrypt(self.graph, self.access, &r)
    }

    fn registry(&mut self, r: Reference, depth: usize) -> Result<()> {
        r.require(Purpose::RegistryPage)?;
        if self.graph.references.contains_key(&r.object) {
            return Err(Error::Integrity);
        }
        let data = self.open(r, depth)?;
        if codec::rotation::Page::recognizes(&data) {
            if depth == 0 || self.graph.generations.is_empty() {
                return Err(Error::Integrity);
            }
            let page = codec::rotation::Page::decode(&data, decode_budget(&data))?;
            for r in page.0 {
                if self
                    .graph
                    .redirects
                    .last_key_value()
                    .is_some_and(|(id, _)| id >= &r.original.object)
                {
                    return Err(Error::Integrity);
                }
                self.graph.redirects.insert(r.original.object, r);
            }
            return Ok(());
        }
        if !self.graph.redirects.is_empty() {
            return Err(Error::Integrity);
        }
        let page = RegistryPage::decode(&data, decode_budget(&data))?;
        if depth > 0 && page.children.is_empty() && page.generations.is_empty() {
            return Err(Error::Integrity);
        }
        for entry in &page.generations {
            if self
                .graph
                .generations
                .last()
                .is_some_and(|id| *id >= entry.generation)
            {
                return Err(Error::Integrity);
            }
            self.access.check()?;
            self.access.validate(entry)?;
            self.access.check()?;
            self.graph.generations.insert(entry.generation);
        }
        for child in page.children {
            self.registry(child, depth + 1)?;
        }
        Ok(())
    }

    fn leaves(&mut self, r: Reference, depth: usize) -> Result<(usize, Vec<IndexEntry>)> {
        let mut entries = Vec::new();
        let level = self.collect(r, depth, None, &mut entries)?;
        Ok((depth + level as usize + 1, entries))
    }

    fn collect(
        &mut self,
        r: Reference,
        depth: usize,
        parent: Option<(&IndexPage, usize)>,
        entries: &mut Vec<IndexEntry>,
    ) -> Result<u8> {
        r.require(Purpose::IndexPage)?;
        let bytes = self.open(r, depth)?;
        let page = IndexPage::decode(&bytes, decode_budget(&bytes))?;
        if let Some((parent, position)) = parent {
            parent.check_child(position, &page)?;
        }
        if page.level == 0 {
            if let (Some(a), Some(b)) = (entries.last(), page.entries.first())
                && a.name >= b.name
            {
                return Err(Error::Integrity);
            }
            entries.extend(page.entries);
        } else {
            for (position, child) in page.entries.iter().enumerate() {
                self.collect(child.reference, depth + 1, Some((&page, position)), entries)?;
            }
        }
        Ok(page.level)
    }

    fn history(&mut self) -> Result<()> {
        let descriptor = *self.graph.descriptor.record();
        let (depth, snapshots) = self.leaves(descriptor.index, 0)?;
        let mut previous: Option<(Snapshot, Reference)> = None;
        for entry in snapshots {
            let snapshot = snapshot_from_key(entry.name)?;
            let r = entry.reference;
            r.require(if snapshot.checkpoint {
                Purpose::Checkpoint
            } else {
                Purpose::SnapshotManifest
            })?;
            let data = self.open(r, depth)?;
            let links = SnapshotGraph::decode(&data, &snapshot.manifest())?;
            if let Some((before, parent)) = previous {
                if before.cycle >= snapshot.cycle
                    || before.time_ms / 1000 >= snapshot.time_ms / 1000
                    || before.inventory_version > snapshot.inventory_version
                    || (!snapshot.checkpoint
                        && (before.cycle.checked_add(1) != Some(snapshot.cycle)
                            || links.parent != Some(parent)))
                {
                    return Err(Error::Integrity);
                }
            } else if !snapshot.checkpoint {
                return Err(Error::Integrity);
            }
            let mut contents = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
            // Promotion changes the checkpoint flag, never the snapshot's
            // identity or its logical device and table contents.
            contents.update(&snapshot_key(Snapshot {
                checkpoint: false,
                ..snapshot
            }));
            let pages = self.tables(links.tables, depth + 1, snapshot.cycle, &mut contents)?;
            self.devices(
                links.devices,
                depth + 1,
                snapshot.cycle,
                &pages,
                &mut contents,
            )?;
            let digest = contents
                .finish()
                .as_ref()
                .try_into()
                .map_err(|_| Error::Integrity)?;
            self.graph.contents.insert(snapshot.cycle, digest);
            self.graph.snapshots.insert(snapshot.cycle, (snapshot, r));
            previous = Some((snapshot, r));
        }
        if previous.map(|(snapshot, _)| snapshot) != descriptor.snapshot {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    fn check_capture(&mut self, capture: &Capture, depth: usize) -> Result<()> {
        self.access.check()?;
        let mut name = blake3::Hasher::new_keyed(self.access.naming_key()?);
        self.access.check()?;
        let mut digest = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        for part in &capture.parts {
            let piece = self.open(part.reference, depth)?;
            digest.update(&piece);
            name.update(&piece);
        }
        if digest.finish().as_ref() != capture.digest
            || name.finalize().as_bytes() != &capture.logical_name.0
        {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    fn devices(
        &mut self,
        root: Reference,
        depth: usize,
        cycle: u64,
        pages: &BTreeMap<Digest, TablePage>,
        contents: &mut aws_lc_rs::digest::Context,
    ) -> Result<()> {
        let (depth, entries) = self.leaves(root, depth)?;
        let mut devices = BTreeMap::new();
        let mut used = BTreeSet::new();
        contents.update(&(entries.len() as u64).to_be_bytes());
        for entry in entries {
            entry.reference.require(Purpose::DeviceManifest)?;
            let data = self.open(entry.reference, depth)?;
            contents.update(&entry.name);
            if data.starts_with(&[0x86, 4, 2]) {
                // A standalone capture is verifiable but cannot serve as a typed device.
                let capture = Capture::decode(&data, decode_budget(&data))?;
                if entry.name != capture.logical_name.0 {
                    return Err(Error::Integrity);
                }
                self.check_capture(&capture, depth + 1)?;
                contents.update(&capture.digest);
                self.graph.untyped.insert(cycle);
                continue;
            }
            let observation = Observation::decode(&data, 6 * data.len() + 4096)?;
            self.access.check()?;
            let naming = self.access.naming_key()?;
            if entry.name != device_key(naming, &observation.manifest.device) {
                return Err(Error::Integrity);
            }
            contents.update(&observation.logical_name(naming)?.0);
            for section in &observation.evidence {
                if let Some(c) = &section.capture {
                    self.check_capture(c, depth + 1)?;
                }
            }
            for (name, range) in &observation.manifest.tables {
                let key = table_key(name, range.cycle);
                pages
                    .get(&key)
                    .ok_or(Error::Integrity)?
                    .select(name, range)?;
                used.insert(key);
            }
            if devices
                .insert(observation.manifest.device, entry.reference)
                .is_some()
            {
                return Err(Error::Integrity);
            }
        }
        // A table with no rows retains its schema even when no device names a range.
        if pages
            .iter()
            .any(|(key, page)| page.rows > 0 && !used.contains(key))
        {
            return Err(Error::Integrity);
        }
        self.graph.devices.insert(cycle, devices);
        Ok(())
    }

    fn tables(
        &mut self,
        root: Reference,
        depth: usize,
        cycle: u64,
        contents: &mut aws_lc_rs::digest::Context,
    ) -> Result<BTreeMap<Digest, TablePage>> {
        let mut pages = BTreeMap::new();
        let (depth, entries) = self.leaves(root, depth)?;
        contents.update(&(entries.len() as u64).to_be_bytes());
        for entry in entries {
            entry.reference.require(Purpose::TablePart)?;
            let data = self.open(entry.reference, depth)?;
            let mut page = TablePage::decode(&data, decode_budget(&data))?;
            for part in &mut page.parts {
                part.reference = self.graph.resolve(part.reference)?;
            }
            if page.cycle > cycle || entry.name != table_key(&page.table, page.cycle) {
                return Err(Error::Integrity);
            }
            let table = crate::table(&page.table).ok_or(Error::Integrity)?;
            contents.update(&entry.name);
            contents.update(&page.schema.to_be_bytes());
            contents.update(&page.rows.to_be_bytes());
            contents.update(&(page.parts.len() as u64).to_be_bytes());
            for part in &page.parts {
                contents.update(&part.first_row.to_be_bytes());
                contents.update(&part.rows.to_be_bytes());
                contents.update(&sha256(&self.open(part.reference, depth + 1)?));
                self.access.check()?;
                let (request, decoder) = self.access.table_reader()?;
                let source = self.store.table_source(self.graph, self.access);
                let range = TableRef {
                    cycle: page.cycle,
                    version: page.schema,
                    first_row: part.first_row,
                    rows: part.rows,
                };
                let result = request.read(decoder, &source, &page, table, &range)?;
                if result.len() != 1 || result[0].num_rows() as u64 != part.rows {
                    return Err(Error::Integrity);
                }
            }
            if self
                .graph
                .tables
                .insert((page.cycle, page.table.clone()), entry.reference)
                .is_some_and(|r| r != entry.reference)
            {
                return Err(Error::Integrity);
            }
            pages.insert(entry.name, page);
        }
        Ok(pages)
    }
}

fn decode_budget(data: &[u8]) -> usize {
    // All structured records passed here were authenticated and capped at 16 MiB.
    2 * data.len() + 1024
}

impl StagedGraph {
    pub fn device_reference(&self, cycle: u64, device: &str) -> Option<Reference> {
        self.devices.get(&cycle)?.get(device).copied()
    }
    pub fn table_reference(&self, cycle: u64, table: &str) -> Option<Reference> {
        self.tables.get(&(cycle, table.to_owned())).copied()
    }
}

impl Store {
    pub fn observations(
        &self,
        graph: &StagedGraph,
        access: &impl Access,
        cycle: u64,
    ) -> Result<BTreeMap<String, Observation>> {
        access.check()?;
        if graph.identity != self.identity || graph.untyped.contains(&cycle) {
            return Err(Error::Integrity);
        }
        let mut devices = BTreeMap::new();
        let mut left = graph.trust.max_bytes;
        for (device, r) in graph.devices.get(&cycle).ok_or(Error::Integrity)? {
            let budget = 6 * r.plaintext_length()? + 4096;
            left = left.checked_sub(budget).ok_or(Error::Limit)?;
            let data = self.read(graph, access, r, budget)?;
            let observation = Observation::decode(&data, budget)?;
            if &observation.manifest.device != device {
                return Err(Error::Integrity);
            }
            devices.insert(device.clone(), observation);
        }
        access.check()?;
        Ok(devices)
    }

    pub fn capture(
        &self,
        graph: &StagedGraph,
        access: &impl Access,
        capture: &Capture,
        max_bytes: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        access.check()?;
        let length = usize::try_from(capture.length).map_err(|_| Error::Limit)?;
        if length > max_bytes || length > graph.trust.max_bytes || capture.parts.len() > 4096 {
            return Err(Error::Limit);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(length).map_err(|_| Error::Limit)?;
        let mut offsets = Vec::with_capacity(capture.parts.len());
        for part in &capture.parts {
            part.reference.require(Purpose::RawSection)?;
            let begin = bytes.len();
            if part.first_byte != begin as u64 {
                return Err(Error::Integrity);
            }
            let piece = self.read(graph, access, &part.reference, length - begin)?;
            bytes.extend_from_slice(&piece);
            offsets.push(begin..bytes.len());
        }
        access.check()?;
        capture.verify(
            access.naming_key()?,
            offsets.into_iter().map(|range| &bytes[range]),
        )?;
        access.check()?;
        Ok(bytes)
    }

    pub fn table_page(
        &self,
        graph: &StagedGraph,
        access: &impl Access,
        cycle: u64,
        table: &str,
    ) -> Result<TablePage> {
        access.check()?;
        let r = graph
            .table_reference(cycle, table)
            .ok_or(Error::Integrity)?;
        let data = self.read(graph, access, &r, codec::MAX_PLAINTEXT)?;
        let mut page = TablePage::decode(&data, decode_budget(&data))?;
        for part in &mut page.parts {
            part.reference = graph.resolve(part.reference)?;
        }
        if page.cycle != cycle || page.table != table {
            return Err(Error::Integrity);
        }
        access.check()?;
        Ok(page)
    }

    pub fn snapshot_manifest(
        &self,
        graph: &StagedGraph,
        access: &impl Access,
        cycle: u64,
    ) -> Result<SnapshotManifest> {
        access.check()?;
        let snapshot = graph.snapshots.get(&cycle).ok_or(Error::Integrity)?.0;
        let mut result = snapshot.manifest();
        let observations = self.observations(graph, access, cycle)?;
        let previous = if snapshot.checkpoint {
            None
        } else {
            Some(
                graph
                    .devices
                    .get(&cycle.checked_sub(1).ok_or(Error::Integrity)?)
                    .ok_or(Error::Integrity)?,
            )
        };
        result.schemas = crate::TABLES
            .iter()
            .map(|table| (table.name.to_owned(), table.version))
            .collect();
        for (name, record) in &observations {
            access.check()?;
            if let Some(site) = &record.site {
                result.sites.insert(name.clone(), site.clone());
            }
            for (table, r) in &record.manifest.tables {
                if r.cycle == cycle {
                    result.schemas.insert(table.clone(), r.version);
                }
            }
            if previous.and_then(|m| m.get(name)).copied() != graph.device_reference(cycle, name) {
                result
                    .devices
                    .insert(name.clone(), record.logical_name(access.naming_key()?)?);
            }
        }
        if let Some(old) = previous {
            result.removed = old
                .keys()
                .filter(|id| !observations.contains_key(*id))
                .cloned()
                .collect();
        }
        access.check()?;
        Ok(result)
    }
}
