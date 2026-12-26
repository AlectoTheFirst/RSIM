//! Maintenance keeps every payload outside the registry byte-for-byte.
//! An authenticated registry child selects current wraps for references
//! embedded in immutable metadata. It cannot change any payload field.
use super::*;
use codec::rotation::{Page, Redirect};

const PAGE_SIZE: usize = 1024;

impl StagedGraph {
    pub(super) fn resolve(&self, r: Reference) -> Result<Reference> {
        match self.redirects.get(&r.object) {
            Some(d) if r == d.original || r == d.current => Ok(d.current),
            Some(_) => Err(Error::Integrity),
            None => Ok(r),
        }
    }

    /// Check the full payload inventory, including old checkpoints and
    /// unchanged observations. Only a generation change may replace wraps.
    pub fn check_rotation(&self, parent: &StagedGraph, retiring: bool) -> Result<()> {
        self.check_parent(parent)?;
        let prior = parent.descriptor.record();
        let now = self.descriptor.record();
        if prior.snapshot != now.snapshot
            || prior.index != now.index
            || prior.registry_revision.checked_add(1) != Some(now.registry_revision)
            || prior.writer_epoch >= now.writer_epoch
            || prior.recovery_epoch != now.recovery_epoch
        {
            return Err(Error::Integrity);
        }
        let mut a = parent
            .references()
            .filter(|r| r.purpose != Purpose::RegistryPage);
        let mut b = self
            .references()
            .filter(|r| r.purpose != Purpose::RegistryPage);
        loop {
            match (a.next(), b.next()) {
                (Some(left), Some(right)) if left == right => {}
                (Some(left), Some(right))
                    if retiring
                        && left.object == right.object
                        && left.digest == right.digest
                        && left.length == right.length
                        && left.purpose == right.purpose
                        && left.wrap_version.checked_add(1) == Some(right.wrap_version) => {}
                (None, None) => return Ok(()),
                _ => return Err(Error::Integrity),
            }
        }
    }
}

/// A checkpoint is a hint. Every reused wrap must authenticate the exact
/// previous object with the authorized destination generation.
pub trait Progress {
    fn lookup(&self, old: &Reference) -> Result<Option<Reference>>;
    fn record(&mut self, old: &Reference, new: &Reference) -> Result<()>;
}

pub struct Rotation {
    pub writer_epoch: u64,
    pub inventory_version: u64,
    pub registry_bootstrap: Digest,
    pub entries: Vec<WrappedGeneration>,
    pub retirement: Option<(Digest, Digest)>,
}

impl Store {
    pub fn registry_entries(
        &self,
        graph: &StagedGraph,
        access: &impl Access,
    ) -> Result<Vec<WrappedGeneration>> {
        let mut entries = Vec::new();
        for r in graph
            .references()
            .filter(|r| r.purpose == Purpose::RegistryPage)
        {
            let data = self.read(graph, access, r, codec::MAX_PLAINTEXT)?;
            if !Page::recognizes(&data) {
                let page = RegistryPage::decode(&data, 2 * data.len() + 1024)?;
                for entry in page.generations {
                    access.check()?;
                    access.validate(&entry)?;
                    entries.push(entry);
                }
            }
        }
        entries.sort_by_key(|e| e.generation);
        if entries
            .iter()
            .map(|e| e.generation)
            .ne(graph.generations.iter().copied())
        {
            return Err(Error::Integrity);
        }
        access.check()?;
        Ok(entries)
    }

    pub fn wrap_owner(
        &self,
        graph: &StagedGraph,
        access: &impl Access,
        r: &Reference,
    ) -> Result<(Scope, Digest)> {
        graph.contains(self, r)?;
        let mut payload = vec![0; r.plaintext_length()? + codec::PAYLOAD_OVERHEAD];
        let mut wrap = [0; WRAP_LENGTH];
        self.files(access, r, &mut payload, &mut wrap)?;
        let id = r.generation_id(&wrap)?;
        let scope = match r.purpose {
            Purpose::IndexPage => Scope::IndexBootstrap,
            Purpose::RegistryPage => Scope::RegistryBootstrap,
            _ if graph.generations.contains(&id) => Scope::Generation,
            _ => return Err(Error::Integrity),
        };
        if wrap[6..22] != graph.trust.installation {
            return Err(Error::Integrity);
        }
        access.check()?;
        Ok((scope, id))
    }

    fn migrate(
        &self,
        graph: &StagedGraph,
        access: &impl Access,
        destination: &impl Access,
        (source, next): (Digest, Digest),
        progress: &mut impl Progress,
    ) -> Result<BTreeMap<ObjectId, Redirect>> {
        let mut redirects = graph.redirects.clone();
        if source == next
            || !graph.generations.contains(&source)
            || graph.generations.contains(&next)
        {
            return Err(Error::Integrity);
        }
        for r in graph.references() {
            if matches!(r.purpose, Purpose::IndexPage | Purpose::RegistryPage) {
                continue;
            }
            graph.contains(self, r)?;
            access.check()?;
            destination.check()?;
            let length = r.plaintext_length()?;
            let mut payload = vec![0; length + codec::PAYLOAD_OVERHEAD];
            let mut wrap = [0; WRAP_LENGTH];
            self.files(access, r, &mut payload, &mut wrap)?;
            if r.generation_id(&wrap)? != source {
                continue;
            }
            let key = destination.generation(Scope::Generation, next)?;
            let previous = progress.lookup(r)?;
            let current = if let Some(current) = previous {
                if r.object != current.object
                    || r.digest != current.digest
                    || r.purpose != current.purpose
                    || r.length != current.length
                    || r.wrap_version.checked_add(1) != Some(current.wrap_version)
                {
                    return Err(Error::Integrity);
                }
                current
            } else {
                access.check()?;
                let prior = access.generation(Scope::Generation, source)?;
                destination.check()?;
                let (current, bytes) = prior.rewrap(r, &payload, &wrap, &key)?;
                access.check()?;
                destination.check()?;
                self.put_wrap(graph, r, &current, &bytes)?;
                current
            };
            self.files(destination, &current, &mut payload, &mut wrap)?;
            destination.check()?;
            if current.generation_id(&wrap)? != next {
                return Err(Error::Integrity);
            }
            key.open(&current, &payload, &wrap, length)?;
            access.check()?;
            destination.check()?;
            if previous.is_none() {
                progress.record(r, &current)?;
            }
            let original = redirects.get(&r.object).map_or(*r, |d| d.original);
            redirects.insert(r.object, Redirect { original, current });
        }
        Ok(redirects)
    }

    fn registry_root(
        &self,
        registry: Digest,
        access: &impl Access,
        entries: Vec<WrappedGeneration>,
        redirects: BTreeMap<ObjectId, Redirect>,
    ) -> Result<Reference> {
        let seal = |bytes: Vec<u8>| -> Result<Reference> {
            access.check()?;
            let key = access.generation(Scope::RegistryBootstrap, registry)?;
            let sealed = key.seal(Purpose::RegistryPage, &bytes)?;
            access.check()?;
            self.put(&sealed)?;
            access.check()?;
            Ok(sealed.reference)
        };
        let mut children = Vec::new();
        let mut entries = entries.into_iter();
        while entries.len() > 0 {
            let generations = entries.by_ref().take(PAGE_SIZE).collect();
            children.push(seal(
                RegistryPage {
                    generations,
                    children: vec![],
                }
                .encode()?,
            )?);
        }
        let mut redirects = redirects.into_values();
        while redirects.len() > 0 {
            children.push(seal(
                Page(redirects.by_ref().take(PAGE_SIZE).collect()).encode()?,
            )?);
        }
        if children.len() == 1 {
            return Ok(children[0]);
        }
        seal(
            RegistryPage {
                generations: vec![],
                children,
            }
            .encode()?,
        )
    }

    /// Stage a replacement registry for the same graph. The signer commits
    /// its reference only after the offline provider has reopened each wrap.
    pub fn replacement_registry(
        &self,
        parent: &StagedGraph,
        registry: Digest,
        entries: Vec<WrappedGeneration>,
        access: &impl Access,
    ) -> Result<Reference> {
        access.check()?;
        if parent.identity != self.identity
            || registry == [0; 32]
            || entries.is_empty()
            || entries
                .iter()
                .map(|e| e.generation)
                .ne(parent.generations.iter().copied())
        {
            return Err(Error::Integrity);
        }
        for entry in &entries {
            access.validate(entry)?;
        }
        self.registry_root(registry, access, entries, parent.redirects.clone())
    }

    /// Stage the next signed registry and descriptor. A separate destination
    /// access verifies the result before the coordinator can request publication.
    pub fn rotate(
        &self,
        parent: &StagedGraph,
        source: &impl Access,
        destination: &impl Access,
        request: Rotation,
        progress: &mut impl Progress,
        signers: (
            impl FnOnce(&[u8]) -> codec::Result<[u8; 64]>,
            impl FnOnce(&[u8]) -> codec::Result<[u8; 64]>,
        ),
    ) -> Result<StagedGraph> {
        source.check()?;
        destination.check()?;
        let old = parent.descriptor.record();
        if parent.identity != self.identity
            || request.writer_epoch <= old.writer_epoch
            || request.inventory_version < old.inventory_version
            || request.entries.is_empty()
        {
            return Err(Error::Integrity);
        }
        let mut expected = parent.generations.clone();
        let redirects = match request.retirement {
            None => parent.redirects.clone(),
            Some((prior, next)) => {
                if !expected.remove(&prior) || !expected.insert(next) {
                    return Err(Error::Integrity);
                }
                self.migrate(parent, source, destination, (prior, next), progress)?
            }
        };
        if request.entries.iter().map(|e| e.generation).ne(expected) {
            return Err(Error::Integrity);
        }
        for entry in &request.entries {
            destination.check()?;
            destination.validate(entry)?;
        }
        let root = self.registry_root(
            request.registry_bootstrap,
            destination,
            request.entries,
            redirects,
        )?;
        let registry = Registry {
            installation: old.installation,
            revision: old.registry_revision.checked_add(1).ok_or(Error::Limit)?,
            root,
        };
        source.check()?;
        destination.check()?;
        let signed = registry.sign(signers.0)?;
        destination.check()?;
        let descriptor = Descriptor {
            registry_digest: self.put_registry(&signed)?,
            registry_revision: registry.revision,
            counter: old.counter.checked_add(1).ok_or(Error::Limit)?,
            writer_epoch: request.writer_epoch,
            inventory_version: request.inventory_version,
            parent: Some(parent.descriptor.digest()),
            ..*old
        };
        source.check()?;
        destination.check()?;
        let signed = descriptor.sign(signers.1)?;
        destination.check()?;
        let digest = self.put_descriptor(&signed)?;
        let graph = self.verify(&parent.trust, destination, descriptor.counter, digest)?;
        graph.check_rotation(parent, request.retirement.is_some())?;
        source.check()?;
        destination.check()?;
        Ok(graph)
    }
}
