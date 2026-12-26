use super::cbor::{Decoder, Encoder};
use super::*;
use aws_lc_rs::digest::{Context, SHA256};
use std::collections::BTreeMap;

/// Page count and depth bounds are independent of the authenticated byte length.
pub(super) const MAX_ENTRIES: usize = 4096;
const MAX_DEPTH: usize = 32;

pub(super) fn count<T>(d: &mut Decoder<'_>, budget: usize) -> Result<usize> {
    let n = d.array(MAX_ENTRIES)?;
    if n > budget / (size_of::<T>() + size_of::<&Reference>()) {
        return Err(Error::Oversize);
    }
    Ok(n)
}

pub(super) fn distinct<'a>(
    refs: impl ExactSizeIterator<Item = &'a Reference>,
    purpose: Purpose,
) -> Result<()> {
    for_each_id(refs, false, |r| r.require(purpose))
}

fn for_each_id<'a>(
    refs: impl ExactSizeIterator<Item = &'a Reference>,
    share: bool,
    check: impl Fn(&Reference) -> Result<()>,
) -> Result<()> {
    let mut entries: Vec<_> = refs.collect();
    entries.sort_unstable_by_key(|r| r.object);
    if entries
        .windows(2)
        .any(|p| p[0].object == p[1].object && (!share || p[0] != p[1]))
    {
        return Err(Error::Invalid);
    }
    for r in entries {
        check(r)?;
    }
    Ok(())
}

pub struct CapturePart {
    pub first_byte: u64,
    pub reference: Reference,
}

/// The keyed logical name remains stable across changes to the wrapping key.
pub struct Capture {
    pub length: u64,
    pub digest: Digest,
    pub logical_name: crate::Hash,
    pub parts: Vec<CapturePart>,
}

impl Capture {
    fn check(&self) -> Result<()> {
        if self.parts.is_empty() || self.parts.len() > MAX_ENTRIES {
            return Err(Error::Invalid);
        }
        distinct(self.parts.iter().map(|p| &p.reference), Purpose::RawSection)?;
        let mut next = 0u64;
        for p in &self.parts {
            let size = p.reference.plaintext_length()? as u64;
            if p.first_byte != next || (size == 0 && self.parts.len() != 1) {
                return Err(Error::Invalid);
            }
            next = next.checked_add(size).ok_or(Error::Oversize)?;
        }
        if next != self.length {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut e = Encoder(Vec::new());
        e.record(4, 6);
        e.uint(self.length);
        e.bytes(&self.digest);
        e.bytes(&self.logical_name.0);
        e.array(self.parts.len());
        for p in &self.parts {
            e.array(2);
            e.uint(p.first_byte);
            e.reference(&p.reference);
        }
        e.finish()
    }

    pub fn decode(bytes: &[u8], budget: usize) -> Result<Self> {
        let mut d = Decoder::new(bytes)?;
        d.record(4, 6)?;
        let length = d.uint()?;
        let digest = d.fixed()?;
        let logical_name = crate::Hash(d.fixed()?);
        let n = count::<CapturePart>(&mut d, budget)?;
        let mut parts = Vec::with_capacity(n);
        for _ in 0..n {
            if d.array(2)? != 2 {
                return Err(Error::Invalid);
            }
            parts.push(CapturePart {
                first_byte: d.uint()?,
                reference: d.reference()?,
            });
        }
        d.finish()?;
        let record = Self {
            length,
            digest,
            logical_name,
            parts,
        };
        record.check()?;
        Ok(record)
    }

    /// Check every decrypted chunk in logical order before using a capture.
    pub fn verify<'a>(
        &self,
        naming: &[u8; 32],
        chunks: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<()> {
        self.check()?;
        let mut content = Context::new(&SHA256);
        let mut name = blake3::Hasher::new_keyed(naming);
        let mut chunks = chunks.into_iter();
        for part in &self.parts {
            let chunk = chunks.next().ok_or(Error::Invalid)?;
            if chunk.len() != part.reference.plaintext_length()? {
                return Err(Error::Invalid);
            }
            content.update(chunk);
            name.update(chunk);
        }
        if chunks.next().is_some()
            || content.finish().as_ref() != self.digest
            || name.finalize().as_bytes() != &self.logical_name.0
        {
            return Err(Error::Integrity);
        }
        Ok(())
    }
}

/// A branch entry gives the first logical name on its child page.
pub struct IndexEntry {
    pub name: [u8; 32],
    pub reference: Reference,
}

pub struct IndexPage {
    pub level: u8,
    pub entries: Vec<IndexEntry>,
}

impl IndexPage {
    fn check(&self) -> Result<()> {
        if self.entries.len() > MAX_ENTRIES
            || self.level as usize >= MAX_DEPTH
            || (self.level > 0 && self.entries.is_empty())
            || self.entries.windows(2).any(|p| p[0].name >= p[1].name)
        {
            return Err(Error::Invalid);
        }
        for_each_id(
            self.entries.iter().map(|e| &e.reference),
            self.level == 0,
            |r| {
                r.plaintext_length()?;
                if (self.level > 0) != (r.purpose == Purpose::IndexPage)
                    || matches!(
                        r.purpose,
                        Purpose::RegistryPage | Purpose::BackupChunk | Purpose::BackupManifest
                    )
                {
                    return Err(Error::Invalid);
                }
                Ok(())
            },
        )
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut e = Encoder(Vec::new());
        e.record(5, 4);
        e.uint(self.level.into());
        e.array(self.entries.len());
        for entry in &self.entries {
            e.array(2);
            e.bytes(&entry.name);
            e.reference(&entry.reference);
        }
        e.finish()
    }

    pub fn decode(bytes: &[u8], budget: usize) -> Result<Self> {
        let mut d = Decoder::new(bytes)?;
        d.record(5, 4)?;
        let level = d.uint()?.try_into().map_err(|_| Error::Invalid)?;
        let n = count::<IndexEntry>(&mut d, budget)?;
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            if d.array(2)? != 2 {
                return Err(Error::Invalid);
            }
            entries.push(IndexEntry {
                name: d.fixed()?,
                reference: d.reference()?,
            });
        }
        d.finish()?;
        let page = Self { level, entries };
        page.check()?;
        Ok(page)
    }

    pub fn check_child(&self, position: usize, child: &Self) -> Result<()> {
        let branch = self.entries.get(position).ok_or(Error::Invalid)?;
        if child.level.checked_add(1) != Some(self.level)
            || child.entries.first().is_none_or(|e| e.name != branch.name)
            || self
                .entries
                .get(position + 1)
                .is_some_and(|next| child.entries.last().is_none_or(|e| e.name >= next.name))
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// A generation is wrapped with an independently configured provider key.
pub struct WrappedGeneration {
    pub generation: [u8; 32],
    pub key_id: [u8; 32],
    pub key_version: u64,
    pub recipient: [u8; 16],
    pub envelope: Vec<u8>,
}

pub struct RegistryPage {
    pub generations: Vec<WrappedGeneration>,
    pub children: Vec<Reference>,
}

impl RegistryPage {
    fn check(&self) -> Result<()> {
        if self.generations.len() > MAX_ENTRIES
            || self.children.len() > MAX_ENTRIES
            || (!self.generations.is_empty() && !self.children.is_empty())
            || self
                .generations
                .windows(2)
                .any(|p| p[0].generation >= p[1].generation)
        {
            return Err(Error::Invalid);
        }
        for g in &self.generations {
            if g.generation == [0; 32]
                || g.key_id == [0; 32]
                || g.key_version == 0
                || g.recipient == [0; 16]
                || g.envelope.is_empty()
                || g.envelope.len() > 1024
            {
                return Err(Error::Invalid);
            }
        }
        distinct(self.children.iter(), Purpose::RegistryPage)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut e = Encoder(Vec::new());
        e.record(6, 4);
        e.array(self.generations.len());
        for g in &self.generations {
            e.array(5);
            e.bytes(&g.generation);
            e.bytes(&g.key_id);
            e.uint(g.key_version);
            e.bytes(&g.recipient);
            e.bytes(&g.envelope);
        }
        e.array(self.children.len());
        for child in &self.children {
            e.reference(child);
        }
        e.finish()
    }

    pub fn decode(bytes: &[u8], budget: usize) -> Result<Self> {
        let mut d = Decoder::new(bytes)?;
        d.record(6, 4)?;
        let n = count::<WrappedGeneration>(&mut d, budget)?;
        let mut left = budget - n * size_of::<WrappedGeneration>();
        let mut generations = Vec::with_capacity(n);
        for _ in 0..n {
            if d.array(5)? != 5 {
                return Err(Error::Invalid);
            }
            let generation = d.fixed()?;
            let key_id = d.fixed()?;
            let key_version = d.uint()?;
            let recipient = d.fixed()?;
            let envelope = d.bytes(1024.min(left))?;
            left -= envelope.len();
            generations.push(WrappedGeneration {
                generation,
                key_id,
                key_version,
                recipient,
                envelope: envelope.to_vec(),
            });
        }
        let m = count::<Reference>(&mut d, left)?;
        let mut children = Vec::with_capacity(m);
        for _ in 0..m {
            children.push(d.reference()?);
        }
        d.finish()?;
        let page = Self {
            generations,
            children,
        };
        page.check()?;
        Ok(page)
    }
}

/// Keep this context across pages. Repeated references may share a verified object.
pub struct Walk {
    limit: usize,
    seen: BTreeMap<ObjectId, Reference>,
    path: Vec<ObjectId>,
}

impl Walk {
    pub fn new(max_objects: usize) -> Self {
        Self {
            limit: max_objects,
            seen: BTreeMap::new(),
            path: Vec::new(),
        }
    }

    pub fn visit<T>(
        &mut self,
        r: &Reference,
        read: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        r.plaintext_length()?;
        if self.path.len() >= MAX_DEPTH || self.path.contains(&r.object) {
            return Err(Error::Invalid);
        }
        match self.seen.get(&r.object) {
            Some(previous) if previous != r => return Err(Error::Integrity),
            None if self.seen.len() >= self.limit => return Err(Error::Oversize),
            _ => {}
        }
        self.seen.insert(r.object, *r);
        self.path.push(r.object);
        let result = read(self);
        self.path.pop();
        result
    }
}
