//! Signed backup root and encrypted, ordered inventory pages.
//! An independent receipt pins the digest of the entire signed envelope.
use super::{
    cbor::{Decoder, Encoder},
    *,
};
use std::collections::BTreeSet;

const DOMAIN: &[u8] = b"rsim.backup.v2\0";
pub const PAGE_SIZE: usize = 1024;
pub const MAX_PAGES: usize = 65_536;

/// The set key is fresh for each cut. The pinned recovery recipient and
/// signing key come from independent configuration.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Destination {
    pub installation: Installation,
    pub recipient: [u8; 16],
    pub key_id: Digest,
    pub key_version: u64,
    pub public_key: [u8; 32],
}

pub struct Envelope {
    pub destination: Destination,
    pub sequence: u64,
    pub set_key: Digest,
    pub fingerprint: Digest,
    pub escrow: Vec<u8>,
    pub manifest: Reference,
}

impl Envelope {
    fn check(&self) -> Result<()> {
        self.manifest.require(Purpose::BackupManifest)?;
        let d = self.destination;
        if d.installation == [0; 16]
            || d.recipient == [0; 16]
            || self.sequence == 0
            || d.key_version == 0
            || self.escrow.is_empty()
            || self.escrow.len() > 1024
            || [self.set_key, self.fingerprint, d.key_id, d.public_key].contains(&[0; 32])
        {
            return Err(Error::Context);
        }
        Ok(())
    }

    pub fn sign(&self, sign: impl FnOnce(&[u8]) -> Result<[u8; 64]>) -> Result<Vec<u8>> {
        self.check()?;
        let d = self.destination;
        let mut e = Encoder(Vec::new());
        e.record(11, 12);
        e.bytes(&d.installation);
        e.uint(self.sequence);
        e.bytes(&d.recipient);
        e.bytes(&d.key_id);
        e.uint(d.key_version);
        e.bytes(&d.public_key);
        e.bytes(&self.set_key);
        e.bytes(&self.fingerprint);
        e.bytes(&self.escrow);
        e.reference(&self.manifest);
        signed::signed(DOMAIN, e.finish()?, sign)
    }

    pub fn verify(
        bytes: &[u8],
        signer: &[u8; 32],
        receipt: Digest,
        expected: Destination,
        sequence: u64,
    ) -> Result<Self> {
        let mut d = signed::verified(DOMAIN, bytes, signer, receipt)?;
        d.record(11, 12)?;
        let installation = d.fixed()?;
        let record = Self {
            sequence: d.uint()?,
            destination: Destination {
                installation,
                recipient: d.fixed()?,
                key_id: d.fixed()?,
                key_version: d.uint()?,
                public_key: d.fixed()?,
            },
            set_key: d.fixed()?,
            fingerprint: d.fixed()?,
            escrow: d.bytes(1024)?.to_vec(),
            manifest: d.reference()?,
        };
        d.finish()?;
        record.check()?;
        if record.destination != expected || record.sequence != sequence {
            return Err(Error::Context);
        }
        Ok(record)
    }
}

/// A root commits to the database cut, the exact graph and the dump stream.
/// Each page commits to its predecessor, so the exporter can seal one at a time.
pub struct Manifest {
    pub installation: Installation,
    pub sequence: u64,
    pub graph: Digest,
    pub marker: Digest,
    pub dump_length: u64,
    pub dump_digest: Digest,
    pub chunks: u64,
    pub objects: u64,
    pub last_page: Reference,
}

impl Manifest {
    fn check(&self) -> Result<()> {
        self.last_page.require(Purpose::BackupManifest)?;
        if self.installation == [0; 16]
            || self.sequence == 0
            || self.dump_length == 0
            || self.chunks == 0
            || self.chunks > self.dump_length
            || self
                .chunks
                .checked_mul(MAX_PLAINTEXT as u64)
                .is_none_or(|n| n < self.dump_length)
            || [self.graph, self.marker, self.dump_digest].contains(&[0; 32])
            || self.objects == 0
            || self
                .chunks
                .checked_add(self.objects)
                .is_none_or(|n| n > (MAX_PAGES * PAGE_SIZE) as u64)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut e = Encoder(Vec::new());
        e.record(12, 11);
        e.bytes(&self.installation);
        e.uint(self.sequence);
        e.bytes(&self.graph);
        e.bytes(&self.marker);
        e.uint(self.dump_length);
        e.bytes(&self.dump_digest);
        e.uint(self.chunks);
        e.uint(self.objects);
        e.reference(&self.last_page);
        e.finish()
    }

    pub fn decode(bytes: &[u8], envelope: &Envelope) -> Result<Self> {
        let mut d = Decoder::new(bytes)?;
        d.record(12, 11)?;
        let record = Self {
            installation: d.fixed()?,
            sequence: d.uint()?,
            graph: d.fixed()?,
            marker: d.fixed()?,
            dump_length: d.uint()?,
            dump_digest: d.fixed()?,
            chunks: d.uint()?,
            objects: d.uint()?,
            last_page: d.reference()?,
        };
        d.finish()?;
        record.check()?;
        if envelope.destination.installation != record.installation
            || record.sequence != envelope.sequence
        {
            return Err(Error::Context);
        }
        Ok(record)
    }
}

pub struct Page {
    pub sequence: u64,
    pub first: u64,
    pub previous: Option<Reference>,
    pub entries: Vec<Reference>,
}

impl Page {
    fn check(&self) -> Result<()> {
        if self.sequence == 0
            || self.entries.is_empty()
            || self.entries.len() > PAGE_SIZE
            || self.previous.is_none() != (self.first == 0)
            || !self.first.is_multiple_of(PAGE_SIZE as u64)
            || self.first >= (MAX_PAGES * PAGE_SIZE) as u64
        {
            return Err(Error::Invalid);
        }
        if let Some(r) = self.previous {
            r.require(Purpose::BackupManifest)?;
        }
        let mut ids = BTreeSet::new();
        for r in &self.entries {
            if r.plaintext_length()? == 0
                || r.purpose == Purpose::BackupManifest
                || !ids.insert(r.object)
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut e = Encoder(Vec::new());
        e.record(13, 6);
        e.uint(self.sequence);
        e.uint(self.first);
        e.array(usize::from(self.previous.is_some()));
        if let Some(r) = self.previous {
            e.reference(&r);
        }
        e.array(self.entries.len());
        for (i, r) in self.entries.iter().enumerate() {
            e.array(2);
            e.uint(self.first + i as u64);
            e.reference(r);
        }
        e.finish()
    }

    /// The caller starts at chunks + objects, then uses the returned first
    /// ordinal as the next end. A successful walk must finish exactly at zero.
    pub fn decode(bytes: &[u8], root: &Manifest, end: u64) -> Result<Self> {
        root.check()?;
        let mut d = Decoder::new(bytes)?;
        d.record(13, 6)?;
        let sequence = d.uint()?;
        let first = d.uint()?;
        let previous = if d.array(1)? == 1 {
            Some(d.reference()?)
        } else {
            None
        };
        let count = d.array(PAGE_SIZE)?;
        if sequence != root.sequence
            || first.checked_add(count as u64) != Some(end)
            || end > root.chunks + root.objects
        {
            return Err(Error::Context);
        }
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let at = first + i as u64;
            if d.array(2)? != 2 || d.uint()? != at {
                return Err(Error::Invalid);
            }
            let r = d.reference()?;
            if (at < root.chunks) != (r.purpose == Purpose::BackupChunk) {
                return Err(Error::Context);
            }
            entries.push(r);
        }
        d.finish()?;
        let page = Self {
            sequence,
            first,
            previous,
            entries,
        };
        page.check()?;
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn receipt_and_pages_bind_the_cut_recipient_and_chunk_order() {
        let signing = Ed25519KeyPair::generate().unwrap();
        let key = signing.public_key().as_ref().try_into().unwrap();
        let reference = |purpose, id| Reference {
            purpose,
            object: [id; 32],
            digest: [2; 32],
            length: 110,
            wrap_version: 1,
            wrap_digest: [3; 32],
        };
        let destination = Destination {
            installation: [4; 16],
            recipient: [5; 16],
            key_id: [6; 32],
            key_version: 7,
            public_key: [8; 32],
        };
        let envelope = Envelope {
            destination,
            sequence: 9,
            set_key: [10; 32],
            fingerprint: [11; 32],
            escrow: vec![12; 128],
            manifest: reference(Purpose::BackupManifest, 13),
        };
        let bytes = envelope
            .sign(|msg| Ok(signing.sign(msg).as_ref().try_into().unwrap()))
            .unwrap();
        let receipt = sha256(&bytes);
        let verified = Envelope::verify(&bytes, &key, receipt, destination, 9).unwrap();
        assert!(Envelope::verify(&bytes, &key, receipt, destination, 10).is_err());
        assert!(
            Envelope::verify(
                &bytes,
                &key,
                receipt,
                Destination {
                    key_version: 8,
                    ..destination
                },
                9
            )
            .is_err()
        );
        assert!(Envelope::verify(&bytes, &key, [0; 32], destination, 9).is_err());
        let mut changed = bytes;
        changed[15] ^= 1;
        assert!(Envelope::verify(&changed, &key, sha256(&changed), destination, 9).is_err());
        let root = Manifest {
            installation: [4; 16],
            sequence: 9,
            graph: [14; 32],
            marker: [15; 32],
            dump_length: 8,
            dump_digest: [16; 32],
            chunks: 1,
            objects: 1,
            last_page: reference(Purpose::BackupManifest, 17),
        };
        let manifest = Manifest::decode(&root.encode().unwrap(), &verified).unwrap();
        let mut page = Page {
            sequence: 9,
            first: 0,
            previous: None,
            entries: vec![
                reference(Purpose::BackupChunk, 18),
                reference(Purpose::RawSection, 19),
            ],
        };
        let bytes = page.encode().unwrap();
        assert_eq!(Page::decode(&bytes, &manifest, 2).unwrap().entries.len(), 2);
        assert!(Page::decode(&bytes, &manifest, 1).is_err());
        assert!(Page::decode(&bytes[..bytes.len() - 1], &manifest, 2).is_err());
        page.entries.reverse();
        assert!(Page::decode(&page.encode().unwrap(), &manifest, 2).is_err());
        page.entries[1] = page.entries[0];
        assert!(page.encode().is_err());
    }
}
