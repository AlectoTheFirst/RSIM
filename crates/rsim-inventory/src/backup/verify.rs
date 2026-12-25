//! Authenticate the independent receipt before requesting custody release.
//! The importer receives bytes only after a complete, authenticated first pass.
mod retention;
use super::*;
use crate::{
    custody::{Escrow, Pin, RecoveredKey},
    security,
};
use aws_lc_rs::digest::{Context, SHA256};
pub use retention::Retention;
use std::io::Write;
use zeroize::Zeroizing;

pub struct SetTrust {
    pub recipient: Recipient,
    pub signing_key: Digest,
    pub archive_key: Digest,
    pub digest: Digest,
    pub sequence: u64,
}

pub struct Package<'a> {
    store: &'a Store,
    envelope: Envelope,
    digest: Digest,
    escrow: Escrow,
}

impl ReceiptRequest {
    pub(super) fn new(escrow: &Escrow, digest: Digest) -> Self {
        let key = escrow.pin.key;
        Self {
            set: [
                b"rsim.set.receipt.v2\0".as_slice(),
                &key.installation.0,
                &key.version.to_be_bytes(),
                &digest,
            ]
            .concat(),
            escrow: escrow.receipt_message(),
        }
    }
}

impl<'a> Package<'a> {
    pub fn authenticate(store: &'a Store, trust: &SetTrust, receipt: &Receipt) -> Result<Self> {
        Ok(Self::with_proof(store, trust, receipt)?.0)
    }

    pub(super) fn with_proof(
        store: &'a Store,
        trust: &SetTrust,
        receipt: &Receipt,
    ) -> Result<(Self, Digest)> {
        let package = Self::signed(store, trust)?;
        let proof = ReceiptRequest::new(package.escrow(), trust.digest)
            .verify(trust.archive_key, receipt)?;
        Ok((package, proof))
    }

    fn signed(store: &'a Store, trust: &SetTrust) -> Result<Self> {
        let recovery = trust.recipient.key();
        if recovery.purpose != custody::Purpose::Recovery
            || trust.archive_key == trust.signing_key
            || [trust.archive_key, trust.signing_key].contains(&[0; 32])
        {
            return Err(Fault::Integrity);
        }
        let destination = Destination {
            installation: recovery.installation.0,
            recipient: recovery.recipient.0,
            key_id: recovery.id,
            key_version: recovery.version,
            public_key: trust.recipient.public_key(),
        };
        let bytes = store.envelope(trust.digest).map_err(invalid)?;
        let envelope = Envelope::verify(
            &bytes,
            &trust.signing_key,
            trust.digest,
            destination,
            trust.sequence,
        )
        .map_err(invalid)?;
        let escrow = Escrow {
            recipient: trust.recipient,
            pin: Pin {
                key: KeyRef {
                    installation: recovery.installation,
                    recipient: recovery.recipient,
                    purpose: custody::Purpose::Backup,
                    id: envelope.set_key,
                    version: trust.sequence,
                },
                fingerprint: security::Digest(envelope.fingerprint),
            },
            ciphertext: envelope.escrow.clone(),
        };
        Ok(Self {
            store,
            envelope,
            digest: trust.digest,
            escrow,
        })
    }

    pub fn escrow(&self) -> &Escrow {
        &self.escrow
    }

    /// The caller supplies an independent approved graph position, the
    /// offline key job and a live isolation check for each file.
    pub fn inspect<'b>(
        &'b self,
        released: &'b RecoveredKey,
        trust: &immutable::Trust,
        position: security::Position,
        access: &'b impl immutable::Access,
    ) -> Result<VerifiedDump<'b>> {
        if released.pin() != self.escrow.pin
            || trust.installation != self.envelope.destination.installation
        {
            return Err(Fault::Forbidden);
        }
        let generation = released
            .backup_generation(security::Digest(self.digest))
            .map_err(invalid)?;
        let check = || access.check();
        let data = open(self.store, &generation, &self.envelope.manifest, &check)?;
        let root = Manifest::decode(&data, &self.envelope).map_err(invalid)?;
        if root.graph != position.digest.0 || root.objects > trust.max_objects as u64 {
            return Err(Fault::Integrity);
        }
        let graph = self
            .store
            .verify(trust, access, position.revision, position.digest.0)
            .map_err(invalid)?;
        let mut pages = Vec::new();
        let mut next = Some(root.last_page);
        let mut end = root
            .chunks
            .checked_add(root.objects)
            .ok_or(Fault::Oversize)?;
        while let Some(reference) = next {
            if pages.len() >= codec::backup::MAX_PAGES {
                return Err(Fault::Oversize);
            }
            let data = open(self.store, &generation, &reference, &check)?;
            let page = Page::decode(&data, &root, end).map_err(invalid)?;
            pages.push((reference, end));
            next = page.previous;
            end = page.first;
        }
        if end != 0 {
            return Err(Fault::Integrity);
        }
        pages.reverse();
        let verified = VerifiedDump {
            store: self.store,
            generation,
            root,
            graph,
            pages,
            access,
        };
        verified.stream(&mut std::io::sink())?;
        Ok(verified)
    }
}

fn open(
    store: &Store,
    generation: &Generation<'_>,
    reference: &Reference,
    check: &impl Fn() -> immutable::Result<()>,
) -> Result<Zeroizing<Vec<u8>>> {
    store
        .read_backup(reference, check, |payload, wrap| {
            Ok(generation.open(reference, payload, wrap, codec::MAX_PLAINTEXT)?)
        })
        .map_err(invalid)
}

pub struct VerifiedDump<'a> {
    store: &'a Store,
    generation: Generation<'a>,
    root: Manifest,
    graph: StagedGraph,
    pages: Vec<(Reference, u64)>,
    access: &'a dyn immutable::Access,
}

impl VerifiedDump<'_> {
    pub fn sequence(&self) -> u64 {
        self.root.sequence
    }
    pub fn dump_digest(&self) -> Digest {
        self.root.dump_digest
    }
    pub fn marker(&self) -> Digest {
        self.root.marker
    }
    pub fn graph(&self) -> &StagedGraph {
        &self.graph
    }
    pub fn dump_length(&self) -> u64 {
        self.root.dump_length
    }

    pub fn stream(&self, writer: &mut impl Write) -> Result<()> {
        let check = || self.access.check();
        let mut length = 0u64;
        let mut digest = Context::new(&SHA256);
        let mut objects = self.graph.references();
        for (reference, end) in &self.pages {
            let bytes = open(self.store, &self.generation, reference, &check)?;
            let page = Page::decode(&bytes, &self.root, *end).map_err(invalid)?;
            for item in &page.entries {
                if item.purpose == Purpose::BackupChunk {
                    let bytes = open(self.store, &self.generation, item, &check)?;
                    if length == 0 && !bytes.starts_with(b"PGDMP") {
                        return Err(Fault::Integrity);
                    }
                    length = length
                        .checked_add(bytes.len() as u64)
                        .ok_or(Fault::Oversize)?;
                    if length > self.root.dump_length {
                        return Err(Fault::Integrity);
                    }
                    digest.update(&bytes);
                    for block in bytes.chunks(64 * 1024) {
                        check().map_err(unavailable)?;
                        writer.write_all(block).map_err(invalid)?;
                    }
                } else if objects.next() != Some(item) {
                    return Err(Fault::Integrity);
                }
            }
        }
        check().map_err(unavailable)?;
        if objects.next().is_some()
            || length != self.root.dump_length
            || digest.finish().as_ref() != self.root.dump_digest
        {
            return Err(Fault::Integrity);
        }
        writer.flush().map_err(invalid)
    }
}
