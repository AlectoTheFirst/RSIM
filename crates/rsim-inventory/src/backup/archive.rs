//! Streaming inventory construction. A failed subprocess can leave immutable
//! staging objects, but cannot produce a signed envelope or an eligible set.
use super::*;
use aws_lc_rs::{
    digest::{Context, SHA256},
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, UnparsedPublicKey},
};
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::Zeroizing;

const CHUNK: usize = 8 * 1024 * 1024;

pub struct Archive<'a> {
    pub source: &'a Store,
    pub graph: &'a dyn immutable::CopySource,
    pub target: Target<'a>,
}

/// Signed by the independent archive after durable retention. Both signatures
/// are needed because the same escrow can be released independently offline.
pub struct ReceiptRequest {
    pub set: Vec<u8>,
    pub escrow: Vec<u8>,
}

pub struct Receipt {
    pub set: [u8; 64],
    pub escrow: [u8; 64],
}

impl ReceiptRequest {
    pub(super) fn verify(&self, key: Digest, receipt: &Receipt) -> Result<Digest> {
        let signer = UnparsedPublicKey::new(&ED25519, key);
        signer.verify(&self.set, &receipt.set).map_err(invalid)?;
        signer
            .verify(&self.escrow, &receipt.escrow)
            .map_err(invalid)?;
        Ok(sha256(&[&receipt.set[..], &receipt.escrow[..]].concat()))
    }
}

pub struct SealedSet {
    pin: PinnedGraph,
    sequence: i64,
    marker: Digest,
    digest: Digest,
    key: Digest,
    request: ReceiptRequest,
    recovery: Vec<u8>,
}

impl SealedSet {
    pub fn request(&self) -> &ReceiptRequest {
        &self.request
    }
    pub fn recovery(&self) -> &[u8] {
        &self.recovery
    }
    pub fn digest(&self) -> Digest {
        self.digest
    }
    pub fn sequence(&self) -> u64 {
        self.sequence as u64
    }

    /// Persist only the copied state. Losing the independent receipt, the
    /// active lease or the pinned marker leaves the attempt incomplete.
    pub async fn record_copy(&self, db: &Db, receipt: &Receipt) -> Result<()> {
        let proof = self.request.verify(self.key, receipt)?;
        CopyRecord {
            sequence: self.sequence,
            pin: self.pin.pin_id(),
            marker: self.marker,
            digest: self.digest,
            proof,
        }
        .record(db, self.pin.lease())
        .await
    }
}

pub(super) struct CopyRecord {
    pub sequence: i64,
    pub pin: [u8; 16],
    pub marker: Digest,
    pub digest: Digest,
    pub proof: Digest,
}

impl CopyRecord {
    pub async fn record(&self, db: &Db, lease: &Lease) -> Result<()> {
        lease.check()?;
        let claim = async {
            let client = connect(db).await?;
            let (current, row) = read(&client, lease.tuple()).await?;
            if current != lease.tuple() {
                return Err(Fault::Authority);
            }
            let key = lease.key();
            let version = i64::try_from(key.version).map_err(invalid)?;
            client.batch_execute(LIMITS).await.map_err(unavailable)?;
            client.query_one(
                "SELECT public.record_copy($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
                &[&row,&&lease.lease_id()[..],&&lease.instance().0[..],&&lease.boot().0[..],
                  &&key.id[..],&version,&self.sequence,&&self.pin[..],&&self.marker[..],
                  &&self.digest[..],&&self.proof[..]]
            ).await.map_err(unavailable)?;
            lease.check()?;
            client.batch_execute("COMMIT").await.map_err(unavailable)?;
            lease.record_commit();
            lease.check()
        };
        tokio::select! {
            _ = lease.cancelled() => Err(Fault::Authority),
            result = tokio::time::timeout(std::time::Duration::from_secs(5), claim) => result.map_err(unavailable)?,
        }
    }
}

struct Stream<'a> {
    store: &'a Store,
    generation: Generation<'a>,
    check: &'a (dyn Fn() -> Result<()> + Sync),
    page: Page,
    length: u64,
    digest: Context,
    chunks: u64,
}

impl<'a> Stream<'a> {
    fn new(
        store: &'a Store,
        generation: Generation<'a>,
        sequence: u64,
        check: &'a (dyn Fn() -> Result<()> + Sync),
    ) -> Self {
        Self {
            store,
            generation,
            check,
            length: 0,
            digest: Context::new(&SHA256),
            chunks: 0,
            page: Page {
                sequence,
                first: 0,
                previous: None,
                entries: Vec::with_capacity(PAGE_SIZE),
            },
        }
    }

    fn seal(&self, purpose: Purpose, bytes: &[u8]) -> Result<Reference> {
        (self.check)()?;
        let sealed = self.generation.seal(purpose, bytes).map_err(invalid)?;
        (self.check)()?;
        self.store.put(&sealed).map_err(invalid)?;
        let check = || (self.check)().map_err(|_| immutable::Error::Authority);
        self.store
            .read_backup(&sealed.reference, &check, |payload, wrap| {
                let opened = self
                    .generation
                    .open(&sealed.reference, payload, wrap, bytes.len())?;
                if opened.as_slice() != bytes {
                    return Err(immutable::Error::Integrity);
                }
                Ok(())
            })
            .map_err(invalid)?;
        (self.check)()?;
        Ok(sealed.reference)
    }

    fn flush(&mut self) -> Result<()> {
        if self.page.entries.is_empty() {
            return Ok(());
        }
        let bytes = Zeroizing::new(self.page.encode().map_err(invalid)?);
        self.page.previous = Some(self.seal(Purpose::BackupManifest, &bytes)?);
        self.page.first += self.page.entries.len() as u64;
        self.page.entries.clear();
        Ok(())
    }

    fn push(&mut self, r: Reference) -> Result<()> {
        self.page.entries.push(r);
        if self.page.entries.len() == PAGE_SIZE {
            self.flush()?;
        }
        Ok(())
    }

    async fn read(&mut self, mut reader: impl AsyncRead + Unpin) -> Result<()> {
        let mut buf = Zeroizing::new(vec![0; CHUNK]);
        loop {
            let mut used = 0;
            while used < buf.len() {
                (self.check)()?;
                let count = reader.read(&mut buf[used..]).await.map_err(invalid)?;
                if count == 0 {
                    break;
                }
                used += count;
            }
            if self.chunks == 0 && !buf[..used].starts_with(b"PGDMP") {
                return Err(Fault::Integrity);
            }
            if used == 0 {
                break;
            }
            let bytes = &buf[..used];
            let reference = self.seal(Purpose::BackupChunk, bytes)?;
            self.push(reference)?;
            self.length = self
                .length
                .checked_add(used as u64)
                .ok_or(Fault::Oversize)?;
            self.digest.update(bytes);
            self.chunks += 1;
            if used < buf.len() {
                break;
            }
        }
        Ok(())
    }

    fn finish(
        mut self,
        site: [u8; 16],
        graph: Digest,
        marker: Digest,
    ) -> Result<(Reference, Manifest)> {
        self.flush()?;
        let manifest = Manifest {
            installation: site,
            sequence: self.page.sequence,
            graph,
            marker,
            dump_length: self.length,
            dump_digest: self
                .digest
                .clone()
                .finish()
                .as_ref()
                .try_into()
                .map_err(invalid)?,
            chunks: self.chunks,
            objects: self
                .page
                .first
                .checked_sub(self.chunks)
                .ok_or(Fault::Integrity)?,
            last_page: self.page.previous.ok_or(Fault::Integrity)?,
        };
        let bytes = Zeroizing::new(manifest.encode().map_err(invalid)?);
        Ok((self.seal(Purpose::BackupManifest, &bytes)?, manifest))
    }
}

impl Archive<'_> {
    fn validate(&self, pin: &PinnedGraph) -> Result<()> {
        let backup = pin.lease();
        let signing = self.target.signing_lease;
        signing.check()?;
        backup.check()?;
        if signing.service() != "rsim_backup"
            || signing.key().purpose != custody::Purpose::SetSignature
            || signing.instance() != backup.instance()
            || signing.boot() != backup.boot()
            || signing.tuple() != backup.tuple()
            || self.graph.trust() != pin.trust()
            || self.graph.descriptor().digest() != pin.descriptor().digest()
            || self.graph.registry().digest() != pin.registry().digest()
            || self.target.recipient.key().installation != backup.tuple().installation
            || self.target.recipient.key().purpose != custody::Purpose::Recovery
            || self.target.archive_key == [0; 32]
            || self.target.archive_key == signing.verification_key()?
        {
            return Err(Fault::Forbidden);
        }
        Ok(())
    }

    pub async fn copy(&self, cut: Cut, dump: &Dump<'_>) -> Result<SealedSet> {
        self.validate(&cut.pin)?;
        let lease = cut.pin.lease();
        let signer = self.target.signing_lease;
        let sequence = cut.sequence as u64;
        let recipient = self.target.recipient;
        let recovery = recipient.key();
        let site = recovery.installation.0;
        let key = KeyMaterial::generate().map_err(invalid)?;
        let mut id = [0; 32];
        SystemRandom::new().fill(&mut id).map_err(invalid)?;
        let set_key = KeyRef {
            installation: recovery.installation,
            recipient: recovery.recipient,
            purpose: custody::Purpose::Backup,
            id,
            version: sequence,
        };
        let escrow = recipient.escrow(set_key, &key).map_err(invalid)?;
        let destination = Destination {
            installation: site,
            recipient: recovery.recipient.0,
            key_id: recovery.id,
            key_version: recovery.version,
            public_key: recipient.public_key(),
        };
        let check = || {
            lease.check()?;
            signer.check()
        };
        let store = self.target.store;
        let copy = async {
            let generation = key.backup_generation(site, id).map_err(invalid)?;
            let mut stream = Stream::new(store, generation, sequence, &check);
            let mut child = dump.launch(&cut).await?;
            stream
                .read(child.stdout.take().ok_or(Fault::Integrity)?)
                .await?;
            if !child.wait().await.map_err(unavailable)?.success() {
                return Err(Fault::Integrity);
            }
            check()?;
            cut.client
                .batch_execute("COMMIT")
                .await
                .map_err(unavailable)?;
            let unlock: bool = cut
                .client
                .query_one(
                    "SELECT pg_advisory_unlock_shared(8247051261118606966::bigint)",
                    &[],
                )
                .await
                .map_err(unavailable)?
                .try_get(0)
                .map_err(invalid)?;
            if !unlock {
                return Err(Fault::Authority);
            }
            check()?;
            store
                .put_descriptor(self.graph.descriptor_bytes())
                .map_err(invalid)?;
            store
                .put_registry(self.graph.registry_bytes())
                .map_err(invalid)?;
            for reference in self.graph.references() {
                self.source
                    .copy_pinned(store, self.graph, reference, &|| {
                        check().map_err(|_| immutable::Error::Authority)
                    })
                    .map_err(invalid)?;
                stream.push(*reference)?;
            }
            check()?;
            stream.finish(site, cut.pin.descriptor().digest(), cut.marker)
        };
        let (manifest, root) = tokio::select! {
            _=lease.cancelled()=>return Err(Fault::Authority),
            _=signer.cancelled()=>return Err(Fault::Authority),
            result=copy=>result?,
        };
        check()?;
        let envelope = Envelope {
            destination,
            sequence,
            set_key: id,
            fingerprint: escrow.pin.fingerprint.0,
            escrow: escrow.ciphertext.clone(),
            manifest,
        };
        let bytes = envelope
            .sign(|msg| {
                self.target
                    .signer
                    .sign(signer.key(), msg)
                    .map_err(|_| codec::Error::Signature)
            })
            .map_err(invalid)?;
        let digest = sha256(&bytes);
        Envelope::verify(
            &bytes,
            &signer.verification_key()?,
            digest,
            destination,
            sequence,
        )
        .map_err(invalid)?;
        check()?;
        let recovery = RecoveryInfo::sign(&root, digest, |msg| {
            self.target.signer.sign(signer.key(), msg).map_err(invalid)
        })?;
        check()?;
        store.put_envelope(&bytes).map_err(invalid)?;
        check()?;
        let request = ReceiptRequest::new(&escrow, digest);
        Ok(SealedSet {
            pin: cut.pin.clone(),
            sequence: cut.sequence,
            marker: cut.marker,
            digest,
            key: self.target.archive_key,
            request,
            recovery,
        })
    }
}
