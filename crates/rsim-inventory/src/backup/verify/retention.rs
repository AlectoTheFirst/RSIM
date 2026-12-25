//! An archive receipt confirms a sealed copy. It confers no restore eligibility.
use super::*;
use crate::{
    custody::{Mount, provision::Recovery},
    runtime::{Manifest as RuntimeManifest, MountConfig},
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retention {
    source: PathBuf,
    device: u64,
    inode: u64,
    destination: MountConfig,
    receipts: MountConfig,
    manifest: RuntimeManifest,
    graph: Digest,
    counter: u64,
    recovery: Recovery,
    signing_key: Digest,
    archive_key: Digest,
    sequence: u64,
    max_files: usize,
    max_bytes: u64,
}

impl ReceiptRequest {
    fn digest(&self) -> Result<Digest> {
        let start = self.set.len().checked_sub(32).ok_or(Fault::Integrity)?;
        self.set[start..].try_into().map_err(invalid)
    }
}

impl Retention {
    fn trust(&self, digest: Digest) -> Result<SetTrust> {
        self.manifest.validate(None)?;
        if self.manifest.site != self.recovery.site
            || self.sequence == 0
            || self.graph == [0; 32]
            || self.max_files == 0
            || self.max_bytes == 0
            || self.signing_key == self.archive_key
            || self.signing_key == [0; 32]
            || self.archive_key == [0; 32]
            || !self.source.is_absolute()
            || [self.manifest.publication_key, self.manifest.registry_key]
                .iter()
                .any(|k| [self.signing_key, self.archive_key].contains(k))
        {
            return Err(Fault::Integrity);
        }
        Ok(SetTrust {
            recipient: self.recovery.recipient().map_err(invalid)?,
            signing_key: self.signing_key,
            archive_key: self.archive_key,
            digest,
            sequence: self.sequence,
        })
    }

    fn key(&self) -> Vec<u8> {
        [self.manifest.site.as_slice(), &self.sequence.to_be_bytes()].concat()
    }

    fn receipt(&self) -> Result<(Digest, Receipt)> {
        let receipts: Mount = self.receipts.clone().into();
        let data = receipts
            .retained_record(b"backup-receipt", &self.key())
            .map_err(invalid)?
            .ok_or(Fault::Integrity)?;
        if data.len() != 160 {
            return Err(Fault::Integrity);
        }
        let digest = data[..32].try_into().map_err(invalid)?;
        let receipt = Receipt {
            set: data[32..96].try_into().map_err(invalid)?,
            escrow: data[96..].try_into().map_err(invalid)?,
        };
        let destination: Mount = self.destination.clone().into();
        let _dir = destination.directory().map_err(invalid)?;
        let store = Store::open(&destination.path).map_err(invalid)?;
        store
            .signed_roots(
                &self.manifest.trust(),
                (destination.device, destination.inode),
                self.counter,
                self.graph,
            )
            .map_err(invalid)?;
        Package::authenticate(&store, &self.trust(digest)?, &receipt)?;
        Ok((digest, receipt))
    }

    fn verify_info(&self, digest: Digest, signed: &[u8]) -> Result<RecoveryInfo> {
        RecoveryInfo::verify(
            signed,
            self.signing_key,
            self.manifest.site,
            self.sequence,
            digest,
            self.graph,
        )
    }

    /// Check the commitments against the exact copy and its independently held receipts.
    pub fn recovery_receipt(&self) -> Result<(Digest, Receipt, RecoveryInfo)> {
        let (digest, receipt, info, _) = self.retained()?;
        Ok((digest, receipt, info))
    }

    /// Return the original signed commitment. A summary alone cannot be
    /// presented to the backup role as proof that the archive replied.
    pub fn confirmation(&self) -> Result<Confirmation> {
        let (digest, receipt, _, commitment) = self.retained()?;
        Ok(Confirmation {
            sequence: self.sequence,
            digest,
            set: receipt.set.to_vec(),
            escrow: receipt.escrow.to_vec(),
            commitment,
        })
    }

    fn retained(&self) -> Result<(Digest, Receipt, RecoveryInfo, Vec<u8>)> {
        let (digest, receipt) = self.receipt()?;
        let receipts: Mount = self.receipts.clone().into();
        let signed = receipts
            .retained_record(b"backup-import", &self.key())
            .map_err(invalid)?
            .ok_or(Fault::Integrity)?;
        Ok((digest, receipt, self.verify_info(digest, &signed)?, signed))
    }

    pub fn receive_signed(
        &self,
        request: ReceiptRequest,
        signed: &[u8],
        signer: &Ed25519KeyPair,
        valid: impl Fn() -> bool,
    ) -> Result<Receipt> {
        let digest = request.digest()?;
        self.verify_info(digest, signed)?;
        let receipt = self.receive(request, signer, &valid)?;
        let receipts: Mount = self.receipts.clone().into();
        receipts
            .retain_record(b"backup-import", &self.key(), signed)
            .map_err(invalid)?;
        if !valid() {
            return Err(Fault::Forbidden);
        }
        Ok(receipt)
    }

    fn receive(
        &self,
        request: ReceiptRequest,
        signer: &Ed25519KeyPair,
        valid: impl Fn() -> bool,
    ) -> Result<Receipt> {
        if signer.public_key().as_ref() != self.archive_key || !valid() {
            return Err(Fault::Forbidden);
        }
        let digest = request.digest()?;
        let trust = self.trust(digest)?;
        let source = Store::open(&self.source).map_err(invalid)?;
        let identity = (self.device, self.inode);
        let (_, registry) = source
            .signed_roots(&self.manifest.trust(), identity, self.counter, self.graph)
            .map_err(invalid)?;
        let package = Package::signed(&source, &trust)?;
        let expected = ReceiptRequest::new(package.escrow(), digest);
        if request.set != expected.set || request.escrow != expected.escrow {
            return Err(Fault::Integrity);
        }
        let receipts: Mount = self.receipts.clone().into();
        let lock = receipts.directory().map_err(invalid)?;
        lock.try_lock().map_err(unavailable)?;
        if receipts
            .retained_record(b"backup-receipt", &self.key())
            .map_err(invalid)?
            .is_some()
        {
            let (stored, receipt) = self.receipt()?;
            if !valid() || stored != digest {
                return Err(Fault::Integrity);
            }
            return Ok(receipt);
        }
        let destination: Mount = self.destination.clone().into();
        if (destination.device, destination.inode) == (receipts.device, receipts.inode)
            || identity == (receipts.device, receipts.inode)
        {
            return Err(Fault::Forbidden);
        }
        destination.empty_destination().map_err(invalid)?;
        let target = Store::open(&destination.path).map_err(invalid)?;
        let cut = immutable::Cut {
            source: identity,
            installation: self.manifest.site,
            descriptor: self.graph,
            registry: registry.digest(),
            envelopes: [
                digest,
                self.manifest.registry.envelope,
                self.manifest.index.envelope,
            ],
            max_files: self.max_files,
            max_bytes: self.max_bytes,
        };
        let check = || valid().then_some(()).ok_or(immutable::Error::Authority);
        source.retain_cut(&target, &cut, check).map_err(invalid)?;
        target
            .signed_roots(
                &self.manifest.trust(),
                (destination.device, destination.inode),
                self.counter,
                self.graph,
            )
            .map_err(invalid)?;
        let stored = Package::signed(&target, &trust)?;
        target
            .read_backup(&stored.envelope.manifest, &check, |_, _| Ok(()))
            .map_err(invalid)?;
        if !valid() {
            return Err(Fault::Forbidden);
        }
        let receipt = Receipt {
            set: signer
                .sign(&expected.set)
                .as_ref()
                .try_into()
                .map_err(invalid)?,
            escrow: signer
                .sign(&expected.escrow)
                .as_ref()
                .try_into()
                .map_err(invalid)?,
        };
        expected.verify(self.archive_key, &receipt)?;
        receipts
            .retain_record(
                b"backup-receipt",
                &self.key(),
                &[digest.as_slice(), &receipt.set, &receipt.escrow].concat(),
            )
            .map_err(invalid)?;
        if !valid() {
            return Err(Fault::Forbidden);
        }
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests;
