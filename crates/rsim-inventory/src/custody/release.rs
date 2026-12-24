use super::*;
use crate::security::OperationId;
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

/// The archive signs the receipt after durable storage.
pub struct Escrow {
    pub pin: Pin,
    pub recipient: Recipient,
    pub ciphertext: Vec<u8>,
}

// These signed arrays contain only definite byte strings, unsigned integers
// and fixed arrays. All identifiers are raw bytes.
fn uint(bytes: &mut Vec<u8>, value: u64) {
    match value {
        0..=23 => bytes.push(value as u8),
        24..=255 => bytes.extend_from_slice(&[0x18, value as u8]),
        256..=65535 => {
            bytes.push(0x19);
            bytes.extend_from_slice(&(value as u16).to_be_bytes());
        }
        65536..=4294967295 => {
            bytes.push(0x1a);
            bytes.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            bytes.push(0x1b);
            bytes.extend_from_slice(&value.to_be_bytes());
        }
    }
}

fn id(bytes: &mut Vec<u8>, value: &[u8; 16]) {
    bytes.push(0x50);
    bytes.extend_from_slice(value);
}

fn digest(bytes: &mut Vec<u8>, value: &[u8; 32]) {
    bytes.extend_from_slice(&[0x58, 0x20]);
    bytes.extend_from_slice(value);
}

fn reference(bytes: &mut Vec<u8>, key: KeyRef) {
    bytes.push(0x85);
    id(bytes, &key.installation.0);
    uint(bytes, key.purpose as u64);
    id(bytes, &key.recipient.0);
    digest(bytes, &key.id);
    uint(bytes, key.version);
}

impl Escrow {
    pub fn receipt_message(&self) -> Vec<u8> {
        let mut bytes = b"rsim.escrow.v2\0".to_vec();
        bytes.extend_from_slice(&[0x87, 20, 2]);
        reference(&mut bytes, self.pin.key);
        digest(&mut bytes, &self.pin.fingerprint.0);
        reference(&mut bytes, self.recipient.key);
        digest(&mut bytes, &self.recipient.public_key());
        digest(&mut bytes, &hash(&[&self.ciphertext]));
        bytes
    }
}

#[derive(Clone, Copy)]
pub struct Custodian {
    pub id: InstanceId,
    pub verification_key: [u8; 32],
}

impl Custodian {
    pub(super) fn verify(&self, message: &[u8], signature: &[u8; 64]) -> Result<()> {
        if self.id.0 == [0; 16] || self.verification_key == [0; 32] {
            return Err(Error::Denied);
        }
        UnparsedPublicKey::new(&ED25519, self.verification_key)
            .verify(message, signature)
            .map_err(|_| Error::Denied)
    }
}

pub struct Approval {
    pub signer: InstanceId,
    pub signature: [u8; 64],
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecoveryOperation {
    Drill = 1,
    ReplaceSite = 2,
}

/// A fresh request for a specific site, destination and ordered set of envelopes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReleaseRequest {
    pub installation: InstallationId,
    pub set: Digest,
    pub operation: OperationId,
    pub purpose: RecoveryOperation,
    pub destination: InstanceId,
    pub nonce: [u8; 32],
    pub expires_at: u64,
}

impl ReleaseRequest {
    pub fn message(&self, records: &[Escrow]) -> Result<Vec<u8>> {
        if records.is_empty()
            || self.set.0 == [0; 32]
            || self.operation.0 == [0; 16]
            || self.nonce == [0; 32]
            || self.destination.0 == [0; 16]
        {
            return Err(Error::Denied);
        }
        let mut content = Context::new(&SHA256);
        let mut ids = std::collections::BTreeSet::new();
        for record in records {
            record.pin.key.check()?;
            if record.pin.key.installation != self.installation
                || record.recipient.key.installation != self.installation
                || record.recipient.key.purpose != Purpose::Recovery
                || !ids.insert(record.pin.key.index())
            {
                return Err(Error::Integrity);
            }
            content.update(&record.receipt_message());
        }
        let mut bytes = b"rsim.release.v2\0".to_vec();
        bytes.extend_from_slice(&[0x8a, 21, 2]);
        id(&mut bytes, &self.installation.0);
        digest(&mut bytes, &self.set.0);
        id(&mut bytes, &self.operation.0);
        uint(&mut bytes, self.purpose as u64);
        id(&mut bytes, &self.destination.0);
        digest(&mut bytes, &self.nonce);
        uint(&mut bytes, self.expires_at);
        bytes.extend_from_slice(&[0x58, 0x20]);
        bytes.extend_from_slice(content.finish().as_ref());
        Ok(bytes)
    }
}

pub enum ApprovalPolicy {
    Owner(Custodian),
    Enterprise([Custodian; 2]),
}

/// The release device must pin its policy independently of callers.
impl ApprovalPolicy {
    fn custodians(&self) -> Result<&[Custodian]> {
        Ok(match self {
            Self::Owner(owner) => std::slice::from_ref(owner),
            Self::Enterprise(pair) => {
                if pair[0].id == pair[1].id || pair[0].verification_key == pair[1].verification_key
                {
                    return Err(Error::Denied);
                }
                &pair[..]
            }
        })
    }

    pub(super) fn commitment(&self) -> Result<[u8; 32]> {
        let mut record = b"rsim.custodians.v2\0".to_vec();
        for custodian in self.custodians()? {
            if custodian.id.0 == [0; 16] || custodian.verification_key == [0; 32] {
                return Err(Error::Denied);
            }
            record.extend_from_slice(&custodian.id.0);
            record.extend_from_slice(&custodian.verification_key);
        }
        Ok(hash(&[&record]))
    }

    fn check(&self, approvals: &[Approval], message: &[u8]) -> Result<()> {
        let required = self.custodians()?;
        if approvals.len() != required.len() {
            return Err(Error::Denied);
        }
        for custodian in required {
            let approval = approvals
                .iter()
                .find(|a| a.signer == custodian.id)
                .ok_or(Error::Denied)?;
            custodian.verify(message, &approval.signature)?;
        }
        Ok(())
    }
}

/// The device rechecks its pinned policy and trusted time at release.
/// Its independent journal must consume the nonce before opening any envelope.
pub trait ReleaseDevice {
    type Output;
    fn release(
        &self,
        request: ReleaseRequest,
        records: &[Escrow],
        approvals: &[Approval],
    ) -> Result<Self::Output>;
}

pub struct VerifiedRelease<'a> {
    request: ReleaseRequest,
    records: &'a [Escrow],
}

impl<'a> VerifiedRelease<'a> {
    /// Verification of signatures alone does not consume an approval.
    pub fn verify(
        policy: &ApprovalPolicy,
        request: ReleaseRequest,
        records: &'a [Escrow],
        approvals: &[Approval],
        now: u64,
    ) -> Result<Self> {
        if now == 0 || now >= request.expires_at {
            return Err(Error::Denied);
        }
        policy.check(approvals, &request.message(records)?)?;
        Ok(Self { request, records })
    }

    pub fn request(&self) -> ReleaseRequest {
        self.request
    }
    pub fn records(&self) -> &[Escrow] {
        self.records
    }
}

/// An interactive factor must bind the action and target to a fresh challenge.
pub struct FactorChallenge {
    pub installation: InstallationId,
    pub subject: InstanceId,
    pub operation: OperationId,
    pub target: Digest,
    pub nonce: [u8; 32],
    pub issued_at: u64,
}

pub trait FactorVerifier {
    /// Consume the challenge and verify user presence, origin and user verification.
    fn verify(&self, challenge: &FactorChallenge, assertion: &[u8], now: u64) -> Result<()>;
}
