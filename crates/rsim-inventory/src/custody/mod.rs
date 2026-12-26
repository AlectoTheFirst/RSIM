//! Purpose-bound provider keys, recovery recipients and custody records.
//! Configuration comes from the operator's independent trust record.

use crate::security::{Digest, InstallationId, InstanceId};
use aws_lc_rs::digest::{Context, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

mod envelope;
#[cfg(target_os = "linux")]
mod file;
mod inventory;
#[cfg(target_os = "linux")]
pub mod lifecycle;
#[cfg(target_os = "linux")]
pub mod provision;
mod release;

pub use envelope::{Credential, Recipient};
#[cfg(all(test, target_os = "linux"))]
pub(crate) use file::fixture_mount;
#[cfg(target_os = "linux")]
pub use file::{FileProvider, Mount, OfflineDevice, RecoveredKey};
pub use inventory::{Dependency, Inventory, Medium, Status};
pub use release::{
    Approval, ApprovalPolicy, Custodian, Escrow, FactorChallenge, FactorVerifier,
    RecoveryOperation, ReleaseDevice, ReleaseRequest, VerifiedRelease,
};

#[cfg(all(test, target_os = "linux"))]
mod tests;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Error {
    Denied,
    ProviderUnavailable,
    MissingVersion,
    Integrity,
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    Store = 1,
    RegistryBootstrap = 2,
    IndexBootstrap = 3,
    ContentNaming = 4,
    Device = 5,
    Federation = 6,
    Git = 7,
    Webhook = 8,
    Audit = 9,
    Backup = 10,
    Database = 11,
    AuthoritySignature = 12,
    PublicationSignature = 13,
    RegistrySignature = 14,
    SetSignature = 15,
    Recovery = 16,
}

impl Purpose {
    fn signing(self) -> bool {
        matches!(
            self,
            Self::AuthoritySignature
                | Self::PublicationSignature
                | Self::RegistrySignature
                | Self::SetSignature
        )
    }

    fn credential(self) -> bool {
        matches!(
            self,
            Self::Device | Self::Federation | Self::Git | Self::Webhook
        )
    }

    fn wrapping(self) -> bool {
        matches!(
            self,
            Self::Store
                | Self::RegistryBootstrap
                | Self::IndexBootstrap
                | Self::Audit
                | Self::Backup
                | Self::Database
        )
    }
}

/// A pinned recipient and one immutable version of a key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeyRef {
    pub installation: InstallationId,
    pub purpose: Purpose,
    pub recipient: InstanceId,
    pub id: [u8; 32],
    pub version: u64,
}

impl KeyRef {
    fn check(&self) -> Result<()> {
        if self.version == 0
            || self.id == [0; 32]
            || self.installation.0 == [0; 16]
            || self.recipient.0 == [0; 16]
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    fn encode(self, target: &mut Vec<u8>) {
        target.extend_from_slice(&self.installation.0);
        target.push(self.purpose as u8);
        target.extend_from_slice(&self.recipient.0);
        target.extend_from_slice(&self.id);
        target.extend_from_slice(&self.version.to_be_bytes());
    }

    fn index(self) -> [u8; 32] {
        let mut bytes = b"rsim.key.v2\0".to_vec();
        self.encode(&mut bytes);
        hash(&[&bytes])
    }
}

/// The object and version come from the verified enclosing record.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub object: [u8; 32],
    pub version: u64,
}

impl Binding {
    fn header(self, kind: &[u8; 4], key: KeyRef) -> Result<Vec<u8>> {
        key.check()?;
        if self.version == 0 || self.object == [0; 32] {
            return Err(Error::Denied);
        }
        let mut bytes = kind.to_vec();
        bytes.push(1);
        key.encode(&mut bytes);
        bytes.extend_from_slice(&self.object);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        Ok(bytes)
    }
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    for part in parts {
        ctx.update(part);
    }
    let mut out = [0; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// This type has no formatting, serialization or cloning implementation.
pub struct KeyMaterial(Zeroizing<[u8; 32]>);

impl KeyMaterial {
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0; 32]);
        SystemRandom::new()
            .fill(&mut bytes[..])
            .map_err(|_| Error::ProviderUnavailable)?;
        Ok(Self(bytes))
    }

    fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 {
            return Err(Error::Integrity);
        }
        let mut out = Zeroizing::new([0; 32]);
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn backup_generation(
        &self,
        site: [u8; 16],
        id: [u8; 32],
    ) -> rsim_store::codec::Result<rsim_store::codec::Generation<'_>> {
        rsim_store::codec::Generation::new(site, id, rsim_store::codec::Scope::Backup, &self.0)
    }

    pub fn with_bytes<R>(&self, use_key: impl FnOnce(&[u8; 32]) -> R) -> R {
        use_key(&self.0)
    }
}

/// Fingerprints belong in independently authenticated configuration.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Pin {
    pub key: KeyRef,
    pub fingerprint: Digest,
}

impl Pin {
    fn new(key: KeyRef, material: &KeyMaterial) -> Self {
        Self {
            key,
            fingerprint: Digest(hash(&[b"rsim.pin.v2\0", &key.index(), &material.0[..]])),
        }
    }

    fn binding(self) -> Binding {
        Binding {
            object: hash(&[&self.key.index(), &self.fingerprint.0]),
            version: self.key.version,
        }
    }
}

pub trait Provider: Send + Sync {
    fn verification_key(&self, _key: KeyRef) -> Result<[u8; 32]> {
        Err(Error::Denied)
    }
    fn validate(&self, key: KeyRef) -> Result<()>;
    fn wrap(&self, key: KeyRef, binding: Binding, material: &KeyMaterial) -> Result<Vec<u8>>;
    fn unwrap(&self, key: KeyRef, binding: Binding, bytes: &[u8]) -> Result<KeyMaterial>;
}
