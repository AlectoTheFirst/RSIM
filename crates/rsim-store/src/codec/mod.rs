//! Version 2 immutable payloads, authenticated references and signed roots.
//! Key resolution, authority renewal and I/O belong to the caller.

pub mod backup;
pub mod cbor;
mod graph;
mod manifest;
mod object;
mod observation;
pub mod rotation;
mod signed;
pub mod trust;

pub use graph::{
    Capture, CapturePart, IndexEntry, IndexPage, RegistryPage, Walk, WrappedGeneration,
};
pub use manifest::{SectionEvidence, SnapshotGraph, TablePage, TablePart};
pub use object::{Generation, Scope, Sealed, WRAP_LENGTH};
pub use observation::{Observation, device_key};
pub use signed::{Descriptor, Registry, Snapshot, Verified};

#[cfg(test)]
mod tests;

pub type Installation = [u8; 16];
pub type Digest = [u8; 32];
pub type ObjectId = [u8; 32];
pub const MAX_PLAINTEXT: usize = 16 * 1024 * 1024;
pub const PAYLOAD_OVERHEAD: usize = 86 + 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Invalid,
    Unsupported,
    Integrity,
    Context,
    Oversize,
    Entropy,
    Signature,
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    RawSection = 1,
    TablePart,
    DeviceManifest,
    SnapshotManifest,
    Checkpoint,
    IndexPage,
    RegistryPage,
    OperationalTrust,
    BackupChunk,
    BackupManifest,
}

impl TryFrom<u64> for Purpose {
    type Error = Error;
    fn try_from(value: u64) -> Result<Self> {
        Ok(match value {
            1 => Self::RawSection,
            2 => Self::TablePart,
            3 => Self::DeviceManifest,
            4 => Self::SnapshotManifest,
            5 => Self::Checkpoint,
            6 => Self::IndexPage,
            7 => Self::RegistryPage,
            8 => Self::OperationalTrust,
            9 => Self::BackupChunk,
            10 => Self::BackupManifest,
            _ => return Err(Error::Unsupported),
        })
    }
}

/// A parent authenticates the full reference, including both file digests.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Reference {
    pub purpose: Purpose,
    pub object: ObjectId,
    pub length: u64,
    pub digest: Digest,
    pub wrap_version: u64,
    pub wrap_digest: Digest,
}

impl Reference {
    pub fn plaintext_length(&self) -> Result<usize> {
        let n = usize::try_from(self.length)
            .map_err(|_| Error::Oversize)?
            .checked_sub(PAYLOAD_OVERHEAD)
            .ok_or(Error::Invalid)?;
        if n > MAX_PLAINTEXT {
            return Err(Error::Oversize);
        }
        if self.wrap_version == 0
            || self.object == [0; 32]
            || self.digest == [0; 32]
            || self.wrap_digest == [0; 32]
        {
            return Err(Error::Invalid);
        }
        Ok(n)
    }

    pub fn require(&self, purpose: Purpose) -> Result<()> {
        self.plaintext_length()?;
        if self.purpose != purpose {
            return Err(Error::Context);
        }
        Ok(())
    }
}

pub fn sha256(bytes: &[u8]) -> Digest {
    use aws_lc_rs::digest::{SHA256, digest};
    let mut out = [0; 32];
    out.copy_from_slice(digest(&SHA256, bytes).as_ref());
    out
}
