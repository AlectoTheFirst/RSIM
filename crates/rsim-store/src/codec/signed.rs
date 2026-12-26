use super::cbor::{Decoder, Encoder};
use super::*;
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

const PUBLICATION: &[u8] = b"rsim.publication.v2\0";
const REGISTRY: &[u8] = b"rsim.registry.v2\0";

/// The authenticated digest covers the trailing 64-byte signature too.
pub struct Verified<T> {
    record: T,
    digest: Digest,
}

impl<T> Verified<T> {
    pub fn record(&self) -> &T {
        &self.record
    }
    pub fn digest(&self) -> Digest {
        self.digest
    }
}

fn message(domain: &[u8], bytes: &[u8]) -> Vec<u8> {
    [domain, bytes].concat()
}

pub(super) fn signed(
    domain: &[u8],
    mut bytes: Vec<u8>,
    sign: impl FnOnce(&[u8]) -> Result<[u8; 64]>,
) -> Result<Vec<u8>> {
    bytes.extend_from_slice(&sign(&message(domain, &bytes))?);
    Ok(bytes)
}

pub(super) fn verified<'a>(
    domain: &[u8],
    bytes: &'a [u8],
    key: &[u8; 32],
    digest: Digest,
) -> Result<Decoder<'a>> {
    if bytes.len() <= 64 || bytes.len() > 4096 || sha256(bytes) != digest {
        return Err(Error::Integrity);
    }
    let (body, signature) = bytes.split_at(bytes.len() - 64);
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&message(domain, body), signature)
        .map_err(|_| Error::Signature)?;
    Decoder::new(body)
}

/// The registry signature binds its encrypted page tree to the revision.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Registry {
    pub installation: Installation,
    pub revision: u64,
    pub root: Reference,
}

impl Registry {
    fn check(&self) -> Result<()> {
        self.root.require(Purpose::RegistryPage)?;
        if self.installation == [0; 16] {
            return Err(Error::Context);
        }
        Ok(())
    }
    pub fn sign(&self, sign: impl FnOnce(&[u8]) -> Result<[u8; 64]>) -> Result<Vec<u8>> {
        self.check()?;
        let mut e = Encoder(Vec::new());
        e.record(2, 5);
        e.bytes(&self.installation);
        e.uint(self.revision);
        e.reference(&self.root);
        signed(REGISTRY, e.finish()?, sign)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    pub cycle: u64,
    pub time_ms: u64,
    pub inventory_version: u64,
    pub checkpoint: bool,
}

/// An empty publication uses an empty array in the snapshot slot.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Descriptor {
    pub installation: Installation,
    pub recovery_epoch: u64,
    pub writer_epoch: u64,
    pub counter: u64,
    pub parent: Option<Digest>,
    pub snapshot: Option<Snapshot>,
    pub inventory_version: u64,
    pub registry_revision: u64,
    pub registry_digest: Digest,
    pub index: Reference,
}

impl Descriptor {
    fn check(&self) -> Result<()> {
        self.index.require(Purpose::IndexPage)?;
        if self.installation == [0; 16]
            || self.recovery_epoch == 0
            || self.writer_epoch == 0
            || self.registry_digest == [0; 32]
            || self.parent == Some([0; 32])
            || self.parent.is_none() != (self.counter == 0)
            || (self.counter == 0 && self.snapshot.is_some())
            || self.snapshot.is_some_and(|s| {
                s.inventory_version > self.inventory_version
                    || (s.cycle.is_multiple_of(crate::CHECKPOINT_INTERVAL) && !s.checkpoint)
            })
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    pub fn sign(&self, sign: impl FnOnce(&[u8]) -> Result<[u8; 64]>) -> Result<Vec<u8>> {
        self.check()?;
        let mut e = Encoder(Vec::new());
        e.record(3, 12);
        e.bytes(&self.installation);
        e.uint(self.recovery_epoch);
        e.uint(self.writer_epoch);
        e.uint(self.counter);
        e.array(usize::from(self.parent.is_some()));
        if let Some(parent) = self.parent {
            e.bytes(&parent);
        }
        if let Some(s) = self.snapshot {
            e.array(4);
            e.uint(s.cycle);
            e.uint(s.time_ms);
            e.uint(s.inventory_version);
            e.uint(u64::from(s.checkpoint));
        } else {
            e.array(0);
        }
        e.uint(self.inventory_version);
        e.uint(self.registry_revision);
        e.bytes(&self.registry_digest);
        e.reference(&self.index);
        signed(PUBLICATION, e.finish()?, sign)
    }

    /// The digest must come from the witnessed pointer or a verified successor.
    pub fn verify(
        bytes: &[u8],
        key: &[u8; 32],
        installation: Installation,
        counter: u64,
        digest: Digest,
    ) -> Result<Verified<Self>> {
        let mut d = verified(PUBLICATION, bytes, key, digest)?;
        d.record(3, 12)?;
        let record = Self {
            installation: d.fixed()?,
            recovery_epoch: d.uint()?,
            writer_epoch: d.uint()?,
            counter: d.uint()?,
            parent: if d.array(1)? == 1 {
                Some(d.fixed()?)
            } else {
                None
            },
            snapshot: match d.array(4)? {
                0 => None,
                4 => Some(Snapshot {
                    cycle: d.uint()?,
                    time_ms: d.uint()?,
                    inventory_version: d.uint()?,
                    checkpoint: match d.uint()? {
                        0 => false,
                        1 => true,
                        _ => return Err(Error::Invalid),
                    },
                }),
                _ => return Err(Error::Invalid),
            },
            inventory_version: d.uint()?,
            registry_revision: d.uint()?,
            registry_digest: d.fixed()?,
            index: d.reference()?,
        };
        d.finish()?;
        record.check()?;
        if record.installation != installation || record.counter != counter {
            return Err(Error::Context);
        }
        Ok(Verified { record, digest })
    }

    /// A rotation can advance the counter without advancing the cycle.
    pub fn check_parent(&self, parent: &Verified<Self>) -> Result<()> {
        self.check()?;
        let previous = parent.record();
        if self.parent != Some(parent.digest())
            || self.installation != previous.installation
            || previous.counter.checked_add(1) != Some(self.counter)
            || self.recovery_epoch < previous.recovery_epoch
            || self.writer_epoch < previous.writer_epoch
            || self.registry_revision < previous.registry_revision
            || self.inventory_version < previous.inventory_version
            || (self.registry_revision == previous.registry_revision
                && self.registry_digest != previous.registry_digest)
        {
            return Err(Error::Context);
        }
        match (previous.snapshot, self.snapshot) {
            (None, None) => Ok(()),
            (None, Some(s)) if s.cycle == 0 => Ok(()),
            (Some(a), Some(b)) if a == b => Ok(()),
            (Some(a), Some(b))
                if a.cycle.checked_add(1) == Some(b.cycle)
                    && a.time_ms / 1000 < b.time_ms / 1000
                    && a.inventory_version <= b.inventory_version =>
            {
                Ok(())
            }
            _ => Err(Error::Context),
        }
    }
}

impl Verified<Descriptor> {
    pub fn verify_registry(&self, bytes: &[u8], key: &[u8; 32]) -> Result<Verified<Registry>> {
        let digest = self.record.registry_digest;
        let mut d = verified(REGISTRY, bytes, key, digest)?;
        d.record(2, 5)?;
        let record = Registry {
            installation: d.fixed()?,
            revision: d.uint()?,
            root: d.reference()?,
        };
        d.finish()?;
        record.check()?;
        if record.installation != self.record.installation
            || record.revision != self.record.registry_revision
            || record.root.object == self.record.index.object
        {
            return Err(Error::Context);
        }
        Ok(Verified { record, digest })
    }
}
