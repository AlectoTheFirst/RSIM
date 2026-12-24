use super::*;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

const PAYLOAD_HEADER: usize = 86;
const WRAP_HEADER: usize = 150;
pub const WRAP_LENGTH: usize = WRAP_HEADER + 32 + 16;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Generation,
    RegistryBootstrap,
    IndexBootstrap,
    Backup,
}

impl Purpose {
    fn scope(self) -> Scope {
        match self {
            Self::RegistryPage => Scope::RegistryBootstrap,
            Self::IndexPage => Scope::IndexBootstrap,
            Self::BackupChunk | Self::BackupManifest => Scope::Backup,
            _ => Scope::Generation,
        }
    }
}

/// Only the writer allocates identifiers, nonces and per-object keys.
struct Fresh {
    object: ObjectId,
    dek: Zeroizing<[u8; 32]>,
    payload_nonce: [u8; 24],
    wrap_nonce: [u8; 24],
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Entropy)?;
    Ok(bytes)
}

impl Fresh {
    fn generate() -> Result<Self> {
        let mut dek = Zeroizing::new([0; 32]);
        SystemRandom::new()
            .fill(&mut dek[..])
            .map_err(|_| Error::Entropy)?;
        Ok(Self {
            object: random()?,
            dek,
            payload_nonce: random()?,
            wrap_nonce: random()?,
        })
    }
}

/// A wrapping key borrowed for one grant, including a bootstrap key for root pages.
pub struct Generation<'a> {
    installation: Installation,
    id: [u8; 32],
    scope: Scope,
    key: &'a [u8; 32],
}

pub struct Sealed {
    pub reference: Reference,
    pub payload: Vec<u8>,
    pub wrap: Vec<u8>,
}

fn encrypt(key: &[u8; 32], nonce: [u8; 24], mut header: Vec<u8>, plain: &[u8]) -> Result<Vec<u8>> {
    header.extend_from_slice(&nonce);
    let encrypted = XChaCha20Poly1305::new(key.into())
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plain,
                aad: &header,
            },
        )
        .map_err(|_| Error::Integrity)?;
    header.extend_from_slice(&encrypted);
    Ok(header)
}

fn decrypt(key: &[u8; 32], header_length: usize, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (aad, msg) = bytes
        .split_at_checked(header_length)
        .ok_or(Error::Invalid)?;
    let nonce: [u8; 24] = aad[header_length - 24..]
        .try_into()
        .map_err(|_| Error::Invalid)?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(&nonce.into(), Payload { msg, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Integrity)
}

impl<'a> Generation<'a> {
    pub fn new(
        installation: Installation,
        id: [u8; 32],
        scope: Scope,
        key: &'a [u8; 32],
    ) -> Result<Self> {
        if installation == [0; 16] || id == [0; 32] {
            return Err(Error::Context);
        }
        Ok(Self {
            installation,
            id,
            scope,
            key,
        })
    }

    fn prefix(&self, kind: &[u8; 4], purpose: Purpose, object: ObjectId) -> Result<Vec<u8>> {
        if purpose.scope() != self.scope || object == [0; 32] {
            return Err(Error::Context);
        }
        let mut prefix = kind.to_vec();
        prefix.extend_from_slice(&[1, purpose as u8]);
        prefix.extend_from_slice(&self.installation);
        prefix.extend_from_slice(&object);
        Ok(prefix)
    }

    fn wrap_header(&self, reference: &Reference) -> Result<Vec<u8>> {
        let mut header = self.prefix(b"RSW2", reference.purpose, reference.object)?;
        header.extend_from_slice(&self.id);
        header.extend_from_slice(&reference.wrap_version.to_be_bytes());
        header.extend_from_slice(&reference.digest);
        Ok(header)
    }

    pub fn seal(&self, purpose: Purpose, bytes: &[u8]) -> Result<Sealed> {
        if bytes.len() > MAX_PLAINTEXT {
            return Err(Error::Oversize);
        }
        self.seal_with(purpose, bytes, Fresh::generate()?)
    }

    fn seal_with(&self, purpose: Purpose, bytes: &[u8], fresh: Fresh) -> Result<Sealed> {
        let mut header = self.prefix(b"RSB2", purpose, fresh.object)?;
        header.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        let payload = encrypt(&fresh.dek, fresh.payload_nonce, header, bytes)?;
        let mut reference = Reference {
            purpose,
            object: fresh.object,
            length: payload.len() as u64,
            digest: sha256(&payload),
            wrap_version: 1,
            wrap_digest: [0; 32],
        };
        let wrap = encrypt(
            self.key,
            fresh.wrap_nonce,
            self.wrap_header(&reference)?,
            &fresh.dek[..],
        )?;
        reference.wrap_digest = sha256(&wrap);
        Ok(Sealed {
            reference,
            payload,
            wrap,
        })
    }

    fn data_key(
        &self,
        reference: &Reference,
        payload: &[u8],
        wrap: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let length = reference.plaintext_length()?;
        if payload.len() != length + PAYLOAD_OVERHEAD || wrap.len() != WRAP_LENGTH {
            return Err(Error::Invalid);
        }
        let mut prefix = self.prefix(b"RSB2", reference.purpose, reference.object)?;
        prefix.extend_from_slice(&(length as u64).to_be_bytes());
        if !payload.starts_with(&prefix) || !wrap.starts_with(&self.wrap_header(reference)?) {
            return Err(Error::Context);
        }
        if sha256(payload) != reference.digest || sha256(wrap) != reference.wrap_digest {
            return Err(Error::Integrity);
        }
        decrypt(self.key, WRAP_HEADER, wrap)
    }

    /// The caller reserves space for the result and both input files before reading.
    pub fn open(
        &self,
        reference: &Reference,
        payload: &[u8],
        wrap: &[u8],
        plaintext_budget: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if reference.plaintext_length()? > plaintext_budget {
            return Err(Error::Oversize);
        }
        let key = self.data_key(reference, payload, wrap)?;
        decrypt(
            key.as_slice().try_into().map_err(|_| Error::Integrity)?,
            PAYLOAD_HEADER,
            payload,
        )
    }

    /// A generation change produces a new immutable wrap and keeps the payload.
    pub fn rewrap(
        &self,
        reference: &Reference,
        payload: &[u8],
        wrap: &[u8],
        next: &Generation<'_>,
    ) -> Result<(Reference, Vec<u8>)> {
        if self.installation != next.installation || self.scope != next.scope || self.id == next.id
        {
            return Err(Error::Context);
        }
        let key = self.data_key(reference, payload, wrap)?;
        let mut updated = *reference;
        updated.wrap_version = updated.wrap_version.checked_add(1).ok_or(Error::Invalid)?;
        let bytes = encrypt(next.key, random()?, next.wrap_header(&updated)?, &key)?;
        updated.wrap_digest = sha256(&bytes);
        Ok((updated, bytes))
    }
}

impl Reference {
    /// Resolve only the authenticated generation ID through the pinned registry.
    pub fn generation_id(&self, wrap: &[u8]) -> Result<[u8; 32]> {
        self.plaintext_length()?;
        if wrap.len() != WRAP_LENGTH || sha256(wrap) != self.wrap_digest {
            return Err(Error::Integrity);
        }
        wrap[54..86].try_into().map_err(|_| Error::Invalid)
    }
}

#[cfg(test)]
pub(super) fn vector() -> Sealed {
    let key = [3; 32];
    Generation::new([1; 16], [2; 32], Scope::Generation, &key)
        .unwrap()
        .seal_with(
            Purpose::RawSection,
            b"fixture",
            Fresh {
                object: [4; 32],
                dek: Zeroizing::new([5; 32]),
                payload_nonce: [6; 24],
                wrap_nonce: [7; 24],
            },
        )
        .unwrap()
}
