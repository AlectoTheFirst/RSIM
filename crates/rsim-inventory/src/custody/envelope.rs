use super::*;
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::X25519HkdfSha256,
};

type Suite = X25519HkdfSha256;
type PublicKey = <Suite as Kem>::PublicKey;
type PrivateKey = <Suite as Kem>::PrivateKey;
type Encapsulation = <Suite as Kem>::EncappedKey;
const MAX_MESSAGE: usize = 64 * 1024;

impl KeyMaterial {
    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&*self.0).into())
    }

    pub(super) fn wrap(&self, key: KeyRef, binding: Binding, material: &Self) -> Result<Vec<u8>> {
        let mut header = binding.header(b"RSK2", key)?;
        let nonce: [u8; 24] = aws_lc_rs::rand::generate(&SystemRandom::new())
            .map_err(|_| Error::ProviderUnavailable)?
            .expose();
        header.extend_from_slice(&nonce);
        let body = self
            .cipher()
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &material.0[..],
                    aad: &header,
                },
            )
            .map_err(|_| Error::Integrity)?;
        header.extend_from_slice(&body);
        Ok(header)
    }

    pub(super) fn unwrap(&self, key: KeyRef, binding: Binding, bytes: &[u8]) -> Result<Self> {
        let prefix = binding.header(b"RSK2", key)?;
        if bytes.len() != prefix.len() + 24 + 48 || !bytes.starts_with(&prefix) {
            return Err(Error::Integrity);
        }
        let (aad, msg) = bytes.split_at(prefix.len() + 24);
        let nonce: [u8; 24] = aad[prefix.len()..]
            .try_into()
            .map_err(|_| Error::Integrity)?;
        let plain = Zeroizing::new(
            self.cipher()
                .decrypt(&nonce.into(), Payload { msg, aad })
                .map_err(|_| Error::Integrity)?,
        );
        Self::from_slice(&plain)
    }

    fn private(&self) -> Result<PrivateKey> {
        PrivateKey::from_bytes(&self.0[..]).map_err(|_| Error::Integrity)
    }

    pub(super) fn recipient(&self, key: KeyRef) -> Result<Recipient> {
        let public = Suite::sk_to_pk(&self.private()?);
        let mut bytes = [0; 32];
        bytes.copy_from_slice(&public.to_bytes());
        Recipient::new(key, bytes)
    }

    pub(super) fn open(
        &self,
        key: KeyRef,
        binding: Binding,
        bytes: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let recipient = self.recipient(key)?;
        let aad = recipient.context(binding)?;
        if bytes.len() <= aad.len() + 48
            || bytes.len() > aad.len() + 48 + MAX_MESSAGE
            || !bytes.starts_with(&aad)
        {
            return Err(Error::Integrity);
        }
        let (enc, body) = bytes[aad.len()..].split_at(32);
        let enc = Encapsulation::from_bytes(enc).map_err(|_| Error::Integrity)?;
        hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Suite>(
            &OpModeR::Base,
            &self.private()?,
            &enc,
            &recipient.info(),
            body,
            &aad,
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Integrity)
    }
}

pub struct Credential(pub(super) Zeroizing<Vec<u8>>);

impl Credential {
    pub fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(&self.0)
    }
}

/// An HPKE public key. The enclosing signature or admission record authenticates the sender.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Recipient {
    pub(super) key: KeyRef,
    public: [u8; 32],
}

impl Recipient {
    pub fn new(key: KeyRef, public: [u8; 32]) -> Result<Self> {
        key.check()?;
        if (!key.purpose.credential() && key.purpose != Purpose::Recovery) || public == [0; 32] {
            return Err(Error::Denied);
        }
        PublicKey::from_bytes(&public).map_err(|_| Error::Integrity)?;
        Ok(Self { key, public })
    }

    pub fn key(&self) -> KeyRef {
        self.key
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    fn info(&self) -> [u8; 6] {
        [b'R', b'S', b'H', b'2', 1, self.key.purpose as u8]
    }

    pub(super) fn context(&self, binding: Binding) -> Result<Vec<u8>> {
        let mut aad = binding.header(b"RSH2", self.key)?;
        aad.extend_from_slice(&self.public);
        Ok(aad)
    }

    pub fn escrow(&self, key: KeyRef, material: &KeyMaterial) -> Result<Escrow> {
        key.check()?;
        if self.key.purpose != Purpose::Recovery
            || key.installation != self.key.installation
            || key.purpose == Purpose::Recovery
        {
            return Err(Error::Denied);
        }
        let pin = Pin::new(key, material);
        Ok(Escrow {
            pin,
            recipient: *self,
            ciphertext: self.seal(pin.binding(), &material.0[..])?,
        })
    }

    pub fn seal(&self, binding: Binding, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.is_empty() || plaintext.len() > MAX_MESSAGE {
            return Err(Error::Denied);
        }
        let mut aad = self.context(binding)?;
        let public = PublicKey::from_bytes(&self.public).map_err(|_| Error::Integrity)?;
        let (enc, body) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Suite>(
            &OpModeS::Base,
            &public,
            &self.info(),
            plaintext,
            &aad,
        )
        .map_err(|_| Error::Integrity)?;
        aad.extend_from_slice(&enc.to_bytes());
        aad.extend_from_slice(&body);
        Ok(aad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpke_matches_rfc9180_a_2_1_sequence_zero() {
        fn decode(hex: &str) -> Vec<u8> {
            (0..hex.len())
                .step_by(2)
                .map(|p| u8::from_str_radix(&hex[p..p + 2], 16).unwrap())
                .collect()
        }
        let private = PrivateKey::from_bytes(&decode(
            "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
        ))
        .unwrap();
        let enc = Encapsulation::from_bytes(&decode(
            "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
        ))
        .unwrap();
        let body = decode(
            "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
        );
        let text = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Suite>(
            &OpModeR::Base,
            &private,
            &enc,
            b"Ode on a Grecian Urn",
            &body,
            b"Count-0",
        )
        .unwrap();
        assert_eq!(text, b"Beauty is truth, truth beauty");
    }
}
