//! A single CMS AuthEnvelopedData recipient protects both keys of a store.

use std::fmt::Write;

use stillpost::{cms, crypto};
use zeroize::Zeroizing;

use crate::{Keys, StoreError};

type PrivateSeed = Zeroizing<[u8; crypto::MLKEM1024_SEED_SIZE]>;

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, StoreError> {
    let mut bytes = Zeroizing::new([0; N]);
    crypto::random_bytes(&mut bytes[..])
        .map_err(|_| StoreError::Invalid("generate store keys failed".into()))?;
    Ok(bytes)
}

fn recipient(seed: &[u8]) -> Result<crypto::DecapKey, StoreError> {
    crypto::mlkem_from_seed(seed)
        .map_err(|_| StoreError::Invalid("read ML-KEM-1024 private seed".into()))
}

fn fingerprint(key: &crypto::DecapKey) -> Vec<u8> {
    crypto::fingerprint(&crypto::mlkem_spki(key))
}

pub(crate) fn provision() -> Result<(PrivateSeed, Vec<u8>), StoreError> {
    let hash = random::<32>()?;
    seal_keys(&hash)
}

pub(crate) fn seal_keys(hash: &[u8; 32]) -> Result<(PrivateSeed, Vec<u8>), StoreError> {
    let seed: PrivateSeed = random()?;
    let key = recipient(&seed[..])?;
    let encryption = random::<32>()?;

    // Keep the 2 lines of Keys::from_hex inside the authenticated content.
    let mut text = Zeroizing::new(String::with_capacity(130));
    for bytes in [hash, &encryption] {
        for byte in bytes.iter() {
            write!(text, "{byte:02x}").expect("write to String");
        }
        text.push('\n');
    }
    let envelope = cms::encrypt(text.as_bytes(), &fingerprint(&key), key.encapsulation_key())
        .map_err(|_| StoreError::Integrity("seal store keys".into()))?;
    Ok((seed, envelope))
}

pub(crate) fn open(seed: &[u8], envelope: &[u8]) -> Result<Keys, StoreError> {
    let key = recipient(seed)?;
    let plaintext = Zeroizing::new(
        cms::decrypt(envelope, &fingerprint(&key), &key)
            .map_err(|_| StoreError::Integrity("open store key envelope".into()))?,
    );
    let invalid = || StoreError::Invalid("read store keys from envelope".into());
    let text = std::str::from_utf8(&plaintext).map_err(|_| invalid())?;
    if text.len() != 130 || !text.ends_with('\n') || text.lines().count() != 2 {
        return Err(invalid());
    }
    Keys::from_hex(text).map_err(|_| invalid())
}

#[test]
fn separate_files_recover_both_keys_after_reopen() {
    let private = tempfile::NamedTempFile::new().unwrap().into_temp_path();
    let sealed = tempfile::NamedTempFile::new().unwrap().into_temp_path();
    let identifiers = |keys: Keys| {
        (
            keys.hash(b"capture"),
            crate::Hash(*blake3::keyed_hash(keys.encryption_key(), b"capture").as_bytes()),
        )
    };
    let expected = {
        let (seed, envelope) = provision().unwrap();
        std::fs::write(&private, &seed[..]).unwrap();
        std::fs::write(&sealed, &envelope).unwrap();
        identifiers(open(&seed[..], &envelope).unwrap())
    };
    let seed = Zeroizing::new(std::fs::read(private).unwrap());
    let envelope = std::fs::read(sealed).unwrap();
    let actual = identifiers(open(&seed, &envelope).unwrap());
    assert_eq!(expected, actual);
    assert_ne!(actual.0, actual.1);
}

#[test]
fn wrong_private_seed_and_corrupt_envelopes_fail() {
    let (seed, mut envelope) = provision().unwrap();
    let wrong: PrivateSeed = random().unwrap();
    assert!(matches!(
        open(&wrong[..], &envelope),
        Err(StoreError::Integrity(_))
    ));
    for len in [0, 1, envelope.len() - 1] {
        assert!(
            matches!(
                open(&seed[..], &envelope[..len]),
                Err(StoreError::Integrity(_))
            ),
            "len {len}"
        );
    }
    *envelope.last_mut().unwrap() ^= 1;
    assert!(matches!(
        open(&seed[..], &envelope),
        Err(StoreError::Integrity(_))
    ));
}

#[test]
fn malformed_key_material_stays_out_of_errors() {
    let (seed, envelope) = provision().unwrap();
    let marker = "synthetic-secret";
    let err = open(marker.as_bytes(), &envelope).unwrap_err();
    assert!(!format!("{err:?} {err}").contains(marker));

    let key = recipient(&seed[..]).unwrap();
    let text = format!("{}\n{}\n", marker.repeat(4), "02".repeat(32));
    let sealed =
        cms::encrypt(text.as_bytes(), &fingerprint(&key), key.encapsulation_key()).unwrap();
    let err = open(&seed[..], &sealed).unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)));
    assert!(!format!("{err:?} {err}").contains(marker));
}

#[test]
fn a_symmetric_only_recipient_is_rejected() {
    let seed: PrivateSeed = random().unwrap();
    let text = format!("{}\n{}\n", "01".repeat(32), "02".repeat(32));
    let sealed = cms::encrypt_kek(text.as_bytes(), b"group", &[3; 32]).unwrap();
    assert!(matches!(
        open(&seed[..], &sealed),
        Err(StoreError::Integrity(_))
    ));
}
