//! Raw sections are addressed by the keyed hash of their original bytes.

use crate::segments::Context;
use crate::{Hash, Keys, StoreError};

pub(crate) fn seal(keys: &Keys, name: &Hash, plain: &[u8]) -> Result<Vec<u8>, StoreError> {
    Context::new("blob", &name.to_string()).seal(keys.encryption_key(), plain)
}

pub(crate) fn open(keys: &Keys, name: &Hash, bytes: Vec<u8>) -> Result<Vec<u8>, StoreError> {
    let plain = Context::new("blob", &name.to_string()).open(keys.encryption_key(), bytes)?;
    if keys.hash(&plain) != *name {
        return Err(StoreError::Integrity(format!(
            "blob {name} has the wrong content"
        )));
    }
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `N` random bytes from the operating system.
    fn random<const N: usize>() -> [u8; N] {
        let mut bytes = [0u8; N];
        getrandom::fill(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn a_blob_decrypts_only_with_its_keys_and_its_name() {
        let keys = Keys::new([1; 32], random());
        let plain = b"interfaces { ethernet eth0 }";
        let name = keys.hash(plain);
        let blob = seal(&keys, &name, plain).unwrap();
        assert!(!blob.windows(plain.len()).any(|w| w == plain));
        assert_eq!(open(&keys, &name, blob.clone()).unwrap(), plain);

        let wrong_wrap = Keys::new([1; 32], random());
        assert!(open(&wrong_wrap, &name, blob.clone()).is_err());
        let other = keys.hash(b"other");
        assert!(open(&keys, &other, blob.clone()).is_err());
        let mut flipped = blob.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(open(&keys, &name, flipped).is_err());
        assert!(open(&keys, &name, blob[..10].to_vec()).is_err());
    }
}
