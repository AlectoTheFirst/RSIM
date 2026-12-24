//! Record 15 authenticates a complete, ordered set of original and current
//! wrap references. The payload and its logical name do not change.
use super::{
    Error, Purpose, Reference, Result,
    cbor::{Decoder, Encoder},
    graph::{MAX_ENTRIES, count},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Redirect {
    pub original: Reference,
    pub current: Reference,
}

impl Redirect {
    fn check(&self) -> Result<()> {
        let a = &self.original;
        let b = &self.current;
        a.plaintext_length()?;
        b.plaintext_length()?;
        if !matches!(
            a.purpose,
            Purpose::RawSection
                | Purpose::TablePart
                | Purpose::DeviceManifest
                | Purpose::SnapshotManifest
                | Purpose::Checkpoint
        ) || a.object != b.object
            || a.purpose != b.purpose
            || a.length != b.length
            || a.digest != b.digest
            || a.wrap_version >= b.wrap_version
            || a.wrap_digest == b.wrap_digest
        {
            return Err(Error::Context);
        }
        Ok(())
    }
}

pub struct Page(pub Vec<Redirect>);

impl Page {
    pub fn recognizes(bytes: &[u8]) -> bool {
        bytes.starts_with(&[0x83, 15, 2])
    }

    fn check(&self) -> Result<()> {
        if self.0.is_empty()
            || self.0.len() > MAX_ENTRIES
            || self
                .0
                .windows(2)
                .any(|p| p[0].original.object >= p[1].original.object)
        {
            return Err(Error::Invalid);
        }
        for r in &self.0 {
            r.check()?;
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut e = Encoder(Vec::new());
        e.record(15, 3);
        e.array(self.0.len());
        for r in &self.0 {
            e.array(2);
            e.reference(&r.original);
            e.reference(&r.current);
        }
        e.finish()
    }

    pub fn decode(bytes: &[u8], budget: usize) -> Result<Self> {
        let mut d = Decoder::new(bytes)?;
        d.record(15, 3)?;
        let n = count::<Redirect>(&mut d, budget)?;
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            if d.array(2)? != 2 {
                return Err(Error::Invalid);
            }
            entries.push(Redirect {
                original: d.reference()?,
                current: d.reference()?,
            });
        }
        d.finish()?;
        let page = Self(entries);
        page.check()?;
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registry_redirects_cannot_substitute_payload_or_lower_wrap_version() {
        let original = Reference {
            purpose: Purpose::Checkpoint,
            object: [2; 32],
            length: 222,
            digest: [3; 32],
            wrap_version: 1,
            wrap_digest: [4; 32],
        };
        let current = Reference {
            wrap_version: 3,
            wrap_digest: [5; 32],
            ..original
        };
        let r = Redirect { original, current };
        let bytes = Page(vec![r]).encode().unwrap();
        assert_eq!(&bytes[..4], &[0x83, 15, 2, 0x81]);
        assert!(Page::recognizes(&bytes));
        assert!(Page::decode(&bytes, 4096).unwrap().0 == [r]);
        assert!(Page::decode(&bytes, 1).is_err());
        assert!(Page(vec![r, r]).encode().is_err());
        for invalid in [
            Reference {
                digest: [8; 32],
                ..current
            },
            Reference {
                object: [9; 32],
                ..current
            },
            Reference {
                purpose: Purpose::RawSection,
                ..current
            },
            Reference {
                length: 223,
                ..current
            },
            Reference {
                wrap_version: 1,
                ..current
            },
            Reference {
                wrap_digest: original.wrap_digest,
                ..current
            },
        ] {
            assert!(
                Page(vec![Redirect {
                    original,
                    current: invalid
                }])
                .encode()
                .is_err()
            );
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(Page::decode(&trailing, 4096).is_err());
    }
}
