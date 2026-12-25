//! Retain one frozen set on an independent provider. The receiver can verify
//! ciphertext and signatures. Only an authorized restore can verify the dump.
use super::*;

pub struct Cut {
    pub source: (u64, u64),
    pub installation: Installation,
    pub descriptor: Digest,
    pub registry: Digest,
    pub envelopes: [Digest; 3],
    pub max_files: usize,
    pub max_bytes: u64,
}

fn names(store: &Store, limit: usize) -> Result<BTreeSet<String>> {
    let dir = rustix::fs::Dir::read_from(&store.root).map_err(storage)?;
    let mut list = BTreeSet::new();
    for entry in dir {
        let item = entry.map_err(storage)?;
        let name = item.file_name().to_str().map_err(storage)?;
        if matches!(name, "." | "..") {
            continue;
        }
        if list.len() >= limit || name.len() > 149 || !list.insert(name.to_owned()) {
            return Err(Error::Limit);
        }
    }
    Ok(list)
}

fn copy(name: &str, bytes: &[u8], target: &Store) -> Result<()> {
    target.append(name, bytes)?;
    let mut reopened = vec![0; bytes.len()];
    Store::exact(&mut target.file(name, false)?, &mut reopened)?;
    if bytes != reopened {
        return Err(Error::Integrity);
    }
    Ok(())
}

impl Store {
    pub fn retain_cut(
        &self,
        target: &Store,
        cut: &Cut,
        check: impl Fn() -> Result<()>,
    ) -> Result<(usize, u64)> {
        check()?;
        if self.identity != cut.source
            || self.identity == target.identity
            || target.shared
            || cut.max_files == 0
            || cut.max_bytes == 0
            || cut.installation == [0; 16]
            || !names(target, 1)?.is_empty()
        {
            return Err(Error::Conflict);
        }
        let mut fixed = BTreeMap::new();
        fixed.insert(signed_name(false, cut.descriptor), cut.descriptor);
        fixed.insert(signed_name(true, cut.registry), cut.registry);
        for id in cut.envelopes {
            fixed.insert(format!("b-{}", crate::Hash(id)), id);
        }
        let list = names(self, cut.max_files)?;
        if fixed.len() != 5 || !fixed.keys().all(|name| list.contains(name)) {
            return Err(Error::Integrity);
        }
        let mut payloads = BTreeMap::new();
        let mut wraps = BTreeMap::new();
        let mut size = 0u64;
        for name in &list {
            check()?;
            let mut file = self.file(name, false)?;
            let n = file.metadata().map_err(storage)?.len();
            size = size.checked_add(n).ok_or(Error::Limit)?;
            if size > cut.max_bytes || n > (codec::MAX_PLAINTEXT + codec::PAYLOAD_OVERHEAD) as u64 {
                return Err(Error::Limit);
            }
            let mut bytes = vec![0; n as usize];
            Self::exact(&mut file, &mut bytes)?;
            let digest = sha256(&bytes);
            if let Some(expected) = fixed.get(name) {
                if digest != *expected || !(65..=4096).contains(&n) {
                    return Err(Error::Integrity);
                }
            } else {
                if bytes.len() < codec::PAYLOAD_OVERHEAD
                    || bytes[4] != 1
                    || bytes[6..22] != cut.installation
                {
                    return Err(Error::Integrity);
                }
                let object: [u8; 32] = bytes[22..54].try_into().map_err(storage)?;
                let purpose = Purpose::try_from(u64::from(bytes[5]))?;
                let id = crate::Hash(object);
                match &bytes[..4] {
                    b"RSB2" => {
                        let len = u64::from_be_bytes(bytes[54..62].try_into().map_err(storage)?);
                        if *name != format!("p-{id}")
                            || len != n - codec::PAYLOAD_OVERHEAD as u64
                            || payloads.insert(object, (purpose, digest)).is_some()
                        {
                            return Err(Error::Integrity);
                        }
                    }
                    b"RSW2" if bytes.len() == WRAP_LENGTH => {
                        let version =
                            u64::from_be_bytes(bytes[86..94].try_into().map_err(storage)?);
                        let payload = bytes[94..126].try_into().map_err(storage)?;
                        if version == 0
                            || *name != format!("w-{id}-{version:016x}-{}", crate::Hash(digest))
                            || wraps.insert(object, (purpose, payload)).is_some()
                        {
                            return Err(Error::Integrity);
                        }
                    }
                    _ => return Err(Error::Integrity),
                }
            }
            check()?;
            copy(name, &bytes, target)?;
        }
        if payloads.is_empty()
            || wraps != payloads
            || names(self, cut.max_files)? != list
            || names(target, cut.max_files)? != list
        {
            return Err(Error::Integrity);
        }
        target.sync()?;
        check()?;
        Ok((list.len(), size))
    }
}
