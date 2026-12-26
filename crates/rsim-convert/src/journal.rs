//! Each completed unit has a private authenticated record. Its filename
//! reveals neither the old name nor the new one. The first record binds the
//! entire run. A partial write is never eligible for reuse.
use crate::{
    Failure::{Budget, Journal as Invalid},
    Result, require,
};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use rsim_store::{Hash as Id, codec::Digest};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
const LIMIT: usize = 64 * 1024 * 1024;
type Secret = Zeroizing<Digest>;

pub struct Journal {
    path: PathBuf,
    folder: File,
    names: Secret,
    key: Secret,
    binding: Digest,
}

fn random<const N: usize>() -> Result<[u8; N]> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let mut b = [0; N];
    SystemRandom::new().fill(&mut b).map_err(|_| Invalid)?;
    Ok(b)
}
impl Journal {
    pub fn open(path: &Path, key: Secret, binding: Digest) -> Result<Self> {
        require(
            path.is_absolute()
                && path.canonicalize().map_err(|_| Invalid)? == path
                && binding != [0; 32]
                && *key != [0; 32],
            Invalid,
        )?;
        let folder = File::open(path).map_err(|_| Invalid)?;
        let info = folder.metadata().map_err(|_| Invalid)?;
        require(
            info.is_dir()
                && info.uid() == rustix::process::geteuid().as_raw()
                && info.mode() & 0o7777 == 0o700,
            Invalid,
        )?;
        folder.try_lock().map_err(|_| Invalid)?;
        let names = Secret::new(blake3::derive_key(
            "rsim conversion journal names v1",
            &*key,
        ));
        let key = Secret::new(blake3::derive_key(
            "rsim conversion journal encryption v1",
            &*key,
        ));
        let journal = Self {
            folder,
            path: path.into(),
            names,
            key,
            binding,
        };
        match journal.get::<Id>(b"header")? {
            Some(saved) => require(saved.0 == binding, Invalid)?,
            None => {
                for e in fs::read_dir(path).map_err(|_| Invalid)? {
                    let e = e.map_err(|_| Invalid)?;
                    require(
                        e.file_name()
                            .to_str()
                            .is_some_and(|n| n.starts_with(".partial-"))
                            && e.file_type().map_err(|_| Invalid)?.is_file(),
                        Invalid,
                    )?;
                }
                journal.put(b"header", &Id(binding))?;
            }
        }
        Ok(journal)
    }

    fn location(&self, label: &[u8]) -> (PathBuf, Vec<u8>) {
        let id = Id(*blake3::keyed_hash(&self.names, label).as_bytes());
        let target = if label == b"header" {
            self.path.join("header")
        } else {
            self.path.join(id.to_string())
        };
        (
            target,
            [b"rsim.convert.record.v1\0".as_slice(), &self.binding, &id.0].concat(),
        )
    }

    pub fn get<T: DeserializeOwned>(&self, label: &[u8]) -> Result<Option<T>> {
        let (target, aad) = self.location(label);
        match fs::symlink_metadata(&target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Ok(info) => require(
                info.uid() == rustix::process::geteuid().as_raw() && info.mode() & 0o7777 == 0o600,
                Invalid,
            )?,
            _ => return Err(Invalid),
        }
        let mut frame = Vec::new();
        crate::legacy::regular(&target, (LIMIT + 40) as u64)
            .map_err(|_| Invalid)?
            .take((LIMIT + 41) as u64)
            .read_to_end(&mut frame)
            .map_err(|_| Invalid)?;
        require((40..=LIMIT + 40).contains(&frame.len()), Invalid)?;
        let nonce: [u8; 24] = frame[..24].try_into().map_err(|_| Invalid)?;
        let data = Zeroizing::new(
            XChaCha20Poly1305::new((&*self.key).into())
                .decrypt(
                    &nonce.into(),
                    Payload {
                        msg: &frame[24..],
                        aad: &aad,
                    },
                )
                .map_err(|_| Invalid)?,
        );
        Ok(Some(serde_json::from_slice(&data).map_err(|_| Invalid)?))
    }

    pub fn put(&self, label: &[u8], value: &impl Serialize) -> Result<()> {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        let (path, aad) = self.location(label);
        let nonce = random::<24>()?;
        let data = Zeroizing::new(serde_json::to_vec(value).map_err(|_| Invalid)?);
        require(data.len() <= LIMIT, Budget)?;
        let sealed = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &data,
                    aad: &aad,
                },
            )
            .map_err(|_| Invalid)?;
        let tmp = self.path.join(format!(".partial-{}", Id(random()?)));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|_| Invalid)?;
        file.write_all(&nonce)
            .and_then(|_| file.write_all(&sealed))
            .and_then(|_| file.sync_all())
            .map_err(|_| Invalid)?;
        renameat_with(CWD, &tmp, CWD, &path, RenameFlags::NOREPLACE).map_err(|_| Invalid)?;
        self.folder.sync_all().map_err(|_| Invalid)
    }
}
