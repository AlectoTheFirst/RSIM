//! Provisioning and read-only access to the two files outside the data folder.

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::error::file_id;
use crate::{Keys, StoreError, envelope};

pub(crate) struct Files {
    data: PathBuf,
    envelope: PathBuf,
    private: PathBuf,
}

impl Keys {
    /// Creates a new key pair and envelope for a new store. Never replaces files.
    pub fn provision_for(data: &Path) -> Result<Self, StoreError> {
        Files::configured(data)?.provision()
    }

    /// Reads the configured key files without creating or changing any files.
    pub fn load_for(data: &Path) -> Result<Self, StoreError> {
        Files::configured(data)?.load()
    }

    /// Provisions at explicit absolute paths outside the data folder.
    pub fn provision_at(data: &Path, envelope: &Path, private: &Path) -> Result<Self, StoreError> {
        Files::new(data, Some(envelope), Some(private))?.provision()
    }

    /// Reads the envelope and private seed at explicit absolute paths.
    pub fn load_from(data: &Path, envelope: &Path, private: &Path) -> Result<Self, StoreError> {
        Files::new(data, Some(envelope), Some(private))?.load()
    }
}

// Provisioning can precede the first mount of the data folder. Resolve every
// existing ancestor, including symlinks, before comparing the paths.
fn resolve(path: &Path) -> Result<PathBuf, StoreError> {
    let path = std::path::absolute(path).map_err(|e| StoreError::io(path, e))?;
    let mut existing = path.as_path();
    let mut suffix = Vec::new();
    loop {
        match fs::symlink_metadata(existing) {
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let name = existing
                    .file_name()
                    .ok_or_else(|| StoreError::io(existing, e))?;
                suffix.push(name);
                existing = existing.parent().expect("path with a file name");
            }
            Err(e) => return Err(StoreError::io(existing, e)),
        }
    }
    let mut resolved = existing
        .canonicalize()
        .map_err(|e| StoreError::io(existing, e))?;
    resolved.extend(suffix.into_iter().rev());
    Ok(resolved)
}

impl Files {
    pub(crate) fn configured(data: &Path) -> Result<Self, StoreError> {
        let envelope = std::env::var_os("RSIM_STORE_ENVELOPE").map(PathBuf::from);
        let private = std::env::var_os("RSIM_STORE_PRIVATE_KEY").map(PathBuf::from);
        Self::new(data, envelope.as_deref(), private.as_deref())
    }

    fn new(
        data: &Path,
        envelope: Option<&Path>,
        private: Option<&Path>,
    ) -> Result<Self, StoreError> {
        let data = resolve(data)?;
        let (envelope, private) =
            match (envelope, private) {
                (None, None) => {
                    let dir = data.with_added_extension("snapshot-keys");
                    (dir.join("envelope.cms"), dir.join("private.key"))
                }
                (Some(e), Some(p)) if e.is_absolute() && p.is_absolute() => {
                    (e.to_owned(), p.to_owned())
                }
                _ => return Err(StoreError::Invalid(
                    "set RSIM_STORE_ENVELOPE and RSIM_STORE_PRIVATE_KEY together to absolute paths"
                        .into(),
                )),
            };
        let envelope = resolve(&envelope)?;
        let private = resolve(&private)?;
        if envelope.starts_with(&data)
            || private.starts_with(&data)
            || data.starts_with(&envelope)
            || data.starts_with(&private)
            || envelope.starts_with(&private)
            || private.starts_with(&envelope)
        {
            return Err(StoreError::Invalid(
                "store keys need separate files outside the data folder".into(),
            ));
        }
        Ok(Self {
            data,
            envelope,
            private,
        })
    }

    pub(crate) fn outside(&self, source: &Path) -> Result<(), StoreError> {
        if [&self.data, &self.envelope, &self.private]
            .iter()
            .any(|p| p.starts_with(source))
        {
            return Err(StoreError::Invalid(
                "keep the destination and key files outside the source".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn check_new(&self) -> Result<(), StoreError> {
        for path in [&self.data.join("keys"), &self.envelope, &self.private] {
            match fs::symlink_metadata(path) {
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(StoreError::io(path, e)),
                Ok(_) => {
                    return Err(StoreError::Conflict(format!(
                        "cannot provision over {}",
                        file_id(path)
                    )));
                }
            }
        }
        let store = self.data.join("store");
        if store.is_symlink() {
            return Err(StoreError::Conflict(
                "cannot provision through a store link".into(),
            ));
        }
        match fs::read_dir(&store) {
            Ok(mut entries) => {
                if entries.next().is_some() {
                    return Err(StoreError::Conflict(
                        "cannot provision an existing store".into(),
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(StoreError::io(&store, e)),
        }
        Ok(())
    }

    fn provision(&self) -> Result<Keys, StoreError> {
        self.check_new()?;
        let (seed, sealed) = envelope::provision()?;
        let keys = envelope::open(&seed[..], &sealed)?;
        self.publish(&seed[..], &sealed)?;
        Ok(keys)
    }

    pub(crate) fn publish(&self, seed: &[u8], sealed: &[u8]) -> Result<(), StoreError> {
        let private = stage(&self.private, seed)?;
        let envelope = stage(&self.envelope, sealed)?;
        private
            .persist_noclobber(&self.private)
            .map_err(|e| StoreError::io(&self.private, e.error))?;
        envelope
            .persist_noclobber(&self.envelope)
            .map_err(|e| StoreError::io(&self.envelope, e.error))?;
        Ok(())
    }

    pub(crate) fn load(&self) -> Result<Keys, StoreError> {
        let seed = read(&self.private, stillpost::crypto::MLKEM1024_SEED_SIZE as u64)?;
        // Bound the input before DER decoding. A single recipient and both keys fit in 4 KiB.
        let sealed = read(&self.envelope, 4096)?;
        envelope::open(&seed, &sealed).map_err(|error| {
            let path = if seed.len() == stillpost::crypto::MLKEM1024_SEED_SIZE {
                &self.envelope
            } else {
                &self.private
            };
            let detail = format!("open store keys from {}", file_id(path));
            match error {
                StoreError::Integrity(_) => StoreError::Integrity(detail),
                _ => StoreError::Invalid(detail),
            }
        })
    }
}

fn stage(path: &Path, bytes: &[u8]) -> Result<NamedTempFile, StoreError> {
    let dir = path.parent().expect("absolute key file path");
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .recursive(true)
        .create(dir)
        .map_err(|e| StoreError::io(dir, e))?;
    let mut file = NamedTempFile::new_in(dir).map_err(|e| StoreError::io(path, e))?;
    file.write_all(bytes)
        .and_then(|_| file.as_file().sync_all())
        .map_err(|e| StoreError::io(path, e))?;
    Ok(file)
}

pub(crate) fn read(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let invalid = || StoreError::Invalid(format!("read restricted key {}", file_id(path)));
    if !fs::metadata(path)
        .map_err(|e| StoreError::io(path, e))?
        .is_file()
    {
        return Err(invalid());
    }
    let file = File::open(path).map_err(|e| StoreError::io(path, e))?;
    let meta = file.metadata().map_err(|e| StoreError::io(path, e))?;
    if !meta.is_file() || meta.len() > limit {
        return Err(invalid());
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::mode(&meta) & 0o137 != 0 {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit as usize + 1));
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| StoreError::io(path, e))?;
    if bytes.len() as u64 > limit {
        return Err(invalid());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provision_before_the_data_mount_and_never_overwrite() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("nested/data.v1");
        let files = Files::new(&data, None, None).unwrap();
        assert!(files.load().is_err());
        assert!(!files.envelope.exists());
        assert!(!files.private.exists());
        let keys = files.provision().unwrap();
        assert!(!data.exists());
        let dir = root.path().join("nested/data.v1.snapshot-keys");
        let envelope = dir.join("envelope.cms");
        let private = dir.join("private.key");
        assert!(Keys::provision_at(&data, &envelope, &private).is_err());
        fs::create_dir(&data).unwrap();
        let reopened = Keys::load_from(&data, &envelope, &private).unwrap();
        assert_eq!(keys.hash(b"capture"), reopened.hash(b"capture"));
        assert_eq!(fs::read_dir(&data).unwrap().count(), 0);
    }

    #[test]
    fn existing_store_and_legacy_keys_block_provisioning() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let files = Files::new(&data, None, None).unwrap();
        fs::create_dir_all(data.join("store")).unwrap();
        fs::write(data.join("store/HEAD"), b"1").unwrap();
        assert!(files.provision().is_err());
        let legacy = root.path().join("old");
        fs::create_dir(&legacy).unwrap();
        fs::write(legacy.join("keys"), b"old keys").unwrap();
        let files = Files::new(&legacy, None, None).unwrap();
        assert!(files.provision().is_err());
        assert!(files.load().is_err());
        assert!(!files.private.exists());
    }

    #[test]
    fn require_separate_absolute_paths_outside_the_data_folder() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let key = root.path().join("key");
        assert!(Files::new(&data, Some(&key), None).is_err());
        assert!(Files::new(&data, None, Some(&key)).is_err());
        assert!(Files::new(&data, Some(&key), Some(Path::new("relative"))).is_err());
        assert!(Keys::provision_at(&data, &key, &key).is_err());
        assert!(Keys::provision_at(&data, &key, &data.join("secret")).is_err());
        assert!(!key.exists());
        assert!(!data.exists());
    }

    #[test]
    fn malformed_files_do_not_disclose_the_path_or_contents() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let envelope = root.path().join("sealed");
        let private = root.path().join("private-path");
        Keys::provision_at(&data, &envelope, &private).unwrap();
        fs::write(&private, b"secret-input").unwrap();
        let error = Keys::load_from(&data, &envelope, &private).unwrap_err();
        let message = format!("{error} {error:?}");
        assert!(!message.contains("private-path"));
        assert!(!message.contains("secret-input"));
        assert!(Keys::provision_at(&data, &envelope, &private).is_err());
        assert_eq!(fs::read(&private).unwrap(), b"secret-input");
    }

    #[cfg(unix)]
    #[test]
    fn mounted_keys_allow_group_read_and_reject_world_read_and_data_aliases() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        fs::create_dir(&data).unwrap();
        let alias = root.path().join("alias");
        symlink(&data, &alias).unwrap();
        let envelope = root.path().join("sealed");
        assert!(Keys::provision_at(&data, &envelope, &alias.join("private")).is_err());
        let private = root.path().join("private");
        Keys::provision_at(&data, &envelope, &private).unwrap();
        for path in [&envelope, &private] {
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
            fs::set_permissions(path, fs::Permissions::from_mode(0o440)).unwrap();
        }
        let link = root.path().join("mounted");
        symlink(&private, &link).unwrap();
        Keys::load_from(&data, &envelope, &link).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(Keys::load_from(&data, &envelope, &link).is_err());
    }
}
