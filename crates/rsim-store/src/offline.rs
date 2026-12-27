//! Offline operations hold the source lock until publication. Only verified
//! files reach the destination, which must be a new data folder.

use std::fs::{self, File, TryLockError};
use std::path::{Path, PathBuf};

use crate::error::file_id;
use crate::key_files::Files;
use crate::{Keys, Store, StoreError, envelope, legacy};

pub(crate) fn require_regular(path: &Path) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(path).map_err(|e| StoreError::io(path, e))?;
    if !meta.is_file() {
        return Err(StoreError::Invalid(format!(
            "expected a regular file at {}",
            file_id(path)
        )));
    }
    Ok(())
}

pub(crate) fn require_directory(path: &Path) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(path).map_err(|e| StoreError::io(path, e))?;
    if !meta.is_dir() {
        return Err(StoreError::Invalid(format!(
            "expected a directory at {}",
            file_id(path)
        )));
    }
    Ok(())
}

fn offline(dir: &Path) -> Result<File, StoreError> {
    require_directory(dir)?;
    let path = dir.join("LOCK");
    require_regular(&path)?;
    let lock = File::open(&path).map_err(|e| StoreError::io(&path, e))?;
    lock.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => {
            StoreError::Conflict("stop collection and pruning first".into())
        }
        TryLockError::Error(e) => StoreError::io(&path, e),
    })?;
    Ok(lock)
}

/// Verify a stopped store using its separately recovered key files.
pub fn verify_store(data: &Path) -> Result<(), StoreError> {
    let dir = data.join("store");
    let _lock = offline(&dir)?;
    Store::open_read(dir, Keys::load_for(data)?)?.verify()
}

/// Convert the retained history of a stopped v0.1.23 data folder.
pub fn convert_store(source: &Path, data: &Path) -> Result<(), StoreError> {
    let dest = Destination::new(source, data)?;
    let _lock = offline(&source.join("store"))?;
    dest.keys.check_new()?;
    let old = legacy::keys(source)?;
    let (seed, sealed) = envelope::seal_keys(old.naming_key())?;
    let keys = envelope::open(&seed[..], &sealed)?;
    let store = Store::open(dest.store(), keys)?;
    legacy::convert(&source.join("store"), &old, &store)?;
    store.verify()?;
    drop(store);
    dest.keys.publish(&seed[..], &sealed)?;
    dest.publish()
}

/// Restore an offline backup. Use the key files configured for the new
/// data folder. The backup contains only the store, never its keys.
pub fn restore_store(backup: &Path, data: &Path) -> Result<(), StoreError> {
    let dest = Destination::new(backup, data)?;
    let source = backup.join("store");
    let _lock = offline(&source)?;
    let keys = dest.keys.load()?;
    Store::open_read(&source, keys.clone())?.verify()?;
    copy_store(&source, &dest.store())?;
    Store::open_read(dest.store(), keys)?.verify()?;
    dest.publish()
}

fn copy_store(source: &Path, dest: &Path) -> Result<(), StoreError> {
    require_directory(source)?;
    fs::create_dir(dest).map_err(|e| StoreError::io(dest, e))?;
    for entry in fs::read_dir(source).map_err(|e| StoreError::io(source, e))? {
        let entry = entry.map_err(|e| StoreError::io(source, e))?;
        let path = entry.path();
        let target = dest.join(entry.file_name());
        if entry
            .file_type()
            .map_err(|e| StoreError::io(&path, e))?
            .is_dir()
        {
            copy_store(&path, &target)?;
        } else {
            require_regular(&path)?;
            fs::copy(&path, &target).map_err(|e| StoreError::io(&target, e))?;
        }
    }
    Ok(())
}

struct Destination {
    data: PathBuf,
    keys: Files,
    stage: tempfile::TempDir,
}

impl Destination {
    fn new(source: &Path, data: &Path) -> Result<Self, StoreError> {
        require_directory(source)?;
        let source = source
            .canonicalize()
            .map_err(|e| StoreError::io(source, e))?;
        let data = std::path::absolute(data).map_err(|e| StoreError::io(data, e))?;
        match fs::symlink_metadata(&data) {
            Ok(_) => return Err(StoreError::Conflict("use a new data folder".into())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(StoreError::io(&data, e)),
        }
        let keys = Files::configured(&data)?;
        keys.outside(&source)?;
        let parent = data
            .parent()
            .ok_or_else(|| StoreError::Invalid("missing destination parent".into()))?;
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let stage = builder
            .tempdir_in(parent)
            .map_err(|e| StoreError::io(parent, e))?;
        Ok(Self { data, keys, stage })
    }

    fn store(&self) -> PathBuf {
        self.stage.path().join("store")
    }

    fn publish(self) -> Result<(), StoreError> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(&self.data)
            .map_err(|e| StoreError::io(&self.data, e))?;
        let dest = self.data.join("store");
        fs::rename(self.store(), &dest).map_err(|e| StoreError::io(&dest, e))
    }
}
