mod retention;
use super::*;
pub use retention::Cut;
use rustix::fs::{CWD, Mode, OFlags, RenameFlags, ResolveFlags, openat2, renameat_with};
use rustix::io::Errno;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    Partial,
    BeforeFileSync,
    AfterFileSync,
    BeforeDirectorySync,
    AfterDirectorySync,
}

pub(super) fn payload_name(reference: &Reference) -> String {
    format!("p-{}", crate::Hash(reference.object))
}

pub(super) fn wrap_name(reference: &Reference) -> String {
    format!(
        "w-{}-{:016x}-{}",
        crate::Hash(reference.object),
        reference.wrap_version,
        crate::Hash(reference.wrap_digest)
    )
}

pub(super) fn signed_name(registry: bool, digest: Digest) -> String {
    format!(
        "{}-{}",
        if registry { 'r' } else { 'd' },
        crate::Hash(digest)
    )
}

fn storage<T>(_: T) -> Error {
    Error::Storage
}

impl Store {
    /// The pre-provisioned directory is the durable root. A shared root gives
    /// its group read access to ciphertext. Only its owner can create files.
    pub fn open(root: &Path) -> Result<Self> {
        if !root.is_absolute() {
            return Err(Error::Storage);
        }
        let root = File::from(
            openat2(
                CWD,
                root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS,
            )
            .map_err(storage)?,
        );
        let meta = root.metadata().map_err(storage)?;
        let shared = match meta.mode() & 0o7777 {
            0o500 | 0o700 if meta.uid() == rustix::process::geteuid().as_raw() => false,
            0o550 | 0o750 => true,
            _ => return Err(Error::Storage),
        };
        Ok(Self {
            identity: (meta.dev(), meta.ino()),
            root,
            shared,
            #[cfg(test)]
            fault: std::sync::Mutex::new(None),
        })
    }

    fn file(&self, name: &str, create: bool) -> Result<File> {
        let permissions = if self.shared {
            Mode::RUSR | Mode::RGRP
        } else {
            Mode::RUSR
        };
        let (flags, mode) = if create {
            (OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY, permissions)
        } else {
            (OFlags::RDONLY, Mode::empty())
        };
        let file = File::from(
            openat2(
                &self.root,
                name,
                flags | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                mode,
                ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
            )
            .map_err(|error| match error {
                Errno::EXIST => Error::Conflict,
                Errno::NOENT | Errno::LOOP => Error::Integrity,
                _ => Error::Storage,
            })?,
        );
        let root = self.root.metadata().map_err(storage)?;
        let meta = file.metadata().map_err(storage)?;
        if !meta.is_file()
            || meta.dev() != self.identity.0
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != permissions.bits()
            || meta.uid() != root.uid()
            || (self.shared && meta.gid() != root.gid())
        {
            return Err(Error::Integrity);
        }
        Ok(file)
    }

    #[cfg(test)]
    fn inject(&self, event: Fault) -> Result<()> {
        let mut fault = self.fault.lock().unwrap();
        if *fault == Some(event) {
            *fault = None;
            return Err(Error::Storage);
        }
        Ok(())
    }

    // One flat namespace makes the root the sole affected directory.
    // A failure leaves a unique, unreachable object. A retry stages a new ID.
    fn append(&self, name: &str, bytes: &[u8]) -> Result<()> {
        use aws_lc_rs::rand::{SecureRandom, SystemRandom};
        let mut id = [0; 32];
        SystemRandom::new().fill(&mut id).map_err(storage)?;
        let staging = format!("tmp-{}", crate::Hash(id));
        let mut file = self.file(&staging, true)?;
        #[cfg(test)]
        if self.inject(Fault::Partial).is_err() {
            file.write_all(&bytes[..bytes.len() / 2]).map_err(storage)?;
            return Err(Error::Storage);
        }
        file.write_all(bytes).map_err(storage)?;
        #[cfg(test)]
        self.inject(Fault::BeforeFileSync)?;
        file.sync_all().map_err(storage)?;
        #[cfg(test)]
        self.inject(Fault::AfterFileSync)?;
        renameat_with(
            &self.root,
            staging.as_str(),
            &self.root,
            name,
            RenameFlags::NOREPLACE,
        )
        .map_err(|error| {
            if error == Errno::EXIST {
                Error::Conflict
            } else {
                Error::Storage
            }
        })?;
        #[cfg(test)]
        self.inject(Fault::BeforeDirectorySync)?;
        self.sync()?;
        #[cfg(test)]
        self.inject(Fault::AfterDirectorySync)?;
        Ok(())
    }

    pub(super) fn sync(&self) -> Result<()> {
        self.root.sync_all().map_err(storage)
    }

    fn exact(file: &mut File, bytes: &mut [u8]) -> Result<()> {
        if file.metadata().map_err(storage)?.len() != bytes.len() as u64 {
            return Err(Error::Integrity);
        }
        file.read_exact(bytes).map_err(storage)?;
        if file.read(&mut [0]).map_err(storage)? != 0 {
            return Err(Error::Integrity);
        }
        // A restart may find a complete file whose original sync failed.
        file.sync_all().map_err(storage)
    }

    pub(super) fn signed(&self, registry: bool, digest: Digest) -> Result<Vec<u8>> {
        let mut file = self.file(&signed_name(registry, digest), false)?;
        let n = file.metadata().map_err(storage)?.len();
        if !(65..=4096).contains(&n) {
            return Err(Error::Integrity);
        }
        let mut bytes = vec![0; n as usize];
        Self::exact(&mut file, &mut bytes)?;
        Ok(bytes)
    }

    pub(super) fn files(
        &self,
        access: &impl Access,
        reference: &Reference,
        payload: &mut [u8],
        wrap: &mut [u8; WRAP_LENGTH],
    ) -> Result<()> {
        self.read_pair(&|| access.check(), reference, payload, wrap)
    }

    /// Recheck both immutable files on restart without opening an unpinned
    /// plaintext object. Full verification still precedes delivery of the graph.
    pub fn verify_staged(&self, access: &impl Access, reference: &Reference) -> Result<()> {
        let bytes = reference.plaintext_length()? + codec::PAYLOAD_OVERHEAD;
        self.files(
            access,
            reference,
            &mut vec![0; bytes],
            &mut [0; WRAP_LENGTH],
        )
    }

    fn read_pair(
        &self,
        check: &impl Fn() -> Result<()>,
        reference: &Reference,
        payload: &mut [u8],
        wrap: &mut [u8; WRAP_LENGTH],
    ) -> Result<()> {
        reference.plaintext_length()?;
        if payload.len() as u64 != reference.length {
            return Err(Error::Integrity);
        }
        check()?;
        Self::exact(&mut self.file(&payload_name(reference), false)?, payload)?;
        check()?;
        Self::exact(&mut self.file(&wrap_name(reference), false)?, wrap)?;
        check()?;
        if sha256(payload) != reference.digest || sha256(wrap) != reference.wrap_digest {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    /// Copy an exact, pinned payload and wrap, including later wrap versions.
    /// The backup caller needs no store decryption capability.
    pub fn copy_pinned(
        &self,
        destination: &Store,
        graph: &dyn CopySource,
        reference: &Reference,
        check: &impl Fn() -> Result<()>,
    ) -> Result<()> {
        graph.check_member(self, reference)?;
        if self.identity == destination.identity {
            return Err(Error::Conflict);
        }
        let mut payload = vec![0; reference.plaintext_length()? + crate::codec::PAYLOAD_OVERHEAD];
        let mut wrap = [0; WRAP_LENGTH];
        self.read_pair(check, reference, &mut payload, &mut wrap)?;
        destination.append(&payload_name(reference), &payload)?;
        check()?;
        destination.append(&wrap_name(reference), &wrap)?;
        destination.read_pair(check, reference, &mut payload, &mut wrap)
    }

    /// Check exact lengths and both digests before delivering backup ciphertext.
    pub fn read_backup<T>(
        &self,
        reference: &Reference,
        check: &impl Fn() -> Result<()>,
        receive: impl FnOnce(&[u8], &[u8]) -> Result<T>,
    ) -> Result<T> {
        use crate::codec::Purpose;
        if !matches!(
            reference.purpose,
            Purpose::BackupManifest | Purpose::BackupChunk
        ) {
            return Err(Error::Integrity);
        }
        let mut payload = vec![0; reference.plaintext_length()? + crate::codec::PAYLOAD_OVERHEAD];
        let mut wrap = [0; WRAP_LENGTH];
        self.read_pair(check, reference, &mut payload, &mut wrap)?;
        receive(&payload, &wrap)
    }

    /// Reopen the exact encrypted policy approved by the operator.
    pub fn staged_policy(&self, digest: Digest, access: &impl Access) -> Result<Sealed> {
        access.check()?;
        let reference = Reference::decode(&self.envelope(digest)?)?;
        reference.require(Purpose::OperationalTrust)?;
        let mut payload = vec![0; reference.plaintext_length()? + codec::PAYLOAD_OVERHEAD];
        let mut wrap = [0; WRAP_LENGTH];
        self.read_pair(&|| access.check(), &reference, &mut payload, &mut wrap)?;
        Ok(Sealed {
            reference,
            payload,
            wrap: wrap.to_vec(),
        })
    }

    pub fn put_envelope(&self, bytes: &[u8]) -> Result<Digest> {
        if !(65..=4096).contains(&bytes.len()) {
            return Err(Error::Integrity);
        }
        let digest = sha256(bytes);
        self.append(&format!("b-{}", crate::Hash(digest)), bytes)?;
        if self.envelope(digest)? != bytes {
            return Err(Error::Integrity);
        }
        Ok(digest)
    }

    pub fn envelope(&self, digest: Digest) -> Result<Vec<u8>> {
        let mut file = self.file(&format!("b-{}", crate::Hash(digest)), false)?;
        let n = file.metadata().map_err(storage)?.len();
        if !(65..=4096).contains(&n) {
            return Err(Error::Integrity);
        }
        let mut bytes = vec![0; n as usize];
        Self::exact(&mut file, &mut bytes)?;
        if sha256(&bytes) != digest {
            return Err(Error::Integrity);
        }
        Ok(bytes)
    }

    pub fn put(&self, sealed: &Sealed) -> Result<()> {
        let reference = &sealed.reference;
        reference.plaintext_length()?;
        if reference.wrap_version != 1
            || sealed.payload.len() as u64 != reference.length
            || sha256(&sealed.payload) != reference.digest
            || sealed.wrap.len() != WRAP_LENGTH
            || sha256(&sealed.wrap) != reference.wrap_digest
        {
            return Err(Error::Integrity);
        }
        self.append(&payload_name(reference), &sealed.payload)?;
        self.append(&wrap_name(reference), &sealed.wrap)
    }

    /// Stage a new wrap for a verified object without rewriting the payload.
    pub fn rewrap(
        &self,
        previous: &StagedGraph,
        access: &impl Access,
        old: &Reference,
        next: Digest,
    ) -> Result<Reference> {
        previous.contains(self, old)?;
        access.check()?;
        let mut payload = vec![0; old.plaintext_length()? + codec::PAYLOAD_OVERHEAD];
        let mut wrap = [0; WRAP_LENGTH];
        self.files(access, old, &mut payload, &mut wrap)?;
        let scope = match old.purpose {
            Purpose::IndexPage => Scope::IndexBootstrap,
            Purpose::RegistryPage => Scope::RegistryBootstrap,
            _ => Scope::Generation,
        };
        let current = access.generation(scope, old.generation_id(&wrap)?)?;
        access.check()?;
        let next = access.generation(scope, next)?;
        access.check()?;
        let (reference, bytes) = current.rewrap(old, &payload, &wrap, &next)?;
        access.check()?;
        self.put_wrap(previous, old, &reference, &bytes)?;
        access.check()?;
        Ok(reference)
    }

    /// The existing payload stays in place. Old pins retain their original wrap.
    pub fn put_wrap(
        &self,
        previous: &StagedGraph,
        old: &Reference,
        new: &Reference,
        bytes: &[u8],
    ) -> Result<()> {
        previous.contains(self, old)?;
        new.plaintext_length()?;
        if new.object != old.object
            || new.digest != old.digest
            || new.purpose != old.purpose
            || new.length != old.length
            || Some(new.wrap_version) != old.wrap_version.checked_add(1)
            || bytes.len() != WRAP_LENGTH
            || sha256(bytes) != new.wrap_digest
        {
            return Err(Error::Integrity);
        }
        self.append(&wrap_name(new), bytes)
    }

    fn put_signed(&self, registry: bool, bytes: &[u8]) -> Result<Digest> {
        if !(65..=4096).contains(&bytes.len()) {
            return Err(Error::Integrity);
        }
        let digest = sha256(bytes);
        self.append(&signed_name(registry, digest), bytes)?;
        Ok(digest)
    }

    /// Called only under the database graph lock after a durable mark and
    /// independent recheck. This cannot name a payload, wrap or registry.
    pub fn retire_descriptor(&self, graph: Digest) -> Result<()> {
        use rustix::fs::{AtFlags, statat, unlinkat};
        let name = signed_name(false, graph);
        match statat(&self.root, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => return self.sync(),
            Err(_) => return Err(Error::Storage),
            Ok(_) => {}
        }
        let bytes = self.signed(false, graph)?;
        if sha256(&bytes) != graph {
            return Err(Error::Integrity);
        }
        unlinkat(&self.root, name.as_str(), AtFlags::empty()).map_err(storage)?;
        self.sync()
    }

    /// Resume a staged import after a lost response. An existing file must
    /// be byte-identical and durable. Never replace or truncate a descriptor.
    pub fn stage_import_descriptor(&self, bytes: &[u8]) -> Result<Digest> {
        let digest = sha256(bytes);
        match rustix::fs::statat(
            &self.root,
            signed_name(false, digest).as_str(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(_) => {
                if self.signed(false, digest)? != bytes {
                    return Err(Error::Integrity);
                }
                self.sync()?;
                Ok(digest)
            }
            Err(Errno::NOENT) => self.put_descriptor(bytes),
            Err(_) => Err(Error::Storage),
        }
    }

    pub fn put_descriptor(&self, bytes: &[u8]) -> Result<Digest> {
        self.put_signed(false, bytes)
    }

    pub fn put_registry(&self, bytes: &[u8]) -> Result<Digest> {
        self.put_signed(true, bytes)
    }
}
