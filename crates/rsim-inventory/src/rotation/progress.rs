//! Opaque per-object progress. A restart can skip work only after authenticating
//! the saved wrap under the expected destination generation.
use crate::{
    custody::Mount,
    security::{Digest, Fault, OperationId},
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rsim_store::{
    Hash,
    codec::{Reference, sha256},
    immutable::{Error, Result, rotation::Progress},
};
use rustix::{
    fs::{Mode, OFlags, RenameFlags, ResolveFlags, openat2, renameat_with},
    io::Errno,
};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
};

pub struct Checkpoints {
    mount: Mount,
    context: [u8; 32],
}

fn unavailable<T>(_: T) -> Error {
    Error::Storage
}

impl Checkpoints {
    pub fn open(
        mount: Mount,
        operation: OperationId,
        parent: Digest,
        retirement: Option<(Digest, Digest)>,
    ) -> super::Result<Self> {
        let (from, to) = retirement.unwrap_or((Digest([0; 32]), Digest([0; 32])));
        if operation.0 == [0; 16]
            || parent.0 == [0; 32]
            || retirement.is_some() && (from == to || from.0 == [0; 32] || to.0 == [0; 32])
        {
            return Err(Fault::Integrity);
        }
        mount.directory().map_err(super::provider_fault)?;
        let context = sha256(
            &[
                b"rsim.wrap-progress.v2\0".as_slice(),
                &operation.0,
                &parent.0,
                &from.0,
                &to.0,
            ]
            .concat(),
        );
        Ok(Self { mount, context })
    }

    fn name(&self, old: &Reference) -> Result<String> {
        Ok(format!(
            "wrap-{}",
            Hash(sha256(&[self.context.as_slice(), &old.encode()?].concat()))
        ))
    }

    fn file(&self, dir: &File, name: &str, create: bool) -> Result<Option<File>> {
        let (flags, mode) = if create {
            (OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY, Mode::RUSR)
        } else {
            (OFlags::RDONLY, Mode::empty())
        };
        let file = match openat2(
            dir,
            name,
            flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            mode,
            ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
        ) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) if !create => return Ok(None),
            Err(_) => return Err(Error::Storage),
        };
        let m = file.metadata().map_err(unavailable)?;
        if !m.is_file()
            || m.uid() != self.mount.owner
            || m.dev() != self.mount.device
            || m.nlink() != 1
            || m.mode() & 0o7777 != 0o400
            || m.len() > 512
        {
            return Err(Error::Integrity);
        }
        Ok(Some(file))
    }
}

impl Checkpoints {
    /// Commit only destination ciphertext. The operation, pinned parent,
    /// direction, version and binding select a single durable record.
    pub(super) fn destination(
        &self,
        label: [u8; 32],
        create: impl FnOnce() -> super::Result<Vec<u8>>,
    ) -> super::Result<Vec<u8>> {
        let name = format!(
            "destination-{}",
            Hash(sha256(&[self.context.as_slice(), &label].concat()))
        );
        let dir = self.mount.directory().map_err(super::provider_fault)?;
        if let Some(old) = self.file(&dir, &name, false).map_err(super::invalid)? {
            let mut data = Vec::new();
            old.take(513)
                .read_to_end(&mut data)
                .map_err(|_| Fault::ProviderUnavailable)?;
            if !(1..=512).contains(&data.len()) {
                return Err(Fault::Integrity);
            }
            return Ok(data);
        }
        let bytes = create()?;
        if !(1..=512).contains(&bytes.len()) {
            return Err(Fault::Integrity);
        }
        let mut nonce = [0u8; 32];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Fault::ProviderUnavailable)?;
        let tmp = format!("stage-{}", Hash(nonce));
        let mut file = self
            .file(&dir, &tmp, true)
            .map_err(super::invalid)?
            .ok_or(Fault::ProviderUnavailable)?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| Fault::ProviderUnavailable)?;
        renameat_with(
            &dir,
            tmp.as_str(),
            &dir,
            name.as_str(),
            RenameFlags::NOREPLACE,
        )
        .map_err(|_| Fault::ProviderUnavailable)?;
        dir.sync_all().map_err(|_| Fault::ProviderUnavailable)?;
        Ok(bytes)
    }
}

impl Progress for Checkpoints {
    fn lookup(&self, old: &Reference) -> Result<Option<Reference>> {
        let dir = self.mount.directory().map_err(unavailable)?;
        let Some(file) = self.file(&dir, &self.name(old)?, false)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(513)
            .read_to_end(&mut bytes)
            .map_err(unavailable)?;
        Ok(Some(Reference::decode(&bytes)?))
    }

    fn record(&mut self, old: &Reference, new: &Reference) -> Result<()> {
        let dir = self.mount.directory().map_err(unavailable)?;
        let mut id = [0; 32];
        SystemRandom::new().fill(&mut id).map_err(unavailable)?;
        let temporary = format!("stage-{}", Hash(id));
        let mut file = self.file(&dir, &temporary, true)?.ok_or(Error::Storage)?;
        file.write_all(&new.encode()?).map_err(unavailable)?;
        file.sync_all().map_err(unavailable)?;
        renameat_with(
            &dir,
            temporary.as_str(),
            &dir,
            self.name(old)?.as_str(),
            RenameFlags::NOREPLACE,
        )
        .map_err(unavailable)?;
        dir.sync_all().map_err(unavailable)
    }
}

impl Checkpoints {
    /// Keep a private copy before committing the publication. Readers accept
    /// the manifest only after the authority confirms its descriptor digest.
    pub fn stage_manifest(
        &self,
        digest: [u8; 32],
        manifest: &crate::runtime::Manifest,
    ) -> super::Result<()> {
        if digest == [0; 32] {
            return Err(Fault::Integrity);
        }
        let dir = self.mount.directory().map_err(super::provider_fault)?;
        let body = serde_json::to_vec(manifest).map_err(|_| Fault::Integrity)?;
        if body.len() > 16384 {
            return Err(Fault::Oversize);
        }
        let name = format!("manifest-{}.json", Hash(digest));
        let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV;
        match openat2(
            &dir,
            name.as_str(),
            flags | OFlags::RDONLY,
            Mode::empty(),
            resolve,
        ) {
            Ok(fd) => {
                let file = File::from(fd);
                let stat = file.metadata().map_err(|_| Fault::Authority)?;
                if !stat.is_file()
                    || stat.nlink() != 1
                    || stat.uid() != self.mount.owner
                    || stat.dev() != self.mount.device
                    || stat.mode() & 0o7777 != 0o400
                    || stat.len() != body.len() as u64
                {
                    return Err(Fault::Integrity);
                }
                let mut saved = Vec::new();
                file.take(16385)
                    .read_to_end(&mut saved)
                    .map_err(|_| Fault::Authority)?;
                if saved != body {
                    return Err(Fault::Integrity);
                }
                return dir.sync_all().map_err(|_| Fault::Authority);
            }
            Err(Errno::NOENT) => (),
            Err(_) => return Err(Fault::Authority),
        }
        let mut id = [0; 32];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| Fault::Authority)?;
        let temp = format!("manifest-{}.stage", Hash(id));
        let mut file = File::from(
            openat2(
                &dir,
                temp.as_str(),
                flags | OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY,
                Mode::RUSR,
                resolve,
            )
            .map_err(|_| Fault::Authority)?,
        );
        file.write_all(&body).map_err(|_| Fault::Authority)?;
        file.sync_all().map_err(|_| Fault::Authority)?;
        renameat_with(
            &dir,
            temp.as_str(),
            &dir,
            name.as_str(),
            RenameFlags::NOREPLACE,
        )
        .map_err(|_| Fault::Authority)?;
        dir.sync_all().map_err(|_| Fault::Authority)
    }
}
