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
