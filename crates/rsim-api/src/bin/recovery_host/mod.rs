//! Local peers, deadlines and private receipt directories shared by the independent hosts.
use rsim_inventory::{authority::read_frame, pilot, security::Fault};
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use std::{
    fs::{File, Permissions, set_permissions},
    io::ErrorKind,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
type Result<T> = std::result::Result<T, Fault>;

pub(super) fn lost<T>(_: T) -> Fault {
    Fault::Authority
}

pub(super) struct Window {
    pub(super) start: Duration,
    pub(super) first: u64,
    pub(super) expires: u64,
}
impl Window {
    pub(super) fn now(&self) -> Result<u64> {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(lost)?
            .as_micros()
            .try_into()
            .map_err(lost)?;
        let elapsed = pilot::boottime()
            .and_then(|t| t.checked_sub(self.start))
            .ok_or(Fault::Authority)?;
        if !(self.first..self.expires).contains(&time) || elapsed >= Duration::from_secs(900) {
            return Err(Fault::Forbidden);
        }
        Ok(time)
    }

    pub(super) fn accept(&self, listener: &UnixListener, uid: u32) -> Result<UnixStream> {
        loop {
            self.now()?;
            match listener.accept() {
                Ok((socket, _)) => return peer(socket, uid),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(_) => return Err(Fault::Authority),
            }
        }
    }
}

pub(super) fn bind(path: &Path) -> Result<UnixListener> {
    if !path.is_absolute() {
        return Err(Fault::Forbidden);
    }
    let listener = UnixListener::bind(path).map_err(lost)?;
    set_permissions(path, Permissions::from_mode(0o660)).map_err(lost)?;
    listener.set_nonblocking(true).map_err(lost)?;
    Ok(listener)
}

pub(super) fn peer(socket: UnixStream, uid: u32) -> Result<UnixStream> {
    if rustix::net::sockopt::socket_peercred(&socket)
        .map_err(lost)?
        .uid
        .as_raw()
        != uid
    {
        return Err(Fault::Forbidden);
    }
    let timeout = Some(Duration::from_secs(2));
    socket.set_read_timeout(timeout).map_err(lost)?;
    socket.set_write_timeout(timeout).map_err(lost)?;
    Ok(socket)
}

pub(super) fn receive(stream: &mut UnixStream) -> Result<Vec<u8>> {
    read_frame(stream)?.ok_or(Fault::Authority)
}

pub(super) fn directory(path: &Path, device: u64, inode: u64, uid: u32) -> Result<File> {
    let directory = File::from(
        openat2(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map_err(lost)?,
    );
    let meta = directory.metadata().map_err(lost)?;
    if !path.is_absolute()
        || meta.dev() != device
        || meta.ino() != inode
        || meta.uid() != uid
        || meta.mode() & 0o7777 != 0o700
    {
        return Err(Fault::Forbidden);
    }
    Ok(directory)
}
