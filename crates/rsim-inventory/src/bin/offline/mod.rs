//! Fixed paths for the two local, mutually authenticated recovery jobs.
use rsim_inventory::{
    pilot::{self, Profile},
    recovery::import::handoff::{RELEASE, Target},
    security::Fault,
};
use std::{
    ffi::OsString,
    fs,
    os::unix::{fs::MetadataExt, net::UnixStream},
    time::Duration,
};
pub type Result<T> = std::result::Result<T, Fault>;
pub const SOCKET: &str = "/run/rsim/handoff/restore.sock";

pub fn failed<T>(_: T) -> Fault {
    Fault::Integrity
}

pub fn profile(role: &str, expected: u32) -> Result<Profile> {
    if std::env::args_os()
        .skip(1)
        .ne(["--profile", "/etc/rsim/profile.json"].map(OsString::from))
    {
        return Err(Fault::Forbidden);
    }
    let p = pilot::load(role)?;
    let dir = fs::symlink_metadata("/run/rsim/handoff").map_err(failed)?;
    if p.uid != expected
        || p.zone != "recovery"
        || !dir.is_dir()
        || dir.uid() != RELEASE
        || dir.gid() != RELEASE
        || dir.mode() & 0o777 != 0o750
    {
        return Err(Fault::Forbidden);
    }
    Ok(p)
}

pub fn check(p: &Profile, t: &Target) -> Result<()> {
    t.check().map_err(failed)?;
    if t.expires_at > p.until || t.writer_epoch != p.writer_epoch {
        return Err(Fault::Forbidden);
    }
    Ok(())
}

pub fn wait(t: &Target, connect: impl Fn() -> std::io::Result<UnixStream>) -> Result<UnixStream> {
    use std::io::ErrorKind;
    loop {
        t.check().map_err(failed)?;
        match connect() {
            Ok(s) => return Ok(s),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock
                        | ErrorKind::NotFound
                        | ErrorKind::PermissionDenied
                        | ErrorKind::ConnectionRefused
                ) =>
            {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => return Err(Fault::Authority),
        }
    }
}
