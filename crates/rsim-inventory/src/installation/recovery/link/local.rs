//! Local recovery transport. A host or verifier gets a byte stream only
//! after the kernel peer identity and both timeouts have been checked.
use super::{Error, Result, configure_peer, lost};
use std::{
    fs::{Permissions, set_permissions},
    io::{self, ErrorKind, Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    time::Duration,
};

const HOST_LIMIT: Duration = Duration::from_secs(2);

pub struct Listener(UnixListener);
pub struct Peer(UnixStream);

impl Listener {
    pub fn bind(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::Forbidden);
        }
        let listener = UnixListener::bind(path).map_err(lost)?;
        set_permissions(path, Permissions::from_mode(0o660)).map_err(lost)?;
        listener.set_nonblocking(true).map_err(lost)?;
        Ok(Self(listener))
    }

    pub fn incoming(&self, uid: u32) -> Result<Option<Peer>> {
        match self.0.accept() {
            Ok((socket, _)) => {
                configure_peer(&socket, uid, HOST_LIMIT)?;
                Ok(Some(Peer(socket)))
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(_) => Err(Error::Authority),
        }
    }
}

impl Peer {
    fn open(path: &Path, uid: u32, limit: Duration) -> Result<Self> {
        if !path.is_absolute() || uid == 0 {
            return Err(Error::Forbidden);
        }
        let socket = UnixStream::connect(path).map_err(lost)?;
        configure_peer(&socket, uid, limit)?;
        Ok(Self(socket))
    }

    pub fn host(path: &Path, uid: u32) -> Result<Self> {
        Self::open(path, uid, HOST_LIMIT)
    }

    fn verifier(path: &str, uid: u32) -> Result<Self> {
        if [65524, 65525].contains(&uid) {
            return Err(Error::Forbidden);
        }
        Self::open(Path::new(path), uid, Duration::from_secs(5))
    }

    pub fn issuer(uid: u32) -> Result<Self> {
        Self::verifier("/run/rsim/client/credential.sock", uid)
    }

    pub fn witness(uid: u32) -> Result<Self> {
        Self::verifier("/run/rsim/client/evidence.sock", uid)
    }
}

impl Read for Peer {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.0.read(data)
    }
}

impl Write for Peer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{read_frame, write_frame};

    #[test]
    fn both_recovery_peers_require_the_configured_local_identity() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("witness.sock");
        let listener = Listener::bind(&path).unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o660);
        let uid = rustix::process::geteuid().as_raw();
        assert!(listener.incoming(uid).unwrap().is_none());
        assert!(matches!(Peer::issuer(65525), Err(Error::Forbidden)));
        assert!(matches!(Peer::witness(65524), Err(Error::Forbidden)));
        assert!(matches!(Peer::host(&path, 0), Err(Error::Forbidden)));
        if uid == 0 {
            let _connected = UnixStream::connect(&path).unwrap();
            assert!(matches!(listener.incoming(uid), Err(Error::Forbidden)));
            return;
        }

        let mut caller = Peer::host(&path, uid).unwrap();
        let mut witness = listener.incoming(uid).unwrap().unwrap();
        write_frame(&mut caller, b"synthetic challenge").unwrap();
        assert_eq!(
            read_frame(&mut witness).unwrap().unwrap(),
            b"synthetic challenge"
        );
        write_frame(&mut witness, b"synthetic receipt").unwrap();
        assert_eq!(
            read_frame(&mut caller).unwrap().unwrap(),
            b"synthetic receipt"
        );

        let different = if uid == 1 { 2 } else { 1 };
        let _connected = Peer::host(&path, uid).unwrap();
        assert!(matches!(
            listener.incoming(different),
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            Peer::host(&path, different),
            Err(Error::Forbidden)
        ));
    }
}
