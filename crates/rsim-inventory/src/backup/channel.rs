//! Inventory transfer between two local, independently admitted roles.
//! The backup role receives ciphertext references, never the reader's keys.
use super::*;
use rsim_store::codec::cbor::{Decoder, Encoder};
use std::{
    fs::{self, File},
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{UnixListener, UnixStream},
};

const SOCKET: &str = "/run/rsim/copy/inventory.sock";
const API: u32 = 65531;
const BACKUP: u32 = 65519;

pub async fn listen() -> Result<UnixListener> {
    if rustix::process::geteuid().as_raw() != API {
        return Err(Fault::Forbidden);
    }
    bind(Path::new(SOCKET)).await
}

async fn bind(path: &Path) -> Result<UnixListener> {
    let dir = File::open(path.parent().ok_or(Fault::Authority)?).map_err(unavailable)?;
    dir.try_lock().map_err(unavailable)?;
    let listener = match UnixListener::bind(path) {
        Ok(listener) => listener,
        Err(e) if e.kind() == ErrorKind::AddrInUse => {
            let entry = fs::symlink_metadata(path).map_err(unavailable)?;
            if !entry.file_type().is_socket() || entry.uid() != rustix::process::geteuid().as_raw()
            {
                return Err(Fault::Forbidden);
            }
            let probe =
                tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(path)).await;
            if !matches!(probe, Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused) {
                return Err(Fault::Authority);
            }
            let current = fs::symlink_metadata(path).map_err(unavailable)?;
            if (entry.dev(), entry.ino()) != (current.dev(), current.ino()) {
                return Err(Fault::Authority);
            }
            fs::remove_file(path).map_err(unavailable)?;
            UnixListener::bind(path).map_err(unavailable)?
        }
        Err(e) => return Err(unavailable(e)),
    };
    fs::set_permissions(path, fs::Permissions::from_mode(0o660)).map_err(unavailable)?;
    Ok(listener)
}

async fn send(stream: &UnixStream, lease: &Lease, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        stream.writable().await.map_err(unavailable)?;
        lease.check()?;
        match stream.try_write(&bytes[..bytes.len().min(65536)]) {
            Ok(0) => return Err(Fault::Authority),
            Ok(n) => {
                lease.record_handoff(n);
                bytes = &bytes[n..];
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => return Err(Fault::Authority),
        }
    }
    Ok(())
}

pub async fn provide(mut socket: UnixStream, lease: &Lease, graph: &StagedGraph) -> Result<()> {
    lease.check()?;
    if socket.peer_cred().map_err(unavailable)?.uid() != BACKUP
        || lease.service() != "rsim_api"
        || lease.tuple().publication.digest.0 != graph.descriptor().digest()
    {
        return Err(Fault::Forbidden);
    }
    let mut challenge = [0; 64];
    socket
        .read_exact(&mut challenge)
        .await
        .map_err(unavailable)?;
    if challenge[..32] != graph.descriptor().digest() || challenge[32..] == [0; 32] {
        return Err(Fault::Forbidden);
    }
    let count = u32::try_from(graph.references().count()).map_err(invalid)?;
    let mut frame = Vec::with_capacity(65536);
    frame.extend(challenge);
    frame.extend(count.to_be_bytes());
    for r in graph.references() {
        let mut item = Encoder(Vec::with_capacity(160));
        item.reference(r);
        frame.push(u8::try_from(item.0.len()).map_err(invalid)?);
        frame.extend(item.0);
        if frame.len() >= 64000 {
            send(&socket, lease, &frame).await?;
            frame.clear();
        }
    }
    send(&socket, lease, &frame).await?;
    lease.check()
}

pub async fn receive(source: &Store, pin: &PinnedGraph) -> Result<immutable::CopyInventory> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let lease = pin.lease();
    lease.check()?;
    if pin.kind() != PinKind::Backup || lease.service() != "rsim_backup" {
        return Err(Fault::Forbidden);
    }
    let mut challenge = [0; 64];
    challenge[..32].copy_from_slice(&pin.descriptor().digest());
    SystemRandom::new()
        .fill(&mut challenge[32..])
        .map_err(unavailable)?;
    let receive = async {
        let mut socket = UnixStream::connect(SOCKET).await.map_err(unavailable)?;
        if socket.peer_cred().map_err(unavailable)?.uid() != API {
            return Err(Fault::Forbidden);
        }
        send(&socket, lease, &challenge).await?;
        let mut answer = [0; 64];
        socket.read_exact(&mut answer).await.map_err(unavailable)?;
        if answer != challenge {
            return Err(Fault::Integrity);
        }
        let count = socket.read_u32().await.map_err(unavailable)? as usize;
        if count > pin.trust().max_objects
            || count > pin.trust().max_bytes / std::mem::size_of::<Reference>()
        {
            return Err(Fault::Oversize);
        }
        let mut refs = Vec::new();
        refs.try_reserve_exact(count).map_err(unavailable)?;
        let mut item = [0; 255];
        for _ in 0..count {
            let n = socket.read_u8().await.map_err(unavailable)? as usize;
            socket
                .read_exact(&mut item[..n])
                .await
                .map_err(unavailable)?;
            lease.check()?;
            let mut input = Decoder::new(&item[..n]).map_err(invalid)?;
            refs.push(input.reference().map_err(invalid)?);
            input.finish().map_err(invalid)?;
        }
        lease.check()?;
        source
            .copy_inventory(
                *pin.trust(),
                pin.descriptor().record().counter,
                pin.descriptor().digest(),
                refs,
            )
            .map_err(invalid)
    };
    tokio::time::timeout(Duration::from_secs(5), receive)
        .await
        .map_err(unavailable)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn restart_reclaims_only_a_closed_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.sock");
        let first = bind(&path).await.unwrap();
        assert!(bind(&path).await.is_err());
        UnixStream::connect(&path).await.unwrap();
        drop(first);
        let second = bind(&path).await.unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o660
        );
        let peer = UnixStream::connect(&path).await.unwrap();
        second.accept().await.unwrap();
        drop(peer);
        let file = dir.path().join("file");
        fs::write(&file, b"preserve").unwrap();
        assert!(bind(&file).await.is_err());
        assert_eq!(fs::read(&file).unwrap(), b"preserve");
    }
}
