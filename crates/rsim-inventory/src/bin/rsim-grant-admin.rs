//! Commit a previously staged installation under a fresh journal challenge.
#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn run() -> Option<()> {
    use rsim_inventory::{authority::peer::Endpoint, installation::Packet, pilot};
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        endpoint: Endpoint,
        packet: [u8; 32],
    }
    let profile = pilot::role("grant-admin").ok()?;
    if let Some(value) = profile.settings.get("approval") {
        if profile.settings.as_object()?.len() != 1 {
            return None;
        }
        return approve(
            serde_json::from_value(value.clone()).ok()?,
            profile.writer_epoch,
        );
    }
    let db = pilot::database(&profile).ok()?;
    let settings: Settings = serde_json::from_value(profile.settings).ok()?;
    let bytes =
        pilot::credential(std::path::Path::new("/run/rsim/control/installation.json")).ok()?;
    if rsim_store::codec::sha256(&bytes) != settings.packet || profile.writer_epoch != 1 {
        return None;
    }
    let packet: Packet = serde_json::from_slice(&bytes).ok()?;
    let journal = settings.endpoint.open().ok()?;
    if packet.validate().ok()? != journal.head() {
        return None;
    }
    packet.commit(&db, &journal).await.ok()
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("installation unconfirmed");
    std::process::ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    endpoint: rsim_inventory::authority::peer::Endpoint,
    digest: [u8; 32],
    second: bool,
}

#[cfg(target_os = "linux")]
fn approve(cfg: Approval, epoch: u64) -> Option<()> {
    use rsim_inventory::{
        authority::{decode_initial, read_frame},
        pilot::credential,
    };
    use rsim_store::codec::{cbor::Encoder, sha256};
    use std::{io::Write, os::unix::net::UnixStream, path::Path, time::Duration};
    use zeroize::Zeroizing;
    let file = |name: &str| credential(&Path::new("/run/rsim/control").join(name)).ok();
    let payload = file("request.json")?;
    let owner = file("owner.sig")?;
    let second = if cfg.second {
        file("second.sig")?
    } else {
        Zeroizing::new(Vec::new())
    };
    let password = file("factor")?;
    if payload.len() > 8192
        || sha256(&payload) != cfg.digest
        || owner.len() != 64
        || (cfg.second && second.len() != 64)
        || password.len() > 4096
        || cfg.endpoint.writer_epoch != epoch
        || cfg.endpoint.uid == 0
    {
        return None;
    }
    let before = cfg.endpoint.open().ok()?.head();
    let mut socket = UnixStream::connect("/run/rsim/control/approval.sock").ok()?;
    if rustix::net::sockopt::socket_peercred(&socket)
        .ok()?
        .uid
        .as_raw()
        != cfg.endpoint.uid
    {
        return None;
    }
    socket.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .ok()?;
    let mut request = Encoder(Vec::with_capacity(16384));
    request.record(74, 6);
    for field in [&payload, &owner, &second, &password] {
        request.bytes(field);
    }
    let bytes = Zeroizing::new(request.0);
    socket.write_all(&(bytes.len() as u32).to_be_bytes()).ok()?;
    socket.write_all(&bytes).ok()?;
    drop(bytes);
    drop(password);
    let after = decode_initial(&read_frame(&mut socket).ok()??).ok()?;
    if before.authorization.revision.checked_add(1) != Some(after.authorization.revision)
        || cfg.endpoint.open().ok()?.head() != after
    {
        return None;
    }
    Some(())
}
