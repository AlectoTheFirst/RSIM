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
