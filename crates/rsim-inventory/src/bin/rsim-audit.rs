//! A serial delivery worker for each reserved audit lane.
#[cfg(target_os = "linux")]
mod live {
    use rsim_inventory::{
        audit::{Delivery, Socket, Stream},
        authority::peer::Endpoint,
        pilot,
        security::InstallationId,
    };
    use serde::Deserialize;
    use std::time::Duration;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        endpoint: Endpoint,
        sink: [u8; 32],
        uid: u32,
        batch: u16,
    }
    #[tokio::main(flavor = "current_thread")]
    pub async fn run() -> Option<()> {
        let p = pilot::role("audit").ok()?;
        let db = pilot::database(&p).ok()?;
        let c: Settings = serde_json::from_value(p.settings).ok()?;
        if c.sink == [0; 32]
            || c.sink == c.endpoint.public
            || c.uid == p.uid
            || !(1..=256).contains(&c.batch)
            || c.endpoint.writer_epoch != p.writer_epoch
        {
            return None;
        }
        let mut worker = Delivery::new(
            InstallationId(c.endpoint.site),
            c.sink,
            Socket::new("/run/rsim/control/delivery.sock".into(), c.uid, p.until).ok()?,
        );
        loop {
            pilot::load("audit").ok()?;
            let journal = c.endpoint.open().ok()?;
            let mut count = 0;
            for lane in [Stream::Denial, Stream::Activity] {
                count += worker
                    .deliver_current(&db, &journal, &c.endpoint, lane, c.batch)
                    .await
                    .ok()?;
            }
            if count == 0 {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if live::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("audit delivery unconfirmed");
    std::process::ExitCode::FAILURE
}
