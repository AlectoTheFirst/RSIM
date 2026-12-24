//! A serial delivery worker for each reserved audit lane.
#[cfg(target_os = "linux")]
mod live {
    use rsim_inventory::{
        audit::{self, Delivery, Record, Stream},
        authority::peer::Endpoint,
        pilot,
        security::InstallationId,
    };
    use serde::Deserialize;
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
    };

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        endpoint: Endpoint,
        sink: [u8; 32],
        uid: u32,
        batch: u16,
    }
    struct Sink(u32);
    fn unavailable<T>(_: T) -> audit::Error {
        audit::Error::Unavailable
    }

    impl audit::Receiver for Sink {
        async fn submit(&mut self, record: &Record) -> audit::Result<[u8; 64]> {
            let mut stream = UnixStream::connect("/run/rsim/control/delivery.sock")
                .await
                .map_err(unavailable)?;
            if stream.peer_cred().map_err(unavailable)?.uid() != self.0 {
                return Err(audit::Error::Integrity);
            }
            let bytes = record.encoded();
            stream
                .write_u32(bytes.len().try_into().map_err(unavailable)?)
                .await
                .map_err(unavailable)?;
            stream.write_all(bytes).await.map_err(unavailable)?;
            let mut signature = [0; 64];
            stream
                .read_exact(&mut signature)
                .await
                .map_err(unavailable)?;
            Ok(signature)
        }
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
        let mut worker = Delivery::new(InstallationId(c.endpoint.site), c.sink, Sink(c.uid));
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
