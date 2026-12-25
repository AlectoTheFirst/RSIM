//! Reconcile the restored database queue only on the recovery authority's request.
#[cfg(target_os = "linux")]
mod replay {
    use clap::Parser;
    use rsim_inventory::{
        Db,
        audit::Relay,
        authority::{decode_initial, read_frame, write_frame},
        pilot,
        recovery::import::handoff::Target,
    };
    use serde::Deserialize;
    use std::{
        fs::{Permissions, set_permissions},
        os::unix::{fs::PermissionsExt, net::UnixListener},
        path::PathBuf,
        time::Duration,
    };

    #[derive(Parser)]
    struct Args {
        #[arg(long)]
        config: PathBuf,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        target: Target,
        socket: PathBuf,
        authority_uid: u32,
        database: String,
        password: PathBuf,
        ca: PathBuf,
        relay: Relay,
    }

    #[tokio::main(flavor = "current_thread")]
    pub async fn run() -> Option<()> {
        let args = Args::parse();
        let cfg: Settings = serde_json::from_slice(&pilot::credential(&args.config).ok()?).ok()?;
        let t = &cfg.target;
        t.check().ok()?;
        let own = rustix::process::geteuid().as_raw();
        if own == 0
            || [0, own, cfg.relay.uid].contains(&cfg.authority_uid)
            || t.drill
            || !cfg.socket.is_absolute()
            || cfg.socket == cfg.relay.endpoint
        {
            return None;
        }
        let config = cfg.database.parse::<tokio_postgres::Config>().ok()?;
        if config.get_user() != Some("rsim_audit")
            || config.get_password().is_some()
            || config.get_ssl_mode() != tokio_postgres::config::SslMode::Require
        {
            return None;
        }
        let ca = pilot::credential(&cfg.ca).ok()?;
        let db = Db::with_password_file(config, Some(std::str::from_utf8(&ca).ok()?), cfg.password)
            .ok()?;
        let listener = UnixListener::bind(&cfg.socket).ok()?;
        set_permissions(&cfg.socket, Permissions::from_mode(0o660)).ok()?;
        listener.set_nonblocking(true).ok()?;
        let mut socket = loop {
            t.check().ok()?;
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(50)).await
                }
                _ => return None,
            }
        };
        if rustix::net::sockopt::socket_peercred(&socket)
            .ok()?
            .uid
            .as_raw()
            != cfg.authority_uid
        {
            return None;
        }
        socket.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .ok()?;
        let frame = read_frame(&mut socket).ok()??;
        if frame.get(..16)? != t.operation || frame.get(16..48)? == [0; 32] {
            return None;
        }
        let head = decode_initial(&frame[48..]).ok()?;
        if head.installation.0 != t.site
            || head.primary.0 != t.primary
            || head.writer.0 != t.writer
            || head.publication.revision != t.counter
            || head.publication.digest.0 != t.successor
            || head.writer_epoch != t.writer_epoch
            || head.recovery_epoch != t.recovery_epoch
            || !head.enrollment_closed
        {
            return None;
        }
        let digest = cfg.relay.queue(&db, head, t.expires_at).await.ok()?;
        t.check().ok()?;
        write_frame(&mut socket, &[&frame[16..48], &digest].concat()).ok()
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if replay::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("Restored audit delivery is unconfirmed. Keep the installation isolated.");
    std::process::ExitCode::FAILURE
}
