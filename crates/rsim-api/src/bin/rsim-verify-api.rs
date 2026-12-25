//! Serve a single independently approved batch. No free-form query endpoint.
#[cfg(target_os = "linux")]
mod offline;
#[cfg(target_os = "linux")]
mod server {
    use super::offline::*;
    use rsim_api::recovery::{IsolationMonitor, ReaderScope, verify_remote};
    use rsim_inventory::{
        authority::write_frame,
        installation::{channel, link::Link},
        pilot,
        runtime::{Config, Runtime},
        security::Fault,
    };
    use rustls::{ServerConfig, ServerConnection, StreamOwned};
    use serde::Deserialize;
    use std::{net::TcpListener, path::Path, sync::Arc, time::Duration};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        endpoint: Endpoint,
        graph: Config,
        grant: [u8; 16],
        boot: [u8; 16],
        authority_uid: u32,
        monitor_uid: u32,
    }

    #[tokio::main]
    pub async fn run() -> Result<()> {
        let profile = pilot::role("verify-api")?;
        let db = pilot::database(&profile)?;
        let cfg: Settings = serde_json::from_value(profile.settings).map_err(lost)?;
        if profile.uid != 65525
            || cfg.monitor_uid == cfg.authority_uid
            || cfg.graph.signer.is_some()
            || cfg.graph.root != Path::new("/var/lib/rsim/store")
            || cfg.graph.mount.path != Path::new("/run/rsim/keys")
            || cfg.graph.mount.owner != profile.uid
        {
            return Err(Fault::Forbidden);
        }
        let identity = cfg
            .endpoint
            .identity("/run/rsim/tls", "/run/rsim/control/plan.cbor")?;
        let c = identity.plan.controls();
        check_window(&identity.plan, profile.until)?;
        if c.installation != cfg.graph.site {
            return Err(Fault::Forbidden);
        }
        let scope = ReaderScope {
            grant: cfg.grant,
            boot: cfg.boot,
            operation: c.operation,
            destination: c.destination,
            isolation: c.isolation,
            set: c.set,
            marker: c.marker,
            trust: cfg.graph.manifest.trust(),
        };
        let mut monitor = IsolationMonitor::new(c.monitor_key, cfg.monitor_uid)?;
        let runtime = Runtime::new(cfg.graph)?;
        db.verify_schema().await.map_err(lost)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let clients = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(identity.roots),
            provider.clone(),
        )
        .build()
        .map_err(lost)?;
        let mut tls = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(lost)?
            .with_client_cert_verifier(clients)
            .with_single_cert(identity.certs, identity.key)
            .map_err(lost)?;
        tls.send_tls13_tickets = 0;
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        tls.alpn_protocols = vec![PROTOCOL.to_vec()];
        let listener = TcpListener::bind(cfg.endpoint.address).map_err(lost)?;
        listener.set_nonblocking(true).map_err(lost)?;
        let mut socket = loop {
            check_window(&identity.plan, profile.until)?;
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
                Err(_) => return Err(Fault::Authority),
            }
        };
        socket.set_nonblocking(false).map_err(lost)?;
        drop(listener);
        limit(&socket, 5)?;
        let mut conn = ServerConnection::new(Arc::new(tls)).map_err(lost)?;
        conn.complete_io(&mut socket).map_err(lost)?;
        cfg.endpoint
            .check(conn.peer_certificates(), conn.alpn_protocol())?;
        let mut wire = StreamOwned::new(conn, socket);
        let request = channel::read(&mut wire)?;
        if request.len() != 96 || request[..32] != identity.plan.digest() {
            return Err(Fault::Forbidden);
        }
        let token = std::str::from_utf8(&request[32..]).map_err(lost)?;
        check_window(&identity.plan, profile.until)?;
        let mut link = Link::open(
            db,
            cfg.authority_uid,
            c.isolation,
            identity.plan.digest(),
            token,
        )?;
        drop(request);
        let evidence = tokio::time::timeout(
            Duration::from_secs(60),
            verify_remote(&mut link, &identity.plan, &runtime, scope, &mut monitor),
        )
        .await
        .map_err(lost)??;
        if pilot::role("verify-api")?.deployment != profile.deployment {
            return Err(Fault::Authority);
        }
        write_frame(&mut wire, &evidence.encode())
    }
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if server::run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("verification unavailable");
    std::process::ExitCode::FAILURE
}
