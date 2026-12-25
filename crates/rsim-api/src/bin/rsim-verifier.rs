//! The verifier can request one batch and deliver its receipt to the witness.
#[cfg(target_os = "linux")]
mod offline;
#[cfg(target_os = "linux")]
mod client {
    use super::offline::*;
    use rsim_api::recovery::Evidence;
    use rsim_inventory::{
        authority::{read_frame, write_frame},
        installation::channel,
        pilot,
        security::Fault,
    };
    use rustls::{ClientConfig, ClientConnection, StreamOwned, pki_types::ServerName};
    use serde::Deserialize;
    use std::{
        io::ErrorKind,
        net::{SocketAddr, TcpStream},
        os::unix::net::UnixStream,
        sync::Arc,
        time::{Duration, Instant},
    };
    use zeroize::Zeroizing;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        endpoint: Endpoint,
        server_name: String,
        authority_uid: u32,
        witness_uid: u32,
        witness: [u8; 32],
    }

    // A Job can start before the private Service has a ready endpoint.
    // Retry only TCP setup. A TLS exchange or credential is never replayed.
    fn connect(
        address: SocketAddr,
        plan: &rsim_api::recovery::Plan,
        until: u64,
    ) -> Result<TcpStream> {
        let start = Instant::now();
        let budget = Duration::from_secs(30);
        while let Some(left) = budget.checked_sub(start.elapsed()) {
            check_window(plan, until)?;
            match TcpStream::connect_timeout(&address, left.min(Duration::from_secs(3))) {
                Ok(stream) => return Ok(stream),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionRefused | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(250))
                }
                Err(_) => return Err(Fault::Authority),
            }
        }
        Err(Fault::Authority)
    }

    fn local(path: &str, uid: u32) -> Result<UnixStream> {
        let socket = UnixStream::connect(path).map_err(lost)?;
        if [0, 65524, 65525].contains(&uid)
            || rustix::net::sockopt::socket_peercred(&socket)
                .map_err(lost)?
                .uid
                .as_raw()
                != uid
        {
            return Err(Fault::Forbidden);
        }
        let timeout = Some(Duration::from_secs(5));
        socket.set_read_timeout(timeout).map_err(lost)?;
        socket.set_write_timeout(timeout).map_err(lost)?;
        Ok(socket)
    }
    pub fn run() -> Result<()> {
        let profile = pilot::role("verifier")?;
        let cfg: Settings = serde_json::from_value(profile.settings).map_err(lost)?;
        if profile.uid != 65524
            || cfg.authority_uid == cfg.witness_uid
            || cfg.endpoint.address.ip().is_unspecified()
        {
            return Err(Fault::Forbidden);
        }
        let identity = cfg
            .endpoint
            .identity("/run/rsim/client", "/run/rsim/client/plan.cbor")?;
        let c = identity.plan.controls();
        if [c.monitor_key, cfg.endpoint.approver, [0; 32]].contains(&cfg.witness) {
            return Err(Fault::Forbidden);
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(lost)?
            .with_root_certificates(identity.roots)
            .with_client_auth_cert(identity.certs, identity.key)
            .map_err(lost)?;
        tls.resumption = rustls::client::Resumption::disabled();
        tls.alpn_protocols = vec![PROTOCOL.to_vec()];
        let mut socket = connect(cfg.endpoint.address, &identity.plan, profile.until)?;
        limit(&socket, 5)?;
        let name = ServerName::try_from(cfg.server_name).map_err(lost)?;
        let mut conn = ClientConnection::new(Arc::new(tls), name).map_err(lost)?;
        conn.complete_io(&mut socket).map_err(lost)?;
        cfg.endpoint
            .check(conn.peer_certificates(), conn.alpn_protocol())?;
        limit(&socket, 65)?;
        let mut wire = StreamOwned::new(conn, socket);
        {
            check_window(&identity.plan, profile.until)?;
            if pilot::role("verifier")?.deployment != profile.deployment {
                return Err(Fault::Authority);
            }
            let mut issuer = local("/run/rsim/client/credential.sock", cfg.authority_uid)?;
            write_frame(&mut issuer, &identity.plan.digest())?;
            let token = channel::read(&mut issuer)?;
            if token.len() != 64 {
                return Err(Fault::Forbidden);
            }
            let mut request = Zeroizing::new(Vec::with_capacity(96));
            request.extend(identity.plan.digest());
            request.extend_from_slice(&token);
            write_frame(&mut wire, &request)?;
        }
        let bytes = read_frame(&mut wire)?.ok_or(Fault::Authority)?;
        let receipt = Evidence::decode(&bytes)?;
        receipt.validate(&identity.plan)?;
        if pilot::role("verifier")?.deployment != profile.deployment {
            return Err(Fault::Authority);
        }
        let mut witness = local("/run/rsim/client/evidence.sock", cfg.witness_uid)?;
        write_frame(&mut witness, &bytes)?;
        let signature = read_frame(&mut witness)?.ok_or(Fault::Authority)?;
        pilot::verified(
            &cfg.witness,
            b"rsim.recovery.retained.v2\0",
            &receipt.digest(),
            &signature,
        )
        .ok_or(Fault::Forbidden)?;
        check_window(&identity.plan, profile.until)?;
        write_frame(&mut witness, &receipt.digest())
    }
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if client::run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("verification receipt unavailable");
    std::process::ExitCode::FAILURE
}
