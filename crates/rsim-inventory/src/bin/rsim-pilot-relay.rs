//! Host-only bridge for one private workload channel. Each connection carries
//! exactly one bounded request and one response on a new mutually pinned session.
#[cfg(target_os = "linux")]
mod host {
    use rsim_inventory::pilot::credential;
    use rsim_store::codec::sha256;
    use rustls::{
        ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    };
    use serde::Deserialize;
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpListener, TcpStream},
        os::unix::{
            fs::PermissionsExt,
            net::{UnixListener, UnixStream},
        },
        path::PathBuf,
        sync::Arc,
        time::Duration,
    };
    use zeroize::Zeroizing;

    const TIME: Duration = Duration::from_secs(3);
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        server: bool,
        endpoint: SocketAddr,
        name: String,
        socket: PathBuf,
        uid: u32,
        peer: [u8; 32],
        ca: PathBuf,
        chain: PathBuf,
        key: PathBuf,
    }

    fn frame(source: &mut impl Read, target: &mut impl Write, limit: usize) -> Option<()> {
        let mut size = [0; 4];
        source.read_exact(&mut size).ok()?;
        let n = u32::from_be_bytes(size) as usize;
        if !(1..=limit).contains(&n) {
            return None;
        }
        let mut bytes = Zeroizing::new(vec![0; n]);
        source.read_exact(&mut bytes).ok()?;
        target.write_all(&size).ok()?;
        target.write_all(&bytes).ok()?;
        target.flush().ok()
    }
    fn tcp(stream: &TcpStream) -> Option<()> {
        stream.set_read_timeout(Some(TIME)).ok()?;
        stream.set_write_timeout(Some(TIME)).ok()
    }
    fn local(stream: &UnixStream, uid: u32) -> Option<()> {
        if rustix::net::sockopt::socket_peercred(stream)
            .ok()?
            .uid
            .as_raw()
            != uid
        {
            return None;
        }
        stream.set_read_timeout(Some(TIME)).ok()?;
        stream.set_write_timeout(Some(TIME)).ok()
    }
    fn pinned(chain: Option<&[CertificateDer<'_>]>, peer: [u8; 32]) -> Option<()> {
        (sha256(chain?.first()?.as_ref()) == peer).then_some(())
    }
    impl Settings {
        fn client(&self, mut app: UnixStream, tls: Arc<ClientConfig>) -> Option<()> {
            local(&app, self.uid)?;
            let name = ServerName::try_from(self.name.clone()).ok()?;
            let mut connection = ClientConnection::new(tls, name).ok()?;
            let mut socket = TcpStream::connect_timeout(&self.endpoint, TIME).ok()?;
            tcp(&socket)?;
            connection.complete_io(&mut socket).ok()?;
            if connection.is_handshaking() {
                return None;
            }
            pinned(connection.peer_certificates(), self.peer)?;
            let mut stream = StreamOwned::new(connection, socket);
            frame(&mut app, &mut stream, 16384)?;
            frame(&mut stream, &mut app, 2048)
        }
        fn accept(&self, mut socket: TcpStream, tls: Arc<ServerConfig>) -> Option<()> {
            tcp(&socket)?;
            let mut connection = ServerConnection::new(tls).ok()?;
            connection.complete_io(&mut socket).ok()?;
            if connection.is_handshaking() {
                return None;
            }
            pinned(connection.peer_certificates(), self.peer)?;
            let mut stream = StreamOwned::new(connection, socket);
            let mut authority = UnixStream::connect(&self.socket).ok()?;
            local(&authority, self.uid)?;
            frame(&mut stream, &mut authority, 16384)?;
            frame(&mut authority, &mut stream, 2048)
        }
    }
    pub fn run() -> Option<()> {
        let mut args = std::env::args_os().skip(1);
        let path = PathBuf::from(args.next()?);
        if args.next().is_some() {
            return None;
        }
        let cfg: Settings = serde_json::from_slice(&credential(&path).ok()?).ok()?;
        if !cfg.socket.is_absolute()
            || cfg.peer == [0; 32]
            || cfg.uid == 0
            || cfg.endpoint.ip().is_unspecified()
            || cfg.endpoint.port() == 0
        {
            return None;
        }
        let mut ca = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&credential(&cfg.ca).ok()?) {
            ca.add(cert.ok()?).ok()?;
        }
        let certs = CertificateDer::pem_slice_iter(&credential(&cfg.chain).ok()?)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        if sha256(certs.first()?.as_ref()) == cfg.peer {
            return None;
        }
        let key = PrivateKeyDer::from_pem_slice(&credential(&cfg.key).ok()?).ok()?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        if cfg.server {
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(ca),
                provider.clone(),
            )
            .build()
            .ok()?;
            let mut tls = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .ok()?
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .ok()?;
            tls.send_tls13_tickets = 0;
            tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            let tls = Arc::new(tls);
            for stream in TcpListener::bind(cfg.endpoint).ok()?.incoming() {
                let _ = cfg.accept(stream.ok()?, tls.clone());
            }
        } else {
            let mut tls = ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .ok()?
                .with_root_certificates(ca)
                .with_client_auth_cert(certs, key)
                .ok()?;
            tls.resumption = rustls::client::Resumption::disabled();
            let tls = Arc::new(tls);
            let listener = UnixListener::bind(&cfg.socket).ok()?;
            std::fs::set_permissions(&cfg.socket, std::fs::Permissions::from_mode(0o660)).ok()?;
            for stream in listener.incoming() {
                let _ = cfg.client(stream.ok()?, tls.clone());
            }
        }
        None
    }
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if host::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("authority relay unavailable");
    std::process::ExitCode::FAILURE
}
