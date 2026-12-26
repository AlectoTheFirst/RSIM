//! The supervisor supplies a private input and output channel and the
//! independent trust configuration. The service never creates missing state.
#[cfg(target_os = "linux")]
mod service {
    use clap::{Parser, ValueEnum};
    use rsim_inventory::authority::{self, Journal, Namespace};
    use rsim_inventory::custody::{FileProvider, Inventory, KeyRef, Mount, Pin, Purpose, Status};
    use rsim_inventory::security::{Digest, InstallationId, InstanceId};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use serde::Deserialize;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    #[derive(Parser)]
    struct Args {
        #[arg(value_enum)]
        command: Command,
        #[arg(long)]
        config: PathBuf,
    }

    #[derive(Clone, ValueEnum)]
    enum Command {
        Initialize,
        /// Confirm one prepared live identity change against committed primary history.
        ReconcileIdentity,
        AdvanceConversion,
        AssessRollback,
        ReconcileConversion,
        Recover,
        Serve,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Device {
        path: PathBuf,
        mount_id: u64,
        device: u64,
        inode: u64,
        owner: u32,
    }
    impl Device {
        fn mount(self) -> Mount {
            Mount {
                path: self.path,
                mount_id: self.mount_id,
                device: self.device,
                inode: self.inode,
                owner: self.owner,
            }
        }
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        journal: Device,
        keys: Device,
        site: [u8; 16],
        instance: [u8; 16],
        key: [u8; 32],
        version: u64,
        fingerprint: [u8; 32],
        coordinator: [u8; 32],
        supervisor: [u8; 32],
        recovery: Option<[u8; 16]>,
        tls: Option<Tls>,
        services: Option<Services>,
        offline: Option<Offline>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Tls {
        listen: SocketAddr,
        ca: PathBuf,
        chain: PathBuf,
        key: PathBuf,
        peers: Vec<[u8; 32]>,
    }

    fn private_file(path: &Path) -> Option<Zeroizing<Vec<u8>>> {
        bounded_file(path, 65536)
    }
    fn bounded_file(path: &Path, limit: u64) -> Option<Zeroizing<Vec<u8>>> {
        use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
        use std::os::unix::fs::MetadataExt;
        if !path.is_absolute() {
            return None;
        }
        let file = std::fs::File::from(
            openat2(
                CWD,
                path,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS,
            )
            .ok()?,
        );
        let meta = file.metadata().ok()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || !matches!(meta.mode() & 0o7777, 0o400 | 0o600)
            || meta.uid() != rustix::process::geteuid().as_raw()
            || !(1..=limit).contains(&meta.len())
        {
            return None;
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
        file.take(limit + 1).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 == meta.len()).then_some(bytes)
    }

    impl Tls {
        fn config(&self) -> Option<Arc<rustls::ServerConfig>> {
            if self.peers.is_empty() || self.listen.ip().is_unspecified() {
                return None;
            }
            let mut roots = rustls::RootCertStore::empty();
            for ca in CertificateDer::pem_slice_iter(&private_file(&self.ca)?) {
                roots.add(ca.ok()?).ok()?;
            }
            let chain = CertificateDer::pem_slice_iter(&private_file(&self.chain)?)
                .collect::<Result<Vec<_>, _>>()
                .ok()?;
            let key = PrivateKeyDer::from_pem_slice(&private_file(&self.key)?).ok()?;
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider.clone(),
            )
            .build()
            .ok()?;
            let mut config = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .ok()?
                .with_client_cert_verifier(verifier)
                .with_single_cert(chain, key)
                .ok()?;
            config.send_tls13_tickets = 0;
            config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            Some(Arc::new(config))
        }

        fn listen(self, journal: Journal, keys: authority::ControlKeys) -> Option<()> {
            let tls = self.config()?;
            let listener = TcpListener::bind(self.listen).ok()?;
            let journal = Arc::new(Mutex::new(journal));
            let peers = Arc::new(self.peers);
            for next in listener.incoming() {
                let stream = next.ok()?;
                if Arc::strong_count(&journal) > 32 {
                    continue;
                }
                let journal = journal.clone();
                let config = tls.clone();
                let peers = peers.clone();
                std::thread::Builder::new()
                    .spawn(move || {
                        let _ = exchange(stream, config, &peers, &journal, keys);
                    })
                    .ok()?;
            }
            None
        }
    }

    struct Channel {
        stream: TcpStream,
        deadline: Instant,
    }
    impl Channel {
        fn remaining(&self) -> std::io::Result<Option<Duration>> {
            self.deadline
                .checked_duration_since(Instant::now())
                .map(Some)
                .ok_or_else(|| std::io::ErrorKind::TimedOut.into())
        }
    }
    impl Read for Channel {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            self.stream.set_read_timeout(self.remaining()?)?;
            self.stream.read(bytes)
        }
    }
    impl Write for Channel {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.stream.set_write_timeout(self.remaining()?)?;
            self.stream.write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.stream.flush()
        }
    }

    fn pinned_peer(conn: &rustls::ServerConnection, peers: &[[u8; 32]]) -> Option<()> {
        use aws_lc_rs::digest::{SHA256, digest};
        if conn.is_handshaking() {
            return None;
        }
        let leaf = conn.peer_certificates()?.first()?;
        let pin: [u8; 32] = digest(&SHA256, leaf.as_ref()).as_ref().try_into().ok()?;
        peers.contains(&pin).then_some(())
    }

    fn exchange(
        stream: TcpStream,
        config: Arc<rustls::ServerConfig>,
        peers: &[[u8; 32]],
        journal: &Mutex<Journal>,
        keys: authority::ControlKeys,
    ) -> Option<()> {
        let mut channel = Channel {
            stream,
            deadline: Instant::now() + Duration::from_secs(5),
        };
        let mut conn = rustls::ServerConnection::new(config).ok()?;
        conn.complete_io(&mut channel).ok()?;
        pinned_peer(&conn, peers)?;
        let mut session = rustls::StreamOwned::new(conn, channel);
        let request = authority::read_frame(&mut session).ok()??;
        let response = {
            let mut journal = journal.lock().ok()?;
            session.get_ref().remaining().ok()?;
            journal.exchange(keys, &request)
        };
        authority::write_frame(&mut session, response.as_deref().unwrap_or(&[0xf6])).ok()
    }

    include!("authority/services.rs");
    include!("authority/recovery.rs");
    pub fn run() -> Option<()> {
        let args = Args::parse();
        let data = private_file(&args.config)?;
        let cfg: Settings = serde_json::from_slice(&data).ok()?;
        let key = KeyRef {
            installation: InstallationId(cfg.site),
            purpose: Purpose::AuthoritySignature,
            recipient: InstanceId(cfg.instance),
            id: cfg.key,
            version: cfg.version,
        };
        let namespace = cfg.recovery.map_or(Namespace::Live, Namespace::Recovery);
        let mut inventory = Inventory::new(key.installation);
        inventory
            .register(
                Pin {
                    key,
                    fingerprint: Digest(cfg.fingerprint),
                },
                Status::Active,
            )
            .ok()?;
        let provider = FileProvider::open(cfg.keys.mount(), inventory).ok()?;
        let mount = cfg.journal.mount();
        let mut input = std::io::stdin().lock();
        let mut output = std::io::stdout().lock();
        match args.command {
            Command::Initialize => {
                let frame = authority::read_frame(&mut input).ok()??;
                let initial = authority::decode_initial(&frame).ok()?;
                Journal::create(mount, provider, key, namespace, initial).ok()?;
            }
            Command::AssessRollback => {
                if namespace != Namespace::Live || cfg.offline.is_some() || cfg.tls.is_some() {
                    return None;
                }
                let mut journal = Journal::open(mount, provider, key, namespace).ok()?;
                let result = cfg.services?.assess_rollback(&mut journal)?;
                writeln!(output, "{}", result.code()).ok()?;
            }
            Command::AdvanceConversion | Command::ReconcileConversion => {
                if namespace != Namespace::Live || cfg.offline.is_some() || cfg.tls.is_some() {
                    return None;
                }
                let mut journal = Journal::open(mount, provider, key, namespace).ok()?;
                cfg.services?.conversion(
                    &mut journal,
                    matches!(args.command, Command::ReconcileConversion),
                )?;
            }
            Command::ReconcileIdentity => {
                if namespace != Namespace::Live || cfg.offline.is_some() || cfg.tls.is_some() {
                    return None;
                }
                let journal = Journal::open(mount, provider, key, namespace).ok()?;
                cfg.services?.reconcile_identity(journal)?;
            }
            Command::Recover => {
                if cfg.services.is_some() || cfg.tls.is_some() || cfg.recovery.is_none() {
                    return None;
                }
                let mut journal = Journal::open(mount, provider, key, namespace).ok()?;
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .ok()?;
                runtime.block_on(
                    cfg.offline?
                        .run(&mut journal, cfg.recovery?, cfg.supervisor),
                )?;
            }
            Command::Serve => {
                if cfg.offline.is_some() {
                    return None;
                }
                let mut journal = Journal::open(mount, provider, key, namespace).ok()?;
                let keys = authority::ControlKeys {
                    coordinator: cfg.coordinator,
                    supervisor: cfg.supervisor,
                };
                if let Some(services) = cfg.services {
                    if cfg.tls.is_some() || namespace != Namespace::Live {
                        return None;
                    }
                    return services.listen(journal, keys);
                }
                if let Some(tls) = cfg.tls {
                    return tls.listen(journal, keys);
                }
                authority::serve(&mut journal, keys, &mut input, &mut output).ok()?;
            }
        }
        Some(())
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use aws_lc_rs::digest::{SHA256, digest};
        use base64::{Engine, engine::general_purpose::STANDARD};
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        use rustls::pki_types::PrivatePkcs8KeyDer;
        use rustls::{ClientConnection, ServerConnection};

        fn handshake(
            server: &mut ServerConnection,
            client: &mut ClientConnection,
        ) -> Result<(), rustls::Error> {
            for _ in 0..8 {
                let mut packet = Vec::new();
                client.write_tls(&mut packet).unwrap();
                server.read_tls(&mut packet.as_slice()).unwrap();
                server.process_new_packets()?;
                if !server.is_handshaking() {
                    return Ok(());
                }
                packet.clear();
                server.write_tls(&mut packet).unwrap();
                client.read_tls(&mut packet.as_slice()).unwrap();
                client.process_new_packets()?;
            }
            panic!("TLS exchange exceeded the handshake limit");
        }

        #[test]
        fn the_authority_requires_a_verified_and_pinned_client_certificate() {
            let temp = tempfile::tempdir().unwrap();
            let pem = |name: &str, label: &str, bytes: &[u8]| {
                use std::os::unix::fs::PermissionsExt;
                let path = temp.path().join(name);
                std::fs::write(
                    &path,
                    format!(
                        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
                        STANDARD.encode(bytes)
                    ),
                )
                .unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                path
            };
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let root = params.self_signed(&key).unwrap();
            let ca = Issuer::new(params, key);
            let leaf = |name: &str| {
                let key = KeyPair::generate().unwrap();
                let cert = CertificateParams::new(vec![name.to_owned()])
                    .unwrap()
                    .signed_by(&key, &ca)
                    .unwrap();
                (cert.der().clone(), key.serialize_der())
            };
            let (cert, server_key) = leaf("authority.example.test");
            let (peer, peer_key) = leaf("client.example.test");
            let pin = digest(&SHA256, peer.as_ref()).as_ref().try_into().unwrap();
            let settings = Tls {
                listen: "127.0.0.1:0".parse().unwrap(),
                ca: pem("ca", "CERTIFICATE", root.der().as_ref()),
                chain: pem("chain", "CERTIFICATE", cert.as_ref()),
                key: pem("key", "PRIVATE KEY", &server_key),
                peers: vec![pin],
            };
            let server_cfg = settings.config().unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(root.der().clone()).unwrap();
            let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
            let connect = |config| {
                ClientConnection::new(
                    Arc::new(config),
                    "authority.example.test".try_into().unwrap(),
                )
                .unwrap()
            };
            let mut anonymous = connect(builder.clone().with_no_client_auth());
            let mut server = ServerConnection::new(server_cfg.clone()).unwrap();
            assert!(handshake(&mut server, &mut anonymous).is_err());
            assert!(pinned_peer(&server, &settings.peers).is_none());
            let mut authenticated = connect(
                builder
                    .with_client_auth_cert(vec![peer], PrivatePkcs8KeyDer::from(peer_key).into())
                    .unwrap(),
            );
            let mut server = ServerConnection::new(server_cfg).unwrap();
            handshake(&mut server, &mut authenticated).unwrap();
            assert!(pinned_peer(&server, &settings.peers).is_some());
            assert!(pinned_peer(&server, &[[1; 32]]).is_none());
        }
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if service::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("independent authority unavailable");
    std::process::ExitCode::FAILURE
}
