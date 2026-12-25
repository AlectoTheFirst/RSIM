//! Authentication remains available during enrollment. Protected requests
//! also require a current graph that has completed a cold build.
#[cfg(target_os = "linux")]
mod live {
    use rsim_api::{
        install::{Pilot, UnixExchange},
        server::{PilotService, serve_pilot},
        twins::Twins,
    };
    use rsim_inventory::{
        Db,
        audit::{Admission, Capacity},
        authority::{Journal, peer::Endpoint},
        lease::Lease,
        pilot::{self, HostWatchdog},
        publication::PinKind,
        runtime::{Config, Live, Runtime},
        security::{Fault, InstanceId, State},
    };
    use rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    use serde::Deserialize;
    use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
    use tokio::{
        net::TcpListener,
        signal::unix::{SignalKind, signal},
        sync::watch,
        time::sleep,
    };

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        host: String,
        copy_inventory: bool,
        listen: SocketAddr,
        connections: u32,
        per_source: u32,
        per_subject: u32,
        max_weight: u32,
        endpoint: Endpoint,
        graph: Config,
    }

    fn lost<T>(_: T) -> Fault {
        Fault::Authority
    }

    fn tls() -> Result<Arc<ServerConfig>, Fault> {
        let chain = pilot::credential(Path::new("/run/rsim/tls/chain.pem"))?;
        let key = pilot::credential(Path::new("/run/rsim/tls/key.pem"))?;
        let mut tls = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(lost)?
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_slice_iter(&chain)
                .collect::<Result<Vec<_>, _>>()
                .map_err(lost)?,
            PrivateKeyDer::from_pem_slice(&key).map_err(lost)?,
        )
        .map_err(lost)?;
        tls.send_tls13_tickets = 0;
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(tls))
    }

    struct Reader {
        db: Db,
        endpoint: Endpoint,
        runtime: Runtime,
        watchdog: Arc<HostWatchdog>,
        twins: Arc<Twins>,
        tx: watch::Sender<Option<Lease>>,
        inventory: Option<tokio::net::UnixListener>,
    }
    impl Reader {
        async fn cycle(&self, stop: &mut watch::Receiver<bool>) -> Result<(), Fault> {
            let endpoint = self.endpoint.clone();
            let journal = tokio::task::spawn_blocking(move || endpoint.open())
                .await
                .map_err(lost)??;
            if journal.head().state == State::Enrolling {
                sleep(Duration::from_secs(1)).await;
                return Ok(());
            }
            let boot = InstanceId(self.endpoint.boot);
            let live = self
                .runtime
                .open(
                    &self.db,
                    &self.db,
                    &journal,
                    self.watchdog.clone(),
                    boot,
                    PinKind::Read,
                )
                .await?;
            live.run_pinned(async |live| {
                let result = if *stop.borrow() {
                    Ok(())
                } else {
                    self.read(live, &journal, boot, stop).await
                };
                if let Some(old) = self.tx.send_replace(None) {
                    old.cancel();
                }
                self.twins.invalidate();
                result
            })
            .await
        }

        async fn read(
            &self,
            live: &Live,
            journal: &Journal,
            boot: InstanceId,
            stop: &mut watch::Receiver<bool>,
        ) -> Result<(), Fault> {
            let lease = live.pin.lease().clone();
            self.twins
                .preload(live.pin.clone(), live.store.clone(), live.access.clone())
                .await
                .map_err(lost)?;
            // A login, logout or publication may have committed while the
            // graph was loading, when there was no selected lease to cancel.
            rsim_inventory::witness::verify_authority(&self.db, journal, lease.instance(), boot)
                .await?;
            lease.check()?;
            if *stop.borrow() {
                return Ok(());
            }
            self.tx.send(Some(lease.clone())).map_err(lost)?;
            let mut next = tokio::time::Instant::now() + Duration::from_secs(1);
            while !lease.renewal_due()? {
                tokio::select! {
                    _=stop.changed()=>return Ok(()),
                    _=lease.cancelled()=>return Err(Fault::Authority),
                    _=tokio::time::sleep_until(next)=>{},
                    peer=async{
                        match &self.inventory{
                            Some(listener)=>listener.accept().await,
                            None=>std::future::pending().await,
                        }
                    }, if tokio::time::Instant::now()<next=>{
                        let (socket,_)=peer.map_err(lost)?;
                        let _=tokio::time::timeout(Duration::from_secs(5),
                            rsim_inventory::backup::channel::provide(socket,&lease,&live.graph)).await;
                        continue;
                    }
                }
                next = tokio::time::Instant::now() + Duration::from_secs(1);
                rsim_inventory::witness::verify_authority(
                    &self.db,
                    journal,
                    lease.instance(),
                    boot,
                )
                .await?;
                lease.check()?;
            }
            Ok(())
        }
        async fn run(self, mut stop: watch::Receiver<bool>) -> Result<(), Fault> {
            loop {
                let result = self.cycle(&mut stop).await;
                if *stop.borrow() {
                    return result;
                }
                if result.is_err() {
                    tokio::select! {
                        _ = stop.changed() => return Ok(()),
                        _ = sleep(Duration::from_secs(1)) => {},
                    }
                }
                if *stop.borrow() {
                    return Ok(());
                }
                if self.tx.is_closed() {
                    return Err(Fault::Authority);
                }
            }
        }
    }

    #[tokio::main]
    pub async fn run() -> Result<(), Fault> {
        let profile = pilot::role("api")?;
        let db = pilot::database(&profile)?;
        db.verify_schema().await.map_err(lost)?;
        let cfg: Settings = serde_json::from_value(profile.settings).map_err(lost)?;
        if cfg.graph.root != Path::new("/var/lib/rsim/store")
            || cfg.graph.mount.path != Path::new("/run/rsim/keys")
            || cfg.graph.signer.is_some()
            || cfg.graph.site != cfg.endpoint.site
            || cfg.graph.instance != cfg.endpoint.instance
            || cfg.listen.port() == 0
        {
            return Err(Fault::Forbidden);
        }
        let watchdog = Arc::new(HostWatchdog::new("api", &cfg.endpoint)?);
        let auth = UnixExchange::new("/run/rsim/control/identity.sock".into(), cfg.endpoint.uid)
            .map_err(lost)?;
        let limits = Admission::new(|_| Capacity {
            connections: cfg.connections,
            max_bytes: 1_048_576,
            per_source: cfg.per_source,
            per_subject: cfg.per_subject,
            max_weight: cfg.max_weight,
        })
        .map_err(lost)?;
        let (tx, rx) = watch::channel(None);
        let reader = Reader {
            runtime: Runtime::new(cfg.graph)?,
            db: db.reopen(),
            endpoint: cfg.endpoint,
            watchdog,
            twins: Arc::new(Twins::default()),
            inventory: cfg
                .copy_inventory
                .then(rsim_inventory::backup::channel::listen)
                .transpose()?,
            tx,
        };
        let service = PilotService::new(
            Pilot::new(&cfg.host, limits)?,
            auth,
            db,
            reader.twins.clone(),
            rx,
            cfg.connections as usize,
        )
        .map_err(lost)?;
        let tls = tls()?;
        let listener = TcpListener::bind(cfg.listen).await.map_err(lost)?;
        let mut terminate = signal(SignalKind::terminate()).map_err(lost)?;
        let (shutdown, stop) = watch::channel(false);
        let run = reader.run(stop);
        tokio::pin!(run);
        tokio::select! {
            result=&mut run=>return result,
            result=serve_pilot(listener,tls,Arc::new(service))=>return result.map_err(lost),
            _=terminate.recv()=>{},
        }
        // Close admission and drop the connection set before retiring the
        // reader. Never cancel an in-progress pin transaction on shutdown.
        shutdown.send_replace(true);
        run.await
    }
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if live::run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("protected API unavailable");
    std::process::ExitCode::FAILURE
}
