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
        #[serde(default)]
        recipients: Vec<rsim_inventory::scoped::Destination>,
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

    use rsim_api::install::tls;

    struct Reader {
        db: Db,
        endpoint: Endpoint,
        runtime: Runtime,
        watchdog: Arc<HostWatchdog>,
        service: Arc<PilotService>,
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
            let mut active = self.prepare(&journal, boot, None, stop).await?;
            loop {
                let next = active
                    .run_pinned(async |current| {
                        let result = self.read(current, &journal, boot, stop).await;
                        if !matches!(result, Ok(Some(_))) {
                            self.service.retire_reader(&self.tx);
                        }
                        result
                    })
                    .await?;
                let Some(next) = next else {
                    return Ok(());
                };
                active = next;
            }
        }

        // Every replacement obtains all its own grants, verified provider
        // material and durable pin. No old handle acquires a later deadline.
        async fn prepare(
            &self,
            journal: &Journal,
            boot: InstanceId,
            prior: Option<&Lease>,
            stop: &watch::Receiver<bool>,
        ) -> Result<Live, Fault> {
            let live = self
                .runtime
                .open(
                    &self.db,
                    &self.db,
                    journal,
                    self.watchdog.clone(),
                    boot,
                    PinKind::Read,
                )
                .await?;
            let lease = live.pin.lease();
            let fresh = Arc::new(Twins::default());
            rsim_inventory::installation::expire_drafts(&self.db, lease).await?;
            fresh
                .preload(live.pin.clone(), live.store.clone(), live.access.clone())
                .await
                .map_err(lost)?;
            if *stop.borrow() {
                return Err(Fault::Authority);
            }
            self.service
                .install_reader(&self.tx, journal, prior, lease, fresh)
                .await?;
            Ok(live)
        }

        async fn read(
            &self,
            live: &Live,
            journal: &Journal,
            boot: InstanceId,
            stop: &mut watch::Receiver<bool>,
        ) -> Result<Option<Live>, Fault> {
            let lease = live.pin.lease().clone();
            let mut next = tokio::time::Instant::now() + Duration::from_secs(1);
            while !lease.renewal_due()? {
                tokio::select! {
                    _=stop.changed()=>return Ok(None),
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
            // The old pair may finish admitted requests while the replacement
            // builds. Continue checking the primary and independent authority.
            let supervisor = stop.clone();
            let future = self.prepare(journal, boot, Some(&lease), &supervisor);
            tokio::pin!(future);
            loop {
                tokio::select! {
                    biased;
                    _=stop.changed()=>{
                        self.service.retire_reader(&self.tx);
                        let _=future.await;
                        return Ok(None);
                    }
                    _=lease.cancelled()=>{
                        self.service.retire_reader(&self.tx);
                        let _=future.await;
                        return Err(Fault::Authority);
                    }
                    result=&mut future=>return result.map(Some),
                    _=sleep(Duration::from_secs(1))=>{
                        if rsim_inventory::witness::verify_authority(&self.db,journal,lease.instance(),boot).await.is_err(){
                            self.service.retire_reader(&self.tx);
                            let _=future.await;
                            return Err(Fault::Authority);
                        }
                    }
                }
            }
        }
        async fn run(self, mut stop: watch::Receiver<bool>) -> Result<(), Fault> {
            loop {
                let result = self.cycle(&mut stop).await;
                self.service.retire_reader(&self.tx);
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
        let recipients = rsim_inventory::scoped::Recipients::new(
            rsim_inventory::security::InstallationId(cfg.graph.site),
            cfg.recipients,
        )?;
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
        let service = Arc::new(
            PilotService::new(
                Pilot::new(&cfg.host, limits)?.with_recipients(recipients),
                auth,
                db.reopen(),
                Arc::new(Twins::default()),
                rx,
                cfg.connections as usize,
            )
            .map_err(lost)?,
        );
        let reader = Reader {
            runtime: Runtime::new(cfg.graph)?,
            db,
            endpoint: cfg.endpoint,
            watchdog,
            service: service.clone(),
            inventory: if cfg.copy_inventory {
                Some(rsim_inventory::backup::channel::listen().await?)
            } else {
                None
            },
            tx,
        };
        let tls = tls()?;
        let listener = TcpListener::bind(cfg.listen).await.map_err(lost)?;
        let mut terminate = signal(SignalKind::terminate()).map_err(lost)?;
        let (shutdown, stop) = watch::channel(false);
        let run = reader.run(stop);
        tokio::pin!(run);
        tokio::select! {
            result=&mut run=>return result,
            result=serve_pilot(listener,tls,service)=>return result.map_err(lost),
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
