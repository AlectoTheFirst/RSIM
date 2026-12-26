//! Installed collector. No environment inventory, local store browser,
//! trust-on-first-use, or fallback credential mechanism.
#[cfg(target_os = "linux")]
mod live {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use rsim_collect::equinix::{Account, EdgeBinding, EquinixSource, PortBinding};
    use rsim_collect::https::{
        ApiServer, ClientCert, HttpsLimits, HttpsProfile, HttpsTransport, TlsTrust,
    };
    use rsim_collect::infrahub::{InfrahubSource, Instance};
    use rsim_collect::infrahub_sync;
    use rsim_collect::iosxe::{IosxeSource, SHELL_SETUP as IOSXE_SHELL_SETUP};
    use rsim_collect::iosxr::{IosxrSource, SHELL_SETUP as IOSXR_SHELL_SETUP};
    use rsim_collect::nxos::{NxosSource, SHELL_SETUP};
    use rsim_collect::pve::PveSource;
    use rsim_collect::ssh::{Algorithms, CommandMode, SshLimits, SshProfile, SshTransport};
    use rsim_collect::unifi::UnifiSource;
    use rsim_collect::velocloud::{self, Orchestrator, VelocloudMemory, VelocloudSource};
    use rsim_collect::vyos::VyosSource;
    use rsim_collect::{
        CaptureBgp, Clock, Credential, Device, Https, InventoryList, Jump, Limits,
        MemoryCredentials, Proxy, ProxyLogin, Route, Schedule, Scheduler, Secret, Source,
        TimeLimits, TokioClock, TrustStore, Vendor,
        protected::{Collection as Writer, Config, Dispatch, Policy, PublicationTarget, Rules},
    };
    use rsim_inventory::{
        Change, CredentialKind, CredentialSource, Db, Inventory,
        authority::{Journal, peer::Endpoint},
        custody::{FileProvider, Inventory as KeyInventory, KeyRef, Pin, Purpose, Status},
        device_trust::{self, Candidate, Identity, Transport, Update},
        installation::{InventoryFrame, PendingCollection, WorkspaceKey},
        jobs,
        lease::{self, Lease},
        pilot,
        publication::{Operation, PinKind},
        runtime::{self, Live, MountConfig, Version},
        scoped,
        security::{Digest, Fault, InstallationId, InstanceId, LEASE_LIMIT, OperationId},
    };
    use rsim_store::{SectionStatus, codec::Scope, immutable::Access};
    use serde::Deserialize;
    use std::{
        collections::{BTreeMap, BTreeSet},
        path::Path,
        sync::Arc,
        time::Duration,
    };

    include!("collector/driver.rs");

    struct Secrets<'a> {
        frame: &'a InventoryFrame,
        provider: &'a FileProvider,
        lease: &'a Lease,
        key: &'a WorkspaceKey,
    }
    fn credential_secret(
        secrets: &Secrets,
        c: &rsim_inventory::Credential,
        used: Use,
    ) -> Result<Credential, String> {
        if c.source != CredentialSource::Managed {
            return Err("managed credential required".into());
        }
        let kind = c.kind.ok_or("credential type required")?;
        let envelope = secrets
            .frame
            .contents
            .envelopes
            .get(&c.name)
            .ok_or("missing credential")?;
        let site = secrets.lease.tuple().installation;
        let bytes = envelope
            .open(
                secrets.provider,
                secrets.lease,
                scoped::Use::Device,
                secrets.key.device_object(&site.0, &c.name),
                c.secret_revision.ok_or("revision required")?,
            )
            .map_err(|_| "credential unavailable")?;
        let secret: rsim_inventory::SecretInput =
            serde_json::from_slice(&bytes).map_err(|_| "invalid credential")?;
        secret.check(kind)?;
        managed_input(c, kind, used, secret)
    }
    fn client_config(_: &Secrets) -> Result<Option<ClientCert>, String> {
        Ok(None)
    }
    fn transport_trust(d: &rsim_inventory::ResolvedDevice) -> Result<TlsTrust, String> {
        if d.settings.tls_trust.value == rsim_inventory::TlsTrust::None {
            return Err("verified transport required".into());
        }
        // The independently approved identity is checked for every HTTPS source.
        Ok(TlsTrust::Pin)
    }

    type Run<T> = Result<T, Fault>;
    fn denied<T>(_: T) -> Fault {
        Fault::Forbidden
    }
    fn failed<T>(_: T) -> Fault {
        Fault::Authority
    }
    fn random() -> Run<[u8; 16]> {
        let mut b = [0; 16];
        SystemRandom::new().fill(&mut b).map_err(failed)?;
        Ok(b)
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        endpoint: Endpoint,
        graph: runtime::Config,
        device_mount: MountConfig,
        device_key: Version,
        classifier: [u8; 32],
        extractor: [u8; 32],
        max_capture_bytes: usize,
        rows_per_part: usize,
    }
    struct Collector {
        settings: Settings,
        runtime: runtime::Runtime,
        db: Db,
        provider: Arc<FileProvider>,
        key: KeyRef,
        watchdog: Arc<pilot::HostWatchdog>,
        scheduler: Scheduler,
        memory: Arc<VelocloudMemory>,
    }

    fn hex<const N: usize>(value: Option<&serde_json::Value>) -> Run<[u8; N]> {
        let s = value.and_then(|v| v.as_str()).ok_or(Fault::Forbidden)?;
        if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Fault::Forbidden);
        }
        let mut id = [0; N];
        for (i, c) in id.iter_mut().enumerate() {
            *c = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(denied)?
        }
        Ok(id)
    }

    async fn replace_pin(
        db: &Db,
        live: &Live,
        journal: &mut Journal,
        pending: PendingCollection,
    ) -> Run<()> {
        let l = live.pin.lease();
        let args = &pending.request.as_ref().ok_or(Fault::Forbidden)?.arguments;
        let digest = |name: &str| hex(args.get(name)).map(Digest);
        let update = Update {
            identity: Identity {
                device: InstanceId(hex(args.get("device"))?),
                transport: Transport::Ssh,
                endpoint: digest("endpoint")?,
            },
            previous_pin: Some(digest("previous")?),
            approved_pin: digest("fingerprint")?,
            inventory_version: pending.inventory_version,
            previous_policy: Some(digest("previous_policy")?),
            history: digest("history")?,
            approver: InstanceId(hex(args.get("approver"))?),
        };
        let generation = live
            .access
            .generation(Scope::Generation, live.generation)
            .map_err(failed)?;
        let candidate = Candidate::resume(
            &live.store,
            digest("staged")?,
            update,
            l.tuple()
                .trust_revision
                .checked_add(1)
                .ok_or(Fault::Integrity)?,
            digest("policy")?,
            &generation,
            live.access.as_ref(),
        )?;
        let target = candidate.target(l.tuple())?;
        if target != digest("target")? || pending.approved != Some(target) {
            return Err(Fault::Forbidden);
        }
        let job = pending.prepare(db, l, target).await?;
        candidate.transition(journal.head(), job)?;
        let claim = jobs::claim(db, l, job).await?;
        jobs::start(db, &claim).await?;
        device_trust::commit(db, db, journal, &claim, &candidate).await?;
        Ok(())
    }

    async fn import_sites(
        db: &Db,
        live: &Live,
        key: &WorkspaceKey,
        mut frame: InventoryFrame,
        pending: PendingCollection,
        limit: usize,
    ) -> Run<()> {
        let lease = live.pin.lease();
        let device = pending
            .request
            .as_ref()
            .and_then(|r| r.arguments.get("name"))
            .and_then(|v| v.as_str())
            .ok_or(Fault::Forbidden)?;
        let c = &mut frame.contents;
        let known = c
            .inventory
            .devices
            .iter()
            .find(|d| d.name == device)
            .ok_or(Fault::Forbidden)?;
        if c.inventory
            .group(&known.group)
            .is_none_or(|g| g.vendor != "infrahub")
        {
            return Err(Fault::Forbidden);
        }
        let cycle = live
            .graph
            .snapshots()
            .next_back()
            .ok_or(Fault::PrivateMiss)?
            .0
            .cycle;
        let mut observations = live
            .store
            .observations(&live.graph, live.access.as_ref(), cycle)
            .map_err(failed)?;
        let data = observations.remove(device).ok_or(Fault::PrivateMiss)?;
        let read = |name: &str| -> Run<serde_json::Value> {
            let (i, _) = data
                .manifest
                .sections
                .iter()
                .enumerate()
                .find(|(_, s)| s.name == name && matches!(s.status, SectionStatus::Fresh))
                .ok_or(Fault::Integrity)?;
            let capture = data
                .evidence
                .get(i)
                .and_then(|x| x.capture.as_ref())
                .ok_or(Fault::Integrity)?;
            let bytes = live
                .store
                .capture(&live.graph, live.access.as_ref(), capture, limit)
                .map_err(failed)?;
            serde_json::from_slice(&bytes).map_err(denied)
        };
        let plan = infrahub_sync::plan(
            device,
            &read("locations")?,
            &read("devices")?,
            &c.inventory.devices,
            &c.site_sources,
        );
        let previous = c.sites.clone();
        let devices = c.inventory.devices.clone();
        let sources = c.site_sources.clone();
        for change in plan.changes {
            match change {
                Change::PutSite(site) => {
                    if let Some(prior) = c.sites.iter_mut().find(|s| s.name == site.name) {
                        if prior.source == site.source {
                            *prior = site
                        }
                    } else {
                        c.sites.push(site)
                    }
                }
                Change::PlaceDevice {
                    device,
                    site,
                    location,
                    source,
                } => {
                    if !c.sites.iter().any(|s| s.name == site) {
                        return Err(Fault::Forbidden);
                    }
                    let d = c
                        .inventory
                        .devices
                        .iter_mut()
                        .find(|d| d.name == device)
                        .ok_or(Fault::Integrity)?;
                    d.site = Some(site);
                    d.location = location;
                    c.site_sources.insert(device, source);
                }
                _ => return Err(Fault::Forbidden),
            }
        }
        c.sites.sort_by(|a, b| a.name.cmp(&b.name));
        let changed =
            c.sites != previous || c.inventory.devices != devices || c.site_sources != sources;
        let target = pending.job.target;
        let job = pending.prepare(db, lease, target).await?;
        let claim = jobs::claim(db, lease, job).await?;
        jobs::start(db, &claim).await?;
        frame.import_sites(db, key, &claim, changed).await
    }

    impl Collector {
        fn new(db: Db, c: Settings) -> Run<Self> {
            if c.graph.root != Path::new("/var/lib/rsim/store")
                || c.graph.mount.path != Path::new("/run/rsim/keys")
                || c.graph.site != c.endpoint.site
                || c.graph.instance != c.endpoint.instance
                || c.graph.signer.is_none()
                || c.device_mount.path != Path::new("/run/rsim/device-keys")
                || (c.device_mount.device, c.device_mount.inode)
                    == (c.graph.mount.device, c.graph.mount.inode)
                || c.rows_per_part == 0
                || c.max_capture_bytes == 0
                || [c.classifier, c.extractor].contains(&[0; 32])
            {
                return Err(Fault::Forbidden);
            }
            let watchdog = Arc::new(pilot::HostWatchdog::new("collector", &c.endpoint)?);
            let rt = runtime::Runtime::new(c.graph.clone())?;
            let key = KeyRef {
                installation: InstallationId(c.endpoint.site),
                recipient: InstanceId(c.endpoint.instance),
                purpose: Purpose::Device,
                id: c.device_key.id,
                version: c.device_key.version,
            };
            let mut inventory = KeyInventory::new(key.installation);
            inventory
                .register(
                    Pin {
                        key,
                        fingerprint: Digest(c.device_key.fingerprint),
                    },
                    Status::Active,
                )
                .map_err(failed)?;
            let provider = Arc::new(
                FileProvider::open(c.device_mount.clone().into(), inventory).map_err(failed)?,
            );
            provider.recipient(key).map_err(failed)?;
            Ok(Self {
                db,
                settings: c,
                runtime: rt,
                watchdog,
                key,
                provider,
                scheduler: Scheduler::new(Schedule::default()),
                memory: Arc::new(VelocloudMemory::new()),
            })
        }
        async fn cycle(&mut self) -> Run<bool> {
            let endpoint = self.settings.endpoint.clone();
            let boot = InstanceId(endpoint.boot);
            let mut journal = tokio::task::spawn_blocking(move || endpoint.open())
                .await
                .map_err(failed)??;
            let db = &self.db;
            let live = self
                .runtime
                .open(
                    db,
                    db,
                    &journal,
                    self.watchdog.clone(),
                    boot,
                    PinKind::Publish,
                )
                .await?;
            live.run_pinned(async |live|{
            let l=live.pin.lease();
            let key=WorkspaceKey::derive(live.access.naming_key().map_err(failed)?);
            let Some(pending)=PendingCollection::next(db,l,&key).await? else{return Ok(false)};
            let frame=InventoryFrame::collector(db,l,&key).await?;
            let inv=&frame.contents.inventory;
            if pending.inventory_version!=inv.version{return Err(Fault::Integrity)}
            match pending.job.purpose{
                jobs::Purpose::ReplacePin=>return replace_pin(db,live,&mut journal,pending).await.map(|_|true),
                jobs::Purpose::SiteImport=>return import_sites(db,live,&key,frame,pending,self.settings.max_capture_bytes).await.map(|_|true),
                jobs::Purpose::Schedule|jobs::Purpose::Collect=>{}
            }
            let (identity,policy_digest)=pending.pin.ok_or(Fault::Forbidden)?;
            let policy=Policy::load(db,l,identity,policy_digest,live.access.as_ref(),inv.version).await?;
            let resolved=inv.resolve().map_err(denied)?;
            let manual=resolved.iter().filter(|d|d.settings.collection.value==rsim_inventory::CollectionMode::Manual)
                .map(|d|d.name.clone()).collect::<BTreeSet<_>>();
            let mut requested=BTreeSet::new();
            if let Some(req)=&pending.request{
                let name=req.arguments.get("name").and_then(|v|v.as_str()).ok_or(Fault::Forbidden)?;
                requested.extend(inv.devices.iter().filter(|d|match req.operation.as_str(){
                    "collectDevice"=>d.name==name,"collectGroup"=>d.group==name,_=>false,
                }).map(|d|d.name.clone()));
                if requested.is_empty(){return Err(Fault::Forbidden)}
            }
            let device=lease::acquire_lease(db,&journal,self.provider.clone(),self.watchdog.clone(),
                lease::Request{service:"rsim_collector",instance:self.key.recipient,boot,key:self.key,max_age:LEASE_LIMIT}).await?;
            if l.tuple()!=device.tuple(){return Err(Fault::Authority)}
            let secrets=Secrets{frame:&frame,provider:&self.provider,lease:&device,key:&key};
            let (setup,notes)=setup_from_resolved(inv,&resolved,&secrets).map_err(denied)?;
            if !notes.is_empty(){return Err(Fault::Forbidden)}
            let mut runtime=sources(setup,&policy.pins(),&self.memory);
            runtime.devices.sort_by(|a,b|a.id.cmp(&b.id));
            let clock=Arc::new(TokioClock::system());
            let c=&self.settings;
            let config=Config{generation:live.generation,index:live.index,recovery_epoch:l.tuple().recovery_epoch,
                writer_epoch:l.tuple().writer_epoch,inventory_version:inv.version,time_ms:clock.now_ms(),
                history_days:inv.collection.history_days,max_capture_bytes:c.max_capture_bytes,rows_per_part:c.rows_per_part,
                rules:Rules{classifier:c.classifier,extractor:c.extractor}};
            let mut dispatch=Dispatch{job:pending.job,requested,manual,
                inventory:InventoryList{devices:runtime.devices,version:Some(inv.version)},limits:Limits::default(),
                times:Arc::new(runtime.times)};
            let digest=dispatch.target(&policy,&config,&live.graph)?;
            dispatch.job=pending.prepare(db,l,digest).await?;
            let mut collection=Writer{store:&live.store,access:live.access.as_ref(),policy:&policy,parent:&live.graph,
                scheduler:&mut self.scheduler,clock};
            let target=PublicationTarget{db,authority:db,journal:&mut journal,pin:&live.pin,
                signer:live.signer.as_ref().ok_or(Fault::Forbidden)?,provider:&live.provider,
                operation:Operation{id:OperationId(random()?),decision:random()?,outcome:random()?}};
            device.check()?;
            tokio::select!{
                biased;
                _=device.cancelled()=>Err(Fault::Authority),
                result=collection.run(config,dispatch,target,move |_|runtime.sources.into_iter().map(|s|(s.vendor(),s)).collect())=>result.map(|_|true),
            }
        }).await
        }
    }
    #[tokio::main]
    pub async fn run() -> Result<(), Fault> {
        let profile = pilot::role("collector")?;
        let db = pilot::database(&profile)?;
        if let Some(value) = profile.settings.get("trust") {
            if profile.settings.as_object().is_none_or(|m| m.len() != 1) {
                return Err(Fault::Forbidden);
            }
            let job: runtime::TrustJob =
                serde_json::from_value(value.clone()).map_err(|_| Fault::Integrity)?;
            return job.run(&db).await;
        }
        if let Some(value) = profile.settings.get("handover") {
            if profile.settings.as_object().is_none_or(|m| m.len() != 1) {
                return Err(Fault::Forbidden);
            }
            let transfer: rsim_inventory::runtime::Handover =
                serde_json::from_value(value.clone()).map_err(|_| Fault::Integrity)?;
            return transfer.run("collector", &db).await;
        }
        let c: Settings = serde_json::from_value(profile.settings).map_err(|_| Fault::Integrity)?;
        db.verify_schema().await.map_err(failed)?;
        let mut collector = Collector::new(db, c)?;
        let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(failed)?;
        loop {
            let pause = match collector.cycle().await {
                Ok(true) => Duration::from_millis(100),
                Ok(false) => Duration::from_secs(5),
                Err(_) => {
                    eprintln!("collection paused");
                    Duration::from_secs(10)
                }
            };
            tokio::select! { _=stop.recv()=>return Ok(()),_=tokio::time::sleep(pause)=>{} }
        }
    }
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if live::run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("protected collector unavailable");
    std::process::ExitCode::FAILURE
}
