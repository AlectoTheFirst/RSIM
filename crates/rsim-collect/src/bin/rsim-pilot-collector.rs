//! Run one independently approved pilot dispatch against recorded replies.
//! There is no network transport in the pilot collector.
#[cfg(all(
    target_os = "linux",
    feature = "nxos",
    feature = "iosxe",
    feature = "iosxr"
))]
mod pilot_role {
    use rsim_collect::{
        InventoryList, Limits, Schedule, Scheduler, Source, TokioClock, Vendor, demo,
        iosxe::IosxeSource,
        iosxr::IosxrSource,
        nxos::NxosSource,
        protected::{Collection, Config, Dispatch, Policy, PublicationTarget, Rules},
    };
    use rsim_inventory::{
        authority::peer::Endpoint,
        device_trust::{Identity, Transport},
        jobs::{Job, Purpose},
        pilot,
        publication::{Operation, PinKind},
        runtime,
        security::{Digest, Fault, InstanceId, OperationId},
    };
    use serde::Deserialize;
    use std::{collections::BTreeMap, path::Path, sync::Arc};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        endpoint: Endpoint,
        graph: runtime::Config,
        cycle: usize,
        inventory_version: u64,
        time_ms: u64,
        classifier: [u8; 32],
        extractor: [u8; 32],
        max_capture_bytes: usize,
        rows_per_part: usize,
        device: [u8; 16],
        device_endpoint: [u8; 32],
        policy: [u8; 32],
        job: [u8; 16],
        subject: [u8; 16],
        approval_revision: u64,
        target: [u8; 32],
        idempotency: [u8; 32],
        operation: [u8; 16],
        decision: [u8; 16],
        outcome: [u8; 16],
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
        if c.graph.root != Path::new("/var/lib/rsim/store")
            || c.graph.mount.path != Path::new("/run/rsim/keys")
            || c.graph.site != c.endpoint.site
            || c.graph.instance != c.endpoint.instance
            || c.graph.signer.is_none()
            || c.cycle == 0
            || c.rows_per_part == 0
            || c.max_capture_bytes == 0
            || c.time_ms == 0
            || [c.classifier, c.extractor, c.policy, c.target, c.idempotency].contains(&[0; 32])
        {
            return Err(Fault::Forbidden);
        }
        let folder = Path::new("/run/rsim/device");
        let devices = demo::devices(folder).map_err(|_| Fault::Integrity)?;
        if devices.is_empty()
            || devices
                .iter()
                .any(|d| !matches!(d.vendor, Vendor::Iosxe | Vendor::Iosxr | Vendor::Nxos))
        {
            return Err(Fault::Forbidden);
        }
        let fake = demo::recorded(folder, c.cycle, &devices).map_err(|_| Fault::Integrity)?;
        let watchdog = Arc::new(pilot::HostWatchdog::new("collector", &c.endpoint)?);
        let mut journal = c.endpoint.open()?;
        let runtime = runtime::Runtime::new(c.graph)?;
        let live = runtime
            .open(
                &db,
                &db,
                &journal,
                watchdog,
                InstanceId(c.endpoint.boot),
                PinKind::Publish,
            )
            .await?;
        let published = live
            .run_pinned(async |live| {
                let lease = live.pin.lease();
                let policy = Policy::load(
                    &db,
                    lease,
                    Identity {
                        device: InstanceId(c.device),
                        transport: Transport::Ssh,
                        endpoint: Digest(c.device_endpoint),
                    },
                    c.policy,
                    live.access.as_ref(),
                    c.inventory_version,
                )
                .await?;
                let job = Job {
                    id: OperationId(c.job),
                    subject: InstanceId(c.subject),
                    delegation: None,
                    purpose: Purpose::Collect,
                    approval_revision: c.approval_revision,
                    target: Digest(c.target),
                    idempotency: Digest(c.idempotency),
                };
                let config = Config {
                    generation: live.generation,
                    index: live.index,
                    recovery_epoch: lease.tuple().recovery_epoch,
                    writer_epoch: lease.tuple().writer_epoch,
                    inventory_version: c.inventory_version,
                    time_ms: c.time_ms,
                    max_capture_bytes: c.max_capture_bytes,
                    rows_per_part: c.rows_per_part,
                    rules: Rules {
                        classifier: c.classifier,
                        extractor: c.extractor,
                    },
                };
                let dispatch = Dispatch {
                    job,
                    requested: devices.iter().map(|d| d.id.clone()).collect(),
                    manual: Default::default(),
                    inventory: InventoryList {
                        devices,
                        version: Some(c.inventory_version),
                    },
                    limits: Limits::default(),
                    times: Default::default(),
                };
                let mut scheduler = Scheduler::new(Schedule {
                    spread: false,
                    ..Schedule::default()
                });
                let mut collection = Collection {
                    store: &live.store,
                    access: live.access.as_ref(),
                    policy: &policy,
                    parent: &live.graph,
                    scheduler: &mut scheduler,
                    clock: Arc::new(TokioClock::new(c.time_ms)),
                };
                let target = PublicationTarget {
                    db: &db,
                    authority: &db,
                    journal: &mut journal,
                    pin: &live.pin,
                    signer: live.signer.as_ref().ok_or(Fault::Forbidden)?,
                    provider: &live.provider,
                    operation: Operation {
                        id: OperationId(c.operation),
                        decision: c.decision,
                        outcome: c.outcome,
                    },
                };
                collection
                    .run(config, dispatch, target, move |_| {
                        let mut sources: BTreeMap<Vendor, Arc<dyn Source>> = BTreeMap::new();
                        sources.insert(Vendor::Nxos, Arc::new(NxosSource::new(fake.clone())));
                        sources.insert(Vendor::Iosxe, Arc::new(IosxeSource::new(fake.clone())));
                        sources.insert(Vendor::Iosxr, Arc::new(IosxrSource::new(fake)));
                        sources
                    })
                    .await
            })
            .await?;
        if published.is_some() {
            println!("publication witnessed");
        } else {
            println!("no publication");
        }
        Ok(())
    }
}
fn main() -> std::process::ExitCode {
    #[cfg(all(
        target_os = "linux",
        feature = "nxos",
        feature = "iosxe",
        feature = "iosxr"
    ))]
    if pilot_role::run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("collection unconfirmed");
    std::process::ExitCode::FAILURE
}
