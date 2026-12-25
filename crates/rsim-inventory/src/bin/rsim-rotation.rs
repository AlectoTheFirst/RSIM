//! One approved KEK rotation between independently fenced writer transfers.
#[cfg(target_os = "linux")]
mod live {
    use rsim_inventory::{
        authority::peer::Endpoint,
        custody::{FileProvider, Inventory, KeyRef, Pin, Purpose, Status},
        lease::{Request, acquire_lease},
        pilot::{self, HostWatchdog},
        publication::{Operation, PinKind},
        rotation::{Checkpoints, Current, Maintenance, Plan},
        runtime::{Config, MountConfig, Runtime, Version},
        security::{Digest, Fault, InstanceId, LEASE_LIMIT, OperationId},
    };
    use serde::Deserialize;
    use std::{path::Path, sync::Arc};
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        endpoint: Endpoint,
        graph: Config,
        registry: MountConfig,
        registrar: Version,
        destination: Version,
        checkpoints: MountConfig,
        operation: [u8; 16],
        decision: [u8; 16],
        outcome: [u8; 16],
    }
    fn lost<T>(_: T) -> Fault {
        Fault::Authority
    }

    #[tokio::main]
    pub async fn run() -> Result<(), Fault> {
        let p = pilot::role("rotation")?;
        let db = pilot::database(&p)?;
        if let Some(value) = p.settings.get("handover") {
            if p.settings.as_object().is_none_or(|m| m.len() != 1) {
                return Err(Fault::Forbidden);
            }
            let transfer: rsim_inventory::runtime::Handover =
                serde_json::from_value(value.clone()).map_err(|_| Fault::Integrity)?;
            return transfer.run("rotation", &db).await;
        }
        let c: Settings = serde_json::from_value(p.settings).map_err(lost)?;
        let m = c.graph.manifest;
        if c.graph.root != Path::new("/var/lib/rsim/store")
            || c.graph.mount.path != Path::new("/run/rsim/keys")
            || c.registry.path != Path::new("/run/rsim/registry")
            || c.checkpoints.path != Path::new("/var/lib/rsim/checkpoints")
            || c.graph.site != c.endpoint.site
            || c.graph.instance != c.endpoint.instance
            || c.graph.signer.is_none()
            || c.destination.version <= m.store.version
            || c.registrar.id == c.destination.id
        {
            return Err(Fault::Forbidden);
        }
        let mut journal = c.endpoint.open()?;
        let watchdog = Arc::new(HostWatchdog::new("rotation", &c.endpoint)?);
        let rt = Runtime::new(c.graph)?;
        let boot = InstanceId(c.endpoint.boot);
        let live = rt
            .open(
                &db,
                &db,
                &journal,
                watchdog.clone(),
                boot,
                PinKind::Rotation,
            )
            .await?;
        let instance = rt.instance();
        let mut keys = Inventory::new(rt.site());
        let mut register = |purpose, v: Version| -> Result<KeyRef, Fault> {
            let key = KeyRef {
                installation: rt.site(),
                purpose,
                recipient: instance,
                id: v.id,
                version: v.version,
            };
            keys.register(
                Pin {
                    key,
                    fingerprint: Digest(v.fingerprint),
                },
                Status::Active,
            )
            .map_err(lost)?;
            Ok(key)
        };
        let registrar = register(Purpose::RegistrySignature, c.registrar)?;
        let destination = register(Purpose::Store, c.destination)?;
        let provider = Arc::new(FileProvider::open(c.registry.into(), keys).map_err(lost)?);
        let request = |key| Request {
            key,
            service: "rsim_rotation",
            instance,
            boot,
            max_age: LEASE_LIMIT,
        };
        let signing = acquire_lease(
            &db,
            &journal,
            provider.clone(),
            watchdog.clone(),
            request(registrar),
        )
        .await?;
        let grant = acquire_lease(
            &db,
            &journal,
            provider.clone(),
            watchdog,
            request(destination),
        )
        .await?;
        let source = Current::new(
            live.access.as_ref(),
            live.provider.as_ref(),
            live.pin.lease().key(),
            [live.generation],
        )?;
        let next = Current::new(
            live.access.as_ref(),
            provider.as_ref(),
            destination,
            [live.generation],
        )?;
        let worker = Maintenance {
            store: &live.store,
            parent: &live.graph,
            pin: &live.pin,
            publisher: live.signer.as_ref().ok_or(Fault::Forbidden)?,
            registrar: &signing,
            publication_keys: &live.provider,
            registry_keys: &provider,
        };
        let operation = Operation {
            id: OperationId(c.operation),
            decision: c.decision,
            outcome: c.outcome,
        };
        let mut checkpoints = Checkpoints::open(
            c.checkpoints.into(),
            operation.id,
            Digest(live.graph.descriptor().digest()),
            None,
        )?;
        let plan = Plan {
            registry_bootstrap: Digest(m.registry.id),
            inventory_version: live.graph.descriptor().record().inventory_version,
            retirement: None,
        };
        grant.check()?;
        let graph = worker.stage(&source, &next, plan, &mut checkpoints)?;
        grant.check()?;
        worker
            .stage_trust(&db, &graph, &source, &next, None)
            .await?;
        grant.check()?;
        let mut successor = m;
        successor.store = c.destination;
        let digest = graph.descriptor().digest();
        checkpoints.stage_manifest(digest, &successor)?;
        grant.check()?;
        worker
            .publish(&db, &db, &mut journal, &graph, operation)
            .await?;
        Ok(())
    }
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if live::run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("rotation unconfirmed");
    std::process::ExitCode::FAILURE
}
