//! One approved KEK rotation between independently fenced writer transfers.
#[cfg(target_os = "linux")]
mod live {
    use rsim_inventory::{
        authority::peer::Endpoint,
        pilot::{self, HostWatchdog},
        publication::Operation,
        runtime::{Config, MountConfig, Rotation, Runtime, Version},
        security::{Fault, InstanceId, OperationId},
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
        review: Option<rsim_inventory::rotation::provider::Review>,
    }
    fn lost<T>(_: T) -> Fault {
        Fault::Authority
    }

    #[tokio::main]
    pub async fn run() -> Result<(), Fault> {
        let p = pilot::role("rotation")?;
        if let Some(survey) = p.settings.get("lifecycle") {
            use rsim_inventory::custody::lifecycle::Survey;
            if p.settings.as_object().is_none_or(|m| m.len() != 1) {
                return Err(Fault::Forbidden);
            }
            let survey: Survey =
                serde_json::from_value(survey.clone()).map_err(|_| Fault::Integrity)?;
            let report = survey.report(None).map_err(|_| Fault::Integrity)?;
            serde_json::to_writer(std::io::stdout().lock(), &report).map_err(lost)?;
            return report.recovery_ready().map_err(|e| match e {
                rsim_inventory::custody::Error::MissingVersion => Fault::MissingVersion,
                _ => Fault::Forbidden,
            });
        }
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
        let job = Rotation {
            registry: c.registry,
            registrar: c.registrar,
            destination: c.destination,
            checkpoints: c.checkpoints,
            operation: Operation {
                id: OperationId(c.operation),
                decision: c.decision,
                outcome: c.outcome,
            },
        };
        Runtime::new(c.graph)?
            .rotate_reviewed(
                &db,
                &db,
                &mut journal,
                watchdog,
                InstanceId(c.endpoint.boot),
                (job, c.review),
            )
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
