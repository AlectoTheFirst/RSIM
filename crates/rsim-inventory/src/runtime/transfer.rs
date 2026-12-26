//! Writer transfer runs as the departing service. Its only key is the
//! current Store version. The destination's key reference conveys no access.
use super::*;
use crate::{
    authority::peer::Endpoint,
    pilot::HostWatchdog,
    publication::Operation,
    rotation::Transfer,
    security::{Digest as Hash, OperationId},
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handover {
    endpoint: Endpoint,
    mount: MountConfig,
    source: Version,
    destination: Version,
    recipient: [u8; 16],
    approver: [u8; 16],
    evidence: [u8; 32],
    operation: [u8; 16],
    decision: [u8; 16],
    outcome: [u8; 16],
}
impl Handover {
    pub async fn run(self, role: &str, db: &Db) -> Result<()> {
        let service = match role {
            "collector" => "rsim_collector",
            "rotation" => "rsim_rotation",
            _ => return Err(Fault::Forbidden),
        };
        if self.mount.path != std::path::Path::new("/run/rsim/keys") {
            return Err(Fault::Forbidden);
        }
        let mut journal = self.endpoint.open()?;
        let instance = InstanceId(self.endpoint.instance);
        let installation = InstallationId(self.endpoint.site);
        let boot = InstanceId(self.endpoint.boot);
        let key = KeyRef {
            installation,
            purpose: Purpose::Store,
            recipient: instance,
            id: self.source.id,
            version: self.source.version,
        };
        let mut inventory = Inventory::new(installation);
        inventory
            .register(
                Pin {
                    key,
                    fingerprint: Hash(self.source.fingerprint),
                },
                Status::ReadOnly,
            )
            .map_err(provider_fault)?;
        let provider = FileProvider::open(self.mount.into(), inventory).map_err(provider_fault)?;
        let watchdog = HostWatchdog::new(role, &self.endpoint)?;
        let request = Request {
            service,
            instance,
            boot,
            key,
            max_age: LEASE_LIMIT,
        };
        let lease = acquire_lease(
            db,
            &journal,
            Arc::new(provider),
            Arc::new(watchdog),
            request,
        )
        .await?;
        let transfer = Transfer {
            destination: KeyRef {
                installation,
                purpose: Purpose::Store,
                recipient: InstanceId(self.recipient),
                id: self.destination.id,
                version: self.destination.version,
            },
            approver: InstanceId(self.approver),
            evidence: Hash(self.evidence),
            operation: Operation {
                id: OperationId(self.operation),
                decision: self.decision,
                outcome: self.outcome,
            },
        };
        transfer.commit(db, db, &mut journal, &lease).await?;
        Ok(())
    }
}
