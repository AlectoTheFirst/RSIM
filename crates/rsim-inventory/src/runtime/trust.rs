//! Two separate invocations. The second requires a job for the exact
//! encrypted candidate staged by the first, under the same graph.
use super::*;
mod receipt;
use crate::{
    authority::peer::Endpoint,
    device_trust::{self, Candidate, Identity, Transport, Update},
    jobs::{self, Job},
    pilot::{self, HostWatchdog},
    security::{Digest as Hash, OperationId},
};
pub use receipt::TrustRetention;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustJob {
    endpoint: Endpoint,
    graph: Config,
    inventory_version: u64,
    device: [u8; 16],
    endpoint_hash: Digest,
    previous_pin: Option<Digest>,
    approved_pin: Digest,
    previous_policy: Option<Digest>,
    policy: Digest,
    history: Digest,
    approver: [u8; 16],
    receiver: Option<receipt::Receiver>,
    commit: Option<Approval>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    staged: Digest,
    job: [u8; 16],
    subject: [u8; 16],
    approval_revision: u64,
    target: Digest,
    idempotency: Digest,
}
impl TrustJob {
    pub async fn run(self, db: &Db) -> Result<()> {
        if self.receiver.is_some() == self.commit.is_some()
            || self.graph.site != self.endpoint.site
            || self.graph.instance != self.endpoint.instance
            || self.graph.root != std::path::Path::new("/var/lib/rsim/store")
            || self.graph.mount.path != std::path::Path::new("/run/rsim/keys")
        {
            return Err(Fault::Forbidden);
        }
        let mut journal = self.endpoint.open()?;
        let revision = journal
            .head()
            .trust_revision
            .checked_add(1)
            .ok_or(Fault::Integrity)?;
        let watchdog = Arc::new(HostWatchdog::new("collector", &self.endpoint)?);
        let rt = Runtime::new(self.graph.clone())?;
        let live = rt
            .open(
                db,
                db,
                &journal,
                watchdog,
                InstanceId(self.endpoint.boot),
                PinKind::Publish,
            )
            .await?;
        live.run_pinned(async |live| {
            let update = Update {
                identity: Identity {
                    device: InstanceId(self.device),
                    transport: Transport::Ssh,
                    endpoint: Hash(self.endpoint_hash),
                },
                inventory_version: self.inventory_version,
                previous_pin: self.previous_pin.map(Hash),
                approved_pin: Hash(self.approved_pin),
                previous_policy: self.previous_policy.map(Hash),
                history: Hash(self.history),
                approver: InstanceId(self.approver),
            };
            let generation = live
                .access
                .generation(Scope::Generation, live.generation)
                .map_err(store_fault)?;
            let Some(approval) = self.commit else {
                let bytes =
                    pilot::credential(std::path::Path::new("/run/rsim/device/policy.cbor"))?;
                let policy =
                    rsim_store::codec::trust::Policy::decode(&bytes, revision, self.policy)
                        .map_err(|_| Fault::Integrity)?;
                let candidate = Candidate::seal(update, &policy, &generation)?;
                let target = candidate.target(journal.head())?;
                live.access.check().map_err(store_fault)?;
                let staged = candidate.stage(&live.store)?;
                live.access.check().map_err(store_fault)?;
                return self
                    .receiver
                    .as_ref()
                    .ok_or(Fault::Forbidden)?
                    .confirm(&self, revision, staged.0, target.0, live.access.as_ref())
                    .await;
            };
            let candidate = Candidate::resume(
                &live.store,
                Hash(approval.staged),
                update,
                revision,
                Hash(self.policy),
                &generation,
                live.access.as_ref(),
            )?;
            let job = Job {
                id: OperationId(approval.job),
                subject: InstanceId(approval.subject),
                delegation: None,
                purpose: jobs::Purpose::ReplacePin,
                approval_revision: approval.approval_revision,
                target: Hash(approval.target),
                idempotency: Hash(approval.idempotency),
            };
            candidate.transition(journal.head(), job)?;
            live.access.check().map_err(store_fault)?;
            let claim = jobs::claim(db, live.pin.lease(), job).await?;
            jobs::start(db, &claim).await?;
            device_trust::commit(db, db, &mut journal, &claim, &candidate).await?;
            Ok(())
        })
        .await
    }
}
