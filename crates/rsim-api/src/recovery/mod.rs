//! The verifier authenticates an independently approved batch against the
//! restored primary. It returns a receipt through the local interface.

mod gate;
mod monitor;
mod plan;
mod read;
#[cfg(test)]
mod tests;

pub use gate::{Reader, ReaderScope};
pub use monitor::{Challenge, Counters, Monitor, Observation};
pub use plan::{Controls, Expected, Plan, Verdict};

use rsim_inventory::{
    audit::Checkpoint,
    installation::{QueryAction, QueryTarget, Recovery, Verification},
    security::Fault,
};
use rsim_store::{
    codec::{Digest, cbor::Encoder, sha256},
    immutable::{Access, Store},
};
use std::sync::Arc;

type Result<T> = std::result::Result<T, Fault>;

/// Record 62. The controller checks this binding against the released set,
/// checks the revocation receipt and signs the step outcome.
#[non_exhaustive]
pub struct Evidence {
    pub installation: [u8; 16],
    pub set: Digest,
    pub operation: [u8; 16],
    pub destination: [u8; 16],
    pub plan: Digest,
    pub publication_counter: u64,
    pub publication_digest: Digest,
    pub marker: Digest,
    pub time_us: u64,
    pub checkpoint: Checkpoint,
    pub answers: Digest,
    pub monitor: Digest,
    pub revocation: Digest,
    pub allowed: u64,
    pub denied: u64,
    pub egress: u64,
}

impl Evidence {
    pub fn digest(&self) -> Digest {
        let mut e = Encoder(Vec::new());
        e.record(62, 19);
        e.bytes(&self.installation);
        e.bytes(&self.set);
        e.bytes(&self.operation);
        e.bytes(&self.destination);
        e.bytes(&self.plan);
        e.uint(self.publication_counter);
        e.bytes(&self.publication_digest);
        e.bytes(&self.marker);
        e.uint(self.time_us);
        e.uint(self.checkpoint.position);
        e.bytes(&self.checkpoint.digest);
        e.bytes(&self.answers);
        e.bytes(&self.monitor);
        e.bytes(&self.revocation);
        e.uint(self.allowed);
        e.uint(self.denied);
        e.uint(self.egress);
        sha256(&e.0)
    }
}

fn appended(before: Checkpoint, after: Checkpoint) -> Result<()> {
    if before.position.checked_add(1) != Some(after.position)
        || before.digest == after.digest
        || after.digest == [0; 32]
    {
        return Err(Fault::Audit);
    }
    Ok(())
}

async fn admit(control: &mut Recovery<'_, '_>, token: &str, plan: &Plan) -> Result<Verification> {
    let before = control.checkpoint();
    let grant = control.verify(token, plan.target()).await?;
    appended(before, control.checkpoint())?;
    Ok(grant)
}

async fn denial(control: &mut Recovery<'_, '_>, token: &str) -> Result<()> {
    let target = QueryTarget::new(QueryAction::Status, None, &[])?;
    let before = control.checkpoint();
    match control.verify(token, &target).await {
        Err(Fault::Forbidden) => appended(before, control.checkpoint()),
        Err(fault) => Err(fault),
        Ok(_) => Err(Fault::Integrity),
    }
}

async fn outcome(
    control: &mut Recovery<'_, '_>,
    grant: &Verification,
    plan: &Plan,
    result: Result<read::Outcome>,
) -> Result<read::Outcome> {
    let before = control.checkpoint();
    let (status, digest) = match &result {
        Ok(value) => (value.status, value.digest),
        Err(fault) => (
            fault.http_status(),
            sha256(&fault.http_status().to_be_bytes()),
        ),
    };
    control
        .verification_outcome(grant, plan.target(), status, digest)
        .await?;
    appended(before, control.checkpoint())?;
    result
}

/// Begin under the recovery authority after reset approved Plan::target().
/// Every query requires a fresh decision. Discard both slots and all partial
/// results if a check fails or the caller cancels the future.
pub async fn verify<A: Reader>(
    control: &mut Recovery<'_, '_>,
    token: &str,
    plan: &Plan,
    store: Arc<Store>,
    reader: Arc<A>,
    monitor: &mut impl Monitor,
) -> Result<Evidence> {
    let scope = reader.scope();
    scope.validate(plan)?;
    let mut chain = monitor::Chain::default();
    let mut answers = plan.digest();
    chain.sample(monitor, plan, scope, control.checkpoint(), answers)?;
    let admitted = admit(control, token, plan).await?;
    let hold = gate::Hold::new(reader, scope, admitted, plan)?;
    let access = hold.0.clone();
    denial(control, token).await?;
    chain.sample(monitor, plan, scope, control.checkpoint(), answers)?;
    access.check().map_err(|_| Fault::Authority)?;

    let controls = Arc::new(plan.controls().clone());
    let c = controls.clone();
    let gate = access.clone();
    let ready = tokio::task::spawn_blocking(move || {
        let registry = gate.authority().registry_revision;
        read::preload(store, gate, scope.trust, &c, registry)
    })
    .await
    .unwrap_or(Err(Fault::Authority));
    let ready = match ready {
        Ok(value) => Arc::new(value),
        Err(fault) => {
            outcome(control, access.permit(), plan, Err(fault)).await?;
            return Err(fault);
        }
    };
    let mut allowed = 0;
    for request in read::requests(&controls) {
        chain.sample(monitor, plan, scope, control.checkpoint(), answers)?;
        let grant = if allowed == 0 {
            None
        } else {
            Some(admit(control, token, plan).await?)
        };
        let grant = grant.as_ref().unwrap_or_else(|| access.permit());
        access.check_permit(grant, plan)?;
        let pair = ready.clone();
        let c = controls.clone();
        let result = tokio::task::spawn_blocking(move || request.run(&pair, &c))
            .await
            .unwrap_or(Err(Fault::Authority));
        access.check_permit(grant, plan)?;
        let response = outcome(control, grant, plan, result).await?;
        answers = response.chain(answers);
        allowed += 1;
        chain.sample(monitor, plan, scope, control.checkpoint(), answers)?;
        access.check_permit(grant, plan)?;
    }
    drop(ready);
    access.check_permit(access.permit(), plan)?;
    let revocation = control
        .retire_verifier(access.permit(), token, plan.target(), answers)
        .await?;
    if access.check().is_ok() {
        return Err(Fault::Authority);
    }
    drop(access);
    drop(hold);
    chain.sample(monitor, plan, scope, control.checkpoint(), answers)?;
    let evidence = Evidence {
        installation: controls.installation,
        set: controls.set,
        operation: controls.operation,
        destination: controls.destination,
        plan: plan.digest(),
        publication_counter: controls.publication_counter,
        publication_digest: controls.publication_digest,
        marker: controls.marker,
        time_us: chain.time_us,
        checkpoint: control.checkpoint(),
        answers,
        monitor: chain.digest,
        allowed,
        revocation,
        denied: 2,
        egress: 0,
    };
    Ok(evidence)
}
