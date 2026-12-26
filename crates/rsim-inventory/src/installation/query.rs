mod catalog;
pub use catalog::{Catalogue, InventoryFrame, expire_drafts};
mod private;
mod workspace;
use super::*;
use crate::{
    audit::{self, Kind},
    custody::Purpose,
    lease::Lease,
};
pub use private::ReferenceKey;
use rsim_contract::registry::policy::{self, Call, Requirements};
use rustix::time::{DynamicClockId, clock_gettime_dynamic};
use std::time::Duration;
pub use workspace::{
    Collection, Delivery, Document, Imported, IntegrationWorker, PendingCollection, Record,
    SourceUpdate, SyncJob, WorkspaceKey,
};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum QueryAction {
    Status = 120,
    Point = 121,
    Operation = 123,
}

#[derive(Clone, PartialEq, Eq)]
pub struct QueryTarget {
    action: QueryAction,
    snapshot: Option<String>,
    digest: [u8; 32],
    requirements: Option<Requirements>,
}

impl QueryTarget {
    pub fn new(action: QueryAction, snapshot: Option<&str>, body: &[u8]) -> Result<Self> {
        if action == QueryAction::Operation {
            return Err(Error::Forbidden);
        }
        Self::make(action, snapshot, body, None)
    }
    pub fn operation(call: &Call, mcp: bool) -> Result<Self> {
        let rules =
            policy::requirements(&call.operation, &call.arguments, mcp).ok_or(Error::Forbidden)?;
        let body = serde_json::to_vec(&(mcp, call)).map_err(|_| Error::Forbidden)?;
        Self::make(
            QueryAction::Operation,
            call.snapshot.as_deref(),
            &body,
            Some(rules),
        )
    }
    pub fn requirements(&self) -> Option<&Requirements> {
        self.requirements.as_ref()
    }
    fn references(&self) -> bool {
        self.requirements
            .as_ref()
            .is_some_and(|r| r.policy.is_reference())
    }
    fn permits(&self, user: &Identity, legacy: bool) -> bool {
        match (self.action, &self.requirements) {
            (QueryAction::Operation, Some(r)) => user.permits(r),
            (QueryAction::Status | QueryAction::Point, None) => legacy,
            _ => false,
        }
    }
    fn make(
        action: QueryAction,
        snapshot: Option<&str>,
        body: &[u8],
        requirements: Option<Requirements>,
    ) -> Result<Self> {
        if body.len() > 1_048_576 {
            return Err(Error::Oversize);
        }
        if snapshot.is_some_and(|s| s.is_empty() || s.len() > 128 || !s.is_ascii()) {
            return Err(Error::Forbidden);
        }
        let name = snapshot.unwrap_or_default().as_bytes();
        let digest = hash(&[
            b"rsim.pilot.v2\0",
            &(action as u16).to_be_bytes(),
            &(name.len() as u16).to_be_bytes(),
            name,
            body,
        ]);
        Ok(Self {
            action,
            snapshot: snapshot.map(str::to_owned),
            digest,
            requirements,
        })
    }
    pub fn action(&self) -> QueryAction {
        self.action
    }
    pub fn snapshot(&self) -> Option<&str> {
        self.snapshot.as_deref()
    }

    pub fn resource(&self, lease: &Lease) -> [u8; 32] {
        hash(&[&self.digest, &lease.tuple().publication.digest.0])
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

pub(super) fn elapsed() -> Result<Duration> {
    clock_gettime_dynamic(DynamicClockId::Boottime)
        .map_err(lost)?
        .try_into()
        .map_err(lost)
}

#[derive(Clone, PartialEq, Eq)]
pub struct Identity {
    pub subject: [u8; 16],
    pub delegation: Option<[u8; 16]>,
    pub credential: Option<[u8; 16]>,
    pub scopes: Vec<String>,
    pub tables: Option<Vec<String>>,
    pub user_id: i64,
    pub name: String,
    pub source: crate::AuthSource,
    pub tiers: Vec<String>,
}

impl Identity {
    pub fn permits(&self, requirements: &Requirements) -> bool {
        requirements.allows(
            self.delegation.is_none(),
            |scope| self.has(scope),
            |table| self.allows(table),
        )
    }
    pub fn has(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
    pub fn allows(&self, table: &str) -> bool {
        self.tables
            .as_ref()
            .is_none_or(|t| t.iter().any(|s| s == table))
    }
}

async fn session(
    db: &Db,
    lease: &Lease,
    verifier: &[u8],
    action: u16,
    reservation: Option<OperationId>,
) -> Result<(Identity, bool, Duration)> {
    lease.check()?;
    if lease.service() != "rsim_api" || lease.key().purpose != Purpose::Store {
        return Err(Error::Authority);
    }
    let before = lease.tuple();
    let mut client = connect(db).await?;
    let (active, encoded) = read(&client, before).await?;
    if active != before {
        return Err(Error::Authority);
    }
    let tx = bounded(&mut client).await?;
    let started = elapsed()?;
    lease.check()?;
    let row = tx
        .query_opt(
            "SELECT * FROM public.principal_check($1::text::public.installation,
        $2,$3,$4,$5,$6,$7,$8,$9)",
            &[
                &encoded,
                &&lease.lease_id()[..],
                &&lease.instance().0[..],
                &&lease.boot().0[..],
                &&lease.key().id[..],
                &(lease.key().version as i64),
                &verifier,
                &i32::from(action),
                &reservation.as_ref().map(|id| &id.0[..]),
            ],
        )
        .await
        .map_err(lost)?;
    lease.check()?;
    tx.commit().await.map_err(lost)?;
    lease.check()?;
    let row = row.ok_or(Error::MissingIdentity)?;
    let subject = row
        .try_get::<_, &[u8]>(0)
        .map_err(lost)?
        .try_into()
        .map_err(lost)?;
    let duration: u64 = row
        .try_get::<_, i64>(2)
        .map_err(lost)?
        .try_into()
        .map_err(lost)?;
    let end = started
        .checked_add(Duration::from_micros(duration))
        .ok_or(Error::Authority)?;
    if elapsed()? >= end {
        return Err(Error::MissingIdentity);
    }
    let actor = Identity {
        subject,
        delegation: row
            .try_get::<_, Option<&[u8]>>(3)
            .map_err(lost)?
            .map(|s| s.try_into().map_err(lost))
            .transpose()?,
        credential: row
            .try_get::<_, Option<&[u8]>>(10)
            .map_err(lost)?
            .map(|s| s.try_into().map_err(lost))
            .transpose()?,
        scopes: row.try_get(4).map_err(lost)?,
        tables: row.try_get(5).map_err(lost)?,
        user_id: row.try_get(6).map_err(lost)?,
        name: row.try_get(7).map_err(lost)?,
        source: crate::AuthSource::parse(row.try_get(8).map_err(lost)?).ok_or(Error::Integrity)?,
        tiers: row.try_get(9).map_err(lost)?,
    };
    Ok((actor, row.try_get(1).map_err(lost)?, end))
}

#[must_use]
pub struct QueryPermit {
    db: Db,
    lease: Lease,
    identity: Identity,
    target: QueryTarget,
    receipt: audit::Receipt,
    verifier: Zeroizing<Vec<u8>>,
    expires: Duration,
}

async fn decide(
    db: &Db,
    lease: &Lease,
    credential: Option<&str>,
    target: Option<QueryTarget>,
) -> Result<QueryPermit> {
    let code = target.as_ref().map_or(122, |t| t.action() as u16);
    let digest = target
        .as_ref()
        .map_or_else(|| hash(&[b"unmapped"]), QueryTarget::digest);
    let verifier = Zeroizing::new(crate::secret_hash(credential.unwrap_or_default()));
    let (identity, valid, expires) = match session(db, lease, &verifier, code, None).await {
        Ok((user, ok, end)) => (Some(user), ok, end),
        Err(Error::MissingIdentity) => (None, false, Duration::ZERO),
        Err(e) => return Err(e),
    };
    let subject = identity.as_ref().map_or([0; 16], |u| u.subject);
    let allowed = credential.is_some()
        && identity
            .as_ref()
            .zip(target.as_ref())
            .is_some_and(|(user, t)| t.permits(user, valid));
    let denied = if subject == [0; 16] {
        Error::MissingIdentity
    } else {
        Error::Forbidden
    };
    let op = OperationId(random()?);
    let request = audit::Request::new(audit::Decision {
        operation: op,
        actor: audit::ActorId(subject),
        delegation: identity
            .as_ref()
            .and_then(|u| u.delegation)
            .map(audit::DelegationId),
        resource: Digest(hash(&[&digest, &lease.tuple().publication.digest.0])),
        action: code,
        permission: u16::from(allowed),
        reason: if allowed {
            target
                .as_ref()
                .and_then(QueryTarget::requirements)
                .and_then(|r| policy::audit_code(&r.operation))
                .unwrap_or_default()
        } else {
            denied.http_status()
        },
        outcomes: if allowed { 2 } else { 0 },
        key: None,
    })
    .map_err(audit_error)?;
    let mut client = connect(db).await?;
    lease.check()?;
    let receipt = audit::reserve_audit(&mut client, lease.tuple().installation, &request)
        .await
        .map_err(audit_error)?;
    if !allowed {
        return Err(denied);
    }
    let permit = QueryPermit {
        db: db.reopen(),
        lease: lease.clone(),
        identity: identity.ok_or(Error::MissingIdentity)?,
        target: target.ok_or(Error::Forbidden)?,
        receipt,
        verifier,
        expires,
    };
    if let Err(e) = permit.revalidate().await {
        permit.interrupt().await?;
        return Err(e);
    }
    Ok(permit)
}

pub async fn authorize_query(
    db: &Db,
    lease: &Lease,
    credential: Option<&str>,
    target: QueryTarget,
) -> Result<QueryPermit> {
    decide(db, lease, credential, Some(target)).await
}

pub async fn deny_request(db: &Db, lease: &Lease, credential: Option<&str>) -> Result<()> {
    decide(db, lease, credential, None)
        .await
        .and(Err(Error::Forbidden))
}

impl QueryPermit {
    pub fn lease(&self) -> &Lease {
        &self.lease
    }
    pub fn subject(&self) -> [u8; 16] {
        self.identity.subject
    }
    pub fn identity(&self) -> &Identity {
        &self.identity
    }
    pub fn graph(&self) -> Position {
        self.lease.tuple().publication
    }
    pub fn target(&self) -> &QueryTarget {
        &self.target
    }

    pub fn check(&self) -> Result<()> {
        self.lease.check()?;
        if elapsed()? >= self.expires {
            return Err(Error::MissingIdentity);
        }
        Ok(())
    }

    pub async fn revalidate(&self) -> Result<()> {
        self.check()?;
        let (actor, allowed, _) = session(
            &self.db,
            &self.lease,
            &self.verifier,
            self.target.action as u16,
            Some(self.receipt.reservation().ok_or(Error::Audit)?.operation()),
        )
        .await?;
        self.check()?;
        if actor != self.identity || !self.target.permits(&actor, allowed) {
            return Err(Error::Forbidden);
        }
        Ok(())
    }

    async fn record(&self, kind: Kind, reason: u16) -> Result<()> {
        let reservation = self.receipt.reservation().ok_or(Error::Audit)?;
        let mut client = connect(&self.db).await?;
        let tx = bounded(&mut client).await?;
        let outcome = audit::Outcome::new(kind, reason).map_err(audit_error)?;
        audit::finish_action(tx, reservation, &outcome)
            .await
            .map_err(audit_error)?;
        Ok(())
    }

    /// Claim the signed interactive approval before opening the source.
    pub async fn consume_configuration(&self) -> Result<()> {
        self.consume_proof(policy::Proof::Unmask).await
    }
    pub async fn consume_approval(&self) -> Result<()> {
        self.consume_proof(policy::Proof::Witness).await
    }
    async fn consume_proof(&self, proof: policy::Proof) -> Result<()> {
        self.check()?;
        if self.identity.delegation.is_some()
            || !self
                .target
                .requirements()
                .is_some_and(|r| r.policy.proof == proof && !r.mcp)
        {
            return Err(Error::Forbidden);
        }
        let lease = &self.lease;
        let mut client = connect(&self.db).await?;
        let (active, encoded) = read(&client, lease.tuple()).await?;
        if active != lease.tuple() {
            return Err(Error::Authority);
        }
        let tx = bounded(&mut client).await?;
        let reservation = self.receipt.reservation().ok_or(Error::Audit)?.operation();
        let claimed: bool = tx
            .query_one(
                if proof==policy::Proof::Unmask{
                    "SELECT public.consume_configuration($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8)"
                }else{
                    "SELECT public.consume_approval($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8)"
                },
                &[
                    &encoded,
                    &&lease.lease_id()[..],
                    &&lease.instance().0[..],
                    &&lease.boot().0[..],
                    &&lease.key().id[..],
                    &(lease.key().version as i64),
                    &&self.verifier[..],
                    &&reservation.0[..],
                ],
            )
            .await
            .map_err(lost)?
            .try_get(0)
            .map_err(lost)?;
        self.check()?;
        tx.commit().await.map_err(lost)?;
        if !claimed {
            return Err(Error::Forbidden);
        }
        self.check()
    }
    pub async fn interrupt(self) -> Result<()> {
        self.record(Kind::Interrupted, 0).await?;
        self.record(Kind::Failed, 0).await
    }

    pub async fn release(self, status: u16) -> Result<Release> {
        if let Err(e) = self.revalidate().await {
            self.interrupt().await?;
            return Err(e);
        }
        self.record(Kind::Release, status).await?;
        if let Err(e) = self.revalidate().await {
            self.record(Kind::Interrupted, 0).await?;
            return Err(e);
        }
        Ok(Release(Box::new(self)))
    }
}

// The releasing task owns the full authorization and connection state until
// the final write. Keep a single owner while moving it through TLS and batches.
#[must_use]
pub struct Release(Box<QueryPermit>);
impl Release {
    pub fn check(&self) -> Result<()> {
        self.0.check()
    }
    pub async fn revalidate(&self) -> Result<()> {
        self.0.revalidate().await
    }
    pub fn lease(&self) -> &Lease {
        self.0.lease()
    }
    pub async fn finish(self, handed_off: bool) -> Result<()> {
        self.0
            .record(
                if handed_off {
                    Kind::Completed
                } else {
                    Kind::Interrupted
                },
                0,
            )
            .await
    }
}
