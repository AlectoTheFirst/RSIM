//! Single-use collector work. No retry may move an ambiguous dispatch back to queued.
use crate::{
    Db, custody,
    db::witness::{connect, read},
    lease::Lease,
    security::{AuthorityTuple, Digest, Fault, InstanceId, OperationId},
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

type Result<T> = std::result::Result<T, Fault>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Purpose {
    Collect,
    Schedule,
    ReplacePin,
    SiteImport,
}

impl Purpose {
    fn name(self) -> &'static str {
        match self {
            Self::Collect => "collect",
            Self::Schedule => "schedule",
            Self::ReplacePin => "replace_pin",
            Self::SiteImport => "site_import",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Job {
    pub id: OperationId,
    pub subject: InstanceId,
    pub delegation: Option<InstanceId>,
    pub purpose: Purpose,
    pub approval_revision: u64,
    pub target: Digest,
    pub idempotency: Digest,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    Completed,
    Failed,
    Unknown,
}

const CLAIMED: u8 = 1;
const WAITING: u8 = 2;
const STARTED: u8 = 3;
const STOPPED: u8 = 4;

/// A dropped or failed start remains closed. The durable job row is the
/// source for supervised reconciliation if a worker fails between commits.
pub struct Claim {
    job: Job,
    lease: Lease,
    phase: AtomicU8,
}

impl Claim {
    pub fn job(&self) -> Job {
        self.job
    }
    pub fn lease(&self) -> &Lease {
        &self.lease
    }
    pub fn tuple(&self) -> AuthorityTuple {
        self.lease.tuple()
    }
    pub fn check(&self) -> Result<()> {
        self.lease.check()?;
        if self.phase.load(Ordering::Acquire) != STARTED {
            return Err(Fault::Forbidden);
        }
        Ok(())
    }
    pub(crate) fn complete_import(&self) -> Result<()> {
        if self.job.purpose != Purpose::SiteImport {
            return Err(Fault::Forbidden);
        }
        self.move_from(STARTED, STOPPED)
    }
    fn move_from(&self, before: u8, next: u8) -> Result<()> {
        self.phase
            .compare_exchange(before, next, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| Fault::Forbidden)
    }
}

fn unavailable<T>(_: T) -> Fault {
    Fault::Authority
}

async fn step(db: &Db, lease: &Lease, job: Job, step: &str) -> Result<()> {
    let before = lease.tuple();
    let key = lease.key();
    if lease.service() != "rsim_collector"
        || key.purpose != custody::Purpose::Store
        || lease.instance() != before.writer
        || before.authorization.revision != job.approval_revision
        || job.delegation.is_some_and(|id| id.0 == [0; 16])
        || job.id.0 == [0; 16]
        || job.subject.0 == [0; 16]
        || job.target.0 == [0; 32]
        || job.idempotency.0 == [0; 32]
    {
        return Err(Fault::Forbidden);
    }
    let limit = lease.remaining()?.min(Duration::from_secs(5));
    let mut event = [0; 16];
    SystemRandom::new().fill(&mut event).map_err(unavailable)?;
    let transact = async {
        let mut client = connect(db).await?;
        let (actual, encoded) = read(&client, before).await?;
        if actual != before {
            return Err(Fault::Authority);
        }
        let tx = client.transaction().await.map_err(unavailable)?;
        tx.batch_execute(
            "SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1500ms';
            SET LOCAL transaction_timeout='2s'; SET LOCAL synchronous_commit=on",
        )
        .await
        .map_err(unavailable)?;
        lease.check()?;
        let row = tx
            .query_one(
                "SELECT public.collection_step($1::text::public.installation,
            $2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
                &[
                    &encoded,
                    &&lease.lease_id()[..],
                    &&lease.instance().0[..],
                    &&lease.boot().0[..],
                    &&key.id[..],
                    &(key.version as i64),
                    &&job.id.0[..],
                    &&job.subject.0[..],
                    &job.delegation.as_ref().map(|id| &id.0[..]),
                    &job.purpose.name(),
                    &&job.target.0[..],
                    &&job.idempotency.0[..],
                    &step,
                    &&event[..],
                ],
            )
            .await
            .map_err(|e| match e.code().map(|c| c.code()) {
                Some("42501" | "P0002") => Fault::Forbidden,
                Some("53000" | "55000") => Fault::Audit,
                _ => Fault::Authority,
            })?;
        if row.try_get::<_, i64>(0).map_err(unavailable)? <= 0 {
            return Err(Fault::Audit);
        }
        lease.check()?;
        tx.commit().await.map_err(unavailable)?;
        lease.record_commit();
        lease.check()
    };
    let result = tokio::select! {
        _=lease.cancelled()=>Err(Fault::Authority),
        r=tokio::time::timeout(limit,transact)=>r.unwrap_or(Err(Fault::Authority)),
    };
    if matches!(result, Err(Fault::Authority | Fault::Audit)) {
        lease.cancel();
    }
    result
}

pub async fn claim(db: &Db, lease: &Lease, job: Job) -> Result<Claim> {
    step(db, lease, job, "claimed").await?;
    Ok(Claim {
        job,
        lease: lease.clone(),
        phase: AtomicU8::new(CLAIMED),
    })
}

pub async fn start(db: &Db, claim: &Claim) -> Result<()> {
    claim.move_from(CLAIMED, WAITING)?;
    step(db, &claim.lease, claim.job, "in_flight").await?;
    claim.move_from(WAITING, STARTED)?;
    claim.check()
}

pub async fn finish(db: &Db, claim: &Claim, outcome: Outcome) -> Result<()> {
    claim.move_from(STARTED, STOPPED)?;
    step(
        db,
        &claim.lease,
        claim.job,
        match outcome {
            Outcome::Completed => "completed",
            Outcome::Failed => "failed",
            Outcome::Unknown => "unknown",
        },
    )
    .await
}
