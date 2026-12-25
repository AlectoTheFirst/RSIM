//! Durable decisions, completion capacity and signed audit delivery.
//! A committed event records an action. It cannot authorize output.
use crate::security::{Digest, InstallationId, OperationId};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tokio_postgres::{Client, Row, Transaction};

mod admission;
mod delivery;
#[cfg(target_os = "linux")]
mod relay;
#[cfg(target_os = "linux")]
mod retention;
#[cfg(target_os = "linux")]
pub use relay::{Relay, Socket};
#[cfg(target_os = "linux")]
pub use retention::Retention;
#[cfg(target_os = "linux")]
mod offline;
#[cfg(test)]
mod tests;

pub use admission::{Admission, Capacity, Charge, Permit, Pool};
pub use delivery::{Delivery, Receiver, Record};
#[cfg(target_os = "linux")]
pub use offline::{Checkpoint, Journal, JournalConfig, Namespace, OfflineEvent, Phase};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Limited,
    Invalid,
    Unavailable,
    Integrity,
    Unconfirmed,
    Exhausted,
    Stale,
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<tokio_postgres::Error> for Error {
    fn from(error: tokio_postgres::Error) -> Self {
        match error.code().map(|code| code.code()) {
            Some("23505" | "23514" | "23503") => Self::Integrity,
            Some("53000") => Self::Exhausted,
            Some("40001" | "55000") => Self::Stale,
            _ => Self::Unavailable,
        }
    }
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    Ok(bytes)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ActorId(pub [u8; 16]);
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DelegationId(pub [u8; 16]);

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Stream {
    Activity = 1,
    Denial = 2,
}
impl Stream {
    fn lane(self) -> &'static str {
        match self {
            Self::Activity => "activity",
            Self::Denial => "denial",
        }
    }
}

#[derive(Clone, Copy)]
pub struct KeyUse {
    pub purpose: u16,
    pub version: u64,
}

pub struct Decision {
    pub operation: OperationId,
    pub actor: ActorId,
    pub delegation: Option<DelegationId>,
    pub resource: Digest,
    pub action: u16,
    pub permission: u16,
    pub reason: u16,
    /// Zero records a denial. Each positive slot reserves one subsequent event.
    pub outcomes: u8,
    pub key: Option<KeyUse>,
}

/// Keep this request for an exact retry after an uncertain decision commit.
pub struct Request {
    decision: Decision,
    event: [u8; 16],
}

impl Request {
    pub fn new(decision: Decision) -> Result<Self> {
        if decision.outcomes > 64
            || decision.action == 0
            || decision.operation.0 == [0; 16]
            || decision
                .key
                .is_some_and(|k| k.purpose == 0 || k.version == 0 || k.version > i64::MAX as u64)
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            decision,
            event: random()?,
        })
    }

    async fn append(&self, tx: &Transaction<'_>, site: InstallationId) -> Result<Receipt> {
        let d = &self.decision;
        let allow = d.outcomes > 0;
        let decision = if allow { "allow" } else { "deny" };
        let delegation = d.delegation.as_ref().map(|v| v.0.as_slice());
        let params: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[
            &&site.0[..],
            &&d.operation.0[..],
            &&self.event[..],
            &&d.actor.0[..],
            &delegation,
            &&d.resource.0[..],
            &i32::from(d.action),
            &i32::from(d.permission),
            &decision,
            &i32::from(d.reason),
            &i32::from(d.outcomes),
        ];
        let row = if let Some(key) = d.key {
            let purpose = i32::from(key.purpose);
            let version = key.version as i64;
            let mut values = params.to_vec();
            values.push(&purpose);
            values.push(&version);
            tx.query_one(
                "SELECT reserve_key_audit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
                &values,
            )
            .await?
        } else {
            tx.query_one(
                "SELECT reserve_audit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
                params,
            )
            .await?
        };
        Ok(Receipt {
            position: position(&row)?,
            reservation: allow.then_some(Reservation {
                site,
                operation: d.operation,
            }),
        })
    }
}

pub struct Reservation {
    site: InstallationId,
    operation: OperationId,
}
impl Reservation {
    pub fn operation(&self) -> OperationId {
        self.operation
    }
    pub fn installation(&self) -> InstallationId {
        self.site
    }
}

pub struct Receipt {
    position: u64,
    reservation: Option<Reservation>,
}
impl Receipt {
    pub fn position(&self) -> u64 {
        self.position
    }
    pub fn reservation(&self) -> Option<&Reservation> {
        self.reservation.as_ref()
    }
}

fn position(row: &Row) -> Result<u64> {
    u64::try_from(row.try_get::<_, i64>(0)?)
        .ok()
        .filter(|v| *v > 0)
        .ok_or(Error::Integrity)
}

pub async fn reserve_audit(
    client: &mut Client,
    site: InstallationId,
    request: &Request,
) -> Result<Receipt> {
    let tx = client.transaction().await?;
    let receipt = request.append(&tx, site).await?;
    tx.commit().await.map_err(|_| Error::Unconfirmed)?;
    Ok(receipt)
}

/// All members wait for one commit. Lock the installation before the streams
/// for key decisions, then take the stream locks in a consistent order.
pub async fn reserve_group(
    client: &mut Client,
    site: InstallationId,
    requests: &[Request],
) -> Result<Vec<Receipt>> {
    if requests.is_empty() || requests.len() > 64 {
        return Err(Error::Invalid);
    }
    let mut order: Vec<_> = requests.iter().enumerate().collect();
    order.sort_by_key(|(_, r)| (r.decision.key.is_none(), r.decision.outcomes == 0));
    let tx = client.transaction().await?;
    let mut receipts = Vec::with_capacity(order.len());
    for (index, request) in order {
        receipts.push((index, request.append(&tx, site).await?));
    }
    tx.commit().await.map_err(|_| Error::Unconfirmed)?;
    receipts.sort_by_key(|(index, _)| *index);
    Ok(receipts.into_iter().map(|(_, r)| r).collect())
}

#[derive(Clone, Copy)]
pub enum Kind {
    Completed,
    Interrupted,
    Failed,
    Release,
    Intent,
    Unknown,
}
impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Interrupted => "interrupted",
            Self::Failed => "failed",
            Self::Release => "release",
            Self::Intent => "intent",
            Self::Unknown => "unknown",
        }
    }
}

pub struct Outcome {
    event: [u8; 16],
    kind: Kind,
    reason: u16,
}
impl Outcome {
    pub fn new(kind: Kind, reason: u16) -> Result<Self> {
        Ok(Self {
            event: random()?,
            kind,
            reason,
        })
    }
}

pub struct OutcomeReceipt {
    site: InstallationId,
    completed: bool,
    position: u64,
}
impl OutcomeReceipt {
    pub fn position(&self) -> u64 {
        self.position
    }
}

/// The supplied transaction contains any business mutation. Dropping it
/// before the commit leaves the decision outstanding for reconciliation.
pub async fn finish_action(
    tx: Transaction<'_>,
    reservation: &Reservation,
    outcome: &Outcome,
) -> Result<OutcomeReceipt> {
    let row = tx
        .query_one(
            "SELECT finish_once($1,$2,$3,$4,$5)",
            &[
                &&reservation.site.0[..],
                &&reservation.operation.0[..],
                &&outcome.event[..],
                &outcome.kind.name(),
                &i32::from(outcome.reason),
            ],
        )
        .await?;
    let pos = position(&row)?;
    tx.commit().await.map_err(|_| Error::Unconfirmed)?;
    Ok(OutcomeReceipt {
        site: reservation.site,
        completed: matches!(outcome.kind, Kind::Completed),
        position: pos,
    })
}

/// The supervisor supplies a fence before processing this list. An outbound
/// intent without a result requires remote reconciliation before any reissue.
pub struct Pending {
    site: InstallationId,
    pub operation: OperationId,
    pub remaining: u8,
    pub epoch: u64,
    pub revision: u64,
    pub has_intent: bool,
}

pub async fn pending(
    client: &Client,
    site: InstallationId,
    after: Option<OperationId>,
) -> Result<Vec<Pending>> {
    let resume = after.as_ref().map(|id| id.0.as_slice());
    client
        .query(
            "SELECT * FROM pending_audit($1,$2,256)",
            &[&&site.0[..], &resume],
        )
        .await?
        .iter()
        .map(|row| {
            Ok(Pending {
                site,
                operation: OperationId(fixed(row, "operation_id")?),
                remaining: u8::try_from(row.try_get::<_, i32>("remaining")?)
                    .map_err(|_| Error::Integrity)?,
                epoch: number(row, "epoch")?,
                revision: number(row, "authorization_revision")?,
                has_intent: row.try_get("has_intent")?,
            })
        })
        .collect()
}

fn fixed<const N: usize>(row: &Row, field: &str) -> Result<[u8; N]> {
    row.try_get::<_, &[u8]>(field)?
        .try_into()
        .map_err(|_| Error::Integrity)
}

fn number(row: &Row, field: &str) -> Result<u64> {
    u64::try_from(row.try_get::<_, i64>(field)?).map_err(|_| Error::Integrity)
}

/// Call only after the supervisor has fenced the earlier process.
/// An incomplete action is never dispatched from this path.
pub async fn mark_unknown(client: &Client, item: Pending) -> Result<u64> {
    let event = random::<16>()?;
    let row = client
        .query_one(
            "SELECT reconcile_incomplete($1,$2,$3,$4)",
            &[
                &&item.site.0[..],
                &&item.operation.0[..],
                &&event[..],
                &i32::from(item.remaining),
            ],
        )
        .await?;
    position(&row)
}

pub struct Progress {
    site: InstallationId,
    stream: Stream,
    pub tail: u64,
    pub acknowledged: u64,
    pub reserved: u64,
    pub reclaimed: u64,
    pub capacity: u64,
    pub last_confirmed_us: u64,
    pub observed_us: u64,
}

impl Progress {
    fn occupied(&self) -> Result<u64> {
        if self.reclaimed > self.acknowledged || self.acknowledged > self.tail || self.capacity == 0
        {
            return Err(Error::Integrity);
        }
        (self.tail - self.reclaimed)
            .checked_add(self.reserved)
            .filter(|n| *n <= self.capacity)
            .ok_or(Error::Integrity)
    }

    pub fn alert(&self) -> Result<bool> {
        Ok(self.occupied()? >= self.capacity - self.capacity / 5)
    }

    /// Check a fresh primary observation before each protected output.
    pub fn check(&self, require_offsite: bool) -> Result<()> {
        if self.occupied()? >= self.capacity {
            return Err(Error::Exhausted);
        }
        if self
            .observed_us
            .checked_sub(self.last_confirmed_us)
            .is_none_or(|age| age >= 3_600_000_000)
        {
            return Err(Error::Stale);
        }
        if require_offsite && self.acknowledged != self.tail {
            return Err(Error::Unconfirmed);
        }
        Ok(())
    }

    pub fn ready_after_replay(&self, proof: &OutcomeReceipt) -> Result<()> {
        self.check(true)?;
        if self.stream != Stream::Activity
            || self.site != proof.site
            || !proof.completed
            || self.alert()?
            || self.reserved != 0
            || proof.position > self.acknowledged
        {
            return Err(Error::Unconfirmed);
        }
        Ok(())
    }
}

pub async fn progress(client: &Client, site: InstallationId, stream: Stream) -> Result<Progress> {
    let row = client
        .query_one(
            "SELECT tail, acknowledged, reserved, reclaimed, capacity,
        (extract(epoch FROM last_confirmed)*1000000)::bigint AS confirmed,
        (extract(epoch FROM observed_at)*1000000)::bigint AS observed
        FROM audit_progress($1,$2)",
            &[&&site.0[..], &stream.lane()],
        )
        .await?;
    Ok(Progress {
        site,
        stream,
        tail: number(&row, "tail")?,
        acknowledged: number(&row, "acknowledged")?,
        reserved: number(&row, "reserved")?,
        reclaimed: number(&row, "reclaimed")?,
        capacity: number(&row, "capacity")?,
        last_confirmed_us: number(&row, "confirmed")?,
        observed_us: number(&row, "observed")?,
    })
}

pub async fn reclaim(
    client: &Client,
    site: InstallationId,
    stream: Stream,
    cursor: u64,
    limit: u16,
) -> Result<u64> {
    let expected = i64::try_from(cursor).map_err(|_| Error::Invalid)?;
    let row = client
        .query_one(
            "SELECT reclaim_audit($1,$2,$3,$4)",
            &[&&site.0[..], &stream.lane(), &expected, &i32::from(limit)],
        )
        .await?;
    u64::try_from(row.try_get::<_, i64>(0)?).map_err(|_| Error::Integrity)
}
