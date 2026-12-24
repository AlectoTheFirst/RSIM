//! Issue against a fresh connection. Only the short grant transaction locks
//! the installation. Provider work and watchdog setup happen before that lock.

use super::*;
use crate::authority::Namespace;
use crate::custody::{Error, Purpose};
use crate::db::witness::{connect, read};
use crate::security::{LEASE_LIMIT, State};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::time::SystemTime;
use tokio_postgres::Client;

impl Request {
    pub(super) fn validate(self, tuple: AuthorityTuple) -> Result<()> {
        use Purpose::*;
        let reader = matches!(
            self.key.purpose,
            Store | RegistryBootstrap | IndexBootstrap | ContentNaming
        );
        let allowed = match self.service {
            "rsim_api" => reader || self.key.purpose == Federation,
            "rsim_collector" => reader || matches!(self.key.purpose, Device | PublicationSignature),
            "rsim_rotation" => {
                reader || matches!(self.key.purpose, RegistrySignature | PublicationSignature)
            }
            "rsim_git" => self.key.purpose == Git,
            "rsim_webhook" => self.key.purpose == Webhook,
            "rsim_backup" => matches!(self.key.purpose, Backup | SetSignature),
            "rsim_audit" => self.key.purpose == Audit,
            _ => false,
        };
        if !allowed
            || self.key.recipient != self.instance
            || self.key.installation != tuple.installation
        {
            return Err(Fault::Forbidden);
        }
        if !matches!(tuple.state, State::Empty | State::Serving)
            || !tuple.enrollment_closed
            || self.key.id == [0; 32]
            || self.instance.0 == [0; 16]
            || self.boot.0 == [0; 16]
            || self.key.version == 0
            || self.key.version > i64::MAX as u64
            || self.max_age.is_zero()
            || self.max_age > LEASE_LIMIT
        {
            return Err(Fault::Authority);
        }
        Ok(())
    }
}

fn provider_fault(error: Error) -> Fault {
    match error {
        Error::Denied => Fault::Forbidden,
        Error::ProviderUnavailable => Fault::ProviderUnavailable,
        Error::MissingVersion => Fault::MissingVersion,
        Error::Integrity => Fault::Integrity,
    }
}

/// Keep database time separate from the holder's wall clock. Charge the
/// entire sampling round trip against both deadlines. PostgreSQL stores
/// timestamps in whole microseconds, so round the grant down.
struct Sample {
    sent: Duration,
    server: SystemTime,
    received: Duration,
}

impl Sample {
    async fn read(client: &Client) -> Result<Self> {
        let sent = boottime()?;
        let server = client
            .query_one("SELECT clock_timestamp()", &[])
            .await
            .map_err(unavailable)?
            .try_get(0)
            .map_err(unavailable)?;
        let received = boottime()?;
        if received < sent {
            return Err(Fault::Authority);
        }
        Ok(Self {
            sent,
            server,
            received,
        })
    }

    pub(super) fn bounds(
        &self,
        start: Duration,
        age: Duration,
    ) -> Result<(SystemTime, SystemTime, Duration)> {
        let spent = self
            .received
            .checked_sub(start)
            .and_then(|d| d.checked_add(Duration::from_micros(1)))
            .ok_or(Fault::Authority)?;
        let checked = self.server.checked_sub(spent).ok_or(Fault::Authority)?;
        let expires = checked.checked_add(age).ok_or(Fault::Authority)?;
        let left = expires.duration_since(self.server).map_err(unavailable)?;
        let deadline = self.sent.checked_add(left).ok_or(Fault::Authority)?;
        if self.sent < start || deadline <= self.received {
            return Err(Fault::Authority);
        }
        Ok((checked, expires, deadline))
    }

    fn consistent(&self, later: &Self) -> Result<()> {
        let delta = later
            .server
            .duration_since(self.server)
            .map_err(unavailable)?;
        let low = later
            .sent
            .checked_sub(self.received)
            .ok_or(Fault::Authority)?;
        let high = later
            .received
            .checked_sub(self.sent)
            .ok_or(Fault::Authority)?;
        let precision = Duration::from_micros(1);
        if delta < low.saturating_sub(precision) || delta > high.saturating_add(precision) {
            return Err(Fault::Authority);
        }
        Ok(())
    }
}

async fn grant(
    client: &mut Client,
    expected: &str,
    lease: &Lease,
    checked: SystemTime,
    expires: SystemTime,
) -> Result<()> {
    let scope = lease.0.scope;
    let req = scope.request;
    let tx = client.transaction().await.map_err(unavailable)?;
    tx.batch_execute(
        "SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1500ms';
         SET LOCAL transaction_timeout='2s'; SET LOCAL synchronous_commit=on",
    )
    .await
    .map_err(unavailable)?;
    lease.check()?;
    tx.query_one(
        "SELECT public.acquire_lease($1::text::public.installation,$2,$3::text::name,
                                     $4,$5,$6,$7,$8,$9,$10)",
        &[
            &expected,
            &&scope.lease_id[..],
            &req.service,
            &&req.instance.0[..],
            &&req.boot.0[..],
            &(req.key.purpose as i32),
            &&req.key.id[..],
            &(req.key.version as i64),
            &checked,
            &expires,
        ],
    )
    .await
    .map_err(unavailable)?;
    lease.check()?;
    tx.commit().await.map_err(unavailable)?;
    lease.check()
}

/// Only the authority runtime supplies the configured provider and supervisor.
/// Consumers receive the resulting handle. Late blocking work holds neither a
/// lease nor a connection and cannot release a result after cancellation.
pub async fn acquire_lease(
    db: &Db,
    journal: &Journal,
    provider: Arc<dyn Provider>,
    watchdog: Arc<dyn Watchdog>,
    request: Request,
) -> Result<Lease> {
    let expected = journal.head();
    request.validate(expected)?;
    let changes = journal.changes();
    let budget = request.max_age.min(Duration::from_secs(5));
    let started_at = boottime()?;
    let limit = started_at.checked_add(budget).ok_or(Fault::Authority)?;
    let check_time = || {
        let now = boottime()?;
        if now < started_at || now >= limit {
            return Err(Fault::Authority);
        }
        Ok(())
    };
    tokio::time::timeout(budget, async {
        let mut client = connect(db).await?;
        check_time()?;
        let (primary, encoded) = read(&client, expected).await?;
        check_time()?;
        let verified = journal.verify_authority(primary, request.instance, request.boot)?;
        if verified.namespace() != Namespace::Live
            || verified.tuple() != expected
            || verified.instance() != request.instance
            || verified.boot() != request.boot
        {
            return Err(Fault::Authority);
        }
        check_time()?;
        let validator = provider.clone();
        tokio::task::spawn_blocking(move || validator.validate(request.key))
            .await
            .map_err(|_| Fault::ProviderUnavailable)?
            .map_err(provider_fault)?;
        check_time()?;
        let sample = Sample::read(&client).await?;
        check_time()?;
        let (checked, expires, deadline) = sample.bounds(started_at, request.max_age)?;
        let mut lease_id = [0; 16];
        SystemRandom::new()
            .fill(&mut lease_id)
            .map_err(unavailable)?;
        let scope = Fence {
            request,
            tuple: primary,
            lease_id,
            publication: None,
            started_at,
            deadline,
        };
        let lease = Lease::arm(scope, Arc::new(boottime), provider, watchdog, changes)?;
        tokio::select! {
            _ = lease.cancelled() => return Err(Fault::Authority),
            result = async {
                if journal.is_remote() {
                    journal.remote_grant(scope, checked, expires)
                } else {
                    grant(&mut client, &encoded, &lease, checked, expires).await
                }
            } => result?,
        }
        let later = Sample::read(&client).await?;
        sample.consistent(&later)?;
        if later.server >= expires {
            return Err(Fault::Authority);
        }
        check_time()?;
        lease.check()?;
        Ok(lease)
    })
    .await
    .map_err(unavailable)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primary_time_is_charged_for_check_latency_and_uncertainty() {
        let start = Duration::from_secs(10);
        let sample = Sample {
            sent: start + Duration::from_secs(2),
            server: SystemTime::UNIX_EPOCH + Duration::from_secs(100),
            received: start + Duration::from_secs(3),
        };
        let (checked, expires, deadline) = sample.bounds(start, LEASE_LIMIT).unwrap();
        assert!(checked < sample.server - Duration::from_secs(3));
        assert_eq!(expires.duration_since(checked).unwrap(), LEASE_LIMIT);
        assert!(deadline < start + Duration::from_secs(59));
        assert!(sample.bounds(start, Duration::from_secs(4)).is_err());

        let mut later = Sample {
            sent: start + Duration::from_secs(4),
            server: sample.server + Duration::from_secs(2),
            received: start + Duration::from_secs(5),
        };
        sample.consistent(&later).unwrap();
        later.server = sample.server - Duration::from_secs(1);
        assert!(sample.consistent(&later).is_err());
        later.server = sample.server + Duration::from_secs(8);
        assert!(sample.consistent(&later).is_err());
    }
}
