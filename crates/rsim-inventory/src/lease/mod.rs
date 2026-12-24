//! A lease grants one service instance a specific key version. All clones
//! expire together. Only the issuing authority can replace a lease.

use crate::Db;
use crate::authority::Journal;
use crate::custody::{KeyRef, Provider};
use crate::security::{
    AuthorityTuple, CheckStart, Fault, InstanceId, MAX_CHUNK_BYTES, RENEW_AFTER, Transition,
};
use rustix::time::{DynamicClockId, clock_gettime_dynamic};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, watch};

mod guard;
mod issue;
pub use issue::acquire_lease;
#[cfg(test)]
mod tests;

type Result<T> = std::result::Result<T, Fault>;
type Clock = Arc<dyn Fn() -> Result<Duration> + Send + Sync>;

fn unavailable<T>(_: T) -> Fault {
    Fault::Authority
}

fn boottime() -> Result<Duration> {
    clock_gettime_dynamic(DynamicClockId::Boottime)
        .map_err(unavailable)?
        .try_into()
        .map_err(unavailable)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub service: &'static str,
    pub instance: InstanceId,
    pub boot: InstanceId,
    pub key: KeyRef,
    pub max_age: Duration,
}

/// Absolute times use Linux CLOCK_BOOTTIME on the holder's boot.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Fence {
    pub request: Request,
    pub tuple: AuthorityTuple,
    pub lease_id: [u8; 16],
    /// The supervisor fences each publication operation independently of the ordinary lease.
    pub publication: Option<Transition>,
    pub started_at: Duration,
    pub deadline: Duration,
}

/// The supervisor must be able to stop the holder and its egress even if the
/// holder never runs another instruction before expiry. All methods use local,
/// nonblocking state. Missing confirmation, a different boot or uncertainty
/// about the clock must fail closed. There is no default implementation.
pub trait Watchdog: Send + Sync {
    fn arm(&self, fence: Fence) -> Result<()>;
    fn check(&self, fence: Fence) -> Result<()>;
    /// Also called after a partial or failed arm.
    fn fence(&self, fence: Fence);
}

/// Timestamps are observations on the holder's boot, independent of receipt
/// by a client. A commit acknowledgement bounds the time of the commit.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Report {
    pub handoffs: u64,
    pub bytes: u64,
    pub last_handoff: Option<Duration>,
    pub commits: u64,
    pub last_commit: Option<Duration>,
    pub cancelled: bool,
}

#[must_use]
pub(crate) struct CommitGuard {
    permits: Vec<guard::Permit>,
    transition: Transition,
    changes: watch::Receiver<()>,
    failed: AtomicBool,
}

struct Inner {
    scope: Fence,
    clock: Clock,
    latest_ns: AtomicU64,
    provider: Arc<dyn Provider>,
    watchdog: Arc<dyn Watchdog>,
    changes: watch::Receiver<()>,
    cancelled: AtomicBool,
    revoked: AtomicBool,
    renewing: AtomicBool,
    wake: Notify,
    report: Mutex<Report>,
}

impl Inner {
    fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            self.watchdog.fence(self.scope);
            self.wake.notify_waiters();
        }
    }

    fn elapsed(&self) -> Result<Duration> {
        // Compare with the last sample completed before this one started.
        // Concurrent samples may complete in either order.
        let prior = self.latest_ns.load(Ordering::Acquire);
        let now = (self.clock)()?;
        let ns = u64::try_from(now.as_nanos()).map_err(unavailable)?;
        if ns < prior {
            return Err(Fault::Authority);
        }
        self.latest_ns.fetch_max(ns, Ordering::AcqRel);
        Ok(now)
    }

    fn remaining(&self) -> Result<Duration> {
        if self.cancelled.load(Ordering::Acquire) || self.changes.has_changed().unwrap_or(true) {
            return Err(Fault::Authority);
        }
        let start = CheckStart {
            boot: self.scope.request.boot,
            elapsed: self.scope.started_at,
        };
        start.remaining(
            CheckStart {
                elapsed: self.elapsed()?,
                ..start
            },
            self.scope.deadline,
        )
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[derive(Clone)]
#[must_use]
pub struct Lease(Arc<Inner>);

impl Lease {
    fn arm(
        scope: Fence,
        clock: Clock,
        provider: Arc<dyn Provider>,
        watchdog: Arc<dyn Watchdog>,
        changes: watch::Receiver<()>,
    ) -> Result<Self> {
        let lease = Self(Arc::new(Inner {
            scope,
            clock,
            latest_ns: AtomicU64::new(
                scope
                    .started_at
                    .as_nanos()
                    .try_into()
                    .map_err(unavailable)?,
            ),
            provider,
            watchdog,
            changes,
            cancelled: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
            renewing: AtomicBool::new(false),
            wake: Notify::new(),
            report: Mutex::default(),
        }));
        lease.0.remaining()?;
        lease.0.watchdog.arm(scope)?;
        lease.check()?;
        Ok(lease)
    }

    pub fn lease_id(&self) -> [u8; 16] {
        self.0.scope.lease_id
    }

    pub fn instance(&self) -> InstanceId {
        self.0.scope.request.instance
    }

    pub fn boot(&self) -> InstanceId {
        self.0.scope.request.boot
    }

    pub fn tuple(&self) -> AuthorityTuple {
        self.0.scope.tuple
    }

    pub fn key(&self) -> KeyRef {
        self.0.scope.request.key
    }

    /// Resolve only the key version assigned to this lease.
    pub fn verification_key(&self) -> Result<[u8; 32]> {
        self.check()?;
        let key = self
            .0
            .provider
            .verification_key(self.key())
            .map_err(|_| Fault::Integrity);
        self.check()?;
        key.inspect_err(|_| self.cancel())
    }

    pub fn service(&self) -> &'static str {
        self.0.scope.request.service
    }

    pub fn cancel(&self) {
        self.0.revoked.store(true, Ordering::Release);
        self.0.cancel();
    }

    pub fn remaining(&self) -> Result<Duration> {
        self.0
            .remaining()
            .and_then(|_| self.0.watchdog.check(self.0.scope))
            .and_then(|_| self.0.remaining())
            .inspect_err(|_| {
                if self.0.changes.has_changed().unwrap_or(true) {
                    self.0.cancel();
                } else {
                    self.cancel();
                }
            })
    }

    pub fn check(&self) -> Result<()> {
        self.remaining().map(|_| ())
    }

    /// The timer only wakes waiters. All decisions use the suspend-aware clock.
    pub async fn cancelled(&self) {
        let mut changes = self.0.changes.clone();
        loop {
            let wake = self.0.wake.notified();
            let Ok(left) = self.remaining() else { return };
            tokio::select! {
                _ = wake => return,
                _ = changes.changed() => {
                    self.0.cancel();
                    return;
                }
                _ = tokio::time::sleep(left.min(Duration::from_millis(100))) => {}
            }
        }
    }

    pub fn renewal_due(&self) -> Result<bool> {
        let age = self.0.scope.request.max_age;
        Ok(self.remaining()? <= age - RENEW_AFTER.min(age / 2))
    }

    /// An abandoned renewal retires the old handle, including all its clones.
    /// Create the drop guard synchronously so even an unpolled future retires it.
    pub fn renew<'a>(
        &'a self,
        db: &'a Db,
        journal: &'a Journal,
    ) -> impl Future<Output = Result<Lease>> + 'a {
        self.replace(async move {
            if !self.0.changes.same_channel(&journal.changes()) {
                return Err(Fault::Authority);
            }
            acquire_lease(
                db,
                journal,
                self.0.provider.clone(),
                self.0.watchdog.clone(),
                self.0.scope.request,
            )
            .await
        })
    }

    fn replace(
        &self,
        next: impl Future<Output = Result<Lease>>,
    ) -> impl Future<Output = Result<Lease>> {
        struct Retire {
            old: Lease,
        }
        impl Drop for Retire {
            fn drop(&mut self) {
                self.old.cancel();
            }
        }
        let guard = Retire { old: self.clone() };
        async move {
            if guard.old.0.renewing.swap(true, Ordering::AcqRel) {
                return Err(Fault::Authority);
            }
            guard.old.check()?;
            let fresh = tokio::select! {
                _ = guard.old.cancelled() => return Err(Fault::Authority),
                lease = next => lease?,
            };
            guard.old.check()?;
            if fresh.tuple() != guard.old.tuple() || fresh.lease_id() == guard.old.lease_id() {
                return Err(Fault::Authority);
            }
            drop(guard);
            fresh.check()?;
            Ok(fresh)
        }
    }

    /// Count only bytes accepted by a successful nonblocking socket write.
    pub fn record_handoff(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.observe(|report, at| {
            report.handoffs = report.handoffs.saturating_add(1);
            report.bytes = report.bytes.saturating_add(bytes as u64);
            report.last_handoff = at;
        });
        if bytes > MAX_CHUNK_BYTES {
            self.cancel();
        }
    }

    /// Call after a durable commit acknowledgement. A failed or ambiguous
    /// mutation requires cancellation and reconciliation instead.
    pub fn record_commit(&self) {
        self.observe(|report, at| {
            report.commits = report.commits.saturating_add(1);
            report.last_commit = at;
        });
    }

    fn observe(&self, update: impl FnOnce(&mut Report, Option<Duration>)) {
        let at = self.0.elapsed().ok();
        update(
            &mut self.0.report.lock().unwrap_or_else(|e| e.into_inner()),
            at,
        );
        if at.is_none_or(|t| t >= self.0.scope.deadline) {
            self.cancel();
        }
    }

    pub fn report(&self) -> Report {
        let mut report = *self.0.report.lock().unwrap_or_else(|e| e.into_inner());
        report.cancelled = self.check().is_err();
        report
    }
}
