use super::*;
use crate::custody::{Binding, Error, KeyMaterial, Purpose};
use crate::security::{Digest, InstallationId, LEASE_LIMIT, Position, State};

fn scope() -> Fence {
    let installation = InstallationId([1; 16]);
    let instance = InstanceId([4; 16]);
    let tuple = AuthorityTuple {
        installation,
        primary: InstanceId([2; 16]),
        writer: InstanceId([3; 16]),
        recovery_epoch: 1,
        writer_epoch: 1,
        state: State::Serving,
        enrollment_closed: true,
        authorization: Position {
            revision: 1,
            digest: Digest([5; 32]),
        },
        publication: Position {
            revision: 3,
            digest: Digest([6; 32]),
        },
        registry_revision: 1,
        trust_revision: 1,
        schema_version: 1,
        policy_version: 1,
    };
    let request = Request {
        service: "rsim_api",
        instance,
        boot: InstanceId([7; 16]),
        key: KeyRef {
            installation,
            purpose: Purpose::Store,
            recipient: instance,
            id: [8; 32],
            version: 1,
        },
        max_age: LEASE_LIMIT,
    };
    Fence {
        request,
        tuple,
        lease_id: [9; 16],
        publication: None,
        started_at: Duration::ZERO,
        deadline: LEASE_LIMIT,
    }
}

#[derive(Default)]
struct Fixture {
    seconds: AtomicU64,
    pause: AtomicBool,
    lost: AtomicBool,
    fenced: AtomicU64,
}

impl Fixture {
    fn at(&self, seconds: u64) {
        self.seconds.store(seconds, Ordering::SeqCst);
    }

    fn issue(self: &Arc<Self>, scope: Fence, journal: &watch::Sender<()>) -> Result<Lease> {
        let clock = self.clone();
        Lease::arm(
            scope,
            Arc::new(move || Ok(Duration::from_secs(clock.seconds.load(Ordering::SeqCst)))),
            self.clone(),
            self.clone(),
            journal.subscribe(),
        )
    }
}

impl Provider for Fixture {
    fn validate(&self, _: KeyRef) -> std::result::Result<(), Error> {
        Err(Error::Denied)
    }
    fn wrap(&self, _: KeyRef, _: Binding, _: &KeyMaterial) -> std::result::Result<Vec<u8>, Error> {
        Err(Error::Denied)
    }
    fn unwrap(&self, _: KeyRef, _: Binding, _: &[u8]) -> std::result::Result<KeyMaterial, Error> {
        Err(Error::Denied)
    }
}

impl Watchdog for Fixture {
    fn arm(&self, fence: Fence) -> Result<()> {
        self.check(fence)
    }
    fn check(&self, _: Fence) -> Result<()> {
        if self.lost.load(Ordering::SeqCst) {
            return Err(Fault::Authority);
        }
        if self.pause.load(Ordering::SeqCst) {
            self.at(61);
        }
        Ok(())
    }
    fn fence(&self, _: Fence) {
        self.fenced.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn rejects_mismatched_scopes_before_authority_or_key_use() {
    let Fence { tuple, request, .. } = scope();
    request.validate(tuple).unwrap();
    for req in [
        Request {
            service: "rsim_backup",
            ..request
        },
        Request {
            instance: InstanceId([12; 16]),
            ..request
        },
        Request {
            key: KeyRef {
                installation: InstallationId([12; 16]),
                ..request.key
            },
            ..request
        },
        Request {
            key: KeyRef {
                purpose: Purpose::Device,
                ..request.key
            },
            ..request
        },
        Request {
            key: KeyRef {
                purpose: Purpose::Recovery,
                ..request.key
            },
            ..request
        },
        Request {
            key: KeyRef {
                version: u64::MAX,
                ..request.key
            },
            ..request
        },
        Request {
            max_age: LEASE_LIMIT + Duration::from_nanos(1),
            ..request
        },
        Request {
            max_age: Duration::ZERO,
            ..request
        },
    ] {
        assert!(req.validate(tuple).is_err());
    }
    for state in [State::Recovery, State::Blocked, State::Enrolling] {
        assert!(request.validate(AuthorityTuple { state, ..tuple }).is_err());
    }
}

#[test]
fn deadline_includes_issuer_waits_and_suspend_during_a_check() {
    let journal = watch::channel(()).0;
    let host = Arc::new(Fixture::default());
    host.at(29);
    let lease = host.issue(scope(), &journal).unwrap();
    assert_eq!(lease.renewal_due(), Ok(false));
    host.at(30);
    assert_eq!(lease.renewal_due(), Ok(true));
    host.at(59);
    assert_eq!(lease.remaining(), Ok(Duration::from_secs(1)));
    host.pause.store(true, Ordering::SeqCst);
    assert_eq!(lease.check(), Err(Fault::Authority));
    assert_eq!(lease.report().handoffs, 0);
    assert_eq!(lease.report().commits, 0);
    assert_eq!(host.fenced.load(Ordering::SeqCst), 1);
}

#[test]
fn clock_regression_expiry_and_watchdog_loss_are_permanent() {
    let journal = watch::channel(()).0;
    for (after, lost) in [(12, false), (60, false), (27, true)] {
        let host = Arc::new(Fixture::default());
        let lease = host.issue(scope(), &journal).unwrap();
        host.at(25);
        lease.check().unwrap();
        host.at(after);
        host.lost.store(lost, Ordering::SeqCst);
        assert!(lease.check().is_err());
        host.at(28);
        host.lost.store(false, Ordering::SeqCst);
        assert!(lease.clone().check().is_err());
        drop(lease);
        assert_eq!(host.fenced.load(Ordering::SeqCst), 1);
    }
    let host = Arc::new(Fixture::default());
    host.lost.store(true, Ordering::SeqCst);
    assert!(host.issue(scope(), &journal).is_err());
    assert_eq!(host.fenced.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn journal_loss_changes_and_explicit_cancellation_wake_waiters() {
    for case in 0..3 {
        let host = Arc::new(Fixture::default());
        let journal = watch::channel(()).0;
        let lease = host.issue(scope(), &journal).unwrap();
        let held = lease.clone();
        let waiting = tokio::spawn(async move { held.cancelled().await });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        match case {
            0 => journal.send_replace(()),
            1 => drop(journal),
            _ => lease.cancel(),
        }
        tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lease.check(), Err(Fault::Authority));
        assert_eq!(host.fenced.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn failed_and_abandoned_renewals_stop_all_clones() {
    let host = Arc::new(Fixture::default());
    let journal = watch::channel(()).0;
    for case in 0..3 {
        let lease = host.issue(scope(), &journal).unwrap();
        let held = lease.clone();
        match case {
            0 => drop(lease.replace(std::future::pending())),
            1 => {
                let mut pending = Box::pin(lease.replace(std::future::pending()));
                tokio::select! {
                    biased;
                    _ = &mut pending => panic!("renewal finished early"),
                    _ = tokio::task::yield_now() => {}
                }
                drop(pending);
            }
            _ => {
                let result = lease
                    .replace(async { Err(Fault::ProviderUnavailable) })
                    .await;
                assert!(matches!(result, Err(Fault::ProviderUnavailable)));
            }
        }
        assert!(held.check().is_err());
    }
}

#[tokio::test]
async fn replacement_does_not_extend_queued_work() {
    let host = Arc::new(Fixture::default());
    let journal = watch::channel(()).0;
    let lease = host.issue(scope(), &journal).unwrap();
    let queued = lease.clone();
    host.at(30);
    let next = Fence {
        lease_id: [10; 16],
        started_at: RENEW_AFTER,
        deadline: RENEW_AFTER + LEASE_LIMIT,
        ..scope()
    };
    let replacement = lease
        .replace(async { host.issue(next, &journal) })
        .await
        .unwrap();
    assert!(queued.check().is_err());
    assert_eq!(replacement.remaining(), Ok(LEASE_LIMIT));
    assert_eq!(host.fenced.load(Ordering::SeqCst), 1);
    drop(replacement);
    assert_eq!(host.fenced.load(Ordering::SeqCst), 2);
}

#[test]
fn only_accepted_bytes_and_acknowledged_commits_count() {
    let host = Arc::new(Fixture::default());
    let journal = watch::channel(()).0;
    let lease = host.issue(scope(), &journal).unwrap();
    lease.check().unwrap();
    lease.record_handoff(0);
    assert_eq!(lease.report(), Report::default());
    host.at(12);
    lease.record_commit();
    host.at(14);
    lease.clone().record_handoff(25);
    host.at(60);
    assert_eq!(
        lease.report(),
        Report {
            handoffs: 1,
            bytes: 25,
            commits: 1,
            last_commit: Some(Duration::from_secs(12)),
            last_handoff: Some(Duration::from_secs(14)),
            cancelled: true,
        }
    );
}

fn writer(service: &'static str) -> (Fence, Transition) {
    use crate::security::{ChangeKind, OperationId};
    let mut store = scope();
    store.request.service = service;
    store.tuple.writer = store.request.instance;
    let before = store.tuple;
    let transition = Transition {
        operation: OperationId([20; 16]),
        kind: ChangeKind::Publish,
        predecessor: before,
        successor: AuthorityTuple {
            publication: Position {
                revision: before.publication.revision + 1,
                digest: Digest([21; 32]),
            },
            registry_revision: before.registry_revision + u64::from(service == "rsim_rotation"),
            ..before
        },
        change: Digest([22; 32]),
    };
    (store, transition)
}

fn signer(mut scope: Fence, purpose: Purpose) -> Fence {
    scope.request.key.purpose = purpose;
    scope.request.key.id = [purpose as u8; 32];
    scope.lease_id = [purpose as u8; 16];
    scope
}

#[test]
fn committing_requires_separate_matching_signing_grants() {
    let host = Arc::new(Fixture::default());
    let journal = watch::channel(()).0;
    for service in ["rsim_collector", "rsim_rotation"] {
        let (scope, transition) = writer(service);
        let store = host.issue(scope, &journal).unwrap();
        let signing = signer(scope, Purpose::PublicationSignature);
        signing.request.validate(signing.tuple).unwrap();
        let publisher = host.issue(signing, &journal).unwrap();
        let registry = signer(scope, Purpose::RegistrySignature);
        let registrar = host.issue(registry, &journal).unwrap();
        let mut wrong_boot = signing;
        wrong_boot.request.boot = InstanceId([24; 16]);
        let stale = host.issue(wrong_boot, &journal).unwrap();
        assert!(store.publication_permits(transition, &[]).is_err());
        assert!(store.publication_permits(transition, &[&stale]).is_err());
        assert!(
            store
                .publication_permits(transition, &[&publisher, &publisher])
                .is_err()
        );
        let both = [&publisher, &registrar];
        if service == "rsim_rotation" {
            registry.request.validate(registry.tuple).unwrap();
            assert!(
                store
                    .publication_permits(transition, &[&publisher])
                    .is_err()
            );
            assert!(
                store
                    .publication_permits(transition, &[&stale, &registrar])
                    .is_err()
            );
            assert!(store.publication_permits(transition, &both).is_ok());
        } else {
            assert!(registry.request.validate(registry.tuple).is_err());
            assert!(store.publication_permits(transition, &both).is_err());
            assert!(store.publication_permits(transition, &[&publisher]).is_ok());
        }
    }
}

#[test]
fn commit_permits_observe_expiry_cancellation_and_the_independent_watchdog() {
    let (scope, transition) = writer("rsim_collector");
    for failure in 0..3 {
        let journal = watch::channel(()).0;
        let host = Arc::new(Fixture::default());
        let store = host.issue(scope, &journal).unwrap();
        let mut signing = signer(scope, Purpose::PublicationSignature);
        signing.deadline = Duration::from_secs(3);
        let publisher = host.issue(signing, &journal).unwrap();
        let guards = store
            .publication_permits(transition, &[&publisher])
            .unwrap();
        journal.send_replace(());
        assert!(store.check().is_err());
        assert!(publisher.check().is_err());
        host.at(2);
        assert!(guards.iter().all(|permit| permit.check().is_ok()));
        match failure {
            0 => host.at(3),
            1 => publisher.cancel(),
            _ => host.lost.store(true, Ordering::SeqCst),
        }
        assert!(guards.iter().any(|permit| permit.check().is_err()));
        drop(guards);
        assert_eq!(host.fenced.load(Ordering::SeqCst), 4);
    }
}

#[test]
fn emergency_denial_after_prepare_stops_the_pending_commit() {
    use crate::security::{ChangeKind, OperationId};
    let (writer, change) = writer("rsim_collector");
    let (_files, mut journal) = crate::authority::test_journal(change.predecessor);
    let host = Arc::new(Fixture::default());
    let issue = |scope| {
        Lease::arm(
            scope,
            Arc::new(|| Ok(Duration::ZERO)),
            host.clone(),
            host.clone(),
            journal.changes(),
        )
        .unwrap()
    };
    let data = issue(writer);
    let publisher = issue(signer(writer, Purpose::PublicationSignature));
    let guard = data
        .prepare_publication(&mut journal, change, &[&publisher])
        .unwrap();
    assert!(data.check().is_err());
    assert!(publisher.check().is_err());
    guard.check(&journal).unwrap();
    let denial = Transition {
        operation: OperationId([30; 16]),
        kind: ChangeKind::Denial,
        predecessor: change.predecessor,
        successor: AuthorityTuple {
            authorization: Position {
                revision: change.predecessor.authorization.revision + 1,
                digest: Digest([31; 32]),
            },
            ..change.predecessor
        },
        change: Digest([32; 32]),
    };
    journal.emergency_deny(denial).unwrap();
    assert!(journal.pending() == Some(change));
    assert!(journal.next_denial() == Some(denial));
    assert_eq!(guard.check(&journal), Err(Fault::Authority));
}
