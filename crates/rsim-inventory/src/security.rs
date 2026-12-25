//! Shared contracts for witnessed changes. A matching record alone grants no access.

use std::time::Duration;

pub mod primary;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InstallationId(pub [u8; 16]);
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OperationId(pub [u8; 16]);
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InstanceId(pub [u8; 16]);
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Digest(pub [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Uninitialized,
    Enrolling,
    Empty,
    Serving,
    Blocked,
    Recovery,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Install,
    Probe,
    Assets,
    Enroll,
    SignIn,
    Administer,
    ListSnapshots,
    ReadSnapshot,
    Collect,
    Backup,
    Maintenance,
    EmergencyDeny,
    Recover,
    Verify,
}

impl State {
    /// This check precedes authentication and the per-resource policy.
    pub fn admits(self, action: Action) -> bool {
        use Action::*;
        match self {
            Self::Uninitialized => action == Install,
            Self::Enrolling => matches!(action, Probe | Assets | Enroll),
            Self::Empty | Self::Serving => {
                matches!(
                    action,
                    Probe
                        | Assets
                        | SignIn
                        | Administer
                        | ListSnapshots
                        | Collect
                        | Backup
                        | EmergencyDeny
                        | Maintenance
                ) || (self == Self::Serving && action == ReadSnapshot)
            }
            Self::Blocked => matches!(action, Probe | EmergencyDeny | Maintenance),
            Self::Recovery => matches!(action, Recover | Verify),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub revision: u64,
    pub digest: Digest,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthorityTuple {
    pub installation: InstallationId,
    pub primary: InstanceId,
    pub writer: InstanceId,
    pub recovery_epoch: u64,
    pub writer_epoch: u64,
    pub state: State,
    pub enrollment_closed: bool,
    pub authorization: Position,
    pub publication: Position,
    pub registry_revision: u64,
    pub trust_revision: u64,
    pub schema_version: u32,
    pub policy_version: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Grant,
    Denial,
    CloseEnrollment,
    Publish,
    Failover,
    ReissueEnrollment,
    RecoveryBinding,
    DeviceTrust,
    WriterTransfer,
    ActivateReplacement,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    pub operation: OperationId,
    pub kind: ChangeKind,
    pub predecessor: AuthorityTuple,
    pub successor: AuthorityTuple,
    pub change: Digest,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reconciliation {
    Finalize,
    CancelUnderFence,
    CarryForward,
    Isolate,
}

impl Transition {
    /// Compare a durable prepare with a fresh primary row and its history.
    /// The caller must fence any transaction that might still commit.
    pub fn reconcile(
        &self,
        primary: &AuthorityTuple,
        history: Option<&Self>,
        fenced: bool,
    ) -> Reconciliation {
        use Reconciliation::*;
        let before = self.predecessor;
        let after = self.successor;
        let advances = |old: Position, new: Position| {
            old.revision.checked_add(1) == Some(new.revision) && old.digest != new.digest
        };
        let mut expected = before;
        match self.kind {
            ChangeKind::Failover => {
                if before.primary == after.primary
                    || before.writer == after.writer
                    || !before.enrollment_closed
                    || !matches!(before.state, State::Empty | State::Serving | State::Blocked)
                    || before.recovery_epoch.checked_add(1) != Some(after.recovery_epoch)
                    || before.writer_epoch.checked_add(1) != Some(after.writer_epoch)
                    || !advances(before.authorization, after.authorization)
                {
                    return Isolate;
                }
                expected.primary = after.primary;
                expected.writer = after.writer;
                expected.recovery_epoch = after.recovery_epoch;
                expected.writer_epoch = after.writer_epoch;
                expected.authorization = after.authorization;
            }
            ChangeKind::Publish => {
                if !matches!(before.state, State::Empty | State::Serving)
                    || !before.enrollment_closed
                    || !advances(before.publication, after.publication)
                {
                    return Isolate;
                }
                expected.publication = after.publication;
                if after.registry_revision == before.registry_revision {
                    expected.state = State::Serving;
                } else if before.registry_revision.checked_add(1) == Some(after.registry_revision) {
                    // A registry rotation preserves the lifecycle and the visible cycle.
                    expected.registry_revision = after.registry_revision;
                } else {
                    return Isolate;
                }
            }
            ChangeKind::ReissueEnrollment | ChangeKind::RecoveryBinding => {
                let allowed = match self.kind {
                    ChangeKind::ReissueEnrollment => {
                        before.state == State::Enrolling && !before.enrollment_closed
                    }
                    _ => before.state == State::Recovery && before.enrollment_closed,
                };
                if !allowed || !advances(before.authorization, after.authorization) {
                    return Isolate;
                }
                expected.authorization = after.authorization;
            }
            ChangeKind::ActivateReplacement => {
                if before.state != State::Recovery
                    || !before.enrollment_closed
                    || !matches!(after.state, State::Empty | State::Serving)
                    || !advances(before.authorization, after.authorization)
                {
                    return Isolate;
                }
                expected.state = after.state;
                expected.authorization = after.authorization;
            }
            ChangeKind::WriterTransfer => {
                if !matches!(before.state, State::Empty | State::Serving)
                    || !before.enrollment_closed
                    || !advances(before.authorization, after.authorization)
                    || before.writer_epoch.checked_add(1) != Some(after.writer_epoch)
                    || after.writer.0 == [0; 16]
                {
                    return Isolate;
                }
                expected.writer = after.writer;
                expected.writer_epoch = after.writer_epoch;
                expected.authorization = after.authorization;
            }
            ChangeKind::DeviceTrust => {
                if !matches!(before.state, State::Empty | State::Serving)
                    || !before.enrollment_closed
                    || !advances(before.authorization, after.authorization)
                    || before.trust_revision.checked_add(1) != Some(after.trust_revision)
                {
                    return Isolate;
                }
                expected.authorization = after.authorization;
                expected.trust_revision = after.trust_revision;
            }
            ChangeKind::Grant | ChangeKind::Denial | ChangeKind::CloseEnrollment => {
                if !advances(before.authorization, after.authorization) {
                    return Isolate;
                }
                expected.authorization = after.authorization;
                if self.kind == ChangeKind::CloseEnrollment {
                    if before.state != State::Enrolling || before.enrollment_closed {
                        return Isolate;
                    }
                    expected.state = State::Empty;
                    expected.enrollment_closed = true;
                } else if self.kind == ChangeKind::Grant
                    && (!matches!(before.state, State::Empty | State::Serving)
                        || !before.enrollment_closed)
                {
                    return Isolate;
                }
            }
        }
        if after != expected {
            return Isolate;
        }
        if *primary == after && history == Some(self) {
            return Finalize;
        }
        if *primary != before || history.is_some() || !fenced {
            return Isolate;
        }
        match self.kind {
            ChangeKind::Denial | ChangeKind::CloseEnrollment | ChangeKind::Failover => CarryForward,
            ChangeKind::Grant
            | ChangeKind::Publish
            | ChangeKind::ReissueEnrollment
            | ChangeKind::RecoveryBinding
            | ChangeKind::DeviceTrust
            | ChangeKind::WriterTransfer
            | ChangeKind::ActivateReplacement => CancelUnderFence,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    MissingIdentity,
    Forbidden,
    PrivateMiss,
    ReplacedSnapshot,
    Oversize,
    Limited,
    Authority,
    Integrity,
    Audit,
    ProviderUnavailable,
    MissingVersion,
}

impl Fault {
    pub fn http_status(self) -> u16 {
        match self {
            Self::MissingIdentity => 401,
            Self::Forbidden => 403,
            Self::PrivateMiss => 404,
            Self::ReplacedSnapshot => 410,
            Self::Oversize => 413,
            Self::Limited => 429,
            Self::Authority
            | Self::Integrity
            | Self::Audit
            | Self::ProviderUnavailable
            | Self::MissingVersion => 503,
        }
    }
}

pub const MAX_CHUNK_BYTES: usize = 64 * 1024;
pub const RENEW_AFTER: Duration = Duration::from_secs(30);
pub const LEASE_LIMIT: Duration = Duration::from_secs(60);

/// The start is the first primary check, before any provider or queue wait.
/// Both readings must come from the same suspend-aware clock and boot.
#[derive(Clone, Copy)]
pub struct CheckStart {
    pub boot: InstanceId,
    pub elapsed: Duration,
}

impl CheckStart {
    pub fn remaining(self, now: Self, earlier_deadline: Duration) -> Result<Duration, Fault> {
        if self.boot != now.boot || now.elapsed < self.elapsed {
            return Err(Fault::Authority);
        }
        self.elapsed
            .checked_add(LEASE_LIMIT)
            .map(|limit| limit.min(earlier_deadline))
            .and_then(|deadline| deadline.checked_sub(now.elapsed))
            .filter(|left| !left.is_zero())
            .ok_or(Fault::Authority)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn position(revision: u8) -> Position {
        Position {
            revision: revision.into(),
            digest: Digest([revision; 32]),
        }
    }

    fn prepare() -> Transition {
        let predecessor = AuthorityTuple {
            installation: InstallationId([1; 16]),
            primary: InstanceId([2; 16]),
            writer: InstanceId([3; 16]),
            recovery_epoch: 1,
            writer_epoch: 2,
            state: State::Serving,
            enrollment_closed: true,
            authorization: position(3),
            publication: position(7),
            registry_revision: 2,
            trust_revision: 1,
            schema_version: 1,
            policy_version: 1,
        };
        Transition {
            operation: OperationId([4; 16]),
            kind: ChangeKind::Denial,
            predecessor,
            successor: AuthorityTuple {
                authorization: position(4),
                ..predecessor
            },
            change: Digest([5; 32]),
        }
    }

    #[test]
    fn writer_transfer_demands_fresh_epoch_and_authorization() {
        use Reconciliation::*;
        let mut t = prepare();
        t.kind = ChangeKind::WriterTransfer;
        assert_eq!(t.reconcile(&t.successor, Some(&t), true), Isolate);
        t.successor.writer_epoch += 1;
        assert_eq!(t.reconcile(&t.successor, Some(&t), true), Finalize);
        t.successor.writer = InstanceId([9; 16]);
        assert_eq!(t.reconcile(&t.successor, Some(&t), true), Finalize);
        assert_eq!(t.reconcile(&t.predecessor, None, true), CancelUnderFence);
        t.successor.authorization = t.predecessor.authorization;
        assert_eq!(t.reconcile(&t.successor, Some(&t), true), Isolate);
    }

    #[test]
    fn only_a_matching_successor_and_history_can_finish() {
        use Reconciliation::*;
        let p = prepare();
        assert_eq!(p.reconcile(&p.successor, Some(&p), false), Finalize);
        assert_eq!(p.reconcile(&p.successor, None, true), Isolate);
        let other = Transition {
            operation: OperationId([6; 16]),
            ..p
        };
        assert_eq!(p.reconcile(&p.successor, Some(&other), true), Isolate);
        assert_eq!(p.reconcile(&p.predecessor, None, false), Isolate);
        assert_eq!(p.reconcile(&p.predecessor, None, true), CarryForward);
        let grant = Transition {
            kind: ChangeKind::Grant,
            ..p
        };
        assert_eq!(
            grant.reconcile(&p.predecessor, None, true),
            CancelUnderFence
        );
        let stale = AuthorityTuple {
            publication: position(6),
            ..p.predecessor
        };
        assert_eq!(p.reconcile(&stale, None, true), Isolate);
    }

    #[test]
    fn unrelated_changes_and_skipped_revisions_force_isolation() {
        let p = prepare();
        for successor in [
            AuthorityTuple {
                primary: InstanceId([9; 16]),
                ..p.successor
            },
            AuthorityTuple {
                authorization: position(5),
                ..p.successor
            },
            AuthorityTuple {
                writer_epoch: 3,
                ..p.successor
            },
            AuthorityTuple {
                enrollment_closed: false,
                ..p.successor
            },
            AuthorityTuple {
                state: State::Recovery,
                ..p.successor
            },
        ] {
            let other = Transition { successor, ..p };
            assert_eq!(
                other.reconcile(&successor, Some(&other), true),
                Reconciliation::Isolate
            );
        }
    }

    #[test]
    fn pending_closure_survives_a_restart_and_first_publication_enters_service() {
        let p = prepare();
        let closure = Transition {
            kind: ChangeKind::CloseEnrollment,
            predecessor: AuthorityTuple {
                state: State::Enrolling,
                enrollment_closed: false,
                ..p.predecessor
            },
            successor: AuthorityTuple {
                state: State::Empty,
                ..p.successor
            },
            ..p
        };
        assert_eq!(
            closure.reconcile(&closure.predecessor, None, true),
            Reconciliation::CarryForward
        );
        assert_eq!(
            closure.reconcile(&closure.successor, Some(&closure), false),
            Reconciliation::Finalize
        );
        let publish = Transition {
            operation: OperationId([8; 16]),
            kind: ChangeKind::Publish,
            predecessor: closure.successor,
            successor: AuthorityTuple {
                publication: position(8),
                ..p.successor
            },
            change: Digest([9; 32]),
        };
        assert_eq!(
            publish.reconcile(&publish.successor, Some(&publish), false),
            Reconciliation::Finalize
        );
    }

    #[test]
    fn new_credentials_only_advance_their_own_lifecycle() {
        let p = prepare();
        for (kind, state) in [
            (ChangeKind::ReissueEnrollment, State::Enrolling),
            (ChangeKind::RecoveryBinding, State::Recovery),
        ] {
            for scope in [State::Enrolling, State::Recovery, State::Serving] {
                let predecessor = AuthorityTuple {
                    state: scope,
                    enrollment_closed: scope != State::Enrolling,
                    ..p.predecessor
                };
                let successor = AuthorityTuple {
                    authorization: p.successor.authorization,
                    ..predecessor
                };
                let t = Transition {
                    kind,
                    predecessor,
                    successor,
                    ..p
                };
                assert_eq!(
                    t.reconcile(&successor, Some(&t), false),
                    if scope == state {
                        Reconciliation::Finalize
                    } else {
                        Reconciliation::Isolate
                    }
                );
            }
        }
    }

    #[test]
    fn enrollment_and_recovery_cannot_serve_ordinary_requests() {
        for state in [
            State::Uninitialized,
            State::Enrolling,
            State::Blocked,
            State::Recovery,
        ] {
            assert!(!state.admits(Action::ReadSnapshot));
            assert!(!state.admits(Action::Collect));
        }
        assert!(State::Enrolling.admits(Action::Enroll));
        assert!(!State::Empty.admits(Action::Enroll));
        assert!(State::Empty.admits(Action::ListSnapshots));
        assert!(!State::Empty.admits(Action::ReadSnapshot));
        assert!(State::Recovery.admits(Action::Verify));
        assert!(!State::Serving.admits(Action::Verify));
        assert!(State::Serving.admits(Action::ReadSnapshot));
    }

    #[test]
    fn waits_consume_the_original_deadline() {
        let at = |s| CheckStart {
            boot: InstanceId([1; 16]),
            elapsed: Duration::from_secs(s),
        };
        let start = at(10);
        assert_eq!(
            start.remaining(at(69), Duration::MAX),
            Ok(Duration::from_secs(1))
        );
        for now in [
            at(9),
            at(70),
            CheckStart {
                boot: InstanceId([2; 16]),
                ..at(11)
            },
        ] {
            assert_eq!(start.remaining(now, Duration::MAX), Err(Fault::Authority));
        }
        assert_eq!(
            start.remaining(at(14), Duration::from_secs(14)),
            Err(Fault::Authority)
        );
    }
}
