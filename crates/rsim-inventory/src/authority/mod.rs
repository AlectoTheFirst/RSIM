//! An independent authority serializes changes to one designated primary.
//! The journal and the signing root stay outside the database and store.

use crate::custody::{FileProvider, KeyRef, Mount, Purpose};
use crate::security::{
    AuthorityTuple, ChangeKind, Digest, Fault, InstallationId, InstanceId, OperationId, Position,
    Reconciliation, State, Transition,
};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use std::collections::{BTreeMap, VecDeque};

mod disk;
pub mod peer;
mod protocol;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::test_journal;
mod wire;

use disk::Disk;
pub use protocol::{
    Challenge, Control, ControlKeys, ControlReceipt, VerifiedAuthority, decode_initial,
    initial_record, serve, verify_receipt,
};
use wire::{Decode, Encode};
pub use wire::{read_frame, write_frame};

type Result<T> = std::result::Result<T, Fault>;

fn io<T>(_: T) -> Fault {
    Fault::Authority
}

fn hash(bytes: &[u8]) -> Digest {
    let mut value = [0; 32];
    value.copy_from_slice(digest(&SHA256, bytes).as_ref());
    Digest(value)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Namespace {
    Live,
    Recovery([u8; 16]),
}

impl Namespace {
    fn id(self) -> [u8; 16] {
        match self {
            Self::Live => [0; 16],
            Self::Recovery(id) => id,
        }
    }

    fn validate(self, t: AuthorityTuple) -> Result<()> {
        let state = match self {
            Self::Live => match t.state {
                State::Enrolling => !t.enrollment_closed,
                State::Empty | State::Serving => t.enrollment_closed,
                State::Blocked => true,
                _ => false,
            },
            Self::Recovery(id) => {
                id != [0; 16] && t.state == State::Recovery && t.enrollment_closed
            }
        };
        if !state
            || t.installation.0 == [0; 16]
            || t.primary.0 == [0; 16]
            || t.writer.0 == [0; 16]
            || t.recovery_epoch == 0
            || t.writer_epoch == 0
            || t.schema_version == 0
            || t.policy_version == 0
            || t.authorization.digest.0 == [0; 32]
            || t.publication.digest.0 == [0; 32]
            || [
                t.recovery_epoch,
                t.writer_epoch,
                t.authorization.revision,
                t.publication.revision,
                t.registry_revision,
                t.trust_revision,
                t.policy_version,
            ]
            .into_iter()
            .any(|n| n > i64::MAX as u64)
        {
            return Err(Fault::Integrity);
        }
        Ok(())
    }
}

fn verify_signed<'a>(public: &[u8; 32], domain: &[u8], signed: &'a [u8]) -> Result<&'a [u8]> {
    let (body, signature) = signed
        .split_at_checked(signed.len().checked_sub(64).ok_or(Fault::Integrity)?)
        .ok_or(Fault::Integrity)?;
    UnparsedPublicKey::new(&ED25519, public)
        .verify(&[domain, body].concat(), signature)
        .map_err(|_| Fault::Integrity)?;
    Ok(body)
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Event {
    Initial = 0,
    Prepare = 1,
    Finalize = 2,
    Cancel = 3,
    Emergency = 4,
}

struct Log {
    head: AuthorityTuple,
    pending: Option<Transition>,
    denials: VecDeque<Transition>,
    completed: BTreeMap<[u8; 16], (Transition, Event)>,
}

impl Log {
    fn new(head: AuthorityTuple) -> Self {
        Self {
            head,
            pending: None,
            denials: VecDeque::new(),
            completed: BTreeMap::new(),
        }
    }

    fn validate(&self, namespace: Namespace, event: Event, t: Transition) -> Result<()> {
        namespace.validate(t.predecessor)?;
        if t.kind == ChangeKind::ActivateReplacement {
            if !matches!(namespace, Namespace::Recovery(_)) {
                return Err(Fault::Forbidden);
            }
            Namespace::Live.validate(t.successor)?;
        } else {
            namespace.validate(t.successor)?;
        }
        if t.operation.0 == [0; 16]
            || t.change.0 == [0; 32]
            || t.predecessor != self.head
            || self.completed.contains_key(&t.operation.0)
            || t.reconcile(&t.successor, Some(&t), false) != Reconciliation::Finalize
        {
            return Err(Fault::Integrity);
        }
        let allowed = match event {
            Event::Initial => false,
            Event::Prepare => {
                self.pending.is_none()
                    && self.denials.front().is_none_or(|d| {
                        t.kind == ChangeKind::Denial
                            && d.operation == t.operation
                            && d.change == t.change
                    })
            }
            Event::Emergency => {
                t.kind == ChangeKind::Denial
                    && self
                        .pending
                        .is_none_or(|p| p.operation != t.operation || p == t)
                    && self.denials.iter().all(|d| d.operation != t.operation)
            }
            Event::Finalize => self.pending == Some(t),
            Event::Cancel => {
                self.pending == Some(t)
                    && t.reconcile(&self.head, None, true) == Reconciliation::CancelUnderFence
            }
        };
        if !allowed {
            return Err(Fault::Authority);
        }
        Ok(())
    }

    fn apply(&mut self, event: Event, t: Transition) {
        match event {
            Event::Initial => unreachable!("genesis has no transition"),
            Event::Prepare => self.pending = Some(t),
            Event::Emergency => self.denials.push_back(t),
            Event::Finalize | Event::Cancel => {
                self.pending = None;
                if event == Event::Finalize {
                    self.head = t.successor;
                    self.denials.retain(|d| d.operation != t.operation);
                }
                self.completed.insert(t.operation.0, (t, event));
            }
        }
    }
}

/// The operating system holds the writer lock for the lifetime of the journal.
pub struct Journal {
    changes: tokio::sync::watch::Sender<()>,
    disk: peer::Backing,
    log: Log,
}

impl Journal {
    /// Explicit provisioning only. An existing journal cannot be replaced.
    pub fn create(
        mount: Mount,
        provider: FileProvider,
        key: KeyRef,
        namespace: Namespace,
        initial: AuthorityTuple,
    ) -> Result<Self> {
        namespace.validate(initial)?;
        if initial.installation != key.installation {
            return Err(Fault::Authority);
        }
        let mut disk = Disk::access(mount, provider, key, namespace, true)?;
        disk.append(initial, Event::Initial, None)?;
        Ok(Self {
            disk: peer::Backing::local(disk),
            log: Log::new(initial),
            changes: tokio::sync::watch::channel(()).0,
        })
    }

    /// Replay every signed record and reject any inconsistent or incomplete tail.
    pub fn open(
        mount: Mount,
        provider: FileProvider,
        key: KeyRef,
        namespace: Namespace,
    ) -> Result<Self> {
        let mut disk = Disk::access(mount, provider, key, namespace, false)?;
        let log = disk.replay()?;
        Ok(Self {
            disk: peer::Backing::local(disk),
            log,
            changes: tokio::sync::watch::channel(()).0,
        })
    }

    pub(crate) fn changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.changes.subscribe()
    }

    fn evict_on_loss<T>(&self, result: Result<T>) -> Result<T> {
        result.inspect_err(|_| {
            self.changes.send_replace(());
        })
    }

    pub fn head(&self) -> AuthorityTuple {
        self.log.head
    }
    pub(crate) fn sign_access_review(
        &self,
        before: AuthorityTuple,
        body: Vec<u8>,
    ) -> Result<Vec<u8>> {
        if self.head() != before || self.pending().is_some() || body.len() > 12288 {
            return Err(Fault::Authority);
        }
        self.evict_on_loss(self.disk.sign(b"rsim.access.review.v1\0", body))
    }
    pub fn checkpoint(&self) -> Position {
        self.disk.position
    }
    pub fn pending(&self) -> Option<Transition> {
        self.log.pending
    }
    pub fn next_denial(&self) -> Option<Transition> {
        self.log.denials.front().copied()
    }

    fn record(&mut self, event: Event, t: Transition) -> Result<()> {
        self.log.validate(self.disk.namespace, event, t)?;
        // Evict old leases before a durable change, even if the append fails.
        self.changes.send_replace(());
        self.disk.append(self.log.head, event, Some(t))?;
        self.log.apply(event, t);
        Ok(())
    }

    pub fn prepare(&mut self, t: Transition) -> Result<()> {
        if matches!(
            t.kind,
            ChangeKind::Failover | ChangeKind::ActivateReplacement
        ) {
            return Err(Fault::Forbidden);
        }
        self.prepare_inner(t)
    }

    pub(crate) fn prepare_replacement(&mut self, t: Transition) -> Result<()> {
        if t.kind != ChangeKind::ActivateReplacement || !self.log.denials.is_empty() {
            return Err(Fault::Forbidden);
        }
        self.prepare_inner(t)
    }

    fn prepare_inner(&mut self, t: Transition) -> Result<()> {
        self.evict_on_loss(self.disk.check())?;
        if self.log.pending == Some(t) {
            if !self.log.denials.is_empty()
                && matches!(
                    t.kind,
                    ChangeKind::Grant
                        | ChangeKind::Publish
                        | ChangeKind::ReissueEnrollment
                        | ChangeKind::RecoveryBinding
                        | ChangeKind::DeviceTrust
                        | ChangeKind::WriterTransfer
                        | ChangeKind::ActivateReplacement
                )
            {
                return Err(Fault::Authority);
            }
            return Ok(());
        }
        self.record(Event::Prepare, t)
    }

    /// The supervisor attests that the old primary and writer have been
    /// fenced and the new site holds the exact acknowledged graph and history.
    fn prepare_primary_change(
        &mut self,
        t: Transition,
        supervisor: [u8; 32],
        approval: [u8; 64],
    ) -> Result<()> {
        if t.kind != ChangeKind::Failover
            || supervisor == self.disk.public
            || !self.log.denials.is_empty()
        {
            return Err(Fault::Forbidden);
        }
        let message = self.fence_message(t);
        UnparsedPublicKey::new(&ED25519, supervisor)
            .verify(&message, &approval)
            .map_err(|_| Fault::Forbidden)?;
        self.prepare_inner(t)
    }

    pub fn fence_message(&self, t: Transition) -> Vec<u8> {
        let mut out = Encode(b"rsim.authority.fence.v2\0".to_vec());
        out.record(46, 4);
        out.namespace(self.disk.namespace);
        out.position(self.checkpoint());
        out.transition(t);
        out.0
    }

    /// An independent denial suspends all issuance until the primary imports it.
    pub fn emergency_deny(&mut self, t: Transition) -> Result<()> {
        self.evict_on_loss(self.disk.check())?;
        if t.kind != ChangeKind::Denial {
            return Err(Fault::Forbidden);
        }
        if self.log.denials.contains(&t)
            || self.log.completed.get(&t.operation.0) == Some(&(t, Event::Finalize))
        {
            return Ok(());
        }
        self.record(Event::Emergency, t)
    }

    /// The coordinator reads the primary and its committed history after
    /// the transaction. Only the fencing supervisor can prove cancellation.
    pub fn reconcile(
        &mut self,
        t: Transition,
        primary: AuthorityTuple,
        history: Option<Transition>,
        fenced: bool,
    ) -> Result<Reconciliation> {
        self.evict_on_loss(self.disk.check())?;
        let decision = t.reconcile(&primary, history.as_ref(), fenced);
        if let Some((prior, event)) = self.log.completed.get(&t.operation.0) {
            if *prior != t
                || self.log.head != primary
                || !matches!(
                    (event, &decision),
                    (Event::Finalize, Reconciliation::Finalize)
                        | (Event::Cancel, Reconciliation::CancelUnderFence)
                )
            {
                return Err(Fault::Authority);
            }
            return Ok(decision);
        }
        if self.log.pending != Some(t) {
            return Err(Fault::Authority);
        }
        match decision {
            Reconciliation::Finalize => self.record(Event::Finalize, t)?,
            Reconciliation::CancelUnderFence => self.record(Event::Cancel, t)?,
            Reconciliation::CarryForward | Reconciliation::Isolate => (),
        }
        Ok(decision)
    }
}
