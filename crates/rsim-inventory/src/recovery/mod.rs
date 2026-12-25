//! Offline recovery advances only on authenticated outcomes. The dedicated
//! journal is independent of the database being replaced. On restart, replay
//! the original signed evidence against that journal before resuming.
pub mod import;
mod retained;
pub use retained::{
    Artifact, Restart, Retained,
    anchor::{Anchor, Anchors, CHECKPOINT},
};

use crate::{
    audit::{ActorId, Checkpoint, Journal, Namespace, OfflineEvent, Phase},
    custody::{RecoveryOperation, ReleaseRequest, VerifiedRelease},
    security::{Digest, Fault, OperationId},
};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use rsim_store::codec::{cbor::Encoder, sha256};

type Result<T> = std::result::Result<T, Fault>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Step {
    Isolate = 1,
    Authenticate,
    Inspect,
    Import,
    Reset,
    Verify,
    PermanentAccess,
    Resume,
}

const ORDER: [Step; 8] = [
    Step::Isolate,
    Step::Authenticate,
    Step::Inspect,
    Step::Import,
    Step::Reset,
    Step::Verify,
    Step::PermanentAccess,
    Step::Resume,
];

/// Each digest identifies independently retained, authenticated evidence.
/// The verifier signs a successful outcome only after inspecting every item.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Check {
    Clock = 1,
    // Check 2 is reserved.
    FormerSiteFenced = 3,
    IndependentAuthority,
    Software,
    Certificate,
    LocalNaming,
    Receipt,
    Custody,
    ApprovalConsumed,
    ReleasedVersions,
    FullDump,
    Graph,
    DestinationKeys,
    // Check 15 is reserved. The signed check IDs must stay stable.
    Schema = 16,
    Sequences,
    Marker,
    NewEpochs,
    ClosedEnrollment,
    RevokedCredentials,
    QuarantinedWork,
    ReconciledTrust,
    PreservedAudit,
    Answers,
    DeniedQueries,
    // Check 27 is reserved.
    AuditCheckpoint = 28,
    VerifierRevoked,
    NewAdmin,
    LocalSignIn,
    EmergencyDenied,
    Reconciliation,
    ExclusiveAuthority,
    IntegrationApprovals,
    SinglePublisher,
    SuccessorBackup,
    LossAndTimeReport,
    IsolatedDestination = 39,
    NormalServicesDisabled = 40,
    NoOperationalActions = 41,
}

impl Step {
    pub fn required(self) -> &'static [Check] {
        use Check::*;
        match self {
            Self::Isolate => &[
                Clock,
                NormalServicesDisabled,
                FormerSiteFenced,
                IndependentAuthority,
            ],
            Self::Authenticate => &[
                Software,
                Certificate,
                LocalNaming,
                Receipt,
                Custody,
                ApprovalConsumed,
            ],
            Self::Inspect => &[ReleasedVersions, FullDump, Graph, DestinationKeys],
            Self::Import => &[IsolatedDestination, Schema, Sequences, Marker, NewEpochs],
            Self::Reset => &[
                ClosedEnrollment,
                RevokedCredentials,
                QuarantinedWork,
                ReconciledTrust,
                PreservedAudit,
            ],
            Self::Verify => &[
                Answers,
                DeniedQueries,
                NoOperationalActions,
                AuditCheckpoint,
                VerifierRevoked,
            ],
            Self::PermanentAccess => &[
                NewAdmin,
                LocalSignIn,
                EmergencyDenied,
                Reconciliation,
                ExclusiveAuthority,
            ],
            Self::Resume => &[
                IntegrationApprovals,
                SinglePublisher,
                SuccessorBackup,
                LossAndTimeReport,
            ],
        }
    }
}

/// Public keys come from the offline trust record, never the restored set.
#[derive(Clone, Copy, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Witnesses {
    pub infrastructure: [u8; 32],
    pub custody: [u8; 32],
    pub operator: [u8; 32],
    pub verifier: [u8; 32],
}

impl Witnesses {
    fn key(&self, step: Step) -> [u8; 32] {
        match step {
            Step::Isolate => self.infrastructure,
            Step::Authenticate | Step::Inspect => self.custody,
            Step::Verify => self.verifier,
            _ => self.operator,
        }
    }

    fn validate(&self) -> Result<()> {
        let keys = [
            self.infrastructure,
            self.custody,
            self.operator,
            self.verifier,
        ];
        if keys
            .iter()
            .enumerate()
            .any(|(i, k)| *k == [0; 32] || keys[..i].contains(k))
        {
            return Err(Fault::Forbidden);
        }
        Ok(())
    }
}

pub struct Outcome {
    pub step: Step,
    pub previous: [u8; 32],
    pub observed: u64,
    pub evidence: Vec<(Check, [u8; 32])>,
    pub signature: [u8; 64],
}

impl Outcome {
    pub fn verified_digest(&self, witnesses: Witnesses) -> Result<[u8; 32]> {
        witnesses.validate()?;
        let message = self.message()?;
        UnparsedPublicKey::new(&ED25519, witnesses.key(self.step))
            .verify(&message, &self.signature)
            .map_err(|_| Fault::Forbidden)?;
        Ok(sha256(&[message.as_slice(), &self.signature].concat()))
    }

    pub fn message(&self) -> Result<Vec<u8>> {
        let required = self.step.required();
        if self.previous == [0; 32]
            || self.observed == 0
            || self.evidence.len() != required.len()
            || self
                .evidence
                .iter()
                .zip(required)
                .any(|((kind, value), expected)| kind != expected || *value == [0; 32])
        {
            return Err(Fault::Integrity);
        }
        let mut e = Encoder(Vec::new());
        e.record(63, 6);
        e.uint(self.step as u64);
        e.bytes(&self.previous);
        e.uint(self.observed);
        e.array(self.evidence.len());
        for (kind, digest) in &self.evidence {
            e.array(2);
            e.uint(*kind as u64);
            e.bytes(digest);
        }
        Ok([
            b"rsim.recovery.outcome.v2\0".as_slice(),
            &e.finish().map_err(|_| Fault::Integrity)?,
        ]
        .concat())
    }
}

pub struct Controller<'a, 'p> {
    log: &'a mut Journal<'p>,
    request: ReleaseRequest,
    witnesses: Witnesses,
    completed: usize,
    last_time: u64,
    input: [u8; 32],
}

impl<'a, 'p> Controller<'a, 'p> {
    /// A drill uses a distinct former-site isolation proof for its synthetic
    /// source. It can never reopen services or obtain a production writer.
    pub fn open(
        log: &'a mut Journal<'p>,
        approval: &VerifiedRelease<'_>,
        witnesses: Witnesses,
        history: &[Outcome],
        now: u64,
    ) -> Result<Self> {
        let mut controller = Self::restore(log, approval, witnesses, history, now)?;
        controller.last_time = now;
        Ok(controller)
    }

    fn restore(
        log: &'a mut Journal<'p>,
        approval: &VerifiedRelease<'_>,
        witnesses: Witnesses,
        history: &[Outcome],
        now: u64,
    ) -> Result<Self> {
        witnesses.validate()?;
        let request = approval.request();
        let namespace = match request.purpose {
            RecoveryOperation::Drill => Namespace::Drill(request.operation.0),
            RecoveryOperation::ReplaceSite => Namespace::Recovery(request.operation.0),
        };
        if log.config().namespace != namespace
            || log.config().key.installation != request.installation
            || log.checkpoint().position != history.len() as u64
            || log.pending().next().is_some()
            || now == 0
            || now >= request.expires_at
        {
            return Err(Fault::Forbidden);
        }
        let approved = request
            .message(approval.records())
            .map_err(|_| Fault::Forbidden)?;
        let input = sha256(
            &[
                b"rsim.recovery.start.v2\0".as_slice(),
                &approved,
                &log.config().epoch.to_be_bytes(),
                &sha256(log.wrapped_key()),
                &witnesses.infrastructure,
                &witnesses.custody,
                &witnesses.operator,
                &witnesses.verifier,
            ]
            .concat(),
        );
        let mut controller = Self {
            log,
            request,
            witnesses,
            completed: 0,
            last_time: 0,
            input,
        };
        for outcome in history {
            controller.accept(outcome, now, true)?;
        }
        Ok(controller)
    }

    pub fn next_step(&self) -> Option<Step> {
        if self.completed == 6 && self.request.purpose == RecoveryOperation::Drill {
            return None;
        }
        ORDER.get(self.completed).copied()
    }
    pub fn matches_release(
        &self,
        installation: [u8; 16],
        set: [u8; 32],
        operation: [u8; 16],
        destination: [u8; 16],
    ) -> bool {
        self.request.installation.0 == installation
            && self.request.set.0 == set
            && self.request.operation.0 == operation
            && self.request.destination.0 == destination
    }

    pub fn input(&self) -> [u8; 32] {
        self.input
    }
    pub fn checkpoint(&self) -> Checkpoint {
        self.log.checkpoint()
    }

    pub fn advance(&mut self, outcome: &Outcome, now: u64) -> Result<Checkpoint> {
        self.accept(outcome, now, false)?;
        self.last_time = now;
        Ok(self.checkpoint())
    }

    fn validate(&self, outcome: &Outcome, now: u64) -> Result<[u8; 32]> {
        if Some(outcome.step) != self.next_step()
            || outcome.previous != self.input
            || outcome.observed < self.last_time
            || outcome.observed > now
            || now >= self.request.expires_at
        {
            return Err(Fault::Forbidden);
        }
        outcome.verified_digest(self.witnesses)
    }

    fn accept(&mut self, outcome: &Outcome, now: u64, replay: bool) -> Result<()> {
        let digest = self.validate(outcome, now)?;
        let mut id = self.request.operation.0;
        // The journal namespace is already unique to this operation.
        id[0] = outcome.step as u8;
        let event = OfflineEvent {
            operation: OperationId(id),
            actor: ActorId(self.request.destination.0),
            resource: Digest(digest),
            phase: Phase::Verification,
            action: 140 + outcome.step as u16,
            permission: 1,
            reason: 0,
            time_us: outcome
                .observed
                .checked_mul(1_000_000)
                .ok_or(Fault::Integrity)?,
        };
        if replay {
            self.log
                .recorded(&event, self.completed as u64 + 1)
                .map_err(|_| Fault::Integrity)?;
        } else {
            self.log.append(&event).map_err(|_| Fault::Audit)?;
        }
        self.completed += 1;
        self.last_time = outcome.observed;
        self.input = digest;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
