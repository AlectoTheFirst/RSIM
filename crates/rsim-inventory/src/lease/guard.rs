//! Preparing a publication retires every ordinary lease. Only the exact
//! pending transaction can use these separate watchdog registrations.

use super::*;
use crate::authority::Namespace;
use crate::custody::Purpose;
use crate::security::{ChangeKind, Reconciliation};

pub(super) struct Permit {
    source: Lease,
    fence: Fence,
}

impl Permit {
    pub(super) fn check(&self) -> Result<()> {
        let source = &self.source.0;
        source.watchdog.check(self.fence)?;
        if source.revoked.load(Ordering::Acquire) || source.elapsed()? >= self.fence.deadline {
            return Err(Fault::Authority);
        }
        Ok(())
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.source.0.watchdog.fence(self.fence);
    }
}

impl CommitGuard {
    /// This check uses only live local state while the transaction holds the lock.
    pub(crate) fn check(&self, journal: &Journal) -> Result<()> {
        if self.failed.load(Ordering::Acquire)
            || journal.pending() != Some(self.transition)
            || journal.head() != self.transition.predecessor
            || journal.next_denial().is_some()
            || !self.changes.same_channel(&journal.changes())
            || self.changes.has_changed().unwrap_or(true)
            || self.permits.iter().any(|permit| permit.check().is_err())
        {
            self.failed.store(true, Ordering::Release);
            return Err(Fault::Authority);
        }
        Ok(())
    }
}

impl Lease {
    pub(super) fn publication_permits(
        &self,
        transition: Transition,
        signers: &[&Lease],
    ) -> Result<Vec<Permit>> {
        let before = self.tuple();
        let after = transition.successor;
        let rotation = match self.service() {
            "rsim_collector" => false,
            "rsim_rotation" => true,
            _ => return Err(Fault::Forbidden),
        };
        if self.instance() != before.writer
            || self.key().purpose != Purpose::Store
            || transition.kind != ChangeKind::Publish
            || transition.predecessor != before
            || before.registry_revision.checked_add(u64::from(rotation))
                != Some(after.registry_revision)
            || (rotation && before.state != after.state)
            || transition.reconcile(&after, Some(&transition), false) != Reconciliation::Finalize
            || signers.len() != 1 + usize::from(rotation)
        {
            return Err(Fault::Forbidden);
        }

        let mut deadline = self
            .0
            .elapsed()?
            .checked_add(Duration::from_secs(5))
            .ok_or(Fault::Authority)?;
        let mut grants = vec![self];
        for &signer in signers {
            if signer.service() != self.service()
                || signer.instance() != self.instance()
                || signer.boot() != self.boot()
                || signer.tuple() != before
                || !signer.0.changes.same_channel(&self.0.changes)
                || !(signer.key().purpose == Purpose::PublicationSignature
                    || (rotation && signer.key().purpose == Purpose::RegistrySignature))
                || grants.iter().any(|other| {
                    other.key().purpose == signer.key().purpose
                        || other.key().id == signer.key().id
                        || other.lease_id() == signer.lease_id()
                })
            {
                return Err(Fault::Forbidden);
            }
            grants.push(signer);
        }
        for grant in &grants {
            grant.check()?;
            deadline = deadline.min(grant.0.scope.deadline);
        }
        let mut permits = Vec::with_capacity(grants.len());
        for grant in grants {
            let permit = Permit {
                source: grant.clone(),
                fence: Fence {
                    publication: Some(transition),
                    deadline,
                    ..grant.0.scope
                },
            };
            grant.0.watchdog.arm(permit.fence)?;
            permit.check()?;
            permits.push(permit);
        }
        Ok(permits)
    }

    pub(crate) fn prepare_publication(
        &self,
        journal: &mut Journal,
        transition: Transition,
        signers: &[&Lease],
    ) -> Result<CommitGuard> {
        self.check()?;
        if !self.0.changes.same_channel(&journal.changes())
            || journal
                .verify_authority(self.tuple(), self.instance(), self.boot())?
                .namespace()
                != Namespace::Live
        {
            return Err(Fault::Authority);
        }
        let permits = self.publication_permits(transition, signers)?;
        Self::prepare(journal, transition, permits)
    }

    pub(crate) fn prepare_trust(
        &self,
        journal: &mut Journal,
        transition: Transition,
    ) -> Result<CommitGuard> {
        if self.service() != "rsim_collector" || transition.kind != ChangeKind::DeviceTrust {
            return Err(Fault::Forbidden);
        }
        self.prepare_writer_change(journal, transition)
    }

    pub(crate) fn prepare_transfer(
        &self,
        journal: &mut Journal,
        transition: Transition,
    ) -> Result<CommitGuard> {
        if !matches!(self.service(), "rsim_collector" | "rsim_rotation")
            || transition.kind != ChangeKind::WriterTransfer
        {
            return Err(Fault::Forbidden);
        }
        self.prepare_writer_change(journal, transition)
    }

    fn prepare_writer_change(
        &self,
        journal: &mut Journal,
        transition: Transition,
    ) -> Result<CommitGuard> {
        self.check()?;
        if self.instance() != self.tuple().writer
            || self.key().purpose != Purpose::Store
            || transition.predecessor != self.tuple()
            || !self.0.changes.same_channel(&journal.changes())
            || journal
                .verify_authority(self.tuple(), self.instance(), self.boot())?
                .namespace()
                != Namespace::Live
        {
            return Err(Fault::Forbidden);
        }
        let deadline = self
            .0
            .elapsed()?
            .checked_add(Duration::from_secs(5))
            .ok_or(Fault::Authority)?
            .min(self.0.scope.deadline);
        let permit = Permit {
            source: self.clone(),
            fence: Fence {
                publication: Some(transition),
                deadline,
                ..self.0.scope
            },
        };
        self.0.watchdog.arm(permit.fence)?;
        permit.check()?;
        Self::prepare(journal, transition, vec![permit])
    }

    fn prepare(
        journal: &mut Journal,
        transition: Transition,
        permits: Vec<Permit>,
    ) -> Result<CommitGuard> {
        for permit in &permits {
            permit.source.check()?;
        }
        journal.prepare(transition)?;
        let guard = CommitGuard {
            permits,
            transition,
            changes: journal.changes(),
            failed: AtomicBool::new(false),
        };
        guard.check(journal)?;
        Ok(guard)
    }
}
