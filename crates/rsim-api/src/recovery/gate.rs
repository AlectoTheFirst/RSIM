//! A fresh grant under the offline namespace, pinned for the complete
//! operation. Dropping the controller revokes outstanding blocking work.
use super::{Digest, Fault, Plan, Result};
use rsim_inventory::{
    installation::{QueryAction, QueryTarget, Verification},
    security::{AuthorityTuple, State},
};
use rsim_store::{
    codec::{Generation, Scope, WrappedGeneration},
    immutable::{self, Access, Error, Trust},
    parts,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReaderScope {
    pub grant: [u8; 16],
    pub boot: [u8; 16],
    pub destination: [u8; 16],
    pub operation: [u8; 16],
    pub isolation: [u8; 16],
    pub set: Digest,
    pub marker: Digest,
    pub trust: Trust,
}

/// The launcher holds the exclusive read-only restore mount throughout.
/// Access::check must also check pin continuity, grant expiry and revocation.
pub trait Reader: Access + Send + Sync + 'static {
    fn scope(&self) -> ReaderScope;
}

impl ReaderScope {
    pub(super) fn validate(&self, plan: &Plan) -> Result<()> {
        let c = plan.controls();
        if self.grant == [0; 16]
            || self.boot == [0; 16]
            || self.destination != c.destination
            || self.operation != c.operation
            || self.isolation != c.isolation
            || self.trust.installation != c.installation
            || self.set != c.set
            || self.marker != c.marker
            || self.trust.publication_key == [0; 32]
            || self.trust.registry_key == [0; 32]
            || self.trust.max_objects == 0
            || self.trust.max_bytes == 0
        {
            return Err(Fault::Forbidden);
        }
        Ok(())
    }
}

pub(super) struct Gate<A> {
    reader: Arc<A>,
    scope: ReaderScope,
    permit: Verification,
    target: QueryTarget,
    revoked: AtomicBool,
}

pub(super) struct Hold<A>(pub Arc<Gate<A>>);

impl<A> Drop for Hold<A> {
    fn drop(&mut self) {
        self.0.revoked.store(true, Ordering::Release);
    }
}

impl<A: Reader> Hold<A> {
    pub fn new(
        reader: Arc<A>,
        scope: ReaderScope,
        permit: Verification,
        plan: &Plan,
    ) -> Result<Self> {
        let target =
            QueryTarget::new(QueryAction::Point, plan.target().snapshot(), &plan.digest())?;
        let hold = Self(Arc::new(Gate {
            reader,
            scope,
            permit,
            target,
            revoked: AtomicBool::new(false),
        }));
        hold.0.check_permit(&hold.0.permit, plan)?;
        Ok(hold)
    }
}

impl<A: Reader> Gate<A> {
    pub fn authority(&self) -> AuthorityTuple {
        self.permit.authority()
    }

    pub fn permit(&self) -> &Verification {
        &self.permit
    }

    pub fn check_permit(&self, permit: &Verification, plan: &Plan) -> Result<()> {
        permit.check(plan.target())?;
        let current = permit.authority();
        let c = plan.controls();
        if self.authority() != current
            || current.state != State::Recovery
            || !current.enrollment_closed
            || current.installation.0 != c.installation
            || current.primary.0 != c.primary
            || current.recovery_epoch != c.recovery_epoch
            || current.publication.digest.0 != c.publication_digest
            || current.publication.revision != c.publication_counter
            || permit.isolation() != c.isolation
        {
            return Err(Fault::Authority);
        }
        self.check().map_err(|_| Fault::Authority)
    }

    fn active(&self) -> immutable::Result<()> {
        if self.revoked.load(Ordering::Acquire) || self.reader.scope() != self.scope {
            return Err(Error::Authority);
        }
        self.permit
            .check(&self.target)
            .map_err(|_| Error::Authority)
    }
}

impl<A: Reader> Access for Gate<A> {
    fn check(&self) -> immutable::Result<()> {
        self.active()?;
        self.reader.check()?;
        self.active()
    }

    fn generation(&self, scope: Scope, id: Digest) -> immutable::Result<Generation<'_>> {
        self.check()?;
        let key = self.reader.generation(scope, id)?;
        self.check()?;
        Ok(key)
    }

    fn validate(&self, entry: &WrappedGeneration) -> immutable::Result<()> {
        self.check()?;
        self.reader.validate(entry)?;
        self.check()
    }

    fn naming_key(&self) -> immutable::Result<&Digest> {
        self.check()?;
        let key = self.reader.naming_key()?;
        self.check()?;
        Ok(key)
    }

    fn table_reader(&self) -> immutable::Result<(&parts::Request, &parts::Decoder)> {
        self.check()?;
        let reader = self.reader.table_reader()?;
        self.check()?;
        Ok(reader)
    }
}
