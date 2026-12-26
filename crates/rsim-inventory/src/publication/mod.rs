//! A descriptor becomes visible only after the independent journal has
//! witnessed the database commit. No filesystem pointer participates.
mod initial;
pub use initial::InitialGraph;
mod pin;
pub mod retention;
pub use pin::{PinKind, PinnedGraph, Selector, pin_publication};

use crate::authority::{Journal, Namespace};
use crate::db::{
    Db,
    witness::{connect, read},
};
use crate::lease::Lease;
use crate::security::{
    AuthorityTuple, ChangeKind, Digest, Fault, OperationId, Position, Reconciliation, State,
    Transition, primary::decode_primary,
};
use rsim_store::{
    codec::{Descriptor, sha256},
    immutable::StagedGraph,
};
use std::time::Duration;

type Result<T> = std::result::Result<T, Fault>;

fn lost<T>(_: T) -> Fault {
    Fault::Authority
}
fn invalid<T>(_: T) -> Fault {
    Fault::Integrity
}
fn sql(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(invalid)
}

/// Keep these identities together until the publication is witnessed or
/// the supervisor proves that no transaction remains in flight.
#[derive(Clone, Copy)]
pub struct Operation {
    pub id: OperationId,
    pub decision: [u8; 16],
    pub outcome: [u8; 16],
}

pub struct Publication<'a> {
    pub parent: &'a PinnedGraph,
    pub parent_graph: &'a StagedGraph,
    pub graph: &'a StagedGraph,
    pub publication_signer: &'a Lease,
    pub registry_signer: Option<&'a Lease>,
    pub operation: Operation,
}

/// Issued only after the independent journal has synchronized the successor.
pub struct WitnessedReceipt(Transition);
impl WitnessedReceipt {
    pub fn operation(&self) -> OperationId {
        self.0.operation
    }
    pub fn publication(&self) -> Position {
        self.0.successor.publication
    }
}

impl Publication<'_> {
    /// Verify the candidate under the *parent's* pinned roots. A candidate
    /// signed by a different installation must never reach journal prepare.
    fn transition(&self) -> Result<Transition> {
        let lease = self.parent.lease();
        lease.check()?;
        self.publication_signer.check()?;
        if let Some(registry) = self.registry_signer {
            registry.check()?;
        }
        let before = lease.tuple();
        let prior = self.parent.descriptor();
        let trust = self.parent.trust();
        let graph = self.graph;
        if graph.trust() != trust
            || self.parent_graph.trust() != trust
            || self.parent_graph.descriptor().digest() != prior.digest()
            || self.publication_signer.verification_key()? != trust.publication_key
            || self
                .registry_signer
                .map(Lease::verification_key)
                .transpose()?
                .is_some_and(|key| key != trust.registry_key)
        {
            return Err(Fault::Integrity);
        }
        graph.check_parent(self.parent_graph).map_err(invalid)?;
        let counter = before
            .publication
            .revision
            .checked_add(1)
            .ok_or(Fault::Integrity)?;
        let digest = graph.descriptor().digest();
        let verified = Descriptor::verify(
            graph.descriptor_bytes(),
            &trust.publication_key,
            before.installation.0,
            counter,
            digest,
        )
        .map_err(invalid)?;
        verified
            .verify_registry(graph.registry_bytes(), &trust.registry_key)
            .map_err(invalid)?;
        let next = verified.record();
        next.check_parent(prior).map_err(invalid)?;
        if before.publication.digest.0 != prior.digest()
            || before.writer != lease.instance()
            || next.writer_epoch != before.writer_epoch
            || next.recovery_epoch != before.recovery_epoch
            || self.operation.decision == self.operation.outcome
            || [
                self.operation.id.0,
                self.operation.decision,
                self.operation.outcome,
            ]
            .contains(&[0; 16])
        {
            return Err(Fault::Integrity);
        }
        match (self.parent.kind(), self.registry_signer) {
            (PinKind::Publish, None)
                if next.registry_revision == before.registry_revision
                    && next
                        .snapshot
                        .is_some_and(|s| s.inventory_version == next.inventory_version)
                    && next.snapshot != prior.record().snapshot => {}
            (PinKind::Rotation, Some(_))
                if before.registry_revision.checked_add(1) == Some(next.registry_revision)
                    && next.snapshot == prior.record().snapshot
                    && before.writer_epoch > prior.record().writer_epoch => {}
            _ => return Err(Fault::Forbidden),
        }
        let after = AuthorityTuple {
            state: if next.snapshot.is_some() {
                State::Serving
            } else {
                State::Empty
            },
            publication: Position {
                revision: counter,
                digest: Digest(digest),
            },
            registry_revision: next.registry_revision,
            ..before
        };
        let change = sha256(
            &[
                b"rsim.publish.v2\0".as_slice(),
                &before.installation.0,
                &before.writer.0,
                &before.writer_epoch.to_be_bytes(),
                &before.publication.digest.0,
                &self.operation.id.0,
                &digest,
                &self.operation.decision,
                &self.operation.outcome,
                &self.parent.pin_id(),
                &lease.lease_id(),
                &self.publication_signer.lease_id(),
                &self.registry_signer.map_or([0; 16], Lease::lease_id),
            ]
            .concat(),
        );
        Ok(Transition {
            operation: self.operation.id,
            kind: ChangeKind::Publish,
            predecessor: before,
            successor: after,
            change: Digest(change),
        })
    }
}

/// A failed or lost COMMIT response never authorizes reuse of the old head.
/// On uncertainty, retain the pending transition and reconcile by operation ID.
pub async fn commit_publication(
    writer: &Db,
    authority: &Db,
    journal: &mut Journal,
    request: Publication<'_>,
) -> Result<WitnessedReceipt> {
    let transition = request.transition()?;
    let expected = transition.predecessor;
    let lease = request.parent.lease();
    let remaining = lease.remaining()?.min(Duration::from_secs(5));
    tokio::time::timeout(remaining, async {
        let mut client = connect(writer).await?;
        let (actual, encoded) = read(&client, expected).await?;
        if expected != actual || journal.head() != expected { return Err(Fault::Authority); }
        let verified = journal.verify_authority(actual, lease.instance(), lease.boot())?;
        if verified.namespace() != Namespace::Live || verified.tuple() != expected {
            return Err(Fault::Authority);
        }
        let next = request.graph.descriptor().record();
        let cycle = next.snapshot.map(|s| sql(s.cycle)).transpose()?;
        let time_ms = next.snapshot.map(|s| sql(s.time_ms)).transpose()?;
        let inventory = next.snapshot.map(|s| sql(s.inventory_version)).transpose()?;
        let checkpoint = next.snapshot.is_some_and(|s| s.checkpoint);
        let registry_no = sql(next.registry_revision)?;
        let inventory_no = sql(next.inventory_version)?;
        let registry_lease = request.registry_signer.map(Lease::lease_id);
        let mut signers = vec![request.publication_signer];
        signers.extend(request.registry_signer);
        lease.check()?;
        client.query_one(
            "SELECT public.reserve_audit($1,$2,$3,$4,NULL,$5,2,1,'allow',0,1)",
            &[&&expected.installation.0[..], &&transition.operation.0[..], &&request.operation.decision[..],
              &&expected.writer.0[..], &&transition.successor.publication.digest.0[..]],
        ).await.map_err(|_| Fault::Audit)?;
        let guard = lease.prepare_publication(journal, transition, &signers)?;
        let tx = client.transaction().await.map_err(lost)?;
        tx.batch_execute(
            "SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1500ms';
             SET LOCAL transaction_timeout='2s'; SET LOCAL synchronous_commit=on"
        ).await.map_err(lost)?;
        guard.check(journal)?;
        let key = lease.key();
        let row = tx.query_one(
            "SELECT public.commit_publication($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,
                $9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)",
            &[&encoded, &&lease.lease_id()[..], &&lease.instance().0[..], &&lease.boot().0[..],
              &&key.id[..], &sql(key.version)?, &&key.recipient.0[..], &&request.parent.pin_id()[..],
              &&transition.operation.0[..], &&transition.change.0[..], &&request.operation.outcome[..],
              &request.graph.descriptor_bytes(), &registry_no, &request.graph.registry_bytes(),
              &&next.index.digest[..], &cycle, &time_ms, &inventory, &inventory_no, &checkpoint,
              &&request.publication_signer.lease_id()[..], &registry_lease.as_ref().map(|id| &id[..])],
        ).await.map_err(lost)?;
        if row.try_get::<_, &[u8]>(0).map_err(invalid)? != transition.successor.publication.digest.0 {
            return Err(Fault::Integrity);
        }
        guard.check(journal)?;
        tx.commit().await.map_err(lost)?;
        lease.record_commit();
        drop(client);
        drop(guard);
        reconcile_publication(authority, journal, transition).await
    }).await.map_err(lost)?
}

/// This path uses no old lease. A predecessor or conflicting row stays
/// isolated until the independent supervisor has fenced all old writers.
pub async fn reconcile_publication(
    authority: &Db,
    journal: &mut Journal,
    change: Transition,
) -> Result<WitnessedReceipt> {
    if change.kind != ChangeKind::Publish {
        return Err(Fault::Forbidden);
    }
    if journal.is_remote() {
        if journal.reconcile(change, change.successor, Some(change), false)?
            != Reconciliation::Finalize
            || journal.next_denial().is_some()
        {
            return Err(Fault::Authority);
        }
        return Ok(WitnessedReceipt(change));
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        let client = connect(authority).await?;
        let (actual, _) = read(&client, change.successor).await?;
        if actual != change.successor {
            return Err(Fault::Authority);
        }
        let rows = client
            .query(
                "SELECT (h.predecessor).* FROM public.transition_history($1,$2) h
             JOIN public.verify_authority($1) i ON h.successor = i
             WHERE h.kind='publish' AND h.actor_id=$3 AND h.target_digest=$4
             AND h.change_digest=$5 AND h.decision='allow' AND h.outcome='committed'",
                &[
                    &&actual.installation.0[..],
                    &&change.operation.0[..],
                    &&actual.writer.0[..],
                    &&actual.publication.digest.0[..],
                    &&change.change.0[..],
                ],
            )
            .await
            .map_err(lost)?;
        let before = decode_primary(
            &rows,
            actual.installation,
            actual.primary,
            crate::schema_version(),
        )?;
        if before != change.predecessor
            || journal.reconcile(change, actual, Some(change), false)? != Reconciliation::Finalize
            || journal.next_denial().is_some()
        {
            return Err(Fault::Authority);
        }
        Ok(WitnessedReceipt(change))
    })
    .await
    .map_err(lost)?
}
