//! A transfer requires a separate maintenance approval and an external
//! fencing receipt. It cannot change the active graph.
use super::{Result, lost};
use crate::{
    Db,
    authority::Journal,
    custody::{KeyRef, Purpose},
    db::witness::{connect, read},
    lease::Lease,
    publication::Operation,
    security::{
        AuthorityTuple, ChangeKind, Digest, Fault, InstanceId, Position, Reconciliation,
        Transition, primary::decode_primary,
    },
};
use rsim_store::codec::sha256;
use std::time::Duration;
use tokio_postgres::Client;

#[derive(Clone, Copy)]
pub struct Transfer {
    pub destination: KeyRef,
    pub approver: InstanceId,
    /// Digest of the independent fence and destination validation record.
    pub evidence: Digest,
    pub operation: Operation,
}

fn number(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Fault::Integrity)
}

impl Transfer {
    /// The two signers commit to this target before the departing service
    /// opens a fresh lease. The authority revision changes on approval.
    pub fn target(
        &self,
        before: AuthorityTuple,
        source: KeyRef,
        departing: &str,
    ) -> Result<Digest> {
        let dest = self.destination;
        let op = self.operation;
        let role = match departing {
            "rsim_rotation" => "rsim_collector",
            "rsim_collector" => "rsim_rotation",
            _ => return Err(Fault::Forbidden),
        };
        if source.purpose != Purpose::Store
            || dest.purpose != Purpose::Store
            || source.installation != dest.installation
            || source.installation != before.installation
            || source.recipient != before.writer
            || source.id == [0; 32]
            || source.version == 0
            || self.evidence.0 == [0; 32]
            || dest.id == [0; 32]
            || dest.version == 0
            || [
                self.approver.0,
                dest.recipient.0,
                op.id.0,
                op.decision,
                op.outcome,
            ]
            .contains(&[0; 16])
            || self.approver == before.writer
            || self.approver == dest.recipient
            || op.decision == op.outcome
        {
            return Err(Fault::Forbidden);
        }
        number(source.version)?;
        number(dest.version)?;
        let target = sha256(
            &[
                b"rsim.writer-target.v2\0".as_slice(),
                &before.installation.0,
                &before.writer.0,
                &before.writer_epoch.to_be_bytes(),
                &before.publication.digest.0,
                role.as_bytes(),
                &dest.recipient.0,
                &source.id,
                &source.version.to_be_bytes(),
                &dest.id,
                &dest.version.to_be_bytes(),
                &self.approver.0,
                &self.evidence.0,
            ]
            .concat(),
        );
        Ok(Digest(target))
    }

    pub fn transition(&self, lease: &Lease) -> Result<Transition> {
        lease.check()?;
        let before = lease.tuple();
        if before.writer != lease.instance() {
            return Err(Fault::Forbidden);
        }
        let dest = self.destination;
        let op = self.operation;
        let target = self.target(before, lease.key(), lease.service())?.0;
        let change = Digest(sha256(
            &[
                b"rsim.writer-change.v2\0".as_slice(),
                &op.id.0,
                &target,
                &op.decision,
                &op.outcome,
                &before.authorization.revision.to_be_bytes(),
                &before.authorization.digest.0,
            ]
            .concat(),
        ));
        let revision = before
            .authorization
            .revision
            .checked_add(1)
            .ok_or(Fault::Integrity)?;
        let writer_epoch = before.writer_epoch.checked_add(1).ok_or(Fault::Integrity)?;
        number(revision)?;
        number(writer_epoch)?;
        let digest = Digest(sha256(
            &[
                b"rsim.authority-chain.v2\0".as_slice(),
                &before.authorization.digest.0,
                &revision.to_be_bytes(),
                &change.0,
            ]
            .concat(),
        ));
        Ok(Transition {
            operation: op.id,
            kind: ChangeKind::WriterTransfer,
            predecessor: before,
            change,
            successor: AuthorityTuple {
                writer_epoch,
                writer: dest.recipient,
                authorization: Position { revision, digest },
                ..before
            },
        })
    }

    async fn apply(
        &self,
        client: &mut Client,
        lease: &Lease,
        encoded: &str,
        digest: Digest,
        preflight: bool,
        check: impl Fn() -> Result<()>,
    ) -> Result<()> {
        let tx = client.transaction().await.map_err(lost)?;
        tx.batch_execute(
            "SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1500ms';
            SET LOCAL transaction_timeout='2s'; SET LOCAL synchronous_commit=on",
        )
        .await
        .map_err(lost)?;
        let key = lease.key();
        let op = self.operation;
        let dest = self.destination;
        check()?;
        let row = tx
            .query_one(
                "SELECT public.transfer_writer($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,
               $9,$10,$11,$12,$13,$14,$15)",
                &[
                    &encoded,
                    &&lease.lease_id()[..],
                    &&lease.instance().0[..],
                    &&lease.boot().0[..],
                    &&key.id[..],
                    &number(key.version)?,
                    &&op.id.0[..],
                    &&dest.recipient.0[..],
                    &&dest.id[..],
                    &number(dest.version)?,
                    &&self.approver.0[..],
                    &&self.evidence.0[..],
                    &&op.decision[..],
                    &&op.outcome[..],
                    &preflight,
                ],
            )
            .await
            .map_err(|error| match error.code().map(|state| state.code()) {
                Some("42501" | "P0002") => Fault::Forbidden,
                Some("53000" | "55000") => Fault::Audit,
                _ => Fault::Authority,
            })?;
        if row.try_get::<_, &[u8]>(0).map_err(|_| Fault::Integrity)? != digest.0 {
            return Err(Fault::Integrity);
        }
        check()?;
        if preflight {
            tx.rollback().await.map_err(lost)?;
        } else {
            tx.commit().await.map_err(lost)?;
            lease.record_commit();
        }
        Ok(())
    }

    pub async fn commit(
        &self,
        writer: &Db,
        authority: &Db,
        journal: &mut Journal,
        lease: &Lease,
    ) -> Result<AuthorityTuple> {
        let transition = self.transition(lease)?;
        let digest = transition.successor.authorization.digest;
        let expected = transition.predecessor;
        tokio::time::timeout(lease.remaining()?.min(Duration::from_secs(5)), async {
            let mut client = connect(writer).await?;
            let (actual, encoded) = read(&client, expected).await?;
            if journal.head() != expected || actual != expected {
                return Err(Fault::Authority);
            }
            self.apply(&mut client, lease, &encoded, digest, true, || lease.check())
                .await?;
            let guard = lease.prepare_transfer(journal, transition)?;
            self.apply(&mut client, lease, &encoded, digest, false, || {
                guard.check(journal)
            })
            .await?;
            drop(client);
            drop(guard);
            reconcile_transfer(authority, journal, transition).await
        })
        .await
        .map_err(lost)?
    }
}

/// A lost result cannot start another transfer. Require exactly one matching
/// transaction on a fresh primary connection and finalize the same prepare.
pub async fn reconcile_transfer(
    authority: &Db,
    journal: &mut Journal,
    change: Transition,
) -> Result<AuthorityTuple> {
    if change.kind != ChangeKind::WriterTransfer {
        return Err(Fault::Forbidden);
    }
    if journal.is_remote() {
        if journal.reconcile(change, change.successor, Some(change), false)?
            != Reconciliation::Finalize
            || journal.next_denial().is_some()
        {
            return Err(Fault::Authority);
        }
        return Ok(change.successor);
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
             JOIN public.verify_authority($1) i ON h.successor=i
             WHERE h.kind='maintenance' AND h.actor_id=$3 AND h.change_digest=$4
             AND h.decision='allow' AND h.outcome='committed'",
                &[
                    &&actual.installation.0[..],
                    &&change.operation.0[..],
                    &&change.predecessor.writer.0[..],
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
        Ok(actual)
    })
    .await
    .map_err(lost)?
}
