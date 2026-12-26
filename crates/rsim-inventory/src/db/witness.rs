//! Primary reads and service revocations for the independent authority.
//! A lost response leaves the journal pending until the exact history is visible.

use super::{Db, check_schema, schema_version};
use crate::authority::{Journal, VerifiedAuthority};
use crate::security::{
    AuthorityTuple, ChangeKind, Digest, Fault, InstanceId, OperationId, Position, Reconciliation,
    Transition, primary::decode_primary,
};
use aws_lc_rs::digest::{Context, SHA256};
use std::time::Duration;
use tokio_postgres::Client;

type Result<T> = std::result::Result<T, Fault>;

fn unavailable<T>(_: T) -> Fault {
    Fault::Authority
}

fn hash(fields: &[&[u8]]) -> Digest {
    let mut context = Context::new(&SHA256);
    for field in fields {
        context.update(field);
    }
    let mut bytes = [0; 32];
    bytes.copy_from_slice(context.finish().as_ref());
    Digest(bytes)
}

/// The initiator retains these opaque identifiers across retries.
#[derive(Clone, Copy)]
pub struct Revocation {
    pub operation: OperationId,
    pub actor: InstanceId,
    pub target: InstanceId,
    pub decision_event: [u8; 16],
    pub outcome_event: [u8; 16],
}

impl Revocation {
    pub fn transition(self, before: AuthorityTuple) -> Result<Transition> {
        if [
            self.actor.0,
            self.operation.0,
            self.target.0,
            self.decision_event,
            self.outcome_event,
        ]
        .contains(&[0; 16])
            || self.decision_event == self.outcome_event
        {
            return Err(Fault::Integrity);
        }
        let change = hash(&[
            b"rsim.revoke-service.v2\0",
            &before.installation.0,
            &self.operation.0,
            &self.actor.0,
            &self.target.0,
            &self.decision_event,
            &self.outcome_event,
        ]);
        let revision = before
            .authorization
            .revision
            .checked_add(1)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or(Fault::Integrity)?;
        let digest = hash(&[
            b"rsim.authority-chain.v2\0",
            &before.authorization.digest.0,
            &revision.to_be_bytes(),
            &change.0,
        ]);
        let successor = AuthorityTuple {
            authorization: Position { revision, digest },
            ..before
        };
        Ok(Transition {
            operation: self.operation,
            kind: ChangeKind::Denial,
            predecessor: before,
            successor,
            change,
        })
    }
}

/// A new authenticated connection is required even if a pool has an idle one.
pub(crate) async fn connect(db: &Db) -> Result<Client> {
    let fresh = db.reopen();
    let mut slot = fresh.client.lock().await;
    let client = fresh.client(&mut slot).await.map_err(unavailable)?;
    check_schema(client).await.map_err(unavailable)?;
    slot.take().ok_or(Fault::Authority)
}

pub(crate) async fn read(
    client: &Client,
    expected: AuthorityTuple,
) -> Result<(AuthorityTuple, String)> {
    let rows = client
        .query(
            "SELECT i.*, i::text AS expected_row FROM public.verify_authority($1) i",
            &[&&expected.installation.0[..]],
        )
        .await
        .map_err(unavailable)?;
    let tuple = decode_primary(
        &rows,
        expected.installation,
        expected.primary,
        schema_version(),
    )?;
    let encoded = rows[0].try_get("expected_row").map_err(unavailable)?;
    Ok((tuple, encoded))
}

pub async fn verify_authority(
    db: &Db,
    journal: &Journal,
    instance: InstanceId,
    boot: InstanceId,
) -> Result<VerifiedAuthority> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let client = connect(db).await?;
        let (primary, _) = read(&client, journal.head()).await?;
        journal.verify_authority(primary, instance, boot)
    })
    .await
    .map_err(unavailable)?
}

async fn confirm(
    db: &Db,
    journal: &mut Journal,
    change: Transition,
    request: Revocation,
) -> Result<Position> {
    let client = connect(db).await?;
    let (actual, _) = read(&client, change.successor).await?;
    if actual != change.successor {
        return Err(Fault::Authority);
    }
    let rows = client
        .query(
            "SELECT (h.predecessor).* FROM public.transition_history($1,$2) h
         JOIN public.verify_authority($1) current_row ON h.successor = current_row
         WHERE h.kind = 'denial' AND h.actor_id = $3 AND h.target_digest = sha256($4)
           AND h.change_digest = $5 AND h.decision = 'allow' AND h.outcome = 'committed'",
            &[
                &&actual.installation.0[..],
                &&request.operation.0[..],
                &&request.actor.0[..],
                &&request.target.0[..],
                &&change.change.0[..],
            ],
        )
        .await
        .map_err(unavailable)?;
    let before = decode_primary(&rows, actual.installation, actual.primary, schema_version())?;
    if before != change.predecessor
        || journal.reconcile(change, actual, Some(change), false)? != Reconciliation::Finalize
    {
        return Err(Fault::Authority);
    }
    Ok(actual.authorization)
}

/// The authority process accepts a denial only from its authorized control endpoint.
/// No grant can pass through this operation. The caller records emergency denials
/// in the independent journal before attempting to reach the database.
pub async fn revoke_service(
    db: &Db,
    journal: &mut Journal,
    expected: AuthorityTuple,
    request: Revocation,
) -> Result<Position> {
    let change = request.transition(expected)?;
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut client = connect(db).await?;
        let (primary, encoded) = read(&client, expected).await?;
        if primary == change.successor {
            return confirm(db, journal, change, request).await;
        }
        if primary != expected || journal.head() != expected {
            return Err(Fault::Authority);
        }
        journal.prepare(change)?;
        client
            .query_one(
                "SELECT public.reserve_audit($1,$2,$3,$4,NULL,sha256($5),1,1,'allow',0,1)",
                &[
                    &&expected.installation.0[..],
                    &&request.operation.0[..],
                    &&request.decision_event[..],
                    &&request.actor.0[..],
                    &&request.target.0[..],
                ],
            )
            .await
            .map_err(|_| Fault::Audit)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        tx.batch_execute(
            "SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1500ms';
            SET LOCAL transaction_timeout='2s'; SET LOCAL synchronous_commit=on",
        )
        .await
        .map_err(unavailable)?;
        tx.query_one(
            "SELECT public.revoke_service($1::text::public.installation,$2,$3,$4,$5,$6,$7)",
            &[
                &encoded,
                &&request.operation.0[..],
                &&request.actor.0[..],
                &&request.target.0[..],
                &&change.change.0[..],
                &&change.successor.authorization.digest.0[..],
                &&request.outcome_event[..],
            ],
        )
        .await
        .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        drop(client);
        confirm(db, journal, change, request).await
    })
    .await
    .map_err(unavailable)?
}
