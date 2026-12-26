//! A keyless maintenance job. The supervisor must fence writers before
//! granting a short-lived write attachment to the exact store root.
use super::{Db, Fault, Namespace, OperationId, Result, connect, read};
use crate::{
    audit,
    authority::peer::Endpoint,
    pilot,
    security::{Digest, InstanceId, State},
};
use rsim_store::immutable::Store;
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    endpoint: Endpoint,
    operation: [u8; 16],
    expected_head: [u8; 32],
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Retire {
        graph: [u8; 32],
    },
    Reclaim {
        denial: bool,
        cursor: u64,
        limit: u16,
    },
}

fn unavailable<T>(_: T) -> Fault {
    Fault::Authority
}
fn audit_error<T>(_: T) -> Fault {
    Fault::Audit
}
const LIMITS: &str = "SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1500ms';
    SET LOCAL transaction_timeout='2s'; SET LOCAL synchronous_commit=on";
const MARK: &str = "SELECT public.mark_graph($1::text::public.installation,$2,$3)";
const FENCE: &str = "SELECT pg_try_advisory_xact_lock_shared(8247051261118606967::bigint)";

impl Plan {
    pub async fn run(self, db: &Db) -> Result<()> {
        let journal = self.endpoint.open()?;
        let head = journal.head();
        let site = head.installation;
        if head.state != State::Serving
            || head.publication.digest.0 != self.expected_head
            || head.writer_epoch != self.endpoint.writer_epoch
            || head.recovery_epoch != self.endpoint.recovery_epoch
            || self.operation == [0; 16]
        {
            return Err(Fault::Forbidden);
        }
        let mut client = connect(db).await?;
        let (actual, expected) = read(&client, head).await?;
        let verify = || -> Result<()> {
            let proof = journal.verify_authority(
                actual,
                InstanceId(self.endpoint.instance),
                InstanceId(self.endpoint.boot),
            )?;
            if proof.namespace() != Namespace::Live || proof.tuple() != head || actual != head {
                return Err(Fault::Authority);
            }
            Ok(())
        };
        verify()?;
        let resource = match &self.action {
            Action::Retire { graph } if *graph != self.expected_head && *graph != [0; 32] => *graph,
            Action::Reclaim {
                denial,
                cursor,
                limit,
            } if (1..=256).contains(limit) => rsim_store::codec::sha256(
                &[
                    b"rsim.retention.v1\0".as_slice(),
                    &[u8::from(*denial)],
                    &cursor.to_be_bytes(),
                    &limit.to_be_bytes(),
                ]
                .concat(),
            ),
            _ => return Err(Fault::Forbidden),
        };
        let request = audit::Request::new(audit::Decision {
            operation: OperationId(self.operation),
            actor: audit::ActorId(self.endpoint.instance),
            delegation: None,
            resource: Digest(resource),
            action: 125,
            permission: 1,
            reason: 0,
            outcomes: 1,
            key: None,
        })
        .map_err(audit_error)?;
        let receipt = audit::reserve_audit(&mut client, site, &request)
            .await
            .map_err(audit_error)?;
        let reservation = receipt.reservation().ok_or(Fault::Audit)?;
        let allowed = match self.action {
            Action::Retire { graph } => {
                let store =
                    Store::open(Path::new("/var/lib/rsim/store")).map_err(|_| Fault::Integrity)?;
                let mut eligible = false;
                for check in [false, true] {
                    // Two separate transactions. A loss after the mark leaves an
                    // unreachable file and blocks future pins until rechecked.
                    pilot::load("prune")?;
                    verify()?;
                    let tx = client.transaction().await.map_err(unavailable)?;
                    tx.batch_execute(LIMITS).await.map_err(unavailable)?;
                    if !tx
                        .query_one(FENCE, &[])
                        .await
                        .map_err(unavailable)?
                        .try_get::<_, bool>(0)
                        .map_err(unavailable)?
                    {
                        return Err(Fault::Authority);
                    }
                    eligible = tx
                        .query_one(MARK, &[&expected, &&graph[..], &check])
                        .await
                        .map_err(unavailable)?
                        .try_get(0)
                        .map_err(unavailable)?;
                    if eligible && check {
                        store
                            .retire_descriptor(graph)
                            .map_err(|_| Fault::Integrity)?;
                    }
                    tx.commit().await.map_err(unavailable)?;
                    if !eligible {
                        break;
                    }
                }
                eligible
            }
            Action::Reclaim {
                denial,
                cursor,
                limit,
            } => {
                let stream = if denial {
                    audit::Stream::Denial
                } else {
                    audit::Stream::Activity
                };
                verify()?;
                audit::reclaim(&client, site, stream, cursor, limit)
                    .await
                    .map_err(audit_error)?;
                true
            }
        };
        let kind = if allowed {
            audit::Kind::Completed
        } else {
            audit::Kind::Failed
        };
        let outcome = audit::Outcome::new(kind, 0).map_err(audit_error)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        audit::finish_action(tx, reservation, &outcome)
            .await
            .map_err(audit_error)?;
        if allowed {
            Ok(())
        } else {
            Err(Fault::Forbidden)
        }
    }
}
