//! A backup is pinned before the cut and stays ineligible after copying.
//! Only a separate, isolated restoration can establish eligibility.

mod archive;
pub mod channel;
mod commitment;
mod confirmation;
mod export;
mod schedule;
mod verify;
pub use archive::{Archive, Receipt, ReceiptRequest, SealedSet};
pub use commitment::RecoveryInfo;
pub use confirmation::Confirmation;
pub use export::Dump;
pub use schedule::{Age, Schedule};
pub use verify::{Package, Retention, SetTrust, VerifiedDump};

use crate::{
    Db,
    custody::{self, FileProvider, KeyMaterial, KeyRef, Recipient},
    db::witness::{connect, read},
    lease::Lease,
    publication::{Operation, PinKind, PinnedGraph},
    security::Fault,
};
use rsim_store::{
    codec::{
        self, Digest, Generation, Purpose, Reference,
        backup::{Destination, Envelope, Manifest, PAGE_SIZE, Page},
        sha256,
    },
    immutable::{self, StagedGraph, Store},
};
use tokio_postgres::Client;

type Result<T> = std::result::Result<T, Fault>;

fn invalid<T>(_: T) -> Fault {
    Fault::Integrity
}
fn unavailable<T>(_: T) -> Fault {
    Fault::Authority
}

const LIMITS: &str = "BEGIN; SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1500ms';
    SET LOCAL transaction_timeout='2s'; SET LOCAL synchronous_commit=on";

/// A dedicated connection holds the migration lock and the exporter. Dropping
/// this handle aborts an unfinished export. A retry requires a new marker.
#[must_use]
pub struct Cut {
    client: Client,
    pin: PinnedGraph,
    sequence: i64,
    marker: Digest,
    snapshot: String,
    host: String,
}

impl Cut {
    pub async fn begin(db: &Db, pin: PinnedGraph, op: Operation) -> Result<Self> {
        let lease = pin.lease();
        lease.check()?;
        let expected = lease.tuple();
        if pin.kind() != PinKind::Backup
            || pin.descriptor().digest() != expected.publication.digest.0
        {
            return Err(Fault::Forbidden);
        }
        let start = async {
            let client = connect(db).await?;
            let (current, row) = read(&client, expected).await?;
            if current != expected {
                return Err(Fault::Authority);
            }
            let key = lease.key();
            let version = i64::try_from(key.version).map_err(invalid)?;
            client.batch_execute(LIMITS).await.map_err(unavailable)?;
            let cut = client.query_one(
                "SELECT * FROM public.cut_backup($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                &[&row, &&lease.lease_id()[..], &&lease.instance().0[..], &&lease.boot().0[..],
                  &&key.id[..], &version, &&pin.pin_id()[..], &&op.id.0[..], &&op.decision[..], &&op.outcome[..]]
            ).await.map_err(unavailable)?;
            let sequence: i64 = cut.try_get(0).map_err(invalid)?;
            let marker: &[u8] = cut.try_get(1).map_err(invalid)?;
            lease.check()?;
            client.batch_execute("COMMIT").await.map_err(unavailable)?;
            lease.record_commit();
            lease.check()?;
            client.batch_execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
                SET LOCAL statement_timeout='1500ms'; SET LOCAL idle_in_transaction_session_timeout='45min';
                SET LOCAL transaction_timeout='45min'").await.map_err(unavailable)?;
            let proof = client
                .query_one(
                    "SELECT public.snapshot_marker($1,$2,$3), pg_export_snapshot()",
                    &[&&expected.installation.0[..], &sequence, &&pin.pin_id()[..]],
                )
                .await
                .map_err(unavailable)?;
            let snapshot: String = proof.try_get(1).map_err(invalid)?;
            if proof.try_get::<_, &[u8]>(0).map_err(invalid)? != marker
                || sequence < 1
                || snapshot.is_empty()
                || snapshot.len() > 128
                || !snapshot.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
            {
                return Err(Fault::Integrity);
            }
            lease.check()?;
            let released: bool = client
                .query_one(
                    "SELECT pg_advisory_unlock(8247051261118606967::bigint)",
                    &[],
                )
                .await
                .map_err(unavailable)?
                .try_get(0)
                .map_err(invalid)?;
            if !released {
                return Err(Fault::Integrity);
            }
            Ok(Self {
                client,
                host: db.backup_host().ok_or(Fault::Integrity)?.to_owned(),
                pin: pin.clone(),
                sequence,
                marker: marker.try_into().map_err(invalid)?,
                snapshot,
            })
        };
        tokio::select! {
            _ = lease.cancelled() => Err(Fault::Authority),
            result = tokio::time::timeout(std::time::Duration::from_secs(5),start) => result.map_err(unavailable)?,
        }
    }
}

/// Keys for signing and for recovery are independently pinned. The backup
/// service gets only the public half of the recovery key.
pub struct Target<'a> {
    pub store: &'a Store,
    pub recipient: Recipient,
    pub signing_lease: &'a Lease,
    pub signer: &'a FileProvider,
    pub archive_key: Digest,
}
