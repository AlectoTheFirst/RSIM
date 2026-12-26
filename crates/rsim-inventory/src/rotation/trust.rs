//! Trust records are persisted by the primary, outside the snapshot tree.
//! Prove every retained encrypted body opens under the destination before
//! the signed registry selects replacement wraps in the same commit.
use super::{Current, Maintenance, Result, invalid, lost};
use crate::{
    Db,
    db::witness::{connect, read},
    security::Fault,
};
use rsim_store::{
    codec::{MAX_PLAINTEXT, Purpose, Reference, Scope, sha256, trust::Policy},
    immutable::{Access, StagedGraph},
};
use std::time::Duration;
use tokio_postgres::Row;
use zeroize::Zeroizing;

struct Wrapped {
    reference: Reference,
    wrap: Vec<u8>,
}

impl Wrapped {
    fn open(&self, roots: &impl Access, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.reference
            .require(Purpose::OperationalTrust)
            .map_err(|_| Fault::Integrity)?;
        let generation = self.id()?;
        roots.check().map_err(invalid)?;
        let key = roots
            .generation(Scope::Generation, generation)
            .map_err(invalid)?;
        let bytes = key
            .open(&self.reference, payload, &self.wrap, MAX_PLAINTEXT)
            .map_err(|_| Fault::Integrity)?;
        roots.check().map_err(invalid)?;
        Ok(bytes)
    }

    fn id(&self) -> Result<[u8; 32]> {
        self.reference
            .generation_id(&self.wrap)
            .map_err(|_| Fault::Integrity)
    }

    fn decode(body: &[u8], wrap: Vec<u8>) -> Result<Self> {
        let reference = Reference::decode(body).map_err(|_| Fault::Integrity)?;
        Ok(Self { reference, wrap })
    }
}

struct Pending {
    old: [u8; 32],
    body: Vec<u8>,
    wrap: Vec<u8>,
}

impl Maintenance<'_> {
    pub(super) async fn verify_trust(&self, writer: &Db, graph: &StagedGraph) -> Result<()> {
        self.trust_row(writer, graph, 0, None).await?;
        Ok(())
    }

    async fn trust_row(
        &self,
        writer: &Db,
        graph: &StagedGraph,
        revision: u64,
        staged: Option<Pending>,
    ) -> Result<Row> {
        self.check()?;
        let lease = self.pin.lease();
        let tuple = lease.tuple();
        let key = lease.key();
        let proposed = graph.descriptor().digest();
        tokio::time::timeout(lease.remaining()?.min(Duration::from_secs(5)), async {
            let mut client = connect(writer).await?;
            let (actual, encoded) = read(&client, tuple).await?;
            if tuple != actual { return Err(Fault::Authority); }
            let tx = client.transaction().await.map_err(lost)?;
            tx.batch_execute(
                "SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1500ms';
                 SET LOCAL transaction_timeout='2s'; SET LOCAL synchronous_commit=on"
            ).await.map_err(lost)?;
            lease.check()?;
            let row = if let Some(item) = staged {
                tx.query_one(
                    "SELECT public.stage_rotation_trust($1::text::public.installation,$2,$3,$4,
                        $5,$6,$7,$8,$9,$10,$11)",
                    &[&encoded,&&lease.lease_id()[..], &&lease.instance().0[..], &&lease.boot().0[..],
                      &&key.id[..], &(key.version as i64), &(revision as i64), &&proposed[..],
                      &&item.old[..], &item.body, &item.wrap],
                ).await.map_err(lost)?
            } else {
                tx.query_one(
                    "SELECT * FROM public.read_rotation_trust($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8)",
                    &[&encoded,&&lease.lease_id()[..], &&lease.instance().0[..], &&lease.boot().0[..],
                      &&key.id[..], &(key.version as i64), &(revision as i64), &&proposed[..]],
                ).await.map_err(lost)?
            };
            lease.check()?;
            tx.commit().await.map_err(lost)?;
            lease.check()?;
            Ok(row)
        }).await.map_err(lost)?
    }

    /// The proposal is immutable. On restart read back completed rows and
    /// authenticate them against their original payload and intended generation.
    pub async fn stage_trust(
        &self,
        writer: &Db,
        graph: &StagedGraph,
        source: &Current<'_, impl Access>,
        destination: &Current<'_, impl Access>,
        retirement: Option<([u8; 32], [u8; 32])>,
    ) -> Result<()> {
        self.check()?;
        graph
            .check_rotation(self.parent, retirement.is_some())
            .map_err(invalid)?;
        if self.pin.lease().key() != source.key
            || source.key.installation != destination.key.installation
        {
            return Err(Fault::Forbidden);
        }
        let source = &self.guarded(source);
        let destination = &self.guarded(destination);
        let entries = self
            .store
            .registry_entries(graph, destination)
            .map_err(invalid)?;
        self.store
            .registry_entries(self.parent, source)
            .map_err(invalid)?;
        let tuple = self.pin.lease().tuple();
        for revision in 1..=tuple.trust_revision {
            let row = self.trust_row(writer, graph, revision, None).await?;
            let digest: &[u8] = row.try_get(0).map_err(lost)?;
            let previous: &[u8] = row.try_get(1).map_err(lost)?;
            let payload: &[u8] = row.try_get(2).map_err(lost)?;
            let old = Wrapped::decode(previous, row.try_get(3).map_err(lost)?)?;
            let ready: Option<&[u8]> = row.try_get(4).map_err(lost)?;
            let staged: Option<Vec<u8>> = row.try_get(5).map_err(lost)?;
            if payload.get(6..22) != Some(tuple.installation.0.as_slice()) {
                return Err(Fault::Integrity);
            }
            self.check()?;
            let data = old.open(source, payload)?;
            Policy::decode(
                &data,
                revision,
                digest.try_into().map_err(|_| Fault::Integrity)?,
            )
            .map_err(|_| Fault::Integrity)?;
            self.check()?;
            let current = old.id()?;
            let next = match retirement {
                Some((from, to)) if from == current => to,
                _ => current,
            };
            if !entries.iter().any(|entry| entry.generation == next) {
                return Err(Fault::MissingVersion);
            }
            let updated = match (ready, staged) {
                (Some(body), Some(bytes)) => Wrapped::decode(body, bytes)?,
                (None, None) if current == next => Wrapped {
                    reference: old.reference,
                    wrap: old.wrap.clone(),
                },
                (None, None) => {
                    let prior = source
                        .generation(Scope::Generation, current)
                        .map_err(invalid)?;
                    let intended = destination
                        .generation(Scope::Generation, next)
                        .map_err(invalid)?;
                    self.check()?;
                    let (reference, wrap) = prior
                        .rewrap(&old.reference, payload, &old.wrap, &intended)
                        .map_err(|_| Fault::Integrity)?;
                    Wrapped { reference, wrap }
                }
                _ => return Err(Fault::Integrity),
            };
            self.check()?;
            if updated.id()? != next
                || updated.reference.object != old.reference.object
                || updated.reference.digest != old.reference.digest
                || updated.reference.length != old.reference.length
                || old
                    .reference
                    .wrap_version
                    .checked_add(u64::from(current != next))
                    != Some(updated.reference.wrap_version)
                || (current == next && updated.reference != old.reference)
                || updated.open(destination, payload)? != data
            {
                return Err(Fault::Integrity);
            }
            if ready.is_none() {
                let item = Pending {
                    old: sha256(previous),
                    body: updated.reference.encode().map_err(|_| Fault::Integrity)?,
                    wrap: updated.wrap,
                };
                self.trust_row(writer, graph, revision, Some(item)).await?;
            }
        }
        self.check()
    }
}
