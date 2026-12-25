//! Inert data import. The key job supplies the verified stream over the approved
//! handoff. Neither pg_restore child receives a database login or recovery keys.
mod data;
pub mod graph_keys;
pub mod handoff;

use crate::{
    Db, audit,
    authority::Journal,
    backup::VerifiedDump,
    db::witness::connect,
    installation::Recovery,
    security::{
        AuthorityTuple, Fault, InstallationId, InstanceId, OperationId, State,
        primary::decode_primary,
    },
};
use rsim_store::{
    codec::{Descriptor, Purpose},
    immutable::StagedGraph,
};
use std::path::Path;
use tokio::io::AsyncRead;

#[derive(Debug)]
pub enum Error {
    Source,
    Program,
    Inventory,
    Copy,
    Sequence,
    Deadline,
    Primary(Fault),
    Database(&'static str, Option<tokio_postgres::error::SqlState>),
}

impl From<Fault> for Error {
    fn from(error: Fault) -> Self {
        Self::Primary(error)
    }
}

fn db(stage: &'static str) -> impl Fn(tokio_postgres::Error) -> Error {
    move |error| Error::Database(stage, error.code().cloned())
}
type Result<T> = std::result::Result<T, Error>;

/// The controller binds these public commitments to the independently authorized
/// destination. No key material or decrypted dump is held in the plan.
pub struct Plan {
    marker: [u8; 32],
    dump: [u8; 32],
    length: u64,
    sequence: i64,
    operation: OperationId,
    primary: InstanceId,
    writer: InstanceId,
    owner: [u8; 32],
    next: Descriptor,
    descriptor: Vec<u8>,
    registry: Vec<u8>,
    graph: [u8; 32],
}

fn check_graph(old: &StagedGraph, new: &StagedGraph) -> Result<()> {
    let a = old.descriptor().record();
    let b = new.descriptor().record();
    if a.installation != b.installation
        || a.counter.checked_add(1) != Some(b.counter)
        || b.parent != Some(old.descriptor().digest())
        || b.writer_epoch <= a.writer_epoch
        || b.recovery_epoch <= a.recovery_epoch
        || b.inventory_version != a.inventory_version
        || b.snapshot != a.snapshot
        || b.index != a.index
        || b.registry_revision < a.registry_revision
        || b.registry_revision - a.registry_revision > 1
        || i64::try_from(
            b.recovery_epoch
                .max(b.writer_epoch)
                .max(b.counter)
                .max(b.registry_revision),
        )
        .is_err()
    {
        return Err(Error::Source);
    }
    if b.registry_revision == a.registry_revision {
        if old.registry_bytes() != new.registry_bytes() || !old.references().eq(new.references()) {
            return Err(Error::Source);
        }
    } else {
        let mut old_payload = old
            .references()
            .filter(|r| r.purpose != Purpose::RegistryPage);
        let mut new_payload = new
            .references()
            .filter(|r| r.purpose != Purpose::RegistryPage);
        loop {
            match (old_payload.next(), new_payload.next()) {
                (Some(left), Some(right))
                    if left == right
                        || left.object == right.object
                            && left.digest == right.digest
                            && left.length == right.length
                            && left.purpose == right.purpose
                            && left.wrap_version.checked_add(1) == Some(right.wrap_version) => {}
                (None, None) => break,
                _ => return Err(Error::Source),
            }
        }
    }
    Ok(())
}

impl Plan {
    pub fn new(
        source: &VerifiedDump<'_>,
        next: &StagedGraph,
        operation: OperationId,
        primary: InstanceId,
        writer: InstanceId,
        owner: [u8; 32],
    ) -> Result<Self> {
        check_graph(source.graph(), next)?;
        if operation.0 == [0; 16]
            || primary.0 == [0; 16]
            || writer.0 == [0; 16]
            || primary == writer
            || owner == [0; 32]
            || i64::try_from(source.sequence()).is_err()
        {
            return Err(Error::Source);
        }
        Ok(Self {
            marker: source.marker(),
            dump: source.dump_digest(),
            length: source.dump_length(),
            operation,
            primary,
            writer,
            owner,
            sequence: source.sequence() as i64,
            next: *next.descriptor().record(),
            descriptor: next.descriptor_bytes().to_vec(),
            registry: next.registry_bytes().to_vec(),
            graph: next.descriptor().digest(),
        })
    }

    /// The caller connects the read side to the authenticated, isolated key job.
    /// Dropping this future closes the pipes and the dedicated database session.
    pub async fn receive(
        &self,
        destination: &Db,
        executable: &Path,
        source: impl AsyncRead + Unpin,
    ) -> Result<Restored> {
        let mut client = connect(destination).await?;
        let tx = client.transaction().await.map_err(db("begin"))?;
        tx.batch_execute(
            "SET LOCAL temp_tablespaces TO DEFAULT; SET LOCAL synchronous_commit=on;
            SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='4h';
            SET LOCAL idle_in_transaction_session_timeout='60s';
            SET LOCAL transaction_timeout='4h'",
        )
        .await
        .map_err(db("settings"))?;
        let rows = tx
            .query(
                "SELECT * FROM public.restore_start($1,$2,$3,$4,$5)",
                &[
                    &&self.operation.0[..],
                    &&self.marker[..],
                    &&self.dump[..],
                    &&self.graph[..],
                    &self.sequence,
                ],
            )
            .await
            .map_err(db("start"))?;
        let columns = data::Inventory::new(&rows)?;
        let sequences = tokio::time::timeout(
            std::time::Duration::from_secs(4 * 3600),
            data::load(&tx, executable, source, self.length, self.dump, columns),
        )
        .await
        .map_err(|_| Error::Deadline)??;
        let rows = tx
            .query(
                "SELECT t.* FROM public.restore_finish($1,$2,$3,$4,$5) t",
                &[
                    &&self.operation.0[..],
                    &self.descriptor,
                    &self.registry,
                    &sequences.positions,
                    &sequences.called,
                ],
            )
            .await
            .map_err(db("finish"))?;
        let restored = self.decode(&rows)?;
        tx.commit().await.map_err(db("commit"))?;
        Ok(restored)
    }

    /// Resolve a lost commit reply before reset. Match the exact transition
    /// and the current primary without replaying the source stream.
    pub async fn resume(&self, authority: &Db) -> Result<Restored> {
        use aws_lc_rs::digest::{Context, SHA256};
        let mut hash = Context::new(&SHA256);
        for field in [
            b"rsim.import.v2".as_slice(),
            &self.next.installation,
            &self.operation.0,
            &self.primary.0,
            &self.writer.0,
            &self.next.recovery_epoch.to_be_bytes(),
            &self.next.writer_epoch.to_be_bytes(),
            &self.marker,
            &self.dump,
            &self.graph,
            &self.next.registry_digest,
            &self.owner,
        ] {
            hash.update(field);
        }
        let client = connect(authority).await?;
        let rows = client
            .query(
                "SELECT i.* FROM public.transition_history($1,$2) h
            JOIN public.verify_authority($1) i ON h.successor=i
            WHERE h.kind='recovery' AND h.actor_id=$3 AND h.target_digest=$4
            AND h.change_digest=$5 AND h.decision='allow' AND h.outcome='committed'",
                &[
                    &&self.next.installation[..],
                    &&self.operation.0[..],
                    &&self.primary.0[..],
                    &&self.marker[..],
                    &hash.finish().as_ref(),
                ],
            )
            .await
            .map_err(db("resume"))?;
        self.decode(&rows)
    }

    fn decode(&self, rows: &[tokio_postgres::Row]) -> Result<Restored> {
        let head = decode_primary(
            rows,
            InstallationId(self.next.installation),
            self.primary,
            crate::schema_version(),
        )?;
        if head.state != State::Recovery
            || !head.enrollment_closed
            || head.writer != self.writer
            || head.recovery_epoch != self.next.recovery_epoch
            || head.writer_epoch != self.next.writer_epoch
            || head.publication.revision != self.next.counter
            || head.publication.digest.0 != self.graph
            || head.registry_revision != self.next.registry_revision
        {
            return Err(Error::Source);
        }
        Ok(Restored {
            head,
            operation: self.operation,
            owner: self.owner,
        })
    }
}

pub struct Restored {
    head: AuthorityTuple,
    operation: OperationId,
    owner: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Inventory {
    pub quarantined: u64,
    pub uncertain: u64,
    pub requests: u64,
    pub pending_audit: u64,
}

impl Restored {
    pub fn head(&self) -> AuthorityTuple {
        self.head
    }

    /// Initialize the isolated journal with the imported head before issuing
    /// the first reset. Only a scoped recovery identity can complete the reset.
    pub async fn control<'a, 'p>(
        &self,
        authority: &'a Db,
        journal: &'a mut Journal,
        audit: &'a mut audit::Journal<'p>,
    ) -> Result<Recovery<'a, 'p>> {
        if journal.head() != self.head {
            return Err(Error::Source);
        }
        Recovery::new(authority, journal, audit, self.owner)
            .await
            .map_err(Error::from)
    }

    /// Availability of this report requires the isolated reset transaction to
    /// have invalidated all restored access and pending work.
    pub async fn inventory(&self, authority: &Db) -> Result<Inventory> {
        let client = connect(authority).await?;
        let row = client
            .query_one(
                "SELECT * FROM public.restored_inventory($1,$2,$3)",
                &[
                    &&self.head.installation.0[..],
                    &(self.head.recovery_epoch as i64),
                    &&self.operation.0[..],
                ],
            )
            .await
            .map_err(db("inventory"))?;
        let field = |i: usize| -> Result<u64> {
            row.try_get::<_, i64>(i)
                .map_err(db("count"))?
                .try_into()
                .map_err(|_| Error::Source)
        };
        Ok(Inventory {
            quarantined: field(0)?,
            uncertain: field(1)?,
            requests: field(2)?,
            pending_audit: field(3)?,
        })
    }
}
