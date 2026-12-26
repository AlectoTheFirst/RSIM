use super::*;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use std::time::Duration;

/// An independent sink signs the receipt only after durable append.
pub trait Receiver: Send {
    fn submit(&mut self, record: &Record) -> impl Future<Output = Result<[u8; 64]>> + Send;
}

pub struct Record {
    pub(super) bytes: Vec<u8>,
}
impl Record {
    pub fn encoded(&self) -> &[u8] {
        &self.bytes
    }

    pub fn receipt_message(&self) -> Vec<u8> {
        let mut message = b"rsim.audit.receipt.v2\0".to_vec();
        message.extend([0x83, 0x18, 31, 2, 0x58, 32]);
        message.extend_from_slice(digest(&SHA256, &self.bytes).as_ref());
        message
    }
}

// Definite CBOR arrays with raw identifiers and shortest unsigned integers.
pub(super) fn uint(bytes: &mut Vec<u8>, value: u64) {
    match value {
        0..=23 => bytes.push(value as u8),
        24..=255 => bytes.extend([0x18, value as u8]),
        256..=65535 => {
            bytes.push(0x19);
            bytes.extend((value as u16).to_be_bytes());
        }
        65536..=4294967295 => {
            bytes.push(0x1a);
            bytes.extend((value as u32).to_be_bytes());
        }
        _ => {
            bytes.push(0x1b);
            bytes.extend(value.to_be_bytes());
        }
    }
}
pub(super) fn id(bytes: &mut Vec<u8>, value: &[u8; 16]) {
    bytes.push(0x50);
    bytes.extend(value);
}
pub(super) fn hash(bytes: &mut Vec<u8>, value: &[u8; 32]) {
    bytes.extend([0x58, 32]);
    bytes.extend(value);
}

fn code(row: &Row, field: &str) -> Result<u64> {
    u64::try_from(row.try_get::<_, i32>(field)?).map_err(|_| Error::Integrity)
}

struct Event {
    position: i64,
    event_id: [u8; 16],
    record: Record,
}

impl Event {
    fn decode(row: &Row, site: InstallationId, lane: Stream, expected: u64) -> Result<Self> {
        let position = number(row, "position")?;
        if expected != position {
            return Err(Error::Integrity);
        }
        let event_id = fixed(row, "event_id")?;
        let mut bytes = vec![0x92, 0x18, 30, 2];
        id(&mut bytes, &site.0);
        uint(&mut bytes, lane as u64);
        uint(&mut bytes, position);
        id(&mut bytes, &event_id);
        id(&mut bytes, &fixed(row, "operation_id")?);
        uint(&mut bytes, number(row, "epoch")?);
        uint(&mut bytes, number(row, "time_us")?);
        let service = match row.try_get::<_, &str>("service_name")? {
            "rsim_api" => 1,
            "rsim_collector" => 2,
            "rsim_authority" => 3,
            "rsim_grant_admin" => 4,
            "rsim_rotation" => 5,
            "rsim_git" => 6,
            "rsim_webhook" => 7,
            "rsim_backup" => 8,
            "rsim_prune" => 9,
            _ => return Err(Error::Integrity),
        };
        uint(&mut bytes, service);
        id(&mut bytes, &fixed(row, "actor_id")?);
        if let Some(delegation) = row.try_get::<_, Option<&[u8]>>("delegation_id")? {
            id(
                &mut bytes,
                delegation.try_into().map_err(|_| Error::Integrity)?,
            );
        } else {
            bytes.push(0x40);
        }
        hash(&mut bytes, &fixed(row, "resource_digest")?);
        uint(&mut bytes, code(row, "operation_code")?);
        uint(&mut bytes, code(row, "permission_code")?);
        let kind = match row.try_get::<_, &str>("kind")? {
            "allow" => 1,
            "deny" => 2,
            "completed" => 3,
            "interrupted" => 4,
            "failed" => 5,
            "release" => 6,
            "intent" => 7,
            "unknown" => 8,
            _ => return Err(Error::Integrity),
        };
        uint(&mut bytes, kind);
        uint(&mut bytes, code(row, "reason_code")?);
        match (
            row.try_get::<_, Option<i32>>("key_purpose")?,
            row.try_get::<_, Option<i64>>("key_version")?,
        ) {
            (None, None) => bytes.push(0x80),
            (Some(p), Some(v)) if p > 0 && v > 0 => {
                bytes.push(0x82);
                uint(&mut bytes, p as u64);
                uint(&mut bytes, v as u64);
            }
            _ => return Err(Error::Integrity),
        }
        Ok(Self {
            position: position as i64,
            event_id,
            record: Record { bytes },
        })
    }
}

pub struct Delivery<S> {
    pub(super) site: InstallationId,
    pub(super) verification_key: [u8; 32],
    pub(super) sink: S,
}

impl<S: Receiver> Delivery<S> {
    pub fn new(site: InstallationId, verification_key: [u8; 32], sink: S) -> Self {
        Self {
            site,
            verification_key,
            sink,
        }
    }

    pub(super) async fn send(&mut self, record: &Record) -> Result<[u8; 32]> {
        let signature = tokio::time::timeout(Duration::from_secs(5), self.sink.submit(record))
            .await
            .map_err(|_| Error::Unavailable)??;
        UnparsedPublicKey::new(&ED25519, self.verification_key)
            .verify(&record.receipt_message(), &signature)
            .map_err(|_| Error::Integrity)?;
        digest(&SHA256, &signature)
            .as_ref()
            .try_into()
            .map_err(|_| Error::Integrity)
    }

    /// The sink deduplicates by installation and event ID. A lost commit
    /// acknowledgment resumes at the database's next unconfirmed position.
    pub async fn deliver(
        &mut self,
        client: &mut Client,
        stream: Stream,
        limit: u16,
    ) -> Result<usize> {
        self.pass(client, stream, limit).await?.ok_or(Error::Stale)
    }

    // None means an idle lane gained work before its heartbeat was
    // confirmed. No event has been submitted. A live worker must obtain a
    // fresh head before it reads that work. A pinned caller sees Stale.
    async fn pass(
        &mut self,
        client: &mut Client,
        stream: Stream,
        limit: u16,
    ) -> Result<Option<usize>> {
        if !(1..=256).contains(&limit) {
            return Err(Error::Invalid);
        }
        let cursor = progress(client, self.site, stream).await?;
        let rows = client
            .query(
                "SELECT *, service::text AS service_name,
            (extract(epoch FROM recorded_at)*1000000)::bigint AS time_us
            FROM next_audit_batch($1,$2,$3) ORDER BY position",
                &[&&self.site.0[..], &stream.lane(), &i32::from(limit)],
            )
            .await?;
        if rows.is_empty() {
            if cursor.acknowledged != cursor.tail {
                return Err(Error::Integrity);
            }
            if self.heartbeat(client, stream).await? {
                return Ok(Some(0));
            }
            let now = progress(client, self.site, stream).await?;
            if now.acknowledged == cursor.acknowledged && now.tail > cursor.tail {
                return Ok(None);
            }
            return Err(Error::Stale);
        }
        let events: Vec<Event> = rows
            .iter()
            .enumerate()
            .map(|(i, row)| {
                Event::decode(row, self.site, stream, cursor.acknowledged + i as u64 + 1)
            })
            .collect::<Result<_>>()?;
        let mut receipts = Vec::with_capacity(events.len());
        for event in &events {
            receipts.push(self.send(&event.record).await?);
        }
        let tx = client.transaction().await?;
        for (event, receipt) in events.iter().zip(&receipts) {
            tx.query_one(
                "SELECT acknowledge_audit($1,$2,$3,$4,$5)",
                &[
                    &&self.site.0[..],
                    &stream.lane(),
                    &event.position,
                    &&event.event_id[..],
                    &&receipt[..],
                ],
            )
            .await?;
        }
        tx.commit().await.map_err(|_| Error::Unconfirmed)?;
        Ok(Some(events.len()))
    }

    async fn heartbeat(&mut self, client: &Client, stream: Stream) -> Result<bool> {
        let nonce = random::<32>()?;
        let Some(row) = client
            .query_opt(
                "SELECT * FROM begin_audit_heartbeat($1,$2,$3)",
                &[&&self.site.0[..], &stream.lane(), &&nonce[..]],
            )
            .await?
        else {
            return Ok(false);
        };
        let sequence = number(&row, "sequence_no")?;
        let tail = number(&row, "tail_position")?;
        let mut bytes = vec![0x87, 0x18, 32, 2];
        id(&mut bytes, &self.site.0);
        uint(&mut bytes, stream as u64);
        uint(&mut bytes, sequence);
        uint(&mut bytes, tail);
        hash(&mut bytes, &nonce);
        let receipt = self.send(&Record { bytes }).await?;
        let result = client
            .query_one(
                "SELECT acknowledge_audit_heartbeat($1,$2,$3,$4,$5,$6)",
                &[
                    &&self.site.0[..],
                    &stream.lane(),
                    &(sequence as i64),
                    &(tail as i64),
                    &&nonce[..],
                    &&receipt[..],
                ],
            )
            .await;
        match result {
            Ok(_) => Ok(true),
            Err(error)
                if error.as_db_error().is_some_and(|db| {
                    db.code() == &tokio_postgres::error::SqlState::CHECK_VIOLATION
                        && db.message() == "stale heartbeat"
                }) =>
            {
                Ok(false)
            }
            Err(error) => Err(error.into()),
        }
    }
}

#[cfg(target_os = "linux")]
impl<S: Receiver> Delivery<S> {
    /// A signed head can advance while a lane is connecting to the primary.
    /// Also refresh admission if a new event superseded an idle heartbeat.
    /// Never replay a submitted event or an uncertain acknowledgment.
    pub async fn deliver_live(
        &mut self,
        db: &crate::Db,
        peer: &crate::authority::peer::Endpoint,
        stream: Stream,
        limit: u16,
    ) -> Result<usize> {
        use crate::security::Fault;

        if peer.site != self.site.0 {
            return Err(Error::Integrity);
        }
        let mut retries = 0;
        loop {
            let checked = match peer.open() {
                Ok(journal) => self.authorized_client(db, &journal, peer).await,
                Err(Fault::Authority) => Err(Error::Stale),
                Err(_) => return Err(Error::Integrity),
            };
            match checked {
                Ok(mut client) => {
                    if let Some(count) = self.pass(&mut client, stream, limit).await? {
                        return Ok(count);
                    }
                }
                Err(Error::Stale) => {}
                Err(error) => return Err(error),
            }
            if retries == 3 {
                return Err(Error::Stale);
            }
            tokio::time::sleep(Duration::from_millis(100 << retries)).await;
            retries += 1;
        }
    }

    /// The caller can pin a specific head. This form never advances it.
    pub async fn deliver_current(
        &mut self,
        db: &crate::Db,
        journal: &crate::authority::Journal,
        peer: &crate::authority::peer::Endpoint,
        stream: Stream,
        limit: u16,
    ) -> Result<usize> {
        let mut client = self.authorized_client(db, journal, peer).await?;
        self.deliver(&mut client, stream, limit).await
    }

    async fn authorized_client(
        &self,
        db: &crate::Db,
        journal: &crate::authority::Journal,
        peer: &crate::authority::peer::Endpoint,
    ) -> Result<Client> {
        use crate::{
            db::witness::{connect, read},
            security::{Fault, InstanceId},
        };
        if self.site != journal.head().installation || peer.site != self.site.0 {
            return Err(Error::Integrity);
        }
        let client = connect(db).await.map_err(|_| Error::Unavailable)?;
        let (actual, _) = read(&client, journal.head())
            .await
            .map_err(|_| Error::Unavailable)?;
        journal
            .verify_authority(actual, InstanceId(peer.instance), InstanceId(peer.boot))
            .map_err(|error| match error {
                Fault::Authority => Error::Stale,
                _ => Error::Integrity,
            })?;
        Ok(client)
    }
}
