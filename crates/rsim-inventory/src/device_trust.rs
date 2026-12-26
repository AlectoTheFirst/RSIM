//! Journaled SSH and TLS approval changes. No first-contact trust or recovery fallback.
use crate::{
    Db,
    authority::Journal,
    db::witness::{connect, read as primary},
    jobs::{Claim, Job, Purpose as JobPurpose},
    lease::Lease,
    security::{
        AuthorityTuple, ChangeKind, Digest, Fault, InstanceId, Position, Reconciliation,
        Transition, primary::decode_primary,
    },
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rsim_store::{
    codec::{
        Generation, MAX_PLAINTEXT, Purpose, Reference, Scope, Sealed, sha256,
        trust::{Policy, Protocol},
    },
    immutable::Access,
};
use std::{collections::BTreeMap, time::Duration};
use tokio_postgres::{Client, Transaction};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Fault>;

fn lost<T>(_: T) -> Fault {
    Fault::Authority
}
fn invalid<T>(_: T) -> Fault {
    Fault::Integrity
}
fn sql(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(invalid)
}
fn denied(error: tokio_postgres::Error) -> Fault {
    match error.code().map(|c| c.code()) {
        Some("42501" | "P0002") => Fault::Forbidden,
        Some("53000" | "55000") => Fault::Audit,
        _ => Fault::Authority,
    }
}

async fn bounded(client: &mut Client) -> Result<Transaction<'_>> {
    let tx = client.transaction().await.map_err(lost)?;
    tx.batch_execute(
        "SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1500ms';
        SET LOCAL transaction_timeout='2s'; SET LOCAL synchronous_commit=on",
    )
    .await
    .map_err(lost)?;
    Ok(tx)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Ssh,
    Tls,
}
impl Transport {
    fn name(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Tls => "tls",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Identity {
    pub device: InstanceId,
    pub transport: Transport,
    pub endpoint: Digest,
}

impl Identity {
    /// A target can have more than one SSH key along its approved path.
    pub fn for_pin(device: &str, transport: Transport, name: &str, endpoint: Digest) -> Self {
        Self {
            device: Self::pin_id(device, name),
            transport,
            endpoint,
        }
    }

    /// The stable directory key shared by the collector and the inventory API.
    pub fn pin_id(device: &str, name: &str) -> InstanceId {
        let hash = sha256(
            &[
                b"rsim.trust-identity.v2\0".as_slice(),
                &(device.len() as u64).to_be_bytes(),
                device.as_bytes(),
                &(name.len() as u64).to_be_bytes(),
                name.as_bytes(),
            ]
            .concat(),
        );
        let mut id = [0; 16];
        id.copy_from_slice(&hash[..16]);
        InstanceId(id)
    }
}

pub struct Update {
    pub identity: Identity,
    pub inventory_version: u64,
    pub previous_pin: Option<Digest>,
    pub approved_pin: Digest,
    pub previous_policy: Option<Digest>,
    pub history: Digest,
    pub approver: InstanceId,
}

type PinIndex = BTreeMap<([u8; 16], &'static str), ([u8; 32], [u8; 32])>;

fn index(record: &Policy) -> Result<PinIndex> {
    let mut pins = BTreeMap::new();
    for (device, t) in &record.targets {
        for ((protocol, name), key) in &t.pins {
            let transport = match protocol {
                Protocol::Ssh => Transport::Ssh,
                Protocol::Tls => Transport::Tls,
            };
            let id = Identity::for_pin(device, transport, name, Digest(t.endpoint));
            if pins
                .insert(
                    (id.device.0, transport.name()),
                    (t.endpoint, sha256(key.as_bytes())),
                )
                .is_some()
            {
                return Err(Fault::Integrity);
            }
        }
    }
    Ok(pins)
}

fn commitment(pins: PinIndex) -> Digest {
    let mut map = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    for ((id, transport), (endpoint, pin)) in pins {
        for part in [&id[..], transport.as_bytes(), &endpoint[..], &pin[..]] {
            map.update(part);
        }
    }
    Digest(map.finish().as_ref().try_into().expect("SHA-256 width"))
}

/// An independent approval binds the actual encrypted candidate, including its
/// authenticated reference and DEK wrap. Do not regenerate it after approval.
pub struct Candidate {
    update: Update,
    previous: Option<(Identity, Digest)>,
    revision: u64,
    policy: Digest,
    sealed: Sealed,
    body: Vec<u8>,
}

impl Candidate {
    pub fn seal(update: Update, record: &Policy, generation: &Generation<'_>) -> Result<Self> {
        let policy = Zeroizing::new(record.encode().map_err(invalid)?);
        let digest = Digest(sha256(&policy));
        let previous = Self::validate_update(&update, record, digest)?;
        let sealed = generation
            .seal(Purpose::OperationalTrust, &policy)
            .map_err(invalid)?;
        let body = sealed.reference.encode().map_err(invalid)?;
        Ok(Self {
            previous,
            update,
            revision: record.revision,
            policy: digest,
            sealed,
            body,
        })
    }

    fn validate_update(
        update: &Update,
        record: &Policy,
        digest: Digest,
    ) -> Result<Option<(Identity, Digest)>> {
        let mut matched = false;
        for (device, t) in &record.targets {
            for ((protocol, name), key) in &t.pins {
                let transport = match protocol {
                    Protocol::Ssh => Transport::Ssh,
                    Protocol::Tls => Transport::Tls,
                };
                let id = Identity::for_pin(device, transport, name, Digest(t.endpoint));
                if id.device == update.identity.device && id.transport == update.identity.transport
                {
                    if matched
                        || id.endpoint != update.identity.endpoint
                        || t.history != update.history.0
                        || sha256(key.as_bytes()) != update.approved_pin.0
                    {
                        return Err(Fault::Forbidden);
                    }
                    matched = true;
                }
            }
        }
        if !matched
            || update.identity.device.0 == [0; 16]
            || update.approver.0 == [0; 16]
            || [
                update.approved_pin.0,
                update.history.0,
                update.identity.endpoint.0,
            ]
            .contains(&[0; 32])
            || update.previous_pin == Some(update.approved_pin)
            || update.previous_policy == Some(digest)
            || update.previous_pin == Some(Digest([0; 32]))
            || update.previous_policy == Some(Digest([0; 32]))
            || (update.previous_policy.is_none() && update.previous_pin.is_some())
        {
            return Err(Fault::Forbidden);
        }
        sql(update.inventory_version)?;
        // Undo precisely the proposed pin change. Before sealing a first
        // proposal there must be no other pins. On later changes compare the
        // reconstructed predecessor to the primary's whole approved index.
        let mut prior = index(record)?;
        let key = (update.identity.device.0, update.identity.transport.name());
        if let Some(old) = update.previous_pin {
            prior.insert(key, (update.identity.endpoint.0, old.0));
        } else {
            prior.remove(&key);
        }
        if update.previous_policy.is_none() {
            if record.revision != 1 || !prior.is_empty() {
                return Err(Fault::Forbidden);
            }
            return Ok(None);
        }
        let (&(device, transport), &(endpoint, _)) =
            prior.first_key_value().ok_or(Fault::Forbidden)?;
        let identity = Identity {
            device: InstanceId(device),
            transport: match transport {
                "ssh" => Transport::Ssh,
                "tls" => Transport::Tls,
                _ => return Err(Fault::Integrity),
            },
            endpoint: Digest(endpoint),
        };
        Ok(Some((identity, commitment(prior))))
    }

    /// Retain the exact encrypted candidate across the independent approval.
    pub fn stage(&self, store: &rsim_store::immutable::Store) -> Result<Digest> {
        store.put(&self.sealed).map_err(invalid)?;
        store.put_envelope(&self.body).map(Digest).map_err(invalid)
    }

    pub fn resume(
        store: &rsim_store::immutable::Store,
        staged: Digest,
        update: Update,
        revision: u64,
        digest: Digest,
        generation: &Generation<'_>,
        access: &impl Access,
    ) -> Result<Self> {
        let sealed = store.staged_policy(staged.0, access).map_err(invalid)?;
        access.check().map_err(invalid)?;
        let plaintext = generation
            .open(
                &sealed.reference,
                &sealed.payload,
                &sealed.wrap,
                MAX_PLAINTEXT,
            )
            .map_err(invalid)?;
        access.check().map_err(invalid)?;
        let record = Policy::decode(&plaintext, revision, digest.0).map_err(invalid)?;
        let previous = Self::validate_update(&update, &record, digest)?;
        let body = sealed.reference.encode().map_err(invalid)?;
        Ok(Self {
            previous,
            update,
            revision,
            policy: digest,
            sealed,
            body,
        })
    }

    pub fn target(&self, before: AuthorityTuple) -> Result<Digest> {
        let u = &self.update;
        if self.sealed.payload.get(6..22) != Some(before.installation.0.as_slice())
            || (before.trust_revision == 0) != u.previous_policy.is_none()
            || before.trust_revision.checked_add(1) != Some(self.revision)
            || before.writer == u.approver
        {
            return Err(Fault::Forbidden);
        }
        Ok(Digest(sha256(
            &[
                b"rsim.trust-target.v2\0".as_slice(),
                &before.installation.0,
                &before.trust_revision.to_be_bytes(),
                &u.identity.device.0,
                u.identity.transport.name().as_bytes(),
                &u.inventory_version.to_be_bytes(),
                &u.previous_pin.map_or([0; 32], |p| p.0),
                &u.approved_pin.0,
                &u.identity.endpoint.0,
                &u.previous_policy.map_or([0; 32], |p| p.0),
                &self.policy.0,
                &u.history.0,
                &u.approver.0,
                &sha256(&self.body),
                &self.sealed.reference.digest,
                &self.sealed.reference.wrap_digest,
            ]
            .concat(),
        )))
    }

    pub fn transition(&self, before: AuthorityTuple, job: Job) -> Result<Transition> {
        if job.purpose != JobPurpose::ReplacePin
            || job.subject == self.update.approver
            || job.delegation == Some(self.update.approver)
            || job.approval_revision != before.authorization.revision
            || job.target != self.target(before)?
        {
            return Err(Fault::Forbidden);
        }
        let change = Digest(sha256(
            &[
                b"rsim.trust-change.v2\0".as_slice(),
                &before.installation.0,
                &job.id.0,
                &job.subject.0,
                &job.delegation.map_or([0; 16], |id| id.0),
                &job.target.0,
                &job.idempotency.0,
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
        let trust_revision = before
            .trust_revision
            .checked_add(1)
            .ok_or(Fault::Integrity)?;
        sql(revision)?;
        sql(trust_revision)?;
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
            operation: job.id,
            kind: ChangeKind::DeviceTrust,
            predecessor: before,
            successor: AuthorityTuple {
                trust_revision,
                authorization: Position { revision, digest },
                ..before
            },
            change,
        })
    }

    async fn verify_previous(
        &self,
        tx: &Transaction<'_>,
        encoded: &str,
        claim: &Claim,
    ) -> Result<()> {
        let lease = claim.lease();
        let key = lease.key();
        let u = &self.update;
        if let Some((id, expected)) = self.previous {
            let previous = u.previous_policy.ok_or(Fault::Integrity)?;
            let row=tx.query_one(
                "SELECT pin_map FROM public.read_device_trust($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                &[&encoded,&&lease.lease_id()[..],&&lease.instance().0[..],&&lease.boot().0[..],
                &&key.id[..],&sql(key.version)?,&&id.device.0[..],&id.transport.name(),&&id.endpoint.0[..],&&previous.0[..]],
            ).await.map_err(denied)?;
            if row.try_get::<_, &[u8]>(0).map_err(invalid)? != expected.0 {
                return Err(Fault::Forbidden);
            }
        }
        Ok(())
    }

    async fn apply(
        &self,
        tx: &Transaction<'_>,
        encoded: &str,
        claim: &Claim,
        event: &[u8; 16],
        preflight: bool,
        digest: Digest,
    ) -> Result<()> {
        let lease = claim.lease();
        let key = lease.key();
        let job = claim.job();
        let u = &self.update;
        let row = tx.query_one(
            "SELECT public.change_device_trust($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,
             $9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)",
            &[&encoded, &&lease.lease_id()[..], &&lease.instance().0[..], &&lease.boot().0[..],
              &&key.id[..], &sql(key.version)?, &&job.id.0[..], &&job.subject.0[..],
              &job.delegation.as_ref().map(|id| &id.0[..]), &&job.idempotency.0[..],
              &&u.identity.device.0[..], &u.identity.transport.name(), &sql(u.inventory_version)?,
              &u.previous_pin.as_ref().map(|d| &d.0[..]), &&u.approved_pin.0[..], &&u.identity.endpoint.0[..],
              &u.previous_policy.as_ref().map(|d| &d.0[..]), &&self.policy.0[..], &&u.history.0[..],
              &&u.approver.0[..], &self.body, &self.sealed.payload, &self.sealed.wrap, &&event[..], &preflight],
        ).await.map_err(denied)?;
        if row.try_get::<_, &[u8]>(0).map_err(invalid)? != digest.0 {
            return Err(Fault::Integrity);
        }
        Ok(())
    }
}

/// A successful transition also finishes the job. A lost commit response
/// requires reconciliation by operation ID before any more work may start.
pub async fn commit(
    writer: &Db,
    authority: &Db,
    journal: &mut Journal,
    claim: &Claim,
    candidate: &Candidate,
) -> Result<Position> {
    claim.check()?;
    let lease = claim.lease();
    let expected = claim.tuple();
    let transition = candidate.transition(expected, claim.job())?;
    let digest = transition.successor.authorization.digest;
    let mut event = [0; 16];
    SystemRandom::new().fill(&mut event).map_err(lost)?;
    tokio::time::timeout(lease.remaining()?.min(Duration::from_secs(5)), async {
        let mut client = connect(writer).await?;
        let (actual, encoded) = primary(&client, expected).await?;
        if expected != actual || journal.head() != expected {
            return Err(Fault::Authority);
        }
        let tx = bounded(&mut client).await?;
        claim.check()?;
        candidate.verify_previous(&tx, &encoded, claim).await?;
        claim.check()?;
        candidate
            .apply(&tx, &encoded, claim, &event, true, digest)
            .await?;
        tx.rollback().await.map_err(lost)?;
        claim.check()?;
        let guard = lease.prepare_trust(journal, transition)?;
        let tx = bounded(&mut client).await?;
        guard.check(journal)?;
        candidate.verify_previous(&tx, &encoded, claim).await?;
        guard.check(journal)?;
        candidate
            .apply(&tx, &encoded, claim, &event, false, digest)
            .await?;
        guard.check(journal)?;
        tx.commit().await.map_err(lost)?;
        lease.record_commit();
        drop(client);
        drop(guard);
        reconcile(authority, journal, transition).await
    })
    .await
    .map_err(lost)?
}

pub async fn reconcile(
    authority: &Db,
    journal: &mut Journal,
    change: Transition,
) -> Result<Position> {
    if change.kind != ChangeKind::DeviceTrust {
        return Err(Fault::Forbidden);
    }
    if journal.is_remote() {
        if journal.reconcile(change, change.successor, Some(change), false)?
            != Reconciliation::Finalize
            || journal.next_denial().is_some()
        {
            return Err(Fault::Authority);
        }
        return Ok(change.successor.authorization);
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        let client = connect(authority).await?;
        let (actual, _) = primary(&client, change.successor).await?;
        if actual != change.successor {
            return Err(Fault::Authority);
        }
        let rows = client.query(
            "SELECT (h.predecessor).* FROM public.transition_history($1,$2) h
             JOIN public.verify_authority($1) i ON h.successor=i
             WHERE h.kind='trust' AND h.change_digest=$3 AND h.decision='allow' AND h.outcome='committed'",
            &[&&actual.installation.0[..], &&change.operation.0[..], &&change.change.0[..]],
        ).await.map_err(lost)?;
        let before = decode_primary(&rows, actual.installation, actual.primary, crate::schema_version())?;
        if before != change.predecessor
            || journal.reconcile(change, actual, Some(change), false)? != Reconciliation::Finalize
            || journal.next_denial().is_some() {
            return Err(Fault::Authority);
        }
        Ok(actual.authorization)
    }).await.map_err(lost)?
}

struct Opened {
    pin: Digest,
    bytes: Zeroizing<Vec<u8>>,
    pin_map: Digest,
    live_version: u64,
}

async fn open(
    writer: &Db,
    lease: &Lease,
    identity: Identity,
    policy: Digest,
    access: &impl Access,
) -> Result<Opened> {
    lease.check()?;
    access.check().map_err(lost)?;
    let before = lease.tuple();
    let key = lease.key();
    let row = tokio::time::timeout(lease.remaining()?.min(Duration::from_secs(5)), async {
        let mut client = connect(writer).await?;
        let (actual, encoded) = primary(&client, before).await?;
        if actual != before {
            return Err(Fault::Authority);
        }
        let tx = bounded(&mut client).await?;
        lease.check()?;
        let row = tx.query_one(
            "SELECT * FROM public.read_device_trust($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            &[&encoded, &&lease.lease_id()[..], &&lease.instance().0[..], &&lease.boot().0[..],
              &&key.id[..], &sql(key.version)?, &&identity.device.0[..], &identity.transport.name(),
              &&identity.endpoint.0[..], &&policy.0[..]],
        ).await.map_err(denied)?;
        tx.rollback().await.map_err(lost)?;
        Ok(row)
    }).await.map_err(lost)??;
    lease.check()?;
    let pin: &[u8] = row.try_get(0).map_err(invalid)?;
    let reference = Reference::decode(row.try_get(1).map_err(invalid)?).map_err(invalid)?;
    reference
        .require(Purpose::OperationalTrust)
        .map_err(invalid)?;
    let payload: &[u8] = row.try_get(2).map_err(invalid)?;
    let wrap: &[u8] = row.try_get(3).map_err(invalid)?;
    if payload.get(6..22) != Some(before.installation.0.as_slice()) {
        return Err(Fault::Integrity);
    }
    let id = reference.generation_id(wrap).map_err(invalid)?;
    let generation = access.generation(Scope::Generation, id).map_err(lost)?;
    let bytes = generation
        .open(&reference, payload, wrap, MAX_PLAINTEXT)
        .map_err(invalid)?;
    if sha256(&bytes) != policy.0 || pin == [0; 32] {
        return Err(Fault::Integrity);
    }
    access.check().map_err(lost)?;
    lease.check()?;
    let map: &[u8] = row.try_get(4).map_err(invalid)?;
    let version: i64 = row.try_get(5).map_err(invalid)?;
    Ok(Opened {
        pin: Digest(pin.try_into().map_err(invalid)?),
        bytes,
        pin_map: Digest(map.try_into().map_err(invalid)?),
        live_version: version.try_into().map_err(invalid)?,
    })
}

/// Check an approved fingerprint by exact identity and policy.
pub async fn read(
    writer: &Db,
    lease: &Lease,
    identity: Identity,
    policy: Digest,
    access: &impl Access,
) -> Result<Digest> {
    Ok(open(writer, lease, identity, policy, access).await?.pin)
}

/// Restore only the exact independently identified policy. Its encrypted
/// route and pin set must agree with the entire primary index before use.
pub async fn load(
    writer: &Db,
    lease: &Lease,
    identity: Identity,
    policy: Digest,
    access: &impl Access,
    inventory_version: u64,
) -> Result<Policy> {
    let opened = open(writer, lease, identity, policy, access).await?;
    if inventory_version != opened.live_version {
        return Err(Fault::Forbidden);
    }
    let record =
        Policy::decode(&opened.bytes, lease.tuple().trust_revision, policy.0).map_err(invalid)?;
    if commitment(index(&record)?) != opened.pin_map {
        return Err(Fault::Integrity);
    }
    access.check().map_err(lost)?;
    lease.check()?;
    Ok(record)
}
