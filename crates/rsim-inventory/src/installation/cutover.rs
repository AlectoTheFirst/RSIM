//! A one-use, owner-approved import to an enrolled empty destination.
//! The offline converter cannot talk to a live writer. The authority
//! handles only public metadata and independently sealed documents.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rsim_store::{
    Hash as Id,
    codec::{Descriptor, sha256},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub mod rollback;

pub const LIMIT: usize = 64 * 1024 * 1024;
pub const DOMAIN: &[u8] = b"rsim.cutover.owner.v1\0";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub subject: String,
    pub identity_revision: u64,
    pub object: String,
    pub name: Id,
    pub kind: String,
    pub sealed: String,
    pub expires: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub key: Id,
    pub version: u64,
    pub recipient: String,
    pub digest: Id,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub version: u32,
    pub site: String,
    pub source: Id,
    pub evidence: Id,
    pub history: Id,
    pub baseline: Id,
    pub graph: Id,
    pub descriptor: String,
    pub registry: String,
    pub publication_key: Id,
    pub registry_key: Id,
    pub index: Id,
    pub cycle: u64,
    pub time_ms: u64,
    pub checkpoint: bool,
    pub snapshot_inventory: u64,
    pub inventory_version: u64,
    pub inventory: String,
    pub dependencies: Vec<Dependency>,
    pub objects: Vec<Item>,
    pub requires_collection: bool,
}
fn live(id: Id) -> bool {
    id.0 != [0; 32]
}
fn item_id(text: &str) -> bool {
    text.len() == 32
        && text
            .as_bytes()
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
        && text.bytes().any(|b| b != b'0')
}
pub fn identifier(id: [u8; 16]) -> String {
    id.map(|b| format!("{b:02x}")).concat()
}
pub fn encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}
fn decode(value: &str, lo: usize, hi: usize) -> Result<Vec<u8>> {
    let data = B64.decode(value).map_err(lost)?;
    if !(lo..=hi).contains(&data.len()) {
        return Err(Error::Integrity);
    }
    Ok(data)
}
impl Package {
    pub fn check(&self, installation: [u8; 16], now: u64) -> Result<()> {
        if self.version != 1
            || self.site != identifier(installation)
            || ![
                self.source,
                self.history,
                self.evidence,
                self.baseline,
                self.graph,
                self.index,
                self.publication_key,
                self.registry_key,
            ]
            .into_iter()
            .all(live)
            || self.publication_key == self.registry_key
            || self.inventory_version == 0
            || self.inventory_version < self.snapshot_inventory
            || self.objects.len() > 65536
        {
            return Err(Error::Integrity);
        }
        let bytes = decode(&self.descriptor, 65, 4096)?;
        let signed = Descriptor::verify(
            &bytes,
            &self.publication_key.0,
            installation,
            1,
            self.graph.0,
        )
        .map_err(lost)?;
        signed
            .verify_registry(&decode(&self.registry, 65, 4096)?, &self.registry_key.0)
            .map_err(lost)?;
        let record = signed.record();
        let top = record.snapshot.ok_or(Error::Integrity)?;
        if record.parent != Some(self.baseline.0)
            || record.registry_revision != 1
            || record.writer_epoch != 1
            || record.recovery_epoch != 1
            || record.index.digest != self.index.0
            || top.cycle != self.cycle
            || top.time_ms != self.time_ms
            || top.checkpoint != self.checkpoint
            || top.inventory_version != self.snapshot_inventory
            || record.inventory_version != self.snapshot_inventory
        {
            return Err(Error::Integrity);
        }
        decode(&self.inventory, 41, 33554472)?;
        if self
            .dependencies
            .iter()
            .any(|d| d.version == 0 || !item_id(&d.recipient) || !live(d.key) || !live(d.digest))
        {
            return Err(Error::Integrity);
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut drafts = BTreeMap::new();
        for entry in &self.objects {
            if !item_id(&entry.object)
                || !item_id(&entry.subject)
                || entry.identity_revision == 0
                || !live(entry.name)
                || !ids.insert(&entry.object)
                || !names.insert((&entry.subject, &entry.kind, entry.name))
                || !matches!(
                    entry.kind.as_str(),
                    "scenario" | "suite" | "draft" | "saved_query"
                )
                || (entry.kind == "draft") != entry.expires.is_some()
            {
                return Err(Error::Integrity);
            }
            if let Some(until) = entry.expires {
                let n = drafts.entry(&entry.subject).or_insert(0u32);
                *n += 1;
                if *n > 8 || until <= now || until - now > 86400 {
                    return Err(Error::Forbidden);
                }
            }
            decode(&entry.sealed, 41, 8388648)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Import,
    Writer,
    Release,
    Hold,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Order {
    pub version: u32,
    pub site: [u8; 16],
    pub primary: [u8; 16],
    pub writer: [u8; 16],
    pub operation: [u8; 16],
    pub epoch: u64,
    pub writer_epoch: u64,
    pub authorization: Id,
    pub publication: Id,
    pub package: Id,
    pub owner: Id,
    pub step: Step,
    pub checks: BTreeMap<String, Id>,
    pub issued: u64,
    pub expires: u64,
}
impl Order {
    pub fn check(&self, now: u64) -> Result<()> {
        let expected: &[&str] = match self.step {
            Step::Import => &[
                "writer_fence",
                "rollback",
                "credentials",
                "revocations",
                "database",
                "authority",
                "provider",
                "registry",
                "store",
                "clients",
                "ingress",
                "contract",
                "full_incremental",
                "answers",
                "ownership",
                "trust",
                "freshness",
                "maintenance",
            ],
            Step::Writer => &[
                "authenticated_readers",
                "sole_writer",
                "fence",
                "api_answers",
                "retired_clients",
                "ingress",
            ],
            Step::Release => &[
                "unchanged",
                "changed",
                "new_backup",
                "cold_restore",
                "audit",
                "current_trust",
            ],
            Step::Hold => &["fence", "loss_review", "rollback_disposition"],
        };
        if self.version != 1
            || self.epoch == 0
            || self.writer_epoch == 0
            || [self.site, self.primary, self.writer, self.operation].contains(&[0; 16])
            || ![
                self.authorization,
                self.publication,
                self.package,
                self.owner,
            ]
            .into_iter()
            .all(live)
            || self.issued > now
            || self.expires <= now
            || self.expires - self.issued > 900
            || self.checks.len() != expected.len()
            || expected
                .iter()
                .any(|k| self.checks.get(*k).is_none_or(|id| !live(*id)))
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
    pub fn message(&self) -> Result<Vec<u8>> {
        Ok([DOMAIN, &serde_json::to_vec(self).map_err(lost)?].concat())
    }
    fn matches(&self, before: AuthorityTuple) -> bool {
        self.site == before.installation.0
            && self.primary == before.primary.0
            && self.writer == before.writer.0
            && self.epoch == before.recovery_epoch
            && self.writer_epoch == before.writer_epoch
            && self.authorization.0 == before.authorization.digest.0
            && self.publication.0 == before.publication.digest.0
            && before.enrollment_closed
    }
}
pub fn now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(lost)?
        .as_secs())
}

async fn reserve(ctx: &mut Context, code: u16, transition: &Transition) -> Result<audit::Receipt> {
    let request = audit::Request::new(audit::Decision {
        operation: ctx.op,
        actor: audit::ActorId(ctx.before.writer.0),
        delegation: None,
        resource: transition.change,
        action: 100 + code,
        permission: 1,
        reason: 0,
        outcomes: 1,
        key: None,
    })
    .map_err(audit_error)?;
    audit::reserve_audit(&mut ctx.client, ctx.before.installation, &request)
        .await
        .map_err(audit_error)
}

async fn refused(ctx: &mut Context, receipt: &audit::Receipt) -> Result<()> {
    let tx = bounded(&mut ctx.client).await?;
    let outcome = audit::Outcome::new(audit::Kind::Failed, 403).map_err(audit_error)?;
    audit::finish_action(tx, receipt.reservation().ok_or(Error::Integrity)?, &outcome)
        .await
        .map_err(audit_error)?;
    Err(Error::Forbidden)
}

pub async fn apply(
    db: &Db,
    journal: &mut Journal,
    order: &Order,
    sig: &[u8],
    packet: &[u8],
) -> Result<()> {
    let time = now()?;
    order.check(time)?;
    let mut ctx = Context::fresh(db, journal, Namespace::Live).await?;
    if !order.matches(ctx.before) || journal.pending().is_some() || packet.len() > LIMIT {
        return Err(Error::Forbidden);
    }
    let body = order.message()?;
    UnparsedPublicKey::new(&ED25519, order.owner.0)
        .verify(&body, sig)
        .map_err(|_| Error::Forbidden)?;
    ctx.op = OperationId(order.operation);
    let digest = sha256(&body);
    let before = ctx.before;
    let actor = before.writer.0;
    let code = match order.step {
        Step::Import => 60,
        Step::Writer => 61,
        Step::Release => 62,
        Step::Hold => 63,
    };
    let owner = &order.owner.0[..];
    if order.step != Step::Import {
        if !packet.is_empty() || before.state != State::Serving {
            return Err(Error::Forbidden);
        }
        let transition = ctx.transition(code, actor, &[&digest, sig])?;
        let receipt = reserve(&mut ctx, code, &transition).await?;
        let tx = bounded(&mut ctx.client).await?;
        let applied=tx.query_one(
            "SELECT public.advance_conversion($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8)",
            &[
                &ctx.expected,
                &&ctx.op.0[..],
                &i32::from(code),
                &owner,
                &&order.package.0[..],
                &&transition.change.0[..],
                &&ctx.outcome[..],
                &(order.expires as i64),
            ],
        )
        .await;
        if applied.is_err() {
            tx.rollback().await.map_err(lost)?;
            return refused(&mut ctx, &receipt).await;
        }
        // A refused SQL predicate must not strand an independent prepared
        // entry. The transaction is still invisible and cannot commit first.
        journal.prepare(transition)?;
        tx.commit().await.map_err(lost)?;
        return reconcile_identity(db, journal).await;
    }
    if before.state != State::Empty
        || before.publication.revision != 0
        || before.registry_revision != 1
        || before.recovery_epoch != 1
        || before.writer_epoch != 1
        || sha256(packet) != order.package.0
    {
        return Err(Error::Forbidden);
    }
    let p: Package = serde_json::from_slice(packet).map_err(|_| Error::Integrity)?;
    p.check(order.site, time)?;
    if p.baseline != order.publication
        || p.registry_key == order.owner
        || p.publication_key == order.owner
        || serde_json::to_vec(&p).map_err(lost)? != packet
    {
        return Err(Error::Integrity);
    }
    let successor = AuthorityTuple {
        state: State::Serving,
        publication: Position {
            revision: 1,
            digest: Digest(p.graph.0),
        },
        ..before
    };
    let change = Digest(sha256(
        &[
            b"rsim.import.v1\0".as_slice(),
            &order.site,
            &order.writer,
            &order.operation,
            &order.publication.0,
            &order.package.0,
            &digest,
            &ctx.outcome,
        ]
        .concat(),
    ));
    let transition = Transition {
        operation: ctx.op,
        kind: ChangeKind::Publish,
        predecessor: before,
        successor,
        change,
    };
    let receipt = reserve(&mut ctx, code, &transition).await?;
    let tx = bounded(&mut ctx.client).await?;
    let applied = tx
        .query_one(
            "SELECT public.promote_conversion($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8)",
            &[
                &ctx.expected,
                &&ctx.op.0[..],
                &owner,
                &packet,
                &&digest[..],
                &&change.0[..],
                &&ctx.outcome[..],
                &(order.expires as i64),
            ],
        )
        .await;
    if applied.is_err() {
        tx.rollback().await.map_err(lost)?;
        return refused(&mut ctx, &receipt).await;
    }
    // A refused SQL predicate must not strand an independent prepared
    // entry. The transaction is still invisible and cannot commit first.
    journal.prepare(transition)?;
    tx.commit().await.map_err(lost)?;
    crate::publication::reconcile_publication(db, journal, transition).await?;
    Ok(())
}
