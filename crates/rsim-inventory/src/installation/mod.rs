//! Standalone enrollment and identity changes witnessed by the authority.
//! The API only receives opaque session material and request-scoped permits.
mod access;
pub mod approvals;
pub mod channel;
pub mod cutover;
pub mod federation;
mod provision;
mod query;
mod recovery;
mod webauthn;
#[cfg(target_os = "linux")]
pub use recovery::link;

pub use crate::security::Fault as Error;
use crate::{
    Db, audit,
    authority::{Journal, Namespace},
    db::witness::{connect, read},
    security::{
        AuthorityTuple, ChangeKind, Digest, InstanceId, OperationId, Position, Reconciliation,
        State, Transition, primary::decode_primary,
    },
};
use aws_lc_rs::{
    digest::{Context as HashContext, SHA256},
    rand::{SystemRandom, generate},
    signature::{ED25519, UnparsedPublicKey},
};
pub use provision::{Installation, Packet, RegisteredKey, Reissue, Standalone};
pub use query::{
    Catalogue, Collection, Delivery, Document, Identity, Imported, IntegrationWorker,
    InventoryFrame, PendingCollection, QueryAction, QueryPermit, QueryTarget, Record, ReferenceKey,
    Release, SourceUpdate, SyncJob, WorkspaceKey, authorize_query, deny_request, expire_drafts,
};
pub use recovery::{Recovery, RecoveryAccess, Verification};
use std::time::{Duration, Instant};
use tokio_postgres::{Client, Transaction};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, Error>;

fn lost<T>(_: T) -> Error {
    Error::Authority
}
fn audit_error<T>(_: T) -> Error {
    Error::Audit
}

fn hash(fields: &[&[u8]]) -> [u8; 32] {
    let mut ctx = HashContext::new(&SHA256);
    for f in fields {
        ctx.update(f);
    }
    ctx.finish()
        .as_ref()
        .try_into()
        .expect("SHA-256 has 32 bytes")
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let bytes: [u8; N] = generate(&SystemRandom::new()).map_err(lost)?.expose();
    if bytes == [0; N] {
        return Err(Error::Integrity);
    }
    Ok(bytes)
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

pub struct Secret(Zeroizing<String>);
impl Secret {
    pub fn from_session(token: &str) -> Result<Self> {
        if token.len() != 64
            || !token
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::Forbidden);
        }
        Ok(Self(Zeroizing::new(token.to_owned())))
    }

    fn new() -> Result<Self> {
        Ok(Self(Zeroizing::new(crate::new_secret("").map_err(lost)?.0)))
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

fn proof(site: &[u8; 16], value: &str) -> [u8; 32] {
    hash(&[b"rsim.identity.credential.v2\0", site, value.as_bytes()])
}

fn verify_approval(owner: [u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<()> {
    UnparsedPublicKey::new(&ED25519, owner)
        .verify(message, signature)
        .map_err(|_| Error::Forbidden)
}

#[derive(Clone, Copy)]
pub struct Source([u8; 32]);
impl Source {
    pub fn digest(self) -> [u8; 32] {
        self.0
    }

    pub fn peer(peer: std::net::IpAddr) -> Self {
        Self(hash(&[
            b"rsim.source.v2\0",
            peer.to_canonical().to_string().as_bytes(),
        ]))
    }
}

struct Context {
    client: Client,
    before: AuthorityTuple,
    expected: String,
    op: OperationId,
    outcome: [u8; 16],
    namespace: Namespace,
}

impl Context {
    async fn fresh(db: &Db, journal: &Journal, namespace: Namespace) -> Result<Self> {
        let client = connect(db).await?;
        let (before, expected) = read(&client, journal.head()).await?;
        let checked =
            journal.verify_authority(before, InstanceId(random()?), InstanceId(random()?))?;
        if checked.namespace() != namespace {
            return Err(Error::Authority);
        }
        Ok(Self {
            client,
            before,
            expected,
            op: OperationId(random()?),
            outcome: random()?,
            namespace,
        })
    }

    fn transition(&self, code: u16, actor: [u8; 16], details: &[&[u8]]) -> Result<Transition> {
        let before = self.before;
        let revision = before
            .authorization
            .revision
            .checked_add(1)
            .filter(|v| *v <= i64::MAX as u64)
            .ok_or(Error::Integrity)?;
        let mut payload = Vec::new();
        for field in details {
            payload.extend_from_slice(&(field.len() as u64).to_be_bytes());
            payload.extend_from_slice(field);
        }
        let change = hash(&[
            b"rsim.identity.v2\0",
            &before.installation.0,
            &before.primary.0,
            &before.recovery_epoch.to_be_bytes(),
            &self.op.0,
            &actor,
            &code.to_be_bytes(),
            &self.outcome,
            &hash(&[&payload]),
        ]);
        let digest = hash(&[
            b"rsim.authority-chain.v2\0",
            &before.authorization.digest.0,
            &revision.to_be_bytes(),
            &change,
        ]);
        let mut successor = AuthorityTuple {
            authorization: Position {
                revision,
                digest: Digest(digest),
            },
            ..before
        };
        let kind = match code {
            10 => {
                successor.state = State::Empty;
                successor.enrollment_closed = true;
                ChangeKind::CloseEnrollment
            }
            12 | 14 => ChangeKind::Denial,
            13 => ChangeKind::ReissueEnrollment,
            15 | 16 | 18 => ChangeKind::RecoveryBinding,
            _ => ChangeKind::Grant,
        };
        Ok(Transition {
            operation: self.op,
            kind,
            predecessor: before,
            successor,
            change: Digest(change),
        })
    }

    async fn attempt(
        &mut self,
        code: u16,
        source: Source,
        name: &str,
        proof: &[u8],
        allow_local: bool,
    ) -> Result<Attempt> {
        let isolation = match self.namespace {
            Namespace::Live => None,
            Namespace::Recovery(id) => Some(id),
        };
        let tx = bounded(&mut self.client).await?;
        let row = tx
            .query_one(
                "SELECT * FROM public.identity_attempt($1::text::public.installation,
            $2,$3,$4,$5,$6,$7,$8,$9)",
                &[
                    &self.expected,
                    &&self.op.0[..],
                    &i32::from(code),
                    &&source.0[..],
                    &name,
                    &proof,
                    &isolation.as_ref().map(|n| &n[..]),
                    &allow_local,
                    &(code == 12).then_some(&self.outcome[..]),
                ],
            )
            .await
            .map_err(lost)?;
        tx.commit().await.map_err(lost)?;
        let actor: Option<&[u8]> = row.try_get(1).map_err(lost)?;
        Ok(Attempt {
            status: row.try_get(0).map_err(lost)?,
            actor: actor.map(|a| a.try_into().map_err(lost)).transpose()?,
            phc: row
                .try_get::<_, Option<String>>(2)
                .map_err(lost)?
                .map(Zeroizing::new),
        })
    }

    async fn deny(&mut self, code: u16, reason: Error) -> Result<()> {
        self.decision(code, [0; 16], Digest(random()?), Some(reason))
            .await?;
        Err(reason)
    }

    async fn decision(
        &mut self,
        code: u16,
        actor: [u8; 16],
        resource: Digest,
        denied: Option<Error>,
    ) -> Result<()> {
        let request = audit::Request::new(audit::Decision {
            operation: self.op,
            actor: audit::ActorId(actor),
            delegation: None,
            resource,
            action: 100 + code,
            permission: u16::from(denied.is_none()),
            reason: denied.map_or(0, Error::http_status),
            outcomes: u8::from(denied.is_none()),
            key: None,
        })
        .map_err(audit_error)?;
        audit::reserve_audit(&mut self.client, self.before.installation, &request)
            .await
            .map_err(audit_error)?;
        Ok(())
    }

    async fn local(mut self, db: &Db, journal: &mut Journal, change: Local<'_>) -> Result<()> {
        let Local {
            code,
            actor,
            name,
            password,
            proof,
            token,
        } = change;
        let transition = self.transition(
            code,
            actor,
            &[name.as_bytes(), password.as_bytes(), proof, token],
        )?;
        self.decision(code, actor, transition.change, None).await?;
        journal.prepare(transition)?;
        let tx = bounded(&mut self.client).await?;
        tx.query_one("SELECT public.local_identity($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            &[&self.expected,&&self.op.0[..],&&actor[..],&i32::from(code),&name,&password,&proof,&token,
                &&transition.change.0[..],&&self.outcome[..]]).await.map_err(lost)?;
        tx.commit().await.map_err(lost)?;
        reconcile_identity(db, journal).await
    }
}

struct Attempt {
    status: i32,
    actor: Option<[u8; 16]>,
    phc: Option<Zeroizing<String>>,
}

impl Attempt {
    fn valid(&self) -> Result<()> {
        match self.status {
            200 => Ok(()),
            429 => Err(Error::Limited),
            _ => Err(Error::MissingIdentity),
        }
    }

    async fn password(&self, password: &str) -> Result<[u8; 32]> {
        if self.status == 429 {
            return Err(Error::Limited);
        }
        let password = Zeroizing::new(password.to_string());
        let hash = self.phc.clone();
        let proved = tokio::task::spawn_blocking(move || {
            if let Some(phc) = hash {
                if crate::verify_password(&password, &phc) {
                    return Some(phc_digest(&phc));
                }
            } else {
                crate::verify_nothing(&password);
            }
            None
        })
        .await
        .map_err(lost)?;
        self.valid()?;
        proved.ok_or(Error::MissingIdentity)
    }
}

fn phc_digest(phc: &str) -> [u8; 32] {
    hash(&[phc.as_bytes()])
}

async fn password_hash(password: &str) -> Result<Zeroizing<String>> {
    crate::check_password(password).map_err(|_| Error::Forbidden)?;
    let password = Zeroizing::new(password.to_owned());
    tokio::task::spawn_blocking(move || crate::hash_password(&password).map(Zeroizing::new))
        .await
        .map_err(lost)?
        .map_err(lost)
}

struct Local<'a> {
    code: u16,
    actor: [u8; 16],
    name: &'a str,
    password: &'a str,
    proof: &'a [u8],
    token: &'a [u8],
}

pub async fn enroll(
    db: &Db,
    journal: &mut Journal,
    source: Source,
    credential: &str,
    name: &str,
    password: &str,
) -> Result<[u8; 16]> {
    let mut ctx = Context::fresh(db, journal, Namespace::Live).await?;
    if ctx.before.state != State::Enrolling
        || !crate::valid_user_name(name)
        || crate::check_password(password).is_err()
    {
        ctx.deny(10, Error::Forbidden).await?;
    }
    let verifier = proof(&ctx.before.installation.0, credential);
    if let Err(e) = ctx
        .attempt(10, source, name, &verifier, false)
        .await?
        .valid()
    {
        ctx.deny(10, e).await?;
    }
    let phc = password_hash(password).await?;
    let actor = random()?;
    ctx.local(
        db,
        journal,
        Local {
            code: 10,
            actor,
            name,
            password: &phc,
            proof: &verifier,
            token: &[],
        },
    )
    .await?;
    Ok(actor)
}

pub async fn sign_in(
    db: &Db,
    journal: &mut Journal,
    source: Source,
    name: &str,
    password: &str,
) -> Result<Secret> {
    let mut ctx = Context::fresh(db, journal, Namespace::Live).await?;
    if !matches!(ctx.before.state, State::Serving | State::Empty)
        || name.len() > 256
        || password.len() > 4096
    {
        ctx.deny(11, Error::Forbidden).await?;
    }
    let attempt = ctx.attempt(11, source, name, &[], false).await?;
    let proof = match attempt.password(password).await {
        Ok(proof) => proof,
        Err(e) => {
            ctx.deny(11, e).await?;
            return Err(e);
        }
    };
    let actor = attempt.actor.ok_or(Error::Authority)?;
    let phc = password_hash(password).await?;
    let session = Secret::new()?;
    ctx.local(
        db,
        journal,
        Local {
            code: 11,
            actor,
            name,
            password: &phc,
            proof: &proof,
            token: &crate::secret_hash(session.expose()),
        },
    )
    .await?;
    Ok(session)
}

pub async fn logout(
    db: &Db,
    journal: &mut Journal,
    source: Source,
    credential: &str,
) -> Result<()> {
    logout_measured(
        db,
        journal,
        source,
        credential,
        &mut LogoutTiming::default(),
    )
    .await
}

/// Elapsed time in each sign-out phase. A missing duration means that the
/// phase did not return. A measured phase can have returned an error.
#[derive(Debug, Default)]
pub struct LogoutTiming {
    pub authorize: Option<Duration>,
    pub audit: Option<Duration>,
    pub prepare: Option<Duration>,
    pub apply: Option<Duration>,
    pub commit: Option<Duration>,
    pub reconcile: Option<Duration>,
}

async fn measure<T>(elapsed: &mut Option<Duration>, work: impl Future<Output = T>) -> T {
    let start = Instant::now();
    let result = work.await;
    *elapsed = Some(start.elapsed());
    result
}

/// Keep phase timings with the authority caller, outside the identity reply.
pub async fn logout_measured(
    db: &Db,
    journal: &mut Journal,
    source: Source,
    credential: &str,
    timing: &mut LogoutTiming,
) -> Result<()> {
    *timing = LogoutTiming::default();
    let start = Instant::now();
    let mut ctx = Context::fresh(db, journal, Namespace::Live).await?;
    if !matches!(ctx.before.state, State::Serving | State::Empty) {
        ctx.deny(12, Error::Forbidden).await?;
    }
    let token = crate::secret_hash(credential);
    let attempt = ctx.attempt(12, source, "", &token, false).await?;
    if let Err(e) = attempt.valid() {
        ctx.deny(12, e).await?;
    }
    let actor = attempt.actor.ok_or(Error::Authority)?;
    let selector = hash(&[b"rsim.logout.v1\0", &token]);
    let change = ctx.transition(12, actor, &[&selector])?;
    timing.authorize = Some(start.elapsed());
    measure(
        &mut timing.audit,
        ctx.decision(12, actor, change.change, None),
    )
    .await?;
    let start = Instant::now();
    let prepared = journal.prepare(change);
    timing.prepare = Some(start.elapsed());
    prepared?;
    complete_logout(&mut ctx.client, &ctx.expected, change, timing).await?;
    measure(&mut timing.reconcile, reconcile_identity(db, journal)).await
}

async fn complete_logout(
    client: &mut Client,
    expected: &str,
    change: Transition,
    timing: &mut LogoutTiming,
) -> Result<()> {
    let tx = measure(&mut timing.apply, async {
        let tx = bounded(client).await?;
        tx.query_one(
            "SELECT public.complete_logout($1::text::public.installation,$2,$3)",
            &[&expected, &&change.operation.0[..], &&change.change.0[..]],
        )
        .await
        .map_err(lost)?;
        Ok::<_, Error>(tx)
    })
    .await?;
    measure(&mut timing.commit, tx.commit()).await.map_err(lost)
}

/// Run only with the live authority stopped and clients fenced. A pending
/// sign-out may still need its transaction. No other change is submitted.
pub async fn repair_identity(db: &Db, journal: &mut Journal) -> Result<()> {
    let pending = journal.pending().ok_or(Error::Authority)?;
    if journal.head() != pending.predecessor || journal.next_denial().is_some() {
        return Err(Error::Authority);
    }
    if pending.kind == ChangeKind::Denial {
        let mut client = connect(db).await?;
        let (actual, expected) = read(&client, pending.predecessor).await?;
        if actual == pending.predecessor {
            let next = pending.successor.authorization;
            let digest = hash(&[
                b"rsim.authority-chain.v2\0",
                &actual.authorization.digest.0,
                &next.revision.to_be_bytes(),
                &pending.change.0,
            ]);
            if next.digest != Digest(digest)
                || journal.reconcile(pending, actual, None, true)? != Reconciliation::CarryForward
            {
                return Err(Error::Authority);
            }
            // The installation row lock serializes with a late original
            // commit. A changed predecessor or existing history refuses it.
            complete_logout(
                &mut client,
                &expected,
                pending,
                &mut LogoutTiming::default(),
            )
            .await?;
        }
    }
    reconcile_identity(db, journal).await
}

/// Finalize only a committed change with the exact predecessor and successor.
pub async fn reconcile_identity(db: &Db, journal: &mut Journal) -> Result<()> {
    let pending = journal.pending().ok_or(Error::Authority)?;
    let client = connect(db).await?;
    let (actual, _) = read(&client, pending.successor).await?;
    if actual != pending.successor {
        return Err(Error::Authority);
    }
    let rows=client.query("SELECT (h.predecessor).* FROM public.transition_history($1,$2) h
        JOIN public.verify_authority($1) i ON i=h.successor
        WHERE h.change_digest=$3 AND h.target_digest=sha256(h.actor_id)
          AND h.decision='allow' AND h.outcome='committed' AND h.kind IN ('grant','denial','close_enrollment','recovery')",
        &[&&actual.installation.0[..],&&pending.operation.0[..],&&pending.change.0[..]]).await.map_err(lost)?;
    let before = decode_primary(
        &rows,
        actual.installation,
        actual.primary,
        crate::schema_version(),
    )?;
    if before != pending.predecessor
        || journal.reconcile(pending, actual, Some(pending), false)? != Reconciliation::Finalize
        || journal.next_denial().is_some()
    {
        return Err(Error::Authority);
    }
    Ok(())
}
