//! Interactive administration. The authority binds one use of a challenge
//! to the live head, peer, browser session, origin and exact typed action.
use super::{
    webauthn::{self, Assertion, Factor, Registration},
    *,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as URL};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroize;

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Intent {
    Login {
        account: String,
    },
    Register,
    RemoveFactor {
        handle: String,
    },
    Enterprise,
    Issue {
        name: String,
        scopes: Vec<String>,
        tables: Vec<String>,
        days: u32,
    },
    Revoke {
        handle: String,
    },
    User {
        name: String,
        tier: String,
        enabled: bool,
        own_tokens: bool,
        reset: bool,
    },
    Tier {
        name: String,
        scopes: Vec<String>,
        tables: Option<Vec<String>>,
        own_tokens: bool,
    },
    Provider {
        provider: federation::Provider,
    },
    Service {
        service: String,
        instance: String,
        owner: String,
        purpose: u8,
        key: String,
        version: i64,
        expires: i64,
        retiring: Option<String>,
        enabled: bool,
    },
    Schedule {
        version: i64,
        policy: String,
        interval_seconds: u32,
        expires: i64,
        enabled: bool,
    },
    ConfirmPin {
        job: String,
        target: String,
        request: String,
    },
    DisableUser {
        subject: String,
    },
    RetireTier {
        name: String,
    },
    RetireProvider {
        provider: String,
    },
    RetireMapping {
        provider: String,
        group: String,
        tier: String,
    },
    RevokeDelegation {
        subject: String,
        handle: String,
    },
    ReviewBackup {
        sequence: i64,
        marker: String,
        envelope: String,
        receipt: String,
        evidence: String,
        decision: String,
        drill: Option<String>,
    },
    HoldBackup {
        sequence: i64,
        marker: String,
        until: i64,
        evidence: String,
    },
    AbandonBackup {
        sequence: i64,
        marker: String,
        pin: String,
        holder: String,
        state: String,
        evidence: String,
    },
    ExpireBackup {
        sequence: i64,
        marker: String,
        pin: String,
        holder: String,
        state: String,
        successor: i64,
        proof: String,
        evidence: String,
    },
    ReclaimServicePin {
        graph: String,
        holder: String,
        pin: String,
        service: String,
        kind: String,
        evidence: String,
    },
    AbandonBackupPin {
        graph: String,
        pin: String,
        holder: String,
        evidence: String,
    },
    Settings {
        local_enabled: bool,
        sso_token_max_days: u32,
    },
    Approve {
        target: String,
    },
    Share {
        object: String,
        subject: String,
        revision: i64,
        enabled: bool,
        write: bool,
    },
    Integration {
        object: String,
        target: String,
        revision: i64,
        enabled: bool,
        expires: i64,
    },
    Unmask {
        target: String,
    },
    Mapping {
        provider: String,
        group: String,
        tier: String,
        own_tokens: bool,
        enabled: bool,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    intent: Intent,
    password: Option<String>,
    response: Option<Response>,
}
impl Drop for Request {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    attempt: String,
    assertion: Option<Assertion>,
    registration: Option<Registration>,
    owner_signature: Option<String>,
    second_signature: Option<String>,
    reviewer_signature: Option<String>,
    new_password: Option<String>,
}
impl Drop for Response {
    fn drop(&mut self) {
        self.new_password.zeroize();
    }
}

fn forbidden<T>(_: T) -> Error {
    Error::Forbidden
}
fn hex(value: &[u8]) -> String {
    value.iter().map(|b| format!("{b:02x}")).collect()
}
fn handle(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|v| v.is_ascii_hexdigit() && !v.is_ascii_uppercase())
}
fn digest_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes().any(|b| b != b'0')
        && s.bytes()
            .all(|v| v.is_ascii_hexdigit() && !v.is_ascii_uppercase())
}
fn identifier(s: &str) -> bool {
    !s.is_empty() && s.len() <= 100 && s.trim() == s && !s.chars().any(char::is_control)
}
fn tables(list: &[String]) -> bool {
    list.len() <= 512
        && list.iter().all(|s| {
            identifier(s)
                && s.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                })
        })
}
fn scopes(list: &[String], permitted: &[&str]) -> bool {
    !list.is_empty()
        && list.len() <= permitted.len()
        && list
            .iter()
            .enumerate()
            .all(|(i, s)| permitted.contains(&s.as_str()) && !list[..i].contains(s))
}
impl Intent {
    fn code(&self) -> Result<u16> {
        Ok(match self {
            Self::Login { account } if crate::valid_user_name(account) => 31,
            Self::Register => 32,
            Self::RemoveFactor { handle: id } if handle(id) => 33,
            Self::Enterprise => 34,
            Self::Issue {
                name,
                scopes: s,
                tables: t,
                days,
            } if identifier(name)
                && (1..=90).contains(days)
                && scopes(s, &crate::TOKEN_SCOPES)
                && !s.iter().any(|x| x == crate::SCOPE_ADMIN)
                && tables(t) =>
            {
                35
            }
            Self::Revoke { handle: id } if handle(id) => 36,
            Self::User { name, tier, .. }
                if crate::valid_user_name(name) && crate::valid_tier_name(tier) =>
            {
                37
            }
            Self::Tier {
                name,
                scopes: s,
                tables: t,
                ..
            } if crate::valid_tier_name(name)
                && scopes(s, &crate::SCOPES)
                && t.as_deref().is_none_or(tables) =>
            {
                38
            }
            Self::Provider { provider } if provider.acceptable() => 40,
            Self::Schedule {
                version,
                policy,
                interval_seconds: 10..=86400,
                expires,
                ..
            } if *version > 0
                && *expires > 0
                && policy.len() == 64
                && policy.bytes().all(|v| v.is_ascii_hexdigit()) =>
            {
                41
            }
            Self::ConfirmPin {
                job,
                target,
                request,
            } if handle(job)
                && [target, request]
                    .into_iter()
                    .all(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())) =>
            {
                41
            }
            Self::DisableUser { subject } if handle(subject) => 41,
            Self::RetireTier { name } if crate::valid_tier_name(name) => 41,
            Self::RetireProvider { provider } if crate::valid_provider_slug(provider) => 41,
            Self::RetireMapping {
                provider,
                group,
                tier,
            } if crate::valid_provider_slug(provider)
                && identifier(group)
                && crate::valid_tier_name(tier) =>
            {
                41
            }
            Self::RevokeDelegation {
                subject,
                handle: id,
            } if handle(subject) && handle(id) => 41,
            Self::ReviewBackup {
                sequence,
                marker,
                envelope,
                receipt,
                evidence,
                decision,
                drill,
            } if *sequence > 0
                && [marker, envelope, receipt, evidence]
                    .iter()
                    .all(|d| digest_id(d))
                && match decision.as_str() {
                    "restore_verified" => drill
                        .as_ref()
                        .is_some_and(|s| handle(s) && s.bytes().any(|b| b != b'0')),
                    "integrity_checked" | "quarantined" => drill.is_none(),
                    _ => false,
                } =>
            {
                41
            }
            Self::HoldBackup {
                sequence,
                marker,
                until,
                evidence,
            } if *sequence > 0 && *until > 0 && digest_id(marker) && digest_id(evidence) => 41,
            Self::AbandonBackup {
                sequence,
                marker,
                pin,
                holder,
                state,
                evidence,
            } if *sequence > 0
                && digest_id(marker)
                && handle(pin)
                && handle(holder)
                && matches!(
                    state.as_str(),
                    "copying" | "copied" | "integrity_checked" | "quarantined"
                )
                && digest_id(evidence) =>
            {
                41
            }
            Self::ExpireBackup {
                sequence,
                marker,
                pin,
                holder,
                state,
                successor,
                proof,
                evidence,
            } if *sequence > 0
                && successor > sequence
                && digest_id(marker)
                && handle(pin)
                && handle(holder)
                && matches!(state.as_str(), "restore_verified" | "quarantined")
                && digest_id(proof)
                && digest_id(evidence) =>
            {
                41
            }
            Self::ReclaimServicePin {
                graph,
                holder,
                pin,
                service,
                kind,
                evidence,
            } if digest_id(graph)
                && handle(holder)
                && handle(pin)
                && digest_id(evidence)
                && matches!(
                    (service.as_str(), kind.as_str()),
                    ("rsim_api", "read" | "build")
                        | ("rsim_collector", "read" | "publish")
                        | ("rsim_rotation", "rotation")
                ) =>
            {
                41
            }
            Self::AbandonBackupPin {
                graph,
                pin,
                holder,
                evidence,
            } if digest_id(graph) && handle(pin) && handle(holder) && digest_id(evidence) => 41,
            Self::Settings {
                sso_token_max_days: 1..=90,
                ..
            } => 41,
            Self::Approve { target }
                if target.len() == 64
                    && target
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) =>
            {
                44
            }
            Self::Share {
                object,
                subject,
                revision,
                ..
            } if handle(object) && handle(subject) && *revision > 0 => 45,
            Self::Integration {
                object,
                target,
                revision,
                expires,
                ..
            } if handle(object)
                && *revision > 0
                && *expires > 0
                && target.len() == 64
                && target.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                46
            }
            Self::Unmask { target }
                if target.len() == 64 && target.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                42
            }
            Self::Service {
                service,
                instance,
                owner,
                purpose,
                key,
                version,
                expires,
                retiring,
                enabled,
            } if identifier(service)
                && handle(instance)
                && handle(owner)
                && key.len() == 64
                && key.bytes().all(|b| b.is_ascii_hexdigit())
                && *purpose > 0
                && *version > 0
                && *expires > 0
                && retiring.as_deref().is_none_or(handle)
                && (*enabled || retiring.as_ref() == Some(instance)) =>
            {
                43
            }
            Self::Mapping {
                provider,
                group,
                tier,
                ..
            } if crate::valid_provider_slug(provider)
                && identifier(group)
                && crate::valid_tier_name(tier) =>
            {
                39
            }
            _ => return Err(Error::Forbidden),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    handle: String,
    key: Factor,
}

struct Validation {
    subject: [u8; 16],
    owner: [u8; 32],
    factors: Vec<Stored>,
    require_uv: bool,
    local: bool,
    challenge: [u8; 32],
    started: i64,
    password_version: Option<[u8; 32]>,
}

impl Validation {
    fn verify(
        &mut self,
        code: u16,
        origin: &str,
        response: &Response,
        signers: Option<[[u8; 32]; 2]>,
        data: &mut Value,
    ) -> Result<()> {
        if signers.is_none()
            && (response.second_signature.is_some() || response.reviewer_signature.is_some())
        {
            return Err(Error::Forbidden);
        }
        if let Some(assertion) = response.assertion.as_ref() {
            let item = self
                .factors
                .iter_mut()
                .find(|f| f.key.id == assertion.credential)
                .ok_or(Error::Forbidden)?;
            data["previous"] = json!(item.key);
            item.key
                .advance(assertion, origin, &self.challenge, &self.subject)?;
            data["factor"] = json!(item.handle);
            data["advanced"] = json!(item.key);
        } else if self.require_uv || (!self.local && code != 32) {
            return Err(Error::Forbidden);
        }
        let mut new_key = [0; 32];
        if code == 32 {
            let reg = response.registration.as_ref().ok_or(Error::Forbidden)?;
            let factor = reg.validate(origin, &self.challenge, &self.subject)?;
            new_key = hash(&[&factor.public_key, &hash(&[factor.id.as_bytes()])]);
            data["registration"] = json!(factor);
        } else if response.registration.is_some() {
            return Err(Error::Forbidden);
        }
        if !matches!(code, 31 | 35 | 36 | 42) {
            let signature: [u8; 64] = URL
                .decode(
                    response
                        .owner_signature
                        .as_deref()
                        .ok_or(Error::Forbidden)?,
                )
                .map_err(forbidden)?
                .try_into()
                .map_err(forbidden)?;
            let message = [
                b"rsim.offline.approve.v1\0".as_slice(),
                &self.challenge,
                &new_key,
            ]
            .concat();
            verify_approval(self.owner, &message, &signature)?;
            if let Some([second, reviewer]) = signers {
                for (key, value) in [
                    (second, &response.second_signature),
                    (reviewer, &response.reviewer_signature),
                ] {
                    let signature = URL
                        .decode(value.as_deref().ok_or(Error::Forbidden)?)
                        .map_err(forbidden)?
                        .try_into()
                        .map_err(forbidden)?;
                    verify_approval(key, &message, &signature)?;
                }
            }
            data["approved_by"] = json!(hex(&self.owner));
        }
        Ok(())
    }
}

fn encode(value: &Value) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(lost)?);
    if bytes.len() > 15000 {
        return Err(Error::Oversize);
    }
    Ok(bytes)
}

struct ApprovedAccess<'a> {
    actor: [u8; 16],
    code: u16,
    session: Option<&'a [u8]>,
    target: [u8; 32],
    data: &'a Value,
}

impl Context {
    async fn challenge(
        &mut self,
        req: &Request,
        source: Source,
        site: &str,
        code: u16,
        session: Option<&[u8]>,
        target: [u8; 32],
    ) -> Result<Validation> {
        let name = match &req.intent {
            Intent::Login { account } => account.as_str(),
            _ => "",
        };
        let finishing = req.response.is_some();
        let tx = bounded(&mut self.client).await?;
        let row=tx.query_one("SELECT * FROM public.access_attempt($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9)",
            &[&self.expected,&&self.op.0[..],&i32::from(code),&&source.0[..],&name,&session,&&target[..],&site,&finishing])
            .await.map_err(|e| match e.code().map(|code| code.code()) {
                Some("P5211") => Error::Forbidden,
                _ => lost(e),
            })?;
        tx.commit().await.map_err(lost)?;
        let attempt = Attempt {
            status: row.try_get(0).map_err(lost)?,
            actor: None,
            phc: row
                .try_get::<_, Option<String>>(2)
                .map_err(lost)?
                .map(Zeroizing::new),
        };
        let local = row
            .try_get::<_, Option<bool>>(9)
            .map_err(lost)?
            .unwrap_or(false);
        let password_version = if code == 31 || (finishing && local) {
            let Some(password) = req.password.as_deref().filter(|s| !s.is_empty()) else {
                attempt.valid()?;
                return Err(Error::MissingIdentity);
            };
            Some(attempt.password(password).await?)
        } else {
            attempt.valid()?;
            None
        };
        let subject: [u8; 16] = row
            .try_get::<_, &[u8]>(1)
            .map_err(lost)?
            .try_into()
            .map_err(lost)?;
        let started: i64 = row.try_get(3).map_err(lost)?;
        let factors = serde_json::from_value(row.try_get(4).map_err(lost)?).map_err(lost)?;
        let owner = row
            .try_get::<_, &[u8]>(6)
            .map_err(lost)?
            .try_into()
            .map_err(lost)?;
        let challenge = hash(&[
            b"rsim.webauthn.v1\0",
            &hash(&[&crate::authority::initial_record(self.before)]),
            &self.op.0,
            &subject,
            &started.to_be_bytes(),
            &target,
        ]);
        Ok(Validation {
            subject,
            owner,
            local,
            require_uv: row.try_get(5).map_err(lost)?,
            factors,
            challenge,
            started,
            password_version,
        })
    }

    async fn apply(
        mut self,
        db: &Db,
        journal: &mut Journal,
        approved: ApprovedAccess<'_>,
    ) -> Result<()> {
        let ApprovedAccess {
            actor,
            code,
            session,
            target,
            data,
        } = approved;
        let bytes = Zeroizing::new(serde_json::to_vec(data).map_err(lost)?);
        let transition = self.transition(code, actor, &[&target, &hash(&[&bytes])])?;
        for preview in [true, false] {
            if !preview {
                self.decision(code, actor, transition.change, None).await?;
                journal.prepare(transition)?;
            }
            let tx = bounded(&mut self.client).await?;
            let result=tx.query_one(
                "SELECT public.apply_access($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                &[&self.expected,&&self.op.0[..],&&actor[..],&i32::from(code),&&target[..],&session,data,
                 &&transition.change.0[..],&&self.outcome[..],&preview]).await;
            if preview {
                tx.rollback().await.map_err(lost)?;
                if !result.is_err_and(|e| e.code().is_some_and(|c| c.code() == "P3801")) {
                    self.deny(code, Error::Forbidden).await?;
                    return Err(Error::Forbidden);
                }
            } else {
                result.map_err(lost)?;
                tx.commit().await.map_err(lost)?;
            }
        }
        reconcile_identity(db, journal).await
    }
}

pub(super) async fn exchange(
    db: &Db,
    journal: &mut Journal,
    source: Source,
    origin: &str,
    session: &str,
    body: &[u8],
    approvals: Option<&approvals::Approvals>,
) -> Result<Zeroizing<Vec<u8>>> {
    if body.len() > 14336
        || origin.len() > 255
        || !origin.starts_with("https://")
        || !origin.is_ascii()
    {
        return Err(Error::Forbidden);
    }
    let req: Request = serde_json::from_slice(body).map_err(forbidden)?;
    let code = req.intent.code()?;
    if matches!(code, 32 | 34 | 40) {
        webauthn::rp(origin)?;
    }
    let mut ctx = Context::fresh(db, journal, Namespace::Live).await?;
    // A repeated attempt is a distinct denial. Never let a caller choose
    // the operation ID used for a new audit receipt.
    let receipt = ctx.op;
    if !matches!(ctx.before.state, State::Serving | State::Empty) {
        return Err(Error::Forbidden);
    }
    // A data response cannot clear a cookie because a newer sign-in may
    // have happened since the request. Bind a stale cookie to both phases
    // of fresh login. The primary rejects any still-active credential.
    let ticket = if session.is_empty() {
        if code != 31 {
            return Err(Error::Forbidden);
        }
        None
    } else {
        Some(hash(&[Secret::from_session(session)?.expose().as_bytes()]))
    };
    if let Some(answer) = &req.response {
        ctx.op = OperationId(
            URL.decode(&answer.attempt)
                .map_err(forbidden)?
                .try_into()
                .map_err(forbidden)?,
        );
    }
    let spec = serde_json::to_vec(&req.intent).map_err(lost)?;
    let digest = hash(&[
        b"rsim.step.v1\0",
        &source.0,
        &hash(&[origin.as_bytes()]),
        &ticket.unwrap_or_default(),
        &hash(&[&spec]),
    ]);
    let session = ticket.as_ref().map(|v| &v[..]);
    let mut validated = match ctx
        .challenge(&req, source, origin, code, session, digest)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            ctx.op = receipt;
            ctx.deny(code, e).await?;
            return Err(e);
        }
    };
    let signers = if matches!(req.intent, Intent::ReviewBackup { .. }) {
        let keys = match approvals {
            Some(policy) => {
                policy
                    .review_keys(&ctx, validated.owner, validated.subject)
                    .await
            }
            None => Err(Error::Forbidden),
        };
        match keys {
            Ok(pair) => Some(pair),
            Err(e) => {
                ctx.op = receipt;
                ctx.deny(code, e).await?;
                return Err(e);
            }
        }
    } else {
        None
    };
    let Some(answer) = req.response.as_ref() else {
        // The offline station authenticates the exact action and installation
        // independently of the browser that transports the challenge.
        let mut review = None;
        if !matches!(code, 31 | 35 | 36 | 42) {
            let mut statement = json!({
                "installation":hex(&ctx.before.installation.0),"origin":origin,"subject":hex(&validated.subject),
                "owner":hex(&validated.owner),"started":validated.started,"intent":req.intent,
                "challenge":URL.encode(validated.challenge)
            });
            if let Some(keys) = signers {
                statement["backup_signers"] = json!(keys.map(|key| hex(&key)));
            }
            let body = serde_json::to_vec(&statement).map_err(lost)?;
            review = Some(URL.encode(journal.sign_access_review(ctx.before, body)?));
        }
        return encode(
            &json!({"attempt":URL.encode(ctx.op.0),"subject":URL.encode(validated.subject),
            "challenge":URL.encode(validated.challenge),"user_verification":validated.require_uv||(!validated.local&&code!=32),
            "password_required":validated.local,
            "credentials":validated.factors.iter().map(|f|json!({"id":f.key.id,"handle":f.handle})).collect::<Vec<_>>(),
            "approval":!matches!(code,31|35|36|42),"review":review,"expires_in":298}),
        );
    };
    let mut data = json!({"intent":req.intent,"origin":origin});
    if let Err(e) = validated.verify(code, origin, answer, signers, &mut data) {
        ctx.op = receipt;
        ctx.deny(code, e).await?;
        return Err(e);
    }
    if signers.is_some() {
        data["intent"]["review_operation"] = json!(hex(&ctx.op.0));
    }
    let mut result = json!({"handle":hex(&ctx.op.0)});
    if let Some(h) = validated.password_version {
        data["password_version"] = json!(hex(&h));
    }
    if code == 31 || matches!(req.intent, Intent::User { reset: true, .. }) {
        let password = if code == 31 {
            req.password.as_deref()
        } else {
            answer.new_password.as_deref()
        }
        .ok_or(Error::Forbidden)?;
        let phc = password_hash(password).await?;
        data["password_phc"] = json!(phc.as_str());
    } else if answer.new_password.is_some() {
        return Err(Error::Forbidden);
    }
    if matches!(code, 31 | 35) {
        let secret = Secret::new()?;
        let wire = if code == 31 {
            secret.expose().to_owned()
        } else {
            format!("{}{}", crate::TOKEN_PREFIX, secret.expose())
        };
        data["verifier"] = json!(hex(&crate::secret_hash(&wire)));
        result[if code == 31 { "session" } else { "token" }] = Value::String(wire);
    }
    ctx.apply(
        db,
        journal,
        ApprovedAccess {
            actor: validated.subject,
            code,
            session,
            target: digest,
            data: &data,
        },
    )
    .await?;
    encode(&result)
}

#[cfg(test)]
mod backup_tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn backup_review_needs_all_three_pinned_signatures_on_one_challenge() {
        let keys = [(); 3].map(|_| Ed25519KeyPair::generate().unwrap());
        let [owner, second, reviewer]: [[u8; 32]; 3] = keys
            .each_ref()
            .map(|k| k.public_key().as_ref().try_into().unwrap());
        let mut approval = Validation {
            subject: [7; 16],
            owner,
            factors: Vec::new(),
            require_uv: false,
            local: true,
            challenge: random().unwrap(),
            started: 1,
            password_version: None,
        };
        let message = [
            b"rsim.offline.approve.v1\0".as_slice(),
            &approval.challenge,
            &[0; 32],
        ]
        .concat();
        let [one, two, three] = keys
            .each_ref()
            .map(|k| URL.encode(k.sign(&message).as_ref()));
        let mut answer = Response {
            attempt: URL.encode([13; 16]),
            assertion: None,
            registration: None,
            new_password: None,
            owner_signature: Some(one),
            second_signature: Some(two.clone()),
            reviewer_signature: Some(three.clone()),
        };
        let accepted = |check: &mut Validation, r: &Response| {
            check
                .verify(
                    41,
                    "https://operator.test",
                    r,
                    Some([second, reviewer]),
                    &mut json!({}),
                )
                .is_ok()
        };
        assert!(accepted(&mut approval, &answer));
        answer.reviewer_signature = None;
        assert!(!accepted(&mut approval, &answer));
        answer.reviewer_signature = Some(two);
        assert!(!accepted(&mut approval, &answer));
        answer.reviewer_signature = Some(three);
        approval.challenge[0] ^= 1;
        assert!(!accepted(&mut approval, &answer));
        approval.challenge[0] ^= 1;
        approval.require_uv = true;
        assert!(!accepted(&mut approval, &answer));
    }
}
