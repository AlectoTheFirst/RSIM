//! Federation metadata is changed through interactive, separately approved
//! administration. Only the authenticated API peer can submit an SSO result.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as URL};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub slug: String,
    pub enabled: bool,
    pub protocol: crate::SsoProtocol,
    pub issuer: String,
    pub audience: String,
    pub login_url: String,
    pub token_url: Option<String>,
    pub group_attribute: String,
    pub verification_keys: Vec<String>,
    pub removal_key: Option<[u8; 32]>,
    pub propagation_seconds: u8,
}
impl Provider {
    pub(super) fn acceptable(&self) -> bool {
        crate::valid_provider_slug(&self.slug)
            && self.propagation_seconds <= 60
            && !self.verification_keys.is_empty()
            && self.verification_keys.len() <= 8
            && self
                .verification_keys
                .iter()
                .all(|v| !v.is_empty() && v.len() <= 8192)
            && self.removal_key != Some([0; 32])
            && self.login_url.starts_with("https://")
            && [
                &self.issuer,
                &self.audience,
                &self.login_url,
                &self.group_attribute,
            ]
            .iter()
            .all(|s| {
                !s.is_empty()
                    && s.len() <= 1024
                    && s.trim() == s.as_str()
                    && !s.chars().any(char::is_control)
            })
            && match self.protocol {
                crate::SsoProtocol::Oidc => {
                    self.issuer.starts_with("https://")
                        && self
                            .token_url
                            .as_ref()
                            .is_some_and(|s| s.starts_with("https://") && s.len() <= 1024)
                }
                crate::SsoProtocol::Saml => self.token_url.is_none(),
            }
    }
}

#[derive(Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub provider: Provider,
    pub revision: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    pub provider: String,
    pub revision: i64,
    pub subject: String,
    pub groups: Vec<String>,
    pub issued: i64,
    pub expires: i64,
    pub event: String,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    Provider { slug: String },
    Verified { assertion: Assertion },
    Removal { payload: String, signature: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Removal {
    provider: String,
    issuer: String,
    audience: String,
    revision: i64,
    subject: String,
    event: String,
    issued: i64,
}

fn denied<T>(_: T) -> Error {
    Error::Forbidden
}
async fn state(
    ctx: &mut Context,
    origin: &str,
    slug: &str,
    subject: &str,
) -> Result<(Configuration, Option<[u8; 16]>)> {
    if !crate::valid_provider_slug(slug) || subject.len() > 1024 {
        return Err(Error::Forbidden);
    }
    let tx = bounded(&mut ctx.client).await?;
    let row = tx
        .query_opt(
            "SELECT * FROM public.federation_state($1::text::public.installation,$2,$3,$4)",
            &[&ctx.expected, &origin, &slug, &subject],
        )
        .await
        .map_err(lost)?
        .ok_or(Error::Forbidden)?;
    tx.commit().await.map_err(lost)?;
    let policy: Provider = serde_json::from_value(row.try_get(0).map_err(lost)?).map_err(lost)?;
    if policy.slug != slug || !policy.enabled || !policy.acceptable() {
        return Err(Error::Forbidden);
    }
    let revision = row.try_get(1).map_err(lost)?;
    let subject = row
        .try_get::<_, Option<&[u8]>>(2)
        .map_err(lost)?
        .map(|x| x.try_into().map_err(lost))
        .transpose()?;
    Ok((
        Configuration {
            provider: policy,
            revision,
        },
        subject,
    ))
}

fn encoded(value: &Value) -> Result<Zeroizing<Vec<u8>>> {
    let result = Zeroizing::new(serde_json::to_vec(value).map_err(lost)?);
    if result.len() > 15_000 {
        return Err(Error::Oversize);
    }
    Ok(result)
}

pub(super) async fn exchange(
    db: &Db,
    journal: &mut Journal,
    origin: &str,
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let request: Message = serde_json::from_slice(body).map_err(denied)?;
    let mut ctx = Context::fresh(db, journal, Namespace::Live).await?;
    let (assertion, prior) = match request {
        Message::Provider { slug } => {
            let (cfg, _) = state(&mut ctx, origin, &slug, "").await?;
            return encoded(&json!(cfg));
        }
        Message::Verified { assertion } => {
            let (cfg, subject) =
                state(&mut ctx, origin, &assertion.provider, &assertion.subject).await?;
            if cfg.revision != assertion.revision {
                return Err(Error::Forbidden);
            }
            (assertion, subject)
        }
        Message::Removal { payload, signature } => {
            let bytes = URL.decode(payload).map_err(denied)?;
            let info: Removal = serde_json::from_slice(&bytes).map_err(denied)?;
            let (cfg, subject) = state(&mut ctx, origin, &info.provider, &info.subject).await?;
            let key = cfg.provider.removal_key.ok_or(Error::Forbidden)?;
            let signature = URL.decode(signature).map_err(denied)?;
            let message = [b"rsim.federation.removal.v1\0".as_slice(), &bytes].concat();
            if cfg.provider.issuer != info.issuer
                || cfg.provider.audience != info.audience
                || cfg.revision != info.revision
                || verify_approval(
                    key,
                    &message,
                    signature.as_slice().try_into().map_err(denied)?,
                )
                .is_err()
            {
                ctx.deny(48, Error::Forbidden).await?;
            }
            (
                Assertion {
                    provider: info.provider,
                    subject: info.subject,
                    revision: info.revision,
                    issued: info.issued,
                    expires: info.issued.saturating_add(300),
                    groups: Vec::new(),
                    event: info.event,
                },
                subject,
            )
        }
    };
    if assertion.subject.trim().is_empty()
        || assertion.subject.chars().any(char::is_control)
        || assertion.groups.len() > 512
        || assertion
            .groups
            .iter()
            .any(|g| g.trim().is_empty() || g.chars().count() > 256)
        || assertion.event.is_empty()
        || assertion.event.len() > 512
        || assertion.issued <= 0
        || assertion.expires <= assertion.issued
    {
        ctx.deny(48, Error::Forbidden).await?;
    }
    let actor = prior.unwrap_or(random()?);
    let credential = Secret::new()?;
    let verifier = crate::secret_hash(credential.expose());
    let data = json!(assertion);
    let mut preview_result = None;
    for preview in [true, false] {
        let allowed = preview_result.unwrap_or(false);
        let code = if allowed { 47 } else { 48 };
        let transition = ctx.transition(code, actor, &[body, &verifier])?;
        if !preview {
            ctx.decision(code, actor, transition.change, None).await?;
            journal.prepare(transition)?;
        }
        let tx = bounded(&mut ctx.client).await?;
        let result=tx.query_one(
          "SELECT public.apply_federation($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8)",
          &[&ctx.expected,&&ctx.op.0[..],&&actor[..],&data,&verifier,&&transition.change.0[..],&&ctx.outcome[..],&preview]).await;
        if preview {
            tx.rollback().await.map_err(lost)?;
            let Ok(row) = result else {
                ctx.deny(48, Error::Forbidden).await?;
                return Err(Error::Forbidden);
            };
            preview_result = Some(row.try_get(0).map_err(lost)?);
        } else {
            if result.map_err(lost)?.try_get::<_, bool>(0).map_err(lost)? != allowed {
                return Err(Error::Authority);
            }
            tx.commit().await.map_err(lost)?;
        }
    }
    reconcile_identity(db, journal).await?;
    if preview_result == Some(true) {
        encoded(&json!({"session":credential.expose()}))
    } else {
        encoded(&json!({"removed":true}))
    }
}
