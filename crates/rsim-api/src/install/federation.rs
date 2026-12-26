//! Public-client OIDC with PKCE or signed SAML. The only cross-site
//! endpoint consumes a single pending request and accepts form POST only.
use super::*;
use crate::{oidc, saml, sso};
use rsim_inventory::{
    SsoProtocol,
    installation::federation::{Configuration, Message},
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use url::Url;
use zeroize::Zeroizing;

const START: &str = "/v1/auth/federation/start";
const CALLBACK: &str = "/v1/auth/federation/callback";
const REMOVE: &str = "/v1/auth/federation/removal";
const COOKIE_NAME: &str = "__Host-rsim_federation";

#[derive(Default)]
pub(super) struct Pending(Mutex<BTreeMap<String, Flow>>);
struct Flow {
    cfg: Configuration,
    nonce: String,
    cookie: Zeroizing<String>,
    verifier: Zeroizing<String>,
    started: Instant,
}

fn opaque_error<T>(_: T) -> Fault {
    Fault::Forbidden
}
fn url(value: &str) -> Result<Url> {
    let url = Url::parse(value).map_err(opaque_error)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Fault::Forbidden);
    }
    Ok(url)
}
fn cookie(req: &Request) -> Result<&str> {
    let mut found = None;
    for pair in req
        .headers
        .get("cookie")
        .ok_or(Fault::Forbidden)?
        .split(';')
    {
        let (key, value) = pair.trim().split_once('=').ok_or(Fault::Forbidden)?;
        if key == COOKIE_NAME && found.replace(value).is_some() {
            return Err(Fault::Forbidden);
        }
    }
    found.ok_or(Fault::Forbidden)
}

async fn send(
    authority: &impl Exchange,
    peer: Source,
    origin: &str,
    message: Message,
) -> Result<Value> {
    let body = Zeroizing::new(serde_json::to_vec(&message).map_err(opaque_error)?);
    let response = authority.control(peer, origin, "", &body, 21).await?;
    Ok(Value::Object(response))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    provider: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Removal {
    payload: String,
    signature: String,
}

fn random() -> Result<String> {
    sso::random_base64url(32).map_err(|_| Fault::Authority)
}

impl Pilot {
    async fn start(
        &self,
        authority: &impl Exchange,
        source: Source,
        req: &Request,
    ) -> Result<Response> {
        self.validate(req)?;
        let Start { provider: slug } = serde_json::from_slice(&req.body).map_err(opaque_error)?;
        let cfg: Configuration = serde_json::from_value(
            send(authority, source, &self.origin, Message::Provider { slug }).await?,
        )
        .map_err(opaque_error)?;
        let callback = format!("{}{CALLBACK}", self.origin);
        let id = format!("_{}", random()?);
        let flow = Flow {
            cfg,
            nonce: random()?,
            verifier: Zeroizing::new(random()?),
            cookie: Zeroizing::new(random()?),
            started: Instant::now(),
        };
        let p = &flow.cfg.provider;
        let mut endpoint = url(&p.login_url)?;
        match p.protocol {
            SsoProtocol::Oidc => {
                url(&p.issuer)?;
                url(p.token_url.as_deref().ok_or(Fault::Forbidden)?)?;
                endpoint
                    .query_pairs_mut()
                    .append_pair("response_type", "code")
                    .append_pair("response_mode", "form_post")
                    .append_pair("client_id", &p.audience)
                    .append_pair("redirect_uri", &callback)
                    .append_pair("scope", "openid groups")
                    .append_pair("state", &id)
                    .append_pair("nonce", &flow.nonce)
                    .append_pair("code_challenge", &oidc::pkce_s256(&flow.verifier))
                    .append_pair("code_challenge_method", "S256");
            }
            SsoProtocol::Saml => {
                let request = saml::authn_request(&id, &p.login_url, &callback, &p.audience);
                endpoint
                    .query_pairs_mut()
                    .append_pair("SAMLRequest", &request)
                    .append_pair("RelayState", &id);
            }
        }
        let mut out = response(
            200,
            serde_json::to_vec(&json!({"redirect":endpoint.as_str()})).map_err(opaque_error)?,
        );
        out.headers.push((
            "Set-Cookie".into(),
            format!(
                "{COOKIE_NAME}={}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=300",
                flow.cookie.as_str()
            ),
        ));
        let mut store = self.federation.0.lock().map_err(opaque_error)?;
        store.retain(|_, f| f.started.elapsed() < Duration::from_secs(300));
        if store.len() >= 1024 {
            return Err(Fault::Limited);
        }
        store.insert(id, flow);
        Ok(out)
    }

    async fn callback(
        &self,
        authority: &impl Exchange,
        source: Source,
        req: &Request,
    ) -> Result<Response> {
        if req
            .headers
            .get("content-type")
            .and_then(|v| v.split(';').next())
            != Some("application/x-www-form-urlencoded")
        {
            return Err(Fault::Forbidden);
        }
        let fields = sso::parse_form_urlencoded(&req.body);
        let id = match (fields.get("state"), fields.get("RelayState")) {
            (Some(k), None) | (None, Some(k)) if k.len() <= 64 => k,
            _ => return Err(Fault::Forbidden),
        };
        let cookie = cookie(req)?;
        let flow = {
            let mut store = self.federation.0.lock().map_err(opaque_error)?;
            let pending = store.get(id).ok_or(Fault::Forbidden)?;
            if !sso::eq_const_time(cookie, &pending.cookie)
                || pending.started.elapsed() >= Duration::from_secs(300)
                || req.headers.get("origin")
                    != Some(
                        &url(&pending.cfg.provider.login_url)?
                            .origin()
                            .ascii_serialization(),
                    )
            {
                return Err(Fault::Forbidden);
            }
            store.remove(id).ok_or(Fault::Forbidden)?
        };
        let callback = format!("{}{CALLBACK}", self.origin);
        let assertion = match flow.cfg.provider.protocol {
            SsoProtocol::Oidc
                if fields.contains_key("state")
                    && !fields.contains_key("error")
                    && fields
                        .get("iss")
                        .is_none_or(|s| s == &flow.cfg.provider.issuer) =>
            {
                let code = fields
                    .get("code")
                    .filter(|s| !s.is_empty() && s.len() <= 4096)
                    .ok_or(Fault::Forbidden)?;
                oidc::pinned_assertion(&flow.cfg, &flow.nonce, &flow.verifier, code, &callback)
                    .await
                    .ok_or(Fault::Forbidden)?
            }
            SsoProtocol::Saml if fields.contains_key("RelayState") => {
                let blob = fields.get("SAMLResponse").ok_or(Fault::Forbidden)?;
                saml::pinned_assertion(&flow.cfg, id, &callback, blob).ok_or(Fault::Forbidden)?
            }
            _ => return Err(Fault::Forbidden),
        };
        if flow.started.elapsed() >= Duration::from_secs(300) {
            return Err(Fault::Forbidden);
        }
        let mut value = send(
            authority,
            source,
            &self.origin,
            Message::Verified { assertion },
        )
        .await?;
        let mut out = response(303, vec![]);
        out.headers.push(("Location".into(), "/".into()));
        out.headers.push((
            "Set-Cookie".into(),
            format!("{COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0"),
        ));
        let header = if let Value::String(secret) = value["session"].take() {
            let raw = Zeroizing::new(secret);
            let session = Secret::from_session(&raw)?;
            format!(
                "{COOKIE}={}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=300",
                session.expose()
            )
        } else if value["removed"] == true {
            format!("{COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0")
        } else {
            return Err(Fault::Authority);
        };
        out.headers.push(("Set-Cookie".into(), header));
        Ok(out)
    }

    pub(super) async fn federation(
        &self,
        authority: &impl Exchange,
        req: &Request,
    ) -> Result<Response> {
        let source = Source::peer(req.peer.ok_or(Fault::Forbidden)?);
        if req.method != "POST"
            || !req.query.is_empty()
            || req.headers.get("host") != Some(&self.host)
            || req.headers.keys().any(|k| {
                k == "forwarded"
                    || k.starts_with("x-forwarded-")
                    || matches!(
                        k.as_str(),
                        "authorization"
                            | "proxy-authorization"
                            | "content-encoding"
                            | "x-real-ip"
                            | "trailer"
                    )
            })
        {
            return Err(Fault::Forbidden);
        }
        let _slot = self.admit(req, Pool::Authentication, opaque(&source.digest()))?;
        match req.path.as_str() {
            START => self.start(authority, source, req).await,
            CALLBACK => self.callback(authority, source, req).await,
            REMOVE
                if req.headers.get("content-type").map(String::as_str)
                    == Some("application/json")
                    && !req.headers.contains_key("cookie")
                    && req.body.len() <= 8192 =>
            {
                let Removal { payload, signature } =
                    serde_json::from_slice(&req.body).map_err(opaque_error)?;
                let answer = send(
                    authority,
                    source,
                    &self.origin,
                    Message::Removal { payload, signature },
                )
                .await?;
                if answer["removed"] != true {
                    return Err(Fault::Authority);
                }
                Ok(response(204, Vec::new()))
            }
            _ => Err(Fault::Forbidden),
        }
    }
}
