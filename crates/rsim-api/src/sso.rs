//! Shared SSO runtime state, route dispatch, cookies and form encoding for
//! OIDC and SAML 2.0 flows.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsim_inventory::{
    FederatedSignIn, FederatedSignInInput, SESSION_MAX_SECONDS, SsoProtocol, SsoProviderRecord,
    new_secret,
};

use crate::auth::{client_addr, https, set_cookie};
use crate::handler::{Request, Response, State};
use crate::inventory::{allow, from_error};
use crate::oidc::{CachedOidc, PendingOidc};
use crate::problem::{Problem, problem};
use crate::saml::PendingSaml;

pub(crate) mod claims;

/// Cookie name binding an in-flight SSO request to the browser over HTTPS.
pub const SSO_COOKIE_HTTPS: &str = "__Host-rsim_sso";
/// Cookie name binding an in-flight SSO request to the browser over HTTP.
pub const SSO_COOKIE_HTTP: &str = "rsim_sso";

/// Maximum lifetime of an in-flight OIDC state or SAML AuthnRequest.
pub const PENDING_TTL: Duration = Duration::from_secs(600);
/// Maximum number of concurrent pending OIDC or SAML states held in memory.
pub const MAX_PENDING: usize = 10_000;

/// Runtime caches and pending login transactions for OIDC and SAML 2.0.
#[derive(Default)]
pub struct SsoRuntime {
    pub(crate) oidc_pending: Mutex<BTreeMap<String, PendingOidc>>,
    pub(crate) saml_pending: Mutex<BTreeMap<String, PendingSaml>>,
    pub(crate) oidc_cache: Mutex<BTreeMap<String, CachedOidc>>,
}

/// Dispatches requests under `/v1/auth/sso/{slug}/...`.
pub fn route_sso(state: &State, req: &Request, rest: &[&str]) -> Result<Response, Problem> {
    let inv = state
        .inventory
        .as_ref()
        .ok_or_else(|| problem(404, "no_inventory", "no inventory database".into()))?;
    let db = inv.db();
    match rest {
        [slug, "login"] => {
            allow(req, &["GET"])?;
            let Some(record) = inv.run(db.sso_provider(slug)).map_err(from_error)? else {
                return Ok(redirect_error("provider_not_found"));
            };
            if !record.provider.enabled {
                return Ok(redirect_error("provider_disabled"));
            }
            match record.provider.protocol {
                SsoProtocol::Oidc => crate::oidc::login(state, req, &record),
                SsoProtocol::Saml => crate::saml::login(state, req, &record),
            }
        }
        [slug, "callback"] => {
            allow(req, &["GET"])?;
            let Some(record) = inv.run(db.sso_provider(slug)).map_err(from_error)? else {
                return Ok(redirect_error("provider_not_found"));
            };
            if !record.provider.enabled {
                return Ok(redirect_error("provider_disabled"));
            }
            if record.provider.protocol != SsoProtocol::Oidc {
                return Ok(redirect_error("auth_failed"));
            }
            crate::oidc::callback(state, req, &record)
        }
        [slug, "metadata"] => {
            allow(req, &["GET"])?;
            let Some(record) = inv.run(db.sso_provider(slug)).map_err(from_error)? else {
                return Err(problem(
                    404,
                    "not_found",
                    format!("SSO provider {slug} does not exist"),
                ));
            };
            if record.provider.protocol != SsoProtocol::Saml {
                return Err(problem(
                    404,
                    "not_found",
                    format!("SSO provider {slug} is not a SAML provider"),
                ));
            }
            Ok(crate::saml::metadata(state, req, &record))
        }
        [slug, "acs"] => {
            allow(req, &["POST"])?;
            let Some(record) = inv.run(db.sso_provider(slug)).map_err(from_error)? else {
                return Ok(redirect_error("provider_not_found"));
            };
            if !record.provider.enabled {
                return Ok(redirect_error("provider_disabled"));
            }
            if record.provider.protocol != SsoProtocol::Saml {
                return Ok(redirect_error("auth_failed"));
            }
            crate::saml::acs(state, req, &record)
        }
        _ => Err(problem(
            404,
            "not_found",
            format!("{} is not a resource", req.path),
        )),
    }
}

/// External origin (`scheme://host[:port]`) of this server for `req`.
/// The `Host` header has already been validated by `check_host`.
pub(crate) fn public_origin(state: &State, req: &Request) -> String {
    if let Some(host) = req.headers.get("host") {
        for origin in &state.settings.public_origins {
            if let Some((_, h)) = origin.split_once("://")
                && h.eq_ignore_ascii_case(host)
            {
                return origin.trim_end_matches('/').to_string();
            }
        }
        let scheme = if https(state, req) { "https" } else { "http" };
        return format!("{scheme}://{host}");
    }
    if let Some(first) = state.settings.public_origins.first() {
        return first.trim_end_matches('/').to_string();
    }
    let scheme = if https(state, req) { "https" } else { "http" };
    format!("{scheme}://{}", state.settings.listen)
}

/// Redirects the browser back to `/` with a `?sso_error=<code>` query parameter.
pub(crate) fn redirect_error(code: &str) -> Response {
    Response {
        status: 302,
        headers: vec![
            ("location".into(), format!("/?sso_error={code}")),
            ("cache-control".into(), "no-store".into()),
        ],
        body: Vec::new(),
    }
}

/// Redirects the browser to `/` with a new session cookie and clears the
/// temporary SSO cookie.
pub(crate) fn redirect_signed_in(state: &State, req: &Request, session: &str) -> Response {
    Response {
        status: 302,
        headers: vec![
            ("location".into(), "/".into()),
            ("cache-control".into(), "no-store".into()),
            set_cookie(state, req, session, SESSION_MAX_SECONDS),
            set_sso_cookie(state, req, "", 0, false),
        ],
        body: Vec::new(),
    }
}

pub(crate) fn sso_cookie_name(state: &State, req: &Request) -> &'static str {
    if https(state, req) {
        SSO_COOKIE_HTTPS
    } else {
        SSO_COOKIE_HTTP
    }
}

pub(crate) fn read_sso_cookie<'a>(state: &State, req: &'a Request) -> Option<&'a str> {
    let name = sso_cookie_name(state, req);
    req.headers.get("cookie")?.split(';').find_map(|c| {
        let (k, v) = c.trim().split_once('=')?;
        (k == name && !v.is_empty()).then_some(v)
    })
}

pub(crate) fn set_sso_cookie(
    state: &State,
    req: &Request,
    value: &str,
    max_age: u64,
    same_site_none: bool,
) -> (String, String) {
    let is_https = https(state, req);
    let same_site = if is_https && same_site_none {
        "None"
    } else {
        "Lax"
    };
    let secure = if is_https { "; Secure" } else { "" };
    (
        "set-cookie".into(),
        format!(
            "{}={value}; Path=/; HttpOnly; SameSite={same_site}; Max-Age={max_age}{secure}",
            sso_cookie_name(state, req)
        ),
    )
}

/// Generates `n_bytes` cryptographically secure random bytes encoded as
/// URL-safe base64 without padding.
pub(crate) fn random_base64url(n_bytes: usize) -> Result<String, Problem> {
    let mut buf = vec![0u8; n_bytes];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| problem(500, "internal", "failed to generate random bytes".into()))?;
    Ok(URL_SAFE_NO_PAD.encode(&buf))
}

/// Generates `n_bytes` cryptographically secure random bytes encoded as
/// lowercase hexadecimal.
pub(crate) fn random_hex(n_bytes: usize) -> Result<String, Problem> {
    let mut buf = vec![0u8; n_bytes];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| problem(500, "internal", "failed to generate random bytes".into()))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Constant-time comparison of two byte slices.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Constant-time comparison of two UTF-8 strings.
pub(crate) fn eq_const_time(a: &str, b: &str) -> bool {
    ct_eq(a.as_bytes(), b.as_bytes())
}

/// Completes federated sign-in against the inventory database and returns a
/// redirect response setting the session cookie or an error query parameter.
pub(crate) fn complete_federated_sign_in(
    state: &State,
    req: &Request,
    record: &SsoProviderRecord,
    subject: &str,
    preferred_name: &str,
    groups: &[String],
    validity: (i64, i64),
) -> Result<Response, Problem> {
    let inv = state
        .inventory
        .as_ref()
        .ok_or_else(|| problem(404, "no_inventory", "no inventory database".into()))?;
    let client = client_addr(state, req);
    let (session, session_hash) = new_secret("").map_err(from_error)?;
    let input = FederatedSignInInput {
        provider_slug: &record.provider.slug,
        external_subject: subject,
        preferred_name,
        groups,
        session_hash: &session_hash,
        client_addr: &client,
    };
    match inv
        .run(
            inv.db()
                .verified_sign_in(&input, record, validity.0, validity.1),
        )
        .map_err(from_error)?
    {
        FederatedSignIn::Allowed(_) => Ok(redirect_signed_in(state, req, &session)),
        FederatedSignIn::GroupNotAllowed => Ok(redirect_error("group_not_allowed")),
        FederatedSignIn::UserDisabled => Ok(redirect_error("account_disabled")),
        FederatedSignIn::ProviderDisabled => Ok(redirect_error("provider_disabled")),
    }
}

/// Prunes expired entries and evicts oldest entries if the map exceeds
/// `MAX_PENDING`.
pub(crate) fn prune_pending<T>(map: &mut BTreeMap<String, T>, created_at: impl Fn(&T) -> Instant) {
    let now = Instant::now();
    map.retain(|_, v| now.duration_since(created_at(v)) <= PENDING_TTL);
    if map.len() >= MAX_PENDING {
        let mut by_age: Vec<(Instant, String)> = map
            .iter()
            .map(|(k, v)| (created_at(v), k.clone()))
            .collect();
        by_age.sort_by_key(|(t, _)| *t);
        let remove_count = map.len() - MAX_PENDING + 1;
        for (_, k) in by_age.into_iter().take(remove_count) {
            map.remove(&k);
        }
    }
}

/// Decodes an `application/x-www-form-urlencoded` body into key-value pairs.
pub(crate) fn parse_form_urlencoded(body: &[u8]) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    for (name, value) in url::form_urlencoded::parse(body) {
        if fields
            .insert(name.into_owned(), value.into_owned())
            .is_some()
        {
            return BTreeMap::new();
        }
    }
    fields
}

/// Encodes key-value pairs as `application/x-www-form-urlencoded`.
pub(crate) fn encode_form_urlencoded(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}
