//! Shared SSO runtime state, route dispatch, cookies, form encoding and
//! outbound HTTP/HTTPS client for OIDC and SAML 2.0 flows.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use ring::rand::{SecureRandom, SystemRandom};
use rsim_inventory::{
    FederatedSignIn, FederatedSignInInput, SESSION_MAX_SECONDS, SsoProtocol, SsoProviderRecord,
    new_secret,
};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::auth::{client_addr, https, set_cookie};
use crate::handler::{Request, Response, State};
use crate::inventory::{allow, decode, from_error};
use crate::oidc::{CachedOidc, PendingOidc};
use crate::problem::{Problem, problem};
use crate::saml::PendingSaml;

/// Cookie name binding an in-flight SSO request to the browser over HTTPS.
pub const SSO_COOKIE_HTTPS: &str = "__Host-rsim_sso";
/// Cookie name binding an in-flight SSO request to the browser over HTTP.
pub const SSO_COOKIE_HTTP: &str = "rsim_sso";

/// Maximum lifetime of an in-flight OIDC state or SAML AuthnRequest.
pub const PENDING_TTL: Duration = Duration::from_secs(600);
/// Maximum number of concurrent pending OIDC or SAML states held in memory.
pub const MAX_PENDING: usize = 10_000;
/// Maximum outbound HTTP response size for OIDC discovery, JWKS, token and
/// userinfo replies.
const MAX_OUTBOUND_BODY: usize = 2 * 1024 * 1024;
/// Timeout for outbound TCP/TLS connect and request exchange.
const OUTBOUND_TIMEOUT: Duration = Duration::from_secs(15);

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
            let slug = decode(slug)?;
            let Some(record) = inv.run(db.sso_provider(&slug)).map_err(from_error)? else {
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
            let slug = decode(slug)?;
            let Some(record) = inv.run(db.sso_provider(&slug)).map_err(from_error)? else {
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
            let slug = decode(slug)?;
            let Some(record) = inv.run(db.sso_provider(&slug)).map_err(from_error)? else {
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
            let slug = decode(slug)?;
            let Some(record) = inv.run(db.sso_provider(&slug)).map_err(from_error)? else {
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
        .run(inv.db().federated_sign_in(&input))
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
    url::form_urlencoded::parse(body)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// Encodes key-value pairs as `application/x-www-form-urlencoded`.
pub(crate) fn encode_form_urlencoded(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

/// Returns true for loopback hosts where plain HTTP is permitted for local
/// tests and development.
fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1"
}

fn tls_connector(ca_file: Option<&str>) -> Result<TlsConnector, String> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca_file.map(str::trim).filter(|s| !s.is_empty()) {
        let pem = std::fs::read(path).map_err(|e| format!("failed to read ca_file {path}: {e}"))?;
        let mut added = 0usize;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let der = cert.map_err(|e| format!("invalid PEM certificate in {path}: {e}"))?;
            roots
                .add(der)
                .map_err(|e| format!("invalid CA certificate in {path}: {e}"))?;
            added += 1;
        }
        if added == 0 {
            return Err(format!("no certificates found in ca_file {path}"));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS protocol config error: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Sends a single HTTP/1.1 request over TLS (or plain HTTP to loopback only)
/// without following redirects.
pub(crate) async fn http_request(
    method: &str,
    raw_url: &str,
    headers: &[(&str, &str)],
    body: Option<Vec<u8>>,
    ca_file: Option<&str>,
) -> Result<(u16, Vec<u8>), String> {
    let parsed = Url::parse(raw_url).map_err(|e| format!("invalid URL: {e}"))?;
    let scheme = parsed.scheme();
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL has no host".to_string())?;
    let use_tls = match scheme {
        "https" => true,
        "http" if is_loopback_host(host) => false,
        "http" => {
            return Err("plain HTTP is only permitted for loopback hosts".into());
        }
        other => return Err(format!("unsupported URL scheme {other}")),
    };
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "URL has no port".to_string())?;
    let authority = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let mut path_and_query = parsed.path().to_string();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let req_method =
        hyper::Method::from_bytes(method.as_bytes()).map_err(|e| format!("invalid method: {e}"))?;
    let mut builder = hyper::Request::builder()
        .method(req_method)
        .uri(&path_and_query)
        .header("host", &authority)
        .header("accept", "application/json")
        .header("connection", "close");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let payload = body.unwrap_or_default();
    if !payload.is_empty() {
        builder = builder.header("content-length", payload.len().to_string());
    }
    let request = builder
        .body(Full::new(Bytes::from(payload)))
        .map_err(|e| format!("failed to build HTTP request: {e}"))?;

    let addr = format!("{host}:{port}");
    let work = async {
        let tcp = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("TCP connect to {addr} failed: {e}"))?;
        let resp = if use_tls {
            let connector = tls_connector(ca_file)?;
            let server_name = ServerName::try_from(host.to_string())
                .map_err(|e| format!("invalid TLS server name {host}: {e}"))?;
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| format!("TLS handshake to {addr} failed: {e}"))?;
            let (mut sender, conn) = http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|e| format!("HTTP/1.1 handshake failed: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(request)
                .await
                .map_err(|e| format!("HTTP request failed: {e}"))?
        } else {
            let (mut sender, conn) = http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| format!("HTTP/1.1 handshake failed: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(request)
                .await
                .map_err(|e| format!("HTTP request failed: {e}"))?
        };
        let status = resp.status().as_u16();
        let bytes = Limited::new(resp.into_body(), MAX_OUTBOUND_BODY)
            .collect()
            .await
            .map_err(|e| format!("failed to read HTTP response body: {e}"))?
            .to_bytes()
            .to_vec();
        Ok::<(u16, Vec<u8>), String>((status, bytes))
    };

    tokio::time::timeout(OUTBOUND_TIMEOUT, work)
        .await
        .map_err(|_| "outbound HTTP request timed out".to_string())?
}
