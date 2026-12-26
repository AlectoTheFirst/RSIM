//! OpenID Connect Authorization Code Flow with PKCE (S256), discovery,
//! JWKS caching and JWT signature verification over `aws-lc-rs`.

use std::collections::BTreeMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsim_inventory::SsoProviderRecord;
use serde::Deserialize;
use serde_json::{Map, Value};
use url::Url;

use crate::handler::{Request, Response, State};
use crate::http_client::sso_request;
use crate::problem::Problem;
use crate::sso::{
    PENDING_TTL, complete_federated_sign_in, encode_form_urlencoded, eq_const_time, prune_pending,
    public_origin, random_base64url, read_sso_cookie, redirect_error, set_sso_cookie,
};

const CACHE_TTL: Duration = Duration::from_secs(3600);
const JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

pub(crate) struct PendingOidc {
    pub(crate) provider: SsoProviderRecord,
    pub(crate) nonce: String,
    pub(crate) code_verifier: String,
    pub(crate) redirect_uri: String,
    pub(crate) cookie_token: String,
    pub(crate) created_at: Instant,
}

#[derive(Clone)]
pub(crate) struct CachedOidc {
    pub(crate) discovery: OidcDiscovery,
    pub(crate) discovery_at: Instant,
    pub(crate) jwks: Option<JwksDocument>,
    pub(crate) jwks_at: Option<Instant>,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct OidcDiscovery {
    pub(crate) issuer: String,
    pub(crate) authorization_endpoint: String,
    pub(crate) token_endpoint: String,
    pub(crate) jwks_uri: String,
    #[serde(default)]
    pub(crate) userinfo_endpoint: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct JwksDocument {
    pub(crate) keys: Vec<Jwk>,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Jwk {
    pub(crate) kty: String,
    #[serde(default)]
    pub(crate) kid: Option<String>,
    #[serde(default, rename = "use")]
    pub(crate) use_: Option<String>,
    #[serde(default)]
    pub(crate) alg: Option<String>,
    #[serde(default)]
    pub(crate) n: Option<String>,
    #[serde(default)]
    pub(crate) e: Option<String>,
    #[serde(default)]
    pub(crate) crv: Option<String>,
    #[serde(default)]
    pub(crate) x: Option<String>,
    #[serde(default)]
    pub(crate) y: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug)]
enum JwtError {
    UnknownKid,
    Invalid,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Computes the PKCE S256 code challenge for `verifier`.
pub(crate) fn pkce_s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()).as_ref())
}

fn same_authority(issuer: &Url, url: &Url) -> bool {
    issuer.origin() == url.origin()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https"
            || (url.scheme() == "http" && url.host_str() == Some("127.0.0.1")))
}

async fn fetch_discovery(
    state: &State,
    issuer_url: &str,
    ca_file: Option<&str>,
) -> Result<OidcDiscovery, String> {
    let key = format!("{issuer_url}\0{ca_file:?}");
    {
        let cache = state
            .sso
            .oidc_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = cache.get(&key)
            && entry.discovery_at.elapsed() < CACHE_TTL
        {
            return Ok(entry.discovery.clone());
        }
    }
    let issuer = Url::parse(issuer_url).map_err(|_| "invalid issuer")?;
    if issuer.query().is_some() || !same_authority(&issuer, &issuer) {
        return Err("invalid issuer".into());
    }
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer_url.trim_end_matches('/')
    );
    let (status, body) = sso_request("GET", &url, &[], None, ca_file).await?;
    if status != 200 {
        return Err(format!("OIDC discovery returned HTTP {status}"));
    }
    let doc: OidcDiscovery =
        serde_json::from_slice(&body).map_err(|e| format!("invalid OIDC discovery JSON: {e}"))?;
    if doc.issuer != issuer_url
        || [
            &doc.authorization_endpoint,
            &doc.token_endpoint,
            &doc.jwks_uri,
        ]
        .into_iter()
        .chain(doc.userinfo_endpoint.iter())
        .any(|v| Url::parse(v).map_or(true, |endpoint| !same_authority(&issuer, &endpoint)))
    {
        return Err("OIDC discovery issuer does not match provider issuer_url".into());
    }
    let mut cache = state
        .sso
        .oidc_cache
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let now = Instant::now();
    let entry = cache.entry(key).or_insert_with(|| CachedOidc {
        discovery: doc.clone(),
        discovery_at: now,
        jwks: None,
        jwks_at: None,
    });
    if entry.discovery.jwks_uri != doc.jwks_uri {
        entry.jwks = None;
        entry.jwks_at = None;
    }
    entry.discovery = doc.clone();
    entry.discovery_at = now;
    Ok(doc)
}

async fn fetch_jwks(
    state: &State,
    issuer_url: &str,
    jwks_uri: &str,
    ca_file: Option<&str>,
    force_refresh: bool,
) -> Result<JwksDocument, String> {
    let key = format!("{issuer_url}\0{ca_file:?}");
    {
        let cache = state
            .sso
            .oidc_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = cache.get(&key)
            && entry.discovery.jwks_uri == jwks_uri
            && let (Some(jwks), Some(at)) = (&entry.jwks, entry.jwks_at)
        {
            let age = at.elapsed();
            if (!force_refresh && age < CACHE_TTL) || (force_refresh && age < JWKS_REFRESH_COOLDOWN)
            {
                return Ok(jwks.clone());
            }
        }
    }
    let (status, body) = sso_request("GET", jwks_uri, &[], None, ca_file).await?;
    if status != 200 {
        return Err(format!("OIDC JWKS endpoint returned HTTP {status}"));
    }
    let jwks: JwksDocument =
        serde_json::from_slice(&body).map_err(|e| format!("invalid JWKS JSON: {e}"))?;
    let mut cache = state
        .sso
        .oidc_cache
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(entry) = cache.get_mut(&key)
        && entry.discovery.jwks_uri == jwks_uri
    {
        entry.jwks = Some(jwks.clone());
        entry.jwks_at = Some(Instant::now());
    }
    Ok(jwks)
}

/// Handles `GET /v1/auth/sso/{slug}/login` for an OIDC provider.
pub(crate) fn login(
    state: &State,
    req: &Request,
    record: &SsoProviderRecord,
) -> Result<Response, Problem> {
    let inv = match &state.inventory {
        Some(inv) => inv,
        None => return Ok(redirect_error("auth_failed")),
    };
    let Some(issuer_url) = record
        .provider
        .issuer_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(redirect_error("auth_failed"));
    };
    let Some(client_id) = record
        .provider
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(redirect_error("auth_failed"));
    };
    let discovery = match inv.wait(fetch_discovery(
        state,
        issuer_url,
        record.provider.ca_file.as_deref(),
    )) {
        Ok(d) => d,
        Err(_) => return Ok(redirect_error("auth_failed")),
    };
    let state_param = random_base64url(24)?;
    let nonce = random_base64url(24)?;
    let code_verifier = random_base64url(32)?;
    let code_challenge = pkce_s256(&code_verifier);
    let cookie_token = random_base64url(24)?;
    let redirect_uri = format!(
        "{}/v1/auth/sso/{}/callback",
        public_origin(state, req),
        record.provider.slug
    );

    let mut auth_url = match Url::parse(&discovery.authorization_endpoint) {
        Ok(u) => u,
        Err(_) => return Ok(redirect_error("auth_failed")),
    };
    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", &record.provider.oidc_scopes)
        .append_pair("state", &state_param)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256");

    {
        let mut pending = state
            .sso
            .oidc_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        prune_pending(&mut pending, |p| p.created_at);
        pending.insert(
            state_param,
            PendingOidc {
                provider: record.clone(),
                nonce,
                code_verifier,
                redirect_uri,
                cookie_token: cookie_token.clone(),
                created_at: Instant::now(),
            },
        );
    }

    Ok(Response {
        status: 302,
        headers: vec![
            ("location".into(), auth_url.into()),
            ("cache-control".into(), "no-store".into()),
            set_sso_cookie(state, req, &cookie_token, PENDING_TTL.as_secs(), false),
        ],
        body: Vec::new(),
    })
}

/// Handles `GET /v1/auth/sso/{slug}/callback` for an OIDC provider.
pub(crate) fn callback(
    state: &State,
    req: &Request,
    record: &SsoProviderRecord,
) -> Result<Response, Problem> {
    let inv = match &state.inventory {
        Some(inv) => inv,
        None => return Ok(redirect_error("auth_failed")),
    };
    let params: BTreeMap<&str, &str> = req
        .query
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    if params.len() != req.query.len()
        || params.contains_key("error")
        || params
            .get("iss")
            .is_some_and(|iss| Some(*iss) != record.provider.issuer_url.as_deref())
    {
        return Ok(redirect_error("auth_failed"));
    }
    let (Some(code), Some(state_param)) = (params.get("code"), params.get("state")) else {
        return Ok(redirect_error("invalid_state"));
    };
    if code.is_empty() || state_param.is_empty() {
        return Ok(redirect_error("invalid_state"));
    }
    let pending = {
        let mut map = state
            .sso
            .oidc_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        prune_pending(&mut map, |p| p.created_at);
        map.remove(*state_param)
    };
    let Some(pending) = pending else {
        return Ok(redirect_error("invalid_state"));
    };
    if pending.provider != *record
        || pending.created_at.elapsed() > PENDING_TTL
        || pending.redirect_uri
            != format!(
                "{}/v1/auth/sso/{}/callback",
                public_origin(state, req),
                record.provider.slug
            )
    {
        return Ok(redirect_error("invalid_state"));
    }
    let Some(cookie) = read_sso_cookie(state, req) else {
        return Ok(redirect_error("invalid_state"));
    };
    if !eq_const_time(cookie, &pending.cookie_token) {
        return Ok(redirect_error("invalid_state"));
    }

    let Some(issuer_url) = record
        .provider
        .issuer_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(redirect_error("auth_failed"));
    };
    let Some(client_id) = record
        .provider
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(redirect_error("auth_failed"));
    };
    let client_secret = match &record.sealed {
        Some(sealed) => {
            let Some(key) = inv.secret_key() else {
                return Ok(redirect_error("auth_failed"));
            };
            match key.open_sso(&record.provider.slug, sealed) {
                Ok(s) => Some(s),
                Err(_) => return Ok(redirect_error("auth_failed")),
            }
        }
        None => None,
    };
    let ca_file = record.provider.ca_file.as_deref();
    let discovery = match inv.wait(fetch_discovery(state, issuer_url, ca_file)) {
        Ok(d) => d,
        Err(_) => return Ok(redirect_error("auth_failed")),
    };

    let mut form_pairs: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", *code),
        ("redirect_uri", &pending.redirect_uri),
        ("client_id", client_id),
        ("code_verifier", &pending.code_verifier),
    ];
    if let Some(ref secret) = client_secret {
        form_pairs.push(("client_secret", secret.as_str()));
    }
    let token_body = encode_form_urlencoded(&form_pairs);
    let (status, resp_bytes) = match inv.wait(sso_request(
        "POST",
        &discovery.token_endpoint,
        &[("content-type", "application/x-www-form-urlencoded")],
        Some(token_body.into_bytes()),
        ca_file,
    )) {
        Ok(r) => r,
        Err(_) => return Ok(redirect_error("auth_failed")),
    };
    if status != 200 {
        return Ok(redirect_error("auth_failed"));
    }
    let token_resp: TokenResponse = match serde_json::from_slice(&resp_bytes) {
        Ok(t) => t,
        Err(_) => return Ok(redirect_error("auth_failed")),
    };
    let Some(id_token) = token_resp.id_token.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(redirect_error("auth_failed"));
    };

    let now = now_unix_secs();
    let jwks = match inv.wait(fetch_jwks(
        state,
        issuer_url,
        &discovery.jwks_uri,
        ca_file,
        false,
    )) {
        Ok(j) => j,
        Err(_) => return Ok(redirect_error("auth_failed")),
    };
    let claims = match verify_jwt(
        id_token,
        &jwks,
        &discovery.issuer,
        client_id,
        &pending.nonce,
        now,
    ) {
        Ok(c) => c,
        Err(JwtError::UnknownKid) => {
            let refreshed = match inv.wait(fetch_jwks(
                state,
                issuer_url,
                &discovery.jwks_uri,
                ca_file,
                true,
            )) {
                Ok(j) => j,
                Err(_) => return Ok(redirect_error("auth_failed")),
            };
            match verify_jwt(
                id_token,
                &refreshed,
                &discovery.issuer,
                client_id,
                &pending.nonce,
                now,
            ) {
                Ok(c) => c,
                Err(_) => return Ok(redirect_error("auth_failed")),
            }
        }
        Err(JwtError::Invalid) => return Ok(redirect_error("auth_failed")),
    };

    let Some(subject) = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && s.len() <= 255)
    else {
        return Ok(redirect_error("auth_failed"));
    };

    let (Some(issued), Some(expires)) = (
        claims.get("iat").and_then(Value::as_i64),
        claims.get("exp").and_then(Value::as_i64),
    ) else {
        return Ok(redirect_error("auth_failed"));
    };
    let now = now_unix_secs();
    if issued > now || issued <= now - 300 || expires <= now {
        return Ok(redirect_error("auth_failed"));
    }
    let mut groups_opt = extract_groups(&claims, &record.provider.group_claim);
    let mut username_opt = extract_username(&claims, &record.provider.username_claim);

    if groups_opt.is_none() && lookup_claim(&claims, &record.provider.group_claim).is_some() {
        return Ok(redirect_error("auth_failed"));
    }
    if groups_opt.is_none()
        && let (Some(access_token), Some(userinfo_url)) = (
            token_resp.access_token.as_deref().filter(|s| !s.is_empty()),
            discovery.userinfo_endpoint.as_deref(),
        )
    {
        let auth_header = format!("Bearer {access_token}");
        if let Ok((200, ui_bytes)) = inv.wait(sso_request(
            "GET",
            userinfo_url,
            &[("authorization", &auth_header)],
            None,
            ca_file,
        )) && let Some(ui_claims) = crate::sso::claims::object(&ui_bytes)
            && ui_claims.get("sub").and_then(Value::as_str) == Some(subject)
        {
            groups_opt = extract_groups(&ui_claims, &record.provider.group_claim);
            if username_opt.is_none() {
                username_opt = extract_username(&ui_claims, &record.provider.username_claim);
            }
        }
    }

    let Some(groups) = groups_opt else {
        return Ok(redirect_error("auth_failed"));
    };
    let preferred_name = username_opt.unwrap_or_else(|| subject.to_string());
    complete_federated_sign_in(
        state,
        req,
        record,
        subject,
        &preferred_name,
        &groups,
        (issued, expires),
    )
}

#[cfg(target_os = "linux")]
pub(crate) async fn pinned_assertion(
    cfg: &rsim_inventory::installation::federation::Configuration,
    nonce: &str,
    verifier: &str,
    code: &str,
    callback: &str,
) -> Option<rsim_inventory::installation::federation::Assertion> {
    let p = &cfg.provider;
    let body = encode_form_urlencoded(&[
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", callback),
        ("code_verifier", verifier),
        ("client_id", &p.audience),
    ]);
    let (status, response) = sso_request(
        "POST",
        p.token_url.as_deref()?,
        &[("content-type", "application/x-www-form-urlencoded")],
        Some(body.into_bytes()),
        None,
    )
    .await
    .ok()?;
    if status != 200 {
        return None;
    }
    let response = zeroize::Zeroizing::new(response);
    let response = crate::sso::claims::object(&response)?;
    let token = response.get("id_token")?.as_str()?;
    let keys = p
        .verification_keys
        .iter()
        .map(|s| serde_json::from_str::<Jwk>(s).ok())
        .collect::<Option<Vec<_>>>()?;
    let now = now_unix_secs();
    let claims = verify_jwt(
        token,
        &JwksDocument { keys },
        &p.issuer,
        &p.audience,
        nonce,
        now,
    )
    .ok()?;
    let issued = claims.get("iat")?.as_i64()?;
    if issued > now || issued <= now - 300 + i64::from(p.propagation_seconds) {
        return None;
    }
    let subject = claims.get("sub")?.as_str()?;
    if subject.is_empty() || subject.len() > 255 || !subject.is_ascii() {
        return None;
    }
    let groups = if lookup_claim(&claims, &p.group_attribute).is_some() {
        extract_groups(&claims, &p.group_attribute)?
    } else {
        Vec::new()
    };
    Some(rsim_inventory::installation::federation::Assertion {
        provider: p.slug.clone(),
        revision: cfg.revision,
        subject: subject.to_owned(),
        groups,
        issued,
        expires: claims.get("exp")?.as_i64()?,
        event: URL_SAFE_NO_PAD.encode(digest(&SHA256, token.as_bytes()).as_ref()),
    })
}

fn verify_jwt(
    token: &str,
    jwks: &JwksDocument,
    expected_issuer: &str,
    expected_client_id: &str,
    expected_nonce: &str,
    now_secs: i64,
) -> Result<Map<String, Value>, JwtError> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwtError::Invalid);
    };
    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| JwtError::Invalid)?;
    let header = crate::sso::claims::object(&header_bytes).ok_or(JwtError::Invalid)?;
    if ["crit", "b64", "jwk", "jku", "x5u"]
        .iter()
        .any(|k| header.contains_key(*k))
        || header
            .get("typ")
            .is_some_and(|v| v.as_str().is_none_or(|t| !t.eq_ignore_ascii_case("jwt")))
    {
        return Err(JwtError::Invalid);
    }
    let header: JwtHeader =
        serde_json::from_value(Value::Object(header)).map_err(|_| JwtError::Invalid)?;

    let expected_kty = match header.alg.as_str() {
        "RS256" | "RS384" | "RS512" => "RSA",
        "ES256" | "ES384" => "EC",
        _ => return Err(JwtError::Invalid),
    };

    let candidates: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|k| {
            k.kty == expected_kty
                && k.use_.as_deref().is_none_or(|u| u == "sig")
                && k.alg.as_deref().is_none_or(|a| a == header.alg)
                && match &header.kid {
                    Some(kid) => k.kid.as_deref() == Some(kid.as_str()),
                    None => true,
                }
        })
        .collect();
    if candidates.is_empty() {
        return Err(if header.kid.is_some() {
            JwtError::UnknownKid
        } else {
            JwtError::Invalid
        });
    }

    if candidates.len() != 1 {
        return Err(JwtError::Invalid);
    }
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| JwtError::Invalid)?;
    let signing_input = format!("{header_b64}.{payload_b64}");

    let verified = candidates
        .iter()
        .any(|jwk| verify_jwk_signature(&header.alg, jwk, signing_input.as_bytes(), &sig_bytes));
    if !verified {
        return Err(JwtError::Invalid);
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| JwtError::Invalid)?;
    let claims = crate::sso::claims::object(&payload_bytes).ok_or(JwtError::Invalid)?;
    let single = match claims.get("aud") {
        Some(Value::String(s)) => s == expected_client_id,
        Some(Value::Array(a)) => a.len() == 1 && a[0].as_str() == Some(expected_client_id),
        _ => false,
    };
    if claims.get("iss").and_then(Value::as_str) != Some(expected_issuer)
        || !single
        || claims
            .get("azp")
            .is_some_and(|v| v.as_str() != Some(expected_client_id))
    {
        return Err(JwtError::Invalid);
    }
    let Some(exp) = claims.get("exp").and_then(Value::as_i64) else {
        return Err(JwtError::Invalid);
    };
    if now_secs >= exp {
        return Err(JwtError::Invalid);
    }
    if claims
        .get("nbf")
        .is_some_and(|v| v.as_i64().is_none_or(|nbf| now_secs < nbf))
    {
        return Err(JwtError::Invalid);
    }

    let Some(nonce) = claims.get("nonce").and_then(Value::as_str) else {
        return Err(JwtError::Invalid);
    };
    if !eq_const_time(nonce, expected_nonce) {
        return Err(JwtError::Invalid);
    }

    if claims
        .get("sub")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_none_or(str::is_empty)
    {
        return Err(JwtError::Invalid);
    }

    Ok(claims)
}

fn verify_jwk_signature(alg: &str, jwk: &Jwk, message: &[u8], signature: &[u8]) -> bool {
    match alg {
        "RS256" | "RS384" | "RS512" => {
            let (Some(n_b64), Some(e_b64)) = (&jwk.n, &jwk.e) else {
                return false;
            };
            let (Ok(n), Ok(e)) = (URL_SAFE_NO_PAD.decode(n_b64), URL_SAFE_NO_PAD.decode(e_b64))
            else {
                return false;
            };
            let params = match alg {
                "RS256" => &RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &RSA_PKCS1_2048_8192_SHA384,
                "RS512" => &RSA_PKCS1_2048_8192_SHA512,
                _ => return false,
            };
            RsaPublicKeyComponents { n: &n, e: &e }
                .verify(params, message, signature)
                .is_ok()
        }
        "ES256" | "ES384" => {
            let (expected_crv, coord_len, verifier) = match alg {
                "ES256" => ("P-256", 32usize, &ECDSA_P256_SHA256_FIXED),
                "ES384" => ("P-384", 48usize, &ECDSA_P384_SHA384_FIXED),
                _ => return false,
            };
            if jwk.crv.as_deref() != Some(expected_crv) {
                return false;
            }
            let (Some(x_b64), Some(y_b64)) = (&jwk.x, &jwk.y) else {
                return false;
            };
            let (Ok(x), Ok(y)) = (URL_SAFE_NO_PAD.decode(x_b64), URL_SAFE_NO_PAD.decode(y_b64))
            else {
                return false;
            };
            if x.len() > coord_len || y.len() > coord_len {
                return false;
            }
            let mut point = vec![0u8; 1 + 2 * coord_len];
            point[0] = 0x04;
            point[1 + coord_len - x.len()..1 + coord_len].copy_from_slice(&x);
            point[1 + 2 * coord_len - y.len()..1 + 2 * coord_len].copy_from_slice(&y);
            UnparsedPublicKey::new(verifier, &point)
                .verify(message, signature)
                .is_ok()
        }
        _ => false,
    }
}

/// Looks up a claim by exact top-level name first, then by dot-separated path.
pub(crate) fn lookup_claim<'a>(claims: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    if let Some(v) = claims.get(path) {
        return Some(v);
    }
    let mut cur: Option<&Value> = None;
    for part in path.split('.') {
        cur = match cur {
            None => claims.get(part),
            Some(Value::Object(m)) => m.get(part),
            Some(_) => return None,
        };
        cur?;
    }
    cur
}

fn extract_groups(claims: &Map<String, Value>, group_claim: &str) -> Option<Vec<String>> {
    let val = lookup_claim(claims, group_claim)?;
    match val {
        Value::Array(items) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .filter(|s| !s.trim().is_empty() && s.trim() == *s)
                    .map(str::to_owned)
            })
            .collect(),
        Value::String(s) => {
            let t = s.trim();
            Some(if t.is_empty() {
                Vec::new()
            } else {
                vec![t.to_string()]
            })
        }
        _ => None,
    }
}

fn extract_username(claims: &Map<String, Value>, username_claim: &str) -> Option<String> {
    for candidate in [username_claim, "preferred_username", "email"] {
        if let Some(s) = lookup_claim(claims, candidate)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use serde_json::json;

    use super::*;

    fn test_ec_key_and_jwk(kid: &str) -> (EcdsaKeyPair, Jwk) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let pub_bytes = kp.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        let jwk = Jwk {
            kty: "EC".into(),
            kid: Some(kid.into()),
            use_: Some("sig".into()),
            alg: Some("ES256".into()),
            n: None,
            e: None,
            crv: Some("P-256".into()),
            x: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[1..33])),
            y: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[33..65])),
        };
        (kp, jwk)
    }

    fn sign_es256(kp: &EcdsaKeyPair, header: &Value, payload: &Value) -> String {
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        let signing_input = format!("{h}.{p}");
        let rng = SystemRandom::new();
        let sig = kp.sign(&rng, signing_input.as_bytes()).unwrap();
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }

    #[test]
    fn pkce_s256_matches_rfc7636_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            pkce_s256(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn verify_jwt_es256_and_rejects_bad_tokens() {
        let (kp, jwk) = test_ec_key_and_jwk("k1");
        let jwks = JwksDocument { keys: vec![jwk] };
        let header = json!({"alg": "ES256", "kid": "k1", "typ": "JWT"});
        let payload = json!({
            "iss": "https://idp.example.net",
            "aud": "rsim-client",
            "sub": "user-42",
            "nonce": "nonce-123",
            "exp": 2000,
            "groups": ["netops", "sre"]
        });
        let jwt = sign_es256(&kp, &header, &payload);
        let claims = verify_jwt(
            &jwt,
            &jwks,
            "https://idp.example.net",
            "rsim-client",
            "nonce-123",
            1500,
        )
        .unwrap();
        assert_eq!(claims["sub"], "user-42");

        // Tampered signature fails.
        let mut tampered = jwt.clone();
        tampered.pop();
        tampered.push(if jwt.ends_with('A') { 'B' } else { 'A' });
        assert!(
            verify_jwt(
                &tampered,
                &jwks,
                "https://idp.example.net",
                "rsim-client",
                "nonce-123",
                1500,
            )
            .is_err()
        );

        // Wrong nonce fails.
        assert!(
            verify_jwt(
                &jwt,
                &jwks,
                "https://idp.example.net",
                "rsim-client",
                "other-nonce",
                1500,
            )
            .is_err()
        );

        // Expired token fails.
        assert!(
            verify_jwt(
                &jwt,
                &jwks,
                "https://idp.example.net",
                "rsim-client",
                "nonce-123",
                2100,
            )
            .is_err()
        );

        // alg=none fails.
        let none_jwt = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
        );
        assert!(
            verify_jwt(
                &none_jwt,
                &jwks,
                "https://idp.example.net",
                "rsim-client",
                "nonce-123",
                1500,
            )
            .is_err()
        );
    }

    #[test]
    fn lookup_claim_handles_dotted_and_nested_keys() {
        let Value::Object(claims) = json!({
            "https://example.net/groups": ["uri-group"],
            "realm_access": { "roles": ["kc-role"] }
        }) else {
            panic!("object");
        };
        assert_eq!(
            extract_groups(&claims, "https://example.net/groups"),
            Some(vec!["uri-group".into()])
        );
        assert_eq!(
            extract_groups(&claims, "realm_access.roles"),
            Some(vec!["kc-role".into()])
        );
    }
}
