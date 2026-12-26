//! Exact route and origin checks for the authenticated standalone pilot.
use crate::{
    handler::{Request, Response},
    twins::Twins,
};
use rsim_inventory::{
    Db,
    audit::{Admission, Charge, Permit, Pool},
    installation::{self, QueryAction, QueryTarget, Release, Secret, Source},
    lease::Lease,
    security::Fault,
};
use serde::Deserialize;
use std::future::Future;
use zeroize::Zeroize;

mod federation;
#[cfg(target_os = "linux")]
mod tls;
mod unix;
#[cfg(target_os = "linux")]
pub use tls::tls;
pub use unix::UnixExchange;

type Result<T> = std::result::Result<T, Fault>;
const COOKIE: &str = "__Host-rsim_session";

/// The authority receives only the explicitly selected exchange. Its local
/// password verifier and signing keys stay outside the HTTP service.
pub enum Credentials<'a> {
    Setup {
        credential: &'a str,
        name: &'a str,
        password: &'a str,
    },
    SignIn {
        name: &'a str,
        password: &'a str,
    },
    SignOut {
        session: &'a str,
    },
}

pub trait Exchange: Sync {
    fn control(
        &self,
        source: Source,
        origin: &str,
        credential: &str,
        body: &[u8],
        action: u64,
    ) -> impl Future<Output = Result<serde_json::Map<String, serde_json::Value>>> + Send;
    fn authenticate(
        &self,
        source: Source,
        credentials: Credentials<'_>,
    ) -> impl Future<Output = Result<Option<Secret>>> + Send;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    name: String,
    password: String,
    credential: Option<String>,
}

impl Drop for Login {
    fn drop(&mut self) {
        self.password.zeroize();
        self.credential.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Point {
    snapshot: Option<String>,
    query: serde_json::Map<String, serde_json::Value>,
}

pub struct Pilot {
    recipients: rsim_inventory::scoped::Recipients,
    federation: federation::Pending,
    host: String,
    origin: String,
    limits: Admission,
}

fn opaque(bytes: &[u8]) -> [u8; 16] {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut id = [0; 16];
    id.copy_from_slice(&digest.as_ref()[..16]);
    id
}

fn session(req: &Request) -> Result<Option<&str>> {
    let Some(cookies) = req.headers.get("cookie") else {
        return Ok(None);
    };
    let mut found = None;
    for cookie in cookies.split(';') {
        let Some((name, value)) = cookie.trim().split_once('=') else {
            return Err(Fault::MissingIdentity);
        };
        if name == COOKIE
            && (value.len() != 64
                || !value.bytes().all(|b| b.is_ascii_hexdigit())
                || found.replace(value).is_some())
        {
            return Err(Fault::MissingIdentity);
        }
    }
    Ok(found)
}

fn response(status: u16, body: Vec<u8>) -> Response {
    Response {
        status,
        body,
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("Cache-Control".into(), "no-store".into()),
            ("Referrer-Policy".into(), "no-referrer".into()),
            (
                "Content-Security-Policy".into(),
                "default-src 'none'; frame-ancestors 'none'".into(),
            ),
            ("X-Content-Type-Options".into(), "nosniff".into()),
            (
                "Strict-Transport-Security".into(),
                "max-age=31536000".into(),
            ),
        ],
    }
}

pub(super) fn expired_cookie() -> Response {
    let mut out = refusal(Fault::MissingIdentity);
    out.headers.push((
        "Set-Cookie".into(),
        format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"),
    ));
    out
}

pub fn refusal(error: Fault) -> Response {
    let mut out = response(error.http_status(), br#"{"error":"unavailable"}"#.to_vec());
    if error == Fault::Limited {
        out.headers.push(("Retry-After".into(), "900".into()));
    }
    out
}

impl Pilot {
    pub fn new(host: &str, limits: Admission) -> Result<Self> {
        let authority = host
            .parse::<hyper::http::uri::Authority>()
            .map_err(|_| Fault::Forbidden)?;
        if authority.host().is_empty() || host.contains('@') || !host.is_ascii() {
            return Err(Fault::Forbidden);
        }
        Ok(Self {
            host: host.to_owned(),
            origin: format!("https://{host}"),
            federation: Default::default(),
            recipients: Default::default(),
            limits,
        })
    }

    pub fn with_recipients(mut self, recipients: rsim_inventory::scoped::Recipients) -> Self {
        self.recipients = recipients;
        self
    }
    pub(crate) fn matches_server_name(&self, name: Option<&str>) -> bool {
        let Ok(authority) = self.host.parse::<hyper::http::uri::Authority>() else {
            return false;
        };
        let host = authority.host();
        match name {
            Some(sni) => host.eq_ignore_ascii_case(sni),
            None => host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok(),
        }
    }

    pub(crate) fn page_origin(&self, req: &Request) -> bool {
        req.headers.get("host") == Some(&self.host)
            && req
                .headers
                .get("origin")
                .is_none_or(|value| value == &self.origin)
            && req.query.is_empty()
            && !req
                .headers
                .keys()
                .any(|k| k == "forwarded" || k.starts_with("x-forwarded-") || k == "x-real-ip")
    }

    fn validate(&self, req: &Request) -> Result<Source> {
        if req.method != "POST"
            || !req.query.is_empty()
            || req.headers.get("host") != Some(&self.host)
            || req.headers.get("origin") != Some(&self.origin)
            || req.headers.keys().any(|k| {
                k == "forwarded"
                    || k.starts_with("x-forwarded-")
                    || k == "proxy-authorization"
                    || k == "x-real-ip"
                    || k == "upgrade"
                    || k == "expect"
                    || k == "transfer-encoding"
                    || k == "content-encoding"
                    || k == "trailer"
                    || k.starts_with("if-")
                    || k == "range"
            })
            || (!req.body.is_empty()
                && req.headers.get("content-type").map(String::as_str) != Some("application/json"))
        {
            return Err(Fault::Forbidden);
        }
        Ok(Source::peer(req.peer.ok_or(Fault::Forbidden)?))
    }

    fn admit(&self, req: &Request, pool: Pool, subject: [u8; 16]) -> Result<Permit<'_>> {
        let source = opaque(
            req.peer
                .ok_or(Fault::Forbidden)?
                .to_canonical()
                .to_string()
                .as_bytes(),
        );
        let bytes = req.body.len().try_into().map_err(|_| Fault::Oversize)?;
        self.limits
            .admit(
                pool,
                Charge {
                    source,
                    subject,
                    bytes,
                    items: 1,
                    weight: 1,
                },
            )
            .map_err(|_| Fault::Limited)
    }

    pub async fn exchange(&self, authority: &impl Exchange, req: &Request) -> Result<Response> {
        if req.path.starts_with("/v1/auth/federation/") {
            return self.federation(authority, req).await;
        }
        let source = self.validate(req)?;
        if req.headers.contains_key("authorization") {
            return Err(Fault::Forbidden);
        }
        if req.path == "/v1/auth/access" {
            if req.body.len() > 14_336 {
                return Err(Fault::Oversize);
            }
            let _slot = self.admit(req, Pool::Authentication, opaque(&req.body))?;
            let mut answer = authority
                .control(
                    source,
                    &self.origin,
                    session(req)?.unwrap_or(""),
                    &req.body,
                    20,
                )
                .await?;
            let stage = answer.contains_key("challenge");
            let secret = answer.remove("session");
            let mut out = response(
                if stage { 202 } else { 200 },
                serde_json::to_vec(&answer).map_err(|_| Fault::Authority)?,
            );
            if let Some(value) = secret {
                let serde_json::Value::String(raw) = value else {
                    return Err(Fault::Authority);
                };
                let raw = zeroize::Zeroizing::new(raw);
                let cookie = Secret::from_session(&raw)?;
                if stage || answer.contains_key("token") {
                    return Err(Fault::Authority);
                }
                out.headers.push((
                    "Set-Cookie".into(),
                    format!(
                        "{COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=604800",
                        cookie.expose()
                    ),
                ));
            }
            return Ok(out);
        }
        if req.body.len() > 8192 {
            return Err(Fault::Oversize);
        }
        let _slot = self.admit(req, Pool::Authentication, opaque(&req.body))?;
        let login;
        let credentials = match req.path.as_str() {
            "/v1/auth/setup" | "/v1/auth/login" => {
                login = serde_json::from_slice::<Login>(&req.body).map_err(|_| Fault::Forbidden)?;
                match (req.path.as_str(), login.credential.as_deref()) {
                    ("/v1/auth/setup", Some(credential)) => Credentials::Setup {
                        credential,
                        name: &login.name,
                        password: &login.password,
                    },
                    ("/v1/auth/login", None) => Credentials::SignIn {
                        name: &login.name,
                        password: &login.password,
                    },
                    _ => return Err(Fault::Forbidden),
                }
            }
            "/v1/auth/logout" if req.body.is_empty() => Credentials::SignOut {
                session: session(req)?.ok_or(Fault::MissingIdentity)?,
            },
            _ => return Err(Fault::Forbidden),
        };
        let cookie = authority.authenticate(source, credentials).await?;
        let mut out = response(204, Vec::new());
        match (req.path.as_str(), cookie) {
            ("/v1/auth/login", Some(secret)) => out.headers.push((
                "Set-Cookie".into(),
                format!(
                    "{COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=604800",
                    secret.expose()
                ),
            )),
            ("/v1/auth/logout", None) => {
                out.headers
                    .push(("Clear-Site-Data".into(), "\"cache\", \"storage\"".into()));
                out.headers.push((
                    "Set-Cookie".into(),
                    format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"),
                ));
            }
            ("/v1/auth/setup", None) => (),
            _ => return Err(Fault::Authority),
        }
        Ok(out)
    }

    fn target(&self, req: &Request) -> Result<(QueryTarget, Vec<u8>)> {
        self.validate(req)?;
        match req.path.as_str() {
            "/v1/operations" | "/mcp" => Ok((crate::twins::operations::target(req)?, Vec::new())),
            "/v1/twins/status" if req.body.is_empty() => Ok((
                QueryTarget::new(QueryAction::Status, None, &[])?,
                Vec::new(),
            )),
            "/v1/twins/query" => {
                let point: Point =
                    serde_json::from_slice(&req.body).map_err(|_| Fault::Forbidden)?;
                if point
                    .query
                    .keys()
                    .any(|k| k == "topology" || !rsim_cli::args::QUERY_FIELDS.contains(&k.as_str()))
                {
                    return Err(Fault::Forbidden);
                }
                let body = serde_json::to_vec(&point.query).map_err(|_| Fault::Forbidden)?;
                let target =
                    QueryTarget::new(QueryAction::Point, point.snapshot.as_deref(), &body)?;
                Ok((target, body))
            }
            _ => Err(Fault::Forbidden),
        }
    }

    pub async fn query(
        &self,
        db: &Db,
        lease: &Lease,
        twins: &Twins,
        req: &Request,
    ) -> Result<Reply<'_>> {
        if req.body.len() > 1_048_576 {
            return Err(Fault::Oversize);
        }
        let credential = match (session(req), req.headers.get("authorization")) {
            (Ok(cookie), None) => cookie,
            (Ok(None), Some(value)) => value.strip_prefix("Bearer ").filter(|s| {
                s.strip_prefix(rsim_inventory::TOKEN_PREFIX)
                    .is_some_and(|v| {
                        v.len() == 64
                            && v.bytes()
                                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                    })
            }),
            _ => None,
        };
        let subject = opaque(credential.unwrap_or_default().as_bytes());
        let slot = self.admit(req, Pool::Activity, subject)?;
        // Bind subsequent requests to the same credential, installation and
        // access revision, even when another tab replaces the browser cookie.
        let tuple = lease.tuple();
        let mut stamp = Vec::from(b"rsim.client.context.v1\0".as_slice());
        stamp.extend(subject);
        stamp.extend(tuple.installation.0);
        stamp.extend(tuple.authorization.digest.0);
        for n in [
            tuple.authorization.revision,
            tuple.recovery_epoch,
            tuple.trust_revision,
            tuple.policy_version,
        ] {
            stamp.extend(n.to_be_bytes());
        }
        let context = opaque(&stamp)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        if req
            .headers
            .get("x-rsim-context")
            .is_some_and(|prior| prior != &context)
        {
            let _denial = self.admit(req, Pool::Denial, subject)?;
            installation::deny_request(db, lease, credential).await?;
            return Err(Fault::Forbidden);
        }
        let (target, body) = match self.target(req) {
            Ok(v) => v,
            Err(_) => {
                let _denial = self.admit(req, Pool::Denial, subject)?;
                installation::deny_request(db, lease, credential).await?;
                return Err(Fault::Forbidden);
            }
        };
        let completion = self.admit(req, Pool::Completion, subject)?;
        let permit = installation::authorize_query(db, lease, credential, target).await?;
        // Acquire the pin before reading. A concurrent reload retires
        // this handle even if the public snapshot name stays the same.
        let mut members = Vec::new();
        let result = match twins.output(&permit) {
            Err(error) => Err(error),
            Ok(output) => match permit.target().action() {
                QueryAction::Operation
                    if permit
                        .target()
                        .requirements()
                        .is_some_and(|r| r.operation == "runBatch") =>
                {
                    crate::twins::operations::batch(
                        twins,
                        &permit,
                        db,
                        credential,
                        req,
                        &mut members,
                    )
                    .await
                    .map(|answer| (serde_json::to_vec(&answer.value), output, None))
                }
                QueryAction::Operation => twins
                    .operation(&permit, req, &self.recipients)
                    .await
                    .map(|answer| (serde_json::to_vec(&answer.value), output, answer.reference)),
                QueryAction::Status => twins
                    .status(&permit)
                    .await
                    .map(|status| (serde_json::to_vec(&status), output, None)),
                QueryAction::Point => twins
                    .point(&permit, &body)
                    .await
                    .map(|answer| (serde_json::to_vec(&answer), output, None)),
            },
        };
        let (reply, output) = match result {
            Ok((Ok(bytes), output, reference)) => {
                let mut reply = response(200, bytes);
                reply.headers.push(("X-Rsim-Context".into(), context));
                if let Some(id) = reference {
                    reply.headers.push(("X-Rsim-Query-Reference".into(), id));
                }
                (reply, Some(output))
            }
            Ok((Err(_), _, _)) => (refusal(Fault::Integrity), None),
            Err(crate::twins::Error::NoSnapshot) => {
                (response(404, br#"{"error":"no_snapshot"}"#.to_vec()), None)
            }
            Err(crate::twins::Error::Service(f)) => (refusal(f), None),
            Err(e) => (
                response(e.http_status(), br#"{"error":"unavailable"}"#.to_vec()),
                None,
            ),
        };
        let release = permit.release(reply.status).await;
        if reply.status != 200 || release.is_err() {
            let mut failed = false;
            for member in members.drain(..) {
                failed |= member.finish(false).await.is_err();
            }
            if failed {
                return Err(Fault::Audit);
            }
        }
        let release = release?;
        Ok(Reply {
            members,
            release,
            output,
            response: Some(reply),
            _work: slot,
            _completion: completion,
        })
    }
}

#[must_use]
pub struct Reply<'a> {
    release: Release,
    members: Vec<Release>,
    output: Option<crate::twins::Output>,
    response: Option<Response>,
    _work: Permit<'a>,
    _completion: Permit<'a>,
}

impl Reply<'_> {
    pub fn check(&self) -> Result<()> {
        self.release.check()?;
        for member in &self.members {
            member.check()?;
        }
        if let Some(output) = &self.output {
            output.check().map_err(|_| Fault::Authority)?;
        }
        Ok(())
    }
    pub async fn revalidate(&self) -> Result<()> {
        self.check()?;
        for member in &self.members {
            member.revalidate().await?;
        }
        self.release.revalidate().await?;
        self.check()
    }
    pub fn take_response(&mut self) -> Result<Response> {
        self.check()?;
        self.response.take().ok_or(Fault::Authority)
    }
    pub async fn finish(self, handed_off: bool) -> Result<()> {
        let done = handed_off && self.response.is_none();
        let mut failed = false;
        for member in self.members {
            failed |= member.finish(done).await.is_err();
        }
        self.release.finish(done).await?;
        if failed {
            return Err(Fault::Audit);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_inventory::audit::Capacity;

    fn fixture() -> (Pilot, Request) {
        let limits = Admission::new(|_| Capacity {
            connections: 2,
            max_bytes: 1_048_576,
            max_weight: 2,
            per_source: 1,
            per_subject: 1,
        })
        .unwrap();
        let gate = Pilot::new("pilot.example", limits).unwrap();
        let request = Request {
            method: "POST".into(),
            path: "/v1/twins/status".into(),
            headers: [
                ("host".into(), "pilot.example".into()),
                ("origin".into(), "https://pilot.example".into()),
            ]
            .into(),
            peer: Some("192.0.2.3".parse().unwrap()),
            ..Request::default()
        };
        (gate, request)
    }

    #[test]
    fn exact_origin_and_opaque_session_only() {
        let (gate, mut request) = fixture();
        assert!(gate.target(&request).is_ok());
        request
            .headers
            .insert("origin".into(), "https://other.example".into());
        assert!(gate.validate(&request).is_err());
        let cookie = format!("{COOKIE}={}", "ab".repeat(32));
        request.headers.insert("cookie".into(), cookie.clone());
        assert!(session(&request).unwrap().is_some());
        request
            .headers
            .insert("cookie".into(), format!("{cookie}; {cookie}"));
        assert!(session(&request).is_err());
        let limited = refusal(Fault::Limited);
        assert_eq!(limited.header("Retry-After"), Some("900"));
        assert_eq!(limited.header("Cache-Control"), Some("no-store"));
    }

    #[test]
    fn unregistered_operations_and_scenario_inputs_are_denied() {
        let (gate, mut request) = fixture();
        request.path = "/v1/twins/query".into();
        request
            .headers
            .insert("content-type".into(), "application/json".into());
        request.body = br#"{"query":{"destination.ip":"192.0.2.1"},"snapshot":"cycle-0"}"#.to_vec();
        let (target, _) = gate.target(&request).unwrap();
        assert_eq!(target.snapshot(), Some("cycle-0"));
        request.body = br#"{"query":{"scenario":"private"}}"#.to_vec();
        assert!(gate.target(&request).is_err());
        request.path = "/v1/unregistered".into();
        assert!(gate.target(&request).is_err());
    }
}
