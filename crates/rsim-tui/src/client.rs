//! The requests to `rsim-api`: the transport, the bearer token, the problem
//! objects, the wait of a 429 and the download of an export.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::env::ClientEnv;

/// The largest JSON answer in bytes.
pub const JSON_LIMIT: u64 = 256 * 1024 * 1024;

/// The number of times that a request is sent again after a 429.
pub const RETRIES: u32 = 3;

/// The longest wait after a 429, in seconds.
pub const MAX_WAIT: u64 = 60;

/// One response: the status, the headers that the client reads and the body.
pub struct Reply {
    pub status: u16,
    pub content_type: Option<String>,
    /// The seconds of `Retry-After`.
    pub retry_after: Option<u64>,
    pub body: Box<dyn Read>,
}

/// The requests of the client: a GET request of a path with its query
/// parameters in order, and a POST request of a path with its query
/// parameters and a JSON body.
pub trait Transport: Send + Sync {
    fn get(&self, path: &str, query: &[(String, String)]) -> Result<Reply, String>;

    fn post(&self, path: &str, _query: &[(String, String)], _body: &[u8]) -> Result<Reply, String> {
        Err(format!("the transport sends no POST request to {path}"))
    }
}

/// The error of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiError {
    /// A 401. The client stops with the problem title.
    Unauthorized { title: String },
    /// A problem object of RFC 9457.
    Problem {
        status: u16,
        code: String,
        node_count: Option<usize>,
        title: String,
        detail: String,
    },
    /// The JSON reply exceeded this client's size limit.
    TooLarge { path: String },
    /// No response, or a body that is not readable.
    Failed(String),
}

impl ApiError {
    /// The problem code, or the empty text.
    pub fn code(&self) -> &str {
        match self {
            ApiError::Problem { code, .. } => code,
            _ => "",
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiError::Unauthorized { title } => f.write_str(title),
            ApiError::Problem { title, detail, .. } if detail.is_empty() => f.write_str(title),
            ApiError::Problem { detail, .. } => f.write_str(detail),
            ApiError::TooLarge { path } => {
                write!(f, "the answer of {path} is larger than {JSON_LIMIT} bytes")
            }
            ApiError::Failed(text) => f.write_str(text),
        }
    }
}

#[derive(Default, Deserialize)]
struct ProblemJson {
    #[serde(default)]
    title: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    code: String,
    node_count: Option<usize>,
}

fn problem(status: u16, body: &mut dyn Read) -> ApiError {
    let mut bytes = Vec::new();
    let _ = body.take(1024 * 1024).read_to_end(&mut bytes);
    let p = serde_json::from_slice::<ProblemJson>(&bytes).unwrap_or_default();
    let title = if p.title.is_empty() {
        format!("HTTP status {status}")
    } else {
        p.title
    };
    if status == 401 {
        return ApiError::Unauthorized { title };
    }
    ApiError::Problem {
        status,
        code: p.code,
        node_count: p.node_count,
        title,
        detail: p.detail,
    }
}

/// The requests of the client on a transport.
#[derive(Clone)]
pub struct Api {
    transport: Arc<dyn Transport>,
    wait: fn(Duration),
}

impl Api {
    pub fn new(transport: Arc<dyn Transport>) -> Api {
        Api {
            transport,
            wait: std::thread::sleep,
        }
    }

    /// The API with another wait after a 429.
    pub fn with_wait(mut self, wait: fn(Duration)) -> Api {
        self.wait = wait;
        self
    }

    /// The reply of a request with the status 200. A 429 waits for the time
    /// of `Retry-After`, 1 s with no header, and sends the request again.
    fn reply(&self, path: &str, query: &[(String, String)]) -> Result<Reply, ApiError> {
        self.send(&[200], || self.transport.get(path, query))
    }

    /// The reply of a request with a status of `ok`, with the wait and the
    /// retries of a 429.
    fn send(
        &self,
        ok: &[u16],
        request: impl Fn() -> Result<Reply, String>,
    ) -> Result<Reply, ApiError> {
        let mut tries = 0;
        loop {
            let mut r = request().map_err(ApiError::Failed)?;
            match r.status {
                s if ok.contains(&s) => return Ok(r),
                429 if tries < RETRIES => {
                    tries += 1;
                    let secs = r.retry_after.unwrap_or(1).clamp(1, MAX_WAIT);
                    (self.wait)(Duration::from_secs(secs));
                }
                s => return Err(problem(s, &mut r.body)),
            }
        }
    }

    /// The JSON answer of a request.
    pub fn json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<T, ApiError> {
        let r = self.reply(path, query)?;
        read_json(path, r)
    }

    /// The JSON answer of a POST request with a JSON body. The answer has
    /// the status 200 or 303.
    pub fn post<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T, ApiError> {
        self.post_query(path, &[], body)
    }

    /// The JSON answer of a POST request with query parameters and a JSON
    /// body. The answer has the status 200 or 303.
    pub fn post_query<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(String, String)],
        body: &Value,
    ) -> Result<T, ApiError> {
        let bytes = serde_json::to_vec(body)
            .map_err(|e| ApiError::Failed(format!("the body of {path} is not JSON: {e}")))?;
        let r = self.send(&[200, 303], || self.transport.post(path, query, &bytes))?;
        read_json(path, r)
    }

    /// Writes the body of a request to the file `to` and gives its length.
    pub fn download(
        &self,
        path: &str,
        query: &[(String, String)],
        to: &Path,
    ) -> Result<u64, ApiError> {
        let mut r = self.reply(path, query)?;
        crate::export::write(to, &mut r.body).map_err(ApiError::Failed)
    }
}

/// The JSON of a reply body of at most `JSON_LIMIT` bytes.
fn read_json<T: DeserializeOwned>(path: &str, r: Reply) -> Result<T, ApiError> {
    let mut bytes = Vec::new();
    r.body
        .take(JSON_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| ApiError::Failed(format!("the answer of {path} is not readable: {e}")))?;
    if bytes.len() as u64 > JSON_LIMIT {
        return Err(ApiError::TooLarge { path: path.into() });
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| ApiError::Failed(format!("the answer of {path} is not readable: {e}")))
}

/// The HTTP transport on `ureq` with `rustls` on `aws-lc-rs`.
pub struct Http {
    agent: ureq::Agent,
    base: String,
    /// The value of the header `Authorization`.
    auth: Option<String>,
}

/// The roots of `webpki-root-certs` and the certificates of a PEM file.
fn roots(path: &Path) -> Result<ureq::tls::RootCerts, String> {
    use ureq::tls::{Certificate, PemItem, RootCerts, parse_pem};
    let shown = path.display();
    let pem =
        std::fs::read(path).map_err(|e| format!("the CA file {shown} is not readable: {e}"))?;
    let mut certs: Vec<Certificate<'static>> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|c| {
            let der: &'static [u8] = c.as_ref();
            Certificate::from_der(der)
        })
        .collect();
    let public = certs.len();
    for item in parse_pem(&pem) {
        if let PemItem::Certificate(c) = item.map_err(|e| format!("the CA file {shown}: {e}"))? {
            certs.push(c);
        }
    }
    if certs.len() == public {
        return Err(format!("the CA file {shown} holds no certificate"));
    }
    Ok(RootCerts::new_with_certs(&certs))
}

impl Http {
    pub fn new(env: &ClientEnv) -> Result<Http, String> {
        let mut tls = ureq::tls::TlsConfig::builder();
        if let Some(ca) = &env.ca_file {
            tls = tls.root_certs(roots(ca)?);
        }
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_connect(Some(Duration::from_secs(10)))
            .tls_config(tls.build())
            .build();
        Ok(Http {
            agent: ureq::Agent::new_with_config(config),
            base: env.url.clone(),
            auth: env.token.as_ref().map(|t| format!("Bearer {t}")),
        })
    }
}

impl Transport for Http {
    fn get(&self, path: &str, query: &[(String, String)]) -> Result<Reply, String> {
        let mut req = self.agent.get(format!("{}{path}", self.base));
        for (k, v) in query {
            req = req.query(k, v);
        }
        if let Some(a) = &self.auth {
            req = req.header("authorization", a.as_str());
        }
        let resp = req.call().map_err(|e| format!("{}: {e}", self.base))?;
        Ok(reply(resp))
    }

    fn post(&self, path: &str, query: &[(String, String)], body: &[u8]) -> Result<Reply, String> {
        let mut req = self
            .agent
            .post(format!("{}{path}", self.base))
            .content_type("application/json");
        for (k, v) in query {
            req = req.query(k, v);
        }
        if let Some(a) = &self.auth {
            req = req.header("authorization", a.as_str());
        }
        let resp = req.send(body).map_err(|e| format!("{}: {e}", self.base))?;
        Ok(reply(resp))
    }
}

/// The reply of a response of `ureq`.
fn reply(resp: ureq::http::Response<ureq::Body>) -> Reply {
    let status = resp.status().as_u16();
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let content_type = header("content-type");
    let retry_after = header("retry-after").and_then(|s| s.trim().parse().ok());
    Reply {
        status,
        content_type,
        retry_after,
        body: Box::new(resp.into_body().into_reader()),
    }
}
