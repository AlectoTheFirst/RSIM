//! Network transport shared by the installed command, TUI and stdio adapter.
//! The client has no database, snapshot loader or local scenario store.
use base64::{Engine, engine::general_purpose::STANDARD};
use rsim_contract::registry::policy::{Call, Destination, Transfer};
use serde::Deserialize;
use serde_json::Value;
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::Duration,
};
use ureq::tls::{Certificate, PemItem, RootCerts, parse_pem};
use zeroize::Zeroizing;

const MAX_REQUEST: usize = 1 << 20;
const MAX_REPLY: u64 = 256 << 20;
pub const MIGRATION: &str = "Use --profile with an owner-only HTTPS profile. Read arguments from standard input. Local folders, stores, anonymous access and inline credentials are unavailable.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Profile,
    Input,
    Denied,
    Network,
    Status(u16),
    Output,
}
pub type Result<T> = std::result::Result<T, Failure>;

impl Failure {
    pub fn detail(self) -> &'static str {
        match self {
            Self::Profile => MIGRATION,
            Self::Input => "Invalid command or JSON input.",
            Self::Denied => "Access is unavailable. Reauthenticate before continuing.",
            Self::Status(429) => "Request limit reached.",
            Self::Status(_) => "The request was not accepted.",
            Self::Network => "No confirmed reply. Check operation status before resubmitting.",
            Self::Output => "Private output could not be delivered.",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    url: String,
    token_file: PathBuf,
    ca_file: Option<PathBuf>,
}

fn read_limit(input: impl Read, limit: u64, error: Failure) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| error)?;
    if bytes.len() as u64 > limit {
        return Err(error);
    }
    Ok(bytes)
}

fn private(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
    use rustix::fs::{Mode, OFlags, open};
    if !path.is_absolute() {
        return Err(Failure::Profile);
    }
    let file = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| Failure::Profile)?,
    );
    let meta = file.metadata().map_err(|_| Failure::Profile)?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != rustix::process::geteuid().as_raw()
        || !matches!(meta.mode() & 0o7777, 0o400 | 0o600)
    {
        return Err(Failure::Profile);
    }
    read_limit(file, limit, Failure::Profile)
}

fn roots(path: &Path) -> Result<RootCerts> {
    let bytes = private(path, MAX_REQUEST as u64)?;
    let mut certificates: Vec<Certificate<'static>> = Vec::new();
    for item in parse_pem(&bytes) {
        match item.map_err(|_| Failure::Profile)? {
            PemItem::Certificate(c) => certificates.push(c),
            _ => return Err(Failure::Profile),
        }
    }
    if certificates.is_empty() {
        return Err(Failure::Profile);
    }
    Ok(RootCerts::new_with_certs(&certificates))
}

fn endpoint(s: &str) -> Result<String> {
    let url = url::Url::parse(s).map_err(|_| Failure::Profile)?;
    let origin = url.origin().ascii_serialization();
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || s.strip_suffix('/').unwrap_or(s) != origin
    {
        return Err(Failure::Profile);
    }
    Ok(origin)
}

pub fn clean_environment() -> bool {
    !std::env::vars_os().any(|(name, _)| {
        let name = name.to_string_lossy().to_ascii_uppercase();
        name == "DATABASE_URL"
            || name == "PGPASSWORD"
            || name == "RSIM_URL"
            || name == "RSIM_CA_FILE"
            || name.starts_with("RSIM_")
                && [
                    "TOKEN",
                    "PASSWORD",
                    "CREDENTIAL",
                    "SECRET",
                    "AUTH",
                    "COOKIE",
                    "SESSION",
                    "KEY",
                    "BEARER",
                    "DSN",
                    "DATABASE_URL",
                ]
                .iter()
                .any(|part| name.contains(part))
    })
}

pub struct Client {
    agent: ureq::Agent,
    origin: String,
    bearer: Zeroizing<String>,
    context: OnceLock<String>,
}

pub struct Reply {
    pub value: Value,
    pub reference: Option<String>,
}

impl Client {
    pub fn open(path: &Path) -> Result<Self> {
        if !clean_environment() {
            return Err(Failure::Profile);
        }
        let profile: Profile =
            serde_json::from_slice(&private(path, 16384)?).map_err(|_| Failure::Profile)?;
        let origin = endpoint(&profile.url)?;
        let raw = private(&profile.token_file, 128)?;
        let token = std::str::from_utf8(&raw).map_err(|_| Failure::Profile)?;
        let token = token.strip_suffix('\n').unwrap_or(token);
        if !token.strip_prefix("rsim_").is_some_and(|t| hex(t, 64)) {
            return Err(Failure::Profile);
        }
        let mut tls = ureq::tls::TlsConfig::builder();
        if let Some(path) = profile.ca_file {
            tls = tls.root_certs(roots(&path)?);
        }
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .max_redirects(0)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_secs(90)))
            .tls_config(tls.build())
            .build();
        Ok(Self {
            agent: ureq::Agent::new_with_config(config),
            origin,
            bearer: Zeroizing::new(format!("Bearer {token}")),
            context: OnceLock::new(),
        })
    }
    pub fn operation(&self, call: &Call) -> Result<Reply> {
        self.request(
            "/v1/operations",
            serde_json::to_vec(call).map_err(|_| Failure::Input)?,
        )
    }
    pub fn rpc(&self, rpc: &Value) -> Result<Value> {
        let answer = self
            .request("/mcp", serde_json::to_vec(rpc).map_err(|_| Failure::Input)?)?
            .value;
        if answer["jsonrpc"] != "2.0"
            || answer["id"] != rpc["id"]
            || answer.get("result").is_some() == answer.get("error").is_some()
        {
            return Err(Failure::Network);
        }
        Ok(answer)
    }
    fn request(&self, path: &str, data: Vec<u8>) -> Result<Reply> {
        let data = Zeroizing::new(data);
        if data.len() > MAX_REQUEST {
            return Err(Failure::Input);
        }
        let mut post = self
            .agent
            .post(format!("{}{path}", self.origin))
            .content_type("application/json")
            .header("origin", self.origin.as_str())
            .header("accept", "application/json")
            .header("authorization", self.bearer.as_str());
        if let Some(stamp) = self.context.get() {
            post = post.header("x-rsim-context", stamp.as_str());
        }
        let response = post.send(data.as_slice()).map_err(|_| Failure::Network)?;
        match response.status().as_u16() {
            200 => (),
            401 | 403 => return Err(Failure::Denied),
            status => return Err(Failure::Status(status)),
        }
        let header = |key: &str| response.headers().get(key).and_then(|v| v.to_str().ok());
        if header("content-type") != Some("application/json")
            || header("cache-control") != Some("no-store")
        {
            return Err(Failure::Network);
        }
        let stamp = header("x-rsim-context")
            .filter(|s| hex(s, 32))
            .ok_or(Failure::Denied)?;
        if self.context.get_or_init(|| stamp.to_owned()) != stamp {
            return Err(Failure::Denied);
        }
        let reference = header("x-rsim-query-reference").map(str::to_owned);
        let raw = read_limit(
            response.into_body().into_reader(),
            MAX_REPLY,
            Failure::Network,
        )?;
        let value = serde_json::from_slice(&raw).map_err(|_| Failure::Network)?;
        Ok(Reply { value, reference })
    }
}

fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn input(reader: impl Read) -> Result<Value> {
    let bytes = read_limit(reader, MAX_REQUEST as u64, Failure::Input)?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(serde_json::json!({}));
    }
    serde_json::from_slice(&bytes).map_err(|_| Failure::Input)
}

/// Preserve the discriminator at the beginning of v2 responses without
/// converting numbers, nulls or unknown verdicts through a display layer.
pub fn write_json(mut output: impl Write, value: &Value) -> Result<()> {
    #[derive(serde::Serialize)]
    struct First<'a> {
        rsim_json: u32,
        #[serde(flatten)]
        fields: std::collections::BTreeMap<&'a str, &'a Value>,
    }
    if let Some(fields) = value.as_object().filter(|v| v.contains_key("rsim_json")) {
        if value["rsim_json"] != rsim_contract::json::VERSION {
            return Err(Failure::Network);
        }
        let fields = fields
            .iter()
            .filter(|(k, _)| k.as_str() != "rsim_json")
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        serde_json::to_writer(
            &mut output,
            &First {
                rsim_json: rsim_contract::json::VERSION,
                fields,
            },
        )
    } else {
        serde_json::to_writer(&mut output, value)
    }
    .map_err(|_| Failure::Output)?;
    output
        .write_all(b"\n")
        .and_then(|_| output.flush())
        .map_err(|_| Failure::Output)
}

pub fn export_bytes(value: &Value) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(s) = value["bytes"].as_str() {
        return STANDARD
            .decode(s)
            .map(Zeroizing::new)
            .map_err(|_| Failure::Network);
    }
    let mut bytes = Vec::new();
    write_json(&mut bytes, value)?;
    Ok(Zeroizing::new(bytes))
}

pub struct Download {
    file: File,
    until: std::time::Instant,
}
impl Download {
    /// An unnamed descriptor is automatically discarded on crash or exit.
    /// The caller holds it no longer than the approved transfer interval.
    #[cfg(target_os = "linux")]
    pub fn create(bytes: &[u8], transfer: &Transfer) -> Result<Self> {
        use rustix::fs::{MemfdFlags, memfd_create};
        use std::{io::Seek, os::unix::fs::PermissionsExt};
        if transfer.destination != Destination::PrivateFile || !transfer.valid() {
            return Err(Failure::Input);
        }
        let mut file =
            File::from(memfd_create("rsim", MemfdFlags::CLOEXEC).map_err(|_| Failure::Output)?);
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .and_then(|_| file.write_all(bytes))
            .and_then(|_| file.rewind())
            .map_err(|_| Failure::Output)?;
        Ok(Self {
            file,
            until: std::time::Instant::now()
                + Duration::from_secs(transfer.retention_seconds.into()),
        })
    }
    #[cfg(not(target_os = "linux"))]
    pub fn create(_bytes: &[u8], _transfer: &Transfer) -> Result<Self> {
        Err(Failure::Output)
    }
    pub fn handle(&self) -> String {
        use std::os::fd::AsRawFd;
        format!("/proc/{}/fd/{}", std::process::id(), self.file.as_raw_fd())
    }
    pub fn remaining(&self) -> Duration {
        self.until
            .saturating_duration_since(std::time::Instant::now())
    }
}
impl Drop for Download {
    fn drop(&mut self) {
        let _ = self.file.set_len(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_bare_canonical_https_origin() {
        assert_eq!(
            endpoint("https://rsim.example:9443/").unwrap(),
            "https://rsim.example:9443"
        );
        for bad in [
            "http://rsim.example",
            "https://u@rsim.example",
            "https://rsim.example/?t",
            "https://rsim.example/#x",
            "https://rsim.example/../",
            "https://rsim.example//",
        ] {
            assert!(endpoint(bad).is_err());
        }
    }
    #[test]
    fn responses_keep_v2_first_and_domain_verdicts() {
        let value = serde_json::json!({"answer":"Unknown","rsim_json":2,"nullable":null});
        let mut bytes = Vec::new();
        write_json(&mut bytes, &value).unwrap();
        assert!(bytes.starts_with(br#"{"rsim_json":2,"#));
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), value);
    }
}
