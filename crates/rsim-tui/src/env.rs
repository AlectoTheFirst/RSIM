//! The client env file: `KEY=VALUE` lines with `RSIM_URL`, `RSIM_TOKEN` and
//! `RSIM_CA_FILE`. A variable of the process replaces the value of the file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The settings of the client.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientEnv {
    /// The origin of the instance with no trailing `/`.
    pub url: String,
    /// The API token `rsim_<64 hex digits>`.
    pub token: Option<String>,
    /// A PEM file of more root certificates.
    pub ca_file: Option<PathBuf>,
}

impl std::fmt::Debug for ClientEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientEnv")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "set"))
            .field("ca_file", &self.ca_file)
            .finish()
    }
}

/// The keys that the client reads.
pub const KEYS: [&str; 3] = ["RSIM_URL", "RSIM_TOKEN", "RSIM_CA_FILE"];

/// The values of the `KEY=VALUE` lines of a text. An empty line and a line
/// that starts with `#` are skipped. A value in a pair of `"` or `'` loses
/// the quotes.
pub fn parse(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {} has no =", n + 1));
        };
        let value = value.trim();
        let value = [('"', '"'), ('\'', '\'')]
            .iter()
            .find_map(|(a, b)| {
                (value.len() >= 2 && value.starts_with(*a) && value.ends_with(*b))
                    .then(|| &value[1..value.len() - 1])
            })
            .unwrap_or(value);
        out.insert(key.trim().to_string(), value.to_string());
    }
    Ok(out)
}

/// True if `token` is `rsim_` and 64 lower-case hex digits.
pub fn is_token(token: &str) -> bool {
    token.strip_prefix("rsim_").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// The settings from the values of the file and the variables of the
/// process. `process` gives the value of a variable of the process.
pub fn settings(
    file: &BTreeMap<String, String>,
    process: &dyn Fn(&str) -> Option<String>,
) -> Result<ClientEnv, String> {
    let get = |k: &str| {
        process(k)
            .or_else(|| file.get(k).cloned())
            .filter(|v| !v.is_empty())
    };
    let url = get("RSIM_URL").ok_or("RSIM_URL is not set")?;
    let url = url.trim_end_matches('/').to_string();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(format!(
            "RSIM_URL {url} does not start with http:// or https://"
        ));
    }
    let token = get("RSIM_TOKEN");
    if token.as_deref().is_some_and(|t| !is_token(t)) {
        return Err("RSIM_TOKEN is not rsim_ with 64 lower-case hex digits".into());
    }
    Ok(ClientEnv {
        url,
        token,
        ca_file: get("RSIM_CA_FILE").map(PathBuf::from),
    })
}

/// Reads the env file at `path` and the variables of the process. With
/// `required` false, a missing file gives the variables of the process only.
/// On Unix, a file that the group or other users can read is refused.
pub fn load(
    path: &Path,
    required: bool,
    process: &dyn Fn(&str) -> Option<String>,
) -> Result<ClientEnv, String> {
    let shown = path.display();
    let file = match std::fs::metadata(path) {
        Ok(meta) => {
            check_mode(path, &meta)?;
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("the env file {shown} is not readable: {e}"))?;
            parse(&text).map_err(|e| format!("the env file {shown}: {e}"))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => BTreeMap::new(),
        Err(e) => return Err(format!("the env file {shown} is not readable: {e}")),
    };
    settings(&file, process)
}

#[cfg(unix)]
fn check_mode(path: &Path, meta: &std::fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "the env file {} needs the mode 0600, and the group or other users can read it",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_mode(_: &Path, _: &std::fs::Metadata) -> Result<(), String> {
    Ok(())
}
