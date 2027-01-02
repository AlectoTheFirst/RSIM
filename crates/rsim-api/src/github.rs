//! The Git sources of the scenarios and the suites: the routes
//! `/v1/github-sources`, the webhook `/v1/webhooks/github/{slug}`, the sync
//! of a source with the GitHub REST API, and the rebase of a scenario of a
//! source onto the held snapshot. A sync reads the files of the branch of
//! the source and of its open pull requests, and writes the scenarios of
//! the origins `github_branch` and `github_pr` and the suites of the origin
//! `github_branch`. One sync runs at a time.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use aws_lc_rs::hmac;
use rsim_cli::scenarios::{Bases, File, Plan, Select, Source};
use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::scenario::{ScenarioSpec, is_draft_name, is_scenario_name};
use rsim_inventory::{
    Db, GithubScenario, GithubScenarioWrite, GithubSecret, GithubSource, GithubSourceInput,
    GithubSync, Principal, SCOPE_ADMIN, SCOPE_WHATIF_READ, SCOPE_WHATIF_WRITE, ScenarioRow,
    SecretChange,
};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::handler::{Request, Response, State, from_query_error};
use crate::http_client::{self, Call, Policy, Trust};
use crate::inventory::{InventoryHandle, allow, body, from_error, json_out};
use crate::openapi::Route;
use crate::problem::{Problem, problem};
use crate::whatif_store::{Failed, PgScenarioStore, replacement, root_write};

/// The most scenario files of the branch of a source.
pub const MAX_SCENARIO_FILES: usize = 200;
/// The most bytes of a scenario file or a suite file.
pub const MAX_FILE_BYTES: usize = 256 * 1024;
// A branch with both folders at the per-file limit fits in one pass.
// A later poll can skip it and finish the remaining pull requests.
const MAX_SYNC_BYTES: usize = 2 * MAX_SCENARIO_FILES * MAX_FILE_BYTES;

fn file_budget(remaining: usize) -> Result<usize, String> {
    if remaining == 0 {
        return Err(format!("the sync reached its {MAX_SYNC_BYTES} byte limit"));
    }
    Ok(remaining.min(MAX_FILE_BYTES))
}

const MAX_DIRECTORY_ENTRIES: usize = 1000;

/// The most open pull requests of a source that a sync reads.
pub const MAX_PULLS: usize = 30;
/// The most bytes of a list of the GitHub REST API.
const MAX_LIST_BYTES: usize = 4 * 1024 * 1024;
/// The most bytes of the error of a source or of a scenario.
const MAX_ERROR_BYTES: usize = 2000;
/// The most bytes of a token, a webhook secret and a CA PEM text.
const MAX_SECRET_BYTES: usize = 1024;
const MAX_CA_BYTES: usize = 64 * 1024;
/// The API base of github.com.
pub const GITHUB_API: &str = "https://api.github.com";
/// The author of a rebase onto the held snapshot.
const AUTHOR: &str = "rsim-api";
/// The actions of a `pull_request` event that start a sync.
const PULL_ACTIONS: [&str; 4] = ["opened", "synchronize", "reopened", "closed"];

const SOURCES_READ: &[&str] = &[SCOPE_ADMIN, SCOPE_WHATIF_READ];
const SOURCES_SYNC: &[&str] = &[SCOPE_ADMIN, SCOPE_WHATIF_WRITE];

/// The scopes of `GET /v1/github-sources`, each enough.
pub const READ_SCOPES: &[&str] = SOURCES_READ;
/// The scopes of `POST /v1/github-sources/{slug}/sync`, each enough.
pub const SYNC_SCOPES: &[&str] = SOURCES_SYNC;

/// The sync state of a server: the sources whose webhook asked for a sync,
/// the lock of the running sync, the database connections of the sync and
/// of the rebase, and the test mode.
#[derive(Default)]
pub struct Runtime {
    pending: Mutex<BTreeSet<String>>,
    notify: tokio::sync::Notify,
    running: Mutex<()>,
    db: Option<Arc<Db>>,
    rebase_db: Option<Arc<Db>>,
    test: bool,
}

impl Runtime {
    /// The runtime with new connections to the database of `db`.
    pub(crate) fn with_db(mut self, db: &Db) -> Runtime {
        self.db = Some(Arc::new(db.reopen()));
        self.rebase_db = Some(Arc::new(db.reopen()));
        self
    }

    /// The runtime in test mode: an API base can be a loopback host, also
    /// over plain HTTP.
    pub(crate) fn test_mode(mut self) -> Runtime {
        self.test = true;
        self
    }

    /// Waits for a webhook that asks for a sync.
    pub async fn notified(&self) {
        self.notify.notified().await;
    }

    /// The sources whose webhook asked for a sync, in slug order.
    pub fn pending(&self) -> Vec<String> {
        lock(&self.pending).iter().cloned().collect()
    }

    fn queue(&self, slug: &str) {
        lock(&self.pending).insert(slug.to_string());
        self.notify.notify_one();
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Git source
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GithubSourceOut {
    pub slug: String,
    /// Repository, owner/name
    pub repo: String,
    pub branch: String,
    /// Scenario folder
    pub scenarios_path: String,
    /// Suite folder
    pub suites_path: String,
    /// Pull request sync
    pub include_prs: bool,
    /// API base, for rsim.admin
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base: Option<String>,
    /// CA certificates, PEM, for rsim.admin
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    /// Poll interval, for rsim.admin
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_seconds: Option<i32>,
    /// Token present, for rsim.admin
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_token: Option<bool>,
    /// Webhook secret present, for rsim.admin
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_webhook_secret: Option<bool>,
    /// Last sync, UTC
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<String>,
    /// Commit of the last sync
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sha: Option<String>,
    /// Error of the last sync, for rsim.admin
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Git sources
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GithubSourcesOut {
    pub sources: Vec<GithubSourceOut>,
}

/// Git source body
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GithubSourcePut {
    /// Repository, owner/name
    pub repo: String,
    #[serde(default)]
    pub branch: Option<String>,
    /// Scenario folder
    #[serde(default)]
    pub scenarios_path: Option<String>,
    /// Suite folder
    #[serde(default)]
    pub suites_path: Option<String>,
    /// Pull request sync
    #[serde(default)]
    pub include_prs: Option<bool>,
    /// API base
    #[serde(default)]
    pub api_base: Option<String>,
    /// CA certificates, PEM
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// Poll interval, 0 or 30 to 86400
    #[serde(default)]
    pub poll_seconds: Option<i32>,
    /// Token; empty keeps the stored token
    #[serde(default)]
    pub token: Option<String>,
    /// Webhook secret; empty keeps the stored secret
    #[serde(default)]
    pub webhook_secret: Option<String>,
}

/// Webhook result
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WebhookOut {
    /// Sync queued
    pub queued: bool,
}

/// The routes of the Git sources and of the webhook.
pub const ROUTES: &[Route] = &[
    Route {
        method: "get",
        path: "/v1/github-sources",
        id: "listGithubSources",
        summary: "Git sources",
        query: &[],
        body: &[],
        ok: (200, &[rsim_contract::schema::<GithubSourcesOut>]),
    },
    Route {
        method: "put",
        path: "/v1/github-sources/{slug}",
        id: "putGithubSource",
        summary: "Git source write",
        query: &[],
        body: &[rsim_contract::schema::<GithubSourcePut>],
        ok: (200, &[rsim_contract::schema::<GithubSourceOut>]),
    },
    Route {
        method: "delete",
        path: "/v1/github-sources/{slug}",
        id: "deleteGithubSource",
        summary: "Git source removal",
        query: &[],
        body: &[],
        ok: (204, &[]),
    },
    Route {
        method: "post",
        path: "/v1/github-sources/{slug}/sync",
        id: "syncGithubSource",
        summary: "Git source sync",
        query: &[],
        body: &[],
        ok: (200, &[rsim_contract::schema::<GithubSourceOut>]),
    },
    Route {
        method: "post",
        path: "/v1/webhooks/github/{slug}",
        id: "githubWebhook",
        summary: "GitHub webhook",
        query: &[],
        body: &[],
        ok: (202, &[rsim_contract::schema::<WebhookOut>]),
    },
];

/// The answer of a source: each field for an admin or a server with no
/// sign-in, else no API base, CA, poll interval, secret flag or error.
fn source_out(s: GithubSource, full: bool) -> GithubSourceOut {
    GithubSourceOut {
        slug: s.slug,
        repo: s.repo,
        branch: s.branch,
        scenarios_path: s.scenarios_path,
        suites_path: s.suites_path,
        include_prs: s.include_prs,
        api_base: full.then_some(s.api_base),
        ca_pem: if full { s.ca_pem } else { None },
        poll_seconds: full.then_some(s.poll_seconds),
        has_token: full.then_some(s.has_token),
        has_webhook_secret: full.then_some(s.has_webhook_secret),
        last_synced_at: s.last_synced_at,
        last_sha: s.last_sha,
        last_error: if full { s.last_error } else { None },
    }
}

fn is_admin(user: Option<&Principal>) -> bool {
    user.is_none_or(|u| u.has(SCOPE_ADMIN))
}

fn inventory(state: &State) -> Result<&InventoryHandle, Problem> {
    state
        .inventory
        .as_ref()
        .ok_or_else(|| problem(404, "no_inventory", "no inventory database".into()))
}

fn no_source(slug: &str) -> Problem {
    problem(404, "not_found", format!("no Git source {slug}"))
}

fn invalid(detail: String) -> Problem {
    problem(422, "invalid_record", detail)
}

/// True for a name of a repository, `<owner>/<name>`, each part of 1 to
/// 100 letters, digits, `.`, `_` and `-`.
pub fn is_repo(repo: &str) -> bool {
    let part = |p: &str| {
        (1..=100).contains(&p.len())
            && p != "."
            && p != ".."
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    matches!(repo.split_once('/'), Some((o, n)) if part(o) && part(n))
}

/// True for a name of a branch: 1 to 255 letters, digits, `.`, `_`, `-`
/// and `/`, with no empty part and no part `..`.
pub fn is_branch(branch: &str) -> bool {
    (1..=255).contains(&branch.len())
        && branch.split('/').all(|p| {
            !p.is_empty()
                && p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}

/// True for a folder of a repository: 1 to 200 bytes of parts of letters,
/// digits, `.`, `_` and `-`, joined by `/`, with no part `.` or `..`.
pub fn is_folder(path: &str) -> bool {
    (1..=200).contains(&path.len())
        && path.split('/').all(|p| {
            !p.is_empty()
                && p != "."
                && p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}

/// The API base `base` with no `/` at its end, or the reason that it is
/// refused: a URL of HTTPS with no user, query or fragment, whose host the
/// policy of a pinned request allows.
pub fn api_base(base: &str, test: bool) -> Result<String, String> {
    let base = base.trim_end_matches('/');
    let url = Url::parse(base).map_err(|e| format!("the API base {base:?}: {e}"))?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err("the API base has a query or a fragment".into());
    }
    let path = url.path().trim_matches('/');
    if !path.is_empty() && !is_folder(path) {
        return Err(format!("the API base has the path {path:?}"));
    }
    let host = url.host_str().unwrap_or_default().to_string();
    http_client::check(&url, Policy::Pinned { host: &host, test })?;
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// True for a commit hash: 7 to 64 hex digits.
pub fn is_sha(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The scenario name of a file `<stem>.json`, or `None`.
pub fn stem(file_name: &str) -> Option<&str> {
    file_name
        .strip_suffix(".json")
        .filter(|s| is_scenario_name(s))
}

/// The name of the scenario of the file `<stem>.json` of the pull request
/// `number`, `<stem>--pr-<number>`, or `None` above 63 bytes.
pub fn pr_name(stem: &str, number: u64) -> Option<String> {
    let name = format!("{stem}--pr-{number}");
    is_scenario_name(&name).then_some(name)
}

/// Checks the signature `X-Hub-Signature-256`, `sha256=<hex>`, of the body
/// `body` with the webhook secret `secret`.
pub fn signature_ok(secret: &str, body: &[u8], header: Option<&str>) -> bool {
    let Some(hex) = header.and_then(|h| h.strip_prefix("sha256=")) else {
        return false;
    };
    if hex.len() != 64 {
        return false;
    }
    let tag: Option<Vec<u8>> = (0..32)
        .map(|i| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok())
        .collect();
    let Some(tag) = tag else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, body, &tag).is_ok()
}

/// The text `text` cut to at most [`MAX_ERROR_BYTES`] bytes at a char
/// boundary.
fn cut(mut text: String) -> String {
    if text.len() > MAX_ERROR_BYTES {
        let mut end = MAX_ERROR_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

fn check_secret(what: &str, v: &str) -> Result<(), Problem> {
    if v.len() > MAX_SECRET_BYTES || v.chars().any(char::is_control) {
        return Err(invalid(format!(
            "the {what} has at most {MAX_SECRET_BYTES} bytes and no control character"
        )));
    }
    Ok(())
}

fn check_ca(pem: &str) -> Result<(), Problem> {
    if pem.len() > MAX_CA_BYTES {
        return Err(invalid(format!(
            "the CA PEM has at most {MAX_CA_BYTES} bytes"
        )));
    }
    let mut n = 0;
    for c in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        c.map_err(|e| invalid(format!("the CA PEM: {e}")))?;
        n += 1;
    }
    if n == 0 {
        return Err(invalid("the CA PEM has no certificate".into()));
    }
    Ok(())
}

/// The input of a source write from the body of a PUT, with the secrets
/// sealed with the key of the server.
fn source_input(
    state: &State,
    inv: &InventoryHandle,
    slug: &str,
    put: GithubSourcePut,
) -> Result<GithubSourceInput, Problem> {
    if !is_scenario_name(slug) {
        return Err(invalid(format!(
            "{slug:?} is not a slug: 1 to 63 lower-case letters, digits and '-'"
        )));
    }
    if !is_repo(&put.repo) {
        return Err(invalid(format!(
            "{:?} is not a repository: <owner>/<name>",
            put.repo
        )));
    }
    let branch = put.branch.unwrap_or_else(|| "main".into());
    if !is_branch(&branch) {
        return Err(invalid(format!("{branch:?} is not a branch name")));
    }
    let folder = |v: Option<String>, default: &str| -> Result<String, Problem> {
        let v = v.unwrap_or_else(|| default.into());
        let v = v.trim_matches('/').to_string();
        if is_folder(&v) {
            Ok(v)
        } else {
            Err(invalid(format!("{v:?} is not a folder of a repository")))
        }
    };
    let scenarios_path = folder(put.scenarios_path, "scenarios")?;
    let suites_path = folder(put.suites_path, "suites")?;
    let api_base = api_base(
        put.api_base.as_deref().unwrap_or(GITHUB_API),
        state.github.test,
    )
    .map_err(invalid)?;
    let ca_pem = put.ca_pem.filter(|p| !p.trim().is_empty());
    if let Some(p) = &ca_pem {
        check_ca(p)?;
    }
    let poll_seconds = put.poll_seconds.unwrap_or(300);
    if !(poll_seconds == 0 || (30..=86_400).contains(&poll_seconds)) {
        return Err(invalid(format!(
            "the poll interval {poll_seconds} is not 0 or 30 to 86400 seconds"
        )));
    }
    let seal =
        |what: &str, part: GithubSecret, v: Option<String>| -> Result<SecretChange, Problem> {
            let Some(v) = v.filter(|v| !v.is_empty()) else {
                return Ok(SecretChange::Keep);
            };
            check_secret(what, &v)?;
            let key = inv.secret_key().ok_or_else(|| {
                problem(
                    409,
                    "no_secret_key",
                    "rsim-api has no RSIM_SECRET_KEY".into(),
                )
            })?;
            let sealed = key
                .seal_github(slug, part, &v)
                .map_err(|e| problem(500, "internal", format!("the {what}: {e}")))?;
            Ok(SecretChange::Set(sealed))
        };
    Ok(GithubSourceInput {
        slug: slug.to_string(),
        repo: put.repo,
        branch,
        scenarios_path,
        suites_path,
        include_prs: put.include_prs.unwrap_or(true),
        api_base,
        ca_pem,
        poll_seconds,
        token: seal("token", GithubSecret::Token, put.token)?,
        webhook_secret: seal("webhook secret", GithubSecret::Webhook, put.webhook_secret)?,
    })
}

fn no_content() -> Response {
    Response {
        status: 204,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

/// The route of the segments after `/v1/github-sources`.
pub fn route_sources(
    state: &State,
    req: &Request,
    rest: &[&str],
    user: Option<&Principal>,
) -> Result<Response, Problem> {
    let inv = inventory(state)?;
    let db = inv.db();
    let actor = user.map_or(crate::inventory::ACTOR, |u| u.name.as_str());
    match rest {
        [] => {
            allow(req, &["GET"])?;
            let full = is_admin(user);
            let list = inv.run(db.list_github_sources()).map_err(from_error)?;
            Ok(json_out(&GithubSourcesOut {
                sources: list.into_iter().map(|s| source_out(s, full)).collect(),
            }))
        }
        [slug] => {
            allow(req, &["PUT", "DELETE"])?;
            if req.method == "PUT" {
                let put: GithubSourcePut = body(req)?;
                let input = source_input(state, inv, slug, put)?;
                let created = inv
                    .run(db.put_github_source(&input, actor))
                    .map_err(from_error)?;
                let s = inv
                    .run(db.get_github_source(slug))
                    .map_err(from_error)?
                    .ok_or_else(|| no_source(slug))?;
                let mut res = json_out(&source_out(s, true));
                if created {
                    res.status = 201;
                }
                Ok(res)
            } else {
                let rows = inv.run(db.github_scenarios(slug)).map_err(from_error)?;
                if !inv
                    .run(db.delete_github_source(slug, actor))
                    .map_err(from_error)?
                {
                    return Err(no_source(slug));
                }
                for r in rows {
                    state.models().forget_scenario(&r.name);
                }
                Ok(no_content())
            }
        }
        [slug, "sync"] => {
            allow(req, &["POST"])?;
            let s = sync(state, slug)?;
            Ok(json_out(&source_out(s, is_admin(user))))
        }
        _ => Err(problem(
            404,
            "not_found",
            format!("{} is not a resource", req.path),
        )),
    }
}

fn unauthorized(detail: &str) -> Problem {
    problem(401, "invalid_signature", detail.into())
}

/// The route `POST /v1/webhooks/github/{slug}`.
pub fn route_webhook(state: &State, req: &Request, slug: &str) -> Result<Response, Problem> {
    allow(req, &["POST"])?;
    let inv = inventory(state)?;
    let db = inv.db();
    let source = inv
        .run(db.get_github_source(slug))
        .map_err(from_error)?
        .ok_or_else(|| no_source(slug))?;
    let (_, sealed) = inv.run(db.github_secrets(slug)).map_err(from_error)?;
    let secret = match (sealed, inv.secret_key()) {
        (Some(s), Some(key)) => key
            .open_github(slug, GithubSecret::Webhook, &s)
            .map_err(|_| unauthorized("the webhook secret does not open"))?,
        _ => return Err(unauthorized("the source has no webhook secret")),
    };
    let header = req.headers.get("x-hub-signature-256").map(String::as_str);
    if !signature_ok(&secret, &req.body, header) {
        return Err(unauthorized("the signature does not match"));
    }
    let event = req.headers.get("x-github-event").map(String::as_str);
    let form = req
        .headers
        .get("content-type")
        .is_some_and(|t| t.starts_with("application/x-www-form-urlencoded"));
    let payload = if form {
        url::form_urlencoded::parse(&req.body)
            .find(|(k, _)| k == "payload")
            .map(|(_, v)| v.into_owned().into_bytes())
            .unwrap_or_default()
    } else {
        req.body.clone()
    };
    let v: Value = serde_json::from_slice(&payload).unwrap_or(Value::Null);
    if matches!(event, Some("push" | "pull_request")) && !v.is_object() {
        return Err(problem(
            422,
            "invalid_body",
            "the payload of the event is not a JSON object".into(),
        ));
    }
    let branch_ref = format!("refs/heads/{}", source.branch);
    let queued = match event {
        Some("push") => v["ref"].as_str() == Some(branch_ref.as_str()),
        Some("pull_request") => {
            source.include_prs
                && v["action"]
                    .as_str()
                    .is_some_and(|a| PULL_ACTIONS.contains(&a))
                && v["pull_request"]["base"]["ref"].as_str() == Some(source.branch.as_str())
        }
        _ => false,
    };
    if queued {
        state.github.queue(slug);
    }
    let mut res = json_out(&WebhookOut { queued });
    res.status = if queued { 202 } else { 200 };
    Ok(res)
}

/// A file of the repository: its path and its text, or the reason that
/// it has no text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetched {
    pub path: String,
    pub stem: String,
    pub text: Result<String, String>,
}

/// The files of a folder of the branch at a commit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Folder {
    /// The files that the sync read, at most the limit.
    pub files: Vec<Fetched>,
    /// The stem of each `.json` file of the folder.
    pub stems: Vec<String>,
    /// True if the read of a file failed.
    pub failed: bool,
}

/// The branch of a source at a commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Branch {
    pub sha: String,
    pub etag: Option<String>,
    /// `github:<login>`, or `github:<name>` of a commit with no login.
    pub author: String,
    /// `None` if the list failed.
    pub scenarios: Option<Folder>,
    pub suites: Option<Folder>,
}

/// An open pull request and its scenario files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pull {
    pub number: u64,
    pub url: String,
    pub head_ref: String,
    pub head_sha: String,
    pub author: String,
    /// The scenario files of the pull request, or `None` if the sync did
    /// not read them.
    pub files: Option<Vec<Fetched>>,
}

/// The open pull requests of a source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pulls {
    pub pulls: Vec<Pull>,
    /// True if the list holds each open pull request.
    pub complete: bool,
}

/// What a sync read from GitHub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    /// `None` if the branch has the ETag of the last sync.
    pub branch: Option<Branch>,
    /// `None` with no pull request sync, or if the list failed.
    pub pulls: Option<Pulls>,
    pub errors: Vec<String>,
}

/// The GitHub REST API of a source.
struct Github<'a> {
    base: &'a str,
    host: String,
    repo: &'a str,
    token: Option<String>,
    ca_pem: Option<&'a str>,
    test: bool,
}

impl Github<'_> {
    async fn get(
        &self,
        path_and_query: &str,
        accept: &str,
        etag: Option<&str>,
        max: usize,
    ) -> Result<http_client::Reply, String> {
        let url = format!("{}/repos/{}/{path_and_query}", self.base, self.repo);
        let auth = self.token.as_ref().map(|t| format!("Bearer {t}"));
        let mut headers: Vec<(&str, &str)> =
            vec![("accept", accept), ("x-github-api-version", "2022-11-28")];
        if let Some(a) = &auth {
            headers.push(("authorization", a));
        }
        if let Some(e) = etag {
            headers.push(("if-none-match", e));
        }
        let trust = match self.ca_pem {
            Some(p) => Trust::Pem(p),
            None => Trust::Public,
        };
        http_client::send(&Call {
            method: "GET",
            url: &url,
            headers: &headers,
            body: None,
            trust,
            policy: Policy::Pinned {
                host: &self.host,
                test: self.test,
            },
            max_body: max,
        })
        .await
        .map_err(|e| format!("GET {path_and_query}: {e}"))
    }

    async fn json(&self, path_and_query: &str) -> Result<Option<Value>, String> {
        let r = self
            .get(
                path_and_query,
                "application/vnd.github+json",
                None,
                MAX_LIST_BYTES,
            )
            .await?;
        match r.status {
            200 => serde_json::from_slice(&r.body)
                .map(Some)
                .map_err(|e| format!("GET {path_and_query}: {e}")),
            404 => Ok(None),
            s => Err(format!("GET {path_and_query}: HTTP {s}")),
        }
    }

    /// The commit of the branch with its ETag and author, or `None` for
    /// the ETag `etag`.
    async fn get_branch_sha(
        &self,
        branch: &str,
        etag: Option<&str>,
    ) -> Result<Option<(String, Option<String>, String)>, String> {
        let path = format!("commits/{branch}");
        let r = self
            .get(&path, "application/vnd.github+json", etag, MAX_LIST_BYTES)
            .await?;
        match r.status {
            304 => Ok(None),
            200 => {
                let v: Value =
                    serde_json::from_slice(&r.body).map_err(|e| format!("GET {path}: {e}"))?;
                let sha = v["sha"]
                    .as_str()
                    .filter(|s| is_sha(s))
                    .ok_or_else(|| format!("GET {path}: no commit"))?
                    .to_string();
                let who = v["author"]["login"]
                    .as_str()
                    .or(v["commit"]["author"]["name"].as_str())
                    .unwrap_or("unknown");
                Ok(Some((
                    sha,
                    r.header("etag").map(str::to_string),
                    format!("github:{who}"),
                )))
            }
            s => Err(format!("GET {path}: HTTP {s}")),
        }
    }

    // A 404 can mean missing permissions. Only a complete listing of
    // the parent at the same commit proves that a folder is absent.
    async fn list_dir(&self, path: &str, sha: &str) -> Result<Vec<(String, u64)>, String> {
        let mut current = path;
        let mut missing = None;
        loop {
            let resource = if current.is_empty() {
                format!("contents?ref={sha}")
            } else {
                format!("contents/{current}?ref={sha}")
            };
            let Some(v) = self.json(&resource).await? else {
                if current.is_empty() {
                    return Err(format!("GET contents/{path}: HTTP 404"));
                }
                let (parent, name) = current.rsplit_once('/').unwrap_or(("", current));
                current = parent;
                missing = Some(name);
                continue;
            };
            let items = v
                .as_array()
                .ok_or_else(|| format!("{current} is not a folder"))?;
            if items.len() >= MAX_DIRECTORY_ENTRIES {
                return Err(format!(
                    "incomplete listing of {current} at the directory limit"
                ));
            }
            let mut out = BTreeMap::new();
            for item in items {
                let name = item["name"]
                    .as_str()
                    .filter(|s| !s.is_empty() && !s.contains('/'))
                    .ok_or_else(|| format!("invalid entry in {current}"))?;
                if Some(name) == missing {
                    return Err(format!("GET contents/{path}: HTTP 404"));
                }
                match item["type"].as_str() {
                    Some("file") if name.ends_with(".json") && missing.is_none() => {
                        let size = item["size"]
                            .as_u64()
                            .ok_or_else(|| format!("missing size for {name}"))?;
                        if out.insert(name.to_owned(), size).is_some() {
                            return Err(format!("duplicate file {name}"));
                        }
                    }
                    Some("file" | "dir" | "symlink" | "submodule") => {}
                    _ => return Err(format!("invalid type for {name}")),
                }
            }
            return Ok(out.into_iter().collect());
        }
    }

    /// The text of the file `path` at the commit `sha`.
    async fn get_raw_file(
        &self,
        path: &str,
        sha: &str,
        remaining: &mut usize,
    ) -> Result<String, String> {
        let limit = file_budget(*remaining)?;
        let p = format!("contents/{path}?ref={sha}");
        let r = self
            .get(&p, "application/vnd.github.raw+json", None, limit)
            .await?;
        if r.status != 200 {
            return Err(format!("GET {p}: HTTP {}", r.status));
        }
        *remaining -= r.body.len();
        String::from_utf8(r.body).map_err(|_| format!("{path} is not UTF-8"))
    }

    async fn list_open_prs(&self, branch: &str) -> Result<(Vec<Value>, bool), String> {
        let p = format!("pulls?state=open&base={branch}&per_page=100");
        let v = self
            .json(&p)
            .await?
            .ok_or_else(|| format!("GET {p}: HTTP 404"))?;
        let Value::Array(list) = v else {
            return Err(format!("GET {p}: not a list"));
        };
        let complete = list.len() < 100;
        Ok((list, complete))
    }

    // Retain matching names only. A changed-file page can contain
    // several MiB of patch data.
    async fn list_pr_files(&self, number: u64, folder: &str) -> Result<BTreeSet<String>, String> {
        const PER_PAGE: usize = 100;
        let prefix = format!("{folder}/");
        let mut files = BTreeSet::new();
        for page in 1..=30 {
            let p = format!("pulls/{number}/files?per_page={PER_PAGE}&page={page}");
            let v = self
                .json(&p)
                .await?
                .ok_or_else(|| format!("GET {p}: HTTP 404"))?;
            let items = v
                .as_array()
                .filter(|a| a.len() <= PER_PAGE)
                .ok_or_else(|| format!("GET {p}: invalid page"))?;
            for item in items {
                let (Some(path), Some(status)) =
                    (item["filename"].as_str(), item["status"].as_str())
                else {
                    return Err(format!("GET {p}: invalid file"));
                };
                let Some(name) = path.strip_prefix(&prefix).filter(|n| !n.contains('/')) else {
                    continue;
                };
                if status == "removed" || !name.ends_with(".json") {
                    continue;
                }
                let stem = stem(name)
                    .filter(|s| pr_name(s, number).is_some())
                    .ok_or_else(|| format!("{path}: invalid pull request scenario name"))?;
                if !files.insert(stem.to_owned()) {
                    return Err(format!("duplicate file {path}"));
                }
                if files.len() > MAX_SCENARIO_FILES {
                    return Err(format!("more than {MAX_SCENARIO_FILES} scenario files"));
                }
            }
            if items.len() < PER_PAGE {
                return Ok(files);
            }
        }
        Err(format!(
            "pull request #{number} reached the GitHub limit of 3000 changed files"
        ))
    }

    /// The files `names` of the folder `path`, each with its text or the
    /// reason that it has none.
    async fn read_folder(
        &self,
        path: &str,
        sha: &str,
        remaining: &mut usize,
        errors: &mut Vec<String>,
    ) -> Result<Folder, String> {
        let list = self.list_dir(path, sha).await?;
        let mut folder = Folder::default();
        if list.len() > MAX_SCENARIO_FILES {
            return Err(format!(
                "{path} has more than {MAX_SCENARIO_FILES} scenario files"
            ));
        }
        for (name, size) in list {
            let Some(stem) = stem(&name) else {
                errors.push(format!("{path}/{name}: the name is not a scenario name"));
                continue;
            };
            folder.stems.push(stem.to_string());
            let file_path = format!("{path}/{name}");
            let text = if size > MAX_FILE_BYTES as u64 {
                Err(format!(
                    "the file has {size} bytes, more than {MAX_FILE_BYTES}"
                ))
            } else {
                let t = self.get_raw_file(&file_path, sha, remaining).await;
                folder.failed |= t.is_err();
                t
            };
            folder.files.push(Fetched {
                path: file_path,
                stem: stem.to_string(),
                text,
            });
        }
        Ok(folder)
    }
}

/// Reads the branch of `source` with the token `token` and the open pull
/// requests whose head commit is not the commit in `known`. In test mode
/// the API base can be plain HTTP to a loopback host.
pub async fn read_source(
    source: &GithubSource,
    token: Option<String>,
    test: bool,
    known: &BTreeMap<u64, String>,
) -> Reading {
    read_with_history(source, token, test, History::Verified(known)).await
}

enum History<'a> {
    Verified(&'a BTreeMap<u64, String>),
    Stored(&'a [ScenarioRow]),
}

async fn read_with_history(
    source: &GithubSource,
    token: Option<String>,
    test: bool,
    history: History<'_>,
) -> Reading {
    let host = Url::parse(&source.api_base)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    let gh = Github {
        base: source.api_base.trim_end_matches('/'),
        host,
        repo: &source.repo,
        token,
        ca_pem: source.ca_pem.as_deref(),
        test,
    };
    read(&gh, source, history).await
}

/// The held snapshot of the twin `store`, loaded on the first call, or
/// `None` for a server with no store.
fn held(state: &State) -> Option<String> {
    state.settings.store.as_ref()?;
    state.models().newest().ok()
}

async fn read(gh: &Github<'_>, source: &GithubSource, history: History<'_>) -> Reading {
    let mut remaining = MAX_SYNC_BYTES;
    let mut errors = Vec::new();
    let branch = match gh
        .get_branch_sha(&source.branch, source.etag.as_deref())
        .await
    {
        Ok(None) => None,
        Ok(Some((sha, etag, author))) => {
            let folder = |r: Result<Folder, String>, errors: &mut Vec<String>| match r {
                Ok(f) => Some(f),
                Err(e) => {
                    errors.push(e);
                    None
                }
            };
            let r = gh
                .read_folder(&source.scenarios_path, &sha, &mut remaining, &mut errors)
                .await;
            let scenarios = folder(r, &mut errors);
            let r = gh
                .read_folder(&source.suites_path, &sha, &mut remaining, &mut errors)
                .await;
            let suites = folder(r, &mut errors);
            Some(Branch {
                sha,
                etag,
                author,
                scenarios,
                suites,
            })
        }
        Err(e) => {
            errors.push(e);
            return Reading {
                branch: None,
                pulls: None,
                errors,
            };
        }
    };
    let pulls = if source.include_prs {
        match gh.list_open_prs(&source.branch).await {
            Ok((list, mut complete)) => {
                let mut seen = BTreeSet::new();
                let mut pulls = Vec::new();
                for p in &list {
                    let (Some(number), Some(head_sha)) = (
                        p["number"]
                            .as_u64()
                            .filter(|n| *n > 0 && i32::try_from(*n).is_ok() && seen.insert(*n)),
                        p["head"]["sha"].as_str().filter(|s| is_sha(s)),
                    ) else {
                        complete = false;
                        errors.push("incomplete pull request metadata".into());
                        continue;
                    };
                    pulls.push(Pull {
                        number,
                        url: p["html_url"].as_str().unwrap_or_default().to_string(),
                        head_ref: p["head"]["ref"].as_str().unwrap_or_default().to_string(),
                        head_sha: head_sha.to_string(),
                        author: format!(
                            "github:{}",
                            p["user"]["login"].as_str().unwrap_or("unknown")
                        ),
                        files: None,
                    });
                }
                pulls.sort_by_key(|p| std::cmp::Reverse(p.number));
                for (i, p) in pulls.iter_mut().enumerate() {
                    if i >= MAX_PULLS
                        || matches!(history, History::Verified(known) if known.get(&p.number) == Some(&p.head_sha))
                    {
                        continue;
                    }
                    match read_pull(gh, source, p, &history, &mut remaining).await {
                        Ok(files) => p.files = files,
                        Err(e) => errors.push(format!("pull request {}: {e}", p.number)),
                    }
                }
                if pulls.len() > MAX_PULLS {
                    errors.push(format!(
                        "{} open pull requests; the sync reads the newest {MAX_PULLS}",
                        pulls.len()
                    ));
                }
                Some(Pulls { pulls, complete })
            }
            Err(e) => {
                errors.push(e);
                None
            }
        }
    } else {
        None
    };
    Reading {
        branch,
        pulls,
        errors,
    }
}

/// The scenario files that the pull request `p` adds or changes.
async fn read_pull(
    gh: &Github<'_>,
    source: &GithubSource,
    p: &Pull,
    history: &History<'_>,
    remaining: &mut usize,
) -> Result<Option<Vec<Fetched>>, String> {
    let names = gh.list_pr_files(p.number, &source.scenarios_path).await?;
    // Legacy rows and interrupted writes can share a head without
    // representing every file. Compare the complete listing first.
    if let History::Stored(rows) = history {
        let mut paths = BTreeSet::new();
        let same = rows
            .iter()
            .filter(|r| r.origin == "github_pr" && r.pr_number == i32::try_from(p.number).ok())
            .all(|r| {
                r.sync_error.is_none()
                    && r.source_sha.as_ref() == Some(&p.head_sha)
                    && r.source_path
                        .as_deref()
                        .is_some_and(|path| paths.insert(path))
            });
        if same
            && paths.len() == names.len()
            && names
                .iter()
                .all(|n| paths.contains(format!("{}/{n}.json", source.scenarios_path).as_str()))
        {
            return Ok(None);
        }
    }
    let mut out = Vec::with_capacity(names.len());
    for stem in names {
        let path = format!("{}/{stem}.json", source.scenarios_path);
        let text = gh.get_raw_file(&path, &p.head_sha, remaining).await?;
        out.push(Fetched {
            path,
            stem,
            text: Ok(text),
        });
    }
    Ok(Some(out))
}

/// The portable scenario of the text of the file `<stem>.json`: a
/// portable scenario, or the newest revision of a scenario file.
pub fn parse_scenario(text: &str, stem: &str) -> Result<ScenarioSpec, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("the file: {e}"))?;
    let spec = if v.get("rsim_scenario_spec").is_some() {
        serde_json::from_value::<ScenarioSpec>(v).map_err(|e| format!("the file: {e}"))?
    } else if v.get("rsim_scenario").is_some() {
        let file: File = serde_json::from_value(v).map_err(|e| format!("the file: {e}"))?;
        let file = file.imported(None).map_err(|e| e.detail)?;
        file.to_spec(file.head())
    } else {
        return Err("the file has no rsim_scenario_spec and no rsim_scenario".into());
    };
    if spec.name != stem {
        return Err(format!("the file holds the scenario {}", spec.name));
    }
    Ok(spec)
}

/// Refuses a scenario whose newest revision does not build on its base.
fn build(state: &State, file: &File) -> Result<(), QueryError> {
    let tools = state.models();
    let head = &file.revisions[file.head()];
    let plan = Plan::of(file, head)?;
    if plan.layers.is_empty() {
        return tools.check(&head.base);
    }
    tools.build(&file.name, &head.base, &plan).map(|_| ())
}

fn write_of(
    file: File,
    sync_error: Option<String>,
    prior: Option<Source>,
    roots: bool,
) -> Result<GithubScenarioWrite, QueryError> {
    let write = if let Some(source) = prior {
        let name = file.name.clone();
        root_write(source.prepare(file, &name)?.parameters())?
    } else {
        replacement(file, roots)?
    };
    Ok(GithubScenarioWrite {
        write,
        sync_error: sync_error.map(cut),
    })
}

fn git_head(
    old: Option<&ScenarioRow>,
    selected: Option<Value>,
) -> Result<(Option<File>, Option<Source>), QueryError> {
    if let (Some(row), Some(selected)) = (old, selected) {
        let (view, source) = PgScenarioStore::decode_selection(row, Select::default(), selected)?;
        Ok((Some(view.file), Some(source)))
    } else {
        Ok((old.and_then(file_of), None))
    }
}

/// The file of a row, or `None` for a body that is not a scenario file of
/// that name.
fn file_of(row: &ScenarioRow) -> Option<File> {
    let f: File = serde_json::from_value(row.body.clone()).ok()?;
    (f.check().is_ok() && f.name == row.name).then_some(f)
}

/// The scenario `name` after a sync with the portable scenario `spec` or
/// with its error: a new revision on `base` for a change, and the error of
/// the sync or of the build of the newest revision. With `built`, the old
/// file built with no error, and a file with no change is not built again.
#[allow(clippy::too_many_arguments)]
fn synced_file(
    old: Option<&File>,
    built: bool,
    name: &str,
    spec: Result<ScenarioSpec, String>,
    base: &str,
    author: &str,
    action: &str,
    build: &dyn Fn(&File) -> Result<(), QueryError>,
) -> Result<(File, Option<String>), QueryError> {
    if old.is_none() && is_draft_name(name) {
        return Err(QueryError::new(
            ErrorCode::InvalidQuery,
            "this name is reserved for drafts",
        ));
    }
    let fresh = || File::create(name, base, author);
    let spec = match spec {
        Ok(s) => s,
        Err(e) => return Ok((old.cloned().map_or_else(fresh, Ok)?, Some(e))),
    };
    let result = match old {
        Some(f) => {
            let mut f = f.clone();
            f.sync_spec(&spec, base, author, action)
                .map(|changed| (f, changed))
        }
        None => {
            let mut s = spec.clone();
            s.name = name.to_string();
            File::from_spec(&s, base, author).map(|mut f| {
                f.revisions[0].action = action.to_string();
                (f, true)
            })
        }
    };
    match result {
        Ok((f, changed)) => {
            let error = if changed || !built {
                build(&f).err().map(|e| e.detail)
            } else {
                None
            };
            Ok((f, error))
        }
        Err(e) => Ok((old.cloned().map_or_else(fresh, Ok)?, Some(e.detail))),
    }
}

/// Writes the scenario of the file `f` with the source `meta`. An error
/// that keeps the row from its write goes to `errors`, and the result is
/// false.
#[allow(clippy::too_many_arguments)]
fn write_scenario(
    state: &State,
    inv: &InventoryHandle,
    db: &Db,
    meta: &GithubScenario,
    f: &Fetched,
    base: &str,
    author: &str,
    errors: &mut Vec<String>,
) -> bool {
    let short: String = meta.source_sha.chars().take(7).collect();
    let action = format!("sync {short}");
    let spec = f.text.clone().and_then(|t| parse_scenario(&t, &f.stem));
    let r = inv.run_with_work(async |work| {
        db.sync_revision(meta, author, true, |old, selected, roots| {
            work.measure(|| {
                let (old_file, prior) = git_head(old.as_ref(), selected).map_err(Failed)?;
                let built = old.as_ref().is_some_and(|o| o.sync_error.is_none());
                let (file, error) = synced_file(
                    old_file.as_ref(),
                    built,
                    &meta.name,
                    spec,
                    base,
                    author,
                    &action,
                    &|file| build(state, file),
                )
                .map_err(Failed)?;
                Ok::<_, Failed>((
                    Some(write_of(file, error, prior, roots).map_err(Failed)?),
                    (),
                ))
            })
        })
        .await
    });
    match r {
        Ok(()) => {
            state.models().forget_scenario(&meta.name);
            true
        }
        Err(e) => {
            errors.push(format!("{}: {}", f.path, e.0.detail));
            false
        }
    }
}

/// Syncs the source `slug` and gives its state after the sync. The errors
/// of the files and of the reads are in `last_error` and in the
/// `sync_error` of each scenario.
pub fn sync(state: &State, slug: &str) -> Result<GithubSource, Problem> {
    let inv = inventory(state)?;
    let db = state
        .github
        .db
        .as_deref()
        .ok_or_else(|| problem(404, "no_inventory", "no inventory database".into()))?;
    let _running = lock(&state.github.running);
    let source = inv
        .run(db.get_github_source(slug))
        .map_err(from_error)?
        .ok_or_else(|| no_source(slug))?;
    let mut errors: Vec<String> = Vec::new();
    let token = match (source.has_token, inv.secret_key()) {
        (false, _) => None,
        (true, Some(key)) => {
            let (sealed, _) = inv.run(db.github_secrets(slug)).map_err(from_error)?;
            match sealed.map(|s| key.open_github(slug, GithubSecret::Token, &s)) {
                Some(Ok(t)) => Some(t),
                Some(Err(e)) => {
                    errors.push(format!("the token: {e}"));
                    None
                }
                None => None,
            }
        }
        (true, None) => {
            errors.push("rsim-api has no RSIM_SECRET_KEY to open the token".into());
            None
        }
    };
    let rows = inv.run(db.github_scenarios(slug)).map_err(from_error)?;
    let reading = inv.wait(read_with_history(
        &source,
        token,
        state.github.test,
        History::Stored(&rows),
    ));
    errors.extend(reading.errors.iter().cloned());
    let held = held(state);
    let complete = apply(
        state,
        inv,
        db,
        &source,
        &rows,
        &reading,
        held.as_deref(),
        &mut errors,
    );
    let branch = reading.branch.as_ref();
    let record = GithubSync {
        etag: branch.filter(|_| complete).and_then(|b| b.etag.clone()),
        sha: branch.filter(|_| complete).map(|b| b.sha.clone()),
        error: (!errors.is_empty()).then(|| cut(errors.join("\n"))),
    };
    inv.run(db.record_github_sync(slug, &record))
        .map_err(from_error)?;
    inv.run(db.get_github_source(slug))
        .map_err(from_error)?
        .ok_or_else(|| no_source(slug))
}

/// The scenarios of the pull requests `pulls` after a sync: the names of
/// the rows of `rows` to keep, and the name, the pull request and the file
/// of each scenario to write, whose names are also kept. A pull request
/// that the sync did not read keeps its rows. With an incomplete list, a
/// row of a pull request that is not in the list is kept.
pub fn pull_plan<'a>(
    rows: &[ScenarioRow],
    pulls: &'a Pulls,
    errors: &mut Vec<String>,
) -> (Vec<String>, Vec<(String, &'a Pull, &'a Fetched)>) {
    let rows: Vec<&ScenarioRow> = rows.iter().filter(|r| r.origin == "github_pr").collect();
    let number = |r: &ScenarioRow| r.pr_number.and_then(|n| u64::try_from(n).ok());
    let mut keep: Vec<String> = Vec::new();
    let mut writes = Vec::new();
    if !pulls.complete {
        let open: BTreeSet<u64> = pulls.pulls.iter().map(|p| p.number).collect();
        for r in &rows {
            if number(r).is_none_or(|n| !open.contains(&n)) {
                keep.push(r.name.clone());
            }
        }
    }
    for p in &pulls.pulls {
        let Some(files) = &p.files else {
            for r in rows.iter().filter(|r| number(r) == Some(p.number)) {
                keep.push(r.name.clone());
            }
            continue;
        };
        for f in files {
            let Some(name) = pr_name(&f.stem, p.number) else {
                errors.push(format!(
                    "pull request {}: {}: the scenario name is longer than 63 bytes",
                    p.number, f.path
                ));
                continue;
            };
            keep.push(name.clone());
            writes.push((name, p, f));
        }
    }
    keep.sort();
    keep.dedup();
    (keep, writes)
}

/// Writes the scenarios and the suites of a reading and removes those
/// whose files or pull requests are gone. True if the branch part is
/// complete.
#[allow(clippy::too_many_arguments)]
fn apply(
    state: &State,
    inv: &InventoryHandle,
    db: &Db,
    source: &GithubSource,
    rows: &[ScenarioRow],
    reading: &Reading,
    held: Option<&str>,
    errors: &mut Vec<String>,
) -> bool {
    let slug = source.slug.as_str();
    let mut complete = true;
    let forget = |names: Vec<String>| {
        for n in names {
            state.models().forget_scenario(&n);
        }
    };
    if let Some(b) = &reading.branch {
        match (&b.scenarios, held) {
            (Some(folder), Some(base)) => {
                complete &= !folder.failed;
                for f in &folder.files {
                    let meta = GithubScenario {
                        name: f.stem.clone(),
                        origin: "github_branch".into(),
                        source_slug: slug.to_string(),
                        source_path: f.path.clone(),
                        source_ref: source.branch.clone(),
                        source_sha: b.sha.clone(),
                        pr_number: None,
                        pr_url: None,
                    };
                    complete &= write_scenario(state, inv, db, &meta, f, base, &b.author, errors);
                }
                if !folder.failed {
                    match inv.run(db.delete_github_scenarios(slug, "github_branch", &folder.stems))
                    {
                        Ok(gone) => forget(gone),
                        Err(e) => {
                            errors.push(e.to_string());
                            complete = false;
                        }
                    }
                }
            }
            (Some(_), None) => {
                errors.push("the server holds no snapshot for the scenarios".into());
                complete = false;
            }
            (None, _) => complete = false,
        }
        match &b.suites {
            Some(folder) => {
                complete &= !folder.failed;
                for f in &folder.files {
                    let r = f.text.clone().and_then(|t| {
                        let s = rsim_cli::suites::parse(&t, &f.path).map_err(|e| e.detail)?;
                        if s.name != f.stem {
                            return Err(format!("the file holds the suite {}", s.name));
                        }
                        serde_json::to_value(&s).map_err(|e| e.to_string())
                    });
                    let written = r.map(|body| {
                        inv.run(db.sync_suite(&f.stem, &body, slug, &f.path, &b.sha, &b.author))
                    });
                    match written {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            errors.push(format!("{}: {e}", f.path));
                            complete = false;
                        }
                        Err(e) => errors.push(format!("{}: {e}", f.path)),
                    }
                }
                if !folder.failed
                    && let Err(e) = inv.run(db.delete_github_suites(slug, &folder.stems))
                {
                    errors.push(e.to_string());
                    complete = false;
                }
            }
            None => complete = false,
        }
    }
    match (&reading.pulls, source.include_prs, held) {
        (_, false, _) => match inv.run(db.delete_github_scenarios(slug, "github_pr", &[])) {
            Ok(gone) => forget(gone),
            Err(e) => errors.push(e.to_string()),
        },
        (None, true, _) | (Some(_), true, None) => {}
        (Some(pulls), true, Some(base)) => {
            let (keep, writes) = pull_plan(rows, pulls, errors);
            for (name, p, f) in writes {
                let meta = GithubScenario {
                    name,
                    origin: "github_pr".into(),
                    source_slug: slug.to_string(),
                    source_path: f.path.clone(),
                    source_ref: p.head_ref.clone(),
                    source_sha: p.head_sha.clone(),
                    pr_number: i32::try_from(p.number).ok(),
                    pr_url: Some(p.url.clone()).filter(|u| !u.is_empty()),
                };
                write_scenario(state, inv, db, &meta, f, base, &p.author, errors);
            }
            match inv.run(db.delete_github_scenarios(slug, "github_pr", &keep)) {
                Ok(gone) => forget(gone),
                Err(e) => errors.push(e.to_string()),
            }
        }
    }
    complete
}

/// Syncs each source whose webhook asked for a sync and each source whose
/// poll interval has passed. Gives the slug and the result of each sync.
pub fn run_due(state: &State) -> Vec<(String, Result<(), String>)> {
    let Some(inv) = state.inventory.as_ref() else {
        return Vec::new();
    };
    let mut slugs: BTreeSet<String> = std::mem::take(&mut *lock(&state.github.pending));
    if let Some(db) = state.github.db.as_deref() {
        match inv.run(db.due_github_sources()) {
            Ok(due) => slugs.extend(due),
            Err(e) => return vec![(String::new(), Err(e.to_string()))],
        }
    }
    slugs
        .into_iter()
        .map(|slug| {
            let r = sync(state, &slug).map(|_| ()).map_err(|p| p.detail);
            (slug, r)
        })
        .collect()
}

/// Moves the scenario `name` of a Git source whose newest revision has a
/// base older than the held snapshot onto the held snapshot. A layer
/// conflict is the sync error of the scenario and a 409 `layer_conflict`.
/// A scenario of another origin does not change.
pub(crate) fn rebase_held(state: &State, name: &str) -> Result<(), Problem> {
    if !is_scenario_name(name) {
        return Ok(());
    }
    let (Some(inv), Some(db)) = (state.inventory.as_ref(), state.github.rebase_db.as_deref())
    else {
        return Ok(());
    };
    let row = inv.run(inv.db().github_head(name)).map_err(from_error)?;
    let Some(row) = row.filter(|r| matches!(r.origin.as_str(), "github_branch" | "github_pr"))
    else {
        return Ok(());
    };
    let Some(held) = held(state) else {
        return Ok(());
    };
    let Ok(held_second) = rsim_cli::scenarios::base_second(&held) else {
        return Ok(());
    };
    let older = |f: &File| {
        rsim_cli::scenarios::base_second(&f.revisions[f.head()].base).is_ok_and(|s| s < held_second)
    };
    if !file_of(&row).is_some_and(|f| older(&f)) {
        return Ok(());
    }
    let meta = GithubScenario::of(&row);
    let r = inv.run_with_work(async |work| {
        db.sync_revision(&meta, AUTHOR, true, |old, selected, roots| {
            work.measure(|| {
                let (old_file, prior) = git_head(old.as_ref(), selected).map_err(Failed)?;
                let Some(mut file) = old_file.filter(|f| older(f)) else {
                    return Ok::<_, Failed>((None, Ok(())));
                };
                file.rebase(AUTHOR, &held, &[]).map_err(Failed)?;
                match build(state, &file) {
                    Ok(()) => Ok((
                        Some(write_of(file, None, prior, roots).map_err(Failed)?),
                        Ok(()),
                    )),
                    Err(e) if e.code == ErrorCode::LayerConflict => Ok((None, Err(e))),
                    Err(e) => Err(Failed(e)),
                }
            })
        })
        .await
    });
    match r {
        Ok(Ok(())) => {
            state.models().forget_scenario(name);
            Ok(())
        }
        Ok(Err(e)) => {
            let detail = cut(e.detail.clone());
            inv.run(db.set_scenario_sync_error(name, Some(&detail)))
                .map_err(from_error)?;
            Err(from_query_error(e))
        }
        Err(f) => Err(from_query_error(f.0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_reads_obey_both_the_file_and_aggregate_sync_limits() {
        let mut remaining = MAX_SYNC_BYTES;
        for _ in 0..(2 * MAX_SCENARIO_FILES - 1) {
            assert_eq!(file_budget(remaining), Ok(MAX_FILE_BYTES));
            remaining -= MAX_FILE_BYTES;
        }
        remaining -= MAX_FILE_BYTES - 1;
        assert_eq!(file_budget(remaining), Ok(1));
        assert!(file_budget(remaining - 1).is_err());
    }

    fn sign(secret: &str, body: &[u8]) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let tag = hmac::sign(&key, body);
        let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        format!("sha256={hex}")
    }

    #[test]
    fn the_signature_is_the_hmac_sha256_of_the_raw_body() {
        let body = br#"{"zen":"x"}"#;
        let good = sign("s3cret", body);
        assert!(signature_ok("s3cret", body, Some(&good)));
        assert!(!signature_ok("other", body, Some(&good)));
        assert!(!signature_ok("s3cret", b"{\"zen\": \"x\"}", Some(&good)));
        assert!(!signature_ok("s3cret", body, None));
        assert!(!signature_ok(
            "s3cret",
            body,
            Some(&good.replace("sha256=", "sha1="))
        ));
        assert!(!signature_ok("s3cret", body, Some("sha256=zz")));
        let upper = good.to_ascii_uppercase().replace("SHA256=", "sha256=");
        assert!(signature_ok("s3cret", body, Some(&upper)));
    }

    #[test]
    fn the_names_of_a_source_are_checked() {
        assert!(is_repo("example/network"));
        assert!(is_repo("example-org/net.work_1"));
        for bad in ["example", "a/b/c", "/b", "a/", "a/..", "a b/c", "a/c?x"] {
            assert!(!is_repo(bad), "{bad}");
        }
        assert!(is_branch("main"));
        assert!(is_branch("release/2026.12"));
        for bad in ["", "a//b", "../x", "a b", "a?b", "/main"] {
            assert!(!is_branch(bad), "{bad}");
        }
        assert!(is_folder("scenarios"));
        assert!(is_folder("net/scenarios"));
        for bad in ["", "a/../b", "./a", "a b", "a?x", "a//b"] {
            assert!(!is_folder(bad), "{bad}");
        }
    }

    #[test]
    fn an_api_base_is_https_to_a_public_host_outside_test_mode() {
        assert_eq!(
            api_base("https://api.github.com/", false).unwrap(),
            "https://api.github.com"
        );
        assert_eq!(
            api_base("https://github.example.com/api/v3", false).unwrap(),
            "https://github.example.com/api/v3"
        );
        for bad in [
            "http://api.github.com",
            "https://127.0.0.1",
            "https://10.0.0.8/api/v3",
            "https://169.254.169.254",
            "https://[::1]",
            "https://localhost",
            "https://api.github.com/?x=1",
            "https://user@api.github.com",
            "file:///etc/passwd",
        ] {
            assert!(api_base(bad, false).is_err(), "{bad}");
        }
        assert_eq!(
            api_base("https://api.github.com/a/../b", false).unwrap(),
            "https://api.github.com/b"
        );
        assert!(api_base("http://127.0.0.1:9000", true).is_ok());
        assert!(api_base("http://192.0.2.10", true).is_err());
        assert!(api_base("https://169.254.169.254", true).is_err());
    }

    #[test]
    fn a_file_name_gives_a_scenario_name_and_a_pull_request_name() {
        assert_eq!(stem("wan1.json"), Some("wan1"));
        assert_eq!(stem("Wan1.json"), None);
        assert_eq!(stem("wan1.yaml"), None);
        assert_eq!(stem(".json"), None);
        assert_eq!(pr_name("wan1", 42).as_deref(), Some("wan1--pr-42"));
        let long = "a".repeat(55);
        assert_eq!(pr_name(&long, 7).as_deref().map(str::len), Some(61));
        assert_eq!(pr_name(&long, 1234), None);
    }

    const BASE: &str = "snapshot-2026-11-22-140512";
    const LATER: &str = "snapshot-2026-11-23-140512";

    fn spec_text(name: &str, layer: &str) -> String {
        serde_json::json!({
            "rsim_scenario_spec": 1,
            "name": name,
            "layers": [{"edits": [{"kind": "state", "text": layer}]}]
        })
        .to_string()
    }

    #[test]
    fn a_scenario_file_is_a_portable_scenario_or_a_scenario_file() {
        let spec = parse_scenario(&spec_text("wan1", "link-down r1:eth0"), "wan1").unwrap();
        assert_eq!(spec.layers.len(), 1);
        let e = parse_scenario(&spec_text("wan2", "link-down r1:eth0"), "wan1").unwrap_err();
        assert_eq!(e, "the file holds the scenario wan2");
        let file = File::from_spec(&spec, BASE, "ann").unwrap();
        let text = serde_json::to_string(&file).unwrap();
        assert_eq!(parse_scenario(&text, "wan1").unwrap(), spec);
        assert!(parse_scenario("{}", "wan1").is_err());
        assert!(parse_scenario("not json", "wan1").is_err());
        let extra = r#"{"rsim_scenario_spec": 1, "name": "wan1", "layers": [], "x": 1}"#;
        assert!(parse_scenario(extra, "wan1").is_err());
    }

    #[test]
    fn a_sync_adds_a_revision_for_a_change_and_keeps_the_file_on_an_error() {
        let ok = |_: &File| Ok(());
        let spec = |layer: &str| parse_scenario(&spec_text("wan1", layer), "wan1");
        let (f, e) = synced_file(
            None,
            false,
            "wan1",
            spec("link-down r1:eth0"),
            BASE,
            "github:ann",
            "sync 0123abc",
            &ok,
        )
        .unwrap();
        assert_eq!(e, None);
        assert_eq!(f.revisions.len(), 1);
        assert_eq!(f.revisions[0].action, "sync 0123abc");
        assert_eq!(f.revisions[0].author, "github:ann");

        let (same, e) = synced_file(
            Some(&f),
            true,
            "wan1",
            spec("link-down r1:eth0"),
            BASE,
            "github:bob",
            "sync 4567def",
            &ok,
        )
        .unwrap();
        assert_eq!((same.revisions.len(), e), (1, None));

        let (next, _) = synced_file(
            Some(&f),
            true,
            "wan1",
            spec("link-down r1:eth1"),
            LATER,
            "github:bob",
            "sync 4567def",
            &ok,
        )
        .unwrap();
        assert_eq!(next.revisions.len(), 2);
        assert_eq!(next.revisions[1].base, LATER);

        // A parse error keeps the old file. A new file with an error is a
        // scenario with no layer.
        let (kept, e) = synced_file(
            Some(&next),
            true,
            "wan1",
            Err("the file: x".into()),
            LATER,
            "github:bob",
            "sync 89abcde",
            &ok,
        )
        .unwrap();
        assert_eq!(kept, next);
        assert_eq!(e.as_deref(), Some("the file: x"));
        let (empty, e) = synced_file(
            None,
            false,
            "wan9",
            Err("the file: x".into()),
            LATER,
            "github:bob",
            "sync 89abcde",
            &ok,
        )
        .unwrap();
        assert_eq!(empty.name, "wan9");
        assert!(empty.revisions[0].layers.is_empty());
        assert!(e.is_some());

        // A layer that is not valid keeps the old file with the error.
        let (kept, e) = synced_file(
            Some(&next),
            true,
            "wan1",
            spec("drain-device r1"),
            LATER,
            "github:bob",
            "sync 89abcde",
            &ok,
        )
        .unwrap();
        assert_eq!(kept, next);
        assert!(e.unwrap().starts_with("layer 1"));

        // A build error is the sync error of the new revision.
        let conflict = |_: &File| {
            Err(QueryError::new(
                ErrorCode::LayerConflict,
                "layer 1: conflict",
            ))
        };
        let (f2, e) = synced_file(
            Some(&next),
            true,
            "wan1",
            spec("link-down r1:eth2"),
            LATER,
            "github:bob",
            "sync 89abcde",
            &conflict,
        )
        .unwrap();
        assert_eq!(f2.revisions.len(), 3);
        assert_eq!(e.as_deref(), Some("layer 1: conflict"));
    }

    fn row(name: &str, pr: i32) -> ScenarioRow {
        ScenarioRow {
            name: name.into(),
            origin: "github_pr".into(),
            owner_user_id: None,
            owner_session: None,
            description: String::new(),
            suites: Vec::new(),
            body: Value::Null,
            source_slug: Some("infra".into()),
            source_path: None,
            source_ref: None,
            source_sha: None,
            pr_number: Some(pr),
            pr_url: None,
            sync_error: None,
            expires_at: None,
            updated_at: String::new(),
            updated_by: String::new(),
        }
    }

    fn pull(number: u64, files: Option<&[&str]>) -> Pull {
        Pull {
            number,
            url: String::new(),
            head_ref: "topic".into(),
            head_sha: "0123abc".into(),
            author: "github:bob".into(),
            files: files.map(|f| {
                f.iter()
                    .map(|stem| Fetched {
                        path: format!("scenarios/{stem}.json"),
                        stem: stem.to_string(),
                        text: Ok(String::new()),
                    })
                    .collect()
            }),
        }
    }

    #[test]
    fn the_plan_of_the_pull_requests_keeps_the_rows_that_it_did_not_read() {
        let rows = [
            row("a--pr-1", 1),
            row("b--pr-1", 1),
            row("a--pr-2", 2),
            row("a--pr-3", 3),
        ];
        // Pull request 1 drops the file b, pull request 2 is not read, and
        // pull request 3 is closed.
        let pulls = Pulls {
            pulls: vec![pull(1, Some(&["a", "c"])), pull(2, None)],
            complete: true,
        };
        let mut errors = Vec::new();
        let (keep, writes) = pull_plan(&rows, &pulls, &mut errors);
        assert_eq!(keep, ["a--pr-1", "a--pr-2", "c--pr-1"]);
        let names: Vec<&str> = writes.iter().map(|w| w.0.as_str()).collect();
        assert_eq!(names, ["a--pr-1", "c--pr-1"]);
        assert!(errors.is_empty());

        // With an incomplete list, the closed pull request keeps its row.
        let pulls = Pulls {
            complete: false,
            ..pulls
        };
        let (keep, _) = pull_plan(&rows, &pulls, &mut errors);
        assert_eq!(keep, ["a--pr-1", "a--pr-2", "a--pr-3", "c--pr-1"]);

        // A name above 63 bytes is an error and is not written.
        let long = "a".repeat(60);
        let pulls = Pulls {
            pulls: vec![pull(1234, Some(&[long.as_str()]))],
            complete: true,
        };
        let (keep, writes) = pull_plan(&[], &pulls, &mut errors);
        assert!(keep.is_empty() && writes.is_empty());
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn a_commit_hash_is_hex() {
        assert!(is_sha("0123abc"));
        assert!(is_sha(&"f".repeat(40)));
        assert!(is_sha(&"a".repeat(64)));
        assert!(!is_sha(&"a".repeat(65)));
        assert!(!is_sha("0123ab"));
        assert!(!is_sha("0123abg"));
        assert!(!is_sha("é123abcd"));
    }

    #[test]
    fn a_suite_with_no_assertion_is_valid() {
        let text = r#"{"rsim_suite": 1, "name": "edge", "assertions": []}"#;
        let suite = rsim_cli::suites::parse(text, "edge.json").unwrap();
        assert_eq!(suite.name, "edge");
        assert!(suite.assertions.is_empty());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let Some(db) = rt.block_on(rsim_inventory::test_database("api_empty_suite")) else {
            return;
        };
        let db = Arc::new(db);
        let inv = InventoryHandle::new(db.clone(), rt.handle().clone());
        let state = State::new(crate::handler::Settings {
            listen: ([127, 0, 0, 1], 8787).into(),
            store: None,
            allow_origins: vec![],
            max_body: 65536,
            public_origins: vec![],
            trusted_proxies: vec![],
        });
        let input = GithubSourceInput {
            slug: "infra".into(),
            repo: "example/network".into(),
            branch: "main".into(),
            scenarios_path: "scenarios".into(),
            suites_path: "suites".into(),
            include_prs: false,
            api_base: "https://github.example.test".into(),
            ca_pem: None,
            poll_seconds: 0,
            token: SecretChange::Clear,
            webhook_secret: SecretChange::Clear,
        };
        rt.block_on(db.put_github_source(&input, "admin")).unwrap();
        let source = rt.block_on(db.get_github_source("infra")).unwrap().unwrap();
        let reading = Reading {
            branch: Some(Branch {
                sha: "0123abc".into(),
                etag: None,
                author: "github:alice".into(),
                scenarios: Some(Folder::default()),
                suites: Some(Folder {
                    files: vec![Fetched {
                        stem: "edge".into(),
                        path: "suites/edge.json".into(),
                        text: Ok(text.into()),
                    }],
                    stems: vec!["edge".into()],
                    failed: false,
                }),
            }),
            pulls: None,
            errors: vec![],
        };
        let mut errors = vec![];
        assert!(
            apply(
                &state,
                &inv,
                &db,
                &source,
                &[],
                &reading,
                Some("snapshot-2026-11-22-140512"),
                &mut errors
            ),
            "{errors:?}"
        );
        assert!(errors.is_empty(), "{errors:?}");
        let stored = rt.block_on(db.get_suite("edge")).unwrap().unwrap();
        assert_eq!(stored.source_path.as_deref(), Some("suites/edge.json"));
        assert_eq!(stored.source_slug.as_deref(), Some("infra"));
        assert_eq!(stored.body["name"], "edge");
        assert_eq!(stored.body["assertions"], serde_json::json!([]));
    }

    #[test]
    fn an_error_is_cut_at_a_char_boundary() {
        let exact = "x".repeat(MAX_ERROR_BYTES);
        assert_eq!(cut(exact.clone()), exact);
        let long = format!("a{}", "é".repeat(MAX_ERROR_BYTES));
        assert!(!long.is_char_boundary(MAX_ERROR_BYTES));
        assert_eq!(cut(long.clone()), &long[..MAX_ERROR_BYTES - 1]);
    }
}
