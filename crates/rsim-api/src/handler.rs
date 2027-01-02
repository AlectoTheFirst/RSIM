//! The request handler: one request in, one response out, with no socket.
//! The server in `server.rs` reads the request from a connection and
//! writes the response.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use rsim_cli::{ErrorCode, QueryError, args, claims, diff, tables};
use rsim_cli::{commands, model::Loaded, service};
use rsim_contract::args::Form;
use rsim_contract::claim::ClaimArgs;
use rsim_contract::json::{AnswerJson, VERSION};
use rsim_contract::table::{Selection, TableOut};
use rsim_contract::twin::TwinJson;
use rsim_ingest::coverage::State as CoverageState;
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::problem::{Problem, problem};
use crate::qid::{self, percent_encode};
use rsim_inventory::Principal;

/// The version of the contract in an ETag: the crate version and the JSON
/// version.
pub fn contract_version() -> String {
    format!("{}-json{VERSION}", env!("CARGO_PKG_VERSION"))
}

/// One request: the method, the path, the query parameters in their
/// order, the headers with lower-case names, and the body.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    /// The address of the connection, if known.
    pub peer: Option<std::net::IpAddr>,
}

/// One response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The settings of a server.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The listen address, for the check of the `Host` header.
    pub listen: std::net::SocketAddr,
    /// The data folder of the store of the twin `store`, if any.
    pub store: Option<String>,
    /// The origins that a browser can call from.
    pub allow_origins: Vec<String>,
    /// The largest request body in bytes.
    pub max_body: usize,
    /// The origins of the server behind a proxy, for example
    /// `https://rsim.example.net`: their hosts are hosts of the server, and
    /// the origins are origins of the UI.
    pub public_origins: Vec<String>,
    /// The proxies whose `X-Forwarded-For` and `X-Forwarded-Proto` the
    /// server reads.
    pub trusted_proxies: Vec<crate::auth::Prefix>,
}

/// The state of a server: the settings, the tools of the MCP transport
/// with the twins that a request named and the last 4 scenario twins, and
/// the query texts above the inline limit. The REST routes and the MCP
/// tools share the twins, and the twin `store` is the newest built snapshot
/// of the store, with the twin of a newer snapshot built in the background.
/// It keeps no answer.
pub struct State {
    pub settings: Settings,
    pub(crate) application: rsim_cli::application::Application,
    long_queries: Mutex<LongQueries>,
    pub(crate) inventory: Option<crate::inventory::InventoryHandle>,
    pub(crate) rate: crate::auth::Rate,
    pub(crate) sso: crate::sso::SsoRuntime,
    pub(crate) drafts: Option<crate::drafts::Drafts>,
    pub(crate) github: crate::github::Runtime,
}

impl State {
    /// Waits until no build of the twin `store` runs.
    pub fn wait_store(&self) {
        self.models().wait_store();
    }

    pub fn new(settings: Settings) -> Self {
        Self::with_model_budget(settings, rsim_cli::lifecycle::CACHE_BYTES)
    }

    /// The budget covers prepared parents, change workers and scenario readers.
    pub fn with_model_budget(settings: Settings, bytes: usize) -> Self {
        let mut application = rsim_cli::application::Application::default();
        if let Some(folder) = &settings.store {
            application.models =
                rsim_cli::lifecycle::Models::with_store_budget(folder.clone(), bytes)
                    .reload_store();
        }
        State {
            settings,
            application,
            long_queries: Mutex::new(LongQueries::default()),
            inventory: None,
            rate: crate::auth::Rate::default(),
            sso: crate::sso::SsoRuntime::default(),
            drafts: None,
            github: crate::github::Runtime::default(),
        }
    }

    /// The server with the inventory database of the routes
    /// `/v1/inventory`, which also holds the users: with it, each route
    /// except the open routes needs a session or an API token.
    pub fn with_inventory(mut self, inventory: crate::inventory::InventoryHandle) -> Self {
        self.github = std::mem::take(&mut self.github).with_db(inventory.db());
        self.inventory = Some(inventory);
        self
    }

    /// The server whose Git sources can have an API base on a loopback
    /// host, also over plain HTTP, for the tests.
    pub fn with_github_test_mode(mut self) -> Self {
        self.github = std::mem::take(&mut self.github).test_mode();
        self
    }

    /// The sync state of the Git sources.
    pub fn github(&self) -> &crate::github::Runtime {
        &self.github
    }

    /// The server with the named scenarios of a scenario folder: the
    /// routes `/v1/scenarios`, the twins of the scenarios and the scenario
    /// tools of the MCP transport.
    pub fn with_scenarios(mut self, scenarios: rsim_cli::scenarios::Scenarios) -> Self {
        self.application.named = Some(scenarios);
        self
    }

    /// The server with the drafts of `drafts`: the routes `/v1/drafts` and
    /// the twins of the drafts.
    pub fn with_drafts(mut self, drafts: crate::drafts::Drafts) -> Self {
        self.drafts = Some(drafts);
        self
    }

    /// The server with the suites of a suite folder: the routes of the
    /// suites and the suite tools of the MCP transport.
    pub fn with_suites(mut self, suites: rsim_cli::suites::Suites) -> Self {
        self.application.suites = Some(suites);
        self
    }

    pub(crate) fn models(&self) -> &rsim_cli::lifecycle::Models {
        &self.application.models
    }
}

/// The largest sum of the lengths of the kept query texts, in bytes.
pub const MAX_LONG_QUERY_BYTES: usize = 64 * 1024 * 1024;

/// The query texts above the inline limit under their hash identifiers.
/// When the sum of the text lengths exceeds `MAX_LONG_QUERY_BYTES`, the
/// oldest texts are removed in the order of their first insert.
#[derive(Default)]
struct LongQueries {
    texts: BTreeMap<String, String>,
    order: VecDeque<String>,
    bytes: usize,
}

impl LongQueries {
    fn insert(&mut self, id: String, text: &str) {
        if self.texts.contains_key(&id) {
            return;
        }
        self.bytes += text.len();
        self.order.push_back(id.clone());
        self.texts.insert(id, text.to_string());
        while self.bytes > MAX_LONG_QUERY_BYTES && self.order.len() > 1 {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some(t) = self.texts.remove(&old) {
                self.bytes -= t.len();
            }
        }
    }

    fn get(&self, id: &str) -> Option<&String> {
        self.texts.get(id)
    }
}

/// A twin of a request: the topology name of the outputs and the loaded
/// twin.
#[derive(Clone)]
struct TwinRef {
    topology: String,
    loaded: Arc<Loaded>,
    // The scenario record and the selected model are acquired together.
    // Another revision may have the same enabled edits and twin ID.
    named: Option<Arc<rsim_cli::scenarios::Resolved>>,
}

impl TwinRef {
    fn named_plan(&self) -> Option<(&str, &rsim_cli::scenarios::Plan)> {
        self.named.as_ref().map(|r| (r.name.as_str(), &r.plan))
    }
}

enum Resolved {
    Twin(TwinRef),
    /// The alias `store`: the twin of its snapshot.
    Redirect(Arc<Loaded>),
}

/// Count only frozen metadata with stable serialization. This never repeats
/// a query, a model lookup, an authorization check or a database read.
fn metadata_response<T: Serialize>(v: &T) -> Response {
    if !crate::server::needs_size() {
        return json_response(v);
    }
    if let Err(e) = checkpoint("metadata") {
        return e.response();
    }
    let mut counter = JsonSize::default();
    if serde_json::to_writer(&mut counter, v).is_err() {
        return if counter.bytes > crate::server::MAX_RESPONSE_BYTES {
            problem(
                503,
                "resource_limit",
                "response exceeds 64 MiB, narrow the request".into(),
            )
            .response()
        } else {
            problem(500, "internal", "could not encode the response".into()).response()
        };
    }
    encode_response(v, counter.bytes)
}

#[derive(Default)]
pub(crate) struct JsonSize {
    pub(crate) bytes: usize,
}
impl std::io::Write for JsonSize {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.bytes = self.bytes.saturating_add(data.len());
        if self.bytes > crate::server::MAX_RESPONSE_BYTES {
            return Err(std::io::Error::other("response exceeds byte limit"));
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn checkpoint(_phase: &'static str) -> Result<(), Problem> {
    #[cfg(test)]
    crate::server::memory_tests::boundary(_phase);
    if crate::server::cancelled() {
        Err(problem(503, "time_limit", "request cancelled".into()))
    } else {
        Ok(())
    }
}

fn json_response<T: Serialize>(v: &T) -> Response {
    encode_response(v, crate::server::MAX_RESPONSE_BYTES)
}

fn encode_response<T: Serialize>(v: &T, limit: usize) -> Response {
    if let Err(e) = checkpoint("encode") {
        return e.response();
    }
    #[cfg(test)]
    crate::server::memory_tests::compare_encoding(v);
    if let Err(response) = crate::server::reserve_encoding(limit) {
        return response;
    }
    let mut body = service::Buffer::new(limit);
    if serde_json::to_writer(&mut body, v).is_err() {
        return if body.exceeded {
            problem(
                503,
                "resource_limit",
                "response exceeds 64 MiB, narrow the request".into(),
            )
            .response()
        } else {
            problem(500, "internal", "could not encode the response".into()).response()
        };
    }
    Response {
        status: 200,
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.into_bytes(),
    }
}

pub(crate) fn from_query_error(e: QueryError) -> Problem {
    let status = match e.code {
        ErrorCode::ResourceLimit => 503,
        ErrorCode::UnknownTopology
        | ErrorCode::NoSuchStep
        | ErrorCode::UnknownTable
        | ErrorCode::NoSourceText => 404,
        ErrorCode::NotMasked | ErrorCode::NotASourceSpan | ErrorCode::Forbidden => 403,
        ErrorCode::InvalidQuery
        | ErrorCode::InvalidFilter
        | ErrorCode::InvalidSuite
        | ErrorCode::UnknownIngress
        | ErrorCode::StartRequiresContext => 422,
        ErrorCode::UnknownScenario | ErrorCode::UnknownSuite => 404,
        ErrorCode::ScenarioExists
        | ErrorCode::LayerConflict
        | ErrorCode::DraftLimit
        | ErrorCode::ReadOnlyScenario => 409,
        ErrorCode::SnapshotReplaced => 410,
        ErrorCode::TwinChanged => 412,
        ErrorCode::Store
        | ErrorCode::ScenarioStore
        | ErrorCode::ContractViolation
        | ErrorCode::Internal => 500,
    };
    let mut result = problem(status, e.code.as_str(), e.detail);
    result.capacity = e.capacity;
    result.node_count = e.node_count.map(Box::new);
    result
}

impl State {
    /// The twin of a topology name of the server.
    fn load(&self, topology: &str) -> Result<Arc<Loaded>, Problem> {
        self.models().twin(topology).map_err(from_query_error)
    }

    /// The twin of a path segment: `snapshot-YYYY-MM-DD-HHMMSS`, the alias
    /// `store`, `<snapshot>~<scenario>~<hash>` for a revision of a named
    /// scenario or of a draft of `user`, or `builtin.<topology>` for a
    /// hand-built topology of the tests.
    fn twin(
        &self,
        segment: &str,
        user: Option<&Principal>,
        comparison: bool,
    ) -> Result<Resolved, Problem> {
        let unknown = |d: String| problem(404, "unknown_twin", d);
        let store = |s: &Self| -> Result<Arc<Loaded>, Problem> {
            match &s.settings.store {
                Some(_) => s.load(rsim_cli::lifecycle::STORE),
                None => Err(unknown("the server has no store".into())),
            }
        };
        if segment == "store" {
            let t = store(self)?;
            return Ok(Resolved::Redirect(t));
        }
        if let Some(r) = rsim_contract::twin::ScenarioRef::parse(segment) {
            let no_twin = || unknown(format!("{segment} is not a twin of a scenario"));
            let scenarios = match r.key() {
                rsim_contract::twin::ScenarioKey::Draft(_) => {
                    self.drafts.as_ref().and_then(|d| d.of(user))
                }
                rsim_contract::twin::ScenarioKey::Shared(name) => {
                    crate::github::rebase_held(self, name)?;
                    self.application.scenarios().ok().cloned()
                }
            }
            .ok_or_else(no_twin)?;
            let revision = scenarios
                .resolve(&r)
                .map_err(from_query_error)?
                .ok_or_else(no_twin)?;
            let loaded = if comparison {
                self.models().comparison_model(&revision)
            } else {
                self.models().named(&revision)
            }
            .map_err(from_query_error)?;
            return Ok(Resolved::Twin(TwinRef {
                topology: "store".into(),
                loaded,
                named: comparison.then(|| Arc::new(revision)),
            }));
        }
        let id = TwinJson::parse(segment).map_err(unknown)?;
        match id.snapshot_second() {
            None => {
                let name = id.id.trim_start_matches("builtin.").to_string();
                if !commands::topology_names().contains(&name.as_str()) {
                    return Err(unknown(format!("{segment} is not a twin of the server")));
                }
                let loaded = self.load(&name)?;
                Ok(Resolved::Twin(TwinRef {
                    topology: name,
                    loaded,
                    named: None,
                }))
            }
            Some(second) => {
                // The current twin and the previous twin of the store answer
                // for their own snapshots.
                if self.settings.store.is_none() {
                    return Err(unknown("the server has no store".into()));
                }
                let (found, current) = self
                    .models()
                    .snapshot(second, false)
                    .map_err(from_query_error)?;
                if let Some(loaded) = found {
                    return Ok(Resolved::Twin(TwinRef {
                        topology: "store".into(),
                        loaded,
                        named: None,
                    }));
                }
                if current
                    .identity
                    .snapshot_second()
                    .is_some_and(|c| second < c)
                {
                    return Err(problem(
                        410,
                        "snapshot_replaced",
                        format!("{segment} is replaced by {}", current.identity.id),
                    ));
                }
                Err(unknown(format!(
                    "{segment} not built, newest built snapshot {}",
                    current.identity.id
                )))
            }
        }
    }

    /// The topology and the twin of the parameter `against`: a twin that
    /// the server holds, resolved as a path segment.
    fn held(
        &self,
        segment: &str,
        user: Option<&Principal>,
        comparison: bool,
    ) -> Result<TwinRef, Problem> {
        Ok(match self.twin(segment, user, comparison)? {
            Resolved::Twin(r) => r,
            Resolved::Redirect(loaded) => TwinRef {
                topology: rsim_cli::lifecycle::STORE.to_string(),
                loaded,
                named: None,
            },
        })
    }

    fn remember(&self, text: &str) -> Result<String, Problem> {
        let id = qid::of(text);
        if !id.starts_with('h') {
            return Ok(id);
        }
        if text.len() > MAX_LONG_QUERY_BYTES {
            return Err(problem(
                413,
                "too_large",
                "query exceeds the storage limit".into(),
            ));
        }
        if let Some(inventory) = &self.inventory {
            inventory
                .run(
                    inventory
                        .db()
                        .remember_query(&id, text, MAX_LONG_QUERY_BYTES as i64),
                )
                .map_err(crate::inventory::from_error)?;
        } else {
            let mut m = self.long_queries.lock().unwrap_or_else(|p| p.into_inner());
            if m.get(&id).is_some_and(|old| old != text) {
                return Err(problem(
                    409,
                    "conflict",
                    "query identifier already in use".into(),
                ));
            }
            m.insert(id.clone(), text);
        }
        Ok(id)
    }

    fn recall(&self, id: &str) -> Result<Map<String, Value>, Problem> {
        let bad = || {
            problem(
                404,
                "no_such_query",
                format!("{id} is not a query identifier"),
            )
        };
        let text = match id.split_at_checked(1) {
            Some(("q", b64)) => {
                String::from_utf8(qid::decode(b64).ok_or_else(bad)?).map_err(|_| bad())?
            }
            Some(("h", hash))
                if hash.len() == 32 && hash.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                let stored = if let Some(inventory) = &self.inventory {
                    inventory
                        .run(inventory.db().recall_query(id))
                        .map_err(crate::inventory::from_error)?
                } else {
                    self.long_queries
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .get(id)
                        .cloned()
                };
                stored.filter(|text| qid::of(text) == id).ok_or_else(|| {
                    problem(
                        404,
                        "no_such_query",
                        "The stored query is no longer available.".into(),
                    )
                })?
            }
            _ => return Err(bad()),
        };
        match serde_json::from_str(&text) {
            Ok(Value::Object(m)) => Ok(m),
            _ => Err(bad()),
        }
    }
}

/// The parameter `min` of a claim, the minimum MTU.
fn min_mtu(p: &BTreeMap<&str, &str>) -> Result<Option<u64>, Problem> {
    p.get("min")
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| problem(422, "invalid_query", format!("min {v} is not a number")))
        })
        .transpose()
}

/// The parameters of a request as a map; a name that is given twice keeps
/// its last value.
fn params(req: &Request) -> BTreeMap<&str, &str> {
    req.query
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

/// The selection of a table request from its parameters. The names in
/// `reserved` are the parameters of the verb; each other name is a column
/// filter.
fn selection(req: &Request, reserved: &[&str]) -> Result<Selection, Problem> {
    let mut sel = Selection::default();
    let list = |v: &str| v.split(',').map(str::to_string).collect::<Vec<_>>();
    for (k, v) in &req.query {
        match k.as_str() {
            "columns" => sel.columns = Some(list(v)),
            "sort" => sel.sort = Some(list(v)),
            "limit" => {
                sel.limit = Some(v.parse().map_err(|_| {
                    problem(422, "invalid_filter", format!("limit {v} is not a number"))
                })?);
            }
            "cursor" => sel.cursor = Some(v.clone()),
            "down" => {}
            k if reserved.contains(&k) => {}
            k if k.contains('.') => {
                sel.typed.insert(k.to_string(), v.clone());
            }
            k => {
                sel.filters.insert(k.to_string(), list(v));
            }
        }
    }
    Ok(sel)
}

/// The values of the parameter `down` of a request, in order.
fn down(req: &Request) -> Vec<String> {
    req.query
        .iter()
        .filter(|(k, _)| k == "down")
        .map(|(_, v)| v.clone())
        .collect()
}

/// Keep the representation out of the query id. The redirect names the
/// requested form so a client following it can use the first answer.
fn answer_query(req: &Request) -> String {
    let p = params(req);
    let mut suffix = String::new();
    let mut append = |key: &str, value: &str| {
        suffix.push(if suffix.is_empty() { '?' } else { '&' });
        suffix.push_str(key);
        suffix.push('=');
        suffix.push_str(&percent_encode(value));
    };
    for key in ["form", "drawing", "against", "compact"] {
        if let Some(value) = p.get(key) {
            append(key, value);
        }
    }
    for link in down(req) {
        append("down", &link);
    }
    suffix
}

#[derive(Serialize)]
struct QueryViews<T> {
    #[serde(flatten)]
    answer: T,
    #[serde(skip_serializing_if = "Option::is_none")]
    drawing: Option<rsim_contract::topology::TopologyOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    comparison: Option<rsim_contract::diff::QueryDiffOut>,
}

fn form(req: &Request) -> Result<Form, Problem> {
    match params(req).get("form").copied() {
        None | Some("summary") => Ok(Form::Summary),
        Some("steps") => Ok(Form::Steps),
        Some("full") => Ok(Form::Full),
        Some(f) => Err(problem(
            422,
            "invalid_query",
            format!("form {f} is not summary, steps or full"),
        )),
    }
}

/// The arguments of a stored query with the topology of the twin, and its
/// mode: true for `set`. A mode other than `path` or `set` is an error.
fn query_args(
    mut m: Map<String, Value>,
    topology: &str,
) -> Result<(Map<String, Value>, bool), Problem> {
    let set = args::mode(&m).map_err(from_query_error)?;
    m.remove("mode");
    m.insert("topology".into(), json!(topology));
    Ok((m, set))
}

/// Handles one request.
pub fn handle(state: &State, req: &Request) -> Response {
    // The checks against DNS rebinding and other origins come first.
    if let Some(p) = check_host(state, req) {
        return p.response();
    }
    let decoded: Vec<String> = match req
        .path
        .trim_end_matches('/')
        .split('/')
        .skip(1)
        .map(crate::inventory::decode)
        .collect()
    {
        Ok(v) => v,
        Err(p) => return p.response(),
    };
    let segs: Vec<&str> = decoded.iter().map(String::as_str).collect();
    let is_saml_acs =
        req.method == "POST" && matches!(segs.as_slice(), ["v1", "auth", "sso", _, "acs"]);
    let origin = if is_saml_acs {
        None
    } else {
        req.headers.get("origin").cloned()
    };
    if let Some(o) = &origin
        && !state.settings.allow_origins.contains(o)
        && !own_origin(state, o)
    {
        return problem(
            403,
            "forbidden_origin",
            format!("the origin {o} is not allowed"),
        )
        .response();
    }
    if req.body.len() > state.settings.max_body {
        return problem(
            413,
            "too_large",
            format!("the body is larger than {} bytes", state.settings.max_body),
        )
        .response();
    }
    let user = if req.method == "OPTIONS" {
        None
    } else {
        match crate::auth::check(state, req, &segs) {
            Ok(u) => u,
            Err(r) => return with_cors(state, req, origin, r),
        }
    };
    let res = if req.method == "OPTIONS" {
        Response {
            status: 204,
            headers: vec![
                (
                    "access-control-allow-methods".into(),
                    "GET, POST, PUT, PATCH, DELETE, OPTIONS".into(),
                ),
                (
                    "access-control-allow-headers".into(),
                    "authorization, content-type, if-match, if-none-match, idempotency-key, mcp-protocol-version, mcp-method, mcp-name"
                        .into(),
                ),
            ],
            body: Vec::new(),
        }
    } else {
        match route(state, req, &segs, user.as_ref()) {
            Ok(r) => r,
            Err(p) => p.response(),
        }
    };
    with_cors(state, req, origin, res)
}

/// Adds the CORS headers of an allowed origin, and HSTS on HTTPS.
fn with_cors(state: &State, req: &Request, origin: Option<String>, mut res: Response) -> Response {
    if crate::auth::https(state, req) {
        res.headers.push((
            "strict-transport-security".into(),
            "max-age=31536000".into(),
        ));
    }
    if let Some(o) = origin {
        res.headers.push(("access-control-allow-origin".into(), o));
        res.headers.push((
            "access-control-expose-headers".into(),
            "Server-Timing".into(),
        ));
        res.headers.push(("vary".into(), "Origin".into()));
    }
    res.headers
        .push(("x-content-type-options".into(), "nosniff".into()));
    res
}

/// The `Host` values of the listen address.
fn listen_hosts(state: &State) -> Vec<String> {
    let port = state.settings.listen.port();
    vec![
        format!("{}:{port}", state.settings.listen.ip()),
        format!("localhost:{port}"),
        format!("127.0.0.1:{port}"),
        format!("[::1]:{port}"),
    ]
}

/// The `Host` values of the server: those of the listen address and the
/// hosts of the public origins.
fn own_hosts(state: &State) -> Vec<String> {
    let mut v = listen_hosts(state);
    v.extend(
        state
            .settings
            .public_origins
            .iter()
            .filter_map(|o| o.split_once("://").map(|(_, h)| h.to_string())),
    );
    v
}

/// True for the origin of the server itself: the origin of its UI pages on
/// the listen address or a public origin.
fn own_origin(state: &State, origin: &str) -> bool {
    state
        .settings
        .public_origins
        .iter()
        .any(|o| o.eq_ignore_ascii_case(origin))
        || origin.strip_prefix("http://").is_some_and(|h| {
            listen_hosts(state)
                .iter()
                .any(|a| a.eq_ignore_ascii_case(h))
        })
}

/// The probes, which give no data, accept each host: a container platform
/// calls them on the address of the pod.
fn check_host(state: &State, req: &Request) -> Option<Problem> {
    if req.method == "GET" && matches!(req.path.as_str(), "/healthz" | "/readyz") {
        return None;
    }
    let host = req.headers.get("host")?;
    let allowed = own_hosts(state);
    (!allowed.iter().any(|a| a.eq_ignore_ascii_case(host))).then(|| {
        problem(
            403,
            "forbidden_host",
            format!("the host {host} is not the address of the server"),
        )
    })
}

/// The 304 response of a GET request whose `If-None-Match` is the ETag.
fn not_modified(req: &Request, etag: &str) -> Option<Response> {
    let tag = format!("\"{etag}\"");
    (req.method == "GET"
        && req.headers.get("if-none-match").map(String::as_str) == Some(tag.as_str()))
    .then(|| Response {
        status: 304,
        headers: vec![("etag".into(), tag)],
        body: Vec::new(),
    })
}

/// An answer with its ETag, or 304 if the client has it.
fn cached(req: &Request, etag: String, mut res: Response) -> Response {
    if let Some(r) = not_modified(req, &etag) {
        return r;
    }
    res.headers.push(("etag".into(), format!("\"{etag}\"")));
    res.headers
        .push(("cache-control".into(), "private, no-cache".into()));
    res
}

fn method(req: &Request, allowed: &str) -> Result<(), Problem> {
    if req.method == allowed {
        Ok(())
    } else {
        Err(problem(
            405,
            "method_not_allowed",
            format!("{} not allowed, allowed {allowed}", req.method),
        ))
    }
}

fn route(
    state: &State,
    req: &Request,
    parts: &[&str],
    user: Option<&rsim_inventory::Principal>,
) -> Result<Response, Problem> {
    let mut contract = contract_version();
    let not_found = || problem(404, "not_found", format!("{} is not a resource", req.path));
    match parts {
        [] | ["index.html"] | ["assets", _] | ["fonts", _] => {
            method(req, "GET")?;
            let f = crate::ui::get(&req.path).ok_or_else(not_found)?;
            Ok(Response {
                status: 200,
                headers: vec![
                    ("content-type".into(), f.content_type.into()),
                    ("cache-control".into(), "no-cache".into()),
                    (
                        "content-security-policy".into(),
                        crate::ui::CONTENT_SECURITY_POLICY.into(),
                    ),
                ],
                body: f.body.to_vec(),
            })
        }
        ["v1"] => {
            method(req, "GET")?;
            let body = json!({
                "rsim_json": VERSION,
                "kind": "entry",
                "contract": contract,
                "links": {
                    "openapi": "/v1/openapi.json",
                    "tables": "/v1/tables",
                    "claims": "/v1/claims",
                    "twins": "/v1/twins",
                    "me": "/v1/auth/me"
                },
                "limits": {"max_body": state.settings.max_body}
            });
            Ok(cached(req, contract, metadata_response(&body)))
        }
        ["v1", "openapi.json"] => {
            method(req, "GET")?;
            let doc = crate::openapi::document();
            Ok(cached(req, contract, json_response(&doc)))
        }
        ["v1", "tables"] => {
            method(req, "GET")?;
            if let Some(u) = user
                && u.allowed_tables.is_some()
            {
                #[derive(serde::Serialize)]
                struct FilteredTablesOut<'a> {
                    rsim_json: u32,
                    kind: &'a str,
                    tables: Vec<&'static rsim_contract::table::TableDef>,
                }
                let cat = tables::catalog();
                let filtered = FilteredTablesOut {
                    rsim_json: cat.rsim_json,
                    kind: &cat.kind,
                    tables: cat
                        .tables
                        .iter()
                        .filter(|def| u.allows_table(def.name))
                        .collect(),
                };
                let mut r = metadata_response(&filtered);
                r.headers
                    .push(("cache-control".into(), "private, no-store".into()));
                return Ok(r);
            }
            Ok(cached(req, contract, metadata_response(&tables::catalog())))
        }
        ["v1", "claims"] => {
            method(req, "GET")?;
            Ok(cached(req, contract, metadata_response(&claims::catalog())))
        }
        ["v1", "twins"] => {
            method(req, "GET")?;
            let mut list: Vec<Value> = commands::topology_names()
                .iter()
                .map(|n| json!({"id": format!("builtin.{n}"), "href": format!("/v1/twins/builtin.{n}")}))
                .collect();
            if state.settings.store.is_some() {
                let status = state.models().store_status();
                let held = status.as_ref().and_then(|s| s.held.clone());
                let previous = status.as_ref().and_then(|s| s.previous.clone());
                let newest = status.as_ref().and_then(|s| s.newest.clone());
                let loading = status.as_ref().and_then(|s| s.loading.clone());
                let changed = status.as_ref().and_then(|s| s.changed_devices);
                let removed = status.as_ref().and_then(|s| s.removed_devices);
                let failed = status.and_then(|s| match (s.failed, s.head_error) {
                    (_, Some(detail)) => Some(json!({"snapshot": null, "detail": detail})),
                    (Some((name, detail)), None) => {
                        Some(json!({"snapshot": name, "detail": detail}))
                    }
                    (None, None) => None,
                });
                list.push(json!({
                    "id": "store",
                    "href": "/v1/twins/store",
                    "held": held,
                    "changed_devices": changed,
                    "removed_devices": removed,
                    "previous": previous,
                    "newest": newest,
                    "loading": loading,
                    "reload_error": failed
                }));
            }
            let body = json!({"rsim_json": VERSION, "kind": "twins", "twins": list});
            Ok(metadata_response(&body))
        }
        ["healthz"] => crate::auth::probe(state, req, false),
        ["readyz"] => crate::auth::probe(state, req, true),
        ["v1", "auth", rest @ ..] => crate::auth::route_auth(state, req, rest, user),
        ["v1", "admin", rest @ ..] => crate::auth::route_admin(state, req, rest, user),
        ["mcp"] => mcp(state, req, user),
        ["v1", "scenarios", rest @ ..] => crate::scenarios::route(state, req, rest, user),
        ["v1", "drafts", rest @ ..] => crate::drafts::route(state, req, rest, user),
        ["v1", "github-sources", rest @ ..] => crate::github::route_sources(state, req, rest, user),
        ["v1", "webhooks", "github", slug] => crate::github::route_webhook(state, req, slug),
        ["v1", "suites"] => {
            method(req, "GET")?;
            let suites = state.application.suites().map_err(from_query_error)?;
            Ok(json_response(&suites.list().map_err(from_query_error)?))
        }
        ["v1", "suites", name] => {
            let suites = state.application.suites().map_err(from_query_error)?;
            if !suites.writable() {
                return Err(problem(
                    405,
                    "method_not_allowed",
                    "the suite folder of the server is read only".into(),
                ));
            }
            let author = user.map_or(crate::inventory::ACTOR, |u| u.name.as_str());
            match req.method.as_str() {
                "PUT" => {
                    let s: rsim_contract::suite::SuiteFile = crate::inventory::body(req)?;
                    if s.name != *name {
                        return Err(problem(
                            422,
                            "invalid_suite",
                            format!("the body holds the suite {}", s.name),
                        ));
                    }
                    let created = suites.put(&s, author).map_err(from_query_error)?;
                    let mut res = json_response(&s);
                    res.status = if created { 201 } else { 200 };
                    Ok(res)
                }
                "DELETE" => {
                    suites.delete(name, author).map_err(from_query_error)?;
                    Ok(Response {
                        status: 204,
                        headers: Vec::new(),
                        body: Vec::new(),
                    })
                }
                m => Err(problem(
                    405,
                    "method_not_allowed",
                    format!("{m} not allowed, allowed PUT, DELETE"),
                )),
            }
        }
        ["v1", "inventory", rest @ ..] => crate::inventory::route(state, req, rest, user),
        ["v1", "twins", twin, rest @ ..] => {
            let down = down(req);
            if rest == ["topology"]
                && req.method == "GET"
                && let Some((key, _)) = req.query.iter().find(|(key, _)| {
                    !crate::openapi::TOPOLOGY_QUERY
                        .iter()
                        .any(|(name, _)| *name == key.as_str())
                })
            {
                return Err(problem(
                    422,
                    "invalid_query",
                    format!("{key} is not a parameter of {}", req.path),
                ));
            }
            if !down.is_empty() && !crate::openapi::takes_layers(rest) {
                return Err(problem(
                    422,
                    "invalid_query",
                    format!("down is not a parameter of {}", req.path),
                ));
            }
            // Resource-specific permissions must also hold on a cache hit.
            if let ["tables", table, _] = rest
                && user.is_some_and(|u| !u.allows_table(table))
            {
                return Err(problem(
                    403,
                    "forbidden",
                    format!("access to table {table} is not permitted"),
                ));
            }
            if matches!(rest, ["queries", _, "branches", _, "steps", _]) {
                match params(req).get("source_lines").copied() {
                    None | Some("false" | "0") => {}
                    Some("true" | "1") => {
                        if user.is_some_and(|u| !u.has(rsim_inventory::SCOPE_TWIN_SOURCES)) {
                            return Err(problem(
                                403,
                                "forbidden",
                                "source_lines requires the scope rsim.twin.sources".into(),
                            ));
                        }
                        contract.push_str(".sources");
                    }
                    Some(v) => {
                        return Err(problem(
                            422,
                            "invalid_query",
                            format!("source_lines {v} is not true or false"),
                        ));
                    }
                }
            }
            if matches!(rest, ["queries"] | ["queries", _]) {
                let f = form(req)?;
                let params = params(req);
                if params.contains_key("against") && f != Form::Full {
                    return Err(problem(
                        422,
                        "invalid_query",
                        "against requires form=full on query answers".into(),
                    ));
                }
                match params.get("compact").copied() {
                    None | Some("false") => {}
                    Some("true") if f == Form::Full => contract.push_str(".compact"),
                    _ => {
                        return Err(problem(
                            422,
                            "invalid_query",
                            "compact must be true or false and requires form=full when true".into(),
                        ));
                    }
                }
                match params.get("drawing").copied() {
                    None | Some("false") => {}
                    Some("true") if f == Form::Full => {
                        if user.is_some_and(|u| !u.has(rsim_inventory::SCOPE_TWIN_TOPOLOGY)) {
                            return Err(problem(
                                403,
                                "forbidden",
                                "drawing requires the scope rsim.twin.topology".into(),
                            ));
                        }
                        contract.push_str(".drawing");
                    }
                    _ => {
                        return Err(problem(
                            422,
                            "invalid_query",
                            "drawing must be true or false and requires form=full when true".into(),
                        ));
                    }
                }
            }
            let whatif = !down.is_empty()
                || twin.contains('~')
                || params(req).get("against").is_some_and(|a| a.contains('~'));
            if whatif && user.is_some_and(|u| !u.has(rsim_inventory::SCOPE_WHATIF_READ)) {
                return Err(problem(
                    403,
                    "forbidden",
                    "what-if twins require the scope rsim.whatif.read".into(),
                ));
            }
            checkpoint("resolve")?;
            #[cfg(test)]
            let resolving = std::time::Instant::now();
            // Capture the revision once. Execution reserves preparation
            // and worker costs together after a count-only preview returns.
            let comparison = matches!(rest, ["blast-radius"] | ["sweep"]);
            let t = match state.twin(twin, user, comparison)? {
                Resolved::Twin(t) => t,
                // A new query on the alias gets its resource on the snapshot
                // at once, with no redirect before the 303.
                Resolved::Redirect(loaded) if req.method == "POST" && rest == ["queries"] => {
                    TwinRef {
                        topology: "store".into(),
                        loaded,
                        named: None,
                    }
                }
                Resolved::Redirect(loaded) => {
                    let id = &loaded.identity.id;
                    let mut location = format!("/v1/twins/{id}");
                    for r in rest {
                        location.push('/');
                        location.push_str(r);
                    }
                    for (i, (k, v)) in req.query.iter().enumerate() {
                        location.push(if i == 0 { '?' } else { '&' });
                        location.push_str(&percent_encode(k));
                        location.push('=');
                        location.push_str(&percent_encode(v));
                    }
                    return Ok(Response {
                        status: 307,
                        headers: vec![("location".into(), location)],
                        body: Vec::new(),
                    });
                }
            };
            #[cfg(test)]
            crate::server::memory_tests::resolved(resolving.elapsed());
            checkpoint("resolved")?;
            // Resolve an alias once. Retain the same model for authorization,
            // the validator and the comparison, including through a rollover.
            let compares = matches!(
                rest,
                ["queries", _]
                    | ["queries" | "tables" | "claims", _, "diff"]
                    | ["impact"]
                    | ["blast-radius"]
            );
            let compared = if compares {
                params(req)
                    .get("against")
                    .map(|&a| {
                        if a == *twin {
                            Ok(t.clone())
                        } else {
                            state.held(a, user, comparison)
                        }
                    })
                    .transpose()?
            } else {
                None
            };
            if matches!(rest, ["queries" | "tables" | "claims", _, "diff"]) && compared.is_none() {
                return Err(problem(
                    422,
                    "invalid_query",
                    "the parameter against is missing".into(),
                ));
            }
            checkpoint("compared")?;
            if t.named.is_some() && !down.is_empty() {
                return Err(problem(
                    422,
                    "invalid_query",
                    format!("{twin} is a scenario twin and takes no down"),
                ));
            }
            let t = TwinRef {
                loaded: state
                    .models()
                    .scenario(t.loaded, &down)
                    .map_err(from_query_error)?,
                topology: t.topology,
                named: t.named,
            };
            checkpoint("layered")?;
            let restricted_search =
                rest == ["search"] && user.is_some_and(|u| u.allowed_tables.is_some());
            let etag =
                if crate::openapi::reads_suites(rest) || restricted_search || rest == ["config"] {
                    None
                } else if let Some(other) = &compared {
                    Some(format!(
                        "{}.{}.{contract}",
                        t.loaded.identity.id, other.loaded.identity.id
                    ))
                } else {
                    Some(format!("{}.{contract}", t.loaded.identity.id))
                };
            // Query IDs can expire independently of the snapshot. A validator
            // also cannot establish that the requested branch or step exists.
            if !matches!(rest, ["queries", ..])
                && let Some(res) = etag.as_deref().and_then(|e| not_modified(req, e))
            {
                return Ok(res);
            }
            let res = twin_route(state, req, &t, rest, user, compared.as_ref())?;
            Ok(match etag {
                Some(e) if res.status == 200 && req.method == "GET" => cached(req, e, res),
                _ => res,
            })
        }
        _ => Err(not_found()),
    }
}

/// The columns of the coverage report: the lines of each state and the
/// unhandled paths of each device.
pub const COVERAGE_COLUMNS: [&str; 6] = [
    "device",
    "handled",
    "irrelevant",
    "unhandled",
    "unhandled_paths",
    "unhandled_stanzas",
];

/// The coverage report of a twin: one row for each device in name order, a
/// page of `limit` rows after `cursor`.
fn coverage_report(top: &str, l: &Loaded, req: &Request) -> Result<TableOut, Problem> {
    let p = params(req);
    let invalid = |m: String| problem(422, "invalid_filter", m);
    let limit = match p.get("limit") {
        None => None,
        Some(v) => match v.parse::<usize>() {
            Ok(0) => return Err(invalid("the limit is 0".into())),
            Ok(n) => Some(n),
            Err(_) => return Err(invalid(format!("limit {v} is not a number"))),
        },
    };
    let total = l.coverage.len();
    let start = match p.get("cursor") {
        None => 0,
        Some(c) => c
            .strip_prefix('o')
            .and_then(|n| n.parse::<usize>().ok())
            .filter(|n| *n <= total)
            .ok_or_else(|| invalid(format!("{c} is not a cursor of the coverage report")))?,
    };
    let end = limit.map_or(total, |n| start.saturating_add(n).min(total));
    let rows = l
        .coverage
        .iter()
        .skip(start)
        .take(end - start)
        .map(|(device, c)| {
            let lines = |s: CoverageState| c.lines.get(&s).copied().unwrap_or(0);
            let stanzas: u32 = c.unhandled.values().map(|(n, _)| n).sum();
            vec![
                json!(device),
                json!(lines(CoverageState::Handled)),
                json!(lines(CoverageState::Irrelevant)),
                json!(lines(CoverageState::Unhandled)),
                json!(c.unhandled.len()),
                json!(stanzas),
            ]
        })
        .collect();
    Ok(TableOut {
        rsim_json: VERSION,
        kind: "coverage_report".into(),
        topology: top.to_string(),
        twin: l.identity.clone(),
        table: "coverage".into(),
        columns: COVERAGE_COLUMNS.iter().map(|c| c.to_string()).collect(),
        rows,
        total,
        next_cursor: (end < total).then(|| format!("o{end}")),
    })
}

fn twin_route(
    state: &State,
    req: &Request,
    t: &TwinRef,
    rest: &[&str],
    user: Option<&rsim_inventory::Principal>,
    against: Option<&TwinRef>,
) -> Result<Response, Problem> {
    let compared = against.map(|other| (&other.topology, &other.loaded));
    let top = t.topology.as_str();
    let l = t.loaded.as_ref();
    let p = params(req);
    let err = from_query_error;
    let id = &l.identity.id;
    match rest {
        [] => {
            method(req, "GET")?;
            let body = json!({
                "rsim_json": VERSION,
                "kind": "twin",
                "topology": top,
                "twin": l.identity,
                "links": {
                    "tables": format!("/v1/twins/{id}/tables/{{table}}/rows"),
                    "claims": format!("/v1/twins/{id}/claims/{{claim}}"),
                    "queries": format!("/v1/twins/{id}/queries"),
                    "coverage": format!("/v1/twins/{id}/coverage")
                }
            });
            Ok(metadata_response(&body))
        }
        ["search"] => {
            method(req, "GET")?;
            let q = p.get("q").copied().unwrap_or_default();
            let out = tables::search_permitted(top, l, q, |table| {
                user.is_none_or(|u| u.allows_table(table))
            })
            .map_err(err)?;
            Ok(json_response(&out))
        }
        ["coverage"] => {
            method(req, "GET")?;
            Ok(json_response(&coverage_report(top, l, req)?))
        }
        ["tables", table, verb] => {
            method(req, "GET")?;
            let reserved: &[&str] = match *verb {
                "top" => &["column", "count", "ascending"],
                "diff" => &["against"],
                "lpm" => &["column", "address"],
                "export" => &["format"],
                _ => &[],
            };
            let sel = selection(req, reserved)?;
            let get = |k: &str| p.get(k).map(|s| s.to_string());
            match *verb {
                "rows" => Ok(json_response(
                    &tables::show(top, l, table, &sel).map_err(err)?,
                )),
                "summary" => Ok(json_response(
                    &tables::summarize(top, l, table, &sel).map_err(err)?,
                )),
                "unique" => {
                    let mut s = sel.clone();
                    let cols = s.columns.take().unwrap_or_default();
                    Ok(json_response(
                        &tables::unique(top, l, table, &cols, &s).map_err(err)?,
                    ))
                }
                "top" => Ok(json_response(
                    &tables::top(
                        top,
                        l,
                        table,
                        &get("column").unwrap_or_default(),
                        match get("count") {
                            None => 5,
                            Some(c) => c.parse().map_err(|_| {
                                problem(422, "invalid_filter", format!("count {c} is not a number"))
                            })?,
                        },
                        get("ascending").as_deref() == Some("true"),
                        &sel,
                    )
                    .map_err(err)?,
                )),
                "lpm" => Ok(json_response(
                    &tables::lpm(
                        top,
                        l,
                        table,
                        &get("column").unwrap_or_else(|| "prefix".into()),
                        &get("address").unwrap_or_default(),
                        &sel,
                    )
                    .map_err(err)?,
                )),
                "export" => {
                    let format = get("format").unwrap_or_else(|| "csv".into());
                    if let Err(response) = crate::server::begin_encoding() {
                        return Ok(response);
                    }
                    let (body, kind) = tables::export_bounded(
                        l,
                        table,
                        &format,
                        &sel,
                        crate::server::MAX_RESPONSE_BYTES,
                    )
                    .map_err(err)?;
                    Ok(Response {
                        status: 200,
                        headers: vec![
                            ("content-type".into(), kind.into()),
                            (
                                "content-disposition".into(),
                                format!("attachment; filename=\"{table}.{format}\""),
                            ),
                        ],
                        body,
                    })
                }
                "diff" => {
                    let (_, other) = compared.expect("table diff requires against");
                    Ok(json_response(
                        &tables::diff(top, l, other, table, &sel).map_err(err)?,
                    ))
                }
                _ => Err(problem(
                    404,
                    "not_found",
                    format!("{verb} is not a table verb"),
                )),
            }
        }
        ["queries"] => {
            method(req, "POST")?;
            let body: Value = serde_json::from_slice(&req.body)
                .map_err(|e| problem(400, "invalid_body", format!("the body is not JSON: {e}")))?;
            let Value::Object(mut m) = body else {
                return Err(problem(
                    400,
                    "invalid_body",
                    "the body is not a JSON object".into(),
                ));
            };
            m.remove("topology");
            m.remove("form");
            // Check the query before it gets an identifier.
            let (a, set) = query_args(m.clone(), top)?;
            if set {
                args::set_query(&a, &[]).map_err(err)?;
            } else {
                args::query(&a, &[]).map_err(err)?;
            }
            let text = Value::Object(m).to_string();
            let q = state.remember(&text)?;
            // The twin of a named scenario has its own path segment. The
            // twin of an unnamed scenario is its base with the parameters
            // `down`.
            let named = rsim_contract::twin::ScenarioRef::parse(&l.identity.id).is_some();
            let segment = if named {
                &l.identity.id
            } else {
                &l.identity.base
            };
            let location = format!("/v1/twins/{segment}/queries/{q}{}", answer_query(req));
            let body =
                json!({"rsim_json": VERSION, "kind": "query_ref", "qid": q, "href": location});
            let mut r = json_response(&body);
            r.status = 303;
            r.headers.push(("location".into(), location));
            Ok(r)
        }
        ["queries", q] => {
            method(req, "GET")?;
            let (a, set) = query_args(state.recall(q)?, top)?;
            let f = form(req)?;
            let path_input;
            let set_input;
            let query = if set {
                set_input = args::set_query(&a, &[]).map_err(err)?;
                if f != Form::Full {
                    return Ok(json_response(
                        &commands::set_brief(&set_input, l, f).map_err(err)?,
                    ));
                }
                service::Request::Set(&set_input)
            } else {
                path_input = args::query(&a, &[]).map_err(err)?;
                if f != Form::Full {
                    return Ok(json_response(
                        &commands::path_brief(&path_input, l, f).map_err(err)?,
                    ));
                }
                service::Request::Path(&path_input)
            };
            checkpoint("execute")?;
            let execution = query.execute(l).map_err(err)?;
            checkpoint("executed")?;
            let drawing = (p.get("drawing") == Some(&"true"))
                .then(|| rsim_cli::topology::drawing(top, l, &execution.answer));
            checkpoint("drawing")?;
            let compact = p.get("compact") == Some(&"true");
            if compact {
                let answer = execution.compact().map_err(err)?;
                drop(execution);
                checkpoint("compact")?;
                let comparison = if let Some((_, other)) = compared {
                    let before;
                    let baseline = if std::ptr::eq(l, other.as_ref()) {
                        &answer
                    } else {
                        let execution = query.execute(other).map_err(err)?;
                        checkpoint("compact baseline")?;
                        before = execution.compact().map_err(err)?;
                        &before
                    };
                    checkpoint("compact comparison")?;
                    Some(
                        diff::compact_query(
                            top,
                            q,
                            &l.identity,
                            &other.identity,
                            baseline,
                            &answer,
                        )
                        .map_err(err)?,
                    )
                } else {
                    None
                };
                return Ok(json_response(&QueryViews {
                    answer,
                    drawing,
                    comparison,
                }));
            }
            let answer = execution.full().map_err(err)?;
            drop(execution);
            checkpoint("full")?;
            let comparison = if let Some((_, other)) = compared {
                let identity = &other.identity;
                let before;
                let baseline = if std::ptr::eq(l, other.as_ref()) {
                    answer.answer()
                } else {
                    let execution = query.execute(other).map_err(err)?;
                    checkpoint("full baseline")?;
                    before = execution.full().map_err(err)?;
                    before.answer()
                };
                checkpoint("full comparison")?;
                Some(diff::query(
                    top,
                    q,
                    &l.identity,
                    identity,
                    baseline,
                    answer.answer(),
                ))
            } else {
                None
            };
            if drawing.is_some() || comparison.is_some() {
                Ok(json_response(&QueryViews {
                    answer,
                    drawing,
                    comparison,
                }))
            } else {
                Ok(json_response(&answer))
            }
        }
        ["queries", q, "branches", b, "steps", s] => {
            method(req, "GET")?;
            let (a, set) = query_args(state.recall(q)?, top)?;
            let num = |x: &str, what: &str| {
                x.parse::<usize>().map_err(|_| {
                    problem(422, "invalid_query", format!("{what} {x} is not a number"))
                })
            };
            let at = rsim_cli::StepRef {
                reply_of: match p.get("reply_of") {
                    Some(r) => Some(num(r, "reply_of")?),
                    None => None,
                },
                branch: num(b, "branch")?,
                step: num(s, "step")?,
            };
            let mut o = if set {
                let input = args::set_query(&a, &[]).map_err(err)?;
                commands::explain_set(&input, at, l).map_err(err)?
            } else {
                let input = args::query(&a, &[]).map_err(err)?;
                commands::explain(&input, at, l).map_err(err)?
            };
            if matches!(p.get("source_lines"), Some(&"true" | &"1")) {
                rsim_cli::sources::attach(&mut o, l);
            }
            Ok(json_response(&o))
        }
        ["queries", q, "diff"] => {
            method(req, "GET")?;
            let (other_top, other) = compared.expect("query diff requires against");
            let m = state.recall(q)?;
            let answer = |top: &str, tw: &Loaded| -> Result<AnswerJson, Problem> {
                let (a, set) = query_args(m.clone(), top)?;
                Ok(if set {
                    commands::set(&args::set_query(&a, &[]).map_err(err)?, tw)
                        .map_err(err)?
                        .answer
                } else {
                    commands::path(&args::query(&a, &[]).map_err(err)?, tw)
                        .map_err(err)?
                        .answer
                })
            };
            let before = answer(other_top, other)?;
            checkpoint("diff before")?;
            let after = answer(top, l)?;
            checkpoint("diff after")?;
            Ok(json_response(&diff::query(
                top,
                q,
                &l.identity,
                &other.identity,
                &before,
                &after,
            )))
        }
        ["queries", q, "claims", claim] => {
            method(req, "GET")?;
            let mut m = state.recall(q)?;
            if args::mode(&m).map_err(err)? {
                return Err(problem(422, "invalid_query", "claim on a set query".into()));
            }
            m.remove("mode");
            let a = ClaimArgs {
                topology: top.to_string(),
                claim: claim.to_string(),
                devices: None,
                query: Some(m),
                min: min_mtu(&p)?,
            };
            Ok(json_response(&claims::run(top, l, &a).map_err(err)?))
        }
        ["sources"] => {
            method(req, "GET")?;
            let file = p.get("file").copied().ok_or_else(|| {
                problem(422, "invalid_query", "the parameter file is missing".into())
            })?;
            let lines = p.get("lines").copied().ok_or_else(|| {
                problem(
                    422,
                    "invalid_query",
                    "the parameter lines is missing".into(),
                )
            })?;
            let (first, last) = rsim_cli::sources::parse_range(lines).map_err(err)?;
            Ok(json_response(
                &rsim_cli::sources::lines(top, l, file, first, last).map_err(err)?,
            ))
        }
        ["config", "sections"] => {
            method(req, "GET")?;
            let device = p.get("device").copied().ok_or_else(|| {
                problem(
                    422,
                    "invalid_query",
                    "the parameter device is missing".into(),
                )
            })?;
            Ok(json_response(
                &rsim_cli::config::sections(top, l, device).map_err(err)?,
            ))
        }
        ["config"] => {
            method(req, "GET")?;
            let device = p.get("device").copied().ok_or_else(|| {
                problem(
                    422,
                    "invalid_query",
                    "the parameter device is missing".into(),
                )
            })?;
            let section = p.get("section").copied().unwrap_or("config");
            let (first, last) = match p.get("lines") {
                Some(lines) => rsim_cli::sources::parse_range(lines).map_err(err)?,
                None => (1, rsim_contract::source::MAX_CONFIG_LINES),
            };
            let out = rsim_cli::config::text(top, l, device, section, first, last).map_err(err)?;
            let mut res = json_response(&out);
            res.headers
                .push(("cache-control".into(), "private, no-store".into()));
            Ok(res)
        }
        ["topology"] => {
            method(req, "GET")?;
            let list = |k: &str| p.get(k).map(|v| v.split(',').map(str::to_string).collect());
            let view = rsim_contract::args::TopologyViewArgs {
                topology: top.to_string(),
                level: p.get("level").map(|s| s.to_string()),
                layers: list("layer"),
                devices: list("device"),
                around: None,
                hops: match p.get("hops") {
                    Some(h) => Some(h.parse().map_err(|_| {
                        problem(422, "invalid_filter", format!("hops {h} is not a number"))
                    })?),
                    None => None,
                },
                claims: list("claims"),
                protocol: list("protocol"),
                family: list("family"),
            };
            let centres: Vec<_> = req
                .query
                .iter()
                .filter(|(k, _)| k == "around")
                .map(|(_, v)| v.as_str())
                .collect();
            let out =
                rsim_cli::topology::topology_with_centres(top, l, &view, &centres).map_err(err)?;
            export(&out, p.get("format").copied())
        }
        ["queries", q, "topology"] => {
            method(req, "GET")?;
            let (a, set) = query_args(state.recall(q)?, top)?;
            let answer = if set {
                commands::run_set(&args::set_query(&a, &[]).map_err(err)?, l).map_err(err)?
            } else {
                commands::run(&args::query(&a, &[]).map_err(err)?, l).map_err(err)?
            };
            export(
                &rsim_cli::topology::drawing(top, l, &answer),
                p.get("format").copied(),
            )
        }
        ["batch"] => {
            method(req, "POST")?;
            batch(state, req, t, user)
        }
        ["suites", suite] => {
            method(req, "GET")?;
            let s = state
                .application
                .suites()
                .and_then(|s| s.read(suite))
                .map_err(err)?;
            Ok(json_response(
                &rsim_cli::suites::run(top, l, &s).map_err(err)?,
            ))
        }
        ["impact"] => {
            method(req, "GET")?;
            let other = match compared {
                Some((_, other)) => Arc::clone(other),
                None => state.models().base_of(l).map_err(err)?,
            };
            let names: Option<Vec<String>> = p
                .get("suite")
                .map(|s| s.split(',').map(str::to_string).collect());
            let suites = state
                .application
                .select_suites(names.as_deref())
                .map_err(err)?;
            let limit = p
                .get("limit")
                .map(|n| {
                    n.parse::<usize>().map_err(|_| {
                        problem(422, "invalid_query", format!("limit {n} is not a number"))
                    })
                })
                .transpose()?;
            Ok(json_response(
                &rsim_cli::impact::report(top, l, &other, &suites, limit).map_err(err)?,
            ))
        }
        ["blast-radius"] => {
            method(req, "POST")?;
            let body: Value = serde_json::from_slice(&req.body)
                .map_err(|e| problem(400, "invalid_body", format!("the body is not JSON: {e}")))?;
            let Value::Object(mut m) = body else {
                return Err(problem(
                    400,
                    "invalid_body",
                    "the body is not a JSON object".into(),
                ));
            };
            m.insert("topology".into(), Value::String(top.to_string()));
            let q = args::set_query(&m, &["limit"]).map_err(err)?;
            let limit = args::count(&m, "limit").map_err(err)?;
            let other = match compared {
                Some((_, other)) => Arc::clone(other),
                None if t.named.as_ref().is_some_and(|r| r.plan.layers.is_empty()) => {
                    Arc::clone(&t.loaded)
                }
                None => state.models().base_of(l).map_err(err)?,
            };
            Ok(json_response(
                &rsim_cli::blast::radius_on(
                    &q,
                    l,
                    &other,
                    limit,
                    t.named_plan(),
                    against.and_then(TwinRef::named_plan),
                )
                .map_err(err)?,
            ))
        }
        ["sweep"] => {
            method(req, "POST")?;
            let body: Value = serde_json::from_slice(&req.body)
                .map_err(|e| problem(400, "invalid_body", format!("the body is not JSON: {e}")))?;
            let Value::Object(mut m) = body else {
                return Err(problem(
                    400,
                    "invalid_body",
                    "the body is not a JSON object".into(),
                ));
            };
            m.insert("topology".into(), Value::String(top.to_string()));
            let q = args::set_query(&m, &args::SWEEP_FIELDS).map_err(err)?;
            let select = args::selector(&m).map_err(err)?;
            let members = args::count(&m, "members").map_err(err)?;
            let limit = args::count(&m, "limit").map_err(err)?;
            let Some(data) = state
                .models()
                .store_path()
                .filter(|_| top == rsim_cli::lifecycle::STORE)
            else {
                return Err(problem(
                    422,
                    "invalid_query",
                    "a sweep needs the topology store".into(),
                ));
            };
            let layers = if let Some(rev) = &t.named {
                rsim_cli::blast::Layers {
                    layers: rev.plan.layers.clone(),
                    named: Some((rev.name.clone(), rev.plan.clone())),
                }
            } else {
                rsim_cli::blast::Layers {
                    layers: commands::layers(&down(req)).map_err(err)?,
                    named: None,
                }
            };
            let base = if layers.layers.is_empty() {
                std::sync::Arc::clone(&t.loaded)
            } else {
                state.models().base_of(l).map_err(err)?
            };
            let options = args::sweep_options(&m).map_err(err)?;
            Ok(json_response(
                &state
                    .models()
                    .sweep_on(&base, l, options.preview, || {
                        rsim_cli::blast::sweep_with_cap(
                            &q,
                            l,
                            &base,
                            data,
                            &layers,
                            &select,
                            members,
                            limit,
                            rsim_contract::blast::SERVER_MEMBER_LIMIT,
                            rsim_contract::blast::SERVER_MEMBER_LIMIT_MAX,
                            options,
                        )
                    })
                    .map_err(err)?,
            ))
        }
        ["claims", claim, "diff"] => {
            method(req, "GET")?;
            let (other_top, other) = compared.expect("claim diff requires against");
            let a = |top: &str| -> Result<ClaimArgs, Problem> {
                Ok(ClaimArgs {
                    topology: top.to_string(),
                    claim: claim.to_string(),
                    devices: p
                        .get("device")
                        .map(|d| d.split(',').map(str::to_string).collect()),
                    query: None,
                    min: min_mtu(&p)?,
                })
            };
            let before = claims::run(other_top, other, &a(other_top)?).map_err(err)?;
            checkpoint("claim before")?;
            let after = claims::run(top, l, &a(top)?).map_err(err)?;
            checkpoint("claim after")?;
            Ok(json_response(&diff::claim(&before, after)))
        }
        ["claims", claim] => {
            method(req, "GET")?;
            let a = ClaimArgs {
                topology: top.to_string(),
                claim: claim.to_string(),
                devices: p
                    .get("device")
                    .map(|d| d.split(',').map(str::to_string).collect()),
                query: None,
                min: min_mtu(&p)?,
            };
            Ok(json_response(&claims::run(top, l, &a).map_err(err)?))
        }
        _ => Err(problem(
            404,
            "not_found",
            format!("{} is not a resource", req.path),
        )),
    }
}

/// A topology as JSON, or exported as Mermaid, D2 or GraphML.
fn export(
    out: &rsim_contract::topology::TopologyOut,
    format: Option<&str>,
) -> Result<Response, Problem> {
    if out.kind == "path_drawing_partial" && format.is_some_and(|f| f != "json") {
        return Err(problem(
            422,
            "invalid_query",
            "The path drawing exceeds the branch limit.".into(),
        ));
    }
    if let Err(response) = crate::server::begin_encoding() {
        return Ok(response);
    }
    let (body, kind) = match format.unwrap_or("json") {
        "json" => return Ok(json_response(out)),
        "mermaid" => (out.mermaid(), "text/plain; charset=utf-8"),
        "d2" => (out.d2(), "text/plain; charset=utf-8"),
        "graphml" => (out.graphml(), "application/graphml+xml"),
        f => {
            return Err(problem(
                422,
                "invalid_query",
                format!("format {f} is not json, mermaid, d2 or graphml"),
            ));
        }
    };
    Ok(Response {
        status: 200,
        headers: vec![("content-type".into(), kind.into())],
        body: body.into_bytes(),
    })
}

/// The largest number of items of a batch.
pub const MAX_BATCH: usize = 100;

/// Runs the items of a batch in order. The body is `{"items": [...]}`;
/// each item is `{"op": "query", "query": {...}, "form": ...}`, `{"op":
/// "claim", "claim": ..., "query": {...} | "devices": [...]}` or `{"op":
/// "table", "table": ..., "verb": ..., ...}`. The answer has one JSON line
/// for each item: its result, or its problem object.
fn batch(
    state: &State,
    req: &Request,
    t: &TwinRef,
    user: Option<&rsim_inventory::Principal>,
) -> Result<Response, Problem> {
    let top = t.topology.as_str();
    let l = t.loaded.as_ref();
    let body: Value = serde_json::from_slice(&req.body)
        .map_err(|e| problem(400, "invalid_body", format!("the body is not JSON: {e}")))?;
    let items = body["items"]
        .as_array()
        .ok_or_else(|| problem(400, "invalid_body", "the body has no list items".into()))?;
    if items.len() > MAX_BATCH {
        return Err(problem(
            413,
            "too_large",
            format!("a batch has at most {MAX_BATCH} items"),
        ));
    }
    let _ = state;
    use std::io::Write;
    let mut out = service::Buffer::new(crate::server::MAX_RESPONSE_BYTES);
    for item in items {
        checkpoint("batch item")?;
        let line = (|| -> Result<serde_json::Result<()>, Problem> {
            let err = from_query_error;
            match item["op"].as_str() {
                Some("query") => {
                    if user.is_some_and(|u| !u.has(rsim_inventory::SCOPE_TWIN_QUERY)) {
                        return Err(problem(
                            403,
                            "forbidden",
                            "batch query requires the scope rsim.twin.query".into(),
                        ));
                    }
                    let Some(Value::Object(m)) = item.get("query") else {
                        return Err(problem(
                            422,
                            "invalid_query",
                            "the item has no query".into(),
                        ));
                    };
                    let (a, set) = query_args(m.clone(), top)?;
                    let f = match item["form"].as_str() {
                        None | Some("summary") => Form::Summary,
                        Some("steps") => Form::Steps,
                        Some("full") => Form::Full,
                        Some(f) => {
                            return Err(problem(
                                422,
                                "invalid_query",
                                format!("form {f} is not summary, steps or full"),
                            ));
                        }
                    };
                    Ok(if set {
                        let input = args::set_query(&a, &[]).map_err(err)?;
                        match f {
                            Form::Full => serde_json::to_writer(
                                &mut out,
                                &commands::set(&input, l).map_err(err)?,
                            ),
                            f => serde_json::to_writer(
                                &mut out,
                                &commands::set_brief(&input, l, f).map_err(err)?,
                            ),
                        }
                    } else {
                        let input = args::query(&a, &[]).map_err(err)?;
                        match f {
                            Form::Full => serde_json::to_writer(
                                &mut out,
                                &commands::path(&input, l).map_err(err)?,
                            ),
                            f => serde_json::to_writer(
                                &mut out,
                                &commands::path_brief(&input, l, f).map_err(err)?,
                            ),
                        }
                    })
                }
                Some("claim") => {
                    if user.is_some_and(|u| !u.has(rsim_inventory::SCOPE_TWIN_CLAIMS)) {
                        return Err(problem(
                            403,
                            "forbidden",
                            "batch claim requires the scope rsim.twin.claims".into(),
                        ));
                    }
                    let mut m = item.as_object().cloned().unwrap_or_default();
                    m.remove("op");
                    m.insert("topology".into(), json!(top));
                    let a: ClaimArgs = serde_json::from_value(Value::Object(m))
                        .map_err(|e| problem(422, "invalid_query", e.to_string()))?;
                    Ok(serde_json::to_writer(
                        &mut out,
                        &claims::run(top, l, &a).map_err(err)?,
                    ))
                }
                Some("table") => {
                    if user.is_some_and(|u| !u.has(rsim_inventory::SCOPE_TWIN_TABLES)) {
                        return Err(problem(
                            403,
                            "forbidden",
                            "batch table requires the scope rsim.twin.tables".into(),
                        ));
                    }
                    let mut m = item.as_object().cloned().unwrap_or_default();
                    m.remove("op");
                    m.insert("topology".into(), json!(top));
                    let a: rsim_contract::args::TableQueryArgs =
                        serde_json::from_value(Value::Object(m))
                            .map_err(|e| problem(422, "invalid_query", e.to_string()))?;
                    if user.is_some_and(|u| !u.allows_table(&a.table)) {
                        return Err(problem(
                            403,
                            "forbidden",
                            format!("access to table {} is not permitted", a.table),
                        ));
                    }
                    let s = &a.selection;
                    use rsim_contract::args::TableVerb;
                    Ok(match a.verb.unwrap_or_default() {
                        TableVerb::Show => serde_json::to_writer(
                            &mut out,
                            &tables::show(top, l, &a.table, s).map_err(err)?,
                        ),
                        TableVerb::Summarize => serde_json::to_writer(
                            &mut out,
                            &tables::summarize(top, l, &a.table, s).map_err(err)?,
                        ),
                        TableVerb::Unique => {
                            let mut sel = s.clone();
                            let cols = sel.columns.take().unwrap_or_default();
                            serde_json::to_writer(
                                &mut out,
                                &tables::unique(top, l, &a.table, &cols, &sel).map_err(err)?,
                            )
                        }
                        TableVerb::Top => serde_json::to_writer(
                            &mut out,
                            &tables::top(
                                top,
                                l,
                                &a.table,
                                a.column.as_deref().unwrap_or_default(),
                                a.count.unwrap_or(5),
                                a.ascending.unwrap_or(false),
                                s,
                            )
                            .map_err(err)?,
                        ),
                        TableVerb::Lpm => serde_json::to_writer(
                            &mut out,
                            &tables::lpm(
                                top,
                                l,
                                &a.table,
                                a.column.as_deref().unwrap_or("prefix"),
                                a.address.as_deref().unwrap_or_default(),
                                s,
                            )
                            .map_err(err)?,
                        ),
                    })
                }
                _ => Err(problem(
                    422,
                    "invalid_query",
                    "op is not query, claim or table".into(),
                )),
            }
        })();
        // Each item writes directly to the shared bounded response. A
        // domain error gets its own line. Encoding or capacity failure
        // discards the entire response, including the incomplete line.
        let encoded = line.unwrap_or_else(|p| serde_json::to_writer(&mut out, &p));
        if encoded.is_err() && !out.exceeded {
            return Err(problem(
                500,
                "internal",
                "could not encode a batch result".into(),
            ));
        }
        if out.exceeded || out.write_all(b"\n").is_err() {
            return Err(problem(
                503,
                "resource_limit",
                "batch exceeds 64 MiB, submit fewer items".into(),
            ));
        }
    }
    Ok(Response {
        status: 200,
        headers: vec![("content-type".into(), "application/x-ndjson".into())],
        body: out.into_bytes(),
    })
}

/// The MCP protocol revision of the Streamable HTTP transport.
const MCP_REVISION: &str = rsim_mcp::server::MODERN;
/// The JSON-RPC error code of a header that does not match the body.
const HEADER_MISMATCH: i64 = -32020;

fn rpc_error(status: u16, id: &Value, code: i64, message: String) -> Response {
    let body = json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}});
    Response {
        status,
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
    }
}

/// One message of the Streamable HTTP transport of MCP, revision
/// 2026-07-28: one JSON-RPC message in the body of a POST. A request gets
/// its response as JSON; a notification or a response gets 202 with no
/// body. The headers `MCP-Protocol-Version`, `Mcp-Method` and, for a tool
/// call, `Mcp-Name` must agree with the body. The server keeps no session,
/// so `initialize` is not a method.
fn mcp(
    state: &State,
    req: &Request,
    user: Option<&rsim_inventory::Principal>,
) -> Result<Response, Problem> {
    method(req, "POST")?;
    let msg: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(_) => return Ok(rpc_error(400, &Value::Null, -32700, "Parse error".into())),
    };
    let id = match msg.get("id") {
        Some(v @ (Value::String(_) | Value::Number(_))) => v.clone(),
        _ => Value::Null,
    };
    let method_name = msg.get("method").and_then(Value::as_str);
    let header = |k: &str| req.headers.get(k).map(String::as_str);
    if let Some(m) = method_name {
        match header("mcp-protocol-version") {
            None => {
                return Ok(rpc_error(
                    400,
                    &id,
                    HEADER_MISMATCH,
                    "MCP-Protocol-Version is not given".into(),
                ));
            }
            Some(v) if v != MCP_REVISION => {
                return Ok(rpc_error(
                    400,
                    &id,
                    -32022,
                    format!("Unsupported protocol version {v}, supported {MCP_REVISION}"),
                ));
            }
            Some(_) => {}
        }
        let meta = msg
            .pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion")
            .and_then(Value::as_str);
        if meta.is_some_and(|v| v != MCP_REVISION) {
            return Ok(rpc_error(
                400,
                &id,
                HEADER_MISMATCH,
                "MCP-Protocol-Version does not match params._meta".into(),
            ));
        }
        if header("mcp-method") != Some(m) {
            return Ok(rpc_error(
                400,
                &id,
                HEADER_MISMATCH,
                format!("Mcp-Method does not match the method {m}"),
            ));
        }
        if m == "tools/call" {
            let name = msg.pointer("/params/name").and_then(Value::as_str);
            if header("mcp-name") != name {
                return Ok(rpc_error(
                    400,
                    &id,
                    HEADER_MISMATCH,
                    "Mcp-Name does not match params.name".into(),
                ));
            }
        }
    }
    let tools =
        rsim_mcp::tools::Tools::from_application(state.application.clone()).with_server_sweep_cap();
    let tools = match user {
        Some(u) => {
            let tools = tools.with_access(rsim_mcp::tools::ToolAccess {
                author: u.name.clone(),
                scopes: Some(u.scopes.clone()),
                allowed_tables: u.allowed_tables.clone(),
            });
            match state.application.scenarios() {
                Ok(s) => tools.with_scenarios(crate::scenarios::for_user(s, u)),
                Err(_) => tools,
            }
        }
        None => tools.for_author(rsim_mcp::tools::AUTHOR, true),
    };
    let mut server = rsim_mcp::server::Server::without_handshake(tools);
    let body = server
        .handle_line_bounded(&req.body, crate::server::MAX_RESPONSE_BYTES)
        .map_err(|_| {
            problem(
                503,
                "resource_limit",
                "MCP response exceeds 64 MiB, narrow the request".into(),
            )
        })?;
    Ok(match body {
        Some(body) => Response {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body,
        },
        None => Response {
            status: 202,
            headers: Vec::new(),
            body: Vec::new(),
        },
    })
}

#[cfg(test)]
mod query_tests;

#[cfg(test)]
mod tests {
    use super::{MAX_LONG_QUERY_BYTES, Request, Settings, State, handle};
    use serde_json::{Value, json};

    #[test]
    fn the_oldest_long_query_is_removed_above_the_byte_limit() {
        let state = State::new(Settings {
            listen: ([127, 0, 0, 1], 8787).into(),
            store: None,
            allow_origins: Vec::new(),
            max_body: 64 * 1024,
            public_origins: Vec::new(),
            trusted_proxies: Vec::new(),
        });
        let query = json!({
            "mode":"set",
            "source.ip":vec!["10.1.0.10"; 120].join(","),
            "destination.ip":"10.2.0.10",
            "network.transport":"tcp",
            "destination.port":443
        });
        let create = Request {
            method: "POST".into(),
            path: "/v1/twins/builtin.leaf-spine/queries".into(),
            headers: [("host".into(), "127.0.0.1:8787".into())].into(),
            body: query.to_string().into_bytes(),
            ..Default::default()
        };
        let response = handle(&state, &create);
        assert_eq!(response.status, 303);
        let url = response.header("location").unwrap();
        assert!(url.contains("/queries/h"));
        let fetch = Request {
            method: "GET".into(),
            path: url.into(),
            headers: create.headers.clone(),
            ..Default::default()
        };
        let first = handle(&state, &fetch);
        assert_eq!(first.status, 200);
        let mut conditional = fetch.clone();
        conditional
            .headers
            .insert("if-none-match".into(), first.header("etag").unwrap().into());
        assert_eq!(handle(&state, &conditional).status, 304);
        // Fill the same in-memory store without repeatedly posting large
        // requests. The second insert evicts the original query.
        let mut m = state.long_queries.lock().unwrap();
        let half = "x".repeat(MAX_LONG_QUERY_BYTES / 2);
        m.insert("ha".into(), &half);
        let id = url.rsplit('/').next().unwrap();
        assert!(m.get(id).is_some());
        m.insert("hb".into(), &half);
        assert!(m.get(id).is_none());
        m.insert("hb".into(), &half);
        assert!(m.get("ha").is_some());
        assert_eq!(m.bytes, MAX_LONG_QUERY_BYTES);
        m.insert("hc".into(), "y");
        assert!(m.get("ha").is_none());
        assert!(m.get("hb").is_some());
        assert_eq!(m.get("hc").map(String::as_str), Some("y"));
        assert_eq!(m.bytes, MAX_LONG_QUERY_BYTES / 2 + 1);
        assert_eq!(m.order.len(), 2);
        drop(m);
        let lost = handle(&state, &fetch);
        assert_eq!(lost.status, 404);
        let problem: Value = serde_json::from_slice(&lost.body).unwrap();
        assert_eq!(problem["code"], "no_such_query");
        assert_eq!(
            problem["detail"],
            "The stored query is no longer available."
        );
        let expired = handle(&state, &conditional);
        assert_eq!(expired.status, 404);
        assert_eq!(
            serde_json::from_slice::<Value>(&expired.body).unwrap(),
            problem
        );
        let resubmitted = handle(&state, &create);
        assert_eq!(resubmitted.status, 303);
        assert_eq!(resubmitted.header("location"), Some(url));
        assert_eq!(handle(&state, &fetch).body, first.body);
    }
}
