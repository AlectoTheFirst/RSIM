//! Sign-in, route authorization gates, session cookies, API tokens, one-time
//! admin setup, `/v1/auth` and `/v1/admin` routes, rate limiting and client
//! address extraction. Users, tiers, SSO providers, group mappings, sessions
//! and tokens live in the inventory database; with no database the server has
//! no sign-in.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

use rsim_contract::schema;
use rsim_contract::table::TABLES;
use rsim_inventory::{
    AccessTier, AdminTokenInfo, Attempt, AuthEventPage, AuthSettings, AuthSource, CreateTokenInput,
    GroupMapping, GroupMappingInput, Principal, PutTierInput, PutUserInput, SCOPE_ADMIN,
    SCOPE_INVENTORY_COLLECT, SCOPE_INVENTORY_PINS, SCOPE_INVENTORY_READ, SCOPE_INVENTORY_WRITE,
    SCOPE_MCP, SCOPE_TOKENS_OWN, SCOPE_TWIN_CLAIMS, SCOPE_TWIN_CONFIG, SCOPE_TWIN_COVERAGE,
    SCOPE_TWIN_EXPORT, SCOPE_TWIN_QUERY, SCOPE_TWIN_SOURCES, SCOPE_TWIN_TABLES,
    SCOPE_TWIN_TOPOLOGY, SCOPE_WHATIF_READ, SCOPE_WHATIF_WRITE, SESSION_MAX_SECONDS, SsoProtocol,
    SsoProvider, SsoProviderInput, SsoProviderPublic, TOKEN_PREFIX, TokenInfo, User, Via,
    hash_password, new_secret, secret_hash, verify_nothing, verify_password,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::handler::{Request, Response, State};
use crate::inventory::{allow, body, from_error, json_out};
use crate::openapi::Route as ApiRoute;
use crate::problem::{Problem, problem};

/// The session cookie on HTTPS. The prefix `__Host-` binds it to the host
/// and needs `Secure` and the path `/`.
pub const COOKIE_HTTPS: &str = "__Host-rsim_session";
/// The session cookie on plain HTTP to a loopback address.
pub const COOKIE_HTTP: &str = "rsim_session";

/// The requests of one session or token in a burst.
pub const RATE_BURST: f64 = 600.0;
/// The requests of one session or token in each second after a burst.
pub const RATE_PER_SECOND: f64 = 20.0;

/// What a route needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// A missing binding always refuses the request.
    Deny,
    /// No sign-in: the UI files, the probes, the sign-in and the setup.
    Open,
    /// A signed-in user, whatever the scopes.
    SignedIn,
    /// A signed-in user from a browser session with a required scope.
    SessionScope(&'static str),
    /// A user with the scope.
    Scope(&'static str),
    /// A user with one of the scopes.
    AnyScope(&'static [&'static str]),
}

/// The gate of a method and the segments of a path. A segment of a path
/// template such as `{name}` matches as any other segment.
pub fn gate(method: &str, segs: &[&str]) -> Gate {
    let method = method.to_ascii_uppercase();
    match (method.as_str(), segs) {
        ("GET", [] | ["index.html"] | ["assets", _] | ["fonts", _] | ["healthz"] | ["readyz"]) => {
            return Gate::Open;
        }
        (
            "GET",
            [
                "v1",
                "auth",
                "sso",
                provider,
                "login" | "callback" | "metadata",
            ],
        )
        | ("POST", ["v1", "auth", "sso", provider, "acs"])
            if !provider.is_empty() =>
        {
            return Gate::Open;
        }
        _ => (),
    }
    if rsim_contract::registry::policy::route(&method, segs).is_none() {
        return Gate::Deny;
    }
    match segs {
        [] | ["index.html"] | ["assets", _] | ["fonts", _] => Gate::Open,
        ["healthz"] | ["readyz"] => Gate::Open,
        ["v1", "auth", "login"] | ["v1", "auth", "setup"] | ["v1", "auth", "sso", ..] => Gate::Open,
        ["v1", "auth", "logout"] | ["v1", "auth", "me"] => Gate::SignedIn,
        ["v1", "auth", "tokens", ..] => Gate::SessionScope(SCOPE_TOKENS_OWN),
        ["v1", "admin", ..] => Gate::Scope(SCOPE_ADMIN),
        ["v1", "webhooks", "github", _] => Gate::Open,
        ["v1", "github-sources"] if method == "GET" => Gate::AnyScope(crate::github::READ_SCOPES),
        ["v1", "github-sources", _, "sync"] => Gate::AnyScope(crate::github::SYNC_SCOPES),
        ["v1", "github-sources", ..] => Gate::Scope(SCOPE_ADMIN),
        ["mcp"] => Gate::Scope(SCOPE_MCP),
        ["v1", "inventory", "devices", _, "collect"]
        | ["v1", "inventory", "groups", _, "collect"]
            if method == "POST" =>
        {
            Gate::Scope(SCOPE_INVENTORY_COLLECT)
        }
        ["v1", "inventory", "devices", _, "replace-pin"] if method == "POST" => {
            Gate::Scope(SCOPE_INVENTORY_PINS)
        }
        ["v1", "inventory", ..] if matches!(method.as_str(), "PUT" | "DELETE" | "POST") => {
            Gate::Scope(SCOPE_INVENTORY_WRITE)
        }
        ["v1", "inventory", ..] => Gate::Scope(SCOPE_INVENTORY_READ),
        ["v1", "drafts", _, "promote"] => Gate::Scope(SCOPE_WHATIF_WRITE),
        ["v1", "drafts", ..] => Gate::Scope(SCOPE_WHATIF_READ),
        ["v1", "scenarios", ..] if method != "GET" => Gate::Scope(SCOPE_WHATIF_WRITE),
        ["v1", "suites", _] => Gate::Scope(SCOPE_WHATIF_WRITE),
        ["v1", "scenarios", ..] => Gate::Scope(SCOPE_WHATIF_READ),
        ["v1"] | ["v1", "openapi.json"] | ["v1", "twins"] | ["v1", "twins", _] => Gate::SignedIn,
        ["v1", "tables"] => Gate::Scope(SCOPE_TWIN_TABLES),
        ["v1", "claims"] | ["v1", "suites"] => Gate::Scope(SCOPE_TWIN_CLAIMS),
        ["v1", "twins", _, "topology"] | ["v1", "twins", _, "queries", _, "topology"] => {
            Gate::Scope(SCOPE_TWIN_TOPOLOGY)
        }
        ["v1", "twins", _, "tables", _, "export"] => Gate::Scope(SCOPE_TWIN_EXPORT),
        ["v1", "twins", _, "tables", ..] | ["v1", "twins", _, "search"] => {
            Gate::Scope(SCOPE_TWIN_TABLES)
        }
        ["v1", "twins", _, "sources"] => Gate::Scope(SCOPE_TWIN_SOURCES),
        ["v1", "twins", _, "config"] | ["v1", "twins", _, "config", "sections"] => {
            Gate::Scope(SCOPE_TWIN_CONFIG)
        }
        ["v1", "twins", _, "coverage"] => Gate::Scope(SCOPE_TWIN_COVERAGE),
        ["v1", "twins", _, "claims", ..]
        | ["v1", "twins", _, "suites", ..]
        | ["v1", "twins", _, "queries", _, "claims", _] => Gate::Scope(SCOPE_TWIN_CLAIMS),
        ["v1", "twins", _, "impact"]
        | ["v1", "twins", _, "blast-radius"]
        | ["v1", "twins", _, "sweep"] => Gate::Scope(SCOPE_WHATIF_READ),
        ["v1", "twins", _, "batch"] => Gate::SignedIn,
        ["v1", "twins", _, "queries", ..] => Gate::Scope(SCOPE_TWIN_QUERY),
        _ => Gate::Deny,
    }
}

/// The gate of a route of the OpenAPI document.
pub fn gate_of(r: &ApiRoute) -> Gate {
    let segs: Vec<&str> = r.path.split('/').skip(1).collect();
    gate(r.method, &segs)
}

/// The bucket of the request rate of one session or token.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

/// The request rate of each session and token.
#[derive(Debug, Default)]
pub struct Rate {
    buckets: Mutex<BTreeMap<String, Bucket>>,
}

impl Rate {
    fn take(&self, key: &str) -> Option<u64> {
        let now = Instant::now();
        let mut m = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        if m.len() > 10_000 {
            m.retain(|_, b| now.duration_since(b.at).as_secs() < 600);
        }
        let b = m.entry(key.to_string()).or_insert(Bucket {
            tokens: RATE_BURST,
            at: now,
        });
        let dt = now.duration_since(b.at).as_secs_f64();
        b.tokens = (b.tokens + dt * RATE_PER_SECOND).min(RATE_BURST);
        b.at = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            None
        } else {
            Some(((1.0 - b.tokens) / RATE_PER_SECOND).ceil().max(1.0) as u64)
        }
    }
}

/// An address prefix of a trusted proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

impl Prefix {
    /// Reads `address` or `address/length`.
    pub fn parse(s: &str) -> Option<Prefix> {
        let (a, l) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        let addr: IpAddr = a.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len = match l {
            Some(l) => l.parse().ok().filter(|n| *n <= max)?,
            None => max,
        };
        Some(Prefix { addr, len })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        match (self.addr, ip) {
            (IpAddr::V4(p), IpAddr::V4(a)) => {
                let mask = if self.len == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.len)
                };
                u32::from(p) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(p), IpAddr::V6(a)) => {
                let mask = if self.len == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.len)
                };
                u128::from(p) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

fn trusted(state: &State, ip: IpAddr) -> bool {
    state
        .settings
        .trusted_proxies
        .iter()
        .any(|p| p.contains(ip))
}

fn via_proxy(state: &State, req: &Request) -> bool {
    req.peer.is_some_and(|p| trusted(state, p))
}

/// The address of the client.
pub fn client_addr(state: &State, req: &Request) -> String {
    match client_ip(state, req) {
        Some(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_none() => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Some(IpAddr::V6(v6)) => v6
            .to_ipv4_mapped()
            .map_or("unknown".into(), |v4| v4.to_string()),
        Some(ip) => ip.to_string(),
        None => "unknown".into(),
    }
}

fn client_ip(state: &State, req: &Request) -> Option<IpAddr> {
    let peer = req.peer?;
    if trusted(state, peer)
        && let Some(xff) = req.headers.get("x-forwarded-for")
    {
        for a in xff.rsplit(',') {
            match a.trim().parse::<IpAddr>() {
                Ok(ip) if trusted(state, ip) => continue,
                Ok(ip) => return Some(ip),
                Err(_) => return None,
            }
        }
    }
    Some(peer)
}

/// True for a request that reached the server over HTTPS via a trusted proxy.
pub fn https(state: &State, req: &Request) -> bool {
    via_proxy(state, req)
        && req
            .headers
            .get("x-forwarded-proto")
            .is_some_and(|p| p.eq_ignore_ascii_case("https"))
}

fn cookie_name(state: &State, req: &Request) -> &'static str {
    if https(state, req) {
        COOKIE_HTTPS
    } else {
        COOKIE_HTTP
    }
}

fn session_cookie<'a>(state: &State, req: &'a Request) -> Option<&'a str> {
    let name = cookie_name(state, req);
    req.headers.get("cookie")?.split(';').find_map(|c| {
        let (k, v) = c.trim().split_once('=')?;
        (k == name && !v.is_empty()).then_some(v)
    })
}

pub(crate) fn set_cookie(
    state: &State,
    req: &Request,
    value: &str,
    max_age: u64,
) -> (String, String) {
    let secure = if https(state, req) { "; Secure" } else { "" };
    (
        "set-cookie".into(),
        format!(
            "{}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}",
            cookie_name(state, req)
        ),
    )
}

enum Presented<'a> {
    None,
    Bearer(&'a str),
    Cookie(&'a str),
}

fn presented<'a>(state: &State, req: &'a Request) -> Presented<'a> {
    if let Some(a) = req.headers.get("authorization") {
        let t = a
            .strip_prefix("Bearer ")
            .or_else(|| a.strip_prefix("bearer "))
            .unwrap_or("")
            .trim();
        return Presented::Bearer(t);
    }
    match session_cookie(state, req) {
        Some(c) => Presented::Cookie(c),
        None => Presented::None,
    }
}

fn unauthorized(detail: &str) -> Problem {
    problem(401, "unauthorized", detail.to_string())
}

/// Authenticates and authorizes a request against the route gate.
pub fn check(state: &State, req: &Request, segs: &[&str]) -> Result<Option<Principal>, Response> {
    let Some(inv) = &state.inventory else {
        return Ok(None);
    };
    let g = gate(&req.method, segs);
    let client = client_addr(state, req);
    let refuse = |actor: &Principal, p: Problem| -> Response {
        let identity = match actor.via {
            Via::Session => format!("user:{}", actor.user_id),
            Via::Token(id) => format!("user:{}:token:{id}", actor.user_id),
        };
        let resource = rsim_contract::registry::policy::route(&req.method, segs)
            .map(|r| format!("{} {} ({})", r.method, r.path, r.operation))
            .unwrap_or_else(|| "unmapped".to_string());
        // The details here are fixed policy messages and required scopes.
        // Persist the template, never the substituted resource or query.
        if inv
            .run(
                inv.db()
                    .refused(Some(&identity), &resource, &client, &p.detail),
            )
            .is_err()
        {
            return problem(503, "unavailable", "audit unavailable".into()).response();
        }
        p.response()
    };
    let user = match presented(state, req) {
        Presented::None => None,
        Presented::Bearer(t) => {
            if !t.starts_with(TOKEN_PREFIX) {
                return Err(unauthorized("the bearer token is not an rsim API token").response());
            }
            match inv.run(inv.db().api_token(&secret_hash(t))) {
                Ok(Some(p)) => Some(p),
                Ok(None) => {
                    return Err(
                        unauthorized("the API token is not known, revoked or expired").response(),
                    );
                }
                Err(e) => return Err(from_error(e).response()),
            }
        }
        Presented::Cookie(c) => match inv.run(inv.db().session(&secret_hash(c))) {
            Ok(p) => p,
            Err(e) => return Err(from_error(e).response()),
        },
    };
    if let Some(u) = &user {
        let key = match u.via {
            Via::Session => format!("s{}", u.user_id),
            Via::Token(id) => format!("t{id}"),
        };
        if let Some(wait) = state.rate.take(&key) {
            let mut r = problem(
                429,
                "too_many_requests",
                format!("too many requests, wait {wait} s"),
            )
            .response();
            r.headers.push(("retry-after".into(), wait.to_string()));
            return Err(r);
        }
    }
    if g != Gate::Open
        && let Some(u) = &user
        && u.via == Via::Session
        && !matches!(req.method.as_str(), "GET" | "HEAD")
        && !req.headers.contains_key("origin")
    {
        return Err(refuse(
            u,
            problem(403, "forbidden_origin", "no Origin header".into()),
        ));
    }
    let ok = match (g, &user) {
        (Gate::Open, _) => true,
        (Gate::Deny, Some(_)) => false,
        (_, None) => {
            return Err(unauthorized("sign in, or give an API token").response());
        }
        (Gate::SignedIn, Some(_)) => true,
        (Gate::SessionScope(s), Some(u)) => u.via == Via::Session && u.has(s),
        (Gate::Scope(s), Some(u)) => u.has(s),
        (Gate::AnyScope(list), Some(u)) => list.iter().any(|s| u.has(s)),
    };
    let ok = ok
        && match (
            &user,
            rsim_contract::registry::policy::route(&req.method, segs),
        ) {
            (Some(u), Some(r)) if g != Gate::Open => {
                rsim_contract::registry::policy::operation(r.operation).is_some_and(|policy| {
                    policy.allows(u.via == Via::Session, |scope| u.has(scope))
                })
            }
            _ => true,
        };
    if !ok {
        let Some(actor) = user.as_ref() else {
            return Err(unauthorized("authentication required").response());
        };
        let detail = match (g, &user) {
            (Gate::SessionScope(_), Some(u)) if u.via != Via::Session => {
                "this route needs a browser session, not an API token".to_string()
            }
            (Gate::SessionScope(s), _) | (Gate::Scope(s), _) => {
                format!("this route needs the scope {s}")
            }
            (Gate::AnyScope(list), _) => {
                format!("this route needs one of the scopes {}", list.join(", "))
            }
            _ => "this route is not allowed".to_string(),
        };
        return Err(refuse(actor, problem(403, "forbidden", detail)));
    }
    Ok(user)
}

fn check_known_tables(tables: Option<&[String]>) -> Result<(), Problem> {
    let Some(list) = tables else {
        return Ok(());
    };
    for t in list {
        if !TABLES.iter().any(|def| def.name == t) {
            return Err(problem(
                422,
                "invalid_query",
                format!("{t} is not a known table"),
            ));
        }
    }
    Ok(())
}

/// Current user
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MeOut {
    pub name: String,
    pub auth_source: AuthSource,
    pub tiers: Vec<String>,
    pub scopes: Vec<String>,
    /// Permitted table names, or null for all tables
    pub tables: Option<Vec<String>>,
    /// Sign-in method
    pub via: String,
    /// Maximum API token lifetime in days for federated users
    pub sso_token_max_days: Option<u32>,
}

fn me(p: &Principal, sso_token_max_days: u32) -> MeOut {
    MeOut {
        name: p.name.clone(),
        auth_source: p.auth_source,
        tiers: p.tiers.clone(),
        scopes: p.scopes.clone(),
        tables: p.allowed_tables.clone(),
        via: match p.via {
            Via::Session => "session".into(),
            Via::Token(_) => "token".into(),
        },
        sso_token_max_days: (p.auth_source != AuthSource::Local).then_some(sso_token_max_days),
    }
}

/// Sign-in body
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SignInIn {
    pub name: String,
    pub password: String,
}

/// Setup state
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SetupOut {
    /// Setup open
    pub open: bool,
    /// Sign-in enabled
    pub sign_in: bool,
    /// Local password sign-in enabled
    pub local_enabled: bool,
    /// Enabled SSO providers
    pub sso_providers: Vec<SsoProviderPublic>,
}

/// New API token body
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokenIn {
    pub name: String,
    pub scopes: Vec<String>,
    /// Optional table allowlist
    #[serde(default)]
    pub allowed_tables: Option<Vec<String>>,
    /// Days to expiry
    #[serde(default)]
    pub expires_days: Option<u32>,
}

/// New API token
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NewTokenOut {
    pub token: String,
    pub info: TokenInfo,
}

/// API tokens
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokensOut {
    pub tokens: Vec<TokenInfo>,
}

/// Admin API tokens
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdminTokensOut {
    pub tokens: Vec<AdminTokenInfo>,
}

/// Users
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UsersOut {
    pub users: Vec<User>,
}

/// User body
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UserIn {
    /// Access tier name for a local user
    #[serde(default)]
    pub tier: Option<String>,
    /// Permit the user to create and revoke own API tokens
    #[serde(default)]
    pub manage_own_api_keys: Option<bool>,
    #[serde(default)]
    pub disabled: bool,
    /// Password
    #[serde(default)]
    pub password: Option<String>,
}

/// Access tiers
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TiersOut {
    pub tiers: Vec<AccessTier>,
}

/// Access tier body
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TierIn {
    pub scopes: Vec<String>,
    #[serde(default)]
    pub allowed_tables: Option<Vec<String>>,
    #[serde(default)]
    pub default_own_tokens: bool,
}

/// SSO providers
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SsoProvidersOut {
    pub providers: Vec<SsoProvider>,
}

/// SSO provider body
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SsoProviderPut {
    pub display_name: String,
    pub protocol: SsoProtocol,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub issuer_url: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    /// OIDC client secret
    #[serde(default)]
    #[schemars(extend("writeOnly" = true))]
    pub client_secret: Option<String>,
    /// Clear the stored client secret
    #[serde(default)]
    pub clear_secret: bool,
    #[serde(default)]
    pub oidc_scopes: Option<String>,
    #[serde(default)]
    pub group_claim: Option<String>,
    #[serde(default)]
    pub username_claim: Option<String>,
    #[serde(default)]
    pub ca_file: Option<String>,
    #[serde(default)]
    pub sp_entity_id: Option<String>,
    #[serde(default)]
    pub idp_entity_id: Option<String>,
    #[serde(default)]
    pub idp_sso_url: Option<String>,
    #[serde(default)]
    pub idp_certificates: Vec<String>,
    #[serde(default)]
    pub group_attribute: Option<String>,
    #[serde(default)]
    pub username_attribute: Option<String>,
    #[serde(default)]
    pub want_assertions_signed: Option<bool>,
}

/// Group mappings
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GroupMappingsOut {
    pub mappings: Vec<GroupMapping>,
}

/// Group mapping body
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GroupMappingIn {
    pub provider: String,
    pub external_group: String,
    pub tier: String,
    #[serde(default)]
    pub manage_own_api_keys: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

/// Sign-in and admin routes in a fixed order.
pub const ROUTES: &[ApiRoute] = &[
    ApiRoute {
        method: "post",
        path: "/v1/auth/login",
        id: "signIn",
        summary: "Sign in",
        query: &[],
        body: &[schema::<SignInIn>],
        ok: (200, &[schema::<MeOut>]),
    },
    ApiRoute {
        method: "post",
        path: "/v1/auth/logout",
        id: "signOut",
        summary: "Sign out",
        query: &[],
        body: &[],
        ok: (204, &[]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/auth/me",
        id: "getMe",
        summary: "Current user",
        query: &[],
        body: &[],
        ok: (200, &[schema::<MeOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/auth/setup",
        id: "getSetup",
        summary: "Setup state",
        query: &[],
        body: &[],
        ok: (200, &[schema::<SetupOut>]),
    },
    ApiRoute {
        method: "post",
        path: "/v1/auth/setup",
        id: "setUp",
        summary: "Setup",
        query: &[],
        body: &[schema::<SignInIn>],
        ok: (201, &[schema::<MeOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/auth/tokens",
        id: "listTokens",
        summary: "API tokens",
        query: &[],
        body: &[],
        ok: (200, &[schema::<TokensOut>]),
    },
    ApiRoute {
        method: "post",
        path: "/v1/auth/tokens",
        id: "createToken",
        summary: "New API token",
        query: &[],
        body: &[schema::<TokenIn>],
        ok: (201, &[schema::<NewTokenOut>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/auth/tokens/{id}",
        id: "revokeToken",
        summary: "Revoke API token",
        query: &[],
        body: &[],
        ok: (204, &[]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/admin/users",
        id: "listUsers",
        summary: "Users",
        query: &[],
        body: &[],
        ok: (200, &[schema::<UsersOut>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/admin/users/{name}",
        id: "putUser",
        summary: "Put user",
        query: &[],
        body: &[schema::<UserIn>],
        ok: (200, &[schema::<User>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/admin/users/{name}",
        id: "deleteUser",
        summary: "Delete user",
        query: &[],
        body: &[],
        ok: (204, &[]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/admin/tiers",
        id: "listTiers",
        summary: "Access tiers",
        query: &[],
        body: &[],
        ok: (200, &[schema::<TiersOut>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/admin/tiers/{name}",
        id: "putTier",
        summary: "Put access tier",
        query: &[],
        body: &[schema::<TierIn>],
        ok: (200, &[schema::<AccessTier>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/admin/tiers/{name}",
        id: "deleteTier",
        summary: "Delete access tier",
        query: &[],
        body: &[],
        ok: (204, &[]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/admin/sso/providers",
        id: "listSsoProviders",
        summary: "SSO providers",
        query: &[],
        body: &[],
        ok: (200, &[schema::<SsoProvidersOut>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/admin/sso/providers/{slug}",
        id: "putSsoProvider",
        summary: "Put SSO provider",
        query: &[],
        body: &[schema::<SsoProviderPut>],
        ok: (200, &[schema::<SsoProvider>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/admin/sso/providers/{slug}",
        id: "deleteSsoProvider",
        summary: "Delete SSO provider",
        query: &[],
        body: &[],
        ok: (204, &[]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/admin/groups",
        id: "listGroupMappings",
        summary: "Group mappings",
        query: &[],
        body: &[],
        ok: (200, &[schema::<GroupMappingsOut>]),
    },
    ApiRoute {
        method: "post",
        path: "/v1/admin/groups",
        id: "createGroupMapping",
        summary: "New group mapping",
        query: &[],
        body: &[schema::<GroupMappingIn>],
        ok: (201, &[schema::<GroupMapping>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/admin/groups/{id}",
        id: "putGroupMapping",
        summary: "Put group mapping",
        query: &[],
        body: &[schema::<GroupMappingIn>],
        ok: (200, &[schema::<GroupMapping>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/admin/groups/{id}",
        id: "deleteGroupMapping",
        summary: "Delete group mapping",
        query: &[],
        body: &[],
        ok: (204, &[]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/admin/tokens",
        id: "listAllTokens",
        summary: "All API tokens",
        query: &[],
        body: &[],
        ok: (200, &[schema::<AdminTokensOut>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/admin/tokens/{id}",
        id: "revokeAnyToken",
        summary: "Revoke any API token",
        query: &[],
        body: &[],
        ok: (204, &[]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/admin/settings",
        id: "getAuthSettings",
        summary: "Authentication settings",
        query: &[],
        body: &[],
        ok: (200, &[schema::<AuthSettings>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/admin/settings",
        id: "putAuthSettings",
        summary: "Put authentication settings",
        query: &[],
        body: &[schema::<AuthSettings>],
        ok: (200, &[schema::<AuthSettings>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/admin/events",
        id: "listAuthEvents",
        summary: "Sign-in events",
        query: &[("limit", "Page size"), ("before", "Before id")],
        body: &[],
        ok: (200, &[schema::<AuthEventPage>]),
    },
];

fn no_content() -> Response {
    Response {
        status: 204,
        headers: vec![("cache-control".into(), "no-store".into())],
        body: Vec::new(),
    }
}

fn no_sign_in() -> Problem {
    problem(404, "no_inventory", "no inventory database".into())
}

fn with_status(mut r: Response, status: u16) -> Response {
    r.status = status;
    r
}

/// Handles a request below `/v1/auth`.
pub fn route_auth(
    state: &State,
    req: &Request,
    rest: &[&str],
    user: Option<&Principal>,
) -> Result<Response, Problem> {
    if rest == ["setup"] && req.method == "GET" && state.inventory.is_none() {
        return Ok(json_out(&SetupOut {
            open: false,
            sign_in: false,
            local_enabled: false,
            sso_providers: Vec::new(),
        }));
    }
    let inv = state.inventory.as_ref().ok_or_else(no_sign_in)?;
    let db = inv.db();
    let client = client_addr(state, req);
    let signed = || user.ok_or_else(|| unauthorized("sign in"));
    match rest {
        ["login"] => {
            allow(req, &["POST"])?;
            let settings = inv.run(db.auth_settings()).map_err(from_error)?;
            if !settings.local_enabled {
                return Err(problem(
                    403,
                    "local_disabled",
                    "local sign-in is disabled".into(),
                ));
            }
            let b: SignInIn = body(req)?;
            let attempt = match inv
                .run(db.begin_sign_in(&b.name, &client))
                .map_err(from_error)?
            {
                Attempt::Go(id) => id,
                Attempt::Wait(wait) => {
                    let mut r = problem(
                        429,
                        "too_many_sign_ins",
                        format!("too many failed sign-ins, wait {wait} s"),
                    )
                    .response();
                    r.headers.push(("retry-after".into(), wait.to_string()));
                    return Ok(r);
                }
            };
            let account = if b.password.chars().count() > rsim_inventory::MAX_PASSWORD {
                None
            } else {
                inv.run(db.account(&b.name)).map_err(from_error)?
            };
            let ok = match &account {
                Some(a) => verify_password(&b.password, &a.password_hash) && !a.disabled,
                None if b.password.chars().count() <= rsim_inventory::MAX_PASSWORD => {
                    verify_nothing(&b.password);
                    false
                }
                None => false,
            };
            let Some(a) = account.filter(|_| ok) else {
                inv.run(db.sign_in_failed(&b.name, &client))
                    .map_err(from_error)?;
                return Err(problem(
                    401,
                    "sign_in_failed",
                    "wrong user name or password".into(),
                ));
            };
            let (session, hash) = new_secret("").map_err(from_error)?;
            inv.run(db.finish_login(&a, &b.name, &hash, &client, attempt))
                .map_err(|_| unauthorized("sign-in failed"))?;
            let principal = inv
                .run(db.principal_for_session(a.user_id))
                .map_err(from_error)?
                .ok_or_else(|| {
                    problem(401, "sign_in_failed", "user has no active access".into())
                })?;
            let mut r = json_out(&me(&principal, settings.sso_token_max_days));
            r.headers
                .push(set_cookie(state, req, &session, SESSION_MAX_SECONDS));
            Ok(r)
        }
        ["logout"] => {
            allow(req, &["POST"])?;
            if let Some(c) = session_cookie(state, req) {
                inv.run(db.end_session(&secret_hash(c), &client))
                    .map_err(from_error)?;
            }
            let mut r = no_content();
            r.headers.push(set_cookie(state, req, "", 0));
            Ok(r)
        }
        ["me"] => {
            allow(req, &["GET"])?;
            let u = signed()?;
            let settings = inv.run(db.auth_settings()).map_err(from_error)?;
            Ok(json_out(&me(u, settings.sso_token_max_days)))
        }
        ["setup"] => {
            allow(req, &["GET", "POST"])?;
            if req.method == "GET" {
                let open = inv.run(db.setup_open()).map_err(from_error)?;
                let settings = inv.run(db.auth_settings()).map_err(from_error)?;
                let sso_providers = inv
                    .run(db.enabled_sso_providers_public())
                    .map_err(from_error)?;
                return Ok(json_out(&SetupOut {
                    open,
                    sign_in: true,
                    local_enabled: settings.local_enabled,
                    sso_providers,
                }));
            }
            let b: SignInIn = body(req)?;
            if !inv.run(db.setup_open()).map_err(from_error)? {
                return Err(problem(409, "conflict", "a user exists".into()));
            }
            let hash = hash_password(&b.password).map_err(from_error)?;
            let (session, session_hash) = new_secret("").map_err(from_error)?;
            let p = inv
                .run(db.setup(&b.name, &hash, &session_hash, &client))
                .map_err(from_error)?;
            let settings = inv.run(db.auth_settings()).map_err(from_error)?;
            let mut r = with_status(json_out(&me(&p, settings.sso_token_max_days)), 201);
            r.headers
                .push(set_cookie(state, req, &session, SESSION_MAX_SECONDS));
            Ok(r)
        }
        ["tokens"] => {
            allow(req, &["GET", "POST"])?;
            let u = signed()?;
            if req.method == "GET" {
                let tokens = inv.run(db.tokens(u.user_id)).map_err(from_error)?;
                return Ok(json_out(&TokensOut { tokens }));
            }
            let b: TokenIn = body(req)?;
            check_known_tables(b.allowed_tables.as_deref())?;
            let (token, hash) = new_secret(TOKEN_PREFIX).map_err(from_error)?;
            let Presented::Cookie(cookie) = presented(state, req) else {
                return Err(unauthorized("interactive sign-in required"));
            };
            let tables = b
                .allowed_tables
                .or_else(|| u.allowed_tables.clone())
                .unwrap_or_else(|| TABLES.iter().map(|t| t.name.to_string()).collect());
            let info = inv
                .run(db.create_session_token(
                    u,
                    &CreateTokenInput {
                        name: &b.name,
                        scopes: &b.scopes,
                        allowed_tables: Some(&tables),
                        expires_days: b.expires_days,
                        token_hash: &hash,
                    },
                    &secret_hash(cookie),
                ))
                .map_err(from_error)?;
            Ok(with_status(json_out(&NewTokenOut { token, info }), 201))
        }
        ["tokens", id] => {
            allow(req, &["DELETE"])?;
            let u = signed()?;
            let id: i64 = id
                .parse()
                .map_err(|_| problem(404, "not_found", format!("{id} is not a token id")))?;
            inv.run(db.revoke_token(u, id)).map_err(from_error)?;
            Ok(no_content())
        }
        ["sso", sso_rest @ ..] => crate::sso::route_sso(state, req, sso_rest),
        _ => Err(problem(
            404,
            "not_found",
            format!("{} is not a resource", req.path),
        )),
    }
}

/// Handles a request below `/v1/admin`.
pub fn route_admin(
    state: &State,
    req: &Request,
    rest: &[&str],
    user: Option<&Principal>,
) -> Result<Response, Problem> {
    let inv = state.inventory.as_ref().ok_or_else(no_sign_in)?;
    let db = inv.db();
    let actor = user.map_or("rsim-api", |u| u.name.as_str());
    match rest {
        ["users"] => {
            allow(req, &["GET"])?;
            let users = inv.run(db.users()).map_err(from_error)?;
            Ok(json_out(&UsersOut { users }))
        }
        ["users", name] => {
            allow(req, &["PUT", "DELETE"])?;
            if req.method == "DELETE" {
                inv.run(db.delete_user(actor, name)).map_err(from_error)?;
                return Ok(no_content());
            }
            let b: UserIn = body(req)?;
            let hash = b
                .password
                .as_deref()
                .map(hash_password)
                .transpose()
                .map_err(from_error)?;
            let u = inv
                .run(db.put_user(
                    actor,
                    name,
                    &PutUserInput {
                        tier: b.tier.as_deref(),
                        manage_own_api_keys: b.manage_own_api_keys,
                        disabled: b.disabled,
                        password_hash: hash.as_deref(),
                    },
                ))
                .map_err(from_error)?;
            Ok(json_out(&u))
        }
        ["tiers"] => {
            allow(req, &["GET"])?;
            let tiers = inv.run(db.tiers()).map_err(from_error)?;
            Ok(json_out(&TiersOut { tiers }))
        }
        ["tiers", name] => {
            allow(req, &["PUT", "DELETE"])?;
            if req.method == "DELETE" {
                inv.run(db.delete_tier(actor, name)).map_err(from_error)?;
                return Ok(no_content());
            }
            let b: TierIn = body(req)?;
            check_known_tables(b.allowed_tables.as_deref())?;
            let tier = inv
                .run(db.put_tier(
                    actor,
                    name,
                    &PutTierInput {
                        scopes: &b.scopes,
                        allowed_tables: b.allowed_tables.as_deref(),
                        default_own_tokens: b.default_own_tokens,
                    },
                ))
                .map_err(from_error)?;
            Ok(json_out(&tier))
        }
        ["sso", "providers"] => {
            allow(req, &["GET"])?;
            let providers = inv.run(db.sso_providers()).map_err(from_error)?;
            Ok(json_out(&SsoProvidersOut { providers }))
        }
        ["sso", "providers", slug] => {
            allow(req, &["PUT", "DELETE"])?;
            if req.method == "DELETE" {
                inv.run(db.delete_sso_provider(actor, slug))
                    .map_err(from_error)?;
                return Ok(no_content());
            }
            let b: SsoProviderPut = body(req)?;
            let sealed = match b.client_secret.as_deref().filter(|s| !s.is_empty()) {
                Some(secret) => {
                    let key = inv.secret_key().ok_or_else(|| {
                        problem(
                            503,
                            "no_secret_key",
                            "RSIM_SECRET_KEY is not configured".into(),
                        )
                    })?;
                    Some(
                        key.seal_sso(slug, secret)
                            .map_err(|e| problem(422, "invalid_secret", e))?,
                    )
                }
                None => None,
            };
            let input = SsoProviderInput {
                display_name: b.display_name,
                protocol: b.protocol,
                enabled: b.enabled,
                issuer_url: b.issuer_url,
                client_id: b.client_id,
                sealed,
                clear_secret: b.clear_secret,
                oidc_scopes: b.oidc_scopes,
                group_claim: b.group_claim,
                username_claim: b.username_claim,
                ca_file: b.ca_file,
                sp_entity_id: b.sp_entity_id,
                idp_entity_id: b.idp_entity_id,
                idp_sso_url: b.idp_sso_url,
                idp_certificates: b.idp_certificates,
                group_attribute: b.group_attribute,
                username_attribute: b.username_attribute,
                want_assertions_signed: b.want_assertions_signed,
            };
            let prov = inv
                .run(db.put_sso_provider(actor, slug, &input))
                .map_err(from_error)?;
            Ok(json_out(&prov))
        }
        ["groups"] => {
            allow(req, &["GET", "POST"])?;
            if req.method == "GET" {
                let mappings = inv.run(db.group_mappings()).map_err(from_error)?;
                return Ok(json_out(&GroupMappingsOut { mappings }));
            }
            let b: GroupMappingIn = body(req)?;
            let m = inv
                .run(db.create_group_mapping(
                    actor,
                    &GroupMappingInput {
                        provider: &b.provider,
                        external_group: &b.external_group,
                        tier: &b.tier,
                        manage_own_api_keys: b.manage_own_api_keys,
                        enabled: b.enabled,
                    },
                ))
                .map_err(from_error)?;
            Ok(with_status(json_out(&m), 201))
        }
        ["groups", id] => {
            allow(req, &["PUT", "DELETE"])?;
            let id: i64 = id
                .parse()
                .map_err(|_| problem(404, "not_found", format!("{id} is not a mapping id")))?;
            if req.method == "DELETE" {
                inv.run(db.delete_group_mapping(actor, id))
                    .map_err(from_error)?;
                return Ok(no_content());
            }
            let b: GroupMappingIn = body(req)?;
            let m = inv
                .run(db.put_group_mapping(
                    actor,
                    id,
                    &GroupMappingInput {
                        provider: &b.provider,
                        external_group: &b.external_group,
                        tier: &b.tier,
                        manage_own_api_keys: b.manage_own_api_keys,
                        enabled: b.enabled,
                    },
                ))
                .map_err(from_error)?;
            Ok(json_out(&m))
        }
        ["tokens"] => {
            allow(req, &["GET"])?;
            let tokens = inv.run(db.all_tokens()).map_err(from_error)?;
            Ok(json_out(&AdminTokensOut { tokens }))
        }
        ["tokens", id] => {
            allow(req, &["DELETE"])?;
            let id: i64 = id
                .parse()
                .map_err(|_| problem(404, "not_found", format!("{id} is not a token id")))?;
            inv.run(db.admin_revoke_token(actor, id))
                .map_err(from_error)?;
            Ok(no_content())
        }
        ["settings"] => {
            allow(req, &["GET", "PUT"])?;
            if req.method == "GET" {
                let s = inv.run(db.auth_settings()).map_err(from_error)?;
                return Ok(json_out(&s));
            }
            let b: AuthSettings = body(req)?;
            let s = inv
                .run(db.put_auth_settings(actor, &b))
                .map_err(from_error)?;
            Ok(json_out(&s))
        }
        ["events"] => {
            allow(req, &["GET"])?;
            let p: BTreeMap<&str, &str> = req
                .query
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let bad = |n: &str| problem(422, "invalid_filter", format!("{n} is not a number"));
            let limit = match p.get("limit") {
                Some(v) => v.parse().map_err(|_| bad("limit"))?,
                None => 100,
            };
            let before = match p.get("before") {
                Some(v) => Some(v.parse().map_err(|_| bad("before"))?),
                None => None,
            };
            let page = inv.run(db.auth_events(limit, before)).map_err(from_error)?;
            Ok(json_out(&page))
        }
        _ => Err(problem(
            404,
            "not_found",
            format!("{} is not a resource", req.path),
        )),
    }
}

/// Container platform probes.
pub fn probe(state: &State, req: &Request, ready: bool) -> Result<Response, Problem> {
    allow(req, &["GET"])?;
    if ready && let Some(inv) = &state.inventory {
        inv.run(inv.db().setup_open()).map_err(from_error)?;
    }
    Ok(Response {
        status: 200,
        headers: vec![
            ("content-type".into(), "text/plain".into()),
            ("cache-control".into(), "no-store".into()),
        ],
        body: b"ok\n".to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes() {
        let p = Prefix::parse("10.42.0.0/16").unwrap();
        assert!(p.contains("10.42.3.4".parse().unwrap()));
        assert!(!p.contains("10.43.0.1".parse().unwrap()));
        assert!(p.contains("::ffff:10.42.0.9".parse().unwrap()));
        let one = Prefix::parse("192.0.2.1").unwrap();
        assert_eq!(one.len, 32);
        assert!(Prefix::parse("10.0.0.0/33").is_none());
        let v6 = Prefix::parse("fd00::/8").unwrap();
        assert!(v6.contains("fd12::1".parse().unwrap()));
    }

    #[test]
    fn gates() {
        assert_eq!(gate("GET", &[]), Gate::Open);
        assert_eq!(gate("POST", &["v1", "auth", "login"]), Gate::Open);
        assert_eq!(
            gate("GET", &["v1", "auth", "sso", "corp", "login"]),
            Gate::Open
        );
        assert_eq!(gate("GET", &["v1", "auth", "me"]), Gate::SignedIn);
        assert_eq!(
            gate("POST", &["v1", "auth", "tokens"]),
            Gate::SessionScope(SCOPE_TOKENS_OWN)
        );
        assert_eq!(
            gate("GET", &["v1", "admin", "users"]),
            Gate::Scope(SCOPE_ADMIN)
        );
        assert_eq!(
            gate("GET", &["v1", "admin", "tiers"]),
            Gate::Scope(SCOPE_ADMIN)
        );
        assert_eq!(
            gate("put", &["v1", "inventory", "groups", "{name}"]),
            Gate::Scope(SCOPE_INVENTORY_WRITE)
        );
        assert_eq!(
            gate(
                "POST",
                &["v1", "inventory", "devices", "{device}", "collect"]
            ),
            Gate::Scope(SCOPE_INVENTORY_COLLECT)
        );
        assert_eq!(
            gate(
                "POST",
                &["v1", "inventory", "devices", "{device}", "replace-pin"]
            ),
            Gate::Scope(SCOPE_INVENTORY_PINS)
        );
        assert_eq!(
            gate("GET", &["v1", "inventory"]),
            Gate::Scope(SCOPE_INVENTORY_READ)
        );
        assert_eq!(gate("POST", &["mcp"]), Gate::Scope(SCOPE_MCP));
        assert_eq!(
            gate("GET", &["v1", "scenarios"]),
            Gate::Scope(SCOPE_WHATIF_READ)
        );
        assert_eq!(
            gate("GET", &["v1", "scenarios", "{scenario}"]),
            Gate::Scope(SCOPE_WHATIF_READ)
        );
        assert_eq!(
            gate("GET", &["v1", "twins", "{twin}", "topology"]),
            Gate::Scope(SCOPE_TWIN_TOPOLOGY)
        );
        assert_eq!(
            gate(
                "GET",
                &["v1", "twins", "{twin}", "tables", "{table}", "export"]
            ),
            Gate::Scope(SCOPE_TWIN_EXPORT)
        );
        assert_eq!(
            gate(
                "GET",
                &["v1", "twins", "{twin}", "tables", "{table}", "rows"]
            ),
            Gate::Scope(SCOPE_TWIN_TABLES)
        );
        assert_eq!(
            gate("GET", &["v1", "twins", "{twin}", "sources"]),
            Gate::Scope(SCOPE_TWIN_SOURCES)
        );
        assert_eq!(
            gate("GET", &["v1", "twins", "{twin}", "coverage"]),
            Gate::Scope(SCOPE_TWIN_COVERAGE)
        );
        assert_eq!(
            gate("GET", &["v1", "twins", "{twin}", "claims", "{claim}"]),
            Gate::Scope(SCOPE_TWIN_CLAIMS)
        );
        assert_eq!(
            gate("POST", &["v1", "twins", "{twin}", "blast-radius"]),
            Gate::Scope(SCOPE_WHATIF_READ)
        );
        assert_eq!(
            gate("POST", &["v1", "twins", "{twin}", "batch"]),
            Gate::SignedIn
        );
        for r in crate::scenarios::ROUTES
            .iter()
            .filter(|r| r.method != "get")
        {
            assert_eq!(gate_of(r), Gate::Scope(SCOPE_WHATIF_WRITE), "{}", r.id);
        }
        assert_eq!(crate::scenarios::ROUTES.len(), 12);
        for r in crate::drafts::ROUTES {
            let want = if r.id == "promoteDraft" {
                SCOPE_WHATIF_WRITE
            } else {
                SCOPE_WHATIF_READ
            };
            assert_eq!(gate_of(r), Gate::Scope(want), "{}", r.id);
        }
        for method in ["PUT", "DELETE"] {
            assert_eq!(
                gate(method, &["v1", "suites", "{suite}"]),
                Gate::Scope(SCOPE_WHATIF_WRITE)
            );
        }
        assert_eq!(
            gate("GET", &["v1", "suites"]),
            Gate::Scope(SCOPE_TWIN_CLAIMS)
        );
        assert_eq!(crate::github::ROUTES.len(), 5);
        let want = |id: &str| match id {
            "listGithubSources" => Gate::AnyScope(&[SCOPE_ADMIN, SCOPE_WHATIF_READ]),
            "syncGithubSource" => Gate::AnyScope(&[SCOPE_ADMIN, SCOPE_WHATIF_WRITE]),
            "githubWebhook" => Gate::Open,
            _ => Gate::Scope(SCOPE_ADMIN),
        };
        for r in crate::github::ROUTES {
            assert_eq!(gate_of(r), want(r.id), "{}", r.id);
        }
    }

    #[test]
    fn the_config_routes_need_the_scope_of_the_config_text() {
        for rest in [&["config"][..], &["config", "sections"][..]] {
            let segs = [&["v1", "twins", "{twin}"][..], rest].concat();
            assert_eq!(gate("GET", &segs), Gate::Scope(SCOPE_TWIN_CONFIG));
        }
    }
}
