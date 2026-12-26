//! Users, access tiers, SSO providers, group mappings, sessions, API tokens,
//! authentication settings and sign-in events.
//! The database gives each time, so expiry needs no clock of the caller.
//! A local password is stored as its Argon2id hash, and a session token or
//! API token as its SHA-256 hash.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio_postgres::GenericClient;

use super::{Db, Error, Result, check_schema};
use crate::secret::Sealed;

/// Run path and set queries and inspect steps.
pub const SCOPE_TWIN_QUERY: &str = "rsim.twin.query";
/// Read topology graphs.
pub const SCOPE_TWIN_TOPOLOGY: &str = "rsim.twin.topology";
/// Read structured twin tables and search across them.
pub const SCOPE_TWIN_TABLES: &str = "rsim.twin.tables";
/// Export twin table rows.
pub const SCOPE_TWIN_EXPORT: &str = "rsim.twin.export";
/// Read collected device source lines.
pub const SCOPE_TWIN_SOURCES: &str = "rsim.twin.sources";
/// Read the full masked text of a collected config section.
pub const SCOPE_TWIN_CONFIG: &str = "rsim.twin.config";
/// Read twin parsing coverage reports.
pub const SCOPE_TWIN_COVERAGE: &str = "rsim.twin.coverage";
/// Run guardrail claims and suites.
pub const SCOPE_TWIN_CLAIMS: &str = "rsim.twin.claims";
/// Read what-if scenarios, diffs, impact reports, blast radius and sweeps.
pub const SCOPE_WHATIF_READ: &str = "rsim.whatif.read";
/// Create, edit, clone, rebase and delete what-if scenarios and layers.
pub const SCOPE_WHATIF_WRITE: &str = "rsim.whatif.write";
/// Read inventory groups, devices, credentials and settings.
pub const SCOPE_INVENTORY_READ: &str = "rsim.inventory.read";
/// Trigger manual inventory collection.
pub const SCOPE_INVENTORY_COLLECT: &str = "rsim.inventory.collect";
/// Request the replacement of the SSH host key pin of a device.
pub const SCOPE_INVENTORY_PINS: &str = "rsim.inventory.pins";
/// Create, edit and delete inventory records.
pub const SCOPE_INVENTORY_WRITE: &str = "rsim.inventory.write";
/// Call the MCP server endpoint.
pub const SCOPE_MCP: &str = "rsim.mcp";
/// Create, list and revoke own API tokens from a browser session.
pub const SCOPE_TOKENS_OWN: &str = "rsim.tokens.own";
/// Manage users, access tiers, SSO providers, group mappings, tokens and settings.
pub const SCOPE_ADMIN: &str = "rsim.admin";

/// All atomic scopes in canonical order.
pub const SCOPES: [&str; 17] = [
    SCOPE_TWIN_QUERY,
    SCOPE_TWIN_TOPOLOGY,
    SCOPE_TWIN_TABLES,
    SCOPE_TWIN_EXPORT,
    SCOPE_TWIN_SOURCES,
    SCOPE_TWIN_CONFIG,
    SCOPE_TWIN_COVERAGE,
    SCOPE_TWIN_CLAIMS,
    SCOPE_WHATIF_READ,
    SCOPE_WHATIF_WRITE,
    SCOPE_INVENTORY_READ,
    SCOPE_INVENTORY_COLLECT,
    SCOPE_INVENTORY_PINS,
    SCOPE_INVENTORY_WRITE,
    SCOPE_MCP,
    SCOPE_TOKENS_OWN,
    SCOPE_ADMIN,
];

/// Scopes eligible for delegation. Token management and unmasking need a session.
pub const TOKEN_SCOPES: [&str; 15] = [
    SCOPE_TWIN_QUERY,
    SCOPE_TWIN_TOPOLOGY,
    SCOPE_TWIN_TABLES,
    SCOPE_TWIN_EXPORT,
    SCOPE_TWIN_SOURCES,
    SCOPE_TWIN_COVERAGE,
    SCOPE_TWIN_CLAIMS,
    SCOPE_WHATIF_READ,
    SCOPE_WHATIF_WRITE,
    SCOPE_INVENTORY_READ,
    SCOPE_INVENTORY_COLLECT,
    SCOPE_INVENTORY_PINS,
    SCOPE_INVENTORY_WRITE,
    SCOPE_MCP,
    SCOPE_ADMIN,
];

/// Built-in tier names.
pub const TIER_ADMIN: &str = "admin";
pub const TIER_SUPERUSER: &str = "superuser";
pub const TIER_CHANGE_ASSESSOR: &str = "change-assessor";
pub const TIER_SRE: &str = "sre";
pub const TIER_READ_ALL: &str = "read-all";
pub const TIER_MCP_ACCESS: &str = "mcp-access";

/// All built-in tier names in display order.
pub const BUILT_IN_TIERS: [&str; 6] = [
    TIER_ADMIN,
    TIER_SUPERUSER,
    TIER_CHANGE_ASSESSOR,
    TIER_SRE,
    TIER_READ_ALL,
    TIER_MCP_ACCESS,
];

/// Default maximum lifetime in days for API tokens created by federated users.
pub const DEFAULT_SSO_TOKEN_MAX_DAYS: u32 = 90;
/// A session stops this long after its last use.
pub const SESSION_IDLE: &str = "12 hours";
/// A session stops this long after the sign-in.
pub const SESSION_MAX: &str = "7 days";
/// The lifetime of the session cookie in seconds.
pub const SESSION_MAX_SECONDS: u64 = 7 * 24 * 3600;
/// Failed sign-ins of one client address that the window accepts.
pub const SIGN_IN_FAILURES: i64 = 5;
/// Failed sign-ins of one user name from all client addresses that the window accepts.
pub const SIGN_IN_NAME_FAILURES: i64 = SIGN_IN_FAILURES;
/// The window of failed sign-ins.
pub const SIGN_IN_WINDOW: &str = "15 minutes";
/// Shortest password length.
pub const MIN_PASSWORD: usize = 12;
/// Longest password length.
pub const MAX_PASSWORD: usize = 1024;
/// Prefix of an API token.
pub const TOKEN_PREFIX: &str = "rsim_";

/// Identity source of a user account.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum AuthSource {
    /// Local password account.
    Local,
    /// OpenID Connect account.
    Oidc,
    /// SAML 2.0 account.
    Saml,
}

impl AuthSource {
    pub fn word(self) -> &'static str {
        match self {
            AuthSource::Local => "local",
            AuthSource::Oidc => "oidc",
            AuthSource::Saml => "saml",
        }
    }

    pub fn parse(s: &str) -> Option<AuthSource> {
        match s {
            "local" => Some(AuthSource::Local),
            "oidc" => Some(AuthSource::Oidc),
            "saml" => Some(AuthSource::Saml),
            _ => None,
        }
    }
}

/// Protocol of an SSO identity provider.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum SsoProtocol {
    /// OpenID Connect.
    Oidc,
    /// SAML 2.0.
    Saml,
}

impl SsoProtocol {
    pub fn word(self) -> &'static str {
        match self {
            SsoProtocol::Oidc => "oidc",
            SsoProtocol::Saml => "saml",
        }
    }

    pub fn parse(s: &str) -> Option<SsoProtocol> {
        match s {
            "oidc" => Some(SsoProtocol::Oidc),
            "saml" => Some(SsoProtocol::Saml),
            _ => None,
        }
    }

    pub fn auth_source(self) -> AuthSource {
        match self {
            SsoProtocol::Oidc => AuthSource::Oidc,
            SsoProtocol::Saml => AuthSource::Saml,
        }
    }
}

/// How a request proved its user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    /// The session cookie of a browser.
    Session,
    /// An API token with its id.
    Token(i64),
}

/// Authenticated user of a request with effective scopes and table allowlist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    pub user_id: i64,
    pub name: String,
    pub auth_source: AuthSource,
    pub tiers: Vec<String>,
    pub scopes: Vec<String>,
    /// `None` permits all tables when table scope is held; `Some(list)` restricts to those tables.
    pub allowed_tables: Option<Vec<String>>,
    pub via: Via,
}

impl Principal {
    pub fn has(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    pub fn allows_table(&self, table: &str) -> bool {
        match &self.allowed_tables {
            None => true,
            Some(list) => list.iter().any(|t| t == table),
        }
    }
}

/// Access tier
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AccessTier {
    pub name: String,
    pub built_in: bool,
    pub scopes: Vec<String>,
    pub allowed_tables: Option<Vec<String>>,
    pub default_own_tokens: bool,
    pub created_at: String,
}

/// SSO provider configuration (admin view, without secret plaintext).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SsoProvider {
    pub slug: String,
    pub display_name: String,
    pub protocol: SsoProtocol,
    pub enabled: bool,
    pub issuer_url: Option<String>,
    pub client_id: Option<String>,
    pub has_secret: bool,
    pub secret_revision: i64,
    pub oidc_scopes: String,
    pub group_claim: String,
    pub username_claim: String,
    pub ca_file: Option<String>,
    pub sp_entity_id: Option<String>,
    pub idp_entity_id: Option<String>,
    pub idp_sso_url: Option<String>,
    pub idp_certificates: Vec<String>,
    pub group_attribute: String,
    pub username_attribute: String,
    pub want_assertions_signed: bool,
    pub created_at: String,
}

/// Internal SSO provider record including sealed secret bytes for runtime flows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsoProviderRecord {
    pub id: i64,
    pub provider: SsoProvider,
    pub sealed: Option<Sealed>,
}

/// Public SSO provider entry for the sign-in screen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SsoProviderPublic {
    pub slug: String,
    pub display_name: String,
    pub protocol: SsoProtocol,
}

/// Input to create or update an SSO provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsoProviderInput {
    pub display_name: String,
    pub protocol: SsoProtocol,
    pub enabled: bool,
    pub issuer_url: Option<String>,
    pub client_id: Option<String>,
    pub sealed: Option<Sealed>,
    pub clear_secret: bool,
    pub oidc_scopes: Option<String>,
    pub group_claim: Option<String>,
    pub username_claim: Option<String>,
    pub ca_file: Option<String>,
    pub sp_entity_id: Option<String>,
    pub idp_entity_id: Option<String>,
    pub idp_sso_url: Option<String>,
    pub idp_certificates: Vec<String>,
    pub group_attribute: Option<String>,
    pub username_attribute: Option<String>,
    pub want_assertions_signed: Option<bool>,
}

/// Group mapping from an IdP group to an access tier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GroupMapping {
    pub id: i64,
    pub provider: String,
    pub external_group: String,
    pub tier: String,
    pub manage_own_api_keys: bool,
    pub enabled: bool,
    pub created_at: String,
}

/// Input to create or update a group mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMappingInput<'a> {
    pub provider: &'a str,
    pub external_group: &'a str,
    pub tier: &'a str,
    pub manage_own_api_keys: bool,
    pub enabled: bool,
}

/// Authentication settings
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuthSettings {
    pub local_enabled: bool,
    pub sso_token_max_days: u32,
}

/// User
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct User {
    pub name: String,
    pub auth_source: AuthSource,
    pub provider: Option<String>,
    pub tier: Option<String>,
    pub tiers: Vec<String>,
    pub manage_own_api_keys: bool,
    pub disabled: bool,
    pub created_at: String,
}

/// Input to create or update a user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutUserInput<'a> {
    pub tier: Option<&'a str>,
    pub manage_own_api_keys: Option<bool>,
    pub disabled: bool,
    pub password_hash: Option<&'a str>,
}

/// Input to create or update a custom access tier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutTierInput<'a> {
    pub scopes: &'a [String],
    pub allowed_tables: Option<&'a [String]>,
    pub default_own_tokens: bool,
}

/// API token
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokenInfo {
    pub id: i64,
    pub name: String,
    pub scopes: Vec<String>,
    pub allowed_tables: Option<Vec<String>>,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub revoked: bool,
}

/// API token with owner metadata for admin views.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdminTokenInfo {
    pub id: i64,
    pub user: String,
    pub auth_source: AuthSource,
    pub name: String,
    pub scopes: Vec<String>,
    pub allowed_tables: Option<Vec<String>>,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub revoked: bool,
}

/// Input to create an API token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateTokenInput<'a> {
    pub name: &'a str,
    pub scopes: &'a [String],
    pub allowed_tables: Option<&'a [String]>,
    pub expires_days: Option<u32>,
    pub token_hash: &'a [u8],
}

/// Sign-in event
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuthEvent {
    pub id: i64,
    pub at: String,
    pub event: String,
    pub actor: Option<String>,
    pub subject: Option<String>,
    pub client: Option<String>,
    pub detail: Option<String>,
}

/// Sign-in event page
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuthEventPage {
    pub events: Vec<AuthEvent>,
    pub next_before: Option<i64>,
}

/// Local password account for sign-in verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub user_id: i64,
    pub password_hash: String,
    pub disabled: bool,
}

/// Input for federated sign-in resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FederatedSignInInput<'a> {
    pub provider_slug: &'a str,
    pub external_subject: &'a str,
    pub preferred_name: &'a str,
    pub groups: &'a [String],
    pub session_hash: &'a [u8],
    pub client_addr: &'a str,
}

/// Outcome of a federated sign-in attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FederatedSignIn {
    Allowed(Principal),
    GroupNotAllowed,
    UserDisabled,
    ProviderDisabled,
}

/// A secret of 32 random bytes as 64 hex digits after a prefix, and its SHA-256 hash.
pub fn new_secret(prefix: &str) -> Result<(String, Vec<u8>)> {
    let mut b = [0u8; 32];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| Error::Database("no random bytes".into()))?;
    let mut text = String::with_capacity(prefix.len() + 64);
    text.push_str(prefix);
    for x in b {
        text.push_str(&format!("{x:02x}"));
    }
    let hash = secret_hash(&text);
    Ok((text, hash))
}

/// The SHA-256 hash of a session token or an API token.
pub fn secret_hash(text: &str) -> Vec<u8> {
    digest(&SHA256, text.as_bytes()).as_ref().to_vec()
}

/// Password rules: 12 to 1024 characters.
pub fn check_password(password: &str) -> Result<()> {
    let n = password.chars().count();
    if n < MIN_PASSWORD {
        return Err(Error::Invalid(format!(
            "password of {n} characters, minimum {MIN_PASSWORD}"
        )));
    }
    if n > MAX_PASSWORD {
        return Err(Error::Invalid(format!(
            "the password has more than {MAX_PASSWORD} characters"
        )));
    }
    Ok(())
}

/// Argon2id hash of a password with a random salt, after [`check_password`].
pub fn hash_password(password: &str) -> Result<String> {
    check_password(password)?;
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| Error::Invalid(format!("the password hash: {e}")))
}

/// True if the password matches the hash.
pub fn verify_password(password: &str, hash: &str) -> bool {
    Argon2::default()
        .verify_password(password.as_bytes(), hash)
        .is_ok()
}

/// Spends the time of one password check for an unknown user name so timing
/// does not reveal whether the user exists.
pub fn verify_nothing(password: &str) {
    static DUMMY: OnceLock<Option<String>> = OnceLock::new();
    let dummy = || {
        let (text, _) = new_secret("").ok()?;
        hash_password(&text).ok()
    };
    if let Some(h) = DUMMY.get_or_init(dummy) {
        let _ = verify_password(password, h);
    }
}

/// True for a valid user name: a lower-case letter or digit, then up to 63
/// lower-case letters, digits, `.`, `_`, `@` and `-`.
pub fn valid_user_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'@' | b'-')
        })
}

/// True for a valid access tier name: a lower-case letter or digit, then up to
/// 63 lower-case letters, digits, `.`, `_` and `-`.
pub fn valid_tier_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

/// True for a valid SSO provider slug: a lower-case letter or digit, then up
/// to 63 lower-case letters, digits and `-`.
pub fn valid_provider_slug(slug: &str) -> bool {
    let b = slug.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn valid_table_slug(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn check_user_name(name: &str) -> Result<()> {
    if valid_user_name(name) {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "{name:?} is not a user name: lower-case letters, digits, '.', '_', '@' and '-', at most 64"
        )))
    }
}

fn check_tier_name(name: &str) -> Result<()> {
    if valid_tier_name(name) {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "{name:?} is not a tier name: lower-case letters, digits, '.', '_' and '-', at most 64"
        )))
    }
}

fn check_provider_slug(slug: &str) -> Result<()> {
    if valid_provider_slug(slug) {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "{slug:?} is not a provider slug: lower-case letters, digits and '-', at most 64"
        )))
    }
}

fn normalize_scopes(scopes: &[String], allowed: &[&str]) -> Result<Vec<String>> {
    for s in scopes {
        if !allowed.contains(&s.as_str()) {
            return Err(Error::Invalid(format!("{s} is not an allowed scope")));
        }
    }
    let mut out: Vec<String> = scopes.to_vec();
    out.sort_by_key(|s| SCOPES.iter().position(|x| x == s));
    out.dedup();
    Ok(out)
}

fn normalize_tables(tables: Option<&[String]>) -> Result<Option<Vec<String>>> {
    let Some(list) = tables else {
        return Ok(None);
    };
    let mut out = BTreeSet::new();
    for t in list {
        if !valid_table_slug(t) {
            return Err(Error::Invalid(format!("{t:?} is not a table name")));
        }
        out.insert(t.clone());
    }
    Ok(Some(out.into_iter().collect()))
}

fn sanitize_federated_name(raw: &str) -> String {
    let mut s = String::new();
    for ch in raw.trim().chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '@' | '-') {
            s.push(c);
        } else if !s.is_empty() && !s.ends_with('-') {
            s.push('-');
        }
        if s.len() >= 56 {
            break;
        }
    }
    while s.starts_with(|c: char| !c.is_ascii_lowercase() && !c.is_ascii_digit()) {
        s.remove(0);
    }
    while s.ends_with('-') {
        s.pop();
    }
    if s.is_empty() { "user".to_string() } else { s }
}

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

fn time(col: &str) -> String {
    format!("to_char({col} AT TIME ZONE 'UTC', {TIME})")
}

fn auth_source_of(s: &str) -> Result<AuthSource> {
    AuthSource::parse(s).ok_or_else(|| Error::Database(format!("the auth source {s} is not known")))
}

fn protocol_of(s: &str) -> Result<SsoProtocol> {
    SsoProtocol::parse(s).ok_or_else(|| Error::Database(format!("the protocol {s} is not known")))
}

#[derive(Clone)]
struct TierGrant {
    name: String,
    scopes: Vec<String>,
    allowed_tables: Option<Vec<String>>,
    default_own_tokens: bool,
}

struct ResolvedAccess {
    tiers: Vec<String>,
    scopes: Vec<String>,
    allowed_tables: Option<Vec<String>>,
}

/// Resolves effective tiers, scopes and table allowlist from one or more tier
/// grants plus an optional `manage_own_api_keys` flag.
fn resolve_access(grants: &[TierGrant], extra_own_tokens: bool) -> ResolvedAccess {
    let mut tiers = BTreeSet::new();
    let mut scope_set = BTreeSet::new();
    let mut own_tokens = extra_own_tokens;
    let mut table_grants = 0usize;
    let mut unrestricted_tables = false;
    let mut tables = BTreeSet::new();

    for g in grants {
        tiers.insert(g.name.clone());
        if g.default_own_tokens {
            own_tokens = true;
        }
        let mut grants_tables = false;
        for s in &g.scopes {
            if s == SCOPE_TWIN_TABLES || s == SCOPE_TWIN_EXPORT {
                grants_tables = true;
            }
            scope_set.insert(s.clone());
        }
        if grants_tables {
            table_grants += 1;
            match &g.allowed_tables {
                None => unrestricted_tables = true,
                Some(list) => {
                    for t in list {
                        tables.insert(t.clone());
                    }
                }
            }
        }
    }
    if own_tokens {
        scope_set.insert(SCOPE_TOKENS_OWN.to_string());
    }

    let scopes = SCOPES
        .iter()
        .filter(|s| scope_set.contains(**s))
        .map(|s| (*s).to_string())
        .collect();
    let allowed_tables = if table_grants == 0 || unrestricted_tables {
        None
    } else {
        Some(tables.into_iter().collect())
    };
    ResolvedAccess {
        tiers: tiers.into_iter().collect(),
        scopes,
        allowed_tables,
    }
}

/// Intersects a user's current effective access with an API token's stored
/// scopes and table allowlist. API tokens never carry `rsim.tokens.own`.
fn intersect_token(
    access: &ResolvedAccess,
    token_scopes: &[String],
    token_tables: Option<&[String]>,
) -> (Vec<String>, Option<Vec<String>>) {
    let scopes: Vec<String> = access
        .scopes
        .iter()
        .filter(|s| TOKEN_SCOPES.contains(&s.as_str()) && token_scopes.iter().any(|x| x == *s))
        .cloned()
        .collect();
    let allowed_tables = match (&access.allowed_tables, token_tables) {
        (None, None) => None,
        (None, Some(tt)) => {
            let mut s: Vec<String> = tt.to_vec();
            s.sort();
            s.dedup();
            Some(s)
        }
        (Some(ut), None) => Some(ut.clone()),
        (Some(ut), Some(tt)) => Some(
            ut.iter()
                .filter(|t| tt.iter().any(|x| x == *t))
                .cloned()
                .collect(),
        ),
    };
    (scopes, allowed_tables)
}

async fn resolve_user_access(
    c: &impl GenericClient,
    auth_source: AuthSource,
    tier_id: Option<i64>,
    provider_id: Option<i64>,
    sso_groups: &[String],
    manage_own_api_keys: bool,
) -> Result<Option<ResolvedAccess>> {
    match auth_source {
        AuthSource::Local => {
            let Some(tid) = tier_id else {
                return Ok(None);
            };
            let row = c
                .query_opt(
                    "SELECT name, scopes, allowed_tables, default_own_tokens
                     FROM access_tiers WHERE id = $1",
                    &[&tid],
                )
                .await?;
            let Some(r) = row else {
                return Ok(None);
            };
            let grant = TierGrant {
                name: r.get(0),
                scopes: r.get(1),
                allowed_tables: r.get(2),
                default_own_tokens: r.get(3),
            };
            Ok(Some(resolve_access(&[grant], manage_own_api_keys)))
        }
        AuthSource::Oidc | AuthSource::Saml => {
            let Some(pid) = provider_id else {
                return Ok(None);
            };
            let rows = c
                .query(
                    "SELECT t.name, t.scopes, t.allowed_tables, t.default_own_tokens, m.manage_own_api_keys
                     FROM group_mappings m
                     JOIN access_tiers t ON t.id = m.tier_id
                     JOIN sso_providers p ON p.id = m.provider_id
                     WHERE m.provider_id = $1 AND m.enabled AND p.enabled
                       AND m.external_group = ANY($2)
                     ORDER BY t.name",
                    &[&pid, &sso_groups],
                )
                .await?;
            if rows.is_empty() {
                return Ok(None);
            }
            let mut grants = Vec::with_capacity(rows.len());
            let mut own = false;
            for r in rows {
                if r.get::<_, bool>(4) {
                    own = true;
                }
                grants.push(TierGrant {
                    name: r.get(0),
                    scopes: r.get(1),
                    allowed_tables: r.get(2),
                    default_own_tokens: r.get(3),
                });
            }
            Ok(Some(resolve_access(&grants, own)))
        }
    }
}

async fn event(
    c: &impl GenericClient,
    event: &str,
    actor: Option<&str>,
    subject: Option<&str>,
    client: Option<&str>,
    detail: Option<&str>,
) -> Result<()> {
    c.execute(
        "INSERT INTO auth_events (event, actor, subject, client, detail)
         VALUES ($1, $2, $3, $4, $5)",
        &[&event, &actor, &subject, &client, &detail],
    )
    .await?;
    Ok(())
}

/// Count of enabled local admins other than `name`.
async fn other_local_admins(c: &impl GenericClient, name: &str) -> Result<i64> {
    Ok(c.query_one(
        "SELECT count(*) FROM users u
         JOIN access_tiers t ON t.id = u.tier_id
         WHERE u.auth_source = 'local' AND t.name = 'admin' AND NOT u.disabled AND u.name <> $1",
        &[&name],
    )
    .await?
    .get(0))
}

async fn tier_id_by_name(c: &impl GenericClient, name: &str) -> Result<i64> {
    c.query_opt("SELECT id FROM access_tiers WHERE name = $1", &[&name])
        .await?
        .map(|r| r.get(0))
        .ok_or_else(|| Error::Invalid(format!("access tier {name} does not exist")))
}

async fn read_auth_settings(c: &impl GenericClient) -> Result<AuthSettings> {
    let row = c
        .query_one(
            "SELECT local_enabled, sso_token_max_days FROM auth_settings WHERE id = 1",
            &[],
        )
        .await?;
    let days: i32 = row.get(1);
    Ok(AuthSettings {
        local_enabled: row.get(0),
        sso_token_max_days: u32::try_from(days).unwrap_or(DEFAULT_SSO_TOKEN_MAX_DAYS),
    })
}

async fn enabled_sso_count(c: &impl GenericClient, excluding_slug: Option<&str>) -> Result<i64> {
    Ok(c.query_one(
        "SELECT count(*) FROM sso_providers WHERE enabled AND ($1::text IS NULL OR slug <> $1)",
        &[&excluding_slug],
    )
    .await?
    .get(0))
}

fn provider_from_row(r: &tokio_postgres::Row) -> Result<(i64, SsoProvider, Option<Sealed>)> {
    let id: i64 = r.get(0);
    let sealed_bytes: Option<Vec<u8>> = r.get(6);
    let key_id: Option<String> = r.get(7);
    let sealed = match (sealed_bytes, key_id) {
        (Some(bytes), Some(key_id)) => Some(Sealed { key_id, bytes }),
        _ => None,
    };
    let provider = SsoProvider {
        slug: r.get(1),
        display_name: r.get(2),
        protocol: protocol_of(r.get(3))?,
        enabled: r.get(4),
        issuer_url: r.get(5),
        client_id: r.get(8),
        has_secret: sealed.is_some(),
        secret_revision: r.get(9),
        oidc_scopes: r.get(10),
        group_claim: r.get(11),
        username_claim: r.get(12),
        ca_file: r.get(13),
        sp_entity_id: r.get(14),
        idp_entity_id: r.get(15),
        idp_sso_url: r.get(16),
        idp_certificates: r.get(17),
        group_attribute: r.get(18),
        username_attribute: r.get(19),
        want_assertions_signed: r.get(20),
        created_at: r.get(21),
    };
    Ok((id, provider, sealed))
}

fn provider_select_cols() -> String {
    format!(
        "id, slug, display_name, protocol, enabled, issuer_url, sealed, secret_key_id,
         client_id, secret_revision, oidc_scopes, group_claim, username_claim, ca_file,
         sp_entity_id, idp_entity_id, idp_sso_url, idp_certificates, group_attribute,
         username_attribute, want_assertions_signed, {}",
        time("created_at")
    )
}

fn validate_provider_input(input: &SsoProviderInput) -> Result<()> {
    let dn = input.display_name.trim();
    if dn.is_empty() || dn.chars().count() > 100 {
        return Err(Error::Invalid(
            "the provider display name has 1 to 100 characters".into(),
        ));
    }
    if input.enabled {
        match input.protocol {
            SsoProtocol::Oidc => {
                let issuer = input.issuer_url.as_deref().unwrap_or("").trim();
                if !(issuer.starts_with("https://") || issuer.starts_with("http://")) {
                    return Err(Error::Invalid(
                        "an enabled OIDC provider requires an http or https issuer URL".into(),
                    ));
                }
                if input.client_id.as_deref().unwrap_or("").trim().is_empty() {
                    return Err(Error::Invalid(
                        "an enabled OIDC provider requires a client ID".into(),
                    ));
                }
            }
            SsoProtocol::Saml => {
                if input
                    .sp_entity_id
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty()
                {
                    return Err(Error::Invalid(
                        "an enabled SAML provider requires an SP entity ID".into(),
                    ));
                }
                if input
                    .idp_entity_id
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty()
                {
                    return Err(Error::Invalid(
                        "an enabled SAML provider requires an IdP entity ID".into(),
                    ));
                }
                let sso = input.idp_sso_url.as_deref().unwrap_or("").trim();
                if !(sso.starts_with("https://") || sso.starts_with("http://")) {
                    return Err(Error::Invalid(
                        "an enabled SAML provider requires an IdP SSO URL".into(),
                    ));
                }
                if input.idp_certificates.is_empty() {
                    return Err(Error::Invalid(
                        "an enabled SAML provider requires at least one IdP certificate".into(),
                    ));
                }
            }
        }
    }
    for cert in &input.idp_certificates {
        let t = cert.trim();
        if !(t.starts_with("-----BEGIN CERTIFICATE-----")
            && t.contains("-----END CERTIFICATE-----"))
        {
            return Err(Error::Invalid(
                "each IdP certificate must be a PEM certificate".into(),
            ));
        }
    }
    Ok(())
}

/// Key of the advisory lock of sign-in attempts.
const SIGN_IN_LOCK: i64 = 0x7273_696d_5f6c_6f67;

/// Start of a sign-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempt {
    /// Limit of the window is reached: seconds to wait.
    Wait(u64),
    /// Attempt is recorded with this id; check the password.
    Go(i64),
}

async fn sign_in_wait(
    c: &impl GenericClient,
    name: &str,
    client_addr: &str,
) -> Result<Option<u64>> {
    let sql = format!(
        "SELECT ceil(extract(epoch FROM (at + interval '{SIGN_IN_WINDOW}' - now())))::bigint
         FROM login_failures
         WHERE ($1::text IS NULL OR name = $1) AND ($2::text IS NULL OR client = $2)
           AND at > now() - interval '{SIGN_IN_WINDOW}'
         ORDER BY at DESC OFFSET $3 LIMIT 1"
    );
    let name = valid_user_name(name).then_some(name);
    let checks: [(Option<&str>, Option<&str>, i64); 2] = [
        (name, None, SIGN_IN_NAME_FAILURES),
        (None, Some(client_addr), SIGN_IN_FAILURES),
    ];
    let mut wait: Option<i64> = None;
    for (n, client, limit) in checks {
        if n.is_none() && client.is_none() {
            continue;
        }
        let row = c.query_opt(&sql, &[&n, &client, &(limit - 1)]).await?;
        if let Some(r) = row {
            let s: i64 = r.get(0);
            wait = Some(wait.map_or(s, |w| w.max(s)));
        }
    }
    Ok(wait.map(|w| w.max(1) as u64))
}

impl Db {
    /// Legacy setup is available only in an empty, unprovisioned schema.
    pub async fn setup_open(&self) -> Result<bool> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        check_schema(&*client).await?;
        let occupied: bool = client
            .query_one(
                "SELECT EXISTS (SELECT FROM users) OR EXISTS (SELECT FROM installation)",
                &[],
            )
            .await?
            .get(0);
        Ok(!occupied)
    }

    /// A provisioned installation closes this path even when every user is absent.
    pub async fn setup(
        &self,
        name: &str,
        password_hash: &str,
        session_hash: &[u8],
        client_addr: &str,
    ) -> Result<Principal> {
        check_user_name(name)?;
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        tx.batch_execute("LOCK TABLE installation, users IN EXCLUSIVE MODE")
            .await?;
        let occupied: bool = tx
            .query_one(
                "SELECT EXISTS (SELECT FROM users) OR EXISTS (SELECT FROM installation)",
                &[],
            )
            .await?
            .get(0);
        if occupied {
            return Err(Error::Conflict("a user exists".into()));
        }
        let admin_tier = tier_id_by_name(&tx, TIER_ADMIN).await?;
        let id: i64 = tx
            .query_one(
                "INSERT INTO users (name, tier_id, password_hash, auth_source)
                 VALUES ($1, $2, $3, 'local') RETURNING id",
                &[&name, &admin_tier, &password_hash],
            )
            .await?
            .get(0);
        tx.execute(
            "INSERT INTO sessions (token_hash, user_id) VALUES ($1, $2)",
            &[&session_hash, &id],
        )
        .await?;
        event(
            &tx,
            "setup",
            Some(name),
            Some(name),
            Some(client_addr),
            None,
        )
        .await?;
        let access =
            resolve_user_access(&tx, AuthSource::Local, Some(admin_tier), None, &[], false)
                .await?
                .ok_or_else(|| Error::Database("built-in admin tier is missing".into()))?;
        tx.commit().await?;
        Ok(Principal {
            user_id: id,
            name: name.to_string(),
            auth_source: AuthSource::Local,
            tiers: access.tiers,
            scopes: access.scopes,
            allowed_tables: access.allowed_tables,
            via: Via::Session,
        })
    }

    /// Local password account of a user name, if any.
    pub async fn account(&self, name: &str) -> Result<Option<Account>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        check_schema(&*client).await?;
        let row = client
            .query_opt(
                "SELECT id, password_hash, disabled FROM users
                 WHERE name = $1 AND auth_source = 'local'",
                &[&name],
            )
            .await?;
        Ok(row.map(|r| Account {
            user_id: r.get(0),
            password_hash: r.get(1),
            disabled: r.get(2),
        }))
    }

    /// Current effective principal of a user by id for a session.
    pub async fn principal_for_session(&self, user_id: i64) -> Result<Option<Principal>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        check_schema(&*client).await?;
        let row = client
            .query_opt(
                "SELECT id, name, auth_source, tier_id, provider_id, sso_groups, manage_own_api_keys
                 FROM users WHERE id = $1 AND NOT disabled
                   AND (auth_source = 'local' OR (checked_at <= clock_timestamp() AND evidence_until > clock_timestamp()))",
                &[&user_id],
            )
            .await?;
        let Some(r) = row else {
            return Ok(None);
        };
        let auth_source = auth_source_of(r.get(2))?;
        let sso_groups: Vec<String> = r.get(5);
        let Some(access) = resolve_user_access(
            &*client,
            auth_source,
            r.get(3),
            r.get(4),
            &sso_groups,
            r.get(6),
        )
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(Principal {
            user_id: r.get(0),
            name: r.get(1),
            auth_source,
            tiers: access.tiers,
            scopes: access.scopes,
            allowed_tables: access.allowed_tables,
            via: Via::Session,
        }))
    }

    /// Seconds to wait before the next sign-in of a user name from a client address.
    pub async fn sign_in_wait(&self, name: &str, client_addr: &str) -> Result<Option<u64>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        sign_in_wait(&*client, name, client_addr).await
    }

    /// Starts a local sign-in attempt under an advisory lock.
    pub async fn begin_sign_in(&self, name: &str, client_addr: &str) -> Result<Attempt> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&SIGN_IN_LOCK])
            .await?;
        if let Some(w) = sign_in_wait(&tx, name, client_addr).await? {
            tx.commit().await?;
            return Ok(Attempt::Wait(w));
        }
        let stored = if valid_user_name(name) { name } else { "" };
        let id: i64 = tx
            .query_one(
                "INSERT INTO login_failures (name, client) VALUES ($1, $2) RETURNING id",
                &[&stored, &client_addr],
            )
            .await?
            .get(0);
        tx.execute(
            "DELETE FROM login_failures WHERE at < now() - interval '1 day'",
            &[],
        )
        .await?;
        tx.commit().await?;
        Ok(Attempt::Go(id))
    }

    /// Removes the record of a sign-in attempt that succeeded.
    pub async fn forget_attempt(&self, id: i64) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        client
            .execute("DELETE FROM login_failures WHERE id = $1", &[&id])
            .await?;
        Ok(())
    }

    /// Records the event of a failed sign-in.
    pub async fn sign_in_failed(&self, name: &str, client_addr: &str) -> Result<()> {
        let subject = valid_user_name(name).then_some(name);
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        event(
            &*client,
            "sign_in_failed",
            None,
            subject,
            Some(client_addr),
            None,
        )
        .await
    }

    /// Starts a session after a local sign-in and removes expired sessions.
    pub async fn start_session(
        &self,
        user_id: i64,
        name: &str,
        session_hash: &[u8],
        client_addr: &str,
    ) -> Result<()> {
        self.checked_login(user_id, name, session_hash, client_addr, None)
            .await
    }

    /// Issue only against the exact verifier checked before the password work.
    pub async fn finish_login(
        &self,
        account: &Account,
        name: &str,
        session_hash: &[u8],
        client_addr: &str,
        attempt: i64,
    ) -> Result<()> {
        self.checked_login(
            account.user_id,
            name,
            session_hash,
            client_addr,
            Some((attempt, account.password_hash.as_str())),
        )
        .await
    }

    async fn checked_login(
        &self,
        user_id: i64,
        name: &str,
        session_hash: &[u8],
        client_addr: &str,
        proof: Option<(i64, &str)>,
    ) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        if tx
            .query_opt(
                "SELECT u.id FROM users u, auth_settings a WHERE u.id = $1 AND u.name = $2
             AND a.local_enabled AND u.auth_source = 'local' AND NOT u.disabled
             AND ($3::text IS NULL OR u.password_hash = $3)
             AND NOT EXISTS (SELECT FROM installation) FOR UPDATE OF u FOR SHARE OF a",
                &[&user_id, &name, &proof.map(|(_, v)| v)],
            )
            .await?
            .is_none()
        {
            return Err(Error::Invalid("sign-in failed".into()));
        }
        if let Some((id, _)) = proof
            && tx
                .execute(
                    "DELETE FROM login_failures WHERE id = $1 AND name = $2 AND client = $3
               AND at > clock_timestamp() - interval '15 minutes'",
                    &[&id, &name, &client_addr],
                )
                .await?
                != 1
        {
            return Err(Error::Invalid("sign-in failed".into()));
        }
        tx.execute(
            &format!(
                "DELETE FROM sessions WHERE last_used_at < now() - interval '{SESSION_IDLE}'
                 OR created_at < now() - interval '{SESSION_MAX}'"
            ),
            &[],
        )
        .await?;
        tx.execute(
            "INSERT INTO sessions (token_hash, user_id) VALUES ($1, $2)",
            &[&session_hash, &user_id],
        )
        .await?;
        event(
            &tx,
            "sign_in",
            Some(name),
            Some(name),
            Some(client_addr),
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Resolves a federated sign-in against enabled group mappings for the provider.
    /// Deny-by-default: if zero enabled mappings match, refuses sign-in and logs
    /// `sign_in_refused`.
    pub async fn federated_sign_in(
        &self,
        input: &FederatedSignInInput<'_>,
    ) -> Result<FederatedSignIn> {
        self.apply_assertion(input, None).await
    }

    /// Commit a validated response only while its provider and trust configuration
    /// are unchanged. Recheck age on the primary after acquiring the write locks.
    pub async fn verified_sign_in(
        &self,
        input: &FederatedSignInInput<'_>,
        provider: &SsoProviderRecord,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<FederatedSignIn> {
        self.apply_assertion(input, Some((provider, issued_at, expires_at)))
            .await
    }

    async fn apply_assertion(
        &self,
        input: &FederatedSignInInput<'_>,
        proof: Option<(&SsoProviderRecord, i64, i64)>,
    ) -> Result<FederatedSignIn> {
        let subject = input.external_subject;
        if subject.trim().is_empty()
            || subject.len() > 1024
            || subject.chars().any(char::is_control)
            || input.groups.len() > 1024
            || input
                .groups
                .iter()
                .any(|g| g.is_empty() || g.chars().count() > 256)
        {
            return Err(Error::Invalid("invalid federation response".into()));
        }
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let Some(pr) = tx
            .query_opt(
                &format!(
                    "SELECT {} FROM sso_providers WHERE slug = $1 AND enabled
             AND NOT EXISTS (SELECT FROM installation) FOR SHARE",
                    provider_select_cols()
                ),
                &[&input.provider_slug],
            )
            .await?
        else {
            return Ok(FederatedSignIn::ProviderDisabled);
        };
        let (provider_id, provider, sealed) = provider_from_row(&pr)?;
        let protocol = provider.protocol;
        tx.batch_execute(
            "LOCK TABLE group_mappings, access_tiers IN SHARE MODE;
                          LOCK TABLE users IN EXCLUSIVE MODE",
        )
        .await?;
        let now: i64 = tx
            .query_one(
                "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
                &[],
            )
            .await?
            .get(0);
        let (issued, until) = match proof {
            Some((expected, issued, expires))
                if expected.id == provider_id
                    && expected.provider == provider
                    && expected.sealed == sealed
                    && issued <= now
                    && issued > now - 300
                    && expires > now =>
            {
                (issued, expires.min(issued + 300))
            }
            Some(_) => return Ok(FederatedSignIn::ProviderDisabled),
            None => (now, now + 300),
        };
        let existing = tx
            .query_opt(
                "SELECT id, name, disabled, assertion_at > to_timestamp($3::bigint),
                (assertion_at = to_timestamp($3::bigint) AND evidence_until = checked_at)
             FROM users WHERE provider_id = $1 AND external_subject = $2 FOR UPDATE",
                &[&provider_id, &subject, &issued],
            )
            .await?;
        if existing
            .as_ref()
            .is_some_and(|r| r.get::<_, Option<bool>>(3) == Some(true))
        {
            return Ok(FederatedSignIn::GroupNotAllowed);
        }
        let auth_source = protocol.auth_source();
        let Some(access) = resolve_user_access(
            &tx,
            auth_source,
            None,
            Some(provider_id),
            input.groups,
            false,
        )
        .await?
        else {
            if let Some(row) = &existing {
                let id: i64 = row.get(0);
                tx.execute(
                    "UPDATE users SET sso_groups = '{}', assertion_at = to_timestamp($2::bigint),
                     checked_at = statement_timestamp(), evidence_until = statement_timestamp()
                     WHERE id = $1",
                    &[&id, &issued],
                )
                .await?;
            }
            let log_sub = sanitize_federated_name(if input.preferred_name.trim().is_empty() {
                subject
            } else {
                input.preferred_name
            });
            event(
                &tx,
                "sign_in_refused",
                None,
                Some(&log_sub),
                Some(input.client_addr),
                Some("group_not_allowed"),
            )
            .await?;
            tx.commit().await?;
            return Ok(FederatedSignIn::GroupNotAllowed);
        };

        if existing
            .as_ref()
            .is_some_and(|r| r.get::<_, Option<bool>>(4) == Some(true))
        {
            return Ok(FederatedSignIn::GroupNotAllowed);
        }
        let (user_id, name) = match existing {
            Some(r) => {
                let id: i64 = r.get(0);
                let name: String = r.get(1);
                let disabled: bool = r.get(2);
                if disabled {
                    event(
                        &tx,
                        "sign_in_refused",
                        None,
                        Some(&name),
                        Some(input.client_addr),
                        Some("user_disabled"),
                    )
                    .await?;
                    tx.commit().await?;
                    return Ok(FederatedSignIn::UserDisabled);
                }
                (id, name)
            }
            None => {
                let base = sanitize_federated_name(if input.preferred_name.trim().is_empty() {
                    subject
                } else {
                    input.preferred_name
                });
                let mut candidate = base.clone();
                let mut suffix = 2u32;
                loop {
                    let exists: bool = tx
                        .query_one(
                            "SELECT EXISTS (SELECT 1 FROM users WHERE name = $1)",
                            &[&candidate],
                        )
                        .await?
                        .get(0);
                    if !exists {
                        break;
                    }
                    let tag = format!("-{suffix}");
                    let prefix_len = 64usize.saturating_sub(tag.len());
                    let prefix: String = base.chars().take(prefix_len).collect();
                    candidate = format!("{prefix}{tag}");
                    suffix += 1;
                }
                let id: i64 = tx
                    .query_one(
                        "INSERT INTO users (name, auth_source, provider_id, external_subject, sso_groups)
                         VALUES ($1, $2, $3, $4, $5) RETURNING id",
                        &[
                            &candidate,
                            &auth_source.word(),
                            &provider_id,
                            &subject,
                            &input.groups,
                        ],
                    )
                    .await?
                    .get(0);
                event(
                    &tx,
                    "user_created",
                    Some(input.provider_slug),
                    Some(&candidate),
                    Some(input.client_addr),
                    Some(auth_source.word()),
                )
                .await?;
                (id, candidate)
            }
        };

        if tx
            .execute(
                "UPDATE users SET sso_groups = $2, assertion_at = to_timestamp($3::bigint),
             checked_at = statement_timestamp(), evidence_until = to_timestamp($4::bigint)
             WHERE id = $1 AND to_timestamp($4::bigint) > clock_timestamp()",
                &[&user_id, &input.groups, &issued, &until],
            )
            .await?
            != 1
        {
            return Ok(FederatedSignIn::GroupNotAllowed);
        }

        tx.execute(
            &format!(
                "DELETE FROM sessions WHERE last_used_at < now() - interval '{SESSION_IDLE}'
                 OR created_at < now() - interval '{SESSION_MAX}'"
            ),
            &[],
        )
        .await?;
        tx.execute(
            "INSERT INTO sessions (token_hash, user_id) VALUES ($1, $2)",
            &[&input.session_hash, &user_id],
        )
        .await?;
        let detail = format!("sso:{}", input.provider_slug);
        event(
            &tx,
            "sign_in",
            Some(&name),
            Some(&name),
            Some(input.client_addr),
            Some(&detail),
        )
        .await?;
        tx.commit().await?;
        Ok(FederatedSignIn::Allowed(Principal {
            user_id,
            name,
            auth_source,
            tiers: access.tiers,
            scopes: access.scopes,
            allowed_tables: access.allowed_tables,
            via: Via::Session,
        }))
    }

    /// Authenticated user of a valid session, which the call marks as used.
    /// `None` for an unknown or expired session, a disabled user, or a
    /// federated user with no matching enabled group mapping.
    pub async fn session(&self, session_hash: &[u8]) -> Result<Option<Principal>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let row = client
            .query_opt(
                &format!(
                    "WITH s AS (
                         UPDATE sessions SET last_used_at = now()
                         WHERE token_hash = $1
                           AND last_used_at > now() - interval '{SESSION_IDLE}'
                           AND created_at > now() - interval '{SESSION_MAX}'
                         RETURNING user_id)
                     SELECT u.id, u.name, u.auth_source, u.tier_id, u.provider_id,
                            u.sso_groups, u.manage_own_api_keys
                     FROM s JOIN users u ON u.id = s.user_id
                     WHERE NOT u.disabled AND (u.auth_source = 'local' OR
                    (u.checked_at <= clock_timestamp() AND u.evidence_until > clock_timestamp()))"
                ),
                &[&session_hash],
            )
            .await?;
        let Some(r) = row else {
            return Ok(None);
        };
        let auth_source = auth_source_of(r.get(2))?;
        let sso_groups: Vec<String> = r.get(5);
        let Some(access) = resolve_user_access(
            &*client,
            auth_source,
            r.get(3),
            r.get(4),
            &sso_groups,
            r.get(6),
        )
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(Principal {
            user_id: r.get(0),
            name: r.get(1),
            auth_source,
            tiers: access.tiers,
            scopes: access.scopes,
            allowed_tables: access.allowed_tables,
            via: Via::Session,
        }))
    }

    /// Ends a session.
    pub async fn end_session(&self, session_hash: &[u8], client_addr: &str) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        let row = tx
            .query_opt(
                "DELETE FROM sessions s USING users u
                 WHERE s.token_hash = $1 AND u.id = s.user_id RETURNING u.name",
                &[&session_hash],
            )
            .await?;
        if let Some(r) = row {
            let name: String = r.get(0);
            event(
                &tx,
                "sign_out",
                Some(&name),
                Some(&name),
                Some(client_addr),
                None,
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Authenticated user of a valid API token, intersected with the owner's
    /// current effective scopes and table allowlist.
    pub async fn api_token(&self, token_hash: &[u8]) -> Result<Option<Principal>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let row = client
            .query_opt(
                "WITH t AS (
                     UPDATE api_tokens SET last_used_at = now()
                     WHERE token_hash = $1 AND NOT revoked
                       AND expires_at > clock_timestamp() AND expires_at <= created_at + interval '2160 hours'
                     RETURNING id, user_id, scopes, allowed_tables)
                 SELECT t.id, u.id, u.name, u.auth_source, u.tier_id, u.provider_id,
                        u.sso_groups, u.manage_own_api_keys, t.scopes, t.allowed_tables
                 FROM t JOIN users u ON u.id = t.user_id
                 WHERE NOT u.disabled AND (u.auth_source = 'local' OR
                    (u.checked_at <= clock_timestamp() AND u.evidence_until > clock_timestamp()))",
                &[&token_hash],
            )
            .await?;
        let Some(r) = row else {
            return Ok(None);
        };
        let auth_source = auth_source_of(r.get(3))?;
        let sso_groups: Vec<String> = r.get(6);
        let Some(access) = resolve_user_access(
            &*client,
            auth_source,
            r.get(4),
            r.get(5),
            &sso_groups,
            r.get(7),
        )
        .await?
        else {
            return Ok(None);
        };
        let token_scopes: Vec<String> = r.get(8);
        let token_tables: Option<Vec<String>> = r.get(9);
        let (scopes, allowed_tables) =
            intersect_token(&access, &token_scopes, token_tables.as_deref());
        if scopes.is_empty() {
            return Ok(None);
        }
        Ok(Some(Principal {
            user_id: r.get(1),
            name: r.get(2),
            auth_source,
            tiers: access.tiers,
            scopes,
            allowed_tables,
            via: Via::Token(r.get(0)),
        }))
    }

    /// Creates an API token for `user`. Requires `rsim.tokens.own` on `user`,
    /// scopes within `TOKEN_SCOPES` and `user.scopes`, tables within
    /// `user.allowed_tables`, and an expiry of at most 90 days.
    pub async fn create_token(
        &self,
        user: &Principal,
        input: &CreateTokenInput<'_>,
    ) -> Result<TokenInfo> {
        self.issue_token(user, input, None).await
    }

    /// Bind token issuance to the requesting browser at commit.
    pub async fn create_session_token(
        &self,
        user: &Principal,
        input: &CreateTokenInput<'_>,
        session_hash: &[u8],
    ) -> Result<TokenInfo> {
        self.issue_token(user, input, Some(session_hash)).await
    }

    async fn issue_token(
        &self,
        user: &Principal,
        input: &CreateTokenInput<'_>,
        session: Option<&[u8]>,
    ) -> Result<TokenInfo> {
        if user.via != Via::Session || !user.has(SCOPE_TOKENS_OWN) {
            return Err(Error::Invalid(
                "the user is not permitted to create API tokens".into(),
            ));
        }
        let name = input.name.trim();
        if name.is_empty() || name.chars().count() > 100 {
            return Err(Error::Invalid(
                "the token name has 1 to 100 characters".into(),
            ));
        }
        if input.scopes.is_empty() {
            return Err(Error::Invalid("the token has no scope".into()));
        }
        let scopes = normalize_scopes(input.scopes, &TOKEN_SCOPES)?;
        for s in &scopes {
            if !user.has(s) {
                return Err(Error::Invalid(format!(
                    "the user does not have the scope {s}"
                )));
            }
        }
        let allowed_tables = normalize_tables(input.allowed_tables)?;
        if let Some(ref req_tables) = allowed_tables
            && let Some(ref user_tables) = user.allowed_tables
        {
            for t in req_tables {
                if !user_tables.contains(t) {
                    return Err(Error::Invalid(format!(
                        "the user does not have access to table {t}"
                    )));
                }
            }
        }
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let settings = read_auth_settings(&tx).await?;
        if tx
            .query_opt(
                "SELECT id FROM users WHERE id = $1 AND name = $2 AND auth_source = $3
             AND NOT disabled AND NOT EXISTS (SELECT FROM installation) FOR UPDATE",
                &[&user.user_id, &user.name, &user.auth_source.word()],
            )
            .await?
            .is_none()
        {
            return Err(Error::Invalid("access changed".into()));
        }
        if let Some(hash) = session
            && tx
                .query_opt(
                    "SELECT user_id FROM sessions WHERE user_id = $1 AND token_hash = $2
                 AND last_used_at > clock_timestamp() - interval '12 hours'
                 AND created_at > clock_timestamp() - interval '168 hours' FOR UPDATE",
                    &[&user.user_id, &hash],
                )
                .await?
                .is_none()
        {
            return Err(Error::Invalid("session is no longer active".into()));
        }
        let current = tx
            .query_opt(
                "SELECT scopes,allowed_tables FROM effective_rights($1)",
                &[&user.user_id],
            )
            .await?
            .ok_or_else(|| Error::Invalid("access changed".into()))?;
        let current_scopes: Vec<String> = current.get(0);
        let current_tables: Option<Vec<String>> = current.get(1);
        let allowed_tables = allowed_tables
            .or_else(|| user.allowed_tables.clone())
            .or_else(|| current_tables.clone());
        if !current_scopes.iter().any(|s| s == SCOPE_TOKENS_OWN)
            || scopes.iter().any(|s| !current_scopes.contains(s))
            || (scopes
                .iter()
                .any(|s| s == SCOPE_TWIN_TABLES || s == SCOPE_TWIN_EXPORT)
                && current_tables.as_ref().is_some_and(|ts| {
                    allowed_tables
                        .as_ref()
                        .is_none_or(|a| a.iter().any(|t| !ts.contains(t)))
                }))
        {
            return Err(Error::Invalid("access changed".into()));
        }
        let (max_days, days) = if user.auth_source == AuthSource::Local {
            (90, input.expires_days.unwrap_or(90))
        } else {
            (
                settings.sso_token_max_days.min(90),
                input.expires_days.unwrap_or(0),
            )
        };
        if !(1..=max_days).contains(&days) {
            return Err(Error::Invalid(format!(
                "token expiry must be between 1 and {max_days} days"
            )));
        }
        let days = days as i32;
        let row = tx
            .query_one(
                &format!(
                    "INSERT INTO api_tokens (token_hash, user_id, name, scopes, allowed_tables, expires_at)
                     VALUES ($1, $2, $3, $4, $5,
                             now() + make_interval(hours => $6::int * 24))
                     RETURNING id, {}, {}",
                    time("created_at"),
                    time("expires_at")
                ),
                &[
                    &input.token_hash,
                    &user.user_id,
                    &name,
                    &scopes,
                    &allowed_tables,
                    &days,
                ],
            )
            .await?;
        let id: i64 = row.get(0);
        event(
            &tx,
            "token_created",
            Some(&user.name),
            Some(&id.to_string()),
            None,
            Some(name),
        )
        .await?;
        tx.commit().await?;
        Ok(TokenInfo {
            id,
            name: name.to_string(),
            scopes,
            allowed_tables,
            created_at: row.get(1),
            expires_at: row.get(2),
            last_used_at: None,
            revoked: false,
        })
    }

    /// API tokens of a user, newest first.
    pub async fn tokens(&self, user_id: i64) -> Result<Vec<TokenInfo>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let rows = client
            .query(
                &format!(
                    "SELECT id, name, scopes, allowed_tables, {}, {}, {}, revoked FROM api_tokens
                     WHERE user_id = $1 ORDER BY id DESC",
                    time("created_at"),
                    time("expires_at"),
                    time("last_used_at")
                ),
                &[&user_id],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| TokenInfo {
                id: r.get(0),
                name: r.get(1),
                scopes: r.get(2),
                allowed_tables: r.get(3),
                created_at: r.get(4),
                expires_at: r.get(5),
                last_used_at: r.get(6),
                revoked: r.get(7),
            })
            .collect())
    }

    /// Revokes an API token owned by `user`.
    pub async fn revoke_token(&self, user: &Principal, id: i64) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        let n = tx
            .execute(
                "UPDATE api_tokens SET revoked = true WHERE id = $1 AND user_id = $2",
                &[&id, &user.user_id],
            )
            .await?;
        if n == 0 {
            return Err(Error::NotFound(format!(
                "the token {id} is not a token of the user"
            )));
        }
        event(
            &tx,
            "token_revoked",
            Some(&user.name),
            Some(&id.to_string()),
            None,
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// All API tokens across all users, newest first (admin).
    pub async fn all_tokens(&self) -> Result<Vec<AdminTokenInfo>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        check_schema(&*client).await?;
        let rows = client
            .query(
                &format!(
                    "SELECT t.id, u.name, u.auth_source, t.name, t.scopes, t.allowed_tables,
                            {}, {}, {}, t.revoked
                     FROM api_tokens t JOIN users u ON u.id = t.user_id
                     ORDER BY t.id DESC",
                    time("t.created_at"),
                    time("t.expires_at"),
                    time("t.last_used_at")
                ),
                &[],
            )
            .await?;
        rows.iter()
            .map(|r| {
                Ok(AdminTokenInfo {
                    id: r.get(0),
                    user: r.get(1),
                    auth_source: auth_source_of(r.get(2))?,
                    name: r.get(3),
                    scopes: r.get(4),
                    allowed_tables: r.get(5),
                    created_at: r.get(6),
                    expires_at: r.get(7),
                    last_used_at: r.get(8),
                    revoked: r.get(9),
                })
            })
            .collect()
    }

    /// Revokes any user's API token (admin).
    pub async fn admin_revoke_token(&self, actor: &str, id: i64) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let row = tx
            .query_opt(
                "UPDATE api_tokens t SET revoked = true
                 FROM users u WHERE t.id = $1 AND u.id = t.user_id
                 RETURNING u.name, t.name",
                &[&id],
            )
            .await?;
        let Some(r) = row else {
            return Err(Error::NotFound(format!("the token {id} does not exist")));
        };
        let owner: String = r.get(0);
        let token_name: String = r.get(1);
        let detail = format!("owner {owner}, {token_name}");
        event(
            &tx,
            "token_revoked_by_admin",
            Some(actor),
            Some(&id.to_string()),
            None,
            Some(&detail),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// All users in name order with resolved tiers.
    pub async fn users(&self) -> Result<Vec<User>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        check_schema(&*client).await?;
        let rows = client
            .query(
                &format!(
                    "SELECT u.name, u.auth_source, p.slug, t.name, u.tier_id, u.provider_id,
                            u.sso_groups, u.manage_own_api_keys, u.disabled, {}
                     FROM users u
                     LEFT JOIN access_tiers t ON t.id = u.tier_id
                     LEFT JOIN sso_providers p ON p.id = u.provider_id
                     ORDER BY u.name",
                    time("u.created_at")
                ),
                &[],
            )
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let auth_source = auth_source_of(r.get(1))?;
            let provider: Option<String> = r.get(2);
            let tier: Option<String> = r.get(3);
            let tier_id: Option<i64> = r.get(4);
            let provider_id: Option<i64> = r.get(5);
            let sso_groups: Vec<String> = r.get(6);
            let manage_own_api_keys: bool = r.get(7);
            let tiers = match auth_source {
                AuthSource::Local => tier.clone().into_iter().collect(),
                AuthSource::Oidc | AuthSource::Saml => resolve_user_access(
                    &*client,
                    auth_source,
                    tier_id,
                    provider_id,
                    &sso_groups,
                    false,
                )
                .await?
                .map(|a| a.tiers)
                .unwrap_or_default(),
            };
            out.push(User {
                name: r.get(0),
                auth_source,
                provider,
                tier,
                tiers,
                manage_own_api_keys,
                disabled: r.get(8),
                created_at: r.get(9),
            });
        }
        Ok(out)
    }

    /// Creates a local user or updates an existing local or federated user.
    /// The last enabled local admin cannot lose the admin tier or be disabled.
    pub async fn put_user(
        &self,
        actor: &str,
        name: &str,
        input: &PutUserInput<'_>,
    ) -> Result<User> {
        check_user_name(name)?;
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        tx.batch_execute("LOCK TABLE users IN EXCLUSIVE MODE")
            .await?;
        let old = tx
            .query_opt(
                "SELECT u.id, u.auth_source, t.name, u.tier_id, u.manage_own_api_keys, u.disabled
                 FROM users u
                 LEFT JOIN access_tiers t ON t.id = u.tier_id
                 WHERE u.name = $1",
                &[&name],
            )
            .await?;

        let id: i64 = match old {
            None => {
                let tier_name = input.tier.unwrap_or(TIER_READ_ALL);
                let tid = tier_id_by_name(&tx, tier_name).await?;
                let hash = input
                    .password_hash
                    .ok_or_else(|| Error::Invalid("a new user needs a password".into()))?;
                let own = input.manage_own_api_keys.unwrap_or(false);
                let id = tx
                    .query_one(
                        "INSERT INTO users (name, auth_source, tier_id, manage_own_api_keys, password_hash, disabled)
                         VALUES ($1, 'local', $2, $3, $4, $5) RETURNING id",
                        &[&name, &tid, &own, &hash, &input.disabled],
                    )
                    .await?
                    .get(0);
                event(
                    &tx,
                    "user_created",
                    Some(actor),
                    Some(name),
                    None,
                    Some(tier_name),
                )
                .await?;
                id
            }
            Some(r) => {
                let id: i64 = r.get(0);
                let auth_source = auth_source_of(r.get(1))?;
                let old_tier: Option<String> = r.get(2);
                let old_own: bool = r.get(4);
                let was_disabled: bool = r.get(5);

                match auth_source {
                    AuthSource::Local => {
                        let new_tier_name = input
                            .tier
                            .or(old_tier.as_deref())
                            .ok_or_else(|| Error::Invalid("a local user requires a tier".into()))?;
                        let tid = tier_id_by_name(&tx, new_tier_name).await?;
                        let still_admin = new_tier_name == TIER_ADMIN && !input.disabled;
                        if old_tier.as_deref() == Some(TIER_ADMIN)
                            && !was_disabled
                            && !still_admin
                            && other_local_admins(&tx, name).await? == 0
                        {
                            return Err(Error::Conflict(format!(
                                "{name} is the last enabled local admin"
                            )));
                        }
                        let own = input.manage_own_api_keys.unwrap_or(old_own);
                        tx.execute(
                            "UPDATE users SET tier_id = $2, manage_own_api_keys = $3, disabled = $4,
                                 password_hash = coalesce($5, password_hash)
                             WHERE id = $1",
                            &[&id, &tid, &own, &input.disabled, &input.password_hash],
                        )
                        .await?;
                        if input.disabled || input.password_hash.is_some() {
                            tx.execute("DELETE FROM sessions WHERE user_id = $1", &[&id])
                                .await?;
                        }
                        let detail = format!(
                            "tier {new_tier_name}{}{}{}",
                            if own { ", own tokens" } else { "" },
                            if input.disabled { ", disabled" } else { "" },
                            if input.password_hash.is_some() {
                                ", new password"
                            } else {
                                ""
                            }
                        );
                        event(
                            &tx,
                            "user_changed",
                            Some(actor),
                            Some(name),
                            None,
                            Some(&detail),
                        )
                        .await?;
                    }
                    AuthSource::Oidc | AuthSource::Saml => {
                        if input.password_hash.is_some() {
                            return Err(Error::Invalid(
                                "a federated user has no local password".into(),
                            ));
                        }
                        tx.execute(
                            "UPDATE users SET disabled = $2 WHERE id = $1",
                            &[&id, &input.disabled],
                        )
                        .await?;
                        if input.disabled {
                            tx.execute("DELETE FROM sessions WHERE user_id = $1", &[&id])
                                .await?;
                        }
                        let detail = if input.disabled {
                            "disabled"
                        } else {
                            "enabled"
                        };
                        event(
                            &tx,
                            "user_changed",
                            Some(actor),
                            Some(name),
                            None,
                            Some(detail),
                        )
                        .await?;
                    }
                }
                id
            }
        };

        let row = tx
            .query_one(
                &format!(
                    "SELECT u.name, u.auth_source, p.slug, t.name, u.tier_id, u.provider_id,
                            u.sso_groups, u.manage_own_api_keys, u.disabled, {}
                     FROM users u
                     LEFT JOIN access_tiers t ON t.id = u.tier_id
                     LEFT JOIN sso_providers p ON p.id = u.provider_id
                     WHERE u.id = $1",
                    time("u.created_at")
                ),
                &[&id],
            )
            .await?;
        let auth_source = auth_source_of(row.get(1))?;
        let tier: Option<String> = row.get(3);
        let sso_groups: Vec<String> = row.get(6);
        let tiers = match auth_source {
            AuthSource::Local => tier.clone().into_iter().collect(),
            AuthSource::Oidc | AuthSource::Saml => {
                resolve_user_access(&tx, auth_source, row.get(4), row.get(5), &sso_groups, false)
                    .await?
                    .map(|a| a.tiers)
                    .unwrap_or_default()
            }
        };
        let user = User {
            name: row.get(0),
            auth_source,
            provider: row.get(2),
            tier,
            tiers,
            manage_own_api_keys: row.get(7),
            disabled: row.get(8),
            created_at: row.get(9),
        };
        tx.commit().await?;
        Ok(user)
    }

    /// Removes a user and cascades sessions and tokens. The last enabled local
    /// admin cannot be removed.
    pub async fn delete_user(&self, actor: &str, name: &str) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        tx.batch_execute("LOCK TABLE users IN EXCLUSIVE MODE")
            .await?;
        let row = tx
            .query_opt(
                "SELECT u.auth_source, t.name, u.disabled
                 FROM users u LEFT JOIN access_tiers t ON t.id = u.tier_id
                 WHERE u.name = $1",
                &[&name],
            )
            .await?
            .ok_or_else(|| Error::NotFound(format!("{name} is not a user")))?;
        let auth_source = auth_source_of(row.get(0))?;
        let tier: Option<String> = row.get(1);
        let disabled: bool = row.get(2);
        if auth_source == AuthSource::Local
            && tier.as_deref() == Some(TIER_ADMIN)
            && !disabled
            && other_local_admins(&tx, name).await? == 0
        {
            return Err(Error::Conflict(format!(
                "{name} is the last enabled local admin"
            )));
        }
        tx.execute("DELETE FROM users WHERE name = $1", &[&name])
            .await?;
        event(&tx, "user_deleted", Some(actor), Some(name), None, None).await?;
        tx.commit().await?;
        Ok(())
    }

    /// All access tiers, built-in first then custom by name.
    pub async fn tiers(&self) -> Result<Vec<AccessTier>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        check_schema(&*client).await?;
        let rows = client
            .query(
                &format!(
                    "SELECT name, built_in, scopes, allowed_tables, default_own_tokens, {}
                     FROM access_tiers ORDER BY built_in DESC, id ASC",
                    time("created_at")
                ),
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| AccessTier {
                name: r.get(0),
                built_in: r.get(1),
                scopes: r.get(2),
                allowed_tables: r.get(3),
                default_own_tokens: r.get(4),
                created_at: r.get(5),
            })
            .collect())
    }

    /// Creates or updates a custom access tier. Built-in tiers cannot be changed.
    pub async fn put_tier(
        &self,
        actor: &str,
        name: &str,
        input: &PutTierInput<'_>,
    ) -> Result<AccessTier> {
        check_tier_name(name)?;
        let scopes = normalize_scopes(input.scopes, &SCOPES)?;
        let allowed_tables = normalize_tables(input.allowed_tables)?;
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let existing = tx
            .query_opt(
                "SELECT id, built_in FROM access_tiers WHERE name = $1",
                &[&name],
            )
            .await?;
        let (row, ev) = match existing {
            Some(r) => {
                let id: i64 = r.get(0);
                let built_in: bool = r.get(1);
                if built_in {
                    return Err(Error::Conflict(format!(
                        "built-in access tier {name} cannot be changed"
                    )));
                }
                let row = tx
                    .query_one(
                        &format!(
                            "UPDATE access_tiers
                             SET scopes = $2, allowed_tables = $3, default_own_tokens = $4
                             WHERE id = $1
                             RETURNING name, built_in, scopes, allowed_tables, default_own_tokens, {}",
                            time("created_at")
                        ),
                        &[&id, &scopes, &allowed_tables, &input.default_own_tokens],
                    )
                    .await?;
                (row, "tier_changed")
            }
            None => {
                let row = tx
                    .query_one(
                        &format!(
                            "INSERT INTO access_tiers (name, built_in, scopes, allowed_tables, default_own_tokens)
                             VALUES ($1, false, $2, $3, $4)
                             RETURNING name, built_in, scopes, allowed_tables, default_own_tokens, {}",
                            time("created_at")
                        ),
                        &[&name, &scopes, &allowed_tables, &input.default_own_tokens],
                    )
                    .await?;
                (row, "tier_created")
            }
        };
        let detail = format!("{} scopes", scopes.len());
        event(&tx, ev, Some(actor), Some(name), None, Some(&detail)).await?;
        tx.commit().await?;
        Ok(AccessTier {
            name: row.get(0),
            built_in: row.get(1),
            scopes: row.get(2),
            allowed_tables: row.get(3),
            default_own_tokens: row.get(4),
            created_at: row.get(5),
        })
    }

    /// Deletes a custom access tier when unused by any user or group mapping.
    pub async fn delete_tier(&self, actor: &str, name: &str) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let row = tx
            .query_opt(
                "SELECT built_in FROM access_tiers WHERE name = $1",
                &[&name],
            )
            .await?
            .ok_or_else(|| Error::NotFound(format!("access tier {name} does not exist")))?;
        let built_in: bool = row.get(0);
        if built_in {
            return Err(Error::Conflict(format!(
                "built-in access tier {name} cannot be deleted"
            )));
        }
        tx.execute("DELETE FROM access_tiers WHERE name = $1", &[&name])
            .await?;
        event(&tx, "tier_deleted", Some(actor), Some(name), None, None).await?;
        tx.commit().await?;
        Ok(())
    }

    /// All SSO providers in slug order (admin).
    pub async fn sso_providers(&self) -> Result<Vec<SsoProvider>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        check_schema(&*client).await?;
        let sql = format!(
            "SELECT {} FROM sso_providers ORDER BY slug",
            provider_select_cols()
        );
        let rows = client.query(&sql, &[]).await?;
        rows.iter()
            .map(|r| provider_from_row(r).map(|(_, p, _)| p))
            .collect()
    }

    /// Enabled SSO providers for the public sign-in screen.
    pub async fn enabled_sso_providers_public(&self) -> Result<Vec<SsoProviderPublic>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        check_schema(&*client).await?;
        let rows = client
            .query(
                "SELECT slug, display_name, protocol FROM sso_providers
                 WHERE enabled ORDER BY display_name, slug",
                &[],
            )
            .await?;
        rows.iter()
            .map(|r| {
                Ok(SsoProviderPublic {
                    slug: r.get(0),
                    display_name: r.get(1),
                    protocol: protocol_of(r.get(2))?,
                })
            })
            .collect()
    }

    /// One SSO provider record including sealed secret bytes for runtime flows.
    pub async fn sso_provider(&self, slug: &str) -> Result<Option<SsoProviderRecord>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        check_schema(&*client).await?;
        let sql = format!(
            "SELECT {} FROM sso_providers WHERE slug = $1",
            provider_select_cols()
        );
        let row = client.query_opt(&sql, &[&slug]).await?;
        row.map(|r| {
            provider_from_row(&r).map(|(id, provider, sealed)| SsoProviderRecord {
                id,
                provider,
                sealed,
            })
        })
        .transpose()
    }

    /// Creates or updates an SSO provider.
    pub async fn put_sso_provider(
        &self,
        actor: &str,
        slug: &str,
        input: &SsoProviderInput,
    ) -> Result<SsoProvider> {
        check_provider_slug(slug)?;
        validate_provider_input(input)?;
        let display_name = input.display_name.trim();
        let oidc_scopes = input
            .oidc_scopes
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("openid profile email groups");
        let group_claim = input
            .group_claim
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("groups");
        let username_claim = input
            .username_claim
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("preferred_username");
        let group_attribute = input
            .group_attribute
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("groups");
        let username_attribute = input.username_attribute.as_deref().unwrap_or("").trim();
        let want_assertions_signed = input.want_assertions_signed.unwrap_or(true);
        let certs: Vec<String> = input
            .idp_certificates
            .iter()
            .map(|c| c.trim().to_string())
            .collect();

        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let existing = tx
            .query_opt(
                "SELECT id, enabled, sealed, secret_key_id, secret_revision
                 FROM sso_providers WHERE slug = $1",
                &[&slug],
            )
            .await?;

        let (ev, row) = match existing {
            Some(r) => {
                let id: i64 = r.get(0);
                let was_enabled: bool = r.get(1);
                let old_sealed: Option<Vec<u8>> = r.get(2);
                let old_key_id: Option<String> = r.get(3);
                let old_rev: i64 = r.get(4);
                if was_enabled && !input.enabled {
                    let settings = read_auth_settings(&tx).await?;
                    if !settings.local_enabled && enabled_sso_count(&tx, Some(slug)).await? == 0 {
                        return Err(Error::Conflict(
                            "cannot disable the last enabled SSO provider while local sign-in is disabled"
                                .into(),
                        ));
                    }
                }
                let (new_sealed, new_key_id, new_rev) = if let Some(ref s) = input.sealed {
                    (Some(s.bytes.clone()), Some(s.key_id.clone()), old_rev + 1)
                } else if input.clear_secret {
                    (None, None, old_rev + 1)
                } else {
                    (old_sealed, old_key_id, old_rev)
                };
                let sql = format!(
                    "UPDATE sso_providers
                     SET display_name = $2, protocol = $3, enabled = $4,
                         issuer_url = $5, client_id = $6, sealed = $7, secret_key_id = $8,
                         secret_revision = $9, oidc_scopes = $10, group_claim = $11,
                         username_claim = $12, ca_file = $13, sp_entity_id = $14,
                         idp_entity_id = $15, idp_sso_url = $16, idp_certificates = $17,
                         group_attribute = $18, username_attribute = $19,
                         want_assertions_signed = $20
                     WHERE id = $1
                     RETURNING {}",
                    provider_select_cols()
                );
                let row = tx
                    .query_one(
                        &sql,
                        &[
                            &id,
                            &display_name,
                            &input.protocol.word(),
                            &input.enabled,
                            &input.issuer_url,
                            &input.client_id,
                            &new_sealed,
                            &new_key_id,
                            &new_rev,
                            &oidc_scopes,
                            &group_claim,
                            &username_claim,
                            &input.ca_file,
                            &input.sp_entity_id,
                            &input.idp_entity_id,
                            &input.idp_sso_url,
                            &certs,
                            &group_attribute,
                            &username_attribute,
                            &want_assertions_signed,
                        ],
                    )
                    .await?;
                ("provider_changed", row)
            }
            None => {
                let (new_sealed, new_key_id, new_rev) = match &input.sealed {
                    Some(s) => (Some(s.bytes.clone()), Some(s.key_id.clone()), 1i64),
                    None => (None, None, 0i64),
                };
                let sql = format!(
                    "INSERT INTO sso_providers (
                         slug, display_name, protocol, enabled, issuer_url, client_id,
                         sealed, secret_key_id, secret_revision, oidc_scopes, group_claim,
                         username_claim, ca_file, sp_entity_id, idp_entity_id, idp_sso_url,
                         idp_certificates, group_attribute, username_attribute, want_assertions_signed
                     ) VALUES (
                         $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                         $11, $12, $13, $14, $15, $16, $17, $18, $19, $20
                     ) RETURNING {}",
                    provider_select_cols()
                );
                let row = tx
                    .query_one(
                        &sql,
                        &[
                            &slug,
                            &display_name,
                            &input.protocol.word(),
                            &input.enabled,
                            &input.issuer_url,
                            &input.client_id,
                            &new_sealed,
                            &new_key_id,
                            &new_rev,
                            &oidc_scopes,
                            &group_claim,
                            &username_claim,
                            &input.ca_file,
                            &input.sp_entity_id,
                            &input.idp_entity_id,
                            &input.idp_sso_url,
                            &certs,
                            &group_attribute,
                            &username_attribute,
                            &want_assertions_signed,
                        ],
                    )
                    .await?;
                ("provider_created", row)
            }
        };
        let detail = format!(
            "{}{}",
            input.protocol.word(),
            if input.enabled { ", enabled" } else { "" }
        );
        event(&tx, ev, Some(actor), Some(slug), None, Some(&detail)).await?;
        let (_, provider, _) = provider_from_row(&row)?;
        tx.commit().await?;
        Ok(provider)
    }

    /// Deletes an SSO provider and cascades its mappings and federated users.
    pub async fn delete_sso_provider(&self, actor: &str, slug: &str) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let row = tx
            .query_opt(
                "SELECT enabled FROM sso_providers WHERE slug = $1",
                &[&slug],
            )
            .await?
            .ok_or_else(|| Error::NotFound(format!("SSO provider {slug} does not exist")))?;
        let enabled: bool = row.get(0);
        if enabled {
            let settings = read_auth_settings(&tx).await?;
            if !settings.local_enabled && enabled_sso_count(&tx, Some(slug)).await? == 0 {
                return Err(Error::Conflict(
                    "cannot delete the last enabled SSO provider while local sign-in is disabled"
                        .into(),
                ));
            }
        }
        tx.execute("DELETE FROM sso_providers WHERE slug = $1", &[&slug])
            .await?;
        event(&tx, "provider_deleted", Some(actor), Some(slug), None, None).await?;
        tx.commit().await?;
        Ok(())
    }

    /// All group mappings in provider, group, tier order.
    pub async fn group_mappings(&self) -> Result<Vec<GroupMapping>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        check_schema(&*client).await?;
        let rows = client
            .query(
                &format!(
                    "SELECT m.id, p.slug, m.external_group, t.name, m.manage_own_api_keys,
                            m.enabled, {}
                     FROM group_mappings m
                     JOIN sso_providers p ON p.id = m.provider_id
                     JOIN access_tiers t ON t.id = m.tier_id
                     ORDER BY p.slug, m.external_group, t.name",
                    time("m.created_at")
                ),
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| GroupMapping {
                id: r.get(0),
                provider: r.get(1),
                external_group: r.get(2),
                tier: r.get(3),
                manage_own_api_keys: r.get(4),
                enabled: r.get(5),
                created_at: r.get(6),
            })
            .collect())
    }

    /// Creates a group mapping.
    pub async fn create_group_mapping(
        &self,
        actor: &str,
        input: &GroupMappingInput<'_>,
    ) -> Result<GroupMapping> {
        let group = input.external_group.trim();
        if group.is_empty() || group.chars().count() > 256 {
            return Err(Error::Invalid(
                "external group name has 1 to 256 characters".into(),
            ));
        }
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let pid: i64 = tx
            .query_opt(
                "SELECT id FROM sso_providers WHERE slug = $1",
                &[&input.provider],
            )
            .await?
            .ok_or_else(|| {
                Error::Invalid(format!("SSO provider {} does not exist", input.provider))
            })?
            .get(0);
        let tid = tier_id_by_name(&tx, input.tier).await?;
        let row = tx
            .query_one(
                &format!(
                    "INSERT INTO group_mappings (provider_id, external_group, tier_id, manage_own_api_keys, enabled)
                     VALUES ($1, $2, $3, $4, $5)
                     RETURNING id, {}",
                    time("created_at")
                ),
                &[&pid, &group, &tid, &input.manage_own_api_keys, &input.enabled],
            )
            .await?;
        let id: i64 = row.get(0);
        let detail = format!("{} {} -> {}", input.provider, group, input.tier);
        event(
            &tx,
            "mapping_created",
            Some(actor),
            Some(&id.to_string()),
            None,
            Some(&detail),
        )
        .await?;
        tx.commit().await?;
        Ok(GroupMapping {
            id,
            provider: input.provider.to_string(),
            external_group: group.to_string(),
            tier: input.tier.to_string(),
            manage_own_api_keys: input.manage_own_api_keys,
            enabled: input.enabled,
            created_at: row.get(1),
        })
    }

    /// Updates a group mapping by id.
    pub async fn put_group_mapping(
        &self,
        actor: &str,
        id: i64,
        input: &GroupMappingInput<'_>,
    ) -> Result<GroupMapping> {
        let group = input.external_group.trim();
        if group.is_empty() || group.chars().count() > 256 {
            return Err(Error::Invalid(
                "external group name has 1 to 256 characters".into(),
            ));
        }
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let pid: i64 = tx
            .query_opt(
                "SELECT id FROM sso_providers WHERE slug = $1",
                &[&input.provider],
            )
            .await?
            .ok_or_else(|| {
                Error::Invalid(format!("SSO provider {} does not exist", input.provider))
            })?
            .get(0);
        let tid = tier_id_by_name(&tx, input.tier).await?;
        let row = tx
            .query_opt(
                &format!(
                    "UPDATE group_mappings
                     SET provider_id = $2, external_group = $3, tier_id = $4,
                         manage_own_api_keys = $5, enabled = $6
                     WHERE id = $1
                     RETURNING {}",
                    time("created_at")
                ),
                &[
                    &id,
                    &pid,
                    &group,
                    &tid,
                    &input.manage_own_api_keys,
                    &input.enabled,
                ],
            )
            .await?
            .ok_or_else(|| Error::NotFound(format!("group mapping {id} does not exist")))?;
        let detail = format!("{} {} -> {}", input.provider, group, input.tier);
        event(
            &tx,
            "mapping_changed",
            Some(actor),
            Some(&id.to_string()),
            None,
            Some(&detail),
        )
        .await?;
        tx.commit().await?;
        Ok(GroupMapping {
            id,
            provider: input.provider.to_string(),
            external_group: group.to_string(),
            tier: input.tier.to_string(),
            manage_own_api_keys: input.manage_own_api_keys,
            enabled: input.enabled,
            created_at: row.get(0),
        })
    }

    /// Deletes a group mapping by id.
    pub async fn delete_group_mapping(&self, actor: &str, id: i64) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let n = tx
            .execute("DELETE FROM group_mappings WHERE id = $1", &[&id])
            .await?;
        if n == 0 {
            return Err(Error::NotFound(format!(
                "group mapping {id} does not exist"
            )));
        }
        event(
            &tx,
            "mapping_deleted",
            Some(actor),
            Some(&id.to_string()),
            None,
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Reads authentication settings.
    pub async fn auth_settings(&self) -> Result<AuthSettings> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        check_schema(&*client).await?;
        read_auth_settings(&*client).await
    }

    /// Updates authentication settings.
    pub async fn put_auth_settings(
        &self,
        actor: &str,
        settings: &AuthSettings,
    ) -> Result<AuthSettings> {
        if !(1..=90).contains(&settings.sso_token_max_days) {
            return Err(Error::Invalid(
                "sso_token_max_days must be between 1 and 90".into(),
            ));
        }
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        if !settings.local_enabled && enabled_sso_count(&tx, None).await? == 0 {
            return Err(Error::Conflict(
                "enable an SSO provider before disabling local sign-in".into(),
            ));
        }
        let days = i32::try_from(settings.sso_token_max_days).unwrap_or(90);
        tx.execute(
            "UPDATE auth_settings SET local_enabled = $1, sso_token_max_days = $2 WHERE id = 1",
            &[&settings.local_enabled, &days],
        )
        .await?;
        let detail = format!(
            "local_enabled={}, sso_token_max_days={}",
            settings.local_enabled, settings.sso_token_max_days
        );
        event(
            &tx,
            "settings_changed",
            Some(actor),
            None,
            None,
            Some(&detail),
        )
        .await?;
        tx.commit().await?;
        Ok(settings.clone())
    }

    /// Records a SAML assertion ID for replay detection. Returns true if the
    /// assertion ID has not been seen before for this provider.
    pub async fn record_saml_assertion(
        &self,
        provider_id: i64,
        assertion_id: &str,
        ttl_secs: i64,
    ) -> Result<bool> {
        let id = assertion_id.trim();
        if id.is_empty() || id.chars().count() > 512 {
            return Err(Error::Invalid(
                "the SAML assertion ID has 1 to 512 characters".into(),
            ));
        }
        let secs = ttl_secs.clamp(60, 86_400) as f64;
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        tx.execute(
            "DELETE FROM saml_seen_assertions WHERE expires_at < now()",
            &[],
        )
        .await?;
        let inserted = tx
            .execute(
                "INSERT INTO saml_seen_assertions (provider_id, assertion_id, expires_at)
                 VALUES ($1, $2, now() + make_interval(secs => $3::double precision))
                 ON CONFLICT (provider_id, assertion_id) DO NOTHING",
                &[&provider_id, &id, &secs],
            )
            .await?;
        tx.commit().await?;
        Ok(inserted == 1)
    }

    /// Records a refused request of a user, or of no user.
    pub async fn refused(
        &self,
        actor: Option<&str>,
        path: &str,
        client_addr: &str,
        detail: &str,
    ) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let path: String = path.chars().take(200).collect();
        let path = path.as_str();
        event(
            &*client,
            "refused",
            actor,
            Some(path),
            Some(client_addr),
            Some(detail),
        )
        .await
    }

    /// Page of sign-in and auth audit events, newest first.
    pub async fn auth_events(&self, limit: u32, before: Option<i64>) -> Result<AuthEventPage> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let limit = i64::from(limit.clamp(1, 1000));
        let rows = client
            .query(
                &format!(
                    "SELECT id, {}, event, actor, subject, client, detail FROM auth_events
                     WHERE ($1::bigint IS NULL OR id < $1) ORDER BY id DESC LIMIT $2",
                    time("at")
                ),
                &[&before, &(limit + 1)],
            )
            .await?;
        let events: Vec<AuthEvent> = rows
            .iter()
            .take(limit as usize)
            .map(|r| AuthEvent {
                id: r.get(0),
                at: r.get(1),
                event: r.get(2),
                actor: r.get(3),
                subject: r.get(4),
                client: r.get(5),
                detail: r.get(6),
            })
            .collect();
        let next_before = (rows.len() as i64 > limit)
            .then(|| events.last().map(|e| e.id))
            .flatten();
        Ok(AuthEventPage {
            events,
            next_before,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_password() -> String {
        new_secret("").unwrap().0
    }

    #[test]
    fn resolve_access_unions_tiers_and_respects_table_grants() {
        let fib_only = TierGrant {
            name: "fib-reader".into(),
            scopes: vec![SCOPE_TWIN_TABLES.into()],
            allowed_tables: Some(vec!["fib".into()]),
            default_own_tokens: false,
        };
        let mcp_only = TierGrant {
            name: TIER_MCP_ACCESS.into(),
            scopes: vec![SCOPE_MCP.into()],
            allowed_tables: None,
            default_own_tokens: false,
        };
        let r = resolve_access(&[fib_only.clone(), mcp_only], false);
        assert_eq!(r.tiers, ["fib-reader", "mcp-access"]);
        assert_eq!(r.scopes, [SCOPE_TWIN_TABLES, SCOPE_MCP]);
        // mcp-access has no table scope, so it must not widen fib-only tables.
        assert_eq!(r.allowed_tables, Some(vec!["fib".into()]));

        let bgp_only = TierGrant {
            name: "bgp-reader".into(),
            scopes: vec![SCOPE_TWIN_TABLES.into()],
            allowed_tables: Some(vec!["bgp-sessions".into()]),
            default_own_tokens: false,
        };
        let r2 = resolve_access(&[fib_only.clone(), bgp_only], true);
        assert_eq!(
            r2.allowed_tables,
            Some(vec!["bgp-sessions".into(), "fib".into()])
        );
        assert!(r2.scopes.contains(&SCOPE_TOKENS_OWN.to_string()));

        let all_tables = TierGrant {
            name: TIER_READ_ALL.into(),
            scopes: vec![SCOPE_TWIN_TABLES.into()],
            allowed_tables: None,
            default_own_tokens: false,
        };
        let r3 = resolve_access(&[fib_only, all_tables], false);
        assert_eq!(r3.allowed_tables, None);
    }

    #[test]
    fn token_intersection_strips_own_tokens_and_intersects_tables() {
        let access = ResolvedAccess {
            tiers: vec!["custom".into()],
            scopes: vec![
                SCOPE_TWIN_QUERY.into(),
                SCOPE_TWIN_TABLES.into(),
                SCOPE_TOKENS_OWN.into(),
            ],
            allowed_tables: Some(vec!["bgp-sessions".into(), "fib".into()]),
        };
        let (scopes, tables) = intersect_token(
            &access,
            &[
                SCOPE_TWIN_TABLES.into(),
                SCOPE_TOKENS_OWN.into(),
                SCOPE_ADMIN.into(),
            ],
            Some(&["fib".into(), "routes".into()]),
        );
        assert_eq!(scopes, [SCOPE_TWIN_TABLES]);
        assert_eq!(tables, Some(vec!["fib".into()]));
    }

    #[test]
    fn a_password_hash_verifies_only_its_password() {
        let p = test_password();
        let h = hash_password(&p).unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password(&p, &h));
        assert!(!verify_password(&p[..p.len() - 1], &h));
        assert!(hash_password(&p[..MIN_PASSWORD - 1]).is_err());
    }

    #[test]
    fn a_secret_has_its_prefix_and_its_hash() {
        let (t, h) = new_secret(TOKEN_PREFIX).unwrap();
        assert!(t.starts_with("rsim_") && t.len() == 5 + 64);
        assert_eq!(h, secret_hash(&t));
        let (u, _) = new_secret(TOKEN_PREFIX).unwrap();
        assert_ne!(t, u);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[tokio::test]
    async fn sessions_and_tokens_expire() {
        let Some(db) = crate::test_database("auth_expiry").await else {
            return;
        };
        let hash = hash_password(&test_password()).unwrap();
        let (_, idle) = new_secret("").unwrap();
        let admin = db.setup("admin", &hash, &idle, "192.0.2.1").await.unwrap();
        let (_, old) = new_secret("").unwrap();
        db.start_session(admin.user_id, "admin", &old, "192.0.2.1")
            .await
            .unwrap();
        let (_, fresh) = new_secret("").unwrap();
        db.start_session(admin.user_id, "admin", &fresh, "192.0.2.1")
            .await
            .unwrap();
        db.batch(&format!(
            "UPDATE sessions SET last_used_at = now() - interval '13 hours'
             WHERE token_hash = '\\x{}';
             UPDATE sessions SET created_at = now() - interval '8 days'
             WHERE token_hash = '\\x{}'",
            hex(&idle),
            hex(&old)
        ))
        .await
        .unwrap();
        assert_eq!(db.session(&idle).await.unwrap(), None);
        assert_eq!(db.session(&old).await.unwrap(), None);
        assert!(db.session(&fresh).await.unwrap().is_some());

        let (_, t) = new_secret(TOKEN_PREFIX).unwrap();
        let token_scopes: Vec<String> = TOKEN_SCOPES.iter().map(|s| (*s).to_string()).collect();
        db.create_token(
            &admin,
            &CreateTokenInput {
                name: "short",
                scopes: &token_scopes,
                allowed_tables: None,
                expires_days: Some(1),
                token_hash: &t,
            },
        )
        .await
        .unwrap();
        assert!(db.api_token(&t).await.unwrap().is_some());
        db.batch(&format!(
            "UPDATE api_tokens SET expires_at = now() - interval '1 second'
             WHERE token_hash = '\\x{}'",
            hex(&t)
        ))
        .await
        .unwrap();
        assert_eq!(db.api_token(&t).await.unwrap(), None);
    }

    #[tokio::test]
    async fn the_database_holds_the_hash_of_a_token_and_not_its_text() {
        let Some(db) = crate::test_database("auth_hash_only").await else {
            return;
        };
        let password = test_password();
        let hash = hash_password(&password).unwrap();
        let (session, session_hash) = new_secret("").unwrap();
        let admin = db
            .setup("admin", &hash, &session_hash, "192.0.2.1")
            .await
            .unwrap();
        let (token, token_hash) = new_secret(TOKEN_PREFIX).unwrap();
        let token_scopes: Vec<String> = TOKEN_SCOPES.iter().map(|s| (*s).to_string()).collect();
        db.create_token(
            &admin,
            &CreateTokenInput {
                name: "t",
                scopes: &token_scopes,
                allowed_tables: None,
                expires_days: None,
                token_hash: &token_hash,
            },
        )
        .await
        .unwrap();
        let mut slot = db.client.lock().await;
        let c: &tokio_postgres::Client = db.client(&mut slot).await.unwrap();
        for (table, text, hash) in [
            ("api_tokens", &token, &token_hash),
            ("sessions", &session, &session_hash),
        ] {
            let count = |v: Vec<u8>| {
                let sql = format!("SELECT count(*) FROM {table} WHERE token_hash = $1");
                async move { c.query_one(&sql, &[&v]).await.unwrap().get::<_, i64>(0) }
            };
            assert_eq!(count(hash.clone()).await, 1, "{table}");
            assert_eq!(count(text.as_bytes().to_vec()).await, 0, "{table}");
            let row = c
                .query_one(&format!("SELECT count(*) FROM {table} WHERE position($1::bytea in token_hash) > 0 OR position(convert_to($2, 'UTF8') in token_hash) > 0"), &[&text.as_bytes(), &text])
                .await
                .unwrap();
            assert_eq!(row.get::<_, i64>(0), 0, "{table}");
        }
        let users = c
            .query_one("SELECT password_hash FROM users", &[])
            .await
            .unwrap();
        let stored: String = users.get(0);
        assert!(stored.starts_with("$argon2id$") && !stored.contains(&password));
    }

    #[tokio::test]
    async fn a_failed_sign_in_keeps_no_text_that_is_not_a_user_name() {
        let Some(db) = crate::test_database("auth_failure_name").await else {
            return;
        };
        db.begin_sign_in("My Secret Password 1", "192.0.2.9")
            .await
            .unwrap();
        db.sign_in_failed("My Secret Password 1", "192.0.2.9")
            .await
            .unwrap();
        {
            let mut slot = db.client.lock().await;
            let c = db.client(&mut slot).await.unwrap();
            let names: Vec<String> = c
                .query("SELECT name FROM login_failures", &[])
                .await
                .unwrap()
                .iter()
                .map(|r| r.get(0))
                .collect();
            assert_eq!(names, [""]);
        }
        db.sign_in_failed("admin", "192.0.2.9").await.unwrap();
        let page = db.auth_events(10, None).await.unwrap();
        let subjects: Vec<Option<String>> = page.events.iter().map(|e| e.subject.clone()).collect();
        assert_eq!(subjects, [Some("admin".to_string()), None]);
    }

    #[test]
    fn user_and_tier_names() {
        assert!(valid_user_name("chris"));
        assert!(valid_user_name("ops.bot@home"));
        assert!(!valid_user_name("Chris"));
        assert!(!valid_user_name(".x"));
        assert!(!valid_user_name(""));
        assert!(valid_tier_name("change-assessor"));
        assert!(!valid_tier_name("bad@tier"));
        assert!(valid_provider_slug("corp-oidc"));
        assert!(!valid_provider_slug("corp_oidc"));
    }
}
