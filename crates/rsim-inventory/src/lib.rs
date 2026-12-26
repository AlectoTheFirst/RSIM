//! The inventory of rsim in PostgreSQL: the device groups, the devices, the
//! credential references, the routes, the Equinix bindings, the inventory
//! version, the audit log, the users of `rsim-api` with their access
//! tiers, SSO providers, group mappings, sessions and API tokens, and the
//! named scenarios, the guardrail suites and the Git sources of `rsim-api`.
//!
//! `rsim-api` writes the inventory and `rsim-collect` reads it at the start
//! of each cycle. The engine does not read it. A credential names a key of
//! the env file of the collector, or it is managed: the database holds its
//! kind, its user and its secret, sealed by the secret key of [`SecretKey`],
//! and no reader of the inventory gives the secret back.
//!
//! The schema is in `migrations/`, applied in order by [`Db::migrate_installation`],
//! which records each version in the table `schema_migrations`.

pub mod audit;
#[cfg(target_os = "linux")]
pub mod authority;
#[cfg(target_os = "linux")]
pub mod backup;
#[cfg(target_os = "linux")]
pub mod device_trust;
#[cfg(target_os = "linux")]
pub mod installation;
#[cfg(target_os = "linux")]
pub mod jobs;
#[cfg(target_os = "linux")]
pub mod lease;
#[cfg(target_os = "linux")]
pub mod pilot;
#[cfg(target_os = "linux")]
pub mod publication;
#[cfg(target_os = "linux")]
pub mod recovery;
#[cfg(target_os = "linux")]
pub mod rotation;
#[cfg(target_os = "linux")]
pub mod runtime;
#[cfg(target_os = "linux")]
pub use db::witness;
pub mod custody;
mod db;
pub mod env;
mod resolve;
mod secret;
#[cfg(target_os = "linux")]
pub use secret::scoped;
pub mod security;
mod types;

pub use db::{
    AccessTier, Account, AdminTokenInfo, Attempt, AuthEvent, AuthEventPage, AuthSettings,
    AuthSource, BUILT_IN_TIERS, COLLECT_CHANNEL, Change, CreateTokenInput,
    DEFAULT_SSO_TOKEN_MAX_DAYS, DRAFT_LIFE, Db, Error, FederatedSignIn, FederatedSignInInput,
    GithubScenario, GithubScenarioWrite, GithubSource, GithubSourceInput, GithubSync, GroupMapping,
    GroupMappingInput, MAX_DRAFTS_PER_USER, MAX_PASSWORD, MIGRATIONS, NewScenario, Principal,
    PutTierInput, PutUserInput, SCOPE_ADMIN, SCOPE_INVENTORY_COLLECT, SCOPE_INVENTORY_PINS,
    SCOPE_INVENTORY_READ, SCOPE_INVENTORY_WRITE, SCOPE_MCP, SCOPE_TOKENS_OWN, SCOPE_TWIN_CLAIMS,
    SCOPE_TWIN_CONFIG, SCOPE_TWIN_COVERAGE, SCOPE_TWIN_EXPORT, SCOPE_TWIN_QUERY,
    SCOPE_TWIN_SOURCES, SCOPE_TWIN_TABLES, SCOPE_TWIN_TOPOLOGY, SCOPE_WHATIF_READ,
    SCOPE_WHATIF_WRITE, SCOPES, SESSION_MAX_SECONDS, ScenarioRow, ScenarioWrite, SecretChange,
    SsoProtocol, SsoProvider, SsoProviderInput, SsoProviderPublic, SsoProviderRecord, SuiteRow,
    TIER_ADMIN, TIER_CHANGE_ASSESSOR, TIER_MCP_ACCESS, TIER_READ_ALL, TIER_SRE, TIER_SUPERUSER,
    TOKEN_PREFIX, TOKEN_SCOPES, TokenInfo, User, Via, check_password, hash_password,
    import_changes, new_secret, schema_version, secret_hash, valid_provider_slug, valid_tier_name,
    valid_user_name, verified_connection, verify_nothing, verify_password,
};
pub use resolve::{
    DEFAULT_BRANCH, DEFAULT_CONCURRENCY, DEFAULT_INTERVAL_SECONDS, DEFAULT_PAGE_SIZE,
    DEFAULT_PAGED_SECTION_TIMEOUT_SECONDS, DEFAULT_REFRESH_SECONDS,
    DEFAULT_REQUEST_TIMEOUT_SECONDS, DEFAULT_SCHEMA_PROFILE, DEFAULT_SECTION_TIMEOUT_SECONDS,
    DEFAULT_TIMEOUT_SECONDS, EQUINIX_DEFAULT_SECONDS, INFRAHUB_DEFAULT_PAGE_SIZE, Origin, Resolved,
    ResolvedDevice, ResolvedDevices, ResolvedSettings, default_interval_seconds, default_page_size,
    default_timeout_seconds, default_tls_trust, resolve_device, resolve_settings,
};
pub use secret::{GithubSecret, KEY_VAR, MAX_SECRET, Sealed, SecretInput, SecretKey};
pub use types::{
    Action, AuditPage, AuditRecord, Bindings, COLLECTOR_VENDORS, CaptureBgp, Collection,
    CollectionMode, CollectorTransport, Credential, CredentialKind, CredentialSource,
    DEFAULT_HISTORY_DAYS, Device, EdgeDeviceBinding, FabricPortBinding, Group, Ha, IgnoredDevice,
    ImportSites, Inventory, JumpHost, NetworkEdge, NxosJson, Route, SITE_SOURCE_MANUAL, Settings,
    Site, SshAlgorithms, SshMode, TlsTrust, infrahub_site_source, valid_device_name, valid_name,
    valid_site_source,
};

/// The environment variable of the URL of the inventory database.
pub const URL_VAR: &str = "RSIM_INVENTORY_URL";
/// The environment variable of the PEM file of the CA bundle of the
/// inventory database.
pub const CA_FILE_VAR: &str = "RSIM_INVENTORY_CA_FILE";
/// The environment variable of the URL of the database of the SQL tests.
pub const TEST_URL_VAR: &str = "RSIM_TEST_DATABASE_URL";

/// A database of a test in its own schema, migrated. `None`, with a line on
/// stderr, if `RSIM_TEST_DATABASE_URL` is not set. Each name gets a new
/// empty schema, so tests that run at the same time do not share records.
pub async fn test_database(name: &str) -> Option<Db> {
    let Ok(url) = std::env::var(TEST_URL_VAR) else {
        eprintln!("skipped {name}: {TEST_URL_VAR} is not set");
        return None;
    };
    let schema = format!(
        "t_{}_{}",
        name.chars()
            .map(|c| if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            })
            .collect::<String>(),
        std::process::id()
    );
    let ca = std::fs::read_to_string(std::env::var(CA_FILE_VAR).expect("test database CA path"))
        .expect("test database CA");
    let admin = Db::new(&url, Some(&ca)).expect("the test database URL");
    admin
        .batch(&format!(
            "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}"
        ))
        .await
        .expect("the schema of the test");
    let mut config: tokio_postgres::Config = url.parse().expect("the test database URL");
    config.options(format!("-c search_path={schema}"));
    let db = Db::with_config(config, Some(&ca)).expect("the test database");
    db.migrate().await.expect("the migrations");
    Some(db)
}
