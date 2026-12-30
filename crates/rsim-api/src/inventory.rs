//! The inventory routes: the device groups, the devices with their
//! inherited settings resolved, the credentials, the routes, the jump
//! hosts, the Equinix bindings, the sites, the ignored devices, the
//! settings of the collector, the SSH host key pins of the newest snapshot
//! and the audit log. A write is one transaction of the inventory database
//! with its audit records. The secret of a managed credential comes only in
//! a PUT body; the server seals it with its secret key, and no answer gives
//! it back.

pub(crate) mod sites;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rsim_contract::schema;
use rsim_inventory::{
    AuditPage, Bindings, COLLECTOR_VENDORS, Change, Collection, CollectorTransport, Credential,
    CredentialKind, CredentialSource, Db, Device, EdgeDeviceBinding, Error, FabricPortBinding,
    Group, IgnoredDevice, Inventory, JumpHost, ResolvedDevice, ResolvedDevices, Route,
    SITE_SOURCE_MANUAL, SecretInput, SecretKey, Settings, Site,
};
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::handler::{Request, Response, State};
use crate::openapi::Route as ApiRoute;
use crate::problem::{Problem, problem};

/// The actor of the audit records of a server with no sign-in.
pub const ACTOR: &str = "rsim-api";

/// The default of the longest wait for one call of the inventory database:
/// the wait for the connection, the connect and the statements.
pub const DB_CALL_LIMIT: Duration = Duration::from_secs(5);

fn parse_url(url: &str) -> Result<tokio_postgres::Config, Error> {
    url.parse::<tokio_postgres::Config>()
        .map_err(|e| Error::Invalid(format!("the inventory URL: {e}")))
}

/// The inventory database of a URL with the limits of [`connection_limits`]
/// and [`statement_limit`].
pub fn database(url: &str, ca_pem: Option<&str>, limit: Duration) -> Result<Db, Error> {
    let mut config = parse_url(url)?;
    connection_limits(&mut config, limit);
    statement_limit(&mut config, limit);
    Db::with_config(config, ca_pem)
}

/// The inventory database of a URL for the migrations at the start, with
/// the limits of [`connection_limits`] and no statement limit.
pub fn migration_database(url: &str, ca_pem: Option<&str>, limit: Duration) -> Result<Db, Error> {
    let mut config = parse_url(url)?;
    connection_limits(&mut config, limit);
    Db::with_config(config, ca_pem)
}

/// Sets `limit` as the time limit of the TCP connect, of sent data with no
/// acknowledgement (Linux only) and of the idle time before each keepalive
/// probe. A keepalive time is a number of seconds, at least 1. A value that
/// `config` holds stays.
pub fn connection_limits(config: &mut tokio_postgres::Config, limit: Duration) {
    if config.get_connect_timeout().is_none() {
        config.connect_timeout(limit);
    }
    if config.get_tcp_user_timeout().is_none() {
        config.tcp_user_timeout(limit);
    }
    let probe = Duration::from_secs(limit.as_secs().max(1));
    if config.get_keepalives_idle() == tokio_postgres::Config::new().get_keepalives_idle() {
        config.keepalives_idle(probe);
    }
    if config.get_keepalives_interval().is_none() {
        config.keepalives_interval(probe);
    }
}

/// Adds the session setting `statement_timeout` of `limit` to the options
/// of `config`. The database then ends a statement that runs or waits for
/// a lock longer than `limit`. A `statement_timeout` that the options hold
/// stays.
pub fn statement_limit(config: &mut tokio_postgres::Config, limit: Duration) {
    let old = config.get_options().unwrap_or_default();
    if old.contains("statement_timeout") {
        return;
    }
    let options = format!("{old} -c statement_timeout={}", limit.as_millis().max(1));
    config.options(options.trim_start());
}

/// A handle shares the configured duration, never the running clock.
#[derive(Clone, Debug)]
pub(crate) struct CallLimit {
    limit: Duration,
}

/// Synchronous computation performed between statements of a single call.
#[derive(Default)]
pub(crate) struct Work(Cell<Duration>);

impl Work {
    pub(crate) fn measure<T>(&self, f: impl FnOnce() -> T) -> T {
        let start = Instant::now();
        let value = f();
        self.0.set(self.0.get() + start.elapsed());
        value
    }
}

impl CallLimit {
    pub(crate) fn new(limit: Duration) -> Self {
        CallLimit { limit }
    }

    pub(crate) fn call<T, E: From<Error>>(
        &self,
        rt: &tokio::runtime::Handle,
        f: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        self.call_with_work(rt, async |_| f.await)
    }

    /// The budget includes connection acquisition and each statement. A
    /// timeout drops the future and releases its connection guard. Only the
    /// caller performing the computation can extend its own deadline.
    fn call_with_work<T, E: From<Error>>(
        &self,
        rt: &tokio::runtime::Handle,
        call: impl AsyncFnOnce(&Work) -> Result<T, E>,
    ) -> Result<T, E> {
        rt.block_on(async {
            let start = Instant::now();
            let work = Work::default();
            let end = || start + self.limit + work.0.get();
            let f = call(&work);
            tokio::pin!(f);
            loop {
                if let Ok(r) = tokio::time::timeout_at(end(), &mut f).await {
                    return r;
                }
                if Instant::now() >= end() {
                    return Err(Error::Database(format!(
                        "the inventory database gave no answer in {} s",
                        self.limit.as_secs_f64()
                    ))
                    .into());
                }
            }
        })
    }
}

/// The inventory database of a server, the runtime of its connection and
/// the time limit of each call. The handler runs on a worker thread and
/// waits for each call.
#[derive(Clone, Debug)]
pub struct InventoryHandle {
    db: Arc<Db>,
    rt: tokio::runtime::Handle,
    key: Option<Arc<SecretKey>>,
    limit: CallLimit,
}

impl InventoryHandle {
    pub fn new(db: Arc<Db>, rt: tokio::runtime::Handle) -> Self {
        InventoryHandle {
            db,
            rt,
            key: None,
            limit: CallLimit::new(DB_CALL_LIMIT),
        }
    }

    /// The handle with the key that seals the secrets of the managed
    /// credentials.
    pub fn with_secret_key(mut self, key: SecretKey) -> Self {
        self.key = Some(Arc::new(key));
        self
    }

    /// The handle with the time limit `limit` for each call of the
    /// inventory database.
    pub fn with_time_limit(mut self, limit: Duration) -> Self {
        self.limit = CallLimit::new(limit);
        self
    }

    /// Waits for one call of the inventory database, at most the time
    /// limit of the handle ([`CallLimit::call`]).
    pub(crate) fn run<T, E: From<Error>>(
        &self,
        f: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        self.limit.call(&self.rt, f)
    }

    pub(crate) fn run_with_work<T, E: From<Error>>(
        &self,
        call: impl AsyncFnOnce(&Work) -> Result<T, E>,
    ) -> Result<T, E> {
        self.limit.call_with_work(&self.rt, call)
    }

    /// Waits for a future that is no call of the inventory database, such
    /// as an outbound HTTP request with its own timeout.
    pub(crate) fn wait<F: Future>(&self, f: F) -> F::Output {
        self.rt.block_on(f)
    }

    /// The inventory database.
    pub(crate) fn db(&self) -> &Db {
        &self.db
    }

    /// The secret key that seals managed credentials and SSO client secrets.
    pub(crate) fn secret_key(&self) -> Option<&SecretKey> {
        self.key.as_deref()
    }
}

/// Write result
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WrittenOut {
    pub version: u64,
}

/// Collection request
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CollectOut {
    /// Requested devices
    pub devices: Vec<String>,
}

/// Site import request
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SiteImportOut {
    /// Requested device
    pub device: String,
}

/// Pin replacement request
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PinReplacementOut {
    /// Requested device
    pub device: String,
}

/// Device
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Device")]
pub struct DeviceRecord {
    #[serde(default)]
    pub name: String,
    /// Device group
    pub group: String,
    /// Address
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Controller site
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_site: Option<String>,
    /// Other names
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_names: Vec<String>,
    /// Device settings
    #[serde(default)]
    pub settings: Settings,
    /// Site source
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("readOnly" = true))]
    pub site_source: Option<String>,
}

impl DeviceRecord {
    fn new(device: Device, site_source: Option<String>) -> Self {
        let Device {
            name,
            group,
            address,
            site,
            location,
            console_site,
            other_names,
            settings,
        } = device;
        DeviceRecord {
            name,
            group,
            address,
            site,
            location,
            console_site,
            other_names,
            settings,
            site_source,
        }
    }

    /// The device of a PUT body. A PUT does not write `site_source`.
    fn device(self) -> Device {
        Device {
            name: self.name,
            group: self.group,
            address: self.address,
            site: self.site,
            location: self.location,
            console_site: self.console_site,
            other_names: self.other_names,
            settings: self.settings,
        }
    }
}

/// Inventory
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "Inventory")]
pub struct InventoryOut {
    /// Version
    pub version: u64,
    pub credentials: Vec<Credential>,
    pub jump_hosts: Vec<JumpHost>,
    pub routes: Vec<Route>,
    pub groups: Vec<Group>,
    pub devices: Vec<DeviceRecord>,
    pub bindings: Bindings,
    pub collection: Collection,
    pub sites: Vec<Site>,
}

impl InventoryOut {
    /// The inventory with the sites and, by device name, the site source
    /// of each device that has one.
    fn new(inv: Inventory, sites: Vec<Site>, mut sources: BTreeMap<String, String>) -> Self {
        let Inventory {
            version,
            credentials,
            jump_hosts,
            routes,
            groups,
            devices,
            bindings,
            collection,
        } = inv;
        let devices = devices
            .into_iter()
            .map(|d| {
                let source = sources.remove(&d.name);
                DeviceRecord::new(d, source)
            })
            .collect();
        InventoryOut {
            version,
            credentials,
            jump_hosts,
            routes,
            groups,
            devices,
            bindings,
            collection,
            sites,
        }
    }
}

/// The inventory with the sites and the site source of each device, at one
/// inventory version. Each write of a site or of a site source increases
/// the version, so the reads start again when the version changes between
/// them.
async fn read(db: &Db) -> Result<InventoryOut, Error> {
    loop {
        let inv = db.load().await?;
        let sites = db.sites().await?;
        let sources = db.site_sources().await?;
        if db.version().await? == inv.version {
            return Ok(InventoryOut::new(inv, sites, sources));
        }
    }
}

/// Credential body
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CredentialPut {
    /// Name
    #[serde(default)]
    pub name: String,
    pub source: CredentialSource,
    /// Env key
    #[serde(default)]
    pub key: Option<String>,
    /// Secret kind
    #[serde(default)]
    pub kind: Option<CredentialKind>,
    /// User
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// Revision
    #[serde(default)]
    pub secret_revision: Option<u64>,
    /// Secret
    #[serde(default)]
    pub secret: Option<SecretInput>,
}

impl CredentialPut {
    fn split(self) -> (Credential, Option<SecretInput>) {
        (
            Credential {
                name: self.name,
                source: self.source,
                key: self.key,
                kind: self.kind,
                user: self.user,
                description: self.description,
                secret_revision: None,
            },
            self.secret,
        )
    }
}

/// Secret key
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SecretKeyOut {
    /// Secret key present
    pub present: bool,
}

/// Device groups
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct GroupsOut {
    pub version: u64,
    pub groups: Vec<Group>,
}

/// Collector settings
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CollectionOut {
    pub version: u64,
    pub collection: Collection,
}

/// Credentials
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CredentialsOut {
    pub version: u64,
    pub credentials: Vec<Credential>,
}

/// Routes
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RoutesOut {
    pub version: u64,
    pub routes: Vec<Route>,
}

/// Jump hosts
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct JumpHostsOut {
    pub version: u64,
    pub jump_hosts: Vec<JumpHost>,
}

/// Bindings
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BindingsOut {
    pub version: u64,
    pub bindings: Bindings,
}

/// Sites
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SitesOut {
    pub version: u64,
    pub sites: Vec<Site>,
}

/// SSH pin
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SshPin {
    pub device: String,
    /// Host
    pub address: String,
    pub port: u16,
    /// Key type
    pub key_type: String,
    /// SHA-256 fingerprint
    pub fingerprint: String,
    pub snapshot: String,
}

/// SSH pins
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SshPinsOut {
    pub version: u64,
    pub pins: Vec<SshPin>,
}

/// The pin of each inventory device of a vendor with an SSH collector whose
/// manifest in the newest snapshot of the store holds one, in name order. A
/// server with no store and a data folder with no store give no pin.
fn ssh_pins(state: &State, inv: &Inventory) -> Result<SshPinsOut, Problem> {
    let ssh = |vendor: &str| {
        COLLECTOR_VENDORS
            .iter()
            .any(|(v, t)| *v == vendor && *t == CollectorTransport::Ssh)
    };
    let devices: Vec<&str> = inv
        .devices
        .iter()
        .filter(|d| inv.group(&d.group).is_some_and(|g| ssh(&g.vendor)))
        .map(|d| d.name.as_str())
        .collect();
    let snapshot = match &state.settings.store {
        Some(folder) if !rsim_cli::commands::new_data_folder(folder) => {
            rsim_cli::commands::open_store(folder)
                .and_then(|store| {
                    store.latest().map_err(|e| {
                        rsim_cli::QueryError::new(rsim_cli::ErrorCode::Store, e.to_string())
                    })
                })
                .map_err(crate::handler::from_query_error)?
        }
        _ => None,
    };
    let mut pins = Vec::new();
    if let Some(snap) = snapshot {
        let name = rsim_contract::twin::snapshot_name(snap.manifest.time);
        for d in devices {
            let Some(pin) = snap.devices.get(d).and_then(|m| m.ssh_host_key.as_ref()) else {
                continue;
            };
            pins.push(SshPin {
                device: d.to_string(),
                address: pin.address.clone(),
                port: pin.port,
                key_type: pin.key_type.clone(),
                fingerprint: pin.fingerprint.clone(),
                snapshot: name.clone(),
            });
        }
    }
    pins.sort_by(|a, b| a.device.cmp(&b.device));
    Ok(SshPinsOut {
        version: inv.version,
        pins,
    })
}

/// Ignored devices
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct IgnoredDevicesOut {
    pub version: u64,
    pub devices: Vec<IgnoredDevice>,
}

/// The ignored devices at one inventory version.
async fn ignored(db: &Db) -> Result<IgnoredDevicesOut, Error> {
    loop {
        let version = db.version().await?;
        let devices = db.ignored_devices().await?;
        if db.version().await? == version {
            return Ok(IgnoredDevicesOut { version, devices });
        }
    }
}

/// Collector vendor
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct VendorOut {
    pub vendor: String,
    pub transport: CollectorTransport,
}

/// Collector vendors
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct VendorsOut {
    pub vendors: Vec<VendorOut>,
}

fn vendors() -> VendorsOut {
    VendorsOut {
        vendors: COLLECTOR_VENDORS
            .iter()
            .map(|(v, t)| VendorOut {
                vendor: (*v).to_string(),
                transport: *t,
            })
            .collect(),
    }
}

const ONE: &[(&str, &str)] = &[];

/// The inventory routes, in a fixed order.
pub const ROUTES: &[ApiRoute] = &[
    ApiRoute {
        method: "get",
        path: "/v1/inventory",
        id: "getInventory",
        summary: "Inventory",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<InventoryOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/vendors",
        id: "listVendors",
        summary: "Collector vendors",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<VendorsOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/collection",
        id: "getCollection",
        summary: "Collector settings",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<CollectionOut>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/inventory/collection",
        id: "putCollection",
        summary: "Put collector settings",
        query: ONE,
        body: &[schema::<Collection>],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/groups",
        id: "listGroups",
        summary: "Device groups",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<GroupsOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/groups/{group}",
        id: "getGroup",
        summary: "Device group",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<Group>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/inventory/groups/{group}",
        id: "putGroup",
        summary: "Put device group",
        query: ONE,
        body: &[schema::<Group>],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/inventory/groups/{group}",
        id: "deleteGroup",
        summary: "Delete device group",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "post",
        path: "/v1/inventory/groups/{group}/collect",
        id: "collectGroup",
        summary: "Collect the devices of a group now",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<CollectOut>]),
    },
    ApiRoute {
        method: "post",
        path: "/v1/inventory/devices/{device}/collect",
        id: "collectDevice",
        summary: "Collect a device now",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<CollectOut>]),
    },
    ApiRoute {
        method: "post",
        path: "/v1/inventory/devices/{device}/import-sites",
        id: "importSites",
        summary: "Import the sites of a device now",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<SiteImportOut>]),
    },
    ApiRoute {
        method: "post",
        path: "/v1/inventory/devices/{device}/replace-pin",
        id: "replacePin",
        summary: "Replace the SSH pin of a device",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<PinReplacementOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/devices",
        id: "listDevices",
        summary: "Devices",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<ResolvedDevices>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/devices/{device}",
        id: "getDevice",
        summary: "Device",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<ResolvedDevice>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/inventory/devices/{device}",
        id: "putDevice",
        summary: "Put device",
        query: ONE,
        body: &[schema::<DeviceRecord>],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/inventory/devices/{device}",
        id: "deleteDevice",
        summary: "Delete device",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/credentials",
        id: "listCredentials",
        summary: "Credentials",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<CredentialsOut>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/inventory/credentials/{credential}",
        id: "putCredential",
        summary: "Put credential",
        query: ONE,
        body: &[schema::<CredentialPut>],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/inventory/credentials/{credential}",
        id: "deleteCredential",
        summary: "Delete credential",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/secret-key",
        id: "getSecretKey",
        summary: "Secret key",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<SecretKeyOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/routes",
        id: "listRoutes",
        summary: "Routes",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<RoutesOut>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/inventory/routes/{route}",
        id: "putRoute",
        summary: "Put route",
        query: ONE,
        body: &[schema::<Route>],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/inventory/routes/{route}",
        id: "deleteRoute",
        summary: "Delete route",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/jump-hosts",
        id: "listJumpHosts",
        summary: "Jump hosts",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<JumpHostsOut>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/inventory/jump-hosts/{jump_host}",
        id: "putJumpHost",
        summary: "Put jump host",
        query: ONE,
        body: &[schema::<JumpHost>],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/inventory/jump-hosts/{jump_host}",
        id: "deleteJumpHost",
        summary: "Delete jump host",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/bindings",
        id: "listBindings",
        summary: "Bindings",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<BindingsOut>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/inventory/bindings/fabric-ports/{account}/{fabric_port}",
        id: "putFabricPortBinding",
        summary: "Bind Fabric port",
        query: ONE,
        body: &[schema::<FabricPortBinding>],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/inventory/bindings/fabric-ports/{account}/{fabric_port}",
        id: "deleteFabricPortBinding",
        summary: "Delete Fabric port binding",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/inventory/bindings/edge-devices/{account}/{edge_device}",
        id: "putEdgeDeviceBinding",
        summary: "Bind Network Edge device",
        query: ONE,
        body: &[schema::<EdgeDeviceBinding>],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/inventory/bindings/edge-devices/{account}/{edge_device}",
        id: "deleteEdgeDeviceBinding",
        summary: "Delete Network Edge device binding",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/sites",
        id: "listSites",
        summary: "Sites",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<SitesOut>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/inventory/sites/{site}",
        id: "putSite",
        summary: "Put site",
        query: ONE,
        body: &[schema::<Site>],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/inventory/sites/{site}",
        id: "deleteSite",
        summary: "Delete site",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/ssh-pins",
        id: "listSshPins",
        summary: "SSH pins",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<SshPinsOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/ignored-devices",
        id: "listIgnoredDevices",
        summary: "Ignored devices",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<IgnoredDevicesOut>]),
    },
    ApiRoute {
        method: "put",
        path: "/v1/inventory/ignored-devices/{device}",
        id: "ignoreDevice",
        summary: "Ignore device",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "delete",
        path: "/v1/inventory/ignored-devices/{device}",
        id: "stopIgnoringDevice",
        summary: "Stop ignoring device",
        query: ONE,
        body: &[],
        ok: (200, &[schema::<WrittenOut>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/audit",
        id: "listAudit",
        summary: "Audit log",
        query: &[("limit", "Page size"), ("before", "Before id")],
        body: &[],
        ok: (200, &[schema::<AuditPage>]),
    },
];

pub(crate) fn from_error(e: Error) -> Problem {
    match e {
        Error::NotFound(d) => problem(404, "not_found", d),
        Error::Conflict(d) => problem(409, "conflict", d),
        Error::Invalid(d) => problem(422, "invalid_record", d),
        Error::Schema(d) | Error::Database(d) => {
            eprintln!("inventory database: {d}");
            problem(
                503,
                "inventory_unavailable",
                "inventory database not usable".into(),
            )
        }
    }
}

pub(crate) fn json_out<T: Serialize>(v: &T) -> Response {
    json_bytes(rsim_contract::json::to_text(v, false).into_bytes())
}

pub(crate) fn json_bytes(body: Vec<u8>) -> Response {
    Response {
        status: 200,
        headers: vec![
            ("content-type".into(), "application/json".into()),
            ("cache-control".into(), "no-store".into()),
        ],
        body,
    }
}

/// A path segment with its percent encoding decoded.
pub(crate) fn decode(seg: &str) -> Result<String, Problem> {
    let b = seg.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = |c: u8| char::from(c).to_digit(16);
            match (
                b.get(i + 1).copied().and_then(hex),
                b.get(i + 2).copied().and_then(hex),
            ) {
                (Some(h), Some(l)) => {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                    continue;
                }
                _ => {
                    return Err(problem(
                        400,
                        "bad_request",
                        format!("{seg} is not a valid segment"),
                    ));
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| problem(400, "bad_request", format!("{seg} is not UTF-8")))
}

/// The body of a PUT, with the name of the path. A name in the body must be
/// the name of the path.
pub(crate) fn body<T: DeserializeOwned>(req: &Request) -> Result<T, Problem> {
    serde_json::from_slice(&req.body).map_err(|e| {
        problem(
            422,
            "invalid_body",
            format!("the body is not a valid record: {e}"),
        )
    })
}

fn named(field: &mut String, path: &str, what: &str) -> Result<(), Problem> {
    if field.is_empty() {
        *field = path.to_string();
        Ok(())
    } else if field == path {
        Ok(())
    } else {
        Err(problem(
            422,
            "invalid_body",
            format!("{what} {field} in the body, {path} in the path"),
        ))
    }
}

pub(crate) fn allow(req: &Request, methods: &[&str]) -> Result<(), Problem> {
    if methods.contains(&req.method.as_str()) {
        Ok(())
    } else {
        Err(problem(
            405,
            "method_not_allowed",
            format!(
                "{} is not allowed; use {}",
                req.method,
                methods.join(" or ")
            ),
        ))
    }
}

/// Handles a request below `/v1/inventory`; `rest` is the path after it.
/// A write records the name of the user of the request as its actor, or
/// `rsim-api` for a server with no sign-in.
pub fn route(
    state: &State,
    req: &Request,
    rest: &[&str],
    user: Option<&rsim_inventory::Principal>,
) -> Result<Response, Problem> {
    let actor = user.map_or(ACTOR, |u| u.name.as_str());
    if rest == ["vendors"] {
        allow(req, &["GET"])?;
        return Ok(json_out(&vendors()));
    }
    let Some(h) = state.inventory.as_ref() else {
        return Err(problem(404, "no_inventory", "no inventory database".into()));
    };
    let load = || h.run(h.db.load()).map_err(from_error);
    let inventory = || h.run(read(&h.db)).map_err(from_error);
    let write = |changes: Vec<Change>| -> Result<Response, Problem> {
        let version = h.run(h.db.apply(actor, &changes)).map_err(from_error)?;
        Ok(json_out(&WrittenOut { version }))
    };
    let not_found =
        |what: &str, name: &str| problem(404, "not_found", format!("no {what} is named {name}"));
    let collect = |devices: Vec<String>| -> Result<Response, Problem> {
        let devices = h
            .run(h.db.request_collection(actor, &devices))
            .map_err(from_error)?;
        Ok(json_out(&CollectOut { devices }))
    };
    match rest {
        [] => {
            allow(req, &["GET"])?;
            Ok(json_out(&inventory()?))
        }
        ["collection"] => {
            allow(req, &["GET", "PUT"])?;
            if req.method == "PUT" {
                let c: Collection = body(req)?;
                return write(vec![Change::PutCollection(c)]);
            }
            let inv = load()?;
            Ok(json_out(&CollectionOut {
                version: inv.version,
                collection: inv.collection,
            }))
        }
        ["groups"] => {
            allow(req, &["GET"])?;
            let inv = load()?;
            Ok(json_out(&GroupsOut {
                version: inv.version,
                groups: inv.groups,
            }))
        }
        ["groups", name] => {
            allow(req, &["GET", "PUT", "DELETE"])?;
            match req.method.as_str() {
                "GET" => {
                    let inv = load()?;
                    let g = inv.group(name).ok_or_else(|| not_found("group", name))?;
                    Ok(json_out(g))
                }
                "PUT" => {
                    let mut g: Group = body(req)?;
                    named(&mut g.name, name, "name")?;
                    write(vec![Change::PutGroup(g)])
                }
                _ => write(vec![Change::DeleteGroup(name.to_string())]),
            }
        }
        ["groups", name, "collect"] => {
            allow(req, &["POST"])?;
            let inv = load()?;
            inv.group(name).ok_or_else(|| not_found("group", name))?;
            let devices: Vec<String> = inv
                .devices
                .iter()
                .filter(|d| d.group == *name)
                .map(|d| d.name.clone())
                .collect();
            collect(devices)
        }
        ["devices", name, "collect"] => {
            allow(req, &["POST"])?;
            collect(vec![(*name).to_string()])
        }
        ["devices", name, "import-sites"] => {
            allow(req, &["POST"])?;
            h.run(h.db.request_site_import(actor, name))
                .map_err(from_error)?;
            Ok(json_out(&SiteImportOut {
                device: (*name).to_string(),
            }))
        }
        ["devices", name, "replace-pin"] => {
            allow(req, &["POST"])?;
            h.run(h.db.request_pin_replacement(actor, name))
                .map_err(from_error)?;
            Ok(json_out(&PinReplacementOut {
                device: (*name).to_string(),
            }))
        }
        ["devices"] => {
            allow(req, &["GET"])?;
            let inv = load()?;
            let devices = inv.resolve().map_err(|e| problem(500, "internal", e))?;
            Ok(json_out(&ResolvedDevices {
                version: inv.version,
                devices,
            }))
        }
        ["devices", name] => {
            allow(req, &["GET", "PUT", "DELETE"])?;
            match req.method.as_str() {
                "GET" => {
                    let inv = load()?;
                    let d = inv
                        .resolve()
                        .map_err(|e| problem(500, "internal", e))?
                        .into_iter()
                        .find(|d| d.name == *name)
                        .ok_or_else(|| not_found("device", name))?;
                    Ok(json_out(&d))
                }
                "PUT" => {
                    let mut d = body::<DeviceRecord>(req)?.device();
                    named(&mut d.name, name, "name")?;
                    write(vec![Change::PutDevice(d)])
                }
                _ => write(vec![Change::DeleteDevice(name.to_string())]),
            }
        }
        ["credentials"] => {
            allow(req, &["GET"])?;
            let inv = load()?;
            Ok(json_out(&CredentialsOut {
                version: inv.version,
                credentials: inv.credentials,
            }))
        }
        ["credentials", name] => {
            allow(req, &["PUT", "DELETE"])?;
            if req.method == "PUT" {
                let put: CredentialPut = body(req)?;
                let (mut c, secret) = put.split();
                named(&mut c.name, name, "name")?;
                let sealed =
                    match secret {
                        None => None,
                        Some(secret) => {
                            let kind = c.kind.filter(|_| c.source == CredentialSource::Managed);
                            let kind = kind.ok_or_else(|| {
                            problem(
                                422,
                                "invalid_record",
                                format!(
                                    "the credential {} has a secret and is not managed with a kind",
                                    c.name
                                ),
                            )
                        })?;
                            secret.check(kind).map_err(|e| {
                                problem(
                                    422,
                                    "invalid_record",
                                    format!("the credential {}: {e}", c.name),
                                )
                            })?;
                            let key = h.key.as_ref().ok_or_else(|| {
                                problem(
                                    409,
                                    "no_secret_key",
                                    "rsim-api has no RSIM_SECRET_KEY".into(),
                                )
                            })?;
                            Some(key.seal(&c.name, kind, &secret).map_err(|e| {
                                problem(500, "internal", format!("the secret: {e}"))
                            })?)
                        }
                    };
                write(vec![Change::PutCredential(c, sealed)])
            } else {
                write(vec![Change::DeleteCredential(name.to_string())])
            }
        }
        ["secret-key"] => {
            allow(req, &["GET"])?;
            Ok(json_out(&SecretKeyOut {
                present: h.key.is_some(),
            }))
        }
        ["routes"] => {
            allow(req, &["GET"])?;
            let inv = load()?;
            Ok(json_out(&RoutesOut {
                version: inv.version,
                routes: inv.routes,
            }))
        }
        ["routes", name] => {
            allow(req, &["PUT", "DELETE"])?;
            if req.method == "PUT" {
                let mut r: Route = body(req)?;
                named(&mut r.name, name, "name")?;
                write(vec![Change::PutRoute(r)])
            } else {
                write(vec![Change::DeleteRoute(name.to_string())])
            }
        }
        ["jump-hosts"] => {
            allow(req, &["GET"])?;
            let inv = load()?;
            Ok(json_out(&JumpHostsOut {
                version: inv.version,
                jump_hosts: inv.jump_hosts,
            }))
        }
        ["jump-hosts", name] => {
            allow(req, &["PUT", "DELETE"])?;
            if req.method == "PUT" {
                let mut j: JumpHost = body(req)?;
                named(&mut j.name, name, "name")?;
                write(vec![Change::PutJumpHost(j)])
            } else {
                write(vec![Change::DeleteJumpHost(name.to_string())])
            }
        }
        ["bindings"] => {
            allow(req, &["GET"])?;
            let inv = load()?;
            Ok(json_out(&BindingsOut {
                version: inv.version,
                bindings: inv.bindings,
            }))
        }
        ["bindings", "fabric-ports", account, port] => {
            allow(req, &["PUT", "DELETE"])?;
            if req.method == "PUT" {
                let mut b: FabricPortBinding = body(req)?;
                named(&mut b.account, account, "account")?;
                named(&mut b.fabric_port, port, "fabric_port")?;
                write(vec![Change::PutFabricPort(b)])
            } else {
                write(vec![Change::DeleteFabricPort {
                    account: account.to_string(),
                    fabric_port: port.to_string(),
                }])
            }
        }
        ["bindings", "edge-devices", account, edge] => {
            allow(req, &["PUT", "DELETE"])?;
            if req.method == "PUT" {
                let mut b: EdgeDeviceBinding = body(req)?;
                named(&mut b.account, account, "account")?;
                named(&mut b.edge_device, edge, "edge_device")?;
                write(vec![Change::PutEdgeDevice(b)])
            } else {
                write(vec![Change::DeleteEdgeDevice {
                    account: account.to_string(),
                    edge_device: edge.to_string(),
                }])
            }
        }
        [kind @ ("site-names" | "site-members" | "device-sites")] => {
            sites::route(h, req, kind, user)
        }
        ["sites"] => {
            allow(req, &["GET"])?;
            let inv = inventory()?;
            Ok(json_out(&SitesOut {
                version: inv.version,
                sites: inv.sites,
            }))
        }
        ["ssh-pins"] => {
            allow(req, &["GET"])?;
            Ok(json_out(&ssh_pins(state, &load()?)?))
        }
        ["sites", name] => {
            allow(req, &["PUT", "DELETE"])?;
            if req.method == "PUT" {
                let mut s: Site = body(req)?;
                named(&mut s.name, name, "name")?;
                s.source = SITE_SOURCE_MANUAL.to_string();
                write(vec![Change::PutSite(s)])
            } else {
                write(vec![Change::DeleteSite(name.to_string())])
            }
        }
        ["ignored-devices"] => {
            allow(req, &["GET"])?;
            let out = h.run(ignored(&h.db)).map_err(from_error)?;
            Ok(json_out(&out))
        }
        ["ignored-devices", name] => {
            allow(req, &["PUT", "DELETE"])?;
            if req.method == "PUT" {
                write(vec![Change::IgnoreDevice(name.to_string())])
            } else {
                write(vec![Change::StopIgnoringDevice(name.to_string())])
            }
        }
        ["audit"] => {
            allow(req, &["GET"])?;
            let mut limit = 100;
            let mut before = None;
            for (k, v) in &req.query {
                let bad = || problem(422, "invalid_query", format!("{k}={v} is not a number"));
                match k.as_str() {
                    "limit" => limit = v.parse().map_err(|_| bad())?,
                    "before" => before = Some(v.parse().map_err(|_| bad())?),
                    _ => {}
                }
            }
            let page = h.run(h.db.audit(limit, before)).map_err(from_error)?;
            Ok(json_out(&page))
        }
        _ => Err(problem(
            404,
            "not_found",
            format!("{} is not a resource", req.path),
        )),
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn computation_extends_only_its_own_call_and_a_timeout_releases_the_slot() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let rt = runtime.handle();
        let limit = CallLimit::new(Duration::from_millis(45));
        let slot = tokio::sync::Mutex::new(());
        let (ready, computing) = mpsc::channel();
        let (finish, release) = mpsc::channel();
        std::thread::scope(|scope| {
            let original = limit.clone();
            let task = scope.spawn(move || {
                original.call_with_work(rt, async |work| {
                    work.measure(|| {
                        ready.send(()).unwrap();
                        release.recv_timeout(Duration::from_secs(3)).unwrap();
                    });
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    Ok::<_, Error>(42)
                })
            });
            computing.recv().unwrap();
            let held = slot.blocking_lock();
            let acquisition = limit.call(rt, async {
                let _guard = slot.lock().await;
                Ok::<_, Error>(())
            });
            assert!(matches!(acquisition, Err(Error::Database(_))));
            drop(held);
            let wait = limit.call(rt, async {
                let _guard = slot.lock().await;
                tokio::time::sleep(Duration::from_millis(95)).await;
                Ok::<_, Error>(())
            });
            let recovered = limit.call(rt, async {
                let _guard = slot.lock().await;
                Ok::<_, Error>(())
            });
            finish.send(()).unwrap();
            assert!(matches!(wait, Err(Error::Database(_))));
            recovered.unwrap();
            assert_eq!(task.join().unwrap().unwrap(), 42);
        });
    }
}
