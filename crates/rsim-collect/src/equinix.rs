//! The Equinix Fabric source. One device is one account of the API at the
//! address of the device. The source reads the Fabric ports, the
//! connections of the ports and, with Network Edge on, the Network Edge
//! devices, their device link groups and their connections. Each section
//! is the list of the items of all pages of one collection, with the
//! secrets redacted, sorted by `uuid` and then by the canonical bytes. The
//! section `bindings` holds the bindings of the Fabric ports of the
//! account from the inventory, with no read. The section `edge_devices`
//! holds the operational status of an interface from the interfaces of its
//! device when the device list has none.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use rsim_store::{Class, Format};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::redact::redact;
use crate::{
    BoxFuture, Device, HttpReply, Https, RawSection, SectionSpec, Source, Timeouts, TransportError,
    Vendor,
};

/// The Fabric ports of the account.
pub const PORTS: &str = "/fabric/v4/ports";
/// The search of the connections.
pub const SEARCH: &str = "/fabric/v4/connections/search";
/// The Network Edge devices of the account.
pub const EDGE_DEVICES: &str = "/ne/v1/devices";
/// The Network Edge device link groups of the account.
pub const EDGE_LINKS: &str = "/ne/v1/links";

/// The keys of the operational status of a Network Edge interface:
/// `operationalStatus` in the device list of the Equinix Go SDK `ne-go`, and
/// `operationStatus` in the OpenAPI of `GET /ne/v1/devices/{uuid}/interfaces`.
pub const OPERATION_STATUS_KEYS: [&str; 2] = ["operationalStatus", "operationStatus"];
/// The status of a Network Edge device whose interfaces the collector reads
/// again when the device list has no operational status of an interface.
pub const PROVISIONED: &str = "PROVISIONED";
/// The status of a Network Edge interface whose operational status the
/// collector reads again when the device list has none.
pub const ASSIGNED: &str = "ASSIGNED";

/// The interfaces of one Network Edge device.
pub fn edge_interfaces(device: &str) -> String {
    format!("{EDGE_DEVICES}/{device}/interfaces")
}

/// The POST paths that the source sends. The connection search changes
/// nothing in the account.
pub const READ_PATHS: &[&str] = &[SEARCH];

/// The items of one page with no setting.
pub const DEFAULT_PAGE_SIZE: u32 = 100;
/// The largest page size.
pub const MAX_PAGE_SIZE: u32 = 1000;
/// The largest number of pages of one section.
pub const MAX_PAGES: usize = 10_000;

/// The search properties of the 2 ends of a connection on a Fabric port.
pub const PORT_PROPERTIES: [&str; 2] = [
    "/aSide/accessPoint/port/uuid",
    "/zSide/accessPoint/port/uuid",
];
/// The search properties of the 2 ends of a connection on a Network Edge
/// device. They come from the Go SDK of Equinix and are not confirmed on a
/// live answer.
pub const DEVICE_PROPERTIES: [&str; 2] = [
    "/aSide/accessPoint/virtualDevice/uuid",
    "/zSide/accessPoint/virtualDevice/uuid",
];

const PORTS_KEEP: &[&str] = &[
    "*/uuid",
    "*/name",
    "*/state",
    "*/bandwidth",
    "*/physicalPortsSpeed",
    "*/encapsulation/type",
    "*/encapsulation/tagProtocolId",
    "*/location/ibx",
    "*/location/metroCode",
    "*/redundancy/priority",
    "*/lag/enabled",
    "*/lag/name",
    "*/physicalPorts/*/tether/crossConnectId",
    "*/operation/operationalStatus",
];

const CONNECTIONS_KEEP: &[&str] = &[
    "*/uuid",
    "*/name",
    "*/type",
    "*/state",
    "*/bandwidth",
    "*/operation/operationalStatus",
    "*/operation/equinixStatus",
    "*/operation/providerStatus",
    "*/aSide/accessPoint/type",
    "*/aSide/accessPoint/port/uuid",
    "*/aSide/accessPoint/interface/uuid",
    "*/aSide/accessPoint/interface/id",
    "*/aSide/accessPoint/linkProtocol/type",
    "*/aSide/accessPoint/linkProtocol/vlanTag",
    "*/aSide/accessPoint/linkProtocol/vlanSTag",
    "*/aSide/accessPoint/linkProtocol/vlanCTag",
    "*/aSide/accessPoint/profile/uuid",
    "*/aSide/accessPoint/profile/name",
    "*/aSide/accessPoint/virtualDevice/uuid",
    "*/aSide/accessPoint/virtualDevice/name",
    "*/zSide/accessPoint/type",
    "*/zSide/accessPoint/port/uuid",
    "*/zSide/accessPoint/interface/uuid",
    "*/zSide/accessPoint/interface/id",
    "*/zSide/accessPoint/linkProtocol/type",
    "*/zSide/accessPoint/linkProtocol/vlanTag",
    "*/zSide/accessPoint/linkProtocol/vlanSTag",
    "*/zSide/accessPoint/linkProtocol/vlanCTag",
    "*/zSide/accessPoint/profile/uuid",
    "*/zSide/accessPoint/profile/name",
    "*/zSide/accessPoint/virtualDevice/uuid",
    "*/zSide/accessPoint/virtualDevice/name",
];

const EDGE_DEVICES_KEEP: &[&str] = &[
    "*/uuid",
    "*/name",
    "*/hostName",
    "*/deviceTypeCode",
    "*/deviceTypeVendor",
    "*/deviceTypeCategory",
    "*/status",
    "*/version",
    "*/ibx",
    "*/metroCode",
    "*/redundancyType",
    "*/sshIpAddress",
    "*/interfaces/*/id",
    "*/interfaces/*/name",
    "*/interfaces/*/type",
    "*/interfaces/*/status",
    "*/interfaces/*/operationalStatus",
    "*/interfaces/*/operationStatus",
    "*/interfaces/*/_fallbackStatuses/*/operationalStatus",
    "*/interfaces/*/_fallbackStatuses/*/operationStatus",
    "*/interfaces/*/assignedType",
    "*/interfaces/*/uuid",
    "*/interfaces/*/macAddress",
];

const EDGE_LINKS_KEEP: &[&str] = &[
    "*/uuid",
    "*/groupName",
    "*/status",
    "*/redundancyType",
    "*/metroLinks/*/throughput",
    "*/metroLinks/*/throughputUnit",
    "*/linkDevices/*/deviceUuid",
    "*/linkDevices/*/interfaceId",
    "*/linkDevices/*/status",
];

/// The binding of a Fabric port, by its uuid or its name, to a port of a
/// device of the store.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortBinding {
    pub fabric_port: String,
    pub device: String,
    pub port: String,
}

/// The binding of a Network Edge device, by its uuid or its name, to a
/// device of the store.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EdgeBinding {
    pub edge_device: String,
    pub device: String,
}

/// The settings of an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// True if the source reads the Network Edge sections.
    pub network_edge: bool,
    /// The items of one page, from 1 to [`MAX_PAGE_SIZE`].
    pub page_size: u32,
    pub bindings: Vec<PortBinding>,
    pub edge_bindings: Vec<EdgeBinding>,
}

impl Default for Account {
    fn default() -> Account {
        Account {
            network_edge: false,
            page_size: DEFAULT_PAGE_SIZE,
            bindings: Vec::new(),
            edge_bindings: Vec::new(),
        }
    }
}

/// The section `bindings`: the port bindings in order, each an object with
/// `fabric_port`, `device` and `port`, then the Network Edge bindings in
/// order, each an object with `edge_device` and `device`.
pub fn bindings_section(bindings: &[PortBinding], edges: &[EdgeBinding]) -> Vec<u8> {
    let mut list = bindings.to_vec();
    list.sort();
    list.dedup();
    let mut edge_list = edges.to_vec();
    edge_list.sort();
    edge_list.dedup();
    let items: Vec<Value> = list
        .iter()
        .map(|b| json!({"fabric_port": b.fabric_port, "device": b.device, "port": b.port}))
        .chain(
            edge_list
                .iter()
                .map(|b| json!({"edge_device": b.edge_device, "device": b.device})),
        )
        .collect();
    Value::Array(items).to_string().into_bytes()
}

fn spec(name: &'static str, command: String, keep: &'static [&'static str]) -> SectionSpec {
    SectionSpec {
        name,
        command,
        class: Class::Configuration,
        format: Format::Json,
        volatile: &[],
        extracts: &[],
        keep,
        optional: false,
    }
}

/// The sections of an account, in the order of the reads. The Network Edge
/// sections are optional.
pub fn sections(account: &Account) -> Vec<SectionSpec> {
    let mut out = vec![
        spec("ports", format!("GET {PORTS}"), PORTS_KEEP),
        spec("connections", format!("POST {SEARCH}"), CONNECTIONS_KEEP),
        spec("bindings", "inventory bindings".to_string(), &[]),
    ];
    if account.network_edge {
        for s in [
            spec(
                "edge_devices",
                format!("GET {EDGE_DEVICES}"),
                EDGE_DEVICES_KEEP,
            ),
            spec("edge_links", format!("GET {EDGE_LINKS}"), EDGE_LINKS_KEEP),
            spec("edge_connections", format!("POST {SEARCH}"), &[]),
        ] {
            out.push(SectionSpec {
                optional: true,
                ..s
            });
        }
    }
    out
}

/// The body of a connection search for the values of 2 properties.
pub fn search_body(properties: [&str; 2], values: &[String], offset: usize, limit: u32) -> Value {
    json!({
        "filter": {"or": [
            {"property": properties[0], "operator": "IN", "values": values},
            {"property": properties[1], "operator": "IN", "values": values},
        ]},
        "pagination": {"offset": offset, "limit": limit},
        "sort": [{"property": "/changeLog/createdDateTime", "direction": "ASC"}],
    })
}

/// The read of one page.
enum Read<'a> {
    Get(&'static str),
    Search([&'static str; 2], &'a [String]),
}

impl Read<'_> {
    fn path(&self) -> &'static str {
        match self {
            Read::Get(p) => p,
            Read::Search(..) => SEARCH,
        }
    }
}

/// The items of a page: the objects of its `data` list or of the page as a
/// list, the `pagination.total` of the page and the count of the items. A
/// page of another shape, and a list with an item that is not an object,
/// `null` included, are errors.
fn page_items(page: Value, path: &str) -> Result<(Vec<Value>, Option<u64>, usize), String> {
    let (items, total) = match page {
        Value::Array(a) => (a, None),
        Value::Object(mut m) => {
            let total = m
                .get("pagination")
                .and_then(|p| p.get("total"))
                .and_then(Value::as_u64);
            match m.remove("data") {
                Some(Value::Array(a)) => (a, total),
                _ => return Err(format!("{path}: a page has no data list")),
            }
        }
        _ => return Err(format!("{path}: a page is not a list")),
    };
    if let Some(i) = items.iter().position(|v| !v.is_object()) {
        return Err(format!("{path}: item {} of a page is not an object", i + 1));
    }
    let n = items.len();
    Ok((items, total, n))
}

/// The error of a status of a read. A 404 of an optional Network Edge list
/// gives an absent section.
fn status_error(path: &str, status: u16, text: &str) -> TransportError {
    match status {
        404 if path == EDGE_DEVICES || path == EDGE_LINKS => {
            TransportError::NotFound(format!("HTTP 404 for {path}"))
        }
        401 | 403 => TransportError::Command(format!("HTTP {status} for {path}: not authorized")),
        _ => TransportError::Command(format!("HTTP {status} for {path}: {text}")),
    }
}

/// The `uuid` of an item, or an empty text.
fn uuid(v: &Value) -> &str {
    v.get("uuid").and_then(Value::as_str).unwrap_or_default()
}

/// The `uuid` of each item, each once, in sorted order.
fn uuids(items: &[Value]) -> Vec<String> {
    let set: BTreeSet<&str> = items.iter().map(uuid).filter(|u| !u.is_empty()).collect();
    set.into_iter().map(str::to_string).collect()
}

/// The section of the items: the list sorted by `uuid` and then by the
/// canonical bytes.
fn section_bytes(items: &[Value]) -> Vec<u8> {
    let mut keyed: Vec<(&str, String)> = items.iter().map(|v| (uuid(v), v.to_string())).collect();
    keyed.sort();
    let body: Vec<&str> = keyed.iter().map(|(_, t)| t.as_str()).collect();
    format!("[{}]", body.join(",")).into_bytes()
}

/// True if the interface has a value of no key of
/// [`OPERATION_STATUS_KEYS`]. A null value is no value.
fn no_operation_status(i: &Value) -> bool {
    OPERATION_STATUS_KEYS
        .iter()
        .all(|k| i.get(k).is_none_or(Value::is_null))
}

/// The uuid of a device in the state [`PROVISIONED`] with an interface in
/// the state [`ASSIGNED`] that has no operational status. A uuid with a
/// character other than an ASCII letter, a digit or `-` gives `None`.
fn needs_interfaces(d: &Value) -> Option<&str> {
    if d.get("status").and_then(Value::as_str) != Some(PROVISIONED) {
        return None;
    }
    let missing = d
        .get("interfaces")
        .and_then(Value::as_array)?
        .iter()
        .any(|i| {
            i.get("status").and_then(Value::as_str) == Some(ASSIGNED) && no_operation_status(i)
        });
    let u = uuid(d);
    let safe = !u.is_empty() && u.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    (missing && safe).then_some(u)
}

/// The `id` of an interface as a text: a string or a number.
fn interface_id(i: &Value) -> Option<String> {
    match i.get("id")? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Copies the keys of [`OPERATION_STATUS_KEYS`] with a value from each
/// interface of `read` to the interface of the device with the same `id`
/// that has no operational status. An interface of `read` with no `id` is
/// an error, and the device is not changed.
fn merge_operation_status(d: &mut Value, read: &[Value], path: &str) -> Result<(), String> {
    let mut by_id = HashMap::<String, Vec<Value>>::new();
    for (n, row) in read.iter().enumerate() {
        let id =
            interface_id(row).ok_or_else(|| format!("{path}: interface {} has no id", n + 1))?;
        let mut status = json!({});
        for key in OPERATION_STATUS_KEYS {
            if let Some(v) = row.get(key).filter(|v| !v.is_null()) {
                status[key] = v.clone();
            }
        }
        if !no_operation_status(&status) {
            by_id.entry(id).or_default().push(status);
        }
    }
    for rows in by_id.values_mut() {
        rows.sort_by_cached_key(Value::to_string);
        rows.dedup();
    }
    let Some(list) = d.get_mut("interfaces").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for i in list.iter_mut().filter(|i| no_operation_status(i)) {
        let Some(id) = interface_id(i) else {
            continue;
        };
        let Some(rows) = by_id.get(&id) else {
            continue;
        };
        // Keep the original key of each contradictory observation.
        let values: BTreeSet<_> = rows
            .iter()
            .flat_map(|r| OPERATION_STATUS_KEYS.map(|k| r.get(k)))
            .flatten()
            .map(|v| v.to_string().to_ascii_uppercase())
            .collect();
        if rows.len() > 1 && values.len() > 1 {
            i["_fallbackStatuses"] = Value::Array(rows.clone());
            continue;
        }
        let r = &rows[0];
        for k in OPERATION_STATUS_KEYS {
            if let Some(v) = r.get(k).filter(|v| !v.is_null())
                && let Some(m) = i.as_object_mut()
            {
                m.insert(k.to_string(), v.clone());
            }
        }
    }
    Ok(())
}

/// The Equinix source.
pub struct EquinixSource {
    https: Arc<dyn Https>,
    accounts: HashMap<String, Account>,
}

impl EquinixSource {
    pub fn new(https: Arc<dyn Https>) -> EquinixSource {
        EquinixSource {
            https,
            accounts: HashMap::new(),
        }
    }

    /// Sets the settings of the account of a device.
    pub fn with_account(mut self, device: &str, account: Account) -> EquinixSource {
        self.accounts.insert(device.to_string(), account);
        self
    }

    fn account(&self, device: &Device) -> Account {
        self.accounts.get(&device.id).cloned().unwrap_or_default()
    }

    /// Reads all pages of one collection, ported from HST `_pages`. With
    /// `pagination.total`, the read goes on until the offset reaches the
    /// total, and an empty page before it is an error. With no total, an
    /// empty or short page ends the read.
    async fn pages(
        &self,
        device: &Device,
        read: &Read<'_>,
        limit: u32,
    ) -> Result<Vec<Value>, TransportError> {
        let path = read.path();
        let failed = |e: String| TransportError::Command(e);
        let mut items = Vec::new();
        let mut offset = 0usize;
        for _ in 0..MAX_PAGES {
            let reply = match read {
                Read::Get(p) => {
                    self.https
                        .get_status(device, &format!("{p}?offset={offset}&limit={limit}"))
                        .await?
                }
                Read::Search(properties, values) => {
                    let body = search_body(*properties, values, offset, limit);
                    self.https
                        .post_read(device, READ_PATHS, SEARCH, &body)
                        .await?
                }
            };
            let body = match reply {
                HttpReply::Body(b) => b,
                HttpReply::Status { status, text } => {
                    return Err(status_error(path, status, &text));
                }
            };
            let page: Value = serde_json::from_slice(&body)
                .map_err(|e| failed(format!("{path}: the answer is not JSON: {e}")))?;
            let (page, total, n) = page_items(page, path).map_err(failed)?;
            offset += n;
            items.extend(page);
            match total {
                Some(t) if offset as u64 >= t => return Ok(items),
                Some(t) if n == 0 => {
                    return Err(failed(format!(
                        "{path}: paging stopped at {offset} of {t} items"
                    )));
                }
                Some(_) => {}
                None if n == 0 || n < limit as usize => return Ok(items),
                None => {}
            }
        }
        Err(failed(format!("{path}: more than {MAX_PAGES} pages")))
    }

    /// Reads the interfaces of each device that [`needs_interfaces`] gives
    /// and merges their operational status into the device. A 404 merges
    /// nothing. Each other status, and an interface with no `id`, fails the
    /// read as an error of a section.
    async fn fill_operation_status(
        &self,
        device: &Device,
        items: &mut [Value],
    ) -> Result<(), TransportError> {
        for d in items.iter_mut() {
            let Some(u) = needs_interfaces(d) else {
                continue;
            };
            let path = edge_interfaces(u);
            let body = match self.https.get_status(device, &path).await? {
                HttpReply::Body(b) => b,
                HttpReply::Status { status: 404, .. } => continue,
                HttpReply::Status { status, text } => {
                    return Err(status_error(&path, status, &text));
                }
            };
            let page: Value = serde_json::from_slice(&body).map_err(|e| {
                TransportError::Command(format!("{path}: the answer is not JSON: {e}"))
            })?;
            let (read, _, _) = page_items(page, &path).map_err(TransportError::Command)?;
            merge_operation_status(d, &read, &path).map_err(TransportError::Command)?;
        }
        Ok(())
    }

    /// Reads the section `edge_devices` and the interfaces of
    /// [`fill_operation_status`](Self::fill_operation_status) within the time
    /// of a section and the deadline of the device, with the secrets
    /// redacted.
    async fn edge_devices(
        &self,
        device: &Device,
        limit: u32,
        timeouts: Timeouts,
    ) -> Result<Vec<Value>, TransportError> {
        let end = Instant::now() + timeouts.section;
        let end = timeouts.deadline.map_or(end, |d| d.min(end));
        let read = async {
            let mut items = self.pages(device, &Read::Get(EDGE_DEVICES), limit).await?;
            self.fill_operation_status(device, &mut items).await?;
            Ok(items)
        };
        let mut items = tokio::time::timeout_at(end, read)
            .await
            .unwrap_or(Err(TransportError::Timeout))?;
        items.iter_mut().for_each(redact);
        Ok(items)
    }

    /// Reads one section within the time of a section and the deadline of
    /// the device, and gives its items with the secrets redacted.
    async fn section(
        &self,
        device: &Device,
        read: Read<'_>,
        limit: u32,
        timeouts: Timeouts,
    ) -> Result<Vec<Value>, TransportError> {
        let end = Instant::now() + timeouts.section;
        let end = timeouts.deadline.map_or(end, |d| d.min(end));
        let mut items = tokio::time::timeout_at(end, self.pages(device, &read, limit))
            .await
            .unwrap_or(Err(TransportError::Timeout))?;
        items.iter_mut().for_each(redact);
        Ok(items)
    }
}

/// The result of a section that waits for the section `before`: no read
/// when `before` failed or is absent, an empty list when it has no uuid.
fn after(
    before: &Result<Vec<Value>, TransportError>,
    name: &str,
) -> Result<Option<Vec<String>>, TransportError> {
    match before {
        Ok(items) => {
            let u = uuids(items);
            Ok((!u.is_empty()).then_some(u))
        }
        Err(TransportError::NotFound(_)) => Err(TransportError::NotFound(format!(
            "not sent: {name} is absent"
        ))),
        Err(_) => Err(TransportError::Command(format!(
            "not sent: the read of {name} failed"
        ))),
    }
}

impl Source for EquinixSource {
    fn vendor(&self) -> Vendor {
        Vendor::Equinix
    }

    fn sections(&self, device: &Device) -> Vec<SectionSpec> {
        sections(&self.account(device))
    }

    /// Reads the sections in order. The first read logs in. A connect
    /// error, such as a login that fails, fails each section that is not
    /// read yet with the same error, and the source sends nothing more.
    fn fetch<'a>(
        &'a self,
        device: &'a Device,
        timeouts: Timeouts,
    ) -> BoxFuture<'a, Vec<RawSection>> {
        Box::pin(async move {
            let account = self.account(device);
            let limit = account.page_size.clamp(1, MAX_PAGE_SIZE);
            let specs = sections(&account);
            let mut results: Vec<Result<Vec<Value>, TransportError>> = Vec::new();
            let mut stop: Option<TransportError> = None;
            for spec in &specs {
                if spec.name == "bindings" {
                    results.push(Ok(Vec::new()));
                    continue;
                }
                if let Some(e) = &stop {
                    results.push(Err(e.clone()));
                    continue;
                }
                let result = match spec.name {
                    "ports" => {
                        self.section(device, Read::Get(PORTS), limit, timeouts)
                            .await
                    }
                    "connections" => match after(&results[0], "ports") {
                        Ok(None) => Ok(Vec::new()),
                        Ok(Some(u)) => {
                            self.section(device, Read::Search(PORT_PROPERTIES, &u), limit, timeouts)
                                .await
                        }
                        Err(e) => Err(e),
                    },
                    "edge_devices" => self.edge_devices(device, limit, timeouts).await,
                    "edge_links" => {
                        self.section(device, Read::Get(EDGE_LINKS), limit, timeouts)
                            .await
                    }
                    _ => match after(&results[3], "edge_devices") {
                        Ok(None) => Ok(Vec::new()),
                        Ok(Some(u)) => {
                            self.section(
                                device,
                                Read::Search(DEVICE_PROPERTIES, &u),
                                limit,
                                timeouts,
                            )
                            .await
                        }
                        Err(e) => Err(e),
                    },
                };
                if let Err(e @ TransportError::Connect(_)) = &result {
                    stop = Some(e.clone());
                }
                results.push(result);
            }
            specs
                .into_iter()
                .zip(results)
                .map(|(spec, r)| {
                    let result = if spec.name == "bindings" {
                        Ok(bindings_section(&account.bindings, &account.edge_bindings))
                    } else {
                        r.map(|items| section_bytes(&items))
                    };
                    RawSection { spec, result }
                })
                .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_is_a_data_list_with_a_total_or_a_list() {
        crate::cases::check!(
            a_page_is_a_data_list_with_a_total_or_a_list_case,
            a_page_with_an_item_that_is_not_an_object_is_an_error,
        );
    }

    fn a_page_is_a_data_list_with_a_total_or_a_list_case() {
        let (items, total, n) = page_items(
            json!({"data": [{"uuid": "a"}], "pagination": {"total": 3}}),
            PORTS,
        )
        .unwrap();
        assert_eq!((items, total, n), (vec![json!({"uuid": "a"})], Some(3), 1));
        let (items, total, n) = page_items(json!([{"uuid": "b"}]), PORTS).unwrap();
        assert_eq!((items, total, n), (vec![json!({"uuid": "b"})], None, 1));
        assert!(page_items(json!({"items": []}), PORTS).is_err());
        assert!(page_items(json!("x"), PORTS).is_err());
    }

    fn a_page_with_an_item_that_is_not_an_object_is_an_error() {
        for page in [
            json!({"data": [{"uuid": "a"}, 7], "pagination": {"total": 3}}),
            json!({"data": [{"uuid": "a"}, null], "pagination": {"total": 3}}),
            json!([{"uuid": "b"}, "p1"]),
            json!([["c"]]),
        ] {
            let e = page_items(page.clone(), PORTS).expect_err(&page.to_string());
            assert!(e.contains("not an object"), "{e}");
        }
    }

    #[test]
    fn the_section_order_does_not_depend_on_the_page_order() {
        let a = [
            json!({"uuid": "b", "n": 1}),
            json!({"uuid": "a"}),
            json!({"uuid": "b", "n": 0}),
        ];
        let b = [
            json!({"uuid": "b", "n": 0}),
            json!({"uuid": "b", "n": 1}),
            json!({"uuid": "a"}),
        ];
        assert_eq!(section_bytes(&a), section_bytes(&b));
        assert_eq!(
            String::from_utf8(section_bytes(&a)).unwrap(),
            r#"[{"uuid":"a"},{"n":0,"uuid":"b"},{"n":1,"uuid":"b"}]"#
        );
    }

    #[test]
    fn a_404_is_absent_only_for_the_network_edge_lists() {
        assert!(matches!(
            status_error(EDGE_LINKS, 404, ""),
            TransportError::NotFound(_)
        ));
        assert!(matches!(
            status_error(SEARCH, 404, ""),
            TransportError::Command(_)
        ));
        let TransportError::Command(e) = status_error(SEARCH, 400, "{\"code\":\"EQ-3040\"}") else {
            panic!("a 400 of a search fails the section");
        };
        assert!(e.contains("EQ-3040"), "{e}");
        let TransportError::Command(e) = status_error(PORTS, 403, "denied") else {
            panic!("a 403 fails the section");
        };
        assert!(e.ends_with("not authorized"), "{e}");
    }

    #[test]
    fn the_edge_device_keep_list_covers_the_operational_status_of_an_interface() {
        let device = |op: &str| {
            json!([{"uuid": "d1", "interfaces": [
                {"id": 3, "name": "GigabitEthernet3", "status": "ASSIGNED", "operationStatus": op}
            ]}])
        };
        let up = rsim_store::keep_only(&device("UP"), EDGE_DEVICES_KEEP);
        assert_eq!(up[0]["interfaces"][0]["operationStatus"], "UP");
        assert_ne!(
            up,
            rsim_store::keep_only(&device("DOWN"), EDGE_DEVICES_KEEP)
        );
    }

    #[test]
    fn no_keep_path_names_a_secret() {
        let fields="uuid name state bandwidth physicalPortsSpeed encapsulation type tagProtocolId
            location ibx metroCode redundancy priority lag enabled physicalPorts tether crossConnectId
            operation operationalStatus equinixStatus providerStatus aSide zSide accessPoint port
            interface id linkProtocol vlanTag vlanSTag vlanCTag profile virtualDevice hostName
            deviceTypeCode deviceTypeVendor deviceTypeCategory status version redundancyType sshIpAddress
            interfaces operationStatus _fallbackStatuses assignedType macAddress groupName metroLinks
            throughput throughputUnit linkDevices deviceUuid interfaceId";
        let allowed: std::collections::BTreeSet<_> = fields.split_whitespace().collect();
        let data = json!([{"uuid":"d1","token":"hidden","interfaces":[{"id":7,"password":"hidden",
            "_fallbackStatuses":[{"operationStatus":"UP","apiKey":"hidden"}]}]}]);
        assert_eq!(
            rsim_store::keep_only(&data, EDGE_DEVICES_KEEP),
            json!([{"uuid":"d1","interfaces":[
            {"id":7,"_fallbackStatuses":[{"operationStatus":"UP"}]}]}])
        );
        for p in PORTS_KEEP
            .iter()
            .chain(CONNECTIONS_KEEP)
            .chain(EDGE_DEVICES_KEEP)
            .chain(EDGE_LINKS_KEEP)
        {
            for key in p.split('/').filter(|k| *k != "*") {
                assert!(allowed.contains(key), "{p}");
                let mut m = serde_json::Map::new();
                m.insert(key.to_string(), json!("x"));
                let mut v = Value::Object(m);
                redact(&mut v);
                assert_eq!(v[key], "x", "{p}");
            }
        }
    }
}
