//! The Proxmox VE source. One device is one cluster, or one node with no
//! cluster, with the API at the address of the device. The source reads the
//! API sections in order, and with a node credential the SSH sections of
//! each node.
//!
//! Each section is one JSON object. A read inside a section that gives an
//! HTTP status, or an SSH command that fails, gives the entry
//! `{"gap": <reason>}` in place of its answer. The guest config keeps only
//! the keys of [`CONFIG_KEYS`] and the network option keys, so the other
//! keys never reach the hash or the store.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::Arc;

use futures_util::future::join_all;
use rsim_store::{Class, Format};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::redact::redact;
use crate::{
    BoxFuture, Device, HttpReply, Https, RawSection, SectionSpec, Source, Ssh, Timeouts,
    TransportError, Vendor,
};

/// The base path of the API.
pub const BASE: &str = "/api2/json";

/// The keys of a guest config that the source keeps, besides `net<N>` and
/// `ipconfig<N>`.
pub const CONFIG_KEYS: [&str; 5] = ["name", "hostname", "agent", "template", "tags"];

/// The SSH sections of a node, each with its command.
pub const NODE_COMMANDS: [(&str, &str); 6] = [
    ("node_fdb", "bridge -j fdb show"),
    ("node_vlans", "bridge -j vlan show"),
    ("node_links", "ip -j -d link show"),
    ("node_neigh", "ip -j neigh show"),
    ("node_routes", "ip -j route show table all"),
    ("node_lldp", "lldpctl -f json"),
];

const VERSION_KEEP: &[&str] = &["version", "release"];
const STATUS_KEEP: &[&str] = &[
    "*/type",
    "*/id",
    "*/name",
    "*/ip",
    "*/nodeid",
    "*/online",
    "*/quorate",
];
const RESOURCES_KEEP: &[&str] = &[
    "*/type",
    "*/id",
    "*/node",
    "*/vmid",
    "*/name",
    "*/status",
    "*/template",
    "*/pool",
    "*/hastate",
    "*/network",
    "*/network-type",
];
const LLDP_VOLATILE: &[&str] = &["*/lldp/interface/*/*/age", "*/lldp/interface/*/age"];

/// The settings of a cluster.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cluster {
    /// The SSH credential of the nodes. With none, the source reads no SSH
    /// section.
    pub node_credential: Option<String>,
    /// The SSH host of each node by its name. A node with no host uses the
    /// field `ip` of `/cluster/status`.
    pub node_hosts: BTreeMap<String, String>,
}

/// The pairs `node=host` of a list separated by commas. An empty item is
/// skipped. An item with no `=`, an empty name, an empty host or a node
/// that is named twice is an error.
pub fn parse_node_hosts(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for item in text.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let (node, host) = item
            .split_once('=')
            .map(|(n, h)| (n.trim(), h.trim()))
            .ok_or_else(|| format!("{item} is not node=host"))?;
        if node.is_empty() || host.is_empty() {
            return Err(format!("{item} is not node=host"));
        }
        if out.insert(node.to_string(), host.to_string()).is_some() {
            return Err(format!("the node {node} has 2 hosts"));
        }
    }
    Ok(out)
}

fn spec(name: &'static str, command: &str, class: Class) -> SectionSpec {
    SectionSpec {
        name,
        command: command.to_string(),
        class,
        format: Format::Json,
        volatile: &[],
        extracts: &[],
        keep: &[],
        optional: false,
    }
}

/// The sections of a cluster, in the order of the reads.
pub fn sections(cluster: &Cluster) -> Vec<SectionSpec> {
    let mut out = vec![
        SectionSpec {
            keep: VERSION_KEEP,
            ..spec("version", "GET /version", Class::Configuration)
        },
        SectionSpec {
            keep: STATUS_KEEP,
            ..spec("cluster_status", "GET /cluster/status", Class::Observation)
        },
        SectionSpec {
            keep: RESOURCES_KEEP,
            ..spec("resources", "GET /cluster/resources", Class::Observation)
        },
        spec("network", "GET /nodes/{node}/network", Class::Configuration),
        spec(
            "guest_config",
            "GET /nodes/{node}/{type}/{vmid}/config",
            Class::Configuration,
        ),
        spec(
            "guest_interfaces",
            "GET /nodes/{node}/qemu/{vmid}/agent/network-get-interfaces, \
             GET /nodes/{node}/lxc/{vmid}/interfaces",
            Class::Observation,
        ),
        spec(
            "firewall",
            "GET /cluster/firewall/*, /nodes/{node}/firewall/*, \
             /nodes/{node}/{type}/{vmid}/firewall/*",
            Class::Configuration,
        ),
        spec(
            "sdn",
            "GET /cluster/sdn/zones, vnets, subnets, controllers",
            Class::Configuration,
        ),
    ];
    if cluster.node_credential.is_some() {
        for (name, command) in NODE_COMMANDS {
            let mut s = spec(name, command, Class::Observation);
            if name == "node_lldp" {
                s.volatile = LLDP_VOLATILE;
            }
            out.push(s);
        }
    }
    out
}

/// The answer of one read.
#[derive(Clone, Debug, PartialEq)]
enum Got {
    Data(Value),
    /// An HTTP status other than 401, with its reason.
    Gap(String),
}

impl Got {
    /// The data, or the entry `{"gap": <reason>}`.
    fn entry(self) -> Value {
        match self {
            Got::Data(v) => v,
            Got::Gap(r) => gap(&r),
        }
    }
}

fn gap(reason: &str) -> Value {
    json!({ "gap": reason })
}

/// The reason of an HTTP status: the `message` of a JSON body, else the
/// body text.
fn status_reason(status: u16, text: &str) -> String {
    let message = serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_string));
    let detail = message.unwrap_or_else(|| text.to_string());
    let detail = detail.trim();
    if detail.is_empty() {
        format!("HTTP {status}")
    } else {
        format!("HTTP {status}: {detail}")
    }
}

/// The member `data` of an answer. An answer that is not a JSON object is
/// an error.
fn data(path: &str, body: &[u8]) -> Result<Value, TransportError> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(mut m)) => Ok(m.remove("data").unwrap_or(Value::Null)),
        Ok(_) => Err(TransportError::Command(format!(
            "{path}: the answer is not a JSON object"
        ))),
        Err(e) => Err(TransportError::Command(format!(
            "{path}: the answer is not JSON: {e}"
        ))),
    }
}

/// A list sorted by the text of a member, then by the canonical bytes. A
/// value that is not a list stays as it is.
fn sorted(v: Value, key: &str) -> Value {
    let items = match v {
        Value::Array(items) => items,
        other => return other,
    };
    let mut keyed: Vec<(String, String, Value)> = items
        .into_iter()
        .map(|i| {
            let k = match i.get(key) {
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
                None => String::new(),
            };
            (k, i.to_string(), i)
        })
        .collect();
    keyed.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    Value::Array(keyed.into_iter().map(|(_, _, i)| i).collect())
}

/// True for a key of a guest config that the source keeps.
fn kept_key(key: &str) -> bool {
    let numbered = |prefix: &str| {
        key.strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    CONFIG_KEYS.contains(&key) || numbered("net") || numbered("ipconfig")
}

/// The guest config with only the kept keys.
fn kept_config(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(m.into_iter().filter(|(k, _)| kept_key(k)).collect()),
        other => other,
    }
}

/// True if the `agent` option of a guest config turns the agent on: `1`,
/// or `enabled=1` in its list.
fn agent_on(config: &Value) -> bool {
    let text = match config.get("agent") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => return false,
    };
    text.split(',').enumerate().any(|(i, part)| {
        let part = part.trim();
        (i == 0 && part == "1") || part == "enabled=1"
    })
}

/// True if a network option of a guest config has `firewall=1`.
fn firewall_on(config: &Value) -> bool {
    let Some(m) = config.as_object() else {
        return false;
    };
    m.iter()
        .filter(|(k, _)| k.starts_with("net"))
        .filter_map(|(_, v)| v.as_str())
        .any(|v| v.split(',').any(|p| p.trim() == "firewall=1"))
}

/// The interfaces of a guest answer: the list `result` of an agent answer
/// or the list of a container answer, each without `statistics`, sorted by
/// `name`.
fn interfaces(v: Value) -> Value {
    let list = match v {
        Value::Object(mut m) => m.remove("result").unwrap_or(Value::Null),
        other => other,
    };
    let items = match list {
        Value::Array(items) => items,
        other => return other,
    };
    let items = items
        .into_iter()
        .map(|mut i| {
            if let Some(m) = i.as_object_mut() {
                m.remove("statistics");
            }
            i
        })
        .collect();
    sorted(Value::Array(items), "name")
}

/// A guest of `/cluster/resources`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Guest {
    vmid: String,
    /// `qemu` or `lxc`.
    kind: String,
    node: String,
    running: bool,
}

fn guests(resources: &Value) -> Vec<Guest> {
    let mut out: Vec<Guest> = resources
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| {
            let kind = r.get("type")?.as_str()?;
            if kind != "qemu" && kind != "lxc" {
                return None;
            }
            let vmid = match r.get("vmid")? {
                Value::Number(n) => n.to_string(),
                Value::String(s) => s.clone(),
                _ => return None,
            };
            Some(Guest {
                vmid,
                kind: kind.to_string(),
                node: r.get("node")?.as_str()?.to_string(),
                running: r.get("status").and_then(Value::as_str) == Some("running"),
            })
        })
        .collect();
    out.sort_by(|a, b| (&a.vmid, &a.kind).cmp(&(&b.vmid, &b.kind)));
    out
}

/// The nodes of `/cluster/status`, each with its `ip`.
fn nodes(status: &Value) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = status
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r.get("type").and_then(Value::as_str) == Some("node"))
        .filter_map(|r| {
            let name = r.get("name")?.as_str()?.to_string();
            let ip = r.get("ip").and_then(Value::as_str).map(str::to_string);
            Some((name, ip))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The SSH device of a node: the route of the cluster device, the node
/// credential, and the id `<device>/node/<node>`.
fn node_device(device: &Device, credential: &str, node: &str, host: &str) -> Device {
    Device {
        id: format!("{}/node/{node}", device.id),
        vendor: Vendor::Pve,
        address: host.to_string(),
        credential: credential.to_string(),
        site: None,
        capture_bgp: Default::default(),
        route: device.route.clone(),
        interval: device.interval,
    }
}

/// The Proxmox VE source.
pub struct PveSource {
    https: Arc<dyn Https>,
    ssh: Option<Arc<dyn Ssh>>,
    clusters: HashMap<String, Cluster>,
}

impl PveSource {
    pub fn new(https: Arc<dyn Https>) -> PveSource {
        PveSource {
            https,
            ssh: None,
            clusters: HashMap::new(),
        }
    }

    /// Sets the SSH transport of the node sections.
    pub fn with_ssh(mut self, ssh: Arc<dyn Ssh>) -> PveSource {
        self.ssh = Some(ssh);
        self
    }

    /// Sets the settings of the cluster of a device.
    pub fn with_cluster(mut self, device: &str, cluster: Cluster) -> PveSource {
        self.clusters.insert(device.to_string(), cluster);
        self
    }

    fn cluster(&self, device: &Device) -> Cluster {
        self.clusters.get(&device.id).cloned().unwrap_or_default()
    }

    /// One GET of a path below [`BASE`]. A 401 fails the read, and each
    /// other status from 400 to 599 is a gap.
    async fn read(&self, device: &Device, path: &str) -> Result<Got, TransportError> {
        match self
            .https
            .get_status(device, &format!("{BASE}{path}"))
            .await?
        {
            HttpReply::Body(b) => {
                let mut v = data(path, &b)?;
                redact(&mut v);
                Ok(Got::Data(v))
            }
            HttpReply::Status { status: 401, .. } => Err(TransportError::Command(format!(
                "HTTP 401 for {path}: not authorized"
            ))),
            HttpReply::Status { status, text } => Ok(Got::Gap(status_reason(status, &text))),
        }
    }

    /// A read that the device needs: a gap fails it.
    async fn required(&self, device: &Device, path: &str) -> Result<Value, TransportError> {
        match self.read(device, path).await? {
            Got::Data(v) => Ok(v),
            Got::Gap(r) => Err(TransportError::Command(format!("{path}: {r}"))),
        }
    }

    /// The entry of a read: its data, or a gap.
    async fn entry(&self, device: &Device, path: &str) -> Result<Value, TransportError> {
        Ok(self.read(device, path).await?.entry())
    }

    /// The entry of a read with its data changed by `f`, or a gap.
    async fn mapped(
        &self,
        device: &Device,
        path: &str,
        f: fn(Value) -> Value,
    ) -> Result<Value, TransportError> {
        Ok(match self.read(device, path).await? {
            Got::Data(v) => f(v),
            Got::Gap(r) => gap(&r),
        })
    }

    /// The object of the entries of many reads by their keys. The first
    /// error fails the object.
    async fn entries<F>(
        &self,
        reads: Vec<(String, F)>,
    ) -> Result<Map<String, Value>, TransportError>
    where
        F: Future<Output = Result<Value, TransportError>>,
    {
        let (keys, futures): (Vec<String>, Vec<F>) = reads.into_iter().unzip();
        let mut out = Map::new();
        for (k, r) in keys.into_iter().zip(join_all(futures).await) {
            out.insert(k, r?);
        }
        Ok(out)
    }

    async fn network(
        &self,
        device: &Device,
        nodes: &[(String, Option<String>)],
    ) -> Result<Value, TransportError> {
        let reads = nodes
            .iter()
            .map(|(n, _)| {
                let path = format!("/nodes/{n}/network");
                (n.clone(), async move {
                    self.mapped(device, &path, |v| sorted(v, "iface")).await
                })
            })
            .collect();
        Ok(Value::Object(self.entries(reads).await?))
    }

    async fn guest_config(
        &self,
        device: &Device,
        guests: &[Guest],
    ) -> Result<Value, TransportError> {
        let reads = guests
            .iter()
            .map(|g| {
                let path = format!("/nodes/{}/{}/{}/config", g.node, g.kind, g.vmid);
                (g.vmid.clone(), async move {
                    self.mapped(device, &path, kept_config)
                        .await
                        .map(|config| json!({"type": g.kind, "node": g.node, "config": config}))
                })
            })
            .collect();
        Ok(Value::Object(self.entries(reads).await?))
    }

    /// The interfaces of each running container and of each running VM
    /// whose config turns the agent on.
    async fn guest_interfaces(
        &self,
        device: &Device,
        guests: &[Guest],
        configs: &Value,
    ) -> Result<Value, TransportError> {
        let reads = guests
            .iter()
            .filter(|g| g.running)
            .filter_map(|g| {
                let config = &configs[&g.vmid]["config"];
                let path = match g.kind.as_str() {
                    "qemu" if agent_on(config) => format!(
                        "/nodes/{}/qemu/{}/agent/network-get-interfaces",
                        g.node, g.vmid
                    ),
                    "lxc" => format!("/nodes/{}/lxc/{}/interfaces", g.node, g.vmid),
                    _ => return None,
                };
                Some((g.vmid.clone(), async move {
                    self.mapped(device, &path, interfaces).await
                }))
            })
            .collect();
        Ok(Value::Object(self.entries(reads).await?))
    }

    /// A list of named items, and the entry of each item by its name, for
    /// the groups and the ipsets of a firewall.
    async fn named(
        &self,
        device: &Device,
        path: &str,
        key: &str,
    ) -> Result<(Value, Value), TransportError> {
        let list = match self.read(device, path).await? {
            Got::Data(v) => sorted(v, key),
            Got::Gap(r) => return Ok((gap(&r), Value::Object(Map::new()))),
        };
        let names: Vec<String> = list
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|i| i.get(key).and_then(Value::as_str).map(str::to_string))
            .collect();
        let reads = names
            .into_iter()
            .map(|n| {
                let p = format!("{path}/{n}");
                (n, async move { self.entry(device, &p).await })
            })
            .collect();
        Ok((list, Value::Object(self.entries(reads).await?)))
    }

    /// The options, the rules, the ipsets and the aliases at a path.
    async fn level(
        &self,
        device: &Device,
        base: &str,
        ipsets: bool,
    ) -> Result<Value, TransportError> {
        let mut m = Map::new();
        m.insert(
            "options".into(),
            self.entry(device, &format!("{base}/options")).await?,
        );
        m.insert(
            "rules".into(),
            self.entry(device, &format!("{base}/rules")).await?,
        );
        if ipsets {
            let (list, members) = self.named(device, &format!("{base}/ipset"), "name").await?;
            m.insert("ipset".into(), list);
            m.insert("ipset_members".into(), members);
            m.insert(
                "aliases".into(),
                sorted(
                    self.entry(device, &format!("{base}/aliases")).await?,
                    "name",
                ),
            );
        }
        Ok(Value::Object(m))
    }

    /// The firewall of the cluster, of each node and of each guest with a
    /// network option with `firewall=1`.
    async fn firewall(
        &self,
        device: &Device,
        nodes: &[(String, Option<String>)],
        guests: &[Guest],
        configs: &Value,
    ) -> Result<Value, TransportError> {
        let mut cluster = match self.level(device, "/cluster/firewall", true).await? {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        let (groups, group_rules) = self
            .named(device, "/cluster/firewall/groups", "group")
            .await?;
        cluster.insert("groups".into(), groups);
        cluster.insert("group_rules".into(), group_rules);
        let node_reads = nodes
            .iter()
            .map(|(n, _)| {
                let base = format!("/nodes/{n}/firewall");
                (
                    n.clone(),
                    async move { self.level(device, &base, false).await },
                )
            })
            .collect();
        let guest_reads = guests
            .iter()
            .filter(|g| firewall_on(&configs[&g.vmid]["config"]))
            .map(|g| {
                let base = format!("/nodes/{}/{}/{}/firewall", g.node, g.kind, g.vmid);
                (g.vmid.clone(), async move {
                    self.level(device, &base, true).await
                })
            })
            .collect();
        let mut out = Map::new();
        out.insert("cluster".into(), Value::Object(cluster));
        out.insert(
            "nodes".into(),
            Value::Object(self.entries(node_reads).await?),
        );
        out.insert(
            "guests".into(),
            Value::Object(self.entries(guest_reads).await?),
        );
        Ok(Value::Object(out))
    }

    async fn sdn(&self, device: &Device) -> Result<Value, TransportError> {
        let mut m = Map::new();
        for (name, key) in [("zones", "zone"), ("controllers", "controller")] {
            m.insert(
                name.into(),
                sorted(
                    self.entry(device, &format!("/cluster/sdn/{name}")).await?,
                    key,
                ),
            );
        }
        let (vnets, subnets) = self.named(device, "/cluster/sdn/vnets", "vnet").await?;
        m.insert("vnets".into(), vnets);
        let subnets = match subnets {
            Value::Object(by_vnet) => {
                let reads = by_vnet
                    .keys()
                    .map(|v| {
                        let path = format!("/cluster/sdn/vnets/{v}/subnets");
                        (v.clone(), async move {
                            self.mapped(device, &path, |v| sorted(v, "subnet")).await
                        })
                    })
                    .collect();
                Value::Object(self.entries(reads).await?)
            }
            other => other,
        };
        m.insert("subnets".into(), subnets);
        Ok(Value::Object(m))
    }
}

/// The answers of one command on each node, as JSON, or a gap. A node with
/// no host, a failed command and an answer that is not JSON give a gap.
async fn node_section(
    ssh: &dyn Ssh,
    device: &Device,
    credential: &str,
    cluster: &Cluster,
    nodes: &[(String, Option<String>)],
    command: &str,
) -> Result<Value, TransportError> {
    let reads = nodes.iter().map(|(n, ip)| {
        let host = cluster.node_hosts.get(n).cloned().or_else(|| ip.clone());
        let node = host.map(|h| node_device(device, credential, n, &h));
        async move {
            let Some(node) = node else {
                return gap("the node has no host");
            };
            match ssh.run(&node, command).await {
                Ok(b) => serde_json::from_slice::<Value>(&b)
                    .unwrap_or_else(|e| gap(&format!("the answer is not JSON: {e}"))),
                Err(e) => gap(&e.to_string()),
            }
        }
    });
    let results = join_all(reads).await;
    let mut out = Map::new();
    for ((n, _), v) in nodes.iter().zip(results) {
        out.insert(n.clone(), v);
    }
    Ok(Value::Object(out))
}

/// The reads of the command `probe`: `/version` with the version, and
/// `/cluster/status` with the number of nodes.
pub async fn probe(https: &dyn Https, device: &Device) -> Vec<(String, Result<String, String>)> {
    let mut out = Vec::new();
    for path in ["/version", "/cluster/status"] {
        let r = match https.get_status(device, &format!("{BASE}{path}")).await {
            Ok(HttpReply::Body(b)) => data(path, &b).map_err(|e| e.to_string()).map(|v| {
                if path == "/version" {
                    v.get("version")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string()
                } else {
                    format!("{} nodes", nodes(&v).len())
                }
            }),
            Ok(HttpReply::Status { status, text }) => Err(status_reason(status, &text)),
            Err(e) => Err(e.to_string()),
        };
        out.push((path.to_string(), r));
    }
    out
}

/// Runs a read within the time of a section and the deadline of the
/// device.
async fn timed<F>(timeouts: Timeouts, read: F) -> Result<Value, TransportError>
where
    F: Future<Output = Result<Value, TransportError>>,
{
    let end = Instant::now() + timeouts.section;
    let end = timeouts.deadline.map_or(end, |d| d.min(end));
    tokio::time::timeout_at(end, read)
        .await
        .unwrap_or(Err(TransportError::Timeout))
}

/// The error of a section that waits for the section `before`.
fn not_sent(before: &str) -> TransportError {
    TransportError::Command(format!("not sent: the read of {before} failed"))
}

impl Source for PveSource {
    fn vendor(&self) -> Vendor {
        Vendor::Pve
    }

    fn sections(&self, device: &Device) -> Vec<SectionSpec> {
        sections(&self.cluster(device))
    }

    /// Reads the sections in order. `network` and the SSH sections need
    /// `cluster_status`. The guest sections and `firewall` need
    /// `resources`. A connect error fails each section that is not read
    /// yet with the same error, and the source sends nothing more.
    fn fetch<'a>(
        &'a self,
        device: &'a Device,
        timeouts: Timeouts,
    ) -> BoxFuture<'a, Vec<RawSection>> {
        Box::pin(async move {
            let cluster = self.cluster(device);
            let specs = sections(&cluster);
            let mut results: BTreeMap<&'static str, Result<Value, TransportError>> =
                BTreeMap::new();
            let mut stop: Option<TransportError> = None;
            let mut node_list: Option<Vec<(String, Option<String>)>> = None;
            let mut guest_list: Option<Vec<Guest>> = None;
            let mut configs: Option<Value> = None;
            for spec in &specs {
                if let Some(e) = &stop {
                    results.insert(spec.name, Err(e.clone()));
                    continue;
                }
                let result = match spec.name {
                    "version" => timed(timeouts, self.required(device, "/version")).await,
                    "cluster_status" => {
                        let r = timed(timeouts, self.required(device, "/cluster/status"))
                            .await
                            .map(|v| sorted(v, "id"));
                        if let Ok(v) = &r {
                            node_list = Some(nodes(v));
                        }
                        r
                    }
                    "resources" => {
                        let r = timed(timeouts, self.required(device, "/cluster/resources"))
                            .await
                            .map(|v| sorted(v, "id"));
                        if let Ok(v) = &r {
                            guest_list = Some(guests(v));
                        }
                        r
                    }
                    "network" => match &node_list {
                        Some(n) => timed(timeouts, self.network(device, n)).await,
                        None => Err(not_sent("cluster_status")),
                    },
                    "guest_config" => match &guest_list {
                        Some(g) => {
                            let r = timed(timeouts, self.guest_config(device, g)).await;
                            if let Ok(v) = &r {
                                configs = Some(v.clone());
                            }
                            r
                        }
                        None => Err(not_sent("resources")),
                    },
                    "guest_interfaces" => match (&guest_list, &configs) {
                        (Some(g), Some(c)) => {
                            timed(timeouts, self.guest_interfaces(device, g, c)).await
                        }
                        _ => Err(not_sent("guest_config")),
                    },
                    "firewall" => match (&node_list, &guest_list, &configs) {
                        (Some(n), Some(g), Some(c)) => {
                            timed(timeouts, self.firewall(device, n, g, c)).await
                        }
                        _ => Err(not_sent("guest_config")),
                    },
                    "sdn" => timed(timeouts, self.sdn(device)).await,
                    name => {
                        let command = NODE_COMMANDS
                            .iter()
                            .find(|(n, _)| *n == name)
                            .map(|(_, c)| *c)
                            .unwrap_or_default();
                        match (&self.ssh, &cluster.node_credential, &node_list) {
                            (Some(ssh), Some(cred), Some(n)) => {
                                timed(
                                    timeouts,
                                    node_section(ssh.as_ref(), device, cred, &cluster, n, command),
                                )
                                .await
                            }
                            (None, _, _) => Err(TransportError::Command(
                                "the collector has no SSH transport".into(),
                            )),
                            _ => Err(not_sent("cluster_status")),
                        }
                    }
                };
                if let Err(e @ TransportError::Connect(_)) = &result {
                    stop = Some(e.clone());
                }
                results.insert(spec.name, result);
            }
            specs
                .into_iter()
                .map(|spec| {
                    let result = results
                        .remove(spec.name)
                        .unwrap_or_else(|| Err(TransportError::Command("not read".into())))
                        .map(|v| v.to_string().into_bytes());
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
    fn the_config_keeps_the_network_keys_and_the_names() {
        let c = kept_config(json!({
            "name": "vm1",
            "net0": "virtio=02:00:00:00:00:01,bridge=vmbr0",
            "net10": "virtio=02:00:00:00:00:02,bridge=vmbr1",
            "ipconfig0": "ip=dhcp",
            "network": "x",
            "net": "x",
            "netx": "x",
            "cipassword": "x",
            "sshkeys": "x",
            "description": "x",
            "smbios1": "uuid=x",
        }));
        let keys: Vec<&str> = c.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["ipconfig0", "name", "net0", "net10"]);
    }

    #[test]
    fn the_agent_is_on_with_1_or_enabled_1() {
        for (agent, on) in [
            (json!("1"), true),
            (json!(1), true),
            (json!("1,fstrim_cloned_disks=0"), true),
            (json!("enabled=1,fstrim_cloned_disks=0,type=virtio"), true),
            (json!("0"), false),
            (json!("enabled=0"), false),
            (json!("type=virtio,enabled=1"), true),
        ] {
            assert_eq!(agent_on(&json!({"agent": agent})), on, "{agent}");
        }
        assert!(!agent_on(&json!({})));
    }

    #[test]
    fn the_firewall_is_on_with_firewall_1_on_a_network_option() {
        assert!(firewall_on(
            &json!({"net0": "virtio=02:00:00:00:00:01,bridge=vmbr0,firewall=1"})
        ));
        assert!(!firewall_on(
            &json!({"net0": "virtio=02:00:00:00:00:01,bridge=vmbr0,firewall=0"})
        ));
        assert!(!firewall_on(&json!({"name": "firewall=1"})));
    }

    #[test]
    fn the_interfaces_have_no_statistics_and_a_fixed_order() {
        let v = interfaces(json!({"result": [
            {"name": "eth0", "statistics": {"rx-bytes": 1}, "hardware-address": "02:00:00:00:00:01"},
            {"name": "lo", "statistics": {"rx-bytes": 2}},
        ]}));
        assert_eq!(
            v,
            json!([
                {"name": "eth0", "hardware-address": "02:00:00:00:00:01"},
                {"name": "lo"},
            ])
        );
    }

    #[test]
    fn the_reason_of_a_status_is_the_message_of_its_body() {
        assert_eq!(
            status_reason(
                500,
                r#"{"data":null,"message":"QEMU guest agent is not running\n"}"#
            ),
            "HTTP 500: QEMU guest agent is not running"
        );
        assert_eq!(
            status_reason(403, "Permission check failed"),
            "HTTP 403: Permission check failed"
        );
        assert_eq!(status_reason(501, ""), "HTTP 501");
    }

    #[test]
    fn the_node_hosts_are_pairs_of_node_and_host() {
        let h = parse_node_hosts(" pve1=192.0.2.10, pve2 = 192.0.2.11 ,").unwrap();
        assert_eq!(h["pve1"], "192.0.2.10");
        assert_eq!(h["pve2"], "192.0.2.11");
        assert!(parse_node_hosts("pve1").is_err());
        assert!(parse_node_hosts("pve1=").is_err());
        assert!(parse_node_hosts("pve1=a,pve1=b").is_err());
    }

    #[test]
    fn the_guests_and_the_nodes_come_in_a_fixed_order() {
        let r = json!([
            {"type": "lxc", "vmid": 104, "node": "pve1", "status": "stopped"},
            {"type": "qemu", "vmid": 102, "node": "pve1", "status": "running"},
            {"type": "storage", "id": "storage/pve1/local"},
            {"type": "node", "node": "pve1"},
        ]);
        let g = guests(&r);
        assert_eq!(
            g.iter()
                .map(|g| (g.vmid.as_str(), g.kind.as_str(), g.running))
                .collect::<Vec<_>>(),
            [("102", "qemu", true), ("104", "lxc", false)]
        );
        let s = json!([
            {"type": "node", "name": "pve2", "ip": "192.0.2.11"},
            {"type": "cluster", "name": "lab"},
            {"type": "node", "name": "pve1", "ip": "192.0.2.10"},
        ]);
        assert_eq!(
            nodes(&s),
            [
                ("pve1".to_string(), Some("192.0.2.10".to_string())),
                ("pve2".to_string(), Some("192.0.2.11".to_string())),
            ]
        );
    }

    #[test]
    fn the_ssh_sections_need_a_node_credential() {
        let names = |c: &Cluster| sections(c).iter().map(|s| s.name).collect::<Vec<_>>();
        assert_eq!(
            names(&Cluster::default()),
            [
                "version",
                "cluster_status",
                "resources",
                "network",
                "guest_config",
                "guest_interfaces",
                "firewall",
                "sdn"
            ]
        );
        let c = Cluster {
            node_credential: Some("pve-nodes".into()),
            ..Cluster::default()
        };
        assert_eq!(names(&c).len(), 8 + NODE_COMMANDS.len());
    }
}
