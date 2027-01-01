//! The reader of the sections of a cluster into a [`Cluster`]: the nodes
//! with their interfaces, the guests with their NICs and interfaces, the
//! firewall options and the SDN VNets. A `{"gap": ...}` entry is a gap of
//! its item. Each value keeps the span of its section and key.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{Mac, SourceSpan};
use serde_json::Value;

use crate::velocloud::json::{J, Parsed, text};

/// The kind of a guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GuestKind {
    Qemu,
    Lxc,
}

impl GuestKind {
    /// The prefix of the port of a NIC: `tap` or `veth`.
    pub fn port_prefix(self) -> &'static str {
        match self {
            GuestKind::Qemu => "tap",
            GuestKind::Lxc => "veth",
        }
    }
}

/// An interface of a node, from the section `network`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iface {
    pub name: String,
    /// The `type`, for example `bridge`, `bond`, `eth`, `vlan` or
    /// `OVSBridge`.
    pub kind: String,
    /// The `bridge_ports` of a bridge, or the `slaves` of a bond.
    pub ports: Vec<String>,
    pub vlan_aware: bool,
    /// An omitted list uses the profile. A malformed list retains its span.
    pub vids: Result<Vec<(u16, u16)>, SourceSpan>,
    /// The addresses of `cidr` and `cidr6`, each with its length.
    pub addresses: Vec<(IpAddr, u8)>,
    pub mtu: Option<u64>,
    /// The `vlan-id` and the `vlan-raw-device` of a VLAN device.
    pub vlan: Option<(u16, String)>,
    pub span: SourceSpan,
}

/// A node with its interfaces, or the gap of its network read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub name: String,
    pub interfaces: Result<Vec<Iface>, String>,
    pub span: Option<SourceSpan>,
}

impl Node {
    /// The interface `name`.
    pub fn iface(&self, name: &str) -> Option<&Iface> {
        self.interfaces
            .as_ref()
            .ok()?
            .iter()
            .find(|i| i.name == name)
    }
}

/// A network option `net<N>` of a guest config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nic {
    pub index: u32,
    pub mac: Option<Mac>,
    pub bridge: Option<String>,
    pub tag: Option<u16>,
    pub trunks: Vec<(u16, u16)>,
    pub firewall: bool,
    pub link_down: bool,
    /// The `mtu`. The value 1 is the MTU of the bridge.
    pub mtu: Option<u64>,
    pub rate: Option<String>,
    /// The `ip` and `ip6` with a length of the LXC option or of the QEMU
    /// cloud-init `ipconfig<N>`.
    pub ip: Vec<(IpAddr, u8)>,
    /// The `gw` and `gw6` of the LXC option or of the QEMU `ipconfig<N>`.
    pub gw: Vec<IpAddr>,
    /// True if `ip` or `ip6` is `dhcp`, or `ip6` is `auto`.
    pub dynamic: bool,
    /// The span of the QEMU `ipconfig<N>` of `ip`, `gw` and `dynamic`.
    pub ip_span: Option<SourceSpan>,
    /// The keys of the option that the lowering does not handle.
    pub unhandled: Vec<String>,
    pub span: SourceSpan,
}

/// An interface that a guest reports through its agent or its container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestIface {
    pub name: String,
    pub mac: Option<Mac>,
    /// The addresses with their lengths, with no loopback and no link-local
    /// address.
    pub addresses: Vec<(IpAddr, u8)>,
    pub span: SourceSpan,
}

/// A guest of `resources`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guest {
    pub vmid: String,
    pub kind: GuestKind,
    pub node: String,
    pub name: String,
    pub running: Option<bool>,
    pub template: bool,
    pub span: SourceSpan,
    /// The NICs of the config, or the gap of the config read.
    pub nics: Result<Vec<Nic>, String>,
    /// The interfaces of `guest_interfaces`: none with no read, or the gap
    /// of the read.
    pub interfaces: Option<Result<Vec<GuestIface>, String>>,
}

/// The `enable` option of a firewall level, or the gap of its read.
pub type Enable = Result<Option<(bool, SourceSpan)>, String>;

/// The options of the firewall that the lowering reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Firewall {
    /// The datacenter `enable`.
    pub cluster: Enable,
    /// The `nftables` option of each node, or the gap of its read.
    pub nftables: BTreeMap<String, Result<bool, String>>,
    /// The `enable` of each guest with a firewall read.
    pub guests: BTreeMap<String, Enable>,
    pub invalid_cluster: Option<SourceSpan>,
    pub invalid_nodes: BTreeMap<String, SourceSpan>,
    /// The guest firewall flags whose values are unreadable.
    pub invalid_guest_enable: BTreeMap<String, SourceSpan>,
}

/// A cluster: its nodes, its guests, its firewall options and its SDN
/// VNets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cluster {
    /// The store device.
    pub device: String,
    pub nodes: Vec<Node>,
    pub guests: Vec<Guest>,
    pub firewall: Firewall,
    /// The names of the SDN VNets, or the gap of their read.
    pub vnets: Result<BTreeSet<String>, String>,
    /// The PVE version with its span.
    pub version: Option<(String, SourceSpan)>,
    /// Gap reason if the `resources` section was missing, gapped or malformed.
    pub resources_gap: Option<String>,
    /// Node, if known, and source of each resource that may be a live
    /// guest but cannot be joined to a port.
    pub unread_guests: Vec<(Option<String>, SourceSpan)>,
    pub notes: Vec<String>,
}

impl Cluster {
    pub fn node(&self, name: &str) -> Option<&Node> {
        self.nodes.iter().find(|n| n.name == name)
    }
}

/// The gap of an entry `{"gap": <reason>}`.
fn gap(j: J<'_>) -> Option<String> {
    j.v.as_object()
        .filter(|m| m.len() == 1)?
        .get("gap")?
        .as_str()
        .map(str::to_string)
}

/// A flag that is on: 1, `1` or true.
fn on(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(v) => text(v).as_deref() == Some("1"),
        None => false,
    }
}

/// An address with a length, `192.0.2.20/24`.
pub fn cidr(t: &str) -> Option<(IpAddr, u8)> {
    let (a, l) = t.trim().split_once('/')?;
    let a: IpAddr = a.parse().ok()?;
    let l: u8 = l.parse().ok()?;
    (l <= if a.is_ipv4() { 32 } else { 128 }).then_some((a, l))
}

/// VLAN ranges separated by spaces, commas or semicolons: `2-4094`,
/// `10;20;30-40`.
fn vlan_ranges(t: &str) -> Option<Vec<(u16, u16)>> {
    let mut out = Vec::new();
    if t.split([',', ';']).any(|s| s.trim().is_empty()) {
        return None;
    }
    for part in t.split([',', ';']).flat_map(str::split_whitespace) {
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (a.parse().ok()?, b.parse().ok()?),
            None => {
                let v = part.parse().ok()?;
                (v, v)
            }
        };
        if a == 0 || a > b || b > 4094 {
            return None;
        }
        out.push((a, b));
    }
    Some(out)
}

/// A loopback or a link-local address.
fn local_only(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v) => v.is_loopback() || v.is_link_local(),
        IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn interface(j: J<'_>, notes: &mut Vec<String>, node: &str) -> Option<Iface> {
    let name = j.str("iface")?.to_string();
    let words = |k: &str| -> Vec<String> {
        j.str(k)
            .map(|s| s.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default()
    };
    let kind = j.str("type").unwrap_or_default().to_string();
    let mut ports = words("bridge_ports");
    if ports.is_empty() {
        ports = words("slaves");
    }
    let vlan_aware = on(j.v.get("bridge_vlan_aware"));
    let vids = match j.get("bridge_vids") {
        None => Ok(vec![super::profile::VLAN_AWARE_VIDS]),
        Some(field) => field
            .v
            .as_str()
            .and_then(vlan_ranges)
            .filter(|ranges| !ranges.is_empty())
            .ok_or_else(|| {
                notes.push(format!("node {node} {name}: bridge_vids not read"));
                field.span()
            }),
    };
    let addresses = ["cidr", "cidr6"]
        .iter()
        .filter_map(|k| cidr(j.str(k)?))
        .collect();
    let vlan = match (j.int("vlan-id"), j.str("vlan-raw-device")) {
        (Some(v), Some(raw)) => u16::try_from(v).ok().map(|v| (v, raw.to_string())),
        _ => None,
    };
    Some(Iface {
        name,
        kind,
        ports,
        vlan_aware,
        vids,
        addresses,
        mtu: j.int("mtu").and_then(|m| u64::try_from(m).ok()),
        vlan,
        span: j.span(),
    })
}

/// The MAC of a QEMU option: the value of `macaddr`, else of the first key,
/// the model. The MAC of an LXC option: the value of `hwaddr`.
fn nic_mac(parts: &[(String, String)], kind: GuestKind) -> Option<Mac> {
    let key = match kind {
        GuestKind::Lxc => "hwaddr",
        GuestKind::Qemu => "macaddr",
    };
    parts
        .iter()
        .find(|(k, _)| k == key)
        .or(match kind {
            GuestKind::Qemu => parts.first(),
            GuestKind::Lxc => None,
        })
        .and_then(|(_, v)| v.parse().ok())
}

/// The keys of a network option that the lowering reads or that have no
/// effect on the forwarding.
const NIC_KEYS: &[&str] = &[
    "macaddr",
    "hwaddr",
    "bridge",
    "tag",
    "trunks",
    "firewall",
    "link_down",
    "mtu",
    "rate",
    "ip",
    "ip6",
    "gw",
    "gw6",
    "name",
    "type",
    "queues",
];

fn nic(index: u32, value: &str, kind: GuestKind, span: SourceSpan) -> Nic {
    let parts = key_values(value);
    let get = |k: &str| parts.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str());
    let mut unhandled = Vec::new();
    for (i, (k, _)) in parts.iter().enumerate() {
        let model = kind == GuestKind::Qemu && i == 0;
        if !model && !NIC_KEYS.contains(&k.as_str()) {
            unhandled.push(k.clone());
        }
    }
    let (ip, gw, dynamic) = ip_keys(&parts);
    let trunks = match get("trunks") {
        Some(t) => vlan_ranges(t).unwrap_or_else(|| {
            unhandled.push("trunks".into());
            Vec::new()
        }),
        None => Vec::new(),
    };
    let tag = match get("tag") {
        Some(t) => match t.parse::<u16>() {
            Ok(v) if (1..=4094).contains(&v) => Some(v),
            _ => {
                unhandled.push("tag".into());
                None
            }
        },
        None => None,
    };
    let mut flag = |key: &str| match get(key).map(str::to_ascii_lowercase).as_deref() {
        Some("1" | "on" | "yes" | "true") => true,
        None | Some("0" | "off" | "no" | "false") => false,
        Some(_) => {
            unhandled.push(key.to_string());
            false
        }
    };
    Nic {
        index,
        mac: nic_mac(&parts, kind),
        bridge: get("bridge").map(str::to_string),
        tag,
        trunks,
        firewall: flag("firewall"),
        link_down: flag("link_down"),
        mtu: get("mtu").and_then(|m| m.parse().ok()),
        rate: get("rate").map(str::to_string),
        ip,
        gw,
        dynamic,
        ip_span: None,
        unhandled,
        span,
    }
}

/// The addresses of the keys `ip` and `ip6`, the gateways of `gw` and
/// `gw6`, and true if `ip` or `ip6` is `dhcp` or `ip6` is `auto`.
fn ip_keys(parts: &[(String, String)]) -> (Vec<(IpAddr, u8)>, Vec<IpAddr>, bool) {
    let get = |k: &str| parts.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str());
    let ip = ["ip", "ip6"].iter().filter_map(|k| cidr(get(k)?)).collect();
    let gw = ["gw", "gw6"]
        .iter()
        .filter_map(|k| get(k)?.parse().ok())
        .collect();
    let dynamic = get("ip") == Some("dhcp") || matches!(get("ip6"), Some("dhcp" | "auto"));
    (ip, gw, dynamic)
}

fn key_values(value: &str) -> Vec<(String, String)> {
    value
        .split(',')
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

/// The NICs of a guest config. A QEMU NIC `net<N>` takes the addresses of
/// the cloud-init `ipconfig<N>`.
fn nics(config: J<'_>, kind: GuestKind) -> Vec<Nic> {
    let mut out: Vec<Nic> = config
        .members()
        .into_iter()
        .filter_map(|(k, j)| {
            let n: u32 = k.strip_prefix("net")?.parse().ok()?;
            Some(nic(n, j.v.as_str()?, kind, j.span()))
        })
        .collect();
    if kind == GuestKind::Qemu {
        for (k, j) in config.members() {
            let Some(n) = k
                .strip_prefix("ipconfig")
                .and_then(|n| n.parse::<u32>().ok())
            else {
                continue;
            };
            let (Some(nic), Some(value)) = (out.iter_mut().find(|x| x.index == n), j.v.as_str())
            else {
                continue;
            };
            (nic.ip, nic.gw, nic.dynamic) = ip_keys(&key_values(value));
            nic.ip_span = Some(j.span());
        }
    }
    out.sort_by_key(|n| n.index);
    out
}

/// The interfaces of a guest answer.
fn guest_ifaces(list: J<'_>) -> Vec<GuestIface> {
    list.elems()
        .into_iter()
        .filter(|j| j.v.is_object())
        .map(|j| {
            let mac = j
                .str("hardware-address")
                .or_else(|| j.str("hwaddr"))
                .and_then(|m| m.parse().ok());
            let addresses = j
                .list("ip-addresses")
                .into_iter()
                .filter_map(|a| {
                    let ip: IpAddr = a.str("ip-address")?.parse().ok()?;
                    let len = u8::try_from(a.int("prefix")?).ok()?;
                    (len <= if ip.is_ipv4() { 32 } else { 128 } && !local_only(ip))
                        .then_some((ip, len))
                })
                .collect();
            GuestIface {
                name: j.str("name").unwrap_or_default().to_string(),
                mac,
                addresses,
                span: j.span(),
            }
        })
        .collect()
}

fn firewall_span(level: J<'_>, key: &str) -> SourceSpan {
    let options = level.get("options").unwrap_or(level);
    options.get(key).unwrap_or(options).span()
}

/// An omitted flag has a default only in a collected options object.
fn firewall_flag(level: Option<J<'_>>, key: &str) -> Enable {
    let Some(level) = level else {
        return Err("not collected".into());
    };
    if let Some(g) = gap(level) {
        return Err(g);
    }
    let Some(options) = level.get("options") else {
        return Err("no options".into());
    };
    if let Some(g) = gap(options) {
        return Err(g);
    }
    if !options.v.is_object() {
        return Err("invalid firewall options".into());
    }
    let Some(e) = options.get(key) else {
        return Ok(None);
    };
    let flag = match e.v {
        Value::Bool(b) => *b,
        v => match text(v).as_deref() {
            Some("1") => true,
            Some("0") => false,
            _ => return Err(format!("invalid {key} option")),
        },
    };
    Ok(Some((flag, e.span())))
}

/// Reads the sections of the cluster `device`.
pub fn read(device: &str, p: &Parsed) -> Cluster {
    let mut notes: Vec<String> = p.notes.clone();
    let version = p
        .root("version")
        .and_then(|r| r.get("version"))
        .and_then(|v| Some((v.v.as_str()?.to_string(), v.span())));

    // The nodes of `cluster_status`, and each node of `network`.
    let mut names: BTreeSet<String> = p
        .root("cluster_status")
        .map(|r| {
            r.rows()
                .into_iter()
                .filter(|x| x.str("type") == Some("node"))
                .filter_map(|x| x.str("name").map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let network = p.root("network");
    if let Some(n) = network {
        names.extend(n.members().into_iter().map(|(k, _)| k.to_string()));
    }
    let nodes = names
        .into_iter()
        .map(|name| {
            let entry = network.and_then(|n| n.get(&name));
            let interfaces = match entry {
                None => Err("network not collected".to_string()),
                Some(e) => match gap(e) {
                    Some(g) => Err(g),
                    None => Ok(e
                        .elems()
                        .into_iter()
                        .filter_map(|i| interface(i, &mut notes, &name))
                        .collect()),
                },
            };
            Node {
                span: entry.map(J::span),
                name,
                interfaces,
            }
        })
        .collect();

    let configs = p.root("guest_config");
    let ifaces = p.root("guest_interfaces");
    let mut guests = Vec::new();
    let resources_root = p.root("resources");
    let resources_gap = match resources_root {
        None => {
            let msg = "resources section not collected or unreadable".to_string();
            notes.push(msg.clone());
            Some(msg)
        }
        Some(r) => match gap(r) {
            Some(g) => {
                notes.push(format!("resources: {g}"));
                Some(g)
            }
            None if !(r.v.is_array() || r.v.get("data").is_some_and(Value::is_array)) => {
                let msg = "resources section has unexpected JSON shape".to_string();
                notes.push(msg.clone());
                Some(msg)
            }
            None => None,
        },
    };
    let mut unread_guests = Vec::new();
    for r in resources_root
        .filter(|_| resources_gap.is_none())
        .map(|r| r.get("data").unwrap_or(r).elems())
        .unwrap_or_default()
    {
        let kind = match r.str("type") {
            Some("qemu") => Some(GuestKind::Qemu),
            Some("lxc") => Some(GuestKind::Lxc),
            Some(_) => continue,
            None => None,
        };
        let node = r.str("node");
        let vmid = r
            .text("vmid")
            .filter(|_| r.v["vmid"].is_string() || r.v["vmid"].is_u64());
        let (Some(kind), Some(vmid), Some(node)) = (kind, vmid, node) else {
            notes.push("resources: unread guest identity".to_owned());
            if !on(r.v.get("template")) && r.str("status") != Some("stopped") {
                unread_guests.push((node.map(str::to_owned), r.span()));
            }
            continue;
        };
        let entry = configs.and_then(|c| c.get(&vmid));
        let config = entry.and_then(|e| e.get("config"));
        let nics = match (entry, config) {
            (None, _) => Err("config not collected".to_string()),
            (Some(e), _) if gap(e).is_some() => Err(gap(e).unwrap_or_default()),
            (Some(_), None) => Err("config not collected".to_string()),
            (Some(_), Some(c)) => match gap(c) {
                Some(g) => Err(g),
                None => Ok(nics(c, kind)),
            },
        };
        let template = on(r.v.get("template"))
            || config.is_some_and(|c| gap(c).is_none() && on(c.v.get("template")));
        let name = r
            .str("name")
            .or_else(|| config.and_then(|c| c.str("name").or_else(|| c.str("hostname"))))
            .unwrap_or(&vmid)
            .to_string();
        let interfaces = ifaces.and_then(|i| i.get(&vmid)).map(|e| match gap(e) {
            Some(g) => Err(g),
            None => Ok(guest_ifaces(e)),
        });
        guests.push(Guest {
            vmid,
            kind,
            node: node.to_string(),
            name,
            running: match r.str("status") {
                Some("running") => Some(true),
                Some("stopped") => Some(false),
                _ => None,
            },
            template,
            span: r.span(),
            nics,
            interfaces,
        });
    }
    guests.sort_by(|a, b| (&a.node, &a.vmid).cmp(&(&b.node, &b.vmid)));

    let fw = p.root("firewall");
    let level = fw.and_then(|f| f.get("cluster"));
    let cluster = firewall_flag(level, "enable");
    let invalid_cluster = level
        .filter(|_| cluster.is_err())
        .map(|l| firewall_span(l, "enable"));
    let mut invalid_nodes = BTreeMap::new();
    let mut nftables = BTreeMap::new();
    for n in &guests_nodes(&guests, &p.root("cluster_status")) {
        let level = fw.and_then(|f| f.get("nodes")).and_then(|x| x.get(n));
        let v = firewall_flag(level, "nftables").map(|value| value.is_some_and(|x| x.0));
        if v.is_err()
            && let Some(l) = level
        {
            invalid_nodes.insert(n.clone(), firewall_span(l, "nftables"));
        }
        nftables.insert(n.clone(), v);
    }
    let mut guest_fw = BTreeMap::new();
    let mut invalid_guest_enable = BTreeMap::new();
    if let Some(g) = fw.and_then(|f| f.get("guests")) {
        for (vmid, level) in g.members() {
            let flag = firewall_flag(Some(level), "enable");
            if flag.is_err() {
                invalid_guest_enable.insert(vmid.to_string(), firewall_span(level, "enable"));
            }
            guest_fw.insert(vmid.to_string(), flag);
        }
    }

    let vnets = match p.root("sdn") {
        None => Err("sdn not collected".to_string()),
        Some(s) => match s.get("vnets") {
            Some(v) => match gap(v) {
                Some(g) => Err(g),
                None => Ok(v
                    .rows()
                    .into_iter()
                    .filter_map(|x| x.str("vnet").map(str::to_string))
                    .collect()),
            },
            None => Err("no vnets".to_string()),
        },
    };

    Cluster {
        device: device.to_string(),
        nodes,
        guests,
        firewall: Firewall {
            cluster,
            nftables,
            guests: guest_fw,
            invalid_cluster,
            invalid_nodes,
            invalid_guest_enable,
        },
        vnets,
        version,
        resources_gap,
        unread_guests,
        notes,
    }
}

/// The nodes of the guests and of `cluster_status`.
fn guests_nodes(guests: &[Guest], status: &Option<J<'_>>) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = guests.iter().map(|g| g.node.clone()).collect();
    if let Some(s) = status {
        out.extend(
            s.rows()
                .into_iter()
                .filter(|x| x.str("type") == Some("node"))
                .filter_map(|x| x.str("name").map(str::to_string)),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_qemu_option_gives_its_mac_its_bridge_and_its_flags() {
        let n = nic(
            1,
            "virtio=00:00:5E:00:53:03,bridge=vmbr0,tag=105,link_down=1,firewall=1",
            GuestKind::Qemu,
            SourceSpan::line("f", 1),
        );
        assert_eq!(n.mac, "00:00:5e:00:53:03".parse().ok());
        assert_eq!(n.bridge.as_deref(), Some("vmbr0"));
        assert_eq!(n.tag, Some(105));
        assert!(n.link_down && n.firewall);
        assert!(n.unhandled.is_empty());
    }

    #[test]
    fn a_qemu_nic_takes_the_addresses_of_its_cloud_init_ipconfig() {
        let config = r#"{"100": {"config": {
            "net0": "virtio=00:00:5E:00:53:06,bridge=vmbr0",
            "ipconfig0": "ip=192.0.2.5/24,gw=192.0.2.1,ip6=2001:db8::5/64,gw6=2001:db8::1",
            "net1": "virtio=00:00:5E:00:53:07,bridge=vmbr0",
            "ipconfig1": "ip=dhcp",
            "ipconfig2": "ip=192.0.2.9/24"
        }}}"#;
        let p = Parsed::new(&BTreeMap::from([(
            "guest_config".to_string(),
            (config.as_bytes().to_vec(), "c/guest_config".to_string()),
        )]));
        let c = p
            .root("guest_config")
            .and_then(|r| r.get("100"))
            .and_then(|g| g.get("config"))
            .unwrap();
        let n = nics(c, GuestKind::Qemu);
        assert_eq!(n.len(), 2);
        assert_eq!(
            n[0].ip,
            [
                ("192.0.2.5".parse().unwrap(), 24),
                ("2001:db8::5".parse().unwrap(), 64)
            ]
        );
        assert_eq!(
            n[0].gw,
            [
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse().unwrap()
            ]
        );
        assert!(!n[0].dynamic);
        assert!(n[0].ip_span.is_some());
        assert!(n[1].ip.is_empty());
        assert!(n[1].dynamic);
        assert!(nics(c, GuestKind::Lxc).iter().all(|x| x.ip.is_empty()));
    }

    #[test]
    fn an_lxc_option_gives_its_address_and_its_gateway() {
        let n = nic(
            0,
            "name=eth0,bridge=vmbr0,hwaddr=00:00:5E:00:53:05,ip=192.0.2.201/24,gw=192.0.2.1,type=veth,host-managed=1",
            GuestKind::Lxc,
            SourceSpan::line("f", 1),
        );
        assert_eq!(n.mac, "00:00:5e:00:53:05".parse().ok());
        assert_eq!(n.ip, [("192.0.2.201".parse().unwrap(), 24)]);
        assert_eq!(n.gw, ["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(n.unhandled, ["host-managed"]);
    }

    #[test]
    fn the_trunks_and_the_vids_are_ranges() {
        assert_eq!(
            vlan_ranges("10;20;30-40"),
            Some(vec![(10, 10), (20, 20), (30, 40)])
        );
        assert_eq!(vlan_ranges("2-4094"), Some(vec![(2, 4094)]));
        assert_eq!(vlan_ranges("0"), None);
    }
}
