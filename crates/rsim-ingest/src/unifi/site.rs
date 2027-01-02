//! The handlers of a UniFi site: typed structures from the JSON sections of
//! the site.

use std::collections::{BTreeMap, BTreeSet};

use rsim_core::Mac;
use serde_json::Value;

/// A network of the site. Each network is one bridge domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    /// VLAN processing was enabled but the ID or enable flag was invalid.
    pub invalid_vlan: bool,
    pub id: String,
    pub name: String,
    pub purpose: String,
    /// The VLAN of the network. `None` for the default network.
    pub vlan: Option<u16>,
    /// The network in CIDR form, if the controller gives one.
    pub subnet: Option<String>,
    pub isolation: bool,
    pub enabled: bool,
    pub index: usize,
}

/// A WLAN: an SSID and its network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wlan {
    pub id: String,
    pub ssid: String,
    pub network: String,
    pub(crate) network_error: Option<String>,
    pub enabled: bool,
    /// The legacy WLAN isolation flag. An effective per-AP policy needs
    /// evidence of the mapping to the virtual AP and any overrides.
    pub isolation: bool,
    /// A guest policy is on.
    pub guest: bool,
    pub index: usize,
}

/// The forwarding mode of a switch port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forward {
    /// The native network and each other network with its tag.
    All,
    /// The native network only.
    Native,
    /// The native network and each listed network, or each network that is
    /// not excluded if the port lists none.
    Customize,
    Disabled,
    /// The port states no mode. It carries the native network only, except
    /// the uplink port of an access point, which carries each network.
    Unstated,
    /// A mode that the handler does not know.
    Other,
}

/// A port of a switch or an access point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub idx: u32,
    pub up: bool,
    pub up_known: bool,
    pub enabled: bool,
    pub forward: Forward,
    pub native: Option<String>,
    pub excluded: Vec<String>,
    /// The tagged networks of a `Customize` port, if the port lists them.
    pub tagged: Option<Vec<String>>,
    /// The STP state, for example `forwarding`.
    pub stp_state: Option<String>,
    /// Operational Edge status. The configured mode can be automatic.
    pub stp_edge_port: Option<bool>,
    pub is_uplink: Option<bool>,
    pub stp_uplink: Option<bool>,
    /// The ID of the port profile of the port when the section
    /// `port_profiles` has no profile with that ID.
    pub profile_not_read: Option<String>,
    pub profile_rows: Vec<u32>,
    pub disputed_tags: BTreeSet<u16>,
    pub isolation: bool,
    /// The source MACs of `port_security_mac_address` on a port with
    /// `port_security_enabled` on.
    pub allowed_macs: Option<BTreeSet<Mac>>,
    /// The ports of the link aggregation of a port with the `op_mode`
    /// `aggregate`, this port first: `aggregate_members`, else the
    /// `aggregate_num_ports` ports from this port.
    pub aggregate: Option<Vec<u32>>,
    /// The `aggregated_by` port of the `port_table` entry: `Ok(None)` for
    /// `false` or no value, and `Err` for a value that is no port number.
    pub aggregated_by: Result<Option<u32>, String>,
    /// The other member ports of the link aggregation of this port.
    pub members: Vec<u32>,
    /// The link speed in Mbit/s, the duplex and the media of the port.
    pub speed: Option<u64>,
    pub full_duplex: Option<bool>,
    pub media: Option<String>,
    /// The settings of the port that the lowering does not read: an
    /// `op_mode` other than `switch` and `aggregate`, port security
    /// settings that the sources give differently or that are not read, and
    /// a link aggregation whose members are not known.
    pub unhandled: Vec<String>,
}

impl Port {
    pub(super) fn admits_tag(&self, n: &Network) -> bool {
        match (self.forward, &self.tagged) {
            (Forward::All, _) => true,
            (Forward::Customize, Some(ids)) => ids.contains(&n.id),
            (Forward::Customize, None) => !self.excluded.contains(&n.id),
            _ => false,
        }
    }

    /// True if the port forwards frames: up, enabled and not blocked by
    /// STP.
    pub fn forwarding(&self) -> bool {
        self.up
            && self.enabled
            && self.forward != Forward::Disabled
            && self.stp_state.as_deref() == Some("forwarding")
    }
}

impl Port {
    /// True if only the STP state keeps the port from forwarding.
    pub fn blocked(&self) -> bool {
        self.up
            && self.enabled
            && self.forward != Forward::Disabled
            && matches!(
                self.stp_state.as_deref(),
                Some("blocking" | "discarding" | "learning" | "listening" | "disabled")
            )
    }
}

/// The kind of a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeviceKind {
    Switch,
    AccessPoint,
    /// A gateway or another kind that the lowering does not handle.
    Other,
}

/// An SSID on an access point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vap {
    pub ssid: String,
    pub wlan: Option<String>,
    /// The radio band, for example `ng` or `na`.
    pub radio: Option<String>,
    pub up: bool,
}

/// A switch, an access point or another device of the site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// A disconnected device can still have a cached port table.
    pub disconnected: bool,
    pub mac: String,
    pub name: String,
    pub kind: DeviceKind,
    pub type_name: String,
    pub ports: Vec<Port>,
    /// The port of the uplink of the device.
    pub uplink_port: Option<u32>,
    /// The MAC of the device of the uplink and its port.
    pub uplink_peer: Option<(String, u32)>,
    /// The device reports one physical port and a wired uplink with no link loss.
    pub(crate) single_wired_uplink: bool,
    /// The LLDP neighbours: the local port and the chassis MAC.
    pub lldp: Vec<(u32, String)>,
    /// The MAC of the gateway of the management network of the device.
    pub gateway_mac: Option<String>,
    /// The speed in Mbit/s, the duplex and the media of the uplink.
    pub uplink_speed: Option<u64>,
    pub uplink_full_duplex: Option<bool>,
    pub uplink_media: Option<String>,
    pub vaps: Vec<Vap>,
    /// The aggregation port of each other member port of a link
    /// aggregation.
    pub lag_members: BTreeMap<u32, u32>,
    /// The flag `jumboframe_enabled` of the device record.
    pub jumbo: Option<bool>,
    pub index: usize,
}

/// A client of the site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    pub mac: String,
    pub ip: Option<String>,
    pub name: String,
    pub network: Option<String>,
    pub(crate) network_error: Option<String>,
    pub(crate) named_network: Option<String>,
    pub(crate) unmapped_uuid: Option<String>,
    pub(crate) reported_vlan: Option<u16>,
    pub wired: bool,
    /// The switch and the port of a wired client.
    pub switch: Option<(String, u32)>,
    /// The access point and the SSID of a wireless client.
    pub ap: Option<(String, String)>,
    /// The radio band of a wireless client, for example `ng` or `na`.
    pub radio: Option<String>,
    pub index: usize,
}

/// The handled parts of a UniFi site.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Site {
    pub networks: Vec<Network>,
    pub wlans: Vec<Wlan>,
    pub devices: Vec<Device>,
    pub clients: Vec<Client>,
    /// Names of UniFi sections that were missing or did not carry a JSON array
    /// / `{"data": [...]}` wrapper.
    pub missing_sections: Vec<&'static str>,
}

impl Network {
    /// A controller VPN does not identify a LAN broadcast domain.
    pub(crate) fn bridge(&self) -> bool {
        self.enabled
            && !self.invalid_vlan
            && !matches!(
                self.purpose.as_str(),
                "wan" | "vpn" | "remote-user-vpn" | "site-vpn"
            )
            && !self.purpose.starts_with("vpn-")
    }
}

/// Keep unique labels readable. On collision the site and full chassis
/// identity are stable under input order changes.
pub(crate) fn scoped_name(site: &str, mac: &str) -> String {
    format!("{site}/device/{}", mac.replace(':', ""))
}

impl Site {
    /// The enabled network with the ID `id`.
    pub fn network(&self, id: &str) -> Option<&Network> {
        self.networks.iter().find(|n| n.id == id && n.bridge())
    }

    pub fn device(&self, mac: &str) -> Option<&Device> {
        self.devices.iter().find(|d| d.mac == mac)
    }
}

/// A successful read can report an empty table.
pub fn has_items(v: &Value) -> bool {
    rsim_store::transport::unifi_rows(v).is_some()
}

/// Return only usable controller replies, including in older snapshots.
/// Call `has_items` to distinguish an empty list from a failed response.
pub fn items(v: &Value) -> &[Value] {
    rsim_store::transport::unifi_rows(v).unwrap_or_default()
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

fn b(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}

fn n(v: &Value, k: &str) -> Option<u64> {
    v.get(k).and_then(Value::as_u64)
}

fn strings(v: &Value, k: &str) -> Vec<String> {
    v.get(k)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// UniFi can report a wired parent and its port without naming the local
/// port. Resolve it once for the site so that topology, MAC learning and
/// forwarding use the same physical link. VLAN and STP checks run later.
fn resolve_switch_uplinks(devices: &mut [Device], rows: &[Value]) {
    if !devices
        .iter()
        .any(|d| d.kind == DeviceKind::Switch && d.uplink_peer.is_some() && d.uplink_port.is_none())
    {
        return;
    }
    let mut by_mac = BTreeMap::new();
    let mut children = BTreeMap::new();
    for (i, d) in devices.iter().enumerate() {
        by_mac
            .entry(d.mac.as_str())
            .and_modify(|v| *v = None)
            .or_insert(Some(i));
        if let Some((mac, port)) = &d.uplink_peer {
            *children.entry((mac.as_str(), *port)).or_insert(0usize) += 1;
        }
    }
    let mut resolved = Vec::new();
    for (i, d) in devices.iter().enumerate() {
        let Some((mac, remote)) = &d.uplink_peer else {
            continue;
        };
        if d.kind != DeviceKind::Switch
            || d.uplink_port.is_some()
            || d.mac == *mac
            || children[&(mac.as_str(), *remote)] != 1
            || by_mac[d.mac.as_str()].is_none()
        {
            continue;
        }
        let Some(&Some(j)) = by_mac.get(mac.as_str()) else {
            continue;
        };
        let parent = &devices[j];
        if parent.kind != DeviceKind::Switch
            || parent.uplink_port == Some(*remote)
            || !parent
                .ports
                .iter()
                .any(|p| p.idx == *remote && p.up && p.enabled)
        {
            continue;
        }
        if let Some(local) = switch_uplink(d, parent, *remote, rows)
            && !children.contains_key(&(d.mac.as_str(), local))
        {
            resolved.push((i, local));
        }
    }
    for (i, port) in resolved {
        devices[i].uplink_port = Some(port);
    }
}

fn switch_uplink(d: &Device, parent: &Device, remote: u32, rows: &[Value]) -> Option<u32> {
    let child = &rows[d.index];
    let up = child.get("uplink")?;
    if up.get("type").is_some_and(|v| v != "wire")
        || up.get("port_idx").is_some_and(|v| !v.is_null())
        || up.get("up").and_then(Value::as_bool) == Some(false)
    {
        return None;
    }
    let mut candidates = d.lldp.iter().filter(|(_, mac)| mac == &parent.mac);
    let local = candidates.next()?.0;
    if candidates.any(|(port, _)| *port != local)
        || !d.ports.iter().any(|p| p.idx == local && p.up && p.enabled)
    {
        return None;
    }

    // Fold member ports before comparing the two directions of a LAG.
    let logical = |dev: &Device, port: u32| dev.lag_members.get(&port).copied().unwrap_or(port);
    let mut confirmed = false;
    for (dev, port, other, far) in [(d, local, parent, remote), (parent, remote, d, local)] {
        for row in items(&rows[dev.index]["lldp_table"]) {
            let Some(number) = n(row, "local_port_idx").and_then(|v| u32::try_from(v).ok()) else {
                continue;
            };
            let here = logical(dev, number) == port;
            let matches = row
                .get("chassis_id")
                .and_then(Value::as_str)
                .is_some_and(|id| id.eq_ignore_ascii_case(&other.mac));
            if here != matches {
                return None;
            }
            if here && let Some(id) = row.get("port_id").and_then(Value::as_str) {
                let number = id.strip_prefix("Port ").unwrap_or(id).parse().ok()?;
                if logical(other, number) != far {
                    return None;
                }
                confirmed = true;
            }
        }
    }
    for row in items(&rows[parent.index]["downlink_table"]) {
        let Some(number) = n(row, "port_idx").and_then(|v| u32::try_from(v).ok()) else {
            continue;
        };
        let Some(mac) = row.get("mac").and_then(Value::as_str) else {
            continue;
        };
        let here = logical(parent, number) == remote;
        if here != mac.eq_ignore_ascii_case(&d.mac) {
            return None;
        }
        confirmed |= here;
    }
    confirmed.then_some(local)
}

/// A key that occurs on different network rows has no unique owner.
#[derive(Default)]
struct NetworkKeys<'a> {
    ids: BTreeMap<&'a str, Option<&'a Network>>,
    names: BTreeMap<&'a str, Option<&'a Network>>,
}

impl<'a> NetworkKeys<'a> {
    fn new(rows: &'a [Value], networks: &'a [Network]) -> Self {
        let mut keys = Self::default();
        for net in networks {
            for field in ["_id", "external_id", "legacy_id"] {
                if let Some(id) = rows[net.index].get(field).and_then(Value::as_str)
                    && !id.is_empty()
                {
                    keys.ids
                        .entry(id)
                        .and_modify(|owner| {
                            if *owner != Some(net) {
                                *owner = None;
                            }
                        })
                        .or_insert(Some(net));
                }
            }
            if !net.name.is_empty() {
                keys.names
                    .entry(&net.name)
                    .and_modify(|v| *v = None)
                    .or_insert(Some(net));
            }
        }
        keys
    }

    fn id(&self, id: &str) -> Result<Option<&'a Network>, String> {
        match self.ids.get(id) {
            Some(Some(net)) if self.ids.get(net.id.as_str()) == Some(&Some(*net)) => Ok(Some(net)),
            Some(_) => Err(format!("network ID {id} is ambiguous")),
            None => Ok(None),
        }
    }

    fn client(&self, row: &Value, wired: bool) -> Result<ClientNetwork, String> {
        let mut result = ClientNetwork::default();
        if let Some(id) = row.get("network_id").filter(|v| !v.is_null()) {
            let id = id.as_str().ok_or("invalid network_id")?;
            match self.id(id)? {
                Some(net) => result.id = Some(net.id.clone()),
                None if !wired && uuid(id) => result.unmapped_uuid = Some(id.to_string()),
                None => return Err(format!("network ID {id} not in the site")),
            }
        }
        if !wired
            && let Some(name) = row.get("network").and_then(Value::as_str)
            && let Some(owner) = self.names.get(name)
        {
            if let Some(net) = owner {
                self.id(&net.id)?;
                result.named = Some(net.id.clone());
            } else if result.id.is_none() {
                return Err(format!("network name {name} is ambiguous"));
            }
        }
        if !wired && let Some(v) = row.get("vlan").filter(|v| !v.is_null()) {
            let tag = n(row, "vlan")
                .and_then(|v| u16::try_from(v).ok())
                .or_else(|| v.as_str()?.parse().ok());
            match tag {
                Some(t @ 1..=4094) => result.vlan = Some(t),
                Some(0) => {}
                _ if result.unmapped_uuid.is_some() => return Err("invalid client VLAN".into()),
                _ => {}
            }
        }
        Ok(result)
    }
}

#[derive(Default)]
struct ClientNetwork {
    id: Option<String>,
    named: Option<String>,
    unmapped_uuid: Option<String>,
    vlan: Option<u16>,
}

fn uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Reads the sections of a site. Each argument is the parsed JSON of one
/// section; a missing section is `Value::Null`. A port with a `portconf_id`
/// takes the networks and the isolation of that port profile.
pub fn read(
    networks: &Value,
    wlans: &Value,
    devices: &Value,
    clients: &Value,
    port_profiles: &Value,
) -> Site {
    let mut missing_sections = Vec::new();
    for (name, val) in [
        ("networks", networks),
        ("wlans", wlans),
        ("devices", devices),
        ("clients", clients),
        ("port_profiles", port_profiles),
    ] {
        if !has_items(val) {
            missing_sections.push(name);
        }
    }
    let mut profiles = BTreeMap::<&str, Vec<(u32, &Value)>>::new();
    for (i, profile) in items(port_profiles).iter().enumerate() {
        if let Some(id) = profile.get("_id").and_then(Value::as_str) {
            profiles
                .entry(id)
                .or_default()
                .push((u32::try_from(i + 1).unwrap_or(u32::MAX), profile));
        }
    }
    let rows = items(networks);
    let networks: Vec<_> = rows
        .iter()
        .enumerate()
        .filter_map(|(index, x)| {
            let enabled = b(x, "vlan_enabled");
            let vlan = enabled
                .then(|| {
                    let v = x.get("vlan")?;
                    v.as_u64()
                        .and_then(|v| u16::try_from(v).ok())
                        .or_else(|| v.as_str()?.parse().ok())
                        .filter(|t| (1..=4094).contains(t))
                })
                .flatten();
            Some(Network {
                invalid_vlan: (enabled && vlan.is_none())
                    || x.get("vlan_enabled").is_some_and(|v| !v.is_boolean()),
                id: s(x, "_id").filter(|id| !id.is_empty())?,
                name: s(x, "name").unwrap_or_default(),
                purpose: s(x, "purpose").unwrap_or_default(),
                vlan,
                subnet: s(x, "ip_subnet"),
                isolation: b(x, "network_isolation_enabled"),
                enabled: x.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                index,
            })
        })
        .collect();
    let keys = NetworkKeys::new(rows, &networks);
    let wlans = items(wlans)
        .iter()
        .enumerate()
        .filter_map(|(index, x)| {
            let id = s(x, "networkconf_id")?;
            let (network, network_error) = match keys.id(&id) {
                Ok(Some(net)) => (net.id.clone(), None),
                Ok(None) => (id.clone(), Some(format!("network ID {id} not in the site"))),
                Err(why) => (id, Some(why)),
            };
            Some(Wlan {
                id: s(x, "_id")?,
                ssid: s(x, "name")?,
                network,
                network_error,
                enabled: x.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                isolation: b(x, "l2_isolation"),
                guest: b(x, "is_guest"),
                index,
            })
        })
        .collect();
    let device_rows = items(devices);
    let devices = device_rows
        .iter()
        .enumerate()
        .filter_map(|(index, x)| {
            let type_name = s(x, "type").unwrap_or_default();
            let kind = match type_name.as_str() {
                "usw" => DeviceKind::Switch,
                "uap" => DeviceKind::AccessPoint,
                _ => DeviceKind::Other,
            };
            let ports = x
                .get("port_table")
                .and_then(Value::as_array)
                .map(|a| {
                    let overrides = x
                        .get("port_overrides")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or_default();
                    a.iter()
                        .filter_map(|x| port(x, &profiles, overrides, &networks))
                        .collect()
                })
                .unwrap_or_default();
            let (ports, lag_members) = fold_aggregates(ports);
            let lag = |p: u32| lag_members.get(&p).copied().unwrap_or(p);
            let up = x.get("uplink");
            let uplink_port = up
                .and_then(|u| n(u, "port_idx"))
                .and_then(|p| u32::try_from(p).ok())
                .map(lag);
            let uplink_peer = up.and_then(|u| {
                let mac = s(u, "uplink_mac")?;
                let p = u32::try_from(n(u, "uplink_remote_port")?).ok()?;
                Some((mac.to_lowercase(), p))
            });
            // An explicit switch port cannot prove a working wire when the
            // uplink itself reports a loss. Keep a confirmed down port for
            // the normal down-port handling, but never join conflicting rows.
            let uplink_port = uplink_port.filter(|&port| {
                kind != DeviceKind::Switch
                    || uplink_peer.is_none()
                    || up.and_then(|u| u.get("up")).and_then(Value::as_bool) != Some(false)
                    || ports.iter().any(|p| p.idx == port && p.up_known && !p.up)
            });
            let lldp = x
                .get("lldp_table")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|e| {
                            let p = u32::try_from(n(e, "local_port_idx")?).ok()?;
                            Some((lag(p), s(e, "chassis_id")?.to_lowercase()))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut vaps: Vec<Vap> = x
                .get("vap_table")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| {
                            Some(Vap {
                                ssid: s(v, "essid")?,
                                wlan: s(v, "wlanconf_id"),
                                radio: s(v, "radio"),
                                up: v.get("up").and_then(Value::as_bool).unwrap_or(true),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            vaps.sort_by(|a, b| {
                (&a.ssid, &a.wlan, &a.radio, a.up).cmp(&(&b.ssid, &b.wlan, &b.radio, b.up))
            });
            vaps.dedup();
            Some(Device {
                disconnected: n(x, "state") == Some(0),
                mac: s(x, "mac")?.to_lowercase(),
                name: s(x, "name").unwrap_or_else(|| s(x, "mac").unwrap_or_default()),
                kind,
                type_name,
                ports,
                uplink_port,
                uplink_peer,
                single_wired_uplink: x
                    .get("port_table")
                    .and_then(Value::as_array)
                    .is_some_and(|rows| rows.len() == 1)
                    && up.is_some_and(|u| {
                        u.get("type").and_then(Value::as_str) == Some("wire")
                            && u.get("up").is_none_or(|v| v.as_bool() == Some(true))
                    }),
                lldp,
                gateway_mac: s(x, "gateway_mac").map(|m| m.to_lowercase()),
                uplink_speed: up.and_then(|u| n(u, "speed")).filter(|s| *s > 0),
                uplink_full_duplex: up
                    .and_then(|u| u.get("full_duplex"))
                    .and_then(Value::as_bool),
                uplink_media: up.and_then(|u| s(u, "media")),
                vaps,
                lag_members,
                jumbo: x.get("jumboframe_enabled").and_then(Value::as_bool),
                index,
            })
        })
        .collect::<Vec<Device>>();
    let lags: BTreeMap<String, BTreeMap<u32, u32>> = devices
        .iter()
        .map(|d| (d.mac.clone(), d.lag_members.clone()))
        .collect();
    let lag_of = |mac: &str, p: u32| lags.get(mac).and_then(|m| m.get(&p).copied()).unwrap_or(p);
    let mut devices = devices;
    for d in &mut devices {
        if let Some((m, p)) = &mut d.uplink_peer {
            *p = lag_of(m, *p);
        }
    }
    resolve_switch_uplinks(&mut devices, device_rows);
    let clients = items(clients)
        .iter()
        .enumerate()
        .filter_map(|(index, x)| {
            let mac = s(x, "mac")?.to_lowercase();
            let wired = b(x, "is_wired");
            let switch = match (s(x, "sw_mac"), n(x, "sw_port")) {
                (Some(m), Some(p)) if wired => u32::try_from(p).ok().map(|p| {
                    let m = m.to_lowercase();
                    let p = lag_of(&m, p);
                    (m, p)
                }),
                _ => None,
            };
            let ap = match (s(x, "ap_mac"), s(x, "essid")) {
                (Some(m), Some(e)) if !wired => Some((m.to_lowercase(), e)),
                _ => None,
            };
            let (network, network_error) = match keys.client(x, wired) {
                Ok(n) => (n, None),
                Err(why) => (ClientNetwork::default(), Some(why)),
            };
            Some(Client {
                name: s(x, "name")
                    .or_else(|| s(x, "hostname"))
                    .unwrap_or_else(|| mac.clone()),
                mac,
                ip: s(x, "ip"),
                network: network.id,
                network_error,
                named_network: network.named,
                unmapped_uuid: network.unmapped_uuid,
                reported_vlan: network.vlan,
                wired,
                switch,
                radio: if wired { None } else { s(x, "radio") },
                ap,
                index,
            })
        })
        .collect();
    Site {
        networks,
        wlans,
        devices,
        clients,
        missing_sections,
    }
}

/// The port of a `port_table` entry. A known `tagged_vlan_mgmt` sets the
/// mode of a port that `forward` does not disable. The forward mode, the
/// native network, the tagged networks and the isolation of a port with a
/// `portconf_id` are the values of that profile of `profiles`. The entry,
/// its profile and its entry of `overrides` give the settings of
/// `Port::unhandled`.
fn port(
    x: &Value,
    profiles: &BTreeMap<&str, Vec<(u32, &Value)>>,
    overrides: &[Value],
    networks: &[Network],
) -> Option<Port> {
    let Some(rows) = x
        .get("portconf_id")
        .and_then(Value::as_str)
        .and_then(|id| profiles.get(id))
    else {
        return port_settings(x, None, overrides);
    };
    let mut port = port_settings(x, Some(rows.first()?.1), overrides)?;
    port.profile_rows = rows.iter().map(|(i, _)| *i).collect();
    for (_, value) in &rows[1..] {
        let other = port_settings(x, Some(value), overrides)?;
        if port.native != other.native
            || port.isolation != other.isolation
            || port.allowed_macs != other.allowed_macs
            || port.aggregate != other.aggregate
            || port.unhandled != other.unhandled
            || (port.forward == Forward::Disabled) != (other.forward == Forward::Disabled)
        {
            port.forward = Forward::Other;
            port.native = None;
            port.allowed_macs = None;
            port.aggregate = None;
            port.isolation = false;
            port.unhandled = vec!["conflicting port profiles".to_string()];
            break;
        }
        for net in networks {
            if let Some(tag) = net.vlan
                && net.bridge()
                && port.native.as_ref() != Some(&net.id)
                && port.admits_tag(net) != other.admits_tag(net)
            {
                port.disputed_tags.insert(tag);
            }
        }
    }
    Some(port)
}

fn port_settings(x: &Value, profile: Option<&Value>, overrides: &[Value]) -> Option<Port> {
    let profile_not_read = s(x, "portconf_id").filter(|_| profile.is_none());
    let cfg = profile.unwrap_or(x);
    let mgmt = cfg.get("tagged_vlan_mgmt").and_then(Value::as_str);
    let forward = match (cfg.get("forward").and_then(Value::as_str), mgmt) {
        (Some("disabled"), _) => Forward::Disabled,
        (_, Some("block_all")) => Forward::Native,
        (_, Some("auto")) => Forward::All,
        (_, Some("custom")) => Forward::Customize,
        (Some("all"), _) => Forward::All,
        (Some("native"), _) => Forward::Native,
        (Some("customize"), _) => Forward::Customize,
        (None, None) => Forward::Unstated,
        _ => Forward::Other,
    };
    let (native, excluded, tagged, isolation) = (
        s(cfg, "native_networkconf_id"),
        strings(cfg, "excluded_networkconf_ids"),
        cfg.get("tagged_networkconf_ids")
            .is_some_and(Value::is_array)
            .then(|| strings(cfg, "tagged_networkconf_ids")),
        // An unreadable setting may isolate this port. The isolated
        // lookup returns Unknown only toward other potentially isolated ports.
        cfg.get("isolation")
            .is_some_and(|v| v.as_bool() != Some(false)),
    );
    let idx = u32::try_from(n(x, "port_idx")?).ok()?;
    let over = overrides
        .iter()
        .find(|o| n(o, "port_idx") == Some(u64::from(idx)));
    let mut unhandled = BTreeSet::new();
    if x.get("enable").is_some_and(|v| !v.is_boolean()) {
        unhandled.insert("enable".to_string());
    }
    let sources = [
        ("port_table", Some(x)),
        ("port_profiles", profile),
        ("port_overrides", over),
    ];
    let mut aggregate = None;
    for v in sources.into_iter().filter_map(|(_, source)| source) {
        match s(v, "op_mode").as_deref() {
            None | Some("switch") => {}
            Some("aggregate") => aggregate = Some(aggregate_of(v, idx)),
            Some(m) => {
                unhandled.insert(format!("op_mode {m}"));
            }
        }
    }
    let aggregate = match aggregate {
        Some(Some(members)) => Some(members),
        Some(None) => {
            unhandled.insert("aggregate members".to_string());
            None
        }
        None => None,
    };
    let allowed_macs = match port_security(&sources) {
        Ok(a) => a,
        Err(why) => {
            unhandled.insert(why);
            None
        }
    };
    Some(Port {
        idx,
        up: b(x, "up"),
        up_known: x.get("up").is_some_and(Value::is_boolean),
        enabled: x.get("enable").and_then(Value::as_bool).unwrap_or(true),
        forward,
        native,
        excluded,
        tagged,
        stp_state: s(x, "stp_state"),
        stp_edge_port: x.get("stp_edge_port").and_then(Value::as_bool),
        is_uplink: x.get("is_uplink").and_then(Value::as_bool),
        stp_uplink: x.get("stp_uplink").and_then(Value::as_bool),
        profile_not_read,
        profile_rows: Vec::new(),
        disputed_tags: BTreeSet::new(),
        isolation,
        allowed_macs,
        aggregate,
        aggregated_by: match x.get("aggregated_by") {
            None | Some(Value::Null | Value::Bool(false)) => Ok(None),
            Some(v) => v
                .as_u64()
                .and_then(|p| u32::try_from(p).ok())
                .map(Some)
                .ok_or_else(|| format!("aggregated_by {v}")),
        },
        members: Vec::new(),
        speed: n(x, "speed").filter(|s| *s > 0),
        full_duplex: x.get("full_duplex").and_then(Value::as_bool),
        media: s(x, "media"),
        unhandled: unhandled.into_iter().collect(),
    })
}

/// The ports of the link aggregation of a port with the `op_mode`
/// `aggregate` in the object `v`, the port `idx` first: the
/// `aggregate_members`, else the `aggregate_num_ports` ports from `idx`.
/// `None` with neither field.
fn aggregate_of(v: &Value, idx: u32) -> Option<Vec<u32>> {
    let mut out = vec![idx];
    if let Some(a) = v.get("aggregate_members").and_then(Value::as_array) {
        for m in a {
            let m = u32::try_from(m.as_u64()?).ok()?;
            if !out.contains(&m) {
                out.push(m);
            }
        }
        return Some(out);
    }
    let count = u32::try_from(n(v, "aggregate_num_ports")?).ok()?;
    out.extend((1..count).map(|i| idx + i));
    Some(out)
}

/// The allowed source MACs of a port from the `port_table` entry, the port
/// profile and the `port_overrides` entry: `None` when no source has
/// `port_security_enabled` on. A source with the flag off next to a source
/// with it on, 2 sources with different MAC lists, and a list that is empty
/// or holds a value that is no MAC are errors.
fn port_security(sources: &[(&str, Option<&Value>)]) -> Result<Option<BTreeSet<Mac>>, String> {
    let mut flags = Vec::new();
    for &(source, entry) in sources {
        if let Some(v) = entry
            && let Some(flag) = v.get("port_security_enabled")
        {
            let enabled = flag
                .as_bool()
                .ok_or_else(|| format!("invalid port_security_enabled in {source}"))?;
            flags.push((enabled, v));
        }
    }
    if !flags.iter().any(|(on, _)| *on) {
        return Ok(None);
    }
    if flags.iter().any(|(on, _)| !on) {
        return Err("port_security_enabled on and off".to_string());
    }
    let mut lists = BTreeSet::new();
    for (_, v) in flags {
        let list: Option<BTreeSet<Mac>> = v
            .get("port_security_mac_address")
            .and_then(Value::as_array)
            .and_then(|a| {
                a.iter()
                    .map(|m| m.as_str()?.parse().ok())
                    .collect::<Option<BTreeSet<Mac>>>()
            });
        match list {
            Some(l) if !l.is_empty() => {
                lists.insert(l);
            }
            _ => return Err("port_security_mac_address".to_string()),
        }
    }
    match lists.len() {
        1 => Ok(lists.pop_first()),
        _ => Err("port_security_mac_address differs".to_string()),
    }
}

/// The ports of a device with each link aggregation as one port: the port
/// with the `op_mode` `aggregate`, which takes the other member ports into
/// `Port::members` and is up when a member is up. The map holds the
/// aggregation port of each other member. The members of the `port_table`
/// (`aggregated_by`) must be the members of the settings. A port whose
/// `aggregated_by` is not read or names a port with no aggregation, and an
/// aggregation whose members differ, are `Port::unhandled`.
fn fold_aggregates(mut ports: Vec<Port>) -> (Vec<Port>, BTreeMap<u32, u32>) {
    let mut members: BTreeMap<u32, u32> = BTreeMap::new();
    let heads: BTreeMap<u32, Vec<u32>> = ports
        .iter()
        .filter_map(|p| Some((p.idx, p.aggregate.clone()?)))
        .collect();
    for p in &mut ports {
        match &p.aggregated_by {
            Err(v) => {
                p.unhandled.push(v.clone());
            }
            Ok(Some(by)) if *by != p.idx && !heads.contains_key(by) => {
                p.unhandled.push(format!("aggregated_by {by}"));
            }
            _ => {}
        }
    }
    for (head, list) in &heads {
        let by: BTreeSet<u32> = ports
            .iter()
            .filter(|p| p.aggregated_by.as_ref().ok() == Some(&Some(*head)) || p.idx == *head)
            .map(|p| p.idx)
            .collect();
        let set: BTreeSet<u32> = list.iter().copied().collect();
        let taken = list
            .iter()
            .any(|m| members.contains_key(m) || (m != head && heads.contains_key(m)));
        let missing = list.iter().any(|m| !ports.iter().any(|p| p.idx == *m));
        if by != set || taken || missing {
            if let Some(p) = ports.iter_mut().find(|p| p.idx == *head) {
                p.unhandled.push("aggregate members".to_string());
            }
            continue;
        }
        for m in list.iter().filter(|m| *m != head) {
            members.insert(*m, *head);
        }
    }
    let (others, mut kept): (Vec<Port>, Vec<Port>) = ports
        .into_iter()
        .partition(|p| members.contains_key(&p.idx));
    for o in others {
        if let Some(h) = kept
            .iter_mut()
            .find(|p| Some(&p.idx) == members.get(&o.idx))
        {
            h.up |= o.up;
            h.up_known = h.up || (h.up_known && o.up_known);
            if o.allowed_macs != h.allowed_macs {
                h.unhandled
                    .push("port_security_mac_address differs".to_string());
            }
            h.unhandled.extend(o.unhandled.iter().cloned());
            h.members.push(o.idx);
        }
    }
    for p in &mut kept {
        p.unhandled.sort();
        p.unhandled.dedup();
    }
    (kept, members)
}
