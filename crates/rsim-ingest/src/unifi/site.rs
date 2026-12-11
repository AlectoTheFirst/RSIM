//! The handlers of a UniFi site: typed structures from the JSON sections of
//! the site.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

/// A network of the site. Each network is one bridge domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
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
    pub enabled: bool,
    /// Client isolation: the clients of the SSID cannot reach each other.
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
    pub enabled: bool,
    pub forward: Forward,
    pub native: Option<String>,
    pub excluded: Vec<String>,
    /// The tagged networks of a `Customize` port, if the port lists them.
    pub tagged: Option<Vec<String>>,
    /// The STP state, for example `forwarding`.
    pub stp_state: Option<String>,
    /// The ID of the port profile of the port when the section
    /// `port_profiles` has no profile with that ID.
    pub profile_not_read: Option<String>,
    pub isolation: bool,
    pub aggregated: bool,
    /// The link speed in Mbit/s, the duplex and the media of the port.
    pub speed: Option<u64>,
    pub full_duplex: Option<bool>,
    pub media: Option<String>,
    /// The settings of the port that the lowering does not read:
    /// `port_security_enabled` on and an `op_mode` other than `switch`.
    pub unhandled: Vec<String>,
}

impl Port {
    /// True if the port forwards frames: up, enabled and not blocked by
    /// STP.
    pub fn forwarding(&self) -> bool {
        self.up
            && self.enabled
            && self.forward != Forward::Disabled
            && self.stp_state.as_deref().is_none_or(|s| s == "forwarding")
    }
}

impl Port {
    /// True if only the STP state keeps the port from forwarding.
    pub fn blocked(&self) -> bool {
        self.up
            && self.enabled
            && self.forward != Forward::Disabled
            && self.stp_state.as_deref().is_some_and(|s| s != "forwarding")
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
    pub mac: String,
    pub name: String,
    pub kind: DeviceKind,
    pub type_name: String,
    pub ports: Vec<Port>,
    /// The port of the uplink of the device.
    pub uplink_port: Option<u32>,
    /// The MAC of the device of the uplink and its port.
    pub uplink_peer: Option<(String, u32)>,
    /// The LLDP neighbours: the local port and the chassis MAC.
    pub lldp: Vec<(u32, String)>,
    /// The MAC of the gateway of the management network of the device.
    pub gateway_mac: Option<String>,
    /// The speed in Mbit/s, the duplex and the media of the uplink.
    pub uplink_speed: Option<u64>,
    pub uplink_full_duplex: Option<bool>,
    pub uplink_media: Option<String>,
    pub vaps: Vec<Vap>,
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
}

impl Site {
    /// The enabled network with the ID `id`.
    pub fn network(&self, id: &str) -> Option<&Network> {
        self.networks.iter().find(|n| n.id == id && n.enabled)
    }

    pub fn device(&self, mac: &str) -> Option<&Device> {
        self.devices.iter().find(|d| d.mac == mac)
    }
}

/// The items of a section: the `data` array of the reply, or the reply if
/// it is an array.
pub fn items(v: &Value) -> &[Value] {
    match v {
        Value::Object(m) => m
            .get("data")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice),
        Value::Array(a) => a,
        _ => &[],
    }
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
    let profiles: BTreeMap<&str, &Value> = items(port_profiles)
        .iter()
        .filter_map(|x| Some((x.get("_id")?.as_str()?, x)))
        .collect();
    let networks = items(networks)
        .iter()
        .enumerate()
        .filter_map(|(index, x)| {
            let vlan = b(x, "vlan_enabled")
                .then(|| n(x, "vlan"))
                .flatten()
                .and_then(|v| u16::try_from(v).ok());
            Some(Network {
                id: s(x, "_id")?,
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
    let wlans = items(wlans)
        .iter()
        .enumerate()
        .filter_map(|(index, x)| {
            Some(Wlan {
                id: s(x, "_id")?,
                ssid: s(x, "name")?,
                network: s(x, "networkconf_id")?,
                enabled: x.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                isolation: b(x, "l2_isolation"),
                guest: b(x, "is_guest"),
                index,
            })
        })
        .collect();
    let devices = items(devices)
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
                        .filter_map(|x| port(x, &profiles, overrides))
                        .collect()
                })
                .unwrap_or_default();
            let up = x.get("uplink");
            let uplink_peer = up.and_then(|u| {
                let mac = s(u, "uplink_mac")?;
                let p = u32::try_from(n(u, "uplink_remote_port")?).ok()?;
                Some((mac.to_lowercase(), p))
            });
            let lldp = x
                .get("lldp_table")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|e| {
                            let p = u32::try_from(n(e, "local_port_idx")?).ok()?;
                            Some((p, s(e, "chassis_id")?.to_lowercase()))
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
                mac: s(x, "mac")?.to_lowercase(),
                name: s(x, "name").unwrap_or_else(|| s(x, "mac").unwrap_or_default()),
                kind,
                type_name,
                ports,
                uplink_port: up
                    .and_then(|u| n(u, "port_idx"))
                    .and_then(|p| u32::try_from(p).ok()),
                uplink_peer,
                lldp,
                gateway_mac: s(x, "gateway_mac").map(|m| m.to_lowercase()),
                uplink_speed: up.and_then(|u| n(u, "speed")).filter(|s| *s > 0),
                uplink_full_duplex: up
                    .and_then(|u| u.get("full_duplex"))
                    .and_then(Value::as_bool),
                uplink_media: up.and_then(|u| s(u, "media")),
                vaps,
                jumbo: x.get("jumboframe_enabled").and_then(Value::as_bool),
                index,
            })
        })
        .collect();
    let clients = items(clients)
        .iter()
        .enumerate()
        .filter_map(|(index, x)| {
            let mac = s(x, "mac")?.to_lowercase();
            let wired = b(x, "is_wired");
            let switch = match (s(x, "sw_mac"), n(x, "sw_port")) {
                (Some(m), Some(p)) if wired => u32::try_from(p).ok().map(|p| (m.to_lowercase(), p)),
                _ => None,
            };
            let ap = match (s(x, "ap_mac"), s(x, "essid")) {
                (Some(m), Some(e)) if !wired => Some((m.to_lowercase(), e)),
                _ => None,
            };
            Some(Client {
                name: s(x, "name")
                    .or_else(|| s(x, "hostname"))
                    .unwrap_or_else(|| mac.clone()),
                mac,
                ip: s(x, "ip"),
                network: s(x, "network_id"),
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
    }
}

/// The port of a `port_table` entry. A known `tagged_vlan_mgmt` sets the
/// mode of a port that `forward` does not disable. The forward mode, the
/// native network, the tagged networks and the isolation of a port with a
/// `portconf_id` are the values of that profile of `profiles`. The entry,
/// its profile and its entry of `overrides` give the settings of
/// `Port::unhandled`.
fn port(x: &Value, profiles: &BTreeMap<&str, &Value>, overrides: &[Value]) -> Option<Port> {
    let profile_id = s(x, "portconf_id");
    let profile = profile_id
        .as_deref()
        .and_then(|id| profiles.get(id).copied());
    let profile_not_read = profile_id.filter(|_| profile.is_none());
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
        b(cfg, "isolation"),
    );
    let idx = u32::try_from(n(x, "port_idx")?).ok()?;
    let over = overrides
        .iter()
        .find(|o| n(o, "port_idx") == Some(u64::from(idx)));
    let mut unhandled = BTreeSet::new();
    for v in [Some(x), profile, over].into_iter().flatten() {
        if b(v, "port_security_enabled") {
            unhandled.insert("port_security_enabled".to_string());
        }
        if let Some(m) = s(v, "op_mode").filter(|m| m != "switch") {
            unhandled.insert(format!("op_mode {m}"));
        }
    }
    Some(Port {
        idx,
        up: b(x, "up"),
        enabled: x.get("enable").and_then(Value::as_bool).unwrap_or(true),
        forward,
        native,
        excluded,
        tagged,
        stp_state: s(x, "stp_state"),
        profile_not_read,
        isolation,
        aggregated: x
            .get("aggregated_by")
            .is_some_and(|v| !matches!(v, Value::Bool(false) | Value::Null)),
        speed: n(x, "speed").filter(|s| *s > 0),
        full_duplex: x.get("full_duplex").and_then(Value::as_bool),
        media: s(x, "media"),
        unhandled: unhandled.into_iter().collect(),
    })
}
