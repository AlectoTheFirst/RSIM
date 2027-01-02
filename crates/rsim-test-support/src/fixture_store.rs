//! Writes a store with the synthetic VyOS router `r1`, with its BGP session
//! and version sections, and the synthetic UniFi site `site1` of
//! `rsim-ingest`, for the tests of `rsim` and `rsim-mcp`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rsim_store::{
    Cell, Class, DeviceUpdate, Format, Hash, Keys, Row, SectionEntry, SectionStatus, Store,
};

use crate::triangle;

/// `N` random bytes from the operating system.
pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

/// Use the same external files as local clients, independent of the test runner's environment.
#[allow(clippy::disallowed_methods)]
pub fn keys(dir: &Path) -> Keys {
    std::fs::create_dir_all(dir).unwrap();
    let dir = dir.canonicalize().unwrap();
    let root = dir.with_added_extension("snapshot-keys");
    let sealed = root.join("envelope.cms");
    let private = root.join("private.key");
    // The Rust build cache can retain empty fixture directories. If either
    // file exists, require both so a partial pair still fails to load.
    if sealed.exists() || private.exists() {
        Keys::load_from(&dir, &sealed, &private).unwrap()
    } else {
        Keys::provision_at(&dir, &sealed, &private).unwrap()
    }
}

/// Simulate the loss of a device manifest after publication for reload tests.
#[allow(clippy::disallowed_methods)]
pub fn write_broken_snapshot(dir: &Path) -> u64 {
    let store = Store::open(dir.join("store"), keys(dir)).unwrap();
    let time = (store.head_manifest().unwrap().unwrap().time / 1000 + 1) * 1000;
    let mut cycle = store.begin(time).unwrap();
    cycle
        .add(DeviceUpdate {
            device: "r9".into(),
            vendor: "vyos".into(),
            collected_at: time,
            sections: Vec::new(),
            tables: BTreeMap::new(),
            management_address: None,
            ssh_host_key: None,
            other_names: Vec::new(),
            ha: rsim_store::HaSetting::None,
        })
        .unwrap();
    let prepared = cycle.prepare().unwrap().unwrap();
    let id = prepared.snapshot().manifest.devices["r9"];
    prepared.publish().unwrap();
    std::fs::remove_file(store.dir().join("devices").join(id.to_string())).unwrap();
    time
}

fn fixture(rel: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../rsim-ingest/tests/fixtures")
        .join(rel);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn entry(name: &str, blob: Hash, class: Class) -> SectionEntry {
    SectionEntry {
        name: name.into(),
        command: name.into(),
        class,
        format: Format::Json,
        change_hash: Some(blob),
        blob: Some(blob),
        status: SectionStatus::Fresh,
        collected_at: Some(1),
    }
}

fn s(v: &str) -> Cell {
    Cell::Str(v.into())
}

/// The time of the snapshot of a new store: 2026-11-22 14:05:12 UTC.
pub const TIME: u64 = 1_795_356_312_000;

/// Keep a fresh store and its sibling key files under one temporary directory.
pub fn temporary() -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    write(&data);
    (root, data)
}

/// Writes the collector store in `dir/store` and keeps its keys outside `dir`.
/// Writes one snapshot at [`TIME`], or at the
/// second after the newest snapshot of a store that has one.
#[allow(dead_code)]
pub fn write(dir: &Path) {
    write_with(dir, false, None, false);
}

/// Writes the data folder of [`write`], with the MAC table and the ARP
/// table of `r1`: the MAC address `02:00:00:00:00:10` of `198.51.100.10`
/// on `eth0.10` in VLAN 10, and the MAC address of `eth0` on `eth0`.
#[allow(dead_code)]
pub fn write_l2(dir: &Path) {
    write_with(dir, true, None, false);
}

/// Retain the previous observation rows after a failed section read.
/// The route has a next hop owned by the synthetic router.
pub fn write_join_snapshot(dir: &Path, failed: Option<&str>) {
    write_with(dir, true, failed, true);
}

/// Each switch sees the same MAC addresses. A separate router observes
/// two addresses of the first MAC, including a duplicate observation.
pub fn write_mac_estate(dir: &Path, devices: usize, rows: usize) {
    let store = Store::open(dir.join("store"), keys(dir)).unwrap();
    let config = store
        .put_blob(br#"{"interfaces":{"ethernet":{"eth0":{"address":["192.0.2.1/24"]}}}}"#)
        .unwrap();
    let mac = store.put_blob(b"mac_table").unwrap();
    let neighbours = store.put_blob(b"neighbours").unwrap();
    let mut cycle = store.begin(TIME).unwrap();
    for i in 0..=devices {
        let (device, table, hash, values) = if i == 0 {
            let addresses = ["2001:db8::10", "192.0.2.10", "192.0.2.10"];
            let entries = addresses
                .into_iter()
                .map(|ip| vec![s("eth0"), s(ip), s("02:00:00:00:00:10"), s("reachable")])
                .collect();
            ("router".into(), "neighbours", neighbours, entries)
        } else {
            let entries = (0..rows)
                .map(|port| {
                    vec![
                        Cell::U64(10),
                        s(if port % 2 == 0 {
                            "02:00:00:00:00:10"
                        } else {
                            "02:00:00:00:00:11"
                        }),
                        s(&format!("eth{port}")),
                        s("dynamic"),
                    ]
                })
                .collect();
            (format!("switch{i}"), "mac_table", mac, entries)
        };
        cycle
            .add(DeviceUpdate {
                device,
                vendor: "vyos".into(),
                collected_at: TIME,
                sections: vec![
                    entry("config", config, Class::Configuration),
                    entry(table, hash, Class::Observation),
                ],
                tables: BTreeMap::from([(table.into(), vec![(hash, values)])]),
                management_address: None,
                ssh_host_key: None,
                other_names: Vec::new(),
                ha: rsim_store::HaSetting::None,
            })
            .unwrap();
    }
    cycle.prepare().unwrap().unwrap().publish().unwrap();
}

#[allow(clippy::disallowed_methods)]
fn write_with(dir: &Path, l2: bool, failed: Option<&str>, hop: bool) {
    write_vyos(dir, l2, failed, hop, &fixture("vyos/r1-config.json"), &[]);
}

/// Keep the same topology and observations while varying only the router config.
pub fn write_vyos_config(dir: &Path, config: &[u8]) {
    write_vyos(dir, false, None, false, config, &[]);
}

/// Keep independent observations of each interface while the links read
/// succeeds, fails and recovers. Speeds do not carry the MTU.
pub fn write_mtu_snapshot(dir: &Path, stale: bool) {
    write_vyos(
        dir,
        false,
        stale.then_some("links"),
        false,
        &fixture("vyos/r1-config.json"),
        &["eth0", "eth0.10", "eth0.110"],
    );
}

#[allow(clippy::disallowed_methods)]
fn write_vyos(
    dir: &Path,
    l2: bool,
    failed: Option<&str>,
    hop: bool,
    config: &[u8],
    speed_ports: &[&str],
) {
    std::fs::create_dir_all(dir).unwrap();
    let store = Store::open(dir.join("store"), keys(dir)).unwrap();
    let put = |b: &[u8]| store.put_blob(b).unwrap();

    let config = put(config);
    let routes = if hop {
        put(b"routes with next hop")
    } else {
        put(b"routes")
    };
    let links = put(b"links");
    let addresses = put(b"addresses");
    let sessions = put(&fixture("vyos/r1-bgp-sessions.json"));
    let version = put(&fixture("vyos/version.txt"));
    let route = |p: &str, proto: &str, i: &str| -> Row {
        vec![
            s("default"),
            s(p),
            s(proto),
            Cell::Bool(true),
            Cell::Null,
            Cell::Null,
            Cell::Null,
            s(i),
            s("forward"),
            Cell::Null,
        ]
    };
    let link = |i: &str, parent: Option<&str>| -> Row {
        vec![
            s(i),
            s("00:00:5e:00:53:01"),
            Cell::U64(1500),
            Cell::Bool(true),
            Cell::Null,
            parent.map_or(Cell::Null, s),
            Cell::Null,
        ]
    };
    let mut l2_tables = BTreeMap::new();
    let mut l2_sections = Vec::new();
    if l2 {
        let mac_table = put(b"mac_table");
        let neighbours = put(b"neighbours");
        l2_sections.push(entry("mac_table", mac_table, Class::Observation));
        l2_sections.push(entry("neighbours", neighbours, Class::Observation));
        l2_tables.insert(
            "mac_table".to_string(),
            vec![(
                mac_table,
                vec![
                    vec![
                        Cell::U64(10),
                        s("02:00:00:00:00:10"),
                        s("eth0.10"),
                        s("dynamic"),
                    ],
                    vec![
                        Cell::U64(10),
                        s("00:00:5e:00:53:01"),
                        s("eth0"),
                        s("static"),
                    ],
                ],
            )],
        );
        l2_tables.insert(
            "neighbours".to_string(),
            vec![(
                neighbours,
                vec![vec![
                    s("eth0.10"),
                    s("198.51.100.10"),
                    s("02:00:00:00:00:10"),
                    s("reachable"),
                ]],
            )],
        );
    }
    let mut r1 = DeviceUpdate {
        device: "r1".into(),
        vendor: "vyos".into(),
        collected_at: 1,
        sections: vec![
            entry("config", config, Class::Configuration),
            entry("routes_ipv4", routes, Class::Observation),
            entry("links", links, Class::Observation),
            entry("addresses", addresses, Class::Observation),
            entry("bgp_sessions", sessions, Class::Observation),
            SectionEntry {
                format: Format::Text,
                ..entry("version", version, Class::Configuration)
            },
        ]
        .into_iter()
        .chain(l2_sections)
        .collect(),
        tables: BTreeMap::from([
            (
                "routes".to_string(),
                vec![(
                    routes,
                    vec![
                        {
                            let mut default = route("0.0.0.0/0", "kernel", "pppoe0");
                            if hop {
                                default[6] = s("203.0.113.10");
                            }
                            default
                        },
                        route("192.0.2.0/26", "connected", "eth0.10"),
                        route("192.0.2.64/26", "connected", "eth0.110"),
                        route("192.0.2.192/27", "connected", "eth0"),
                    ],
                )],
            ),
            (
                "links".to_string(),
                vec![(
                    links,
                    vec![
                        link("eth0", None),
                        link("eth0.10", Some("eth0")),
                        link("eth0.110", Some("eth0")),
                    ],
                )],
            ),
            (
                "addresses".to_string(),
                vec![(addresses, vec![vec![s("pppoe0"), s("203.0.113.10/32")]])],
            ),
        ])
        .into_iter()
        .chain(l2_tables)
        .collect(),
        management_address: Some("192.0.2.254".into()),
        ssh_host_key: None,
        other_names: Vec::new(),
        ha: rsim_store::HaSetting::None,
    };
    if !speed_ports.is_empty() {
        let speeds = put(b"link speeds");
        r1.sections
            .push(entry("link_speeds", speeds, Class::Observation));
        let rows = speed_ports
            .iter()
            .map(|name| vec![s(name), Cell::U64(1000), s("full")])
            .collect();
        r1.tables.insert("link_speeds".into(), vec![(speeds, rows)]);
    }
    if let Some(name) = failed {
        r1.sections
            .iter_mut()
            .find(|s| s.name == name)
            .unwrap()
            .status = SectionStatus::Old {
            error: "timeout".into(),
        };
        r1.tables.clear();
    }
    let mut sections = Vec::new();
    for name in ["networks", "wlans", "devices", "clients", "port_profiles"] {
        let b = put(&fixture(&format!("unifi/{name}.json")));
        sections.push(entry(name, b, Class::Configuration));
    }
    let site = DeviceUpdate {
        device: "site1".into(),
        vendor: "unifi".into(),
        collected_at: 1,
        sections,
        tables: BTreeMap::new(),
        management_address: Some("192.0.2.253".into()),
        ssh_host_key: None,
        other_names: Vec::new(),
        ha: rsim_store::HaSetting::None,
    };
    let newest = store.head_manifest().unwrap().map_or(0, |m| m.time);
    let mut c = store.begin(TIME.max(newest / 1000 * 1000 + 1000)).unwrap();
    c.add(r1).unwrap();
    c.add(site).unwrap();
    c.prepare()
        .unwrap()
        .expect("the cycle has changes")
        .publish()
        .unwrap();
}

/// Writes the data folder of `rsim-collect` in `dir` with one snapshot at
/// [`TIME`] of the OSPF triangle of the NX-OS switches r1, r2 and r3 of
/// `rsim-ingest`.
#[allow(dead_code, clippy::disallowed_methods)]
pub fn write_triangle(dir: &Path) {
    write_triangle_with_config(dir, None);
}

/// Write a first observation with a device-specific configuration change.
#[allow(dead_code, clippy::disallowed_methods)]
pub fn write_triangle_with_config(dir: &Path, change: Option<(&str, &str)>) {
    std::fs::create_dir_all(dir).unwrap();
    let store = Store::open(dir.join("store"), keys(dir)).unwrap();
    let mut c = store.begin(TIME).unwrap();
    for u in triangle_updates(&store, change, None) {
        c.add(u).unwrap();
    }
    c.prepare()
        .unwrap()
        .expect("the cycle has changes")
        .publish()
        .unwrap();
}

/// Writes the triangle store in `dir` where the LLDP record of r1 names r2
/// by `name`. With `other_name`, the manifest of r2 has the other name
/// `name`.
#[allow(dead_code, clippy::disallowed_methods)]
pub fn write_triangle_lldp_name(dir: &Path, name: &str, other_name: bool) {
    std::fs::create_dir_all(dir).unwrap();
    let store = Store::open(dir.join("store"), keys(dir)).unwrap();
    let mut c = store.begin(TIME).unwrap();
    for u in triangle_updates(&store, None, Some((name, other_name))) {
        c.add(u).unwrap();
    }
    c.prepare()
        .unwrap()
        .expect("the cycle has changes")
        .publish()
        .unwrap();
}

/// Writes a snapshot of the second after the newest snapshot of the
/// triangle store in `dir`, with the lines `extra` after the config of
/// `device`. It gives the time of the snapshot.
#[allow(dead_code, clippy::disallowed_methods)]
pub fn write_triangle_config(dir: &Path, device: &str, extra: &str) -> u64 {
    let store = Store::open(dir.join("store"), keys(dir)).unwrap();
    let newest = store.head_manifest().unwrap().unwrap().time;
    let mut c = store.begin(newest / 1000 * 1000 + 1000).unwrap();
    for u in triangle_updates(&store, Some((device, extra)), None) {
        if u.device == device {
            c.add(u).unwrap();
        }
    }
    c.prepare()
        .unwrap()
        .expect("the cycle has changes")
        .publish()
        .unwrap()
        .manifest
        .time
}

/// The config of a device of the OSPF triangle.
#[allow(dead_code)]
pub fn triangle_config(device: &str) -> String {
    let d = triangle::devices(false)
        .into_iter()
        .find(|d| d.name == device);
    d.unwrap().config
}

/// The hash of the section `config` of `device` in the newest snapshot of
/// the store in `dir`, in hex.
#[allow(dead_code)]
pub fn config_hash(dir: &Path, device: &str) -> String {
    let store = Store::open(dir.join("store"), keys(dir)).unwrap();
    let snap = store.latest().unwrap().unwrap();
    let blob = snap.devices[device].section("config").unwrap().blob;
    blob.unwrap().to_string()
}

/// The devices of the OSPF triangle, with the lines `change.1` after the
/// config of the device `change.0`. With `lldp_name`, the LLDP record of r1
/// names r2 by `lldp_name.0`, and with `lldp_name.1` the manifest of r2 has
/// the other name `lldp_name.0`.
#[allow(dead_code, clippy::disallowed_methods)]
fn triangle_updates(
    store: &Store,
    change: Option<(&str, &str)>,
    lldp_name: Option<(&str, bool)>,
) -> Vec<DeviceUpdate> {
    triangle_rows(store, triangle::devices(false), change, lldp_name)
}

/// An independent snapshot of the triangle with the r1-to-r2 cost raised
/// to 100. Its observed routes follow the surviving cost-20 path via r3.
#[allow(clippy::disallowed_methods)]
pub fn write_repriced_triangle(dir: &Path) {
    let mut devices = triangle::devices(true);
    let r1 = devices.iter_mut().find(|d| d.name == "r1").unwrap();
    r1.config = r1.config.replacen("ip ospf cost 10", "ip ospf cost 100", 1);
    assert_eq!(r1.config.matches("ip ospf cost 100").count(), 1);
    r1.routes.retain(|(network, _, _, port)| {
        !(network == "198.51.100.8/30" && port.as_deref() == Some("Ethernet1/1"))
    });
    // From r3 the r1-r2 network costs 20 via r2 and 110 via r1.
    devices
        .iter_mut()
        .find(|d| d.name == "r3")
        .unwrap()
        .routes
        .retain(|(network, _, _, port)| {
            !(network == "198.51.100.0/30" && port.as_deref() == Some("Ethernet1/1"))
        });
    write_triangle_devices(dir, devices);
}

/// Write a triangle with the supplied per-device configuration and observations.
#[allow(clippy::disallowed_methods)]
pub fn write_triangle_devices(dir: &Path, devices: Vec<triangle::Device>) {
    std::fs::create_dir_all(dir).unwrap();
    let store = Store::open(dir.join("store"), keys(dir)).unwrap();
    let mut cycle = store.begin(TIME).unwrap();
    for update in triangle_rows(&store, devices, None, None) {
        cycle.add(update).unwrap();
    }
    cycle.prepare().unwrap().unwrap().publish().unwrap();
}

fn triangle_rows(
    store: &Store,
    devices: Vec<triangle::Device>,
    change: Option<(&str, &str)>,
    lldp_name: Option<(&str, bool)>,
) -> Vec<DeviceUpdate> {
    let opt = |v: &Option<String>| v.as_deref().map_or(Cell::Null, s);
    let mut updates = Vec::new();
    for mut d in devices {
        if let Some((_, extra)) = change.filter(|(name, _)| *name == d.name) {
            d.config.push_str(extra);
        }
        let mut other_names = Vec::new();
        if let Some((name, other)) = lldp_name {
            if d.name == "r1" {
                let r2 = r#""sys_name":"r2""#;
                assert!(d.lldp.contains(r2), "{}", d.lldp);
                d.lldp = d.lldp.replace(r2, &format!(r#""sys_name":"{name}""#));
            }
            if d.name == "r2" && other {
                other_names.push(name.to_string());
            }
        }
        let put = |b: &[u8]| store.put_blob(b).unwrap();
        let config = put(d.config.as_bytes());
        let lldp = put(d.lldp.as_bytes());
        let routes = put(format!("{}/routes", d.name).as_bytes());
        let links = put(format!("{}/links", d.name).as_bytes());
        let neighbours = put(format!("{}/neighbours", d.name).as_bytes());
        let route_rows: Vec<Row> = d
            .routes
            .iter()
            .map(|(prefix, protocol, hop, iface)| {
                vec![
                    s("default"),
                    s(prefix),
                    s(protocol),
                    Cell::Bool(true),
                    Cell::Null,
                    Cell::Null,
                    opt(hop),
                    opt(iface),
                    Cell::Null,
                    Cell::Null,
                ]
            })
            .collect();
        let link_rows: Vec<Row> = d
            .links
            .iter()
            .map(|(iface, mac)| {
                vec![
                    s(iface),
                    s(mac),
                    Cell::U64(1500),
                    Cell::Bool(true),
                    Cell::Null,
                    Cell::Null,
                    Cell::Null,
                ]
            })
            .collect();
        let arp_rows: Vec<Row> = d
            .arp
            .iter()
            .map(|(iface, ip, mac)| vec![s(iface), s(ip), s(mac), s("REACHABLE")])
            .collect();
        updates.push(DeviceUpdate {
            device: d.name.clone(),
            vendor: "nxos".into(),
            collected_at: 1,
            sections: vec![
                SectionEntry {
                    format: Format::Text,
                    ..entry("config", config, Class::Configuration)
                },
                entry("lldp", lldp, Class::Observation),
                entry("routes", routes, Class::Observation),
                entry("links", links, Class::Observation),
                entry("neighbours", neighbours, Class::Observation),
            ],
            tables: BTreeMap::from([
                ("routes".to_string(), vec![(routes, route_rows)]),
                ("links".to_string(), vec![(links, link_rows)]),
                ("neighbours".to_string(), vec![(neighbours, arp_rows)]),
            ]),
            management_address: None,
            ssh_host_key: None,
            other_names,
            ha: rsim_store::HaSetting::None,
        });
    }
    updates
}

/// A known, established external session on r1, with r4 independently
/// absent or present. The OSPF triangle is identical in both snapshots.
#[allow(clippy::disallowed_methods)]
pub fn write_peer_scope(dir: &Path, with_r4: bool) {
    std::fs::create_dir_all(dir).unwrap();
    let store = Store::open(dir.join("store"), keys(dir)).unwrap();
    let mut devices = triangle::devices(false);
    if with_r4 {
        devices.push(triangle::Device {
            name: "r4".into(),
            config: "hostname r4\n".into(),
            lldp: "{}".into(),
            routes: vec![],
            links: vec![],
            arp: vec![],
        });
    }
    for device in &mut devices {
        if matches!(device.name.as_str(), "r1" | "r4") {
            let n = if device.name == "r1" { 1 } else { 4 };
            device.config.push_str(&format!("feature bgp\nrouter bgp 64500\n  router-id 192.0.2.{n}\n  neighbor 192.0.2.254\n    remote-as 64501\n    address-family ipv4 unicast\n"));
        }
    }
    let session=store.put_blob(br#"{"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_neighbor":{"ROW_neighbor":[{"neighbor-id":"192.0.2.254","state":"Established","remoteas":"64501"}]}}]}}"#).unwrap();
    let mut cycle = store.begin(TIME).unwrap();
    for mut update in triangle_rows(&store, devices, None, None) {
        if matches!(update.device.as_str(), "r1" | "r4") {
            update
                .sections
                .push(entry("bgp_sessions", session, Class::Observation));
        }
        cycle.add(update).unwrap();
    }
    cycle.prepare().unwrap().unwrap().publish().unwrap();
}

/// Fresh observations with one unread section and one unresolved ACL
/// group on r1. The other two devices and the UDP path are controls.
#[allow(clippy::disallowed_methods)]
pub fn write_triangle_unread(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let store = Store::open(dir.join("store"), keys(dir)).unwrap();
    let mut updates = triangle_updates(&store, None, None);
    let r1 = updates.iter_mut().find(|u| u.device == "r1").unwrap();
    let mut config = triangle_config("r1").replace(
        "interface Ethernet1/3\n",
        "interface Ethernet1/3\n  ip access-group CLIENT-IN in\n",
    );
    config.push_str(
        "ip access-list CLIENT-IN\n  10 deny tcp addrgroup OFFICE any\n  20 permit ip any any\n",
    );
    let blob = store.put_blob(config.as_bytes()).unwrap();
    let section = r1.sections.iter_mut().find(|s| s.name == "config").unwrap();
    section.change_hash = Some(blob);
    section.blob = Some(blob);
    let invalid = store
        .put_blob(br#"{"detail":"PRIVATE-PARSER-MARKER"}"#)
        .unwrap();
    r1.sections
        .push(entry("vlans", invalid, Class::Observation));
    let mut cycle = store.begin(TIME).unwrap();
    for update in updates {
        cycle.add(update).unwrap();
    }
    cycle.prepare().unwrap().unwrap().publish().unwrap();
}

/// One request against write_sweep_links. Successful counts are exact.
/// An absent ingress function makes any accidental query execution observable.
pub struct SweepCase {
    pub unit: &'static str,
    pub scope: bool,
    pub depth: Option<usize>,
    pub members: Option<usize>,
    pub preview: bool,
    pub expected: Result<usize, String>,
}

impl SweepCase {
    pub fn ingress(&self) -> &'static str {
        if self.preview || self.expected.is_err() {
            "r1/not-a-port"
        } else {
            "r1/Ethernet1/3"
        }
    }
}

/// A scoped bundle is one logical link, two physical cables or all three.
/// The twelve physical cables of the whole graph give 66 distinct pairs.
pub fn sweep_cases(default: usize, cap: usize) -> Vec<SweepCase> {
    [
        ("logical", true, None, Some(cap), true, Ok(1)),
        ("physical", true, None, Some(1), true, Ok(2)),
        ("both", true, None, None, true, Ok(3)),
        ("physical", false, Some(2), None, true, Ok(66)),
        (
            "physical",
            false,
            Some(2),
            None,
            false,
            Err(format!("66 combinations, and the limit is {default}")),
        ),
        (
            "logical",
            true,
            None,
            Some(cap + 1),
            false,
            Err(format!("limit is {}, and the most is {cap}", cap + 1)),
        ),
        (
            "physical",
            true,
            None,
            Some(1),
            false,
            Err("2 links, and the limit is 1".into()),
        ),
        (
            "both",
            true,
            Some(2),
            Some(2),
            false,
            Err("3 combinations, and the limit is 2".into()),
        ),
        ("physical", true, Some(2), Some(1), false, Ok(1)),
        ("logical", true, None, Some(1), false, Ok(1)),
    ]
    .into_iter()
    .map(
        |(unit, scope, depth, members, preview, expected)| SweepCase {
            unit,
            scope,
            depth,
            members,
            preview,
            expected,
        },
    )
    .collect()
}

/// The three triangle cables plus nine extra reciprocal r1-r2 cables.
/// Ethernet1/4 and 1/5 form port-channel10. The other seven are separate
/// routed links. No added link participates in the triangle's OSPF area.
#[allow(clippy::disallowed_methods)]
pub fn write_sweep_links(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let store = Store::open(dir.join("store"), keys(dir)).unwrap();
    let mut updates = triangle_updates(&store, None, None);
    for (n, peer) in [(1, 2), (2, 1)] {
        let d = updates
            .iter_mut()
            .find(|u| u.device == format!("r{n}"))
            .unwrap();
        let mut config = triangle_config(&d.device);
        config.push_str(&format!(
            "feature lacp\ninterface port-channel10\n  no switchport\n  ip address 198.51.100.{}/30\n  no shutdown\n",
            60 + n
        ));
        let members = store
            .put_blob(b"10 Po10(RU) Eth LACP Eth1/4(P) Eth1/5(P)\n")
            .unwrap();
        d.sections.push(SectionEntry {
            format: Format::Text,
            ..entry("bundle_members", members, Class::Observation)
        });
        let row = d.sections.iter().find(|s| s.name == "lldp").unwrap();
        let mut lldp = String::from_utf8(store.read_blob(&row.blob.unwrap()).unwrap()).unwrap();
        lldp = lldp.trim_end().strip_suffix("]}}").unwrap().to_string();
        // Routed links require an observed MAC on the logical port. The
        // physical member MACs alone do not identify the L3 endpoint.
        let ports = &mut d.tables.get_mut("links").unwrap()[0].1;
        ports.push(vec![
            s("port-channel10"),
            s(&format!("00:00:5e:00:53:e{n}")),
            Cell::U64(1500),
            Cell::Bool(true),
            Cell::Null,
            Cell::Null,
            Cell::Null,
        ]);
        for i in 4..=12 {
            let interface = format!("Ethernet1/{i}");
            config.push_str(&format!(
                "interface {interface}\n  no switchport\n  no shutdown\n"
            ));
            if i <= 5 {
                config.push_str("  channel-group 10 mode active\n");
            } else {
                let host = 4 * (i - 6) + n;
                config.push_str(&format!("  ip address 198.51.100.{}/30\n", 64 + host));
            }
            lldp.push_str(&format!(r#",{{"l_port_id":"Eth1/{i}","sys_name":"r{peer}","chassis_id":"0000.5e00.53{peer}0","port_id":"{interface}"}}"#));
            ports.push(vec![
                s(&interface),
                s(&format!("00:00:5e:00:53:{:02x}", n * 32 + i)),
                Cell::U64(1500),
                Cell::Bool(true),
                Cell::Null,
                Cell::Null,
                Cell::Null,
            ]);
        }
        let routes = &mut d.tables.get_mut("routes").unwrap()[0].1;
        for i in 5..=12 {
            let interface = if i == 5 {
                "port-channel10".to_string()
            } else {
                format!("Ethernet1/{i}")
            };
            let net = 60 + 4 * (i - 5);
            for (host, length, protocol) in [(net, 30, "direct"), (net + n, 32, "local")] {
                routes.push(vec![
                    s("default"),
                    s(&format!("198.51.100.{host}/{length}")),
                    s(protocol),
                    Cell::Bool(true),
                    Cell::Null,
                    Cell::Null,
                    Cell::Null,
                    s(&interface),
                    Cell::Null,
                    Cell::Null,
                ]);
            }
        }
        lldp.push_str("]}}");
        for (name, data) in [("config", config), ("lldp", lldp)] {
            let row = d.sections.iter_mut().find(|s| s.name == name).unwrap();
            let blob = store.put_blob(data.as_bytes()).unwrap();
            row.blob = Some(blob);
            row.change_hash = Some(blob);
        }
    }
    let mut cycle = store.begin(TIME).unwrap();
    for update in updates {
        cycle.add(update).unwrap();
    }
    cycle.prepare().unwrap().unwrap().publish().unwrap();
}

/// A router with a configured address but no successful route observation.
#[allow(clippy::disallowed_methods)]
pub fn write_xr_without_rib(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let store = Store::open(dir.join("store"), keys(dir)).unwrap();
    let config = store.put_blob(b"hostname pe1\ninterface GigabitEthernet0/0/0/0\n ipv4 address 192.0.2.1 255.255.255.0\n!\n").unwrap();
    let mut c = store.begin(TIME).unwrap();
    c.add(DeviceUpdate {
        device: "pe1".into(),
        vendor: "iosxr".into(),
        collected_at: 1,
        sections: vec![SectionEntry {
            format: Format::Text,
            ..entry("config", config, Class::Configuration)
        }],
        tables: BTreeMap::new(),
        management_address: None,
        ssh_host_key: None,
        other_names: Vec::new(),
        ha: rsim_store::HaSetting::None,
    })
    .unwrap();
    c.prepare().unwrap().unwrap().publish().unwrap();
}

/// Two IOS-XE switches with one bridge port each in VLAN 10. The
/// access LAN of either switch is on a separate routed interface.
#[allow(clippy::disallowed_methods)]
pub fn write_xe_single_trunk(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let store = Store::open(dir.join("store"), keys(dir)).unwrap();
    let mut cycle = store.begin(TIME).unwrap();
    for (n, peer, lan) in [(1, 2, "192.0.2"), (2, 1, "203.0.113")] {
        let config = format!(
            "hostname r{n}
ip routing
vtp mode transparent
spanning-tree mode rapid-pvst
vlan 10
!
interface GigabitEthernet1/0/1
 switchport trunk allowed vlan 10
 switchport mode trunk
 no shutdown
!
interface GigabitEthernet1/0/2
 no switchport
 ip address {lan}.1 255.255.255.0
 no shutdown
!
interface Vlan10
 ip address 198.51.100.{n} 255.255.255.0
 ip ospf 1 area 0
 ip ospf cost 10
 no shutdown
!
router ospf 1
 router-id 198.51.100.{n}
!
router bgp 64501
 bgp router-id 198.51.100.{n}
 neighbor 198.51.100.{peer} remote-as 64501
 neighbor 198.51.100.{peer} update-source Vlan10
!
"
        );
        let interfaces = [
            ("GigabitEthernet1/0/1", 1, "Gigabit Ethernet"),
            ("GigabitEthernet1/0/2", 2, "Gigabit Ethernet"),
            ("Vlan10", 9, "EtherSVI"),
        ]
        .map(|(interface, i, hw)| {
            format!(
                "{interface} is up, line protocol is up (connected)
  Hardware is {hw}, address is 0000.5e00.53{n}{i} (bia 0000.5e00.53{n}{i})
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
  Encapsulation ARPA, loopback not set
"
            )
        })
        .join("");
        let lldp = format!(
            "------------------------------------------------
Local Intf: Gi1/0/1
Chassis id: 0000.5e00.53{peer}0
Port id: Gi1/0/1
System Name: r{peer}

System Description:
Example IOS XE Software, Version 17.09.04

Time remaining: 108 seconds
System Capabilities: B,R
Enabled Capabilities: B,R
Total entries displayed: 1
"
        );
        let root = if n == 1 {
            "This bridge is the root"
        } else {
            "Cost        4\n             Port        1 (GigabitEthernet1/0/1)"
        };
        let role = if n == 1 { "Desg" } else { "Root" };
        let tree = format!(
            "VLAN0010
  Spanning tree enabled protocol rstp
  Root ID    Priority    32778
             Address     0000.5e00.5310
             {root}
  Bridge ID  Priority    32778
             Address     0000.5e00.53{n}0
Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Gi1/0/1             {role} FWD 4         128.1    P2p
"
        );
        let rib = format!(
            "Gateway of last resort is not set

C        198.51.100.0/24 is directly connected, Vlan10
L        198.51.100.{n}/32 is directly connected, Vlan10
C        {lan}.0/24 is directly connected, GigabitEthernet1/0/2
L        {lan}.1/32 is directly connected, GigabitEthernet1/0/2
"
        );
        let arp = format!(
            "Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  198.51.100.{peer}          1   0000.5e00.53{peer}9  ARPA   Vlan10
"
        );
        let macs = format!(
            "          Mac Address Table
-------------------------------------------
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
  10    0000.5e00.53{peer}9    DYNAMIC     Gi1/0/1
"
        );
        let sections = [
            ("config", config),
            ("interfaces", interfaces),
            ("lldp", lldp),
            ("spanning_tree", tree),
            ("rib_global", rib),
            ("arp", arp),
            ("mac_table", macs),
        ]
        .into_iter()
        .map(|(name, data)| {
            let hash = store.put_blob(data.as_bytes()).unwrap();
            let class = if name == "config" {
                Class::Configuration
            } else {
                Class::Observation
            };
            SectionEntry {
                format: Format::Text,
                ..entry(name, hash, class)
            }
        })
        .collect();
        cycle
            .add(DeviceUpdate {
                device: format!("r{n}"),
                vendor: "iosxe".into(),
                collected_at: 1,
                sections,
                tables: BTreeMap::new(),
                management_address: None,
                ssh_host_key: None,
                other_names: Vec::new(),
                ha: rsim_store::HaSetting::None,
            })
            .unwrap();
    }
    cycle.prepare().unwrap().unwrap().publish().unwrap();
}

#[test]
#[allow(clippy::disallowed_methods)]
fn an_empty_cached_key_directory_can_hold_a_fresh_fixture() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let key_dir = data.with_added_extension("snapshot-keys");
    std::fs::create_dir(&key_dir).unwrap();
    let original = keys(&data);
    assert!(key_dir.join("envelope.cms").is_file());
    assert!(key_dir.join("private.key").is_file());
    assert_eq!(keys(&data).hash(b"fixture"), original.hash(b"fixture"));
}
