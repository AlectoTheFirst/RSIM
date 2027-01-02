//! Collection cycles on fake transports: the first snapshot, a cycle with
//! no change, volatile changes, the forced full collection, the change of
//! each class, failed reads, a failed half of a table, an extract error,
//! the limits of concurrency, the time limits of a device, the sink, a
//! device that leaves the inventory, the inventory version of a
//! reconfigured collector, the snapshot of a changed inventory with no
//! changed device, the SSH host key pin of a device, the other names of a
//! device and the HA setting of a device.

mod evidence;
mod lifecycle;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arrow_array::{Array, BooleanArray, RecordBatch, StringArray, UInt64Array};
use rsim_collect::fake::FakeTransport;
use rsim_collect::unifi::UnifiSource;
use rsim_collect::vyos::VyosSource;
use rsim_collect::*;
use rsim_store::{
    Class, HaSetting, HostKeyPin, Keys, SectionStatus, Snapshot, Store, TableSchema, table,
};

const T0: u64 = 1_700_000_000_000;
const MINUTE: Duration = Duration::from_secs(60);

fn fixture(path: &str) -> Vec<u8> {
    let p = format!("{}/tests/fixtures/{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn vyos(id: &str) -> Device {
    Device {
        id: id.into(),
        vendor: Vendor::Vyos,
        address: "192.0.2.1".into(),
        credential: "lab".into(),
        site: None,
        capture_bgp: CaptureBgp::Sessions,
        route: Default::default(),
        interval: DEFAULT_INTERVAL,
    }
}

fn site(id: &str) -> Device {
    Device {
        id: id.into(),
        vendor: Vendor::Unifi,
        address: "192.0.2.5".into(),
        credential: "lab".into(),
        site: Some("default".into()),
        capture_bgp: Default::default(),
        route: Default::default(),
        interval: DEFAULT_INTERVAL,
    }
}

fn vyos_file(section: &str) -> &'static str {
    match section {
        "config" => "vyos/config.json",
        "version" => "vyos/version.txt",
        "links" => "vyos/links.json",
        "addresses" => "vyos/addresses.json",
        "neighbours" => "vyos/neighbours.json",
        "link_speeds" => "vyos/speeds.txt",
        "routes_ipv4" => "vyos/routes_ipv4.json",
        "routes_ipv6" => "vyos/routes_ipv6.json",
        "bgp_sessions" => "vyos/bgp_sessions.json",
        "lldp" => "vyos/lldp.json",
        s => panic!("no fixture for {s}"),
    }
}

fn command(d: &Device, section: &str) -> String {
    let specs = match d.vendor {
        Vendor::Vyos => rsim_collect::vyos::sections_with(d.capture_bgp),
        Vendor::Unifi => rsim_collect::unifi::sections(d.site.as_deref().unwrap()),
        Vendor::Nxos
        | Vendor::Iosxr
        | Vendor::Iosxe
        | Vendor::Velocloud
        | Vendor::Equinix
        | Vendor::Pve
        | Vendor::Infrahub => {
            unreachable!("these vendors have their own cycle tests")
        }
    };
    specs
        .into_iter()
        .find(|s| s.name == section)
        .unwrap()
        .command
}

fn set(t: &FakeTransport, d: &Device, section: &str, bytes: Vec<u8>) {
    t.reply(&d.id, &command(d, section), Ok(bytes));
}

fn load(t: &FakeTransport, d: &Device) {
    match d.vendor {
        Vendor::Vyos => {
            for s in rsim_collect::vyos::sections_with(d.capture_bgp) {
                if rsim_collect::ospf::is_ospf(s.name) {
                    continue;
                }
                let mut b = fixture(vyos_file(s.name));
                if s.name == "config" {
                    b = String::from_utf8(b)
                        .unwrap()
                        .replace("HOST", &d.id)
                        .into_bytes();
                }
                set(t, d, s.name, b);
            }
        }
        Vendor::Unifi => {
            let files = [
                ("devices", "unifi/stat_device.json"),
                ("networks", "unifi/networkconf.json"),
                ("port_profiles", "unifi/portconf.json"),
                ("wlans", "unifi/wlanconf.json"),
                ("clients", "unifi/stat_sta.json"),
                ("firewall_rules", "unifi/firewallrule.json"),
                ("firewall_groups", "unifi/firewallgroup.json"),
            ];
            for (s, f) in files {
                set(t, d, s, fixture(f));
            }
            for s in ["firewall_zones", "firewall_policies"] {
                t.reply(
                    &d.id,
                    &command(d, s),
                    Err(TransportError::NotFound("HTTP 404".into())),
                );
            }
        }
        Vendor::Nxos
        | Vendor::Iosxr
        | Vendor::Iosxe
        | Vendor::Velocloud
        | Vendor::Equinix
        | Vendor::Pve
        | Vendor::Infrahub => {
            unreachable!("these vendors have their own cycle tests")
        }
    }
}

type Changes = Vec<(String, Vec<Class>)>;

#[derive(Default)]
struct Recorder(Mutex<Vec<(u64, Changes)>>);

impl Sink for Recorder {
    fn changed(&self, snapshot: u64, devices: &[(String, Vec<Class>)]) {
        self.0.lock().unwrap().push((snapshot, devices.to_vec()));
    }
}

struct Env {
    dir: tempfile::TempDir,
    t: Arc<FakeTransport>,
    sink: Arc<Recorder>,
    c: Collector,
    devices: Vec<Device>,
}

/// The store keys of the tests, made one time in each test process.
fn keys() -> Keys {
    static KEYS: std::sync::OnceLock<([u8; 32], [u8; 32])> = std::sync::OnceLock::new();
    let (hash, wrap) = KEYS.get_or_init(|| {
        let mut bytes = [[0u8; 32]; 2];
        for b in &mut bytes {
            getrandom::fill(b).unwrap();
        }
        (bytes[0], bytes[1])
    });
    Keys::new(*hash, *wrap)
}

fn env(devices: Vec<Device>, limits: Limits) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(5)));
    for d in &devices {
        load(&t, d);
    }
    let sink = Arc::new(Recorder::default());
    let store = Store::open(dir.path(), keys()).unwrap();
    let c = Collector::new(
        store,
        Box::new(devices.clone()),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        limits,
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(VyosSource::new(t.clone())))
    .with_source(Arc::new(UnifiSource::new(t.clone())))
    .with_sink(sink.clone());
    Env {
        dir,
        t,
        sink,
        c,
        devices,
    }
}

fn files(e: &Env) -> usize {
    fn walk(p: &std::path::Path) -> usize {
        std::fs::read_dir(p)
            .unwrap()
            .map(|e| {
                let p = e.unwrap().path();
                if p.is_dir() { walk(&p) } else { 1 }
            })
            .sum()
    }
    walk(e.dir.path())
}

fn latest(e: &Env) -> Snapshot {
    e.c.store().latest().unwrap().unwrap()
}

/// The cells of the rows of one device in a table, as text.
fn rows(e: &Env, t: &TableSchema, device: &str) -> Vec<Vec<String>> {
    let s = latest(e);
    let all = e.c.store().read_table(&s, t).unwrap();
    let Some((_, b)) = all.into_iter().find(|(d, _)| d == device) else {
        return Vec::new();
    };
    text(&b, t)
}

fn text(b: &RecordBatch, t: &TableSchema) -> Vec<Vec<String>> {
    (0..b.num_rows())
        .map(|i| {
            t.columns
                .iter()
                .map(|c| {
                    let a = b.column_by_name(c.name).unwrap();
                    if a.is_null(i) {
                        return "-".to_string();
                    }
                    let any = a.as_any();
                    if let Some(x) = any.downcast_ref::<StringArray>() {
                        x.value(i).to_string()
                    } else if let Some(x) = any.downcast_ref::<UInt64Array>() {
                        x.value(i).to_string()
                    } else {
                        any.downcast_ref::<BooleanArray>()
                            .unwrap()
                            .value(i)
                            .to_string()
                    }
                })
                .collect()
        })
        .collect()
}

fn row(cells: &[&str]) -> Vec<String> {
    cells.iter().map(|s| s.to_string()).collect()
}

#[tokio::test(start_paused = true)]
async fn the_first_cycle_stores_all_devices_and_their_tables() {
    let mut e = env(
        vec![vyos("r1"), vyos("r2"), site("site-a")],
        Limits::default(),
    );
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.snapshot), (3, Some(0)));
    assert!(r.failed.is_empty() && r.extract_errors.is_empty(), "{r:?}");
    let all = vec![Class::Configuration, Class::Observation];
    let want: Vec<(String, Vec<Class>)> = ["r1", "r2", "site-a"]
        .iter()
        .map(|d| (d.to_string(), all.clone()))
        .collect();
    assert_eq!(r.changed, want);
    assert_eq!(e.sink.0.lock().unwrap().clone(), vec![(0, want)]);

    let s = latest(&e);
    assert!(s.manifest.checkpoint);
    let site = &s.devices["site-a"];
    let zones = site.section("firewall_zones").unwrap();
    assert!(matches!(zones.status, SectionStatus::Absent { .. }));
    assert!(zones.blob.is_none());
    // Each manifest records the address to which the collector connected.
    assert_eq!(
        s.devices["r1"].management_address.as_deref(),
        Some("192.0.2.1")
    );
    assert_eq!(site.management_address.as_deref(), Some("192.0.2.5"));
    let cfg = s.devices["r1"].section("config").unwrap();
    let raw = e.c.store().read_blob(&cfg.blob.unwrap()).unwrap();
    assert!(
        String::from_utf8(raw)
            .unwrap()
            .contains("\"host-name\":\"r1\"")
    );

    let t = |n| table(n).unwrap();
    assert_eq!(
        rows(&e, t("neighbours"), "r1"),
        vec![
            row(&["eth0", "192.0.2.10", "00:00:5e:00:53:10", "REACHABLE"]),
            row(&["eth1", "198.51.100.254", "00:00:5e:00:53:fe", "STALE"]),
            row(&["eth0", "2001:db8:1::10", "00:00:5e:00:53:10", "DELAY"]),
            row(&["eth0", "192.0.2.99", "-", "FAILED"]),
        ]
    );
    assert_eq!(
        rows(&e, t("routes"), "r2"),
        vec![
            row(&[
                "blue",
                "203.0.113.0/26",
                "connected",
                "true",
                "0",
                "0",
                "-",
                "eth1.10",
                "forward",
                "true"
            ]),
            row(&[
                "default",
                "0.0.0.0/0",
                "static",
                "true",
                "1",
                "0",
                "198.51.100.254",
                "eth1",
                "forward",
                "true"
            ]),
            row(&[
                "default",
                "192.0.2.0/24",
                "connected",
                "true",
                "0",
                "0",
                "-",
                "eth0",
                "forward",
                "true"
            ]),
            row(&[
                "default",
                "2001:db8:1::/64",
                "connected",
                "true",
                "0",
                "0",
                "-",
                "eth0",
                "forward",
                "true"
            ]),
        ]
    );
    assert_eq!(
        rows(&e, t("links"), "r1")[3],
        row(&[
            "eth1.10",
            "00:00:5e:00:53:02",
            "1500",
            "true",
            "UP",
            "eth1",
            "10"
        ])
    );
    assert_eq!(
        rows(&e, t("link_speeds"), "r1")[0],
        row(&["eth0", "1000", "full"])
    );
    assert_eq!(rows(&e, t("link_speeds"), "r1")[3], row(&["lo", "-", "-"]));
    assert_eq!(rows(&e, t("addresses"), "r1").len(), 4);
    assert_eq!(
        rows(&e, t("clients"), "site-a"),
        vec![
            row(&[
                "00:00:5e:00:53:c1",
                "192.0.2.50",
                "laptop-1",
                "Default",
                "-",
                "false",
                "00:00:5e:00:53:b1",
                "-",
                "-"
            ]),
            row(&[
                "00:00:5e:00:53:c2",
                "192.0.2.51",
                "printer",
                "Default",
                "-",
                "true",
                "-",
                "00:00:5e:00:53:a1",
                "1"
            ]),
            row(&[
                "00:00:5e:00:53:c3",
                "-",
                "-",
                "Guest",
                "10",
                "false",
                "00:00:5e:00:53:b1",
                "-",
                "-"
            ]),
        ]
    );
    assert_eq!(e.devices.len(), 3);
}

#[tokio::test(start_paused = true)]
async fn the_manifest_of_an_ssh_device_with_a_pinned_key_has_the_pin() {
    let r2 = Device {
        address: "192.0.2.2".into(),
        ..vyos("r2")
    };
    let mut e = env(vec![vyos("r1"), r2, site("site-a")], Limits::default());
    let key =
        russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
    let public = key.public_key();
    let text = public.to_openssh().unwrap();
    let text: Vec<&str> = text.split_whitespace().take(2).collect();
    let trust = Arc::new(TrustStore::memory(PinPolicy::Strict));
    trust.pin(PinKind::Ssh, "192.0.2.1", &text.join(" "));
    trust.pin(PinKind::Ssh, "192.0.2.5", &text.join(" "));
    e.c.set_trust(trust);
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.failed.is_empty(), "{r:?}");

    let s = latest(&e);
    let fingerprint = public.fingerprint(russh::keys::HashAlg::Sha256).to_string();
    assert!(fingerprint.starts_with("SHA256:"), "{fingerprint}");
    assert_eq!(
        s.devices["r1"].ssh_host_key,
        Some(HostKeyPin {
            address: "192.0.2.1".into(),
            port: 22,
            key_type: "ssh-ed25519".into(),
            fingerprint,
        })
    );
    // A device with no pin and an HTTPS device have no SSH pin.
    assert_eq!(s.devices["r2"].ssh_host_key, None);
    assert_eq!(s.devices["site-a"].ssh_host_key, None);
}

#[test]
fn the_manifest_of_a_device_has_its_other_names() {
    crate::cases::check!(
        the_manifest_of_a_device_has_its_other_names_case,
        the_manifest_of_a_device_has_its_ha_setting
    );
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn the_manifest_of_a_device_has_its_other_names_case() {
    let mut e = env(vec![vyos("r1"), site("site-a")], Limits::default());
    let names = vec!["core-a".to_string(), "core-a.example.net".to_string()];
    e.c.set_other_names(BTreeMap::from([("r1".to_string(), names.clone())]));
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.failed.is_empty(), "{r:?}");
    let s = latest(&e);
    assert_eq!(s.devices["r1"].other_names, names);
    assert!(s.devices["site-a"].other_names.is_empty());
}

#[test]
fn a_change_of_the_other_names_with_no_due_device_writes_the_manifest_with_the_new_names() {
    crate::cases::check!(
        a_change_of_the_other_names_with_no_due_device_writes_the_manifest_with_the_new_names_case,
        a_change_of_the_ha_setting_with_no_due_device_writes_the_manifest_with_the_new_setting
    );
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn a_change_of_the_other_names_with_no_due_device_writes_the_manifest_with_the_new_names_case()
 {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(5)));
    let (mut c, s0) = collected_at_version_4(&t, dir.path()).await;
    assert!(s0.devices["r1"].other_names.is_empty());

    tokio::time::advance(Duration::from_secs(10)).await;
    c.set_other_names(BTreeMap::from([(
        "r1".to_string(),
        vec!["core-a".to_string()],
    )]));
    set_version(&mut c, &t, 5);
    let r = c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.snapshot), (0, Some(1)), "{r:?}");
    assert!(t.log().is_empty());
    let s1 = c.store().latest().unwrap().unwrap();
    let (m0, m1) = (&s0.devices["r1"], &s1.devices["r1"]);
    assert_eq!(m1.other_names, ["core-a"]);
    assert_eq!(
        (&m1.sections, &m1.tables, m1.collected_at),
        (&m0.sections, &m0.tables, m0.collected_at)
    );
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn the_manifest_of_a_device_has_its_ha_setting() {
    let mut e = env(vec![vyos("r1"), site("site-a")], Limits::default());
    e.c.set_ha(BTreeMap::from([("r1".to_string(), HaSetting::All)]));
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.failed.is_empty(), "{r:?}");
    let s = latest(&e);
    assert_eq!(s.devices["r1"].ha, HaSetting::All);
    assert_eq!(s.devices["site-a"].ha, HaSetting::None);
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn a_change_of_the_ha_setting_with_no_due_device_writes_the_manifest_with_the_new_setting() {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(5)));
    let (mut c, s0) = collected_at_version_4(&t, dir.path()).await;
    assert_eq!(s0.devices["r1"].ha, HaSetting::None);

    tokio::time::advance(Duration::from_secs(10)).await;
    c.set_ha(BTreeMap::from([("r1".to_string(), HaSetting::One)]));
    set_version(&mut c, &t, 5);
    let r = c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.snapshot), (0, Some(1)), "{r:?}");
    assert!(t.log().is_empty());
    let s1 = c.store().latest().unwrap().unwrap();
    let (m0, m1) = (&s0.devices["r1"], &s1.devices["r1"]);
    assert_eq!(m1.ha, HaSetting::One);
    assert_eq!(
        (&m1.sections, &m1.tables, m1.collected_at),
        (&m0.sections, &m0.tables, m0.collected_at)
    );
}

#[tokio::test(start_paused = true)]
async fn volatile_changes_write_nothing_until_the_forced_full_collection() {
    let mut e = env(vec![vyos("r1"), site("site-a")], Limits::default());
    e.c.run_cycle().await.unwrap();
    let before = files(&e);
    // A cycle before the interval has no due device.
    assert_eq!(e.c.run_cycle().await.unwrap().due, 0);

    // Only volatile fields and lines change.
    let r1 = vyos("r1");
    let st = site("site-a");
    let version = String::from_utf8(fixture("vyos/version.txt")).unwrap();
    set(
        &e.t,
        &r1,
        "version",
        version.replace("1 day", "2 days").into_bytes(),
    );
    let sta = String::from_utf8(fixture("unifi/stat_sta.json")).unwrap();
    let sta = sta
        .replace("\"signal\":-50", "\"signal\":-71")
        .replace("\"uptime\":100", "\"uptime\":160");
    set(&e.t, &st, "clients", sta.into_bytes());
    let neigh = String::from_utf8(fixture("vyos/neighbours.json")).unwrap();
    set(
        &e.t,
        &r1,
        "neighbours",
        neigh.replace("REACHABLE", "STALE").into_bytes(),
    );
    for _ in 0..14 {
        tokio::time::advance(MINUTE).await;
        let r = e.c.run_cycle().await.unwrap();
        assert_eq!((r.due, r.snapshot), (2, None), "{r:?}");
        assert_eq!(files(&e), before);
    }
    // 15 minutes after the first collection, the collection is forced.
    tokio::time::advance(MINUTE).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, Some(1));
    // The new content is stored, and it causes no work.
    assert!(r.changed.is_empty(), "{r:?}");
    assert!(e.sink.0.lock().unwrap().len() == 1);
    let s = latest(&e);
    let v = s.devices["r1"].section("version").unwrap();
    let raw = String::from_utf8(e.c.store().read_blob(&v.blob.unwrap()).unwrap()).unwrap();
    assert!(raw.contains("2 days"));
    assert_eq!(rows(&e, table("neighbours").unwrap(), "r1")[0][3], "STALE");
    assert_eq!(e.t.calls(), 16 * (10 + 9));
}

#[tokio::test(start_paused = true)]
async fn a_change_of_each_class_is_reported_with_its_class() {
    let mut e = env(vec![vyos("r1"), vyos("r2")], Limits::default());
    e.c.run_cycle().await.unwrap();
    let cfg = String::from_utf8(fixture("vyos/config.json")).unwrap();
    set(
        &e.t,
        &vyos("r1"),
        "config",
        cfg.replace("HOST", "r1-new").into_bytes(),
    );
    let neigh = String::from_utf8(fixture("vyos/neighbours.json")).unwrap();
    set(
        &e.t,
        &vyos("r2"),
        "neighbours",
        neigh.replace("192.0.2.10", "192.0.2.11").into_bytes(),
    );
    tokio::time::advance(MINUTE).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(
        r.changed,
        vec![
            ("r1".into(), vec![Class::Configuration]),
            ("r2".into(), vec![Class::Observation])
        ]
    );
    let s = latest(&e);
    assert!(!s.manifest.checkpoint);
    assert_eq!(s.manifest.devices.len(), 2);
    // The rows of r1 stay in the first file, and r2 has new rows.
    assert_eq!(s.devices["r1"].tables["neighbours"].cycle, 0);
    assert_eq!(s.devices["r2"].tables["neighbours"].cycle, 1);
    assert_eq!(
        rows(&e, table("neighbours").unwrap(), "r2")[0][1],
        "192.0.2.11"
    );
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn a_device_that_the_collector_does_not_reach_keeps_its_previous_address() {
    // With no previous manifest, a failed device records no address.
    let mut e = env(vec![vyos("r1"), vyos("r2")], Limits::default());
    e.t.clear("r1");
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.failed, vec!["r1".to_string()]);
    let s = latest(&e);
    assert_eq!(s.devices["r1"].management_address, None);
    assert_eq!(
        s.devices["r2"].management_address.as_deref(),
        Some("192.0.2.1")
    );

    // A device that fails after a good cycle keeps the address of its
    // previous manifest.
    let mut e = env(vec![vyos("r1"), vyos("r2")], Limits::default());
    e.c.run_cycle().await.unwrap();
    e.t.clear("r1");
    tokio::time::advance(MINUTE).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.failed, vec!["r1".to_string()]);
    assert_eq!(r.snapshot, Some(1));
    let s = latest(&e);
    assert!(
        s.devices["r1"]
            .sections
            .iter()
            .filter(|sec| !rsim_collect::ospf::is_ospf(&sec.name))
            .all(|sec| matches!(sec.status, SectionStatus::Old { .. }))
    );
    assert_eq!(
        s.devices["r1"].management_address.as_deref(),
        Some("192.0.2.1")
    );
}

#[test]
fn a_failed_device_keeps_its_data_and_backs_off() {
    crate::cases::check!(
        a_failed_device_keeps_its_data_and_backs_off_case,
        a_device_that_the_collector_does_not_reach_keeps_its_previous_address
    );
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn a_failed_device_keeps_its_data_and_backs_off_case() {
    let mut e = env(vec![vyos("r1"), vyos("r2")], Limits::default());
    e.c.run_cycle().await.unwrap();
    let neigh_before = rows(&e, table("neighbours").unwrap(), "r1");
    e.t.clear("r1");
    tokio::time::advance(MINUTE).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.failed, vec!["r1".to_string()]);
    assert_eq!(r.snapshot, Some(1));
    assert!(r.changed.is_empty());
    let s = latest(&e);
    for sec in s.devices["r1"]
        .sections
        .iter()
        .filter(|sec| !rsim_collect::ospf::is_ospf(&sec.name))
    {
        assert!(matches!(sec.status, SectionStatus::Old { .. }), "{sec:?}");
        assert!(sec.blob.is_some());
    }
    assert_eq!(rows(&e, table("neighbours").unwrap(), "r1"), neigh_before);
    assert_eq!(e.c.scheduler().failures("r1"), 1);

    // r1 waits for its backoff. A second failure writes nothing.
    tokio::time::advance(MINUTE).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.snapshot), (2, None));
    assert_eq!(e.c.scheduler().failures("r1"), 2);
    tokio::time::advance(MINUTE).await;
    assert_eq!(e.c.run_cycle().await.unwrap().due, 1);

    // After a recovery, the sections are fresh again with their old blobs.
    load(&e.t, &vyos("r1"));
    tokio::time::advance(MINUTE).await;
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.failed.is_empty() && r.changed.is_empty(), "{r:?}");
    let s = latest(&e);
    assert!(
        s.devices["r1"]
            .sections
            .iter()
            .filter(|x| !rsim_collect::ospf::is_ospf(&x.name))
            .all(|x| x.status == SectionStatus::Fresh)
    );
}

#[tokio::test(start_paused = true)]
async fn malformed_link_flags() {
    let d = vyos("r1");
    let mut e = env(vec![d.clone()], Limits::default());
    e.c.run_cycle().await.unwrap();
    let before = rows(&e, table("links").unwrap(), "r1");
    for invalid in [
        r#"[{"ifname":"eth0","operstate":"UP"}]"#,
        r#"[{"ifname":"eth0","operstate":"UP","flags":"UP"}]"#,
    ] {
        set(&e.t, &d, "links", invalid.as_bytes().to_vec());
        tokio::time::advance(MINUTE).await;
        let report = e.c.run_cycle().await.unwrap();
        assert!(report.extract_errors.iter().any(|(_, s, _)| s == "links"));
        let snap = latest(&e);
        assert!(matches!(
            snap.devices["r1"].section("links").unwrap().status,
            SectionStatus::Old { .. }
        ));
        assert_eq!(rows(&e, table("links").unwrap(), "r1"), before);
        assert!(
            rsim_ingest::collected::read(e.c.store(), &snap, "r1")
                .unwrap()
                .links
                .is_empty()
        );
    }
    set(
        &e.t,
        &d,
        "links",
        br#"[{"ifname":"eth0","operstate":"DOWN","flags":[]}]"#.to_vec(),
    );
    tokio::time::advance(MINUTE).await;
    e.c.run_cycle().await.unwrap();
    let restored = rsim_ingest::collected::read(e.c.store(), &latest(&e), "r1").unwrap();
    assert_eq!(restored.links[0].admin_up, Some(false));
}

#[tokio::test(start_paused = true)]
async fn vyos_rejects_cross_family_rows() {
    let d = vyos("r1");
    let mut e = env(vec![d.clone()], Limits::default());
    set(&e.t,&d,"routes_ipv4",br#"{"default":{"198.51.100.0/24":[{"protocol":"static","selected":true,"nexthops":[{"blackhole":true,"active":true}]}]}}"#.to_vec());
    set(&e.t, &d, "routes_ipv6", br#"{"default":{}}"#.to_vec());
    e.c.run_cycle().await.unwrap();
    let routes = rows(&e, table("routes").unwrap(), "r1");
    assert_eq!(routes.len(), 1);
    set(
        &e.t,
        &d,
        "routes_ipv6",
        br#"{"default":{"198.51.100.10/32":[{"protocol":"local","selected":true}]}}"#.to_vec(),
    );
    for elapsed in [MINUTE, Duration::from_secs(900)] {
        tokio::time::advance(elapsed).await;
        let report = e.c.run_cycle().await.unwrap();
        assert!(
            report
                .extract_errors
                .iter()
                .any(|(_, s, _)| s == "routes_ipv6")
        );
        assert_eq!(rows(&e, table("routes").unwrap(), "r1"), routes);
        assert!(matches!(
            latest(&e).devices["r1"]
                .section("routes_ipv6")
                .unwrap()
                .status,
            SectionStatus::Old { .. }
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn non_string_gateway_is_not_direct() {
    let d = vyos("r1");
    let mut e = env(vec![d.clone()], Limits::default());
    let bytes = br#"{
        "198.51.100.9/32":[{"protocol":"static","selected":true,"nexthops":[
            {"interfaceName":"eth1","active":true,"fib":true,"ip":true},
            {"interfaceName":"eth1","active":true,"fib":true,"ip":null},
            {"interfaceName":"eth1","active":true,"fib":true,"ip":1},
            {"interfaceName":"eth1","active":true,"fib":true,"ip":[]},
            {"interfaceName":"eth1","active":true,"fib":true,"ip":{}},
            {"interfaceName":"eth1","active":true,"fib":false,"ip":"203.0.113.1"}
        ]}],
        "198.51.100.10/32":[{"protocol":"static","selected":true,"nexthops":[
            {"interfaceName":"eth1","active":true,"fib":true}
        ]}],
        "198.51.100.12/32":[{"protocol":"static","selected":true,"nexthops":[
            {"interfaceName":"eth1","active":true,"ip":"203.0.113.141"},
            {"interfaceName":"eth1","active":false,"ip":false},
            {"interfaceName":"eth1","active":false,"ip":"bad"}
        ]}]
    }"#;
    set(&e.t, &d, "routes_ipv4", bytes.to_vec());
    let first = e.c.run_cycle().await.unwrap();
    assert!(first.extract_errors.is_empty());
    let stored = rows(&e, &rsim_store::ROUTES, "r1");
    let malformed: Vec<_> = stored
        .iter()
        .filter(|r| r[1] == "198.51.100.9/32")
        .collect();
    assert_eq!(malformed.len(), 5);
    assert!(malformed.iter().all(|r| r[6] == "invalid gateway type"));

    let col = rsim_ingest::collected::read(e.c.store(), &latest(&e), "r1").unwrap();
    let routes = |prefix: &str| {
        col.routes
            .iter()
            .filter(|r| r.prefix == prefix)
            .collect::<Vec<_>>()
    };
    let invalid = routes("198.51.100.9/32");
    assert_eq!(invalid.len(), 5);
    for r in invalid {
        assert!(r.selected && r.active == Some(true));
        assert_eq!(r.interface.as_deref(), Some("eth1"));
        assert!(r.next_hop.as_ref().unwrap().value().is_none());
    }
    assert!(routes("198.51.100.10/32")[0].next_hop.is_none());
    let via = routes("198.51.100.12/32");
    assert_eq!(via.len(), 3);
    let gateway = via[0].next_hop.as_ref().unwrap().value().unwrap();
    assert_eq!(gateway.to_string(), "203.0.113.141");
    assert_eq!(via[1].active, Some(false));
    assert!(via[1].next_hop.as_ref().unwrap().value().is_none());
    assert_eq!(via[2].next_hop.as_ref().unwrap().text(), "bad");

    tokio::time::advance(MINUTE).await;
    assert_eq!(e.c.run_cycle().await.unwrap().snapshot, None);
}

#[tokio::test(start_paused = true)]
async fn a_table_with_a_failed_section_keeps_the_rows_of_its_old_blob() {
    let mut e = env(vec![vyos("r1")], Limits::default());
    e.c.run_cycle().await.unwrap();
    let d = vyos("r1");
    e.t.reply(
        &d.id,
        &command(&d, "routes_ipv6"),
        Err(TransportError::Timeout),
    );
    let v4 = String::from_utf8(fixture("vyos/routes_ipv4.json")).unwrap();
    set(
        &e.t,
        &d,
        "routes_ipv4",
        v4.replace(
            "\"metric\":0,\"uptime\":\"01:02:03\",\"nexthops\":[{\"ip\"",
            "\"metric\":5,\"uptime\":\"01:02:03\",\"nexthops\":[{\"ip\"",
        )
        .into_bytes(),
    );
    tokio::time::advance(MINUTE).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.changed, vec![("r1".into(), vec![Class::Observation])]);
    let routes = rows(&e, table("routes").unwrap(), "r1");
    assert_eq!(routes.len(), 4);
    let default = routes.iter().find(|r| r[1] == "0.0.0.0/0").unwrap();
    assert_eq!(default[5], "5");
    assert_eq!(routes[3][1], "2001:db8:1::/64");
}

#[tokio::test(start_paused = true)]
async fn an_extract_error_is_reported_and_the_table_keeps_its_rows() {
    let mut e = env(vec![vyos("r1")], Limits::default());
    e.c.run_cycle().await.unwrap();
    let before = rows(&e, table("neighbours").unwrap(), "r1");
    set(
        &e.t,
        &vyos("r1"),
        "neighbours",
        br#"{"not": "an array"}"#.to_vec(),
    );
    tokio::time::advance(MINUTE).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.extract_errors.len(), 1, "{r:?}");
    assert_eq!(r.extract_errors[0].1, "neighbours");
    assert_eq!(rows(&e, table("neighbours").unwrap(), "r1"), before);
}

#[tokio::test(start_paused = true)]
async fn the_limits_bound_the_devices_in_flight() {
    let devices: Vec<Device> = (0..40).map(|i| vyos(&format!("r{i:02}"))).collect();
    let limits = Limits {
        devices: 4,
        per_vendor: 3,
        channel: 2,
        ..Limits::default()
    };
    let mut e = env(devices, limits);
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.changed.len()), (40, 40));
    assert_eq!(e.t.max_devices(), 3);
    assert_eq!(e.t.max_per_device(), 9);
}

#[tokio::test(start_paused = true)]
async fn the_time_limits_of_a_device_replace_the_limits_of_the_cycle() {
    let devices = vec![vyos("r1"), vyos("r2"), vyos("r3")];
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_secs(15)));
    for d in &devices {
        load(&t, d);
    }
    let store = Store::open(dir.path(), keys()).unwrap();
    let mut c = Collector::new(
        store,
        Box::new(devices),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(VyosSource::new(t.clone())))
    .with_time_limits(
        "r1",
        TimeLimits {
            section: Duration::from_secs(10),
            device: Duration::from_secs(45),
        },
    )
    .with_time_limits(
        "r2",
        TimeLimits {
            section: Duration::from_secs(20),
            device: Duration::from_secs(10),
        },
    );
    let start = tokio::time::Instant::now();
    let r = c.run_cycle().await.unwrap();
    // r3 reads the section lldp after its config, in 2 steps of 15 s.
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    assert_eq!(r.failed, ["r1", "r2"]);
    let s = c.store().latest().unwrap().unwrap();
    for d in ["r1", "r2"] {
        assert!(
            s.devices[d]
                .sections
                .iter()
                .filter(|x| !rsim_collect::ospf::is_ospf(&x.name))
                .all(|x| matches!(x.status, SectionStatus::Missing { .. })),
            "{d}"
        );
    }
    assert!(
        s.devices["r3"]
            .sections
            .iter()
            .filter(|x| !rsim_collect::ospf::is_ospf(&x.name))
            .all(|x| x.status == SectionStatus::Fresh)
    );
}

#[tokio::test(start_paused = true)]
async fn two_devices_with_one_id_stop_the_cycle_before_a_fetch() {
    let other = Device {
        address: "192.0.2.2".into(),
        ..vyos("r1")
    };
    let mut e = env(vec![vyos("r1"), other], Limits::default());
    let err = e.c.run_cycle().await.unwrap_err();
    assert!(matches!(err, CollectError::Inventory(_)), "{err}");
    assert!(err.to_string().contains("r1"), "{err}");
    assert_eq!(e.t.max_devices(), 0);
    assert!(e.c.store().latest().unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn a_collector_continues_from_the_store() {
    let mut e = env(vec![vyos("r1")], Limits::default());
    e.c.run_cycle().await.unwrap();
    let store = Store::open(e.dir.path(), keys()).unwrap();
    let mut c = Collector::new(
        store,
        Box::new(vec![vyos("r1")]),
        Schedule::default(),
        Limits::default(),
        Arc::new(TokioClock::new(T0 + 60_000)),
    )
    .unwrap()
    .with_source(Arc::new(VyosSource::new(e.t.clone())));
    // The new collector forces its first collection. The content is the
    // same, so only the device manifest is new.
    let r = c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, Some(1));
    assert!(r.changed.is_empty(), "{r:?}");
}

/// An inventory that the test changes between cycles.
#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Vec<Device>>>);

impl Inventory for Shared {
    fn devices(&self) -> Vec<Device> {
        self.0.lock().unwrap().clone()
    }
}

fn table_devices(store: &Store, s: &Snapshot, t: &str) -> Vec<String> {
    store
        .read_table(s, table(t).unwrap())
        .unwrap()
        .into_iter()
        .map(|(d, _)| d)
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_device_that_leaves_the_inventory_leaves_the_store_and_can_come_back() {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(5)));
    load(&t, &vyos("r1"));
    load(&t, &vyos("r2"));
    let inv = Shared::default();
    *inv.0.lock().unwrap() = vec![vyos("r1"), vyos("r2")];
    let sink = Arc::new(Recorder::default());
    let mut c = Collector::new(
        Store::open(dir.path(), keys()).unwrap(),
        Box::new(inv.clone()),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(VyosSource::new(t.clone())))
    .with_sink(sink.clone());
    let r = c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, Some(0));
    assert!(r.removed.is_empty());

    // r2 leaves the inventory. No device is due, and the cycle removes r2
    // with no fetch.
    inv.0.lock().unwrap().retain(|d| d.id != "r2");
    let calls = t.calls();
    let r = c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.snapshot), (0, Some(1)), "{r:?}");
    assert_eq!(r.removed, ["r2"]);
    assert!(r.changed.is_empty());
    assert_eq!(t.calls(), calls);
    let store = c.store();
    let s1 = store.latest().unwrap().unwrap();
    assert_eq!(s1.devices.keys().collect::<Vec<_>>(), ["r1"]);
    assert_eq!(s1.manifest.removed.iter().collect::<Vec<_>>(), ["r2"]);
    assert_eq!(table_devices(store, &s1, "links"), ["r1"]);
    let s0 = store.snapshot(0).unwrap();
    assert_eq!(s0.devices.keys().collect::<Vec<_>>(), ["r1", "r2"]);
    assert_eq!(table_devices(store, &s0, "links"), ["r1", "r2"]);

    // The removal is in one snapshot only.
    tokio::time::advance(Duration::from_secs(10)).await;
    let r = c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.snapshot), (0, None), "{r:?}");
    assert!(r.removed.is_empty());

    // r2 comes back before the end of its interval. It is due at once, and
    // the store has it again with its new state.
    tokio::time::advance(Duration::from_secs(10)).await;
    inv.0.lock().unwrap().push(vyos("r2"));
    let r = c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.snapshot), (1, Some(2)), "{r:?}");
    assert!(r.removed.is_empty());
    let all = vec![Class::Configuration, Class::Observation];
    assert_eq!(r.changed, [("r2".to_string(), all)]);
    let s2 = c.store().latest().unwrap().unwrap();
    assert_eq!(s2.devices.keys().collect::<Vec<_>>(), ["r1", "r2"]);
    assert_eq!(s2.devices["r2"].tables["links"].cycle, 2);
    assert_eq!(table_devices(c.store(), &s2, "links"), ["r1", "r2"]);
    assert_eq!(
        sink.0
            .lock()
            .unwrap()
            .iter()
            .map(|(s, _)| *s)
            .collect::<Vec<_>>(),
        [0, 2]
    );
}

#[tokio::test(start_paused = true)]
async fn a_reconfigured_collector_records_the_inventory_version_and_keeps_its_schedule() {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(5)));
    load(&t, &vyos("r1"));
    load(&t, &vyos("r2"));
    let mut c = Collector::new(
        Store::open(dir.path(), keys()).unwrap(),
        Box::new(Vec::<Device>::new()),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap();
    let source =
        || -> Vec<Arc<dyn rsim_collect::Source>> { vec![Arc::new(VyosSource::new(t.clone()))] };
    c.reconfigure(
        Box::new(InventoryList {
            devices: vec![vyos("r1")],
            version: Some(4),
        }),
        source(),
        Default::default(),
    );
    let r = c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, Some(0));
    let s0 = c.store().latest().unwrap().unwrap();
    assert_eq!(s0.manifest.inventory_version, Some(4));

    // A new version adds r2. r1 is not due again, so only r2 is fetched.
    let before = t.log().len();
    tokio::time::advance(Duration::from_secs(10)).await;
    c.reconfigure(
        Box::new(InventoryList {
            devices: vec![vyos("r1"), vyos("r2")],
            version: Some(5),
        }),
        source(),
        Default::default(),
    );
    let r = c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.snapshot), (1, Some(1)), "{r:?}");
    let s1 = c.store().latest().unwrap().unwrap();
    assert_eq!(s1.manifest.inventory_version, Some(5));
    assert_eq!(s1.devices.keys().collect::<Vec<_>>(), ["r1", "r2"]);
    let log = t.log();
    assert!(log.len() > before && log[before..].iter().all(|(id, _)| id == "r2"));
    assert_eq!(s1.devices["r1"].sections, s0.devices["r1"].sections);
    assert_eq!(s1.devices["r2"].tables["links"].cycle, 1);
}

/// A collector whose first cycle collects r1 with the inventory version 4,
/// and its first snapshot.
async fn collected_at_version_4(
    t: &Arc<FakeTransport>,
    dir: &std::path::Path,
) -> (Collector, Snapshot) {
    load(t, &vyos("r1"));
    let mut c = Collector::new(
        Store::open(dir, keys()).unwrap(),
        Box::new(InventoryList {
            devices: vec![vyos("r1")],
            version: Some(4),
        }),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(VyosSource::new(t.clone())));
    let r = c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, Some(0));
    let s0 = c.store().latest().unwrap().unwrap();
    t.clear_log();
    (c, s0)
}

/// Gives the collector the inventory of r1 with `version`, as after a
/// change of a group setting.
fn set_version(c: &mut Collector, t: &Arc<FakeTransport>, version: u64) {
    c.reconfigure(
        Box::new(InventoryList {
            devices: vec![vyos("r1")],
            version: Some(version),
        }),
        vec![Arc::new(VyosSource::new(t.clone()))],
        Default::default(),
    );
}

#[tokio::test(start_paused = true)]
async fn a_changed_inventory_with_no_due_device_writes_the_devices_of_head_with_the_new_version() {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(5)));
    let (mut c, s0) = collected_at_version_4(&t, dir.path()).await;

    tokio::time::advance(Duration::from_secs(10)).await;
    set_version(&mut c, &t, 5);
    let r = c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.snapshot), (0, Some(1)), "{r:?}");
    assert!(r.changed.is_empty() && r.removed.is_empty());
    assert!(t.log().is_empty());
    let reader = Store::open(dir.path(), keys()).unwrap();
    let s1 = reader.latest().unwrap().unwrap();
    assert_eq!(s1.manifest.inventory_version, Some(5));
    assert_eq!(s1.manifest.parent, Some(0));
    assert!(!s1.manifest.checkpoint);
    assert_eq!(s1.devices, s0.devices);

    tokio::time::advance(Duration::from_secs(10)).await;
    let r = c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.snapshot), (0, None), "second idle cycle: {r:?}");
    assert!(r.changed.is_empty() && r.removed.is_empty());
    assert!(t.log().is_empty());
    let reader = Store::open(dir.path(), keys()).unwrap();
    assert_eq!(reader.head().unwrap(), Some(1));
    let after = reader.snapshot(1).unwrap();
    assert_eq!(after.devices, s1.devices);
    assert_eq!(after.manifest.inventory_version, Some(5));
    assert_eq!(after.manifest.parent, Some(0));
    assert!(!after.manifest.checkpoint);
}

#[tokio::test(start_paused = true)]
async fn the_same_inventory_with_no_due_device_writes_no_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(5)));
    let (mut c, _) = collected_at_version_4(&t, dir.path()).await;

    tokio::time::advance(Duration::from_secs(10)).await;
    set_version(&mut c, &t, 4);
    let r = c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.snapshot), (0, None), "{r:?}");
    assert_eq!(c.store().head().unwrap(), Some(0));
}

#[tokio::test(start_paused = true)]
async fn unchanged_due_devices_write_a_snapshot_only_when_the_inventory_version_changed() {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(5)));
    let (mut c, s0) = collected_at_version_4(&t, dir.path()).await;

    tokio::time::advance(MINUTE).await;
    set_version(&mut c, &t, 4);
    let r = c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.snapshot), (1, None), "{r:?}");
    assert!(r.changed.is_empty());

    tokio::time::advance(MINUTE).await;
    set_version(&mut c, &t, 5);
    let r = c.run_cycle().await.unwrap();
    assert_eq!((r.due, r.snapshot), (1, Some(1)), "{r:?}");
    assert!(r.changed.is_empty());
    let s1 = c.store().latest().unwrap().unwrap();
    assert_eq!(s1.manifest.inventory_version, Some(5));
    assert_eq!(s1.manifest.parent, Some(0));
    assert_eq!(s1.devices, s0.devices);
}

/// This test uses real time. With paused time, the runtime moves the time
/// to the stop timer while a cycle waits for the store thread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_collects_at_each_interval_until_it_stops() {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    load(&t, &vyos("r1"));
    let interval = Duration::from_millis(300);
    let mut c = Collector::new(
        Store::open(dir.path(), keys()).unwrap(),
        Box::new(vec![Device {
            interval,
            ..vyos("r1")
        }]),
        Schedule::default(),
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(VyosSource::new(t.clone())));
    // Stop after 4 cycles that each read the 8 sections.
    let calls = t.clone();
    let stop = async move {
        while calls.calls() < 4 * 8 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let start = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(60), c.run(stop, |_| {}))
        .await
        .expect("4 cycles run in 60 s")
        .unwrap();
    // The 4th cycle starts no earlier than 3 intervals after the first.
    assert!(start.elapsed() >= 3 * interval, "{:?}", start.elapsed());
    assert_eq!(c.store().head().unwrap(), Some(0));
}

/// A bridge and one bridge port in the form of `ip -d -j link show`.
fn bridge_links(gc: &str, hold: &str, mtu: u32) -> Vec<u8> {
    format!(
        r#"[{{"ifindex":3,"ifname":"br0","flags":["UP"],"mtu":{mtu},"operstate":"UP",
"address":"00:00:5e:00:53:10",
"linkinfo":{{"info_kind":"bridge","info_data":{{"forward_delay":1500,"hello_time":200,
"hello_timer":0.00,"tcn_timer":0.00,"topology_change_timer":0.00,"gc_timer":{gc}}}}}}},
{{"ifindex":4,"ifname":"eth1","flags":["UP"],"mtu":1500,"operstate":"UP","master":"br0",
"address":"00:00:5e:00:53:11",
"linkinfo":{{"info_slave_kind":"bridge","info_slave_data":{{"state":"forwarding",
"message_age_timer":0.00,"forward_delay_timer":0.00,"hold_timer":{hold}}}}}}}]"#
    )
    .into_bytes()
}

#[test]
fn the_timers_of_a_bridge_do_not_change_the_hash_of_the_links() {
    let keys = Keys::new([1; 32], [2; 32]);
    let spec = rsim_collect::vyos::sections()
        .into_iter()
        .find(|s| s.name == "links")
        .unwrap();
    let hash = |b: &[u8]| {
        rsim_store::change_hash_kept(&keys, spec.format, b, spec.volatile, spec.keep).unwrap()
    };
    let a = hash(&bridge_links("287.31", "0.00", 1500));
    assert_eq!(a, hash(&bridge_links("12.04", "0.76", 1500)));
    assert_ne!(a, hash(&bridge_links("287.31", "0.00", 9000)));
}

#[tokio::test(start_paused = true)]
async fn the_collector_wakes_for_each_device_at_its_own_interval() {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(5)));
    let every = |id: &str, s: u64| Device {
        interval: Duration::from_secs(s),
        ..vyos(id)
    };
    load(&t, &vyos("r1"));
    load(&t, &vyos("r2"));
    let mut c = Collector::new(
        Store::open(dir.path(), keys()).unwrap(),
        Box::new(Vec::<Device>::new()),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap();
    let configure = |c: &mut Collector, r2: u64| {
        c.reconfigure(
            Box::new(vec![every("r1", 60), every("r2", r2)]),
            vec![Arc::new(VyosSource::new(t.clone()))],
            Default::default(),
        )
    };
    let both = |cycles: &[(u64, usize)]| -> Vec<u64> {
        cycles
            .iter()
            .filter(|(_, n)| *n == 2)
            .map(|(s, _)| *s)
            .collect()
    };
    configure(&mut c, 300);
    let cycles = wake_and_run(&mut c, 600).await;
    let minutes: Vec<u64> = (0..=10).map(|m| m * 60).collect();
    let at: Vec<u64> = cycles.iter().map(|(s, _)| *s).collect();
    assert_eq!(at, minutes, "{cycles:?}");
    assert_eq!(both(&cycles), [0, 300, 600]);

    // An interval of 120 s for r2 applies from its last collection.
    configure(&mut c, 120);
    let cycles = wake_and_run(&mut c, 900).await;
    assert_eq!(both(&cycles), [720, 840], "{cycles:?}");

    // With no device, the collector wakes after the wake limit.
    let empty_dir = tempfile::tempdir().unwrap();
    let empty = Collector::new(
        Store::open(empty_dir.path(), keys()).unwrap(),
        Box::new(Vec::<Device>::new()),
        Schedule::default(),
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap();
    assert_eq!(empty.next_wake(T0), T0 + WAKE_LIMIT.as_millis() as u64);
}

/// Runs a cycle at each wake time of the collector up to the second `until`
/// after `T0`, and gives the second after `T0` and the due devices of each
/// cycle.
async fn wake_and_run(c: &mut Collector, until: u64) -> Vec<(u64, usize)> {
    let mut cycles = Vec::new();
    loop {
        let now = c.now_ms();
        let wake = c.next_wake(now);
        if wake > T0 + until * 1000 {
            return cycles;
        }
        tokio::time::advance(Duration::from_millis(wake.saturating_sub(now))).await;
        let r = c.run_cycle().await.unwrap();
        cycles.push(((r.time - T0) / 1000, r.due));
    }
}

/// The config of r1 with a host name, so each name is a change.
fn rename(e: &Env, name: &str) {
    let text = String::from_utf8(fixture("vyos/config.json"))
        .unwrap()
        .replace("HOST", name);
    set(&e.t, &e.devices[0], "config", text.into_bytes());
}

#[tokio::test(start_paused = true)]
async fn a_cycle_prunes_the_snapshots_older_than_the_history() {
    let mut e = env(vec![vyos("r1")], Limits::default());
    e.c.set_history(Duration::from_secs(86_400));
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, Some(0));
    assert_eq!(r.pruned, Some(Default::default()));

    // 2 days later the first snapshot is older than the history.
    tokio::time::advance(Duration::from_secs(2 * 86_400)).await;
    rename(&e, "two-days");
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, Some(1), "{r:?}");
    let p = r.pruned.clone().unwrap();
    assert_eq!((p.snapshots, p.checkpoint), (1, Some(1)), "{r:?}");
    assert_eq!(r.prune_error, None);
    let store = e.c.store();
    assert!(store.snapshot(0).is_err());
    assert!(store.snapshot(1).unwrap().manifest.checkpoint);
    assert_eq!(latest(&e).devices.keys().collect::<Vec<_>>(), ["r1"]);

    // No prune runs in the hour after a prune.
    tokio::time::advance(MINUTE).await;
    rename(&e, "later");
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!((r.snapshot, &r.pruned), (Some(2), &None), "{r:?}");
}

#[tokio::test(start_paused = true)]
async fn a_cycle_in_the_second_of_the_newest_snapshot_waits_for_the_next_second() {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(5)));
    load(&t, &vyos("r1"));
    load(&t, &vyos("r2"));
    let inv = Shared::default();
    *inv.0.lock().unwrap() = vec![vyos("r1"), vyos("r2")];
    let mut c = Collector::new(
        Store::open(dir.path(), keys()).unwrap(),
        Box::new(inv.clone()),
        Schedule::default(),
        Limits::default(),
        Arc::new(TokioClock::new(T0 + 250)),
    )
    .unwrap()
    .with_source(Arc::new(VyosSource::new(t.clone())));
    let r = c.run_cycle().await.unwrap();
    assert_eq!((r.time, r.snapshot), (T0 + 250, Some(0)));
    // The removal of r2 at once is a snapshot of the next second.
    inv.0.lock().unwrap().retain(|d| d.id != "r2");
    let r = c.run_cycle().await.unwrap();
    assert_eq!((r.time, r.snapshot), (T0 + 1_000, Some(1)), "{r:?}");
    let times: Vec<u64> = [0, 1]
        .iter()
        .map(|n| c.store().snapshot(*n).unwrap().manifest.time)
        .collect();
    assert_eq!(times, [T0 + 250, T0 + 1_000]);
}

#[tokio::test(start_paused = true)]
async fn the_lldp_section_of_vyos_is_read_with_service_lldp_and_its_age_is_volatile() {
    let mut e = env(vec![vyos("r1"), vyos("r2")], Limits::default());
    let config = String::from_utf8(fixture("vyos/config.json"))
        .unwrap()
        .replace("HOST", "r1")
        .replace(r#""service":{"lldp":{"interface":{"all":{}}}},"#, "");
    set(&e.t, &vyos("r1"), "config", config.into_bytes());
    let d = vyos("r2");
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.failed.is_empty(), "{r:?}");
    let s = latest(&e);
    let absent = s.devices["r1"].section("lldp").unwrap();
    assert!(
        matches!(&absent.status, SectionStatus::Absent { reason } if reason == "not found: no service lldp in the config"),
        "{absent:?}"
    );
    let read = s.devices["r2"].section("lldp").unwrap();
    assert!(matches!(read.status, SectionStatus::Fresh), "{read:?}");
    let raw = e.c.store().read_blob(&read.blob.unwrap()).unwrap();
    assert!(
        String::from_utf8(raw)
            .unwrap()
            .contains("core1.example.net")
    );

    // A new age, index and TTL of the neighbour give no new snapshot.
    let lldp = String::from_utf8(fixture("vyos/lldp.json"))
        .unwrap()
        .replace("01:02:03", "01:03:03")
        .replace(r#""rid":"1""#, r#""rid":"2""#)
        .replace(r#""120""#, r#""119""#);
    set(&e.t, &d, "lldp", lldp.into_bytes());
    tokio::time::advance(MINUTE).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, None, "{r:?}");
}

#[tokio::test(start_paused = true)]
async fn an_lldp_answer_of_another_shape_fails_the_section_and_an_empty_answer_is_read() {
    let d = vyos("r1");
    for (answer, read) in [
        (
            "lldpcli: unable to connect to socket /run/lldpd.socket\n",
            false,
        ),
        (r#"{"lldp":{"interface":{"eth1":{}}}}"#, false),
        (r#"{"lldp":[{"interfaces":[]}]}"#, false),
        (r#"{"lldp":[{"interface":[{"via":"LLDP"}]}]}"#, false),
        (r#"{"lldp":[{}],"version":"1"}"#, false),
        (
            r#"{"lldp":[{"interface":[{"name":"",
                "chassis":[{"id":[{"type":"mac","value":"00:00:5e:00:53:a0"}]}],
                "port":[{"id":[{"type":"ifname","value":"eth0"}]}]}]}]}"#,
            false,
        ),
        (
            r#"{"lldp":[{"interface":[{"name":"eth1","chassis":[{}],"port":[{}]}]}]}"#,
            false,
        ),
        (
            r#"{"lldp":[{"interface":[{"name":"eth1",
                "chassis":[{"id":[{"type":"mac","value":"00:00:5e:00:53:a0"}]}],
                "port":[{}]}]}]}"#,
            false,
        ),
        (
            r#"{"lldp":[{"interface":[{"name":"eth1","chassis":[{}],
                "port":[{"id":[{"type":"ifname","value":"eth0"}]}]}]}]}"#,
            false,
        ),
        (
            r#"{"lldp":[{"interface":[{"name":"eth1",
                "chassis":[{"id":[{"type":"mac","value":"00:00:5e:00:53:a0"}]}],
                "port":[{"id":[{"type":"ifname","value":"eth0"}]}]}]}]}"#,
            true,
        ),
        ("{\n  \"lldp\": [\n    {\n    }\n  ]\n}\n\n", true),
    ] {
        let mut e = env(vec![d.clone()], Limits::default());
        set(&e.t, &d, "lldp", answer.as_bytes().to_vec());
        e.c.run_cycle().await.unwrap();
        let s = latest(&e);
        let section = s.devices["r1"].section("lldp").unwrap();
        if read {
            assert!(
                matches!(section.status, SectionStatus::Fresh),
                "{answer}: {section:?}"
            );
        } else {
            assert!(
                matches!(&section.status, SectionStatus::Missing { error } if error.contains("lldp")),
                "{answer}: {section:?}"
            );
            let (_, notes) = rsim_ingest::estate::inputs(e.c.store(), &s).unwrap();
            assert!(notes.iter().any(|n| n.starts_with("r1/lldp: missing section: ") && n[6..].contains("lldp")), "{notes:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn another_writer_removing_a_device_invalidates_the_collectors_base() {
    let mut e = env(vec![vyos("r1")], Limits::default());
    e.c.run_cycle().await.unwrap();
    let writer = Store::open(e.dir.path(), keys()).unwrap();
    let mut cycle = writer.begin(T0 + 1000).unwrap();
    cycle.remove("r1");
    let removed = cycle.prepare().unwrap().unwrap().publish().unwrap();
    assert!(removed.devices.is_empty());
    tokio::time::advance(MINUTE).await;
    let report = e.c.run_cycle().await.unwrap();
    assert!(report.snapshot.is_some(), "{report:?}");
    assert!(
        report
            .changed
            .iter()
            .any(|(id, sections)| id == "r1" && sections.contains(&Class::Configuration)),
        "{report:?}"
    );
    let restored = latest(&e);
    assert_eq!(restored.manifest.parent, Some(removed.manifest.cycle));
    assert!(restored.devices["r1"].section("config").is_some());
}

#[tokio::test(start_paused = true)]
async fn a_delayed_collector_retries_against_the_new_bgp_parent() {
    use tokio::sync::Barrier;
    struct Paused {
        source: VyosSource,
        fetched: Barrier,
        resume: Barrier,
    }
    impl Source for Paused {
        fn vendor(&self) -> Vendor {
            Vendor::Vyos
        }
        fn sections(&self, device: &Device) -> Vec<SectionSpec> {
            self.source.sections(device)
        }
        fn fetch<'a>(
            &'a self,
            device: &'a Device,
            timeouts: Timeouts,
        ) -> BoxFuture<'a, Vec<RawSection>> {
            Box::pin(async move {
                let read = self.source.fetch(device, timeouts).await;
                self.fetched.wait().await;
                self.resume.wait().await;
                read
            })
        }
    }

    let d = vyos("r1");
    let mut e = env(vec![d.clone()], Limits::default());
    e.c.run_cycle().await.unwrap();
    let before = latest(&e);
    let blob = |s: &Snapshot| {
        s.devices["r1"]
            .section("bgp_sessions")
            .unwrap()
            .blob
            .unwrap()
    };
    let second = Arc::new(FakeTransport::new(Duration::from_millis(5)));
    load(&second, &d);
    let session = String::from_utf8(fixture("vyos/bgp_sessions.json")).unwrap();
    set(
        &second,
        &d,
        "bgp_sessions",
        session.replace("Established", "Idle").into_bytes(),
    );
    let mut other = Collector::new(
        Store::open(e.dir.path(), keys()).unwrap(),
        Box::new(vec![d.clone()]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(VyosSource::new(second)));
    // A changed config requires publication even if the old session blob
    // would otherwise be omitted as unchanged.
    let cfg = String::from_utf8(fixture("vyos/config.json")).unwrap();
    set(
        &e.t,
        &d,
        "config",
        cfg.replace("HOST", "r1-new").into_bytes(),
    );
    let paused = Arc::new(Paused {
        source: VyosSource::new(e.t.clone()),
        fetched: Barrier::new(2),
        resume: Barrier::new(2),
    });
    e.c = e.c.with_source(paused.clone());
    tokio::time::advance(MINUTE).await;
    let publish = async {
        paused.fetched.wait().await;
        assert_eq!(other.store().latest().unwrap().unwrap(), before);
        other.run_cycle().await.unwrap();
        let winner = other.store().latest().unwrap().unwrap();
        assert_ne!(blob(&before), blob(&winner));
        paused.resume.wait().await;
        winner
    };
    let (stale, winner) = tokio::join!(e.c.run_cycle(), publish);
    assert!(
        matches!(
            stale,
            Err(CollectError::Store(rsim_store::StoreError::Conflict(_)))
        ),
        "{stale:?}"
    );
    assert_eq!(latest(&e), winner);
    e.c = e.c.with_source(Arc::new(VyosSource::new(e.t.clone())));
    tokio::time::advance(MINUTE).await;
    let retry = e.c.run_cycle().await.unwrap();
    assert!(retry.failed.is_empty());
    let restored = latest(&e);
    assert_eq!(restored.manifest.parent, Some(winner.manifest.cycle));
    assert_eq!(blob(&restored), blob(&before));
    assert_ne!(
        restored.devices["r1"].section("config").unwrap().blob,
        before.devices["r1"].section("config").unwrap().blob
    );
    tokio::time::advance(MINUTE).await;
    assert_eq!(e.c.run_cycle().await.unwrap().snapshot, None);
}

fn data_collector(
    folder: &std::path::Path,
    t: &Arc<FakeTransport>,
    devices: Vec<Device>,
) -> Collector {
    let keys = rsim_test_support::fixture_store::keys(folder);
    Collector::new(
        Store::open(folder.join("store"), keys).unwrap(),
        Box::new(devices),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(VyosSource::new(t.clone())))
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_retained_blob_stops_publication_of_a_shared_table() {
    use rsim_cli::{commands, tables};
    use rsim_ingest::collected;

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let folder = data.to_str().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let d = vyos("r1");
    load(&t, &d);
    let mut c = data_collector(&data, &t, vec![d.clone()]);
    assert_eq!(c.run_cycle().await.unwrap().snapshot, Some(0));
    let first = c.store().snapshot(0).unwrap();
    let old = first.devices["r1"].section("routes_ipv6").unwrap();
    let hash = old.blob.unwrap();
    let before = collected::read(c.store(), &first, "r1").unwrap().routes;
    assert_eq!(before.len(), 4);
    assert!(
        before
            .iter()
            .any(|r| r.prefix.text() == "0.0.0.0/0" && r.metric == Some(0))
    );

    t.reply(
        &d.id,
        &command(&d, "routes_ipv6"),
        Err(TransportError::Timeout),
    );
    let v4 = String::from_utf8(fixture("vyos/routes_ipv4.json")).unwrap();
    set(
        &t,
        &d,
        "routes_ipv4",
        v4.replacen("\"metric\":0", "\"metric\":5", 1).into_bytes(),
    );
    tokio::time::advance(MINUTE).await;
    let path = c.store().dir().join("blobs").join(hash.to_string());
    let saved = dir.path().join("held");
    std::fs::rename(&path, &saved).unwrap();
    let result = c.run_cycle().await;
    std::fs::rename(saved, path).unwrap();
    assert!(
        matches!(
            result,
            Err(CollectError::Store(rsim_store::StoreError::NotFound(_)))
        ),
        "{result:?}"
    );
    let reader = commands::open_store(folder).unwrap();
    assert_eq!(reader.head().unwrap(), Some(0));
    let unchanged = reader.latest().unwrap().unwrap();
    assert_eq!(
        collected::read(&reader, &unchanged, "r1").unwrap().routes,
        before
    );

    assert_eq!(c.run_cycle().await.unwrap().snapshot, Some(1));
    let second = reader.snapshot(1).unwrap();
    let kept = second.devices["r1"].section("routes_ipv6").unwrap();
    assert_eq!(
        (kept.blob, kept.collected_at),
        (Some(hash), old.collected_at)
    );
    assert!(matches!(&kept.status, SectionStatus::Old { error } if error == "timeout"));
    // The store retains the old IPv6 row and its source. Only fresh rows
    // supply routes to the twin.
    let batches = reader.read_table(&second, &rsim_store::ROUTES).unwrap();
    let batch = &batches[0].1;
    assert_eq!(batch.num_rows(), 4);
    let column = |name| batch.column_by_name(name).unwrap().as_any();
    let prefixes = column("prefix").downcast_ref::<StringArray>().unwrap();
    let blobs = column("blob").downcast_ref::<StringArray>().unwrap();
    let indices = column("index").downcast_ref::<UInt64Array>().unwrap();
    let i = (0..4)
        .find(|&i| prefixes.value(i) == "2001:db8:1::/64")
        .unwrap();
    assert_eq!(blobs.value(i), hash.to_string());
    assert_eq!(indices.value(i), 0);
    let v4 = collected::read(&reader, &second, "r1").unwrap().routes;
    assert_eq!(v4.len(), 3);
    assert!(v4.iter().all(|r| !r.prefix.text().contains(':')));
    let twin = commands::load_store(folder).unwrap();
    let frame = tables::frame(&twin, tables::def("routes").unwrap()).unwrap();
    // The operator's current routes follow the twin. The raw store above
    // still has the fourth row for historical inspection.
    assert_eq!(frame.len(), v4.len());
    assert!(
        (0..frame.len())
            .any(|i| frame.value(i, 2) == "0.0.0.0/0" && frame.integer(i, 6) == Some(5))
    );
    assert!((0..frame.len()).all(|i| frame.value(i, 2) != "2001:db8:1::/64"));

    set(&t, &d, "routes_ipv6", br#"{"default":{}}"#.to_vec());
    tokio::time::advance(MINUTE).await;
    assert_eq!(c.run_cycle().await.unwrap().snapshot, Some(2));
    let empty = reader.snapshot(2).unwrap();
    assert_eq!(collected::read(&reader, &empty, "r1").unwrap().routes, v4);
}

#[cfg(feature = "pve")]
#[tokio::test(start_paused = true)]
async fn a_vendor_change_ends_inheritance_of_sections_and_tables() {
    use rsim_cli::{commands, tables};
    use rsim_ingest::collected;

    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let (cluster, source) = super::pve::cluster(&t);
    let id = cluster.id.as_str();
    let router = vyos(id);
    load(&t, &router);
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let mut c = data_collector(&data, &t, vec![router.clone()]);
    assert_eq!(c.run_cycle().await.unwrap().snapshot, Some(0));

    let independent_dir = tempfile::tempdir().unwrap();
    let independent = independent_dir.path().join("data");
    // Source spans include keyed blob names. Compare the same input under the same keys.
    let original_keys = data.with_added_extension("snapshot-keys");
    let control_keys = independent.with_added_extension("snapshot-keys");
    std::fs::create_dir(&control_keys).unwrap();
    for file in ["envelope.cms", "private.key"] {
        std::fs::copy(original_keys.join(file), control_keys.join(file)).unwrap();
    }
    let mut fresh =
        data_collector(&independent, &t, vec![cluster.clone()]).with_source(source.clone());
    assert_eq!(fresh.run_cycle().await.unwrap().snapshot, Some(0));
    c.reconfigure(
        Box::new(InventoryList {
            devices: vec![cluster.clone()],
            version: Some(5),
        }),
        vec![source.clone()],
        Default::default(),
    );
    let report = c.run_cycle().await.unwrap();
    assert_eq!(report.snapshot, Some(1));
    assert_eq!(report.collected, [id]);
    let second = c.store().snapshot(1).unwrap();
    assert_eq!(second.manifest.inventory_version, Some(5));
    let expected = fresh.store().snapshot(0).unwrap();
    assert_eq!(second.devices[id].tables, expected.devices[id].tables);
    assert!(second.devices[id].tables.is_empty());

    let folder = data.to_str().unwrap();
    let reader = commands::open_store(folder).unwrap();
    let original = reader.snapshot(0).unwrap();
    let rows = collected::read(&reader, &original, id).unwrap();
    assert!(rows.routes.iter().any(|r| r.prefix.text() == "0.0.0.0/0"));
    assert!(!rows.addresses.is_empty());
    let rows = collected::read(&reader, &second, id).unwrap();
    assert!(rows.routes.is_empty() && rows.addresses.is_empty());
    let actual = commands::load_store(folder).unwrap();
    let control = commands::load_store(independent.to_str().unwrap()).unwrap();
    for name in ["routes", "interfaces", "guests"] {
        let def = tables::def(name).unwrap();
        let a = tables::frame(&actual, def).unwrap();
        let b = tables::frame(&control, def).unwrap();
        assert_eq!(a.len(), b.len());
        assert_eq!(a.is_empty(), name != "guests");
        for row in 0..a.len() {
            for col in 0..def.columns.len() {
                assert_eq!(a.value(row, col), b.value(row, col));
            }
        }
    }

    t.reply(
        id,
        &format!("{}/version", rsim_collect::pve::BASE),
        Err(TransportError::Timeout),
    );
    tokio::time::advance(MINUTE).await;
    assert_eq!(c.run_cycle().await.unwrap().snapshot, Some(2));
    let latest = reader.snapshot(2).unwrap();
    let prior = second.devices[id].section("version").unwrap();
    let kept = latest.devices[id].section("version").unwrap();
    assert_eq!(kept.blob, prior.blob);
    assert!(matches!(kept.status, SectionStatus::Old { .. }));
    assert!(latest.devices[id].tables.is_empty());

    t.clear(id);
    c.reconfigure(
        Box::new(vec![router]),
        vec![Arc::new(VyosSource::new(t.clone()))],
        Default::default(),
    );
    assert_eq!(c.run_cycle().await.unwrap().snapshot, Some(3));
    let failed = reader.snapshot(3).unwrap();
    let m = &failed.devices[id];
    assert_eq!(m.management_address, None);
    assert!(m.sections.iter().all(|s| s.blob.is_none()));
    assert!(matches!(
        m.section("version").unwrap().status,
        SectionStatus::Missing { .. }
    ));
    assert_eq!(c.store().prune(u64::MAX).unwrap().checkpoint, Some(3));
    assert_eq!(&reader.snapshot(3).unwrap().devices[id], m);
}

#[tokio::test(start_paused = true)]
async fn a_manual_replacement_has_no_rows_before_its_first_collection() {
    let mut e = env(vec![vyos("edge-a")], Limits::default());
    assert_eq!(e.c.run_cycle().await.unwrap().snapshot, Some(0));
    let replacement = site("edge-a");
    load(&e.t, &replacement);
    e.c.reconfigure(
        Box::new(vec![replacement]),
        vec![Arc::new(UnifiSource::new(e.t.clone()))],
        Default::default(),
    );
    e.c.set_manual(["edge-a".to_string()].into());
    let now = e.c.now_ms();
    assert_eq!(e.c.next_wake(now), now);
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.due, 0);
    assert_eq!(r.removed, ["edge-a"]);
    assert!(latest(&e).devices.is_empty());
    e.c.request(["edge-a".to_string()]);
    e.c.run_cycle().await.unwrap();
    assert_eq!(latest(&e).devices["edge-a"].vendor, "unifi");
}

#[tokio::test(start_paused = true)]
async fn an_old_links_section_makes_the_traffic_of_its_interfaces_unknown() {
    use rsim_core::{Header, PROTO_TCP, VerdictKind};
    use rsim_engine::{Executor, Query};
    use rsim_ingest::collected::Freshness;
    let d = vyos("r1");
    let mut e = env(vec![d.clone()], Limits::default());
    let present = fixture("vyos/links.json");
    for failed in [false, true, false] {
        e.t.reply(
            &d.id,
            &command(&d, "links"),
            if failed {
                Err(TransportError::Timeout)
            } else {
                Ok(present.clone())
            },
        );
        tokio::time::advance(MINUTE).await;
        e.c.run_cycle().await.unwrap();
        let snap = latest(&e);
        let collected = rsim_ingest::collected::read(e.c.store(), &snap, "r1").unwrap();
        assert_eq!(
            collected.sections["links"].state,
            if failed {
                Freshness::Stale
            } else {
                Freshness::Fresh
            }
        );
        assert_eq!(collected.links.is_empty(), failed);
        assert_eq!(
            collected
                .unread_of("links")
                .any(|r| r.interface.as_deref() == Some("eth0")),
            failed
        );
        let estate = rsim_ingest::estate::build(e.c.store(), &snap).unwrap();
        let twin = estate.builder.build().unwrap();
        let h = Header::request(
            "192.0.2.2".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            PROTO_TCP,
        )
        .with_src_port(40000)
        .with_dst_port(443);
        let a = Executor::new(&twin)
            .run(
                &Query::path(&twin, &h)
                    .with_ingress("r1", "eth0")
                    .without_reply(),
            )
            .unwrap();
        assert_eq!(a.branch_count(), if failed { 1 } else { 3 }, "{h:?}");
        for b in a.branches() {
            assert_eq!(
                b.verdict.kind(),
                if failed {
                    VerdictKind::Unknown
                } else {
                    VerdictKind::Deliver
                },
                "{:?}",
                b.steps
            );
            if !failed {
                assert!(
                    matches!(b.verdict,rsim_core::Verdict::Deliver(rsim_core::Destination::Device(d)) if d.as_str()=="r1")
                );
            }
            if failed {
                assert!(
                    b.steps
                        .iter()
                        .any(|s| s.reason.code == rsim_core::ReasonCode::UnhandledStanza
                            && s.reason
                                .detail
                                .contains("eth0: collected links row not read")),
                    "{:?}",
                    b.steps
                );
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_dynamic_default_uses_only_the_current_route_table_of_its_family() {
    use rsim_core::{Header, PROTO_TCP, ReasonCode};
    use rsim_engine::{Executor, Query};
    use serde_json::json;
    for (access, v6) in [
        ("dhcp", false),
        ("dhcpv6", true),
        ("pppoe", false),
        ("pppoe", true),
    ] {
        let d = vyos("r1");
        let mut e = env(vec![d.clone()], Limits::default());
        let mut interfaces =
            json!({"ethernet":{"eth0":{"address":["192.0.2.1/24","2001:db8:1::1/64"]},"eth1":{}}});
        let wan = if access == "pppoe" {
            interfaces["pppoe"] =
                json!({"pppoe0":{"source-interface":"eth1","ipv6":{"address":{"autoconf":{}}}}});
            "pppoe0"
        } else {
            interfaces["ethernet"]["eth1"]["address"] = json!([access]);
            "eth1"
        };
        set(
            &e.t,
            &d,
            "config",
            json!({"interfaces":interfaces,"system":{"host-name":"r1"}})
                .to_string()
                .into_bytes(),
        );
        set(&e.t, &d, "addresses", b"[]".to_vec());
        set(&e.t, &d, "lldp", br#"{"lldp":[{}]}"#.to_vec());
        let (family, other, prefix) = if v6 {
            ("routes_ipv6", "routes_ipv4", "::/0")
        } else {
            ("routes_ipv4", "routes_ipv6", "0.0.0.0/0")
        };
        set(&e.t, &d, other, br#"{"default":{}}"#.to_vec());
        let next = if access == "pppoe" {
            json!({"interfaceName":wan,"directlyConnected":true,"active":true})
        } else {
            json!({"interfaceName":wan,"ip":if v6 {"fe80::a"}else{"198.51.100.254"},"active":true})
        };
        let full = json!({"default":{(prefix):[{"prefix":prefix,"protocol":"kernel","vrfName":"default","selected":true,"distance":0,"metric":0,"nexthops":[next]}]}});
        for (i, expected) in [
            ReasonCode::NotCollected,
            ReasonCode::Routed,
            ReasonCode::NotCollected,
            ReasonCode::NoRoute,
        ]
        .into_iter()
        .enumerate()
        {
            match i {
                1 => set(&e.t, &d, family, full.to_string().into_bytes()),
                3 => set(&e.t, &d, family, br#"{"default":{}}"#.to_vec()),
                _ => {
                    e.t.reply(&d.id, &command(&d, family), Err(TransportError::Timeout))
                }
            }
            tokio::time::advance(MINUTE).await;
            let report = e.c.run_cycle().await.unwrap();
            assert!(
                report.extract_errors.is_empty(),
                "{:?}",
                report.extract_errors
            );
            let snap = latest(&e);
            let device = &snap.devices["r1"];
            let state = &device.section(family).unwrap().status;
            assert_eq!(device.section(other).unwrap().status, SectionStatus::Fresh);
            match i {
                0 => assert!(matches!(state, SectionStatus::Missing { .. })),
                2 => assert!(matches!(state, SectionStatus::Old { .. })),
                _ => assert_eq!(state, &SectionStatus::Fresh),
            }
            let t = rsim_ingest::estate::build(e.c.store(), &snap)
                .unwrap()
                .builder
                .build()
                .unwrap();
            for (ipv6, src, dst) in [
                (false, "192.0.2.10", "203.0.113.9"),
                (true, "2001:db8:1::10", "2001:db8:2::9"),
            ] {
                let h = Header::request(src.parse().unwrap(), dst.parse().unwrap(), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let a = Executor::new(&t)
                    .run(
                        &Query::path(&t, &h)
                            .with_ingress("r1", "eth0")
                            .without_reply(),
                    )
                    .unwrap();
                assert_eq!(a.branch_count(), 3, "{h:?}");
                for branch in a.branches() {
                    let step = branch
                        .steps
                        .iter()
                        .find(|s| s.function.as_str() == "r1/route")
                        .unwrap_or_else(|| {
                            panic!("{access} {family} {i} {dst} {:?}", branch.steps)
                        });
                    assert_eq!(
                        step.reason.code,
                        if v6 == ipv6 {
                            expected
                        } else {
                            ReasonCode::NoRoute
                        },
                        "{access} {family} {i} {dst} {:?}",
                        step.reason
                    );
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn fresh_empty_lldp_refutes_both_directions_but_missing_and_old_are_no_reply() {
    use rsim_core::{Header, PROTO_TCP, ReasonCode, VerdictKind};
    use rsim_engine::{Executor, Query};
    use serde_json::json;
    let mut e = env(vec![vyos("r1"), vyos("r2")], Limits::default());
    let lldp = |peer: u8| {
        json!({"lldp":[{"interface":[{
        "name":"eth1","via":"LLDP","chassis":[{"id":[{"type":"mac","value":format!("00:00:5e:00:53:{peer}1")}],"name":[{"value":format!("r{peer}")}]}],
        "port":[{"id":[{"type":"ifname","value":"eth1"}],"descr":[{"value":"eth1"}]}]
    }]}]}).to_string().into_bytes()
    };
    for n in [1u8, 2] {
        let d = vyos(&format!("r{n}"));
        let peer = 3 - n;
        let observe =
            |key: &str, row: serde_json::Value| set(&e.t, &d, key, row.to_string().into_bytes());
        observe(
            "config",
            json!({
                "system":{"host-name":d.id},"service":{"lldp":{"interface":{"all":{}}}},
                "interfaces":{"ethernet":{"eth0":{"address":[format!("192.0.2.{n}/32")]},"eth1":{"address":[format!("198.51.100.{n}/30")]}}}
            }),
        );
        observe(
            "links",
            json!([
                {"ifindex":1,"ifname":"eth0","flags":["UP","LOWER_UP"],"operstate":"UP","mtu":1500,"address":format!("00:00:5e:00:53:{n}0")},
                {"ifindex":2,"ifname":"eth1","flags":["UP","LOWER_UP"],"operstate":"UP","mtu":1500,"address":format!("00:00:5e:00:53:{n}1")}
            ]),
        );
        observe("addresses", json!([]));
        observe(
            "routes_ipv4",
            json!({"default":{"198.51.100.0/30":[{"prefix":"198.51.100.0/30","protocol":"connected","selected":true,"distance":0,"metric":0,"nexthops":[{"directlyConnected":true,"interfaceName":"eth1","active":true}]}]}}),
        );
        observe("routes_ipv6", json!({"default":{}}));
        observe(
            "neighbours",
            json!([{"dst":format!("198.51.100.{peer}"),"dev":"eth1","lladdr":format!("00:00:5e:00:53:{peer}1"),"state":["REACHABLE"]}]),
        );
        set(&e.t, &d, "lldp", lldp(peer));
    }
    let far = vyos("r2");
    for i in 0..5 {
        match i {
            0 | 2 => {
                e.t.reply("r2", &command(&far, "lldp"), Err(TransportError::Timeout))
            }
            3 => set(&e.t, &far, "lldp", br#"{"lldp":[{}]}"#.to_vec()),
            _ => set(&e.t, &far, "lldp", lldp(1)),
        }
        tokio::time::advance(MINUTE).await;
        e.c.run_cycle().await.unwrap();
        let snap = latest(&e);
        let status = &snap.devices["r2"].section("lldp").unwrap().status;
        match i {
            0 => assert!(matches!(status, SectionStatus::Missing { .. })),
            2 => assert!(matches!(status, SectionStatus::Old { .. })),
            _ => assert_eq!(status, &SectionStatus::Fresh),
        }
        let state = rsim_ingest::estate::build(e.c.store(), &snap).unwrap();
        for n in ["r1", "r2"] {
            assert_eq!(
                state.links.contains_key(&(n.into(), "eth1".into())),
                i != 3,
                "cycle {i} {:?}",
                state.notes
            );
        }
        let t = state.builder.build().unwrap();
        for n in [1u8, 2] {
            let peer = 3 - n;
            let h = Header::request(
                format!("192.0.2.{n}").parse().unwrap(),
                format!("198.51.100.{peer}").parse().unwrap(),
                PROTO_TCP,
            )
            .with_src_port(40000)
            .with_dst_port(443);
            let q = Query::path(&t, &h)
                .with_ingress(format!("r{n}"), "eth0")
                .without_reply();
            let a = Executor::new(&t).run(&q).unwrap();
            assert_eq!(a.branch_count(), 3, "{h:?}");
            for b in a.branches() {
                assert_eq!(
                    b.verdict.kind(),
                    if i == 3 {
                        VerdictKind::Unknown
                    } else {
                        VerdictKind::Deliver
                    },
                    "{i} r{n} {:?}",
                    b.steps
                );
                if i != 3 {
                    assert!(
                        matches!(b.verdict,rsim_core::Verdict::Deliver(rsim_core::Destination::Device(d)) if d.as_str()==format!("r{peer}"))
                    );
                }
                if i == 3 {
                    assert_eq!(b.steps.last().unwrap().reason.code, ReasonCode::NoLink);
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn unifi_error_envelopes_keep_the_inventory_until_a_valid_empty_read() {
    let d = site("site-a");
    let mut e = env(vec![d.clone()], Limits::default());
    e.c.run_cycle().await.unwrap();
    let entry = |e: &Env| {
        latest(e).devices["site-a"]
            .section("devices")
            .unwrap()
            .clone()
    };
    let first = entry(&e);
    assert!(first.blob.is_some());
    for bad in [
        r#"{"error":"unavailable"}"#,
        r#"{"meta":{"rc":"error"},"data":[]}"#,
        r#"{"data":{}}"#,
        r#"[null]"#,
    ] {
        set(&e.t, &d, "devices", bad.as_bytes().to_vec());
        e.c.request([d.id.clone()]);
        e.c.run_cycle().await.unwrap();
        let old = entry(&e);
        assert!(matches!(old.status, SectionStatus::Old { .. }));
        assert_eq!(
            (old.blob, old.collected_at),
            (first.blob, first.collected_at)
        );
    }
    for valid in [r#"{"meta":{"rc":"ok"},"data":[]}"#, "[]"] {
        set(&e.t, &d, "devices", valid.as_bytes().to_vec());
        e.c.request([d.id.clone()]);
        e.c.run_cycle().await.unwrap();
        let empty = entry(&e);
        assert_eq!(empty.status, SectionStatus::Fresh);
        assert_eq!(
            e.c.store().read_blob(&empty.blob.unwrap()).unwrap(),
            valid.as_bytes()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn unifi_replacement_does_not_inherit_the_old_sites_clients_even_on_read_failure() {
    let a = site("console");
    let other = site("unaffected");
    let mut e = env(vec![a.clone(), other.clone()], Limits::default());
    e.c.run_cycle().await.unwrap();
    let original = latest(&e);
    let clients = rows(&e, table("clients").unwrap(), &a.id);
    assert!(!clients.is_empty());
    let old = &original.devices[&a.id];
    assert_eq!(old.console_site.as_deref(), Some("default"));
    // A pre-selector manifest can still prove its scope from the stored
    // request paths. Rebuild the table on the first typed capture.
    let mut legacy = old.clone();
    legacy.console_site = None;
    let source = UnifiSource::new(e.t.clone());
    let mut capture = Capture {
        device: a.clone(),
        collected_at: T0 + 1000,
        sections: source.fetch(&a, MINUTE.into()).await,
    };
    let read = |hash: &rsim_store::Hash| e.c.store().read_blob(hash).ok();
    let migrated = classify(&keys(), &capture, Some(&legacy), false, &read);
    assert_eq!(migrated.sections, old.sections);
    assert_eq!(migrated.tables["clients"][0].1.len(), clients.len());
    capture.device.site = Some("different".into());
    for r in &mut capture.sections {
        r.result = Err(TransportError::Timeout);
    }
    let scoped = classify(&keys(), &capture, Some(&legacy), false, &read);
    assert!(scoped.sections.iter().all(|s| s.blob.is_none()));

    let mut replacement = a.clone();
    replacement.site = Some("branch".into());
    for mut d in [replacement, a.clone()] {
        if d.site == a.site {
            d.address = "192.0.2.6".into();
        }
        let broken = Arc::new(FakeTransport::new(Duration::ZERO));
        broken.reply_else(TransportError::Timeout);
        e.c.reconfigure(
            Box::new(vec![d.clone(), other.clone()]),
            vec![Arc::new(UnifiSource::new(broken))],
            Default::default(),
        );
        let lost = e.c.run_cycle().await.unwrap();
        assert_eq!(lost.failed, std::slice::from_ref(&a.id));
        let failed = latest(&e);
        let m = &failed.devices[&a.id];
        assert_eq!(m.console_site, d.site);
        assert!(m.management_address.is_none());
        assert!(m.sections.iter().all(|s| s.blob.is_none()));
        assert!(rows(&e, table("clients").unwrap(), &a.id).is_empty());
        assert_eq!(failed.devices[&other.id], original.devices[&other.id]);

        e.c.reconfigure(
            Box::new(vec![a.clone(), other.clone()]),
            vec![Arc::new(UnifiSource::new(e.t.clone()))],
            Default::default(),
        );
        assert_eq!(
            e.c.run_cycle().await.unwrap().collected,
            std::slice::from_ref(&a.id)
        );
        assert_eq!(rows(&e, table("clients").unwrap(), &a.id), clients);
        assert_eq!(
            e.c.store().snapshot(original.manifest.cycle).unwrap(),
            original
        );
    }
}
