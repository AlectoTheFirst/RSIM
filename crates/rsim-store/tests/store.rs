//! The snapshot store: content addressing, the cycle that writes nothing,
//! the load of a table across parents and a checkpoint, the removal of a
//! device, a stopped cycle, the keys and the determinism of the logical bytes.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use agrafe_crypto::Key;
use agrafe_crypto::streaming::{Layout, decrypt, encrypt};
use arrow_array::{Array, StringArray, UInt64Array};
use rsim_store::*;

/// `N` random bytes from the operating system.
fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

/// The encryption key of the tests, made one time in each test process.
fn encryption_key() -> [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    *KEY.get_or_init(random)
}

/// The hash key of the tests, made one time in each test process.
fn hash_key() -> [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    *KEY.get_or_init(random)
}

fn keys() -> Keys {
    Keys::new(hash_key(), encryption_key())
}

const SEGMENT_SIZE: usize = 64 * 1024;

fn aad(path: &str) -> Vec<u8> {
    let (kind, name) = match path.split_once('/') {
        Some(("snapshots", name)) => ("snapshot", name),
        Some(("devices", name)) => ("device", name),
        Some(("tables", name)) => ("table", name),
        Some(("blobs", name)) => ("blob", name),
        None if path == "HEAD" => ("head", path),
        _ => panic!("unexpected snapshot file {path}"),
    };
    serde_json::to_vec(&("rsim-snapshot-v1", SEGMENT_SIZE, 1u32, kind, name)).unwrap()
}

fn plaintext(path: &str, bytes: &[u8]) -> Vec<u8> {
    decrypt(
        &Key::from_bytes(encryption_key()),
        &aad(path),
        Layout::new(SEGMENT_SIZE).unwrap(),
        bytes,
    )
    .unwrap()
}

fn write_encrypted(dir: &Path, path: &str, bytes: &[u8]) {
    let sealed = encrypt(
        &Key::from_bytes(encryption_key()),
        &aad(path),
        Layout::new(SEGMENT_SIZE).unwrap(),
        bytes,
    )
    .unwrap();
    fs::write(dir.join(path), sealed).unwrap();
}

fn snapshot_text(dir: &Path, cycle: u64) -> String {
    let path = format!("snapshots/{cycle:020}");
    String::from_utf8(plaintext(&path, &fs::read(dir.join(&path)).unwrap())).unwrap()
}

fn files(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p.strip_prefix(dir).unwrap().display().to_string());
            }
        }
    }
    out.sort();
    out
}

fn contents(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    files(dir)
        .into_iter()
        .map(|name| {
            let bytes = fs::read(dir.join(&name)).unwrap();
            (name, bytes)
        })
        .collect()
}

fn speed_cells(batch: &arrow_array::RecordBatch) -> Vec<(&str, &str, u64)> {
    let strings = |name| {
        batch
            .column_by_name(name)
            .unwrap()
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap()
    };
    let device = strings("device");
    let interface = strings("interface");
    let mbps = batch
        .column_by_name("mbps")
        .unwrap()
        .as_any()
        .downcast_ref::<UInt64Array>()
        .unwrap();
    assert_eq!(mbps.null_count(), 0);
    (0..batch.num_rows())
        .map(|i| (device.value(i), interface.value(i), mbps.value(i)))
        .collect()
}
fn section(name: &str, blob: Hash, class: Class) -> SectionEntry {
    SectionEntry {
        name: name.into(),
        command: format!("show {name}"),
        class,
        format: Format::Json,
        change_hash: Some(blob),
        blob: Some(blob),
        status: SectionStatus::Fresh,
        collected_at: Some(1),
    }
}

fn speed_row(iface: &str, mbps: u64) -> Row {
    vec![
        Cell::Str(iface.into()),
        Cell::U64(mbps),
        Cell::Str("full".into()),
    ]
}

/// The update of a device with one config section and its link speeds.
fn update(
    store: &Store,
    device: &str,
    config: &str,
    speeds: Option<&[(&str, u64)]>,
) -> DeviceUpdate {
    let cfg = store.put_blob(config.as_bytes()).unwrap();
    let mut sections = vec![section("config", cfg, Class::Configuration)];
    let mut tables = BTreeMap::new();
    if let Some(s) = speeds {
        let text: String = s.iter().map(|(i, m)| format!("{i} {m}\n")).collect();
        let b = store.put_blob(text.as_bytes()).unwrap();
        sections.push(section("speeds", b, Class::Observation));
        let rows = s.iter().map(|(i, m)| speed_row(i, *m)).collect();
        tables.insert("link_speeds".to_string(), vec![(b, rows)]);
    }
    DeviceUpdate {
        device: device.into(),
        vendor: "vyos".into(),
        collected_at: 1,
        sections,
        tables,
        management_address: None,
        ssh_host_key: None,
        other_names: Vec::new(),
        ha: HaSetting::None,
    }
}

/// Commits the updates as a snapshot of the second `second`.
fn commit(store: &Store, second: u64, updates: Vec<DeviceUpdate>) -> Option<Snapshot> {
    let mut c = store.begin(second * 1000).unwrap();
    for u in updates {
        c.add(u).unwrap();
    }
    c.prepare().unwrap().map(|p| p.publish().unwrap())
}

/// The link speeds of each device at a snapshot.
fn speeds(store: &Store, s: &Snapshot) -> Vec<(String, Vec<String>)> {
    store
        .read_table(s, &LINK_SPEEDS)
        .unwrap()
        .into_iter()
        .map(|(d, b)| {
            let iface = b
                .column_by_name("interface")
                .unwrap()
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap()
                .clone();
            let dev = b.column_by_name("device").unwrap();
            assert_eq!(dev.len(), b.num_rows());
            (
                d,
                (0..iface.len())
                    .map(|i| iface.value(i).to_string())
                    .collect(),
            )
        })
        .collect()
}

#[test]
fn equal_bytes_are_stored_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let a = store.put_blob(b"same").unwrap();
    let path = dir.path().join("blobs").join(a.to_string());
    let first = fs::read(&path).unwrap();
    let b = store.put_blob(b"same").unwrap();
    assert_eq!(fs::read(path).unwrap(), first);
    assert_eq!(a, b);
    assert_eq!(files(&dir.path().join("blobs")).len(), 1);
    assert_eq!(store.read_blob(&a).unwrap(), b"same");
}

#[test]
fn bgp_request_mode_alone_changes_the_device_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let device = update(&store, "r1", "{}", None);
    let legacy = commit(&store, 1, vec![device.clone()]).unwrap();
    let previous = &legacy.devices["r1"];
    assert_eq!(previous.capture_bgp, None);
    assert!(
        serde_json::to_value(previous)
            .unwrap()
            .get("capture_bgp")
            .is_none()
    );
    for (time, mode) in [
        (2000, CaptureBgp::Off),
        (3000, CaptureBgp::Sessions),
        (4000, CaptureBgp::All),
    ] {
        let mut cycle = store.begin(time).unwrap();
        cycle.add_with_bgp(device.clone(), Some(mode)).unwrap();
        let snapshot = cycle.prepare().unwrap().unwrap().publish().unwrap();
        let read = store.snapshot(snapshot.manifest.cycle).unwrap();
        assert_eq!(read.devices["r1"].capture_bgp, Some(mode));
        assert_eq!(read.devices["r1"].sections, previous.sections);
    }
    let mut same = store.begin(5000).unwrap();
    same.add_with_bgp(device, Some(CaptureBgp::All)).unwrap();
    assert!(same.prepare().unwrap().is_none());
    assert_eq!(store.snapshot(legacy.manifest.cycle).unwrap(), legacy);
}

#[test]
fn api_site_and_server_own_their_tables_and_old_manifests_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let mut device = update(&store, "console", "{}", Some(&[("eth0", 1000)]));
    device.vendor = "unifi".into();
    device.management_address = Some("192.0.2.10".into());
    let old = commit(&store, 1, vec![device.clone()]).unwrap();
    let before = serde_json::to_vec_pretty(&old.devices["console"]).unwrap();
    assert!(
        !std::str::from_utf8(&before)
            .unwrap()
            .contains("console_site")
    );
    let legacy: DeviceManifest = serde_json::from_slice(&before).unwrap();
    assert!(legacy.console_site.is_none());
    assert_eq!(serde_json::to_vec_pretty(&legacy).unwrap(), before);
    let add = |time, site: &str, update: DeviceUpdate| {
        let mut cycle = store.begin(time).unwrap();
        cycle
            .add_capture_batches(update, None, Some(site.to_string()), || Ok(None))
            .unwrap();
        cycle.prepare().unwrap().map(|p| p.publish().unwrap())
    };
    let a = add(2000, "a", device.clone()).unwrap();
    assert_eq!(a.devices["console"].console_site.as_deref(), Some("a"));
    assert_eq!(speeds(&store, &a).len(), 1);
    let mut unchanged = device.clone();
    unchanged.tables.clear();
    assert!(add(3000, "a", unchanged.clone()).is_none());
    let b = add(4000, "b", unchanged.clone()).unwrap();
    assert!(speeds(&store, &b).is_empty());
    assert!(add(5000, "b", unchanged.clone()).is_none());
    let c = add(6000, "c", unchanged.clone()).unwrap();
    assert_eq!(c.devices["console"].console_site.as_deref(), Some("c"));
    assert_eq!(c.devices["console"].sections, b.devices["console"].sections);
    let restored = add(7000, "a", device).unwrap();
    assert_eq!(speeds(&store, &restored), speeds(&store, &a));
    unchanged.management_address = Some("192.0.2.11".into());
    let other_server = add(8000, "a", unchanged).unwrap();
    assert!(speeds(&store, &other_server).is_empty());
    assert_eq!(store.snapshot(old.manifest.cycle).unwrap(), old);
    assert_eq!(store.snapshot(a.manifest.cycle).unwrap(), a);
}

#[test]
fn a_cycle_with_no_change_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let first = commit(
        &store,
        10,
        vec![update(&store, "r1", "a", Some(&[("eth0", 1000)]))],
    )
    .unwrap();
    assert!(first.manifest.checkpoint);
    let before = files(dir.path());
    let original = contents(dir.path());
    // The same sections at a later time, with no new table rows.
    let mut same = update(&store, "r1", "a", None);
    same.sections = first.devices["r1"].sections.clone();
    same.collected_at = 99;
    assert!(commit(&store, 20, vec![same]).is_none());
    assert_eq!(contents(dir.path()), original);
    assert_eq!(files(dir.path()), before);
    assert_eq!(store.head().unwrap(), Some(0));
}

#[test]
fn the_snapshot_manifest_has_the_schema_version_of_each_table() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let s = commit(&store, 10, vec![update(&store, "r1", "a", None)]).unwrap();
    let want: BTreeMap<String, u32> = TABLES
        .iter()
        .map(|t| (t.name.to_string(), t.version))
        .collect();
    let fixed: BTreeMap<String, u32> = [
        ("addresses", 1),
        ("clients", 1),
        ("link_speeds", 1),
        ("links", 2),
        ("mac_table", 1),
        ("neighbours", 1),
        ("routes", 3),
        ("velocloud_bgp_session", 1),
        ("velocloud_edge_state", 1),
        ("velocloud_link_state", 1),
        ("velocloud_route", 1),
    ]
    .into_iter()
    .map(|(name, v)| (name.to_owned(), v))
    .collect();
    assert_eq!(s.manifest.schemas, fixed);
    assert_eq!(s.manifest.schemas, want);
    let r = &store.snapshot(0).unwrap();
    assert_eq!(r, &s);
}

#[test]
fn a_table_loads_across_parents_and_checkpoints() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    commit(
        &store,
        0,
        vec![
            update(&store, "r1", "a", Some(&[("eth0", 1000)])),
            update(&store, "r2", "b", Some(&[("eth0", 100), ("eth1", 100)])),
        ],
    );
    // Cycle 1 changes only the config of r1. Its rows stay in cycle 0.
    let s1 = commit(&store, 1, vec![update(&store, "r1", "a2", None)]).unwrap();
    assert!(!s1.manifest.checkpoint);
    assert_eq!(s1.manifest.devices.len(), 1);
    // Cycle 2 changes the rows of r2.
    let s2 = commit(
        &store,
        2,
        vec![update(&store, "r2", "b", Some(&[("eth9", 10)]))],
    )
    .unwrap();
    assert_eq!(s2.devices["r1"].tables["link_speeds"].cycle, 0);
    assert_eq!(s2.devices["r2"].tables["link_speeds"].cycle, 2);
    let check = |snapshot: &Snapshot, expected: &[(&str, &str, u64)]| {
        let rows = store.read_table(snapshot, &LINK_SPEEDS).unwrap();
        assert_eq!(
            rows.iter()
                .flat_map(|(_, b)| speed_cells(b))
                .collect::<Vec<_>>(),
            expected
        );
    };
    check(
        &s1,
        &[
            ("r1", "eth0", 1000),
            ("r2", "eth0", 100),
            ("r2", "eth1", 100),
        ],
    );
    let after = [("r1", "eth0", 1000), ("r2", "eth9", 10)];
    check(&s2, &after);
    let at = |c| speeds(&store, &store.snapshot(c).unwrap());
    let r1 = ("r1".to_string(), vec!["eth0".to_string()]);
    assert_eq!(
        at(1),
        vec![
            r1.clone(),
            ("r2".into(), vec!["eth0".into(), "eth1".into()])
        ]
    );
    assert_eq!(at(2), vec![r1.clone(), ("r2".into(), vec!["eth9".into()])]);

    // Up to the next checkpoint, each cycle changes the config of r1.
    for c in 3..=CHECKPOINT_INTERVAL + 1 {
        let s = commit(
            &store,
            c,
            vec![update(&store, "r1", &format!("a{c}"), None)],
        )
        .unwrap();
        assert_eq!(s.manifest.cycle, c);
        assert_eq!(s.manifest.checkpoint, c == CHECKPOINT_INTERVAL);
    }
    let cp = store.snapshot(CHECKPOINT_INTERVAL).unwrap();
    assert_eq!(cp.manifest.devices.len(), 2);
    check(&cp, &after);
    // The checkpoint stops the walk: the snapshot after it loads with the
    // older snapshot manifests removed.
    for c in 0..CHECKPOINT_INTERVAL {
        fs::remove_file(dir.path().join("snapshots").join(format!("{c:020}"))).unwrap();
    }
    let last = store.latest().unwrap().unwrap();
    check(&last, &after);
    assert_eq!(
        speeds(&store, &last),
        vec![r1, ("r2".into(), vec!["eth9".into()])]
    );
}

#[test]
fn a_cycle_that_stops_before_head_is_not_visible() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let s0 = commit(
        &store,
        0,
        vec![update(&store, "r1", "a", Some(&[("eth0", 1)]))],
    )
    .unwrap();
    let mut c = store.begin(1000).unwrap();
    assert_eq!(c.number(), 1);
    c.add(update(&store, "r1", "b", Some(&[("eth0", 2)])))
        .unwrap();
    let stopped = c.prepare().unwrap().unwrap();
    drop(stopped);
    assert_eq!(store.head().unwrap(), Some(0));
    assert_eq!(store.latest().unwrap().unwrap(), s0);
    let orphan = files(dir.path());
    // The next cycle takes a number that the stopped cycle did not use and
    // changes none of its files.
    let s = commit(
        &store,
        2,
        vec![update(&store, "r1", "c", Some(&[("eth0", 3)]))],
    )
    .unwrap();
    assert_eq!(s.manifest.cycle, 2);
    assert_eq!(s.manifest.parent, Some(0));
    let after = files(dir.path());
    assert!(orphan.iter().all(|f| f == "HEAD" || after.contains(f)));
    assert_eq!(speeds(&store, &s)[0].1, vec!["eth0".to_string()]);
}

#[test]
fn other_keys_do_not_read_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let s = commit(&store, 0, vec![update(&store, "r1", "secret config", None)]).unwrap();
    let blob = s.devices["r1"].sections[0].blob.unwrap();
    let raw = fs::read(dir.path().join("blobs").join(blob.to_string())).unwrap();
    assert!(!raw.windows(6).any(|w| w == b"secret"));
    let wrong = Keys::new(hash_key(), random());
    assert!(matches!(
        Store::open(dir.path(), wrong.clone()),
        Err(StoreError::Integrity(_))
    ));
    let other_wrap = Store::open_read(dir.path(), wrong).unwrap();
    assert!(matches!(
        other_wrap.read_blob(&blob),
        Err(StoreError::Integrity(_))
    ));
    let wrong = Keys::new(random(), encryption_key());
    assert!(matches!(
        Store::open(dir.path(), wrong.clone()),
        Err(StoreError::Integrity(_))
    ));
    let other_hash = Store::open_read(dir.path(), wrong).unwrap();
    assert!(matches!(other_hash.latest(), Err(StoreError::Integrity(_))));
}

#[test]
fn a_missing_head_never_reinitializes_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let head = dir.path().join("HEAD");
    assert_eq!(store.head().unwrap(), None);
    let empty = fs::read(&head).unwrap();
    assert_eq!(
        plaintext("HEAD", &empty),
        serde_json::to_vec(&(None::<u64>, keys().hash(b"HEAD"))).unwrap()
    );
    commit(&store, 0, vec![update(&store, "r1", "config", None)]).unwrap();
    fs::remove_file(&head).unwrap();
    assert!(matches!(store.latest(), Err(StoreError::Integrity(_))));
    drop(store);
    assert!(matches!(
        Store::open(dir.path(), keys()),
        Err(StoreError::Integrity(_))
    ));
    assert!(!head.exists());
}

#[test]
fn the_store_rejects_plaintext_in_each_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let marker = "synthetic-router-secret";
    let snapshot = commit(
        &store,
        0,
        vec![update(&store, marker, marker, Some(&[(marker, 1)]))],
    )
    .unwrap();
    let blob = snapshot.devices[marker].sections[0].blob.unwrap();
    for path in files(dir.path()) {
        assert!(!path.contains(marker));
        let file = dir.path().join(&path);
        let sealed = fs::read(&file).unwrap();
        assert!(!sealed.windows(marker.len()).any(|w| w == marker.as_bytes()));
        if matches!(path.as_str(), "LOCK" | "PUBLISH") {
            continue;
        }
        let plain = plaintext(&path, &sealed);
        fs::write(&file, plain).unwrap();
        if let Some(name) = path.strip_prefix("blobs/") {
            let hash = name.parse().unwrap();
            assert!(store.read_blob(&hash).is_err());
        } else if path.starts_with("tables/") {
            assert!(store.read_table(&snapshot, &LINK_SPEEDS).is_err());
        } else {
            assert!(store.latest().is_err(), "{path}");
        }
        fs::write(file, sealed).unwrap();
    }
    assert_eq!(store.read_blob(&blob).unwrap(), marker.as_bytes());
    assert_eq!(store.latest().unwrap().unwrap(), snapshot);
    fs::write(dir.path().join("HEAD"), b"0\n").unwrap();
    assert!(store.head().is_err());
}

#[test]
fn the_same_input_gives_the_same_names_and_logical_bytes_with_fresh_ciphertext() {
    let make = || {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), keys()).unwrap();
        commit(
            &store,
            5,
            vec![
                update(&store, "r2", "b", Some(&[("eth1", 10), ("eth0", 20)])),
                update(&store, "r1", "a", Some(&[("eth0", 1000)])),
            ],
        );
        let mut out = BTreeMap::new();
        for f in files(dir.path()) {
            out.insert(f.clone(), fs::read(dir.path().join(&f)).unwrap());
        }
        out
    };
    let first = make();
    let second = make();
    assert!(first.keys().eq(second.keys()));
    for (path, bytes) in &first {
        let other = &second[path];
        if matches!(path.as_str(), "LOCK" | "PUBLISH") {
            assert_eq!(bytes, other);
        } else {
            assert_ne!(bytes, other, "{path}");
            assert_eq!(plaintext(path, bytes), plaintext(path, other), "{path}");
        }
    }
}

#[test]
fn a_second_writer_of_the_same_cycle_fails_and_publishes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let a = Store::open(dir.path(), keys()).unwrap();
    let b = Store::open(dir.path(), keys()).unwrap();
    commit(&a, 0, vec![update(&a, "r1", "a", Some(&[("eth0", 1)]))]).unwrap();
    // All 3 cycles take the number 1.
    let mut ca = a.begin(1000).unwrap();
    let mut cb = b.begin(1000).unwrap();
    let mut cc = b.begin(1000).unwrap();
    assert_eq!((ca.number(), cb.number(), cc.number()), (1, 1, 1));
    ca.add(update(&a, "r1", "b", Some(&[("eth0", 2)]))).unwrap();
    cb.add(update(&b, "r2", "x", Some(&[("eth9", 9)]))).unwrap();
    cc.add(update(&b, "r3", "y", None)).unwrap();
    let sa = ca.prepare().unwrap().unwrap().publish().unwrap();
    // The table file of the cycle exists.
    assert!(matches!(cb.prepare(), Err(StoreError::Conflict(_))));
    // The snapshot manifest of the cycle exists.
    assert!(matches!(cc.prepare(), Err(StoreError::Conflict(_))));
    assert_eq!(a.head().unwrap(), Some(1));
    let latest = a.latest().unwrap().unwrap();
    assert_eq!(latest, sa);
    assert_eq!(
        speeds(&a, &latest),
        vec![("r1".to_string(), vec!["eth0".to_string()])]
    );
}

fn commit_removing(
    store: &Store,
    second: u64,
    remove: &[&str],
    updates: Vec<DeviceUpdate>,
) -> Option<Snapshot> {
    let mut c = store.begin(second * 1000).unwrap();
    for d in remove {
        c.remove(d);
    }
    for u in updates {
        c.add(u).unwrap();
    }
    c.prepare().unwrap().map(|p| p.publish().unwrap())
}

fn names(s: &Snapshot) -> Vec<&str> {
    s.devices.keys().map(String::as_str).collect()
}

#[test]
fn a_removed_device_leaves_the_later_snapshots_and_the_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    commit(
        &store,
        0,
        vec![
            update(&store, "r1", "a", Some(&[("eth0", 1000)])),
            update(&store, "r2", "b", Some(&[("eth1", 100)])),
        ],
    );
    // A cycle with only a removal publishes a snapshot.
    let s1 = commit_removing(&store, 1, &["r2"], vec![]).unwrap();
    assert_eq!(s1.manifest.cycle, 1);
    assert!(s1.manifest.devices.is_empty());
    assert_eq!(s1.manifest.removed, ["r2".to_string()].into());
    assert_eq!(names(&s1), ["r1"]);
    assert_eq!(store.snapshot(1).unwrap(), s1);
    assert_eq!(names(&store.snapshot(0).unwrap()), ["r1", "r2"]);
    let r1 = ("r1".to_string(), vec!["eth0".to_string()]);
    assert_eq!(speeds(&store, &s1), vec![r1.clone()]);
    assert_eq!(
        speeds(&store, &store.snapshot(0).unwrap()),
        vec![r1.clone(), ("r2".into(), vec!["eth1".into()])]
    );

    // The removal of a device that the base does not have writes nothing.
    let before = files(dir.path());
    assert!(commit_removing(&store, 2, &["r2", "r9"], vec![]).is_none());
    assert_eq!(files(dir.path()), before);

    for c in 2..=CHECKPOINT_INTERVAL {
        let s = commit(
            &store,
            c,
            vec![update(&store, "r1", &format!("a{c}"), None)],
        )
        .unwrap();
        assert_eq!(names(&s), ["r1"]);
        assert!(s.manifest.removed.is_empty());
    }
    let cp = store.snapshot(CHECKPOINT_INTERVAL).unwrap();
    assert!(cp.manifest.checkpoint);
    assert_eq!(cp.manifest.devices.keys().collect::<Vec<_>>(), ["r1"]);
    for c in 0..CHECKPOINT_INTERVAL {
        fs::remove_file(dir.path().join("snapshots").join(format!("{c:020}"))).unwrap();
    }
    let last = store.latest().unwrap().unwrap();
    assert_eq!(names(&last), ["r1"]);
    assert_eq!(speeds(&store, &last), vec![r1]);
}

#[test]
fn a_removed_device_that_comes_back_has_only_its_new_state() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    commit(
        &store,
        0,
        vec![
            update(&store, "r1", "a", None),
            update(&store, "r2", "b", Some(&[("eth1", 100)])),
        ],
    );
    commit_removing(&store, 1, &["r2"], vec![]).unwrap();
    // The device comes back with the same config and no table rows.
    let s2 = commit(&store, 2, vec![update(&store, "r2", "b", None)]).unwrap();
    assert!(s2.manifest.removed.is_empty());
    assert_eq!(names(&s2), ["r1", "r2"]);
    assert!(s2.devices["r2"].tables.is_empty());
    assert!(speeds(&store, &s2).is_empty());
    assert_eq!(names(&store.snapshot(1).unwrap()), ["r1"]);
    assert_eq!(store.snapshot(2).unwrap(), s2);

    // A removal and an update of one device in one cycle: the last call
    // wins.
    let s3 = commit_removing(&store, 3, &["r2"], vec![update(&store, "r2", "b3", None)]).unwrap();
    assert!(s3.manifest.removed.is_empty());
    assert_eq!(names(&s3), ["r1", "r2"]);
    let mut c = store.begin(4000).unwrap();
    c.add(update(&store, "r2", "b4", None)).unwrap();
    c.remove("r2");
    let s4 = c.prepare().unwrap().unwrap().publish().unwrap();
    assert_eq!(s4.manifest.removed, ["r2".to_string()].into());
    assert!(s4.manifest.devices.is_empty());
    assert_eq!(names(&store.snapshot(4).unwrap()), ["r1"]);
}

#[test]
fn a_snapshot_manifest_without_removed_devices_reads() {
    crate::cases::check!(
        a_snapshot_manifest_without_removed_devices_reads_case,
        a_snapshot_records_the_inventory_version_and_an_older_manifest_has_none,
    );
}

fn a_snapshot_manifest_without_removed_devices_reads_case() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    commit(&store, 0, vec![update(&store, "r1", "a", None)]);
    let s1 = commit(&store, 1, vec![update(&store, "r1", "a1", None)]).unwrap();
    // A manifest with no removed device has no field `removed`.
    for c in 0..2u64 {
        let text = snapshot_text(dir.path(), c);
        assert!(!text.contains("removed"), "{text}");
    }
    assert_eq!(store.snapshot(1).unwrap(), s1);
    // A manifest with no field `removed` removes no device.
    let plain = r#"{"cycle":1,"time":1,"parent":0,"checkpoint":false,"schemas":{},"devices":{}}"#;
    let m: SnapshotManifest = serde_json::from_str(plain).unwrap();
    assert!(m.removed.is_empty());
}

fn a_snapshot_records_the_inventory_version_and_an_older_manifest_has_none() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    commit(&store, 0, vec![update(&store, "r1", "a", None)]);
    let mut c = store.begin(1000).unwrap();
    c.set_inventory_version(Some(7));
    c.add(update(&store, "r1", "a1", None)).unwrap();
    let s1 = c.prepare().unwrap().unwrap().publish().unwrap();
    assert_eq!(s1.manifest.inventory_version, Some(7));
    assert_eq!(
        store.snapshot(1).unwrap().manifest.inventory_version,
        Some(7)
    );
    let text = snapshot_text(dir.path(), 1);
    assert!(text.contains("\"inventory_version\": 7"), "{text}");
    // A cycle with no inventory database writes no field.
    let text = snapshot_text(dir.path(), 0);
    assert!(!text.contains("inventory_version"), "{text}");
    assert_eq!(store.snapshot(0).unwrap().manifest.inventory_version, None);
    let plain = r#"{"cycle":1,"time":1,"parent":0,"checkpoint":false,"schemas":{},"devices":{}}"#;
    let m: SnapshotManifest = serde_json::from_str(plain).unwrap();
    assert_eq!(m.inventory_version, None);
}

#[test]
fn a_device_manifest_records_the_management_address_and_an_older_manifest_has_none() {
    crate::cases::check!(
        a_device_manifest_records_the_management_address_and_an_older_manifest_has_none_case,
        a_device_manifest_records_the_ssh_host_key_and_an_older_manifest_has_none,
        a_device_manifest_records_the_other_names_and_an_older_manifest_has_none,
        a_device_manifest_records_the_ha_setting_and_an_older_manifest_has_none,
    );
}

fn a_device_manifest_records_the_management_address_and_an_older_manifest_has_none_case() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let with = |a: Option<&str>| {
        let mut u = update(&store, "r1", "a", None);
        u.management_address = a.map(str::to_string);
        u
    };
    let s0 = commit(&store, 0, vec![with(None)]).unwrap();
    assert_eq!(s0.devices["r1"].management_address, None);
    // A change of only the address writes a new manifest.
    let s1 = commit(&store, 1, vec![with(Some("192.0.2.1"))]).unwrap();
    assert_eq!(
        s1.devices["r1"].management_address.as_deref(),
        Some("192.0.2.1")
    );
    assert_eq!(
        store.snapshot(1).unwrap().devices["r1"].management_address,
        s1.devices["r1"].management_address
    );
    // The same address again writes nothing.
    assert!(commit(&store, 2, vec![with(Some("192.0.2.1"))]).is_none());
    // A manifest with no field `management_address` has none.
    let plain = r#"{"device":"r1","vendor":"vyos","collected_at":1,"sections":[],"tables":{}}"#;
    let m: DeviceManifest = serde_json::from_str(plain).unwrap();
    assert_eq!(m.management_address, None);
    assert!(
        !serde_json::to_string(&m)
            .unwrap()
            .contains("management_address")
    );
}

fn a_device_manifest_records_the_ssh_host_key_and_an_older_manifest_has_none() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let pin = HostKeyPin {
        address: "192.0.2.1".into(),
        port: 22,
        key_type: "ssh-ed25519".into(),
        fingerprint: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU".into(),
    };
    let with = |p: Option<&HostKeyPin>| {
        let mut u = update(&store, "r1", "a", None);
        u.ssh_host_key = p.cloned();
        u
    };
    let s0 = commit(&store, 0, vec![with(None)]).unwrap();
    assert_eq!(s0.devices["r1"].ssh_host_key, None);
    // A change of only the pin writes a new manifest.
    let s1 = commit(&store, 1, vec![with(Some(&pin))]).unwrap();
    assert_eq!(s1.devices["r1"].ssh_host_key.as_ref(), Some(&pin));
    assert_eq!(
        store.snapshot(1).unwrap().devices["r1"]
            .ssh_host_key
            .as_ref(),
        Some(&pin)
    );
    assert_eq!(store.snapshot(0).unwrap().devices["r1"].ssh_host_key, None);
    // The same pin again writes nothing.
    assert!(commit(&store, 2, vec![with(Some(&pin))]).is_none());
    // A manifest with no field `ssh_host_key` has none.
    let plain = r#"{"device":"r1","vendor":"vyos","collected_at":1,"sections":[],"tables":{}}"#;
    let m: DeviceManifest = serde_json::from_str(plain).unwrap();
    assert_eq!(m.ssh_host_key, None);
    assert!(!serde_json::to_string(&m).unwrap().contains("ssh_host_key"));
}

fn a_device_manifest_records_the_other_names_and_an_older_manifest_has_none() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let with = |names: &[&str]| {
        let mut u = update(&store, "r1", "a", None);
        u.other_names = names.iter().map(|n| n.to_string()).collect();
        u
    };
    let s0 = commit(&store, 0, vec![with(&[])]).unwrap();
    assert!(s0.devices["r1"].other_names.is_empty());
    // A change of only the other names writes a new manifest.
    let s1 = commit(&store, 1, vec![with(&["core-a", "core-a.example.net"])]).unwrap();
    assert_eq!(
        s1.devices["r1"].other_names,
        ["core-a", "core-a.example.net"]
    );
    assert_eq!(
        store.snapshot(1).unwrap().devices["r1"].other_names,
        ["core-a", "core-a.example.net"]
    );
    // The same names again write nothing.
    assert!(commit(&store, 2, vec![with(&["core-a", "core-a.example.net"])]).is_none());
    // A manifest with no field `other_names` has none.
    let plain = r#"{"device":"r1","vendor":"vyos","collected_at":1,"sections":[],"tables":{}}"#;
    let m: DeviceManifest = serde_json::from_str(plain).unwrap();
    assert!(m.other_names.is_empty());
    assert!(!serde_json::to_string(&m).unwrap().contains("other_names"));
}

fn a_device_manifest_records_the_ha_setting_and_an_older_manifest_has_none() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let with = |ha: HaSetting| {
        let mut u = update(&store, "r1", "a", None);
        u.ha = ha;
        u
    };
    let s0 = commit(&store, 0, vec![with(HaSetting::None)]).unwrap();
    assert_eq!(s0.devices["r1"].ha, HaSetting::None);
    // A change of only the HA setting writes a new manifest.
    let s1 = commit(&store, 1, vec![with(HaSetting::One)]).unwrap();
    assert_eq!(s1.devices["r1"].ha, HaSetting::One);
    assert_eq!(store.snapshot(1).unwrap().devices["r1"].ha, HaSetting::One);
    assert!(commit(&store, 2, vec![with(HaSetting::One)]).is_none());
    let m = &s1.devices["r1"];
    assert!(serde_json::to_string(m).unwrap().contains(r#""ha":"one""#));
    // A manifest with no field `ha` has the setting `none`.
    let plain = r#"{"device":"r1","vendor":"vyos","collected_at":1,"sections":[],"tables":{}}"#;
    let m: DeviceManifest = serde_json::from_str(plain).unwrap();
    assert_eq!(m.ha, HaSetting::None);
    assert!(!serde_json::to_string(&m).unwrap().contains(r#""ha""#));
}

#[test]
fn a_snapshot_whose_parent_is_not_older_is_an_integrity_error() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    commit(&store, 0, vec![update(&store, "r1", "a", None)]);
    commit(&store, 1, vec![update(&store, "r1", "a1", None)]).unwrap();
    commit(&store, 2, vec![update(&store, "r1", "a2", None)]).unwrap();
    let set_parent = |cycle: u64, parent: u64| {
        let mut m: serde_json::Value =
            serde_json::from_str(&snapshot_text(dir.path(), cycle)).unwrap();
        m["parent"] = parent.into();
        write_encrypted(
            dir.path(),
            &format!("snapshots/{cycle:020}"),
            &serde_json::to_vec(&m).unwrap(),
        );
    };
    // A manifest that names itself as its parent.
    set_parent(1, 1);
    assert!(matches!(store.snapshot(1), Err(StoreError::Integrity(_))));
    // Two manifests that name each other.
    set_parent(1, 2);
    assert!(matches!(store.snapshot(2), Err(StoreError::Integrity(_))));
    assert!(matches!(store.latest(), Err(StoreError::Integrity(_))));
}

#[test]
fn a_table_range_that_overflows_is_an_integrity_error() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let s0 = commit(
        &store,
        0,
        vec![update(&store, "r1", "a", Some(&[("eth0", 1000)]))],
    )
    .unwrap();
    // A device manifest whose row range does not fit in a u64.
    let mut d: serde_json::Value = serde_json::to_value(&s0.devices["r1"]).unwrap();
    d["tables"]["link_speeds"]["first_row"] = u64::MAX.into();
    replace_manifest(dir.path(), &d);
    let s = store.snapshot(0).unwrap();
    assert!(matches!(
        store.read_table(&s, &LINK_SPEEDS),
        Err(StoreError::Integrity(_))
    ));
}

#[test]
fn a_snapshot_in_the_second_of_the_newest_snapshot_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    commit(&store, 5, vec![update(&store, "r1", "a", None)]).unwrap();
    for time in [5_000, 5_999, 4_000] {
        assert!(
            matches!(store.begin(time), Err(StoreError::Invalid(_))),
            "{time}"
        );
    }
    assert_eq!(store.begin(6_000).unwrap().number(), 1);
}

#[test]
fn the_cycle_of_a_second_is_on_the_parents_of_the_newest_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    assert_eq!(store.cycle_at(1).unwrap(), None);
    commit(&store, 10, vec![update(&store, "r1", "a", None)]).unwrap();
    let mut skipped = store.begin(15_000).unwrap();
    skipped.add(update(&store, "r1", "orphan", None)).unwrap();
    assert_eq!(skipped.number(), 1);
    drop(skipped.prepare().unwrap().unwrap());
    assert_eq!(store.cycle_at(15).unwrap(), None);
    for (second, config) in [(20, "b"), (30, "c")] {
        commit(&store, second, vec![update(&store, "r1", config, None)]).unwrap();
    }
    assert_eq!(store.cycle_at(10).unwrap(), Some(0));
    assert_eq!(store.cycle_at(20).unwrap(), Some(2));
    assert_eq!(store.cycle_at(30).unwrap(), Some(3));
    assert_eq!(store.snapshot(2).unwrap().manifest.parent, Some(0));
    for second in [0, 15, 31] {
        assert_eq!(store.cycle_at(second).unwrap(), None, "{second}");
    }
    assert_eq!(store.head_manifest().unwrap().unwrap().time, 30_000);
}

/// A store of 6 snapshots at the seconds 0 to 5: r2 does not change after
/// cycle 0, and r1 changes its config in each cycle and its link speeds in
/// the cycles 1, 2 and 4.
fn six_cycles(store: &Store) {
    commit(
        store,
        0,
        vec![
            update(store, "r1", "a0", Some(&[("eth0", 1)])),
            update(store, "r2", "b", Some(&[("eth1", 1)])),
        ],
    )
    .unwrap();
    for c in 1..6u64 {
        let speeds = [("eth5", 5), ("eth6", 6), ("eth8", 8)];
        let s = match c {
            1 => Some(&speeds[..1]),
            2 => Some(&speeds[1..2]),
            4 => Some(&speeds[2..]),
            _ => None,
        };
        commit(store, c, vec![update(store, "r1", &format!("a{c}"), s)]).unwrap();
    }
}

type State = (Vec<String>, Vec<(String, Vec<String>)>);

/// The configs and the link speeds of the snapshot of each cycle.
fn states(store: &Store, cycles: &[u64]) -> Vec<State> {
    cycles
        .iter()
        .map(|c| {
            let s = store.snapshot(*c).unwrap();
            let configs = s
                .devices
                .values()
                .map(|m| {
                    let blob = store.read_blob(&m.sections[0].blob.unwrap()).unwrap();
                    String::from_utf8(blob).unwrap()
                })
                .collect();
            (configs, speeds(store, &s))
        })
        .collect()
}

/// The cycles of the snapshot manifests of a store.
fn snapshot_cycles(dir: &Path) -> Vec<u64> {
    files(&dir.join("snapshots"))
        .iter()
        .map(|n| n.parse().unwrap())
        .collect()
}

fn table_file(c: u64) -> String {
    format!("{c:020}.parquet")
}

#[test]
fn a_prune_keeps_the_newest_snapshots_and_makes_the_oldest_kept_a_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    six_cycles(&store);
    let before = states(&store, &[3, 4, 5]);
    let blob = |text: &str| keys().hash(text.as_bytes());

    let p = store.prune(3_000).unwrap();
    assert_eq!((p.snapshots, p.checkpoint), (3, Some(3)));
    assert_eq!(snapshot_cycles(dir.path()), [3, 4, 5]);
    let first = store.snapshot(3).unwrap().manifest;
    let checkpoint: SnapshotManifest = serde_json::from_str(&snapshot_text(dir.path(), 3)).unwrap();
    assert_eq!(checkpoint, first);
    assert!(first.checkpoint);
    assert_eq!(first.parent, None);
    assert_eq!(first.time, 3_000);
    assert_eq!(first.devices.keys().collect::<Vec<_>>(), ["r1", "r2"]);
    assert_eq!(states(&store, &[3, 4, 5]), before);
    assert_eq!(store.cycle_at(3).unwrap(), Some(3));
    assert_eq!(store.cycle_at(2).unwrap(), None);

    // The config of r2 of cycle 0 and its rows stay; the older configs of
    // r1 and the table file of cycle 1 go.
    assert!(store.read_blob(&blob("b")).is_ok());
    for gone in ["a0", "a1", "a2"] {
        assert!(
            matches!(store.read_blob(&blob(gone)), Err(StoreError::NotFound(_))),
            "{gone}"
        );
    }
    let tables = files(&dir.path().join("tables").join("link_speeds"));
    assert_eq!(tables, [table_file(0), table_file(2), table_file(4)]);
    // r2, and r1 of the cycles 3, 4 and 5.
    assert_eq!(files(&dir.path().join("devices")).len(), 4);

    // A second prune with the same cutoff changes nothing.
    let original = contents(dir.path());
    let after = files(dir.path());
    assert_eq!(store.prune(3_000).unwrap(), Pruned::default());
    assert_eq!(contents(dir.path()), original);
    assert_eq!(files(dir.path()), after);
}

#[test]
fn a_prune_keeps_a_blob_and_a_device_manifest_that_a_kept_snapshot_shares() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    commit(&store, 0, vec![update(&store, "r1", "a", None)]).unwrap();
    commit(&store, 1, vec![update(&store, "r1", "x", None)]).unwrap();
    // The device comes back to its first state: the same device manifest.
    let s2 = commit(&store, 2, vec![update(&store, "r1", "a", None)]).unwrap();
    let p = store.prune(1_500).unwrap();
    assert_eq!(p.snapshots, 2);
    assert_eq!(snapshot_cycles(dir.path()), [2]);
    assert_eq!(store.latest().unwrap().unwrap().devices, s2.devices);
    assert!(store.read_blob(&keys().hash(b"a")).is_ok());
    assert!(store.read_blob(&keys().hash(b"x")).is_err());
}

#[test]
fn a_prune_keeps_the_newest_snapshot_when_each_snapshot_is_old() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    six_cycles(&store);
    let before = states(&store, &[5]);
    let p = store.prune(u64::MAX).unwrap();
    assert_eq!((p.snapshots, p.checkpoint), (5, Some(5)));
    assert_eq!(snapshot_cycles(dir.path()), [5]);
    assert_eq!(store.head().unwrap(), Some(5));
    assert_eq!(states(&store, &[5]), before);
    // The next cycle builds on the kept snapshot.
    let s6 = commit(&store, 6, vec![update(&store, "r2", "b6", None)]).unwrap();
    assert_eq!(s6.manifest.parent, Some(5));
    assert_eq!(names(&store.latest().unwrap().unwrap()), ["r1", "r2"]);
}

#[test]
fn a_prune_of_a_store_with_no_old_snapshot_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    assert_eq!(store.prune(u64::MAX).unwrap(), Pruned::default());
    six_cycles(&store);
    let before = files(dir.path());
    assert_eq!(store.prune(0).unwrap(), Pruned::default());
    assert_eq!(files(dir.path()), before);
}

#[test]
fn a_prune_fails_and_deletes_nothing_while_another_writer_has_the_store_open() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    six_cycles(&store);
    let other = Store::open(dir.path(), keys()).unwrap();
    let blob = other.put_blob(b"not yet published").unwrap();
    let before = files(dir.path());
    assert!(matches!(store.prune(3_000), Err(StoreError::Conflict(_))));
    assert_eq!(files(dir.path()), before);
    let s6 = commit(&store, 6, vec![update(&store, "r2", "b6", None)]).unwrap();
    assert_eq!(s6.manifest.parent, Some(5));

    drop(other);
    // The failed prune keeps the shared lock of the store.
    let lock = fs::File::open(dir.path().join("LOCK")).unwrap();
    assert!(matches!(lock.try_lock(), Err(fs::TryLockError::WouldBlock)));
    let p = store.prune(3_000).unwrap();
    assert_eq!(p.snapshots, 3);
    assert!(matches!(
        store.read_blob(&blob),
        Err(StoreError::NotFound(_))
    ));
    // The prune takes the shared lock again.
    assert!(matches!(lock.try_lock(), Err(fs::TryLockError::WouldBlock)));
    drop(lock);
    let other = Store::open(dir.path(), keys()).unwrap();
    assert!(matches!(store.prune(5_000), Err(StoreError::Conflict(_))));
    drop(other);
    assert_eq!(store.prune(5_000).unwrap().snapshots, 2);
}

#[test]
fn readers_can_pin_but_cannot_write_or_prune() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    six_cycles(&store);
    let reader = Store::open_read(dir.path(), keys()).unwrap();
    let before = files(dir.path());
    let (pinned, snapshot) = reader.pinned_snapshot(None).unwrap().unwrap();
    for handle in [&reader, &pinned, &store.read_handle()] {
        assert_eq!(handle.latest().unwrap().unwrap(), snapshot);
        assert!(matches!(handle.begin(6_000), Err(StoreError::Invalid(_))));
        assert!(matches!(
            handle.put_blob(b"unpublished config"),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(handle.prune(3_000), Err(StoreError::Invalid(_))));
    }
    assert_eq!(files(dir.path()), before);
}

#[test]
fn a_prune_deletes_a_stopped_cycle_before_the_newest_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    commit(&store, 0, vec![update(&store, "r1", "a", None)]).unwrap();
    // Cycle 1 stops before HEAD.
    let mut c = store.begin(1_000).unwrap();
    c.add(update(&store, "r1", "stopped", Some(&[("eth0", 9)])))
        .unwrap();
    drop(c.prepare().unwrap().unwrap());
    commit(&store, 2, vec![update(&store, "r1", "b", None)]).unwrap();
    commit(&store, 3, vec![update(&store, "r1", "c", None)]).unwrap();
    // A cycle after HEAD that stops keeps its table file and its manifest.
    let mut c = store.begin(4_000).unwrap();
    c.add(update(&store, "r1", "later", Some(&[("eth0", 4)])))
        .unwrap();
    drop(c.prepare().unwrap().unwrap());
    assert_eq!(store.head().unwrap(), Some(3));

    let p = store.prune(2_000).unwrap();
    assert_eq!((p.snapshots, p.checkpoint), (2, Some(2)));
    assert_eq!(snapshot_cycles(dir.path()), [2, 3, 4]);
    assert!(store.read_blob(&keys().hash(b"stopped")).is_err());
    let tables = files(&dir.path().join("tables").join("link_speeds"));
    assert_eq!(tables, [table_file(4)]);
    assert_eq!(names(&store.latest().unwrap().unwrap()), ["r1"]);
}

/// Copies each file of `from` that `to` does not have and that `pick`
/// selects into `to`.
fn restore(from: &Path, to: &Path, pick: impl Fn(&str) -> bool) {
    for f in files(from) {
        let target = to.join(&f);
        if !target.exists() && pick(&f) {
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::copy(from.join(&f), target).unwrap();
        }
    }
}

#[test]
fn a_prune_that_stops_in_each_step_leaves_a_store_that_reads() {
    // Each state is the pruned store with a part of the deleted files put
    // back: the state of a prune that stops in that step.
    type Pick = fn(&str) -> bool;
    let steps: [(&str, Pick); 4] = [
        ("after the checkpoint", |_| true),
        ("in the deletion of the manifests", |f| {
            f.starts_with("snapshots/") && f.ends_with('2')
        }),
        ("before the sweep", |f| !f.starts_with("snapshots/")),
        ("in the sweep", |f| f.starts_with("blobs/")),
    ];
    for (step, pick) in steps {
        let full = tempfile::tempdir().unwrap();
        let store = Store::open(full.path(), keys()).unwrap();
        six_cycles(&store);
        let copy = tempfile::tempdir().unwrap();
        restore(full.path(), copy.path(), |_| true);
        let want = states(&store, &[4, 5]);
        store.prune(3_000).unwrap();

        let stopped = tempfile::tempdir().unwrap();
        restore(full.path(), stopped.path(), |_| true);
        restore(copy.path(), stopped.path(), pick);
        let partial = Store::open(stopped.path(), keys()).unwrap();
        assert_eq!(states(&partial, &[4, 5]), want, "{step}");
        assert!(partial.snapshot(3).unwrap().manifest.checkpoint, "{step}");
        // The next prune that deletes a snapshot ends with the files of a
        // store whose prunes do not stop.
        store.prune(4_000).unwrap();
        partial.prune(4_000).unwrap();
        assert_eq!(files(stopped.path()), files(full.path()), "{step}");
        assert_eq!(states(&partial, &[4, 5]), want, "{step}");
    }
}

/// The cells of the column `name` of a batch as text, `-` for null.
fn column_text(b: &arrow_array::RecordBatch, name: &str) -> Vec<String> {
    let c = b
        .column_by_name(name)
        .unwrap()
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap()
        .clone();
    (0..c.len())
        .map(|i| {
            if c.is_null(i) {
                "-".to_string()
            } else {
                c.value(i).to_string()
            }
        })
        .collect()
}

fn route_row(prefix: &str, interface: Option<&str>, kind: Option<&str>) -> Row {
    let text = |v: Option<&str>| v.map_or(Cell::Null, |v| Cell::Str(v.into()));
    vec![
        Cell::Str("default".into()),
        Cell::Str(prefix.into()),
        Cell::Str("static".into()),
        Cell::Bool(true),
        Cell::Null,
        Cell::Null,
        Cell::Null,
        text(interface),
        text(kind),
        Cell::Bool(true),
    ]
}

/// Writes the device manifest `d` and names it for `r1` in the snapshot
/// manifest of cycle 0.
fn replace_manifest(dir: &Path, d: &serde_json::Value) {
    let bytes = serde_json::to_vec(d).unwrap();
    let name = keys().hash(&bytes);
    write_encrypted(dir, &format!("devices/{name}"), &bytes);
    let mut m: serde_json::Value = serde_json::from_str(&snapshot_text(dir, 0)).unwrap();
    m["devices"]["r1"] = name.to_string().into();
    write_encrypted(
        dir,
        &format!("snapshots/{:020}", 0),
        &serde_json::to_vec(&m).unwrap(),
    );
}

#[test]
fn a_routes_file_of_version_1_or_2_reads_with_each_column_of_a_later_version_null() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let mut u = update(&store, "r1", "a", None);
    let b = store.put_blob(b"routes").unwrap();
    u.tables.insert(
        "routes".to_string(),
        vec![(
            b,
            vec![
                route_row("192.0.2.0/24", Some("eth0"), Some("forward")),
                route_row("198.51.100.0/24", None, Some("blackhole")),
            ],
        )],
    );
    let s0 = commit(&store, 0, vec![u]).unwrap();
    assert_eq!(s0.devices["r1"].tables["routes"].version, 3);
    let rows = store.read_table(&s0, &ROUTES).unwrap();
    assert_eq!(column_text(&rows[0].1, "kind"), ["forward", "blackhole"]);
    assert_eq!(rows[0].1.column_by_name("active").unwrap().null_count(), 0);
    let batch = rows[0].1.clone();

    // The same rows in a file of an older version.
    let mut d: serde_json::Value = serde_json::to_value(&s0.devices["r1"]).unwrap();
    let mut old_file = |version: u32| {
        let schema = ROUTES.arrow_schema_of_version(version).unwrap();
        let cols = schema
            .fields()
            .iter()
            .map(|f| batch.column_by_name(f.name()).unwrap().clone())
            .collect();
        let old = arrow_array::RecordBatch::try_new(schema.clone(), cols).unwrap();
        let mut buf = Vec::new();
        let mut w = parquet::arrow::ArrowWriter::try_new(&mut buf, schema, None).unwrap();
        w.write(&old).unwrap();
        w.close().unwrap();
        write_encrypted(
            dir.path(),
            &format!("tables/routes/{}", table_file(0)),
            &buf,
        );
        d["tables"]["routes"]["version"] = version.into();
        replace_manifest(dir.path(), &d);
        let s = store.snapshot(0).unwrap();
        assert_eq!(s.devices["r1"].tables["routes"].version, version);
        let rows = store.read_table(&s, &ROUTES).unwrap();
        assert_eq!(rows[0].1.schema(), ROUTES.arrow_schema());
        rows[0].1.clone()
    };

    // Version 2 has no column `active`.
    let v2 = old_file(2);
    assert_eq!(column_text(&v2, "kind"), ["forward", "blackhole"]);
    assert_eq!(v2.column_by_name("active").unwrap().null_count(), 2);

    // Version 1 has no column `kind` and no column `active`.
    let v1 = old_file(1);
    assert_eq!(column_text(&v1, "interface"), ["eth0", "-"]);
    assert_eq!(column_text(&v1, "kind"), ["-", "-"]);
    assert_eq!(v1.column_by_name("active").unwrap().null_count(), 2);

    // A version that the reader does not know is refused.
    d["tables"]["routes"]["version"] = 7.into();
    replace_manifest(dir.path(), &d);
    let s = store.snapshot(0).unwrap();
    assert!(matches!(
        store.read_table(&s, &ROUTES),
        Err(StoreError::SchemaVersion { found: 7, .. })
    ));
}

#[test]
fn a_prepared_cycle_cannot_replace_a_new_head_with_an_old_parent() {
    use std::sync::Barrier;
    let dir = tempfile::tempdir().unwrap();
    let a = Store::open(dir.path(), keys()).unwrap();
    let b = Store::open(dir.path(), keys()).unwrap();
    let original = commit(&a, 0, vec![update(&a, "r1", "old", None)]).unwrap();
    let prepared = Barrier::new(2);
    let published = Barrier::new(2);
    std::thread::scope(|scope| {
        let late = scope.spawn(|| {
            let mut cycle = a.begin(1000).unwrap();
            cycle.add(update(&a, "r2", "added", None)).unwrap();
            let pending = cycle.prepare().unwrap().unwrap();
            prepared.wait();
            published.wait();
            pending.publish()
        });
        prepared.wait();
        assert_eq!(b.latest().unwrap().unwrap(), original);
        let winner = commit(&b, 2, vec![update(&b, "r1", "new", None)]).unwrap();
        published.wait();
        assert!(matches!(late.join().unwrap(), Err(StoreError::Conflict(_))));
        assert_eq!(a.latest().unwrap().unwrap(), winner);
        let retry = commit(&a, 3, vec![update(&a, "r2", "added", None)]).unwrap();
        assert_eq!(retry.manifest.parent, Some(winner.manifest.cycle));
        assert_eq!(retry.devices["r1"], winner.devices["r1"]);
        assert_eq!(b.latest().unwrap().unwrap(), retry);
    });
}

#[test]
fn bgp_readers_keep_one_complete_cycle_across_competing_publications() {
    use std::sync::Barrier;

    let dir = tempfile::tempdir().unwrap();
    let open = || Store::open(dir.path(), keys()).unwrap();
    let writer = open();
    let other = open();
    let reader = open();
    let bgp = |store: &Store, name: &str, version: &str| {
        let mut u = update(store, name, version, None);
        for section_name in ["bgp_sessions", "bgp_routes"] {
            let text = format!("{name}/{section_name}/{version}");
            let blob = store.put_blob(text.as_bytes()).unwrap();
            u.sections
                .push(section(section_name, blob, Class::Observation));
        }
        u
    };
    let check = |snapshot: &Snapshot, version: &str| {
        for name in ["r1", "r2"] {
            let rows = &snapshot.devices[name].sections;
            let mut names: Vec<_> = rows.iter().map(|s| s.name.as_str()).collect();
            names.sort_unstable();
            assert_eq!(
                names,
                ["bgp_routes", "bgp_sessions", "config"],
                "{name} {version}"
            );
            assert_eq!(rows.len(), 3);
            for row in rows {
                let text = if row.name == "config" {
                    version.to_string()
                } else {
                    format!("{name}/{}/{version}", row.name)
                };
                assert_eq!(
                    reader.read_blob(&row.blob.unwrap()).unwrap(),
                    text.as_bytes()
                );
            }
        }
    };
    let pair =
        |store: &Store, version: &str| vec![bgp(store, "r1", version), bgp(store, "r2", version)];
    let old = commit(&writer, 0, pair(&writer, "old")).unwrap();
    // A prepared a change elsewhere, omitting both unchanged BGP devices.
    let mut a = writer.begin(2000).unwrap();
    a.add(update(&writer, "r3", "extra", None)).unwrap();
    let pending = a.prepare().unwrap().unwrap();
    let mut b = other.begin(1000).unwrap();
    for change in pair(&other, "new") {
        b.add(change).unwrap();
    }
    let fresh = b.prepare().unwrap().unwrap();
    let start = Barrier::new(2);
    let winner = std::thread::scope(|scope| {
        let publishing = scope.spawn(|| {
            start.wait();
            fresh.publish().unwrap()
        });
        let before = reader.latest().unwrap().unwrap();
        start.wait();
        let during = reader.latest().unwrap().unwrap();
        let winner = publishing.join().unwrap();
        assert_eq!(before, old);
        check(&before, "old");
        assert!(during == old || during == winner);
        check(&during, if during == old { "old" } else { "new" });
        winner
    });
    assert!(matches!(pending.publish(), Err(StoreError::Conflict(_))));
    assert_eq!(reader.latest().unwrap().unwrap(), winner);
    check(&winner, "new");
    let retry = commit(&writer, 3, vec![update(&writer, "r3", "extra", None)]).unwrap();
    assert_eq!(retry.manifest.parent, Some(winner.manifest.cycle));
    check(&retry, "new");
    check(&old, "old");
}

#[test]
fn a_reader_keeps_snapshot_evidence_across_checkpoint_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let writer = Store::open(dir.path(), keys()).unwrap();
    six_cycles(&writer);
    let read = Store::open_read(dir.path(), keys()).unwrap();
    let before = files(dir.path());
    let expected = states(&writer, &[1, 3, 5]);
    let (a, s1) = read.pinned_snapshot(Some(1)).unwrap().unwrap();
    let (b, s3) = read.pinned_snapshot(Some(3)).unwrap().unwrap();
    assert_eq!(files(dir.path()), before);
    assert_eq!(writer.prune(3_000).unwrap().checkpoint, Some(3));
    assert_eq!(snapshot_cycles(dir.path()), [1, 3, 4, 5]);
    assert!(matches!(
        read.pinned_snapshot(Some(2)),
        Err(StoreError::NotFound(_))
    ));
    assert_eq!(states(&writer, &[1, 3, 5]), expected);
    let (other, _) = read.pinned_snapshot(Some(3)).unwrap().unwrap();
    let child = a.read_handle();
    drop(a);

    writer.prune(u64::MAX).unwrap();
    assert_eq!(snapshot_cycles(dir.path()), [1, 3, 5]);
    assert_eq!(speeds(&child, &s1), expected[0].1);
    assert_eq!(speeds(&b, &s3), expected[1].1);
    assert_eq!(states(&writer, &[1, 3, 5]), expected);
    assert_eq!(writer.cycle_at(1).unwrap(), None);
    assert_eq!(writer.cycle_at(3).unwrap(), None);
    drop(child);
    drop(b);

    assert_eq!(writer.prune(u64::MAX).unwrap().snapshots, 1);
    assert_eq!(snapshot_cycles(dir.path()), [3, 5]);
    assert!(writer.read_blob(&keys().hash(b"a1")).is_err());
    assert_eq!(speeds(&other, &s3), expected[1].1);
    drop(other);

    assert_eq!(writer.prune(u64::MAX).unwrap().snapshots, 1);
    assert_eq!(snapshot_cycles(dir.path()), [5]);
    assert!(writer.read_blob(&keys().hash(b"a3")).is_err());
    assert_eq!(
        files(&dir.path().join("tables/link_speeds")),
        [table_file(0), table_file(4)]
    );
    assert_eq!(states(&writer, &[5]), expected[2..]);
}

#[test]
fn an_unsuccessful_load_releases_the_snapshot_lock() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    six_cycles(&store);
    let invalid = Store::open_read(dir.path(), Keys::new([1; 32], [2; 32])).unwrap();
    assert!(matches!(
        invalid.pinned_snapshot(None),
        Err(StoreError::Integrity(_))
    ));
    commit(&store, 6, vec![update(&store, "r1", "new", None)]).unwrap();
    store.prune(u64::MAX).unwrap();
    assert_eq!(snapshot_cycles(dir.path()), [6]);
    assert!(store.read_blob(&keys().hash(b"a5")).is_err());
}

#[test]
fn a_reader_keeps_head_while_the_next_cycle_is_prepared() {
    let dir = tempfile::tempdir().unwrap();
    let writer = Store::open(dir.path(), keys()).unwrap();
    let reader = Store::open_read(dir.path(), keys()).unwrap();
    assert!(reader.pinned_snapshot(None).unwrap().is_none());
    commit(&writer, 1, vec![update(&writer, "r1", "first", None)]).unwrap();
    let mut next = writer.begin(2_000).unwrap();
    next.add(update(&writer, "r1", "second", None)).unwrap();
    let prepared = next.prepare().unwrap().unwrap();
    assert!(matches!(
        reader.pinned_snapshot(Some(1)),
        Err(StoreError::NotFound(_))
    ));
    let (held, snapshot) = reader.pinned_snapshot(None).unwrap().unwrap();
    assert_eq!(snapshot.manifest.cycle, 0);
    prepared.publish().unwrap();
    writer.prune(u64::MAX).unwrap();
    assert_eq!(held.read_blob(&keys().hash(b"first")).unwrap(), b"first");
    drop(held);
    writer.prune(u64::MAX).unwrap();
    assert!(matches!(
        reader.pinned_snapshot(Some(0)),
        Err(StoreError::NotFound(_))
    ));
    assert_eq!(
        reader
            .pinned_snapshot(None)
            .unwrap()
            .unwrap()
            .1
            .manifest
            .cycle,
        1
    );
}

#[test]
fn an_inventory_site_change_survives_without_new_device_data() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    commit(&store, 0, vec![update(&store, "r1", "a", None)]);
    assert!(store.snapshot(0).unwrap().manifest.sites.is_empty());
    let mut c = store.begin(1000).unwrap();
    c.set_sites(std::collections::BTreeMap::from([(
        "r1".into(),
        "ktw-1".into(),
    )]));
    c.prepare().unwrap().unwrap().publish().unwrap();
    assert_eq!(store.snapshot(1).unwrap().manifest.sites["r1"], "ktw-1");
    let mut c = store.begin(2000).unwrap();
    c.set_sites(Default::default());
    c.prepare().unwrap().unwrap().publish().unwrap();
    assert!(store.snapshot(2).unwrap().manifest.sites.is_empty());
    assert_eq!(store.snapshot(1).unwrap().manifest.sites["r1"], "ktw-1");
}

#[test]
fn active_cycles_prevent_pruning_until_publication_or_abandonment() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    commit(&store, 1, vec![update(&store, "r1", "first", None)]).unwrap();
    let second = commit(&store, 2, vec![update(&store, "r1", "second", None)]).unwrap();
    let mut next = store.begin(3000).unwrap();
    next.add(update(&store, "r1", "third", Some(&[("eth0", 10)])))
        .unwrap();
    assert!(matches!(
        store.prune(u64::MAX),
        Err(StoreError::Conflict(_))
    ));
    let pending = next.prepare().unwrap().unwrap();
    assert!(matches!(
        store.prune(u64::MAX),
        Err(StoreError::Conflict(_))
    ));
    assert_eq!(store.latest().unwrap().unwrap(), second);
    let third = pending.publish().unwrap();
    drop(store.begin(4000).unwrap());
    store.prune(u64::MAX).unwrap();
    drop(store);
    let reopened = Store::open_read(dir.path(), keys()).unwrap();
    let checkpoint = reopened.latest().unwrap().unwrap();
    let mut expected = third.clone();
    expected.manifest.checkpoint = true;
    expected.manifest.parent = None;
    assert_eq!(checkpoint, expected);
    assert_eq!(
        reopened.read_blob(&keys().hash(b"third")).unwrap(),
        b"third"
    );
    assert_eq!(
        speeds(&reopened, &third),
        [("r1".to_string(), vec!["eth0".to_string()])]
    );
    let rows = reopened.read_table(&checkpoint, &LINK_SPEEDS).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(speed_cells(&rows[0].1), [("r1", "eth0", 10)]);
}

#[test]
fn an_unreferenced_blob_pruned_before_begin_cannot_reach_head() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    commit(&store, 1, vec![update(&store, "r1", "first", None)]).unwrap();
    commit(&store, 2, vec![update(&store, "r1", "second", None)]).unwrap();
    let orphan = update(&store, "r1", "orphan", None);
    store.prune(u64::MAX).unwrap();
    let before = store.latest().unwrap();
    let mut cycle = store.begin(3000).unwrap();
    let old_head = store.head().unwrap();
    let hash = keys().hash(b"orphan");
    cycle.add(orphan.clone()).unwrap();
    let result = cycle.prepare().unwrap().unwrap().publish();
    assert!(
        matches!(result,Err(StoreError::NotFound(ref missing)) if missing==&hash.to_string()),
        "{result:?}"
    );
    assert_eq!(store.latest().unwrap(), before);
    assert_eq!(store.head().unwrap(), old_head);
    assert_eq!(store.put_blob(b"orphan").unwrap(), hash);
    let next = commit(&store, 3, vec![orphan]).unwrap();
    assert_eq!(next.manifest.parent, old_head);
    assert_eq!(store.latest().unwrap(), Some(next));
    assert_eq!(store.read_blob(&hash).unwrap(), b"orphan");
}

#[test]
fn sparse_table_selection_orders_devices_across_cycles_and_drops_unused_rows() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    for i in (0..5).rev() {
        let mut updates = vec![update(
            &store,
            &format!("r{i}"),
            "cfg",
            Some(&[("eth0", 10 + i)]),
        )];
        let filler = vec![("eth1", 100); 4096];
        updates.push(update(&store, "bulk", "fill", Some(&filler)));
        commit(&store, 10 - i, updates).unwrap();
    }
    let snap = store.latest().unwrap().unwrap();
    let table = rsim_store::table("link_speeds").unwrap();
    let rows = store
        .read_table_of(&snap, table, |d| d.starts_with('r'))
        .unwrap();
    assert_eq!(
        rows.iter().map(|(d, _)| d.as_str()).collect::<Vec<_>>(),
        ["r0", "r1", "r2", "r3", "r4"]
    );
    for (i, (device, batch)) in rows.into_iter().enumerate() {
        assert_eq!(batch.num_rows(), 1);
        assert_eq!(
            speed_cells(&batch),
            [(device.as_str(), "eth0", 10 + i as u64)]
        );
        assert!(batch.get_array_memory_size() < 64 * 1024);
    }
}

#[test]
fn encrypted_spill_preserves_section_ordinals_and_replacement_across_restart() {
    use arrow_array::UInt64Array;
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    let names: Vec<_> = (0..10000)
        .map(|i| format!("eth{i}-{}", "a".repeat(900)))
        .collect();
    let values: Vec<_> = names.iter().map(|n| (n.as_str(), 1000)).collect();
    let mut cycle = store.begin(1000).unwrap();
    cycle.add(update(&store, "z", "{}", Some(&values))).unwrap();
    cycle
        .add(update(&store, "b", "old", Some(&[("old", 1)])))
        .unwrap();
    cycle
        .add(update(&store, "b", "new", Some(&[("eth2", 2)])))
        .unwrap();
    cycle.prepare().unwrap().unwrap().publish().unwrap();
    drop(store);
    let reopened = Store::open(dir.path(), keys()).unwrap();
    let snapshot = reopened.latest().unwrap().unwrap();
    let batches = reopened.read_table(&snapshot, &LINK_SPEEDS).unwrap();
    assert_eq!(batches.len(), 2);
    assert_eq!(batches[0].0, "b");
    assert_eq!(column_text(&batches[0].1, "interface"), ["eth2"]);
    assert_eq!(batches[1].0, "z");
    let rows = &batches[1].1;
    let indices = rows
        .column_by_name("index")
        .unwrap()
        .as_any()
        .downcast_ref::<UInt64Array>()
        .unwrap();
    let interface = rows
        .column_by_name("interface")
        .unwrap()
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    assert_eq!(rows.num_rows(), names.len());
    for (i, name) in names.iter().enumerate() {
        assert_eq!(indices.value(i), i as u64);
        assert_eq!(interface.value(i), name);
    }
}

#[test]
fn sparse_table_reads_reopen_and_report_a_missing_or_damaged_required_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), keys()).unwrap();
    commit(
        &store,
        0,
        vec![
            update(&store, "a", "cfg", Some(&[("a", 10)])),
            update(&store, "b", "cfg", Some(&[("b", 20); 4096])),
            update(&store, "c", "cfg", Some(&[("c", 30)])),
        ],
    )
    .unwrap();
    drop(store);
    let store = Store::open_read(dir.path(), keys()).unwrap();
    let snap = store.latest().unwrap().unwrap();
    let read = || store.read_table_of(&snap, &LINK_SPEEDS, |device| device != "b");
    let batches = read().unwrap();
    assert_eq!(batches.len(), 2);
    assert_eq!(column_text(&batches[0].1, "interface"), ["a"]);
    assert_eq!(column_text(&batches[1].1, "interface"), ["c"]);
    let path = dir.path().join("tables/link_speeds").join(table_file(0));
    let bytes = fs::read(&path).unwrap();
    let moved = path.with_extension("isolated");
    fs::rename(&path, &moved).unwrap();
    assert!(read().is_err());
    let mut broken = bytes.clone();
    *broken.last_mut().unwrap() ^= 1;
    fs::write(&path, broken).unwrap();
    assert!(read().is_err());
    fs::write(&path, bytes).unwrap();
    assert_eq!(read().unwrap(), batches);
}

#[path = "../../../tests/cases.rs"]
mod cases;
