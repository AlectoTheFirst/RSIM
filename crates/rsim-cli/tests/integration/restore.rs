//! A cold restore of an encrypted store after a prune with a pinned reader.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use rsim_cli::{args, commands, tables};
use rsim_store::{Store, restore_store, verify_store};
use rsim_test_support::fixture_store;
use serde_json::{Value, json};

const MARKER: &str = "FAKEVYOSPASSWORD";

#[allow(clippy::disallowed_methods)]
fn backup(source: &Path, target: &Path, key_files: &[Vec<u8>]) {
    fs::create_dir(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        assert!(!name.to_string_lossy().contains(MARKER));
        let copy = target.join(name);
        if entry.file_type().unwrap().is_dir() {
            backup(&entry.path(), &copy, key_files);
        } else {
            fs::copy(entry.path(), &copy).unwrap();
            let bytes = fs::read(copy).unwrap();
            assert!(!bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()));
            for key in key_files {
                assert!(!bytes.windows(key.len()).any(|w| w == key.as_slice()));
            }
        }
    }
}

fn evidence(twin: &commands::Loaded) -> Value {
    let source = twin.source.as_ref().unwrap();
    let config = source.snapshot.devices["r1"]
        .section("config")
        .unwrap()
        .blob
        .unwrap();
    let raw = source.store.read_blob(&config).unwrap();
    assert!(raw.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()));

    let query = json!({
        "topology": "store",
        "source.ip": "192.0.2.70",
        "destination.ip": "192.0.2.50",
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 8123
    });
    let input = args::query(query.as_object().unwrap(), &[]).unwrap();
    let mut spans = BTreeSet::new();
    for function in twin.functions() {
        function.each_span(&mut |span| {
            spans.insert((span.file.to_string(), span.first_line, span.last_line));
        });
    }
    assert!(
        spans
            .iter()
            .any(|(file, _, _)| file.starts_with("r1/config@"))
    );
    let rows = |name| {
        tables::show("store", twin, name, &Default::default())
            .unwrap()
            .rows
    };
    json!({
        "cycle": source.snapshot.manifest.cycle,
        "path": commands::path(&input, twin).unwrap(),
        "spans": spans,
        "routes": rows("routes"),
        "mac": rows("mac")
    })
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_cold_restore_preserves_queries_spans_and_rows_of_each_retained_cycle() {
    let (root, data) = fixture_store::temporary();
    let writer = || Store::open(data.join("store"), fixture_store::keys(&data)).unwrap();
    {
        let store = writer();
        let mut cycle = store.begin(fixture_store::TIME + 1000).unwrap();
        cycle.write_unchanged();
        let same = cycle.prepare().unwrap().unwrap().publish().unwrap();
        assert!(same.manifest.devices.is_empty());
    }
    let latest = || commands::load(&format!("store:{}", data.display())).unwrap();
    let pinned = latest();
    fixture_store::write_l2(&data);
    let changed = evidence(&latest());
    assert_eq!(writer().prune(u64::MAX).unwrap().snapshots, 1);
    let unchanged = evidence(&pinned);
    drop(pinned);
    assert_eq!(unchanged["cycle"], 1);
    assert_eq!(changed["cycle"], 2);
    assert_eq!(unchanged["routes"].as_array().unwrap().len(), 4);
    assert_eq!(unchanged["mac"], json!([]));
    assert_eq!(changed["mac"].as_array().unwrap().len(), 2);

    let archive = root.path().join("backup");
    let keys = data.with_added_extension("snapshot-keys");
    let key_files = ["envelope.cms", "private.key"].map(|name| fs::read(keys.join(name)).unwrap());
    backup(&data, &archive, &key_files);

    let restored = root.path().join("restored");
    let recovery = restored.with_added_extension("snapshot-keys");
    fs::create_dir(&recovery).unwrap();
    fs::copy(keys.join("envelope.cms"), recovery.join("envelope.cms")).unwrap();
    assert!(restore_store(&archive, &restored).is_err());
    assert!(!restored.exists());
    fs::copy(keys.join("private.key"), recovery.join("private.key")).unwrap();
    let table = archive.join("store/tables/routes/00000000000000000000.parquet");
    let sealed = fs::read(&table).unwrap();
    fs::write(&table, &sealed[..sealed.len() - 1]).unwrap();
    assert!(restore_store(&archive, &restored).is_err());
    assert!(!restored.exists());
    fs::write(&table, sealed).unwrap();
    restore_store(&archive, &restored).unwrap();
    verify_store(&restored).unwrap();

    let folder = restored.to_str().unwrap();
    for (cycle, expected) in [(Some(1), unchanged), (None, changed)] {
        let twin = commands::load_store_at(folder, cycle, &[]).unwrap();
        assert_eq!(evidence(&twin), expected);
    }
}
