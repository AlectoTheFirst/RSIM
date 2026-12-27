//! A synthetic v0.1.23 store with a retained checkpoint and an unchanged successor.

use std::fs;
use std::io::Write;
use std::path::Path;

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use parquet::arrow::ArrowWriter;
use serde_json::json;

use crate::segments::Context;
use crate::store::{cycle_name, table_name};
use crate::{
    Cell, Hash, Keys, LINK_SPEEDS, Store, StoreError, TABLES, convert_store, verify_store,
};

const MARKER: &[u8] = b"synthetic-router-configuration";

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

fn original(data: &Path) -> Hash {
    let store = data.join("store");
    for folder in ["blobs", "devices", "snapshots", "tables/link_speeds"] {
        fs::create_dir_all(store.join(folder)).unwrap();
    }
    fs::write(store.join("LOCK"), []).unwrap();
    fs::write(store.join("HEAD"), "9\n").unwrap();
    let mut keys = tempfile::NamedTempFile::new_in(data).unwrap();
    let old = Keys::new(random(), random());
    writeln!(
        keys,
        "{}\n{}",
        Hash(*old.naming_key()),
        Hash(*old.encryption_key())
    )
    .unwrap();
    keys.persist(data.join("keys")).unwrap();

    let id = old.hash(MARKER);
    let data_key = random::<32>();
    let mut blob = b"RSB1".to_vec();
    for (key, msg) in [
        (old.encryption_key(), data_key.as_slice()),
        (&data_key, MARKER),
    ] {
        let nonce = random::<24>();
        let cipher = XChaCha20Poly1305::new(&(*key).into());
        let sealed = cipher
            .encrypt(&nonce.into(), Payload { msg, aad: &id.0 })
            .unwrap();
        blob.extend_from_slice(&nonce);
        blob.extend(sealed);
    }
    fs::write(store.join("blobs").join(id.to_string()), blob).unwrap();

    let rows = [vec![Cell::Str("eth0".into()), Cell::U64(100), Cell::Null]];
    let name = id.to_string();
    let batch = LINK_SPEEDS
        .batch(std::iter::once(("r1", name.as_str(), rows.as_slice())))
        .unwrap();
    let file =
        fs::File::create_new(store.join("tables").join(table_name("link_speeds", 3))).unwrap();
    let mut writer = ArrowWriter::try_new(file, batch.schema(), None).unwrap();
    writer.write(&batch).unwrap();
    writer.close().unwrap();
    let device = serde_json::to_vec_pretty(&json!({
        "device": "r1", "vendor": "vyos", "collected_at": 3000,
        "sections": [{"name": "speed", "command": "show interfaces", "class": "observation",
                      "format": "text", "blob": id, "status": {"state": "fresh"}}],
        "tables": {"link_speeds": {"cycle": 3, "version": 1, "first_row": 0, "rows": 1}}
    }))
    .unwrap();
    let hash = old.hash(&device);
    fs::write(store.join("devices").join(hash.to_string()), device).unwrap();
    let schemas: serde_json::Map<_, _> = TABLES
        .iter()
        .map(|t| (t.name.to_string(), json!(t.version)))
        .collect();
    for (cycle, parent, devices) in [(7, None, json!({"r1": hash})), (9, Some(7), json!({}))] {
        let snapshot = json!({
            "cycle": cycle, "time": cycle * 1000, "parent": parent,
            "checkpoint": parent.is_none(), "devices": devices, "schemas": schemas
        });
        fs::write(
            store.join("snapshots").join(cycle_name(cycle)),
            snapshot.to_string(),
        )
        .unwrap();
    }
    id
}

#[test]
fn conversion_preserves_the_original_bytes_and_named_history() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("original");
    let id = original(&data);
    let before = data.join("store");
    let dest = dir.path().join("converted");
    let old_blob = before.join("blobs").join(id.to_string());
    let saved = fs::read(&old_blob).unwrap();
    let lock = fs::File::open(before.join("LOCK")).unwrap();
    lock.lock_shared().unwrap();
    assert!(matches!(
        convert_store(&data, &dest),
        Err(StoreError::Conflict(_))
    ));
    drop(lock);
    assert!(convert_store(&data, &data.join("nested")).is_err());
    convert_store(&data, &dest).unwrap();
    assert!(convert_store(&data, &dest).is_err());
    assert_eq!(fs::read(old_blob).unwrap(), saved);
    assert_eq!(fs::read(before.join("HEAD")).unwrap(), b"9\n");
    assert!(!dest.join("keys").exists());
    verify_store(&dest).unwrap();
    let keys = Keys::load_for(&dest).unwrap();
    assert_eq!(keys.hash(MARKER), id);
    let original_keys = crate::legacy::keys(&data).unwrap();
    assert!(keys.encryption_key() != original_keys.encryption_key());
    let store = Store::open_read(dest.join("store"), keys).unwrap();
    assert_eq!(store.read_blob(&id).unwrap(), MARKER);
    assert_eq!(store.head().unwrap(), Some(9));
    assert_eq!(store.cycle_at(7).unwrap(), Some(7));
    let first = store.snapshot(7).unwrap();
    let next = store.snapshot(9).unwrap();
    assert_eq!(first.devices, next.devices);
    assert_eq!(
        store.read_table(&next, &LINK_SPEEDS).unwrap()[0]
            .1
            .num_rows(),
        1
    );
    for (folder, kind, name) in [
        (
            "devices",
            "device",
            first.manifest.devices["r1"].to_string(),
        ),
        ("snapshots", "snapshot", cycle_name(7)),
        ("snapshots", "snapshot", cycle_name(9)),
        ("tables", "table", table_name("link_speeds", 3)),
    ] {
        let path = Path::new(folder).join(&name);
        let bytes = fs::read(store.dir().join(&path)).unwrap();
        let plain = Context::new(kind, &name)
            .open(store.keys().encryption_key(), bytes)
            .unwrap();
        assert_eq!(plain, fs::read(before.join(path)).unwrap());
    }
}

#[test]
fn unsupported_or_damaged_input_publishes_neither_store_nor_keys() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("original");
    let id = original(&data);
    let dest = dir.path().join("converted");
    let blob = data.join("store/blobs").join(id.to_string());
    let mut ciphertext = fs::read(&blob).unwrap();
    ciphertext.pop();
    for invalid in [ciphertext, MARKER.to_vec()] {
        fs::write(&blob, invalid).unwrap();
        let e = convert_store(&data, &dest).unwrap_err();
        assert!(matches!(e, StoreError::Integrity(_)));
        assert!(!format!("{e:?}").contains("synthetic-router"));
        assert!(!dest.exists() && !dest.with_added_extension("snapshot-keys").exists());
    }
    fs::write(data.join("store/HEAD"), b"unrecognized format").unwrap();
    assert!(matches!(
        convert_store(&data, &dest),
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn an_interrupted_replacement_leaves_only_ciphertext_and_the_previous_head() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("original");
    original(&data);
    let dest = dir.path().join("converted");
    convert_store(&data, &dest).unwrap();
    let keys = Keys::load_for(&dest).unwrap();
    let store = Store::open_read(dest.join("store"), keys.clone()).unwrap();
    let mut checkpoint = store.snapshot_manifest(9).unwrap();
    let marker = "synthetic-device-name";
    checkpoint.sites.insert(marker.into(), marker.into());
    let sealed = store.seal_snapshot(&checkpoint).unwrap();
    // Renaming over a directory fails after the temporary file has been synced.
    let target = dir.path().join(cycle_name(9));
    fs::create_dir(&target).unwrap();
    assert!(crate::store::write_replace(&target, &sealed).is_err());
    let tmp = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "tmp"))
        .unwrap();
    let staged = fs::read(tmp).unwrap();
    assert!(
        !staged
            .windows(marker.len())
            .any(|bytes| bytes == marker.as_bytes())
    );
    assert_eq!(staged, sealed);
    drop(store);
    let reopened = Store::open_read(dest.join("store"), keys).unwrap();
    assert_eq!(reopened.head().unwrap(), Some(9));
    assert!(
        reopened
            .latest()
            .unwrap()
            .unwrap()
            .manifest
            .sites
            .is_empty()
    );
}
