//! Read the v0.1.23 snapshot format only during offline conversion.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::path::Path;

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use zeroize::Zeroizing;

use crate::error::file_id;
use crate::offline::{require_directory, require_regular};
use crate::segments::{Context, SegmentWriter};
use crate::store::{cycle_name, read, seal_head, table_name, write_replace};
use crate::{
    DeviceManifest, Hash, Keys, SnapshotManifest, Store, StoreError, TABLES, key_files, table,
};

pub(crate) fn keys(source: &Path) -> Result<Keys, StoreError> {
    let path = source.join("keys");
    require_regular(&path)?;
    let bytes = key_files::read(&path, 130)?;
    let bad = || StoreError::Invalid("expected v0.1.23 store keys".into());
    let text = std::str::from_utf8(&bytes).map_err(|_| bad())?;
    if text.len() != 130
        || !text.ends_with('\n')
        || text.lines().count() != 2
        || text
            .lines()
            .any(|line| line.len() != 64 || !line.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(bad());
    }
    Keys::from_hex(text)
}

fn legacy_file(path: &Path) -> Result<Vec<u8>, StoreError> {
    require_regular(path)?;
    read(path)
}

// RSB1 stores the 24-byte wrap nonce, wrapped 32-byte data key and tag,
// then a second 24-byte nonce and the authenticated payload.
fn blob(old: &Keys, name: Hash, bytes: &[u8]) -> Result<Vec<u8>, StoreError> {
    let bad = || StoreError::Integrity(format!("open v0.1.23 blob {name}"));
    if bytes.len() < 116 || !bytes.starts_with(b"RSB1") {
        return Err(bad());
    }
    let open = |key: &[u8], nonce: &[u8], msg: &[u8]| {
        let nonce: [u8; 24] = nonce.try_into().map_err(|_| bad())?;
        XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| bad())?
            .decrypt(&nonce.into(), Payload { msg, aad: &name.0 })
            .map_err(|_| bad())
    };
    let key = Zeroizing::new(open(old.encryption_key(), &bytes[4..28], &bytes[28..76])?);
    let plain = open(&key, &bytes[76..100], &bytes[100..])?;
    if old.hash(&plain) != name {
        return Err(bad());
    }
    Ok(plain)
}

fn head(source: &Path) -> Result<u64, StoreError> {
    let bytes = legacy_file(&source.join("HEAD"))?;
    let bad = || StoreError::Invalid("expected a v0.1.23 snapshot HEAD".into());
    let cycle: u64 = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| s.strip_suffix('\n'))
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)?;
    if bytes != format!("{cycle}\n").as_bytes() {
        return Err(bad());
    }
    Ok(cycle)
}

fn copy_table(source: &Path, store: &Store, name: &str, cycle: u64) -> Result<(), StoreError> {
    let dir = source.join("tables").join(name);
    require_directory(&dir)?;
    let path = dir.join(format!("{cycle:020}.parquet"));
    require_regular(&path)?;
    let mut input = File::open(&path).map_err(|e| StoreError::io(&path, e))?;
    let dest = store.table_path(name, cycle);
    let io = |e| StoreError::io(&dest, e);
    let output = File::create_new(&dest).map_err(io)?;
    let mut writer = SegmentWriter::new(
        output,
        store.keys().encryption_key(),
        Context::new("table", &table_name(name, cycle)),
    )
    .map_err(io)?;
    std::io::copy(&mut input, &mut writer).map_err(io)?;
    writer.finish().and_then(|f| f.sync_all()).map_err(io)
}

pub(crate) fn convert(source: &Path, old: &Keys, store: &Store) -> Result<(), StoreError> {
    let head = head(source)?;
    for folder in ["snapshots", "devices", "blobs", "tables"] {
        require_directory(&source.join(folder))?;
    }
    let encryption = store.keys().encryption_key();
    let mut devices = BTreeSet::new();
    let mut blobs = BTreeSet::new();
    let mut tables = BTreeSet::new();
    let dir = source.join("snapshots");
    let io = |e| StoreError::io(&dir, e);
    for entry in fs::read_dir(&dir).map_err(io)? {
        let path = entry.map_err(io)?.path();
        let bad =
            || StoreError::Invalid(format!("expected a v0.1.23 snapshot at {}", file_id(&path)));
        let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(bad)?;
        let cycle: u64 = name.parse().map_err(|_| bad())?;
        if name != cycle_name(cycle) {
            return Err(bad());
        }
        // Keep detached checkpoints too. A prepared cycle beyond HEAD was never published.
        if cycle > head {
            continue;
        }
        let bytes = legacy_file(&path)?;
        let snapshot: SnapshotManifest = serde_json::from_slice(&bytes)?;
        if snapshot.cycle != cycle
            || (cycle == head
                && (snapshot.schemas.len() != TABLES.len()
                    || TABLES
                        .iter()
                        .any(|t| snapshot.schemas.get(t.name) != Some(&t.version))))
        {
            return Err(bad());
        }
        devices.extend(snapshot.devices.into_values());
        let sealed = Context::new("snapshot", name).seal(encryption, &bytes)?;
        write_replace(&store.snapshot_path(cycle), &sealed)?;
    }

    for id in devices {
        let name = id.to_string();
        let bytes = legacy_file(&source.join("devices").join(&name))?;
        if old.hash(&bytes) != id {
            return Err(StoreError::Integrity(format!("check v0.1.23 device {id}")));
        }
        let device: DeviceManifest = serde_json::from_slice(&bytes)?;
        blobs.extend(device.sections.iter().filter_map(|s| s.blob));
        for (name, reference) in &device.tables {
            let schema =
                table(name).ok_or_else(|| StoreError::Invalid("unknown v0.1.23 table".into()))?;
            tables.insert((schema.name, reference.cycle));
        }
        let sealed = Context::new("device", &name).seal(encryption, &bytes)?;
        write_replace(&store.dir().join("devices").join(name), &sealed)?;
    }
    for id in blobs {
        let bytes = legacy_file(&source.join("blobs").join(id.to_string()))?;
        store.put_blob(&blob(old, id, &bytes)?)?;
    }
    for (name, cycle) in tables {
        copy_table(source, store, name, cycle)?;
    }
    write_replace(
        &store.dir().join("HEAD"),
        &seal_head(store.keys(), Some(head))?,
    )
}
