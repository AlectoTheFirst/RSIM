//! Offline authentication of a complete store under the exclusive store lock.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

use arrow_array::{Array, StringArray};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::file::reader::{ChunkReader, Length};

use crate::encrypted_table::EncryptedTable;
use crate::error::file_id;
use crate::offline::{require_directory, require_regular};
use crate::segments::Context;
use crate::store::{read, table_name};
use crate::{
    Hash, SectionStatus, SnapshotManifest, Store, StoreError, TableRef, TableSchema, table,
};

fn invalid(path: &Path) -> StoreError {
    StoreError::Integrity(format!("verify {}", file_id(path)))
}

fn names(dir: &Path) -> Result<Vec<String>, StoreError> {
    require_directory(dir)?;
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| StoreError::io(dir, e))? {
        let entry = entry.map_err(|e| StoreError::io(dir, e))?;
        names.push(
            entry
                .file_name()
                .into_string()
                .map_err(|_| invalid(&entry.path()))?,
        );
    }
    names.sort_unstable();
    Ok(names)
}

fn files(dir: &Path) -> Result<Vec<String>, StoreError> {
    let names = names(dir)?;
    for name in &names {
        require_regular(&dir.join(name))?;
    }
    Ok(names)
}

fn cycle(name: &str, suffix: &str, path: &Path) -> Result<u64, StoreError> {
    name.strip_suffix(suffix)
        .filter(|s| s.len() == 20 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| invalid(path))
}

fn object_hash(dir: &Path, name: &str) -> Result<Hash, StoreError> {
    name.parse().map_err(|_| invalid(&dir.join(name)))
}

type Ranges = BTreeMap<String, TableRef>;

impl Store {
    /// The caller holds LOCK exclusively or owns an unpublished restore directory.
    pub(crate) fn verify(&self) -> Result<(), StoreError> {
        let root = self.dir();
        for name in names(root)? {
            let path = root.join(&name);
            match name.as_str() {
                "HEAD" => require_regular(&path)?,
                "LOCK" | "PUBLISH" => {
                    require_regular(&path)?;
                    if path.metadata().map_err(|e| StoreError::io(&path, e))?.len() != 0 {
                        return Err(invalid(&path));
                    }
                }
                "snapshots" | "pins" | "devices" | "blobs" | "tables" => require_directory(&path)?,
                _ => return Err(invalid(&path)),
            }
        }
        require_regular(&root.join("LOCK"))?;
        let devices = self.retained_devices()?;
        self.verify_dependencies(devices)
    }

    fn retained_devices(&self) -> Result<BTreeMap<Hash, (String, u64)>, StoreError> {
        let root = self.dir();
        let head = self.head()?;
        let dir = root.join("snapshots");
        let mut times = BTreeMap::<u64, u64>::new();
        let mut devices = BTreeMap::new();
        // Fixed-width cycle names sort parents before their children. A
        // detached checkpoint starts a separate chain in the same pass.
        for name in files(&dir)? {
            let path = dir.join(&name);
            let number = cycle(&name, "", &path)?;
            let m = self.snapshot_manifest(number)?;
            // A stopped publication may have files beyond HEAD. Pruning
            // can remove its dependencies while leaving its manifest.
            if head.is_none_or(|h| number > h) {
                continue;
            }
            match m.parent {
                Some(parent)
                    if times
                        .get(&parent)
                        .is_some_and(|&time| time / 1000 < m.time / 1000) => {}
                None if m.checkpoint => {}
                _ => return Err(invalid(&path)),
            }
            times.insert(number, m.time);
            for (name, version) in m.schemas {
                if table(&name).and_then(|t| t.columns_of(version)).is_none() {
                    return Err(invalid(&path));
                }
            }
            for (device, hash) in m.devices {
                let (expected, _) = devices
                    .entry(hash)
                    .or_insert_with(|| (device.clone(), number));
                if device.as_str() != expected.as_str() || m.removed.contains(&device) {
                    return Err(invalid(&path));
                }
            }
        }
        if let Some(h) = head
            && !times.contains_key(&h)
        {
            return Err(invalid(&self.snapshot_path(h)));
        }

        // A pin holds the original manifest. Its parent can have expired
        // since the snapshot became a detached checkpoint.
        let dir = root.join("pins");
        for name in files(&dir)? {
            let path = dir.join(&name);
            let number = cycle(&name, "", &path)?;
            let plain =
                Context::new("snapshot", &name).open(self.keys().encryption_key(), read(&path)?)?;
            let pin: SnapshotManifest = serde_json::from_slice(&plain)?;
            if pin.cycle != number || times.get(&number) != Some(&pin.time) {
                return Err(invalid(&path));
            }
        }

        Ok(devices)
    }

    fn verify_dependencies(
        &self,
        mut devices: BTreeMap<Hash, (String, u64)>,
    ) -> Result<(), StoreError> {
        let root = self.dir();
        let dir = root.join("blobs");
        let mut blobs = BTreeSet::new();
        for name in files(&dir)? {
            let hash = object_hash(&dir, &name)?;
            self.read_blob(&hash)?;
            blobs.insert(hash);
        }

        let mut tables = BTreeMap::<(&str, u64), Ranges>::new();
        let dir = root.join("devices");
        for name in files(&dir)? {
            let path = dir.join(&name);
            let hash = object_hash(&dir, &name)?;
            let manifest = self.device_manifest(&hash)?;
            let Some((device, first)) = devices.remove(&hash) else {
                continue;
            };
            if manifest.device != device {
                return Err(invalid(&path));
            }
            for section in manifest.sections {
                let requires_blob = matches!(
                    section.status,
                    SectionStatus::Fresh | SectionStatus::Old { .. }
                );
                if requires_blob != section.blob.is_some() {
                    return Err(invalid(&path));
                }
                if let Some(blob) = section.blob
                    && !blobs.contains(&blob)
                {
                    return Err(invalid(&self.blob_path(&blob)));
                }
            }
            for (name, rows) in manifest.tables {
                let schema = table(&name).ok_or_else(|| invalid(&path))?;
                let ranges = tables.entry((schema.name, rows.cycle)).or_default();
                if rows.cycle > first || ranges.get(&device).is_some_and(|r| r != &rows) {
                    return Err(invalid(&path));
                }
                ranges.insert(device.clone(), rows);
            }
        }
        if let Some(hash) = devices.keys().next() {
            return Err(invalid(&dir.join(hash.to_string())));
        }

        let dir = root.join("tables");
        for name in names(&dir)? {
            let folder = dir.join(&name);
            let schema = table(&name).ok_or_else(|| invalid(&folder))?;
            for file in files(&folder)? {
                let number = cycle(&file, ".parquet", &folder.join(&file))?;
                let ranges = tables.remove(&(schema.name, number)).unwrap_or_default();
                self.verify_table(schema, number, ranges, &blobs)?;
            }
        }
        if let Some(&(name, cycle)) = tables.keys().next() {
            return Err(invalid(&self.table_path(name, cycle)));
        }
        Ok(())
    }

    fn verify_table(
        &self,
        schema: &TableSchema,
        cycle: u64,
        ranges: Ranges,
        blobs: &BTreeSet<Hash>,
    ) -> Result<(), StoreError> {
        let path = self.table_path(schema.name, cycle);
        let file = fs::File::open(&path).map_err(|e| StoreError::io(&path, e))?;
        let encrypted = EncryptedTable::open(
            file,
            self.keys().encryption_key(),
            Context::new("table", &table_name(schema.name, cycle)),
        )
        .map_err(|_| invalid(&path))?;
        // A metadata read alone can skip damaged segments in data pages.
        let mut cursor = encrypted.get_read(0)?;
        if io::copy(&mut cursor, &mut io::sink()).map_err(|_| invalid(&path))? != encrypted.len() {
            return Err(invalid(&path));
        }
        let reader =
            ParquetRecordBatchReaderBuilder::try_new(encrypted).map_err(|_| invalid(&path))?;
        let version = std::iter::once(schema.version)
            .chain(schema.older.iter().map(|s| s.version))
            .find(|&v| schema.arrow_schema_of_version(v).as_ref() == Some(reader.schema()))
            .ok_or_else(|| invalid(&path))?;
        let rows = u64::try_from(reader.metadata().file_metadata().num_rows())
            .map_err(|_| invalid(&path))?;
        // A shared file can outlive some of its devices. Only retained
        // ranges require their sources, but every batch must decode.
        let mut end = 0;
        for r in ranges.values() {
            if r.version != version
                || r.first_row < end
                || r.first_row > rows
                || r.rows > rows - r.first_row
            {
                return Err(invalid(&path));
            }
            end = r.first_row + r.rows;
        }
        let mut ranges = ranges.into_iter().peekable();
        let mut decoded = 0u64;
        for batch in reader.build().map_err(|_| invalid(&path))? {
            let batch = batch.map_err(|_| invalid(&path))?;
            let strings = |n| {
                batch
                    .column(n)
                    .as_any()
                    .downcast_ref::<StringArray>()
                    .ok_or_else(|| invalid(&path))
            };
            let (devices, ids) = (strings(0)?, strings(1)?);
            let mut last_id = None;
            for i in 0..batch.num_rows() {
                let index = decoded + i as u64;
                while ranges
                    .peek()
                    .is_some_and(|(_, r)| r.first_row + r.rows <= index)
                {
                    ranges.next();
                }
                let Some((device, range)) = ranges.peek() else {
                    break;
                };
                if index < range.first_row {
                    continue;
                }
                if devices.is_null(i) || devices.value(i) != device.as_str() || ids.is_null(i) {
                    return Err(invalid(&path));
                }
                let id = ids.value(i);
                if last_id != Some(id) {
                    let blob: Hash = id.parse().map_err(|_| invalid(&path))?;
                    if !blobs.contains(&blob) {
                        return Err(invalid(&self.blob_path(&blob)));
                    }
                    last_id = Some(id);
                }
            }
            decoded += batch.num_rows() as u64;
        }
        if decoded != rows {
            return Err(invalid(&path));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segments::SEGMENT_SIZE;
    use crate::{Cell, Class, DeviceUpdate, Format, HaSetting, Keys, LINK_SPEEDS, SectionEntry};

    fn new_store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), Keys::new([1; 32], [2; 32])).unwrap();
        (dir, store)
    }

    fn prepare(store: &Store, second: u64, interface: String) -> crate::Prepared<'_> {
        let blob = store.put_blob(interface.as_bytes()).unwrap();
        let mut cycle = store.begin(second * 1000).unwrap();
        let row = vec![Cell::Str(interface), Cell::U64(100), Cell::Null];
        cycle
            .add(DeviceUpdate {
                device: "r1".into(),
                vendor: "vyos".into(),
                collected_at: second * 1000,
                sections: vec![SectionEntry {
                    name: "speed".into(),
                    command: "show interfaces".into(),
                    class: Class::Observation,
                    format: Format::Text,
                    change_hash: Some(blob),
                    blob: Some(blob),
                    status: SectionStatus::Fresh,
                    collected_at: Some(second * 1000),
                }],
                tables: [(LINK_SPEEDS.name.into(), vec![(blob, vec![row])])].into(),
                management_address: None,
                ssh_host_key: None,
                other_names: Vec::new(),
                ha: HaSetting::None,
            })
            .unwrap();
        cycle.prepare().unwrap().unwrap()
    }

    #[test]
    fn verification_reads_the_middle_of_an_unpublished_table() {
        let (_dir, store) = new_store();
        let mut bytes = vec![0; 6 * SEGMENT_SIZE];
        getrandom::fill(&mut bytes).unwrap();
        let interface = bytes
            .into_iter()
            .map(|b| char::from(b'a' + b % 26))
            .collect();
        drop(prepare(&store, 0, interface));
        assert_eq!(store.head().unwrap(), None);
        store.verify().unwrap();
        let path = store.table_path(LINK_SPEEDS.name, 0);
        let mut sealed = fs::read(&path).unwrap();
        assert!(sealed.len() > 3 * SEGMENT_SIZE);
        sealed[SEGMENT_SIZE + 7] ^= 1;
        fs::write(&path, sealed).unwrap();
        assert!(store.verify().is_err());
    }

    #[test]
    fn each_retained_dependency_and_both_keys_are_required() {
        let (dir, store) = new_store();
        let first = prepare(&store, 0, "eth0".into()).publish().unwrap();
        prepare(&store, 1, "eth1".into()).publish().unwrap();
        store.verify().unwrap();
        for keys in [Keys::new([3; 32], [2; 32]), Keys::new([1; 32], [3; 32])] {
            let wrong = Store::open_read(dir.path(), keys).unwrap();
            assert!(wrong.verify().is_err());
        }
        let blob = first.devices["r1"].sections[0].blob.unwrap();
        for path in [
            store.snapshot_path(0),
            dir.path()
                .join("devices")
                .join(first.manifest.devices["r1"].to_string()),
            store.table_path(LINK_SPEEDS.name, 0),
            store.blob_path(&blob),
        ] {
            let bytes = fs::read(&path).unwrap();
            fs::remove_file(&path).unwrap();
            assert!(store.verify().is_err());
            fs::write(&path, bytes).unwrap();
        }
        store.verify().unwrap();
        fs::copy(
            store.table_path(LINK_SPEEDS.name, 1),
            store.table_path(LINK_SPEEDS.name, 0),
        )
        .unwrap();
        assert!(store.verify().is_err());
    }

    #[test]
    fn detached_checkpoints_and_their_original_pins_are_authenticated() {
        let (_dir, store) = new_store();
        for cycle in 0..3 {
            prepare(&store, cycle, format!("eth{cycle}"))
                .publish()
                .unwrap();
        }
        let (held, snapshot) = store.pinned_snapshot(Some(1)).unwrap().unwrap();
        store.prune(u64::MAX).unwrap();
        drop(held);
        assert!(store.snapshot_manifest(1).unwrap().parent.is_none());
        store.verify().unwrap();
        let path = store.blob_path(&snapshot.devices["r1"].sections[0].blob.unwrap());
        let sealed = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(store.verify().is_err());
        fs::write(path, sealed).unwrap();
        store.verify().unwrap();
        fs::write(store.pin_path(1), b"truncated").unwrap();
        assert!(store.verify().is_err());
    }

    #[test]
    fn authenticated_manifests_must_match_the_device_and_table() {
        let (dir, store) = new_store();
        let snapshot = prepare(&store, 0, "eth0".into()).publish().unwrap();
        let mut manifest = snapshot.manifest;
        let mut device = snapshot.devices["r1"].clone();
        for (name, version, first_row) in [("r2", 1, 0), ("r1", 2, 0), ("r1", 1, u64::MAX)] {
            device.device = name.into();
            let rows = device.tables.get_mut(LINK_SPEEDS.name).unwrap();
            rows.version = version;
            rows.first_row = first_row;
            let bytes = serde_json::to_vec(&device).unwrap();
            let hash = store.keys().hash(&bytes);
            let sealed = Context::new("device", &hash.to_string())
                .seal(store.keys().encryption_key(), &bytes)
                .unwrap();
            fs::write(dir.path().join("devices").join(hash.to_string()), sealed).unwrap();
            manifest.devices.insert("r1".into(), hash);
            fs::write(
                store.snapshot_path(0),
                store.seal_snapshot(&manifest).unwrap(),
            )
            .unwrap();
            assert!(store.verify().is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn verification_refuses_links_and_unexpected_files() {
        let (dir, store) = new_store();
        let extra = dir.path().join("unexpected");
        fs::write(&extra, []).unwrap();
        assert!(store.verify().is_err());
        fs::remove_file(extra).unwrap();
        let original = dir.path().join("HEAD");
        let outside = tempfile::tempdir().unwrap();
        let copy = outside.path().join("HEAD");
        fs::rename(&original, &copy).unwrap();
        std::os::unix::fs::symlink(copy, original).unwrap();
        assert!(store.verify().is_err());
    }
}
