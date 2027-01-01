#[cfg(test)]
mod blob_segments;
mod stage;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arrow_array::RecordBatch;
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::Compression;
use parquet::file::properties::WriterProperties;

use crate::blob;
use crate::encrypted_table::EncryptedTable;
use crate::error::file_id;
use crate::segments::{Context, SegmentWriter};
use crate::{
    CHECKPOINT_INTERVAL, CaptureBgp, DeviceManifest, HaSetting, Hash, HostKeyPin, Keys, Row,
    SectionEntry, SnapshotManifest, StoreError, TABLES, TableRef, TableSchema,
};

/// The error of a walk of the parents of a snapshot.
pub(crate) enum Walk {
    /// A parent manifest does not exist.
    Parent(StoreError),
    Other(StoreError),
}

impl From<Walk> for StoreError {
    fn from(w: Walk) -> StoreError {
        match w {
            Walk::Parent(e) | Walk::Other(e) => e,
        }
    }
}

/// A snapshot store in a directory.
#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
    keys: Keys,
    /// The file `LOCK` of a store opened to write. The store holds a shared
    /// lock on it, and [`Store::prune`] holds an exclusive lock.
    lock: Option<fs::File>,
    // A separate lock file description pins every active cycle, including on
    // this handle while pruning upgrades the writer lock.
    pub(crate) pruning: std::sync::Mutex<()>,
    /// The shared lock of a snapshot and all its read handles.
    pin: Option<Arc<SnapshotPin>>,
}

// A pin owns the resolved input, including inherited manifests. The
// caller's editable copy of Snapshot is never the authority.
struct SnapshotPin {
    _lock: fs::File,
    snapshot: Snapshot,
}

impl std::fmt::Debug for SnapshotPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SnapshotPin")
    }
}

/// The state of all devices at one snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub manifest: SnapshotManifest,
    /// The newest manifest of each device, by device.
    pub devices: BTreeMap<String, DeviceManifest>,
}

/// The new state of one device in a cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceUpdate {
    pub device: String,
    pub vendor: String,
    pub collected_at: u64,
    pub sections: Vec<SectionEntry>,
    /// New rows by table name. Each item is the blob of a section and the
    /// rows of that section. A table that is not in the map keeps the rows
    /// of the previous manifest for the same vendor and API scope.
    pub tables: BTreeMap<String, Vec<(Hash, Vec<Row>)>>,
    /// The host name or the address to which the collector connected.
    pub management_address: Option<String>,
    /// The pinned SSH host key of the device.
    pub ssh_host_key: Option<HostKeyPin>,
    /// The other names of the device in the inventory.
    pub other_names: Vec<String>,
    /// The HA setting of the device in the inventory.
    pub ha: HaSetting,
}

#[derive(Debug)]
struct CaptureUpdate {
    update: DeviceUpdate,
    capture_bgp: Option<CaptureBgp>,
    console_site: Option<String>,
}

/// A cycle that collects device updates and writes them as one snapshot.
#[derive(Debug)]
pub struct Cycle<'a> {
    stage: fs::File,
    rows: stage::Rows,
    store: &'a Store,
    base: Option<Snapshot>,
    cycle: u64,
    time: u64,
    updates: BTreeMap<String, CaptureUpdate>,
    removed: BTreeSet<String>,
    inventory_version: Option<u64>,
    sites: BTreeMap<String, String>,
    write_unchanged: bool,
}

/// A cycle with all its files written except `HEAD`. A reader does not see
/// it until [`Prepared::publish`].
#[derive(Debug)]
#[must_use = "a prepared cycle is not visible until it is published"]
pub struct Prepared<'a> {
    _stage: fs::File,
    store: &'a Store,
    snapshot: Snapshot,
}

/// Writes a file that must not exist. The file is complete before it gets
/// its name, and a hard link gives the name only if no file has it, so an
/// existing file never changes. Returns `false` if the file exists.
fn write_once(path: &Path, bytes: &[u8]) -> Result<bool, StoreError> {
    if path.exists() {
        return Ok(false);
    }
    let tmp = write_tmp(path, bytes)?;
    let linked = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(StoreError::io(path, e)),
    }
}

/// Writes a file that only one cycle number names, such as a table file or
/// a snapshot manifest. If the file exists, another writer took the same
/// cycle number, and the cycle fails with [`StoreError::Conflict`].
fn write_cycle_file(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    if write_once(path, bytes)? {
        Ok(())
    } else {
        Err(StoreError::Conflict(format!(
            "{} exists: another writer wrote the same cycle",
            file_id(path)
        )))
    }
}

/// Writes the files with [`write_once`] on some threads at the same time.
fn write_all_once(files: &[(PathBuf, Vec<u8>)]) -> Result<(), StoreError> {
    const THREADS: usize = 16;
    if files.len() < 2 * THREADS {
        for (p, b) in files {
            write_once(p, b)?;
        }
        return Ok(());
    }
    let chunk = files.len().div_ceil(THREADS);
    std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    for (p, b) in part {
                        write_once(p, b)?;
                    }
                    Ok::<(), StoreError>(())
                })
            })
            .collect();
        handles
            .into_iter()
            .try_for_each(|h| h.join().expect("a writer thread does not panic"))
    })
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), StoreError> {
    fs::File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| StoreError::io(path, e))
}

/// Replaces a file atomically.
pub(crate) fn write_replace(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let tmp = write_tmp(path, bytes)?;
    fs::rename(&tmp, path).map_err(|e| StoreError::io(path, e))?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        sync_directory(parent)?;
    }
    Ok(())
}

/// Writes the bytes to a new temporary file next to `path`, with a name
/// that no other writer uses.
fn write_tmp(path: &Path, bytes: &[u8]) -> Result<PathBuf, StoreError> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .map_or_else(Default::default, |f| f.to_string_lossy());
    let tmp = path.with_file_name(format!(".{name}.{}.{n}.tmp", std::process::id()));
    let mut f = fs::File::create_new(&tmp).map_err(|e| StoreError::io(&tmp, e))?;
    f.write_all(bytes).map_err(|e| StoreError::io(&tmp, e))?;
    f.sync_all().map_err(|e| StoreError::io(&tmp, e))?;
    Ok(tmp)
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>, StoreError> {
    fs::read(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => StoreError::NotFound(file_id(path)),
        _ => StoreError::io(path, e),
    })
}

pub(crate) fn cycle_name(cycle: u64) -> String {
    format!("{cycle:020}")
}

pub(crate) fn seal_head(keys: &Keys, cycle: Option<u64>) -> Result<Vec<u8>, StoreError> {
    let bytes = serde_json::to_vec(&(cycle, keys.hash(b"HEAD")))?;
    Context::new("head", "HEAD").seal(keys.encryption_key(), &bytes)
}

fn read_head(dir: &Path, keys: &Keys) -> Result<Option<u64>, StoreError> {
    let bytes = read(&dir.join("HEAD")).map_err(|e| match e {
        StoreError::NotFound(_) => StoreError::Integrity("missing snapshot HEAD".into()),
        e => e,
    })?;
    let plain = Context::new("head", "HEAD").open(keys.encryption_key(), bytes)?;
    let (cycle, check): (Option<u64>, Hash) = serde_json::from_slice(&plain)?;
    if check != keys.hash(b"HEAD") {
        return Err(StoreError::Integrity("snapshot naming key mismatch".into()));
    }
    Ok(cycle)
}

pub(crate) fn table_name(table: &str, cycle: u64) -> String {
    format!("{table}/{cycle:020}.parquet")
}

impl Store {
    /// Opens the store in `dir` and makes its directories if they do not
    /// exist. The store holds a shared lock on the file `LOCK` until it is
    /// dropped. The open waits while a prune holds the exclusive lock.
    pub fn open(dir: impl Into<PathBuf>, keys: Keys) -> Result<Store, StoreError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|e| StoreError::io(&dir, e))?;
        let head = dir.join("HEAD");
        if fs::read_dir(&dir)
            .map_err(|e| StoreError::io(&dir, e))?
            .next()
            .is_none()
        {
            write_once(&head, &seal_head(&keys, None)?)?;
        }
        // Authenticate both keys before creating any files in an existing store.
        read_head(&dir, &keys)?;
        for sub in ["blobs", "devices", "snapshots", "pins"] {
            let p = dir.join(sub);
            fs::create_dir_all(&p).map_err(|e| StoreError::io(&p, e))?;
        }
        for t in TABLES {
            let p = dir.join("tables").join(t.name);
            fs::create_dir_all(&p).map_err(|e| StoreError::io(&p, e))?;
        }
        let p = dir.join("LOCK");
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&p)
            .map_err(|e| StoreError::io(&p, e))?;
        lock.lock_shared().map_err(|e| StoreError::io(&p, e))?;
        Ok(Store {
            dir,
            keys,
            pruning: Default::default(),
            lock: Some(lock),
            pin: None,
        })
    }

    /// Opens an existing store in `dir` to read it. It writes nothing.
    pub fn open_read(dir: impl Into<PathBuf>, keys: Keys) -> Result<Store, StoreError> {
        let dir = dir.into();
        let p = dir.join("snapshots");
        if !p.is_dir() {
            return Err(StoreError::NotFound(format!(
                "{} is not a store",
                file_id(&dir)
            )));
        }
        Ok(Store {
            dir,
            keys,
            pruning: Default::default(),
            lock: None,
            pin: None,
        })
    }

    /// A read handle with the same keys and snapshot lock.
    pub fn read_handle(&self) -> Store {
        Store {
            dir: self.dir.clone(),
            keys: self.keys.clone(),
            pruning: Default::default(),
            lock: None,
            pin: self.pin.clone(),
        }
    }

    pub(crate) fn pin_path(&self, cycle: u64) -> PathBuf {
        self.dir.join("pins").join(cycle_name(cycle))
    }

    /// The original manifest inode stays the lock of a held snapshot
    /// across the atomic rename of its checkpoint.
    pub(crate) fn snapshot_lock(&self, cycle: u64) -> Result<fs::File, StoreError> {
        let path = self.pin_path(cycle);
        let open = |p: &Path| {
            fs::OpenOptions::new()
                .read(true)
                .write(self.lock.is_some())
                .open(p)
        };
        match open(&path) {
            Ok(f) => Ok(f),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let path = self.snapshot_path(cycle);
                open(&path).map_err(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => StoreError::NotFound(file_id(&path)),
                    _ => StoreError::io(&path, e),
                })
            }
            Err(e) => Err(StoreError::io(&path, e)),
        }
    }

    /// Loads a snapshot and keeps its files until the last copy of the
    /// returned read handle is dropped. With no cycle, selects HEAD.
    pub fn pinned_snapshot(
        &self,
        cycle: Option<u64>,
    ) -> Result<Option<(Store, Snapshot)>, StoreError> {
        // Exclude the prune only until the reader holds the snapshot
        // lock. A parent walk can retry across a checkpoint rename.
        let path = self.dir.join("LOCK");
        let gate = fs::File::open(&path).map_err(|e| StoreError::io(&path, e))?;
        gate.lock_shared().map_err(|e| StoreError::io(&path, e))?;
        let Some(head) = self.head()? else {
            return Ok(None);
        };
        let cycle = cycle.unwrap_or(head);
        if cycle > head {
            return Err(StoreError::NotFound(format!(
                "snapshot {cycle} is after HEAD"
            )));
        }
        let mut reader = self.read_handle();
        let pin = reader.snapshot_lock(cycle)?;
        pin.lock_shared()
            .map_err(|e| StoreError::io(&self.snapshot_path(cycle), e))?;

        drop(gate);
        let snapshot = reader.snapshot(cycle)?;
        reader.pin = Some(Arc::new(SnapshotPin {
            _lock: pin,
            snapshot: snapshot.clone(),
        }));
        Ok(Some((reader, snapshot)))
    }

    /// Reuse a matching pin or resolve the ancestry and compare the
    /// complete device set under a new lock.
    pub fn bind_snapshot(&self, snapshot: &Snapshot) -> Result<Store, StoreError> {
        if self.bound_snapshot() == Some(snapshot) {
            return Ok(self.read_handle());
        }
        let Some((reader, resolved)) = self.pinned_snapshot(Some(snapshot.manifest.cycle))? else {
            return Err(StoreError::Invalid("store has no snapshot".into()));
        };
        if resolved != *snapshot {
            return Err(StoreError::Invalid(
                "snapshot does not belong to this store".into(),
            ));
        }
        Ok(reader)
    }

    /// The immutable manifest and resolved devices protected by this handle.
    pub fn bound_snapshot(&self) -> Option<&Snapshot> {
        self.pin.as_ref().map(|pin| &pin.snapshot)
    }

    /// The lock file of a store opened to write.
    pub(crate) fn lock_file(&self) -> Option<&fs::File> {
        self.lock.as_ref()
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    pub(crate) fn blob_path(&self, h: &Hash) -> PathBuf {
        self.dir.join("blobs").join(h.to_string())
    }

    pub(crate) fn table_path(&self, table: &str, cycle: u64) -> PathBuf {
        self.dir
            .join("tables")
            .join(table)
            .join(format!("{}.parquet", cycle_name(cycle)))
    }

    pub(crate) fn snapshot_path(&self, cycle: u64) -> PathBuf {
        self.dir.join("snapshots").join(cycle_name(cycle))
    }

    pub(crate) fn require_writer(&self) -> Result<(), StoreError> {
        if self.lock.is_none() {
            return Err(StoreError::Invalid("store is read-only".into()));
        }
        Ok(())
    }

    /// Stores the raw bytes of a section, and returns the blob name. Bytes
    /// that the store has already cost no write.
    pub fn put_blob(&self, plain: &[u8]) -> Result<Hash, StoreError> {
        self.require_writer()?;
        let name = self.keys.hash(plain);
        let path = self.blob_path(&name);
        if path.exists() {
            return Ok(name);
        }
        if plain.len() <= crate::segments::SEGMENT_SIZE {
            write_once(&path, &blob::seal(&self.keys, &name, plain)?)?;
        } else {
            // Write the same authenticated segments as the table writer.
            // Publish only the complete, synced file under its content name.
            let io = |e| StoreError::io(&path, e);
            let mut tmp = tempfile::NamedTempFile::new_in(&self.dir).map_err(io)?;
            let mut output = SegmentWriter::new(
                tmp.as_file_mut(),
                self.keys.encryption_key(),
                Context::new("blob", &name.to_string()),
            )
            .map_err(io)?;
            output.write_all(plain).map_err(io)?;
            output.finish().map_err(io)?.sync_all().map_err(io)?;
            if let Err(e) = fs::hard_link(tmp.path(), &path)
                && e.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(io(e));
            }
        }
        Ok(name)
    }

    /// The raw bytes of a blob.
    pub fn read_blob(&self, name: &Hash) -> Result<Vec<u8>, StoreError> {
        blob::open(&self.keys, name, read(&self.blob_path(name))?)
    }

    /// The number of the newest published snapshot.
    pub fn head(&self) -> Result<Option<u64>, StoreError> {
        read_head(&self.dir, &self.keys)
    }

    pub(crate) fn seal_snapshot(&self, manifest: &SnapshotManifest) -> Result<Vec<u8>, StoreError> {
        Context::new("snapshot", &cycle_name(manifest.cycle)).seal(
            self.keys.encryption_key(),
            &serde_json::to_vec_pretty(manifest)?,
        )
    }

    /// The newest published snapshot.
    pub fn latest(&self) -> Result<Option<Snapshot>, StoreError> {
        self.head()?.map(|c| self.snapshot(c)).transpose()
    }

    /// The manifest of the snapshot of a cycle.
    pub fn snapshot_manifest(&self, cycle: u64) -> Result<SnapshotManifest, StoreError> {
        let bytes = Context::new("snapshot", &cycle_name(cycle)).open(
            self.keys.encryption_key(),
            read(&self.snapshot_path(cycle))?,
        )?;
        let m: SnapshotManifest = serde_json::from_slice(&bytes)?;
        if m.cycle != cycle {
            return Err(StoreError::Integrity(format!(
                "snapshot file {cycle} holds cycle {}",
                m.cycle
            )));
        }
        Ok(m)
    }

    /// The device manifest with this name.
    pub fn device_manifest(&self, name: &Hash) -> Result<DeviceManifest, StoreError> {
        let id = name.to_string();
        let bytes = Context::new("device", &id).open(
            self.keys.encryption_key(),
            read(&self.dir.join("devices").join(&id))?,
        )?;
        if self.keys.hash(&bytes) != *name {
            return Err(StoreError::Integrity(format!(
                "device manifest {name} does not have its name"
            )));
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// The snapshot of a cycle. The reader walks the parents back to the
    /// newest checkpoint, and the newest manifest of each device wins. A
    /// device that a snapshot removes is not in it, and is not in the
    /// snapshots after it until one of them lists the device again. The
    /// parent of a snapshot has a smaller cycle number, so the walk ends. A
    /// parent that a prune deletes during the walk starts the walk again.
    pub fn snapshot(&self, cycle: u64) -> Result<Snapshot, StoreError> {
        const WALKS: usize = 3;
        let mut walk = 1;
        let (top, names) = loop {
            match self.chain_names(cycle) {
                Ok(v) => break v,
                Err(Walk::Parent(_)) if walk < WALKS => walk += 1,
                Err(w) => return Err(w.into()),
            }
        };
        let mut devices = BTreeMap::new();
        for (d, h) in names {
            devices.insert(d, self.device_manifest(&h)?);
        }
        Ok(Snapshot {
            manifest: top,
            devices,
        })
    }

    /// The manifest of a cycle and the device manifest name of each device
    /// of its snapshot.
    pub(crate) fn chain_names(
        &self,
        cycle: u64,
    ) -> Result<(SnapshotManifest, BTreeMap<String, Hash>), Walk> {
        let top = self.snapshot_manifest(cycle).map_err(Walk::Other)?;
        let mut chain = vec![top.clone()];
        loop {
            let last = chain.last().expect("the chain is not empty");
            if last.checkpoint {
                break;
            }
            let parent = last.parent.ok_or_else(|| {
                Walk::Other(StoreError::Integrity(format!(
                    "snapshot {cycle} has no checkpoint before it"
                )))
            })?;
            if parent >= last.cycle {
                return Err(Walk::Other(StoreError::Integrity(format!(
                    "snapshot {} names the parent {parent}, which is not older",
                    last.cycle
                ))));
            }
            chain.push(self.snapshot_manifest(parent).map_err(|e| match e {
                StoreError::NotFound(_) => Walk::Parent(e),
                e => Walk::Other(e),
            })?);
        }
        let mut names: BTreeMap<String, Hash> = BTreeMap::new();
        for m in chain.iter().rev() {
            for d in &m.removed {
                names.remove(d);
            }
            names.extend(m.devices.iter().map(|(d, h)| (d.clone(), *h)));
        }
        Ok((top, names))
    }

    /// The manifest of the newest published snapshot.
    pub fn head_manifest(&self) -> Result<Option<SnapshotManifest>, StoreError> {
        self.head()?.map(|c| self.snapshot_manifest(c)).transpose()
    }

    /// The cycle of the snapshot of the second `second` since the Unix
    /// epoch, on the parents of the newest snapshot.
    pub fn cycle_at(&self, second: u64) -> Result<Option<u64>, StoreError> {
        let Some(mut m) = self.head_manifest()? else {
            return Ok(None);
        };
        loop {
            let s = m.time / 1000;
            if s == second {
                return Ok(Some(m.cycle));
            }
            let Some(parent) = m.parent.filter(|p| s > second && *p < m.cycle) else {
                return Ok(None);
            };
            m = match self.snapshot_manifest(parent) {
                Ok(m) => m,
                Err(StoreError::NotFound(_)) => return Ok(None),
                Err(e) => return Err(e),
            };
        }
    }

    /// Starts a cycle at `time`, in milliseconds since the Unix epoch. The
    /// cycle builds on the newest published snapshot. It takes the next
    /// cycle number that no file uses, so files that a stopped cycle left
    /// are never changed. The second of `time` is after the second of the
    /// newest snapshot, so each snapshot has its own second; another time
    /// fails with [`StoreError::Invalid`].
    pub fn begin(&self, time: u64) -> Result<Cycle<'_>, StoreError> {
        self.require_writer()?;
        let path = self.dir.join("LOCK");
        let stage = fs::File::open(&path).map_err(|e| StoreError::io(&path, e))?;
        stage.lock_shared().map_err(|e| StoreError::io(&path, e))?;
        let base = self.latest()?;
        if let Some(b) = base
            .as_ref()
            .filter(|b| time / 1000 <= b.manifest.time / 1000)
        {
            return Err(StoreError::Invalid(format!(
                "time {time} not after the second of the time {} of snapshot {}",
                b.manifest.time, b.manifest.cycle
            )));
        }
        let mut cycle = base.as_ref().map_or(0, |s| s.manifest.cycle + 1);
        while self.snapshot_path(cycle).exists()
            || TABLES
                .iter()
                .any(|t| self.table_path(t.name, cycle).exists())
        {
            cycle += 1;
        }
        Ok(Cycle {
            stage,
            rows: stage::Rows::default(),
            store: self,
            sites: base
                .as_ref()
                .map(|b| b.manifest.sites.clone())
                .unwrap_or_default(),
            base,
            cycle,
            time,
            updates: BTreeMap::new(),
            removed: BTreeSet::new(),
            inventory_version: None,
            write_unchanged: false,
        })
    }

    /// The rows of all devices of the snapshot in one table, sorted by
    /// device. Each item is one device with its rows.
    pub fn read_table(
        &self,
        snapshot: &Snapshot,
        table: &TableSchema,
    ) -> Result<Vec<(String, RecordBatch)>, StoreError> {
        self.read_table_of(snapshot, table, |_| true)
    }

    /// The rows in one table of the devices of the snapshot that `keep`
    /// takes, sorted by device. Only the table files of those devices are
    /// read.
    pub fn read_table_of(
        &self,
        snapshot: &Snapshot,
        table: &TableSchema,
        keep: impl Fn(&str) -> bool,
    ) -> Result<Vec<(String, RecordBatch)>, StoreError> {
        let mut files = BTreeMap::<u64, Vec<(&str, &TableRef)>>::new();
        for (device, manifest) in &snapshot.devices {
            if let Some(range) = manifest.tables.get(table.name)
                && keep(device)
            {
                if table.columns_of(range.version).is_none() {
                    return Err(StoreError::SchemaVersion {
                        table: table.name.to_string(),
                        found: range.version,
                        expected: table.version,
                    });
                }
                files.entry(range.cycle).or_default().push((device, range));
            }
        }
        let mut out = Vec::new();
        for (cycle, ranges) in files {
            out.extend(self.read_table_file(table, cycle, ranges)?);
        }
        out.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// Select the union of live ranges before decoding. The encrypted
    /// reader authenticates every segment read by Parquet. Explicit store
    /// verification still checks all rows, including unreferenced ones.
    fn read_table_file(
        &self,
        table: &TableSchema,
        cycle: u64,
        mut ranges: Vec<(&str, &TableRef)>,
    ) -> Result<Vec<(String, RecordBatch)>, StoreError> {
        use parquet::arrow::arrow_reader::RowSelection;
        let version = ranges[0].1.version;
        let path = self.table_path(table.name, cycle);
        let file = fs::File::open(&path).map_err(|e| StoreError::io(&path, e))?;
        let encrypted = EncryptedTable::open(
            file,
            self.keys.encryption_key(),
            Context::new("table", &table_name(table.name, cycle)),
        )
        .map_err(|e| StoreError::io(&path, e))?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(encrypted)?;
        let total =
            usize::try_from(builder.metadata().file_metadata().num_rows()).map_err(|_| {
                StoreError::Integrity(format!("{} has an invalid row count", file_id(&path)))
            })?;
        ranges.sort_unstable_by_key(|(_, r)| r.first_row);
        let mut selected = 0;
        let mut end: usize = 0;
        let mut spans = Vec::new();
        let mut slices = Vec::with_capacity(ranges.len());
        for (device, range) in ranges {
            if range.version != version
                || range
                    .first_row
                    .checked_add(range.rows)
                    .is_none_or(|last| last > total as u64)
            {
                return Err(StoreError::Integrity(format!(
                    "{} rows {} and {} after it of cycle {} are outside the file or have another schema",
                    table.name, range.first_row, range.rows, cycle
                )));
            }
            let start = range.first_row as usize;
            let len = range.rows as usize;
            // Sorted requests can overlap or repeat. Keep every caller's
            // slice while requesting each source row at most once.
            let offset = selected - end.saturating_sub(start);
            slices.push((device, offset, len));
            let unseen = start.max(end);
            if start + len > unseen {
                end = start + len;
                spans.push(unseen..end);
                selected += end - unseen;
            }
        }
        let builder = if selected == total {
            builder
        } else {
            builder.with_row_selection(RowSelection::from_consecutive_ranges(
                spans.into_iter(),
                total,
            ))
        };
        let reader = builder.build()?;
        let schema =
            table
                .arrow_schema_of_version(version)
                .ok_or_else(|| StoreError::SchemaVersion {
                    table: table.name.to_string(),
                    found: version,
                    expected: table.version,
                })?;
        let mut batches = Vec::new();
        for b in reader {
            batches.push(b?);
        }
        if let Some(b) = batches.first()
            && b.schema() != schema
        {
            return Err(StoreError::Integrity(format!(
                "{} has a schema that is not the schema of version {}",
                file_id(&path),
                version
            )));
        }
        let batch = arrow_select::concat::concat_batches(&schema, &batches)?;
        if batch.num_rows() != selected {
            return Err(StoreError::Integrity(format!(
                "{} returned an incomplete table selection",
                file_id(&path)
            )));
        }
        let batch = if version == table.version {
            batch
        } else {
            table.upgrade(&batch)?
        };
        Ok(slices
            .into_iter()
            .map(|(device, offset, len)| (device.to_owned(), batch.slice(offset, len)))
            .collect())
    }
}

impl<'a> Cycle<'a> {
    pub fn number(&self) -> u64 {
        self.cycle
    }

    /// The snapshot that the cycle builds on.
    pub fn base(&self) -> Option<&Snapshot> {
        self.base.as_ref()
    }

    /// Adds the update of a device. A second update of the same device
    /// replaces the first, and an update cancels a removal of the device in
    /// this cycle.
    pub fn add(&mut self, update: DeviceUpdate) -> Result<(), StoreError> {
        self.add_with_bgp(update, None)
    }

    /// Adds an update with the BGP mode requested for these sections.
    pub fn add_with_bgp(
        &mut self,
        update: DeviceUpdate,
        capture_bgp: Option<CaptureBgp>,
    ) -> Result<(), StoreError> {
        self.add_with_bgp_batches(update, capture_bgp, || Ok(None))
    }

    /// Like [`Self::add_with_bgp`], with additional batches for each section
    /// in table and contributor order. Each section ends with `None`, even
    /// for zero rows. A failed batch leaves the previous update in place.
    pub fn add_with_bgp_batches(
        &mut self,
        update: DeviceUpdate,
        capture_bgp: Option<CaptureBgp>,
        next: impl FnMut() -> Result<Option<Vec<Row>>, StoreError>,
    ) -> Result<(), StoreError> {
        self.add_capture_batches(update, capture_bgp, None, next)
    }

    /// Like [Self::add_with_bgp_batches], with the API site or enterprise
    /// that selected this device's data. The previous scope cannot supply
    /// omitted tables when the selector or its server changes.
    pub fn add_capture_batches(
        &mut self,
        mut update: DeviceUpdate,
        capture_bgp: Option<CaptureBgp>,
        console_site: Option<String>,
        next: impl FnMut() -> Result<Option<Vec<Row>>, StoreError>,
    ) -> Result<(), StoreError> {
        self.rows.add(
            self.store,
            &update.device,
            std::mem::take(&mut update.tables),
            next,
        )?;
        self.removed.remove(&update.device);
        self.updates.insert(
            update.device.clone(),
            CaptureUpdate {
                update,
                capture_bgp,
                console_site,
            },
        );
        Ok(())
    }

    /// Sets the version of the inventory database that the cycle read. The
    /// snapshot manifest records it.
    pub fn set_inventory_version(&mut self, version: Option<u64>) {
        self.inventory_version = version;
    }

    /// Replace the inventory placement even on a cycle with no new reads.
    pub fn set_sites(&mut self, sites: BTreeMap<String, String>) {
        self.write_unchanged |= self.sites != sites;
        self.sites = sites;
    }

    /// Makes [`Cycle::prepare`] write a snapshot also when no device
    /// changed and no device is removed.
    pub fn write_unchanged(&mut self) {
        self.write_unchanged = true;
    }

    /// Removes a device from the snapshot of this cycle and from the
    /// snapshots after it, until a later cycle adds the device again. It
    /// drops an update of the device in this cycle. A device that the base
    /// does not have needs no removal, and the call does nothing for it.
    pub fn remove(&mut self, device: &str) {
        self.updates.remove(device);
        self.rows.remove(device);
        self.sites.remove(device);
        if self
            .base
            .as_ref()
            .is_some_and(|s| s.devices.contains_key(device))
        {
            self.removed.insert(device.to_string());
        }
    }

    /// Writes the table files, the device manifests and the snapshot
    /// manifest. A device manifest that differs from the base in no more
    /// than the collection time is not written. The snapshot manifest lists
    /// the removed devices, and a checkpoint leaves them out. If no device
    /// changed, no device is removed and [`Cycle::write_unchanged`] was not
    /// called, the cycle writes nothing and gives `None`. If another writer
    /// wrote a table file or the snapshot manifest of the same cycle number,
    /// the cycle fails with [`StoreError::Conflict`].
    pub fn prepare(mut self) -> Result<Option<Prepared<'a>>, StoreError> {
        let store = self.store;
        let prev = |d: &str| self.base.as_ref().and_then(|s| s.devices.get(d));
        let mut manifests: BTreeMap<String, DeviceManifest> = BTreeMap::new();
        for (
            d,
            CaptureUpdate {
                update: u,
                capture_bgp,
                console_site,
            },
        ) in self.updates
        {
            let tables = prev(&d)
                .filter(|m| {
                    m.vendor == u.vendor
                        && m.console_site == console_site
                        && (console_site.is_none() || m.management_address == u.management_address)
                })
                .map(|m| m.tables.clone())
                .unwrap_or_default();
            manifests.insert(
                d,
                DeviceManifest {
                    device: u.device,
                    vendor: u.vendor,
                    collected_at: u.collected_at,
                    sections: u.sections,
                    tables,
                    management_address: u.management_address,
                    console_site,
                    ssh_host_key: u.ssh_host_key,
                    other_names: u.other_names,
                    ha: u.ha,
                    capture_bgp,
                },
            );
        }
        self.rows.write(store, self.cycle, &mut manifests)?;
        let changed: BTreeMap<String, DeviceManifest> = manifests
            .into_iter()
            .filter(|(d, m)| prev(d).is_none_or(|p| m.differs(p)))
            .collect();
        if changed.is_empty() && self.removed.is_empty() && !self.write_unchanged {
            return Ok(None);
        }

        let mut files = Vec::with_capacity(changed.len());
        let mut names = BTreeMap::new();
        for (d, m) in &changed {
            let bytes = serde_json::to_vec_pretty(m)?;
            let name = store.keys.hash(&bytes);
            let id = name.to_string();
            let path = store.dir.join("devices").join(&id);
            if !path.try_exists().map_err(|e| StoreError::io(&path, e))? {
                files.push((
                    path,
                    Context::new("device", &id).seal(store.keys.encryption_key(), &bytes)?,
                ));
            }
            names.insert(d.clone(), name);
        }
        write_all_once(&files)?;

        let checkpoint = self.base.is_none() || self.cycle.is_multiple_of(CHECKPOINT_INTERVAL);
        let mut devices: BTreeMap<String, DeviceManifest> = self
            .base
            .as_ref()
            .map(|s| s.devices.clone())
            .unwrap_or_default();
        devices.retain(|d, _| !self.removed.contains(d));
        devices.extend(changed);
        if checkpoint {
            for (d, m) in &devices {
                if !names.contains_key(d) {
                    let bytes = serde_json::to_vec_pretty(m)?;
                    names.insert(d.clone(), store.keys.hash(&bytes));
                }
            }
        }
        let manifest = SnapshotManifest {
            cycle: self.cycle,
            time: self.time,
            parent: self.base.as_ref().map(|s| s.manifest.cycle),
            checkpoint,
            schemas: TABLES
                .iter()
                .map(|t| (t.name.to_string(), t.version))
                .collect(),
            devices: names,
            removed: self.removed,
            inventory_version: self.inventory_version,
            sites: self.sites,
        };
        write_cycle_file(
            &store.snapshot_path(self.cycle),
            &store.seal_snapshot(&manifest)?,
        )?;
        Ok(Some(Prepared {
            _stage: self.stage,
            store,
            snapshot: Snapshot { manifest, devices },
        }))
    }
}

impl Prepared<'_> {
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// Makes the snapshot the newest snapshot of the store.
    pub fn publish(self) -> Result<Snapshot, StoreError> {
        // Each publisher opens a separate handle, including publishers
        // sharing one Store. Only the parent check and HEAD rename need
        // serialization. The prepared files remain immutable on conflict.
        let path = self.store.dir.join("PUBLISH");
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| StoreError::io(&path, e))?;
        lock.lock().map_err(|e| StoreError::io(&path, e))?;
        let head = self.store.head()?;
        if head != self.snapshot.manifest.parent {
            return Err(StoreError::Conflict(format!(
                "snapshot {} was prepared for parent {:?}, current head is {head:?}",
                self.snapshot.manifest.cycle, self.snapshot.manifest.parent
            )));
        }
        // Blobs may have been stored before begin. A prune in that interval
        // can remove a blob even when the update only reuses its hash.
        let mut blobs = BTreeSet::new();
        let mut dirs = BTreeSet::from([
            self.store.dir.join("blobs"),
            self.store.dir.join("devices"),
            self.store.dir.join("snapshots"),
        ]);
        for device in self.snapshot.devices.values() {
            for hash in device.sections.iter().filter_map(|s| s.blob) {
                if blobs.insert(hash) && !self.store.blob_path(&hash).is_file() {
                    return Err(StoreError::NotFound(hash.to_string()));
                }
            }
            for (name, table) in &device.tables {
                let path = self.store.table_path(name, table.cycle);
                if !path.is_file() {
                    return Err(StoreError::NotFound(file_id(&path)));
                }
                if table.cycle == self.snapshot.manifest.cycle {
                    dirs.insert(self.store.dir.join("tables").join(name));
                }
            }
        }
        if self.store.snapshot(self.snapshot.manifest.cycle)? != self.snapshot {
            return Err(StoreError::Integrity("the staged snapshot changed".into()));
        }
        #[cfg(unix)]
        for dir in dirs {
            sync_directory(&dir)?;
        }
        write_replace(
            &self.store.dir.join("HEAD"),
            &seal_head(self.store.keys(), Some(self.snapshot.manifest.cycle))?,
        )?;
        Ok(self.snapshot)
    }
}
