//! Evidence is signed independently of the adjacent legacy keys. A valid
//! blob tag establishes consistency only. The reviewer owns the disposition
//! of every stored cycle, including checkpoints outside the HEAD chain.
use crate::{Failure::*, Result, require};
use aws_lc_rs::digest::{Context, SHA256};
use rsim_store::{
    Class, DeviceManifest, Format, Hash as Id, SectionEntry, SectionStatus, SnapshotManifest,
    Store, TableRef,
    codec::{Digest, sha256},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
};

const COUNT: usize = 2_000_000;
pub const MAX_FILE: u64 = 512 * 1024 * 1024;
const MAX_TREE_DEPTH: usize = 12;
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub files: u64,
    pub bytes: u64,
    pub digest: Id,
}

/// Inventory ordinary files in relative byte order. No timestamps, path
/// traversal, aliases, symbolic links, hard links or special files.
pub fn inventory(root: &Path) -> Result<Inventory> {
    fn walk(
        base: &Path,
        dir: &Path,
        depth: usize,
        paths: &mut Vec<std::path::PathBuf>,
    ) -> Result<()> {
        require(depth <= MAX_TREE_DEPTH, Budget)?;
        let entries = fs::read_dir(dir).map_err(|_| Source)?;
        for item in entries {
            require(paths.len() < COUNT, Budget)?;
            let entry = item.map_err(|_| Source)?;
            let path = entry.path();
            let kind = entry.file_type().map_err(|_| Source)?;
            if kind.is_dir() {
                walk(base, &path, depth + 1, paths)?;
                continue;
            }
            require(kind.is_file(), Source)?;
            paths.push(path.strip_prefix(base).map_err(|_| Source)?.to_owned());
        }
        Ok(())
    }
    require(
        root.is_absolute() && root.canonicalize().map_err(|_| Source)? == root,
        Source,
    )?;
    let mut paths = Vec::new();
    walk(root, root, 0, &mut paths)?;
    paths.sort_unstable_by(|a, b| {
        a.as_os_str()
            .as_encoded_bytes()
            .cmp(b.as_os_str().as_encoded_bytes())
    });
    let mut digest = Context::new(&SHA256);
    digest.update(b"rsim.convert.source.v1\0");
    let mut bytes = 0u64;
    let mut scratch = zeroize::Zeroizing::new(vec![0u8; 65536]);
    for path in &paths {
        let mut file = regular(&root.join(path), MAX_FILE)?;
        let size = file.metadata().map_err(|_| Source)?.len();
        let name = path.as_os_str().as_encoded_bytes();
        let mut hash = Context::new(&SHA256);
        let mut count = 0u64;
        loop {
            let n = file.read(&mut scratch).map_err(|_| Source)?;
            if n == 0 {
                break;
            }
            hash.update(&scratch[..n]);
            count += n as u64;
            require(count <= size, Source)?;
        }
        require(count == size, Source)?;
        digest.update(&(name.len() as u64).to_be_bytes());
        digest.update(name);
        digest.update(&size.to_be_bytes());
        digest.update(hash.finish().as_ref());
        bytes = bytes.checked_add(size).ok_or(Budget)?;
    }
    Ok(Inventory {
        files: paths.len() as u64,
        bytes,
        digest: Id(digest.finish().as_ref().try_into().map_err(|_| Integrity)?),
    })
}

pub fn regular(path: &Path, limit: u64) -> Result<File> {
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
    let file = File::from(
        openat2(
            CWD,
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map_err(|_| Source)?,
    );
    let meta = file.metadata().map_err(|_| Source)?;
    require(
        path.is_absolute() && meta.is_file() && meta.nlink() == 1,
        Source,
    )?;
    require(meta.len() <= limit, Budget)?;
    Ok(file)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub version: u32,
    pub source: Inventory,
    pub destination: [u8; 16],
    pub genesis: Id,
    pub writer_fence: Id,
    pub rollback_receipt: Id,
    pub provenance: Id,
    pub approver: [u8; 16],
    pub window_seconds: u64,
    pub migration_seconds: u64,
    pub rollback_seconds: u64,
    pub capacity: Capacity,
    pub cycles: BTreeMap<u64, Disposition>,
    pub manifests: BTreeMap<Id, DeviceProof>,
    pub rules: BTreeMap<Id, Rule>,
    pub references: Id,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capacity {
    pub available: u64,
    pub destination: u64,
    pub rollback: u64,
    pub staging: u64,
    pub indexes: u64,
    pub temporary: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
pub enum Disposition {
    Retain {
        manifest: Id,
        receipt: Id,
        scope: Id,
        limitations: Id,
    },
    Quarantine {
        reason: Id,
        owner_decision: Id,
        dependents: Id,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceProof {
    pub trust_revision: u64,
    pub trust_receipt: Id,
    pub sections: BTreeMap<String, Id>,
}

/// The signed selection points to one exact revision. Equal output under
/// several sets of rules does not select a revision.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub release: Id,
    pub classifier_revision: Id,
    pub extractor_revision: Id,
    pub schemas: Vec<(String, u32)>,
    pub optional: bool,
    pub classifier: Id,
    pub extractor: Id,
    pub vendor: String,
    pub section: String,
    pub command: String,
    pub class: Class,
    pub format: Format,
    pub canonicalization: u32,
    pub volatile: Vec<String>,
    pub keep: Vec<String>,
    pub selection_receipt: Id,
}

pub(crate) fn identity<T: Serialize>(v: &T) -> Result<Id> {
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(v).map_err(|_| Integrity)?);
    Ok(Id(sha256(&bytes)))
}
fn present(h: Id) -> bool {
    h.0 != [0; 32]
}
impl Rule {
    pub fn new_change(&self, naming: &Digest, raw: &[u8]) -> Result<Id> {
        let volatile: Vec<_> = self.volatile.iter().map(String::as_str).collect();
        let data = zeroize::Zeroizing::new(
            rsim_store::strip_volatile(self.format, raw, &volatile).map_err(|_| Rules)?,
        );
        if self.keep.is_empty() || self.format != Format::Json {
            return Ok(Id(*blake3::keyed_hash(naming, &data).as_bytes()));
        }
        let keep: Vec<_> = self.keep.iter().map(String::as_str).collect();
        let value =
            rsim_store::keep_only(&serde_json::from_slice(&data).map_err(|_| Rules)?, &keep);
        let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&value).map_err(|_| Rules)?);
        let normalized = zeroize::Zeroizing::new(
            rsim_store::canonical(Format::Json, &bytes).map_err(|_| Rules)?,
        );
        Ok(Id(*blake3::keyed_hash(naming, &normalized).as_bytes()))
    }

    pub fn revisions(&self) -> Result<(Id, Id)> {
        fn field(bytes: &mut Vec<u8>, text: &str) {
            bytes.extend_from_slice(&(text.len() as u64).to_be_bytes());
            bytes.extend_from_slice(text.as_bytes());
        }
        let mut class = b"rsim.classifier.v2\0".to_vec();
        class.extend_from_slice(&self.classifier_revision.0);
        for value in [&self.vendor, &self.section, &self.command] {
            field(&mut class, value)
        }
        class.push(match self.class {
            Class::Configuration => 1,
            Class::Observation => 2,
            Class::Volatile => 3,
        });
        class.push(match self.format {
            Format::Json => 1,
            Format::Text => 2,
        });
        class.push(u8::from(self.optional));
        for patterns in [&self.volatile, &self.keep] {
            class.extend_from_slice(&(patterns.len() as u64).to_be_bytes());
            for value in patterns {
                field(&mut class, value)
            }
        }
        let mut extract = b"rsim.extractor.v2\0".to_vec();
        extract.extend_from_slice(&self.extractor_revision.0);
        for (name, version) in &self.schemas {
            require(
                rsim_store::table(name)
                    .and_then(|v| v.columns_of(*version))
                    .is_some(),
                Rules,
            )?;
            field(&mut extract, name);
            extract.extend_from_slice(&version.to_be_bytes());
        }
        Ok((Id(sha256(&class)), Id(sha256(&extract))))
    }
    pub fn applies(&self, vendor: &str, entry: &SectionEntry) -> bool {
        self.canonicalization == 1
            && present(self.classifier_revision)
            && present(self.extractor_revision)
            && self.revisions() == Ok((self.classifier, self.extractor))
            && self.vendor == vendor
            && self.section == entry.name
            && self.command == entry.command
            && self.class == entry.class
            && self.format == entry.format
            && [
                self.classifier,
                self.extractor,
                self.release,
                self.selection_receipt,
            ]
            .into_iter()
            .all(present)
            && (self.keep.is_empty() || self.format == Format::Json)
            && [&self.keep, &self.volatile].iter().all(|list| {
                list.len() <= 4096
                    && list.iter().all(|s| !s.is_empty() && s.len() <= 4096)
                    && list.iter().collect::<BTreeSet<_>>().len() == list.len()
            })
    }
    pub fn changed(&self, keys: &rsim_store::Keys, data: &[u8]) -> Result<Id> {
        let volatile: Vec<_> = self.volatile.iter().map(String::as_str).collect();
        let keep: Vec<_> = self.keep.iter().map(String::as_str).collect();
        rsim_store::change_hash_kept(keys, self.format, data, &volatile, &keep).map_err(|_| Rules)
    }
}

pub struct Cycle {
    pub manifest: SnapshotManifest,
    pub devices: BTreeMap<String, Id>,
}
/// Source table and cycle, then the exact row interval and source device.
pub type OriginalRanges = BTreeMap<(String, u64), BTreeMap<(u64, u64, String), Range>>;
pub struct History {
    pub cycles: Vec<Cycle>,
    pub devices: BTreeMap<Id, DeviceManifest>,
    pub uses: BTreeMap<Id, BTreeMap<Id, Option<Id>>>,
    pub ranges: OriginalRanges,
    pub quarantined: BTreeSet<u64>,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Range {
    pub device: String,
    pub blobs: BTreeSet<Id>,
    pub original: TableRef,
}

impl Evidence {
    pub fn validate(&self, site: [u8; 16], genesis: Digest) -> Result<()> {
        require(
            self.version == 1
                && site != [0; 16]
                && self.destination == site
                && self.genesis.0 == genesis
                && self.approver != [0; 16]
                && !self.cycles.is_empty()
                && [
                    self.source.digest,
                    self.genesis,
                    self.rollback_receipt,
                    self.writer_fence,
                    self.provenance,
                    self.references,
                ]
                .into_iter()
                .all(present)
                && self.writer_fence != self.rollback_receipt
                && self.source.files > 0,
            Provenance,
        )?;
        let s = &self.capacity;
        let mut needed = self.source.bytes;
        for v in [s.destination, s.staging, s.rollback, s.indexes, s.temporary] {
            require(v > 0, Budget)?;
            needed = needed.checked_add(v).ok_or(Budget)?;
        }
        require(
            needed <= s.available
                && self.migration_seconds > 0
                && self.rollback_seconds > 0
                && self
                    .migration_seconds
                    .checked_add(self.rollback_seconds)
                    .is_some_and(|t| t <= self.window_seconds),
            Budget,
        )?;
        for (id, rule) in &self.rules {
            require(identity(rule)? == *id, Rules)?;
        }
        Ok(())
    }

    pub fn inspect(&self, store: &Store) -> Result<History> {
        require(inventory(store.dir())? == self.source, Provenance)?;
        let mut files = BTreeSet::new();
        for entry in fs::read_dir(store.dir().join("snapshots")).map_err(|_| Source)? {
            let name = entry
                .map_err(|_| Source)?
                .file_name()
                .into_string()
                .map_err(|_| Source)?;
            let cycle: u64 = name.parse().map_err(|_| Source)?;
            require(
                name == format!("{cycle:020}") && files.insert(cycle),
                Source,
            )?;
        }
        require(
            files.iter().eq(self.cycles.keys())
                && store.head().map_err(|_| Source)? == files.last().copied(),
            Provenance,
        )?;
        let mut data = History {
            cycles: Vec::new(),
            devices: BTreeMap::new(),
            uses: BTreeMap::new(),
            ranges: BTreeMap::new(),
            quarantined: BTreeSet::new(),
        };
        for (&cycle, decision) in &self.cycles {
            match *decision {
                Disposition::Quarantine {
                    reason,
                    owner_decision,
                    dependents,
                } => {
                    require(
                        [reason, owner_decision, dependents]
                            .into_iter()
                            .all(present),
                        Provenance,
                    )?;
                    data.quarantined.insert(cycle);
                    continue;
                }
                Disposition::Retain {
                    manifest,
                    receipt,
                    scope,
                    limitations,
                } => {
                    require(
                        [manifest, receipt, scope, limitations]
                            .into_iter()
                            .all(present),
                        Provenance,
                    )?;
                    let file = store.dir().join(format!("snapshots/{cycle:020}"));
                    require(
                        sha256(&fs::read(file).map_err(|_| Source)?) == manifest.0,
                        Provenance,
                    )?;
                }
            }
            let m = store.snapshot_manifest(cycle).map_err(|_| Source)?;
            let previous = data.cycles.last();
            if let Some(old) = previous {
                require(
                    m.time / 1000 > old.manifest.time / 1000
                        && m.inventory_version.unwrap_or_default()
                            >= old.manifest.inventory_version.unwrap_or_default(),
                    Integrity,
                )?;
            }
            let mut active = if m.checkpoint {
                require(
                    m.removed.iter().all(|d| !m.devices.contains_key(d)),
                    Integrity,
                )?;
                BTreeMap::new()
            } else {
                let prior = previous.ok_or(Provenance)?;
                require(
                    cycle > 0
                        && m.parent == cycle.checked_sub(1)
                        && m.parent == Some(prior.manifest.cycle)
                        && !cycle.is_multiple_of(rsim_store::CHECKPOINT_INTERVAL),
                    Provenance,
                )?;
                prior.devices.clone()
            };
            for removed in &m.removed {
                require(
                    !m.devices.contains_key(removed)
                        && (m.checkpoint || active.remove(removed).is_some()),
                    Integrity,
                )?;
            }
            for (device, hash) in &m.devices {
                if !data.devices.contains_key(hash) {
                    let record = store.device_manifest(hash).map_err(|_| Integrity)?;
                    require(
                        record.device == *device
                            && !record.device.is_empty()
                            && !record.vendor.is_empty(),
                        Integrity,
                    )?;
                    self.device(&mut data, *hash, &record, cycle)?;
                    data.devices.insert(*hash, record);
                }
                require(data.devices[hash].device == *device, Integrity)?;
                active.insert(device.clone(), *hash);
            }
            require(
                m.schemas.iter().all(|(name, &v)| {
                    rsim_store::table(name)
                        .and_then(|t| t.columns_of(v))
                        .is_some()
                }),
                Rules,
            )?;
            data.cycles.push(Cycle {
                manifest: m,
                devices: active,
            });
        }
        self.complete(data)
    }

    pub(crate) fn complete(&self, data: History) -> Result<History> {
        require(
            !data.cycles.is_empty() && data.devices.keys().eq(self.manifests.keys()),
            Provenance,
        )?;
        for ranges in data.ranges.values() {
            let mut end = 0;
            let mut version = None;
            for ((from, _, _), r) in ranges {
                let from = *from;
                require(
                    end <= from && version.is_none_or(|v| v == r.original.version),
                    Integrity,
                )?;
                end = from.checked_add(r.original.rows).ok_or(Budget)?;
                version = Some(r.original.version);
            }
        }
        Ok(data)
    }

    pub(crate) fn device(
        &self,
        output: &mut History,
        id: Id,
        device: &DeviceManifest,
        cycle: u64,
    ) -> Result<()> {
        let proof = self.manifests.get(&id).ok_or(Provenance)?;
        require(
            present(proof.trust_receipt) && proof.sections.len() == device.sections.len(),
            Provenance,
        )?;
        let mut names = BTreeSet::new();
        let mut blobs = BTreeSet::new();
        for section in &device.sections {
            require(names.insert(&section.name), Rules)?;
            let &revision = proof.sections.get(&section.name).ok_or(Rules)?;
            require(
                self.rules
                    .get(&revision)
                    .is_some_and(|r| r.applies(&device.vendor, section)),
                Rules,
            )?;
            let captured = matches!(
                section.status,
                SectionStatus::Fresh | SectionStatus::Old { .. }
            );
            require(
                captured == section.blob.is_some()
                    && (captured || section.change_hash.is_none())
                    && (section.class != Class::Volatile || section.change_hash.is_none()),
                Integrity,
            )?;
            if let Some(blob) = section.blob {
                blobs.insert(blob);
                let rule = output
                    .uses
                    .entry(blob)
                    .or_default()
                    .entry(revision)
                    .or_default();
                if let Some(hash) = section.change_hash {
                    require(rule.is_none_or(|h| h == hash), Rules)?;
                    *rule = Some(hash);
                }
            }
        }
        for (name, r) in &device.tables {
            require(
                r.cycle <= cycle
                    && rsim_store::table(name)
                        .and_then(|s| s.columns_of(r.version))
                        .is_some(),
                Rules,
            )?;
            let ranges = output.ranges.entry((name.clone(), r.cycle)).or_default();
            let range = Range {
                device: device.device.clone(),
                blobs: blobs.clone(),
                original: r.clone(),
            };
            let index = (r.first_row, r.rows, range.device.clone());
            if let Some(old) = ranges.get_mut(&index) {
                require(
                    old.device == range.device && old.original == range.original,
                    Integrity,
                )?;
                old.blobs.retain(|id| range.blobs.contains(id));
            } else {
                ranges.insert(index, range);
            }
        }
        Ok(())
    }
}
