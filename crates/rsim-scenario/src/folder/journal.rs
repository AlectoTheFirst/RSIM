//! The JSON file commits a byte range of a private append-only file.
//! Bucket links point backwards. They let a new process find an entry,
//! receipt, revision or slot node without replaying the changes. Only the
//! small directory of bucket heads is rewritten. An interrupted append
//! cannot affect any previously committed pointer.
use super::{Folder, error, io, owner_file};
use crate::file::{Entry, File, Replay, Revision, Slot, VERSION};
use crate::history::{History, Root, Select, Source, View};
use crate::store::unknown;
use rsim_contract::error::QueryError;
use rsim_contract::scenario::{RevisionOut, ScenarioMeta};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    rsim_folder: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    checksum: String,
    name: String,
    description: Option<String>,
    #[serde(default)]
    suites: Vec<String>,
    head: usize,
    end: u64,
    buckets: Vec<u64>,
    commit: String,
}

#[derive(Deserialize)]
struct Record {
    number: usize,
    header: Revision,
    root: Option<String>,
    slots: usize,
    hash: String,
}

impl Record {
    fn summary(&self, name: &str) -> RevisionOut {
        RevisionOut {
            revision: format!("r{}", self.number),
            base: self.header.base.clone(),
            author: self.header.author.clone(),
            action: self.header.action.clone(),
            twin: format!("{}~{name}~{}", self.header.base, self.hash),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum Node {
    Leaf {
        position: u64,
        entry: String,
        enabled: bool,
    },
    Branch {
        l: String,
        r: String,
    },
}

pub(super) enum StoredFile {
    Inline(File),
    Indexed(Log),
}

pub(super) struct Log {
    path: PathBuf,
    file: std::fs::File,
    head: Head,
}

fn invalid(e: impl std::fmt::Display) -> QueryError {
    error(format!("scenario history: {e}"))
}

// Never mistake another application’s hidden file for disposable data.
const MAGIC: &[u8] = b"rsim scenario history 1\n";
const BUCKETS: usize = 256;
const HEADER: u64 = 8 + 8 + 32 + 32 + 16;

fn word(header: &[u8]) -> u64 {
    u64::from_le_bytes(header[..8].try_into().expect("fixed size field"))
}

impl Folder {
    pub(super) fn data_path(&self, name: &str) -> PathBuf {
        self.path.join(format!(".{name}.history"))
    }

    pub(super) fn stored(&self, name: &str) -> Result<Option<StoredFile>, QueryError> {
        let path = self.file(name);
        let text = match std::fs::read(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(&path, e)),
        };
        #[derive(Deserialize)]
        struct Version {
            rsim_folder: Option<u32>,
        }
        let version: Version = serde_json::from_slice(&text).map_err(invalid)?;
        let Some(1) = version.rsim_folder else {
            let file: File = serde_json::from_slice(&text)
                .map_err(|e| error(format!("{}: {e}", path.display())))?;
            file.check().map_err(invalid)?;
            if file.name != name {
                return Err(invalid("wrong scenario name"));
            }
            return Ok(Some(StoredFile::Inline(file)));
        };
        let mut head: Head = serde_json::from_slice(&text).map_err(invalid)?;
        let checksum = std::mem::take(&mut head.checksum);
        if checksum
            != blake3::hash(&serde_json::to_vec(&head).map_err(invalid)?)
                .to_hex()
                .as_str()
        {
            return Err(invalid("bad directory checksum"));
        }
        if head.name != name
            || head.head == 0
            || head.end < MAGIC.len() as u64 + 32
            || head.buckets.len() != BUCKETS
            || head.buckets.iter().any(|&p| p > head.end - 32)
        {
            return Err(invalid("bad directory"));
        }
        let path = self.data_path(name);
        if !self.owned_data(name)? {
            return Err(invalid("missing scenario history"));
        }
        let mut file = std::fs::File::open(&path).map_err(|e| io(&path, e))?;
        let size = file.metadata().map_err(|e| io(&path, e))?.len();
        if size < head.end {
            return Err(invalid("truncated file"));
        }
        // A restored head and history may be from different backups,
        // even if the record counts and file sizes happen to agree.
        let mut commit = [0u8; 32];
        file.seek(SeekFrom::Start(head.end - 32))
            .and_then(|_| file.read_exact(&mut commit))
            .map_err(invalid)?;
        if blake3::Hash::from_bytes(commit).to_hex().as_str() != head.commit {
            return Err(invalid("scenario head and history do not match"));
        }
        Ok(Some(StoredFile::Indexed(Log { path, file, head })))
    }

    pub(super) fn current(&self, name: &str) -> Result<StoredFile, QueryError> {
        if !rsim_contract::scenario::is_scenario_name(name)
            || !self.path.try_exists().map_err(|e| io(&self.path, e))?
        {
            return Err(unknown(name));
        }
        let _dir = self.publication_lock()?;
        self.stored(name)?.ok_or_else(|| unknown(name))
    }

    fn owned_data(&self, name: &str) -> Result<bool, QueryError> {
        let path = self.data_path(name);
        let info = match std::fs::symlink_metadata(&path) {
            Ok(info) => info,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(io(&path, e)),
        };
        if !info.is_file() {
            return Ok(false);
        }
        let mut file = std::fs::File::open(&path).map_err(|e| io(&path, e))?;
        let mut magic = [0; MAGIC.len()];
        Ok(file.read_exact(&mut magic).is_ok() && magic == MAGIC)
    }

    pub(super) fn discard_data(&self, name: &str) -> Result<(), QueryError> {
        let path = self.data_path(name);
        if !self.owned_data(name)? {
            return Ok(());
        }
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(&path, e)),
        }
    }

    // Inline histories cost less than opening and syncing a second file.
    // Once they outgrow one page, convert once, before publishing the head.
    pub(super) fn promote(&self, dir: &std::fs::File, file: File) -> Result<(), QueryError> {
        let name = file.name.clone();
        let data = History::from_file(file)?.parameters();
        let path = self.data_path(&name);
        if !self.owned_data(&name)? && std::fs::symlink_metadata(&path).is_ok() {
            return Err(invalid("the history path is occupied"));
        }
        // Reuse the name lock's reserved temporary path. The data rename
        // frees it before the head is staged.
        let tmp = self.path.join(format!(".{name}.tmp"));
        let mut head = Head {
            rsim_folder: 1,
            checksum: String::new(),
            name: name.clone(),
            description: None,
            suites: vec![],
            head: 0,
            end: MAGIC.len() as u64,
            commit: String::new(),
            buckets: vec![0; BUCKETS],
        };
        let mut out = owner_file(&tmp, true).map_err(|e| io(&tmp, e))?;
        out.write_all(MAGIC).map_err(invalid)?;
        append(&mut out, &mut head, data).map_err(invalid)?;
        std::fs::rename(&tmp, &path).map_err(|e| io(&path, e))?;
        self.sync(dir)?;
        self.publish_head(dir, &head)
    }

    fn publish_head(&self, dir: &std::fs::File, head: &Head) -> Result<(), QueryError> {
        let path = self.file(&head.name);
        let tmp = self.path.join(format!(".{}.tmp", head.name));
        self.stage(&tmp, &serde_json::to_vec(head).map_err(invalid)?)?;
        std::fs::rename(&tmp, &path).map_err(|e| io(&path, e))?;
        self.sync(dir)
    }
}

// Stored positions are the end offset of a record. The fixed trailer
// lets an unrelated lookup skip even a very large layer without reading it.
fn append(out: &mut std::fs::File, head: &mut Head, mut data: Value) -> std::io::Result<()> {
    out.seek(SeekFrom::Start(head.end))?;
    let mut commit = blake3::Hasher::new();
    commit.update(head.commit.as_bytes());
    let manifest = &mut data["manifest"];
    head.head = serde_json::from_value(manifest["head"].take())?;
    head.suites = serde_json::from_value(
        manifest
            .get_mut("suites")
            .map_or_else(|| Value::Array(vec![]), Value::take),
    )?;
    head.description = serde_json::from_value(manifest["description"].take())?;
    let mut put = |key: String, value: &Value| -> std::io::Result<()> {
        let hash = blake3::hash(key.as_bytes());
        let bucket = &mut head.buckets[usize::from(hash.as_bytes()[0])];
        let bytes = serde_json::to_vec(&(&key, value))?;
        let mut trailer = [0u8; HEADER as usize];
        trailer[..8].copy_from_slice(&bucket.to_le_bytes());
        trailer[8..16].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        trailer[16..48].copy_from_slice(hash.as_bytes());
        let mut check = blake3::Hasher::new();
        check.update(&trailer[..48]).update(&bytes);
        trailer[48..80].copy_from_slice(check.finalize().as_bytes());
        let header = blake3::hash(&trailer[..80]);
        trailer[80..].copy_from_slice(&header.as_bytes()[..16]);
        commit.update(&trailer);
        out.write_all(&bytes)?;
        out.write_all(&trailer)?;
        head.end += bytes.len() as u64 + HEADER;
        *bucket = head.end;
        Ok(())
    };
    for kind in ["nodes", "entries", "keys"] {
        for (k, v) in data[kind].as_object().expect("history map") {
            put(format!("{kind}/{k}"), v)?;
        }
    }
    for r in data["revisions"].as_array().expect("revision records") {
        put(format!("r/{}", r["number"]), r)?;
    }
    let commit = commit.finalize();
    out.write_all(commit.as_bytes())?;
    head.commit = commit.to_hex().to_string();
    head.end += 32;
    head.checksum = blake3::hash(&serde_json::to_vec(&head)?)
        .to_hex()
        .to_string();
    out.set_len(head.end)?;
    out.sync_all()
}

impl Log {
    pub(super) fn commit(
        mut self,
        folder: &Folder,
        dir: &std::fs::File,
        data: Value,
    ) -> Result<(), QueryError> {
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .open(&self.path)
            .map_err(|e| io(&self.path, e))?;
        // A reintroduced entry may already be reachable from an older
        // revision. Reject a conflicting value before making it visible.
        let mut data = data;
        if let Some(entries) = data["entries"].as_object_mut() {
            let mut existing = Vec::new();
            for (id, new) in entries.iter() {
                if let Some(old) = self.lookup::<Value>(&format!("entries/{id}"))? {
                    if &old != new {
                        return Err(invalid("conflicting entry"));
                    }
                    existing.push(id.clone());
                }
            }
            for id in existing {
                entries.remove(&id);
            }
        }
        append(&mut out, &mut self.head, data).map_err(|e| io(&self.path, e))?;
        folder.publish_head(dir, &self.head)
    }

    fn record(
        &mut self,
        at: &mut u64,
        hash: Option<blake3::Hash>,
    ) -> Result<Option<(String, Value)>, QueryError> {
        let trailer = at
            .checked_sub(HEADER)
            .ok_or_else(|| invalid("missing record"))?;
        let mut h = [0; HEADER as usize];
        self.file
            .seek(SeekFrom::Start(trailer))
            .and_then(|_| self.file.read_exact(&mut h))
            .map_err(invalid)?;
        if blake3::hash(&h[..80]).as_bytes()[..16] != h[80..] {
            return Err(invalid("bad record link checksum"));
        }
        let size = word(&h[8..]);
        let start = trailer
            .checked_sub(size)
            .ok_or_else(|| invalid("bad record size"))?;
        *at = word(&h);
        if *at > start {
            return Err(invalid("invalid record link"));
        }
        if hash.is_some_and(|k| k.as_bytes() != &h[16..48]) {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        self.file
            .seek(SeekFrom::Start(start))
            .and_then(|_| {
                Read::by_ref(&mut self.file)
                    .take(size)
                    .read_to_end(&mut bytes)
            })
            .map_err(invalid)?;
        let mut check = blake3::Hasher::new();
        check.update(&h[..48]).update(&bytes);
        if check.finalize().as_bytes() != &h[48..80] {
            return Err(invalid("bad checksum"));
        }
        Ok(Some(serde_json::from_slice(&bytes).map_err(invalid)?))
    }

    fn lookup<T: DeserializeOwned>(&mut self, key: &str) -> Result<Option<T>, QueryError> {
        let hash = blake3::hash(key.as_bytes());
        let mut at = self.head.buckets[usize::from(hash.as_bytes()[0])];
        while at != 0 {
            if let Some((k, v)) = self.record(&mut at, Some(hash))?
                && k == key
            {
                return serde_json::from_value(v).map(Some).map_err(invalid);
            }
        }
        Ok(None)
    }

    fn get<T: DeserializeOwned>(&mut self, key: &str) -> Result<T, QueryError> {
        self.lookup(key)?.ok_or_else(|| invalid("missing record"))
    }

    fn revision(&mut self, n: usize) -> Result<Record, QueryError> {
        let r: Record = self.get(&format!("r/{n}"))?;
        if r.number != n || !r.header.layers.is_empty() {
            return Err(invalid("invalid revision header"));
        }
        Ok(r)
    }

    fn root(
        r: &Record,
        mut node: impl FnMut(&str) -> Result<Node, QueryError>,
    ) -> Result<Root, QueryError> {
        let mut stack = Vec::new();
        if let Some(id) = &r.root {
            stack.push((id.clone(), 0))
        }
        let mut slots = vec![];
        let mut positions = vec![];
        while let Some((id, d)) = stack.pop() {
            if d > 64 || slots.len() >= r.slots {
                return Err(invalid("invalid slot tree"));
            }
            match node(&id)? {
                Node::Leaf {
                    position,
                    entry,
                    enabled,
                } => {
                    if positions.last().is_some_and(|p| *p >= position) {
                        return Err(invalid("unordered leaf"));
                    }
                    slots.push(Slot {
                        key: entry,
                        enabled,
                    });
                    positions.push(position);
                }
                Node::Branch { l, r } => {
                    stack.push((r, d + 1));
                    stack.push((l, d + 1))
                }
            }
        }
        if slots.len() != r.slots {
            return Err(invalid("incorrect slot count"));
        }
        Root::restore(&positions, &slots, r.root.as_deref())
    }

    fn empty(&self) -> File {
        File {
            rsim_scenario: VERSION,
            name: self.head.name.clone(),
            description: self.head.description.clone(),
            suites: self.head.suites.clone(),
            pool: BTreeMap::new(),
            revisions: vec![],
            keys: BTreeMap::new(),
        }
    }

    pub(super) fn select(&mut self, req: Select<'_>) -> Result<(View, Source), QueryError> {
        let total = self.head.head;
        let mut file = self.empty();
        let mut replay = None;
        if let Some(k) = req.key
            && let Some(v) = self.lookup::<Replay>(&format!("keys/{k}"))?
        {
            file.keys.insert(
                k.to_owned(),
                Replay {
                    request: v.request.clone(),
                    revision: 0,
                },
            );
            replay = Some(v)
        }
        let number = req.number(&file.name, total, replay.as_ref())?;
        let r = self.revision(number)?;
        let root = if req.receipt && replay.is_some() {
            Root::default()
        } else {
            Self::root(&r, |id| self.get(&format!("nodes/{id}")))?
        };
        let layers = root.slots();
        for slot in &layers {
            if !file.pool.contains_key(&slot.key) {
                let entry: Entry = self.get(&format!("entries/{}", slot.key))?;
                file.pool.insert(slot.key.clone(), entry);
            }
        }
        file.revisions.push(Revision { layers, ..r.header });
        file.check().map_err(invalid)?;
        let mut history = vec![];
        if req.history {
            let end = if req.revert && replay.is_none() {
                total
            } else {
                number
            };
            for n in 1..=end {
                history.push(self.revision(n)?.summary(&file.name))
            }
        }
        let view = View {
            file,
            number,
            total,
            slots: r.slots,
            history,
            meta: ScenarioMeta::default(),
        };
        let source = Source::new(&view, root);
        Ok((view, source))
    }

    pub(super) fn materialize(&mut self) -> Result<File, QueryError> {
        let mut file = self.empty();
        // An explicit export needs all records. Read each node once
        // instead of seeking to it again for every historical reference.
        let mut nodes = BTreeMap::<String, Node>::new();
        for mut at in self.head.buckets.clone() {
            while at != 0 {
                let Some((k, v)) = self.record(&mut at, None)? else {
                    continue;
                };
                if let Some(id) = k.strip_prefix("nodes/") {
                    nodes
                        .entry(id.to_owned())
                        .or_insert(serde_json::from_value(v).map_err(invalid)?);
                } else if let Some(id) = k.strip_prefix("entries/") {
                    let entry: Entry = serde_json::from_value(v).map_err(invalid)?;
                    if file
                        .pool
                        .insert(id.to_owned(), entry.clone())
                        .is_some_and(|old| old != entry)
                    {
                        return Err(invalid("conflicting entry"));
                    }
                } else if let Some(id) = k.strip_prefix("keys/") {
                    file.keys
                        .entry(id.to_owned())
                        .or_insert(serde_json::from_value(v).map_err(invalid)?);
                }
            }
        }
        for n in 1..=self.head.head {
            let r = self.revision(n)?;
            file.revisions.push(Revision {
                layers: Self::root(&r, |id| {
                    nodes
                        .get(id)
                        .cloned()
                        .ok_or_else(|| invalid("missing node"))
                })?
                .slots(),
                ..r.header
            });
        }
        file.check().map_err(invalid)?;
        Ok(file)
    }
}

#[cfg(test)]
mod tests;
