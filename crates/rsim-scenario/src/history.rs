//! Immutable slot trees for stored scenarios. The version-1 file remains
//! the interchange format. Only explicit materialization expands all roots.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::scenario::{RevisionOut, ScenarioBrief, ScenarioMeta, ScenarioOut};
use serde::Serialize;

mod archive;
pub use archive::restore_file;

use crate::file::{Entry, File, Replay, Revision, Slot, VERSION};
use crate::layers::{self, Plan};

fn corrupt(reason: impl Into<String>) -> QueryError {
    QueryError::new(ErrorCode::ScenarioStore, reason)
}

/// Slots have increasing positions within a root. Removing a slot leaves a
/// gap, so no later slot moves. Display labels always use traversal order.
#[derive(Clone, Debug)]
struct Node {
    id: String,
    first: u64,
    last: u64,
    count: usize,
    kind: Kind,
}

#[derive(Clone, Debug)]
enum Kind {
    Leaf(Slot),
    Branch(Arc<Node>, Arc<Node>),
}

#[derive(Serialize)]
#[serde(untagged)]
enum StoredNode<'a> {
    Leaf {
        position: u64,
        entry: &'a str,
        enabled: bool,
    },
    Branch {
        l: &'a str,
        r: &'a str,
    },
}

impl Kind {
    fn stored(&self, position: u64) -> StoredNode<'_> {
        match self {
            Self::Leaf(s) => StoredNode::Leaf {
                position,
                entry: &s.key,
                enabled: s.enabled,
            },
            Self::Branch(a, b) => StoredNode::Branch { l: &a.id, r: &b.id },
        }
    }
}

impl Node {
    fn new(first: u64, last: u64, count: usize, kind: Kind) -> Arc<Self> {
        let bytes = serde_json::to_vec(&kind.stored(first)).expect("a slot node serializes");
        let id = blake3::hash(&bytes).to_hex().to_string();
        Arc::new(Self {
            id,
            first,
            last,
            count,
            kind,
        })
    }

    fn leaf(position: u64, slot: &Slot) -> Arc<Self> {
        Self::new(position, position, 1, Kind::Leaf(slot.clone()))
    }

    fn branch(a: Arc<Self>, b: Arc<Self>) -> Arc<Self> {
        debug_assert!(a.last < b.first);
        Self::new(a.first, b.last, a.count + b.count, Kind::Branch(a, b))
    }

    fn walk(&self, f: &mut impl FnMut(u64, &Slot)) {
        match &self.kind {
            Kind::Leaf(slot) => f(self.first, slot),
            Kind::Branch(a, b) => {
                a.walk(f);
                b.walk(f);
            }
        }
    }

    // Split on the highest differing bit. A branch is always a prefix
    // of both children, so tree depth is bounded even after many deletes.
    fn split(&self) -> u64 {
        (self.first ^ self.last)
            .checked_ilog2()
            .map_or(0, |bit| 1u64 << bit)
    }

    fn append(self: &Arc<Self>, leaf: Arc<Node>) -> Arc<Self> {
        let bit = 1u64 << (self.first ^ leaf.first).ilog2();
        if let Kind::Branch(a, b) = &self.kind
            && bit == self.split()
        {
            return Self::branch(a.clone(), b.append(leaf));
        }
        Self::branch(self.clone(), leaf)
    }

    fn remove(self: &Arc<Self>, index: usize) -> Option<Arc<Self>> {
        let Kind::Branch(a, b) = &self.kind else {
            return None;
        };
        Some(if index < a.count {
            a.remove(index)
                .map_or_else(|| b.clone(), |left| Self::branch(left, b.clone()))
        } else {
            b.remove(index - a.count)
                .map_or_else(|| a.clone(), |right| Self::branch(a.clone(), right))
        })
    }

    fn replace(self: &Arc<Self>, slots: &[Slot]) -> Arc<Self> {
        match &self.kind {
            Kind::Leaf(s) if *s != slots[0] => Self::leaf(self.first, &slots[0]),
            Kind::Leaf(_) => self.clone(),
            Kind::Branch(a, b) => {
                let left = a.replace(&slots[..a.count]);
                let right = b.replace(&slots[a.count..]);
                if Arc::ptr_eq(&left, a) && Arc::ptr_eq(&right, b) {
                    self.clone()
                } else {
                    Self::branch(left, right)
                }
            }
        }
    }

    fn changed<'a>(&'a self, old: Option<&Node>, output: &mut BTreeMap<&'a str, StoredNode<'a>>) {
        // Descend through collapsed branches on delete.
        let mut old = old;
        while let Some(node) = old
            && node.split() > self.split()
        {
            let Kind::Branch(a, b) = &node.kind else {
                break;
            };
            old = Some(if self.first < b.first { a } else { b });
        }
        if old.is_some_and(|node| node.id == self.id) {
            return;
        }
        output.insert(&self.id, self.kind.stored(self.first));
        if let Kind::Branch(a, b) = &self.kind {
            if let Some(node) = old
                && node.split() == self.split()
                && let Kind::Branch(oa, ob) = &node.kind
            {
                a.changed(Some(oa), output);
                b.changed(Some(ob), output);
            } else {
                a.changed(old, output);
                b.changed(None, output);
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Root(Option<Arc<Node>>);

impl Root {
    pub fn id(&self) -> Option<&str> {
        self.0.as_ref().map(|n| n.id.as_str())
    }

    pub fn len(&self) -> usize {
        self.0.as_ref().map_or(0, |n| n.count)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    pub fn slots(&self) -> Vec<Slot> {
        let mut slots = Vec::with_capacity(self.len());
        if let Some(n) = &self.0 {
            n.walk(&mut |_, s| slots.push(s.clone()));
        }
        slots
    }

    fn matches(&self, slots: &[Slot]) -> bool {
        if slots.len() != self.len() {
            return false;
        }
        let mut ordered = slots.iter();
        let mut equal = true;
        if let Some(node) = &self.0 {
            node.walk(&mut |_, slot| equal &= ordered.next() == Some(slot));
        }
        equal
    }

    pub fn restore(
        positions: &[u64],
        slots: &[Slot],
        expected: Option<&str>,
    ) -> Result<Self, QueryError> {
        if positions.len() != slots.len() || positions.windows(2).any(|p| p[0] >= p[1]) {
            return Err(corrupt("invalid scenario slot positions"));
        }
        fn tree(p: &[u64], s: &[Slot]) -> Arc<Node> {
            if p.len() == 1 {
                return Node::leaf(p[0], &s[0]);
            }
            let bit = 1u64 << (p[0] ^ p[p.len() - 1]).ilog2();
            let at = p.partition_point(|v| v & bit == 0);
            Node::branch(tree(&p[..at], &s[..at]), tree(&p[at..], &s[at..]))
        }
        let root = Self((!positions.is_empty()).then(|| tree(positions, slots)));
        if root.id() != expected {
            return Err(corrupt(
                "scenario slot tree does not match the stored revision",
            ));
        }
        Ok(root)
    }

    fn evolve(&self, before: &[Slot], slots: &[Slot]) -> Result<Self, QueryError> {
        if before.len() != self.len() {
            return Err(corrupt("scenario slot count changed"));
        }
        if slots.is_empty() {
            return Ok(Self::default());
        }
        if let Some(n) = &self.0 {
            if slots.len() == before.len() {
                return Ok(Self(Some(n.replace(slots))));
            }
            if slots.len() + 1 == before.len() {
                let at = slots.iter().zip(before).take_while(|(a, b)| a == b).count();
                if slots[at..] == before[at + 1..] {
                    return Ok(Self(n.remove(at)));
                }
            }
        }
        let mut root = if slots.starts_with(before) {
            self.0.clone()
        } else {
            None
        };
        let common = root.as_ref().map_or(0, |n| n.count);
        for slot in &slots[common..] {
            let position = root
                .as_ref()
                .map_or(Some(0), |n| n.last.checked_add(1))
                .filter(|&p| p <= i64::MAX as u64)
                .ok_or_else(|| corrupt("scenario slot position exhausted"))?;
            let leaf = Node::leaf(position, slot);
            root = Some(match root {
                Some(n) => n.append(leaf),
                None => leaf,
            });
        }
        Ok(Self(root))
    }
}

/// A selected version-1 revision and its canonical number. On a receipt
/// replay the store can omit the slots and return just their count.
#[derive(Clone, Debug)]
pub struct View {
    pub file: File,
    pub number: usize,
    pub total: usize,
    pub slots: usize,
    pub meta: ScenarioMeta,
    pub history: Vec<RevisionOut>,
}

/// A matching replay key takes precedence over the requested revision.
#[derive(Clone, Copy, Debug, Default)]
pub struct Select<'a> {
    pub revision: Option<&'a str>,
    pub key: Option<&'a str>,
    pub history: bool,
    pub receipt: bool,
    pub revert: bool,
}

impl Select<'_> {
    pub fn number(
        &self,
        name: &str,
        total: usize,
        replay: Option<&Replay>,
    ) -> Result<usize, QueryError> {
        if let Some(r) = replay {
            return r
                .revision
                .checked_add(1)
                .filter(|n| *n <= total)
                .ok_or_else(|| corrupt("invalid recorded revision"));
        }
        match self.revision {
            Some(r) => crate::file::revision_index(name, total, r).map(|i| i + 1),
            None => Ok(total),
        }
    }
}

impl View {
    /// Replace the local, one-revision numbering with the saved summaries.
    pub fn complete(&mut self, out: &mut ScenarioOut) -> Result<(), QueryError> {
        let added = self.file.revisions.len() == 2;
        let number = if added { self.total + 1 } else { self.number };
        let expected = if added { self.total } else { self.number };
        if self.history.len() != expected {
            return Err(corrupt("incomplete scenario history"));
        }
        if added {
            let mut last = out
                .revisions
                .pop()
                .ok_or_else(|| corrupt("missing scenario summary"))?;
            last.revision = format!("r{number}");
            self.history.push(last);
        }
        out.revisions = std::mem::take(&mut self.history);
        out.revision = format!("r{number}");
        Ok(())
    }

    pub fn rename(&mut self, to: &str) -> Result<(), QueryError> {
        self.file = self.file.renamed(to)?;
        for r in &mut self.history {
            let (_, hash) = r
                .twin
                .rsplit_once('~')
                .ok_or_else(|| corrupt("invalid scenario twin"))?;
            r.twin = format!("{}~{to}~{hash}", r.base);
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct Saved {
    header: Revision,
    root: Root,
    hash: String,
}

impl Saved {
    fn summary(&self, name: &str, number: usize) -> RevisionOut {
        RevisionOut {
            revision: format!("r{number}"),
            action: self.header.action.clone(),
            author: self.header.author.clone(),
            base: self.header.base.clone(),
            twin: format!("{}~{name}~{}", self.header.base, self.hash),
        }
    }
}

/// The persistent representation used in memory and for conversion to the
/// database. Entry keys and slot positions never depend on the display name.
#[derive(Debug)]
pub struct History {
    name: String,
    description: Option<String>,
    suites: Vec<String>,
    pool: BTreeMap<String, Entry>,
    keys: BTreeMap<String, Replay>,
    revisions: Vec<Saved>,
}

fn header(r: &Revision) -> Revision {
    Revision {
        action: r.action.clone(),
        author: r.author.clone(),
        base: r.base.clone(),
        layers: vec![],
    }
}

fn identity(file: &File, r: &Revision) -> Result<String, QueryError> {
    let twin = Plan::of(file, r)?.identity(&file.name, &r.base);
    Ok(twin
        .id
        .rsplit_once('~')
        .ok_or_else(|| corrupt("invalid scenario twin"))?
        .1
        .to_owned())
}

fn check_entries(file: &File) -> Result<(), QueryError> {
    for entry in file.pool.values() {
        crate::file::title(entry.title.as_deref())?;
        crate::file::check_edits(&entry.edits)?;
    }
    Ok(())
}

/// After the stored file passes File::check, a retired edit can prevent
/// indexing its history. Keep that file intact and select only the requested
/// revision. Imports still validate every entry in File::imported.
pub fn can_index(file: &File) -> bool {
    check_entries(file).is_ok()
}

impl History {
    pub fn from_file(file: File) -> Result<Self, QueryError> {
        file.check().map_err(corrupt)?;
        check_entries(&file)?;
        Self::from_checked(file)
    }

    pub(crate) fn from_checked(file: File) -> Result<Self, QueryError> {
        let summaries = layers::summaries(&file, file.head())?;
        let mut revisions: Vec<Saved> = Vec::with_capacity(file.revisions.len());
        let mut previous: &[Slot] = &[];
        let mut root = Root::default();
        for (r, summary) in file.revisions.iter().zip(summaries) {
            let target = r
                .action
                .strip_prefix("revert to r")
                .and_then(|v| v.parse::<usize>().ok())
                .and_then(|n| n.checked_sub(1))
                .and_then(|i| revisions.get(i))
                .filter(|saved| saved.root.matches(&r.layers));
            root = if let Some(saved) = target {
                saved.root.clone()
            } else {
                root.evolve(previous, &r.layers)?
            };
            revisions.push(Saved {
                header: header(r),
                root: root.clone(),
                hash: summary
                    .twin
                    .rsplit_once('~')
                    .ok_or_else(|| corrupt("invalid scenario twin"))?
                    .1
                    .to_owned(),
            });
            previous = &r.layers;
        }
        Ok(Self {
            name: file.name,
            description: file.description,
            suites: file.suites,
            pool: file.pool,
            keys: file.keys,
            revisions,
        })
    }

    pub fn materialize(&self) -> File {
        File {
            rsim_scenario: VERSION,
            name: self.name.clone(),
            description: self.description.clone(),
            suites: self.suites.clone(),
            pool: self.pool.clone(),
            keys: self.keys.clone(),
            revisions: self
                .revisions
                .iter()
                .map(|s| Revision {
                    layers: s.root.slots(),
                    ..s.header.clone()
                })
                .collect(),
        }
    }

    pub fn select(
        &self,
        request: Select<'_>,
        meta: ScenarioMeta,
    ) -> Result<(View, Source), QueryError> {
        let replay = request.key.and_then(|k| self.keys.get(k).map(|r| (k, r)));
        let total = self.revisions.len();
        let number = request.number(&self.name, total, replay.map(|(_, r)| r))?;
        let saved = &self.revisions[number - 1];
        let skip = request.receipt && replay.is_some();
        let layers = if skip { vec![] } else { saved.root.slots() };
        let pool = layers
            .iter()
            .map(|s| (s.key.clone(), self.pool[&s.key].clone()))
            .collect();
        let keys = replay
            .map(|(key, r)| {
                (
                    key.to_string(),
                    Replay {
                        request: r.request.clone(),
                        revision: 0,
                    },
                )
            })
            .into_iter()
            .collect();
        let file = File {
            rsim_scenario: VERSION,
            name: self.name.clone(),
            description: self.description.clone(),
            suites: self.suites.clone(),
            pool,
            keys,
            revisions: vec![Revision {
                layers,
                ..saved.header.clone()
            }],
        };
        let history = if request.history {
            let end = if request.revert && replay.is_none() {
                total
            } else {
                number
            };
            self.revisions[..end]
                .iter()
                .enumerate()
                .map(|(i, r)| r.summary(&self.name, i + 1))
                .collect()
        } else {
            vec![]
        };
        let view = View {
            file,
            number,
            total,
            slots: saved.root.len(),
            meta,
            history,
        };
        let source = Source::new(&view, saved.root.clone());
        Ok((view, source))
    }

    pub fn brief(&self, meta: ScenarioMeta) -> ScenarioBrief {
        let saved = self.revisions.last().expect("nonempty history");
        let r = saved.summary(&self.name, self.revisions.len());
        ScenarioBrief {
            scenario: self.name.clone(),
            base: r.base,
            revision: r.revision,
            twin: r.twin,
            layers: saved.root.len(),
            description: self.description.clone(),
            suites: self.suites.clone(),
            author: Some(r.author),
            base_state: None,
            meta,
        }
    }

    pub fn apply(&mut self, delta: Delta) -> Result<(), QueryError> {
        if delta.number != self.revisions.len() + usize::from(delta.saved.is_some()) {
            return Err(corrupt("scenario revision changed"));
        }
        if delta
            .entries
            .iter()
            .any(|(key, entry)| self.pool.get(key).is_some_and(|old| old != entry))
        {
            return Err(corrupt("a scenario entry key has conflicting contents"));
        }
        if self.name != delta.name {
            self.keys.clear();
        }
        self.name = delta.name;
        self.description = delta.description;
        self.suites = delta.suites;
        self.pool.extend(delta.entries);
        self.keys.extend(delta.keys);
        if let Some(saved) = delta.saved {
            self.revisions.push(saved);
        }
        Ok(())
    }
}

/// The selected root stays live while the caller builds and checks the
/// candidate. The store serializes writers or checks its version at commit.
pub struct Source {
    root: Root,
    entries: BTreeSet<String>,
    total: usize,
}

impl Source {
    pub fn new(view: &View, root: Root) -> Self {
        Self {
            root,
            entries: view.file.pool.keys().cloned().collect(),
            total: view.total,
        }
    }

    pub fn prepare(self, file: File, to: &str) -> Result<Delta, QueryError> {
        crate::store::check_destination(&file, to)?;
        if !(1..=2).contains(&file.revisions.len()) || !self.root.matches(&file.revisions[0].layers)
        {
            return Err(corrupt("a scenario change must preserve the selected root"));
        }

        let saved = if file.revisions.len() == 2 {
            let r = &file.revisions[1];
            let root = self.root.evolve(&file.revisions[0].layers, &r.layers)?;
            let hash = identity(&file, r)?;
            Some(Saved {
                header: header(r),
                root,
                hash,
            })
        } else {
            if !file.keys.is_empty() {
                return Err(corrupt("a replay key requires a new revision"));
            }
            None
        };
        let mut keys = file.keys;
        for replay in keys.values_mut() {
            replay.revision = self.total;
        }
        let number = self.total + usize::from(saved.is_some());
        let entries = file
            .pool
            .into_iter()
            .filter(|(k, _)| !self.entries.contains(k))
            .collect();
        Ok(Delta {
            name: file.name,
            description: file.description,
            suites: file.suites,
            entries,
            keys,
            number,
            saved,
            old: self.root,
        })
    }
}

pub struct Delta {
    name: String,
    description: Option<String>,
    suites: Vec<String>,
    entries: BTreeMap<String, Entry>,
    keys: BTreeMap<String, Replay>,
    number: usize,
    saved: Option<Saved>,
    old: Root,
}

impl Delta {
    pub fn merge(self, file: &mut File) {
        if file.name != self.name {
            file.keys.clear();
        }
        file.name = self.name;
        file.description = self.description;
        file.suites = self.suites;
        file.pool.extend(self.entries);
        file.keys.extend(self.keys);
        if let Some(saved) = self.saved {
            file.revisions.push(Revision {
                layers: saved.root.slots(),
                ..saved.header
            });
        }
    }
}

/// Read a version-1 interchange file without constructing the inactive
/// revisions' trees or rendering any history for receipt requests.
pub fn legacy_view(
    file: &File,
    request: Select<'_>,
    meta: ScenarioMeta,
) -> Result<View, QueryError> {
    let replay = request.key.and_then(|k| file.keys.get(k).map(|r| (k, r)));
    let total = file.revisions.len();
    let number = request.number(&file.name, total, replay.map(|(_, r)| r))?;
    let selected = &file.revisions[number - 1];
    let history = if request.history {
        let end = if request.revert && replay.is_none() {
            total
        } else {
            number
        };
        layers::summaries(file, end - 1)?
    } else {
        vec![]
    };
    let layers = if request.receipt && replay.is_some() {
        vec![]
    } else {
        selected.layers.clone()
    };
    let pool = layers
        .iter()
        .map(|s| (s.key.clone(), file.pool[&s.key].clone()))
        .collect();
    let keys = replay
        .map(|(key, r)| {
            (
                key.to_string(),
                Replay {
                    request: r.request.clone(),
                    revision: 0,
                },
            )
        })
        .into_iter()
        .collect();
    Ok(View {
        file: File {
            rsim_scenario: VERSION,
            name: file.name.clone(),
            description: file.description.clone(),
            suites: file.suites.clone(),
            pool,
            keys,
            revisions: vec![Revision {
                layers,
                ..header(selected)
            }],
        },
        number,
        total,
        slots: selected.layers.len(),
        history,
        meta,
    })
}

pub fn legacy_change(
    mut file: File,
    request: Select<'_>,
    meta: ScenarioMeta,
    to: &str,
    change: &mut crate::store::RevisionWrite<'_>,
) -> Result<Option<File>, QueryError> {
    let view = legacy_view(&file, request, meta)?;
    let number = view.number;
    let Some(candidate) = change(view)? else {
        return Ok(None);
    };
    let root = Root::default().evolve(&[], &file.revisions[number - 1].layers)?;
    let source = Source {
        root,
        entries: file.pool.keys().cloned().collect(),
        total: file.revisions.len(),
    };
    source.prepare(candidate, to)?.merge(&mut file);
    Ok(Some(file))
}

fn manifest(
    name: &str,
    description: &Option<String>,
    suites: &[String],
    number: usize,
) -> serde_json::Value {
    let mut body =
        serde_json::json!({"rsim_scenario":VERSION,"name":name,"format":"roots-v1","head":number});
    if description.is_some() {
        body["description"] = serde_json::json!(description);
    }
    if !suites.is_empty() {
        body["suites"] = serde_json::json!(suites);
    }
    body
}

impl Saved {
    fn record(&self, number: usize) -> serde_json::Value {
        serde_json::json!({"number":number,"header":self.header,"root":self.root.id(),
            "hash":self.hash,"slots":self.root.len()})
    }
}

impl Delta {
    /// Database parameters contain only new nodes and entries, one summary,
    /// the manifest and any new replay key. A revert sends no slot nodes.
    pub fn parameters(&self) -> serde_json::Value {
        let mut nodes = BTreeMap::new();
        if let Some(saved) = &self.saved
            && let Some(n) = &saved.root.0
        {
            n.changed(self.old.0.as_deref(), &mut nodes);
        }
        let revisions: Vec<_> = self.saved.iter().map(|r| r.record(self.number)).collect();
        serde_json::json!({
            "manifest": manifest(&self.name,&self.description,&self.suites,self.number),
            "entries":self.entries,"nodes":nodes,"revisions":revisions,"keys":self.keys
        })
    }
}

impl History {
    /// Full conversion is restricted to import, cutover and recovery.
    pub fn parameters(&self) -> serde_json::Value {
        let mut nodes = BTreeMap::new();
        let mut revisions = Vec::with_capacity(self.revisions.len());
        let mut previous = None;
        for (index, saved) in self.revisions.iter().enumerate() {
            if let Some(n) = &saved.root.0 {
                n.changed(previous, &mut nodes);
            }
            previous = saved.root.0.as_deref();
            revisions.push(saved.record(index + 1));
        }
        serde_json::json!({
            "manifest":manifest(&self.name,&self.description,&self.suites,self.revisions.len()),
            "entries":self.pool,"nodes":nodes,"revisions":revisions,"keys":self.keys
        })
    }
}

#[cfg(test)]
mod tests;
