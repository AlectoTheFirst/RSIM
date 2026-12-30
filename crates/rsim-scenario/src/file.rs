//! The scenario file: the layers by the hash of their content, and the
//! revisions. A change adds a revision and removes nothing.

use std::collections::BTreeMap;

use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::scenario::{
    BaseHash, DESCRIPTION_BYTES, EditIn, LayerChange, LayerIn, is_scenario_name,
};
use rsim_contract::twin::snapshot_second;
use serde::{Deserialize, Serialize};

/// The version number of the scenario file.
pub const VERSION: u32 = 1;

/// The revision name of a revert to no layer.
pub const BASE: &str = "base";

/// The most bytes of a layer title.
pub const TITLE_BYTES: usize = 200;

/// The most edits of a layer.
pub const EDITS: usize = 256;

/// The most bytes of an idempotency key.
pub const KEY_BYTES: usize = 255;

/// A scenario file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub rsim_scenario: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The names of the suites of the impact report.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suites: Vec<String>,
    /// The layers of all revisions, each by the hash of its content.
    pub pool: BTreeMap<String, Entry>,
    /// The revisions in order. The revision `r<n>` is at the position
    /// `n - 1`. The list is not empty.
    pub revisions: Vec<Revision>,
    /// The idempotency keys of the writes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub keys: BTreeMap<String, Replay>,
}

/// The content of a layer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub author: String,
    pub edits: Vec<EditIn>,
}

/// One revision of a scenario.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    pub action: String,
    pub author: String,
    /// The name of the snapshot of the base.
    pub base: String,
    pub layers: Vec<Slot>,
}

/// A layer of a revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    /// The key of the layer in [`File::pool`].
    pub key: String,
    pub enabled: bool,
}

/// The write of an idempotency key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replay {
    /// The hash of the request.
    pub request: String,
    /// The position in [`File::revisions`] of the revision of the write.
    pub revision: usize,
}

pub(crate) fn invalid(detail: impl Into<String>) -> QueryError {
    QueryError::new(ErrorCode::InvalidQuery, detail)
}

/// The ETag of a layer of a revision.
pub fn etag(slot: &Slot) -> String {
    format!("\"{}.{}\"", slot.key, u8::from(slot.enabled))
}

/// The hash of a request for its idempotency key: the operation and the
/// JSON of its body.
pub fn request_hash<T: Serialize>(operation: &str, body: &T) -> String {
    let mut h = blake3::Hasher::new();
    h.update(operation.as_bytes());
    h.update(b"\n");
    h.update(&serde_json::to_vec(body).unwrap_or_default());
    h.finalize().to_hex()[..32].to_string()
}

/// Refuses a base that is not the name of a snapshot.
pub(crate) fn check_base(base: &str) -> Result<(), QueryError> {
    match snapshot_second(base) {
        Some(_) => Ok(()),
        None => Err(invalid(format!(
            "{base:?} is not a snapshot: snapshot-YYYY-MM-DD-HHMMSS"
        ))),
    }
}

/// Refuses a name that is not a scenario name.
pub(crate) fn check_name(name: &str) -> Result<(), QueryError> {
    if is_scenario_name(name) {
        return Ok(());
    }
    Err(invalid(format!(
        "{name:?} is not a scenario name: 1 to 63 lower-case letters, digits and '-'"
    )))
}

/// The title of a layer. An empty title is no title.
pub(crate) fn title(title: Option<&str>) -> Result<Option<String>, QueryError> {
    let Some(t) = title.filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    if t.len() > TITLE_BYTES || t.chars().any(char::is_control) {
        return Err(invalid(format!(
            "a title has at most {TITLE_BYTES} bytes and no control character"
        )));
    }
    Ok(Some(t.to_string()))
}

/// Each edit must form a layer of the engine, even in a disabled slot.
pub(crate) fn check_edits(edits: &[EditIn]) -> Result<(), QueryError> {
    if edits.is_empty() || edits.len() > EDITS {
        return Err(invalid(format!("a layer has 1 to {EDITS} edits")));
    }
    for (k, e) in edits.iter().enumerate() {
        crate::layers::edit(e).map_err(|t| invalid(format!("edit {}: {t}", k + 1)))?;
    }
    Ok(())
}

/// The description of a scenario. An empty description is no
/// description.
pub(crate) fn description(text: Option<&str>) -> Result<Option<String>, QueryError> {
    let Some(t) = text.filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    if t.len() > DESCRIPTION_BYTES || t.chars().any(|c| c.is_control() && c != '\n') {
        return Err(invalid(format!(
            "a description has at most {DESCRIPTION_BYTES} bytes and no control character \
             other than a line break"
        )));
    }
    Ok(Some(t.to_string()))
}

/// The suite names of a scenario, each a scenario name and each once.
pub(crate) fn suites(names: &[String]) -> Result<Vec<String>, QueryError> {
    for (i, n) in names.iter().enumerate() {
        if !is_scenario_name(n) {
            return Err(invalid(format!("{n:?} is not a suite name")));
        }
        if names[..i].contains(n) {
            return Err(invalid(format!("the suite {n} is named twice")));
        }
    }
    Ok(names.to_vec())
}

pub(crate) fn revision_index(
    name: &str,
    total: usize,
    revision: &str,
) -> Result<usize, QueryError> {
    revision
        .strip_prefix('r')
        .filter(|d| !d.starts_with('0') && d.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|d| d.parse::<usize>().ok())
        .filter(|n| (1..=total).contains(n))
        .map(|n| n - 1)
        .ok_or_else(|| {
            invalid(format!(
                "{revision:?} is not a revision of {}: r1 to r{}",
                name, total
            ))
        })
}

impl File {
    /// A scenario with the revision `r1`, which has no layer.
    pub fn create(name: &str, base: &str, author: &str) -> Result<File, QueryError> {
        check_name(name)?;
        check_base(base)?;
        Ok(File {
            rsim_scenario: VERSION,
            name: name.to_string(),
            description: None,
            suites: Vec::new(),
            pool: BTreeMap::new(),
            revisions: vec![Revision {
                action: "create".into(),
                author: author.to_string(),
                base: base.to_string(),
                layers: Vec::new(),
            }],
            keys: BTreeMap::new(),
        })
    }

    /// Refuses a file that the operations cannot read.
    pub fn check(&self) -> Result<(), String> {
        if self.rsim_scenario != VERSION {
            return Err(format!(
                "the version {} of the scenario file is not {VERSION}",
                self.rsim_scenario
            ));
        }
        if !is_scenario_name(&self.name) {
            return Err(format!("{:?} is not a scenario name", self.name));
        }
        description(self.description.as_deref()).map_err(|e| e.detail)?;
        suites(&self.suites).map_err(|e| e.detail)?;
        if self.revisions.is_empty() {
            return Err("the scenario has no revision".into());
        }
        for (n, r) in self.revisions.iter().enumerate() {
            if snapshot_second(&r.base).is_none() {
                return Err(format!("r{}: {:?} is not a snapshot", n + 1, r.base));
            }
            if let Some(s) = r.layers.iter().find(|s| !self.pool.contains_key(&s.key)) {
                return Err(format!("r{}: no layer {} in the file", n + 1, s.key));
            }
        }
        match self
            .keys
            .values()
            .find(|k| k.revision >= self.revisions.len())
        {
            Some(k) => Err(format!("no revision r{} in the file", k.revision + 1)),
            None => Ok(()),
        }
    }

    /// The position of the newest revision.
    pub fn head(&self) -> usize {
        self.revisions.len() - 1
    }

    /// The position of the revision `r<n>`.
    pub fn index(&self, revision: &str) -> Result<usize, QueryError> {
        revision_index(&self.name, self.revisions.len(), revision)
    }

    /// The content of a layer of a revision of the file.
    pub fn entry(&self, slot: &Slot) -> &Entry {
        &self.pool[&slot.key]
    }

    /// Adds the content of a layer to the pool and gives its key.
    pub(crate) fn intern(&mut self, entry: Entry) -> String {
        let bytes = serde_json::to_vec(&entry).unwrap_or_default();
        let key = blake3::hash(&bytes).to_hex()[..32].to_string();
        self.pool.entry(key.clone()).or_insert(entry);
        key
    }

    pub(crate) fn push(&mut self, action: String, author: &str, base: String, layers: Vec<Slot>) {
        self.revisions.push(Revision {
            action,
            author: author.to_string(),
            base,
            layers,
        });
    }

    /// The layers of the newest revision and the position of the layer `n`,
    /// which has the ETag `etag`.
    fn slot(&self, n: usize, etag_in: &str) -> Result<(Vec<Slot>, usize), QueryError> {
        let layers = self.revisions[self.head()].layers.clone();
        let Some(slot) = n.checked_sub(1).and_then(|i| layers.get(i)) else {
            return Err(invalid(format!(
                "{} has no layer {n}: it has {} layers",
                self.name,
                layers.len()
            )));
        };
        if etag(slot) != etag_in {
            return Err(QueryError::new(
                ErrorCode::TwinChanged,
                format!("the layer {n} of {} has the ETag {}", self.name, etag(slot)),
            ));
        }
        Ok((layers, n - 1))
    }

    /// Adds a layer after the layers of the newest revision.
    pub fn add_layer(&mut self, author: &str, layer: &LayerIn) -> Result<(), QueryError> {
        let title = title(layer.title.as_deref())?;
        check_edits(&layer.edits)?;
        let entry = Entry {
            title,
            author: author.to_string(),
            edits: layer.edits.clone(),
        };
        let head = &self.revisions[self.head()];
        let base = head.base.clone();
        let mut layers = Vec::with_capacity(head.layers.len() + 1);
        layers.extend_from_slice(&head.layers);
        let key = self.intern(entry);
        layers.push(Slot {
            key,
            enabled: layer.enabled.unwrap_or(true),
        });
        self.push(format!("add layer {}", layers.len()), author, base, layers);
        Ok(())
    }

    /// Changes the title, the edits or the toggle of the layer `n` of the
    /// newest revision. A change of the title or of the edits makes
    /// `author` the author of the layer.
    pub fn change_layer(
        &mut self,
        author: &str,
        n: usize,
        etag: &str,
        change: &LayerChange,
    ) -> Result<(), QueryError> {
        let (mut layers, i) = self.slot(n, etag)?;
        let old = self.entry(&layers[i]).clone();
        let mut entry = old.clone();
        if let Some(t) = &change.title {
            entry.title = title(Some(t))?;
        }
        if let Some(e) = &change.edits {
            check_edits(e)?;
            entry.edits.clone_from(e);
        }
        let enabled = change.enabled.unwrap_or(layers[i].enabled);
        let action = if entry != old {
            entry.author = author.to_string();
            layers[i].key = self.intern(entry);
            format!("change layer {n}")
        } else if enabled != layers[i].enabled {
            format!("{} layer {n}", if enabled { "enable" } else { "disable" })
        } else {
            return Err(invalid(format!("the layer {n} has these values")));
        };
        layers[i].enabled = enabled;
        let base = self.revisions[self.head()].base.clone();
        self.push(action, author, base, layers);
        Ok(())
    }

    /// Removes the layer `n` of the newest revision.
    pub fn delete_layer(&mut self, author: &str, n: usize, etag: &str) -> Result<(), QueryError> {
        let (mut layers, i) = self.slot(n, etag)?;
        layers.remove(i);
        let base = self.revisions[self.head()].base.clone();
        self.push(format!("delete layer {n}"), author, base, layers);
        Ok(())
    }

    /// Moves the scenario to the base `base`. `hashes` gives the hash of
    /// the section in that base for an edit that replaces a section.
    pub fn rebase(
        &mut self,
        author: &str,
        base: &str,
        hashes: &[BaseHash],
    ) -> Result<(), QueryError> {
        check_base(base)?;
        let head = &self.revisions[self.head()];
        if head.base == base && hashes.is_empty() {
            return Err(invalid(format!("the base of {} is {base}", self.name)));
        }
        let mut layers = head.layers.clone();
        let mut changed = BTreeMap::new();
        for h in hashes {
            let at = format!("layer {} edit {}", h.layer, h.edit);
            let Some(i) = h.layer.checked_sub(1).filter(|&i| i < layers.len()) else {
                return Err(invalid(format!("{at}: no such layer")));
            };
            // Apply duplicate edits in request order and validate the whole
            // batch before exposing any new content in the shared pool.
            let entry = changed
                .entry(i)
                .or_insert_with(|| self.entry(&layers[i]).clone());
            match h.edit.checked_sub(1).and_then(|k| entry.edits.get_mut(k)) {
                Some(EditIn::ReplaceSection { base_hash, .. }) => {
                    base_hash.clone_from(&h.base_hash);
                }
                Some(_) => return Err(invalid(format!("{at}: not a section replacement"))),
                None => return Err(invalid(format!("{at}: no such edit"))),
            }
        }
        for (i, entry) in changed {
            layers[i].key = self.intern(entry);
        }
        self.push(
            format!("rebase to {base}"),
            author,
            base.to_string(),
            layers,
        );
        Ok(())
    }

    /// Adds a revision with the base and the layers of the revision
    /// `revision`, or with the base of the newest revision and no layer
    /// for [`BASE`].
    pub fn revert(&mut self, author: &str, revision: &str) -> Result<(), QueryError> {
        let head = self.head();
        let (base, layers) = if revision == BASE {
            (self.revisions[head].base.clone(), Vec::new())
        } else {
            let i = self.index(revision)?;
            if i == head {
                return Err(invalid(format!("{revision} is the newest revision")));
            }
            let r = &self.revisions[i];
            (r.base.clone(), r.layers.clone())
        };
        self.push(format!("revert to {revision}"), author, base, layers);
        Ok(())
    }

    /// A scenario `name` whose revision `r1` has the base and the layers of
    /// the revision `revision` of this scenario, or of its newest revision
    /// with `None`.
    pub fn clone_as(
        &self,
        name: &str,
        revision: Option<&str>,
        author: &str,
    ) -> Result<File, QueryError> {
        check_name(name)?;
        let i = match revision {
            Some(r) => self.index(r)?,
            None => self.head(),
        };
        let r = &self.revisions[i];
        Ok(File {
            rsim_scenario: VERSION,
            name: name.to_string(),
            description: self.description.clone(),
            suites: self.suites.clone(),
            pool: r
                .layers
                .iter()
                .map(|s| (s.key.clone(), self.pool[&s.key].clone()))
                .collect(),
            revisions: vec![Revision {
                action: format!("clone of {} r{}", self.name, i + 1),
                author: author.to_string(),
                base: r.base.clone(),
                layers: r.layers.clone(),
            }],
            keys: BTreeMap::new(),
        })
    }

    /// Sets the description and the suite names that are `Some`. The
    /// change adds no revision.
    pub fn describe(
        &mut self,
        text: Option<&str>,
        names: Option<&[String]>,
    ) -> Result<(), QueryError> {
        if let Some(t) = text {
            self.description = description(Some(t))?;
        }
        if let Some(n) = names {
            self.suites = suites(n)?;
        }
        Ok(())
    }

    /// The same scenario with the name `name` and no idempotency key.
    pub fn renamed(&self, name: &str) -> Result<File, QueryError> {
        check_name(name)?;
        Ok(File {
            name: name.to_string(),
            keys: BTreeMap::new(),
            ..self.clone()
        })
    }

    /// The position of the revision that the request with the idempotency
    /// key `key` wrote, or `None` for a key that the file does not have.
    /// A key of another request is refused.
    pub fn replay(&self, key: Option<&str>, request: &str) -> Result<Option<usize>, QueryError> {
        let Some(key) = key else {
            return Ok(None);
        };
        check_key(key)?;
        match self.keys.get(key) {
            None => Ok(None),
            Some(k) if k.request == request => Ok(Some(k.revision)),
            Some(_) => Err(invalid(format!(
                "the Idempotency-Key {key:?} is the key of another request"
            ))),
        }
    }

    /// Keeps the idempotency key of the request that wrote the newest
    /// revision.
    pub fn remember(&mut self, key: Option<&str>, request: &str) {
        if let Some(key) = key {
            let replay = Replay {
                request: request.to_string(),
                revision: self.head(),
            };
            self.keys.insert(key.to_string(), replay);
        }
    }
}

/// Refuses an idempotency key that is empty, too long or not visible ASCII.
pub fn check_key(key: &str) -> Result<(), QueryError> {
    if key.is_empty() || key.len() > KEY_BYTES || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid(format!(
            "an Idempotency-Key has 1 to {KEY_BYTES} visible ASCII characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_A: &str = "snapshot-2026-11-22-140512";
    const BASE_B: &str = "snapshot-2026-11-22-140513";

    fn state(text: &str) -> LayerIn {
        LayerIn {
            title: None,
            enabled: None,
            edits: vec![EditIn::State { text: text.into() }],
        }
    }

    fn replace(hash: &str) -> EditIn {
        EditIn::ReplaceSection {
            device: "r1".into(),
            section: "config".into(),
            base_hash: hash.into(),
            text: "hostname r1\n".into(),
        }
    }

    fn file() -> File {
        let mut f = File::create("dc-move", BASE_A, "ann").unwrap();
        f.add_layer("ann", &state("link-down r1:eth0")).unwrap();
        f.add_layer("bob", &state("link-down r2:eth0")).unwrap();
        f
    }

    fn tag(f: &File, n: usize) -> String {
        etag(&f.revisions[f.head()].layers[n - 1])
    }

    #[test]
    fn each_change_adds_a_revision_and_keeps_the_older_revisions() {
        let mut f = file();
        let before = f.revisions.clone();
        let t = tag(&f, 1);
        let off = LayerChange {
            enabled: Some(false),
            ..Default::default()
        };
        f.change_layer("cy", 1, &t, &off).unwrap();
        assert_eq!(f.revisions[..3], before[..]);
        let r = &f.revisions[3];
        assert_eq!(
            (r.action.as_str(), r.author.as_str()),
            ("disable layer 1", "cy")
        );
        assert!(!r.layers[0].enabled);
        assert_eq!(f.entry(&r.layers[0]).author, "ann");
        let t = tag(&f, 2);
        f.delete_layer("cy", 2, &t).unwrap();
        assert_eq!(f.revisions[4].layers.len(), 1);
        assert_eq!(f.pool.len(), 2);
        assert_eq!(f.check(), Ok(()));
    }

    #[test]
    fn a_change_of_the_edits_changes_the_etag_and_the_author() {
        let mut f = file();
        let old = tag(&f, 2);
        let change = LayerChange {
            title: Some("drain r2".into()),
            edits: Some(vec![EditIn::State {
                text: "device-down r2".into(),
            }]),
            ..Default::default()
        };
        f.change_layer("cy", 2, &old, &change).unwrap();
        assert_ne!(tag(&f, 2), old);
        let head = &f.revisions[f.head()];
        let e = f.entry(&head.layers[1]);
        assert_eq!(
            (e.author.as_str(), e.title.as_deref()),
            ("cy", Some("drain r2"))
        );
        // The old ETag is refused, and the file has no new revision.
        let n = f.revisions.len();
        let e = f.change_layer("cy", 2, &old, &change).unwrap_err();
        assert_eq!(e.code, ErrorCode::TwinChanged);
        assert_eq!(
            f.delete_layer("cy", 2, &old).unwrap_err().code,
            ErrorCode::TwinChanged
        );
        assert_eq!(f.revisions.len(), n);
        // A change with the values of the layer is refused.
        let t = tag(&f, 2);
        let e = f
            .change_layer("cy", 2, &t, &LayerChange::default())
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidQuery);
    }

    #[test]
    fn a_layer_with_no_edit_or_with_an_edit_that_is_not_a_layer_is_refused() {
        let mut f = file();
        for bad in [
            LayerIn::default(),
            state("link-down r1"),
            state("no-such-layer r1"),
            LayerIn {
                title: Some("a\nb".into()),
                ..state("link-down r1:eth0")
            },
        ] {
            assert_eq!(
                f.add_layer("ann", &bad).unwrap_err().code,
                ErrorCode::InvalidQuery
            );
        }
        assert_eq!(f.revisions.len(), 3);
    }

    #[test]
    fn a_revert_adds_the_layers_of_an_older_revision_as_a_new_revision() {
        let mut f = file();
        f.revert("ann", "r2").unwrap();
        assert_eq!(f.revisions[3].layers, f.revisions[1].layers);
        assert_eq!(f.revisions[3].action, "revert to r2");
        f.revert("ann", BASE).unwrap();
        assert!(f.revisions[4].layers.is_empty());
        for bad in ["r5", "r0", "r6", "r01", "2", ""] {
            assert_eq!(
                f.revert("ann", bad).unwrap_err().code,
                ErrorCode::InvalidQuery,
                "{bad}"
            );
        }
        assert_eq!(f.revisions.len(), 5);
    }

    #[test]
    fn rebase_interns_only_the_final_layer_and_preserves_every_previous_revision() {
        let mut f = file();
        f.add_layer(
            "ann",
            &LayerIn {
                edits: vec![replace("aa"), replace("bb")],
                ..Default::default()
            },
        )
        .unwrap();
        f.remember(Some("previous"), "request");
        let before = f.clone();
        let hash = |edit, h: &str| BaseHash {
            layer: 3,
            edit,
            base_hash: h.into(),
        };
        assert!(
            f.rebase("bob", BASE_B, &[hash(1, "cc"), hash(3, "ff")])
                .is_err()
        );
        assert_eq!(f, before);
        f.rebase(
            "bob",
            BASE_B,
            &[hash(1, "cc"), hash(2, "dd"), hash(1, "ee")],
        )
        .unwrap();
        assert_eq!(f.pool.len(), before.pool.len() + 1);
        assert_eq!(f.revisions[..before.revisions.len()], before.revisions);
        let last = &f.revisions[f.head()];
        let entry = f.entry(&last.layers[2]);
        assert_eq!(entry.edits, [replace("ee"), replace("dd")]);
        assert_eq!(entry.author, "ann");
        assert_eq!(last.author, "bob");
        assert_eq!(tag(&f, 1), tag(&before, 1));
        assert_ne!(tag(&f, 3), tag(&before, 3));
        let stored: File = serde_json::from_slice(&serde_json::to_vec(&f).unwrap()).unwrap();
        assert_eq!(
            stored.replay(Some("previous"), "request").unwrap(),
            Some(before.head())
        );
        for index in 0..before.revisions.len() {
            assert_eq!(stored.to_spec(index), before.to_spec(index));
        }
        let mut imported = stored.imported(None).unwrap();
        assert_eq!(imported.to_spec(imported.head()), f.to_spec(f.head()));
        imported.revert("operator", "r4").unwrap();
        assert_eq!(tag(&imported, 3), tag(&before, 3));
    }

    #[test]
    fn a_rebase_sets_the_base_and_the_supplied_base_hashes() {
        let mut f = file();
        let layer = LayerIn {
            edits: vec![
                replace("aa"),
                EditIn::State {
                    text: "device-down r3".into(),
                },
            ],
            ..Default::default()
        };
        f.add_layer("ann", &layer).unwrap();
        let hashes = [BaseHash {
            layer: 3,
            edit: 1,
            base_hash: "bb".into(),
        }];
        f.rebase("ann", BASE_B, &hashes).unwrap();
        let head = &f.revisions[f.head()];
        assert_eq!(head.base, BASE_B);
        assert_eq!(f.entry(&head.layers[2]).edits[0], replace("bb"));
        assert_eq!(head.layers[..2], f.revisions[3].layers[..2]);
        // The revision before the rebase keeps its hash.
        assert_eq!(f.entry(&f.revisions[3].layers[2]).edits[0], replace("aa"));
        let n = f.revisions.len();
        for bad in [
            BaseHash {
                layer: 3,
                edit: 2,
                base_hash: "cc".into(),
            },
            BaseHash {
                layer: 3,
                edit: 3,
                base_hash: "cc".into(),
            },
            BaseHash {
                layer: 4,
                edit: 1,
                base_hash: "cc".into(),
            },
            BaseHash {
                layer: 0,
                edit: 1,
                base_hash: "cc".into(),
            },
        ] {
            assert_eq!(
                f.rebase("ann", BASE_A, &[bad]).unwrap_err().code,
                ErrorCode::InvalidQuery
            );
        }
        assert_eq!(
            f.rebase("ann", BASE_B, &[]).unwrap_err().code,
            ErrorCode::InvalidQuery
        );
        assert_eq!(
            f.rebase("ann", "snapshot-1", &[]).unwrap_err().code,
            ErrorCode::InvalidQuery
        );
        assert_eq!(f.revisions.len(), n);
    }

    #[test]
    fn a_clone_has_the_layers_of_one_revision_and_one_revision() {
        let f = file();
        let c = f.clone_as("dc-move-b", Some("r2"), "cy").unwrap();
        assert_eq!(c.revisions.len(), 1);
        assert_eq!(c.revisions[0].action, "clone of dc-move r2");
        assert_eq!(c.revisions[0].layers, f.revisions[1].layers);
        assert_eq!(c.pool.len(), 1);
        assert_eq!(c.check(), Ok(()));
        assert_eq!(
            f.clone_as("Bad", None, "cy").unwrap_err().code,
            ErrorCode::InvalidQuery
        );
    }

    #[test]
    fn an_idempotency_key_gives_the_revision_of_its_request() {
        let mut f = file();
        let layer = state("device-down r3");
        let request = request_hash("addLayer", &layer);
        assert_eq!(f.replay(Some("k1"), &request), Ok(None));
        f.add_layer("ann", &layer).unwrap();
        f.remember(Some("k1"), &request);
        assert_eq!(f.replay(Some("k1"), &request), Ok(Some(3)));
        let other = request_hash("addLayer", &state("device-down r4"));
        assert_eq!(
            f.replay(Some("k1"), &other).unwrap_err().code,
            ErrorCode::InvalidQuery
        );
        assert_eq!(
            f.replay(Some("a b"), &request).unwrap_err().code,
            ErrorCode::InvalidQuery
        );
        assert_eq!(f.replay(None, &request), Ok(None));
        // The file reads back to the same value.
        let text = serde_json::to_string(&f).unwrap();
        assert_eq!(serde_json::from_str::<File>(&text).unwrap(), f);
    }
}
