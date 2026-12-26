//! Translate authenticated legacy workspace files. Never look up an old
//! identifier against a live service or silently move an edit to a new base.
use crate::{
    Failure::*,
    Result,
    journal::Journal,
    legacy::identity,
    require,
    translation::{Mappings, Report, mappings},
};
use rsim_contract::{
    scenario::{EditIn, ScenarioMeta, ScenarioOrigin, is_draft_name, is_scenario_name},
    suite::{SUITE_VERSION, SuiteFile},
    twin::{snapshot_name, snapshot_second},
};
use rsim_inventory::installation::{Collection, Document};
use rsim_scenario::{
    File,
    file::{Entry, Replay},
};
use rsim_store::Hash as Id;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

type Subject = [u8; 16];

#[cfg(test)]
mod tests;

/// A reviewer has to account for every resource, including resources that
/// have no owner. No missing reference is treated as an empty document.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub owners: BTreeMap<String, Owner>,
    pub resources: Vec<Resource>,
    pub invalidation: Invalidation,
    pub git: Vec<GitPin>,
    pub receipts: Vec<HistoricalRequest>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub subject: Subject,
    pub proof: Id,
    pub identity_revision: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invalidation {
    pub sessions: Id,
    pub tokens: Id,
    pub transient_links: Id,
    pub retired_clients: Id,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalRequest {
    pub request: Id,
    pub disposition: RequestState,
    pub evidence: Id,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RequestState {
    Completed,
    Reconciled,
    Uncertain,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitPin {
    pub source: Id,
    pub commit: String,
    pub original: Id,
    pub approved_commit: String,
    pub translated: Id,
    pub review: Id,
    pub replacement: Id,
    pub resync_required: bool,
    pub resources: Vec<Subject>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub object: Subject,
    pub digest: Id,
    pub owner: Option<String>,
    pub disposition: Disposition,
    pub content: Content,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Disposition {
    Retain {
        approval: Id,
    },
    Prefix {
        approval: Id,
        last_revision: usize,
        quarantine: Id,
        descendants: Id,
    },
    Exclude {
        quarantine: Id,
        descendants: Id,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Content {
    Scenario {
        file: File,
    },
    Draft {
        file: File,
        expires: u64,
    },
    Suite {
        suite: SuiteFile,
    },
    SavedQuery {
        name: String,
        query: Value,
    },
    Comparison {
        name: String,
        left: String,
        right: String,
        query: Value,
    },
    Section {
        name: String,
        base: String,
        reference: String,
    },
}

pub struct Imported {
    pub subject: Subject,
    pub revision: u64,
    pub object: Subject,
    pub kind: Collection,
    pub document: Document,
    pub expires: Option<u64>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct Archive {
    pub layers: BTreeMap<String, String>,
    pub receipts: BTreeMap<String, ReplayRecord>,
    pub excluded: BTreeMap<String, Id>,
    pub git: BTreeMap<Id, Id>,
    pub requests: BTreeMap<Id, Id>,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplayRecord {
    pub request: String,
    pub revision: usize,
}
impl Archive {
    fn new() -> Self {
        Self {
            layers: BTreeMap::new(),
            receipts: BTreeMap::new(),
            excluded: BTreeMap::new(),
            git: BTreeMap::new(),
            requests: BTreeMap::new(),
        }
    }
}

pub struct Bases(BTreeMap<String, Mappings>);
impl Bases {
    pub fn load(
        journal: &Journal,
        cycles: impl Iterator<Item = u64>,
        report: &Report,
    ) -> Result<Self> {
        let mut bases = BTreeMap::new();
        for cycle in cycles {
            if report.excluded.contains(&cycle) {
                continue;
            }
            let map = mappings(journal, cycle)?;
            let name = snapshot_name(map.time_ms);
            require(bases.insert(name, map).is_none(), Integrity)?;
        }
        require(bases.len() == report.snapshots, Integrity)?;
        Ok(Self(bases))
    }

    fn get(&self, base: &str) -> Result<&Mappings> {
        let m = self.0.get(base).ok_or(Provenance)?;
        require(snapshot_second(base) == Some(m.time_ms / 1000), Integrity)?;
        Ok(m)
    }

    pub fn section(&self, base: &str, reference: &str) -> Result<String> {
        let (prefix, old) = reference.rsplit_once('@').ok_or(Provenance)?;
        let (device, section) = prefix.split_once('/').ok_or(Provenance)?;
        let mapped = self
            .get(base)?
            .devices
            .get(device)
            .and_then(|d| d.sections.get(section))
            .ok_or(Provenance)?;
        require(
            matches!(old.len(), 12 | 64) && mapped.old.to_string().starts_with(old),
            Provenance,
        )?;
        Ok(format!("{prefix}@{}", &mapped.new.to_string()[..old.len()]))
    }

    fn query(&self, value: &mut Value, base: Option<&str>, depth: u8) -> Result<()> {
        require(depth <= 24, Budget)?;
        match value {
            Value::Array(children) => {
                for v in children {
                    self.query(v, base, depth + 1)?
                }
            }
            Value::Object(map) => {
                require(
                    !map.keys().any(|k| {
                        matches!(
                            k.as_str(),
                            "token"
                                | "credentials"
                                | "password"
                                | "url"
                                | "topology"
                                | "store"
                                | "session"
                                | "qid"
                        )
                    }),
                    Provenance,
                )?;
                let here = map
                    .get("snapshot")
                    .or_else(|| map.get("base"))
                    .map(|v| v.as_str().ok_or(Provenance))
                    .transpose()?
                    .map(str::to_owned);
                let scope = here.as_deref().or(base);
                if let Some(b) = scope {
                    self.get(b)?;
                }
                for (field, v) in map {
                    match field.as_str() {
                        "source_ref" | "section_ref" | "reference" | "file" => {
                            let original = v.as_str().ok_or(Provenance)?;
                            *v = Value::String(self.section(scope.ok_or(Provenance)?, original)?);
                        }
                        "compare" | "before" | "after" | "left" | "right" if v.is_string() => {
                            self.get(v.as_str().ok_or(Provenance)?)?;
                        }
                        _ => self.query(v, scope, depth + 1)?,
                    }
                }
            }
            Value::String(s) if s.contains('/') && s.contains('@') => {
                *s = self.section(base.ok_or(Provenance)?, s)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn rewrite(&self, entry: &mut Entry, base: &str) -> Result<()> {
        let graph = self.get(base)?;
        for edit in &mut entry.edits {
            match edit {
                EditIn::ReplaceSection {
                    device,
                    section,
                    base_hash,
                    ..
                } => {
                    let map = graph
                        .devices
                        .get(device)
                        .and_then(|d| d.sections.get(section))
                        .ok_or(Provenance)?;
                    require(*base_hash == map.old.to_string(), Provenance)?;
                    *base_hash = map.new.to_string();
                }
                EditIn::MergeSnippet {
                    device, section, ..
                }
                | EditIn::PatchStanza {
                    device, section, ..
                } => {
                    require(
                        graph
                            .devices
                            .get(device)
                            .is_some_and(|d| d.sections.contains_key(section)),
                        Provenance,
                    )?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn scenario(
        &self,
        file: &File,
        object: &str,
        prefix: Option<usize>,
        archive: &mut Archive,
    ) -> Result<File> {
        file.check().map_err(|_| Integrity)?;
        let count = prefix.unwrap_or(file.revisions.len());
        require(
            count > 0
                && count <= file.revisions.len()
                && prefix.is_none_or(|_| count < file.revisions.len()),
            Provenance,
        )?;
        for (key, entry) in &file.pool {
            require(*key == layer_key(entry)?, Integrity)?;
        }
        let mut next = file.clone();
        next.pool.clear();
        next.keys.clear();
        next.revisions.truncate(count);
        for (revision, r) in next.revisions.iter_mut().enumerate() {
            self.get(&r.base)?;
            for slot in &mut r.layers {
                let previous = slot.key.clone();
                let mut entry = file.pool.get(&previous).ok_or(Integrity)?.clone();
                self.rewrite(&mut entry, &r.base)?;
                let key = layer_key(&entry)?;
                archive.layers.insert(
                    format!("{object}/r{}/{previous}", revision + 1),
                    key.clone(),
                );
                if let Some(old) = next.pool.get(&key) {
                    require(identity(old)? == identity(&entry)?, Integrity)?;
                } else {
                    next.pool.insert(key.clone(), entry);
                }
                slot.key = key;
            }
        }
        for (key, Replay { request, revision }) in &file.keys {
            rsim_scenario::file::check_key(key).map_err(|_| Integrity)?;
            archive.receipts.insert(
                format!("{object}/{key}"),
                ReplayRecord {
                    request: request.clone(),
                    revision: *revision,
                },
            );
        }
        next.check().map_err(|_| Integrity)?;
        Ok(next)
    }
}

fn layer_key(entry: &Entry) -> Result<String> {
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(entry).map_err(|_| Integrity)?);
    Ok(blake3::hash(&bytes).to_hex()[..32].to_owned())
}
fn valid(id: Id) -> bool {
    id.0 != [0; 32]
}
fn commit(id: &str) -> bool {
    matches!(id.len(), 40 | 64)
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn object_id(id: &Subject) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

impl Review {
    pub fn translate(&self, bases: &Bases, now: u64) -> Result<(Vec<Imported>, Archive)> {
        let revocations = &self.invalidation;
        require(
            [
                revocations.sessions,
                revocations.tokens,
                revocations.transient_links,
                revocations.retired_clients,
            ]
            .into_iter()
            .all(valid),
            Provenance,
        )?;
        let mut archive = Archive::new();
        for event in &self.receipts {
            require(
                valid(event.request)
                    && valid(event.evidence)
                    && event.disposition != RequestState::Uncertain
                    && archive
                        .requests
                        .insert(event.request, event.evidence)
                        .is_none(),
                Cutover,
            )?;
        }
        let mut objects = BTreeMap::new();
        let mut names = BTreeSet::new();
        let mut drafts = BTreeMap::new();
        let mut outputs = Vec::new();
        let mut required = Vec::new();
        for resource in &self.resources {
            let id = resource.object;
            let name = object_id(&id);
            require(
                id != [0; 16]
                    && !objects.contains_key(&id)
                    && !archive.excluded.contains_key(&name)
                    && resource.digest == identity(&resource.content)?,
                Integrity,
            )?;
            let prefix = match resource.disposition {
                Disposition::Exclude {
                    quarantine,
                    descendants,
                } => {
                    require(valid(quarantine) && valid(descendants), Provenance)?;
                    archive.excluded.insert(name, quarantine);
                    continue;
                }
                Disposition::Retain { approval } => {
                    require(valid(approval), Provenance)?;
                    None
                }
                Disposition::Prefix {
                    approval,
                    last_revision,
                    quarantine,
                    descendants,
                } => {
                    require(
                        valid(approval)
                            && valid(quarantine)
                            && valid(descendants)
                            && matches!(
                                resource.content,
                                Content::Scenario { .. } | Content::Draft { .. }
                            ),
                        Provenance,
                    )?;
                    archive.excluded.insert(name.clone(), quarantine);
                    Some(last_revision)
                }
            };
            let owner = self
                .owners
                .get(resource.owner.as_ref().ok_or(Ownership)?)
                .ok_or(Ownership)?;
            require(
                owner.subject != [0; 16] && valid(owner.proof) && owner.identity_revision > 0,
                Ownership,
            )?;
            let (kind, document, expires) = match &resource.content {
                Content::Scenario { file } | Content::Draft { file, .. } => {
                    let mut meta = ScenarioMeta::default();
                    let mut until = None;
                    let kind = if let Content::Draft { expires, .. } = resource.content {
                        let n = drafts.entry(owner.subject).or_insert(0usize);
                        *n += 1;
                        require(
                            is_draft_name(&file.name)
                                && *n <= 8
                                && expires > now
                                && expires - now <= 86400,
                            Ownership,
                        )?;
                        meta.origin = ScenarioOrigin::Draft;
                        until = Some(expires);
                        Collection::Draft
                    } else {
                        require(!is_draft_name(&file.name), Ownership)?;
                        Collection::Scenario
                    };
                    let next = bases.scenario(file, &name, prefix, &mut archive)?;
                    for link in &next.suites {
                        required.push((owner.subject, "suite", link.clone()));
                    }
                    (
                        kind,
                        Document {
                            name: next.name.clone(),
                            data: json!({"file":next,"meta":meta}),
                        },
                        until,
                    )
                }
                Content::Suite { suite } => {
                    require(
                        suite.rsim_suite == SUITE_VERSION && is_scenario_name(&suite.name),
                        Integrity,
                    )?;
                    let mut next = suite.clone();
                    let mut assertions = BTreeSet::new();
                    for entry in &mut next.assertions {
                        require(
                            !entry.name.is_empty()
                                && assertions.insert(&entry.name)
                                && rsim_contract::claim::claim(&entry.claim).is_some(),
                            Integrity,
                        )?;
                        if let Some(q) = entry.query.take() {
                            let mut value = Value::Object(q);
                            bases.query(&mut value, None, 0)?;
                            entry.query = Some(value.as_object().ok_or(Integrity)?.clone());
                        }
                    }
                    (
                        Collection::Suite,
                        Document {
                            name: suite.name.clone(),
                            data: json!(next),
                        },
                        None,
                    )
                }
                Content::SavedQuery { name, query } => {
                    let mut next = query.clone();
                    require(
                        next.is_object() && next.get("reference").is_none(),
                        Provenance,
                    )?;
                    bases.query(&mut next, None, 0)?;
                    (
                        Collection::SavedQuery,
                        Document {
                            name: name.clone(),
                            data: next,
                        },
                        None,
                    )
                }
                Content::Comparison {
                    name,
                    left,
                    right,
                    query,
                } => {
                    bases.get(left)?;
                    bases.get(right)?;
                    let mut next = query.clone();
                    bases.query(&mut next, None, 0)?;
                    (
                        Collection::SavedQuery,
                        Document {
                            name: name.clone(),
                            data: json!({"left":left,"right":right,"query":next}),
                        },
                        None,
                    )
                }
                Content::Section {
                    name,
                    base,
                    reference,
                } => {
                    let link = bases.section(base, reference)?;
                    (
                        Collection::SavedQuery,
                        Document {
                            name: name.clone(),
                            data: json!({"snapshot":base,"section_ref":link}),
                        },
                        None,
                    )
                }
            };
            require(
                !document.name.is_empty()
                    && document.name.len() <= 255
                    && names.insert((owner.subject, kind.name(), document.name.clone())),
                Ownership,
            )?;
            objects.insert(id, (resource.digest, identity(&document)?));
            outputs.push(Imported {
                subject: owner.subject,
                revision: owner.identity_revision,
                object: id,
                kind,
                document,
                expires,
            });
        }
        require(
            required.iter().all(|required| names.contains(required)),
            Ownership,
        )?;
        for source in &self.git {
            require(
                source.resync_required
                    && valid(source.source)
                    && valid(source.review)
                    && valid(source.replacement)
                    && commit(&source.commit)
                    && commit(&source.approved_commit)
                    && !source.resources.is_empty(),
                Provenance,
            )?;
            let mut original = BTreeMap::new();
            let mut translated = BTreeMap::new();
            for object in &source.resources {
                let (old, new) = objects.get(object).ok_or(Provenance)?;
                require(original.insert(object_id(object), old).is_none(), Integrity)?;
                translated.insert(object_id(object), new);
            }
            require(
                identity(&original)? == source.original
                    && identity(&translated)? == source.translated
                    && (source.original == source.translated
                        || source.commit != source.approved_commit)
                    && archive
                        .git
                        .insert(source.source, identity(source)?)
                        .is_none(),
                Provenance,
            )?;
        }
        Ok((outputs, archive))
    }
}
