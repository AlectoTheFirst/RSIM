//! Request-local views. Only authorized records enter the in-memory
//! scenario engine. A successful write commits a checked revision under the
//! original permit. The synchronous engine never opens a database or folder.
use rsim_cli::{
    ErrorCode, QueryError,
    scenarios::{Change, File, ScenarioStore, Scenarios, Stored},
    suites::{SuiteStore, Suites},
};
use rsim_contract::{
    registry::policy::{Call, Change as Effect, Resource},
    scenario::{DraftIn, ScenarioIn, ScenarioMeta, ScenarioOrigin, is_draft_name},
    suite::SuiteFile,
};
use rsim_inventory::{
    installation::{Collection, Document, QueryPermit, Record, WorkspaceKey},
    security::Fault,
};
use rsim_mcp::tools::Tools;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
type Rows = BTreeMap<String, Record>;
type Result<T> = std::result::Result<T, Fault>;
type Engine<T> = std::result::Result<T, QueryError>;
fn bad() -> QueryError {
    QueryError::new(
        ErrorCode::ScenarioStore,
        "workspace unavailable".to_string(),
    )
}
fn unknown() -> QueryError {
    QueryError::new(ErrorCode::UnknownScenario, "object unavailable".to_string())
}
fn invalid() -> QueryError {
    QueryError::new(
        ErrorCode::InvalidQuery,
        "invalid workspace request".to_string(),
    )
}
fn value(data: impl serde::Serialize) -> Engine<Value> {
    serde_json::to_value(data).map_err(|_| bad())
}

struct Files {
    draft: bool,
    rows: Rows,
    files: RwLock<BTreeMap<String, Stored>>,
}
impl std::fmt::Debug for Files {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Private scenario store")
    }
}
impl Files {
    fn build(rows: Rows, draft: bool) -> Result<Self> {
        let mut files = BTreeMap::new();
        for (name, row) in &rows {
            let file: File = serde_json::from_value(row.document.data["file"].clone())
                .map_err(|_| Fault::Integrity)?;
            file.check().map_err(|_| Fault::Integrity)?;
            if &file.name != name || is_draft_name(name) != draft {
                return Err(Fault::Integrity);
            }
            let meta: ScenarioMeta = serde_json::from_value(row.document.data["meta"].clone())
                .map_err(|_| Fault::Integrity)?;
            if draft != (meta.origin == ScenarioOrigin::Draft) {
                return Err(Fault::Integrity);
            }
            files.insert(name.clone(), Stored { file, meta });
        }
        Ok(Self {
            draft,
            rows,
            files: RwLock::new(files),
        })
    }
    fn check(&self, name: &str) -> Engine<()> {
        if is_draft_name(name) != self.draft {
            return Err(invalid());
        }
        if self.rows.get(name).is_some_and(|r| !r.writable) {
            return Err(QueryError::new(
                ErrorCode::Forbidden,
                "read only".to_string(),
            ));
        }
        Ok(())
    }
    fn changes(&self, kind: Collection) -> Result<Vec<Edit>> {
        let files = self.files.read().map_err(|_| Fault::Integrity)?;
        let mut documents = BTreeMap::new();
        for (name, stored) in files.iter() {
            stored.file.check().map_err(|_| Fault::Integrity)?;
            documents.insert(name.clone(), json!({"file":stored.file,"meta":stored.meta}));
        }
        Ok(changes(kind, &self.rows, documents))
    }
}
impl ScenarioStore for Files {
    fn names(&self) -> Engine<Vec<String>> {
        Ok(self
            .files
            .read()
            .map_err(|_| bad())?
            .keys()
            .cloned()
            .collect())
    }
    fn read(&self, name: &str) -> Engine<Stored> {
        self.files
            .read()
            .map_err(|_| bad())?
            .get(name)
            .cloned()
            .ok_or_else(unknown)
    }
    fn update(&self, name: &str, _: &str, change: &mut Change<'_>) -> Engine<()> {
        self.check(name)?;
        let mut map = self.files.write().map_err(|_| bad())?;
        let old = map.get(name).cloned();
        if let Some(file) = change(old.as_ref().map(|s| s.file.clone()))? {
            file.check().map_err(|_| invalid())?;
            if file.name != name {
                return Err(invalid());
            }
            let meta = old.map(|s| s.meta).unwrap_or_else(|| ScenarioMeta {
                origin: if self.draft {
                    ScenarioOrigin::Draft
                } else {
                    ScenarioOrigin::Workspace
                },
                ..Default::default()
            });
            map.insert(name.into(), Stored { file, meta });
        }
        Ok(())
    }
    fn delete(&self, name: &str, _: &str) -> Engine<bool> {
        self.check(name)?;
        Ok(self
            .files
            .write()
            .map_err(|_| bad())?
            .remove(name)
            .is_some())
    }
    fn rename(&self, from: &str, to: &str, _: &str) -> Engine<()> {
        self.check(from)?;
        self.check(to)?;
        if self.draft {
            return Err(invalid());
        }
        let mut map = self.files.write().map_err(|_| bad())?;
        if map.contains_key(to) {
            return Err(invalid());
        }
        let old = map.remove(from).ok_or_else(unknown)?;
        map.insert(
            to.into(),
            Stored {
                file: old.file.renamed(to)?,
                meta: old.meta,
            },
        );
        Ok(())
    }
}
struct Catalog {
    rows: Rows,
    files: RwLock<BTreeMap<String, SuiteFile>>,
}
impl std::fmt::Debug for Catalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Private suite store")
    }
}
impl Catalog {
    fn build(rows: Rows) -> Result<Self> {
        let mut files = BTreeMap::new();
        for (name, row) in &rows {
            let suite: SuiteFile =
                serde_json::from_value(row.document.data.clone()).map_err(|_| Fault::Integrity)?;
            rsim_cli::suites::check(&suite).map_err(|_| Fault::Integrity)?;
            if &suite.name != name {
                return Err(Fault::Integrity);
            }
            files.insert(name.clone(), suite);
        }
        Ok(Self {
            rows,
            files: RwLock::new(files),
        })
    }
    fn changes(&self) -> Result<Vec<Edit>> {
        let files = self.files.read().map_err(|_| Fault::Integrity)?;
        Ok(changes(
            Collection::Suite,
            &self.rows,
            files.iter().map(|(k, v)| (k.clone(), json!(v))).collect(),
        ))
    }
}
impl SuiteStore for Catalog {
    fn names(&self) -> Engine<Vec<String>> {
        Ok(self
            .files
            .read()
            .map_err(|_| bad())?
            .keys()
            .cloned()
            .collect())
    }
    fn read(&self, name: &str) -> Engine<SuiteFile> {
        self.files
            .read()
            .map_err(|_| bad())?
            .get(name)
            .cloned()
            .ok_or_else(|| {
                QueryError::new(ErrorCode::UnknownSuite, "object unavailable".to_string())
            })
    }
    fn writable(&self) -> bool {
        true
    }
    fn put(&self, file: &SuiteFile, _: &str) -> Engine<bool> {
        if self.rows.get(&file.name).is_some_and(|r| !r.writable) {
            return Err(unknown());
        }
        Ok(self
            .files
            .write()
            .map_err(|_| bad())?
            .insert(file.name.clone(), file.clone())
            .is_none())
    }
    fn delete(&self, name: &str, _: &str) -> Engine<bool> {
        if self.rows.get(name).is_some_and(|r| !r.writable) {
            return Err(unknown());
        }
        Ok(self
            .files
            .write()
            .map_err(|_| bad())?
            .remove(name)
            .is_some())
    }
}
struct Edit {
    kind: Collection,
    previous: Option<String>,
    document: Option<Document>,
}
fn changes(kind: Collection, rows: &Rows, mut documents: BTreeMap<String, Value>) -> Vec<Edit> {
    let mut edits = Vec::new();
    for (name, record) in rows {
        let data = documents.remove(name);
        if data.as_ref() != Some(&record.document.data) {
            edits.push(Edit {
                kind,
                previous: Some(name.clone()),
                document: data.map(|data| Document {
                    name: name.clone(),
                    data,
                }),
            });
        }
    }
    for (name, data) in documents {
        edits.push(Edit {
            kind,
            previous: None,
            document: Some(Document { name, data }),
        });
    }
    edits
}

pub(crate) struct View {
    scenarios: Arc<Files>,
    drafts: Arc<Files>,
    catalog: Arc<Catalog>,
    saved: Rows,
    documents: RwLock<BTreeMap<String, Value>>,
}
pub(crate) fn draft_selector(call: &Call) -> bool {
    call.arguments
        .get("scenario")
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("d-"))
        .is_some_and(|id| {
            id.len() == 16
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
}

impl View {
    pub async fn load(permit: &QueryPermit, key: &WorkspaceKey, call: &Call) -> Result<Self> {
        let grant = permit.target().requirements().ok_or(Fault::Forbidden)?;
        let resource = grant.policy.resource;
        let draft_layer = matches!(
            resource,
            Resource::Query
                | Resource::Reference
                | Resource::Table
                | Resource::TableSet
                | Resource::Twin
        ) && draft_selector(call);
        let drafts = resource == Resource::Draft || draft_layer;
        let saved = call.operation.ends_with("SavedQuery") || call.operation == "listSavedQueries";
        let scenarios = !saved
            && (resource == Resource::Workspace
                || call.arguments.contains_key("scenario") && !draft_layer
                || matches!(call.operation.as_str(), "promoteDraft" | "createDraft"));
        let suites = matches!(
            call.operation.as_str(),
            "listSuites" | "runSuite" | "deleteSuite" | "putSuite"
        ) || (call.operation == "getImpact" || scenarios || drafts)
            && permit.identity().has("rsim.twin.claims");
        let load = |read: bool, kind| async move {
            if read {
                let mut rows = permit.workspace(key, kind, None).await?;
                if matches!(kind, Collection::Scenario | Collection::Suite)
                    && permit.identity().has("rsim.whatif.read")
                {
                    for (name, row) in permit.imports(key, kind).await? {
                        // A remote source cannot take over an existing local name.
                        rows.entry(name).or_insert(row);
                    }
                }
                Ok(rows)
            } else {
                Ok(Rows::new())
            }
        };
        let scenarios = Files::build(load(scenarios, Collection::Scenario).await?, false)?;
        let drafts = Files::build(load(drafts, Collection::Draft).await?, true)?;
        let catalog = Catalog::build(load(suites, Collection::Suite).await?)?;
        let rows = load(saved, Collection::SavedQuery).await?;
        let documents = rows
            .iter()
            .map(|(k, r)| (k.clone(), r.document.data.clone()))
            .collect();
        Ok(Self {
            scenarios: Arc::new(scenarios),
            drafts: Arc::new(drafts),
            catalog: Arc::new(catalog),
            saved: rows,
            documents: RwLock::new(documents),
        })
    }
    pub fn tools(&self, tools: Tools, draft: bool) -> Tools {
        let records = if draft {
            self.drafts.clone()
        } else {
            self.scenarios.clone()
        };
        tools
            .with_scenarios(Scenarios::with_store(records))
            .with_suites(Suites::with_store(self.catalog.clone()))
    }
    fn rows(&self, kind: Collection) -> Result<&Rows> {
        Ok(match kind {
            Collection::Scenario => &self.scenarios.rows,
            Collection::Draft => &self.drafts.rows,
            Collection::Suite => &self.catalog.rows,
            Collection::SavedQuery => &self.saved,
            _ => return Err(Fault::Forbidden),
        })
    }
    pub async fn commit(&self, permit: &QueryPermit, key: &WorkspaceKey) -> Result<()> {
        let grant = permit.target().requirements().ok_or(Fault::Forbidden)?;
        if grant.policy.change != Effect::Write {
            return Ok(());
        }
        let mut edits = self.scenarios.changes(Collection::Scenario)?;
        edits.extend(self.drafts.changes(Collection::Draft)?);
        edits.extend(self.catalog.changes()?);
        edits.extend(changes(
            Collection::SavedQuery,
            &self.saved,
            self.documents.read().map_err(|_| Fault::Integrity)?.clone(),
        ));
        if edits.is_empty() {
            return Ok(());
        }
        let previous = edits
            .iter()
            .filter_map(|e| e.previous.as_ref().map(|name| (e.kind, name)))
            .collect::<Vec<_>>();
        let mut after = edits
            .iter()
            .filter_map(|e| e.document.as_ref().map(|doc| (e.kind, doc)));
        let replacement = after.next();
        if previous.len() > 1
            || after.next().is_some()
            || (edits.len() > 1
                && !matches!(grant.operation.as_str(), "promoteDraft" | "patchScenario"))
        {
            return Err(Fault::Integrity);
        }
        let prior = previous
            .first()
            .map(|(kind, name)| self.rows(*kind)?.get(*name).ok_or(Fault::Integrity))
            .transpose()?;
        let (kind, document) = replacement
            .map(|(kind, d)| (kind, Some(d.clone())))
            .unwrap_or((edits[0].kind, None));
        permit.change_document(key, kind, prior, document).await
    }

    pub fn operation(&self, call: &Call, tools: &Tools, who: &str) -> Engine<Option<Value>> {
        let mut args = call.arguments.clone();
        let name = call.operation.as_str();
        let field = |k: &str| {
            call.arguments
                .get(k)
                .and_then(Value::as_str)
                .ok_or_else(invalid)
        };
        let output = match name {
            "listSavedQueries" => value(self.saved.keys().collect::<Vec<_>>())?,
            "getSavedQuery" => self
                .saved
                .get(field("name")?)
                .ok_or_else(unknown)?
                .document
                .data
                .clone(),
            "putSavedQuery" => {
                let name = field("name")?;
                let data = call
                    .arguments
                    .get("query")
                    .and_then(Value::as_object)
                    .ok_or_else(invalid)?;
                if data.contains_key("topology") || data.contains_key("reference") {
                    return Err(invalid());
                }
                let mut normalized = data.clone();
                let set = rsim_cli::args::mode(&normalized)?;
                normalized.remove("mode");
                normalized.remove("form");
                normalized.insert("topology".into(), "store".into());
                if set {
                    rsim_cli::args::set_query(&normalized, &[])?;
                } else {
                    rsim_cli::args::query(&normalized, &[])?;
                }
                self.documents
                    .write()
                    .map_err(|_| bad())?
                    .insert(name.into(), Value::Object(data.clone()));
                json!({"name":name})
            }
            "deleteSavedQuery" => {
                if self
                    .documents
                    .write()
                    .map_err(|_| bad())?
                    .remove(field("name")?)
                    .is_none()
                {
                    return Err(unknown());
                }
                json!({"deleted":true})
            }
            "putSuite" => {
                let file: SuiteFile =
                    serde_json::from_value(args.remove("suite").ok_or_else(invalid)?)
                        .map_err(|_| invalid())?;
                tools.suites()?.put(&file, who)?;
                value(file)?
            }
            "deleteSuite" => {
                tools.suites()?.delete(field("suite")?, who)?;
                json!({"deleted":true})
            }
            "createDraft" => {
                let request: DraftIn =
                    serde_json::from_value(Value::Object(args)).map_err(|_| invalid())?;
                if self.drafts.rows.len() >= rsim_contract::scenario::MAX_DRAFTS {
                    return Err(invalid());
                }
                let id = format!(
                    "d-{}",
                    &rsim_inventory::new_secret("").map_err(|_| bad())?.0[..16]
                );
                let drafts = tools.scenarios()?;
                let mut written = if let Some(source) = request.clone_from {
                    if request.base.is_some() {
                        return Err(invalid());
                    }
                    let file = self.scenarios.read(&source)?.file.clone_as(
                        &id,
                        request.revision.as_deref(),
                        who,
                    )?;
                    drafts.import(
                        tools,
                        who,
                        &rsim_contract::scenario::ScenarioImportIn {
                            file: Some(value(file)?),
                            ..Default::default()
                        },
                    )?
                } else {
                    if request.revision.is_some() {
                        return Err(invalid());
                    }
                    drafts.create(
                        tools,
                        who,
                        None,
                        &ScenarioIn {
                            name: id.clone(),
                            base: request.base,
                        },
                    )?
                };
                if let Some(layer) = request.layer {
                    written = drafts.add_layer(tools, who, None, &id, &layer)?;
                }
                value(written.out)?
            }
            "promoteDraft" => {
                let from = field("draft")?;
                let to = field("name")?;
                let file = tools.scenarios()?.file(from)?;
                let dest = Scenarios::with_store(self.scenarios.clone());
                let result = dest.import(
                    tools,
                    who,
                    &rsim_contract::scenario::ScenarioImportIn {
                        file: Some(value(file)?),
                        name: Some(to.to_string()),
                        ..Default::default()
                    },
                )?;
                tools.scenarios()?.delete(from, who)?;
                value(result.out)?
            }
            "importScenario" => {
                let body = serde_json::from_value(Value::Object(args)).map_err(|_| invalid())?;
                value(tools.scenarios()?.import(tools, who, &body)?.out)?
            }
            "patchScenario" | "patchDraft" => {
                let key = if name == "patchDraft" {
                    "draft"
                } else {
                    "scenario"
                };
                args.remove(key);
                let body = serde_json::from_value(Value::Object(args)).map_err(|_| invalid())?;
                value(
                    tools
                        .scenarios()?
                        .patch(tools, who, field(key)?, &body)?
                        .out,
                )?
            }
            "deleteScenario" | "deleteDraft" => {
                tools.scenarios()?.delete(
                    field(if name == "deleteDraft" {
                        "draft"
                    } else {
                        "scenario"
                    })?,
                    who,
                )?;
                json!({"deleted":true})
            }
            "exportScenario" | "exportDraft" => {
                tools
                    .scenarios()?
                    .export_file(field(if name == "exportDraft" {
                        "draft"
                    } else {
                        "scenario"
                    })?)?
            }
            _ => return Ok(None),
        };
        Ok(Some(output))
    }
}
