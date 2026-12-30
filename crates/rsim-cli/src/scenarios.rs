//! The operations on the named scenarios of a scenario store. A write
//! builds the twin of the new revision first, and a revision whose twin
//! does not build is not written.

use std::sync::Arc;

use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::scenario::{
    CloneIn, DraftIn, LayerChange, LayerIn, RebaseIn, RevertIn, ScenarioImportIn, ScenarioIn,
    ScenarioOut, ScenarioPatchIn, ScenarioSpec, ScenariosOut,
};
use rsim_contract::twin::{ScenarioKey, ScenarioRef, TwinJson, snapshot_second};
use rsim_scenario::file::request_hash;
pub use rsim_scenario::{
    File, MemoryStore, ScenarioStore, Stored,
    history::{self, History, Root, Select, Source, View},
    store::{Change, LayerWrite, RevisionWrite},
};
mod delivery;
pub use delivery::{LayerMutation, LayerReply, LayerRequest, LayerResponse};
use rsim_scenario::{Folder, layers};
pub use rsim_scenario::{Plan, layers::brief};

use crate::commands::{self, Loaded};

/// The snapshots that a scenario can have as its base.
pub trait Bases {
    /// The name of the newest snapshot.
    fn newest(&self) -> Result<String, QueryError>;
    /// Refuses a base on which no twin can be built.
    fn check(&self, base: &str) -> Result<(), QueryError>;
    /// The twin of the scenario `name` on `base` with the layers of `plan`.
    fn build(&self, name: &str, base: &str, plan: &Plan) -> Result<Loaded, QueryError>;
}

/// The snapshots of the store in a data folder: the newest snapshot and
/// its parents.
pub struct StoreBases<'a>(pub &'a str);

impl Bases for StoreBases<'_> {
    fn newest(&self) -> Result<String, QueryError> {
        let err = |d: String| QueryError::new(ErrorCode::Store, d);
        let store = commands::open_store(self.0)?;
        let head = store
            .head_manifest()
            .map_err(|e| err(e.to_string()))?
            .ok_or_else(|| err(format!("{} has no snapshot", self.0)))?;
        Ok(TwinJson::snapshot(head.time).id)
    }

    fn check(&self, base: &str) -> Result<(), QueryError> {
        commands::base_cycle(&commands::open_store(self.0)?, base).map(|_| ())
    }

    fn build(&self, name: &str, base: &str, plan: &Plan) -> Result<Loaded, QueryError> {
        commands::load_scenario(self.0, name, base, plan)
    }
}

/// The result of a write.
pub struct Written {
    pub out: ScenarioOut,
    /// The twin of the new revision, if the write built one.
    pub twin: Option<Loaded>,
}

/// One revision of a scenario, for the build of its twin.
pub struct Resolved {
    pub name: String,
    pub base: String,
    pub plan: Plan,
    pub identity: TwinJson,
}

/// The scenarios of a scenario store.
#[derive(Clone, Debug)]
pub struct Scenarios {
    store: Arc<dyn ScenarioStore>,
}

fn unknown(name: &str) -> QueryError {
    QueryError::new(ErrorCode::UnknownScenario, format!("no scenario {name}"))
}

fn exists(name: &str) -> QueryError {
    QueryError::new(
        ErrorCode::ScenarioExists,
        format!("the scenario {name} exists"),
    )
}

fn invalid(detail: impl Into<String>) -> QueryError {
    QueryError::new(ErrorCode::InvalidQuery, detail)
}

/// Validate the enabled edits even when the response contains only a receipt.
fn validated(
    file: &File,
    index: usize,
    bases: &dyn Bases,
) -> Result<(Plan, Option<Loaded>), QueryError> {
    let revision = &file.revisions[index];
    let plan = Plan::of(file, revision)?;
    let twin = if plan.layers.is_empty() {
        None
    } else {
        Some(bases.build(&file.name, &revision.base, &plan)?)
    };
    // A long build may outlive the snapshot retained by the server.
    bases.check(&revision.base)?;
    Ok((plan, twin))
}

fn built(
    file: &File,
    index: usize,
    bases: &dyn Bases,
) -> Result<(ScenarioOut, Option<Loaded>), QueryError> {
    let (plan, twin) = validated(file, index, bases)?;
    let previews = twin.as_ref().map(|t| plan.previews(&t.previews));
    Ok((layers::out(file, index, previews)?, twin))
}

/// The answer to a request whose idempotency key wrote the revision at
/// `index`.
fn replayed(file: &File, index: usize, bases: &dyn Bases) -> Result<Written, QueryError> {
    let (out, twin) = match built(file, index, bases) {
        Ok(b) => b,
        Err(_) => (layers::out(file, index, None)?, None),
    };
    Ok(Written { out, twin })
}

impl Scenarios {
    pub fn with_store(store: Arc<dyn ScenarioStore>) -> Scenarios {
        Scenarios { store }
    }

    /// The scenarios of the folder `path`. `data` is the data folder of the
    /// store. A folder in the data folder is refused.
    pub fn open(path: &str, data: Option<&str>) -> Result<Scenarios, QueryError> {
        let folder = Folder::open(path, data)?;
        Ok(Scenarios::with_store(Arc::new(folder)))
    }

    /// The scenarios of a store in memory.
    pub fn memory() -> Scenarios {
        Scenarios::with_store(Arc::new(MemoryStore::new()))
    }

    fn read(&self, name: &str) -> Result<File, QueryError> {
        Ok(self.store.read(name)?.file)
    }

    /// The scenario file of the scenario `name`.
    pub fn file(&self, name: &str) -> Result<File, QueryError> {
        self.read(name)
    }

    /// Refuses a write of a scenario that only the sync of its repository
    /// writes.
    fn writable(&self, name: &str) -> Result<(), QueryError> {
        Self::check_origin(
            name,
            self.store.select(name, Select::default())?.meta.origin,
        )
    }

    fn check_origin(
        name: &str,
        origin: rsim_contract::scenario::ScenarioOrigin,
    ) -> Result<(), QueryError> {
        if origin.read_only() {
            return Err(QueryError::new(
                ErrorCode::ReadOnlyScenario,
                format!(
                    "the scenario {name} has the origin {}; clone it to change it",
                    origin.as_str()
                ),
            ));
        }
        Ok(())
    }

    /// Recheck the signed-in actor when a database publishes the change.
    pub fn for_user(&self, user: i64, token: Option<i64>) -> Self {
        Self::with_store(
            self.store
                .for_user(user, token)
                .unwrap_or_else(|| Arc::clone(&self.store)),
        )
    }

    fn key<'a>(&self, name: &'a str) -> ScenarioKey<'a> {
        if self.store.drafts_only() {
            ScenarioKey::Draft(name)
        } else {
            ScenarioKey::Shared(name)
        }
    }

    fn check_new_name(&self, name: &str) -> Result<(), QueryError> {
        if self.store.drafts_only() != rsim_contract::scenario::is_draft_name(name) {
            return Err(invalid(
                "names of the form d- followed by 16 hexadecimal digits are reserved for drafts",
            ));
        }
        Ok(())
    }

    fn qualify(&self, name: &str, id: &mut String) {
        if rsim_contract::scenario::is_draft_name(name) && !self.store.drafts_only() {
            *id = id.replacen(
                &format!("~{name}~"),
                &format!("~{}~", self.key(name).segment()),
                1,
            );
        }
    }

    fn qualify_output(&self, out: &mut ScenarioOut) {
        self.qualify(&out.scenario, &mut out.twin.id);
        for r in &mut out.revisions {
            self.qualify(&out.scenario, &mut r.twin);
        }
    }

    /// The result and metadata come from one publication, even if a second
    /// request immediately renames or deletes the new revision.
    fn update(
        &self,
        name: &str,
        to: &str,
        author: &str,
        change: impl FnOnce(Option<File>) -> Result<(Option<File>, Written), QueryError>,
    ) -> Result<Written, QueryError> {
        let (mut change, mut value) = (Some(change), None);
        let meta = self.store.publish(name, to, author, &mut |old| {
            let change = change
                .take()
                .ok_or_else(|| QueryError::new(ErrorCode::Internal, "a second call"))?;
            let (file, v) = change(old)?;
            if let Some(f) = &file {
                f.check().map_err(invalid)?;
            }
            value = Some(v);
            Ok(file)
        })?;
        let mut written =
            value.ok_or_else(|| QueryError::new(ErrorCode::Internal, "the change did not run"))?;
        written.out.meta = meta;
        self.qualify_output(&mut written.out);
        if let Some(twin) = &mut written.twin {
            self.qualify(to, &mut twin.identity.id);
        }
        Ok(written)
    }

    /// The scenarios of the store at their newest revisions. A scenario
    /// that a write removes during the list is not in it.
    pub fn list(&self) -> Result<ScenariosOut, QueryError> {
        let mut out = self.store.summaries()?;
        for brief in &mut out {
            self.qualify(&brief.scenario, &mut brief.twin);
        }
        Ok(ScenariosOut::new(out))
    }

    /// The scenario `name` at the revision `revision`, or at its newest
    /// revision with `None`.
    pub fn get(&self, name: &str, revision: Option<&str>) -> Result<ScenarioOut, QueryError> {
        let mut view = self.store.select(
            name,
            Select {
                revision,
                history: true,
                ..Select::default()
            },
        )?;
        let mut out = layers::out(&view.file, 0, None)?;
        view.complete(&mut out)?;
        out.meta = view.meta;
        self.qualify_output(&mut out);
        Ok(out)
    }

    /// The newest revision of the scenario `name`.
    pub fn head(&self, name: &str) -> Result<Resolved, QueryError> {
        let view = self.store.select(name, Select::default())?;
        resolved(&view.file, 0, &self.key(name).segment())
    }

    /// Removes the scenario `name` as `author`.
    pub fn delete(&self, name: &str, author: &str) -> Result<(), QueryError> {
        self.writable(name)?;
        if self.store.delete(name, author)? {
            Ok(())
        } else {
            Err(unknown(name))
        }
    }

    /// The portable scenario of the revision `revision` of the scenario
    /// `name`, or of its newest revision with `None`.
    pub fn export_spec(
        &self,
        name: &str,
        revision: Option<&str>,
    ) -> Result<ScenarioSpec, QueryError> {
        let view = self.store.select(
            name,
            Select {
                revision,
                ..Select::default()
            },
        )?;
        Ok(view.file.to_spec(0))
    }

    /// The scenario file of the scenario `name` with no idempotency key.
    pub fn export_file(&self, name: &str) -> Result<serde_json::Value, QueryError> {
        let file = self.read(name)?.imported(None)?;
        serde_json::to_value(&file).map_err(|e| QueryError::new(ErrorCode::Internal, e.to_string()))
    }

    /// A scenario from a portable scenario on the base of `body`, or on the
    /// newest snapshot, or from a scenario file.
    pub fn import(
        &self,
        bases: &dyn Bases,
        author: &str,
        body: &ScenarioImportIn,
    ) -> Result<Written, QueryError> {
        let file = match (&body.spec, &body.file) {
            (Some(spec), None) => {
                let mut spec = spec.clone();
                if let Some(n) = &body.name {
                    spec.name.clone_from(n);
                }
                let base = match &body.base {
                    Some(b) => b.clone(),
                    None => bases.newest()?,
                };
                File::from_spec(&spec, &base, author)?
            }
            (None, Some(value)) => {
                if body.base.is_some() {
                    return Err(invalid("a scenario file has its own bases; give no base"));
                }
                let file: File = serde_json::from_value(value.clone())
                    .map_err(|e| invalid(format!("the scenario file: {e}")))?;
                file.imported(body.name.as_deref())?
            }
            _ => return Err(invalid("an import has spec or file")),
        };
        let name = file.name.clone();
        self.start(&name, bases, author, None, "", || Ok(file))
    }

    /// Changes the base, the base hashes, the description, the suites and
    /// the name of the scenario `name`. A new base or base hashes add a
    /// revision.
    pub fn patch(
        &self,
        bases: &dyn Bases,
        author: &str,
        name: &str,
        body: &ScenarioPatchIn,
    ) -> Result<Written, QueryError> {
        let rebase = body.base.is_some() || body.base_hashes.is_some();
        let describe = body.description.is_some() || body.suites.is_some();
        let rename = body.rename.as_deref().filter(|to| *to != name);
        if !rebase && !describe && body.rename.is_none() {
            return Err(invalid("a scenario change has at least one field"));
        }
        if let Some(to) = rename {
            self.check_new_name(to)?;
        }
        self.commit_view(
            name,
            rename.unwrap_or(name),
            author,
            Select {
                history: true,
                ..Select::default()
            },
            |view| {
                if let Some(to) = rename {
                    view.rename(to)?;
                }
                let file = &mut view.file;
                file.describe(body.description.as_deref(), body.suites.as_deref())?;
                let (out, twin) = if rebase {
                    let base = body
                        .base
                        .clone()
                        .unwrap_or_else(|| file.revisions[file.head()].base.clone());
                    file.rebase(
                        author,
                        &base,
                        body.base_hashes.as_deref().unwrap_or_default(),
                    )?;
                    built(file, file.head(), bases)?
                } else {
                    (layers::out(file, file.head(), None)?, None)
                };
                Ok((
                    rebase || describe || rename.is_some(),
                    Written { out, twin },
                ))
            },
        )
    }

    /// The newest revision of a scenario whose twin has the identifier
    /// `id`, or `None` if no revision has it.
    pub fn resolve(&self, id: &ScenarioRef) -> Result<Option<Resolved>, QueryError> {
        let key = id.key();
        if key != self.key(key.name()) {
            return Ok(None);
        }
        let select = |revision, history| {
            self.store.select(
                key.name(),
                Select {
                    revision,
                    history,
                    ..Select::default()
                },
            )
        };
        let view = match select(None, false) {
            Ok(view) => view,
            Err(e) if e.code == ErrorCode::UnknownScenario => return Ok(None),
            Err(e) => return Err(e),
        };
        let target = format!("{}~{}~{}", id.base, id.scenario, id.hash);
        if view.file.revisions[0].base == id.base {
            let latest = resolved(&view.file, 0, &id.scenario)?;
            if latest.identity.id == target {
                return Ok(Some(latest));
            }
        }
        let history = select(None, true)?.history;
        let stored = format!("{}~{}~{}", id.base, key.name(), id.hash);
        let Some(r) = history.iter().rev().find(|r| r.twin == stored) else {
            return Ok(None);
        };
        let prior = self.store.select(
            key.name(),
            Select {
                revision: Some(&r.revision),
                ..Select::default()
            },
        )?;
        let found = resolved(&prior.file, 0, &id.scenario)?;
        Ok((found.identity.id == target).then_some(found))
    }

    fn commit_view(
        &self,
        name: &str,
        to: &str,
        author: &str,
        select: Select<'_>,
        edit: impl FnOnce(&mut View) -> Result<(bool, Written), QueryError>,
    ) -> Result<Written, QueryError> {
        let mut edit = Some(edit);
        let mut answer = None;
        let meta = self
            .store
            .publish_revision(name, to, author, select, &mut |mut view| {
                Self::check_origin(name, view.meta.origin)?;
                let edit = edit
                    .take()
                    .ok_or_else(|| QueryError::new(ErrorCode::Internal, "a second call"))?;
                let (save, mut written) = edit(&mut view)?;
                view.complete(&mut written.out)?;
                answer = Some(written);
                Ok(save.then_some(view.file))
            })?;
        let mut written =
            answer.ok_or_else(|| QueryError::new(ErrorCode::Internal, "the change did not run"))?;
        written.out.meta = meta;
        self.qualify_output(&mut written.out);
        if let Some(twin) = &mut written.twin {
            self.qualify(to, &mut twin.identity.id);
        }
        Ok(written)
    }

    /// Adds a revision to the scenario `name` with `change`, after the
    /// build of its twin.
    fn write(
        &self,
        name: &str,
        bases: &dyn Bases,
        author: &str,
        key: Option<&str>,
        request: &str,
        change: impl FnOnce(&mut File) -> Result<(), QueryError>,
    ) -> Result<Written, QueryError> {
        self.commit_view(
            name,
            name,
            author,
            Select {
                key,
                history: true,
                ..Select::default()
            },
            |view| {
                let file = &mut view.file;
                if file.replay(key, request)?.is_some() {
                    return Ok((false, replayed(file, 0, bases)?));
                }
                change(file)?;
                let (out, twin) = built(file, file.head(), bases)?;
                file.remember(key, request);
                Ok((true, Written { out, twin }))
            },
        )
    }

    fn clone_revision(
        &self,
        source: &str,
        revision: Option<&str>,
        name: &str,
        author: &str,
    ) -> Result<File, QueryError> {
        let view = self.store.select(
            source,
            Select {
                revision,
                ..Select::default()
            },
        )?;
        let mut file = view.file.clone_as(name, None, author)?;
        file.revisions[0].action = format!("clone of {source} r{}", view.number);
        Ok(file)
    }

    /// Writes a scenario that the folder does not have.
    fn start(
        &self,
        name: &str,
        bases: &dyn Bases,
        author: &str,
        key: Option<&str>,
        request: &str,
        make: impl FnOnce() -> Result<File, QueryError>,
    ) -> Result<Written, QueryError> {
        self.update(name, name, author, |old| {
            if let Some(file) = old {
                return match file.replay(key, request)? {
                    Some(index) => Ok((None, replayed(&file, index, bases)?)),
                    None => Err(exists(name)),
                };
            }
            self.check_new_name(name)?;
            let mut file = make()?;
            if let Some(key) = key {
                rsim_scenario::file::check_key(key)?;
            }
            let (out, twin) = built(&file, file.head(), bases)?;
            file.remember(key, request);
            Ok((Some(file), Written { out, twin }))
        })
    }

    /// Publish the complete draft in one slot. Keep r1 as the empty or
    /// cloned revision and r2 as the first edit, even for an atomic create.
    pub fn create_draft(
        &self,
        bases: &dyn Bases,
        author: &str,
        id: &str,
        body: &DraftIn,
        shared: Option<&Self>,
    ) -> Result<Written, QueryError> {
        if !self.store.drafts_only() {
            return Err(invalid("a draft needs a draft store"));
        }
        self.start(id, bases, author, None, "", || {
            let mut file = match &body.clone_from {
                Some(source) => {
                    if body.base.is_some() {
                        return Err(invalid("a copy has the base of its source; give no base"));
                    }
                    shared.ok_or_else(|| unknown(source))?.clone_revision(
                        source,
                        body.revision.as_deref(),
                        id,
                        author,
                    )?
                }
                None => {
                    if body.revision.is_some() {
                        return Err(invalid("a revision needs clone_from"));
                    }
                    let base = match &body.base {
                        Some(base) => base.clone(),
                        None => bases.newest()?,
                    };
                    File::create(id, &base, author)?
                }
            };
            if let Some(layer) = &body.layer {
                file.add_layer(author, layer)?;
            }
            Ok(file)
        })
    }

    /// A scenario with no layer on the base of `body`, or on the newest
    /// snapshot.
    pub fn create(
        &self,
        bases: &dyn Bases,
        author: &str,
        key: Option<&str>,
        body: &ScenarioIn,
    ) -> Result<Written, QueryError> {
        let request = request_hash("createScenario", body);
        self.start(&body.name, bases, author, key, &request, || {
            let base = match &body.base {
                Some(b) => b.clone(),
                None => bases.newest()?,
            };
            File::create(&body.name, &base, author)
        })
    }

    /// A scenario with the base and the layers of a revision of the
    /// scenario `name`.
    pub fn clone_as(
        &self,
        bases: &dyn Bases,
        author: &str,
        key: Option<&str>,
        name: &str,
        body: &CloneIn,
    ) -> Result<Written, QueryError> {
        let source = self.clone_revision(name, body.revision.as_deref(), &body.name, author)?;
        let request = request_hash("cloneScenario", &(name, body));
        self.start(&body.name, bases, author, key, &request, || Ok(source))
    }

    pub fn add_layer(
        &self,
        bases: &dyn Bases,
        author: &str,
        key: Option<&str>,
        name: &str,
        body: &LayerIn,
    ) -> Result<Written, QueryError> {
        let op = LayerMutation::Add(body);
        self.write(name, bases, author, key, &op.hash(), |f| {
            op.apply(f, author)
        })
    }

    pub fn change_layer(
        &self,
        bases: &dyn Bases,
        author: &str,
        name: &str,
        layer: usize,
        etag: &str,
        body: &LayerChange,
    ) -> Result<Written, QueryError> {
        self.edit_layer(bases, author, None, name, (layer, etag), Some(body))
    }

    pub fn delete_layer(
        &self,
        bases: &dyn Bases,
        author: &str,
        name: &str,
        layer: usize,
        etag: &str,
    ) -> Result<Written, QueryError> {
        self.edit_layer(bases, author, None, name, (layer, etag), None)
    }

    /// Check the persisted key before the precondition, since the original
    /// write may have changed the ETag or removed the layer completely.
    pub fn edit_layer(
        &self,
        bases: &dyn Bases,
        author: &str,
        key: Option<&str>,
        name: &str,
        (layer, etag): (usize, &str),
        change: Option<&LayerChange>,
    ) -> Result<Written, QueryError> {
        let op = LayerMutation::Edit {
            layer,
            etag,
            change,
        };
        self.write(name, bases, author, key, &op.hash(), |f| {
            op.apply(f, author)
        })
    }

    pub fn rebase(
        &self,
        bases: &dyn Bases,
        author: &str,
        name: &str,
        body: &RebaseIn,
    ) -> Result<Written, QueryError> {
        let hashes = body.base_hashes.as_deref().unwrap_or_default();
        self.write(name, bases, author, None, "", |f| {
            f.rebase(author, &body.base, hashes)
        })
    }

    pub fn revert(
        &self,
        bases: &dyn Bases,
        author: &str,
        key: Option<&str>,
        name: &str,
        body: &RevertIn,
    ) -> Result<Written, QueryError> {
        let request = request_hash("revertScenario", body);
        let revision = (body.revision != "base").then_some(body.revision.as_str());
        self.commit_view(
            name,
            name,
            author,
            Select {
                revision,
                key,
                history: true,
                revert: true,
                ..Select::default()
            },
            |view| {
                let file = &mut view.file;
                if file.replay(key, &request)?.is_some() {
                    return Ok((false, replayed(file, 0, bases)?));
                }
                if let Some(target) = revision {
                    if view.number == view.total {
                        return Err(invalid(format!("{target} is the newest revision")));
                    }
                    file.revisions.push(rsim_scenario::Revision {
                        action: format!("revert to {target}"),
                        author: author.to_string(),
                        ..file.revisions[0].clone()
                    });
                } else {
                    file.revert(author, "base")?;
                }
                let (out, twin) = built(file, file.head(), bases)?;
                file.remember(key, &request);
                Ok((true, Written { out, twin }))
            },
        )
    }
}

fn resolved(file: &File, index: usize, name: &str) -> Result<Resolved, QueryError> {
    let revision = &file.revisions[index];
    let plan = Plan::of(file, revision)?;
    Ok(Resolved {
        identity: plan.identity(name, &revision.base),
        name: name.into(),
        base: revision.base.clone(),
        plan,
    })
}

/// The second since the Unix epoch of the snapshot `base`.
pub fn base_second(base: &str) -> Result<u64, QueryError> {
    snapshot_second(base).ok_or_else(|| {
        QueryError::new(
            ErrorCode::InvalidQuery,
            format!("{base:?} is not a snapshot: snapshot-YYYY-MM-DD-HHMMSS"),
        )
    })
}
