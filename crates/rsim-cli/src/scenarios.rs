//! The operations on the named scenarios of a scenario folder. A write
//! builds the twin of the new revision first, and a revision whose twin
//! does not build is not written.

use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::scenario::{
    CloneIn, LayerChange, LayerIn, RebaseIn, RevertIn, ScenarioIn, ScenarioOut, ScenariosOut,
};
use rsim_contract::twin::{ScenarioRef, TwinJson, snapshot_second};
pub use rsim_scenario::Plan;
use rsim_scenario::file::request_hash;
use rsim_scenario::{File, Folder, layers};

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

/// The scenarios of a scenario folder.
#[derive(Clone, Debug)]
pub struct Scenarios {
    folder: Folder,
}

fn unknown(name: &str) -> QueryError {
    QueryError::new(ErrorCode::UnknownScenario, format!("no scenario {name}"))
}

/// The output of the revision at `index` with the previews of its twin,
/// which `bases` builds. A revision with no enabled layer has no twin to
/// build.
fn built(
    file: &File,
    index: usize,
    bases: &dyn Bases,
) -> Result<(ScenarioOut, Option<Loaded>), QueryError> {
    let revision = &file.revisions[index];
    let plan = Plan::of(file, revision)?;
    if plan.layers.is_empty() {
        bases.check(&revision.base)?;
        return Ok((layers::out(file, index, None)?, None));
    }
    let twin = bases.build(&file.name, &revision.base, &plan)?;
    let previews = plan.previews(&twin.previews);
    Ok((layers::out(file, index, Some(previews))?, Some(twin)))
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
    pub fn new(folder: Folder) -> Scenarios {
        Scenarios { folder }
    }

    /// The scenarios of the folder `path`. `data` is the data folder of the
    /// store. A folder in the data folder is refused.
    pub fn open(path: &str, data: Option<&str>) -> Result<Scenarios, QueryError> {
        Folder::open(path, data).map(Scenarios::new)
    }

    /// The scenarios of the folder at their newest revisions.
    pub fn list(&self) -> Result<ScenariosOut, QueryError> {
        let mut out = Vec::new();
        for name in self.folder.names()? {
            out.push(layers::brief(&self.folder.read(&name)?)?);
        }
        Ok(ScenariosOut::new(out))
    }

    /// The scenario `name` at the revision `revision`, or at its newest
    /// revision with `None`.
    pub fn get(&self, name: &str, revision: Option<&str>) -> Result<ScenarioOut, QueryError> {
        let file = self.folder.read(name)?;
        let index = match revision {
            Some(r) => file.index(r)?,
            None => file.head(),
        };
        layers::out(&file, index, None)
    }

    /// The newest revision of the scenario `name`.
    pub fn head(&self, name: &str) -> Result<Resolved, QueryError> {
        let file = self.folder.read(name)?;
        resolved(&file, file.head())
    }

    /// The newest revision of a scenario whose twin has the identifier
    /// `id`, or `None` if no revision has it.
    pub fn resolve(&self, id: &ScenarioRef) -> Result<Option<Resolved>, QueryError> {
        let file = match self.folder.read(&id.scenario) {
            Ok(f) => f,
            Err(e) if e.code == ErrorCode::UnknownScenario => return Ok(None),
            Err(e) => return Err(e),
        };
        let want = format!("{}~{}~{}", id.base, id.scenario, id.hash);
        for index in (0..file.revisions.len()).rev() {
            if file.revisions[index].base != id.base {
                continue;
            }
            let r = resolved(&file, index)?;
            if r.identity.id == want {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    /// Adds a revision to the scenario `name` with `change`, after the
    /// build of its twin.
    fn write(
        &self,
        name: &str,
        bases: &dyn Bases,
        key: Option<&str>,
        request: &str,
        change: impl FnOnce(&mut File) -> Result<(), QueryError>,
    ) -> Result<Written, QueryError> {
        self.folder.update(name, |old| {
            let Some(mut file) = old else {
                return Err(unknown(name));
            };
            if let Some(index) = file.replay(key, request)? {
                return Ok((None, replayed(&file, index, bases)?));
            }
            change(&mut file)?;
            let (out, twin) = built(&file, file.head(), bases)?;
            file.remember(key, request);
            Ok((Some(file), Written { out, twin }))
        })
    }

    /// Writes a scenario that the folder does not have.
    fn start(
        &self,
        name: &str,
        bases: &dyn Bases,
        key: Option<&str>,
        request: &str,
        make: impl FnOnce() -> Result<File, QueryError>,
    ) -> Result<Written, QueryError> {
        self.folder.update(name, |old| {
            if let Some(file) = old {
                return match file.replay(key, request)? {
                    Some(index) => Ok((None, replayed(&file, index, bases)?)),
                    None => Err(QueryError::new(
                        ErrorCode::ScenarioExists,
                        format!("the scenario {name} exists"),
                    )),
                };
            }
            let mut file = make()?;
            if let Some(key) = key {
                rsim_scenario::file::check_key(key)?;
            }
            let (out, twin) = built(&file, file.head(), bases)?;
            file.remember(key, request);
            Ok((Some(file), Written { out, twin }))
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
        self.start(&body.name, bases, key, &request, || {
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
        let source = self.folder.read(name)?;
        let request = request_hash("cloneScenario", &(name, body));
        self.start(&body.name, bases, key, &request, || {
            source.clone_as(&body.name, body.revision.as_deref(), author)
        })
    }

    pub fn add_layer(
        &self,
        bases: &dyn Bases,
        author: &str,
        key: Option<&str>,
        name: &str,
        body: &LayerIn,
    ) -> Result<Written, QueryError> {
        let request = request_hash("addLayer", body);
        self.write(name, bases, key, &request, |f| f.add_layer(author, body))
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
        self.write(name, bases, None, "", |f| {
            f.change_layer(author, layer, etag, body)
        })
    }

    pub fn delete_layer(
        &self,
        bases: &dyn Bases,
        author: &str,
        name: &str,
        layer: usize,
        etag: &str,
    ) -> Result<Written, QueryError> {
        self.write(name, bases, None, "", |f| {
            f.delete_layer(author, layer, etag)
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
        self.write(name, bases, None, "", |f| {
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
        self.write(name, bases, key, &request, |f| {
            f.revert(author, &body.revision)
        })
    }
}

fn resolved(file: &File, index: usize) -> Result<Resolved, QueryError> {
    let revision = &file.revisions[index];
    let plan = Plan::of(file, revision)?;
    Ok(Resolved {
        identity: plan.identity(&file.name, &revision.base),
        name: file.name.clone(),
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
