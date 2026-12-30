//! The scenario store: the scenario files by name, with the origin and the
//! source of each scenario. [`crate::Folder`] keeps them in a scenario
//! folder and [`MemoryStore`] in memory.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::scenario::{
    MAX_DRAFTS, ScenarioBrief, ScenarioMeta, ScenarioOrigin, is_draft_name, is_scenario_name,
};

use crate::file::File;

/// A scenario with its origin and source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    pub file: File,
    pub meta: ScenarioMeta,
}

/// The change of a write: the scenario before the write, or `None`, gives
/// the scenario to write, or `None` to write nothing.
pub type Change<'a> = dyn FnMut(Option<File>) -> Result<Option<File>, QueryError> + 'a;

/// The scenarios by name.
pub trait ScenarioStore: Send + Sync + std::fmt::Debug {
    /// The names of the scenarios, in order.
    fn names(&self) -> Result<Vec<String>, QueryError>;

    /// The scenario `name`, or `unknown_scenario`.
    fn read(&self, name: &str) -> Result<Stored, QueryError>;

    /// Drafts use a separate namespace and a per-owner limit.
    fn drafts_only(&self) -> bool {
        false
    }

    /// Bind a database store to the signed-in user for the final permission check.
    fn for_user(&self, _user: i64, _token: Option<i64>) -> Option<Arc<dyn ScenarioStore>> {
        None
    }

    /// Passive summaries. A database store can select the visible heads directly.
    fn summaries(&self) -> Result<Vec<ScenarioBrief>, QueryError> {
        let mut out = Vec::new();
        for name in self.names()? {
            let stored = match self.read(&name) {
                Ok(s) => s,
                Err(e) if e.code == ErrorCode::UnknownScenario => continue,
                Err(e) => return Err(e),
            };
            let mut brief = crate::layers::brief(&stored.file)?;
            brief.meta = stored.meta;
            out.push(brief);
        }
        Ok(out)
    }

    /// Validate once and publish against the same source revision. A stale
    /// result or occupied destination must leave both names unchanged.
    fn publish(
        &self,
        from: &str,
        to: &str,
        author: &str,
        change: &mut Change<'_>,
    ) -> Result<ScenarioMeta, QueryError> {
        if from != to {
            return Err(QueryError::new(
                ErrorCode::ScenarioStore,
                "this store cannot rename a changed scenario",
            ));
        }
        self.update(from, author, change)?;
        self.read(from).map(|s| s.meta)
    }

    /// Calls `change` once. Stores either serialize writers or refuse a
    /// stale publication. A change that fails writes nothing.
    fn update(&self, name: &str, author: &str, change: &mut Change<'_>) -> Result<(), QueryError>;

    /// Removes the scenario `name` as `author`. False if the store has no
    /// such scenario.
    fn delete(&self, name: &str, author: &str) -> Result<bool, QueryError>;

    /// Gives the scenario `from` the name `to` as `author`. A name that the
    /// store has is `scenario_exists`.
    fn rename(&self, from: &str, to: &str, author: &str) -> Result<(), QueryError>;
}

pub(crate) fn unknown(name: &str) -> QueryError {
    QueryError::new(ErrorCode::UnknownScenario, format!("no scenario {name}"))
}

pub(crate) fn exists(name: &str) -> QueryError {
    QueryError::new(
        ErrorCode::ScenarioExists,
        format!("the scenario {name} exists"),
    )
}

pub(crate) fn not_a_name(name: &str) -> QueryError {
    QueryError::new(
        ErrorCode::InvalidQuery,
        format!("{name:?} is not a scenario name: 1 to 63 lower-case letters, digits and '-'"),
    )
}

/// The scenarios of a server with no scenario folder and no database. The
/// clones share the scenarios. Each scenario has the origin of the store.
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    origin: ScenarioOrigin,
    files: Arc<RwLock<BTreeMap<String, File>>>,
    /// The lock that each write holds for the time of its change.
    write: Arc<Mutex<()>>,
}

impl MemoryStore {
    /// A store of the origin `workspace`.
    pub fn new() -> MemoryStore {
        MemoryStore::default()
    }

    /// A store of the origin `origin`.
    pub fn with_origin(origin: ScenarioOrigin) -> MemoryStore {
        MemoryStore {
            origin,
            ..MemoryStore::default()
        }
    }

    fn files(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<String, File>> {
        self.files.read().unwrap_or_else(|e| e.into_inner())
    }

    fn files_mut(&self) -> std::sync::RwLockWriteGuard<'_, BTreeMap<String, File>> {
        self.files.write().unwrap_or_else(|e| e.into_inner())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.write.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl ScenarioStore for MemoryStore {
    fn names(&self) -> Result<Vec<String>, QueryError> {
        Ok(self.files().keys().cloned().collect())
    }

    fn read(&self, name: &str) -> Result<Stored, QueryError> {
        let file = self
            .files()
            .get(name)
            .cloned()
            .ok_or_else(|| unknown(name))?;
        Ok(Stored {
            file,
            meta: ScenarioMeta {
                origin: self.origin,
                ..ScenarioMeta::default()
            },
        })
    }

    fn drafts_only(&self) -> bool {
        self.origin == ScenarioOrigin::Draft
    }

    fn update(&self, name: &str, author: &str, change: &mut Change<'_>) -> Result<(), QueryError> {
        self.publish(name, name, author, change).map(drop)
    }

    fn publish(
        &self,
        from: &str,
        to: &str,
        _author: &str,
        change: &mut Change<'_>,
    ) -> Result<ScenarioMeta, QueryError> {
        if !is_scenario_name(from) {
            return Err(not_a_name(from));
        }
        if !is_scenario_name(to) {
            return Err(not_a_name(to));
        }
        let _write = self.lock();
        let old = self.files().get(from).cloned();
        if (from != to || old.is_none()) && is_draft_name(to) != self.drafts_only() {
            return Err(not_a_name(to));
        }
        if from != to && self.files().contains_key(to) {
            return Err(exists(to));
        }
        if old.is_none() && self.drafts_only() && self.files().len() >= MAX_DRAFTS {
            return Err(QueryError::new(
                ErrorCode::DraftLimit,
                format!("a user has at most {MAX_DRAFTS} drafts"),
            ));
        }
        if let Some(file) = change(old)? {
            check_destination(&file, to)?;
            let mut files = self.files_mut();
            files.remove(from);
            files.insert(to.to_string(), file);
        }
        Ok(ScenarioMeta {
            origin: self.origin,
            ..ScenarioMeta::default()
        })
    }

    fn delete(&self, name: &str, _author: &str) -> Result<bool, QueryError> {
        let _write = self.lock();
        Ok(self.files_mut().remove(name).is_some())
    }

    fn rename(&self, from: &str, to: &str, author: &str) -> Result<(), QueryError> {
        if is_draft_name(to) {
            return Err(not_a_name(to));
        }
        self.publish(from, to, author, &mut |old| {
            old.ok_or_else(|| unknown(from))?.renamed(to).map(Some)
        })
        .map(drop)
    }
}

pub(crate) fn check_destination(file: &File, to: &str) -> Result<(), QueryError> {
    if file.name != to {
        return Err(QueryError::new(
            ErrorCode::InvalidQuery,
            "the name in the scenario does not match the destination",
        ));
    }
    file.check().map_err(crate::file::invalid)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const BASE: &str = "snapshot-2026-11-22-140512";

    fn create(store: &dyn ScenarioStore, name: &str) -> Result<(), QueryError> {
        store.update(name, "ann", &mut |old| {
            assert!(old.is_none());
            File::create(name, BASE, "ann").map(Some)
        })
    }

    fn revert(store: &dyn ScenarioStore, name: &str) {
        store
            .update(name, "ann", &mut |old| {
                let mut f = old.unwrap();
                f.revert("ann", "base")?;
                Ok(Some(f))
            })
            .unwrap();
    }

    /// The rules that each store keeps.
    pub(crate) fn a_store_writes_reads_renames_and_deletes(store: &dyn ScenarioStore) {
        assert_eq!(store.names().unwrap(), Vec::<String>::new());
        create(store, "b").unwrap();
        create(store, "a").unwrap();
        assert_eq!(store.names().unwrap(), ["a", "b"]);
        let before = store.read("a").unwrap();
        let refused = store.update("a", "ann", &mut |old| {
            let mut f = old.unwrap();
            f.revert("ann", "base")?;
            Err(QueryError::new(ErrorCode::LayerConflict, "layer 1"))
        });
        assert_eq!(refused.unwrap_err().code, ErrorCode::LayerConflict);
        assert_eq!(store.read("a").unwrap(), before);
        revert(store, "a");
        assert_eq!(store.read("a").unwrap().file.revisions.len(), 2);
        assert_eq!(store.read("a").unwrap().meta, ScenarioMeta::default());
        assert_eq!(
            store.read("c").unwrap_err().code,
            ErrorCode::UnknownScenario
        );
        assert_eq!(
            store.read("../a").unwrap_err().code,
            ErrorCode::UnknownScenario
        );
        let bad = store.update("../a", "ann", &mut |_| Ok(None));
        assert_eq!(bad.unwrap_err().code, ErrorCode::InvalidQuery);

        assert_eq!(
            store.rename("a", "b", "ann").unwrap_err().code,
            ErrorCode::ScenarioExists
        );
        assert_eq!(
            store.rename("x", "y", "ann").unwrap_err().code,
            ErrorCode::UnknownScenario
        );
        store.rename("a", "c", "ann").unwrap();
        assert_eq!(store.names().unwrap(), ["b", "c"]);
        let c = store.read("c").unwrap().file;
        assert_eq!(c.name, "c");
        assert_eq!(c.revisions.len(), 2);

        assert!(store.delete("c", "ann").unwrap());
        assert!(!store.delete("c", "ann").unwrap());
        assert_eq!(store.names().unwrap(), ["b"]);
    }

    /// Two writers of one scenario write one after the other.
    pub(crate) fn writes_of_one_scenario_take_turns(store: &dyn ScenarioStore) {
        create(store, "a").unwrap();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..5 {
                        revert(store, "a");
                    }
                });
            }
        });
        assert_eq!(store.read("a").unwrap().file.revisions.len(), 41);
    }

    #[test]
    fn the_memory_store_keeps_the_rules_of_a_store() {
        a_store_writes_reads_renames_and_deletes(&MemoryStore::new());
        writes_of_one_scenario_take_turns(&MemoryStore::new());
    }

    #[test]
    fn the_clones_of_a_memory_store_share_the_scenarios() {
        let a = MemoryStore::new();
        let b = a.clone();
        create(&a, "x").unwrap();
        assert_eq!(b.names().unwrap(), ["x"]);
    }
}
