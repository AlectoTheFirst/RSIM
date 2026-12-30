//! The named scenarios and the guardrail suites in the inventory database.
//! Capture a revision, release the connection during model validation,
//! then recheck the revision and the actor in a short transaction.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rsim_cli::scenarios::{
    Change, File, History, LayerWrite, RevisionWrite, Root, ScenarioStore, Select, Source, Stored,
    View, history,
};
use rsim_cli::suites::{self, SuiteStore};
use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::scenario::{
    MAX_DRAFTS, ScenarioBrief, ScenarioMeta, ScenarioOrigin, is_draft_name, is_scenario_name,
};
use rsim_contract::suite::SuiteFile;
use rsim_inventory::{
    Db, Error, NewScenario, Publication, RevisionSelection, ScenarioPublication, ScenarioRow,
    ScenarioSnapshot, ScenarioWrite,
};

use crate::inventory::{CallLimit, DB_CALL_LIMIT};

fn store_error(code: ErrorCode) -> impl Fn(Error) -> QueryError {
    move |e| match e {
        Error::NotFound(d) => QueryError::new(code, d),
        Error::Conflict(d) if code == ErrorCode::UnknownScenario => {
            QueryError::new(ErrorCode::ScenarioExists, d)
        }
        Error::Invalid(d) | Error::Conflict(d) => QueryError::new(ErrorCode::InvalidQuery, d),
        Error::Schema(d) | Error::Database(d) => QueryError::new(ErrorCode::ScenarioStore, d),
    }
}

/// The error of a scenario write in the database.
pub(crate) struct Failed(pub(crate) QueryError);

impl From<Error> for Failed {
    fn from(e: Error) -> Self {
        Failed(store_error(ErrorCode::UnknownScenario)(e))
    }
}

fn restore(body: serde_json::Value) -> Result<File, QueryError> {
    if body["manifest"]["format"] == "roots-v1" {
        return history::restore_file(body);
    }
    serde_json::from_value(body).map_err(history_error)
}

/// The scenario file and the origin and source of a row.
fn stored(mut row: ScenarioRow) -> Result<Stored, QueryError> {
    let bad = |d: String| QueryError::new(ErrorCode::ScenarioStore, format!("{}: {d}", row.name));
    let file = restore(row.body.take()).map_err(|e| bad(e.detail))?;
    file.check().map_err(bad)?;
    if file.name != row.name {
        return Err(bad(format!("the body holds the scenario {}", file.name)));
    }
    Ok(Stored {
        file,
        meta: metadata(row)?,
    })
}

fn metadata(row: ScenarioRow) -> Result<ScenarioMeta, QueryError> {
    let origin = ScenarioOrigin::parse(&row.origin).ok_or_else(|| {
        history_error(format!(
            "{}: the origin {} is not known",
            row.name, row.origin
        ))
    })?;
    Ok(ScenarioMeta {
        origin,
        updated_at: Some(row.updated_at),
        source_slug: row.source_slug,
        source_ref: row.source_ref,
        source_sha: row.source_sha,
        pr_number: row.pr_number.and_then(|n| u32::try_from(n).ok()),
        pr_url: row.pr_url,
        sync_error: row.sync_error,
    })
}

fn write_of(file: &File) -> Result<ScenarioWrite, QueryError> {
    Ok(ScenarioWrite {
        body: serde_json::to_value(file)
            .map_err(|e| QueryError::new(ErrorCode::Internal, e.to_string()))?,
        description: file.description.clone().unwrap_or_default(),
        suites: file.suites.clone(),
    })
}

fn history_error(reason: impl std::fmt::Display) -> QueryError {
    QueryError::new(ErrorCode::ScenarioStore, reason.to_string())
}

pub(crate) fn root_write(parameters: serde_json::Value) -> Result<ScenarioWrite, QueryError> {
    let manifest = &parameters["manifest"];
    Ok(ScenarioWrite {
        description: manifest["description"].as_str().unwrap_or_default().into(),
        suites: manifest
            .get("suites")
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()
            .map_err(history_error)?
            .unwrap_or_default(),
        body: parameters,
    })
}

pub(crate) fn replacement(file: File, incremental: bool) -> Result<ScenarioWrite, QueryError> {
    // A stored version-1 file can have retired edits outside the requested
    // revision. Never make a receipt depend on rendering those edits.
    if !incremental || !history::can_index(&file) {
        return write_of(&file);
    }
    let mut parameters = History::from_file(file)?.parameters();
    parameters["replace"] = true.into();
    root_write(parameters)
}

/// The scenarios of a [`PgScenarioStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    /// The origins `workspace`, `github_branch` and `github_pr`. A new
    /// scenario has the origin `workspace`.
    Shared,
    /// The drafts of one user. A new scenario is a draft of that user.
    Drafts(i64),
}

/// The scenarios of the inventory database: the shared scenarios, or the
/// drafts of one user.
#[derive(Clone, Debug)]
pub struct PgScenarioStore {
    db: Arc<Db>,
    rt: tokio::runtime::Handle,
    scope: Scope,
    access: Option<(i64, Option<i64>)>,
    limit: CallLimit,
}

impl PgScenarioStore {
    /// The shared scenarios on a new connection to the database of `db`.
    pub fn new(db: &Db, rt: tokio::runtime::Handle) -> PgScenarioStore {
        PgScenarioStore {
            db: Arc::new(db.reopen()),
            rt,
            scope: Scope::Shared,
            access: None,
            limit: CallLimit::new(DB_CALL_LIMIT),
        }
    }

    /// The store with the time limit `limit` for each call of the
    /// database.
    pub fn with_time_limit(mut self, limit: Duration) -> PgScenarioStore {
        self.limit = CallLimit::new(limit);
        self
    }

    /// Waits for one call of the database, at most the time limit of the
    /// store ([`CallLimit::call`]).
    pub(crate) fn call<T, E: From<Error>>(
        &self,
        f: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        self.limit.call(&self.rt, f)
    }

    /// The drafts of the user `user` on the connection of this store.
    pub fn drafts(&self, user: i64) -> PgScenarioStore {
        PgScenarioStore {
            scope: Scope::Drafts(user),
            ..self.clone()
        }
    }

    /// The database of the store and the runtime of its connection.
    pub fn db(&self) -> (&Db, &tokio::runtime::Handle) {
        (&self.db, &self.rt)
    }

    fn owner(&self) -> Option<i64> {
        match self.scope {
            Scope::Shared => None,
            Scope::Drafts(user) => Some(user),
        }
    }

    fn row(&self, name: &str) -> Result<Option<ScenarioRow>, QueryError> {
        if !is_scenario_name(name) {
            return Ok(None);
        }
        let row = self
            .call(self.db.scenario_archive(name, self.owner()))
            .map_err(store_error(ErrorCode::UnknownScenario))?;
        Ok(row)
    }
}

fn unknown(name: &str) -> QueryError {
    QueryError::new(ErrorCode::UnknownScenario, format!("no scenario {name}"))
}

impl ScenarioStore for PgScenarioStore {
    fn drafts_only(&self) -> bool {
        self.owner().is_some()
    }

    fn for_user(&self, user: i64, token: Option<i64>) -> Option<Arc<dyn ScenarioStore>> {
        Some(Arc::new(Self {
            access: Some((user, token)),
            ..self.clone()
        }))
    }

    fn names(&self) -> Result<Vec<String>, QueryError> {
        self.call(self.db.scenario_summaries(self.owner()))
            .map_err(store_error(ErrorCode::UnknownScenario))
            .map(|heads| heads.into_iter().map(|(r, _)| r.name).collect())
    }

    fn summaries(&self) -> Result<Vec<ScenarioBrief>, QueryError> {
        let heads = self
            .call(self.db.scenario_summaries(self.owner()))
            .map_err(store_error(ErrorCode::UnknownScenario))?;
        heads
            .into_iter()
            .map(|(mut row, n)| {
                if let Some(summary) = row.body.get_mut("summary") {
                    let mut brief: ScenarioBrief =
                        serde_json::from_value(summary.take()).map_err(history_error)?;
                    brief.meta = metadata(row)?;
                    return Ok(brief);
                }
                let stored = stored(row)?;
                let mut brief = rsim_cli::scenarios::brief(&stored.file)?;
                brief.meta = stored.meta;
                brief.revision = format!("r{n}");
                Ok(brief)
            })
            .collect()
    }

    fn read(&self, name: &str) -> Result<Stored, QueryError> {
        stored(self.row(name)?.ok_or_else(|| unknown(name))?)
    }

    fn select(&self, name: &str, request: Select<'_>) -> Result<View, QueryError> {
        if !is_scenario_name(name) {
            return Err(unknown(name));
        }
        let previous = self
            .call(self.db.capture_scenario(name, self.owner(), true))
            .map_err(store_error(ErrorCode::UnknownScenario))?;
        let row = previous.row.as_ref().ok_or_else(|| unknown(name))?;
        if (row.origin == "draft") != self.drafts_only()
            || (self.drafts_only() && row.owner_user_id != self.owner())
        {
            return Err(unknown(name));
        }
        if row.body["format"] == "roots-v1" {
            return self.selection(&previous, request).map(|(view, _)| view);
        }
        let stored = stored(previous.row.ok_or_else(|| unknown(name))?)?;
        history::legacy_view(&stored.file, request, stored.meta)
    }

    fn publish_revision(
        &self,
        name: &str,
        to: &str,
        author: &str,
        request: Select<'_>,
        change: &mut RevisionWrite<'_>,
    ) -> Result<ScenarioMeta, QueryError> {
        self.publish_change(name, to, author, Edit::Revision(request, change))
    }

    fn update(&self, name: &str, author: &str, change: &mut Change<'_>) -> Result<(), QueryError> {
        self.publish(name, name, author, change).map(drop)
    }

    fn publish(
        &self,
        from: &str,
        to: &str,
        author: &str,
        change: &mut Change<'_>,
    ) -> Result<ScenarioMeta, QueryError> {
        self.publish_change(from, to, author, Edit::Scenario(change))
    }

    fn publish_layer(
        &self,
        name: &str,
        author: &str,
        change: &mut LayerWrite<'_>,
    ) -> Result<ScenarioMeta, QueryError> {
        if !is_scenario_name(name) {
            return Err(unknown(name));
        }
        self.publish_change(name, name, author, Edit::Layer(change))
    }

    fn delete(&self, name: &str, author: &str) -> Result<bool, QueryError> {
        self.call(self.db.delete_scenario_for(name, author, self.owner()))
            .map_err(store_error(ErrorCode::UnknownScenario))
    }

    fn rename(&self, from: &str, to: &str, author: &str) -> Result<(), QueryError> {
        self.publish(from, to, author, &mut |old| {
            old.ok_or_else(|| unknown(from))?.renamed(to).map(Some)
        })
        .map(drop)
    }
}

enum Edit<'a, 'b> {
    Revision(Select<'a>, &'a mut RevisionWrite<'b>),
    Scenario(&'a mut Change<'b>),
    Layer(&'a mut LayerWrite<'b>),
}

impl PgScenarioStore {
    /// Rehearse either direction on an isolated copy before a maintenance
    /// window. The conversion never discards replay keys or audit records.
    pub fn convert_history(&self, enable: bool) -> Result<usize, QueryError> {
        self.call(self.db.convert_scenario_history(enable, |body| {
            let file = restore(body).map_err(|e| Error::Invalid(e.detail))?;
            let canonical =
                serde_json::to_value(&file).map_err(|e| Error::Invalid(e.to_string()))?;
            if !enable {
                file.check().map_err(Error::Invalid)?;
                return Ok((canonical, serde_json::Value::Null));
            }
            let records = History::from_file(file)
                .map_err(|e| Error::Invalid(e.detail))?
                .parameters();
            Ok((canonical, records))
        }))
        .map_err(store_error(ErrorCode::UnknownScenario))
    }

    fn selection(
        &self,
        previous: &ScenarioSnapshot,
        request: Select<'_>,
    ) -> Result<(View, Source), QueryError> {
        let row = previous
            .row
            .as_ref()
            .ok_or_else(|| history_error("missing scenario row"))?;
        let number = request.revision.map(|r| {
            r.strip_prefix('r')
                .and_then(|n| n.parse::<i32>().ok())
                .unwrap_or(0)
        });
        let selected = self
            .call(self.db.selected_revision(
                previous,
                RevisionSelection {
                    number,
                    key: request.key,
                    history: request.history,
                    receipt: request.receipt,
                    revert: request.revert,
                },
            ))
            .map_err(store_error(ErrorCode::UnknownScenario))?
            .ok_or_else(|| {
                QueryError::new(
                    ErrorCode::LayerConflict,
                    "the scenario changed during selection",
                )
            })?;
        Self::decode_selection(row, request, selected)
    }

    pub(crate) fn decode_selection(
        row: &ScenarioRow,
        request: Select<'_>,
        mut selected: serde_json::Value,
    ) -> Result<(View, Source), QueryError> {
        let total = row.body["head"]
            .as_u64()
            .ok_or_else(|| history_error("missing scenario head"))? as usize;
        let replay = selected["request"].as_str().map(str::to_owned);
        let number = if replay.is_some() {
            selected["number"]
                .as_u64()
                .ok_or_else(|| history_error("missing recorded revision"))? as usize
        } else {
            request.number(&row.name, total, None)?
        };
        let mut projection = selected["projection"].take();
        let slots = projection["slots"]
            .as_u64()
            .ok_or_else(|| history_error("missing scenario root"))? as usize;
        let mut active = row.clone();
        active.body = projection["file"].take();
        let Stored { mut file, meta } = stored(active)?;
        if let Some(record) = &replay {
            file.remember(request.key, record);
        }
        let root = if replay.is_some() && request.receipt {
            Root::default()
        } else {
            if file.revisions[0].layers.len() != slots {
                return Err(history_error("incomplete scenario root"));
            }
            let positions: Vec<u64> =
                serde_json::from_value(projection["positions"].take()).map_err(history_error)?;
            Root::restore(
                &positions,
                &file.revisions[0].layers,
                projection["root"].as_str(),
            )?
        };
        let history = serde_json::from_value(selected["history"].take()).map_err(history_error)?;
        let view = View {
            file,
            number,
            total,
            slots,
            meta,
            history,
        };
        let source = Source::new(&view, root);
        Ok((view, source))
    }

    fn publish_change(
        &self,
        from: &str,
        to: &str,
        author: &str,
        edit: Edit<'_, '_>,
    ) -> Result<ScenarioMeta, QueryError> {
        if !is_scenario_name(from)
            || !is_scenario_name(to)
            || (from != to && (self.drafts_only() || is_draft_name(to)))
        {
            return Err(QueryError::new(
                ErrorCode::InvalidQuery,
                format!("invalid scenario name {to:?}"),
            ));
        }
        let scope = match self.scope {
            Scope::Shared => NewScenario::workspace(),
            Scope::Drafts(user) => NewScenario {
                origin: "draft".into(),
                owner_user_id: Some(user),
                owner_session: None,
            },
        };
        let projected = matches!(edit, Edit::Revision(..));
        let previous = self
            .call(self.db.capture_scenario(from, None, projected))
            .map_err(store_error(ErrorCode::UnknownScenario))?;
        match &previous.row {
            Some(row)
                if row.origin == "draft"
                    && (!self.drafts_only() || row.owner_user_id != self.owner()) =>
            {
                return Err(unknown(from));
            }
            Some(row) if self.drafts_only() && row.origin != "draft" => return Err(unknown(from)),
            Some(row) if row.origin != scope.origin => {
                return Err(QueryError::new(
                    ErrorCode::ReadOnlyScenario,
                    format!("the scenario {from} is read-only"),
                ));
            }
            Some(row)
                if (projected || matches!(edit, Edit::Layer(_)))
                    && (row.owner_user_id != scope.owner_user_id
                        || row.owner_session != scope.owner_session) =>
            {
                return Err(unknown(from));
            }
            _ => {}
        }
        let layer = projected || matches!(edit, Edit::Layer(_));
        let (write, mut meta) = match edit {
            Edit::Revision(request, change)
                if previous
                    .row
                    .as_ref()
                    .is_some_and(|r| r.body["format"] == "roots-v1") =>
            {
                let (view, source) = self.selection(&previous, request)?;
                let meta = view.meta.clone();
                let write = change(view)?
                    .map(|file| root_write(source.prepare(file, to)?.parameters()))
                    .transpose()?;
                (write, meta)
            }
            edit => {
                let (old, meta) = if let Some(row) = &previous.row {
                    let s = stored(row.clone())?;
                    (Some(s.file), s.meta)
                } else {
                    (
                        None,
                        ScenarioMeta {
                            origin: if self.drafts_only() {
                                ScenarioOrigin::Draft
                            } else {
                                ScenarioOrigin::Workspace
                            },
                            ..Default::default()
                        },
                    )
                };
                let changed = match edit {
                    Edit::Revision(request, change) => history::legacy_change(
                        old.ok_or_else(|| unknown(from))?,
                        request,
                        meta.clone(),
                        to,
                        change,
                    )?,
                    Edit::Layer(change) => change(old.ok_or_else(|| unknown(from))?, &meta)?,
                    Edit::Scenario(change) => change(old)?,
                };
                let write = if let Some(file) = changed {
                    if file.name != to
                        || (previous.row.is_none() && self.drafts_only() != is_draft_name(to))
                    {
                        return Err(QueryError::new(
                            ErrorCode::InvalidQuery,
                            format!("invalid scenario destination {to}"),
                        ));
                    }
                    file.check()
                        .map_err(|detail| QueryError::new(ErrorCode::InvalidQuery, detail))?;
                    // An empty initial scenario is already a single small,
                    // self-contained record. Existing draft provisioning can
                    // copy that body. The first edit installs its roots.
                    let initial = previous.row.is_none()
                        && file.revisions.len() == 1
                        && file.pool.is_empty()
                        && file.keys.is_empty();
                    Some(replacement(file, previous.incremental && !initial)?)
                } else {
                    None
                };
                (write, meta)
            }
        };
        let result = if let Some(write) = &write {
            let publication = ScenarioPublication {
                previous: &previous,
                destination: to,
                actor: author,
                access: self.access,
                scope: &scope,
                write,
            };
            if write.body["manifest"]["format"] == "roots-v1" {
                self.call(self.db.publish_roots(publication))
            } else if layer && from == to {
                self.call(self.db.publish_layer(
                    &previous,
                    author,
                    self.access,
                    &scope,
                    Some(write),
                ))
            } else {
                self.call(self.db.publish_scenario(publication))
            }
        } else if layer {
            self.call(
                self.db
                    .publish_layer(&previous, author, self.access, &scope, None),
            )
        } else {
            return Ok(meta);
        }
        .map_err(store_error(ErrorCode::UnknownScenario))?;
        match result {
            Publication::Published(time) => {
                meta.updated_at = Some(time);
                Ok(meta)
            }
            Publication::Stale => Err(QueryError::new(
                ErrorCode::LayerConflict,
                format!("the scenario {from} changed during validation"),
            )),
            Publication::Forbidden => Err(QueryError::new(
                ErrorCode::Forbidden,
                "permission changed during validation",
            )),
            Publication::DraftLimit => Err(QueryError::new(
                ErrorCode::DraftLimit,
                format!("a user has at most {MAX_DRAFTS} drafts"),
            )),
        }
    }
}

/// The guardrail suites of the inventory database. A write gives a suite
/// of the origin `workspace`.
#[derive(Clone, Debug)]
pub struct PgSuiteStore {
    db: Arc<Db>,
    rt: tokio::runtime::Handle,
    limit: CallLimit,
}

impl PgSuiteStore {
    /// The store on a new connection to the database of `db`.
    pub fn new(db: &Db, rt: tokio::runtime::Handle) -> PgSuiteStore {
        PgSuiteStore {
            db: Arc::new(db.reopen()),
            rt,
            limit: CallLimit::new(DB_CALL_LIMIT),
        }
    }

    /// The store with the time limit `limit` for each call of the
    /// database.
    pub fn with_time_limit(mut self, limit: Duration) -> PgSuiteStore {
        self.limit = CallLimit::new(limit);
        self
    }

    fn call<T>(&self, f: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
        self.limit.call(&self.rt, f)
    }
}

impl SuiteStore for PgSuiteStore {
    fn names(&self) -> Result<Vec<String>, QueryError> {
        let rows = self
            .call(self.db.list_suites())
            .map_err(store_error(ErrorCode::UnknownSuite))?;
        Ok(rows.into_iter().map(|r| r.name).collect())
    }

    fn read(&self, name: &str) -> Result<SuiteFile, QueryError> {
        let row = self
            .call(self.db.get_suite(name))
            .map_err(store_error(ErrorCode::UnknownSuite))?
            .ok_or_else(|| QueryError::new(ErrorCode::UnknownSuite, format!("no suite {name}")))?;
        let s = suites::parse(&row.body.to_string(), &format!("suite {name}"))?;
        if s.name != name {
            return Err(QueryError::new(
                ErrorCode::InvalidSuite,
                format!("suite {name}: the body holds the suite {}", s.name),
            ));
        }
        Ok(s)
    }

    fn writable(&self) -> bool {
        true
    }

    fn put(&self, suite: &SuiteFile, author: &str) -> Result<bool, QueryError> {
        let body = serde_json::to_value(suite)
            .map_err(|e| QueryError::new(ErrorCode::Internal, e.to_string()))?;
        self.call(self.db.put_suite(&suite.name, &body, author))
            .map_err(store_error(ErrorCode::UnknownSuite))
    }

    fn delete(&self, name: &str, author: &str) -> Result<bool, QueryError> {
        self.call(self.db.delete_suite(name, author))
            .map_err(store_error(ErrorCode::UnknownSuite))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer_response_precedes_postgres_publication() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let Some(db) = rt.block_on(rsim_inventory::test_database("api_layer_response")) else {
            return;
        };
        let store = PgScenarioStore::new(&db, rt.handle().clone());
        store
            .update("a", "ann", &mut |_| {
                File::create("a", "snapshot-2026-11-22-140512", "ann").map(Some)
            })
            .unwrap();
        use rsim_contract::scenario::{EditIn, LayerIn};
        let layer = LayerIn {
            title: None,
            enabled: None,
            edits: vec![EditIn::State {
                text: "device-down r1".into(),
            }],
        };
        let before = store.read("a").unwrap();
        let refused = store.publish_layer("a", "ann", &mut |mut file, meta| {
            assert_eq!(meta, &before.meta);
            assert!(meta.updated_at.is_some());
            file.add_layer("ann", &layer)?;
            file.remember(Some("retry"), "request");
            Err(QueryError::new(
                ErrorCode::ResourceLimit,
                "response too large",
            ))
        });
        assert_eq!(refused.unwrap_err().code, ErrorCode::ResourceLimit);
        assert_eq!(store.read("a").unwrap(), before);
        let saved = store
            .publish_layer("a", "ann", &mut |mut file, meta| {
                assert_eq!(meta, &before.meta);
                assert_eq!(file.replay(Some("retry"), "request")?, None);
                file.add_layer("ann", &layer)?;
                file.remember(Some("retry"), "request");
                Ok(Some(file))
            })
            .unwrap();
        let after = store.read("a").unwrap();
        assert_eq!(after.file.revisions[after.file.head()].layers.len(), 1);
        assert_eq!(saved, after.meta);
        let replay = store
            .publish_layer("a", "ann", &mut |file, meta| {
                assert_eq!(meta, &saved);
                assert_eq!(file.replay(Some("retry"), "request")?, Some(1));
                Ok(None)
            })
            .unwrap();
        assert_eq!(replay, saved);
        assert_eq!(store.read("a").unwrap(), after);
        assert_eq!(rt.block_on(db.audit(10, None)).unwrap().records.len(), 2);
    }
}
