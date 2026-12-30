//! The named scenarios and the guardrail suites in the inventory database.
//! Capture a revision, release the connection during model validation,
//! then recheck the revision and the actor in a short transaction.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rsim_cli::scenarios::{Change, File, ScenarioStore, Stored};
use rsim_cli::suites::{self, SuiteStore};
use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::scenario::{
    MAX_DRAFTS, ScenarioBrief, ScenarioMeta, ScenarioOrigin, is_draft_name, is_scenario_name,
};
use rsim_contract::suite::SuiteFile;
use rsim_inventory::{
    Db, Error, NewScenario, Publication, ScenarioPublication, ScenarioRow, ScenarioWrite,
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

/// The scenario file and the origin and source of a row.
fn stored(row: ScenarioRow) -> Result<Stored, QueryError> {
    let bad = |d: String| QueryError::new(ErrorCode::ScenarioStore, format!("{}: {d}", row.name));
    let file: File = serde_json::from_value(row.body.clone()).map_err(|e| bad(e.to_string()))?;
    file.check().map_err(bad)?;
    if file.name != row.name {
        return Err(bad(format!("the body holds the scenario {}", file.name)));
    }
    let origin = ScenarioOrigin::parse(&row.origin)
        .ok_or_else(|| bad(format!("the origin {} is not known", row.origin)))?;
    Ok(Stored {
        file,
        meta: ScenarioMeta {
            origin,
            updated_at: Some(row.updated_at),
            source_slug: row.source_slug,
            source_ref: row.source_ref,
            source_sha: row.source_sha,
            pr_number: row.pr_number.and_then(|n| u32::try_from(n).ok()),
            pr_url: row.pr_url,
            sync_error: row.sync_error,
        },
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
            .call(self.db.scenario_for(name, self.owner()))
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
        self.call(self.db.scenario_heads(self.owner()))
            .map_err(store_error(ErrorCode::UnknownScenario))
            .map(|heads| heads.into_iter().map(|(r, _)| r.name).collect())
    }

    fn summaries(&self) -> Result<Vec<ScenarioBrief>, QueryError> {
        let heads = self
            .call(self.db.scenario_heads(self.owner()))
            .map_err(store_error(ErrorCode::UnknownScenario))?;
        heads
            .into_iter()
            .map(|(row, n)| {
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
        let previous = self
            .call(self.db.scenario_snapshot(from))
            .map_err(store_error(ErrorCode::UnknownScenario))?;
        let (old, mut meta) = match &previous.row {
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
            Some(row) => {
                let s = stored(row.clone())?;
                (Some(s.file), s.meta)
            }
            None => (
                None,
                ScenarioMeta {
                    origin: if self.drafts_only() {
                        ScenarioOrigin::Draft
                    } else {
                        ScenarioOrigin::Workspace
                    },
                    ..Default::default()
                },
            ),
        };
        let Some(file) = change(old)? else {
            return Ok(meta);
        };
        if file.name != to || (previous.row.is_none() && self.drafts_only() != is_draft_name(to)) {
            return Err(QueryError::new(
                ErrorCode::InvalidQuery,
                format!("invalid scenario destination {to}"),
            ));
        }
        file.check()
            .map_err(|detail| QueryError::new(ErrorCode::InvalidQuery, detail))?;
        let write = write_of(&file)?;
        let result = self
            .call(self.db.publish_scenario(ScenarioPublication {
                previous: &previous,
                destination: to,
                actor: author,
                access: self.access,
                scope: &scope,
                write: &write,
            }))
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
