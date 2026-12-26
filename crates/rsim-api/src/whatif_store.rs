//! The named scenarios and the guardrail suites in the inventory database.
//! Each store has a connection of its own. A scenario write holds that
//! connection for the time of the build of its twin.

#[cfg(target_os = "linux")]
pub(crate) mod installed;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rsim_cli::scenarios::{Change, File, ScenarioStore, Stored};
use rsim_cli::suites::{self, SuiteStore};
use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::scenario::{ScenarioMeta, ScenarioOrigin, is_scenario_name};
use rsim_contract::suite::SuiteFile;
use rsim_inventory::{Db, Error, NewScenario, ScenarioRow, ScenarioWrite};

use crate::inventory::{CallLimit, DB_CALL_LIMIT};

/// The origins of the shared scenarios.
const SHARED: &[&str] = &["workspace", "github_branch", "github_pr"];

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
    limit: CallLimit,
}

impl PgScenarioStore {
    /// The shared scenarios on a new connection to the database of `db`.
    pub fn new(db: &Db, rt: tokio::runtime::Handle) -> PgScenarioStore {
        PgScenarioStore {
            db: Arc::new(db.reopen()),
            rt,
            scope: Scope::Shared,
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

    fn visible(&self, r: &ScenarioRow) -> bool {
        match self.scope {
            Scope::Shared => r.origin != "draft",
            Scope::Drafts(user) => r.origin == "draft" && r.owner_user_id == Some(user),
        }
    }

    fn row(&self, name: &str) -> Result<Option<ScenarioRow>, QueryError> {
        if !is_scenario_name(name) {
            return Ok(None);
        }
        let row = self
            .call(self.db.get_scenario(name))
            .map_err(store_error(ErrorCode::UnknownScenario))?;
        Ok(row.filter(|r| self.visible(r)))
    }
}

fn unknown(name: &str) -> QueryError {
    QueryError::new(ErrorCode::UnknownScenario, format!("no scenario {name}"))
}

impl ScenarioStore for PgScenarioStore {
    fn names(&self) -> Result<Vec<String>, QueryError> {
        let origins = match self.scope {
            Scope::Shared => SHARED,
            Scope::Drafts(_) => &["draft"],
        };
        let rows = self
            .call(self.db.list_scenarios(origins))
            .map_err(store_error(ErrorCode::UnknownScenario))?;
        Ok(rows
            .into_iter()
            .filter(|r| self.visible(r))
            .map(|r| r.name)
            .collect())
    }

    fn read(&self, name: &str) -> Result<Stored, QueryError> {
        stored(self.row(name)?.ok_or_else(|| unknown(name))?)
    }

    fn update(&self, name: &str, author: &str, change: &mut Change<'_>) -> Result<(), QueryError> {
        if !is_scenario_name(name) {
            return Err(QueryError::new(
                ErrorCode::InvalidQuery,
                format!(
                    "{name:?} is not a scenario name: 1 to 63 lower-case letters, digits and '-'"
                ),
            ));
        }
        let new = match self.scope {
            Scope::Shared => NewScenario::workspace(),
            Scope::Drafts(user) => NewScenario {
                origin: "draft".into(),
                owner_user_id: Some(user),
                owner_session: None,
            },
        };
        let mut write = |row: Option<ScenarioRow>| {
            let old = match row {
                Some(r) if !self.visible(&r) => {
                    return Err(QueryError::new(
                        ErrorCode::ScenarioExists,
                        format!("the scenario {name} exists"),
                    ));
                }
                Some(r) => Some(stored(r)?.file),
                None => None,
            };
            change(old)?.as_ref().map(write_of).transpose()
        };
        self.call(self.db.update_scenario(name, author, &new, |row| {
            self.limit
                .work(|| write(row).map(|w| (w, ())).map_err(Failed))
        }))
        .map_err(|f: Failed| f.0)
    }

    fn delete(&self, name: &str, author: &str) -> Result<bool, QueryError> {
        if self.row(name)?.is_none() {
            return Ok(false);
        }
        self.call(self.db.delete_scenario(name, author))
            .map_err(store_error(ErrorCode::UnknownScenario))
    }

    fn rename(&self, from: &str, to: &str, author: &str) -> Result<(), QueryError> {
        if self.row(from)?.is_none() {
            return Err(unknown(from));
        }
        if self.scope != Scope::Shared || !is_scenario_name(to) {
            return Err(QueryError::new(
                ErrorCode::InvalidQuery,
                format!("{from} cannot take the name {to:?}"),
            ));
        }
        self.call(self.db.rename_scenario(from, to, author))
            .map_err(store_error(ErrorCode::UnknownScenario))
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
