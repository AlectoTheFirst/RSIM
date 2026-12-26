//! The named scenarios, the guardrail suites and the Git sources of
//! `rsim-api`. The body of a scenario is its scenario file as JSON. A write
//! of a scenario of the origin `workspace` and a write of a suite of the
//! origin `workspace` get an audit record with the current inventory
//! version.

use serde_json::{Value, json};
use tokio_postgres::{Row, Transaction};

use super::{Db, Error, Result, check_schema};
use crate::secret::Sealed;

/// The time that a draft lives after its last read or write.
pub const DRAFT_LIFE: &str = "24 hours";

/// The most drafts of one user.
pub const MAX_DRAFTS_PER_USER: i64 = 8;

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

fn time(col: &str) -> String {
    format!("to_char({col} AT TIME ZONE 'UTC', {TIME})")
}

/// A scenario row.
#[derive(Clone, Debug, PartialEq)]
pub struct ScenarioRow {
    pub name: String,
    /// `draft`, `workspace`, `github_branch` or `github_pr`.
    pub origin: String,
    pub owner_user_id: Option<i64>,
    pub owner_session: Option<String>,
    pub description: String,
    pub suites: Vec<String>,
    /// The scenario file.
    pub body: Value,
    pub source_slug: Option<String>,
    pub source_path: Option<String>,
    pub source_ref: Option<String>,
    pub source_sha: Option<String>,
    pub pr_number: Option<i32>,
    pub pr_url: Option<String>,
    pub sync_error: Option<String>,
    /// UTC, `YYYY-MM-DDTHH:MM:SSZ`.
    pub expires_at: Option<String>,
    /// UTC, `YYYY-MM-DDTHH:MM:SSZ`.
    pub updated_at: String,
    pub updated_by: String,
}

fn scenario_columns() -> String {
    format!(
        "name, origin, owner_user_id, owner_session, description, suites, body, source_slug, \
         source_path, source_ref, source_sha, pr_number, pr_url, sync_error, {}, {}, updated_by",
        time("expires_at"),
        time("updated_at")
    )
}

fn scenario_row(r: &Row) -> ScenarioRow {
    ScenarioRow {
        name: r.get(0),
        origin: r.get(1),
        owner_user_id: r.get(2),
        owner_session: r.get(3),
        description: r.get(4),
        suites: r.get(5),
        body: r.get(6),
        source_slug: r.get(7),
        source_path: r.get(8),
        source_ref: r.get(9),
        source_sha: r.get(10),
        pr_number: r.get(11),
        pr_url: r.get(12),
        sync_error: r.get(13),
        expires_at: r.get(14),
        updated_at: r.get(15),
        updated_by: r.get(16),
    }
}

/// The content of a scenario write.
#[derive(Clone, Debug, PartialEq)]
pub struct ScenarioWrite {
    /// The scenario file.
    pub body: Value,
    pub description: String,
    pub suites: Vec<String>,
}

/// The origin and the owner of a scenario that a write makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewScenario {
    /// `draft` or `workspace`.
    pub origin: String,
    pub owner_user_id: Option<i64>,
    pub owner_session: Option<String>,
}

impl NewScenario {
    pub fn workspace() -> NewScenario {
        NewScenario {
            origin: "workspace".into(),
            owner_user_id: None,
            owner_session: None,
        }
    }
}

/// The number of revisions of a scenario file, for the audit record.
fn audit_value(body: &Value) -> Value {
    json!({"revisions": body["revisions"].as_array().map_or(0, Vec::len)})
}

async fn audit(
    tx: &Transaction<'_>,
    actor: &str,
    kind: &str,
    key: &str,
    action: &str,
    old: Option<Value>,
    new: Option<Value>,
) -> Result<()> {
    tx.execute(
        "INSERT INTO audit_log (actor, version, kind, key, action, old_value, new_value)
         SELECT $1, version, $2, $3, $4, $5, $6 FROM inventory_version",
        &[&actor, &kind, &key, &action, &old, &new],
    )
    .await?;
    Ok(())
}

/// A suite row.
#[derive(Clone, Debug, PartialEq)]
pub struct SuiteRow {
    pub name: String,
    /// `workspace` or `github_branch`.
    pub origin: String,
    /// The suite file.
    pub body: Value,
    pub source_slug: Option<String>,
    pub source_path: Option<String>,
    pub source_sha: Option<String>,
    /// UTC, `YYYY-MM-DDTHH:MM:SSZ`.
    pub updated_at: String,
    pub updated_by: String,
}

fn suite_columns() -> String {
    format!(
        "name, origin, body, source_slug, source_path, source_sha, {}, updated_by",
        time("updated_at")
    )
}

fn suite_row(r: &Row) -> SuiteRow {
    SuiteRow {
        name: r.get(0),
        origin: r.get(1),
        body: r.get(2),
        source_slug: r.get(3),
        source_path: r.get(4),
        source_sha: r.get(5),
        updated_at: r.get(6),
        updated_by: r.get(7),
    }
}

/// A Git source with no secret.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubSource {
    pub slug: String,
    /// `<owner>/<repository>`.
    pub repo: String,
    pub branch: String,
    pub scenarios_path: String,
    pub suites_path: String,
    pub include_prs: bool,
    pub api_base: String,
    pub ca_pem: Option<String>,
    /// 0 for no poll.
    pub poll_seconds: i32,
    pub has_token: bool,
    pub has_webhook_secret: bool,
    pub etag: Option<String>,
    /// UTC, `YYYY-MM-DDTHH:MM:SSZ`.
    pub last_synced_at: Option<String>,
    pub last_sha: Option<String>,
    pub last_error: Option<String>,
}

fn source_columns() -> String {
    format!(
        "slug, repo, branch, scenarios_path, suites_path, include_prs, api_base, ca_pem, \
         poll_seconds, token_sealed IS NOT NULL, webhook_secret_sealed IS NOT NULL, etag, {}, \
         last_sha, last_error",
        time("last_synced_at")
    )
}

fn source_row(r: &Row) -> GithubSource {
    GithubSource {
        slug: r.get(0),
        repo: r.get(1),
        branch: r.get(2),
        scenarios_path: r.get(3),
        suites_path: r.get(4),
        include_prs: r.get(5),
        api_base: r.get(6),
        ca_pem: r.get(7),
        poll_seconds: r.get(8),
        has_token: r.get(9),
        has_webhook_secret: r.get(10),
        etag: r.get(11),
        last_synced_at: r.get(12),
        last_sha: r.get(13),
        last_error: r.get(14),
    }
}

/// The change of a sealed secret of a Git source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretChange {
    Keep,
    Clear,
    Set(Sealed),
}

impl SecretChange {
    fn parts(&self) -> (bool, Option<&[u8]>, Option<&str>) {
        match self {
            SecretChange::Keep => (true, None, None),
            SecretChange::Clear => (false, None, None),
            SecretChange::Set(s) => (false, Some(&s.bytes), Some(&s.key_id)),
        }
    }
}

/// A Git source to write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GithubSourceInput {
    pub slug: String,
    pub repo: String,
    pub branch: String,
    pub scenarios_path: String,
    pub suites_path: String,
    pub include_prs: bool,
    pub api_base: String,
    pub ca_pem: Option<String>,
    pub poll_seconds: i32,
    pub token: SecretChange,
    pub webhook_secret: SecretChange,
}

/// The result of a sync of a Git source.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GithubSync {
    pub etag: Option<String>,
    pub sha: Option<String>,
    pub error: Option<String>,
}

/// The origin and the source of a scenario of a Git source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GithubScenario {
    pub name: String,
    /// `github_branch` or `github_pr`.
    pub origin: String,
    pub source_slug: String,
    pub source_path: String,
    pub source_ref: String,
    pub source_sha: String,
    pub pr_number: Option<i32>,
    pub pr_url: Option<String>,
}

impl GithubScenario {
    /// The origin and the source of the row `row`, which has a source.
    pub fn of(row: &ScenarioRow) -> GithubScenario {
        GithubScenario {
            name: row.name.clone(),
            origin: row.origin.clone(),
            source_slug: row.source_slug.clone().unwrap_or_default(),
            source_path: row.source_path.clone().unwrap_or_default(),
            source_ref: row.source_ref.clone().unwrap_or_default(),
            source_sha: row.source_sha.clone().unwrap_or_default(),
            pr_number: row.pr_number,
            pr_url: row.pr_url.clone(),
        }
    }
}

/// The content of a write of a scenario of a Git source.
#[derive(Clone, Debug, PartialEq)]
pub struct GithubScenarioWrite {
    pub write: ScenarioWrite,
    /// The error of the last sync or rebase of the scenario.
    pub sync_error: Option<String>,
}

fn sealed(bytes: Option<Vec<u8>>, key_id: Option<String>) -> Option<Sealed> {
    Some(Sealed {
        bytes: bytes?,
        key_id: key_id?,
    })
}

impl Db {
    /// The scenarios of the origins `origins`, or of each origin with an
    /// empty list, in name order. A draft whose time has passed is not
    /// given.
    pub async fn list_scenarios(&self, origins: &[&str]) -> Result<Vec<ScenarioRow>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let origins: Vec<String> = origins.iter().map(|o| o.to_string()).collect();
        let rows = client
            .query(
                &format!(
                    "SELECT {} FROM scenarios
                     WHERE (cardinality($1::text[]) = 0 OR origin = ANY($1))
                       AND (expires_at IS NULL OR expires_at > now())
                     ORDER BY name",
                    scenario_columns()
                ),
                &[&origins],
            )
            .await?;
        Ok(rows.iter().map(scenario_row).collect())
    }

    /// The scenario `name`, or `None`. A draft whose time has passed is
    /// `None`. A read of a draft sets its time again.
    pub async fn get_scenario(&self, name: &str) -> Result<Option<ScenarioRow>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let row = client
            .query_opt(
                &format!(
                    "UPDATE scenarios
                     SET expires_at = CASE WHEN origin = 'draft'
                                           THEN now() + interval '{DRAFT_LIFE}'
                                           ELSE expires_at END
                     WHERE name = $1 AND (expires_at IS NULL OR expires_at > now())
                     RETURNING {}",
                    scenario_columns()
                ),
                &[&name],
            )
            .await?;
        Ok(row.as_ref().map(scenario_row))
    }

    /// Runs `change` on the scenario `name` in one transaction that holds
    /// the lock of its row, and writes the scenario that it gives. A new
    /// scenario gets the origin and the owner of `new`, and a new draft
    /// its time. A write of a draft sets its time again. A change that
    /// fails writes nothing.
    pub async fn update_scenario<T, E: From<Error>>(
        &self,
        name: &str,
        actor: &str,
        new: &NewScenario,
        change: impl FnOnce(Option<ScenarioRow>) -> std::result::Result<(Option<ScenarioWrite>, T), E>,
    ) -> std::result::Result<T, E> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await.map_err(Error::from)?;
        check_schema(&tx).await?;
        let old = tx
            .query_opt(
                &format!(
                    "SELECT {} FROM scenarios
                     WHERE name = $1 AND (expires_at IS NULL OR expires_at > now())
                     FOR UPDATE",
                    scenario_columns()
                ),
                &[&name],
            )
            .await
            .map_err(Error::from)?
            .as_ref()
            .map(scenario_row);
        let before = old
            .as_ref()
            .map(|o| (o.origin.clone(), audit_value(&o.body)));
        let (write, value) = change(old)?;
        let Some(w) = write else {
            return Ok(value);
        };
        let origin = match &before {
            Some((origin, _)) => {
                tx.execute(
                    &format!(
                        "UPDATE scenarios
                         SET body = $2, description = $3, suites = $4, updated_by = $5,
                             updated_at = now(),
                             expires_at = CASE WHEN origin = 'draft'
                                               THEN now() + interval '{DRAFT_LIFE}'
                                               ELSE expires_at END
                         WHERE name = $1"
                    ),
                    &[&name, &w.body, &w.description, &w.suites, &actor],
                )
                .await
                .map_err(Error::from)?;
                origin.clone()
            }
            None => {
                // A draft whose time has passed keeps its row until the prune.
                tx.execute(
                    "DELETE FROM scenarios WHERE name = $1 AND expires_at <= now()",
                    &[&name],
                )
                .await
                .map_err(Error::from)?;
                tx.execute(
                    &format!(
                        "INSERT INTO scenarios (name, origin, owner_user_id, owner_session,
                             description, suites, body, updated_by, expires_at)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                             CASE WHEN $2 = 'draft' THEN now() + interval '{DRAFT_LIFE}' END)"
                    ),
                    &[
                        &name,
                        &new.origin,
                        &new.owner_user_id,
                        &new.owner_session,
                        &w.description,
                        &w.suites,
                        &w.body,
                        &actor,
                    ],
                )
                .await
                .map_err(Error::from)?;
                new.origin.clone()
            }
        };
        if origin == "workspace" {
            let (action, old_value) = match before {
                Some((_, v)) => ("update", Some(v)),
                None => ("create", None),
            };
            let new_value = Some(audit_value(&w.body));
            audit(&tx, actor, "scenario", name, action, old_value, new_value).await?;
        }
        tx.commit().await.map_err(Error::from)?;
        Ok(value)
    }

    /// Removes the scenario `name`. False if there is no such scenario.
    pub async fn delete_scenario(&self, name: &str, actor: &str) -> Result<bool> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let Some(row) = tx
            .query_opt(
                "DELETE FROM scenarios
                 WHERE name = $1 AND (expires_at IS NULL OR expires_at > now())
                 RETURNING origin, body",
                &[&name],
            )
            .await?
        else {
            return Ok(false);
        };
        let origin: String = row.get(0);
        if origin == "workspace" {
            let body: Value = row.get(1);
            let old = Some(audit_value(&body));
            audit(&tx, actor, "scenario", name, "delete", old, None).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Gives the scenario `from` the name `to`, in its row and in its body,
    /// with no idempotency key. `NotFound` if there is no scenario `from`,
    /// and `Conflict` if the name `to` exists.
    pub async fn rename_scenario(&self, from: &str, to: &str, actor: &str) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        tx.execute(
            "DELETE FROM scenarios WHERE name = $1 AND expires_at <= now()",
            &[&to],
        )
        .await?;
        let row = tx
            .query_opt(
                "UPDATE scenarios
                 SET name = $2, body = jsonb_set(body - 'keys', '{name}', to_jsonb($2::text)),
                     updated_by = $3, updated_at = now()
                 WHERE name = $1 AND (expires_at IS NULL OR expires_at > now())
                 RETURNING origin, body",
                &[&from, &to, &actor],
            )
            .await
            .map_err(|e| match Error::from(e) {
                Error::Conflict(_) => Error::Conflict(format!("the scenario {to} exists")),
                e => e,
            })?
            .ok_or_else(|| Error::NotFound(format!("no scenario {from}")))?;
        let origin: String = row.get(0);
        if origin == "workspace" {
            let body: Value = row.get(1);
            let value = Some(audit_value(&body));
            audit(&tx, actor, "scenario", from, "delete", value.clone(), None).await?;
            audit(&tx, actor, "scenario", to, "create", None, value).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Makes the draft `draft` of the user `owner` the scenario `name` of
    /// the origin `workspace`, in its row and in its body, with no
    /// idempotency key. `NotFound` if the user has no such draft, and
    /// `Conflict` if the name `name` exists.
    pub async fn promote_draft(
        &self,
        draft: &str,
        owner: Option<i64>,
        name: &str,
        actor: &str,
    ) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        tx.execute(
            "DELETE FROM scenarios WHERE name = $1 AND expires_at <= now()",
            &[&name],
        )
        .await?;
        let row = tx
            .query_opt(
                "UPDATE scenarios
                 SET name = $3, origin = 'workspace', owner_user_id = NULL,
                     owner_session = NULL, expires_at = NULL,
                     body = jsonb_set(body - 'keys', '{name}', to_jsonb($3::text)),
                     updated_by = $4, updated_at = now()
                 WHERE name = $1 AND origin = 'draft'
                   AND owner_user_id IS NOT DISTINCT FROM $2 AND expires_at > now()
                 RETURNING body",
                &[&draft, &owner, &name, &actor],
            )
            .await
            .map_err(|e| match Error::from(e) {
                Error::Conflict(_) => Error::Conflict(format!("the scenario {name} exists")),
                e => e,
            })?
            .ok_or_else(|| Error::NotFound(format!("no draft {draft}")))?;
        let body: Value = row.get(0);
        let value = Some(audit_value(&body));
        audit(&tx, actor, "scenario", name, "create", None, value).await?;
        tx.commit().await?;
        Ok(())
    }

    /// The number of drafts of the user `user` whose time has not passed.
    pub async fn count_drafts(&self, user: i64) -> Result<i64> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        Ok(client
            .query_one(
                "SELECT count(*) FROM scenarios
                 WHERE origin = 'draft' AND owner_user_id = $1 AND expires_at > now()",
                &[&user],
            )
            .await?
            .get(0))
    }

    /// Removes each draft whose time has passed. Gives the names in order.
    pub async fn prune_expired_drafts(&self) -> Result<Vec<String>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let mut names: Vec<String> = client
            .query(
                "DELETE FROM scenarios WHERE expires_at <= now() RETURNING name",
                &[],
            )
            .await?
            .iter()
            .map(|r| r.get(0))
            .collect();
        names.sort();
        Ok(names)
    }

    /// The suites in name order.
    pub async fn list_suites(&self) -> Result<Vec<SuiteRow>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let rows = client
            .query(
                &format!("SELECT {} FROM suites ORDER BY name", suite_columns()),
                &[],
            )
            .await?;
        Ok(rows.iter().map(suite_row).collect())
    }

    /// The suite `name`, or `None`.
    pub async fn get_suite(&self, name: &str) -> Result<Option<SuiteRow>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let row = client
            .query_opt(
                &format!("SELECT {} FROM suites WHERE name = $1", suite_columns()),
                &[&name],
            )
            .await?;
        Ok(row.as_ref().map(suite_row))
    }

    /// Writes the suite `name` of the origin `workspace`. True for a new
    /// suite. `Conflict` for a suite of a Git source.
    pub async fn put_suite(&self, name: &str, body: &Value, actor: &str) -> Result<bool> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let old = tx
            .query_opt(
                "SELECT origin, body FROM suites WHERE name = $1 FOR UPDATE",
                &[&name],
            )
            .await?;
        let old_body = match &old {
            Some(r) if r.get::<_, String>(0) != "workspace" => {
                return Err(Error::Conflict(format!(
                    "the suite {name} comes from a Git source"
                )));
            }
            Some(r) => Some(r.get::<_, Value>(1)),
            None => None,
        };
        tx.execute(
            "INSERT INTO suites (name, origin, body, updated_by) VALUES ($1, 'workspace', $2, $3)
             ON CONFLICT (name) DO UPDATE
             SET body = EXCLUDED.body, updated_by = EXCLUDED.updated_by, updated_at = now()",
            &[&name, body, &actor],
        )
        .await?;
        let action = if old_body.is_some() {
            "update"
        } else {
            "create"
        };
        audit(
            &tx,
            actor,
            "suite",
            name,
            action,
            old_body,
            Some(body.clone()),
        )
        .await?;
        tx.commit().await?;
        Ok(old.is_none())
    }

    /// Removes the suite `name` of the origin `workspace`. False if there
    /// is no such suite. `Conflict` for a suite of a Git source.
    pub async fn delete_suite(&self, name: &str, actor: &str) -> Result<bool> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let Some(row) = tx
            .query_opt(
                "SELECT origin, body FROM suites WHERE name = $1 FOR UPDATE",
                &[&name],
            )
            .await?
        else {
            return Ok(false);
        };
        if row.get::<_, String>(0) != "workspace" {
            return Err(Error::Conflict(format!(
                "the suite {name} comes from a Git source"
            )));
        }
        tx.execute("DELETE FROM suites WHERE name = $1", &[&name])
            .await?;
        let old = Some(row.get::<_, Value>(1));
        audit(&tx, actor, "suite", name, "delete", old, None).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Runs `change` on the scenario `meta.name` of a Git source in one
    /// transaction that holds the lock of its row, and writes the scenario
    /// that it gives with the origin and the source of `meta`. `Conflict`
    /// if the name has a scenario of another origin or of another source.
    /// A change that gives `None` writes nothing.
    pub async fn sync_scenario<T, E: From<Error>>(
        &self,
        meta: &GithubScenario,
        actor: &str,
        change: impl FnOnce(
            Option<ScenarioRow>,
        ) -> std::result::Result<(Option<GithubScenarioWrite>, T), E>,
    ) -> std::result::Result<T, E> {
        if !matches!(meta.origin.as_str(), "github_branch" | "github_pr") {
            return Err(Error::Invalid(format!("the origin {} has no source", meta.origin)).into());
        }
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await.map_err(Error::from)?;
        check_schema(&tx).await?;
        tx.execute(
            "DELETE FROM scenarios WHERE name = $1 AND expires_at <= now()",
            &[&meta.name],
        )
        .await
        .map_err(Error::from)?;
        let old = tx
            .query_opt(
                &format!(
                    "SELECT {} FROM scenarios WHERE name = $1 FOR UPDATE",
                    scenario_columns()
                ),
                &[&meta.name],
            )
            .await
            .map_err(Error::from)?
            .as_ref()
            .map(scenario_row);
        if let Some(o) = &old
            && (o.origin != meta.origin || o.source_slug.as_deref() != Some(&meta.source_slug))
        {
            return Err(Error::Conflict(format!(
                "the scenario {} exists with the origin {}",
                meta.name, o.origin
            ))
            .into());
        }
        let (write, value) = change(old)?;
        let Some(w) = write else {
            return Ok(value);
        };
        tx.execute(
            "INSERT INTO scenarios (name, origin, description, suites, body, source_slug,
                 source_path, source_ref, source_sha, pr_number, pr_url, sync_error, updated_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT (name) DO UPDATE SET
                 description = EXCLUDED.description, suites = EXCLUDED.suites,
                 body = EXCLUDED.body, source_path = EXCLUDED.source_path,
                 source_ref = EXCLUDED.source_ref, source_sha = EXCLUDED.source_sha,
                 pr_number = EXCLUDED.pr_number, pr_url = EXCLUDED.pr_url,
                 sync_error = EXCLUDED.sync_error, updated_by = EXCLUDED.updated_by,
                 updated_at = now()",
            &[
                &meta.name,
                &meta.origin,
                &w.write.description,
                &w.write.suites,
                &w.write.body,
                &meta.source_slug,
                &meta.source_path,
                &meta.source_ref,
                &meta.source_sha,
                &meta.pr_number,
                &meta.pr_url,
                &w.sync_error,
                &actor,
            ],
        )
        .await
        .map_err(Error::from)?;
        tx.commit().await.map_err(Error::from)?;
        Ok(value)
    }

    /// Sets the sync error of the scenario `name` of a Git source. False
    /// if there is no such scenario.
    pub async fn set_scenario_sync_error(&self, name: &str, error: Option<&str>) -> Result<bool> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let n = client
            .execute(
                "UPDATE scenarios SET sync_error = $2
                 WHERE name = $1 AND origin IN ('github_branch', 'github_pr')",
                &[&name, &error],
            )
            .await?;
        Ok(n > 0)
    }

    /// Removes each scenario of the origin `origin` of the Git source
    /// `slug` whose name is not in `keep`. Gives the removed names in
    /// order.
    pub async fn delete_github_scenarios(
        &self,
        slug: &str,
        origin: &str,
        keep: &[String],
    ) -> Result<Vec<String>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let mut names: Vec<String> = client
            .query(
                "DELETE FROM scenarios
                 WHERE source_slug = $1 AND origin = $2 AND NOT (name = ANY($3))
                 RETURNING name",
                &[&slug, &origin, &keep],
            )
            .await?
            .iter()
            .map(|r| r.get(0))
            .collect();
        names.sort();
        Ok(names)
    }

    /// The scenarios of the Git source `slug` in name order.
    pub async fn github_scenarios(&self, slug: &str) -> Result<Vec<ScenarioRow>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {} FROM scenarios WHERE source_slug = $1 ORDER BY name",
                    scenario_columns()
                ),
                &[&slug],
            )
            .await?;
        Ok(rows.iter().map(scenario_row).collect())
    }

    /// Writes the suite `name` of the origin `github_branch` of the Git
    /// source `slug`. `Conflict` if the name has a suite of the origin
    /// `workspace` or of another source.
    pub async fn sync_suite(
        &self,
        name: &str,
        body: &Value,
        slug: &str,
        path: &str,
        sha: &str,
        actor: &str,
    ) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let old = tx
            .query_opt(
                "SELECT origin, source_slug FROM suites WHERE name = $1 FOR UPDATE",
                &[&name],
            )
            .await?;
        if let Some(r) = &old
            && (r.get::<_, String>(0) != "github_branch"
                || r.get::<_, Option<String>>(1).as_deref() != Some(slug))
        {
            return Err(Error::Conflict(format!(
                "the suite {name} exists with the origin {}",
                r.get::<_, String>(0)
            )));
        }
        tx.execute(
            "INSERT INTO suites (name, origin, body, source_slug, source_path, source_sha,
                 updated_by)
             VALUES ($1, 'github_branch', $2, $3, $4, $5, $6)
             ON CONFLICT (name) DO UPDATE SET
                 body = EXCLUDED.body, source_path = EXCLUDED.source_path,
                 source_sha = EXCLUDED.source_sha, updated_by = EXCLUDED.updated_by,
                 updated_at = now()",
            &[&name, body, &slug, &path, &sha, &actor],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Removes each suite of the Git source `slug` whose name is not in
    /// `keep`. Gives the removed names in order.
    pub async fn delete_github_suites(&self, slug: &str, keep: &[String]) -> Result<Vec<String>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let mut names: Vec<String> = client
            .query(
                "DELETE FROM suites WHERE source_slug = $1 AND NOT (name = ANY($2))
                 RETURNING name",
                &[&slug, &keep],
            )
            .await?
            .iter()
            .map(|r| r.get(0))
            .collect();
        names.sort();
        Ok(names)
    }

    /// The slugs of the Git sources with a poll interval whose last sync
    /// is older than that interval or that have no sync, in slug order.
    pub async fn due_github_sources(&self) -> Result<Vec<String>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        Ok(client
            .query(
                "SELECT slug FROM github_sources
                 WHERE poll_seconds > 0
                   AND (last_synced_at IS NULL
                        OR last_synced_at + poll_seconds * interval '1 second' <= now())
                 ORDER BY slug",
                &[],
            )
            .await?
            .iter()
            .map(|r| r.get(0))
            .collect())
    }

    /// The Git sources in slug order, with no secret.
    pub async fn list_github_sources(&self) -> Result<Vec<GithubSource>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {} FROM github_sources ORDER BY slug",
                    source_columns()
                ),
                &[],
            )
            .await?;
        Ok(rows.iter().map(source_row).collect())
    }

    /// The Git source `slug` with no secret, or `None`.
    pub async fn get_github_source(&self, slug: &str) -> Result<Option<GithubSource>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let row = client
            .query_opt(
                &format!(
                    "SELECT {} FROM github_sources WHERE slug = $1",
                    source_columns()
                ),
                &[&slug],
            )
            .await?;
        Ok(row.as_ref().map(source_row))
    }

    /// The sealed token and the sealed webhook secret of the Git source
    /// `slug`. `NotFound` if there is no such source.
    pub async fn github_secrets(&self, slug: &str) -> Result<(Option<Sealed>, Option<Sealed>)> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let r = client
            .query_opt(
                "SELECT token_sealed, token_key_id, webhook_secret_sealed, webhook_key_id
                 FROM github_sources WHERE slug = $1",
                &[&slug],
            )
            .await?
            .ok_or_else(|| Error::NotFound(format!("no Git source {slug}")))?;
        Ok((sealed(r.get(0), r.get(1)), sealed(r.get(2), r.get(3))))
    }

    /// Writes the Git source `input.slug` as `actor`. True for a new
    /// source. A new source keeps no secret with [`SecretChange::Keep`].
    pub async fn put_github_source(&self, input: &GithubSourceInput, actor: &str) -> Result<bool> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let (keep_token, token, token_key) = input.token.parts();
        let (keep_hook, hook, hook_key) = input.webhook_secret.parts();
        let created: bool = tx
            .query_one(
                "INSERT INTO github_sources (slug, repo, branch, scenarios_path, suites_path,
                     include_prs, api_base, ca_pem, poll_seconds, token_sealed, token_key_id,
                     webhook_secret_sealed, webhook_key_id)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $11, $12, $14, $15)
                 ON CONFLICT (slug) DO UPDATE SET
                     repo = EXCLUDED.repo, branch = EXCLUDED.branch,
                     scenarios_path = EXCLUDED.scenarios_path,
                     suites_path = EXCLUDED.suites_path, include_prs = EXCLUDED.include_prs,
                     api_base = EXCLUDED.api_base, ca_pem = EXCLUDED.ca_pem,
                     poll_seconds = EXCLUDED.poll_seconds,
                     token_sealed = CASE WHEN $10 THEN github_sources.token_sealed
                                         ELSE EXCLUDED.token_sealed END,
                     token_key_id = CASE WHEN $10 THEN github_sources.token_key_id
                                         ELSE EXCLUDED.token_key_id END,
                     webhook_secret_sealed = CASE WHEN $13
                                                  THEN github_sources.webhook_secret_sealed
                                                  ELSE EXCLUDED.webhook_secret_sealed END,
                     webhook_key_id = CASE WHEN $13 THEN github_sources.webhook_key_id
                                           ELSE EXCLUDED.webhook_key_id END,
                     etag = NULL, updated_at = now()
                 RETURNING (xmax = 0)",
                &[
                    &input.slug,
                    &input.repo,
                    &input.branch,
                    &input.scenarios_path,
                    &input.suites_path,
                    &input.include_prs,
                    &input.api_base,
                    &input.ca_pem,
                    &input.poll_seconds,
                    &keep_token,
                    &token,
                    &token_key,
                    &keep_hook,
                    &hook,
                    &hook_key,
                ],
            )
            .await?
            .get(0);
        let action = if created { "create" } else { "update" };
        let value = json!({
            "repo": input.repo,
            "branch": input.branch,
            "scenarios_path": input.scenarios_path,
            "suites_path": input.suites_path,
            "include_prs": input.include_prs,
            "api_base": input.api_base,
            "poll_seconds": input.poll_seconds,
        });
        audit(
            &tx,
            actor,
            "github_source",
            &input.slug,
            action,
            None,
            Some(value),
        )
        .await?;
        tx.commit().await?;
        Ok(created)
    }

    /// Removes the Git source `slug` with its scenarios and suites. False
    /// if there is no such source.
    pub async fn delete_github_source(&self, slug: &str, actor: &str) -> Result<bool> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        let n = tx
            .execute("DELETE FROM github_sources WHERE slug = $1", &[&slug])
            .await?;
        if n == 0 {
            return Ok(false);
        }
        audit(&tx, actor, "github_source", slug, "delete", None, None).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Records the end of a sync of the Git source `slug`. An ETag or a
    /// commit that is `None` keeps the recorded one.
    pub async fn record_github_sync(&self, slug: &str, sync: &GithubSync) -> Result<()> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let n = client
            .execute(
                "UPDATE github_sources
                 SET etag = coalesce($2, etag), last_sha = coalesce($3, last_sha),
                     last_error = $4, last_synced_at = now()
                 WHERE slug = $1",
                &[&slug, &sync.etag, &sync.sha, &sync.error],
            )
            .await?;
        if n == 0 {
            return Err(Error::NotFound(format!("no Git source {slug}")));
        }
        Ok(())
    }
}
