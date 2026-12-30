//! The inventory only knows the storage records. The scenario service
//! computes content keys, validates the edit and constructs the summaries.

use super::*;

/// A key wins over a requested revision. A receipt replay needs no slots.
pub struct RevisionSelection<'a> {
    pub number: Option<i32>,
    pub key: Option<&'a str>,
    pub history: bool,
    pub receipt: bool,
    pub revert: bool,
}

impl Db {
    /// Resolve one immutable root against exactly the captured row.
    pub async fn selected_revision(
        &self,
        previous: &ScenarioSnapshot,
        request: RevisionSelection<'_>,
    ) -> Result<Option<Value>> {
        let Some((id, version)) = previous.version else {
            return Ok(None);
        };
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let selected=client.query_opt(
            "WITH p AS (
                SELECT s.scenario_id AS sid,s.name,s.body,(s.body->>'head')::integer AS total,
                   coalesce(k.number,$3::integer,(s.body->>'head')::integer) AS n,k.request
                FROM scenarios s LEFT JOIN scenario_replays k
                  ON k.scenario_id=s.scenario_id AND k.key=$4
                WHERE s.scenario_id=$1 AND s.mutation_version=$2
                  AND (s.expires_at IS NULL OR s.expires_at>clock_timestamp()))
             SELECT jsonb_build_object(
               'number',p.n,'request',p.request,
               'projection',scenario_selection(p.sid,p.body,p.n,$5 AND p.request IS NOT NULL),
               'history',CASE WHEN $6 THEN
                  (SELECT jsonb_agg(jsonb_build_object(
                     'revision','r'||h.number,'action',h.header->'action','author',h.header->'author',
                     'base',h.header->'base',
                     'twin',(h.header->>'base')||'~'||p.name||'~'||h.hash) ORDER BY h.number)
                   FROM scenario_revisions h WHERE h.scenario_id=p.sid
                     AND h.number<=CASE WHEN $7 AND p.request IS NULL THEN p.total ELSE p.n END)
                ELSE '[]'::jsonb END)
             FROM p",
             &[&id,&version,&request.number,&request.key,&request.receipt,&request.history,&request.revert],
        ).await?;
        Ok(selected.map(|row| row.get(0)))
    }

    /// The small body is a manifest, and the rest of the supplied parameters
    /// contain just the records to add to that same transaction.
    pub async fn publish_roots(&self, p: ScenarioPublication<'_>) -> Result<Publication> {
        self.apply_scenario(
            p.previous,
            p.destination,
            p.actor,
            p.access,
            p.scope,
            ScenarioAction::Roots(p.write),
        )
        .await
    }

    /// Offline maintenance. Pause writers and verify every reconstructed
    /// file including internal replay keys before switching the write mode.
    /// A failed verification rolls back the entire conversion.
    pub async fn convert_scenario_history(
        &self,
        enable: bool,
        mut prepare: impl FnMut(Value) -> Result<(Value, Value)>,
    ) -> Result<usize> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        tx.batch_execute("LOCK TABLE scenarios IN ACCESS EXCLUSIVE MODE")
            .await?;
        let ids = tx
            .query(
                "SELECT scenario_id FROM scenarios ORDER BY scenario_id",
                &[],
            )
            .await?;
        for identity in &ids {
            let id: i64 = identity.get(0);
            let before=tx.query_one("SELECT name,scenario_archive(scenario_id,body),body->>'format' FROM scenarios WHERE scenario_id=$1",&[&id]).await?;
            let name: String = before.get(0);
            let compact = before.get::<_, Option<String>>(2).as_deref() == Some("roots-v1");
            let (canonical, records) = prepare(before.get(1))?;
            if canonical["name"].as_str() != Some(name.as_str()) {
                return Err(Error::Invalid(
                    "the scenario body and row have different names".into(),
                ));
            }
            if enable != compact {
                let body = if enable {
                    &records["manifest"]
                } else {
                    &canonical
                };
                tx.execute(
                    "UPDATE scenarios SET body=$2 WHERE scenario_id=$1",
                    &[&id, body],
                )
                .await?;
                if enable {
                    install(&tx, id, &records).await?;
                }
            }
            let after: Value = tx
                .query_one(
                    "SELECT scenario_archive(scenario_id,body) FROM scenarios WHERE scenario_id=$1",
                    &[&id],
                )
                .await?
                .get(0);
            if canonical != prepare(after)?.0 {
                return Err(Error::Invalid(format!(
                    "history conversion changed scenario {name}"
                )));
            }
        }
        tx.execute("UPDATE scenario_history_mode SET enabled=$1", &[&enable])
            .await?;
        tx.commit().await?;
        Ok(ids.len())
    }
}

/// New nodes, entries, revision and key share one parameter and transaction.
/// Deferred foreign keys check the referenced roots and all descendants.
pub(super) async fn install(tx: &Transaction<'_>, id: i64, parameters: &Value) -> Result<()> {
    if parameters["replace"] == true {
        for table in [
            "scenario_replays",
            "scenario_revisions",
            "scenario_nodes",
            "scenario_entries",
        ] {
            tx.execute(&format!("DELETE FROM {table} WHERE scenario_id=$1"), &[&id])
                .await?;
        }
    }
    let row=tx.query_one(
        "WITH input AS (SELECT $1::bigint AS sid,$2::jsonb AS data),
          entries AS (
            INSERT INTO scenario_entries(scenario_id,key,entry)
            SELECT sid,k,v FROM input,jsonb_each(data->'entries') e(k,v)
            ON CONFLICT DO NOTHING),
          nodes AS (
            INSERT INTO scenario_nodes(scenario_id,node,l,r,slot_position,entry,enabled)
            SELECT sid,k,v->>'l',v->>'r',(v->>'position')::bigint,v->>'entry',(v->>'enabled')::boolean
            FROM input,jsonb_each(data->'nodes') e(k,v) ON CONFLICT DO NOTHING),
          revisions AS (
            INSERT INTO scenario_revisions(scenario_id,number,root,slots,header,hash)
            SELECT sid,(v->>'number')::integer,v->>'root',(v->>'slots')::integer,v->'header',v->>'hash'
            FROM input,jsonb_array_elements(data->'revisions') e(v)),
          replays AS (
            INSERT INTO scenario_replays(scenario_id,key,request,number)
            SELECT sid,k,v->>'request',(v->>'revision')::integer+1
            FROM input,jsonb_each(data->'keys') e(k,v))
          SELECT EXISTS(
             SELECT 1 FROM input,jsonb_each(data->'entries') e(k,v),scenario_entries old
             WHERE old.scenario_id=sid AND old.key=k AND old.entry<>v)",
        &[&id,parameters]).await?;
    if row.get::<_, bool>(0) {
        return Err(Error::Invalid(
            "a scenario entry key has conflicting contents".into(),
        ));
    }
    let ok=tx.query_one(
        "SELECT EXISTS(SELECT 1 FROM scenario_revisions r JOIN scenarios s USING(scenario_id)
         WHERE r.scenario_id=$1 AND r.number=(s.body->>'head')::integer AND s.body->>'name'=s.name)",
        &[&id]).await?.get::<_,bool>(0);
    if !ok {
        return Err(Error::Invalid("missing scenario revision root".into()));
    }
    Ok(())
}
