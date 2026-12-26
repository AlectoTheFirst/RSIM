//! Compatibility for pre-installation databases only. Installed services use
//! the scoped encrypted references on installation::QueryPermit.

use super::{Db, Error, Result, check_schema};

impl Db {
    /// Keep a query once, without changing its position on a repeat POST.
    /// Writers serialize across API processes. Reads can continue while
    /// the transaction inserts the text and removes the oldest entries.
    pub async fn remember_query(&self, id: &str, body: &str, limit: i64) -> Result<()> {
        let size =
            i64::try_from(body.len()).map_err(|_| Error::Invalid("query too large".into()))?;
        if size > limit {
            return Err(Error::Invalid("query exceeds the storage limit".into()));
        }
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client.transaction().await?;
        check_schema(&tx).await?;
        if tx
            .query_one("SELECT EXISTS(SELECT FROM installation)", &[])
            .await?
            .get::<_, bool>(0)
        {
            return Err(Error::Invalid("legacy query storage unavailable".into()));
        }
        tx.batch_execute("LOCK TABLE long_queries IN SHARE ROW EXCLUSIVE MODE")
            .await?;
        if let Some(row) = tx
            .query_opt(
                "SELECT body = $2 FROM long_queries WHERE qid = $1",
                &[&id, &body],
            )
            .await?
        {
            if !row.get::<_, bool>(0) {
                return Err(Error::Conflict("query identifier already in use".into()));
            }
        } else {
            let start: i64 = tx
                .query_one(
                    "INSERT INTO long_queries (qid, body, start_byte)
                 VALUES ($1, $2, COALESCE((SELECT start_byte + octet_length(body)
                     FROM long_queries ORDER BY start_byte DESC LIMIT 1), 0))
                 RETURNING start_byte",
                    &[&id, &body],
                )
                .await?
                .get(0);
            let cutoff = start - (limit - size);
            tx.execute("DELETE FROM long_queries WHERE start_byte < $1", &[&cutoff])
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// The canonical query text for a hash identifier still in the budget.
    pub async fn recall_query(&self, id: &str) -> Result<Option<String>> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let row = client
            .query_opt("SELECT body FROM long_queries WHERE qid = $1 AND NOT EXISTS(SELECT FROM installation)", &[&id])
            .await?;
        Ok(row.map(|r| r.get(0)))
    }
}
