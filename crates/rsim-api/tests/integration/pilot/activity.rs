//! Instrument SQL admissions on the disposable destination. PostgreSQL sequences
//! retain attempts even when the calling transaction rolls back. Deployment
//! acceptance also requires the independent host and mock receiver evidence.
use super::*;
use rsim_api::recovery::{Challenge, Counters, Monitor, Observation};
use tokio_postgres::Client;

const WATCH: &str = r#"
CREATE SCHEMA activity;
REVOKE ALL ON SCHEMA activity FROM PUBLIC;
CREATE SEQUENCE activity.api;
CREATE SEQUENCE activity.device;
CREATE SEQUENCE activity.identity;
CREATE SEQUENCE activity.git;
CREATE SEQUENCE activity.webhook;
CREATE SEQUENCE activity.audit;
CREATE SEQUENCE activity.other;
CREATE FUNCTION activity.attempt() RETURNS trigger LANGUAGE plpgsql
    SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE lane text := TG_ARGV[0];
BEGIN
    IF session_user = 'rsim_restore' THEN RETURN NEW; END IF;
    IF lane = 'lease' THEN
        lane := CASE NEW.service
            WHEN 'rsim_api' THEN 'api'
            WHEN 'rsim_collector' THEN 'device'
            WHEN 'rsim_git' THEN 'git'
            WHEN 'rsim_webhook' THEN 'webhook'
            WHEN 'rsim_audit' THEN 'audit'
            ELSE 'other' END;
    ELSIF lane = 'job' THEN
        IF NEW.state NOT IN ('queued','claimed','retry','in_flight') THEN RETURN NEW; END IF;
        lane := CASE NEW.purpose
            WHEN 'collect' THEN 'device'
            WHEN 'git_poll' THEN 'git'
            WHEN 'webhook' THEN 'webhook'
            ELSE 'other' END;
    END IF;
    PERFORM nextval(('activity.'||lane)::regclass);
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION activity.attempt() FROM PUBLIC;
CREATE TRIGGER monitor_leases BEFORE INSERT OR UPDATE ON service_leases
    FOR EACH ROW EXECUTE FUNCTION activity.attempt('lease');
CREATE TRIGGER monitor_jobs BEFORE INSERT OR UPDATE ON service_jobs
    FOR EACH ROW EXECUTE FUNCTION activity.attempt('job');
CREATE TRIGGER monitor_delivery BEFORE INSERT OR UPDATE ON audit_receipts
    FOR EACH ROW EXECUTE FUNCTION activity.attempt('audit');
CREATE TRIGGER monitor_identity BEFORE INSERT ON saml_seen_assertions
    FOR EACH ROW EXECUTE FUNCTION activity.attempt('identity');
CREATE TRIGGER monitor_integration BEFORE INSERT OR UPDATE ON integration_approvals
    FOR EACH ROW WHEN (NEW.enabled) EXECUTE FUNCTION activity.attempt('other');
"#;

const MEASURE: &str = r#"
SELECT (extract(epoch FROM clock_timestamp())*1000000)::bigint,
   i.lifecycle='recovery' AND i.enrollment_closed
   AND NOT EXISTS (SELECT FROM service_leases)
   AND NOT EXISTS (SELECT FROM service_grants WHERE NOT revoked)
   AND NOT EXISTS (SELECT FROM integration_approvals WHERE enabled)
   AND NOT EXISTS (SELECT FROM service_jobs WHERE state IN ('queued','claimed','retry','in_flight'))
   AND NOT EXISTS (SELECT FROM pg_roles WHERE rolcanlogin AND rolname IN
    ('rsim_api','rsim_collector','rsim_git','rsim_webhook','rsim_audit','rsim_backup','rsim_rotation')),
   (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM activity.api),
   (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM activity.device),
   (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM activity.identity),
   (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM activity.git),
   (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM activity.webhook),
   (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM activity.audit),
   (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM activity.other)
FROM installation i JOIN restore_targets t USING (installation_id,primary_id)
WHERE t.operation_id=$1 AND t.primary_id=$2 AND t.imported_at IS NOT NULL
"#;

pub(super) struct Observer<'a> {
    key: Ed25519KeyPair,
    db: &'a Client,
    sequence: u64,
}

impl<'a> Observer<'a> {
    pub async fn start(db: &'a Client) -> Self {
        db.batch_execute(WATCH).await.unwrap();
        Self {
            key: Ed25519KeyPair::generate().unwrap(),
            db,
            sequence: 0,
        }
    }
}

impl Monitor for Observer<'_> {
    fn verification_key(&self) -> [u8; 32] {
        public(&self.key)
    }

    fn observe(&mut self, c: &Challenge) -> Result<Observation, Fault> {
        let row = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(
                self.db
                    .query_one(MEASURE, &[&&c.operation[..], &&c.destination[..]]),
            )
        })
        .map_err(|_| Fault::Authority)?;
        let read = |i: usize| {
            row.get::<_, i64>(i)
                .try_into()
                .map_err(|_| Fault::Integrity)
        };
        self.sequence += 1;
        let counters = Counters {
            time_us: read(0)?,
            sequence: self.sequence,
            isolated: row.get(1),
            public_listeners: read(2)?,
            device: read(3)?,
            identity: read(4)?,
            git: read(5)?,
            webhook: read(6)?,
            audit_delivery: read(7)?,
            other_egress: read(8)?,
        };
        let signature = self
            .key
            .sign(&c.message(counters))
            .as_ref()
            .try_into()
            .unwrap();
        Ok(Observation {
            counters,
            signature,
        })
    }
}
