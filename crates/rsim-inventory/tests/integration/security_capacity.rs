//! Opt-in measurement against a fresh synthetic database with real service roles.
use super::{security_b02_e05::issue, security_b09_e01::service, tls_client};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_inventory::verified_connection;
use rsim_inventory::{
    audit::{
        self, ActorId, Decision, Delivery, KeyUse, Kind, Outcome, Receiver, Record, Request, Stream,
    },
    security::{Digest, InstallationId, OperationId},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio_postgres::Client;
use tokio_postgres::Config;

struct Sink(Ed25519KeyPair, Arc<AtomicU64>);
impl Receiver for Sink {
    async fn submit(&mut self, record: &Record) -> audit::Result<[u8; 64]> {
        self.1
            .fetch_add(record.encoded().len() as u64, Ordering::Relaxed);
        Ok(self
            .0
            .sign(&record.receipt_message())
            .as_ref()
            .try_into()
            .unwrap())
    }
}
const INSTALL: &str = "
BEGIN;
INSERT INTO installation VALUES (decode(repeat('01',16),'hex'),decode(repeat('02',16),'hex'),
    decode(repeat('03',16),'hex'),1,1,'empty',true,0,sha256('auth'::bytea),0,
    sha256('descriptor'::bytea),0,0,(SELECT max(version) FROM schema_migrations),1);
INSERT INTO registry_versions SELECT installation_id,0,sha256('registry'::bytea),
    'registry'::bytea FROM installation;
INSERT INTO publications SELECT installation_id,0,NULL,publication_digest,'descriptor'::bytea,
    0,sha256('index'::bytea),NULL,NULL,0,writer_epoch,false FROM installation;
INSERT INTO audit_cursors (installation_id,stream,capacity,last_confirmed)
    SELECT installation_id,s,1024,clock_timestamp() FROM installation
    CROSS JOIN unnest(ARRAY['activity','denial']) AS s;
COMMIT;";
async fn connect_as(admin: &Client, config: &Config, ca: &str, role: &str) -> Client {
    let password = issue(admin, role).await;
    let (mut conf, tls) = verified_connection(config.clone(), Some(ca)).unwrap();
    conf.user(role).password(password);
    let (client, conn) = conf.connect(tls).await.unwrap();
    tokio::spawn(conn);
    let row = client
        .query_one(
            "SELECT session_user::text, ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, &str>(0), role);
    assert!(row.get::<_, bool>(1));
    client
}

fn event(number: u128) -> Request {
    Request::new(Decision {
        operation: OperationId(number.to_be_bytes()),
        actor: ActorId([21; 16]),
        delegation: None,
        resource: Digest([22; 32]),
        action: 1,
        permission: 2,
        reason: 0,
        outcomes: 1,
        key: Some(KeyUse {
            purpose: 1,
            version: 1,
        }),
    })
    .unwrap()
}

async fn sizes(admin: &Client) -> (i64, i64, String) {
    let row = admin
        .query_one(
            "SELECT sum(pg_table_size(oid))::bigint,sum(pg_indexes_size(oid))::bigint,
 pg_current_wal_insert_lsn()::text FROM pg_class WHERE relnamespace='public'::regnamespace
 AND relname IN ('audit_cursors','audit_reservations','audit_events','audit_receipts')",
            &[],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1), row.get(2))
}

#[tokio::test]
#[ignore = "uses the dedicated synthetic database fixture"]
async fn audit_high_water() {
    let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let mut cfg: Config = url.parse().unwrap();
    assert_eq!(cfg.get_dbname(), Some("rsim_test"));
    let ca = std::fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
    cfg.dbname("postgres");
    let setup = tls_client(cfg.clone(), &ca).await;
    let database = format!("rsim_capacity_{}", std::process::id());
    setup
        .batch_execute(&format!(
            "CREATE DATABASE {database} TEMPLATE rsim_verification"
        ))
        .await
        .unwrap();
    setup.batch_execute(&format!("REVOKE ALL ON DATABASE {database} FROM PUBLIC;
        GRANT CONNECT ON DATABASE {database} TO rsim_authority,rsim_grant_admin,rsim_api,rsim_collector,
        rsim_rotation,rsim_git,rsim_webhook,rsim_backup,rsim_audit,rsim_prune,rsim_restore,
        rsim_verifier,rsim_converter,rsim_migrator")).await.unwrap();
    cfg.dbname(&database);
    let admin = tls_client(cfg.clone(), &ca).await;
    let (migrator, _m) = service(&admin, cfg.clone(), &ca, "rsim_migrator").await;
    migrator.migrate_installation().await.unwrap();
    admin.batch_execute(INSTALL).await.unwrap();
    let mut api = connect_as(&admin, &cfg, &ca, "rsim_api").await;
    let mut auditor = connect_as(&admin, &cfg, &ca, "rsim_audit").await;
    let site = InstallationId([1; 16]);
    let lane = Stream::Activity;
    let (table0, index0, lsn0) = sizes(&admin).await;
    let start = Instant::now();
    let mut timings = Vec::new();
    for number in 1..=512 {
        let decision = event(number);
        let outcome = Outcome::new(Kind::Completed, 0).unwrap();
        let mark = Instant::now();
        let receipt = audit::reserve_audit(&mut api, site, &decision)
            .await
            .unwrap();
        let reserved = mark.elapsed().as_micros() as u64;
        audit::finish_action(
            api.transaction().await.unwrap(),
            receipt.reservation().unwrap(),
            &outcome,
        )
        .await
        .unwrap();
        timings.push([reserved, mark.elapsed().as_micros() as u64]);
    }
    let blocked_us = start.elapsed().as_micros() as u64;
    let (table1, index1, lsn1) = sizes(&admin).await;
    assert!(matches!(
        audit::reserve_audit(&mut api, site, &event(513)).await,
        Err(audit::Error::Exhausted)
    ));
    drop(api);
    let api = connect_as(&admin, &cfg, &ca, "rsim_api").await;
    let state = audit::progress(&api, site, lane).await.unwrap();
    assert_eq!((state.tail, state.acknowledged), (1024, 0));
    assert!(audit::pending(&api, site, None).await.unwrap().is_empty());
    let bytes = Arc::new(AtomicU64::new(0));
    let signer = Ed25519KeyPair::generate().unwrap();
    let key = signer.public_key().as_ref().try_into().unwrap();
    let mut receiver = Delivery::new(site, key, Sink(signer, bytes.clone()));
    let drain = Instant::now();
    let mut count = 0;
    while count < 1024 {
        let n = receiver.deliver(&mut auditor, lane, 128).await.unwrap();
        assert!(n > 0);
        count += n;
    }
    let drain_us = drain.elapsed().as_micros() as u64;
    let state = audit::progress(&api, site, lane).await.unwrap();
    assert_eq!((state.tail, state.acknowledged), (1024, 1024));
    let (table2, index2, lsn2) = sizes(&admin).await;
    let wal = admin
        .query_one(
            "SELECT pg_wal_lsn_diff($2::text::pg_lsn,$1::text::pg_lsn)::bigint,
 pg_wal_lsn_diff($3::text::pg_lsn,$2::text::pg_lsn)::bigint,current_setting('server_version_num')",
            &[&lsn0, &lsn1, &lsn2],
        )
        .await
        .unwrap();
    let event_bytes = bytes.load(Ordering::Acquire);
    assert!(table1 + index1 > table0 + index0 && event_bytes > 0);
    println!(
        "RSIM_QUEUE_SAMPLE {}",
        serde_json::json!({"version":1,"events":count,
 "encoded_bytes":event_bytes,"append_us":blocked_us,"drain_us":drain_us,
 "tables":[table0,table1,table2],"indexes":[index0,index1,index2],
 "append_wal":wal.get::<_,i64>(0),"drain_wal":wal.get::<_,i64>(1),"postgres":wal.get::<_,String>(2),
 "commit_us":timings,"full_refused":true,"unconfirmed":state.tail-state.acknowledged})
    );
}
