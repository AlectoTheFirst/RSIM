//! PostgreSQL retention controls on a generated estate. Only the fixture owner
//! seeds elapsed clocks and calls the internal state transition directly.
use super::{security_b09_e01::service, tls_client};
use serde_json::{Value, json};
use tokio_postgres::{Client, Config, error::SqlState};

const SEED: &str = "
BEGIN;
SET TIME ZONE 'UTC';
INSERT INTO installation VALUES (decode(repeat('01',16),'hex'),decode(repeat('02',16),'hex'),
    decode(repeat('03',16),'hex'),1,1,'serving',true,1,sha256('auth'::bytea),0,
    sha256('descriptor'::bytea),0,0,(SELECT max(version) FROM schema_migrations),1);
INSERT INTO registry_versions SELECT installation_id,0,sha256('registry'::bytea),'registry'::bytea FROM installation;
INSERT INTO publications SELECT installation_id,0,NULL,publication_digest,'descriptor'::bytea,
    0,sha256('index'::bytea),NULL,NULL,0,writer_epoch,false FROM installation;
INSERT INTO key_versions SELECT installation_id,sha256('test-key'::bytea),1,10,
    decode(repeat('ab',16),'hex'),'active',sha256('escrow'::bytea) FROM installation;
INSERT INTO graph_retention(installation_id,graph_digest,retained_until)
    SELECT installation_id, publication_digest,now()+interval '30 days' FROM installation;
INSERT INTO graph_pins(installation_id,graph_digest,holder_id,pin_id,kind,service)
    SELECT installation_id,publication_digest,decode(repeat('ab',16),'hex'),decode(repeat('0'||n,16),'hex'),
        'backup','rsim_backup' FROM installation CROSS JOIN generate_series(1,8) n;
INSERT INTO recovery_markers
    SELECT installation_id,n,decode(repeat('1'||n,16),'hex'),publication_digest,0,0,0,
       authorization_revision,authorization_digest,0,sha256('policy'::bytea),0,0,
       CASE WHEN n<=2 THEN date_trunc('day',now())-interval '5 days'+n*interval '1 hour'
            ELSE now()-(9-n)*interval '1 hour' END FROM installation CROSS JOIN generate_series(1,7) n;
INSERT INTO backup_sets(installation_id,set_sequence,state,envelope_digest,receipt_digest,restore_proof)
    SELECT installation_id,n,CASE WHEN n IN (3,4,5) THEN 'copying' ELSE 'restore_verified' END,
      CASE WHEN n NOT IN (3,4,5) THEN sha256('envelope'::bytea) END,
      CASE WHEN n NOT IN (3,4,5) THEN sha256('receipt'::bytea) END,
      CASE WHEN n NOT IN (3,4,5) THEN decode(repeat('3'||n,32),'hex') END
      FROM installation CROSS JOIN generate_series(1,7) n;
INSERT INTO backup_exports(installation_id,set_sequence,pin_id,holder_id,exporter_pid,marker_digest)
    SELECT installation_id,n,pin_id,holder_id,pg_backend_pid(),decode(repeat('2'||n,32),'hex')
    FROM graph_pins CROSS JOIN generate_series(1,7) n WHERE pin_id=decode(repeat('0'||n,16),'hex');
INSERT INTO backup_reviews
    SELECT installation_id,set_sequence,operation_id,'restore_verified',marker_digest,envelope_digest,
        receipt_digest,restore_proof,operation_id,cut_at+interval '1 minute'
      FROM backup_sets JOIN backup_exports USING(installation_id,set_sequence)
      JOIN recovery_markers USING(installation_id,set_sequence) WHERE state='restore_verified';
COMMIT;";

async fn fixture() -> Client {
    let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let mut cfg: Config = url.parse().unwrap();
    assert_eq!(cfg.get_dbname(), Some("rsim_test"));
    let ca = std::fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
    cfg.dbname("postgres");
    let setup = tls_client(cfg.clone(), &ca).await;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let database = format!(
        "rsim_retention_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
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
    let (migrator, _file) = service(&admin, cfg, &ca, "rsim_migrator").await;
    migrator.migrate_installation().await.unwrap();
    admin.batch_execute(SEED).await.unwrap();
    let phc = rsim_inventory::hash_password(&rsim_inventory::new_secret("").unwrap().0).unwrap();
    admin
        .execute(
            "WITH person AS (INSERT INTO users(name,tier_id,password_hash)
        SELECT 'backup-owner',id,$1 FROM access_tiers WHERE name='admin' RETURNING id)
        INSERT INTO identity_versions(installation_id,subject_id,user_id,revision,enabled)
        SELECT installation_id,decode(repeat('ba',16),'hex'),id,1,true FROM person,installation",
            &[&phc],
        )
        .await
        .unwrap();
    admin.batch_execute("INSERT INTO service_grants
        SELECT installation_id,'rsim_backup',recipient_id,subject_id,recipient_id,10,key_id,1,
          now()+interval '1 hour',false FROM key_versions JOIN identity_versions USING(installation_id);").await.unwrap();
    admin
}
fn abandon(n: u8) -> Value {
    json!({"operation":"abandon_backup","sequence":n,"pin":format!("0{n}").repeat(16),
        "holder":"ab".repeat(16),"marker":format!("2{n}").repeat(32),"state":"copying","evidence":"af".repeat(32)})
}
fn expire(n: u8, next: u8) -> Value {
    let mut v = abandon(n);
    v["operation"] = json!("expire_backup");
    v["state"] = json!("restore_verified");
    v["successor"] = json!(next);
    v["proof"] = json!(format!("3{next}").repeat(32));
    v
}
async fn change(db: &Client, spec: Value, deny: Option<&SqlState>) {
    let result = db
        .query_one(
            "SELECT administer_directory(installation_id,decode(repeat('ba',16),'hex'),$1)
        FROM installation",
            &[&spec],
        )
        .await;
    if let Some(reason) = deny {
        assert_eq!(result.unwrap_err().code(), Some(reason));
    } else {
        result.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires the isolated PostgreSQL 17 runtime fixture"]
async fn backup_releases_are_explicit_and_preserve_every_other_holder() {
    let db = fixture().await;
    let denied = Some(&SqlState::INSUFFICIENT_PRIVILEGE);
    let missing = Some(&SqlState::NO_DATA_FOUND);
    let direct: bool = db
        .query_one(
            "SELECT bool_or(has_function_privilege(service,
        'control_backup_pin(bytea,bytea,jsonb)','execute') OR has_function_privilege(service,
        'administer_directory(bytea,bytea,jsonb)','execute')) FROM runtime_permissions()",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!direct);
    change(&db, abandon(3), denied).await;
    db.batch_execute("UPDATE service_grants SET revoked=true")
        .await
        .unwrap();
    change(&db, abandon(3), denied).await;
    db.batch_execute("UPDATE service_grants SET revoked_at=now()-interval '61 seconds'")
        .await
        .unwrap();
    let mut wrong = abandon(3);
    wrong["pin"] = json!("04".repeat(16));
    change(&db, wrong, denied).await;
    let mut orphan = json!({"operation":"abandon_backup_pin","holder":"ab".repeat(16),
        "graph":db.query_one("SELECT encode(publication_digest,'hex') FROM installation",&[]).await.unwrap().get::<_,String>(0),
        "pin":"03".repeat(16),"evidence":"af".repeat(32)});
    change(&db, orphan.clone(), denied).await;
    orphan["pin"] = json!("08".repeat(16));
    change(&db, orphan, None).await;
    let mut hold = json!({"operation":"hold_backup","sequence":4,"marker":"24".repeat(32),
        "until":4102444800u64,"evidence":"fc".repeat(32)});
    change(&db, hold.clone(), None).await;
    hold["until"] = json!(4102444700u64);
    change(&db, hold, denied).await;
    change(&db, abandon(4), denied).await;
    db.batch_execute("UPDATE graph_retention SET protected_hold=true")
        .await
        .unwrap();
    change(&db, abandon(3), denied).await;
    db.batch_execute("UPDATE graph_retention SET protected_hold=false")
        .await
        .unwrap();
    change(&db, abandon(3), None).await;
    change(&db, abandon(3), missing).await;
    change(&db, expire(1, 5), missing).await;
    change(&db, expire(2, 6), denied).await;
    change(&db, expire(6, 7), denied).await;
    change(&db, expire(1, 2), None).await;
    let row=db.query_one("SELECT (SELECT array_agg(set_sequence ORDER BY set_sequence) FROM backup_sets WHERE state='expired'),
        (SELECT count(*) FROM graph_pins),(SELECT count(*) FROM backup_exports WHERE pin_id IS NULL
          AND retired_pin IS NOT NULL AND released_at IS NOT NULL AND disposition IS NOT NULL),
        (SELECT count(*) FROM backup_reviews)",&[]).await.unwrap();
    assert_eq!(row.get::<_, Vec<i64>>(0), [1, 3]);
    assert_eq!(row.get::<_, i64>(1), 5);
    assert_eq!(row.get::<_, i64>(2), 2);
    assert_eq!(row.get::<_, i64>(3), 4);
    db.batch_execute("INSERT INTO graph_pins(installation_id,graph_digest,holder_id,pin_id,kind,service)
      SELECT installation_id,publication_digest,decode(repeat('ce',16),'hex'),decode(repeat('ec',16),'hex'),
       'read','rsim_api' FROM installation;
      INSERT INTO key_versions SELECT installation_id,sha256('read-key'::bytea),1,1,
       decode(repeat('ce',16),'hex'),'active',sha256('escrow'::bytea) FROM installation;
      INSERT INTO service_grants SELECT installation_id,'rsim_api',recipient_id,subject_id,recipient_id,1,key_id,
       1,now()+interval '1 hour',false FROM key_versions JOIN identity_versions USING(installation_id)
       WHERE purpose=1;").await.unwrap();
    let mut reclaim = json!({"operation":"reclaim_service_pin","service":"rsim_api","kind":"read",
        "graph":db.query_one("SELECT encode(publication_digest,'hex') FROM installation",&[]).await.unwrap().get::<_,String>(0),
        "pin":"ec".repeat(16),"holder":"ce".repeat(16),"evidence":"ef".repeat(32)});
    change(&db, reclaim.clone(), denied).await;
    db.batch_execute("UPDATE service_grants SET revoked=true WHERE service='rsim_api'")
        .await
        .unwrap();
    change(&db, reclaim.clone(), denied).await;
    db.batch_execute(
        "UPDATE service_grants SET revoked_at=now()-interval '61 seconds' WHERE service='rsim_api'",
    )
    .await
    .unwrap();
    reclaim["kind"] = json!("backup");
    change(&db, reclaim.clone(), denied).await;
    reclaim["kind"] = json!("read");
    change(&db, reclaim, None).await;
    assert_eq!(
        db.query_one("SELECT count(*) FROM graph_pins", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        5
    );
}

#[tokio::test]
#[ignore = "requires the isolated PostgreSQL 17 runtime fixture"]
async fn backup_review_keeps_the_receipt_and_drill_bound_to_the_cut() {
    let db = fixture().await;
    db.batch_execute(
        "UPDATE backup_sets SET state='copied',envelope_digest=decode(repeat('5a',32),'hex'),
       receipt_digest=decode(repeat('5b',32),'hex') WHERE set_sequence=3",
    )
    .await
    .unwrap();
    let mut review = json!({"operation":"review_backup","sequence":3,"marker":"23".repeat(32),
        "envelope":"5a".repeat(32),"receipt":"5b".repeat(32),"evidence":"5c".repeat(32),
        "review_operation":"5d".repeat(16),"drill":"5f".repeat(16),"decision":"restore_verified"});
    let denied = Some(&SqlState::INSUFFICIENT_PRIVILEGE);
    change(&db, review.clone(), denied).await;
    review["decision"] = json!("integrity_checked");
    review["drill"] = Value::Null;
    change(&db, review.clone(), None).await;
    change(&db, review.clone(), denied).await;
    review["decision"] = json!("restore_verified");
    review["evidence"] = json!("6c".repeat(32));
    review["review_operation"] = json!("6d".repeat(16));
    review["receipt"] = json!("6b".repeat(32));
    review["drill"] = json!("5f".repeat(16));
    change(&db, review.clone(), denied).await;
    review["receipt"] = json!("5b".repeat(32));
    change(&db, review.clone(), None).await;
    review["decision"] = json!("quarantined");
    review["evidence"] = json!("7c".repeat(32));
    review["review_operation"] = json!("7d".repeat(16));
    review["drill"] = Value::Null;
    change(&db, review, None).await;
    let mut refuse = abandon(3);
    refuse["state"] = json!("quarantined");
    change(&db, refuse, denied).await;
    let kept: bool = db
        .query_one(
            "SELECT state='quarantined' AND restore_proof=decode(repeat('6c',32),'hex')
        AND (SELECT count(*) FROM backup_reviews WHERE set_sequence=3)=3
        FROM backup_sets WHERE set_sequence=3",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(kept);
}
