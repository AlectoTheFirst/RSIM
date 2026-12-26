//! Dedicated test cluster only. The role names are global to a PostgreSQL cluster.
use rsim_inventory::{CA_FILE_VAR, TEST_URL_VAR, new_secret, verified_connection};
use rsim_test_support::security::login_statement;
use std::env;
use std::process::Command;
use tokio_postgres::{Client, Config, error::SqlState};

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
    SELECT installation_id,s,2,clock_timestamp() FROM installation
    CROSS JOIN unnest(ARRAY['activity','denial']) AS s;
COMMIT;";

pub(super) async fn issue(admin: &Client, role: &str) -> String {
    let (secret, _) = new_secret("").unwrap();
    admin
        .batch_execute(&login_statement(role, &secret))
        .await
        .expect("issue test credential");
    secret
}

#[test]
fn role_sql_contains_only_a_fresh_scram_verifier() {
    let (secret, _) = new_secret("").unwrap();
    let sql = login_statement("rsim_api", &secret);
    assert!(sql.starts_with("ALTER ROLE rsim_api LOGIN PASSWORD 'SCRAM-SHA-256$"));
    assert!(!sql.contains(&secret));
    assert!(sql != login_statement("rsim_api", &secret));
}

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

async fn refused(client: &Client, sql: &str) {
    let error = client.batch_execute(sql).await.unwrap_err();
    assert_eq!(
        error.code(),
        Some(&SqlState::INSUFFICIENT_PRIVILEGE),
        "{sql}"
    );
}

#[tokio::test]
#[ignore = "requires a fresh, isolated PostgreSQL 17 cluster"]
async fn installation_roles_and_audit_capacity() {
    let url = env::var(TEST_URL_VAR).expect("a disposable security database is required");
    let ca = std::fs::read_to_string(env::var(CA_FILE_VAR).unwrap()).unwrap();
    let config: Config = url.parse().unwrap();
    assert_eq!(config.get_dbname(), Some("rsim_test"));
    assert_eq!(config.get_user(), Some("rsim"));
    let admin = super::tls_client(config.clone(), &ca).await;
    admin
        .batch_execute(include_str!("../../security/roles.sql"))
        .await
        .unwrap();
    let migrator = issue(&admin, "rsim_migrator").await;
    let mut credential = tempfile::NamedTempFile::new().unwrap();
    use std::io::Write;
    credential.write_all(migrator.as_bytes()).unwrap();
    let migrate = || {
        Command::new(env!("CARGO_BIN_EXE_rsim-migrate"))
            .env(
                "RSIM_INVENTORY_PASSWORD_FILE",
                credential.path().canonicalize().unwrap(),
            )
            .env(
                "RSIM_INVENTORY_URL",
                url.replacen("rsim@", "rsim_migrator@", 1),
            )
            .status()
            .unwrap()
    };
    assert!(migrate().success());
    assert!(migrate().success());
    // Give the signed-graph test its own empty schema, with the same role model.
    #[cfg(target_os = "linux")]
    let admin = {
        drop(admin);
        super::security_b09_e01::installation(config.clone(), &ca).await;
        super::security_b17_e10::rotation(config.clone(), &ca).await;
        let mut identity = config.clone();
        identity.dbname("postgres");
        let setup = super::tls_client(identity.clone(), &ca).await;
        setup
            .batch_execute("CREATE DATABASE rsim_identity TEMPLATE rsim_test")
            .await
            .unwrap();
        setup
            .batch_execute(
                "REVOKE ALL ON DATABASE rsim_identity FROM PUBLIC;
            GRANT CONNECT ON DATABASE rsim_identity TO rsim_authority,rsim_grant_admin,rsim_api,
            rsim_collector,rsim_rotation,rsim_git,rsim_webhook,rsim_backup,rsim_audit,rsim_prune,
            rsim_restore,rsim_verifier,rsim_converter,rsim_migrator",
            )
            .await
            .unwrap();
        setup
            .batch_execute("CREATE DATABASE rsim_verification TEMPLATE rsim_test")
            .await
            .unwrap();
        setup
            .batch_execute(
                "REVOKE ALL ON DATABASE rsim_verification FROM PUBLIC;
            GRANT CONNECT ON DATABASE rsim_verification TO rsim_authority,rsim_grant_admin,rsim_api,
            rsim_collector,rsim_rotation,rsim_git,rsim_webhook,rsim_backup,rsim_audit,rsim_prune,
            rsim_restore,rsim_verifier,rsim_converter,rsim_migrator",
            )
            .await
            .unwrap();
        identity.dbname("rsim_identity");
        let identity_admin = super::tls_client(identity.clone(), &ca).await;
        super::security_b12_e03::lifecycle(&identity_admin, identity, &ca).await;
        super::tls_client(config.clone(), &ca).await
    };
    admin.batch_execute(INSTALL).await.unwrap();
    let mut denied = 0;
    for role in [
        "rsim_api",
        "rsim_collector",
        "rsim_authority",
        "rsim_grant_admin",
        "rsim_rotation",
        "rsim_git",
        "rsim_webhook",
        "rsim_audit",
        "rsim_backup",
        "rsim_prune",
        "rsim_restore",
        "rsim_verifier",
        "rsim_converter",
    ] {
        let client = connect_as(&admin, &config, &ca, role).await;
        for sql in [
            "CREATE TABLE public.unexpected(id int)",
            "SET ROLE rsim_owner",
            "UPDATE installation SET policy_version = 2",
            "DELETE FROM audit_events",
            "UPDATE publications SET checkpoint = true",
            "DELETE FROM schema_migrations",
            "UPDATE access_tiers SET scopes = ARRAY[]::text[]",
        ] {
            refused(&client, sql).await;
            denied += 1;
        }
    }
    let api = connect_as(&admin, &config, &ca, "rsim_api").await;
    let audit = connect_as(&admin, &config, &ca, "rsim_audit").await;
    let site = &[1u8; 16][..];
    let row = api
        .query("SELECT * FROM verify_authority($1)", &[&site])
        .await
        .unwrap();
    use rsim_inventory::security::{InstallationId, InstanceId, State, primary::decode_primary};
    assert_eq!(
        decode_primary(
            &row,
            InstallationId([1; 16]),
            InstanceId([2; 16]),
            rsim_inventory::schema_version()
        )
        .unwrap()
        .state,
        State::Empty
    );
    assert!(
        api.query("SELECT * FROM verify_authority($1)", &[&&[2u8; 16][..]])
            .await
            .unwrap()
            .is_empty()
    );
    let reserve = "SELECT reserve_audit($1,$2,$2,$2,NULL,sha256($2),1,1,'allow',0,1)";
    let op = &[4u8; 16][..];
    let event = &[5u8; 16][..];
    for _ in 0..2 {
        assert_eq!(
            api.query_one(reserve, &[&site, &op])
                .await
                .unwrap()
                .get::<_, i64>(0),
            1
        );
    }
    let full = api.query_one(reserve, &[&site, &event]).await.unwrap_err();
    assert_eq!(full.code().unwrap().code(), "53000");
    api.query_one(
        "SELECT reserve_audit($1,$2,$2,$2,NULL,sha256($2),1,1,'deny',1,0)",
        &[&site, &&[6u8; 16][..]],
    )
    .await
    .unwrap();
    for _ in 0..2 {
        assert_eq!(
            api.query_one(
                "SELECT finish_action($1,$2,$3,'completed',0)",
                &[&site, &op, &event]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
            2
        );
    }
    let batch = "SELECT * FROM next_audit_batch($1,'activity',64)";
    let events = audit.query(batch, &[&site]).await.unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].get::<_, &str>("kind"), "allow");
    assert_eq!(events[1].get::<_, &str>("kind"), "completed");
    let ack = "SELECT acknowledge_audit($1,'activity',$2,$3,sha256($3))";
    let gap = audit
        .query_one(ack, &[&site, &2i64, &event])
        .await
        .unwrap_err();
    assert_eq!(gap.code(), Some(&SqlState::CHECK_VIOLATION));
    for (pos, id) in [(1i64, op), (1, op), (2, event)] {
        audit.query_one(ack, &[&site, &pos, &id]).await.unwrap();
    }
    assert!(audit.query(batch, &[&site]).await.unwrap().is_empty());
    let nonce = &[9u8; 32][..];
    let heartbeat = audit
        .query_one(
            "SELECT * FROM begin_audit_heartbeat($1,'activity',$2)",
            &[&site, &nonce],
        )
        .await
        .unwrap();
    let seq: i64 = heartbeat.get(0);
    let pos: i64 = heartbeat.get(1);
    assert_eq!((seq, pos), (1, 2));
    let confirm = "SELECT acknowledge_audit_heartbeat($1,'activity',$2,$3,$4,sha256($4))";
    audit
        .query_one(confirm, &[&site, &seq, &pos, &nonce])
        .await
        .unwrap();
    let replay = audit
        .query_one(confirm, &[&site, &seq, &pos, &nonce])
        .await
        .unwrap_err();
    assert_eq!(replay.code(), Some(&SqlState::CHECK_VIOLATION));
    let prune = connect_as(&admin, &config, &ca, "rsim_prune").await;
    let reclaim = "SELECT reclaim_audit($1,'activity',0,64)";
    assert_eq!(
        prune
            .query_one(reclaim, &[&site])
            .await
            .unwrap()
            .get::<_, i64>(0),
        2
    );
    assert!(prune.query_one(reclaim, &[&site]).await.is_err());
    assert!(api.query_one(reserve, &[&site, &op]).await.is_err());
    #[cfg(target_os = "linux")]
    super::security_b03_e01::witnessed_revocation(
        &admin,
        config.clone(),
        &ca,
        issue(&admin, "rsim_authority").await,
    )
    .await;
    super::security_b05_e08::delivery(
        connect_as(&admin, &config, &ca, "rsim_api").await,
        connect_as(&admin, &config, &ca, "rsim_audit").await,
        &admin,
    )
    .await;
    super::security_b06_e07::mutation_guard(
        &admin,
        connect_as(&admin, &config, &ca, "rsim_authority").await,
        connect_as(&admin, &config, &ca, "rsim_collector").await,
        connect_as(&admin, &config, &ca, "rsim_api").await,
    )
    .await;
    super::security_b06_e07::backup_grant(
        &admin,
        connect_as(&admin, &config, &ca, "rsim_authority").await,
        connect_as(&admin, &config, &ca, "rsim_backup").await,
    )
    .await;
    super::security_b09_sql::publication(
        &admin,
        connect_as(&admin, &config, &ca, "rsim_authority").await,
        connect_as(&admin, &config, &ca, "rsim_collector").await,
        connect_as(&admin, &config, &ca, "rsim_rotation").await,
        connect_as(&admin, &config, &ca, "rsim_prune").await,
        connect_as(&admin, &config, &ca, "rsim_api").await,
    )
    .await;
    admin
        .batch_execute("GRANT DELETE ON audit_events TO rsim_api")
        .await
        .unwrap();
    assert!(!migrate().success());
    admin
        .batch_execute("REVOKE DELETE ON audit_events FROM rsim_api")
        .await
        .unwrap();
    admin
        .batch_execute("UPDATE schema_migrations SET name = 'unexpected' WHERE version=14")
        .await
        .unwrap();
    assert!(!migrate().success());
    admin
        .batch_execute("UPDATE schema_migrations SET name = 'sites' WHERE version=14")
        .await
        .unwrap();
    assert!(migrate().success());
    println!("E05 denied statements {denied}, E08 activity events 2, E01 installation rows 1");
}
