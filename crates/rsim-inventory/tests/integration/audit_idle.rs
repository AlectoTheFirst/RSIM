//! Force a real append between the idle challenge and its signed confirmation.
use super::{security_b02_e05::issue, tls_client};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_inventory::{
    audit::{self, ActorId, Decision, Delivery, Receiver, Record, Request, Stream},
    security::{Digest, InstallationId, OperationId},
};
use tokio_postgres::{Client, Config};

const SITE: InstallationId = InstallationId([1; 16]);

struct AppendDuringHeartbeat {
    signer: Ed25519KeyPair,
    api: Option<Client>,
}

impl Receiver for AppendDuringHeartbeat {
    async fn submit(&mut self, record: &Record) -> audit::Result<[u8; 64]> {
        if let Some(mut api) = self.api.take() {
            assert!(record.encoded().starts_with(&[0x87, 0x18, 32, 2]));
            let decision = Request::new(Decision {
                operation: OperationId([17; 16]),
                actor: ActorId([18; 16]),
                delegation: None,
                resource: Digest([19; 32]),
                action: 1,
                permission: 2,
                reason: 7,
                outcomes: 0,
                key: None,
            })?;
            audit::reserve_audit(&mut api, SITE, &decision).await?;
        }
        Ok(self
            .signer
            .sign(&record.receipt_message())
            .as_ref()
            .try_into()
            .unwrap())
    }
}

async fn connect(admin: &Client, config: Config, ca: &str, role: &str) -> Client {
    let (mut conf, tls) = rsim_inventory::verified_connection(config, Some(ca)).unwrap();
    conf.user(role).password(issue(admin, role).await);
    let (db, connection) = conf.connect(tls).await.unwrap();
    tokio::spawn(connection);
    let identity = db
        .query_one("SELECT session_user::text", &[])
        .await
        .unwrap();
    assert_eq!(identity.get::<_, String>(0), role);
    db
}

#[tokio::test]
#[ignore = "requires a fresh clone of the migrated role fixture"]
async fn event_supersedes_idle_heartbeat() {
    let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let mut config: Config = url.parse().unwrap();
    assert_eq!(config.get_dbname(), Some("rsim_test"));
    assert_eq!(config.get_user(), Some("rsim"));
    let ca = std::fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
    config.dbname("postgres");
    let setup = tls_client(config.clone(), &ca).await;
    let database = format!("rsim_audit_idle_{}", std::process::id());
    setup
        .batch_execute(&format!(
            "CREATE DATABASE {database} TEMPLATE rsim_verification"
        ))
        .await
        .unwrap();
    setup
        .batch_execute(&format!(
            "REVOKE ALL ON DATABASE {database} FROM PUBLIC;
        GRANT CONNECT ON DATABASE {database} TO rsim_api,rsim_audit"
        ))
        .await
        .unwrap();
    config.dbname(&database);
    let admin = tls_client(config.clone(), &ca).await;
    admin.batch_execute("
        BEGIN;
        INSERT INTO installation VALUES (decode(repeat('01',16),'hex'),decode(repeat('02',16),'hex'),
           decode(repeat('03',16),'hex'),1,1,'empty',true,0,sha256('auth'::bytea),0,
           sha256('descriptor'::bytea),0,0,(SELECT max(version) FROM schema_migrations),1);
        INSERT INTO registry_versions SELECT installation_id,0,sha256('registry'::bytea),
            'registry'::bytea FROM installation;
        INSERT INTO publications SELECT installation_id,0,NULL,publication_digest,'descriptor'::bytea,
            0,sha256('index'::bytea),NULL,NULL,0,writer_epoch,false FROM installation;
        INSERT INTO audit_cursors (installation_id,stream,capacity,last_confirmed)
           SELECT installation_id,s,128,clock_timestamp() FROM installation
           CROSS JOIN unnest(ARRAY['activity','denial']) AS s;
        COMMIT;").await.unwrap();
    let api = connect(&admin, config.clone(), &ca, "rsim_api").await;
    let mut reader = connect(&admin, config, &ca, "rsim_audit").await;
    let signer = Ed25519KeyPair::generate().unwrap();
    let key = signer.public_key().as_ref().try_into().unwrap();
    let mut worker = Delivery::new(
        SITE,
        key,
        AppendDuringHeartbeat {
            signer,
            api: Some(api),
        },
    );
    let lane = Stream::Denial;
    let before = audit::progress(&reader, SITE, lane).await.unwrap();
    assert_eq!((before.tail, before.acknowledged), (0, 0));
    assert_eq!(
        worker.deliver(&mut reader, lane, 32).await,
        Err(audit::Error::Stale)
    );
    let interrupted = audit::progress(&reader, SITE, lane).await.unwrap();
    assert_eq!((interrupted.tail, interrupted.acknowledged), (1, 0));
    assert_eq!(interrupted.last_confirmed_us, before.last_confirmed_us);
    assert_eq!(worker.deliver(&mut reader, lane, 32).await.unwrap(), 1);
    assert_eq!(worker.deliver(&mut reader, lane, 32).await.unwrap(), 0);
    let after = audit::progress(&reader, SITE, lane).await.unwrap();
    assert_eq!((after.tail, after.acknowledged), (1, 1));
    let row = admin
        .query_one("SELECT count(*) FROM audit_receipts", &[])
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 1);
}
