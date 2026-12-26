//! Simulate the prepared and committed states of an interrupted logout.
use super::{
    security_b03_e01::device,
    security_b09_e01::{key, service},
    tls_client,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_inventory::{
    authority::{Journal, Namespace},
    custody::{Custodian, FileProvider, Inventory, Purpose, Recipient, Status},
    security::{
        AuthorityTuple, ChangeKind, Digest, InstallationId, InstanceId, OperationId, Transition,
        primary::decode_primary,
    },
};
use serde_json::{Value, json};
use std::io::Write;
use std::process::Command;
use tempfile::{NamedTempFile, TempDir};
use tokio_postgres::{Client, Config};

const SITE: InstallationId = InstallationId([1; 16]);
const PRIMARY: InstanceId = InstanceId([2; 16]);

fn mount(dir: &TempDir) -> Value {
    let m = device(dir);
    json!({"path":m.path,"mount_id":m.mount_id,"device":m.device,"inode":m.inode,"owner":m.owner})
}

async fn primary(db: &Client) -> AuthorityTuple {
    decode_primary(
        &db.query("SELECT * FROM installation", &[]).await.unwrap(),
        SITE,
        PRIMARY,
        rsim_inventory::schema_version(),
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "requires a fresh clone of the migrated role fixture"]
async fn one_committed_logout() {
    let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let mut config: Config = url.parse().unwrap();
    assert_eq!(config.get_user(), Some("rsim"));
    assert_eq!(config.get_dbname(), Some("rsim_test"));
    let ca = std::fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
    let mut source = NamedTempFile::new().unwrap();
    source.write_all(ca.as_bytes()).unwrap();
    config.dbname("postgres");
    let setup = tls_client(config.clone(), &ca).await;
    let database = format!("rsim_identity_repair_{}", std::process::id());
    setup
        .batch_execute(&format!(
            "CREATE DATABASE {database} TEMPLATE rsim_verification"
        ))
        .await
        .unwrap();
    setup
        .batch_execute(&format!(
            "REVOKE ALL ON DATABASE {database} FROM PUBLIC;
        GRANT CONNECT ON DATABASE {database} TO rsim_authority"
        ))
        .await
        .unwrap();
    config.dbname(&database);
    let admin = tls_client(config.clone(), &ca).await;
    let (_db, login) = service(&admin, config, &ca, "rsim_authority").await;
    admin.batch_execute("BEGIN;
        INSERT INTO installation VALUES (decode(repeat('01',16),'hex'),decode(repeat('02',16),'hex'),
           decode(repeat('03',16),'hex'),1,1,'empty',true,0,sha256('auth'::bytea),0,
           sha256('descriptor'::bytea),0,0,(SELECT max(version) FROM schema_migrations),1);
        INSERT INTO registry_versions SELECT installation_id,0,sha256('registry'::bytea),
            'registry'::bytea FROM installation;
        INSERT INTO publications SELECT installation_id,0,NULL,publication_digest,'descriptor'::bytea,
            0,sha256('index'::bytea),NULL,NULL,0,writer_epoch,false FROM installation;
        COMMIT;").await.unwrap();
    let predecessor = primary(&admin).await;
    let mut successor = predecessor;
    successor.authorization.revision += 1;
    successor.authorization.digest = Digest([19; 32]);
    let change = Transition {
        operation: OperationId([18; 16]),
        kind: ChangeKind::Denial,
        predecessor,
        successor,
        change: Digest([20; 32]),
    };

    let keys = tempfile::tempdir().unwrap();
    let log = tempfile::tempdir().unwrap();
    let root = key(Purpose::AuthoritySignature, 10, PRIMARY);
    let signer = Ed25519KeyPair::generate().unwrap();
    let archive = Custodian {
        id: InstanceId([55; 16]),
        verification_key: signer.public_key().as_ref().try_into().unwrap(),
    };
    let recipient =
        Recipient::new(key(Purpose::Recovery, 88, InstanceId([56; 16])), [29; 32]).unwrap();
    let pin = device(&keys)
        .provision(root, recipient, archive, |record| {
            Ok(signer
                .sign(&record.receipt_message())
                .as_ref()
                .try_into()
                .unwrap())
        })
        .unwrap();
    let provider = || {
        let mut inventory = Inventory::new(SITE);
        inventory.register(pin, Status::Active).unwrap();
        FileProvider::open(device(&keys), inventory).unwrap()
    };
    let mut journal =
        Journal::create(device(&log), provider(), root, Namespace::Live, predecessor).unwrap();
    journal.prepare(change).unwrap();
    let prepared = journal.checkpoint();
    drop(journal);

    let host = url
        .strip_prefix("postgres://rsim@")
        .unwrap()
        .strip_suffix("/rsim_test")
        .unwrap();
    let endpoint = format!("postgres://rsim_authority@{host}/{database}?sslmode=require");
    let mut file = NamedTempFile::new().unwrap();
    let unused = log.path().join("no-listener");
    let settings = json!({"journal":mount(&log),"keys":mount(&keys),"site":SITE.0,"instance":PRIMARY.0,
        "key":root.id,"version":root.version,"fingerprint":pin.fingerprint.0,"coordinator":vec![31u8;32],
        "supervisor":vec![32u8;32],"services":{"database":endpoint,"ca":source.path(),
            "bindings":[{"socket":unused,"uid":1001,"channel":"identity",
                "principal":{"service":"rsim_api","instance":vec![4u8;16],"boot":vec![5u8;16]}}]}});
    file.write_all(&serde_json::to_vec(&settings).unwrap())
        .unwrap();
    let run = || {
        let output = Command::new(env!("CARGO_BIN_EXE_rsim-authority"))
            .args(["reconcile-identity", "--config"])
            .arg(file.path())
            .env("RSIM_INVENTORY_PASSWORD_FILE", login.path())
            .output()
            .unwrap();
        assert!(!unused.exists() && output.stdout.is_empty());
        output.status.success()
    };
    let reopen = || Journal::open(device(&log), provider(), root, Namespace::Live).unwrap();
    assert!(!run());
    assert!(reopen().checkpoint() == prepared);
    admin.batch_execute("BEGIN;
        CREATE TEMP TABLE old AS SELECT i AS previous FROM installation i;
        UPDATE installation SET authorization_revision=1,authorization_digest=decode(repeat('13',32),'hex');
        INSERT INTO authority_history SELECT i.installation_id,decode(repeat('12',16),'hex'),old.previous,i,
          'denial',i.writer_id,sha256(i.writer_id),decode(repeat('14',32),'hex'),'allow','committed',now()
          FROM installation i,old;
        COMMIT;").await.unwrap();
    assert!(primary(&admin).await == successor);
    assert!(run());
    let finished = reopen();
    assert!(finished.head() == successor && finished.pending().is_none());
    let final_position = finished.checkpoint();
    assert_eq!(final_position.revision, prepared.revision + 1);
    drop(finished);
    assert!(!run());
    assert!(reopen().checkpoint() == final_position && primary(&admin).await == successor);
}
