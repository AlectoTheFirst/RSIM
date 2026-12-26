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
    installation::{self, Source},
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
    check_repair(Cut::AfterCommit).await;
}

#[tokio::test]
#[ignore = "requires a fresh clone of the migrated role fixture"]
async fn one_prepared_logout() {
    check_repair(Cut::BeforeCommit).await;
}

#[tokio::test]
#[ignore = "requires a fresh clone of the migrated role fixture"]
async fn sign_out_timings_distinguish_a_blocked_withdrawal() {
    check_repair(Cut::Timed).await;
}

enum Cut {
    BeforeCommit,
    AfterCommit,
    Timed,
}

async fn check_repair(cut: Cut) {
    let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let mut config: Config = url.parse().unwrap();
    assert_eq!(config.get_user(), Some("rsim"));
    assert_eq!(config.get_dbname(), Some("rsim_test"));
    let ca = std::fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
    let mut source = NamedTempFile::new().unwrap();
    source.write_all(ca.as_bytes()).unwrap();
    config.dbname("postgres");
    let setup = tls_client(config.clone(), &ca).await;
    let suffix = match cut {
        Cut::BeforeCommit => "prepared",
        Cut::AfterCommit => "committed",
        Cut::Timed => "timed",
    };
    let database = format!("rsim_identity_{suffix}_{}", std::process::id());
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
    let mut admin = tls_client(config.clone(), &ca).await;
    let (db, login) = service(&admin, config, &ca, "rsim_authority").await;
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
    if matches!(cut, Cut::BeforeCommit | Cut::Timed) {
        let target = rsim_inventory::new_secret("").unwrap();
        let other = rsim_inventory::new_secret("").unwrap();
        admin.batch_execute(
            "INSERT INTO audit_cursors (installation_id,stream,capacity,last_confirmed)
                SELECT installation_id,s,100,clock_timestamp() FROM installation,
                    unnest(ARRAY['activity','denial']) s;
             INSERT INTO installation_policy(installation_id,owner_key)
                SELECT installation_id,sha256('owner'::bytea) FROM installation;
             INSERT INTO users (name,password_hash,tier_id)
                SELECT 'reader','$argon2id$fixture',id FROM access_tiers WHERE name='admin';
             INSERT INTO identity_versions(installation_id,subject_id,user_id,revision,enabled)
                SELECT installation_id,writer_id,id,1,true FROM installation,users WHERE name='reader';",
        ).await.unwrap();
        let insert = async |verifier: &[u8]| {
            admin.execute(
                "INSERT INTO access_verifiers(installation_id,subject_id,revision,verifier,kind,
                    issued_at,expires_at,last_used_at,issued_scopes)
                 SELECT installation_id,subject_id,revision,$1,'session',now(),now()+interval '1 day',
                    now(),'{}' FROM identity_versions",
                &[&verifier],
            ).await.unwrap();
        };
        insert(&target.1).await;
        insert(&other.1).await;
        let source = Source::peer("192.0.2.1".parse().unwrap());
        let mut timing = installation::LogoutTiming::default();
        let predecessor = if matches!(cut, Cut::Timed) {
            for _ in 0..16 {
                let (credential, verifier) = rsim_inventory::new_secret("").unwrap();
                insert(&verifier).await;
                let start = std::time::Instant::now();
                let result = installation::logout_measured(
                    &db,
                    &mut journal,
                    source,
                    &credential,
                    &mut timing,
                )
                .await;
                let elapsed = start.elapsed();
                result.unwrap();
                println!(
                    "sign-out total_us={} authorize_us={} audit_us={} prepare_us={} apply_us={} commit_us={} reconcile_us={}",
                    elapsed.as_micros(),
                    timing.authorize.unwrap().as_micros(),
                    timing.audit.unwrap().as_micros(),
                    timing.prepare.unwrap().as_micros(),
                    timing.apply.unwrap().as_micros(),
                    timing.commit.unwrap().as_micros(),
                    timing.reconcile.unwrap().as_micros()
                );
                assert!(elapsed < std::time::Duration::from_secs(10));
                assert!(journal.pending().is_none());
                assert!(
                    admin
                        .query_opt(
                            "SELECT 1 FROM access_verifiers WHERE verifier=$1",
                            &[&verifier]
                        )
                        .await
                        .unwrap()
                        .is_none()
                );
            }
            journal.head()
        } else {
            predecessor
        };
        // Keep the selected session locked until both the original request
        // and the offline command have hit the transaction's lock deadline.
        let lock = admin.transaction().await.unwrap();
        lock.query_one(
            "SELECT 1 FROM access_verifiers WHERE verifier=$1 FOR UPDATE",
            &[&target.1],
        )
        .await
        .unwrap();
        if matches!(cut, Cut::Timed) {
            let result =
                installation::logout_measured(&db, &mut journal, source, &target.0, &mut timing)
                    .await;
            assert!(result.is_err());
            assert!(timing.audit.is_some() && timing.prepare.is_some());
            println!(
                "blocked sign-out apply_us={}",
                timing.apply.unwrap().as_micros()
            );
            assert!(timing.commit.is_none() && timing.reconcile.is_none());
        } else {
            assert!(
                installation::logout(&db, &mut journal, source, &target.0)
                    .await
                    .is_err()
            );
        }
        let pending = journal.pending().unwrap();
        assert!(pending.kind == ChangeKind::Denial && pending.predecessor == predecessor);
        let prepared = journal.checkpoint();
        drop(journal);
        assert!(!run());
        assert!(reopen().checkpoint() == prepared);
        lock.rollback().await.unwrap();
        assert!(primary(&admin).await == predecessor);
        let operation = &pending.operation.0[..];
        let counts = || async {
            let row = admin.query_one(
                "SELECT (SELECT count(*) FROM access_verifiers WHERE verifier=$2),
                        (SELECT count(*) FROM access_verifiers WHERE verifier=$3),
                        (SELECT count(*) FROM identity_attempts WHERE attempt_id=$1),
                        (SELECT count(*) FROM authority_history WHERE operation_id=$1),
                        (SELECT count(*) FROM audit_events WHERE operation_id=$1 AND kind='completed'),
                        remaining::bigint FROM audit_reservations WHERE operation_id=$1 AND operation_code=112",
                &[&operation, &target.1, &other.1],
            ).await.unwrap();
            std::array::from_fn::<i64, 6, _>(|i| row.get(i))
        };
        assert_eq!(counts().await, [1, 1, 1, 0, 0, 1]);
        assert!(run());
        assert!(primary(&admin).await == pending.successor);
        let final_position = reopen().checkpoint();
        assert_eq!(final_position.revision, prepared.revision + 1);
        assert!(reopen().pending().is_none());
        assert_eq!(counts().await, [0, 1, 0, 1, 1, 0]);
        assert!(!run());
        assert_eq!(counts().await, [0, 1, 0, 1, 1, 0]);
        assert!(reopen().checkpoint() == final_position);
        return;
    }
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

    journal.prepare(change).unwrap();
    let prepared = journal.checkpoint();
    drop(journal);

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
