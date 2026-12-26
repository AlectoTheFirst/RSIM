use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_inventory::lease::{Fence, Request, Watchdog, acquire_lease};
use rsim_inventory::security::Fault;
use rsim_inventory::{
    Db,
    authority::{Journal, Namespace},
    custody::{Custodian, FileProvider, Inventory, KeyRef, Mount, Purpose, Recipient, Status},
    security::{InstallationId, InstanceId, OperationId, primary::decode_primary},
    witness::{Revocation, revoke_service, verify_authority},
};
use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
use std::{io::Write, sync::Arc, time::Duration};

pub(super) struct TestWatchdog;
impl Watchdog for TestWatchdog {
    fn arm(&self, _: Fence) -> Result<(), Fault> {
        Ok(())
    }
    fn check(&self, _: Fence) -> Result<(), Fault> {
        Ok(())
    }
    fn fence(&self, _: Fence) {}
}
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use tokio_postgres::{Client, Config};

pub(super) fn device(dir: &tempfile::TempDir) -> Mount {
    let path = dir.path().to_owned();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let meta = path.metadata().unwrap();
    let mount_id = statx(CWD, &path, AtFlags::empty(), StatxFlags::MNT_ID)
        .unwrap()
        .stx_mnt_id;
    Mount {
        path,
        mount_id,
        device: meta.dev(),
        inode: meta.ino(),
        owner: meta.uid(),
    }
}

pub async fn witnessed_revocation(admin: &Client, mut config: Config, ca: &str, password: String) {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(password.as_bytes()).unwrap();
    config.user("rsim_authority");
    let db = Db::with_password_file(config, Some(ca), file.path().canonicalize().unwrap()).unwrap();
    admin
        .batch_execute(
            "
        UPDATE audit_cursors SET capacity=100;
        INSERT INTO users (name, password_hash, tier_id)
            SELECT 'operator-a', '$argon2id$fixture',id FROM access_tiers WHERE name='admin';
        INSERT INTO identity_versions (installation_id,subject_id,user_id,revision,enabled)
            SELECT installation_id,decode(repeat('08',16),'hex'),id,1,true FROM installation,users;
        INSERT INTO key_versions SELECT installation_id,sha256('key'::bytea),1,1,
            decode(repeat('09',16),'hex'),'active',sha256('receipt'::bytea) FROM installation;
        INSERT INTO service_grants SELECT installation_id,'rsim_api',decode(repeat('09',16),'hex'),
            subject_id,decode(repeat('10',16),'hex'),1,sha256('key'::bytea),1,
            clock_timestamp()+interval '10 minutes',false FROM identity_versions;
    ",
        )
        .await
        .unwrap();
    let site = InstallationId([1; 16]);
    let initial = decode_primary(
        &admin
            .query("SELECT * FROM installation", &[])
            .await
            .unwrap(),
        site,
        InstanceId([2; 16]),
        rsim_inventory::schema_version(),
    )
    .unwrap();
    let secrets = tempfile::tempdir().unwrap();
    let log = tempfile::tempdir().unwrap();
    let key = KeyRef {
        installation: site,
        purpose: Purpose::AuthoritySignature,
        recipient: InstanceId([11; 16]),
        id: [12; 32],
        version: 1,
    };
    let archive = Ed25519KeyPair::generate().unwrap();
    let custodian = Custodian {
        id: InstanceId([13; 16]),
        verification_key: archive.public_key().as_ref().try_into().unwrap(),
    };
    let recipient = Recipient::new(
        KeyRef {
            purpose: Purpose::Recovery,
            id: [14; 32],
            ..key
        },
        [15; 32],
    )
    .unwrap();
    let pin = device(&secrets)
        .provision(key, recipient, custodian, |record| {
            Ok(archive
                .sign(&record.receipt_message())
                .as_ref()
                .try_into()
                .unwrap())
        })
        .unwrap();
    let provider = || {
        let mut inventory = Inventory::new(site);
        inventory.register(pin, Status::Active).unwrap();
        FileProvider::open(device(&secrets), inventory).unwrap()
    };
    let mut journal =
        Journal::create(device(&log), provider(), key, Namespace::Live, initial).unwrap();
    let boot = InstanceId([16; 16]);
    let verified = verify_authority(&db, &journal, key.recipient, boot)
        .await
        .unwrap();
    assert!(verified.tuple() == initial);
    let store_mount = tempfile::tempdir().unwrap();
    let store_key = KeyRef {
        purpose: Purpose::Store,
        recipient: InstanceId([9; 16]),
        id: aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"key")
            .as_ref()
            .try_into()
            .unwrap(),
        ..key
    };
    let store_pin = device(&store_mount)
        .provision(store_key, recipient, custodian, |record| {
            Ok(archive
                .sign(&record.receipt_message())
                .as_ref()
                .try_into()
                .unwrap())
        })
        .unwrap();
    let mut keys = Inventory::new(site);
    keys.register(store_pin, Status::Active).unwrap();
    let store = Arc::new(FileProvider::open(device(&store_mount), keys).unwrap());
    let access = || Request {
        service: "rsim_api",
        instance: store_key.recipient,
        boot,
        key: store_key,
        max_age: Duration::from_secs(60),
    };
    let lease = acquire_lease(
        &db,
        &journal,
        store.clone(),
        Arc::new(TestWatchdog),
        access(),
    )
    .await
    .unwrap();
    lease.check().unwrap();
    assert!(lease.tuple() == initial);
    let held = lease.clone();
    let request = Revocation {
        operation: OperationId([17; 16]),
        actor: InstanceId([8; 16]),
        target: InstanceId([9; 16]),
        decision_event: [18; 16],
        outcome_event: [19; 16],
    };
    let change = request.transition(initial).unwrap();
    journal.emergency_deny(change).unwrap();
    assert!(lease.check().is_err());
    tokio::time::timeout(Duration::from_secs(1), held.cancelled())
        .await
        .unwrap();
    assert!(held.check().is_err());
    assert!(
        verify_authority(&db, &journal, key.recipient, boot)
            .await
            .is_err()
    );
    journal.prepare(change).unwrap();
    drop(journal);
    let reopen = || Journal::open(device(&log), provider(), key, Namespace::Live).unwrap();
    let mut journal = reopen();
    assert!(
        verify_authority(&db, &journal, key.recipient, boot)
            .await
            .is_err()
    );
    let receipt = revoke_service(&db, &mut journal, initial, request)
        .await
        .unwrap();
    assert_eq!(receipt.revision, 1);
    drop(journal);
    let mut journal = reopen();
    let position = journal.checkpoint();
    assert!(
        receipt
            == revoke_service(&db, &mut journal, initial, request)
                .await
                .unwrap()
    );
    assert!(position == journal.checkpoint());
    assert!(
        journal
            .verify_authority(initial, key.recipient, boot)
            .is_err()
    );
    let current = verify_authority(&db, &journal, key.recipient, boot)
        .await
        .unwrap()
        .tuple();
    assert!(current == change.successor);
    assert!(current.publication == initial.publication);
    assert!(
        acquire_lease(&db, &journal, store, Arc::new(TestWatchdog), access())
            .await
            .is_err()
    );
    println!(
        "E07 held lease invalidated before database write, reissue denied after restart with key mounted"
    );
    let row = admin
        .query_one(
            "SELECT revoked, (SELECT count(*) FROM authority_history) FROM service_grants",
            &[],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0));
    assert_eq!(row.get::<_, i64>(1), 1);
    println!(
        "E01 journal restart, authorization revision 1, publication 0, committed revocations 1"
    );
}
