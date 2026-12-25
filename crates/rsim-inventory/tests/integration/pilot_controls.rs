//! A fresh, empty clone of the migrated role fixture with its own authority.
use super::{
    security_b03_e01::device,
    security_b09_e01::{key, provision, service},
    tls_client,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_inventory::{
    audit,
    authority::{Journal, Namespace, initial_record},
    custody::{KeyMaterial, Purpose, Recipient},
    installation::{self, Recovery, Source, approvals::Approvals, link},
    security::{AuthorityTuple, Fault, InstallationId, InstanceId, State, primary::decode_primary},
};
use rsim_store::codec::{cbor::Encoder, sha256};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_postgres::{Client, Config};

fn clock() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn head(db: &Client) -> AuthorityTuple {
    decode_primary(
        &db.query("SELECT * FROM installation", &[]).await.unwrap(),
        InstallationId([1; 16]),
        InstanceId([2; 16]),
        rsim_inventory::schema_version(),
    )
    .unwrap()
}

struct Owner {
    key: Ed25519KeyPair,
    second: Ed25519KeyPair,
    reviewer: Ed25519KeyPair,
    password: String,
    subject: [u8; 16],
}

impl Owner {
    fn request(&self, before: AuthorityTuple, id: u8, action: Value, co: bool) -> Vec<u8> {
        let issued = clock() - 1;
        let payload = serde_json::to_vec(&json!({
            "head":sha256(&initial_record(before)), "account":"local-owner",
            "subject":self.subject,"operation":vec![id;16],"issued":issued,
            "expires":issued+240,"action":action
        }))
        .unwrap();
        self.sign(&payload, co)
    }

    fn sign(&self, payload: &[u8], co: bool) -> Vec<u8> {
        let message = [b"rsim.pilot.approval.v1\0".as_slice(), payload].concat();
        let mut frame = Encoder(Vec::new());
        frame.record(74, 6);
        frame.bytes(payload);
        frame.bytes(self.key.sign(&message).as_ref());
        if co {
            frame.bytes(self.second.sign(&message).as_ref());
        } else {
            frame.bytes(&[]);
        }
        frame.bytes(self.password.as_bytes());
        frame.finish().unwrap()
    }

    fn review(&self, before: AuthorityTuple, id: u8, decision: &str) -> Vec<u8> {
        let issued = clock() - 1;
        let expires = issued + 240;
        let digest = sha256(&initial_record(before));
        let drill = (decision == "restore_verified").then_some([33u8; 16]);
        let evidence = [id; 32];
        let message = sha256(
            &[
                b"rsim.backup.review.v2\0".as_slice(),
                &before.installation.0,
                &[id; 16],
                &digest,
                &1i64.to_be_bytes(),
                &[25; 32],
                &[26; 32],
                &[27; 32],
                &evidence,
                &drill.unwrap_or_default(),
                &issued.to_be_bytes(),
                &expires.to_be_bytes(),
                decision.as_bytes(),
            ]
            .concat(),
        );
        let payload = serde_json::to_vec(&json!({
            "head":digest,"account":"local-owner","subject":self.subject,"operation":vec![id;16],
            "issued":issued,"expires":expires,"action":{"kind":"review","decision":decision,
            "sequence":1,"marker":vec![25;32],"envelope":vec![26;32],"receipt":vec![27;32],
            "evidence":evidence,"drill":drill,"witness":self.reviewer.sign(&message).as_ref()}
        }))
        .unwrap();
        self.sign(&payload, true)
    }
}

const SEED: &str = "
BEGIN;
INSERT INTO installation VALUES (decode(repeat('01',16),'hex'),decode(repeat('02',16),'hex'),
    decode(repeat('03',16),'hex'),1,1,'enrolling',false,0,sha256('auth'::bytea),0,
    sha256('descriptor'::bytea),0,0,(SELECT max(version) FROM schema_migrations),1);
INSERT INTO registry_versions SELECT installation_id,0,sha256('registry'::bytea),
    'registry'::bytea FROM installation;
INSERT INTO publications SELECT installation_id,0,NULL,publication_digest,'descriptor'::bytea,
    0,sha256('index'::bytea),NULL,NULL,0,writer_epoch,false FROM installation;
INSERT INTO audit_cursors (installation_id,stream,capacity,last_confirmed)
    SELECT installation_id,s,128,clock_timestamp() FROM installation
    CROSS JOIN unnest(ARRAY['activity','denial']) AS s;
COMMIT;";

const COPY: &str = "
INSERT INTO graph_pins SELECT installation_id,publication_digest,writer_id,decode(repeat('17',16),'hex'),
    'backup','rsim_backup',now() FROM installation;
INSERT INTO recovery_markers SELECT installation_id,1,decode(repeat('18',16),'hex'),publication_digest,0,0,
    0,authorization_revision,authorization_digest,0,sha256('policy'::bytea),0,0,now() FROM installation;
INSERT INTO backup_sets SELECT installation_id,1,'copied',decode(repeat('1a',32),'hex'),
    decode(repeat('1b',32),'hex'),NULL FROM installation;
INSERT INTO backup_exports SELECT installation_id,1,pin_id,holder_id,pg_backend_pid(),
    decode(repeat('19',32),'hex') FROM graph_pins;";

#[tokio::test]
#[ignore = "requires the isolated role fixture before authenticated restore"]
async fn owner_approvals_and_replacement() {
    let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let mut config: Config = url.parse().unwrap();
    assert_eq!(config.get_dbname(), Some("rsim_test"));
    assert_eq!(config.get_user(), Some("rsim"));
    let ca = std::fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
    // The role fixture leaves a blank, migrated schema for authenticated restore.
    // Take a separate copy before the verifier uses it.
    config.dbname("postgres");
    let setup = tls_client(config.clone(), &ca).await;
    setup
        .batch_execute("CREATE DATABASE rsim_pilot_controls TEMPLATE rsim_verification")
        .await
        .unwrap();
    setup
        .batch_execute(
            "REVOKE ALL ON DATABASE rsim_pilot_controls FROM PUBLIC;
        GRANT CONNECT ON DATABASE rsim_pilot_controls TO rsim_authority",
        )
        .await
        .unwrap();
    config.dbname("rsim_pilot_controls");
    let admin = tls_client(config.clone(), &ca).await;
    admin.batch_execute(SEED).await.unwrap();
    let (db, _credential) = service(&admin, config, &ca, "rsim_authority").await;
    let mut owner = Owner {
        key: Ed25519KeyPair::generate().unwrap(),
        second: Ed25519KeyPair::generate().unwrap(),
        reviewer: Ed25519KeyPair::generate().unwrap(),
        password: rsim_inventory::new_secret("").unwrap().0,
        subject: [0; 16],
    };
    let public: [u8; 32] = owner.key.public_key().as_ref().try_into().unwrap();
    let setup = rsim_inventory::new_secret("").unwrap().0;
    let proof = sha256(
        &[
            b"rsim.identity.credential.v2\0".as_slice(),
            &[1; 16],
            setup.as_bytes(),
        ]
        .concat(),
    );
    admin
        .execute(
            "INSERT INTO installation_policy SELECT installation_id,$1 FROM installation",
            &[&&public[..]],
        )
        .await
        .unwrap();
    admin.execute("INSERT INTO enrollment SELECT installation_id,$1,now(),now()+interval '10 minutes' FROM installation",&[&&proof[..]]).await.unwrap();
    let private = tempfile::tempdir().unwrap();
    let log = tempfile::tempdir().unwrap();
    let witness = key(Purpose::AuthoritySignature, 10, InstanceId([2; 16]));
    let audit_key = key(Purpose::Audit, 11, InstanceId([21; 16]));
    let provider = provision(&private, &[witness, audit_key]);
    let mut journal = Journal::create(
        device(&log),
        provider(),
        witness,
        Namespace::Live,
        head(&admin).await,
    )
    .unwrap();
    let peer = Source::peer("192.0.2.1".parse().unwrap());
    owner.subject = installation::enroll(
        &db,
        &mut journal,
        peer,
        &setup,
        "local-owner",
        &owner.password,
    )
    .await
    .unwrap();
    let archive = Ed25519KeyPair::generate().unwrap();
    let recovery_key = key(Purpose::Recovery, 88, InstanceId([56; 16]));
    let recipient = Recipient::new(recovery_key, [29; 32]).unwrap();
    let configured: Approvals = serde_json::from_value(json!({
        "owner": public, "approver": vec![8;16],
        "second": owner.second.public_key().as_ref(),
        "reviewer": owner.reviewer.public_key().as_ref(),
        "custody": {
            "recipient": recovery_key.recipient.0, "key": recovery_key.id,
            "version": recovery_key.version, "public": recipient.public_key(),
            "archive": archive.public_key().as_ref()
        }
    }))
    .unwrap();
    assert_eq!(
        configured.apply(&db, &mut journal, &[]).await,
        Err(Fault::Forbidden)
    );
    let second = json!({"kind":"approver","name":"signer","approver":vec![8;16]});
    let missing = owner.request(journal.head(), 12, second.clone(), false);
    assert_eq!(
        configured.apply(&db, &mut journal, &missing).await,
        Err(Fault::Forbidden)
    );
    let signed = owner.request(journal.head(), 12, second, true);
    configured.apply(&db, &mut journal, &signed).await.unwrap();
    assert_eq!(
        configured.apply(&db, &mut journal, &signed).await,
        Err(Fault::Forbidden)
    );
    assert!(matches!(
        installation::sign_in(&db, &mut journal, peer, "signer", &owner.password).await,
        Err(Fault::MissingIdentity)
    ));

    let root = key(Purpose::Store, 6, InstanceId([3; 16]));
    let record = recipient
        .escrow(root, &KeyMaterial::generate().unwrap())
        .unwrap();
    let receipt = archive.sign(&record.receipt_message());
    let registration = json!({
        "kind":"register", "instance": root.recipient.0, "key": root.id, "version": root.version,
        "purpose":1, "escrow":sha256(receipt.as_ref()), "fingerprint":record.pin.fingerprint.0,
        "ciphertext":record.ciphertext, "receipt":receipt.as_ref()
    });
    let mut altered = registration.clone();
    altered["ciphertext"] = json!([1]);
    let invalid = owner.request(journal.head(), 47, altered, true);
    assert_eq!(
        configured.apply(&db, &mut journal, &invalid).await,
        Err(Fault::Forbidden)
    );
    let register = owner.request(journal.head(), 48, registration, true);
    configured
        .apply(&db, &mut journal, &register)
        .await
        .unwrap();
    let grant = owner.request(
        journal.head(),
        13,
        json!({"kind":"grant","service":"rsim_collector",
        "instance":vec![3;16],"purpose":1,"key":vec![6;32],"version":1}),
        false,
    );
    configured.apply(&db, &mut journal, &grant).await.unwrap();
    let transfer = owner.request(
        journal.head(),
        14,
        json!({"kind":"transfer","approver":vec![8;16],
        "transfer":vec![15;16],"decision":vec![16;16],"outcome":vec![17;16],"target":vec![18;32]}),
        true,
    );
    configured
        .apply(&db, &mut journal, &transfer)
        .await
        .unwrap();
    let trust = owner.request(
        journal.head(),
        19,
        json!({"kind":"trust","approver":vec![8;16],
        "job":vec![20;16],"target":vec![21;32],"idempotency":vec![22;32]}),
        true,
    );
    configured.apply(&db, &mut journal, &trust).await.unwrap();
    admin.batch_execute(COPY).await.unwrap();
    let skipped = owner.review(journal.head(), 28, "restore_verified");
    assert_eq!(
        configured.apply(&db, &mut journal, &skipped).await,
        Err(Fault::Forbidden)
    );
    for (id, decision) in [(29, "integrity_checked"), (30, "restore_verified")] {
        let request = owner.review(journal.head(), id, decision);
        configured.apply(&db, &mut journal, &request).await.unwrap();
    }
    let status = admin
        .query_one(
            "SELECT state,(SELECT count(*) FROM graph_pins),
        (SELECT count(*) FROM service_grants WHERE NOT revoked),
        (SELECT count(*) FROM authority_approvals),(SELECT count(*) FROM backup_reviews)
        FROM backup_sets",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(status.get::<_, String>(0), "restore_verified");
    for (i, total) in [(1, 1i64), (2, 1), (3, 2), (4, 2)] {
        assert_eq!(status.get::<_, i64>(i), total);
    }
    assert!(journal.head() == head(&admin).await);
    drop(journal);

    // Stage a synthetic imported primary with local access disabled.
    admin.batch_execute("BEGIN;
        UPDATE auth_settings SET local_enabled=false WHERE id=1;
        DELETE FROM collection_approvals;
        UPDATE installation SET recovery_epoch=2,writer_epoch=2,lifecycle='recovery';
        UPDATE publications SET writer_epoch=2;
        INSERT INTO restore_targets SELECT true,installation_id,decode(repeat('2a',16),'hex'),
        primary_id,writer_id,recovery_epoch,writer_epoch,1,sha256('marker'::bytea),sha256('dump'::bytea),
        sha256('parent'::bytea),publication_digest,1,sha256('registry'::bytea),sha256('index'::bytea),
        owner_key,now()+interval '15 minutes',now() FROM installation JOIN installation_policy USING (installation_id);
        COMMIT;").await.unwrap();
    let isolation = [40; 16];
    let operation = [42; 16];
    let independent = tempfile::tempdir().unwrap();
    let audit_dir = tempfile::tempdir().unwrap();
    let mut replacement = Journal::create(
        device(&independent),
        provider(),
        witness,
        Namespace::Recovery(isolation),
        head(&admin).await,
    )
    .unwrap();
    let keys = provider();
    let mut trail = audit::Journal::create(
        audit::JournalConfig {
            mount: device(&audit_dir),
            database_device: 0,
            key: audit_key,
            epoch: 2,
            namespace: audit::Namespace::Recovery(isolation),
            capacity: 48,
        },
        &keys,
    )
    .unwrap();
    let mut control = Recovery::new(&db, &mut replacement, &mut trail, public)
        .await
        .unwrap();
    let target = link::target([44; 32]).unwrap();
    let sign = |m: [u8; 32]| owner.key.sign(&m).as_ref().try_into().unwrap();
    let access = control
        .reset(&target, sign(control.approval_message(&target)))
        .await
        .unwrap();
    let permit = control
        .verify(access.verifier.expose(), &target)
        .await
        .unwrap();
    control
        .retire_verifier(&permit, access.verifier.expose(), &target, [45; 32])
        .await
        .unwrap();
    assert!(permit.check(&target).is_err());
    let password = rsim_inventory::new_secret("").unwrap().0;
    control
        .bind(
            peer,
            access.emergency.expose(),
            "local-owner",
            &password,
            true,
            sign(control.binding_message("local-owner", true)),
        )
        .await
        .unwrap();
    control
        .confirm(peer, "local-owner", &password)
        .await
        .unwrap();
    control
        .confirm_emergency_denied(peer, access.emergency.expose(), "local-owner")
        .await
        .unwrap();
    let deadline = clock() as u64 + 240;
    let message = control
        .activation_message(operation, [46; 32], false, deadline)
        .unwrap();
    assert!(matches!(
        control
            .activate(operation, [46; 32], false, deadline, [0; 64])
            .await,
        Err(Fault::Forbidden)
    ));
    let live = control
        .activate(operation, [46; 32], false, deadline, sign(message))
        .await
        .unwrap();
    assert_eq!(live.state, State::Empty);
    assert!(live == head(&admin).await);
    let grants: i64 = admin
        .query_one("SELECT count(*) FROM service_grants WHERE NOT revoked", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(grants, 0);
}
