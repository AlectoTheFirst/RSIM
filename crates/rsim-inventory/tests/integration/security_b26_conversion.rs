#![cfg(target_os = "linux")]
use super::{
    security_b03_e01::device,
    security_b09_e01::{key, provision, service},
    tls_client,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_inventory::{
    authority::{Journal, Namespace},
    custody::{KeyMaterial, Purpose as KeyPurpose},
    installation::{self, Source, cutover::*},
    security::{InstallationId, InstanceId, primary::decode_primary},
};
use rsim_store::{
    Hash as Id,
    codec::{self, Descriptor, Generation, Purpose, Registry, Scope, Snapshot, sha256},
};
use tokio_postgres::Config;
const SITE: InstallationId = InstallationId([1; 16]);
const PRIMARY: InstanceId = InstanceId([2; 16]);

fn signature(key: &Ed25519KeyPair) -> impl FnOnce(&[u8]) -> codec::Result<[u8; 64]> + '_ {
    |message| Ok(key.sign(message).as_ref().try_into().unwrap())
}

fn seal_page(id: [u8; 32], scope: Scope, purpose: Purpose, page: &[u8]) -> codec::Reference {
    KeyMaterial::generate().unwrap().with_bytes(|key| {
        Generation::new(SITE.0, id, scope, key)
            .unwrap()
            .seal(purpose, page)
            .unwrap()
            .reference
    })
}

fn approval(
    journal: &Journal,
    owner: &Ed25519KeyPair,
    operation: u8,
    step: Step,
    package: Id,
) -> Order {
    let keys: &[&str] = match step {
        Step::Import => &[
            "writer_fence",
            "rollback",
            "credentials",
            "revocations",
            "database",
            "authority",
            "provider",
            "registry",
            "store",
            "clients",
            "ingress",
            "contract",
            "full_incremental",
            "answers",
            "ownership",
            "trust",
            "freshness",
            "maintenance",
        ],
        Step::Writer => &[
            "authenticated_readers",
            "sole_writer",
            "fence",
            "api_answers",
            "retired_clients",
            "ingress",
        ],
        Step::Release => &[
            "unchanged",
            "changed",
            "new_backup",
            "cold_restore",
            "audit",
            "current_trust",
        ],
        Step::Hold => &["fence", "loss_review", "rollback_disposition"],
    };
    let head = journal.head();
    Order {
        version: 1,
        site: SITE.0,
        primary: PRIMARY.0,
        writer: head.writer.0,
        operation: [operation; 16],
        epoch: 1,
        writer_epoch: 1,
        authorization: Id(head.authorization.digest.0),
        publication: Id(head.publication.digest.0),
        package,
        owner: Id(owner.public_key().as_ref().try_into().unwrap()),
        step,
        checks: keys
            .iter()
            .map(|name| (name.to_string(), Id(sha256(name.as_bytes()))))
            .collect(),
        issued: now().unwrap(),
        expires: now().unwrap() + 60,
    }
}

#[tokio::test]
#[ignore = "uses the isolated PostgreSQL 17 runtime fixture"]
async fn conversion_is_owner_bound_and_orders_writer_after_readers() {
    let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let mut cfg: Config = url.parse().unwrap();
    assert_eq!(cfg.get_dbname(), Some("rsim_test"));
    let ca = std::fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
    cfg.dbname("postgres");
    let setup = tls_client(cfg.clone(), &ca).await;
    let database = format!("rsim_conversion_{}", std::process::id());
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
    let (db, _f) = service(&admin, cfg, &ca, "rsim_authority").await;
    let owner = Ed25519KeyPair::generate().unwrap();
    let secret = rsim_inventory::new_secret("").unwrap().0;
    let proof = sha256(
        &[
            b"rsim.identity.credential.v2\0".as_slice(),
            &SITE.0,
            secret.as_bytes(),
        ]
        .concat(),
    );
    let publisher = Ed25519KeyPair::generate().unwrap();
    let registrar = Ed25519KeyPair::generate().unwrap();
    let registry = Registry {
        installation: SITE.0,
        revision: 1,
        root: seal_page(
            [14; 32],
            Scope::RegistryBootstrap,
            Purpose::RegistryPage,
            b"synthetic registry",
        ),
    };
    let registration = registry.sign(signature(&registrar)).unwrap();
    admin.batch_execute("BEGIN;
        INSERT INTO installation VALUES (decode(repeat('01',16),'hex'),decode(repeat('02',16),'hex'),
           decode(repeat('03',16),'hex'),1,1,'enrolling',false,0,sha256('auth'::bytea),0,
           sha256('descriptor'::bytea),1,0,(SELECT max(version) FROM schema_migrations),1);
        INSERT INTO registry_versions SELECT installation_id,1,sha256('registry'::bytea),
            'registry'::bytea FROM installation;
        INSERT INTO publications SELECT installation_id,0,NULL,publication_digest,'descriptor'::bytea,
1,sha256('index'::bytea),NULL,NULL,0,writer_epoch,false FROM installation;
        INSERT INTO audit_cursors (installation_id,stream,capacity,last_confirmed)
          SELECT installation_id,s,100,clock_timestamp() FROM installation,unnest(ARRAY['activity','denial']) s;
        COMMIT;").await.unwrap();
    admin.execute("INSERT INTO installation_policy(installation_id,owner_key) SELECT installation_id,$1 FROM installation",
        &[&owner.public_key().as_ref()]).await.unwrap();
    admin.execute("INSERT INTO enrollment SELECT installation_id,$1,now(),now()+interval '15 minutes' FROM installation",
        &[&&proof[..]]).await.unwrap();
    admin
        .execute(
            "UPDATE registry_versions SET digest=sha256($1),signed_reference=$1",
            &[&registration],
        )
        .await
        .unwrap();
    let head = decode_primary(
        &admin
            .query("SELECT * FROM installation", &[])
            .await
            .unwrap(),
        SITE,
        PRIMARY,
        rsim_inventory::schema_version(),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let log = tempfile::tempdir().unwrap();
    let witness = key(KeyPurpose::AuthoritySignature, 10, PRIMARY);
    let load = provision(&dir, &[witness]);
    let mut journal =
        Journal::create(device(&log), load(), witness, Namespace::Live, head).unwrap();
    let source = Source::peer("192.0.2.1".parse().unwrap());
    let password = rsim_inventory::new_secret("").unwrap().0;
    installation::enroll(&db, &mut journal, source, &secret, "admin", &password)
        .await
        .unwrap();
    let index = seal_page(
        [31; 32],
        Scope::IndexBootstrap,
        Purpose::IndexPage,
        b"synthetic history",
    );
    let signed = Descriptor {
        installation: SITE.0,
        recovery_epoch: 1,
        writer_epoch: 1,
        counter: 1,
        parent: Some(journal.head().publication.digest.0),
        snapshot: Some(Snapshot {
            cycle: 91,
            time_ms: 1012000,
            inventory_version: 4,
            checkpoint: true,
        }),
        inventory_version: 4,
        registry_revision: 1,
        registry_digest: sha256(&registration),
        index,
    }
    .sign(signature(&publisher))
    .unwrap();
    let subject: Vec<u8> = admin
        .query_one("SELECT subject_id FROM identity_versions", &[])
        .await
        .unwrap()
        .get(0);
    let actor = identifier(subject.try_into().unwrap());
    let mut package = Package {
        version: 1,
        site: identifier(SITE.0),
        source: Id([34; 32]),
        evidence: Id([35; 32]),
        history: Id([36; 32]),
        baseline: Id(journal.head().publication.digest.0),
        graph: Id(sha256(&signed)),
        descriptor: encode(&signed),
        registry: encode(&registration),
        publication_key: Id(publisher.public_key().as_ref().try_into().unwrap()),
        registry_key: Id(registrar.public_key().as_ref().try_into().unwrap()),
        index: Id(index.digest),
        cycle: 91,
        time_ms: 1012000,
        checkpoint: true,
        snapshot_inventory: 4,
        inventory_version: 4,
        inventory: encode(&[12; 64]),
        objects: vec![Item {
            subject: identifier([99; 16]),
            identity_revision: 1,
            object: identifier([31; 16]),
            name: Id([33; 32]),
            kind: "suite".into(),
            sealed: encode(&[18; 80]),
            expires: None,
        }],
        dependencies: vec![],
        requires_collection: false,
    };
    let unknown = serde_json::to_vec(&package).unwrap();
    let order = approval(&journal, &owner, 40, Step::Import, Id(sha256(&unknown)));
    let sig = owner.sign(&order.message().unwrap());
    assert!(
        apply(&db, &mut journal, &order, sig.as_ref(), &unknown)
            .await
            .is_err()
    );
    assert!(journal.pending().is_none());
    assert_eq!(journal.head().publication.revision, 0);
    package.objects[0].subject = actor;
    let bytes = serde_json::to_vec(&package).unwrap();
    let digest = Id(sha256(&bytes));
    let mut order = approval(&journal, &owner, 41, Step::Import, digest);
    order.issued -= 120;
    order.expires -= 100;
    assert!(
        apply(
            &db,
            &mut journal,
            &order,
            owner.sign(&order.message().unwrap()).as_ref(),
            &bytes
        )
        .await
        .is_err()
    );
    let order = approval(&journal, &owner, 42, Step::Import, digest);
    assert!(
        apply(&db, &mut journal, &order, sig.as_ref(), &bytes)
            .await
            .is_err()
    );
    let valid = owner.sign(&order.message().unwrap());
    apply(&db, &mut journal, &order, valid.as_ref(), &bytes)
        .await
        .unwrap();
    assert!(
        apply(&db, &mut journal, &order, valid.as_ref(), &bytes)
            .await
            .is_err()
    );
    assert_eq!(journal.head().publication.revision, 1);
    let row = admin
        .query_one(
            "SELECT import_phase,first_write IS NULL FROM installation_policy",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "readers");
    assert!(row.get::<_, bool>(1));
    assert!(
        admin
            .execute("UPDATE workspace_objects SET revision=revision+1", &[])
            .await
            .is_err()
    );
    let release = approval(&journal, &owner, 43, Step::Release, digest);
    assert!(
        apply(
            &db,
            &mut journal,
            &release,
            owner.sign(&release.message().unwrap()).as_ref(),
            &[]
        )
        .await
        .is_err()
    );
    assert!(journal.pending().is_none());
    let writer = approval(&journal, &owner, 44, Step::Writer, digest);
    apply(
        &db,
        &mut journal,
        &writer,
        owner.sign(&writer.message().unwrap()).as_ref(),
        &[],
    )
    .await
    .unwrap();
    let release = approval(&journal, &owner, 45, Step::Release, digest);
    assert!(
        apply(
            &db,
            &mut journal,
            &release,
            owner.sign(&release.message().unwrap()).as_ref(),
            &[]
        )
        .await
        .is_err()
    );
    assert!(journal.pending().is_none());
    let hold = approval(&journal, &owner, 46, Step::Hold, digest);
    apply(
        &db,
        &mut journal,
        &hold,
        owner.sign(&hold.message().unwrap()).as_ref(),
        &[],
    )
    .await
    .unwrap();
    let record=admin.query_one("SELECT import_phase,(SELECT count(*) FROM audit_reservations WHERE remaining>0) FROM installation_policy",&[]).await.unwrap();
    assert_eq!(record.get::<_, String>(0), "hold");
    assert_eq!(record.get::<_, i64>(1), 0);
}
