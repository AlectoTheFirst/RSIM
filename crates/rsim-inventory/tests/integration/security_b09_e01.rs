//! Exercise the real collector and authority logins against a separate, signed estate.
use super::{
    security_b02_e05::issue,
    security_b03_e01::{TestWatchdog, device},
    tls_client,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_inventory::{
    Db,
    authority::{Journal, Namespace},
    custody::{
        Binding, Custodian, FileProvider, Inventory, KeyMaterial, KeyRef, Provider, Purpose,
        Recipient, Status,
    },
    lease::{Request, acquire_lease},
    publication::{
        InitialGraph, Operation, PinKind, Publication, Selector, commit_publication,
        pin_publication, reconcile_publication,
    },
    security::{InstallationId, InstanceId, OperationId, State, primary::decode_primary},
    witness::verify_authority,
};
use rsim_store::{
    codec::{Descriptor, Generation, RegistryPage, Scope, Snapshot, WrappedGeneration},
    immutable::{self, Access, Store, Trust},
};
use std::{io::Write, sync::Arc, time::Duration};
use tempfile::{NamedTempFile, TempDir};
use tokio_postgres::{Client, Config};
use zeroize::Zeroizing;

const SITE: InstallationId = InstallationId([1; 16]);
const WRITER: InstanceId = InstanceId([3; 16]);
const BOOT: InstanceId = InstanceId([4; 16]);
const DATA: [u8; 32] = [5; 32];
const INDEX: [u8; 32] = [6; 32];
const REGISTRY: [u8; 32] = [7; 32];
const BINDING: Binding = Binding {
    object: DATA,
    version: 1,
};

pub(super) fn key(purpose: Purpose, identity: u8, recipient: InstanceId) -> KeyRef {
    KeyRef {
        installation: SITE,
        purpose,
        recipient,
        id: [identity; 32],
        version: 1,
    }
}

pub(super) fn provision<'a>(dir: &'a TempDir, keys: &[KeyRef]) -> impl Fn() -> FileProvider + 'a {
    let signer = Ed25519KeyPair::generate().unwrap();
    let custodian = Custodian {
        id: InstanceId([55; 16]),
        verification_key: signer.public_key().as_ref().try_into().unwrap(),
    };
    let recipient =
        Recipient::new(key(Purpose::Recovery, 88, InstanceId([56; 16])), [29; 32]).unwrap();
    let mut pins = Vec::new();
    for &root in keys {
        let pin = device(dir)
            .provision(root, recipient, custodian, |record| {
                Ok(signer
                    .sign(&record.receipt_message())
                    .as_ref()
                    .try_into()
                    .unwrap())
            })
            .unwrap();
        pins.push(pin);
    }
    move || {
        let mut inventory = Inventory::new(SITE);
        for &pin in &pins {
            inventory.register(pin, Status::Active).unwrap();
        }
        FileProvider::open(device(dir), inventory).unwrap()
    }
}

struct Roots {
    provider: Arc<FileProvider>,
    store_key: KeyRef,
    keys: [Zeroizing<[u8; 32]>; 3],
}

impl Access for Roots {
    fn check(&self) -> immutable::Result<()> {
        self.provider
            .validate(self.store_key)
            .map_err(|_| immutable::Error::Authority)
    }

    fn generation(&self, scope: Scope, id: [u8; 32]) -> immutable::Result<Generation<'_>> {
        self.check()?;
        let root = match (scope, id) {
            (Scope::Generation, DATA) => &self.keys[0],
            (Scope::IndexBootstrap, INDEX) => &self.keys[1],
            (Scope::RegistryBootstrap, REGISTRY) => &self.keys[2],
            _ => return Err(immutable::Error::Authority),
        };
        Ok(Generation::new(SITE.0, id, scope, root)?)
    }

    fn validate(&self, entry: &WrappedGeneration) -> immutable::Result<()> {
        self.check()?;
        let opened = self
            .provider
            .unwrap(self.store_key, BINDING, &entry.envelope)
            .map_err(|_| immutable::Error::Authority)?;
        if entry.generation != DATA
            || entry.key_id != self.store_key.id
            || entry.key_version != self.store_key.version
            || entry.recipient != WRITER.0
            || !opened.with_bytes(|bytes| bytes == &*self.keys[0])
        {
            return Err(immutable::Error::Integrity);
        }
        Ok(())
    }
}

pub(super) async fn service(
    admin: &Client,
    mut config: Config,
    ca: &str,
    role: &str,
) -> (Db, NamedTempFile) {
    let mut credential = NamedTempFile::new().unwrap();
    credential
        .write_all(issue(admin, role).await.as_bytes())
        .unwrap();
    config.user(role);
    (
        Db::with_password_file(config, Some(ca), credential.path().canonicalize().unwrap())
            .unwrap(),
        credential,
    )
}

async fn empty_database(mut config: Config, ca: &str) -> (Client, Config) {
    // All connections to the freshly migrated template have closed.
    config.dbname("postgres");
    let setup = tls_client(config.clone(), ca).await;
    setup
        .batch_execute("CREATE DATABASE rsim_graph TEMPLATE rsim_test")
        .await
        .unwrap();
    setup
        .batch_execute(
            "REVOKE ALL ON DATABASE rsim_graph FROM PUBLIC;
        GRANT CONNECT ON DATABASE rsim_graph TO rsim_authority,rsim_collector",
        )
        .await
        .unwrap();
    config.dbname("rsim_graph");
    (tls_client(config.clone(), ca).await, config)
}

pub async fn installation(config: Config, ca: &str) {
    let (admin, config) = empty_database(config, ca).await;
    let (authority, authority_login) = service(&admin, config.clone(), ca, "rsim_authority").await;
    let (writer, _wc) = service(&admin, config.clone(), ca, "rsim_collector").await;
    let store_dir = tempfile::tempdir().unwrap();
    let store = Store::open(&device(&store_dir).path).unwrap();
    let keys = tempfile::tempdir().unwrap();
    let reg_keys = tempfile::tempdir().unwrap();
    let authority_keys = tempfile::tempdir().unwrap();
    let log = tempfile::tempdir().unwrap();
    let journal_key = key(Purpose::AuthoritySignature, 10, InstanceId([11; 16]));
    let store_key = key(Purpose::Store, 12, WRITER);
    let publication_signer = key(Purpose::PublicationSignature, 13, WRITER);
    let registry_signer = key(Purpose::RegistrySignature, 14, InstanceId([15; 16]));
    let journal_provider = provision(&authority_keys, &[journal_key]);
    let publisher = Arc::new(provision(&keys, &[store_key, publication_signer])());
    let registrar = provision(&reg_keys, &[registry_signer])();
    let trust = Trust {
        installation: SITE.0,
        publication_key: publisher.verification_key(publication_signer).unwrap(),
        registry_key: registrar.verification_key(registry_signer).unwrap(),
        max_objects: 128,
        max_bytes: 8 * 1024 * 1024,
    };
    let data = KeyMaterial::generate().unwrap();
    let envelope = publisher.wrap(store_key, BINDING, &data).unwrap();
    let material = |key: &KeyMaterial| key.with_bytes(|bytes| Zeroizing::new(*bytes));
    let roots = Roots {
        provider: publisher.clone(),
        store_key,
        keys: [
            material(&data),
            material(&KeyMaterial::generate().unwrap()),
            material(&KeyMaterial::generate().unwrap()),
        ],
    };
    let page = RegistryPage {
        generations: vec![WrappedGeneration {
            generation: DATA,
            key_id: store_key.id,
            key_version: 1,
            recipient: WRITER.0,
            envelope,
        }],
        children: vec![],
    };
    let initial = InitialGraph {
        trust,
        recovery_epoch: 1,
        writer_epoch: 1,
        inventory_version: 0,
        publication_signer,
        registry_signer,
        registry_bootstrap: REGISTRY,
        index_bootstrap: INDEX,
    };
    let empty = initial
        .stage(&store, &roots, &publisher, &registrar, &page)
        .unwrap();
    admin.batch_execute("BEGIN").await.unwrap();
    admin
        .execute(
            "INSERT INTO installation VALUES ($1,$2,$3,1,1,'empty',true,0,
        sha256('auth'::bytea),0,$4,1,0,(SELECT max(version) FROM schema_migrations),1)",
            &[
                &&SITE.0[..],
                &&[2u8; 16][..],
                &&WRITER.0[..],
                &&empty.descriptor().digest()[..],
            ],
        )
        .await
        .unwrap();
    admin
        .execute(
            "INSERT INTO registry_versions VALUES ($1,1,sha256($2),$2)",
            &[&&SITE.0[..], &empty.registry_bytes()],
        )
        .await
        .unwrap();
    admin.execute("INSERT INTO publications VALUES ($1,0,NULL,sha256($2),$2,1,$3,NULL,NULL,0,1,false,NULL)",
        &[&&SITE.0[..],&empty.descriptor_bytes(),&&empty.descriptor().record().index.digest[..]]).await.unwrap();
    admin
        .batch_execute(
            "
      INSERT INTO audit_cursors (installation_id,stream,capacity,last_confirmed)
        SELECT installation_id,s,100,clock_timestamp() FROM installation
        CROSS JOIN unnest(ARRAY['activity','denial']) AS s;
      INSERT INTO users (name, password_hash, tier_id)
        SELECT 'operator-a', '$argon2id$fixture',id FROM access_tiers WHERE name='admin';
      INSERT INTO identity_versions (installation_id,subject_id,user_id,revision,enabled)
        SELECT installation_id,decode(repeat('08',16),'hex'),id,1,true FROM installation,users;
    ",
        )
        .await
        .unwrap();
    for grant in [store_key, publication_signer] {
        let code = grant.purpose as i32;
        admin
            .execute(
                "INSERT INTO key_versions VALUES($1,$2,1,$3,$4,'active',sha256($2))",
                &[&&SITE.0[..], &&grant.id[..], &code, &&WRITER.0[..]],
            )
            .await
            .unwrap();
        admin.execute("INSERT INTO service_grants SELECT installation_id,'rsim_collector',$1,
            subject_id,$2,$3,$4,1,clock_timestamp()+interval '10 minutes',false FROM identity_versions",
            &[&&WRITER.0[..],&&[42u8;16][..],&code,&&grant.id[..]]).await.unwrap();
    }
    admin.batch_execute("COMMIT").await.unwrap();
    let before = decode_primary(
        &admin
            .query("SELECT * FROM installation", &[])
            .await
            .unwrap(),
        SITE,
        InstanceId([2; 16]),
        rsim_inventory::schema_version(),
    )
    .unwrap();
    let mut journal = Journal::create(
        device(&log),
        journal_provider(),
        journal_key,
        Namespace::Live,
        before,
    )
    .unwrap();
    let request = |key| Request {
        service: "rsim_collector",
        instance: WRITER,
        boot: BOOT,
        key,
        max_age: Duration::from_secs(60),
    };
    let lease = acquire_lease(
        &authority,
        &journal,
        publisher.clone(),
        Arc::new(TestWatchdog),
        request(store_key),
    )
    .await
    .unwrap();
    let signer = acquire_lease(
        &authority,
        &journal,
        publisher.clone(),
        Arc::new(TestWatchdog),
        request(publication_signer),
    )
    .await
    .unwrap();
    let mut untrusted = trust;
    untrusted.publication_key = trust.registry_key;
    assert!(
        pin_publication(
            &writer,
            &lease,
            PinKind::Publish,
            Selector::Current,
            untrusted
        )
        .await
        .is_err()
    );
    assert!(lease.check().is_err());
    let lease = acquire_lease(
        &authority,
        &journal,
        publisher.clone(),
        Arc::new(TestWatchdog),
        request(store_key),
    )
    .await
    .unwrap();
    let parent = pin_publication(&writer, &lease, PinKind::Publish, Selector::Current, trust)
        .await
        .unwrap();
    assert!(parent.descriptor().record().snapshot.is_none());
    let snapshot = Snapshot {
        cycle: 0,
        time_ms: 1_000,
        inventory_version: 0,
        checkpoint: true,
    };
    let index = store
        .stage_checkpoint(
            snapshot,
            &roots.generation(Scope::Generation, DATA).unwrap(),
            &roots.generation(Scope::IndexBootstrap, INDEX).unwrap(),
        )
        .unwrap();
    let descriptor = Descriptor {
        counter: 1,
        parent: Some(parent.descriptor().digest()),
        snapshot: Some(snapshot),
        index,
        ..*parent.descriptor().record()
    };
    let signed = descriptor
        .sign(|msg| Ok(publisher.sign(publication_signer, msg).unwrap()))
        .unwrap();
    let digest = store.put_descriptor(&signed).unwrap();
    let proposed = store.verify(&trust, &roots, 1, digest).unwrap();
    let operation = Operation {
        id: OperationId([20; 16]),
        decision: [21; 16],
        outcome: [22; 16],
    };
    let proposal = |graph| Publication {
        parent: &parent,
        parent_graph: &empty,
        graph,
        publication_signer: &signer,
        registry_signer: None,
        operation,
    };
    assert!(
        commit_publication(&writer, &authority, &mut journal, proposal(&empty))
            .await
            .is_err()
    );
    assert!(journal.pending().is_none());
    // The writer cannot attest to its own history. Simulate loss of the
    // confirmation channel after COMMIT using that restricted login.
    assert!(
        commit_publication(&writer, &writer, &mut journal, proposal(&proposed))
            .await
            .is_err()
    );
    let pending = journal
        .pending()
        .expect("prepared transition must survive a lost reply");
    assert!(lease.check().is_err());
    assert!(
        verify_authority(&authority, &journal, WRITER, BOOT)
            .await
            .is_err()
    );
    assert_eq!(lease.report().commits, 2);
    let counts = admin
        .query_one(
            "SELECT (SELECT count(*) FROM publications),
        (SELECT count(*) FROM authority_history),(SELECT count(*) FROM audit_events),
        (SELECT publication_counter FROM installation)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        (
            counts.get::<_, i64>(0),
            counts.get::<_, i64>(1),
            counts.get::<_, i64>(2),
            counts.get::<_, i64>(3)
        ),
        (2, 1, 2, 1)
    );
    parent.release().await.unwrap();
    drop(journal);
    let mut journal = Journal::open(
        device(&log),
        journal_provider(),
        journal_key,
        Namespace::Live,
    )
    .unwrap();
    assert!(journal.pending() == Some(pending));
    assert!(
        verify_authority(&authority, &journal, WRITER, BOOT)
            .await
            .is_err()
    );
    let receipt = reconcile_publication(&authority, &mut journal, pending)
        .await
        .unwrap();
    assert!(receipt.operation() == operation.id);
    assert_eq!(receipt.publication().digest.0, digest);
    let checkpoint = journal.checkpoint();
    reconcile_publication(&authority, &mut journal, pending)
        .await
        .unwrap();
    assert!(checkpoint == journal.checkpoint());
    let head = verify_authority(&authority, &journal, WRITER, BOOT)
        .await
        .unwrap()
        .tuple();
    assert!(head.state == State::Serving && head.publication == receipt.publication());
    let fresh = acquire_lease(
        &authority,
        &journal,
        publisher.clone(),
        Arc::new(TestWatchdog),
        request(store_key),
    )
    .await
    .unwrap();
    let visible = pin_publication(&writer, &fresh, PinKind::Read, Selector::Current, trust)
        .await
        .unwrap();
    assert!(visible.descriptor().record().snapshot == Some(snapshot));
    let held = visible.clone();
    drop(visible);
    assert_eq!(
        admin
            .query_one("SELECT count(*) FROM graph_pins", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );
    held.release().await.unwrap();
    assert_eq!(
        admin
            .query_one("SELECT count(*) FROM graph_pins", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    super::security_b13_e12::export(
        &admin,
        config,
        ca,
        &authority,
        &journal,
        (&store, &proposed, &roots),
        (&publisher, publication_signer, authority_login.path()),
    )
    .await;
    super::security_b10_e02::claimed_work(&admin, &writer, &fresh).await;
    super::security_b10_trust::approved_replacement(
        &admin,
        &writer,
        &authority,
        &mut journal,
        &fresh,
        publisher,
        &roots,
    )
    .await;
    println!(
        "E01 signed publication 0 to 1, history 1, audit 2, retry unchanged. E04 cycle 0 pinned through clone"
    );
}
