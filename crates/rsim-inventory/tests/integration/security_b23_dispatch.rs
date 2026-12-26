//! Separate runtime roles, bound dispatch, single-use approvals and replay receipts.
use super::{
    security_b03_e01::{TestWatchdog, device},
    security_b09_e01::{key, provision, service},
    tls_client,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_contract::registry::policy::Call;
use rsim_inventory::{
    authority::{Journal, Namespace},
    custody::{KeyMaterial, Purpose},
    installation::{
        self, Collection, Document, Imported, IntegrationWorker, QueryTarget, RegisteredKey,
        Source, SourceUpdate, Standalone, WorkspaceKey,
    },
    lease::{Request, acquire_lease},
    publication::InitialGraph,
    security::{Digest, Fault, InstallationId, InstanceId},
};
use rsim_store::{
    codec::{Generation, RegistryPage, Scope, WrappedGeneration, sha256},
    immutable::{self, Access, Trust},
};
use std::{sync::Arc, time::Duration};
use tokio_postgres::Config;

use zeroize::Zeroizing;
const SITE: InstallationId = InstallationId([1; 16]);
const PRIMARY: InstanceId = InstanceId([2; 16]);
const WRITER: InstanceId = InstanceId([3; 16]);
const SERVER: InstanceId = InstanceId([7; 16]);
const INDEX: [u8; 32] = [8; 32];
const REGISTRY: [u8; 32] = [9; 32];

struct Roots(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);
impl Access for Roots {
    fn check(&self) -> immutable::Result<()> {
        Ok(())
    }
    fn generation(&self, scope: Scope, id: [u8; 32]) -> immutable::Result<Generation<'_>> {
        let material = match (scope, id) {
            (Scope::IndexBootstrap, INDEX) => &self.0,
            (Scope::RegistryBootstrap, REGISTRY) => &self.1,
            _ => return Err(immutable::Error::Authority),
        };
        Ok(Generation::new(SITE.0, id, scope, material)?)
    }
    fn validate(&self, _: &WrappedGeneration) -> immutable::Result<()> {
        Err(immutable::Error::Integrity)
    }
}

#[tokio::test]
#[ignore = "uses the isolated PostgreSQL 17 runtime fixture"]
async fn approved_dispatch_and_deduplication() {
    let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let mut cfg: Config = url.parse().unwrap();
    assert_eq!(cfg.get_dbname(), Some("rsim_test"));
    let ca = std::fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
    cfg.dbname("postgres");
    let setup = tls_client(cfg.clone(), &ca).await;
    let database = format!("rsim_dispatch_{}", std::process::id());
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
    let ca = ca.as_str();
    let admin = &admin;
    let config = cfg;
    let (authority, _auth_file) = service(admin, config.clone(), ca, "rsim_authority").await;
    let (installer, _install) = service(admin, config.clone(), ca, "rsim_grant_admin").await;
    let (api, _api) = service(admin, config.clone(), ca, "rsim_api").await;
    let source = Source::peer("192.0.2.1".parse().unwrap());
    let owner = Ed25519KeyPair::generate().unwrap();
    let owner_public = owner.public_key().as_ref().try_into().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let log = tempfile::tempdir().unwrap();
    let witness = key(Purpose::AuthoritySignature, 10, PRIMARY);
    let publication = key(Purpose::PublicationSignature, 13, WRITER);
    let registry = key(Purpose::RegistrySignature, 14, InstanceId([23; 16]));
    let audit_key = key(Purpose::Audit, 9, InstanceId([24; 16]));
    let reader = key(Purpose::Store, 1, SERVER);
    let git = key(Purpose::Git, 25, InstanceId([25; 16]));
    let hook = key(Purpose::Webhook, 26, InstanceId([26; 16]));
    let all = [witness, publication, registry, audit_key, reader, git, hook];
    let load = provision(&dir, &all);
    let provider = load();
    let keys = all.map(|k| RegisteredKey::new(&provider, k, Digest(sha256(&k.id))).unwrap());
    let trust = Trust {
        installation: SITE.0,
        publication_key: provider.verification_key(publication).unwrap(),
        registry_key: provider.verification_key(registry).unwrap(),
        max_objects: 64,
        max_bytes: 1_048_576,
    };
    let setup = InitialGraph {
        trust,
        recovery_epoch: 1,
        writer_epoch: 1,
        inventory_version: 0,
        publication_signer: publication,
        registry_signer: registry,
        registry_bootstrap: REGISTRY,
        index_bootstrap: INDEX,
    };
    let secret = || {
        KeyMaterial::generate()
            .unwrap()
            .with_bytes(|bytes| Zeroizing::new(*bytes))
    };
    let roots = Roots(secret(), secret());
    let profile = Standalone {
        primary: PRIMARY,
        writer: WRITER,
        owner_public,
        activity_capacity: 128,
        denial_capacity: 64,
        root: &device(&store),
        graph: &setup,
        keys: &keys,
    };
    let page = RegistryPage {
        generations: vec![],
        children: vec![],
    };
    let initial = profile.stage(&roots, &provider, &provider, &page).unwrap();

    let mut journal = Journal::create(
        device(&log),
        load(),
        witness,
        Namespace::Live,
        initial.initial(),
    )
    .unwrap();
    let original = initial.commit(&installer, &journal).await.unwrap();
    let password = rsim_inventory::new_secret("").unwrap().0;
    let subject = installation::enroll(
        &authority,
        &mut journal,
        source,
        original.expose(),
        "admin-a",
        &password,
    )
    .await
    .unwrap();
    let session = installation::sign_in(&authority, &mut journal, source, "admin-a", &password)
        .await
        .unwrap();
    admin
        .execute(
            "INSERT INTO service_grants VALUES ($1,'rsim_api',$2,$3,$2,1,$4,1,
        clock_timestamp()+interval '10 minutes',false)",
            &[&&SITE.0[..], &&SERVER.0[..], &&subject[..], &&reader.id[..]],
        )
        .await
        .unwrap();
    let lease = acquire_lease(
        &authority,
        &journal,
        Arc::new(load()),
        Arc::new(TestWatchdog),
        Request {
            service: "rsim_api",
            instance: SERVER,
            boot: InstanceId([8; 16]),
            key: reader,
            max_age: Duration::from_secs(60),
        },
    )
    .await
    .unwrap();

    use rsim_inventory::scoped::{Destination, Recipients, Use};
    let (sync_db, _git) = service(admin, config.clone(), ca, "rsim_git").await;
    let (hook_db, _hook) = service(admin, config.clone(), ca, "rsim_webhook").await;
    let mut keys = vec![];
    let mut leases = vec![];
    for (usage, k) in [(Use::Git, git), (Use::Webhook, hook)] {
        let role = usage.service();
        admin
            .execute(
                "INSERT INTO service_grants VALUES ($1,$2::text::name,$3,$4,$3,$5,$6,1,
            clock_timestamp()+interval '10 minutes',false)",
                &[
                    &&SITE.0[..],
                    &role,
                    &&k.recipient.0[..],
                    &&subject[..],
                    &(k.purpose as i32),
                    &&k.id[..],
                ],
            )
            .await
            .unwrap();
        keys.push(Destination {
            usage,
            recipient: k.recipient.0,
            id: k.id,
            version: 1,
            public: provider.recipient(k).unwrap().public_key(),
        });
        leases.push(
            acquire_lease(
                &authority,
                &journal,
                Arc::new(load()),
                Arc::new(TestWatchdog),
                Request {
                    service: role,
                    instance: k.recipient,
                    boot: InstanceId([27; 16]),
                    key: k,
                    max_age: Duration::from_secs(60),
                },
            )
            .await
            .unwrap(),
        );
    }
    let recipients = Recipients::new(SITE, keys).unwrap();
    let signer = IntegrationWorker::new(&hook_db, &leases[1], &provider).unwrap();
    let sync = IntegrationWorker::new(&sync_db, &leases[0], &provider).unwrap();
    assert!(matches!(
        sync.delivery([42; 16], b"event").await,
        Err(Fault::Forbidden)
    ));
    let request = |operation: &str| Call {
        operation: operation.to_owned(),
        snapshot: None,
        against: None,
        arguments: serde_json::Map::new(),
    };
    let auth = |op| {
        installation::authorize_query(
            &api,
            &lease,
            Some(session.expose()),
            QueryTarget::operation(&request(op), false).unwrap(),
        )
    };
    let key = WorkspaceKey::derive(&[13; 32]);
    let put = auth("putGithubSource").await.unwrap();
    let source = || SourceUpdate {
        document: Document {
            name: "fixture".to_string(),
            data: serde_json::json!({"branch":"main"}),
        },
        interval: 0,
        target: [90; 32],
        git: Zeroizing::new(b"worker-only".to_vec()),
        hook: Some(Zeroizing::new(b"hook-only".to_vec())),
    };
    assert!(matches!(
        put.configure_source(&key, &recipients, None, Some(source()))
            .await,
        Err(Fault::Forbidden)
    ));
    // Isolate the API and worker boundary by supplying the committed
    // approval record. The hardware ceremony has its own integration case.
    let session_key = rsim_inventory::secret_hash(session.expose());
    let target = put.target().resource(&lease);
    admin.execute("INSERT INTO identity_attempts(installation_id,attempt_id,purpose,source_digest,account_digest,
        accepted,stamp,operation_digest,subject_id,presented,revision,consumed,release_target)
        SELECT installation_id,decode(repeat('e2',16),'hex'),44,sha256($1),sha256($1),true,clock_timestamp(),
        sha256($1),$1,$2,authorization_revision,true,$3 FROM installation",
        &[&&subject[..],&session_key,&&target[..]]).await.unwrap();
    let (object, rev) = put
        .configure_source(&key, &recipients, None, Some(source()))
        .await
        .unwrap();
    put.release(201).await.unwrap().finish(true).await.unwrap();
    assert!(signer.delivery(object, b"event").await.is_err());
    let manual = auth("syncGithubSource").await.unwrap();
    let current = manual
        .workspace(&key, Collection::GitSource, None)
        .await
        .unwrap();
    let row = current.get("fixture").unwrap();
    let call = request("syncGithubSource");
    let enqueue = || manual.enqueue(&key, [7; 16], rev, Some((row, [90; 32])), &call);
    assert!(enqueue().await.is_err());
    admin.execute("INSERT INTO integration_approvals(installation_id,object_id,operation_id,source_epoch,endpoint_digest,expires_at,enabled,object_revision)
        SELECT installation_id,$1,operation_id,1,$2,clock_timestamp()+interval '10 minutes',true,1 FROM authority_history LIMIT 1",
        &[&&object[..],&&[90u8;32][..]]).await.unwrap();
    let job = enqueue().await.unwrap();
    assert_eq!(job, enqueue().await.unwrap());
    manual
        .release(202)
        .await
        .unwrap()
        .finish(true)
        .await
        .unwrap();
    let delivery = signer.delivery(object, b"event").await.unwrap();
    assert_eq!(delivery.configuration(), b"hook-only");
    assert!(!delivery.finish(false).await.unwrap());
    assert!(
        signer
            .delivery(object, b"event")
            .await
            .unwrap()
            .finish(true)
            .await
            .unwrap()
    );
    assert!(
        !signer
            .delivery(object, b"event")
            .await
            .unwrap()
            .finish(true)
            .await
            .unwrap()
    );
    let batch = sync.claim().await.unwrap().unwrap();
    assert_eq!(batch.configuration(), b"worker-only");
    assert!(sync.claim().await.unwrap().is_none());
    batch.check().await.unwrap();
    let data = Imported {
        scenarios: vec![Document {
            name: "example".to_string(),
            data: serde_json::json!({"private":"line"}),
        }],
        suites: vec![],
    };
    batch.finish(Some(&data)).await.unwrap();
    let get = auth("listScenarios").await.unwrap();
    let rows = get.imports(&key, Collection::Scenario).await.unwrap();
    assert!(!rows["example"].writable);
    assert_eq!(rows["example"].document.data["private"], "line");
    get.release(200).await.unwrap().finish(true).await.unwrap();
    let batch = sync.claim().await.unwrap().unwrap();
    assert_eq!(batch.previous().unwrap().unwrap().scenarios.len(), 1);
    admin
        .batch_execute("UPDATE integration_approvals SET enabled=false")
        .await
        .unwrap();
    assert!(batch.check().await.is_err());
    assert!(batch.finish(Some(&data)).await.is_err());
    assert!(signer.delivery(object, b"new event").await.is_err());
    assert_eq!(
        admin
            .query_one("SELECT count(*) FROM service_jobs", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        2
    );
}
