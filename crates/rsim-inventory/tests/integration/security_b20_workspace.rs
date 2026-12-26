//! Workspace revisions and one-use configuration release through the real request, role, lease and audit boundaries.
use super::{
    security_b03_e01::{TestWatchdog, device},
    security_b09_e01::{key, provision, service},
    security_b19_ceremony::access_call,
    tls_client,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_contract::registry::policy::Call;
use rsim_inventory::{
    authority::{Journal, Namespace},
    custody::{KeyMaterial, Purpose},
    installation::{
        self, Collection, Document, QueryTarget, RegisteredKey, Source, Standalone, WorkspaceKey,
    },
    lease::{Request, acquire_lease},
    publication::InitialGraph,
    security::{Digest, Fault, InstallationId, InstanceId},
};
use rsim_store::{
    codec::{Generation, RegistryPage, Scope, WrappedGeneration, sha256},
    immutable::{self, Access, Trust},
};
use serde_json::json;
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
async fn owner_and_one_use_release() {
    let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let mut cfg: Config = url.parse().unwrap();
    assert_eq!(cfg.get_dbname(), Some("rsim_test"));
    let ca = std::fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
    cfg.dbname("postgres");
    let setup = tls_client(cfg.clone(), &ca).await;
    let database = format!("rsim_private_{}", std::process::id());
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
    let all = [witness, publication, registry, audit_key, reader];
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
        activity_capacity: 64,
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
    // Explicit isolated assignment, after confirming the administrative
    // profile does not inherit raw configuration.
    assert!(
        !admin
            .query_one(
                "SELECT 'rsim.twin.config'=ANY(scopes) FROM access_tiers WHERE name='admin'",
                &[]
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
    );
    admin.execute("UPDATE access_tiers SET scopes=array_append(scopes,'rsim.twin.config') WHERE name='admin'",&[]).await.unwrap();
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
    let issue = || Request {
        service: "rsim_api",
        instance: SERVER,
        boot: InstanceId([8; 16]),
        key: reader,
        max_age: Duration::from_secs(60),
    };
    let lease = acquire_lease(
        &authority,
        &journal,
        Arc::new(load()),
        Arc::new(TestWatchdog),
        issue(),
    )
    .await
    .unwrap();
    let request = |operation: &str| {
        QueryTarget::operation(
            &Call {
                operation: operation.to_owned(),
                snapshot: None,
                against: None,
                arguments: serde_json::Map::new(),
            },
            false,
        )
        .unwrap()
    };
    let key = WorkspaceKey::derive(&[13; 32]);
    let auth =
        |op| installation::authorize_query(&api, &lease, Some(session.expose()), request(op));
    let before = auth("createDraft").await.unwrap();
    let document = Document {
        name: "test_private".into(),
        data: serde_json::json!({"comment":"synthetic private data"}),
    };
    before
        .change_document(&key, Collection::Draft, None, Some(document.clone()))
        .await
        .unwrap();
    before
        .release(201)
        .await
        .unwrap()
        .finish(true)
        .await
        .unwrap();
    let update = auth("patchDraft").await.unwrap();
    let current = update
        .workspace(&key, Collection::Draft, None)
        .await
        .unwrap();
    assert_eq!(current["test_private"].owner(), subject);
    let sealed: Vec<u8> = admin
        .query_one("SELECT sealed FROM workspace_objects", &[])
        .await
        .unwrap()
        .get(0);
    assert!(!sealed.windows(7).any(|s| s == b"private"));
    update
        .change_document(
            &key,
            Collection::Draft,
            current.get("test_private"),
            Some(document.clone()),
        )
        .await
        .unwrap();
    update
        .release(200)
        .await
        .unwrap()
        .finish(true)
        .await
        .unwrap();
    let stale = auth("deleteDraft").await.unwrap();
    assert!(matches!(
        stale
            .change_document(&key, Collection::Draft, current.get("test_private"), None)
            .await,
        Err(Fault::PrivateMiss)
    ));
    stale
        .release(404)
        .await
        .unwrap()
        .finish(true)
        .await
        .unwrap();
    admin
        .batch_execute("UPDATE workspace_objects SET expires_at=now()-interval '1 second'")
        .await
        .unwrap();
    let read = auth("listDrafts").await.unwrap();
    assert!(
        read.workspace(&key, Collection::Draft, None)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        read.change_document(&key, Collection::Draft, None, Some(document))
            .await,
        Err(Fault::Forbidden)
    ));
    read.release(200).await.unwrap().finish(true).await.unwrap();

    let span = |lines: &str| {
        QueryTarget::operation(
            &Call {
                operation: "getConfigText".to_owned(),
                snapshot: Some("snapshot-2026-12-10-080000".to_owned()),
                against: None,
                arguments: serde_json::from_value(json!({
                    "device":"r1", "section":"config", "lines":lines
                }))
                .unwrap(),
            },
            false,
        )
        .unwrap()
    };
    let config = installation::authorize_query(&api, &lease, Some(session.expose()), span("1-40"))
        .await
        .unwrap();
    assert_eq!(config.consume_configuration().await, Err(Fault::Forbidden));
    let target: String = config
        .target()
        .resource(&lease)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    config.interrupt().await.unwrap();

    let mut proof = json!({"intent":{"operation":"unmask","target":target}});
    let begin = access_call(&authority, &mut journal, session.expose(), &proof, 200).await;
    assert_eq!(begin["password_required"], true);
    assert_eq!(begin["approval"], false);
    proof["password"] = json!(password);
    proof["response"] = json!({"attempt":begin["attempt"]});
    let approved = access_call(&authority, &mut journal, session.expose(), &proof, 200).await;
    assert!(approved["handle"].is_string());
    assert!(lease.check().is_err());

    let renewed = acquire_lease(
        &authority,
        &journal,
        Arc::new(load()),
        Arc::new(TestWatchdog),
        issue(),
    )
    .await
    .unwrap();
    let authorize =
        |lines| installation::authorize_query(&api, &renewed, Some(session.expose()), span(lines));
    let wrong = authorize("41-80").await.unwrap();
    assert_eq!(wrong.consume_configuration().await, Err(Fault::Forbidden));
    wrong.interrupt().await.unwrap();
    let config = authorize("1-40").await.unwrap();
    config.consume_configuration().await.unwrap();
    assert_eq!(config.consume_configuration().await, Err(Fault::Forbidden));
    config
        .release(200)
        .await
        .unwrap()
        .finish(true)
        .await
        .unwrap();
    let repeat = authorize("1-40").await.unwrap();
    assert_eq!(repeat.consume_configuration().await, Err(Fault::Forbidden));
    repeat.interrupt().await.unwrap();
    assert_eq!(admin.query_one("SELECT count(*) FROM audit_reservations WHERE remaining<>0 AND operation_code in(123,124)",&[]).await.unwrap().get::<_,i64>(0),0);
}
