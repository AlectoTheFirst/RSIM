//! Directory projections and authorized inventory dispatch through the installed roles.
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
        self, PendingCollection, QueryTarget, RegisteredKey, Source, Standalone, WorkspaceKey,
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
async fn only_current_requests_reach_the_collector() {
    let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let mut cfg: Config = url.parse().unwrap();
    assert_eq!(cfg.get_dbname(), Some("rsim_test"));
    let ca = std::fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
    cfg.dbname("postgres");
    let setup = tls_client(cfg.clone(), &ca).await;
    let database = format!("rsim_collect_{}", std::process::id());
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
    let writer = key(Purpose::Store, 22, WRITER);
    let all = [witness, publication, registry, audit_key, reader, writer];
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

    use rsim_inventory::jobs;
    let (db, _collector) = service(admin, config.clone(), ca, "rsim_collector").await;
    // The operator of the collector and the submitting user are independent.
    let operator = [87u8; 16];
    let phc = rsim_inventory::hash_password(&rsim_inventory::new_secret("").unwrap().0).unwrap();
    admin
        .execute(
            "WITH person AS (INSERT INTO users(name,tier_id,password_hash)
        SELECT 'collector-owner',id,$1 FROM access_tiers WHERE name='sre' RETURNING id)
        INSERT INTO identity_versions(installation_id,subject_id,user_id,revision,enabled)
        SELECT $2,$3,id,1,true FROM person",
            &[&phc, &&SITE.0[..], &&operator[..]],
        )
        .await
        .unwrap();
    admin
        .execute(
            "INSERT INTO service_grants VALUES ($1,'rsim_collector',$2,$3,$2,1,$4,1,
            clock_timestamp()+interval '10 minutes',false)",
            &[
                &&SITE.0[..],
                &&WRITER.0[..],
                &&operator[..],
                &&writer.id[..],
            ],
        )
        .await
        .unwrap();
    let writer_lease = acquire_lease(
        &authority,
        &journal,
        Arc::new(load()),
        Arc::new(TestWatchdog),
        Request {
            service: "rsim_collector",
            instance: WRITER,
            boot: InstanceId([27; 16]),
            key: writer,
            max_age: Duration::from_secs(60),
        },
    )
    .await
    .unwrap();
    let request = |operation: &str| Call {
        operation: operation.to_owned(),
        snapshot: None,
        against: None,
        arguments: serde_json::from_value(serde_json::json!({"version":1,"name":"fixture"}))
            .unwrap(),
    };
    let auth = |op| {
        installation::authorize_query(
            &api,
            &lease,
            Some(session.expose()),
            QueryTarget::operation(&request(op), false).unwrap(),
        )
    };
    for operation in [
        "listUsers",
        "listAuthEvents",
        "listGroupMappings",
        "listAllTokens",
        "listSshPins",
        "getAuthSettings",
        "listTiers",
        "listSsoProviders",
    ] {
        let get = auth(operation).await.unwrap();
        let data = get.directory(0, 20).await.unwrap();
        assert!(!data.to_string().contains("verifier"));
        assert!(!data.to_string().contains("password"));
        if operation == "listUsers" {
            assert!(data.to_string().contains("admin-a"));
        }
        get.release(200).await.unwrap().finish(true).await.unwrap();
    }
    let key = WorkspaceKey::derive(&[13; 32]);
    let write = auth("putCollection").await.unwrap();
    let mut frame = write.inventory(&key).await.unwrap();
    frame.contents.inventory.collection.history_days = 42;
    write.write_inventory(&key, frame, None).await.unwrap();
    write
        .release(200)
        .await
        .unwrap()
        .finish(true)
        .await
        .unwrap();
    let collect = auth("collectDevice").await.unwrap();
    let call = request("collectDevice");
    let id = collect
        .enqueue(&key, [7; 16], 1, None, &call)
        .await
        .unwrap();
    assert_eq!(
        id,
        collect
            .enqueue(&key, [7; 16], 1, None, &call)
            .await
            .unwrap()
    );
    assert!(matches!(
        collect.directory(0, 1).await,
        Err(Fault::Forbidden)
    ));
    let next = || PendingCollection::next(&db, &writer_lease, &key);
    let pending = next().await.unwrap().unwrap();
    assert_eq!(pending.job.id.0, id);
    let target = Digest([5; 32]);
    let job = pending.prepare(&db, &writer_lease, target).await.unwrap();
    let claim = jobs::claim(&db, &writer_lease, job).await.unwrap();
    assert!(jobs::claim(&db, &writer_lease, job).await.is_err());
    jobs::start(&db, &claim).await.unwrap();
    jobs::finish(&db, &claim, jobs::Outcome::Completed)
        .await
        .unwrap();
    assert!(next().await.unwrap().is_none());
    collect
        .enqueue(&key, [8; 16], 1, None, &call)
        .await
        .unwrap();
    collect
        .release(202)
        .await
        .unwrap()
        .finish(true)
        .await
        .unwrap();
    admin
        .execute(
            "UPDATE identity_versions SET enabled=false WHERE subject_id=$1",
            &[&&subject[..]],
        )
        .await
        .unwrap();
    assert!(next().await.unwrap().is_none());
    admin
        .batch_execute("UPDATE identity_versions SET enabled=false")
        .await
        .unwrap();
    assert!(matches!(next().await, Err(Fault::Authority)));
}
