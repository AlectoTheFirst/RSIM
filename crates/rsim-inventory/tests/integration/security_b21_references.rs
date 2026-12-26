//! Private references through the real request, role, lease and audit boundaries.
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
    installation::{self, QueryTarget, ReferenceKey, RegisteredKey, Source, Standalone},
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
async fn private_links_share_limits_and_expire() {
    let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let mut cfg: Config = url.parse().unwrap();
    assert_eq!(cfg.get_dbname(), Some("rsim_test"));
    let ca = std::fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
    cfg.dbname("postgres");
    let setup = tls_client(cfg.clone(), &ca).await;
    let database = format!("rsim_links_{}", std::process::id());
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
    let key = ReferenceKey::derive(&[13; 32]);
    let auth =
        |op| installation::authorize_query(&api, &lease, Some(session.expose()), request(op));
    let p = auth("runPathQuery").await.unwrap();
    let r = auth("getQuery").await.unwrap();
    let input = br#"{"destination.ip":"192.0.2.22"}"#;
    let (a, b) = tokio::join!(p.remember(&key, input), p.remember(&key, input));
    let id = a.unwrap();
    assert_eq!(id, b.unwrap());
    assert_eq!(id.len(), 32);
    assert_eq!(r.recall(&key, &id).await.unwrap().as_slice(), input);
    for legacy in [
        "h0123456789abcdef0123456789abcdef",
        "qZW5jb2RlZA",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        assert!(matches!(
            r.recall(&key, legacy).await,
            Err(Fault::PrivateMiss)
        ));
    }
    let raw = admin
        .query_one("SELECT arguments,created_at FROM query_references", &[])
        .await
        .unwrap();
    assert_ne!(raw.get::<_, Vec<u8>>(0), input);
    let token = rsim_inventory::new_secret("rsim_").unwrap();
    admin.execute("INSERT INTO access_verifiers(installation_id,subject_id,revision,verifier,kind,issued_at,
        expires_at,last_used_at,issued_scopes,allowed_tables,handle)
        SELECT installation_id,subject_id,revision,$2,'token',now(),now()+interval '1 day',now(),
          ARRAY['rsim.twin.query'],'{}',decode(repeat('5a',16),'hex') FROM identity_versions WHERE subject_id=$1",
          &[&&subject[..],&token.1]).await.unwrap();
    let delegated =
        installation::authorize_query(&api, &lease, Some(&token.0), request("runPathQuery"))
            .await
            .unwrap();
    assert!(matches!(
        delegated.recall(&key, &id).await,
        Err(Fault::PrivateMiss)
    ));
    let separate = delegated.remember(&key, input).await.unwrap();
    assert_ne!(id, separate);
    delegated
        .release(200)
        .await
        .unwrap()
        .finish(true)
        .await
        .unwrap();
    assert_eq!(
        admin
            .query_one("SELECT entries FROM subject_quotas", &[])
            .await
            .unwrap()
            .get::<_, i32>(0),
        2
    );
    admin
        .execute(
            "DELETE FROM access_verifiers WHERE kind='token' AND verifier=$1",
            &[&token.1],
        )
        .await
        .unwrap();
    assert_eq!(
        admin
            .query_one("SELECT entries FROM query_quotas", &[])
            .await
            .unwrap()
            .get::<_, i32>(0),
        1
    );
    admin
        .batch_execute(
            "UPDATE query_references SET created_at=clock_timestamp()-interval '24 hours'",
        )
        .await
        .unwrap();
    assert!(matches!(r.recall(&key, &id).await, Err(Fault::PrivateMiss)));
    assert_ne!(p.remember(&key, input).await.unwrap(), id);
    assert!(matches!(
        p.remember(&key, &vec![0; 1_048_577]).await,
        Err(Fault::Oversize)
    ));
    // Preload the count boundary in one transaction. Competing inserts
    // must evict the oldest two rows, even if they arrive in reverse order.
    admin.batch_execute("BEGIN;
        INSERT INTO query_references SELECT installation_id,subject_id,NULL,
            substring(sha256(int4send(i)),1,24),sha256(int4send(i)),int4send(i),i+3,
            clock_timestamp(),decode(repeat('00',40),'hex') FROM subject_quotas,generate_series(1,1023) i;
        UPDATE subject_quotas SET entries=entries+1023,total_bytes=total_bytes+4092;
        UPDATE query_quotas SET entries=entries+1023,total_bytes=total_bytes+4092,insertion_order=insertion_order+1023;
        COMMIT;").await.unwrap();
    let (x, y) = tokio::join!(p.remember(&key, b"one"), p.remember(&key, b"two"));
    let (x, y) = (x.unwrap(), y.unwrap());
    assert_ne!(x, y);
    let check=admin.query_one("SELECT q.entries=1024 AND s.entries=1024 AND count(*)=1024
          AND q.total_bytes=sum(length(r.arguments)) AND s.total_bytes=q.total_bytes
        FROM query_quotas q JOIN subject_quotas s USING(installation_id)
        JOIN query_references r USING(installation_id,subject_id) GROUP BY q.entries,s.entries,q.total_bytes,s.total_bytes",&[]).await.unwrap();
    assert!(check.get::<_, bool>(0));
    assert_eq!(r.recall(&key, &y).await.unwrap().as_slice(), b"two");
    p.release(201).await.unwrap().finish(true).await.unwrap();
    r.release(200).await.unwrap().finish(true).await.unwrap();
    admin
        .batch_execute("UPDATE identity_versions SET enabled=false")
        .await
        .unwrap();
    assert_eq!(
        admin
            .query_one("SELECT entries,total_bytes FROM query_quotas", &[])
            .await
            .unwrap()
            .get::<_, i32>(0),
        0
    );
}
