//! Real roles and isolated journals for the standalone identity lifecycle.
use super::{
    security_b03_e01::{TestWatchdog, device},
    security_b09_e01::{key, provision, service},
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_inventory::{
    audit,
    authority::{Journal, Namespace},
    custody::{KeyMaterial, Purpose},
    installation::{self, QueryAction, QueryTarget, Recovery, RegisteredKey, Source, Standalone},
    lease::{Request, acquire_lease},
    publication::InitialGraph,
    security::{Digest, Fault, InstallationId, InstanceId, State, primary::decode_primary},
};
use rsim_store::{
    codec::{Generation, RegistryPage, Scope, WrappedGeneration, sha256},
    immutable::{self, Access, Trust},
};
use std::{sync::Arc, time::Duration};
use tokio_postgres::{Client, Config};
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

fn sign(key: &Ed25519KeyPair, message: [u8; 32]) -> [u8; 64] {
    key.sign(&message).as_ref().try_into().unwrap()
}

fn target() -> QueryTarget {
    QueryTarget::new(QueryAction::Status, None, &[]).unwrap()
}

pub async fn lifecycle(admin: &Client, config: Config, ca: &str) {
    let (authority, auth_file) = service(admin, config.clone(), ca, "rsim_authority").await;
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
    assert!(profile.stage(&roots, &provider, &provider, &page).is_err());
    let mut journal = Journal::create(
        device(&log),
        load(),
        witness,
        Namespace::Live,
        initial.initial(),
    )
    .unwrap();
    let original = initial.commit(&installer, &journal).await.unwrap();
    let reissue = installation::Reissue::new(journal.head()).unwrap();
    let signature = sign(&owner, reissue.message());
    let setup = reissue
        .commit(&authority, &mut journal, owner_public, signature)
        .await
        .unwrap();
    let password = rsim_inventory::new_secret("").unwrap().0;
    assert_eq!(
        installation::enroll(
            &authority,
            &mut journal,
            source,
            original.expose(),
            "admin-a",
            &password
        )
        .await,
        Err(Fault::MissingIdentity)
    );
    let lane = tokio::sync::Mutex::new(journal);
    let enroll = || async {
        let mut held = lane.lock().await;
        installation::enroll(
            &authority,
            &mut held,
            source,
            setup.expose(),
            "admin-a",
            &password,
        )
        .await
    };
    let (left, right) = tokio::join!(enroll(), enroll());
    assert_eq!(left.is_ok() as u8 + right.is_ok() as u8, 1);
    let subject = left.or(right).unwrap();
    let mut journal = lane.into_inner();
    assert_eq!(journal.head().state, State::Empty);
    assert_eq!(journal.head().publication.revision, 0);
    let row = admin
        .query_one(
            "SELECT id,(SELECT count(*) FROM users),(SELECT count(*) FROM enrollment)
        FROM users WHERE name='admin-a'",
            &[],
        )
        .await
        .unwrap();
    let uid: i64 = row.get(0);
    assert_eq!(row.get::<_, i64>(1), 1);
    assert_eq!(row.get::<_, i64>(2), 0);
    admin
        .batch_execute("UPDATE identity_attempts SET stamp=clock_timestamp()-interval '16 minutes'")
        .await
        .unwrap();
    let incorrect = rsim_inventory::new_secret("").unwrap().0;
    assert!(incorrect != password);
    for _ in 0..5 {
        assert!(matches!(
            installation::sign_in(&authority, &mut journal, source, "admin-a", &incorrect).await,
            Err(Fault::MissingIdentity)
        ));
    }
    assert!(matches!(
        installation::sign_in(&authority, &mut journal, source, "admin-a", &password).await,
        Err(Fault::Limited)
    ));
    admin
        .batch_execute("UPDATE identity_attempts SET stamp=clock_timestamp()-interval '16 minutes'")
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
    assert!(matches!(
        installation::authorize_query(&api, &lease, None, target()).await,
        Err(Fault::MissingIdentity)
    ));
    assert_eq!(
        installation::deny_request(&api, &lease, Some(session.expose())).await,
        Err(Fault::Forbidden)
    );
    let permit = installation::authorize_query(&api, &lease, Some(session.expose()), target())
        .await
        .unwrap();
    assert_eq!(permit.subject(), subject);
    let output = permit.release(200).await.unwrap();
    output.check().unwrap();
    output.finish(true).await.unwrap();
    let audit = admin.query_one(
        "SELECT count(*) FILTER (WHERE e.kind='deny' AND e.reason_code=401 AND r.operation_code=120),
                count(*) FILTER (WHERE e.kind='deny' AND e.reason_code=403 AND r.operation_code=122),
                count(*) FILTER (WHERE e.kind='release' AND e.reason_code=200 AND r.operation_code=120),
                count(*) FILTER (WHERE e.kind='completed' AND r.remaining=0 AND r.operation_code=120)
          FROM audit_reservations r JOIN audit_events e USING (installation_id,operation_id,stream)
          WHERE r.service='rsim_api'", &[]).await.unwrap();
    for index in 0..4 {
        assert_eq!(audit.get::<_, i64>(index), 1);
    }
    installation::logout(&authority, &mut journal, source, session.expose())
        .await
        .unwrap();
    assert!(lease.check().is_err());
    let restored = installation::sign_in(&authority, &mut journal, source, "admin-a", &password)
        .await
        .unwrap();
    drop(journal);
    let journal = Journal::open(device(&log), load(), witness, Namespace::Live).unwrap();
    assert!(journal.head().enrollment_closed);
    assert!(installation::Reissue::new(journal.head()).is_err());
    admin
        .execute(
            "INSERT INTO scenarios (name,origin,owner_user_id,body,updated_by)
        VALUES ('preserved','draft',$1,'{}','admin-a')",
            &[&uid],
        )
        .await
        .unwrap();
    admin.batch_execute("UPDATE auth_settings SET local_enabled=false;
        UPDATE installation SET lifecycle='recovery',recovery_epoch=recovery_epoch+1,writer_epoch=writer_epoch+1;
        UPDATE audit_cursors SET capacity=tail-reclaimed+reserved WHERE stream='activity';").await.unwrap();
    let primary = decode_primary(
        &admin
            .query("SELECT * FROM installation", &[])
            .await
            .unwrap(),
        SITE,
        PRIMARY,
        rsim_inventory::schema_version(),
    )
    .unwrap();
    let isolated = tempfile::tempdir().unwrap();
    let offline = tempfile::tempdir().unwrap();
    let namespace = [43; 16];
    let mut recovery = Journal::create(
        device(&isolated),
        load(),
        witness,
        Namespace::Recovery(namespace),
        primary,
    )
    .unwrap();
    let mut trail = audit::Journal::create(
        audit::JournalConfig {
            mount: device(&offline),
            database_device: 0,
            key: audit_key,
            epoch: primary.recovery_epoch,
            namespace: audit::Namespace::Recovery(namespace),
            capacity: 48,
        },
        &provider,
    )
    .unwrap();
    assert!(
        installation::sign_in(&authority, &mut recovery, source, "admin-a", &password)
            .await
            .is_err()
    );
    // Interrupt the isolated transaction before the authority records a new head.
    let (mut auth_config, tls) = rsim_inventory::verified_connection(config, Some(ca)).unwrap();
    auth_config
        .user("rsim_authority")
        .password(std::fs::read(auth_file.path()).unwrap());
    let (controller, connection) = auth_config.connect(tls).await.unwrap();
    tokio::spawn(connection);
    let encoded: String = controller
        .query_one(
            "SELECT i::text FROM public.verify_authority($1) i",
            &[&&SITE.0[..]],
        )
        .await
        .unwrap()
        .get(0);
    controller
        .batch_execute(
            "BEGIN; SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1500ms';
        SET LOCAL transaction_timeout='2s'; SET LOCAL synchronous_commit=on",
        )
        .await
        .unwrap();
    controller
        .query_one(
            "SELECT public.reset_identity($1::text::public.installation,$2,$2,$3,$4,
        sha256($2),sha256($3),sha256($4),sha256($2))",
            &[
                &encoded,
                &&[42u8; 16][..],
                &&namespace[..],
                &&owner_public[..],
            ],
        )
        .await
        .unwrap();
    controller.batch_execute("ROLLBACK").await.unwrap();
    let count = admin
        .query_one(
            "SELECT count(*) FROM access_verifiers WHERE verifier=$1",
            &[&rsim_inventory::secret_hash(restored.expose())],
        )
        .await
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(count, 1);

    let mut control = Recovery::new(&authority, &mut recovery, &mut trail, owner_public)
        .await
        .unwrap();
    let signature = sign(&owner, control.approval_message(&target()));
    let emergency = control.reset(&target(), signature).await.unwrap();
    let verified = control
        .verify(emergency.verifier.expose(), &target())
        .await
        .unwrap();
    verified.check(&target()).unwrap();
    let other = QueryTarget::new(QueryAction::Point, None, b"{}").unwrap();
    assert_eq!(verified.check(&other), Err(Fault::Forbidden));
    assert!(
        control
            .verify(emergency.verifier.expose(), &other)
            .await
            .is_err()
    );
    let fresh = rsim_inventory::new_secret("").unwrap().0;
    let denied = sign(&owner, control.binding_message("admin-a", false));
    assert!(
        control
            .bind(
                source,
                emergency.emergency.expose(),
                "admin-a",
                &fresh,
                false,
                denied
            )
            .await
            .is_err()
    );
    let signature = sign(&owner, control.binding_message("admin-a", true));
    control
        .bind(
            source,
            emergency.emergency.expose(),
            "admin-a",
            &fresh,
            true,
            signature,
        )
        .await
        .unwrap();
    assert!(verified.check(&target()).is_err());
    assert!(control.confirm(source, "admin-a", &password).await.is_err());
    control.confirm(source, "admin-a", &fresh).await.unwrap();
    assert!(
        control
            .verify(emergency.verifier.expose(), &target())
            .await
            .is_err()
    );
    let state = admin
        .query_one(
            "SELECT owner_user_id,(SELECT count(*) FROM access_verifiers),
      (SELECT count(*) FROM recovery_identity),(SELECT count(*) FROM service_leases),
      (SELECT count(*) FROM service_grants WHERE NOT revoked),
      (SELECT count(*) FROM recovery_control WHERE confirmed AND local_was_disabled)
      FROM scenarios WHERE name='preserved'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(state.get::<_, i64>(0), uid);
    for n in 1..=4 {
        assert_eq!(state.get::<_, i64>(n), 0);
    }
    assert_eq!(state.get::<_, i64>(5), 1);
    assert_eq!(trail.pending().count(), 0);
    println!(
        "E03 E06 standalone lifecycle. One setup winner, 5 failed attempts, 1 blocked attempt, 1 rollback and 1 recovered administrator."
    );
}
