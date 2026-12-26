//! Restore a signed synthetic cut in a fresh schema. The key job writes only
//! to the approved channel. The importer runs without its recovery key.
use super::{
    security_b03_e01::device,
    security_b09_e01::{key, provision, service},
    tls_client,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_inventory::{
    Db, audit,
    authority::{Journal, Namespace},
    backup::VerifiedDump,
    custody::{FileProvider, KeyRef, Purpose},
    installation::{QueryAction, QueryTarget},
    recovery::import::{Error, Plan, Restored},
    security::{InstanceId, OperationId, State},
};
use rsim_store::{
    codec::{self, Descriptor},
    immutable::{Access, Store},
};
use std::{
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio_postgres::{Client, Config, error::SqlState};

pub async fn pending(admin: &Client) {
    let n=admin.execute("INSERT INTO service_jobs
        SELECT i.installation_id,substring(sha256(convert_to(kind,'UTF8')) FROM 1 FOR 16),u.subject_id,
        NULL,kind,'rsim_collector',i.recovery_epoch,i.authorization_revision,sha256(i.installation_id),
        sha256(convert_to(kind,'UTF8')),clock_timestamp()+interval '10 minutes',
        (ARRAY['queued','claimed','retry','in_flight','unknown'])[1+((n-1)%5)::int],NULL
        FROM installation i JOIN identity_versions u USING(installation_id)
        CROSS JOIN unnest(ARRAY['collect','replace_pin','site_import','git_poll','webhook',
            'notification','schedule','draft_cleanup','maintenance','delegation','export'])
            WITH ORDINALITY AS jobs(kind,n)", &[]).await.unwrap();
    assert_eq!(n, 11);
}

async fn destination(mut config: Config, ca: &str) -> (Client, Config) {
    config.dbname("postgres");
    let setup = tls_client(config.clone(), ca).await;
    setup
        .batch_execute("CREATE DATABASE rsim_restored TEMPLATE rsim_test")
        .await
        .unwrap();
    setup
        .batch_execute(
            "REVOKE ALL ON DATABASE rsim_restored FROM PUBLIC;
        GRANT CONNECT ON DATABASE rsim_restored TO rsim_authority,rsim_grant_admin,rsim_api,
        rsim_collector,rsim_rotation,rsim_git,rsim_webhook,rsim_backup,rsim_audit,rsim_prune,
        rsim_dump,rsim_restore,rsim_verifier,rsim_converter,rsim_migrator;
        GRANT TEMPORARY ON DATABASE rsim_restored TO rsim_owner",
        )
        .await
        .unwrap();
    config.dbname("rsim_restored");
    (tls_client(config.clone(), ca).await, config)
}

fn transfer(plan: &Plan, db: &Db, executable: &Path, verified: &VerifiedDump<'_>) -> Restored {
    let (mut output, input) = UnixStream::pair().unwrap();
    output
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    input.set_nonblocking(true).unwrap();
    std::thread::scope(|scope| {
        let worker = scope.spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let stream = tokio::net::UnixStream::from_std(input).unwrap();
                plan.receive(db, executable, stream).await
            })
        });
        let written = verified.stream(&mut output);
        drop(output);
        let result = worker.join().unwrap().unwrap();
        written.unwrap();
        result
    })
}

pub async fn restore(
    config: Config,
    ca: &str,
    verified: &VerifiedDump<'_>,
    owner: &Ed25519KeyPair,
    (roots, archive, publisher, signer): (&impl Access, &Store, &FileProvider, KeyRef),
    authority_file: &Path,
) {
    let (admin, mut config) = destination(config, ca).await;
    let (importer, _credential) = service(&admin, config.clone(), ca, "rsim_restore").await;
    config.user("rsim_authority");
    let authority =
        Db::with_password_file(config, Some(ca), authority_file.canonicalize().unwrap()).unwrap();
    let executable = std::env::var_os("RSIM_TEST_PG_RESTORE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/lib/postgresql/17/bin/pg_restore"));
    let graph = verified.graph();
    let restored_dir = tempfile::tempdir().unwrap();
    let restored_store = Store::open(&device(&restored_dir).path).unwrap();
    for reference in graph.references() {
        archive
            .copy_pinned(&restored_store, graph, reference, &|| roots.check())
            .unwrap();
    }
    restored_store.put_registry(graph.registry_bytes()).unwrap();
    let prior = restored_store
        .put_descriptor(graph.descriptor_bytes())
        .unwrap();
    let previous = graph.descriptor().record();
    let next = Descriptor {
        recovery_epoch: previous.recovery_epoch + 1,
        writer_epoch: previous.writer_epoch + 1,
        counter: previous.counter + 1,
        parent: Some(prior),
        ..*previous
    };
    let bytes = next
        .sign(|msg| {
            publisher
                .sign(signer, msg)
                .map_err(|_| codec::Error::Signature)
        })
        .unwrap();
    let successor = restored_store.put_descriptor(&bytes).unwrap();
    let fresh = restored_store
        .verify(graph.trust(), roots, next.counter, successor)
        .unwrap();
    let op = OperationId([130; 16]);
    let primary = InstanceId([129; 16]);
    let writer = InstanceId([132; 16]);
    let public = owner.public_key().as_ref().try_into().unwrap();
    assert!(Plan::new(verified, graph, op, primary, writer, public).is_err());
    let plan = Plan::new(verified, &fresh, op, primary, writer, public).unwrap();
    let denied = || async {
        assert!(
            matches!(plan.receive(&importer,&executable,tokio::io::empty()).await,
            Err(Error::Database("start",Some(ref code))) if *code==SqlState::INSUFFICIENT_PRIVILEGE)
        );
    };
    denied().await;
    admin.execute("INSERT INTO restore_targets (installation_id,operation_id,primary_id,writer_id,
        recovery_epoch,writer_epoch,set_sequence,marker,dump_digest,prior_graph,successor_graph,
        registry_revision,registry_digest,index_digest,owner_key,expires_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,clock_timestamp()+interval '10 minutes')",
        &[&&next.installation[..],&&op.0[..],&&primary.0[..],&&writer.0[..],&(next.recovery_epoch as i64),
        &(next.writer_epoch as i64),&(verified.sequence() as i64),&&verified.marker()[..],&&verified.dump_digest()[..],
        &&prior[..],&&successor[..],&(next.registry_revision as i64),&&next.registry_digest[..],
        &&next.index.digest[..],&&public[..]]).await.unwrap();
    assert!(matches!(
        plan.receive(&importer, &executable, tokio::io::empty())
            .await,
        Err(Error::Source)
    ));
    assert!(
        admin
            .query_one(
                "SELECT NOT EXISTS(SELECT FROM installation)
        AND EXISTS(SELECT FROM restore_targets WHERE imported_at IS NULL)",
                &[]
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
    );
    assert!(plan.resume(&authority).await.is_err());
    let committed = transfer(&plan, &importer, &executable, verified).head();
    denied().await;
    let restored = plan.resume(&authority).await.unwrap();
    let head = restored.head();
    assert!(head == committed);
    assert_eq!(head.state, State::Recovery);
    assert_eq!(head.publication.revision, next.counter);
    assert_eq!(head.publication.digest.0, successor);
    let status=admin.query_one("SELECT nextval('users_id_seq')>(SELECT max(id) FROM users),
       (SELECT count(*) FROM service_leases),(SELECT count(*) FROM service_grants WHERE NOT revoked),
       (SELECT count(*) FROM audit_events),(SELECT max(inventory_at_cut) FROM recovery_markers)=
            (SELECT version FROM inventory_version), (SELECT count(*) FROM backup_sets WHERE state='quarantined'),
       (SELECT count(*) FROM service_jobs WHERE state='quarantined' AND source_epoch=$1)",
       &[&(previous.recovery_epoch as i64)]).await.unwrap();
    assert!(status.get::<_, bool>(0));
    assert_eq!(status.get::<_, i64>(1), 0);
    assert_eq!(status.get::<_, i64>(2), 0);
    let events = status.get::<_, i64>(3);
    assert!(events > 0);
    assert!(status.get::<_, bool>(4));
    assert_eq!(status.get::<_, i64>(5), 2);
    assert_eq!(status.get::<_, i64>(6), 11);
    assert!(restored.inventory(&authority).await.is_err());
    // A replacement may have a full outbox and no usable login provider.
    // Inject both conditions only on the isolated, synthetic destination.
    admin
        .batch_execute(
            "UPDATE audit_cursors SET capacity=tail-reclaimed+reserved WHERE stream='activity';
        UPDATE auth_settings SET local_enabled=false WHERE id=1",
        )
        .await
        .unwrap();
    let private = tempfile::tempdir().unwrap();
    let independent = tempfile::tempdir().unwrap();
    let offline = tempfile::tempdir().unwrap();
    let witness = key(Purpose::AuthoritySignature, 135, primary);
    let audit_key = key(Purpose::Audit, 136, InstanceId([137; 16]));
    let load = provision(&private, &[witness, audit_key]);
    let provider = load();
    let isolation = [138; 16];
    let mut journal = Journal::create(
        device(&independent),
        load(),
        witness,
        Namespace::Recovery(isolation),
        head,
    )
    .unwrap();
    let mut trail = audit::Journal::create(
        audit::JournalConfig {
            mount: device(&offline),
            database_device: 0,
            key: audit_key,
            epoch: head.recovery_epoch,
            namespace: audit::Namespace::Drill(isolation),
            capacity: 48,
        },
        &provider,
    )
    .unwrap();
    let mut control = restored
        .control(&authority, &mut journal, &mut trail)
        .await
        .unwrap();
    let target = QueryTarget::new(QueryAction::Status, None, &[]).unwrap();
    let signature = owner
        .sign(&control.approval_message(&target))
        .as_ref()
        .try_into()
        .unwrap();
    let access = control.reset(&target, signature).await.unwrap();
    let permission = control
        .verify(access.verifier.expose(), &target)
        .await
        .unwrap();
    permission.check(&target).unwrap();
    assert!(plan.resume(&authority).await.is_err());
    let report = restored.inventory(&authority).await.unwrap();
    assert_eq!(report.quarantined, 11);
    assert_eq!(report.uncertain, 4);
    assert_eq!(report.pending_audit, events as u64);
    assert_eq!(trail.pending().count(), 0);
    assert_eq!(trail.checkpoint().position, 3);
    assert!(
        admin
            .query_one(
                "SELECT NOT s.local_enabled AND c.local_was_disabled
        AND a.capacity=a.tail-a.reclaimed+a.reserved AND a.tail=m.activity_position
        FROM auth_settings s CROSS JOIN recovery_control c
        JOIN audit_cursors a USING (installation_id)
        JOIN recovery_markers m USING (installation_id)
        WHERE s.id=1 AND a.stream='activity' AND c.recovery_epoch=$1 AND m.set_sequence=$2",
                &[&(head.recovery_epoch as i64), &(verified.sequence() as i64)]
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
    );
    println!(
        "E02 E03 E04 E08 E12 E13 restore. Cut {}, graph {}, quarantined {}, uncertain {}, pending audit {}.",
        verified.sequence(),
        head.publication.revision,
        report.quarantined,
        report.uncertain,
        report.pending_audit
    );
}
