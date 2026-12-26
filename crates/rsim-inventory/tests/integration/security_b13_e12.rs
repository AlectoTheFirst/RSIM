use tokio_postgres::Client;

pub async fn cut(
    admin: &Client,
    backup: &Client,
    lease: &[u8],
    instance: &[u8],
    boot: &[u8],
    pin: &[u8],
) {
    // E08 deliberately leaves both fixture clocks overdue. Undo that
    // injected time shift for this independent positive control.
    let clocks = admin
        .execute(
            "UPDATE audit_cursors SET last_confirmed=last_confirmed+interval '61 minutes'
            WHERE last_confirmed<clock_timestamp()-interval '60 minutes'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(clocks, 2);
    let before: String = backup
        .query_one(
            "SELECT i::text FROM public.verify_authority($1) i",
            &[&&[1u8; 16][..]],
        )
        .await
        .unwrap()
        .get(0);
    backup
        .batch_execute(
            "BEGIN; SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1500ms';
        SET LOCAL transaction_timeout='2s'; SET LOCAL synchronous_commit=on",
        )
        .await
        .unwrap();
    let row = backup
        .query_one(
            "SELECT * FROM public.cut_backup($1::text::public.installation,
        $2,$3,$4,sha256('backup'::bytea),1,$5,$6,$7,$8)",
            &[
                &before,
                &lease,
                &instance,
                &boot,
                &pin,
                &&[152u8; 16][..],
                &&[153u8; 16][..],
                &&[154u8; 16][..],
            ],
        )
        .await
        .unwrap();
    let sequence: i64 = row.get(0);
    let digest: Vec<u8> = row.get(1);
    assert_eq!(sequence, 1);
    backup.batch_execute("COMMIT").await.unwrap();
    let blocked = admin
        .batch_execute("UPDATE inventory_version SET version=version+1")
        .await
        .unwrap_err();
    assert_eq!(blocked.code().unwrap().code(), "40001");
    backup
        .batch_execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .unwrap();
    let cut = "SELECT public.snapshot_marker($1,$2,$3)";
    let params: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&&[1u8; 16][..], &sequence, &pin];
    assert_eq!(
        backup
            .query_one(cut, params)
            .await
            .unwrap()
            .get::<_, Vec<u8>>(0),
        digest
    );
    let exported: String = backup
        .query_one("SELECT pg_export_snapshot()", &[])
        .await
        .unwrap()
        .get(0);
    assert!(exported.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'));
    assert!(
        backup
            .query_one(
                "SELECT pg_advisory_unlock(8247051261118606967::bigint)",
                &[]
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
    );
    // The test changes an unrelated setting after releasing the short fence.
    admin
        .batch_execute("UPDATE collection_settings SET history_days=history_days WHERE id")
        .await
        .unwrap();
    admin
        .batch_execute(&format!(
            "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET TRANSACTION SNAPSHOT '{exported}'"
        ))
        .await
        .unwrap();
    let row=admin.query_one("SELECT m.inventory_at_cut=v.version, m.activity_position=a.tail, s.state,
        e.marker_digest FROM recovery_markers m JOIN backup_sets s USING (installation_id,set_sequence)
        JOIN backup_exports e USING (installation_id,set_sequence) JOIN audit_cursors a USING (installation_id)
        CROSS JOIN inventory_version v WHERE a.stream='activity' AND v.only_row",&[]).await.unwrap();
    assert!(row.get::<_, bool>(0) && row.get::<_, bool>(1));
    assert_eq!(row.get::<_, &str>(2), "copying");
    assert_eq!(row.get::<_, Vec<u8>>(3), digest);
    admin.batch_execute("COMMIT").await.unwrap();
    backup.batch_execute("COMMIT").await.unwrap();
    println!(
        "E12 marker 1, attempt blocked during cut, exported snapshot matched, incomplete set ineligible"
    );
}

#[cfg(target_os = "linux")]
pub async fn export(
    admin: &Client,
    config: tokio_postgres::Config,
    ca: &str,
    authority: &rsim_inventory::Db,
    journal: &rsim_inventory::authority::Journal,
    (source, graph, roots): (
        &rsim_store::immutable::Store,
        &rsim_store::immutable::StagedGraph,
        &impl rsim_store::immutable::Access,
    ),
    (publisher, signer, authority_file): (
        &rsim_inventory::custody::FileProvider,
        rsim_inventory::custody::KeyRef,
        &std::path::Path,
    ),
) {
    use super::{
        security_b02_e05::issue,
        security_b03_e01::{TestWatchdog, device},
        security_b09_e01::{key, provision, service},
    };
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use rsim_inventory::{
        backup::{Archive, Cut, Dump, Receipt, Target},
        custody::{ApprovalPolicy, Custodian, OfflineDevice, Purpose},
        lease::{Request, acquire_lease},
        publication::{Operation, PinKind, Selector, pin_publication},
        security::{InstanceId, OperationId},
    };
    use rsim_store::immutable::Store;
    use std::{io::Write, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc, time::Duration};

    admin
        .batch_execute(
            "GRANT CONNECT ON DATABASE rsim_graph TO rsim_backup,rsim_dump;
        UPDATE inventory_version SET version=version+1",
        )
        .await
        .unwrap();
    let (backup, _login) = service(admin, config.clone(), ca, "rsim_backup").await;
    let private = tempfile::tempdir().unwrap();
    let staging = tempfile::tempdir().unwrap();
    let recovery = tempfile::tempdir().unwrap();
    let store = Store::open(&device(&staging).path).unwrap();
    let instance = InstanceId([115; 16]);
    let root = key(Purpose::Backup, 116, instance);
    let sign = key(Purpose::SetSignature, 117, instance);
    let provider = Arc::new(provision(&private, &[root, sign])());
    let archive = Ed25519KeyPair::generate().unwrap();
    let owner = Ed25519KeyPair::generate().unwrap();
    admin
        .execute(
            "INSERT INTO installation_policy SELECT installation_id,$1 FROM installation",
            &[&owner.public_key().as_ref()],
        )
        .await
        .unwrap();
    let owner_id = InstanceId([118; 16]);
    let policy = ApprovalPolicy::Owner(Custodian {
        id: owner_id,
        verification_key: owner.public_key().as_ref().try_into().unwrap(),
    });
    let (recovery_pin, recipient) =
        OfflineDevice::<fn() -> Result<u64, rsim_inventory::custody::Error>>::provision(
            &device(&recovery),
            key(Purpose::Recovery, 119, owner_id),
            &policy,
        )
        .unwrap();
    for grant in [root, sign] {
        let code = grant.purpose as i32;
        admin.execute("INSERT INTO key_versions SELECT installation_id,$1,1,$2,$3,'active',sha256($1) FROM installation",
            &[&&grant.id[..],&code,&&instance.0[..]]).await.unwrap();
        admin
            .execute(
                "INSERT INTO service_grants SELECT installation_id,'rsim_backup',$1,subject_id,$2,
            $3,$4,1,clock_timestamp()+interval '10 minutes',false FROM identity_versions",
                &[&&instance.0[..], &&[120u8; 16][..], &code, &&grant.id[..]],
            )
            .await
            .unwrap();
    }
    let request = |key| Request {
        service: "rsim_backup",
        instance,
        boot: InstanceId([121; 16]),
        key,
        max_age: Duration::from_secs(60),
    };
    let access = acquire_lease(
        authority,
        journal,
        provider.clone(),
        Arc::new(TestWatchdog),
        request(root),
    )
    .await
    .unwrap();
    let signing = acquire_lease(
        authority,
        journal,
        provider.clone(),
        Arc::new(TestWatchdog),
        request(sign),
    )
    .await
    .unwrap();
    let op = |n: u8| Operation {
        id: OperationId([n; 16]),
        decision: [n + 1; 16],
        outcome: [n + 2; 16],
    };
    let bind = || {
        pin_publication(
            &backup,
            &access,
            PinKind::Backup,
            Selector::Current,
            *graph.trust(),
        )
    };
    let interrupted = Cut::begin(&backup, bind().await.unwrap(), op(122))
        .await
        .unwrap();
    drop(interrupted);
    let mut pass = tempfile::NamedTempFile::new().unwrap();
    writeln!(
        pass,
        "*:*:rsim_graph:rsim_dump:{}",
        issue(admin, "rsim_dump").await
    )
    .unwrap();
    pass.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o400))
        .unwrap();
    let pg_dump = std::env::var_os("RSIM_TEST_PG_DUMP")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/lib/postgresql/17/bin/pg_dump"));
    let ca_path = PathBuf::from(std::env::var_os(rsim_inventory::CA_FILE_VAR).unwrap());
    let dump = Dump {
        executable: &pg_dump,
        ca: &ca_path,
        passfile: pass.path(),
    };
    super::security_b14_restore::pending(admin).await;
    let cut = Cut::begin(&backup, bind().await.unwrap(), op(125))
        .await
        .unwrap();
    admin
        .batch_execute("UPDATE inventory_version SET version=version+1")
        .await
        .unwrap();
    let target = Target {
        store: &store,
        recipient,
        signing_lease: &signing,
        signer: &provider,
        archive_key: archive.public_key().as_ref().try_into().unwrap(),
    };
    let sealed = Archive {
        source,
        graph,
        target,
    }
    .copy(cut, &dump)
    .await
    .unwrap();
    assert_eq!(sealed.sequence(), 2);
    let sign_request = |msg: &[u8]| archive.sign(msg).as_ref().try_into().unwrap();
    let ask = sealed.request();
    let mut receipt = Receipt {
        set: sign_request(&ask.set),
        escrow: sign_request(&ask.escrow),
    };
    receipt.set[0] ^= 1;
    assert!(sealed.record_copy(&backup, &receipt).await.is_err());
    receipt.set[0] ^= 1;
    sealed.record_copy(&backup, &receipt).await.unwrap();
    use rsim_inventory::{
        backup::{Package, SetTrust},
        custody::{Approval, RecoveryOperation, ReleaseDevice, ReleaseRequest},
        security::Digest,
    };
    let mut trusted = SetTrust {
        recipient,
        signing_key: signing.verification_key().unwrap(),
        archive_key: archive.public_key().as_ref().try_into().unwrap(),
        digest: sealed.digest(),
        sequence: 1,
    };
    assert!(Package::authenticate(&store, &trusted, &receipt).is_err());
    trusted.sequence = 2;
    let package = Package::authenticate(&store, &trusted, &receipt).unwrap();
    let destination = InstanceId([129; 16]);
    let offline = OfflineDevice::open(device(&recovery), recovery_pin, policy, destination, || {
        Ok(101)
    })
    .unwrap();
    let release = ReleaseRequest {
        installation: root.installation,
        set: Digest(sealed.digest()),
        operation: OperationId([130; 16]),
        purpose: RecoveryOperation::Drill,
        destination,
        nonce: [131; 32],
        expires_at: 120,
    };
    let records = std::slice::from_ref(package.escrow());
    let approvals = [Approval {
        signer: owner_id,
        signature: owner
            .sign(&release.message(records).unwrap())
            .as_ref()
            .try_into()
            .unwrap(),
    }];
    let recovered = offline.release(release, records, &approvals).unwrap();
    assert!(offline.release(release, records, &approvals).is_err());
    let verified = package
        .inspect(
            &recovered[0],
            graph.trust(),
            journal.head().publication,
            roots,
        )
        .unwrap();
    let expected = admin
        .query_one(
            "SELECT marker_digest FROM backup_exports WHERE set_sequence=2",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(verified.marker(), expected.get::<_, &[u8]>(0));
    assert!(verified.dump_length() > 5);
    assert_eq!(
        verified.graph().references().count(),
        graph.references().count()
    );
    verified.stream(&mut std::io::sink()).unwrap();
    super::security_b14_restore::restore(
        config.clone(),
        ca,
        &verified,
        &owner,
        (roots, &store, publisher, signer),
        authority_file,
    )
    .await;
    let rows=admin.query("SELECT state, inventory_at_cut, inventory_at_collection, envelope_digest,restore_proof
        FROM recovery_markers JOIN backup_sets USING(installation_id,set_sequence) ORDER BY set_sequence",&[]).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get::<_, &str>(0), "copying");
    assert_eq!(rows[1].get::<_, &str>(0), "copied");
    assert!(rows[1].get::<_, i64>(1) > rows[1].get::<_, i64>(2));
    assert_eq!(rows[1].get::<_, &[u8]>(3), sealed.digest());
    assert!(rows[1].get::<_, Option<Vec<u8>>>(4).is_none());
    assert_eq!(
        admin
            .query_one("SELECT count(*) FROM graph_pins WHERE kind='backup'", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        2
    );
    println!("E12 pg_dump 17, 1 interrupted set, 1 signed copy, 2 retained pins, 0 eligible");
}
