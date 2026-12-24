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
