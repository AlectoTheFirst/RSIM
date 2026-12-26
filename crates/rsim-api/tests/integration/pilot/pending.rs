//! Synthetic outstanding work at the loss boundary. The original collection
//! was submitted through the signed owner path. The other rows model work
//! from services that must never run during the isolated verification.
use super::*;

const JOBS: [(&str, &str, &str); 10] = [
    ("replace_pin", "rsim_collector", "claimed"),
    ("site_import", "rsim_collector", "queued"),
    ("export", "rsim_api", "queued"),
    ("schedule", "rsim_collector", "queued"),
    ("git_poll", "rsim_git", "retry"),
    ("webhook", "rsim_webhook", "in_flight"),
    ("notification", "rsim_webhook", "unknown"),
    ("maintenance", "rsim_prune", "claimed"),
    ("draft_cleanup", "rsim_api", "retry"),
    ("delegation", "rsim_api", "queued"),
];
pub(super) const COUNT: u64 = JOBS.len() as u64 + 1;

pub(super) async fn seed(site: &Site) {
    for (i, (purpose, service, state)) in JOBS.iter().enumerate() {
        let n = 100 + i as u8;
        let inserted=site.admin.execute(
            "INSERT INTO service_jobs SELECT installation_id,$1,subject_id,NULL,$2,$3,source_epoch,
            approval_revision,$4,$5,expires_at,$6,NULL FROM service_jobs
            WHERE job_id=$7 AND purpose='collect' AND state='queued'",
            &[&&[n;16][..],purpose,service,&&[n;32][..],&&[n;32][..],state,&&[90_u8;16][..]]
        ).await.unwrap();
        assert_eq!(inserted, 1);
    }
}

pub(super) async fn held(db: &destination::Database) {
    let rows = db
        .admin
        .query(
            "SELECT job_id,purpose,service::text,quarantine_reason,source_epoch<i.recovery_epoch
         FROM service_jobs j JOIN installation i USING (installation_id)
         WHERE state='quarantined' ORDER BY job_id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), COUNT as usize);
    let known = std::iter::once(("collect", "rsim_collector", "queued")).chain(JOBS);
    for (i, (row, (task, service, old))) in rows.iter().zip(known).enumerate() {
        let id = if i == 0 { 90 } else { 99 + i as u8 };
        assert_eq!(row.get::<_, Vec<u8>>(0), [id; 16]);
        assert_eq!(row.get::<_, String>(1), task);
        assert_eq!(row.get::<_, String>(2), service);
        assert_eq!(
            row.get::<_, i32>(3),
            if matches!(old, "in_flight" | "unknown") {
                2
            } else {
                1
            }
        );
        assert!(row.get::<_, bool>(4));
    }
    eprintln!(
        "E02 quarantine jobs={COUNT} uncertain=2 assertions={}",
        1 + 5 * rows.len()
    );
}
