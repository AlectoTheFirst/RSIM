use rsim_inventory::{
    Db,
    jobs::{self, Job, Outcome, Purpose},
    lease::Lease,
    security::{Digest, Fault, InstanceId, OperationId},
};
use tokio_postgres::Client;

pub async fn claimed_work(admin: &Client, writer: &Db, lease: &Lease) {
    let job = Job {
        id: OperationId([81; 16]),
        subject: InstanceId([8; 16]),
        delegation: None,
        purpose: Purpose::Collect,
        approval_revision: lease.tuple().authorization.revision,
        target: Digest([82; 32]),
        idempotency: Digest([83; 32]),
    };
    admin
        .execute(
            "INSERT INTO service_jobs SELECT installation_id,$1,$2,NULL,'collect',
      'rsim_collector',recovery_epoch,authorization_revision,$3,$4,
      clock_timestamp()+interval '10 minutes','queued',NULL FROM installation",
            &[
                &&job.id.0[..],
                &&job.subject.0[..],
                &&job.target.0[..],
                &&job.idempotency.0[..],
            ],
        )
        .await
        .unwrap();
    admin.batch_execute("INSERT INTO collection_approvals
        SELECT j.installation_id,j.job_id,j.subject_id,u.revision,i.trust_revision,i.policy_version,
            sha256(j.installation_id || j.job_id || j.subject_id || decode(repeat('00',16),'hex') ||
            int4send(10) || j.target_digest || j.idempotency_key || int8send(j.source_epoch) ||
            int8send(j.approval_revision)), NULL,NULL,NULL FROM service_jobs j
            JOIN installation i USING (installation_id) JOIN identity_versions u USING (installation_id,subject_id);
        UPDATE service_jobs SET state='quarantined',quarantine_reason=1;").await.unwrap();
    assert!(matches!(
        jobs::claim(writer, lease, job).await,
        Err(Fault::Forbidden)
    ));
    admin
        .batch_execute(
            "UPDATE service_jobs SET state='queued',quarantine_reason=NULL,source_epoch=2;",
        )
        .await
        .unwrap();
    assert!(matches!(
        jobs::claim(writer, lease, job).await,
        Err(Fault::Forbidden)
    ));
    admin
        .batch_execute("UPDATE service_jobs SET source_epoch=1;")
        .await
        .unwrap();
    assert!(matches!(
        jobs::claim(
            writer,
            lease,
            Job {
                target: Digest([95; 32]),
                ..job
            }
        )
        .await,
        Err(Fault::Forbidden)
    ));
    let (a, b) = tokio::join!(
        jobs::claim(writer, lease, job),
        jobs::claim(writer, lease, job)
    );
    let claim = match (a, b) {
        (Ok(c), Err(Fault::Forbidden)) | (Err(Fault::Forbidden), Ok(c)) => c,
        _ => panic!("only one worker can claim the job"),
    };
    assert_eq!(claim.check(), Err(Fault::Forbidden));
    jobs::start(writer, &claim).await.unwrap();
    claim.check().unwrap();
    assert_eq!(jobs::start(writer, &claim).await, Err(Fault::Forbidden));
    jobs::finish(writer, &claim, Outcome::Unknown)
        .await
        .unwrap();
    assert_eq!(claim.check(), Err(Fault::Forbidden));
    assert!(matches!(
        jobs::claim(writer, lease, job).await,
        Err(Fault::Forbidden)
    ));
    let row = admin
        .query_one(
            "SELECT j.state, array_agg(e.kind ORDER BY e.position)
        FROM service_jobs j JOIN audit_events e ON j.job_id=e.operation_id
        WHERE j.job_id=$1 GROUP BY j.state",
            &[&&job.id.0[..]],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, &str>(0), "unknown");
    assert_eq!(row.get::<_, Vec<String>>(1), ["allow", "intent", "unknown"]);
    println!(
        "E02 quarantine, old epoch and wrong target denied, 1 of 2 claimants, 1 intent, 0 replays"
    );
}
