//! A fresh fixture administrator supplies approvals. The collector has only
//! owner procedures, a scoped live lease and the signed test graph.
use super::security_b03_e01::TestWatchdog;
use rsim_inventory::{
    Db,
    authority::Journal,
    custody::FileProvider,
    device_trust::{Candidate, Identity, Transport, Update, commit, load, read, reconcile},
    jobs::{self, Job, Purpose},
    lease::{Lease, Request, acquire_lease},
    security::{Digest, Fault, InstanceId, OperationId},
};
use rsim_store::{
    HaSetting,
    codec::{
        Scope, sha256,
        trust::{Policy, Protocol, Target},
    },
    immutable::Access,
};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio_postgres::Client;

const APPROVER: InstanceId = InstanceId([9; 16]);

async fn queue(admin: &Client, job: Job) {
    admin
        .execute(
            "INSERT INTO service_jobs SELECT installation_id,$1,$2,NULL,'replace_pin',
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
    admin.execute(
        "INSERT INTO collection_approvals
        SELECT j.installation_id,j.job_id,j.subject_id,u.revision,i.trust_revision,i.policy_version,
            sha256(j.installation_id || j.job_id || j.subject_id || decode(repeat('00',16),'hex') ||
            int4send(12) || j.target_digest || j.idempotency_key || int8send(j.source_epoch) ||
            int8send(j.approval_revision)), NULL,NULL,NULL FROM service_jobs j
            JOIN installation i USING (installation_id) JOIN identity_versions u USING (installation_id,subject_id)
            WHERE j.job_id=$1", &[&&job.id.0[..]]
    ).await.unwrap();
}

pub async fn approved_replacement(
    admin: &Client,
    writer: &Db,
    authority: &Db,
    journal: &mut Journal,
    initial: &Lease,
    publisher: Arc<FileProvider>,
    roots: &impl Access,
) {
    admin
        .batch_execute(
            "INSERT INTO users (name,password_hash,tier_id)
            SELECT 'trust-approver','$argon2id$fixture',id FROM access_tiers WHERE name='admin';
         INSERT INTO identity_versions (installation_id,subject_id,user_id,revision,enabled)
            SELECT installation_id,decode(repeat('09',16),'hex'),id,1,true FROM installation,users
            WHERE name='trust-approver';",
        )
        .await
        .unwrap();
    let inventory_version = admin
        .query_one("SELECT version FROM inventory_version WHERE only_row", &[])
        .await
        .unwrap()
        .get::<_, i64>(0) as u64;
    let request = Request {
        service: "rsim_collector",
        instance: initial.instance(),
        boot: initial.boot(),
        key: initial.key(),
        max_age: Duration::from_secs(60),
    };
    let mut lease = initial.clone();
    let mut previous_policy = None;
    let ssh = Identity::for_pin("router", Transport::Ssh, "192.0.2.1:22", Digest([18; 32]));
    let tls = Identity::for_pin("web", Transport::Tls, "192.0.2.2:443", Digest([20; 32]));
    let tls_pin = "a1".repeat(32);
    let old = Digest(sha256(b"test SSH A"));
    let web = Digest(sha256(tls_pin.as_bytes()));
    let new = Digest(sha256(b"test SSH B"));
    let generation = roots.generation(Scope::Generation, [5; 32]).unwrap();
    let rows = [
        (
            ssh,
            None,
            old,
            "router",
            Protocol::Ssh,
            "192.0.2.1:22",
            "test SSH A",
        ),
        (
            tls,
            None,
            web,
            "web",
            Protocol::Tls,
            "192.0.2.2:443",
            tls_pin.as_str(),
        ),
        (
            ssh,
            Some(old),
            new,
            "router",
            Protocol::Ssh,
            "192.0.2.1:22",
            "test SSH B",
        ),
    ];
    let mut record = Policy {
        revision: 0,
        targets: BTreeMap::new(),
    };
    for (i, (identity, previous_pin, approved_pin, device, transport, address, key)) in
        rows.into_iter().enumerate()
    {
        let before = lease.tuple();
        record.revision = before.trust_revision + 1;
        record.targets.insert(
            device.to_owned(),
            Target {
                endpoint: identity.endpoint.0,
                aliases: vec![format!("{device}.example")],
                ha: HaSetting::None,
                ca: Some([10; 32]),
                pins: BTreeMap::from([((transport, address.to_owned()), key.to_owned())]),
                host_key: None,
                history: [100 + i as u8; 32],
            },
        );
        let canonical = record.encode().unwrap();
        let policy = Digest(sha256(&canonical));
        let update = Update {
            identity,
            inventory_version,
            previous_pin,
            approved_pin,
            previous_policy,
            history: Digest([100 + i as u8; 32]),
            approver: APPROVER,
        };
        let candidate = Candidate::seal(update, &record, &generation).unwrap();
        let job = Job {
            id: OperationId([101 + i as u8; 16]),
            subject: InstanceId([8; 16]),
            delegation: None,
            purpose: Purpose::ReplacePin,
            approval_revision: before.authorization.revision,
            target: candidate.target(before).unwrap(),
            idempotency: Digest([110 + i as u8; 32]),
        };
        let transition = candidate.transition(before, job).unwrap();
        assert!(
            candidate
                .transition(
                    before,
                    Job {
                        subject: APPROVER,
                        ..job
                    }
                )
                .is_err()
        );
        assert!(
            candidate
                .transition(
                    before,
                    Job {
                        target: Digest([121; 32]),
                        ..job
                    }
                )
                .is_err()
        );
        assert!(matches!(
            read(writer, &lease, identity, policy, roots).await,
            Err(Fault::Forbidden)
        ));
        queue(admin, job).await;
        let claim = jobs::claim(writer, &lease, job).await.unwrap();
        jobs::start(writer, &claim).await.unwrap();
        assert!(matches!(
            commit(writer, authority, journal, &claim, &candidate).await,
            Err(Fault::Forbidden)
        ));
        assert!(journal.head() == before);
        admin.execute(
            "INSERT INTO authority_approvals SELECT installation_id,$1,$2,$3,authorization_revision,
                clock_timestamp(),clock_timestamp()+interval '3 minutes',NULL FROM installation",
            &[&&job.id.0[..],&&APPROVER.0[..],&&transition.change.0[..]]
        ).await.unwrap();
        if previous_pin.is_some() {
            admin
                .execute(
                    "UPDATE identity_versions SET enabled=false WHERE subject_id=$1",
                    &[&&APPROVER.0[..]],
                )
                .await
                .unwrap();
            assert!(matches!(
                commit(writer, authority, journal, &claim, &candidate).await,
                Err(Fault::Forbidden)
            ));
            assert!(journal.head() == before);
            admin
                .execute(
                    "UPDATE identity_versions SET enabled=true WHERE subject_id=$1",
                    &[&&APPROVER.0[..]],
                )
                .await
                .unwrap();
        }
        let receipt = commit(writer, authority, journal, &claim, &candidate)
            .await
            .unwrap();
        assert!(receipt == transition.successor.authorization);
        assert!(journal.head() == transition.successor);
        assert!(lease.check().is_err());
        assert!(claim.check().is_err());
        let checkpoint = journal.checkpoint();
        assert!(reconcile(authority, journal, transition).await.unwrap() == receipt);
        assert!(journal.checkpoint() == checkpoint);
        lease = acquire_lease(
            authority,
            journal,
            publisher.clone(),
            Arc::new(TestWatchdog),
            request,
        )
        .await
        .unwrap();
        assert!(jobs::claim(writer, &lease, job).await.is_err());
        assert!(read(writer, &lease, identity, policy, roots).await.unwrap() == approved_pin);
        assert!(
            read(writer, &lease, ssh, policy, roots).await.unwrap()
                == if i == 2 { new } else { old }
        );
        let restored = load(writer, &lease, identity, policy, roots, inventory_version)
            .await
            .unwrap();
        assert_eq!(restored.encode().unwrap(), canonical);
        assert!(matches!(
            load(
                writer,
                &lease,
                identity,
                policy,
                roots,
                inventory_version + 1
            )
            .await,
            Err(Fault::Forbidden)
        ));
        if i > 0 {
            assert!(read(writer, &lease, tls, policy, roots).await.unwrap() == web);
        }
        for changed in [
            Identity {
                endpoint: Digest([71; 32]),
                ..identity
            },
            Identity {
                device: InstanceId([72; 16]),
                ..identity
            },
            Identity {
                transport: if identity.transport == Transport::Ssh {
                    Transport::Tls
                } else {
                    Transport::Ssh
                },
                ..identity
            },
        ] {
            assert!(matches!(
                read(writer, &lease, changed, policy, roots).await,
                Err(Fault::Forbidden)
            ));
        }
        if let Some(prior) = previous_policy {
            assert!(matches!(
                read(writer, &lease, identity, prior, roots).await,
                Err(Fault::Forbidden)
            ));
        }
        previous_policy = Some(policy);
    }
    let count=admin.query_one(
        "SELECT count(*) FROM device_trust d JOIN trust_evidence e USING (installation_id,revision,operation_id)
         JOIN authority_approvals p USING (installation_id,operation_id,approver_id)
         JOIN authority_history h USING (installation_id,operation_id) JOIN service_jobs j
         ON j.installation_id=h.installation_id AND j.job_id=h.operation_id
         WHERE p.consumed_at IS NOT NULL AND p.change_digest=h.change_digest AND h.kind='trust'
         AND j.state='completed' AND j.target_digest=h.target_digest AND
         (SELECT array_agg(a.kind ORDER BY a.position) FROM audit_events a
          WHERE a.operation_id=h.operation_id)=ARRAY['allow','intent','completed']",
        &[]
    ).await.unwrap().get::<_,i64>(0);
    assert_eq!(count, 3);
    println!(
        "E02 SSH and TLS enrolled, replacement witnessed once, 3 approvals consumed. Missing, stale, changed and inactive approvals denied"
    );
}
