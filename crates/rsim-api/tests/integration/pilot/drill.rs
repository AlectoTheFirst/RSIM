//! Use the approved recovery identity to replay the same status and queries.
use super::*;
use rsim_api::recovery::{Controls, Monitor, Plan, ReaderScope, verify_runtime};
use rsim_inventory::{
    audit,
    authority::Namespace,
    custody::{KeyRef, Purpose},
    recovery::import::Restored,
};
use std::os::unix::fs::MetadataExt;

pub(super) fn plan(
    stage: &replacement::Replacement,
    estate: &Value,
    monitor: &impl Monitor,
    approver: &Ed25519KeyPair,
) -> Plan {
    let t = &stage.target;
    let history = if stage.pass == replacement::Pass::SuccessorDrill {
        3
    } else {
        2
    };
    let c = Controls {
        installation: t.site,
        set: t.set,
        operation: t.operation,
        destination: t.primary,
        primary: t.primary,
        isolation: [t.operation[0] + 8; 16],
        recovery_epoch: t.recovery_epoch,
        publication_counter: t.counter,
        publication_digest: t.successor,
        marker: t.marker,
        not_before_us: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64
            - 1_000_000,
        expires_us: t.expires_at * 1_000_000,
        monitor_key: monitor.verification_key(),
        history_count: history as u64,
        query: serde_json::to_vec(&estate["query"]).unwrap(),
        neighbor_ip: estate["neighbor"]["destination.ip"]
            .as_str()
            .unwrap()
            .into(),
        device: estate["source"]["device"].as_str().unwrap().into(),
        section: estate["source"]["section"].as_str().unwrap().into(),
        interface: estate["row"]["interface"].as_str().unwrap().into(),
        answers: estate["answers"]
            .as_array()
            .unwrap()
            .iter()
            .take(history)
            .rev()
            .take(2)
            .map(|v| serde_json::from_value(v.clone()).unwrap())
            .collect(),
    };
    let bytes = c
        .sign(|m| Ok(approver.sign(m).as_ref().try_into().unwrap()))
        .unwrap();
    Plan::verify(&bytes, public(approver)).unwrap()
}

pub(super) struct Drill<'a> {
    pub stage: &'a replacement::Replacement,
    pub database: &'a destination::Database,
    pub restored: &'a Restored,
    pub plan: &'a Plan,
}

impl Drill<'_> {
    pub async fn verify(
        &self,
        offline: &mut archive::Offline,
        owner: &Ed25519KeyPair,
        monitor: &mut impl Monitor,
        before: &[[u8; 32]],
    ) -> Option<active::Active> {
        let c = self.plan.controls();
        let authority = &self.database.authority;
        let head = self.restored.head();
        let keys = tempfile::tempdir().unwrap();
        let independent = tempfile::tempdir_in("/dev/shm").unwrap();
        let witness = site::mount(keys.path(), "journal-signer");
        let audit_keys = site::mount(keys.path(), "audit-keys");
        let version = match self.stage.pass {
            replacement::Pass::Drill => 2,
            replacement::Pass::Replace => 3,
            replacement::Pass::SuccessorDrill => 5,
        };
        let (witness_pin, _) = offline.deposit(
            &witness,
            KeyRef {
                version,
                ..site::key(Purpose::AuthoritySignature, head.primary)
            },
        );
        let (audit_pin, _) = offline.deposit(
            &audit_keys,
            KeyRef {
                version,
                ..site::key(Purpose::Audit, InstanceId([130; 16]))
            },
        );
        let journal_mount = site::mount(independent.path(), "journal");
        let mut journal = Journal::create(
            journal_mount.clone(),
            site::provider(&witness, &[witness_pin]),
            witness_pin.key,
            Namespace::Recovery(c.isolation),
            head,
        )
        .unwrap();
        let provider = site::provider(&audit_keys, &[audit_pin]);
        let db_path = std::env::var_os("RSIM_TEST_PGDATA").unwrap();
        let config = audit::JournalConfig {
            mount: site::mount(independent.path(), "audit"),
            database_device: fs::metadata(db_path).unwrap().dev(),
            key: audit_pin.key,
            epoch: head.recovery_epoch,
            namespace: if self.stage.target.drill {
                audit::Namespace::Drill(c.isolation)
            } else {
                audit::Namespace::Recovery(c.isolation)
            },
            capacity: 48,
        };
        let mut trail = audit::Journal::create(config.clone(), &provider).unwrap();
        let wrapped = trail.wrapped_key().to_vec();
        let scope = ReaderScope {
            grant: [self.stage.target.operation[0] + 10; 16],
            boot: [self.stage.target.operation[0] + 11; 16],
            destination: c.destination,
            operation: c.operation,
            isolation: c.isolation,
            set: c.set,
            marker: c.marker,
            trust: self.stage.successor.trust(),
        };
        let cfg = self
            .stage
            .successor
            .config(self.stage.read.clone(), self.stage.root.path.clone(), None)
            .unwrap();
        let runtime = runtime(&cfg);
        let mut active = None;
        if !self.stage.target.drill {
            self.database
                .admin
                .batch_execute("UPDATE auth_settings SET local_enabled=false WHERE id=1")
                .await
                .unwrap();
        }
        let evidence = {
            let mut control = self
                .restored
                .control(authority, &mut journal, &mut trail)
                .await
                .unwrap();
            let target = self.plan.target();
            let signature = owner.sign(&control.approval_message(target));
            let credentials = control
                .reset(target, signature.as_ref().try_into().unwrap())
                .await
                .unwrap();
            let token = credentials.verifier.expose();
            let report = self.restored.inventory(authority).await.unwrap();
            assert_eq!(report.quarantined, pending::COUNT);
            assert_eq!(report.uncertain, 2);
            let result = verify_runtime(&mut control, token, self.plan, &runtime, scope, monitor)
                .await
                .unwrap();
            result.validate(self.plan).unwrap();
            assert_eq!(result.allowed, if c.history_count > 2 { 6 } else { 5 });
            assert_eq!(result.denied, 2);
            let expected = before.iter().fold(self.plan.digest(), |prior, body| {
                sha256(&[prior.as_slice(), &200_u16.to_be_bytes(), body].concat())
            });
            let expected = if c.history_count > 2 {
                let gone = 410_u16.to_be_bytes();
                sha256(&[expected.as_slice(), &gone, &sha256(&gone)].concat())
            } else {
                expected
            };
            assert_eq!(result.answers, expected);
            assert!(result.checkpoint == control.checkpoint());
            if !self.stage.target.drill {
                let records = site::mount(offline.root.path(), "audit-replay");
                active = Some(
                    active::activate(
                        self,
                        &mut control,
                        &result,
                        credentials.emergency.expose(),
                        owner,
                        &records,
                    )
                    .await,
                );
            }
            result
        };
        if self.stage.target.drill {
            assert_eq!(
                self.restored
                    .inventory(authority)
                    .await
                    .unwrap()
                    .quarantined,
                pending::COUNT
            );
        }
        let end = trail.checkpoint();
        assert!(end.position >= evidence.checkpoint.position);
        drop(trail);
        let reopened = audit::Journal::open(config, &provider, wrapped, end).unwrap();
        assert!(reopened.checkpoint() == end);
        let checkpoint = journal.checkpoint();
        drop(journal);
        let log = Journal::open(
            journal_mount,
            site::provider(&witness, &[witness_pin]),
            witness_pin.key,
            Namespace::Recovery(c.isolation),
        )
        .unwrap();
        assert!(log.checkpoint() == checkpoint);
        eprintln!(
            "pilot: recovery matched the five live HTTPS responses, denied two requests and reopened both journals"
        );
        active
    }
}
