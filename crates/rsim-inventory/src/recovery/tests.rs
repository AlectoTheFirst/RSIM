use super::*;
use crate::{
    audit::JournalConfig,
    custody::{
        self, Approval, ApprovalPolicy, Custodian, FileProvider, Inventory, KeyMaterial, KeyRef,
        Purpose, Recipient, Status,
    },
    security::{InstallationId, InstanceId},
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

fn key() -> Ed25519KeyPair {
    Ed25519KeyPair::generate().unwrap()
}
fn public(key: &Ed25519KeyPair) -> [u8; 32] {
    key.public_key().as_ref().try_into().unwrap()
}

#[test]
fn ordered_evidence_survives_restarts_and_the_drill_stops_at_verification() {
    for purpose in [RecoveryOperation::Drill, RecoveryOperation::ReplaceSite] {
        let directory = tempfile::tempdir().unwrap();
        let private = tempfile::tempdir().unwrap();
        let site = InstallationId([1; 16]);
        let operation = OperationId([2; 16]);
        let destination = InstanceId([3; 16]);
        let audit = KeyRef {
            installation: site,
            purpose: Purpose::Audit,
            recipient: destination,
            id: [4; 32],
            version: 1,
        };
        let signer = key();
        let custodian = Custodian {
            id: InstanceId([5; 16]),
            verification_key: public(&signer),
        };
        let recipient = Recipient::new(
            KeyRef {
                purpose: Purpose::Recovery,
                id: [6; 32],
                ..audit
            },
            [29; 32],
        )
        .unwrap();
        let mount = custody::fixture_mount(private.path().to_owned());
        let pin = mount
            .provision(audit, recipient, custodian, |record| {
                Ok(signer
                    .sign(&record.receipt_message())
                    .as_ref()
                    .try_into()
                    .unwrap())
            })
            .unwrap();
        let mut inventory = Inventory::new(site);
        inventory.register(pin, Status::Active).unwrap();
        let provider = FileProvider::open(mount, inventory).unwrap();
        let cfg = JournalConfig {
            mount: custody::fixture_mount(directory.path().to_owned()),
            database_device: 0,
            key: audit,
            epoch: 3,
            namespace: if purpose == RecoveryOperation::Drill {
                Namespace::Drill(operation.0)
            } else {
                Namespace::Recovery(operation.0)
            },
            capacity: 8,
        };
        let keys = [key(), key(), key(), key()];
        let witnesses = Witnesses {
            infrastructure: public(&keys[0]),
            custody: public(&keys[1]),
            operator: public(&keys[2]),
            verifier: public(&keys[3]),
        };
        let release = ReleaseRequest {
            installation: site,
            operation,
            destination,
            purpose,
            set: Digest([7; 32]),
            nonce: [8; 32],
            expires_at: 700,
        };
        let records = [recipient
            .escrow(
                KeyRef {
                    purpose: Purpose::Backup,
                    id: [9; 32],
                    ..audit
                },
                &KeyMaterial::generate().unwrap(),
            )
            .unwrap()];
        let approvals = [Approval {
            signer: custodian.id,
            signature: signer
                .sign(&release.message(&records).unwrap())
                .as_ref()
                .try_into()
                .unwrap(),
        }];
        let approved = VerifiedRelease::verify(
            &ApprovalPolicy::Owner(custodian),
            release,
            &records,
            &approvals,
            100,
        )
        .unwrap();
        let mut journal = Journal::create(cfg.clone(), &provider).unwrap();
        let wrapped = journal.wrapped_key().to_vec();
        let mut history = Vec::new();
        let count = if purpose == RecoveryOperation::Drill {
            6
        } else {
            8
        };
        for (i, &step) in ORDER.iter().take(count).enumerate() {
            let time = 100 + i as u64;
            let mut session =
                Controller::open(&mut journal, &approved, witnesses, &history, time).unwrap();
            assert_eq!(session.next_step(), Some(step));
            let mut proof = Outcome {
                step,
                previous: session.input(),
                observed: time,
                evidence: step
                    .required()
                    .iter()
                    .map(|&item| (item, [item as u8; 32]))
                    .collect(),
                signature: [0; 64],
            };
            let key = keys
                .iter()
                .find(|k| public(k) == witnesses.key(step))
                .unwrap();
            proof.signature = key
                .sign(&proof.message().unwrap())
                .as_ref()
                .try_into()
                .unwrap();
            for index in 0..proof.evidence.len() {
                let saved = proof.evidence[index].1;
                proof.evidence[index].1 = [0; 32];
                assert_eq!(session.advance(&proof, time).err(), Some(Fault::Integrity));
                proof.evidence[index].1 = saved;
            }
            assert_eq!(
                session.advance(&proof, time - 1).err(),
                Some(Fault::Forbidden)
            );
            let checkpoint = session.advance(&proof, time).unwrap();
            assert!(session.advance(&proof, time).is_err());
            drop(journal);
            journal = Journal::open(cfg.clone(), &provider, wrapped.clone(), checkpoint).unwrap();
            assert!(Controller::open(&mut journal, &approved, witnesses, &history, time).is_err());
            history.push(proof);
        }
        let mut finished =
            Controller::open(&mut journal, &approved, witnesses, &history, 120).unwrap();
        assert_eq!(finished.next_step(), None);
        assert!(finished.advance(&history[0], 120).is_err());
        assert!(Controller::open(&mut journal, &approved, witnesses, &history, 700).is_err());
        history[0].signature[0] ^= 1;
        assert!(Controller::open(&mut journal, &approved, witnesses, &history, 120).is_err());
    }
}
