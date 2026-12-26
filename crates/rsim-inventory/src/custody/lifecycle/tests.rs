use super::*;
use crate::{
    custody::provision::Deposit,
    rotation::{Checkpoints, provider::Transition},
    runtime::Version,
    security::OperationId,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_store::codec::{Generation, Purpose as Payload, Scope, WrappedGeneration};
use std::sync::atomic::{AtomicBool, Ordering};

struct Memory {
    key: KeyRef,
    root: KeyMaterial,
    up: AtomicBool,
}
impl Provider for Memory {
    fn validate(&self, key: KeyRef) -> Result<()> {
        if !self.up.load(Ordering::Acquire) {
            return Err(Error::ProviderUnavailable);
        }
        if key != self.key {
            return Err(Error::MissingVersion);
        }
        Ok(())
    }
    fn wrap(&self, key: KeyRef, b: Binding, material: &KeyMaterial) -> Result<Vec<u8>> {
        self.validate(key)?;
        self.root.wrap(key, b, material)
    }
    fn unwrap(&self, key: KeyRef, b: Binding, envelope: &[u8]) -> Result<KeyMaterial> {
        self.validate(key)?;
        self.root.unwrap(key, b, envelope)
    }
}
fn slot(n: u8) -> Slot {
    Slot {
        site: [7; 16],
        purpose: Purpose::Store as u8,
        recipient: [8; 16],
        id: [n; 32],
        version: n as u64,
    }
}
fn record(slot: Slot, pin: Pin, escrow: Archived) -> VersionRecord {
    VersionRecord {
        slot,
        fingerprint: Id(pin.fingerprint.0),
        status: Status::Active,
        escrow: Some(escrow),
        copies: vec![],
        opens: vec![],
    }
}
fn wrapped(pin: Pin, b: Binding, envelope: Vec<u8>) -> WrappedGeneration {
    WrappedGeneration {
        key_id: pin.key.id,
        key_version: pin.key.version,
        recipient: pin.key.recipient.0,
        generation: b.object,
        envelope,
    }
}

#[test]
fn file_to_memory_and_back_resumes_with_verified_coverage() {
    let root = tempfile::tempdir().unwrap();
    let mount = fixture_mount(root.path().to_path_buf());
    let tmp = tempfile::tempdir().unwrap();
    let progress = fixture_mount(tmp.path().to_path_buf());
    let archive = Ed25519KeyPair::generate().unwrap();
    let verifier = Custodian {
        id: InstanceId([9; 16]),
        verification_key: archive.public_key().as_ref().try_into().unwrap(),
    };
    let recovery_key = Slot {
        purpose: Purpose::Recovery as u8,
        ..slot(5)
    }
    .key()
    .unwrap();
    let raw = KeyMaterial::generate().unwrap();
    let recipient = raw.recipient(recovery_key).unwrap();
    let recovery = Recovery {
        site: recovery_key.installation.0,
        recipient: recovery_key.recipient.0,
        root: Version::from(Pin::new(recovery_key, &raw)),
        public_key: recipient.public_key(),
    };
    let signed = |s, escrow: &Escrow| Archived {
        deposit: Deposit::new(s, recovery, escrow).unwrap(),
        signature: archive.sign(&escrow.receipt_message()).as_ref().to_vec(),
    };
    let file = |s: Slot| {
        let mut receipt = None;
        let p = mount
            .provision(s.key().unwrap(), recipient, verifier, |e| {
                let ar = signed(s, e);
                let sig = ar.signature.as_slice().try_into().unwrap();
                receipt = Some(ar);
                Ok(sig)
            })
            .unwrap();
        (p, record(s, p, receipt.unwrap()))
    };
    let (a, first) = file(slot(1));
    let (c, last) = file(slot(3));
    let middle = Memory {
        key: slot(2).key().unwrap(),
        root: KeyMaterial::generate().unwrap(),
        up: AtomicBool::new(true),
    };
    let escrow = recipient.escrow(middle.key, &middle.root).unwrap();
    let b = escrow.pin;
    let mut survey = Survey {
        site: [7; 16],
        archive: verifier.verification_key,
        recovery,
        media: MEDIA.into_iter().map(|m| (m, Id([70; 32]))).collect(),
        versions: vec![first, record(slot(2), b, signed(slot(2), &escrow)), last],
        required: vec![slot(1), slot(2), slot(3)],
        suspected: vec![],
    };
    let checkpoints = |n| {
        Checkpoints::open(
            progress.clone(),
            OperationId([n; 16]),
            Digest([n; 32]),
            None,
        )
        .unwrap()
    };
    let backend = |p: Pin, status: Status| {
        let mut inv = Inventory::new(p.key.installation);
        inv.register(p, status).unwrap();
        FileProvider::open(mount.clone(), inv).unwrap()
    };
    let local = backend(a, Status::Active);
    let binding = Binding {
        object: [21; 32],
        version: 1,
    };
    let generation = KeyMaterial::generate().unwrap();
    let envelope = local.wrap(a.key, binding, &generation).unwrap();
    let start = wrapped(a, binding, envelope);
    let sealed = generation.with_bytes(|k| {
        Generation::new([7; 16], binding.object, Scope::Generation, k)
            .unwrap()
            .seal(Payload::RawSection, b"synthetic configuration")
            .unwrap()
    });
    let stage = |survey: &Survey| Transition::begin(a, b, survey, checkpoints(11)).unwrap();
    let extracted = local.unwrap(a.key, binding, &start.envelope).unwrap();
    let moved = stage(&survey)
        .move_wrap(a.key, b.key, &middle, &start, binding, &extracted)
        .unwrap();
    middle.up.store(false, Ordering::Release);
    assert!(
        stage(&survey)
            .move_wrap(a.key, b.key, &middle, &start, binding, &extracted)
            .is_err()
    );
    middle.up.store(true, Ordering::Release);
    assert_eq!(
        stage(&survey)
            .move_wrap(a.key, b.key, &middle, &start, binding, &extracted)
            .unwrap(),
        moved
    );
    drop(local);
    let check = |key: &KeyMaterial| {
        key.with_bytes(|k| {
            let g = Generation::new([7; 16], binding.object, Scope::Generation, k).unwrap();
            assert_eq!(
                &*g.open(&sealed.reference, &sealed.payload, &sealed.wrap, 512)
                    .unwrap(),
                b"synthetic configuration"
            );
        })
    };
    let material = middle.unwrap(b.key, binding, &moved).unwrap();
    check(&material);
    let next = backend(c, Status::Active);
    let old = wrapped(b, binding, moved);
    let back = || Transition::begin(b, c, &survey, checkpoints(12)).unwrap();
    let replacement = back()
        .move_wrap(b.key, c.key, &next, &old, binding, &material)
        .unwrap();
    assert_eq!(
        back()
            .move_wrap(b.key, c.key, &next, &old, binding, &material)
            .unwrap(),
        replacement
    );
    let retiring = back().replacement(&next, [22; 32]).unwrap();
    assert!(retiring.with_bytes(|r| {
        back()
            .replacement(&next, [22; 32])
            .unwrap()
            .with_bytes(|k| k == r)
    }));
    assert!(retiring.with_bytes(|r| generation.with_bytes(|k| k != r)));
    middle.up.store(false, Ordering::Release);
    let cold = backend(c, Status::ReadOnly);
    check(&cold.unwrap(c.key, binding, &replacement).unwrap());
    assert!(cold.unwrap(a.key, binding, &start.envelope).is_err());
    assert!(
        backend(a, Status::RecoveryOnly)
            .unwrap(a.key, binding, &start.envelope)
            .is_err()
    );
    survey.versions[0].copies.push(Dependency {
        medium: Medium::HistoricalWrap,
        object: [25; 32],
    });
    survey.versions[0].opens.push(slot(2));
    survey.versions[1].opens.push(slot(3));
    survey.versions[2].copies.push(Dependency {
        medium: Medium::Backup,
        object: [26; 32],
    });
    survey.suspected.push(slot(1));
    let report = survey.report(None).unwrap();
    assert_eq!(report.exposed.len(), 3);
    assert!(report.quarantine.contains(&Id([26; 32])));
    assert!(
        report
            .disposal_review(a.key, Id([51; 32]), Id([52; 32]))
            .is_err()
    );
    assert!(report.recovery_ready().is_err());
    survey.suspected.clear();
    let valid = survey.versions[2].escrow.take().unwrap();
    let incomplete = survey.report(None).unwrap();
    assert!(incomplete.unrecoverable.contains(&Id([26; 32])));
    assert_eq!(incomplete.recovery_ready(), Err(Error::MissingVersion));
    assert!(Transition::begin(b, c, &survey, checkpoints(12)).is_err());
    survey.versions[2].escrow = Some(valid);
    survey.required.push(slot(4));
    assert_eq!(
        survey.report(None).unwrap().recovery_ready(),
        Err(Error::MissingVersion)
    );
    survey.required.pop();
    survey.versions[2].escrow.as_mut().unwrap().signature[0] ^= 1;
    assert!(survey.report(None).is_err());
}
