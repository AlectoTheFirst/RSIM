use super::file::{fixture_mount, fixture_path};
use super::*;
use crate::security::OperationId;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use tempfile::{TempDir, tempdir};

const SITE: InstallationId = InstallationId([1; 16]);
const DEST: InstanceId = InstanceId([2; 16]);
const OBJECT: Binding = Binding {
    object: [4; 32],
    version: 3,
};

fn key(purpose: Purpose) -> KeyRef {
    KeyRef {
        installation: SITE,
        purpose,
        recipient: InstanceId([8; 16]),
        id: [5; 32],
        version: 1,
    }
}

fn mount() -> (TempDir, Mount) {
    let dir = tempdir().unwrap();
    let mount = fixture_mount(dir.path().to_path_buf());
    (dir, mount)
}

fn credential(id: u8) -> (Ed25519KeyPair, Custodian) {
    let pair = Ed25519KeyPair::generate().unwrap();
    let custodian = Custodian {
        id: InstanceId([id; 16]),
        verification_key: pair.public_key().as_ref().try_into().unwrap(),
    };
    (pair, custodian)
}

fn provision(mount: &Mount, key: KeyRef, recipient: Recipient) -> Escrow {
    let (archive, custodian) = credential(3);
    let mut stored = None;
    let pin = mount
        .provision(key, recipient, custodian, |record| {
            stored = Some(Escrow {
                pin: record.pin,
                recipient,
                ciphertext: record.ciphertext.clone(),
            });
            Ok(archive
                .sign(&record.receipt_message())
                .as_ref()
                .try_into()
                .unwrap())
        })
        .unwrap();
    let escrow = stored.unwrap();
    assert!(escrow.pin == pin);
    escrow
}

fn public() -> Recipient {
    KeyMaterial::generate()
        .unwrap()
        .recipient(key(Purpose::Recovery))
        .unwrap()
}

fn provider(mount: &Mount, pin: Pin, status: Status) -> FileProvider {
    let mut inventory = Inventory::new(SITE);
    inventory.register(pin, status).unwrap();
    FileProvider::open(mount.clone(), inventory).unwrap()
}

#[test]
fn provision_requires_offsite_receipt_and_cannot_replace_a_version() {
    let (_dir, mount) = mount();
    let (_, custodian) = credential(1);
    let kek = key(Purpose::Store);
    let recovery = public();
    assert!(matches!(
        mount.provision(kek, recovery, custodian, |_| Ok([0; 64])),
        Err(Error::Denied)
    ));
    assert_eq!(mount.path.read_dir().unwrap().count(), 0);
    let pin = provision(&mount, kek, recovery).pin;
    let (signer, custodian) = credential(2);
    assert!(matches!(
        mount.provision(kek, recovery, custodian, |receipt| Ok(signer
            .sign(&receipt.receipt_message())
            .as_ref()
            .try_into()
            .unwrap())),
        Err(Error::Denied)
    ));
    provider(&mount, pin, Status::Active).validate(kek).unwrap();
    assert_eq!(mount.path.read_dir().unwrap().count(), 1);
}

#[test]
fn provider_rechecks_mount_ownership_modes_links_and_fingerprint() {
    let (_dir, mount) = mount();
    let kek = key(Purpose::Store);
    let pin = provision(&mount, kek, public()).pin;
    let live = provider(&mount, pin, Status::Active);
    live.validate(kek).unwrap();
    let mut wrong = mount.clone();
    wrong.mount_id += 1;
    assert!(matches!(
        FileProvider::open(wrong, Inventory::new(SITE)),
        Err(Error::ProviderUnavailable)
    ));
    let mut absent = mount.clone();
    absent.path.push("absent");
    assert!(matches!(
        FileProvider::open(absent, Inventory::new(SITE)),
        Err(Error::ProviderUnavailable)
    ));
    let mut wrong_owner = mount.clone();
    wrong_owner.owner += 1;
    assert!(matches!(
        FileProvider::open(wrong_owner, Inventory::new(SITE)),
        Err(Error::Denied)
    ));
    let forged = Pin {
        fingerprint: Digest([1; 32]),
        ..pin
    };
    assert_eq!(
        provider(&mount, forged, Status::Active).validate(kek),
        Err(Error::Integrity)
    );
    let path = fixture_path(&mount, kek);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o440)).unwrap();
    assert_eq!(live.validate(kek), Err(Error::Denied));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    let moved = mount.path.join("moved");
    fs::rename(&path, &moved).unwrap();
    assert_eq!(live.validate(kek), Err(Error::MissingVersion));
    symlink(moved, path).unwrap();
    assert_eq!(live.validate(kek), Err(Error::Denied));
}

#[test]
fn symmetric_wraps_bind_scope_generation_and_exact_version() {
    let (_dir, mount) = mount();
    let kek = key(Purpose::Store);
    let pin = provision(&mount, kek, public()).pin;
    let live = provider(&mount, pin, Status::Active);
    let generation = KeyMaterial::generate().unwrap();
    let bytes = live.wrap(kek, OBJECT, &generation).unwrap();
    let repeated = live.wrap(kek, OBJECT, &generation).unwrap();
    assert_ne!(bytes, repeated);
    for other in [
        KeyRef { version: 2, ..kek },
        KeyRef {
            recipient: DEST,
            ..kek
        },
        key(Purpose::IndexBootstrap),
    ] {
        assert_eq!(live.validate(other), Err(Error::MissingVersion));
    }
    assert_eq!(
        live.validate(KeyRef {
            installation: InstallationId([7; 16]),
            ..kek
        }),
        Err(Error::Denied)
    );
    let retired = provider(&mount, pin, Status::ReadOnly);
    assert!(matches!(
        retired.wrap(kek, OBJECT, &generation),
        Err(Error::Denied)
    ));
    assert!(retired.unwrap(kek, OBJECT, &bytes).unwrap().0 == generation.0);
    for other in [
        Binding {
            version: 4,
            ..OBJECT
        },
        Binding {
            object: [7; 32],
            ..OBJECT
        },
    ] {
        assert!(matches!(
            live.unwrap(kek, other, &bytes),
            Err(Error::Integrity)
        ));
    }
    for position in [0, 4, 5, 21, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[position] ^= 1;
        assert!(matches!(
            live.unwrap(kek, OBJECT, &bad),
            Err(Error::Integrity)
        ));
    }
    assert!(matches!(
        live.unwrap(kek, OBJECT, &bytes[1..]),
        Err(Error::Integrity)
    ));
    for status in [Status::RecoveryOnly, Status::Revoked, Status::Destroyed] {
        assert_eq!(
            provider(&mount, pin, status).validate(kek),
            Err(Error::Denied)
        );
    }
}

#[test]
fn the_api_can_seal_without_the_collectors_root() {
    let (_collector_dir, collector) = mount();
    let (_api_dir, api) = mount();
    let device = key(Purpose::Device);
    let pin = provision(&collector, device, public()).pin;
    let opener = provider(&collector, pin, Status::Active);
    let recipient = opener.recipient(device).unwrap();
    let secret = b"synthetic-device-secret";
    let envelope = recipient.seal(OBJECT, secret).unwrap();
    assert!(!envelope.windows(secret.len()).any(|s| s == secret));
    assert!(
        opener
            .open_credential(device, OBJECT, &envelope)
            .unwrap()
            .with_bytes(|bytes| bytes == secret)
    );
    assert!(matches!(
        opener.open_credential(
            device,
            Binding {
                version: 5,
                ..OBJECT
            },
            &envelope
        ),
        Err(Error::Integrity)
    ));
    let restricted = FileProvider::open(api, Inventory::new(SITE)).unwrap();
    assert!(matches!(
        restricted.open_credential(device, OBJECT, &envelope),
        Err(Error::MissingVersion)
    ));
    assert!(matches!(
        opener.open_credential(key(Purpose::Recovery), OBJECT, &envelope),
        Err(Error::Denied)
    ));
}

#[test]
fn enterprise_release_binds_both_custodians_and_consumes_one_nonce_across_restarts() {
    let (_offline, device) = mount();
    let (_live, live) = mount();
    let (_new, new) = mount();
    let (left, first) = credential(1);
    let (right, second) = credential(2);
    let enterprise = || ApprovalPolicy::Enterprise([first, second]);
    let (pin, recipient) = OfflineDevice::<fn() -> Result<u64>>::provision(
        &device,
        key(Purpose::Recovery),
        &enterprise(),
    )
    .unwrap();
    let kek = key(Purpose::Store);
    let records = [provision(&live, kek, recipient)];
    let request = ReleaseRequest {
        installation: SITE,
        set: Digest([1; 32]),
        operation: OperationId([3; 16]),
        purpose: RecoveryOperation::ReplaceSite,
        destination: DEST,
        nonce: [4; 32],
        expires_at: 100,
    };
    let message = request.message(&records).unwrap();
    let approvals = [
        Approval {
            signer: first.id,
            signature: left.sign(&message).as_ref().try_into().unwrap(),
        },
        Approval {
            signer: second.id,
            signature: right.sign(&message).as_ref().try_into().unwrap(),
        },
    ];
    let open = |destination, now| {
        OfflineDevice::open(device.clone(), pin, enterprise(), destination, move || {
            Ok(now)
        })
        .unwrap()
    };
    assert!(matches!(
        OfflineDevice::open(
            device.clone(),
            pin,
            ApprovalPolicy::Owner(first),
            DEST,
            || Ok(50)
        ),
        Err(Error::Denied)
    ));
    let current = open(DEST, 50);
    assert!(matches!(
        current.release(request, &records, &approvals[..1]),
        Err(Error::Denied)
    ));
    assert!(matches!(
        open(DEST, 100).release(request, &records, &approvals),
        Err(Error::Denied)
    ));
    for changed in [
        ReleaseRequest {
            purpose: RecoveryOperation::Drill,
            ..request
        },
        ReleaseRequest {
            set: Digest([7; 32]),
            ..request
        },
        ReleaseRequest {
            nonce: [7; 32],
            ..request
        },
        ReleaseRequest {
            operation: OperationId([7; 16]),
            ..request
        },
        ReleaseRequest {
            expires_at: 200,
            ..request
        },
        ReleaseRequest {
            destination: InstanceId([7; 16]),
            ..request
        },
    ] {
        assert!(matches!(
            open(changed.destination, 50).release(changed, &records, &approvals),
            Err(Error::Denied)
        ));
    }
    let generation = KeyMaterial::generate().unwrap();
    let envelope = provider(&live, records[0].pin, Status::Active)
        .wrap(kek, OBJECT, &generation)
        .unwrap();
    let keys = current.release(request, &records, &approvals).unwrap();
    assert_eq!(keys.len(), 1);
    let installed = keys.into_iter().next().unwrap().install(&new).unwrap();
    assert!(
        provider(&new, installed, Status::Active)
            .unwrap(kek, OBJECT, &envelope)
            .unwrap()
            .0
            == generation.0
    );
    assert!(matches!(
        open(DEST, 51).release(request, &records, &approvals),
        Err(Error::Denied)
    ));
}

#[test]
fn registry_tracks_retained_copies_and_rejects_conflicting_pins() {
    let mut records = Inventory::new(SITE);
    let kek = key(Purpose::Store);
    let pin = Pin::new(kek, &KeyMaterial::generate().unwrap());
    records.register(pin, Status::ReadOnly).unwrap();
    let conflict = Pin::new(kek, &KeyMaterial::generate().unwrap());
    assert_eq!(
        records.register(conflict, Status::Active),
        Err(Error::Integrity)
    );
    for medium in [
        Medium::Live,
        Medium::HistoricalWrap,
        Medium::Pin,
        Medium::Escrow,
        Medium::Replica,
        Medium::Backup,
        Medium::Rollback,
    ] {
        records
            .reference(
                kek,
                Dependency {
                    medium,
                    object: [2; 32],
                },
            )
            .unwrap();
    }
    assert_eq!(records.dependencies(kek).unwrap().count(), 7);
}

#[test]
fn replacing_a_kek_preserves_the_generation_and_limits_signers() {
    let (_dir, mount) = mount();
    let old = key(Purpose::Store);
    let next = KeyRef { version: 2, ..old };
    let recovery = public();
    let first = provider(&mount, provision(&mount, old, recovery).pin, Status::Active);
    let second = provider(
        &mount,
        provision(&mount, next, recovery).pin,
        Status::Active,
    );
    let material = KeyMaterial::generate().unwrap();
    let original = first.wrap(old, OBJECT, &material).unwrap();
    let generation = first.unwrap(old, OBJECT, &original).unwrap();
    let wrapped = second.wrap(next, OBJECT, &generation).unwrap();
    assert!(second.unwrap(next, OBJECT, &wrapped).unwrap().0 == material.0);
    assert!(matches!(
        second.unwrap(next, OBJECT, &original),
        Err(Error::Integrity)
    ));
    assert_eq!(second.validate(old), Err(Error::MissingVersion));
    let message = b"rsim.fixture.v2\0";
    assert!(matches!(second.sign(next, message), Err(Error::Denied)));
    let signing = key(Purpose::PublicationSignature);
    let publisher = provider(
        &mount,
        provision(&mount, signing, recovery).pin,
        Status::Active,
    );
    let public = Custodian {
        id: signing.recipient,
        verification_key: publisher.verification_key(signing).unwrap(),
    };
    let signature = publisher.sign(signing, message).unwrap();
    public.verify(message, &signature).unwrap();
    assert!(matches!(
        publisher.wrap(signing, OBJECT, &generation),
        Err(Error::Denied)
    ));
}

#[test]
fn a_standalone_release_which_expires_after_consumption_requires_fresh_approval() {
    let (_offline, device) = mount();
    let (signer, custodian) = credential(3);
    let policy = || ApprovalPolicy::Owner(custodian);
    let (pin, recipient) =
        OfflineDevice::<fn() -> Result<u64>>::provision(&device, key(Purpose::Recovery), &policy())
            .unwrap();
    let records = [recipient
        .escrow(key(Purpose::Backup), &KeyMaterial::generate().unwrap())
        .unwrap()];
    let request = ReleaseRequest {
        installation: SITE,
        set: Digest([1; 32]),
        operation: OperationId([3; 16]),
        purpose: RecoveryOperation::Drill,
        destination: DEST,
        nonce: [4; 32],
        expires_at: 100,
    };
    let approval = |request: ReleaseRequest| {
        [Approval {
            signer: custodian.id,
            signature: signer
                .sign(&request.message(&records).unwrap())
                .as_ref()
                .try_into()
                .unwrap(),
        }]
    };
    let time = std::cell::Cell::new(98);
    let delayed = OfflineDevice::open(device.clone(), pin, policy(), DEST, || {
        let now = time.get();
        time.set(now + 1);
        Ok(now)
    })
    .unwrap();
    assert!(matches!(
        delayed.release(request, &records, &approval(request)),
        Err(Error::Denied)
    ));
    let restarted = OfflineDevice::open(device, pin, policy(), DEST, || Ok(101)).unwrap();
    let repeated = ReleaseRequest {
        expires_at: 150,
        ..request
    };
    assert!(matches!(
        restarted.release(repeated, &records, &approval(repeated)),
        Err(Error::Denied)
    ));
    let fresh = ReleaseRequest {
        nonce: [9; 32],
        ..repeated
    };
    assert_eq!(
        restarted
            .release(fresh, &records, &approval(fresh))
            .unwrap()
            .len(),
        1
    );
}
