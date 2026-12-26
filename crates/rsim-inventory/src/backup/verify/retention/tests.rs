use super::*;
use crate::{
    custody::{ApprovalPolicy, Custodian, OfflineDevice, fixture_mount, provision::Slot},
    runtime::{Bootstrap, Version},
    security::{InstallationId, InstanceId},
};
use rsim_store::codec::{Descriptor, Registry, Scope};

#[test]
fn receiver_copies_the_pinned_files_before_acknowledging_the_set() {
    let source = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    let proofs = tempfile::tempdir().unwrap();
    let offline = tempfile::tempdir().unwrap();
    let from = fixture_mount(source.path().into());
    let store = Store::open(&from.path).unwrap();
    let target = fixture_mount(destination.path().into());
    let archive = Ed25519KeyPair::generate().unwrap();
    let registry = Ed25519KeyPair::generate().unwrap();
    let writer = Ed25519KeyPair::generate().unwrap();
    let backup = Ed25519KeyPair::generate().unwrap();
    let public = |k: &Ed25519KeyPair| k.public_key().as_ref().try_into().unwrap();
    let installation = [11; 16];
    let instance = [12; 16];
    let version = |n| Version {
        id: [n; 32],
        version: 1,
        fingerprint: [n + 50; 32],
    };
    let roots = |n, scope, purpose| {
        let key = KeyMaterial::generate().unwrap();
        let object = key.with_bytes(|secret| {
            Generation::new(installation, [n; 32], scope, secret)
                .unwrap()
                .seal(purpose, b"sealed fixture")
                .unwrap()
        });
        store.put(&object).unwrap();
        (
            Bootstrap {
                key: version(n),
                id: [n + 20; 32],
                envelope: store.put_envelope(&[n; 96]).unwrap(),
            },
            object.reference,
        )
    };
    let (a, reg) = roots(1, Scope::RegistryBootstrap, Purpose::RegistryPage);
    let (b, index) = roots(2, Scope::IndexBootstrap, Purpose::IndexPage);
    let signed = Registry {
        installation,
        revision: 1,
        root: reg,
    }
    .sign(|m| Ok(registry.sign(m).as_ref().try_into().unwrap()))
    .unwrap();
    let descriptor = Descriptor {
        installation,
        recovery_epoch: 1,
        writer_epoch: 1,
        counter: 0,
        parent: None,
        snapshot: None,
        inventory_version: 0,
        registry_revision: 1,
        registry_digest: store.put_registry(&signed).unwrap(),
        index,
    };
    let graph = store
        .put_descriptor(
            &descriptor
                .sign(|m| Ok(writer.sign(m).as_ref().try_into().unwrap()))
                .unwrap(),
        )
        .unwrap();
    let manifest = RuntimeManifest {
        site: installation,
        instance,
        publication_key: public(&writer),
        registry_key: public(&registry),
        max_objects: 1024,
        max_bytes: 1 << 20,
        store: version(3),
        registry: a,
        index: b,
        naming: version(4),
        generation: [5; 32],
    };
    let slot = Slot {
        site: installation,
        purpose: 16,
        recipient: instance,
        id: [8; 32],
        version: 1,
    };
    let (pin, recipient) =
        OfflineDevice::<fn() -> std::result::Result<u64, custody::Error>>::provision(
            &fixture_mount(offline.path().into()),
            slot.key().unwrap(),
            &ApprovalPolicy::Owner(Custodian {
                id: InstanceId([7; 16]),
                verification_key: public(&Ed25519KeyPair::generate().unwrap()),
            }),
        )
        .unwrap();
    let recovery = Recovery {
        site: installation,
        recipient: instance,
        root: pin.into(),
        public_key: recipient.public_key(),
    };
    let key = KeyMaterial::generate().unwrap();
    let set_key = [9; 32];
    let escrow = recipient
        .escrow(
            KeyRef {
                installation: InstallationId(installation),
                recipient: InstanceId(instance),
                purpose: custody::Purpose::Backup,
                id: set_key,
                version: 1,
            },
            &key,
        )
        .unwrap();
    let sealed = key
        .backup_generation(installation, set_key)
        .unwrap()
        .seal(Purpose::BackupManifest, b"sealed manifest")
        .unwrap();
    store.put(&sealed).unwrap();
    let envelope = Envelope {
        destination: Destination {
            installation,
            recipient: instance,
            key_id: slot.id,
            key_version: 1,
            public_key: recipient.public_key(),
        },
        sequence: 1,
        set_key,
        fingerprint: escrow.pin.fingerprint.0,
        escrow: escrow.ciphertext.clone(),
        manifest: sealed.reference,
    };
    let set = store
        .put_envelope(
            &envelope
                .sign(|m| Ok(backup.sign(m).as_ref().try_into().unwrap()))
                .unwrap(),
        )
        .unwrap();
    let cfg = Retention {
        source: from.path,
        device: from.device,
        inode: from.inode,
        destination: target.into(),
        receipts: fixture_mount(proofs.path().into()).into(),
        manifest,
        graph,
        counter: 0,
        recovery,
        signing_key: public(&backup),
        archive_key: public(&archive),
        sequence: 1,
        max_files: 32,
        max_bytes: 1 << 20,
    };
    let request = || ReceiptRequest::new(&escrow, set);
    let mut invalid = request();
    invalid.escrow[0] ^= 1;
    assert!(cfg.receive(invalid, &archive, || true).is_err());
    assert!(cfg.receipt().is_err());
    let signed = cfg.receive(request(), &archive, || true).unwrap();
    request().verify(public(&archive), &signed).unwrap();
    let (retained, record) = cfg.receipt().unwrap();
    assert_eq!(set, retained);
    assert_eq!(signed.set, record.set);
    assert_eq!(
        cfg.receive(request(), &archive, || true).unwrap().escrow,
        record.escrow
    );
    assert_eq!(std::fs::read_dir(destination.path()).unwrap().count(), 11);
}
