use super::*;
use crate::{
    custody::{ApprovalPolicy, Custodian, OfflineDevice, fixture_mount},
    installation::{RegisteredKey, Standalone},
    publication::InitialGraph,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use tempfile::tempdir;

const SITE: InstallationId = InstallationId([41; 16]);
const WRITER: InstanceId = InstanceId([42; 16]);

fn key(purpose: Purpose, recipient: InstanceId) -> KeyRef {
    KeyRef {
        installation: SITE,
        purpose,
        recipient,
        id: [purpose as u8; 32],
        version: 1,
    }
}

#[test]
fn first_installation_reopens_both_envelopes_and_restricts_reader_custody() {
    let dir = tempdir().unwrap();
    let roots = fixture_mount(dir.path().to_owned());
    let data = tempdir().unwrap();
    let store_mount = fixture_mount(data.path().to_owned());
    let reserve = tempdir().unwrap();
    let archive = Ed25519KeyPair::generate().unwrap();
    let custodian = Custodian {
        id: InstanceId([57; 16]),
        verification_key: archive.public_key().as_ref().try_into().unwrap(),
    };
    let (_, recipient) =
        OfflineDevice::<fn() -> std::result::Result<u64, custody::Error>>::provision(
            &fixture_mount(reserve.path().to_owned()),
            key(Purpose::Recovery, custodian.id),
            &ApprovalPolicy::Owner(custodian),
        )
        .unwrap();
    let authority = InstanceId([53; 16]);
    let keys = [
        key(Purpose::Store, WRITER),
        key(Purpose::RegistryBootstrap, WRITER),
        key(Purpose::IndexBootstrap, WRITER),
        key(Purpose::ContentNaming, WRITER),
        key(Purpose::PublicationSignature, WRITER),
        key(Purpose::RegistrySignature, InstanceId([54; 16])),
        key(Purpose::Audit, InstanceId([55; 16])),
        key(Purpose::AuthoritySignature, authority),
    ];
    let mut inventory = Inventory::new(SITE);
    let mut receipts = Vec::new();
    let pins = keys.map(|key| {
        let pin = roots
            .provision(key, recipient, custodian, |record| {
                let signature = archive.sign(&record.receipt_message());
                receipts.push(crate::security::Digest(sha256(signature.as_ref())));
                Ok(signature.as_ref().try_into().unwrap())
            })
            .unwrap();
        inventory.register(pin, Status::Active).unwrap();
        pin
    });
    let provider = FileProvider::open(roots.clone(), inventory).unwrap();
    let registered: Vec<_> = keys
        .into_iter()
        .zip(receipts)
        .map(|(key, receipt)| RegisteredKey::new(&provider, key, receipt).unwrap())
        .collect();
    let initial = InitialGraph {
        trust: Trust {
            installation: SITE.0,
            publication_key: provider.verification_key(keys[4]).unwrap(),
            registry_key: provider.verification_key(keys[5]).unwrap(),
            max_objects: 128,
            max_bytes: 1 << 20,
        },
        writer_epoch: 1,
        recovery_epoch: 1,
        inventory_version: 0,
        publication_signer: keys[4],
        registry_signer: keys[5],
        registry_bootstrap: [81; 32],
        index_bootstrap: [82; 32],
    };
    let profile = Standalone {
        primary: authority,
        writer: WRITER,
        owner_public: custodian.verification_key,
        activity_capacity: 32,
        denial_capacity: 32,
        root: &store_mount,
        graph: &initial,
        keys: &registered,
    };
    let four = Roots {
        store: pins[0],
        registry: pins[1],
        index: pins[2],
        naming: pins[3],
    };
    let stage_once = || stage(&profile, &provider, &provider, &provider, four);
    let (installation, manifest) = stage_once().unwrap();
    assert_eq!(installation.initial().publication.revision, 0);
    assert!(matches!(stage_once(), Err(Fault::Integrity)));
    let config = manifest
        .config(roots.clone(), data.path().into(), None)
        .unwrap();
    let encoded = serde_json::to_vec(&config).unwrap();
    let mut config: Config = serde_json::from_slice(&encoded).unwrap();
    let reader = config.provider().unwrap();
    for pin in four.all() {
        reader.validate(pin.key).unwrap();
    }
    assert_eq!(
        reader.validate(keys[4]),
        Err(custody::Error::MissingVersion)
    );
    assert_eq!(
        reader.validate(keys[5]),
        Err(custody::Error::MissingVersion)
    );
    assert!(matches!(
        reader.wrap(
            keys[0],
            binding(manifest.generation),
            &KeyMaterial::generate().unwrap()
        ),
        Err(custody::Error::Denied)
    ));
    let store = Store::open(&config.root).unwrap();
    let cut = tempdir().unwrap();
    let destination = Store::open(&fixture_mount(cut.path().to_owned()).path).unwrap();
    assert_eq!(
        manifest.copy_bootstrap(&store, &destination, || Err(Fault::Authority)),
        Err(Fault::Authority)
    );
    assert!(destination.envelope(manifest.registry.envelope).is_err());
    manifest
        .copy_bootstrap(&store, &destination, || Ok(()))
        .unwrap();
    for digest in [manifest.registry.envelope, manifest.index.envelope] {
        assert_eq!(
            destination.envelope(digest).unwrap(),
            store.envelope(digest).unwrap()
        );
    }
    let registry = unseal(&reader, &store, four.registry, manifest.registry, || Ok(())).unwrap();
    let index = unseal(&reader, &store, four.index, manifest.index, || Ok(())).unwrap();
    assert!(
        bootstrap(
            &manifest,
            &registry,
            &index,
            Scope::IndexBootstrap,
            manifest.index.id
        )
        .is_ok()
    );
    assert!(
        bootstrap(
            &manifest,
            &registry,
            &index,
            Scope::RegistryBootstrap,
            manifest.index.id
        )
        .is_err()
    );
    assert!(matches!(
        unseal(&reader, &store, four.index, manifest.registry, || Ok(())),
        Err(Fault::Integrity)
    ));
    let count = std::cell::Cell::new(0);
    let cancelled = unseal(&reader, &store, four.index, manifest.index, || {
        count.set(count.get() + 1);
        if count.get() == 3 {
            Err(Fault::Authority)
        } else {
            Ok(())
        }
    });
    assert!(matches!(cancelled, Err(Fault::Authority)));
    let writer = manifest
        .config(roots.clone(), data.path().into(), Some(pins[4]))
        .unwrap()
        .provider()
        .unwrap();
    assert_eq!(
        writer.verification_key(keys[4]).unwrap(),
        manifest.publication_key
    );
    assert_eq!(
        writer.validate(keys[5]),
        Err(custody::Error::MissingVersion)
    );
    assert!(
        manifest
            .config(roots, data.path().into(), Some(pins[5]))
            .is_err()
    );
    config.manifest.store.version += 1;
    let stale = config.provider().unwrap();
    assert_eq!(
        stale.validate(config.manifest.roots().store.key),
        Err(custody::Error::MissingVersion)
    );
    config.instance = [99; 16];
    assert!(matches!(config.provider(), Err(Fault::Forbidden)));
}
