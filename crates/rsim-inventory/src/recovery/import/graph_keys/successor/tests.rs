use super::*;
use crate::{
    custody::{
        self, Approval, ApprovalPolicy, Binding, Custodian, KeyMaterial, OfflineDevice,
        RecoveryOperation, ReleaseDevice, fixture_mount,
        provision::{Deposit, Slot},
    },
    installation::{RegisteredKey, Standalone},
    publication::InitialGraph,
    runtime::{self, Roots},
    security::{Digest, InstanceId, OperationId},
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_store::immutable::Trust;
use std::os::unix::fs::PermissionsExt;
use tempfile::{TempDir, tempdir};

fn directory() -> (TempDir, Mount) {
    let dir = tempdir().unwrap();
    let mount = fixture_mount(dir.path().into());
    (dir, mount)
}

#[test]
fn one_release_recovers_four_graph_roots_after_loss_of_the_live_provider() {
    let site = InstallationId([31; 16]);
    let writer = InstanceId([32; 16]);
    let slot = |purpose: Purpose, version: u64| Slot {
        site: site.0,
        recipient: writer.0,
        purpose: purpose as u8,
        id: [purpose as u8; 32],
        version,
    };
    let archive = Ed25519KeyPair::generate().unwrap();
    let owner = Ed25519KeyPair::generate().unwrap();
    let custodian = Custodian {
        id: InstanceId([51; 16]),
        verification_key: owner.public_key().as_ref().try_into().unwrap(),
    };
    let archiver = Custodian {
        id: InstanceId([52; 16]),
        verification_key: archive.public_key().as_ref().try_into().unwrap(),
    };
    let policy = ApprovalPolicy::Owner(custodian);
    let (_device, offline) = directory();
    let (pin, recipient) =
        OfflineDevice::<fn() -> std::result::Result<u64, custody::Error>>::provision(
            &offline,
            slot(Purpose::Recovery, 1).key().unwrap(),
            &policy,
        )
        .unwrap();
    let recovery = Recovery {
        site: site.0,
        recipient: writer.0,
        root: pin.into(),
        public_key: recipient.public_key(),
    };
    let (_offsite, remote) = directory();
    let issue = |mount: &Mount, instance: Slot| {
        let mut ack = None;
        let key = mount
            .provision(instance.key().unwrap(), recipient, archiver, |record| {
                let deposit = Deposit::new(instance, recovery, record)?;
                let signature = archive.sign(&deposit.retain(&remote, instance, recovery)?);
                ack = Some(Archived {
                    deposit,
                    signature: signature.as_ref().to_vec(),
                });
                Ok(signature.as_ref().try_into().unwrap())
            })
            .unwrap();
        (key, ack.unwrap())
    };
    let (_root, root) = directory();
    let (prior, source) = {
        let (_live, keys) = directory();
        let mut inv = Inventory::new(site);
        let mut entries = Vec::new();
        let mut pins = Vec::new();
        for purpose in [
            Purpose::Store,
            Purpose::RegistryBootstrap,
            Purpose::IndexBootstrap,
            Purpose::ContentNaming,
            Purpose::PublicationSignature,
            Purpose::RegistrySignature,
            Purpose::Audit,
            Purpose::AuthoritySignature,
        ] {
            let (pin, entry) = issue(&keys, slot(purpose, 1));
            inv.register(pin, Status::Active).unwrap();
            pins.push(pin);
            entries.push(entry);
        }
        let provider = FileProvider::open(keys, inv).unwrap();
        let registered: Vec<_> = pins
            .iter()
            .zip(&entries)
            .map(|(pin, entry)| {
                RegisteredKey::new(&provider, pin.key, Digest(sha256(&entry.signature))).unwrap()
            })
            .collect();
        let graph = InitialGraph {
            trust: Trust {
                installation: site.0,
                publication_key: provider.verification_key(pins[4].key).unwrap(),
                registry_key: provider.verification_key(pins[5].key).unwrap(),
                max_objects: 128,
                max_bytes: 1 << 20,
            },
            writer_epoch: 1,
            recovery_epoch: 1,
            inventory_version: 0,
            publication_signer: pins[4].key,
            registry_signer: pins[5].key,
            registry_bootstrap: [81; 32],
            index_bootstrap: [82; 32],
        };
        let profile = Standalone {
            primary: InstanceId([37; 16]),
            writer,
            owner_public: custodian.verification_key,
            activity_capacity: 32,
            denial_capacity: 32,
            root: &root,
            graph: &graph,
            keys: &registered,
        };
        let roots = Roots {
            store: pins[0],
            registry: pins[1],
            index: pins[2],
            naming: pins[3],
        };
        let (first, source) =
            runtime::stage(&profile, &provider, &provider, &provider, roots).unwrap();
        let graph = serde_json::json!({"source":source,"recovery":recovery,"archive_key":archiver.verification_key,"records":&entries[..4]});
        (
            first.initial().publication.digest.0,
            serde_json::to_vec(&graph).unwrap(),
        )
    };
    let graph = _offsite.path().join("graph.json");
    std::fs::write(&graph, &source).unwrap();
    std::fs::set_permissions(&graph, std::fs::Permissions::from_mode(0o400)).unwrap();
    let digest = sha256(&source);
    let bundle = GraphKeys::load(&graph, digest).unwrap();
    let (_pub, publisher) = directory();
    let (_reg, registrar) = directory();
    let (signer, publication) = issue(&publisher, slot(Purpose::PublicationSignature, 2));
    let (_, registry) = issue(&registrar, slot(Purpose::RegistrySignature, 2));
    let proposal = Successor {
        graph,
        graph_digest: digest,
        root: root.clone().into(),
        registrar: registrar.into(),
        publication,
        registry,
        recovery,
        archive_key: archiver.verification_key,
        parent: prior,
        source_counter: 0,
        writer_epoch: 2,
        recovery_epoch: 2,
    };
    let candidate = proposal.stage(publisher, signer.key, || true).unwrap();
    assert_ne!(
        candidate.manifest.publication_key,
        bundle.source.publication_key
    );
    assert_ne!(candidate.manifest.registry_key, bundle.source.registry_key);
    let store = Store::open(&root.path).unwrap();
    let (new, registry) = store
        .signed_roots(
            &candidate.manifest.trust(),
            (root.device, root.inode),
            1,
            candidate.successor,
        )
        .unwrap();
    let (old, original) = store
        .signed_roots(&bundle.source.trust(), (root.device, root.inode), 0, prior)
        .unwrap();
    assert!(
        old.record().index == new.record().index
            && registry.record().root == original.record().root
    );
    assert_eq!(new.record().parent, Some(prior));
    let dump = recipient
        .escrow(
            slot(Purpose::Backup, 1).key().unwrap(),
            &KeyMaterial::generate().unwrap(),
        )
        .unwrap();
    let records = bundle.release_records(&dump).unwrap();
    let request = ReleaseRequest {
        installation: site,
        set: Digest([38; 32]),
        operation: OperationId([39; 16]),
        purpose: RecoveryOperation::Drill,
        destination: InstanceId([40; 16]),
        nonce: [41; 32],
        expires_at: 120,
    };
    let approval = [Approval {
        signer: custodian.id,
        signature: owner
            .sign(&request.message(&records).unwrap())
            .as_ref()
            .try_into()
            .unwrap(),
    }];
    let device =
        OfflineDevice::open(offline, pin, policy, request.destination, || Ok(100)).unwrap();
    assert!(device.release(request, &records[..1], &approval).is_err());
    let keys = device.release(request, &records, &approval).unwrap();
    assert!(device.release(request, &records, &approval).is_err());
    let (_dest, dest) = directory();
    let (backup, provider) = bundle
        .install(dest.clone(), request, keys, || Ok(()))
        .unwrap();
    assert!(backup.pin() == dump.pin);
    assert_eq!(std::fs::read_dir(&dest.path).unwrap().count(), 4);
    let manifest = candidate.manifest;
    for (pin, entry) in [
        (manifest.roots().index, manifest.index),
        (manifest.roots().registry, manifest.registry),
    ] {
        provider
            .unwrap(
                pin.key,
                Binding {
                    object: entry.id,
                    version: 1,
                },
                &store.envelope(entry.envelope).unwrap(),
            )
            .unwrap();
    }
    assert!(provider.validate(signer.key).is_err());
    assert!(provider.validate(dump.pin.key).is_err());
}
