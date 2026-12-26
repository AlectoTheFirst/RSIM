//! Open the offsite ciphertext using only independently retained material.
use super::archive::{Backup, Offline};
use super::*;
use rsim_inventory::{
    backup::Package,
    custody::{Approval, ApprovalPolicy, KeyRef, Mount, OfflineDevice, Purpose, ReleaseDevice},
    recovery::import::{
        graph_keys::{GraphKeys, Reader, Successor},
        handoff::Target,
    },
    runtime::{Manifest, MountConfig},
    security::Position,
};
use rsim_store::immutable::{Cut, Store};
use std::io::Write;
use tempfile::{NamedTempFile, TempDir};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Pass {
    Drill,
    Replace,
    SuccessorDrill,
}

pub(super) struct Replacement {
    pub pass: Pass,
    pub root: Mount,
    pub target: Target,
    pub source: Manifest,
    pub successor: Manifest,
    pub registry_revision: i64,
    pub registry_digest: [u8; 32],
    pub index_digest: [u8; 32],
    pub recovered: Mount,
    pub material: GraphKeys,
    pub next: Option<GraphKeys>,
    pub read: Mount,
    pub publisher: Mount,
    pub signer: rsim_inventory::custody::Pin,
    _state: TempDir,
    _private: TempDir,
}

impl Replacement {
    pub fn stage(
        backup: &Backup,
        offline: &mut Offline,
        owner: &Ed25519KeyPair,
        pass: Pass,
    ) -> Self {
        let drill = pass != Pass::Replace;
        let state = tempfile::tempdir().unwrap();
        let private = tempfile::tempdir_in("/dev/shm").unwrap();
        let root = site::mount(state.path(), "replacement");
        let recovered = site::mount(private.path(), "roots");
        let source = backup.source;
        let old = Store::open(&backup.destination.path).unwrap();
        let identity = (backup.destination.device, backup.destination.inode);
        let (_, reg) = old
            .signed_roots(&source.trust(), identity, backup.counter, backup.parent)
            .unwrap();
        let cut = Cut {
            source: identity,
            installation: source.site,
            descriptor: backup.parent,
            registry: reg.digest(),
            envelopes: [
                backup.trust.digest,
                source.registry.envelope,
                source.index.envelope,
            ],
            max_files: 16384,
            max_bytes: 256 << 20,
        };
        let store = Store::open(&root.path).unwrap();
        old.retain_cut(&store, &cut, || Ok(())).unwrap();
        let roots = source.roots();
        let records = [roots.store, roots.registry, roots.index, roots.naming]
            .map(|p| &offline.deposits[&(p.key.purpose as u8, p.key.version)]);
        let archive_key = public(&offline.archive);
        let bundle = serde_json::to_vec(&json!({"source":source,"recovery":offline.recovery,
            "archive_key":archive_key,"records":records}))
        .unwrap();
        let mut graph = NamedTempFile::new().unwrap();
        graph.write_all(&bundle).unwrap();
        graph
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o400))
            .unwrap();
        let digest = sha256(&bundle);
        let material = GraphKeys::load(graph.path(), digest).unwrap();
        let publisher = site::mount(state.path(), "publisher");
        let registry = site::mount(state.path(), "registrar");
        let read = if drill {
            recovered.clone()
        } else {
            site::mount(private.path(), "next-keys")
        };
        let (op, version) = match pass {
            Pass::Drill => (121, 2),
            Pass::Replace => (141, 3),
            Pass::SuccessorDrill => (161, 4),
        };
        let primary = [op + 1; 16];
        let writer = [op + 2; 16];
        let new_signer = |purpose| KeyRef {
            version,
            ..site::key(
                purpose,
                InstanceId(if drill { source.instance } else { writer }),
            )
        };
        let (publication, _) =
            offline.deposit(&publisher, new_signer(Purpose::PublicationSignature));
        let (registrar, _) = offline.deposit(&registry, new_signer(Purpose::RegistrySignature));
        let signer: Successor = serde_json::from_value(json!({
            "graph":graph.path(),"graph_digest":digest,"root":MountConfig::from(root.clone()),
            "registrar":MountConfig::from(registry),
            "publication":offline.deposits[&(publication.key.purpose as u8,version)],
            "registry":offline.deposits[&(registrar.key.purpose as u8,version)],
            "recovery":offline.recovery,"archive_key":archive_key,
            "parent":backup.parent,"source_counter":backup.counter,
            "writer_epoch":backup.writer_epoch+1,"recovery_epoch":backup.recovery_epoch+1
        }))
        .unwrap();
        let proposal = if drill {
            signer
                .stage(publisher.clone(), publication.key, || true)
                .unwrap()
        } else {
            let prepared =
                rekey::prepare(backup, offline, graph.path(), &root, &read, &private, owner);
            signer
                .replacement(
                    publisher.clone(),
                    publication.key,
                    prepared,
                    backup.trust.digest,
                    primary,
                    || true,
                )
                .unwrap()
        };
        let staged = serde_json::to_value(proposal).unwrap();
        let successor: Manifest = serde_json::from_value(staged["manifest"].clone()).unwrap();
        let target = Target {
            site: source.site,
            operation: [op; 16],
            primary,
            writer,
            owner: offline.owner.verification_key,
            set: backup.trust.digest,
            sequence: backup.trust.sequence,
            marker: backup.info.marker,
            dump: backup.info.dump,
            length: backup.info.length,
            parent: backup.parent,
            counter: backup.counter + 1,
            successor: serde_json::from_value(staged["successor"].clone()).unwrap(),
            recovery_epoch: backup.recovery_epoch + 1,
            writer_epoch: backup.writer_epoch + 1,
            publication_key: successor.publication_key,
            registry_key: successor.registry_key,
            nonce: sha256(&rsim_inventory::new_secret("").unwrap().0.into_bytes()),
            expires_at: now() + 300,
            drill,
        };
        target.check().unwrap();
        let next = if drill {
            material
                .destination(&recovered, &offline.custody, offline.pin, &successor)
                .unwrap();
            None
        } else {
            let provisioned: GraphKeys = serde_json::from_value(staged["graph"].clone()).unwrap();
            material
                .replacement_destination(
                    &recovered,
                    &offline.custody,
                    offline.pin,
                    &provisioned,
                    writer,
                )
                .unwrap();
            assert!(
                material
                    .destination(&recovered, &offline.custody, offline.pin, &successor)
                    .is_err()
            );
            assert!(
                provisioned
                    .replacement(&material, source.instance, read.clone(), &successor)
                    .is_err()
            );
            provisioned
                .replacement(&material, writer, read.clone(), &successor)
                .unwrap();
            Some(provisioned)
        };
        Self {
            pass,
            root,
            target,
            source,
            successor,
            registry_revision: staged["registry_revision"].as_i64().unwrap(),
            registry_digest: serde_json::from_value(staged["registry_digest"].clone()).unwrap(),
            index_digest: serde_json::from_value(staged["index_digest"].clone()).unwrap(),
            recovered,
            material,
            read,
            publisher,
            signer: publication,
            next,
            _state: state,
            _private: private,
        }
    }

    pub fn recover(
        &self,
        backup: &Backup,
        offline: &Offline,
        owner: &Ed25519KeyPair,
        database: &destination::Database,
    ) -> rsim_inventory::recovery::import::Restored {
        let target = &self.target;
        let store = Store::open(&self.root.path).unwrap();
        let package = Package::authenticate(&store, &backup.trust, &backup.receipt).unwrap();
        let request = target.request();
        let records = self.material.release_records(package.escrow()).unwrap();
        let message = request.message(&records).unwrap();
        let approvals = [Approval {
            signer: offline.owner.id,
            signature: owner.sign(&message).as_ref().try_into().unwrap(),
        }];
        let device = OfflineDevice::open(
            offline.custody.clone(),
            offline.pin,
            ApprovalPolicy::Owner(offline.owner),
            request.destination,
            || Ok(now()),
        )
        .unwrap();
        assert!(device.release(request, &records, &[]).is_err());
        let released = device.release(request, &records, &approvals).unwrap();
        assert!(device.release(request, &records, &approvals).is_err());
        let (key, keys) = self
            .material
            .install(self.recovered.clone(), request, released, || {
                target.check().map_err(|_| Fault::Forbidden)
            })
            .unwrap();
        let prior = Reader::open(&keys, target, &self.source, &store, decoder()).unwrap();
        let access = prior.access().unwrap();
        let previous = Position {
            revision: backup.counter,
            digest: Digest(backup.parent),
        };
        let dump = package
            .inspect(&key, &self.source.trust(), previous, &access)
            .unwrap();
        assert_eq!(dump.marker(), backup.info.marker);
        assert_eq!(dump.dump_length(), backup.info.length);
        assert_eq!(dump.dump_digest(), backup.info.dump);
        let provider = self.next.as_ref().map(|g| {
            g.replacement(
                &self.material,
                target.writer,
                self.read.clone(),
                &self.successor,
            )
            .unwrap()
        });
        let next = Reader::open(
            provider.as_ref().unwrap_or(&keys),
            target,
            &self.successor,
            &store,
            decoder(),
        )
        .unwrap();
        let access = next.access().unwrap();
        let fresh = store
            .verify(
                &self.successor.trust(),
                &access,
                target.counter,
                target.successor,
            )
            .unwrap();
        copies::recovered(
            &store,
            &fresh,
            &access,
            &target.set,
            if self.pass == Pass::SuccessorDrill {
                3
            } else {
                2
            },
        );
        let plan = target.plan(&dump, &fresh).unwrap();
        eprintln!(
            "pilot: approved one offline release, denied replay, matched the dump and both signed graphs"
        );
        database.transfer(&plan, &dump)
    }
}
