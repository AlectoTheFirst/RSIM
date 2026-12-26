use super::*;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use std::cell::Cell;
use std::os::unix::fs::PermissionsExt;

const SITE: Installation = [1; 16];
const DATA: Digest = [3; 32];
const INDEX: Digest = [4; 32];
const NEXT_INDEX: Digest = [8; 32];
const REGISTRY: Digest = [5; 32];

struct Fixture {
    root: tempfile::TempDir,
    store: Store,
    publisher: Ed25519KeyPair,
    registrar: Ed25519KeyPair,
    keys: [Digest; 5],
    denied: Cell<bool>,
    trust: Trust,
}

impl Access for Fixture {
    fn check(&self) -> Result<()> {
        if self.denied.get() {
            return Err(Error::Authority);
        }
        Ok(())
    }

    fn generation(&self, scope: Scope, id: Digest) -> Result<Generation<'_>> {
        self.check()?;
        let key = match (scope, id) {
            (Scope::Generation, DATA) => &self.keys[0],
            (Scope::IndexBootstrap, INDEX) => &self.keys[1],
            (Scope::IndexBootstrap, NEXT_INDEX) => &self.keys[3],
            (Scope::RegistryBootstrap, REGISTRY) => &self.keys[2],
            _ => return Err(Error::Authority),
        };
        Ok(Generation::new(SITE, id, scope, key)?)
    }

    fn naming_key(&self) -> Result<&Digest> {
        self.check()?;
        Ok(&self.keys[4])
    }

    fn validate(&self, entry: &WrappedGeneration) -> Result<()> {
        self.check()?;
        if entry.generation != DATA
            || entry.key_id != [6; 32]
            || entry.key_version != 1
            || entry.recipient != [7; 16]
            || entry.envelope != b"fixture-envelope"
        {
            return Err(Error::Authority);
        }
        Ok(())
    }
}

fn sign(key: &Ed25519KeyPair) -> impl FnOnce(&[u8]) -> codec::Result<[u8; 64]> + '_ {
    |message| Ok(key.sign(message).as_ref().try_into().unwrap())
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = Store::open(root.path()).unwrap();
        let publisher = Ed25519KeyPair::generate().unwrap();
        let registrar = Ed25519KeyPair::generate().unwrap();
        let trust = Trust {
            installation: SITE,
            publication_key: publisher.public_key().as_ref().try_into().unwrap(),
            registry_key: registrar.public_key().as_ref().try_into().unwrap(),
            max_objects: 128,
            max_bytes: 8 * 1024 * 1024,
        };
        Self {
            root,
            store,
            publisher,
            registrar,
            keys: std::array::from_fn(|_| {
                let mut key = [0; 32];
                getrandom::fill(&mut key).unwrap();
                key
            }),
            denied: Cell::new(false),
            trust,
        }
    }

    fn stage(&self, descriptor: Descriptor) -> Result<StagedGraph> {
        let bytes = descriptor.sign(sign(&self.publisher))?;
        let digest = self.store.put_descriptor(&bytes)?;
        self.store
            .verify(&self.trust, self, descriptor.counter, digest)
    }

    fn empty(&self) -> Result<StagedGraph> {
        let registry_page = RegistryPage {
            generations: vec![WrappedGeneration {
                generation: DATA,
                key_id: [6; 32],
                key_version: 1,
                recipient: [7; 16],
                envelope: b"fixture-envelope".to_vec(),
            }],
            children: vec![],
        };
        let sealed = self
            .generation(Scope::RegistryBootstrap, REGISTRY)?
            .seal(Purpose::RegistryPage, &registry_page.encode()?)?;
        self.store.put(&sealed)?;
        let registry = Registry {
            installation: SITE,
            revision: 1,
            root: sealed.reference,
        };
        let registry_digest = self
            .store
            .put_registry(&registry.sign(sign(&self.registrar))?)?;
        let index = IndexPage {
            level: 0,
            entries: vec![],
        };
        let sealed = self
            .generation(Scope::IndexBootstrap, INDEX)?
            .seal(Purpose::IndexPage, &index.encode()?)?;
        self.store.put(&sealed)?;
        self.stage(Descriptor {
            installation: SITE,
            recovery_epoch: 1,
            writer_epoch: 1,
            counter: 0,
            parent: None,
            snapshot: None,
            inventory_version: 1,
            registry_revision: 1,
            registry_digest,
            index: sealed.reference,
        })
    }

    fn first(&self, empty: &StagedGraph) -> Result<StagedGraph> {
        let snapshot = Snapshot {
            cycle: 0,
            time_ms: 1000,
            inventory_version: 1,
            checkpoint: true,
        };
        let index = self.store.stage_checkpoint(
            snapshot,
            &self.generation(Scope::Generation, DATA)?,
            &self.generation(Scope::IndexBootstrap, INDEX)?,
        )?;
        self.stage(Descriptor {
            counter: 1,
            parent: Some(empty.descriptor().digest()),
            snapshot: Some(snapshot),
            index,
            ..*empty.descriptor().record()
        })
    }
}

#[test]
fn signed_empty_and_first_checkpoint_survive_reopen() {
    let f = Fixture::new();
    let empty = f.empty().unwrap();
    let first = f.first(&empty).unwrap();
    let store = Store::open(f.root.path()).unwrap();
    let loaded = store
        .verify(&f.trust, &f, 1, first.descriptor().digest())
        .unwrap();
    loaded
        .descriptor()
        .record()
        .check_parent(empty.descriptor())
        .unwrap();
    assert_eq!(loaded.descriptor_bytes(), first.descriptor_bytes());
    assert_eq!(loaded.registry_bytes(), empty.registry_bytes());
    assert_eq!(loaded.descriptor().record().snapshot.unwrap().cycle, 0);
}

#[test]
fn sync_interruptions_do_not_replace_the_committed_graph_or_reveal_a_partial_file() {
    use files::Fault;
    let f = Fixture::new();
    let empty = f.empty().unwrap();
    let pinned = empty.descriptor().digest();
    for fault in [
        Fault::Partial,
        Fault::BeforeFileSync,
        Fault::AfterFileSync,
        Fault::BeforeDirectorySync,
        Fault::AfterDirectorySync,
    ] {
        *f.store.fault.lock().unwrap() = Some(fault);
        assert!(matches!(f.first(&empty), Err(Error::Storage)));
        let reopened = Store::open(f.root.path()).unwrap();
        let original = reopened.verify(&f.trust, &f, 0, pinned).unwrap();
        assert_eq!(original.descriptor_bytes(), empty.descriptor_bytes());
        assert!(original.snapshots().next().is_none());
    }
    let complete = f.first(&empty).unwrap();
    complete.check_parent(&empty).unwrap();
    assert!(matches!(
        f.store.put_descriptor(complete.descriptor_bytes()),
        Err(Error::Conflict)
    ));
    f.store
        .verify(&f.trust, &f, 1, complete.descriptor().digest())
        .unwrap();
}

#[test]
fn wrong_authority_or_limits_refuse_an_otherwise_valid_graph() {
    let f = Fixture::new();
    let empty = f.empty().unwrap();
    let first = f.first(&empty).unwrap();
    let digest = first.descriptor().digest();
    let verify = |trust: Trust| f.store.verify(&trust, &f, 1, digest);
    assert!(matches!(
        verify(Trust {
            max_bytes: 4096,
            ..f.trust
        }),
        Err(Error::Limit)
    ));
    assert!(matches!(
        verify(Trust {
            max_objects: 2,
            ..f.trust
        }),
        Err(Error::Limit)
    ));
    let wrong = Ed25519KeyPair::generate()
        .unwrap()
        .public_key()
        .as_ref()
        .try_into()
        .unwrap();
    for trust in [
        Trust {
            registry_key: wrong,
            ..f.trust
        },
        Trust {
            publication_key: wrong,
            ..f.trust
        },
        Trust {
            installation: [2; 16],
            ..f.trust
        },
    ] {
        assert!(matches!(verify(trust), Err(Error::Integrity)));
    }
    f.denied.set(true);
    assert!(matches!(verify(f.trust), Err(Error::Authority)));
    assert!(matches!(
        f.store
            .read(&first, &f, &first.descriptor().record().index, 4096),
        Err(Error::Authority)
    ));
    f.denied.set(false);
    verify(f.trust).unwrap();
}

#[test]
fn an_unlinked_or_truncated_child_fails_closed_without_falling_back() {
    for truncate in [false, true] {
        let f = Fixture::new();
        let empty = f.empty().unwrap();
        let first = f.first(&empty).unwrap();
        let checkpoint = &first.snapshots().next().unwrap().1;
        let path = f.root.path().join(if truncate {
            files::payload_name(checkpoint)
        } else {
            files::wrap_name(checkpoint)
        });
        if truncate {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(10)
                .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        } else {
            std::fs::rename(&path, f.root.path().join("unlinked")).unwrap();
        }
        let reopened = Store::open(f.root.path()).unwrap();
        assert!(matches!(
            reopened.verify(&f.trust, &f, 1, first.descriptor().digest()),
            Err(Error::Integrity)
        ));
        reopened
            .verify(&f.trust, &f, 0, empty.descriptor().digest())
            .unwrap();
    }
}

#[test]
fn same_cycle_rotation_keeps_the_payload_and_old_wrap_reachable() {
    let f = Fixture::new();
    let empty = f.empty().unwrap();
    let first = f.first(&empty).unwrap();
    let old = first.descriptor().record().index;
    let next = f.store.rewrap(&first, &f, &old, NEXT_INDEX).unwrap();
    let rotated = f
        .stage(Descriptor {
            counter: 2,
            parent: Some(first.descriptor().digest()),
            index: next,
            ..*first.descriptor().record()
        })
        .unwrap();
    rotated.check_parent(&first).unwrap();
    assert_eq!(next.object, old.object);
    assert_eq!(next.digest, old.digest);
    assert_ne!(next.wrap_digest, old.wrap_digest);
    assert_eq!(next.wrap_version, old.wrap_version + 1);
    let before = f.store.read(&first, &f, &old, 4096).unwrap();
    let after = f.store.read(&rotated, &f, &next, 4096).unwrap();
    assert_eq!(before.as_slice(), after.as_slice());
    assert!(matches!(
        f.store.read(&first, &f, &next, 4096),
        Err(Error::Integrity)
    ));
    assert!(matches!(
        f.store.read(&rotated, &f, &old, 4096),
        Err(Error::Integrity)
    ));
}

#[test]
fn descriptor_state_must_match_the_reachable_history_exactly() {
    let f = Fixture::new();
    let empty = f.empty().unwrap();
    let first = f.first(&empty).unwrap();
    for descriptor in [
        Descriptor {
            index: empty.descriptor().record().index,
            ..*first.descriptor().record()
        },
        Descriptor {
            snapshot: None,
            ..*first.descriptor().record()
        },
    ] {
        assert!(matches!(f.stage(descriptor), Err(Error::Integrity)));
    }
    let invalid = IndexPage {
        level: 0,
        entries: vec![IndexEntry {
            name: snapshot_key(first.descriptor().record().snapshot.unwrap()),
            reference: Reference {
                purpose: Purpose::RawSection,
                ..first.snapshots().next().unwrap().1
            },
        }],
    };
    let sealed = f
        .generation(Scope::IndexBootstrap, INDEX)
        .unwrap()
        .seal(Purpose::IndexPage, &invalid.encode().unwrap())
        .unwrap();
    f.store.put(&sealed).unwrap();
    assert!(matches!(
        f.stage(Descriptor {
            index: sealed.reference,
            ..*first.descriptor().record()
        }),
        Err(Error::Integrity)
    ));
}

#[test]
fn publisher_race_installs_one_object_without_overwrite() {
    let f = Fixture::new();
    let sealed = f
        .generation(Scope::Generation, DATA)
        .unwrap()
        .seal(Purpose::RawSection, b"authorized fixture")
        .unwrap();
    let store = &f.store;
    std::thread::scope(|scope| {
        let one = scope.spawn(|| store.put(&sealed));
        let two = scope.spawn(|| store.put(&sealed));
        let outcomes = [one.join().unwrap(), two.join().unwrap()];
        assert!(outcomes.contains(&Ok(())));
        assert!(outcomes.contains(&Err(Error::Conflict)));
    });
    let bytes = std::fs::read(f.root.path().join(files::payload_name(&sealed.reference))).unwrap();
    assert!(bytes == sealed.payload);
    assert!(!bytes.windows(18).any(|p| p == b"authorized fixture"));
}

#[test]
fn incremental_history_checks_every_capture_and_empty_table_before_handoff() {
    use crate::codec::CapturePart;
    let f = Fixture::new();
    let empty = f.empty().unwrap();
    let checkpoint = f.first(&empty).unwrap();
    let (previous, parent) = *checkpoint.snapshots().next().unwrap();
    let seal = |purpose, bytes: &[u8]| {
        let key = match purpose {
            Purpose::IndexPage => f.generation(Scope::IndexBootstrap, INDEX),
            _ => f.generation(Scope::Generation, DATA),
        }
        .unwrap();
        let sealed = key.seal(purpose, bytes).unwrap();
        f.store.put(&sealed).unwrap();
        sealed.reference
    };
    let index = |entries| {
        seal(
            Purpose::IndexPage,
            &IndexPage { level: 0, entries }.encode().unwrap(),
        )
    };
    let bytes = b"fixture collection";
    let raw = seal(Purpose::RawSection, bytes);
    let name = *blake3::keyed_hash(f.naming_key().unwrap(), bytes).as_bytes();
    let capture = Capture {
        length: bytes.len() as u64,
        digest: sha256(bytes),
        logical_name: crate::Hash(name),
        parts: vec![CapturePart {
            first_byte: 0,
            reference: raw,
        }],
    };
    let manifest = seal(Purpose::DeviceManifest, &capture.encode().unwrap());
    let devices = index(vec![IndexEntry {
        name,
        reference: manifest,
    }]);
    let page = TablePage {
        table: "routes".into(),
        cycle: 1,
        schema: 3,
        rows: 0,
        parts: vec![],
    };
    let table = seal(Purpose::TablePart, &page.encode().unwrap());
    let tables = index(vec![IndexEntry {
        name: table_key(&page.table, page.cycle),
        reference: table,
    }]);
    let snapshot = Snapshot {
        cycle: 1,
        time_ms: 2000,
        inventory_version: 2,
        checkpoint: false,
    };
    let context = crate::SnapshotManifest {
        cycle: 1,
        time: snapshot.time_ms,
        inventory_version: Some(snapshot.inventory_version),
        parent: Some(0),
        checkpoint: false,
        devices: BTreeMap::new(),
        schemas: BTreeMap::new(),
        sites: BTreeMap::new(),
        removed: BTreeSet::new(),
    };
    let links = SnapshotGraph {
        devices,
        tables,
        parent: Some(parent),
    };
    let current = seal(Purpose::SnapshotManifest, &links.encode(&context).unwrap());
    let root = index(vec![
        IndexEntry {
            name: snapshot_key(previous),
            reference: parent,
        },
        IndexEntry {
            name: snapshot_key(snapshot),
            reference: current,
        },
    ]);
    let latest = f
        .stage(Descriptor {
            counter: 2,
            parent: Some(checkpoint.descriptor().digest()),
            index: root,
            snapshot: Some(snapshot),
            inventory_version: 2,
            ..*checkpoint.descriptor().record()
        })
        .unwrap();
    latest.check_parent(&checkpoint).unwrap();
    assert_eq!(latest.snapshots().count(), 2);

    let altered = SnapshotGraph {
        devices: index(vec![]),
        ..links
    };
    let changed = seal(
        Purpose::SnapshotManifest,
        &altered.encode(&context).unwrap(),
    );
    let index = index(vec![
        IndexEntry {
            name: snapshot_key(previous),
            reference: parent,
        },
        IndexEntry {
            name: snapshot_key(snapshot),
            reference: changed,
        },
    ]);
    let replacement = f
        .stage(Descriptor {
            counter: 3,
            parent: Some(latest.descriptor().digest()),
            index,
            ..*latest.descriptor().record()
        })
        .unwrap();
    assert!(matches!(
        replacement.check_parent(&latest),
        Err(Error::Integrity)
    ));
    assert_eq!(
        f.store
            .read(&latest, &f, &raw, bytes.len())
            .unwrap()
            .as_slice(),
        bytes
    );
    assert!(matches!(
        f.store.read(&checkpoint, &f, &raw, bytes.len()),
        Err(Error::Integrity)
    ));
    std::fs::rename(
        f.root.path().join(files::wrap_name(&raw)),
        f.root.path().join("unavailable"),
    )
    .unwrap();
    assert!(matches!(
        f.store
            .verify(&f.trust, &f, 2, latest.descriptor().digest()),
        Err(Error::Integrity)
    ));
    f.store
        .verify(&f.trust, &f, 1, checkpoint.descriptor().digest())
        .unwrap();
}
