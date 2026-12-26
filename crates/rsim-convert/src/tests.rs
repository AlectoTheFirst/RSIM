mod incident;
use crate::{
    Failure,
    journal::Journal,
    legacy::*,
    translation::{self, Target},
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_store::{
    Hash as Id,
    codec::{
        self, Descriptor, Digest, Generation, IndexPage, Installation, Purpose, Registry,
        RegistryPage, Scope, WrappedGeneration, sha256,
    },
    immutable::{Access, Error, Result, StagedGraph, Store, Trust},
    parts::{Budget, Decoder, Request},
};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;

const SITE: Installation = [1; 16];
const DATA: Digest = [3; 32];
const INDEX: Digest = [4; 32];
const NEXT_INDEX: Digest = [8; 32];
const REGISTRY: Digest = [5; 32];

struct Fixture {
    reader: Option<(Request, Decoder)>,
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

    fn table_reader(&self) -> Result<(&Request, &Decoder)> {
        let (r, d) = self.reader.as_ref().ok_or(Error::Authority)?;
        Ok((r, d))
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
            reader: None,
            root,
            store,
            publisher,
            registrar,
            keys: std::array::from_fn(|_| {
                let mut key = [0; 32];
                SystemRandom::new().fill(&mut key).unwrap();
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
            inventory_version: 0,
            registry_revision: 1,
            registry_digest,
            index: sealed.reference,
        })
    }
}

fn private() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[test]
fn journal_binding_excludes_mixed_resume_and_partial_writes() {
    let dir = private();
    let open = |binding| Journal::open(dir.path(), zeroize::Zeroizing::new([2; 32]), [binding; 32]);
    let journal = open(3).unwrap();
    journal.put(b"capture", &"private-capture-fixture").unwrap();
    assert!(journal.put(b"capture", &"replacement").is_err());
    assert!(open(3).is_err());
    drop(journal);
    assert!(open(4).is_err());
    let partial = dir.path().join(".partial-synthetic");
    std::fs::write(&partial, b"interrupted").unwrap();
    let journal = open(3).unwrap();
    assert_eq!(
        journal.get::<String>(b"capture").unwrap().unwrap(),
        "private-capture-fixture"
    );
    let file = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.file_name().unwrap().len() == 64)
        .unwrap();
    let mut bytes = std::fs::read(&file).unwrap();
    assert!(!bytes.windows(7).any(|p| p == b"private"));
    bytes[30] ^= 1;
    std::fs::write(file, bytes).unwrap();
    assert_eq!(journal.get::<String>(b"capture"), Err(Failure::Journal));
}

struct Os;
impl rsim_store::Entropy for Os {
    fn key(&mut self) -> [u8; 32] {
        aws_lc_rs::rand::generate(&SystemRandom::new())
            .unwrap()
            .expose()
    }
    fn nonce(&mut self) -> [u8; 24] {
        aws_lc_rs::rand::generate(&SystemRandom::new())
            .unwrap()
            .expose()
    }
}

const BODY: &[u8] = br#"{"config":"private-capture-fixture","timestamp":42}"#;
fn make_rule() -> Rule {
    let mut rule = Rule {
        release: Id([15; 32]),
        classifier_revision: Id([16; 32]),
        extractor_revision: Id([17; 32]),
        classifier: Id([0; 32]),
        extractor: Id([0; 32]),
        vendor: "synthetic".into(),
        section: "config".into(),
        command: "show".into(),
        class: rsim_store::Class::Configuration,
        format: rsim_store::Format::Json,
        optional: false,
        canonicalization: 1,
        volatile: vec![],
        keep: vec!["config".into()],
        selection_receipt: Id([18; 32]),
        schemas: vec![("addresses".into(), 1)],
    };
    (rule.classifier, rule.extractor) = rule.revisions().unwrap();
    rule
}

fn legacy_store(path: &std::path::Path, tables: bool) -> rsim_store::Store {
    use rsim_store::Entropy;
    use rsim_store::{Cell::Str, DeviceUpdate, HaSetting, Keys, SectionEntry, SectionStatus};
    let store = rsim_store::Store::open(path, Keys::new(Os.key(), Os.key())).unwrap();
    let spec = make_rule();
    let blob = store.put_blob(BODY, &mut Os).unwrap();
    let entry = SectionEntry {
        name: "config".into(),
        command: "show".into(),
        class: spec.class,
        format: spec.format,
        change_hash: Some(spec.changed(store.keys(), BODY).unwrap()),
        blob: Some(blob),
        status: SectionStatus::Fresh,
        collected_at: Some(900),
    };
    let mut a = store.begin(1000).unwrap();
    for device in ["a-removed", "b-retained"] {
        let mut rows = BTreeMap::new();
        if tables {
            rows.insert(
                "addresses".to_string(),
                vec![(
                    blob,
                    vec![vec![
                        Str(format!("{device}-interface")),
                        Str("192.0.2.1/32".into()),
                    ]],
                )],
            );
        }
        let mut partial = entry.clone();
        partial.name = "partial".into();
        partial.change_hash = None;
        a.add(DeviceUpdate {
            device: device.into(),
            vendor: "synthetic".into(),
            collected_at: 900,
            sections: vec![entry.clone(), partial],
            tables: rows,
            management_address: None,
            ssh_host_key: None,
            other_names: Vec::new(),
            ha: HaSetting::None,
        })
        .unwrap();
    }
    a.prepare().unwrap().unwrap().publish().unwrap();
    let mut b = store.begin(2000).unwrap();
    b.remove("a-removed");
    b.prepare().unwrap().unwrap().publish().unwrap();
    let mut c = store.begin(3000).unwrap();
    c.write_unchanged();
    c.prepare().unwrap().unwrap().publish().unwrap();
    // Only the synthetic checkpoint remains, but its shared file has a dead prefix.
    store.prune(2000).unwrap();
    store
}

fn plan(store: &rsim_store::Store, initial: &StagedGraph) -> Evidence {
    let mut plan = Evidence {
        version: 1,
        destination: SITE,
        genesis: Id(initial.descriptor().digest()),
        source: inventory(store.dir()).unwrap(),
        writer_fence: Id([19; 32]),
        rollback_receipt: Id([20; 32]),
        approver: [8; 16],
        provenance: Id([21; 32]),
        references: Id([32; 32]),
        window_seconds: 3600,
        migration_seconds: 1200,
        rollback_seconds: 1800,
        capacity: Capacity {
            available: 512 * 1024 * 1024,
            destination: 1024 * 1024,
            rollback: 1024 * 1024,
            staging: 1024 * 1024,
            indexes: 1024 * 1024,
            temporary: 1024 * 1024,
        },
        cycles: BTreeMap::new(),
        rules: BTreeMap::new(),
        manifests: BTreeMap::new(),
    };
    for cycle in [1u64, 2] {
        let digest =
            sha256(&std::fs::read(store.dir().join(format!("snapshots/{cycle:020}"))).unwrap());
        plan.cycles.insert(
            cycle,
            Disposition::Retain {
                manifest: Id(digest),
                receipt: Id([22; 32]),
                scope: Id([23; 32]),
                limitations: Id([24; 32]),
            },
        );
    }
    let id = store.snapshot_manifest(1).unwrap().devices["b-retained"];
    let mut sections = BTreeMap::new();
    for name in ["config", "partial"] {
        let mut rule = make_rule();
        rule.section = name.into();
        (rule.classifier, rule.extractor) = rule.revisions().unwrap();
        let rule_id = identity(&rule).unwrap();
        plan.rules.insert(rule_id, rule);
        sections.insert(name.into(), rule_id);
    }
    plan.manifests.insert(
        id,
        DeviceProof {
            trust_revision: 1,
            trust_receipt: Id([25; 32]),
            sections,
        },
    );
    plan
}

#[test]
fn historical_decisions_are_independent_of_valid_tags() {
    let src = private();
    let store = legacy_store(src.path(), false);
    let initial = Fixture::new().empty().unwrap();
    let evidence = plan(&store, &initial);
    let mut wrong = evidence.clone();
    wrong.cycles.insert(
        1,
        Disposition::Quarantine {
            reason: Id([23; 32]),
            owner_decision: Id([24; 32]),
            dependents: Id([25; 32]),
        },
    );
    assert!(matches!(wrong.inspect(&store), Err(Failure::Provenance)));
    let mut wrong = evidence.clone();
    wrong.rules.values_mut().next().unwrap().keep.clear();
    assert_eq!(
        wrong.validate(SITE, initial.descriptor().digest()),
        Err(Failure::Rules)
    );
    assert!(matches!(wrong.inspect(&store), Err(Failure::Rules)));
    let mut wrong = evidence.clone();
    wrong.capacity.available = 1;
    assert_eq!(
        wrong.validate(SITE, initial.descriptor().digest()),
        Err(Failure::Budget)
    );
    std::fs::write(src.path().join("unreviewed"), b"extra").unwrap();
    assert!(matches!(evidence.inspect(&store), Err(Failure::Provenance)));
}

fn exercise(tables: bool) {
    let source = private();
    let legacy = legacy_store(source.path(), tables);
    let mut dest = Fixture::new();
    if tables {
        let budget = Budget::new(640 << 20, 64 << 20, 1).unwrap();
        let request = budget.request(512 << 20).unwrap();
        let executable = std::env::current_exe().unwrap();
        let decoder = Decoder::installed(
            executable
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("rsim-table-decoder"),
        )
        .unwrap();
        dest.reader = Some((request, decoder));
    }
    let initial = dest.empty().unwrap();
    let plan = plan(&legacy, &initial);
    let dir = private();
    let journal = Journal::open(
        dir.path(),
        zeroize::Zeroizing::new([31; 32]),
        identity(&plan).unwrap().0,
    )
    .unwrap();
    let out = Target {
        access: &dest,
        store: &dest.store,
        initial: &initial,
        generation: DATA,
        index: INDEX,
        journal: &journal,
    };
    let interrupted = translation::convert(&plan, &legacy, &out, |_| Err(Failure::Admission));
    assert!(matches!(interrupted, Err(Failure::Admission)));
    let run = || {
        translation::convert(&plan, &legacy, &out, |d| {
            Ok(d.sign(sign(&dest.publisher)).unwrap())
        })
        .unwrap()
    };
    let report = run();
    assert_eq!(report.snapshots, 2);
    assert_eq!(report.blobs, 1);
    assert_eq!(report.rows, u64::from(tables));
    assert!(report == run());
    let verified = dest
        .store
        .verify(&dest.trust, &dest, 1, report.graph.0)
        .unwrap();
    let observations = dest.store.observations(&verified, &dest, 2).unwrap();
    let current = &observations["b-retained"];
    let mapping = translation::mappings(&journal, 2).unwrap();
    let id = &mapping.devices["b-retained"].sections["config"];
    assert_eq!(id.old, legacy.keys().hash(BODY));
    assert_ne!(id.old, id.new);
    assert!(current.manifest.sections[1].change_hash.is_none());
    assert_eq!(current.manifest.sections[0].collected_at, Some(900));
    let bytes = dest
        .store
        .capture(
            &verified,
            &dest,
            current.evidence[0].capture.as_ref().unwrap(),
            1024,
        )
        .unwrap();
    assert_eq!(&*bytes, BODY);
    let spec = make_rule();
    let name = dest.naming_key().unwrap();
    let unchanged = spec
        .new_change(
            name,
            br#"{"config":"private-capture-fixture","timestamp":43}"#,
        )
        .unwrap();
    assert_eq!(Some(unchanged), id.new_change);
    let changed = spec
        .new_change(name, br#"{"config":"legitimate-change","timestamp":44}"#)
        .unwrap();
    assert_ne!(Some(changed), id.new_change);
    if tables {
        use arrow_array::StringArray;
        let page = dest
            .store
            .table_page(&verified, &dest, 0, "addresses")
            .unwrap();
        let range = &current.manifest.tables["addresses"];
        assert_eq!((range.first_row, range.rows, page.rows), (0, 1, 1));
        let (reader, decoder) = dest.table_reader().unwrap();
        let source = dest.store.table_source(&verified, &dest);
        let rows = reader
            .read(decoder, &source, &page, &rsim_store::ADDRESSES, range)
            .unwrap();
        let string = |i| {
            rows[0]
                .column(i)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap()
                .value(0)
        };
        assert_eq!(string(0), "b-retained");
        assert_eq!(string(1), id.new.to_string());
        assert_eq!(string(3), "b-retained-interface");
    }
    assert!(dest.root.path().is_dir());
}

#[test]
fn protected_checkpoint_and_incremental_resume() {
    exercise(false)
}

#[test]
#[ignore = "build the installed rsim-table-decoder in the same profile first"]
fn shared_range_compacts_and_rewrites_only_its_surviving_blob() {
    exercise(true)
}
