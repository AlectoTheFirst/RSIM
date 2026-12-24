//! The write side uses only the signed object codec and disposable keys.
//! Restart through a new store handle, with no collection or live services.
use super::{Error, Fault, Ready, Slots, protected};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_contract::twin::snapshot_name;
use rsim_store::{
    Class, DeviceManifest, Format, HaSetting, Keys, SectionEntry, SectionStatus, SnapshotManifest,
    codec::{
        self, Capture, CapturePart, Descriptor, Digest, Generation, IndexEntry, IndexPage,
        Observation, Purpose, Reference, Registry, RegistryPage, Scope, SectionEvidence, Snapshot,
        SnapshotGraph, WrappedGeneration, device_key,
    },
    immutable::{self, Access, Store, Trust, snapshot_key},
    parts,
};
use rsim_test_support::{fixture_store::TIME, security, triangle};
use std::os::unix::fs::PermissionsExt;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

mod tables;

const SITE: [u8; 16] = [1; 16];
const DATA: Digest = [3; 32];
const INDEX: Digest = [4; 32];
const REGISTRY: Digest = [5; 32];

struct Grants {
    keys: [Digest; 5],
    version: u64,
    registry_outage: AtomicBool,
    denied: AtomicBool,
    tables: Option<(parts::Request, parts::Decoder)>,
}

impl Access for Grants {
    fn check(&self) -> immutable::Result<()> {
        if self.denied.load(Ordering::Acquire) {
            return Err(immutable::Error::Authority);
        }
        Ok(())
    }

    fn generation(&self, scope: Scope, id: Digest) -> immutable::Result<Generation<'_>> {
        self.check()?;
        let key = match (scope, id) {
            (Scope::Generation, DATA) => &self.keys[0],
            (Scope::IndexBootstrap, INDEX) => &self.keys[1],
            (Scope::RegistryBootstrap, REGISTRY)
                if !self.registry_outage.load(Ordering::Acquire) =>
            {
                &self.keys[2]
            }
            _ => return Err(immutable::Error::Authority),
        };
        Ok(Generation::new(SITE, id, scope, key)?)
    }

    fn validate(&self, record: &WrappedGeneration) -> immutable::Result<()> {
        self.check()?;
        if record.generation != DATA
            || record.key_id != [6; 32]
            || record.key_version != self.version
            || record.recipient != [7; 16]
            || record.envelope != self.version.to_be_bytes()
        {
            return Err(immutable::Error::Authority);
        }
        Ok(())
    }

    fn naming_key(&self) -> immutable::Result<&Digest> {
        self.check()?;
        Ok(&self.keys[3])
    }

    fn table_reader(&self) -> immutable::Result<(&parts::Request, &parts::Decoder)> {
        self.check()?;
        self.tables
            .as_ref()
            .map(|(r, d)| (r, d))
            .ok_or(immutable::Error::Authority)
    }
}

fn signer(key: &Ed25519KeyPair) -> impl FnOnce(&[u8]) -> codec::Result<[u8; 64]> + '_ {
    |message| Ok(key.sign(message).as_ref().try_into().unwrap())
}

// The single-switch case exercises local delivery without any remote route.
// The full triangle keeps the fixture configurations and table rows.
fn raw_config(cycle: u64, triangle: bool) -> String {
    let raw = security::config(cycle as usize);
    if triangle {
        raw
    } else {
        raw.replace("198.51.100.1/30", "203.0.113.65/26")
            .replace("198.51.100.5/30", "203.0.113.129/26")
    }
}

struct Writer<'a> {
    store: Store,
    grants: &'a Grants,
}

impl Writer<'_> {
    fn seal(&self, purpose: Purpose, bytes: &[u8]) -> Reference {
        let (scope, id) = match purpose {
            Purpose::IndexPage => (Scope::IndexBootstrap, INDEX),
            Purpose::RegistryPage => (Scope::RegistryBootstrap, REGISTRY),
            _ => (Scope::Generation, DATA),
        };
        let sealed = self
            .grants
            .generation(scope, id)
            .unwrap()
            .seal(purpose, bytes)
            .unwrap();
        self.store.put(&sealed).unwrap();
        sealed.reference
    }

    fn index(&self, mut entries: Vec<IndexEntry>) -> Reference {
        entries.sort_by_key(|e| e.name);
        self.seal(
            Purpose::IndexPage,
            &IndexPage { level: 0, entries }.encode().unwrap(),
        )
    }

    fn registry(&self, registrar: &Ed25519KeyPair, version: u64) -> Digest {
        let page = RegistryPage {
            generations: vec![WrappedGeneration {
                generation: DATA,
                key_id: [6; 32],
                key_version: version,
                recipient: [7; 16],
                envelope: version.to_be_bytes().to_vec(),
            }],
            children: vec![],
        };
        let registry = Registry {
            installation: SITE,
            revision: version,
            root: self.seal(Purpose::RegistryPage, &page.encode().unwrap()),
        };
        self.store
            .put_registry(&registry.sign(signer(registrar)).unwrap())
            .unwrap()
    }

    fn empty(&self, registrar: &Ed25519KeyPair) -> Descriptor {
        let registry_digest = self.registry(registrar, 1);
        Descriptor {
            installation: SITE,
            recovery_epoch: 1,
            writer_epoch: 1,
            counter: 0,
            parent: None,
            snapshot: None,
            inventory_version: 1,
            registry_revision: 1,
            registry_digest,
            index: self.index(vec![]),
        }
    }

    fn section(&self, device: &mut Observation, name: &str, bytes: &[u8]) {
        let key = Keys::new(self.grants.keys[3], self.grants.keys[4]);
        let logical_name = key.hash(bytes);
        let format = if name == "config" {
            Format::Text
        } else {
            Format::Json
        };
        device.manifest.sections.push(SectionEntry {
            name: name.into(),
            command: name.into(),
            format,
            class: if name == "config" {
                Class::Configuration
            } else {
                Class::Observation
            },
            change_hash: Some(logical_name),
            blob: Some(logical_name),
            status: SectionStatus::Fresh,
            collected_at: Some(device.manifest.collected_at),
        });
        device.evidence.push(SectionEvidence {
            classifier: [8; 32],
            extractor: [9; 32],
            capture: Some(Capture {
                length: bytes.len() as u64,
                digest: codec::sha256(bytes),
                logical_name,
                parts: vec![CapturePart {
                    first_byte: 0,
                    reference: self.seal(Purpose::RawSection, bytes),
                }],
            }),
        });
    }

    fn cycle(&self, snapshot: Snapshot, parent: Option<Reference>) -> Reference {
        let mut switches = triangle::devices(false);
        if self.grants.tables.is_none() {
            switches.truncate(1);
        }
        switches[0].config = raw_config(snapshot.cycle, self.grants.tables.is_some());
        let mut devices: Vec<_> = switches
            .iter()
            .map(|switch| {
                let mut record = Observation {
                    manifest: DeviceManifest {
                        device: switch.name.clone(),
                        vendor: "nxos".into(),
                        collected_at: snapshot.time_ms,
                        sections: vec![],
                        tables: Default::default(),
                        management_address: None,
                        ssh_host_key: None,
                        other_names: vec![],
                        ha: HaSetting::None,
                        capture_bgp: None,
                    },
                    site: Some("fixture".to_owned()),
                    trust_revision: 1,
                    trust_digest: [9; 32],
                    evidence: vec![],
                };
                self.section(&mut record, "config", switch.config.as_bytes());
                if self.grants.tables.is_some() {
                    self.section(&mut record, "lldp", switch.lldp.as_bytes());
                }
                record
            })
            .collect();
        let tables = if self.grants.tables.is_some() {
            tables::stage(self, snapshot, &switches, &mut devices)
        } else {
            self.index(vec![])
        };
        let devices = self.index(
            devices
                .iter()
                .map(|record| IndexEntry {
                    name: device_key(self.grants.naming_key().unwrap(), &record.manifest.device),
                    reference: self.seal(Purpose::DeviceManifest, &record.encode().unwrap()),
                })
                .collect(),
        );
        let graph = SnapshotGraph {
            devices,
            tables,
            parent,
        };
        let manifest = SnapshotManifest {
            cycle: snapshot.cycle,
            time: snapshot.time_ms,
            parent: snapshot.cycle.checked_sub(1),
            checkpoint: snapshot.checkpoint,
            inventory_version: Some(snapshot.inventory_version),
            devices: Default::default(),
            schemas: Default::default(),
            removed: Default::default(),
            sites: Default::default(),
        };
        self.seal(
            if snapshot.checkpoint {
                Purpose::Checkpoint
            } else {
                Purpose::SnapshotManifest
            },
            &graph.encode(&manifest).unwrap(),
        )
    }

    fn history(&self) -> (Trust, Vec<Digest>, Digest) {
        let registrar = Ed25519KeyPair::generate().unwrap();
        let publisher = Ed25519KeyPair::generate().unwrap();
        let trust = Trust {
            installation: SITE,
            publication_key: publisher.public_key().as_ref().try_into().unwrap(),
            registry_key: registrar.public_key().as_ref().try_into().unwrap(),
            max_objects: 512,
            max_bytes: 16 * 1024 * 1024,
        };
        let sign = |descriptor: Descriptor| {
            self.store
                .put_descriptor(&descriptor.sign(signer(&publisher)).unwrap())
                .unwrap()
        };
        let mut descriptor = self.empty(&registrar);
        let mut digests = vec![sign(descriptor)];
        let mut cycles = Vec::new();
        let mut parent = None;
        for cycle in 0..3 {
            let snapshot = Snapshot {
                cycle,
                time_ms: TIME + 1000 * cycle,
                inventory_version: 1,
                checkpoint: cycle == 0,
            };
            let reference = self.cycle(snapshot, parent);
            parent = Some(reference);
            cycles.push((snapshot, reference));
            descriptor = Descriptor {
                counter: cycle + 1,
                parent: digests.last().copied(),
                snapshot: Some(snapshot),
                index: self.index(
                    cycles
                        .iter()
                        .map(|&(s, reference)| IndexEntry {
                            name: snapshot_key(s),
                            reference,
                        })
                        .collect(),
                ),
                ..descriptor
            };
            digests.push(sign(descriptor));
        }
        let rotated = sign(Descriptor {
            counter: descriptor.counter + 1,
            parent: digests.last().copied(),
            registry_digest: self.registry(&registrar, 2),
            registry_revision: 2,
            ..descriptor
        });
        (trust, digests, rotated)
    }
}

struct History {
    dir: tempfile::TempDir,
    trust: Trust,
    digests: Vec<Digest>,
    rotated: Digest,
    grants: Arc<Grants>,
}

fn history(tables: Option<(parts::Request, parts::Decoder)>) -> History {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let grants = Arc::new(Grants {
        keys: std::array::from_fn(|_| {
            let mut k = [0; 32];
            getrandom::fill(&mut k).unwrap();
            k
        }),
        denied: AtomicBool::new(false),
        registry_outage: AtomicBool::new(false),
        version: 1,
        tables,
    });
    let (trust, digests, rotated) = Writer {
        store: Store::open(dir.path()).unwrap(),
        grants: &grants,
    }
    .history();
    History {
        dir,
        trust,
        digests,
        rotated,
        grants,
    }
}

/// Reopen the same signed fixture for the isolated restore verifier.
pub(crate) fn restored() -> (
    tempfile::TempDir,
    Trust,
    Vec<Digest>,
    Arc<impl Access + Send + Sync + 'static>,
) {
    let h = history(Some(decoder()));
    (h.dir, h.trust, h.digests, h.grants)
}

fn controls() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../../../deploy/tests/security/fixtures/estate.json"
    ))
    .unwrap()
}

fn check_restart(tables: Option<(parts::Request, parts::Decoder)>) {
    let History {
        dir,
        trust,
        digests,
        grants,
        ..
    } = history(tables);
    let fixture = controls();
    let name = |cycle: u64| snapshot_name(TIME + 1000 * cycle);
    for (count, digest) in digests.into_iter().enumerate() {
        let count = count as u64;
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let graph = Arc::new(
            store
                .verify(&trust, grants.as_ref(), count, digest)
                .unwrap(),
        );
        let mut compiled = Vec::new();
        let slots = Slots::build(graph.snapshots().copied(), |snapshot| {
            compiled.push(snapshot.cycle);
            protected::load(store.clone(), graph.clone(), grants.clone(), snapshot.cycle)
        })
        .unwrap();
        assert_eq!(
            compiled,
            (count.saturating_sub(2)..count).collect::<Vec<_>>()
        );
        let status = slots.status();
        assert_eq!(status.current, count.checked_sub(1).map(name));
        assert_eq!(status.previous, count.checked_sub(2).map(name));
        assert!(!status.stale);
        for cycle in compiled {
            let id = name(cycle);
            let twin = &slots.select(Some(&id)).unwrap().value;
            let source = twin.source.as_ref().unwrap();
            assert!(source.store.folder().is_none());
            let blob = source.snapshot.devices["r1"]
                .section("config")
                .unwrap()
                .blob
                .unwrap();
            let raw = source.store.read_blob(&blob).unwrap();
            assert_eq!(raw, raw_config(cycle, grants.tables.is_some()).as_bytes());
            let file = format!("r1/config@{:.12}", blob.to_string());
            let expected = &security::ANSWERS[cycle as usize];
            if grants.tables.is_some() {
                tables::check(twin, expected.mtu);
            }
            if count == 3 {
                let scenario = rsim_cli::commands::load_on(twin, "", &[], None).unwrap();
                assert_eq!(scenario.identity.id, id);
                assert!(
                    rsim_cli::tables::frame(twin, rsim_cli::tables::def("interfaces").unwrap())
                        .is_ok()
                );
            }
            for target in ["query", "neighbor"] {
                let mut args = fixture["query"].clone();
                args["topology"] = "store".into();
                args["destination.ip"] = fixture[target]["destination.ip"].clone();
                let query = rsim_cli::args::query(args.as_object().unwrap(), &[]).unwrap();
                let point = slots.point(&graph, Some(&id), &query).unwrap();
                assert_eq!(point.served, id);
                assert!(!point.stale);
                let answer = &point.answer.answer;
                assert_eq!(answer.branches.len(), 1);
                let branch = &answer.branches[0];
                if target == "query" {
                    assert_eq!(
                        branch.verdict.kind, expected.verdict,
                        "cycle {cycle}, {:?}",
                        branch.verdict.reason
                    );
                    assert!(
                        branch
                            .steps
                            .iter()
                            .flat_map(|step| &step.provenance)
                            .any(|s| s.file == file
                                && s.first_line == expected.source_line
                                && s.last_line == expected.source_line)
                    );
                } else {
                    assert_eq!(branch.verdict.kind, "deliver");
                }
            }
        }
        if count == 3 {
            assert!(matches!(
                slots.select(Some(&name(0))),
                Err(Error::Service(Fault::ReplacedSnapshot))
            ));
            assert!(matches!(
                slots.select(Some(&name(3))),
                Err(Error::Service(Fault::PrivateMiss))
            ));
            grants.denied.store(true, Ordering::Release);
            assert!(matches!(
                store.verify(&trust, grants.as_ref(), count, digest),
                Err(immutable::Error::Authority)
            ));
            for cycle in [1, 2] {
                let twin = &slots.select(Some(&name(cycle))).unwrap().value;
                let source = twin.source.as_ref().unwrap();
                let blob = source.snapshot.devices["r1"]
                    .section("config")
                    .unwrap()
                    .blob
                    .unwrap();
                assert!(
                    rsim_cli::tables::frame(twin, rsim_cli::tables::def("interfaces").unwrap())
                        .is_err()
                );
                assert!(rsim_cli::tables::parts(twin, "interfaces").is_err());
                assert!(rsim_cli::commands::load_on(twin, "", &[], None).is_err());
                let mut args = fixture["query"].clone();
                args["topology"] = "store".into();
                let query = rsim_cli::args::query(args.as_object().unwrap(), &[]).unwrap();
                assert!(matches!(
                    slots.point(&graph, Some(&name(cycle)), &query),
                    Err(Error::Service(Fault::Authority))
                ));
                assert!(source.store.read_blob(&blob).is_err());
                assert!(rsim_cli::tables::collected_mtu(twin).is_err());
            }
        }
    }
}

fn decoder() -> (parts::Request, parts::Decoder) {
    let path = std::env::var_os("RSIM_TEST_TABLE_DECODER").unwrap();
    let decoder = parts::Decoder::installed(path.into()).unwrap();
    let budget = parts::Budget::new(640 << 20, 64 << 20, 1).unwrap();
    (budget.request(512 << 20).unwrap(), decoder)
}

#[test]
fn signed_local_interfaces_without_a_route_table() {
    check_restart(None);
}

#[test]
#[ignore = "requires RSIM_TEST_TABLE_DECODER pointing to the built Linux decoder"]
fn cold_restart_preserves_table_rows_and_provenance() {
    check_restart(Some(decoder()));
}

#[test]
#[ignore = "requires RSIM_TEST_TABLE_DECODER pointing to the built Linux decoder"]
fn cold_restart_selects_two_signed_twins() {
    let History {
        dir,
        trust,
        digests,
        rotated,
        grants,
    } = history(Some(decoder()));
    let store = Arc::new(Store::open(dir.path()).unwrap());
    let latest = digests[3];
    let load = |access: Arc<Grants>, counter: u64, digest: Digest, fail: bool| {
        let reader = store.clone();
        let rights = access.clone();
        Ready::build(
            move || {
                reader
                    .verify(&trust, rights.as_ref(), counter, digest)
                    .map_err(Error::from)
            },
            |graph, cycle| {
                if fail && cycle == 2 {
                    return Err(protected::LoadError::Compilation);
                }
                protected::load(store.clone(), graph, access.clone(), cycle)
            },
        )
    };
    let ready = load(grants.clone(), 3, latest, false).unwrap();
    let mut args = controls()["query"].clone();
    args["topology"] = "store".into();
    let query = rsim_cli::args::query(args.as_object().unwrap(), &[]).unwrap();
    let issue = |ready: &Ready, cycle: Option<u64>| {
        let name = cycle.map(|n| snapshot_name(TIME + n * 1000));
        ready.slots.point(&ready.verify()?, name.as_deref(), &query)
    };
    let mut statuses = Vec::new();
    for cycle in [2, 1, 0] {
        let result = issue(&ready, Some(cycle));
        statuses.push(result.as_ref().map_or_else(|e| e.http_status(), |_| 200));
        if cycle != 0 {
            let response = result.unwrap();
            let expected = &security::ANSWERS[cycle as usize];
            assert_eq!(response.served, snapshot_name(TIME + 1000 * cycle));
            assert_eq!(
                response.answer.answer.branches[0].verdict.kind,
                expected.verdict
            );
        }
    }
    assert_eq!(statuses, [200, 200, 410]);
    let fallback = load(grants.clone(), 3, latest, true).unwrap();
    let stale = issue(&fallback, None).unwrap();
    assert!(stale.stale);
    assert_eq!(stale.served, snapshot_name(TIME + 1000));
    assert_eq!(
        stale.answer.answer.branches[0].verdict.kind,
        security::ANSWERS[1].verdict
    );
    assert!(matches!(issue(&fallback, Some(2)), Err(Error::Build)));
    grants.registry_outage.store(true, Ordering::Release);
    assert!(matches!(
        issue(&ready, None),
        Err(Error::Service(Fault::Authority))
    ));
    assert!(matches!(
        issue(&fallback, None),
        Err(Error::Service(Fault::Authority))
    ));
    grants.registry_outage.store(false, Ordering::Release);
    let next = Arc::new(Grants {
        keys: grants.keys,
        version: 2,
        denied: AtomicBool::new(false),
        registry_outage: AtomicBool::new(false),
        tables: Some(decoder()),
    });
    assert!(matches!(
        load(grants.clone(), 4, rotated, false),
        Err(Error::Service(Fault::Authority))
    ));
    let new = load(next, 4, rotated, false).unwrap();
    new.verify()
        .unwrap()
        .check_parent(&ready.verify().unwrap())
        .unwrap();
    assert_ne!(ready.descriptor, new.descriptor);
    assert_eq!(ready.slots.status(), new.slots.status());
    grants.denied.store(true, Ordering::Release);
    assert!(matches!(
        issue(&ready, None),
        Err(Error::Service(Fault::Authority))
    ));
    let result = issue(&new, None).unwrap();
    assert_eq!(
        result.answer.answer.branches[0].verdict.kind,
        security::ANSWERS[2].verdict
    );
    assert_eq!(result.served, snapshot_name(TIME + 2000));
}
