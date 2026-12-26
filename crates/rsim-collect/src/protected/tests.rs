mod capacity;
use super::*;
use crate::{Extract, RawSection, Vendor};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_store::{
    Class, Format, HaSetting, SectionStatus,
    codec::{Generation, Registry, RegistryPage, WrappedGeneration},
    immutable::Trust,
    parts::{Budget, Decoder, Request},
};
use std::cell::Cell;
use std::os::unix::fs::PermissionsExt;

const DATA: Digest = [2; 32];
const INDEX: Digest = [3; 32];
const REGISTRY: Digest = [4; 32];
const SITE: [u8; 16] = [1; 16];

struct Fixture {
    _root: tempfile::TempDir,
    store: Store,
    policy: Policy,
    devices: Vec<Device>,
    keys: [Digest; 4],
    generation_id: Digest,
    publication: Ed25519KeyPair,
    registry: Ed25519KeyPair,
    denied: Cell<bool>,
    decoder: Option<(Request, Decoder)>,
}

impl Access for Fixture {
    fn check(&self) -> immutable::Result<()> {
        if self.denied.get() {
            return Err(immutable::Error::Authority);
        }
        Ok(())
    }
    fn generation(&self, scope: Scope, id: Digest) -> immutable::Result<Generation<'_>> {
        self.check()?;
        let key = match (scope, id) {
            (Scope::Generation, generation) if generation == self.generation_id => &self.keys[0],
            (Scope::IndexBootstrap, INDEX) => &self.keys[1],
            (Scope::RegistryBootstrap, REGISTRY) => &self.keys[2],
            _ => return Err(immutable::Error::Authority),
        };
        Ok(Generation::new(SITE, id, scope, key)?)
    }
    fn validate(&self, entry: &WrappedGeneration) -> immutable::Result<()> {
        self.check()?;
        if entry.generation != self.generation_id
            || entry.envelope != b"test envelope"
            || entry.key_version != 1
            || entry.key_id != [5; 32]
            || entry.recipient != [6; 16]
        {
            return Err(immutable::Error::Authority);
        }
        Ok(())
    }
    fn naming_key(&self) -> immutable::Result<&Digest> {
        self.check()?;
        Ok(&self.keys[3])
    }
    fn table_reader(&self) -> immutable::Result<(&Request, &Decoder)> {
        self.check()?;
        self.decoder
            .as_ref()
            .map(|(r, d)| (r, d))
            .ok_or(immutable::Error::Authority)
    }
}

fn signer(key: &Ed25519KeyPair) -> impl FnOnce(&[u8]) -> codec::Result<[u8; 64]> + '_ {
    |message| Ok(key.sign(message).as_ref().try_into().unwrap())
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let devices: Vec<_> = (1..=2)
            .map(|i| Device {
                id: format!("r{i}"),
                address: format!("192.0.2.{i}:443"),
                vendor: Vendor::Unifi,
                credential: "test".into(),
                route: Default::default(),
                capture_bgp: Default::default(),
                interval: crate::DEFAULT_INTERVAL,
                site: None,
            })
            .collect();
        let targets = devices
            .iter()
            .map(|device| {
                (
                    device.id.clone(),
                    Approval {
                        endpoint: Approval::endpoint(device),
                        aliases: vec![format!("{}.example", device.id)],
                        ha: HaSetting::None,
                        ca: Some([10; 32]),
                        pins: BTreeMap::from([(
                            (PinKind::Tls, device.address.clone()),
                            "ab".repeat(32),
                        )]),
                        host_key: None,
                        history: [8; 32],
                    },
                )
            })
            .collect();
        Self {
            store: Store::open(root.path()).unwrap(),
            _root: root,
            policy: Policy::new(1, targets).unwrap(),
            devices,
            generation_id: DATA,
            keys: std::array::from_fn(|_| {
                let mut key = [0; 32];
                getrandom::fill(&mut key).unwrap();
                key
            }),
            publication: Ed25519KeyPair::generate().unwrap(),
            registry: Ed25519KeyPair::generate().unwrap(),
            denied: Cell::new(false),
            decoder: None,
        }
    }

    fn empty(&self) -> StagedGraph {
        let trust = Trust {
            installation: SITE,
            publication_key: self.publication.public_key().as_ref().try_into().unwrap(),
            registry_key: self.registry.public_key().as_ref().try_into().unwrap(),
            max_objects: 1024,
            max_bytes: 64 << 20,
        };
        let root = RegistryPage {
            generations: vec![WrappedGeneration {
                generation: DATA,
                key_id: [5; 32],
                key_version: 1,
                recipient: [6; 16],
                envelope: b"test envelope".to_vec(),
            }],
            children: Vec::new(),
        };
        let registry = self
            .generation(Scope::RegistryBootstrap, REGISTRY)
            .unwrap()
            .seal(Purpose::RegistryPage, &root.encode().unwrap())
            .unwrap();
        self.store.put(&registry).unwrap();
        let signed = Registry {
            installation: SITE,
            revision: 1,
            root: registry.reference,
        }
        .sign(signer(&self.registry))
        .unwrap();
        let registry_digest = self.store.put_registry(&signed).unwrap();
        let index = self
            .generation(Scope::IndexBootstrap, INDEX)
            .unwrap()
            .seal(
                Purpose::IndexPage,
                &IndexPage {
                    level: 0,
                    entries: vec![],
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        self.store.put(&index).unwrap();
        let empty = Descriptor {
            installation: SITE,
            recovery_epoch: 1,
            writer_epoch: 1,
            counter: 0,
            parent: None,
            snapshot: None,
            inventory_version: 1,
            registry_revision: 1,
            registry_digest,
            index: index.reference,
        };
        let bytes = empty.sign(signer(&self.publication)).unwrap();
        let digest = self.store.put_descriptor(&bytes).unwrap();
        self.store.verify(&trust, self, 0, digest).unwrap()
    }

    fn config(&self, time_ms: u64, extractor: u8, writer_epoch: u64) -> Config {
        Config {
            generation: self.generation_id,
            index: INDEX,
            writer_epoch,
            recovery_epoch: 1,
            inventory_version: 1,
            time_ms,
            history_days: 1,
            max_capture_bytes: 1024 * 1024,
            rows_per_part: 1,
            rules: Rules {
                classifier: [1; 32],
                extractor: [extractor; 32],
            },
        }
    }

    fn assembly<'a>(
        &'a self,
        parent: &'a StagedGraph,
        time_ms: u64,
        extractor: u8,
    ) -> Assembly<'a, Self> {
        Assembly::new(
            &self.store,
            parent,
            self,
            &self.policy,
            self.config(time_ms, extractor, 1),
        )
        .unwrap()
    }

    fn captured(&self, device: usize, time: u64, change: bool) -> (Capture, bool) {
        let section = |name: &'static str, data: &[u8]| RawSection {
            spec: SectionSpec {
                name,
                command: format!("show {name}"),
                class: Class::Observation,
                format: Format::Text,
                volatile: &[],
                keep: &[],
                optional: false,
                extracts: if self.decoder.is_some() { EXTRACT } else { &[] },
            },
            result: Ok(data.to_vec()),
        };
        (
            Capture {
                device: self.devices[device].clone(),
                collected_at: time,
                sections: vec![
                    section("a", b"fixture port 1"),
                    section(
                        "b",
                        if change {
                            b"fixture port 3"
                        } else {
                            b"fixture port 2"
                        },
                    ),
                ],
            },
            false,
        )
    }

    fn two(&self) -> (StagedGraph, StagedGraph) {
        let empty = self.empty();
        let mut initial = self.assembly(&empty, 1000, 1);
        for (i, d) in self.devices.iter().enumerate() {
            initial
                .apply(d, Some(self.captured(i, 1000, false)))
                .unwrap();
        }
        let first = initial.finish(signer(&self.publication)).unwrap().unwrap();
        let mut next = self.assembly(&first, 2000, 1);
        next.apply(&self.devices[0], Some(self.captured(0, 2000, true)))
            .unwrap();
        next.apply(&self.devices[1], None).unwrap();
        let second = next.finish(signer(&self.publication)).unwrap().unwrap();
        (first, second)
    }
}

#[test]
fn retention_relinks_the_cutoff_and_preserves_the_pinned_parent() {
    let f = Fixture::new();
    let (_, second) = f.two();
    let publish = |parent: &StagedGraph, time, change| {
        let mut next = f.assembly(parent, time, 1);
        next.apply(&f.devices[0], Some(f.captured(0, time, change)))
            .unwrap();
        next.apply(&f.devices[1], None).unwrap();
        next.finish(signer(&f.publication)).unwrap().unwrap()
    };
    let third = publish(&second, 3000, false);
    let fourth = publish(&third, 86_402_000, true);
    assert_eq!(
        fourth
            .snapshots()
            .map(|(s, _)| (s.cycle, s.checkpoint))
            .collect::<Vec<_>>(),
        [(1, true), (2, false), (3, false)]
    );
    let checkpoint = f.store.snapshot_manifest(&fourth, &f, 1).unwrap();
    assert_eq!(checkpoint.parent, None);
    assert_eq!(checkpoint.devices.len(), 2);
    for cycle in [1, 2] {
        for device in ["r1", "r2"] {
            assert!(
                fourth.device_reference(cycle, device) == third.device_reference(cycle, device)
            );
        }
    }
    assert!(f.store.snapshot_manifest(&fourth, &f, 0).is_err());
    assert!(f.store.snapshot_manifest(&third, &f, 0).is_ok());
    let fifth = publish(&fourth, 172_803_000, false);
    assert_eq!(fifth.snapshots().count(), 1);
    let newest = f.store.snapshot_manifest(&fifth, &f, 4).unwrap();
    assert!(newest.checkpoint);
    assert_eq!(newest.devices.len(), 2);
}

#[test]
fn retention_after_rotation_excludes_expired_wraps_from_reads_and_backups() {
    use immutable::rotation::{Progress, Rotation};
    struct Fresh;
    impl Progress for Fresh {
        fn lookup(&self, _: &Reference) -> immutable::Result<Option<Reference>> {
            Ok(None)
        }
        fn record(&mut self, _: &Reference, _: &Reference) -> immutable::Result<()> {
            Ok(())
        }
    }

    let f = Fixture::new();
    let (_, second) = f.two();
    let mut destination = Fixture::new();
    destination.keys[1..].copy_from_slice(&f.keys[1..]);
    destination.generation_id = [7; 32];
    let mut entries = f.store.registry_entries(&second, &f).unwrap();
    entries[0].generation = destination.generation_id;
    let rotated = f
        .store
        .rotate(
            &second,
            &f,
            &destination,
            Rotation {
                writer_epoch: 2,
                inventory_version: 1,
                registry_bootstrap: REGISTRY,
                entries,
                retirement: Some((DATA, destination.generation_id)),
            },
            &mut Fresh,
            (signer(&f.registry), signer(&f.publication)),
        )
        .unwrap();
    let expired = rotated.snapshots().next().unwrap().1;
    let updated = *rotated
        .references()
        .find(|r| r.object == expired.object)
        .unwrap();
    assert!(updated.wrap_version > expired.wrap_version);
    let time = 86_402_000;
    let mut next = Assembly::new(
        &f.store,
        &rotated,
        &destination,
        &f.policy,
        destination.config(time, 1, 2),
    )
    .unwrap();
    next.apply(&f.devices[0], Some(f.captured(0, time, false)))
        .unwrap();
    next.apply(&f.devices[1], None).unwrap();
    let staged = next.finish(signer(&f.publication)).unwrap().unwrap();
    let reopened = f
        .store
        .verify(
            rotated.trust(),
            &destination,
            staged.descriptor().record().counter,
            staged.descriptor().digest(),
        )
        .unwrap();
    reopened.check_parent(&rotated).unwrap();
    assert_eq!(reopened.snapshots().count(), 2);
    assert!(
        f.store
            .snapshot_manifest(&reopened, &destination, 1)
            .unwrap()
            .checkpoint
    );
    assert!(reopened.references().all(|r| r.object != expired.object));
    for r in [expired, updated] {
        assert!(
            f.store
                .read(&rotated, &destination, &r, codec::MAX_PLAINTEXT)
                .is_ok()
        );
        assert!(matches!(
            f.store
                .read(&reopened, &destination, &r, codec::MAX_PLAINTEXT),
            Err(immutable::Error::Integrity)
        ));
    }

    // A newly signed registry cannot reissue the expired mappings.
    let registry = Registry {
        revision: reopened.registry().record().revision + 1,
        ..*reopened.registry().record()
    };
    let signed = registry.sign(signer(&f.registry)).unwrap();
    let descriptor = Descriptor {
        registry_digest: f.store.put_registry(&signed).unwrap(),
        registry_revision: registry.revision,
        counter: reopened.descriptor().record().counter + 1,
        parent: Some(reopened.descriptor().digest()),
        writer_epoch: 3,
        ..*reopened.descriptor().record()
    };
    let signed = descriptor.sign(signer(&f.publication)).unwrap();
    let digest = f.store.put_descriptor(&signed).unwrap();
    let renewal = f
        .store
        .verify(rotated.trust(), &destination, descriptor.counter, digest)
        .unwrap();
    assert_eq!(
        renewal.check_parent(&reopened),
        Err(immutable::Error::Integrity)
    );
}

struct Ports;
const EXTRACT: &[&dyn Extract] = &[&Ports];
impl Extract for Ports {
    fn table(&self) -> &'static rsim_store::TableSchema {
        &rsim_store::LINK_SPEEDS
    }
    fn rows(&self, bytes: &[u8]) -> std::result::Result<Vec<rsim_store::Row>, String> {
        Ok(vec![vec![
            rsim_store::Cell::Str(String::from_utf8_lossy(bytes).into_owned()),
            rsim_store::Cell::U64(100),
            rsim_store::Cell::Null,
        ]])
    }
}

#[test]
fn direct_cycles_reuse_prior_sections_and_unchanged_devices() {
    let f = Fixture::new();
    let (first, second) = f.two();
    let prior = f.store.observations(&first, &f, 0).unwrap();
    let next = f.store.observations(&second, &f, 1).unwrap();
    let a = prior["r1"].evidence[0].capture.as_ref().unwrap();
    let b = next["r1"].evidence[0].capture.as_ref().unwrap();
    assert!(a.parts[0].reference == b.parts[0].reference);
    assert!(first.device_reference(0, "r2") == second.device_reference(1, "r2"));
    assert!(first.device_reference(0, "r1") != second.device_reference(1, "r1"));
    let changed = next["r1"].evidence[1].capture.as_ref().unwrap();
    assert_eq!(
        f.store
            .capture(&second, &f, changed, 100)
            .unwrap()
            .as_slice(),
        b"fixture port 3"
    );
    assert!(f.store.capture(&first, &f, changed, 100).is_err());
    let latest = f.store.snapshot_manifest(&second, &f, 1).unwrap();
    assert_eq!(latest.parent, Some(0));
    assert_eq!(latest.devices.keys().collect::<Vec<_>>(), ["r1"]);
    assert!(!latest.checkpoint);
    let mut no_change = f.assembly(&second, 3000, 1);
    no_change
        .apply(&f.devices[0], Some(f.captured(0, 3000, true)))
        .unwrap();
    no_change.apply(&f.devices[1], None).unwrap();
    assert!(no_change.finish(signer(&f.publication)).unwrap().is_none());
    let mut invalid = next["r1"].encode().unwrap();
    invalid.push(0);
    assert!(Observation::decode(&invalid, 1024 * 1024).is_err());
}

#[test]
fn updated_rules_refresh_without_replacing_reused_raw_bytes_and_denial_stops_staging() {
    let f = Fixture::new();
    let (_, parent) = f.two();
    let mut next = f.assembly(&parent, 3000, 2);
    next.apply(&f.devices[0], Some(f.captured(0, 3000, true)))
        .unwrap();
    let changed = next.finish(signer(&f.publication)).unwrap().unwrap();
    let before = f.store.observations(&parent, &f, 1).unwrap();
    let after = f.store.observations(&changed, &f, 2).unwrap();
    let old = &before["r1"].evidence[0];
    let new = &after["r1"].evidence[0];
    assert_ne!(old.extractor, new.extractor);
    assert!(
        old.capture.as_ref().unwrap().parts[0].reference
            == new.capture.as_ref().unwrap().parts[0].reference
    );
    assert_eq!(
        after["r1"].manifest.sections[0].status,
        SectionStatus::Fresh
    );
    assert_eq!(
        f.store.snapshot_manifest(&changed, &f, 2).unwrap().removed,
        BTreeSet::from(["r2".to_owned()])
    );
    let mut interrupted = f.assembly(&changed, 4000, 2);
    interrupted
        .apply(&f.devices[0], Some(f.captured(0, 4000, false)))
        .unwrap();
    f.denied.set(true);
    assert!(matches!(
        interrupted.finish(signer(&f.publication)),
        Err(Fault::Authority)
    ));
    f.denied.set(false);
    f.store
        .verify(parent.trust(), &f, 3, changed.descriptor().digest())
        .unwrap();
}

#[test]
#[ignore = "requires the isolated Linux table decoder binary"]
fn two_encrypted_cycles_with_real_tables() {
    let mut f = Fixture::new();
    let memory = Budget::new(640 << 20, 64 << 20, 1)
        .unwrap()
        .request(512 << 20)
        .unwrap();
    let binary = std::env::var_os("RSIM_TEST_TABLE_DECODER").unwrap();
    f.decoder = Some((memory, Decoder::installed(binary.into()).unwrap()));
    let (_first, second) = f.two();
    let observations = f.store.observations(&second, &f, 1).unwrap();
    let (request, decoder) = f.table_reader().unwrap();
    let source = f.store.table_source(&second, &f);
    for (device, cycle, first_row, last) in [
        ("r1", 1, 0, "fixture port 3"),
        ("r2", 0, 2, "fixture port 2"),
    ] {
        let r = &observations[device].manifest.tables["link_speeds"];
        assert_eq!((r.cycle, r.first_row, r.rows), (cycle, first_row, 2));
        let page = f
            .store
            .table_page(&second, &f, cycle, "link_speeds")
            .unwrap();
        let batches = request
            .read(decoder, &source, &page, &rsim_store::LINK_SPEEDS, r)
            .unwrap();
        let values: Vec<_> = batches
            .iter()
            .map(|b| {
                b.column_by_name("interface")
                    .unwrap()
                    .as_any()
                    .downcast_ref::<arrow_array::StringArray>()
                    .unwrap()
                    .value(0)
            })
            .collect();
        assert_eq!(values, ["fixture port 1", last]);
    }
}

#[tokio::test]
async fn denied_dispatch_stops_before_a_vendor_fetch_and_new_epochs_clear_backoff() {
    use crate::{BoxFuture, Due, Schedule, Scheduler, Source, Timeouts};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Count(Arc<AtomicUsize>);
    impl Source for Count {
        fn vendor(&self) -> Vendor {
            Vendor::Unifi
        }
        fn sections(&self, _: &Device) -> Vec<SectionSpec> {
            vec![]
        }
        fn fetch<'a>(&'a self, _: &'a Device, _: Timeouts) -> BoxFuture<'a, Vec<RawSection>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { vec![] })
        }
    }
    let f = Fixture::new();
    let mut scheduler =
        Scheduler::new(Schedule::default()).for_publication(1, 1, 1, f.policy.digest());
    scheduler.record("r1", 1000, true, true);
    assert_eq!(
        scheduler
            .for_publication(1, 1, 1, f.policy.digest())
            .failures("r1"),
        1
    );
    assert_eq!(
        scheduler
            .for_publication(2, 2, 1, f.policy.digest())
            .failures("r1"),
        0
    );
    let count = Arc::new(AtomicUsize::new(0));
    for allowed in [false, true] {
        let (jobs, rx) = tokio::sync::mpsc::channel(1);
        let (tx, mut captures) = tokio::sync::mpsc::channel(1);
        jobs.send(Due {
            device: f.devices[0].clone(),
            forced: true,
        })
        .await
        .unwrap();
        drop(jobs);
        let source: Arc<dyn Source> = Arc::new(Count(count.clone()));
        crate::pipeline::fetch_checked(
            rx,
            tx,
            BTreeMap::from([(Vendor::Unifi, source)]),
            Limits::default(),
            Arc::new(BTreeMap::new()),
            Arc::new(crate::TokioClock::new(1000)),
            Arc::new(move |_| allowed),
        )
        .await;
        assert_eq!(captures.recv().await.is_some(), allowed);
        assert_eq!(count.load(Ordering::SeqCst), usize::from(allowed));
    }
}
