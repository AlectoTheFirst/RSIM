use super::*;
use rsim_collect::{
    InventoryList, Limits, Schedule, Scheduler, Source, TokioClock, Vendor, demo,
    nxos::NxosSource,
    protected::{Collection, Config, Dispatch, Policy, PublicationTarget, Rules},
};
use rsim_inventory::{
    device_trust::{self, Candidate, Identity, Transport, Update},
    jobs::{self, Job, Purpose},
    publication::Operation,
};
use rsim_store::{
    codec::{Scope, trust::Policy as Record},
    immutable::Access,
};
use std::collections::BTreeMap;
use std::process::Command;

pub(super) struct Recording {
    folder: std::path::PathBuf,
    policy: [u8; 32],
    identity: Identity,
    version: u64,
    _root: tempfile::TempDir,
}

pub(super) struct Publisher<'a> {
    pub collector: &'a Db,
    pub authority: &'a Db,
    pub config: &'a rsim_inventory::runtime::Config,
}

impl Publisher<'_> {
    async fn pin(&self, log: &Journal, boot: u8) -> Live {
        runtime(self.config)
            .open(
                self.collector,
                self.authority,
                log,
                Arc::new(Supervisor(boot, Mutex::default())),
                InstanceId([boot; 16]),
                PinKind::Publish,
            )
            .await
            .unwrap()
    }
}

impl Recording {
    // The devices survive the site. Keep only the external mock responses
    // and reviewed identities. Reopen the policy from encrypted storage.
    pub fn devices_only(mut self) -> Self {
        let root = tempfile::tempdir().unwrap();
        for name in std::iter::once(demo::DEVICES.to_owned()).chain((1..=3).map(demo::cycle_dir)) {
            rsim_test_support::security::installation::retain_recording(
                &self.folder.join(&name),
                &root.path().join(name),
            )
            .unwrap();
        }
        self.folder = root.path().to_owned();
        self._root = root;
        assert!(!self.folder.join("policy.cbor").exists());
        self
    }

    pub async fn prepare(site: &Site, log: &mut Journal, owner: &Owner) -> Self {
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("devices");
        let binary = std::env::var("RSIM_TEST_PILOT_ESTATE").unwrap();
        let output = Command::new(binary)
            .arg("record")
            .arg(&folder)
            .output()
            .unwrap();
        assert!(output.status.success());
        let meta: Value = serde_json::from_slice(&output.stdout).unwrap();
        let policy = serde_json::from_value(meta["policy"].clone()).unwrap();
        let identity = Identity {
            device: InstanceId(serde_json::from_value(meta["device"].clone()).unwrap()),
            transport: Transport::Ssh,
            endpoint: Digest(serde_json::from_value(meta["endpoint_hash"].clone()).unwrap()),
        };
        let version = site
            .admin
            .query_one("SELECT version FROM inventory_version WHERE only_row", &[])
            .await
            .unwrap()
            .get::<_, i64>(0) as u64;
        let proposals = meta["proposals"].as_array().unwrap();
        assert_eq!(proposals.len(), 3);
        let mut previous: Option<[u8; 32]> = None;
        for (pos, meta) in proposals.iter().enumerate() {
            let revision = pos as u64 + 1;
            assert_eq!(meta["revision"], revision);
            assert_eq!(meta["previous_policy"], json!(previous));
            let proposed = serde_json::from_value(meta["policy"].clone()).unwrap();
            let update = || Update {
                identity: Identity {
                    device: InstanceId(serde_json::from_value(meta["device"].clone()).unwrap()),
                    endpoint: Digest(
                        serde_json::from_value(meta["endpoint_hash"].clone()).unwrap(),
                    ),
                    transport: Transport::Ssh,
                },
                inventory_version: version,
                previous_pin: None,
                previous_policy: previous.map(Digest),
                approved_pin: Digest(serde_json::from_value(meta["approved_pin"].clone()).unwrap()),
                history: Digest(serde_json::from_value(meta["history"].clone()).unwrap()),
                approver: SECOND,
            };
            let (staged, target) = {
                let live = open(site, log, 150 + pos as u8 * 2, PinKind::Publish).await;
                let generation = live
                    .access
                    .generation(Scope::Generation, live.generation)
                    .unwrap();
                let bytes = fs::read(folder.join(format!("policy-{revision}.cbor"))).unwrap();
                let record = Record::decode(&bytes, revision, proposed).unwrap();
                assert_eq!(record.targets.len() as u64, revision);
                if revision == 1 {
                    let bytes = fs::read(folder.join("policy.cbor")).unwrap();
                    let mut extra = Record::decode(&bytes, proposals.len() as u64, policy).unwrap();
                    extra.revision = 1;
                    assert!(matches!(
                        Candidate::seal(update(), &extra, &generation),
                        Err(Fault::Forbidden)
                    ));
                }
                let candidate = Candidate::seal(update(), &record, &generation).unwrap();
                (
                    candidate.stage(&live.store).unwrap(),
                    candidate.target(log.head()).unwrap(),
                )
            };
            let job = owner
                .authorize(
                    &site.authority,
                    log,
                    30 + pos as u8,
                    target,
                    Purpose::ReplacePin,
                )
                .await;
            let live = open(site, log, 151 + pos as u8 * 2, PinKind::Publish).await;
            let generation = live
                .access
                .generation(Scope::Generation, live.generation)
                .unwrap();
            let candidate = Candidate::resume(
                &live.store,
                staged,
                update(),
                revision,
                Digest(proposed),
                &generation,
                live.access.as_ref(),
            )
            .unwrap();
            candidate.transition(log.head(), job).unwrap();
            let claim = jobs::claim(&site.collector, live.pin.lease(), job)
                .await
                .unwrap();
            jobs::start(&site.collector, &claim).await.unwrap();
            device_trust::commit(&site.collector, &site.authority, log, &claim, &candidate)
                .await
                .unwrap();
            assert_eq!(log.head().trust_revision, revision);
            previous = Some(proposed);
        }
        assert_eq!(previous, Some(policy));
        Self {
            folder,
            identity,
            policy,
            version,
            _root: root,
        }
    }

    pub async fn queue(&self, site: &Site, log: &mut Journal, owner: &Owner) {
        let devices = demo::devices(&self.folder).unwrap();
        let bytes = fs::read(self.folder.join("policy.cbor")).unwrap();
        let record = Record::decode(&bytes, log.head().trust_revision, self.policy).unwrap();
        let rules = Rules {
            classifier: sha256(b"recorded-classifier"),
            extractor: sha256(b"recorded-extractor"),
        };
        let target = Policy::from_record(record, self.policy)
            .unwrap()
            .recorded_target(
                &devices,
                self.version,
                rules,
                log.head().publication.digest.0,
            )
            .unwrap();
        owner
            .authorize(&site.authority, log, 90, target, Purpose::Collect)
            .await;
    }

    pub async fn collect(
        &self,
        publisher: Publisher<'_>,
        log: &mut Journal,
        owner: &Owner,
        cycle: u8,
        time_ms: u64,
    ) {
        let n = 40 + cycle * 5;
        let devices = demo::devices(&self.folder).unwrap();
        let fake = demo::recorded(&self.folder, usize::from(cycle) + 1, &devices).unwrap();
        let rules = Rules {
            classifier: sha256(b"recorded-classifier"),
            extractor: sha256(b"recorded-extractor"),
        };
        let before = log.head().publication;
        let target = {
            let reviewed = publisher.pin(log, n + 4).await;
            Policy::load(
                publisher.collector,
                reviewed.pin.lease(),
                self.identity,
                self.policy,
                reviewed.access.as_ref(),
                self.version,
            )
            .await
            .unwrap()
            .recorded_target(&devices, self.version, rules, before.digest.0)
            .unwrap()
        };
        let job = owner
            .authorize(publisher.authority, log, n, target, Purpose::Collect)
            .await;
        let live = publisher.pin(log, n + 1).await;
        let lease = live.pin.lease();
        let policy = Policy::load(
            publisher.collector,
            lease,
            self.identity,
            self.policy,
            live.access.as_ref(),
            self.version,
        )
        .await
        .unwrap();
        let config = Config {
            generation: live.generation,
            index: live.index,
            recovery_epoch: lease.tuple().recovery_epoch,
            writer_epoch: lease.tuple().writer_epoch,
            inventory_version: self.version,
            time_ms,
            history_days: rsim_inventory::DEFAULT_HISTORY_DAYS,
            max_capture_bytes: 8 << 20,
            rows_per_part: 256,
            rules,
        };
        let dispatch = Dispatch {
            job,
            requested: devices.iter().map(|d| d.id.clone()).collect(),
            manual: Default::default(),
            inventory: InventoryList {
                devices,
                version: Some(self.version),
            },
            limits: Limits::default(),
            times: Default::default(),
        };
        let mut scheduler = Scheduler::new(Schedule {
            spread: false,
            ..Schedule::default()
        });
        let mut collection = Collection {
            store: &live.store,
            access: live.access.as_ref(),
            policy: &policy,
            parent: &live.graph,
            scheduler: &mut scheduler,
            clock: Arc::new(TokioClock::new(time_ms)),
        };
        let publication = PublicationTarget {
            db: publisher.collector,
            authority: publisher.authority,
            journal: log,
            pin: &live.pin,
            signer: live.signer.as_ref().unwrap(),
            provider: &live.provider,
            operation: Operation {
                id: OperationId([n + 2; 16]),
                decision: [n + 3; 16],
                outcome: [n + 4; 16],
            },
        };
        let result = collection
            .run(config, dispatch, publication, move |_| {
                let mut sources: BTreeMap<Vendor, Arc<dyn Source>> = BTreeMap::new();
                sources.insert(Vendor::Nxos, Arc::new(NxosSource::new(fake)));
                sources
            })
            .await
            .unwrap();
        assert!(result.is_some());
        assert_eq!(log.head().publication.revision, before.revision + 1);
        assert!(log.head().publication.digest != before.digest);
    }
}

impl Owner {
    async fn authorize(
        &self,
        authority: &Db,
        log: &mut Journal,
        n: u8,
        target: Digest,
        purpose: Purpose,
    ) -> Job {
        let mut action =
            json!({"kind":"collect","job":vec![n;16],"target":target.0,"idempotency":vec![n;32]});
        let trust = purpose == Purpose::ReplacePin;
        if trust {
            action["kind"] = json!("trust");
            action["approver"] = json!(SECOND.0);
        }
        self.apply(authority, log, n + 100, action, trust).await;
        Job {
            id: OperationId([n; 16]),
            subject: InstanceId(self.subject),
            delegation: None,
            purpose,
            approval_revision: log.head().authorization.revision,
            target,
            idempotency: Digest([n; 32]),
        }
    }
}
