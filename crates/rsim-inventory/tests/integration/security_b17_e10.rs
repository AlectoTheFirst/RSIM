//! Two independent file providers, three retained cycles and separate service
//! logins. The logical writer has a stable publication signing identity.
use super::{
    security_b03_e01::{TestWatchdog, device},
    security_b09_e01::{key, provision, service},
    tls_client,
};
use rsim_inventory::{
    authority::{Journal, Namespace},
    custody::{Binding, Dependency, FileProvider, KeyMaterial, KeyRef, Medium, Provider, Purpose},
    lease::{Lease, Request, acquire_lease},
    publication::{InitialGraph, Operation, PinKind, Selector, pin_publication},
    rotation::{
        Checkpoints, Current, Dependencies, Maintenance, Plan, Retirement, Transfer,
        reconcile_transfer,
    },
    security::{Digest, Fault, InstallationId, InstanceId, OperationId, primary::decode_primary},
};
use rsim_store::{
    DeviceManifest, SnapshotManifest,
    codec::{
        Descriptor, Generation, IndexEntry, IndexPage, Observation, Purpose as Object, Reference,
        RegistryPage, Scope, Snapshot, SnapshotGraph, WrappedGeneration, device_key,
    },
    immutable::{self, Access, StagedGraph, Store, Trust, rotation::Progress, snapshot_key},
};
use std::{sync::Arc, time::Duration};
use tokio_postgres::{Client, Config};
use zeroize::Zeroizing;

const SITE: InstallationId = InstallationId([1; 16]);
const WRITER: InstanceId = InstanceId([3; 16]);
const APPROVER: InstanceId = InstanceId([0x19; 16]);
const DATA: [u8; 32] = [5; 32];
const NEXT: [u8; 32] = [8; 32];
const INDEX: [u8; 32] = [6; 32];
const REGISTRY: [u8; 32] = [7; 32];
const COLLECT: &str = "rsim_collector";
const ROTATE: &str = "rsim_rotation";

struct Bootstrap([Zeroizing<[u8; 32]>; 3]);
impl Access for Bootstrap {
    fn check(&self) -> immutable::Result<()> {
        Ok(())
    }
    fn generation(&self, scope: Scope, id: [u8; 32]) -> immutable::Result<Generation<'_>> {
        let key = match (scope, id) {
            (Scope::IndexBootstrap, INDEX) => &self.0[0],
            (Scope::RegistryBootstrap, REGISTRY) => &self.0[1],
            _ => return Err(immutable::Error::Authority),
        };
        Ok(Generation::new(SITE.0, id, scope, key)?)
    }
    fn validate(&self, _: &WrappedGeneration) -> immutable::Result<()> {
        Err(immutable::Error::Authority)
    }
    fn naming_key(&self) -> immutable::Result<&[u8; 32]> {
        Ok(&self.0[2])
    }
}

struct Interrupt(Checkpoints);
impl Progress for Interrupt {
    fn lookup(&self, old: &Reference) -> immutable::Result<Option<Reference>> {
        self.0.lookup(old)
    }
    fn record(&mut self, old: &Reference, new: &Reference) -> immutable::Result<()> {
        self.0.record(old, new)?;
        Err(immutable::Error::Storage)
    }
}

fn operation(id: u8) -> Operation {
    Operation {
        id: OperationId([id; 16]),
        decision: [id + 1; 16],
        outcome: [id + 2; 16],
    }
}
fn request(service: &'static str, key: KeyRef) -> Request {
    Request {
        service,
        instance: WRITER,
        boot: InstanceId([if service == ROTATE { 41 } else { 42 }; 16]),
        key,
        max_age: Duration::from_secs(60),
    }
}

fn fixture(
    store: &Store,
    access: &impl Access,
    empty: StagedGraph,
    signer: &FileProvider,
    publication_key: KeyRef,
) -> Vec<StagedGraph> {
    let seal = |purpose, bytes: &[u8]| {
        let (scope, id) = if purpose == Object::IndexPage {
            (Scope::IndexBootstrap, INDEX)
        } else {
            (Scope::Generation, DATA)
        };
        let sealed = access
            .generation(scope, id)
            .unwrap()
            .seal(purpose, bytes)
            .unwrap();
        store.put(&sealed).unwrap();
        sealed.reference
    };
    let observation = Observation {
        manifest: DeviceManifest {
            device: "router".into(),
            vendor: "test".into(),
            collected_at: 1000,
            sections: vec![],
            tables: Default::default(),
            management_address: Some("192.0.2.1".into()),
            ssh_host_key: None,
            other_names: vec![],
            ha: Default::default(),
            capture_bgp: None,
        },
        site: Some("fixture".into()),
        trust_revision: 0,
        trust_digest: [3; 32],
        evidence: vec![],
    };
    let reference = seal(Object::DeviceManifest, &observation.encode().unwrap());
    let name = device_key(access.naming_key().unwrap(), "router");
    let devices = seal(
        Object::IndexPage,
        &IndexPage {
            level: 0,
            entries: vec![IndexEntry { name, reference }],
        }
        .encode()
        .unwrap(),
    );
    let tables = seal(
        Object::IndexPage,
        &IndexPage {
            level: 0,
            entries: vec![],
        }
        .encode()
        .unwrap(),
    );
    let mut history = IndexPage {
        level: 0,
        entries: vec![],
    };
    let mut graphs = vec![empty];
    let mut last = None;
    for cycle in 0u64..3 {
        let snapshot = Snapshot {
            cycle,
            time_ms: (cycle + 1) * 1000,
            inventory_version: 0,
            checkpoint: cycle == 0,
        };
        let m = SnapshotManifest {
            cycle,
            time: snapshot.time_ms,
            parent: cycle.checked_sub(1),
            checkpoint: snapshot.checkpoint,
            schemas: Default::default(),
            devices: Default::default(),
            removed: Default::default(),
            inventory_version: Some(0),
            sites: Default::default(),
        };
        let links = SnapshotGraph {
            devices,
            tables,
            parent: last,
        };
        let purpose = if cycle == 0 {
            Object::Checkpoint
        } else {
            Object::SnapshotManifest
        };
        let reference = seal(purpose, &links.encode(&m).unwrap());
        last = Some(reference);
        history.entries.push(IndexEntry {
            name: snapshot_key(snapshot),
            reference,
        });
        let previous = graphs.last().unwrap();
        let descriptor = Descriptor {
            counter: cycle + 1,
            parent: Some(previous.descriptor().digest()),
            snapshot: Some(snapshot),
            index: seal(Object::IndexPage, &history.encode().unwrap()),
            ..*previous.descriptor().record()
        };
        let signed = descriptor
            .sign(|msg| Ok(signer.sign(publication_key, msg).unwrap()))
            .unwrap();
        let digest = store.put_descriptor(&signed).unwrap();
        let graph = store
            .verify(previous.trust(), access, cycle + 1, digest)
            .unwrap();
        graph.check_parent(previous).unwrap();
        graphs.push(graph);
    }
    graphs
}

async fn install(admin: &Client, graphs: &[StagedGraph], keys: &[KeyRef]) {
    admin.batch_execute("BEGIN").await.unwrap();
    let latest = graphs.last().unwrap();
    admin
        .execute(
            "INSERT INTO installation VALUES ($1,$2,$3,1,1,'serving',true,0,sha256('auth'::bytea),
          3,$4,1,0,(SELECT max(version) FROM schema_migrations),1)",
            &[
                &&SITE.0[..],
                &&[2u8; 16][..],
                &&WRITER.0[..],
                &&latest.descriptor().digest()[..],
            ],
        )
        .await
        .unwrap();
    admin
        .execute(
            "INSERT INTO registry_versions VALUES ($1,1,sha256($2),$2)",
            &[&&SITE.0[..], &latest.registry_bytes()],
        )
        .await
        .unwrap();
    for graph in graphs {
        let d = graph.descriptor().record();
        admin
            .execute(
                "INSERT INTO publications VALUES ($1,$2,$3,sha256($4),$4,1,$5,$6,$7,0,1,$8,$9)",
                &[
                    &&SITE.0[..],
                    &(d.counter as i64),
                    &d.parent.as_ref().map(|p| &p[..]),
                    &graph.descriptor_bytes(),
                    &&d.index.digest[..],
                    &d.snapshot.map(|s| s.cycle as i64),
                    &d.snapshot.map(|s| s.time_ms as i64),
                    &d.snapshot.is_some_and(|s| s.checkpoint),
                    &d.snapshot.map(|_| 0i64),
                ],
            )
            .await
            .unwrap();
    }
    admin.batch_execute(
        "INSERT INTO audit_cursors (installation_id,stream,capacity,last_confirmed)
            SELECT installation_id,s,100,clock_timestamp() FROM installation
            CROSS JOIN unnest(ARRAY['activity','denial']) AS s;
         INSERT INTO users (name,password_hash,tier_id) SELECT n,'$argon2id$fixture',id
            FROM access_tiers CROSS JOIN unnest(ARRAY['worker','approver']) n WHERE name='admin';
         INSERT INTO identity_versions (installation_id,subject_id,user_id,revision,enabled)
            SELECT installation_id,decode(repeat(CASE name WHEN 'worker' THEN '08' ELSE '19' END,16),'hex'),id,1,true
            FROM installation,users WHERE name IN ('worker','approver');"
    ).await.unwrap();
    for k in keys {
        admin
            .execute(
                "INSERT INTO key_versions VALUES($1,$2,1,$3,$4,'active',sha256($2))",
                &[
                    &&SITE.0[..],
                    &&k.id[..],
                    &(k.purpose as i32),
                    &&k.recipient.0[..],
                ],
            )
            .await
            .unwrap();
        for role in [COLLECT, ROTATE] {
            if role == COLLECT && k.purpose == Purpose::RegistrySignature {
                continue;
            }
            admin
                .execute(
                    "INSERT INTO service_grants VALUES ($1,$2::text::name,$3,$4,$5,$6,$7,1,
                 clock_timestamp()+interval '10 minutes',false)",
                    &[
                        &&SITE.0[..],
                        &role,
                        &&WRITER.0[..],
                        &&[8u8; 16][..],
                        &&[42u8; 16][..],
                        &(k.purpose as i32),
                        &&k.id[..],
                    ],
                )
                .await
                .unwrap();
        }
    }
    admin.batch_execute("COMMIT").await.unwrap();
}

async fn approve(admin: &Client, lease: &Lease, transfer: Transfer) {
    let transition = transfer.transition(lease).unwrap();
    admin.execute(
        "INSERT INTO authority_approvals SELECT installation_id,$1,$2,$3,authorization_revision,
         clock_timestamp(),clock_timestamp()+interval '3 minutes',NULL FROM installation",
        &[&&transfer.operation.id.0[..],&&APPROVER.0[..],&&transition.change.0[..]]
    ).await.unwrap();
}

pub async fn rotation(mut config: Config, ca: &str) {
    config.dbname("postgres");
    let setup = tls_client(config.clone(), ca).await;
    setup
        .batch_execute("CREATE DATABASE rsim_rotation_test TEMPLATE rsim_test")
        .await
        .unwrap();
    setup.batch_execute("REVOKE ALL ON DATABASE rsim_rotation_test FROM PUBLIC;
        GRANT CONNECT ON DATABASE rsim_rotation_test TO rsim_authority,rsim_collector,rsim_rotation").await.unwrap();
    config.dbname("rsim_rotation_test");
    let admin = tls_client(config.clone(), ca).await;
    let (authority, _ac) = service(&admin, config.clone(), ca, "rsim_authority").await;
    let (collector, _cc) = service(&admin, config.clone(), ca, COLLECT).await;
    let (rotation, _rc) = service(&admin, config, ca, ROTATE).await;
    let log = tempfile::tempdir().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let progress = tempfile::tempdir().unwrap();
    let store = Store::open(&device(&directory).path).unwrap();
    let old_key = key(Purpose::Store, 12, WRITER);
    let next_key = key(Purpose::Store, 16, WRITER);
    let publisher = key(Purpose::PublicationSignature, 13, WRITER);
    let registrar = key(Purpose::RegistrySignature, 14, WRITER);
    let journal_key = key(Purpose::AuthoritySignature, 10, InstanceId([11; 16]));
    let dirs: [_; 5] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
    let original = Arc::new(provision(&dirs[0], &[old_key])());
    let next = Arc::new(provision(&dirs[1], &[next_key])());
    let publishing = Arc::new(provision(&dirs[2], &[publisher])());
    let registering = Arc::new(provision(&dirs[3], &[registrar])());
    let authority_key = provision(&dirs[4], &[journal_key]);
    let trust = Trust {
        installation: SITE.0,
        publication_key: publishing.verification_key(publisher).unwrap(),
        registry_key: registering.verification_key(registrar).unwrap(),
        max_objects: 512,
        max_bytes: 16 << 20,
    };
    let bootstrap = Bootstrap(std::array::from_fn(|_| {
        KeyMaterial::generate()
            .unwrap()
            .with_bytes(|k| Zeroizing::new(*k))
    }));
    let mut graphs = {
        let access = Current::new(&bootstrap, original.as_ref(), old_key, [DATA]).unwrap();
        let material = KeyMaterial::generate().unwrap();
        let envelope = original
            .wrap(
                old_key,
                Binding {
                    object: DATA,
                    version: 1,
                },
                &material,
            )
            .unwrap();
        let page = RegistryPage {
            generations: vec![WrappedGeneration {
                generation: DATA,
                key_id: old_key.id,
                key_version: 1,
                recipient: WRITER.0,
                envelope,
            }],
            children: vec![],
        };
        let initial = InitialGraph {
            trust,
            recovery_epoch: 1,
            writer_epoch: 1,
            inventory_version: 0,
            publication_signer: publisher,
            registry_signer: registrar,
            registry_bootstrap: REGISTRY,
            index_bootstrap: INDEX,
        };
        let empty = initial
            .stage(&store, &access, &publishing, &registering, &page)
            .unwrap();
        fixture(&store, &access, empty, &publishing, publisher)
    };
    install(&admin, &graphs, &[old_key, next_key, publisher, registrar]).await;
    let before = decode_primary(
        &admin
            .query("SELECT * FROM installation", &[])
            .await
            .unwrap(),
        SITE,
        InstanceId([2; 16]),
        rsim_inventory::schema_version(),
    )
    .unwrap();
    let mut journal = Journal::create(
        device(&log),
        authority_key(),
        journal_key,
        Namespace::Live,
        before,
    )
    .unwrap();
    let mut parent = graphs.pop().unwrap();
    {
        let root = acquire_lease(
            &authority,
            &journal,
            original.clone(),
            Arc::new(TestWatchdog),
            request(COLLECT, old_key),
        )
        .await
        .unwrap();
        let data = Current::new(&bootstrap, original.as_ref(), old_key, [DATA]).unwrap();
        store
            .verify(&trust, &data, 3, parent.descriptor().digest())
            .unwrap();
        super::security_b10_trust::approved_replacement(
            &admin,
            &collector,
            &authority,
            &mut journal,
            &root,
            original.clone(),
            &data,
        )
        .await;
        assert_eq!(journal.head().trust_revision, 3);
    }
    for round in 0u8..2 {
        let n = 130 + round * 10;
        let (active, provider) = if round == 0 {
            (old_key, &original)
        } else {
            (next_key, &next)
        };
        let issued = |service, key, provider: Arc<FileProvider>| {
            acquire_lease(
                &authority,
                &journal,
                provider,
                Arc::new(TestWatchdog),
                request(service, key),
            )
        };
        let collector_lease = issued(COLLECT, active, provider.clone()).await.unwrap();
        assert!(issued(ROTATE, active, provider.clone()).await.is_err());
        let held = pin_publication(
            &collector,
            &collector_lease,
            PinKind::Read,
            Selector::Current,
            trust,
        )
        .await
        .unwrap();
        let handoff = Transfer {
            destination: active,
            approver: APPROVER,
            evidence: Digest([n; 32]),
            operation: operation(n),
        };
        assert!(matches!(
            handoff
                .commit(&collector, &authority, &mut journal, &collector_lease)
                .await,
            Err(Fault::Forbidden)
        ));
        assert!(journal.pending().is_none());
        approve(&admin, &collector_lease, handoff).await;
        handoff
            .commit(&collector, &authority, &mut journal, &collector_lease)
            .await
            .unwrap();
        assert!(collector_lease.check().is_err());
        let issued = |service, key, provider: Arc<FileProvider>| {
            acquire_lease(
                &authority,
                &journal,
                provider,
                Arc::new(TestWatchdog),
                request(service, key),
            )
        };
        assert!(issued(COLLECT, active, provider.clone()).await.is_err());
        let root = issued(ROTATE, active, provider.clone()).await.unwrap();
        let signing = issued(ROTATE, publisher, publishing.clone()).await.unwrap();
        let registry = issued(ROTATE, registrar, registering.clone())
            .await
            .unwrap();
        let pin = pin_publication(
            &rotation,
            &root,
            PinKind::Rotation,
            Selector::Current,
            trust,
        )
        .await
        .unwrap();
        let source = Current::new(&bootstrap, provider.as_ref(), active, [DATA]).unwrap();
        let maintenance = Maintenance {
            store: &store,
            parent: &parent,
            pin: &pin,
            publisher: &signing,
            registrar: &registry,
            publication_keys: &publishing,
            registry_keys: &registering,
        };
        let commit = operation(n + 3);
        let fresh = KeyMaterial::generate().unwrap();
        let retire = round == 1;
        let generation = if retire { NEXT } else { DATA };
        let plan = || Plan {
            registry_bootstrap: Digest(REGISTRY),
            inventory_version: 0,
            retirement: retire.then_some(Retirement {
                source: Digest(DATA),
                next: Digest(NEXT),
                material: &fresh,
            }),
        };
        let checkpoints = || {
            Checkpoints::open(
                device(&progress),
                commit.id,
                Digest(parent.descriptor().digest()),
                retire.then_some((Digest(DATA), Digest(NEXT))),
            )
            .unwrap()
        };
        let destination =
            || Current::new(&bootstrap, next.as_ref(), next_key, [generation]).unwrap();
        if retire {
            let mut stop = Interrupt(checkpoints());
            assert!(matches!(
                maintenance.stage(&source, &destination(), plan(), &mut stop),
                Err(Fault::ProviderUnavailable)
            ));
            let saved = parent
                .references()
                .filter_map(|r| stop.0.lookup(r).unwrap())
                .count();
            assert_eq!(saved, 1);
        }
        let mut resume = checkpoints();
        let graph = maintenance
            .stage(&source, &destination(), plan(), &mut resume)
            .unwrap();
        graph.check_rotation(&parent, retire).unwrap();
        assert_eq!(graph.snapshots().count(), 3);
        assert!(graph.descriptor().record().snapshot == parent.descriptor().record().snapshot);
        if retire {
            assert!(graph.check_rotation(&parent, false).is_err());
            assert_eq!(
                parent
                    .references()
                    .filter_map(|r| resume.lookup(r).unwrap())
                    .count(),
                4
            );
        }
        assert!(
            maintenance
                .publish(&rotation, &authority, &mut journal, &graph, commit)
                .await
                .is_err()
        );
        assert!(journal.pending().is_none());
        for _ in 0..2 {
            maintenance
                .stage_trust(
                    &rotation,
                    &graph,
                    &source,
                    &destination(),
                    retire.then_some((DATA, NEXT)),
                )
                .await
                .unwrap();
        }
        maintenance
            .publish(&rotation, &authority, &mut journal, &graph, commit)
            .await
            .unwrap();
        assert!(root.check().is_err() && signing.check().is_err() && registry.check().is_err());
        pin.release().await.unwrap();
        let reopened = Store::open(&device(&directory).path).unwrap();
        let cold = destination();
        let current = journal.head().publication;
        let reloaded = reopened
            .verify(&trust, &cold, current.revision, current.digest.0)
            .unwrap();
        for cycle in 0..3 {
            let rows = reopened.observations(&reloaded, &cold, cycle).unwrap();
            assert_eq!(
                rows["router"].manifest.management_address.as_deref(),
                Some("192.0.2.1")
            );
        }
        let obsolete = Current::new(&bootstrap, provider.as_ref(), active, [DATA]).unwrap();
        assert!(
            reopened
                .verify(&trust, &obsolete, current.revision, current.digest.0)
                .is_err()
        );
        assert!(Current::new(&bootstrap, next.as_ref(), old_key, [DATA]).is_err());
        let allowed = [
            old_key,
            next_key,
            key(Purpose::RegistryBootstrap, 7, WRITER),
            key(Purpose::IndexBootstrap, 6, WRITER),
        ];
        let mut dependencies = Dependencies::scan(&reopened, &reloaded, &cold, &allowed).unwrap();
        assert!(dependencies.requires_generation(Digest(generation)));
        if retire {
            assert!(!dependencies.requires_generation(Digest(DATA)));
        }
        dependencies.require_empty(old_key).unwrap();
        dependencies
            .note(
                old_key,
                Dependency {
                    medium: Medium::Backup,
                    object: parent.descriptor().digest(),
                },
            )
            .unwrap();
        assert_eq!(dependencies.require_empty(old_key), Err(Fault::Forbidden));
        let current_lease = acquire_lease(
            &authority,
            &journal,
            provider.clone(),
            Arc::new(TestWatchdog),
            request(ROTATE, active),
        )
        .await
        .unwrap();
        let back = Transfer {
            destination: next_key,
            approver: APPROVER,
            evidence: Digest([n + 6; 32]),
            operation: operation(n + 6),
        };
        approve(&admin, &current_lease, back).await;
        assert!(matches!(
            back.commit(&rotation, &authority, &mut journal, &current_lease)
                .await,
            Err(Fault::Forbidden)
        ));
        assert!(journal.pending().is_none());
        held.release().await.unwrap();
        let expected = back.transition(&current_lease).unwrap();
        assert!(
            back.commit(&rotation, &rotation, &mut journal, &current_lease)
                .await
                .is_err()
        );
        assert!(journal.pending() == Some(expected));
        drop(journal);
        journal =
            Journal::open(device(&log), authority_key(), journal_key, Namespace::Live).unwrap();
        assert!(
            reconcile_transfer(&authority, &mut journal, expected)
                .await
                .unwrap()
                == expected.successor
        );
        assert!(
            acquire_lease(
                &authority,
                &journal,
                original.clone(),
                Arc::new(TestWatchdog),
                request(COLLECT, old_key)
            )
            .await
            .is_err()
        );
        parent = graph;
    }
    let final_lease = acquire_lease(
        &authority,
        &journal,
        next.clone(),
        Arc::new(TestWatchdog),
        request(COLLECT, next_key),
    )
    .await
    .unwrap();
    let cold = Current::new(&bootstrap, next.as_ref(), next_key, [NEXT]).unwrap();
    store
        .verify(&trust, &cold, 5, parent.descriptor().digest())
        .unwrap();
    let policy = admin
        .query_one(
            "SELECT policy_digest FROM device_trust WHERE revision=3",
            &[],
        )
        .await
        .unwrap()
        .get::<_, Vec<u8>>(0);
    let id = rsim_inventory::device_trust::Identity::for_pin(
        "router",
        rsim_inventory::device_trust::Transport::Ssh,
        "192.0.2.1:22",
        Digest([18; 32]),
    );
    let recovered = rsim_inventory::device_trust::load(
        &collector,
        &final_lease,
        id,
        Digest(policy.try_into().unwrap()),
        &cold,
        0,
    )
    .await
    .unwrap();
    assert_eq!(recovered.revision, 3);
    assert_eq!(recovered.targets.len(), 2);
    let retained=admin.query_one("SELECT count(*) FROM current_trust_evidence e JOIN trust_evidence t
        USING (installation_id,revision) WHERE e.ciphertext=t.ciphertext AND e.wrapped_dek<>t.wrapped_dek
        AND substring(e.wrapped_dek FROM 55 FOR 32)=$1",&[&&NEXT[..]]).await.unwrap();
    assert_eq!(retained.get::<_, i64>(0), 3);
    assert_eq!(final_lease.tuple().writer_epoch, 5);
    assert_eq!(final_lease.tuple().registry_revision, 3);
    assert_eq!(final_lease.tuple().publication.revision, 5);
    let row = admin
        .query_one(
            "SELECT k.status,bool_and(g.revoked) FROM key_versions k JOIN service_grants g
         USING (installation_id,key_id,key_version,purpose) WHERE k.key_id=$1 GROUP BY k.status",
            &[&&old_key.id[..]],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, &str>(0), "recovery_only");
    assert!(row.get::<_, bool>(1));
    println!(
        "E04 E10 three retained cycles, two rotations, four writer transfers. One interrupted rewrap resumed, cold destination verified, 3 trust bodies retained and old grant retired"
    );
}
