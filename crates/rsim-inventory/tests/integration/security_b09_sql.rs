//! Exercise the database commit, pin and retention boundaries with isolated service logins.
use aws_lc_rs::signature::Ed25519KeyPair;
use rsim_store::codec::{Descriptor, Purpose, Reference, Registry, Snapshot, sha256};
use tokio_postgres::{Client, Error, error::SqlState};

const SITE: &[u8] = &[1; 16];
const BOOT: &[u8] = &[112; 16];
const BOUNDED: &str = "BEGIN; SET LOCAL lock_timeout='500ms';
    SET LOCAL statement_timeout='1500ms'; SET LOCAL transaction_timeout='2s';
    SET LOCAL synchronous_commit=on";
const PIN: &str = "SELECT public.pin_publication($1::text::public.installation,
    $2,$3,$4,sha256($2),1,$3,$5,$6,$7)";
const REGISTRY: &str = "SELECT public.pinned_registry($1,$2,$3)";
const SUCCESSORS: &str = "SELECT public.pinned_successors($1,$2,$3)";
const COMMIT: &str = "SELECT public.commit_publication($1::text::public.installation,
    $2,$3,$4,sha256($2),1,$3,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)";
const MARK: &str = "SELECT public.mark_graph($1::text::public.installation,$2,$3)";

fn reference(purpose: Purpose, id: u8) -> Reference {
    Reference {
        purpose,
        object: [id; 32],
        length: 109,
        digest: [id; 32],
        wrap_version: 1,
        wrap_digest: [9; 32],
    }
}

#[derive(Clone)]
struct Candidate {
    expected: String,
    writer: Vec<u8>,
    parent: Vec<u8>,
    store: [u8; 16],
    pin: [u8; 16],
    publisher: [u8; 16],
    registrar: Option<[u8; 16]>,
    operation: [u8; 16],
    decision: [u8; 16],
    outcome: [u8; 16],
    change: [u8; 32],
    descriptor: Vec<u8>,
    registry: Vec<u8>,
    revision: i64,
    index: [u8; 32],
    cycle: i64,
    time_ms: i64,
    collected: i64,
    inventory: i64,
    checkpoint: bool,
}

impl Candidate {
    async fn plan(
        admin: &Client,
        writer: &Client,
        n: u8,
        snapshot: Snapshot,
        rotation: bool,
    ) -> Self {
        let row=writer.query_one("SELECT i::text, writer_id, publication_digest, writer_epoch,
            recovery_epoch, registry_revision, publication_counter FROM public.verify_authority($1) i",
            &[&SITE]).await.unwrap();
        let parent: Vec<u8> = row.get(2);
        let epoch: i64 = row.get(3);
        let current: i64 = row.get(5);
        let counter: i64 = row.get(6);
        let inventory: i64 = admin
            .query_one("SELECT version FROM inventory_version", &[])
            .await
            .unwrap()
            .get(0);
        let revision = current + i64::from(rotation);
        let registry = if rotation {
            let registrar = Ed25519KeyPair::generate().unwrap();
            Registry {
                installation: [1; 16],
                revision: revision as u64,
                root: reference(Purpose::RegistryPage, 240),
            }
            .sign(|bytes| Ok(registrar.sign(bytes).as_ref().try_into().unwrap()))
            .unwrap()
        } else {
            admin
                .query_one(
                    "SELECT signed_reference FROM registry_versions WHERE revision=$1",
                    &[&current],
                )
                .await
                .unwrap()
                .get(0)
        };
        let index = reference(Purpose::IndexPage, n);
        let publisher = Ed25519KeyPair::generate().unwrap();
        let descriptor = Descriptor {
            installation: [1; 16],
            recovery_epoch: row.get::<_, i64>(4) as u64,
            writer_epoch: epoch as u64,
            counter: (counter + 1) as u64,
            parent: Some(parent.as_slice().try_into().unwrap()),
            snapshot: Some(snapshot),
            inventory_version: inventory as u64,
            registry_revision: revision as u64,
            registry_digest: sha256(&registry),
            index,
        }
        .sign(|bytes| Ok(publisher.sign(bytes).as_ref().try_into().unwrap()))
        .unwrap();
        let mut plan = Self {
            expected: row.get(0),
            writer: row.get(1),
            parent,
            store: [n; 16],
            pin: [n + 1; 16],
            publisher: [n + 2; 16],
            registrar: rotation.then_some([n + 3; 16]),
            operation: [n + 4; 16],
            decision: [n + 5; 16],
            outcome: [n + 6; 16],
            change: [0; 32],
            descriptor,
            registry,
            revision,
            index: index.digest,
            cycle: snapshot.cycle as i64,
            time_ms: snapshot.time_ms as i64,
            collected: snapshot.inventory_version as i64,
            inventory,
            checkpoint: snapshot.checkpoint,
        };
        plan.change = sha256(
            &[
                b"rsim.publish.v2\0".as_slice(),
                SITE,
                &plan.writer,
                &epoch.to_be_bytes(),
                &plan.parent,
                &plan.operation,
                &sha256(&plan.descriptor),
                &plan.decision,
                &plan.outcome,
                &plan.pin,
                &plan.store,
                &plan.publisher,
                &plan.registrar.unwrap_or_default(),
            ]
            .concat(),
        );
        plan
    }

    async fn issue(&self, admin: &Client, authority: &Client) {
        let service = if self.registrar.is_some() {
            "rsim_rotation"
        } else {
            "rsim_collector"
        };
        for (lease, purpose) in [
            (Some(self.store), 1i32),
            (Some(self.publisher), 13),
            (self.registrar, 14),
        ] {
            let Some(lease) = lease else { continue };
            admin
                .execute(
                    "INSERT INTO key_versions VALUES ($1,sha256($2),1,$3,$4,'active',sha256($2))",
                    &[&SITE, &&lease[..], &purpose, &self.writer],
                )
                .await
                .unwrap();
            admin
                .execute(
                    "INSERT INTO service_grants VALUES ($1,$2::text::name,$3,$4,$4,$5,sha256($6),1,
                 clock_timestamp()+interval '10 minutes',false)",
                    &[
                        &SITE,
                        &service,
                        &self.writer,
                        &&[111u8; 16][..],
                        &purpose,
                        &&lease[..],
                    ],
                )
                .await
                .unwrap();
            authority.query_one("SELECT public.acquire_lease($1::text::public.installation,
                $2,$3::text::name,$4,$5,$6,sha256($2),1,clock_timestamp(),clock_timestamp()+interval '55 seconds')",
                &[&self.expected,&&lease[..],&service,&self.writer,&BOOT,&purpose]).await.unwrap();
        }
    }

    async fn pin(&self, writer: &Client) {
        let kind = if self.registrar.is_some() {
            "rotation"
        } else {
            "publish"
        };
        writer.batch_execute(BOUNDED).await.unwrap();
        let descriptor: Vec<u8> = writer
            .query_one(
                PIN,
                &[
                    &self.expected,
                    &&self.store[..],
                    &self.writer,
                    &BOOT,
                    &&self.pin[..],
                    &self.parent,
                    &kind,
                ],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(sha256(&descriptor).as_slice(), self.parent);
        let registry: Vec<u8> = writer
            .query_one(REGISTRY, &[&SITE, &self.writer, &&self.pin[..]])
            .await
            .unwrap()
            .get(0);
        if self.registrar.is_none() {
            assert_eq!(registry, self.registry);
        }
        assert!(
            writer
                .query(SUCCESSORS, &[&SITE, &self.writer, &&self.pin[..]])
                .await
                .unwrap()
                .is_empty()
        );
        writer.batch_execute("COMMIT").await.unwrap();
        let replay = writer
            .query_one(REGISTRY, &[&SITE, &self.writer, &&self.pin[..]])
            .await
            .unwrap_err();
        assert_eq!(replay.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    }

    async fn release(&self, writer: &Client) {
        writer
            .query_one(
                "SELECT public.release_read_pin($1,$2,$3)",
                &[&SITE, &self.writer, &&self.pin[..]],
            )
            .await
            .unwrap();
    }

    async fn reserve(&self, writer: &Client) {
        writer
            .query_one(
                "SELECT public.reserve_audit($1,$2,$3,$4,NULL,sha256($5),2,1,'allow',0,1)",
                &[
                    &SITE,
                    &&self.operation[..],
                    &&self.decision[..],
                    &self.writer,
                    &self.descriptor,
                ],
            )
            .await
            .unwrap();
    }

    async fn apply(&self, writer: &Client, commit: bool) -> Result<Vec<u8>, Error> {
        writer.batch_execute(BOUNDED).await.unwrap();
        let result = writer
            .query_one(
                COMMIT,
                &[
                    &self.expected,
                    &&self.store[..],
                    &self.writer,
                    &BOOT,
                    &&self.pin[..],
                    &&self.operation[..],
                    &&self.change[..],
                    &&self.outcome[..],
                    &self.descriptor,
                    &self.revision,
                    &self.registry,
                    &&self.index[..],
                    &self.cycle,
                    &self.time_ms,
                    &self.collected,
                    &self.inventory,
                    &self.checkpoint,
                    &&self.publisher[..],
                    &self.registrar.as_ref().map(|id| &id[..]),
                ],
            )
            .await;
        writer
            .batch_execute(if result.is_ok() && commit {
                "COMMIT"
            } else {
                "ROLLBACK"
            })
            .await
            .unwrap();
        result.map(|row| row.get(0))
    }

    async fn denied(&self, writer: &Client, state: SqlState) {
        let err = self.apply(writer, true).await.unwrap_err();
        assert_eq!(err.code(), Some(&state), "{err:?}");
    }

    async fn publish(&self, writer: &Client, authority: &Client) {
        let graph = self.apply(writer, true).await.unwrap();
        assert_eq!(graph, sha256(&self.descriptor));
        let history = authority
            .query_one(
                "SELECT h.change_digest,h.target_digest FROM
            public.transition_history($1,$2) h JOIN public.verify_authority($1) i ON i=h.successor
            WHERE h.kind='publish' AND h.outcome='committed' AND h.actor_id=$3",
                &[&SITE, &&self.operation[..], &self.writer],
            )
            .await
            .unwrap();
        assert_eq!(history.get::<_, Vec<u8>>(0), self.change);
        assert_eq!(history.get::<_, Vec<u8>>(1), graph);
    }
}

async fn rejected(admin: &Client, writer: &Client, api: &Client, c: &Candidate) {
    use SqlState as State;
    c.denied(writer, State::INSUFFICIENT_PRIVILEGE).await;
    c.reserve(writer).await;
    c.denied(api, State::INSUFFICIENT_PRIVILEGE).await;
    let mut invalid = c.clone();
    invalid.registry.push(0);
    invalid.denied(writer, State::INSUFFICIENT_PRIVILEGE).await;
    let mut invalid = c.clone();
    invalid.descriptor.push(0);
    invalid.denied(writer, State::INSUFFICIENT_PRIVILEGE).await;
    for invalid in [
        Candidate {
            publisher: c.store,
            ..c.clone()
        },
        Candidate {
            pin: [190; 16],
            ..c.clone()
        },
        Candidate {
            change: [191; 32],
            ..c.clone()
        },
        Candidate {
            registrar: Some(c.publisher),
            ..c.clone()
        },
    ] {
        invalid.denied(writer, State::INSUFFICIENT_PRIVILEGE).await;
    }
    Candidate {
        inventory: c.inventory + 1,
        ..c.clone()
    }
    .denied(writer, State::T_R_SERIALIZATION_FAILURE)
    .await;
    Candidate {
        cycle: 1,
        ..c.clone()
    }
    .denied(writer, State::CHECK_VIOLATION)
    .await;
    Candidate {
        checkpoint: false,
        ..c.clone()
    }
    .denied(writer, State::CHECK_VIOLATION)
    .await;
    admin
        .batch_execute(
            "UPDATE audit_cursors SET last_confirmed=clock_timestamp()-interval '61 minutes'",
        )
        .await
        .unwrap();
    c.denied(writer, State::OBJECT_NOT_IN_PREREQUISITE_STATE)
        .await;
    admin
        .batch_execute("UPDATE audit_cursors SET last_confirmed=clock_timestamp()")
        .await
        .unwrap();
    // Interrupt the final transaction after the pointer update.
    assert_eq!(c.apply(writer, false).await.unwrap(), sha256(&c.descriptor));
    let before=admin.query_one("SELECT i.publication_digest,a.remaining,
        (SELECT count(*) FROM authority_history h WHERE h.operation_id=a.operation_id),
        (SELECT count(*) FROM publications p WHERE p.digest=a.resource_digest)
        FROM installation i JOIN audit_reservations a USING (installation_id) WHERE a.operation_id=$1",
        &[&&c.operation[..]]).await.unwrap();
    assert_eq!(before.get::<_, Vec<u8>>(0), c.parent);
    assert_eq!(before.get::<_, i32>(1), 1);
    assert_eq!(before.get::<_, i64>(2), 0);
    assert_eq!(before.get::<_, i64>(3), 0);
}

async fn mark(prune: &Client, graph: &[u8], recheck: bool) -> bool {
    let expected: String = prune
        .query_one(
            "SELECT i::text FROM public.verify_authority($1) i",
            &[&SITE],
        )
        .await
        .unwrap()
        .get(0);
    prune.batch_execute(BOUNDED).await.unwrap();
    let result = prune
        .query_one(MARK, &[&expected, &graph, &recheck])
        .await
        .unwrap()
        .get(0);
    prune.batch_execute("COMMIT").await.unwrap();
    result
}

async fn retained(writer: &Client, c: &Candidate, prior: &[u8], latest: &[u8]) {
    let id = &[188u8; 16][..];
    writer.batch_execute(BOUNDED).await.unwrap();
    let descriptor: Vec<u8> = writer
        .query_one(
            PIN,
            &[
                &c.expected,
                &&c.store[..],
                &c.writer,
                &BOOT,
                &id,
                &&sha256(prior)[..],
                &"read",
            ],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(descriptor, prior);
    let path = writer
        .query(SUCCESSORS, &[&SITE, &c.writer, &id])
        .await
        .unwrap();
    assert_eq!(path.len(), 1);
    assert_eq!(path[0].get::<_, &[u8]>(0), latest);
    writer.batch_execute("ROLLBACK").await.unwrap();
}

pub async fn publication(
    admin: &Client,
    authority: Client,
    collector: Client,
    rotation: Client,
    prune: Client,
    api: Client,
) {
    admin
        .batch_execute(
            "
        UPDATE audit_cursors SET capacity=greatest(capacity,64),last_confirmed=clock_timestamp();
        INSERT INTO users (name,password_hash,tier_id)
            SELECT 'publisher-fixture','$argon2id$fixture',id FROM access_tiers WHERE name='admin';
        INSERT INTO identity_versions (installation_id,subject_id,user_id,revision,enabled)
            SELECT installation_id,decode(repeat('6f',16),'hex'),id,1,true
            FROM installation,users WHERE users.name='publisher-fixture'",
        )
        .await
        .unwrap();

    let mut snapshots = Vec::new();
    let mut plans: Vec<Candidate> = Vec::new();
    for cycle in 0..4 {
        let snapshot = Snapshot {
            cycle,
            time_ms: if cycle == 3 {
                32 * 86_400_000
            } else {
                (cycle + 1) * 1000
            },
            inventory_version: 0,
            checkpoint: cycle == 0 || cycle == 3,
        };
        let c = Candidate::plan(admin, &collector, 120 + 10 * cycle as u8, snapshot, false).await;
        c.issue(admin, &authority).await;
        c.pin(&collector).await;
        if cycle == 0 {
            rejected(admin, &collector, &api, &c).await;
        } else {
            c.reserve(&collector).await;
        }
        if cycle == 3 {
            retained(&collector, &c, &plans[1].descriptor, &plans[2].descriptor).await;
        }
        c.publish(&collector, &authority).await;
        c.denied(&collector, SqlState::INSUFFICIENT_PRIVILEGE).await;
        if cycle != 3 {
            c.release(&collector).await;
        }
        snapshots.push(snapshot);
        plans.push(c);
    }

    let candidate = sha256(&plans[1].descriptor);
    assert!(!mark(&prune, &sha256(&plans[3].descriptor), false).await);
    assert!(!mark(&prune, &sha256(&plans[0].descriptor), false).await);
    // The pinned second increment depends on the first increment.
    assert!(!mark(&prune, &candidate, false).await);
    plans[3].release(&collector).await;
    assert!(!mark(&prune, &candidate, true).await);
    assert!(mark(&prune, &candidate, false).await);
    admin
        .execute(
            "UPDATE graph_retention SET protected_hold=true WHERE graph_digest=$1",
            &[&&candidate[..]],
        )
        .await
        .unwrap();
    assert!(!mark(&prune, &candidate, true).await);
    admin
        .execute(
            "UPDATE graph_retention SET protected_hold=false WHERE graph_digest=$1",
            &[&&candidate[..]],
        )
        .await
        .unwrap();
    assert!(mark(&prune, &candidate, true).await);

    admin
        .batch_execute(
            "UPDATE installation SET writer_id=decode(repeat('d2',16),'hex'),
        writer_epoch=writer_epoch+1; UPDATE inventory_version SET version=version+1",
        )
        .await
        .unwrap();
    let rotate = Candidate::plan(admin, &rotation, 160, snapshots[3], true).await;
    rotate.issue(admin, &authority).await;
    rotate.pin(&rotation).await;
    rotate.reserve(&rotation).await;
    Candidate {
        registrar: None,
        ..rotate.clone()
    }
    .denied(&rotation, SqlState::INSUFFICIENT_PRIVILEGE)
    .await;
    Candidate {
        registrar: Some(rotate.publisher),
        ..rotate.clone()
    }
    .denied(&rotation, SqlState::INSUFFICIENT_PRIVILEGE)
    .await;
    Candidate {
        collected: rotate.inventory,
        ..rotate.clone()
    }
    .denied(&rotation, SqlState::CHECK_VIOLATION)
    .await;
    Candidate {
        cycle: 4,
        ..rotate.clone()
    }
    .denied(&rotation, SqlState::CHECK_VIOLATION)
    .await;
    rotate.publish(&rotation, &authority).await;
    rotate.release(&rotation).await;

    let result=admin.query_one("SELECT p.cycle,p.snapshot_inventory,p.inventory_version,p.registry_revision,
        (SELECT count(*) FROM authority_history h JOIN audit_events e USING (installation_id,operation_id)
         WHERE h.kind='publish' AND e.kind='completed')
        FROM installation i JOIN publications p ON i.publication_digest=p.digest",&[]).await.unwrap();
    assert_eq!(result.get::<_, i64>(0), 3);
    assert_eq!(result.get::<_, i64>(1), 0);
    assert_eq!(result.get::<_, i64>(2), 1);
    assert_eq!(result.get::<_, i64>(3), rotate.revision);
    assert_eq!(result.get::<_, i64>(4), 5);
    println!(
        "E01 E04 E09 publication SQL committed 4 cycles, 1 rotation and 5 matched audit outcomes"
    );
}
