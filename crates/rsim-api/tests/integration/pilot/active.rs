//! Finish permanent access only after verifier retirement, independent
//! durable receipt of both audit lanes and a fresh signed activation.
use super::*;
use rsim_api::recovery::Evidence;
use rsim_inventory::{
    audit,
    authority::Namespace,
    custody::{Mount, Pin, Purpose},
    installation::{Recovery, Source},
    security::{AuthorityTuple, State},
};

struct Sink {
    signer: Ed25519KeyPair,
    retention: audit::Retention,
    until: u64,
}

impl audit::Receiver for Sink {
    async fn submit(&mut self, record: &audit::Record) -> audit::Result<[u8; 64]> {
        self.check()?;
        let message = self.retention.receive(record.encoded().to_vec())?;
        self.signer
            .sign(&message)
            .as_ref()
            .try_into()
            .map_err(|_| audit::Error::Integrity)
    }
}

impl Sink {
    fn check(&self) -> audit::Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| audit::Error::Stale)?;
        if now.as_secs() >= self.until {
            Err(audit::Error::Stale)
        } else {
            Ok(())
        }
    }
    fn create(dir: Mount, until: u64) -> audit::Delivery<Self> {
        let signer = Ed25519KeyPair::generate().unwrap();
        let receiver = audit::Retention::open(dir, site::SITE).unwrap();
        audit::Delivery::new(
            site::SITE,
            public(&signer),
            Self {
                signer,
                retention: receiver,
                until,
            },
        )
    }
}

pub(super) struct Active {
    head: AuthorityTuple,
    password: String,
}

pub(super) async fn activate(
    drill: &drill::Drill<'_>,
    control: &mut Recovery<'_, '_>,
    evidence: &Evidence,
    emergency: &str,
    owner: &Ed25519KeyPair,
    records: &Mount,
) -> Active {
    let t = &drill.stage.target;
    assert!(!t.drill);
    let account = "owner-a";
    let sign = |m: [u8; 32]| owner.sign(&m).as_ref().try_into().unwrap();
    let peer = Source::peer("192.0.2.1".parse().unwrap());
    let password = rsim_inventory::new_secret("").unwrap().0;
    control
        .bind(
            peer,
            emergency,
            account,
            &password,
            true,
            sign(control.binding_message(account, true)),
        )
        .await
        .unwrap();
    control.confirm(peer, account, &password).await.unwrap();
    control
        .confirm_emergency_denied(peer, emergency, account)
        .await
        .unwrap();
    let prior = drill
        .database
        .admin
        .query_one(
            "SELECT c.local_was_disabled AND s.local_enabled
        AND c.confirmed FROM recovery_control c CROSS JOIN auth_settings s WHERE s.id=1",
            &[],
        )
        .await
        .unwrap();
    assert!(prior.get::<_, bool>(0));
    let mut journal = Sink::create(site::mount(&records.path, "events"), t.expires_at);
    let mut activity = Sink::create(site::mount(&records.path, "queue"), t.expires_at);
    control.replay(&mut journal, 64).await.unwrap();
    let (db, _credential) = drill.database.issue("rsim_audit").await;
    let queue = activity
        .reconcile(&db, control.authority(), 64, Sink::check)
        .await
        .unwrap();
    let proof = sha256(
        &[
            evidence.digest().as_slice(),
            &queue,
            &control.checkpoint().digest,
        ]
        .concat(),
    );
    let deadline = t.expires_at - 1;
    let approval = sign(
        control
            .activation_message(t.operation, proof, true, deadline)
            .unwrap(),
    );
    let head = control
        .activate(t.operation, proof, true, deadline, approval)
        .await
        .unwrap();
    control.replay(&mut journal, 64).await.unwrap();
    assert_eq!(head.state, State::Serving);
    assert_eq!(head.writer.0, t.writer);
    assert!(
        drill
            .database
            .admin
            .query_one(
                "SELECT NOT EXISTS(SELECT FROM service_grants WHERE NOT revoked)
        AND NOT EXISTS(SELECT FROM recovery_identity)
        AND NOT EXISTS(SELECT FROM service_leases)",
                &[]
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
    );
    eprintln!(
        "pilot: restored permanent login from disabled local access, denied emergency reuse and reconciled audit"
    );
    Active { head, password }
}

fn project(from: &Mount, to: &Mount) {
    for entry in from.path.read_dir().unwrap() {
        let entry = entry.unwrap();
        assert!(entry.file_type().unwrap().is_file());
        let target = to.path.join(entry.file_name());
        assert!(!target.exists());
        rsim_test_support::security::copy_artifact(&entry.path(), &target).unwrap();
    }
}

pub(super) struct Continuation<'a> {
    pub estate: &'a Value,
    pub before: &'a [[u8; 32]],
    pub old_session: &'a str,
    pub devices: &'a recording::Recording,
}

impl Active {
    pub async fn resume(
        self,
        owner: &mut Owner,
        offline: &mut archive::Offline,
        drill: &drill::Drill<'_>,
        continuation: Continuation<'_>,
    ) -> (archive::Backup, Vec<[u8; 32]>) {
        let Continuation {
            estate,
            before,
            old_session,
            devices,
        } = continuation;
        let stage = drill.stage;
        let db = drill.database;
        let temporary = tempfile::tempdir().unwrap();
        let storage = tempfile::tempdir_in("/dev/shm").unwrap();
        let signing = site::mount(temporary.path(), "signing");
        let (key, _) = offline.deposit(
            &signing,
            rsim_inventory::custody::KeyRef {
                version: 4,
                ..site::key(Purpose::AuthoritySignature, self.head.primary)
            },
        );
        let mut log = Journal::create(
            site::mount(storage.path(), "live"),
            site::provider(&signing, &[key]),
            key.key,
            Namespace::Live,
            self.head,
        )
        .unwrap();
        let folder = site::mount(temporary.path(), "writer");
        project(&stage.read, &folder);
        project(&stage.publisher, &folder);
        let write = stage
            .successor
            .config(folder, stage.root.path.clone(), Some(stage.signer))
            .unwrap();
        let read = stage
            .successor
            .config(stage.read.clone(), stage.root.path.clone(), None)
            .unwrap();
        let (collector, _publisher) = db.issue("rsim_collector").await;
        let (api, _reader) = db.issue("rsim_api").await;
        let open = |config: &rsim_inventory::runtime::Config, boot| {
            (
                runtime(config),
                Arc::new(Supervisor(boot, Mutex::default())),
                InstanceId([boot; 16]),
            )
        };
        let (worker, watchdog, boot) = open(&write, 231);
        assert!(
            worker
                .open(
                    &collector,
                    &db.authority,
                    &log,
                    watchdog,
                    boot,
                    PinKind::Publish
                )
                .await
                .is_err()
        );
        let issuer = InstanceId([216; 16]);
        owner.password = self.password;
        owner.second = Ed25519KeyPair::generate().unwrap();
        let custody = offline.recovery;
        owner.approvals=serde_json::from_value(json!({"owner":public(&owner.key),"second":public(&owner.second),
            "approver":issuer.0,"custody":{"recipient":custody.recipient,"public":custody.public_key,"key":custody.root.id,
            "version":custody.root.version,"archive":public(&offline.archive)}})).unwrap();
        owner
            .apply(
                &db.authority,
                &mut log,
                200,
                json!({"kind":"approver","approver":issuer.0,"name":"approver-b"}),
                true,
            )
            .await;
        let r = stage.successor.roots();
        let pins = [r.store, r.registry, r.index, r.naming, stage.signer];
        let mut n = 201;
        for pin in pins {
            register(owner, &db.authority, &mut log, offline, n, pin).await;
            n += 1;
        }
        for (service, count) in [("rsim_api", 4), ("rsim_collector", 5)] {
            for pin in &pins[..count] {
                let k = pin.key;
                owner
                    .apply(
                        &db.authority,
                        &mut log,
                        n,
                        json!({"kind":"grant","instance":k.recipient.0,
                    "service":service,"purpose":k.purpose as u8,"key":k.id,"version":k.version}),
                        false,
                    )
                    .await;
                n += 1;
            }
        }
        let https = client::Api::new(&api).await;
        let cookie = https
            .exchange(
                &db.authority,
                &mut log,
                "auth/login",
                json!({"name":"owner-a",
            "password":owner.password}),
                None,
            )
            .await
            .unwrap();
        let (reader, watchdog, boot) = open(&read, 232);
        let live = reader
            .open(&api, &db.authority, &log, watchdog, boot, PinKind::Read)
            .await
            .unwrap();
        https.install(live).await;
        https.denied(Some(old_session)).await;
        assert_eq!(https.verify(&cookie, estate, 2).await, before);
        https.retire();
        let (worker, watchdog, boot) = open(&write, 233);
        let live = worker
            .open(
                &collector,
                &db.authority,
                &log,
                watchdog,
                boot,
                PinKind::Publish,
            )
            .await
            .unwrap();
        assert_eq!(live.graph.descriptor().digest(), stage.target.successor);
        assert_eq!(live.pin.lease().instance().0, stage.target.writer);
        let exclusive = db
            .admin
            .query_one(
                "SELECT count(*)=1 AND bool_and(service='rsim_collector' AND writer_id=$1)
           FROM writer_tenure WHERE writer_epoch=$2",
                &[
                    &&stage.target.writer[..],
                    &(stage.target.writer_epoch as i64),
                ],
            )
            .await
            .unwrap();
        assert!(exclusive.get::<_, bool>(0));
        assert!(db.admin.query_one("SELECT NOT EXISTS(SELECT FROM service_grants WHERE instance_id=$1 AND NOT revoked)
            AND EXISTS(SELECT FROM service_jobs WHERE state='quarantined' AND purpose='collect')",
            &[&&stage.source.instance[..]]).await.unwrap().get::<_,bool>(0));
        eprintln!(
            "pilot: one new writer admitted, stale credentials refused and permanent HTTPS answers unchanged"
        );
        drop(live);
        devices
            .collect(
                recording::Publisher {
                    collector: &collector,
                    authority: &db.authority,
                    config: &write,
                },
                &mut log,
                owner,
                2,
                estate["answers"][2]["time_ms"].as_u64().unwrap(),
            )
            .await;
        let (reader, watchdog, boot) = open(&read, 234);
        let live = reader
            .open(&api, &db.authority, &log, watchdog, boot, PinKind::Read)
            .await
            .unwrap();
        https.install(live).await;
        let after = https.verify(&cookie, estate, 3).await;
        assert_ne!(after[1], before[1]);
        assert_eq!(&after[3..], &before[1..3]);
        https.retire();
        let held = db.admin.query_one("SELECT count(*)=1 AND bool_and(state='quarantined') FROM service_jobs WHERE job_id=$1", &[&&[90_u8;16][..]]).await.unwrap();
        assert!(held.get::<_, bool>(0));
        pending::held(db).await;
        eprintln!(
            "pilot: new approval published cycle 2, current and previous HTTPS answers correct, restored job still held"
        );

        let key_mount = site::mount(temporary.path(), "backup");
        let pins = [Purpose::Backup, Purpose::SetSignature].map(|purpose| {
            let key = rsim_inventory::custody::KeyRef {
                version: 2,
                ..site::key(purpose, InstanceId([235; 16]))
            };
            offline.deposit(&key_mount, key).0
        });
        for pin in pins {
            register(owner, &db.authority, &mut log, offline, n, pin).await;
            n += 1;
            let k = pin.key;
            owner
                .apply(
                    &db.authority,
                    &mut log,
                    n,
                    json!({"kind":"grant","instance":k.recipient.0,"service":"rsim_backup",
                       "purpose":k.purpose as u8,"key":k.id,"version":k.version}),
                    false,
                )
                .await;
            n += 1;
        }
        let (backup, _credential) = db.issue("rsim_backup").await;
        let passfile = site::dump_passfile(&db.admin, &db.name).await;
        let (reader, watchdog, boot) = open(&read, 236);
        let live = reader
            .open(&api, &db.authority, &log, watchdog, boot, PinKind::Read)
            .await
            .unwrap();
        assert_eq!(live.graph.snapshots().count(), 3);
        let retained = archive::Sender {
            source: read.manifest,
            live,
            db: &backup,
            authority: &db.authority,
            key_mount: &key_mount,
            pins,
            staging: temporary.path(),
            passfile: passfile.path(),
            boot: 237,
        }
        .send(&log, offline)
        .await;
        assert!(retained.trust.sequence > stage.target.sequence);
        assert_ne!(retained.trust.digest, stage.target.set);
        (retained, after)
    }
}

async fn register(
    owner: &Owner,
    db: &Db,
    log: &mut Journal,
    offline: &archive::Offline,
    n: u8,
    pin: Pin,
) {
    let k = pin.key;
    let record = &offline.deposits[&(k.purpose as u8, k.version)];
    owner.apply(db,log,n,json!({"kind":"register","instance":k.recipient.0,
        "key":k.id,"version":k.version,"purpose":k.purpose as u8,"escrow":sha256(&record.signature),
        "fingerprint":pin.fingerprint.0,"ciphertext":record.deposit.ciphertext,"receipt":record.signature}),true).await;
}
