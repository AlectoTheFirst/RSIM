//! A single empty installation across setup, trust, collection, HTTPS reads,
//! cold reopen and logout. Run only on the dedicated role fixture.
mod active;
mod activity;
mod archive;
mod client;
mod copies;
mod destination;
mod drill;
mod pending;
mod pins;
mod recording;
mod rekey;
mod replacement;
mod rotation;
mod site;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_inventory::{
    Db,
    authority::{Journal, initial_record},
    installation::{self, approvals::Approvals},
    lease::{Fence, Watchdog},
    publication::PinKind,
    runtime::{Live, Runtime},
    security::{Digest, Fault, InstanceId, OperationId},
};
use rsim_store::codec::{cbor::Encoder, sha256};
use serde_json::{Value, json};
use site::Site;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

const SECOND: InstanceId = InstanceId([8; 16]);

fn public(pair: &Ed25519KeyPair) -> [u8; 32] {
    pair.public_key().as_ref().try_into().unwrap()
}

// Test double for the external process supervisor only. Every grant has to
// be registered, unexpired and on the same simulated boot as its holder.
struct Supervisor(u8, Mutex<Vec<Fence>>);
impl Watchdog for Supervisor {
    fn arm(&self, f: Fence) -> Result<(), Fault> {
        if f.request.boot.0 != [self.0; 16] || f.lease_id == [0; 16] || f.started_at >= f.deadline {
            return Err(Fault::Authority);
        }
        let mut active = self.1.lock().unwrap();
        if active.contains(&f) {
            return Err(Fault::Authority);
        }
        active.push(f);
        Ok(())
    }
    fn check(&self, f: Fence) -> Result<(), Fault> {
        let now = rsim_inventory::pilot::boottime().ok_or(Fault::Authority)?;
        if (f.started_at..f.deadline).contains(&now) && self.1.lock().unwrap().contains(&f) {
            Ok(())
        } else {
            Err(Fault::Authority)
        }
    }
    fn fence(&self, f: Fence) {
        self.1.lock().unwrap().retain(|v| *v != f);
    }
}

fn decoder() -> rsim_store::parts::Decoder {
    let path = std::env::var_os("RSIM_TEST_TABLE_DECODER").unwrap();
    rsim_store::parts::Decoder::installed(path.into()).unwrap()
}

fn runtime(config: &rsim_inventory::runtime::Config) -> Runtime {
    Runtime::with_decoder(config.clone(), decoder()).unwrap()
}

async fn open(site: &Site, log: &Journal, boot: u8, kind: PinKind) -> Live {
    let (db, config) = match kind {
        PinKind::Read => (&site.api, &site.read),
        PinKind::Publish => (&site.collector, &site.write),
        _ => unreachable!(),
    };
    let runtime = runtime(config);
    runtime
        .open(
            db,
            &site.authority,
            log,
            Arc::new(Supervisor(boot, Mutex::default())),
            InstanceId([boot; 16]),
            kind,
        )
        .await
        .unwrap()
}

struct Owner {
    key: Ed25519KeyPair,
    second: Ed25519KeyPair,
    subject: [u8; 16],
    password: String,
    approvals: Approvals,
}

impl Owner {
    async fn approve(&self, site: &Site, log: &mut Journal, n: u8, action: Value, second: bool) {
        self.apply(&site.authority, log, n, action, second).await
    }

    async fn apply(&self, db: &Db, log: &mut Journal, n: u8, action: Value, second: bool) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let data = serde_json::to_vec(&json!({"head":sha256(&initial_record(log.head())),
            "account":"owner-a","subject":self.subject,"operation":vec![n;16],
            "issued":now-1,"expires":now+240,"action":action}))
        .unwrap();
        let message = [b"rsim.pilot.approval.v1\0".as_slice(), &data].concat();
        let mut frame = Encoder(Vec::new());
        frame.record(74, 6);
        frame.bytes(&data);
        frame.bytes(self.key.sign(&message).as_ref());
        if second {
            frame.bytes(self.second.sign(&message).as_ref());
        } else {
            frame.bytes(&[]);
        }
        frame.bytes(self.password.as_bytes());
        let signed = frame.finish().unwrap();
        let accepted = self
            .approvals
            .apply(db, log, &signed)
            .await
            .unwrap_or_else(|e| panic!("approval {n}: {e:?}"));
        assert_eq!(accepted, initial_record(log.head()));
    }

    async fn enroll() -> (Site, Journal, Self) {
        let key = Ed25519KeyPair::generate().unwrap();
        let second = Ed25519KeyPair::generate().unwrap();
        let approvals =
            serde_json::from_value(json!({"owner":public(&key),"second":public(&second),
            "approver":SECOND.0}))
            .unwrap();
        let (site, mut log, credential) = Site::install(public(&key)).await;
        let api = client::Api::new(&site.api).await;
        let password = rsim_inventory::new_secret("").unwrap().0;
        api.authenticate(
            &site,
            &mut log,
            "auth/setup",
            json!({"name":"owner-a",
            "password":password,"credential":credential.expose()}),
            None,
        )
        .await;
        drop(credential);
        let subject = site
            .admin
            .query_one(
                "SELECT subject_id FROM identity_versions WHERE enabled",
                &[],
            )
            .await
            .unwrap()
            .get::<_, Vec<u8>>(0)
            .try_into()
            .unwrap();
        let owner = Self {
            key,
            second,
            subject,
            password,
            approvals,
        };
        owner
            .approve(
                &site,
                &mut log,
                10,
                json!({"kind":"approver","approver":SECOND.0,"name":"approver-a"}),
                true,
            )
            .await;
        let mut n = 11;
        for (service, count) in [("rsim_collector", 5), ("rsim_api", 4)] {
            for pin in &site.roots[..count] {
                let k = pin.key;
                owner.approve(&site,&mut log,n,json!({"kind":"grant","service":service,
                    "instance":k.recipient.0,"purpose":k.purpose as u8,"key":k.id,"version":k.version}),false).await;
                n += 1;
            }
        }
        for pin in &site.backup_keys {
            let k = pin.key;
            owner
                .approve(
                    &site,
                    &mut log,
                    n,
                    json!({"kind":"grant","service":"rsim_backup",
                "instance":k.recipient.0,"purpose":k.purpose as u8,"key":k.id,"version":k.version}),
                    false,
                )
                .await;
            n += 1;
        }
        assert_eq!(log.head().publication.revision, 0);
        (site, log, owner)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an isolated PostgreSQL 17 role fixture, pilot_estate and installed decoder"]
async fn authenticated_cycles() {
    let estate: Value = serde_json::from_str(include_str!(
        "../../../../../deploy/tests/security/fixtures/estate.json"
    ))
    .unwrap();
    let (mut site, mut journal, mut owner) = Owner::enroll().await;
    eprintln!("pilot: committed empty installation, enrolled owner, issued scoped service grants");
    let api = client::Api::new(&site.api).await;
    let cookie = api
        .authenticate(
            &site,
            &mut journal,
            "auth/login",
            json!({"name":"owner-a","password":owner.password}),
            None,
        )
        .await
        .unwrap();
    api.load(&site, &journal, 20).await;
    api.denied(None).await;
    api.verify(&cookie, &estate, 0).await;
    api.retire();
    let recorded = recording::Recording::prepare(&site, &mut journal, &owner).await;
    eprintln!("pilot: empty status, anonymous denial and approved recorded device trust");
    let mut before = Vec::new();
    for cycle in 0..2 {
        let row = &estate["answers"][cycle];
        recorded
            .collect(
                recording::Publisher {
                    collector: &site.collector,
                    authority: &site.authority,
                    config: &site.write,
                },
                &mut journal,
                &owner,
                cycle as u8,
                row["time_ms"].as_u64().unwrap(),
            )
            .await;
        api.load(&site, &journal, 21 + cycle as u8).await;
        before = api.verify(&cookie, &estate, cycle + 1).await;
        api.retire();
        eprintln!("pilot: cycle {cycle}, correct status, verdicts and source lines");
    }
    assert_ne!(before[1], before[3]);
    drop(api);
    let previous = site.previous(&journal).await;
    rotation::exercise(&mut site, &mut journal, &owner).await;
    let checkpoint = journal.checkpoint();
    drop(journal);
    let mut journal = site.reopen();
    assert!(checkpoint == journal.checkpoint());
    let verify = |candidate| {
        rsim_inventory::witness::verify_authority(
            candidate,
            &journal,
            journal.head().writer,
            InstanceId([92; 16]),
        )
    };
    assert!(matches!(verify(&previous).await, Err(Fault::Authority)));
    verify(&site.api).await.unwrap();
    eprintln!("pilot: prior database refused after restart, current primary accepted");
    let api = client::Api::new(&site.api).await;
    api.load(&site, &journal, 23).await;
    assert_eq!(api.verify(&cookie, &estate, 2).await, before);
    api.retire();
    api.authenticate(
        &site,
        &mut journal,
        "auth/logout",
        Value::Null,
        Some(&cookie),
    )
    .await;
    drop(api);
    drop(journal);
    let mut journal = site.reopen();
    let api = client::Api::new(&site.api).await;
    api.load(&site, &journal, 24).await;
    api.denied(Some(&cookie)).await;
    api.retire();
    eprintln!(
        "pilot: cold reopen preserved both answers, logged-out credential denied after restart"
    );
    drop(api);
    recorded.queue(&site, &mut journal, &owner).await;
    pending::seed(&site).await;
    let devices = recorded.devices_only();
    let mut backup = archive::copy(&site, &journal).await;
    copies::frozen(&site, &backup).await;
    drop(journal);
    drop(previous);
    let mut offline = site.into_offline();
    backup.authenticate(&offline);
    use replacement::Pass;
    for pass in [Pass::Drill, Pass::Replace, Pass::SuccessorDrill] {
        if pass == Pass::SuccessorDrill {
            backup.authenticate(&offline);
        }
        let stage = replacement::Replacement::stage(&backup, &mut offline, &owner.key, pass);
        copies::denied(&backup, &stage);
        let database = destination::Database::new(&stage).await;
        let mut observer = activity::Observer::start(&database.admin).await;
        let plan = drill::plan(&stage, &estate, &observer, &owner.second);
        let restored = stage.recover(&backup, &offline, &owner.key, &database);
        database.verify(&restored, &stage).await;
        let run = drill::Drill {
            stage: &stage,
            database: &database,
            restored: &restored,
            plan: &plan,
        };
        let activation = run
            .verify(&mut offline, &owner.key, &mut observer, &before)
            .await;
        assert_eq!(activation.is_none(), pass != Pass::Replace);
        pending::held(&database).await;
        if let Some(active) = activation {
            (backup, before) = active
                .resume(
                    &mut owner,
                    &mut offline,
                    &run,
                    active::Continuation {
                        estate: &estate,
                        before: &before,
                        old_session: &cookie,
                        devices: &devices,
                    },
                )
                .await;
        }
    }
    eprintln!(
        "pilot: restored the new backup, current and previous answers matched, older slot refused"
    );
}
