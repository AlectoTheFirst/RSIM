use super::*;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

const SITE: InstallationId = InstallationId([1; 16]);

struct Sink(Ed25519KeyPair);
impl Receiver for Sink {
    async fn submit(&mut self, record: &Record) -> Result<[u8; 64]> {
        self.0
            .sign(&record.receipt_message())
            .as_ref()
            .try_into()
            .map_err(|_| Error::Integrity)
    }
}
fn delivery() -> Delivery<Sink> {
    let pair = Ed25519KeyPair::generate().unwrap();
    Delivery::new(
        SITE,
        pair.public_key().as_ref().try_into().unwrap(),
        Sink(pair),
    )
}

#[tokio::test]
async fn receipts_bind_the_exact_event_and_recipient() {
    let mut worker = delivery();
    let first = Record { bytes: vec![1, 2] };
    let second = Record { bytes: vec![1, 3] };
    let signature = worker.send(&first).await.unwrap();
    assert_eq!(worker.send(&first).await.unwrap(), signature);
    assert_ne!(worker.send(&second).await.unwrap(), signature);
    let mut foreign = Delivery::new(SITE, [0; 32], Sink(Ed25519KeyPair::generate().unwrap()));
    assert_eq!(foreign.send(&first).await, Err(Error::Integrity));
}

#[test]
fn separate_admission_pools_preserve_completions_under_load() {
    let gate = Admission::new(|_| Capacity {
        connections: 2,
        max_bytes: 1024,
        max_weight: 8,
        per_source: 4,
        per_subject: 4,
    })
    .unwrap();
    let cost = Charge {
        source: [1; 16],
        subject: [2; 16],
        bytes: 512,
        items: 2,
        weight: 4,
    };
    let permit = gate.admit(Pool::Activity, cost).unwrap();
    for charge in [
        Charge {
            source: [3; 16],
            ..cost
        },
        Charge {
            subject: [4; 16],
            ..cost
        },
        Charge {
            bytes: 1025,
            ..cost
        },
        Charge { items: 65, ..cost },
        Charge {
            weight: u32::MAX,
            ..cost
        },
    ] {
        assert!(matches!(
            gate.admit(Pool::Activity, charge),
            Err(Error::Limited)
        ));
    }
    assert_eq!(gate.rejected(Pool::Activity), 5);
    for pool in [
        Pool::Denial,
        Pool::Delivery,
        Pool::Completion,
        Pool::Emergency,
    ] {
        let _held = gate.admit(pool, cost).unwrap();
    }
    drop(permit);
    assert!(gate.admit(Pool::Activity, cost).is_ok());
}

#[test]
fn local_capacity_and_age_are_independent_limits() {
    let mut state = Progress {
        site: SITE,
        stream: Stream::Activity,
        tail: 6,
        acknowledged: 5,
        reserved: 2,
        reclaimed: 0,
        capacity: 10,
        last_confirmed_us: 100,
        observed_us: 3_600_000_099,
    };
    assert_eq!(state.alert(), Ok(true));
    assert_eq!(state.check(false), Ok(()));
    assert_eq!(state.check(true), Err(Error::Unconfirmed));
    state.observed_us += 1;
    assert_eq!(state.check(false), Err(Error::Stale));
    state.observed_us = 99;
    assert_eq!(state.check(false), Err(Error::Stale));
    state.observed_us = 101;
    state.reserved = 4;
    assert_eq!(state.check(false), Err(Error::Exhausted));
    state.acknowledged = 7;
    assert_eq!(state.check(false), Err(Error::Integrity));
}

#[cfg(target_os = "linux")]
mod disk {
    use super::*;
    use crate::custody::{self, FileProvider, Inventory, KeyRef, Mount, Purpose, Status};
    use crate::security::InstanceId;
    use rustix::fs::{AtFlags, StatxFlags, statx};
    use std::fs::{File, Permissions};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use tempfile::TempDir;

    fn mount(dir: &TempDir) -> Mount {
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let file = File::open(dir.path()).unwrap();
        let meta = file.metadata().unwrap();
        let info = statx(&file, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).unwrap();
        Mount {
            path: dir.path().to_path_buf(),
            mount_id: info.stx_mnt_id,
            device: meta.dev(),
            inode: meta.ino(),
            owner: meta.uid(),
        }
    }
    fn setup() -> (TempDir, TempDir, JournalConfig, FileProvider) {
        let dir = tempfile::tempdir().unwrap();
        let roots = tempfile::tempdir().unwrap();
        let key = KeyRef {
            installation: SITE,
            purpose: Purpose::Audit,
            recipient: InstanceId([2; 16]),
            id: [3; 32],
            version: 1,
        };
        use hpke::{Kem, Serializable, kem::X25519HkdfSha256};
        let (_, public) = X25519HkdfSha256::gen_keypair();
        let recipient = custody::Recipient::new(
            KeyRef {
                purpose: Purpose::Recovery,
                id: [4; 32],
                ..key
            },
            public.to_bytes().as_slice().try_into().unwrap(),
        )
        .unwrap();
        let pair = Ed25519KeyPair::generate().unwrap();
        let archive = custody::Custodian {
            id: InstanceId([5; 16]),
            verification_key: pair.public_key().as_ref().try_into().unwrap(),
        };
        let root = mount(&roots);
        let pin = root
            .provision(key, recipient, archive, |record| {
                Ok(pair
                    .sign(&record.receipt_message())
                    .as_ref()
                    .try_into()
                    .unwrap())
            })
            .unwrap();
        let mut inventory = Inventory::new(SITE);
        inventory.register(pin, Status::Active).unwrap();
        let provider = FileProvider::open(root, inventory).unwrap();
        let cfg = JournalConfig {
            mount: mount(&dir),
            database_device: 0,
            key,
            epoch: 1,
            namespace: Namespace::Recovery([6; 16]),
            capacity: 2,
        };
        (dir, roots, cfg, provider)
    }
    fn event(phase: Phase) -> OfflineEvent {
        OfflineEvent {
            operation: OperationId([7; 16]),
            actor: ActorId([8; 16]),
            resource: Digest([9; 32]),
            phase,
            action: 1,
            permission: 2,
            reason: 0,
            time_us: 100,
        }
    }

    #[tokio::test]
    async fn intent_survives_restart_and_reserves_the_last_slot() {
        let (_dir, _roots, cfg, provider) = setup();
        let mut log = Journal::create(cfg.clone(), &provider).unwrap();
        let wrapped = log.wrapped_key().to_vec();
        let first = log.append(&event(Phase::Intent)).unwrap();
        assert_eq!(first.position, 1);
        assert!(Journal::open(cfg.clone(), &provider, wrapped.clone(), first).is_err());
        drop(log);
        let mut log = Journal::open(cfg.clone(), &provider, wrapped.clone(), first).unwrap();
        assert_eq!(log.pending().count(), 1);
        assert!(log.append(&event(Phase::Intent)).unwrap() == first);
        let mut another = event(Phase::Verification);
        another.operation = OperationId([10; 16]);
        assert!(matches!(log.append(&another), Err(Error::Exhausted)));
        let mut mismatch = event(Phase::Completed);
        mismatch.resource = Digest([19; 32]);
        assert!(matches!(log.append(&mismatch), Err(Error::Integrity)));
        let last = log.append(&event(Phase::Unknown)).unwrap();
        assert_eq!(last.position, 2);
        assert_eq!(log.pending().count(), 0);
        assert!(matches!(
            log.append(&event(Phase::Completed)),
            Err(Error::Integrity)
        ));
        let mut worker = delivery();
        assert_eq!(log.replay(&mut worker, 1).await, Ok(1));
        assert_eq!(log.replay(&mut worker, 1).await, Ok(2));
        assert_eq!(log.replay(&mut worker, 1).await, Ok(2));
        drop(log);
        let log = Journal::open(cfg, &provider, wrapped, last).unwrap();
        assert!(log.checkpoint() == last);
    }

    #[test]
    fn short_write_or_missing_custody_stops_recovery() {
        let (dir, _roots, cfg, provider) = setup();
        let mut wrong = cfg.clone();
        wrong.database_device = cfg.mount.device;
        assert!(matches!(
            Journal::create(wrong, &provider),
            Err(Error::Invalid)
        ));
        let mut log = Journal::create(cfg.clone(), &provider).unwrap();
        let wrapped = log.wrapped_key().to_vec();
        let check = log.append(&event(Phase::Verification)).unwrap();
        drop(log);
        let wrong = JournalConfig {
            namespace: Namespace::Drill([6; 16]),
            ..cfg.clone()
        };
        assert!(Journal::open(wrong, &provider, wrapped.clone(), check).is_err());
        let file = dir
            .path()
            .read_dir()
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let f = File::options().write(true).open(file).unwrap();
        f.set_len(f.metadata().unwrap().len() - 1).unwrap();
        assert!(matches!(
            Journal::open(cfg, &provider, wrapped, check),
            Err(Error::Integrity)
        ));
    }
}
