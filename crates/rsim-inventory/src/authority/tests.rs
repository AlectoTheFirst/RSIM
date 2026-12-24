use super::*;
use crate::custody::{ApprovalPolicy, Custodian, Inventory, OfflineDevice, Pin, Status};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rustix::fs::{AtFlags, StatxFlags, statx};
use std::fs::{self, File, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use tempfile::{TempDir, tempdir};

const SITE: InstallationId = InstallationId([1; 16]);
const USER: InstanceId = InstanceId([2; 16]);
const BOOT: InstanceId = InstanceId([3; 16]);

fn first() -> AuthorityTuple {
    AuthorityTuple {
        installation: SITE,
        primary: InstanceId([4; 16]),
        writer: InstanceId([5; 16]),
        recovery_epoch: 1,
        writer_epoch: 1,
        state: State::Serving,
        enrollment_closed: true,
        authorization: Position {
            revision: 23,
            digest: Digest([1; 32]),
        },
        publication: Position {
            revision: 7,
            digest: Digest([2; 32]),
        },
        registry_revision: 1,
        trust_revision: 2,
        schema_version: crate::schema_version(),
        policy_version: 1,
    }
}

fn transition(before: AuthorityTuple, kind: ChangeKind, id: u8) -> Transition {
    let mut after = before;
    after.authorization = Position {
        revision: before.authorization.revision + 1,
        digest: Digest([id; 32]),
    };
    Transition {
        operation: OperationId([id; 16]),
        kind,
        predecessor: before,
        successor: after,
        change: Digest([id; 32]),
    }
}

struct Fixture {
    _root: TempDir,
    log: Mount,
    keys: Mount,
    pin: Pin,
}

fn mount(path: std::path::PathBuf) -> Mount {
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
    let dir = File::open(&path).unwrap();
    let meta = dir.metadata().unwrap();
    let mount_id = statx(&dir, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .unwrap()
        .stx_mnt_id;
    Mount {
        path,
        mount_id,
        device: meta.dev(),
        inode: meta.ino(),
        owner: meta.uid(),
    }
}

impl Fixture {
    fn new() -> Self {
        let root = tempdir().unwrap();
        let log = mount(root.path().join("journal"));
        let keys = mount(root.path().join("keys"));
        let key = KeyRef {
            installation: SITE,
            purpose: Purpose::AuthoritySignature,
            recipient: USER,
            id: [4; 32],
            version: 1,
        };
        let signer = Ed25519KeyPair::generate().unwrap();
        let archive = Custodian {
            id: InstanceId([9; 16]),
            verification_key: signer.public_key().as_ref().try_into().unwrap(),
        };
        let offline = mount(root.path().join("offline"));
        let (_, recipient) =
            OfflineDevice::<fn() -> std::result::Result<u64, crate::custody::Error>>::provision(
                &offline,
                KeyRef {
                    purpose: Purpose::Recovery,
                    id: [6; 32],
                    ..key
                },
                &ApprovalPolicy::Owner(archive),
            )
            .unwrap();
        let pin = keys
            .provision(key, recipient, archive, |escrow| {
                Ok(signer
                    .sign(&escrow.receipt_message())
                    .as_ref()
                    .try_into()
                    .unwrap())
            })
            .unwrap();
        Self {
            _root: root,
            log,
            keys,
            pin,
        }
    }

    fn provider(&self) -> FileProvider {
        let mut inventory = Inventory::new(SITE);
        inventory.register(self.pin, Status::Active).unwrap();
        FileProvider::open(self.keys.clone(), inventory).unwrap()
    }

    fn create(&self) -> Journal {
        Journal::create(
            self.log.clone(),
            self.provider(),
            self.pin.key,
            Namespace::Live,
            first(),
        )
        .unwrap()
    }

    fn open(&self) -> Result<Journal> {
        Journal::open(
            self.log.clone(),
            self.provider(),
            self.pin.key,
            Namespace::Live,
        )
    }
}

#[test]
fn denial_interruptions_and_lost_acknowledgements_keep_the_same_publication() {
    let f = Fixture::new();
    assert!(f.open().is_err());
    let mut j = f.create();
    assert!(f.open().is_err());
    let t = transition(first(), ChangeKind::Denial, 8);
    assert!(j.verify_authority(first(), USER, BOOT).is_ok());
    j.prepare(t).unwrap();
    let prepared = j.checkpoint();
    drop(j);
    let mut j = f.open().unwrap();
    assert!(j.verify_authority(first(), USER, BOOT).is_err());
    j.prepare(t).unwrap();
    assert!(j.checkpoint() == prepared);
    assert_eq!(
        j.reconcile(t, first(), None, true),
        Ok(Reconciliation::CarryForward)
    );
    assert_eq!(
        j.reconcile(t, t.successor, None, false),
        Ok(Reconciliation::Isolate)
    );
    assert!(j.verify_authority(t.successor, USER, BOOT).is_err());
    drop(j);
    let mut j = f.open().unwrap();
    assert_eq!(
        j.reconcile(t, t.successor, Some(t), false),
        Ok(Reconciliation::Finalize)
    );
    let committed = j.checkpoint();
    drop(j);
    let mut j = f.open().unwrap();
    assert_eq!(
        j.reconcile(t, t.successor, Some(t), false),
        Ok(Reconciliation::Finalize)
    );
    assert!(j.checkpoint() == committed);
    assert!(j.verify_authority(first(), USER, BOOT).is_err());
    let verified = j.verify_authority(t.successor, USER, BOOT).unwrap();
    assert!(verified.tuple() == t.successor && verified.tuple().publication == first().publication);
}

#[test]
fn an_emergency_denial_outlasts_a_conflicting_prepare() {
    let f = Fixture::new();
    let mut j = f.create();
    let grant = transition(first(), ChangeKind::Grant, 6);
    let denial = transition(first(), ChangeKind::Denial, 7);
    j.prepare(grant).unwrap();
    assert_eq!(j.emergency_deny(grant), Err(Fault::Forbidden));
    j.emergency_deny(denial).unwrap();
    drop(j);
    let mut j = f.open().unwrap();
    assert!(j.prepare(grant).is_err());
    j.emergency_deny(denial).unwrap();
    assert!(j.next_denial() == Some(denial));
    assert_eq!(
        j.reconcile(grant, grant.successor, Some(grant), false),
        Ok(Reconciliation::Finalize)
    );
    assert!(j.verify_authority(grant.successor, USER, BOOT).is_err());
    let rebased = transition(grant.successor, ChangeKind::Denial, 7);
    assert!(
        j.prepare(Transition {
            change: Digest([44; 32]),
            ..rebased
        })
        .is_err()
    );
    j.prepare(rebased).unwrap();
    j.reconcile(rebased, rebased.successor, Some(rebased), false)
        .unwrap();
    drop(j);
    let j = f.open().unwrap();
    assert!(j.next_denial().is_none());
    j.verify_authority(rebased.successor, USER, BOOT).unwrap();
}

#[test]
fn a_positive_prepare_can_only_be_cancelled_under_a_fence() {
    let f = Fixture::new();
    let mut j = f.create();
    let t = transition(first(), ChangeKind::Grant, 6);
    j.prepare(t).unwrap();
    assert_eq!(
        j.reconcile(t, first(), None, false),
        Ok(Reconciliation::Isolate)
    );
    assert!(j.pending() == Some(t));
    assert_eq!(
        j.reconcile(t, first(), None, true),
        Ok(Reconciliation::CancelUnderFence)
    );
    drop(j);
    let mut j = f.open().unwrap();
    assert!(j.prepare(t).is_err());
    j.verify_authority(first(), USER, BOOT).unwrap();
}

#[test]
fn the_challenge_binds_the_service_boot_journal_and_complete_tuple() {
    let f = Fixture::new();
    let mut j = f.create();
    let key = j.disk.public;
    let challenge = Challenge::new(USER, BOOT).unwrap();
    let request = challenge.request(Namespace::Live, first());
    let mut stream = Vec::new();
    write_frame(&mut stream, &request).unwrap();
    let mut replies = Vec::new();
    serve(
        &mut j,
        ControlKeys {
            coordinator: [1; 32],
            supervisor: [2; 32],
        },
        &mut stream.as_slice(),
        &mut replies,
    )
    .unwrap();
    let answer = read_frame(&mut replies.as_slice()).unwrap().unwrap();
    assert!(
        Challenge::new(USER, BOOT)
            .unwrap()
            .verify(Namespace::Live, key, first(), &answer)
            .is_err()
    );
    assert!(
        Challenge::new(BOOT, USER)
            .unwrap()
            .verify(Namespace::Live, key, first(), &answer)
            .is_err()
    );
    challenge
        .verify(Namespace::Live, key, first(), &answer)
        .unwrap();
    let mut wrong = first();
    wrong.trust_revision += 1;
    assert!(j.verify_authority(wrong, USER, BOOT).is_err());
    let scope = Namespace::Recovery([1; 16]);
    let recovery = AuthorityTuple {
        state: State::Recovery,
        ..first()
    };
    let drill = Journal::create(f.log.clone(), f.provider(), f.pin.key, scope, recovery).unwrap();
    assert!(drill.respond(&request).is_err());
    assert!(drill.verify_authority(recovery, USER, BOOT).is_ok());
    assert!(
        Journal::create(
            f.log.clone(),
            f.provider(),
            f.pin.key,
            Namespace::Live,
            recovery
        )
        .is_err()
    );
}

#[test]
fn the_signed_supervisor_binds_both_epoch_changes_and_the_old_graph() {
    let f = Fixture::new();
    let mut j = f.create();
    let mut t = transition(first(), ChangeKind::Failover, 9);
    t.successor.primary = InstanceId([7; 16]);
    t.successor.writer = InstanceId([8; 16]);
    t.successor.recovery_epoch += 1;
    t.successor.writer_epoch += 1;
    let key = Ed25519KeyPair::generate().unwrap();
    let public = key.public_key().as_ref().try_into().unwrap();
    let signature = key.sign(&j.fence_message(t)).as_ref().try_into().unwrap();
    assert_eq!(j.prepare(t), Err(Fault::Forbidden));
    let mut invalid = t;
    invalid.successor.writer_epoch -= 1;
    assert!(
        j.prepare_primary_change(invalid, public, signature)
            .is_err()
    );
    j.prepare_primary_change(t, public, signature).unwrap();
    j.reconcile(t, t.successor, Some(t), false).unwrap();
    drop(j);
    let j = f.open().unwrap();
    assert!(j.verify_authority(first(), USER, BOOT).is_err());
    j.verify_authority(t.successor, USER, BOOT).unwrap();
}

#[test]
fn missing_torn_or_modified_records_block_the_authority() {
    for case in 0..4 {
        let f = Fixture::new();
        let mut j = f.create();
        let path = f.log.path.join("continuity");
        let initial = fs::metadata(&path).unwrap().len();
        j.prepare(transition(first(), ChangeKind::Denial, 7))
            .unwrap();
        drop(j);
        let mut bytes = fs::read(&path).unwrap();
        match case {
            0 => bytes.truncate(initial as usize),
            1 => {
                bytes.pop();
            }
            2 => bytes[10] ^= 1,
            _ => bytes.extend([0, 0, 0, 255]),
        }
        fs::write(&path, bytes).unwrap();
        assert!(f.open().is_err());
        assert!(
            Journal::create(
                f.log.clone(),
                f.provider(),
                f.pin.key,
                Namespace::Live,
                first()
            )
            .is_err()
        );
    }
}

#[test]
fn the_initial_tuple_rejects_noncanonical_data() {
    let bytes = initial_record(first());
    assert!(decode_initial(&bytes).unwrap() == first());
    let mut noncanonical = bytes.clone();
    noncanonical.splice(1..3, [25, 0, 40]);
    assert!(decode_initial(&noncanonical).is_err());
    for length in 0..bytes.len() {
        assert!(decode_initial(&bytes[..length]).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(decode_initial(&trailing).is_err());
}

#[test]
fn the_authority_process_requires_an_independent_signature_and_fresh_position() {
    let f = Fixture::new();
    let mut j = f.create();
    let signer = Ed25519KeyPair::generate().unwrap();
    let supervisor = Ed25519KeyPair::generate().unwrap();
    let keys = ControlKeys {
        coordinator: signer.public_key().as_ref().try_into().unwrap(),
        supervisor: supervisor.public_key().as_ref().try_into().unwrap(),
    };
    let sign = |msg: &[u8]| Ok(signer.sign(msg).as_ref().try_into().unwrap());
    let send = |j: &mut Journal, bytes: &[u8]| {
        let mut request = Vec::new();
        write_frame(&mut request, bytes).unwrap();
        let mut response = Vec::new();
        serve(j, keys, &mut request.as_slice(), &mut response).unwrap();
        read_frame(&mut response.as_slice()).unwrap().unwrap()
    };
    let t = transition(first(), ChangeKind::Denial, 8);
    let before = j.checkpoint();
    let request = Control::Prepare(&t)
        .signed(Namespace::Live, j.checkpoint(), sign)
        .unwrap();
    let mut broken = request.clone();
    *broken.last_mut().unwrap() ^= 1;
    assert_eq!(send(&mut j, &broken), [0xf6]);
    assert!(j.pending().is_none());
    let receipt = send(&mut j, &request);
    assert!(
        verify_receipt(j.disk.public, &request, &receipt)
            .unwrap()
            .checkpoint
            == j.checkpoint()
    );
    assert_eq!(send(&mut j, &request), [0xf6]);
    assert!(verify_receipt(j.disk.public, &broken, &receipt).is_err());
    let status = Control::Status(SITE)
        .signed(Namespace::Live, before, sign)
        .unwrap();
    let reply = send(&mut j, &status);
    let recovered = verify_receipt(j.disk.public, &status, &reply).unwrap();
    assert!(recovered.pending == Some(t) && recovered.checkpoint == j.checkpoint());
    assert!(j.verify_authority(first(), USER, BOOT).is_err());
    let close = Control::Reconcile {
        pending: &t,
        primary: &t.successor,
        history: Some(&t),
        fenced: false,
    }
    .signed(Namespace::Live, j.checkpoint(), sign)
    .unwrap();
    let receipt = send(&mut j, &close);
    assert!(
        verify_receipt(j.disk.public, &close, &receipt)
            .unwrap()
            .checkpoint
            == j.checkpoint()
    );
    assert!(j.head() == t.successor);
}

#[test]
fn loss_of_the_journal_or_signer_evicts_existing_leases() {
    let f = Fixture::new();
    let mut journal = f.create();
    for dir in [&f.log.path, &f.keys.path] {
        let held = journal.changes();
        journal.verify_authority(first(), USER, BOOT).unwrap();
        assert!(!held.has_changed().unwrap());

        fs::set_permissions(dir, Permissions::from_mode(0o400)).unwrap();
        assert!(journal.verify_authority(first(), USER, BOOT).is_err());
        fs::set_permissions(dir, Permissions::from_mode(0o700)).unwrap();

        journal.verify_authority(first(), USER, BOOT).unwrap();
        assert!(held.has_changed().unwrap());
    }

    let change = transition(first(), ChangeKind::Denial, 8);
    let held = journal.changes();
    fs::set_permissions(&f.log.path, Permissions::from_mode(0o400)).unwrap();
    assert!(journal.emergency_deny(change).is_err());
    fs::set_permissions(&f.log.path, Permissions::from_mode(0o700)).unwrap();
    assert!(held.has_changed().unwrap());
    assert!(journal.next_denial().is_none());

    let held = journal.changes();
    fs::set_permissions(&f.keys.path, Permissions::from_mode(0o400)).unwrap();
    assert!(journal.prepare(change).is_err());
    fs::set_permissions(&f.keys.path, Permissions::from_mode(0o700)).unwrap();
    assert!(held.has_changed().unwrap());
    assert!(journal.pending().is_none());
}

pub(crate) fn test_journal(initial: AuthorityTuple) -> (TempDir, Journal) {
    let f = Fixture::new();
    let journal = Journal::create(
        f.log.clone(),
        f.provider(),
        f.pin.key,
        Namespace::Live,
        initial,
    )
    .unwrap();
    (f._root, journal)
}
