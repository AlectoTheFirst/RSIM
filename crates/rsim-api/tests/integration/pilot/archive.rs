//! Generate the copy from the active publication and the committed database cut.
use super::*;
use rsim_inventory::{
    backup::{
        Archive, Cut, Dump, Package, Receipt, ReceiptRequest, RecoveryInfo, Retention, SetTrust,
        Target,
    },
    custody::{
        ApprovalPolicy, Custodian, KeyRef, Mount, OfflineDevice, Pin, Purpose,
        provision::{Archived, Deposit, Recovery, Slot},
    },
    lease::{Request, acquire_lease},
    publication::{Operation, Selector, pin_publication},
    runtime::{Manifest, MountConfig},
    security::LEASE_LIMIT,
};
use rsim_store::immutable::Store;
use std::collections::BTreeMap;
use tempfile::TempDir;

pub(super) struct Offline {
    pub root: TempDir,
    pub custody: Mount,
    pub pin: Pin,
    pub owner: Custodian,
    pub recovery: Recovery,
    pub archive: Ed25519KeyPair,
    pub deposits: BTreeMap<(u8, u64), Archived>,
    pub escrow: Mount,
}

impl Offline {
    pub fn new(key: [u8; 32]) -> Self {
        let root = tempfile::tempdir().unwrap();
        let custody = site::mount(root.path(), "offline");
        let escrow = site::mount(root.path(), "escrow");
        let owner = Custodian {
            id: InstanceId([13; 16]),
            verification_key: key,
        };
        let (pin, destination) =
            OfflineDevice::<fn() -> Result<u64, rsim_inventory::custody::Error>>::provision(
                &custody,
                site::key(Purpose::Recovery, InstanceId([14; 16])),
                &ApprovalPolicy::Owner(owner),
            )
            .unwrap();
        let recovery = Recovery {
            site: site::SITE.0,
            recipient: pin.key.recipient.0,
            root: pin.into(),
            public_key: destination.public_key(),
        };
        Self {
            root,
            custody,
            escrow,
            owner,
            pin,
            recovery,
            archive: Ed25519KeyPair::generate().unwrap(),
            deposits: BTreeMap::new(),
        }
    }

    pub fn deposit(&mut self, dir: &Mount, k: KeyRef) -> (Pin, Digest) {
        let receiver = Custodian {
            id: InstanceId([12; 16]),
            verification_key: public(&self.archive),
        };
        let slot = Slot {
            site: k.installation.0,
            purpose: k.purpose as u8,
            recipient: k.recipient.0,
            id: k.id,
            version: k.version,
        };
        let mut receipt = None;
        let pin = dir
            .provision(k, self.recovery.recipient().unwrap(), receiver, |record| {
                let deposit = Deposit::new(slot, self.recovery, record)?;
                let message = deposit.retain(&self.escrow, slot, self.recovery)?;
                let signature = self.archive.sign(&message).as_ref().to_vec();
                let proof = Archived {
                    deposit,
                    signature: signature.clone(),
                };
                let (escrow, digest) = proof.verified(
                    site::SITE,
                    k.purpose,
                    self.recovery,
                    receiver.verification_key,
                )?;
                assert_eq!(record.ciphertext, escrow.ciphertext);
                assert!(
                    self.deposits
                        .insert((slot.purpose, k.version), proof)
                        .is_none()
                );
                receipt = Some(digest);
                Ok(signature.try_into().unwrap())
            })
            .unwrap();
        (pin, receipt.unwrap())
    }
}

pub(super) struct Backup {
    pub destination: Mount,
    pub info: RecoveryInfo,
    pub trust: SetTrust,
    pub receipt: Receipt,
    pub source: Manifest,
    pub parent: [u8; 32],
    pub counter: u64,
    pub writer_epoch: u64,
    pub recovery_epoch: u64,
}

impl Backup {
    pub fn authenticate(&self, offline: &Offline) {
        let store = Store::open(&self.destination.path).unwrap();
        let package = Package::authenticate(&store, &self.trust, &self.receipt).unwrap();
        assert!(package.escrow().recipient == offline.recovery.recipient().unwrap());
        assert!(self.info.length > 5);
        assert!(self.source.site == site::SITE.0);
        store
            .signed_roots(
                &self.source.trust(),
                (self.destination.device, self.destination.inode),
                self.counter,
                self.parent,
            )
            .unwrap();
        assert!(self.writer_epoch > 1 && self.recovery_epoch > 0);
        assert!(offline.pin.key.purpose == Purpose::Recovery);
        assert!(offline.custody.path.exists());
        assert_ne!(offline.owner.verification_key, self.trust.archive_key);
        eprintln!("pilot: independent copy and both receipts verified without the live files");
    }
}

pub(super) async fn copy(site: &Site, log: &Journal) -> Backup {
    Sender {
        source: site.read.manifest,
        live: open(site, log, 99, PinKind::Read).await,
        db: &site.backup,
        authority: &site.authority,
        key_mount: &site.backup_mount,
        pins: site.backup_keys,
        staging: site._state.path(),
        passfile: site.passfile.path(),
        boot: 100,
    }
    .send(log, &site.offline)
    .await
}

pub(super) struct Sender<'a> {
    pub source: Manifest,
    pub live: Live,
    pub db: &'a Db,
    pub authority: &'a Db,
    pub key_mount: &'a Mount,
    pub pins: [Pin; 2],
    pub staging: &'a Path,
    pub passfile: &'a Path,
    pub boot: u8,
}

impl Sender<'_> {
    pub async fn send(self, log: &Journal, offline: &Offline) -> Backup {
        let Self {
            source,
            live,
            db,
            authority,
            key_mount,
            pins,
            staging,
            passfile,
            boot,
        } = self;
        let keys = Arc::new(site::provider(key_mount, &pins));
        let watchdog = Arc::new(Supervisor(boot, Mutex::default()));
        let request = |pin: Pin| Request {
            key: pin.key,
            instance: pin.key.recipient,
            boot: InstanceId([boot; 16]),
            service: "rsim_backup",
            max_age: LEASE_LIMIT,
        };
        let lease = acquire_lease(
            authority,
            log,
            keys.clone(),
            watchdog.clone(),
            request(pins[0]),
        )
        .await
        .unwrap();
        let signer = acquire_lease(authority, log, keys.clone(), watchdog, request(pins[1]))
            .await
            .unwrap();
        let pin = pin_publication(
            db,
            &lease,
            PinKind::Backup,
            Selector::Current,
            source.trust(),
        )
        .await
        .unwrap();
        let stage = site::mount(staging, "staging");
        let store = Store::open(&stage.path).unwrap();
        source
            .copy_bootstrap(&live.store, &store, || lease.check())
            .unwrap();
        let op = Operation {
            id: OperationId([boot + 1; 16]),
            decision: [boot + 2; 16],
            outcome: [boot + 3; 16],
        };
        let cut = Cut::begin(db, pin, op).await.unwrap();
        let ca = std::env::var_os(rsim_inventory::CA_FILE_VAR).unwrap();
        let dump = Dump {
            executable: Path::new("/usr/lib/postgresql/17/bin/pg_dump"),
            ca: Path::new(&ca),
            passfile,
        };
        let recipient = offline.recovery.recipient().unwrap();
        let receiver = Ed25519KeyPair::generate().unwrap();
        let archive_key = public(&receiver);
        let target = Target {
            store: &store,
            recipient,
            signing_lease: &signer,
            signer: &keys,
            archive_key,
        };
        let sealed = Archive {
            source: &live.store,
            graph: &live.graph,
            target,
        }
        .copy(cut, &dump)
        .await
        .unwrap();
        let trust = SetTrust {
            recipient,
            signing_key: signer.verification_key().unwrap(),
            archive_key,
            digest: sealed.digest(),
            sequence: sealed.sequence(),
        };
        let destination = site::mount(offline.root.path(), &format!("retained-{boot}"));
        let proofs = site::mount(offline.root.path(), &format!("proofs-{boot}"));
        let head = log.head();
        let parent = head.publication.digest.0;
        let counter = head.publication.revision;
        let retention: Retention = serde_json::from_value(json!({
        "source":stage.path,"device":stage.device,"inode":stage.inode,
        "destination":MountConfig::from(destination.clone()),"receipts":MountConfig::from(proofs),
        "manifest":source,"graph":parent,"counter":counter,"recovery":offline.recovery,
        "signing_key":trust.signing_key,"archive_key":archive_key,"sequence":trust.sequence,
        "max_bytes":256<<20,"max_files":16384
    }))
    .unwrap();
        let request = || ReceiptRequest {
            set: sealed.request().set.clone(),
            escrow: sealed.request().escrow.clone(),
        };
        let valid = || lease.check().is_ok() && signer.check().is_ok();
        let mut changed = sealed.recovery().to_vec();
        changed[32] ^= 1;
        assert!(matches!(
            retention.receive_signed(request(), &changed, &receiver, valid),
            Err(Fault::Integrity)
        ));
        assert!(retention.recovery_receipt().is_err());
        let ack = retention
            .receive_signed(request(), sealed.recovery(), &receiver, valid)
            .unwrap();
        sealed.record_copy(db, &ack).await.unwrap();
        let (digest, receipt, info) = retention.recovery_receipt().unwrap();
        assert_eq!(digest, trust.digest);
        assert_eq!(receipt.set, ack.set);
        assert_eq!(receipt.escrow, ack.escrow);
        eprintln!(
            "pilot: encrypted PostgreSQL dump and retained graph, altered dump commitment rejected"
        );
        Backup {
            destination,
            info,
            trust,
            receipt,
            source,
            parent,
            counter,
            writer_epoch: head.writer_epoch,
            recovery_epoch: head.recovery_epoch,
        }
    }
}
