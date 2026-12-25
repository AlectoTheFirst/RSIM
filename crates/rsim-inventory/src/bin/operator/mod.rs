mod exchange;

use clap::{Parser, ValueEnum};
use rsim_inventory::{
    audit::{Checkpoint, JournalConfig, Namespace},
    backup::{Package, SetTrust},
    custody::{FileProvider, Inventory, KeyRef, Pin, Purpose, Recipient, Status, VerifiedRelease},
    pilot,
    recovery::{
        Artifact, Controller, Outcome, Restart, Retained, Step, Witnesses,
        import::{
            graph_keys::GraphKeys,
            handoff::{Approver, Evidence, Target},
        },
    },
    runtime::{MountConfig, Version},
    security::{Digest, Fault, InstallationId, InstanceId},
};
use rsim_store::{codec::sha256, immutable::Store};
use serde::Deserialize;
use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Fault>;

fn lost<T>(_: T) -> Fault {
    Fault::Authority
}
fn invalid<T>(_: T) -> Fault {
    Fault::Integrity
}

#[derive(Parser)]
struct Args {
    #[arg(value_enum)]
    command: Command,
    #[arg(long)]
    config: PathBuf,
}

#[derive(ValueEnum, Clone, Copy, PartialEq, Eq)]
enum Command {
    Request,
    Initialize,
    Reconcile,
    Review,
    Serve,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    target: Target,
    isolation: [u8; 16],
    plan: [u8; 32],
    requests: u64,
    witnesses: Witnesses,
    keys: MountConfig,
    journal: MountConfig,
    retention: MountConfig,
    database_device: u64,
    recipient: [u8; 16],
    audit: Version,
    archive: PathBuf,
    release: PathBuf,
    graph: PathBuf,
    graph_digest: [u8; 32],
    custodians: Vec<Approver>,
    recovery_recipient: [u8; 16],
    recovery_id: [u8; 32],
    recovery_version: u64,
    public_key: [u8; 32],
    signing_key: [u8; 32],
    archive_key: [u8; 32],
    station_socket: PathBuf,
    station_uid: u32,
    authority_socket: PathBuf,
    authority_uid: u32,
    review_socket: PathBuf,
    witness_uid: u32,
}

impl Settings {
    fn now(&self) -> Result<u64> {
        self.target.check().map_err(invalid)?;
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(lost)?
            .as_secs();
        if time == 0 || time >= self.target.expires_at {
            return Err(Fault::Forbidden);
        }
        Ok(time)
    }

    fn trust(&self) -> Result<SetTrust> {
        let own = rustix::process::geteuid().as_raw();
        let peers = [own, self.station_uid, self.authority_uid, self.witness_uid];
        let mounts = [&self.keys, &self.journal, &self.retention];
        if peers
            .iter()
            .enumerate()
            .any(|(i, uid)| [0, 65524, 65525].contains(uid) || peers[..i].contains(uid))
            || mounts.iter().enumerate().any(|(i, m)| {
                m.owner != own
                    || mounts[..i]
                        .iter()
                        .any(|other| (m.device, m.inode) == (other.device, other.inode))
            })
            || [
                &self.station_socket,
                &self.authority_socket,
                &self.review_socket,
            ]
            .iter()
            .any(|p| !p.is_absolute())
            || self.isolation == [0; 16]
            || self.plan == [0; 32]
            || !matches!(self.requests, 2 | 3 | 5 | 6)
            || [self.witnesses.verifier, self.witnesses.operator].contains(&self.target.owner)
        {
            return Err(Fault::Forbidden);
        }
        let recipient = Recipient::new(
            KeyRef {
                installation: InstallationId(self.target.site),
                recipient: InstanceId(self.recovery_recipient),
                purpose: Purpose::Recovery,
                id: self.recovery_id,
                version: self.recovery_version,
            },
            self.public_key,
        )
        .map_err(invalid)?;
        Ok(SetTrust {
            recipient,
            signing_key: self.signing_key,
            archive_key: self.archive_key,
            digest: self.target.set,
            sequence: self.target.sequence,
        })
    }

    fn journal(&self) -> Result<(FileProvider, JournalConfig)> {
        let key = KeyRef {
            installation: InstallationId(self.target.site),
            recipient: InstanceId(self.recipient),
            purpose: Purpose::Audit,
            id: self.audit.id,
            version: self.audit.version,
        };
        let mut inventory = Inventory::new(key.installation);
        inventory
            .register(
                Pin {
                    key,
                    fingerprint: Digest(self.audit.fingerprint),
                },
                Status::Active,
            )
            .map_err(invalid)?;
        let provider = FileProvider::open(self.keys.clone().into(), inventory).map_err(lost)?;
        let namespace = if self.target.drill {
            Namespace::Drill(self.target.operation)
        } else {
            Namespace::Recovery(self.target.operation)
        };
        Ok((
            provider,
            JournalConfig {
                mount: self.journal.clone().into(),
                database_device: self.database_device,
                key,
                epoch: self.target.recovery_epoch,
                namespace,
                capacity: 8,
            },
        ))
    }
}

struct Operation<'a> {
    cfg: &'a Settings,
    id: [u8; 32],
    records: Retained,
}

impl Operation<'_> {
    fn commit(&self, controller: &mut Controller<'_, '_>, outcome: &Outcome) -> Result<()> {
        let now = self.cfg.now()?;
        if now.saturating_sub(outcome.observed) > 300 {
            return Err(Fault::Forbidden);
        }
        self.records.commit(controller, outcome, now)?;
        self.confirm(controller)
    }

    fn review(&self, controller: &mut Controller<'_, '_>) -> Result<()> {
        let step = controller.next_step().ok_or(Fault::Forbidden)?;
        match step {
            Step::Isolate | Step::Authenticate | Step::Inspect | Step::Import => (),
            Step::Resume if !self.cfg.target.drill => self.live_receipt()?,
            _ => return Err(Fault::Forbidden),
        }
        let previous = controller.input();
        let response = self.station(32 + step as u8, &previous)?;
        let outcome = Outcome::from_response(step, previous, &response)?;
        self.commit(controller, &outcome)
    }
}

pub fn run() -> Result<()> {
    let args = Args::parse();
    let data = pilot::credential(&args.config)?;
    let cfg: Settings = serde_json::from_slice(&data).map_err(invalid)?;
    let now = cfg.now()?;
    let trust = cfg.trust()?;
    let release: Evidence =
        serde_json::from_slice(&pilot::credential(&cfg.release)?).map_err(invalid)?;
    let store = Store::open(&cfg.archive).map_err(lost)?;
    let package = Package::authenticate(&store, &trust, &release.receipt()?)?;
    let roots = GraphKeys::load(&cfg.graph, cfg.graph_digest)?;
    let records = roots.release_records(package.escrow())?;
    if args.command == Command::Request {
        use std::io::Write;
        let message = cfg.target.request().message(&records).map_err(invalid)?;
        return std::io::stdout().lock().write_all(&message).map_err(lost);
    }
    let (_, policy, approvals) = cfg.target.authorization(&cfg.custodians, release)?;
    let approval =
        VerifiedRelease::verify(&policy, cfg.target.request(), &records, &approvals, now)
            .map_err(invalid)?;
    let id = sha256(&data);
    let operation = Operation {
        cfg: &cfg,
        id,
        records: Retained::open(cfg.retention.clone().into(), id)?,
    };
    let (provider, config) = cfg.journal()?;
    let trusted = if args.command == Command::Initialize {
        None
    } else {
        Some(operation.latest()?)
    };
    let mut journal = operation
        .records
        .journal(config, &provider, trusted.map(|(cp, _)| cp))?;
    let mode = match (args.command, trusted) {
        (Command::Initialize, None) => Restart::Initialize,
        (Command::Reconcile, Some(anchor)) => Restart::Reconcile(Some(anchor)),
        (Command::Review | Command::Serve, Some((cp, input))) => Restart::Continue(cp, input),
        _ => return Err(Fault::Audit),
    };
    let mut controller =
        operation
            .records
            .restart(&mut journal, &approval, cfg.witnesses, cfg.now()?, mode)?;
    match args.command {
        Command::Request => Err(Fault::Forbidden),
        Command::Initialize | Command::Reconcile => operation.confirm(&controller),
        Command::Review => operation.review(&mut controller),
        Command::Serve => operation.serve(&mut controller),
    }
}
