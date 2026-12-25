use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use clap::Parser;
use rsim_inventory::{
    custody::{
        self, ApprovalPolicy, Custodian, Mount, OfflineDevice, Purpose,
        provision::{Archived, Deposit, Recovery, Slot},
    },
    pilot,
    recovery::import::{
        graph_keys::{Prepared, Rewrap, Successor},
        handoff::Evidence,
    },
    runtime::MountConfig,
    security::Fault,
    security::InstanceId,
};
use serde::Deserialize;
use std::{
    fs::{Permissions, set_permissions},
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    signature: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    id: [u8; 16],
    key: [u8; 32],
}

impl Identity {
    fn custodian(&self) -> Custodian {
        Custodian {
            id: InstanceId(self.id),
            verification_key: self.key,
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Job {
    Successor {
        profile: Box<Successor>,
        prepared: Option<Approval>,
    },
    RewrapRequest {
        profile: Box<Rewrap>,
        proof: PathBuf,
    },
    Rewrap {
        profile: Box<Rewrap>,
        proof: PathBuf,
        link: Link,
    },
    Recovery {
        custodians: Vec<Identity>,
    },
    Verification {
        record: Box<Archived>,
        archive: [u8; 32],
        recovery: Recovery,
    },
    Root {
        link: Link,
    },
    Archive {
        link: Link,
        signing_key: PathBuf,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    path: PathBuf,
    digest: [u8; 32],
    primary: [u8; 16],
    set: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Link {
    recovery: Recovery,
    archive: Identity,
    socket: PathBuf,
    peer_uid: u32,
}

impl Link {
    fn check(&self, signing_root: [u8; 32]) -> Option<()> {
        (self.socket.is_absolute()
            && self.peer_uid != 0
            && self.peer_uid != rustix::process::geteuid().as_raw()
            && self.archive.id != [0; 16]
            && ![[0; 32], signing_root, self.recovery.public_key].contains(&self.archive.key)
            && self.recovery.recipient().is_ok())
        .then_some(())
    }

    fn session(&self, socket: UnixStream) -> Option<UnixStream> {
        if rustix::net::sockopt::socket_peercred(&socket)
            .ok()?
            .uid
            .as_raw()
            != self.peer_uid
        {
            return None;
        }
        let wait = Some(Duration::from_secs(10));
        socket.set_read_timeout(wait).ok()?;
        socket.set_write_timeout(wait).ok()?;
        Some(socket)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    deployment: [u8; 32],
    from: u64,
    until: u64,
    mount: MountConfig,
    slot: Slot,
    job: Job,
}

const MAX_DEPOSIT: usize = 4096;

fn send(
    socket: &mut UnixStream,
    deployment: [u8; 32],
    deposit: &Deposit,
) -> Result<(), custody::Error> {
    let payload = serde_json::to_vec(&deposit).map_err(|_| custody::Error::Integrity)?;
    if payload.len() > MAX_DEPOSIT {
        return Err(custody::Error::Integrity);
    }
    socket
        .write_all(&deployment)
        .and_then(|_| socket.write_all(&(payload.len() as u32).to_be_bytes()))
        .and_then(|_| socket.write_all(&payload))
        .map_err(|_| custody::Error::ProviderUnavailable)
}

fn receive(socket: &mut UnixStream, deployment: [u8; 32]) -> Option<Deposit> {
    let mut tag = [0; 32];
    let mut size = [0; 4];
    socket.read_exact(&mut tag).ok()?;
    socket.read_exact(&mut size).ok()?;
    let len = u32::from_be_bytes(size) as usize;
    if tag != deployment || !(1..=MAX_DEPOSIT).contains(&len) {
        return None;
    }
    let mut payload = vec![0; len];
    socket.read_exact(&mut payload).ok()?;
    serde_json::from_slice(&payload).ok()
}

fn now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

fn output(value: &impl serde::Serialize) -> Option<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, value).ok()?;
    out.write_all(b"\n").ok()?;
    out.flush().ok()
}

pub fn run() -> Option<()> {
    let args = Args::parse();
    let signer = pilot::signing_root()?;
    let bytes = pilot::credential(&args.config).ok()?;
    pilot::verified(
        &signer,
        b"rsim.pilot.provision.v1\0",
        &bytes,
        &pilot::credential(&args.signature).ok()?,
    )?;
    let cfg: Settings = serde_json::from_slice(&bytes).ok()?;
    let mount: Mount = cfg.mount.into();
    let slot = cfg.slot;
    let key = slot.key().ok()?;
    let valid = || (cfg.from..cfg.until).contains(&now().unwrap_or_default());
    if cfg.deployment == [0; 32]
        || cfg.from == 0
        || !valid()
        || mount.owner == 0
        || mount.owner != rustix::process::geteuid().as_raw()
    {
        return None;
    }
    match cfg.job {
        Job::Successor {
            profile,
            prepared: None,
        } => output(&profile.stage(mount, key, valid).ok()?),
        Job::Successor {
            profile,
            prepared: Some(record),
        } => {
            let input = Prepared::load(&record.path, record.digest).ok()?;
            output(
                &profile
                    .replacement(mount, key, input, record.set, record.primary, valid)
                    .ok()?,
            )
        }
        Job::RewrapRequest { profile, proof } => {
            let evidence: Evidence =
                serde_json::from_slice(&pilot::credential(&proof).ok()?).ok()?;
            let payload = profile.message(&mount, key, &evidence).ok()?;
            if !valid() {
                return None;
            }
            output(&serde_json::json!({"message":payload}))
        }
        Job::Rewrap {
            profile,
            proof,
            link,
        } => {
            link.check(signer)?;
            let evidence: Evidence =
                serde_json::from_slice(&pilot::credential(&proof).ok()?).ok()?;
            let deposit = |record: &Deposit| {
                let mut socket = link
                    .session(
                        UnixStream::connect(&link.socket)
                            .map_err(|_| custody::Error::ProviderUnavailable)?,
                    )
                    .ok_or(custody::Error::Denied)?;
                send(&mut socket, cfg.deployment, record)?;
                let mut receipt = [0; 64];
                socket
                    .read_exact(&mut receipt)
                    .map_err(|_| custody::Error::ProviderUnavailable)?;
                Ok(receipt)
            };
            let decoder = || {
                rsim_store::parts::Decoder::installed("/usr/local/bin/rsim-table-decoder".into())
                    .map_err(|_| Fault::ProviderUnavailable)
            };
            output(
                &profile
                    .prepare(
                        mount,
                        key,
                        evidence,
                        deposit,
                        link.archive.custodian(),
                        decoder,
                        valid,
                    )
                    .ok()?,
            )
        }
        Job::Recovery { custodians } => {
            if custodians.iter().any(|c| c.key == signer) {
                return None;
            }
            let policy = match &custodians[..] {
                [owner] => ApprovalPolicy::Owner(owner.custodian()),
                [a, b] => ApprovalPolicy::Enterprise([a.custodian(), b.custodian()]),
                _ => return None,
            };
            let (pin, receiver) = OfflineDevice::<fn() -> Result<u64, custody::Error>>::provision(
                &mount, key, &policy,
            )
            .ok()?;
            output(&Recovery {
                site: slot.site,
                recipient: slot.recipient,
                root: pin.into(),
                public_key: receiver.public_key(),
            })
        }
        Job::Verification {
            record,
            archive,
            recovery,
        } => {
            if record.deposit.slot != slot || archive == signer {
                return None;
            }
            let (escrow, _) = record
                .verified(key.installation, key.purpose, recovery, archive)
                .ok()?;
            let mut inventory = custody::Inventory::new(key.installation);
            inventory
                .register(escrow.pin, custody::Status::Active)
                .ok()?;
            // Only a signing purpose can produce a verification key. Opening
            // the selected file rechecks its mount, owner and fingerprint.
            let provider = custody::FileProvider::open(mount, inventory).ok()?;
            let public = provider.verification_key(key).ok()?;
            if !valid() || [signer, archive, recovery.public_key].contains(&public) {
                return None;
            }
            output(&public)
        }
        Job::Root { link } => {
            link.check(signer)?;
            let mut socket = link.session(UnixStream::connect(&link.socket).ok()?)?;
            let mut archived = None;
            mount
                .provision(
                    key,
                    link.recovery.recipient().ok()?,
                    link.archive.custodian(),
                    |record| {
                        let deposit = Deposit::new(slot, link.recovery, record)?;
                        send(&mut socket, cfg.deployment, &deposit)?;
                        let mut signature = [0; 64];
                        socket
                            .read_exact(&mut signature)
                            .map_err(|_| custody::Error::ProviderUnavailable)?;
                        if !valid() {
                            return Err(custody::Error::Denied);
                        }
                        archived = Some(Archived {
                            deposit,
                            signature: signature.to_vec(),
                        });
                        Ok(signature)
                    },
                )
                .ok()?;
            output(&archived?)
        }
        Job::Archive { link, signing_key } => {
            link.check(signer)?;
            let pair =
                Ed25519KeyPair::from_seed_unchecked(&pilot::credential(&signing_key).ok()?).ok()?;
            if pair.public_key().as_ref() != link.archive.key
                || key.purpose == Purpose::Recovery
                || slot.site != link.recovery.site
            {
                return None;
            }
            let server = UnixListener::bind(&link.socket).ok()?;
            set_permissions(&link.socket, Permissions::from_mode(0o660)).ok()?;
            server.set_nonblocking(true).ok()?;
            let mut socket = loop {
                if !valid() {
                    return None;
                }
                match server.accept() {
                    Ok((socket, _)) => break link.session(socket)?,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(100))
                    }
                    _ => return None,
                }
            };
            let deposit = receive(&mut socket, cfg.deployment)?;
            if !valid() {
                return None;
            }
            let message = deposit.retain(&mount, slot, link.recovery).ok()?;
            if !valid() {
                return None;
            }
            socket.write_all(pair.sign(&message).as_ref()).ok()
        }
    }
}
