use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use clap::{Parser, ValueEnum};
use rsim_inventory::{
    audit,
    authority::{read_frame, write_frame},
    backup::{ReceiptRequest, Retention},
    pilot,
    runtime::{MountConfig, TrustRetention},
    security::InstallationId,
};
use serde::Deserialize;
use std::{
    fs::{Permissions, set_permissions},
    io::Write,
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
struct Args {
    #[arg(value_enum)]
    command: Action,
    #[arg(long)]
    config: PathBuf,
}

#[derive(ValueEnum, Clone, Copy)]
enum Action {
    Serve,
    Receipt,
    Confirmation,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Role {
    Backup { set: Box<Retention> },
    Trust { proposal: Box<TrustRetention> },
    Audit { site: [u8; 16], mount: MountConfig },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    role: Role,
    socket: PathBuf,
    peer_uid: u32,
    public: [u8; 32],
    signing_key: PathBuf,
    from: u64,
    until: u64,
}

impl Settings {
    fn valid(&self) -> bool {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .is_ok_and(|t| (self.from..self.until).contains(&t.as_secs()))
    }

    fn accept(&self, server: &UnixListener) -> Option<UnixStream> {
        while self.valid() {
            match server.accept() {
                Ok((socket, _)) => {
                    if rsim_inventory::pilot::peer_uid(&socket).ok()? != self.peer_uid {
                        return None;
                    }
                    socket.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
                    socket
                        .set_write_timeout(Some(Duration::from_secs(3)))
                        .ok()?;
                    return Some(socket);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25))
                }
                _ => return None,
            }
        }
        None
    }

    fn serve(self) -> Option<()> {
        let uid = rustix::process::geteuid().as_raw();
        if !self.valid()
            || self.from == 0
            || uid == 0
            || [0, uid].contains(&self.peer_uid)
            || !self.socket.is_absolute()
        {
            return None;
        }
        let pair = Ed25519KeyPair::from_seed_unchecked(&pilot::credential(&self.signing_key).ok()?)
            .ok()?;
        if pair.public_key().as_ref() != self.public {
            return None;
        }
        let server = UnixListener::bind(&self.socket).ok()?;
        set_permissions(&self.socket, Permissions::from_mode(0o660)).ok()?;
        server.set_nonblocking(true).ok()?;
        match &self.role {
            Role::Backup { set } => {
                let mut socket = self.accept(&server)?;
                let request = ReceiptRequest {
                    set: read_frame(&mut socket).ok()??,
                    escrow: read_frame(&mut socket).ok()??,
                };
                let signed = read_frame(&mut socket).ok()??;
                let proof = set
                    .receive_signed(request, &signed, &pair, || self.valid())
                    .ok()?;
                socket.write_all(&proof.set).ok()?;
                socket.write_all(&proof.escrow).ok()
            }
            Role::Trust { proposal } => {
                let mut socket = self.accept(&server)?;
                let message = read_frame(&mut socket).ok()??;
                if !self.valid() {
                    return None;
                }
                let signature = proposal.retain(&message, &pair).ok()?;
                if !self.valid() {
                    return None;
                }
                write_frame(&mut socket, &signature).ok()
            }
            Role::Audit { site, mount } => {
                let audit =
                    audit::Retention::open(mount.clone().into(), InstallationId(*site)).ok()?;
                loop {
                    let mut socket = self.accept(&server)?;
                    let event = read_frame(&mut socket).ok()??;
                    let message = audit.receive(event).ok()?;
                    if !self.valid() {
                        return None;
                    }
                    socket.write_all(pair.sign(&message).as_ref()).ok()?;
                }
            }
        }
    }
}

pub(super) fn run() -> Option<()> {
    let args = Args::parse();
    let cfg: Settings = serde_json::from_slice(&pilot::credential(&args.config).ok()?).ok()?;
    match args.command {
        Action::Serve => cfg.serve(),
        Action::Confirmation => {
            let Role::Backup { set } = cfg.role else {
                return None;
            };
            serde_json::to_writer(std::io::stdout().lock(), &set.confirmation().ok()?).ok()
        }
        Action::Receipt => {
            let document = match cfg.role {
                Role::Backup { set } => {
                    let (digest, receipt, import) = set.recovery_receipt().ok()?;
                    serde_json::json!({"digest":digest,"import":import,"release":{
                        "set":receipt.set.as_slice(),"escrow":receipt.escrow.as_slice(),"signatures":[],
                    }})
                }
                Role::Trust { proposal } => {
                    let (staged, target, signature) = proposal.receipt(cfg.public).ok()?;
                    serde_json::json!({"staged":staged,"target":target,"receipt":signature.as_slice()})
                }
                Role::Audit { .. } => return None,
            };
            serde_json::to_writer(std::io::stdout().lock(), &document).ok()
        }
    }
}
