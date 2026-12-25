mod console;
mod decision;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use clap::Parser;
use rsim_inventory::{
    authority::{read_frame, write_frame},
    installation::channel,
    pilot,
    recovery::{
        Anchor, Anchors, CHECKPOINT, Outcome, Retained, Step, Witnesses, import::handoff::Target,
    },
    runtime::MountConfig,
};
use rsim_store::codec::sha256;
use serde::Deserialize;
use std::{
    fs::{Permissions, set_permissions},
    io::Write,
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[derive(Parser)]
enum Command {
    Serve {
        #[arg(long)]
        config: PathBuf,
    },
    Inspect(console::Console),
    Approve {
        #[command(flatten)]
        console: console::Console,
        #[arg(long)]
        challenge: String,
        #[arg(long)]
        reply: Option<PathBuf>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    operator_config: [u8; 32],
    target: Target,
    witnesses: Witnesses,
    isolation: [u8; 16],
    plan: [u8; 32],
    requests: u64,
    retention: MountConfig,
    signing_key: PathBuf,
    operator_socket: PathBuf,
    operator_uid: u32,
    console_socket: PathBuf,
    reviewer_uid: u32,
}

impl Settings {
    fn now(&self) -> Option<u64> {
        let t = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        (t > 0 && t < self.target.expires_at).then_some(t)
    }
}

struct Station {
    cfg: Settings,
    key: Ed25519KeyPair,
    history: Anchors,
    console: UnixListener,
    phase: u8,
    binding: [u8; 32],
}

fn listen(path: &Path) -> Option<UnixListener> {
    if !path.is_absolute() {
        return None;
    }
    let socket = UnixListener::bind(path).ok()?;
    set_permissions(path, Permissions::from_mode(0o660)).ok()?;
    socket.set_nonblocking(true).ok()?;
    Some(socket)
}

fn peer(socket: UnixStream, uid: u32) -> Option<UnixStream> {
    if rustix::net::sockopt::socket_peercred(&socket)
        .ok()?
        .uid
        .as_raw()
        != uid
    {
        return None;
    }
    socket.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .ok()?;
    Some(socket)
}

impl Station {
    fn open(cfg: Settings) -> Option<Self> {
        let now = cfg.now()?;
        cfg.target.check().ok()?;
        let own = rustix::process::geteuid().as_raw();
        let peers = [own, cfg.operator_uid, cfg.reviewer_uid];
        if peers
            .iter()
            .enumerate()
            .any(|(i, id)| [0, 65524, 65525].contains(id) || peers[..i].contains(id))
            || cfg.operator_config == [0; 32]
            || cfg.isolation == [0; 16]
            || cfg.plan == [0; 32]
            || !matches!(cfg.requests, 2 | 3 | 5 | 6)
            || cfg.operator_socket == cfg.console_socket
            || [cfg.witnesses.operator, cfg.witnesses.verifier].contains(&cfg.target.owner)
        {
            return None;
        }
        let key =
            Ed25519KeyPair::from_seed_unchecked(&pilot::credential(&cfg.signing_key).ok()?).ok()?;
        if key.public_key().as_ref() != cfg.witnesses.operator {
            return None;
        }
        let records = Retained::open(cfg.retention.clone().into(), cfg.operator_config).ok()?;
        let history = Anchors::open(
            records,
            cfg.target.operation,
            cfg.witnesses,
            cfg.target.drill,
            now,
        )
        .ok()?;
        let console = listen(&cfg.console_socket)?;
        Some(Self {
            cfg,
            key,
            history,
            console,
            phase: 0,
            binding: [0; 32],
        })
    }

    fn sign(&self, domain: &[u8], data: &[u8]) -> Vec<u8> {
        self.key.sign(&[domain, data].concat()).as_ref().to_vec()
    }

    fn handle(&mut self, mut socket: UnixStream) -> Option<()> {
        let request = read_frame(&mut socket).ok()??;
        let action = *request.get(48)?;
        if request[..32] != self.cfg.operator_config || request[32..48] != self.cfg.target.operation
        {
            return None;
        }
        let data = &request[49..];
        let now = self.cfg.now()?;
        let reply = match action {
            0 if data.len() == 32 && data != [0; 32] => {
                let mut bytes = self.history.latest()?.bytes();
                let sig = self.sign(CHECKPOINT, &[request.as_slice(), &bytes].concat());
                bytes.extend(sig);
                Zeroizing::new(bytes)
            }
            11 => {
                let sig = self.sign(CHECKPOINT, &request);
                self.history.confirm(&request, &sig, now).ok()?;
                Zeroizing::new(sig)
            }
            _ => self.decide(self.history.latest()?, &request)?,
        };
        self.cfg.now()?;
        socket.write_all(&(reply.len() as u32).to_be_bytes()).ok()?;
        socket.write_all(&reply).ok()
    }

    fn serve(mut self) -> Option<()> {
        let server = listen(&self.cfg.operator_socket)?;
        while self.cfg.now().is_some() {
            match server.accept() {
                Ok((socket, _)) => {
                    let socket = peer(socket, self.cfg.operator_uid)?;
                    self.handle(socket)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                _ => return None,
            }
        }
        Some(())
    }
}

pub(super) fn run() -> Option<()> {
    match Command::parse() {
        Command::Serve { config } => {
            let cfg = serde_json::from_slice(&pilot::credential(&config).ok()?).ok()?;
            Station::open(cfg)?.serve()
        }
        Command::Inspect(console) => console.inspect(),
        Command::Approve {
            console,
            challenge,
            reply,
        } => console.approve(challenge, reply),
    }
}
