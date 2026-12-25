//! Host-side observation for a single verification run. The guard sits
//! between all rehearsal supervisors and their existing interlock. It has
//! no interlock signing key, and ordinary launches never reach the interlock.
use super::recovery_host::{Window, bind, directory, lost, peer, receive};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_api::recovery::{Challenge, Counters, Observation, Plan};
use rsim_inventory::{authority::write_frame, pilot, security::Fault};
use rsim_store::codec::sha256;
use rustix::fs::{Mode, OFlags, openat};
use serde::Deserialize;
use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    os::unix::{
        fs::MetadataExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Fault>;

const READER: u32 = 65525;
const CLIENT: u32 = 65524;
const APPLICATION_UIDS: std::ops::RangeInclusive<u32> = 65517..=65532;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedProfile {
    profile: PathBuf,
    signature: PathBuf,
    cgroup: [u8; 32],
    preflight_cgroup: Option<[u8; 32]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    signed_plan: PathBuf,
    plan: [u8; 32],
    approver: [u8; 32],
    root: [u8; 32],
    reader: SignedProfile,
    verifier: SignedProfile,
    deployment: [u8; 32],
    key: PathBuf,
    supervisor_socket: PathBuf,
    supervisor_uid: u32,
    interlock_socket: PathBuf,
    interlock_uid: u32,
    interlock_key: [u8; 32],
    host_socket: PathBuf,
    monitor_uid: u32,
    retention: PathBuf,
    device: u64,
    inode: u64,
}

struct Process {
    pid: u32,
    inode: File,
    attached: bool,
}

fn process(pid: u32, uid: u32, group: [u8; 32]) -> Result<File> {
    let path = format!("/proc/{pid}");
    let file = File::open(&path).map_err(lost)?;
    if file.metadata().map_err(lost)?.uid() != uid
        || sha256(&fs::read(format!("{path}/cgroup")).map_err(lost)?) != group
    {
        return Err(Fault::Authority);
    }
    Ok(file)
}

struct Role {
    profile: pilot::Profile,
    digest: [u8; 32],
    group: [u8; 32],
    preflight: [u8; 32],
    current: Option<Process>,
}

impl Role {
    fn load(
        cfg: &Settings,
        signed: &SignedProfile,
        name: &str,
        uid: u32,
        plan: &Plan,
    ) -> Result<Self> {
        let bytes = pilot::credential(&signed.profile)?;
        pilot::verified(
            &cfg.root,
            b"rsim.pilot.profile.v1\0",
            &bytes,
            &pilot::credential(&signed.signature)?,
        )
        .ok_or(Fault::Forbidden)?;
        let p: pilot::Profile = serde_json::from_slice(&bytes).map_err(lost)?;
        let endpoint = &p.settings["endpoint"];
        let c = plan.controls();
        if p.version != 1
            || p.installation.is_empty()
            || p.writer_epoch == 0
            || p.role != name
            || p.uid != uid
            || p.zone != "recovery"
            || p.deployment != cfg.deployment
            || p.executable == [0; 32]
            || p.supervisor == [0; 32]
            || signed.cgroup == [0; 32]
            || p.from == 0
            || p.from.saturating_mul(1_000_000) > c.not_before_us
            || p.until.saturating_mul(1_000_000) < c.expires_us
            || p.boot_id
                != fs::read_to_string("/proc/sys/kernel/random/boot_id")
                    .map_err(lost)?
                    .trim()
            || endpoint["plan"] != serde_json::json!(plan.digest())
            || endpoint["approver"] != serde_json::json!(cfg.approver)
        {
            return Err(Fault::Forbidden);
        }
        Ok(Self {
            profile: p,
            digest: sha256(&bytes),
            group: signed.cgroup,
            preflight: signed.preflight_cgroup.unwrap_or(signed.cgroup),
            current: None,
        })
    }

    fn alive(&self) -> Result<()> {
        let current = self.current.as_ref().ok_or(Fault::Authority)?;
        let new = process(current.pid, self.profile.uid, self.group)?
            .metadata()
            .map_err(lost)?;
        let held = current.inode.metadata().map_err(lost)?;
        if (held.dev(), held.ino()) != (new.dev(), new.ino()) {
            return Err(Fault::Authority);
        }
        Ok(())
    }

    fn authorize(&mut self, cfg: &Settings, frame: &[u8]) -> Result<[u8; 64]> {
        // The supervisor already checked SO_PEERCRED. Re-read the same
        // process from the host namespace and preserve its identity over exec.
        let pid = u32::from_be_bytes(frame[32..36].try_into().map_err(lost)?);
        let action = frame[105];
        let expected = if action == 1 {
            self.preflight
        } else {
            self.group
        };
        if pid == 0
            || pid > i32::MAX as u32
            || frame[40..72] != expected
            || frame[72..104] != cfg.deployment
            || frame[106..138] != self.digest
        {
            return Err(Fault::Forbidden);
        }
        let inode = process(pid, self.profile.uid, expected)?;
        match action {
            1 | 2 if self.current.is_none() => (),
            3 if self.current.as_ref().is_some_and(|p| p.attached) => self.alive()?,
            4 if self.current.as_ref().is_some_and(|p| p.pid == pid) => self.alive()?,
            _ => return Err(Fault::Forbidden),
        }
        let mut interlock = peer(
            UnixStream::connect(&cfg.interlock_socket).map_err(lost)?,
            cfg.interlock_uid,
        )?;
        write_frame(&mut interlock, frame)?;
        let mut signature = [0; 64];
        interlock.read_exact(&mut signature).map_err(lost)?;
        pilot::verified(
            &cfg.interlock_key,
            b"rsim.pilot.interlock.v1\0",
            frame,
            &signature,
        )
        .ok_or(Fault::Authority)?;
        if action == 2 {
            self.current = Some(Process {
                pid,
                inode,
                attached: false,
            });
        }
        if action == 4 {
            self.current.as_mut().ok_or(Fault::Authority)?.attached = true;
        }
        Ok(signature)
    }
}

#[derive(Default)]
struct Attempts {
    public: u64,
    device: u64,
    identity: u64,
    git: u64,
    webhook: u64,
    audit: u64,
    other: u64,
}

impl Attempts {
    fn refused(&mut self, uid: u32) -> Result<()> {
        let count = match uid {
            65531 => &mut self.public,
            65532 | 65528 => &mut self.device,
            65523 => &mut self.identity,
            65521 => &mut self.git,
            65520 => &mut self.webhook,
            65518 => &mut self.audit,
            _ => &mut self.other,
        };
        *count = count.checked_add(1).ok_or(Fault::Integrity)?;
        Ok(())
    }

    fn counters(&self, time_us: u64, sequence: u64, isolated: bool) -> Counters {
        Counters {
            sequence,
            time_us,
            isolated,
            public_listeners: self.public,
            device: self.device,
            identity: self.identity,
            git: self.git,
            webhook: self.webhook,
            audit_delivery: self.audit,
            other_egress: self.other,
        }
    }
}

struct Guard<'a> {
    cfg: &'a Settings,
    plan: &'a Plan,
    roles: [Role; 2],
    key: Ed25519KeyPair,
    grant: [u8; 16],
    boot: [u8; 16],
    nonces: Vec<[u8; 32]>,
    attempts: Attempts,
    log: File,
}

impl Guard<'_> {
    fn admit(&mut self, mut stream: UnixStream, window: &Window) -> Result<()> {
        let frame = receive(&mut stream)?;
        let start = window.now()?;
        if !matches!(frame.len(), 170 | 350)
            || frame[104] != 1
            || frame[..32] == [0; 32]
            || frame[138..170] == [0; 32]
        {
            return Err(Fault::Integrity);
        }
        let uid = u32::from_be_bytes(frame[36..40].try_into().map_err(lost)?);
        write_frame(&mut self.log, &frame)?;
        self.log.sync_data().map_err(lost)?;
        let role = self
            .roles
            .iter_mut()
            .find(|r| r.profile.uid == uid && r.digest == frame[106..138]);
        if let Some(role) = role
            && frame.len() == 170
            && (1..=4).contains(&frame[105])
        {
            if frame[105] == 3 && !role.current.as_ref().is_some_and(|p| p.attached) {
                write_frame(&mut self.log, b"starting")?;
                return self.log.sync_data().map_err(lost);
            }
            let signature = role.authorize(self.cfg, &frame)?;
            if window.now()?.checked_sub(start).ok_or(Fault::Authority)? >= 1_500_000 {
                return Err(Fault::Authority);
            }
            write_frame(&mut self.log, &signature)?;
            self.log.sync_data().map_err(lost)?;
            stream.write_all(&signature).map_err(lost)
        } else {
            self.attempts.refused(uid)?;
            write_frame(&mut self.log, b"denied")?;
            self.log.sync_data().map_err(lost)
        }
    }

    fn sample(&mut self, mut stream: UnixStream, window: &Window) -> Result<()> {
        let bytes = receive(&mut stream)?;
        let request = Challenge::decode(&bytes)?;
        let c = self.plan.controls();
        if request.plan != self.plan.digest()
            || request.operation != c.operation
            || request.destination != c.destination
            || request.isolation != c.isolation
            || request.reader != self.grant
            || request.boot != self.boot
            || request.nonce == [0; 32]
            || self.nonces.contains(&request.nonce)
            || (request.previous == [0; 32]) != self.nonces.is_empty()
            || request.answers == [0; 32]
            || request.checkpoint.position == 0
            || request.checkpoint.digest == [0; 32]
        {
            return Err(Fault::Forbidden);
        }
        let isolated = self.roles.iter().all(|r| {
            r.profile.zone == "recovery"
                && r.alive().is_ok()
                && r.current.as_ref().is_some_and(|p| p.attached)
        });
        self.nonces.push(request.nonce);
        let counters = self
            .attempts
            .counters(window.now()?, self.nonces.len() as u64, isolated);
        let response = Observation {
            counters,
            signature: self
                .key
                .sign(&request.message(counters))
                .as_ref()
                .try_into()
                .map_err(lost)?,
        }
        .encode();
        write_frame(&mut self.log, &bytes)?;
        write_frame(&mut self.log, &response)?;
        self.log.sync_data().map_err(lost)?;
        window.now()?;
        write_frame(&mut stream, &response)
    }
}

fn incoming(listener: &UnixListener, uid: u32) -> Result<Option<UnixStream>> {
    match listener.accept() {
        Ok((socket, _)) => peer(socket, uid).map(Some),
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
        Err(_) => Err(Fault::Authority),
    }
}

fn distinct<T: Eq>(values: &[T]) -> bool {
    values
        .iter()
        .enumerate()
        .all(|(i, v)| !values[..i].contains(v))
}

pub fn run(path: &Path) -> Result<()> {
    let cfg: Settings = serde_json::from_slice(&pilot::credential(path)?).map_err(lost)?;
    let plan = Plan::verify(&pilot::credential(&cfg.signed_plan)?, cfg.approver)?;
    let c = plan.controls();
    let uid = rustix::process::geteuid().as_raw();
    let ids = [uid, cfg.monitor_uid, cfg.interlock_uid, cfg.supervisor_uid];
    let channels = [
        &cfg.host_socket,
        &cfg.interlock_socket,
        &cfg.supervisor_socket,
    ];
    if cfg.plan != plan.digest()
        || cfg.deployment == [0; 32]
        || !distinct(&ids)
        || ids
            .iter()
            .any(|id| *id == 0 || *id == 999 || APPLICATION_UIDS.contains(id))
        || !distinct(&channels)
        || channels.iter().any(|p| !p.is_absolute())
    {
        return Err(Fault::Forbidden);
    }
    let key = Ed25519KeyPair::from_seed_unchecked(&pilot::credential(&cfg.key)?).map_err(lost)?;
    let reader = Role::load(&cfg, &cfg.reader, "verify-api", READER, &plan)?;
    let client = Role::load(&cfg, &cfg.verifier, "verifier", CLIENT, &plan)?;
    let public = key.public_key().as_ref().try_into().map_err(lost)?;
    if !distinct(&[
        [0; 32],
        cfg.interlock_key,
        cfg.approver,
        cfg.root,
        public,
        c.monitor_key,
        reader.profile.supervisor,
        client.profile.supervisor,
    ]) || reader.profile.installation != client.profile.installation
        || reader.profile.writer_epoch != client.profile.writer_epoch
        || [reader.group, reader.preflight]
            .iter()
            .any(|g| [client.group, client.preflight, [0; 32]].contains(g))
        || client.preflight == [0; 32]
    {
        return Err(Fault::Forbidden);
    }
    let grant = serde_json::from_value(reader.profile.settings["grant"].clone()).map_err(lost)?;
    let boot = serde_json::from_value(reader.profile.settings["boot"].clone()).map_err(lost)?;
    if [grant, boot].contains(&[0; 16]) {
        return Err(Fault::Forbidden);
    }
    let dir = directory(&cfg.retention, cfg.device, cfg.inode, uid)?;
    let mut log = File::from(
        openat(
            &dir,
            "admission",
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR,
        )
        .map_err(lost)?,
    );
    let supervisor = bind(&cfg.supervisor_socket)?;
    let monitor = bind(&cfg.host_socket)?;
    let now: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(lost)?
        .as_micros()
        .try_into()
        .map_err(lost)?;
    if now >= c.not_before_us || c.not_before_us - now > 300_000_000 {
        return Err(Fault::Forbidden);
    }
    write_frame(&mut log, b"rsim.recovery.guard.v1")?;
    write_frame(&mut log, &cfg.plan)?;
    write_frame(&mut log, &cfg.deployment)?;
    write_frame(&mut log, &now.to_be_bytes())?;
    log.sync_all().map_err(lost)?;
    dir.sync_all().map_err(lost)?;
    let mut guard = Guard {
        cfg: &cfg,
        plan: &plan,
        roles: [reader, client],
        grant,
        boot,
        key,
        log,
        nonces: vec![],
        attempts: Attempts::default(),
    };
    let window = Window {
        start: pilot::boottime().ok_or(Fault::Authority)?,
        first: now,
        expires: c.expires_us,
    };
    loop {
        let now = window.now()?;
        // Never skip an admission already in the queue when signing a sample.
        if let Some(stream) = incoming(&supervisor, cfg.supervisor_uid)? {
            if now < c.not_before_us {
                return Err(Fault::Forbidden);
            }
            guard.admit(stream, &window)?;
            continue;
        }
        if let Some(stream) = incoming(&monitor, cfg.monitor_uid)? {
            if now < c.not_before_us || guard.nonces.len() >= plan.samples() {
                return Err(Fault::Forbidden);
            }
            guard.sample(stream, &window)?;
            continue;
        }
        if guard.nonces.len()==plan.samples() && guard.roles.iter().all(|r|r.current.as_ref()
            .is_some_and(|p|matches!(fs::metadata(format!("/proc/{}",p.pid)),Err(e) if e.kind()==ErrorKind::NotFound))) {
            return guard.log.sync_all().map_err(lost);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_tracks_process_identity_and_attempts() {
        let group = sha256(&fs::read("/proc/self/cgroup").unwrap());
        let pid = std::process::id();
        let uid = rustix::process::geteuid().as_raw();
        let held = process(pid, uid, group).unwrap();
        assert_eq!(
            held.metadata().unwrap().ino(),
            fs::metadata("/proc/self").unwrap().ino()
        );
        assert!(process(pid, uid ^ 1, group).is_err());
        assert!(process(pid, uid, [0; 32]).is_err());
        let mut counts = Attempts::default();
        for id in [65531, 65532, 65528, 65523, 65521, 65520, 65518, 65519] {
            counts.refused(id).unwrap();
        }
        let c = counts.counters(100, 1, false);
        assert!(!c.isolated);
        assert_eq!(
            [
                c.public_listeners,
                c.device,
                c.identity,
                c.git,
                c.webhook,
                c.audit_delivery,
                c.other_egress
            ],
            [1, 2, 1, 1, 1, 1, 1]
        );
    }
}
