//! Verify the signed role, endpoint, process image and live host decision.
use crate::{Db, security::Fault};
use aws_lc_rs::{
    digest::{Context, SHA256},
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, UnparsedPublicKey},
};
use clap::{Parser, ValueEnum};
use rsim_store::codec::sha256;
use serde::Deserialize;
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::{fs::MetadataExt, io::AsRawFd, net::UnixStream, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PROFILE: &str = "/etc/rsim/profile.json";
const PROOF: &str = "/run/rsim/proof/admission.sock";
const WINDOW: Duration = Duration::from_secs(2);

#[derive(Parser)]
struct Args {
    #[arg(value_enum)]
    command: Action,
    #[arg(long)]
    role: String,
    #[arg(long)]
    profile: PathBuf,
}

#[repr(u8)]
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Action {
    Preflight = 1,
    Run,
    Ready,
    #[value(skip)]
    Attach,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub version: u32,
    pub role: String,
    pub zone: String,
    pub installation: String,
    pub writer_epoch: u64,
    pub uid: u32,
    pub boot_id: String,
    pub from: u64,
    pub until: u64,
    pub deployment: [u8; 32],
    pub supervisor: [u8; 32],
    pub executable: [u8; 32],
    pub database: Option<String>,
    #[serde(default)]
    pub settings: serde_json::Value,
}

fn clock() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

/// A peer outside the caller's PID namespace can have a kernel-reported
/// PID of zero. Its credential still provides an authenticated UID.
pub fn peer_uid(stream: &UnixStream) -> std::io::Result<u32> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    Ok(getsockopt(stream, PeerCredentials)?.uid())
}

pub fn boottime() -> Option<Duration> {
    let t = rustix::time::clock_gettime_dynamic(rustix::time::DynamicClockId::Boottime).ok()?;
    Some(Duration::new(
        t.tv_sec.try_into().ok()?,
        t.tv_nsec.try_into().ok()?,
    ))
}

fn read(path: &str, limit: u64) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (!bytes.is_empty() && bytes.len() as u64 <= limit).then_some(bytes)
}

pub fn verified(key: &[u8; 32], domain: &[u8], msg: &[u8], signature: &[u8]) -> Option<()> {
    if *key == [0; 32] {
        return None;
    }
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&[domain, msg].concat(), signature)
        .ok()
}

impl Profile {
    fn check(&self, role: &str) -> Option<()> {
        let time = clock()?;
        if self.version != 1
            || self.role != role
            || self.writer_epoch == 0
            || self.uid == 0
            || self.uid != rustix::process::geteuid().as_raw()
            || self.deployment == [0; 32]
            || self.installation.is_empty()
            || self.from == 0
            || !(self.from..self.until).contains(&time)
            || self.boot_id
                != std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                    .ok()?
                    .trim()
        {
            return None;
        }
        let policy = rsim_contract::registry::policy::workloads::workload(&self.zone, role)?;
        for (name, expected) in [
            ("RSIM_INSTALLATION", self.installation.as_str()),
            ("RSIM_ZONE", self.zone.as_str()),
            ("RSIM_WRITER_EPOCH", &self.writer_epoch.to_string()),
        ] {
            if std::env::var_os(name).is_some_and(|v| v != expected) {
                return None;
            }
        }
        if role == "postgres" {
            return postgres::check(self);
        }
        let Some(login) = policy.login else {
            return self.database.is_none().then_some(());
        };
        let endpoint = self.database.as_deref()?;
        let config = endpoint.parse::<tokio_postgres::Config>().ok()?;
        if config.get_user()? != format!("rsim_{login}")
            || config.get_password().is_some()
            || config.get_ssl_mode() != tokio_postgres::config::SslMode::Require
            || std::env::var("RSIM_INVENTORY_URL").ok()? != endpoint
        {
            return None;
        }
        Some(())
    }

    fn program(&self) -> Option<(File, Command)> {
        let path = match self.role.as_str() {
            "migrator" => "/usr/local/bin/rsim-migrate".to_string(),
            "postgres" => "/usr/lib/postgresql/17/bin/postgres".to_string(),
            role => format!("/usr/local/libexec/rsim/{role}"),
        };
        let mut file = File::open(&path).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file()
            || meta.uid() != 0
            || meta.mode() & 0o6022 != 0
            || meta.mode() & 0o111 == 0
        {
            return None;
        }
        let mut hash = Context::new(&SHA256);
        let mut buf = [0; 65536];
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
        }
        if hash.finish().as_ref() != self.executable {
            return None;
        }
        // Execute the same open inode that was hashed, without a shell.
        let mut command = Command::new(format!("/proc/self/fd/{}", file.as_raw_fd()));
        // PostgreSQL locates its support files from argv[0]. The verified
        // descriptor closes on exec, so its procfs name is no longer usable.
        command.arg0(&path).env_clear().current_dir("/");
        command
            .env("RSIM_INSTALLATION", &self.installation)
            .env("RSIM_WRITER_EPOCH", self.writer_epoch.to_string())
            .env("RSIM_ZONE", &self.zone);
        if let Some(db) = &self.database {
            command
                .env("RSIM_INVENTORY_URL", db)
                .env("RSIM_INVENTORY_PASSWORD_FILE", "/run/rsim/db/password")
                .env("RSIM_INVENTORY_CA_FILE", "/run/rsim/db/ca.pem");
        }
        if crate::db::transport::client_auth().ok()? {
            if self.database.is_none() {
                return None;
            }
            command.env(crate::db::transport::CLIENT_AUTH, "required");
        }
        match self.role.as_str() {
            "postgres" => {
                command.args([
                    "-D",
                    "/var/lib/postgresql/data",
                    "-c",
                    if std::env::var_os("RSIM_DATABASE_CLAIM").is_some() {
                        "config_file=/etc/rsim-postgres/postgresql.conf"
                    } else {
                        "config_file=/etc/rsim/postgresql.conf"
                    },
                ]);
            }
            "migrator" => (),
            _ => {
                command.args(["--profile", PROFILE]);
            }
        }
        Some((file, command))
    }

    fn authorize(&self, action: Action, digest: [u8; 32]) -> Option<()> {
        let start = boottime()?;
        let mut nonce = [0; 32];
        SystemRandom::new().fill(&mut nonce).ok()?;
        let challenge = [&[1, action as u8][..], &digest, &nonce].concat();
        let mut socket = UnixStream::connect(PROOF).ok()?;
        socket.set_write_timeout(Some(WINDOW)).ok()?;
        socket.set_read_timeout(Some(WINDOW)).ok()?;
        socket.write_all(&challenge).ok()?;
        let mut signature = [0; 64];
        socket.read_exact(&mut signature).ok()?;
        verified(
            &self.supervisor,
            b"rsim.pilot.admit.v1\0",
            &challenge,
            &signature,
        )?;
        (boottime()?.checked_sub(start)? < WINDOW && clock()? < self.until).then_some(())
    }
}

pub fn signing_root() -> Option<[u8; 32]> {
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};

    // The operator installs this public key independently of the signed profile.
    // Refuse redirects, writable anchors and special files before reading.
    let mut file = File::from(
        openat2(
            CWD,
            "/usr/local/share/rsim/pilot.pub",
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .ok()?,
    );
    let meta = file.metadata().ok()?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.mode() & 0o6022 != 0
        || meta.nlink() != 1
        || meta.len() != 32
    {
        return None;
    }
    let mut key = [0; 32];
    file.read_exact(&mut key).ok()?;
    (key != [0; 32]).then_some(key)
}

fn signed(role: &str) -> Option<(Profile, [u8; 32])> {
    let root = signing_root()?;
    let bytes = read(PROFILE, 65536)?;
    let signature = read("/run/rsim/proof/profile.sig", 64)?;
    verified(&root, b"rsim.pilot.profile.v1\0", &bytes, &signature)?;
    let profile: Profile = serde_json::from_slice(&bytes).ok()?;
    if root == profile.supervisor {
        return None;
    }
    profile.check(role)?;
    Some((profile, sha256(&bytes)))
}

/// Executed roles recheck the signed input against their own binary and
/// obtain a second live decision before using any role-specific settings.
pub fn load(role: &str) -> Result<Profile, Fault> {
    let (profile, digest) = signed(role).ok_or(Fault::Authority)?;
    let own = File::open("/proc/self/exe")
        .and_then(|f| f.metadata())
        .map_err(|_| Fault::Authority)?;
    let (program, _) = profile.program().ok_or(Fault::Integrity)?;
    let meta = program.metadata().map_err(|_| Fault::Authority)?;
    if (own.dev(), own.ino()) != (meta.dev(), meta.ino()) {
        return Err(Fault::Forbidden);
    }
    profile
        .authorize(Action::Attach, digest)
        .ok_or(Fault::Authority)?;
    Ok(profile)
}

pub fn database(profile: &Profile) -> Result<Db, Fault> {
    let endpoint = profile.database.as_deref().ok_or(Fault::Forbidden)?;
    if std::env::var("RSIM_INVENTORY_PASSWORD_FILE").as_deref() != Ok("/run/rsim/db/password") {
        return Err(Fault::Forbidden);
    }
    let ca = std::fs::read_to_string("/run/rsim/db/ca.pem").map_err(|_| Fault::Authority)?;
    Db::new(endpoint, Some(&ca)).map_err(|_| Fault::Authority)
}

// A bind mount ID and the final cgroup exist only after the runtime has
// created the workload. During the optional provisioning interval the
// launcher has no grant. It never reads a key or starts the role.
fn await_admission() -> Option<()> {
    let Some(value) = std::env::var_os("RSIM_ADMISSION_WAIT_SECONDS") else {
        return Some(());
    };
    let seconds = value.to_str()?.parse::<u64>().ok()?;
    if !(1..=120).contains(&seconds) {
        return None;
    }
    let start = boottime()?;
    loop {
        if boottime()?.checked_sub(start)? >= Duration::from_secs(seconds) {
            return None;
        }
        if Path::new(PROOF).try_exists().ok()?
            && Path::new("/run/rsim/proof/profile.sig").try_exists().ok()?
        {
            return Some(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn launch() -> Option<()> {
    let args = Args::try_parse().ok()?;
    if args.profile != Path::new(PROFILE) {
        return None;
    }
    if args.command == Action::Attach {
        return None;
    }
    if matches!(args.command, Action::Run | Action::Preflight) {
        await_admission()?;
    }
    let (profile, digest) = signed(&args.role)?;
    if args.command == Action::Ready {
        return profile.authorize(args.command, digest);
    }
    let (_file, mut command) = profile.program()?;
    profile.authorize(args.command, digest)?;
    if args.command == Action::Run {
        let _ = command.exec();
        return None;
    }
    Some(())
}

/// A conversion authorization has no live lease and cannot be renewed in place.
/// Re-check the immutable signed profile and the supervisor during a long scan.
pub(crate) struct ConversionPermit {
    digest: [u8; 32],
    expires: Duration,
    until: u64,
    checked: std::sync::Mutex<Duration>,
}

pub(crate) fn conversion_permit(profile: &Profile) -> Result<ConversionPermit, Fault> {
    let (fresh, digest) = signed("converter").ok_or(Fault::Authority)?;
    let now = boottime().ok_or(Fault::Authority)?;
    if fresh.zone != "conversion"
        || fresh.zone != profile.zone
        || fresh.settings != profile.settings
        || fresh.deployment != profile.deployment
        || fresh.until != profile.until
        || fresh.supervisor != profile.supervisor
        || fresh.executable != profile.executable
        || fresh.database != profile.database
        || fresh.writer_epoch != profile.writer_epoch
    {
        return Err(Fault::Forbidden);
    }
    let remaining = fresh
        .until
        .checked_sub(clock().ok_or(Fault::Authority)?)
        .ok_or(Fault::Authority)?;
    let expires = now
        .checked_add(Duration::from_secs(remaining))
        .ok_or(Fault::Authority)?;
    Ok(ConversionPermit {
        digest,
        expires,
        until: fresh.until,
        checked: std::sync::Mutex::new(now),
    })
}

impl ConversionPermit {
    pub(crate) fn check(&self) -> Result<(), Fault> {
        let now = boottime().ok_or(Fault::Authority)?;
        let mut last = self.checked.lock().map_err(|_| Fault::Authority)?;
        if now >= self.expires || now < *last || clock().ok_or(Fault::Authority)? >= self.until {
            return Err(Fault::Authority);
        }
        if now - *last >= Duration::from_secs(1) {
            let (fresh, digest) = signed("converter").ok_or(Fault::Authority)?;
            if self.digest != digest {
                return Err(Fault::Forbidden);
            }
            fresh
                .authorize(Action::Attach, digest)
                .ok_or(Fault::Authority)?;
            *last = now;
        }
        Ok(())
    }
}

mod postgres;
mod watchdog;
pub use watchdog::HostWatchdog;

pub fn role(name: &str) -> Result<Profile, Fault> {
    if std::env::args_os()
        .skip(1)
        .ne([std::ffi::OsString::from("--profile"), PROFILE.into()])
    {
        return Err(Fault::Forbidden);
    }
    load(name)
}

pub fn credential(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, Fault> {
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
    let file = File::from(
        openat2(
            CWD,
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map_err(|_| Fault::Forbidden)?,
    );
    let meta = file.metadata().map_err(|_| Fault::Forbidden)?;
    if !path.is_absolute()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || !meta.is_file()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o400
        || !(1..=65536).contains(&meta.len())
    {
        return Err(Fault::Forbidden);
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(65537));
    file.take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| Fault::Integrity)?;
    if bytes.len() as u64 != meta.len() {
        return Err(Fault::Integrity);
    }
    Ok(bytes)
}
