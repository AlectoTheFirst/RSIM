//! Linux pilot admission. A mounted profile alone cannot start a service.
//! The independent host supervisor signs a fresh decision for every invocation.
#[cfg(target_os = "linux")]
mod linux {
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
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Profile {
        version: u32,
        role: String,
        zone: String,
        installation: String,
        writer_epoch: u64,
        uid: u32,
        boot_id: String,
        from: u64,
        until: u64,
        deployment: [u8; 32],
        supervisor: [u8; 32],
        executable: [u8; 32],
        database: Option<String>,
    }

    fn clock() -> Option<u64> {
        Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
    }

    fn boottime() -> Option<Duration> {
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

    fn verified(key: &[u8; 32], domain: &[u8], msg: &[u8], signature: &[u8]) -> Option<()> {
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
            match (self.zone.as_str(), role) {
                ("live" | "recovery" | "conversion", "postgres" | "migrator")
                | (
                    "live",
                    "api" | "collector" | "audit" | "backup" | "rotation" | "prune" | "grant-admin"
                    | "demo-seed" | "git" | "webhook",
                )
                | ("recovery", "key-release" | "restore" | "verify-api" | "verifier")
                | ("conversion", "converter") => (),
                _ => return None,
            }
            for (name, expected) in [
                ("RSIM_INSTALLATION", self.installation.as_str()),
                ("RSIM_ZONE", self.zone.as_str()),
                ("RSIM_WRITER_EPOCH", &self.writer_epoch.to_string()),
            ] {
                if std::env::var_os(name).is_some_and(|v| v != expected) {
                    return None;
                }
            }
            let login = match role {
                "postgres" | "key-release" | "verifier" => {
                    return self.database.is_none().then_some(());
                }
                "demo-seed" => "collector",
                "verify-api" => "api",
                "grant-admin" => "grant_admin",
                name => name,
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
            let mut file = File::open(path).ok()?;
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
            command.env_clear().current_dir("/");
            if let Some(db) = &self.database {
                command
                    .env("RSIM_INVENTORY_URL", db)
                    .env("RSIM_INVENTORY_PASSWORD_FILE", "/run/rsim/db/password")
                    .env("RSIM_INVENTORY_CA_FILE", "/run/rsim/db/ca.pem");
            }
            match self.role.as_str() {
                "postgres" => {
                    command.args([
                        "-D",
                        "/var/lib/postgresql/data",
                        "-c",
                        "config_file=/etc/rsim/postgresql.conf",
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

    pub fn launch() -> Option<()> {
        let args = Args::try_parse().ok()?;
        if args.profile != Path::new(PROFILE) {
            return None;
        }
        let root: [u8; 32] = read("/usr/local/share/rsim/pilot.pub", 32)?
            .try_into()
            .ok()?;
        let bytes = read(PROFILE, 65536)?;
        let signature = read("/run/rsim/proof/profile.sig", 64)?;
        verified(&root, b"rsim.pilot.profile.v1\0", &bytes, &signature)?;
        let profile: Profile = serde_json::from_slice(&bytes).ok()?;
        if root == profile.supervisor {
            return None;
        }
        profile.check(&args.role)?;
        let digest = sha256(&bytes);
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
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if linux::launch().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("pilot admission unavailable");
    std::process::ExitCode::FAILURE
}
