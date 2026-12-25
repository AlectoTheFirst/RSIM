//! Retain one recovery transcript outside both verification workloads.
#[cfg(target_os = "linux")]
mod host {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use rsim_api::recovery::{Challenge, Evidence, Observation, Plan, Review};
    use rsim_inventory::{
        authority::{read_frame, write_frame},
        installation::link::Batch,
        pilot,
        recovery::Step,
        security::Fault,
    };
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat, openat2};
    use serde::Deserialize;
    use std::{
        fs::{File, Permissions, set_permissions},
        io::ErrorKind,
        os::unix::{
            fs::{MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
        path::{Path, PathBuf},
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    type Result<T> = std::result::Result<T, Fault>;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        signed_plan: PathBuf,
        plan: [u8; 32],
        approver: [u8; 32],
        reset: [u8; 32],
        key: PathBuf,
        witness: [u8; 32],
        grant: [u8; 16],
        boot: [u8; 16],
        reader_socket: PathBuf,
        verifier_socket: PathBuf,
        review_socket: PathBuf,
        operator_uid: u32,
        counter_socket: PathBuf,
        counter_uid: u32,
        retention: PathBuf,
        device: u64,
        inode: u64,
    }

    fn lost<T>(_: T) -> Fault {
        Fault::Authority
    }

    struct Window {
        start: Duration,
        first: u64,
        expires: u64,
    }
    impl Window {
        fn now(&self) -> Result<u64> {
            let time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(lost)?
                .as_micros()
                .try_into()
                .map_err(lost)?;
            let elapsed = pilot::boottime()
                .and_then(|t| t.checked_sub(self.start))
                .ok_or(Fault::Authority)?;
            if !(self.first..self.expires).contains(&time) || elapsed >= Duration::from_secs(900) {
                return Err(Fault::Forbidden);
            }
            Ok(time)
        }

        fn accept(&self, listener: &UnixListener, uid: u32) -> Result<UnixStream> {
            loop {
                self.now()?;
                match listener.accept() {
                    Ok((socket, _)) => return peer(socket, uid),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => return Err(Fault::Authority),
                }
            }
        }
    }

    fn bind(path: &Path) -> Result<UnixListener> {
        if !path.is_absolute() {
            return Err(Fault::Forbidden);
        }
        let listener = UnixListener::bind(path).map_err(lost)?;
        set_permissions(path, Permissions::from_mode(0o660)).map_err(lost)?;
        listener.set_nonblocking(true).map_err(lost)?;
        Ok(listener)
    }

    fn peer(socket: UnixStream, uid: u32) -> Result<UnixStream> {
        if rustix::net::sockopt::socket_peercred(&socket)
            .map_err(lost)?
            .uid
            .as_raw()
            != uid
        {
            return Err(Fault::Forbidden);
        }
        let timeout = Some(Duration::from_secs(2));
        socket.set_read_timeout(timeout).map_err(lost)?;
        socket.set_write_timeout(timeout).map_err(lost)?;
        Ok(socket)
    }

    fn receive(stream: &mut UnixStream) -> Result<Vec<u8>> {
        read_frame(stream)?.ok_or(Fault::Authority)
    }

    fn directory(cfg: &Settings, uid: u32) -> Result<File> {
        let directory = File::from(
            openat2(
                CWD,
                &cfg.retention,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS,
            )
            .map_err(lost)?,
        );
        let meta = directory.metadata().map_err(lost)?;
        if !cfg.retention.is_absolute()
            || meta.dev() != cfg.device
            || meta.ino() != cfg.inode
            || meta.uid() != uid
            || meta.mode() & 0o7777 != 0o700
        {
            return Err(Fault::Forbidden);
        }
        Ok(directory)
    }

    fn retain(cfg: &Settings, uid: u32) -> Result<File> {
        let directory = directory(cfg, uid)?;
        let mut file = File::from(
            openat(
                &directory,
                "receipt",
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::RUSR,
            )
            .map_err(lost)?,
        );
        write_frame(&mut file, b"rsim.recovery.witness.v2")?;
        write_frame(&mut file, &cfg.plan)?;
        write_frame(&mut file, &cfg.reset)?;
        file.sync_all().map_err(lost)?;
        directory.sync_all().map_err(lost)?;
        Ok(file)
    }

    fn inspect(cfg: &Settings, uid: u32, plan: &Plan) -> Result<()> {
        let directory = directory(cfg, uid)?;
        let mut file = File::from(
            openat(
                &directory,
                "receipt",
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(lost)?,
        );
        let before = file.metadata().map_err(lost)?;
        if !before.is_file()
            || before.uid() != uid
            || before.nlink() != 1
            || before.mode() & 0o7777 != 0o400
            || !(1..=65536).contains(&before.len())
        {
            return Err(Fault::Forbidden);
        }
        let receipt =
            Review::new(plan, cfg.grant, cfg.boot, cfg.reset)?.inspect(&mut file, cfg.witness)?;
        let after = file.metadata().map_err(lost)?;
        if after.len() != before.len()
            || after.ctime() != before.ctime()
            || after.ctime_nsec() != before.ctime_nsec()
            || receipt.time_us as u128
                > SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(lost)?
                    .as_micros()
        {
            return Err(Fault::Integrity);
        }
        serde_json::to_writer(std::io::stdout().lock(), &serde_json::json!({
            "case":"retained_verification","receipt":receipt.digest(),"site":receipt.installation,
            "set":receipt.set,"operation":receipt.operation,"destination":receipt.destination,
            "marker":receipt.marker,"plan":receipt.plan,"history_count":plan.controls().history_count,
            "publication":receipt.publication_digest,"answers":receipt.answers,"monitor":receipt.monitor,
            "retirement":receipt.revocation,"checkpoint":receipt.checkpoint.digest,
            "allowed":receipt.allowed,"denied":receipt.denied,"time_us":receipt.time_us
        })).map_err(lost)
    }

    pub fn run() -> Result<()> {
        let mut args = std::env::args_os().skip(1);
        if args.next().as_deref() != Some(std::ffi::OsStr::new("--config")) {
            return Err(Fault::Forbidden);
        }
        let path = PathBuf::from(args.next().ok_or(Fault::Forbidden)?);
        let cfg: Settings = serde_json::from_slice(&pilot::credential(&path)?).map_err(lost)?;
        let historical = match args.next().as_deref() {
            None => false,
            Some(v) if v == std::ffi::OsStr::new("--inspect") => true,
            _ => return Err(Fault::Forbidden),
        };
        let uid = rustix::process::geteuid().as_raw();
        let ids = [uid, cfg.operator_uid, cfg.counter_uid];
        if args.next().is_some()
            || !cfg.counter_socket.is_absolute()
            || ids
                .iter()
                .enumerate()
                .any(|(i, u)| [0, 65524, 65525].contains(u) || ids[..i].contains(u))
        {
            return Err(Fault::Forbidden);
        }
        let plan = Plan::verify(&pilot::credential(&cfg.signed_plan)?, cfg.approver)?;
        let c = plan.controls();
        if plan.digest() != cfg.plan
            || [[0; 32], cfg.approver, c.monitor_key].contains(&cfg.witness)
        {
            return Err(Fault::Forbidden);
        }
        if historical {
            return inspect(&cfg, uid, &plan);
        }
        let key =
            Ed25519KeyPair::from_seed_unchecked(&pilot::credential(&cfg.key)?).map_err(lost)?;
        if key.public_key().as_ref() != cfg.witness {
            return Err(Fault::Forbidden);
        }
        let window = Window {
            start: pilot::boottime().ok_or(Fault::Authority)?,
            first: c.not_before_us,
            expires: c.expires_us,
        };
        window.now()?;
        let mut review = Review::new(&plan, cfg.grant, cfg.boot, cfg.reset)?;
        let mut log = retain(&cfg, uid)?;
        let operator = bind(&cfg.review_socket)?;
        let verifier = bind(&cfg.verifier_socket)?;
        let reader = bind(&cfg.reader_socket)?;
        while review.remaining() > 0 {
            let mut client = window.accept(&reader, 65525)?;
            let request = receive(&mut client)?;
            let challenge = Challenge::decode(&request)?;
            review.check(&challenge)?;
            let mut counter = peer(
                UnixStream::connect(&cfg.counter_socket).map_err(lost)?,
                cfg.counter_uid,
            )?;
            write_frame(&mut counter, &request)?;
            let response = receive(&mut counter)?;
            let sample = Observation::decode(&response)?;
            if sample.counters.time_us > window.now()? {
                return Err(Fault::Forbidden);
            }
            write_frame(&mut log, &request)?;
            write_frame(&mut log, &response)?;
            log.sync_data().map_err(lost)?;
            review.observe(&challenge, sample)?;
            write_frame(&mut client, &response)?;
        }
        let mut upstream = window.accept(&operator, cfg.operator_uid)?;
        let request = receive(&mut upstream)?;
        if request.len() <= 33 || request[0] != Step::Verify as u8 {
            return Err(Fault::Forbidden);
        }
        let batch = Batch::decode(&request[33..])?;
        let mut downstream = window.accept(&verifier, 65524)?;
        let bytes = receive(&mut downstream)?;
        let receipt = Evidence::decode(&bytes)?;
        let mut proof = review.verify(
            &batch,
            &receipt,
            request[1..33].try_into().map_err(lost)?,
            window.now()?,
        )?;
        let message = proof.message()?;
        write_frame(&mut log, &request)?;
        write_frame(&mut log, &bytes)?;
        log.sync_all().map_err(lost)?;
        window.now()?;
        let digest = receipt.digest();
        let retained = key.sign(&[b"rsim.recovery.retained.v2\0".as_slice(), &digest].concat());
        write_frame(&mut downstream, retained.as_ref())?;
        if receive(&mut downstream)?.as_slice() != digest {
            return Err(Fault::Forbidden);
        }
        window.now()?;
        proof.signature = key.sign(&message).as_ref().try_into().map_err(lost)?;
        let outcome = proof.response()?;
        write_frame(&mut log, retained.as_ref())?;
        write_frame(&mut log, &digest)?;
        write_frame(&mut log, &outcome)?;
        log.sync_all().map_err(lost)?;
        window.now()?;
        write_frame(&mut upstream, &outcome)
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if host::run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("recovery evidence unavailable");
    std::process::ExitCode::FAILURE
}
