//! Independent, single-operation application monitor for an isolated rehearsal.
//! No request body or credential is read from the mock service connections.
#[cfg(target_os = "linux")]
#[path = "recovery_host/guard.rs"]
mod guard;
#[cfg(target_os = "linux")]
mod recovery_host;
#[cfg(target_os = "linux")]
mod host {
    use super::recovery_host::{Window, bind, directory, lost, peer, receive};
    use aws_lc_rs::signature::Ed25519KeyPair;
    use rsim_api::recovery::{Challenge, Observation, Plan, Sampling};
    use rsim_inventory::{authority::write_frame, pilot, security::Fault};
    use rustix::fs::{Mode, OFlags, openat};
    use serde::Deserialize;
    use std::{
        fs::File,
        io::ErrorKind,
        net::{SocketAddr, TcpListener},
        os::unix::net::UnixStream,
        path::PathBuf,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    type Result<T> = std::result::Result<T, Fault>;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Receivers {
        device: SocketAddr,
        identity: SocketAddr,
        git: SocketAddr,
        webhook: SocketAddr,
        audit: SocketAddr,
        other: SocketAddr,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        signed_plan: PathBuf,
        approver: [u8; 32],
        plan: [u8; 32],
        grant: [u8; 16],
        boot: [u8; 16],
        key: PathBuf,
        witness_uid: u32,
        socket: PathBuf,
        host_uid: u32,
        host_key: [u8; 32],
        host_socket: PathBuf,
        receivers: Receivers,
        retention: PathBuf,
        device: u64,
        inode: u64,
    }

    struct Sink {
        listeners: [TcpListener; 6],
        totals: [u64; 6],
    }

    impl Sink {
        fn bind(r: &Receivers) -> Result<Self> {
            let mut listeners = Vec::with_capacity(6);
            for address in [r.device, r.identity, r.git, r.webhook, r.audit, r.other] {
                if address.ip().is_unspecified()
                    || address.ip().is_multicast()
                    || address.port() == 0
                {
                    return Err(Fault::Forbidden);
                }
                let listener = TcpListener::bind(address).map_err(lost)?;
                listener.set_nonblocking(true).map_err(lost)?;
                listeners.push(listener);
            }
            Ok(Self {
                listeners: listeners.try_into().map_err(lost)?,
                totals: [0; 6],
            })
        }

        // A single attempt rules out success. Bound work even when a client
        // continuously connects. A full or broken listener also stops the run.
        fn read(&mut self) -> Result<[u64; 6]> {
            for (listener, total) in self.listeners.iter().zip(&mut self.totals) {
                loop {
                    match listener.accept() {
                        Ok((socket, _)) => {
                            drop(socket);
                            *total = total.checked_add(1).ok_or(Fault::Integrity)?;
                            if *total >= 1024 {
                                return Err(Fault::Authority);
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => return Err(Fault::Authority),
                    }
                }
            }
            Ok(self.totals)
        }
    }

    fn timestamp() -> Result<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(lost)?
            .as_micros()
            .try_into()
            .map_err(lost)
    }

    fn begin(cfg: &Settings, uid: u32) -> Result<File> {
        let dir = directory(&cfg.retention, cfg.device, cfg.inode, uid)?;
        let mut log = File::from(
            openat(
                &dir,
                "activity",
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::RUSR,
            )
            .map_err(lost)?,
        );
        write_frame(&mut log, b"rsim.recovery.activity.v1")?;
        write_frame(&mut log, &cfg.plan)?;
        write_frame(&mut log, &cfg.host_key)?;
        log.sync_all().map_err(lost)?;
        dir.sync_all().map_err(lost)?;
        Ok(log)
    }

    pub fn run() -> Result<()> {
        let mut args = std::env::args_os().skip(1);
        let mode = args.next().ok_or(Fault::Forbidden)?;
        let path = PathBuf::from(args.next().ok_or(Fault::Forbidden)?);
        if args.next().is_some() {
            return Err(Fault::Forbidden);
        }
        if mode == "--guard" {
            return super::guard::run(&path);
        }
        if mode != "--config" {
            return Err(Fault::Forbidden);
        }
        let cfg: Settings = serde_json::from_slice(&pilot::credential(&path)?).map_err(lost)?;
        let uid = rustix::process::geteuid().as_raw();
        let ids = [uid, cfg.witness_uid, cfg.host_uid];
        if !cfg.host_socket.is_absolute()
            || cfg.socket == cfg.host_socket
            || ids
                .iter()
                .enumerate()
                .any(|(i, id)| [0, 65524, 65525].contains(id) || ids[..i].contains(id))
        {
            return Err(Fault::Forbidden);
        }
        let plan = Plan::verify(&pilot::credential(&cfg.signed_plan)?, cfg.approver)?;
        let c = plan.controls();
        if cfg.plan != plan.digest() || [cfg.host_key, c.monitor_key].contains(&cfg.approver) {
            return Err(Fault::Forbidden);
        }
        let key =
            Ed25519KeyPair::from_seed_unchecked(&pilot::credential(&cfg.key)?).map_err(lost)?;
        let mut sampling = Sampling::new(&plan, cfg.grant, cfg.boot, cfg.host_key, key)?;
        let mut sink = Sink::bind(&cfg.receivers)?;
        let mut log = begin(&cfg, uid)?;
        let listener = bind(&cfg.socket)?;
        let opened = timestamp()?;
        // Never start mid-operation, even after a crash. This log belongs to
        // one signed plan. A retry requires a new plan and retention directory.
        let delay = c
            .not_before_us
            .checked_sub(opened)
            .ok_or(Fault::Forbidden)?;
        if delay > 300_000_000 {
            return Err(Fault::Forbidden);
        }
        write_frame(&mut log, &opened.to_be_bytes())?;
        log.sync_all().map_err(lost)?;
        std::thread::sleep(Duration::from_micros(delay));
        let window = Window {
            start: pilot::boottime().ok_or(Fault::Authority)?,
            first: c.not_before_us,
            expires: c.expires_us,
        };
        while sampling.remaining() > 0 {
            let mut client = window.accept(&listener, cfg.witness_uid)?;
            let request = receive(&mut client)?;
            let challenge = Challenge::decode(&request)?;
            sampling.check(&challenge)?;
            let mut host = peer(
                UnixStream::connect(&cfg.host_socket).map_err(lost)?,
                cfg.host_uid,
            )?;
            let start = window.now()?;
            write_frame(&mut host, &request)?;
            let report = receive(&mut host)?;
            let attempts = sink.read()?;
            let finish = window.now()?;
            write_frame(&mut log, &request)?;
            write_frame(&mut log, &report)?;
            write_frame(
                &mut log,
                &attempts
                    .into_iter()
                    .flat_map(u64::to_be_bytes)
                    .collect::<Vec<_>>(),
            )?;
            log.sync_data().map_err(lost)?;
            let response = sampling
                .sample(
                    &challenge,
                    Observation::decode(&report)?,
                    attempts,
                    start,
                    finish,
                )?
                .encode();
            write_frame(&mut log, &response)?;
            log.sync_data().map_err(lost)?;
            window.now()?;
            write_frame(&mut client, &response)?;
        }
        log.sync_all().map_err(lost)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn current_signed_host_and_complete_quiet_receivers_are_both_required() {
            use aws_lc_rs::signature::KeyPair;
            use rsim_api::recovery::{Controls, Counters};
            use rsim_inventory::audit::Checkpoint;
            let make_key = || Ed25519KeyPair::generate().unwrap();
            let public = |k: &Ed25519KeyPair| k.public_key().as_ref().try_into().unwrap();
            let owner = make_key();
            let monitor = make_key();
            let host = make_key();
            let fixture: serde_json::Value = serde_json::from_str(include_str!(
                "../../../../deploy/tests/security/fixtures/estate.json"
            ))
            .unwrap();
            let controls = Controls {
                installation: [1; 16],
                set: [2; 32],
                operation: [3; 16],
                destination: [4; 16],
                primary: [5; 16],
                isolation: [6; 16],
                recovery_epoch: 2,
                publication_counter: 9,
                publication_digest: [7; 32],
                marker: [8; 32],
                not_before_us: 1_000_000,
                expires_us: 2_000_000,
                monitor_key: public(&monitor),
                history_count: 0,
                query: serde_json::to_vec(&fixture["query"]).unwrap(),
                neighbor_ip: "203.0.113.129".into(),
                device: "r1".into(),
                section: "config".into(),
                interface: "Ethernet1/3".into(),
                answers: vec![],
            };
            let bytes = controls
                .sign(|m| Ok(owner.sign(m).as_ref().try_into().unwrap()))
                .unwrap();
            let plan = Plan::verify(&bytes, public(&owner)).unwrap();
            let c = Challenge {
                nonce: [9; 32],
                plan: plan.digest(),
                operation: controls.operation,
                destination: controls.destination,
                isolation: controls.isolation,
                reader: [10; 16],
                boot: [11; 16],
                previous: [0; 32],
                checkpoint: Checkpoint {
                    position: 1,
                    digest: [12; 32],
                },
                answers: plan.digest(),
            };
            let mut monitor =
                Sampling::new(&plan, c.reader, c.boot, public(&host), monitor).unwrap();
            let report = |key: &Ed25519KeyPair, public_listeners| {
                let counters = Counters {
                    time_us: 1_100_000,
                    sequence: 1,
                    isolated: true,
                    public_listeners,
                    device: 0,
                    identity: 0,
                    git: 0,
                    webhook: 0,
                    audit_delivery: 0,
                    other_egress: 0,
                };
                Observation {
                    counters,
                    signature: key.sign(&c.message(counters)).as_ref().try_into().unwrap(),
                }
            };
            let sample = |m: &mut Sampling<'_>, report, attempts| {
                m.sample(&c, report, attempts, 1_099_000, 1_101_000)
            };
            assert!(sample(&mut monitor, report(&owner, 0), [0; 6]).is_err());
            assert!(sample(&mut monitor, report(&host, 1), [0; 6]).is_err());
            assert!(
                monitor
                    .sample(&c, report(&host, 0), [0; 6], 1_100_001, 1_100_500)
                    .is_err()
            );
            for i in 0..6 {
                let mut counts = [0; 6];
                counts[i] = 1;
                assert!(sample(&mut monitor, report(&host, 0), counts).is_err());
            }
            let proof = sample(&mut monitor, report(&host, 0), [0; 6]).unwrap();
            pilot::verified(
                &controls.monitor_key,
                &[],
                &c.message(proof.counters),
                &proof.signature,
            )
            .unwrap();
            assert!(sample(&mut monitor, report(&host, 0), [0; 6]).is_err());
        }

        #[test]
        fn abandoned_connections_are_counted_and_retained() {
            let mut sink = Sink {
                listeners: std::array::from_fn(|_| {
                    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                    listener.set_nonblocking(true).unwrap();
                    listener
                }),
                totals: [0; 6],
            };
            assert_eq!(sink.read().unwrap(), [0; 6]);
            for i in 0..6 {
                drop(
                    std::net::TcpStream::connect(sink.listeners[i].local_addr().unwrap()).unwrap(),
                );
                assert_eq!(
                    sink.read().unwrap(),
                    std::array::from_fn(|j| u64::from(j <= i))
                );
            }
            assert_eq!(sink.read().unwrap(), [1; 6]);
        }
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if host::run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("recovery activity unavailable");
    std::process::ExitCode::FAILURE
}
