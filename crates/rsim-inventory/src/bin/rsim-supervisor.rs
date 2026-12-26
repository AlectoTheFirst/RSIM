//! Host-only service. The infrastructure controller must independently
//! authorize the peer and enforce the process deadline.
#[cfg(target_os = "linux")]
mod host {
    use aws_lc_rs::{
        rand::{SecureRandom, SystemRandom},
        signature::{Ed25519KeyPair, KeyPair},
    };
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    use rsim_inventory::pilot::{Profile, boottime, credential, verified};
    use rsim_store::codec::sha256;
    use serde::Deserialize;
    use std::{
        io::{Read, Write},
        os::unix::{
            fs::PermissionsExt,
            net::{UnixListener, UnixStream},
        },
        path::PathBuf,
        sync::Arc,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        profile: PathBuf,
        signature: PathBuf,
        root: [u8; 32],
        key: PathBuf,
        socket: PathBuf,
        cgroup: [u8; 32],
        preflight_cgroup: Option<[u8; 32]>,
        controller: PathBuf,
        controller_uid: u32,
        controller_key: [u8; 32],
    }
    struct Host {
        cfg: Settings,
        key: Ed25519KeyPair,
        profile: Profile,
        digest: [u8; 32],
    }

    fn configure(stream: &UnixStream) -> Option<()> {
        let timeout = Some(Duration::from_millis(1500));
        stream.set_read_timeout(timeout).ok()?;
        stream.set_write_timeout(timeout).ok()
    }
    fn seconds() -> Option<u64> {
        Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
    }

    fn registration(
        mut client: UnixStream,
        mut control: UnixStream,
        deadline: Duration,
        until: u64,
    ) -> Option<()> {
        client.set_nonblocking(true).ok()?;
        control.set_nonblocking(true).ok()?;
        while boottime()? < deadline && seconds()? < until {
            if !matches!(control.read(&mut [0]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
            {
                return None;
            }
            // Only explicit scope retirement releases an armed deadline.
            let mut retirement = [0; 2];
            match client.read(&mut retirement) {
                Ok(1) if retirement[0] == 1 && boottime()? < deadline && seconds()? < until => {
                    return control.write_all(&[1]).ok();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
                _ => return None,
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }

    #[cfg(test)]
    #[test]
    fn only_a_timely_retirement_releases_the_registration() {
        for (frame, lifetime, accepted) in [
            (&[1][..], 5, true),
            (&[][..], 5, false),
            (&[2][..], 5, false),
            (&[1, 0][..], 5, false),
            (&[1][..], 0, false),
        ] {
            let (mut role, client) = UnixStream::pair().unwrap();
            let (mut controller, control) = UnixStream::pair().unwrap();
            role.write_all(frame).unwrap();
            drop(role);
            let deadline = boottime().unwrap() + Duration::from_secs(lifetime);
            assert_eq!(
                registration(client, control, deadline, u64::MAX).is_some(),
                accepted
            );
            let mut observed = Vec::new();
            controller.read_to_end(&mut observed).unwrap();
            assert_eq!(
                observed.as_slice(),
                if accepted { &[1][..] } else { &[][..] }
            );
        }
    }

    impl Host {
        fn new(cfg: Settings) -> Option<Self> {
            let bytes = credential(&cfg.profile).ok()?;
            verified(
                &cfg.root,
                b"rsim.pilot.profile.v1\0",
                &bytes,
                &credential(&cfg.signature).ok()?,
            )?;
            let profile: Profile = serde_json::from_slice(&bytes).ok()?;
            let key = Ed25519KeyPair::from_seed_unchecked(&credential(&cfg.key).ok()?).ok()?;
            if profile.version != 1
                || profile.writer_epoch == 0
                || profile.uid == 0
                || profile.deployment == [0; 32]
                || profile.boot_id
                    != std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                        .ok()?
                        .trim()
                || key.public_key().as_ref() != profile.supervisor
                || cfg.root == profile.supervisor
                || [profile.supervisor, cfg.root, [0; 32]].contains(&cfg.controller_key)
                || !cfg.socket.is_absolute()
                || !cfg.controller.is_absolute()
            {
                return None;
            }
            Some(Self {
                cfg,
                key,
                profile,
                digest: sha256(&bytes),
            })
        }

        fn serve(&self, mut client: UnixStream) -> Option<()> {
            let start = boottime()?;
            let peer = getsockopt(&client, PeerCredentials).ok()?;
            let pid = peer.pid();
            if pid <= 0
                || peer.uid() != self.profile.uid
                || !(self.profile.from..self.profile.until).contains(&seconds()?)
            {
                return None;
            }
            configure(&client)?;
            let mut frame = vec![0; 66];
            client.read_exact(&mut frame).ok()?;
            if frame[0] != 1
                || !(1..=5).contains(&frame[1])
                || frame[2..34] != self.digest
                || frame[34..] == [0; 32]
            {
                return None;
            }
            let expected = if frame[1] == 1 {
                self.cfg.preflight_cgroup.unwrap_or(self.cfg.cgroup)
            } else {
                self.cfg.cgroup
            };
            let cgroup = sha256(&std::fs::read(format!("/proc/{pid}/cgroup")).ok()?);
            if cgroup != expected {
                return None;
            }
            let deadline = if frame[1] == 5 {
                frame.resize(246, 0);
                client.read_exact(&mut frame[66..]).ok()?;
                let deadline =
                    Duration::from_nanos(u64::from_be_bytes(frame[66..74].try_into().ok()?));
                if deadline <= start || deadline.checked_sub(start)? > Duration::from_secs(60) {
                    return None;
                }
                Some(deadline)
            } else {
                None
            };
            let mut nonce = [0; 32];
            SystemRandom::new().fill(&mut nonce).ok()?;
            let mut evidence = nonce.to_vec();
            evidence.extend(pid.to_be_bytes());
            evidence.extend(peer.uid().to_be_bytes());
            evidence.extend(cgroup);
            evidence.extend(self.profile.deployment);
            evidence.extend(&frame);
            let mut control = UnixStream::connect(&self.cfg.controller).ok()?;
            if rsim_inventory::pilot::peer_uid(&control).ok()? != self.cfg.controller_uid {
                return None;
            }
            configure(&control)?;
            control
                .write_all(&(evidence.len() as u32).to_be_bytes())
                .ok()?;
            control.write_all(&evidence).ok()?;
            let mut approval = [0; 64];
            control.read_exact(&mut approval).ok()?;
            verified(
                &self.cfg.controller_key,
                b"rsim.pilot.interlock.v1\0",
                &evidence,
                &approval,
            )?;
            if boottime()?.checked_sub(start)? >= Duration::from_secs(2)
                || seconds()? >= self.profile.until
            {
                return None;
            }
            if sha256(&std::fs::read(format!("/proc/{pid}/cgroup")).ok()?) != cgroup {
                return None;
            }
            let sig = self
                .key
                .sign(&[&b"rsim.pilot.admit.v1\0"[..], &frame].concat());
            client.write_all(sig.as_ref()).ok()?;
            if let Some(deadline) = deadline {
                registration(client, control, deadline, self.profile.until)?;
            }
            Some(())
        }
    }

    pub fn run() -> Option<()> {
        let mut args = std::env::args_os().skip(1);
        let path = PathBuf::from(args.next()?);
        if args.next().is_some() {
            return None;
        }
        let host = Arc::new(Host::new(
            serde_json::from_slice(&credential(&path).ok()?).ok()?,
        )?);
        let listener = UnixListener::bind(&host.cfg.socket).ok()?;
        std::fs::set_permissions(&host.cfg.socket, std::fs::Permissions::from_mode(0o660)).ok()?;
        for next in listener.incoming() {
            let stream = next.ok()?;
            if Arc::strong_count(&host) > 96 {
                continue;
            }
            let owner = host.clone();
            std::thread::Builder::new()
                .spawn(move || {
                    let _ = owner.serve(stream);
                })
                .ok()?;
        }
        None
    }
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if host::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("host admission unavailable");
    std::process::ExitCode::FAILURE
}
