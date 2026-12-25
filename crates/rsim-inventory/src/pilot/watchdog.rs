//! Each scope has its own supervisor connection. Registration precedes SQL
//! locks. Later checks inspect only the local descriptor and monotonic clock.
use super::*;
use crate::{
    authority::{initial_record, peer::Endpoint},
    lease::{Fence, Watchdog},
};
use std::sync::Mutex;

pub struct HostWatchdog {
    profile: [u8; 32],
    supervisor: [u8; 32],
    identity: Endpoint,
    until: u64,
    scopes: Mutex<Vec<(Fence, UnixStream)>>,
}

impl HostWatchdog {
    pub fn new(role: &str, endpoint: &Endpoint) -> Result<Self, Fault> {
        let (p, profile) = signed(role).ok_or(Fault::Authority)?;
        if p.writer_epoch != endpoint.writer_epoch
            || p.supervisor == endpoint.public
            || endpoint.socket != Path::new("/run/rsim/control/lease.sock")
        {
            return Err(Fault::Forbidden);
        }
        Ok(Self {
            profile,
            supervisor: p.supervisor,
            identity: endpoint.clone(),
            until: p.until,
            scopes: Mutex::default(),
        })
    }
    fn register(&self, f: Fence) -> Option<UnixStream> {
        let start = boottime()?;
        let mut nonce = [0; 32];
        SystemRandom::new().fill(&mut nonce).ok()?;
        let deadline = u64::try_from(f.deadline.as_nanos()).ok()?;
        let req = f.request;
        let endpoint = &self.identity;
        if req.instance.0 != endpoint.instance
            || req.boot.0 != endpoint.boot
            || f.tuple.installation.0 != endpoint.site
            || f.tuple.primary.0 != endpoint.primary
            || f.tuple.writer_epoch != endpoint.writer_epoch
            || f.tuple.recovery_epoch != endpoint.recovery_epoch
            || f.deadline <= start
            || f.started_at > start
            || f.deadline.checked_sub(f.started_at)? > crate::security::LEASE_LIMIT
            || clock()?.checked_add((f.deadline - start).as_secs() + 1)? >= self.until
        {
            return None;
        }
        let mut message = [&[1, 5][..], &self.profile, &nonce].concat();
        message.extend(deadline.to_be_bytes());
        message.extend(f.lease_id);
        message.extend(req.instance.0);
        message.extend(req.boot.0);
        message.extend(sha256(&initial_record(f.tuple)));
        message.extend(req.key.id);
        message.extend(req.key.version.to_be_bytes());
        message.extend((req.key.purpose as u32).to_be_bytes());
        message.extend(f.publication.map_or([0; 16], |t| t.operation.0));
        message.extend(f.publication.map_or([0; 32], |t| t.change.0));
        let mut connection = UnixStream::connect(PROOF).ok()?;
        connection.set_write_timeout(Some(WINDOW)).ok()?;
        connection.set_read_timeout(Some(WINDOW)).ok()?;
        connection.write_all(&message).ok()?;
        let mut signature = [0; 64];
        connection.read_exact(&mut signature).ok()?;
        verified(
            &self.supervisor,
            b"rsim.pilot.admit.v1\0",
            &message,
            &signature,
        )?;
        connection.set_nonblocking(true).ok()?;
        (boottime()?.checked_sub(start)? < WINDOW).then_some(connection)
    }
}

impl Watchdog for HostWatchdog {
    fn arm(&self, f: Fence) -> Result<(), Fault> {
        let conn = self.register(f).ok_or(Fault::Authority)?;
        let mut active = self.scopes.lock().map_err(|_| Fault::Authority)?;
        if active.len() >= 64 || active.iter().any(|(scope, _)| *scope == f) {
            return Err(Fault::Authority);
        }
        active.push((f, conn));
        Ok(())
    }
    fn check(&self, f: Fence) -> Result<(), Fault> {
        let active = self.scopes.lock().map_err(|_| Fault::Authority)?;
        let mut conn = &active
            .iter()
            .find(|(scope, _)| *scope == f)
            .ok_or(Fault::Authority)?
            .1;
        if boottime().is_some_and(|now| now >= f.started_at && now < f.deadline)
            && matches!(conn.read(&mut [0;1]),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock)
        {
            Ok(())
        } else {
            Err(Fault::Authority)
        }
    }
    fn fence(&self, f: Fence) {
        if let Ok(mut scopes) = self.scopes.lock() {
            if let Some(position) = scopes.iter().position(|(scope, _)| *scope == f) {
                let (_, mut registration) = scopes.swap_remove(position);
                // Retire only this authenticated registration. If the
                // nonblocking write fails the host still fences the holder.
                let _ = registration.write_all(&[1]);
            }
        }
    }
}
