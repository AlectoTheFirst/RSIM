//! One authenticated local connection per approved verification batch.
//! The authority retains all database decisions, the journal and the audit key.
use super::*;
use crate::authority::{decode_initial, initial_record, write_frame};
use rsim_store::codec::cbor::{Decoder, Encoder};
use std::{os::unix::net::UnixStream, sync::Arc};

mod batch;
mod local;
pub use batch::Batch;
pub use local::{Listener, Peer};

const API: u32 = 65525;
const LIMIT: Duration = Duration::from_secs(60);

pub(super) fn connected(socket: &UnixStream) -> Result<()> {
    use rustix::net::{RecvFlags, recv};
    match recv(socket, &mut [0u8; 1], RecvFlags::DONTWAIT | RecvFlags::PEEK) {
        Err(rustix::io::Errno::AGAIN) => Ok(()),
        _ => Err(Error::Authority),
    }
}

fn configure(stream: &UnixStream, uid: u32) -> Result<()> {
    configure_peer(stream, uid, Duration::from_secs(3))
}

/// Ask the independent recovery monitor for its signed challenge response.
/// The caller verifies the exact plan, window and counters before releasing data.
pub fn observe(uid: u32, challenge: &[u8]) -> Result<Vec<u8>> {
    let mut peer = UnixStream::connect("/run/rsim/control/monitor.sock").map_err(lost)?;
    configure_peer(&peer, uid, Duration::from_secs(2))?;
    write_frame(&mut peer, challenge)?;
    crate::authority::read_frame(&mut peer)?.ok_or(Error::Authority)
}

fn configure_peer(stream: &UnixStream, uid: u32, limit: Duration) -> Result<()> {
    if uid == 0 || crate::pilot::peer_uid(stream).map_err(lost)? != uid {
        return Err(Error::Forbidden);
    }
    stream.set_read_timeout(Some(limit)).map_err(lost)?;
    stream.set_write_timeout(Some(limit)).map_err(lost)
}

pub fn target(plan: [u8; 32]) -> Result<QueryTarget> {
    if plan == [0; 32] {
        return Err(Error::Forbidden);
    }
    QueryTarget::new(QueryAction::Point, Some("verify-offline-v2"), &plan)
}

/// The server accepts exactly one denial check and one decision per response.
/// The final retirement commits the same ordered response chain as the reader.
pub async fn serve(
    control: &mut Recovery<'_, '_>,
    mut stream: UnixStream,
    plan: [u8; 32],
    count: u64,
) -> Result<Batch> {
    configure(&stream, API)?;
    if !matches!(count, 2 | 3 | 5 | 6) {
        return Err(Error::Forbidden);
    }
    let approved = target(plan)?;
    let bad = QueryTarget::new(QueryAction::Status, None, &[])?;
    let mut batch = Batch::begin(plan);
    let mut token = None;
    let mut pending = None;
    let mut first = None;
    let mut denied = false;
    let mut done = 0;
    for seq in 0..(2 * count + 3) {
        stream.set_read_timeout(Some(LIMIT)).map_err(lost)?;
        let frame = channel::read(&mut stream)?;
        let mut r = Decoder::new(&frame).map_err(lost)?;
        r.record(75, 9).map_err(lost)?;
        let challenge: [u8; 32] = r.fixed().map_err(lost)?;
        if challenge == [0; 32]
            || r.uint().map_err(lost)? != seq
            || r.fixed::<32>().map_err(lost)? != plan
        {
            return Err(Error::Forbidden);
        }
        let action = r.uint().map_err(lost)?;
        let credential = std::str::from_utf8(r.bytes(64).map_err(lost)?).map_err(lost)?;
        let status: u16 = r.uint().map_err(lost)?.try_into().map_err(lost)?;
        let digest: [u8; 32] = r.fixed().map_err(lost)?;
        r.finish().map_err(lost)?;
        if seq == 0 {
            token = Some(Secret::from_session(credential)?);
        } else if !credential.is_empty() {
            return Err(Error::Forbidden);
        }
        let secret = token.as_ref().ok_or(Error::Forbidden)?.expose();
        let mut head = Vec::new();
        let mut left = 0;
        let mut retired = [0; 32];
        match action {
            0 if seq == 0 => (),
            1 if seq > 0 && done < count && pending.is_none() => {
                let grant = control.verify(secret, &approved).await?;
                head = initial_record(grant.authority());
                left = grant
                    .expires
                    .saturating_sub(query::elapsed()?)
                    .min(LIMIT)
                    .as_micros() as u64;
                if first.is_none() {
                    first = Some(grant.clone());
                }
                pending = Some(grant);
            }
            2 if seq == 2 && pending.is_some() && !denied => {
                if !matches!(control.verify(secret, &bad).await, Err(Error::Forbidden)) {
                    return Err(Error::Integrity);
                }
                denied = true;
            }
            3 if denied => {
                let grant = pending.take().ok_or(Error::Forbidden)?;
                control
                    .verification_outcome(&grant, &approved, status, digest)
                    .await?;
                batch.respond(status, digest, count)?;
                done += 1;
            }
            4 if done == count && pending.is_none() && digest == batch.answers() => {
                retired = control
                    .retire_verifier(
                        first.as_ref().ok_or(Error::Forbidden)?,
                        secret,
                        &approved,
                        digest,
                    )
                    .await?;
            }
            _ => return Err(Error::Forbidden),
        }
        let check = control.checkpoint();
        if matches!(action, 0 | 2 | 3 | 4) {
            batch.checkpoint(check);
        }
        let mut w = Encoder(Vec::new());
        w.record(76, 10);
        w.bytes(&challenge);
        w.uint(seq);
        w.uint(check.position);
        w.bytes(&check.digest);
        w.bytes(&head);
        w.bytes(&control.isolation);
        w.uint(left);
        w.bytes(&retired);
        write_frame(&mut stream, &w.0)?;
        if action == 4 {
            return batch.finish(retired);
        }
    }
    Err(Error::Forbidden)
}

pub struct Link {
    stream: Arc<UnixStream>,
    db: Db,
    isolation: [u8; 16],
    plan: [u8; 32],
    seq: u64,
    checkpoint: audit::Checkpoint,
    revoke: tokio::sync::watch::Sender<()>,
}

impl Link {
    pub fn open(
        db: Db,
        uid: u32,
        isolation: [u8; 16],
        plan: [u8; 32],
        token: &str,
    ) -> Result<Self> {
        if uid == API || isolation == [0; 16] {
            return Err(Error::Forbidden);
        }
        target(plan)?;
        let stream = UnixStream::connect("/run/rsim/control/recovery.sock").map_err(lost)?;
        configure(&stream, uid)?;
        let mut link = Self {
            stream: Arc::new(stream),
            db,
            isolation,
            plan,
            seq: 0,
            checkpoint: audit::Checkpoint {
                position: 0,
                digest: [0; 32],
            },
            revoke: tokio::sync::watch::channel(()).0,
        };
        link.exchange(0, token, 0, [0; 32])?;
        Ok(link)
    }

    fn exchange(
        &mut self,
        action: u64,
        token: &str,
        status: u16,
        digest: [u8; 32],
    ) -> Result<(Vec<u8>, u64, [u8; 32])> {
        let challenge: [u8; 32] = random()?;
        let mut out = Encoder(Vec::with_capacity(256));
        out.record(75, 9);
        out.bytes(&challenge);
        out.uint(self.seq);
        out.bytes(&self.plan);
        out.uint(action);
        out.bytes(token.as_bytes());
        out.uint(status.into());
        out.bytes(&digest);
        let mut socket = self.stream.as_ref();
        write_frame(&mut socket, &Zeroizing::new(out.0))?;
        let frame = channel::read(&mut socket)?;
        let mut r = Decoder::new(&frame).map_err(lost)?;
        r.record(76, 10).map_err(lost)?;
        if r.fixed::<32>().map_err(lost)? != challenge || r.uint().map_err(lost)? != self.seq {
            return Err(Error::Authority);
        }
        let checkpoint = audit::Checkpoint {
            position: r.uint().map_err(lost)?,
            digest: r.fixed().map_err(lost)?,
        };
        let head = r.bytes(1024).map_err(lost)?.to_vec();
        if r.fixed::<16>().map_err(lost)? != self.isolation {
            return Err(Error::Authority);
        }
        let left = r.uint().map_err(lost)?;
        let retired = r.fixed().map_err(lost)?;
        r.finish().map_err(lost)?;
        if checkpoint.digest == [0; 32]
            || checkpoint.position == 0
            || (action != 0
                && (self
                    .checkpoint
                    .position
                    .checked_add(if action == 4 { 4 } else { 1 })
                    != Some(checkpoint.position)
                    || self.checkpoint.digest == checkpoint.digest))
        {
            return Err(Error::Audit);
        }
        self.checkpoint = checkpoint;
        self.seq = self.seq.checked_add(1).ok_or(Error::Authority)?;
        Ok((head, left, retired))
    }
    pub fn checkpoint(&self) -> audit::Checkpoint {
        self.checkpoint
    }

    pub async fn verify(&mut self, requested: &QueryTarget) -> Result<Verification> {
        if *requested == QueryTarget::new(QueryAction::Status, None, &[])? {
            self.exchange(2, "", 0, [0; 32])?;
            return Err(Error::Forbidden);
        }
        if *requested != target(self.plan)? {
            return Err(Error::Forbidden);
        }
        let start = query::elapsed()?;
        let (bytes, left, _) = self.exchange(1, "", 0, [0; 32])?;
        let current = decode_initial(&bytes)?;
        let client = connect(&self.db).await?;
        if current.state != State::Recovery
            || read(&client, current).await?.0 != current
            || left == 0
            || left > 60_000_000
        {
            return Err(Error::Authority);
        }
        let grant = Verification {
            target: requested.digest(),
            current,
            isolation: self.isolation,
            expires: start
                .checked_add(Duration::from_micros(left))
                .ok_or(Error::Authority)?,
            changes: self.revoke.subscribe(),
            socket: Some(self.stream.clone()),
        };
        grant.check(requested)?;
        Ok(grant)
    }

    pub fn outcome(&mut self, permit: &Verification, status: u16, digest: [u8; 32]) -> Result<()> {
        permit.check(&target(self.plan)?)?;
        self.exchange(3, "", status, digest)?;
        Ok(())
    }

    pub fn retire(&mut self, permit: &Verification, answers: [u8; 32]) -> Result<[u8; 32]> {
        permit.check(&target(self.plan)?)?;
        let (_, _, proof) = self.exchange(4, "", 0, answers)?;
        self.revoke.send_replace(());
        if proof == [0; 32] {
            return Err(Error::Integrity);
        }
        Ok(proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn losing_the_controller_invalidates_the_local_channel() {
        let (reader, authority) = UnixStream::pair().unwrap();
        connected(&reader).unwrap();
        drop(authority);
        assert!(connected(&reader).is_err());
    }

    #[test]
    fn a_recovery_target_binds_one_nonempty_plan() {
        assert!(target([0; 32]).is_err());
        let approved = target([1; 32]).unwrap();
        assert_eq!(approved.snapshot(), Some("verify-offline-v2"));
        assert_ne!(approved.digest(), target([2; 32]).unwrap().digest());
    }
}
