//! Private channels for the approval station, authority and retention witness.
use super::*;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rsim_inventory::{
    authority::{decode_initial, read_frame, write_frame},
    installation::{channel, link::Batch},
    security::State,
};
use std::{
    fs::{Permissions, set_permissions},
    io::{ErrorKind, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    time::Duration,
};
use zeroize::Zeroizing;

use rsim_inventory::recovery::CHECKPOINT as ANCHOR;
const LIVE: &[u8] = b"rsim.recovery.staged.v2\0";

fn peer(socket: UnixStream, uid: u32, seconds: u64) -> Result<UnixStream> {
    if rsim_inventory::pilot::peer_uid(&socket).map_err(lost)? != uid {
        return Err(Fault::Forbidden);
    }
    socket
        .set_read_timeout(Some(Duration::from_secs(seconds)))
        .map_err(lost)?;
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(lost)?;
    Ok(socket)
}

fn check(key: &[u8; 32], domain: &[u8], data: &[u8], signature: &[u8]) -> Result<()> {
    pilot::verified(key, domain, data, signature).ok_or(Fault::Forbidden)
}

fn checkpoint(frame: &[u8]) -> Result<Checkpoint> {
    if frame.len() < 40 || frame[8..40] == [0; 32] {
        return Err(Fault::Integrity);
    }
    Ok(Checkpoint {
        position: u64::from_be_bytes(frame[..8].try_into().map_err(invalid)?),
        digest: frame[8..40].try_into().map_err(invalid)?,
    })
}

fn receive(source: &mut UnixStream, action: u8) -> Result<Vec<u8>> {
    let frame = read_frame(source)?.ok_or(Fault::Authority)?;
    if frame.first() != Some(&action) {
        return Err(Fault::Forbidden);
    }
    Ok(frame)
}

impl Operation<'_> {
    /// A station response may be a password. Never copy or retain that frame.
    pub(super) fn station(&self, action: u8, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.cfg.now()?;
        let mut conn = peer(
            UnixStream::connect(&self.cfg.station_socket).map_err(lost)?,
            self.cfg.station_uid,
            100,
        )?;
        write_frame(
            &mut conn,
            &[
                self.id.as_slice(),
                &self.cfg.target.operation,
                &[action],
                data,
            ]
            .concat(),
        )?;
        let reply = channel::read(&mut conn)?;
        self.cfg.now()?;
        Ok(reply)
    }

    pub(super) fn latest(&self) -> Result<(Checkpoint, [u8; 32])> {
        let mut nonce = [0; 32];
        SystemRandom::new().fill(&mut nonce).map_err(lost)?;
        let reply = self.station(0, &nonce)?;
        if reply.len() != 136 {
            return Err(Fault::Integrity);
        }
        let signed = [
            self.id.as_slice(),
            &self.cfg.target.operation,
            &[0],
            &nonce,
            &reply[..72],
        ]
        .concat();
        check(&self.cfg.witnesses.operator, ANCHOR, &signed, &reply[72..])?;
        Ok((
            checkpoint(&reply)?,
            reply[40..72].try_into().map_err(invalid)?,
        ))
    }

    pub(super) fn confirm(&self, ctl: &Controller<'_, '_>) -> Result<()> {
        let cp = ctl.checkpoint();
        let data = self.records.confirmation(cp, ctl.input())?;
        let reply = self.station(11, &data)?;
        let signed = [self.id.as_slice(), &self.cfg.target.operation, &[11], &data].concat();
        check(&self.cfg.witnesses.operator, ANCHOR, &signed, &reply)
    }

    fn listen(&self) -> Result<UnixStream> {
        let path = &self.cfg.authority_socket;
        let listener = UnixListener::bind(path).map_err(lost)?;
        set_permissions(path, Permissions::from_mode(0o660)).map_err(lost)?;
        listener.set_nonblocking(true).map_err(lost)?;
        loop {
            self.cfg.now()?;
            match listener.accept() {
                Ok((socket, _)) => return peer(socket, self.cfg.authority_uid, 900),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25))
                }
                Err(_) => return Err(Fault::Authority),
            }
        }
    }

    fn admit(&self, socket: &mut UnixStream, previous: [u8; 32]) -> Result<()> {
        let start = receive(socket, 10)?;
        let body = &start[1..];
        if body.len() <= 72
            || body[..16] != self.cfg.target.operation
            || body[16..32] != self.cfg.isolation
        {
            return Err(Fault::Forbidden);
        }
        let cp = checkpoint(&body[32..])?;
        if cp.position != 0 || cp.digest != sha256(&body[72..]) {
            return Err(Fault::Audit);
        }
        self.records.retain(Artifact::Audit, body)?;
        let signature = self.station(10, body)?;
        check(
            &self.cfg.witnesses.operator,
            b"rsim.recovery.audit.v2\0",
            body,
            &signature,
        )?;
        write_frame(socket, &signature)?;
        let request = receive(socket, 1)?;
        if request.len() != 65 {
            return Err(Fault::Forbidden);
        }
        let reset = request[33..].try_into().map_err(invalid)?;
        let binding = self
            .cfg
            .target
            .admission(
                reset,
                self.cfg.plan,
                self.cfg.requests,
                self.cfg.witnesses.verifier,
            )
            .map_err(invalid)?;
        if request[1..33] != binding {
            return Err(Fault::Forbidden);
        }
        let approval = self.station(1, &request[1..])?;
        if approval.len() != 160 || approval[..32] != previous {
            return Err(Fault::Forbidden);
        }
        check(
            &self.cfg.witnesses.operator,
            &[],
            &[binding.as_slice(), &previous].concat(),
            &approval[32..96],
        )?;
        check(&self.cfg.target.owner, &[], &reset, &approval[96..])?;
        self.records.retain(
            Artifact::Admission,
            &[request.as_slice(), &approval].concat(),
        )?;
        write_frame(socket, &approval)
    }

    fn decision(
        &self,
        ctl: &mut Controller<'_, '_>,
        socket: &mut UnixStream,
        step: Step,
        prior: Option<Checkpoint>,
    ) -> Result<Checkpoint> {
        if ctl.next_step() != Some(step) {
            return Err(Fault::Forbidden);
        }
        let request = receive(socket, step as u8)?;
        if request.len() <= 33 || request[1..33] != ctl.input() {
            return Err(Fault::Integrity);
        }
        let data = &request[33..];
        let (kind, cp, response) = match step {
            Step::Reset if data.len() == 72 && prior.is_none() => {
                let cp = checkpoint(data)?;
                if cp.position != 2 {
                    return Err(Fault::Audit);
                }
                (
                    Artifact::Reset,
                    cp,
                    self.station(step as u8, &request[1..])?,
                )
            }
            Step::Verify => {
                let batch = Batch::decode(data)?;
                let trace = batch.observations(self.cfg.plan)?;
                if trace.len() as u64 != self.cfg.requests * 2 + 3
                    || trace.first().map(|t| t.0) != prior
                {
                    return Err(Fault::Audit);
                }
                let cp = trace.last().ok_or(Fault::Integrity)?.0;
                let mut witness = peer(
                    UnixStream::connect(&self.cfg.review_socket).map_err(lost)?,
                    self.cfg.witness_uid,
                    10,
                )?;
                write_frame(&mut witness, &request)?;
                let reply = channel::read(&mut witness)?;
                let proof = Outcome::from_response(step, ctl.input(), &reply)?;
                if proof.evidence[0].1 != batch.answers()
                    || proof.evidence[3].1 != cp.digest
                    || proof.evidence[4].1 != batch.revocation()
                {
                    return Err(Fault::Integrity);
                }
                (Artifact::Batch, cp, reply)
            }
            Step::PermanentAccess if data.len() == 72 && !self.cfg.target.drill => {
                let cp = checkpoint(data)?;
                if !prior.is_some_and(|p| cp.position > p.position && cp.digest != p.digest) {
                    return Err(Fault::Audit);
                }
                (
                    Artifact::Permanent,
                    cp,
                    self.station(step as u8, &request[1..])?,
                )
            }
            _ => return Err(Fault::Forbidden),
        };
        let outcome = Outcome::from_response(step, ctl.input(), &response)?;
        if step == Step::PermanentAccess && outcome.evidence[3].1 != data[40..] {
            return Err(Fault::Audit);
        }
        self.records.retain(kind, &request)?;
        self.commit(ctl, &outcome)?;
        write_frame(socket, &response)?;
        Ok(cp)
    }

    fn bind(&self, socket: &mut UnixStream, previous: [u8; 32]) -> Result<()> {
        let request = receive(socket, 2)?;
        if request.len() != 65 || request[1..33] != previous || request[33..] == [0; 32] {
            return Err(Fault::Forbidden);
        }
        let message = &request[33..];
        let signature = self.station(2, &request[1..])?;
        check(&self.cfg.target.owner, &[], message, &signature)?;
        self.records.retain(
            Artifact::Binding,
            &[request.as_slice(), &signature].concat(),
        )?;
        write_frame(socket, &signature)?;
        for action in [3, 4] {
            let frame = receive(socket, action)?;
            let extra = frame[1..].strip_prefix(message).ok_or(Fault::Forbidden)?;
            if !extra.is_empty()
                && (action != 4 || extra.len() > 600 || extra.first() != Some(&b'{'))
            {
                return Err(Fault::Forbidden);
            }
            let password = self.station(action, &frame[1..])?;
            if extra.is_empty() {
                rsim_inventory::check_password(std::str::from_utf8(&password).map_err(invalid)?)
                    .map_err(invalid)?;
            } else if password.first() != Some(&b'{') {
                return Err(Fault::Forbidden);
            }
            let n = u32::try_from(password.len()).map_err(invalid)?;
            socket.write_all(&n.to_be_bytes()).map_err(lost)?;
            socket.write_all(&password).map_err(lost)?;
        }
        Ok(())
    }

    fn live(&self, data: &[u8], prior: Checkpoint) -> Result<()> {
        let cp = checkpoint(data)?;
        let t = &self.cfg.target;
        let live = decode_initial(&data[40..])?;
        let state = if self.cfg.requests == 2 {
            State::Empty
        } else {
            State::Serving
        };
        if t.drill
            || prior.position.checked_add(2) != Some(cp.position)
            || cp.digest == prior.digest
            || live.installation.0 != t.site
            || live.primary.0 != t.primary
            || live.writer.0 != t.writer
            || live.publication.digest.0 != t.successor
            || live.publication.revision != t.counter
            || live.writer_epoch != t.writer_epoch
            || live.recovery_epoch != t.recovery_epoch
            || !live.enrollment_closed
            || live.state != state
        {
            return Err(Fault::Forbidden);
        }
        Ok(())
    }

    pub(super) fn live_receipt(&self) -> Result<()> {
        let data = self.records.retained(Artifact::Live)?.ok_or(Fault::Audit)?;
        let permanent = self
            .records
            .retained(Artifact::Permanent)?
            .ok_or(Fault::Audit)?;
        if permanent.len() != 105
            || permanent[0] != Step::PermanentAccess as u8
            || data.len() <= 104
        {
            return Err(Fault::Integrity);
        }
        let (receipt, ack) = data.split_at(data.len() - 64);
        self.live(receipt, checkpoint(&permanent[33..])?)?;
        check(&self.cfg.witnesses.operator, LIVE, receipt, ack)
    }

    fn activate(&self, socket: &mut UnixStream, prior: Checkpoint) -> Result<()> {
        let request = receive(socket, 8)?;
        if request.len() != 33 || request[1..] == [0; 32] {
            return Err(Fault::Integrity);
        }
        let signature = self.station(8, &request[1..])?;
        check(&self.cfg.target.owner, &[], &request[1..], &signature)?;
        self.records.retain(
            Artifact::Activation,
            &[request.as_slice(), &signature].concat(),
        )?;
        write_frame(socket, &signature)?;
        let frame = receive(socket, 9)?;
        let data = &frame[1..];
        self.live(data, prior)?;
        let ack = self.station(9, data)?;
        check(&self.cfg.witnesses.operator, LIVE, data, &ack)?;
        self.records
            .retain(Artifact::Live, &[data, &ack].concat())?;
        write_frame(socket, &ack)
    }

    pub(super) fn serve(&self, ctl: &mut Controller<'_, '_>) -> Result<()> {
        if ctl.next_step() != Some(Step::Reset) || self.records.retained(Artifact::Audit)?.is_some()
        {
            return Err(Fault::Forbidden);
        }
        let mut socket = self.listen()?;
        self.admit(&mut socket, ctl.input())?;
        let reset = self.decision(ctl, &mut socket, Step::Reset, None)?;
        let verified = self.decision(ctl, &mut socket, Step::Verify, Some(reset))?;
        if self.cfg.target.drill {
            return Ok(());
        }
        self.bind(&mut socket, ctl.input())?;
        let permanent = self.decision(ctl, &mut socket, Step::PermanentAccess, Some(verified))?;
        self.activate(&mut socket, permanent)
    }
}
