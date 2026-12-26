use super::*;
use rsim_inventory::{authority::decode_initial, security::State};

impl Station {
    fn outcome(&self, step: Step, input: [u8; 32], reviewed: &[u8]) -> Option<Vec<u8>> {
        let now = self.cfg.now()?;
        let proof = match step {
            Step::Isolate | Step::Authenticate | Step::Inspect => {
                // The infrastructure and custody witnesses sign their own observations.
                Outcome::from_response(step, input, reviewed).ok()?
            }
            Step::Import | Step::Reset | Step::PermanentAccess | Step::Resume => {
                if reviewed.len() != step.required().len() * 32 {
                    return None;
                }
                let mut outcome = Outcome {
                    step,
                    previous: input,
                    observed: now,
                    evidence: step
                        .required()
                        .iter()
                        .zip(reviewed.chunks_exact(32))
                        .map(|(check, value)| Some((*check, value.try_into().ok()?)))
                        .collect::<Option<_>>()?,
                    signature: [0; 64],
                };
                outcome.signature = self.sign(&[], &outcome.message().ok()?).try_into().ok()?;
                outcome
            }
            Step::Verify => return None,
        };
        if proof.observed > now || now - proof.observed > 300 {
            return None;
        }
        proof.verified_digest(self.cfg.witnesses).ok()?;
        proof.response().ok()
    }

    fn live(&self, data: &[u8]) -> Option<()> {
        let frame = decode_initial(data.get(40..)?).ok()?;
        let target = &self.cfg.target;
        let state = if self.cfg.requests == 2 {
            State::Empty
        } else {
            State::Serving
        };
        (frame.installation.0 == target.site
            && frame.primary.0 == target.primary
            && frame.writer.0 == target.writer
            && frame.publication.digest.0 == target.successor
            && frame.publication.revision == target.counter
            && frame.writer_epoch == target.writer_epoch
            && frame.recovery_epoch == target.recovery_epoch
            && frame.enrollment_closed
            && frame.state == state
            && data[8..40] != [0; 32])
            .then_some(())
    }

    pub(super) fn decide(&mut self, anchor: Anchor, packet: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let action = packet[48];
        let data = &packet[49..];
        let target = &self.cfg.target;
        let n = anchor.checkpoint.position;
        if target.drill && n >= 6 {
            return None;
        }
        let previous = anchor.input;
        let step = match (n, action) {
            (0, 33) => Some(Step::Isolate),
            (1, 34) => Some(Step::Authenticate),
            (2, 35) => Some(Step::Inspect),
            (3, 36) => Some(Step::Import),
            (4, 5)
                if self.phase == 1
                    && data.len() == 104
                    && data[32..40] == 2u64.to_be_bytes()
                    && data[40..72] != [0; 32] =>
            {
                Some(Step::Reset)
            }
            (6, 7)
                if self.phase == 4
                    && data.len() == 104
                    && data[40..72] != [0; 32]
                    && data[72..] != [0; 32] =>
            {
                Some(Step::PermanentAccess)
            }
            (7, 40) => Some(Step::Resume),
            _ => None,
        };
        if let Some(step) = step {
            if data.get(..32)? != previous || (action >= 32 && data.len() != 32) {
                return None;
            }
            let reviewed = self.approval(anchor, packet)?;
            if step == Step::PermanentAccess && reviewed.get(96..128)? != &data[72..] {
                return None;
            }
            return Some(Zeroizing::new(self.outcome(step, previous, &reviewed)?));
        }
        let reply = match (n, action) {
            (4, 10)
                if self.phase == 0
                    && data.len() > 72
                    && data[..16] == target.operation
                    && data[16..32] == self.cfg.isolation
                    && data[32..40] == [0; 8]
                    && data[40..72] == sha256(&data[72..]) =>
            {
                if !self.approval(anchor, packet)?.is_empty() {
                    return None;
                }
                self.sign(b"rsim.recovery.audit.v2\0", data)
            }
            (4, 1) if self.phase == 10 && data.len() == 64 => {
                let reset = data[32..].try_into().ok()?;
                let binding = target
                    .admission(
                        reset,
                        self.cfg.plan,
                        self.cfg.requests,
                        self.cfg.witnesses.verifier,
                    )
                    .ok()?;
                if binding != data[..32] {
                    return None;
                }
                let owner = self.approval(anchor, packet)?;
                pilot::verified(&target.owner, &[], &reset, &owner)?;
                let sig = self.sign(&[], &[binding.as_slice(), &previous].concat());
                [previous.as_slice(), &sig, &owner].concat()
            }
            (6, 2)
                if data.len() == 64
                    && data[..32] == previous
                    && data[32..] != [0; 32]
                    && matches!(self.phase, 0 | 1) =>
            {
                let signature = self.approval(anchor, packet)?;
                pilot::verified(&target.owner, &[], &data[32..], &signature)?;
                self.binding = data[32..].try_into().ok()?;
                signature.to_vec()
            }
            (6, 4)
                if self.phase == 3
                    && data.starts_with(&self.binding)
                    && data.get(32) == Some(&b'{')
                    && data.len() <= 632 =>
            {
                let reply = self.approval(anchor, packet)?;
                if reply.first() != Some(&b'{') || reply.len() > 15_000 {
                    return None;
                }
                self.phase = 4;
                return Some(reply);
            }
            (6, 3 | 4) if self.phase + 1 == action && data == self.binding => {
                let secret = self.approval(anchor, packet)?;
                rsim_inventory::check_password(std::str::from_utf8(&secret).ok()?).ok()?;
                self.phase = action;
                return Some(secret);
            }
            (7, 8) if self.phase == 4 && data.len() == 32 && data != [0; 32] => {
                let signature = self.approval(anchor, packet)?;
                pilot::verified(&target.owner, &[], data, &signature)?;
                signature.to_vec()
            }
            (7, 9) if self.phase == 8 => {
                self.live(data)?;
                if !self.approval(anchor, packet)?.is_empty() {
                    return None;
                }
                self.sign(b"rsim.recovery.staged.v2\0", data)
            }
            _ => return None,
        };
        self.phase = action;
        Some(Zeroizing::new(reply))
    }
}
