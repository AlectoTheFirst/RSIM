//! The station keeps a signed checkpoint sequence outside the operator's journal.
use super::{Checkpoint, Digest, Fault, ORDER, Outcome, Result, Retained, Witnesses, invalid};
use crate::pilot;

pub const CHECKPOINT: &[u8] = b"rsim.recovery.checkpoint.v2\0";

#[derive(Clone, Copy)]
pub struct Anchor {
    pub checkpoint: Checkpoint,
    pub input: Digest,
    observed: u64,
}

impl Anchor {
    pub fn bytes(&self) -> Vec<u8> {
        [
            &self.checkpoint.position.to_be_bytes()[..],
            &self.checkpoint.digest,
            &self.input,
        ]
        .concat()
    }

    fn extend(
        previous: Option<Self>,
        request: &[u8],
        witnesses: Witnesses,
        drill: bool,
        now: u64,
    ) -> Result<Self> {
        if request.len() < 72 {
            return Err(Fault::Integrity);
        }
        let checkpoint = Checkpoint {
            position: u64::from_be_bytes(request[..8].try_into().map_err(invalid)?),
            digest: request[8..40].try_into().map_err(invalid)?,
        };
        let input = request[40..72].try_into().map_err(invalid)?;
        if checkpoint.digest == [0; 32] || input == [0; 32] || (drill && checkpoint.position > 6) {
            return Err(Fault::Integrity);
        }
        let observed = if let Some(prior) = previous {
            if prior.checkpoint.position.checked_add(1) != Some(checkpoint.position)
                || prior.checkpoint.digest == checkpoint.digest
            {
                return Err(Fault::Audit);
            }
            let step = ORDER
                .get(prior.checkpoint.position as usize)
                .ok_or(Fault::Audit)?;
            let outcome = Outcome::from_response(*step, prior.input, &request[72..])?;
            if outcome.observed < prior.observed
                || outcome.observed > now
                || outcome.verified_digest(witnesses)? != input
            {
                return Err(Fault::Forbidden);
            }
            outcome.observed
        } else {
            if checkpoint.position != 0 || request.len() != 72 {
                return Err(Fault::Audit);
            }
            0
        };
        Ok(Self {
            checkpoint,
            input,
            observed,
        })
    }
}

pub struct Anchors {
    records: Retained,
    operation: [u8; 16],
    witnesses: Witnesses,
    drill: bool,
    last: Option<Anchor>,
}

impl Anchors {
    pub fn open(
        records: Retained,
        operation: [u8; 16],
        witnesses: Witnesses,
        drill: bool,
        now: u64,
    ) -> Result<Self> {
        witnesses.validate()?;
        if operation == [0; 16] || now == 0 {
            return Err(Fault::Forbidden);
        }
        let mut history = Self {
            records,
            operation,
            witnesses,
            drill,
            last: None,
        };
        for n in 0..=ORDER.len() {
            if let Some(bytes) = history.records.get(&format!("station-{n}"))? {
                let item = history.verify(&bytes, now)?;
                if item.checkpoint.position != n as u64 {
                    return Err(Fault::Audit);
                }
                history.last = Some(item);
            }
        }
        Ok(history)
    }

    pub fn latest(&self) -> Option<Anchor> {
        self.last
    }

    fn verify(&self, bytes: &[u8], now: u64) -> Result<Anchor> {
        if bytes.len() < 49 + 72 + 64
            || bytes[..32] != self.records.context
            || bytes[32..48] != self.operation
            || bytes[48] != 11
        {
            return Err(Fault::Forbidden);
        }
        let (request, signature) = bytes.split_at(bytes.len() - 64);
        pilot::verified(&self.witnesses.operator, CHECKPOINT, request, signature)
            .ok_or(Fault::Forbidden)?;
        Anchor::extend(self.last, &request[49..], self.witnesses, self.drill, now)
    }

    /// The caller can send the signature only after this call succeeds.
    pub fn confirm(&mut self, request: &[u8], signature: &[u8], now: u64) -> Result<()> {
        if signature.len() != 64 {
            return Err(Fault::Integrity);
        }
        let bytes = [request, signature].concat();
        if let Some(last) = self.last {
            let name = format!("station-{}", last.checkpoint.position);
            let prior = self.records.get(&name)?.ok_or(Fault::Audit)?;
            if prior == bytes {
                return Ok(());
            }
        }
        let item = self.verify(&bytes, now)?;
        self.records
            .put(&format!("station-{}", item.checkpoint.position), &bytes)?;
        self.last = Some(item);
        Ok(())
    }
}

impl Retained {
    pub fn confirmation(&self, checkpoint: Checkpoint, input: Digest) -> Result<Vec<u8>> {
        let n = checkpoint.position;
        if self.get(&format!("checkpoint-{n}"))?.as_deref() != Some(&checkpoint.digest[..])
            || n > ORDER.len() as u64
        {
            return Err(Fault::Audit);
        }
        let mut frame = [&n.to_be_bytes()[..], &checkpoint.digest, &input].concat();
        if n != 0 {
            let outcome = self.get(&format!("outcome-{n}"))?.ok_or(Fault::Audit)?;
            frame.extend_from_slice(outcome.get(32..).ok_or(Fault::Audit)?);
        }
        Ok(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        custody::fixture_mount,
        recovery::{Restart, Step},
    };
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn station_binds_the_next_checkpoint_to_one_signed_transition() {
        let home = tempfile::tempdir().unwrap();
        let context = [1; 32];
        let operation = [2; 16];
        let supervisor = Ed25519KeyPair::generate().unwrap();
        let witness = Ed25519KeyPair::generate().unwrap();
        let public = |key: &Ed25519KeyPair| key.public_key().as_ref().try_into().unwrap();
        let witnesses = Witnesses {
            operator: public(&supervisor),
            infrastructure: public(&witness),
            custody: [3; 32],
            verifier: [4; 32],
        };
        let open = || {
            Anchors::open(
                Retained::open(fixture_mount(home.path().into()), context).unwrap(),
                operation,
                witnesses,
                true,
                100,
            )
            .unwrap()
        };
        let sign = |request: &[u8]| supervisor.sign(&[CHECKPOINT, request].concat());
        let header = [context.as_slice(), &operation, &[11]].concat();
        let cp = Checkpoint {
            position: 0,
            digest: [5; 32],
        };
        let initial = Anchor {
            checkpoint: cp,
            input: [6; 32],
            observed: 0,
        };
        let start = [header.clone(), initial.bytes()].concat();
        let mut history = open();
        history.confirm(&start, sign(&start).as_ref(), 100).unwrap();
        let mut outcome = Outcome {
            step: Step::Isolate,
            previous: initial.input,
            observed: 99,
            evidence: Step::Isolate
                .required()
                .iter()
                .map(|&check| (check, [check as u8; 32]))
                .collect(),
            signature: [0; 64],
        };
        outcome.signature = witness
            .sign(&outcome.message().unwrap())
            .as_ref()
            .try_into()
            .unwrap();
        let next = Anchor {
            checkpoint: Checkpoint {
                position: 1,
                digest: [7; 32],
            },
            input: outcome.verified_digest(witnesses).unwrap(),
            observed: 99,
        };
        let request = [header, next.bytes(), outcome.response().unwrap()].concat();
        let mut invalid = request.clone();
        invalid[89] ^= 1;
        assert!(
            history
                .confirm(&invalid, sign(&invalid).as_ref(), 100)
                .is_err()
        );
        assert!(
            history
                .confirm(&request, sign(&request).as_ref(), 98)
                .is_err()
        );
        let events = std::slice::from_ref(&outcome);
        assert!(
            Restart::Continue(cp, initial.input)
                .check(cp, initial.input, events)
                .is_err()
        );
        assert!(
            Restart::Reconcile(Some((cp, initial.input)))
                .check(cp, initial.input, events)
                .is_ok()
        );
        assert!(
            Restart::Reconcile(Some((cp, [9; 32])))
                .check(next.checkpoint, next.input, events)
                .is_err()
        );
        history
            .confirm(&request, sign(&request).as_ref(), 100)
            .unwrap();
        drop(history);
        let mut history = open();
        assert_eq!(history.latest().unwrap().input, next.input);
        history
            .confirm(&request, sign(&request).as_ref(), 100)
            .unwrap();
        assert!(history.confirm(&start, sign(&start).as_ref(), 100).is_err());
        assert!(
            history
                .confirm(&invalid, sign(&invalid).as_ref(), 100)
                .is_err()
        );
    }
}
