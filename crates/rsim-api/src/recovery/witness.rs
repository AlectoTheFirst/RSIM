//! Compare the authority's decisions with the reader's receipt and every
//! signed observation from the independent application monitor.
mod retained;
use super::{
    Challenge, Checkpoint, Digest, Evidence, Fault, Observation, Outcome, Plan, Result, monitor,
    read,
};
use rsim_inventory::installation::link::Batch;

pub struct Review<'a> {
    plan: &'a Plan,
    grant: [u8; 16],
    boot: [u8; 16],
    reset: Digest,
    expected: usize,
    nonces: Vec<Digest>,
    trace: Vec<(Checkpoint, Digest)>,
    chain: monitor::Chain,
}

impl<'a> Review<'a> {
    pub fn new(plan: &'a Plan, grant: [u8; 16], boot: [u8; 16], reset: Digest) -> Result<Self> {
        if [grant, boot].contains(&[0; 16]) || reset == [0; 32] {
            return Err(Fault::Forbidden);
        }
        let expected = 2 * read::requests(plan.controls()).len() + 3;
        Ok(Self {
            plan,
            grant,
            boot,
            reset,
            expected,
            nonces: Vec::with_capacity(expected),
            trace: Vec::with_capacity(expected),
            chain: monitor::Chain::default(),
        })
    }

    pub fn remaining(&self) -> usize {
        self.expected - self.trace.len()
    }

    pub fn check(&self, challenge: &Challenge) -> Result<()> {
        let c = self.plan.controls();
        if self.remaining() == 0
            || challenge.reader != self.grant
            || challenge.boot != self.boot
            || challenge.plan != self.plan.digest()
            || challenge.operation != c.operation
            || challenge.destination != c.destination
            || challenge.isolation != c.isolation
            || challenge.previous != self.chain.digest
            || challenge.nonce == [0; 32]
            || self.nonces.contains(&challenge.nonce)
            || (self.trace.len() < 3 && challenge.answers != self.plan.digest())
        {
            return Err(Fault::Forbidden);
        }
        Ok(())
    }

    pub fn observe(&mut self, challenge: &Challenge, observation: Observation) -> Result<()> {
        self.check(challenge)?;
        self.chain.accept(self.plan, challenge, observation)?;
        self.nonces.push(challenge.nonce);
        self.trace.push((challenge.checkpoint, challenge.answers));
        Ok(())
    }

    /// Only a complete transcript under the pinned reset can produce a
    /// verification outcome. The host signs after durable retention.
    pub fn verify(
        &self,
        batch: &Batch,
        receipt: &Evidence,
        previous: Digest,
        now_us: u64,
    ) -> Result<Outcome> {
        receipt.validate(self.plan)?;
        if previous != self.reset
            || self.remaining() != 0
            || receipt.monitor != self.chain.digest
            || receipt.time_us != self.chain.time_us
            || receipt.time_us > now_us
            || now_us >= self.plan.controls().expires_us
            || receipt.answers != batch.answers()
            || receipt.revocation != batch.revocation()
            || self.trace.last() != Some(&(receipt.checkpoint, receipt.answers))
            || self.trace != batch.observations(self.plan.digest())?
        {
            return Err(Fault::Forbidden);
        }
        Ok(receipt.verification(previous))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::{Controls, Counters};
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use rsim_store::codec::{cbor::Encoder, sha256};

    fn plan(key: &Ed25519KeyPair) -> Plan {
        let approver = Ed25519KeyPair::generate().unwrap();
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
            publication_counter: 0,
            publication_digest: [8; 32],
            marker: [7; 32],
            not_before_us: 1_000_000,
            expires_us: 2_000_000,
            monitor_key: key.public_key().as_ref().try_into().unwrap(),
            history_count: 0,
            query: serde_json::to_vec(&fixture["query"]).unwrap(),
            neighbor_ip: fixture["neighbor"]["destination.ip"]
                .as_str()
                .unwrap()
                .into(),
            device: fixture["source"]["device"].as_str().unwrap().into(),
            section: fixture["source"]["section"].as_str().unwrap().into(),
            interface: fixture["row"]["interface"].as_str().unwrap().into(),
            answers: Vec::new(),
        };
        let approved = controls
            .sign(|m| Ok(approver.sign(m).as_ref().try_into().unwrap()))
            .unwrap();
        Plan::verify(
            &approved,
            approver.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap()
    }

    fn decisions(plan: &Plan, first: u8) -> Batch {
        let mut e = Encoder(Vec::new());
        e.record(79, 6);
        e.bytes(&plan.digest());
        e.bytes(&[9; 32]);
        e.array(5);
        for n in [2, 4, 5, 7, 11] {
            e.array(2);
            e.uint(n);
            e.bytes(&[if n == 2 { first } else { n as u8 }; 32]);
        }
        e.array(2);
        for (status, digest) in [(200, [50; 32]), (404, sha256(&404u16.to_be_bytes()))] {
            e.array(2);
            e.uint(status);
            e.bytes(&digest);
        }
        Batch::decode(&e.0).unwrap()
    }

    #[test]
    fn only_a_complete_matching_observation_chain_can_confirm_retirement() {
        let meter = Ed25519KeyPair::generate().unwrap();
        let plan = plan(&meter);
        let c = plan.controls();
        let reset = [31; 32];
        let mut review = Review::new(&plan, [21; 16], [22; 16], reset).unwrap();
        let batch = decisions(&plan, 2);
        let trace = batch.observations(plan.digest()).unwrap();
        assert_eq!(review.remaining(), trace.len());
        for (i, &(checkpoint, answers)) in trace.iter().enumerate() {
            let mut challenge = Challenge {
                nonce: [1 + i as u8; 32],
                plan: plan.digest(),
                operation: c.operation,
                destination: c.destination,
                isolation: c.isolation,
                reader: [21; 16],
                boot: [22; 16],
                previous: review.chain.digest,
                checkpoint,
                answers,
            };
            let counters = Counters {
                time_us: c.not_before_us + i as u64,
                sequence: i as u64 + 1,
                isolated: true,
                public_listeners: 0,
                device: 0,
                identity: 0,
                git: 0,
                webhook: 0,
                audit_delivery: 0,
                other_egress: 0,
            };
            let sign = |ch: &Challenge| Observation {
                counters,
                signature: meter
                    .sign(&ch.message(counters))
                    .as_ref()
                    .try_into()
                    .unwrap(),
            };
            let mut wrong = sign(&challenge);
            wrong.signature[0] ^= 1;
            assert!(review.observe(&challenge, wrong).is_err());
            challenge.boot[0] ^= 1;
            assert!(review.observe(&challenge, sign(&challenge)).is_err());
            challenge.boot[0] ^= 1;
            review.observe(&challenge, sign(&challenge)).unwrap();
            challenge.previous = review.chain.digest;
            assert!(review.observe(&challenge, sign(&challenge)).is_err());
        }
        let mut receipt = Evidence {
            installation: c.installation,
            set: c.set,
            operation: c.operation,
            destination: c.destination,
            plan: plan.digest(),
            publication_counter: c.publication_counter,
            publication_digest: c.publication_digest,
            marker: c.marker,
            time_us: review.chain.time_us,
            checkpoint: trace.last().unwrap().0,
            answers: batch.answers(),
            monitor: review.chain.digest,
            revocation: batch.revocation(),
            allowed: 2,
            denied: 2,
            egress: 0,
        };
        let now = receipt.time_us;
        assert!(
            review
                .verify(&batch, &receipt, reset, now)
                .unwrap()
                .message()
                .is_ok()
        );
        assert!(
            review
                .verify(&decisions(&plan, 30), &receipt, reset, now)
                .is_err()
        );
        assert!(review.verify(&batch, &receipt, [15; 32], now).is_err());
        assert!(review.verify(&batch, &receipt, reset, now - 1).is_err());
        assert!(
            review
                .verify(&batch, &receipt, reset, c.expires_us)
                .is_err()
        );
        receipt.revocation[0] ^= 1;
        assert!(review.verify(&batch, &receipt, reset, now).is_err());
        receipt.revocation = batch.revocation();
        receipt.monitor[0] ^= 1;
        assert!(review.verify(&batch, &receipt, reset, now).is_err());
        receipt.monitor = review.chain.digest;
        review.trace.pop();
        assert!(review.verify(&batch, &receipt, reset, now).is_err());
    }

    #[test]
    fn retained_review_requires_both_signatures_and_complete_transcript() {
        use rsim_inventory::{authority::write_frame, recovery::Step};
        let meter = Ed25519KeyPair::generate().unwrap();
        let witness = Ed25519KeyPair::generate().unwrap();
        let public = witness.public_key().as_ref().try_into().unwrap();
        let plan = plan(&meter);
        let c = plan.controls();
        let reset = [31; 32];
        let start = || Review::new(&plan, [21; 16], [22; 16], reset).unwrap();
        let mut review = start();
        let batch = decisions(&plan, 2);
        let trace = batch.observations(plan.digest()).unwrap();
        let mut data = Vec::new();
        let mut push = |frame: &[u8]| write_frame(&mut data, frame).unwrap();
        push(b"rsim.recovery.witness.v2");
        push(&plan.digest());
        push(&reset);
        for (i, &(checkpoint, answers)) in trace.iter().enumerate() {
            let challenge = Challenge {
                nonce: [i as u8 + 1; 32],
                plan: plan.digest(),
                operation: c.operation,
                destination: c.destination,
                isolation: c.isolation,
                reader: [21; 16],
                boot: [22; 16],
                previous: review.chain.digest,
                checkpoint,
                answers,
            };
            let counters = Counters {
                time_us: c.not_before_us + i as u64,
                sequence: i as u64 + 1,
                isolated: true,
                public_listeners: 0,
                device: 0,
                identity: 0,
                git: 0,
                webhook: 0,
                audit_delivery: 0,
                other_egress: 0,
            };
            let sample = Observation {
                counters,
                signature: meter
                    .sign(&challenge.message(counters))
                    .as_ref()
                    .try_into()
                    .unwrap(),
            };
            push(&challenge.encode());
            push(&sample.encode());
            review.observe(&challenge, sample).unwrap();
        }
        let receipt = Evidence {
            installation: c.installation,
            set: c.set,
            operation: c.operation,
            destination: c.destination,
            plan: plan.digest(),
            publication_counter: c.publication_counter,
            publication_digest: c.publication_digest,
            marker: c.marker,
            time_us: review.chain.time_us,
            checkpoint: trace.last().unwrap().0,
            answers: batch.answers(),
            monitor: review.chain.digest,
            revocation: batch.revocation(),
            allowed: 2,
            denied: 2,
            egress: 0,
        };
        let mut proof = review
            .verify(&batch, &receipt, reset, receipt.time_us)
            .unwrap();
        proof.signature = witness
            .sign(&proof.message().unwrap())
            .as_ref()
            .try_into()
            .unwrap();
        push(&[&[Step::Verify as u8][..], &reset, &batch.encode().unwrap()].concat());
        push(&receipt.encode());
        push(
            witness
                .sign(&[b"rsim.recovery.retained.v2\0".as_slice(), &receipt.digest()].concat())
                .as_ref(),
        );
        push(&receipt.digest());
        let signed = proof.response().unwrap();
        push(&signed);
        let check = |mut bytes: &[u8]| start().inspect(&mut bytes, public);
        assert_eq!(check(&data).unwrap().digest(), receipt.digest());
        assert!(check(&data[..data.len() - 1]).is_err());
        for pos in [data.len() - 1, data.len() - signed.len() - 41] {
            let mut changed = data.clone();
            changed[pos] ^= 1;
            assert!(check(&changed).is_err());
        }
        data.push(0);
        assert!(check(&data).is_err());
    }
}
