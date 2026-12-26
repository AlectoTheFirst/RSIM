//! Independently signed observations of RSim recovery activity. The counter
//! source must cover the entire isolated operation, including failed attempts.
use super::{Checkpoint, Digest, Fault, Plan, ReaderScope, Result, sha256};
use aws_lc_rs::{
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, UnparsedPublicKey},
};
use rsim_store::codec::cbor::Encoder;

const DOMAIN: &[u8] = b"rsim.recovery.isolation.v2\0";

pub trait Monitor {
    /// Configured out of band. Never learn this key from the observation.
    fn verification_key(&self) -> Digest;
    fn observe(&mut self, challenge: &Challenge) -> Result<Observation>;
}

pub struct Challenge {
    pub nonce: Digest,
    pub plan: Digest,
    pub operation: [u8; 16],
    pub destination: [u8; 16],
    pub isolation: [u8; 16],
    pub reader: [u8; 16],
    pub boot: [u8; 16],
    pub previous: Digest,
    pub checkpoint: Checkpoint,
    pub answers: Digest,
}

#[derive(Clone, Copy)]
pub struct Counters {
    pub time_us: u64,
    pub sequence: u64,
    /// Only the approved recovery roles are active.
    pub isolated: bool,
    /// Normal RSim service listeners admitted during the attempt.
    pub public_listeners: u64,
    pub device: u64,
    pub identity: u64,
    pub git: u64,
    pub webhook: u64,
    pub audit_delivery: u64,
    pub other_egress: u64,
}

pub struct Observation {
    pub counters: Counters,
    pub signature: [u8; 64],
}

#[cfg(target_os = "linux")]
impl Plan {
    /// Number of signed observations required through verifier retirement.
    pub fn samples(&self) -> usize {
        2 * super::read::requests(self.controls()).len() + 3
    }
}

impl Challenge {
    #[cfg(target_os = "linux")]
    pub(super) fn check(
        &self,
        plan: &Plan,
        grant: [u8; 16],
        boot: [u8; 16],
        previous: Digest,
        nonces: &[Digest],
    ) -> Result<()> {
        let c = plan.controls();
        if nonces.len() >= plan.samples()
            || self.reader != grant
            || self.boot != boot
            || self.plan != plan.digest()
            || self.operation != c.operation
            || self.destination != c.destination
            || self.isolation != c.isolation
            || self.previous != previous
            || self.nonce == [0; 32]
            || nonces.contains(&self.nonce)
            || (nonces.len() < 3 && self.answers != plan.digest())
            || self.answers == [0; 32]
            || self.checkpoint.position == 0
            || self.checkpoint.digest == [0; 32]
        {
            return Err(Fault::Forbidden);
        }
        Ok(())
    }

    /// Record 61, version 2. Sign the complete domain-separated message.
    pub fn message(&self, c: Counters) -> Vec<u8> {
        let mut e = Encoder(Vec::new());
        e.record(61, 23);
        e.bytes(&self.nonce);
        e.bytes(&self.plan);
        e.bytes(&self.operation);
        e.bytes(&self.destination);
        e.bytes(&self.isolation);
        e.bytes(&self.reader);
        e.bytes(&self.boot);
        e.bytes(&self.previous);
        e.uint(self.checkpoint.position);
        e.bytes(&self.checkpoint.digest);
        e.bytes(&self.answers);
        e.uint(c.time_us);
        e.uint(c.sequence);
        e.uint(u64::from(c.isolated));
        e.uint(c.public_listeners);
        e.uint(c.device);
        e.uint(c.identity);
        e.uint(c.git);
        e.uint(c.webhook);
        e.uint(c.audit_delivery);
        e.uint(c.other_egress);
        [DOMAIN, &e.0].concat()
    }
}

#[derive(Default)]
pub(super) struct Chain {
    pub digest: Digest,
    pub time_us: u64,
    sequence: u64,
}

impl Chain {
    pub fn sample(
        &mut self,
        monitor: &mut impl Monitor,
        plan: &Plan,
        scope: ReaderScope,
        checkpoint: Checkpoint,
        answers: Digest,
    ) -> Result<()> {
        let controls = plan.controls();
        if monitor.verification_key() != controls.monitor_key {
            return Err(Fault::Forbidden);
        }
        let mut nonce = [0; 32];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Fault::Authority)?;
        let challenge = Challenge {
            nonce,
            plan: plan.digest(),
            operation: scope.operation,
            destination: scope.destination,
            isolation: scope.isolation,
            reader: scope.grant,
            boot: scope.boot,
            previous: self.digest,
            checkpoint,
            answers,
        };
        let observation = monitor.observe(&challenge)?;
        self.accept(plan, &challenge, observation)
    }

    pub(super) fn accept(
        &mut self,
        plan: &Plan,
        challenge: &Challenge,
        observation: Observation,
    ) -> Result<()> {
        let controls = plan.controls();
        if challenge.plan != plan.digest()
            || challenge.operation != controls.operation
            || challenge.destination != controls.destination
            || challenge.isolation != controls.isolation
            || challenge.previous != self.digest
            || challenge.nonce == [0; 32]
            || challenge.answers == [0; 32]
            || challenge.checkpoint.position == 0
            || challenge.checkpoint.digest == [0; 32]
        {
            return Err(Fault::Forbidden);
        }
        let Observation {
            counters: c,
            signature,
        } = observation;
        let mut message = challenge.message(c);
        UnparsedPublicKey::new(&ED25519, controls.monitor_key)
            .verify(&message, &signature)
            .map_err(|_| Fault::Forbidden)?;
        if c.time_us < controls.not_before_us
            || c.time_us >= controls.expires_us
            || c.time_us < self.time_us
            || c.sequence <= self.sequence
            || !c.isolated
            || c.public_listeners != 0
            || [
                c.device,
                c.identity,
                c.git,
                c.webhook,
                c.audit_delivery,
                c.other_egress,
            ] != [0; 6]
        {
            return Err(Fault::Authority);
        }
        message.extend(signature);
        self.digest = sha256(&message[DOMAIN.len()..]);
        self.time_us = c.time_us;
        self.sequence = c.sequence;
        Ok(())
    }
}
