//! One application observation per challenge. The independent host reports
//! attempted service starts and calls. The six mock receivers add any direct
//! connections they observed, including ones abandoned before a request.
use super::{Challenge, Counters, Digest, Fault, Observation, Plan, Result, monitor};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};

pub struct Sampling<'a> {
    plan: &'a Plan,
    grant: [u8; 16],
    boot: [u8; 16],
    source: Digest,
    key: Ed25519KeyPair,
    expected: usize,
    nonces: Vec<Digest>,
    chain: monitor::Chain,
}

impl<'a> Sampling<'a> {
    pub fn new(
        plan: &'a Plan,
        grant: [u8; 16],
        boot: [u8; 16],
        source: Digest,
        key: Ed25519KeyPair,
    ) -> Result<Self> {
        let c = plan.controls();
        if [grant, boot].contains(&[0; 16])
            || [[0; 32], c.monitor_key].contains(&source)
            || key.public_key().as_ref() != c.monitor_key
        {
            return Err(Fault::Forbidden);
        }
        let expected = plan.samples();
        Ok(Self {
            plan,
            grant,
            boot,
            source,
            key,
            expected,
            nonces: Vec::with_capacity(expected),
            chain: monitor::Chain::default(),
        })
    }

    pub fn remaining(&self) -> usize {
        self.expected - self.nonces.len()
    }

    pub fn check(&self, challenge: &Challenge) -> Result<()> {
        challenge.check(
            self.plan,
            self.grant,
            self.boot,
            self.chain.digest,
            &self.nonces,
        )
    }

    /// The caller retains the original signed host report and the receiver
    /// counts before requesting a signature. A missing measurement is fatal.
    pub fn sample(
        &mut self,
        challenge: &Challenge,
        report: Observation,
        attempts: [u64; 6],
        start: u64,
        finish: u64,
    ) -> Result<Observation> {
        self.check(challenge)?;
        let c = self.plan.controls();
        let mut counters = report.counters;
        if start < c.not_before_us
            || finish >= c.expires_us
            || start < self.chain.time_us
            || !(start..=finish).contains(&counters.time_us)
        {
            return Err(Fault::Authority);
        }
        UnparsedPublicKey::new(&ED25519, self.source)
            .verify(&challenge.message(counters), &report.signature)
            .map_err(|_| Fault::Forbidden)?;
        let Counters {
            device,
            identity,
            git,
            webhook,
            audit_delivery,
            other_egress,
            ..
        } = &mut counters;
        for (total, count) in [device, identity, git, webhook, audit_delivery, other_egress]
            .into_iter()
            .zip(attempts)
        {
            *total = total.checked_add(count).ok_or(Fault::Integrity)?;
        }
        counters.time_us = finish;
        let signature = self
            .key
            .sign(&challenge.message(counters))
            .as_ref()
            .try_into()
            .map_err(|_| Fault::Authority)?;
        self.chain.accept(
            self.plan,
            challenge,
            Observation {
                counters,
                signature,
            },
        )?;
        self.nonces.push(challenge.nonce);
        Ok(Observation {
            counters,
            signature,
        })
    }
}
