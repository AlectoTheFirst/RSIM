//! The approval covers the exact API input, independent answers, restored
//! publication and destination. Query bytes are never derived from the twin.

use super::{Digest, Fault, QueryTarget, Result, sha256};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use rsim_inventory::installation::QueryAction;
use rsim_store::codec::{
    self,
    cbor::{Decoder, Encoder},
};

const DOMAIN: &[u8] = b"rsim.recovery.controls.v2\0";
const MAX_PLAN: usize = 32 * 1024;
const MAX_QUERY: usize = 8192;
const MAX_NAME: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Deliver,
    Drop,
}

impl Verdict {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Deliver => "deliver",
            Self::Drop => "drop",
        }
    }
}

#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub cycle: u64,
    pub time_ms: u64,
    pub verdict: Verdict,
    pub line: u32,
    pub mtu: u64,
}

/// Record 60, version 2. Sign separately from the reset approval. The
/// expected answers are ordered newest first, at most two per publication.
#[derive(Clone)]
pub struct Controls {
    pub installation: [u8; 16],
    pub set: Digest,
    pub operation: [u8; 16],
    pub destination: [u8; 16],
    pub primary: [u8; 16],
    pub isolation: [u8; 16],
    pub recovery_epoch: u64,
    pub publication_counter: u64,
    pub publication_digest: Digest,
    pub marker: Digest,
    pub not_before_us: u64,
    pub expires_us: u64,
    pub monitor_key: Digest,
    pub history_count: u64,
    pub query: Vec<u8>,
    pub neighbor_ip: String,
    pub device: String,
    pub section: String,
    pub interface: String,
    pub answers: Vec<Expected>,
}

impl Controls {
    pub(super) fn input(&self, neighbor: bool) -> Result<rsim_cli::QueryInput> {
        let mut args: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&self.query).map_err(|_| Fault::Integrity)?;
        if args.contains_key("topology")
            || serde_json::to_vec(&args).map_err(|_| Fault::Integrity)? != self.query
        {
            return Err(Fault::Integrity);
        }
        let addr = |text: &str| {
            text.parse::<std::net::IpAddr>()
                .map_err(|_| Fault::Integrity)
        };
        let ip = args
            .get("destination.ip")
            .and_then(|v| v.as_str())
            .ok_or(Fault::Integrity)?;
        if addr(ip)? == addr(&self.neighbor_ip)? {
            return Err(Fault::Integrity);
        }
        if neighbor {
            args.insert("destination.ip".into(), self.neighbor_ip.clone().into());
        }
        args.insert("topology".into(), "store".into());
        rsim_cli::args::query(&args, &[]).map_err(|_| Fault::Integrity)
    }

    fn validate(&self) -> Result<()> {
        if [
            self.installation,
            self.operation,
            self.destination,
            self.primary,
            self.isolation,
        ]
        .contains(&[0; 16])
            || [
                self.set,
                self.publication_digest,
                self.marker,
                self.monitor_key,
            ]
            .contains(&[0; 32])
            || self.recovery_epoch == 0
            || self.not_before_us == 0
            || self.not_before_us >= self.expires_us
            || self.query.len() > MAX_QUERY
            || [
                &self.neighbor_ip,
                &self.device,
                &self.section,
                &self.interface,
            ]
            .iter()
            .any(|s| s.is_empty() || s.len() > MAX_NAME || s.chars().any(char::is_control))
            || self.answers.len() as u64 != self.history_count.min(2)
            || self
                .answers
                .iter()
                .any(|a| a.time_ms == 0 || a.line == 0 || a.mtu == 0)
            || self
                .answers
                .windows(2)
                .any(|w| w[0].cycle <= w[1].cycle || w[0].time_ms <= w[1].time_ms)
        {
            return Err(Fault::Integrity);
        }
        self.input(false)?;
        self.input(true)?;
        Ok(())
    }

    pub fn signing_message(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut e = Encoder(Vec::new());
        e.record(60, 22);
        e.bytes(&self.installation);
        e.bytes(&self.set);
        e.bytes(&self.operation);
        e.bytes(&self.destination);
        e.bytes(&self.primary);
        e.bytes(&self.isolation);
        e.uint(self.recovery_epoch);
        e.uint(self.publication_counter);
        e.bytes(&self.publication_digest);
        e.bytes(&self.marker);
        e.uint(self.not_before_us);
        e.uint(self.expires_us);
        e.bytes(&self.monitor_key);
        e.uint(self.history_count);
        e.bytes(&self.query);
        for name in [
            &self.neighbor_ip,
            &self.device,
            &self.section,
            &self.interface,
        ] {
            e.bytes(name.as_bytes());
        }
        e.array(self.answers.len());
        for a in &self.answers {
            e.array(5);
            e.uint(a.cycle);
            e.uint(a.time_ms);
            e.uint(u64::from(a.verdict == Verdict::Drop));
            e.uint(a.line.into());
            e.uint(a.mtu);
        }
        let body = e.finish().map_err(|_| Fault::Oversize)?;
        if body.len() > MAX_PLAN - 64 {
            return Err(Fault::Oversize);
        }
        Ok([DOMAIN, &body].concat())
    }

    pub fn sign(&self, sign: impl FnOnce(&[u8]) -> Result<[u8; 64]>) -> Result<Vec<u8>> {
        let message = self.signing_message()?;
        let mut bytes = message[DOMAIN.len()..].to_vec();
        bytes.extend(sign(&message)?);
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> codec::Result<Self> {
        let mut d = Decoder::new(bytes)?;
        d.record(60, 22)?;
        let name = |d: &mut Decoder<'_>| {
            String::from_utf8(d.bytes(MAX_NAME)?.to_vec()).map_err(|_| codec::Error::Invalid)
        };
        let mut c = Controls {
            installation: d.fixed()?,
            set: d.fixed()?,
            operation: d.fixed()?,
            destination: d.fixed()?,
            primary: d.fixed()?,
            isolation: d.fixed()?,
            recovery_epoch: d.uint()?,
            publication_counter: d.uint()?,
            publication_digest: d.fixed()?,
            marker: d.fixed()?,
            not_before_us: d.uint()?,
            expires_us: d.uint()?,
            monitor_key: d.fixed()?,
            history_count: d.uint()?,
            query: d.bytes(MAX_QUERY)?.to_vec(),
            neighbor_ip: name(&mut d)?,
            device: name(&mut d)?,
            section: name(&mut d)?,
            interface: name(&mut d)?,
            answers: Vec::new(),
        };
        for _ in 0..d.array(2)? {
            if d.array(5)? != 5 {
                return Err(codec::Error::Invalid);
            }
            c.answers.push(Expected {
                cycle: d.uint()?,
                time_ms: d.uint()?,
                verdict: match d.uint()? {
                    0 => Verdict::Deliver,
                    1 => Verdict::Drop,
                    _ => return Err(codec::Error::Invalid),
                },
                line: d.uint()?.try_into().map_err(|_| codec::Error::Invalid)?,
                mtu: d.uint()?,
            });
        }
        d.finish()?;
        Ok(c)
    }
}

pub struct Plan {
    controls: Controls,
    digest: Digest,
    target: QueryTarget,
}

impl Plan {
    pub fn verify(signed: &[u8], approver: Digest) -> Result<Self> {
        if !(65..=MAX_PLAN).contains(&signed.len()) || approver == [0; 32] {
            return Err(Fault::Integrity);
        }
        let (bytes, signature) = signed.split_at(signed.len() - 64);
        UnparsedPublicKey::new(&ED25519, approver)
            .verify(&[DOMAIN, bytes].concat(), signature)
            .map_err(|_| Fault::Forbidden)?;
        let controls = Controls::decode(bytes).map_err(|_| Fault::Integrity)?;
        controls.validate()?;
        if controls.monitor_key == approver {
            return Err(Fault::Forbidden);
        }
        let digest = sha256(signed);
        let target = QueryTarget::new(QueryAction::Point, Some("verify-offline-v2"), &digest)?;
        Ok(Self {
            controls,
            digest,
            target,
        })
    }

    pub fn target(&self) -> &QueryTarget {
        &self.target
    }

    pub fn digest(&self) -> Digest {
        self.digest
    }

    pub fn request_count(&self) -> usize {
        super::read::requests(&self.controls).len()
    }

    pub fn controls(&self) -> &Controls {
        &self.controls
    }
}
