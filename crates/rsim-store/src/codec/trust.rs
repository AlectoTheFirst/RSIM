//! Record 14 contains the strict operational trust policy. Every address is
//! the exact pin name, including the proxy and SSH jump hosts in route order.
//! The caller verifies the policy digest against current independent approvals.
use super::{
    Digest, Error, MAX_PLAINTEXT, Result,
    cbor::{Decoder, Encoder},
    sha256,
};
use crate::{HaSetting, HostKeyPin};
use std::collections::{BTreeMap, BTreeSet};

const MAX_TARGETS: usize = 65_536;
const MAX_ROUTE: usize = 256;
const MAX_TEXT: usize = 65_536;
const STRICT: u64 = 1;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    Ssh,
    Tls,
}

impl Protocol {
    fn code(self) -> u64 {
        match self {
            Self::Ssh => 1,
            Self::Tls => 2,
        }
    }
}

#[derive(Clone)]
pub struct Target {
    pub endpoint: Digest,
    pub aliases: Vec<String>,
    pub ha: HaSetting,
    pub ca: Option<Digest>,
    pub pins: BTreeMap<(Protocol, String), String>,
    pub host_key: Option<HostKeyPin>,
    pub history: Digest,
}

pub struct Policy {
    pub revision: u64,
    pub targets: BTreeMap<String, Target>,
}

fn text(e: &mut Encoder, s: &str) -> Result<()> {
    if s.is_empty() || s.as_bytes().contains(&0) {
        return Err(Error::Invalid);
    }
    if s.len() > MAX_TEXT || e.0.len().saturating_add(s.len()) > MAX_PLAINTEXT {
        return Err(Error::Oversize);
    }
    e.bytes(s.as_bytes());
    Ok(())
}

fn read(d: &mut Decoder<'_>) -> Result<String> {
    let v = d.bytes(MAX_TEXT)?;
    if v.is_empty() || v.contains(&0) {
        return Err(Error::Invalid);
    }
    std::str::from_utf8(v)
        .map(str::to_owned)
        .map_err(|_| Error::Invalid)
}

fn check(target: &Target) -> Result<()> {
    if target.endpoint == [0; 32]
        || target.history == [0; 32]
        || target.ca == Some([0; 32])
        || target.aliases.len() > MAX_ROUTE
        || target.pins.is_empty()
        || target.pins.len() > MAX_ROUTE
        || target.aliases.iter().collect::<BTreeSet<_>>().len() != target.aliases.len()
        || target.host_key.as_ref().is_some_and(|host| host.port == 0)
    {
        return Err(Error::Invalid);
    }
    for ((protocol, _), pin) in &target.pins {
        if *protocol == Protocol::Tls
            && (pin.len() != 64
                || !pin
                    .bytes()
                    .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f')))
        {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

impl Policy {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.revision == 0 || self.targets.is_empty() || self.targets.len() > MAX_TARGETS {
            return Err(Error::Invalid);
        }
        let mut e = Encoder(Vec::new());
        e.record(14, 5);
        e.uint(self.revision);
        e.uint(STRICT);
        e.array(self.targets.len());
        for (device, t) in &self.targets {
            check(t)?;
            e.array(8);
            text(&mut e, device)?;
            e.bytes(&t.endpoint);
            e.bytes(&t.history);
            e.array(usize::from(t.ca.is_some()));
            if let Some(ca) = t.ca {
                e.bytes(&ca);
            }
            e.uint(match t.ha {
                HaSetting::None => 0,
                HaSetting::All => 1,
                HaSetting::One => 2,
            });
            e.array(t.aliases.len());
            for alias in &t.aliases {
                text(&mut e, alias)?;
            }
            e.array(usize::from(t.host_key.is_some()) * 4);
            if let Some(h) = &t.host_key {
                text(&mut e, &h.address)?;
                e.uint(u64::from(h.port));
                text(&mut e, &h.key_type)?;
                text(&mut e, &h.fingerprint)?;
            }
            e.array(t.pins.len());
            for ((protocol, name), key) in &t.pins {
                e.array(3);
                e.uint(protocol.code());
                text(&mut e, name)?;
                text(&mut e, key)?;
            }
        }
        e.finish()
    }

    pub fn decode(bytes: &[u8], revision: u64, digest: Digest) -> Result<Self> {
        if bytes.len() > MAX_PLAINTEXT {
            return Err(Error::Oversize);
        }
        if sha256(bytes) != digest {
            return Err(Error::Integrity);
        }
        let mut d = Decoder::new(bytes)?;
        d.record(14, 5)?;
        if revision == 0 || d.uint()? != revision || d.uint()? != STRICT {
            return Err(Error::Context);
        }
        let mut targets = BTreeMap::new();
        for _ in 0..d.array(MAX_TARGETS)? {
            if d.array(8)? != 8 {
                return Err(Error::Invalid);
            }
            let device = read(&mut d)?;
            if targets
                .last_key_value()
                .is_some_and(|(id, _)| id >= &device)
            {
                return Err(Error::Invalid);
            }
            let endpoint = d.fixed()?;
            let history = d.fixed()?;
            let ca = (d.array(1)? == 1).then(|| d.fixed()).transpose()?;
            let ha = match d.uint()? {
                0 => HaSetting::None,
                1 => HaSetting::All,
                2 => HaSetting::One,
                _ => return Err(Error::Invalid),
            };
            let mut aliases = Vec::new();
            for _ in 0..d.array(MAX_ROUTE)? {
                aliases.push(read(&mut d)?);
            }
            let host_key = match d.array(4)? {
                0 => None,
                4 => Some(HostKeyPin {
                    address: read(&mut d)?,
                    port: u16::try_from(d.uint()?).map_err(|_| Error::Invalid)?,
                    key_type: read(&mut d)?,
                    fingerprint: read(&mut d)?,
                }),
                _ => return Err(Error::Invalid),
            };
            let mut pins = BTreeMap::new();
            for _ in 0..d.array(MAX_ROUTE)? {
                if d.array(3)? != 3 {
                    return Err(Error::Invalid);
                }
                let protocol = match d.uint()? {
                    1 => Protocol::Ssh,
                    2 => Protocol::Tls,
                    _ => return Err(Error::Unsupported),
                };
                let k = (protocol, read(&mut d)?);
                if pins.last_key_value().is_some_and(|(prior, _)| prior >= &k) {
                    return Err(Error::Invalid);
                }
                pins.insert(k, read(&mut d)?);
            }
            let t = Target {
                endpoint,
                history,
                ca,
                ha,
                aliases,
                host_key,
                pins,
            };
            check(&t)?;
            targets.insert(device, t);
        }
        d.finish()?;
        if targets.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(Self { revision, targets })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_policy_roundtrip_requires_exact_approval() {
        let target = Target {
            endpoint: [1; 32],
            aliases: vec!["alias".into()],
            ha: HaSetting::One,
            ca: Some([2; 32]),
            pins: BTreeMap::from([
                (
                    (Protocol::Ssh, "jump.example:22".into()),
                    "test SSH public key".into(),
                ),
                (
                    (Protocol::Tls, "jump.example:22>192.0.2.1:443".into()),
                    "a1".repeat(32),
                ),
            ]),
            host_key: None,
            history: [3; 32],
        };
        let mut policy = Policy {
            revision: 2,
            targets: BTreeMap::from([("dev".into(), target)]),
        };
        let bytes = policy.encode().unwrap();
        assert_eq!(&bytes[..5], &[0x85, 14, 2, 2, 1]);
        let digest = sha256(&bytes);
        let reopened = Policy::decode(&bytes, 2, digest).unwrap();
        assert_eq!(reopened.encode().unwrap(), bytes);
        assert!(Policy::decode(&bytes, 1, digest).is_err());
        assert!(Policy::decode(&bytes, 2, [7; 32]).is_err());
        for len in 0..bytes.len() {
            let short = &bytes[..len];
            assert!(Policy::decode(short, 2, sha256(short)).is_err());
        }
        let mut relaxed = bytes.clone();
        relaxed[4] = 0;
        assert!(Policy::decode(&relaxed, 2, sha256(&relaxed)).is_err());
        let mut trailing = bytes;
        trailing.push(0);
        assert!(Policy::decode(&trailing, 2, sha256(&trailing)).is_err());
        policy
            .targets
            .get_mut("dev")
            .unwrap()
            .aliases
            .push("alias".into());
        assert!(policy.encode().is_err());
    }
}
