use super::*;
use rsim_inventory::{
    authority::{read_frame, write_frame},
    installation::link::Link,
    runtime::{Keys, Runtime},
};
use rsim_store::{
    codec::{Generation, Scope, WrappedGeneration, cbor::Decoder},
    immutable, parts,
};
use std::{os::unix::net::UnixStream, time::Duration};

struct Offline {
    keys: Keys,
    scope: ReaderScope,
}

impl Access for Offline {
    fn check(&self) -> immutable::Result<()> {
        self.keys.check()
    }
    fn generation(&self, scope: Scope, id: Digest) -> immutable::Result<Generation<'_>> {
        self.keys.generation(scope, id)
    }
    fn validate(&self, entry: &WrappedGeneration) -> immutable::Result<()> {
        self.keys.validate(entry)
    }
    fn naming_key(&self) -> immutable::Result<&Digest> {
        self.keys.naming_key()
    }
    fn table_reader(&self) -> immutable::Result<(&parts::Request, &parts::Decoder)> {
        self.keys.table_reader()
    }
}
impl Reader for Offline {
    fn scope(&self) -> ReaderScope {
        self.scope
    }
}

pub async fn verify_remote(
    link: &mut Link,
    plan: &Plan,
    runtime: &Runtime,
    scope: ReaderScope,
    monitor: &mut impl Monitor,
) -> Result<Evidence> {
    batch(
        &mut Session::Remote(link),
        "",
        plan,
        runtime,
        scope,
        monitor,
    )
    .await
}

/// Run the same signed batch under a local recovery authority.
pub async fn verify_runtime(
    control: &mut Recovery<'_, '_>,
    token: &str,
    plan: &Plan,
    runtime: &Runtime,
    scope: ReaderScope,
    monitor: &mut impl Monitor,
) -> Result<Evidence> {
    batch(
        &mut Session::Local(control),
        token,
        plan,
        runtime,
        scope,
        monitor,
    )
    .await
}

async fn batch(
    session: &mut Session<'_, '_, '_>,
    token: &str,
    plan: &Plan,
    runtime: &Runtime,
    scope: ReaderScope,
    monitor: &mut impl Monitor,
) -> Result<Evidence> {
    run(
        session,
        token,
        plan,
        scope,
        |permit| {
            let (store, keys) = runtime.verification_reader(permit, plan.target())?;
            Ok((store, Arc::new(Offline { keys, scope })))
        },
        monitor,
    )
    .await
}

pub struct IsolationMonitor {
    key: Digest,
    uid: u32,
}

fn lost<T>(_: T) -> Fault {
    Fault::Authority
}

impl IsolationMonitor {
    pub fn new(key: Digest, uid: u32) -> Result<Self> {
        if key == [0; 32] || [0, 65524, 65525].contains(&uid) {
            return Err(Fault::Forbidden);
        }
        Ok(Self { key, uid })
    }
}

impl Challenge {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder(Vec::new());
        e.record(77, 13);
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
        e.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Decoder::new(bytes).map_err(lost)?;
        r.record(77, 13).map_err(lost)?;
        let value = Self {
            nonce: r.fixed().map_err(lost)?,
            plan: r.fixed().map_err(lost)?,
            operation: r.fixed().map_err(lost)?,
            destination: r.fixed().map_err(lost)?,
            isolation: r.fixed().map_err(lost)?,
            reader: r.fixed().map_err(lost)?,
            boot: r.fixed().map_err(lost)?,
            previous: r.fixed().map_err(lost)?,
            checkpoint: Checkpoint {
                position: r.uint().map_err(lost)?,
                digest: r.fixed().map_err(lost)?,
            },
            answers: r.fixed().map_err(lost)?,
        };
        r.finish().map_err(lost)?;
        Ok(value)
    }
}
impl Observation {
    pub fn encode(&self) -> Vec<u8> {
        let c = self.counters;
        let mut e = Encoder(Vec::new());
        e.record(78, 13);
        for n in [
            c.time_us,
            c.sequence,
            c.isolated.into(),
            c.public_listeners,
            c.device,
            c.identity,
            c.git,
            c.webhook,
            c.audit_delivery,
            c.other_egress,
        ] {
            e.uint(n);
        }
        e.bytes(&self.signature);
        e.0
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Decoder::new(bytes).map_err(lost)?;
        r.record(78, 13).map_err(lost)?;
        let counters = Counters {
            time_us: r.uint().map_err(lost)?,
            sequence: r.uint().map_err(lost)?,
            isolated: match r.uint().map_err(lost)? {
                0 => false,
                1 => true,
                _ => return Err(Fault::Integrity),
            },
            public_listeners: r.uint().map_err(lost)?,
            device: r.uint().map_err(lost)?,
            identity: r.uint().map_err(lost)?,
            git: r.uint().map_err(lost)?,
            webhook: r.uint().map_err(lost)?,
            audit_delivery: r.uint().map_err(lost)?,
            other_egress: r.uint().map_err(lost)?,
        };
        let signature = r.fixed().map_err(lost)?;
        r.finish().map_err(lost)?;
        Ok(Self {
            counters,
            signature,
        })
    }
}
impl Monitor for IsolationMonitor {
    fn verification_key(&self) -> Digest {
        self.key
    }
    fn observe(&mut self, challenge: &Challenge) -> Result<Observation> {
        let mut peer = UnixStream::connect("/run/rsim/control/monitor.sock").map_err(lost)?;
        if rustix::net::sockopt::socket_peercred(&peer)
            .map_err(lost)?
            .uid
            .as_raw()
            != self.uid
        {
            return Err(Fault::Forbidden);
        }
        let limit = Some(Duration::from_secs(2));
        peer.set_read_timeout(limit).map_err(lost)?;
        peer.set_write_timeout(limit).map_err(lost)?;
        write_frame(&mut peer, &challenge.encode())?;
        Observation::decode(&read_frame(&mut peer)?.ok_or(Fault::Authority)?)
    }
}

impl Evidence {
    /// Decode the bounded receipt from the pinned reader. The controller
    /// must still check the plan, release and independent witness signature.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Decoder::new(bytes).map_err(lost)?;
        r.record(62, 19).map_err(lost)?;
        let value = Self {
            installation: r.fixed().map_err(lost)?,
            set: r.fixed().map_err(lost)?,
            operation: r.fixed().map_err(lost)?,
            destination: r.fixed().map_err(lost)?,
            plan: r.fixed().map_err(lost)?,
            publication_counter: r.uint().map_err(lost)?,
            publication_digest: r.fixed().map_err(lost)?,
            marker: r.fixed().map_err(lost)?,
            time_us: r.uint().map_err(lost)?,
            checkpoint: Checkpoint {
                position: r.uint().map_err(lost)?,
                digest: r.fixed().map_err(lost)?,
            },
            answers: r.fixed().map_err(lost)?,
            monitor: r.fixed().map_err(lost)?,
            revocation: r.fixed().map_err(lost)?,
            allowed: r.uint().map_err(lost)?,
            denied: r.uint().map_err(lost)?,
            egress: r.uint().map_err(lost)?,
        };
        r.finish().map_err(lost)?;
        if value.encode() != bytes {
            return Err(Fault::Integrity);
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_transport_preserves_egress_and_rejects_trailing_data() {
        let sample = Observation {
            counters: Counters {
                time_us: 11,
                sequence: 12,
                isolated: true,
                public_listeners: 0,
                device: 1,
                identity: 2,
                git: 3,
                webhook: 4,
                audit_delivery: 5,
                other_egress: 6,
            },
            signature: [19; 64],
        };
        let challenge = Challenge {
            nonce: [1; 32],
            plan: [2; 32],
            operation: [3; 16],
            destination: [4; 16],
            isolation: [5; 16],
            reader: [6; 16],
            boot: [7; 16],
            previous: [8; 32],
            checkpoint: Checkpoint {
                position: 9,
                digest: [9; 32],
            },
            answers: [10; 32],
        };
        let mut request = challenge.encode();
        let mut response = sample.encode();
        let restored = Observation::decode(&response).unwrap();
        assert_eq!(restored.signature, sample.signature);
        assert_eq!(
            Challenge::decode(&request)
                .unwrap()
                .message(restored.counters),
            challenge.message(sample.counters)
        );
        request.push(0);
        response.push(0);
        assert!(Challenge::decode(&request).is_err());
        assert!(Observation::decode(&response).is_err());
    }

    #[test]
    fn receipt_preserves_the_cut_and_revocation_and_requires_a_complete_frame() {
        let receipt = Evidence {
            installation: [1; 16],
            set: [2; 32],
            operation: [3; 16],
            destination: [4; 16],
            plan: [5; 32],
            publication_counter: 6,
            publication_digest: [7; 32],
            marker: [8; 32],
            time_us: 9,
            checkpoint: Checkpoint {
                position: 10,
                digest: [11; 32],
            },
            answers: [12; 32],
            monitor: [13; 32],
            revocation: [14; 32],
            allowed: 5,
            denied: 2,
            egress: 0,
        };
        let mut wire = receipt.encode();
        let restored = Evidence::decode(&wire).unwrap();
        assert_eq!(restored.digest(), receipt.digest());
        assert_eq!(restored.marker, receipt.marker);
        assert_eq!(restored.revocation, receipt.revocation);
        assert!(Evidence::decode(&wire[..wire.len() - 1]).is_err());
        wire.push(0);
        assert!(Evidence::decode(&wire).is_err());
    }
}
