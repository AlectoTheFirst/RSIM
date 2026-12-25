use super::*;
use rsim_inventory::{
    Db,
    device_trust::{self, Candidate, Identity, Transport, Update},
    lease::Lease,
    security::{Digest as TrustDigest, InstanceId},
};
use rsim_store::codec::trust::{self, Protocol};
use rsim_store::{Class, Format, HaSetting, HostKeyPin};
use std::sync::Arc;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub struct Rules {
    pub classifier: Digest,
    pub extractor: Digest,
}

fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

impl Rules {
    pub(super) fn section(&self, device: &Device, s: &SectionSpec) -> (Digest, Digest) {
        let mut class = b"rsim.classifier.v2\0".to_vec();
        class.extend_from_slice(&self.classifier);
        for value in [device.vendor.name(), s.name, s.command.as_str()] {
            field(&mut class, value.as_bytes());
        }
        class.push(match s.class {
            Class::Configuration => 1,
            Class::Observation => 2,
            Class::Volatile => 3,
        });
        class.push(match s.format {
            Format::Json => 1,
            Format::Text => 2,
        });
        class.push(u8::from(s.optional));
        for patterns in [s.volatile, s.keep] {
            class.extend_from_slice(&(patterns.len() as u64).to_be_bytes());
            for value in patterns {
                field(&mut class, value.as_bytes());
            }
        }
        let mut extract = b"rsim.extractor.v2\0".to_vec();
        extract.extend_from_slice(&self.extractor);
        for extractor in s.extracts {
            let table = extractor.table();
            field(&mut extract, table.name.as_bytes());
            extract.extend_from_slice(&table.version.to_be_bytes());
        }
        (sha256(&class), sha256(&extract))
    }
}

/// One approved target. The exact route includes its jump names, ports,
/// credentials by logical name and the proxy endpoint, never a proxy password.
#[derive(Clone)]
pub struct Approval {
    pub endpoint: Digest,
    pub aliases: Vec<String>,
    pub ha: HaSetting,
    pub ca: Option<Digest>,
    pub pins: BTreeMap<(PinKind, String), String>,
    pub host_key: Option<HostKeyPin>,
    pub history: Digest,
}

impl Approval {
    pub fn endpoint(device: &Device) -> Digest {
        let mut v = b"rsim.endpoint.v2\0".to_vec();
        for field_value in [&device.id, &device.address, &device.credential] {
            field(&mut v, field_value.as_bytes());
        }
        field(&mut v, device.vendor.name().as_bytes());
        field(
            &mut v,
            device.site.as_deref().unwrap_or_default().as_bytes(),
        );
        field(&mut v, device.capture_bgp.name().as_bytes());
        if let Some(proxy) = &device.route.proxy {
            v.push(match proxy {
                crate::Proxy::Http { .. } => 1,
                crate::Proxy::Socks5 { .. } => 2,
            });
            field(&mut v, proxy.address().as_bytes());
        } else {
            v.push(0);
        }
        for jump in &device.route.jumps {
            field(&mut v, jump.address.as_bytes());
            field(&mut v, jump.credential.as_bytes());
            v.push(u8::from(jump.algorithms == crate::Algorithms::Modern));
        }
        sha256(&v)
    }
}

pub struct Policy {
    pub(super) revision: u64,
    targets: BTreeMap<String, Approval>,
    trust: Arc<TrustStore>,
    digest: Digest,
}

fn transport(kind: PinKind) -> Transport {
    match kind {
        PinKind::Ssh => Transport::Ssh,
        PinKind::Tls => Transport::Tls,
    }
}

fn record(revision: u64, targets: &BTreeMap<String, Approval>) -> trust::Policy {
    let targets = targets
        .iter()
        .map(|(device, a)| {
            let pins = a
                .pins
                .iter()
                .map(|((kind, name), key)| {
                    let protocol = match kind {
                        PinKind::Ssh => Protocol::Ssh,
                        PinKind::Tls => Protocol::Tls,
                    };
                    ((protocol, name.clone()), key.clone())
                })
                .collect();
            (
                device.clone(),
                trust::Target {
                    endpoint: a.endpoint,
                    aliases: a.aliases.clone(),
                    ha: a.ha,
                    ca: a.ca,
                    pins,
                    host_key: a.host_key.clone(),
                    history: a.history,
                },
            )
        })
        .collect();
    trust::Policy { revision, targets }
}

impl Policy {
    pub fn new(revision: u64, targets: BTreeMap<String, Approval>) -> Result<Self> {
        let mut pins = BTreeMap::new();
        for a in targets.values() {
            for (id, key) in &a.pins {
                if pins
                    .insert(id.clone(), key.clone())
                    .is_some_and(|prior| prior != *key)
                {
                    return Err(Fault::Integrity);
                }
            }
        }
        let digest = sha256(&Zeroizing::new(
            record(revision, &targets).encode().map_err(integrity)?,
        ));
        Ok(Self {
            revision,
            targets,
            trust: Arc::new(TrustStore::approved(pins)),
            digest,
        })
    }

    /// Resolve a current policy from an independently approved digest and exact identity.
    pub async fn load(
        db: &Db,
        lease: &Lease,
        identity: Identity,
        digest: Digest,
        access: &impl Access,
        inventory_version: u64,
    ) -> Result<Self> {
        let record = device_trust::load(
            db,
            lease,
            identity,
            TrustDigest(digest),
            access,
            inventory_version,
        )
        .await?;
        let policy = Self::from_record(record, digest)?;
        lease.check()?;
        Ok(policy)
    }

    /// Check a proposed policy against its independently supplied digest.
    /// The live collector still loads the approved record under a lease.
    pub fn from_record(record: trust::Policy, digest: Digest) -> Result<Self> {
        let targets = record
            .targets
            .into_iter()
            .map(|(device, t)| {
                let pins = t
                    .pins
                    .into_iter()
                    .map(|((protocol, name), key)| {
                        let kind = match protocol {
                            Protocol::Ssh => PinKind::Ssh,
                            Protocol::Tls => PinKind::Tls,
                        };
                        ((kind, name), key)
                    })
                    .collect();
                (
                    device,
                    Approval {
                        endpoint: t.endpoint,
                        aliases: t.aliases,
                        ha: t.ha,
                        ca: t.ca,
                        pins,
                        host_key: t.host_key,
                        history: t.history,
                    },
                )
            })
            .collect();
        let policy = Self::new(record.revision, targets)?;
        if policy.digest() != digest {
            return Err(Fault::Integrity);
        }
        Ok(policy)
    }

    pub(super) async fn verify(
        &self,
        db: &Db,
        lease: &Lease,
        access: &impl Access,
        inventory_version: u64,
    ) -> Result<()> {
        let (device, a) = self.targets.first_key_value().ok_or(Fault::Forbidden)?;
        let ((kind, name), _) = a.pins.first_key_value().ok_or(Fault::Forbidden)?;
        let identity = Identity::for_pin(device, transport(*kind), name, TrustDigest(a.endpoint));
        device_trust::load(
            db,
            lease,
            identity,
            TrustDigest(self.digest),
            access,
            inventory_version,
        )
        .await?;
        lease.check()
    }

    /// Seal one exact enrollment or replacement. The approver and job must
    /// authorize this same candidate before device_trust::commit can install it.
    pub fn candidate(
        &self,
        prior: Option<&Self>,
        inventory_version: u64,
        approver: InstanceId,
        generation: &codec::Generation<'_>,
    ) -> Result<Candidate> {
        if prior.map_or(0, |p| p.revision).checked_add(1) != Some(self.revision) {
            return Err(Fault::Forbidden);
        }
        let mut update = None;
        if let Some(previous) = prior {
            for (device, old) in &previous.targets {
                let current = self.targets.get(device).ok_or(Fault::Forbidden)?;
                if old.endpoint != current.endpoint
                    || old.pins.keys().any(|k| !current.pins.contains_key(k))
                {
                    return Err(Fault::Forbidden);
                }
            }
        }
        for (device, a) in &self.targets {
            let previous = prior.and_then(|p| p.targets.get(device));
            for ((kind, name), key) in &a.pins {
                let old = previous.and_then(|t| t.pins.get(&(*kind, name.clone())));
                if old == Some(key) {
                    continue;
                }
                if update.is_some() || previous.is_some_and(|t| t.history == a.history) {
                    return Err(Fault::Forbidden);
                }
                update = Some(Update {
                    identity: Identity::for_pin(
                        device,
                        transport(*kind),
                        name,
                        TrustDigest(a.endpoint),
                    ),
                    inventory_version,
                    previous_pin: old.map(|pin| TrustDigest(sha256(pin.as_bytes()))),
                    approved_pin: TrustDigest(sha256(key.as_bytes())),
                    previous_policy: prior.map(|p| TrustDigest(p.digest)),
                    history: TrustDigest(a.history),
                    approver,
                });
            }
        }
        Candidate::seal(
            update.ok_or(Fault::Forbidden)?,
            &record(self.revision, &self.targets),
            generation,
        )
    }

    pub fn digest(&self) -> Digest {
        self.digest
    }
    pub fn pins(&self) -> Arc<TrustStore> {
        self.trust.clone()
    }

    pub(super) fn for_device(&self, device: &Device) -> Result<&Approval> {
        let a = self.targets.get(&device.id).ok_or(Fault::Forbidden)?;
        if a.endpoint != Approval::endpoint(device) {
            return Err(Fault::Forbidden);
        }
        let route = &device.route;
        for (i, jump) in route.jumps.iter().enumerate() {
            let name = route.pin_name(
                i,
                jump.address.strip_prefix("ssh://").unwrap_or(&jump.address),
            );
            if !a.pins.contains_key(&(PinKind::Ssh, name)) {
                return Err(Fault::Forbidden);
            }
        }
        let (kind, address) = if device.vendor.ssh() {
            (
                PinKind::Ssh,
                device
                    .address
                    .strip_prefix("ssh://")
                    .unwrap_or(&device.address),
            )
        } else {
            (
                PinKind::Tls,
                device
                    .address
                    .strip_prefix("https://")
                    .unwrap_or(&device.address),
            )
        };
        let name = route.pin_name(route.jumps.len(), address);
        if !a.pins.contains_key(&(kind, name)) {
            return Err(Fault::Forbidden);
        }
        #[cfg(feature = "ssh")]
        if device.vendor.ssh()
            && (a.host_key.is_none() || self.trust.ssh_host_key(device) != a.host_key)
        {
            return Err(Fault::Forbidden);
        }
        #[cfg(not(feature = "ssh"))]
        if device.vendor.ssh() {
            return Err(Fault::Forbidden);
        }
        Ok(a)
    }

    /// The proposal is inert until the authority witnesses its exact digest.
    pub fn propose_replacement(
        &self,
        replacement: &Replacement,
        inventory_version: u64,
        approver: InstanceId,
        generation: &codec::Generation<'_>,
    ) -> Result<(Self, Candidate)> {
        let next = self.replaced(replacement)?;
        let candidate = next.candidate(Some(self), inventory_version, approver, generation)?;
        Ok((next, candidate))
    }

    fn replaced(&self, replacement: &Replacement) -> Result<Self> {
        if replacement.old == replacement.new
            || replacement.new.is_empty()
            || replacement.history == [0; 32]
        {
            return Err(Fault::Forbidden);
        }
        let mut targets = self.targets.clone();
        let approval = targets
            .get_mut(&replacement.device)
            .ok_or(Fault::Forbidden)?;
        let key = approval
            .pins
            .get_mut(&(replacement.kind, replacement.address.clone()))
            .ok_or(Fault::Forbidden)?;
        if *key != replacement.old || approval.history == replacement.history {
            return Err(Fault::Forbidden);
        }
        *key = replacement.new.clone();
        approval.history = replacement.history;
        approval.host_key = replacement.host_key.clone();
        Self::new(
            self.revision.checked_add(1).ok_or(Fault::Integrity)?,
            targets,
        )
    }
}

pub struct Replacement {
    pub device: String,
    pub kind: PinKind,
    pub address: String,
    pub old: String,
    pub new: String,
    pub host_key: Option<HostKeyPin>,
    pub history: Digest,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEFAULT_INTERVAL, Vendor};
    #[test]
    fn exact_pin_replacement_is_atomic_and_a_changed_endpoint_stays_blocked() {
        let mut d = Device {
            id: "site".into(),
            vendor: Vendor::Unifi,
            address: "192.0.2.1:443".into(),
            route: Default::default(),
            site: None,
            credential: "test".into(),
            interval: DEFAULT_INTERVAL,
            capture_bgp: Default::default(),
        };
        let approved = "ab".repeat(32);
        let replacement = "cd".repeat(32);
        let previous = Policy::new(
            1,
            BTreeMap::from([(
                d.id.clone(),
                Approval {
                    endpoint: Approval::endpoint(&d),
                    aliases: Vec::new(),
                    ha: HaSetting::None,
                    ca: Some([7; 32]),
                    pins: BTreeMap::from([((PinKind::Tls, d.address.clone()), approved.clone())]),
                    host_key: None,
                    history: [8; 32],
                },
            )]),
        )
        .unwrap();
        let change = Replacement {
            device: d.id.clone(),
            kind: PinKind::Tls,
            address: d.address.clone(),
            old: approved.clone(),
            new: replacement.clone(),
            host_key: None,
            history: [9; 32],
        };
        let pins = previous.pins();
        assert!(pins.replace(PinKind::Tls, &d.address).is_err());
        assert!(pins.check(PinKind::Tls, &d.address, &replacement).is_err());
        assert!(
            pins.check(PinKind::Tls, "192.0.2.2:443", &replacement)
                .is_err()
        );
        assert!(pins.check(PinKind::Ssh, &d.address, &approved).is_err());
        let next = previous.replaced(&change).unwrap();
        assert_eq!(next.revision, 2);
        assert_ne!(previous.digest(), next.digest());
        assert!(next.replaced(&change).is_err());
        pins.check(PinKind::Tls, &d.address, &approved).unwrap();
        assert!(
            next.pins()
                .check(PinKind::Tls, &d.address, &approved)
                .is_err()
        );
        next.pins()
            .check(PinKind::Tls, &d.address, &replacement)
            .unwrap();
        next.for_device(&d).unwrap();
        d.address = "192.0.2.2:443".into();
        assert!(next.for_device(&d).is_err());
    }
}
