use crate::offline::{self, Result, failed};
use rsim_inventory::{
    backup::{Package, Receipt, SetTrust},
    custody::{
        self, Approval, ApprovalPolicy, Binding, Custodian, FileProvider, Inventory, KeyRef,
        OfflineDevice, Pin, Provider, Purpose, Recipient, RecoveryOperation, ReleaseDevice,
        ReleaseRequest, Status,
    },
    recovery::import::handoff::{RELEASE, Target},
    rotation::Current,
    runtime::{Bootstrap, Manifest, MountConfig, Version},
    security::{Digest, Fault, InstallationId, InstanceId, OperationId, Position},
};
use rsim_store::{
    codec::{Generation, Scope, WrappedGeneration},
    immutable::{self, Access, Store},
    parts,
};
use serde::Deserialize;
use std::{
    fs::{self, File, Permissions},
    io::Read,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const ROOT: &str = "/var/lib/rsim/archive";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approver {
    id: [u8; 16],
    key: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    target: Target,
    source: Manifest,
    successor: Manifest,
    keys: MountConfig,
    custody: MountConfig,
    recipient: [u8; 16],
    recovery: Version,
    public_key: [u8; 32],
    signing_key: [u8; 32],
    archive_key: [u8; 32],
    custodians: Vec<Approver>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    set: Vec<u8>,
    escrow: Vec<u8>,
    signatures: Vec<Vec<u8>>,
}

impl Settings {
    fn approvals(&self) -> Result<(Receipt, ApprovalPolicy, Vec<Approval>)> {
        use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
        let file = File::from(
            openat2(
                CWD,
                "/run/rsim/approval/release.json",
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS,
            )
            .map_err(failed)?,
        );
        if !file.metadata().map_err(failed)?.is_file() {
            return Err(Fault::Integrity);
        }
        let mut bytes = Vec::new();
        file.take(8193).read_to_end(&mut bytes).map_err(failed)?;
        if bytes.len() > 8192 {
            return Err(Fault::Oversize);
        }
        let input: Evidence = serde_json::from_slice(&bytes).map_err(failed)?;
        let custodians: Vec<_> = self
            .custodians
            .iter()
            .map(|u| Custodian {
                id: InstanceId(u.id),
                verification_key: u.key,
            })
            .collect();
        let policy = match custodians.as_slice() {
            [owner] if owner.verification_key == self.target.owner => ApprovalPolicy::Owner(*owner),
            [a, b] => ApprovalPolicy::Enterprise([*a, *b]),
            _ => return Err(Fault::Forbidden),
        };
        if input.signatures.len() != custodians.len() {
            return Err(Fault::Forbidden);
        }
        let approvals = custodians
            .iter()
            .zip(input.signatures)
            .map(|(who, s)| {
                Ok(Approval {
                    signer: who.id,
                    signature: s.try_into().map_err(failed)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let receipt = Receipt {
            set: input.set.try_into().map_err(failed)?,
            escrow: input.escrow.try_into().map_err(failed)?,
        };
        Ok((receipt, policy, approvals))
    }

    fn request(&self) -> ReleaseRequest {
        let t = &self.target;
        ReleaseRequest {
            installation: InstallationId(t.site),
            operation: OperationId(t.operation),
            destination: InstanceId(t.primary),
            set: Digest(t.set),
            purpose: if t.drill {
                RecoveryOperation::Drill
            } else {
                RecoveryOperation::ReplaceSite
            },
            nonce: t.nonce,
            expires_at: t.expires_at,
        }
    }

    fn recovery_pin(&self) -> Pin {
        Pin {
            key: KeyRef {
                installation: InstallationId(self.target.site),
                purpose: Purpose::Recovery,
                recipient: InstanceId(self.recipient),
                id: self.recovery.id,
                version: self.recovery.version,
            },
            fingerprint: Digest(self.recovery.fingerprint),
        }
    }

    fn provider(&self) -> Result<FileProvider> {
        if self.keys.path != Path::new("/run/rsim/keys")
            || self.custody.path != Path::new("/var/lib/rsim/custody")
            || self.keys.owner != RELEASE
            || self.custody.owner != RELEASE
            || self.keys.mount_id == self.custody.mount_id
        {
            return Err(Fault::Forbidden);
        }
        let mut inventory = Inventory::new(InstallationId(self.target.site));
        for manifest in [&self.source, &self.successor] {
            if manifest.site != self.target.site
                || manifest.publication_key != self.target.publication_key
                || manifest.registry_key != self.target.registry_key
            {
                return Err(Fault::Integrity);
            }
            manifest.config(self.keys.clone().into(), ROOT.into(), None)?;
            let pins = manifest.roots();
            for pin in [pins.store, pins.index, pins.registry, pins.naming] {
                inventory.register(pin, Status::ReadOnly).map_err(failed)?;
            }
        }
        FileProvider::open(self.keys.clone().into(), inventory).map_err(failed)
    }
}

type Secret = Zeroizing<[u8; 32]>;
struct Reader<'a> {
    keys: &'a FileProvider,
    target: &'a Target,
    manifest: &'a Manifest,
    index: Secret,
    registry: Secret,
    naming: Secret,
    budget: parts::Request,
    decoder: parts::Decoder,
}

impl<'a> Reader<'a> {
    fn open(
        keys: &'a FileProvider,
        target: &'a Target,
        manifest: &'a Manifest,
        root: &Store,
    ) -> Result<Self> {
        let pins = manifest.roots();
        let unwrap = |pin: Pin, entry: Bootstrap| -> Result<Secret> {
            target.check().map_err(failed)?;
            let bytes = root.envelope(entry.envelope).map_err(failed)?;
            let material = keys
                .unwrap(
                    pin.key,
                    Binding {
                        object: entry.id,
                        version: 1,
                    },
                    &bytes,
                )
                .map_err(failed)?;
            Ok(material.with_bytes(|k| Zeroizing::new(*k)))
        };
        let index = unwrap(pins.index, manifest.index)?;
        let registry = unwrap(pins.registry, manifest.registry)?;
        let naming = keys
            .with_naming_key(pins.naming.key, |k| Zeroizing::new(*k))
            .map_err(failed)?;
        let budget = parts::Budget::new(640 << 20, 64 << 20, 1)
            .map_err(failed)?
            .request(512 << 20)
            .map_err(failed)?;
        let decoder = parts::Decoder::installed("/usr/local/bin/rsim-table-decoder".into())
            .map_err(failed)?;
        Ok(Self {
            keys,
            target,
            manifest,
            index,
            registry,
            naming,
            budget,
            decoder,
        })
    }
    fn access(&self) -> Result<Current<'_, Self>> {
        Current::new(
            self,
            self.keys,
            self.manifest.roots().store.key,
            [self.manifest.generation],
        )
    }
}
impl Access for Reader<'_> {
    fn check(&self) -> immutable::Result<()> {
        self.target
            .check()
            .map_err(|_| immutable::Error::Authority)?;
        let pins = self.manifest.roots();
        for pin in [pins.index, pins.registry, pins.naming] {
            self.keys
                .validate(pin.key)
                .map_err(|_| immutable::Error::Authority)?;
        }
        Ok(())
    }
    fn generation(&self, scope: Scope, id: [u8; 32]) -> immutable::Result<Generation<'_>> {
        self.check()?;
        let secret = match scope {
            Scope::IndexBootstrap if id == self.manifest.index.id => &self.index,
            Scope::RegistryBootstrap if id == self.manifest.registry.id => &self.registry,
            _ => return Err(immutable::Error::Authority),
        };
        Ok(Generation::new(self.manifest.site, id, scope, secret)?)
    }
    fn validate(&self, _: &WrappedGeneration) -> immutable::Result<()> {
        Err(immutable::Error::Authority)
    }
    fn naming_key(&self) -> immutable::Result<&[u8; 32]> {
        self.check()?;
        Ok(&self.naming)
    }
    fn table_reader(&self) -> immutable::Result<(&parts::Request, &parts::Decoder)> {
        self.check()?;
        Ok((&self.budget, &self.decoder))
    }
}

pub(super) fn run() -> Result<()> {
    let p = offline::profile("key-release", RELEASE)?;
    let config: Settings = serde_json::from_value(p.settings.clone()).map_err(failed)?;
    let target = &config.target;
    offline::check(&p, target)?;
    let (receipt, policy, approvals) = config.approvals()?;
    let keys = config.provider()?;
    let store = Store::open(Path::new(ROOT)).map_err(failed)?;
    let pin = config.recovery_pin();
    let trust = SetTrust {
        recipient: Recipient::new(pin.key, config.public_key).map_err(failed)?,
        signing_key: config.signing_key,
        archive_key: config.archive_key,
        digest: target.set,
        sequence: target.sequence,
    };
    let package = Package::authenticate(&store, &trust, &receipt)?;
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|_| custody::Error::Denied)
    };
    let request = config.request();
    let device = OfflineDevice::open(
        config.custody.clone().into(),
        pin,
        policy,
        request.destination,
        now,
    )
    .map_err(failed)?;
    let released = device
        .release(request, std::slice::from_ref(package.escrow()), &approvals)
        .map_err(failed)?;
    let [key] = released.as_slice() else {
        return Err(Fault::Integrity);
    };
    let prior = Reader::open(&keys, target, &config.source, &store)?;
    let access = prior.access()?;
    let previous = Position {
        revision: target.counter - 1,
        digest: Digest(target.parent),
    };
    let verified = package.inspect(key, &config.source.trust(), previous, &access)?;
    let next = Reader::open(&keys, target, &config.successor, &store)?;
    let next_access = next.access()?;
    let successor = store
        .verify(
            &config.successor.trust(),
            &next_access,
            target.counter,
            target.successor,
        )
        .map_err(failed)?;
    // Bind only after the complete first pass. A stale socket blocks reuse.
    let listener = UnixListener::bind(offline::SOCKET).map_err(failed)?;
    fs::set_permissions(offline::SOCKET, Permissions::from_mode(0o660)).map_err(failed)?;
    listener.set_nonblocking(true).map_err(failed)?;
    let socket = offline::wait(target, || listener.accept().map(|(s, _)| s))?;
    offline::check(&p, target)?;
    target
        .send(socket, &verified, &successor, &next_access)
        .map_err(failed)
}
