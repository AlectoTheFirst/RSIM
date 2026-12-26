use super::*;
use crate::installation::{QueryTarget, Verification};

enum Guard {
    Live(PinnedGraph, Vec<Lease>),
    Offline(Box<Verification>, Box<QueryTarget>),
    Conversion(crate::pilot::ConversionPermit),
}

impl Guard {
    fn check(&self) -> Result<()> {
        match self {
            Self::Live(pin, grants) => check(pin, grants),
            Self::Offline(permit, target) => permit.check(target),
            Self::Conversion(permit) => permit.check(),
        }
    }

    fn cancel(&self) {
        if let Self::Live(pin, _) = self {
            pin.lease().cancel();
        }
    }
}

impl Runtime {
    /// The host fences the restored volume for the lifetime of this grant.
    pub fn verification_reader(
        &self,
        permit: &Verification,
        target: &QueryTarget,
    ) -> Result<(Arc<Store>, Keys)> {
        let head = permit.authority();
        if self.signer.is_some()
            || head.state != crate::security::State::Recovery
            || head.installation != self.site()
            || !head.enrollment_closed
        {
            return Err(Fault::Forbidden);
        }
        permit.check(target)?;
        let keys = Keys::open(
            self,
            Guard::Offline(Box::new(permit.clone()), Box::new(target.clone())),
        )?;
        Ok((self.store.clone(), keys))
    }
}

/// This object can only be obtained by the supervised converter process.
/// Its signing key cannot sign an arbitrary successor of a live graph.
pub struct Conversion {
    pub profile: crate::pilot::Profile,
    pub keys: Keys,
    pub initial: StagedGraph,
    pub store: Arc<Store>,
    pub generation: Digest,
    pub index: Digest,
    provider: Arc<FileProvider>,
    publisher: KeyRef,
}

impl Conversion {
    pub fn admit() -> Result<Self> {
        let profile = crate::pilot::role("converter")?;
        if profile.zone != "conversion" || profile.uid != 65526 || profile.writer_epoch != 1 {
            return Err(Fault::Forbidden);
        }
        let config: Config = serde_json::from_value(profile.settings["graph"].clone())
            .map_err(|_| Fault::Integrity)?;
        let expected: Digest = serde_json::from_value(profile.settings["genesis"].clone())
            .map_err(|_| Fault::Integrity)?;
        if config.mount.path != std::path::Path::new("/run/rsim/keys")
            || config.root != std::path::Path::new("/var/lib/rsim/store")
        {
            return Err(Fault::Forbidden);
        }
        let runtime = Runtime::new(config)?;
        let publisher = runtime.signer.ok_or(Fault::Forbidden)?;
        let trust = runtime.manifest.trust();
        if runtime
            .provider
            .verification_key(publisher)
            .map_err(provider_fault)?
            != trust.publication_key
        {
            return Err(Fault::Integrity);
        }
        let permit = crate::pilot::conversion_permit(&profile)?;
        let keys = Keys::open(&runtime, Guard::Conversion(permit))?;
        let initial = runtime
            .store
            .verify(&trust, &keys, 0, expected)
            .map_err(store_fault)?;
        let first = initial.descriptor().record();
        if first.snapshot.is_some()
            || first.writer_epoch != 1
            || first.recovery_epoch != 1
            || first.registry_revision != 1
            || first.inventory_version != 0
            || initial.snapshots().next().is_some()
        {
            return Err(Fault::Forbidden);
        }
        Ok(Self {
            profile,
            keys,
            initial,
            store: runtime.store,
            generation: runtime.manifest.generation,
            index: runtime.manifest.index.id,
            provider: runtime.provider,
            publisher,
        })
    }

    /// Retired material is admitted only by the signed conversion job. The
    /// source has a read-only mount, no signing key and no live service lease.
    pub fn incident_source(
        &self,
        config: Config,
        counter: u64,
        digest: Digest,
    ) -> Result<(Arc<Store>, Keys, StagedGraph)> {
        let retired = config.manifest;
        let fresh = self.keys.manifest;
        if self.profile.settings.get("mode").and_then(|v| v.as_str()) != Some("incident")
            || config.signer.is_some()
            || counter == 0
            || digest == [0; 32]
            || config.root != std::path::Path::new("/var/lib/rsim/legacy")
            || config.mount.path != std::path::Path::new("/run/rsim/migration/retired")
            || config.mount.owner != self.profile.uid
            || config.site == fresh.site
            || [retired.generation, retired.registry.id, retired.index.id]
                .iter()
                .any(|id| [fresh.generation, fresh.registry.id, fresh.index.id].contains(id))
            || retired
                .roots()
                .all()
                .iter()
                .any(|r| fresh.roots().all().iter().any(|n| n.key.id == r.key.id))
        {
            return Err(Fault::Forbidden);
        }
        let permit = crate::pilot::conversion_permit(&self.profile)?;
        let runtime = Runtime::new(config)?;
        let keys = Keys::open(&runtime, Guard::Conversion(permit))?;
        let graph = runtime
            .store
            .verify(&retired.trust(), &keys, counter, digest)
            .map_err(store_fault)?;
        self.keys.check().map_err(store_fault)?;
        keys.check().map_err(store_fault)?;
        Ok((runtime.store, keys, graph))
    }

    pub fn sign(&self, candidate: &rsim_store::codec::Descriptor) -> Result<Vec<u8>> {
        self.keys.check().map_err(store_fault)?;
        let first = self.initial.descriptor();
        let base = first.record();
        if candidate.installation != base.installation
            || candidate.writer_epoch != base.writer_epoch
            || candidate.recovery_epoch != base.recovery_epoch
            || candidate.registry_digest != base.registry_digest
            || candidate.registry_revision != base.registry_revision
            || candidate.counter != 1
            || candidate.parent != Some(first.digest())
            || candidate.snapshot.is_none()
        {
            return Err(Fault::Forbidden);
        }
        let bytes = candidate
            .sign(|msg| {
                self.provider
                    .sign(self.publisher, msg)
                    .map_err(|_| rsim_store::codec::Error::Signature)
            })
            .map_err(|_| Fault::Integrity)?;
        self.keys.check().map_err(store_fault)?;
        Ok(bytes)
    }
}

struct Opened {
    envelope: Digest,
    key: Secret,
}

pub struct Keys {
    guard: Guard,
    provider: Arc<FileProvider>,
    manifest: Manifest,
    registry: Secret,
    index: Secret,
    naming: Secret,
    generation: OnceLock<Opened>,
    request: parts::Request,
    decoder: Arc<parts::Decoder>,
}

fn check(pin: &PinnedGraph, grants: &[Lease]) -> Result<()> {
    pin.lease().check()?;
    for grant in grants {
        grant.check().inspect_err(|_| pin.lease().cancel())?;
    }
    pin.lease().check()
}

impl Keys {
    pub(super) fn new(runtime: &Runtime, pin: PinnedGraph, grants: Vec<Lease>) -> Result<Self> {
        Self::open(runtime, Guard::Live(pin, grants))
    }

    fn open(runtime: &Runtime, permit: Guard) -> Result<Self> {
        let guard = || permit.check();
        let manifest = runtime.manifest;
        let roots = manifest.roots();
        let registry = unseal(
            &runtime.provider,
            &runtime.store,
            roots.registry,
            manifest.registry,
            guard,
        )?;
        let index = unseal(
            &runtime.provider,
            &runtime.store,
            roots.index,
            manifest.index,
            guard,
        )?;
        let naming = runtime
            .provider
            .with_naming_key(roots.naming.key, |k| Zeroizing::new(*k))
            .map_err(provider_fault)?;
        guard()?;
        Ok(Self {
            guard: permit,
            provider: runtime.provider.clone(),
            manifest,
            registry,
            index,
            naming,
            generation: OnceLock::new(),
            request: runtime
                .budget
                .request(runtime.request_bytes)
                .map_err(|_| Fault::Oversize)?,
            decoder: runtime.decoder.clone(),
        })
    }

    fn validate_root(&self, key: KeyRef) -> immutable::Result<()> {
        self.check()?;
        self.provider
            .validate(key)
            .map_err(|_| immutable::Error::Authority)
            .inspect_err(|_| self.guard.cancel())?;
        self.check()
    }
}

impl Access for Keys {
    fn check(&self) -> immutable::Result<()> {
        self.guard.check().map_err(|_| immutable::Error::Authority)
    }

    fn generation(&self, scope: Scope, id: Digest) -> immutable::Result<Generation<'_>> {
        let roots = self.manifest.roots();
        match scope {
            Scope::Generation if id == self.manifest.generation => {
                self.validate_root(roots.store.key)?;
                let material = self.generation.get().ok_or(immutable::Error::Authority)?;
                Ok(Generation::new(
                    self.manifest.site,
                    id,
                    scope,
                    &material.key,
                )?)
            }
            Scope::RegistryBootstrap | Scope::IndexBootstrap => {
                let key = if scope == Scope::RegistryBootstrap {
                    roots.registry
                } else {
                    roots.index
                };
                self.validate_root(key.key)?;
                bootstrap(&self.manifest, &self.registry, &self.index, scope, id)
            }
            _ => Err(immutable::Error::Authority),
        }
    }

    fn validate(&self, entry: &WrappedGeneration) -> immutable::Result<()> {
        self.check()?;
        let key = match &self.guard {
            Guard::Live(pin, _) => pin.lease().key(),
            Guard::Offline(..) | Guard::Conversion(_) => self.manifest.roots().store.key,
        };
        if key != self.manifest.roots().store.key
            || entry.generation != self.manifest.generation
            || entry.key_id != key.id
            || entry.key_version != key.version
            || entry.recipient != key.recipient.0
        {
            return Err(immutable::Error::Authority);
        }
        let envelope = sha256(&entry.envelope);
        if self.generation.get().is_none() {
            let material = self
                .provider
                .unwrap(key, binding(entry.generation), &entry.envelope)
                .map_err(|e| match e {
                    custody::Error::Integrity => immutable::Error::Integrity,
                    _ => immutable::Error::Authority,
                })
                .inspect_err(|_| self.guard.cancel())?;
            self.check()?;
            self.generation.get_or_init(|| Opened {
                envelope,
                key: secret(&material),
            });
        }
        if self
            .generation
            .get()
            .is_none_or(|opened| opened.envelope != envelope)
        {
            return Err(immutable::Error::Integrity);
        }
        self.validate_root(key)
    }

    fn naming_key(&self) -> immutable::Result<&Digest> {
        self.validate_root(self.manifest.roots().naming.key)?;
        Ok(&self.naming)
    }

    fn table_reader(&self) -> immutable::Result<(&parts::Request, &parts::Decoder)> {
        self.check()?;
        Ok((&self.request, &self.decoder))
    }
}
