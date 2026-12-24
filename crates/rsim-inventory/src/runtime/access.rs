use super::*;

struct Opened {
    envelope: Digest,
    key: Secret,
}

pub struct Keys {
    pin: PinnedGraph,
    grants: Vec<Lease>,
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
        let guard = || check(&pin, &grants);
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
            pin,
            grants,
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
            .inspect_err(|_| self.pin.lease().cancel())?;
        self.check()
    }
}

impl Access for Keys {
    fn check(&self) -> immutable::Result<()> {
        check(&self.pin, &self.grants).map_err(|_| immutable::Error::Authority)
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
        let key = self.pin.lease().key();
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
                .inspect_err(|_| self.pin.lease().cancel())?;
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
