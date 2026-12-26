//! Initial installation has no leases yet. This access path exists only
//! inside stage and can use only its two fresh bootstrap keys.
use super::*;
use crate::{
    installation::{Installation, Standalone},
    rotation::Current,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rsim_store::codec::RegistryPage;

struct Fresh<'a> {
    provider: &'a FileProvider,
    manifest: Manifest,
    registry: Secret,
    index: Secret,
}

impl Access for Fresh<'_> {
    fn check(&self) -> immutable::Result<()> {
        for pin in self.manifest.roots().all() {
            self.provider
                .validate(pin.key)
                .map_err(|_| immutable::Error::Authority)?;
        }
        Ok(())
    }

    fn generation(&self, scope: Scope, id: Digest) -> immutable::Result<Generation<'_>> {
        self.check()?;
        bootstrap(&self.manifest, &self.registry, &self.index, scope, id)
    }

    fn validate(&self, _: &WrappedGeneration) -> immutable::Result<()> {
        Err(immutable::Error::Authority)
    }
}

fn seal(provider: &FileProvider, pin: Pin, id: Digest) -> Result<(Bootstrap, Vec<u8>, Secret)> {
    let material = KeyMaterial::generate().map_err(provider_fault)?;
    let bytes = provider
        .wrap(pin.key, binding(id), &material)
        .map_err(provider_fault)?;
    let entry = Bootstrap {
        key: pin.into(),
        id,
        envelope: sha256(&bytes),
    };
    Ok((entry, bytes, secret(&material)))
}

/// Stage once on an empty store before creating the journal. Keep the
/// returned manifest under independent custody for startup and recovery.
/// An interruption leaves uncommitted immutable objects. Never retry by
/// generating replacements in an occupied root.
pub fn stage(
    profile: &Standalone<'_>,
    provider: &FileProvider,
    publisher: &FileProvider,
    registrar: &FileProvider,
    pins: Roots,
) -> Result<(Installation, Manifest)> {
    let setup = profile.graph;
    let trust = setup.trust;
    let mut generation = [0; 32];
    SystemRandom::new()
        .fill(&mut generation)
        .map_err(|_| Fault::ProviderUnavailable)?;
    let (registry, registry_bytes, registry_secret) =
        seal(provider, pins.registry, setup.registry_bootstrap)?;
    let (index, index_bytes, index_secret) = seal(provider, pins.index, setup.index_bootstrap)?;
    let manifest = Manifest {
        site: trust.installation,
        instance: profile.writer.0,
        publication_key: trust.publication_key,
        registry_key: trust.registry_key,
        max_objects: trust.max_objects,
        max_bytes: trust.max_bytes,
        store: pins.store.into(),
        registry,
        index,
        naming: pins.naming.into(),
        generation,
    };
    manifest.validate(None)?;
    if manifest.roots() != pins
        || pins.all().iter().any(|pin| {
            pin.key.id == setup.publication_signer.id || pin.key.id == setup.registry_signer.id
        })
    {
        return Err(Fault::Forbidden);
    }
    let key = pins.store.key;
    let envelope = provider
        .wrap(
            key,
            binding(generation),
            &KeyMaterial::generate().map_err(provider_fault)?,
        )
        .map_err(provider_fault)?;
    let page = RegistryPage {
        children: Vec::new(),
        generations: vec![WrappedGeneration {
            generation,
            key_id: key.id,
            key_version: key.version,
            recipient: key.recipient.0,
            envelope,
        }],
    };
    let roots = Fresh {
        provider,
        manifest,
        registry: registry_secret,
        index: index_secret,
    };
    let access = Current::new(&roots, provider, key, [generation])?;
    let installation = profile.stage(&access, publisher, registrar, &page)?;
    // Standalone::stage requires an empty directory. Both bootstrap files
    // must be synced and independently reopened before the caller can commit.
    profile.root.directory().map_err(provider_fault)?;
    let store = Store::open(&profile.root.path).map_err(store_fault)?;
    if store.put_envelope(&registry_bytes).map_err(store_fault)? != registry.envelope
        || store.put_envelope(&index_bytes).map_err(store_fault)? != index.envelope
    {
        return Err(Fault::Integrity);
    }
    let cold = Fresh {
        provider,
        manifest,
        registry: unseal(provider, &store, pins.registry, registry, || {
            roots.check().map_err(store_fault)
        })?,
        index: unseal(provider, &store, pins.index, index, || {
            roots.check().map_err(store_fault)
        })?,
    };
    let reopened = Current::new(&cold, provider, key, [generation])?;
    let head = installation.initial().publication;
    store
        .verify(&trust, &reopened, head.revision, head.digest.0)
        .map_err(store_fault)?;
    profile.root.directory().map_err(provider_fault)?;
    Ok((installation, manifest))
}
