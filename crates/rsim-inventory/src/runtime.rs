//! File-backed access for one admitted workload. Only the public configuration
//! and resource budget persist across leases. Every open starts at the journal
//! and the primary and reopens all keys from the pinned graph.
use crate::{
    Db,
    authority::Journal,
    custody::{
        self, Binding, FileProvider, Inventory, KeyMaterial, KeyRef, Mount, Pin, Provider, Purpose,
        Status,
    },
    lease::{Lease, Request, Watchdog, acquire_lease},
    publication::{PinKind, PinnedGraph, Selector, pin_publication},
    security::{Fault, InstallationId, InstanceId, LEASE_LIMIT},
};
use rsim_store::{
    codec::{Digest, Generation, Scope, WrappedGeneration, sha256},
    immutable::{self, Access, StagedGraph, Store, Trust},
    parts,
};
use std::sync::{Arc, OnceLock};
use zeroize::Zeroizing;

mod access;
mod config;
mod rotation;
mod setup;
mod transfer;
mod trust;
pub use transfer::Handover;
pub use trust::{TrustJob, TrustRetention};
#[cfg(test)]
mod tests;

pub use access::{Conversion, Keys};
pub use config::{Bootstrap, Config, Manifest, MountConfig, Roots, Version};
pub use rotation::Rotation;
pub use setup::stage;

type Result<T> = std::result::Result<T, Fault>;
type Secret = Zeroizing<Digest>;

fn provider_fault(e: custody::Error) -> Fault {
    match e {
        custody::Error::Denied => Fault::Forbidden,
        custody::Error::ProviderUnavailable => Fault::ProviderUnavailable,
        custody::Error::MissingVersion => Fault::MissingVersion,
        custody::Error::Integrity => Fault::Integrity,
    }
}

fn store_fault(e: immutable::Error) -> Fault {
    match e {
        immutable::Error::Authority => Fault::Authority,
        immutable::Error::Capacity => Fault::Limited,
        immutable::Error::Storage => Fault::ProviderUnavailable,
        immutable::Error::Limit => Fault::Oversize,
        immutable::Error::Conflict | immutable::Error::Integrity => Fault::Integrity,
    }
}

fn binding(object: Digest) -> Binding {
    Binding { object, version: 1 }
}

fn secret(material: &KeyMaterial) -> Secret {
    material.with_bytes(|bytes| Zeroizing::new(*bytes))
}

fn unseal(
    provider: &FileProvider,
    store: &Store,
    pin: Pin,
    entry: Bootstrap,
    check: impl Fn() -> Result<()>,
) -> Result<Secret> {
    check()?;
    let bytes = store.envelope(entry.envelope).map_err(store_fault)?;
    check()?;
    let key = provider
        .unwrap(pin.key, binding(entry.id), &bytes)
        .map_err(provider_fault)?;
    check()?;
    Ok(secret(&key))
}

fn bootstrap<'a>(
    manifest: &Manifest,
    registry: &'a Secret,
    index: &'a Secret,
    scope: Scope,
    id: Digest,
) -> immutable::Result<Generation<'a>> {
    let material = match scope {
        Scope::RegistryBootstrap if id == manifest.registry.id => registry,
        Scope::IndexBootstrap if id == manifest.index.id => index,
        _ => return Err(immutable::Error::Authority),
    };
    Ok(Generation::new(manifest.site, id, scope, material)?)
}

/// Share one runtime across requests so every decoder uses the same budget.
#[derive(Clone)]
pub struct Runtime {
    manifest: Manifest,
    signer: Option<KeyRef>,
    provider: Arc<FileProvider>,
    store: Arc<Store>,
    budget: parts::Budget,
    request_bytes: usize,
    decoder: Arc<parts::Decoder>,
}

/// Keep access alive throughout collection or the API build. Its clones hold
/// the pin even if the original Live is dropped during a blocking operation.
pub struct Live {
    pub pin: PinnedGraph,
    pub graph: StagedGraph,
    pub access: Arc<Keys>,
    pub signer: Option<Lease>,
    pub provider: Arc<FileProvider>,
    pub store: Arc<Store>,
    pub generation: Digest,
    pub index: Digest,
}

impl Live {
    /// Finish the release before stopping the service's executor.
    /// Drop the key provider's reference first. A surviving reader still owns
    /// its own pin and prevents early removal.
    pub async fn run_pinned<T>(self, job: impl AsyncFnOnce(&Self) -> Result<T>) -> Result<T> {
        let outcome = job(&self).await;
        let pin = self.pin.clone();
        drop(self);
        let release = pin.release().await;
        let value = outcome?;
        release.map(|()| value)
    }
}

impl Runtime {
    pub fn new(config: Config) -> Result<Self> {
        let decoder = parts::Decoder::installed("/usr/local/bin/rsim-table-decoder".into())
            .map_err(|_| Fault::ProviderUnavailable)?;
        Self::with_decoder(config, decoder)
    }

    /// The caller must provision the trusted decoder executable independently of the store.
    pub fn with_decoder(config: Config, decoder: parts::Decoder) -> Result<Self> {
        let provider = Arc::new(config.startup_provider()?);
        let store = Arc::new(Store::open(&config.root).map_err(store_fault)?);
        let budget = parts::Budget::new(config.table_bytes, config.headroom, config.workers)
            .map_err(|_| Fault::Oversize)?;
        budget
            .request(config.request_bytes)
            .map_err(|_| Fault::Oversize)?;
        Ok(Self {
            manifest: config.manifest,
            signer: config.signer().map(|p| p.key),
            provider,
            store,
            budget,
            request_bytes: config.request_bytes,
            decoder: Arc::new(decoder),
        })
    }

    pub fn site(&self) -> InstallationId {
        InstallationId(self.manifest.site)
    }

    pub fn instance(&self) -> InstanceId {
        InstanceId(self.manifest.instance)
    }

    fn service(&self, kind: PinKind) -> Result<&'static str> {
        match (kind, self.signer) {
            (PinKind::Build | PinKind::Read, None) => Ok("rsim_api"),
            (PinKind::Publish, Some(_)) => Ok("rsim_collector"),
            (PinKind::Rotation, Some(_)) => Ok("rsim_rotation"),
            _ => Err(Fault::Forbidden),
        }
    }

    /// The Store lease starts first and therefore bounds every key use and
    /// outward handoff. Renew by opening a new group at a fresh witnessed tip.
    pub async fn open(
        &self,
        db: &Db,
        authority: &Db,
        journal: &Journal,
        watchdog: Arc<dyn Watchdog>,
        boot: InstanceId,
        kind: PinKind,
    ) -> Result<Live> {
        let service = self.service(kind)?;
        let head = journal.head();
        if head.installation != self.site()
            || (matches!(kind, PinKind::Publish | PinKind::Rotation)
                && head.writer != self.instance())
        {
            return Err(Fault::Forbidden);
        }
        let roots = self.manifest.roots();
        let request = |key| Request {
            service,
            instance: self.instance(),
            boot,
            key,
            max_age: LEASE_LIMIT,
        };
        let lease = acquire_lease(
            authority,
            journal,
            self.provider.clone(),
            watchdog.clone(),
            request(roots.store.key),
        )
        .await?;
        if lease.tuple() != head {
            return Err(Fault::Authority);
        }
        let mut grants = Vec::new();
        let mut signer = None;
        for key in [roots.registry.key, roots.index.key, roots.naming.key]
            .into_iter()
            .chain(self.signer)
        {
            lease.check()?;
            let grant = acquire_lease(
                authority,
                journal,
                self.provider.clone(),
                watchdog.clone(),
                request(key),
            )
            .await?;
            lease.check()?;
            if grant.tuple() != head {
                return Err(Fault::Authority);
            }
            if key.purpose == Purpose::PublicationSignature {
                signer = Some(grant.clone());
            }
            grants.push(grant);
        }
        let pin =
            pin_publication(db, &lease, kind, Selector::Current, self.manifest.trust()).await?;
        lease.check()?;
        let runtime = self.clone();
        let task = tokio::task::spawn_blocking(move || runtime.load(pin, grants, signer));
        let live = tokio::select! {
            _ = lease.cancelled() => return Err(Fault::Authority),
            result = task => result.map_err(|_| Fault::ProviderUnavailable)??,
        };
        live.access.check().map_err(store_fault)?;
        Ok(live)
    }

    fn load(&self, pin: PinnedGraph, grants: Vec<Lease>, signer: Option<Lease>) -> Result<Live> {
        let access = Arc::new(Keys::new(self, pin.clone(), grants)?);
        if let Some(key) = &signer
            && key.verification_key()? != self.manifest.publication_key
        {
            return Err(Fault::Integrity);
        }
        let head = pin.lease().tuple().publication;
        let graph = self
            .store
            .verify(pin.trust(), access.as_ref(), head.revision, head.digest.0)
            .map_err(store_fault)?;
        if graph.descriptor().digest() != pin.descriptor().digest()
            || graph.registry().digest() != pin.registry().digest()
        {
            return Err(Fault::Integrity);
        }
        // Even cycle zero must carry the active Store wrap in its signed registry.
        access
            .generation(Scope::Generation, self.manifest.generation)
            .map_err(store_fault)?;
        access.check().map_err(store_fault)?;
        Ok(Live {
            pin,
            graph,
            access,
            signer,
            provider: self.provider.clone(),
            store: self.store.clone(),
            generation: self.manifest.generation,
            index: self.manifest.index.id,
        })
    }
}
