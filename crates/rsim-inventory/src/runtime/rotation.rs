//! A KEK change preserves the current snapshot. The staged manifest cannot
//! become active until the independently witnessed publication succeeds.
use super::*;
use crate::{
    publication::Operation,
    rotation::{Checkpoints, Current, Maintenance, Plan},
    security::Digest as Hash,
};

pub struct Rotation {
    pub registry: MountConfig,
    pub registrar: Version,
    pub destination: Version,
    pub checkpoints: MountConfig,
    pub operation: Operation,
}

impl Runtime {
    pub async fn rotate(
        &self,
        db: &Db,
        authority: &Db,
        journal: &mut Journal,
        watchdog: Arc<dyn Watchdog>,
        boot: InstanceId,
        c: Rotation,
    ) -> Result<Manifest> {
        self.rotate_reviewed(db, authority, journal, watchdog, boot, (c, None))
            .await
    }

    pub async fn rotate_reviewed(
        &self,
        db: &Db,
        authority: &Db,
        journal: &mut Journal,
        watchdog: Arc<dyn Watchdog>,
        boot: InstanceId,
        (c, review): (Rotation, Option<crate::rotation::provider::Review>),
    ) -> Result<Manifest> {
        use crate::rotation::{Dependencies, Retirement, provider::Transition};
        let m = self.manifest;
        if self.signer.is_none()
            || c.destination.version <= m.store.version
            || c.registrar.id == c.destination.id
        {
            return Err(Fault::Forbidden);
        }
        let mut successor = m;
        successor.store = c.destination;
        let retirement = review.as_ref().and_then(|r| r.retirement);
        if let Some(id) = retirement {
            if id == m.generation {
                return Err(Fault::Forbidden);
            }
            successor.generation = id;
        }
        successor.validate(None)?;
        let live = self
            .open(
                db,
                authority,
                journal,
                watchdog.clone(),
                boot,
                PinKind::Rotation,
            )
            .await?;
        live.run_pinned(async |live| {
            let instance = self.instance();
            let mut keys = Inventory::new(self.site());
            let mut register = |purpose, v: Version| -> Result<KeyRef> {
                let key = KeyRef {
                    installation: self.site(),
                    purpose,
                    recipient: instance,
                    id: v.id,
                    version: v.version,
                };
                keys.register(
                    Pin {
                        key,
                        fingerprint: Hash(v.fingerprint),
                    },
                    Status::Active,
                )
                .map_err(provider_fault)?;
                Ok(key)
            };
            let registrar = register(Purpose::RegistrySignature, c.registrar)?;
            let destination = register(Purpose::Store, c.destination)?;
            let provider =
                Arc::new(FileProvider::open(c.registry.into(), keys).map_err(provider_fault)?);
            let request = |key| Request {
                key,
                service: "rsim_rotation",
                instance,
                boot,
                max_age: LEASE_LIMIT,
            };
            let signing = acquire_lease(
                authority,
                journal,
                provider.clone(),
                watchdog.clone(),
                request(registrar),
            )
            .await?;
            let grant = acquire_lease(
                authority,
                journal,
                provider.clone(),
                watchdog,
                request(destination),
            )
            .await?;
            let source = Current::new(
                live.access.as_ref(),
                live.provider.as_ref(),
                live.pin.lease().key(),
                [live.generation],
            )?;
            let next = Current::new(
                live.access.as_ref(),
                provider.as_ref(),
                destination,
                [successor.generation],
            )?
            .with_grant(&grant)?;
            let worker = Maintenance {
                store: &live.store,
                parent: &live.graph,
                pin: &live.pin,
                publisher: live.signer.as_ref().ok_or(Fault::Forbidden)?,
                registrar: &signing,
                publication_keys: &live.provider,
                registry_keys: &provider,
            };
            let operation = c.operation;
            let rotate = retirement.map(|to| (Hash(m.generation), Hash(to)));
            let open = || {
                Checkpoints::open(
                    c.checkpoints.clone().into(),
                    operation.id,
                    Hash(live.graph.descriptor().digest()),
                    rotate,
                )
            };
            let mut checkpoints = open()?;
            let transition = if let Some(review) = &review {
                let scan = Dependencies::from_manifest(
                    &live.store,
                    &live.graph,
                    live.access.as_ref(),
                    &m,
                )?;
                review
                    .survey
                    .report(Some(&scan))
                    .map_err(provider_fault)?
                    .recovery_ready()
                    .map_err(provider_fault)?;
                for pin in m.roots().all() {
                    review.survey.exact(pin).map_err(provider_fault)?;
                }
                Some(Transition::begin(
                    m.roots().store,
                    successor.roots().store,
                    &review.survey,
                    open()?,
                )?)
            } else {
                None
            };
            grant.check()?;
            let fresh = match (&transition, retirement) {
                (Some(t), Some(id)) => Some(t.replacement(provider.as_ref(), id)?),
                (None, Some(_)) => return Err(Fault::Forbidden),
                _ => None,
            };
            let plan = Plan {
                registry_bootstrap: Hash(m.registry.id),
                inventory_version: live.graph.descriptor().record().inventory_version,
                retirement: rotate
                    .zip(fresh.as_ref())
                    .map(|((source, next), material)| Retirement {
                        source,
                        next,
                        material,
                    }),
            };
            grant.check()?;
            let graph =
                worker.stage_with(&source, &next, plan, &mut checkpoints, transition.as_ref())?;
            grant.check()?;
            worker
                .stage_trust(
                    db,
                    &graph,
                    &source,
                    &next,
                    rotate.map(|(from, to)| (from.0, to.0)),
                )
                .await?;
            grant.check()?;
            let digest = graph.descriptor().digest();
            checkpoints.stage_manifest(digest, &successor)?;
            grant.check()?;
            worker
                .publish(db, authority, journal, &graph, operation)
                .await?;
            if journal.head().publication.digest.0 != digest {
                return Err(Fault::Authority);
            }
            Ok(successor)
        })
        .await
    }
}
