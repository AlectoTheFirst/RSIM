use super::*;
use crate::{Clock, Due, InventoryList, Scheduler, Source, TimeLimits, Vendor};
use rsim_inventory::{
    Db,
    authority::Journal,
    custody::FileProvider,
    jobs::{self, Claim, Job, Outcome},
    lease::Lease,
    publication::{self, Operation, PinnedGraph, Publication, WitnessedReceipt},
    security::{Action, Digest as Target},
};
use std::sync::Arc;
use tokio::sync::mpsc;

/// The exact job and immutable collection inputs authorized by the runtime.
pub struct Dispatch {
    pub job: Job,
    pub inventory: InventoryList,
    pub manual: BTreeSet<String>,
    pub requested: BTreeSet<String>,
    pub limits: Limits,
    pub times: Arc<BTreeMap<String, TimeLimits>>,
}

impl Dispatch {
    pub fn target(&self, policy: &Policy, config: &Config, parent: &StagedGraph) -> Result<Target> {
        if self.inventory.version != Some(config.inventory_version)
            || !matches!(
                self.job.purpose,
                jobs::Purpose::Collect | jobs::Purpose::Schedule
            )
            || (self.job.purpose == jobs::Purpose::Schedule && !self.requested.is_empty())
            || (self.job.purpose == jobs::Purpose::Collect && self.requested.is_empty())
        {
            return Err(Fault::Forbidden);
        }
        policy.target_digest(
            &self.inventory.devices,
            config.inventory_version,
            config.rules,
            parent.descriptor().digest(),
            &self.manual,
            &self.requested,
        )
    }
}

impl Policy {
    /// Prepare a manual collection request for all recorded devices. Dispatch
    /// checks the same commitment against the pinned parent and live policy.
    pub fn recorded_target(
        &self,
        devices: &[Device],
        inventory_version: u64,
        rules: Rules,
        parent: Digest,
    ) -> Result<Target> {
        if devices.is_empty() || [parent, rules.classifier, rules.extractor].contains(&[0; 32]) {
            return Err(Fault::Forbidden);
        }
        let requested = devices.iter().map(|d| d.id.clone()).collect();
        self.target_digest(
            devices,
            inventory_version,
            rules,
            parent,
            &BTreeSet::new(),
            &requested,
        )
    }

    fn target_digest(
        &self,
        devices: &[Device],
        inventory_version: u64,
        rules: Rules,
        parent: Digest,
        manual: &BTreeSet<String>,
        requested: &BTreeSet<String>,
    ) -> Result<Target> {
        let mut bytes = b"rsim.collect.v2\0".to_vec();
        bytes.extend_from_slice(&parent);
        bytes.extend_from_slice(&self.digest());
        bytes.extend_from_slice(&inventory_version.to_be_bytes());
        bytes.extend_from_slice(&rules.classifier);
        bytes.extend_from_slice(&rules.extractor);
        let mut ids = BTreeSet::new();
        for d in devices {
            let approval = self.for_device(d)?;
            if !ids.insert(d.id.clone()) {
                return Err(Fault::Integrity);
            }
            bytes.extend_from_slice(&approval.endpoint);
            bytes.push(u8::from(manual.contains(&d.id)));
            bytes.push(u8::from(requested.contains(&d.id)));
            bytes.extend_from_slice(&d.interval.as_nanos().to_be_bytes());
        }
        if !manual.is_subset(&ids) || !requested.is_subset(&ids) {
            return Err(Fault::Forbidden);
        }
        Ok(Target(sha256(&bytes)))
    }
}

pub struct PublicationTarget<'a> {
    pub db: &'a Db,
    pub authority: &'a Db,
    pub journal: &'a mut Journal,
    pub pin: &'a PinnedGraph,
    pub signer: &'a Lease,
    pub provider: &'a FileProvider,
    pub operation: Operation,
}

pub struct Collection<'a, A> {
    pub store: &'a Store,
    pub access: &'a A,
    pub policy: &'a Policy,
    pub parent: &'a StagedGraph,
    pub scheduler: &'a mut Scheduler,
    pub clock: Arc<dyn Clock>,
}

struct Live<'a, A> {
    access: &'a A,
    claim: Arc<Claim>,
    signer: &'a Lease,
}

impl<A: Access> Access for Live<'_, A> {
    fn check(&self) -> immutable::Result<()> {
        self.claim
            .check()
            .and_then(|_| self.signer.check())
            .map_err(|_| immutable::Error::Authority)?;
        self.access.check()
    }
    fn generation(&self, scope: Scope, id: Digest) -> immutable::Result<codec::Generation<'_>> {
        self.check()?;
        self.access.generation(scope, id)
    }
    fn validate(&self, g: &codec::WrappedGeneration) -> immutable::Result<()> {
        self.check()?;
        self.access.validate(g)
    }
    fn naming_key(&self) -> immutable::Result<&Digest> {
        self.check()?;
        self.access.naming_key()
    }
    fn table_reader(
        &self,
    ) -> immutable::Result<(&rsim_store::parts::Request, &rsim_store::parts::Decoder)> {
        self.check()?;
        self.access.table_reader()
    }
}

impl<A: Access> Collection<'_, A> {
    pub async fn run(
        &mut self,
        config: Config,
        mut dispatch: Dispatch,
        target: PublicationTarget<'_>,
        sources: impl FnOnce(Arc<TrustStore>) -> BTreeMap<Vendor, Arc<dyn Source>>,
    ) -> Result<Option<WitnessedReceipt>> {
        let lease = target.pin.lease();
        lease.check()?;
        target.signer.check()?;
        let tuple = lease.tuple();
        if !tuple.state.admits(Action::Collect)
            || target.pin.kind() != publication::PinKind::Publish
            || self.parent.descriptor().digest() != target.pin.descriptor().digest()
            || self.parent.trust() != target.pin.trust()
            || tuple.publication.digest.0 != target.pin.descriptor().digest()
            || tuple.writer_epoch != config.writer_epoch
            || tuple.recovery_epoch != config.recovery_epoch
            || tuple.trust_revision != self.policy.revision
            || target.signer.tuple() != tuple
            || target.signer.instance() != lease.instance()
            || target.signer.key().purpose != rsim_inventory::custody::Purpose::PublicationSignature
            || target.signer.verification_key()? != target.pin.trust().publication_key
            || dispatch.job.target != dispatch.target(self.policy, &config, self.parent)?
            || dispatch.limits.devices == 0
            || dispatch.limits.channel == 0
            || dispatch.limits.per_vendor == 0
        {
            return Err(Fault::Forbidden);
        }
        self.policy
            .verify(target.db, lease, self.access, config.inventory_version)
            .await?;
        target.signer.check()?;
        dispatch.inventory.devices.sort_by(|a, b| a.id.cmp(&b.id));
        let claim = Arc::new(jobs::claim(target.db, lease, dispatch.job).await?);
        jobs::start(target.db, &claim).await?;
        let live = Live {
            access: self.access,
            claim: claim.clone(),
            signer: target.signer,
        };
        let mut next = self.scheduler.for_publication(
            tuple.recovery_epoch,
            tuple.writer_epoch,
            tuple.trust_revision,
            self.policy.digest(),
        );
        let stage = async {
            let now = config.time_ms;
            let mut builder = Assembly::new(self.store, self.parent, &live, self.policy, config)?;
            let devices = &dispatch.inventory.devices;
            let mut due: BTreeMap<_, _> = next
                .due(now, devices)
                .into_iter()
                .filter(|j| {
                    dispatch.job.purpose == jobs::Purpose::Schedule
                        && !dispatch.manual.contains(&j.device.id)
                })
                .map(|job| (job.device.id.clone(), job))
                .collect();
            for device in devices {
                if dispatch.requested.contains(&device.id) {
                    due.insert(
                        device.id.clone(),
                        Due {
                            device: device.clone(),
                            forced: true,
                        },
                    );
                }
            }
            live.check().map_err(storage)?;
            let sources = sources(self.policy.pins());
            for job in due.values() {
                if sources
                    .get(&job.device.vendor)
                    .is_none_or(|s| s.vendor() != job.device.vendor)
                {
                    return Err(Fault::Forbidden);
                }
            }
            for source in sources.values() {
                live.check().map_err(storage)?;
                source.begin_cycle();
            }
            for chunk in devices.chunks(dispatch.limits.channel) {
                let (jobs, rx) = mpsc::channel(chunk.len());
                let (tx, mut captures) = mpsc::channel(chunk.len());
                let mut expected = 0;
                for d in chunk {
                    if let Some(job) = due.remove(&d.id) {
                        jobs.try_send(job).map_err(integrity)?;
                        expected += 1;
                    }
                }
                drop(jobs);
                let check = claim.clone();
                let fetch = crate::pipeline::fetch_checked(
                    rx,
                    tx,
                    sources.clone(),
                    dispatch.limits,
                    dispatch.times.clone(),
                    self.clock.clone(),
                    Arc::new(move |_| check.check().is_ok()),
                );
                tokio::select! {
                    _=lease.cancelled()=>return Err(Fault::Authority),
                    _=target.signer.cancelled()=>return Err(Fault::Authority),
                    _=fetch=>{}
                }
                live.check().map_err(storage)?;
                let mut batch = BTreeMap::new();
                while let Some((c, forced)) = captures.recv().await {
                    batch.insert(c.device.id.clone(), (c, forced));
                }
                if batch.len() != expected {
                    return Err(Fault::Integrity);
                }
                for d in chunk {
                    let capture = batch.remove(&d.id);
                    if let Some((c, forced)) = &capture {
                        next.record(&d.id, now, *forced, c.failed());
                    }
                    builder.apply(d, capture)?;
                }
            }
            builder.finish(|bytes| {
                live.check().map_err(|_| codec::Error::Context)?;
                target
                    .provider
                    .sign(target.signer.key(), bytes)
                    .map_err(|_| codec::Error::Signature)
            })
        }
        .await;
        jobs::finish(
            target.db,
            &claim,
            match &stage {
                Ok(_) => Outcome::Completed,
                Err(Fault::Authority) => Outcome::Unknown,
                Err(_) => Outcome::Failed,
            },
        )
        .await?;
        let result = if let Some(graph) = stage? {
            lease.check()?;
            target.signer.check()?;
            let proposal = Publication {
                parent: target.pin,
                parent_graph: self.parent,
                graph: &graph,
                publication_signer: target.signer,
                registry_signer: None,
                operation: target.operation,
            };
            Some(
                publication::commit_publication(
                    target.db,
                    target.authority,
                    target.journal,
                    proposal,
                )
                .await?,
            )
        } else {
            None
        };
        *self.scheduler = next;
        Ok(result)
    }
}
