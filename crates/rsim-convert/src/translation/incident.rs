//! Disclosed V2 roots are inputs to an isolated rebuild only. No path in this
//! module can sign a live successor for the affected installation.
use super::*;
use legacy::{Cycle, Disposition};
use rsim_inventory::runtime::{Config, Conversion};
use std::path::Path;

/// These digests identify retained evidence, including copied wraps and
/// independently verified credentials. They do not assert past confidentiality.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Containment {
    pub descriptor: Id,
    pub counter: u64,
    pub denied: Id,
    pub terminated: Id,
    pub exposed_versions: Id,
    pub retained_media: Id,
    pub quarantined_sets: Id,
    pub issuer_replacement: Id,
    pub new_recovery_recipients: Id,
    pub prior_exposure: Id,
    pub conversion_approval: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Incident {
    pub plan: Evidence,
    pub retired: Config,
    pub scope: Containment,
    pub media: rsim_inventory::custody::lifecycle::Survey,
}

pub struct Source<'a, A> {
    pub store: &'a Store,
    pub graph: &'a StagedGraph,
    pub access: &'a A,
    pub root: &'a Path,
}

impl Incident {
    pub fn validate(&self) -> Result<()> {
        let s = &self.scope;
        require(
            s.counter > 0
                && self.plan.provenance == legacy::identity(s)?
                && [
                    s.descriptor,
                    s.denied,
                    s.terminated,
                    s.exposed_versions,
                    s.retained_media,
                    s.quarantined_sets,
                    s.issuer_replacement,
                    s.new_recovery_recipients,
                    s.prior_exposure,
                    s.conversion_approval,
                ]
                .into_iter()
                .all(|id| id.0 != [0; 32]),
            Provenance,
        )
    }

    pub fn run(self, job: &Conversion, journal: &Journal) -> Result<Report> {
        self.validate()?;
        let manifest = self.retired.manifest;
        require(
            self.scope.retained_media == legacy::identity(&self.media)?
                && self.media.site == manifest.site,
            Provenance,
        )?;
        let root = self.retired.root.clone();
        let (store, keys, graph) = job
            .incident_source(self.retired, self.scope.counter, self.scope.descriptor.0)
            .map_err(|_| crate::Failure::Source)?;
        let scan =
            rsim_inventory::rotation::Dependencies::from_manifest(&store, &graph, &keys, &manifest)
                .map_err(|_| Integrity)?;
        let impact = self.media.report(Some(&scan)).map_err(|_| Provenance)?;
        require(
            !impact.exposed.is_empty()
                && impact.missing.is_empty()
                && impact.unrecoverable.is_empty()
                && self.scope.exposed_versions == legacy::identity(&impact.exposed)?
                && self.scope.quarantined_sets == legacy::identity(&impact.quarantine)?
                && impact.exposed.iter().all(|id| {
                    impact.versions.get(id).is_some_and(|v| {
                        matches!(
                            v.status,
                            rsim_inventory::custody::Status::Revoked
                                | rsim_inventory::custody::Status::RecoveryOnly
                        )
                    })
                }),
            Provenance,
        )?;
        let roots = manifest.roots();
        for pin in [roots.store, roots.registry, roots.index, roots.naming] {
            self.media.exact(pin).map_err(|_| Provenance)?;
        }
        let old = Source {
            store: &store,
            access: &keys,
            graph: &graph,
            root: &root,
        };
        let out = Target {
            access: &job.keys,
            store: &job.store,
            initial: &job.initial,
            generation: job.generation,
            index: job.index,
            journal,
        };
        let report = rebuild(&self.plan, &old, &out, |d| {
            job.sign(d).map_err(|_| Destination)
        })?;
        crate::cutover::export(job, &self.plan, &report, journal)?;
        Ok(report)
    }
}

impl<A: Access> Source<'_, A> {
    fn recover(&self, plan: &Evidence) -> Result<(History, BTreeMap<Id, Capture>)> {
        let graph = self.graph;
        let naming = self.access.naming_key().map_err(|_| Admission)?;
        require(
            graph
                .snapshots()
                .map(|(s, _)| s.cycle)
                .eq(plan.cycles.keys().copied()),
            Provenance,
        )?;
        let mut data = History {
            cycles: Vec::new(),
            devices: BTreeMap::new(),
            uses: BTreeMap::new(),
            ranges: BTreeMap::new(),
            quarantined: BTreeSet::new(),
        };
        let mut raw: BTreeMap<Id, Capture> = BTreeMap::new();
        for &(snapshot, reference) in graph.snapshots() {
            self.access.check().map_err(|_| Admission)?;
            let n = snapshot.cycle;
            match plan.cycles[&n] {
                Disposition::Quarantine {
                    reason,
                    owner_decision,
                    dependents,
                } => {
                    require(
                        [reason, owner_decision, dependents]
                            .into_iter()
                            .all(|id| id.0 != [0; 32]),
                        Provenance,
                    )?;
                    data.quarantined.insert(n);
                    continue;
                }
                Disposition::Retain {
                    manifest,
                    receipt,
                    scope,
                    limitations,
                } => {
                    require(
                        reference.digest == manifest.0
                            && [receipt, scope, limitations]
                                .into_iter()
                                .all(|id| id.0 != [0; 32]),
                        Provenance,
                    )?;
                }
            }
            let m = self
                .store
                .snapshot_manifest(graph, self.access, n)
                .map_err(|_| Integrity)?;
            require(
                m.checkpoint
                    || data
                        .cycles
                        .last()
                        .is_some_and(|p| m.parent == Some(p.manifest.cycle)),
                Provenance,
            )?;
            let mut devices = BTreeMap::new();
            for (device, obs) in self
                .store
                .observations(graph, self.access, n)
                .map_err(|_| Integrity)?
            {
                let id = obs.logical_name(naming).map_err(|_| Integrity)?;
                let proof = plan.manifests.get(&id).ok_or(Provenance)?;
                require(
                    proof.trust_revision == obs.trust_revision
                        && proof.trust_receipt.0 == obs.trust_digest
                        && obs.manifest.sections.len() == obs.evidence.len(),
                    Provenance,
                )?;
                for (section, ev) in obs.manifest.sections.iter().zip(obs.evidence) {
                    let rule = proof
                        .sections
                        .get(&section.name)
                        .and_then(|id| plan.rules.get(id))
                        .ok_or(Rules)?;
                    require(
                        rule.classifier.0 == ev.classifier && rule.extractor.0 == ev.extractor,
                        Rules,
                    )?;
                    if let Some(capture) = ev.capture {
                        let blob = capture.logical_name;
                        require(section.blob == Some(blob), Integrity)?;
                        if let Some(old) = raw.get(&blob) {
                            require(
                                old.digest == capture.digest && old.length == capture.length,
                                Integrity,
                            )?;
                        } else {
                            raw.insert(blob, capture);
                        }
                    } else {
                        require(section.blob.is_none(), Integrity)?;
                    }
                }
                plan.device(&mut data, id, &obs.manifest, n)?;
                data.devices.entry(id).or_insert(obs.manifest);
                devices.insert(device, id);
            }
            data.cycles.push(Cycle {
                manifest: m,
                devices,
            });
        }
        Ok((plan.complete(data)?, raw))
    }
}

/// Source and destination must be independently opened. Always rebuild the
/// whole retained graph, excluding unreferenced rows in shared table parts.
pub fn rebuild<A: Access>(
    plan: &Evidence,
    source: &Source<'_, A>,
    out: &Target<'_, A>,
    sign: impl FnOnce(&Descriptor) -> Result<Vec<u8>>,
) -> Result<Report> {
    let first = out.initial.descriptor();
    let before = source.graph.trust();
    let after = out.initial.trust();
    plan.validate(after.installation, first.digest())?;
    let old = source.access.naming_key().map_err(|_| Admission)?;
    require(
        first.record().counter == 0
            && first.record().snapshot.is_none()
            && out.initial.snapshots().next().is_none()
            && ![before.publication_key, before.registry_key].contains(&after.publication_key)
            && ![before.publication_key, before.registry_key].contains(&after.registry_key)
            && out.access.naming_key().map_err(|_| Admission)? != old,
        Destination,
    )?;
    require(legacy::inventory(source.root)? == plan.source, Provenance)?;
    let (history, raw) = source.recover(plan)?;
    let captures = out.raw(
        |id| {
            source
                .store
                .capture(
                    source.graph,
                    source.access,
                    raw.get(id).ok_or(Integrity)?,
                    before.max_bytes,
                )
                .map_err(|_| Integrity)
        },
        |rule, plain| rule.new_change(old, plain),
        plan,
        &history,
    )?;
    let report = finish(
        plan,
        history,
        captures,
        tables::Input::Protected(source),
        source.root,
        out,
        sign,
    )?;
    let result = out
        .store
        .verify(after, out.access, 1, report.graph.0)
        .map_err(|_| Integrity)?;
    let objects = source
        .graph
        .references()
        .map(|r| r.object)
        .collect::<BTreeSet<_>>();
    let digests = source
        .graph
        .references()
        .flat_map(|r| [r.digest, r.wrap_digest])
        .collect::<BTreeSet<_>>();
    require(
        result.references().all(|r| {
            !objects.contains(&r.object)
                && !digests.contains(&r.digest)
                && !digests.contains(&r.wrap_digest)
        }),
        Destination,
    )?;
    source.access.check().map_err(|_| Admission)?;
    out.access.check().map_err(|_| Admission)?;
    Ok(report)
}
