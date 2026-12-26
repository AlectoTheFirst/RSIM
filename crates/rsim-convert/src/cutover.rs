//! The converter exports one sealed candidate. Only the independent
//! authority accepts a signed order to switch the installation.
use crate::{
    Failure::*,
    Result,
    journal::Journal,
    legacy::{self, Evidence, identity},
    references::{Bases, Review},
    require,
    translation::Report,
};
use rsim_inventory::{
    Credential, CredentialSource, SecretInput,
    installation::{
        Catalogue, InventoryFrame, WorkspaceKey,
        cutover::{Dependency, Item, LIMIT, Package, encode, identifier, now},
    },
    pilot,
    runtime::Conversion,
    scoped::{Destination as Recipient, Use},
};
use rsim_store::{Hash as Id, codec::sha256, immutable::Access};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resources {
    workspaces: Review,
    catalogue: Catalogue,
    replacements: BTreeMap<String, Replacement>,
    issuers: Vec<Issuer>,
    trust: Id,
    revocations: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replacement {
    managed: Credential,
    source: Id,
    rotation: Id,
    issuer: Id,
    reversible: bool,
    recipient: Recipient,
}

/// Integrations remain disabled until a separately approved registration.
/// Issuer receipts bind them to new material, never to legacy secrets.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Issuer {
    purpose: Use,
    issuer: Id,
    rotation: Id,
    reversible: bool,
    disabled: bool,
}

fn read_inputs(root: &Path, expected: Id, uid: u32) -> Result<Resources> {
    let file = legacy::regular(&root.join("references.json"), LIMIT as u64)?;
    let meta = file.metadata().map_err(|_| Source)?;
    require(
        meta.uid() == uid && meta.mode() & 0o7777 == 0o400,
        Admission,
    )?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(meta.len() + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Source)?;
    require(
        bytes.len() as u64 == meta.len() && sha256(&bytes) == expected.0,
        Provenance,
    )?;
    serde_json::from_slice(&bytes).map_err(|_| Integrity)
}

fn inputs(
    job: &Conversion,
    plan: &Evidence,
    report: &Report,
    journal: &Journal,
) -> Result<Package> {
    let root = Path::new("/run/rsim/migration");
    let Resources {
        workspaces,
        mut catalogue,
        mut replacements,
        issuers,
        trust,
        revocations,
    } = read_inputs(root, plan.references, job.profile.uid)?;
    require(
        trust.0 != [0; 32] && revocations.0 != [0; 32] && report.evidence == identity(plan)?,
        Provenance,
    )?;
    let clock = now().map_err(|_| Admission)?;
    let bases = Bases::load(journal, plan.cycles.keys().copied(), report)?;
    let (documents, archive) = workspaces.translate(&bases, clock)?;
    let records = identity(&archive)?;
    match journal.get::<crate::references::Archive>(b"history")? {
        Some(saved) => require(saved == archive, Integrity)?,
        None => journal.put(b"history", &archive)?,
    }
    let fresh = job
        .store
        .verify(job.initial.trust(), &job.keys, 1, report.graph.0)
        .map_err(|_| Integrity)?;
    let candidate = fresh.descriptor().record();
    let top = candidate.snapshot.ok_or(Integrity)?;
    let site = plan.destination;
    let key = WorkspaceKey::derive(job.keys.naming_key().map_err(|_| Admission)?);
    let mut objects = Vec::new();
    for doc in documents {
        job.keys.check().map_err(|_| Admission)?;
        let (index, body) = key
            .seal_import(site, doc.subject, doc.object, doc.kind, doc.document)
            .map_err(|_| Integrity)?;
        objects.push(Item {
            object: identifier(doc.object),
            subject: identifier(doc.subject),
            name: Id(index),
            kind: doc.kind.name().into(),
            identity_revision: doc.revision,
            sealed: encode(&body),
            expires: doc.expires,
        });
    }
    let mut receipts = BTreeSet::new();
    for issuer in &issuers {
        require(
            issuer.disabled
                && issuer.purpose != Use::Device
                && issuer.issuer.0 != [0; 32]
                && issuer.rotation.0 != [0; 32]
                && receipts.insert(issuer.rotation),
            Cutover,
        )?;
    }
    require(
        workspaces.git.iter().all(|git| {
            issuers
                .iter()
                .any(|i| i.purpose == Use::Git && i.rotation == git.replacement)
        }),
        Cutover,
    )?;
    require(
        catalogue.envelopes.is_empty() && catalogue.inventory.version >= top.inventory_version,
        Provenance,
    )?;
    let inventory_version = catalogue.inventory.version.max(1);
    catalogue.inventory.version = inventory_version;
    let mut dependencies = Vec::new();
    let mut rotations = Vec::new();
    for credential in &mut catalogue.inventory.credentials {
        let name = credential.name.clone();
        let change = replacements.remove(&name).ok_or(Cutover)?;
        require(
            change.source == identity(credential)?
                && change.managed.name == name
                && change.managed.source == CredentialSource::Managed
                && change.managed.key.is_none()
                && change.recipient.usage == Use::Device
                && change.issuer.0 != [0; 32]
                && change.rotation.0 != [0; 32]
                && receipts.insert(change.rotation),
            Cutover,
        )?;
        let mut managed = change.managed;
        managed.secret_revision = Some(inventory_version);
        managed.check().map_err(|_| Integrity)?;
        let file = root.join("replacements").join(change.rotation.to_string());
        let input = pilot::credential(&file).map_err(|_| Cutover)?;
        let secret: SecretInput = serde_json::from_slice(&input).map_err(|_| Integrity)?;
        secret
            .check(managed.kind.ok_or(Integrity)?)
            .map_err(|_| Integrity)?;
        let bytes = Zeroizing::new(serde_json::to_vec(&secret).map_err(|_| Integrity)?);
        let object = key.device_object(&site, &name);
        let envelope = change
            .recipient
            .replace(job, object, inventory_version, &bytes)
            .map_err(|_| Admission)?;
        dependencies.push(Dependency {
            key: Id(envelope.id),
            version: envelope.version,
            recipient: identifier(envelope.recipient),
            digest: Id(sha256(&envelope.ciphertext)),
        });
        require(
            catalogue.envelopes.insert(name, envelope).is_none(),
            Integrity,
        )?;
        rotations.push((change.rotation, change.issuer, change.reversible));
        *credential = managed;
    }
    require(replacements.is_empty(), Cutover)?;
    let history = identity(&(records, &issuers, &rotations, trust, revocations))?;
    let inventory = InventoryFrame::seal_import(&key, site, catalogue).map_err(|_| Integrity)?;
    Ok(Package {
        version: 1,
        site: identifier(site),
        source: report.source,
        evidence: report.evidence,
        history,
        baseline: plan.genesis,
        graph: report.graph,
        descriptor: encode(fresh.descriptor_bytes()),
        registry: encode(fresh.registry_bytes()),
        publication_key: Id(fresh.trust().publication_key),
        registry_key: Id(fresh.trust().registry_key),
        index: Id(candidate.index.digest),
        cycle: top.cycle,
        time_ms: top.time_ms,
        checkpoint: top.checkpoint,
        snapshot_inventory: top.inventory_version,
        inventory_version,
        inventory: encode(&inventory),
        dependencies,
        objects,
        requires_collection: report.requires_collection,
    })
}

pub fn export(job: &Conversion, plan: &Evidence, report: &Report, journal: &Journal) -> Result<Id> {
    job.keys.check().map_err(|_| Admission)?;
    let root = Path::new("/var/lib/rsim/migration");
    let path = root.join("candidate.json");
    // All randomized payloads belong to the same committed transfer. On
    // restart, recover the encrypted disjoint records before re-exporting.
    let package = if let Some(done) = journal.get::<Package>(b"package")? {
        require(
            done.graph == report.graph
                && done.evidence == identity(plan)?
                && done.source == report.source
                && done.baseline == plan.genesis,
            Integrity,
        )?;
        done
    } else {
        let package = inputs(job, plan, report, journal)?;
        package
            .check(plan.destination, now().map_err(|_| Admission)?)
            .map_err(|_| Integrity)?;
        journal.put(b"package", &package)?;
        package
    };
    package
        .check(plan.destination, now().map_err(|_| Admission)?)
        .map_err(|_| Integrity)?;
    let data = serde_json::to_vec(&package).map_err(|_| Integrity)?;
    require(data.len() <= LIMIT, Budget)?;
    let digest = Id(sha256(&data));
    if path.try_exists().map_err(|_| Destination)? {
        let file = legacy::regular(&path, LIMIT as u64)?;
        let meta = file.metadata().map_err(|_| Destination)?;
        require(
            meta.uid() == job.profile.uid && meta.mode() & 0o7777 == 0o400,
            Integrity,
        )?;
        let mut previous = Vec::new();
        file.take(LIMIT as u64 + 1)
            .read_to_end(&mut previous)
            .map_err(|_| Destination)?;
        require(previous == data, Integrity)?;
    } else {
        use aws_lc_rs::rand::{SecureRandom, SystemRandom};
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt};
        let mut nonce = [0u8; 32];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Destination)?;
        let temp = root.join(format!(".partial-{}", Id(nonce)));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(&temp)
            .map_err(|_| Destination)?;
        file.write_all(&data)
            .and_then(|_| file.sync_all())
            .map_err(|_| Destination)?;
        job.keys.check().map_err(|_| Admission)?;
        renameat_with(CWD, &temp, CWD, &path, RenameFlags::NOREPLACE).map_err(|_| Destination)?;
    }
    File::open(root)
        .and_then(|f| f.sync_all())
        .map_err(|_| Destination)?;
    job.keys.check().map_err(|_| Admission)?;
    Ok(digest)
}
