//! Independently approved graph preparation for a different publishing identity.
//! This ceremony cannot open a dump. The import needs a separate custodian decision.
use super::*;
use crate::{
    backup::{Package, SetTrust},
    custody::{
        self, Binding, Custodian, KeyRef, OfflineDevice, RecoveryOperation, ReleaseDevice,
        provision::{Deposit, Slot},
    },
    recovery::import::handoff::{self, Approver, Evidence},
    runtime::{Bootstrap, MountConfig},
    security::{Digest, InstanceId, OperationId},
};
use rsim_store::{
    codec::{
        Reference, WrappedGeneration,
        cbor::{Decoder, Encoder},
    },
    immutable::{Access, Store},
    parts,
};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rewrap {
    graph: PathBuf,
    graph_digest: [u8; 32],
    root: MountConfig,
    custody: MountConfig,
    scratch: MountConfig,
    operation: [u8; 16],
    primary: [u8; 16],
    parent: [u8; 32],
    counter: u64,
    set: [u8; 32],
    sequence: u64,
    signing_key: [u8; 32],
    archive_key: [u8; 32],
    owner: [u8; 32],
    custodians: Vec<Approver>,
    nonce: [u8; 32],
    expires_at: u64,
    // Store, registry bootstrap and index bootstrap on the new provider.
    keys: [Archived; 3],
}

#[derive(serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    pub(super) set: [u8; 32],
    pub(super) primary: [u8; 16],
    pub(super) parent: [u8; 32],
    pub(super) counter: u64,
    pub(super) graph: GraphKeys,
    page: Vec<u8>,
}

impl Prepared {
    pub fn load(path: &Path, digest: [u8; 32]) -> Result<Self> {
        let bytes = pilot::credential(path)?;
        if digest == [0; 32] || sha256(&bytes) != digest {
            return Err(Fault::Integrity);
        }
        serde_json::from_slice(&bytes).map_err(denied)
    }

    pub(super) fn page(&self) -> Result<Reference> {
        let mut reader = Decoder::new(&self.page).map_err(denied)?;
        let page = reader.reference().map_err(denied)?;
        reader.finish().map_err(denied)?;
        page.require(rsim_store::codec::Purpose::RegistryPage)
            .map_err(denied)?;
        Ok(page)
    }
}

fn now() -> std::result::Result<u64, custody::Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| custody::Error::Denied)
}

struct Input {
    source: GraphKeys,
    counter: u64,
    parent: [u8; 32],
    store: Store,
    request: ReleaseRequest,
    records: Vec<Escrow>,
    pins: [Pin; 3],
    offline: Pin,
}

impl Rewrap {
    fn open(
        &self,
        destination: &Mount,
        naming: KeyRef,
        receipt: &crate::backup::Receipt,
    ) -> Result<Input> {
        let roots = GraphKeys::load(&self.graph, self.graph_digest)?;
        let manifest = roots.source;
        let writer = naming.recipient;
        let site = naming.installation;
        let recipient = roots.recovery.recipient().map_err(denied)?;
        let protected = [&self.root, &self.scratch, &self.custody];
        if site.0 != manifest.site
            || naming.purpose != Purpose::ContentNaming
            || naming.version <= manifest.naming.version
            || self.primary == writer.0
            || writer.0 == manifest.instance
            || self.owner == [0; 32]
            || self.parent == [0; 32]
            || self.sequence == 0
            || self.expires_at <= now().map_err(denied)?
            || self.scratch.mount_id == self.custody.mount_id
            || destination.mount_id == self.custody.mount_id
            || destination.owner != self.scratch.owner
            || destination.owner != self.custody.owner
            || protected.iter().enumerate().any(|(i, m)| {
                (m.device, m.inode) == (destination.device, destination.inode)
                    || protected[..i]
                        .iter()
                        .any(|n| (m.device, m.inode) == (n.device, n.inode))
            })
        {
            return Err(Fault::Forbidden);
        }
        destination.directory().map_err(denied)?;
        let root: Mount = self.root.clone().into();
        root.directory().map_err(denied)?;
        let store = Store::open(&root.path).map_err(denied)?;
        store
            .signed_roots(
                &manifest.trust(),
                (root.device, root.inode),
                self.counter,
                self.parent,
            )
            .map_err(denied)?;
        Package::authenticate(
            &store,
            &SetTrust {
                recipient,
                signing_key: self.signing_key,
                archive_key: self.archive_key,
                digest: self.set,
                sequence: self.sequence,
            },
            receipt,
        )?;
        let records = roots.deposits()?;
        let old = manifest.roots().all();
        let mut pins = [old[0]; 3];
        for (i, key) in self.keys.iter().enumerate() {
            let (entry, _) = key
                .verified(site, old[i].key.purpose, roots.recovery, roots.archive_key)
                .map_err(denied)?;
            let k = entry.pin.key;
            if k.recipient != writer || k.version <= old[i].key.version {
                return Err(Fault::Forbidden);
            }
            pins[i] = entry.pin;
        }
        let mut ids = std::collections::BTreeSet::from([naming.id]);
        if pins.iter().any(|p| !ids.insert(p.key.id)) {
            return Err(Fault::Integrity);
        }
        let offline = Pin {
            key: recipient.key(),
            fingerprint: Digest(roots.recovery.root.fingerprint),
        };
        // The authorized destination includes the new key identities and signed receipts.
        let mut hash = Vec::from(b"rsim.recovery.rewrap.v1\0".as_slice());
        hash.extend(self.nonce);
        hash.extend(self.graph_digest);
        hash.extend(self.parent);
        hash.extend(self.counter.to_be_bytes());
        hash.extend(writer.0);
        hash.extend(naming.id);
        hash.extend(naming.version.to_be_bytes());
        for p in &pins {
            hash.extend(p.key.id);
            hash.extend(p.key.version.to_be_bytes());
            hash.extend(p.fingerprint.0);
        }
        if self.nonce == [0; 32] {
            return Err(Fault::Forbidden);
        }
        let request = ReleaseRequest {
            installation: site,
            operation: OperationId(self.operation),
            destination: InstanceId(self.primary),
            set: Digest(self.set),
            nonce: sha256(&hash),
            expires_at: self.expires_at,
            purpose: RecoveryOperation::ReplaceSite,
        };
        request.message(&records).map_err(denied)?;
        Ok(Input {
            source: roots,
            counter: self.counter,
            parent: self.parent,
            store,
            records,
            request,
            pins,
            offline,
        })
    }

    pub fn message(
        &self,
        destination: &Mount,
        naming: KeyRef,
        proof: &Evidence,
    ) -> Result<Vec<u8>> {
        let input = self.open(destination, naming, &proof.receipt()?)?;
        input.request.message(&input.records).map_err(denied)
    }

    pub fn prepare(
        self,
        destination: Mount,
        naming: KeyRef,
        evidence: Evidence,
        deposit: impl FnOnce(&Deposit) -> std::result::Result<[u8; 64], custody::Error>,
        archive: Custodian,
        decoder: impl Fn() -> Result<parts::Decoder>,
        valid: impl Fn() -> bool,
    ) -> Result<Prepared> {
        let (receipt, policy, approvals) =
            handoff::authorize(self.owner, &self.custodians, evidence)?;
        let input = self.open(&destination, naming, &receipt)?;
        let source = &input.source;
        let check = || {
            if !valid() || now().map_err(denied)? >= self.expires_at {
                Err(Fault::Authority)
            } else {
                Ok(())
            }
        };
        check()?;
        if archive.verification_key != source.archive_key || archive.id.0 == [0; 16] {
            return Err(Fault::Forbidden);
        }
        let mount: Mount = self.scratch.clone().into();
        mount.empty_destination().map_err(denied)?;
        let device = OfflineDevice::open(
            self.custody.clone().into(),
            input.offline,
            policy,
            input.request.destination,
            now,
        )
        .map_err(denied)?;
        let released = device
            .release(input.request, &input.records, &approvals)
            .map_err(denied)?;
        check()?;
        let name_key = released.last().ok_or(Fault::Integrity)?;
        let slot = Slot {
            site: naming.installation.0,
            purpose: naming.purpose as u8,
            recipient: naming.recipient.0,
            id: naming.id,
            version: naming.version,
        };
        let mut archive_record = None;
        let new_name = name_key
            .reissue_naming(
                &destination,
                naming,
                source.recovery.recipient().map_err(denied)?,
                archive,
                |escrow| {
                    let record = Deposit::new(slot, source.recovery, escrow)?;
                    let signature = deposit(&record)?;
                    check().map_err(|_| custody::Error::Denied)?;
                    archive_record = Some(Archived {
                        deposit: record,
                        signature: signature.to_vec(),
                    });
                    Ok(signature)
                },
            )
            .map_err(denied)?;
        let mut prior = Inventory::new(naming.installation);
        for key in released {
            check()?;
            let pin = key.install(&mount).map_err(denied)?;
            prior.register(pin, Status::ReadOnly).map_err(denied)?;
        }
        let prior = FileProvider::open(mount, prior).map_err(denied)?;
        let mut next = Inventory::new(naming.installation);
        for pin in input.pins.into_iter().chain([new_name]) {
            next.register(pin, Status::Active).map_err(denied)?;
        }
        let next = FileProvider::open(destination, next).map_err(denied)?;
        let (manifest, page) = input.stage(&prior, &next, new_name, decoder, check)?;
        check()?;
        let [store, registry, index] = self.keys;
        let graph = GraphKeys {
            source: manifest,
            recovery: source.recovery,
            archive_key: source.archive_key,
            records: [
                store,
                registry,
                index,
                archive_record.ok_or(Fault::Integrity)?,
            ],
        };
        graph.deposits()?;
        Ok(Prepared {
            set: self.set,
            primary: self.primary,
            parent: self.parent,
            counter: self.counter,
            graph,
            page,
        })
    }
}

impl Input {
    fn stage(
        &self,
        source: &FileProvider,
        destination: &FileProvider,
        naming: Pin,
        decoder: impl Fn() -> Result<parts::Decoder>,
        check: impl Fn() -> Result<()>,
    ) -> Result<(Manifest, Vec<u8>)> {
        let old = &self.source.source;
        let reader = Reader::checked(source, old, &self.store, decoder()?, &check)?;
        let access = reader.access()?;
        let graph = self
            .store
            .verify(&old.trust(), &access, self.counter, self.parent)
            .map_err(denied)?;
        let roots = old.roots();
        let [kek, registry, index] = self.pins;
        let rewrap =
            |before: KeyRef, after: KeyRef, id: [u8; 32], bytes: &[u8]| -> Result<Vec<u8>> {
                check()?;
                let binding = Binding {
                    object: id,
                    version: 1,
                };
                let secret = source.unwrap(before, binding, bytes).map_err(denied)?;
                check()?;
                let envelope = destination.wrap(after, binding, &secret).map_err(denied)?;
                check()?;
                Ok(envelope)
            };
        let bootstrap = |before: Pin, after: Pin, prior: Bootstrap| -> Result<Bootstrap> {
            let bytes = self.store.envelope(prior.envelope).map_err(denied)?;
            let wrap = rewrap(before.key, after.key, prior.id, &bytes)?;
            Ok(Bootstrap {
                key: after.into(),
                id: prior.id,
                envelope: self.store.put_envelope(&wrap).map_err(denied)?,
            })
        };
        let next = Manifest {
            instance: kek.key.recipient.0,
            store: kek.into(),
            naming: naming.into(),
            registry: bootstrap(roots.registry, registry, old.registry)?,
            index: bootstrap(roots.index, index, old.index)?,
            ..*old
        };
        let opened = Reader::checked(destination, &next, &self.store, decoder()?, &check)?;
        let next_access = opened.access()?;
        if access.naming_key().map_err(denied)? != next_access.naming_key().map_err(denied)? {
            return Err(Fault::Integrity);
        }
        let entries = self
            .store
            .registry_entries(&graph, &access)
            .map_err(denied)?
            .into_iter()
            .map(|entry| {
                Ok(WrappedGeneration {
                    generation: entry.generation,
                    key_id: kek.key.id,
                    key_version: kek.key.version,
                    recipient: kek.key.recipient.0,
                    envelope: rewrap(roots.store.key, kek.key, entry.generation, &entry.envelope)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let page = self
            .store
            .replacement_registry(&graph, next.registry.id, entries, &next_access)
            .map_err(denied)?;
        let mut encoded = Encoder(Vec::new());
        encoded.reference(&page);
        check()?;
        Ok((next, encoded.finish().map_err(denied)?))
    }
}
