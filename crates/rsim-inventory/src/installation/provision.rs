use super::*;
use crate::{
    custody::{FileProvider, KeyRef, Mount, Provider, Purpose},
    publication::InitialGraph,
    security::InstallationId,
};
use rsim_store::{
    codec::RegistryPage,
    immutable::{Access, StagedGraph, Store},
};

/// The archive returns the digest of its signed escrow receipt.
#[derive(Clone, Copy)]
pub struct RegisteredKey {
    key: KeyRef,
    receipt: Digest,
    public: Option<[u8; 32]>,
}
impl RegisteredKey {
    pub fn new(provider: &dyn Provider, key: KeyRef, receipt: Digest) -> Result<Self> {
        provider.validate(key).map_err(lost)?;
        if receipt.0 == [0; 32] || key.version == 0 || key.version > i64::MAX as u64 {
            return Err(Error::Integrity);
        }
        let public = match key.purpose {
            Purpose::PublicationSignature
            | Purpose::RegistrySignature
            | Purpose::AuthoritySignature => Some(provider.verification_key(key).map_err(lost)?),
            _ => None,
        };
        Ok(Self {
            key,
            receipt,
            public,
        })
    }
}

/// Standalone installations use a separate owner verification key for recovery.
pub struct Standalone<'a> {
    pub primary: InstanceId,
    pub writer: InstanceId,
    pub owner_public: [u8; 32],
    pub activity_capacity: u64,
    pub denial_capacity: u64,
    pub root: &'a Mount,
    pub graph: &'a InitialGraph,
    pub keys: &'a [RegisteredKey],
}

pub struct Installation {
    initial: AuthorityTuple,
    graph: StagedGraph,
    owner: [u8; 32],
    credential: Secret,
    activity: i64,
    denial: i64,
    keys: Vec<RegisteredKey>,
}

impl Standalone<'_> {
    pub fn stage(
        &self,
        access: &impl Access,
        publisher: &FileProvider,
        registrar: &FileProvider,
        page: &RegistryPage,
    ) -> Result<Installation> {
        let config = self.graph;
        let site = InstallationId(config.trust.installation);
        if site.0 == [0; 16]
            || self.primary.0 == [0; 16]
            || self.writer.0 == [0; 16]
            || self.owner_public == [0; 32]
            || self.activity_capacity < 2
            || self.denial_capacity == 0
            || self.keys.len() > 256
            || config.recovery_epoch != 1
            || config.writer_epoch != 1
            || config.inventory_version != 0
            || config.publication_signer.recipient != self.writer
            || !self.keys.iter().any(|k| {
                k.key == config.publication_signer && k.public == Some(config.trust.publication_key)
            })
            || !self.keys.iter().any(|k| {
                k.key == config.registry_signer && k.public == Some(config.trust.registry_key)
            })
            || [Purpose::Audit, Purpose::AuthoritySignature, Purpose::Store]
                .iter()
                .any(|p| !self.keys.iter().any(|k| k.key.purpose == *p))
        {
            return Err(Error::Integrity);
        }
        let activity = i64::try_from(self.activity_capacity).map_err(lost)?;
        let denial = i64::try_from(self.denial_capacity).map_err(lost)?;
        let mut keys = Vec::new();
        let mut unique = std::collections::BTreeSet::new();
        for entry in self.keys {
            let k = entry.key;
            if k.installation != site
                || !unique.insert((k.id, k.version))
                || entry.public == Some(self.owner_public)
            {
                return Err(Error::Integrity);
            }
            keys.extend_from_slice(&k.id);
            keys.extend_from_slice(&k.version.to_be_bytes());
            keys.extend_from_slice(&k.recipient.0);
            keys.push(k.purpose as u8);
            keys.extend_from_slice(&entry.receipt.0);
        }
        let _dir = self.root.directory().map_err(lost)?;
        if std::fs::read_dir(&self.root.path)
            .map_err(lost)?
            .next()
            .is_some()
        {
            return Err(Error::Integrity);
        }
        let store = Store::open(&self.root.path).map_err(lost)?;
        let graph = config.stage(&store, access, publisher, registrar, page)?;
        self.root.directory().map_err(lost)?;
        let digest = graph.descriptor().digest();
        let credential = Secret::new()?;
        let initial_hash = hash(&[
            b"rsim.install.v2\0",
            &site.0,
            &self.primary.0,
            &self.writer.0,
            &self.owner_public,
            &activity.to_be_bytes(),
            &denial.to_be_bytes(),
            &digest,
            &proof(&site.0, credential.expose()),
            &keys,
        ]);
        let initial = AuthorityTuple {
            installation: site,
            primary: self.primary,
            writer: self.writer,
            recovery_epoch: 1,
            writer_epoch: 1,
            state: State::Enrolling,
            enrollment_closed: false,
            authorization: Position {
                revision: 0,
                digest: Digest(initial_hash),
            },
            publication: Position {
                revision: 0,
                digest: Digest(digest),
            },
            registry_revision: 1,
            trust_revision: 0,
            schema_version: crate::schema_version(),
            policy_version: 1,
        };
        Ok(Installation {
            initial,
            graph,
            owner: self.owner_public,
            credential,
            activity,
            denial,
            keys: self.keys.to_vec(),
        })
    }
}

impl Installation {
    pub fn initial(&self) -> AuthorityTuple {
        self.initial
    }

    /// The caller creates the journal with initial() before this transaction.
    pub async fn commit(self, admin: &Db, journal: &Journal) -> Result<Secret> {
        let t = self.initial;
        let verified = journal.verify_authority(t, InstanceId(random()?), InstanceId(random()?))?;
        if verified.namespace() != Namespace::Live || journal.checkpoint().revision != 1 {
            return Err(Error::Authority);
        }
        let ids: Vec<&[u8]> = self.keys.iter().map(|k| &k.key.id[..]).collect();
        let versions: Vec<i64> = self.keys.iter().map(|k| k.key.version as i64).collect();
        let purposes: Vec<i32> = self.keys.iter().map(|k| k.key.purpose as i32).collect();
        let recipients: Vec<&[u8]> = self.keys.iter().map(|k| &k.key.recipient.0[..]).collect();
        let receipts: Vec<&[u8]> = self.keys.iter().map(|k| &k.receipt.0[..]).collect();
        let mut client = connect(admin).await?;
        let tx = bounded(&mut client).await?;
        tx.query_one(
            "SELECT public.provision_site($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
            &[
                &&t.installation.0[..],
                &&t.primary.0[..],
                &&t.writer.0[..],
                &&proof(&t.installation.0, self.credential.expose())[..],
                &&t.authorization.digest.0[..],
                &&self.owner[..],
                &self.graph.descriptor_bytes(),
                &self.graph.registry_bytes(),
                &&self.graph.descriptor().record().index.digest[..],
                &self.activity,
                &self.denial,
                &ids,
                &versions,
                &purposes,
                &recipients,
                &receipts,
            ],
        )
        .await
        .map_err(lost)?;
        tx.commit().await.map_err(lost)?;
        let fresh = connect(admin).await?;
        let (actual, _) = read(&fresh, t).await?;
        journal.verify_authority(actual, InstanceId(random()?), InstanceId(random()?))?;
        Ok(self.credential)
    }
}

/// The owner signs the request for this exact enrollment revision.
pub struct Reissue {
    before: AuthorityTuple,
    credential: Secret,
}

impl Reissue {
    pub fn new(before: AuthorityTuple) -> Result<Self> {
        if before.state != State::Enrolling {
            return Err(Error::Forbidden);
        }
        Ok(Self {
            before,
            credential: Secret::new()?,
        })
    }
    pub fn message(&self) -> [u8; 32] {
        hash(&[
            b"rsim.reissue.v2\0",
            &self.before.installation.0,
            &self.before.authorization.digest.0,
            &proof(&self.before.installation.0, self.credential.expose()),
        ])
    }
    pub async fn commit(
        self,
        db: &Db,
        journal: &mut Journal,
        owner_public: [u8; 32],
        signature: [u8; 64],
    ) -> Result<Secret> {
        verify_approval(owner_public, &self.message(), &signature)?;
        let ctx = Context::fresh(db, journal, Namespace::Live).await?;
        if ctx.before != self.before {
            return Err(Error::Authority);
        }
        let actor = self.before.primary.0;
        ctx.local(
            db,
            journal,
            Local {
                code: 13,
                actor,
                name: "",
                password: "",
                proof: &owner_public,
                token: &proof(&self.before.installation.0, self.credential.expose()),
            },
        )
        .await?;
        Ok(self.credential)
    }
}
