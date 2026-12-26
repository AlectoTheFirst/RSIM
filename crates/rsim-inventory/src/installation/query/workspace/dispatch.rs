//! Service dispatch has its own encryption domains. A Git worker receives
//! only a per-source, per-revision return key. It cannot open the workspace,
//! or write an interactive scenario, even when it imports a matching name.
use super::*;
use crate::{
    custody::FileProvider,
    scoped::{Envelope, Recipients, Use},
};
use tokio_postgres::types::ToSql;
mod worker;
pub use worker::{Delivery, IntegrationWorker, SyncJob};

pub struct SourceUpdate {
    pub document: Document,
    pub target: [u8; 32],
    pub interval: i32,
    pub git: Zeroizing<Vec<u8>>,
    pub hook: Option<Zeroizing<Vec<u8>>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Imported {
    pub scenarios: Vec<Document>,
    pub suites: Vec<Document>,
}
#[derive(Clone, Copy)]
struct Binding {
    site: [u8; 16],
    object: [u8; 16],
    revision: i64,
}
impl Binding {
    fn object(self, target: &[u8; 32]) -> [u8; 32] {
        hash(&[
            b"rsim.source.v1\0",
            &self.site,
            &self.object,
            &self.revision.to_be_bytes(),
            target,
        ])
    }
    fn return_key(self, key: &WorkspaceKey) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(key.subkey(&[
            b"rsim.import.v1\0",
            &self.site,
            &self.object,
            &self.revision.to_be_bytes(),
        ]))
    }
    fn aad(self, job: &[u8; 16], version: i64) -> Vec<u8> {
        [
            &self.site[..],
            &self.object,
            &self.revision.to_be_bytes(),
            job,
            &version.to_be_bytes(),
        ]
        .concat()
    }
}
fn encrypt(key: &[u8; 32], aad: &[u8], bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.is_empty() || bytes.len() > 8 * 1024 * 1024 {
        return Err(Error::Oversize);
    }
    let nonce = random::<24>()?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(
        &XChaCha20Poly1305::new(key.into())
            .encrypt((&nonce).into(), Payload { msg: bytes, aad })
            .map_err(|_| Error::Integrity)?,
    );
    Ok(out)
}
fn decrypt(key: &[u8; 32], aad: &[u8], bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (nonce, body) = bytes.split_at_checked(24).ok_or(Error::Integrity)?;
    let nonce: &[u8; 24] = nonce.try_into().map_err(lost)?;
    Ok(Zeroizing::new(
        XChaCha20Poly1305::new(key.into())
            .decrypt(nonce.into(), Payload { msg: body, aad })
            .map_err(|_| Error::Integrity)?,
    ))
}
fn encode(v: impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(&v).map_err(|_| Error::Integrity)
}

impl QueryPermit {
    /// The caller presents the approved request and the prior revision. A
    /// rotation always replaces all managed credentials for this source.
    pub async fn configure_source(
        &self,
        key: &WorkspaceKey,
        recipients: &Recipients,
        before: Option<&Record>,
        update: Option<SourceUpdate>,
    ) -> Result<([u8; 16], i64)> {
        self.workspace_guard(Collection::GitSource, true)?;
        let removing = update.is_none();
        let lease = self.lease();
        let site = lease.tuple().installation.0;
        let actor = self.subject();
        if before.is_some_and(|r| {
            r.site != site
                || r.collection != Collection::GitSource
                || !r.writable
                || r.owner != actor
        }) || self.target.requirements().map(|r| r.operation.as_str())
            != Some(if removing {
                "deleteGithubSource"
            } else {
                "putGithubSource"
            })
        {
            return Err(Error::Forbidden);
        }
        let prior = before.map_or(0, Record::revision);
        let object = match before {
            Some(r) => r.object,
            None => random()?,
        };
        let revision = prior.checked_add(1).ok_or(Error::Integrity)?;
        let binding = Binding {
            site,
            object,
            revision,
        };
        let mut endpoint = None;
        let mut interval = 0;
        let mut git = None;
        let mut hook = None;
        let document = if let Some(source) = update {
            if before.is_some_and(|r| r.document.name != source.document.name)
                || source.target == [0; 32]
            {
                return Err(Error::Forbidden);
            }
            let domain = binding.object(&source.target);
            let mut input = Zeroizing::new(binding.return_key(key).to_vec());
            input.extend_from_slice(&source.git);
            git = Some(recipients.for_use(Use::Git)?.seal(
                lease,
                Use::Git,
                domain,
                revision as u64,
                &input,
            )?);
            if let Some(raw) = source.hook {
                hook = Some(recipients.for_use(Use::Webhook)?.seal(
                    lease,
                    Use::Webhook,
                    domain,
                    revision as u64,
                    &raw,
                )?);
            }
            endpoint = Some(source.target);
            interval = source.interval;
            source.document
        } else {
            Document {
                name: before.ok_or(Error::Forbidden)?.document.name.clone(),
                data: serde_json::Value::Null,
            }
        };
        let row = Record {
            document,
            site,
            owner: actor,
            object,
            collection: Collection::GitSource,
            revision,
            writable: true,
        };
        let (index, bytes) = key.seal(&row)?;
        let git = git.as_ref();
        let hook = hook.as_ref();
        self.operational_write(
            124,
            "SELECT public.configure_source($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,
            $10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24)",
            &[
                &&object[..],
                &prior,
                &&index[..],
                &bytes,
                &removing,
                &endpoint.as_ref().map(|v| &v[..]),
                &interval,
                &git.map(encode).transpose()?,
                &git.map(|v| &v.recipient[..]),
                &git.map(|v| &v.id[..]),
                &git.map(|v| v.version as i64),
                &hook.map(encode).transpose()?,
                &hook.map(|v| &v.recipient[..]),
                &hook.map(|v| &v.id[..]),
                &hook.map(|v| v.version as i64),
            ],
        )
        .await?;
        Ok((object, revision))
    }

    pub async fn imports(
        &self,
        key: &WorkspaceKey,
        kind: Collection,
    ) -> Result<BTreeMap<String, Record>> {
        self.workspace_guard(kind, false)?;
        if !matches!(kind, Collection::Scenario | Collection::Suite)
            || !self.identity().has("rsim.whatif.read")
        {
            return Err(Error::Forbidden);
        }
        let l = self.lease();
        let site = l.tuple().installation.0;
        let (mut client, encoded) = self.link_connection().await?;
        let tx = bounded(&mut client).await?;
        let rid = self.receipt.reservation().ok_or(Error::Audit)?.operation();
        let rows=tx.query("SELECT * FROM public.source_imports($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8)",
            &[&encoded,&&l.lease_id()[..],&&l.instance().0[..],&&l.boot().0[..],&&l.key().id[..],
              &(l.key().version as i64),&&self.verifier[..],&&rid.0[..]]).await.map_err(lost)?;
        tx.commit().await.map_err(lost)?;
        let mut out = BTreeMap::new();
        for row in rows {
            self.check()?;
            let id = |i: usize| -> Result<[u8; 16]> {
                row.try_get::<_, &[u8]>(i)
                    .map_err(lost)?
                    .try_into()
                    .map_err(lost)
            };
            let binding = Binding {
                site,
                object: id(0)?,
                revision: row.try_get(2).map_err(lost)?,
            };
            let version = row.try_get(4).map_err(lost)?;
            let raw = decrypt(
                &binding.return_key(key),
                &binding.aad(&id(3)?, version),
                row.try_get(5).map_err(lost)?,
            )?;
            let batch: Imported = serde_json::from_slice(&raw).map_err(|_| Error::Integrity)?;
            let docs = if kind == Collection::Scenario {
                batch.scenarios
            } else {
                batch.suites
            };
            for document in docs {
                let name = document.name.clone();
                let row = Record {
                    site,
                    owner: id(1)?,
                    object: binding.object,
                    revision: version,
                    document,
                    writable: false,
                    collection: kind,
                };
                if out.len() >= 512 || out.insert(name, row).is_some() {
                    return Err(Error::Integrity);
                }
            }
        }
        self.check()?;
        Ok(out)
    }

    /// The same request id and principal select the same job. Changing an
    /// approved target under that id fails the database comparison.
    pub async fn enqueue(
        &self,
        key: &WorkspaceKey,
        id: [u8; 16],
        revision: i64,
        source: Option<(&Record, [u8; 32])>,
        request: &Call,
    ) -> Result<[u8; 16]> {
        if id == [0; 16] || revision < 1 || QueryTarget::operation(request, false)? != self.target {
            return Err(Error::Forbidden);
        }
        let tuple = self.lease().tuple();
        let site = tuple.installation.0;
        let idem = key.subkey(&[
            b"rsim.job.v1\0",
            &site,
            &tuple.recovery_epoch.to_be_bytes(),
            &self.subject(),
            &self.identity.delegation.unwrap_or_default(),
            &id,
        ]);
        let job: [u8; 16] = idem[..16].try_into().map_err(lost)?;
        let (object, target, payload) = if let Some((r, target)) = source {
            self.workspace_guard(Collection::GitSource, false)?;
            if request.operation != "syncGithubSource"
                || r.owner != self.subject()
                || r.site != site
                || r.collection != Collection::GitSource
                || r.revision != revision
            {
                return Err(Error::Forbidden);
            }
            (Some(r.object), target, None)
        } else {
            if !matches!(
                request.operation.as_str(),
                "collectDevice" | "collectGroup" | "replacePin" | "importSites"
            ) {
                return Err(Error::Forbidden);
            }
            let raw = Zeroizing::new(encode(request)?);
            let target = key.subkey(&[
                b"rsim.collect.request.v1\0",
                &site,
                &job,
                &revision.to_be_bytes(),
                &tuple.publication.digest.0,
                &tuple.trust_revision.to_be_bytes(),
                &raw,
            ]);
            let secret = Zeroizing::new(key.subkey(&[b"rsim.dispatch.v1\0", &site, &job]));
            (None, target, Some(encrypt(&secret, &target, &raw)?))
        };
        self.operational_write(126,"SELECT public.enqueue_work($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
            &[&&job[..],&&idem[..],&&target[..],&object.as_ref().map(|o|&o[..]),&revision,&payload]).await?;
        Ok(job)
    }
}
