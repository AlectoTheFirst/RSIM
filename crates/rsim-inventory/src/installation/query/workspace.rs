//! Durable, owner-bound records. Only opaque names, object IDs, revision
//! numbers, expiry and encrypted bodies enter the database.
mod dispatch;
use super::*;
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
pub use dispatch::{
    Delivery, Imported, IntegrationWorker, PendingCollection, SourceUpdate, SyncJob,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Collection {
    Scenario,
    Draft,
    Suite,
    SavedQuery,
    GitSource,
}
impl Collection {
    pub fn name(self) -> &'static str {
        match self {
            Self::Scenario => "scenario",
            Self::Draft => "draft",
            Self::Suite => "suite",
            Self::SavedQuery => "saved_query",
            Self::GitSource => "git_source",
        }
    }
    fn accessible(self, user: &Identity, write: bool) -> bool {
        (!write || user.has("rsim.whatif.write") && user.has("rsim.whatif.read"))
            && match self {
                Self::Suite => user.has("rsim.twin.claims"),
                Self::SavedQuery => user.has("rsim.whatif.read") && user.has("rsim.twin.query"),
                Self::GitSource => {
                    user.has("rsim.whatif.read") && (!write || user.has("rsim.admin"))
                }
                Self::Scenario | Self::Draft => user.has("rsim.whatif.read"),
            }
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub name: String,
    pub data: serde_json::Value,
}
pub struct Record {
    pub document: Document,
    pub writable: bool,
    site: [u8; 16],
    collection: Collection,
    owner: [u8; 16],
    object: [u8; 16],
    revision: i64,
}
impl Record {
    pub fn revision(&self) -> i64 {
        self.revision
    }
    pub fn owner(&self) -> [u8; 16] {
        self.owner
    }
    pub fn object(&self) -> [u8; 16] {
        self.object
    }
    fn aad(&self, index: &[u8; 32]) -> Vec<u8> {
        [
            &self.site[..],
            &self.object,
            &self.owner,
            &self.revision.to_be_bytes(),
            index,
            self.collection.name().as_bytes(),
        ]
        .concat()
    }
}
pub struct WorkspaceKey(Zeroizing<[u8; 32]>);
impl WorkspaceKey {
    pub(super) fn subkey(&self, fields: &[&[u8]]) -> [u8; 32] {
        private::mac(self.0.as_ref(), fields)
    }
    pub fn integration_target(&self, input: &[u8]) -> [u8; 32] {
        self.subkey(&[b"rsim.source.target.v1\0", input])
    }
    pub fn derive(source: &[u8; 32]) -> Self {
        Self(Zeroizing::new(private::mac(
            source,
            &[b"rsim.workspace.v1\0"],
        )))
    }
    fn label(&self, site: &[u8], kind: Collection, name: &str) -> Result<[u8; 32]> {
        if name.is_empty() || name.len() > 255 || name.chars().any(char::is_control) {
            return Err(Error::Forbidden);
        }
        Ok(private::mac(
            self.0.as_ref(),
            &[
                b"name\0",
                site,
                kind.name().as_bytes(),
                b"\0",
                name.as_bytes(),
            ],
        ))
    }
    fn cipher(&self, record: &Record) -> XChaCha20Poly1305 {
        let key = Zeroizing::new(private::mac(
            self.0.as_ref(),
            &[b"object\0", &record.site, &record.object, &record.owner],
        ));
        XChaCha20Poly1305::new((&*key).into())
    }
    /// Conversion starts each imported object at revision one in a new
    /// installation. The entire prior revision history is inside the document.
    pub fn seal_import(
        &self,
        site: [u8; 16],
        owner: [u8; 16],
        object: [u8; 16],
        collection: Collection,
        document: Document,
    ) -> Result<([u8; 32], Vec<u8>)> {
        if [site, owner, object].contains(&[0; 16]) || collection == Collection::GitSource {
            return Err(Error::Forbidden);
        }
        self.seal(&Record {
            site,
            owner,
            object,
            collection,
            document,
            writable: false,
            revision: 1,
        })
    }
    fn seal(&self, record: &Record) -> Result<([u8; 32], Vec<u8>)> {
        let index = self.label(&record.site, record.collection, &record.document.name)?;
        let src =
            Zeroizing::new(serde_json::to_vec(&record.document).map_err(|_| Error::Integrity)?);
        if src.len() > 8 * 1024 * 1024 {
            return Err(Error::Oversize);
        }
        let nonce = random::<24>()?;
        let mut data = nonce.to_vec();
        data.extend_from_slice(
            &self
                .cipher(record)
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        msg: &src,
                        aad: &record.aad(&index),
                    },
                )
                .map_err(|_| Error::Integrity)?,
        );
        Ok((index, data))
    }
    fn open(&self, mut record: Record, index: [u8; 32], data: &[u8]) -> Result<Record> {
        let (nonce, body) = data.split_at_checked(24).ok_or(Error::Integrity)?;
        let nonce: &[u8; 24] = nonce.try_into().map_err(lost)?;
        let bytes = Zeroizing::new(
            self.cipher(&record)
                .decrypt(
                    nonce.into(),
                    Payload {
                        msg: body,
                        aad: &record.aad(&index),
                    },
                )
                .map_err(|_| Error::Integrity)?,
        );
        record.document = serde_json::from_slice(&bytes).map_err(|_| Error::Integrity)?;
        if index != self.label(&record.site, record.collection, &record.document.name)? {
            return Err(Error::Integrity);
        }
        Ok(record)
    }
}

impl QueryPermit {
    fn workspace_guard(&self, kind: Collection, write: bool) -> Result<()> {
        self.check()?;
        let r = self.target.requirements().ok_or(Error::Forbidden)?;
        if !kind.accessible(self.identity(), write) {
            return Err(Error::Forbidden);
        }
        use policy::Resource;
        let allowed = match kind {
            Collection::Draft => r.policy.resource == Resource::Draft,
            Collection::Scenario => {
                r.policy.resource == Resource::Workspace
                    || r.operation == "promoteDraft"
                    || !write
                        && (r.overlay
                            || r.policy.is_reference()
                            || r.policy.resource == Resource::Draft)
            }
            Collection::Suite => {
                matches!(
                    r.operation.as_str(),
                    "runSuite" | "listSuites" | "getImpact" | "putSuite" | "deleteSuite"
                ) || !write && matches!(r.policy.resource, Resource::Workspace | Resource::Draft)
            }
            Collection::SavedQuery => {
                r.operation.ends_with("SavedQuery") || r.operation == "listSavedQueries"
            }
            Collection::GitSource => r.policy.resource == Resource::Integration,
        };
        if !allowed || (write && r.policy.change != policy::Change::Write) {
            return Err(Error::Forbidden);
        }
        Ok(())
    }

    pub async fn workspace(
        &self,
        key: &WorkspaceKey,
        kind: Collection,
        names: Option<&[String]>,
    ) -> Result<BTreeMap<String, Record>> {
        self.workspace_guard(kind, false)?;
        let l = self.lease();
        let site = l.tuple().installation.0;
        let wanted = names
            .map(|list| {
                list.iter()
                    .map(|n| key.label(&site, kind, n).map(|d| d.to_vec()))
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        let (mut client, encoded) = self.link_connection().await?;
        let tx = bounded(&mut client).await?;
        let rid = self.receipt.reservation().ok_or(Error::Audit)?.operation();
        let rows=tx.query("SELECT * FROM public.workspace_read($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            &[&encoded,&&l.lease_id()[..],&&l.instance().0[..],&&l.boot().0[..],&&l.key().id[..],
              &(l.key().version as i64),&&self.verifier[..],&&rid.0[..],&kind.name(),&wanted]).await.map_err(lost)?;
        tx.commit().await.map_err(lost)?;
        let mut out = BTreeMap::new();
        for row in rows {
            self.check()?;
            let bytes = |n: usize| row.try_get::<_, &[u8]>(n).map_err(lost);
            let record = Record {
                site,
                object: bytes(0)?.try_into().map_err(lost)?,
                owner: bytes(1)?.try_into().map_err(lost)?,
                collection: kind,
                revision: row.try_get(2).map_err(lost)?,
                writable: row.try_get(5).map_err(lost)?,
                document: Document {
                    name: String::new(),
                    data: serde_json::Value::Null,
                },
            };
            if kind == Collection::Draft && record.owner != self.subject() {
                return Err(Error::Integrity);
            }
            let record = key.open(record, bytes(3)?.try_into().map_err(lost)?, bytes(4)?)?;
            let name = record.document.name.clone();
            if names.is_some_and(|list| !list.contains(&name)) || out.insert(name, record).is_some()
            {
                // Never choose between a private and shared homonym.
                return Err(Error::Integrity);
            }
        }
        self.check()?;
        Ok(out)
    }

    /// Optimistic revision check plus a transactionally recorded outcome.
    /// No replacement can change the owner of the previous revision.
    pub async fn change_document(
        &self,
        key: &WorkspaceKey,
        kind: Collection,
        before: Option<&Record>,
        after: Option<Document>,
    ) -> Result<()> {
        if kind == Collection::GitSource {
            return Err(Error::Forbidden);
        }
        self.workspace_guard(kind, true)?;
        let l = self.lease();
        let site = l.tuple().installation;
        let promote = kind == Collection::Scenario
            && self
                .target
                .requirements()
                .is_some_and(|r| r.operation == "promoteDraft");
        if before.is_some_and(|r| {
            !r.writable
                || r.site != site.0
                || (r.collection != kind
                    && !(promote && r.collection == Collection::Draft && r.owner == self.subject()))
        }) {
            return Err(Error::Forbidden);
        }
        let removing = after.is_none();
        let document = match after {
            Some(data) => data,
            None => Document {
                name: before.ok_or(Error::PrivateMiss)?.document.name.clone(),
                data: serde_json::Value::Null,
            },
        };
        let prior = before.map_or(0, Record::revision);
        let row = Record {
            site: site.0,
            owner: before.map_or_else(|| self.subject(), Record::owner),
            object: match before {
                Some(old) => old.object,
                None => random()?,
            },
            collection: kind,
            revision: prior.checked_add(1).ok_or(Error::Integrity)?,
            writable: true,
            document,
        };
        let (index, bytes) = key.seal(&row)?;
        let (mut client, encoded) = self.link_connection().await?;
        let rid = self.receipt.reservation().ok_or(Error::Audit)?.operation();
        let op = OperationId(random()?);
        let request = audit::Request::new(audit::Decision {
            operation: op,
            actor: audit::ActorId(self.subject()),
            delegation: self.identity.delegation.map(audit::DelegationId),
            resource: Digest(self.target.resource(l)),
            action: 124,
            permission: 1,
            reason: 0,
            outcomes: 1,
            key: None,
        })
        .map_err(audit_error)?;
        let receipt = audit::reserve_audit(&mut client, site, &request)
            .await
            .map_err(audit_error)?;
        let reservation = receipt.reservation().ok_or(Error::Audit)?;
        let tx = bounded(&mut client).await?;
        self.check()?;
        let result = tx
            .query_one(
                "SELECT public.workspace_write($1::text::public.installation,
            $2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
                &[
                    &encoded,
                    &&l.lease_id()[..],
                    &&l.instance().0[..],
                    &&l.boot().0[..],
                    &&l.key().id[..],
                    &(l.key().version as i64),
                    &&self.verifier[..],
                    &&rid.0[..],
                    &&op.0[..],
                    &kind.name(),
                    &&row.object[..],
                    &&row.owner[..],
                    &prior,
                    &&index[..],
                    &bytes,
                    &removing,
                ],
            )
            .await;
        let updated = match result {
            Ok(row) => row.try_get::<_, bool>(0).map_err(lost)?,
            Err(_) => {
                tx.rollback().await.map_err(lost)?;
                let failed = bounded(&mut client).await?;
                audit::finish_action(
                    failed,
                    reservation,
                    &audit::Outcome::new(Kind::Failed, 503).map_err(audit_error)?,
                )
                .await
                .map_err(audit_error)?;
                return Err(Error::Authority);
            }
        };
        self.check()?;
        let outcome = if updated {
            audit::Outcome::new(Kind::Completed, 200)
        } else {
            audit::Outcome::new(Kind::Failed, 404)
        }
        .map_err(audit_error)?;
        audit::finish_action(tx, reservation, &outcome)
            .await
            .map_err(audit_error)?;
        if !updated {
            return Err(Error::PrivateMiss);
        }
        self.check()
    }
}
