//! Scoped application inventory. A writer must present both the original
//! request reservation and a separately committed mutation decision.
use super::*;
use crate::{AuditRecord, IgnoredDevice, Inventory, Site, scoped};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tokio_postgres::types::ToSql;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalogue {
    pub inventory: Inventory,
    pub sites: Vec<Site>,
    #[serde(default)]
    pub site_sources: BTreeMap<String, String>,
    pub ignored: Vec<IgnoredDevice>,
    pub history: Vec<AuditRecord>,
    pub envelopes: BTreeMap<String, scoped::Envelope>,
}

fn address(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "/@?#\\".contains(c))
}
fn check_settings(s: &crate::Settings, inv: &crate::Inventory) -> bool {
    s.tls_trust != Some(crate::TlsTrust::None)
        && s.credential
            .as_deref()
            .is_none_or(|n| inv.credential(n).is_some())
        && s.route.as_deref().is_none_or(|n| inv.route(n).is_some())
        && s.tls_ca_file.as_ref().is_none_or(|s| {
            s.strip_prefix("/run/rsim/ca/")
                .is_some_and(crate::valid_name)
        })
}
impl Catalogue {
    pub fn validate(&self) -> Result<()> {
        use crate::{CredentialSource, scoped::Use, security::Fault};
        let state = self;
        let c = &state.inventory;
        if c.collection.check().is_err()
            || c.resolve().is_err()
            || c.credentials.iter().any(|v| {
                v.check().is_err()
                    || v.source != CredentialSource::Managed
                    || state.envelopes.get(&v.name).is_none_or(|e| {
                        Some(e.revision) != v.secret_revision || e.usage != Use::Device
                    })
            })
            || c.groups.iter().any(|g| {
                !crate::COLLECTOR_VENDORS.iter().any(|(v, _)| *v == g.vendor)
                    || !check_settings(&g.settings, c)
            })
            || c.devices.iter().any(|d| {
                !address(&d.address)
                    || !check_settings(&d.settings, c)
                    || d.site
                        .as_ref()
                        .is_some_and(|s| !state.sites.iter().any(|site| site.name == *s))
            })
            || c.jump_hosts
                .iter()
                .any(|j| !address(&j.address) || c.credential(&j.credential).is_none())
            || c.routes.iter().any(|r| {
                r.jumps.len() > 8
                    || r.jumps.iter().any(|n| c.jump_host(n).is_none())
                    || r.proxy_credential
                        .as_deref()
                        .is_some_and(|n| c.credential(n).is_none())
                    || r.proxy
                        .as_deref()
                        .is_some_and(|url| !url.strip_prefix("https://").is_some_and(address))
            })
            || c.bindings
                .edge_devices
                .iter()
                .any(|b| !c.devices.iter().any(|d| d.name == b.device))
            || c.bindings
                .fabric_ports
                .iter()
                .any(|b| !c.devices.iter().any(|d| d.name == b.device))
        {
            return Err(Fault::Forbidden);
        }
        Ok(())
    }
}

pub struct InventoryFrame {
    pub contents: Catalogue,
    pub observed: String,
    revision: i64,
    site: [u8; 16],
}
impl WorkspaceKey {
    fn catalogue_cipher(&self, site: &[u8]) -> XChaCha20Poly1305 {
        let key = Zeroizing::new(self.subkey(&[b"inventory\0", site]));
        XChaCha20Poly1305::new((&*key).into())
    }
    pub fn device_object(&self, site: &[u8; 16], name: &str) -> [u8; 32] {
        self.subkey(&[b"device credential\0", site, name.as_bytes()])
    }
}
impl InventoryFrame {
    pub(crate) fn site_id(&self) -> [u8; 16] {
        self.site
    }
    pub(crate) fn next_payload(mut self, key: &WorkspaceKey) -> Result<Vec<u8>> {
        let version = self.revision.checked_add(1).ok_or(Error::Integrity)?;
        self.contents.inventory.version = version as u64;
        self.encrypt(key, version)
    }
    pub fn seal_import(
        key: &WorkspaceKey,
        site: [u8; 16],
        catalogue: Catalogue,
    ) -> Result<Vec<u8>> {
        let version = i64::try_from(catalogue.inventory.version).map_err(|_| Error::Integrity)?;
        if version < 1
            || catalogue.envelopes.len() != catalogue.inventory.credentials.len()
            || catalogue.inventory.credentials.iter().any(|c| {
                c.secret_revision != Some(version as u64)
                    || catalogue
                        .envelopes
                        .get(&c.name)
                        .is_none_or(|e| e.object != key.device_object(&site, &c.name))
            })
        {
            return Err(Error::Integrity);
        }
        catalogue.validate()?;
        Self {
            site,
            revision: version,
            contents: catalogue,
            observed: String::new(),
        }
        .encrypt(key, version)
    }
    fn encrypt(&self, key: &WorkspaceKey, version: i64) -> Result<Vec<u8>> {
        let src = Zeroizing::new(serde_json::to_vec(&self.contents).map_err(|_| Error::Integrity)?);
        if src.len() > 33_554_432 {
            return Err(Error::Oversize);
        }
        let nonce = random::<24>()?;
        let aad = [&self.site[..], &version.to_be_bytes()].concat();
        let mut payload = nonce.to_vec();
        payload.extend_from_slice(
            &key.catalogue_cipher(&self.site)
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        msg: &src,
                        aad: &aad,
                    },
                )
                .map_err(|_| Error::Integrity)?,
        );

        Ok(payload)
    }
    fn open(key: &WorkspaceKey, site: [u8; 16], row: tokio_postgres::Row) -> Result<Self> {
        let revision: i64 = row.try_get(0).map_err(lost)?;
        let payload: Option<&[u8]> = row.try_get(1).map_err(lost)?;
        let observed = row.try_get(2).map_err(lost)?;
        let contents: Catalogue = match (revision, payload) {
            (0, None) => Catalogue::default(),
            (v, Some(encrypted)) if v > 0 => {
                let (nonce, data) = encrypted.split_at_checked(24).ok_or(Error::Integrity)?;
                let nonce: &[u8; 24] = nonce.try_into().map_err(lost)?;
                let aad = [&site[..], &revision.to_be_bytes()].concat();
                let plain = Zeroizing::new(
                    key.catalogue_cipher(&site)
                        .decrypt(
                            nonce.into(),
                            Payload {
                                msg: data,
                                aad: &aad,
                            },
                        )
                        .map_err(|_| Error::Integrity)?,
                );
                serde_json::from_slice(&plain).map_err(|_| Error::Integrity)?
            }
            _ => return Err(Error::Integrity),
        };
        if contents.inventory.version != revision as u64 {
            return Err(Error::Integrity);
        }
        Ok(Self {
            contents,
            observed,
            revision,
            site,
        })
    }

    /// The collector receives the same version it approved. Its device
    /// opener is separate from the inventory decryption key.
    pub async fn collector(db: &Db, lease: &Lease, key: &WorkspaceKey) -> Result<Self> {
        lease.check()?;
        if lease.service() != "rsim_collector" || lease.key().purpose != Purpose::Store {
            return Err(Error::Forbidden);
        }
        let mut client = connect(db).await?;
        let (active, encoded) = read(&client, lease.tuple()).await?;
        if active != lease.tuple() {
            return Err(Error::Authority);
        }
        let tx = bounded(&mut client).await?;
        let row=tx.query_one("SELECT * FROM public.inventory_frame($1::text::public.installation,$2,$3,$4,$5,$6,NULL,NULL)",
            &[&encoded,&&lease.lease_id()[..],&&lease.instance().0[..],&&lease.boot().0[..],
            &&lease.key().id[..],&(lease.key().version as i64)]).await.map_err(lost)?;
        tx.commit().await.map_err(lost)?;
        lease.check()?;
        let frame = Self::open(key, active.installation.0, row)?;
        lease.check()?;
        Ok(frame)
    }
}

pub async fn expire_drafts(db: &Db, lease: &Lease) -> Result<usize> {
    lease.check()?;
    if lease.service() != "rsim_api" || lease.key().purpose != Purpose::Store {
        return Err(Error::Forbidden);
    }
    let mut client = connect(db).await?;
    let (current, encoded) = read(&client, lease.tuple()).await?;
    if current != lease.tuple() {
        return Err(Error::Authority);
    }
    let tx = bounded(&mut client).await?;
    let row = tx
        .query_one(
            "SELECT public.expire_drafts($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9)",
            &[
                &encoded,
                &&lease.lease_id()[..],
                &&lease.instance().0[..],
                &&lease.boot().0[..],
                &&lease.key().id[..],
                &(lease.key().version as i64),
                &&random::<16>()?[..],
                &&random::<16>()?[..],
                &&random::<16>()?[..],
            ],
        )
        .await
        .map_err(lost)?;
    lease.check()?;
    tx.commit().await.map_err(lost)?;
    lease.check()?;
    usize::try_from(row.try_get::<_, i32>(0).map_err(lost)?).map_err(lost)
}

impl QueryPermit {
    async fn operation_row(
        &self,
        tx: &Transaction<'_>,
        encoded: &str,
        statement: &str,
        extra: &[&(dyn ToSql + Sync)],
    ) -> Result<tokio_postgres::Row> {
        let lease = &self.lease;
        self.check()?;
        let operation = self.receipt.reservation().ok_or(Error::Audit)?.operation();
        let id = lease.lease_id();
        let holder = lease.instance();
        let boot = lease.boot();
        let key = lease.key();
        let version = key.version as i64;
        let fixed: [&(dyn ToSql + Sync); 8] = [
            &encoded,
            &&id[..],
            &&holder.0[..],
            &&boot.0[..],
            &&key.id[..],
            &version,
            &&self.verifier[..],
            &&operation.0[..],
        ];
        let mut params = fixed.to_vec();
        params.extend_from_slice(extra);
        let row = tx.query_one(statement, &params).await.map_err(lost)?;
        self.check()?;
        Ok(row)
    }

    pub(super) async fn operational_read(
        &self,
        statement: &str,
        extra: &[&(dyn ToSql + Sync)],
    ) -> Result<tokio_postgres::Row> {
        let (mut client, encoded) = self.link_connection().await?;
        let tx = bounded(&mut client).await?;
        let result = self.operation_row(&tx, &encoded, statement, extra).await?;
        tx.commit().await.map_err(lost)?;
        self.check()?;
        Ok(result)
    }

    pub(super) async fn operational_write(
        &self,
        action: u16,
        statement: &str,
        extra: &[&(dyn ToSql + Sync)],
    ) -> Result<()> {
        self.revalidate().await?;
        let (mut client, encoded) = self.link_connection().await?;
        let op = OperationId(random()?);
        let decision = audit::Request::new(audit::Decision {
            operation: op,
            actor: audit::ActorId(self.subject()),
            delegation: self.identity.delegation.map(audit::DelegationId),
            resource: Digest(self.target.resource(&self.lease)),
            action,
            permission: 1,
            reason: 0,
            outcomes: 1,
            key: None,
        })
        .map_err(audit_error)?;
        let receipt = audit::reserve_audit(&mut client, self.lease.tuple().installation, &decision)
            .await
            .map_err(audit_error)?;
        let approval = receipt.reservation().ok_or(Error::Audit)?;
        let tx = bounded(&mut client).await?;
        let operation = &op.0[..];
        let mut params: Vec<&(dyn ToSql + Sync)> = vec![&operation];
        params.extend_from_slice(extra);
        let changed = self
            .operation_row(&tx, &encoded, statement, &params)
            .await
            .and_then(|row| row.try_get::<_, bool>(0).map_err(lost));
        let (tx, result, outcome) = match changed {
            Ok(true) => (tx, Ok(()), audit::Outcome::new(Kind::Completed, 200)),
            failure => {
                tx.rollback().await.map_err(lost)?;
                let error = failure.err().unwrap_or(Error::Forbidden);
                (
                    bounded(&mut client).await?,
                    Err(error),
                    audit::Outcome::new(Kind::Failed, error.http_status()),
                )
            }
        };
        audit::finish_action(tx, approval, &outcome.map_err(audit_error)?)
            .await
            .map_err(audit_error)?;
        result?;
        self.check()
    }

    pub async fn directory(&self, start: i32, limit: i32) -> Result<serde_json::Value> {
        let r = self.target.requirements().ok_or(Error::Forbidden)?;
        if !(r.policy.resource == policy::Resource::Admin
            && r.policy.change == policy::Change::Read
            || matches!(r.operation.as_str(), "listTokens" | "listSshPins"))
            || !(0..=1_000_000).contains(&start)
            || !(1..=200).contains(&limit)
        {
            return Err(Error::Forbidden);
        }
        let row=self.operational_read(
            "SELECT public.directory_page($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            &[&start,&limit]).await?;
        let data: &str = row.try_get(0).map_err(lost)?;
        if data.len() > 1_048_576 {
            return Err(Error::Oversize);
        }
        serde_json::from_str(data).map_err(|_| Error::Integrity)
    }

    pub async fn inventory(&self, key: &WorkspaceKey) -> Result<InventoryFrame> {
        if !self
            .target
            .requirements()
            .is_some_and(|r| r.policy.resource == policy::Resource::Inventory)
        {
            return Err(Error::Forbidden);
        }
        let row=self.operational_read("SELECT * FROM public.inventory_frame($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8)",&[]).await?;
        let frame = InventoryFrame::open(key, self.lease.tuple().installation.0, row)?;
        self.check()?;
        Ok(frame)
    }

    pub async fn write_inventory(
        &self,
        key: &WorkspaceKey,
        mut frame: InventoryFrame,
        credential: Option<&str>,
    ) -> Result<()> {
        let r = self.target.requirements().ok_or(Error::Forbidden)?;
        if r.policy.resource != policy::Resource::Inventory
            || r.policy.change != policy::Change::Write
            || frame.site != self.lease.tuple().installation.0
            || (r.operation == "putCredential") != credential.is_some()
        {
            return Err(Error::Forbidden);
        }
        let version = frame.revision.checked_add(1).ok_or(Error::Integrity)?;
        frame.contents.inventory.version = version as u64;
        let dependency = credential
            .map(|name| frame.contents.envelopes.get(name).ok_or(Error::Integrity))
            .transpose()?;
        let payload = frame.encrypt(key, version)?;
        self.operational_write(125,"SELECT public.inventory_commit($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
            &[&frame.revision,&payload,&dependency.map(|d|&d.recipient[..]),&dependency.map(|d|&d.id[..]),
            &dependency.map(|d|d.version as i64),&dependency.map(|d|hash(&[&d.ciphertext]).to_vec())]).await
    }
}
