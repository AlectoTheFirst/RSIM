//! Resolve one authorized collection request without exposing caller
//! credentials. A transport digest can be installed once, before claim.
//! It binds the requested selection to the live policy and graph.
use super::*;
use crate::security::AuthorityTuple;
use crate::{
    device_trust::{Identity as Device, Transport},
    jobs::{self, Job},
};
use tokio_postgres::Row;
type Receipt = [u8; 32];

pub struct PendingCollection {
    pub job: Job,
    pub inventory_version: u64,
    pub request: Option<Call>,
    pub pin: Option<(Device, Receipt)>,
    pub approved: Option<Digest>,
    tuple: AuthorityTuple,
}

impl WorkspaceKey {
    pub fn dispatch_digest(
        &self,
        tuple: AuthorityTuple,
        job: [u8; 16],
        revision: i64,
        request: &Call,
    ) -> Result<Receipt> {
        let raw = Zeroizing::new(encode(request)?);
        Ok(self.subkey(&[
            b"rsim.collect.request.v1\0",
            &tuple.installation.0,
            &job,
            &revision.to_be_bytes(),
            &tuple.publication.digest.0,
            &tuple.trust_revision.to_be_bytes(),
            &raw,
        ]))
    }
}

async fn transact(
    db: &Db,
    lease: &Lease,
    sql: &str,
    extra: &[&(dyn ToSql + Sync)],
) -> Result<Option<Row>> {
    lease.check()?;
    if lease.service() != "rsim_collector"
        || lease.key().purpose != Purpose::Store
        || lease.instance() != lease.tuple().writer
    {
        return Err(Error::Forbidden);
    }
    let mut client = connect(db).await?;
    let (tuple, encoded) = read(&client, lease.tuple()).await?;
    if tuple != lease.tuple() {
        return Err(Error::Authority);
    }
    let tx = bounded(&mut client).await?;
    let lid = lease.lease_id();
    let holder = lease.instance();
    let boot = lease.boot();
    let key = lease.key();
    let params: [&(dyn ToSql + Sync); 6] = [
        &encoded,
        &&lid[..],
        &&holder.0[..],
        &&boot.0[..],
        &&key.id[..],
        &(key.version as i64),
    ];
    let mut params = params.to_vec();
    params.extend_from_slice(extra);
    lease.check()?;
    let row = tx.query_opt(sql, &params).await.map_err(lost)?;
    lease.check()?;
    tx.commit().await.map_err(lost)?;
    lease.check()?;
    Ok(row)
}
fn bytes<const N: usize>(r: &Row, position: usize) -> Result<[u8; N]> {
    r.try_get::<_, &[u8]>(position)
        .map_err(lost)?
        .try_into()
        .map_err(lost)
}
fn optional<const N: usize>(r: &Row, position: usize) -> Result<Option<[u8; N]>> {
    r.try_get::<_, Option<&[u8]>>(position)
        .map_err(lost)?
        .map(|b| b.try_into().map_err(lost))
        .transpose()
}

impl PendingCollection {
    pub async fn next(db: &Db, lease: &Lease, key: &WorkspaceKey) -> Result<Option<Self>> {
        let Some(row)=transact(db,lease,
            "SELECT * FROM public.pending_collection($1::text::public.installation,$2,$3,$4,$5,$6,$7)",
            &[&&random::<16>()?[..]]).await? else{return Ok(None)};
        let tuple = lease.tuple();
        let id = bytes(&row, 0)?;
        let revision: i64 = row.try_get(5).map_err(lost)?;
        let target = bytes(&row, 6)?;
        let request = if let Some(payload) = row.try_get::<_, Option<&[u8]>>(7).map_err(lost)? {
            let secret =
                Zeroizing::new(key.subkey(&[b"rsim.dispatch.v1\0", &tuple.installation.0, &id]));
            let raw = decrypt(&secret, &target, payload)?;
            let request: Call = serde_json::from_slice(&raw).map_err(|_| Error::Integrity)?;
            if key.dispatch_digest(tuple, id, revision, &request)? != target
                || request
                    .arguments
                    .get("version")
                    .and_then(serde_json::Value::as_i64)
                    != Some(revision)
            {
                return Err(Error::Integrity);
            }
            Some(request)
        } else {
            None
        };
        let purpose = match (
            row.try_get::<_, &str>(3).map_err(lost)?,
            request.as_ref().map(|r| r.operation.as_str()),
        ) {
            ("collect", Some("collectDevice" | "collectGroup")) => jobs::Purpose::Collect,
            ("site_import", Some("importSites")) => jobs::Purpose::SiteImport,
            ("replace_pin", Some("replacePin")) => jobs::Purpose::ReplacePin,
            ("schedule", None) => jobs::Purpose::Schedule,
            _ => return Err(Error::Forbidden),
        };
        let pin = match optional(&row, 8)? {
            None => None,
            Some(device) => {
                let transport = match row.try_get::<_, &str>(9).map_err(lost)? {
                    "ssh" => Transport::Ssh,
                    "tls" => Transport::Tls,
                    _ => return Err(Error::Integrity),
                };
                Some((
                    Device {
                        device: InstanceId(device),
                        transport,
                        endpoint: Digest(bytes(&row, 10)?),
                    },
                    bytes(&row, 11)?,
                ))
            }
        };
        let job = Job {
            id: OperationId(id),
            subject: InstanceId(bytes(&row, 1)?),
            delegation: optional(&row, 2)?.map(InstanceId),
            approval_revision: tuple.authorization.revision,
            purpose,
            target: Digest(target),
            idempotency: Digest(bytes(&row, 4)?),
        };
        let approved = optional(&row, 12)?.map(Digest);
        Ok(Some(Self {
            job,
            inventory_version: revision.try_into().map_err(lost)?,
            request,
            pin,
            tuple,
            approved,
        }))
    }

    pub async fn prepare(self, db: &Db, lease: &Lease, target: Digest) -> Result<Job> {
        if self.tuple != lease.tuple()
            || target.0 == [0; 32]
            || (self.job.purpose == jobs::Purpose::ReplacePin && self.approved != Some(target))
        {
            return Err(Error::Forbidden);
        }
        let row=transact(db,lease,"SELECT public.prepare_collection($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9)",
            &[&&self.job.id.0[..],&&self.job.target.0[..],&&target.0[..]]).await?.ok_or(Error::Authority)?;
        if !row.try_get::<_, bool>(0).map_err(lost)? {
            return Err(Error::Forbidden);
        }
        Ok(Job { target, ..self.job })
    }
}

impl InventoryFrame {
    /// The outcome receipt and the catalogue CAS share a transaction.
    pub async fn import_sites(
        self,
        db: &Db,
        key: &WorkspaceKey,
        claim: &jobs::Claim,
        changed: bool,
    ) -> Result<()> {
        claim.check()?;
        if claim.job().purpose != jobs::Purpose::SiteImport
            || claim.tuple().installation.0 != self.site_id()
        {
            return Err(Error::Forbidden);
        }
        claim.complete_import()?;
        let payload = changed.then(|| self.next_payload(key)).transpose()?;
        let row = transact(
            db,
            claim.lease(),
            "SELECT public.install_sites($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9)",
            &[&&claim.job().id.0[..], &&random::<16>()?[..], &payload],
        )
        .await?
        .ok_or(Error::Authority)?;
        if !row.try_get::<_, bool>(0).map_err(lost)? {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
}
