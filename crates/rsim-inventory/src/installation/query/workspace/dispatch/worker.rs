//! The service account never sees an API session or a credential for a
//! different role. Re-check the lease in the committed intent, at each
//! outbound boundary, and before installing a result.
use super::*;

pub struct IntegrationWorker<'a> {
    db: &'a Db,
    lease: &'a Lease,
    provider: &'a FileProvider,
}

pub struct Delivery<'a> {
    worker: &'a IntegrationWorker<'a>,
    source: [u8; 16],
    attempt: [u8; 16],
    digest: [u8; 32],
    material: Zeroizing<Vec<u8>>,
}
pub struct SyncJob<'a> {
    worker: &'a IntegrationWorker<'a>,
    job: [u8; 16],
    binding: Binding,
    version: i64,
    material: Zeroizing<Vec<u8>>,
    key: Zeroizing<[u8; 32]>,
    previous: Option<Zeroizing<Vec<u8>>>,
}

fn id<const N: usize>(row: &tokio_postgres::Row, index: usize) -> Result<[u8; N]> {
    row.try_get::<_, &[u8]>(index)
        .map_err(lost)?
        .try_into()
        .map_err(lost)
}

impl<'a> IntegrationWorker<'a> {
    pub fn new(db: &'a Db, lease: &'a Lease, provider: &'a FileProvider) -> Result<Self> {
        lease.check()?;
        if !matches!(
            (lease.service(), lease.key().purpose),
            ("rsim_git", Purpose::Git) | ("rsim_webhook", Purpose::Webhook)
        ) {
            return Err(Error::Forbidden);
        }
        Ok(Self {
            db,
            lease,
            provider,
        })
    }
    async fn query(
        &self,
        usage: Use,
        sql: &str,
        extra: &[&(dyn ToSql + Sync)],
    ) -> Result<Option<tokio_postgres::Row>> {
        let lease = self.lease;
        lease.check()?;
        if lease.service() != usage.service() || lease.key().purpose != usage.purpose() {
            return Err(Error::Forbidden);
        }
        let mut client = connect(self.db).await?;
        let (actual, encoded) = read(&client, lease.tuple()).await?;
        if actual != lease.tuple() {
            return Err(Error::Authority);
        }
        let tx = bounded(&mut client).await?;
        let key = lease.key();
        let lease_id = lease.lease_id();
        let instance = lease.instance();
        let boot = lease.boot();
        let fixed: [&(dyn ToSql + Sync); 6] = [
            &encoded,
            &&lease_id[..],
            &&instance.0[..],
            &&boot.0[..],
            &&key.id[..],
            &(key.version as i64),
        ];
        let mut params = fixed.to_vec();
        params.extend_from_slice(extra);
        lease.check()?;
        let row = tx.query_opt(sql, &params).await.map_err(lost)?;
        lease.check()?;
        tx.commit().await.map_err(lost)?;
        lease.check()?;
        Ok(row)
    }
    fn open(
        &self,
        row: &tokio_postgres::Row,
        start: usize,
        usage: Use,
        source: [u8; 16],
    ) -> Result<(Binding, Zeroizing<Vec<u8>>)> {
        let revision = row.try_get(start).map_err(lost)?;
        let target = id(row, start + 1)?;
        let material: Envelope = serde_json::from_slice(row.try_get(start + 2).map_err(lost)?)
            .map_err(|_| Error::Integrity)?;
        let binding = Binding {
            site: self.lease.tuple().installation.0,
            object: source,
            revision,
        };
        let raw = material.open(
            self.provider,
            self.lease,
            usage,
            binding.object(&target),
            revision.try_into().map_err(lost)?,
        )?;
        Ok((binding, raw))
    }
    pub async fn delivery(&'a self, source: [u8; 16], body: &[u8]) -> Result<Delivery<'a>> {
        if body.is_empty() || body.len() > 1_048_576 {
            return Err(Error::Forbidden);
        }
        let digest = hash(&[b"rsim.delivery.v1\0", body]);
        let attempt = random()?;
        let row=self.query(Use::Webhook,"SELECT * FROM public.hook_material($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            &[&&source[..],&&attempt[..],&&random::<16>()?[..],&&digest[..]]).await?.ok_or(Error::Forbidden)?;
        let (_, material) = self.open(&row, 0, Use::Webhook, source)?;
        Ok(Delivery {
            worker: self,
            source,
            attempt,
            digest,
            material,
        })
    }
    async fn step(&self, job: &[u8; 16], step: &str, result: Option<&[u8]>) -> Result<()> {
        let row = self
            .query(
                Use::Git,
                "SELECT public.git_step($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                &[&&job[..], &&random::<16>()?[..], &step, &result],
            )
            .await?
            .ok_or(Error::Authority)?;
        if !row.try_get::<_, bool>(0).map_err(lost)? {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
    pub async fn claim(&'a self) -> Result<Option<SyncJob<'a>>> {
        let Some(row)=self.query(Use::Git,"SELECT * FROM public.git_claim($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8)",
            &[&&random::<16>()?[..],&&random::<16>()?[..]]).await? else{return Ok(None)};
        let job = id(&row, 0)?;
        self.step(&job, "intent", None).await?;
        let opened = (|| {
            let (binding, material) = self.open(&row, 2, Use::Git, id(&row, 1)?)?;
            let key = Zeroizing::new(
                <[u8; 32]>::try_from(material.get(..32).ok_or(Error::Integrity)?).map_err(lost)?,
            );
            let version: i64 = row.try_get(6).map_err(lost)?;
            let previous = match row.try_get::<_, Option<&[u8]>>(7).map_err(lost)? {
                Some(raw) if version > 0 => {
                    Some(decrypt(&key, &binding.aad(&id(&row, 5)?, version), raw)?)
                }
                None if version == 0 => None,
                _ => return Err(Error::Integrity),
            };
            self.lease.check()?;
            Ok(SyncJob {
                worker: self,
                job,
                binding,
                version: version.checked_add(1).ok_or(Error::Integrity)?,
                material,
                key,
                previous,
            })
        })();
        if opened.is_err() {
            self.step(&job, "failed", None).await?;
        }
        opened.map(Some)
    }
}

impl Delivery<'_> {
    pub fn configuration(&self) -> &[u8] {
        &self.material
    }
    pub async fn finish(self, verified: bool) -> Result<bool> {
        self.worker.query(Use::Webhook,"SELECT public.hook_result($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
            &[&&self.source[..],&&self.attempt[..],&&random::<16>()?[..],&&self.digest[..],&verified,&&random::<16>()?[..]])
            .await?.ok_or(Error::Forbidden)?.try_get(0).map_err(lost)
    }
}
impl SyncJob<'_> {
    pub fn configuration(&self) -> &[u8] {
        &self.material[32..]
    }
    pub fn previous(&self) -> Result<Option<Imported>> {
        self.previous
            .as_ref()
            .map(|v| serde_json::from_slice(v).map_err(|_| Error::Integrity))
            .transpose()
    }
    pub async fn check(&self) -> Result<()> {
        self.worker.step(&self.job, "check", None).await
    }
    pub async fn cancelled(&self) {
        self.worker.lease.cancelled().await;
    }
    pub async fn finish(self, imported: Option<&Imported>) -> Result<()> {
        let result = imported
            .map(|batch| {
                let raw = Zeroizing::new(encode(batch)?);
                encrypt(&self.key, &self.binding.aad(&self.job, self.version), &raw)
            })
            .transpose();
        match result {
            Ok(Some(bytes)) => self.worker.step(&self.job, "completed", Some(&bytes)).await,
            Ok(None) => self.worker.step(&self.job, "failed", None).await,
            Err(error) => {
                self.worker.step(&self.job, "failed", None).await?;
                Err(error)
            }
        }
    }
}
