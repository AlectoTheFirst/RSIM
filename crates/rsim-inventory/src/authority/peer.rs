//! A workload can obtain a challenge answer and request a scoped grant.
//! It never receives the authority login, journal files or a control key.
use super::*;
use crate::{
    Db,
    db::witness::{connect, read},
    lease::Fence,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use std::{
    os::unix::net::UnixStream,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const REPLY: &[u8] = b"rsim.authority.service.v2\0";
const WINDOW: Duration = Duration::from_secs(2);

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub socket: PathBuf,
    pub uid: u32,
    pub public: [u8; 32],
    pub site: [u8; 16],
    pub primary: [u8; 16],
    pub instance: [u8; 16],
    pub boot: [u8; 16],
    pub writer_epoch: u64,
    pub recovery_epoch: u64,
}

fn nonce() -> Result<[u8; 32]> {
    let mut n = [0; 32];
    SystemRandom::new().fill(&mut n).map_err(io)?;
    Ok(n)
}

impl Endpoint {
    pub(super) fn call(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let now = crate::pilot::boottime().ok_or(Fault::Authority)?;
        let mut stream = UnixStream::connect(&self.socket).map_err(io)?;
        let cred = rustix::net::sockopt::socket_peercred(&stream).map_err(io)?;
        if cred.uid.as_raw() != self.uid {
            return Err(Fault::Forbidden);
        }
        stream.set_read_timeout(Some(WINDOW)).map_err(io)?;
        stream.set_write_timeout(Some(WINDOW)).map_err(io)?;
        write_frame(&mut stream, bytes)?;
        let out = read_frame(&mut stream)?.ok_or(Fault::Authority)?;
        if !crate::pilot::boottime()
            .and_then(|t| t.checked_sub(now))
            .is_some_and(|t| t < WINDOW)
        {
            return Err(Fault::Authority);
        }
        Ok(out)
    }

    fn request(&self, op: u64, fields: u8) -> Result<Encode> {
        let mut out = Encode::default();
        out.record(72, 4 + fields);
        out.uint(op);
        out.bytes(&self.instance);
        out.bytes(&self.boot);
        out.bytes(&nonce()?);
        Ok(out)
    }

    fn send(&self, out: Encode) -> Result<(Position, AuthorityTuple)> {
        let answer = self.call(&out.0)?;
        let mut input = Decode(verify_signed(&self.public, REPLY, &answer)?);
        input.record(73, 4)?;
        if input.bytes::<32>()? != hash(&out.0).0 {
            return Err(Fault::Integrity);
        }
        let checkpoint = input.position()?;
        let head = input.tuple()?;
        input.end()?;
        if head.installation.0 != self.site
            || head.primary.0 != self.primary
            || head.writer_epoch != self.writer_epoch
            || head.recovery_epoch != self.recovery_epoch
            || checkpoint.revision == 0
            || checkpoint.digest.0 == [0; 32]
        {
            return Err(Fault::Authority);
        }
        Namespace::Live.validate(head)?;
        Ok((checkpoint, head))
    }

    /// The signed response locates the current head. Admission still requires a
    /// separate fresh challenge and a designated-primary read for each lease.
    pub fn open(&self) -> Result<Journal> {
        if self.public == [0; 32]
            || self.instance == [0; 16]
            || self.boot == [0; 16]
            || !self.socket.is_absolute()
        {
            return Err(Fault::Forbidden);
        }
        let (position, head) = self.send(self.request(0, 0)?)?;
        let journal = Journal {
            changes: tokio::sync::watch::channel(()).0,
            disk: Backing {
                local: None,
                remote: Some(self.clone()),
                namespace: Namespace::Live,
                public: self.public,
                position,
            },
            log: Log::new(head),
        };
        journal.verify_authority(head, InstanceId(self.instance), InstanceId(self.boot))?;
        Ok(journal)
    }
}

pub(super) struct Backing {
    local: Option<Box<Disk>>,
    pub remote: Option<Endpoint>,
    pub namespace: Namespace,
    pub public: [u8; 32],
    pub position: Position,
}
impl Backing {
    pub fn local(disk: Disk) -> Self {
        Self {
            namespace: disk.namespace,
            public: disk.public,
            position: disk.position,
            local: Some(Box::new(disk)),
            remote: None,
        }
    }
    pub fn check(&self) -> Result<()> {
        if let Some(local) = &self.local {
            local.check()
        } else if self.remote.is_some() {
            Ok(())
        } else {
            Err(Fault::Authority)
        }
    }
    pub fn sign(&self, domain: &[u8], body: Vec<u8>) -> Result<Vec<u8>> {
        self.local
            .as_ref()
            .ok_or(Fault::Forbidden)?
            .sign(domain, body)
    }
    pub fn append(
        &mut self,
        head: AuthorityTuple,
        event: Event,
        transition: Option<Transition>,
    ) -> Result<()> {
        if let Some(disk) = &mut self.local {
            disk.append(head, event, transition)?;
            self.position = disk.position;
            return Ok(());
        }
        let remote = self.remote.as_ref().ok_or(Fault::Authority)?;
        let t = transition.ok_or(Fault::Forbidden)?;
        if !matches!(
            t.kind,
            ChangeKind::Publish | ChangeKind::DeviceTrust | ChangeKind::WriterTransfer
        ) || t.predecessor != head
            || head.writer.0 != remote.instance
        {
            return Err(Fault::Forbidden);
        }
        let (op, expected) = match event {
            Event::Prepare => (2, head),
            Event::Finalize => (3, t.successor),
            _ => return Err(Fault::Forbidden),
        };
        let mut out = remote.request(op, 3)?;
        out.position(self.position);
        out.transition(t);
        let mut endpoint = remote.clone();
        endpoint.writer_epoch = expected.writer_epoch;
        let (position, current) = endpoint.send(out)?;
        if current != expected || self.position.revision.checked_add(1) != Some(position.revision) {
            return Err(Fault::Authority);
        }
        self.position = position;
        Ok(())
    }
}

fn micros(t: SystemTime) -> Result<u64> {
    t.duration_since(UNIX_EPOCH)
        .map_err(io)?
        .as_micros()
        .try_into()
        .map_err(io)
}

impl Journal {
    pub(crate) fn is_remote(&self) -> bool {
        self.disk.remote.is_some()
    }

    pub(crate) fn remote_grant(
        &self,
        scope: Fence,
        checked: SystemTime,
        expires: SystemTime,
    ) -> Result<()> {
        let remote = self.disk.remote.as_ref().ok_or(Fault::Forbidden)?;
        let r = scope.request;
        if r.instance.0 != remote.instance || r.boot.0 != remote.boot || scope.tuple != self.head()
        {
            return Err(Fault::Forbidden);
        }
        let mut request = remote.request(1, 9)?;
        request.position(self.checkpoint());
        request.bytes(&hash(r.service.as_bytes()).0);
        request.bytes(&scope.lease_id);
        request.uint(r.key.purpose as u64);
        request.bytes(&r.key.id);
        request.uint(r.key.version);
        request.uint(micros(checked)?);
        request.uint(micros(expires)?);
        let (pos, head) = self.evict_on_loss(remote.send(request))?;
        if pos != self.checkpoint() || head != scope.tuple {
            return self.evict_on_loss(Err(Fault::Authority));
        }
        Ok(())
    }
}

/// Pinned by the authority operator, independently of any workload input.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub service: String,
    pub instance: [u8; 16],
    pub boot: [u8; 16],
}

impl Principal {
    async fn grant(&self, db: &Db, head: AuthorityTuple, mut input: Decode<'_>) -> Result<()> {
        if input.bytes::<32>()? != hash(self.service.as_bytes()).0 {
            return Err(Fault::Forbidden);
        }
        let lease = input.bytes::<16>()?;
        let purpose = i32::try_from(input.uint()?).map_err(io)?;
        let key = input.bytes::<32>()?;
        let version = i64::try_from(input.uint()?).map_err(io)?;
        let start = UNIX_EPOCH
            .checked_add(Duration::from_micros(input.uint()?))
            .ok_or(Fault::Integrity)?;
        let end = UNIX_EPOCH
            .checked_add(Duration::from_micros(input.uint()?))
            .ok_or(Fault::Integrity)?;
        input.end()?;
        let allowed = match self.service.as_str() {
            "rsim_api" => matches!(purpose, 1..=4 | 6),
            "rsim_collector" => matches!(purpose, 1..=5 | 13),
            "rsim_rotation" => matches!(purpose, 1..=4 | 13 | 14),
            "rsim_backup" => matches!(purpose, 10 | 15),
            "rsim_audit" => purpose == 9,
            _ => false,
        };
        if !allowed
            || version < 1
            || key == [0; 32]
            || lease == [0; 16]
            || end <= start
            || end.duration_since(start).map_err(io)? > crate::security::LEASE_LIMIT
        {
            return Err(Fault::Forbidden);
        }
        let mut client = connect(db).await?;
        let (primary, row) = read(&client, head).await?;
        if primary != head {
            return Err(Fault::Authority);
        }
        let tx = client.transaction().await.map_err(io)?;
        tx.batch_execute(
            "SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1500ms';
            SET LOCAL transaction_timeout='2s'; SET LOCAL synchronous_commit=on",
        )
        .await
        .map_err(io)?;
        tx.query_one("SELECT public.acquire_lease($1::text::public.installation,$2,$3::text::name,$4,$5,$6,$7,$8,$9,$10)",
            &[&row,&&lease[..],&self.service,&&self.instance[..],&&self.boot[..],&purpose,&&key[..],&version,&start,&end])
            .await.map_err(io)?;
        tx.commit().await.map_err(io)
    }

    /// Caller verifies the peer identity and serializes changes on the journal.
    pub async fn exchange(&self, db: &Db, journal: &mut Journal, bytes: &[u8]) -> Result<Vec<u8>> {
        if journal.is_remote()
            || journal.disk.namespace != Namespace::Live
            || self.instance == [0; 16]
            || self.boot == [0; 16]
            || bytes.len() > wire::MAX_FRAME
        {
            return Err(Fault::Forbidden);
        }
        if bytes.starts_with(&[0x87, 24, 43, 2]) {
            return journal.respond(bytes);
        }
        let mut input = Decode(bytes);
        let fields = match bytes.first() {
            Some(0x86) => 4,
            Some(0x8f) => 13,
            Some(0x89) => 7,
            _ => return Err(Fault::Integrity),
        };
        input.record(72, fields)?;
        let op = input.uint()?;
        if input.bytes::<16>()? != self.instance
            || input.bytes::<16>()? != self.boot
            || input.bytes::<32>()? == [0; 32]
            || journal.next_denial().is_some()
        {
            return Err(Fault::Forbidden);
        }
        journal.disk.check()?;
        let head = journal.head();
        if op != 0 && input.position()? != journal.checkpoint() {
            return Err(Fault::Authority);
        }
        match (op, fields) {
            (0, 4) if journal.pending().is_none() => input.end()?,
            (1, 13) if journal.pending().is_none() => self.grant(db, head, input).await?,
            (2 | 3, 7)
                if matches!(self.service.as_str(), "rsim_collector" | "rsim_rotation")
                    && head.writer.0 == self.instance =>
            {
                let t = input.transition()?;
                input.end()?;
                let rotation = self.service == "rsim_rotation";
                let allowed = match t.kind {
                    ChangeKind::Publish => {
                        head.registry_revision.checked_add(u64::from(rotation))
                            == Some(t.successor.registry_revision)
                    }
                    ChangeKind::DeviceTrust => !rotation,
                    ChangeKind::WriterTransfer => true,
                    _ => false,
                };
                if !allowed || t.predecessor != head {
                    return Err(Fault::Forbidden);
                }
                if op == 2 {
                    let client = connect(db).await?;
                    if read(&client, head).await?.0 != head {
                        return Err(Fault::Authority);
                    }
                    journal.prepare(t)?;
                } else {
                    match t.kind {
                        ChangeKind::Publish => {
                            crate::publication::reconcile_publication(db, journal, t).await?;
                        }
                        ChangeKind::DeviceTrust => {
                            crate::device_trust::reconcile(db, journal, t).await?;
                        }
                        ChangeKind::WriterTransfer => {
                            crate::rotation::reconcile_transfer(db, journal, t).await?;
                        }
                        _ => return Err(Fault::Forbidden),
                    }
                }
            }
            _ => return Err(Fault::Forbidden),
        }
        journal.disk.check()?;
        let mut out = Encode::default();
        out.record(73, 4);
        out.bytes(&hash(bytes).0);
        out.position(journal.checkpoint());
        out.tuple(journal.head());
        journal.disk.sign(REPLY, out.0)
    }
}
